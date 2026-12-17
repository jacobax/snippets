use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::collections::HashMap;
use std::time::Duration;

use futures_util::future::{select, Either};
use futures_util::pin_mut;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use worker::{Delay, Error, Fetch, Headers, Method, Request, RequestInit, Response, ResponseBuilder, Result, WebSocket, js_sys::Uint8Array, wasm_bindgen::JsValue};

use crate::connect::{self, Upstream};
use crate::dns;
use crate::fastio::FastSocket;
use crate::io::{self as wio, Io, QueueInput};
use crate::protocol::{self, ParsedHeader, ProxySpec, Route, Sniff};
use crate::ss::SsCipher;
use crate::sstp;
use crate::pump;
use crate::tls::io_err;
use crate::turn;

const CLASSIFY_TIMEOUT_MS: u64 = 15_000;
const SNI_WAIT_MS: u64 = 200;
const UPLOAD_BATCH: usize = 32 * 1024;
const DOWNLOAD_BUF: usize = 256 * 1024;
const READ_CHUNK: usize = 64 * 1024;
const XHTTP_HEADERS: [(&str, &str); 4] = [
    ("Content-Type", "application/octet-stream"),
    ("grpc-status", "0"),
    ("X-Accel-Buffering", "no"),
    ("Cache-Control", "no-store"),
];

// ---------------------------------------------------------------------------
// Direct-failure memo (`dft` in worker.js): skip direct connect for 60 s.
// ---------------------------------------------------------------------------

thread_local! {
    static DFT: RefCell<HashMap<String, f64>> = RefCell::new(HashMap::new());
}

fn dft_recent(host: &str) -> bool {
    let now = worker::js_sys::Date::now();
    DFT.with(|m| {
        m.borrow()
            .get(host)
            .is_some_and(|t| *t > now - 60_000.0)
    })
}

fn dft_mark(host: &str) {
    let now = worker::js_sys::Date::now();
    DFT.with(|m| {
        let mut map = m.borrow_mut();
        if map.len() >= 200 {
            if let Some(first) = map.keys().next().cloned() {
                map.remove(&first);
            }
        }
        map.insert(host.to_owned(), now);
    });
}

fn parse_ipv4_bytes(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 {
            return None;
        }
        out[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    if count == 4 {
        Some(out)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Protocol classification (worker.js `ut` + `lt` + SS decrypt)
// ---------------------------------------------------------------------------

struct SessionHead {
    kind: u8, // 1 = VLESS, 2 = Trojan, 3 = Shadowsocks
    host: String,
    port: u16,
    udp_dns: bool,
    response_prefix: Vec<u8>,
    initial: Vec<Vec<u8>>,
}

fn flatten(initial: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = initial.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(total);
    for c in initial {
        out.extend_from_slice(c);
    }
    out
}

async fn classify(
    input: &QueueInput,
    early: Vec<u8>,
    allow_ss_none: bool,
) -> Result<(SessionHead, Option<SsCipher>)> {
    let mut buf = early;
    let mut ss: Option<(SsCipher, Vec<Vec<u8>>)> = None;
    let deadline = Delay::from(Duration::from_millis(CLASSIFY_TIMEOUT_MS));
    pin_mut!(deadline);
    loop {
        if ss.is_none() && !buf.is_empty() {
            match protocol::sniff(&buf) {
                Sniff::More => {}
                Sniff::Vless(h) => {
                    let head = head_from_vless(h, &buf);
                    return Ok((head, None));
                }
                Sniff::Trojan(h) => {
                    let head = head_from_trojan(h, &buf);
                    return Ok((head, None));
                }
                Sniff::Other => {
                    let mut wait_more = false;
                    if allow_ss_none {
                        match protocol::parse_socks5_addr(&buf) {
                            Ok(Some(header)) => {
                                // Shadowsocks with method=none: plaintext
                                // [ATYP][addr][port][data], no encryption.
                                let payload = &buf[header.payload_offset.min(buf.len())..];
                                let head = SessionHead {
                                    kind: 4,
                                    host: header.host,
                                    port: header.port,
                                    udp_dns: false,
                                    response_prefix: Vec::new(),
                                    initial: if payload.is_empty() {
                                        Vec::new()
                                    } else {
                                        vec![payload.to_vec()]
                                    },
                                };
                                return Ok((head, None));
                            }
                            Ok(None) => {
                                // Incomplete SOCKS5 address: wait for more bytes.
                                if buf.len() >= protocol::SNIFF_LIMIT {
                                    return Err(Error::from("ss none: incomplete header"));
                                }
                                wait_more = true;
                            }
                            Err(_) => {}
                        }
                    }
                    if !wait_more {
                        let mut cipher = SsCipher::new();
                        let chunks = cipher
                            .decrypt(&buf)
                            .await
                            .map_err(|_| Error::from("ss decrypt failed"))?;
                        buf.clear();
                        ss = Some((cipher, chunks));
                    }
                }
            }
        }
        if let Some((cipher, chunks)) = ss.as_mut() {
            if let Some(first) = chunks.first() {
                let header = match protocol::parse_socks5_addr(first) {
                    Ok(Some(h)) => h,
                    Ok(None) => return Err(Error::from("ss: incomplete first chunk")),
                    Err(e) => return Err(Error::from(e)),
                };
                let mut initial: Vec<Vec<u8>> = Vec::new();
                let rest = &first[header.payload_offset.min(first.len())..];
                if !rest.is_empty() {
                    initial.push(rest.to_vec());
                }
                for chunk in chunks.iter().skip(1) {
                    initial.push(chunk.clone());
                }
                let (cipher, _) = ss.take().unwrap();
                let head = SessionHead {
                    kind: 3,
                    host: header.host,
                    port: header.port,
                    udp_dns: false,
                    response_prefix: Vec::new(),
                    initial,
                };
                return Ok((head, Some(cipher)));
            }
        }
        let recv_fut = input.recv();
        pin_mut!(recv_fut);
        match select(recv_fut, deadline.as_mut()).await {
            Either::Left((res, _)) => match res? {
                Some(chunk) => match ss.as_mut() {
                    Some((cipher, chunks)) => {
                        let more = cipher
                            .decrypt(&chunk)
                            .await
                            .map_err(|_| Error::from("ss decrypt failed"))?;
                        chunks.extend(more);
                    }
                    None => buf.extend_from_slice(&chunk),
                },
                None => return Err(Error::from("client closed before protocol header")),
            },
            Either::Right((_, _)) => {
                return Err(Error::from("timeout waiting for protocol header"))
            }
        }
    }
}

fn head_from_vless(h: ParsedHeader, buf: &[u8]) -> SessionHead {
    let payload = buf[h.payload_offset.min(buf.len())..].to_vec();
    SessionHead {
        kind: 1,
        host: h.host,
        port: h.port,
        udp_dns: h.udp_dns,
        response_prefix: vec![h.version, 0],
        initial: if payload.is_empty() {
            Vec::new()
        } else {
            vec![payload]
        },
    }
}

fn head_from_trojan(h: ParsedHeader, buf: &[u8]) -> SessionHead {
    let payload = buf[h.payload_offset.min(buf.len())..].to_vec();
    SessionHead {
        kind: 2,
        host: h.host,
        port: h.port,
        udp_dns: false,
        response_prefix: Vec::new(),
        initial: if payload.is_empty() {
            Vec::new()
        } else {
            vec![payload]
        },
    }
}

// ---------------------------------------------------------------------------
// Proxy spec resolution (`!txt` and `mt` direct-first)
// ---------------------------------------------------------------------------

async fn resolve_spec(raw: &str) -> ProxySpec {
    let t = raw.trim();
    if t.len() >= 4 && t.to_ascii_lowercase().ends_with("!txt") {
        let domain = t[..t.len() - 4].trim().to_owned();
        let entries = dns::txt_entries(&domain).await;
        if let Some(entry) = dns::pick_random(&entries) {
            if let Some(spec) = protocol::parse_proxy_spec(&entry) {
                return spec;
            }
        }
        return ProxySpec::Direct {
            host: domain,
            port: 443,
        };
    }
    protocol::parse_proxy_spec(t).unwrap_or_else(|| ProxySpec::Direct {
        host: t.to_owned(),
        port: 443,
    })
}

async fn acquire_proxy(
    route: &Route,
    colo: &str,
    host: &str,
    port: u16,
    sni: &str,
    forced: bool,
) -> Result<Upstream> {
    if !forced && !dft_recent(host) {
        match connect::connect_tcp(host, port, false).await {
            Ok(sock) => return Ok(Upstream::Sock(sock)),
            Err(_) => dft_mark(host),
        }
    }
    let spec_str = protocol::resolve_proxy(route, colo, host, sni);
    let spec = resolve_spec(&spec_str).await;
    match spec {
        ProxySpec::Direct { host: h, port: p } => {
            let sock = connect::connect_tcp(&h, p, false)
                .await
                .map_err(|e| Error::from(format!("direct proxy connect failed: {e}")))?;
            Ok(Upstream::Sock(sock))
        }
        ProxySpec::Socks5 {
            host: h,
            port: p,
            user,
            pass,
        } => {
            let sock = connect::connect_socks5(&h, p, &user, &pass, host, port)
                .await
                .map_err(|e| Error::from(format!("socks5 failed: {e}")))?;
            Ok(Upstream::Sock(sock))
        }
        ProxySpec::Http {
            host: h,
            port: p,
            user,
            pass,
            tls,
            isc,
        } => connect::connect_http_proxy(&h, p, &user, &pass, tls, isc, host, port)
            .await
            .map_err(|e| Error::from(format!("http proxy failed: {e}"))),
        ProxySpec::Turn {
            host: h,
            port: p,
            user,
            pass,
            tls,
            isc,
        } => {
            let ip_str = dns::resolve_a(host)
                .await
                .map_err(|_| Error::from("turn: target resolution failed"))?;
            let ip = parse_ipv4_bytes(&ip_str).ok_or_else(|| Error::from("turn: bad target ip"))?;
            turn::connect(&h, p, &user, &pass, tls, isc, ip, port)
                .await
                .map_err(|e| Error::from(format!("turn failed: {e}")))
        }
        ProxySpec::Sstp { host: h, port: p, user, pass } => {
            sstp::connect(&h, p, &user, &pass, host, port)
                .await
                .map_err(|e| Error::from(format!("sstp failed: {e}")))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_target(
    route: &Route,
    colo: &str,
    host: &str,
    port: u16,
    initial: &mut Vec<Vec<u8>>,
    input: Option<&QueueInput>,
    is_ws: bool,
) -> Result<Upstream> {
    let global = route.global.as_deref() == Some("1");
    let ip_host = protocol::is_ip(host);
    let flat = flatten(initial);
    let has_payload = !flat.is_empty();
    let mut zs = if ip_host && has_payload {
        protocol::sni_from_client_hello(&flat)
    } else {
        String::new()
    };
    let mut direct: Option<FastSocket> = None;
    let mut direct_failed = false;

    if !global && ip_host {
        if is_ws {
            let input = input.ok_or_else(|| Error::from("ws connect requires input"))?;
            if !has_payload {
                if let Some(next) = input.peek() {
                    zs = protocol::sni_from_client_hello(&next);
                } else {
                    match connect::connect_tcp(host, port, false).await {
                        Ok(s) => direct = Some(s),
                        Err(_) => direct_failed = true,
                    }
                    if direct.is_none() {
                        let wait = input.wait_data();
                        pin_mut!(wait);
                        let timer = Delay::from(Duration::from_millis(SNI_WAIT_MS));
                        pin_mut!(timer);
                        match select(wait, timer).await {
                            Either::Left((has_data, _)) => {
                                if !has_data {
                                    return Err(Error::from("client closed"));
                                }
                                if let Some(next) = input.peek() {
                                    zs = protocol::sni_from_client_hello(&next);
                                }
                            }
                            Either::Right((_, _)) => {}
                        }
                    }
                }
            }
        } else if zs.is_empty() && (!has_payload || flat[0] == 22) {
            if !has_payload {
                match connect::connect_tcp(host, port, false).await {
                    Ok(s) => direct = Some(s),
                    Err(_) => direct_failed = true,
                }
            }
            if direct.is_none() {
                if let Some(input) = input {
                    let recv_fut = input.recv();
                    pin_mut!(recv_fut);
                    let timer = Delay::from(Duration::from_millis(SNI_WAIT_MS));
                    pin_mut!(timer);
                    match select(recv_fut, timer).await {
                        Either::Left((res, _)) => match res? {
                            Some(chunk) => {
                                initial.push(chunk);
                                let all = flatten(initial);
                                zs = protocol::sni_from_client_hello(&all);
                            }
                            None => {}
                        },
                        Either::Right((_, _)) => {}
                    }
                }
            }
        }
    }

    if let Some(sock) = direct {
        return Ok(Upstream::Sock(sock));
    }
    let forced = direct_failed || protocol::is_ai(host) || protocol::is_ai(&zs) || global;
    acquire_proxy(route, colo, host, port, &zs, forced).await
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

enum Outcome {
    ClientClosed,
    UpstreamClosed,
    Failed(String),
}

async fn upload_loop(
    uw: &mut WriteHalf<Upstream>,
    input: QueueInput,
    initial: Vec<Vec<u8>>,
    mut ss: Option<SsCipher>,
) -> io::Result<()> {
    for piece in initial {
        if !piece.is_empty() {
            uw.write_all(&piece).await?;
        }
    }
    uw.flush().await?;
    loop {
        match input.recv().await {
            Ok(Some(raw)) => {
                if let Some(cipher) = ss.as_mut() {
                    let pieces = cipher
                        .decrypt(&raw)
                        .await
                        .map_err(|_| io_err("ss decrypt failed"))?;
                    for piece in pieces {
                        if !piece.is_empty() {
                            uw.write_all(&piece).await?;
                        }
                    }
                    uw.flush().await?;
                } else {
                    let mut batch = raw;
                    while batch.len() < UPLOAD_BATCH {
                        match input.try_recv() {
                            Some(next) => batch.extend_from_slice(&next),
                            None => break,
                        }
                    }
                    uw.write_all(&batch).await?;
                    uw.flush().await?;
                }
            }
            Ok(None) => {
                let _ = uw.shutdown().await;
                return Ok(());
            }
            Err(_) => return Err(io_err("client input failed")),
        }
    }
}

async fn send_chunk(io: &mut Io, ss: Option<&mut SsCipher>, data: &[u8]) -> Result<()> {
    match ss {
        Some(cipher) => {
            let out = cipher
                .encrypt(data)
                .await
                .map_err(|_| Error::from("ss encrypt failed"))?;
            io.send(&out).await
        }
        None => io.send(data).await,
    }
}

async fn download_loop(
    ur: &mut ReadHalf<Upstream>,
    io: &mut Io,
    mut ss: Option<SsCipher>,
) -> Result<()> {
    let mut buf = vec![0u8; DOWNLOAD_BUF];
    let mut first = true;
    loop {
        let mut filled = ur.read(&mut buf).await.map_err(Error::from)?;
        if filled == 0 {
            return Ok(());
        }
        if first {
            // worker.js `gt` flushes the very first chunk immediately (TTFB).
            first = false;
            send_chunk(io, ss.as_mut(), &buf[..filled]).await?;
            filled = 0;
        }
        let mut eof = false;
        // One 0 ms flush timer per batch, like `y ||= setTimeout(d, 0)`.
        let mut timer: Option<Pin<Box<Delay>>> = None;
        while !eof && filled + READ_CHUNK <= DOWNLOAD_BUF {
            if timer.is_none() {
                timer = Some(Box::pin(Delay::from(Duration::from_millis(0))));
            }
            let offset = filled;
            let (head, tail) = buf.split_at_mut(offset);
            let mut read_fut = ur.read(tail);
            pin_mut!(read_fut);
            let t = timer.as_mut().unwrap();
            match select(read_fut.as_mut(), t.as_mut()).await {
                Either::Left((res, _)) => {
                    let m = res.map_err(Error::from)?;
                    if m == 0 {
                        eof = true;
                        break;
                    }
                    filled += m;
                }
                Either::Right((_, _)) => {
                    // Timer fired: flush what we have. The in-flight read is
                    // cancel-safe (no bytes consumed), so retry it next batch.
                    if offset > 0 {
                        send_chunk(io, ss.as_mut(), &head[..offset]).await?;
                    }
                    filled = 0;
                    break;
                }
            }
        }
        if filled > 0 {
            send_chunk(io, ss.as_mut(), &buf[..filled]).await?;
        }
        if eof {
            return Ok(());
        }
    }
}

async fn pump(
    io: &mut Io,
    input: QueueInput,
    upstream: Upstream,
    initial: Vec<Vec<u8>>,
    ss_dec: Option<SsCipher>,
    ss_enc: Option<SsCipher>,
) -> Outcome {
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let is_ws = io.is_ws();
    let mut upload_done = false;
    let outcome;
    {
        let mut upload = Box::pin(upload_loop(&mut uw, input, initial, ss_dec));
        let mut download = Box::pin(download_loop(&mut ur, io, ss_enc));
        loop {
            if upload_done {
                outcome = match download.as_mut().await {
                    Ok(()) => Outcome::UpstreamClosed,
                    Err(e) => Outcome::Failed(format!("download failed: {e}")),
                };
                break;
            }
            match select(upload.as_mut(), download.as_mut()).await {
                Either::Left((res, _)) => match res {
                    Ok(()) => {
                        if is_ws {
                            outcome = Outcome::ClientClosed;
                            break;
                        }
                        upload_done = true;
                    }
                    Err(e) => {
                        outcome = Outcome::Failed(format!("upload failed: {e}"));
                        break;
                    }
                },
                Either::Right((res, _)) => {
                    outcome = match res {
                        Ok(()) => Outcome::UpstreamClosed,
                        Err(e) => Outcome::Failed(format!("download failed: {e}")),
                    };
                    break;
                }
            }
        }
    }
    let upstream = ur.unsplit(uw);
    connect::close_upstream(upstream).await;
    outcome
}

fn response_prefix_head<'a>(
    io: &'a mut Io,
    head: &'a SessionHead,
) -> impl std::future::Future<Output = Result<()>> + 'a {
    async move {
        if !head.response_prefix.is_empty() {
            io.send(&head.response_prefix).await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// UDP:53 -> DNS over TCP to 1.1.1.1 (worker.js `At`)
// ---------------------------------------------------------------------------

async fn dns_query_tcp(query: &[u8]) -> Option<Vec<u8>> {
    let framed_in = query.len() >= 2
        && usize::from(u16::from_be_bytes([query[0], query[1]])) == query.len() - 2;
    let msg: &[u8] = if framed_in { &query[2..] } else { query };
    let headers = Headers::new();
    headers.set("Content-Type", "application/dns-message").ok()?;
    headers.set("Accept", "application/dns-message").ok()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(Uint8Array::from(msg).into()));
    let req = Request::new_with_init("https://cloudflare-dns.com/dns-query", &init).ok()?;
    let mut resp = Fetch::Request(req).send().await.ok()?;
    if !(200..300).contains(&resp.status_code()) {
        return None;
    }
    let body = resp.bytes().await.ok()?;
    if body.is_empty() {
        return None;
    }
    if framed_in {
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        Some(out)
    } else {
        Some(body)
    }
}

async fn relay_dns_ws(
    io: &mut Io,
    input: &QueueInput,
    initial: &[Vec<u8>],
) -> Result<()> {
    for msg in initial {
        if let Some(answer) = dns_query_tcp(msg).await {
            io.send(&answer).await?;
        }
    }
    loop {
        match input.recv().await? {
            Some(msg) => {
                if let Some(answer) = dns_query_tcp(&msg).await {
                    io.send(&answer).await?;
                }
            }
            None => return Ok(()),
        }
    }
}

fn take_frames(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while buf.len() - pos >= 2 {
        let len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
        if buf.len() - pos < 2 + len {
            break;
        }
        out.push(buf[pos..pos + 2 + len].to_vec());
        pos += 2 + len;
    }
    if pos > 0 {
        buf.drain(..pos);
    }
    out
}

async fn relay_dns_xhttp(
    io: &mut Io,
    input: &QueueInput,
    initial: &[Vec<u8>],
) -> Result<()> {
    let mut buf: Vec<u8> = flatten(initial);
    for frame in take_frames(&mut buf) {
        if let Some(answer) = dns_query_tcp(&frame).await {
            io.send(&answer).await?;
        }
    }
    loop {
        match input.recv().await? {
            Some(chunk) => {
                buf.extend_from_slice(&chunk);
                for frame in take_frames(&mut buf) {
                    if let Some(answer) = dns_query_tcp(&frame).await {
                        io.send(&answer).await?;
                    }
                }
            }
            None => {
                if !buf.is_empty() {
                    return Err(Error::from("xhttp udp dns: trailing bytes"));
                }
                io.finish();
                return Ok(());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

pub async fn run_ws(
    ws: WebSocket,
    early: Option<Vec<u8>>,
    route: Route,
    colo: String,
) -> Result<()> {
    let mut io = Io::ws(ws.clone())?;
    let input = io.input();
    let (mut head, ss_dec) = classify(&input, early.unwrap_or_default(), false).await?;
    response_prefix_head(&mut io, &head).await?;
    if head.udp_dns {
        if head.port != 53 {
            return Err(Error::from("udp dns requires port 53"));
        }
        return relay_dns_ws(&mut io, &input, &head.initial).await;
    }
    let upstream = connect_target(
        &route,
        &colo,
        &head.host,
        head.port,
        &mut head.initial,
        Some(&input),
        true,
    )
    .await?;
    // Sockets and JS TLS streams are pumped entirely in JS (pump.js); pipes
    // (TURN / SSTP / runtime TLS) stay on the Rust pump.
    let js_up: Option<JsValue> = match &upstream {
        Upstream::Sock(s) => Some(s.raw_js()),
        Upstream::Js(v) => Some(v.clone()),
        Upstream::Pipe(_) => None,
    };
    let outcome = match (ss_dec, js_up) {
        (None, Some(sock)) => {
            let mut initial = head.initial;
            while let Some(chunk) = input.try_recv() {
                initial.push(chunk);
            }
            let initial = flatten(&initial);
            drop(io);
            pump::run(&ws, &sock, &initial, None).await?;
            return Ok(());
        }
        (Some(mut cipher), Some(sock)) if cipher.has_state() => {
            while let Some(chunk) = input.try_recv() {
                cipher.push_raw(&chunk);
            }
            let initial = flatten(&head.initial);
            let state = cipher.export_for_pump();
            drop(io);
            pump::run(&ws, &sock, &initial, state).await?;
            return Ok(());
        }
        (ss_dec, None) => {
            let ss_enc = if head.kind == 3 {
                Some(SsCipher::new())
            } else {
                None
            };
            pump(&mut io, input, upstream, head.initial, ss_dec, ss_enc).await
        }
        _ => return Err(Error::from("ss state unavailable")),
    };
    match outcome {
        Outcome::Failed(message) => {
            worker::console_error!("tunnel failed: {message}");
            Err(Error::from(message))
        }
        _ => Ok(()),
    }
}

pub async fn handle_xhttp(req: &mut Request, route: Route, colo: String) -> Result<Response> {
    let ss_none_ok = req
        .url()
        .map(|u| u.path().contains(protocol::UUID_STR))
        .unwrap_or(false);
    let body_stream = match req.inner().body() {
        Some(b) => b,
        None => return Ok(Response::empty()?.with_status(400)),
    };
    let bridge = pump::xhttp_bridge()?;
    let mut builder = ResponseBuilder::new().with_status(200);
    for (k, v) in XHTTP_HEADERS {
        builder = builder.with_header(k, v)?;
    }
    let response = builder.stream(bridge.readable);
    let reader = pump::xhttp_reader(&body_stream);
    let writable = bridge.writable;
    worker::wasm_bindgen_futures::spawn_local(async move {
        if let Err(error) = run_xhttp_js(reader, writable.clone(), route, colo, ss_none_ok).await {
            worker::console_error!("xhttp tunnel error: {error}");
            pump::xhttp_abort(&writable, "tunnel failed");
        }
    });
    Ok(response)
}

fn classify_buf(buf: &[u8], allow_ss_none: bool) -> Result<Option<SessionHead>> {
    match protocol::sniff(buf) {
        Sniff::More => Ok(None),
        Sniff::Vless(h) => Ok(Some(head_from_vless(h, buf))),
        Sniff::Trojan(h) => Ok(Some(head_from_trojan(h, buf))),
        Sniff::Other => {
            if allow_ss_none {
                match protocol::parse_socks5_addr(buf) {
                    Ok(Some(header)) => {
                        let payload = &buf[header.payload_offset.min(buf.len())..];
                        return Ok(Some(SessionHead {
                            kind: 4,
                            host: header.host,
                            port: header.port,
                            udp_dns: false,
                            response_prefix: Vec::new(),
                            initial: if payload.is_empty() {
                                Vec::new()
                            } else {
                                vec![payload.to_vec()]
                            },
                        }));
                    }
                    Ok(None) => {
                        if buf.len() >= protocol::SNIFF_LIMIT {
                            return Err(Error::from("ss none: incomplete header"));
                        }
                        return Ok(None);
                    }
                    Err(_) => {}
                }
            }
            Err(Error::from("xhttp: unsupported protocol"))
        }
    }
}

async fn run_xhttp_js(
    reader: worker::wasm_bindgen::JsValue,
    writable: worker::wasm_bindgen::JsValue,
    route: Route,
    colo: String,
    ss_none_ok: bool,
) -> Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut head = loop {
        match pump::xhttp_read(&reader).await? {
            Some(chunk) => {
                buf.extend_from_slice(&chunk);
                if let Some(head) = classify_buf(&buf, ss_none_ok)? {
                    break head;
                }
                if buf.len() >= protocol::SNIFF_LIMIT {
                    return Err(Error::from("xhttp: header too large"));
                }
            }
            None => return Err(Error::from("client closed before protocol header")),
        }
    };
    if head.kind == 3 {
        return Err(Error::from("ss xhttp not supported"));
    }
    if head.udp_dns {
        if head.port != 53 {
            return Err(Error::from("udp dns requires port 53"));
        }
        return relay_dns_xhttp_js(&reader, &writable, &head.initial).await;
    }
    let upstream = connect_target(
        &route,
        &colo,
        &head.host,
        head.port,
        &mut head.initial,
        None,
        false,
    )
    .await?;
    match upstream {
        Upstream::Sock(sock) => {
            let initial = flatten(&head.initial);
            let sock_js: JsValue = sock.raw_js();
            pump::xhttp_pump(&reader, &writable, &sock_js, &initial, &head.response_prefix).await
        }
        Upstream::Js(sock_js) => {
            let initial = flatten(&head.initial);
            pump::xhttp_pump(&reader, &writable, &sock_js, &initial, &head.response_prefix).await
        }
        other => {
            let input = QueueInput::new();
            let q = input.clone();
            let r2 = reader.clone();
            worker::wasm_bindgen_futures::spawn_local(async move {
                loop {
                    match pump::xhttp_read(&r2).await {
                        Ok(Some(c)) => {
                            if !q.push(c) {
                                break;
                            }
                        }
                        _ => {
                            q.end_with(Ok(()));
                            break;
                        }
                    }
                }
            });
            let mut io = Io::JsXhttp {
                input: input.clone(),
                writable,
            };
            if !head.response_prefix.is_empty() {
                io.send(&head.response_prefix).await?;
            }
            let outcome = pump(&mut io, input, other, head.initial, None, None).await;
            match outcome {
                Outcome::UpstreamClosed | Outcome::ClientClosed => {
                    io.finish();
                    Ok(())
                }
                Outcome::Failed(message) => Err(Error::from(message)),
            }
        }
    }
}

async fn relay_dns_xhttp_js(
    reader: &worker::wasm_bindgen::JsValue,
    writable: &worker::wasm_bindgen::JsValue,
    initial: &[Vec<u8>],
) -> Result<()> {
    let mut buf: Vec<u8> = flatten(initial);
    for frame in take_frames(&mut buf) {
        if let Some(answer) = dns_query_tcp(&frame).await {
            pump::xhttp_write(writable, &answer).await?;
        }
    }
    loop {
        match pump::xhttp_read(reader).await? {
            Some(chunk) => {
                buf.extend_from_slice(&chunk);
                for frame in take_frames(&mut buf) {
                    if let Some(answer) = dns_query_tcp(&frame).await {
                        pump::xhttp_write(writable, &answer).await?;
                    }
                }
            }
            None => {
                if !buf.is_empty() {
                    return Err(Error::from("xhttp udp dns: trailing bytes"));
                }
                pump::xhttp_close(writable).await;
                return Ok(());
            }
        }
    }
}
