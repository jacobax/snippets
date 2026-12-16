//! SSTP landing: mirrors `Z` + `tt` in worker.js.
//!
//! A TLS (`secureTransport: on`) connection is made to the SSTP server, the
//! SSTP_DUPLEX_POST handshake is performed, PPP brings up IPCP, and then a
//! hand-built TCP-over-IP stream (SYN, data, ACK, FIN) is spoken over the PPP
//! link to reach the target.

use std::cell::Cell;
use std::io;
use std::rc::Rc;

use futures_util::future::{select, Either};
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::spawn_local;
use worker::Delay;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

use crate::connect::Upstream;
use crate::fastio::{self, FastSocket};
use crate::tls::io_err;

const MAX_FRAME_DATA: usize = 1400;

fn random_bytes(len: usize) -> io::Result<Vec<u8>> {
    let global = worker::js_sys::global();
    let crypto = worker::js_sys::Reflect::get(&global, &JsValue::from_str("crypto"))
        .map_err(|e| io_err(&format!("{e:?}")))?;
    let fun = worker::js_sys::Reflect::get(&crypto, &JsValue::from_str("getRandomValues"))
        .map_err(|e| io_err(&format!("{e:?}")))?;
    let fun: worker::js_sys::Function = fun.dyn_into().map_err(|_| io_err("no getRandomValues"))?;
    let arr = Uint8Array::new_with_length(len as u32);
    fun.call1(&crypto, &arr).map_err(|e| io_err(&format!("{e:?}")))?;
    Ok(arr.to_vec())
}

fn random_u32() -> io::Result<u32> {
    let b = random_bytes(4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn random_u16() -> io::Result<u16> {
    let b = random_bytes(2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn random_uuid() -> io::Result<String> {
    let mut b = random_bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

fn u16_at(t: &[u8], i: usize) -> usize {
    (usize::from(t[i]) << 8) | usize::from(t[i + 1])
}

fn v_checksum(t: &[u8], start: usize, n: usize) -> u16 {
    let mut sum: u32 = 0;
    let mut i = start;
    let end = start + n;
    while i + 1 < end {
        sum += u32::from(u16_at(t, i) as u16);
        i += 2;
    }
    if n % 2 == 1 {
        sum += u32::from(t[end - 1]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!sum as u16) & 0xffff
}

struct BufState {
    buf: Vec<u8>,
    pos: usize,
}

impl BufState {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn avail(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn need(&mut self, r: &mut ReadHalf<FastSocket>, n: usize) -> io::Result<()> {
        while self.avail() < n {
            self.compact();
            let mut tmp = [0u8; 16384];
            let got = r.read(&mut tmp).await?;
            if got == 0 {
                return Err(io_err("sstp eof"));
            }
            self.buf.extend_from_slice(&tmp[..got]);
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        out
    }

    async fn read_line(&mut self, r: &mut ReadHalf<FastSocket>) -> io::Result<String> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let mut line = self.buf[self.pos..self.pos + idx].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos += idx + 1;
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            self.need(r, self.avail() + 1).await?;
        }
    }
}

struct Pkt {
    ctrl: bool,
    body: Vec<u8>,
}

/// Read one SSTP packet. Cancellation-safe: nothing is consumed from `bs`
/// until the whole packet is buffered, so a `select!` that drops this future
/// (client data arriving mid-packet) can simply be re-polled later.
async fn read_pkt_inner(r: &mut ReadHalf<FastSocket>, bs: &mut BufState) -> io::Result<Pkt> {
    bs.need(r, 4).await?;
    let plen = {
        let hdr = &bs.buf[bs.pos..bs.pos + 4];
        usize::from(u16::from_be_bytes([hdr[2], hdr[3]]) & 0x0fff).max(4)
    };
    let ctrl = (bs.buf[bs.pos + 1] & 1) == 1;
    bs.need(r, plen).await?;
    let _hdr = bs.take(4);
    let body = bs.take(plen - 4);
    Ok(Pkt { ctrl, body })
}

async fn read_pkt_raw(
    r: &mut ReadHalf<FastSocket>,
    bs: &mut BufState,
    timeout_ms: Option<u64>,
) -> io::Result<Pkt> {
    match timeout_ms {
        None => read_pkt_inner(r, bs).await,
        Some(ms) => {
            let fut = read_pkt_inner(r, bs);
            futures_util::pin_mut!(fut);
            let timer = Delay::from(std::time::Duration::from_millis(ms));
            futures_util::pin_mut!(timer);
            match select(fut, timer).await {
                Either::Left((res, _)) => res,
                Either::Right((_, _)) => Err(io_err("sstp read timeout")),
            }
        }
    }
}

struct Ppp<'a> {
    proto: u16,
    code: u8,
    payload: &'a [u8],
    raw: &'a [u8],
    ip: &'a [u8],
}

fn parse_ppp(t: &[u8]) -> Option<Ppp<'_>> {
    let e = if t.len() >= 2 && t[0] == 0xff && t[1] == 3 { 2 } else { 0 };
    if t.len() < e + 4 {
        return None;
    }
    let proto = u16_at(t, e) as u16;
    if proto == 0x0021 {
        return Some(Ppp {
            proto,
            code: 0,
            payload: &[],
            raw: &t[e..],
            ip: &t[e + 2..],
        });
    }
    if t.len() >= e + 6 {
        Some(Ppp {
            proto,
            code: t[e + 2],
            payload: &t[e + 6..],
            raw: &t[e..],
            ip: &[],
        })
    } else {
        None
    }
}

fn parse_opts(t: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut n = 0usize;
    while n + 2 <= t.len() {
        let typ = t[n];
        let len = usize::from(t[n + 1]);
        if len < 2 || n + len > t.len() {
            break;
        }
        out.push((typ, t[n + 2..n + len].to_vec()));
        n += len;
    }
    out
}

fn ppp_packet(proto: u16, code: u8, id: u8, opts: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let s: usize = opts.iter().map(|(_, d)| 2 + d.len()).sum();
    let mut a = vec![0u8; 6 + s];
    a[0..2].copy_from_slice(&proto.to_be_bytes());
    a[2] = code;
    a[3] = id;
    a[4..6].copy_from_slice(&((4 + s) as u16).to_be_bytes());
    let mut t = 6usize;
    for (typ, data) in opts {
        a[t] = *typ;
        a[t + 1] = (2 + data.len()) as u8;
        a[t + 2..t + 2 + data.len()].copy_from_slice(data);
        t += 2 + data.len();
    }
    a
}

/// Data frame: 4-byte SSTP data header + 0xFF 0x03 + PPP payload.
fn data_frame(ppp: &[u8]) -> Vec<u8> {
    let e = 6 + ppp.len();
    let mut n = vec![0u8; e];
    n[0] = 16;
    n[1] = 0;
    n[2] = (((e >> 8) & 0x0f) | 0x80) as u8;
    n[3] = (e & 0xff) as u8;
    n[4] = 255;
    n[5] = 3;
    n[6..].copy_from_slice(ppp);
    n
}

fn call_connect(id: u8) -> Vec<u8> {
    // Message type 1 (Call Connect Request) with one attribute {id: 1, data: u16(1)}.
    let data = [0u8, 1u8];
    let n = 4 + data.len();
    let mut r = vec![0u8; 8 + n];
    r[0] = 16;
    r[1] = 1;
    r[2..4].copy_from_slice(&(((8 + n) as u16) | 0x8000).to_be_bytes());
    r[4..6].copy_from_slice(&1u16.to_be_bytes());
    r[6..8].copy_from_slice(&1u16.to_be_bytes());
    r[9] = id;
    r[10..12].copy_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    r[12..12 + data.len()].copy_from_slice(&data);
    r
}

fn pap_packet(id: u8, user: &str, pass: &str) -> Vec<u8> {
    let u = user.as_bytes();
    let p = pass.as_bytes();
    let o = 6 + u.len() + p.len();
    let mut c = vec![0u8; 2 + o];
    c[0..2].copy_from_slice(&0xc023u16.to_be_bytes());
    c[2] = 1;
    c[3] = id;
    c[4..6].copy_from_slice(&(o as u16).to_be_bytes());
    c[6] = u.len() as u8;
    c[7..7 + u.len()].copy_from_slice(u);
    c[7 + u.len()] = p.len() as u8;
    c[8 + u.len()..8 + u.len() + p.len()].copy_from_slice(p);
    c
}

struct Tun {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: Cell<u32>,
    ack: Cell<u32>,
}

impl Tun {
    fn frame(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        let n = payload.len();
        let a = 20 + n; // TCP segment length
        let i = 20 + a; // IP payload length
        let u = 8 + i;
        let mut w = vec![0u8; u];
        w[0..8].copy_from_slice(&[
            16,
            0,
            (((u >> 8) & 0x0f) | 0x80) as u8,
            (u & 0xff) as u8,
            255,
            3,
            0,
            33,
        ]);
        // IPv4 header at 8..28
        w[8] = 0x45;
        w[9] = 0;
        w[10..12].copy_from_slice(&(i as u16).to_be_bytes());
        let ip_id = random_u16().unwrap_or(0);
        w[12..14].copy_from_slice(&ip_id.to_be_bytes());
        w[14..16].copy_from_slice(&0x4000u16.to_be_bytes());
        w[16] = 64;
        w[17] = 6;
        w[20..24].copy_from_slice(&self.src_ip);
        w[24..28].copy_from_slice(&self.dst_ip);
        let ip_cksum = v_checksum(&w, 8, 20);
        w[18..20].copy_from_slice(&ip_cksum.to_be_bytes());
        // TCP header at 28..48
        w[28..30].copy_from_slice(&self.src_port.to_be_bytes());
        w[30..32].copy_from_slice(&self.dst_port.to_be_bytes());
        w[32..36].copy_from_slice(&self.seq.get().to_be_bytes());
        w[36..40].copy_from_slice(&self.ack.get().to_be_bytes());
        w[40] = 80;
        w[41] = flags;
        w[42..44].copy_from_slice(&65535u16.to_be_bytes());
        if n > 0 {
            w[48..48 + n].copy_from_slice(payload);
        }
        // pseudo header + TCP segment checksum
        let mut l = vec![0u8; 12 + a];
        l[0..4].copy_from_slice(&self.src_ip);
        l[4..8].copy_from_slice(&self.dst_ip);
        l[8] = 0;
        l[9] = 6;
        l[10..12].copy_from_slice(&(a as u16).to_be_bytes());
        l[12..12 + a].copy_from_slice(&w[28..28 + a]);
        let tcp_cksum = v_checksum(&l, 0, 12 + a);
        w[44..46].copy_from_slice(&tcp_cksum.to_be_bytes());
        w
    }

    /// Build PSH+ACK frames for `data` (<=1400 per frame) and advance `seq`.
    fn data_frames(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 48 * (data.len() / MAX_FRAME_DATA + 1));
        for chunk in data.chunks(MAX_FRAME_DATA) {
            let f = self.frame(24, chunk);
            out.extend_from_slice(&f);
            let s = self.seq.get().wrapping_add(chunk.len() as u32);
            self.seq.set(s);
        }
        out
    }

    fn match_ip(&self, ip: &[u8]) -> Option<(u8, u32, usize)> {
        if ip.len() < 40 || ip[9] != 6 {
            return None;
        }
        let e = 4 * usize::from(ip[0] & 0x0f);
        if e + 20 > ip.len() {
            return None;
        }
        if u16_at(ip, e) as u16 != self.dst_port || u16_at(ip, e + 2) as u16 != self.src_port {
            return None;
        }
        let flags = ip[e + 13];
        let seq = u32::from_be_bytes([ip[e + 4], ip[e + 5], ip[e + 6], ip[e + 7]]);
        let off = e + 4 * usize::from((ip[e + 12] >> 4) & 0x0f);
        Some((flags, seq, off))
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0;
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

struct Session {
    r: ReadHalf<FastSocket>,
    w: WriteHalf<FastSocket>,
    bs: BufState,
}

impl Session {
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.w.write_all(data).await?;
        self.w.flush().await
    }

    async fn establish(&mut self, host: &str, user: &str, pass: &str) -> io::Result<String> {
        let req = format!(
            "SSTP_DUPLEX_POST /sra_{{BA195980-CD49-458b-9E23-C84EE0ADCD75}}/ HTTP/1.1\r\nHost: {host}\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: {{{}}}\r\n\r\n",
            random_uuid()?
        );
        let mut first = req.into_bytes();
        first.extend_from_slice(&call_connect(1));
        let lcp = ppp_packet(0xc021, 1, 1, &[(1, vec![0x05, 0xdc])]);
        first.extend_from_slice(&data_frame(&lcp));
        self.write(&first).await?;

        let mut id: u8 = 2;
        let status = self.bs.read_line(&mut self.r).await?;
        loop {
            let line = self.bs.read_line(&mut self.r).await?;
            if line.is_empty() {
                break;
            }
        }
        if !status.contains("200") {
            return Err(io_err("sstp handshake rejected"));
        }

        let mut lcp_acked = false;
        let mut pap_sent = false;
        let mut my_ip: Option<String> = None;
        let mut done = false;
        for _ in 0..25 {
            if done {
                break;
            }
            let pkt = read_pkt_raw(&mut self.r, &mut self.bs, Some(10_000)).await?;
            if pkt.ctrl {
                continue;
            }
            let Some(ppp) = parse_ppp(&pkt.body) else {
                continue;
            };
            match ppp.proto {
                0xc021 => match ppp.code {
                    1 => {
                        let mut t = ppp.raw.to_vec();
                        t[2] = 2;
                        let mut out = data_frame(&t);
                        if lcp_acked && !pap_sent {
                            let pap = pap_packet(id, user, pass);
                            id = id.wrapping_add(1);
                            out.extend_from_slice(&data_frame(&pap));
                        }
                        if lcp_acked {
                            pap_sent = true;
                        }
                        self.write(&out).await?;
                    }
                    2 => {
                        lcp_acked = true;
                        if !pap_sent {
                            let pap = pap_packet(id, user, pass);
                            id = id.wrapping_add(1);
                            self.write(&data_frame(&pap)).await?;
                            pap_sent = true;
                        }
                    }
                    _ => {}
                },
                0xc023 => {
                    if ppp.code == 2 {
                        let ipcp = ppp_packet(0x8021, 1, id, &[(3, vec![0, 0, 0, 0])]);
                        id = id.wrapping_add(1);
                        self.write(&data_frame(&ipcp)).await?;
                    }
                }
                0x8021 => match ppp.code {
                    1 => {
                        let mut t = ppp.raw.to_vec();
                        t[2] = 2;
                        self.write(&data_frame(&t)).await?;
                    }
                    3 => {
                        let opts = parse_opts(ppp.payload);
                        if let Some((_, data)) = opts.iter().find(|(typ, _)| *typ == 3) {
                            if data.len() == 4 {
                                my_ip = Some(format!("{}.{}.{}.{}", data[0], data[1], data[2], data[3]));
                                let req = ppp_packet(0x8021, 1, id, &[(3, data.clone())]);
                                id = id.wrapping_add(1);
                                self.write(&data_frame(&req)).await?;
                            }
                        }
                    }
                    2 => {
                        let opts = parse_opts(ppp.payload);
                        if let Some((_, data)) = opts.iter().find(|(typ, _)| *typ == 3) {
                            if data.len() == 4 {
                                my_ip = Some(format!("{}.{}.{}.{}", data[0], data[1], data[2], data[3]));
                                done = true;
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        my_ip.ok_or_else(|| io_err("sstp ipcp negotiation failed"))
    }
}

/// Connect to the SSTP server, bring up the PPP session and SYN to the target.
/// Returns a bidirectional pipe looking like a live TCP connection.
pub async fn connect(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<Upstream> {
    let target_ip_str = crate::dns::resolve_a(target_host)
        .await
        .map_err(|_| io_err("sstp target resolution failed"))?;
    let dst_ip = parse_ipv4(&target_ip_str).ok_or_else(|| io_err("bad target ip"))?;

    let sock = fastio::connect(&crate::protocol::socket_host(host), port, true).await?;
    let (r, w) = tokio::io::split(sock);
    let mut session = Session {
        r,
        w,
        bs: BufState::new(),
    };
    let local_ip = session.establish(host, user, pass).await?;
    let src_ip = parse_ipv4(&local_ip).ok_or_else(|| io_err("bad local ip"))?;
    let Session {
        r: mut r,
        w: mut w,
        bs: mut bs,
    } = session;

    let tun = Rc::new(Tun {
        src_ip,
        dst_ip,
        src_port: 10_000 + (random_u16()? % 50_000),
        dst_port: target_port,
        seq: Cell::new(random_u32()?),
        ack: Cell::new(0),
    });

    // --- TCP handshake: SYN, expect SYN+ACK, send ACK ---
    let syn = tun.frame(2, &[]);
    tun.seq.set(tun.seq.get().wrapping_add(1));
    w.write_all(&syn).await?;
    w.flush().await?;
    let mut established = false;
    for _ in 0..30 {
        let pkt = read_pkt_raw(&mut r, &mut bs, Some(10_000)).await?;
        if pkt.ctrl {
            continue;
        }
        let Some(ppp) = parse_ppp(&pkt.body) else {
            continue;
        };
        if ppp.proto != 0x21 {
            continue;
        }
        if let Some((flags, seq, _off)) = tun.match_ip(ppp.ip) {
            if flags & 0x12 == 0x12 {
                tun.ack.set(seq.wrapping_add(1));
                let ack = tun.frame(16, &[]);
                w.write_all(&ack).await?;
                w.flush().await?;
                established = true;
                break;
            }
        }
    }
    if !established {
        let mut sock = r.unsplit(w);
        let _ = sock.close().await;
        return Err(io_err("sstp tcp handshake failed"));
    }

    let (client, pump) = tokio::io::duplex(128 * 1024);
    spawn_local(async move {
        pump_loop(r, w, bs, tun, pump).await;
    });
    Ok(Upstream::Pipe(client))
}

enum Step {
    Pkt(io::Result<Pkt>),
    Client(io::Result<usize>),
}

async fn pump_loop(
    mut r: ReadHalf<FastSocket>,
    mut w: WriteHalf<FastSocket>,
    mut bs: BufState,
    tun: Rc<Tun>,
    pump: DuplexStream,
) {
    let (mut pr, mut pw) = tokio::io::split(pump);
    let mut buf = vec![0u8; 32768];
    let mut client_eof = false;
    let mut pending_data = 0usize;
    loop {
        if client_eof {
            // Only waiting for the server side (FIN or more data).
            match read_pkt_raw(&mut r, &mut bs, None).await {
                Ok(pkt) => {
                    if process_server_pkt(&pkt, &tun, &mut pw, &mut bs, &mut pending_data, &mut w).await
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
            continue;
        }
        let step = {
            let sfut = read_pkt_raw(&mut r, &mut bs, None);
            futures_util::pin_mut!(sfut);
            let cfut = pr.read(&mut buf);
            futures_util::pin_mut!(cfut);
            match select(sfut, cfut).await {
                Either::Left((res, _)) => Step::Pkt(res),
                Either::Right((res, _)) => Step::Client(res),
            }
        };
        match step {
            Step::Pkt(Ok(pkt)) => {
                if process_server_pkt(&pkt, &tun, &mut pw, &mut bs, &mut pending_data, &mut w)
                    .await
                {
                    break;
                }
            }
            Step::Pkt(Err(_)) => {
                let _ = pw.shutdown().await;
                break;
            }
            Step::Client(Ok(0)) => {
                client_eof = true;
                let fin = tun.frame(17, &[]);
                if w.write_all(&fin).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
            Step::Client(Ok(n)) => {
                let frames = tun.data_frames(&buf[..n]);
                if w.write_all(&frames).await.is_err() {
                    let _ = pw.shutdown().await;
                    break;
                }
                if w.flush().await.is_err() {
                    let _ = pw.shutdown().await;
                    break;
                }
            }
            Step::Client(Err(_)) => break,
        }
    }
    drop(pr);
    let _ = pw.shutdown().await;
    let mut sock = r.unsplit(w);
    let _ = sock.close().await;
}

/// Handle one packet from the SSTP server. Returns true when the remote side
/// sent FIN (session finished).
async fn process_server_pkt(
    pkt: &Pkt,
    tun: &Tun,
    pw: &mut WriteHalf<DuplexStream>,
    bs: &mut BufState,
    pending_data: &mut usize,
    w: &mut WriteHalf<FastSocket>,
) -> bool {
    if pkt.ctrl {
        return false;
    }
    let Some(ppp) = parse_ppp(&pkt.body) else {
        return false;
    };
    if ppp.proto != 0x21 {
        return false;
    }
    let Some((flags, seq, off)) = tun.match_ip(ppp.ip) else {
        return false;
    };
    if off < ppp.ip.len() {
        let payload = &ppp.ip[off..];
        if !payload.is_empty() {
            tun.ack.set(seq.wrapping_add(payload.len() as u32));
            if pw.write_all(payload).await.is_err() {
                return true;
            }
            *pending_data += payload.len();
        }
    }
    if flags & 1 == 1 {
        if *pending_data > 0 {
            let ack = tun.frame(16, &[]);
            let _ = w.write_all(&ack).await;
        }
        tun.ack.set(tun.ack.get().wrapping_add(1));
        let fin = tun.frame(17, &[]);
        let _ = w.write_all(&fin).await;
        let _ = w.flush().await;
        let _ = pw.shutdown().await;
        return true;
    }
    if *pending_data > 0 && (bs.avail() < 4 || *pending_data >= 32768) {
        let ack = tun.frame(16, &[]);
        if w.write_all(&ack).await.is_err() {
            return true;
        }
        let _ = w.flush().await;
        *pending_data = 0;
    }
    false
}
