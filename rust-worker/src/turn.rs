//! TURN landing: mirrors `et/nt/rt/st/at/it/ot` in worker.js.
//!
//! An Allocate / CreatePermission / ChannelBind exchange is performed on one
//! connection, then a type-11 handshake on a second connection; data is relayed
//! over the connection chosen exactly like the JS implementation.

use std::collections::HashMap;
use std::io;

use futures_util::future::join;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::spawn_local;

use crate::connect::Upstream;
use crate::fastio::{self, FastSocket};
use crate::protocol::socket_host;
use crate::tls::{handshake, io_err, TlsReader, TlsWriter};

const COOKIE: [u8; 4] = [33, 18, 164, 66];
const REQUESTED_UDP: [u8; 4] = [6, 0, 0, 0];

type Attrs = HashMap<u16, Vec<u8>>;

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

fn random_txid() -> io::Result<[u8; 12]> {
    let b = random_bytes(12)?;
    let mut out = [0u8; 12];
    out.copy_from_slice(&b);
    Ok(out)
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut buf = [0u8; 20];
    buf.copy_from_slice(&out);
    buf
}

fn md5_key(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// STUN attribute: type, length, value, padded to a 4-byte boundary.
fn stun_attr(typ: u16, data: &[u8]) -> Vec<u8> {
    let pad = (4 - data.len() % 4) % 4;
    let mut out = Vec::with_capacity(4 + data.len() + pad);
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(4 + data.len() + pad, 0);
    out
}

fn stun_msg(typ: u16, txid: &[u8; 12], attrs: &[Vec<u8>], key: Option<&[u8; 16]>) -> Vec<u8> {
    let body: usize = attrs.iter().map(|a| a.len()).sum();
    let total = body + if key.is_some() { 24 } else { 0 };
    let mut msg = Vec::with_capacity(20 + total);
    msg.extend_from_slice(&typ.to_be_bytes());
    msg.extend_from_slice(&(total as u16).to_be_bytes());
    msg.extend_from_slice(&COOKIE);
    msg.extend_from_slice(txid);
    for a in attrs {
        msg.extend_from_slice(a);
    }
    if let Some(k) = key {
        let mac = hmac_sha1(k, &msg);
        msg.extend_from_slice(&stun_attr(8, &mac));
    }
    msg
}

fn xor_peer_attr(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut data = [0u8; 8];
    data[1] = 1;
    data[2..4].copy_from_slice(&(0x2112u16 ^ port).to_be_bytes());
    data[4] = ip[0] ^ COOKIE[0];
    data[5] = ip[1] ^ COOKIE[1];
    data[6] = ip[2] ^ COOKIE[2];
    data[7] = ip[3] ^ COOKIE[3];
    stun_attr(18, &data)
}

fn parse_stun(buf: &[u8]) -> Option<(u16, Attrs, usize)> {
    if buf.len() < 20 || buf[4..8] != COOKIE {
        return None;
    }
    let mlen = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let total = 20 + mlen;
    if buf.len() < total {
        return None;
    }
    let mut attrs = HashMap::new();
    let mut s = 20usize;
    while s + 4 <= total {
        let typ = u16::from_be_bytes([buf[s], buf[s + 1]]);
        let alen = usize::from(u16::from_be_bytes([buf[s + 2], buf[s + 3]]));
        if s + 4 + alen > total {
            break;
        }
        attrs.insert(typ, buf[s + 4..s + 4 + alen].to_vec());
        let pad = (4 - alen % 4) % 4;
        s += 4 + alen + pad;
    }
    let typ = u16::from_be_bytes([buf[0], buf[1]]);
    Some((typ, attrs, total))
}

fn error_code(attrs: &Attrs) -> Option<u32> {
    let data = attrs.get(&9)?;
    if data.len() < 4 {
        return None;
    }
    Some(100 * u32::from(7 & data[2]) + u32::from(data[3]))
}

enum Conn {
    Raw {
        r: ReadHalf<FastSocket>,
        w: WriteHalf<FastSocket>,
    },
    Tls {
        r: TlsReader<ReadHalf<FastSocket>>,
        w: TlsWriter<WriteHalf<FastSocket>>,
    },
}

impl Conn {
    async fn read_chunk(&mut self, tmp: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Raw { r, .. } => r.read(tmp).await,
            Conn::Tls { r, .. } => r.read_plain(tmp).await,
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Conn::Raw { w, .. } => {
                w.write_all(data).await?;
                w.flush().await
            }
            Conn::Tls { w, .. } => w.write_plain(data).await,
        }
    }

    async fn close(self) {
        match self {
            Conn::Raw { r, w } => {
                let mut s = r.unsplit(w);
                let _ = s.close().await;
            }
            Conn::Tls { r, w } => {
                let mut s = r.into_inner().unsplit(w.into_inner());
                let _ = s.close().await;
            }
        }
    }

    async fn stun_read(&mut self, leftover: &mut Vec<u8>) -> io::Result<(u16, Attrs)> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((typ, attrs, consumed)) = parse_stun(leftover) {
                leftover.drain(..consumed);
                return Ok((typ, attrs));
            }
            let n = self.read_chunk(&mut tmp).await?;
            if n == 0 {
                return Err(io_err("turn connection closed"));
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
    }
}

async fn open(host: &str, port: u16, tls: bool, isc: bool) -> io::Result<Conn> {
    let target = socket_host(host);
    if isc {
        // Built-in TLS over a plain TCP socket.
        let mut sock = fastio::connect(&target, port, false).await?;
        let keys = match handshake(&mut sock, host).await {
            Ok(k) => k,
            Err(e) => {
                let _ = sock.close().await;
                return Err(e);
            }
        };
        let (r, w) = tokio::io::split(sock);
        Ok(Conn::Tls {
            r: TlsReader::new(r, keys.read),
            w: TlsWriter::new(w, keys.write),
        })
    } else {
        let sock = fastio::connect(&target, port, tls).await?;
        let (r, w) = tokio::io::split(sock);
        Ok(Conn::Raw { r, w })
    }
}

struct Spec<'a> {
    host: &'a str,
    port: u16,
    user: &'a str,
    pass: &'a str,
    tls: bool,
    isc: bool,
}

struct Bind {
    key: Option<[u8; 16]>,
    auth: Vec<Vec<u8>>,
    attr42: Vec<u8>,
}

async fn allocate(conn: &mut Conn, peer_ip: [u8; 4], peer_port: u16, spec: &Spec<'_>) -> io::Result<Bind> {
    let leftover = &mut Vec::new();
    let peer = xor_peer_attr(peer_ip, peer_port);
    let txid = random_txid()?;
    let allocate_first = stun_msg(3, &txid, &[stun_attr(25, &REQUESTED_UDP)], None);
    conn.write_all(&allocate_first).await?;
    let (mut typ, mut attrs) = conn.stun_read(leftover).await?;
    let mut key: Option<[u8; 16]> = None;
    let mut auth: Vec<Vec<u8>> = Vec::new();
    if typ == 275 && !spec.user.is_empty() && error_code(&attrs) == Some(401) {
        let realm_raw = attrs.get(&20).cloned().unwrap_or_default();
        let nonce = attrs.get(&21).cloned().unwrap_or_default();
        let realm = String::from_utf8_lossy(&realm_raw).into_owned();
        let k = md5_key(format!("{}:{}:{}", spec.user, realm, spec.pass).as_bytes());
        auth = vec![
            stun_attr(6, spec.user.as_bytes()),
            stun_attr(20, realm.as_bytes()),
            stun_attr(21, &nonce),
        ];
        let mut alloc_attrs = vec![stun_attr(25, &REQUESTED_UDP)];
        alloc_attrs.extend(auth.iter().cloned());
        let alloc = stun_msg(3, &random_txid()?, &alloc_attrs, Some(&k));
        let mut create_attrs = vec![peer.clone()];
        create_attrs.extend(auth.iter().cloned());
        let create = stun_msg(8, &random_txid()?, &create_attrs, Some(&k));
        let mut chan_attrs = vec![peer.clone()];
        chan_attrs.extend(auth.iter().cloned());
        let chan = stun_msg(10, &random_txid()?, &chan_attrs, Some(&k));
        let mut out = alloc;
        out.extend_from_slice(&create);
        out.extend_from_slice(&chan);
        conn.write_all(&out).await?;
        key = Some(k);
        let (t2, a2) = conn.stun_read(leftover).await?;
        typ = t2;
        attrs = a2;
    } else if typ == 259 {
        let create = stun_msg(8, &random_txid()?, &[peer.clone()], None);
        let chan = stun_msg(10, &random_txid()?, &[peer.clone()], None);
        let mut out = create;
        out.extend_from_slice(&chan);
        conn.write_all(&out).await?;
    }
    let _ = attrs;
    if typ != 259 {
        return Err(io_err("turn allocate rejected"));
    }
    let (t1, _) = conn.stun_read(leftover).await?;
    if t1 != 264 {
        return Err(io_err("turn create permission rejected"));
    }
    let (t2, a2) = conn.stun_read(leftover).await?;
    if t2 != 266 {
        return Err(io_err("turn channel bind rejected"));
    }
    let attr42 = a2
        .get(&42)
        .cloned()
        .ok_or_else(|| io_err("turn channel bind response missing token"))?;
    Ok(Bind {
        key,
        auth,
        attr42,
    })
}

/// `ot(t, e, n)` in worker.js: `target_ip` is the already resolved IPv4 of the
/// target host and `target_port` its port.
pub async fn connect(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    tls: bool,
    isc: bool,
    target_ip: [u8; 4],
    target_port: u16,
) -> io::Result<Upstream> {
    let spec = Spec {
        host,
        port,
        user,
        pass,
        tls,
        isc,
    };
    let mut conn1 = open(host, port, tls, isc).await?;
    let bind = match allocate(&mut conn1, target_ip, target_port, &spec).await {
        Ok(b) => b,
        Err(e) => {
            conn1.close().await;
            return Err(e);
        }
    };

    let mut conn2 = match open(host, port, tls, isc).await {
        Ok(c) => c,
        Err(e) => {
            conn1.close().await;
            return Err(e);
        }
    };
    let mut attrs = vec![stun_attr(42, &bind.attr42)];
    attrs.extend(bind.auth.iter().cloned());
    let req = stun_msg(11, &random_txid()?, &attrs, bind.key.as_ref());
    if let Err(e) = conn2.write_all(&req).await {
        conn1.close().await;
        conn2.close().await;
        return Err(e);
    }
    let mut leftover2 = Vec::new();
    let (t, _) = match conn2.stun_read(&mut leftover2).await {
        Ok(v) => v,
        Err(e) => {
            conn1.close().await;
            conn2.close().await;
            return Err(e);
        }
    };
    if t != 267 {
        conn1.close().await;
        conn2.close().await;
        return Err(io_err("turn session handshake rejected"));
    }

    // worker.js `ot` always uses the second connection (`s = g.s`, the one that
    // sent ConnectionBind) for data; conn1 stays open as the control channel.
    let (data, keep, data_leftover) = (conn2, Some(conn1), leftover2);

    let (client, pump) = tokio::io::duplex(128 * 1024);
    spawn_local(async move {
        pump_conn(data, keep, pump, data_leftover).await;
    });
    Ok(Upstream::Pipe(client))
}

async fn pump_conn(conn: Conn, keep: Option<Conn>, pump: DuplexStream, leftover: Vec<u8>) {
    match conn {
        Conn::Raw { mut r, mut w } => {
            pump_raw(&mut r, &mut w, pump, leftover).await;
            let mut sock = r.unsplit(w);
            let _ = sock.close().await;
        }
        Conn::Tls { mut r, mut w } => {
            pump_tls(&mut r, &mut w, pump, leftover).await;
            let mut sock = r.into_inner().unsplit(w.into_inner());
            let _ = sock.close().await;
        }
    }
    if let Some(k) = keep {
        k.close().await;
    }
}

async fn pump_raw(
    r: &mut ReadHalf<FastSocket>,
    w: &mut WriteHalf<FastSocket>,
    pump: DuplexStream,
    leftover: Vec<u8>,
) {
    let (mut pr, mut pw) = tokio::io::split(pump);
    if !leftover.is_empty() && pw.write_all(&leftover).await.is_err() {
        let _ = pw.shutdown().await;
    }
    {
        let mut buf = vec![0u8; 32768];
        let to_client = async {
            loop {
                let n = match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if pw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = pw.shutdown().await;
        };
        let mut buf2 = vec![0u8; 32768];
        let from_client = async {
            loop {
                let n = match pr.read(&mut buf2).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if w.write_all(&buf2[..n]).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
            let _ = w.shutdown().await;
        };
        futures_util::pin_mut!(to_client, from_client);
        join(to_client, from_client).await;
    }
}

async fn pump_tls(
    r: &mut TlsReader<ReadHalf<FastSocket>>,
    w: &mut TlsWriter<WriteHalf<FastSocket>>,
    pump: DuplexStream,
    leftover: Vec<u8>,
) {
    let (mut pr, mut pw) = tokio::io::split(pump);
    if !leftover.is_empty() && pw.write_all(&leftover).await.is_err() {
        let _ = pw.shutdown().await;
    }
    {
        let mut buf = vec![0u8; 32768];
        let to_client = async {
            loop {
                let n = match r.read_plain(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if pw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = pw.shutdown().await;
        };
        let mut buf2 = vec![0u8; 32768];
        let from_client = async {
            loop {
                let n = match pr.read(&mut buf2).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if w.write_plain(&buf2[..n]).await.is_err() {
                    break;
                }
            }
            let _ = w.shutdown().await;
        };
        futures_util::pin_mut!(to_client, from_client);
        join(to_client, from_client).await;
    }
}
