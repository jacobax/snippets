use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use worker::wasm_bindgen_futures::spawn_local;

use crate::fastio::{self, FastSocket};
use crate::protocol::{is_ipv4, socket_host};
use crate::tls::{handshake, io_err, TlsReader, TlsWriter};

pub enum Upstream {
    Sock(FastSocket),
    Pipe(DuplexStream),
}

impl AsyncRead for Upstream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Upstream::Sock(s) => Pin::new(s).poll_read(cx, buf),
            Upstream::Pipe(p) => Pin::new(p).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Upstream::Sock(s) => Pin::new(s).poll_write(cx, buf),
            Upstream::Pipe(p) => Pin::new(p).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Upstream::Sock(s) => Pin::new(s).poll_flush(cx),
            Upstream::Pipe(p) => Pin::new(p).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Upstream::Sock(s) => Pin::new(s).poll_shutdown(cx),
            Upstream::Pipe(p) => Pin::new(p).poll_shutdown(cx),
        }
    }
}

pub async fn close_upstream(upstream: Upstream) {
    match upstream {
        Upstream::Sock(mut s) => {
            let _ = s.close().await;
        }
        Upstream::Pipe(p) => {
            drop(p);
        }
    }
}

pub async fn connect_tcp(host: &str, port: u16, secure: bool) -> io::Result<FastSocket> {
    fastio::connect(&socket_host(host), port, secure).await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn http_status_ok(buf: &[u8]) -> bool {
    buf.len() > 9 && buf[9] == b'2'
}

async fn read_connect_response_plain(sock: &mut FastSocket) -> io::Result<(Vec<u8>, bool)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            return Ok((buf[pos + 4..].to_vec(), http_status_ok(&buf)));
        }
        if buf.len() > 8192 {
            return Err(io_err("proxy response header too large"));
        }
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Err(io_err("proxy closed before response"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_connect_response_tls<R: AsyncRead + Unpin>(
    reader: &mut TlsReader<R>,
) -> io::Result<(Vec<u8>, bool)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            return Ok((buf[pos + 4..].to_vec(), http_status_ok(&buf)));
        }
        if buf.len() > 8192 {
            return Err(io_err("proxy response header too large"));
        }
        let n = reader.read_plain(&mut tmp).await?;
        if n == 0 {
            return Err(io_err("proxy closed before response"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Pumps a plain socket behind a duplex pipe (used when the proxy response and
/// the first bytes of the tunnel arrive in the same read). The pipe supports
/// half-close: when the client side ends, only the socket's write half is shut
/// down so the download direction keeps flowing.
fn pipe_plain(sock: FastSocket, leftover: Vec<u8>) -> Upstream {
    let (client, pump) = tokio::io::duplex(128 * 1024);
    spawn_local(async move {
        let (mut sr, mut sw) = tokio::io::split(sock);
        let (mut pr, mut pw) = tokio::io::split(pump);
        if !leftover.is_empty() && pw.write_all(&leftover).await.is_err() {
            let _ = pw.shutdown().await;
        }
        {
            let mut buf = vec![0u8; 32768];
            let to_client = async {
                loop {
                    let n = match sr.read(&mut buf).await {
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
                    if sw.write_all(&buf2[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = sw.shutdown().await;
            };
            futures_util::pin_mut!(to_client, from_client);
            futures_util::future::join(to_client, from_client).await;
        }
        let mut sock = sr.unsplit(sw);
        let _ = sock.close().await;
    });
    Upstream::Pipe(client)
}

fn tls_pipe(
    mut reader: TlsReader<tokio::io::ReadHalf<FastSocket>>,
    mut writer: TlsWriter<tokio::io::WriteHalf<FastSocket>>,
    leftover: Vec<u8>,
) -> Upstream {
    reader.prepend(&leftover);
    let (client, pump) = tokio::io::duplex(128 * 1024);
    spawn_local(async move {
        {
            let (mut pr, mut pw) = tokio::io::split(pump);
            let to_client = async {
                let mut buf = vec![0u8; 32768];
                loop {
                    let n = match reader.read_plain(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if pw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = pw.shutdown().await;
            };
            let from_client = async {
                let mut buf = vec![0u8; 32768];
                loop {
                    let n = match pr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if writer.write_plain(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            };
            futures_util::pin_mut!(to_client, from_client);
            futures_util::future::join(to_client, from_client).await;
        }
        let mut sock = reader.into_inner().unsplit(writer.into_inner());
        let _ = sock.close().await;
    });
    Upstream::Pipe(client)
}

pub async fn connect_socks5(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<FastSocket> {
    let mut sock = connect_tcp(host, port, false).await?;
    let res = socks5_handshake(&mut sock, user, pass, target_host, target_port).await;
    match res {
        Ok(()) => Ok(sock),
        Err(e) => {
            let _ = sock.close().await;
            Err(e)
        }
    }
}

async fn socks5_handshake(
    sock: &mut FastSocket,
    user: &str,
    pass: &str,
    target_host: &str,
    target_port: u16,
) -> io::Result<()> {
    let has_auth = !user.is_empty() || !pass.is_empty();
    let greeting: Vec<u8> = if has_auth {
        vec![5, 2, 0, 2]
    } else {
        vec![5, 1, 0]
    };
    sock.write_all(&greeting).await?;
    let mut head = [0u8; 2];
    read_exact_sock(sock, &mut head).await?;
    if head[0] != 5 {
        return Err(io_err("bad socks version"));
    }
    match head[1] {
        2 => {
            let mut msg = vec![1u8, user.len() as u8];
            msg.extend_from_slice(user.as_bytes());
            msg.push(pass.len() as u8);
            msg.extend_from_slice(pass.as_bytes());
            sock.write_all(&msg).await?;
            let mut auth = [0u8; 2];
            read_exact_sock(sock, &mut auth).await?;
            if auth[1] != 0 {
                return Err(io_err("socks auth failed"));
            }
        }
        0 => {}
        _ => return Err(io_err("socks method not acceptable")),
    }
    let mut req = vec![5u8, 1, 0];
    let bare = target_host.trim_start_matches('[').trim_end_matches(']');
    if is_ipv4(bare) {
        req.push(1);
        for part in bare.split('.') {
            req.push(part.parse::<u8>().map_err(|_| io_err("bad ipv4"))?);
        }
    } else if bare.contains(':') {
        let addr: std::net::Ipv6Addr = bare.parse().map_err(|_| io_err("bad ipv6"))?;
        req.push(4);
        req.extend_from_slice(&addr.octets());
    } else {
        if bare.len() > 255 {
            return Err(io_err("hostname too long"));
        }
        req.push(3);
        req.push(bare.len() as u8);
        req.extend_from_slice(bare.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    sock.write_all(&req).await?;
    let mut reply = [0u8; 4];
    read_exact_sock(sock, &mut reply).await?;
    if reply[1] != 0 {
        return Err(io_err("socks connect failed"));
    }
    let addr_len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            read_exact_sock(sock, &mut l).await?;
            l[0] as usize
        }
        _ => return Err(io_err("bad socks address type")),
    };
    let mut rest = vec![0u8; addr_len + 2];
    read_exact_sock(sock, &mut rest).await?;
    Ok(())
}

async fn read_exact_sock(sock: &mut FastSocket, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = sock.read(&mut buf[off..]).await?;
        if n == 0 {
            return Err(io_err("socket eof"));
        }
        off += n;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_http_proxy(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    tls: bool,
    isc: bool,
    target_host: &str,
    target_port: u16,
) -> io::Result<Upstream> {
    let target = socket_host(target_host);
    let mut req = format!("CONNECT {target}:{target_port} HTTP/1.1\r\nHost: {target}:{target_port}\r\n");
    if !user.is_empty() {
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n");

    if tls && !isc {
        // Runtime TLS (secureTransport), like worker.js for `https://domain`.
        let mut sock = connect_tcp(host, port, true).await?;
        if let Err(e) = sock.write_all(req.as_bytes()).await {
            let _ = sock.close().await;
            return Err(e);
        }
        let _ = sock.flush().await;
        match read_connect_response_plain(&mut sock).await {
            Ok((leftover, ok)) => {
                if !ok {
                    let _ = sock.close().await;
                    return Err(io_err("proxy connect rejected"));
                }
                if leftover.is_empty() {
                    Ok(Upstream::Sock(sock))
                } else {
                    Ok(pipe_plain(sock, leftover))
                }
            }
            Err(e) => {
                let _ = sock.close().await;
                Err(e)
            }
        }
    } else if tls {
        // Built-in TLS 1.3 client, like worker.js for `https://ip` / `!ip`.
        let mut sock = connect_tcp(host, port, false).await?;
        let handshake_result = handshake(&mut sock, host).await;
        let keys = match handshake_result {
            Ok(k) => k,
            Err(e) => {
                let _ = sock.close().await;
                return Err(e);
            }
        };
        let (r, w) = tokio::io::split(sock);
        let mut reader = TlsReader::new(r, keys.read);
        let mut writer = TlsWriter::new(w, keys.write);
        if let Err(e) = writer.write_plain(req.as_bytes()).await {
            let mut s = reader.into_inner().unsplit(writer.into_inner());
            let _ = s.close().await;
            return Err(e);
        }
        match read_connect_response_tls(&mut reader).await {
            Ok((leftover, ok)) => {
                if !ok {
                    let mut s = reader.into_inner().unsplit(writer.into_inner());
                    let _ = s.close().await;
                    return Err(io_err("proxy connect rejected"));
                }
                Ok(tls_pipe(reader, writer, leftover))
            }
            Err(e) => {
                let mut s = reader.into_inner().unsplit(writer.into_inner());
                let _ = s.close().await;
                Err(e)
            }
        }
    } else {
        let mut sock = connect_tcp(host, port, false).await?;
        if let Err(e) = sock.write_all(req.as_bytes()).await {
            let _ = sock.close().await;
            return Err(e);
        }
        let _ = sock.flush().await;
        match read_connect_response_plain(&mut sock).await {
            Ok((leftover, ok)) => {
                if !ok {
                    let _ = sock.close().await;
                    return Err(io_err("proxy connect rejected"));
                }
                if leftover.is_empty() {
                    Ok(Upstream::Sock(sock))
                } else {
                    Ok(pipe_plain(sock, leftover))
                }
            }
            Err(e) => {
                let _ = sock.close().await;
                Err(e)
            }
        }
    }
}
