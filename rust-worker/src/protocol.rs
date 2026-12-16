use std::cell::RefCell;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use sha2::{Digest, Sha224};
use worker::Url;

pub const UUID: [u8; 16] = [
    0x49, 0x5c, 0x71, 0x95, 0x85, 0xb8, 0x49, 0x8a, 0xbf, 0x20, 0x2e, 0xa9, 0xce, 0x91, 0x75, 0xb5,
];
pub const UUID_STR: &str = "495c7195-85b8-498a-bf20-2ea9ce9175b5";

/// Header bytes beyond which an unmatched pack is classified as Shadowsocks.
pub const SNIFF_LIMIT: usize = 16384;

const AI: [&str; 19] = [
    "chatgpt.com",
    "openai.com",
    "openai.azure.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "chat.com",
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "grok.com",
    "x.ai",
    "perplexity.ai",
    "poe.com",
    "character.ai",
    "pi.ai",
    "you.com",
    "phind.com",
    "blackbox.ai",
    "civitai.com",
];

// ---------------------------------------------------------------------------
// Protocol headers
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ParsedHeader {
    pub host: String,
    pub port: u16,
    pub payload_offset: usize,
    pub udp_dns: bool,
    pub version: u8,
}

pub fn trojan_hash() -> [u8; 56] {
    thread_local! {
        static HASH: RefCell<Option<[u8; 56]>> = const { RefCell::new(None) };
    }
    HASH.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let digest = Sha224::digest(UUID_STR.as_bytes());
            let mut out = [0u8; 56];
            let hex = b"0123456789abcdef";
            for (i, b) in digest.iter().enumerate() {
                out[i * 2] = hex[usize::from(b >> 4)];
                out[i * 2 + 1] = hex[usize::from(b & 0x0f)];
            }
            *slot = Some(out);
        }
        slot.unwrap()
    })
}

fn ipv6_to_string(bytes: &[u8]) -> String {
    let mut out = String::from("[");
    for i in 0..8 {
        if i > 0 {
            out.push(':');
        }
        let group = u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        out.push_str(&format!("{group:x}"));
    }
    out.push(']');
    out
}

/// `ct()` in worker.js: VLESS header. Returns Ok(None) when more bytes are needed.
pub fn parse_vless(bytes: &[u8]) -> Result<Option<ParsedHeader>, &'static str> {
    if bytes.len() < 18 {
        return Ok(None);
    }
    if bytes[1..17] != UUID {
        return Err("bad uuid");
    }
    let opt_len = usize::from(bytes[17]);
    let cmd_idx = 18 + opt_len;
    if bytes.len() < cmd_idx + 4 {
        return Ok(None);
    }
    let cmd = bytes[cmd_idx];
    let port = u16::from_be_bytes([bytes[cmd_idx + 1], bytes[cmd_idx + 2]]);
    let atyp = bytes[cmd_idx + 3];
    let addr_start = cmd_idx + 4;

    let (host, payload_offset) = match atyp {
        1 => {
            if bytes.len() < addr_start + 4 {
                return Ok(None);
            }
            let a = &bytes[addr_start..addr_start + 4];
            (
                format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                addr_start + 4,
            )
        }
        2 => {
            if bytes.len() < addr_start + 1 {
                return Ok(None);
            }
            let len = usize::from(bytes[addr_start]);
            let end = addr_start + 1 + len;
            if bytes.len() < end {
                return Ok(None);
            }
            let host = std::str::from_utf8(&bytes[addr_start + 1..end])
                .map_err(|_| "invalid hostname")?
                .to_owned();
            (host, end)
        }
        3 => {
            if bytes.len() < addr_start + 16 {
                return Ok(None);
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&bytes[addr_start..addr_start + 16]);
            (ipv6_to_string(&raw), addr_start + 16)
        }
        _ => return Err("invalid address type"),
    };

    Ok(Some(ParsedHeader {
        host,
        port,
        payload_offset,
        udp_dns: cmd == 2,
        version: bytes[0],
    }))
}

/// `ht()` in worker.js: Trojan header (SHA-224 password hash of the UUID).
pub fn parse_trojan(bytes: &[u8]) -> Option<ParsedHeader> {
    if bytes.len() < 60 {
        return None;
    }
    if bytes[..56] != trojan_hash() {
        return None;
    }
    if bytes[56] != 13 || bytes[57] != 10 || bytes[58] != 1 {
        return None;
    }
    let atyp = bytes[59];
    let mut pos = 60usize;
    let host;
    match atyp {
        1 => {
            if bytes.len() < pos + 4 {
                return None;
            }
            host = format!(
                "{}.{}.{}.{}",
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3]
            );
            pos += 4;
        }
        3 => {
            if bytes.len() < pos + 1 {
                return None;
            }
            let len = usize::from(bytes[pos]);
            pos += 1;
            if bytes.len() < pos + len {
                return None;
            }
            host = std::str::from_utf8(&bytes[pos..pos + len]).ok()?.to_owned();
            pos += len;
        }
        4 => {
            if bytes.len() < pos + 16 {
                return None;
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&bytes[pos..pos + 16]);
            host = ipv6_to_string(&raw);
            pos += 16;
        }
        _ => return None,
    }
    if bytes.len() < pos + 4 {
        return None;
    }
    if bytes[pos + 2] != 13 || bytes[pos + 3] != 10 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    Some(ParsedHeader {
        host,
        port,
        payload_offset: pos + 4,
        udp_dns: false,
        version: 0,
    })
}

/// `lt(t, 3)` in worker.js: SOCKS5-style address used by Shadowsocks plaintext.
pub fn parse_socks5_addr(bytes: &[u8]) -> Result<Option<ParsedHeader>, &'static str> {
    if bytes.is_empty() {
        return Ok(None);
    }
    match bytes[0] {
        1 => {
            if bytes.len() < 7 {
                return Ok(None);
            }
            let host = format!(
                "{}.{}.{}.{}",
                bytes[1], bytes[2], bytes[3], bytes[4]
            );
            Ok(Some(ParsedHeader {
                host,
                port: u16::from_be_bytes([bytes[5], bytes[6]]),
                payload_offset: 7,
                udp_dns: false,
                version: 0,
            }))
        }
        3 => {
            if bytes.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(bytes[1]);
            if bytes.len() < 4 + len {
                return Ok(None);
            }
            let host = std::str::from_utf8(&bytes[2..2 + len])
                .map_err(|_| "invalid hostname")?
                .to_owned();
            let port = u16::from_be_bytes([bytes[2 + len], bytes[3 + len]]);
            Ok(Some(ParsedHeader {
                host,
                port,
                payload_offset: 4 + len,
                udp_dns: false,
                version: 0,
            }))
        }
        4 => {
            if bytes.len() < 19 {
                return Ok(None);
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&bytes[1..17]);
            Ok(Some(ParsedHeader {
                host: ipv6_to_string(&raw),
                port: u16::from_be_bytes([bytes[17], bytes[18]]),
                payload_offset: 19,
                udp_dns: false,
                version: 0,
            }))
        }
        _ => Err("invalid address type"),
    }
}

pub enum Sniff {
    More,
    Vless(ParsedHeader),
    Trojan(ParsedHeader),
    /// Shadowsocks (or garbage); matches `3` in worker.js.
    Other,
}

fn prefix_matches(a: &[u8], b: &[u8], n: usize) -> bool {
    if a.len() < n || b.len() < n {
        return false;
    }
    a[..n] == b[..n]
}

/// True when `bytes` is a strict prefix of a well-formed Trojan header (hash and
/// framing match so far, more bytes needed). Used to keep waiting instead of
/// falling back to Shadowsocks when the header is split across messages.
fn trojan_incomplete(bytes: &[u8]) -> bool {
    if bytes.len() < 56 || bytes[..56] != trojan_hash() {
        return false;
    }
    if bytes.len() == 56 {
        return true;
    }
    if bytes[56] != 13 {
        return false;
    }
    if bytes.len() == 57 {
        return true;
    }
    if bytes[57] != 10 {
        return false;
    }
    if bytes.len() == 58 {
        return true;
    }
    if bytes[58] != 1 {
        return false;
    }
    if bytes.len() == 59 {
        return true;
    }
    let mut pos = 60usize;
    match bytes[59] {
        1 => pos += 4,
        3 => {
            if bytes.len() < pos + 1 {
                return true;
            }
            pos += 1 + usize::from(bytes[pos]);
        }
        4 => pos += 16,
        _ => return false,
    }
    if bytes.len() < pos {
        return true;
    }
    if bytes.len() > pos + 2 && bytes[pos + 2] != 13 {
        return false;
    }
    if bytes.len() > pos + 3 && bytes[pos + 3] != 10 {
        return false;
    }
    bytes.len() < pos + 4
}

/// Protocol sniffing, mirrors the lambda in worker.js `St()` / `ut()`.
pub fn sniff(buf: &[u8]) -> Sniff {
    let e = buf.len();
    let vless_partial = e < 2 || prefix_matches(&buf[1..], &UUID, (e - 1).min(16));
    let trojan_partial = prefix_matches(buf, &trojan_hash(), e.min(56));
    if !vless_partial && !trojan_partial {
        return Sniff::Other;
    }
    if trojan_partial {
        if e < 60 {
            return Sniff::More;
        }
        if let Some(h) = parse_trojan(buf) {
            return Sniff::Trojan(h);
        }
        if !vless_partial {
            if e < SNIFF_LIMIT && trojan_incomplete(buf) {
                return Sniff::More;
            }
            return Sniff::Other;
        }
    }
    if vless_partial {
        match parse_vless(buf) {
            Ok(Some(h)) => return Sniff::Vless(h),
            Err(_) => return Sniff::Other,
            Ok(None) => {
                if e < SNIFF_LIMIT {
                    return Sniff::More;
                }
            }
        }
    }
    Sniff::Other
}

// ---------------------------------------------------------------------------
// TLS SNI peeking (worker.js `sni()`)
// ---------------------------------------------------------------------------

pub fn sni_from_client_hello(bytes: &[u8]) -> String {
    let t = bytes;
    if t.len() < 44 || t[0] != 22 || t[5] != 1 {
        return String::new();
    }
    let mut e = 44 + usize::from(t[43]);
    if e + 2 > t.len() {
        return String::new();
    }
    e += 2 + u16::from_be_bytes([t[e], t[e + 1]]) as usize;
    if e >= t.len() {
        return String::new();
    }
    e += 1 + usize::from(t[e]);
    if e + 2 > t.len() {
        return String::new();
    }
    let end = e + 2 + u16::from_be_bytes([t[e], t[e + 1]]) as usize;
    e += 2;
    while e + 4 <= end && e + 4 <= t.len() {
        let typ = u16::from_be_bytes([t[e], t[e + 1]]);
        let len = u16::from_be_bytes([t[e + 2], t[e + 3]]) as usize;
        e += 4;
        if typ == 0 {
            if e + 5 > t.len() {
                return String::new();
            }
            let name_len = u16::from_be_bytes([t[e + 3], t[e + 4]]) as usize;
            let start = e + 5;
            if t[e + 2] == 0 && start + name_len <= t.len() {
                return String::from_utf8_lossy(&t[start..start + name_len]).into_owned();
            }
            return String::new();
        }
        e += len;
    }
    String::new()
}

// ---------------------------------------------------------------------------
// Early data (Sec-WebSocket-Protocol / Referer)
// ---------------------------------------------------------------------------

pub fn decode_early_data(value: &str) -> Option<Vec<u8>> {
    const EARLY: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let normalized: String = value
        .chars()
        .filter_map(|ch| match ch {
            '-' => Some('+'),
            '_' => Some('/'),
            '\t' | '\n' | '\x0c' | '\r' | ' ' => None,
            _ => Some(ch),
        })
        .collect();
    if normalized.is_empty() {
        return None;
    }
    if normalized.contains('=') && !normalized.len().is_multiple_of(4) {
        return None;
    }
    let decoded = EARLY.decode(normalized).ok()?;
    if decoded.is_empty() {
        return None;
    }
    Some(decoded)
}

/// A subprotocol value that can be echoed back in `Sec-WebSocket-Protocol`.
pub fn early_data_token(value: &str) -> Option<&str> {
    let token = value.trim_matches([' ', '\t']);
    if token.is_empty() || token.len() % 4 == 1 {
        return None;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_'))
    {
        return None;
    }
    Some(token)
}

pub fn early_data_from_headers(
    protocol: Option<&str>,
    referer: Option<&str>,
    host: &str,
) -> Option<Vec<u8>> {
    if let Some(p) = protocol {
        if let Some(bytes) = decode_early_data(p) {
            return Some(bytes);
        }
    }
    if let Some(r) = referer {
        if r.len() > host.len() {
            if let Some(bytes) = decode_early_data(&r[host.len()..]) {
                return Some(bytes);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Address helpers
// ---------------------------------------------------------------------------

pub fn is_ipv4(s: &str) -> bool {
    let mut count = 0;
    for part in s.split('.') {
        if count == 4 || part.is_empty() || part.len() > 3 {
            return false;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        match part.parse::<u16>() {
            Ok(v) if v <= 255 => {}
            _ => return false,
        }
        count += 1;
    }
    count == 4
}

pub fn is_ip(host: &str) -> bool {
    is_ipv4(host) || host.contains(':')
}

pub fn is_ai(host: &str) -> bool {
    if host.is_empty() || host.contains(':') || is_ipv4(host) {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    let h = lower.strip_suffix('.').unwrap_or(&lower);
    AI.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

pub fn socket_host(host: &str) -> String {
    if host.starts_with('[') {
        host.to_owned()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

// ---------------------------------------------------------------------------
// Proxy spec (port of worker.js `j()`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxySpec {
    Direct {
        host: String,
        port: u16,
    },
    Socks5 {
        host: String,
        port: u16,
        user: String,
        pass: String,
    },
    Http {
        host: String,
        port: u16,
        user: String,
        pass: String,
        tls: bool,
        isc: bool,
    },
    Turn {
        host: String,
        port: u16,
        user: String,
        pass: String,
        tls: bool,
        isc: bool,
    },
    Sstp {
        host: String,
        port: u16,
        user: String,
        pass: String,
    },
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn percent_decode_lenient(s: &str) -> String {
    percent_decode(s).unwrap_or_else(|| s.to_owned())
}

fn split_host_port(hp: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = hp.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        if port == 0 {
            return None;
        }
        return Some((host.to_owned(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                if port > 0 {
                    return Some((h.to_owned(), port));
                }
            }
        }
    }
    Some((hp.to_owned(), default_port))
}

struct Urlish {
    host: String,
    port: u16,
    user: String,
    pass: String,
}

fn parse_url_like(t: &str, default_port: u16) -> Option<Urlish> {
    let (_, rest) = t.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = split_host_port(hostport, default_port)?;
    let (user, pass) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((a, b)) => (percent_decode_lenient(a), percent_decode_lenient(b)),
            None => (percent_decode_lenient(u), String::new()),
        },
        None => (String::new(), String::new()),
    };
    Some(Urlish {
        host,
        port,
        user,
        pass,
    })
}

pub fn parse_proxy_spec(raw: &str) -> Option<ProxySpec> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("turn://") || lower.starts_with("turns://") {
        let tls = lower.starts_with("turns://");
        let u = parse_url_like(t, if tls { 5349 } else { 3478 })?;
        let isc = tls && (is_ip(&u.host));
        return Some(ProxySpec::Turn {
            host: u.host,
            port: u.port,
            user: u.user,
            pass: u.pass,
            tls,
            isc,
        });
    }
    if lower.starts_with("sstp://") {
        let u = parse_url_like(t, 443)?;
        return Some(ProxySpec::Sstp {
            host: u.host,
            port: u.port,
            user: if u.user.is_empty() { "vpn".into() } else { u.user },
            pass: if u.pass.is_empty() { "vpn".into() } else { u.pass },
        });
    }
    if let Some(rest) = t.strip_prefix("socks://") {
        let u = parse_url_like(&format!("socks5://{rest}"), 1080)?;
        return Some(ProxySpec::Socks5 {
            host: u.host,
            port: u.port,
            user: u.user,
            pass: u.pass,
        });
    }
    if lower.starts_with("socks5://") {
        let u = parse_url_like(t, 1080)?;
        return Some(ProxySpec::Socks5 {
            host: u.host,
            port: u.port,
            user: u.user,
            pass: u.pass,
        });
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let tls = lower.starts_with("https://");
        let mut force_ip = false;
        let mut cleaned = t.to_owned();
        if let Some(pos) = lower.find("!ip") {
            let after = &lower[pos + 3..];
            if after.is_empty() || after.starts_with('&') {
                force_ip = true;
                let mut c = String::with_capacity(t.len());
                c.push_str(&t[..pos]);
                c.push_str(&t[pos + 3..]);
                cleaned = c;
            }
        }
        let u = parse_url_like(&cleaned, if tls { 443 } else { 80 })?;
        let isc = tls && (force_ip || is_ip(&u.host));
        return Some(ProxySpec::Http {
            host: u.host,
            port: u.port,
            user: u.user,
            pass: u.pass,
            tls,
            isc,
        });
    }
    // direct host[:port]
    if let Some(rest) = t.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let after = &rest[end + 1..];
            if let Some(p) = after.strip_prefix(':') {
                if let Ok(port) = p.parse::<u16>() {
                    if port > 0 {
                        return Some(ProxySpec::Direct {
                            host: host.to_owned(),
                            port,
                        });
                    }
                }
            }
            return Some(ProxySpec::Direct {
                host: host.to_owned(),
                port: 443,
            });
        }
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                if port > 0 {
                    return Some(ProxySpec::Direct {
                        host: h.to_owned(),
                        port,
                    });
                }
            }
        }
    }
    Some(ProxySpec::Direct {
        host: t.to_owned(),
        port: 443,
    })
}

// ---------------------------------------------------------------------------
// Path / query routing (port of worker.js fetch + `o()`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct Route {
    pub proxy: Option<String>,
    pub auto: Option<String>,
    pub global: Option<String>,
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == key {
            let v = v.replace('+', " ");
            return Some(percent_decode_lenient(&v));
        }
    }
    None
}

fn extract_proxy_token(t: &str) -> String {
    let lower = t.to_ascii_lowercase();
    for scheme in [
        "socks5://",
        "socks://",
        "https://",
        "http://",
        "turns://",
        "turn://",
        "sstp://",
    ] {
        if lower.starts_with(scheme) {
            let rest = &t[scheme.len()..];
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            return t[..scheme.len() + end].trim().to_owned();
        }
    }
    match t.find('/') {
        Some(i) => t[..i].trim().to_owned(),
        None => t.trim().to_owned(),
    }
}

fn find_global(haystack: &str) -> Option<String> {
    let lower = haystack.to_ascii_lowercase();
    for pat in ["?global=", "&global=", "%3fglobal="] {
        if let Some(pos) = lower.find(pat) {
            let start = pos + pat.len();
            let rest = &haystack[start..];
            let end = rest.find(['&', '/']).unwrap_or(rest.len());
            return Some(rest[..end].to_owned());
        }
    }
    None
}

pub fn parse_route(url: &Url, header_global: Option<String>) -> Route {
    let pathname = url.path();
    let search = match url.query() {
        Some(q) => format!("?{q}"),
        None => String::new(),
    };
    let full = format!("{pathname}{search}");
    let mut e = full.clone();
    if let Some(stripped) = e.strip_prefix('/') {
        e = stripped.to_owned();
    }
    let decoded = percent_decode(&e).unwrap_or(e);
    let (before_q, after_q) = match decoded.split_once('?') {
        Some((a, b)) => (a, b),
        None => (decoded.as_str(), ""),
    };
    let embedded = after_q.split('/').next().unwrap_or("");

    let mut proxy = None;
    if let Some(pos) = before_q.find('=') {
        if pos > 0 {
            let t = before_q[pos + 1..].trim();
            if !t.is_empty() {
                let token = extract_proxy_token(t);
                if !token.is_empty() {
                    proxy = Some(token);
                }
            }
        }
    }

    let auto_full = url
        .query_pairs()
        .find(|(k, _)| k == "auto")
        .map(|(_, v)| v.into_owned())
        .or_else(|| parse_query_param(embedded, "auto"));
    let auto = auto_full.map(|v| v.split('/').next().unwrap_or("").to_owned());

    let global = header_global
        .filter(|s| !s.is_empty())
        .or_else(|| find_global(&full));

    Route {
        proxy,
        auto,
        global,
    }
}

pub fn default_proxy(colo: &str) -> String {
    format!("{}.fxk.kdns.fr", colo.to_ascii_lowercase())
}

/// `o(host, sni)` in worker.js: decides which proxy string to use as fallback.
pub fn resolve_proxy(route: &Route, colo: &str, host: &str, sni: &str) -> String {
    let is_global = route.global.as_deref() == Some("1");
    let auto_zero = route.auto.as_deref() == Some("0");
    let hkg_ai = colo.eq_ignore_ascii_case("hkg") && (is_ai(host) || is_ai(sni));
    let zj = default_proxy(colo);
    if is_global || auto_zero || hkg_ai {
        route.proxy.clone().unwrap_or(zj)
    } else {
        zj
    }
}

pub fn random_u16() -> u16 {
    (worker::js_sys::Math::random() * 65536.0) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_ipv4() {
        let mut req = vec![1u8];
        req.extend_from_slice(&UUID);
        req.push(0);
        req.extend_from_slice(&[1, 0x01, 0xbb, 1, 10, 0, 0, 1]);
        req.extend_from_slice(b"hi");
        let parsed = parse_vless(&req).unwrap().unwrap();
        assert_eq!(parsed.version, 1);
        assert!(!parsed.udp_dns);
        assert_eq!(parsed.host, "10.0.0.1");
        assert_eq!(parsed.port, 443);
        assert_eq!(&req[parsed.payload_offset..], b"hi");
    }

    #[test]
    fn sniff_kinds() {
        let mut vless = vec![0u8];
        vless.extend_from_slice(&UUID);
        vless.extend_from_slice(&[0, 1, 0, 80, 1, 1, 2, 3, 4]);
        assert!(matches!(sniff(&vless), Sniff::Vless(_)));

        let mut trojan = trojan_hash().to_vec();
        trojan.extend_from_slice(&[13, 10, 1, 1, 1, 2, 3, 4, 0x01, 0xbb, 13, 10]);
        assert!(matches!(sniff(&trojan), Sniff::Trojan(_)));

        assert!(matches!(sniff(&[0xaa, 0xbb, 0xcc]), Sniff::Other));
        assert!(matches!(sniff(&[]), Sniff::More));
    }

    #[test]
    fn proxy_spec_kinds() {
        assert_eq!(
            parse_proxy_spec("1.2.3.4:443"),
            Some(ProxySpec::Direct {
                host: "1.2.3.4".into(),
                port: 443
            })
        );
        assert_eq!(
            parse_proxy_spec("https://1.2.3.4:443"),
            Some(ProxySpec::Http {
                host: "1.2.3.4".into(),
                port: 443,
                user: "".into(),
                pass: "".into(),
                tls: true,
                isc: true
            })
        );
        assert_eq!(
            parse_proxy_spec("turn://u:p@h.example:3478"),
            Some(ProxySpec::Turn {
                host: "h.example".into(),
                port: 3478,
                user: "u".into(),
                pass: "p".into(),
                tls: false,
                isc: false
            })
        );
        assert_eq!(
            parse_proxy_spec("sstp://h.example"),
            Some(ProxySpec::Sstp {
                host: "h.example".into(),
                port: 443,
                user: "vpn".into(),
                pass: "vpn".into()
            })
        );
        assert_eq!(
            parse_proxy_spec("socks5://u:p@h.example:1080"),
            Some(ProxySpec::Socks5 {
                host: "h.example".into(),
                port: 1080,
                user: "u".into(),
                pass: "p".into()
            })
        );
    }

    #[test]
    fn early_data_decodes_urlsafe() {
        assert_eq!(decode_early_data("-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(decode_early_data("-_8="), Some(vec![0xfb, 0xff]));
        assert_eq!(early_data_token(" -_8 "), Some("-_8"));
        assert_eq!(early_data_token("a/b"), None);
    }
}
