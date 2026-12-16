use std::cell::RefCell;
use std::collections::HashMap;

use worker::{Fetch, Method, Request, RequestInit};

const CACHE_TTL_MS: f64 = 180_000.0;

thread_local! {
    static CACHE: RefCell<HashMap<String, (f64, Vec<(u16, String)>)>> = RefCell::new(HashMap::new());
}

fn now_ms() -> f64 {
    worker::js_sys::Date::now()
}

/// DoH JSON query (`cloudflare-dns.com/dns-query`, mirrors worker.js `z()`).
pub async fn doh_json(name: &str, qtype: &str) -> Vec<(u16, String)> {
    let key = format!("{name}_{qtype}");
    if let Some(hit) = CACHE.with(|c| {
        let map = c.borrow();
        if let Some((t, data)) = map.get(&key) {
            if now_ms() - *t < CACHE_TTL_MS {
                return Some(data.clone());
            }
        }
        None
    }) {
        return hit;
    }
    let mut answer = Vec::new();
    if let Ok(resp) = doh_fetch(name, qtype).await {
        answer = resp;
    }
    CACHE.with(|c| {
        let mut map = c.borrow_mut();
        if map.len() >= 400 {
            map.clear();
        }
        map.insert(key, (now_ms(), answer.clone()));
    });
    answer
}

async fn doh_fetch(name: &str, qtype: &str) -> Result<Vec<(u16, String)>, ()> {
    let url = format!(
        "https://cloudflare-dns.com/dns-query?name={}&type={}",
        urlencode(name),
        urlencode(qtype)
    );
    let mut init = RequestInit::new();
    init.with_method(Method::Get);
    let mut req = Request::new_with_init(&url, &init).map_err(|_| ())?;
    req.headers_mut()
        .map_err(|_| ())?
        .set("Accept", "application/dns-json")
        .map_err(|_| ())?;
    let mut resp = Fetch::Request(req).send().await.map_err(|_| ())?;
    let text = resp.text().await.map_err(|_| ())?;
    parse_dns_json(&text)
}

fn parse_dns_json(text: &str) -> Result<Vec<(u16, String)>, ()> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| ())?;
    let mut out = Vec::new();
    if let Some(list) = value.get("Answer").and_then(|a| a.as_array()) {
        for item in list {
            let typ = item.get("type").and_then(|t| t.as_u64()).unwrap_or(0) as u16;
            let data = item
                .get("data")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_owned();
            out.push((typ, data));
        }
    }
    Ok(out)
}

/// Keep URL query arguments simple; only encode what could break the query.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Resolve an IPv4 address (A record), mirrors worker.js `Q()`.
pub async fn resolve_a(host: &str) -> Result<String, ()> {
    if crate::protocol::is_ipv4(host) {
        return Ok(host.to_owned());
    }
    let entries = doh_json(host, "A").await;
    let hit = entries
        .into_iter()
        .find(|(typ, _)| *typ == 1)
        .map(|(_, data)| data);
    match hit {
        Some(addr) if crate::protocol::is_ipv4(&addr) => Ok(addr),
        _ => Err(()),
    }
}

/// TXT records split exactly like worker.js `!txt` handling.
pub async fn txt_entries(domain: &str) -> Vec<String> {
    let entries = doh_json(domain, "TXT").await;
    let mut out = Vec::new();
    for (typ, data) in entries {
        if typ != 16 {
            continue;
        }
        let cleaned = data.replace('"', "");
        for piece in cleaned.split(|c: char| c == ',' || c.is_whitespace()) {
            let t = piece.trim();
            if !t.is_empty() {
                out.push(t.to_owned());
            }
        }
    }
    out
}

pub fn pick_random<T: Clone>(items: &[T]) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    let idx = (worker::js_sys::Math::random() * items.len() as f64) as usize;
    items.get(idx.min(items.len() - 1)).cloned()
}
