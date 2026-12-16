//! JS hot-path pump for WebSocket tunnels (see `pump.js`).
//!
//! The Rust data path crosses the wasm<->JS boundary once per ~4 KB socket
//! chunk (~2.6x the CPU of worker.js). For WS tunnels over a raw socket
//! (VLESS/Trojan/SS) we hand the socket, the WebSocket and — for SS — the
//! cipher state to a small ES module (a port of worker.js `gt()`/`bt()`/`dt()`),
//! and wasm only awaits one promise per connection.

use worker::js_sys::{Promise, Uint8Array};
use worker::wasm_bindgen;
use worker::wasm_bindgen::prelude::*;
use worker::wasm_bindgen::JsCast;
use worker::wasm_bindgen_futures::JsFuture;
use worker::{Error, Result, WebSocket};

use crate::fastio::FastSocket;

#[wasm_bindgen(module = "/src/pump.js")]
extern "C" {
    fn wsPump(ws: &JsValue, socket: &JsValue, initial: &Uint8Array, ss: &JsValue) -> Promise;
}

/// Run the JS pump for one WebSocket tunnel; resolves when the connection ends.
/// `ss` is either `None` (VLESS/Trojan) or the exported SS decrypt state.
pub async fn run(
    ws: &WebSocket,
    sock: &FastSocket,
    initial: &[u8],
    ss: Option<JsValue>,
) -> Result<()> {
    let ws_js: &JsValue = ws.as_ref().unchecked_ref();
    let sock_js: &JsValue = sock.raw().as_ref();
    let init = Uint8Array::from(initial);
    let ss_val = ss.unwrap_or(JsValue::NULL);
    let promise = wsPump(ws_js, sock_js, &init, &ss_val);
    JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("ws pump failed: {e:?}")))?;
    Ok(())
}
