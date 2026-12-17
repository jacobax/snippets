//! JS hot-path pumps (see `pump.js`).

use worker::js_sys::{Array, Promise, Uint8Array};
use worker::wasm_bindgen;
use worker::wasm_bindgen::prelude::*;
use worker::wasm_bindgen::JsCast;
use worker::wasm_bindgen_futures::JsFuture;
use worker::{Error, Result, WebSocket};

#[wasm_bindgen(module = "/src/pump.js")]
extern "C" {
    fn wsPump(ws: &JsValue, socket: &JsValue, initial: &Uint8Array, ss: &JsValue) -> Promise;
    fn xhttpBridge() -> Array;
    fn xhttpReader(stream: &JsValue) -> JsValue;
    fn xhttpRead(reader: &JsValue) -> Promise;
    fn xhttpPump(
        reader: &JsValue,
        writable: &JsValue,
        socket: &JsValue,
        initial: &Uint8Array,
        prefix: &Uint8Array,
    ) -> Promise;
    fn xhttpWrite(writable: &JsValue, data: &Uint8Array) -> Promise;
    fn xhttpClose(writable: &JsValue) -> Promise;
    fn xhttpAbort(writable: &JsValue, reason: &JsValue);
}

#[wasm_bindgen(module = "/src/tls.js")]
extern "C" {
    fn tlsProxy(socket: &JsValue, host: &str, req: &Uint8Array) -> Promise;
}

pub async fn run(ws: &WebSocket, sock: &JsValue, initial: &[u8], ss: Option<JsValue>) -> Result<()> {
    let ws_js: &JsValue = ws.as_ref().unchecked_ref();
    let init = Uint8Array::from(initial);
    let ss_val = ss.unwrap_or(JsValue::NULL);
    let promise = wsPump(ws_js, sock, &init, &ss_val);
    JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("ws pump failed: {e:?}")))?;
    Ok(())
}

pub struct XhttpBridge {
    pub readable: worker::web_sys::ReadableStream,
    pub writable: JsValue,
}

pub fn xhttp_bridge() -> Result<XhttpBridge> {
    let arr = xhttpBridge();
    let readable: worker::web_sys::ReadableStream = arr
        .get(0)
        .dyn_into()
        .map_err(|_| Error::from("xhttp bridge: bad readable"))?;
    let writable = arr.get(1);
    Ok(XhttpBridge { readable, writable })
}

pub fn xhttp_reader(stream: &worker::web_sys::ReadableStream) -> JsValue {
    let js: &JsValue = stream.unchecked_ref();
    xhttpReader(js)
}

pub async fn xhttp_read(reader: &JsValue) -> Result<Option<Vec<u8>>> {
    let promise = xhttpRead(reader);
    let val = JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("xhttp read failed: {e:?}")))?;
    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let arr: Uint8Array = val
        .dyn_into()
        .map_err(|_| Error::from("xhttp read: not a Uint8Array"))?;
    Ok(Some(arr.to_vec()))
}

pub async fn xhttp_pump(
    reader: &JsValue,
    writable: &JsValue,
    sock: &JsValue,
    initial: &[u8],
    prefix: &[u8],
) -> Result<()> {
    let init = Uint8Array::from(initial);
    let pref = Uint8Array::from(prefix);
    let promise = xhttpPump(reader, writable, sock, &init, &pref);
    JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("xhttp pump failed: {e:?}")))?;
    Ok(())
}

pub async fn tls_proxy(sock: &JsValue, host: &str, req: &[u8]) -> Result<JsValue> {
    let arr = Uint8Array::from(req);
    let promise = tlsProxy(sock, host, &arr);
    JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("tls proxy failed: {e:?}")))
}

pub async fn xhttp_write(writable: &JsValue, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let arr = Uint8Array::from(data);
    let promise = xhttpWrite(writable, &arr);
    JsFuture::from(promise)
        .await
        .map_err(|e| Error::from(format!("xhttp write failed: {e:?}")))?;
    Ok(())
}

pub async fn xhttp_close(writable: &JsValue) {
    let _ = JsFuture::from(xhttpClose(writable)).await;
}

pub fn xhttp_abort(writable: &JsValue, reason: &str) {
    xhttpAbort(writable, &JsValue::from_str(reason));
}
