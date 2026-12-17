//! Socket I/O over the Workers `cloudflare:sockets` API.
//!
//! The `worker` crate's `Socket` wrapper creates a fresh reader for every 4 KiB
//! chunk and a fresh writer for every write, and copies every chunk twice. This
//! module keeps one reader and one writer for the lifetime of the socket and
//! copies each chunk once, matching what the JavaScript worker does.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use worker::js_sys::{ArrayBuffer, Uint8Array};
use worker::wasm_bindgen::closure::Closure;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::web_sys::{ReadableStreamDefaultReader, WritableStreamDefaultWriter};

const WRITE_CHUNK: usize = 65536;

/// Result slot shared with the reusable promise callbacks (one pair per socket
/// instead of a fresh `JsFuture` — and two fresh JS closures — per read).
struct ReadSlot {
    result: RefCell<Option<std::result::Result<JsValue, JsValue>>>,
    waker: RefCell<Option<Waker>>,
}

impl ReadSlot {
    fn resolve(&self, value: JsValue) {
        *self.result.borrow_mut() = Some(Ok(value));
        let waker = self.waker.borrow_mut().take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn reject(&self, value: JsValue) {
        *self.result.borrow_mut() = Some(Err(value));
        let waker = self.waker.borrow_mut().take();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

fn js_err(value: JsValue) -> io::Error {
    let msg = match value.as_string() {
        Some(s) => s,
        None => format!("{value:?}"),
    };
    io::Error::new(io::ErrorKind::Other, msg)
}

pub struct FastSocket {
    inner: worker_sys::Socket,
    reader: Option<ReadableStreamDefaultReader>,
    read_slot: Rc<ReadSlot>,
    read_ok: Closure<dyn FnMut(JsValue)>,
    read_err: Closure<dyn FnMut(JsValue)>,
    read_pending: bool,
    read_buf: Option<Uint8Array>,
    read_pos: usize,
    reader_done: bool,
    writer: Option<WritableStreamDefaultWriter>,
    write_fut: Option<JsFuture>,
    write_len: usize,
    write_buf: Option<Uint8Array>,
    shut_fut: Option<JsFuture>,
    shut_done: bool,
}

impl FastSocket {
    /// The underlying `cloudflare:sockets` socket (for the JS pump).
    pub fn raw(&self) -> &worker_sys::Socket {
        &self.inner
    }

    /// Clone of the underlying socket as a JS value (for the JS pumps).
    pub fn raw_js(&self) -> JsValue {
        let value: &JsValue = self.inner.as_ref();
        value.clone()
    }

    pub fn new(inner: worker_sys::Socket) -> Self {
        let read_slot = Rc::new(ReadSlot {
            result: RefCell::new(None),
            waker: RefCell::new(None),
        });
        let ok_slot = read_slot.clone();
        let read_ok = Closure::wrap(Box::new(move |value: JsValue| {
            ok_slot.resolve(value);
        }) as Box<dyn FnMut(JsValue)>);
        let err_slot = read_slot.clone();
        let read_err = Closure::wrap(Box::new(move |value: JsValue| {
            err_slot.reject(value);
        }) as Box<dyn FnMut(JsValue)>);
        Self {
            inner,
            reader: None,
            read_slot,
            read_ok,
            read_err,
            read_pending: false,
            read_buf: None,
            read_pos: 0,
            reader_done: false,
            writer: None,
            write_fut: None,
            write_len: 0,
            write_buf: None,
            shut_fut: None,
            shut_done: false,
        }
    }

    pub async fn close(&mut self) -> io::Result<()> {
        if let Ok(promise) = self.inner.close() {
            let _ = JsFuture::from(promise).await;
        }
        Ok(())
    }

    fn start_read(&mut self) -> io::Result<()> {
        if self.reader.is_none() {
            let readable = self.inner.readable().map_err(js_err)?;
            let reader = readable.get_reader();
            let reader: ReadableStreamDefaultReader =
                reader.dyn_into().map_err(|e| js_err(e.into()))?;
            self.reader = Some(reader);
        }
        let reader = self.reader.as_ref().unwrap();
        let promise = reader.read();
        let _ = promise.then2(&self.read_ok, &self.read_err);
        self.read_pending = true;
        Ok(())
    }
}

impl AsyncRead for FastSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some(view) = &this.read_buf {
                let total = view.length() as usize;
                let remaining = total.saturating_sub(this.read_pos);
                let n = remaining.min(buf.remaining());
                if n > 0 {
                    let dst = buf.initialize_unfilled();
                    view.subarray(this.read_pos as u32, (this.read_pos + n) as u32)
                        .copy_to(&mut dst[..n]);
                    buf.advance(n);
                    this.read_pos += n;
                }
                if this.read_pos >= total {
                    this.read_buf = None;
                    this.read_pos = 0;
                }
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if this.reader_done {
                return Poll::Ready(Ok(()));
            }
            if this.read_pending {
                let res = this.read_slot.result.borrow_mut().take();
                match res {
                    None => {
                        *this.read_slot.waker.borrow_mut() = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Some(Ok(value)) => {
                        this.read_pending = false;
                        let val =
                            match worker::js_sys::Reflect::get(&value, &JsValue::from_str("value")) {
                                Ok(v) => v,
                                Err(e) => return Poll::Ready(Err(js_err(e))),
                            };
                        if val.is_undefined() || val.is_null() {
                            this.reader_done = true;
                            return Poll::Ready(Ok(()));
                        }
                        let arr = Uint8Array::from(val);
                        if arr.length() == 0 {
                            continue;
                        }
                        this.read_buf = Some(arr);
                        this.read_pos = 0;
                    }
                    Some(Err(e)) => {
                        this.read_pending = false;
                        return Poll::Ready(Err(js_err(e)));
                    }
                }
            } else if let Err(e) = this.start_read() {
                return Poll::Ready(Err(e));
            }
        }
    }
}

impl AsyncWrite for FastSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(fut) = this.write_fut.as_mut() {
            match Pin::new(fut).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    this.write_fut = None;
                    let len = this.write_len;
                    return Poll::Ready(match res {
                        Ok(_) => Ok(len),
                        Err(e) => Err(js_err(e)),
                    });
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.writer.is_none() {
            let writable = match this.inner.writable() {
                Ok(w) => w,
                Err(e) => return Poll::Ready(Err(js_err(e))),
            };
            let writer = match writable.get_writer() {
                Ok(w) => w,
                Err(e) => return Poll::Ready(Err(js_err(e))),
            };
            this.writer = Some(writer);
        }
        let chunk_holder;
        let chunk: &JsValue = if buf.len() <= WRITE_CHUNK {
            if this.write_buf.is_none() {
                let ab = ArrayBuffer::new(WRITE_CHUNK as u32);
                this.write_buf = Some(Uint8Array::new(&ab));
            }
            let holder = this.write_buf.as_ref().unwrap();
            let view = holder.subarray(0, buf.len() as u32);
            view.copy_from(buf);
            chunk_holder = view;
            chunk_holder.unchecked_ref()
        } else {
            chunk_holder = Uint8Array::from(buf);
            chunk_holder.unchecked_ref()
        };
        let writer = this.writer.as_ref().unwrap();
        let promise = writer.write_with_chunk(chunk);
        this.write_len = buf.len();
        this.write_fut = Some(JsFuture::from(promise));
        match Pin::new(this.write_fut.as_mut().unwrap()).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                this.write_fut = None;
                let len = this.write_len;
                Poll::Ready(match res {
                    Ok(_) => Ok(len),
                    Err(e) => Err(js_err(e)),
                })
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.write_fut.as_mut() {
            match Pin::new(fut).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    this.write_fut = None;
                    if let Err(e) = res {
                        return Poll::Ready(Err(js_err(e)));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.write_fut.as_mut() {
            match Pin::new(fut).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    this.write_fut = None;
                    if let Err(e) = res {
                        return Poll::Ready(Err(js_err(e)));
                    }
                }
            }
        }
        if this.shut_done {
            return Poll::Ready(Ok(()));
        }
        if this.shut_fut.is_none() {
            if this.writer.is_none() {
                let writable = match this.inner.writable() {
                    Ok(w) => w,
                    Err(e) => return Poll::Ready(Err(js_err(e))),
                };
                match writable.get_writer() {
                    Ok(w) => this.writer = Some(w),
                    Err(e) => return Poll::Ready(Err(js_err(e))),
                }
            }
            let promise = this.writer.as_ref().unwrap().close();
            this.shut_fut = Some(JsFuture::from(promise));
        }
        match Pin::new(this.shut_fut.as_mut().unwrap()).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                this.shut_fut = None;
                this.shut_done = true;
                match res {
                    Ok(_) => Poll::Ready(Ok(())),
                    Err(e) => Poll::Ready(Err(js_err(e))),
                }
            }
        }
    }
}

pub async fn connect(host: &str, port: u16, secure: bool) -> io::Result<FastSocket> {
    let address = worker::js_sys::Object::new();
    worker::js_sys::Reflect::set(
        &address,
        &JsValue::from_str("hostname"),
        &JsValue::from_str(host),
    )
    .map_err(js_err)?;
    worker::js_sys::Reflect::set(
        &address,
        &JsValue::from_str("port"),
        &JsValue::from(port),
    )
    .map_err(js_err)?;
    let options = worker::js_sys::Object::new();
    worker::js_sys::Reflect::set(
        &options,
        &JsValue::from_str("allowHalfOpen"),
        &JsValue::TRUE,
    )
    .map_err(js_err)?;
    worker::js_sys::Reflect::set(
        &options,
        &JsValue::from_str("secureTransport"),
        &JsValue::from_str(if secure { "on" } else { "off" }),
    )
    .map_err(js_err)?;
    let socket = worker_sys::connect(address.into(), options.into()).map_err(js_err)?;
    let opened = socket.opened().map_err(js_err)?;
    JsFuture::from(opened).await.map_err(js_err)?;
    Ok(FastSocket::new(socket))
}
