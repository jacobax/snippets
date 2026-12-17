use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::task::{Poll, Waker};

use futures_util::future::poll_fn;
use futures_util::task::AtomicWaker;
use futures_util::{Stream, StreamExt};
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::web_sys;
use worker::{Delay, Error, Result, WebSocket};

use crate::ws::WsInput;

const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUEUE_ITEMS: usize = 4096;
const WS_SEND_BUFFER: usize = 64 * 1024;
const XHTTP_READ_WINDOW: usize = 1024 * 1024;
const XHTTP_WRITE_WINDOW: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// QueueInput: bounded byte queue shared between an async producer and consumer
// ---------------------------------------------------------------------------

#[derive(Default)]
struct QueueState {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    end: Option<std::result::Result<(), &'static str>>,
}

#[derive(Default)]
pub struct QueueShared {
    state: RefCell<QueueState>,
    ready: AtomicWaker,
    space: AtomicWaker,
}

#[derive(Clone)]
pub struct QueueInput {
    shared: Rc<QueueShared>,
}

impl Default for QueueInput {
    fn default() -> Self {
        Self::new()
    }
}

impl QueueInput {
    pub fn new() -> Self {
        Self {
            shared: Rc::new(QueueShared::default()),
        }
    }

    pub fn push(&self, bytes: Vec<u8>) -> bool {
        let mut state = self.shared.state.borrow_mut();
        if state.end.is_some() {
            return false;
        }
        if state.queue.len() >= MAX_QUEUE_ITEMS || state.bytes + bytes.len() > MAX_QUEUE_BYTES {
            state.end = Some(Err("receive queue limit exceeded"));
            drop(state);
            self.shared.ready.wake();
            self.shared.space.wake();
            return false;
        }
        state.bytes += bytes.len();
        state.queue.push_back(bytes);
        drop(state);
        self.shared.ready.wake();
        true
    }

    pub fn end_with(&self, result: std::result::Result<(), &'static str>) {
        let mut state = self.shared.state.borrow_mut();
        if state.end.is_none() {
            state.end = Some(result);
            if result.is_err() {
                state.queue.clear();
                state.bytes = 0;
            }
        }
        drop(state);
        self.shared.ready.wake();
        self.shared.space.wake();
    }

    pub fn finished(&self) -> bool {
        self.shared.state.borrow().end.is_some()
    }

    pub fn buffered(&self) -> usize {
        self.shared.state.borrow().bytes
    }

    pub fn try_recv(&self) -> Option<Vec<u8>> {
        let mut state = self.shared.state.borrow_mut();
        let item = state.queue.pop_front()?;
        state.bytes -= item.len();
        drop(state);
        self.shared.space.wake();
        Some(item)
    }

    pub async fn recv(&self) -> Result<Option<Vec<u8>>> {
        poll_fn(|cx| {
            let mut state = self.shared.state.borrow_mut();
            if let Some(item) = state.queue.pop_front() {
                state.bytes -= item.len();
                drop(state);
                self.shared.space.wake();
                return Poll::Ready(Ok(Some(item)));
            }
            if let Some(end) = state.end {
                return Poll::Ready(end.map(|()| None).map_err(Error::from));
            }
            drop(state);
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Wait until the queued byte count drops to `limit` or the queue ends.
    pub async fn wait_below(&self, limit: usize) {
        poll_fn(|cx| {
            let state = self.shared.state.borrow();
            if state.end.is_some() || state.bytes <= limit {
                return Poll::Ready(());
            }
            drop(state);
            self.shared.space.register(cx.waker());
            Poll::Pending
        })
        .await
    }

    /// Peek at the front item without removing it.
    pub fn peek(&self) -> Option<Vec<u8>> {
        self.shared.state.borrow().queue.front().cloned()
    }

    /// Wait until at least one item is queued (returns `true`) or the queue
    /// ends without further data (returns `false`).
    pub async fn wait_data(&self) -> bool {
        poll_fn(|cx| {
            let state = self.shared.state.borrow();
            if !state.queue.is_empty() {
                return Poll::Ready(true);
            }
            if state.end.is_some() {
                return Poll::Ready(false);
            }
            drop(state);
            self.shared.ready.register(cx.waker());
            Poll::Pending
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// ChannelStream: stream pushed from the tunnel into an HTTP response body
// ---------------------------------------------------------------------------

struct ChanState {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
    waker: Option<Waker>,
    space: Option<Waker>,
    closed: bool,
    failed: bool,
}

#[derive(Clone)]
pub struct ChannelSink {
    shared: Rc<RefCell<ChanState>>,
}

pub struct ChannelStream {
    shared: Rc<RefCell<ChanState>>,
}

pub fn channel() -> (ChannelSink, ChannelStream) {
    let shared = Rc::new(RefCell::new(ChanState {
        queue: VecDeque::new(),
        bytes: 0,
        waker: None,
        space: None,
        closed: false,
        failed: false,
    }));
    (
        ChannelSink {
            shared: shared.clone(),
        },
        ChannelStream { shared },
    )
}

impl ChannelSink {
    /// Enqueue a chunk, waiting when the consumer is more than
    /// `XHTTP_WRITE_WINDOW` bytes behind (mirrors the IdentityTransformStream
    /// highWaterMark of 1 MiB in worker.js).
    pub async fn send(&self, bytes: Vec<u8>) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut pending = Some(bytes);
        poll_fn(|cx| {
            let mut state = self.shared.borrow_mut();
            if state.closed || state.failed {
                return Poll::Ready(Err(Error::from("response stream closed")));
            }
            let data = match pending.take() {
                Some(data) => data,
                None => return Poll::Ready(Ok(())),
            };
            if state.bytes < XHTTP_WRITE_WINDOW {
                state.bytes += data.len();
                state.queue.push_back(data);
                if let Some(w) = state.waker.take() {
                    w.wake();
                }
                Poll::Ready(Ok(()))
            } else {
                pending = Some(data);
                state.space = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    pub fn finish(&self) {
        let mut state = self.shared.borrow_mut();
        state.closed = true;
        if let Some(w) = state.waker.take() {
            w.wake();
        }
        if let Some(w) = state.space.take() {
            w.wake();
        }
    }

    pub fn fail(&self) {
        let mut state = self.shared.borrow_mut();
        state.failed = true;
        state.queue.clear();
        state.bytes = 0;
        if let Some(w) = state.waker.take() {
            w.wake();
        }
        if let Some(w) = state.space.take() {
            w.wake();
        }
    }
}

impl Stream for ChannelStream {
    type Item = Result<Vec<u8>>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let mut state = self.shared.borrow_mut();
        if let Some(item) = state.queue.pop_front() {
            state.bytes = state.bytes.saturating_sub(item.len());
            if let Some(w) = state.space.take() {
                w.wake();
            }
            return Poll::Ready(Some(Ok(item)));
        }
        if state.failed {
            return Poll::Ready(Some(Err(Error::from("tunnel failed"))));
        }
        if state.closed {
            return Poll::Ready(None);
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for ChannelStream {
    fn drop(&mut self) {
        // The runtime dropped the response body (client went away); unblock any
        // tunnel task waiting for write space so it can shut down instead of
        // holding the upstream socket forever.
        let mut state = self.shared.borrow_mut();
        state.closed = true;
        if let Some(w) = state.waker.take() {
            w.wake();
        }
        if let Some(w) = state.space.take() {
            w.wake();
        }
    }
}

// ---------------------------------------------------------------------------
// XHTTP client channel: pump the request body into a QueueInput
// ---------------------------------------------------------------------------

pub struct XhttpIo {
    pub input: QueueInput,
    pub sink: ChannelSink,
}

/// Create an xhttp io + the response stream together. The request body is
/// pumped into `input` with 1 MiB of backpressure, matching worker.js.
pub fn xhttp_channel(body: worker::ByteStream) -> (XhttpIo, ChannelStream) {
    let input = QueueInput::new();
    let queue = input.clone();
    worker::wasm_bindgen_futures::spawn_local(async move {
        let mut body = body;
        loop {
            queue.wait_below(XHTTP_READ_WINDOW).await;
            if queue.finished() {
                break;
            }
            match body.next().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    if !queue.push(chunk) {
                        break;
                    }
                }
                Some(Err(_)) | None => {
                    queue.end_with(Ok(()));
                    break;
                }
            }
        }
    });
    let (sink, stream) = channel();
    (XhttpIo { input, sink }, stream)
}

// ---------------------------------------------------------------------------
// WsOut: reusable send buffer over the accepted WebSocket
// ---------------------------------------------------------------------------

pub struct WsOut {
    raw: web_sys::WebSocket,
    send_fn: worker::js_sys::Function,
    buf: Uint8Array,
}

async fn wait_ws_drain(ws: &WebSocket) {
    loop {
        let amount = ws.as_ref().buffered_amount();
        if amount <= 262_144 {
            return;
        }
        let delay = if amount > 524_288 { 8 } else { 2 };
        Delay::from(std::time::Duration::from_millis(delay)).await;
        if ws.as_ref().buffered_amount() <= 65_536 {
            return;
        }
    }
}

impl WsOut {
    pub fn new(ws: &WebSocket) -> Result<Self> {
        let raw: web_sys::WebSocket = ws.as_ref().clone();
        let raw_js: &JsValue = raw.unchecked_ref();
        let send = worker::js_sys::Reflect::get(raw_js, &JsValue::from_str("send"))?;
        let send_fn: worker::js_sys::Function = send.dyn_into()?;
        let ab = worker::js_sys::ArrayBuffer::new(WS_SEND_BUFFER as u32);
        let buf = Uint8Array::new(&ab);
        Ok(Self { raw, send_fn, buf })
    }

    pub async fn send(&self, ws: &WebSocket, data: &[u8]) -> Result<()> {
        wait_ws_drain(ws).await;
        let owned;
        let view = if data.len() <= WS_SEND_BUFFER {
            let view = self.buf.subarray(0, data.len() as u32);
            view.copy_from(data);
            view
        } else {
            owned = Uint8Array::from(data);
            owned.clone()
        };
        let view_js: &JsValue = view.unchecked_ref();
        let raw_js: &JsValue = self.raw.unchecked_ref();
        self.send_fn
            .call1(raw_js, view_js)
            .map_err(|e| Error::from(format!("{e:?}")))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Io: client transport abstraction shared by WS and XHTTP runs
// ---------------------------------------------------------------------------

pub enum Io {
    Ws {
        ws: WebSocket,
        input: WsInput,
        out: WsOut,
    },
    Xhttp {
        input: QueueInput,
        sink: ChannelSink,
    },
    JsXhttp {
        input: QueueInput,
        writable: JsValue,
    },
}

impl Io {
    pub fn ws(ws: WebSocket) -> Result<Self> {
        let input = WsInput::listen(&ws)?;
        let out = WsOut::new(&ws)?;
        Ok(Io::Ws { ws, input, out })
    }

    pub fn input(&self) -> QueueInput {
        match self {
            Io::Ws { input, .. } => input.queue(),
            Io::Xhttp { input, .. } => input.clone(),
            Io::JsXhttp { input, .. } => input.clone(),
        }
    }

    pub fn is_ws(&self) -> bool {
        matches!(self, Io::Ws { .. })
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Io::Ws { ws, out, .. } => out.send(ws, data).await,
            Io::Xhttp { sink, .. } => sink.send(data.to_vec()).await,
            Io::JsXhttp { writable, .. } => crate::pump::xhttp_write(writable, data).await,
        }
    }

    pub fn finish(&mut self) {
        match self {
            Io::Xhttp { sink, .. } => sink.finish(),
            Io::JsXhttp { writable, .. } => {
                let w = writable.clone();
                worker::wasm_bindgen_futures::spawn_local(async move {
                    crate::pump::xhttp_close(&w).await;
                });
            }
            _ => {}
        }
    }

    pub fn fail(&mut self, message: &str) {
        match self {
            Io::Xhttp { sink, .. } => sink.fail(),
            Io::JsXhttp { writable, .. } => crate::pump::xhttp_abort(writable, message),
            _ => {}
        }
    }
}
