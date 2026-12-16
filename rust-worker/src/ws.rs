use worker::js_sys::{ArrayBuffer, Uint8Array};
use worker::wasm_bindgen::{closure::Closure, JsCast, JsValue};
use worker::web_sys::{Event, EventTarget, MessageEvent};
use worker::{Error, Result, WebSocket};

use crate::io::QueueInput;

type Listener = (&'static str, Closure<dyn FnMut(Event)>);

/// Receives binary WebSocket messages into a shared [`QueueInput`].
///
/// Mirrors worker.js: browser `MessageEvent.data` is converted to bytes; any
/// non-binary payload is ignored. The target is cloned so this type has no
/// lifetime parameter, and listeners are removed on drop.
pub struct WsInput {
    target: EventTarget,
    queue: QueueInput,
    listeners: Vec<Listener>,
}

impl WsInput {
    pub fn listen(ws: &WebSocket) -> Result<Self> {
        let raw: &web_sys::WebSocket = ws.as_ref();
        let target: EventTarget = raw.unchecked_ref::<EventTarget>().clone();
        let mut input = Self {
            target,
            queue: QueueInput::new(),
            listeners: Vec::with_capacity(3),
        };
        let queue = input.queue.clone();
        input.add_listener("message", move |event| {
            let data = event.unchecked_into::<MessageEvent>().data();
            let bytes = if let Ok(buffer) = data.clone().dyn_into::<ArrayBuffer>() {
                Uint8Array::new(&buffer).to_vec()
            } else if let Ok(view) = data.dyn_into::<Uint8Array>() {
                view.to_vec()
            } else {
                return;
            };
            if !bytes.is_empty() {
                queue.push(bytes);
            }
        })?;
        let queue = input.queue.clone();
        input.add_listener("close", move |_| {
            queue.end_with(Ok(()));
        })?;
        let queue = input.queue.clone();
        input.add_listener("error", move |_| {
            queue.end_with(Err("WebSocket error"));
        })?;
        Ok(input)
    }

    fn add_listener(
        &mut self,
        name: &'static str,
        listener: impl Fn(Event) + 'static,
    ) -> Result<()> {
        let callback = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
            listener(event);
        });
        self.target
            .add_event_listener_with_callback(name, callback.as_ref().unchecked_ref())?;
        self.listeners.push((name, callback));
        Ok(())
    }

    pub fn queue(&self) -> QueueInput {
        self.queue.clone()
    }

    pub fn end_with(&self, result: std::result::Result<(), &'static str>) {
        self.queue.end_with(result);
    }
}

impl Drop for WsInput {
    fn drop(&mut self) {
        for (name, callback) in &self.listeners {
            let _ = self
                .target
                .remove_event_listener_with_callback(name, callback.as_ref().unchecked_ref());
        }
    }
}

/// Accepts the server side of the pair with `allowHalfOpen: true` so the runtime
/// does not close the outgoing side when a peer Close frame arrives.
pub fn accept_half_open(ws: &WebSocket) -> Result<()> {
    let raw: &JsValue = ws.as_ref().unchecked_ref();
    let accept = worker::js_sys::Reflect::get(raw, &JsValue::from_str("accept"))
        .map_err(Error::from)?;
    let accept: worker::js_sys::Function = accept.dyn_into().map_err(Error::from)?;
    let options = worker::js_sys::Object::new();
    worker::js_sys::Reflect::set(&options, &JsValue::from_str("allowHalfOpen"), &JsValue::TRUE)
        .map_err(Error::from)?;
    let result = accept.call1(raw, &options);
    match result {
        Ok(_) => Ok(()),
        Err(_) => ws.accept(),
    }
}
