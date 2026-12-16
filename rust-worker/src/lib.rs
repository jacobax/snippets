mod connect;
mod dns;
mod fastio;
mod io;
mod protocol;
mod ss;
mod sstp;
mod tls;
mod tunnel;
mod pump;
mod turn;
mod ws;

use worker::web_sys::BinaryType;
use worker::{event, Context, Env, Method, Request, Response, Result, WebSocketPair};

const MAX_EARLY_DATA: usize = 8192;

#[event(start)]
fn start() {
    std::panic::set_hook(Box::new(|info| {
        worker::console_error!("RUST PANIC: {info}");
    }));
}

#[event(fetch)]
async fn fetch(mut req: Request, _env: Env, _ctx: Context) -> Result<Response> {
    match handle(&mut req).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("fetch error: {error}");
            Ok(Response::empty()?.with_status(500))
        }
    }
}

async fn handle(req: &mut Request) -> Result<Response> {
    let upgrade = req.headers().get("Upgrade")?;
    let content_type = req.headers().get("content-type")?.unwrap_or_default();
    let global_header = req.headers().get("global")?;
    let protocol_header = req.headers().get("Sec-WebSocket-Protocol")?;
    let referer = req.headers().get("Referer")?;
    let host_header = req.headers().get("Host")?.unwrap_or_default();
    let url = req.url()?;
    let method = req.method();
    let colo = req.cf().map(|cf| cf.colo()).unwrap_or_default();

    let is_websocket = upgrade
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let base_ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_xhttp = method == Method::Post
        && (base_ct.starts_with("application/grpc") || base_ct == "application/octet-stream");
    if !is_websocket && !is_xhttp {
        return Ok(Response::empty()?.with_status(204));
    }

    let route = protocol::parse_route(&url, global_header);
    if is_xhttp && !is_websocket {
        return tunnel::handle_xhttp(req, route, colo).await;
    }

    let early = protocol::early_data_from_headers(
        protocol_header.as_deref(),
        referer.as_deref(),
        &host_header,
    )
    .filter(|data| data.len() <= MAX_EARLY_DATA);
    let echo = protocol_header
        .as_deref()
        .and_then(protocol::early_data_token)
        .map(str::to_owned);

    let pair = WebSocketPair::new()?;
    let WebSocketPair { client, server } = pair;
    server.as_ref().set_binary_type(BinaryType::Arraybuffer);
    ws::accept_half_open(&server)?;

    let mut response = Response::from_websocket(client)?;
    if let Some(token) = echo {
        response.headers_mut().set("Sec-WebSocket-Protocol", &token)?;
    }
    response
        .headers_mut()
        .set("Sec-WebSocket-Extensions", "")?;

    worker::wasm_bindgen_futures::spawn_local(async move {
        let outcome = tunnel::run_ws(server.clone(), early, route, colo).await;
        let code = match &outcome {
            Ok(()) => 1000,
            Err(error) => {
                worker::console_error!("tunnel error: {error}");
                1011
            }
        };
        let _ = server.close(Some(code), None::<&str>);
    });

    Ok(response)
}
