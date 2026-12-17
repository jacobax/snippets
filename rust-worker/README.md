# cf-worker-proxy-rs

`worker.js` 的 Rust（workers-rs 0.9）移植版：VLESS / Trojan / Shadowsocks，WebSocket 与 xhttp 传输，
direct / socks5 / http(s) / https(ip) / sstp / turn(s) 落地，UDP:53 DNS、`!txt`、SNI/AI 路由等行为与 `worker.js` 对齐。

## 功能

| 能力 | 状态 |
| --- | --- |
| VLESS over WS（early data：`Sec-WebSocket-Protocol` / `Referer`，响应前缀 `[ver,0]`） | ✅ |
| VLESS over xhttp（`POST` + `application/grpc*` / `application/octet-stream`，响应头 `Content-Type/grpc-status/X-Accel-Buffering/Cache-Control`，1 MiB `highWaterMark` 背压） | ✅ |
| Trojan（SHA-224 hex 密码 56B + `\r\n` + cmd + atyp/addr/port + `\r\n`） | ✅ |
| Shadowsocks（AES-128-GCM，MD5(UUID) 主密钥 + HKDF-SHA1 `ss-subkey`，LE nonce 计数器，分片 ≤16383，salt 交换） | ✅（WS；xhttp 仅 `none` 明文，见下） |
| UDP:53 DNS（VLESS `cmd=2`，保留 2 字节长度前缀语义）：走 DoH POST（`cloudflare-dns.com/dns-query`，`application/dns-message`） | ✅（WS + xhttp） |
| 路径路由 `/{任意}=proxy`、`?auto=`、`?global=`（header / query / `%3Fglobal=`）、`?ed=` | ✅ |
| 代理类型：`host:port`、`socks5://`、`http://`、`https://domain`（运行时 `secureTransport`）、`https://ip` / `!ip`（JS 内置 TLS 客户端，同 `worker.js`） | ✅ |
| 内置 TLS 客户端：TLS 1.3（x25519 + AES-128/256-GCM）+ TLS 1.2 回落（ECDHE x25519 + AES-GCM，RSA/ECDSA 套件），不校验证书；`https://ip` / `!ip` 的握手 + CONNECT + 数据泵在 JS（`src/tls.js`），`turns://ip` 在 Rust（`src/tls.rs`） | ✅ |
| 直连优先 + `dft` 60s 记忆；失败回落 `resolve_proxy()`（`global=1` / `auto=0` / HKG+AI 判定）；显式 IP + 空负载时先乐观直连、再等 200ms 嗅探 SSL SNI | ✅ |
| `!txt`：TXT 解析代理串（随机选一条，失败回落 `direct domain:443`） | ✅ |
| `turn://` / `turns://`（Allocate 401 重试 + MD5 鉴权 + CreatePermission/ChannelBind + 第二条连接 type-11 + attr42 令牌 + 残留数据） | ✅ |
| `sstp://`（`secureTransport: on` + SSTP_DUPLEX_POST + LCP/PAP/IPCP + 自建 TCP-over-IP 帧） | ✅ |
| WS `allowHalfOpen`、WS 出向背压（`bufferedAmount` 高/低水位）、xhttp 双向 1 MiB 背压与半关闭 | ✅ |
| 协议嗅探队列（≤16KB）、`!txt`/DoH 缓存 180s、首包 15s 超时关闭、下行 256KB 合批 / 上行 32KB 合批 | ✅ |

### 与 `worker.js` 的差异

1. **SS over xhttp**：`worker.js` 的 xhttp 只解析 VLESS/Trojan（SS 仅 WS）。本实现 xhttp 额外支持 **SS `none`（明文 SOCKS5 头）**：请求体以 ATYP（1/3/4）开头且 **path 含 UUID** 时启用（无 UUID 的 SS 请求被拒绝，避免开放代理）；SS AEAD（AES-128-GCM）仍只走 WS。
2. **WebSocket 回显 `Sec-WebSocket-Protocol`**：兼容浏览器 xray 客户端（JS 版只在响应头里清空 extensions）。
3. **xhttp 半关闭**：请求体结束时只关闭上行（Rust 管道 `shutdown` 发 FIN；JS TLS 流发 TLS close_notify），响应流继续下行，符合 TCP 语义。
4. **UDP:53 DNS 走 DoH**：`worker.js` 用 raw TCP `1.1.1.1:53`，在真实 CF Workers 上出向 53 被禁，DoH POST 为等价可用路径。

## 代码结构

- `src/lib.rs`：`fetch` 入口（WS 升级 / xhttp 分流 / 204 / 500），early data、subprotocol 回显
- `src/protocol.rs`：UUID 常量、VLESS/Trojan/SOCKS5 头解析、协议嗅探、SNI 解析、early data、代理串/路径/路由解析
- `src/dns.rs`：DoH JSON（`cloudflare-dns.com/dns-query`，180s 线程本地缓存）、A/TXT 记录
- `src/ss.rs`：Shadowsocks AEAD（AES-128-GCM，WebCrypto）加解密与分片
- `src/ws.rs`：WS 消息输入（克隆 `EventTarget`，`message/close/error` 监听，写入共享队列）
- `src/io.rs`：`QueueInput`（有界、可等待/预读）、`ChannelSink/ChannelStream`（xhttp 响应流，带写背压）、`WsOut`、`Io` 抽象
- `src/fastio.rs`：直接持有 `cloudflare:sockets` 的持久 reader/writer（绕过 workers-rs `Socket` 每 4KB 重建 reader 的开销），支持写半关闭
- `src/tls.rs`：TLS 1.3 + TLS 1.2 客户端（RustCrypto：x25519-dalek / aes-gcm / hmac / sha2），用于 `turns://ip`
- `src/tls.js`：`worker.js` 的 `TlsClient`（WebCrypto TLS 1.3/1.2）+ `tlsProxy`（`https://ip` / `!ip` 握手 + CONNECT + 流包装），由 `pump.rs` 调用
- `src/connect.rs`：直连 / socks5 / HTTP(S) CONNECT / tunnel 管道（支持半关闭）
- `src/turn.rs`：STUN 构造/解析、Allocate 鉴权、CreatePermission/ChannelBind、type-11、双连接数据泵
- `src/sstp.rs`：SSTP 会话（SSTP_DUPLEX_POST、LCP/PAP/IPCP）、IPv4/TCP 帧编解码与校验和
- `src/tunnel.rs`：协议分类、`!txt`/`dft`/SNI/AI、`connect_target`、上下行泵、UDP:53 DNS、WS/xhttp 入口
- `src/pump.js` + `src/pump.rs`：数据泵 JS 直通（`worker.js` 的 `gt()`/`bt()`/`dt()`/`vt()` 移植）：WS 与 xhttp 在分类/连接后把 socket（或 `src/tls.js` 的 TLS 流）+ 流 + 状态交给 JS，热路径不再跨 wasm↔JS 边界；xhttp 的 TURN/SSTP 落地保留 Rust 泵（`Io::JsXhttp` 写 JS 响应流）

## 部署

仓库已包含预构建产物 `build/`（`index.js` + `index_bg.wasm`），**无需 Rust 环境**：

```bash
wrangler deploy          # 需已登录 / 提供 CLOUDFLARE_API_TOKEN
```

也可以直接在 Cloudflare Dashboard 上传 `build/` 目录。

### 从源码构建（修改代码后）

```bash
cargo install worker-build --version "^0.9" --locked
rustup target add wasm32-unknown-unknown
worker-build --release          # 产物在 build/
wrangler deploy
```

构建环境需要 Rust ≥ 1.80、`cc`、`libssl-dev`、`pkg-config`。

### 修改 UUID

默认 UUID 与 `worker.js` 一致（`495c7195-85b8-498a-bf20-2ea9ce9175b5`）。如需更换：

1. 修改 `src/protocol.rs` 里的 `UUID`（16 字节数组）和 `UUID_STR`（字符串），两处保持一致；
2. 重新 `worker-build --release` 后再 `wrangler deploy`；
3. 客户端节点里的 UUID 同步改成新的。

### 部署 workflow（GitHub Actions）

`.github/workflows/rust-worker.yml` 为手动触发的部署 workflow（Actions → Deploy rust-worker → Run workflow）：重新构建、上传构建产物并 `wrangler deploy`。需在仓库 Settings → Secrets and variables → Actions 里配置：

- `CLOUDFLARE_API_TOKEN`（Workers 编辑权限）
- `CLOUDFLARE_ACCOUNT_ID`

不需要的话删掉该 workflow 即可。

## 使用

节点格式与 `worker.js` 一致（UUID `495c7195-85b8-498a-bf20-2ea9ce9175b5`），例如：

```
vless://495c7195-85b8-498a-bf20-2ea9ce9175b5@www.shopify.com:443?security=tls&encryption=none&type=ws&path=%2Ffdip%3D1.2.3.4%3A443%3Fed%3D2560#direct
vless://495c7195-85b8-498a-bf20-2ea9ce9175b5@www.shopify.com:443?security=tls&encryption=none&type=ws&path=%2Ffdip%3Dhttps%3A%2F%2F1.2.3.4%3A443%3Fglobal%3D1%26ed%3D2560#https-ip
# xhttp：type=xhttp 或 splithttp，path 一致（POST application/grpc 或 application/octet-stream）
# turn / sstp / socks5 / !txt 直接写在 = 后面，例如 /x=turn%3A%2F%2Fuser%3Apass%401.2.3.4%3A3478?global=1
```

## 注意事项

1. `sstp://` 依赖运行时 `connect(..., secureTransport: "on")`，需要目标有可信证书；本地自签 mock 无法验证，未做端到端联调。
2. `turn://` 协议细节严格照 `worker.js`（未加 4 字节 TCP 帧头、方法号 10 的 ChannelBind、attr 42 令牌），仅与该实现对应的服务端兼容。
3. 临时预览账号（`wrangler deploy --temporary`）禁止出向 `connect()`，必须部署到自己的 Cloudflare 账号。
4. xhttp 的流式请求体在真实 CF 上会被边缘缓冲到请求结束才交给 Worker（原版 `worker.js` 同样），需要用 h2/gRPC 客户端；本地 workerd 正常。
