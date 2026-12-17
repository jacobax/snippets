// WebSocket data pump for the Rust worker (hot path in JS, like worker.js).
//
// The Rust data path crosses the wasm<->JS boundary once per ~4 KB socket
// chunk (~2.6x the CPU of worker.js); handing the socket, the WebSocket and
// (for Shadowsocks) the cipher state to this module means wasm only awaits one
// promise per connection. The logic is a port of worker.js `gt()` (download),
// `bt()` (upload) and `dt()`/`pt()` (SS AEAD over WebCrypto).

const SEND_BUF = 262144; // batch buffer (worker.js s=262144)
const READ_MAX = 65536; // max BYOB read size (worker.js r=65536)
const HIGH = 262144; // ws.bufferedAmount high water mark
const LOW = 65536; // low water mark
const UP_BUF = 32768; // upload batching buffer
const SS_MAX = 16383; // max SS AEAD chunk payload
const SS_INFO = new TextEncoder().encode('ss-subkey');

function nonceInc(n) {
  for (let i = 0; i < 12; i++) {
    n[i] = (n[i] + 1) & 255;
    if (n[i]) break;
  }
}

// HKDF-SHA1 (worker.js `ft`): PRK = HMAC(salt, master), OKM = HMAC(PRK, info||1)
async function ssSubkey(master, salt) {
  const zero = new Uint8Array(20);
  const base = await crypto.subtle.importKey('raw', salt.length ? salt : zero, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const prk = await crypto.subtle.sign('HMAC', base, master);
  const hk = await crypto.subtle.importKey('raw', prk, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const info = new Uint8Array(SS_INFO.length + 1);
  info.set(SS_INFO, 0);
  info[SS_INFO.length] = 1;
  const okm = await crypto.subtle.sign('HMAC', hk, info);
  return new Uint8Array(okm).slice(0, 16);
}

export function wsPump(ws, socket, initial, ss) {
  const ssOn = !!ss;
  return new Promise((resolve) => {
    let done = false;
    const finish = (code) => {
      if (done) return;
      done = true;
      try {
        ws.close(code);
      } catch {}
      try {
        writer.close().catch(() => {});
      } catch {}
      resolve();
    };

    // ---- upload: ws messages -> (SS decrypt) -> socket writer --------------
    const writer = socket.writable.getWriter();
    const upBuf = new Uint8Array(UP_BUF);
    let upFilled = 0;
    let upTimer = 0;
    let upChain = Promise.resolve();
    const upFlush = () => {
      if (upTimer) {
        clearTimeout(upTimer);
        upTimer = 0;
      }
      if (!upFilled) return;
      const out = upBuf.slice(0, upFilled);
      upFilled = 0;
      upChain = upChain.then(() => writer.write(out)).catch(() => finish(1011));
    };
    const upPush = (chunk) => {
      if (done || !chunk.byteLength) return;
      const n = chunk.byteLength;
      if (n >= UP_BUF) {
        upFlush();
        upChain = upChain.then(() => writer.write(chunk)).catch(() => finish(1011));
        return;
      }
      if (upFilled + n > UP_BUF) upFlush();
      upBuf.set(chunk, upFilled);
      upFilled += n;
      if (upFilled === UP_BUF) upFlush();
      else if (!upTimer) upTimer = setTimeout(upFlush, 0);
    };

    // SS decrypt state (ciphertext in -> plaintext out), exported by ss.rs
    let decKey = null;
    let decNonce = null;
    let decBuf = null;
    let decPlen = -1;
    let decChain = Promise.resolve();
    if (ssOn) {
      decKey = ss.key;
      decNonce = new Uint8Array(ss.nonce);
      decBuf = new Uint8Array(ss.buf);
      decPlen = ss.plen;
    }
    const decOpen = async (data) => {
      const iv = decNonce.slice();
      nonceInc(decNonce);
      try {
        return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, decKey, data));
      } catch {
        return null;
      }
    };
    const decFeed = (chunk) => {
      decChain = decChain
        .then(async () => {
          if (done) return;
          const merged = new Uint8Array(decBuf.length + chunk.length);
          merged.set(decBuf, 0);
          merged.set(chunk, decBuf.length);
          decBuf = merged;
          let off = 0;
          for (;;) {
            if (decPlen < 0) {
              if (decBuf.length - off < 18) break;
              const plain = await decOpen(decBuf.subarray(off, off + 18));
              if (!plain || plain.length !== 2) {
                finish(1011);
                return;
              }
              decPlen = (plain[0] << 8) | plain[1];
              off += 18;
            }
            if (decBuf.length - off < decPlen + 16) break;
            const payload = await decOpen(decBuf.subarray(off, off + decPlen + 16));
            if (!payload) {
              finish(1011);
              return;
            }
            off += decPlen + 16;
            decPlen = -1;
            if (payload.length) {
              upChain = upChain.then(() => writer.write(payload)).catch(() => finish(1011));
            }
          }
          if (off) decBuf = decBuf.slice(off);
        })
        .catch(() => finish(1011));
    };

    const onMessage = (ev) => {
      const d = ev.data;
      let chunk;
      if (d instanceof ArrayBuffer) chunk = new Uint8Array(d);
      else if (ArrayBuffer.isView(d)) chunk = new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
      else return;
      if (!chunk.byteLength) return;
      if (ssOn) decFeed(chunk);
      else upPush(chunk);
    };
    const onClose = () => {
      upFlush();
      if (done) return;
      done = true;
      try {
        writer.close().catch(() => {});
      } catch {}
      resolve();
    };
    ws.addEventListener('message', onMessage);
    ws.addEventListener('close', onClose);
    ws.addEventListener('error', onClose);

    // Payload that Rust already read while classifying the protocol header.
    if (initial && initial.byteLength) {
      upChain = upChain.then(() => writer.write(initial)).catch(() => finish(1011));
    }

    // ---- download: socket readable -> (SS encrypt) -> ws.send --------------
    (async () => {
      let reader;
      let byob = true;
      try {
        reader = socket.readable.getReader({ mode: 'byob' });
      } catch {
        reader = socket.readable.getReader();
        byob = false;
      }
      const u = new Uint8Array(SEND_BUF); // send buffer (never handed to a read)
      let w = new ArrayBuffer(READ_MAX); // scratch buffer for BYOB reads
      let filled = 0;
      let timer = 0;
      let first = true;
      // SS encrypt state (plaintext in -> ciphertext out, salt on first use)
      let encCk = null;
      let encNonce = null;
      const master = ssOn ? new Uint8Array(ss.master) : null;
      const ssEncrypt = async (plain) => {
        const parts = [];
        if (!encCk) {
          const salt = crypto.getRandomValues(new Uint8Array(16));
          const sub = await ssSubkey(master, salt);
          encCk = await crypto.subtle.importKey('raw', sub, { name: 'AES-GCM' }, false, ['encrypt']);
          encNonce = new Uint8Array(12);
          parts.push(salt);
        }
        for (let i = 0; i < plain.length; i += SS_MAX) {
          const piece = plain.subarray(i, Math.min(i + SS_MAX, plain.length));
          const len = new Uint8Array(2);
          len[0] = piece.length >> 8;
          len[1] = piece.length & 255;
          const iv1 = encNonce.slice();
          nonceInc(encNonce);
          const iv2 = encNonce.slice();
          nonceInc(encNonce);
          parts.push(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv1 }, encCk, len)));
          parts.push(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv2 }, encCk, piece)));
        }
        let total = 0;
        for (const p of parts) total += p.length;
        const out = new Uint8Array(total);
        let pos = 0;
        for (const p of parts) {
          out.set(p, pos);
          pos += p.length;
        }
        return out;
      };
      let sendChain = Promise.resolve();
      const flush = () => {
        if (timer) {
          clearTimeout(timer);
          timer = 0;
        }
        if (!filled) return;
        if (ssOn) {
          const plain = u.slice(0, filled);
          filled = 0;
          sendChain = sendChain
            .then(async () => {
              const enc = await ssEncrypt(plain);
              if (ws.readyState === 1) ws.send(enc);
            })
            .catch(() => finish(1011));
        } else {
          const view = u.subarray(0, filled);
          filled = 0;
          if (ws.readyState === 1) {
            try {
              ws.send(view);
            } catch {
              finish(1011);
            }
          }
        }
      };
      const drain = async () => {
        while (!done && ws.readyState === 1 && ws.bufferedAmount > HIGH) {
          await (globalThis.scheduler && globalThis.scheduler.wait
            ? globalThis.scheduler.wait(ws.bufferedAmount > 2 * HIGH ? 8 : 2)
            : new Promise((r) => setTimeout(r, 2)));
          if (ws.bufferedAmount <= LOW) break;
        }
      };
      try {
        while (!done && ws.readyState === 1) {
          if (ws.bufferedAmount > HIGH) await drain();
          const want = Math.min(READ_MAX, SEND_BUF - filled);
          let res;
          if (byob) {
            // BYOB detaches the buffer passed in; the stream hands it back in
            // `value.buffer`, so keep the scratch buffer in sync.
            res = await reader.read(new Uint8Array(w, 0, want));
            if (res.done) break;
            w = res.value.buffer;
          } else {
            res = await reader.read();
            if (res.done) break;
          }
          const chunk = res.value;
          const n = chunk.byteLength || 0;
          if (!n) continue;
          if (filled + n > SEND_BUF) flush();
          u.set(chunk, filled);
          filled += n;
          const wasFirst = first;
          first = false;
          if (wasFirst || filled + READ_MAX > SEND_BUF) flush();
          else if (!timer) timer = setTimeout(flush, 0);
        }
      } catch {}
      flush();
      if (ssOn) await sendChain.catch(() => {});
      finish(1000);
    })();
  });
}

export function xhttpBridge() {
  const o = { highWaterMark: 1048576 };
  if (typeof IdentityTransformStream === 'function') {
    const t = new IdentityTransformStream(o);
    return [t.readable, t.writable];
  }
  const t = new TransformStream({}, o, o);
  return [t.readable, t.writable];
}

export function xhttpReader(s) {
  return s.getReader();
}

export function xhttpRead(r) {
  return r.read(new Uint8Array(65536)).then(
    (x) => (x.done ? null : x.value),
    () => null
  );
}

export function xhttpPump(r, w, sock, init, pre) {
  return new Promise((res) => {
    let done = false;
    let rw = null;
    const fin = () => {
      if (done) return;
      done = true;
      try {
        if (rw) rw.close().catch(() => {});
      } catch {}
      try {
        sock.close().catch(() => {});
      } catch {}
      res();
    };
    rw = w.getWriter();
    const sw = sock.writable.getWriter();
    if (pre && pre.byteLength) rw.write(pre).catch(() => fin());
    (async () => {
      if (init && init.byteLength) await sw.write(init);
      for (;;) {
        const x = await r.read(new Uint8Array(65536));
        const v = x.value;
        if (v && v.byteLength) await sw.write(v);
        if (x.done) break;
      }
      try {
        await sw.close();
      } catch {}
    })().catch(() => fin());
    (async () => {
      let sr;
      let byob = true;
      try {
        sr = sock.readable.getReader({ mode: 'byob' });
      } catch {
        sr = sock.readable.getReader();
        byob = false;
      }
      let buf = new ArrayBuffer(65536);
      for (;;) {
        let x;
        if (byob) {
          x = await sr.read(new Uint8Array(buf));
          if (x.value && x.value.byteLength) await rw.write(x.value);
          if (x.done) break;
          buf = x.value.buffer;
        } else {
          x = await sr.read();
          if (x.value && x.value.byteLength) await rw.write(x.value);
          if (x.done) break;
        }
      }
      try {
        await rw.close();
      } catch {}
      fin();
    })().catch(() => fin());
  });
}

export function xhttpWrite(w, d) {
  const x = w.getWriter();
  return x.write(d).finally(() => {
    try {
      x.releaseLock();
    } catch {}
  });
}

export function xhttpClose(w) {
  const x = w.getWriter();
  return x.close().catch(() => {});
}

export function xhttpAbort(w, reason) {
  try {
    w.getWriter().abort(reason).catch(() => {});
  } catch {}
}
