//! Shadowsocks AEAD (SIP004) stream wrapper, mirroring worker.js `dt` / `pt`.
//!
//! AES-128-GCM goes through WebCrypto (`crypto.subtle`) exactly like worker.js:
//! wasm has no AES hardware acceleration, so the RustCrypto implementation was
//! ~4x the CPU of the native one.

use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use worker::js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;

use crate::protocol::UUID_STR;

const INFO: &[u8] = b"ss-subkey";
const MAX_BUF: usize = 262144;
const MAX_CHUNK: usize = 16383;

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut buf = [0u8; 20];
    buf.copy_from_slice(&out);
    buf
}

/// HKDF-SHA1 as in worker.js `ft`: PRK = HMAC-SHA1(key=salt, msg=master),
/// OKM = HMAC-SHA1(PRK, info || 0x01) truncated to 16 bytes. An empty salt is
/// replaced by 20 zero bytes, matching the JS `e.length ? e : T`.
fn derive_subkey(master: &[u8; 16], salt: &[u8]) -> [u8; 16] {
    let zero = [0u8; 20];
    let key: &[u8] = if salt.is_empty() { &zero } else { salt };
    let prk = hmac_sha1(key, master);
    let mut data = Vec::with_capacity(20 + INFO.len() + 1);
    data.extend_from_slice(INFO);
    data.push(1);
    let block = hmac_sha1(&prk, &data);
    let mut key = [0u8; 16];
    key.copy_from_slice(&block[..16]);
    key
}

fn master_key() -> [u8; 16] {
    let digest = Md5::digest(UUID_STR.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn random_bytes(len: usize) -> Result<Vec<u8>, ()> {
    let global = worker::js_sys::global();
    let crypto = Reflect::get(&global, &JsValue::from_str("crypto")).map_err(|_| ())?;
    let fun = Reflect::get(&crypto, &JsValue::from_str("getRandomValues")).map_err(|_| ())?;
    let fun: Function = fun.dyn_into().map_err(|_| ())?;
    let arr = Uint8Array::new_with_length(len as u32);
    fun.call1(&crypto, &arr).map_err(|_| ())?;
    let mut out = vec![0u8; len];
    arr.copy_to(&mut out);
    Ok(out)
}

fn get(obj: &JsValue, name: &str) -> Result<JsValue, ()> {
    Reflect::get(obj, &JsValue::from_str(name)).map_err(|_| ())
}

/// AES-128-GCM counter over WebCrypto, same nonce layout as worker.js `pt`.
struct WebCtr {
    subtle: JsValue,
    key: JsValue,
    nonce: [u8; 12],
}

impl WebCtr {
    async fn new(key_bytes: &[u8; 16]) -> Result<Self, ()> {
        let global = worker::js_sys::global();
        let crypto = get(&global, "crypto")?;
        let subtle = get(&crypto, "subtle")?;
        let import: Function = get(&subtle, "importKey")?.dyn_into().map_err(|_| ())?;
        let alg = Object::new();
        Reflect::set(
            &alg,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|_| ())?;
        let usages = Array::of2(
            &JsValue::from_str("encrypt"),
            &JsValue::from_str("decrypt"),
        );
        let key_data = Uint8Array::from(&key_bytes[..]);
        let args = Array::of5(
            &JsValue::from_str("raw"),
            key_data.as_ref(),
            alg.as_ref(),
            &JsValue::FALSE,
            usages.as_ref(),
        );
        let promise = Reflect::apply(&import, &subtle, &args).map_err(|_| ())?;
        let key = JsFuture::from(Promise::from(promise))
            .await
            .map_err(|_| ())?;
        Ok(Self {
            subtle,
            key,
            nonce: [0u8; 12],
        })
    }

    fn inc(&mut self) {
        for i in 0..12 {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
    }

    async fn run(&self, op: &str, nonce: &[u8; 12], data: &[u8]) -> Result<Vec<u8>, ()> {
        let f: Function = get(&self.subtle, op)?.dyn_into().map_err(|_| ())?;
        let params = Object::new();
        Reflect::set(
            &params,
            &JsValue::from_str("name"),
            &JsValue::from_str("AES-GCM"),
        )
        .map_err(|_| ())?;
        let iv = Uint8Array::from(&nonce[..]);
        Reflect::set(&params, &JsValue::from_str("iv"), iv.as_ref()).map_err(|_| ())?;
        Reflect::set(
            &params,
            &JsValue::from_str("tagLength"),
            &JsValue::from(128u32),
        )
        .map_err(|_| ())?;
        let input = Uint8Array::from(data);
        let args = Array::of3(params.as_ref(), &self.key, input.as_ref());
        let promise = Reflect::apply(&f, &self.subtle, &args).map_err(|_| ())?;
        let out = JsFuture::from(Promise::from(promise))
            .await
            .map_err(|_| ())?;
        let arr = Uint8Array::new(&out);
        let mut v = vec![0u8; arr.length() as usize];
        arr.copy_to(&mut v);
        Ok(v)
    }

    async fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, ()> {
        let nonce = self.nonce;
        self.inc();
        self.run("encrypt", &nonce, data).await
    }

    async fn open(&mut self, data: &[u8]) -> Result<Vec<u8>, ()> {
        let nonce = self.nonce;
        let out = self.run("decrypt", &nonce, data).await?;
        self.inc();
        Ok(out)
    }
}

pub struct SsCipher {
    master: [u8; 16],
    dec: Option<WebCtr>,
    buf: Vec<u8>,
    plen: Option<usize>,
    enc: Option<WebCtr>,
}

impl SsCipher {
    pub fn new() -> Self {
        Self {
            master: master_key(),
            dec: None,
            buf: Vec::new(),
            plen: None,
            enc: None,
        }
    }

    /// True once the decrypt key is derived (i.e. the first chunk was seen).
    pub fn has_state(&self) -> bool {
        self.dec.is_some()
    }

    /// Append raw ciphertext that is still pending (hand-off to the JS pump).
    pub fn push_raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Export decrypt state + master key for `pump.js`.
    pub fn export_for_pump(&self) -> Option<JsValue> {
        let dec = self.dec.as_ref()?;
        let obj = Object::new();
        Reflect::set(&obj, &JsValue::from_str("key"), &dec.key).ok()?;
        let nonce = Uint8Array::from(&dec.nonce[..]);
        Reflect::set(&obj, &JsValue::from_str("nonce"), nonce.as_ref()).ok()?;
        let buf = Uint8Array::from(&self.buf[..]);
        Reflect::set(&obj, &JsValue::from_str("buf"), buf.as_ref()).ok()?;
        let plen: i32 = match self.plen {
            Some(v) => v as i32,
            None => -1,
        };
        Reflect::set(&obj, &JsValue::from_str("plen"), &JsValue::from(plen)).ok()?;
        let master = Uint8Array::from(&self.master[..]);
        Reflect::set(&obj, &JsValue::from_str("master"), master.as_ref()).ok()?;
        Some(obj.into())
    }

    /// Feed raw bytes from the client; returns decrypted plaintext chunks.
    pub async fn decrypt(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        self.buf.extend_from_slice(chunk);
        if self.buf.len() > MAX_BUF {
            return Err(());
        }
        let mut out = Vec::new();
        if self.dec.is_none() {
            if self.buf.len() < 16 {
                return Ok(out);
            }
            let salt: Vec<u8> = self.buf.drain(..16).collect();
            let subkey = derive_subkey(&self.master, &salt);
            self.dec = Some(WebCtr::new(&subkey).await?);
        }
        loop {
            match self.plen {
                None => {
                    if self.buf.len() < 18 {
                        break;
                    }
                    let block: Vec<u8> = self.buf.drain(..18).collect();
                    let plain = self.dec.as_mut().unwrap().open(&block).await?;
                    if plain.len() != 2 {
                        return Err(());
                    }
                    let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                    self.plen = Some(len);
                }
                Some(len) => {
                    let need = len + 16;
                    if self.buf.len() < need {
                        break;
                    }
                    let block: Vec<u8> = self.buf.drain(..need).collect();
                    let plain = self.dec.as_mut().unwrap().open(&block).await?;
                    self.plen = None;
                    if !plain.is_empty() {
                        out.push(plain);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Encrypt plaintext for the server; emits the salt on first use.
    pub async fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        if self.enc.is_none() {
            let salt = random_bytes(16)?;
            let mut salt_arr = [0u8; 16];
            salt_arr.copy_from_slice(&salt);
            let subkey = derive_subkey(&self.master, &salt_arr);
            out.extend_from_slice(&salt);
            self.enc = Some(WebCtr::new(&subkey).await?);
        }
        for piece in data.chunks(MAX_CHUNK) {
            let len = piece.len() as u16;
            let len_bytes = len.to_be_bytes();
            let enc_len = self.enc.as_mut().unwrap().seal(&len_bytes).await?;
            let enc_payload = self.enc.as_mut().unwrap().seal(piece).await?;
            out.extend_from_slice(&enc_len);
            out.extend_from_slice(&enc_payload);
        }
        Ok(out)
    }
}
