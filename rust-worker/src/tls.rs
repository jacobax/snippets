//! Minimal TLS 1.3 client (X25519 + AES-128/256-GCM), no certificate verification.
//! Mirrors the built-in `TlsClient` used by worker.js for `https://ip` landings.

use std::io;

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use worker::js_sys::Uint8Array;
use worker::wasm_bindgen::{JsCast, JsValue};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub fn io_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_owned())
}

fn js_err(value: JsValue) -> io::Error {
    let msg = if let Some(s) = value.as_string() {
        s
    } else {
        format!("{value:?}")
    };
    io::Error::new(io::ErrorKind::Other, msg)
}

fn random_bytes(len: usize) -> io::Result<Vec<u8>> {
    let global = worker::js_sys::global();
    let crypto = worker::js_sys::Reflect::get(&global, &JsValue::from_str("crypto")).map_err(js_err)?;
    let fun = worker::js_sys::Reflect::get(&crypto, &JsValue::from_str("getRandomValues")).map_err(js_err)?;
    let fun: worker::js_sys::Function = fun.dyn_into().map_err(js_err)?;
    let arr = Uint8Array::new_with_length(len as u32);
    fun.call1(&crypto, &arr).map_err(js_err)?;
    let mut out = vec![0u8; len];
    arr.copy_to(&mut out);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
}

impl Cipher {
    fn from_id(id: u16) -> io::Result<Self> {
        match id {
            0x1301 | 0xc02f | 0xc02b => Ok(Self::Aes128GcmSha256),
            0x1302 | 0xc030 | 0xc02c => Ok(Self::Aes256GcmSha384),
            _ => Err(io_err("unsupported cipher suite")),
        }
    }
    fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
        }
    }
    fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 => 32,
        }
    }
}

#[derive(Clone)]
enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Hasher {
    fn new(cipher: Cipher) -> Self {
        match cipher {
            Cipher::Aes128GcmSha256 => Hasher::Sha256(Sha256::new()),
            Cipher::Aes256GcmSha384 => Hasher::Sha384(Sha384::new()),
        }
    }
    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
        }
    }
    fn finish(&self) -> Vec<u8> {
        match self {
            Hasher::Sha256(h) => h.clone().finalize().to_vec(),
            Hasher::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

fn hmac_hash(hash_len: usize, key: &[u8], data: &[u8]) -> Vec<u8> {
    if hash_len == 48 {
        let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
        m.update(data);
        m.finalize().into_bytes().to_vec()
    } else {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }
}

fn hkdf_extract(hash_len: usize, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac_hash(hash_len, salt, ikm)
}

fn hkdf_expand(hash_len: usize, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut data = Vec::with_capacity(t.len() + info.len() + 1);
        data.extend_from_slice(&t);
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac_hash(hash_len, prk, &data);
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn expand_label(hash_len: usize, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full_label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash_len, secret, &info, len)
}

fn derive_secret(hash_len: usize, secret: &[u8], label: &str, transcript_hash: &[u8]) -> Vec<u8> {
    expand_label(hash_len, secret, label, transcript_hash, hash_len)
}

enum AeadKey {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
}

impl AeadKey {
    fn new(cipher: Cipher, key: &[u8]) -> io::Result<Self> {
        match cipher {
            Cipher::Aes128GcmSha256 => Ok(Self::Aes128(
                Aes128Gcm::new_from_slice(key).map_err(|_| io_err("aes128 key"))?,
            )),
            Cipher::Aes256GcmSha384 => Ok(Self::Aes256(
                Aes256Gcm::new_from_slice(key).map_err(|_| io_err("aes256 key"))?,
            )),
        }
    }
    fn seal(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = GenericArray::from_slice(nonce);
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::Aes128(c) => c.encrypt(n, payload),
            Self::Aes256(c) => c.encrypt(n, payload),
        }
        .map_err(|_| io_err("tls encrypt failed"))
    }
    fn open(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let n = GenericArray::from_slice(nonce);
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::Aes128(c) => c.decrypt(n, payload),
            Self::Aes256(c) => c.decrypt(n, payload),
        }
        .map_err(|_| io_err("tls decrypt failed"))
    }
}

#[derive(Clone)]
struct Tls13Keys {
    cipher: Cipher,
    secret: Vec<u8>,
    key: std::rc::Rc<AeadKey>,
    iv: [u8; 12],
    seq: u64,
}

impl Tls13Keys {
    fn from_secret(cipher: Cipher, secret: &[u8]) -> io::Result<Self> {
        let hash_len = cipher.hash_len();
        let key = expand_label(hash_len, secret, "key", &[], cipher.key_len());
        let iv = expand_label(hash_len, secret, "iv", &[], 12);
        let mut iv_arr = [0u8; 12];
        iv_arr.copy_from_slice(&iv);
        Ok(Self {
            cipher,
            secret: secret.to_vec(),
            key: std::rc::Rc::new(AeadKey::new(cipher, &key)?),
            iv: iv_arr,
            seq: 0,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        let s = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= s[i];
        }
        n
    }

    fn seal_record(&mut self, inner_type: u8, content: &[u8]) -> io::Result<Vec<u8>> {
        let inner_len = content.len() + 1;
        let ct_len = inner_len + 16;
        let mut rec = Vec::with_capacity(5 + ct_len);
        rec.extend_from_slice(&[0x17, 0x03, 0x03]);
        rec.extend_from_slice(&(ct_len as u16).to_be_bytes());
        let mut plain = Vec::with_capacity(inner_len);
        plain.extend_from_slice(content);
        plain.push(inner_type);
        let nonce = self.nonce();
        let aad = [0x17u8, 0x03, 0x03, ((ct_len >> 8) & 0xff) as u8, (ct_len & 0xff) as u8];
        let ct = self.key.seal(&nonce, &plain, &aad)?;
        rec.extend_from_slice(&ct);
        self.seq += 1;
        Ok(rec)
    }

    fn open_record(&mut self, hdr: &[u8; 5], body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if hdr[0] != 23 {
            return Err(io_err("not an application_data record"));
        }
        let nonce = self.nonce();
        let pt = self.key.open(&nonce, body, hdr)?;
        self.seq += 1;
        let mut end = pt.len();
        while end > 0 && pt[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io_err("empty inner plaintext"));
        }
        let inner_type = pt[end - 1];
        Ok((inner_type, pt[..end - 1].to_vec()))
    }

    /// KeyUpdate: derive the next traffic secret.
    fn update(&mut self) -> io::Result<()> {
        let hash_len = self.cipher.hash_len();
        let secret = expand_label(hash_len, &self.secret, "traffic upd", &[], hash_len);
        *self = Self::from_secret(self.cipher, &secret)?;
        Ok(())
    }
}

/// TLS 1.2 AES-GCM traffic keys: fixed 4-byte IV + 8-byte explicit nonce.
#[derive(Clone)]
struct Tls12Keys {
    key: std::rc::Rc<AeadKey>,
    fixed_iv: [u8; 4],
    seq: u64,
}

impl Tls12Keys {
    fn new(cipher: Cipher, key_bytes: &[u8], fixed_iv: [u8; 4]) -> io::Result<Self> {
        Ok(Self {
            key: std::rc::Rc::new(AeadKey::new(cipher, key_bytes)?),
            fixed_iv,
            seq: 0,
        })
    }

    fn seal_record(&mut self, outer_type: u8, content: &[u8]) -> io::Result<Vec<u8>> {
        let seq = self.seq.to_be_bytes();
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.fixed_iv);
        nonce[4..].copy_from_slice(&seq);
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq);
        aad[8] = outer_type;
        aad[9] = 3;
        aad[10] = 3;
        aad[11..13].copy_from_slice(&(content.len() as u16).to_be_bytes());
        let ct = self.key.seal(&nonce, content, &aad)?;
        let mut rec = Vec::with_capacity(5 + 8 + ct.len());
        rec.extend_from_slice(&[outer_type, 3, 3]);
        rec.extend_from_slice(&((8 + ct.len()) as u16).to_be_bytes());
        rec.extend_from_slice(&seq);
        rec.extend_from_slice(&ct);
        self.seq += 1;
        Ok(rec)
    }

    fn open_record(&mut self, hdr: &[u8; 5], body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if body.len() < 24 {
            return Err(io_err("tls12 record too short"));
        }
        let explicit = &body[..8];
        let ct = &body[8..];
        let pt_len = ct.len() - 16;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.fixed_iv);
        nonce[4..].copy_from_slice(explicit);
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&self.seq.to_be_bytes());
        aad[8] = hdr[0];
        aad[9] = hdr[1];
        aad[10] = hdr[2];
        aad[11..13].copy_from_slice(&(pt_len as u16).to_be_bytes());
        let pt = self.key.open(&nonce, ct, &aad)?;
        self.seq += 1;
        Ok((hdr[0], pt))
    }
}

#[derive(Clone)]
enum KeysInner {
    V13(Tls13Keys),
    V12(Tls12Keys),
}

#[derive(Clone)]
pub struct TrafficKeys {
    inner: KeysInner,
}

impl TrafficKeys {
    fn from_secret(cipher: Cipher, secret: &[u8]) -> io::Result<Self> {
        Ok(Self {
            inner: KeysInner::V13(Tls13Keys::from_secret(cipher, secret)?),
        })
    }

    fn from_tls12(cipher: Cipher, key: &[u8], iv: [u8; 4]) -> io::Result<Self> {
        Ok(Self {
            inner: KeysInner::V12(Tls12Keys::new(cipher, key, iv)?),
        })
    }

    fn seal_record(&mut self, typ: u8, content: &[u8]) -> io::Result<Vec<u8>> {
        match &mut self.inner {
            KeysInner::V13(k) => k.seal_record(typ, content),
            KeysInner::V12(k) => k.seal_record(typ, content),
        }
    }

    fn open_record(&mut self, hdr: &[u8; 5], body: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        match &mut self.inner {
            KeysInner::V13(k) => k.open_record(hdr, body),
            KeysInner::V12(k) => k.open_record(hdr, body),
        }
    }

    fn update(&mut self) -> io::Result<()> {
        match &mut self.inner {
            KeysInner::V13(k) => k.update(),
            KeysInner::V12(_) => Ok(()),
        }
    }

}

pub struct TlsKeys {
    pub read: TrafficKeys,
    pub write: TrafficKeys,
}

fn handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((body.len() >> 16) & 0xff) as u8);
    out.push(((body.len() >> 8) & 0xff) as u8);
    out.push((body.len() & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn build_client_hello(
    random: &[u8; 32],
    session_id: &[u8; 32],
    pubkey: &[u8; 32],
    server_name: &str,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(320);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    // TLS 1.3 suites followed by TLS 1.2 ECDHE AES-GCM suites (RSA and ECDSA).
    let suites: [u16; 6] = [0x1301, 0x1302, 0xc02f, 0xc030, 0xc02b, 0xc02c];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression methods

    let mut ext = Vec::with_capacity(256);
    // server_name (skip for IP literals, per RFC 6066)
    let is_ip = crate::protocol::is_ipv4(server_name) || server_name.contains(':');
    if !is_ip && !server_name.is_empty() {
        let host = server_name.as_bytes();
        ext.extend_from_slice(&[0x00, 0x00]);
        let list_len = (host.len() + 3) as u16;
        let ext_len = list_len + 2;
        ext.extend_from_slice(&ext_len.to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00); // host_name
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);
    }
    // ec_point_formats: uncompressed only
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // supported_groups: x25519, secp256r1
    ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // signature_algorithms
    let sig_algs: [u16; 9] = [
        0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603,
    ];
    ext.extend_from_slice(&[0x00, 0x0d]);
    ext.extend_from_slice(&((sig_algs.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        ext.extend_from_slice(&alg.to_be_bytes());
    }
    // supported_versions: TLS 1.3, TLS 1.2
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // psk_key_exchange_modes: psk_dhe_ke
    ext.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // key_share: one x25519 share
    ext.extend_from_slice(&[0x00, 0x33]);
    ext.extend_from_slice(&38u16.to_be_bytes());
    ext.extend_from_slice(&36u16.to_be_bytes());
    ext.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
    ext.extend_from_slice(pubkey);

    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    handshake_msg(0x01, &body)
}

async fn read_exact<S: AsyncRead + Unpin>(s: &mut S, buf: &mut [u8]) -> io::Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = s.read(&mut buf[off..]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tls eof"));
        }
        off += n;
    }
    Ok(())
}

async fn read_record<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    read_exact(s, &mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 17408 {
        return Err(io_err("tls record too large"));
    }
    let mut body = vec![0u8; len];
    read_exact(s, &mut body).await?;
    Ok((hdr, body))
}

async fn write_record<S: AsyncWrite + Unpin>(s: &mut S, typ: u8, body: &[u8]) -> io::Result<()> {
    let mut rec = Vec::with_capacity(5 + body.len());
    rec.push(typ);
    rec.extend_from_slice(&[0x03, 0x03]);
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(body);
    s.write_all(&rec).await
}

fn take_handshake(buf: &mut Vec<u8>) -> io::Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let msg: Vec<u8> = buf.drain(..4 + len).collect();
    Ok(Some((msg[0], msg)))
}

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

struct ServerHello {
    cipher: Cipher,
    tls13: bool,
    random: [u8; 32],
    pubkey: Option<[u8; 32]>,
}

fn parse_server_hello(msg: &[u8]) -> io::Result<ServerHello> {
    // msg: full handshake message including 4-byte header
    if msg.len() < 4 + 2 + 32 + 1 + 2 + 1 + 2 {
        return Err(io_err("short server hello"));
    }
    let body = &msg[4..];
    if body[0..2] != [0x03, 0x03] {
        return Err(io_err("bad server hello version"));
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    if random == HRR_RANDOM {
        return Err(io_err("hello retry request unsupported"));
    }
    let mut pos = 34;
    let sid_len = usize::from(body[pos]);
    pos += 1 + sid_len;
    if body.len() < pos + 3 {
        return Err(io_err("short server hello 2"));
    }
    let cipher_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    let compression = body[pos];
    pos += 1;
    if compression != 0 {
        return Err(io_err("bad compression"));
    }
    let cipher = Cipher::from_id(cipher_id)?;
    let mut sv = 0x0303u16;
    let mut pubkey: Option<[u8; 32]> = None;
    if body.len() >= pos + 2 {
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_len).min(body.len());
        while pos + 4 <= ext_end {
            let typ = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + len > ext_end {
                return Err(io_err("bad extension length"));
            }
            match typ {
                0x002b => {
                    if len == 2 {
                        sv = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    }
                }
                0x0033 => {
                    if len < 4 {
                        return Err(io_err("bad key share"));
                    }
                    let group = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    let klen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                    if klen != 32 || len < 4 + 32 {
                        return Err(io_err("bad key share length"));
                    }
                    if group != 0x001d {
                        return Err(io_err("unsupported key share group"));
                    }
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&body[pos + 4..pos + 36]);
                    pubkey = Some(pk);
                }
                _ => {}
            }
            pos += len;
        }
    }
    let tls13 = sv == 0x0304 || (cipher_id & 0xff00) == 0x1300;
    Ok(ServerHello {
        cipher,
        tls13,
        random,
        pubkey,
    })
}

fn p_hash(hash_len: usize, secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + hash_len);
    let mut a = hmac_hash(hash_len, secret, seed);
    while out.len() < out_len {
        let mut data = Vec::with_capacity(a.len() + seed.len());
        data.extend_from_slice(&a);
        data.extend_from_slice(seed);
        out.extend_from_slice(&hmac_hash(hash_len, secret, &data));
        a = hmac_hash(hash_len, secret, &a);
    }
    out.truncate(out_len);
    out
}

fn split_parts(
    cipher: Cipher,
    master: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> io::Result<(TrafficKeys, TrafficKeys)> {
    let hash_len = cipher.hash_len();
    let key_len = cipher.key_len();
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(b"key expansion");
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let kb = p_hash(hash_len, master, &seed, 2 * key_len + 8);
    let cw_key = &kb[..key_len];
    let sw_key = &kb[key_len..2 * key_len];
    let mut c_iv = [0u8; 4];
    c_iv.copy_from_slice(&kb[2 * key_len..2 * key_len + 4]);
    let mut s_iv = [0u8; 4];
    s_iv.copy_from_slice(&kb[2 * key_len + 4..2 * key_len + 8]);
    let write = TrafficKeys::from_tls12(cipher, cw_key, c_iv)?;
    let read = TrafficKeys::from_tls12(cipher, sw_key, s_iv)?;
    Ok((read, write))
}

async fn handshake_tls12<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ch_msg: &[u8],
    sh_msg: &[u8],
    sh: &ServerHello,
    ch_random: &[u8; 32],
    secret: &StaticSecret,
    mut pending: Vec<u8>,
) -> io::Result<TlsKeys> {
    let cipher = sh.cipher;
    let hash_len = cipher.hash_len();
    let mut th = Hasher::new(cipher);
    th.update(ch_msg);
    th.update(sh_msg);

    let mut server_pub: Option<[u8; 32]> = None;
    loop {
        while let Some((typ, msg)) = take_handshake(&mut pending)? {
            if typ == 12 {
                // ServerKeyExchange: curve_type(1)=3, named_curve(2), pubkey_len(1), pubkey
                let b = &msg[4..];
                if b.len() < 4 || b[0] != 3 {
                    return Err(io_err("bad tls12 server key exchange"));
                }
                let curve = u16::from_be_bytes([b[1], b[2]]);
                if curve != 0x001d {
                    return Err(io_err("unsupported tls12 curve"));
                }
                let klen = usize::from(b[3]);
                if klen != 32 || b.len() < 4 + 32 {
                    return Err(io_err("bad tls12 server key"));
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&b[4..36]);
                server_pub = Some(pk);
            }
            th.update(&msg);
            if typ == 14 {
                // ServerHelloDone
                let server_pub = server_pub.ok_or_else(|| io_err("tls12 missing server key"))?;
                let shared = secret.diffie_hellman(&X25519PublicKey::from(server_pub));
                if !shared.was_contributory() {
                    return Err(io_err("bad x25519 shared secret"));
                }
                let mut seed = Vec::with_capacity(64);
                seed.extend_from_slice(b"master secret");
                seed.extend_from_slice(ch_random);
                seed.extend_from_slice(&sh.random);
                let master = p_hash(hash_len, shared.as_bytes(), &seed, 48);
                let (mut read, mut write) = split_parts(cipher, &master, ch_random, &sh.random)?;

                // ClientKeyExchange (x25519: 1-byte length + 32-byte public key)
                let public = X25519PublicKey::from(secret);
                let mut cke_body = Vec::with_capacity(33);
                cke_body.push(32);
                cke_body.extend_from_slice(public.as_bytes());
                let cke = handshake_msg(16, &cke_body);
                write_record(stream, 22, &cke).await?;
                th.update(&cke);

                // ChangeCipherSpec
                write_record(stream, 20, &[1]).await?;

                // Finished (encrypted)
                let transcript = th.finish();
                let mut fin_seed = Vec::with_capacity(16 + transcript.len());
                fin_seed.extend_from_slice(b"client finished");
                fin_seed.extend_from_slice(&transcript);
                let verify = p_hash(hash_len, &master, &fin_seed, 12);
                let fin = handshake_msg(20, &verify);
                let rec = write.seal_record(0x16, &fin)?;
                stream.write_all(&rec).await?;
                stream.flush().await?;

                // Wait for server ChangeCipherSpec and verify its Finished record
                let mut got_ccs = false;
                loop {
                    let (hdr, body) = read_record(stream).await?;
                    match hdr[0] {
                        20 => {
                            got_ccs = true;
                        }
                        21 => return Err(io_err("tls alert during handshake")),
                        22 | 23 if got_ccs => {
                            let _ = read.open_record(&hdr, &body)?;
                            break;
                        }
                        _ => continue,
                    }
                }
                return Ok(TlsKeys { read, write });
            }
        }
        let (hdr, body) = read_record(stream).await?;
        match hdr[0] {
            20 => continue,
            21 => return Err(io_err("tls alert during handshake")),
            22 => pending.extend_from_slice(&body),
            _ => return Err(io_err("unexpected record during handshake")),
        }
    }
}

async fn handshake_tls13<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ch_msg: &[u8],
    sh_msg: &[u8],
    sh: &ServerHello,
    secret: &StaticSecret,
    mut hs_buf: Vec<u8>,
) -> io::Result<TlsKeys> {
    let cipher = sh.cipher;
    let hash_len = cipher.hash_len();
    let server_pub = sh.pubkey.ok_or_else(|| io_err("no key share in server hello"))?;

    let mut th = Hasher::new(cipher);
    th.update(ch_msg);
    th.update(sh_msg);
    let transcript_ch_sh = th.finish();

    let zeros = vec![0u8; hash_len];
    let empty_hash = Hasher::new(cipher).finish();
    let early_secret = hkdf_extract(hash_len, &zeros, &zeros);
    let derived = derive_secret(hash_len, &early_secret, "derived", &empty_hash);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(server_pub));
    if !shared.was_contributory() {
        return Err(io_err("bad x25519 shared secret"));
    }
    let handshake_secret = hkdf_extract(hash_len, &derived, shared.as_bytes());
    let c_hs = derive_secret(hash_len, &handshake_secret, "c hs traffic", &transcript_ch_sh);
    let s_hs = derive_secret(hash_len, &handshake_secret, "s hs traffic", &transcript_ch_sh);
    let mut read_hs = TrafficKeys::from_secret(cipher, &s_hs)?;
    let mut write_hs = TrafficKeys::from_secret(cipher, &c_hs)?;

    // --- Server encrypted handshake flight ---
    loop {
        if let Some((typ, msg)) = take_handshake(&mut hs_buf)? {
            match typ {
                0x08 | 0x0b | 0x0f => {
                    // EncryptedExtensions, Certificate, CertificateVerify: not verified
                    th.update(&msg);
                }
                0x14 => {
                    let before = th.finish();
                    let finished_key = expand_label(hash_len, &s_hs, "finished", &[], hash_len);
                    let expect = hmac_hash(hash_len, &finished_key, &before);
                    if msg.len() != 4 + hash_len || msg[4..] != expect[..] {
                        return Err(io_err("bad server finished"));
                    }
                    th.update(&msg);
                    break;
                }
                0x0d => return Err(io_err("client certificate requested: unsupported")),
                _ => th.update(&msg),
            }
            continue;
        }
        let (hdr, body) = read_record(stream).await?;
        match hdr[0] {
            20 => continue,
            21 => return Err(io_err("tls alert during handshake")),
            23 => {
                let (inner, content) = read_hs.open_record(&hdr, &body)?;
                match inner {
                    0x16 => hs_buf.extend_from_slice(&content),
                    0x15 => return Err(io_err("tls alert during handshake")),
                    _ => return Err(io_err("unexpected inner content type")),
                }
            }
            _ => return Err(io_err("unexpected record during handshake")),
        }
    }

    // --- Application traffic secrets ---
    let derived2 = derive_secret(hash_len, &handshake_secret, "derived", &empty_hash);
    let master = hkdf_extract(hash_len, &derived2, &zeros);
    let transcript_sf = th.finish();
    let c_ap = derive_secret(hash_len, &master, "c ap traffic", &transcript_sf);
    let s_ap = derive_secret(hash_len, &master, "s ap traffic", &transcript_sf);

    // --- Client Finished ---
    let cf_key = expand_label(hash_len, &c_hs, "finished", &[], hash_len);
    let verify = hmac_hash(hash_len, &cf_key, &transcript_sf);
    let fin_msg = handshake_msg(0x14, &verify);
    let record = write_hs.seal_record(0x16, &fin_msg)?;
    stream.write_all(&record).await?;
    stream.flush().await?;

    Ok(TlsKeys {
        read: TrafficKeys::from_secret(cipher, &s_ap)?,
        write: TrafficKeys::from_secret(cipher, &c_ap)?,
    })
}

/// Runs a full TLS 1.3 (or TLS 1.2 fallback) client handshake. The returned
/// keys can be used to split the connection into a [`TlsReader`] and
/// [`TlsWriter`].
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server_name: &str,
) -> io::Result<TlsKeys> {
    let ch_random_vec = random_bytes(32)?;
    let mut ch_random = [0u8; 32];
    ch_random.copy_from_slice(&ch_random_vec);
    let sid_vec = random_bytes(32)?;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&sid_vec);
    let priv_vec = random_bytes(32)?;
    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(&priv_vec);
    let secret = StaticSecret::from(priv_bytes);
    let public = X25519PublicKey::from(&secret);

    let ch_msg = build_client_hello(&ch_random, &session_id, public.as_bytes(), server_name);
    write_record(stream, 22, &ch_msg).await?;
    stream.flush().await?;

    // --- ServerHello ---
    let mut hs_pending: Vec<u8> = Vec::new();
    let sh_msg = loop {
        let (hdr, body) = read_record(stream).await?;
        match hdr[0] {
            20 => continue, // change_cipher_spec
            21 => return Err(io_err("tls alert during handshake")),
            22 => {
                hs_pending.extend_from_slice(&body);
                if let Some((typ, msg)) = take_handshake(&mut hs_pending)? {
                    if typ != 0x02 {
                        return Err(io_err("expected server hello"));
                    }
                    break msg;
                }
            }
            _ => return Err(io_err("unexpected record during handshake")),
        }
    };
    let sh = parse_server_hello(&sh_msg)?;
    if sh.tls13 {
        handshake_tls13(stream, &ch_msg, &sh_msg, &sh, &secret, hs_pending).await
    } else {
        handshake_tls12(stream, &ch_msg, &sh_msg, &sh, &ch_random, &secret, hs_pending).await
    }
}

pub struct TlsReader<R> {
    inner: R,
    keys: TrafficKeys,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: AsyncRead + Unpin> TlsReader<R> {
    pub fn new(inner: R, keys: TrafficKeys) -> Self {
        Self {
            inner,
            keys,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Push bytes that were already read (e.g. after the HTTP CONNECT header) back
    /// in front of the stream.
    pub fn into_inner(self) -> R {
        self.inner
    }

    pub fn prepend(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut merged = Vec::with_capacity(data.len() + self.buf.len() - self.pos);
        merged.extend_from_slice(data);
        merged.extend_from_slice(&self.buf[self.pos..]);
        self.buf = merged;
        self.pos = 0;
    }

    pub async fn read_plain(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        loop {
            let (hdr, body) = read_record(&mut self.inner).await?;
            match hdr[0] {
                20 => continue,
                21 => {
                    // plaintext alert
                    return Ok(0);
                }
                22 | 23 => {
                    let (inner, content) = self.keys.open_record(&hdr, &body)?;
                    match inner {
                        0x17 => {
                            if content.is_empty() {
                                continue;
                            }
                            let n = content.len().min(out.len());
                            out[..n].copy_from_slice(&content[..n]);
                            if n < content.len() {
                                self.buf = content;
                                self.pos = n;
                            }
                            return Ok(n);
                        }
                        0x15 => {
                            // alert: treat close_notify as EOF
                            return Ok(0);
                        }
                        0x16 => {
                            // post-handshake messages: NewSessionTicket / KeyUpdate
                            let mut buf = content;
                            while let Some((typ, _msg)) = take_handshake(&mut buf)? {
                                if typ == 0x18 {
                                    self.keys.update()?;
                                }
                            }
                            continue;
                        }
                        _ => continue,
                    }
                }
                _ => return Err(io_err("unexpected record type")),
            }
        }
    }
}

pub struct TlsWriter<W> {
    inner: W,
    keys: TrafficKeys,
}

impl<W: AsyncWrite + Unpin> TlsWriter<W> {
    pub fn new(inner: W, keys: TrafficKeys) -> Self {
        Self { inner, keys }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    pub async fn write_plain(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(16384) {
            let rec = self.keys.seal_record(0x17, chunk)?;
            self.inner.write_all(&rec).await?;
        }
        self.inner.flush().await
    }

    /// Half-close the underlying transport (stops writing; reading may continue
    /// on the matching [`TlsReader`]). Matches worker.js: no close_notify, since
    /// many servers treat it as a full close and drop pending responses.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.flush().await?;
        self.inner.shutdown().await
    }
}
