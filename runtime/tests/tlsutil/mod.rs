//! Helpers the crypto tests share. This is test code and never goes into the runtime.
#![allow(dead_code)]

use rand_core::{CryptoRng, Error, RngCore};
use std::io::Read;
use std::net::TcpStream;
use std::path::PathBuf;

pub fn vector_file(name: &str) -> serde_json::Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing {path:?}, run tests/fetch-vectors.sh"));
    serde_json::from_str(&text).unwrap()
}

pub fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

pub fn js(v: &serde_json::Value) -> &str {
    v.as_str().unwrap()
}

/// A generator that hands out bytes from a list, so a test knows what the code under test draws
pub struct Scripted {
    bytes: Vec<u8>,
    at: usize,
}

impl Scripted {
    pub fn new(bytes: Vec<u8>) -> Self {
        Scripted { bytes, at: 0 }
    }
}

impl RngCore for Scripted {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.at + dest.len();
        assert!(end <= self.bytes.len(), "the scripted generator ran out");
        dest.copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Scripted {}

/// Reads one DER element at the start of `d` and gives its tag, its content and the rest
pub fn der(d: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = d[0];
    let (len, hdr) = if d[1] < 0x80 {
        (d[1] as usize, 2)
    } else {
        let n = (d[1] & 0x7f) as usize;
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | d[2 + i] as usize;
        }
        (l, 2 + n)
    };
    (tag, &d[hdr..hdr + len], &d[hdr + len..])
}

/// Reads one DER element and gives the whole element including its header, then the rest
pub fn der_whole(d: &[u8]) -> (&[u8], &[u8]) {
    let (_, c, rest) = der(d);
    let used = d.len() - rest.len();
    let _ = c;
    (&d[..used], rest)
}

/// Takes the key bits out of a SubjectPublicKeyInfo. For RSA they are a PKCS#1 RSAPublicKey
/// and for EC they are the SEC1 point.
pub fn spki_key(spki: &[u8]) -> Vec<u8> {
    let (_, seq, _) = der(spki);
    let (_, _alg, rest) = der(seq);
    let (tag, bits, _) = der(rest);
    assert_eq!(tag, 3);
    bits[1..].to_vec()
}

/// The pieces of a certificate that signature checks need
pub struct Cert<'a> {
    pub tbs: &'a [u8],
    pub spki: &'a [u8],
    pub sig: &'a [u8],
}

pub fn parse_cert(cert: &[u8]) -> Cert<'_> {
    let (_, body, _) = der(cert);
    let (tbs, rest) = der_whole(body);
    let (_, sigalg, rest) = der(rest);
    let _ = sigalg;
    let (_, sigbits, _) = der(rest);
    // TBSCertificate: [0] version, serial, sigalg, issuer, validity, subject, spki
    let (_, t, _) = der(tbs);
    let mut cur = t;
    if cur[0] == 0xa0 {
        cur = der(cur).2;
    }
    for _ in 0..5 {
        cur = der(cur).2;
    }
    let (spki, _) = der_whole(cur);
    Cert { tbs, spki, sig: &sigbits[1..] }
}

pub fn server(var: &str) -> Option<TcpStream> {
    match std::env::var(var) {
        Ok(addr) => {
            let s = TcpStream::connect(&addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
            s.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
            Some(s)
        }
        Err(_) => {
            eprintln!("skipped: {var} is not set, run tests/run-handshakes.sh");
            None
        }
    }
}

pub fn read_exact(s: &mut TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; n];
    match s.read_exact(&mut v) {
        Ok(()) => Some(v),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => None,
        Err(e) => panic!("read: {e}"),
    }
}

/// Reads one record. It gives the type, the version and the body, or None at the end.
pub fn read_record(s: &mut TcpStream) -> Option<(u8, [u8; 2], Vec<u8>)> {
    let hdr = read_exact(s, 5)?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let body = read_exact(s, len).expect("a record ended early");
    Some((hdr[0], [hdr[1], hdr[2]], body))
}

pub fn record(ty: u8, version: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut r = vec![ty, version[0], version[1]];
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

pub fn u24(n: usize) -> [u8; 3] {
    [(n >> 16) as u8, (n >> 8) as u8, n as u8]
}

pub fn handshake_msg(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![ty];
    m.extend_from_slice(&u24(body.len()));
    m.extend_from_slice(body);
    m
}

/// Splits handshake messages out of a buffer and returns each with its header
pub fn take_messages(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = vec![];
    while buf.len() >= 4 {
        let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
        if buf.len() < 4 + len {
            break;
        }
        out.push(buf.drain(..4 + len).collect());
    }
    out
}

pub fn cert_chain(msg_body: &[u8], skip_context: bool) -> Vec<Vec<u8>> {
    let mut b = msg_body;
    if skip_context {
        b = &b[1 + b[0] as usize..];
    }
    let total = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
    let mut list = &b[3..3 + total];
    let mut certs = vec![];
    while !list.is_empty() {
        let n = ((list[0] as usize) << 16) | ((list[1] as usize) << 8) | list[2] as usize;
        certs.push(list[3..3 + n].to_vec());
        list = &list[3 + n..];
        if skip_context {
            let e = u16::from_be_bytes([list[0], list[1]]) as usize;
            list = &list[2 + e..];
        }
    }
    certs
}

pub fn anchor(var: &str) -> Vec<u8> {
    let path = std::env::var(var).unwrap();
    let pem = std::fs::read_to_string(path).unwrap();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    use base64_lite::decode;
    decode(&b64)
}

pub mod base64_lite {
    pub fn decode(s: &str) -> Vec<u8> {
        let val = |c: u8| match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => 255,
        };
        let mut out = vec![];
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes() {
            let v = val(c);
            if v == 255 {
                continue;
            }
            acc = (acc << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        out
    }
}

pub const REQUEST: &[u8] = b"GET /hello.txt HTTP/1.0\r\n\r\n";

pub fn expect_page(body: &[u8]) {
    let want = std::fs::read(std::env::var("OM_TLS_PAGE").unwrap()).unwrap();
    let text = String::from_utf8_lossy(body);
    assert!(text.starts_with("HTTP/1.0 200"), "reply was {text:?}");
    assert!(body.ends_with(&want), "the page body did not come back whole: {text:?}");
}

