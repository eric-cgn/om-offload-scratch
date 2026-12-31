//! Full TLS handshakes against a real OpenSSL server.
//!
//! The client here is test code. It builds the messages and parses the replies itself, and it
//! calls only the functions in `om_runtime::crypto` for every cryptographic step. The servers
//! come from `run-handshakes.sh`, which sets the environment variables this file reads. A test
//! that finds no server says so and passes.

mod tlsutil;

use md5::Digest as _;
use om_runtime::crypto::{aead, kdf, kex, random, sig};
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::Sha256;
use std::io::Write;
use tlsutil::*;

// ---------------------------------------------------------------- TLS 1.3

fn hkdf_label(label: &str, context: &[u8], len: u16) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut v = len.to_be_bytes().to_vec();
    v.push(full.len() as u8);
    v.extend_from_slice(full.as_bytes());
    v.push(context.len() as u8);
    v.extend_from_slice(context);
    v
}

fn expand_label(secret: &[u8], label: &str, context: &[u8], len: u16) -> Vec<u8> {
    kdf::expand(secret, &hkdf_label(label, context, len), len as usize).unwrap().to_vec()
}

struct Traffic {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Traffic {
    fn new(secret: &[u8]) -> Self {
        Traffic {
            key: expand_label(secret, "key", b"", 32).try_into().unwrap(),
            iv: expand_label(secret, "iv", b"", 12).try_into().unwrap(),
            seq: 0,
        }
    }

    fn seal(&mut self, inner_type: u8, data: &[u8]) -> Vec<u8> {
        let mut buf = data.to_vec();
        buf.push(inner_type);
        let len = buf.len();
        buf.extend_from_slice(&[0u8; aead::TAG_LEN]);
        let aad = [23, 3, 3, (buf.len() >> 8) as u8, buf.len() as u8];
        aead::seal(&self.key, &self.iv, self.seq, &aad, &mut buf, len).unwrap();
        self.seq += 1;
        record(23, [3, 3], &buf)
    }

    fn open(&mut self, body: &[u8]) -> (u8, Vec<u8>) {
        let mut buf = body.to_vec();
        let aad = [23, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
        let n = aead::open(&self.key, &self.iv, self.seq, &aad, &mut buf).expect("bad record");
        self.seq += 1;
        buf.truncate(n);
        while *buf.last().unwrap() == 0 {
            buf.pop();
        }
        let ty = buf.pop().unwrap();
        (ty, buf)
    }
}

fn client_hello_13(random_bytes: &[u8; 32], share: &[u8]) -> Vec<u8> {
    let mut ext = vec![];
    let mut add = |ty: u16, body: &[u8]| {
        ext.extend_from_slice(&ty.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(body);
    };
    add(0x002b, &[2, 3, 4]);
    add(0x000a, &[0, 2, (kex::GROUP >> 8) as u8, kex::GROUP as u8]);
    add(0x000d, &[0, 2, 4, 3]);
    let mut ks = vec![(kex::GROUP >> 8) as u8, kex::GROUP as u8];
    ks.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ks.extend_from_slice(share);
    let mut ksl = (ks.len() as u16).to_be_bytes().to_vec();
    ksl.extend_from_slice(&ks);
    add(0x0033, &ksl);
    let mut b = vec![3, 3];
    b.extend_from_slice(random_bytes);
    b.push(32);
    b.extend_from_slice(&[0x42; 32]);
    b.extend_from_slice(&[0, 2, 0x13, 0x03, 1, 0]);
    b.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    b.extend_from_slice(&ext);
    handshake_msg(1, &b)
}

#[test]
fn tls13_x25519mlkem768_chacha20_ecdsa() {
    let Some(mut s) = server("OM_TLS_MODERN") else { return };
    let trust = parse_anchor_ec();
    let mut rng = OsRng;
    let mut transcript = Sha256::new();

    // ClientHello
    let mut share = [0u8; kex::CLIENT_SHARE_LEN];
    let state = kex::keygen(&mut rng, &mut share);
    let mut cr = [0u8; 32];
    random::bytes(&mut rng, &mut cr);
    let ch = client_hello_13(&cr, &share);
    transcript.update(&ch);
    s.write_all(&record(22, [3, 1], &ch)).unwrap();

    // ServerHello
    let (ty, _, body) = read_record(&mut s).expect("no ServerHello");
    assert_eq!(ty, 22, "the server sent type {ty}: {body:?}");
    let sh = body.clone();
    assert_eq!(sh[0], 2);
    transcript.update(&sh);
    let b = &sh[4..];
    assert_eq!(&b[..2], &[3, 3]);
    assert_ne!(
        &b[2..34],
        &h("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")[..],
        "the server asked for a retry"
    );
    let sid = b[34] as usize;
    let rest = &b[35 + sid..];
    assert_eq!(&rest[..2], &[0x13, 0x03], "the server chose another suite");
    let mut ext = &rest[3..];
    let mut server_share = None;
    let total = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    ext = &ext[2..2 + total];
    while !ext.is_empty() {
        let ty = u16::from_be_bytes([ext[0], ext[1]]);
        let n = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        let body = &ext[4..4 + n];
        if ty == 0x0033 {
            assert_eq!(u16::from_be_bytes([body[0], body[1]]), kex::GROUP);
            let l = u16::from_be_bytes([body[2], body[3]]) as usize;
            server_share = Some(body[4..4 + l].to_vec());
        }
        ext = &ext[4 + n..];
    }
    let secret = kex::finish(state, &server_share.expect("no key share")).unwrap();

    // Key schedule
    let empty_hash = Sha256::digest(b"").to_vec();
    let zero = kdf::zero();
    let early = kdf::extract(&zero, &zero);
    let derived = expand_label(&early, "derived", &empty_hash, 32);
    let hs = kdf::extract(&derived, &secret);
    let th = kdf::sha256_copy(&transcript).finalize().to_vec();
    let c_hs = expand_label(&hs, "c hs traffic", &th, 32);
    let s_hs = expand_label(&hs, "s hs traffic", &th, 32);
    let mut c_tr = Traffic::new(&c_hs);
    let mut s_tr = Traffic::new(&s_hs);

    // Server flight
    let mut buf = vec![];
    let mut leaf: Option<Vec<u8>> = None;
    let mut hash_at_cv = vec![];
    let mut hash_at_fin = vec![];
    'flight: loop {
        let (ty, _, body) = read_record(&mut s).expect("the server hung up");
        match ty {
            20 => continue,
            23 => {}
            other => panic!("unexpected record {other}: {body:?}"),
        }
        let (inner, data) = s_tr.open(&body);
        assert_eq!(inner, 22, "alert or other type {inner}: {data:?}");
        buf.extend_from_slice(&data);
        for msg in take_messages(&mut buf) {
            match msg[0] {
                8 => {}
                11 => {
                    let chain = cert_chain(&msg[4..], true);
                    leaf = Some(chain[0].clone());
                }
                15 => {
                    hash_at_cv = kdf::sha256_copy(&transcript).finalize().to_vec();
                    let sigalg = u16::from_be_bytes([msg[4], msg[5]]);
                    assert_eq!(sigalg, 0x0403);
                    let n = u16::from_be_bytes([msg[6], msg[7]]) as usize;
                    let signature = &msg[8..8 + n];
                    let mut content = vec![0x20u8; 64];
                    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    content.extend_from_slice(&hash_at_cv);
                    let digest = Sha256::digest(&content);
                    let cert = leaf.clone().unwrap();
                    let c = parse_cert(&cert);
                    // The certificate signature, against the trusted key
                    let cert_hash = Sha256::digest(c.tbs);
                    sig::ecdsa_p256_verify(&trust, c.sig, &cert_hash).expect("certificate signature");
                    // The server's proof that it holds the key
                    let key = spki_key(c.spki);
                    sig::ecdsa_p256_verify(&key, signature, &digest).expect("CertificateVerify");
                    let mut wrong = digest.to_vec();
                    wrong[0] ^= 1;
                    assert!(sig::ecdsa_p256_verify(&key, signature, &wrong).is_err());
                }
                20 => {
                    hash_at_fin = kdf::sha256_copy(&transcript).finalize().to_vec();
                    let fk = expand_label(&s_hs, "finished", b"", 32);
                    let mut mac = [0u8; 32];
                    kdf::hmac_sha256(&fk, &hash_at_fin, &mut mac);
                    assert_eq!(&msg[4..], &mac[..], "server Finished");
                    transcript.update(&msg);
                    break 'flight;
                }
                t => panic!("unexpected handshake message {t}"),
            }
            transcript.update(&msg);
        }
    }
    assert!(!hash_at_cv.is_empty() && !hash_at_fin.is_empty());

    // Application secrets and the client's Finished
    let th_sf = kdf::sha256_copy(&transcript).finalize().to_vec();
    let derived2 = expand_label(&hs, "derived", &empty_hash, 32);
    let master = kdf::extract(&derived2, &zero);
    let c_ap = expand_label(&master, "c ap traffic", &th_sf, 32);
    let s_ap = expand_label(&master, "s ap traffic", &th_sf, 32);
    let fk = expand_label(&c_hs, "finished", b"", 32);
    let mut mac = [0u8; 32];
    kdf::hmac_sha256(&fk, &th_sf, &mut mac);
    s.write_all(&c_tr.seal(22, &handshake_msg(20, &mac))).unwrap();
    let mut c_ap = Traffic::new(&c_ap);
    let mut s_ap = Traffic::new(&s_ap);

    // Application data
    s.write_all(&c_ap.seal(23, REQUEST)).unwrap();
    let mut page = vec![];
    while let Some((ty, _, body)) = read_record(&mut s) {
        if ty == 20 {
            continue;
        }
        assert_eq!(ty, 23);
        let (inner, data) = s_ap.open(&body);
        match inner {
            23 => page.extend_from_slice(&data),
            22 => {}
            21 => break,
            t => panic!("unexpected inner type {t}"),
        }
    }
    expect_page(&page);
}

fn parse_anchor_ec() -> Vec<u8> {
    let der_cert = anchor("OM_TLS_MODERN_CA");
    let c = parse_cert(&der_cert);
    spki_key(c.spki)
}

// ---------------------------------------------------------------- TLS 1.0

fn prf(secret: &[u8], label: &str, seed: &[u8], n: usize) -> Vec<u8> {
    let ls = [label.as_bytes(), seed].concat();
    om_runtime::crypto::period::prf_tls10(secret, &ls, n).to_vec()
}

#[cfg(feature = "period")]
#[test]
fn tls10_rsa_rc4_md5_rsa1024_sha1() {
    use om_runtime::crypto::period::{self, Md5State, Sha1State};
    let Some(mut s) = server("OM_TLS_PERIOD") else { return };
    let trust = {
        let c = anchor("OM_TLS_PERIOD_CA");
        spki_key(parse_cert(&c).spki)
    };
    let mut rng = OsRng;
    let mut md5 = Md5State::new();
    let mut sha1 = Sha1State::new();
    let hs_update = |md5: &mut Md5State, sha1: &mut Sha1State, m: &[u8]| {
        md5.update(m);
        sha1.update(m);
    };

    // ClientHello
    let mut cr = [0u8; 32];
    random::bytes(&mut rng, &mut cr);
    let mut b = vec![3, 1];
    b.extend_from_slice(&cr);
    b.extend_from_slice(&[0, 0, 2, 0, 4, 1, 0]);
    let ch = handshake_msg(1, &b);
    hs_update(&mut md5, &mut sha1, &ch);
    s.write_all(&record(22, [3, 1], &ch)).unwrap();

    // ServerHello, Certificate and ServerHelloDone
    let mut buf = vec![];
    let mut sr = [0u8; 32];
    let mut leaf = None;
    'hello: loop {
        let (ty, _, body) = read_record(&mut s).expect("the server hung up");
        assert_eq!(ty, 22, "type {ty}: {body:?}");
        buf.extend_from_slice(&body);
        for msg in take_messages(&mut buf) {
            hs_update(&mut md5, &mut sha1, &msg);
            match msg[0] {
                2 => {
                    assert_eq!(&msg[4..6], &[3, 1]);
                    sr.copy_from_slice(&msg[6..38]);
                    let sid = msg[38] as usize;
                    assert_eq!(&msg[39 + sid..41 + sid], &[0x00, 0x04], "cipher suite");
                }
                11 => leaf = Some(cert_chain(&msg[4..], false)[0].clone()),
                14 => break 'hello,
                t => panic!("unexpected handshake message {t}"),
            }
        }
    }
    let cert = leaf.unwrap();
    let c = parse_cert(&cert);
    let cert_hash = Sha1::digest(c.tbs);
    period::rsa_sha1_verify(&trust, c.sig, &cert_hash).expect("certificate signature");
    let mut wrong = cert_hash.to_vec();
    wrong[0] ^= 1;
    assert!(period::rsa_sha1_verify(&trust, c.sig, &wrong).is_err());

    // ClientKeyExchange
    let key = spki_key(c.spki);
    let mut wrapped = vec![0u8; 128];
    let pms = period::rsa_wrap(&mut rng, &key, &mut wrapped).unwrap();
    let mut body = (wrapped.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(&wrapped);
    let cke = handshake_msg(16, &body);
    hs_update(&mut md5, &mut sha1, &cke);
    s.write_all(&record(22, [3, 1], &cke)).unwrap();

    // Keys
    let master = prf(&pms, "master secret", &[&cr[..], &sr[..]].concat(), 48);
    let kb = prf(&master, "key expansion", &[&sr[..], &cr[..]].concat(), 64);
    let (c_mac, s_mac) = (&kb[0..16], &kb[16..32]);
    let mut c_rc4 = period::rc4_init(&kb[32..48]).unwrap();
    let mut s_rc4 = period::rc4_init(&kb[48..64]).unwrap();

    let mac = |key: &[u8], seq: u64, ty: u8, data: &[u8]| {
        let mut m = seq.to_be_bytes().to_vec();
        m.extend_from_slice(&[ty, 3, 1]);
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(data);
        let mut out = [0u8; 16];
        period::hmac_md5(key, &m, &mut out);
        out
    };
    let mut c_seq = 0u64;
    let mut s_seq = 0u64;
    let seal = |rc4: &mut period::Rc4State, seq: &mut u64, ty: u8, data: &[u8]| {
        let mut body = data.to_vec();
        body.extend_from_slice(&mac(c_mac, *seq, ty, data));
        period::rc4_apply(rc4, &mut body);
        *seq += 1;
        record(ty, [3, 1], &body)
    };

    // ChangeCipherSpec and Finished
    s.write_all(&record(20, [3, 1], &[1])).unwrap();
    let verify = prf(
        &master,
        "client finished",
        &[&md5.clone().finalize()[..], &sha1.clone().finalize()[..]].concat(),
        12,
    );
    let fin = handshake_msg(20, &verify);
    s.write_all(&seal(&mut c_rc4, &mut c_seq, 22, &fin)).unwrap();
    hs_update(&mut md5, &mut sha1, &fin);

    // The server's ChangeCipherSpec and Finished
    let open = |rc4: &mut period::Rc4State, seq: &mut u64, ty: u8, body: &[u8]| {
        let mut b = body.to_vec();
        period::rc4_apply(rc4, &mut b);
        let n = b.len() - 16;
        let want = mac(s_mac, *seq, ty, &b[..n]);
        assert_eq!(&b[n..], &want[..], "record MAC");
        *seq += 1;
        b.truncate(n);
        b
    };
    let (ty, _, body) = read_record(&mut s).expect("no ChangeCipherSpec");
    assert_eq!((ty, &body[..]), (20, &[1u8][..]), "expected ChangeCipherSpec");
    let (ty, _, body) = read_record(&mut s).expect("no Finished");
    assert_eq!(ty, 22);
    let fin = open(&mut s_rc4, &mut s_seq, 22, &body);
    let want = prf(
        &master,
        "server finished",
        &[&md5.finalize()[..], &sha1.finalize()[..]].concat(),
        12,
    );
    assert_eq!(&fin[4..], &want[..], "server Finished");

    // Application data
    s.write_all(&seal(&mut c_rc4, &mut c_seq, 23, REQUEST)).unwrap();
    let mut page = vec![];
    while let Some((ty, _, body)) = read_record(&mut s) {
        match ty {
            23 => page.extend_from_slice(&open(&mut s_rc4, &mut s_seq, 23, &body)),
            21 => break,
            t => panic!("unexpected record {t}"),
        }
    }
    expect_page(&page);
}
