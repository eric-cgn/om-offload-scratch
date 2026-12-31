//! The measurements of the crypto built-ins. They run through `Space::call_builtin` in the
//! firmware, the same path the other built-ins take, so each figure holds the schema check, the
//! copies in and out of device memory and the crypto itself.
//!
//! The figures are estimates from instruction counts and a Cortex-M4 timing table. They are not
//! measurements from hardware. A built-in that is not in the firmware, such as one behind the
//! `period` feature, is skipped.

use super::{pattern, u32s, Counts, Firmware, Series};
use ml_kem::kem::{Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, MlKem768Params};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use rand::{rngs::StdRng, SeedableRng};
use sha2::Digest as _;

type Result = (i32, Vec<u8>, u32, Counts);

struct Fx<'a> {
    fw: &'a mut Firmware,
    next: u32,
    series: Vec<Series>,
}

impl Fx<'_> {
    fn handle(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn id(&mut self, name: &str) -> Option<u32> {
        self.fw.try_find(name)
    }

    fn call(&mut self, name: &str, created: u32, args: &[u8]) -> Result {
        let id = self.id(name).unwrap_or_else(|| panic!("the built-in {name}"));
        self.fw.call(id, created, args)
    }

    /// Plain memory with these bytes in it, and a little room after them
    fn plain(&mut self, data: &[u8]) -> u32 {
        let h = self.handle();
        self.call("mem.alloc", h, &((data.len() as u32 + 64).max(8192)).to_le_bytes());
        for (i, chunk) in data.chunks(4000).enumerate() {
            self.fw.poke(h, (i * 4000) as u32, chunk);
        }
        h
    }

    /// A secret of this size, made with hkdf.sha256.expand from the zero secret
    fn secret(&mut self, size: u32) -> u32 {
        let z = self.handle();
        self.call("hkdf.sha256.zero", z, &[]);
        let info = self.plain(b"calibration info");
        let s = self.handle();
        self.call("hkdf.sha256.expand", s, &u32s(&[z, info, 0, 16, size]));
        s
    }

    fn series(&mut self, name: &'static str, points: Vec<Result>) {
        let mut s = Series::new(name);
        for p in points {
            s.add(p);
        }
        self.series.push(s);
    }
}

/// Measures every crypto built-in the firmware has
pub fn measure(fw: &mut Firmware) -> Vec<Series> {
    let mut x = Fx { fw, next: 1000, series: Vec::new() };
    let sizes = [64u32, 256, 1024, 4000];
    let data = x.plain(&pattern(4096));
    let out = x.plain(&[0u8; 256]);

    // random.bytes
    let pts = [32u32, 256, 1024, 4000].iter().map(|&n| x.call("random.bytes", 0, &u32s(&[data, 0, n]))).collect();
    x.series("random.bytes", pts);

    // The key exchange. A server's share comes from the host's own ML-KEM and X25519.
    let share = x.plain(&[0u8; 1216]);
    let ks = x.handle();
    let keygen = x.call("kex.x25519mlkem768.keygen", ks, &u32s(&[share, 0]));
    let client_share = x.fw.peek(share, 0, 1216);
    x.series("kex.x25519mlkem768.keygen", vec![keygen]);
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(client_share[..1184].try_into().unwrap());
    let (ct, _) = ek.encapsulate(&mut StdRng::seed_from_u64(1)).unwrap();
    let mut server = ct.to_vec();
    server.extend_from_slice(x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9u8; 32])).as_bytes());
    let server_mem = x.plain(&server);
    let e = x.handle();
    let finish = x.call("kex.x25519mlkem768.finish", e, &u32s(&[ks, server_mem, 0]));
    x.series("kex.x25519mlkem768.finish", vec![finish]);

    // The P-256 key exchange. The peer's share comes from the host.
    let share = x.plain(&[0u8; 65]);
    let ks = x.handle();
    let keygen = x.call("kex.p256.keygen", ks, &u32s(&[share, 0]));
    x.series("kex.p256.keygen", vec![keygen]);
    let peer = p256::ecdsa::SigningKey::from_bytes(&[0x17u8; 32].into()).unwrap();
    let peer = x.plain(peer.verifying_key().to_encoded_point(false).as_bytes());
    let finish = x.call("kex.p256.finish", 0, &u32s(&[ks, peer, 0, share, 0]));
    x.series("kex.p256.finish", vec![finish]);

    // SHA-256 copy
    let t = x.handle();
    x.call("hash.sha256.init", t, &[]);
    x.call("hash.sha256.update", 0, &u32s(&[t, data, 0, 100]));
    let c = x.handle();
    let r = x.call("hash.sha256.copy", c, &u32s(&[t]));
    x.series("hash.sha256.copy", vec![r]);

    // HKDF
    let z = x.handle();
    let r = x.call("hkdf.sha256.zero", z, &[]);
    x.series("hkdf.sha256.zero", vec![r]);
    let big = x.secret(64);
    let mut pts = vec![];
    for k in [z, big] {
        let h = x.handle();
        pts.push(x.call("hkdf.sha256.extract", h, &u32s(&[z, k])));
    }
    x.series("hkdf.sha256.extract", pts);
    let info = x.plain(&pattern(64));
    let mut pts = vec![];
    for n in [12u32, 32, 64, 128] {
        let h = x.handle();
        pts.push(x.call("hkdf.sha256.expand", h, &u32s(&[z, info, 0, 54, n])));
    }
    x.series("hkdf.sha256.expand", pts);
    let pts = sizes.iter().map(|&n| x.call("hmac.sha256", 0, &u32s(&[z, data, 0, n, out, 0]))).collect();
    x.series("hmac.sha256", pts);

    // ECDSA P-256
    let sk = p256::ecdsa::SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
    let key = sk.verifying_key().to_encoded_point(false);
    let hash = sha2::Sha256::digest(b"calibration");
    let sig: p256::ecdsa::Signature = sk.sign_prehash(&hash).unwrap();
    let der = sig.to_der();
    let (km, sm, hm) = (x.plain(key.as_bytes()), x.plain(der.as_bytes()), x.plain(&hash));
    let r = x.call(
        "sig.ecdsa.p256.verify",
        0,
        &u32s(&[km, 0, 65, sm, 0, der.as_bytes().len() as u32, hm, 0]),
    );
    x.series("sig.ecdsa.p256.verify", vec![r]);

    // RSA with SHA-256 and a 2048-bit key
    {
        use rsa::pkcs1::EncodeRsaPublicKey;
        use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
        let private = RsaPrivateKey::new(&mut StdRng::seed_from_u64(11), 2048).unwrap();
        let key = RsaPublicKey::from(&private).to_pkcs1_der().unwrap().as_bytes().to_vec();
        let hash = sha2::Sha256::digest(b"calibration");
        let sig = private.sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &hash).unwrap();
        let (km, sm, hm) = (x.plain(&key), x.plain(&sig), x.plain(&hash));
        let r = x.call(
            "sig.rsa.sha256.verify",
            0,
            &u32s(&[km, 0, key.len() as u32, sm, 0, sig.len() as u32, hm, 0]),
        );
        x.series("sig.rsa.sha256.verify", vec![r]);
    }

    // ChaCha20-Poly1305: a 32-byte key and a 12-byte IV
    let (k, iv) = (x.secret(32), x.secret(12));
    let aad = x.plain(&[23, 3, 3, 0, 0]);
    let mut seal = vec![];
    for &n in &sizes {
        let args = u32s(&[k, iv, 0, 1, aad, 0, 5, data, 0, n]);
        seal.push(x.call("aead.chacha20poly1305.seal", 0, &args));
    }
    x.series("aead.chacha20poly1305.seal", seal);
    // Each open follows a fresh seal of the same bytes, so the tag matches.
    let mut open = vec![];
    for &n in &sizes {
        let args = u32s(&[k, iv, 0, 1, aad, 0, 5, data, 0, n]);
        let (st, ..) = x.call("aead.chacha20poly1305.seal", 0, &args);
        assert_eq!(st, 0);
        let args = u32s(&[k, iv, 0, 1, aad, 0, 5, data, 0, n + 16]);
        open.push(x.call("aead.chacha20poly1305.open", 0, &args));
    }
    x.series("aead.chacha20poly1305.open", open);

    if x.id("hash.md5.init").is_some() {
        period(&mut x, data, out, &sizes);
    }
    x.series
}

fn period(x: &mut Fx, data: u32, out: u32, sizes: &[u32; 4]) {
    for (name, init, update, fin, copy, final_name) in [
        ("md5", "hash.md5.init", "hash.md5.update", "hash.md5.final", "hash.md5.copy", 0),
        ("sha1", "hash.sha1.init", "hash.sha1.update", "hash.sha1.final", "hash.sha1.copy", 1),
    ] {
        let _ = (name, final_name);
        let mut pts = vec![];
        for _ in 0..2 {
            let h = x.handle();
            pts.push(x.call(init, h, &[]));
        }
        series_dyn(x, init, pts);
        let t = x.handle();
        x.call(init, t, &[]);
        let pts = sizes.iter().map(|&n| x.call(update, 0, &u32s(&[t, data, 0, n]))).collect();
        series_dyn(x, update, pts);
        let c = x.handle();
        let r = x.call(copy, c, &u32s(&[t]));
        series_dyn(x, copy, vec![r]);
        let mut pts = vec![];
        for waiting in [0u32, 20, 60, 100] {
            let t = x.handle();
            x.call(init, t, &[]);
            x.call(update, 0, &u32s(&[t, data, 0, waiting]));
            pts.push(x.call(fin, 0, &u32s(&[t, out, 0])));
        }
        series_dyn(x, fin, pts);
    }

    // RSA with a 1024-bit key
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
    let private = RsaPrivateKey::new(&mut StdRng::seed_from_u64(7), 1024).unwrap();
    let key = RsaPublicKey::from(&private).to_pkcs1_der().unwrap().as_bytes().to_vec();
    let km = x.plain(&key);
    let h = x.handle();
    let r = x.call("kex.rsa.wrap", h, &u32s(&[km, 0, key.len() as u32, out, 0]));
    series_dyn(x, "kex.rsa.wrap", vec![r]);
    let hash = sha1::Sha1::digest(b"calibration");
    let sig = private.sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &hash).unwrap();
    let (sm, hm) = (x.plain(&sig), x.plain(&hash));
    let r = x.call(
        "sig.rsa.sha1.verify",
        0,
        &u32s(&[km, 0, key.len() as u32, sm, 0, sig.len() as u32, hm, 0]),
    );
    series_dyn(x, "sig.rsa.sha1.verify", vec![r]);

    // The TLS 1.0 PRF
    let master = x.secret(48);
    let seed = x.plain(&pattern(80));
    let mut pts = vec![];
    for n in [12u32, 48, 64, 104] {
        let h = x.handle();
        pts.push(x.call("prf.tls10", h, &u32s(&[master, seed, 0, 77, n])));
    }
    series_dyn(x, "prf.tls10", pts);
    let mut pts = vec![];
    for n in [12u32, 48, 64, 104] {
        pts.push(x.call("prf.tls10.out", 0, &u32s(&[master, seed, 0, 77, out, 0, n])));
    }
    series_dyn(x, "prf.tls10.out", pts);

    // HMAC-MD5 over the pieces of a key block
    let kb = x.secret(64);
    let pts = sizes.iter().map(|&n| x.call("hmac.md5", 0, &u32s(&[kb, 0, 16, data, 0, n, out, 0]))).collect();
    series_dyn(x, "hmac.md5", pts);

    // RC4
    let h = x.handle();
    let r = x.call("cipher.rc4.init", h, &u32s(&[kb, 32, 16]));
    series_dyn(x, "cipher.rc4.init", vec![r]);
    let pts = sizes.iter().map(|&n| x.call("cipher.rc4.apply", 0, &u32s(&[h, data, 0, n]))).collect();
    series_dyn(x, "cipher.rc4.apply", pts);
}

/// Series names are `&'static str`, and these come from tables, so leak the few names.
fn series_dyn(x: &mut Fx, name: &str, points: Vec<Result>) {
    let name: &'static str = Box::leak(name.to_string().into_boxed_str());
    x.series(name, points);
}
