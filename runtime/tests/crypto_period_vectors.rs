//! Test vectors for the algorithms of about 1999. These algorithms are broken today.

mod tlsutil;

use md5::{Digest, Md5};
use om_runtime::crypto::{period, Error};
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use sha1::Sha1;
use tlsutil::*;

#[test]
fn md5_and_sha1_known_answers() {
    // RFC 1321 and FIPS 180-4
    assert_eq!(hex::encode(Md5::digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(hex::encode(Md5::digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex::encode(Sha1::digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(hex::encode(Sha1::digest(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
}

#[test]
fn hash_copies_are_independent() {
    let mut a = period::Md5State::new();
    a.update(b"ab");
    let mut b = period::md5_copy(&a);
    a.update(b"c");
    b.update(b"d");
    assert_eq!(a.finalize()[..], Md5::digest(b"abc")[..]);
    assert_eq!(b.finalize()[..], Md5::digest(b"abd")[..]);
    let mut a = period::Sha1State::new();
    a.update(b"ab");
    let mut b = period::sha1_copy(&a);
    a.update(b"c");
    b.update(b"d");
    assert_eq!(a.finalize()[..], Sha1::digest(b"abc")[..]);
    assert_eq!(b.finalize()[..], Sha1::digest(b"abd")[..]);
}

#[test]
fn hmac_md5_rfc2202() {
    let mut out = [0u8; 16];
    period::hmac_md5(&[0x0b; 16], b"Hi There", &mut out);
    assert_eq!(hex::encode(out), "9294727a3638bb1c13f48ef8158bfc9d");
    period::hmac_md5(b"Jefe", b"what do ya want for nothing?", &mut out);
    assert_eq!(hex::encode(out), "750c783e6ab0b503eaa86e310a5db738");
    period::hmac_md5(&[0xaa; 16], &[0xdd; 50], &mut out);
    assert_eq!(hex::encode(out), "56be34521d144c88dbb8c733f0e8b3f6");
}

#[test]
fn rc4_known_answers() {
    // RFC 6229, key 0102030405 would be 40 bits, which this device refuses. These are the
    // 128-bit key vectors from RFC 6229, offset 0.
    let key = h("0102030405060708090a0b0c0d0e0f10");
    let mut s = period::rc4_init(&key).unwrap();
    let mut data = [0u8; 16];
    period::rc4_apply(&mut s, &mut data);
    assert_eq!(hex::encode(data), "9ac7cc9a609d1ef7b2932899cde41b97");
    // The stream goes on where it stopped.
    let mut more = [0u8; 16];
    period::rc4_apply(&mut s, &mut more);
    let mut whole = [0u8; 32];
    period::rc4_apply(&mut period::rc4_init(&key).unwrap(), &mut whole);
    assert_eq!(&whole[16..], &more[..]);
    // Wrong key lengths are refused.
    assert!(period::rc4_init(&key[..15]).is_err());
    assert!(period::rc4_init(&[0u8; 17]).is_err());
}

#[test]
fn prf_tls10_matches_an_independent_implementation() {
    // The expected values come from Python's hashlib and hmac, which are OpenSSL, and a
    // script that follows RFC 2246 section 5. One secret has an odd length, so its halves
    // share a byte.
    let ls: Vec<u8> = [&b"test label"[..], &(100u8..120).collect::<Vec<_>>()].concat();
    let odd: Vec<u8> = (0u8..47).collect();
    let even: Vec<u8> = (0u8..48).collect();
    assert_eq!(
        hex::encode(&period::prf_tls10(&odd, &ls, 70)[..]),
        "3e7643b1b42220e653e2e0a111366e20567349a68a0ff05a1fa163db751df1d95f74d3633d016698850a2a22f1877be1a28b8ad17b94a77f497879eb7694a6203d5566d4a82c"
    );
    assert_eq!(
        hex::encode(&period::prf_tls10(&even, &ls, 50)[..]),
        "4c326723715d34ea6eec2283ec259208f89e654a834ba38b8f9a92c32f392c1cffa04922308831520e3534fcfdbb4aae3ad7"
    );
}

fn wycheproof_1024() -> (Vec<u8>, RsaPrivateKey, Vec<serde_json::Value>) {
    let v = vector_file("rsa_pkcs1_1024_sig_gen_test.json");
    let g = v["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| js(&g["sha"]) == "SHA-1")
        .unwrap();
    let key = spki_key(&h(js(&g["keyDer"])));
    let private = RsaPrivateKey::from_pkcs8_der(&h(js(&g["privateKeyPkcs8"]))).unwrap();
    (key, private, g["tests"].as_array().unwrap().clone())
}

#[test]
fn rsa_sha1_verify_wycheproof_1024() {
    let (key, _, tests) = wycheproof_1024();
    for t in &tests {
        let hash = Sha1::digest(h(js(&t["msg"])));
        let sig = h(js(&t["sig"]));
        // The file marks a 1024-bit key as acceptable, and the device accepts it.
        assert!(period::rsa_sha1_verify(&key, &sig, &hash).is_ok(), "tcId {}", t["tcId"]);
        // The same signature must fail for another message, a damaged signature, a wrong
        // length and a wrong hash length.
        let other = Sha1::digest(b"another message");
        assert_eq!(period::rsa_sha1_verify(&key, &sig, &other), Err(Error::BadSignature));
        let mut bad = sig.clone();
        bad[40] ^= 0x01;
        assert!(period::rsa_sha1_verify(&key, &bad, &hash).is_err());
        assert!(period::rsa_sha1_verify(&key, &sig[1..], &hash).is_err());
        let mut longer = vec![0u8];
        longer.extend_from_slice(&sig);
        assert!(period::rsa_sha1_verify(&key, &longer, &hash).is_err());
        assert_eq!(period::rsa_sha1_verify(&key, &sig, &hash[..19]), Err(Error::Invalid));
    }
}

#[test]
fn rsa_sha1_verify_refuses_other_hashes_and_key_sizes() {
    // A SHA-256 signature does not pass as SHA-1.
    let v = vector_file("rsa_signature_2048_sha256_test.json");
    let g = &v["testGroups"][0];
    let key2048 = h(js(&g["publicKeyAsn"]));
    let t = g["tests"].as_array().unwrap().iter().find(|t| js(&t["result"]) == "valid").unwrap();
    let hash = Sha1::digest(h(js(&t["msg"])));
    assert_eq!(
        period::rsa_sha1_verify(&key2048, &h(js(&t["sig"])), &hash),
        Err(Error::BadSignature)
    );
    // A 2048-bit key is accepted as a size and a 8192-bit key is refused.
    let big = vector_file("rsa_signature_8192_sha256_test.json");
    let key8192 = h(js(&big["testGroups"][0]["publicKeyAsn"]));
    let t = &big["testGroups"][0]["tests"][0];
    assert!(period::rsa_sha1_verify(&key8192, &h(js(&t["sig"])), &[0u8; 20]).is_err());
    // Garbage in place of a key is refused.
    assert_eq!(period::rsa_sha1_verify(&[1, 2, 3], &[0u8; 128], &[0u8; 20]), Err(Error::Invalid));
}

#[test]
fn rsa_wrap_makes_a_decryptable_premaster() {
    let (key, private, _) = wycheproof_1024();
    let mut rng = Scripted::new((0u8..=255).cycle().take(2000).collect());
    let mut out = [0u8; 128];
    let pms = period::rsa_wrap(&mut rng, &key, &mut out).unwrap();
    assert_eq!(pms.len(), 48);
    assert_eq!(&pms[..2], &[3, 1]);
    let plain = private.decrypt(Pkcs1v15Encrypt, &out).unwrap();
    assert_eq!(&plain[..], &pms[..]);
    // The output buffer must match the modulus.
    assert_eq!(period::rsa_wrap(&mut rng, &key, &mut [0u8; 127]).err(), Some(Error::Invalid));
    assert_eq!(period::rsa_wrap(&mut rng, &[0u8; 5], &mut out).err(), Some(Error::Invalid));
}
