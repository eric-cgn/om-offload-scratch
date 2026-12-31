//! Published test vectors for the modern handshake's cryptography.

mod tlsutil;

use om_runtime::crypto::{aead, kdf, kex, sig, Error};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use tlsutil::*;

// RFC 7748, section 6.1
const ALICE_PRIV: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUB: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_PUB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// Makes a server's share with ML-KEM encapsulation and the given X25519 public key
fn server_share(client_share: &[u8], m: &[u8; 32], x_pub: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use ml_kem::{kem::EncapsulationKey, EncapsulateDeterministic, EncodedSizeUser, MlKem768Params};
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
        client_share[..1184].try_into().unwrap(),
    );
    let (ct, ss) = ek.encapsulate_deterministic(&(*m).into()).unwrap();
    let mut share = ct.to_vec();
    share.extend_from_slice(x_pub);
    (share, ss.to_vec())
}

#[test]
fn x25519_rfc7748_through_the_hybrid() {
    let mut rng = Scripted::new([vec![1u8; 64], h(ALICE_PRIV)].concat());
    let mut share = [0u8; kex::CLIENT_SHARE_LEN];
    let state = kex::keygen(&mut rng, &mut share);
    assert_eq!(&share[1184..], &h(ALICE_PUB)[..]);
    let (server, mlkem_ss) = server_share(&share, &[7u8; 32], &h(BOB_PUB));
    assert_eq!(server.len(), kex::SERVER_SHARE_LEN);
    let secret = kex::finish(state, &server).unwrap();
    assert_eq!(&secret[..32], &mlkem_ss[..]);
    assert_eq!(&secret[32..], &h(SHARED)[..]);
}

#[test]
fn x25519_wycheproof() {
    let v = vector_file("x25519_test.json");
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let (private, public) = (h(js(&t["private"])), h(js(&t["public"])));
            if private.len() != 32 || public.len() != 32 {
                continue;
            }
            let mut rng = Scripted::new([vec![2u8; 64], private].concat());
            let mut share = [0u8; kex::CLIENT_SHARE_LEN];
            let state = kex::keygen(&mut rng, &mut share);
            let (server, _) = server_share(&share, &[9u8; 32], &public);
            let want = h(js(&t["shared"]));
            let r = kex::finish(state, &server);
            if want.iter().all(|b| *b == 0) {
                assert_eq!(r.err(), Some(Error::Invalid), "tcId {}", t["tcId"]);
            } else if js(&t["result"]) != "invalid" {
                assert_eq!(&r.unwrap()[32..], &want[..], "tcId {}", t["tcId"]);
            }
            n += 1;
        }
    }
    assert!(n > 400, "{n}");
}

#[test]
fn mlkem_keygen_acvp() {
    let prompt = vector_file("ML-KEM-keyGen-FIPS203-prompt.json");
    let expected = vector_file("ML-KEM-keyGen-FIPS203-expectedResults.json");
    let mut n = 0;
    for (pg, eg) in prompt["testGroups"].as_array().unwrap().iter().zip(expected["testGroups"].as_array().unwrap()) {
        if js(&pg["parameterSet"]) != "ML-KEM-768" {
            continue;
        }
        for (pt, et) in pg["tests"].as_array().unwrap().iter().zip(eg["tests"].as_array().unwrap()) {
            let (d, z) = (h(js(&pt["d"])), h(js(&pt["z"])));
            let mut rng = Scripted::new([d, z, vec![3u8; 32]].concat());
            let mut share = [0u8; kex::CLIENT_SHARE_LEN];
            let state = kex::keygen(&mut rng, &mut share);
            assert_eq!(&share[..1184], &h(js(&et["ek"]))[..], "tcId {}", pt["tcId"]);
            let _ = state;
            n += 1;
        }
    }
    assert_eq!(n, 25);
}

#[test]
fn mlkem_decapsulation_acvp() {
    use ml_kem::kem::{Decapsulate, DecapsulationKey};
    use ml_kem::{Ciphertext, EncodedSizeUser, MlKem768, MlKem768Params};
    let prompt = vector_file("ML-KEM-encapDecap-FIPS203-prompt.json");
    let expected = vector_file("ML-KEM-encapDecap-FIPS203-expectedResults.json");
    let mut n = 0;
    for (pg, eg) in prompt["testGroups"].as_array().unwrap().iter().zip(expected["testGroups"].as_array().unwrap()) {
        if js(&pg["parameterSet"]) != "ML-KEM-768" || js(&pg["function"]) != "decapsulation" {
            continue;
        }
        let _ = std::any::type_name::<MlKem768>();
        for (pt, et) in pg["tests"].as_array().unwrap().iter().zip(eg["tests"].as_array().unwrap()) {
            let dk = DecapsulationKey::<MlKem768Params>::from_bytes(
                h(js(&pt["dk"])).as_slice().try_into().unwrap(),
            );
            let c = Ciphertext::<MlKem768>::try_from(h(js(&pt["c"])).as_slice()).unwrap();
            let k = dk.decapsulate(&c).unwrap();
            assert_eq!(&k[..], &h(js(&et["k"]))[..], "tcId {}", pt["tcId"]);
            n += 1;
        }
    }
    assert_eq!(n, 10);
}

#[test]
fn hybrid_finish_matches_the_parts_and_refuses_bad_input() {
    let mut rng = Scripted::new(vec![4u8; 96]);
    let mut share = [0u8; kex::CLIENT_SHARE_LEN];
    let state = kex::keygen(&mut rng, &mut share);
    let (server, mlkem_ss) = server_share(&share, &[6u8; 32], &h(BOB_PUB));
    // A wrong length is refused.
    let mut rng2 = Scripted::new(vec![4u8; 96]);
    let s2 = kex::keygen(&mut rng2, &mut [0u8; kex::CLIENT_SHARE_LEN]);
    assert_eq!(kex::finish(s2, &server[..1119]).err(), Some(Error::Invalid));
    // An X25519 point of low order (zero) is refused.
    let mut rng3 = Scripted::new(vec![4u8; 96]);
    let s3 = kex::keygen(&mut rng3, &mut [0u8; kex::CLIENT_SHARE_LEN]);
    let (zero_point, _) = server_share(&share, &[6u8; 32], &[0u8; 32]);
    assert_eq!(kex::finish(s3, &zero_point).err(), Some(Error::Invalid));
    // A good share works and gives the ML-KEM secret first.
    let secret = kex::finish(state, &server).unwrap();
    assert_eq!(secret.len(), kex::SECRET_LEN);
    assert_eq!(&secret[..32], &mlkem_ss[..]);
    // A damaged ciphertext gives a different ML-KEM secret, as FIPS 203 requires.
    let mut rng4 = Scripted::new(vec![4u8; 96]);
    let s4 = kex::keygen(&mut rng4, &mut [0u8; kex::CLIENT_SHARE_LEN]);
    let mut bad = server.clone();
    bad[10] ^= 1;
    let other = kex::finish(s4, &bad).unwrap();
    assert_ne!(&other[..32], &mlkem_ss[..]);
}

#[test]
fn group_number_and_sizes() {
    assert_eq!(kex::GROUP, 0x11EC);
    assert_eq!(kex::CLIENT_SHARE_LEN, 1216);
    assert_eq!(kex::SERVER_SHARE_LEN, 1120);
}

#[test]
fn random_bytes_come_from_the_given_source() {
    let mut rng = Scripted::new(vec![0xAB; 8]);
    let mut out = [0u8; 8];
    om_runtime::crypto::random::bytes(&mut rng, &mut out);
    assert_eq!(out, [0xAB; 8]);
}

#[test]
fn hkdf_rfc5869_and_wycheproof() {
    let v = vector_file("hkdf_sha256_test.json");
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let prk = kdf::extract(&h(js(&t["salt"])), &h(js(&t["ikm"])));
            let size = t["size"].as_u64().unwrap() as usize;
            let r = kdf::expand(&prk, &h(js(&t["info"])), size);
            if js(&t["result"]) == "valid" {
                assert_eq!(&r.unwrap()[..], &h(js(&t["okm"]))[..], "tcId {}", t["tcId"]);
            } else {
                assert!(r.is_err(), "tcId {}", t["tcId"]);
            }
            n += 1;
        }
    }
    assert!(n > 50);
    // RFC 5869 test case 1, with the pseudorandom key
    let prk = kdf::extract(&h("000102030405060708090a0b0c"), &[0x0b; 22]);
    assert_eq!(&prk[..], &h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..]);
    // A pseudorandom key shorter than the hash is refused.
    assert!(kdf::expand(&[0u8; 31], b"", 10).is_err());
}

#[test]
fn hmac_sha256_wycheproof() {
    let v = vector_file("hmac_sha256_test.json");
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let mut out = [0u8; 32];
            kdf::hmac_sha256(&h(js(&t["key"])), &h(js(&t["msg"])), &mut out);
            let want = h(js(&t["tag"]));
            let same = out[..want.len().min(32)] == want[..];
            assert_eq!(same, js(&t["result"]) == "valid", "tcId {}", t["tcId"]);
        }
    }
}

#[test]
fn sha256_copy_is_independent() {
    let mut a = Sha256::new();
    a.update(b"ab");
    let mut b = kdf::sha256_copy(&a);
    a.update(b"c");
    b.update(b"d");
    assert_eq!(a.finalize()[..], Sha256::digest(b"abc")[..]);
    assert_eq!(b.finalize()[..], Sha256::digest(b"abd")[..]);
    // FIPS 180-4 "abc"
    assert_eq!(
        &Sha256::digest(b"abc")[..],
        &h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..]
    );
}

fn hex_of(v: &[u8]) -> String {
    hex::encode(v)
}

#[test]
fn key_schedule_rfc8448() {
    // RFC 8448, section 3, "Simple 1-RTT Handshake". The info values are the HkdfLabel
    // structures the RFC prints.
    let zero = kdf::zero();
    assert_eq!(zero.len(), 32);
    assert!(zero.iter().all(|b| *b == 0));
    let early = kdf::extract(&zero, &zero);
    assert_eq!(hex_of(&early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    let derived = kdf::expand(
        &early,
        &h("00200d746c733133206465726976656420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        32,
    )
    .unwrap();
    assert_eq!(hex_of(&derived), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    let ecdhe = h("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let hs = kdf::extract(&derived, &ecdhe);
    assert_eq!(hex_of(&hs), "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");
    let c_hs = kdf::expand(
        &hs,
        &h("00201274 6c733133206320687320747261666669 6320860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8".replace(' ', "").as_str()),
        32,
    )
    .unwrap();
    assert_eq!(hex_of(&c_hs), "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    let s_hs = kdf::expand(
        &hs,
        &h("002012746c7331332073206873207472616666696320860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"),
        32,
    )
    .unwrap();
    assert_eq!(hex_of(&s_hs), "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    let derived2 = kdf::expand(
        &hs,
        &h("00200d746c733133206465726976656420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        32,
    )
    .unwrap();
    assert_eq!(hex_of(&derived2), "43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4");
    let master = kdf::extract(&derived2, &zero);
    assert_eq!(hex_of(&master), "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");
    let c_ap = kdf::expand(
        &master,
        &h("002012746c7331332063206170207472616666696320960 8102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13".replace(' ', "").as_str()),
        32,
    )
    .unwrap();
    assert_eq!(hex_of(&c_ap), "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
}

#[test]
fn chacha20poly1305_wycheproof() {
    let v = vector_file("chacha20_poly1305_test.json");
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        if g["ivSize"] != 96 || g["tagSize"] != 128 {
            continue;
        }
        for t in g["tests"].as_array().unwrap() {
            let key: [u8; 32] = h(js(&t["key"])).try_into().unwrap();
            let iv: [u8; 12] = h(js(&t["iv"])).try_into().unwrap();
            let (aad, msg, ct, tag) = (h(js(&t["aad"])), h(js(&t["msg"])), h(js(&t["ct"])), h(js(&t["tag"])));
            let mut sealed = ct.clone();
            sealed.extend_from_slice(&tag);
            if js(&t["result"]) == "valid" {
                let mut buf = msg.clone();
                buf.extend_from_slice(&[0u8; 16]);
                assert_eq!(aead::seal(&key, &iv, 0, &aad, &mut buf, msg.len()), Ok(sealed.len()));
                assert_eq!(buf, sealed, "tcId {}", t["tcId"]);
                assert_eq!(aead::open(&key, &iv, 0, &aad, &mut buf), Ok(msg.len()));
                assert_eq!(&buf[..msg.len()], &msg[..]);
            } else {
                let mut buf = sealed.clone();
                assert!(aead::open(&key, &iv, 0, &aad, &mut buf).is_err(), "tcId {}", t["tcId"]);
                assert_eq!(buf, sealed, "a refused record must stay as it was");
            }
            n += 1;
        }
    }
    assert!(n > 200);
}

#[test]
fn aead_nonce_uses_the_sequence_number() {
    let key = [7u8; 32];
    let iv = [0x11u8; 12];
    let mut a = vec![1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut b = a.clone();
    aead::seal(&key, &iv, 5, b"aad", &mut a, 3).unwrap();
    // Sequence 5 equals an IV whose last byte has 5 XORed in and sequence 0.
    let mut iv5 = iv;
    iv5[11] ^= 5;
    aead::seal(&key, &iv5, 0, b"aad", &mut b, 3).unwrap();
    assert_eq!(a, b);
    // A high sequence number reaches the middle bytes.
    let mut c = vec![1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    aead::seal(&key, &iv, 0x0100_0000_0000_0000, b"aad", &mut c, 3).unwrap();
    let mut iv_hi = iv;
    iv_hi[4] ^= 1;
    let mut d = vec![1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    aead::seal(&key, &iv_hi, 0, b"aad", &mut d, 3).unwrap();
    assert_eq!(c, d);
    // Too little room for the tag is refused.
    assert_eq!(aead::seal(&key, &iv, 0, b"", &mut [0u8; 18], 3), Err(Error::Invalid));
    assert_eq!(aead::open(&key, &iv, 0, b"", &mut [0u8; 15]), Err(Error::Invalid));
}

#[test]
fn ecdsa_p256_wycheproof() {
    let v = vector_file("ecdsa_secp256r1_sha256_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let key = h(js(&g["publicKey"]["uncompressed"]));
        for t in g["tests"].as_array().unwrap() {
            let hash = Sha256::digest(h(js(&t["msg"])));
            let r = sig::ecdsa_p256_verify(&key, &h(js(&t["sig"])), &hash);
            match js(&t["result"]) {
                "valid" => {
                    assert!(r.is_ok(), "tcId {} {}", t["tcId"], t["comment"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(r.is_err(), "tcId {} {}", t["tcId"], t["comment"]);
                    invalid += 1;
                }
                _ => {}
            }
        }
    }
    assert!(valid > 100 && invalid > 200);
}

#[test]
fn ecdsa_p256_refuses_bad_keys_and_hashes() {
    let v = vector_file("ecdsa_secp256r1_sha256_test.json");
    let g = &v["testGroups"][0];
    let key = h(js(&g["publicKey"]["uncompressed"]));
    let t = g["tests"].as_array().unwrap().iter().find(|t| js(&t["result"]) == "valid").unwrap();
    let hash = Sha256::digest(h(js(&t["msg"])));
    let sig_der = h(js(&t["sig"]));
    assert!(sig::ecdsa_p256_verify(&key, &sig_der, &hash).is_ok());
    assert!(sig::ecdsa_p256_verify(&key, &sig_der, &hash[..31]).is_err());
    assert!(sig::ecdsa_p256_verify(&key[..64], &sig_der, &hash).is_err());
    let mut off_curve = key.clone();
    off_curve[64] ^= 1;
    assert!(sig::ecdsa_p256_verify(&off_curve, &sig_der, &hash).is_err());
    assert!(sig::ecdsa_p256_verify(&[0u8], &sig_der, &hash).is_err());
    let mut flipped = hash.to_vec();
    flipped[0] ^= 1;
    assert!(sig::ecdsa_p256_verify(&key, &sig_der, &flipped).is_err());
}

#[test]
fn rsa_sha256_wycheproof_2048_and_3072() {
    let (mut valid, mut invalid) = (0, 0);
    for file in ["rsa_signature_2048_sha256_test.json", "rsa_signature_3072_sha256_test.json"] {
        let v = vector_file(file);
        for g in v["testGroups"].as_array().unwrap() {
            let key = h(js(&g["publicKeyAsn"]));
            for t in g["tests"].as_array().unwrap() {
                let hash = Sha256::digest(h(js(&t["msg"])));
                let r = sig::rsa_sha256_verify(&key, &h(js(&t["sig"])), &hash);
                match js(&t["result"]) {
                    "valid" => {
                        assert!(r.is_ok(), "{file} tcId {} {}", t["tcId"], t["comment"]);
                        valid += 1;
                    }
                    "invalid" => {
                        assert!(r.is_err(), "{file} tcId {} {}", t["tcId"], t["comment"]);
                        invalid += 1;
                    }
                    // A signature without the NULL in its encoding may pass or fail.
                    _ => {}
                }
            }
        }
    }
    assert!(valid >= 17 && invalid >= 490, "{valid} valid, {invalid} invalid");
}

#[test]
fn rsa_sha256_refuses_bad_keys_hashes_and_signatures() {
    let v = vector_file("rsa_signature_2048_sha256_test.json");
    let g = &v["testGroups"][0];
    let key = h(js(&g["publicKeyAsn"]));
    let t = g["tests"].as_array().unwrap().iter().find(|t| js(&t["result"]) == "valid").unwrap();
    let hash = Sha256::digest(h(js(&t["msg"])));
    let sg = h(js(&t["sig"]));
    assert!(sig::rsa_sha256_verify(&key, &sg, &hash).is_ok());
    // The hash must be 32 bytes.
    assert_eq!(sig::rsa_sha256_verify(&key, &sg, &hash[..31]), Err(Error::Invalid));
    assert_eq!(sig::rsa_sha256_verify(&key, &sg, &[hash.to_vec(), vec![0]].concat()), Err(Error::Invalid));
    // Another hash, a damaged signature and a signature of the wrong length are refused.
    let mut flipped = hash.to_vec();
    flipped[0] ^= 1;
    assert_eq!(sig::rsa_sha256_verify(&key, &sg, &flipped), Err(Error::BadSignature));
    let mut bad = sg.clone();
    bad[100] ^= 1;
    assert!(sig::rsa_sha256_verify(&key, &bad, &hash).is_err());
    assert!(sig::rsa_sha256_verify(&key, &sg[1..], &hash).is_err());
    assert!(sig::rsa_sha256_verify(&key, &[&[0u8][..], &sg].concat(), &hash).is_err());
    assert!(sig::rsa_sha256_verify(&key, &[], &hash).is_err());
    // A key that is garbage, cut short or has trailing bytes is refused.
    assert_eq!(sig::rsa_sha256_verify(&[1, 2, 3], &sg, &hash), Err(Error::Invalid));
    assert!(sig::rsa_sha256_verify(&key[..key.len() - 1], &sg, &hash).is_err());
    assert!(sig::rsa_sha256_verify(&[&key[..], &[0u8][..]].concat(), &sg, &hash).is_err());
    // An 8192-bit key is refused, and a 1024-bit key is refused for its size.
    let big = vector_file("rsa_signature_8192_sha256_test.json");
    let g = &big["testGroups"][0];
    let t = g["tests"].as_array().unwrap().iter().find(|t| js(&t["result"]) == "valid").unwrap();
    let hash = Sha256::digest(h(js(&t["msg"])));
    assert!(sig::rsa_sha256_verify(&h(js(&g["publicKeyAsn"])), &h(js(&t["sig"])), &hash).is_err());
    let small = vector_file("rsa_pkcs1_1024_sig_gen_test.json");
    let g = small["testGroups"].as_array().unwrap().iter().find(|g| js(&g["sha"]) == "SHA-256");
    if let Some(g) = g {
        let key = spki_key(&h(js(&g["keyDer"])));
        assert_eq!(sig::rsa_sha256_verify(&key, &[0u8; 128], &[0u8; 32]), Err(Error::KeySize));
    }
}

#[allow(dead_code)]
fn unused(_: &mut dyn RngCore, _: &dyn CryptoRng) {}

#[test]
fn kex_state_size() {
    eprintln!("KexState is {} bytes", kex::STATE_SIZE);
    assert!(kex::STATE_SIZE < 8192);
}

/// The 256-bit random ECP group's test vector in RFC 5903, section 8.1
#[test]
fn p256_rfc5903() {
    use om_runtime::crypto::kex_p256::finish;
    let i = h("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
    let r = h("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
    let gi = h("04DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C37725811805271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3");
    let gr = h("04D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF6356FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB");
    let s = h("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");
    assert_eq!(finish(&i, &gr).unwrap()[..], s[..]);
    assert_eq!(finish(&r, &gi).unwrap()[..], s[..]);
}

#[test]
fn p256_keygen_agrees_and_refuses_bad_shares() {
    use om_runtime::crypto::kex_p256::{finish, keygen};
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let (mut a, mut b) = ([0u8; 65], [0u8; 65]);
    let (ka, kb) = (keygen(&mut rng, &mut a), keygen(&mut rng, &mut b));
    assert_eq!(finish(&ka[..], &b).unwrap()[..], finish(&kb[..], &a).unwrap()[..]);
    let mut off_curve = b;
    off_curve[64] ^= 1;
    assert!(finish(&ka[..], &off_curve).is_err());
    assert!(finish(&ka[..], &b[..64]).is_err());
    assert!(finish(&ka[..], &[0u8]).is_err());
    assert!(finish(&[0u8; 32], &b).is_err());
}
