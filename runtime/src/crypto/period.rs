//! The algorithms of about 1999: TLS 1.0 with TLS_RSA_WITH_RC4_128_MD5 and an RSA certificate
//! signed with SHA-1.
//!
//! These algorithms are broken today. This module exists for benchmarks and for old machines
//! that can speak nothing newer. It protects nothing, and nothing real should depend on it.
//! The `period` feature turns it on.

use alloc::vec;
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand_core::CryptoRngCore;
use rc4::KeyInit;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, Pkcs1v15Sign, RsaPublicKey};
use sha1::Sha1;
use zeroize::Zeroizing;

use super::{Error, Secret};

/// The state of a running MD5 hash. `hash.md5.init`, `update` and `final` are `new`, `update`
/// and `finalize` of the `Digest` trait, and `hash.md5.copy` is [`md5_copy`].
pub type Md5State = Md5;
/// The state of a running SHA-1 hash
pub type Sha1State = Sha1;

/// `hash.md5.copy`
pub fn md5_copy(state: &Md5State) -> Md5State {
    state.clone()
}

/// `hash.sha1.copy`
pub fn sha1_copy(state: &Sha1State) -> Sha1State {
    state.clone()
}

/// `hmac.md5`. TLS 1.0 takes its MAC keys from pieces of the key block, so the built-in's key
/// argument has an offset and a length like the one of `cipher.rc4.init`.
pub fn hmac_md5(key: &[u8], data: &[u8], out: &mut [u8; 16]) {
    let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    out.copy_from_slice(&m.finalize().into_bytes());
}

fn hm_md5(key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    parts.iter().for_each(|p| m.update(p));
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

fn hm_sha1(key: &[u8], parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    parts.iter().for_each(|p| m.update(p));
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

/// P_hash of RFC 2246, section 5: A(1) = HMAC(secret, seed) and A(i) = HMAC(secret, A(i-1)).
/// The output is the blocks HMAC(secret, A(i) + seed) one after another.
fn p_hash(hm: fn(&[u8], &[&[u8]]) -> Zeroizing<Vec<u8>>, secret: &[u8], seed: &[u8], out: &mut [u8]) {
    let mut a = hm(secret, &[seed]);
    let step = a.len();
    for chunk in out.chunks_mut(step) {
        let block = hm(secret, &[&a, seed]);
        chunk.copy_from_slice(&block[..chunk.len()]);
        a = hm(secret, &[&a]);
    }
}

/// `prf.tls10`: the pseudorandom function of RFC 2246, section 5. `label_seed` holds the label
/// and then the seed. The secret is split in two halves that share a byte when its length is
/// odd.
pub fn prf_tls10(key: &[u8], label_seed: &[u8], size: usize) -> Secret {
    let half = key.len().div_ceil(2);
    let (s1, s2) = (&key[..half], &key[key.len() - half..]);
    let mut out = Zeroizing::new(vec![0u8; size]);
    let mut sha = Zeroizing::new(vec![0u8; size]);
    p_hash(hm_md5, s1, label_seed, &mut out);
    p_hash(hm_sha1, s2, label_seed, &mut sha);
    for (o, s) in out.iter_mut().zip(sha.iter()) {
        *o ^= s;
    }
    out
}

fn public_key(der: &[u8]) -> Result<RsaPublicKey, Error> {
    let key = RsaPublicKey::from_pkcs1_der(der).map_err(|_| Error::Invalid)?;
    let bits = key.n().bits();
    if !(1024..=4096).contains(&bits) {
        return Err(Error::KeySize);
    }
    Ok(key)
}

/// The length of the modulus of a PKCS#1 RSAPublicKey in bytes, or None when the key isn't
/// one the device accepts
pub fn rsa_modulus_len(key: &[u8]) -> Option<usize> {
    public_key(key).ok().map(|k| k.size())
}

/// The length of the premaster secret
pub const PREMASTER_LEN: usize = 48;

/// `kex.rsa.wrap`: makes the premaster secret and writes it encrypted with PKCS#1 v1.5 under
/// the server's key. The key is a PKCS#1 RSAPublicKey in DER. The premaster secret starts with
/// the version 3.1 for TLS 1.0 and then holds 46 random bytes. `out` must be as long as the
/// modulus. The function gives the premaster secret.
pub fn rsa_wrap(rng: &mut impl CryptoRngCore, key: &[u8], out: &mut [u8]) -> Result<Secret, Error> {
    let key = public_key(key)?;
    if out.len() != key.size() {
        return Err(Error::Invalid);
    }
    let mut pms = Zeroizing::new(vec![0u8; PREMASTER_LEN]);
    pms[0] = 3;
    pms[1] = 1;
    rng.fill_bytes(&mut pms[2..]);
    let ct = key
        .encrypt(&mut *rng, Pkcs1v15Encrypt, &pms)
        .map_err(|_| Error::Invalid)?;
    out.copy_from_slice(&ct);
    Ok(pms)
}

/// `sig.rsa.sha1.verify`: checks a PKCS#1 v1.5 signature over a SHA-1 hash. The key is a PKCS#1
/// RSAPublicKey in DER, with a modulus of 1024 to 4096 bits.
pub fn rsa_sha1_verify(key: &[u8], signature: &[u8], hash: &[u8]) -> Result<(), Error> {
    if hash.len() != 20 {
        return Err(Error::Invalid);
    }
    let key = public_key(key)?;
    key.verify(Pkcs1v15Sign::new::<Sha1>(), hash, signature)
        .map_err(|_| Error::BadSignature)
}

/// The bytes an RC4 state takes in device memory
pub const RC4_STATE_BYTES: usize = 258;

/// The state of an RC4 stream, with a 128-bit key
pub struct Rc4State(rc4::Rc4Core<rc4::consts::U16>);

// The state is the 256 table bytes and two indexes, all bytes, so it has no padding and any
// bytes make a good state.
const _: () = assert!(core::mem::size_of::<Rc4State>() == RC4_STATE_BYTES);

impl Rc4State {
    /// The state as bytes, for device memory. The bytes are secret.
    pub fn to_bytes(&self) -> Zeroizing<[u8; RC4_STATE_BYTES]> {
        let mut out = Zeroizing::new([0u8; RC4_STATE_BYTES]);
        // SAFETY: the state is RC4_STATE_BYTES bytes of `u8` with no padding.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (&self.0 as *const rc4::Rc4Core<rc4::consts::U16>).cast::<u8>(),
                out.as_mut_ptr(),
                RC4_STATE_BYTES,
            )
        };
        out
    }

    /// Reads a state back from the bytes `to_bytes` wrote
    pub fn from_bytes(bytes: &[u8; RC4_STATE_BYTES]) -> Self {
        // SAFETY: every byte pattern is a good state, and the sizes match.
        Rc4State(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) })
    }
}

/// `cipher.rc4.init`: takes a 16-byte key
pub fn rc4_init(key: &[u8]) -> Result<Rc4State, Error> {
    if key.len() != 16 {
        return Err(Error::Invalid);
    }
    Ok(Rc4State(rc4::Rc4Core::new(rc4::Key::from_slice(key))))
}

/// `cipher.rc4.apply`: encrypts or decrypts `data` in place and moves the stream on
pub fn rc4_apply(state: &mut Rc4State, data: &mut [u8]) {
    use rc4::cipher::{inout::InOutBuf, StreamCipherCore};
    let (blocks, _) = InOutBuf::from(data).into_chunks::<rc4::consts::U1>();
    state.0.apply_keystream_blocks_inout(blocks);
}

/// The bytes an MD5 state takes in device memory: the core (24 bytes), the number of bytes
/// waiting (4) and the 64-byte block they wait in
pub const MD5_STATE_BYTES: usize = 24 + 4 + 64;
// The core is a block count and four words, with no padding.
const _: () = assert!(core::mem::size_of::<md5::Md5Core>() == 24);

fn md5_core(b: &[u8]) -> md5::Md5Core {
    // SAFETY: the core is 24 bytes of integers with no padding, so any bytes make a good one.
    unsafe { core::ptr::read_unaligned(b.as_ptr().cast()) }
}

fn md5_store(b: &mut [u8], core: &md5::Md5Core) {
    // SAFETY: as in `md5_core`
    unsafe {
        core::ptr::copy_nonoverlapping((core as *const md5::Md5Core).cast::<u8>(), b.as_mut_ptr(), 24)
    };
}

/// `hash.md5.init`: writes a fresh state
pub fn md5_state_init(b: &mut [u8; MD5_STATE_BYTES]) {
    b.fill(0);
    md5_store(b, &md5::Md5Core::default());
}

/// `hash.md5.update`
pub fn md5_state_update(b: &mut [u8; MD5_STATE_BYTES], mut data: &[u8]) {
    use md5::Digest;
    let mut core = md5_core(b);
    let mut waiting = u32::from_le_bytes(b[24..28].try_into().unwrap()) as usize;
    let blocks = |core: md5::Md5Core, bytes: &[u8]| {
        let mut w = Md5State::from_core(core);
        w.update(bytes);
        let (core, _) = w.decompose();
        core
    };
    if waiting > 0 {
        let n = (64 - waiting).min(data.len());
        b[28 + waiting..28 + waiting + n].copy_from_slice(&data[..n]);
        waiting += n;
        data = &data[n..];
        if waiting < 64 {
            b[24..28].copy_from_slice(&(waiting as u32).to_le_bytes());
            return;
        }
        core = blocks(core, &b[28..92]);
    }
    let whole = data.len() / 64 * 64;
    if whole > 0 {
        core = blocks(core, &data[..whole]);
    }
    let rest = &data[whole..];
    b[28..28 + rest.len()].copy_from_slice(rest);
    b[24..28].copy_from_slice(&(rest.len() as u32).to_le_bytes());
    md5_store(b, &core);
}

/// `hash.md5.final`: gives the digest
pub fn md5_state_final(b: &[u8; MD5_STATE_BYTES]) -> [u8; 16] {
    use md5::Digest;
    let waiting = (u32::from_le_bytes(b[24..28].try_into().unwrap()) as usize).min(63);
    let mut w = Md5State::from_core(md5_core(b));
    w.update(&b[28..28 + waiting]);
    w.finalize().into()
}

/// The bytes a SHA-1 state takes in device memory: five words (20), the length in bytes (8),
/// the number of bytes waiting (4) and the 64-byte block they wait in
pub const SHA1_STATE_BYTES: usize = 20 + 8 + 4 + 64;

fn sha1_words(b: &[u8]) -> [u32; 5] {
    let mut h = [0u32; 5];
    for (i, w) in h.iter_mut().enumerate() {
        *w = u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    }
    h
}

fn sha1_compress(h: &mut [u32; 5], bytes: &[u8]) {
    for chunk in bytes.chunks(64) {
        sha1::compress(h, &[*sha1::digest::generic_array::GenericArray::from_slice(chunk)]);
    }
}

/// `hash.sha1.init`: writes a fresh state
pub fn sha1_state_init(b: &mut [u8; SHA1_STATE_BYTES]) {
    b.fill(0);
    for (i, w) in [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0].iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

/// `hash.sha1.update`
pub fn sha1_state_update(b: &mut [u8; SHA1_STATE_BYTES], mut data: &[u8]) {
    let mut h = sha1_words(b);
    let length = u64::from_le_bytes(b[20..28].try_into().unwrap()) + data.len() as u64;
    b[20..28].copy_from_slice(&length.to_le_bytes());
    let mut waiting = u32::from_le_bytes(b[28..32].try_into().unwrap()) as usize;
    if waiting > 0 {
        let n = (64 - waiting).min(data.len());
        b[32 + waiting..32 + waiting + n].copy_from_slice(&data[..n]);
        waiting += n;
        data = &data[n..];
        if waiting < 64 {
            b[28..32].copy_from_slice(&(waiting as u32).to_le_bytes());
            return;
        }
        let block: [u8; 64] = b[32..96].try_into().unwrap();
        sha1_compress(&mut h, &block);
    }
    let _ = waiting;
    let whole = data.len() / 64 * 64;
    sha1_compress(&mut h, &data[..whole]);
    let rest = &data[whole..];
    b[32..32 + rest.len()].copy_from_slice(rest);
    b[28..32].copy_from_slice(&(rest.len() as u32).to_le_bytes());
    for (i, w) in h.iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

/// `hash.sha1.final`: gives the digest
pub fn sha1_state_final(b: &[u8; SHA1_STATE_BYTES]) -> [u8; 20] {
    let mut copy = *b;
    let length = u64::from_le_bytes(b[20..28].try_into().unwrap());
    let waiting = (u32::from_le_bytes(b[28..32].try_into().unwrap()) as usize).min(63);
    let mut pad = [0u8; 72];
    pad[0] = 0x80;
    let n = if waiting < 56 { 56 - waiting } else { 120 - waiting };
    sha1_state_update(&mut copy, &pad[..n]);
    sha1_state_update(&mut copy, &length.wrapping_mul(8).to_be_bytes());
    let h = sha1_words(&copy);
    let mut out = [0u8; 20];
    for (i, w) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}
