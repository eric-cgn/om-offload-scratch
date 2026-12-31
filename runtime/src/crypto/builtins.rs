//! The crypto built-ins. Each one reads its arguments from the device memory its handles name,
//! calls a function of this module's siblings and writes its results to device memory.
//!
//! Secrets live in opaque memory with the tag `secret`, so only these built-ins open them and a
//! kernel can't map them. Opaque memory is cleared when it is freed. A built-in that makes a
//! secret takes the handle the launch carries, so one launch makes at most one.
//!
//! The `period` feature adds the built-ins of about 1999. They are broken today. They exist for
//! benchmarks and old machines, and they protect nothing.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use super::{aead, kdf, kex, kex_p256, sig, Error};
use crate::builtins::{Builtin, BuiltinCtx, Registry, SHA256_STATE};
use crate::status::{self, Status};

/// The tag of memory that holds a secret
pub const SECRET: &str = "secret";
/// The tag of the private halves of a key exchange
pub const KEX_STATE: &str = "kex.state";
/// The tag of a P-256 private key
pub const P256_STATE: &str = "kex.p256.state";
#[cfg(feature = "period")]
pub const MD5_STATE: &str = "hash.md5.state";
#[cfg(feature = "period")]
pub const SHA1_STATE: &str = "hash.sha1.state";
#[cfg(feature = "period")]
pub const RC4_STATE: &str = "cipher.rc4.state";

static SOURCE: AtomicUsize = AtomicUsize::new(0);

/// Sets where the device gets random bytes, such as the RP2350's hardware generator. The
/// function must give bytes that are fit for keys. Until it is set, the built-ins that need
/// random bytes fail with omErrNoRandom.
pub fn set_random_source(source: fn(&mut [u8])) {
    SOURCE.store(source as usize, Ordering::Relaxed);
}

struct Device;

impl RngCore for Device {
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
        let f = SOURCE.load(Ordering::Relaxed);
        // SAFETY: the value was stored from a `fn(&mut [u8])` by `set_random_source`, and the
        // callers check that it is set.
        let f: fn(&mut [u8]) = unsafe { core::mem::transmute(f) };
        f(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Device {}

fn have_random() -> bool {
    SOURCE.load(Ordering::Relaxed) != 0
}

fn le32(p: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]])
}

fn st(s: Status) -> i32 {
    s.into()
}

type R<T> = Result<T, i32>;

fn range(len: usize, offset: u32, length: u32) -> R<core::ops::Range<usize>> {
    let start = offset as usize;
    let end = start.checked_add(length as usize).ok_or(st(status::BAD_MEM))?;
    if end <= len {
        Ok(start..end)
    } else {
        Err(st(status::BAD_MEM))
    }
}

/// Copies a range of plain memory
fn read(ctx: &mut dyn BuiltinCtx, mem: u32, offset: u32, length: u32) -> R<Vec<u8>> {
    let b = ctx.plain(mem).ok_or(st(status::BAD_MEM))?;
    Ok(b[range(b.len(), offset, length)?].to_vec())
}

/// Writes into plain memory
fn write(ctx: &mut dyn BuiltinCtx, mem: u32, offset: u32, data: &[u8]) -> R<()> {
    let b = ctx.plain(mem).ok_or(st(status::BAD_MEM))?;
    let r = range(b.len(), offset, data.len() as u32)?;
    b[r].copy_from_slice(data);
    Ok(())
}

/// Copies a piece of a secret
fn secret(ctx: &mut dyn BuiltinCtx, mem: u32, offset: u32, length: u32) -> R<Zeroizing<Vec<u8>>> {
    let b = ctx.open(mem, SECRET).ok_or(st(status::BAD_MEM))?;
    Ok(Zeroizing::new(b[range(b.len(), offset, length)?].to_vec()))
}

fn whole_secret(ctx: &mut dyn BuiltinCtx, mem: u32) -> R<Zeroizing<Vec<u8>>> {
    let n = ctx.open(mem, SECRET).ok_or(st(status::BAD_MEM))?.len() as u32;
    secret(ctx, mem, 0, n)
}

/// Makes a block of opaque memory under the launch's handle, fills it and gives the handle
fn make(
    ctx: &mut dyn BuiltinCtx,
    tag: &'static str,
    bytes: &[u8],
    output: &mut [u8],
    out_len: &mut usize,
) -> i32 {
    let handle = match ctx.alloc(bytes.len() as u32, tag) {
        Ok(h) => h,
        Err(e) => return st(e),
    };
    match ctx.open(handle, tag) {
        Some(b) => b.copy_from_slice(bytes),
        None => return st(status::BAD_MEM),
    }
    if output.len() < 4 {
        ctx.free(handle);
        return st(status::RESULT_TOO_LARGE);
    }
    output[..4].copy_from_slice(&handle.to_le_bytes());
    *out_len = 4;
    0
}

fn done(r: R<()>) -> i32 {
    r.err().unwrap_or(0)
}

fn bad(e: Error) -> i32 {
    match e {
        Error::BadSignature => st(status::BAD_SIGNATURE),
        Error::BadTag => st(status::BAD_TAG),
        Error::Invalid | Error::KeySize => st(status::BAD_PARAM),
    }
}

fn random_bytes(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    if !have_random() {
        return st(status::NO_RANDOM);
    }
    let len = le32(i, 8);
    let mut bytes = Zeroizing::new(alloc::vec![0u8; len as usize]);
    super::random::bytes(&mut Device, &mut bytes);
    ctx.work(len as usize);
    done(write(ctx, le32(i, 0), le32(i, 4), &bytes))
}

fn kex_keygen(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    if !have_random() {
        return st(status::NO_RANDOM);
    }
    let mut share = [0u8; kex::CLIENT_SHARE_LEN];
    let state = kex::keygen(&mut Device, &mut share);
    if let Err(e) = write(ctx, le32(i, 0), le32(i, 4), &share) {
        return e;
    }
    make(ctx, KEX_STATE, &state.to_bytes(), output, n)
}

fn kex_finish(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let (state, share, offset) = (le32(i, 0), le32(i, 4), le32(i, 8));
    let server = match read(ctx, share, offset, kex::SERVER_SHARE_LEN as u32) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let bytes = match ctx.open(state, KEX_STATE) {
        Some(b) => Zeroizing::new(b.to_vec()),
        None => return st(status::BAD_MEM),
    };
    let secret = match kex::KexState::from_bytes(&bytes).and_then(|s| kex::finish(s, &server)) {
        Ok(s) => s,
        Err(e) => return bad(e),
    };
    let r = make_after_free(ctx, state, &secret, output, n);
    r
}

/// Frees the state the key exchange used up and makes the secret under the launch's handle
fn make_after_free(
    ctx: &mut dyn BuiltinCtx,
    state: u32,
    bytes: &[u8],
    output: &mut [u8],
    n: &mut usize,
) -> i32 {
    ctx.free(state);
    make(ctx, SECRET, bytes, output, n)
}

fn sha256_copy(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let bytes = match ctx.open(le32(i, 0), SHA256_STATE) {
        Some(b) => b.to_vec(),
        None => return st(status::BAD_MEM),
    };
    make(ctx, SHA256_STATE, &bytes, output, n)
}

fn hkdf_zero(ctx: &mut dyn BuiltinCtx, _: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    make(ctx, SECRET, &kdf::zero(), output, n)
}

fn hkdf_extract(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let (salt, key) = match (whole_secret(ctx, le32(i, 0)), whole_secret(ctx, le32(i, 4))) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    make(ctx, SECRET, &kdf::extract(&salt, &key), output, n)
}

fn hkdf_expand(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let size = le32(i, 16);
    let key = match whole_secret(ctx, le32(i, 0)) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let info = match read(ctx, le32(i, 4), le32(i, 8), le32(i, 12)) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if size == 0 {
        return st(status::BAD_PARAM);
    }
    ctx.work(size as usize);
    match kdf::expand(&key, &info, size as usize) {
        Ok(out) => make(ctx, SECRET, &out, output, n),
        Err(e) => bad(e),
    }
}

fn hmac_sha256(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let key = match whole_secret(ctx, le32(i, 0)) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let data = match read(ctx, le32(i, 4), le32(i, 8), le32(i, 12)) {
        Ok(d) => d,
        Err(e) => return e,
    };
    ctx.work(data.len());
    let mut mac = [0u8; 32];
    kdf::hmac_sha256(&key, &data, &mut mac);
    done(write(ctx, le32(i, 16), le32(i, 20), &mac))
}

/// Reads the key, signature and hash of a verify built-in
fn verify_args(ctx: &mut dyn BuiltinCtx, i: &[u8], hash_len: u32) -> R<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    Ok((
        read(ctx, le32(i, 0), le32(i, 4), le32(i, 8))?,
        read(ctx, le32(i, 12), le32(i, 16), le32(i, 20))?,
        read(ctx, le32(i, 24), le32(i, 28), hash_len)?,
    ))
}

fn p256_keygen(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    if !have_random() {
        return st(status::NO_RANDOM);
    }
    let mut share = [0u8; kex_p256::SHARE_LEN];
    let state = kex_p256::keygen(&mut Device, &mut share);
    if let Err(e) = write(ctx, le32(i, 0), le32(i, 4), &share) {
        return e;
    }
    make(ctx, P256_STATE, &state[..], output, n)
}

/// The secret goes to plain memory, because an SSH program hashes it on the host.
fn p256_finish(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let peer = match read(ctx, le32(i, 4), le32(i, 8), kex_p256::SHARE_LEN as u32) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let secret = match ctx.open(le32(i, 0), P256_STATE) {
        Some(b) => kex_p256::finish(b, &peer),
        None => return st(status::BAD_MEM),
    };
    let secret = match secret {
        Ok(s) => s,
        Err(e) => return bad(e),
    };
    if let Err(e) = write(ctx, le32(i, 12), le32(i, 16), &secret[..]) {
        return e;
    }
    ctx.free(le32(i, 0));
    0
}

fn ecdsa_verify(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    match verify_args(ctx, i, 32) {
        Ok((k, s, h)) => sig::ecdsa_p256_verify(&k, &s, &h).err().map_or(0, bad),
        Err(e) => e,
    }
}

fn rsa_sha256_verify(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    match verify_args(ctx, i, 32) {
        Ok((k, s, h)) => sig::rsa_sha256_verify(&k, &s, &h).err().map_or(0, bad),
        Err(e) => e,
    }
}

/// The key, the IV and the sequence number of a seal or an open, and the data's range
struct Record {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
    aad: Vec<u8>,
    data: u32,
    offset: u32,
    length: u32,
}

fn record(ctx: &mut dyn BuiltinCtx, i: &[u8]) -> R<Record> {
    let key = whole_secret(ctx, le32(i, 0))?;
    let iv = whole_secret(ctx, le32(i, 4))?;
    let (Ok(k), Ok(v)) = (<[u8; 32]>::try_from(&key[..]), <[u8; 12]>::try_from(&iv[..])) else {
        return Err(st(status::BAD_PARAM));
    };
    Ok(Record {
        key: k,
        iv: v,
        seq: u64::from(le32(i, 8)) << 32 | u64::from(le32(i, 12)),
        aad: read(ctx, le32(i, 16), le32(i, 20), le32(i, 24))?,
        data: le32(i, 28),
        offset: le32(i, 32),
        length: le32(i, 36),
    })
}

fn chacha_seal(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let r = match record(ctx, i) {
        Ok(r) => r,
        Err(e) => return e,
    };
    ctx.work(r.length as usize);
    let Some(b) = ctx.plain(r.data) else {
        return st(status::BAD_MEM);
    };
    // The tag goes after the data, so the block needs 16 more bytes there.
    let span = match range(b.len(), r.offset, r.length.saturating_add(aead::TAG_LEN as u32)) {
        Ok(s) => s,
        Err(e) => return e,
    };
    aead::seal(&r.key, &r.iv, r.seq, &r.aad, &mut b[span], r.length as usize)
        .err()
        .map_or(0, bad)
}

fn chacha_open(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
    *n = 0;
    let r = match record(ctx, i) {
        Ok(r) => r,
        Err(e) => return e,
    };
    ctx.work(r.length as usize);
    let Some(b) = ctx.plain(r.data) else {
        return st(status::BAD_MEM);
    };
    let span = match range(b.len(), r.offset, r.length) {
        Ok(s) => s,
        Err(e) => return e,
    };
    aead::open(&r.key, &r.iv, r.seq, &r.aad, &mut b[span]).err().map_or(0, bad)
}

#[cfg(feature = "period")]
mod period_builtins {
    use super::*;
    use crate::crypto::period as p;

    fn hash_init<const N: usize>(
        ctx: &mut dyn BuiltinCtx,
        tag: &'static str,
        init: fn(&mut [u8; N]),
        output: &mut [u8],
        n: &mut usize,
    ) -> i32 {
        *n = 0;
        let mut b = [0u8; N];
        init(&mut b);
        make(ctx, tag, &b, output, n)
    }

    pub fn md5_init(ctx: &mut dyn BuiltinCtx, _: &[u8], o: &mut [u8], n: &mut usize) -> i32 {
        hash_init(ctx, MD5_STATE, p::md5_state_init, o, n)
    }

    pub fn sha1_init(ctx: &mut dyn BuiltinCtx, _: &[u8], o: &mut [u8], n: &mut usize) -> i32 {
        hash_init(ctx, SHA1_STATE, p::sha1_state_init, o, n)
    }

    fn hash_update<const N: usize>(
        ctx: &mut dyn BuiltinCtx,
        i: &[u8],
        tag: &'static str,
        update: fn(&mut [u8; N], &[u8]),
    ) -> i32 {
        let data = match read(ctx, le32(i, 4), le32(i, 8), le32(i, 12)) {
            Ok(d) => d,
            Err(e) => return e,
        };
        ctx.work(data.len());
        match ctx.open(le32(i, 0), tag).and_then(|b| <&mut [u8; N]>::try_from(b).ok()) {
            Some(b) => {
                update(b, &data);
                0
            }
            None => st(status::BAD_MEM),
        }
    }

    pub fn md5_update(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        hash_update(ctx, i, MD5_STATE, p::md5_state_update)
    }

    pub fn sha1_update(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        hash_update(ctx, i, SHA1_STATE, p::sha1_state_update)
    }

    fn hash_final<const N: usize>(
        ctx: &mut dyn BuiltinCtx,
        i: &[u8],
        tag: &'static str,
        finish: fn(&[u8; N]) -> alloc::vec::Vec<u8>,
    ) -> i32 {
        let digest = match ctx.open(le32(i, 0), tag).and_then(|b| <&[u8; N]>::try_from(&*b).ok()) {
            Some(b) => finish(b),
            None => return st(status::BAD_MEM),
        };
        if let Err(e) = write(ctx, le32(i, 4), le32(i, 8), &digest) {
            return e;
        }
        ctx.free(le32(i, 0));
        0
    }

    pub fn md5_final(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        hash_final(ctx, i, MD5_STATE, |b: &[u8; p::MD5_STATE_BYTES]| p::md5_state_final(b).to_vec())
    }

    pub fn sha1_final(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        hash_final(ctx, i, SHA1_STATE, |b: &[u8; p::SHA1_STATE_BYTES]| p::sha1_state_final(b).to_vec())
    }

    fn hash_copy(ctx: &mut dyn BuiltinCtx, i: &[u8], tag: &'static str, o: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let bytes = match ctx.open(le32(i, 0), tag) {
            Some(b) => b.to_vec(),
            None => return st(status::BAD_MEM),
        };
        make(ctx, tag, &bytes, o, n)
    }

    pub fn md5_copy(ctx: &mut dyn BuiltinCtx, i: &[u8], o: &mut [u8], n: &mut usize) -> i32 {
        hash_copy(ctx, i, MD5_STATE, o, n)
    }

    pub fn sha1_copy(ctx: &mut dyn BuiltinCtx, i: &[u8], o: &mut [u8], n: &mut usize) -> i32 {
        hash_copy(ctx, i, SHA1_STATE, o, n)
    }

    pub fn rsa_wrap(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        if !have_random() {
            return st(status::NO_RANDOM);
        }
        let key = match read(ctx, le32(i, 0), le32(i, 4), le32(i, 8)) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let Some(size) = p::rsa_modulus_len(&key) else {
            return st(status::BAD_PARAM);
        };
        let mut ct = alloc::vec![0u8; size];
        let pms = match p::rsa_wrap(&mut Device, &key, &mut ct) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
        if let Err(e) = write(ctx, le32(i, 12), le32(i, 16), &ct) {
            return e;
        }
        make(ctx, SECRET, &pms, output, n)
    }

    pub fn rsa_sha1_verify(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        match verify_args(ctx, i, 20) {
            Ok((k, s, h)) => p::rsa_sha1_verify(&k, &s, &h).err().map_or(0, bad),
            Err(e) => e,
        }
    }

    pub fn prf_tls10(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let size = le32(i, 16);
        let key = match whole_secret(ctx, le32(i, 0)) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let seed = match read(ctx, le32(i, 4), le32(i, 8), le32(i, 12)) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if size == 0 || key.is_empty() || size > 4096 {
            return st(status::BAD_PARAM);
        }
        ctx.work(size as usize);
        make(ctx, SECRET, &p::prf_tls10(&key, &seed, size as usize), output, n)
    }

    /// `prf.tls10.out` writes the result to plain memory. TLS 1.0 sends the Finished check
    /// value, which is not secret once sent, so the client needs it in the clear.
    pub fn prf_tls10_out(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let size = le32(i, 24);
        let key = match whole_secret(ctx, le32(i, 0)) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let seed = match read(ctx, le32(i, 4), le32(i, 8), le32(i, 12)) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if size == 0 || key.is_empty() || size > 4096 {
            return st(status::BAD_PARAM);
        }
        ctx.work(size as usize);
        done(write(ctx, le32(i, 16), le32(i, 20), &p::prf_tls10(&key, &seed, size as usize)))
    }

    pub fn hmac_md5(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let key = match secret(ctx, le32(i, 0), le32(i, 4), le32(i, 8)) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let data = match read(ctx, le32(i, 12), le32(i, 16), le32(i, 20)) {
            Ok(d) => d,
            Err(e) => return e,
        };
        ctx.work(data.len());
        let mut mac = [0u8; 16];
        p::hmac_md5(&key, &data, &mut mac);
        done(write(ctx, le32(i, 24), le32(i, 28), &mac))
    }

    pub fn rc4_init(ctx: &mut dyn BuiltinCtx, i: &[u8], output: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let key = match secret(ctx, le32(i, 0), le32(i, 4), le32(i, 8)) {
            Ok(k) => k,
            Err(e) => return e,
        };
        match p::rc4_init(&key) {
            Ok(s) => make(ctx, RC4_STATE, &s.to_bytes()[..], output, n),
            Err(e) => bad(e),
        }
    }

    pub fn rc4_apply(ctx: &mut dyn BuiltinCtx, i: &[u8], _: &mut [u8], n: &mut usize) -> i32 {
        *n = 0;
        let length = le32(i, 12);
        let mut data = match read(ctx, le32(i, 4), le32(i, 8), length) {
            Ok(d) => d,
            Err(e) => return e,
        };
        ctx.work(data.len());
        let Some(b) = ctx.open(le32(i, 0), RC4_STATE) else {
            return st(status::BAD_MEM);
        };
        let Ok(bytes) = <&mut [u8; p::RC4_STATE_BYTES]>::try_from(b) else {
            return st(status::BAD_MEM);
        };
        let mut state = p::Rc4State::from_bytes(bytes);
        p::rc4_apply(&mut state, &mut data);
        bytes.copy_from_slice(&state.to_bytes()[..]);
        done(write(ctx, le32(i, 4), le32(i, 8), &data))
    }

}

/// Adds the crypto built-ins to a registry. The period ones come only with the `period`
/// feature.
pub fn register(r: &mut Registry) {
    let b = |name, schema, tags, run| Builtin { name, version: 1, schema, tags, run };
    let modern: [Builtin; 14] = [
        b("random.bytes", "random.bytes(mem out, u32 offset, u32 length)", &[], random_bytes),
        b(
            "kex.x25519mlkem768.keygen",
            "kex.x25519mlkem768.keygen(mem share, u32 offset) -> mem<kex.state>",
            &[KEX_STATE],
            kex_keygen,
        ),
        b(
            "kex.x25519mlkem768.finish",
            "kex.x25519mlkem768.finish(mem<kex.state> state, mem share, u32 offset) -> mem<secret>",
            &[KEX_STATE, SECRET],
            kex_finish,
        ),
        b(
            "kex.p256.keygen",
            "kex.p256.keygen(mem share, u32 offset) -> mem<kex.p256.state>",
            &[P256_STATE],
            p256_keygen,
        ),
        b(
            "kex.p256.finish",
            "kex.p256.finish(mem<kex.p256.state> state, mem share, u32 offset, mem out, u32 out_offset)",
            &[P256_STATE],
            p256_finish,
        ),
        b(
            "hash.sha256.copy",
            "hash.sha256.copy(mem<hash.sha256.state> state) -> mem<hash.sha256.state>",
            &[SHA256_STATE],
            sha256_copy,
        ),
        b("hkdf.sha256.zero", "hkdf.sha256.zero() -> mem<secret>", &[SECRET], hkdf_zero),
        b(
            "hkdf.sha256.extract",
            "hkdf.sha256.extract(mem<secret> salt, mem<secret> key) -> mem<secret>",
            &[SECRET],
            hkdf_extract,
        ),
        b(
            "hkdf.sha256.expand",
            "hkdf.sha256.expand(mem<secret> key, mem info, u32 offset, u32 length, u32 size) -> mem<secret>",
            &[SECRET],
            hkdf_expand,
        ),
        b(
            "hmac.sha256",
            "hmac.sha256(mem<secret> key, mem data, u32 offset, u32 length, mem out, u32 out_offset)",
            &[SECRET],
            hmac_sha256,
        ),
        b(
            "sig.ecdsa.p256.verify",
            "sig.ecdsa.p256.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset)",
            &[],
            ecdsa_verify,
        ),
        b(
            "aead.chacha20poly1305.seal",
            "aead.chacha20poly1305.seal(mem<secret> key, mem<secret> iv, u32 seq_high, u32 seq_low, mem aad, u32 aad_offset, u32 aad_length, mem data, u32 offset, u32 length)",
            &[SECRET],
            chacha_seal,
        ),
        b(
            "aead.chacha20poly1305.open",
            "aead.chacha20poly1305.open(mem<secret> key, mem<secret> iv, u32 seq_high, u32 seq_low, mem aad, u32 aad_offset, u32 aad_length, mem data, u32 offset, u32 length)",
            &[SECRET],
            chacha_open,
        ),
        b(
            "sig.rsa.sha256.verify",
            "sig.rsa.sha256.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset)",
            &[],
            rsa_sha256_verify,
        ),
    ];
    for e in modern {
        r.register(e);
    }
    #[cfg(feature = "period")]
    {
        use period_builtins as p;
        let period = [
            b("hash.md5.init", "hash.md5.init() -> mem<hash.md5.state>", &[MD5_STATE], p::md5_init),
            b(
                "hash.md5.update",
                "hash.md5.update(mem<hash.md5.state> state, mem data, u32 offset, u32 length)",
                &[MD5_STATE],
                p::md5_update,
            ),
            b(
                "hash.md5.final",
                "hash.md5.final(mem<hash.md5.state> state, mem out, u32 offset)",
                &[MD5_STATE],
                p::md5_final,
            ),
            b(
                "hash.md5.copy",
                "hash.md5.copy(mem<hash.md5.state> state) -> mem<hash.md5.state>",
                &[MD5_STATE],
                p::md5_copy,
            ),
            b("hash.sha1.init", "hash.sha1.init() -> mem<hash.sha1.state>", &[SHA1_STATE], p::sha1_init),
            b(
                "hash.sha1.update",
                "hash.sha1.update(mem<hash.sha1.state> state, mem data, u32 offset, u32 length)",
                &[SHA1_STATE],
                p::sha1_update,
            ),
            b(
                "hash.sha1.final",
                "hash.sha1.final(mem<hash.sha1.state> state, mem out, u32 offset)",
                &[SHA1_STATE],
                p::sha1_final,
            ),
            b(
                "hash.sha1.copy",
                "hash.sha1.copy(mem<hash.sha1.state> state) -> mem<hash.sha1.state>",
                &[SHA1_STATE],
                p::sha1_copy,
            ),
            b(
                "kex.rsa.wrap",
                "kex.rsa.wrap(mem key, u32 offset, u32 length, mem out, u32 out_offset) -> mem<secret>",
                &[SECRET],
                p::rsa_wrap,
            ),
            b(
                "sig.rsa.sha1.verify",
                "sig.rsa.sha1.verify(mem key, u32 key_offset, u32 key_length, mem sig, u32 sig_offset, u32 sig_length, mem hash, u32 hash_offset)",
                &[],
                p::rsa_sha1_verify,
            ),
            b(
                "prf.tls10",
                "prf.tls10(mem<secret> key, mem seed, u32 offset, u32 length, u32 size) -> mem<secret>",
                &[SECRET],
                p::prf_tls10,
            ),
            b(
                "prf.tls10.out",
                "prf.tls10.out(mem<secret> key, mem seed, u32 offset, u32 length, mem out, u32 out_offset, u32 size)",
                &[SECRET],
                p::prf_tls10_out,
            ),
            b(
                "hmac.md5",
                "hmac.md5(mem<secret> key, u32 key_offset, u32 key_length, mem data, u32 offset, u32 length, mem out, u32 out_offset)",
                &[SECRET],
                p::hmac_md5,
            ),
            b(
                "cipher.rc4.init",
                "cipher.rc4.init(mem<secret> key, u32 offset, u32 length) -> mem<cipher.rc4.state>",
                &[SECRET, RC4_STATE],
                p::rc4_init,
            ),
            b(
                "cipher.rc4.apply",
                "cipher.rc4.apply(mem<cipher.rc4.state> state, mem data, u32 offset, u32 length)",
                &[RC4_STATE],
                p::rc4_apply,
            ),
        ];
        for e in period {
            r.register(e);
        }
    }
}
