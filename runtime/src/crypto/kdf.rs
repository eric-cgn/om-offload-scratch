//! `hash.sha256.copy`, `hkdf.sha256.*` and `hmac.sha256`

use alloc::vec;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{Error, Secret};

/// The state of a running SHA-256 hash
pub type Sha256State = Sha256;

/// `hash.sha256.copy`: makes an independent copy, so a handshake can read a hash of the
/// transcript so far and keep adding to it.
pub fn sha256_copy(state: &Sha256State) -> Sha256State {
    state.clone()
}

/// `hkdf.sha256.zero`: the 32 zero bytes the TLS 1.3 key schedule starts from
pub fn zero() -> Secret {
    Zeroizing::new(vec![0u8; 32])
}

/// `hkdf.sha256.extract`: HKDF-Extract of RFC 5869. The result is the 32-byte pseudorandom key.
pub fn extract(salt: &[u8], key: &[u8]) -> Secret {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), key);
    Zeroizing::new(prk.to_vec())
}

/// `hkdf.sha256.expand`: HKDF-Expand of RFC 5869. `info` is the finished HkdfLabel. The key
/// must be at least 32 bytes and `size` at most 8160.
pub fn expand(key: &[u8], info: &[u8], size: usize) -> Result<Secret, Error> {
    let hk = Hkdf::<Sha256>::from_prk(key).map_err(|_| Error::Invalid)?;
    let mut out = Zeroizing::new(vec![0u8; size]);
    hk.expand(info, &mut out).map_err(|_| Error::Invalid)?;
    Ok(out)
}

/// `hmac.sha256`
pub fn hmac_sha256(key: &[u8], data: &[u8], out: &mut [u8; 32]) {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    out.copy_from_slice(&m.finalize().into_bytes());
}
