//! `kex.p256.keygen` and `kex.p256.finish`
//!
//! This is Diffie-Hellman on the NIST curve P-256. SSH calls it `ecdh-sha2-nistp256`. A share is
//! an uncompressed SEC1 point of 65 bytes. The shared secret is the x coordinate, 32 bytes with
//! the most significant byte first.

use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand_core::CryptoRngCore;
use zeroize::Zeroizing;

use super::Error;

/// The length of either side's share
pub const SHARE_LEN: usize = 65;
/// The length of the shared secret
pub const SECRET_LEN: usize = 32;
/// The bytes the private key takes in device memory
pub const STATE_BYTES: usize = 32;

/// Makes a key pair. It writes the public share to `share` and returns the private key.
pub fn keygen(
    rng: &mut impl CryptoRngCore,
    share: &mut [u8; SHARE_LEN],
) -> Zeroizing<[u8; STATE_BYTES]> {
    let key = SecretKey::random(rng);
    share.copy_from_slice(key.public_key().to_encoded_point(false).as_bytes());
    Zeroizing::new(key.to_bytes().into())
}

/// Combines the private key with the peer's share. It refuses a share that isn't an
/// uncompressed point on the curve.
pub fn finish(state: &[u8], peer: &[u8]) -> Result<Zeroizing<[u8; SECRET_LEN]>, Error> {
    if peer.len() != SHARE_LEN || peer[0] != 4 {
        return Err(Error::Invalid);
    }
    let key = SecretKey::from_slice(state).map_err(|_| Error::Invalid)?;
    let peer = PublicKey::from_sec1_bytes(peer).map_err(|_| Error::Invalid)?;
    let s = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), peer.as_affine());
    Ok(Zeroizing::new((*s.raw_secret_bytes()).into()))
}
