//! `random.bytes`

use rand_core::CryptoRngCore;

/// Fills `out` with random bytes from `rng`.
pub fn bytes(rng: &mut impl CryptoRngCore, out: &mut [u8]) {
    rng.fill_bytes(out);
}
