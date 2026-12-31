//! `kex.x25519mlkem768.keygen` and `kex.x25519mlkem768.finish`
//!
//! This is the TLS 1.3 hybrid group X25519MLKEM768, code point 0x11EC, from
//! draft-ietf-tls-ecdhe-mlkem. The ML-KEM part always comes first. The client's share is the
//! ML-KEM-768 encapsulation key (1184 bytes) and then the X25519 public key (32 bytes). The
//! server's share is the ML-KEM ciphertext (1088 bytes) and then its X25519 public key. The
//! shared secret is the ML-KEM secret (32 bytes) and then the X25519 secret (32 bytes).

use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand_core::CryptoRngCore;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{Error, Secret};

/// The TLS NamedGroup value of X25519MLKEM768
pub const GROUP: u16 = 0x11EC;
/// The length of the client's key share
pub const CLIENT_SHARE_LEN: usize = 1216;
/// The length of the server's key share
pub const SERVER_SHARE_LEN: usize = 1120;
/// The length of the shared secret
pub const SECRET_LEN: usize = 64;

const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;

/// The private halves of a client's key share. Dropping it clears both.
pub struct KexState {
    mlkem: <MlKem768 as KemCore>::DecapsulationKey,
    x25519: StaticSecret,
}

/// Makes a key share. It writes the share to `share` and returns the state `finish` needs.
pub fn keygen(rng: &mut impl CryptoRngCore, share: &mut [u8; CLIENT_SHARE_LEN]) -> KexState {
    let (dk, ek) = MlKem768::generate(rng);
    let x = StaticSecret::random_from_rng(&mut *rng);
    let xpub = PublicKey::from(&x);
    share[..MLKEM_EK_LEN].copy_from_slice(&ek.as_bytes());
    share[MLKEM_EK_LEN..].copy_from_slice(xpub.as_bytes());
    KexState { mlkem: dk, x25519: x }
}

/// Combines the state with the server's share into the 64-byte shared secret. It uses up the
/// state. It refuses a share of the wrong length and an X25519 point of low order.
pub fn finish(state: KexState, server_share: &[u8]) -> Result<Secret, Error> {
    if server_share.len() != SERVER_SHARE_LEN {
        return Err(Error::Invalid);
    }
    let ct = Ciphertext::<MlKem768>::try_from(&server_share[..MLKEM_CT_LEN])
        .map_err(|_| Error::Invalid)?;
    let mlkem_ss = state.mlkem.decapsulate(&ct).map_err(|_| Error::Invalid)?;
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&server_share[MLKEM_CT_LEN..]);
    let x_ss = state.x25519.diffie_hellman(&PublicKey::from(peer));
    if !x_ss.was_contributory() {
        return Err(Error::Invalid);
    }
    let mut out = Zeroizing::new(alloc::vec![0u8; SECRET_LEN]);
    out[..32].copy_from_slice(&mlkem_ss);
    out[32..].copy_from_slice(x_ss.as_bytes());
    Ok(out)
}

/// The bytes a [`KexState`] takes where it lives
pub const STATE_SIZE: usize = core::mem::size_of::<KexState>();

/// The bytes a [`KexState`] takes when it sits in device memory, as [`KexState::to_bytes`]
/// writes it: the ML-KEM decapsulation key (2400 bytes) and the X25519 secret (32 bytes)
pub const STATE_BYTES: usize = 2400 + 32;

impl KexState {
    /// The state as bytes. The bytes are secret, so they are cleared when dropped.
    pub fn to_bytes(&self) -> Zeroizing<alloc::vec::Vec<u8>> {
        let mut out = Zeroizing::new(alloc::vec![0u8; STATE_BYTES]);
        out[..2400].copy_from_slice(&self.mlkem.as_bytes());
        out[2400..].copy_from_slice(&self.x25519.to_bytes());
        out
    }

    /// Reads a state back from the bytes `to_bytes` wrote
    pub fn from_bytes(bytes: &[u8]) -> Result<KexState, Error> {
        if bytes.len() != STATE_BYTES {
            return Err(Error::Invalid);
        }
        let dk = Encoded::<<MlKem768 as KemCore>::DecapsulationKey>::try_from(&bytes[..2400])
            .map_err(|_| Error::Invalid)?;
        let mut x = [0u8; 32];
        x.copy_from_slice(&bytes[2400..]);
        let state = KexState {
            mlkem: <<MlKem768 as KemCore>::DecapsulationKey>::from_bytes(&dk),
            x25519: StaticSecret::from(x),
        };
        zeroize::Zeroize::zeroize(&mut x);
        Ok(state)
    }
}
