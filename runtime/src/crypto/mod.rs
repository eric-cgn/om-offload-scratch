//! The cryptography behind the TLS built-ins.
//!
//! Each function works on byte slices and small state structs, so a built-in can call it after
//! it opens the device memory its arguments name. No function here writes a primitive. They all
//! call the maintained RustCrypto and dalek crates and add the TLS 1.3 wiring around them.
//! Anything that makes a secret is a [`Secret`], and a secret is cleared when it is dropped.
//!
//! The crate is `no_std` with `alloc`. Randomness always comes from a generator the caller
//! passes in, so a test can pass a fixed one.
//!
//! The `period` feature adds the algorithms from about 1999 in [`period`]. They are broken
//! today. They exist for benchmarks and old machines, and they protect nothing.

pub mod aead;
pub mod builtins;
pub mod kdf;
pub mod kex;
pub mod kex_p256;
#[cfg(feature = "period")]
pub mod period;
pub mod random;
pub mod sig;

use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Key material that is cleared when it is dropped
pub type Secret = Zeroizing<Vec<u8>>;

/// Why a crypto function refused its input or its result
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An input has the wrong length or the wrong form.
    Invalid,
    /// A key is outside the sizes the device accepts.
    KeySize,
    /// A signature does not match.
    BadSignature,
    /// An authentication tag does not match.
    BadTag,
}
