//! `aead.chacha20poly1305.seal` and `aead.chacha20poly1305.open`
//!
//! Both work in place and make the nonce as TLS 1.3 does. The nonce is the 12-byte IV XOR the
//! 64-bit sequence number, big-endian and padded on the left with zeros. The tag follows the
//! data.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};

use super::Error;

/// The length of the tag
pub const TAG_LEN: usize = 16;

fn nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    Nonce::from(n)
}

/// Encrypts `buf[..len]` in place and writes the tag at `buf[len..len + 16]`. It gives the
/// length of the sealed record.
pub fn seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    seq: u64,
    aad: &[u8],
    buf: &mut [u8],
    len: usize,
) -> Result<usize, Error> {
    if buf.len() < len + TAG_LEN {
        return Err(Error::Invalid);
    }
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    let (data, rest) = buf.split_at_mut(len);
    let tag = c
        .encrypt_in_place_detached(&nonce(iv, seq), aad, data)
        .map_err(|_| Error::Invalid)?;
    rest[..TAG_LEN].copy_from_slice(&tag);
    Ok(len + TAG_LEN)
}

/// Checks the tag at the end of `buf` and decrypts the data in place. It gives the length of
/// the data. When the tag is wrong it leaves the data as it was.
pub fn open(
    key: &[u8; 32],
    iv: &[u8; 12],
    seq: u64,
    aad: &[u8],
    buf: &mut [u8],
) -> Result<usize, Error> {
    if buf.len() < TAG_LEN {
        return Err(Error::Invalid);
    }
    let c = ChaCha20Poly1305::new(Key::from_slice(key));
    let len = buf.len() - TAG_LEN;
    let (data, tag) = buf.split_at_mut(len);
    c.decrypt_in_place_detached(&nonce(iv, seq), aad, data, Tag::from_slice(tag))
        .map_err(|_| Error::BadTag)?;
    Ok(len)
}
