//! `sig.ecdsa.p256.verify` and `sig.rsa.sha256.verify`

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};

use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha2::Sha256;

use super::Error;

/// Checks an ECDSA P-256 signature over a SHA-256 hash. The key is a SEC1 point, 65 bytes
/// uncompressed or 33 compressed, and the signature is DER, as TLS 1.3 carries it.
pub fn ecdsa_p256_verify(key: &[u8], signature: &[u8], hash: &[u8]) -> Result<(), Error> {
    if hash.len() != 32 {
        return Err(Error::Invalid);
    }
    let key = VerifyingKey::from_sec1_bytes(key).map_err(|_| Error::Invalid)?;
    let sig = Signature::from_der(signature).map_err(|_| Error::BadSignature)?;
    key.verify_prehash(hash, &sig).map_err(|_| Error::BadSignature)
}

/// `sig.rsa.sha256.verify`: checks a PKCS#1 v1.5 signature over a SHA-256 hash. The key is a
/// PKCS#1 RSAPublicKey in DER, with a modulus of 2048 to 4096 bits.
pub fn rsa_sha256_verify(key: &[u8], signature: &[u8], hash: &[u8]) -> Result<(), Error> {
    if hash.len() != 32 {
        return Err(Error::Invalid);
    }
    let key = RsaPublicKey::from_pkcs1_der(key).map_err(|_| Error::Invalid)?;
    if !(2048..=4096).contains(&key.n().bits()) {
        return Err(Error::KeySize);
    }
    key.verify(Pkcs1v15Sign::new::<Sha256>(), hash, signature)
        .map_err(|_| Error::BadSignature)
}
