//! Post-quantum key encapsulation — ML-KEM-768 (FIPS 203).
//!
//! This is the G1 parade: "record today, decrypt in twenty years" is only defeated if
//! the *content encryption* is post-quantum from v1, not just the signatures. A KEM
//! key is the encryption half of a Wolf identity; `wolf-msg` builds sealed envelopes
//! on top of it.
//!
//! Same storage convention as `keys.rs`: canonical byte arrays, fips203 objects
//! rebuilt transiently.

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};

use crate::error::CryptoError;
use crate::keys::XofRng;

/// Serialized length of an ML-KEM-768 encapsulation (public) key.
pub const KEM_PUBLIC_KEY_LEN: usize = 1184;
/// Serialized length of an ML-KEM-768 decapsulation (secret) key.
pub const KEM_SECRET_KEY_LEN: usize = 2400;
/// Serialized length of an ML-KEM-768 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
/// Length of the shared secret produced by encapsulation.
pub const SHARED_SECRET_LEN: usize = 32;

/// The public (encapsulation) key: anyone holding it can seal a secret to its owner.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey([u8; KEM_PUBLIC_KEY_LEN]);

/// The secret (decapsulation) key. Never logged; `Debug` is redacted.
#[derive(Clone)]
pub struct KemSecretKey([u8; KEM_SECRET_KEY_LEN]);

/// An encryption key pair (the KEM half of a Wolf identity).
#[derive(Clone)]
pub struct KemKeypair {
    pub public: KemPublicKey,
    pub secret: KemSecretKey,
}

impl KemKeypair {
    /// Generate a fresh ML-KEM-768 key pair from the OS RNG.
    pub fn generate() -> Self {
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("ML-KEM-768 keygen failed");
        KemKeypair {
            public: KemPublicKey(ek.into_bytes()),
            secret: KemSecretKey(dk.into_bytes()),
        }
    }

    /// Derive a key pair deterministically from `seed` (demos and tests). The context
    /// string differs from the signing derivation, so the same seed yields
    /// independent signing and encryption keys.
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut rng = XofRng::new("wolf/kem-seed/v1", seed);
        let (ek, dk) =
            ml_kem_768::KG::try_keygen_with_rng(&mut rng).expect("ML-KEM-768 seeded keygen failed");
        KemKeypair {
            public: KemPublicKey(ek.into_bytes()),
            secret: KemSecretKey(dk.into_bytes()),
        }
    }
}

impl KemPublicKey {
    /// Wrap raw key bytes (not validated until first use).
    pub fn from_bytes(bytes: [u8; KEM_PUBLIC_KEY_LEN]) -> Self {
        KemPublicKey(bytes)
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Encapsulate a fresh shared secret to this key: returns `(ciphertext, secret)`.
    /// Only the matching [`KemSecretKey`] can recover the secret from the ciphertext.
    pub fn encapsulate(
        &self,
    ) -> Result<([u8; KEM_CIPHERTEXT_LEN], [u8; SHARED_SECRET_LEN]), CryptoError> {
        let ek = ml_kem_768::EncapsKey::try_from_bytes(self.0)
            .map_err(|_| CryptoError::KemFailed)?;
        let (ss, ct) = ek.try_encaps().map_err(|_| CryptoError::KemFailed)?;
        Ok((ct.into_bytes(), ss.into_bytes()))
    }
}

impl KemSecretKey {
    /// Wrap raw key bytes.
    pub fn from_bytes(bytes: [u8; KEM_SECRET_KEY_LEN]) -> Self {
        KemSecretKey(bytes)
    }

    /// Borrow the raw key bytes. Handle with care.
    pub fn as_bytes(&self) -> &[u8; KEM_SECRET_KEY_LEN] {
        &self.0
    }

    /// Recover the shared secret from `ciphertext`. Per FIPS 203, a tampered
    /// ciphertext does not error: it yields a *different* secret (implicit
    /// rejection), so downstream decryption fails cleanly.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8; KEM_CIPHERTEXT_LEN],
    ) -> Result<[u8; SHARED_SECRET_LEN], CryptoError> {
        let dk = ml_kem_768::DecapsKey::try_from_bytes(self.0)
            .map_err(|_| CryptoError::KemFailed)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(*ciphertext)
            .map_err(|_| CryptoError::KemFailed)?;
        let ss = dk.try_decaps(&ct).map_err(|_| CryptoError::KemFailed)?;
        Ok(ss.into_bytes())
    }
}

impl core::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KemPublicKey({}…)",
            &crate::hash::Hash::of(&self.0).to_hex()[..12]
        )
    }
}

impl core::fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSecretKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encaps_decaps_roundtrip() {
        let kp = KemKeypair::generate();
        let (ct, secret) = kp.public.encapsulate().unwrap();
        let recovered = kp.secret.decapsulate(&ct).unwrap();
        assert_eq!(secret, recovered);
    }

    #[test]
    fn wrong_key_or_tampered_ciphertext_yields_a_different_secret() {
        let alice = KemKeypair::generate();
        let mallory = KemKeypair::generate();
        let (ct, secret) = alice.public.encapsulate().unwrap();

        // Wrong secret key: implicit rejection gives a different secret.
        let stolen = mallory.secret.decapsulate(&ct).unwrap();
        assert_ne!(secret, stolen);

        // Tampered ciphertext: same story.
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x01;
        let garbled = alice.secret.decapsulate(&bad_ct).unwrap();
        assert_ne!(secret, garbled);
    }

    #[test]
    fn from_seed_is_deterministic_and_independent_of_signing_keys() {
        let a1 = KemKeypair::from_seed(b"wolf-test-seed");
        let a2 = KemKeypair::from_seed(b"wolf-test-seed");
        let b = KemKeypair::from_seed(b"other-seed");
        assert_eq!(a1.public.as_bytes()[..], a2.public.as_bytes()[..]);
        assert_ne!(a1.public.as_bytes()[..], b.public.as_bytes()[..]);

        // The signing key derived from the same seed shares no bytes prefix with the
        // KEM key (different derive-key contexts).
        let sig = crate::Keypair::from_seed(b"wolf-test-seed");
        assert_ne!(sig.public.as_bytes()[..32], a1.public.as_bytes()[..32]);
    }
}
