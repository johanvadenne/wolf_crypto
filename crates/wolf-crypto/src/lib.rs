//! `wolf-crypto` — cryptographic primitives for Wolf, Cran 1 (Specs §1).
//!
//! - [`Hash`] and [`merkle_root`]: 32-byte BLAKE3 digests and the Merkle root over them.
//! - [`Keypair`] / [`PublicKey`] / [`SecretKey`] / [`Signature`]: ML-DSA-44 (FIPS 204).
//! - [`Address`]: `BLAKE3(pubkey)` rendered as Bech32m with the `wlf` prefix.
//!
//! Every choice follows the R1.7 decision to favor implementations that are safe on
//! heterogeneous hardware (integer, constant-time ML-DSA over float FALCON), and the
//! Specs §0 convention that BLAKE3 is the single hash of the protocol.

mod address;
mod error;
mod hash;
mod kem;
mod keys;

pub use address::{Address, ADDRESS_HRP, ADDRESS_LEN};
pub use error::CryptoError;
pub use hash::{merkle_root, Hash};
pub use kem::{
    KemKeypair, KemPublicKey, KemSecretKey, KEM_CIPHERTEXT_LEN, KEM_PUBLIC_KEY_LEN,
    KEM_SECRET_KEY_LEN, SHARED_SECRET_LEN,
};
pub use keys::{
    Keypair, PublicKey, SecretKey, Signature, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let kp = Keypair::generate();
        let msg = b"wolf pack";
        let sig = kp.sign(msg);
        assert!(kp.public.verify(msg, &sig));
        assert!(!kp.public.verify(b"tampered", &sig));
    }

    #[test]
    fn signature_from_a_different_key_fails() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let msg = b"same message";
        let sig = a.sign(msg);
        assert!(a.public.verify(msg, &sig));
        assert!(!b.public.verify(msg, &sig));
    }

    #[test]
    fn address_is_blake3_of_pubkey() {
        let kp = Keypair::generate();
        let expected = Hash::of(kp.public.as_bytes());
        assert_eq!(kp.address().as_bytes(), expected.as_bytes());
    }

    #[test]
    fn address_bech32_roundtrip() {
        let kp = Keypair::generate();
        let addr = kp.address();
        let s = addr.to_bech32();
        assert!(s.starts_with("wlf1"), "address should start with wlf1: {s}");
        let back = Address::from_bech32(&s).unwrap();
        assert_eq!(addr, back);
    }

    #[test]
    fn bech32_rejects_wrong_hrp() {
        // A valid Bech32m string with a non-`wlf` prefix must be rejected.
        let hrp = bech32::Hrp::parse("btc").unwrap();
        let s = bech32::encode::<bech32::Bech32m>(hrp, &[0u8; ADDRESS_LEN]).unwrap();
        assert_eq!(Address::from_bech32(&s), Err(CryptoError::WrongHrp));
    }

    #[test]
    fn bech32_rejects_garbage() {
        assert_eq!(Address::from_bech32("not an address"), Err(CryptoError::InvalidAddress));
    }

    #[test]
    fn merkle_root_is_deterministic_and_order_sensitive() {
        let a = Hash::of(b"a");
        let b = Hash::of(b"b");
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[a, b]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
        assert_eq!(merkle_root(&[]), Hash::ZERO);
        assert_eq!(merkle_root(&[a]), a); // single leaf is its own root
    }

    #[test]
    fn merkle_root_handles_odd_levels() {
        let leaves: Vec<Hash> = (0u8..5).map(|i| Hash::of(&[i])).collect();
        // Deterministic and stable regardless of how many times we compute it.
        assert_eq!(merkle_root(&leaves), merkle_root(&leaves));
        // Adding a leaf changes the root.
        let mut more = leaves.clone();
        more.push(Hash::of(&[9]));
        assert_ne!(merkle_root(&leaves), merkle_root(&more));
    }

    #[test]
    fn key_and_signature_lengths_match_fips204() {
        let kp = Keypair::generate();
        assert_eq!(kp.public.as_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(kp.secret.as_bytes().len(), SECRET_KEY_LEN);
        assert_eq!(kp.sign(b"x").as_bytes().len(), SIGNATURE_LEN);
    }
}
