//! Post-quantum signatures — ML-DSA-44 (FIPS 204), Wolf's default (Specs §1, R1.7).
//!
//! Keys and signatures are stored as their canonical fixed-size byte arrays so they
//! are cheap to serialize and compare; the `fips204` objects are reconstructed only
//! transiently to sign or verify.

use core::fmt;

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};

use crate::address::Address;
use crate::hash::Hash;

/// Serialized length of an ML-DSA-44 public key.
pub const PUBLIC_KEY_LEN: usize = 1312;
/// Serialized length of an ML-DSA-44 secret key.
pub const SECRET_KEY_LEN: usize = 2560;
/// Serialized length of an ML-DSA-44 signature.
pub const SIGNATURE_LEN: usize = 2420;

/// A public verification key. Also the sender's on-chain identity: its address is
/// `BLAKE3(pubkey)` (see [`PublicKey::address`]).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey([u8; PUBLIC_KEY_LEN]);

/// A secret signing key. Never logged; [`fmt::Debug`] is redacted.
#[derive(Clone)]
pub struct SecretKey([u8; SECRET_KEY_LEN]);

/// An ML-DSA-44 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl PublicKey {
    /// Wrap raw public-key bytes (not validated until first use).
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_LEN]) -> Self {
        PublicKey(bytes)
    }

    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// The on-chain address of this key: `BLAKE3(pubkey)` (Specs §1).
    pub fn address(&self) -> Address {
        Address::from_bytes(*Hash::of(&self.0).as_bytes())
    }

    /// Verify a signature over `message`. Returns `false` on any parse failure —
    /// malformed keys or signatures simply do not verify.
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        let pk = match ml_dsa_44::PublicKey::try_from_bytes(self.0) {
            Ok(pk) => pk,
            Err(_) => return false,
        };
        // In fips204 an ML-DSA-44 signature is a raw [u8; SIGNATURE_LEN] array.
        // Empty context: Wolf carries the chain_id inside the signed payload itself.
        pk.verify(message, &sig.0, &[])
    }
}

impl SecretKey {
    /// Wrap raw secret-key bytes.
    pub fn from_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Self {
        SecretKey(bytes)
    }

    /// Borrow the raw key bytes. Handle with care.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Sign `message`. Panics only if the stored bytes are not a valid ML-DSA-44
    /// secret key, which cannot happen for keys produced by [`Keypair::generate`].
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sk = ml_dsa_44::PrivateKey::try_from_bytes(self.0)
            .expect("SecretKey holds valid ML-DSA-44 bytes");
        let sig = sk.try_sign(message, &[]).expect("ML-DSA-44 signing failed");
        Signature(sig)
    }
}

impl Signature {
    /// Wrap raw signature bytes.
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Signature(bytes)
    }

    /// Borrow the raw signature bytes.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

/// A signing key pair.
#[derive(Clone)]
pub struct Keypair {
    pub public: PublicKey,
    pub secret: SecretKey,
}

/// A deterministic CSPRNG over the BLAKE3 XOF of a seed. Used only to derive
/// reproducible keypairs (local demos, tests, hierarchical device keys later); real
/// identities use the OS RNG. The `context` string domain-separates the derivations:
/// the same seed yields independent signing and KEM keys.
pub(crate) struct XofRng(blake3::OutputReader);

impl XofRng {
    pub(crate) fn new(context: &str, seed: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(seed);
        XofRng(hasher.finalize_xof())
    }
}

impl rand_core::RngCore for XofRng {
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
        self.0.fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for XofRng {}

impl Keypair {
    /// Generate a fresh ML-DSA-44 key pair from the OS RNG.
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_44::try_keygen().expect("ML-DSA-44 keygen failed");
        Keypair {
            public: PublicKey(pk.into_bytes()),
            secret: SecretKey(sk.into_bytes()),
        }
    }

    /// Derive a key pair deterministically from `seed`: same seed, same keys, on every
    /// machine. **For demos and tests** — a real identity must come from
    /// [`Keypair::generate`].
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut rng = XofRng::new("wolf/keypair-seed/v1", seed);
        let (pk, sk) =
            ml_dsa_44::try_keygen_with_rng(&mut rng).expect("ML-DSA-44 seeded keygen failed");
        Keypair {
            public: PublicKey(pk.into_bytes()),
            secret: SecretKey(sk.into_bytes()),
        }
    }

    /// The address of this identity.
    pub fn address(&self) -> Address {
        self.public.address()
    }

    /// Sign `message` with the secret key.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.secret.sign(message)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.address())
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({}…)", &Hash::of(&self.0).to_hex()[..12])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_seed_is_deterministic_and_seeds_differ() {
        let a1 = Keypair::from_seed(b"wolf-test-seed-a");
        let a2 = Keypair::from_seed(b"wolf-test-seed-a");
        let b = Keypair::from_seed(b"wolf-test-seed-b");

        assert_eq!(a1.public.as_bytes()[..], a2.public.as_bytes()[..]);
        assert_eq!(a1.secret.as_bytes()[..], a2.secret.as_bytes()[..]);
        assert_ne!(a1.public.as_bytes()[..], b.public.as_bytes()[..]);

        // The derived pair signs and verifies like any other.
        let sig = a1.sign(b"msg");
        assert!(a2.public.verify(b"msg", &sig));
    }
}
