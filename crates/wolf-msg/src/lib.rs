//! `wolf-msg` — end-to-end encrypted messaging (Concept §3, Couche 3).
//!
//! A message is a sealed [`Envelope`]. Only the recipient can read it; relays that
//! carry and store it see nothing but noise (parade to the whole surveillance class).
//! The construction:
//!
//! 1. **Post-quantum confidentiality (G1)** — ML-KEM-768 encapsulates a *fresh* shared
//!    secret to the recipient's KEM key. "Record now, decrypt in twenty years" fails
//!    because the content cipher is post-quantum from v1, not just the signatures.
//! 2. **AEAD** — ChaCha20-Poly1305 under that secret. Because the KEM secret is unique
//!    per message, a constant nonce is safe; associated data binds the ciphertext to
//!    the recipient and the KEM ciphertext (no cross-recipient replay).
//! 3. **Inner signature** — the sender's ML-DSA signature over
//!    `(recipient, body)` lives *inside* the encryption, so relays cannot see who is
//!    talking to whom, yet the recipient gets an unforgeable proof of the sender.
//! 4. **Length hiding (B4)** — the plaintext is padded to a 4 KiB bucket, so short
//!    messages are indistinguishable by size.

use core::fmt;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use wolf_crypto::{
    Address, Hash, KemPublicKey, KemSecretKey, Keypair, PublicKey, Signature, KEM_CIPHERTEXT_LEN,
};
use wolf_types::codec::{write_bytes, CodecError, Decode, Encode, Reader};

/// Plaintext is padded up to a multiple of this, so short messages share one size.
pub const PAD_BUCKET: usize = 4096;

/// Domain tag for the inner sender signature.
const SIG_DOMAIN: &[u8] = b"wolf/msg/sig/v1";

/// Constant AEAD nonce — safe because the ML-KEM shared secret (the AEAD key) is fresh
/// for every message, so the (key, nonce) pair never repeats.
const NONCE_ZERO: [u8; 12] = [0u8; 12];

/// Why sealing or opening failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgError {
    /// KEM or AEAD failure: not the intended recipient, or the envelope was tampered.
    Crypto,
    /// The decrypted inner message did not decode.
    Malformed,
    /// The inner sender signature did not verify.
    BadSignature,
}

impl fmt::Display for MsgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MsgError::Crypto => f.write_str("decryption failed (wrong recipient or tampered)"),
            MsgError::Malformed => f.write_str("malformed inner message"),
            MsgError::BadSignature => f.write_str("inner sender signature did not verify"),
        }
    }
}

impl std::error::Error for MsgError {}

/// A sealed message. What a relay sees: a routing hint plus two blobs of noise.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Delivery hint: the recipient's address. A fully private variant would hide this
    /// behind trial-decryption; here it lets relays route without reading anything.
    recipient: Address,
    /// ML-KEM-768 ciphertext carrying the encapsulated shared secret.
    kem_ciphertext: [u8; KEM_CIPHERTEXT_LEN],
    /// ChaCha20-Poly1305 sealed, padded inner message (with its 16-byte tag).
    ciphertext: Vec<u8>,
}

/// A successfully opened message: an authenticated sender and the plaintext body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMessage {
    pub sender: PublicKey,
    pub body: Vec<u8>,
}

impl OpenMessage {
    /// The sender's on-chain address.
    pub fn sender_address(&self) -> Address {
        self.sender.address()
    }

    /// The body as UTF-8, if it is valid text.
    pub fn body_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.body).ok()
    }
}

fn padded_len(n: usize) -> usize {
    n.div_ceil(PAD_BUCKET).max(1) * PAD_BUCKET
}

fn aad_bytes(recipient: &Address, kem_ct: &[u8; KEM_CIPHERTEXT_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(recipient.as_bytes().len() + KEM_CIPHERTEXT_LEN);
    aad.extend_from_slice(recipient.as_bytes());
    aad.extend_from_slice(kem_ct);
    aad
}

fn sender_signing_input(recipient: &Address, body: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SIG_DOMAIN.len() + 32 + body.len());
    input.extend_from_slice(SIG_DOMAIN);
    input.extend_from_slice(recipient.as_bytes());
    input.extend_from_slice(body);
    input
}

impl Envelope {
    /// Seal `body` for the recipient identified by `recipient` (its Wolf address) and
    /// `recipient_kem` (its encryption key), signed by `sender`.
    pub fn seal(
        recipient: Address,
        recipient_kem: &KemPublicKey,
        sender: &Keypair,
        body: &[u8],
    ) -> Result<Envelope, MsgError> {
        // Inner signature binds the sender to (recipient, body).
        let signature = sender.sign(&sender_signing_input(&recipient, body));

        // Inner message = sender pubkey || body || signature.
        let mut inner = Vec::new();
        sender.public.encode(&mut inner);
        write_bytes(&mut inner, body);
        signature.encode(&mut inner);

        // Length-prefix the inner message, then pad to a bucket (parade B4).
        let mut padded = Vec::new();
        write_bytes(&mut padded, &inner);
        padded.resize(padded_len(padded.len()), 0);

        // Encapsulate a fresh secret and seal.
        let (kem_ciphertext, shared) = recipient_kem.encapsulate().map_err(|_| MsgError::Crypto)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&shared).map_err(|_| MsgError::Crypto)?;
        let aad = aad_bytes(&recipient, &kem_ciphertext);
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(NONCE_ZERO),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .map_err(|_| MsgError::Crypto)?;

        Ok(Envelope {
            recipient,
            kem_ciphertext,
            ciphertext,
        })
    }

    /// Open the envelope with the recipient's KEM secret key, verifying the sender.
    pub fn open(&self, my_kem_secret: &KemSecretKey) -> Result<OpenMessage, MsgError> {
        let shared = my_kem_secret
            .decapsulate(&self.kem_ciphertext)
            .map_err(|_| MsgError::Crypto)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&shared).map_err(|_| MsgError::Crypto)?;
        let aad = aad_bytes(&self.recipient, &self.kem_ciphertext);
        let padded = cipher
            .decrypt(
                &Nonce::from(NONCE_ZERO),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| MsgError::Crypto)?;

        // Strip padding (read the length-prefixed inner; trailing zeros are ignored).
        let inner = Reader::new(&padded)
            .read_bytes()
            .map_err(|_| MsgError::Malformed)?;

        let mut r = Reader::new(&inner);
        let sender = PublicKey::decode(&mut r).map_err(|_| MsgError::Malformed)?;
        let body = r.read_bytes().map_err(|_| MsgError::Malformed)?;
        let signature = Signature::decode(&mut r).map_err(|_| MsgError::Malformed)?;
        r.finish().map_err(|_| MsgError::Malformed)?;

        if !sender.verify(&sender_signing_input(&self.recipient, &body), &signature) {
            return Err(MsgError::BadSignature);
        }
        Ok(OpenMessage { sender, body })
    }

    /// The delivery-hint recipient address.
    pub fn recipient(&self) -> Address {
        self.recipient
    }

    /// A stable id for gossip deduplication (BLAKE3 of the canonical encoding).
    pub fn id(&self) -> Hash {
        Hash::of(&self.encode_to_vec())
    }

    /// The on-wire size of the sealed ciphertext (a whole number of buckets + tag).
    pub fn sealed_len(&self) -> usize {
        self.ciphertext.len()
    }
}

impl Encode for Envelope {
    fn encode(&self, out: &mut Vec<u8>) {
        self.recipient.encode(out);
        out.extend_from_slice(&self.kem_ciphertext);
        write_bytes(out, &self.ciphertext);
    }
}

impl Decode for Envelope {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Envelope {
            recipient: Address::decode(r)?,
            kem_ciphertext: r.read_array::<KEM_CIPHERTEXT_LEN>()?,
            ciphertext: r.read_bytes()?,
        })
    }
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Envelope(to {}, {} bytes sealed, id {}…)",
            self.recipient,
            self.ciphertext.len(),
            &self.id().to_hex()[..12]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Identity {
        signing: Keypair,
        kem: wolf_crypto::KemKeypair,
    }

    fn identity(seed: &[u8]) -> Identity {
        Identity {
            signing: Keypair::from_seed(seed),
            kem: wolf_crypto::KemKeypair::from_seed(seed),
        }
    }

    #[test]
    fn seal_open_roundtrip_authenticates_sender() {
        let alice = identity(b"alice");
        let bob = identity(b"bob");

        let env = Envelope::seal(
            bob.signing.address(),
            &bob.kem.public,
            &alice.signing,
            b"salut la meute",
        )
        .unwrap();

        let open = env.open(&bob.kem.secret).unwrap();
        assert_eq!(open.body_str(), Some("salut la meute"));
        assert_eq!(open.sender_address(), alice.signing.address());
    }

    #[test]
    fn a_third_party_cannot_open() {
        let alice = identity(b"alice");
        let bob = identity(b"bob");
        let mallory = identity(b"mallory");

        let env = Envelope::seal(bob.signing.address(), &bob.kem.public, &alice.signing, b"secret").unwrap();
        // Mallory's KEM secret yields a different shared secret → AEAD tag fails.
        assert_eq!(env.open(&mallory.kem.secret), Err(MsgError::Crypto));
    }

    #[test]
    fn tampering_is_detected() {
        let alice = identity(b"alice");
        let bob = identity(b"bob");
        let env = Envelope::seal(bob.signing.address(), &bob.kem.public, &alice.signing, b"hello").unwrap();

        // Flip a byte of the ciphertext: the AEAD tag rejects it.
        let mut bytes = env.encode_to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let tampered = Envelope::decode_all(&bytes).unwrap();
        assert_eq!(tampered.open(&bob.kem.secret), Err(MsgError::Crypto));
    }

    #[test]
    fn short_messages_share_one_bucket_size() {
        let alice = identity(b"alice");
        let bob = identity(b"bob");
        let a = Envelope::seal(bob.signing.address(), &bob.kem.public, &alice.signing, b"hi").unwrap();
        let b = Envelope::seal(
            bob.signing.address(),
            &bob.kem.public,
            &alice.signing,
            b"a considerably longer but still short message",
        )
        .unwrap();
        // Different contents, identical sealed size — length is hidden (B4).
        assert_eq!(a.sealed_len(), b.sealed_len());
    }

    #[test]
    fn envelope_codec_roundtrips() {
        let alice = identity(b"alice");
        let bob = identity(b"bob");
        let env = Envelope::seal(bob.signing.address(), &bob.kem.public, &alice.signing, b"wire").unwrap();
        let decoded = Envelope::decode_all(&env.encode_to_vec()).unwrap();
        assert_eq!(decoded, env);
        assert_eq!(decoded.id(), env.id());
        // And it still opens after a round-trip through the wire form.
        assert_eq!(decoded.open(&bob.kem.secret).unwrap().body, b"wire");
    }
}
