//! Bourses — 2-party payment channels (Specs §8).
//!
//! A [`BourseState`] is the off-chain balance snapshot the two parties co-sign as they
//! transact; only the final one touches the chain. It carries the `bourse_id` so a state
//! cannot be replayed on another channel, and an `is_final` flag that both parties set to
//! authorize an immediate cooperative close (versus a unilateral close, which opens a
//! contestation window).

use wolf_crypto::{Address, Hash, PublicKey, SecretKey, Signature};

use crate::codec::{write_u128, write_u64, write_u8, CodecError, Decode, Encode, Reader};

/// An off-chain channel state: the balances at a given sequence number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BourseState {
    pub bourse_id: Hash,
    /// Monotonic sequence; the highest co-signed state wins on close.
    pub sequence: u64,
    pub balance_a: u128,
    pub balance_b: u128,
    /// `true` when both parties agree this is the final state (cooperative close).
    pub is_final: bool,
}

impl BourseState {
    /// The bytes both parties sign (the whole canonical encoding).
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    /// Sign this state.
    pub fn sign(&self, secret: &SecretKey) -> Signature {
        secret.sign(&self.signing_bytes())
    }

    /// Verify a signature over this state.
    pub fn verify(&self, pubkey: &PublicKey, sig: &Signature) -> bool {
        pubkey.verify(&self.signing_bytes(), sig)
    }
}

impl Encode for BourseState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.bourse_id.encode(out);
        write_u64(out, self.sequence);
        write_u128(out, self.balance_a);
        write_u128(out, self.balance_b);
        write_u8(out, u8::from(self.is_final));
    }
}

impl Decode for BourseState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let bourse_id = Hash::decode(r)?;
        let sequence = r.read_u64()?;
        let balance_a = r.read_u128()?;
        let balance_b = r.read_u128()?;
        let is_final = match r.read_u8()? {
            0 => false,
            1 => true,
            other => return Err(CodecError::UnknownTag(other)),
        };
        Ok(BourseState {
            bourse_id,
            sequence,
            balance_a,
            balance_b,
            is_final,
        })
    }
}

/// A [`BourseState`] co-signed by both parties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBourseState {
    pub state: BourseState,
    pub sig_a: Signature,
    pub sig_b: Signature,
}

impl SignedBourseState {
    /// Co-sign `state` with both secret keys (convenience for wallets, tests, demos).
    pub fn co_sign(state: BourseState, secret_a: &SecretKey, secret_b: &SecretKey) -> Self {
        let sig_a = state.sign(secret_a);
        let sig_b = state.sign(secret_b);
        SignedBourseState {
            state,
            sig_a,
            sig_b,
        }
    }

    /// Verify both signatures against the parties' keys.
    pub fn verify(&self, pubkey_a: &PublicKey, pubkey_b: &PublicKey) -> bool {
        self.state.verify(pubkey_a, &self.sig_a) && self.state.verify(pubkey_b, &self.sig_b)
    }
}

impl Encode for SignedBourseState {
    fn encode(&self, out: &mut Vec<u8>) {
        self.state.encode(out);
        self.sig_a.encode(out);
        self.sig_b.encode(out);
    }
}

impl Decode for SignedBourseState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(SignedBourseState {
            state: BourseState::decode(r)?,
            sig_a: Signature::decode(r)?,
            sig_b: Signature::decode(r)?,
        })
    }
}

/// Deterministic id of a bourse between `party_a` and `party_b` with a chosen `salt`
/// (lets the same pair open several channels).
pub fn bourse_id(chain_id: Hash, party_a: &Address, party_b: &Address, salt: &[u8; 32]) -> Hash {
    let mut buf = Vec::with_capacity(32 * 4);
    buf.extend_from_slice(chain_id.as_bytes());
    buf.extend_from_slice(party_a.as_bytes());
    buf.extend_from_slice(party_b.as_bytes());
    buf.extend_from_slice(salt);
    Hash::of(&buf)
}

/// The bytes party B signs to consent to opening a bourse on the given terms.
pub fn bourse_open_terms(
    chain_id: Hash,
    party_a: &Address,
    party_b: &Address,
    deposit_a: u128,
    deposit_b: u128,
    salt: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + 32 * 4 + 32);
    buf.extend_from_slice(b"wolf/bourse-open");
    buf.extend_from_slice(chain_id.as_bytes());
    buf.extend_from_slice(party_a.as_bytes());
    buf.extend_from_slice(party_b.as_bytes());
    buf.extend_from_slice(&deposit_a.to_le_bytes());
    buf.extend_from_slice(&deposit_b.to_le_bytes());
    buf.extend_from_slice(salt);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::Keypair;

    fn state(id: Hash, seq: u64, a: u128, b: u128, is_final: bool) -> BourseState {
        BourseState {
            bourse_id: id,
            sequence: seq,
            balance_a: a,
            balance_b: b,
            is_final,
        }
    }

    #[test]
    fn co_signed_state_verifies() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let s = state(Hash::of(b"id"), 3, 60, 40, false);
        let signed = SignedBourseState::co_sign(s, &a.secret, &b.secret);
        assert!(signed.verify(&a.public, &b.public));
        // Swapping the parties' keys fails.
        assert!(!signed.verify(&b.public, &a.public));
    }

    #[test]
    fn tampered_state_fails_verification() {
        let a = Keypair::generate();
        let b = Keypair::generate();
        let mut signed =
            SignedBourseState::co_sign(state(Hash::of(b"id"), 1, 50, 50, false), &a.secret, &b.secret);
        signed.state.balance_a = 90; // move money after signing
        assert!(!signed.verify(&a.public, &b.public));
    }

    #[test]
    fn state_roundtrips() {
        let s = state(Hash::of(b"id"), 7, 10, 90, true);
        let bytes = s.encode_to_vec();
        assert_eq!(BourseState::decode_all(&bytes).unwrap(), s);
    }
}
