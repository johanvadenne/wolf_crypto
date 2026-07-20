//! Transactions for Cran 1 (Specs §4): a common envelope plus a typed payload.
//!
//! The nonce is two-dimensional — `(lane, sequence)` — per R1: a final lane and,
//! later, one nomad lane per device sub-key. The signature covers every field of the
//! envelope except itself, so the transaction id is stable across the (hedged,
//! non-deterministic) ML-DSA signature.

use wolf_crypto::{Address, Hash, PublicKey, SecretKey, Signature};

use crate::bourse::SignedBourseState;
use crate::codec::{
    write_string, write_u128, write_u32, write_u64, write_u8, CodecError, Decode, Encode, Reader,
};

/// Protocol version byte carried by every object (Specs §0).
pub const TX_VERSION: u8 = 1;

/// Transaction type tags — the `type` field of the envelope (Specs §4).
pub mod tag {
    /// [`super::Payload::Transfer`].
    pub const TRANSFER: u8 = 0x01;
    /// [`super::Payload::NameCommit`].
    pub const NAME_COMMIT: u8 = 0x02;
    /// [`super::Payload::NameReveal`].
    pub const NAME_REVEAL: u8 = 0x03;
    /// [`super::Payload::BourseOpen`].
    pub const BOURSE_OPEN: u8 = 0x04;
    /// [`super::Payload::BourseClose`].
    pub const BOURSE_CLOSE: u8 = 0x05;
    /// [`super::Payload::BourseContest`].
    pub const BOURSE_CONTEST: u8 = 0x06;
    /// [`super::Payload::BourseSettle`].
    pub const BOURSE_SETTLE: u8 = 0x07;
}

/// The typed payload (`charge_utile`). This is the M1 subset of the Cran 1 types:
/// `transfer`, `name_commit`, `name_reveal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Move `amount` of WLF (in base units) to `to`.
    Transfer { to: Address, amount: u128 },
    /// First phase of name registration: a hiding commitment (parade F4 — the block
    /// proposer cannot front-run a name it cannot yet see).
    NameCommit { commitment: Hash },
    /// Second phase: reveal the `name` and the `nonce` that opens the commitment.
    NameReveal { name: String, nonce: [u8; 32] },
    /// Open a 2-party bourse. Sent by party A; `party_b_sig` is B's consent over
    /// [`crate::bourse::bourse_open_terms`], so both deposits move in one transaction.
    BourseOpen {
        party_b: PublicKey,
        deposit_a: u128,
        deposit_b: u128,
        salt: [u8; 32],
        party_b_sig: Signature,
    },
    /// Close a bourse with a co-signed state. `is_final` settles immediately
    /// (cooperative); otherwise a contestation window opens (unilateral).
    BourseClose { signed_state: SignedBourseState },
    /// Override a closing bourse with a higher-sequence co-signed state (parade C5).
    BourseContest { signed_state: SignedBourseState },
    /// Settle a closing bourse once its contestation window has elapsed.
    BourseSettle { bourse_id: Hash },
}

impl Payload {
    /// The type tag of this payload.
    pub fn tag(&self) -> u8 {
        match self {
            Payload::Transfer { .. } => tag::TRANSFER,
            Payload::NameCommit { .. } => tag::NAME_COMMIT,
            Payload::NameReveal { .. } => tag::NAME_REVEAL,
            Payload::BourseOpen { .. } => tag::BOURSE_OPEN,
            Payload::BourseClose { .. } => tag::BOURSE_CLOSE,
            Payload::BourseContest { .. } => tag::BOURSE_CONTEST,
            Payload::BourseSettle { .. } => tag::BOURSE_SETTLE,
        }
    }
}

impl Encode for Payload {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u8(out, self.tag());
        match self {
            Payload::Transfer { to, amount } => {
                to.encode(out);
                write_u128(out, *amount);
            }
            Payload::NameCommit { commitment } => commitment.encode(out),
            Payload::NameReveal { name, nonce } => {
                write_string(out, name);
                out.extend_from_slice(nonce);
            }
            Payload::BourseOpen {
                party_b,
                deposit_a,
                deposit_b,
                salt,
                party_b_sig,
            } => {
                party_b.encode(out);
                write_u128(out, *deposit_a);
                write_u128(out, *deposit_b);
                out.extend_from_slice(salt);
                party_b_sig.encode(out);
            }
            Payload::BourseClose { signed_state } => signed_state.encode(out),
            Payload::BourseContest { signed_state } => signed_state.encode(out),
            Payload::BourseSettle { bourse_id } => bourse_id.encode(out),
        }
    }
}

impl Decode for Payload {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let tag = r.read_u8()?;
        Ok(match tag {
            tag::TRANSFER => Payload::Transfer {
                to: Address::decode(r)?,
                amount: r.read_u128()?,
            },
            tag::NAME_COMMIT => Payload::NameCommit {
                commitment: Hash::decode(r)?,
            },
            tag::NAME_REVEAL => Payload::NameReveal {
                name: r.read_string()?,
                nonce: r.read_array::<32>()?,
            },
            tag::BOURSE_OPEN => Payload::BourseOpen {
                party_b: PublicKey::decode(r)?,
                deposit_a: r.read_u128()?,
                deposit_b: r.read_u128()?,
                salt: r.read_array::<32>()?,
                party_b_sig: Signature::decode(r)?,
            },
            tag::BOURSE_CLOSE => Payload::BourseClose {
                signed_state: SignedBourseState::decode(r)?,
            },
            tag::BOURSE_CONTEST => Payload::BourseContest {
                signed_state: SignedBourseState::decode(r)?,
            },
            tag::BOURSE_SETTLE => Payload::BourseSettle {
                bourse_id: Hash::decode(r)?,
            },
            other => return Err(CodecError::UnknownTag(other)),
        })
    }
}

/// Encode the signed body of a transaction (everything but the signature). Shared by
/// [`Transaction`] and [`UnsignedTransaction`] so signer and verifier never disagree.
#[allow(clippy::too_many_arguments)]
fn encode_body(
    out: &mut Vec<u8>,
    version: u8,
    chain_id: &Hash,
    sender: &PublicKey,
    lane: u32,
    sequence: u64,
    payload: &Payload,
    max_fee: u128,
) {
    write_u8(out, version);
    chain_id.encode(out);
    sender.encode(out);
    write_u32(out, lane);
    write_u64(out, sequence);
    payload.encode(out);
    write_u128(out, max_fee);
}

/// A signed transaction ready for the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u8,
    pub chain_id: Hash,
    pub sender: PublicKey,
    /// Nonce dimension 1: the lane (0 = final lane; nomad lanes per device — R2).
    pub lane: u32,
    /// Nonce dimension 2: the sequence within the lane.
    pub sequence: u64,
    pub payload: Payload,
    pub max_fee: u128,
    pub signature: Signature,
}

impl Transaction {
    /// The bytes covered by the sender's signature (everything but the signature).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_body(
            &mut out,
            self.version,
            &self.chain_id,
            &self.sender,
            self.lane,
            self.sequence,
            &self.payload,
            self.max_fee,
        );
        out
    }

    /// Transaction id: `BLAKE3` over the signed body (signature excluded).
    pub fn id(&self) -> Hash {
        Hash::of(&self.signing_bytes())
    }

    /// Verify the envelope signature against the embedded sender key.
    pub fn verify_signature(&self) -> bool {
        self.sender.verify(&self.signing_bytes(), &self.signature)
    }

    /// The sender's address, derived from the embedded public key.
    pub fn sender_address(&self) -> Address {
        self.sender.address()
    }
}

impl Encode for Transaction {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_body(
            out,
            self.version,
            &self.chain_id,
            &self.sender,
            self.lane,
            self.sequence,
            &self.payload,
            self.max_fee,
        );
        self.signature.encode(out);
    }
}

impl Decode for Transaction {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Transaction {
            version: r.read_u8()?,
            chain_id: Hash::decode(r)?,
            sender: PublicKey::decode(r)?,
            lane: r.read_u32()?,
            sequence: r.read_u64()?,
            payload: Payload::decode(r)?,
            max_fee: r.read_u128()?,
            signature: Signature::decode(r)?,
        })
    }
}

/// A transaction envelope without its signature — build it, then [`sign`](Self::sign).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedTransaction {
    pub version: u8,
    pub chain_id: Hash,
    pub sender: PublicKey,
    pub lane: u32,
    pub sequence: u64,
    pub payload: Payload,
    pub max_fee: u128,
}

impl UnsignedTransaction {
    /// Build a v1 transaction with the current protocol version.
    pub fn new(
        chain_id: Hash,
        sender: PublicKey,
        lane: u32,
        sequence: u64,
        payload: Payload,
        max_fee: u128,
    ) -> Self {
        UnsignedTransaction {
            version: TX_VERSION,
            chain_id,
            sender,
            lane,
            sequence,
            payload,
            max_fee,
        }
    }

    /// The bytes a signer must sign for this envelope.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_body(
            &mut out,
            self.version,
            &self.chain_id,
            &self.sender,
            self.lane,
            self.sequence,
            &self.payload,
            self.max_fee,
        );
        out
    }

    /// Sign with `secret`, producing a complete [`Transaction`]. The caller is
    /// responsible for `secret` matching `self.sender`.
    pub fn sign(self, secret: &SecretKey) -> Transaction {
        let signature = secret.sign(&self.signing_bytes());
        Transaction {
            version: self.version,
            chain_id: self.chain_id,
            sender: self.sender,
            lane: self.lane,
            sequence: self.sequence,
            payload: self.payload,
            max_fee: self.max_fee,
            signature,
        }
    }
}
