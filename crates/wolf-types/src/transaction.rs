//! Transactions for Cran 1 (Specs §4): a common envelope plus a typed payload.
//!
//! The nonce is two-dimensional — `(lane, sequence)` — per R1: a final lane and,
//! later, one nomad lane per device sub-key. The signature covers every field of the
//! envelope except itself, so the transaction id is stable across the (hedged,
//! non-deterministic) ML-DSA signature.

use wolf_crypto::{Address, Hash, PublicKey, SecretKey, Signature};

use crate::block::BlockHeader;
use crate::bourse::SignedBourseState;
use crate::nomad::NomadNote;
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
    /// [`super::Payload::SlashEquivocation`].
    pub const SLASH_EQUIVOCATION: u8 = 0x08;
    /// [`super::Payload::SetNomadCredit`].
    pub const SET_NOMAD_CREDIT: u8 = 0x09;
    /// [`super::Payload::RedeemNomadNote`].
    pub const REDEEM_NOMAD_NOTE: u8 = 0x0A;
    /// [`super::Payload::SlashNomadDoublespend`].
    pub const SLASH_NOMAD_DOUBLESPEND: u8 = 0x0B;
    /// [`super::Payload::RegisterIdentity`].
    pub const REGISTER_IDENTITY: u8 = 0x0C;
    /// [`super::Payload::AddDevice`].
    pub const ADD_DEVICE: u8 = 0x0D;
    /// [`super::Payload::InitiateRecovery`].
    pub const INITIATE_RECOVERY: u8 = 0x0E;
    /// [`super::Payload::CancelRecovery`].
    pub const CANCEL_RECOVERY: u8 = 0x0F;
    /// [`super::Payload::FinalizeRecovery`].
    pub const FINALIZE_RECOVERY: u8 = 0x10;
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
    /// Denounce a validator's equivocation (Menace A2): two conflicting headers it signed
    /// at the same height. Executing this seizes the culprit's caution — half to the
    /// sender (the bounty), half burned. `culprit` is the offender's public key (needed to
    /// verify the header signatures against its address).
    SlashEquivocation {
        culprit: PublicKey,
        header_a: Box<BlockHeader>,
        header_b: Box<BlockHeader>,
    },
    /// Declare this account's offline-spendable ceiling and (optionally) lock a `bond`
    /// backing it (Concept §5). Online only; resets the spent counter for a fresh budget.
    SetNomadCredit { credit: u128, bond: u128 },
    /// Redeem an offline-signed nomad note on reconnection: pay `note.amount` from the
    /// note's signer to `note.to`, consuming the note's nomad-lane sequence.
    RedeemNomadNote { note: Box<NomadNote> },
    /// Denounce a nomad double-spend: two conflicting notes at one `(from, lane, sequence)`.
    /// Seizes the signer's nomad bond — half to the reporter, half burned (R2).
    SlashNomadDoublespend {
        note_a: Box<NomadNote>,
        note_b: Box<NomadNote>,
    },
    /// Register the sender's identity with social-recovery `guardians` and a `threshold`
    /// (Concept §2). The sender's address becomes the stable identity id.
    RegisterIdentity { guardians: Vec<Address>, threshold: u32 },
    /// Add a per-device sub-key to identity `id`, authorized by the current controller's
    /// signature over [`crate::identity::add_device_bytes`] (R1).
    AddDevice {
        id: Address,
        device: Address,
        controller: PublicKey,
        sig: Signature,
    },
    /// Open a social recovery of `id` toward `new_key`, authorized by a threshold of
    /// guardians (each `(pubkey, signature)` over [`crate::identity::recovery_init_bytes`]).
    /// Starts the contestation window (G4).
    InitiateRecovery {
        id: Address,
        new_key: Address,
        guardian_sigs: Vec<(PublicKey, Signature)>,
    },
    /// Veto a pending recovery of `id`; the current controller signs
    /// [`crate::identity::recovery_cancel_bytes`] (G4 contestation).
    CancelRecovery {
        id: Address,
        controller: PublicKey,
        sig: Signature,
    },
    /// Finalize a pending recovery of `id` once its window has elapsed — rotates the
    /// controller to `new_key`. Permissionless.
    FinalizeRecovery { id: Address },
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
            Payload::SlashEquivocation { .. } => tag::SLASH_EQUIVOCATION,
            Payload::SetNomadCredit { .. } => tag::SET_NOMAD_CREDIT,
            Payload::RedeemNomadNote { .. } => tag::REDEEM_NOMAD_NOTE,
            Payload::SlashNomadDoublespend { .. } => tag::SLASH_NOMAD_DOUBLESPEND,
            Payload::RegisterIdentity { .. } => tag::REGISTER_IDENTITY,
            Payload::AddDevice { .. } => tag::ADD_DEVICE,
            Payload::InitiateRecovery { .. } => tag::INITIATE_RECOVERY,
            Payload::CancelRecovery { .. } => tag::CANCEL_RECOVERY,
            Payload::FinalizeRecovery { .. } => tag::FINALIZE_RECOVERY,
        }
    }
}

fn write_addrs(out: &mut Vec<u8>, addrs: &[Address]) {
    write_u32(out, addrs.len() as u32);
    for a in addrs {
        a.encode(out);
    }
}

fn read_addrs(r: &mut Reader<'_>) -> Result<Vec<Address>, CodecError> {
    let n = r.read_u32()? as usize;
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        v.push(Address::decode(r)?);
    }
    Ok(v)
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
            Payload::SlashEquivocation {
                culprit,
                header_a,
                header_b,
            } => {
                culprit.encode(out);
                header_a.encode(out);
                header_b.encode(out);
            }
            Payload::SetNomadCredit { credit, bond } => {
                write_u128(out, *credit);
                write_u128(out, *bond);
            }
            Payload::RedeemNomadNote { note } => note.encode(out),
            Payload::SlashNomadDoublespend { note_a, note_b } => {
                note_a.encode(out);
                note_b.encode(out);
            }
            Payload::RegisterIdentity { guardians, threshold } => {
                write_addrs(out, guardians);
                write_u32(out, *threshold);
            }
            Payload::AddDevice {
                id,
                device,
                controller,
                sig,
            } => {
                id.encode(out);
                device.encode(out);
                controller.encode(out);
                sig.encode(out);
            }
            Payload::InitiateRecovery {
                id,
                new_key,
                guardian_sigs,
            } => {
                id.encode(out);
                new_key.encode(out);
                write_u32(out, guardian_sigs.len() as u32);
                for (pk, sig) in guardian_sigs {
                    pk.encode(out);
                    sig.encode(out);
                }
            }
            Payload::CancelRecovery {
                id,
                controller,
                sig,
            } => {
                id.encode(out);
                controller.encode(out);
                sig.encode(out);
            }
            Payload::FinalizeRecovery { id } => id.encode(out),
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
            tag::SLASH_EQUIVOCATION => Payload::SlashEquivocation {
                culprit: PublicKey::decode(r)?,
                header_a: Box::new(BlockHeader::decode(r)?),
                header_b: Box::new(BlockHeader::decode(r)?),
            },
            tag::SET_NOMAD_CREDIT => Payload::SetNomadCredit {
                credit: r.read_u128()?,
                bond: r.read_u128()?,
            },
            tag::REDEEM_NOMAD_NOTE => Payload::RedeemNomadNote {
                note: Box::new(NomadNote::decode(r)?),
            },
            tag::SLASH_NOMAD_DOUBLESPEND => Payload::SlashNomadDoublespend {
                note_a: Box::new(NomadNote::decode(r)?),
                note_b: Box::new(NomadNote::decode(r)?),
            },
            tag::REGISTER_IDENTITY => Payload::RegisterIdentity {
                guardians: read_addrs(r)?,
                threshold: r.read_u32()?,
            },
            tag::ADD_DEVICE => Payload::AddDevice {
                id: Address::decode(r)?,
                device: Address::decode(r)?,
                controller: PublicKey::decode(r)?,
                sig: Signature::decode(r)?,
            },
            tag::INITIATE_RECOVERY => {
                let id = Address::decode(r)?;
                let new_key = Address::decode(r)?;
                let n = r.read_u32()? as usize;
                let mut guardian_sigs = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    guardian_sigs.push((PublicKey::decode(r)?, Signature::decode(r)?));
                }
                Payload::InitiateRecovery {
                    id,
                    new_key,
                    guardian_sigs,
                }
            }
            tag::CANCEL_RECOVERY => Payload::CancelRecovery {
                id: Address::decode(r)?,
                controller: PublicKey::decode(r)?,
                sig: Signature::decode(r)?,
            },
            tag::FINALIZE_RECOVERY => Payload::FinalizeRecovery {
                id: Address::decode(r)?,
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
