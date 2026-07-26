//! State records and their namespaced keys (Specs §5).
//!
//! Every logical key (`account/<addr>`, `name/<name>`, …) is mapped to a uniform
//! 32-byte SMT key by `H(namespace_tag || sub_key)`, which both fixes the width and
//! separates the namespaces.

use std::collections::BTreeMap;

use wolf_crypto::{Address, Hash, PublicKey};
use wolf_types::bourse::BourseState;
use wolf_types::codec::{
    write_u128, write_u32, write_u64, write_u8, CodecError, Decode, Encode, Reader,
};

/// Namespace tags separating the SMT key spaces of §5.
pub mod ns {
    /// `account/<address>`
    pub const ACCOUNT: u8 = 0x01;
    /// `name/<name>`
    pub const NAME: u8 = 0x02;
    /// `namecommit/<commitment>`
    pub const NAME_COMMIT: u8 = 0x03;
    /// `validator/<address>`
    pub const VALIDATOR: u8 = 0x04;
    /// `bourse/<id>`
    pub const BOURSE: u8 = 0x05;
    /// `identity/<id>`
    pub const IDENTITY: u8 = 0x06;
}

/// A 32-byte key into the sparse Merkle state tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub struct StateKey(pub [u8; 32]);

impl StateKey {
    fn derive(tag: u8, sub: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(1 + sub.len());
        buf.push(tag);
        buf.extend_from_slice(sub);
        StateKey(*Hash::of(&buf).as_bytes())
    }

    /// Key for an account record.
    pub fn account(address: &Address) -> Self {
        Self::derive(ns::ACCOUNT, address.as_bytes())
    }

    /// Key for a registered name.
    pub fn name(name: &str) -> Self {
        Self::derive(ns::NAME, name.as_bytes())
    }

    /// Key for a pending name commitment.
    pub fn name_commit(commitment: &Hash) -> Self {
        Self::derive(ns::NAME_COMMIT, commitment.as_bytes())
    }

    /// Key for a validator record.
    pub fn validator(address: &Address) -> Self {
        Self::derive(ns::VALIDATOR, address.as_bytes())
    }

    /// Key for a bourse record.
    pub fn bourse(id: &Hash) -> Self {
        Self::derive(ns::BOURSE, id.as_bytes())
    }

    /// Key for an identity record (keyed by its stable id address).
    pub fn identity(id: &Address) -> Self {
        Self::derive(ns::IDENTITY, id.as_bytes())
    }
}

/// An account: its balances and per-lane nonces (Specs §5, §4 two-dimensional nonce).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Spendable WLF balance (base units).
    pub balance: u128,
    /// Declared offline-spendable ceiling — the "solde nomade" (R1). A publicly-known
    /// cap on what this account may promise via nomad notes while partitioned. Default 0.
    pub nomad_credit: u128,
    /// WLF already redeemed via nomad notes against the ceiling. Reset to 0 when the
    /// ceiling is re-declared online (a fresh offline budget).
    pub nomad_spent: u128,
    /// Optional collateral backing the nomad credit; seized on a proven double-spend (R2)
    /// to compensate the victim. Held outside `balance`.
    pub nomad_bond: u128,
    /// `lane -> next expected sequence`. Lane 0 is the online lane; lanes ≥ 1 are nomad
    /// lanes (one per device, so two honest devices never collide — R2).
    pub nonces: BTreeMap<u32, u64>,
}

impl Account {
    /// The next sequence expected on `lane` (0 if the lane was never used).
    pub fn next_nonce(&self, lane: u32) -> u64 {
        self.nonces.get(&lane).copied().unwrap_or(0)
    }

    /// Advance the sequence of `lane` by one.
    pub fn bump_nonce(&mut self, lane: u32) {
        let next = self.next_nonce(lane) + 1;
        self.nonces.insert(lane, next);
    }
}

impl Encode for Account {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u128(out, self.balance);
        write_u128(out, self.nomad_credit);
        write_u128(out, self.nomad_spent);
        write_u128(out, self.nomad_bond);
        write_u32(out, self.nonces.len() as u32);
        // BTreeMap iterates in ascending lane order → canonical.
        for (lane, seq) in &self.nonces {
            write_u32(out, *lane);
            write_u64(out, *seq);
        }
    }
}

impl Decode for Account {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let balance = r.read_u128()?;
        let nomad_credit = r.read_u128()?;
        let nomad_spent = r.read_u128()?;
        let nomad_bond = r.read_u128()?;
        let count = r.read_u32()? as usize;
        let mut nonces = BTreeMap::new();
        let mut previous: Option<u32> = None;
        for _ in 0..count {
            let lane = r.read_u32()?;
            // Enforce strictly ascending lanes so the encoding stays canonical.
            if previous.is_some_and(|p| lane <= p) {
                return Err(CodecError::InvalidLength);
            }
            previous = Some(lane);
            nonces.insert(lane, r.read_u64()?);
        }
        Ok(Account {
            balance,
            nomad_credit,
            nomad_spent,
            nomad_bond,
            nonces,
        })
    }
}

/// A registered readable name → its owner (Specs §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub owner: Address,
}

impl Encode for Name {
    fn encode(&self, out: &mut Vec<u8>) {
        self.owner.encode(out);
    }
}

impl Decode for Name {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Name {
            owner: Address::decode(r)?,
        })
    }
}

/// A pending name commitment: who committed and at what height (for a future timeout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameCommit {
    pub owner: Address,
    pub height: u64,
}

impl Encode for NameCommit {
    fn encode(&self, out: &mut Vec<u8>) {
        self.owner.encode(out);
        write_u64(out, self.height);
    }
}

impl Decode for NameCommit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(NameCommit {
            owner: Address::decode(r)?,
            height: r.read_u64()?,
        })
    }
}

/// A linearly-vesting grant of validator reward (Distribution §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VestingGrant {
    /// Epoch the grant started vesting.
    pub start_epoch: u64,
    /// Original amount of the grant.
    pub amount: u128,
    /// Amount already released to the liquid balance.
    pub released: u128,
}

impl Encode for VestingGrant {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u64(out, self.start_epoch);
        write_u128(out, self.amount);
        write_u128(out, self.released);
    }
}

impl Decode for VestingGrant {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(VestingGrant {
            start_epoch: r.read_u64()?,
            amount: r.read_u128()?,
            released: r.read_u128()?,
        })
    }
}

/// A validator's bonded caution and the vesting schedule of its liquid rewards
/// (Specs §5 `validator/<address>`; caution auto-constituée, Distribution §2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validator {
    /// Bonded, slashable stake. Grows with emission rewards (auto-constitution).
    pub caution: u128,
    /// Liquid reward still vesting, oldest first (strictly ascending `start_epoch`).
    pub vesting: Vec<VestingGrant>,
}

impl Encode for Validator {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u128(out, self.caution);
        write_u32(out, self.vesting.len() as u32);
        for grant in &self.vesting {
            grant.encode(out);
        }
    }
}

impl Decode for Validator {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let caution = r.read_u128()?;
        let count = r.read_u32()? as usize;
        let mut vesting = Vec::new();
        let mut previous: Option<u64> = None;
        for _ in 0..count {
            let grant = VestingGrant::decode(r)?;
            // Enforce strictly ascending epochs so the encoding stays canonical.
            if previous.is_some_and(|p| grant.start_epoch <= p) {
                return Err(CodecError::InvalidLength);
            }
            previous = Some(grant.start_epoch);
            vesting.push(grant);
        }
        Ok(Validator { caution, vesting })
    }
}

/// A 2-party payment channel record (Specs §5 `bourse/<id>`, §8). Public keys are stored
/// so a close/contest can verify both parties' co-signatures on-chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bourse {
    pub party_a: PublicKey,
    pub party_b: PublicKey,
    /// Total locked (`deposit_a + deposit_b`); every settlement state must sum to it.
    pub total: u128,
    pub status: BourseStatus,
}

/// The lifecycle status of a bourse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BourseStatus {
    /// Live channel.
    Open,
    /// A unilateral close is in progress and can still be contested.
    Closing {
        /// The best (highest-sequence) state seen so far.
        state: BourseState,
        /// Who submitted the original close (penalized if the close is contested, C5).
        closer: Address,
        /// Finalized height at/after which the bourse may settle.
        deadline: u64,
        /// Whether a higher-sequence state has overridden the closer's (fraud proven).
        contested: bool,
    },
}

impl Encode for Bourse {
    fn encode(&self, out: &mut Vec<u8>) {
        self.party_a.encode(out);
        self.party_b.encode(out);
        write_u128(out, self.total);
        self.status.encode(out);
    }
}

impl Decode for Bourse {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Bourse {
            party_a: PublicKey::decode(r)?,
            party_b: PublicKey::decode(r)?,
            total: r.read_u128()?,
            status: BourseStatus::decode(r)?,
        })
    }
}

impl Encode for BourseStatus {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            BourseStatus::Open => write_u8(out, 0),
            BourseStatus::Closing {
                state,
                closer,
                deadline,
                contested,
            } => {
                write_u8(out, 1);
                state.encode(out);
                closer.encode(out);
                write_u64(out, *deadline);
                write_u8(out, u8::from(*contested));
            }
        }
    }
}

impl Decode for BourseStatus {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.read_u8()? {
            0 => Ok(BourseStatus::Open),
            1 => Ok(BourseStatus::Closing {
                state: BourseState::decode(r)?,
                closer: Address::decode(r)?,
                deadline: r.read_u64()?,
                contested: match r.read_u8()? {
                    0 => false,
                    1 => true,
                    other => return Err(CodecError::UnknownTag(other)),
                },
            }),
            other => Err(CodecError::UnknownTag(other)),
        }
    }
}

/// A pending social-recovery rotation (Menace G4): the guardians have authorized rotating
/// the controller to `new_key`, but it only takes effect after `deadline`, during which the
/// current controller can veto it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The address the controller will rotate to once finalized.
    pub new_key: Address,
    /// Finalized height at/after which the rotation may be finalized.
    pub deadline: u64,
}

impl Encode for Recovery {
    fn encode(&self, out: &mut Vec<u8>) {
        self.new_key.encode(out);
        write_u64(out, self.deadline);
    }
}

impl Decode for Recovery {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Recovery {
            new_key: Address::decode(r)?,
            deadline: r.read_u64()?,
        })
    }
}

/// A multi-device identity (Specs §5 `identity/<id>`, Concept §2). The `id` is a stable
/// anchor; the controlling key rotates via social recovery. `devices` are per-device
/// sub-keys; `guardians` co-sign recovery at the `threshold`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The address currently authorized to control the identity (rotatable).
    pub current_key: Address,
    /// Per-device sub-key addresses (R1).
    pub devices: Vec<Address>,
    /// Social-recovery guardians.
    pub guardians: Vec<Address>,
    /// Guardians required to authorize a recovery.
    pub threshold: u32,
    /// A pending recovery in its contestation window, if any.
    pub recovery: Option<Recovery>,
}

fn encode_addrs(out: &mut Vec<u8>, addrs: &[Address]) {
    write_u32(out, addrs.len() as u32);
    for a in addrs {
        a.encode(out);
    }
}

fn decode_addrs(r: &mut Reader<'_>) -> Result<Vec<Address>, CodecError> {
    let n = r.read_u32()? as usize;
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        v.push(Address::decode(r)?);
    }
    Ok(v)
}

impl Encode for Identity {
    fn encode(&self, out: &mut Vec<u8>) {
        self.current_key.encode(out);
        encode_addrs(out, &self.devices);
        encode_addrs(out, &self.guardians);
        write_u32(out, self.threshold);
        match &self.recovery {
            Some(rec) => {
                write_u8(out, 1);
                rec.encode(out);
            }
            None => write_u8(out, 0),
        }
    }
}

impl Decode for Identity {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Identity {
            current_key: Address::decode(r)?,
            devices: decode_addrs(r)?,
            guardians: decode_addrs(r)?,
            threshold: r.read_u32()?,
            recovery: match r.read_u8()? {
                0 => None,
                1 => Some(Recovery::decode(r)?),
                other => return Err(CodecError::UnknownTag(other)),
            },
        })
    }
}
