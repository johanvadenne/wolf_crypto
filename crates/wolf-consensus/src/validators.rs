//! The validator set (Specs §6). In the M1 configuration the multiplier is frozen at
//! 1, so a validator's `weight` is simply its stake — `poids = caution × 1`.

use std::collections::BTreeMap;

use wolf_crypto::{Address, Hash, PublicKey};

/// A single validator: its verification key, consensus weight, and randomness-beacon
/// commitment (the tip of its commitment chain, sealed at bond time — Menace A4).
#[derive(Clone, Debug)]
pub struct ValidatorInfo {
    pub pubkey: PublicKey,
    pub weight: u64,
    pub commitment: Hash,
}

/// The set of validators that may propose and vote on blocks.
#[derive(Clone, Debug, Default)]
pub struct ValidatorSet {
    validators: BTreeMap<Address, ValidatorInfo>,
}

impl ValidatorSet {
    /// An empty set.
    pub fn new() -> Self {
        ValidatorSet::default()
    }

    /// Build a set from `(pubkey, weight, beacon_commitment)` triples.
    pub fn from_validators(items: impl IntoIterator<Item = (PublicKey, u64, Hash)>) -> Self {
        let mut set = ValidatorSet::new();
        for (pubkey, weight, commitment) in items {
            set.insert(pubkey, weight, commitment);
        }
        set
    }

    /// Add or replace a validator (keyed by its address).
    pub fn insert(&mut self, pubkey: PublicKey, weight: u64, commitment: Hash) {
        let address = pubkey.address();
        self.validators.insert(
            address,
            ValidatorInfo {
                pubkey,
                weight,
                commitment,
            },
        );
    }

    /// Look up a validator by address.
    pub fn get(&self, address: &Address) -> Option<&ValidatorInfo> {
        self.validators.get(address)
    }

    /// Iterate over the validator addresses.
    pub fn addresses(&self) -> impl Iterator<Item = &Address> {
        self.validators.keys()
    }

    /// Whether `address` is a validator.
    pub fn contains(&self, address: &Address) -> bool {
        self.validators.contains_key(address)
    }

    /// The round-robin proposer for `height` at `view`: the `((height + view) mod n)`-th
    /// validator in address order. A deterministic fallback; [`proposer_by_seed`] draws
    /// from the beacon instead.
    pub fn proposer_at(&self, height: u64, view: u64) -> Option<&Address> {
        let n = self.validators.len();
        if n == 0 {
            return None;
        }
        self.validators
            .keys()
            .nth(((height.wrapping_add(view)) % n as u64) as usize)
    }

    /// The proposer for `height`/`view` drawn from a random `seed` (the chain's beacon
    /// randomness). Unpredictable in advance — a censor cannot know whose turn is next
    /// (parade A5), and a targeted attacker cannot line up the schedule (A1). `view`
    /// rotates the pick on timeout for liveness. Deterministic given the seed, so every
    /// node agrees.
    pub fn proposer_by_seed(&self, seed: Hash, height: u64, view: u64) -> Option<&Address> {
        let n = self.validators.len();
        if n == 0 {
            return None;
        }
        let mut buf = Vec::with_capacity(32 + 16);
        buf.extend_from_slice(seed.as_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&view.to_le_bytes());
        let draw = Hash::of(&buf);
        let mut idx = [0u8; 8];
        idx.copy_from_slice(&draw.as_bytes()[..8]);
        let pick = (u64::from_le_bytes(idx) % n as u64) as usize;
        self.validators.keys().nth(pick)
    }

    /// Total consensus weight across all validators.
    pub fn total_weight(&self) -> u64 {
        self.validators.values().map(|v| v.weight).sum()
    }

    /// Number of validators.
    pub fn len(&self) -> usize {
        self.validators.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
}
