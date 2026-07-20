//! The validator set (Specs §6). In the M1 configuration the multiplier is frozen at
//! 1, so a validator's `weight` is simply its stake — `poids = caution × 1`.

use std::collections::BTreeMap;

use wolf_crypto::{Address, PublicKey};

/// A single validator: its verification key and its consensus weight.
#[derive(Clone, Debug)]
pub struct ValidatorInfo {
    pub pubkey: PublicKey,
    pub weight: u64,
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

    /// Build a set from `(pubkey, weight)` pairs.
    pub fn from_validators(items: impl IntoIterator<Item = (PublicKey, u64)>) -> Self {
        let mut set = ValidatorSet::new();
        for (pubkey, weight) in items {
            set.insert(pubkey, weight);
        }
        set
    }

    /// Add or replace a validator (keyed by its address).
    pub fn insert(&mut self, pubkey: PublicKey, weight: u64) {
        let address = pubkey.address();
        self.validators
            .insert(address, ValidatorInfo { pubkey, weight });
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
    /// validator in address order. Deterministic on every node (BTreeMap keys are
    /// sorted). `view` starts at 0 and increments when the current proposer stays
    /// silent past the timeout, handing the turn to the next validator (liveness).
    /// TODO(A4/R2): replace with the commitment-chain + VDF random draw.
    pub fn proposer_at(&self, height: u64, view: u64) -> Option<&Address> {
        let n = self.validators.len();
        if n == 0 {
            return None;
        }
        self.validators
            .keys()
            .nth(((height.wrapping_add(view)) % n as u64) as usize)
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
