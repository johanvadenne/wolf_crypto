//! `wolf-bourse` — the off-chain layer of Wolf bourses (Specs §8).
//!
//! [`BourseState`]/[`SignedBourseState`] (the co-signed on-chain settlement objects) live
//! in `wolf-types`; this crate adds the streaming micro-payment mechanism, **PayWord**
//! (Rivest–Shamir 1997, adopted in R2), and helpers to turn a stream into the final
//! bourse state.
//!
//! PayWord replaces one 2 420-byte signature per micro-payment with a single 32-byte hash
//! reveal: the payer commits `root = H^length(seed)`; revealing the pre-image `token(k)`
//! authorizes `k` tranches, verified by the payee in one hash.

use core::fmt;

use wolf_crypto::Hash;
use wolf_types::BourseState;

/// Errors from verifying a PayWord token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaywordError {
    /// The claimed tranche count did not advance beyond what was already paid.
    NotHigher,
    /// The revealed token does not hash back to the committed chain.
    BadToken,
}

impl fmt::Display for PaywordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PaywordError::NotHigher => f.write_str("payword token does not advance the count"),
            PaywordError::BadToken => f.write_str("payword token does not verify"),
        }
    }
}

impl std::error::Error for PaywordError {}

/// Hash `h` exactly `n` times.
fn hash_n(mut h: Hash, n: usize) -> Hash {
    for _ in 0..n {
        h = Hash::of(h.as_bytes());
    }
    h
}

/// The payer's side: a hash chain committing to a fixed number of tranches.
///
/// `chain[0]` is the committed `root`; `chain[length]` is the secret seed. `token(k)`
/// (= `chain[k]`) authorizes cumulative payment of `k` tranches, because hashing it `k`
/// times yields the root.
pub struct PaywordChain {
    chain: Vec<Hash>,
    tranche: u128,
}

impl PaywordChain {
    /// Build a chain of `length` tranches worth `tranche` base units each, from secret
    /// `seed_material`.
    pub fn new(length: usize, tranche: u128, seed_material: &[u8]) -> Self {
        let mut chain = vec![Hash::ZERO; length + 1];
        chain[length] = Hash::of(seed_material);
        for i in (0..length).rev() {
            chain[i] = Hash::of(chain[i + 1].as_bytes());
        }
        PaywordChain { chain, tranche }
    }

    /// The commitment sent to the payee up front.
    pub fn root(&self) -> Hash {
        self.chain[0]
    }

    /// Number of tranches this chain can authorize.
    pub fn length(&self) -> usize {
        self.chain.len() - 1
    }

    /// Value of one tranche (base units).
    pub fn tranche(&self) -> u128 {
        self.tranche
    }

    /// The 32-byte token authorizing cumulative payment of `k` tranches (`k ≤ length`).
    pub fn token(&self, k: usize) -> Hash {
        self.chain[k]
    }
}

/// The payee's side: verifies revealed tokens and tracks the cumulative amount owed.
pub struct PaywordMeter {
    tranche: u128,
    highest: usize,
    /// The last verified token; starts at the committed root (`token(0) == root`).
    last_token: Hash,
}

impl PaywordMeter {
    /// Start metering against a committed `root` with a given tranche value.
    pub fn new(root: Hash, tranche: u128) -> Self {
        PaywordMeter {
            tranche,
            highest: 0,
            last_token: root,
        }
    }

    /// Accept a `token` claiming `k` tranches; on success returns the new cumulative
    /// amount owed. Verification costs only `k - highest` hashes.
    pub fn accept(&mut self, token: Hash, k: usize) -> Result<u128, PaywordError> {
        if k <= self.highest {
            return Err(PaywordError::NotHigher);
        }
        if hash_n(token, k - self.highest) != self.last_token {
            return Err(PaywordError::BadToken);
        }
        self.highest = k;
        self.last_token = token;
        Ok(self.amount())
    }

    /// Tranches accepted so far.
    pub fn tranches(&self) -> usize {
        self.highest
    }

    /// Cumulative amount authorized so far (base units).
    pub fn amount(&self) -> u128 {
        self.tranche * self.highest as u128
    }
}

/// Build the final [`BourseState`] for a channel where A streamed `paid_a_to_b` to B on
/// top of the opening deposits. Ready to co-sign and submit as a cooperative close.
pub fn settlement_state(
    bourse_id: Hash,
    deposit_a: u128,
    deposit_b: u128,
    paid_a_to_b: u128,
    sequence: u64,
    is_final: bool,
) -> BourseState {
    BourseState {
        bourse_id,
        sequence,
        balance_a: deposit_a - paid_a_to_b,
        balance_b: deposit_b + paid_a_to_b,
        is_final,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_against_the_root() {
        let chain = PaywordChain::new(100, 5, b"secret-seed");
        let root = chain.root();
        // token(k) hashed k times equals the root.
        for k in [0usize, 1, 7, 50, 100] {
            assert_eq!(hash_n(chain.token(k), k), root);
        }
    }

    #[test]
    fn meter_accepts_increasing_tokens() {
        let chain = PaywordChain::new(10, 5, b"seed");
        let mut meter = PaywordMeter::new(chain.root(), 5);
        assert_eq!(meter.accept(chain.token(1), 1).unwrap(), 5);
        assert_eq!(meter.accept(chain.token(3), 3).unwrap(), 15);
        assert_eq!(meter.accept(chain.token(10), 10).unwrap(), 50);
        assert_eq!(meter.tranches(), 10);
    }

    #[test]
    fn meter_rejects_non_advancing_and_forged_tokens() {
        let chain = PaywordChain::new(10, 5, b"seed");
        let mut meter = PaywordMeter::new(chain.root(), 5);
        meter.accept(chain.token(4), 4).unwrap();
        // Not higher than 4.
        assert_eq!(meter.accept(chain.token(3), 3), Err(PaywordError::NotHigher));
        // A forged token for tranche 6.
        assert_eq!(
            meter.accept(Hash::of(b"forged"), 6),
            Err(PaywordError::BadToken)
        );
        // A real token but claiming the wrong count also fails.
        assert_eq!(
            meter.accept(chain.token(7), 8),
            Err(PaywordError::BadToken)
        );
    }

    #[test]
    fn settlement_reflects_the_stream() {
        let s = settlement_state(Hash::of(b"id"), 500, 500, 120, 12, true);
        assert_eq!(s.balance_a, 380);
        assert_eq!(s.balance_b, 620);
        assert!(s.is_final);
    }
}
