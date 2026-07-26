//! The randomness beacon (Menace A4): a grind-resistant source of chain randomness.
//!
//! Deriving randomness from a block hash is biasable — whoever builds the block can try
//! variants and publish the one whose hash suits them (to dodge a challenge, or win a
//! draw). Wolf's parade (R2) is a **commitment chain sealed at bond time**: each
//! validator commits, in advance, to the tip of a hash chain `c_L = H^L(seed)`.
//! Proposing a block *is* revealing the next link back down the chain. The proposer can
//! neither choose the value (the chain is fixed by a secret seed committed long ago) nor
//! hide it without passing its turn. Each block folds the revealed link into the beacon.
//!
//! Verification is O(1): the previous link a validator revealed is remembered, and each
//! new reveal must hash to it (`H(reveal) == previous_reveal`), chaining transitively
//! back to the sealed commitment.
//!
//! The residual attack is *withholding* — the last revealer in a mixing window computing
//! the outcome and choosing to abstain if it dislikes it. That is what the VDF closes:
//! an incompressibly sequential delay, longer than the decision window, so the outcome
//! cannot be known in time to withhold. See [`crate::vdf`] for a real Wesolowski VDF
//! (eval slow, verify fast); wiring it at the epoch boundary is the remaining step, and
//! a production deployment needs a delay-secure modulus (see the note there).

use std::collections::HashMap;

use wolf_crypto::Hash;

/// Default commitment-chain length: the number of times a validator can ever reveal
/// (i.e. propose). Generous for demos; building it is a few thousand hashes.
pub const CHAIN_LENGTH: usize = 4096;

const SEED_DOMAIN: &[u8] = b"wolf/beacon/seed/v1";
const MIX_DOMAIN: &[u8] = b"wolf/beacon/mix/v1";

/// A validator's private commitment chain. The tip [`commitment`](Self::commitment) is
/// published (sealed to the bond); the preimages are revealed one per proposal.
pub struct CommitmentChain {
    /// `links[0] = c_0 … links[L] = c_L`; `c_L` is the commitment.
    links: Vec<Hash>,
    /// `H(link) -> link`, so the preimage of the last reveal is found in O(1).
    by_image: HashMap<Hash, Hash>,
}

impl CommitmentChain {
    /// Build a chain of `length` links from a **secret** seed. The secrecy of the seed
    /// is what prevents others from predicting reveals — never derive it from public
    /// data.
    pub fn from_seed(seed: &[u8], length: usize) -> Self {
        let mut start = Vec::with_capacity(SEED_DOMAIN.len() + seed.len());
        start.extend_from_slice(SEED_DOMAIN);
        start.extend_from_slice(seed);

        let mut links = Vec::with_capacity(length + 1);
        let mut current = Hash::of(&start);
        links.push(current);
        for _ in 0..length {
            current = Hash::of(current.as_bytes());
            links.push(current);
        }

        let mut by_image = HashMap::with_capacity(length);
        for pair in links.windows(2) {
            by_image.insert(pair[1], pair[0]); // H(pair[0]) == pair[1]
        }
        CommitmentChain { links, by_image }
    }

    /// The published commitment `c_L`.
    pub fn commitment(&self) -> Hash {
        *self.links.last().expect("chain is non-empty")
    }

    /// The reveal that follows `previous_reveal` (its preimage in the chain), or `None`
    /// if the chain is exhausted. The first reveal follows the commitment itself.
    pub fn reveal_after(&self, previous_reveal: Hash) -> Option<Hash> {
        self.by_image.get(&previous_reveal).copied()
    }

    /// Number of reveals this chain can produce.
    pub fn length(&self) -> usize {
        self.links.len() - 1
    }
}

/// Check that `reveal` is the valid predecessor of `previous_reveal`: `H(reveal)` must
/// equal `previous_reveal`. This chains transitively to the sealed commitment.
pub fn verify_link(previous_reveal: Hash, reveal: Hash) -> bool {
    Hash::of(reveal.as_bytes()) == previous_reveal
}

/// Fold a revealed link into the running beacon.
pub fn mix(previous_randomness: Hash, reveal: Hash) -> Hash {
    let mut buf = Vec::with_capacity(MIX_DOMAIN.len() + 64);
    buf.extend_from_slice(MIX_DOMAIN);
    buf.extend_from_slice(previous_randomness.as_bytes());
    buf.extend_from_slice(reveal.as_bytes());
    Hash::of(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveals_chain_back_to_the_commitment() {
        let chain = CommitmentChain::from_seed(b"validator-secret", 64);
        let commitment = chain.commitment();

        // Walk the reveals: each must verify against the previous one, starting at the
        // commitment. And a proposer cannot skip or reorder — reveals are forced.
        let mut previous = commitment;
        for _ in 0..64 {
            let reveal = chain.reveal_after(previous).expect("chain not exhausted");
            assert!(verify_link(previous, reveal));
            assert_ne!(reveal, previous);
            previous = reveal;
        }
        // Exhausted: c_0 has no preimage in the chain.
        assert!(chain.reveal_after(previous).is_none());
    }

    #[test]
    fn a_forged_reveal_does_not_verify() {
        let chain = CommitmentChain::from_seed(b"secret", 8);
        let first = chain.reveal_after(chain.commitment()).unwrap();
        assert!(verify_link(chain.commitment(), first));
        // Any other value fails.
        assert!(!verify_link(chain.commitment(), Hash::of(b"guess")));
    }

    #[test]
    fn distinct_seeds_give_distinct_commitments_and_mixes() {
        let a = CommitmentChain::from_seed(b"a", 16);
        let b = CommitmentChain::from_seed(b"b", 16);
        assert_ne!(a.commitment(), b.commitment());

        let base = Hash::of(b"prev");
        let ra = a.reveal_after(a.commitment()).unwrap();
        let rb = b.reveal_after(b.commitment()).unwrap();
        assert_ne!(mix(base, ra), mix(base, rb));
        // mix is deterministic.
        assert_eq!(mix(base, ra), mix(base, ra));
    }

}
