//! Votes and finality certificates (Specs §4–5). A block is final once strictly more
//! than two thirds of the committee weight has signed it (the classic BFT threshold).

use std::collections::BTreeSet;

use wolf_crypto::{Address, Hash, Keypair, Signature};
use wolf_types::codec::{CodecError, Decode, Encode, Reader};

use crate::validators::ValidatorSet;

/// A validator's signature over a block id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub block_id: Hash,
    pub voter: Address,
    pub signature: Signature,
}

impl Vote {
    /// Sign `block_id` with `keypair`.
    pub fn sign(block_id: Hash, keypair: &Keypair) -> Self {
        Vote {
            block_id,
            voter: keypair.address(),
            signature: keypair.sign(block_id.as_bytes()),
        }
    }

    /// Whether this vote's signature verifies against `pubkey` for its block id.
    fn is_valid_for(&self, pubkey: &wolf_crypto::PublicKey) -> bool {
        pubkey.verify(self.block_id.as_bytes(), &self.signature)
    }
}

// Canonical encoding so certificates can travel over wolf-net (catch-up sync: a
// block plus its certificate is a self-contained, re-verifiable proof of finality).
impl Encode for Certificate {
    fn encode(&self, out: &mut Vec<u8>) {
        self.block_id.encode(out);
        wolf_types::codec::write_u32(out, self.votes.len() as u32);
        for vote in &self.votes {
            vote.encode(out);
        }
    }
}

impl Decode for Certificate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let block_id = Hash::decode(r)?;
        let count = r.read_u32()? as usize;
        let mut votes = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            votes.push(Vote::decode(r)?);
        }
        Ok(Certificate { block_id, votes })
    }
}

// Canonical encoding so votes can travel over wolf-net. Fixed-size fields only.
impl Encode for Vote {
    fn encode(&self, out: &mut Vec<u8>) {
        self.block_id.encode(out);
        self.voter.encode(out);
        self.signature.encode(out);
    }
}

impl Decode for Vote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Vote {
            block_id: Hash::decode(r)?,
            voter: Address::decode(r)?,
            signature: Signature::decode(r)?,
        })
    }
}

/// A collection of votes for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub block_id: Hash,
    pub votes: Vec<Vote>,
}

impl Certificate {
    /// Start an empty certificate for `block_id`.
    pub fn new(block_id: Hash) -> Self {
        Certificate {
            block_id,
            votes: Vec::new(),
        }
    }

    /// Add a vote (ignored later unless it matches this block id and a real validator).
    pub fn add(&mut self, vote: Vote) {
        self.votes.push(vote);
    }

    /// Total weight of distinct, validated voters that signed this exact block id.
    pub fn signed_weight(&self, set: &ValidatorSet) -> u64 {
        let mut seen = BTreeSet::new();
        let mut weight = 0u64;
        for vote in &self.votes {
            if vote.block_id != self.block_id {
                continue;
            }
            let Some(info) = set.get(&vote.voter) else {
                continue;
            };
            if !seen.insert(vote.voter) {
                continue; // count each voter once
            }
            if vote.is_valid_for(&info.pubkey) {
                weight += info.weight;
            }
        }
        weight
    }

    /// Whether the signed weight strictly exceeds two thirds of the total (BFT finality).
    pub fn is_final(&self, set: &ValidatorSet) -> bool {
        (self.signed_weight(set) as u128) * 3 > (set.total_weight() as u128) * 2
    }
}
