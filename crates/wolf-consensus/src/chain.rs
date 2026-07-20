//! The local chain driver (M1): genesis, block production, validation and commit.
//!
//! This is the *minimal* consensus of Specs §6 — enough to run a local chain of a few
//! validators that produce and finalize blocks of transfers and names. Deliberately
//! deferred to later milestones: the epoch randomness here is a placeholder
//! (`H(parent_randomness || height)`), not the commitment-chain + VDF of A4/R2; there
//! is no networking (M2, `wolf-net`); emission and fees are not yet distributed.

use core::fmt;

use wolf_crypto::{merkle_root, Address, Hash, Keypair, Signature, SIGNATURE_LEN};
use wolf_economics as econ;
use wolf_state::{BlockContext, ExecError, State};
use wolf_types::{Block, BlockHeader, UnsignedHeader, HEADER_VERSION};

use crate::certificate::Certificate;
use crate::validators::ValidatorSet;

/// Blocks per epoch (Specs §6: 720 blocks ≈ 1 h at 5 s/block).
pub const EPOCH_BLOCKS: u64 = 720;

/// Why a block was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    WrongVersion(u8),
    WrongChain,
    BadHeight { expected: u64, got: u64 },
    BadParent,
    EpochMismatch,
    RandomnessMismatch,
    EmissionMismatch,
    /// Proposer is not in the validator set.
    NotAValidator,
    /// The header signature does not verify against the proposer key.
    BadProposerSignature,
    TxsRootMismatch,
    StateRootMismatch,
    /// A transaction in the block failed to execute.
    Tx(ExecError),
    /// The certificate is for a different block than the one presented.
    CertificateMismatch,
    /// The certificate does not reach the two-thirds finality threshold.
    NotFinal,
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsensusError::WrongVersion(v) => write!(f, "unsupported header version {v}"),
            ConsensusError::WrongChain => f.write_str("block belongs to a different chain"),
            ConsensusError::BadHeight { expected, got } => {
                write!(f, "bad height: expected {expected}, got {got}")
            }
            ConsensusError::BadParent => f.write_str("parent hash does not match the head"),
            ConsensusError::EpochMismatch => f.write_str("epoch does not match the height"),
            ConsensusError::RandomnessMismatch => f.write_str("epoch randomness is incorrect"),
            ConsensusError::EmissionMismatch => f.write_str("emission counter changed unexpectedly"),
            ConsensusError::NotAValidator => f.write_str("proposer is not a validator"),
            ConsensusError::BadProposerSignature => f.write_str("invalid proposer signature"),
            ConsensusError::TxsRootMismatch => f.write_str("txs_root does not match the body"),
            ConsensusError::StateRootMismatch => f.write_str("state_root does not match execution"),
            ConsensusError::Tx(e) => write!(f, "transaction rejected: {e}"),
            ConsensusError::CertificateMismatch => f.write_str("certificate is for another block"),
            ConsensusError::NotFinal => f.write_str("certificate below two-thirds finality"),
        }
    }
}

impl std::error::Error for ConsensusError {}

/// Placeholder epoch randomness. TODO(A4/R2): commitment chain revealed per proposal,
/// mixed and passed through a VDF proven in STARK.
fn next_randomness(parent_randomness: &Hash, height: u64) -> Hash {
    let mut buf = Vec::with_capacity(32 + 8);
    buf.extend_from_slice(parent_randomness.as_bytes());
    buf.extend_from_slice(&height.to_le_bytes());
    Hash::of(&buf)
}

fn genesis_randomness() -> Hash {
    Hash::of(b"wolf/genesis-randomness")
}

fn txs_root_of(transactions: &[wolf_types::Transaction]) -> Hash {
    let ids: Vec<Hash> = transactions
        .iter()
        .map(wolf_types::Transaction::id)
        .collect();
    merkle_root(&ids)
}

/// Mint and distribute this block's emission (Émission §1–2): 60 % to the proposer as
/// the participating validator (M1 simplification of "distributed by participation"),
/// 25 % to the bootstrap fund, 15 % to the treasury. Returns the amount minted, which
/// the header's `emission_counter` must account for.
///
/// TODO(R2): validator rewards should auto-lock as caution (caution auto-constituée)
/// and vest, rather than credit liquid balance.
fn apply_emission(state: &mut State, height: u64, proposer: &Address) -> u128 {
    let emission = econ::emission_at_height(height);
    if emission > 0 {
        let split = econ::EmissionSplit::of(emission);
        let epoch = height / EPOCH_BLOCKS;
        // The validator share auto-constitutes caution and vests (Distribution §2, §5)
        // rather than crediting liquid balance; then release any matured vesting.
        state.reward_validator(proposer, split.validators, epoch);
        state.claim_vesting(proposer, epoch);
        state.credit(&econ::bootstrap_address(), split.bootstrap);
        state.credit(&econ::treasury_address(), split.treasury);
    }
    emission
}

/// A running chain: current state, head header, chain id and validator set.
#[derive(Clone, Debug)]
pub struct Chain {
    state: State,
    head: BlockHeader,
    chain_id: Hash,
    validators: ValidatorSet,
}

impl Chain {
    /// Create a chain from its genesis. `seed_balances` credits initial accounts — for
    /// local/test chains only; the real network is zero-premine (Distribution §1).
    pub fn new_genesis(validators: ValidatorSet, seed_balances: &[(Address, u128)]) -> Self {
        let mut state = State::new();
        for (address, amount) in seed_balances {
            state.credit(address, *amount);
        }

        // The genesis header carries chain_id = ZERO as a placeholder; the real chain
        // id is this header's own id (Specs §1). It has no proposer/signature.
        let header = BlockHeader {
            version: HEADER_VERSION,
            chain_id: Hash::ZERO,
            height: 0,
            parent_hash: Hash::ZERO,
            epoch: 0,
            state_root: state.root(),
            txs_root: merkle_root(&[]),
            emission_counter: 0,
            randomness: genesis_randomness(),
            proposer: Address::from_bytes([0u8; 32]),
            signature: Signature::from_bytes([0u8; SIGNATURE_LEN]),
        };
        let chain_id = header.id();

        Chain {
            state,
            head: header,
            chain_id,
            validators,
        }
    }

    /// The chain id (genesis header id).
    pub fn chain_id(&self) -> Hash {
        self.chain_id
    }

    /// The current head header.
    pub fn head(&self) -> &BlockHeader {
        &self.head
    }

    /// The current height.
    pub fn height(&self) -> u64 {
        self.head.height
    }

    /// Borrow the current state (read-only).
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The validator set.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// Total bonded caution across the validator set (grows with emission).
    pub fn total_caution(&self) -> u128 {
        self.validators
            .addresses()
            .map(|a| self.state.validator(a).caution)
            .sum()
    }

    /// The security budget (Distribution §7): one third of the total caution — what it
    /// costs to attack finality at the current stake.
    pub fn security_budget(&self) -> u128 {
        self.total_caution() / 3
    }

    /// Build the next block as `proposer`, including those `txs` that execute cleanly
    /// on top of the current state (invalid ones are dropped). Does not mutate the chain.
    pub fn build_block(&self, proposer: &Keypair, txs: Vec<wolf_types::Transaction>) -> Block {
        let height = self.head.height + 1;
        let proposer_addr = proposer.address();
        let ctx = BlockContext::new(self.chain_id, height, proposer_addr);
        let mut state = self.state.clone();
        let mut included = Vec::new();
        for tx in txs {
            // Trial each transaction on a clone so a rejected one cannot leave a partial
            // change behind; only successful transactions advance the working state.
            let mut trial = state.clone();
            if trial.apply(&tx, &ctx).is_ok() {
                state = trial;
                included.push(tx);
            }
        }
        let emission = apply_emission(&mut state, height, &proposer_addr);

        let unsigned = UnsignedHeader {
            version: HEADER_VERSION,
            chain_id: self.chain_id,
            height,
            parent_hash: self.head.id(),
            epoch: height / EPOCH_BLOCKS,
            state_root: state.root(),
            txs_root: txs_root_of(&included),
            emission_counter: self.head.emission_counter + emission,
            randomness: next_randomness(&self.head.randomness, height),
            proposer: proposer_addr,
        };
        let header = unsigned.sign(&proposer.secret);

        Block {
            header,
            transactions: included,
        }
    }

    /// Fully validate `block` against the current head, returning the resulting state
    /// (without committing) on success.
    pub fn validate_block(&self, block: &Block) -> Result<State, ConsensusError> {
        let h = &block.header;
        if h.version != HEADER_VERSION {
            return Err(ConsensusError::WrongVersion(h.version));
        }
        if h.chain_id != self.chain_id {
            return Err(ConsensusError::WrongChain);
        }
        if h.height != self.head.height + 1 {
            return Err(ConsensusError::BadHeight {
                expected: self.head.height + 1,
                got: h.height,
            });
        }
        if h.parent_hash != self.head.id() {
            return Err(ConsensusError::BadParent);
        }
        if h.epoch != h.height / EPOCH_BLOCKS {
            return Err(ConsensusError::EpochMismatch);
        }
        if h.randomness != next_randomness(&self.head.randomness, h.height) {
            return Err(ConsensusError::RandomnessMismatch);
        }
        // Proposer must be a validator and must have signed the header.
        let info = self
            .validators
            .get(&h.proposer)
            .ok_or(ConsensusError::NotAValidator)?;
        if !h.verify_signature(&info.pubkey) {
            return Err(ConsensusError::BadProposerSignature);
        }

        if block.txs_root() != h.txs_root {
            return Err(ConsensusError::TxsRootMismatch);
        }

        // Re-execute every transaction, then mint the same emission the proposer did,
        // and check the resulting state root and emission counter.
        let ctx = BlockContext::new(self.chain_id, h.height, h.proposer);
        let mut state = self.state.clone();
        for tx in &block.transactions {
            state.apply(tx, &ctx).map_err(ConsensusError::Tx)?;
        }
        let emission = apply_emission(&mut state, h.height, &h.proposer);
        if h.emission_counter != self.head.emission_counter + emission {
            return Err(ConsensusError::EmissionMismatch);
        }
        if state.root() != h.state_root {
            return Err(ConsensusError::StateRootMismatch);
        }

        Ok(state)
    }

    /// Commit `block` given a finality `certificate`: validates the block, checks the
    /// certificate reaches two-thirds finality, then advances the head and state.
    pub fn commit(&mut self, block: Block, certificate: &Certificate) -> Result<(), ConsensusError> {
        if certificate.block_id != block.id() {
            return Err(ConsensusError::CertificateMismatch);
        }
        if !certificate.is_final(&self.validators) {
            return Err(ConsensusError::NotFinal);
        }
        let new_state = self.validate_block(&block)?;
        self.state = new_state;
        self.head = block.header;
        Ok(())
    }
}
