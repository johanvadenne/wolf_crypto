//! The local chain driver (M1): genesis, block production, validation and commit.
//!
//! This is the *minimal* consensus of Specs §6 — enough to run a local chain of a few
//! validators that produce and finalize blocks of transfers and names. Randomness comes
//! from the commitment-chain beacon of A4/R2 (see [`crate::beacon`]); at each epoch
//! boundary the accumulated randomness passes through the [`crate::vdf`] before it seeds
//! the next epoch, closing the residual withholding attack (the sequential-delay VDF is
//! a placeholder for the launch VDF-STARK).

use std::collections::{BTreeMap, BTreeSet};

use core::fmt;

use wolf_crypto::{merkle_root, Address, Hash, Keypair, Signature, SIGNATURE_LEN};
use wolf_economics as econ;
use wolf_state::{smt, BlockContext, ExecError, State};
use wolf_types::codec::{write_bytes, write_u32, write_u64, write_u8, CodecError, Decode, Encode, Reader};
use wolf_types::{Block, BlockHeader, Transaction, UnsignedHeader, HEADER_VERSION};

use crate::beacon::{self, CommitmentChain};
use crate::certificate::Certificate;
use crate::validators::ValidatorSet;
use crate::vdf;

/// Blocks per epoch (Specs §6: 720 blocks ≈ 1 h at 5 s/block).
pub const EPOCH_BLOCKS: u64 = 720;

/// Default VDF iterations at an epoch boundary. Real launch calibrates this so the delay
/// exceeds the reveal window; demos override it (and the epoch length) for speed.
pub const VDF_ITERATIONS: u64 = 1 << 16;

/// Why a block was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    WrongVersion(u8),
    WrongChain,
    BadHeight { expected: u64, got: u64 },
    BadParent,
    EpochMismatch,
    RandomnessMismatch,
    /// The proposer's beacon reveal does not chain to its previous reveal (A4).
    BeaconInvalid,
    /// The epoch-boundary VDF proof is missing, malformed, present off-boundary, or wrong.
    VdfInvalid,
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
            ConsensusError::BeaconInvalid => f.write_str("beacon reveal does not chain to the commitment"),
            ConsensusError::VdfInvalid => f.write_str("epoch-boundary VDF proof is invalid"),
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
/// 25 % to the bootstrap fund, 15 % to the treasury. The validator share auto-constitutes
/// caution and vests (Distribution §2, §5) rather than crediting liquid balance; matured
/// vesting is then released. Returns the amount minted, which the header's
/// `emission_counter` must account for.
fn apply_emission(state: &mut State, height: u64, epoch: u64, proposer: &Address) -> u128 {
    let emission = econ::emission_at_height(height);
    if emission > 0 {
        let split = econ::EmissionSplit::of(emission);
        state.reward_validator(proposer, split.validators, epoch);
        state.claim_vesting(proposer, epoch);
        state.credit(&econ::bootstrap_address(), split.bootstrap);
        state.credit(&econ::treasury_address(), split.treasury);
    }
    emission
}

/// The block's state transition: apply every transaction, then mint and distribute this
/// block's emission. Shared by block validation and by fraud-proof re-execution so both
/// compute exactly the same result. Returns the emission minted.
fn execute_transition(
    state: &mut State,
    chain_id: Hash,
    header: &BlockHeader,
    transactions: &[Transaction],
    epoch_length: u64,
) -> Result<u128, ExecError> {
    let ctx = BlockContext::new(chain_id, header.height, header.proposer);
    for tx in transactions {
        state.apply(tx, &ctx)?;
    }
    Ok(apply_emission(
        state,
        header.height,
        header.height / epoch_length,
        &header.proposer,
    ))
}

/// A running chain: current state, head header, chain id and validator set.
#[derive(Clone, Debug)]
pub struct Chain {
    state: State,
    head: BlockHeader,
    chain_id: Hash,
    validators: ValidatorSet,
    /// The last beacon link each validator revealed. Seeded from the sealed commitments
    /// at genesis; a new reveal must hash to the stored value (Menace A4).
    beacon_last_reveal: BTreeMap<Address, Hash>,
    /// Blocks per epoch (default [`EPOCH_BLOCKS`]; small in demos to cross boundaries).
    epoch_length: u64,
    /// VDF iterations applied to the randomness at each epoch boundary (A4).
    vdf_iterations: u64,
}

impl Chain {
    /// Create a chain from its genesis with the default epoch length and VDF cost.
    /// `seed_balances` credits initial accounts — for local/test chains only; the real
    /// network is zero-premine (Distribution §1).
    pub fn new_genesis(validators: ValidatorSet, seed_balances: &[(Address, u128)]) -> Self {
        Self::new_genesis_with_epoch(validators, seed_balances, EPOCH_BLOCKS, VDF_ITERATIONS)
    }

    /// Like [`new_genesis`](Self::new_genesis) but with an explicit epoch length and VDF
    /// iteration count — used by the epoch demo to cross boundaries quickly.
    pub fn new_genesis_with_epoch(
        validators: ValidatorSet,
        seed_balances: &[(Address, u128)],
        epoch_length: u64,
        vdf_iterations: u64,
    ) -> Self {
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
            beacon_reveal: Hash::ZERO,
            vdf_proof: Vec::new(),
            proposer: Address::from_bytes([0u8; 32]),
            signature: Signature::from_bytes([0u8; SIGNATURE_LEN]),
        };
        let chain_id = header.id();

        // Seed each validator's beacon cursor with its sealed commitment.
        let beacon_last_reveal = validators
            .addresses()
            .map(|a| {
                (
                    *a,
                    validators.get(a).expect("address from the set").commitment,
                )
            })
            .collect();

        Chain {
            state,
            head: header,
            chain_id,
            validators,
            beacon_last_reveal,
            epoch_length,
            vdf_iterations,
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

    /// The proposer for `height`/`view`, drawn from the current beacon randomness (A4).
    /// All nodes at the same head agree; the value is unpredictable before the head
    /// existed, so no one can plan to censor or target the next proposer.
    pub fn proposer_for(&self, height: u64, view: u64) -> Option<&Address> {
        self.validators
            .proposer_by_seed(self.head.randomness, height, view)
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

    /// The most WLF this chain may currently export across bridges — bounded by its bonded
    /// caution and ramped by its age (Menace A1/D6). Zero at genesis, growing with security,
    /// so corrupting the chain never yields more than the attacker stakes and loses.
    pub fn max_bridge_exposure(&self) -> u128 {
        econ::max_bridge_exposure_at_age(
            self.total_caution(),
            self.height(),
            econ::BRIDGE_TRUST_RAMP_BLOCKS,
        )
    }

    /// Build the next block as `proposer`, revealing the next link of its beacon
    /// commitment chain `beacon` and folding it into the randomness. Includes those
    /// `txs` that execute cleanly (invalid ones are dropped). Does not mutate the chain.
    pub fn build_block(
        &self,
        proposer: &Keypair,
        beacon: &CommitmentChain,
        txs: Vec<wolf_types::Transaction>,
    ) -> Block {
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
        let epoch = height / self.epoch_length;
        let emission = apply_emission(&mut state, height, epoch, &proposer_addr);

        // Reveal the next beacon link (the one whose hash is our previous reveal) and
        // mix it into the randomness. `unwrap_or(ZERO)` only bites a non-validator or an
        // exhausted chain — validate_block rejects the resulting block either way.
        let previous_reveal = self
            .beacon_last_reveal
            .get(&proposer_addr)
            .copied()
            .unwrap_or(Hash::ZERO);
        let reveal = beacon.reveal_after(previous_reveal).unwrap_or(Hash::ZERO);

        // At an epoch boundary, the previous epoch's accumulated randomness passes
        // through the VDF before it mixes into (and seeds) the new epoch (A4).
        let (randomness, vdf_proof) = if height % self.epoch_length == 0 {
            let proof = vdf::eval(self.head.randomness.as_bytes(), self.vdf_iterations);
            let vdf_out = Hash::of(&proof.output);
            (beacon::mix(vdf_out, reveal), proof.to_bytes())
        } else {
            (beacon::mix(self.head.randomness, reveal), Vec::new())
        };

        let unsigned = UnsignedHeader {
            version: HEADER_VERSION,
            chain_id: self.chain_id,
            height,
            parent_hash: self.head.id(),
            epoch,
            state_root: state.root(),
            txs_root: txs_root_of(&included),
            emission_counter: self.head.emission_counter + emission,
            randomness,
            beacon_reveal: reveal,
            vdf_proof,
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
        if h.epoch != h.height / self.epoch_length {
            return Err(ConsensusError::EpochMismatch);
        }
        // Proposer must be a validator and must have signed the header.
        let info = self
            .validators
            .get(&h.proposer)
            .ok_or(ConsensusError::NotAValidator)?;
        if !h.verify_signature(&info.pubkey) {
            return Err(ConsensusError::BadProposerSignature);
        }

        // Beacon (A4): the reveal must chain to the proposer's previous reveal (seeded
        // from its sealed commitment), and the randomness must be the honest mix.
        let previous_reveal = self
            .beacon_last_reveal
            .get(&h.proposer)
            .copied()
            .unwrap_or(info.commitment);
        if !beacon::verify_link(previous_reveal, h.beacon_reveal) {
            return Err(ConsensusError::BeaconInvalid);
        }
        // Randomness: an honest mix of the previous randomness and the reveal — except at
        // an epoch boundary, where the previous randomness must first pass the VDF (A4).
        if h.height % self.epoch_length == 0 {
            let proof = vdf::VdfProof::from_bytes(&h.vdf_proof).ok_or(ConsensusError::VdfInvalid)?;
            if !vdf::verify(self.head.randomness.as_bytes(), self.vdf_iterations, &proof) {
                return Err(ConsensusError::VdfInvalid);
            }
            let vdf_out = Hash::of(&proof.output);
            if h.randomness != beacon::mix(vdf_out, h.beacon_reveal) {
                return Err(ConsensusError::RandomnessMismatch);
            }
        } else {
            if !h.vdf_proof.is_empty() {
                return Err(ConsensusError::VdfInvalid); // no VDF expected off-boundary
            }
            if h.randomness != beacon::mix(self.head.randomness, h.beacon_reveal) {
                return Err(ConsensusError::RandomnessMismatch);
            }
        }

        if block.txs_root() != h.txs_root {
            return Err(ConsensusError::TxsRootMismatch);
        }

        // Re-execute the whole transition, then check the resulting state root and
        // emission counter. A full node does this for every block; a light client cannot
        // — which is exactly why an invalid finalized state needs a fraud proof (A7).
        let mut state = self.state.clone();
        let emission =
            execute_transition(&mut state, self.chain_id, h, &block.transactions, self.epoch_length)
                .map_err(ConsensusError::Tx)?;
        if h.emission_counter != self.head.emission_counter + emission {
            return Err(ConsensusError::EmissionMismatch);
        }
        if state.root() != h.state_root {
            return Err(ConsensusError::StateRootMismatch);
        }

        Ok(state)
    }

    /// Build the compact state-transition witness for `block`: the pre-values (at the
    /// current head's state root) of exactly the keys the transition touches, plus the
    /// multiproof that binds them. This is the payload a full node hands a light client so
    /// it can re-execute statelessly (A7).
    pub fn transition_proof(&self, block: &Block) -> FraudProof {
        let mut tracked = self.state.clone();
        tracked.track_accesses();
        let _ = execute_transition(
            &mut tracked,
            self.chain_id,
            &block.header,
            &block.transactions,
            self.epoch_length,
        );
        let touched = tracked.accessed_keys().expect("tracking is enabled");
        FraudProof {
            block: block.clone(),
            chain_id: self.chain_id,
            parent_state_root: self.head.state_root,
            epoch_length: self.epoch_length,
            witness: self.state.values_for(&touched),
            multiproof: self.state.multi_proof(&touched),
        }
    }

    /// If `block`'s claimed state transition is invalid, return a fraud proof for it. The
    /// full node builds the transition witness and *verifies it itself*: a `Fraudulent`
    /// verdict means the proof will convince any light client, so it is safe to broadcast.
    pub fn prove_invalid_block(&self, block: &Block) -> Option<FraudProof> {
        let proof = self.transition_proof(block);
        matches!(verify_fraud_proof(&proof), FraudVerdict::Fraudulent).then_some(proof)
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
        // Advance the proposer's beacon cursor to the link it just revealed.
        self.beacon_last_reveal
            .insert(block.header.proposer, block.header.beacon_reveal);
        self.state = new_state;
        self.head = block.header;
        Ok(())
    }
}

/// A compact refutation that a block's finalized state transition is invalid (Menace A7).
///
/// A two-thirds-corrupt committee can sign an *invalid* state; light clients verify
/// signatures and Merkle proofs but do not execute, so they cannot notice. This proof lets
/// them: it carries the disputed block, the trusted parent state root, and a witness — the
/// pre-values of exactly the keys the transition touches, plus a [`smt::MultiProof`]. With
/// it, a phone re-executes the transition against a few kilobytes and recomputes the true
/// state root in milliseconds, no full state required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FraudProof {
    /// The disputed block (its header claims a `state_root`).
    pub block: Block,
    /// The chain the transition belongs to.
    pub chain_id: Hash,
    /// The trusted state root the transition starts from (the parent's `state_root`).
    pub parent_state_root: Hash,
    /// Blocks per epoch (needed to recompute the emission epoch).
    pub epoch_length: u64,
    /// Pre-values (at `parent_state_root`) of every key the transition touches; `None` for
    /// keys that are absent in the parent state.
    pub witness: BTreeMap<[u8; 32], Option<Vec<u8>>>,
    /// Multiproof binding the witness to `parent_state_root` and the recomputed root.
    pub multiproof: smt::MultiProof,
}

impl Encode for FraudProof {
    fn encode(&self, out: &mut Vec<u8>) {
        self.block.encode(out);
        self.chain_id.encode(out);
        self.parent_state_root.encode(out);
        write_u64(out, self.epoch_length);
        write_u32(out, self.witness.len() as u32);
        for (key, value) in &self.witness {
            out.extend_from_slice(key);
            match value {
                Some(bytes) => {
                    write_u8(out, 1);
                    write_bytes(out, bytes);
                }
                None => write_u8(out, 0),
            }
        }
        self.multiproof.encode(out);
    }
}

impl Decode for FraudProof {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let block = Block::decode(r)?;
        let chain_id = Hash::decode(r)?;
        let parent_state_root = Hash::decode(r)?;
        let epoch_length = r.read_u64()?;
        let n = r.read_u32()? as usize;
        let mut witness = BTreeMap::new();
        for _ in 0..n {
            let key = r.read_array::<32>()?;
            let value = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_bytes()?),
                other => return Err(CodecError::UnknownTag(other)),
            };
            witness.insert(key, value);
        }
        let multiproof = smt::MultiProof::decode(r)?;
        Ok(FraudProof {
            block,
            chain_id,
            parent_state_root,
            epoch_length,
            witness,
            multiproof,
        })
    }
}

/// The verdict of a stateless [`verify_fraud_proof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FraudVerdict {
    /// The transition is provably invalid — reject the block.
    Fraudulent,
    /// The transition re-executes to exactly the claimed state root — the block is valid.
    Valid,
    /// The witness is inconsistent or incomplete; nothing can be concluded from it.
    Inconclusive(&'static str),
}

/// Verify a [`FraudProof`] with no access to the full state — the light-client check (A7).
///
/// Trusting only `parent_state_root`, it (1) confirms the witness pre-values are authentic
/// there, (2) rebuilds the touched keys into a partial state and re-executes the block's
/// transition, (3) rejects the proof if execution reads outside the witness, and (4)
/// recomputes the true post-state root and compares it to the block's claim.
pub fn verify_fraud_proof(proof: &FraudProof) -> FraudVerdict {
    let header = &proof.block.header;

    // 1. The witness must be the authentic pre-state at the trusted parent root.
    if !smt::verify_multi(proof.parent_state_root, &proof.witness, &proof.multiproof) {
        return FraudVerdict::Inconclusive("witness does not match the parent state root");
    }

    // 2. Rebuild the touched keys into a partial state and re-execute, tracking accesses.
    let entries: BTreeMap<[u8; 32], Vec<u8>> = proof
        .witness
        .iter()
        .filter_map(|(k, v)| v.clone().map(|val| (*k, val)))
        .collect();
    let mut partial = State::from_entries(entries);
    partial.track_accesses();
    let exec = execute_transition(
        &mut partial,
        proof.chain_id,
        header,
        &proof.block.transactions,
        proof.epoch_length,
    );

    // 3. Re-execution must not depend on any key missing from the witness.
    let witness_keys: BTreeSet<[u8; 32]> = proof.witness.keys().copied().collect();
    let accessed = partial.accessed_keys().expect("tracking is enabled");
    if !accessed.is_subset(&witness_keys) {
        return FraudVerdict::Inconclusive("execution read a key outside the witness");
    }

    // 4a. A transaction that cannot execute honestly means the block is invalid.
    if exec.is_err() {
        return FraudVerdict::Fraudulent;
    }

    // 4b. Recompute the true post-state root from the touched keys and compare.
    let post = partial.values_for(&witness_keys);
    match smt::multi_root(&post, &proof.multiproof) {
        Some(root) if root == header.state_root => FraudVerdict::Valid,
        Some(_) => FraudVerdict::Fraudulent,
        None => FraudVerdict::Inconclusive("post-state multiproof did not resolve"),
    }
}
