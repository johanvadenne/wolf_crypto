//! Block headers (Specs §4).
//!
//! The header id is the chain's clock. At height 0 the genesis header's own id
//! becomes the `chain_id` carried by every later block (Specs §1); the genesis header
//! therefore uses [`Hash::ZERO`] as a placeholder `chain_id`, and the real chain id is
//! `genesis.id()`.

use wolf_crypto::{merkle_root, Address, Hash, PublicKey, Signature};

use crate::codec::{
    write_bytes, write_u128, write_u32, write_u64, write_u8, CodecError, Decode, Encode, Reader,
};
use crate::transaction::Transaction;

/// Protocol version byte for block headers.
pub const HEADER_VERSION: u8 = 1;

/// Encode the signed body of a header (every field but the signature). Shared by
/// [`BlockHeader`] and [`UnsignedHeader`].
#[allow(clippy::too_many_arguments)]
fn encode_body(
    out: &mut Vec<u8>,
    version: u8,
    chain_id: &Hash,
    height: u64,
    parent_hash: &Hash,
    epoch: u64,
    state_root: &Hash,
    txs_root: &Hash,
    emission_counter: u128,
    randomness: &Hash,
    beacon_reveal: &Hash,
    vdf_proof: &[u8],
    proposer: &Address,
) {
    write_u8(out, version);
    chain_id.encode(out);
    write_u64(out, height);
    parent_hash.encode(out);
    write_u64(out, epoch);
    state_root.encode(out);
    txs_root.encode(out);
    write_u128(out, emission_counter);
    randomness.encode(out);
    beacon_reveal.encode(out);
    write_bytes(out, vdf_proof);
    proposer.encode(out);
}

/// A sealed (signed) block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u8,
    pub chain_id: Hash,
    pub height: u64,
    pub parent_hash: Hash,
    pub epoch: u64,
    pub state_root: Hash,
    pub txs_root: Hash,
    /// Total WLF emitted by the chain so far (emission proof, Émission §5).
    pub emission_counter: u128,
    /// The epoch randomness (Specs §6), folded from beacon reveals (Menace A4).
    pub randomness: Hash,
    /// The proposer's commitment-chain reveal for this height. `H(beacon_reveal)` must
    /// equal the proposer's previous reveal, chaining to its sealed commitment (A4).
    pub beacon_reveal: Hash,
    /// Opaque VDF proof, present only on epoch-boundary blocks (A4): the accumulated
    /// randomness passed through a verifiable delay before it seeds the next epoch.
    /// Empty otherwise. `wolf-consensus` encodes and verifies it.
    pub vdf_proof: Vec<u8>,
    /// Address of the proposer (the signer of this header).
    pub proposer: Address,
    pub signature: Signature,
}

impl BlockHeader {
    /// The bytes covered by the proposer's signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_body(
            &mut out,
            self.version,
            &self.chain_id,
            self.height,
            &self.parent_hash,
            self.epoch,
            &self.state_root,
            &self.txs_root,
            self.emission_counter,
            &self.randomness,
            &self.beacon_reveal,
            &self.vdf_proof,
            &self.proposer,
        );
        out
    }

    /// The block id: `BLAKE3` over the signed body (signature excluded). At height 0
    /// this is the chain id.
    pub fn id(&self) -> Hash {
        Hash::of(&self.signing_bytes())
    }

    /// Verify the header signature. `proposer_key` must hash to the declared
    /// `proposer` address, and must have signed the body.
    pub fn verify_signature(&self, proposer_key: &PublicKey) -> bool {
        proposer_key.address() == self.proposer
            && proposer_key.verify(&self.signing_bytes(), &self.signature)
    }
}

/// Whether `a` and `b` prove that `culprit` equivocated on `chain_id` (Menace A2): two
/// *distinct* blocks at the *same height*, both validly signed by `culprit`. Signing two
/// conflicting histories is the one fault that carries its own proof — a few hundred bytes
/// anyone can verify and any chain can punish.
pub fn proves_equivocation(
    culprit: &PublicKey,
    a: &BlockHeader,
    b: &BlockHeader,
    chain_id: Hash,
) -> bool {
    culprit.address() == a.proposer
        && a.proposer == b.proposer
        && a.chain_id == chain_id
        && b.chain_id == chain_id
        && a.height == b.height
        && a.id() != b.id()
        && a.verify_signature(culprit)
        && b.verify_signature(culprit)
}

impl Encode for BlockHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_body(
            out,
            self.version,
            &self.chain_id,
            self.height,
            &self.parent_hash,
            self.epoch,
            &self.state_root,
            &self.txs_root,
            self.emission_counter,
            &self.randomness,
            &self.beacon_reveal,
            &self.vdf_proof,
            &self.proposer,
        );
        self.signature.encode(out);
    }
}

impl Decode for BlockHeader {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(BlockHeader {
            version: r.read_u8()?,
            chain_id: Hash::decode(r)?,
            height: r.read_u64()?,
            parent_hash: Hash::decode(r)?,
            epoch: r.read_u64()?,
            state_root: Hash::decode(r)?,
            txs_root: Hash::decode(r)?,
            emission_counter: r.read_u128()?,
            randomness: Hash::decode(r)?,
            beacon_reveal: Hash::decode(r)?,
            vdf_proof: r.read_bytes()?,
            proposer: Address::decode(r)?,
            signature: Signature::decode(r)?,
        })
    }
}

/// An unsigned header — fill the fields, then [`sign`](Self::sign) it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedHeader {
    pub version: u8,
    pub chain_id: Hash,
    pub height: u64,
    pub parent_hash: Hash,
    pub epoch: u64,
    pub state_root: Hash,
    pub txs_root: Hash,
    pub emission_counter: u128,
    pub randomness: Hash,
    pub beacon_reveal: Hash,
    pub vdf_proof: Vec<u8>,
    pub proposer: Address,
}

impl UnsignedHeader {
    /// The bytes a proposer must sign for this header.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_body(
            &mut out,
            self.version,
            &self.chain_id,
            self.height,
            &self.parent_hash,
            self.epoch,
            &self.state_root,
            &self.txs_root,
            self.emission_counter,
            &self.randomness,
            &self.beacon_reveal,
            &self.vdf_proof,
            &self.proposer,
        );
        out
    }

    /// Sign with `secret`, producing a sealed [`BlockHeader`]. The caller ensures
    /// `secret` corresponds to `self.proposer`.
    pub fn sign(self, secret: &wolf_crypto::SecretKey) -> BlockHeader {
        let signature = secret.sign(&self.signing_bytes());
        BlockHeader {
            version: self.version,
            chain_id: self.chain_id,
            height: self.height,
            parent_hash: self.parent_hash,
            epoch: self.epoch,
            state_root: self.state_root,
            txs_root: self.txs_root,
            emission_counter: self.emission_counter,
            randomness: self.randomness,
            beacon_reveal: self.beacon_reveal,
            vdf_proof: self.vdf_proof,
            proposer: self.proposer,
            signature,
        }
    }
}

/// A full block: a sealed header plus the ordered transactions it commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// The block id (its header id).
    pub fn id(&self) -> Hash {
        self.header.id()
    }

    /// The Merkle root of the transaction ids, which must equal `header.txs_root`.
    pub fn txs_root(&self) -> Hash {
        let ids: Vec<Hash> = self.transactions.iter().map(Transaction::id).collect();
        merkle_root(&ids)
    }
}

impl Encode for Block {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        write_u32(out, self.transactions.len() as u32);
        for tx in &self.transactions {
            tx.encode(out);
        }
    }
}

impl Decode for Block {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let header = BlockHeader::decode(r)?;
        let count = r.read_u32()? as usize;
        // Do not pre-allocate from an untrusted length; grow as bytes are consumed.
        let mut transactions = Vec::new();
        for _ in 0..count {
            transactions.push(Transaction::decode(r)?);
        }
        Ok(Block {
            header,
            transactions,
        })
    }
}
