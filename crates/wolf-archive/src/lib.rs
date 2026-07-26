//! `wolf-archive` — the archive-desserte of Cran 1 (Perimetre; Menace E1–E3, C7).
//!
//! Wolf's own history is public, so the goal is not a vault but **availability**. The
//! network does not pay archivers to *hold* the data (unprovable for public, regenerable
//! bytes) — it pays them to *serve* it, fast and from diverse places. A "cheater" who
//! serves the public data quickly has performed exactly the paid service.
//!
//! This crate provides:
//! - [`Archive`]: chunk a stretch of finalized history and commit it to a Merkle root,
//!   then [`serve`](Archive::serve) any chunk with an inclusion proof (`merkle`);
//! - [`challenge_index`]: pick which chunk to demand from the chain's own randomness,
//!   unpredictable in advance (like the storage challenges of Concept §4);
//! - [`geo`]: measure diversity by the speed of light, not by identities (C7);
//! - [`Receipt`]: a bonded mystery shopper's signed proof of delivery.

pub mod geo;
pub mod merkle;
pub mod receipt;

pub use merkle::{leaf_hash, verify_chunk, MerkleProof};
pub use receipt::Receipt;

use wolf_crypto::Hash;
use wolf_types::codec::{write_u32, Encode};
use wolf_types::Block;

/// Default chunk size for archived history (bytes).
pub const DEFAULT_CHUNK_SIZE: usize = 4096;

/// A committed, chunked slice of history, ready to be served.
pub struct Archive {
    chunks: Vec<Vec<u8>>,
    tree: merkle::MerkleTree,
    total_len: usize,
}

impl Archive {
    /// Chunk arbitrary `data` and commit it.
    pub fn new(data: &[u8], chunk_size: usize) -> Self {
        let chunk_size = chunk_size.max(1);
        let chunks: Vec<Vec<u8>> = if data.is_empty() {
            vec![Vec::new()]
        } else {
            data.chunks(chunk_size).map(<[u8]>::to_vec).collect()
        };
        let leaves = chunks.iter().map(|c| merkle::leaf_hash(c)).collect();
        Archive {
            tree: merkle::MerkleTree::from_leaves(leaves),
            chunks,
            total_len: data.len(),
        }
    }

    /// Archive a stretch of finalized blocks: encode each (length-prefixed), then chunk.
    pub fn from_blocks(blocks: &[Block]) -> Self {
        let mut data = Vec::new();
        for block in blocks {
            let encoded = block.encode_to_vec();
            write_u32(&mut data, encoded.len() as u32);
            data.extend_from_slice(&encoded);
        }
        Archive::new(&data, DEFAULT_CHUNK_SIZE)
    }

    /// The committed root (what a block header would anchor).
    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    /// Number of chunks.
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// The total archived byte length.
    pub fn byte_len(&self) -> usize {
        self.total_len
    }

    /// Serve a chunk with its inclusion proof, as an archiver would answer a challenge.
    pub fn serve(&self, index: usize) -> Option<(Vec<u8>, MerkleProof)> {
        let chunk = self.chunks.get(index)?.clone();
        Some((chunk, self.tree.prove(index)))
    }

    /// Reassemble the original bytes from the chunks (e.g. after fetching them all).
    pub fn reassemble(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len);
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out.truncate(self.total_len);
        out
    }
}

/// Which chunk to challenge, derived from the chain's randomness so no archiver can
/// predict it and keep only the pieces it will be asked for (Concept §4). Unbiased
/// enough for a demo; production would fold in the epoch VDF output.
pub fn challenge_index(randomness: Hash, chunk_count: usize) -> usize {
    if chunk_count == 0 {
        return 0;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&randomness.as_bytes()[..8]);
    (u64::from_le_bytes(buf) % chunk_count as u64) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_serves_verifiable_chunks_and_reassembles() {
        let data: Vec<u8> = (0..25_000).map(|i| (i % 251) as u8).collect();
        let archive = Archive::new(&data, 4096);
        assert!(archive.chunk_count() >= 6);
        assert_eq!(archive.byte_len(), data.len());

        let root = archive.root();
        // Every served chunk verifies against the root.
        for i in 0..archive.chunk_count() {
            let (chunk, proof) = archive.serve(i).unwrap();
            assert!(verify_chunk(root, &chunk, &proof), "chunk {i}");
        }
        // And the whole thing reassembles byte-for-byte.
        assert_eq!(archive.reassemble(), data);
    }

    #[test]
    fn a_forged_chunk_does_not_verify() {
        let archive = Archive::new(b"the public history of the wolf network", 8);
        let (mut chunk, proof) = archive.serve(1).unwrap();
        chunk[0] ^= 0xff;
        assert!(!verify_chunk(archive.root(), &chunk, &proof));
    }

    #[test]
    fn challenge_is_deterministic_and_in_range() {
        let archive = Archive::new(&vec![7u8; 40_000], 4096);
        let n = archive.chunk_count();
        let r = Hash::of(b"block-randomness");
        let idx = challenge_index(r, n);
        assert_eq!(idx, challenge_index(r, n));
        assert!(idx < n);
        // Different randomness generally selects a different chunk.
        assert_ne!(
            challenge_index(Hash::of(b"other"), n),
            challenge_index(Hash::of(b"another-one-entirely"), n)
        );
    }

    #[test]
    fn empty_archive_is_well_formed() {
        let archive = Archive::new(&[], 4096);
        assert_eq!(archive.chunk_count(), 1);
        let (chunk, proof) = archive.serve(0).unwrap();
        assert!(verify_chunk(archive.root(), &chunk, &proof));
        assert_eq!(archive.reassemble(), Vec::<u8>::new());
    }
}
