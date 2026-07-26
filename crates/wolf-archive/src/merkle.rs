//! A dense binary Merkle tree over an ordered list of chunks, with inclusion proofs.
//!
//! Unlike the sparse, keyed tree of `wolf-state`, the archive commits to an *ordered
//! sequence* of chunks. Leaves are padded to a power of two so the tree is perfect and
//! a proof's direction at each level is simply a bit of the leaf index — small and
//! unambiguous. Leaf and internal nodes are domain-separated against second-preimage.

use wolf_crypto::Hash;

const LEAF_TAG: u8 = 0x00;
const NODE_TAG: u8 = 0x01;

/// The hash of a chunk as a Merkle leaf: `H(0x00 || chunk)`.
pub fn leaf_hash(chunk: &[u8]) -> Hash {
    let mut buf = Vec::with_capacity(1 + chunk.len());
    buf.push(LEAF_TAG);
    buf.extend_from_slice(chunk);
    Hash::of(&buf)
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 1 + 32 + 32];
    buf[0] = NODE_TAG;
    buf[1..33].copy_from_slice(left.as_bytes());
    buf[33..].copy_from_slice(right.as_bytes());
    Hash::of(&buf)
}

/// The filler leaf used to pad up to a power of two.
fn pad_hash() -> Hash {
    Hash::of(b"wolf/archive/merkle-pad/v1")
}

/// A dense Merkle tree keyed by leaf position.
pub struct MerkleTree {
    /// `levels[0]` are the (padded) leaves; `levels.last()` is the single root.
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// Build a tree from leaf hashes (e.g. [`leaf_hash`] of each chunk).
    pub fn from_leaves(mut leaves: Vec<Hash>) -> Self {
        if leaves.is_empty() {
            leaves.push(pad_hash());
        }
        let width = leaves.len().next_power_of_two();
        leaves.resize(width, pad_hash());

        let mut levels = vec![leaves];
        while levels.last().expect("non-empty").len() > 1 {
            let current = levels.last().expect("non-empty");
            let next: Vec<Hash> = current
                .chunks(2)
                .map(|pair| node_hash(&pair[0], &pair[1]))
                .collect();
            levels.push(next);
        }
        MerkleTree { levels }
    }

    /// The committed root.
    pub fn root(&self) -> Hash {
        self.levels.last().expect("non-empty")[0]
    }

    /// An inclusion proof for the leaf at `index`.
    pub fn prove(&self, index: usize) -> MerkleProof {
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            siblings.push(level[idx ^ 1]);
            idx >>= 1;
        }
        MerkleProof {
            index: index as u64,
            siblings,
        }
    }
}

/// A compact proof that a chunk sits at a given index under a committed root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub index: u64,
    /// Sibling hashes bottom-up (leaf level first).
    pub siblings: Vec<Hash>,
}

/// Verify that `chunk` is the leaf at `proof.index` under `root`.
pub fn verify_chunk(root: Hash, chunk: &[u8], proof: &MerkleProof) -> bool {
    let mut acc = leaf_hash(chunk);
    let mut idx = proof.index as usize;
    for sibling in &proof.siblings {
        acc = if idx & 1 == 0 {
            node_hash(&acc, sibling)
        } else {
            node_hash(sibling, &acc)
        };
        idx >>= 1;
    }
    acc == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_of(n: usize) -> (MerkleTree, Vec<Vec<u8>>) {
        let chunks: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; 7]).collect();
        let leaves = chunks.iter().map(|c| leaf_hash(c)).collect();
        (MerkleTree::from_leaves(leaves), chunks)
    }

    #[test]
    fn every_chunk_proves_against_the_root() {
        for n in [1usize, 2, 3, 5, 8, 13] {
            let (tree, chunks) = tree_of(n);
            let root = tree.root();
            for (i, chunk) in chunks.iter().enumerate() {
                assert!(verify_chunk(root, chunk, &tree.prove(i)), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn a_wrong_chunk_or_index_fails() {
        let (tree, chunks) = tree_of(5);
        let root = tree.root();
        let proof = tree.prove(2);
        // Right proof, wrong chunk bytes.
        assert!(!verify_chunk(root, b"not the chunk", &proof));
        // Right chunk, wrong index (proof for a different position).
        assert!(!verify_chunk(root, &chunks[2], &tree.prove(3)));
    }

    #[test]
    fn root_is_deterministic_and_content_sensitive() {
        let (a, _) = tree_of(4);
        let (b, _) = tree_of(4);
        assert_eq!(a.root(), b.root());
        let (c, _) = tree_of(5);
        assert_ne!(a.root(), c.root());
    }
}
