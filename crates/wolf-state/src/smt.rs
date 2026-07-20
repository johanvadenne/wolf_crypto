//! A fixed-depth (256-level) sparse Merkle tree over BLAKE3 (Specs §5).
//!
//! Keys are 32-byte digests; each occupied leaf holds a value. Empty subtrees collapse
//! to precomputed default hashes, so a tree of `n` entries costs `O(n)` storage and a
//! membership/non-membership proof is `O(log n)` non-default siblings (Specs §11:
//! "toute preuve d'appartenance tient en ~10 empreintes").
//!
//! Hashing is domain-separated: leaves use tag `0x00`, inner nodes tag `0x01`, and the
//! empty leaf is [`Hash::ZERO`]. A real leaf is a BLAKE3 output and so never collides
//! with the empty leaf.

use std::collections::BTreeMap;

use wolf_crypto::Hash;

/// Number of levels / key bits.
pub const KEY_BITS: usize = 256;

const LEAF_TAG: u8 = 0x00;
const NODE_TAG: u8 = 0x01;

/// Precomputed hash of an empty subtree at each height `0..=KEY_BITS`.
/// `default_hashes[0]` is the empty leaf; `default_hashes[h]` combines two of `h-1`.
fn default_hashes() -> [Hash; KEY_BITS + 1] {
    let mut d = [Hash::ZERO; KEY_BITS + 1];
    for h in 1..=KEY_BITS {
        d[h] = node_hash(&d[h - 1], &d[h - 1]);
    }
    d
}

/// Leaf hash: `H(0x00 || key || H(value))`.
pub fn leaf_hash(key: &[u8; 32], value: &[u8]) -> Hash {
    let value_hash = Hash::of(value);
    let mut buf = [0u8; 1 + 32 + 32];
    buf[0] = LEAF_TAG;
    buf[1..33].copy_from_slice(key);
    buf[33..].copy_from_slice(value_hash.as_bytes());
    Hash::of(&buf)
}

/// Inner node hash: `H(0x01 || left || right)`.
fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut buf = [0u8; 1 + 32 + 32];
    buf[0] = NODE_TAG;
    buf[1..33].copy_from_slice(left.as_bytes());
    buf[33..].copy_from_slice(right.as_bytes());
    Hash::of(&buf)
}

/// The `i`-th bit of `key`, MSB first (`i = 0` is the most significant bit).
fn bit_at(key: &[u8; 32], i: usize) -> u8 {
    (key[i / 8] >> (7 - (i % 8))) & 1
}

/// Root of the subtree at `depth` covering the sorted `items` (`(key, leaf_hash)`),
/// which all share the top `depth` bits.
fn subtree_root(items: &[([u8; 32], Hash)], depth: usize, defaults: &[Hash; KEY_BITS + 1]) -> Hash {
    if items.is_empty() {
        return defaults[KEY_BITS - depth];
    }
    if items.len() == 1 {
        return fold_single(&items[0].0, items[0].1, depth, defaults);
    }
    let split = items.partition_point(|(k, _)| bit_at(k, depth) == 0);
    let (left, right) = items.split_at(split);
    node_hash(
        &subtree_root(left, depth + 1, defaults),
        &subtree_root(right, depth + 1, defaults),
    )
}

/// Fold a lone leaf from the leaf level up to `target_depth`, padding with defaults.
fn fold_single(
    key: &[u8; 32],
    leaf: Hash,
    target_depth: usize,
    defaults: &[Hash; KEY_BITS + 1],
) -> Hash {
    let mut node = leaf;
    let mut cur = KEY_BITS;
    while cur > target_depth {
        let parent_depth = cur - 1;
        let sib = defaults[KEY_BITS - cur];
        node = if bit_at(key, parent_depth) == 0 {
            node_hash(&node, &sib)
        } else {
            node_hash(&sib, &node)
        };
        cur = parent_depth;
    }
    node
}

fn sorted_items(entries: &BTreeMap<[u8; 32], Vec<u8>>) -> Vec<([u8; 32], Hash)> {
    // BTreeMap iterates in ascending key order == MSB-first bit order.
    entries
        .iter()
        .map(|(k, v)| (*k, leaf_hash(k, v)))
        .collect()
}

/// The Merkle root of the whole state.
pub fn root(entries: &BTreeMap<[u8; 32], Vec<u8>>) -> Hash {
    let defaults = default_hashes();
    if entries.is_empty() {
        return defaults[KEY_BITS];
    }
    subtree_root(&sorted_items(entries), 0, &defaults)
}

/// A compressed membership or non-membership proof for one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// `Some(value)` for membership, `None` for non-membership.
    pub value: Option<Vec<u8>>,
    /// One bit per level (leaf→root); `1` means the sibling is non-default and present
    /// in [`siblings`](Self::siblings).
    pub bitmap: [u8; 32],
    /// Non-default siblings, ordered leaf→root.
    pub siblings: Vec<Hash>,
}

/// Produce a proof for `key` against the current state.
pub fn prove(entries: &BTreeMap<[u8; 32], Vec<u8>>, key: &[u8; 32]) -> Proof {
    let defaults = default_hashes();
    let items = sorted_items(entries);

    // Walk down key's path, recording the sibling subtree root at each parent depth.
    let mut full = [Hash::ZERO; KEY_BITS];
    let mut current: &[([u8; 32], Hash)] = &items;
    for (d, slot) in full.iter_mut().enumerate() {
        let split = current.partition_point(|(k, _)| bit_at(k, d) == 0);
        let (left, right) = current.split_at(split);
        let (mine, sib) = if bit_at(key, d) == 0 {
            (left, right)
        } else {
            (right, left)
        };
        *slot = subtree_root(sib, d + 1, &defaults);
        current = mine;
    }

    let value = if current.len() == 1 && &current[0].0 == key {
        entries.get(key).cloned()
    } else {
        None
    };

    // Compress: keep only non-default siblings, leaf→root.
    let mut bitmap = [0u8; 32];
    let mut siblings = Vec::new();
    for level in 0..KEY_BITS {
        let d = KEY_BITS - 1 - level;
        if full[d] != defaults[level] {
            bitmap[level / 8] |= 1 << (7 - (level % 8));
            siblings.push(full[d]);
        }
    }
    Proof {
        value,
        bitmap,
        siblings,
    }
}

/// Verify a [`Proof`] for `key` against an expected `root`.
pub fn verify(root: Hash, key: &[u8; 32], proof: &Proof) -> bool {
    let defaults = default_hashes();
    let mut node = match &proof.value {
        Some(v) => leaf_hash(key, v),
        None => defaults[0],
    };
    let mut idx = 0;
    for level in 0..KEY_BITS {
        let present = (proof.bitmap[level / 8] >> (7 - (level % 8))) & 1 == 1;
        let sib = if present {
            let Some(s) = proof.siblings.get(idx) else {
                return false;
            };
            idx += 1;
            *s
        } else {
            defaults[level]
        };
        let parent_depth = KEY_BITS - 1 - level;
        node = if bit_at(key, parent_depth) == 0 {
            node_hash(&node, &sib)
        } else {
            node_hash(&sib, &node)
        };
    }
    idx == proof.siblings.len() && node == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(byte: u8) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[0] = byte;
        key
    }

    fn map(pairs: &[([u8; 32], &[u8])]) -> BTreeMap<[u8; 32], Vec<u8>> {
        pairs.iter().map(|(k, v)| (*k, v.to_vec())).collect()
    }

    #[test]
    fn empty_root_is_the_top_default() {
        let entries = BTreeMap::new();
        assert_eq!(root(&entries), default_hashes()[KEY_BITS]);
    }

    #[test]
    fn root_changes_with_content_and_is_deterministic() {
        let a = map(&[(k(1), b"one")]);
        let b = map(&[(k(1), b"two")]);
        assert_eq!(root(&a), root(&a));
        assert_ne!(root(&a), root(&b));
        assert_ne!(root(&a), root(&BTreeMap::new()));
    }

    #[test]
    fn membership_proof_verifies() {
        let entries = map(&[(k(1), b"one"), (k(2), b"two"), (k(200), b"deep")]);
        let r = root(&entries);
        for (key, _) in &[(k(1), ()), (k(2), ()), (k(200), ())] {
            let proof = prove(&entries, key);
            assert!(proof.value.is_some(), "expected membership");
            assert!(verify(r, key, &proof));
            // A proof against the wrong root fails.
            assert!(!verify(Hash::of(b"wrong"), key, &proof));
        }
    }

    #[test]
    fn non_membership_proof_verifies() {
        let entries = map(&[(k(1), b"one"), (k(2), b"two")]);
        let r = root(&entries);
        let absent = k(99);
        let proof = prove(&entries, &absent);
        assert!(proof.value.is_none(), "expected non-membership");
        assert!(verify(r, &absent, &proof));
    }

    #[test]
    fn tampered_value_breaks_membership_proof() {
        let entries = map(&[(k(1), b"one"), (k(2), b"two")]);
        let r = root(&entries);
        let mut proof = prove(&entries, &k(1));
        proof.value = Some(b"forged".to_vec());
        assert!(!verify(r, &k(1), &proof));
    }

    #[test]
    fn proofs_are_compact() {
        // Even with keys sharing a long prefix, only a handful of siblings are non-default.
        let mut a = k(0);
        a[31] = 1;
        let mut b = k(0);
        b[31] = 2;
        let entries = map(&[(a, b"a"), (b, b"b")]);
        let proof = prove(&entries, &a);
        assert!(verify(root(&entries), &a, &proof));
        assert!(
            proof.siblings.len() <= 8,
            "proof should be compact, got {} siblings",
            proof.siblings.len()
        );
    }

    #[test]
    fn single_leaf_is_consistent_between_root_and_proof() {
        let entries = map(&[(k(42), b"only")]);
        let r = root(&entries);
        let proof = prove(&entries, &k(42));
        assert!(verify(r, &k(42), &proof));
    }
}
