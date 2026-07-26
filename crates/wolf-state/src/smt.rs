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

use std::collections::{BTreeMap, BTreeSet};

use wolf_crypto::Hash;
use wolf_types::codec::{write_u32, write_u8, CodecError, Decode, Encode, Reader};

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

// ------------------------------- multiproofs (A7) -------------------------------
//
// A single-key proof pins one leaf. A fraud proof needs to (1) verify a *set* of keys'
// values against a root, then (2) recompute the root after updating some of them — all
// without the full tree. The boundary subtree roots that hang off the union of the key
// paths are exactly what makes both possible: they are untouched by any change to the
// proven keys, so recomputing with new leaf values yields the true post-root.

/// Boundary subtree roots (DFS order) for a set of keys — enough to recompute the state
/// root from just those keys' leaves ([`multi_root`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiProof {
    /// One flag per boundary subtree, DFS order: `true` = a non-default hash is provided.
    pub present: Vec<bool>,
    /// The non-default boundary subtree roots, DFS order.
    pub boundary: Vec<Hash>,
}

/// Collect the boundary subtree roots for `ks` from the real tree `all_items`.
fn collect_multi(
    depth: usize,
    all_items: &[([u8; 32], Hash)],
    ks: &[[u8; 32]],
    present: &mut Vec<bool>,
    boundary: &mut Vec<Hash>,
    defaults: &[Hash; KEY_BITS + 1],
) {
    if ks.is_empty() {
        let h = subtree_root(all_items, depth, defaults);
        if h == defaults[KEY_BITS - depth] {
            present.push(false);
        } else {
            present.push(true);
            boundary.push(h);
        }
    } else if depth < KEY_BITS {
        let ksplit = ks.partition_point(|k| bit_at(k, depth) == 0);
        let (kl, kr) = ks.split_at(ksplit);
        let isplit = all_items.partition_point(|it| bit_at(&it.0, depth) == 0);
        let (il, ir) = all_items.split_at(isplit);
        collect_multi(depth + 1, il, kl, present, boundary, defaults);
        collect_multi(depth + 1, ir, kr, present, boundary, defaults);
    }
    // depth == KEY_BITS with one key: a leaf, nothing to collect (verifier hashes it).
}

/// Produce a [`MultiProof`] for `keys` against the current state.
pub fn prove_multi(entries: &BTreeMap<[u8; 32], Vec<u8>>, keys: &BTreeSet<[u8; 32]>) -> MultiProof {
    let defaults = default_hashes();
    let all_items = sorted_items(entries);
    let ks: Vec<[u8; 32]> = keys.iter().copied().collect();
    let mut present = Vec::new();
    let mut boundary = Vec::new();
    collect_multi(0, &all_items, &ks, &mut present, &mut boundary, &defaults);
    MultiProof { present, boundary }
}

#[allow(clippy::too_many_arguments)]
fn fold_multi(
    depth: usize,
    ks: &[[u8; 32]],
    leaf_for: &impl Fn(&[u8; 32]) -> Hash,
    present: &[bool],
    boundary: &[Hash],
    pc: &mut usize,
    bc: &mut usize,
    defaults: &[Hash; KEY_BITS + 1],
) -> Option<Hash> {
    if ks.is_empty() {
        let flag = *present.get(*pc)?;
        *pc += 1;
        if flag {
            let h = *boundary.get(*bc)?;
            *bc += 1;
            Some(h)
        } else {
            Some(defaults[KEY_BITS - depth])
        }
    } else if depth == KEY_BITS {
        Some(leaf_for(&ks[0]))
    } else {
        let ksplit = ks.partition_point(|k| bit_at(k, depth) == 0);
        let (kl, kr) = ks.split_at(ksplit);
        let left = fold_multi(depth + 1, kl, leaf_for, present, boundary, pc, bc, defaults)?;
        let right = fold_multi(depth + 1, kr, leaf_for, present, boundary, pc, bc, defaults)?;
        Some(node_hash(&left, &right))
    }
}

/// Recompute the state root from the leaves in `kvs` (`None` = absent) and a [`MultiProof`].
///
/// Called with the *pre*-values it must equal the root the proof was made against (proving
/// the witness authentic); called with *post*-values it yields the root after that batch
/// update — because the boundary hashes are untouched by changes to the proven keys.
/// Returns `None` if the proof does not match the key set (malformed or wrong keys).
pub fn multi_root(kvs: &BTreeMap<[u8; 32], Option<Vec<u8>>>, proof: &MultiProof) -> Option<Hash> {
    let defaults = default_hashes();
    let ks: Vec<[u8; 32]> = kvs.keys().copied().collect();
    let leaf_for = |k: &[u8; 32]| match kvs.get(k) {
        Some(Some(v)) => leaf_hash(k, v),
        _ => defaults[0],
    };
    let mut pc = 0;
    let mut bc = 0;
    let root = fold_multi(0, &ks, &leaf_for, &proof.present, &proof.boundary, &mut pc, &mut bc, &defaults)?;
    // Every boundary element must be consumed — otherwise the key set disagrees.
    (pc == proof.present.len() && bc == proof.boundary.len()).then_some(root)
}

/// Verify that `kvs` are the authentic values at `root` under `proof`.
pub fn verify_multi(root: Hash, kvs: &BTreeMap<[u8; 32], Option<Vec<u8>>>, proof: &MultiProof) -> bool {
    multi_root(kvs, proof) == Some(root)
}

impl Encode for MultiProof {
    fn encode(&self, out: &mut Vec<u8>) {
        write_u32(out, self.present.len() as u32);
        for &flag in &self.present {
            write_u8(out, flag as u8);
        }
        write_u32(out, self.boundary.len() as u32);
        for hash in &self.boundary {
            hash.encode(out);
        }
    }
}

impl Decode for MultiProof {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        let n = r.read_u32()? as usize;
        let mut present = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            present.push(match r.read_u8()? {
                0 => false,
                1 => true,
                other => return Err(CodecError::UnknownTag(other)),
            });
        }
        let m = r.read_u32()? as usize;
        let mut boundary = Vec::with_capacity(m.min(4096));
        for _ in 0..m {
            boundary.push(Hash::decode(r)?);
        }
        Ok(MultiProof { present, boundary })
    }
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

    // -------- multiproofs (A7) --------

    fn kv_subset(
        entries: &BTreeMap<[u8; 32], Vec<u8>>,
        keys: &[[u8; 32]],
    ) -> BTreeMap<[u8; 32], Option<Vec<u8>>> {
        keys.iter().map(|k| (*k, entries.get(k).cloned())).collect()
    }

    #[test]
    fn multiproof_verifies_present_and_absent_keys() {
        let entries = map(&[
            (k(1), b"one"),
            (k(2), b"two"),
            (k(200), b"deep"),
            (k(201), b"deeper"),
        ]);
        let r = root(&entries);
        // A mix of present (1, 200) and absent (99) keys.
        let keys = [k(1), k(200), k(99)];
        let set: BTreeSet<[u8; 32]> = keys.iter().copied().collect();
        let proof = prove_multi(&entries, &set);
        let kvs = kv_subset(&entries, &keys);
        assert!(verify_multi(r, &kvs, &proof));
        // Tampering with a proven value breaks it.
        let mut bad = kvs.clone();
        bad.insert(k(1), Some(b"forged".to_vec()));
        assert!(!verify_multi(r, &bad, &proof));
    }

    #[test]
    fn multiproof_recomputes_root_after_a_batch_update() {
        // Keys sharing long prefixes to force real branching/boundaries.
        let mut a = k(7);
        a[31] = 1;
        let mut b = k(7);
        b[31] = 2;
        let entries = map(&[(k(1), b"one"), (a, b"aa"), (b, b"bb"), (k(250), b"z")]);
        let r = root(&entries);

        // Touch: update `a`, delete `k(1)`, add absent `k(150)`.
        let touched = [a, k(1), k(150)];
        let set: BTreeSet<[u8; 32]> = touched.iter().copied().collect();
        let proof = prove_multi(&entries, &set);

        // Pre-values verify against the real root.
        let pre = kv_subset(&entries, &touched);
        assert!(verify_multi(r, &pre, &proof));

        // Apply the same edits to both a real map and the post-witness.
        let mut entries2 = entries.clone();
        entries2.insert(a, b"AA-updated".to_vec());
        entries2.remove(&k(1));
        entries2.insert(k(150), b"new".to_vec());
        let post: BTreeMap<[u8; 32], Option<Vec<u8>>> = BTreeMap::from([
            (a, Some(b"AA-updated".to_vec())),
            (k(1), None),
            (k(150), Some(b"new".to_vec())),
        ]);

        // The multiproof recomputes exactly the independently-computed post-root.
        assert_eq!(multi_root(&post, &proof), Some(root(&entries2)));
        assert_ne!(root(&entries2), r);
    }

    #[test]
    fn multiproof_encodes_and_decodes() {
        use wolf_types::codec::{Decode, Encode};
        let entries = map(&[(k(1), b"one"), (k(2), b"two"), (k(200), b"deep")]);
        let set: BTreeSet<[u8; 32]> = [k(1), k(99)].into_iter().collect();
        let proof = prove_multi(&entries, &set);
        let bytes = proof.encode_to_vec();
        assert_eq!(MultiProof::decode_all(&bytes).unwrap(), proof);
    }

    #[test]
    fn multiproof_with_wrong_key_set_fails() {
        let entries = map(&[(k(1), b"one"), (k(2), b"two")]);
        let set: BTreeSet<[u8; 32]> = [k(1)].into_iter().collect();
        let proof = prove_multi(&entries, &set);
        // Verifier uses a different key set than the proof was built for.
        let wrong = kv_subset(&entries, &[k(1), k(2)]);
        assert!(multi_root(&wrong, &proof).is_none() || !verify_multi(root(&entries), &wrong, &proof));
    }
}
