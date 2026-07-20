//! BLAKE3 digests and the binary Merkle root over them (Specs §0).

use core::fmt;

/// A 32-byte BLAKE3 digest — the universal fingerprint of Wolf.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash([u8; 32]);

impl Hash {
    /// Length of a digest in bytes.
    pub const LEN: usize = 32;

    /// The all-zero digest (e.g. the parent of the genesis block).
    pub const ZERO: Hash = Hash([0u8; 32]);

    /// Hash arbitrary bytes with BLAKE3.
    pub fn of(data: &[u8]) -> Self {
        Hash(*blake3::hash(data).as_bytes())
    }

    /// Wrap raw bytes that are already a digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Hash(bytes)
    }

    /// Borrow the raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex rendering (64 characters).
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({}…)", &self.to_hex()[..12])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Domain-separation tag for internal Merkle nodes (defends against leaf/node
/// second-preimage confusion).
const MERKLE_NODE_TAG: u8 = 0x01;

/// Compute the Merkle root of a list of leaf digests (BLAKE3, domain-separated).
///
/// Conventions:
/// - an empty list has root [`Hash::ZERO`] (the empty tree);
/// - a single leaf is its own root;
/// - an odd node at any level is promoted by hashing it with itself
///   (the explicit "duplicate last" rule).
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    if leaves.is_empty() {
        return Hash::ZERO;
    }
    let mut level: Vec<Hash> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut buf = [0u8; 1 + Hash::LEN + Hash::LEN];
            buf[0] = MERKLE_NODE_TAG;
            buf[1..1 + Hash::LEN].copy_from_slice(left.as_bytes());
            buf[1 + Hash::LEN..].copy_from_slice(right.as_bytes());
            next.push(Hash::of(&buf));
        }
        level = next;
    }
    level[0]
}
