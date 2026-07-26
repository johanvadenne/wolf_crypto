//! A Wesolowski verifiable delay function (Menace A4) — the real thing behind the
//! beacon's residual-withholding parade.
//!
//! Evaluating `y = x^(2^t) mod N` takes `t` *sequential* squarings that cannot be
//! parallelized or shortcut (without the factorization of `N`). The Wesolowski proof
//! then lets anyone check the result in a handful of modular exponentiations — O(log)
//! instead of O(t). That asymmetry is the point: a validator cannot compute the epoch
//! outcome in time to decide whether to withhold its reveal.
//!
//! ## PROTOTYPE MODULUS — read this
//!
//! A VDF in an RSA group is only delay-secure if **nobody** knows the factorization of
//! `N`. The modulus here is derived from *public* seeds, so its factors are derivable
//! and this VDF is **not** delay-secure. What is real and tested is the Wesolowski
//! **proof system and its fast verification**. A production deployment must supply a
//! modulus of unknown factorization — the RSA-2048 challenge number (factors destroyed),
//! a trusted-setup ceremony, or a class group of imaginary quadratic order (no setup at
//! all). That swap does not change any of the code below.

use std::sync::OnceLock;

use num_bigint::BigUint;
use num_integer::Integer;

use wolf_crypto::Hash;

/// Miller-Rabin bases (deterministic for small numbers; probabilistic here — a rare
/// pseudoprime only weakens soundness marginally, standard practice for hash-to-prime).
const MR_BASES: [u32; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// Bits in each secret prime (so the modulus is ~2× this). Small for demo/test speed;
/// production uses 1024-bit primes (a 2048-bit modulus).
const PRIME_BITS: usize = 512;

/// The challenge-prime bit length — the Wesolowski soundness parameter.
const CHALLENGE_BITS: usize = 128;

fn one() -> BigUint {
    BigUint::from(1u32)
}
fn two() -> BigUint {
    BigUint::from(2u32)
}

/// Miller-Rabin probable-primality test.
fn is_probable_prime(n: &BigUint) -> bool {
    if *n < two() {
        return false;
    }
    if n.is_even() {
        return n == &two();
    }
    let n_minus_1 = n - one();
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while d.is_even() {
        d >>= 1usize;
        s += 1;
    }
    'bases: for &base in MR_BASES.iter() {
        let a = BigUint::from(base);
        if a >= *n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one() || x == n_minus_1 {
            continue;
        }
        for _ in 0..s.saturating_sub(1) {
            x = x.modpow(&two(), n);
            if x == n_minus_1 {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

/// The next probable prime ≥ `candidate`.
fn next_prime(mut candidate: BigUint) -> BigUint {
    if candidate.is_even() {
        candidate += one();
    }
    while !is_probable_prime(&candidate) {
        candidate += two();
    }
    candidate
}

/// Expand `tag` (+ `input`) with BLAKE3 to `bits` bits of material.
fn expand(tag: &[u8], input: &[u8], bits: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits / 8 + 32);
    let mut counter = 0u32;
    while out.len() * 8 < bits {
        let mut buf = Vec::with_capacity(tag.len() + input.len() + 4);
        buf.extend_from_slice(tag);
        buf.extend_from_slice(input);
        buf.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(Hash::of(&buf).as_bytes());
        counter += 1;
    }
    out.truncate(bits / 8);
    out
}

fn prime_from_seed(tag: &[u8], bits: usize) -> BigUint {
    let mut n = BigUint::from_bytes_le(&expand(tag, &[], bits));
    n |= one() << (bits - 1); // force the full bit length
    next_prime(n)
}

/// The (prototype) RSA modulus `N = p·q`, computed once and cached.
fn modulus() -> &'static BigUint {
    static N: OnceLock<BigUint> = OnceLock::new();
    N.get_or_init(|| {
        let p = prime_from_seed(b"wolf/vdf/p/v1", PRIME_BITS);
        let q = prime_from_seed(b"wolf/vdf/q/v1", PRIME_BITS);
        &p * &q
    })
}

/// Hash `input` to a group element in `[0, N)`.
fn hash_to_group(input: &[u8]) -> BigUint {
    let bits = 2 * PRIME_BITS;
    BigUint::from_bytes_le(&expand(b"wolf/vdf/x/v1", input, bits)) % modulus()
}

/// Fiat-Shamir challenge prime `l = HashToPrime(x, y)`.
fn challenge_prime(x: &BigUint, y: &BigUint) -> BigUint {
    let mut seed = x.to_bytes_le();
    seed.extend_from_slice(&y.to_bytes_le());
    let mut n = BigUint::from_bytes_le(&expand(b"wolf/vdf/l/v1", &seed, CHALLENGE_BITS));
    n |= one() << (CHALLENGE_BITS - 1);
    next_prime(n)
}

/// A VDF output and its Wesolowski proof (little-endian byte encodings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdfProof {
    /// `y = x^(2^t) mod N`.
    pub output: Vec<u8>,
    /// `π = x^(⌊2^t / l⌋) mod N`.
    pub witness: Vec<u8>,
}

fn read_len_prefixed(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len_end = pos.checked_add(4)?;
    let len = u32::from_le_bytes(bytes.get(*pos..len_end)?.try_into().ok()?) as usize;
    let end = len_end.checked_add(len)?;
    let field = bytes.get(len_end..end)?.to_vec();
    *pos = end;
    Some(field)
}

impl VdfProof {
    /// Opaque encoding for carrying inside a block header (two length-prefixed fields).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.output.len() + self.witness.len());
        out.extend_from_slice(&(self.output.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.output);
        out.extend_from_slice(&(self.witness.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.witness);
        out
    }

    /// Parse [`to_bytes`](Self::to_bytes); rejects trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<VdfProof> {
        let mut pos = 0;
        let output = read_len_prefixed(bytes, &mut pos)?;
        let witness = read_len_prefixed(bytes, &mut pos)?;
        if pos != bytes.len() {
            return None;
        }
        Some(VdfProof { output, witness })
    }
}

/// Evaluate the VDF on `input` for `iterations` sequential squarings, returning the
/// output and its proof. This is the slow half — it must do all `iterations` squarings.
pub fn eval(input: &[u8], iterations: u64) -> VdfProof {
    let n = modulus();
    let x = hash_to_group(input);

    let mut y = x.clone();
    for _ in 0..iterations {
        y = (&y * &y) % n; // one sequential squaring
    }

    let l = challenge_prime(&x, &y);
    let two_t = one() << (iterations as usize); // 2^t (a t-bit integer)
    let q = &two_t / &l;
    let pi = x.modpow(&q, n);

    VdfProof {
        output: y.to_bytes_le(),
        witness: pi.to_bytes_le(),
    }
}

/// Verify a VDF proof for `input`/`iterations` — fast, a few modular exponentiations
/// regardless of `iterations`. Checks `π^l · x^(2^t mod l) ≡ y (mod N)`.
pub fn verify(input: &[u8], iterations: u64, proof: &VdfProof) -> bool {
    let n = modulus();
    let x = hash_to_group(input);
    let y = BigUint::from_bytes_le(&proof.output);
    let pi = BigUint::from_bytes_le(&proof.witness);
    if y >= *n || pi >= *n {
        return false;
    }
    let l = challenge_prime(&x, &y);
    let r = two().modpow(&BigUint::from(iterations), &l); // 2^t mod l
    let lhs = (pi.modpow(&l, n) * x.modpow(&r, n)) % n;
    lhs == y
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_then_verify_roundtrips() {
        let proof = eval(b"epoch-accumulator", 5_000);
        assert!(verify(b"epoch-accumulator", 5_000, &proof));
    }

    #[test]
    fn verify_rejects_tampering_and_wrong_inputs() {
        let proof = eval(b"seed", 3_000);
        assert!(verify(b"seed", 3_000, &proof));

        // Wrong input.
        assert!(!verify(b"other-seed", 3_000, &proof));
        // Wrong iteration count (a shortcut claim).
        assert!(!verify(b"seed", 2_999, &proof));

        // Tampered output.
        let mut bad = proof.clone();
        bad.output[0] ^= 0x01;
        assert!(!verify(b"seed", 3_000, &bad));

        // Tampered witness.
        let mut bad = proof.clone();
        bad.witness[0] ^= 0x01;
        assert!(!verify(b"seed", 3_000, &bad));
    }

    #[test]
    fn output_is_deterministic() {
        assert_eq!(eval(b"x", 1_234), eval(b"x", 1_234));
    }

    #[test]
    fn proof_bytes_roundtrip() {
        let proof = eval(b"header-carried", 1_500);
        let bytes = proof.to_bytes();
        assert_eq!(VdfProof::from_bytes(&bytes), Some(proof));
        // Trailing garbage is rejected.
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(VdfProof::from_bytes(&extra), None);
        assert_eq!(VdfProof::from_bytes(&[0u8; 2]), None);
    }

    #[test]
    fn primality_test_is_sane() {
        assert!(is_probable_prime(&BigUint::from(2u32)));
        assert!(is_probable_prime(&BigUint::from(97u32)));
        assert!(is_probable_prime(&BigUint::from(1_000_003u32)));
        assert!(!is_probable_prime(&BigUint::from(1u32)));
        assert!(!is_probable_prime(&BigUint::from(1_000_001u32))); // 101 × 9901
        assert!(!is_probable_prime(&BigUint::from(561u32))); // Carmichael number
    }
}
