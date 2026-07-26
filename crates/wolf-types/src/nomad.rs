//! Nomad notes — offline-signed IOUs for the "solde nomade" (Concept §5, R1/R2).
//!
//! While cut off from the validators, an account signs nomad notes on a nomad lane (≥ 1)
//! instead of contacting the chain. Each note is a cheque, bounded by the account's
//! publicly-declared nomad credit, so a merchant knows its exact worst-case risk. On
//! reconnection the notes are redeemed on-chain in a deterministic order (the per-lane
//! sequence): the first note at a `(lane, sequence)` wins, a later different one is a
//! double-spend that carries its own proof — two incompatible signatures of one account,
//! punishable exactly like a validator's equivocation (A2).

use wolf_crypto::{Address, Hash, PublicKey, SecretKey, Signature};

use crate::codec::{write_u128, write_u32, write_u64, CodecError, Decode, Encode, Reader};

fn encode_body(
    out: &mut Vec<u8>,
    chain_id: &Hash,
    from: &PublicKey,
    lane: u32,
    sequence: u64,
    to: &Address,
    amount: u128,
) {
    chain_id.encode(out);
    from.encode(out);
    write_u32(out, lane);
    write_u64(out, sequence);
    to.encode(out);
    write_u128(out, amount);
}

/// An offline-signed payment note (a cheque against the signer's nomad credit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NomadNote {
    pub chain_id: Hash,
    pub from: PublicKey,
    /// Nomad lane (≥ 1) — one per device, so two honest devices of one account never
    /// collide on a sequence.
    pub lane: u32,
    pub sequence: u64,
    pub to: Address,
    pub amount: u128,
    pub signature: Signature,
}

impl NomadNote {
    /// The bytes the signer covers (everything but the signature).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_body(
            &mut out,
            &self.chain_id,
            &self.from,
            self.lane,
            self.sequence,
            &self.to,
            self.amount,
        );
        out
    }

    /// Note id: `BLAKE3` over the signed body. Two notes with the same
    /// `(chain, from, lane, sequence)` but different payee/amount have different ids — the
    /// signature of a double-spend.
    pub fn id(&self) -> Hash {
        Hash::of(&self.signing_bytes())
    }

    /// Verify the note against its embedded signer key.
    pub fn verify(&self) -> bool {
        self.from.verify(&self.signing_bytes(), &self.signature)
    }

    /// The signer's address.
    pub fn from_address(&self) -> Address {
        self.from.address()
    }
}

/// An unsigned nomad note — build it, then [`sign`](Self::sign).
pub struct UnsignedNomadNote {
    pub chain_id: Hash,
    pub from: PublicKey,
    pub lane: u32,
    pub sequence: u64,
    pub to: Address,
    pub amount: u128,
}

impl UnsignedNomadNote {
    /// Build a note. `lane` must be ≥ 1 (validated on redemption).
    pub fn new(
        chain_id: Hash,
        from: PublicKey,
        lane: u32,
        sequence: u64,
        to: Address,
        amount: u128,
    ) -> Self {
        UnsignedNomadNote {
            chain_id,
            from,
            lane,
            sequence,
            to,
            amount,
        }
    }

    /// Sign the note with `secret` (which must match `from`).
    pub fn sign(self, secret: &SecretKey) -> NomadNote {
        let mut body = Vec::new();
        encode_body(
            &mut body,
            &self.chain_id,
            &self.from,
            self.lane,
            self.sequence,
            &self.to,
            self.amount,
        );
        let signature = secret.sign(&body);
        NomadNote {
            chain_id: self.chain_id,
            from: self.from,
            lane: self.lane,
            sequence: self.sequence,
            to: self.to,
            amount: self.amount,
            signature,
        }
    }
}

impl Encode for NomadNote {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_body(
            out,
            &self.chain_id,
            &self.from,
            self.lane,
            self.sequence,
            &self.to,
            self.amount,
        );
        self.signature.encode(out);
    }
}

impl Decode for NomadNote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(NomadNote {
            chain_id: Hash::decode(r)?,
            from: PublicKey::decode(r)?,
            lane: r.read_u32()?,
            sequence: r.read_u64()?,
            to: Address::decode(r)?,
            amount: r.read_u128()?,
            signature: Signature::decode(r)?,
        })
    }
}

/// Whether `a` and `b` prove a nomad double-spend by their common signer (R2): the same
/// `(chain, from, lane, sequence)`, two *different* notes, both validly signed — the same
/// nomad credit spent twice. Self-denouncing, exactly like a validator's equivocation.
pub fn proves_nomad_doublespend(a: &NomadNote, b: &NomadNote, chain_id: Hash) -> bool {
    a.chain_id == chain_id
        && b.chain_id == chain_id
        && a.from == b.from
        && a.lane == b.lane
        && a.sequence == b.sequence
        && a.id() != b.id()
        && a.verify()
        && b.verify()
}
