//! The mystery shopper's receipt (Perimetre, archive-desserte): a bonded auditor,
//! drawn by randomness, actually downloads a chunk, checks it against the archive root,
//! and signs an attestation of what it got and how fast. The signature makes a lying
//! auditor attributable — its bond is slashable, exactly like an equivocating validator.

use wolf_crypto::{Hash, Keypair, PublicKey, Signature};
use wolf_types::codec::{write_u32, write_u64, CodecError, Decode, Encode, Reader};

use crate::geo::GeoPoint;
use crate::merkle::leaf_hash;

/// A signed proof-of-delivery from an auditor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The archive the chunk belongs to.
    pub archive_root: Hash,
    /// Which chunk was fetched.
    pub chunk_index: u64,
    /// The Merkle leaf hash of the delivered chunk.
    pub chunk_hash: Hash,
    /// Auditor position, latitude in micro-degrees.
    pub lat_udeg: i32,
    /// Auditor position, longitude in micro-degrees.
    pub lon_udeg: i32,
    /// The round-trip time the auditor measured, in microseconds.
    pub rtt_us: u64,
    /// The auditor's identity key.
    pub auditor: PublicKey,
    /// The auditor's signature over everything above.
    pub signature: Signature,
}

fn to_udeg(deg: f64) -> i32 {
    (deg * 1_000_000.0).round() as i32
}

fn from_udeg(udeg: i32) -> f64 {
    udeg as f64 / 1_000_000.0
}

fn signing_bytes(
    archive_root: &Hash,
    chunk_index: u64,
    chunk_hash: &Hash,
    lat_udeg: i32,
    lon_udeg: i32,
    rtt_us: u64,
    auditor: &PublicKey,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"wolf/archive/receipt/v1");
    archive_root.encode(&mut out);
    write_u64(&mut out, chunk_index);
    chunk_hash.encode(&mut out);
    write_u32(&mut out, lat_udeg as u32);
    write_u32(&mut out, lon_udeg as u32);
    write_u64(&mut out, rtt_us);
    auditor.encode(&mut out);
    out
}

impl Receipt {
    /// Issue a receipt for a `chunk` fetched from `archive_root` at `chunk_index`, from
    /// the auditor at `position`, having measured `measured_rtt_ms`.
    pub fn issue(
        auditor: &Keypair,
        archive_root: Hash,
        chunk_index: u64,
        chunk: &[u8],
        position: GeoPoint,
        measured_rtt_ms: f64,
    ) -> Receipt {
        let chunk_hash = leaf_hash(chunk);
        let lat_udeg = to_udeg(position.lat);
        let lon_udeg = to_udeg(position.lon);
        let rtt_us = (measured_rtt_ms * 1000.0).round().max(0.0) as u64;
        let signature = auditor.sign(&signing_bytes(
            &archive_root,
            chunk_index,
            &chunk_hash,
            lat_udeg,
            lon_udeg,
            rtt_us,
            &auditor.public,
        ));
        Receipt {
            archive_root,
            chunk_index,
            chunk_hash,
            lat_udeg,
            lon_udeg,
            rtt_us,
            auditor: auditor.public.clone(),
            signature,
        }
    }

    /// Verify the auditor's signature over this receipt.
    pub fn verify(&self) -> bool {
        self.auditor.verify(
            &signing_bytes(
                &self.archive_root,
                self.chunk_index,
                &self.chunk_hash,
                self.lat_udeg,
                self.lon_udeg,
                self.rtt_us,
                &self.auditor,
            ),
            &self.signature,
        )
    }

    /// The auditor's position.
    pub fn position(&self) -> GeoPoint {
        GeoPoint::new(from_udeg(self.lat_udeg), from_udeg(self.lon_udeg))
    }

    /// The measured RTT in milliseconds.
    pub fn rtt_ms(&self) -> f64 {
        self.rtt_us as f64 / 1000.0
    }
}

impl Encode for Receipt {
    fn encode(&self, out: &mut Vec<u8>) {
        self.archive_root.encode(out);
        write_u64(out, self.chunk_index);
        self.chunk_hash.encode(out);
        write_u32(out, self.lat_udeg as u32);
        write_u32(out, self.lon_udeg as u32);
        write_u64(out, self.rtt_us);
        self.auditor.encode(out);
        self.signature.encode(out);
    }
}

impl Decode for Receipt {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Receipt {
            archive_root: Hash::decode(r)?,
            chunk_index: r.read_u64()?,
            chunk_hash: Hash::decode(r)?,
            lat_udeg: r.read_u32()? as i32,
            lon_udeg: r.read_u32()? as i32,
            rtt_us: r.read_u64()?,
            auditor: PublicKey::decode(r)?,
            signature: Signature::decode(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_signs_verifies_and_roundtrips() {
        let auditor = Keypair::from_seed(b"auditor");
        let root = Hash::of(b"archive");
        let chunk = b"a slice of public history";
        let pos = GeoPoint::new(48.85, 2.35);
        let receipt = Receipt::issue(&auditor, root, 7, chunk, pos, 12.5);

        assert!(receipt.verify());
        assert_eq!(receipt.chunk_hash, leaf_hash(chunk));
        assert!((receipt.rtt_ms() - 12.5).abs() < 0.01);
        assert!(receipt.position().distance_km(&pos) < 1.0);

        let decoded = Receipt::decode_all(&receipt.encode_to_vec()).unwrap();
        assert_eq!(decoded, receipt);
        assert!(decoded.verify());
    }

    #[test]
    fn tampered_receipt_fails() {
        let auditor = Keypair::from_seed(b"auditor");
        let mut receipt = Receipt::issue(&auditor, Hash::of(b"a"), 1, b"x", GeoPoint::new(0.0, 0.0), 1.0);
        // A faster time than signed would let an auditor forge a better latency.
        receipt.rtt_us = 1;
        assert!(!receipt.verify());
    }
}
