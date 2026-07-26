//! `wolf-types` — canonical wire structures for Wolf Cran 1 (Specs §4–5).
//!
//! - [`codec`]: deterministic little-endian encoding with strict decoding.
//! - [`Transaction`] / [`UnsignedTransaction`] / [`Payload`]: the M1 transaction set.
//! - [`BlockHeader`] / [`UnsignedHeader`]: block headers and their id.

pub mod block;
pub mod bourse;
pub mod codec;
pub mod identity;
pub mod nomad;
pub mod transaction;

pub use block::{proves_equivocation, Block, BlockHeader, UnsignedHeader, HEADER_VERSION};
pub use bourse::{bourse_id, bourse_open_terms, BourseState, SignedBourseState};
pub use codec::{CodecError, Decode, Encode, Reader};
pub use identity::{add_device_bytes, recovery_cancel_bytes, recovery_init_bytes};
pub use nomad::{proves_nomad_doublespend, NomadNote, UnsignedNomadNote};
pub use transaction::{tag, Payload, Transaction, UnsignedTransaction, TX_VERSION};

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::{Hash, Keypair};

    fn sample_transfer(kp: &Keypair, chain_id: Hash) -> Transaction {
        let to = Keypair::generate().address();
        let payload = Payload::Transfer { to, amount: 1_000 };
        UnsignedTransaction::new(chain_id, kp.public.clone(), 0, 7, payload, 10).sign(&kp.secret)
    }

    #[test]
    fn transaction_roundtrips_canonically() {
        let kp = Keypair::generate();
        let chain_id = Hash::of(b"wolf-genesis");
        let tx = sample_transfer(&kp, chain_id);

        let bytes = tx.encode_to_vec();
        let back = Transaction::decode_all(&bytes).unwrap();
        assert_eq!(tx, back);
        // Re-encoding the decoded value yields identical bytes (canonical).
        assert_eq!(bytes, back.encode_to_vec());
    }

    #[test]
    fn signed_transaction_verifies() {
        let kp = Keypair::generate();
        let tx = sample_transfer(&kp, Hash::of(b"chain"));
        assert!(tx.verify_signature());
        assert_eq!(tx.sender_address(), kp.address());
    }

    #[test]
    fn tampering_breaks_signature_and_changes_id() {
        let kp = Keypair::generate();
        let tx = sample_transfer(&kp, Hash::of(b"chain"));
        let original_id = tx.id();

        let mut tampered = tx.clone();
        tampered.payload = Payload::Transfer {
            to: Keypair::generate().address(),
            amount: 999_999,
        };
        assert_ne!(tampered.id(), original_id);
        assert!(!tampered.verify_signature());
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let kp = Keypair::generate();
        let tx = sample_transfer(&kp, Hash::of(b"chain"));
        let mut bytes = tx.encode_to_vec();
        bytes.push(0xff);
        assert_eq!(Transaction::decode_all(&bytes), Err(CodecError::TrailingBytes));
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let kp = Keypair::generate();
        let tx = sample_transfer(&kp, Hash::of(b"chain"));
        let bytes = tx.encode_to_vec();
        let truncated = &bytes[..bytes.len() - 1];
        assert_eq!(
            Transaction::decode_all(truncated),
            Err(CodecError::UnexpectedEof)
        );
    }

    #[test]
    fn unknown_payload_tag_is_rejected() {
        // Craft a body with an invalid payload tag and check Payload::decode fails.
        let mut r = Reader::new(&[0x7f]);
        assert_eq!(Payload::decode(&mut r), Err(CodecError::UnknownTag(0x7f)));
    }

    #[test]
    fn name_commit_reveal_roundtrip() {
        let kp = Keypair::generate();
        let chain_id = Hash::of(b"chain");
        let nonce = [3u8; 32];
        let name = "marie".to_string();

        let commit = UnsignedTransaction::new(
            chain_id,
            kp.public.clone(),
            0,
            0,
            Payload::NameCommit {
                commitment: Hash::of(b"commit"),
            },
            10,
        )
        .sign(&kp.secret);
        let reveal = UnsignedTransaction::new(
            chain_id,
            kp.public.clone(),
            0,
            1,
            Payload::NameReveal { name, nonce },
            10,
        )
        .sign(&kp.secret);

        assert!(commit.verify_signature());
        assert!(reveal.verify_signature());
        assert_eq!(
            Transaction::decode_all(&reveal.encode_to_vec()).unwrap(),
            reveal
        );
    }

    #[test]
    fn block_header_id_is_stable_and_verifies() {
        let kp = Keypair::generate();
        let unsigned = UnsignedHeader {
            version: HEADER_VERSION,
            chain_id: Hash::ZERO,
            height: 0,
            parent_hash: Hash::ZERO,
            epoch: 0,
            state_root: Hash::of(b"state"),
            txs_root: Hash::ZERO,
            emission_counter: 0,
            randomness: Hash::of(b"seed"),
            beacon_reveal: Hash::of(b"reveal"),
            vdf_proof: Vec::new(),
            proposer: kp.address(),
        };
        let header = unsigned.clone().sign(&kp.secret);

        // id excludes the signature, so it matches the unsigned body hash.
        assert_eq!(header.id(), Hash::of(&unsigned.signing_bytes()));
        assert!(header.verify_signature(&kp.public));

        // A different key must not verify (even though anyone can recompute the id).
        let other = Keypair::generate();
        assert!(!header.verify_signature(&other.public));

        // Canonical roundtrip.
        let bytes = header.encode_to_vec();
        assert_eq!(BlockHeader::decode_all(&bytes).unwrap(), header);
    }
}
