//! `wolf-consensus` — the minimal M1 consensus of Wolf (Specs §6).
//!
//! It ties `wolf-types`, `wolf-state` and `wolf-crypto` into a runnable local chain:
//! a [`ValidatorSet`], block production and validation ([`Chain`]), a two-thirds BFT
//! finality [`Certificate`], and the commitment-chain randomness [`beacon`] (A4). The
//! VDF that closes the residual withholding attack is still a placeholder.

pub mod beacon;
pub mod certificate;
pub mod chain;
pub mod validators;
pub mod vdf;

pub use beacon::CommitmentChain;
pub use certificate::{Certificate, Vote};
pub use chain::{
    verify_fraud_proof, Chain, ConsensusError, FraudProof, FraudVerdict, EPOCH_BLOCKS,
};
pub use validators::{ValidatorInfo, ValidatorSet};

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::{Hash, Keypair};
    use wolf_types::codec::{Decode, Encode};
    use wolf_types::transaction::{Payload, UnsignedTransaction};
    use wolf_types::{Block, Transaction};

    /// Three equally-weighted validators, each with a beacon commitment chain.
    fn committee() -> (Vec<Keypair>, Vec<CommitmentChain>, ValidatorSet) {
        let vals: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let beacons: Vec<CommitmentChain> = (0..3)
            .map(|i| CommitmentChain::from_seed(format!("test-beacon-{i}").as_bytes(), 64))
            .collect();
        let set = ValidatorSet::from_validators(
            vals.iter()
                .zip(&beacons)
                .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
        );
        (vals, beacons, set)
    }

    fn transfer(from: &Keypair, to: &wolf_crypto::Address, amount: u128, seq: u64, chain: Hash) -> Transaction {
        UnsignedTransaction::new(chain, from.public.clone(), 0, seq, Payload::Transfer { to: *to, amount }, 0)
            .sign(&from.secret)
    }

    fn full_certificate(block: &Block, voters: &[Keypair]) -> Certificate {
        let mut cert = Certificate::new(block.id());
        for v in voters {
            cert.add(Vote::sign(block.id(), v));
        }
        cert
    }

    #[test]
    fn genesis_defines_a_stable_chain_id() {
        let (_v, _b, set) = committee();
        let chain = Chain::new_genesis(set.clone(), &[]);
        // chain_id is the genesis header id and is not the zero placeholder it carries.
        assert_eq!(chain.chain_id(), chain.head().id());
        assert_ne!(chain.chain_id(), Hash::ZERO);
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn three_validators_produce_and_finalize_a_block() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();

        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let tx = transfer(&alice, &bob.address(), 400, 0, cid);
        let block = chain.build_block(&vals[0], &beacons[0], vec![tx]);
        assert_eq!(block.transactions.len(), 1);

        // Block encodes and decodes canonically.
        assert_eq!(Block::decode_all(&block.encode_to_vec()).unwrap(), block);

        // All three validators sign → finality.
        let cert = full_certificate(&block, &vals);
        assert!(cert.is_final(chain.validators()));

        chain.commit(block, &cert).unwrap();

        assert_eq!(chain.height(), 1);
        assert_eq!(chain.state().account(&alice.address()).balance, 600);
        assert_eq!(chain.state().account(&bob.address()).balance, 400);
    }

    #[test]
    fn fraud_proof_catches_a_forged_state_root() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let honest = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 400, 0, cid)]);
        // An honestly-transitioning block yields no fraud proof and verifies as Valid.
        assert!(chain.prove_invalid_block(&honest).is_none());
        assert_eq!(verify_fraud_proof(&chain.transition_proof(&honest)), FraudVerdict::Valid);

        // A corrupt committee finalizes it but lies about the resulting state root.
        let mut forged = honest.clone();
        forged.header.state_root = Hash::of(b"a state where the attacker is rich");

        let proof = chain.prove_invalid_block(&forged).expect("the state root is a lie");
        assert_eq!(verify_fraud_proof(&proof), FraudVerdict::Fraudulent);
        // The witness is compact — a handful of keys, not the whole state.
        assert!(proof.witness.len() <= 8, "witness not compact: {}", proof.witness.len());
    }

    #[test]
    fn fraud_proof_catches_an_inexecutable_transaction() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let chain = Chain::new_genesis(set, &[(alice.address(), 100)]);
        let cid = chain.chain_id();

        // A corrupt committee includes an overspend (alice has only 100) and signs a state.
        let mut block = chain.build_block(&vals[0], &beacons[0], vec![]);
        block.transactions = vec![transfer(&alice, &bob.address(), 1_000, 0, cid)];

        let proof = chain.prove_invalid_block(&block).expect("overspend cannot execute");
        assert_eq!(verify_fraud_proof(&proof), FraudVerdict::Fraudulent);
    }

    #[test]
    fn an_incomplete_witness_is_inconclusive() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let mut forged = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 400, 0, cid)]);
        forged.header.state_root = Hash::of(b"lie");
        let mut proof = chain.prove_invalid_block(&forged).expect("fraud");

        // Strip a witnessed key: the re-execution can no longer be trusted.
        let victim = *proof.witness.keys().next().unwrap();
        proof.witness.remove(&victim);
        assert!(matches!(verify_fraud_proof(&proof), FraudVerdict::Inconclusive(_)));
    }

    #[test]
    fn equivocation_is_slashed_with_bounty_and_burn() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let reporter = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        // Validator 0 signs TWO different blocks at height 1 — an equivocation.
        let block_a = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 100, 0, cid)]);
        let block_b = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 200, 0, cid)]);
        assert_ne!(block_a.id(), block_b.id());
        assert_eq!(block_a.header.height, block_b.header.height);

        // Only block_a is finalized; validator 0 has now bonded some caution.
        chain.commit(block_a.clone(), &full_certificate(&block_a, &vals)).unwrap();
        let seized = chain.state().validator(&vals[0].address()).caution;
        assert!(seized > 0, "proposer should have bonded caution");

        // A reporter denounces the equivocation in the next block.
        let slash = UnsignedTransaction::new(
            cid,
            reporter.public.clone(),
            0,
            0,
            Payload::SlashEquivocation {
                culprit: vals[0].public.clone(),
                header_a: Box::new(block_a.header.clone()),
                header_b: Box::new(block_b.header.clone()),
            },
            0,
        )
        .sign(&reporter.secret);
        let block2 = chain.build_block(&vals[1], &beacons[1], vec![slash]);
        assert_eq!(block2.transactions.len(), 1, "the denunciation should be included");
        chain.commit(block2.clone(), &full_certificate(&block2, &vals)).unwrap();

        // Caution seized to zero; reporter got half as a bounty, the other half was burned.
        assert_eq!(chain.state().validator(&vals[0].address()).caution, 0);
        assert_eq!(chain.state().account(&reporter.address()).balance, seized / 2);
    }

    #[test]
    fn a_bogus_equivocation_denunciation_is_dropped() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let reporter = Keypair::generate();
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        // Two *identical* headers are not an equivocation.
        let block = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 100, 0, cid)]);
        let slash = UnsignedTransaction::new(
            cid,
            reporter.public.clone(),
            0,
            0,
            Payload::SlashEquivocation {
                culprit: vals[0].public.clone(),
                header_a: Box::new(block.header.clone()),
                header_b: Box::new(block.header.clone()),
            },
            0,
        )
        .sign(&reporter.secret);
        // The block builder drops the invalid denunciation.
        let next = chain.build_block(&vals[1], &beacons[1], vec![slash]);
        assert_eq!(next.transactions.len(), 0);
    }

    #[test]
    fn fraud_proof_survives_the_wire() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();
        let mut forged = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 400, 0, cid)]);
        forged.header.state_root = Hash::of(b"lie");
        let proof = chain.prove_invalid_block(&forged).expect("fraud");

        // Encode, decode, and the reconstructed proof still convicts.
        let bytes = proof.encode_to_vec();
        let back = FraudProof::decode_all(&bytes).unwrap();
        assert_eq!(verify_fraud_proof(&back), FraudVerdict::Fraudulent);
    }

    #[test]
    fn a_certificate_below_two_thirds_is_rejected() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let block = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
        // Only one of three validators signs → 100/300, not > 2/3.
        let weak = full_certificate(&block, &vals[..1]);
        assert!(!weak.is_final(chain.validators()));
        assert_eq!(chain.commit(block, &weak), Err(ConsensusError::NotFinal));
        assert_eq!(chain.height(), 0); // unchanged
    }

    #[test]
    fn tampering_with_the_body_is_caught_on_commit() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let mut block = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
        // Swap the body for a different transaction without touching the header.
        block.transactions = vec![transfer(&alice, &bob.address(), 999, 0, cid)];

        // The certificate is still final (header id unchanged), but the body no longer
        // matches txs_root.
        let cert = full_certificate(&block, &vals);
        assert!(cert.is_final(chain.validators()));
        assert_eq!(chain.commit(block, &cert), Err(ConsensusError::TxsRootMismatch));
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn two_blocks_advance_state_and_nonces() {
        let (vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        // Block 1: alice -> bob 300 (nonce 0).
        let b1 = chain.build_block(&vals[0], &beacons[0], vec![transfer(&alice, &bob.address(), 300, 0, cid)]);
        let c1 = full_certificate(&b1, &vals);
        chain.commit(b1, &c1).unwrap();

        // Block 2: alice -> bob 200 (nonce 1), proposed by a different validator.
        let b2 = chain.build_block(&vals[1], &beacons[1], vec![transfer(&alice, &bob.address(), 200, 1, cid)]);
        assert_eq!(b2.header.parent_hash, chain.head().id());
        let c2 = full_certificate(&b2, &vals);
        chain.commit(b2, &c2).unwrap();

        assert_eq!(chain.height(), 2);
        assert_eq!(chain.state().account(&alice.address()).balance, 500);
        assert_eq!(chain.state().account(&bob.address()).balance, 500);
        assert_eq!(chain.state().account(&alice.address()).next_nonce(0), 2);
    }

    #[test]
    fn non_validator_cannot_propose() {
        let (_vals, beacons, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let stranger = Keypair::generate(); // not in the set
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let block = chain.build_block(&stranger, &beacons[0], vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::NotAValidator)
        ));
    }

    #[test]
    fn emission_mints_and_distributes_per_block() {
        use wolf_economics as econ;
        let (vals, beacons, set) = committee();
        let mut chain = Chain::new_genesis(set, &[]);
        assert_eq!(chain.head().emission_counter, 0);

        // An empty block still mints this block's emission for the proposer/pots.
        let block = chain.build_block(&vals[0], &beacons[0], vec![]);
        let cert = full_certificate(&block, &vals);
        let emission = econ::emission_at_height(1);
        assert!(emission > 0);
        chain.commit(block, &cert).unwrap();

        assert_eq!(chain.head().emission_counter, emission);
        let split = econ::EmissionSplit::of(emission);
        // The validator share bonds as caution (auto-constitution), not liquid balance.
        assert_eq!(
            chain.state().validator(&vals[0].address()).caution,
            split.validators
        );
        assert_eq!(chain.state().account(&vals[0].address()).balance, 0);
        assert_eq!(chain.security_budget(), split.validators / 3);
        assert_eq!(
            chain.state().account(&econ::treasury_address()).balance,
            split.treasury
        );
        assert_eq!(
            chain.state().account(&econ::bootstrap_address()).balance,
            split.bootstrap
        );
    }

    #[test]
    fn emission_counter_is_validated() {
        let (vals, beacons, set) = committee();
        let chain = Chain::new_genesis(set, &[]);
        let mut block = chain.build_block(&vals[0], &beacons[0], vec![]);
        // Forge the emission counter; the proposer re-signs so the signature still checks,
        // but re-execution must reject the inflated counter.
        block.header.emission_counter += 1;
        let resigned = wolf_types::UnsignedHeader {
            version: block.header.version,
            chain_id: block.header.chain_id,
            height: block.header.height,
            parent_hash: block.header.parent_hash,
            epoch: block.header.epoch,
            state_root: block.header.state_root,
            txs_root: block.header.txs_root,
            emission_counter: block.header.emission_counter,
            randomness: block.header.randomness,
            beacon_reveal: block.header.beacon_reveal,
            vdf_proof: block.header.vdf_proof.clone(),
            proposer: block.header.proposer,
        }
        .sign(&vals[0].secret);
        block.header = resigned;
        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::EmissionMismatch)
        ));
    }

    #[test]
    fn randomness_advances_and_chains_to_the_commitment() {
        let (vals, beacons, set) = committee();
        let mut chain = Chain::new_genesis(set, &[]);
        let r0 = chain.head().randomness;

        let b1 = chain.build_block(&vals[0], &beacons[0], vec![]);
        let c1 = full_certificate(&b1, &vals);
        chain.commit(b1, &c1).unwrap();

        // The beacon moved the randomness, and the reveal chains to the sealed commitment.
        assert_ne!(r0, chain.head().randomness);
        assert!(beacon::verify_link(
            beacons[0].commitment(),
            chain.head().beacon_reveal
        ));
    }

    #[test]
    fn a_forged_beacon_reveal_is_rejected() {
        let (vals, beacons, set) = committee();
        let chain = Chain::new_genesis(set, &[]);
        let mut block = chain.build_block(&vals[0], &beacons[0], vec![]);

        // Forge a reveal the proposer never committed to, re-mix the randomness to match,
        // and re-sign — only the commitment-chain link is wrong.
        let forged = Hash::of(b"a link never sealed at bond time");
        let resigned = wolf_types::UnsignedHeader {
            version: block.header.version,
            chain_id: block.header.chain_id,
            height: block.header.height,
            parent_hash: block.header.parent_hash,
            epoch: block.header.epoch,
            state_root: block.header.state_root,
            txs_root: block.header.txs_root,
            emission_counter: block.header.emission_counter,
            randomness: beacon::mix(chain.head().randomness, forged),
            beacon_reveal: forged,
            vdf_proof: block.header.vdf_proof.clone(),
            proposer: block.header.proposer,
        }
        .sign(&vals[0].secret);
        block.header = resigned;

        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::BeaconInvalid)
        ));
    }

    #[test]
    fn epoch_boundary_applies_and_verifies_the_vdf() {
        // Short epochs (length 3) and a cheap VDF so the demo/test crosses a boundary.
        let (vals, beacons, set) = committee();
        let mut chain = Chain::new_genesis_with_epoch(set, &[], 3, 512);

        // Blocks 1 and 2 carry no VDF proof; block 3 (first of epoch 1) must.
        for h in 1..=3u64 {
            let proposer = (h as usize - 1) % vals.len();
            let block = chain.build_block(&vals[proposer], &beacons[proposer], vec![]);
            let boundary = h % 3 == 0;
            assert_eq!(block.header.vdf_proof.is_empty(), !boundary, "height {h}");
            let cert = full_certificate(&block, &vals);
            chain.commit(block, &cert).unwrap(); // commit re-validates, incl. the VDF
        }
        assert_eq!(chain.head().epoch, 1);
    }

    #[test]
    fn a_boundary_block_without_its_vdf_proof_is_rejected() {
        let (vals, beacons, set) = committee();
        let mut chain = Chain::new_genesis_with_epoch(set, &[], 2, 512);
        // Height 1: not a boundary. Commit it.
        let b1 = chain.build_block(&vals[0], &beacons[0], vec![]);
        let c1 = full_certificate(&b1, &vals);
        chain.commit(b1, &c1).unwrap();

        // Height 2 is a boundary; strip the VDF proof and re-sign → VdfInvalid.
        let mut block = chain.build_block(&vals[1], &beacons[1], vec![]);
        assert!(!block.header.vdf_proof.is_empty());
        let resigned = wolf_types::UnsignedHeader {
            version: block.header.version,
            chain_id: block.header.chain_id,
            height: block.header.height,
            parent_hash: block.header.parent_hash,
            epoch: block.header.epoch,
            state_root: block.header.state_root,
            txs_root: block.header.txs_root,
            emission_counter: block.header.emission_counter,
            randomness: block.header.randomness,
            beacon_reveal: block.header.beacon_reveal,
            vdf_proof: Vec::new(),
            proposer: block.header.proposer,
        }
        .sign(&vals[1].secret);
        block.header = resigned;
        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::VdfInvalid)
        ));
    }
}
