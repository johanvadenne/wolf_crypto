//! `wolf-consensus` — the minimal M1 consensus of Wolf (Specs §6).
//!
//! It ties `wolf-types`, `wolf-state` and `wolf-crypto` into a runnable local chain:
//! a [`ValidatorSet`], block production and validation ([`Chain`]), and a two-thirds
//! BFT finality [`Certificate`]. Networking, the VDF randomness beacon, and emission
//! are later milestones (see the notes on [`chain`]).

pub mod certificate;
pub mod chain;
pub mod validators;

pub use certificate::{Certificate, Vote};
pub use chain::{Chain, ConsensusError, EPOCH_BLOCKS};
pub use validators::{ValidatorInfo, ValidatorSet};

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::{Hash, Keypair};
    use wolf_types::codec::{Decode, Encode};
    use wolf_types::transaction::{Payload, UnsignedTransaction};
    use wolf_types::{Block, Transaction};

    /// Three equally-weighted validators.
    fn committee() -> (Vec<Keypair>, ValidatorSet) {
        let vals: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let set = ValidatorSet::from_validators(vals.iter().map(|k| (k.public.clone(), 100)));
        (vals, set)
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
        let (_v, set) = committee();
        let chain = Chain::new_genesis(set.clone(), &[]);
        // chain_id is the genesis header id and is not the zero placeholder it carries.
        assert_eq!(chain.chain_id(), chain.head().id());
        assert_ne!(chain.chain_id(), Hash::ZERO);
        assert_eq!(chain.height(), 0);
    }

    #[test]
    fn three_validators_produce_and_finalize_a_block() {
        let (vals, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();

        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let tx = transfer(&alice, &bob.address(), 400, 0, cid);
        let block = chain.build_block(&vals[0], vec![tx]);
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
    fn a_certificate_below_two_thirds_is_rejected() {
        let (vals, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let block = chain.build_block(&vals[0], vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
        // Only one of three validators signs → 100/300, not > 2/3.
        let weak = full_certificate(&block, &vals[..1]);
        assert!(!weak.is_final(chain.validators()));
        assert_eq!(chain.commit(block, &weak), Err(ConsensusError::NotFinal));
        assert_eq!(chain.height(), 0); // unchanged
    }

    #[test]
    fn tampering_with_the_body_is_caught_on_commit() {
        let (vals, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let mut block = chain.build_block(&vals[0], vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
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
        let (vals, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        // Block 1: alice -> bob 300 (nonce 0).
        let b1 = chain.build_block(&vals[0], vec![transfer(&alice, &bob.address(), 300, 0, cid)]);
        let c1 = full_certificate(&b1, &vals);
        chain.commit(b1, &c1).unwrap();

        // Block 2: alice -> bob 200 (nonce 1), proposed by a different validator.
        let b2 = chain.build_block(&vals[1], vec![transfer(&alice, &bob.address(), 200, 1, cid)]);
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
        let (_vals, set) = committee();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let stranger = Keypair::generate(); // not in the set
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();

        let block = chain.build_block(&stranger, vec![transfer(&alice, &bob.address(), 10, 0, cid)]);
        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::NotAValidator)
        ));
    }

    #[test]
    fn emission_mints_and_distributes_per_block() {
        use wolf_economics as econ;
        let (vals, set) = committee();
        let mut chain = Chain::new_genesis(set, &[]);
        assert_eq!(chain.head().emission_counter, 0);

        // An empty block still mints this block's emission for the proposer/pots.
        let block = chain.build_block(&vals[0], vec![]);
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
        let (vals, set) = committee();
        let chain = Chain::new_genesis(set, &[]);
        let mut block = chain.build_block(&vals[0], vec![]);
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
            proposer: block.header.proposer,
        }
        .sign(&vals[0].secret);
        block.header = resigned;
        assert!(matches!(
            chain.validate_block(&block),
            Err(ConsensusError::EmissionMismatch)
        ));
    }
}
