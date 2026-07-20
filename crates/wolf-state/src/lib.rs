//! `wolf-state` — the Wolf world state (Specs §5): a sparse Merkle tree of records,
//! plus the deterministic execution of Cran 1 transactions.
//!
//! The state maps 32-byte namespaced keys to serialized records; its root is the
//! `state_root` sealed into every block header. Light clients verify any single record
//! against that root with a compact [`smt::Proof`].

use std::collections::BTreeMap;

use wolf_crypto::{Address, Hash};
use wolf_types::codec::{Decode, Encode};
use wolf_types::transaction::Transaction;

pub mod exec;
pub mod records;
pub mod smt;

pub use exec::{BlockContext, ExecError};
pub use records::{
    Account, Bourse, BourseStatus, Name, NameCommit, StateKey, Validator, VestingGrant,
};
pub use smt::Proof;

/// The world state: a sparse Merkle tree over serialized records.
#[derive(Clone, Debug, Default)]
pub struct State {
    entries: BTreeMap<[u8; 32], Vec<u8>>,
}

impl State {
    /// An empty state (root is the SMT's all-empty default).
    pub fn new() -> Self {
        State::default()
    }

    /// The Merkle root committed by a block header.
    pub fn root(&self) -> Hash {
        smt::root(&self.entries)
    }

    /// A membership / non-membership proof for `key`, verifiable against [`root`](Self::root).
    pub fn prove(&self, key: &StateKey) -> Proof {
        smt::prove(&self.entries, &key.0)
    }

    /// Number of stored records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the state holds no records.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    // ---- raw record access (crate-internal, used by exec) ----

    pub(crate) fn get_raw(&self, key: &[u8; 32]) -> Option<&Vec<u8>> {
        self.entries.get(key)
    }

    pub(crate) fn remove_raw(&mut self, key: &[u8; 32]) {
        self.entries.remove(key);
    }

    pub(crate) fn put_record<T: Encode>(&mut self, key: &StateKey, record: &T) {
        self.entries.insert(key.0, record.encode_to_vec());
    }

    // ---- typed accessors ----

    /// Read an account (a fresh default if it does not exist yet).
    pub fn account(&self, address: &Address) -> Account {
        match self.get_raw(&StateKey::account(address).0) {
            Some(bytes) => Account::decode_all(bytes).expect("stored account is well-formed"),
            None => Account::default(),
        }
    }

    /// Write an account.
    pub fn set_account(&mut self, address: &Address, account: &Account) {
        self.put_record(&StateKey::account(address), account);
    }

    /// The owner of a registered name, if any.
    pub fn name_owner(&self, name: &str) -> Option<Address> {
        self.get_raw(&StateKey::name(name).0)
            .map(|bytes| Name::decode_all(bytes).expect("stored name is well-formed").owner)
    }

    /// Whether a name commitment is pending.
    pub fn has_commitment(&self, commitment: &Hash) -> bool {
        self.get_raw(&StateKey::name_commit(commitment).0).is_some()
    }

    /// Credit `amount` to `address`. Used for genesis seeding and for crediting emission
    /// rewards (Émission: every WLF still has a birth certificate — the caller's).
    pub fn credit(&mut self, address: &Address, amount: u128) {
        let mut account = self.account(address);
        account.balance = account.balance.saturating_add(amount);
        self.set_account(address, &account);
    }

    // ---- validators: caution auto-constituée & vesting (Distribution §2, §5) ----

    /// Read a validator record (a fresh default if it does not exist yet).
    pub fn validator(&self, address: &Address) -> Validator {
        match self.get_raw(&StateKey::validator(address).0) {
            Some(bytes) => {
                Validator::decode_all(bytes).expect("stored validator is well-formed")
            }
            None => Validator::default(),
        }
    }

    /// Write a validator record.
    pub fn set_validator(&mut self, address: &Address, validator: &Validator) {
        self.put_record(&StateKey::validator(address), validator);
    }

    /// Credit an emission reward to a validator under caution auto-constitution: the
    /// bonded part raises the caution (the security budget), the liquid part starts
    /// vesting at `epoch`. Nothing becomes immediately spendable.
    pub fn reward_validator(&mut self, address: &Address, reward: u128, epoch: u64) {
        if reward == 0 {
            return;
        }
        let mut v = self.validator(address);
        let (to_caution, to_liquid) = wolf_economics::bond_reward(
            v.caution,
            reward,
            wolf_economics::CAUTION_MIN,
            wolf_economics::LOCK_RATE_AFTER_MIN_PCT,
        );
        v.caution = v.caution.saturating_add(to_caution);
        if to_liquid > 0 {
            match v.vesting.last_mut() {
                // Merge grants made in the same epoch (they vest identically).
                Some(last) if last.start_epoch == epoch => {
                    last.amount = last.amount.saturating_add(to_liquid);
                }
                _ => v.vesting.push(VestingGrant {
                    start_epoch: epoch,
                    amount: to_liquid,
                    released: 0,
                }),
            }
        }
        self.set_validator(address, &v);
    }

    /// Release any newly-vested reward of `address` to its liquid balance and return the
    /// amount released.
    pub fn claim_vesting(&mut self, address: &Address, now_epoch: u64) -> u128 {
        let mut v = self.validator(address);
        if v.vesting.is_empty() {
            return 0;
        }
        let mut claimed = 0u128;
        let mut remaining = Vec::new();
        for grant in v.vesting.drain(..) {
            let vested = wolf_economics::vested_amount(
                grant.amount,
                grant.start_epoch,
                now_epoch,
                wolf_economics::VESTING_EPOCHS,
            );
            claimed += vested - grant.released;
            if vested < grant.amount {
                remaining.push(VestingGrant {
                    start_epoch: grant.start_epoch,
                    amount: grant.amount,
                    released: vested,
                });
            }
        }
        v.vesting = remaining;
        self.set_validator(address, &v);
        if claimed > 0 {
            self.credit(address, claimed);
        }
        claimed
    }

    // ---- bourses (Specs §8) ----

    /// Read a bourse by id.
    pub fn bourse(&self, id: &Hash) -> Option<Bourse> {
        self.get_raw(&StateKey::bourse(id).0)
            .map(|bytes| Bourse::decode_all(bytes).expect("stored bourse is well-formed"))
    }

    /// Write a bourse record.
    pub fn set_bourse(&mut self, id: &Hash, bourse: &Bourse) {
        self.put_record(&StateKey::bourse(id), bourse);
    }

    /// Remove a bourse record (on settlement).
    pub fn remove_bourse(&mut self, id: &Hash) {
        self.remove_raw(&StateKey::bourse(id).0);
    }

    /// Apply a transaction in the given block context. The state is left unchanged on error.
    pub fn apply(&mut self, tx: &Transaction, ctx: &BlockContext) -> Result<(), ExecError> {
        exec::apply(self, tx, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::Keypair;
    use wolf_economics::context_pot_address;
    use wolf_types::transaction::{Payload, UnsignedTransaction};

    const CHAIN: fn() -> Hash = || Hash::of(b"wolf-test-chain");

    /// A block context with a dummy proposer (fees are 0 in most tests, so the proposer
    /// is never credited and balances are unaffected).
    fn ctx(height: u64) -> BlockContext {
        BlockContext::new(CHAIN(), height, Address::from_bytes([0u8; 32]))
    }

    fn transfer_tx(from: &Keypair, to: &Address, amount: u128, seq: u64) -> Transaction {
        UnsignedTransaction::new(
            CHAIN(),
            from.public.clone(),
            0,
            seq,
            Payload::Transfer { to: *to, amount },
            0,
        )
        .sign(&from.secret)
    }

    #[test]
    fn credit_then_transfer_moves_balance_and_root() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        let empty_root = state.root();

        state.credit(&alice.address(), 1_000);
        assert_ne!(state.root(), empty_root);
        assert_eq!(state.account(&alice.address()).balance, 1_000);

        let tx = transfer_tx(&alice, &bob.address(), 400, 0);
        state.apply(&tx, &ctx(1)).unwrap();

        assert_eq!(state.account(&alice.address()).balance, 600);
        assert_eq!(state.account(&bob.address()).balance, 400);
        assert_eq!(state.account(&alice.address()).next_nonce(0), 1);
    }

    #[test]
    fn insufficient_balance_is_rejected_and_state_untouched() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 100);
        let root_before = state.root();

        let tx = transfer_tx(&alice, &bob.address(), 500, 0);
        assert_eq!(
            state.apply(&tx, &ctx(1)),
            Err(ExecError::InsufficientBalance {
                needed: 500,
                have: 100
            })
        );
        assert_eq!(state.root(), root_before);
        assert_eq!(state.account(&alice.address()).next_nonce(0), 0);
    }

    #[test]
    fn nonce_must_match_and_replay_is_rejected() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);

        let ahead = transfer_tx(&alice, &bob.address(), 10, 5);
        assert_eq!(
            state.apply(&ahead, &ctx(1)),
            Err(ExecError::BadNonce {
                lane: 0,
                expected: 0,
                got: 5
            })
        );

        let tx = transfer_tx(&alice, &bob.address(), 10, 0);
        state.apply(&tx, &ctx(1)).unwrap();
        assert_eq!(
            state.apply(&tx, &ctx(1)),
            Err(ExecError::BadNonce {
                lane: 0,
                expected: 1,
                got: 0
            })
        );
    }

    #[test]
    fn wrong_chain_and_bad_signature_are_rejected() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);

        let tx = transfer_tx(&alice, &bob.address(), 10, 0);
        let other_chain = BlockContext::new(Hash::of(b"other-chain"), 1, Address::from_bytes([0u8; 32]));
        assert_eq!(state.apply(&tx, &other_chain), Err(ExecError::WrongChain));

        let mut tampered = tx.clone();
        tampered.payload = Payload::Transfer {
            to: bob.address(),
            amount: 999,
        };
        assert_eq!(state.apply(&tampered, &ctx(1)), Err(ExecError::BadSignature));
    }

    #[test]
    fn fee_is_split_70_20_10() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let proposer = Keypair::generate().address();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);

        // Transfer 100 with a fee of 50.
        let tx = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            0,
            Payload::Transfer {
                to: bob.address(),
                amount: 100,
            },
            50,
        )
        .sign(&alice.secret);

        state
            .apply(&tx, &BlockContext::new(CHAIN(), 1, proposer))
            .unwrap();

        assert_eq!(state.account(&alice.address()).balance, 850); // 1000 - 100 - 50
        assert_eq!(state.account(&bob.address()).balance, 100);
        assert_eq!(state.account(&proposer).balance, 35); // 70% of 50
        assert_eq!(state.account(&context_pot_address()).balance, 10); // 20% of 50
        // Burn = 5 (10%): destroyed. 850 + 100 + 35 + 10 = 995 = 1000 - 5.
    }

    #[test]
    fn deterministic_root_across_two_states() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();

        let build = || {
            let mut s = State::new();
            s.credit(&alice.address(), 1_000);
            s.apply(&transfer_tx(&alice, &bob.address(), 250, 0), &ctx(1))
                .unwrap();
            s.root()
        };
        assert_eq!(build(), build());
    }

    #[test]
    fn name_commit_reveal_registers_owner() {
        let alice = Keypair::generate();
        let mut state = State::new();
        let name = "marie";
        let nonce = [7u8; 32];
        let commitment = exec::commitment_for(name, &nonce, &alice.address());

        let premature = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            0,
            Payload::NameReveal {
                name: name.to_string(),
                nonce,
            },
            0,
        )
        .sign(&alice.secret);
        assert_eq!(
            state.apply(&premature, &ctx(1)),
            Err(ExecError::NameNotCommitted)
        );

        let commit = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            0,
            Payload::NameCommit { commitment },
            0,
        )
        .sign(&alice.secret);
        state.apply(&commit, &ctx(1)).unwrap();
        assert!(state.has_commitment(&commitment));

        let reveal = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            1,
            Payload::NameReveal {
                name: name.to_string(),
                nonce,
            },
            0,
        )
        .sign(&alice.secret);
        state.apply(&reveal, &ctx(2)).unwrap();

        assert_eq!(state.name_owner(name), Some(alice.address()));
        assert!(!state.has_commitment(&commitment)); // commit consumed
    }

    #[test]
    fn invalid_name_is_rejected() {
        let alice = Keypair::generate();
        let mut state = State::new();
        let bad = "Ab"; // too short and uppercase
        let nonce = [0u8; 32];
        let commitment = exec::commitment_for(bad, &nonce, &alice.address());
        let commit = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            0,
            Payload::NameCommit { commitment },
            0,
        )
        .sign(&alice.secret);
        state.apply(&commit, &ctx(1)).unwrap();

        let reveal = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            1,
            Payload::NameReveal {
                name: bad.to_string(),
                nonce,
            },
            0,
        )
        .sign(&alice.secret);
        assert_eq!(state.apply(&reveal, &ctx(2)), Err(ExecError::NameInvalid));
    }

    #[test]
    fn state_root_proof_roundtrip_for_account() {
        let alice = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 42);

        let key = StateKey::account(&alice.address());
        let proof = state.prove(&key);
        assert!(smt::verify(state.root(), &key.0, &proof));

        let stranger = Keypair::generate();
        let missing = StateKey::account(&stranger.address());
        let proof2 = state.prove(&missing);
        assert!(proof2.value.is_none());
        assert!(smt::verify(state.root(), &missing.0, &proof2));
    }

    #[test]
    fn reward_bonds_all_caution_below_minimum() {
        let v_addr = Keypair::generate().address();
        let mut state = State::new();
        state.reward_validator(&v_addr, 1_000, 0);

        let v = state.validator(&v_addr);
        assert_eq!(v.caution, 1_000); // everything locks below the minimum
        assert!(v.vesting.is_empty());
        assert_eq!(state.account(&v_addr).balance, 0); // nothing liquid
    }

    #[test]
    fn reward_vests_and_claims_over_time() {
        use wolf_economics::{CAUTION_MIN, VESTING_EPOCHS};
        let v_addr = Keypair::generate().address();
        let mut state = State::new();
        // Start at the minimum so 30 % locks and 70 % vests.
        state.set_validator(
            &v_addr,
            &Validator {
                caution: CAUTION_MIN,
                vesting: vec![],
            },
        );
        state.reward_validator(&v_addr, 1_000, 10);

        let v = state.validator(&v_addr);
        assert_eq!(v.caution, CAUTION_MIN + 300); // +30 %
        assert_eq!(v.vesting.len(), 1);
        assert_eq!(v.vesting[0].amount, 700); // 70 % vesting

        assert_eq!(state.claim_vesting(&v_addr, 10), 0); // nothing vested yet
        assert_eq!(state.claim_vesting(&v_addr, 10 + VESTING_EPOCHS / 2), 350); // halfway
        assert_eq!(state.account(&v_addr).balance, 350);
        assert_eq!(state.claim_vesting(&v_addr, 10 + VESTING_EPOCHS), 350); // the rest
        assert_eq!(state.account(&v_addr).balance, 700);
        assert!(state.validator(&v_addr).vesting.is_empty()); // grant consumed
    }

    #[test]
    fn same_epoch_rewards_merge_into_one_grant() {
        use wolf_economics::CAUTION_MIN;
        let v_addr = Keypair::generate().address();
        let mut state = State::new();
        state.set_validator(
            &v_addr,
            &Validator {
                caution: CAUTION_MIN,
                vesting: vec![],
            },
        );
        state.reward_validator(&v_addr, 1_000, 5);
        state.reward_validator(&v_addr, 1_000, 5); // same epoch → merge
        state.reward_validator(&v_addr, 1_000, 6); // new epoch → new grant

        let v = state.validator(&v_addr);
        assert_eq!(v.vesting.len(), 2);
        assert_eq!(v.vesting[0].amount, 1_400); // 700 + 700
        assert_eq!(v.vesting[1].amount, 700);
    }

    fn open_bourse(
        state: &mut State,
        alice: &Keypair,
        bob: &Keypair,
        dep_a: u128,
        dep_b: u128,
        salt: [u8; 32],
        alice_seq: u64,
        height: u64,
    ) -> Hash {
        let terms = wolf_types::bourse::bourse_open_terms(
            CHAIN(),
            &alice.address(),
            &bob.address(),
            dep_a,
            dep_b,
            &salt,
        );
        let open = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            alice_seq,
            Payload::BourseOpen {
                party_b: bob.public.clone(),
                deposit_a: dep_a,
                deposit_b: dep_b,
                salt,
                party_b_sig: bob.sign(&terms),
            },
            0,
        )
        .sign(&alice.secret);
        state.apply(&open, &ctx(height)).unwrap();
        wolf_types::bourse::bourse_id(CHAIN(), &alice.address(), &bob.address(), &salt)
    }

    #[test]
    fn bourse_open_and_cooperative_close() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);
        state.credit(&bob.address(), 1_000);

        let id = open_bourse(&mut state, &alice, &bob, 300, 200, [1u8; 32], 0, 1);
        assert_eq!(state.account(&alice.address()).balance, 700);
        assert_eq!(state.account(&bob.address()).balance, 800);
        assert_eq!(state.bourse(&id).unwrap().total, 500);

        // Off-chain payments A→B end at 100/400; both co-sign a final state.
        let final_state = wolf_types::BourseState {
            bourse_id: id,
            sequence: 5,
            balance_a: 100,
            balance_b: 400,
            is_final: true,
        };
        let signed = wolf_types::SignedBourseState::co_sign(final_state, &alice.secret, &bob.secret);
        let close = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            1,
            Payload::BourseClose { signed_state: signed },
            0,
        )
        .sign(&alice.secret);
        state.apply(&close, &ctx(2)).unwrap();

        assert_eq!(state.account(&alice.address()).balance, 800); // 700 + 100
        assert_eq!(state.account(&bob.address()).balance, 1_200); // 800 + 400
        assert!(state.bourse(&id).is_none());
    }

    #[test]
    fn unilateral_close_contested_penalizes_the_closer() {
        use wolf_economics::CONTEST_WINDOW_BLOCKS;
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);
        state.credit(&bob.address(), 1_000);

        let id = open_bourse(&mut state, &alice, &bob, 500, 500, [2u8; 32], 0, 1);

        // Alice unilaterally closes with a STALE state favoring her.
        let stale = wolf_types::BourseState {
            bourse_id: id,
            sequence: 1,
            balance_a: 900,
            balance_b: 100,
            is_final: false,
        };
        let close = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            1,
            Payload::BourseClose {
                signed_state: wolf_types::SignedBourseState::co_sign(stale, &alice.secret, &bob.secret),
            },
            0,
        )
        .sign(&alice.secret);
        state.apply(&close, &ctx(2)).unwrap();
        assert!(matches!(
            state.bourse(&id).unwrap().status,
            BourseStatus::Closing { contested: false, .. }
        ));

        // Bob contests with a newer co-signed state.
        let newer = wolf_types::BourseState {
            bourse_id: id,
            sequence: 2,
            balance_a: 100,
            balance_b: 900,
            is_final: false,
        };
        let contest = UnsignedTransaction::new(
            CHAIN(),
            bob.public.clone(),
            0,
            0,
            Payload::BourseContest {
                signed_state: wolf_types::SignedBourseState::co_sign(newer, &alice.secret, &bob.secret),
            },
            0,
        )
        .sign(&bob.secret);
        state.apply(&contest, &ctx(3)).unwrap();
        assert!(matches!(
            state.bourse(&id).unwrap().status,
            BourseStatus::Closing { contested: true, .. }
        ));

        // Settle: rejected before the window, then the closer (alice) forfeits.
        let settle = UnsignedTransaction::new(
            CHAIN(),
            bob.public.clone(),
            0,
            1,
            Payload::BourseSettle { bourse_id: id },
            0,
        )
        .sign(&bob.secret);
        assert_eq!(state.apply(&settle, &ctx(3)), Err(ExecError::WindowNotElapsed));
        state.apply(&settle, &ctx(2 + CONTEST_WINDOW_BLOCKS)).unwrap();

        assert_eq!(state.account(&alice.address()).balance, 500); // deposit lost
        assert_eq!(state.account(&bob.address()).balance, 1_500); // gets the whole channel
        assert!(state.bourse(&id).is_none());
    }

    #[test]
    fn bourse_open_rejects_bad_counterparty_consent() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut state = State::new();
        state.credit(&alice.address(), 1_000);
        state.credit(&bob.address(), 1_000);

        // Bob signs the WRONG terms (different deposit), so consent fails.
        let wrong_terms = wolf_types::bourse::bourse_open_terms(
            CHAIN(),
            &alice.address(),
            &bob.address(),
            999,
            1,
            &[3u8; 32],
        );
        let open = UnsignedTransaction::new(
            CHAIN(),
            alice.public.clone(),
            0,
            0,
            Payload::BourseOpen {
                party_b: bob.public.clone(),
                deposit_a: 300,
                deposit_b: 200,
                salt: [3u8; 32],
                party_b_sig: bob.sign(&wrong_terms),
            },
            0,
        )
        .sign(&alice.secret);
        assert_eq!(
            state.apply(&open, &ctx(1)),
            Err(ExecError::BadCounterpartySignature)
        );
    }
}
