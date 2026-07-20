//! Transaction execution — applying Cran 1 transactions to the state (Specs §4–5, §8).
//!
//! Every type is deterministic and has no hidden dependency (a prerequisite for the
//! state-transition fraud proofs of A7). Each arm validates fully *before* it mutates,
//! and the block builder trials each transaction on a clone, so a rejected transaction
//! never leaves a partial change behind.
//!
//! Each transaction pays a fee (its declared `max_fee` in this M1 model) split 70/20/10
//! — provider (the proposer) / context pot / burn — per Émission §4.

use core::fmt;

use wolf_crypto::{Address, Hash};
use wolf_economics::{context_pot_address, FeeSplit, CONTEST_WINDOW_BLOCKS};
use wolf_types::bourse::{bourse_id, bourse_open_terms, BourseState};
use wolf_types::transaction::{Payload, Transaction, TX_VERSION};

use crate::records::{Account, Bourse, BourseStatus, Name, NameCommit, StateKey};
use crate::State;

/// The block-level context an executing transaction sees.
#[derive(Clone, Debug)]
pub struct BlockContext {
    /// The chain this block belongs to (anti-replay D4).
    pub chain_id: Hash,
    /// The height of the block being assembled.
    pub height: u64,
    /// The block proposer — the service provider that collects the 70 % fee share.
    pub proposer: Address,
}

impl BlockContext {
    /// Convenience constructor.
    pub fn new(chain_id: Hash, height: u64, proposer: Address) -> Self {
        BlockContext {
            chain_id,
            height,
            proposer,
        }
    }
}

/// Why a transaction was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    WrongVersion(u8),
    WrongChain,
    BadSignature,
    BadNonce { lane: u32, expected: u64, got: u64 },
    InsufficientBalance { needed: u128, have: u128 },
    Overflow,
    NameInvalid,
    NameTaken,
    CommitExists,
    NameNotCommitted,
    // ---- bourses (§8) ----
    /// A bourse cannot be opened with oneself.
    BourseSelf,
    /// Party B's opening consent signature is invalid.
    BadCounterpartySignature,
    /// A bourse with this id already exists.
    BourseExists,
    /// No such bourse.
    BourseNotFound,
    /// The sender is neither party of the bourse.
    NotAParty,
    /// A co-signed state failed signature verification.
    BadBourseState,
    /// The state's balances do not sum to the bourse total.
    BadBourseBalance,
    /// Close attempted on a bourse that is already closing.
    BourseAlreadyClosing,
    /// Contest/settle attempted on a bourse that is not closing.
    BourseNotClosing,
    /// A contest whose sequence is not higher than the current one.
    StaleContest,
    /// Settle attempted before the contestation window elapsed.
    WindowNotElapsed,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::WrongVersion(v) => write!(f, "unsupported transaction version {v}"),
            ExecError::WrongChain => f.write_str("transaction signed for a different chain"),
            ExecError::BadSignature => f.write_str("invalid signature"),
            ExecError::BadNonce {
                lane,
                expected,
                got,
            } => write!(f, "bad nonce on lane {lane}: expected {expected}, got {got}"),
            ExecError::InsufficientBalance { needed, have } => {
                write!(f, "insufficient balance: need {needed}, have {have}")
            }
            ExecError::Overflow => f.write_str("arithmetic overflow"),
            ExecError::NameInvalid => f.write_str("invalid name format"),
            ExecError::NameTaken => f.write_str("name already registered"),
            ExecError::CommitExists => f.write_str("a commitment for this name already exists"),
            ExecError::NameNotCommitted => f.write_str("no matching prior commitment"),
            ExecError::BourseSelf => f.write_str("cannot open a bourse with oneself"),
            ExecError::BadCounterpartySignature => f.write_str("invalid counterparty consent"),
            ExecError::BourseExists => f.write_str("bourse already exists"),
            ExecError::BourseNotFound => f.write_str("bourse not found"),
            ExecError::NotAParty => f.write_str("sender is not a party of the bourse"),
            ExecError::BadBourseState => f.write_str("bourse state signatures invalid"),
            ExecError::BadBourseBalance => f.write_str("bourse balances do not sum to the total"),
            ExecError::BourseAlreadyClosing => f.write_str("bourse is already closing"),
            ExecError::BourseNotClosing => f.write_str("bourse is not closing"),
            ExecError::StaleContest => f.write_str("contest sequence is not higher"),
            ExecError::WindowNotElapsed => f.write_str("contestation window has not elapsed"),
        }
    }
}

impl std::error::Error for ExecError {}

/// A name is 3–32 chars of `[a-z0-9-]` (Specs §2).
fn valid_name(name: &str) -> bool {
    let len = name.len();
    (3..=32).contains(&len)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Commitment binding a name to its owner: `H(name || nonce || owner)` (F4).
fn name_commitment(name: &str, nonce: &[u8; 32], owner: &Address) -> Hash {
    let mut buf = Vec::with_capacity(name.len() + 32 + 32);
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(owner.as_bytes());
    Hash::of(&buf)
}

/// Add `amount` to `address` (a no-op for zero, so we never create empty accounts).
fn credit(state: &mut State, address: &Address, amount: u128) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    let mut account = state.account(address);
    account.balance = account.balance.checked_add(amount).ok_or(ExecError::Overflow)?;
    state.set_account(address, &account);
    Ok(())
}

/// Debit `amount` from the sender and bump its lane nonce. Checks funds before writing.
fn debit_sender(
    state: &mut State,
    address: &Address,
    mut account: Account,
    lane: u32,
    amount: u128,
) -> Result<(), ExecError> {
    if account.balance < amount {
        return Err(ExecError::InsufficientBalance {
            needed: amount,
            have: account.balance,
        });
    }
    account.balance -= amount;
    account.bump_nonce(lane);
    state.set_account(address, &account);
    Ok(())
}

/// Distribute a collected `fee`: 70 % proposer, 20 % context pot, 10 % burned.
fn distribute_fee(state: &mut State, fee: u128, proposer: &Address) -> Result<(), ExecError> {
    if fee == 0 {
        return Ok(());
    }
    let split = FeeSplit::of(fee);
    credit(state, proposer, split.provider)?;
    credit(state, &context_pot_address(), split.context)?;
    Ok(())
}

/// Settle a bourse and remove it. If `penalized_closer` is set, that party forfeits its
/// whole share to the counterparty (parade C5); otherwise balances follow `final_state`.
fn settle_bourse(
    state: &mut State,
    id: &Hash,
    bourse: &Bourse,
    final_state: &BourseState,
    penalized_closer: Option<&Address>,
) -> Result<(), ExecError> {
    let addr_a = bourse.party_a.address();
    let addr_b = bourse.party_b.address();
    match penalized_closer {
        Some(closer) => {
            let winner = if *closer == addr_a { addr_b } else { addr_a };
            credit(state, &winner, bourse.total)?;
        }
        None => {
            credit(state, &addr_a, final_state.balance_a)?;
            credit(state, &addr_b, final_state.balance_b)?;
        }
    }
    state.remove_bourse(id);
    Ok(())
}

/// Apply `tx` to `state` in the given block context. On `Err` the caller must discard
/// any change (the block builder trials on a clone; a block that contains a failing
/// transaction is invalid).
pub fn apply(state: &mut State, tx: &Transaction, ctx: &BlockContext) -> Result<(), ExecError> {
    if tx.version != TX_VERSION {
        return Err(ExecError::WrongVersion(tx.version));
    }
    if tx.chain_id != ctx.chain_id {
        return Err(ExecError::WrongChain);
    }
    if !tx.verify_signature() {
        return Err(ExecError::BadSignature);
    }

    let sender_addr = tx.sender_address();
    let sender = state.account(&sender_addr);

    let expected = sender.next_nonce(tx.lane);
    if tx.sequence != expected {
        return Err(ExecError::BadNonce {
            lane: tx.lane,
            expected,
            got: tx.sequence,
        });
    }

    let fee = tx.max_fee;

    match &tx.payload {
        Payload::Transfer { to, amount } => {
            let debit = amount.checked_add(fee).ok_or(ExecError::Overflow)?;
            debit_sender(state, &sender_addr, sender, tx.lane, debit)?;
            credit(state, to, *amount)?; // read-modify-write handles to == sender
        }

        Payload::NameCommit { commitment } => {
            let key = StateKey::name_commit(commitment);
            if state.get_raw(&key.0).is_some() {
                return Err(ExecError::CommitExists);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            state.put_record(
                &key,
                &NameCommit {
                    owner: sender_addr,
                    height: ctx.height,
                },
            );
        }

        Payload::NameReveal { name, nonce } => {
            if !valid_name(name) {
                return Err(ExecError::NameInvalid);
            }
            let commitment = name_commitment(name, nonce, &sender_addr);
            let commit_key = StateKey::name_commit(&commitment);
            if state.get_raw(&commit_key.0).is_none() {
                return Err(ExecError::NameNotCommitted);
            }
            let name_key = StateKey::name(name);
            if state.get_raw(&name_key.0).is_some() {
                return Err(ExecError::NameTaken);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            state.put_record(&name_key, &Name { owner: sender_addr });
            state.remove_raw(&commit_key.0);
        }

        Payload::BourseOpen {
            party_b,
            deposit_a,
            deposit_b,
            salt,
            party_b_sig,
        } => {
            let party_a_addr = sender_addr;
            let party_b_addr = party_b.address();
            if party_b_addr == party_a_addr {
                return Err(ExecError::BourseSelf);
            }
            let terms = bourse_open_terms(
                ctx.chain_id,
                &party_a_addr,
                &party_b_addr,
                *deposit_a,
                *deposit_b,
                salt,
            );
            if !party_b.verify(&terms, party_b_sig) {
                return Err(ExecError::BadCounterpartySignature);
            }
            let id = bourse_id(ctx.chain_id, &party_a_addr, &party_b_addr, salt);
            if state.bourse(&id).is_some() {
                return Err(ExecError::BourseExists);
            }
            let total = deposit_a.checked_add(*deposit_b).ok_or(ExecError::Overflow)?;
            // Pre-check party B's funds before any mutation.
            let b_before = state.account(&party_b_addr);
            if b_before.balance < *deposit_b {
                return Err(ExecError::InsufficientBalance {
                    needed: *deposit_b,
                    have: b_before.balance,
                });
            }
            // Mutate: sender pays fee + deposit_a, party B pays deposit_b.
            let a_debit = deposit_a.checked_add(fee).ok_or(ExecError::Overflow)?;
            debit_sender(state, &party_a_addr, sender, tx.lane, a_debit)?;
            let mut b_acct = state.account(&party_b_addr);
            b_acct.balance -= *deposit_b; // guaranteed by the pre-check
            state.set_account(&party_b_addr, &b_acct);
            state.set_bourse(
                &id,
                &Bourse {
                    party_a: tx.sender.clone(),
                    party_b: party_b.clone(),
                    total,
                    status: BourseStatus::Open,
                },
            );
        }

        Payload::BourseClose { signed_state } => {
            let st = &signed_state.state;
            let bourse = state.bourse(&st.bourse_id).ok_or(ExecError::BourseNotFound)?;
            let addr_a = bourse.party_a.address();
            let addr_b = bourse.party_b.address();
            if sender_addr != addr_a && sender_addr != addr_b {
                return Err(ExecError::NotAParty);
            }
            if !signed_state.verify(&bourse.party_a, &bourse.party_b) {
                return Err(ExecError::BadBourseState);
            }
            if st.balance_a.checked_add(st.balance_b) != Some(bourse.total) {
                return Err(ExecError::BadBourseBalance);
            }
            if !matches!(bourse.status, BourseStatus::Open) {
                return Err(ExecError::BourseAlreadyClosing);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            if st.is_final {
                // Cooperative close: settle immediately.
                settle_bourse(state, &st.bourse_id, &bourse, st, None)?;
            } else {
                // Unilateral close: open the contestation window.
                let mut updated = bourse;
                updated.status = BourseStatus::Closing {
                    state: st.clone(),
                    closer: sender_addr,
                    deadline: ctx.height + CONTEST_WINDOW_BLOCKS,
                    contested: false,
                };
                state.set_bourse(&st.bourse_id, &updated);
            }
        }

        Payload::BourseContest { signed_state } => {
            let st = &signed_state.state;
            let bourse = state.bourse(&st.bourse_id).ok_or(ExecError::BourseNotFound)?;
            if !signed_state.verify(&bourse.party_a, &bourse.party_b) {
                return Err(ExecError::BadBourseState);
            }
            if st.balance_a.checked_add(st.balance_b) != Some(bourse.total) {
                return Err(ExecError::BadBourseBalance);
            }
            let (cur_seq, closer, deadline) = match &bourse.status {
                BourseStatus::Closing {
                    state, closer, deadline, ..
                } => (state.sequence, *closer, *deadline),
                BourseStatus::Open => return Err(ExecError::BourseNotClosing),
            };
            if st.sequence <= cur_seq {
                return Err(ExecError::StaleContest);
            }
            // Anyone (a party or a watchtower) may contest; they pay the fee.
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            let mut updated = bourse;
            updated.status = BourseStatus::Closing {
                state: st.clone(),
                closer,
                deadline,
                contested: true,
            };
            state.set_bourse(&st.bourse_id, &updated);
        }

        Payload::BourseSettle { bourse_id } => {
            let bourse = state.bourse(bourse_id).ok_or(ExecError::BourseNotFound)?;
            let (final_state, closer, deadline, contested) = match &bourse.status {
                BourseStatus::Closing {
                    state,
                    closer,
                    deadline,
                    contested,
                } => (state.clone(), *closer, *deadline, *contested),
                BourseStatus::Open => return Err(ExecError::BourseNotClosing),
            };
            if ctx.height < deadline {
                return Err(ExecError::WindowNotElapsed);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            let penalized = if contested { Some(&closer) } else { None };
            settle_bourse(state, bourse_id, &bourse, &final_state, penalized)?;
        }
    }

    distribute_fee(state, fee, &ctx.proposer)?;
    Ok(())
}

/// Compute the commitment a client should send in `name_commit` for a later reveal.
/// Exposed so wallets and tests use exactly the same binding as [`apply`].
pub fn commitment_for(name: &str, nonce: &[u8; 32], owner: &Address) -> Hash {
    name_commitment(name, nonce, owner)
}
