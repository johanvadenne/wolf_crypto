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
use std::collections::BTreeSet;

use wolf_crypto::{Address, Hash};
use wolf_economics::{context_pot_address, FeeSplit, CONTEST_WINDOW_BLOCKS, RECOVERY_WINDOW_BLOCKS};
use wolf_types::bourse::{bourse_id, bourse_open_terms, BourseState};
use wolf_types::transaction::{Payload, Transaction, TX_VERSION};

use crate::records::{Account, Bourse, BourseStatus, Identity, Name, NameCommit, Recovery, StateKey};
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
    /// A slash denunciation whose two headers do not prove equivocation (A2).
    NotEquivocation,
    /// A nomad note with a bad signature or the wrong chain id.
    NomadNoteInvalid,
    /// A nomad note used lane 0 (reserved for the online lane).
    NomadLaneInvalid,
    /// Redeeming this note would exceed the signer's declared nomad credit.
    NomadCeilingExceeded,
    /// A denunciation whose two notes do not prove a nomad double-spend.
    NotDoublespend,
    // ---- identity & social recovery (Concept §2, G4) ----
    /// An identity already exists for this address.
    IdentityExists,
    /// No identity record for the given id.
    IdentityNotFound,
    /// Threshold is zero, or larger than the number of guardians.
    BadThreshold,
    /// The authorizing key is not the identity's current controller.
    NotController,
    /// Fewer than `threshold` distinct guardians validly authorized the recovery.
    InsufficientGuardians,
    /// A recovery is already pending for this identity.
    RecoveryPending,
    /// No recovery is pending for this identity.
    NoRecovery,
    /// Finalize attempted before the recovery contestation window elapsed.
    RecoveryWindowOpen,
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
            ExecError::NotEquivocation => f.write_str("headers do not prove equivocation"),
            ExecError::NomadNoteInvalid => f.write_str("invalid nomad note (signature or chain)"),
            ExecError::NomadLaneInvalid => f.write_str("nomad note on the reserved online lane 0"),
            ExecError::NomadCeilingExceeded => f.write_str("exceeds the declared nomad credit"),
            ExecError::NotDoublespend => f.write_str("notes do not prove a nomad double-spend"),
            ExecError::IdentityExists => f.write_str("identity already exists"),
            ExecError::IdentityNotFound => f.write_str("identity not found"),
            ExecError::BadThreshold => f.write_str("invalid recovery threshold"),
            ExecError::NotController => f.write_str("signer is not the identity controller"),
            ExecError::InsufficientGuardians => f.write_str("not enough guardian approvals"),
            ExecError::RecoveryPending => f.write_str("a recovery is already pending"),
            ExecError::NoRecovery => f.write_str("no recovery is pending"),
            ExecError::RecoveryWindowOpen => f.write_str("recovery contestation window not elapsed"),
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

        Payload::SlashEquivocation {
            culprit,
            header_a,
            header_b,
        } => {
            // The denunciation must genuinely prove equivocation on this chain (A2).
            if !wolf_types::proves_equivocation(culprit, header_a, header_b, ctx.chain_id) {
                return Err(ExecError::NotEquivocation);
            }
            // The reporter (sender) pays the fee like any transaction.
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            // Seize the culprit's whole caution: half to the reporter as a bounty, half
            // burned (Émission §6: la punition enrichit la vigilance et raréfie la monnaie).
            let culprit_addr = culprit.address();
            let mut culprit_record = state.validator(&culprit_addr);
            let seized = culprit_record.caution;
            if seized > 0 {
                culprit_record.caution = 0;
                state.set_validator(&culprit_addr, &culprit_record);
                credit(state, &sender_addr, seized / 2)?;
                // seized - seized / 2 is destroyed (credited to no one).
            }
        }

        Payload::SetNomadCredit { credit, bond } => {
            // The account declares its offline ceiling and (optionally) locks a bond.
            let mut acct = sender;
            let bond_increase = bond.saturating_sub(acct.nomad_bond);
            let total_out = fee.checked_add(bond_increase).ok_or(ExecError::Overflow)?;
            if acct.balance < total_out {
                return Err(ExecError::InsufficientBalance {
                    needed: total_out,
                    have: acct.balance,
                });
            }
            let bond_refund = acct.nomad_bond.saturating_sub(*bond);
            acct.balance = acct.balance - total_out + bond_refund;
            acct.nomad_bond = *bond;
            acct.nomad_credit = *credit;
            acct.nomad_spent = 0; // fresh offline budget
            acct.bump_nonce(tx.lane);
            state.set_account(&sender_addr, &acct);
        }

        Payload::RedeemNomadNote { note } => {
            if note.chain_id != ctx.chain_id || !note.verify() {
                return Err(ExecError::NomadNoteInvalid);
            }
            if note.lane == 0 {
                return Err(ExecError::NomadLaneInvalid);
            }
            let payer_addr = note.from_address();
            let payer = state.account(&payer_addr);
            // Deterministic first-wins: the note's sequence must be the next on its lane;
            // a replayed or superseded note fails here (a *different* one is a double-spend).
            let expected = payer.next_nonce(note.lane);
            if note.sequence != expected {
                return Err(ExecError::BadNonce {
                    lane: note.lane,
                    expected,
                    got: note.sequence,
                });
            }
            // The public ceiling caps total offline spend.
            let new_spent = payer
                .nomad_spent
                .checked_add(note.amount)
                .ok_or(ExecError::Overflow)?;
            if new_spent > payer.nomad_credit {
                return Err(ExecError::NomadCeilingExceeded);
            }
            if payer.balance < note.amount {
                return Err(ExecError::InsufficientBalance {
                    needed: note.amount,
                    have: payer.balance,
                });
            }
            // The redeemer (tx sender) pays the fee. Re-read the payer afterwards so the
            // degenerate sender == payer case stays consistent.
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            let mut payer = state.account(&payer_addr);
            payer.balance = payer
                .balance
                .checked_sub(note.amount)
                .ok_or(ExecError::InsufficientBalance {
                    needed: note.amount,
                    have: payer.balance,
                })?;
            payer.nomad_spent = payer.nomad_spent.saturating_add(note.amount);
            payer.bump_nonce(note.lane);
            state.set_account(&payer_addr, &payer);
            credit(state, &note.to, note.amount)?;
        }

        Payload::SlashNomadDoublespend { note_a, note_b } => {
            if !wolf_types::proves_nomad_doublespend(note_a, note_b, ctx.chain_id) {
                return Err(ExecError::NotDoublespend);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            // Seize the signer's nomad bond: half to the reporter, half burned (R2).
            let culprit_addr = note_a.from_address();
            let mut culprit = state.account(&culprit_addr);
            let seized = culprit.nomad_bond;
            if seized > 0 {
                culprit.nomad_bond = 0;
                state.set_account(&culprit_addr, &culprit);
                credit(state, &sender_addr, seized / 2)?;
                // seized - seized / 2 is destroyed.
            }
        }

        Payload::RegisterIdentity { guardians, threshold } => {
            let id = sender_addr;
            if state.identity(&id).is_some() {
                return Err(ExecError::IdentityExists);
            }
            // The threshold must be reachable; 0 is allowed only with no guardians.
            let bad = if guardians.is_empty() {
                *threshold != 0
            } else {
                *threshold == 0 || *threshold as usize > guardians.len()
            };
            if bad {
                return Err(ExecError::BadThreshold);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            state.set_identity(
                &id,
                &Identity {
                    current_key: id,
                    devices: vec![id],
                    guardians: guardians.clone(),
                    threshold: *threshold,
                    recovery: None,
                },
            );
        }

        Payload::AddDevice {
            id,
            device,
            controller,
            sig,
        } => {
            let mut identity = state.identity(id).ok_or(ExecError::IdentityNotFound)?;
            if controller.address() != identity.current_key {
                return Err(ExecError::NotController);
            }
            let msg = wolf_types::add_device_bytes(ctx.chain_id, id, device);
            if !controller.verify(&msg, sig) {
                return Err(ExecError::BadSignature);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            if !identity.devices.contains(device) {
                identity.devices.push(*device);
                state.set_identity(id, &identity);
            }
        }

        Payload::InitiateRecovery {
            id,
            new_key,
            guardian_sigs,
        } => {
            let mut identity = state.identity(id).ok_or(ExecError::IdentityNotFound)?;
            if identity.recovery.is_some() {
                return Err(ExecError::RecoveryPending);
            }
            // Count distinct guardians whose signature over the rotation verifies.
            let msg = wolf_types::recovery_init_bytes(ctx.chain_id, id, new_key);
            let mut approvers: BTreeSet<Address> = BTreeSet::new();
            for (pk, sig) in guardian_sigs.iter() {
                let addr = pk.address();
                if identity.guardians.contains(&addr) && pk.verify(&msg, sig) {
                    approvers.insert(addr);
                }
            }
            if (approvers.len() as u32) < identity.threshold {
                return Err(ExecError::InsufficientGuardians);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            identity.recovery = Some(Recovery {
                new_key: *new_key,
                deadline: ctx.height + RECOVERY_WINDOW_BLOCKS,
            });
            state.set_identity(id, &identity);
        }

        Payload::CancelRecovery {
            id,
            controller,
            sig,
        } => {
            let mut identity = state.identity(id).ok_or(ExecError::IdentityNotFound)?;
            if identity.recovery.is_none() {
                return Err(ExecError::NoRecovery);
            }
            if controller.address() != identity.current_key {
                return Err(ExecError::NotController);
            }
            let msg = wolf_types::recovery_cancel_bytes(ctx.chain_id, id);
            if !controller.verify(&msg, sig) {
                return Err(ExecError::BadSignature);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            identity.recovery = None;
            state.set_identity(id, &identity);
        }

        Payload::FinalizeRecovery { id } => {
            let mut identity = state.identity(id).ok_or(ExecError::IdentityNotFound)?;
            let recovery = identity.recovery.clone().ok_or(ExecError::NoRecovery)?;
            if ctx.height < recovery.deadline {
                return Err(ExecError::RecoveryWindowOpen);
            }
            debit_sender(state, &sender_addr, sender, tx.lane, fee)?;
            identity.current_key = recovery.new_key;
            if !identity.devices.contains(&recovery.new_key) {
                identity.devices.push(recovery.new_key);
            }
            identity.recovery = None;
            state.set_identity(id, &identity);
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
