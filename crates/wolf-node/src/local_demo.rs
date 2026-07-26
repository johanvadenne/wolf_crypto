//! The M1 local-chain demo (single process, no networking): transfers with fees,
//! two-phase names, a bourse with PayWord, emission and a light-client proof.
//!
//! Run with: `cargo run -p wolf-node` (no arguments).

use wolf_bourse::{settlement_state, PaywordChain, PaywordMeter};
use wolf_consensus::{Certificate, Chain, CommitmentChain, ValidatorSet, Vote};
use wolf_crypto::{Address, Hash, Keypair};
use wolf_economics as econ;
use wolf_state::{exec, smt, BlockContext, StateKey};
use wolf_types::bourse::{bourse_id, bourse_open_terms};
use wolf_types::transaction::{Payload, Transaction, UnsignedTransaction};
use wolf_types::SignedBourseState;

/// Base units in one WLF.
const WLF: u128 = econ::UNIT;

fn short_addr(a: &Address) -> String {
    let s = a.to_bech32();
    format!("{}..", &s[..12.min(s.len())])
}

fn short_hash(h: &Hash) -> String {
    format!("{}..", &h.to_hex()[..12])
}

fn wlf(base_units: u128) -> String {
    econ::format_wlf(base_units)
}

fn describe(tx: &Transaction) -> String {
    match &tx.payload {
        Payload::Transfer { to, amount } => format!(
            "transfer {} (frais {}) -> {} [nonce {}]",
            wlf(*amount),
            wlf(tx.max_fee),
            short_addr(to),
            tx.sequence
        ),
        Payload::NameCommit { .. } => {
            format!("name_commit (frais {}) [nonce {}]", wlf(tx.max_fee), tx.sequence)
        }
        Payload::NameReveal { name, .. } => format!(
            "name_reveal \"{name}\" (frais {}) [nonce {}]",
            wlf(tx.max_fee),
            tx.sequence
        ),
        Payload::BourseOpen {
            deposit_a,
            deposit_b,
            ..
        } => format!(
            "bourse_open (A {} / B {}) [nonce {}]",
            wlf(*deposit_a),
            wlf(*deposit_b),
            tx.sequence
        ),
        Payload::BourseClose { signed_state } => format!(
            "bourse_close seq {} ({}) [nonce {}]",
            signed_state.state.sequence,
            if signed_state.state.is_final {
                "cooperative"
            } else {
                "unilaterale"
            },
            tx.sequence
        ),
        Payload::BourseContest { signed_state } => format!(
            "bourse_contest seq {} [nonce {}]",
            signed_state.state.sequence, tx.sequence
        ),
        Payload::BourseSettle { .. } => format!("bourse_settle [nonce {}]", tx.sequence),
        Payload::SlashEquivocation { .. } => {
            format!("slash_equivocation [nonce {}]", tx.sequence)
        }
        Payload::SetNomadCredit { credit, bond } => format!(
            "set_nomad_credit (plafond {}, caution {}) [nonce {}]",
            wlf(*credit),
            wlf(*bond),
            tx.sequence
        ),
        Payload::RedeemNomadNote { note } => format!(
            "redeem_nomad_note ({} -> {}) [nonce {}]",
            wlf(note.amount),
            short_addr(&note.to),
            tx.sequence
        ),
        Payload::SlashNomadDoublespend { .. } => {
            format!("slash_nomad_doublespend [nonce {}]", tx.sequence)
        }
    }
}

fn transfer(
    from: &Keypair,
    to: &Address,
    amount: u128,
    fee: u128,
    seq: u64,
    chain_id: Hash,
) -> Transaction {
    UnsignedTransaction::new(
        chain_id,
        from.public.clone(),
        0,
        seq,
        Payload::Transfer { to: *to, amount },
        fee,
    )
    .sign(&from.secret)
}

/// Build, vote on, and commit one block; print what happened.
fn run_round(
    chain: &mut Chain,
    proposer: &Keypair,
    beacon: &CommitmentChain,
    validators: &[Keypair],
    label: &str,
    candidates: Vec<Transaction>,
) {
    let height = chain.height() + 1;
    let chain_id = chain.chain_id();
    let submitted = candidates.len();

    println!(
        "\n--- Bloc #{height}: {label} (proposeur {}) ---",
        short_addr(&proposer.address())
    );

    // Dry-run each candidate on a copy of the state to show accept/reject reasons.
    let ctx = BlockContext::new(chain_id, height, proposer.address());
    let mut preview = chain.state().clone();
    for tx in &candidates {
        match preview.apply(tx, &ctx) {
            Ok(()) => println!("  [OK] {}", describe(tx)),
            Err(e) => println!("  [--] {} : {e}", describe(tx)),
        }
    }

    let block = chain.build_block(proposer, beacon, candidates);
    let included = block.transactions.len();

    let mut certificate = Certificate::new(block.id());
    for v in validators {
        certificate.add(Vote::sign(block.id(), v));
    }
    let signed = certificate.signed_weight(chain.validators());
    let total = chain.validators().total_weight();

    chain
        .commit(block, &certificate)
        .expect("valid block with a final certificate");

    let minted = econ::emission_at_height(height);
    println!(
        "  -> finalise: {included}/{submitted} tx, votes {signed}/{total}, emission +{} (total {})",
        wlf(minted),
        wlf(chain.head().emission_counter),
    );
}

fn print_balances(chain: &Chain, users: &[(&str, &Keypair)]) {
    let cells: Vec<String> = users
        .iter()
        .map(|(name, kp)| format!("{name} {}", wlf(chain.state().account(&kp.address()).balance)))
        .collect();
    println!("     soldes: {}", cells.join(",  "));
}

pub fn run() {
    println!("=== Wolf - demo de chaine locale (Cran 1, M1) ===");

    // Three equally-weighted validators (multiplicateur fige a 1 -> poids = caution),
    // each with a beacon commitment chain sealed at genesis (A4).
    let vals: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let beacons: Vec<CommitmentChain> = (0..3)
        .map(|i| CommitmentChain::from_seed(format!("local-demo/beacon/{i}").as_bytes(), 64))
        .collect();
    let validators = ValidatorSet::from_validators(
        vals.iter()
            .zip(&beacons)
            .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
    );
    println!(
        "{} validateurs, poids total {}",
        validators.len(),
        validators.total_weight()
    );

    let alice = Keypair::generate();
    let bob = Keypair::generate();
    let carol = Keypair::generate();
    let users = [("alice", &alice), ("bob", &bob), ("carol", &carol)];

    // Genesis seeds two balances (test-only; le reseau reel est zero-premine et se
    // remplit par l'emission puis les transferts).
    let mut chain = Chain::new_genesis(
        validators,
        &[(alice.address(), 1_000 * WLF), (bob.address(), 500 * WLF)],
    );
    let cid = chain.chain_id();
    println!("chain_id           {}", short_hash(&cid));
    println!("genesis state_root {}", short_hash(&chain.head().state_root));
    for (name, kp) in &users {
        println!("  {name:6} {}", short_addr(&kp.address()));
    }
    print_balances(&chain, &users);

    // Round 1 — two transfers, the first paying a 2 WLF fee.
    run_round(
        &mut chain,
        &vals[0],
        &beacons[0],
        &vals,
        "transferts",
        vec![
            transfer(&alice, &bob.address(), 200 * WLF, 2 * WLF, 0, cid),
            transfer(&bob, &carol.address(), 100 * WLF, 0, 0, cid),
        ],
    );
    print_balances(&chain, &users);

    // Round 2 — name commit + a transfer + an overspend that must be dropped.
    let name = "alice-wolf";
    let name_nonce = [42u8; 32];
    let commitment = exec::commitment_for(name, &name_nonce, &alice.address());
    run_round(
        &mut chain,
        &vals[1],
        &beacons[1],
        &vals,
        "name_commit + transfert + tx invalide",
        vec![
            UnsignedTransaction::new(
                cid,
                alice.public.clone(),
                0,
                1,
                Payload::NameCommit { commitment },
                0,
            )
            .sign(&alice.secret),
            transfer(&alice, &carol.address(), 50 * WLF, WLF, 2, cid),
            // carol only holds 100 WLF -> rejected as insufficient balance.
            transfer(&carol, &alice.address(), 999 * WLF, 0, 0, cid),
        ],
    );
    print_balances(&chain, &users);

    // Round 3 — reveal the name.
    run_round(
        &mut chain,
        &vals[2],
        &beacons[2],
        &vals,
        "name_reveal",
        vec![UnsignedTransaction::new(
            cid,
            alice.public.clone(),
            0,
            3,
            Payload::NameReveal {
                name: name.to_string(),
                nonce: name_nonce,
            },
            0,
        )
        .sign(&alice.secret)],
    );

    // Round 4 — bob opens a bourse with carol (the "gateway" he will stream payments to).
    let salt = [9u8; 32];
    let (dep_a, dep_b) = (40 * WLF, 10 * WLF);
    let terms = bourse_open_terms(cid, &bob.address(), &carol.address(), dep_a, dep_b, &salt);
    let open_tx = UnsignedTransaction::new(
        cid,
        bob.public.clone(),
        0,
        1,
        Payload::BourseOpen {
            party_b: carol.public.clone(),
            deposit_a: dep_a,
            deposit_b: dep_b,
            salt,
            party_b_sig: carol.sign(&terms),
        },
        0,
    )
    .sign(&bob.secret);
    run_round(&mut chain, &vals[0], &beacons[0], &vals, "bourse_open bob<->carol", vec![open_tx]);
    let id = bourse_id(cid, &bob.address(), &carol.address(), &salt);
    println!(
        "     bourse {} ouverte, total verrouille {}",
        short_hash(&id),
        wlf(chain.state().bourse(&id).unwrap().total)
    );
    print_balances(&chain, &users);

    // Off-chain: bob streams micro-payments to carol via PayWord (R2) — one 32-byte
    // hash reveal per tranche instead of a 2 420-byte signature.
    println!("\n--- Hors chaine: flux PayWord bob -> carol (tranche 0.05 WLF) ---");
    let tranche = 5 * WLF / 100;
    let payword = PaywordChain::new(100, tranche, b"bob-session-seed");
    let mut meter = PaywordMeter::new(payword.root(), tranche);
    println!("  racine committee {}", short_hash(&payword.root()));
    for k in [10usize, 25, 60] {
        let amount = meter.accept(payword.token(k), k).expect("token valide");
        println!(
            "  jeton #{k:<3} revele ({} octets) -> cumul du {}",
            Hash::LEN,
            wlf(amount)
        );
    }

    // Round 5 — cooperative close: both co-sign the final state, settled immediately.
    let final_state = settlement_state(id, dep_a, dep_b, meter.amount(), 61, true);
    let signed = SignedBourseState::co_sign(final_state, &bob.secret, &carol.secret);
    let close_tx = UnsignedTransaction::new(
        cid,
        bob.public.clone(),
        0,
        2,
        Payload::BourseClose {
            signed_state: signed,
        },
        0,
    )
    .sign(&bob.secret);
    run_round(&mut chain, &vals[1], &beacons[1], &vals, "bourse_close cooperative", vec![close_tx]);
    println!(
        "     bourse reglee et effacee de l'etat : {}",
        chain.state().bourse(&id).is_none()
    );

    // Final state.
    println!("\n=== Etat final (hauteur {}) ===", chain.height());
    print_balances(&chain, &users);
    match chain.state().name_owner(name) {
        Some(owner) => println!("     nom \"{name}\" -> {}", short_addr(&owner)),
        None => println!("     nom \"{name}\" non enregistre"),
    }

    // Where the minted and burned WLF went.
    println!("\n=== Comptes systeme ===");
    println!(
        "  tresorerie     {}",
        wlf(chain.state().account(&econ::treasury_address()).balance)
    );
    println!(
        "  amorcage       {}",
        wlf(chain.state().account(&econ::bootstrap_address()).balance)
    );
    println!(
        "  cagnotte ctx   {}",
        wlf(chain.state().account(&econ::context_pot_address()).balance)
    );
    println!("  emission totale {}", wlf(chain.head().emission_counter));
    println!("=== Validateurs : caution auto-constituee (emission) + liquide (frais) ===");
    for (i, v) in vals.iter().enumerate() {
        let record = chain.state().validator(&v.address());
        let liquid = chain.state().account(&v.address()).balance;
        println!(
            "  v{i} {} : caution {}, liquide {}",
            short_addr(&v.address()),
            wlf(record.caution),
            wlf(liquid)
        );
    }
    println!(
        "  budget de securite (1/3 des cautions) : {}",
        wlf(chain.security_budget())
    );
    println!(
        "  exposition de pont max a maturite (A1, 1/3 caution) : {} ; aujourd'hui (rampe D6 ~30j) : {}",
        wlf(econ::max_bridge_exposure(chain.total_caution())),
        wlf(chain.max_bridge_exposure())
    );

    // Light-client proof: prove alice's account against the committed state_root.
    let key = StateKey::account(&alice.address());
    let proof = chain.state().prove(&key);
    let verified = smt::verify(chain.state().root(), &key.0, &proof);
    println!("\n=== Preuve client leger (compte alice) ===");
    println!(
        "     {} siblings non-defaut, verifiee contre state_root {} : {}",
        proof.siblings.len(),
        short_hash(&chain.state().root()),
        verified
    );
    assert!(verified, "la preuve client leger doit se verifier");
}
