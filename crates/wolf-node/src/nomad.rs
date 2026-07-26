//! The "solde nomade" demo (single process, no networking): a village keeps paying while
//! cut off from the validators — offline cheques bounded by a publicly-declared ceiling —
//! then reconciles on reconnection. A double-spender denounces itself (Concept §5, R2).
//!
//! Run with: `cargo run -p wolf-node -- nomad-demo`

use wolf_consensus::{Certificate, Chain, CommitmentChain, ValidatorSet, Vote};
use wolf_crypto::{Address, Hash, Keypair};
use wolf_economics as econ;
use wolf_types::transaction::{Payload, Transaction, UnsignedTransaction};
use wolf_types::{NomadNote, UnsignedNomadNote};

const WLF: u128 = econ::UNIT;

fn wlf(x: u128) -> String {
    econ::format_wlf(x)
}

/// A tiny local chain of three validators, committing blocks round-robin.
struct Village {
    chain: Chain,
    vals: Vec<Keypair>,
    beacons: Vec<CommitmentChain>,
    slot: usize,
}

impl Village {
    fn new(seed_balances: &[(Address, u128)]) -> Self {
        let vals: Vec<Keypair> = (0..3)
            .map(|i| Keypair::from_seed(format!("nomad/v{i}").as_bytes()))
            .collect();
        let beacons: Vec<CommitmentChain> = (0..3)
            .map(|i| CommitmentChain::from_seed(format!("nomad/b{i}").as_bytes(), 64))
            .collect();
        let set = ValidatorSet::from_validators(
            vals.iter()
                .zip(&beacons)
                .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
        );
        Village {
            chain: Chain::new_genesis(set, seed_balances),
            vals,
            beacons,
            slot: 0,
        }
    }

    fn commit(&mut self, txs: Vec<Transaction>) {
        let p = self.slot % self.vals.len();
        self.slot += 1;
        let block = self.chain.build_block(&self.vals[p], &self.beacons[p], txs);
        let mut cert = Certificate::new(block.id());
        for v in &self.vals {
            cert.add(Vote::sign(block.id(), v));
        }
        self.chain.commit(block, &cert).expect("finalize");
    }

    fn balance(&self, who: &Keypair) -> u128 {
        self.chain.state().account(&who.address()).balance
    }
}

fn redeem(cid: Hash, submitter: &Keypair, seq: u64, note: NomadNote) -> Transaction {
    UnsignedTransaction::new(
        cid,
        submitter.public.clone(),
        0,
        seq,
        Payload::RedeemNomadNote {
            note: Box::new(note),
        },
        0,
    )
    .sign(&submitter.secret)
}

pub fn run() {
    println!("=== Wolf nomad-demo (Cran 1): le village coupe du monde paie hors-ligne, puis reconcilie (solde nomade) ===");

    let alice = Keypair::from_seed(b"nomad/alice");
    let baker = Keypair::from_seed(b"nomad/baker");
    let grocer = Keypair::from_seed(b"nomad/grocer");
    let mut v = Village::new(&[(alice.address(), 100 * WLF)]);
    let cid = v.chain.chain_id();

    // 1. Online: alice declares her offline ceiling and locks a margin.
    let set = UnsignedTransaction::new(
        cid,
        alice.public.clone(),
        0,
        0,
        Payload::SetNomadCredit {
            credit: 50 * WLF,
            bond: 20 * WLF,
        },
        0,
    )
    .sign(&alice.secret);
    v.commit(vec![set]);
    let a = v.chain.state().account(&alice.address());
    println!("\n-- En ligne : alice declare son credit nomade --");
    println!(
        "  plafond hors-ligne {} (connu de tous), caution {} verrouillee, solde liquide {}",
        wlf(a.nomad_credit),
        wlf(a.nomad_bond),
        wlf(a.balance)
    );
    println!(
        "  => la boulangere sait qu'au pire elle risque {} en acceptant un paiement hors-ligne",
        wlf(a.nomad_credit)
    );

    // 2. Cut off: alice pays offline — just signatures, accepted within the public ceiling.
    println!("\n-- COUPURE : alice paie hors-ligne (aucun validateur joignable) --");
    let n1 = UnsignedNomadNote::new(cid, alice.public.clone(), 1, 0, baker.address(), 4 * WLF)
        .sign(&alice.secret);
    let n2 = UnsignedNomadNote::new(cid, alice.public.clone(), 1, 1, grocer.address(), 8 * WLF)
        .sign(&alice.secret);
    println!("  cafe    : note (lane 1, seq 0) -> boulangere {}", wlf(4 * WLF));
    println!("  courses : note (lane 1, seq 1) -> epicier    {}", wlf(8 * WLF));
    println!("  (acceptes les yeux fermes : le total reste sous le plafond public)");

    // 3. Reconnection: the notes redeem on-chain in deterministic sequence order.
    println!("\n-- RECONNEXION : les notes sont redeemees on-chain --");
    v.commit(vec![
        redeem(cid, &baker, 0, n1),
        redeem(cid, &grocer, 0, n2),
    ]);
    let a = v.chain.state().account(&alice.address());
    println!(
        "  soldes: alice {}, boulangere {}, epicier {} (nomad depense {})",
        wlf(v.balance(&alice)),
        wlf(v.balance(&baker)),
        wlf(v.balance(&grocer)),
        wlf(a.nomad_spent)
    );

    // 4. Fraud: alice spends the same credit twice in two partitions — self-denouncing.
    println!("\n-- FRAUDE : alice depense DEUX FOIS le meme credit (deux coupures) --");
    let honest = UnsignedNomadNote::new(cid, alice.public.clone(), 1, 2, baker.address(), 5 * WLF)
        .sign(&alice.secret);
    let evil = UnsignedNomadNote::new(cid, alice.public.clone(), 1, 2, grocer.address(), 5 * WLF)
        .sign(&alice.secret);
    // The baker's note redeems first; the grocer's conflicting one cannot (sequence spent).
    v.commit(vec![redeem(cid, &baker, 1, honest.clone())]);
    println!("  note (lane 1, seq 2) -> boulangere redeemee ; la note conflictuelle -> epicier ne peut plus l'etre");

    // The cheated grocer denounces the double-spend with the two conflicting notes.
    let slash = UnsignedTransaction::new(
        cid,
        grocer.public.clone(),
        0,
        1,
        Payload::SlashNomadDoublespend {
            note_a: Box::new(honest),
            note_b: Box::new(evil),
        },
        0,
    )
    .sign(&grocer.secret);
    v.commit(vec![slash]);
    let a = v.chain.state().account(&alice.address());
    println!(
        "  l'epicier denonce -> caution nomade d'alice SAISIE (moitie a l'epicier, moitie au feu) ; caution restante {}",
        wlf(a.nomad_bond)
    );
    println!(
        "  soldes finaux: alice {}, boulangere {}, epicier {} (indemnise)",
        wlf(v.balance(&alice)),
        wlf(v.balance(&baker)),
        wlf(v.balance(&grocer))
    );

    println!("\n=== nomad-demo OK: un cheque a plafond public ; et le cheque sans provision s'auto-denonce ===");
}
