//! State-transition fraud-proof demo (single process, no networking): a two-thirds-corrupt
//! committee finalizes an *invalid* state root; a light client — which verifies signatures
//! and Merkle proofs but cannot execute — would accept it, yet catches the lie with a
//! compact fraud proof it re-verifies statelessly in milliseconds (Menace A7).
//!
//! Run with: `cargo run -p wolf-node -- fraud-demo`

use wolf_consensus::{
    verify_fraud_proof, Certificate, Chain, CommitmentChain, FraudVerdict, ValidatorSet, Vote,
};
use wolf_crypto::{Hash, Keypair};
use wolf_economics as econ;
use wolf_types::transaction::{Payload, UnsignedTransaction};

const WLF: u128 = econ::UNIT;

fn short_hash(h: &Hash) -> String {
    format!("{}..", &h.to_hex()[..12])
}

fn committee() -> (Vec<Keypair>, Vec<CommitmentChain>, ValidatorSet) {
    let vals: Vec<Keypair> = (0..3)
        .map(|i| Keypair::from_seed(format!("fraud/v{i}").as_bytes()))
        .collect();
    let beacons: Vec<CommitmentChain> = (0..3)
        .map(|i| CommitmentChain::from_seed(format!("fraud/v{i}/beacon").as_bytes(), 64))
        .collect();
    let set = ValidatorSet::from_validators(
        vals.iter()
            .zip(&beacons)
            .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
    );
    (vals, beacons, set)
}

pub fn run() {
    println!("=== Wolf fraud-demo (Cran 1): un client leger attrape un comite corrompu qui finalise un etat invalide (A7) ===");

    let (vals, beacons, set) = committee();
    let alice = Keypair::from_seed(b"fraud/alice");
    let bob = Keypair::from_seed(b"fraud/bob");
    let attacker = Keypair::from_seed(b"fraud/attacker");
    let chain = Chain::new_genesis(set, &[(alice.address(), 1_000 * WLF)]);
    let cid = chain.chain_id();
    println!(
        "chaine a 3 validateurs ; parent state_root (de confiance) {}",
        short_hash(&chain.head().state_root)
    );

    // An honest next block: alice -> bob 100 WLF, fee 1 WLF.
    let tx = UnsignedTransaction::new(
        cid,
        alice.public.clone(),
        0,
        0,
        Payload::Transfer {
            to: bob.address(),
            amount: 100 * WLF,
        },
        WLF,
    )
    .sign(&alice.secret);
    let honest = chain.build_block(&vals[0], &beacons[0], vec![tx]);
    println!("\n-- Bloc honnete (hauteur 1) : alice -> bob 100 WLF --");
    let honest_proof = chain.transition_proof(&honest);
    println!(
        "  state_root honnete {} ; sa transition_proof ({} cles) -> verdict {:?}",
        short_hash(&honest.header.state_root),
        honest_proof.witness.len(),
        verify_fraud_proof(&honest_proof)
    );
    // A full node finalizes the honest block normally.
    let mut good_chain = chain.clone();
    let mut cert = Certificate::new(honest.id());
    for v in &vals {
        cert.add(Vote::sign(honest.id(), v));
    }
    good_chain.commit(honest.clone(), &cert).expect("finalize");
    println!("  un plein noeud le finalise -> hauteur {}", good_chain.height());

    // A corrupt committee signs the same body but a forged state_root: a world where the
    // attacker conjured a million WLF from nothing.
    let mut malicious_state = chain.state().clone();
    malicious_state.credit(&attacker.address(), 1_000_000 * WLF);
    let mut forged = honest.clone();
    forged.header.state_root = malicious_state.root();

    println!("\n-- Comite corrompu (2/3) : finalise un state_root MENSONGER --");
    println!(
        "  state_root revendique {} (l'attaquant s'est credite 1 000 000 WLF depuis rien)",
        short_hash(&forged.header.state_root)
    );
    println!("  un client leger ne verifie que les signatures 2/3 + preuves de Merkle : il ACCEPTERAIT.");

    // A full node holds the state, re-executes, and emits a compact fraud proof.
    let proof = chain
        .prove_invalid_block(&forged)
        .expect("le state_root revendique est faux");
    println!("\n-- Plein noeud : re-execute, detecte, produit une preuve de fraude COMPACTE --");
    println!(
        "  temoin {} cles + multiproof {} hachages de frontiere (quelques Ko, pas l'etat entier)",
        proof.witness.len(),
        proof.multiproof.boundary.len()
    );

    // The light client verifies it with no full state.
    let verdict = verify_fraud_proof(&proof);
    println!("\n-- Client leger : verifie SANS etat, en millisecondes --");
    println!("  re-execute la transition contre le temoin, recalcule la vraie racine -> verdict {verdict:?}");
    assert_eq!(verdict, FraudVerdict::Fraudulent);

    // Robustness: a mangled witness yields Inconclusive, never a wrongful conviction.
    let mut broken = proof.clone();
    let victim = *broken.witness.keys().next().expect("non-empty witness");
    broken.witness.remove(&victim);
    println!("\n-- Robustesse : un temoin ampute ne condamne jamais a tort --");
    println!(
        "  on retire une cle du temoin -> verdict {:?}",
        verify_fraud_proof(&broken)
    );

    println!("\n=== fraud-demo OK: la validite d'etat ne repose plus sur la confiance au comite ===");
}
