//! The archive-desserte demo (single process, no networking): archive a stretch of
//! finalized history, answer a timed challenge with an inclusion proof, collect a
//! mystery-shopper receipt, and watch the speed of light expose a diversity fraud.
//!
//! Run with: `cargo run -p wolf-node -- archive-demo`

use wolf_archive::{
    challenge_index,
    geo::{self, GeoPoint},
    verify_chunk, Archive, Receipt, DEFAULT_CHUNK_SIZE,
};
use wolf_consensus::{Certificate, Chain, CommitmentChain, ValidatorSet, Vote};
use wolf_crypto::{Hash, Keypair};
use wolf_economics as econ;
use wolf_types::transaction::{Payload, UnsignedTransaction};
use wolf_types::Block;

const WLF: u128 = econ::UNIT;
/// Fixed per-hop processing overhead used to model measured RTTs in the demo.
const OVERHEAD_MS: f64 = 5.0;

fn short_hash(h: &Hash) -> String {
    format!("{}..", &h.to_hex()[..12])
}

fn paris() -> GeoPoint {
    GeoPoint::new(48.85, 2.35)
}
fn new_york() -> GeoPoint {
    GeoPoint::new(40.71, -74.01)
}
fn tokyo() -> GeoPoint {
    GeoPoint::new(35.68, 139.69)
}
fn sydney() -> GeoPoint {
    GeoPoint::new(-33.87, 151.21)
}

/// Build and finalize a short chain, returning its finalized blocks.
fn finalized_history() -> Vec<Block> {
    let vals: Vec<Keypair> = (0..3)
        .map(|i| Keypair::from_seed(format!("arch/v{i}").as_bytes()))
        .collect();
    let beacons: Vec<CommitmentChain> = (0..3)
        .map(|i| CommitmentChain::from_seed(format!("arch/v{i}/beacon").as_bytes(), 64))
        .collect();
    let set = ValidatorSet::from_validators(
        vals.iter()
            .zip(&beacons)
            .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
    );
    let alice = Keypair::from_seed(b"arch/alice");
    let bob = Keypair::from_seed(b"arch/bob");
    let mut chain = Chain::new_genesis(
        set,
        &[(alice.address(), 1_000 * WLF), (bob.address(), 1_000 * WLF)],
    );
    let cid = chain.chain_id();

    let mut blocks = Vec::new();
    for h in 0..8u64 {
        let tx = UnsignedTransaction::new(
            cid,
            alice.public.clone(),
            0,
            h,
            Payload::Transfer {
                to: bob.address(),
                amount: 10 * WLF,
            },
            0,
        )
        .sign(&alice.secret);
        let slot = (h as usize) % vals.len();
        let block = chain.build_block(&vals[slot], &beacons[slot], vec![tx]);
        let mut cert = Certificate::new(block.id());
        for v in &vals {
            cert.add(Vote::sign(block.id(), v));
        }
        blocks.push(block.clone());
        chain.commit(block, &cert).expect("finalize");
    }
    blocks
}

pub fn run() {
    println!("=== Wolf archive-demo (Cran 1): l'archive-desserte de l'histoire publique ===");

    // 1. Some real finalized history to archive.
    let blocks = finalized_history();
    let head = blocks.last().expect("blocks").header.clone();
    println!(
        "chaine locale: {} blocs finalises (hauteur {})",
        blocks.len(),
        head.height
    );

    // 2. Archive it: chunk + commit to a Merkle root.
    let archive = Archive::from_blocks(&blocks);
    println!("\n-- Archivage --");
    println!(
        "  {} blocs -> {} octets -> {} tranches de {} o, racine {}",
        blocks.len(),
        archive.byte_len(),
        archive.chunk_count(),
        DEFAULT_CHUNK_SIZE,
        short_hash(&archive.root())
    );

    // 3. A timed challenge: the ledger's own randomness picks which chunk to demand.
    let idx = challenge_index(head.randomness, archive.chunk_count());
    println!("\n-- Defi chronometre (l'alea du registre choisit la tranche) --");
    println!(
        "  alea {} -> tranche #{idx} exigee",
        short_hash(&head.randomness)
    );
    let (chunk, proof) = archive.serve(idx).expect("serve");
    let served_ok = verify_chunk(archive.root(), &chunk, &proof);
    println!(
        "  l'archiveur sert #{idx} ({} o, preuve {} siblings) -> valide contre la racine: {served_ok}",
        chunk.len(),
        proof.siblings.len()
    );

    // 4. A bonded mystery shopper downloads it, verifies, and signs a receipt.
    let shopper = Keypair::from_seed(b"arch/shopper");
    let shopper_pos = new_york();
    let archiver_pos = paris();
    let measured_rtt = geo::probe_rtt_ms(&archiver_pos, &shopper_pos, OVERHEAD_MS);
    let receipt = Receipt::issue(&shopper, archive.root(), idx as u64, &chunk, shopper_pos, measured_rtt);
    println!("\n-- Client mystere (auditeur cautionne, tire au sort) --");
    println!(
        "  telecharge la tranche, la verifie, signe un recu (RTT mesure {:.1} ms) -> recu valide: {}",
        receipt.rtt_ms(),
        receipt.verify()
    );

    // 5. Diversity measured in milliseconds, not identities (parade C7).
    let auditors = [paris(), new_york(), tokyo(), sydney()];
    println!("\n-- Diversite geographique = millisecondes, pas identites (C7) --");
    let honest = [
        geo::fingerprint(&paris(), &auditors, OVERHEAD_MS),
        geo::fingerprint(&new_york(), &auditors, OVERHEAD_MS),
        geo::fingerprint(&tokyo(), &auditors, OVERHEAD_MS),
    ];
    println!(
        "  3 archiveurs honnetes (Paris, New York, Tokyo) -> origines distinctes: {}",
        geo::count_distinct_origins(&honest, 2.0)
    );
    let sybil = [
        geo::fingerprint(&paris(), &auditors, OVERHEAD_MS),
        geo::fingerprint(&paris(), &auditors, OVERHEAD_MS),
        geo::fingerprint(&paris(), &auditors, OVERHEAD_MS),
    ];
    println!(
        "  1 machine (Paris) sous 3 contrats -> origines distinctes: {} => une seule prime",
        geo::count_distinct_origins(&sybil, 2.0)
    );

    // 6. The light floor unmasks a location lie, and triangulation finds the truth.
    println!("\n-- Le plancher lumiere demasque le mensonge de localisation --");
    let measured = geo::fingerprint(&paris(), &auditors, OVERHEAD_MS);
    let claims_tokyo = geo::claim_is_plausible(&tokyo(), &auditors, &measured, 2.0);
    println!(
        "  un archiveur reellement a Paris pretend servir depuis Tokyo -> plausible: {claims_tokyo}"
    );
    let est = geo::triangulate(&auditors, &measured, OVERHEAD_MS);
    println!(
        "  triangulation par les RTT: origine reelle estimee a ({:.1}, {:.1}) -- a {:.0} km de Paris",
        est.lat,
        est.lon,
        est.distance_km(&paris())
    );

    println!("\n=== archive-demo OK: on paie la desserte verifiee, la lumiere arbitre la diversite ===");
}
