//! The M2 networked demo: N validator processes on localhost, one TCP link per pair,
//! finalizing the same chain through real message exchange — and surviving a crash.
//!
//! Consensus rules (BFT, fault-tolerant happy path):
//! - **4 validators** (n = 3f+1): the strict >2/3 threshold is 3 votes of 4, so the
//!   chain tolerates one silent node.
//! - **Safety** — one vote per height per validator, first valid block seen: two
//!   conflicting blocks would need 3 votes each, impossible among 4 voters (quorum
//!   intersection). A block reaching finality without our vote is committed from the
//!   observed certificate.
//! - **Liveness** — a local view timeout: if nothing finalizes within [`VIEW_TIMEOUT`],
//!   the proposer role rotates (`proposer_for(height, view+1)`) and the backup proposes.
//!
//! Honest limits: view changes are timer-local (no view-change votes), so a *slow but
//! alive* proposer racing its backup can split votes and stall a height (the watchdog
//! then aborts) — full PBFT/HotStuff phases are a later milestone. A dead-before-
//! proposing node, the case demonstrated by `--kill`, is handled cleanly.
//!
//! Genesis is derived from fixed seeds so every process computes the same chain id
//! without any exchange — demo only; a real network ships a genesis file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::time::Instant;

use wolf_consensus::{
    verify_fraud_proof, Certificate, Chain, CommitmentChain, ConsensusError, FraudProof,
    FraudVerdict, ValidatorSet, Vote,
};
use wolf_crypto::{Address, Hash, KemKeypair, Keypair, SecretKey};
use wolf_economics as econ;
use wolf_msg::Envelope;
use wolf_net::{Hub, NetMessage};
use wolf_types::codec::{Decode, Encode, Reader};
use wolf_types::transaction::{Payload, Transaction, UnsignedTransaction};
use wolf_types::{Block, UnsignedHeader};

const WLF: u128 = econ::UNIT;
const N: usize = 4;
const BASE_PORT: u16 = 42101;
/// A height with no progress for this long triggers a view change (backup proposer).
const VIEW_TIMEOUT: Duration = Duration::from_secs(3);
/// Give up after this many view changes at one height (split we cannot resolve).
const MAX_VIEWS: u64 = 8;

fn short_addr(a: &Address) -> String {
    let s = a.to_bech32();
    format!("{}..", &s[..12.min(s.len())])
}

fn short_hash(h: &Hash) -> String {
    format!("{}..", &h.to_hex()[..12])
}

fn wlf(v: u128) -> String {
    econ::format_wlf(v)
}

/// The genesis every process rebuilds identically: N seeded validators, N seeded
/// users funded 1 000 WLF each.
fn demo_setup() -> (Vec<Keypair>, Vec<CommitmentChain>, Vec<Keypair>, Chain) {
    let vals: Vec<Keypair> = (0..N)
        .map(|i| Keypair::from_seed(format!("wolf-net-demo/validator/{i}").as_bytes()))
        .collect();
    // Each validator's beacon commitment chain, derived (deterministically for the demo)
    // from a secret seed. Every process rebuilds the same set of commitments (A4).
    let beacons: Vec<CommitmentChain> = (0..N)
        .map(|i| {
            CommitmentChain::from_seed(
                format!("wolf-net-demo/validator/{i}/beacon").as_bytes(),
                wolf_consensus::beacon::CHAIN_LENGTH,
            )
        })
        .collect();
    let users: Vec<Keypair> = (0..N)
        .map(|i| Keypair::from_seed(format!("wolf-net-demo/user/{i}").as_bytes()))
        .collect();
    let set = ValidatorSet::from_validators(
        vals.iter()
            .zip(&beacons)
            .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
    );
    let seeds: Vec<(Address, u128)> = users.iter().map(|u| (u.address(), 1_000 * WLF)).collect();
    let chain = Chain::new_genesis(set, &seeds);
    (vals, beacons, users, chain)
}

/// One networked validator: its keys, chain copy, mesh link and consensus scratchpads.
struct Node {
    tag: String,
    me: Keypair,
    /// This validator's beacon commitment chain — reveals one link per block proposed.
    beacon: CommitmentChain,
    users: Vec<Keypair>,
    chain: Chain,
    hub: Hub,
    /// The block we voted for at the current height, with its growing certificate.
    pending: Option<(Block, Certificate)>,
    /// The id we voted for at the current height (BFT safety: one vote per height).
    voted: Option<Hash>,
    /// Other *valid* blocks seen for the current height (kept for certificate-observed
    /// commits when finality forms around a block we did not vote for).
    alt: HashMap<Hash, Block>,
    /// Proposals that arrived for heights we have not reached yet.
    early: BTreeMap<u64, Block>,
    /// Votes that arrived before their block did, keyed by block id.
    vote_buf: HashMap<Hash, Vec<Vote>>,
    /// Current view at the current height (0 = the scheduled proposer's turn).
    view: u64,
    /// Whether we already proposed at the current height/view.
    proposed: bool,
    /// Pending transactions received from the network, in arrival order, deduplicated
    /// by id. Proposers drain from here; commits prune what got included.
    mempool: Vec<(Hash, Transaction)>,
    /// Every block we finalized, with its certificate — served to catching-up peers.
    ledger: Vec<(Block, Certificate)>,
    /// Append-only on-disk ledger, when `--persist` is set: each finalized block and its
    /// certificate are flushed here, so the node resumes from disk after a full restart.
    persist: Option<std::fs::File>,
    /// True while we are behind and replaying blocks from peers; suppresses proposing.
    syncing: bool,
    /// Ids of sealed envelopes we have already relayed (gossip dedup). A validator is a
    /// blind relay: it carries and re-broadcasts messages it can never read.
    seen_envelopes: HashSet<Hash>,
    /// Count of distinct sealed envelopes relayed (for the demo summary).
    relayed: u64,
    /// Byzantine (demo only): if set, forge a lying `state_root` on the next block we
    /// propose (one-shot), to exercise the A7 fraud-proof path.
    forge: bool,
    /// Block ids we have already raised or verified a fraud alert for (gossip dedup).
    seen_frauds: HashSet<Hash>,
}

/// Byzantine: re-sign a block's header with a fabricated `state_root`. Because the header
/// is validly re-signed, honest nodes reject it with `StateRootMismatch` (not a mere bad
/// signature) — precisely the A7 case a fraud proof addresses.
fn forge_state_root(block: &Block, secret: &SecretKey) -> Block {
    let h = &block.header;
    let unsigned = UnsignedHeader {
        version: h.version,
        chain_id: h.chain_id,
        height: h.height,
        parent_hash: h.parent_hash,
        epoch: h.epoch,
        state_root: Hash::of(b"forged state: the attacker is rich"),
        txs_root: h.txs_root,
        emission_counter: h.emission_counter,
        randomness: h.randomness,
        beacon_reveal: h.beacon_reveal,
        vdf_proof: h.vdf_proof.clone(),
        proposer: h.proposer,
    };
    Block {
        header: unsigned.sign(secret),
        transactions: block.transactions.clone(),
    }
}

impl Node {
    /// Handle a proposal for the next height: validate it; vote for it if we have not
    /// voted at this height yet, otherwise remember it for certificate-observed commit.
    async fn stage(&mut self, block: Block) {
        let id = block.id();
        if self.voted == Some(id) {
            return; // duplicate of the block we already voted for
        }
        if let Err(e) = self.chain.validate_block(&block) {
            println!("{} bloc #{} rejete: {e}", self.tag, block.header.height);
            // An invalid *state transition* on a validly-signed header is the A7 case:
            // prove it and gossip the proof so every node rejects it for itself.
            if matches!(e, ConsensusError::StateRootMismatch) && self.seen_frauds.insert(id) {
                if let Some(proof) = self.chain.prove_invalid_block(&block) {
                    println!(
                        "{} !! FRAUDE D'ETAT au bloc #{} -> diffusion d'une preuve ({} cles)",
                        self.tag,
                        block.header.height,
                        proof.witness.len()
                    );
                    self.hub
                        .broadcast(&NetMessage::FraudAlert {
                            proof: Box::new(proof),
                        })
                        .await;
                }
            }
            return;
        }
        if self.voted.is_some() {
            // Safety rule: never vote twice at one height. Track the block anyway —
            // if the network finalizes it, we commit from the observed certificate.
            self.alt.insert(id, block);
            self.try_commit();
            return;
        }
        let vote = Vote::sign(id, &self.me);
        self.hub
            .broadcast(&NetMessage::BlockVote { vote: vote.clone() })
            .await;
        let mut cert = Certificate::new(id);
        cert.add(vote);
        if let Some(buffered) = self.vote_buf.remove(&id) {
            for v in buffered {
                cert.add(v);
            }
        }
        self.voted = Some(id);
        self.pending = Some((block, cert));
        self.try_commit();
    }

    /// Commit if finality is reached — either on the block we voted for, or on an
    /// alternative block whose certificate formed in `vote_buf` without us.
    fn try_commit(&mut self) -> bool {
        // Path 1: the block we voted for.
        if let Some((block, cert)) = &self.pending {
            if cert.is_final(self.chain.validators()) {
                let (block, cert) = (block.clone(), cert.clone());
                self.finalize(block, cert);
                return true;
            }
        }
        // Path 2: certificate observed around a block we did not vote for.
        let ids: Vec<Hash> = self.alt.keys().copied().collect();
        for id in ids {
            let Some(votes) = self.vote_buf.get(&id) else {
                continue;
            };
            let mut cert = Certificate::new(id);
            for v in votes {
                cert.add(v.clone());
            }
            if cert.is_final(self.chain.validators()) {
                let block = self.alt.remove(&id).expect("id from alt keys");
                self.finalize(block, cert);
                return true;
            }
        }
        false
    }

    /// Append a finalized block and its certificate to the on-disk ledger (if enabled).
    /// Framing-free: `Block::decode` then `Certificate::decode` each consume exactly
    /// their bytes, so appended entries read back sequentially.
    fn persist_entry(&mut self, block: &Block, cert: &Certificate) {
        if let Some(file) = self.persist.as_mut() {
            let mut buf = block.encode_to_vec();
            cert.encode(&mut buf);
            let _ = file.write_all(&buf);
            let _ = file.flush();
        }
    }

    fn finalize(&mut self, block: Block, cert: Certificate) {
        let height = block.header.height;
        let ntx = block.transactions.len();
        let weight = cert.signed_weight(self.chain.validators());
        let total = self.chain.validators().total_weight();
        self.prune_mempool(&block);
        self.persist_entry(&block, &cert);
        self.ledger.push((block.clone(), cert.clone()));
        self.chain
            .commit(block, &cert)
            .expect("validated block with a final certificate");
        println!(
            "{} bloc #{height} finalise ({ntx} tx, votes {weight}/{total}, state_root {})",
            self.tag,
            short_hash(&self.chain.head().state_root)
        );
        // Fresh height: reset the per-height scratchpads.
        self.pending = None;
        self.voted = None;
        self.alt.clear();
        self.view = 0;
        self.proposed = false;
    }

    /// Record a gossiped transaction (dedup by id) and pass it on to our peers.
    async fn admit_tx(&mut self, tx: Transaction) {
        let id = tx.id();
        if self.mempool.iter().any(|(h, _)| *h == id) {
            return; // already known: stop the gossip here
        }
        self.mempool.push((id, tx.clone()));
        println!(
            "{} mempool += tx {} ({} en attente)",
            self.tag,
            short_hash(&id),
            self.mempool.len()
        );
        self.hub.broadcast(&NetMessage::Tx { tx }).await;
    }

    /// Relay a sealed envelope: dedup by id, then re-gossip to every peer (validators
    /// and connected clients). The relay never decrypts — it moves noise.
    async fn relay_envelope(&mut self, envelope: Envelope) {
        if !self.seen_envelopes.insert(envelope.id()) {
            return; // already carried this one: stop the gossip loop
        }
        self.relayed += 1;
        println!(
            "{} relaie une enveloppe scellee #{} ({} octets, illisible)",
            self.tag,
            self.relayed,
            envelope.sealed_len()
        );
        self.hub.broadcast(&NetMessage::Envelope { envelope }).await;
    }

    /// Verify an incoming fraud proof; if it holds, log the stateless rejection (dedup by
    /// block id). A light client would do exactly this — no full state required.
    async fn handle_fraud_alert(&mut self, proof: FraudProof) {
        let id = proof.block.id();
        if self.seen_frauds.contains(&id) {
            return;
        }
        if let FraudVerdict::Fraudulent = verify_fraud_proof(&proof) {
            self.seen_frauds.insert(id);
            println!(
                "{} recoit une preuve de fraude -> VERIFIEE sans etat: bloc #{} rejete (comite corrompu)",
                self.tag, proof.block.header.height
            );
        }
    }

    /// Drop every mempool transaction included in the just-committed block.
    fn prune_mempool(&mut self, block: &Block) {
        if self.mempool.is_empty() {
            return;
        }
        let included: Vec<Hash> = block.transactions.iter().map(Transaction::id).collect();
        self.mempool.retain(|(h, _)| !included.contains(h));
    }

    /// Answer a catch-up request with our finalized blocks from `from_height` on.
    async fn serve_blocks(&self, from_height: u64) {
        if from_height == 0 || from_height > self.ledger.len() as u64 {
            return; // nothing useful to send (genesis is rebuilt, not served)
        }
        let batch: Vec<(Block, Certificate)> =
            self.ledger[(from_height - 1) as usize..].to_vec();
        println!(
            "{} sert {} bloc(s) a un pair en retard (depuis #{from_height})",
            self.tag,
            batch.len()
        );
        self.hub.broadcast(&NetMessage::Blocks { batch }).await;
    }

    /// Replay a catch-up batch: commit, in order, every block that extends our chain,
    /// re-validating everything (execution, roots, and the >2/3 certificate). Returns
    /// how many blocks we advanced.
    fn apply_batch(&mut self, batch: Vec<(Block, Certificate)>) -> u64 {
        let mut advanced = 0u64;
        let mut caught_up_past = 0u64;
        for (block, cert) in batch {
            let height = block.header.height;
            caught_up_past = caught_up_past.max(height);
            if height != self.chain.height() + 1 {
                continue; // already have it, or a gap we cannot bridge yet
            }
            let ntx = block.transactions.len();
            self.prune_mempool(&block);
            self.persist_entry(&block, &cert);
            self.ledger.push((block.clone(), cert.clone()));
            match self.chain.commit(block, &cert) {
                Ok(()) => {
                    advanced += 1;
                    println!(
                        "{} rattrape bloc #{height} ({ntx} tx, state_root {})",
                        self.tag,
                        short_hash(&self.chain.head().state_root)
                    );
                    // Same reset as finalize(): new height, fresh scratchpads.
                    self.pending = None;
                    self.voted = None;
                    self.alt.clear();
                    self.view = 0;
                    self.proposed = false;
                }
                Err(e) => {
                    self.ledger.pop(); // the speculative ledger entry was wrong
                    println!("{} bloc de rattrapage #{height} rejete: {e}", self.tag);
                    break;
                }
            }
        }
        // Caught up once the batch shows nothing beyond our height.
        if self.syncing && self.chain.height() >= caught_up_past {
            self.syncing = false;
            println!(
                "{} resynchronise: hauteur {}, je reprends le consensus",
                self.tag,
                self.chain.height()
            );
        }
        advanced
    }
}

async fn run_validator(
    index: usize,
    target: u64,
    die_after: Option<u64>,
    dial_all: bool,
    persist: bool,
    forge: bool,
) -> io::Result<()> {
    let tag = format!("[v{index}]");
    let (vals, mut beacons, users, mut chain) = demo_setup();
    let me = vals[index].clone();
    let beacon = beacons.swap_remove(index); // take our own commitment chain

    // Persistence: replay any on-disk ledger to resume where we left off after a restart.
    let persist_path = persist.then(|| {
        let _ = std::fs::create_dir_all("wolf-persist");
        PathBuf::from(format!("wolf-persist/v{index}.ledger"))
    });
    let mut ledger: Vec<(Block, Certificate)> = Vec::new();
    if let Some(path) = &persist_path {
        if let Ok(bytes) = std::fs::read(path) {
            let mut r = Reader::new(&bytes);
            while r.remaining() > 0 {
                let block = Block::decode(&mut r).expect("ledger block decodes");
                let cert = Certificate::decode(&mut r).expect("ledger certificate decodes");
                chain
                    .commit(block.clone(), &cert)
                    .expect("persisted block replays");
                ledger.push((block, cert));
            }
            if !ledger.is_empty() {
                println!(
                    "{tag} rechargement disque: {} blocs -> reprise a la hauteur {}",
                    ledger.len(),
                    chain.height()
                );
            }
        }
    }
    let persist_file = persist_path.as_ref().map(|p| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .expect("open ledger file")
    });

    let listen: SocketAddr = ([127, 0, 0, 1], BASE_PORT + index as u16).into();
    // Initial mesh: node i dials every j < i. A restarted node dials everyone (nobody
    // will dial it — the others treat it as a late joiner on their accept loops).
    let dial: Vec<SocketAddr> = (0..N)
        .filter(|j| if dial_all { *j != index } else { *j < index })
        .map(|j| SocketAddr::from(([127, 0, 0, 1], BASE_PORT + j as u16)))
        .collect();
    if dial_all {
        println!("{tag} REDEMARRAGE apres panne — je repars de la genese et me resynchronise");
    }
    println!(
        "{tag} validateur {} sur {listen} (chaine {})",
        short_addr(&me.address()),
        short_hash(&chain.chain_id())
    );

    let hello = NetMessage::Hello {
        chain_id: chain.chain_id(),
        height: chain.height(),
    };
    let (hub, mut incoming) = Hub::connect(listen, &dial, N - 1, hello).await?;
    println!("{tag} maille complete: {} pairs", hub.peer_count());

    let mut node = Node {
        tag: tag.clone(),
        me,
        beacon,
        users,
        chain,
        hub,
        pending: None,
        voted: None,
        alt: HashMap::new(),
        early: BTreeMap::new(),
        vote_buf: HashMap::new(),
        view: 0,
        proposed: false,
        mempool: Vec::new(),
        ledger,
        persist: persist_file,
        syncing: dial_all,
        seen_envelopes: HashSet::new(),
        relayed: 0,
        forge,
        seen_frauds: HashSet::new(),
    };
    if node.syncing {
        // Ask the network for everything we missed; peers answer with blocks +
        // certificates that we re-validate one by one.
        node.hub
            .broadcast(&NetMessage::GetBlocks { from_height: 1 })
            .await;
    }
    let mut view_deadline = Instant::now() + VIEW_TIMEOUT;

    while node.chain.height() < target {
        let h = node.chain.height() + 1;
        let before = node.chain.height();

        // A buffered proposal for this height can be staged right away.
        if node.pending.is_none() && node.voted.is_none() {
            if let Some(block) = node.early.remove(&h) {
                node.stage(block).await;
                if node.chain.height() > before {
                    view_deadline = Instant::now() + VIEW_TIMEOUT;
                    maybe_die(&node, die_after).await?;
                }
                continue;
            }
        }

        // Our turn to propose (scheduled, or as backup after a view change)?
        // Never while syncing: we would propose for a height the network passed long ago.
        if !node.syncing
            && !node.proposed
            && node.voted.is_none()
            && node.chain.proposer_for(h, node.view) == Some(&node.me.address())
        {
            node.proposed = true;
            tokio::time::sleep(Duration::from_millis(350)).await; // pace the demo
            // Fill the block from the mempool (invalid ones are dropped by build_block).
            let candidates: Vec<Transaction> =
                node.mempool.iter().map(|(_, tx)| tx.clone()).collect();
            let block = node.chain.build_block(&node.me, &node.beacon, candidates);
            if node.forge {
                node.forge = false;
                let forged = forge_state_root(&block, &node.me.secret);
                println!("{} (BYZANTIN) propose un bloc #{h} au state_root MENSONGER", node.tag);
                node.hub
                    .broadcast(&NetMessage::Proposal { block: forged })
                    .await;
                continue; // don't stage our own lie — honest peers reject it and gossip the proof
            }
            let role = if node.view == 0 { "propose" } else { "propose (secours)" };
            println!(
                "{} {role} bloc #{h} ({} tx du mempool)",
                node.tag,
                block.transactions.len()
            );
            node.hub
                .broadcast(&NetMessage::Proposal {
                    block: block.clone(),
                })
                .await;
            node.stage(block).await;
            if node.chain.height() > before {
                view_deadline = Instant::now() + VIEW_TIMEOUT;
                maybe_die(&node, die_after).await?;
            }
            continue;
        }

        // Otherwise wait for the network — or for the view timeout.
        let msg = match tokio::time::timeout_at(view_deadline, incoming.recv()).await {
            Err(_) => {
                view_deadline = Instant::now() + VIEW_TIMEOUT;
                // Behind the network (syncing, or proposals buffered for heights we
                // lack)? Then the silence means we missed blocks: ask again.
                if node.syncing || !node.early.is_empty() {
                    println!(
                        "{} en retard a la hauteur {h}: je redemande les blocs manquants",
                        node.tag
                    );
                    node.hub
                        .broadcast(&NetMessage::GetBlocks { from_height: h })
                        .await;
                    continue;
                }
                // Otherwise: view timeout, rotate the proposer role.
                node.view += 1;
                node.proposed = false;
                if node.view > MAX_VIEWS {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("hauteur {h} bloquee apres {MAX_VIEWS} vues"),
                    ));
                }
                let next = node
                    .chain
                    .proposer_for(h, node.view)
                    .map(short_addr)
                    .unwrap_or_default();
                println!(
                    "{} timeout a la hauteur {h}: vue {} -> proposeur de secours {next}",
                    node.tag, node.view
                );
                continue;
            }
            Ok(None) => {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "tous les pairs partis",
                ))
            }
            Ok(Some(msg)) => msg,
        };

        match msg {
            NetMessage::Hello { .. } => {}
            NetMessage::Proposal { block } => {
                let bh = block.header.height;
                if bh == h {
                    node.stage(block).await;
                } else if bh > h {
                    node.early.insert(bh, block);
                } // stale proposals are dropped
            }
            NetMessage::BlockVote { vote } => {
                let matches_pending = node
                    .pending
                    .as_ref()
                    .is_some_and(|(_, cert)| cert.block_id == vote.block_id);
                if matches_pending {
                    if let Some((_, cert)) = node.pending.as_mut() {
                        cert.add(vote);
                    }
                } else {
                    node.vote_buf.entry(vote.block_id).or_default().push(vote);
                }
                node.try_commit();
            }
            NetMessage::Tx { tx } => {
                node.admit_tx(tx).await;
            }
            NetMessage::GetBlocks { from_height } => {
                node.serve_blocks(from_height).await;
            }
            NetMessage::Blocks { batch } => {
                node.apply_batch(batch);
            }
            NetMessage::Envelope { envelope } => {
                node.relay_envelope(envelope).await;
            }
            NetMessage::FraudAlert { proof } => {
                node.handle_fraud_alert(*proof).await;
            }
        }

        if node.chain.height() > before {
            view_deadline = Instant::now() + VIEW_TIMEOUT;
            maybe_die(&node, die_after).await?;
        }
    }

    // Summary: every surviving process prints the same numbers — same chain, same state.
    let state = node.chain.state();
    let balances: Vec<String> = node
        .users
        .iter()
        .enumerate()
        .map(|(i, u)| format!("u{i} {}", wlf(state.account(&u.address()).balance)))
        .collect();
    println!(
        "{} termine a hauteur {}: {} | emission {} | head {}",
        node.tag,
        node.chain.height(),
        balances.join(", "),
        wlf(node.chain.head().emission_counter),
        short_hash(&node.chain.head().id()),
    );

    // Let the writer tasks flush our last votes to slower peers before exiting.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    Ok(())
}

/// Simulated crash: exit silently (successfully) once `die_after` blocks are final.
async fn maybe_die(node: &Node, die_after: Option<u64>) -> io::Result<()> {
    if die_after == Some(node.chain.height()) {
        println!(
            "{} *** PANNE SIMULEE apres le bloc #{} — je quitte sans prevenir ***",
            node.tag,
            node.chain.height()
        );
        // Small flush so our votes for the last block reach everyone, then vanish.
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::process::exit(0);
    }
    Ok(())
}

fn parse_flag(args: &[String], name: &str) -> Option<u64> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
}

/// `wolf-node validator <index> [--blocks N] [--die-after K] [--dial-all]` — one
/// validator process. `--dial-all` marks a restarted node: it dials every peer
/// (instead of the boot convention) and resynchronizes from them before voting.
pub fn validator_cmd(args: &[String]) {
    let index: usize = args
        .first()
        .and_then(|v| v.parse().ok())
        .filter(|i| *i < N)
        .unwrap_or_else(|| {
            eprintln!(
                "usage: wolf-node validator <0..{}> [--blocks N] [--die-after K] [--dial-all] [--persist]",
                N - 1
            );
            std::process::exit(2);
        });
    let blocks = parse_flag(args, "--blocks").unwrap_or(8);
    let die_after = parse_flag(args, "--die-after");
    let dial_all = args.iter().any(|a| a == "--dial-all");
    let persist = args.iter().any(|a| a == "--persist");
    let forge = args.iter().any(|a| a == "--forge");

    if let Err(e) = run_on_big_stack(run_validator(index, blocks, die_after, dial_all, persist, forge))
    {
        eprintln!("[v{index}] erreur: {e}");
        std::process::exit(1);
    }
}

/// Run a node future on tokio workers with an 8 MiB stack. ML-DSA keys and signatures
/// are multi-KB inline arrays; debug-mode async state machines copy them liberally
/// across await points, which overflows Windows' 1 MiB main-thread stack.
fn run_on_big_stack<F>(fut: F) -> io::Result<()>
where
    F: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("tokio runtime");
    runtime
        .block_on(runtime.spawn(fut))
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("tache interrompue: {e}")))?
}

/// `wolf-node wallet [--count K]` — an external client, the first "user" of the
/// network: joins as a late peer of v0, submits K signed transfers into the gossip,
/// and reads v0's re-gossip echo as the acknowledgment that each entered the mempool.
pub fn wallet_cmd(args: &[String]) {
    let count = parse_flag(args, "--count").unwrap_or(3);
    if let Err(e) = run_on_big_stack(run_wallet(count)) {
        eprintln!("[wallet] erreur: {e}");
        std::process::exit(1);
    }
}

async fn run_wallet(count: u64) -> io::Result<()> {
    let (_vals, _beacons, users, chain) = demo_setup();
    let listen: SocketAddr = ([127, 0, 0, 1], BASE_PORT + 20).into();
    let dial = [SocketAddr::from(([127, 0, 0, 1], BASE_PORT))]; // v0 is our entry node
    let hello = NetMessage::Hello {
        chain_id: chain.chain_id(),
        height: 0,
    };
    let (hub, mut incoming) = Hub::connect(listen, &dial, 1, hello).await?;
    println!("[wallet] connecte a v0 — soumission de {count} transferts u0 -> u3");

    let from = &users[0];
    let to = users[N - 1].address();
    for k in 0..count {
        let tx = UnsignedTransaction::new(
            chain.chain_id(),
            from.public.clone(),
            0,
            k, // sequential nonces from genesis: the wallet is u0's only spender
            Payload::Transfer {
                to,
                amount: 25 * WLF,
            },
            WLF / 2, // 0.50 WLF fee
        )
        .sign(&from.secret);
        let id = tx.id();
        println!(
            "[wallet] tx #{k}: 25.00 WLF (frais 0.50) -> {} — id {}",
            short_addr(&to),
            short_hash(&id)
        );
        hub.broadcast(&NetMessage::Tx { tx }).await;

        // v0 re-gossips every *new* transaction to all its peers — us included. That
        // echo is our proof the transaction entered the network's mempool.
        let ack = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(msg) = incoming.recv().await {
                if let NetMessage::Tx { tx } = msg {
                    if tx.id() == id {
                        return true;
                    }
                }
            }
            false
        })
        .await;
        match ack {
            Ok(true) => println!("[wallet]   acquittee: entree dans le mempool du reseau"),
            _ => println!("[wallet]   pas d'echo recu (tx deja connue du reseau ?)"),
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    println!("[wallet] termine: {count} tx soumises");
    tokio::time::sleep(Duration::from_millis(500)).await;
    Ok(())
}

// -------------------------------- messaging --------------------------------

/// A chat identity: a signing key pair (identity + inner signatures) and a KEM key pair
/// (content encryption), both derived from the same seed but domain-separated.
struct ChatId {
    signing: Keypair,
    kem: KemKeypair,
}

fn chat_identity(name: &str) -> ChatId {
    let seed = format!("wolf-chat/{name}");
    ChatId {
        signing: Keypair::from_seed(seed.as_bytes()),
        kem: KemKeypair::from_seed(seed.as_bytes()),
    }
}

/// `wolf-node messenger <me> <peer> [--send K]` — an end-to-end messaging client. It
/// joins the network as a late peer of v0, sends K sealed messages to `peer`, and
/// prints every message addressed to itself once decrypted and the sender verified.
pub fn messenger_cmd(args: &[String]) {
    let me = args.first().cloned().unwrap_or_default();
    let peer = args.get(1).cloned().unwrap_or_default();
    if me.is_empty() || peer.is_empty() {
        eprintln!("usage: wolf-node messenger <me> <peer> [--send K]");
        std::process::exit(2);
    }
    let send = parse_flag(args, "--send").unwrap_or(3);
    if let Err(e) = run_on_big_stack(run_messenger(me, peer, send)) {
        eprintln!("[messenger] erreur: {e}");
        std::process::exit(1);
    }
}

async fn run_messenger(me: String, peer: String, send: u64) -> io::Result<()> {
    let tag = format!("[{me}]");
    let my_id = chat_identity(&me);
    let peer_id = chat_identity(&peer);
    let my_addr = my_id.signing.address();
    let peer_addr = peer_id.signing.address();

    // Reuse the demo genesis only for the chain id in the handshake.
    let (_v, _b, _u, chain) = demo_setup();
    let listen: SocketAddr = ([127, 0, 0, 1], BASE_PORT + 30 + (me.len() as u16 % 10)).into();
    let dial = [SocketAddr::from(([127, 0, 0, 1], BASE_PORT))]; // v0 is our entry relay
    let hello = NetMessage::Hello {
        chain_id: chain.chain_id(),
        height: 0,
    };
    let (hub, mut incoming) = Hub::connect(listen, &dial, 1, hello).await?;
    println!(
        "{tag} connecte au relais v0 — adresse {}, correspondant {} ({})",
        short_addr(&my_addr),
        peer,
        short_addr(&peer_addr)
    );

    let mut sent = 0u64;
    let mut received = 0u64;
    let mut ticker = tokio::time::interval(Duration::from_millis(900));
    ticker.tick().await; // first tick is immediate; skip it
    // Run until we have sent our quota and given late messages time to arrive.
    let deadline = Instant::now() + Duration::from_millis(900 * send + 4_000);

    loop {
        tokio::select! {
            _ = ticker.tick(), if sent < send => {
                sent += 1;
                let body = format!("({sent}/{send}) bonjour {peer}, ici {me} — message chiffre de bout en bout");
                match Envelope::seal(peer_addr, &peer_id.kem.public, &my_id.signing, body.as_bytes()) {
                    Ok(env) => {
                        println!("{tag} -> envoie a {} : \"{body}\"", short_addr(&peer_addr));
                        hub.broadcast(&NetMessage::Envelope { envelope: env }).await;
                    }
                    Err(e) => println!("{tag} echec du scellement: {e}"),
                }
            }
            msg = incoming.recv() => {
                match msg {
                    Some(NetMessage::Envelope { envelope }) if envelope.recipient() == my_addr => {
                        match envelope.open(&my_id.kem.secret) {
                            Ok(open) => {
                                received += 1;
                                let who = if open.sender_address() == peer_addr {
                                    format!("{peer} (verifie)")
                                } else {
                                    format!("inconnu {}", short_addr(&open.sender_address()))
                                };
                                println!(
                                    "{tag} <- recu de {who} : \"{}\"",
                                    open.body_str().unwrap_or("<binaire>")
                                );
                            }
                            Err(e) => println!("{tag} enveloppe pour moi mais illisible: {e}"),
                        }
                    }
                    Some(_) => {} // other traffic (blocks/votes/envelopes for others): ignore
                    None => break, // relay gone
                }
            }
            _ = tokio::time::sleep_until(deadline) => break,
        }
    }

    println!("{tag} termine: {sent} envoyes, {received} recus et dechiffres");
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}

/// `wolf-node chat-demo` — spawn the 4 validators (blind relays) plus two messaging
/// clients, alice and bob, who exchange end-to-end encrypted messages through them.
pub fn chat_orchestrate(_args: &[String]) {
    let blocks = 16; // keep the relays alive well past the chat
    let exe = std::env::current_exe().expect("current exe");
    println!(
        "=== Wolf chat-demo (Cran 1): {N} validateurs-relais + alice & bob, messagerie chiffree de bout en bout ==="
    );

    let mut children: Vec<(String, std::process::Child)> = Vec::new();
    for i in 0..N {
        children.push((
            format!("v{i}"),
            std::process::Command::new(&exe)
                .arg("validator")
                .arg(i.to_string())
                .arg("--blocks")
                .arg(blocks.to_string())
                .spawn()
                .expect("lancement du validateur"),
        ));
        std::thread::sleep(Duration::from_millis(150));
    }

    // Let the mesh form, then bring the two chat clients online.
    std::thread::sleep(Duration::from_millis(900));
    for (me, peer) in [("alice", "bob"), ("bob", "alice")] {
        children.push((
            me.to_string(),
            std::process::Command::new(&exe)
                .arg("messenger")
                .arg(me)
                .arg(peer)
                .arg("--send")
                .arg("3")
                .spawn()
                .expect("lancement du messenger"),
        ));
        std::thread::sleep(Duration::from_millis(120));
    }

    let mut all_ok = true;
    for (name, mut child) in children {
        if !child.wait().expect("attente du processus").success() {
            all_ok = false;
            eprintln!("{name} en echec");
        }
    }
    if all_ok {
        println!(
            "=== chat-demo OK: alice et bob ont converse; les relais n'ont vu que du bruit ==="
        );
    } else {
        std::process::exit(1);
    }
}

/// `wolf-node net-demo [--blocks N] [--kill i | --revive i]` — spawn the N validator
/// processes plus an external wallet, and wait.
///
/// - `--kill i`: validator *i* silently exits mid-run; the remaining three finalize
///   without it (view change + backup proposer).
/// - `--revive i`: same crash, but a fresh process is relaunched a few seconds later:
///   it restarts from genesis, replays the missed blocks from its peers (re-validating
///   certificates and state roots), then rejoins the consensus and votes again.
/// - `--forge i`: validator *i* is Byzantine — it proposes one block with a lying
///   `state_root`. The honest nodes reject it, gossip a fraud proof (A7), and a backup
///   proposer finalizes a valid block instead.
///
/// Avoid targeting v0: it is the wallet's entry node.
pub fn orchestrate(args: &[String]) {
    let blocks = parse_flag(args, "--blocks").unwrap_or(8);
    let kill: Option<u64> = parse_flag(args, "--kill");
    let revive: Option<u64> = parse_flag(args, "--revive");
    let forge: Option<u64> = parse_flag(args, "--forge");
    let victim = revive.or(kill);
    let die_after = blocks / 2;
    let exe = std::env::current_exe().expect("current exe");

    match (revive, kill, forge) {
        (Some(i), _, _) => println!(
            "=== Wolf net-demo (M2): {N} validateurs, TCP localhost, {blocks} blocs — v{i} meurt apres le bloc #{die_after} puis REVIENT et se resynchronise ==="
        ),
        (None, Some(i), _) => println!(
            "=== Wolf net-demo (M2): {N} validateurs, TCP localhost, {blocks} blocs — v{i} tombera en panne apres le bloc #{die_after} ==="
        ),
        (None, None, Some(i)) => println!(
            "=== Wolf net-demo (M2): {N} validateurs, TCP localhost, {blocks} blocs — v{i} est BYZANTIN et forgera un state_root mensonger (A7) ==="
        ),
        (None, None, None) => println!(
            "=== Wolf net-demo (M2): {N} validateurs en processus separes, TCP localhost, {blocks} blocs ==="
        ),
    }

    let mut children: Vec<(String, std::process::Child)> = Vec::new();
    for i in 0..N {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("validator")
            .arg(i.to_string())
            .arg("--blocks")
            .arg(blocks.to_string());
        if victim == Some(i as u64) {
            cmd.arg("--die-after").arg(die_after.to_string());
        }
        if forge == Some(i as u64) {
            cmd.arg("--forge");
        }
        children.push((
            format!("v{i}"),
            cmd.spawn().expect("lancement du processus validateur"),
        ));
        std::thread::sleep(Duration::from_millis(150)); // stagger the boots
    }

    // Let the mesh form, then send an external client into the network.
    std::thread::sleep(Duration::from_millis(700));
    children.push((
        "wallet".to_string(),
        std::process::Command::new(&exe)
            .arg("wallet")
            .arg("--count")
            .arg("3")
            .spawn()
            .expect("lancement du wallet"),
    ));

    // The resurrection: relaunch the crashed validator, flagged as a returning node.
    if let Some(i) = revive {
        std::thread::sleep(Duration::from_millis(4_500));
        children.push((
            format!("v{i}-revenant"),
            std::process::Command::new(&exe)
                .arg("validator")
                .arg(i.to_string())
                .arg("--blocks")
                .arg(blocks.to_string())
                .arg("--dial-all")
                .spawn()
                .expect("relancement du validateur"),
        ));
    }

    let mut all_ok = true;
    for (name, mut child) in children {
        let status = child.wait().expect("attente du processus");
        if !status.success() {
            all_ok = false;
            eprintln!("{name} en echec: {status}");
        }
    }
    if all_ok {
        match (revive, kill) {
            (Some(i), _) => println!(
                "=== net-demo OK: v{i} est mort, revenu, s'est resynchronise — les {N} processus finissent sur la meme chaine ==="
            ),
            (None, Some(i)) => println!(
                "=== net-demo OK: la chaine a survecu a la panne de v{i} — les survivants ont finalise la meme chaine ==="
            ),
            (None, None) => {
                println!("=== net-demo OK: les {N} processus ont finalise la meme chaine ===")
            }
        }
    } else {
        std::process::exit(1);
    }
}

/// `wolf-node vdf-demo` — show the verifiable delay function's asymmetry: evaluation
/// grows with the iteration count (sequential), verification stays near-constant.
pub fn vdf_demo(_args: &[String]) {
    use std::time::Instant;
    println!("=== Wolf vdf-demo (A4): fonction a delai verifiable (Wesolowski) ===");
    println!("  module PROTOTYPE (module RSA a factorisation derivable -> pas sur en delai ;");
    println!("  demontre la preuve et sa verification rapide — voir la doc de wolf_consensus::vdf)");
    let input = b"randomness-accumulee-d-une-epoque";
    for &t in &[10_000u64, 50_000, 200_000] {
        let start = Instant::now();
        let proof = wolf_consensus::vdf::eval(input, t);
        let eval_ms = start.elapsed().as_secs_f64() * 1000.0;

        let start = Instant::now();
        let ok = wolf_consensus::vdf::verify(input, t, &proof);
        let verify_us = start.elapsed().as_secs_f64() * 1_000_000.0;

        println!(
            "  t={t:>7} : eval {eval_ms:>8.1} ms | verify {verify_us:>7.0} us (~x{:.0}) -> {ok}",
            (eval_ms * 1000.0) / verify_us.max(1.0)
        );
    }
    println!("=== eval croit avec t (sequentiel), verify reste quasi constant : l'asymetrie du VDF ===");

    // Part 2 — the VDF wired into the chain at epoch boundaries (short epochs for the demo).
    println!("\n=== Frontiere d'epoque : l'alea accumule passe par le VDF avant de semer l'epoque suivante ===");
    let n = 3usize;
    let vals: Vec<Keypair> = (0..n)
        .map(|i| Keypair::from_seed(format!("vdf-epoch/val/{i}").as_bytes()))
        .collect();
    let beacons: Vec<CommitmentChain> = (0..n)
        .map(|i| {
            CommitmentChain::from_seed(
                format!("vdf-epoch/val/{i}/beacon").as_bytes(),
                wolf_consensus::beacon::CHAIN_LENGTH,
            )
        })
        .collect();
    let set = ValidatorSet::from_validators(
        vals.iter()
            .zip(&beacons)
            .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
    );
    let epoch_len = 3u64;
    let mut chain = Chain::new_genesis_with_epoch(set, &[], epoch_len, 20_000);
    println!("  epoque = {epoch_len} blocs, VDF t=20000 (reduit pour la demo)\n");
    for h in 1..=7u64 {
        let p = (h as usize - 1) % n;
        let block = chain.build_block(&vals[p], &beacons[p], vec![]);
        let boundary = h % epoch_len == 0;
        let bid = block.id();
        let mut cert = Certificate::new(bid);
        for v in &vals {
            cert.add(Vote::sign(bid, v));
        }
        let note = if boundary {
            format!("<< VDF applique ({} octets)", block.header.vdf_proof.len())
        } else {
            String::new()
        };
        let rnd = block.header.randomness.to_hex()[..12].to_string();
        chain
            .commit(block, &cert)
            .expect("boundary block re-verifies its VDF on commit");
        println!("  bloc #{h}  epoque {}  alea {rnd}..  {note}", chain.head().epoch);
    }
    println!("\n  Aux blocs #3 et #6 (premiers de chaque epoque), l'en-tete porte une preuve VDF");
    println!("  que le commit re-verifie : le dernier revelateur ne peut pas calculer l'alea a temps");
    println!("  pour le retenir (parade A4).");
}

/// `wolf-node persist-demo` — run the network, stop it, then start it again from disk.
/// The nodes persist every finalized block; on the second run they reload their ledgers
/// and resume at the height they had reached, proving durability across a full restart.
pub fn persist_orchestrate(_args: &[String]) {
    let exe = std::env::current_exe().expect("current exe");
    let _ = std::fs::remove_dir_all("wolf-persist"); // start clean

    // Spawn N persisting validators, run them to `target`, and wait for all to finish.
    let run = |round: &str, target: u64| {
        println!("--- {round}: {N} validateurs (--persist), objectif hauteur {target} ---");
        let mut children = Vec::new();
        for i in 0..N {
            children.push(
                std::process::Command::new(&exe)
                    .arg("validator")
                    .arg(i.to_string())
                    .arg("--blocks")
                    .arg(target.to_string())
                    .arg("--persist")
                    .spawn()
                    .expect("lancement du validateur"),
            );
            std::thread::sleep(Duration::from_millis(150));
        }
        let mut ok = true;
        for (i, mut child) in children.into_iter().enumerate() {
            if !child.wait().expect("attente").success() {
                ok = false;
                eprintln!("v{i} en echec");
            }
        }
        ok
    };

    println!("=== Wolf persist-demo: la chaine survit a l'arret complet du reseau ===");
    let ok1 = run("Run 1", 5);
    println!("\n*** Tous les noeuds sont arretes. Redemarrage complet du reseau. ***\n");
    let ok2 = run("Run 2", 10);

    if ok1 && ok2 {
        println!(
            "=== persist-demo OK: apres redemarrage, les noeuds ont repris depuis le disque (5 -> 10) ==="
        );
    } else {
        std::process::exit(1);
    }
}
