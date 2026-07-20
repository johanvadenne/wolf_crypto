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
//!   the proposer role rotates (`proposer_at(height, view+1)`) and the backup proposes.
//!
//! Honest limits: view changes are timer-local (no view-change votes), so a *slow but
//! alive* proposer racing its backup can split votes and stall a height (the watchdog
//! then aborts) — full PBFT/HotStuff phases are a later milestone. A dead-before-
//! proposing node, the case demonstrated by `--kill`, is handled cleanly.
//!
//! Genesis is derived from fixed seeds so every process computes the same chain id
//! without any exchange — demo only; a real network ships a genesis file.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::Instant;

use wolf_consensus::{Certificate, Chain, ValidatorSet, Vote};
use wolf_crypto::{Address, Hash, Keypair};
use wolf_economics as econ;
use wolf_net::{Hub, NetMessage};
use wolf_types::transaction::{Payload, Transaction, UnsignedTransaction};
use wolf_types::Block;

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
fn demo_setup() -> (Vec<Keypair>, Vec<Keypair>, Chain) {
    let vals: Vec<Keypair> = (0..N)
        .map(|i| Keypair::from_seed(format!("wolf-net-demo/validator/{i}").as_bytes()))
        .collect();
    let users: Vec<Keypair> = (0..N)
        .map(|i| Keypair::from_seed(format!("wolf-net-demo/user/{i}").as_bytes()))
        .collect();
    let set = ValidatorSet::from_validators(vals.iter().map(|k| (k.public.clone(), 100)));
    let seeds: Vec<(Address, u128)> = users.iter().map(|u| (u.address(), 1_000 * WLF)).collect();
    let chain = Chain::new_genesis(set, &seeds);
    (vals, users, chain)
}

/// One networked validator: its keys, chain copy, mesh link and consensus scratchpads.
struct Node {
    tag: String,
    index: usize,
    me: Keypair,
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

    fn finalize(&mut self, block: Block, cert: Certificate) {
        let height = block.header.height;
        let ntx = block.transactions.len();
        let weight = cert.signed_weight(self.chain.validators());
        let total = self.chain.validators().total_weight();
        self.prune_mempool(&block);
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

    /// Drop every mempool transaction included in the just-committed block.
    fn prune_mempool(&mut self, block: &Block) {
        if self.mempool.is_empty() {
            return;
        }
        let included: Vec<Hash> = block.transactions.iter().map(Transaction::id).collect();
        self.mempool.retain(|(h, _)| !included.contains(h));
    }
}

async fn run_validator(index: usize, target: u64, die_after: Option<u64>) -> io::Result<()> {
    let tag = format!("[v{index}]");
    let (vals, users, chain) = demo_setup();
    let me = vals[index].clone();

    let listen: SocketAddr = ([127, 0, 0, 1], BASE_PORT + index as u16).into();
    let dial: Vec<SocketAddr> = (0..index)
        .map(|j| SocketAddr::from(([127, 0, 0, 1], BASE_PORT + j as u16)))
        .collect();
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
        index,
        me,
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
    };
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
        if !node.proposed
            && node.voted.is_none()
            && node.chain.validators().proposer_at(h, node.view) == Some(&node.me.address())
        {
            node.proposed = true;
            tokio::time::sleep(Duration::from_millis(350)).await; // pace the demo
            // Fill the block from the mempool (invalid ones are dropped by build_block).
            let candidates: Vec<Transaction> =
                node.mempool.iter().map(|(_, tx)| tx.clone()).collect();
            let block = node.chain.build_block(&node.me, candidates);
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
                // View timeout: rotate the proposer role.
                node.view += 1;
                node.proposed = false;
                view_deadline = Instant::now() + VIEW_TIMEOUT;
                if node.view > MAX_VIEWS {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("hauteur {h} bloquee apres {MAX_VIEWS} vues"),
                    ));
                }
                let next = node
                    .chain
                    .validators()
                    .proposer_at(h, node.view)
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

/// `wolf-node validator <index> [--blocks N] [--die-after K]` — one validator process.
pub fn validator_cmd(args: &[String]) {
    let index: usize = args
        .first()
        .and_then(|v| v.parse().ok())
        .filter(|i| *i < N)
        .unwrap_or_else(|| {
            eprintln!("usage: wolf-node validator <0..{}> [--blocks N] [--die-after K]", N - 1);
            std::process::exit(2);
        });
    let blocks = parse_flag(args, "--blocks").unwrap_or(8);
    let die_after = parse_flag(args, "--die-after");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = runtime.block_on(run_validator(index, blocks, die_after)) {
        eprintln!("[v{index}] erreur: {e}");
        std::process::exit(1);
    }
}

/// `wolf-node net-demo [--blocks N] [--kill i]` — spawn the N validator processes and
/// wait. With `--kill i`, validator *i* silently exits mid-run: the demo shows the
/// remaining three finalizing without it (view change + backup proposer).
pub fn orchestrate(args: &[String]) {
    let blocks = parse_flag(args, "--blocks").unwrap_or(8);
    let kill: Option<u64> = parse_flag(args, "--kill");
    let die_after = blocks / 2;
    let exe = std::env::current_exe().expect("current exe");

    match kill {
        Some(i) => println!(
            "=== Wolf net-demo (M2): {N} validateurs, TCP localhost, {blocks} blocs — v{i} tombera en panne apres le bloc #{die_after} ==="
        ),
        None => println!(
            "=== Wolf net-demo (M2): {N} validateurs en processus separes, TCP localhost, {blocks} blocs ==="
        ),
    }

    let mut children = Vec::new();
    for i in 0..N {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("validator")
            .arg(i.to_string())
            .arg("--blocks")
            .arg(blocks.to_string());
        if kill == Some(i as u64) {
            cmd.arg("--die-after").arg(die_after.to_string());
        }
        children.push(cmd.spawn().expect("lancement du processus validateur"));
        std::thread::sleep(Duration::from_millis(150)); // stagger the boots
    }

    let mut all_ok = true;
    for (i, mut child) in children.into_iter().enumerate() {
        let status = child.wait().expect("attente du processus");
        if !status.success() {
            all_ok = false;
            eprintln!("v{i} en echec: {status}");
        }
    }
    if all_ok {
        match kill {
            Some(i) => println!(
                "=== net-demo OK: la chaine a survecu a la panne de v{i} — les survivants ont finalise la meme chaine ==="
            ),
            None => println!("=== net-demo OK: les {N} processus ont finalise la meme chaine ==="),
        }
    } else {
        std::process::exit(1);
    }
}
