//! `wolf-net` — the M2 transport layer: a framed TCP peer hub.
//!
//! Wolf's transport is agnostic by design (Concept §3.1): the consensus logic only
//! needs "a pipe that carries frames". This first pipe is TCP on a socket; libp2p,
//! Bluetooth or a radio link can replace it later without touching the messages.
//!
//! Wire format: each frame is a 4-byte little-endian length followed by the canonical
//! encoding of one [`NetMessage`]. Messages are self-authenticating (blocks, votes and
//! transactions carry ML-DSA signatures), so peers need no identity layer here — a
//! liar can only produce frames that fail verification upstream.
//!
//! The hub keeps accepting connections after the initial mesh forms: wallets and
//! late-joining nodes handshake the same way and join the broadcast set.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use wolf_consensus::{Certificate, FraudProof, Vote};
use wolf_crypto::Hash;
use wolf_msg::Envelope;
use wolf_types::codec::{write_u32, write_u64, write_u8, CodecError, Decode, Encode, Reader};
use wolf_types::{Block, Transaction};

/// Frames larger than this are rejected (a full block of Cran 1 transactions stays
/// far below; guards against memory-exhaustion frames).
pub const MAX_FRAME: u32 = 16 * 1024 * 1024;

/// A message between Wolf nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetMessage {
    /// Handshake: who we are chain-wise. A peer on another chain is disconnected.
    Hello { chain_id: Hash, height: u64 },
    /// A proposed block for the next height.
    Proposal { block: Block },
    /// A validator's vote over a block id.
    BlockVote { vote: Vote },
    /// A transaction submitted for inclusion (gossiped into every mempool).
    Tx { tx: Transaction },
    /// Catch-up request: send me finalized blocks from this height on.
    GetBlocks { from_height: u64 },
    /// Catch-up response: consecutive finalized blocks, each with the certificate that
    /// proves its finality — self-contained and re-verifiable by the receiver.
    Blocks { batch: Vec<(Block, Certificate)> },
    /// An end-to-end sealed message, gossiped and stored by relays that cannot read it.
    Envelope { envelope: Envelope },
    /// A state-transition fraud proof (A7): gossiped so every node — full or light —
    /// rejects an invalidly-finalized block, re-verifying the proof for itself.
    FraudAlert { proof: Box<FraudProof> },
}

impl Encode for NetMessage {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            NetMessage::Hello { chain_id, height } => {
                write_u8(out, 1);
                chain_id.encode(out);
                write_u64(out, *height);
            }
            NetMessage::Proposal { block } => {
                write_u8(out, 2);
                block.encode(out);
            }
            NetMessage::BlockVote { vote } => {
                write_u8(out, 3);
                vote.encode(out);
            }
            NetMessage::Tx { tx } => {
                write_u8(out, 4);
                tx.encode(out);
            }
            NetMessage::GetBlocks { from_height } => {
                write_u8(out, 5);
                write_u64(out, *from_height);
            }
            NetMessage::Blocks { batch } => {
                write_u8(out, 6);
                write_u32(out, batch.len() as u32);
                for (block, cert) in batch {
                    block.encode(out);
                    cert.encode(out);
                }
            }
            NetMessage::Envelope { envelope } => {
                write_u8(out, 7);
                envelope.encode(out);
            }
            NetMessage::FraudAlert { proof } => {
                write_u8(out, 8);
                proof.encode(out);
            }
        }
    }
}

impl Decode for NetMessage {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match r.read_u8()? {
            1 => Ok(NetMessage::Hello {
                chain_id: Hash::decode(r)?,
                height: r.read_u64()?,
            }),
            2 => Ok(NetMessage::Proposal {
                block: Block::decode(r)?,
            }),
            3 => Ok(NetMessage::BlockVote {
                vote: Vote::decode(r)?,
            }),
            4 => Ok(NetMessage::Tx {
                tx: Transaction::decode(r)?,
            }),
            5 => Ok(NetMessage::GetBlocks {
                from_height: r.read_u64()?,
            }),
            6 => {
                let count = r.read_u32()? as usize;
                let mut batch = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    let block = Block::decode(r)?;
                    let cert = Certificate::decode(r)?;
                    batch.push((block, cert));
                }
                Ok(NetMessage::Blocks { batch })
            }
            7 => Ok(NetMessage::Envelope {
                envelope: Envelope::decode(r)?,
            }),
            8 => Ok(NetMessage::FraudAlert {
                proof: Box::new(FraudProof::decode(r)?),
            }),
            t => Err(CodecError::UnknownTag(t)),
        }
    }
}

/// Write one length-prefixed frame.
pub async fn write_frame(w: &mut OwnedWriteHalf, msg: &NetMessage) -> io::Result<()> {
    let payload = msg.encode_to_vec();
    let len = payload.len() as u32;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&payload).await?;
    w.flush().await
}

/// Read one length-prefixed frame. `Ok(None)` on clean EOF (peer left).
pub async fn read_frame(r: &mut OwnedReadHalf) -> io::Result<Option<NetMessage>> {
    let mut len_bytes = [0u8; 4];
    match r.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_bytes);
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    let msg = NetMessage::decode_all(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(Some(msg))
}

/// Handshake a fresh stream and spawn its read/write pumps. Returns the per-peer
/// sender on success.
async fn setup_conn(
    stream: TcpStream,
    hello: &NetMessage,
    our_chain: Hash,
    incoming_tx: mpsc::Sender<NetMessage>,
) -> io::Result<mpsc::Sender<NetMessage>> {
    stream.set_nodelay(true)?;
    let (mut read_half, mut write_half) = stream.into_split();

    write_frame(&mut write_half, hello).await?;
    match read_frame(&mut read_half).await? {
        Some(NetMessage::Hello { chain_id, .. }) if chain_id == our_chain => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer failed the hello handshake (wrong chain?)",
            ))
        }
    }

    // Writer pump: everything sent to this peer's channel goes to the socket.
    let (peer_tx, mut peer_rx) = mpsc::channel::<NetMessage>(1024);
    tokio::spawn(async move {
        while let Some(msg) = peer_rx.recv().await {
            if write_frame(&mut write_half, &msg).await.is_err() {
                break; // peer gone; drop the rest
            }
        }
    });
    // Reader pump: every frame from the socket goes to the merged incoming.
    tokio::spawn(async move {
        loop {
            match read_frame(&mut read_half).await {
                Ok(Some(msg)) => {
                    if incoming_tx.send(msg).await.is_err() {
                        break; // hub dropped
                    }
                }
                Ok(None) | Err(_) => break, // peer left or sent garbage
            }
        }
    });
    Ok(peer_tx)
}

/// A connected mesh of peers: broadcast out, one merged stream in.
pub struct Hub {
    outgoing: Arc<Mutex<Vec<mpsc::Sender<NetMessage>>>>,
}

impl Hub {
    /// Connect the mesh and return `(hub, incoming)`.
    ///
    /// Listens on `listen`, dials every address in `dial` (retrying until it answers),
    /// and accepts inbound connections until `expected_peers` links exist in total.
    /// The dial/accept split lets N nodes form a full mesh with exactly one TCP
    /// connection per pair (convention: node *i* dials every *j < i*). After the mesh
    /// forms, the listener keeps accepting late joiners (wallets, recovering nodes);
    /// their frames merge into the same incoming stream.
    ///
    /// Every connection exchanges a [`NetMessage::Hello`] first; a peer whose
    /// `chain_id` differs is rejected (its frames would all be invalid anyway).
    pub async fn connect(
        listen: SocketAddr,
        dial: &[SocketAddr],
        expected_peers: usize,
        hello: NetMessage,
    ) -> io::Result<(Hub, mpsc::Receiver<NetMessage>)> {
        let our_chain = match &hello {
            NetMessage::Hello { chain_id, .. } => *chain_id,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "hello required")),
        };
        let listener = TcpListener::bind(listen).await?;
        let (incoming_tx, incoming_rx) = mpsc::channel::<NetMessage>(1024);
        let mut peers: Vec<mpsc::Sender<NetMessage>> = Vec::with_capacity(expected_peers);

        // Dial lower-indexed peers, retrying while they boot.
        for addr in dial {
            let stream = loop {
                match TcpStream::connect(addr).await {
                    Ok(s) => break s,
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            };
            peers.push(setup_conn(stream, &hello, our_chain, incoming_tx.clone()).await?);
        }
        // Accept the rest of the initial mesh.
        while peers.len() < expected_peers {
            let (stream, _) = listener.accept().await?;
            peers.push(setup_conn(stream, &hello, our_chain, incoming_tx.clone()).await?);
        }

        let outgoing = Arc::new(Mutex::new(peers));

        // Keep accepting late joiners; a failed handshake only drops that stream.
        let acceptor_outgoing = Arc::clone(&outgoing);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(peer) =
                    setup_conn(stream, &hello, our_chain, incoming_tx.clone()).await
                {
                    acceptor_outgoing.lock().expect("hub lock").push(peer);
                }
            }
        });

        Ok((Hub { outgoing }, incoming_rx))
    }

    /// Send `msg` to every connected peer (best effort; a dead peer is skipped).
    pub async fn broadcast(&self, msg: &NetMessage) {
        let peers: Vec<mpsc::Sender<NetMessage>> =
            self.outgoing.lock().expect("hub lock").clone();
        for peer in peers {
            let _ = peer.send(msg.clone()).await;
        }
    }

    /// Number of connected peers (including late joiners).
    pub fn peer_count(&self) -> usize {
        self.outgoing.lock().expect("hub lock").len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wolf_crypto::Keypair;
    use wolf_types::transaction::{Payload, UnsignedTransaction};

    #[test]
    fn netmessage_roundtrips() {
        let hello = NetMessage::Hello {
            chain_id: Hash::of(b"chain"),
            height: 7,
        };
        let bytes = hello.encode_to_vec();
        assert_eq!(NetMessage::decode_all(&bytes).unwrap(), hello);

        let vote = Vote::sign(Hash::of(b"block"), &Keypair::from_seed(b"seed"));
        let msg = NetMessage::BlockVote { vote };
        let bytes = msg.encode_to_vec();
        assert_eq!(NetMessage::decode_all(&bytes).unwrap(), msg);

        let sender = Keypair::from_seed(b"tx-sender");
        let tx = UnsignedTransaction::new(
            Hash::of(b"chain"),
            sender.public.clone(),
            0,
            0,
            Payload::Transfer {
                to: Keypair::from_seed(b"tx-dest").address(),
                amount: 42,
            },
            1,
        )
        .sign(&sender.secret);
        let msg = NetMessage::Tx { tx };
        let bytes = msg.encode_to_vec();
        assert_eq!(NetMessage::decode_all(&bytes).unwrap(), msg);
    }

    #[test]
    fn fraud_alert_roundtrips() {
        use wolf_consensus::{Chain, CommitmentChain, ValidatorSet};
        use wolf_types::transaction::{Payload, UnsignedTransaction};

        let vals: Vec<Keypair> = (0..3)
            .map(|i| Keypair::from_seed(format!("net/v{i}").as_bytes()))
            .collect();
        let beacons: Vec<CommitmentChain> = (0..3)
            .map(|i| CommitmentChain::from_seed(format!("net/b{i}").as_bytes(), 64))
            .collect();
        let set = ValidatorSet::from_validators(
            vals.iter()
                .zip(&beacons)
                .map(|(k, b)| (k.public.clone(), 100, b.commitment())),
        );
        let alice = Keypair::from_seed(b"net/alice");
        let chain = Chain::new_genesis(set, &[(alice.address(), 1_000)]);
        let cid = chain.chain_id();
        let tx = UnsignedTransaction::new(
            cid,
            alice.public.clone(),
            0,
            0,
            Payload::Transfer {
                to: Keypair::from_seed(b"net/bob").address(),
                amount: 100,
            },
            0,
        )
        .sign(&alice.secret);
        let mut forged = chain.build_block(&vals[0], &beacons[0], vec![tx]);
        forged.header.state_root = Hash::of(b"lie");
        let proof = chain.prove_invalid_block(&forged).expect("fraud");

        let msg = NetMessage::FraudAlert {
            proof: Box::new(proof),
        };
        assert_eq!(NetMessage::decode_all(&msg.encode_to_vec()).unwrap(), msg);
    }

    #[tokio::test]
    async fn two_hubs_exchange_messages_and_accept_late_joiners() {
        let chain = Hash::of(b"test-chain");
        let hello = |h: u64| NetMessage::Hello {
            chain_id: chain,
            height: h,
        };
        let addr_a: SocketAddr = "127.0.0.1:42901".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:42902".parse().unwrap();
        let addr_c: SocketAddr = "127.0.0.1:42903".parse().unwrap();

        // A listens; B dials A. Run both ends concurrently.
        let dial_b = [addr_a];
        let (res_a, res_b) = tokio::join!(
            Hub::connect(addr_a, &[], 1, hello(0)),
            Hub::connect(addr_b, &dial_b, 1, hello(0)),
        );
        let (hub_a, mut in_a) = res_a.unwrap();
        let (hub_b, mut in_b) = res_b.unwrap();
        assert_eq!(hub_a.peer_count(), 1);
        assert_eq!(hub_b.peer_count(), 1);

        let vote = Vote::sign(Hash::of(b"block-x"), &Keypair::from_seed(b"net-test"));
        hub_a
            .broadcast(&NetMessage::BlockVote { vote: vote.clone() })
            .await;
        let got = tokio::time::timeout(Duration::from_secs(5), in_b.recv())
            .await
            .expect("no message within 5s")
            .expect("channel open");
        assert_eq!(got, NetMessage::BlockVote { vote });

        // A late joiner (a "wallet") dials A after the mesh formed, and its frames
        // reach A's incoming stream.
        let dial_c = [addr_a];
        let (hub_c, _in_c) = Hub::connect(addr_c, &dial_c, 1, hello(0)).await.unwrap();
        hub_c.broadcast(&hello(99)).await;
        let got = tokio::time::timeout(Duration::from_secs(5), in_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            NetMessage::Hello {
                chain_id: chain,
                height: 99
            }
        );
        // A now counts two peers and can broadcast to both.
        assert_eq!(hub_a.peer_count(), 2);
    }
}
