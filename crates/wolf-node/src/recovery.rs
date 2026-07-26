//! Multi-device identity & social-recovery demo (single process, state-level so the
//! contestation window can be jumped): register an identity with guardians, defeat a
//! phishing attack via the contestation veto, then legitimately recover onto a new device
//! after a real device loss — the identity's stable address is preserved (Concept §2, G4).
//!
//! Run with: `cargo run -p wolf-node -- recovery-demo`

use wolf_crypto::{Address, Hash, Keypair};
use wolf_economics as econ;
use wolf_state::{BlockContext, State};
use wolf_types::transaction::{Payload, Transaction, UnsignedTransaction};

const WLF: u128 = econ::UNIT;

fn short(a: &Address) -> String {
    let s = a.to_bech32();
    format!("{}..", &s[..12.min(s.len())])
}

fn tx(chain_id: Hash, signer: &Keypair, seq: u64, payload: Payload) -> Transaction {
    UnsignedTransaction::new(chain_id, signer.public.clone(), 0, seq, payload, 0).sign(&signer.secret)
}

pub fn run() {
    println!("=== Wolf recovery-demo (Cran 1): identite multi-appareils + recuperation sociale (G4) ===");

    let chain_id = Hash::of(b"wolf/recovery-demo");
    let ctx = |h| BlockContext::new(chain_id, h, Address::from_bytes([0u8; 32]));
    let mut state = State::new();

    let phone = Keypair::from_seed(b"rec/phone"); // alice's first device — the identity anchor
    let tablet = Keypair::from_seed(b"rec/tablet"); // her second device
    let g1 = Keypair::from_seed(b"rec/g1");
    let g2 = Keypair::from_seed(b"rec/g2");
    let g3 = Keypair::from_seed(b"rec/g3");
    let attacker = Keypair::from_seed(b"rec/attacker");
    let new_phone = Keypair::from_seed(b"rec/newphone");
    let relay = Keypair::from_seed(b"rec/relay"); // a facteur that carries recovery messages
    let id = phone.address(); // stable identity id (never changes)

    state.credit(&phone.address(), 100 * WLF);
    state.credit(&relay.address(), 100 * WLF);

    // 0. Register the identity with three guardians (threshold 2), then add a second device.
    state
        .apply(
            &tx(
                chain_id,
                &phone,
                0,
                Payload::RegisterIdentity {
                    guardians: vec![g1.address(), g2.address(), g3.address()],
                    threshold: 2,
                },
            ),
            &ctx(1),
        )
        .unwrap();
    let device_sig = phone.sign(&wolf_types::add_device_bytes(chain_id, &id, &tablet.address()));
    state
        .apply(
            &tx(
                chain_id,
                &phone,
                1,
                Payload::AddDevice {
                    id,
                    device: tablet.address(),
                    controller: phone.public.clone(),
                    sig: device_sig,
                },
            ),
            &ctx(2),
        )
        .unwrap();
    let idr = state.identity(&id).unwrap();
    println!("\n-- Identite creee (ancrage stable {}) --", short(&id));
    println!(
        "  controleur {}, {} appareils, {} gardiens (seuil {})",
        short(&idr.current_key),
        idr.devices.len(),
        idr.guardians.len(),
        idr.threshold
    );

    // 1. Attack (G4): two guardians are phished and open a recovery toward a thief.
    println!("\n-- ATTAQUE G4 : 2 gardiens hameconnes ouvrent une recuperation vers un VOLEUR --");
    let steal = wolf_types::recovery_init_bytes(chain_id, &id, &attacker.address());
    state
        .apply(
            &tx(
                chain_id,
                &relay,
                0,
                Payload::InitiateRecovery {
                    id,
                    new_key: attacker.address(),
                    guardian_sigs: vec![
                        (g1.public.clone(), g1.sign(&steal)),
                        (g2.public.clone(), g2.sign(&steal)),
                    ],
                },
            ),
            &ctx(3),
        )
        .unwrap();
    println!(
        "  recuperation ouverte vers {} ; fenetre de contestation demarree",
        short(&attacker.address())
    );
    // Alice still holds her phone and is notified on all channels — she vetoes in time.
    let veto = phone.sign(&wolf_types::recovery_cancel_bytes(chain_id, &id));
    state
        .apply(
            &tx(
                chain_id,
                &relay,
                1,
                Payload::CancelRecovery {
                    id,
                    controller: phone.public.clone(),
                    sig: veto,
                },
            ),
            &ctx(4),
        )
        .unwrap();
    println!("  alice (toujours en possession de son telephone) ANNULE -> vol dejoue");
    println!(
        "  controleur inchange: {}",
        short(&state.identity(&id).unwrap().current_key)
    );

    // 2. Real loss: alice loses every device; the guardians recover onto a new phone.
    println!("\n-- VRAIE PERTE : alice perd tous ses appareils ; les gardiens recuperent --");
    let restore = wolf_types::recovery_init_bytes(chain_id, &id, &new_phone.address());
    state
        .apply(
            &tx(
                chain_id,
                &relay,
                2,
                Payload::InitiateRecovery {
                    id,
                    new_key: new_phone.address(),
                    guardian_sigs: vec![
                        (g2.public.clone(), g2.sign(&restore)),
                        (g3.public.clone(), g3.sign(&restore)),
                    ],
                },
            ),
            &ctx(5),
        )
        .unwrap();
    println!(
        "  2 gardiens co-signent la restauration vers {} ; fenetre ouverte (~3 jours)",
        short(&new_phone.address())
    );

    // Finalizing during the window is refused (someone could still veto).
    let early = tx(chain_id, &relay, 3, Payload::FinalizeRecovery { id });
    match state.apply(&early, &ctx(6)) {
        Err(e) => println!("  finalisation refusee pendant la fenetre: {e}"),
        Ok(()) => unreachable!("window should still be open"),
    }

    // ~3 days later, no one contested → finalize rotates the controller.
    let finalize = tx(chain_id, &relay, 3, Payload::FinalizeRecovery { id });
    state
        .apply(&finalize, &ctx(5 + econ::RECOVERY_WINDOW_BLOCKS))
        .unwrap();
    let idr = state.identity(&id).unwrap();
    println!("  ~3 jours plus tard, personne n'a conteste -> FINALISATION");
    println!(
        "  identite {} restauree : nouveau controleur {}, {} appareils (MEME adresse d'identite)",
        short(&id),
        short(&idr.current_key),
        idr.devices.len()
    );

    println!("\n=== recovery-demo OK: le delai de contestation dejoue le vol ; la vraie perte se repare, l'ancrage survit ===");
}
