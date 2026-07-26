//! Wolf node — entry point.
//!
//! - `wolf-node` — M1 local-chain demo (single process).
//! - `wolf-node net-demo [--blocks N]` — M2: three validator processes on localhost
//!   finalize the same chain over TCP.
//! - `wolf-node validator <i> [--blocks N]` — one networked validator (used by
//!   `net-demo`, or run by hand in three terminals).

mod archive;
mod fraud;
mod local_demo;
mod net;
mod nomad;
mod recovery;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => local_demo::run(),
        Some("validator") => net::validator_cmd(&args[1..]),
        Some("wallet") => net::wallet_cmd(&args[1..]),
        Some("messenger") => net::messenger_cmd(&args[1..]),
        Some("net-demo") => net::orchestrate(&args[1..]),
        Some("chat-demo") => net::chat_orchestrate(&args[1..]),
        Some("persist-demo") => net::persist_orchestrate(&args[1..]),
        Some("vdf-demo") => net::vdf_demo(&args[1..]),
        Some("archive-demo") => archive::run(),
        Some("fraud-demo") => fraud::run(),
        Some("nomad-demo") => nomad::run(),
        Some(other) => {
            eprintln!("commande inconnue: {other}");
            eprintln!(
                "usage: wolf-node [validator <i> [--blocks N] [--die-after K] [--dial-all] [--persist] [--forge] | wallet [--count K] | messenger <me> <peer> [--send K] | net-demo [--blocks N] [--kill i | --revive i | --forge i] | chat-demo | persist-demo | vdf-demo | archive-demo | fraud-demo | nomad-demo]"
            );
            std::process::exit(2);
        }
    }
}
