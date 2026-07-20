//! Wolf node — entry point.
//!
//! - `wolf-node` — M1 local-chain demo (single process).
//! - `wolf-node net-demo [--blocks N]` — M2: three validator processes on localhost
//!   finalize the same chain over TCP.
//! - `wolf-node validator <i> [--blocks N]` — one networked validator (used by
//!   `net-demo`, or run by hand in three terminals).

mod local_demo;
mod net;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => local_demo::run(),
        Some("validator") => net::validator_cmd(&args[1..]),
        Some("net-demo") => net::orchestrate(&args[1..]),
        Some(other) => {
            eprintln!("commande inconnue: {other}");
            eprintln!("usage: wolf-node [validator <i> [--blocks N] | net-demo [--blocks N]]");
            std::process::exit(2);
        }
    }
}
