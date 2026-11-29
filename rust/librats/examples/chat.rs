//! A terminal chat over librats.
//!
//! ```text
//! cargo run --example chat -- 7000                   # first terminal
//! cargo run --example chat -- 7001 127.0.0.1:7000    # second terminal
//! ```
//!
//! Every line typed is sent to every connected peer. Nodes on the same LAN also
//! find each other over mDNS, with no address given.

use std::io::BufRead;

use librats::{Config, LogLevel, Node};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().map(|p| p.parse()).transpose()?.unwrap_or(0);
    let dial = args.next();

    librats::set_log_level(LogLevel::Warn);
    let node = Node::new(&Config {
        protocol: Some("librats-chat/1".into()),
        listen_port: port,
        ..Default::default()
    })?;
    node.enable_mdns()?;
    node.on_peer_connected(|peer| println!("* {peer:.12} joined"))?;
    node.on_peer_disconnected(|peer, reason| println!("* {peer:.12} left ({reason:?})"))?;
    node.on_message("chat", |peer, data| {
        println!("{peer:.12}: {}", String::from_utf8_lossy(data));
    })?;
    node.start()?;
    println!(
        "* {} listening on port {}",
        node.local_id(),
        node.listen_port().unwrap_or_default()
    );

    if let Some(address) = dial {
        let (host, port) = address.rsplit_once(':').ok_or("expected host:port")?;
        node.connect(host.trim_start_matches('[').trim_end_matches(']'), port.parse()?)?;
    }

    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if !line.is_empty() {
            node.broadcast("chat", line.as_bytes())?;
        }
    }
    Ok(())
}
