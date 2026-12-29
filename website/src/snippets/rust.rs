use std::sync::Arc;
use librats::{Config, Node};

// cargo add librats: the first build compiles the C++ core with CMake.
let node = Arc::new(Node::new(&Config {
    protocol: Some("myapp/1.0".into()),
    listen_port: 8080,
    ..Default::default()
})?);

// Handlers run on the I/O threads and borrow the received bytes.
node.on_peer_connected(|peer| println!("connected {peer}"))?;
let weak = Arc::downgrade(&node);   // a handler must not own its node
node.on_message("chat", move |peer, data| {
    println!("{peer}: {}", String::from_utf8_lossy(data));
    if let Some(node) = weak.upgrade() {
        let _ = node.send(peer, "chat", b"got it");
    }
})?;

node.start()?;
node.connect("192.168.1.42", 8080)?;
node.broadcast("chat", b"hello from Rust")?;
