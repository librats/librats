//! Two nodes in one process, over the loopback.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use librats::{CloseReason, Config, Error, LogLevel, Node, PeerId, Transport, Transports};

const TIMEOUT: Duration = Duration::from_secs(15);

fn quiet() {
    librats::set_log_level(LogLevel::Error);
}

fn recv<T>(rx: &Receiver<T>, what: &str) -> T {
    rx.recv_timeout(TIMEOUT).unwrap_or_else(|_| panic!("no {what} within {TIMEOUT:?}"))
}

/// A sender a handler can own: `Sender` is `Send + Sync`, but a `Mutex` keeps
/// this working on any toolchain.
fn sink<T: Send + 'static>() -> (impl Fn(T) + Send + Sync + 'static, Receiver<T>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    (move |v| drop(tx.lock().unwrap().send(v)), rx)
}

fn config() -> Config {
    Config { protocol: Some("librats-rust-test/1".into()), ..Default::default() }
}

/// A listening server and a dial-only client, connected. `set_up` runs before
/// either starts.
fn connected_pair(set_up: impl FnOnce(&Arc<Node>, &Arc<Node>)) -> (Arc<Node>, Arc<Node>) {
    quiet();
    let server = Arc::new(Node::new(&config()).unwrap());
    let client = Arc::new(Node::new(&Config { dial_only: true, ..config() }).unwrap());
    set_up(&server, &client);
    let (connected, on_connected) = sink();
    client.on_peer_connected(connected).unwrap();
    server.start().unwrap();
    client.start().unwrap();
    let port = server.listen_port().expect("a started server listens");
    client.connect("127.0.0.1", port).unwrap();
    let peer: PeerId = recv(&on_connected, "handshake");
    assert_eq!(peer, server.local_id());
    (server, client)
}

#[test]
fn handshake_echo_and_disconnect() {
    let (disconnected, on_disconnected) = sink::<(PeerId, CloseReason)>();
    let (echoed, on_echo) = sink::<Vec<u8>>();
    let (server, client) = connected_pair(|server, client| {
        // The first handler of a channel has to exist before start.
        server.on_message("chat", |_, _| {}).unwrap();
        client.on_message("chat", move |_, data| echoed(data.to_vec())).unwrap();
        client.on_peer_disconnected(move |peer, reason| disconnected((peer, reason))).unwrap();
    });

    // A handler added after start, on a channel that already has one, also
    // receives; this one echoes. It holds the server weakly.
    let weak = Arc::downgrade(&server);
    server
        .on_message("chat", move |peer, data| {
            if let Some(server) = weak.upgrade() {
                server.send(peer, "chat", data).unwrap();
            }
        })
        .unwrap();

    let info = client.peer_info(server.local_id()).unwrap();
    assert_eq!(info.address.map(|a| a.port()), server.listen_port());
    assert!(matches!(info.transport, Transport::Udp | Transport::Tcp));
    assert_eq!(client.peers(), vec![server.local_id()]);
    assert_eq!(client.peer_count(), 1);

    let text = "hello from rust, привет 👋".as_bytes();
    client.send(server.local_id(), "chat", text).unwrap();
    assert_eq!(recv(&on_echo, "echo"), text);
    assert!(client.is_writable(server.local_id()));

    // An empty message is a message too.
    client.send(server.local_id(), "chat", &[]).unwrap();
    assert_eq!(recv(&on_echo, "empty echo"), b"");

    client.disconnect(server.local_id()).unwrap();
    assert_eq!(recv(&on_disconnected, "disconnect"), (server.local_id(), CloseReason::Local));
    assert_eq!(client.peer_count(), 0);
    assert_eq!(client.disconnect(server.local_id()), Err(Error::NoSuchPeer));
}

#[test]
fn every_channel_handler_runs_and_a_panic_stays_in_its_handler() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (got, on_got) = sink::<Vec<u8>>();
    let (server, client) = connected_pair(|server, _| {
        server.on_message("c", |_, data| if data == b"boom" { panic!("handler panic (expected by this test)") }).unwrap();
        let calls = calls.clone();
        server
            .on_message("c", move |_, data| {
                calls.fetch_add(1, Ordering::SeqCst);
                got(data.to_vec());
            })
            .unwrap();
    });
    client.send(server.local_id(), "c", b"boom").unwrap();
    assert_eq!(recv(&on_got, "first message"), b"boom");
    client.send(server.local_id(), "c", b"still alive").unwrap();
    assert_eq!(recv(&on_got, "second message"), b"still alive");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn json_messages() {
    let (every, on_every) = sink::<String>();
    let (once, on_once) = sink::<String>();
    let (server, client) = connected_pair(|server, client| {
        server.enable_json().unwrap();
        client.enable_json().unwrap();
        server.on_json("greeting", move |_, json| every(json.to_owned())).unwrap();
        server.once_json("greeting", move |_, json| once(json.to_owned())).unwrap();
    });
    let server_id = server.local_id();

    client.send_json(server_id, "greeting", r#"{"text": "hi", "n": 1}"#).unwrap();
    // Compact, with the sender's key order.
    assert_eq!(recv(&on_every, "json"), r#"{"text":"hi","n":1}"#);
    assert_eq!(recv(&on_once, "once json"), r#"{"text":"hi","n":1}"#);

    client.send_json(server_id, "greeting", "2").unwrap();
    assert_eq!(recv(&on_every, "second json"), "2");
    assert!(on_once.recv_timeout(Duration::from_millis(300)).is_err(), "once handler ran twice");

    // Reliable messages arrive in order, so once the marker is in, "3" has
    // been dispatched too, to nobody.
    let (marker, on_marker) = sink::<()>();
    server.on_json("marker", move |_, _| marker(())).unwrap();
    server.off_json("greeting").unwrap();
    client.send_json(server_id, "greeting", "3").unwrap();
    client.send_json(server_id, "marker", "null").unwrap();
    recv(&on_marker, "marker");
    assert!(on_every.try_recv().is_err(), "handler ran after off_json");

    // Registering again after off_json routes the type again.
    let (again, on_again) = sink::<String>();
    server.on_json("greeting", move |_, json| again(json.to_owned())).unwrap();
    client.broadcast_json("greeting", "[4]").unwrap();
    assert_eq!(recv(&on_again, "json after re-registering"), "[4]");

    assert_eq!(client.send_json(server_id, "greeting", "{not json"), Err(Error::InvalidArgument));
}

#[test]
fn file_transfer() {
    let dir = std::env::temp_dir().join(format!("librats-rust-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("tmp-a")).unwrap();
    std::fs::create_dir_all(dir.join("tmp-b")).unwrap();
    let source = dir.join("source.bin");
    let dest = dir.join("received.bin");
    let body: Vec<u8> = (0..512 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    std::fs::write(&source, &body).unwrap();

    let progress_events = Arc::new(AtomicUsize::new(0));
    let (completed, on_complete) = sink::<librats::FileCompletion>();
    let (server, client) = connected_pair(|server, client| {
        server.enable_file_transfer(dir.join("tmp-a")).unwrap();
        client.enable_file_transfer(dir.join("tmp-b")).unwrap();
        // Accept from inside the handler, through the node held weakly.
        let weak = Arc::downgrade(server);
        let dest = dest.clone();
        server
            .on_file_offer(move |offer| {
                assert_eq!(offer.name, "source.bin");
                assert_eq!(offer.size, 512 * 1024);
                assert!(!offer.is_directory);
                if let Some(server) = weak.upgrade() {
                    server.accept_file(offer.peer, offer.transfer_id, &dest).unwrap();
                }
            })
            .unwrap();
        let progress_events = progress_events.clone();
        server.on_file_progress(move |_| {
            progress_events.fetch_add(1, Ordering::SeqCst);
        }).unwrap();
        server.on_file_complete(move |c| completed(c.clone())).unwrap();
    });

    let id = client.send_file(server.local_id(), &source).unwrap();
    assert!(id > 0);
    let completion = recv(&on_complete, "file completion");
    assert!(completion.success);
    assert_eq!(completion.transfer_id, id);
    assert_eq!(std::fs::read(&dest).unwrap(), body);
    assert!(progress_events.load(Ordering::SeqCst) > 0);

    assert_eq!(client.send_file(server.local_id(), dir.join("missing")), Err(Error::NotFound));
    assert_eq!(server.cancel_transfer(client.local_id(), 999), Err(Error::NotFound));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pubsub() {
    let (got, on_got) = sink::<(PeerId, Vec<u8>)>();
    let (server, client) = connected_pair(|server, client| {
        server.enable_pubsub().unwrap();
        client.enable_pubsub().unwrap();
        server.subscribe("rooms/test", |_, _| unreachable!("replaced before any message")).unwrap();
    });
    // Subscribing again replaces the handler.
    let client_id = client.local_id();
    server
        .subscribe("rooms/test", move |peer, data| {
            if peer == client_id {
                got((peer, data.to_vec()));
            }
        })
        .unwrap();
    client.subscribe("rooms/test", |_, _| {}).unwrap();

    // Subscriptions are announced asynchronously and the mesh forms on the
    // heartbeat: publish until one gets through.
    let deadline = Instant::now() + TIMEOUT;
    let (peer, data) = loop {
        client.publish("rooms/test", b"ping").unwrap();
        if let Ok(message) = on_got.recv_timeout(Duration::from_millis(250)) {
            break message;
        }
        assert!(Instant::now() < deadline, "no publish got through");
    };
    assert_eq!((peer, data.as_slice()), (client.local_id(), &b"ping"[..]));

    server.unsubscribe("rooms/test").unwrap();
    while on_got.try_recv().is_ok() {}
    client.publish("rooms/test", b"after").unwrap();
    assert!(on_got.recv_timeout(Duration::from_millis(500)).is_err(), "handler ran after unsubscribe");
}

#[test]
fn misuse_is_an_error() {
    quiet();
    assert_eq!(
        Node::new(&Config { transports: Transports::NONE, ..config() }).unwrap_err(),
        Error::Create
    );
    assert_eq!(
        Node::new(&Config { preferred_transport: Transport::Relay, ..config() }).unwrap_err(),
        Error::Create
    );
    assert_eq!(
        Node::new(&Config { transports: Transports::UDP, preferred_transport: Transport::Tcp, ..config() })
            .unwrap_err(),
        Error::Create
    );
    assert_eq!(Node::new(&Config { protocol: Some("a\0b".into()), ..config() }).unwrap_err(), Error::InvalidArgument);

    let node = Node::new(&config()).unwrap();
    assert!(!node.is_running());
    assert_eq!(node.listen_port(), None);
    assert_eq!(node.publish("t", b"x"), Err(Error::NotEnabled));
    assert_eq!(node.on_json("t", |_, _| {}), Err(Error::NotEnabled));
    assert_eq!(node.send_file(node.local_id(), "x"), Err(Error::NotEnabled));
    assert_eq!(node.on_message("bad\0channel", |_, _| {}), Err(Error::InvalidArgument));
    assert_eq!(node.rtt(node.local_id()), None);

    node.start().unwrap();
    assert!(node.is_running());
    assert_eq!(node.start(), Err(Error::AlreadyStarted));
    assert_eq!(node.enable_pubsub(), Err(Error::AlreadyStarted));
    assert_eq!(node.on_peer_connected(|_| {}), Err(Error::AlreadyStarted));
    assert_eq!(node.on_message("new", |_, _| {}), Err(Error::AlreadyStarted));
    assert_eq!(node.send(node.local_id(), "c", b"x"), Err(Error::NoSuchPeer));
    assert_eq!(node.peer_info(node.local_id()).unwrap_err(), Error::NoSuchPeer);
    assert!(!node.is_writable(node.local_id()));

    // A configured port that is taken is not fatal: the node walks up to the
    // next free one.
    let port = node.listen_port().unwrap();
    let second = Node::new(&Config { listen_port: port, ..config() }).unwrap();
    match second.start() {
        Ok(()) => assert_ne!(second.listen_port(), Some(port)),
        // The four ports above can be taken too: tests run in parallel, and
        // Windows hands out ephemeral ports in sequence.
        Err(e) => assert_eq!(e, Error::Bind),
    }

    // What a failure was is the Error; what exactly failed, last_error_message().
    let nowhere = Node::new(&Config { bind_address: Some("192.0.2.1".parse().unwrap()), ..config() })
        .unwrap();
    assert_eq!(nowhere.start(), Err(Error::Bind));
    assert!(librats::last_error_message().contains("192.0.2.1"), "{}", librats::last_error_message());

    // A stopped node starts again on a port of its own.
    node.stop().unwrap();
    assert!(!node.is_running());
    assert_eq!(node.listen_port(), None);
    node.start().unwrap();
    assert!(node.listen_port().is_some());
}

/// Dropping the last reference inside the node's own handler must neither
/// deadlock nor leak: the node is torn down on another thread, and its handlers
/// are freed after that.
#[test]
fn released_inside_its_own_handler() {
    struct SetOnDrop(Arc<AtomicBool>);
    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let freed = Arc::new(AtomicBool::new(false));
    let (in_handler, on_in_handler) = sink::<Result<(), Error>>();
    let release = Arc::new(Mutex::new(()));
    let held = release.lock().unwrap();

    let (server, client) = connected_pair(|_, _| {});
    let weak = Arc::downgrade(&server);
    drop(server);
    // Only `server` (through `weak`) is torn down here; re-create the pair
    // with the handler instead.
    assert!(weak.upgrade().is_none());
    drop(client);

    quiet();
    let server = Arc::new(Node::new(&config()).unwrap());
    let client = Node::new(&Config { dial_only: true, ..config() }).unwrap();
    let weak = Arc::downgrade(&server);
    let guard = SetOnDrop(freed.clone());
    let release_wait = release.clone();
    server
        .on_peer_connected(move |_| {
            let _guard = &guard;
            let Some(node) = weak.upgrade() else { return };
            in_handler(node.stop());
            // Wait until the test has dropped its own reference, so `node`
            // is the last one and goes away right here.
            drop(release_wait.lock().unwrap());
            drop(node);
        })
        .unwrap();
    server.start().unwrap();
    client.start().unwrap();
    client.connect("127.0.0.1", server.listen_port().unwrap()).unwrap();

    assert_eq!(recv(&on_in_handler, "handler"), Err(Error::InsideHandler));
    drop(server);
    drop(held);

    let deadline = Instant::now() + TIMEOUT;
    while !freed.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the node was not torn down");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn version() {
    assert!(!librats::version().is_empty());
    assert!(librats::version().split('.').count() >= 3);
}

#[allow(dead_code)]
fn assert_send_sync() {
    fn is<T: Send + Sync>() {}
    is::<Node>();
    is::<Sender<()>>();
}
