# librats for Rust

Two crates:

- **`librats`**: the API to use, safe, over the C ABI.
- **`librats-sys`**: the raw FFI declarations. Its build script also compiles
  the C++ core.

```rust
use std::sync::Arc;
use librats::{Config, Node};

let node = Arc::new(Node::new(&Config {
    protocol: Some("myapp/1.0".into()),
    listen_port: 7000,
    ..Default::default()
})?);

node.on_peer_connected(|peer| println!("connected: {peer}"))?;
let weak = Arc::downgrade(&node);           // a handler must not own its node
node.on_message("chat", move |peer, data| {
    println!("{peer}: {}", String::from_utf8_lossy(data));
    if let Some(node) = weak.upgrade() {
        let _ = node.send(peer, "chat", b"got it");
    }
})?;

node.start()?;
node.connect("192.168.1.42", 7000)?;
node.broadcast("chat", b"hello")?;
```

`cargo run --example chat -- 7000` starts a terminal chat. Run a second one
with `-- 7001 127.0.0.1:7000`.

## Status

The crate covers every node call in the C ABI:

- the node itself, plus messaging with live messages and path statistics;
- discovery: DHT, mDNS, peer exchange;
- NAT traversal: port mapping, hole punching, relays;
- pub/sub, JSON messages, file transfer, ping and reconnection;
- BitTorrent, behind the `bittorrent` feature.

How far it has been checked:

- **Windows x64 (MSVC).** It was built and tested there. Its tests run two nodes
  in one process over the loopback:
  - handshake, echo and the disconnect reason;
  - several handlers on one channel, and a handler that panics;
  - JSON (`on`/`once`/`off`);
  - a 512 KiB file transfer compared byte for byte;
  - pub/sub;
  - misuse errors, restarting a stopped node;
  - dropping a node inside its own handler.

  These tests also pass with `--release` and with `--features bittorrent`. A
  test in `librats-sys` compares every C struct's size and field offsets with
  the Rust declarations, as the C compiler lays them out.
- **Linux, macOS.** `.github/workflows/rust.yml` runs the same tests there and
  on Windows, with every change of the crate or the core.
- **Android, iOS.** Not tried. The `cmake` crate configures cross builds, and
  the build script links the right libraries, but nobody has built one.

## Using it

```sh
cargo add librats                         # or: --features bittorrent
```

It needs Rust 1.74 or newer.

The first build compiles the C++ core with CMake. It needs CMake 3.25 or newer
and a C++20 compiler: MSVC 19.44 (Visual Studio 2022 17.14) or newer, GCC 14+,
Clang 19+ or Xcode 16+. The `cmake` crate reads `CC` / `CXX`, so on a Linux whose
default `g++` is older (Ubuntu 24.04) build with `CC=gcc-14 CXX=g++-14`. On Windows, the build uses
the Visual Studio that Rust's MSVC toolchain already needs. The core is built once per
profile and cached in `target/`. It is optimised even in a debug build, and
linked statically: librats, libdegitx's archives and the system libraries, in the
order the install's `lib/pkgconfig/rats.pc` lists them.

The published `librats-sys` carries the core's sources. To follow the repository
instead, depend on it:

```toml
[dependencies]
librats = { git = "https://github.com/DEgITx/librats" }
# or: librats = { path = "../librats/rust/librats" }
```

The core is built on libdegitx, the repository's `external/libdegitx` git
submodule. Cargo fetches submodules of a git dependency by itself; a path
dependency needs a checkout made with `git clone --recursive` (or
`git submodule update --init`).

**Order.** The configuration is fixed when the node is created. Next, call the
`enable_…` methods and register the node-level handlers, then call `start()`.
The library reads those tables from its I/O threads without a lock. So once the
node runs, `enable_…` calls and node-level handlers return
`Err(Error::AlreadyStarted)`. A few things work at any time: more `on_message`
handlers on a channel that already has one, the JSON handlers, and pub/sub
subscriptions.

**Handlers and threads.** Handlers are plain closures (`Fn + Send + Sync`). They
run on the library's I/O threads (file progress and completion on a thread of the
node's pool), one event at a time per thread, so a slow
handler holds up every peer on that thread. To do real work, send the event to a
thread or an async runtime of your own. An `std::sync::mpsc` or
`tokio::sync::mpsc` sender inside the closure is enough. A handler that panics
loses that one event; the panic does not unwind into the C++ core.

**Data is borrowed.** `on_message` receives `&[u8]` pointing into the receive
buffer, valid for the duration of the call. Nothing is copied unless you copy
it. Outbound, `send` copies the bytes into the peer's queue before returning.

**Lifetime.** Every method takes `&self`, and `Node` is `Send + Sync`: share it
with an `Arc`. Dropping the node stops it and closes its connections. The node
owns its handlers, so a handler that holds an `Arc<Node>` keeps it alive forever.
Hold a `Weak` instead, as in the example above. Two cases from inside the node's
own handler, where stopping would join the thread that runs the handler:

- `stop()` returns `Err(Error::InsideHandler)`.
- If the last `Arc` is dropped there, the node is torn down on a new thread.

**Errors.** Every fallible call returns `librats::Result`. Two errors are worth
knowing:

- `Error::Declined` from `punch` and `connect_via_relay` means there was nothing
  to try. From `accept_file` / `reject_file` it means the offer was answered
  already, and from `cancel_transfer` / `pause_transfer` / `resume_transfer` that the transfer
  is not in a state the call applies to (finished, not running, not paused);
  `Error::NotFound` from these means there is no such offer or transfer.
- A string with an interior NUL is `Error::InvalidArgument`, because it cannot
  cross the C ABI.

An `Error` says which kind of failure it was. `librats::last_error_message()`,
read right after the call on the same thread, says what exactly failed and why,
e.g. `listening on TCP 0.0.0.0:8080: address in use (posix 98)`.

**Logging.** The library logs to stderr at `Info`. `set_log_level` and
`set_log_file` change that, and `set_log_callback` hands every record to a
closure instead of stderr, for example to pass it on to the `log` or `tracing`
crate. All three apply to the whole process.

**Backpressure.** `send` returns `Ok` once the message is queued. When sending
in bulk, check `is_writable(peer)` after each send. `false` means stop until
`on_peer_writable`. A sender that ignores it gets the peer dropped with
`CloseReason::SlowConsumer`.

**JSON.** `send_json` takes JSON text and `on_json` hands it back as `&str`. The
crate has no dependencies, so serialise with whatever you already use, for
example `serde_json::to_string` and `serde_json::from_str`. The sender's key
order is kept.

**Peer ids** are `PeerId`, a `Copy` 32-byte key. It works as a map key without
allocating. It is shown and parsed as the same 64 hex characters the other
bindings use.

## Where it differs from the C ABI

The C ABI is the reference for behaviour, with these exceptions:

- **Channel and JSON handlers are dispatched from Rust.** The crate registers
  once per channel and once per JSON type, and hands each message to all of its
  closures. So a channel that has a handler can get more of them while the node
  runs, which `rats_on()` refuses, and a JSON message is serialised once however
  many handlers its type has. A closure removed by `off_json` or `unsubscribe`
  is freed at once; a call in flight keeps its own reference.
- `listen_port()` is `None` while the node is stopped. After `rats_stop()`,
  `rats_listen_port()` still returns the old port.
- `Config::transports = Transports::NONE` is refused. In `rats_config_t` the
  same zero means "both".

## Build configuration

| Variable | Effect |
|----------|--------|
| `LIBRATS_DIR` | Link an installed librats (`<dir>/lib`, `<dir>/include`) instead of building one; a static install is linked as its `lib/pkgconfig/rats.pc` lists, libdegitx's archives included |
| `LIBRATS_LINK` | `static` (default) or `dylib` (a shared librats, the C ABI alone), with `LIBRATS_DIR` |
| `CXXSTDLIB` | The C++ runtime to link, as in the `cc` crate; empty links none |
| `CMAKE`, `CMAKE_GENERATOR`, … | Read by the [`cmake`](https://docs.rs/cmake) crate |

On MSVC the core uses the C runtime Rust links: the DLL one, or the static one
with `-C target-feature=+crt-static`.

## Layout

| Path | What it is |
|------|------------|
| `librats-sys/src/lib.rs` | `extern "C"` declarations of `rats.h`, and the layout test |
| `librats-sys/build.rs`, `layout.c` | build the core with the root `CMakeLists.txt`; the C side of the layout test |
| `prepare-package.py` | copies the core's sources into `librats-sys` for publishing |
| `librats/src/node.rs` | `Node`: lifecycle, peers, messaging, events |
| `librats/src/subsystems.rs` | discovery, NAT traversal, pub/sub, JSON, files, ping, reconnection, BitTorrent |
| `librats/src/handlers.rs` | how C callbacks reach closures, and how long the closures live |
| `librats/src/log.rs` | the log callback |
| `librats/src/config.rs`, `types.rs`, `peer_id.rs`, `error.rs` | configuration, values, ids, errors |
| `librats/tests/node.rs` | two-node tests over the loopback |
| `librats/tests/log.rs` | the log callback |
| `librats/examples/chat.rs` | the terminal chat |

Run the tests from this directory with `cargo test`.

## Publishing

The crates have the version of the librats release they carry. It is in `Cargo.toml`
here, in `[workspace.package]`, and again in `librats/Cargo.toml`, as the version of
`librats-sys` it depends on: raise both before tagging a release. Then, from a clean
checkout of the tag, with the submodule:

```sh
python3 prepare-package.py                          # copy the core's sources into librats-sys
cargo publish --workspace --allow-dirty --dry-run   # build both crates from their archives
cargo publish --workspace --allow-dirty
```

`--allow-dirty` is for the copies, which git does not track; `prepare-package.py`
itself refuses to run with uncommitted changes, and warns when the core or the
version is not the latest release's.
