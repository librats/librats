# 🐀 librats

<p align="center"><a href="https://github.com/DEgITx/librats"><img src="https://raw.githubusercontent.com/DEgITx/librats/master/docs/logo.png"></a></p>

[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://isocpp.org/)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![Release](https://img.shields.io/github/release/DEgITx/librats.svg)](https://github.com/DEgITx/librats/releases)
[![npm](https://img.shields.io/npm/v/librats.svg)](https://www.npmjs.com/package/librats)
[![crates.io](https://img.shields.io/crates/v/librats.svg)](https://crates.io/crates/librats)
[![vcpkg](https://img.shields.io/vcpkg/v/librats)](https://vcpkg.io/en/package/librats)
[![Conan Center](https://img.shields.io/conan/v/librats)](https://conan.io/center/recipes/librats)

**A high-performance, lightweight peer-to-peer networking library with C++, C, Node.js, Java, Python, Rust, React Native, Android, and iOS support**

librats is a modern P2P networking library written in C++20, with bindings for C, Node.js, Java, Python, Rust, React Native, and Android, plus an iOS build of the core. It's designed to be fast and light enough for low-power and embedded devices, while staying simple to build on: you start with a tiny core and add exactly the features you need — nothing more.

**Official Website**: [https://librats.com](https://librats.com)

## Used By

Projects and companies building on librats:

<p align="center">
  <a href="https://github.com/librats/rats-search"><img alt="rats-search" height="48" src="https://raw.githubusercontent.com/DEgITx/rats-search/master/resources/rat-logo.png"></a>
  &nbsp;&nbsp;
  <a href="https://github.com/ultravnc/ultravnc-librats"><img alt="uvnc" height="48" src="https://uvnc.com/images/bg_logo2s.gif"></a>
  &nbsp;&nbsp;
  <a href="https://github.com/librats/rasync"><img alt="rasync" height="48" src="https://raw.githubusercontent.com/librats/rasync/master/docs/logo.png"></a>
</p>

<p align="center">
  <i>Using librats in production? <a href="https://github.com/DEgITx/librats/pulls">Open a PR</a> to add your logo here.</i>
</p>

## ✨ Key Features

### **Core**
- **Native C++20** implementation for maximum performance
- **Cross-platform** support (Windows, Linux, macOS, Android, iOS)
- **Shared-nothing reactor** transport — connections are sharded across reactor threads with no cross-thread locking on the hot path
- **TCP *and* UDP as equals** — the same encrypted messages over either wire. The UDP transport is QUIC-shaped on Noise (packets sealed one by one, a stream per traffic lane so a loss in one holds up nothing in another, ACK ranges, RACK, BBRv3, flow control) on one socket shared by all peers, which is what keeps a single NAT mapping open and makes hole punching possible. A dial tries UDP first and races TCP as fallback, so a UDP-hostile network still connects
- **Self-certifying identity**: every node has a Curve25519 keypair; its `PeerId` is the SHA-256 of its public key, which the handshake proves possession of, so peers authenticate each other with no PKI or central authority
- **Stable identity persistence**: point a node at a `data_dir` and its keypair (and therefore its `PeerId`) survives restarts
- **Composable subsystems**: opt-in plugins attached to a `Node`; a bare node neither discovers peers nor reconnects on its own

### **Discovery & Networking**
- **DHT Discovery**: peer discovery over a Kademlia DHT, fully compatible with the **BitTorrent Mainline DHT** — the largest distributed hash table in the world, with **millions of active nodes** (IPv4 + IPv6 / BEP 32)
- **mDNS Discovery**: nodes on the same local network find each other, over IPv4 and IPv6 and on every network the host is on
- **IPv4/IPv6 Dual Stack**: binds dual-stack by default, so a single node accepts both IPv4 and IPv6 peers
- **Peer Exchange (PEX)**: peers gossip known addresses to grow the mesh
- **Automatic Reconnection**: re-dials dropped peers with exponential backoff; targets persist to disk when a `data_dir` is set; a peer whose link was lost (not closed) is dialed again where it was last known, for as long as asked
- **Network-change awareness**: an optional monitor detects interface/route changes and notifies subsystems so they can re-announce and renew port mappings

### **Pub/Sub (GossipSub)**
- **Scalable publish-subscribe** with mesh networking
- **Topic-based communication** with per-topic subscriptions
- **Message validation**: configurable per-topic validators to accept/reject/ignore messages

### **I/O Multiplexing**
- **Platform-optimal polling** behind one abstraction:
  - **Linux** — `epoll` (O(1) per event)
  - **macOS/BSD** — `kqueue` (O(1) per event)
  - **Windows** — AFD polls on an I/O completion port (O(1) per event)

### **File Transfer**
- **Streaming transfers**: files streamed in order over the reliable peer connection — bounded memory regardless of file size
- **Directory transfer**: whole directory trees sent recursively as one transfer
- **Backpressure**: windowed flow control keeps the sender from outrunning the receiver or the link; transfers do not wait for each other
- **Integrity**: a whole-file SHA-256 verified before delivery (each chunk is already authenticated by the encrypted session)
- **Atomic delivery**: data lands in a temp file and is renamed to its destination only after verification
- **Transfer control**: pause, resume, and cancel from either side, with real-time progress callbacks
- **Offer/Accept model**: incoming transfers are offered to the application, which accepts (with a destination) or rejects

### **Security**
- **Noise Protocol encryption** (Noise_XX): Curve25519 key exchange + ChaCha20-Poly1305 AEAD on every connection by default
- **Mutual authentication**: both peers prove possession of the private key behind their `PeerId`
- **Perfect forward secrecy**: per-session ephemeral keys
- **Protocol binding**: your app's `protocol` id (e.g. `"myapp/1.0"`) is bound into the handshake prologue, so nodes from different apps cryptographically cannot cross-connect
- **Plaintext option**: select `Security::Plaintext` for local debugging or trusted networks

### **NAT Traversal**
- **Automatic port forwarding**: built-in **UPnP IGD** and **NAT-PMP** — the `PortMappingService` asks the router to forward the listen port (for TCP *and* UDP, which share it) on startup (both backends run in parallel; whichever the router supports wins), so peers behind a NAT can accept inbound connections with zero manual configuration. Mappings are refreshed automatically, asked for again when the router restarts or the network changes, and removed on `stop()`.
- **UDP hole punching**: when no port forwarding is possible, `HolePunch` reaches a peer behind a NAT by arranging — through a peer both sides already have — that the two dial each other at the same instant, so each side's outbound packet opens the mapping the other's needs. The rendezvous is timed from the round trip itself (no clock synchronisation), and the node learns the external endpoint to advertise from its own mesh rather than from a STUN server
- **Relaying**: for the pairs a punch cannot reach — a symmetric NAT, a network that drops UDP and blocks inbound TCP — `Relay` carries the connection itself through a node both ends already reach. The relay forwards the packets of an end-to-end UDP connection when both legs are UDP, and relays a *byte stream* otherwise; either way the Noise handshake runs end to end and the relay moves ciphertext it cannot read; a circuit that comes up then tries to upgrade itself to a direct link, and the swap costs the application nothing
- **NAT awareness**: several peers' independent views of the node's shared UDP socket say whether its mapping is stable enough to punch through at all (endpoint-independent) or per-destination (symmetric, where punching cannot work) — see `node.nat_status()`
- **STUN**: public-IP discovery used by the DHT (BEP-42 node-id derivation and external-address reporting)

### **Distributed Storage** (optional, requires `RATS_STORAGE`)
- **Key-value storage**: typed string / int64 / double / binary / JSON values
- **Automatic P2P synchronization**: a write goes to every connected peer and on from there to theirs; nodes that connect exchange what they have
- **Last-Write-Wins (LWW)** conflict resolution based on timestamps
- **Disk persistence** in one binary file, replaced as a whole so that a crash leaves the old or the new one
- **Change notifications** for local and remote updates

### **Multi-Language Support**
- **Native C++20**: core implementation with the full feature set
- **C API** (`bindings/rats.h`): clean opaque-pointer C ABI — the foundation for all FFI bindings
- **Node.js**: N-API native addon (`RatsNode`) with TypeScript definitions ([npm package](https://www.npmjs.com/package/librats))
- **Java/Android**: JNI wrapper with a high-level Java API (`com.librats.RatsNode`)
- **Python**: ctypes package with a Pythonic `RatsNode`
- **Rust**: a safe `librats` crate over the C ABI ([crates.io](https://crates.io/crates/librats), [docs.rs](https://docs.rs/librats), [guide](rust/README.md)); its build script compiles the core with CMake
- **Swift (iOS, macOS)**: [`ios/`](ios), a Swift package (`Librats`) over the C ABI, with the core linked in as an `XCFramework`
- **React Native**: [`react-native/`](react-native), a [Nitro Modules](https://nitro.margelo.com) module written once in C++ and shared by iOS and Android, with a TypeScript `RatsNode` on top

## 🚀 Quick Start

One idea runs through the whole library: a small core (`Node`) plus **opt-in subsystems**. A bare `Node` is the secure transport, manual dialing and raw channel messaging. Everything else is a `Subsystem` you add **before** `start()`.

```cpp
librats::NodeConfig config;
config.listen_port = 8080;
librats::Node node(config);

// attach only the capabilities you need
node.add_subsystem(std::make_unique<librats::PubSub>());
node.add_subsystem(std::make_unique<librats::DhtDiscovery>(dht_config));

if (!node.start()) return 1;
```

### Two transports, one API

A connection runs over **TCP or UDP**, and nothing above the transport can tell the difference: same Noise handshake, same messages, same guarantees. UDP is not a lossy shortcut here — librats runs its own QUIC-shaped protocol on datagrams: the Noise handshake travels in the dial's first packets (so a UDP dial is a round trip shorter than TCP's), every packet after it is sealed on its own under its packet number, with its header masked, and each traffic lane is a stream of its own, so a lost packet holds up only the lane it carried. Loss recovery is RFC 9002-style (ACK ranges, RACK with a reorder timer, probe timeouts), congestion control BBRv3 — Reno on request via `NodeConfig::congestion_control` — and flow control a window that auto-tunes from 1 MiB to `NodeConfig::udp_receive_window`, under one memory budget for every connection.

Both are enabled by default and bind the **same port**, so one advertised address is dialable either way. A dial tries UDP first and races TCP alongside it if UDP has not come up within `transport_fallback_ms` — the first handshake to complete wins and the other is dropped. The UDP wire carries a version (6 today): a peer on another one ignores the dial, and the two connect over TCP instead.

UDP is the default first choice because it fits peer-to-peer better: every peer shares one socket, so a NAT holds **one** mapping instead of one per peer; the source port a peer sees is the port it can dial back, which is what makes hole punching possible at all; and no middlebox holds per-connection state that can be exhausted or timed out. TCP remains a first-class equal, and is what the fallback exists for — some networks block or throttle UDP outright.

```cpp
librats::NodeConfig config;
config.enable_tcp            = true;                          // both on by default
config.enable_udp            = true;
config.preferred_transport   = librats::TransportKind::Udp;   // tried first
config.transport_fallback_ms = 1200;                          // 0 = never fall back

librats::Node node(config);
if (!node.start()) return 1;

node.transports();                 // bitmask of what is actually running
node.peers()[0].transport;         // which wire this peer's link uses
```

The examples below use the C++ `Node` API. The equivalent C API (`rats_*`) is shown in the [C API](#c-api-bindingsratsh) section.

### 1. Basic P2P connection

```cpp
#include <librats/node/node.h>
#include <iostream>

using namespace librats;

int main() {
    NodeConfig config;
    config.listen_port = 8080;       // 0 = ephemeral
    config.bind_address = "::";      // dual-stack (IPv6 + IPv4-mapped); the default

    Node node(config);

    // Register events BEFORE start(). They run on a reactor thread.
    node.on_peer_connected([](const Peer& peer) {
        std::cout << "[+] peer connected: " << peer.id().short_hex() << "\n";
    });
    node.on("chat", [](const Peer& peer, ByteView data) {
        std::cout << peer.id().short_hex() << ": "
                  << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << "\n";
    });

    // A call that can fail returns Status (or Result<T>): the error says what failed and why.
    if (Status started = node.start(); !started) {
        std::cerr << "failed to start: " << started.error().message() << "\n";
        return 1;
    }
    std::cout << "node " << node.local_id().short_hex()
              << " listening on " << node.listen_port() << "\n";

    // Dial another peer (non-blocking; connects asynchronously).
    node.connect("127.0.0.1", 8081);

    // Send raw bytes on a named channel to every connected peer.
    node.broadcast("chat", ByteView(std::string("Hello from librats!")));

    std::string line;
    while (std::getline(std::cin, line)) node.broadcast("chat", ByteView(line));

    node.stop();
    return 0;
}
```

### 2. Custom protocol & stable identity

```cpp
NodeConfig config;
config.listen_port = 8080;
config.protocol = "my_app/1.0";       // bound into the handshake — only peers with
                                      // the same protocol id can connect
config.data_dir = "./node-data";      // persist identity.key → stable PeerId across restarts

Node node(config);
if (!node.start()) return 1;

std::cout << "protocol: " << node.protocol() << "\n";
std::cout << "peer id:  " << node.local_id().to_hex() << "\n";
```

Two nodes whose `protocol` id differs cannot complete a handshake — a cheap, cryptographically-enforced way to keep separate apps (or app versions) from cross-connecting. The id is an opaque string compared for exact equality; by convention `"<name>/<version>"`. See [Private Network Formation](#private-network-formation).

### 3. Typed JSON messaging

Attach the `MessageJson` subsystem and reach it through `node.json()`. Payloads are [libdegitx](https://github.com/DEgITx/libdegitx)'s `json::Value` documents.

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/message_json.h>
#include <degitx/json/bind.hpp>

namespace json = degitx::json;

Node node(NodeConfig{/*listen_port=*/8080});
node.add_subsystem(std::make_unique<MessageJson>());

// Handlers are additive and keyed by message type. `from` is the authenticated PeerId.
node.json()->on("chat", [](const PeerId& from, const json::Value& data) {
    std::cout << "[chat] " << from.short_hex() << ": " << data.value("text", "") << "\n";
});

if (!node.start()) return 1;

// Broadcast / direct send. Like Node::send, the bool is backpressure (false: not connected
// or the peer's queue is full).
node.json()->broadcast("chat", json::Value{{"text", "Hello, P2P chat!"}});
node.json()->send(some_peer_id, "chat", json::Value{{"text", "private hi"}});
```

A payload that is not valid JSON is dropped with a warning. For a fixed message shape, bind a struct (`DEGITX_JSON_FIELDS`) and read it with `json::from_value<Chat>(data)`: a wrong field is an error that names it (`text: expected string, got 5`), see `examples/03_typed_messaging.cpp`.

### 4. GossipSub publish-subscribe

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/pubsub.h>

Node node(NodeConfig{8080});
auto* pubsub = node.add_subsystem(std::make_unique<PubSub>());

pubsub->subscribe("news", [](const PeerId& from, const std::string& topic, ByteView data) {
    std::cout << "[" << topic << "] " << from.short_hex() << ": "
              << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << "\n";
});

if (!node.start()) return 1;

pubsub->publish("news", ByteView(std::string("Breaking: librats is awesome!")));

std::cout << "subscribers in 'news': " << pubsub->peers_for_topic("news").size() << "\n";
```

### 5. File and directory transfer

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/file_transfer.h>

Node node(NodeConfig{8080});
auto* files = node.add_subsystem(std::make_unique<FileTransfer>("./downloads"));  // temp dir

// Incoming offers must be accepted (with a destination) or rejected.
files->on_offer([&](const FileTransfer::Offer& offer) {
    std::cout << "[file] offer from " << offer.from.short_hex() << ": " << offer.name
              << " (" << offer.size << " bytes)\n";
    const Status answered = offer.size < 100 * 1024 * 1024
                                ? files->accept(offer.from, offer.id, "./downloads/" + offer.name)
                                : files->reject(offer.from, offer.id);
    if (!answered) std::cerr << answered.error().message() << "\n";
});
files->on_progress([](const FileTransfer::Progress& p) { /* p.bytes_transferred / p.total_bytes */ });
// Transfer ids are allocated by the sender, so a (peer, id) pair is the unique key.
files->on_complete([](const PeerId& peer, uint64_t id, bool ok, const std::string& path) {
    std::cout << "[file] transfer " << id << " from " << peer.short_hex()
              << (ok ? " complete: " : " FAILED: ") << path << "\n";
});

if (!node.start()) return 1;

// Push a file / directory to a connected peer: the transfer id, or why not
// (Errc::not_found for a path that is not a file / directory).
Result<uint64_t> id  = files->send_file(peer_id, "my_file.txt");
Result<uint64_t> dir = files->send_directory(peer_id, "./my_folder");
// Control either side: files->pause(peer, *id) / resume(...) / cancel(...), each a Status
```

### 6. Security

Encryption is **on by default** — every connection runs Noise_XX (Curve25519 + ChaCha20-Poly1305) with mutual authentication. There is nothing to enable.

```cpp
NodeConfig config;
config.listen_port = 8080;
config.security = NodeConfig::Security::Noise;   // default; Plaintext for trusted/debug nets
config.data_dir = "./node-data";                 // persist the Noise keypair → stable PeerId

Node node(config);
if (!node.start()) return 1;
// node.local_id() is derived from the node's static public key; the handshake proves the peer holds the private key.
```

### 7. NAT traversal: port mapping, hole punching, relay

Three subsystems form a ladder. Each one exists for the networks the previous rung cannot reach, and they hand off to each other on their own.

**Rung 1: port mapping.** `PortMappingService` asks the router to forward the listen port on startup, over UPnP IGD and NAT-PMP in parallel. Both TCP and UDP are mapped, since both transports share one port. Mappings are refreshed automatically and removed on `stop()`. When no router answers, it is looked for again after 15 seconds, then less and less often, down to every half hour, and at once when this host's network changes.

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/port_mapping_service.h>

Node node(NodeConfig{8080});
auto* portmap = node.add_subsystem(std::make_unique<PortMappingService>());
if (!node.start()) return 1;

// Public endpoint as seen from outside the NAT (if a mapping succeeded).
// Each protocol is mapped independently; a router may accept one and refuse the other.
if (auto pub = portmap->mapped_public_address(PortMapProtocol::TCP))
    std::cout << "public tcp: " << pub->to_string() << "\n";
if (auto pub = portmap->mapped_public_address(PortMapProtocol::UDP))
    std::cout << "public udp: " << pub->to_string() << "\n";
```

**Rung 2: hole punching.** Where the router forwards nothing (carrier-grade NAT, an office network, UPnP switched off), two peers that cannot be dialed can still reach each other if they dial *at the same moment*: each side's outbound packet opens the mapping the other side needs. `HolePunch` arranges that moment through a peer both already have and times it from the relayed round trip, so no clocks need to agree. The node learns the external endpoint to advertise from the peers it already has rather than from a STUN server.

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/hole_punch.h>

Node node(config);
auto* punch = node.add_subsystem(std::make_unique<HolePunch>());
if (!node.start()) return 1;

// ... once connected to at least one datagram peer (that is where the node
// learns the external endpoint to advertise) ...

// What the mesh says about our own side of the NAT.
switch (node.nat_status().udp_mapping()) {
    case NatMapping::Open:                break;  // directly dialable; no punch needed
    case NatMapping::EndpointIndependent: break;  // punchable
    case NatMapping::EndpointDependent:   break;  // symmetric NAT — a relay is the only way
    case NatMapping::Unknown:             break;  // not enough independent observations yet
}

// Non-blocking; success arrives as an ordinary peer-connected event. A punch that
// does not start says why (already connected, cooling down, symmetric NAT, ...).
if (Status punching = punch->punch(peer_id); !punching)
    std::cout << "not punching: " << punching.error().message() << "\n";
```

Every node involved needs the subsystem, including the one carrying the rendezvous (it forwards a few dozen bytes per punch, only to peers it already holds). You rarely call `punch()` yourself: attach `PeerExchange` alongside and a PEX-learned peer whose address will not dial is punched automatically.

**Rung 3: relay.** A symmetric NAT gives a fresh mapping per destination, so no endpoint either side can advertise is the one the other's packets would arrive on. For those pairs `Relay` routes the connection itself through a node both ends already reach. When both legs are UDP the relay forwards the packets of a UDP connection the two ends run themselves; otherwise what is relayed is a **byte stream** that becomes an ordinary `Connection`. Either way the Noise handshake runs end to end and the relay moves ciphertext it cannot read or forge. Every subsystem works over a relayed peer unchanged; `PeerInfo::transport` is the only thing that says the path is not direct.

```cpp
#include <librats/subsystems/relay.h>
#include <librats/subsystems/hole_punch.h>
#include <librats/subsystems/peer_exchange.h>

Relay::Config relay_config;
relay_config.serve = true;   // ALSO carry other peers' connections; off by default

node.add_subsystem(std::make_unique<Relay>(relay_config));  // provides RelayService
node.add_subsystem(std::make_unique<HolePunch>());          // escalates to it on failure
node.add_subsystem(std::make_unique<PeerExchange>());       // resolves it, if present
```

Attach both and the ladder runs itself: a punch that cannot work hands the target to the relay, and a circuit that comes up keeps trying to punch over the very circuit carrying it. If a direct link lands, the peer table swaps the route at both ends with no disconnect event.

Serving as a relay is opt-in because it spends real bandwidth on somebody else's traffic. A serving node forwards only between peers it already holds (it never dials, so it cannot become an open reflector), refuses to chain circuits, bounds each circuit with an end-to-end credit window and caps it by bytes and duration. The C ABI mirrors the ladder as `rats_enable_port_mapping()`, `rats_enable_hole_punch()` / `rats_punch_peer()` / `rats_nat_mapping()` and `rats_enable_relay()` / `rats_connect_via_relay()`. See [ARCHITECTURE.md](ARCHITECTURE.md) for how the pieces fit.

### 8. Peer discovery (DHT + mDNS) and reconnection

```cpp
#include <librats/node/node.h>
#include <librats/subsystems/dht_discovery.h>
#include <librats/subsystems/mdns_discovery.h>
#include <librats/subsystems/reconnection.h>

NodeConfig config;
config.listen_port = 8080;
config.data_dir = "./node-data";
Node node(config);

// Wide-area discovery via the BitTorrent Mainline DHT (IPv4 + IPv6).
DhtDiscovery::Config dc;
dc.data_dir = config.data_dir;          // co-locate the routing tables with identity + peers
node.add_subsystem(std::make_unique<DhtDiscovery>(std::move(dc)));

// Local-network discovery.
node.add_subsystem(std::make_unique<MdnsDiscovery>());

// Auto-reconnect dropped peers with exponential backoff; persist targets to disk.
ReconnectionService::Config rc;
rc.store_path = config.data_dir + "/peers.txt";
rc.max_attempts = 10;
rc.lost_for = std::chrono::minutes(2);   // a peer lost (not left) is dialed again this long
auto* reconnect = node.add_subsystem(std::make_unique<ReconnectionService>(rc));
reconnect->on_given_up([](const PeerId& id) { /* lost and not back */ });

if (!node.start()) return 1;
reconnect->add(*Address::parse("203.0.113.7:8080"));   // keep this target connected
```

### 9. Liveness (RTT probing)

```cpp
#include <librats/subsystems/ping_service.h>

auto* ping = node.add_subsystem(std::make_unique<PingService>());
if (!node.start()) return 1;
// ...later:
if (auto rtt = ping->last_rtt(peer_id))
    std::cout << "rtt = " << rtt->count() << "ms\n";
```

### 10. Live messages (video, audio, anything worth having only while fresh)

```cpp
using namespace std::chrono_literals;
node.send(peer, "video", ByteView(frame), {150ms});   // live: worth delivering within 150 ms
node.broadcast("video", ByteView(frame), {150ms});
node.on("video", [](const Peer&, ByteView frame) { /* same handler as any message */ });
```

A message with a lifetime is repaired while the repair can still arrive in time and dropped — whole — once
it cannot: it arrives in time or not at all, never in part or twice. It is ordered with nothing (number
your frames), goes ahead of ordinary traffic, and is what keeps a stale backlog from standing in front of
fresh frames after a loss burst or an outage. A source asking for more than the path carries loses whole
frames, not every frame half sent: one that has not started and could no longer leave in time behind
what is queued ahead of it is dropped before it costs anything. Over TCP the same call drops a message
that expires before it is sealed. `PathStats::live_sent` / `live_expired` say how many the sender had to
drop. To hear what became of one in particular, give it a tag: the sender is told the moment it is
delivered (acknowledged; over TCP, written to the stream) or given up on — sooner than the receiver could
say, and for one dropped before a byte of it left, the only word there is:

```cpp
node.on_live_outcome(MessageType::App, [](const Peer& peer, uint64_t tag, bool delivered) {
    if (!delivered) { /* frame `tag` never reached `peer`: send it a keyframe */ }
});
SendOptions keyframe{150ms};
keyframe.tag = frame_number + 1;   // any nonzero value of the sender's
node.send(peer, "video", ByteView(frame), keyframe);
```

Live messages leave nearest deadline first — unless they are given ranks: a lower rank goes ahead of a
higher one whatever their deadlines, so a call's sound need not wait behind a keyframe's few hundred
packets, nor a keyframe behind the frames that depend on it:

```cpp
SendOptions sound{100ms};                      // rank 0, the default: first
SendOptions picture{150ms};
picture.rank = keyframe ? 1 : 2;               // up to SendOptions::kLiveRanks - 1
```

From C:
`rats_send(node, peer, "video", data, len, 150)`; a lifetime of 0 is the ordinary reliable send. (Tags,
their outcomes and ranks are C++ only for now.)

### 11. Distributed storage (requires `RATS_STORAGE`)

```cpp
#include <librats/storage/storage.h>

auto* storage = node.add_subsystem(std::make_unique<StorageManager>());
if (!node.start()) return 1;

Status stored = storage->put("greeting", "hello");   // replicated to connected peers (Last-Write-Wins)
if (auto v = storage->get_string("greeting")) std::cout << *v << "\n";
```

On connect the two sides exchange a full snapshot, streamed in bounded chunks
paced against each link's send queue, so a database far larger than that queue
syncs without the peer being dropped as a slow consumer. `StorageConfig` tunes
the two sizes that matter — `max_value_size` (1 MiB) and `sync_batch_bytes`
(256 KiB); both must stay under a quarter of `NodeConfig::send_queue_limit`, and
both are clamped to that assumption for the default 8 MiB queue.

While the node runs, a change is written to disk soon after it was made. A file that
is there but cannot be read (damaged, or written by a later version) is never
overwritten: `node.start()` fails and says what is wrong with it.

## 📖 API Documentation

### `Node` — the entry point

`Node` (in `node/node.h`) owns the reactor pool, the security provider, the peer directory and the message router. `connect`/`send`/`broadcast` are non-blocking and thread-safe; event callbacks run on a reactor thread, so **register them before `start()`**.

**Errors.** A call that can fail returns `librats::Status`, or `Result<T>` when it has a value to give — the error model of [libdegitx](https://github.com/DEgITx/libdegitx) (`core/result.h`; the API mirrors `std::expected`). Branch on the category, `error == Errc::not_found`; `error.message()` says what failed and why, with the OS error where there is one. librats throws nothing. What is not a failure stays out of it: `send()` returning whether the peer still has room is backpressure, a lookup that finds nothing is `std::optional`.

```cpp
// Construction
explicit Node(NodeConfig config);

// Lifecycle
Status start();                // open listener + reactors + subsystems; the bind error,
                               // or the first subsystem's that cannot start (nothing left running)
void stop();                   // stop subsystems (reverse order), close connections, join

// Identity & protocol
const PeerId&      local_id() const;          // our self-certifying id (derived from the public key)
uint16_t           listen_port() const;       // actual bound port (when config requested 0)
const std::string& protocol() const;          // app protocol id bound into the handshake
uint8_t            transports() const;        // bitmask of the transports actually running
const NatStatus&   nat_status() const;        // what peers report about our own NAT (see §7)

// Subsystems (attach BEFORE start(); the node owns them and returns a non-owning pointer)
template <class T> T* add_subsystem(std::unique_ptr<T> subsystem);
template <class T> T* subsystem();            // typed lookup, nullptr if not attached
MessageJson*          json();                 // shortcut for subsystem<MessageJson>()

// Connections
void   connect(const Address& address);
void   connect(const std::string& host, uint16_t port);
size_t peer_count() const;
std::vector<PeerInfo> peers() const;          // snapshot: id, addresses, direction, transport (direct or relayed)
std::optional<Peer>   peer(const PeerId& id);
std::vector<Address>  observed_addresses() const;  // our addresses as peers report them

// Peer admission limit (0 = unlimited; guards inbound, not our own dials)
size_t max_peers() const;
void   set_max_peers(size_t n);
bool   peer_limit_reached() const;

// Messaging (raw bytes on a named channel). The bool is backpressure: false means
// "queued, but stop and wait for on_peer_writable" — see Backpressure below.
// SendOptions{lifetime} makes a message live — see Live messages below.
bool send(const PeerId& to, std::string_view channel, ByteView payload, SendOptions options = {});
bool broadcast(std::string_view channel, ByteView payload, SendOptions options = {});
bool peer_writable(const PeerId& id) const;      // the same question, without sending
std::optional<PathStats> path_stats(const PeerId& id) const;  // latest path sample, any thread

// Events (additive; run on a reactor thread)
void on_peer_connected(PeerEventHandler cb);     // (const Peer&)
void on_peer_disconnected(PeerDisconnectHandler cb);  // (const PeerId&, CloseReason)
void on_peer_writable(PeerEventHandler cb);      // (const Peer&) — room again
void on_peer_rerouted(PeerEventHandler cb);      // (const Peer&) — moved to another link; say again what you said on connect
void on_peer_path(PeerPathHandler cb);           // (const Peer&, const PathStats&) — see Path statistics
void on_live_outcome(MessageType type, LiveOutcomeHandler cb);  // (const Peer&, tag, delivered) — see Live messages
void on_dial_failed(DialFailedHandler cb);       // (const Address&) — a connect() that never came up
void on(std::string_view channel, MessageHandler cb);  // (const Peer&, ByteView)

// Node-scoped coordination shared with subsystems
EventBus&        events();      // fire-and-forget, one→many (e.g. NetworkChanged)
ServiceRegistry& services();    // targeted capability lookup, one→one
```

#### Backpressure

Sending is non-blocking, so a peer that reads slower than you write is answered by
its queue growing. Three things bound that, and they are the whole contract:

- **`send()` (and `Peer::send()`) returns whether there is still room.** `false`
  means *this message was queued like any other, nothing was dropped* — but stop.
  It is the queue passing its low-water mark (a quarter of
  `NodeConfig::send_queue_limit`, so 2 MiB by default).
- **`on_peer_writable` says the room is back**: it follows every `false`, unless the
  peer disconnects first. `peer_writable()` asks the same question without sending.
- **Keep sending regardless and the peer is dropped**, with
  `CloseReason::SlowConsumer` handed to `on_peer_disconnected` so you can tell that
  apart from a peer that simply left. It takes offering *another* message while the
  queue is still over `send_queue_limit`; the mark is never charged against the
  message that crosses it, so **a single message of any size is always queued** —
  one large frame on a healthy connection is not a slow consumer. The only hard
  limit on one message is the 64 MiB wire block, past which `send()` refuses
  outright (returning `false`, connection untouched) because no amount of waiting
  would ever make it fit.

The same three are in the C ABI: `rats_peer_writable()`, `rats_on_peer_writable()`,
and the `rats_close_reason_t` handed to `rats_on_peer_disconnected()`.

#### Ordering and priority

A connection carries every subsystem's traffic at once, so it keeps one queue per
**lane** — your application's messages are one lane, and each subsystem (gossip,
file transfer, ping, …) is another. That sets the ordering guarantee:

- **Everything you send with `send()`/`broadcast()` arrives in the order you sent
  it**, across all channels — a "done" on one channel sent after data on another
  arrives after that data.
- **Subsystem traffic is scheduled around it.** A subsystem's own messages keep
  their order, but may overtake yours or fall behind them.

Which lane goes next is decided by priority, and within a priority by turns:

| Priority | Lanes |
|----------|-------|
| 1 (first) | the node's own control plane (`identify`) |
| 2 | ping, hole-punch and rendezvous introductions, media and remote-input control — small and timing-sensitive |
| 3 | live messages (`SendOptions::lifetime`), whatever their lane |
| 4 | your messages, gossip, typed messages, peer exchange, storage, relayed circuits |
| 5 (last) | file transfer |

Lanes of the same priority take turns, one message each, so a subsystem with a
deep backlog cannot starve your messages (or the other way round).

Over **UDP** the choice is made for every packet as it is built, and each lane is a
stream of its own: a ping queued behind megabytes of file goes out in the next
packet, and a lost piece of the file holds up only the file — the lanes are
delivered independently at the far end too. Over **TCP** one byte stream carries
them all: a message is encrypted only at the moment it is written, which is what
keeps everything still queued free to be overtaken, and the socket holds no more
than `TCP_NOTSENT_LOWAT` (128 KiB) unsent — so a ping there waits behind that much
of a file, not behind the whole send buffer, but a loss on the path still holds up
everything behind it.

#### Path statistics

Backpressure tells a sender it *has* outrun the link. A live sender — an encoder
choosing a bitrate — needs to know *before*, and to size itself to the path rather
than let the queue find the limit: for a frame with a deadline, waiting in a queue
is losing. `PathStats` is what the transport knows about the path to one peer:

| field | |
|---|---|
| `bandwidth_bps` | the congestion controller's estimate (BBR's model; a window per round trip for Reno; the kernel's delivery rate on TCP) — what to size a sender to |
| `app_limited` | the sender was not filling the path, so the estimate is a floor (what was used), not the path's capacity — the normal state of a sender that keeps to it |
| `queued_bytes` | accepted for the peer and not yet sent: what a new message waits behind. `queued_bytes * 8 / bandwidth_bps` is that wait in seconds |
| `srtt_us`, `min_rtt_us` | smoothed and lowest round trip; their difference is the queue standing on the path |
| `loss` | share of bytes lost over the last sampling interval |
| `pacing_bps`, `bytes_in_flight`, `bytes_delivered`, `bytes_lost` | the rest of the sender's state |

`on_peer_path` delivers a sample of every connected peer each
`NodeConfig::path_sample_ms` (100 ms when 0) on a reactor thread, and registering
it is what turns sampling on; `path_stats()` answers the latest sample from any
thread. Sampling costs nothing when nobody asks. Over UDP the figures are the
stream's own; over TCP they come from the kernel (`TCP_INFO`, Linux and Android). A TCP
peer elsewhere, like one over a relayed byte stream, has no figures for the path
itself: they stay 0, and its sample carries only `queued_bytes` and the live
counters, which the sender keeps on every link. C ABI:
`rats_path_stats()`, `rats_on_peer_path()`, `rats_config_t::path_sample_ms`.
`bench_path --realtime` measures live video against a modelled path, with a source
that steers by these figures and one that does not.

### `NodeConfig`

```cpp
struct NodeConfig {
    // Listening
    uint16_t    listen_port = 0;            // 0 = ephemeral; ignored if !enable_listen
    bool        enable_listen = true;       // false = dial-only (no listener)
    std::string bind_address = "";          // "" / "::" dual-stack, "0.0.0.0", or an IP literal

    // Transports (see "Two transports, one API")
    bool          enable_tcp = true;
    bool          enable_udp = true;
    TransportKind preferred_transport = TransportKind::Udp;  // tried first
    uint32_t      transport_fallback_ms = 1200;              // start the other one after this; 0 = never

    // Resources
    size_t      reactor_threads = 1;        // 1 handles thousands of peers; more shards cores
    size_t      max_peers = 0;              // 0 = unlimited (guards inbound only)
    size_t      send_queue_limit = 0;       // per-peer send queue before SlowConsumer; 0 = 8 MiB
    size_t      udp_receive_window = 0;     // ceiling one UDP connection's flow-control window grows to; 0 = 16 MiB
    size_t      udp_receive_budget = 0;     // out-of-order bytes all UDP connections may hold; 0 = 64 MiB
    std::chrono::milliseconds udp_idle_timeout{0};  // a silent peer's connection closed as lost; 0 = 45 s
    uint32_t    path_sample_ms = 0;         // path sampling period; 0 = only with on_peer_path (100 ms)

    // Identity & security
    enum class Security { Noise, Plaintext };
    Security    security = Security::Noise; // Noise_XX by default
    std::string protocol = "librats/1.0";   // app id bound into the handshake; must match to connect
    std::string data_dir = "";              // "" = ephemeral identity; else identity.key persists

    bool        enable_network_monitor = true;  // watch host network changes → NetworkChanged
};
```

### Subsystems

Each subsystem is attached with `node.add_subsystem(std::make_unique<T>(...))` **before** `start()`. A bare node has none of these.

| Subsystem | Header | What it adds |
|-----------|--------|--------------|
| `PubSub` | `subsystems/pubsub.h` | GossipSub topics: `subscribe` / `unsubscribe` / `publish`, per-topic validators |
| `MessageJson` | `subsystems/message_json.h` | Typed JSON messaging: `on` / `once` / `off` / `send` / `broadcast`; reached via `node.json()` |
| `FileTransfer` | `subsystems/file_transfer.h` | Push file/dir transfer: `send_file` / `send_directory` / `accept` / `reject` / `pause` / `resume` / `cancel` |
| `DhtDiscovery` | `subsystems/dht_discovery.h` | Wide-area discovery over the BitTorrent Mainline DHT (IPv4 + IPv6) |
| `MdnsDiscovery` | `subsystems/mdns_discovery.h` | Local-network discovery + advertisement |
| `PingService` | `subsystems/ping_service.h` | Periodic liveness ping/pong + `last_rtt(id)` |
| `ReconnectionService` | `subsystems/reconnection.h` | Auto-reconnect with exponential backoff; persistent targets |
| `PortMappingService` | `subsystems/port_mapping_service.h` | UPnP IGD + NAT-PMP automatic port forwarding |
| `HolePunch` | `subsystems/hole_punch.h` | UDP hole punching: two NATed peers dial each other at the same instant, arranged through a peer they share |
| `Relay` | `subsystems/relay.h` | Last-resort connectivity: the connection itself is carried through a peer both ends reach, still encrypted end to end |
| `PeerExchange` | `subsystems/peer_exchange.h` | PEX: gossip known peer addresses to grow the mesh |
| `StorageManager` | `storage/storage.h` | Distributed key-value store (requires `RATS_STORAGE`) |
| `Bittorrent` | `subsystems/bittorrent.h` | BitTorrent client sharing the node's DHT: magnets, .torrent files, uTP, MSE/PE (requires `RATS_BITTORRENT`; attach after `DhtDiscovery`) |

### Logging

librats logs through [libdegitx's `degitx::log`](https://github.com/DEgITx/libdegitx/blob/main/docs/components/log.md), under categories named `rats.<module>` (`rats.node`, `rats.udp`, `rats.dht.find`, …; the full list is in `core/log.h`). A C++ program chooses where the log goes; until it adds a sink, librats prints nothing:

```cpp
#include <degitx/log/log.hpp>

degitx::log::add_sink(degitx::log::console_sink());                // stderr
static_cast<void>(degitx::log::set_levels("info,rats.dht=debug")); // per category; "rats" is all of librats
auto async = degitx::log::AsyncLogging::start(); // optional: a slow sink never holds up a reactor thread
```

Through the C ABI and the bindings, the log goes to the console (logcat on Android) at INFO until `rats_set_log_level` / `rats_set_log_file` / `rats_set_log_callback` say otherwise. Every binding has the three under its own names; the callback hands each record (level, category, one line of text) to the program instead of the console.

### C API (`bindings/rats.h`)

The C ABI every language binding is built on. A `rats_t` is an opaque handle to one node. `rats_config_t` is zero-initialisable — zero in any field is that field's default — so `rats_create(NULL)` or a designated initialiser naming only what you change is a complete config; a config no node could run with makes `rats_create()` return `NULL`. Fallible calls return `rats_error_t` (`RATS_OK == 0`), and `rats_last_error_message()` says what the last failing call on the thread failed at, and why. Subsystems are enabled with their `rats_enable_*()` before `rats_start()`, and node callbacks are registered before it too. Peer ids are 64-char hex; `rats_local_id()` and the other `const char*` results belong to the library, and the arrays from `rats_peer_ids()` / `rats_observed_addresses()` are freed with `rats_strings_free()`.

```c
#include <librats/bindings/rats.h>
#include <stdio.h>

static void on_connected(void* user, const char* peer_id) {
    printf("[+] connected: %s\n", peer_id);
}
static void on_chat(void* user, const char* peer_id, const void* data, size_t len) {
    printf("%s: %.*s\n", peer_id, (int)len, (const char*)data);
}

int main(void) {
    rats_config_t cfg = { .listen_port = 8080, .protocol = "chat/1.0" };
    rats_t node = rats_create(&cfg);
    if (!node) return 1;

    rats_on_peer_connected(node, on_connected, NULL);   /* before start */
    rats_on(node, "chat", on_chat, NULL);
    rats_enable_dht(node, 0, NULL);

    if (rats_start(node) != RATS_OK) return 1;

    rats_connect(node, "127.0.0.1", 8081);
    rats_broadcast(node, "chat", "hello", 5, 0);   /* lifetime 0: reliable */

    /* ... run ... */
    rats_destroy(node);   /* stops it first */
    return 0;
}
```

| Area | Calls |
|------|-------|
| Lifecycle | `rats_create`, `rats_destroy`, `rats_start` / `rats_stop` |
| This node | `rats_local_id`, `rats_protocol`, `rats_listen_port`, `rats_transports`, `rats_nat_mapping`, `rats_observed_addresses` |
| Peers | `rats_connect`, `rats_disconnect`, `rats_peer_count`, `rats_peer_ids`, `rats_peer_info`, `rats_set_max_peers` |
| Messaging | `rats_send` / `rats_broadcast` (reliable or live), `rats_peer_writable`, `rats_path_stats` |
| Callbacks | `rats_on`, `rats_on_peer_connected` / `_disconnected` / `_writable` / `_path`, `rats_on_dial_failed` |
| Discovery, NAT | `rats_enable_{dht,mdns,peer_exchange,port_mapping,hole_punch,relay}`, `rats_punch_peer`, `rats_connect_via_relay` |
| Pub/sub, JSON | `rats_enable_pubsub`, `rats_subscribe` / `rats_publish`; `rats_enable_json`, `rats_on_json` / `rats_send_json` / `rats_broadcast_json` |
| Files | `rats_enable_file_transfer`, `rats_on_file_{offer,progress,complete}`, `rats_send_file` / `rats_send_directory`, `rats_accept_file` / `rats_reject_file`, `rats_{cancel,pause,resume}_file` |
| Ping, reconnect | `rats_enable_ping`, `rats_peer_rtt_ms`; `rats_enable_reconnect`, `rats_add_reconnect` / `rats_remove_reconnect` |
| BitTorrent | `rats_enable_bittorrent`, `rats_bt_add_magnet` / `rats_bt_add_torrent_file` / `rats_bt_remove_torrent` (`RATS_BITTORRENT` builds) |
| Process-wide | `rats_set_log_level` / `rats_set_log_file` / `rats_set_log_callback`, `rats_version` / `rats_version_string` / `rats_abi`, `rats_error_str`, `rats_last_error_message`, `rats_close_reason_str` |

A library built on librats in C++ that offers a C API of its own attaches its subsystem to the
caller's node with `rats_attach_subsystem()` (`bindings/rats_extend.h`, C++ only), before
`rats_start()` and once per name; the node owns it from then on, and the caller keeps the rest of
this API on the same node.

## 🏢 Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│ Application                                                        │
│   composes a Node + exactly the subsystems it needs               │
├──────────────────────────────────────────────────────────────────┤
│ Subsystems (opt-in plugins attached to a Node)                    │
│ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐       │
│ │  PubSub    │ │ MessageJson│ │ FileTransfer│ │ Reconnect  │      │
│ │ (GossipSub)│ │ (typed JSON)│ │  (push)    │ │  Service   │      │
│ └────────────┘ └────────────┘ └────────────┘ └────────────┘       │
│ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐       │
│ │ DhtDiscovery│ │MdnsDiscovery│ │PingService │ │PortMapping │      │
│ │  (Mainline)│ │  (local)   │ │ (liveness) │ │UPnP/NAT-PMP │      │
│ └────────────┘ └────────────┘ └────────────┘ └────────────┘       │
│ ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐       │
│ │ HolePunch  │ │   Relay    │ │PeerExchange│ │StorageMgr  │       │
│ │ (UDP punch)│ │ (circuits) │ │   (PEX)    │ │(RATS_STORAGE)│     │
│ └────────────┘ └────────────┘ └────────────┘ └────────────┘       │
├──────────────────────────────────────────────────────────────────┤
│ Node core                                                         │
│   peer directory · message router · dialer · EventBus · services  │
│   Runtime: the first reactor's event loop and a small thread pool │
├──────────────────────────────────────────────────────────────────┤
│ Security  — Noise_XX (Curve25519 + ChaCha20-Poly1305) / plaintext │
│             over a self-certifying PeerId                          │
├──────────────────────────────────────────────────────────────────┤
│ Transport — shared-nothing reactor pool, per-connection state      │
│             machine; framed blocks over TCP or a relayed circuit,  │
│             QUIC-shaped packets with a stream per lane over UDP    │
├──────────────────────────────────────────────────────────────────┤
│ libdegitx — event loops (epoll · kqueue · AFD polls on an IOCP),   │
│             sockets, crypto, JSON, bencode, logging                │
├──────────────────────────────────────────────────────────────────┤
│ Platform — WinSock2/bcrypt (Windows) · BSD sockets (Linux/macOS)   │
└──────────────────────────────────────────────────────────────────┘
```

The source tree mirrors these layers: `src/librats/core`, `src/librats/util`, `src/librats/wire`, `src/librats/transport`, `src/librats/peer`, `src/librats/security`, `src/librats/node`, `src/librats/subsystems`, `src/librats/dht`, `src/librats/mdns`, `src/librats/nat`, `src/librats/crypto`, `src/librats/bittorrent`, `src/librats/storage`, `src/librats/bindings`.

## Frequently Asked Questions (FAQ)

### Understanding DHT vs peer connections

**librats has two distinct peer systems that serve different purposes:**

| Layer | Protocol | Purpose | Where |
|-------|----------|---------|-------|
| **DHT layer** | UDP (Kademlia) | **Peer discovery** only | `DhtDiscovery` subsystem |
| **Peer connection layer** | TCP or UDP (Noise) | **Message exchange** | `Node` core: `peers()`, `send`, `broadcast` |

**Key points:**
- The **DHT routing table** is NOT your connected peers. It holds DHT nodes (often from the global BitTorrent Mainline DHT) that help you *discover* peers.
- **Peer connections** (`node.peers()`, `node.peer_count()`) are the actual authenticated connections used for communication — over TCP or over the UDP transport, whichever the dial settled on.
- The DHT is for **discovery**, not message routing. For messaging, use the Node core (channels), `MessageJson`, or `PubSub`.

### Private Network Formation

To create a private overlay limited to your application's peers:

1. **Set a unique protocol id before starting:**

```cpp
NodeConfig config;
config.protocol = "my_private_app/1.0";
Node node(config);
node.add_subsystem(std::make_unique<DhtDiscovery>(dht_config));
if (!node.start()) return 1;   // discovery uses a hash derived from your protocol identity
```

2. **How it works:**
   - `DhtDiscovery` derives a discovery hash from your protocol identity and announces under it in the global DHT.
   - Only peers with the **same** `protocol` id discover each other — and even if a stranger dials you, the protocol identity is bound into the Noise handshake, so the connection cannot complete.
   - Once discovered, peers connect over the authenticated channel (UDP first, TCP as fallback) and grow the mesh via Peer Exchange.

3. **Discovery timing:**
   - DHT discovery is asynchronous — initial peers typically appear in 1–30 seconds.
   - For fast local testing, attach `MdnsDiscovery` instead (or as well).

## 🛠️ Building

### Supported Platforms & Language Bindings

#### Native C++ Support

| Platform | Build Environment | Compiler | Status |
|----------|------------------|----------|---------|
| **Windows** (x64, arm64) | Visual Studio | Visual Studio 2022 17.14+ (MSVC 19.44) | ✅ **Fully Supported** |
| **Windows** (x64) | MinGW-w64 | GCC 14+ | 🔶 Builds and passes the tests; not built in CI |
| **Linux** (x64, arm64) | Native | GCC 14+, Clang 19+ | ✅ **Fully Supported** |
| **macOS** 13.3+ | Xcode/Native | Xcode 16+ (Apple Clang 16) | ✅ **Fully Supported** |
| **Android** API 24+ (arm64-v8a, armeabi-v7a, x86_64, x86) | NDK + CMake | NDK r28+ | ✅ **Fully Supported** |
| **iOS** 16.3+ | Xcode + CMake | Xcode 16+ | 🔶 **In Development** |

#### Language Bindings & Wrappers

| Language/Platform | Binding Type | Status | Notes |
|-------------------|--------------|--------|-------|
| **C/C++** | Native Library | ✅ **Fully Supported** | Core implementation with the full feature set |
| **Android (NDK)** | Native C++ | ✅ **Fully Supported** | Android NDK integration with JNI bindings |
| **Android (Java)** | JNI Wrapper | ✅ **Fully Supported** | High-level Java API for Android apps |
| **Node.js** | N-API Addon | ✅ **Fully Supported** | `RatsNode` + TypeScript definitions ([npm](https://www.npmjs.com/package/librats)) |
| **Python** | ctypes Package | ✅ **Fully Supported** | `RatsNode` with context-manager lifecycle |
| **React Native** | Nitro Modules (C++) | 🔶 **In Development** | One C++ implementation for both platforms ([`react-native/`](react-native)); everything the C ABI offers but BitTorrent and storage. The C++ is exercised on a desktop host; not yet run on a device |
| **iOS / Swift** | Swift package over the C ABI | 🔶 **In Development** | `Librats` package ([`ios/`](ios)) covering the C ABI but BitTorrent, with tests that run on the Mac and on a simulator; not yet compiled in this form |
| **Rust** | Crate over the C ABI | ✅ **Fully Supported** | Safe `librats` crate ([crates.io](https://crates.io/crates/librats)) covering every node call of the C ABI, BitTorrent behind a feature. Tested in CI on Windows, Linux and macOS |
| **Go** | CGO Bindings | 📋 **Future** | CGO wrapper for Go applications |
| **C#/.NET** | P/Invoke | 📋 **Future** | .NET bindings for Windows/Linux/macOS |

**Legend:** ✅ Fully Supported · 🔶 In Development · 📋 Planned/Future/Research

Need another language? Anything with a C FFI (Go, C#, Zig, …) binds [`rats.h`](src/librats/bindings/rats.h) the same way the shipped bindings do: one opaque pointer, no C++ across the boundary.

### Prerequisites
- **CMake 3.25+**
- **C++20 compiler**:
  - GCC 14+ (Linux, MinGW). Ubuntu 24.04's default `g++` is GCC 13: install
    `g++-14` and configure with `CC=gcc-14 CXX=g++-14`
  - Clang 19+ (Linux), Xcode 16+ (macOS), Android NDK r28+
  - Visual Studio 2022 17.14+ (Windows)
- **Git**. librats is built on [libdegitx](https://github.com/DEgITx/libdegitx), a
  library of shared C++20 primitives, which is the `external/libdegitx` git submodule:
  clone with `--recursive`, or run `git submodule update --init` in an existing
  checkout. A copy of the sources without it stops at configure time and says so.

### Building on Linux/macOS

```bash
git clone --recursive https://github.com/DEgITx/librats.git
cd librats
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
```

### Building on Windows

```powershell
git clone --recursive https://github.com/DEgITx/librats.git
cd librats
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release
```

### Build Options

```bash
# Disable tests
cmake .. -DRATS_BUILD_TESTS=OFF

# Debug build (the reference client then logs at DEBUG)
cmake .. -DCMAKE_BUILD_TYPE=Debug

# Release build optimized for performance
cmake .. -DCMAKE_BUILD_TYPE=Release
```

### Complete Build Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `RATS_BUILD_TESTS` | `ON` | Build unit tests with GoogleTest |
| `RATS_BUILD_CLIENT` | `ON` | Build the `rats-client` reference/demo application |
| `RATS_BUILD_EXAMPLES` | `OFF` | Build the `examples/` programs |
| `RATS_ENABLE_ASAN` | `OFF` | Enable AddressSanitizer for memory debugging |
| `RATS_ENABLE_TSAN` | `OFF` | Enable ThreadSanitizer for data-race debugging |
| `RATS_ENABLE_UBSAN` | `OFF` | Enable UndefinedBehaviorSanitizer (GCC/Clang), alone or with ASan or TSan |
| `RATS_WARNINGS_AS_ERRORS` | `OFF` | Treat compiler warnings as errors in librats and the embedded libdegitx (CI turns it on) |
| `RATS_BINDINGS` | `ON` | Build the C API bindings for FFI support |
| `RATS_CROSSCOMPILING` | `OFF` | Force cross-compilation flags |
| `RATS_SHARED_LIBRARY` | `OFF` | Build as shared library (.dll/.so/.dylib), for use through the C API; turns tests, client and examples off |
| `RATS_STATIC_LIBRARY` | `ON` | Build as static library (.a/.lib) |
| `RATS_BITTORRENT` | `OFF` | Enable the BitTorrent client: the `Bittorrent` subsystem and `rats_bt_*` in the C API. For `https://` trackers add `-DDEGITX_WITH_OPENSSL=ON` (needs OpenSSL) |
| `RATS_DHT_SPIDER` | `OFF` | Enable DHT spider mode, an info-hash crawler (`DhtClient::set_spider_mode` and the rest of the `spider_*` calls) |
| `RATS_STORAGE` | `OFF` | Enable the distributed key-value storage subsystem |
| `RATS_INSTALL` | `ON` | Generate `install()` rules, the `rats::rats` CMake package and `rats.pc`; a static build installs libdegitx's package with it |
| `RATS_DEGITX_SOURCE_DIR` | `external/libdegitx` | Where libdegitx's sources are, if not in the submodule (another checkout, or a copy a package manager fetched) |

**Examples:**

```bash
# Build as shared library without tests, client or examples
cmake .. -DRATS_SHARED_LIBRARY=ON -DRATS_STATIC_LIBRARY=OFF \
         -DRATS_BUILD_TESTS=OFF -DRATS_BUILD_CLIENT=OFF -DRATS_BUILD_EXAMPLES=OFF

# Build with BitTorrent support and debug symbols
cmake .. -DRATS_BITTORRENT=ON -DCMAKE_BUILD_TYPE=Debug

# Build with distributed storage support
cmake .. -DRATS_STORAGE=ON -DCMAKE_BUILD_TYPE=Release

# Build with all optional features enabled
cmake .. -DRATS_STORAGE=ON -DRATS_BITTORRENT=ON -DRATS_DHT_SPIDER=ON -DCMAKE_BUILD_TYPE=Release

# Cross-compile for Android (requires NDK)
cmake .. -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
         -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 \
         -DRATS_CROSSCOMPILING=ON -DRATS_BUILD_TESTS=OFF

# Build for Apple platforms -- device, simulator and macOS slices in one XCFramework.
# Driven by its own script, not by `cmake ..`, so run it from the repository root.
cd .. && ios/build-xcframework.sh     # -> ios/build/CLibrats.xcframework
```

See [`ios/README.md`](ios/README.md) for the Swift package built on it, and
[`react-native/README.md`](react-native/README.md) for the React Native package.
The Rust crate ([`rust/README.md`](rust/README.md)) needs none of this: its
build script runs CMake itself.

### Integrating librats Into Your Application

#### Method 1: CMake FetchContent (recommended)

```cmake
cmake_minimum_required(VERSION 3.25)
project(MyP2PApp)
set(CMAKE_CXX_STANDARD 20)

include(FetchContent)
FetchContent_Declare(
    librats
    GIT_REPOSITORY https://github.com/DEgITx/librats.git
    GIT_TAG master  # or a specific version/tag
)
set(RATS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_CLIENT OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(librats)

add_executable(my_p2p_app main.cpp)
target_link_libraries(my_p2p_app PRIVATE rats)
```

#### Method 2: CMake add_subdirectory

```bash
# As a git submodule (--init --recursive also fetches librats' own submodule)
git submodule add https://github.com/DEgITx/librats.git external/librats
git submodule update --init --recursive
```

```cmake
set(RATS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_CLIENT OFF CACHE BOOL "" FORCE)
set(RATS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory(external/librats)

add_executable(my_p2p_app main.cpp)
target_link_libraries(my_p2p_app PRIVATE rats)
# Include directories are propagated automatically (use #include <librats/node/node.h>).
```

If your application uses libdegitx itself, make it available **before** adding
librats (`find_package(degitx)` or `add_subdirectory` of your copy): librats then
builds on that copy instead of its own. A program must contain one libdegitx. Two
copies link without an error, so `Node` checks at construction that the libdegitx
it runs on is the one it was compiled against, and aborts with a message if not.

#### Method 3: vcpkg

librats is in the official [vcpkg](https://vcpkg.io/en/package/librats) registry:

```bash
vcpkg install librats
# optional features:
vcpkg install librats[bindings,bittorrent,storage]
```

```cmake
find_package(rats CONFIG REQUIRED)
target_link_libraries(my_p2p_app PRIVATE rats::rats)
```

(The port lives in [`ports/librats/`](ports/librats) in this repository and can also be used as an
overlay port with `vcpkg install librats --overlay-ports=<path-to-librats>/ports`.)

#### Without CMake: `rats.pc`

`cmake --install` also writes `<prefix>/lib/pkgconfig/rats.pc`. A static librats is
not one archive: it needs libdegitx's archives and the system libraries both
use, in a fixed order, and the `Libs` line lists exactly that, derived from the
build's own link graph:

```bash
c++ -std=c++20 app.cpp $(pkg-config --cflags --libs rats)
```

The Node.js addon and the Rust crate read it the same way; the Apple build merges
the archives it lists into the one library of each XCFramework slice.

#### Method 4: Conan

librats is in the official [Conan Center](https://conan.io/center/recipes/librats) repository:

```bash
conan install --requires=librats/4.0.0 --build=missing
# shared library (the C API only, see below):
conan install --requires=librats/4.0.0 -o "librats/*:shared=True" --build=missing
```

or in your `conanfile.txt`:

```ini
[requires]
librats/4.0.0

[generators]
CMakeDeps
CMakeToolchain
```

```cmake
find_package(rats CONFIG REQUIRED)
target_link_libraries(my_p2p_app PRIVATE rats::rats)
```

The package has the C API (`bindings`) on, and BitTorrent (`bittorrent`), the DHT spider
(`dht_spider`) and distributed storage (`storage`) off. To get those, build it from the
[`conanfile.py`](conanfile.py) in this repository:

```bash
conan create . --version 4.0.0 -o "librats/*:bittorrent=True" -o "librats/*:storage=True"
```

#### Static and shared

A **static** librats (the default) is the whole C++ API: its package installs
libdegitx's headers and archives beside its own, and `find_package(rats)` or
`rats.pc` adds them, with the system libraries both use, to the link line — there
is nothing to list by hand.

A **shared** librats (`-DRATS_SHARED_LIBRARY=ON`, Conan's `shared=True`, vcpkg's
dynamic triplets) offers the **C API** (`librats/bindings/rats.h`) alone: it contains libdegitx,
whose headers the C++ API needs and which it does not install, and exports nothing
but what `RATS_API` marks, so it cannot clash with another copy of libdegitx in the
same process. The Python package loads it this way; the other bindings link the
static library into their own module.

### Running Tests

```bash
# In the build directory
ctest -j$(nproc) --output-on-failure

# Or run the test binary directly
./bin/librats_tests
```

### Output Files

After building, you'll find:
- **Library**: `build/lib/librats.a` (static library)
- **Executable**: `build/bin/rats-client` (reference/demo application, built by default; disable with `RATS_BUILD_CLIENT=OFF`)
- **Examples**: `build/bin/examples/*` (the [`examples/`](examples/) programs, if `RATS_BUILD_EXAMPLES=ON`)
- **Tests**: `build/bin/librats_tests` (if `RATS_BUILD_TESTS=ON`)

## 🎯 Usage Examples

### The reference application

`rats-client` (built from `src/main.cpp`, on by default via `RATS_BUILD_CLIENT`) wires up every subsystem so each capability can be tried from one binary. Everything is on unless switched off:

```bash
# Terminal 1: a node on port 8080 with DHT + mDNS discovery, port mapping, hole punching, relay, PEX
./build/bin/rats-client 8080

# Terminal 2: a second node that dials the first (numeric IP), with the DHT switched off
./build/bin/rats-client 8081 --connect 127.0.0.1 8080 --no-dht
```

Options: `--bind <addr>`, `--data <dir>` (stable identity + reconnect store), `--connect <ip> <port>` (repeatable), `--serve-relay` (carry other peers' circuits), and `--no-dht`, `--no-mdns`, `--no-upnp`, `--no-punch`, `--no-relay`, `--no-pex`, `--no-reconnect`, `--no-ping` to switch a subsystem off (`--no-bittorrent`, `--bt-port` with `RATS_BITTORRENT`). Type `/help` once running for the interactive commands: `/peers`, `/connect`, `/sub`, `/unsub`, `/pub`, `/msg`, `/file`, `/punch`, `/relay`, `/reconnect`, `/dhtfind`, `/quit`, and any other line is broadcast as chat.

### Runnable examples

The [`examples/`](examples/) directory holds small, focused programs — one capability each, built on the public `Node` API. They are **off by default**; enable them with `-DRATS_BUILD_EXAMPLES=ON` (add `-DRATS_BITTORRENT=ON` for the BitTorrent one). Binaries land in `build/bin/examples/`.

| Program | Shows |
|---------|-------|
| `chat` | A bare `Node`: encrypted transport + raw channel messaging, manual dialing |
| `pubsub` | The `PubSub` (GossipSub) subsystem — a topic mesh that relays across hops |
| `typed_messaging` | `MessageJson` typed JSON messages, keyed by the authenticated sender |
| `file_transfer` | `FileTransfer` — streaming a file with a SHA-256 integrity check + progress |
| `dht_discovery` | `DhtDiscovery` — automatic peer discovery over the Kademlia DHT |
| `backpressure` | Streaming flat out without being dropped: `send()`'s return value, `on_peer_writable`, and what ignoring them costs |
| `full_chat` | "Batteries-included" chat: DHT + mDNS + PEX discovery, the full NAT ladder (port mapping → hole punching → relay), reconnection, ping and pub/sub — peers find each other with no addresses typed in, from behind a router |
| `c_chat` | The first chat in plain C, over the C API (`rats.h`) |
| `live_messages` | Messages with a lifetime, as for video: late ones are dropped, the rest stay on time |
| `custom_subsystem` | A `Subsystem` of your own, with its own message type |
| `bittorrent_download` | Downloading a magnet link (requires `RATS_BITTORRENT`) |

```bash
cmake -B build -DRATS_BUILD_EXAMPLES=ON && cmake --build build -j

# find each other automatically in the "lobby" room (LAN via mDNS, WAN via DHT):
./build/bin/examples/full_chat 9000 lobby
./build/bin/examples/full_chat 9001 lobby
```

See [`examples/README.md`](examples/README.md) for the full list and per-example usage.

## 🔧 Persistent State

When a node is given a `data_dir`, it co-locates its persistent state there:

- **`identity.key`** — the node's Noise/Curve25519 private key. Loaded on startup (or generated and saved on first run), giving a **stable `PeerId` across restarts**. An empty `data_dir` means a fresh random identity each run. New key files are readable only by their owner (Linux, macOS, Android); on Windows the directory's permissions apply.
- **`peers.json`** — reconnection targets, written by `ReconnectionService` to its `store_path` (`<data_dir>/peers.json` through the C API and the bindings).
- **DHT routing tables** — persisted by `DhtDiscovery` when its `Config::data_dir` is set, so the DHT warm-starts on the next run.

Paths are UTF-8 on every platform, Windows included, here and in the rest of the API.

There is no central `config.json`: configuration is supplied programmatically via `NodeConfig` and each subsystem's `Config`.

## 🚀 Benchmark Performance

librats is **engineered for resource efficiency**, which makes it a good fit for
**low-power devices**, **edge computing** and **embedded systems** where memory
and CPU are the scarce things. It is also built for networks that lose packets.

**Environment**: librats 4.0.1, go-libp2p 0.55.0, rust-libp2p 0.57.1, js-libp2p 3.6.0;
AMD Ryzen AI 9 HX 370, 64 GB RAM, Windows 11, GCC 14.2, Go 1.27.5, Rust 1.100.1,
Node.js 24.21.0. Encryption on everywhere, two processes over loopback, median of 5
runs. Measured December 2026. The method, the programs and every run are in
[`bench/cross`](bench/cross).

### On a network that loses packets

One transfer through an emulated link: 100 Mbit/s, 40 ms round trip, random loss in
each direction. Mbit/s that arrived, more is better:

| Packets lost | librats UDP | go-libp2p QUIC | rust-libp2p QUIC | librats 2.1.4 UDP |
|:--|--:|--:|--:|--:|
| 0 % | 90.4 | **94.0** | 92.3 | 82.3 |
| 0.5 % | **80.1** | 7.7 | 5.8 | 2.5 |
| 1 % | **78.8** | 5.0 | 4.0 | 1.8 |
| 2 % | **76.8** | 3.3 | 2.8 | 1.4 |
| 5 % | **62.9** | 1.7 | 1.3 | 0.7 |

**librats has a more advanced loss recovery algorithm, so it keeps most of the link where
the others lose almost all of it.** At 1 % loss it delivers 16 times more than go-libp2p
and 20 times more than rust-libp2p: a transfer that takes librats a minute takes them a
quarter of an hour or longer. That makes it a good fit for Wi-Fi, mobile networks and
long routes, where some loss is normal.

### Against libp2p

| Metric | librats UDP | librats TCP | go TCP | go QUIC | rust TCP | rust QUIC | js TCP |
|:--|--:|--:|--:|--:|--:|--:|--:|
| **Memory, node started** (MB) | 7.6 | 7.5 | 17.2 | 17.7 | **7.4** | 8.6 | 75.4 |
| **Memory, 100 peers** (MB) | 9.2 | **8.9** | 31.5 | 40.7 | 11.7 | 19.5 | 89.8 |
| **Memory per connected peer** (KB) | 39 | **24** | 135 | 176 | 45 | 104 | 220 |
| **Cold start** (ms) | 19 | **14** | 38 | 36 | 16 | 16 | 445 |
| **CPU per handshake** (ms) | 1.62 | **1.35** | 5.60 | 5.90 | 2.33 | 5.16 | 6.35 |
| **Round trip**, 64 B (µs) | 26 | **22** | 30 | 37 | 34 | 40 | 30 |
| **Small messages**, 256 B (thousand/s) | **2 595** | 1 633 | 126 | 472 | 442 | 574 | 213 |
| **… batched by the application** (thousand/s) | – | – | **4 221** | 719 | 442 | 617 | 998 |
| **Bulk throughput**, 64 KiB (MB/s) | 751 | 703 | **1 194** | 190 | 900 | 519 | 319 |
| **CPU per GB** (s) | 2.81 | 2.24 | **2.07** | 26.37 | 2.31 | 6.13 | 7.35 |

**librats is the lightest once peers connect, and the fastest over UDP in both throughput
tests.**

- **Memory**: a connected peer takes 2 to 3 times less than in rust-libp2p, about 5 times
  less than in go-libp2p and up to 9 times less than in js-libp2p.
- **Connections**: the cheapest handshake and the shortest round trip of all.
- **Small messages**: 4.5 times more per second than the nearest libp2p, with a plain
  `send()` for each. librats joins them on the way out by itself, so there is no batching
  to write. (An application that does write it gets the most from go-libp2p over TCP.)
- **Bulk over UDP**, the transport that gets through NATs: 1.4 times faster than
  rust-libp2p and 4 times faster than go-libp2p. Over TCP those two are ahead.

**From Node.js**, where most js-libp2p users would be coming from (TCP on both sides):

| Metric | librats Node.js binding | js-libp2p |
|:--|--:|--:|
| **Memory, node started** (MB) | **39.1** | 75.4 |
| **Memory per connected peer** (KB) | **20** | 220 |
| **Cold start**, Node.js included (ms) | **84** | 445 |
| **Small messages**, one call each (thousand/s) | **967** | 213 |
| **… batched by the application** (thousand/s) | – | 998 |
| **Bulk throughput**, 64 KiB (MB/s) | **435** | 319 |
| **Round trip**, 64 B, median / p99 (µs) | 48 / **95** | **30** / 256 |

**The same JavaScript gets more out of librats**: half the memory, 11 times less for each
peer, a start 5 times faster, and 4.5 times more small messages without batching them.

### Against librats 2.1.4 (August 2026)

Same machine, same compiler, same programs:

| Metric | 2.1.4 | 4.0.1 | |
|:--|--:|--:|--:|
| **UDP at 1 % loss** (Mbit/s) | 1.8 | 78.8 | **43x** |
| **UDP bulk throughput** (MB/s) | 150 | 751 | **5.0x** |
| **TCP bulk throughput** (MB/s) | 357 | 703 | **2.0x** |
| **Small messages, UDP** (thousand/s) | 175 | 2 595 | **15x** |
| **Small messages, TCP** (thousand/s) | 175 | 1 633 | **9.4x** |
| **Encrypting 8 KiB**, ChaCha20-Poly1305 (MB/s) | 465 | 1 959 | **4.2x** |
| **X25519**, the heavy part of a handshake (µs) | 80.6 | 19.3 | **4.2x** |
| **Memory per UDP peer** (KB) | 27 | 39 | *1.5x more* |

**Transfers got 2 to 5 times faster and small messages 9 to 15 times**, and lossy networks went from
barely usable to normal. The new transport keeps a little more state for each UDP peer,
and still needs 2.7 times less than the nearest QUIC implementation in the table above.

The gain on small messages was measured on Windows and is likely to be smaller on Linux.
Loopback figures are the cost of the code, not a prediction for a network, and results
from different machines do not compare.

The other suites in [`bench/`](bench) measure the parts: cryptography, JSON, bencode,
buffers, the DHT, file transfer and an idle node.

## Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for guidelines on code style, development setup, running tests, and submitting pull requests.

### Quick Start for Contributors

```bash
git clone --recursive https://github.com/DEgITx/librats.git
cd librats
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Debug -DRATS_BUILD_TESTS=ON
make -j$(nproc)
./bin/librats_tests
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

librats is built on [libdegitx](https://github.com/DEgITx/libdegitx) (MIT), which a static build contains; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## 🙏 Acknowledgments

- **libtorrent**: a huge source of inspiration for librats' DHT and BitTorrent stacks. Many algorithmic ideas and improvements — the traversal/lookup algorithm, the ordered-bucket routing table, IP-diversity admission and other hardening details — are borrowed from its battle-tested design. Big thanks to the libtorrent team for their outstanding work.
- **[noise-c](https://github.com/rweather/noise-c)** by Rhys Weatherley / Southern Storm Software: the reference librats' Noise Protocol implementation was written against. Its ChaCha20, SHA-2 and BLAKE2 code, with [curve25519-donna](https://github.com/agl/curve25519-donna) by Adam Langley and [poly1305-donna](https://github.com/floodyberry/poly1305-donna) by Andrew Moon, was librats' crypto through 3.x; noise-c remains the benchmark reference.
- **Contributors**: everyone who has helped make librats better

