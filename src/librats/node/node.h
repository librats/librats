#pragma once

/**
 * @file node.h
 * @brief The public entry point: a thin facade that wires the layers together.
 *
 * Node owns the reactor pool, the security provider, the peer table and the
 * message router. It is deliberately thin — it composes the layers and exposes a
 * small async API; the logic lives in those layers, not here. Nor do they show: this
 * header brings none of the transport with it, so a program is compiled against what
 * it uses, and not again when the rest changes.
 *
 * Threading: connect/send/broadcast are non-blocking and thread-safe — they post
 * work to the owning reactor. Event callbacks (on_peer_connected / on(channel,…)
 * / on_peer_disconnected) run on a reactor thread; register them before start().
 *
 * ── What a bare Node does, and what it does NOT ──────────────────────────────
 * A Node on its own is just the secure transport core. Out of the box it gives you:
 *   - an encrypted transport (Noise_XX, or plaintext per NodeConfig::security),
 *     with a self-certifying PeerId and the app protocol bound into the handshake,
 *     over EITHER wire: TCP, or the library's reliable stream over UDP. Both are
 *     offered by default on the same port, and a dial tries the preferred one
 *     (UDP, the better fit for P2P) and races the other after a short delay;
 *   - manual dialing: connect(host, port) / connect(Address) — it never discovers
 *     peers by itself;
 *   - the peer table + admission limit: peers(), peer(), peer_count(), max_peers;
 *   - raw channel messaging: send(to, channel, bytes) / broadcast(channel, bytes)
 *     / on(channel, …);
 *   - peer connect/disconnect events and the node-scoped EventBus + ServiceRegistry;
 *   - host network-change detection (NetworkChanged on the EventBus), if enabled;
 *   - identity persistence (NodeConfig::data_dir → identity.key).
 *
 * Everything else is an opt-in Subsystem you attach with add_subsystem() BEFORE
 * start(): peer discovery (DhtDiscovery, MdnsDiscovery), pub/sub (PubSub), typed
 * JSON messaging (MessageJson), file transfer (FileTransfer), liveness
 * (PingService), NAT port mapping (PortMappingService), automatic reconnection
 * (ReconnectionService), distributed storage (StorageManager). None of these are
 * wired by default — a bare Node neither discovers peers nor reconnects on its own;
 * the application composes exactly the capabilities it wants. This is deliberate:
 * the node stays a small, predictable core, and you pay only for what you attach.
 */

#include "librats/core/address.h"
#include "librats/core/result.h"
#include "librats/node/config.h"
#include "librats/node/nat_status.h"
#include "librats/node/node_context.h" // NodeContext, EventBus, ServiceRegistry
#include "librats/node/peer_network.h"
#include "librats/peer/peer.h"
#include "librats/peer/peer_id.h"
#include "librats/peer/peer_info.h"
#include "librats/util/rats_export.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace librats {

class MessageJson; // subsystems/message_json.h — reached via json(), so node.h needs no JSON header

class RATS_API Node final : public PeerNetwork {
public:
    /// Construct a node from its configuration (see NodeConfig). This only loads
    /// the identity and prepares the layers; no socket is opened until start().
    explicit Node(NodeConfig config);
    /// Stops the node if still running, then releases all resources.
    ~Node() override;

    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    Node(Node&&) = delete; // subsystems and peers hold its address
    Node& operator=(Node&&) = delete;

    /// Attach a subsystem (DHT, GossipSub, PingService…). Call before start();
    /// the node owns it (single ownership), gives it a PeerNetwork on start(), and
    /// stops it on stop(). Returns a non-owning pointer to the just-added subsystem
    /// so the caller can drive its API without a separate get()/move dance — valid
    /// for the node's lifetime:
    ///   auto* files = node.add_subsystem(std::make_unique<FileTransfer>("./dl"));
    template <class T>
    T* add_subsystem(std::unique_ptr<T> subsystem) {
        static_assert(std::is_base_of_v<Subsystem, T>, "T must derive from Subsystem");
        T* raw = subsystem.get();
        own_subsystem(std::move(subsystem)); // upcast to unique_ptr<Subsystem>
        return raw;
    }

    /// Bring the node up: open the listener (if enabled), start the reactor pool,
    /// then start every attached subsystem. Register callbacks and attach
    /// subsystems BEFORE calling this.
    /// @return the failure, with nothing left running: Errc::invalid_state if the
    ///         node is running already, invalid_argument for a config that asks
    ///         to listen on no transport, the bind error (address_in_use,
    ///         permission_denied, address_not_available, … with the OS code) if
    ///         no port could be had, or the error of the first subsystem that
    ///         could not start.
    [[nodiscard]] Status start();
    /// Tear the node down: stop subsystems (reverse order), close all
    /// connections, and join the reactor pool. Safe to call once; idempotent.
    void stop();

    /// Our self-certifying peer identity (the public key peers authenticate).
    const PeerId& local_id() const noexcept override;
    /// The bound listen port (the actual port when the config requested 0). Both
    /// transports share it, so one advertised address is dialable over either.
    uint16_t listen_port() const noexcept override;

    /// Transports this node is actually running, as a PeerTransports bitmask.
    /// May be narrower than the config asked for — a UDP socket that could not be
    /// bound leaves the node TCP-only rather than failing to start.
    uint8_t transports() const noexcept override;

    /// Application protocol identity bound into the handshake (see NodeConfig).
    const std::string& protocol() const noexcept override;

    // — node-scoped coordination, shared by subsystems and the app (see NodeContext) —
    //   events()   : fire-and-forget notifications, one→many (host events, …)
    //   services() : targeted synchronous calls by capability interface, one→one
    EventBus& events() noexcept;
    ServiceRegistry& services() noexcept;

    // — connections —
    /// Dial a peer. Non-blocking: the connection (transport + handshake) completes
    /// asynchronously and surfaces via on_peer_connected. A duplicate or
    /// self-connection is detected and dropped after the handshake.
    ///
    /// The transport is chosen by the dialer (see node/dialer.h): the preferred
    /// one first, the other raced in after NodeConfig::transport_fallback_ms if
    /// the first has not come up. Whichever completes its handshake first wins.
    void connect(const Address& address) override;
    /// @copydoc connect(const Address&)
    void connect(const std::string& host, uint16_t port);

    /// Close the connection to a peer, if it is connected.
    void disconnect(const PeerId& id) override;

    /// Number of currently-established peers.
    size_t peer_count() const noexcept;
    /// Links held as standbys now: duplicates the peer table turned down, kept a
    /// while in case the one they lost to has gone dead (see on_established).
    /// Diagnostics and tests.
    size_t standbys() const;
    /// Snapshot of all established peers (id, addresses, direction, timing).
    std::vector<PeerInfo> peers() const override;
    /// One established peer's, or std::nullopt if it is not connected.
    std::optional<PeerInfo> peer_info(const PeerId& id) const override;
    /// Handle to a connected peer by id, or std::nullopt if not connected.
    std::optional<Peer> peer(const PeerId& id);

    /// Our own addresses as remote peers reported observing us at — their observed
    /// IP paired with our listen port. De-duplicated and bounded; populated as
    /// peers send their identify message. Useful for NAT awareness / advertising.
    std::vector<Address> observed_addresses() const;

    /// What the mesh has shown about our own side of the NAT, from the endpoints
    /// datagram peers report observing our shared UDP socket at (see nat_status.h).
    /// Also published in services() as ExternalAddressService, which is how a
    /// NAT-traversal subsystem reaches it.
    const NatStatus& nat_status() const noexcept;

    // — peer admission limit (0 = unlimited; guards inbound, not our own dials) —
    size_t max_peers() const noexcept;
    void set_max_peers(size_t n) noexcept;
    bool peer_limit_reached() const noexcept;
    /// Inbound connections turned away at the limit so far. Attempts, not peers:
    /// one that tries again counts again.
    uint64_t refused_peers() const noexcept;

    // — application messaging (raw bytes on a named channel) —
    /// Send raw bytes to one peer on a named channel. Non-blocking; the payload
    /// is copied into the peer's send queue. No-op if the peer is not connected.
    /// @param to      destination peer id
    /// @param channel application channel name (interned to a 16-bit id)
    /// @param payload message bytes (copied)
    /// @param options how it is delivered: reliably by default, or as a live
    ///                message with a lifetime — `node.send(peer, "video", frame, {150ms})`
    ///                (see SendOptions)
    /// @return whether that peer's queue still has room. <b>False means stop</b>:
    ///         this message is queued like any other, but the queue is past its
    ///         low-water mark, and an application that keeps going regardless
    ///         will eventually have the peer dropped as a slow consumer. Wait for
    ///         on_peer_writable instead. Also false if the peer is not connected.
    ///
    ///         "Stop" is meant literally, and yielding is part of it: the mark is
    ///         re-tested inside the reactor task this call hands off to, and it is
    ///         that test which flips the peer to unwritable and later raises
    ///         on_peer_writable. A caller that answers a false by looping straight
    ///         back into send() therefore starves the very thread that would tell
    ///         it to stop — the queue keeps growing while the signal it is waiting
    ///         for never gets a turn to be produced.
    bool send(const PeerId& to, std::string_view channel, ByteView payload,
              SendOptions options = {});
    /// Send raw bytes on a named channel to every connected peer.
    /// @return whether *every* one of them still has room — a fan-out can only
    ///         usefully be paced by its slowest recipient.
    ///
    /// Coarser than send(): the answer is the reactors' view as they last left
    /// it and does not count what this call has just handed over, because a
    /// broadcast is dispatched per reactor rather than per peer. Good enough to
    /// pace a periodic fan-out; when precise backpressure matters — a file
    /// transfer, a large stream — address peers individually with send().
    bool broadcast(std::string_view channel, ByteView payload, SendOptions options = {});

    /// Whether a peer's send queue has room for more. False for a peer that is
    /// not connected.
    ///
    /// The same question send() answers, asked without sending anything: it
    /// weighs both halves of what the peer is carrying — the bytes the reactor
    /// has queued, and the bytes a caller has handed to send() that the reactor
    /// has not taken up yet. So it is safe to poll: a caller that has just filled
    /// the queue in a tight loop keeps being told "no room" until the reactor has
    /// actually looked at what it was given, rather than being told "go on"
    /// because nothing observable has changed yet.
    ///
    /// It stays a hint about a queue that drains as it is read. A false from here
    /// is followed by on_peer_writable, as a false from send() is.
    bool peer_writable(const PeerId& id) const override;

    // — events (register before start(); invoked on a reactor thread). Multiple
    //   listeners are supported, so subsystems and the app can both subscribe. —
    /// Subscribe to peer-connected events. The handler runs on a reactor thread.
    void on_peer_connected(PeerEventHandler cb) override;
    /// Subscribe to peer-disconnected events. The handler runs on a reactor thread.
    void on_peer_disconnected(PeerDisconnectHandler cb) override;
    /// Subscribe to failed-outbound-dial events. The handler runs on a reactor thread.
    void on_dial_failed(DialFailedHandler cb) override;
    /// Subscribe to "this peer can be written to again". The other half of send()
    /// or peer_writable() returning false for a connected peer: each such answer is
    /// followed by this, once there is room, or by the disconnect. It may also come
    /// when nobody was refused. The handler runs on a reactor thread.
    void on_peer_writable(PeerEventHandler cb) override;
    /// Subscribe to "this peer's traffic moved to another connection" (see
    /// PeerNetwork::on_peer_rerouted). The handler runs on a reactor thread.
    void on_peer_rerouted(PeerEventHandler cb) override;
    /// Subscribe to "the path to this peer changed: one end moved" (see
    /// PeerNetwork::on_peer_moved). The handler runs on a reactor thread.
    void on_peer_moved(PeerEventHandler cb) override;
    /// Subscribe to periodic path samples of every connected peer (see PathStats):
    /// the estimate to size a live sender to, the queue in front of its next
    /// message, round trip and loss. Registering turns sampling on, every
    /// NodeConfig::path_sample_ms (100 ms if that is 0). The handler runs on a
    /// reactor thread, once per peer per interval, so keep it cheap.
    void on_peer_path(PeerPathHandler cb) override;
    /// Subscribe to what becomes of the live messages of `type` sent with a tag
    /// (SendOptions::tag): delivered, or given up on. The handler runs on a
    /// reactor thread, once per tagged message per peer it went to.
    void on_live_outcome(MessageType type, LiveOutcomeHandler cb) override;
    /// The latest path sample for a peer — safe from any thread. nullopt when the
    /// peer is not connected, no sample has been taken yet, or sampling is off
    /// (NodeConfig::path_sample_ms == 0 and no on_peer_path handler).
    std::optional<PathStats> path_stats(const PeerId& id) const override;
    void set_send_ceiling(const PeerId& id, uint64_t bits_per_second) override;
    /// Register a handler for inbound messages on a named channel. Additive:
    /// multiple handlers may coexist. The handler runs on a reactor thread.
    void on(std::string_view channel, MessageHandler cb);

    // — typed lookup of an attached subsystem (nullptr if none of that type) —
    //   reaches a module's own API without threading a pointer from add_subsystem:
    //     if (auto* j = node.json()) j->on("chat", …);
    template <class T>
    T* subsystem() noexcept {
        return dynamic_cast<T*>(
            find_subsystem([](Subsystem& s) { return dynamic_cast<T*>(&s) != nullptr; }));
    }
    /// The JSON messaging module if one was attached (add_subsystem<MessageJson>),
    /// else nullptr. Convenience over subsystem<MessageJson>(); defined in node.cpp.
    MessageJson* json() noexcept;

    // — PeerNetwork (for subsystems) —
    bool send(const PeerId& to, MessageType type, ByteView payload,
              SendOptions options = {}) override;
    bool broadcast(MessageType type, ByteView payload, SendOptions options = {}) override;
    std::vector<PeerId> connected_peers() const override;
    void on(MessageType type, MessageHandler cb) override;
    void on_with_deadline(MessageType type, DeadlineMessageHandler cb) override;

private:
    friend class Peer;

    /// Everything a node is made of (node.cpp). Not for a program to see: what is in
    /// there may change from one version to the next.
    class Impl;

    /// Take a subsystem into the node's ownership.
    void own_subsystem(std::unique_ptr<Subsystem> subsystem);
    /// The first attached subsystem `matches` says yes to; nullptr if none.
    Subsystem* find_subsystem(bool (*matches)(Subsystem&)) const noexcept;

    std::unique_ptr<Impl> impl_;
};

} // namespace librats
