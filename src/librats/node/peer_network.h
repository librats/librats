#pragma once

/**
 * @file peer_network.h
 * @brief The narrow contract a subsystem needs from the node — and nothing more.
 *
 * Subsystems (DHT, GossipSub, file transfer, …) talk to the network only through
 * PeerNetwork. They never see Node's internals, never hold a Node& or are
 * `friend`s of it — this narrow contract is what keeps the node a small core
 * instead of a god-class that every feature reaches into.
 * A subsystem is mocked in tests by implementing this one interface.
 */

#include "librats/util/rats_export.h"
#include "librats/core/bytes.h"
#include "librats/wire/frame.h"   // MessageType
#include "librats/peer/peer_id.h"
#include "librats/peer/peer_info.h"
#include "librats/core/address.h"
#include "librats/core/result.h"
#include "librats/core/types.h"  // CloseReason

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace librats {

class Peer;

class RATS_API PeerNetwork {
public:
    virtual ~PeerNetwork() = default;
    using MessageHandler = std::function<void(const Peer&, ByteView)>;
    /// A message handler that is also told each message's deadline: for a live
    /// one (SendOptions::lifetime), the moment it was due to arrive here by the
    /// time its sender gave it, on this node's clock (Frame::deadline) — what a
    /// node passing it on gives the next hop, so that a message relayed does not
    /// get its lifetime afresh at each. The epoch for a reliable message, and for
    /// a live one that came over TCP or a byte-stream relay, which do not say.
    using DeadlineMessageHandler = std::function<void(const Peer&, ByteView, Deadline)>;

    using PeerEventHandler       = std::function<void(const Peer&)>;
    /// A peer went away, and why. The reason matters as much as the event: an
    /// application dropped as a slow consumer (CloseReason::SlowConsumer) has to
    /// slow down, while one whose peer simply left should reconnect — and without
    /// the reason those look identical, so the usual answer to both is to redial
    /// and repeat whatever caused it.
    using PeerDisconnectHandler  = std::function<void(const PeerId&, CloseReason)>;
    using DialFailedHandler      = std::function<void(const Address&)>;
    using PeerPathHandler        = std::function<void(const Peer&, const PathStats&)>;
    /// What became of a live message sent with a tag: delivered, or given up on
    /// (see LiveOutcome).
    using LiveOutcomeHandler     = std::function<void(const Peer&, uint64_t tag, bool delivered)>;

    virtual const PeerId&       local_id() const = 0;
    virtual uint16_t            listen_port() const = 0;     ///< our advertised listen port (shared by both transports)
    /// Which transports that port actually accepts, as a PeerTransports bitmask —
    /// the same value identify reports to peers. A subsystem that has to make the
    /// port reachable from outside (PortMappingService) needs to know which
    /// protocols to ask the router for. Default: TCP only, which is all a mock that
    /// merely moves messages has to claim.
    virtual uint8_t             transports() const { return PeerTransportTcp; }
    virtual const std::string&  protocol() const = 0;        ///< app protocol id (e.g. "librats/1.0"); namespaces discovery
    virtual void                connect(const Address& address) = 0;  ///< dial a discovered peer
    /// Close the connection to a peer a subsystem has no more use for. Default:
    /// nothing, all a mock that merely moves messages can do.
    virtual void                disconnect(const PeerId& /*id*/) {}
    /// Send to one peer. @return whether that peer's send queue still has room;
    /// false means "stop and wait for on_peer_writable" — the message is queued
    /// either way, but continuing past this is what gets a peer dropped as a slow
    /// consumer. Also false if the peer is not connected. Wait on the event and
    /// not on a poll of the queue's state: the answer is re-derived on the reactor
    /// thread, so a caller that spins instead of yielding never lets it change.
    /// `options` can make it a live message (see SendOptions).
    virtual bool                send(const PeerId& to, MessageType type, ByteView payload,
                                     SendOptions options = {}) = 0;
    /// Send to every connected peer. @return whether *every* one of them still
    /// has room, so a subsystem that fans out can pause on the slowest.
    virtual bool                broadcast(MessageType type, ByteView payload, SendOptions options = {}) = 0;
    virtual std::vector<PeerId>  connected_peers() const = 0;
    virtual std::vector<PeerInfo> peers() const = 0;  ///< snapshot incl. dialable addresses
    /// One connected peer's, without a copy of everyone else's: what a node
    /// that serves thousands asks for each request. nullopt: not connected.
    virtual std::optional<PeerInfo> peer_info(const PeerId& id) const {
        for (PeerInfo& info : peers())
            if (info.id == id) return std::move(info);
        return std::nullopt;
    }
    /// Messages of `type`. Additive, as every handler here.
    virtual void                on(MessageType type, MessageHandler handler) = 0;
    /// on(), with each message's deadline.
    /// Default: every deadline the epoch, all a mock that merely moves messages
    /// can say.
    virtual void on_with_deadline(MessageType type, DeadlineMessageHandler handler) {
        on(type, [handler = std::move(handler)](const Peer& peer, ByteView payload) {
            handler(peer, payload, Deadline{});
        });
    }

    // Lifecycle hooks. Multiple subsystems (and the application) may subscribe;
    // all run on a reactor thread. Register before start().
    virtual void                on_peer_connected(PeerEventHandler handler) = 0;
    virtual void                on_peer_disconnected(PeerDisconnectHandler handler) = 0;
    // An outbound dial WE initiated closed before it ever established (TCP connect
    // refused/timed out, or the handshake failed). Carries the address we dialed.
    // There is no on_peer_disconnected for a connection that never came up, so this
    // is the only signal a redial policy gets that an in-flight dial has resolved.
    virtual void                on_dial_failed(DialFailedHandler handler) = 0;
    /// There is room for a peer again. Every send() or peer_writable() answered
    /// false for a connected peer is followed by this, or by its disconnect, so a
    /// sender may stop and simply wait (the answer may overtake it: note that you
    /// wait before you ask). It may also come when nobody was refused. Runs on a
    /// reactor thread. Default: not offered (nothing subscribes).
    virtual void                on_peer_writable(PeerEventHandler /*handler*/) {}
    /// The same question send() answers — "has this peer room for more?" — asked
    /// without sending anything, weighing the bytes still on their way to the
    /// reactor too. False for an unknown peer.
    /// Default: always writable, all a mock that merely moves messages can claim.
    virtual bool                peer_writable(const PeerId& /*id*/) const { return true; }
    /// A connected peer's traffic moved to another connection: a cross-connect or a
    /// reconnect settled on a link other than the one "connected" fired for, and that
    /// one is closed. What was sent on it and not yet delivered is lost, with no
    /// disconnect to say so — a subsystem that tells a peer something once, on
    /// connect (what it offers, what it asks for, a request), tells it again here.
    /// What did arrive may so arrive twice. Runs on a reactor thread. Default: not
    /// offered (a mock's peers never move).
    virtual void                on_peer_rerouted(PeerEventHandler /*handler*/) {}
    /// The path to a connected peer changed under its connection: one end's
    /// address did (a NAT gave it another port, its network changed) and the
    /// connection followed it there. PeerInfo::endpoint is where the peer is
    /// seen now. Its other peers, which knew it at the old address, may not
    /// hear it from the new one until told (Rendezvous tells them). Runs on a
    /// reactor thread. Default: not offered (a mock's peers never move).
    virtual void                on_peer_moved(PeerEventHandler /*handler*/) {}
    /// A periodic sample of each connected peer's path (see PathStats) — what a
    /// sender that sizes its own output to the path, a live encoder above all,
    /// steers by. Registering one turns sampling on. Runs on a reactor thread.
    /// Default: not offered (nothing subscribes).
    virtual void                on_peer_path(PeerPathHandler /*handler*/) {}
    /// The latest path sample for a peer, from any thread; nullopt if the peer is
    /// not connected, sampling is off, or no sample has been taken yet.
    virtual std::optional<PathStats> path_stats(const PeerId& /*id*/) const { return std::nullopt; }
    /// Whether `id` is reached over a link that answers (PathStats::answers) —
    /// connected, and not over a link gone dead, which a peer that moved leaves
    /// behind until it times out. Where there are no path samples, connected.
    bool answers(const PeerId& id) const {
        if (const std::optional<PathStats> path = path_stats(id))
            return path->answers(std::chrono::steady_clock::now());
        const std::vector<PeerId> peers = connected_peers();
        for (const PeerId& peer : peers)
            if (peer == id) return true;
        return false;
    }
    /// Send to `id` no faster than `bits_per_second`, whatever its congestion
    /// controller paces at; 0 lifts the ceiling. For a sender that knows several
    /// connections share one uplink narrower than each path beyond it — copies of
    /// a stream to several peers — and keeps their bursts from filling its queue
    /// together, which no one connection's controller sees. Kept for the peer
    /// across a change of link; forgotten when it disconnects. Paced on UDP
    /// connections (TCP leaves pacing to the kernel). Any thread. Default: not
    /// offered (a mock's sends are not paced).
    virtual void set_send_ceiling(const PeerId& /*id*/, uint64_t /*bits_per_second*/) {}
    /// What becomes of each live message of `type` sent with a tag
    /// (SendOptions::tag), once per peer it went to: the moment it is delivered or
    /// given up on, as far as the sender can tell — sooner than a receiver could
    /// say, and for a message given up on before a byte of it left, the only word
    /// there is. Nothing for a message to a peer that disconnects first. Runs on
    /// a reactor thread; register before start(). Default: not offered (nothing
    /// is reported).
    virtual void on_live_outcome(MessageType /*type*/, LiveOutcomeHandler /*handler*/) {}
};

struct NodeContext;  // node/node_context.h — bundles what follows

/// A pluggable network subsystem. Owns its own threads/sockets if it needs them;
/// reaches the rest of the node only through the NodeContext it is attached to
/// (the peer mesh via ctx.network, host events via ctx.events, sibling modules via
/// ctx.services, the node's event loop and threads via ctx.runtime). A subsystem is
/// mocked in tests by faking those interfaces.
///
/// attach() is called once, at the first start() after the subsystem was added;
/// start() and stop() then pair up for every run of a node that is restarted.
///
/// The handlers registered in attach() run only while the node does:
///   - one may be called before start(), since the network is up by then;
///   - when stop() is called, none is running any more and none will, so nothing
///     is heard of the peers the node then disconnects: stop() forgets them.
///
/// start() reports a subsystem that cannot run (its socket cannot be bound, its
/// directory cannot be created, …) as an error, which fails Node::start(): the
/// application asked for it, so a node without it is not the node it asked for.
/// A failed start() leaves nothing of the subsystem running, and stop() is not
/// called for it. Put the subsystem's name in the error's context ("DHT: …"), so
/// the message says which one failed. Something it can run without — one of two
/// address families, an optional helper — is no failure; log it and go on.
class RATS_API Subsystem {
public:
    virtual ~Subsystem() = default;
    virtual void attach(NodeContext& ctx) = 0;
    [[nodiscard]] virtual Status start() = 0;
    virtual void stop() = 0;
};

} // namespace librats
