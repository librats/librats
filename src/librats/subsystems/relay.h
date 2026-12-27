#pragma once

/**
 * @file relay.h
 * @brief Reaching a peer through a node both ends can already reach.
 *
 * The last rung of the connectivity ladder. A direct dial handles the easy cases;
 * PortMappingService and HolePunch handle most of the rest. What is left is the
 * pair of nodes for which no endpoint either one can advertise will ever work —
 * a symmetric NAT on one side, a network that drops UDP and blocks inbound TCP,
 * a punch that simply never lands. For them the only way through is to borrow a
 * path: a node connected to both carries the bytes.
 *
 * ── What is relayed, and what is not ────────────────────────────────────────
 * The relayed thing is a *connection's own transport*, never a message. When
 * both legs — client to relay, relay to target — are UDP, it is the packets of a
 * datagram connection the two ends run between themselves, which the relay
 * forwards by connection id as they come (transport/udp_mux.h, "Relayed
 * connections"): congestion control, loss recovery and live messages then work
 * over the whole path exactly as on a direct one, and the relay decrypts
 * nothing and holds nothing. Otherwise it is a *byte stream*: a `Circuit` and a
 * `RelayLink` (transport/relay_link.h) that the reactor adopts as an ordinary
 * Connection over its stream transport. The relay picks which when the circuit
 * opens. Either way everything above the transport runs unchanged — which is why:
 *
 *   - the Noise_XX handshake is END TO END. The relay moves ciphertext it cannot
 *     read, cannot forge and cannot replay. It is a pipe, not a party, and it
 *     learns nothing beyond who is talking to whom and how much;
 *   - the peers authenticate each other's real keys, so a relay cannot substitute
 *     itself for either end;
 *   - every subsystem — pub/sub, file transfer, PEX — works over a relayed peer
 *     with no code of its own. To the application it is simply a peer, and
 *     PeerInfo::transport is the only thing that says otherwise.
 *
 * ── Finding a relay ─────────────────────────────────────────────────────────
 * This stage covers the case where the two ends share a peer — the same topology
 * HolePunch already relies on for its rendezvous, and the one a bootstrap or DHT
 * mesh produces on its own. The initiator asks a few of its peers "do you hold
 * this id?" (Probe) and opens a circuit with the best that says yes. Probing
 * first, rather than opening with everybody at once, is what keeps a successful
 * search from producing three redundant connections to the same peer — each with
 * its own handshake — for the peer table to then tear two of down.
 *
 * The best is one that forwards datagrams on both legs — an end-to-end datagram
 * connection, which sees its whole path and goes quiet when either leg does —
 * opened through as it answers; others are waited on for a moment (Config::settle)
 * in case one such comes — unless every peer asked has answered already, yes or
 * no (ProbeNone), and with only noes the attempt ends there. Of several alike the
 * shortest whole way is taken: a relay's answer says how far the target is from
 * it, and how long the answer took, how far it is from here. The best is waited
 * past only while another could still beat it: one that has not answered by the
 * time the whole way of the best takes is farther than that by itself. And a relay through which the target was just lost, its
 * connection broken rather than closed, comes last for a while (avoid_lost): a
 * relay whose own leg to the target keeps breaking — a network that blocks it —
 * would otherwise win every attempt and lose every circuit, with another peer of
 * both ends standing by.
 *
 * Not covered here, deliberately: reaching a peer with whom we share NO peer. That
 * needs reservations (a node asking a relay to hold a slot for it) and a way to
 * advertise "reachable via R" as an address, which touches identify and PEX. The
 * version byte and the free op-codes in the wire format leave room for it.
 *
 * ── Getting off the relay again ─────────────────────────────────────────────
 * A circuit is a fallback, not a destination: it costs a third node bandwidth and
 * a round trip. So when one comes up, this module asks HolePunch to try the target
 * again — now that the two ends are peers, they can exchange what a punch needs
 * over the very circuit that is carrying them. If the punch lands, PeerTable::add
 * prefers the direct link at BOTH ends (any direct transport outranks Relay) and
 * swaps the route with no disconnect event: the application never sees the seam.
 *
 * ── Carrying other peers' traffic ───────────────────────────────────────────
 * Serving as a relay is off by default. Forwarding a rendezvous, as HolePunch
 * does, is a few dozen bytes; forwarding a connection is somebody else's file
 * transfer on your uplink, and that is a decision to be made rather than assumed.
 * A node that turns it on is protected by, in order of how much they matter:
 *
 *   - for a byte stream, the end-to-end credit window (transport/relay_link.h),
 *     which bounds what one circuit can make the relay hold no matter what either
 *     end does. Without it a slow receiver would grow the relay's send queue until
 *     the relay dropped that peer entirely — losing all of its traffic, not just
 *     the circuit's. A forwarded datagram is never held at all: it leaves as it
 *     came, or is lost like any other, and the ends' congestion control sees it;
 *   - forwarding a datagram only from the address the end's own leg runs on, so
 *     knowing a circuit's connection id is not enough to send through it;
 *   - forwarding only between peers it already holds. A relay never dials, never
 *     resolves an address, and can only ever deliver to somebody that chose to
 *     connect to it, so it cannot be turned into an open reflector;
 *   - no chaining. A circuit is refused if either end is itself only reachable
 *     through a relay, which is what stops loops and multi-hop amplification;
 *   - a per-circuit rate (slowing a circuit, never closing it) and duration cap,
 *     per-peer and total circuit counts, and a rate limit on the requests
 *     themselves.
 *
 * ── Threading ───────────────────────────────────────────────────────────────
 * Message handlers run on reactor threads; attempt timeouts and the relay's own
 * expiry are a task of the node's control loop (node/runtime.h). The tables are behind one mutex, which is
 * never held across a call into a circuit or the reactor — a circuit is touched
 * only by the reactor thread that owns its connection, which is by construction
 * the thread that owns its carrier's (see node/circuit_service.h).
 */

#include "librats/util/rats_export.h"
#include "librats/core/service_registry.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer_id.h"
#include "librats/subsystems/relay_service.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>

namespace librats {

class Runtime;

class RATS_API Relay final : public Subsystem, public RelayService {
public:
    struct Config {
        // ── Using relays to reach peers we cannot dial ──────────────────────

        /// Open circuits through other peers. Off makes this a relay-only node.
        bool enable_client = true;

        /// Peers asked whether they hold a target, per attempt. Small: each probe
        /// is a question to somebody who probably cannot help, and one useful
        /// answer is all an attempt needs. A relay the target was lost through
        /// (avoid_lost) is asked on top of these, last.
        size_t max_probes = 3;

        /// Circuits this node may hold open as a client at once. Bounds both memory
        /// and how many relayed peers a discovery module can talk us into.
        size_t max_outbound_circuits = 8;

        /// How long an attempt may take from the first probe to a live connection.
        /// Covers the probe round trip, the circuit setup, and the handshake across
        /// two hops.
        std::chrono::milliseconds open_timeout{8000};

        /// How long after a failed attempt before the same target may be tried
        /// again. Only an attempt WE started ever ends in one.
        std::chrono::milliseconds cooldown{60000};

        /// How long an attempt waits, once a relay has answered, for one that
        /// forwards datagrams on both legs, before it opens through the best it
        /// has. One that does is opened through as it answers, and the best is
        /// taken at once when every peer asked has answered. Only a peer that
        /// stays silent — an older one, or one past its request budget — is
        /// waited for. Checked on the tick: up to `tick` longer.
        std::chrono::milliseconds settle{400};

        /// How long a relay through which a peer was lost — its connection
        /// broken (reset, gone silent), not closed — comes after every other
        /// relay of that peer: asked still, and taken if nobody else holds the
        /// peer. Our own link to the relay going is not counted against it, and
        /// clears what was; nor is the relay ending a circuit at its own cap
        /// (max_circuit_duration). 0: never.
        std::chrono::milliseconds avoid_lost{std::chrono::minutes(10)};

        // ── Accepting circuits opened to us ─────────────────────────────────

        /// Accept circuits other peers open toward us. Off makes this node
        /// unreachable by relay, which is a choice a well-connected node can make.
        bool accept_inbound = true;

        /// Circuits opened TO us that may be live at once.
        size_t max_inbound_circuits = 16;

        // ── Carrying other peers' traffic ───────────────────────────────────

        /// Serve as a relay. OFF by default: unlike a hole-punch rendezvous, this
        /// spends real bandwidth on somebody else's connection, so it is opted into
        /// rather than assumed. A mesh in which nobody serves cannot relay at all.
        bool serve = false;

        /// When serving, whom this node carries circuits between: asked of every
        /// Probe and Open with the peer asking and the peer it asks for. Unset,
        /// any two it holds directly — set, a room's member can carry the room's
        /// members, and nobody else, through itself. Runs on a reactor thread.
        std::function<bool(const PeerId& from, const PeerId& to)> may_carry;

        /// Circuits this node will carry for others at once.
        size_t max_circuits = 32;

        /// Circuits one peer may have us carrying, so a single peer cannot take the
        /// whole budget.
        size_t max_circuits_per_peer = 2;

        /// Bits per second one circuit may move each way, on average over
        /// `circuit_burst`: bursts up to that much pass as they come. 0 removes
        /// the cap. Past it a circuit is slowed, never closed — what a call or a
        /// transfer through a relay can rely on is the rate, not a volume it runs
        /// out of. A forwarded circuit is held the way a bottleneck link holds a
        /// flow (a short queue, see transport/udp_mux.h); a byte stream by
        /// withholding the far end's credit until the sender is back within it.
        /// The default carries a 1080p call with room to spare.
        uint64_t max_circuit_rate_bps = 10'000'000;

        /// What the rate is averaged over.
        std::chrono::milliseconds circuit_burst{2000};

        /// Bits per second this node carries for others in all, everything
        /// `also_carried` counts included. 0: no cap. At it no more circuits are
        /// taken — those it has go on —, and from three quarters of it, or of
        /// max_circuits, it says it is busy, and is taken after others.
        uint64_t max_carried_rate_bps = 0;

        /// Bytes the application has sent for others beside this node's
        /// circuits, in all so far (a stream it forwards). Called on the control
        /// loop.
        std::function<uint64_t()> also_carried;

        /// How long one circuit may live. 0 removes the cap. A circuit is a
        /// fallback that a punch is still trying to replace, so this is a bound
        /// on a forgotten one, not on a call.
        std::chrono::seconds max_circuit_duration{3600};

        /// Requests (probes and circuit openings) one peer may make per window.
        size_t                    request_budget = 8;
        std::chrono::milliseconds request_window{1000};

        // ── Both ends ───────────────────────────────────────────────────────

        /// Bytes this node is willing to have in flight per byte-stream circuit —
        /// the credit window it advertises (see transport/relay_link.h). Raising it
        /// makes such a peer faster on a long path and asks the relay to hold more.
        /// A circuit whose datagrams the relay forwards has no window.
        uint32_t window = 256 * 1024;

        /// When a relayed peer connects, ask HolePunch to try it directly, so the
        /// circuit is replaced by a direct link as soon as one is possible. Costs
        /// nothing when no HolePunch is attached.
        bool upgrade_with_hole_punch = true;

        /// Bookkeeping cadence — attempt timeouts, cooldowns, circuit expiry.
        std::chrono::milliseconds tick{250};
    };

    Relay();
    explicit Relay(Config config);
    ~Relay() override;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

    /// @copydoc RelayService::connect_via_relay
    Status connect_via_relay(const PeerId& target) override;
    /// @copydoc RelayService::serves
    bool serves(const PeerId& peer) const override;

    // — diagnostics and tests —
    /// Circuits this node terminates (relayed peers, live or still being set up).
    size_t circuits() const;
    /// Circuits this node is carrying on behalf of other peers.
    size_t carried_circuits() const;
    /// Circuits asked of this node and not carried for Config::max_circuits or
    /// max_circuits_per_peer, so far. Requests: one asked again counts again.
    uint64_t refused_circuits() const noexcept;
    /// Of those carried, the ones whose datagrams it forwards rather than carrying a stream.
    size_t forwarded_circuits() const;
    /// Bytes forwarded on behalf of other peers.
    uint64_t carried_bytes() const;
    /// Bits per second carried for others lately, `also_carried` included; 0
    /// before the first second is over.
    uint64_t carried_rate_bps() const;
    /// Attempts to reach a peer through a relay that are currently running.
    size_t attempts() const;

private:
    /// Everything mutable, held by shared_ptr because a Connection — and therefore
    /// the Link that reports its circuit released — can outlive this subsystem: the
    /// node stops subsystems before it stops the reactors that own the connections.
    struct State;

    Config                 config_;
    std::shared_ptr<State> state_;
    /// Kept from attach() so start() can resolve HolePunchService — which may be
    /// attached after us, and is only guaranteed to have registered by then.
    ServiceRegistry*       services_ = nullptr;
    Runtime*               runtime_  = nullptr;
    std::optional<Tasks>   tasks_;   ///< while running

    degitx::async::Task<void> keep_time();   ///< State::tick() until cancelled
};

} // namespace librats
