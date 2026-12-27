#include "librats/subsystems/relay.h"

#include "librats/node/circuit_service.h"
#include "librats/node/node_context.h"
#include "librats/peer/peer.h"
#include "librats/peer/peer_info.h"
#include "librats/subsystems/hole_punch_service.h"
#include "librats/core/log.h"

#include <degitx/async/sleep.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/net/token_bucket.hpp>
#include <degitx/sys/random.hpp>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace librats {

namespace {

// ── Wire format (MessageType::Relay), big-endian ────────────────────────────
//
//   [u8 ver=1][u8 op][u32 circuit][body]
//
//     op=1 Open     [32B dst][u32 window][u8 flags]   client → relay
//     op=2 Incoming [32B src][u32 window][u64 cid]    relay  → target
//     op=3 Accept   [u32 window][u64 cid]             target → relay → client
//     op=4 Deny     [u8 reason]             relay → client, or target → relay → client
//     op=5 Data     [bytes]                 end to end, through the relay
//     op=6 Credit   [u32 bytes]             end to end, through the relay
//     op=7 Close    [u8 reason]             either end, or the relay (0 orderly,
//                                           1 error, 2 the relay's cap)
//     op=8 Probe    [32B dst]               client → relay        (circuit = 0)
//     op=9 ProbeOk  [32B dst][u8 flags][u16 ms]
//                                           relay  → client       (circuit = 0)
//     op=10 Serving —                       relay  → every peer   (circuit = 0)
//     op=11 ProbeNone [32B dst]             relay  → client       (circuit = 0)
//
// `circuit` is scoped to the LINK the message travels on, never globally: the
// relay holds two ids for one circuit, one per side, and translates between them.
// Both ends of a link allocate ids from that one space without coordinating, by
// parity — the smaller PeerId takes the even ids, the larger the odd ones, which
// both compute identically from what they already know. Ids 0 and 1 are reserved.
//
// The trailing fields are optional, and an older node that sends none or ignores
// them gets a byte stream. Open's flag kOfferDatagrams says the client's leg is a
// datagram connection. If the target's is one too, the relay picks a connection
// id pair, forwards its packets (transport/udp_mux.h, "Relayed connections") and
// names its dialer's half `cid` in Incoming; the target echoes it in Accept, and
// the relay passes that on to the client, which then dials through the relay
// under it: the circuit is an end-to-end datagram connection, and Data and
// Credit are never used on it. No cid, or a target that does not echo it, means
// the circuit is the byte stream of transport/relay_link.h.
//
// ProbeOk's flag kProbeDatagrams says the relay's leg to the target is a datagram
// connection it can forward: with the client's own leg one too, the circuit will
// be an end-to-end datagram connection, which the client takes first. An older
// relay sends no flags, and is taken for one whose leg is not. kProbeBusy says it
// has little room left for more: taken if no other will do. `ms` is the round trip
// between the relay and the target, 0xFFFF where it does not know: with the time
// the answer took, how long the whole way is.
//
// ProbeNone is the other answer: this node will not carry a circuit to `dst` now
// (it does not hold it directly, does not serve, is full, or may not carry the
// pair). Every probe within the asker's request budget gets one answer or the
// other, so a client that has heard from everyone it asked decides at once
// rather than waiting out Config::settle for a yes that is not coming. Past the
// budget a probe gets nothing. An older node never says ProbeNone; its silence
// is waited out as before.
//
// Serving is a relay saying, as a peer connects (and again when it reroutes), that
// it carries circuits for others: a client asks those first (Probe), and HolePunch
// sends its rendezvous through them first — the public node two strangers both
// reach, among the many peers of a room that relay nothing.
//
// Every length is bounds-checked and the payload is capped, so a malformed or
// hostile message is dropped rather than acted on.

constexpr uint8_t kVersion    = 1;
constexpr size_t  kHeaderSize = 6;   // ver + op + u32 circuit

constexpr uint8_t kOpOpen      = 1;
constexpr uint8_t kOpIncoming  = 2;
constexpr uint8_t kOpAccept    = 3;
constexpr uint8_t kOpDeny      = 4;
constexpr uint8_t kOpData      = 5;
constexpr uint8_t kOpCredit    = 6;
constexpr uint8_t kOpClose     = 7;
constexpr uint8_t kOpProbe     = 8;
constexpr uint8_t kOpProbeOk   = 9;
constexpr uint8_t kOpServing   = 10;
constexpr uint8_t kOpProbeNone = 11;

constexpr uint8_t kDenyNoTarget     = 0;  ///< the relay does not hold that peer
constexpr uint8_t kDenyNotPermitted = 1;  ///< relaying is off here
constexpr uint8_t kDenyResourceLimit = 2; ///< over a circuit or rate budget
constexpr uint8_t kDenyRefused      = 3;  ///< the target itself said no
constexpr uint8_t kDenyLoop         = 4;  ///< one end is itself only reachable by relay

constexpr uint8_t kOfferDatagrams = 0x01;  ///< Open: our leg can carry forwarded datagrams
constexpr uint8_t kProbeDatagrams = 0x01;  ///< ProbeOk: so can the relay's leg to the target
constexpr uint8_t kProbeBusy      = 0x02;  ///< ProbeOk: near one of its caps

constexpr uint16_t kRttUnknown = 0xFFFF;

/// What is carried is measured over this long at a time.
constexpr auto kRateOver = std::chrono::seconds(1);

constexpr uint8_t kCloseNormal = 0;  ///< an orderly end of stream
constexpr uint8_t kCloseError  = 1;  ///< anything else
/// The relay ending a circuit at its own cap (Config::max_circuit_duration): an
/// error to the connection, like kCloseError, but no leg broke, so the relay is
/// not held to have lost the peer (Config::avoid_lost). An older node takes it
/// for kCloseError, which is all it was before.
constexpr uint8_t kCloseLimit  = 2;

/// Reserved: a message that is about no particular circuit (Probe / ProbeOk).
constexpr uint32_t kNoCircuit = 0;
/// First id either side may allocate; 0 and 1 are reserved so parity still works.
constexpr uint32_t kFirstEvenId = 2;
constexpr uint32_t kFirstOddId  = 3;
/// Where the allocator wraps. Well below UINT32_MAX so the wrap needs no special
/// case for the parity of the last step.
constexpr uint32_t kIdWrap = 0xFFFFFF00u;

const char* deny_text(uint8_t reason) {
    switch (reason) {
        case kDenyNoTarget:      return "the relay does not hold the target";
        case kDenyNotPermitted:  return "relaying is not offered";
        case kDenyResourceLimit: return "the relay is at its limit";
        case kDenyRefused:       return "the target refused";
        case kDenyLoop:          return "one end is itself relayed";
        default:                 return "unspecified";
    }
}

/// The connection id that may end a message, or 0 for none. Odd ids are the
/// responder's half and never a pair's name, so they read as none too.
uint64_t read_cid(degitx::ByteReader& in) {
    const uint64_t cid = in.read_be<uint64_t>().value_or(0);
    return (cid & 1) != 0 ? 0 : cid;
}

/// A message with its header written and room reserved for `body` bytes more.
Bytes message(uint8_t op, uint32_t circuit, size_t body = 0) {
    // The header by construction, not reserve() + push_back(): GCC 14 at -O2 reports a
    // false -Wfree-nonheap-object on that sequence wherever this is inlined.
    Bytes out(kHeaderSize);
    out[0] = kVersion;
    out[1] = op;
    degitx::write_be<uint32_t>(out.data() + 2, circuit);
    out.reserve(kHeaderSize + body);
    return out;
}

/// How a peer is reachable right now. The distinction that matters everywhere in
/// this file is Direct vs Relayed: a circuit whose either end is itself relayed
/// would be a chain, and chains are what turn a relay mesh into an amplifier.
enum class Reach { None, Direct, Relayed };

/// The wire `id` is reached over, nullopt when it is not a peer.
std::optional<TransportKind> transport_of(PeerNetwork& network, const PeerId& id) {
    // A lookup under the peer table's lock: for the rare paths (opening a
    // circuit, answering a request), never per data message.
    const std::optional<PeerInfo> info = network.peer_info(id);
    return info ? std::optional(info->transport) : std::nullopt;
}

Reach reach_of(std::optional<TransportKind> transport) {
    if (!transport) return Reach::None;
    return *transport == TransportKind::Relay ? Reach::Relayed : Reach::Direct;
}

Reach reach_of(PeerNetwork& network, const PeerId& id) {
    return reach_of(transport_of(network, id));
}

} // namespace

// ── Shared state ────────────────────────────────────────────────────────────

struct Relay::State : public std::enable_shared_from_this<Relay::State> {
    using Clock = std::chrono::steady_clock;

    /// One circuit this node TERMINATES: a relayed peer of ours.
    struct Leg {
        /// The byte stream, or null for a circuit whose relay forwards datagrams —
        /// its connection holds a ForwardedCircuit instead.
        std::shared_ptr<Circuit> circuit;
        /// Unset until the connection is made: for a circuit we open, when it is
        /// accepted, in whichever form the relay chose.
        PeerRoute                route{};
        PeerId                   target;            ///< the far end; a hint until the handshake
        bool                     outbound = false;  ///< we opened it
        Clock::time_point        opened{};
    };

    /// What one circuit this node CARRIES has cost so far. Shared by the circuit's
    /// two legs, so either side's accounting is the same accounting.
    struct Meter {
        /// Atomic because a forwarded circuit's bytes are counted by the mux, on
        /// its reactor, and read by any thread (carried_bytes()).
        std::atomic<uint64_t> bytes{0};
        /// The connection id pair the mux forwards, or 0 for a byte stream.
        std::atomic<uint64_t> cid{0};
        Clock::time_point     started{};
    };

    /// One circuit this node carries: where its other side is.
    struct Forward {
        PeerId                 peer;
        uint32_t               id;
        std::shared_ptr<Meter> meter;
        /// Whether the peer whose link holds THIS entry is the one that opened the
        /// circuit. Only the opener is charged for it: being a popular destination
        /// is not something a peer chooses, and charging for it would let anyone
        /// use up a third party's budget by opening circuits toward them.
        bool                   opener = false;
        /// What the peer whose link holds this entry sends on a byte stream may
        /// cost (Config::max_circuit_rate_bps). Spent as its data goes past;
        /// while it is in debt, the credit the far end grants it is held here.
        degitx::net::TokenBucket rate{};
        uint32_t               held_credit = 0;
    };

    /// Everything about one peer link: the ids we have allocated on it, the
    /// circuits riding it in either role, and what that peer has spent lately.
    struct PeerLink {
        uint32_t                              next_id = 0;
        std::unordered_map<uint32_t, Leg>     legs;
        std::unordered_map<uint32_t, Forward> forwards;
        size_t                                opened = 0;   ///< circuits this peer opened
        Clock::time_point                     window_started{};
        size_t                                requests = 0;
    };

    /// A relay that said it holds the target.
    struct Answer {
        PeerId via;
        /// Both legs datagram connections: the circuit would be an end-to-end one.
        bool   datagrams = false;
        bool   busy = false;
        /// The round trip through it; to it alone where it knows not the rest.
        std::chrono::milliseconds way{0};
        bool   way_known = false;
    };

    /// One search for a way to reach a peer.
    struct Attempt {
        Clock::time_point   asked{};
        Clock::time_point   deadline{};
        std::vector<Answer> ready;              ///< relays that said they hold the target
        /// Relays asked that have not answered yet, either way. Once it is empty
        /// there is nothing more to wait for.
        std::vector<PeerId> waiting;
        /// From the first answer on: when the best so far is opened through.
        Clock::time_point   settle = (Clock::time_point::max)();
        bool                opening = false;    ///< a circuit is in flight right now
        PeerId              via;                ///< the relay it is in flight through
        uint32_t            circuit = kNoCircuit;
    };

    /// The circuit's way out. One per circuit rather than one per module, because
    /// a circuit id means nothing without the link it was allocated on — and this
    /// is where that link is remembered. Defined below.
    class Carrier;

    Config                         config;
    PeerNetwork*                   network  = nullptr;
    CircuitService*                circuits = nullptr;
    std::atomic<HolePunchService*> punch{nullptr};
    std::atomic<bool>              running{false};
    /// Bytes of byte-stream circuits, and of forwarded ones that have ended (a
    /// live one's are its meter's).
    std::atomic<uint64_t>          carried_bytes{0};
    std::atomic<uint64_t>          refused_circuits{0};  ///< for max_circuits or a peer's share

    mutable std::mutex                                          mutex;
    std::unordered_map<PeerId, PeerLink, PeerId::Hash>          links;
    std::unordered_map<PeerId, Attempt, PeerId::Hash>           attempts;
    std::unordered_map<PeerId, Clock::time_point, PeerId::Hash> cooldown;
    std::unordered_set<PeerId, PeerId::Hash>                    serving;  ///< said Serving
    /// Relayed peers of ours: the relay their connection runs through.
    std::unordered_map<PeerId, PeerId, PeerId::Hash>            carried_by;
    /// A relay through which a peer was lost, and until when it comes last for it
    /// (Config::avoid_lost).
    struct Avoided {
        PeerId            via;
        Clock::time_point until{};
    };
    std::unordered_map<PeerId, Avoided, PeerId::Hash>           avoided;
    size_t outbound_circuits = 0;
    size_t inbound_circuits  = 0;
    size_t carried_circuits  = 0;
    /// What is carried in all, and how fast lately (measure()).
    uint64_t          rate_bps = 0;
    uint64_t          measured_bytes = 0;
    Clock::time_point measured_at{};

    // — inbound dispatch (reactor threads) —
    void handle(const Peer& from, ByteView payload);
    void handle_probe(const PeerId& from, ByteView body);
    void handle_probe_ok(const PeerId& from, ByteView body);
    void handle_probe_none(const PeerId& from, ByteView body);
    void handle_open(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_incoming(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_accept(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_deny(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_data(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_credit(const PeerId& from, uint32_t circuit, ByteView body);
    void handle_close(const PeerId& from, uint32_t circuit, ByteView body);

    void on_peer_connected(const Peer& peer);
    /// Tell `peer` this node carries circuits, if it does (Serving).
    void tell_serving(const PeerId& peer);
    void on_peer_disconnected(const PeerId& id, CloseReason reason);
    /// Note which relay a relayed peer of ours runs through, or that it no
    /// longer runs through one.
    void note_carrier(const Peer& peer);
    void on_peer_writable(const PeerId& id);

    // — the client half —
    Status begin_attempt(const PeerId& target);
    /// Move an attempt on to the next relay that answered, or leave it to time out.
    /// Picks the candidate and commits to it under one lock: a relay taken out of
    /// `ready` before the last refusal can check is a relay that is never tried.
    void advance(const PeerId& target);
    /// Detach an attempt from the outbound circuit it was waiting on, so that the
    /// next `advance` may try another relay. Caller holds the mutex. The attempt
    /// itself stays: it keeps its deadline and whatever is left in `ready`.
    void release_attempt(const PeerId& target, const PeerId& carrier, uint32_t circuit);
    void finish_attempt(const PeerId& target, bool succeeded);

    // — bookkeeping —
    /// Bytes carried for others in all. Caller holds the mutex.
    uint64_t carried() const;
    /// How fast lately, once a kRateOver. `also`: Config::also_carried's.
    void     measure(Clock::time_point now, uint64_t also);
    /// Caller holds the mutex. No room for another circuit / little left.
    bool     full() const;
    bool     busy() const;
    /// Caller holds the mutex.
    uint32_t allocate_id(PeerLink& link, const PeerId& peer);
    /// Caller holds the mutex. Whether `peer` may make one more request now.
    bool     spend_request(const PeerId& peer);
    /// Caller holds the mutex.
    bool     in_cooldown(const PeerId& target) const;
    /// Caller holds the mutex. Whether `via` comes last for `target` now.
    bool     avoids(const PeerId& target, const PeerId& via, Clock::time_point now) const;
    /// How good an answer is, lower better: forwarding datagrams end to end
    /// first, a relay `target` was lost through last. Caller holds the mutex.
    int      rank(const PeerId& target, const Answer& answer, Clock::time_point now) const;
    /// Take `from` off the relays `attempt` is waiting to hear from. False when it
    /// was not there: never asked, or already answered. Caller holds the mutex.
    static bool take_answer(Attempt& attempt, const PeerId& from);
    /// Take a circuit we terminate out of the tables, and say what to do with it.
    /// The circuit is NOT closed here — the caller does that outside the mutex.
    struct Dropped {
        std::shared_ptr<Circuit> circuit;
        PeerRoute                route{};
        PeerId                   target;
        bool                     found = false;
        bool                     outbound = false;
    };
    Dropped take_leg(const PeerId& carrier, uint32_t circuit);
    /// Hand `events` to a circuit's connection. No-op for an unset route.
    void     wake(PeerRoute route, IoEvents events);
    /// Record the connection a leg became, if the leg is still there.
    void     set_route(const PeerId& carrier, uint32_t circuit, PeerRoute route);

    // — the relay half —
    /// Erase one entry of a carried circuit and un-charge its opener. Caller holds
    /// the mutex. Returns what it pointed at, if anything.
    std::optional<Forward> erase_forward(const PeerId& peer, uint32_t circuit);
    /// End a circuit we carry and tell whoever still needs telling: `tell_far` for
    /// the side opposite `peer`, `tell_near` for `peer` itself — which is wanted
    /// when WE are ending the circuit, and not when we are passing on an ending
    /// that came from `peer` in the first place. Caller must not hold the mutex.
    void close_carried(const PeerId& peer, uint32_t circuit, uint8_t reason,
                       bool tell_far, bool tell_near);
    /// A carried circuit is over: stop forwarding its datagrams, if it had any,
    /// and book what it moved. Caller must not hold the mutex.
    void retire(Meter& meter);
    void deny(const PeerId& to, uint32_t circuit, uint8_t reason);
    /// The client half of Accept: make the connection in the form the relay chose.
    void accept_leg(const PeerId& carrier, uint32_t circuit, uint32_t window, uint64_t cid);
    /// Drop a circuit we opened that was never accepted, and tell the relay.
    void abandon_leg(const PeerId& carrier, uint32_t circuit);

    /// One direction of a carried circuit may move this many bytes a second, this
    /// many at once (Config::max_circuit_rate_bps).
    uint64_t rate_bytes() const { return config.max_circuit_rate_bps / 8; }
    uint64_t burst_bytes() const {
        return rate_bytes() * static_cast<uint64_t>(config.circuit_burst.count()) / 1000;
    }
    degitx::net::TokenBucket circuit_rate(Clock::time_point now) const {
        return degitx::net::TokenBucket(rate_bytes(), burst_bytes(), now);
    }
    /// Pass on credit the far end granted `to`, unless `to` has spent past its
    /// rate: then it waits in `forward` until tick() finds it repaid. Caller
    /// holds the mutex; returns what to send now (0 for nothing).
    uint32_t pass_credit(Forward& forward, uint32_t granted, Clock::time_point now);

    void send(const PeerId& to, const Bytes& msg) {
        if (network) network->send(to, MessageType::Relay, ByteView(msg));
    }

    void tick();
    void shutdown();
};

class Relay::State::Carrier final : public CircuitCarrier {
public:
    Carrier(std::shared_ptr<Relay::State> state, PeerId carrier)
        : state_(std::move(state)), carrier_(std::move(carrier)) {}

    bool circuit_send_data(uint32_t circuit, const ByteView* slices, size_t count) override {
        size_t total = 0;
        for (size_t i = 0; i < count; ++i) total += slices[i].size();

        Bytes msg = message(kOpData, circuit, total);
        for (size_t i = 0; i < count; ++i)
            msg.insert(msg.end(), slices[i].begin(), slices[i].end());

        if (!state_->network) return false;
        return state_->network->send(carrier_, MessageType::Relay, ByteView(msg));
    }

    void circuit_send_credit(uint32_t circuit, uint32_t bytes) override {
        Bytes msg = message(kOpCredit, circuit, 4);
        degitx::append_be<uint32_t>(msg, bytes);
        state_->send(carrier_, msg);
    }

    void circuit_send_close(uint32_t circuit, CloseReason reason) override {
        Bytes msg = message(kOpClose, circuit, 1);
        msg.push_back(reason == CloseReason::LocalClose || reason == CloseReason::PeerClosed
                          ? kCloseNormal
                          : kCloseError);
        state_->send(carrier_, msg);
    }

    void circuit_released(uint32_t circuit) override {
        // May arrive on any thread — see CircuitCarrier::circuit_released — so it
        // does the least it possibly can: forget the circuit. Anything that has to
        // follow (retrying an attempt through another relay) is left to tick(),
        // which finds the attempt with nothing in flight.
        std::lock_guard<std::mutex> lock(state_->mutex);
        auto link = state_->links.find(carrier_);
        if (link == state_->links.end()) return;
        auto leg = link->second.legs.find(circuit);
        if (leg == link->second.legs.end()) return;

        if (leg->second.outbound) {
            if (state_->outbound_circuits > 0) --state_->outbound_circuits;
            auto attempt = state_->attempts.find(leg->second.target);
            if (attempt != state_->attempts.end() && attempt->second.circuit == circuit &&
                attempt->second.via == carrier_) {
                attempt->second.opening = false;
                attempt->second.circuit = kNoCircuit;
            }
        } else if (state_->inbound_circuits > 0) {
            --state_->inbound_circuits;
        }
        link->second.legs.erase(leg);
    }

private:
    std::shared_ptr<Relay::State> state_;
    PeerId                        carrier_;
};

// ── Dispatch ────────────────────────────────────────────────────────────────

void Relay::State::handle(const Peer& from, ByteView payload) {
    if (!running.load()) return;
    if (payload.size() < kHeaderSize) return;
    // The largest honest message is one data chunk plus its header. Anything past
    // that is malformed by construction and is not worth looking at.
    if (payload.size() > kHeaderSize + Circuit::kMaxDataChunk) return;
    if (payload.data()[0] != kVersion) return;

    const uint8_t  op      = payload.data()[1];
    const uint32_t circuit = degitx::read_be<uint32_t>(payload.data() + 2);
    const ByteView body(payload.data() + kHeaderSize, payload.size() - kHeaderSize);
    const PeerId&  peer = from.id();

    switch (op) {
        case kOpProbe:    handle_probe(peer, body); break;
        case kOpProbeOk:  handle_probe_ok(peer, body); break;
        case kOpProbeNone: handle_probe_none(peer, body); break;
        case kOpOpen:     handle_open(peer, circuit, body); break;
        case kOpIncoming: handle_incoming(peer, circuit, body); break;
        case kOpAccept:   handle_accept(peer, circuit, body); break;
        case kOpDeny:     handle_deny(peer, circuit, body); break;
        case kOpData:     handle_data(peer, circuit, body); break;
        case kOpCredit:   handle_credit(peer, circuit, body); break;
        case kOpClose:    handle_close(peer, circuit, body); break;
        case kOpServing: {
            std::lock_guard<std::mutex> lock(mutex);
            serving.insert(peer);
            break;
        }
        default: break;   // an op from a newer version: ignore, never fatal
    }
}

// ── The relay half: answering for peers we hold ─────────────────────────────

void Relay::State::handle_probe(const PeerId& from, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto dst = read_peer_id(in);
    if (!dst || *dst == from || *dst == network->local_id()) return;

    // Past its budget a peer's probe gets nothing, not even a no: answering costs
    // a message, and a flood of probes must not turn into a flood of answers.
    bool no_room = false;
    bool little_room = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!spend_request(from)) return;
        no_room     = full();
        little_room = busy();
    }

    // Within it, every probe is answered one way or the other, so the asker
    // need not wait for a yes that is not coming (ProbeNone).
    const auto none = [&] {
        Bytes msg = message(kOpProbeNone, kNoCircuit, PeerId::kSize);
        append_peer_id(msg, *dst);
        send(from, msg);
    };
    if (!config.serve) return none();

    // Only a peer we hold DIRECTLY counts. Answering for a peer we ourselves reach
    // through a relay would offer a chain, and the open would be refused anyway.
    const auto dst_wire = transport_of(*network, *dst);
    if (reach_of(dst_wire) != Reach::Direct) return none();
    if (config.may_carry && !config.may_carry(from, *dst)) return none();
    // Only now, so that what is counted is what more room would have carried.
    if (no_room) {
        refused_circuits.fetch_add(1, std::memory_order_relaxed);
        return none();
    }

    Bytes msg = message(kOpProbeOk, kNoCircuit, PeerId::kSize + 1);
    append_peer_id(msg, *dst);
    msg.push_back((circuits && *dst_wire == TransportKind::Udp ? kProbeDatagrams : 0) |
                  (little_room ? kProbeBusy : 0));
    const std::optional<PathStats> path = network->path_stats(*dst);
    degitx::append_be<uint16_t>(
        msg, path && path->min_rtt_us != 0
                 ? static_cast<uint16_t>((std::min)(path->min_rtt_us / 1000, uint32_t{kRttUnknown - 1}))
                 : kRttUnknown);
    send(from, msg);
}

void Relay::State::handle_open(const PeerId& from, uint32_t circuit, ByteView body) {
    if (circuit == kNoCircuit) return;
    if (!config.serve)                       return deny(from, circuit, kDenyNotPermitted);

    degitx::ByteReader in(body.as_bytes());
    const auto dst    = read_peer_id(in);
    const auto window = in.read_be<uint32_t>();
    if (!dst || !window)                     return deny(from, circuit, kDenyNotPermitted);
    const bool offered = (in.read_be<uint8_t>().value_or(0) & kOfferDatagrams) != 0;
    if (*dst == from || *dst == network->local_id())
                                             return deny(from, circuit, kDenyNoTarget);

    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!spend_request(from))            return deny(from, circuit, kDenyResourceLimit);
        PeerLink& link = links[from];        // spend_request just created it if needed
        if (full() || link.opened >= config.max_circuits_per_peer) {
            refused_circuits.fetch_add(1, std::memory_order_relaxed);
            return deny(from, circuit, kDenyResourceLimit);
        }
        // Already known: a retransmitted Open, or a peer reusing an id it still has
        // a circuit on. Either way there is nothing new to set up.
        if (link.forwards.count(circuit) || link.legs.count(circuit)) return;
    }
    // The application's word, asked past the budget as a probe's is: a flood of
    // Opens costs the opener its requests, not the application a call apiece.
    // Outside the mutex — it is the application's code.
    if (config.may_carry && !config.may_carry(from, *dst))
        return deny(from, circuit, kDenyNotPermitted);

    // Neither end may itself be relayed. This is the rule that keeps circuits from
    // being chained: a chain multiplies one peer's bytes across several relays and
    // gives a loop somewhere to form.
    const auto from_wire = transport_of(*network, from);
    const auto dst_wire  = transport_of(*network, *dst);
    if (reach_of(from_wire) != Reach::Direct) return deny(from, circuit, kDenyLoop);
    switch (reach_of(dst_wire)) {
        case Reach::None:    return deny(from, circuit, kDenyNoTarget);
        case Reach::Relayed: return deny(from, circuit, kDenyLoop);
        case Reach::Direct:  break;
    }

    // Both legs datagram connections: forward the packets of one the two ends run
    // themselves instead of carrying a byte stream. Filed before the target hears
    // of it, so the forwarding is in place by the time the client can dial.
    auto meter = std::make_shared<Meter>();
    meter->started = Clock::now();
    if (offered && circuits && *from_wire == TransportKind::Udp && *dst_wire == TransportKind::Udp) {
        // A connection id is what an off-path sender has to guess to inject into the
        // forwarded flow, so it comes from the OS.
        uint64_t cid = 0;
        while (cid == 0) cid = degitx::sys::secure_random_u64() & ~uint64_t{1};   // the dialer's half is even
        if (circuits->forward_datagrams(from, *dst, cid,
                                        std::shared_ptr<std::atomic<uint64_t>>(meter, &meter->bytes),
                                        rate_bytes(), burst_bytes()))
            meter->cid = cid;
    }

    uint32_t far_id  = kNoCircuit;
    bool     refused = false;
    bool     repeat  = false;
    {
        // Re-checked: the reachability lookups above ran without the lock, and a
        // burst of Opens could otherwise all pass the test and then all allocate.
        std::lock_guard<std::mutex> lock(mutex);
        PeerLink& near_link = links[from];
        if (near_link.forwards.count(circuit)) {
            repeat = true;
        } else if (full() ||
                   near_link.opened >= config.max_circuits_per_peer) {
            refused = true;
        } else {
            PeerLink& far_link = links[*dst];
            far_id = allocate_id(far_link, *dst);

            const auto now = Clock::now();
            links[from].forwards.emplace(
                circuit, Forward{*dst, far_id, meter, /*opener=*/true, circuit_rate(now)});
            links[*dst].forwards.emplace(
                far_id, Forward{from, circuit, meter, /*opener=*/false, circuit_rate(now)});
            ++links[from].opened;
            ++carried_circuits;
        }
    }
    if (refused || repeat) {
        retire(*meter);
        if (refused) {
            refused_circuits.fetch_add(1, std::memory_order_relaxed);
            deny(from, circuit, kDenyResourceLimit);
        }
        return;
    }

    DEGITX_LOG_INFO(kLogRelay, "Carrying a circuit from {} to {}{}", from.short_hex(),
                    dst->short_hex(), (meter->cid ? " (forwarding datagrams)" : ""));

    Bytes msg = message(kOpIncoming, far_id, PeerId::kSize + 4 + 8);
    append_peer_id(msg, from);
    degitx::append_be<uint32_t>(msg, *window);
    if (const uint64_t cid = meter->cid) degitx::append_be<uint64_t>(msg, cid);
    send(*dst, msg);
}

// ── The target half: a circuit opened toward us ─────────────────────────────

void Relay::State::handle_incoming(const PeerId& from, uint32_t circuit, ByteView body) {
    if (circuit == kNoCircuit) return;
    if (!config.accept_inbound)          return deny(from, circuit, kDenyRefused);

    degitx::ByteReader in(body.as_bytes());
    const auto src         = read_peer_id(in);
    const auto peer_window = in.read_be<uint32_t>();
    if (!src || !peer_window || *src == network->local_id())
        return deny(from, circuit, kDenyRefused);
    const uint64_t cid = read_cid(in);

    // `src` is the relay's word, not the far end's — the handshake is what actually
    // establishes who is there. It is used only to turn away a circuit that would
    // duplicate a peer we already hold, which costs the far end a Deny instead of a
    // whole handshake it was going to lose anyway — over a link that answers: one
    // gone dead (the far end moved) is what the circuit takes the place of.
    if (reach_of(*network, *src) == Reach::Direct && network->answers(*src))
        return deny(from, circuit, kDenyRefused);
    // And the carrier itself must be a direct peer: a circuit inside a circuit is
    // the chain this refuses to be part of.
    if (reach_of(*network, from) != Reach::Direct) return deny(from, circuit, kDenyLoop);

    auto carrier = std::make_shared<Carrier>(shared_from_this(), from);
    std::shared_ptr<Circuit> incoming;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!running.load())                                return deny(from, circuit, kDenyRefused);
        if (inbound_circuits >= config.max_inbound_circuits) return deny(from, circuit, kDenyResourceLimit);
        PeerLink& link = links[from];
        if (link.legs.count(circuit) || link.forwards.count(circuit)) return;  // a repeat

        // Open from the first instant: the far end is already there, and its
        // request carried the window it will receive.
        if (cid == 0) incoming = Circuit::accepted(circuit, carrier, *peer_window, config.window);
        link.legs.emplace(circuit, Leg{incoming, PeerRoute{}, *src, /*outbound=*/false, Clock::now()});
        ++inbound_circuits;
    }

    Result<PeerRoute> route =
        cid != 0 ? circuits->expect_relayed(from, cid, ForwardedCircuit(carrier, circuit))
                 : circuits->adopt_circuit(from, std::make_unique<RelayLink>(incoming),
                                           ConnRole::Inbound, /*connected=*/true);
    if (!route) {
        DEGITX_LOG_DEBUG(kLogRelay, "Not taking a circuit from {}: {}", src->short_hex(),
                         route.error().message());
        // Forwarded: the ForwardedCircuit has already closed the circuit toward the
        // relay and released the leg.
        if (cid != 0) return;
        // The node will not take another peer, or the carrier went away between
        // the two lines above. Either way nothing was started.
        take_leg(from, circuit);
        return deny(from, circuit, kDenyResourceLimit);
    }
    set_route(from, circuit, *route);

    // The id echoed is what tells the relay, and through it the client, that this
    // circuit is a datagram connection.
    Bytes msg = message(kOpAccept, circuit, 4 + 8);
    degitx::append_be<uint32_t>(msg, config.window);
    if (cid != 0) degitx::append_be<uint64_t>(msg, cid);
    send(from, msg);
    DEGITX_LOG_INFO(kLogRelay, "Accepted a circuit from {} via {}{}", src->short_hex(),
                    from.short_hex(), (cid ? " (forwarded datagrams)" : ""));
}

// ── Messages that are either ours to act on or ours to forward ──────────────

void Relay::State::handle_accept(const PeerId& from, uint32_t circuit, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto window = in.read_be<uint32_t>();
    if (!window) return;
    const uint64_t cid = read_cid(in);

    bool                   ours = false;
    std::optional<Forward> forward;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(from);
        if (link == links.end()) return;
        if (link->second.legs.count(circuit)) {
            ours = true;
        } else if (auto fwd = link->second.forwards.find(circuit);
                   fwd != link->second.forwards.end()) {
            forward = fwd->second;
        }
    }

    if (ours) return accept_leg(from, circuit, *window, cid);
    if (!forward) return;

    // Datagrams only if the target took them: one that answered without the id
    // (an older node) is running a byte stream.
    uint64_t forwarded = forward->meter->cid;
    if (forwarded != 0 && forwarded != cid) {
        retire(*forward->meter);
        forwarded = 0;
    }
    Bytes msg = message(kOpAccept, forward->id, 4 + 8);
    degitx::append_be<uint32_t>(msg, *window);
    if (forwarded != 0) degitx::append_be<uint64_t>(msg, forwarded);
    send(forward->peer, msg);
}

void Relay::State::accept_leg(const PeerId& carrier, uint32_t circuit, uint32_t window,
                              uint64_t cid) {
    std::shared_ptr<Circuit> stream;
    PeerId                   target;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(carrier);
        if (link == links.end()) return;
        auto leg = link->second.legs.find(circuit);
        // Only a circuit we opened is accepted, and only once.
        if (leg == link->second.legs.end() || !leg->second.outbound ||
            leg->second.route.conn != kInvalidConnId)
            return;
        target = leg->second.target;
        if (cid != 0) leg->second.circuit.reset();   // never to carry a byte
        else          stream = leg->second.circuit;
    }

    // The far end is there: the connection may be made and start its handshake,
    // exactly as a completed connect would let it.
    Result<PeerRoute> route =
        cid != 0 ? circuits->dial_relayed(
                       carrier, cid,
                       ForwardedCircuit(std::make_shared<Carrier>(shared_from_this(), carrier), circuit))
                 : circuits->adopt_circuit(carrier, std::make_unique<RelayLink>(stream),
                                           ConnRole::Outbound, /*connected=*/false);
    if (!route) {
        DEGITX_LOG_DEBUG(kLogRelay, "Circuit to {} via {} did not become a connection: {}",
                         target.short_hex(), carrier.short_hex(),
                         route.error().message());
        // A forwarded circuit has already said so to the relay and been released;
        // a stream that never became a connection has not.
        if (cid == 0) abandon_leg(carrier, circuit);
        advance(target);
        return;
    }
    set_route(carrier, circuit, *route);
    if (stream) wake(*route, stream->on_accept(window));
}

void Relay::State::handle_deny(const PeerId& from, uint32_t circuit, ByteView body) {
    const uint8_t reason = body.empty() ? 0xFF : body.data()[0];

    std::optional<Forward> forward;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(from);
        if (link == links.end()) return;
        if (auto fwd = link->second.forwards.find(circuit); fwd != link->second.forwards.end())
            forward = fwd->second;
    }

    if (forward) {
        Bytes msg = message(kOpDeny, forward->id, 1);
        msg.push_back(reason);
        send(forward->peer, msg);
        // The refusal IS the ending, and both sides have now had it — a Close on
        // top would name a circuit neither of them still has.
        close_carried(from, circuit, kCloseError, /*tell_far=*/false, /*tell_near=*/false);
        return;
    }

    const Dropped dropped = take_leg(from, circuit);
    if (!dropped.found) return;
    DEGITX_LOG_DEBUG(kLogRelay, "Circuit through {} refused: {}", from.short_hex(),
                     deny_text(reason));
    if (dropped.circuit)
        wake(dropped.route, dropped.circuit->on_closed(CloseReason::ConnectFailed, /*orderly=*/false));
    circuits->close_circuit(dropped.route, CloseReason::ConnectFailed);
    // The attempt is now free to try the next relay that said it could help.
    if (dropped.outbound) advance(dropped.target);
}

void Relay::State::handle_data(const PeerId& from, uint32_t circuit, ByteView body) {
    if (body.empty()) return;

    std::shared_ptr<Circuit> ours;
    PeerRoute                route{};
    std::optional<PeerId>    to;
    uint32_t                 to_id = kNoCircuit;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(from);
        if (link == links.end()) return;
        if (auto leg = link->second.legs.find(circuit); leg != link->second.legs.end()) {
            ours  = leg->second.circuit;
            route = leg->second.route;
        } else if (auto fwd = link->second.forwards.find(circuit);
                   fwd != link->second.forwards.end()) {
            to    = fwd->second.peer;
            to_id = fwd->second.id;
            fwd->second.meter->bytes += body.size();
            // Passed on regardless — the window allowed it; what it costs is
            // charged, and the sender's next credit waits until it is repaid.
            fwd->second.rate.spend(body.size(), Clock::now());
        }
    }

    if (ours) {
        // on_data enforces the window we advertised: a far end that sends past it
        // fails the circuit rather than being allowed to grow it.
        wake(route, ours->on_data(body));
        return;
    }
    // A circuit we have already forgotten, or one of ours that forwards datagrams
    // and has no stream to put this in.
    if (!to) return;

    Bytes msg = message(kOpData, to_id, body.size());
    msg.insert(msg.end(), body.begin(), body.end());
    send(*to, msg);
    carried_bytes.fetch_add(body.size(), std::memory_order_relaxed);
}

void Relay::State::handle_credit(const PeerId& from, uint32_t circuit, ByteView body) {
    const auto granted = degitx::ByteReader(body.as_bytes()).read_be<uint32_t>();
    if (!granted) return;

    std::shared_ptr<Circuit> ours;
    PeerRoute                route{};
    std::optional<PeerId>    to;
    uint32_t                 to_id = kNoCircuit;
    uint32_t                 passed = 0;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(from);
        if (link == links.end()) return;
        if (auto leg = link->second.legs.find(circuit); leg != link->second.legs.end()) {
            ours  = leg->second.circuit;
            route = leg->second.route;
        } else if (auto fwd = link->second.forwards.find(circuit);
                   fwd != link->second.forwards.end()) {
            to    = fwd->second.peer;
            to_id = fwd->second.id;
            // The credit is for the far end's data, whose cost its own entry keeps.
            if (auto sender = links.find(*to); sender != links.end()) {
                if (auto entry = sender->second.forwards.find(to_id);
                    entry != sender->second.forwards.end())
                    passed = pass_credit(entry->second, *granted, Clock::now());
            }
        }
    }

    if (ours) { wake(route, ours->on_credit(*granted)); return; }
    if (to && passed != 0) {
        Bytes msg = message(kOpCredit, to_id, 4);
        degitx::append_be<uint32_t>(msg, passed);
        send(*to, msg);
    }
}

uint32_t Relay::State::pass_credit(Forward& sender, uint32_t granted, Clock::time_point now) {
    if (sender.held_credit == 0 && !sender.rate.in_debt(now)) return granted;
    sender.held_credit = granted > UINT32_MAX - sender.held_credit ? UINT32_MAX
                                                                   : sender.held_credit + granted;
    return 0;
}

void Relay::State::handle_close(const PeerId& from, uint32_t circuit, ByteView body) {
    const uint8_t reason = body.empty() ? kCloseError : body.data()[0];

    bool carries = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(from);
        if (link == links.end()) return;
        carries = link->second.forwards.count(circuit) > 0;
    }
    if (carries) {
        close_carried(from, circuit, reason, /*tell_far=*/true, /*tell_near=*/false);
        return;
    }

    const Dropped dropped = take_leg(from, circuit);
    if (!dropped.found) return;
    if (reason == kCloseLimit) {
        // The relay's own cap, not a broken leg: forget that the peer runs through
        // it before the close below reports the peer gone, which it may do at once.
        std::lock_guard<std::mutex> lock(mutex);
        if (auto it = carried_by.find(dropped.target); it != carried_by.end() && it->second == from)
            carried_by.erase(it);
    }
    const bool orderly = reason == kCloseNormal;
    if (dropped.circuit) {
        wake(dropped.route, dropped.circuit->on_closed(
                                orderly ? CloseReason::PeerClosed : CloseReason::PeerReset, orderly));
    } else {
        // A datagram connection: an orderly end has reached it end to end already,
        // so whatever is left is the relay giving up on it.
        circuits->close_circuit(dropped.route, orderly ? CloseReason::PeerClosed : CloseReason::PeerReset);
    }
    if (dropped.outbound) advance(dropped.target);
}

// ── The client half: finding a way to a peer ────────────────────────────────

void Relay::State::handle_probe_ok(const PeerId& from, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto target = read_peer_id(in);
    if (!target) return;

    // End to end over datagrams when the relay's leg to the target is one and
    // ours to the relay is too.
    const uint8_t  flags = in.read_be<uint8_t>().value_or(0);
    const uint16_t rtt   = in.read_be<uint16_t>().value_or(kRttUnknown);
    Answer answer{from, (flags & kProbeDatagrams) != 0 && circuits &&
                            transport_of(*network, from) == TransportKind::Udp};
    answer.busy      = (flags & kProbeBusy) != 0;
    answer.way_known = rtt != kRttUnknown;
    answer.way       = std::chrono::milliseconds(answer.way_known ? rtt : 0);

    bool open_now = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = attempts.find(*target);
        if (it == attempts.end()) return;            // no attempt, or it already ended
        Attempt& attempt = it->second;
        // Only an answer to a question this attempt asked, and only once: one
        // nobody asked, or a second from a relay already heard, is dropped.
        if (!take_answer(attempt, from)) return;
        const auto now = Clock::now();
        answer.way += std::chrono::ceil<std::chrono::milliseconds>(now - attempt.asked);
        attempt.ready.push_back(answer);
        if (attempt.settle == (Clock::time_point::max)()) attempt.settle = now + config.settle;
        // An answer of the best kind is acted on once no other could be nearer —
        // one still silent when the whole way of this has gone by is not — and
        // the last of them at once; any other kind waits out `settle` (tick) for
        // a better. The rest are kept in case the one taken refuses or dies,
        // which is the whole reason for keeping them.
        if (rank(*target, answer, now) == 0 && !answer.busy)
            attempt.settle = (std::min)(attempt.settle, answer.way_known ? attempt.asked + answer.way : now);
        open_now = !attempt.opening && (now >= attempt.settle || attempt.waiting.empty());
    }
    if (open_now) advance(*target);
}

void Relay::State::handle_probe_none(const PeerId& from, ByteView body) {
    degitx::ByteReader in(body.as_bytes());
    const auto target = read_peer_id(in);
    if (!target) return;

    bool open_now = false;
    bool give_up  = false;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = attempts.find(*target);
        if (it == attempts.end()) return;
        Attempt& attempt = it->second;
        if (!take_answer(attempt, from)) return;
        // Still somebody to hear from, or a circuit in flight: nothing to decide.
        if (!attempt.waiting.empty() || attempt.opening) return;
        // Everybody has answered: the best of the yeses now, or, with none left
        // to try, the attempt is over — there is no answer still to come.
        open_now = !attempt.ready.empty();
        give_up  = attempt.ready.empty();
    }
    if (open_now) {
        advance(*target);
    } else if (give_up) {
        DEGITX_LOG_DEBUG(kLogRelay, "No relay holds {}", target->short_hex());
        finish_attempt(*target, /*succeeded=*/false);
    }
}

Status Relay::State::begin_attempt(const PeerId& target) {
    std::vector<PeerId> candidates;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!running.load()) return Error{Errc::invalid_state, "relaying is not running"};
        if (attempts.count(target))
            return Error{Errc::busy, "a relayed connection to the peer is already being set up"};
        if (in_cooldown(target))
            return Error{Errc::busy, "a relay to the peer failed recently; cooling down"};
        if (outbound_circuits >= config.max_outbound_circuits)
            return Error{Errc::limit_exceeded, "too many relayed connections"};
    }

    // Already reached over a link that answers: nothing to do. One gone dead —
    // the target moved — is what a circuit takes the place of (Node's standby).
    if (network->answers(target)) return Error{Errc::already_exists, "the peer is connected"};
    // Peers that could carry the circuit: connected, not the target, and not
    // themselves relayed — asking a relayed peer to relay is the chain we refuse.
    for (const PeerInfo& info : network->peers()) {
        if (info.id == target || info.transport == TransportKind::Relay) continue;
        candidates.push_back(info.id);
    }
    // A relay the target was lost through is asked after the others, and always:
    // should nobody else hold the target it is the only way there, and the cut
    // to max_probes below must not take it. Chosen last all the same (rank).
    std::optional<PeerId> lost_through;
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto now = Clock::now();
        if (auto it = avoided.find(target); it != avoided.end() && now < it->second.until) {
            const auto at = std::find(candidates.begin(), candidates.end(), it->second.via);
            if (at != candidates.end()) {
                lost_through = *at;
                candidates.erase(at);
            }
        }
        // Those that said they carry circuits first: the rest most likely do not.
        std::stable_partition(candidates.begin(), candidates.end(),
                              [&](const PeerId& id) { return serving.count(id) != 0; });
    }
    if (candidates.size() > config.max_probes) candidates.resize(config.max_probes);
    if (lost_through && config.max_probes > 0) candidates.push_back(*lost_through);
    if (candidates.empty()) return Error{Errc::not_found, "no connected peer could carry a circuit"};

    {
        std::lock_guard<std::mutex> lock(mutex);
        if (attempts.count(target))                       // another caller got here first
            return Error{Errc::busy, "a relayed connection to the peer is already being set up"};
        Attempt attempt;
        attempt.asked    = Clock::now();
        attempt.deadline = attempt.asked + config.open_timeout;
        attempt.waiting  = candidates;
        attempts.emplace(target, std::move(attempt));
    }

    Bytes msg = message(kOpProbe, kNoCircuit, PeerId::kSize);
    append_peer_id(msg, target);
    for (const PeerId& candidate : candidates) send(candidate, msg);

    DEGITX_LOG_DEBUG(kLogRelay, "Asking {} peer(s) for a way to {}", candidates.size(),
                     target.short_hex());
    return {};
}

void Relay::State::advance(const PeerId& target) {
    std::shared_ptr<Circuit> circuit;
    uint32_t                 id = kNoCircuit;
    PeerId                   via;
    {
        std::lock_guard<std::mutex> lock(mutex);
        if (!running.load()) return;
        auto it = attempts.find(target);
        if (it == attempts.end() || it->second.opening) return;
        if (it->second.ready.empty()) return;   // nothing left to try; let it time out
        // Every reason to refuse is behind this line, so the candidate taken here is
        // a candidate actually tried. Popping earlier would spend one relay per
        // refusal — at the outbound cap a burst of ProbeOks would empty `ready`
        // against the cap and leave the attempt to time out with relays to spare.
        if (outbound_circuits >= config.max_outbound_circuits) return;

        // The best of those that answered, the first of them among equals: by
        // kind, one with room before a busy one, the shortest way.
        const auto now = Clock::now();
        const auto by  = [&](const Answer& a) { return std::tuple(rank(target, a, now), a.busy, a.way); };
        const auto best =
            std::min_element(it->second.ready.begin(), it->second.ready.end(),
                             [&](const Answer& a, const Answer& b) { return by(a) < by(b); });
        via = best->via;
        it->second.ready.erase(best);

        PeerLink& link = links[via];
        id      = allocate_id(link, via);
        circuit = Circuit::opening(id, std::make_shared<Carrier>(shared_from_this(), via),
                                   config.window);
        link.legs.emplace(id, Leg{circuit, PeerRoute{}, target, /*outbound=*/true, Clock::now()});
        ++outbound_circuits;

        it->second.opening = true;
        it->second.via     = via;
        it->second.circuit = id;
    }

    // No connection yet: what it will run on — this stream, or a datagram
    // connection the relay forwards — is the relay's answer (accept_leg). The
    // circuit is made now all the same, so that whatever the far end sends ahead
    // of the acceptance is kept.
    const bool datagrams = circuits && transport_of(*network, via) == TransportKind::Udp;
    Bytes msg = message(kOpOpen, id, PeerId::kSize + 4 + 1);
    append_peer_id(msg, target);
    degitx::append_be<uint32_t>(msg, config.window);
    msg.push_back(datagrams ? kOfferDatagrams : 0);
    send(via, msg);
}

void Relay::State::release_attempt(const PeerId& target, const PeerId& carrier,
                                   uint32_t circuit) {
    auto attempt = attempts.find(target);
    if (attempt == attempts.end()) return;
    // Only the circuit the attempt is actually waiting on: a late drop belonging to
    // a superseded leg must not clear the state of the one now in flight.
    if (attempt->second.circuit != circuit || attempt->second.via != carrier) return;
    attempt->second.opening = false;
    attempt->second.circuit = kNoCircuit;
}

void Relay::State::finish_attempt(const PeerId& target, bool succeeded) {
    std::lock_guard<std::mutex> lock(mutex);
    if (attempts.erase(target) == 0) return;
    if (!succeeded) cooldown[target] = Clock::now() + config.cooldown;
}

// ── Peer lifecycle ──────────────────────────────────────────────────────────

void Relay::State::on_peer_connected(const Peer& peer) {
    if (!running.load()) return;
    tell_serving(peer.id());
    finish_attempt(peer.id(), /*succeeded=*/true);
    note_carrier(peer);

    if (!config.upgrade_with_hole_punch) return;
    const auto info = peer.info();
    if (!info || info->transport != TransportKind::Relay) return;

    // A circuit is a fallback, not a destination. Now that the two ends are peers
    // they can arrange a punch over the very circuit carrying them, and if it lands
    // the peer table prefers the direct link at both ends and swaps the route with
    // no disconnect event — the application never sees the seam.
    if (HolePunchService* hole_punch = punch.load()) {
        DEGITX_LOG_INFO(kLogRelay, "Relayed peer {} is up; trying to replace the circuit with a "
                        "direct link", peer.id().short_hex());
        if (Status punching = hole_punch->punch(peer.id()); !punching)
            DEGITX_LOG_DEBUG(kLogRelay, "No punch to {}: {}", peer.id().short_hex(),
                             punching.error().message());
    }
}

void Relay::State::tell_serving(const PeerId& peer) {
    if (!config.serve) return;
    const Bytes msg = message(kOpServing, kNoCircuit);
    network->send(peer, MessageType::Relay, ByteView(msg));
}

void Relay::State::note_carrier(const Peer& peer) {
    const auto info = peer.info();
    std::lock_guard<std::mutex> lock(mutex);
    // Not knowing is safe — nothing is held against any relay — and so it is
    // where this starts; holding a loss against the wrong one is not.
    carried_by.erase(peer.id());
    if (!info || info->transport != TransportKind::Relay) return;
    // The circuit the event is about, by its connection: of two circuits crossing
    // (both ends opening at once, through different relays), the one the peer
    // table took — which need not be the newer, nor the first one up.
    for (const auto& [carrier, link] : links) {
        for (const auto& [circuit, leg] : link.legs) {
            if (leg.route == peer.route()) {
                carried_by[peer.id()] = carrier;
                return;
            }
        }
    }
}

void Relay::State::on_peer_disconnected(const PeerId& id, CloseReason reason) {
    {
        // A relayed peer lost — not closed by either end, and not by our own
        // stopping — counts against its relay for a while (Config::avoid_lost).
        std::lock_guard<std::mutex> lock(mutex);
        if (auto carrier = carried_by.find(id); carrier != carried_by.end()) {
            const bool lost = reason == CloseReason::PeerReset ||
                              reason == CloseReason::IdleTimeout;
            if (lost && config.avoid_lost.count() > 0 && running.load()) {
                DEGITX_LOG_INFO(kLogRelay, "Lost {} through {}; other relays first for a while",
                                id.short_hex(), carrier->second.short_hex());
                avoided[id] = Avoided{carrier->second, Clock::now() + config.avoid_lost};
            }
            carried_by.erase(carrier);
        }
        // And if `id` is a relay, it is our own link to it that went, not its leg
        // to anyone: the peers it carried for us close below through no fault of
        // its, and what it was held to have lost goes too — a datagram circuit
        // through it falls silent with that link, and may well have timed out
        // first, counting our own loss against the relay.
        for (auto it = carried_by.begin(); it != carried_by.end();) {
            if (it->second == id) it = carried_by.erase(it);
            else                  ++it;
        }
        for (auto it = avoided.begin(); it != avoided.end();) {
            if (it->second.via == id) it = avoided.erase(it);
            else                      ++it;
        }
    }

    // Everything riding this link is over: the circuits we terminate through it,
    // and the ones we were carrying across it.
    std::unordered_map<uint32_t, Leg>     legs;
    std::unordered_map<uint32_t, Forward> forwards;
    {
        std::lock_guard<std::mutex> lock(mutex);
        serving.erase(id);
        auto link = links.find(id);
        if (link == links.end()) return;
        legs     = std::move(link->second.legs);
        forwards = std::move(link->second.forwards);
        links.erase(link);

        // Same bookkeeping take_leg does, which this path deliberately bypasses to
        // empty the whole link at once. Releasing the attempt is the part that must
        // not be skipped: the link entry is gone by the time `advance` runs below,
        // so nothing else would ever clear `opening` and the attempt would sit on a
        // dead carrier until its deadline, with answered relays left untried.
        for (const auto& [circuit, leg] : legs) {
            if (leg.outbound) {
                if (outbound_circuits) --outbound_circuits;
                release_attempt(leg.target, id, circuit);
            } else if (inbound_circuits) {
                --inbound_circuits;
            }
        }
    }

    for (const auto& [circuit, leg] : legs) {
        if (leg.circuit) wake(leg.route, leg.circuit->on_closed(CloseReason::PeerReset, /*orderly=*/false));
        circuits->close_circuit(leg.route, CloseReason::PeerReset);
        if (leg.outbound) advance(leg.target);
    }

    for (const auto& [circuit, fwd] : forwards) {
        // Tell the other side, and take its half out of the tables. This peer's own
        // half went with the link above, charges and all.
        Bytes msg = message(kOpClose, fwd.id, 1);
        msg.push_back(kCloseError);
        send(fwd.peer, msg);
        retire(*fwd.meter);
        std::lock_guard<std::mutex> lock(mutex);
        if (erase_forward(fwd.peer, fwd.id) && carried_circuits) --carried_circuits;
    }
}

void Relay::State::on_peer_writable(const PeerId& id) {
    // The carrier's send queue has drained, so circuits that stopped on it may go
    // again. Gathered first, woken after: waking runs the connection's send path.
    std::vector<std::pair<std::shared_ptr<Circuit>, PeerRoute>> waiting;
    {
        std::lock_guard<std::mutex> lock(mutex);
        auto link = links.find(id);
        if (link == links.end()) return;
        waiting.reserve(link->second.legs.size());
        for (const auto& [circuit, leg] : link->second.legs)
            if (leg.circuit) waiting.emplace_back(leg.circuit, leg.route);
    }
    for (const auto& [circuit, route] : waiting) wake(route, circuit->on_carrier_writable());
}

// ── Bookkeeping ─────────────────────────────────────────────────────────────

uint32_t Relay::State::allocate_id(PeerLink& link, const PeerId& peer) {
    const bool  even = network->local_id() < peer;
    const uint32_t first = even ? kFirstEvenId : kFirstOddId;
    if (link.next_id < first) link.next_id = first;

    for (int guard = 0; guard < 64; ++guard) {
        const uint32_t id = link.next_id;
        link.next_id = id + 2 >= kIdWrap ? first : id + 2;
        if (!link.legs.count(id) && !link.forwards.count(id)) return id;
    }
    return link.next_id;   // a link with tens of thousands of circuits; not reachable
}

bool Relay::State::spend_request(const PeerId& peer) {
    const auto now = Clock::now();
    // No ceiling and no sweep, deliberately. An entry is only ever created for a
    // peer we hold — nothing else can reach this code — and on_peer_disconnected
    // erases it, so the table is bounded by the peer count. The "drop the whole
    // table when it grows too large" trick that guards the equivalent budget in
    // HolePunch would be actively wrong here: this table holds live circuits, not
    // just counters, and clearing it would orphan every one of them.
    PeerLink& link = links[peer];
    if (now - link.window_started >= config.request_window) {
        link.window_started = now;
        link.requests = 0;
    }
    if (link.requests >= config.request_budget) return false;
    ++link.requests;
    return true;
}

uint64_t Relay::State::carried() const {
    uint64_t total = carried_bytes.load(std::memory_order_relaxed);
    // Forwarded circuits still running count in their meters.
    for (const auto& [peer, link] : links)
        for (const auto& [circuit, fwd] : link.forwards)
            if (fwd.opener && fwd.meter->cid != 0) total += fwd.meter->bytes;
    return total;
}

void Relay::State::measure(Clock::time_point now, uint64_t also) {
    std::lock_guard<std::mutex> lock(mutex);
    const auto over = now - measured_at;
    if (over < kRateOver) return;
    const uint64_t bytes = carried() + also;
    // The first only marks where to count from. A count that went back — the
    // application's, of streams that ended — is nothing carried.
    if (measured_at != Clock::time_point{})
        rate_bps = bytes > measured_bytes
                       ? static_cast<uint64_t>(double(bytes - measured_bytes) * 8 /
                                               std::chrono::duration<double>(over).count())
                       : 0;
    measured_bytes = bytes;
    measured_at    = now;
}

bool Relay::State::full() const {
    return carried_circuits >= config.max_circuits ||
           (config.max_carried_rate_bps != 0 && rate_bps >= config.max_carried_rate_bps);
}

bool Relay::State::busy() const {
    return carried_circuits >= config.max_circuits - config.max_circuits / 4 ||
           (config.max_carried_rate_bps != 0 &&
            rate_bps >= config.max_carried_rate_bps - config.max_carried_rate_bps / 4);
}

bool Relay::State::in_cooldown(const PeerId& target) const {
    auto it = cooldown.find(target);
    return it != cooldown.end() && Clock::now() < it->second;
}

bool Relay::State::avoids(const PeerId& target, const PeerId& via, Clock::time_point now) const {
    auto it = avoided.find(target);
    return it != avoided.end() && it->second.via == via && now < it->second.until;
}

int Relay::State::rank(const PeerId& target, const Answer& answer, Clock::time_point now) const {
    if (avoids(target, answer.via, now)) return 2;
    return answer.datagrams ? 0 : 1;
}

bool Relay::State::take_answer(Attempt& attempt, const PeerId& from) {
    auto it = std::find(attempt.waiting.begin(), attempt.waiting.end(), from);
    if (it == attempt.waiting.end()) return false;
    attempt.waiting.erase(it);
    return true;
}

Relay::State::Dropped Relay::State::take_leg(const PeerId& carrier, uint32_t circuit) {
    std::lock_guard<std::mutex> lock(mutex);
    Dropped out;
    auto link = links.find(carrier);
    if (link == links.end()) return out;
    auto leg = link->second.legs.find(circuit);
    if (leg == link->second.legs.end()) return out;

    out.found    = true;
    out.circuit  = leg->second.circuit;
    out.route    = leg->second.route;
    out.target   = leg->second.target;
    out.outbound = leg->second.outbound;

    if (out.outbound) {
        if (outbound_circuits) --outbound_circuits;
        release_attempt(out.target, carrier, circuit);
    } else if (inbound_circuits) {
        --inbound_circuits;
    }
    link->second.legs.erase(leg);
    return out;
}

void Relay::State::set_route(const PeerId& carrier, uint32_t circuit, PeerRoute route) {
    std::lock_guard<std::mutex> lock(mutex);
    auto link = links.find(carrier);
    if (link == links.end()) return;
    auto leg = link->second.legs.find(circuit);
    if (leg != link->second.legs.end()) leg->second.route = route;
}

void Relay::State::abandon_leg(const PeerId& carrier, uint32_t circuit) {
    // The leg may already be gone — a link that was never adopted releases it as
    // it dies — but the relay has still to hear.
    take_leg(carrier, circuit);
    Bytes msg = message(kOpClose, circuit, 1);
    msg.push_back(kCloseError);
    send(carrier, msg);
}

void Relay::State::wake(PeerRoute route, IoEvents events) {
    if (events.empty() || route.conn == kInvalidConnId) return;
    circuits->wake_circuit(route, events);
}

std::optional<Relay::State::Forward> Relay::State::erase_forward(const PeerId& peer,
                                                                 uint32_t circuit) {
    auto link = links.find(peer);
    if (link == links.end()) return std::nullopt;
    auto fwd = link->second.forwards.find(circuit);
    if (fwd == link->second.forwards.end()) return std::nullopt;

    const Forward taken = fwd->second;
    if (taken.opener && link->second.opened) --link->second.opened;
    link->second.forwards.erase(fwd);
    return taken;
}

void Relay::State::close_carried(const PeerId& peer, uint32_t circuit, uint8_t reason,
                                 bool tell_far, bool tell_near) {
    std::optional<Forward> forward;
    {
        std::lock_guard<std::mutex> lock(mutex);
        forward = erase_forward(peer, circuit);
        if (!forward) return;
        erase_forward(forward->peer, forward->id);
        if (carried_circuits) --carried_circuits;
    }
    retire(*forward->meter);

    if (tell_far) {
        Bytes msg = message(kOpClose, forward->id, 1);
        msg.push_back(reason);
        send(forward->peer, msg);
    }
    if (tell_near) {
        Bytes msg = message(kOpClose, circuit, 1);
        msg.push_back(reason);
        send(peer, msg);
    }
}

void Relay::State::retire(Meter& meter) {
    // Whoever gets here first: two legs can end the same circuit at once.
    const uint64_t cid = meter.cid.exchange(0);
    if (cid == 0) return;
    circuits->stop_forwarding(cid);
    carried_bytes.fetch_add(meter.bytes.load(std::memory_order_relaxed), std::memory_order_relaxed);
}

void Relay::State::deny(const PeerId& to, uint32_t circuit, uint8_t reason) {
    Bytes msg = message(kOpDeny, circuit, 1);
    msg.push_back(reason);
    send(to, msg);
}

// ── Periodic work ───────────────────────────────────────────────────────────

void Relay::State::tick() {
    if (!running.load()) return;
    const auto now = Clock::now();
    if (config.serve) measure(now, config.also_carried ? config.also_carried() : 0);

    std::vector<PeerId>                     timed_out;
    std::vector<PeerId>                     to_advance;
    std::vector<std::pair<PeerId, uint32_t>> expired;
    std::vector<std::pair<PeerId, uint32_t>> unanswered;
    struct Credit { PeerId to; uint32_t circuit; uint32_t bytes; };
    std::vector<Credit>                     credits;
    {
        std::lock_guard<std::mutex> lock(mutex);
        for (auto it = cooldown.begin(); it != cooldown.end();) {
            if (now >= it->second) it = cooldown.erase(it);
            else                   ++it;
        }
        for (auto it = avoided.begin(); it != avoided.end();) {
            if (now >= it->second.until) it = avoided.erase(it);
            else                         ++it;
        }
        for (const auto& [target, attempt] : attempts) {
            if (now >= attempt.deadline) {
                timed_out.push_back(target);
            } else if (!attempt.opening && !attempt.ready.empty() && now >= attempt.settle) {
                to_advance.push_back(target);
            }
        }

        for (auto& [peer, link] : links) {
            for (auto& [circuit, fwd] : link.forwards) {
                // Circuits we carry that have outstayed their welcome.
                if (fwd.opener && config.max_circuit_duration.count() != 0 &&
                    now - fwd.meter->started >= config.max_circuit_duration)
                    expired.emplace_back(peer, circuit);
                // Credit held back from a sender that has since come back within
                // its rate.
                if (fwd.held_credit != 0 && !fwd.rate.in_debt(now)) {
                    credits.push_back(Credit{peer, circuit, fwd.held_credit});
                    fwd.held_credit = 0;
                }
            }
            // Circuits we opened that the relay never answered. The connection is
            // made only on acceptance, so no establish deadline covers them: this
            // is what reaps them.
            for (const auto& [circuit, leg] : link.legs)
                if (leg.outbound && leg.route.conn == kInvalidConnId &&
                    now - leg.opened >= config.open_timeout)
                    unanswered.emplace_back(peer, circuit);
        }
    }

    for (const PeerId& target : timed_out) {
        DEGITX_LOG_DEBUG(kLogRelay, "No relay found for {}", target.short_hex());
        finish_attempt(target, /*succeeded=*/false);
    }
    for (const PeerId& target : to_advance) advance(target);
    for (const auto& [peer, circuit] : expired)
        close_carried(peer, circuit, kCloseLimit, /*tell_far=*/true, /*tell_near=*/true);
    for (const auto& [peer, circuit] : unanswered) abandon_leg(peer, circuit);
    for (const Credit& credit : credits) {
        Bytes msg = message(kOpCredit, credit.circuit, 4);
        degitx::append_be<uint32_t>(msg, credit.bytes);
        send(credit.to, msg);
    }
}

void Relay::State::shutdown() {
    running.store(false);
    punch.store(nullptr);

    // Only the tables. The circuits themselves are deliberately NOT touched here:
    // stop() runs on whatever thread is taking the node down, while a circuit
    // belongs to the reactor thread that owns its connection, and reaching into one
    // from here would be exactly the cross-thread access this design does not have
    // anywhere else. Nothing is left dangling by that — subsystems stop before the
    // reactors do, and each reactor then closes its connections, which shuts each
    // circuit down and releases its link on the one thread that owns it.
    std::lock_guard<std::mutex> lock(mutex);
    links.clear();
    attempts.clear();
    cooldown.clear();
    serving.clear();
    carried_by.clear();
    avoided.clear();
    outbound_circuits = 0;
    inbound_circuits  = 0;
    carried_circuits  = 0;
}

// ── Subsystem ───────────────────────────────────────────────────────────────

Relay::Relay() : Relay(Config()) {}

Relay::Relay(Config config) : config_(std::move(config)), state_(std::make_shared<State>()) {
    state_->config = config_;
}

Relay::~Relay() = default;

void Relay::attach(NodeContext& ctx) {
    state_->network  = &ctx.network;
    // Without it this node can still serve as a relay, but it cannot terminate a
    // circuit — there would be nothing to turn the byte stream into a connection.
    state_->circuits = ctx.services.get<CircuitService>();

    ctx.services.provide<RelayService>(this);

    // The handlers hold the shared state rather than `this`: the router keeps them
    // for the node's life, and the state is what they need anyway.
    auto state = state_;
    ctx.network.on(MessageType::Relay,
                   [state](const Peer& peer, ByteView payload) { state->handle(peer, payload); });
    ctx.network.on_peer_connected([state](const Peer& peer) { state->on_peer_connected(peer); });
    ctx.network.on_peer_disconnected(
        [state](const PeerId& id, CloseReason reason) { state->on_peer_disconnected(id, reason); });
    ctx.network.on_peer_writable([state](const Peer& peer) { state->on_peer_writable(peer.id()); });
    // Serving may have gone on the link that lost.
    // And a relayed peer may have moved to a direct link, or another relay.
    ctx.network.on_peer_rerouted([state](const Peer& peer) {
        if (!state->running.load()) return;
        state->tell_serving(peer.id());
        state->note_carrier(peer);
    });

    services_ = &ctx.services;
    runtime_  = &ctx.runtime;
}

Status Relay::start() {
    if (!state_->circuits) {
        DEGITX_LOG_WARN(kLogRelay, "No CircuitService is published; this node can relay for "
                        "others but cannot itself be relayed");
    }
    // Resolved here rather than in attach(): HolePunch may be attached after us, and
    // every attach() runs before any start().
    if (services_ && config_.upgrade_with_hole_punch)
        state_->punch.store(services_->get<HolePunchService>());

    state_->running.store(true);
    tasks_.emplace(runtime_->loop());
    tasks_->spawn(keep_time());
    return {};
}

void Relay::stop() {
    tasks_.reset();
    state_->shutdown();
}

Status Relay::connect_via_relay(const PeerId& target) {
    if (!state_->running.load()) return Error{Errc::invalid_state, "relaying is not running"};
    if (!config_.enable_client)
        return Error{Errc::unsupported, "this node does not use relays (Config::enable_client)"};
    if (!state_->circuits || !state_->network)
        return Error{Errc::unsupported, "the node publishes no CircuitService"};
    if (target == state_->network->local_id())
        return Error{Errc::invalid_argument, "cannot relay to this node itself"};
    return state_->begin_attempt(target);
}

degitx::async::Task<void> Relay::keep_time() {
    while (co_await degitx::async::sleep_for(config_.tick)) state_->tick();
}

size_t Relay::circuits() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->outbound_circuits + state_->inbound_circuits;
}

size_t Relay::carried_circuits() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->carried_circuits;
}

uint64_t Relay::refused_circuits() const noexcept {
    return state_->refused_circuits.load(std::memory_order_relaxed);
}

size_t Relay::forwarded_circuits() const {
    size_t n = 0;
    std::lock_guard<std::mutex> lock(state_->mutex);
    for (const auto& [peer, link] : state_->links)
        for (const auto& [circuit, fwd] : link.forwards)
            if (fwd.opener && fwd.meter->cid != 0) ++n;
    return n;
}

uint64_t Relay::carried_bytes() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->carried();
}

uint64_t Relay::carried_rate_bps() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->rate_bps;
}

bool Relay::serves(const PeerId& peer) const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->serving.count(peer) != 0;
}

size_t Relay::attempts() const {
    std::lock_guard<std::mutex> lock(state_->mutex);
    return state_->attempts.size();
}

} // namespace librats
