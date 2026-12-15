// bench_path.cpp — the transport against a path that pushes back.
//
// bench_transport measures the two wires end to end, but only over paths that
// are far too good to exercise the half of the datagram transport that exists
// for bad ones: loopback has no delay, no queue and no loss, and a LAN has a
// round trip measured in microseconds. On both of those, slow start reaches its
// ceiling before the first millisecond is out, the pacer's budget exceeds a whole
// window, nothing is ever retransmitted and the congestion window is never
// reduced. Every number they produce is therefore a *floor* on cost and says
// nothing at all about behaviour.
//
// tools/badnet.sh fills part of that gap by putting netem in the way — and it is
// the right tool for asking "does this still work when the network is hostile".
// It is the wrong tool for asking "did this change make it worse", because netem
// is random: two runs of the same binary differ by more than most regressions do,
// so a verdict needs many runs and still resolves only large effects.
//
// So this suite does not use a network at all. A UdpConnection never reads the
// clock itself — every entry point takes `now` — which makes the whole congestion
// controller a pure function of its inputs and lets it be driven in virtual time
// against a model of the thing that actually pushes back:
//
//     sender ──▶ [ drop-tail queue ] ──▶ [ serialiser at the link rate ] ──▶
//                                          ──▶ [ propagation delay ] ──▶ receiver
//
// A packet is dropped when the transmission backlog in front of it exceeds the
// queue, or with the configured probability. Nothing else is modelled, and
// nothing needs to be: this is the mechanism every loss-based congestion control
// is a response to.
//
// ── What is measured ────────────────────────────────────────────────────────
//
//   bulk   — one-way transfer over paths of different rate, delay and queue
//            depth. Utilisation is the headline; retransmissions and window
//            reductions say *how* it was reached. This is where a slow start
//            that overshoots, or a pacer that bursts, shows up.
//   idle   — transfer, silence, transfer. What the congestion window is worth
//            after nobody has validated it for ten seconds, and what the burst
//            that follows costs. The shape of most peer-to-peer traffic.
//   tail   — request/response, where the packet that goes missing is the last
//            one and has nothing behind it to reveal the loss. Reported as a
//            latency distribution, because the median is unaffected and the
//            whole effect lives in the tail.
//   realtime — live video, one message a frame: frame latency, the share of
//            frames that miss an interactive deadline, freezes, and how long the
//            stream takes to be back on time after an outage or a capacity
//            change, with a fixed-rate source and with one that retargets
//            itself from PathStats, under random and bursty loss, competing
//            traffic and video coming back the other way; then the same
//            against source shapes — keyframe size, intra refresh, noisy
//            frames, a slow rate control, temporal layers — since how an
//            encoder spreads its rate is all a codec changes for the path.
//            Then jitter with no queue behind it, and sources close to the
//            link's rate, where the sender's own queue must still be seen.
//            Every frame is a live message (SendOptions::lifetime), dropped
//            when it cannot make the player's deadline; `--reliable-video`
//            sends them reliably instead, `--no-fec` without repair symbols.
//            `--realtime` runs only this section. Then video from one sender
//            to several peers through its uplink, a connection to each.
//
// ── Reading the numbers ─────────────────────────────────────────────────────
//
// Everything here is deterministic: same binary, same numbers, every time. That
// is the point — it makes small regressions visible, which no real path does.
// But a row with random loss is ONE draw of it, and a change that alters the
// packet count reshuffles which packets die: compare such rows over many seeds
// (--seeds=N: every row run over seeds 1..N side by side, each cell their mean
// and the line under it the least-most), never one. So is a row without loss:
// the controller draws its probe phases from the connection id, and where a
// probe lands against a keyframe or a jitter spike moves the figures too — a
// seed salts the ids as well.
// The flip side is that a model is only ever as good as what it models: there is
// no reordering, no ack compression, no competing traffic and no variable delay,
// so these figures are not predictions of what a real network will give. They
// are a *comparison* — this build against that one — and should be read only
// that way. (The realtime section can add loss bursts, an outage, a link whose
// rate changes on a schedule, jitter and reordering, and acknowledgements handed
// back in bunches; still deterministic, still a model.)
//
// Build:  cmake -S bench -B bench/build && cmake --build bench/build --target bench_path

#include "framework/alloc_track.h"
#include "framework/bench.h"

#include "librats/security/plaintext_security.h"
#include "librats/transport/udp_connection.h"
#include "librats/transport/udp_wire.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <deque>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <numeric>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace librats;

namespace {

using Clock = UdpConnection::Clock;
using ms    = std::chrono::milliseconds;
using us    = std::chrono::microseconds;
using ns    = std::chrono::nanoseconds;

bool g_color = true;
/// The controller every Rig in the current pass runs.
CongestionAlgorithm g_algo = CongestionAlgorithm::Bbr;
/// The realtime section sends each frame reliably, on its lane, instead of as a
/// live message — what every build before live messages did (--reliable-video).
bool g_reliable_video = false;
/// Live messages carry repair symbols on a lossy path (--no-fec: they do not).
bool g_fec = true;
/// The seeds every row runs over (--seeds=N for 1..N, --seeds=A-B). A seed is
/// one draw of everything random in a run: the path's losses and delays, the
/// source's noise and, through the connection ids, the controllers' own draws
/// (BBR picks its probe phases by its id). 0, the default, is the reference run
/// every build is compared on.
std::vector<unsigned> g_seeds{0};
/// The seed the run on this thread draws from.
thread_local unsigned t_seed = 0;
const char* col(const char* code) { return g_color ? code : ""; }

// ── The path ────────────────────────────────────────────────────────────────

struct InFlight {
    Clock::time_point arrive;
    Address           to, from;
    Bytes             bytes;
};

/// One direction: a drop-tail queue in front of a serialiser, then a fixed delay.
struct Direction {
    double          rate_bps   = 0;
    Clock::duration delay{};
    size_t          queue_pkts = 0;   ///< depth in full-size packets
    double          loss       = 0;   ///< per-packet probability, on top of the queue

    /// When the serialiser finishes what it has already accepted. The backlog in
    /// front of a new packet — and therefore the queue occupancy it must fit in —
    /// is exactly this minus now.
    Clock::time_point    busy_until{};
    std::deque<InFlight> wire;
    size_t               drops = 0;

    /// Mean length of a loss burst. When set, `loss` is no longer drawn packet by
    /// packet: the direction alternates between clear spells and bursts that
    /// lose everything, both of exponentially distributed length, in proportion
    /// to give `loss` overall (a Gilbert-Elliott channel in time). That is the
    /// shape of loss on Wi-Fi and cellular links, where one fade or collision
    /// takes out a run of packets, not one. It runs on time rather than on
    /// packets on purpose: a burst is a property of the radio, and a sender that
    /// backs off must not thereby stretch it.
    Clock::duration   burst{};
    bool              in_burst = false;
    Clock::time_point burst_flip{};    ///< when the current spell ends
};

class Path;

/// One end of a connection on the model: the host a UdpConnection runs on, a
/// responder that accepts the first Initial it is sent, and the few questions the
/// rows below ask of either side.
///
/// Both ends run the plaintext handshake: the model is about packets, and the
/// rows are comparable with each other and across builds whatever the cipher
/// costs (bench_crypto measures that).
class Peer final : public UdpConnectionHost {
public:
    Peer(Path& path, const Address& addr, CongestionAlgorithm algo)
        : path_(path), addr_(addr), security_(Identity::generate()) {
        config_.congestion = algo;
        config_.live_fec   = g_fec;
    }

    const Address& addr() const noexcept { return addr_; }

    void dial(const Address& to, udp::Cid cid, Clock::time_point now) {
        conn_ = UdpConnection::dial(*this, security_, to, cid, now, config_);
    }

    void receive(uint8_t* data, size_t len, const Address& from, Clock::time_point now) {
        if (conn_) {
            conn_->on_datagram(data, len, from, now);
            return;
        }
        udp::LongPacket p;
        if (!udp::decode_long(data, len, p) || p.type != udp::LongType::Initial) return;
        conn_ = UdpConnection::accept(*this, security_, from, p, len, false, now, config_);
        if (conn_) conn_->answer(now);
    }

    /// Queue one message of `bytes` on `type`'s lane if the connection is kept no
    /// fuller than the old byte stream kept itself — 2 MiB, or twice the window
    /// above that — and let it send. The bytes taken: the message or nothing.
    size_t write(size_t bytes, Clock::time_point now, MessageType type = MessageType::App) {
        if (!conn_ || !conn_->established()) return 0;
        const size_t limit = (std::max)(size_t{2} << 20, 2 * size_t{conn_->recovery().cwnd()});
        if (conn_->queued_bytes() >= limit) return 0;
        static const std::vector<uint8_t> payload(1 << 20, 0xAB);
        bytes = (std::min)(bytes, payload.size());
        if (!conn_->send_message(FrameHeader{type, 0, 0}, ByteView(payload.data(), bytes))) return 0;
        conn_->flush(now);
        return bytes;
    }

    /// The channel live messages are sent on, so the far end can tell them apart.
    static constexpr uint16_t kLiveChannel = 1;

    /// Queue one live message of `bytes`, worth delivering until `deadline`, whose
    /// first four bytes are `tag` — delivery is in no order and not certain, so the
    /// far end needs to know which one it got. Taken unless it is larger than a
    /// live message may be (SendOptions::kMaxLivePayload), as the API refuses it.
    bool write_live(size_t bytes, uint32_t tag, Clock::time_point deadline, Clock::time_point now) {
        if (!conn_ || !conn_->established()) return false;
        // Per thread: the tag is written into it, and seeds run side by side.
        static thread_local std::vector<uint8_t> payload(SendOptions::kMaxLivePayload, 0xAB);
        if (bytes > payload.size()) return false;
        bytes = (std::max)(sizeof(tag), bytes);
        std::memcpy(payload.data(), &tag, sizeof(tag));
        if (!conn_->send_live(FrameHeader{MessageType::App, 0, kLiveChannel},
                              ByteView(payload.data(), bytes), deadline))
            return false;
        conn_->flush(now);
        return true;
    }

    void tick(Clock::time_point now) {
        if (!conn_) return;
        const auto due = conn_->next_deadline();
        if (due && *due <= now) conn_->tick(now);
        conn_->deliver(now, [&](const Frame& f) {
            if (f.header.type == MessageType::App && f.header.channel == kLiveChannel) {
                uint32_t tag = 0;
                std::memcpy(&tag, f.payload.data(), sizeof(tag));
                live_arrivals.push_back(tag);
            } else if (f.header.type == MessageType::App) {
                ++app_messages;
            }
            delivered += f.payload.size();
            return true;
        });
    }

    UdpConnection* conn() noexcept { return conn_.get(); }
    bool     dead() const noexcept { return conn_ && conn_->dead(); }
    uint32_t cwnd() const noexcept { return conn_ ? conn_->recovery().cwnd() : 0; }
    uint32_t retransmits() const noexcept { return conn_ ? conn_->recovery().retransmits() : 0; }
    uint32_t congestion_events() const noexcept { return conn_ ? conn_->recovery().congestion_events() : 0; }
    const cc::RttEstimate& rtt() const noexcept { return conn_->recovery().rtt(); }
    const cc::CongestionController& congestion() const noexcept { return conn_->recovery().congestion(); }
    PathStats path_stats() const noexcept { return conn_ ? conn_->path_stats() : PathStats{}; }

    // — UdpConnectionHost —
    uint8_t* datagram_buffer() override { return buf_.data(); }
    void     send_datagram(const Address& to, size_t len) override;
    void     connection_events(UdpConnection&, uint32_t) override {}
    void     reset_token(udp::Cid cid, uint8_t* out) override {
        std::memset(out, 0, udp::kResetTokenSize);
        std::memcpy(out, &cid, sizeof(cid));
    }

    uint64_t delivered    = 0;   ///< payload bytes of every message handed over
    uint64_t app_messages = 0;   ///< reliable App messages handed over
    std::vector<uint32_t> live_arrivals;   ///< tags of live messages handed over, not yet looked at

private:
    Path&                                  path_;
    Address                                addr_;
    PlaintextSecurity                      security_;
    UdpConnectionConfig                    config_;
    std::unique_ptr<UdpConnection>         conn_;
    std::array<uint8_t, udp::kMaxDatagram> buf_{};
};

/// Any number of sender/receiver pairs sharing one bottleneck: everything
/// addressed to a receiver queues in the forward direction, everything addressed
/// to a sender in the reverse one.
class Path {
public:
    /// The run's seed draws the losses and delays: one seed is one sample, and a
    /// loss row only says something over many of them (--seeds).
    Path(Direction fwd, Direction rev) : fwd_(fwd), rev_(rev), rng_(seed()) {}

    /// Say which side of the path `peer` is on, before it sends anything.
    void place(Peer* peer, bool receiver) { ends_.push_back(End{peer, receiver}); }

    void send_datagram(const Address& sender, const Address& to, const uint8_t* data, size_t len) {
        const Address from = outside(sender, now_);
        const End* end = find(to, now_);
        Direction& d = (end && end->receiver) ? fwd_ : rev_;

        // Nanoseconds, not microseconds: at a gigabit a full packet serialises in
        // ~10 us, and truncating that makes the link a tenth faster than it says.
        const auto serial     = ns(static_cast<long long>((len + 28) * 8 * 1e9 / d.rate_bps));
        const auto pkt_serial = ns(static_cast<long long>((udp::kMaxDatagram + 28) * 8 * 1e9 / d.rate_bps));
        const auto backlog    = d.busy_until > now_ ? (d.busy_until - now_)
                                                    : Clock::duration::zero();

        if (dark(now_)) { ++d.drops; return; }
        if (backlog > pkt_serial * static_cast<long long>(d.queue_pkts)) { ++d.drops; return; }
        // A deliberate, deterministic hole — used by the memory section, where a
        // random one would make the figure differ from run to run.
        if (&d == &fwd_ && drop_burst_ > 0) { --drop_burst_; ++d.drops; return; }
        if (d.loss > 0 && d.burst > Clock::duration::zero()) {
            // A clear spell lasts burst * (1 - loss) / loss on average, so the
            // share of time spent in bursts — and of packets lost — is `loss`.
            while (d.burst_flip <= now_) {
                if (d.burst_flip != Clock::time_point{}) d.in_burst = !d.in_burst;
                const double mean = d.in_burst ? 1.0 : (1 - d.loss) / d.loss;
                d.burst_flip = (std::max)(d.burst_flip, Clock::time_point{} + ns(1)) +
                    std::chrono::duration_cast<Clock::duration>(d.burst * (-std::log(1 - unit_(rng_)) * mean));
            }
            if (d.in_burst) { ++d.drops; return; }
        } else if (d.loss > 0 && unit_(rng_) < d.loss) { ++d.drops; return; }

        d.busy_until = (std::max)(now_, d.busy_until) + serial;
        Clock::time_point arrive = d.busy_until + d.delay;
        if (&d == &rev_ && bunch_ > Clock::duration::zero())
            arrive = Clock::time_point{} + ((arrive.time_since_epoch() / bunch_) + 1) * bunch_;
        if (late_.share == 0) {
            d.wire.push_back(InFlight{arrive, to, from, Bytes(data, data + len)});
            return;
        }
        if (late_.normal)                   arrive += (std::max)(Clock::duration(-d.delay),
                                                std::chrono::duration_cast<Clock::duration>(late_.by * normal_(rng_)));
        else if (late_.scattered)           arrive += std::chrono::duration_cast<Clock::duration>(late_.by * unit_(rng_));
        else if (unit_(rng_) < late_.share) arrive += late_.by;
        if (!late_.reorders && !d.wire.empty()) arrive = (std::max)(arrive, d.wire.back().arrive);
        // In arrival order: one held back is overtaken by those behind it.
        auto at = d.wire.end();
        while (at != d.wire.begin() && std::prev(at)->arrive > arrive) --at;
        d.wire.insert(at, InFlight{arrive, to, from, Bytes(data, data + len)});
    }

    /// Advance the model to `now`, delivering everything that has arrived.
    void deliver_until(Clock::time_point now) {
        now_ = now;
        for (Direction* d : {&fwd_, &rev_}) {
            while (!d->wire.empty() && d->wire.front().arrive <= now) {
                InFlight f = std::move(d->wire.front());
                d->wire.pop_front();
                if (dark(f.arrive)) { ++d->drops; continue; }
                if (const End* end = find(f.to, f.arrive)) end->peer->receive(f.bytes.data(), f.bytes.size(), f.from, now);
            }
        }
    }

    void set_now(Clock::time_point now) { now_ = now; }
    /// Swallow the next `n` packets travelling towards the receiver.
    void   drop_next(size_t n) { drop_burst_ = n; }
    /// Change the link rate both ways from now on — a path that loses capacity
    /// mid-transfer (a Wi-Fi rate step, a cross-traffic burst upstream). The queue
    /// keeps its depth in packets, so it now holds proportionally more time.
    void   set_rate(double bps) { fwd_.rate_bps = rev_.rate_bps = bps; }
    /// Let nothing through either way over [from, to): neither what is sent then
    /// nor what was due to land then. A link that goes dark — a Wi-Fi roam, a
    /// cellular handover — loses what it was carrying.
    void   set_outage(Clock::time_point from, Clock::time_point to) { dark_from_ = from; dark_to_ = to; }
    /// From `at` on, `inside` is seen at `outside`: what it sends leaves from
    /// there, only what is sent there reaches it, and what still goes to where it
    /// was is lost — a NAT's new mapping, or with another IP, another network.
    void   move(const Address& inside, const Address& outside, Clock::time_point at) {
        move_from_ = inside;
        move_to_   = outside;
        move_at_   = at;
    }
    /// Hold back a `share` of the datagrams, both ways, `by` past their turn — not
    /// in the queue, which they leave on time: a radio's retries, a host's late
    /// timer. One held back holds back those behind it too, as a Wi-Fi receiver's
    /// block-ack window does — delay without reordering — unless `reorders`, when
    /// those behind overtake it.
    void   hold_back(double share, Clock::duration by, bool reorders) { late_ = Late{share, by, reorders, false}; }
    /// Delay every datagram, both ways, by its own draw from [0, `up_to`]: a path
    /// whose packets do not keep to one queue — per-packet jitter, a bonded link —
    /// so they overtake one another all the time; or, unless `reorders`, one that
    /// keeps them in order, each held back by those before it — a radio that
    /// waits for its medium.
    void   scatter(Clock::duration up_to, bool reorders = true) { late_ = Late{1, up_to, reorders, true}; }
    /// Move every datagram, both ways, off the path's delay by its own draw from a
    /// normal distribution of deviation `sd` — earlier as often as later, never
    /// before the wire could have carried it: netem's `delay D sd distribution
    /// normal`. Kept in order unless `reorders`, as netem keeps it with a `rate`
    /// (one held back holds back those behind it, which then land in a bunch) and
    /// does not without one. A radio that holds packets and hands them on in bursts.
    void   vary(Clock::duration sd, bool reorders = false) { late_ = Late{1, sd, reorders, false, true}; }
    /// Hand what travels back to the senders over in bunches, on the tick of a clock
    /// that runs `every`: a Wi-Fi station that sends its acknowledgements in one
    /// transmit opportunity, a receiver that reads its socket in batches. Within a
    /// bunch, what left last waited least — so the round trip a sender reads off
    /// the acknowledgements falls along each bunch even while a queue grows.
    void   bunch_acks(Clock::duration every) { bunch_ = every; }
    size_t drops()     const { return fwd_.drops + rev_.drops; }
    size_t fwd_drops() const { return fwd_.drops; }

private:
    static unsigned seed() { return t_seed != 0 ? t_seed : 12345u; }

    struct End {
        Peer* peer;
        bool  receiver;
    };
    bool dark(Clock::time_point t) const { return t >= dark_from_ && t < dark_to_; }
    Address outside(const Address& inside, Clock::time_point t) const {
        return move_at_ != Clock::time_point{} && t >= move_at_ && inside == move_from_ ? move_to_ : inside;
    }
    /// The end reached at `a` at `t`.
    const End* find(const Address& a, Clock::time_point t) const {
        for (const End& e : ends_) if (outside(e.peer->addr(), t) == a) return &e;
        return nullptr;
    }

    Direction        fwd_, rev_;
    std::vector<End> ends_;
    Clock::time_point now_{};
    Clock::time_point dark_from_{}, dark_to_{};
    Address           move_from_, move_to_;
    Clock::time_point move_at_{};
    size_t       drop_burst_ = 0;
    struct Late {
        double          share = 0;
        Clock::duration by{};
        bool            reorders = false;
        bool            scattered = false;   ///< every datagram late by a draw from [0, by]
        bool            normal = false;      ///< every datagram moved by a draw from N(0, by)
    };
    Late         late_;
    Clock::duration bunch_{};
    std::mt19937 rng_;
    std::uniform_real_distribution<double> unit_{0.0, 1.0};
    std::normal_distribution<double>       normal_{0.0, 1.0};
};

void Peer::send_datagram(const Address& to, size_t len) { path_.send_datagram(addr_, to, buf_.data(), len); }

/// Scratch the feeder writes from and the drain reads into. Shared and allocated
/// once, deliberately: a per-Rig buffer would be charged to whichever scenario
/// happened to build the Rig, and the memory section would be measuring the
/// benchmark's own scaffolding rather than the transport.
constexpr size_t kScratch = 64 * 1024;
std::vector<uint8_t>& feed_buffer() {
    static std::vector<uint8_t> v(kScratch, 0xAB);
    return v;
}

/// The id a pair dials under: `base`, salted by the run's seed, since the
/// controllers draw their randomness from it. Even, as a dialer's id is.
udp::Cid dial_id(udp::Cid base) { return base + (udp::Cid{t_seed} << 32); }

/// A connected pair on a virtual clock, with the model between them.
struct Rig {
    Address A{*IpAddress::parse("10.0.0.1"), 1111};
    Address B{*IpAddress::parse("10.0.0.2"), 2222};
    Path    path;
    Clock::time_point now{};
    Peer    tx, rx;
    size_t  chunk = feed_buffer().size();

    Rig(double rate_mbps, int rtt_ms, double loss, size_t queue)
        : path(Direction{rate_mbps * 1e6, us(rtt_ms * 500), queue, loss, {}, {}, 0},
               Direction{rate_mbps * 1e6, us(rtt_ms * 500), queue, loss, {}, {}, 0}),
          tx(path, A, g_algo), rx(path, B, g_algo) {
        path.place(&tx, false);
        path.place(&rx, true);
        tx.dial(B, dial_id(0x10), now);
    }

    uint64_t delivered() const { return rx.delivered; }

    /// Step the model forward by `d`, offering the sender as much as it will take
    /// when `feed` is set. The step is well under any timer the connection arms,
    /// so nothing is resolved coarser than the transport itself would resolve it.
    void run(Clock::duration d, bool feed) {
        constexpr auto kStep = us(200);
        const auto end = now + d;
        while (now < end) {
            now += kStep;
            path.deliver_until(now);
            if (feed)
                for (int i = 0; i < 64; ++i)
                    if (tx.write(chunk, now) == 0) break;
            tx.tick(now);
            rx.tick(now);
        }
    }
};

// ── Reporting ───────────────────────────────────────────────────────────────

/// The table rows are being written into: each row becomes one benchmark record,
/// `<key><controller>/<row>`, its cells counters named after the columns and its
/// seeds the repetitions. A row indented under another is named under it.
struct Table {
    std::string              key;
    std::vector<std::string> cols;     ///< counter names, one per cell
    std::string              group;    ///< a sub-heading the rows sit under, if any
    std::string              parent;   ///< the last row that was not indented
    std::chrono::steady_clock::time_point mark;
};
Table g_table;
/// What every record's angle brackets carry: the controller and the switches
/// that change what a row measures.
std::string g_variant;

/// Start a table whose header the caller has printed itself.
void begin_table(const char* key, std::vector<std::string> cols) {
    g_table = Table{key, {}, "", "", std::chrono::steady_clock::now()};
    for (const std::string& c : cols) g_table.cols.push_back(bench::slug(c));
}

/// Print a table's header and start it.
void heading(const char* key, const char* title, std::initializer_list<const char*> cols) {
    std::printf("\n%s%s%s\n", col("\x1b[1m"), title, col("\x1b[0m"));
    std::printf("  %-30s", "");
    for (const char* c : cols) std::printf(" %9s", c);
    std::printf("\n  %-30s", "------------------------------");
    for (size_t i = 0; i < cols.size(); ++i) std::printf(" %9s", "---------");
    std::printf("\n");
    std::vector<std::string> names;
    for (const char* c : cols) names.push_back(*c ? c : "");
    begin_table(key, names);
}
void heading(const char* key, const char* title, const char* c1, const char* c2,
             const char* c3, const char* c4, const char* c5) {
    heading(key, title, {c1, c2, c3, c4, c5});
}

/// Run `measure` once per seed, side by side, and hand back what each run
/// returned, in seed order. Every run builds its own model and connections, so
/// runs share nothing but the read-only globals above.
template <class F>
auto over_seeds(F measure) {
    std::vector<decltype(measure())> runs(g_seeds.size());
    if (bench::listing()) return runs;   // names only: nothing is run
    std::atomic<size_t> next{0};
    const auto work = [&] {
        for (size_t i; (i = next++) < runs.size();) {
            t_seed  = g_seeds[i];
            runs[i] = measure();
        }
    };
    const unsigned own   = t_seed;
    const size_t   cores = (std::max)(std::thread::hardware_concurrency(), 1u);
    std::vector<std::thread> threads;
    for (size_t i = 1; i < (std::min)(runs.size(), cores); ++i) threads.emplace_back(work);
    work();
    for (std::thread& t : threads) t.join();
    t_seed = own;
    return runs;
}

/// One figure out of each run.
using Samples = std::vector<double>;
template <class R, class F>
Samples each(const std::vector<R>& runs, F figure) {
    Samples s;
    for (const R& r : runs) s.push_back(figure(r));
    return s;
}

/// Jain's fairness index of what each of several got: 1 an even split, 1/n
/// one of them taking it all.
double jain(const std::vector<double>& got) {
    double sum = 0, squares = 0;
    for (double g : got) { sum += g; squares += g * g; }
    return squares > 0 ? sum * sum / (got.size() * squares) : 1;
}

/// One cell of a table: the mean over the seeds, 9 columns wide as the table
/// shows it, and the least and the most of them, "lo-hi", for the line under
/// the row (empty with one seed). A run that never got there — infinity — is
/// left out of both and counted instead.
struct Cell {
    std::string         shown, spread;
    std::vector<double> values;   ///< one per seed, for the record; none for text
};
/// The colour a mean is shown in, or "" for none.
using Tint = const char* (*)(double);

/// `prec` decimals, then `unit` ("%", "s") inside the 9 columns.
Cell figure(const Samples& s, int prec, const char* unit = "", Tint tint = nullptr) {
    Samples got;
    for (double v : s)
        if (!std::isinf(v)) got.push_back(v);
    char buf[64];
    Cell c;
    c.values = s;
    if (got.empty()) {
        std::snprintf(buf, sizeof(buf), "%9s", "never");
        c.shown = buf;
        return c;
    }
    const double mean  = std::accumulate(got.begin(), got.end(), 0.0) / got.size();
    const int    width = 9 - static_cast<int>(std::strlen(unit));
    std::snprintf(buf, sizeof(buf), "%*.*f%s", width, prec, mean, unit);
    c.shown = buf;
    if (tint && g_color) c.shown = tint(mean) + c.shown + "\x1b[0m";
    if (s.size() < 2) return c;
    if (got.size() < s.size()) {
        std::snprintf(buf, sizeof(buf), "%zu never", s.size() - got.size());
    } else {
        // As many decimals as still fit the column; the unit is the cell's.
        const auto [lo, hi] = std::minmax_element(got.begin(), got.end());
        for (int p = prec; p >= 0; --p) {
            std::snprintf(buf, sizeof(buf), "%.*f-%.*f", p, *lo, p, *hi);
            if (std::strlen(buf) <= 9) break;
        }
    }
    c.spread = buf;
    return c;
}
Cell text(const char* s) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%9s", s);
    return Cell{buf, "", {}};
}

/// A share of frames late: green within what a call shrugs off, yellow past
/// what it visibly freezes on.
const char* late_tint(double late) { return late <= 1 ? "\x1b[32m" : late <= 5 ? "" : "\x1b[33m"; }
Cell late_cell(const Samples& late) { return figure(late, 1, "%", late_tint); }

/// A row: its name, its cells and, with more than one seed, each cell's spread
/// on a dim line under it. `indent` for rows grouped under a name of their own.
void row(const char* name, const std::vector<Cell>& cells, int indent = 2) {
    std::printf("%*s%-*s", indent, "", 32 - indent, name);
    for (const Cell& c : cells) std::printf(" %s", c.shown.c_str());
    std::printf("\n");
    if (g_seeds.size() > 1) {
        std::printf("%s%32s", col("\x1b[2m"), "");
        for (const Cell& c : cells) std::printf(" %9s", c.spread.c_str());
        std::printf("%s\n", col("\x1b[0m"));
    }
    std::fflush(stdout);

    // The record. Its time is how long the row took to run, every seed included.
    const auto   now     = std::chrono::steady_clock::now();
    const double elapsed = std::chrono::duration<double, std::nano>(now - g_table.mark).count();
    g_table.mark         = now;

    std::string own = name;
    const bool  indented = !own.empty() && own[0] == ' ';
    own                  = bench::slug(own);
    if (!indented) g_table.parent = own;
    std::string full = g_table.key + "<" + g_variant + ">/";
    if (!g_table.group.empty()) full += bench::slug(g_table.group) + "/";
    if (indented) full += g_table.parent + "/";
    full += own;
    if (!bench::claim(full)) return;

    bench::Result r;
    r.name  = full;
    r.iters = 1;
    r.round_ns.assign(g_seeds.size(), elapsed);
    for (size_t i = 0; i < cells.size() && i < g_table.cols.size(); ++i)
        if (!cells[i].values.empty() && !g_table.cols[i].empty())
            r.counters.push_back(bench::Counter{g_table.cols[i], bench::Unit::Count, cells[i].values});
    bench::submit(r);
}

// ── bulk ────────────────────────────────────────────────────────────────────

/// `overtaken`: a share of the datagrams, both ways, 8 ms late and overtaken by
/// those behind them — a path that reorders without losing anything. `sd_ms`:
/// every datagram's delay varied by that deviation (Path::vary), in order unless
/// `reorders`.
void bulk(const char* name, double rate, int rtt, double loss, size_t queue, int secs,
          double overtaken = 0, int sd_ms = 0, bool reorders = false) {
    struct Run { double mbps, retrans, cuts, drops; };
    const auto runs = over_seeds([&] {
        Rig r(rate, rtt, loss, queue);
        if (overtaken > 0) r.path.hold_back(overtaken, std::chrono::milliseconds(8), true);
        if (sd_ms > 0)     r.path.vary(std::chrono::milliseconds(sd_ms), reorders);
        r.run(std::chrono::seconds(secs), true);
        return Run{r.delivered() * 8.0 / (secs * 1e6), double(r.tx.retransmits()),
                   double(r.tx.congestion_events()), double(r.path.drops())};
    });
    const Tint util_tint = [](double util) { return util >= 85 ? "\x1b[32m" : util >= 65 ? "" : "\x1b[33m"; };
    row(name, {figure(each(runs, [](const Run& r) { return r.mbps; }), 2),
               figure(each(runs, [&](const Run& r) { return r.mbps / rate * 100; }), 1, "%", util_tint),
               figure(each(runs, [](const Run& r) { return r.retrans; }), 0),
               figure(each(runs, [](const Run& r) { return r.cuts; }), 0),
               figure(each(runs, [](const Run& r) { return r.drops; }), 0)});
}

// ── idle ────────────────────────────────────────────────────────────────────

void idle(const char* name, double rate, int rtt, size_t queue, int warm, int quiet) {
    struct Run { double grown, resumed, drops, retrans; };
    const auto runs = over_seeds([&] {
        Rig r(rate, rtt, 0.0, queue);
        r.run(std::chrono::seconds(warm), true);
        const uint32_t grown = r.tx.cwnd() / cc::kMss;

        r.run(std::chrono::seconds(quiet), false);
        const uint32_t resumed = r.tx.cwnd() / cc::kMss;

        const size_t   drops_before = r.path.fwd_drops();
        const uint32_t rtx_before   = r.tx.retransmits();
        r.run(std::chrono::seconds(1), true);
        return Run{double(grown), double(resumed), double(r.path.fwd_drops() - drops_before),
                   double(r.tx.retransmits() - rtx_before)};
    });
    row(name, {figure(each(runs, [](const Run& r) { return r.grown; }), 0),
               figure(each(runs, [](const Run& r) { return r.resumed; }), 0),
               figure(each(runs, [](const Run& r) { return r.drops; }), 0),
               figure(each(runs, [](const Run& r) { return r.retrans; }), 0), text("")});
}

// ── tail ────────────────────────────────────────────────────────────────────

/// One message at a time, each one its own tail: the sender falls silent after
/// it, so a loss at the end produces no duplicate acknowledgement and no
/// selective ack — nothing but silence. Reported as a distribution because the
/// median is untouched by definition and the whole effect is in the tail.
void tail(const char* name, double rate, int rtt, double loss, int rounds, size_t bytes) {
    struct Run { double median, p90, p99, max; };
    const auto runs = over_seeds([&] {
        Rig r(rate, rtt, loss, 200);
        r.run(std::chrono::seconds(2), false);   // settle the handshake and the estimate

        std::vector<double> times;
        times.reserve(static_cast<size_t>(rounds));
        const std::string msg(bytes, 'q');

        for (int i = 0; i < rounds; ++i) {
            const auto   started = r.now;
            const size_t want    = r.delivered() + msg.size();

            while (r.tx.write(msg.size(), r.now) == 0) r.run(ms(1), false);

            // A second is far past any recovery this transport can attempt, so a
            // round that reaches it did not recover at all — and shows up as the cap.
            const auto deadline = r.now + std::chrono::seconds(1);
            while (r.delivered() < want && r.now < deadline) r.run(us(200), false);
            times.push_back(std::chrono::duration<double, std::milli>(r.now - started).count());
        }

        std::sort(times.begin(), times.end());
        const auto q = [&](double f) { return times[static_cast<size_t>(f * (times.size() - 1))]; };
        return Run{q(0.5), q(0.9), q(0.99), times.back()};
    });
    row(name, {figure(each(runs, [](const Run& r) { return r.median; }), 1),
               figure(each(runs, [](const Run& r) { return r.p90; }), 1),
               figure(each(runs, [](const Run& r) { return r.p99; }), 1),
               figure(each(runs, [](const Run& r) { return r.max; }), 1),
               figure(each(runs, [](const Run& r) { return r.p99 - r.median; }), 1)});
}


// ── memory ──────────────────────────────────────────────────────────────────

/// What one connected pair actually holds, at three points in its life.
///
/// The idle figure in bench_transport answers a different question: it is
/// resident bytes per *node*, most of which is the mux's fixed batch staging
/// (~78 KiB, allocated once whatever the peer count). What is missing there is
/// the part that scales — a stream under load holds a retransmission queue on
/// one side and, once a hole opens, a reorder buffer on the other, and those are
/// what decide whether a thousand peers fit in memory.
///
/// Counted through the global allocator hook rather than resident-set size:
/// RSS moves in page-sized steps, includes allocator slack, and does not come
/// back when a buffer is freed — none of which is true of the numbers below.
void memory(const char* name, double rate, int rtt, size_t queue, size_t hole) {
    const auto kib = [](std::int64_t b) { return figure({b / 1024.0}, 0); };
    if (bench::listing()) {
        row(name, {kib(0), kib(0), kib(0), kib(0), text("")});
        return;
    }
    feed_buffer();    // allocated outside the measured region, not charged to it
    track::reset();

    auto r = std::make_unique<Rig>(rate, rtt, 0.0, queue);
    r->run(std::chrono::seconds(2), false);
    const std::int64_t idle = track::snapshot().live;

    // Saturated, no loss: the retransmission queue and the send backlog are as
    // full as flow control lets them get.
    std::int64_t bulk_peak = idle;
    for (int i = 0; i < 60; ++i) {
        r->run(ms(50), true);
        bulk_peak = (std::max)(bulk_peak, track::snapshot().live);
    }

    // Now open a hole and keep feeding: everything behind it piles into the
    // receiver's reorder buffer while the sender holds it all for repair. This is
    // the worst case a single stream can reach without the peer being hostile.
    r->path.drop_next(hole);
    std::int64_t hole_peak = bulk_peak;
    for (int i = 0; i < 60; ++i) {
        r->run(ms(50), true);
        hole_peak = (std::max)(hole_peak, track::snapshot().live);
    }

    row(name, {kib(idle), kib(bulk_peak), kib(hole_peak), kib(hole_peak - idle), text("")});

    r.reset();   // freed inside the measured scope, so a leak would show as drift
    const std::int64_t after = track::snapshot().live;
    if (after > 4096)
        std::printf("  %-30s %s(%.0f KiB still held after teardown)%s\n", "",
                    col("\x1b[33m"), after / 1024.0, col("\x1b[0m"));
}

// ── loss sweep ──────────────────────────────────────────────────────────────

/// One path, loss taken up until the transport stops coping. The interesting
/// number is not the throughput — Reno's response to loss is well known — but
/// where the curve turns into a cliff, and whether the connection survives it at
/// all: kMaxRetransmits gives up after twelve attempts on one packet.
void loss_row(double rate, int rtt, double loss, size_t queue, int secs) {
    struct Run { double mbps, retrans, cuts; bool died; };
    const auto runs = over_seeds([&] {
        Rig r(rate, rtt, loss, queue);
        r.run(std::chrono::seconds(secs), true);
        return Run{r.delivered() * 8.0 / (secs * 1e6), double(r.tx.retransmits()),
                   double(r.tx.congestion_events()), r.tx.dead() || r.rx.dead()};
    });
    char name[64];
    std::snprintf(name, sizeof(name), "%.1f%% loss", loss * 100);

    const auto died = static_cast<size_t>(std::count_if(runs.begin(), runs.end(), [](const Run& r) { return r.died; }));
    char state_s[32];
    if (died == 0 || died == runs.size()) std::snprintf(state_s, sizeof(state_s), "%9s", died ? "died" : "alive");
    else                                  std::snprintf(state_s, sizeof(state_s), "%4zu died", died);
    Cell state{state_s, "", {}};
    for (const Run& r : runs) state.values.push_back(r.died ? 1 : 0);
    if (g_color) state.shown = std::string(died ? "\x1b[31m" : "\x1b[32m") + state.shown + "\x1b[0m";

    row(name, {figure(each(runs, [](const Run& r) { return r.mbps; }), 2),
               figure(each(runs, [&](const Run& r) { return r.mbps / rate * 100; }), 1, "%"),
               figure(each(runs, [](const Run& r) { return r.retrans; }), 0),
               figure(each(runs, [](const Run& r) { return r.cuts; }), 0), state});
}

// ── compete ─────────────────────────────────────────────────────────────────

/// One transfer of several sharing a bottleneck. A `reverse` flow sends against
/// the path's forward direction: its data rides the other flows' acknowledgement
/// queue and its acknowledgements their data's.
struct Flow {
    Flow(Path& path, int index, CongestionAlgorithm algo, Clock::time_point now, bool reverse = false)
        : tx(path, Address{*IpAddress::parse("10.0.1." + std::to_string(index + 1)), 1111}, algo),
          rx(path, Address{*IpAddress::parse("10.0.2." + std::to_string(index + 1)), 2222}, algo) {
        path.place(&tx, reverse);
        path.place(&rx, !reverse);
        path.set_now(now);
        tx.dial(rx.addr(), dial_id(0x100 + 0x10 * static_cast<udp::Cid>(index)), now);
    }
    Peer tx, rx;
};

/// Two bulk flows through one bottleneck, the second joining after `join` s.
/// What each gets in the window after both are running — and Jain's fairness
/// index over the two, where 1.0 is an even split and 0.5 one flow taking it all.
void compete(const char* name, CongestionAlgorithm a, CongestionAlgorithm b, double rate,
             int rtt, size_t queue, int join, int secs) {
    struct Run { double ma, mb, retrans; };
    const auto runs = over_seeds([&] {
        Path path(Direction{rate * 1e6, us(rtt * 500), queue, 0.0, {}, {}, 0},
                  Direction{rate * 1e6, us(rtt * 500), queue, 0.0, {}, {}, 0});
        Clock::time_point now{};
        Flow fa(path, 0, a, now);
        std::unique_ptr<Flow> fb;

        const size_t chunk = feed_buffer().size();
        size_t base_a = 0, base_b = 0;
        constexpr auto kStep = us(200);
        const auto measure_from = std::chrono::seconds(join + 5);   // let the newcomer settle

        for (auto t = Clock::duration::zero(); t < std::chrono::seconds(secs); t += kStep) {
            now += kStep;
            if (!fb && t >= std::chrono::seconds(join)) fb = std::make_unique<Flow>(path, 1, b, now);
            if (t == measure_from) { base_a = fa.rx.delivered; base_b = fb->rx.delivered; }
            path.deliver_until(now);
            for (Flow* f : {&fa, fb.get()}) {
                if (!f) continue;
                for (int i = 0; i < 64; ++i)
                    if (f->tx.write(chunk, now) == 0) break;
                f->tx.tick(now);
                f->rx.tick(now);
            }
        }

        const double window = secs - std::chrono::duration<double>(measure_from).count();
        return Run{(fa.rx.delivered - base_a) * 8.0 / (window * 1e6),
                   (fb->rx.delivered - base_b) * 8.0 / (window * 1e6),
                   double(fa.tx.retransmits() + fb->tx.retransmits())};
    });
    row(name, {figure(each(runs, [](const Run& r) { return r.ma; }), 2),
               figure(each(runs, [](const Run& r) { return r.mb; }), 2),
               figure(each(runs, [&](const Run& r) { return (r.ma + r.mb) / rate * 100; }), 1, "%"),
               figure(each(runs, [](const Run& r) { return jain({r.ma, r.mb}); }), 3),
               figure(each(runs, [](const Run& r) { return r.retrans; }), 0)});
}

// ── delay ───────────────────────────────────────────────────────────────────

/// What a bulk transfer does to everyone else on the path: the queueing delay it
/// keeps standing at the bottleneck, read off the sender's own round-trip samples
/// once it has settled. A loss-based controller fills whatever buffer there is;
/// this is the column a peer's interactive traffic actually waits in.
void delay(const char* name, double rate, int rtt, size_t queue, int secs) {
    struct Run { double median, p95, max, mbps; };
    const auto runs = over_seeds([&] {
        Rig r(rate, rtt, 0.0, queue);
        r.run(std::chrono::seconds(5), true);   // past startup

        std::vector<double> samples;
        for (int i = 0; i < secs * 100; ++i) {
            r.run(ms(10), true);
            samples.push_back(std::chrono::duration<double, std::milli>(r.tx.rtt().latest).count() - rtt);
        }
        std::sort(samples.begin(), samples.end());
        const auto q = [&](double f) { return samples[static_cast<size_t>(f * (samples.size() - 1))]; };
        return Run{q(0.5), q(0.95), samples.back(), r.delivered() * 8.0 / ((secs + 5) * 1e6)};
    });
    row(name, {figure(each(runs, [](const Run& r) { return r.median; }), 1),
               figure(each(runs, [](const Run& r) { return r.p95; }), 1),
               figure(each(runs, [](const Run& r) { return r.max; }), 1),
               figure(each(runs, [](const Run& r) { return r.mbps; }), 2), text("")});
}

// ── realtime ────────────────────────────────────────────────────────────────

/// What a live video source puts next to the transport.
enum class Source {
    Fixed,      ///< encodes at its configured rate whatever the path does
    Adaptive,   ///< retargets its encoder from the stream's PathStats every 100 ms
    Estimate,   ///< sets its encoder to 90% of PathStats::bandwidth_bps every 100 ms
};
/// What else the path is doing while the video runs. Every event starts at 10 s.
enum class Besides {
    Nothing,
    PathBulk,     ///< another peer's bulk transfer through the same bottleneck
    StreamBulk,   ///< a file to the SAME peer, on its own lane of the same connection
    Duplex,       ///< the far end sends the same video back: a call, not a broadcast
    RateDrop,     ///< the link loses 70% of its capacity
    RateRise,     ///< the link starts at 30% of its capacity and gets it all back
    RateSwing,    ///< the capacity swings between full and 30% every 2 s, as a cell's does
    Outage,       ///< nothing gets through either way for a while — a roam, a handover
    Rebind,       ///< the receiver's NAT gives it a new port
    Roam,         ///< the receiver moves to another network: a new IP, after an outage
};

/// The shape of what an encoder emits — which is all of a codec the transport
/// ever sees. AV1 and H.264 differ in how good a picture a given rate buys, not
/// in anything a path reacts to; what a path reacts to is how the rate is spread
/// over frames, and that is set by the encoder's configuration far more than by
/// its codec. These are the properties that move the numbers:
struct Profile {
    const char* name;
    double key_weight;   ///< keyframe size over a mean frame, one per GOP; 0 = none (intra refresh)
    double noise;        ///< every frame scaled by a factor uniform in [1 - noise, 1 + noise]
    int    scene_every;  ///< mean frames between scene cuts, a frame four times its budget; 0 = none
    double lag_s;        ///< time constant with which output follows a new target; 0 = at once
    int    layers;       ///< temporal layers: 1, or 3 (L1T3: T0 T2 T1 T2, T0 frames twice the rest)
};
/// Steady frames and a keyframe five times their size every two seconds: the
/// simplest shape that still has the one burst every codec with GOPs produces.
constexpr Profile kSteady{"5x keyframe, steady", 5, 0, 0, 0, 1};

/// One realtime run's conditions. The defaults are the reference row: a fixed
/// 4 Mbit/s source over 10 Mbit/s and 40 ms, a 1 BDP buffer, nothing lost.
struct Scene {
    double  link = 10;          ///< Mbit/s
    int     rtt = 40;           ///< ms
    double  loss = 0;           ///< mean share of packets lost, both ways
    int     burst_ms = 0;       ///< mean loss burst; 0 = every loss independent
    double  buffer_bdp = 1;
    double  video = 4;          ///< Mbit/s: the rate, or for Adaptive the ceiling
    Source  source = Source::Fixed;
    Besides besides = Besides::Nothing;
    int     outage_ms = 0;
    Profile profile = kSteady;
    int     fps = 30;               ///< a keyframe every 2 s whatever the rate
    double  late = 0;               ///< share of datagrams held back late_ms, both ways
    int     late_ms = 0;
    bool    late_reorders = false;  ///< overtaken by those behind, or holding them back too
    bool    late_scattered = false; ///< every datagram late by its own draw from [0, late_ms]
                                    ///< (in order unless late_reorders)
    bool    late_normal = false;    ///< every datagram moved by a normal draw of deviation
                                    ///< late_ms (Path::vary; in order unless late_reorders)
    int     ack_bunch_ms = 0;       ///< acknowledgements handed back in bunches this far apart
    int     peers = 1;              ///< receivers the sender sends the video to, a connection
                                    ///< to each, all of it through the one bottleneck
    int     join_every_s = 0;       ///< s between one peer's connection and the next; 0 = all at once

    Scene& round_trip(int ms) { rtt = ms; return *this; }
    Scene& over(double mbps, int ms) { link = mbps; rtt = ms; return *this; }
    Scene& sending(double mbps, int frames_per_s) { video = mbps; fps = frames_per_s; return *this; }
    Scene& jittery(double share, int ms, bool reorder = false) {
        late = share; late_ms = ms; late_reorders = reorder; return *this;
    }
    Scene& scattered(int ms, bool reorder = true) {
        late = 1; late_ms = ms; late_reorders = reorder; late_scattered = true; return *this;
    }
    Scene& varied(int sd_ms, bool reorder = false) {
        late = 1; late_ms = sd_ms; late_reorders = reorder; late_normal = true; return *this;
    }
    Scene& acks_bunched(int ms) { ack_bunch_ms = ms; return *this; }
    Scene& lossy(double share, int burst = 0) { loss = share; burst_ms = burst; return *this; }
    Scene& buffer(double bdp) { buffer_bdp = bdp; return *this; }
    Scene& adaptive(double ceiling = 8) { source = Source::Adaptive; video = ceiling; return *this; }
    Scene& following(double ceiling = 8) { source = Source::Estimate; video = ceiling; return *this; }
    Scene& with(Besides b) { besides = b; return *this; }
    Scene& outage(int ms) { besides = Besides::Outage; outage_ms = ms; return *this; }
    Scene& roam(int ms) { besides = Besides::Roam; outage_ms = ms; return *this; }
    Scene& shaped(const Profile& p) { profile = p; return *this; }
    Scene& to(int n, int every_s = 0) { peers = n; join_every_s = every_s; return *this; }

    /// An event that ends, so a recovery from it can be timed. A swing never
    /// ends; the rows without an event have nothing to recover from.
    bool has_event() const {
        return besides == Besides::RateDrop || besides == Besides::RateRise ||
               besides == Besides::Outage || besides == Besides::Rebind || besides == Besides::Roam;
    }
};

/// What one realtime run measured.
struct RealtimeResult {
    double median, p99;     ///< frame latency over the one-way delay, ms
    double late;            ///< % of frames past the deadline, or never there
    double dropped;         ///< % of frames that never arrived
    double freeze_max;      ///< longest the picture stood still, ms
    double frozen;          ///< all the time it stood still, s
    double recover;         ///< ms from the event's end to a second of on-time frames; <0 no event, inf never
    double video;           ///< Mbit/s the encoder produced
    double fec;             ///< repair symbols sent, % of the video
    double key_median;      ///< keyframe latency over the one-way delay, ms, of those that arrived; inf none did
    double resent;          ///< packets sent again, % of the packets sent
    double estimate;        ///< PathStats::bandwidth_bps from 10 s on, median, Mbit/s
    double reach;           ///< s from the first frame — from the rise, on a link that rises — until
                            ///< the encoder ran at its ceiling; inf never
};
/// Each run's result, one figure out of it per seed.
Samples each(const std::vector<RealtimeResult>& runs, double RealtimeResult::*figure) {
    return each(runs, [&](const RealtimeResult& r) { return r.*figure; });
}

/// One live source and the player at the far end of its connection: the scene's
/// frames a second (30 unless it says otherwise), each sent as one message the
/// moment it is captured, sized by the scene's profile, with a GOP of 2 s. A
/// frame is complete once its message has been delivered.
///
/// Each frame is a live message whose deadline is the player's: captured + the
/// one-way delay (half the minimum round trip the connection has measured, which
/// is what any application can know) + 100 ms. One that cannot make it is dropped
/// by the transport rather than delivered late, and frames arrive in no order.
/// With --reliable-video each is instead a reliable message on the App lane,
/// handed over as soon as the connection takes it, arriving in capture order.
///
/// The encoder's rate control keeps the produced rate on target whatever the
/// profile's noise and scene cuts do — an overshoot is paid back over the next
/// half second, as a VBV buffer would — so rows with the same target produce the
/// same video rate and differ only in how it is spread.
struct Video {
    /// The player's patience: how far past the one-way delay a frame may land.
    static constexpr auto kJitterBudget = ms(100);

    struct Frame {
        Clock::time_point captured;
        size_t            bytes;
        bool              key = false;
        bool              arrived = false;
        Clock::time_point arrived_at{};
    };

    /// `begin`: when the first frame is captured, a second after the connection
    /// is dialled — the handshake and a first estimate.
    Video(Peer& tx, Peer& rx, const Scene& scene, Clock::time_point begin)
        : tx(tx), rx(rx), scene(scene), fps(scene.fps), gop(2 * scene.fps), rng(1 + t_seed), begin(begin) {
        target = scene.video * 1e6;
        if (scene.source != Source::Fixed) target = (std::min)(target, 1e6);   // calls start low
        encoder_rate = target;
        for (int n = 0; n < gop; ++n) gop_weight += weight(n);
    }

    bool is_key(int n) const { return scene.profile.key_weight > 0 && n % gop == 0; }
    /// The encoder's view of a frame: its share of the GOP before noise.
    double weight(int n) const {
        if (is_key(n)) return scene.profile.key_weight;
        return scene.profile.layers == 3 && n % 4 == 0 ? 2.0 : 1.0;
    }
    // Fixed seed and raw draws: std's distributions are not the same on every
    // standard library, and the figures must be.
    double uniform() { return rng() / 4294967296.0; }

    /// The encoder: one frame per tick of its clock, sized from the rate it was
    /// last told.
    void capture(Clock::time_point now) {
        if (now < next_frame) return;
        const Profile& p = scene.profile;
        if (p.lag_s > 0)
            encoder_rate += (target - encoder_rate) * (1 - std::exp(-1.0 / fps / p.lag_s));
        else
            encoder_rate = target;
        const double budget = encoder_rate / 8 * gop / fps / gop_weight * weight(frame_no);
        double factor = 1 + p.noise * (2 * uniform() - 1);
        if (p.scene_every > 0 && uniform() * p.scene_every < 1) factor *= 4;
        const double size = (std::max)(budget * factor - debt / 15, budget * 0.25);
        debt += size - budget;
        const size_t bytes = static_cast<size_t>(size);
        frames.push_back(Frame{next_frame, bytes, is_key(frame_no)});
        video_bytes += bytes;
        ++frame_no;
        next_frame += std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(1)) / fps;
    }

    /// Frames go to the connection as soon as it takes them, oldest first.
    void feed(Clock::time_point now) {
        for (; fed < frames.size(); ++fed) {
            const Frame& f = frames[fed];
            if (g_reliable_video) {
                if (tx.write(f.bytes, now) == 0) break;
                continue;
            }
            const auto one_way = us(tx.path_stats().min_rtt_us / 2);
            tx.write_live(f.bytes, static_cast<uint32_t>(fed), f.captured + one_way + kJitterBudget, now);
        }
    }

    /// What has been delivered: by tag for live frames, and for reliable ones in
    /// the order they were sent — one lane.
    void play(Clock::time_point now) {
        for (const uint32_t tag : rx.live_arrivals) {
            frames[tag].arrived    = true;
            frames[tag].arrived_at = now;
        }
        rx.live_arrivals.clear();
        for (; played_messages < rx.app_messages && played_messages < frames.size(); ++played_messages) {
            frames[played_messages].arrived    = true;
            frames[played_messages].arrived_at = now;
        }
    }

    /// The adaptive encoder: what any application can do with PathStats and
    /// nothing else. Back off while a queue stands in front of the frames — in
    /// the connection or on the path — and creep up while none does: the estimate
    /// alone cannot be followed upwards, because a source that keeps to it is
    /// app-limited and the estimate is then only a floor.
    ///
    /// The other kind takes the estimate for the path's capacity and sizes
    /// itself to it, as an application that knows nothing of how it is made
    /// would: it climbs only as fast as the estimate does.
    void retarget(Clock::time_point now) {
        if (scene.source == Source::Fixed || now < next_retarget) return;
        next_retarget += ms(100);
        const PathStats st = tx.path_stats();
        if (scene.source == Source::Estimate) {
            if (st.bandwidth_bps > 0)
                target = (std::max)(150e3, (std::min)(st.bandwidth_bps * 0.9, scene.video * 1e6));
            if (target >= scene.video * 1e6 && reached == Clock::time_point{}) reached = now;
            return;
        }
        uint64_t backlog = st.queued_bytes;
        for (size_t i = fed; i < frames.size(); ++i) backlog += frames[i].bytes;
        if (st.bandwidth_bps > 0) {
            const double wait  = backlog * 8.0 / st.bandwidth_bps * 1000 +
                                 (st.srtt_us - st.min_rtt_us) / 1000.0;
            const uint64_t dl  = st.bytes_delivered - prev_delivered;
            const uint64_t ls  = st.bytes_lost - prev_lost;
            const double   lr  = dl + ls ? double(ls) / double(dl + ls) : 0.0;
            if (wait > 40)
                target = (std::min)(target, st.bandwidth_bps * 1.0) * 0.85;
            else if (wait < 15 && lr < 0.1)
                target *= 1.08;
            target = (std::max)(150e3, (std::min)(target, scene.video * 1e6));
        }
        prev_delivered = st.bytes_delivered;
        prev_lost      = st.bytes_lost;
    }

    Peer&             tx;
    Peer&             rx;
    const Scene&      scene;
    const int         fps, gop;          // frames a second, and per keyframe
    std::mt19937      rng;
    std::vector<Frame> frames;           // every frame captured, by number
    size_t            fed = 0;           // frames handed to the connection
    uint64_t          played_messages = 0, video_bytes = 0;
    double            target = 0;        // bits/s the encoder is told to run at
    double            encoder_rate = 0;  // what its rate control currently produces
    double            gop_weight = 0;
    double            debt = 0;          // bytes produced over budget, still to be paid back
    int               frame_no = 0;
    const Clock::time_point begin;       // the first frame's capture
    Clock::time_point next_frame = begin;
    Clock::time_point next_retarget = begin;
    Clock::time_point reached{};         // when the encoder was first told its ceiling
    uint64_t          prev_delivered = 0, prev_lost = 0;
    std::vector<double> estimates;       // PathStats::bandwidth_bps every 100 ms from 10 s on, Mbit/s
};

/// Live video over one connection, measured the way a viewer would: a frame is
/// *late* when it lands more than 100 ms after it could have — the path's
/// one-way delay — which is the whole jitter budget an interactive call has.
/// The player shows each frame at its deadline, or on arrival if it is late, and
/// the picture is *frozen* whenever two shown frames are further apart than
/// WebRTC's freeze threshold: three frame intervals or one plus 150 ms,
/// whichever is longer. *Recover* is how long after an event ends the stream
/// is back on time for good: the capture of the first frame of a full second
/// of frames all within the deadline. A second, because a clean path already
/// misses the odd keyframe, and the first on-time frame after an event can come
/// before the damage it does has reached the far end. "never" means no such
/// second followed it.
///
/// Every frame is a live message: never late by more than the transport's guess
/// at the path is wrong, but possibly not there at all — "dropped" is the share
/// that never arrived. A missing frame counts against nothing after it: what a
/// decoder makes of a gap (intra refresh, layers, asking for a keyframe) is its
/// own business. --reliable-video sends each frame reliably instead, where a loss
/// holds back the frames behind it and nothing stale is ever dropped.
///
/// With more than one peer the sender sends the scene's video to each of them,
/// a connection to each — every one with its own controller, as a node's
/// connections are — all through the one bottleneck: the sender's uplink. The
/// result is each peer's, in the order they joined.
std::vector<RealtimeResult> realtime_peers(const Scene& sc) {
    const size_t bdp_pkts = static_cast<size_t>(sc.link * 1e6 / 8 * sc.rtt / 1000.0 / 1228);
    const size_t queue    = (std::max)(static_cast<size_t>(bdp_pkts * sc.buffer_bdp), size_t{8});
    const double rate0    = sc.besides == Besides::RateRise ? sc.link * 0.3e6 : sc.link * 1e6;
    Direction fwd{rate0, us(sc.rtt * 500), queue, sc.loss, {}, {}, 0};
    fwd.burst = ms(sc.burst_ms);
    Direction rev = fwd;
    Path path(fwd, rev);
    if (sc.late_normal)         path.vary(ms(sc.late_ms), sc.late_reorders);
    else if (sc.late_scattered) path.scatter(ms(sc.late_ms), sc.late_reorders);
    else                        path.hold_back(sc.late, ms(sc.late_ms), sc.late_reorders);
    path.bunch_acks(ms(sc.ack_bunch_ms));

    const auto event     = std::chrono::seconds(10);
    const bool dark      = sc.besides == Besides::Outage || sc.besides == Besides::Roam;
    const auto event_end = event + ms(dark ? sc.outage_ms : 0);
    if (dark) path.set_outage(Clock::time_point{} + event, Clock::time_point{} + event_end);

    Clock::time_point now{};
    std::vector<std::unique_ptr<Flow>>  peers;    // the sender's connection to each, as they join
    std::vector<std::unique_ptr<Video>> videos;   // the video to each
    const auto join = [&] {
        peers.push_back(std::make_unique<Flow>(path, static_cast<int>(peers.size()), g_algo, now));
        videos.push_back(std::make_unique<Video>(peers.back()->tx, peers.back()->rx, sc,
                                                 now + std::chrono::seconds(1)));
    };
    do join(); while (sc.join_every_s == 0 && peers.size() < static_cast<size_t>(sc.peers));
    Flow& fv = *peers.front();
    std::unique_ptr<Flow> other;
    if (sc.besides == Besides::PathBulk) other = std::make_unique<Flow>(path, sc.peers, g_algo, now);
    if (sc.besides == Besides::Duplex)   other = std::make_unique<Flow>(path, sc.peers, g_algo, now, true);
    if (sc.besides == Besides::Rebind)
        path.move(fv.rx.addr(), Address{fv.rx.addr().ip, 3333}, Clock::time_point{} + event);
    if (sc.besides == Besides::Roam)
        path.move(fv.rx.addr(), Address{*IpAddress::parse("10.0.3.1"), 2222}, Clock::time_point{} + event_end);
    std::unique_ptr<Video> back;
    if (sc.besides == Besides::Duplex)
        back = std::make_unique<Video>(other->tx, other->rx, sc, now + std::chrono::seconds(1));

    const size_t chunk = feed_buffer().size();

    constexpr auto kStep  = us(200);
    const auto     finish = std::chrono::seconds(31);
    const auto     until  = finish + std::chrono::seconds(2);   // the tail drains

    for (auto t = Clock::duration::zero(); t < until; t += kStep) {
        now += kStep;
        if (peers.size() < static_cast<size_t>(sc.peers) &&
            t == std::chrono::seconds(sc.join_every_s) * static_cast<int>(peers.size()))
            join();
        if (sc.besides == Besides::RateDrop && t == event) path.set_rate(sc.link * 0.3e6);
        if (sc.besides == Besides::RateRise && t == event) path.set_rate(sc.link * 1e6);
        if (sc.besides == Besides::RateSwing && t >= event && (t - event) % std::chrono::seconds(2) == Clock::duration::zero())
            path.set_rate(sc.link * ((t - event) / std::chrono::seconds(2) % 2 == 0 ? 0.3e6 : 1e6));
        path.deliver_until(now);

        // Nothing is captured after `finish`.
        const auto source = [&](Video& v) {
            if (t < finish) v.capture(now);
            v.feed(now);
        };
        for (auto& v : videos) source(*v);
        if (back) source(*back);
        // A file to the same peer: its own lane, at the lowest priority.
        if (sc.besides == Besides::StreamBulk && t < finish)
            for (int i = 0; i < 64; ++i)
                if (fv.tx.write(chunk, now, MessageType::FileChunk) == 0) break;
        if (sc.besides == Besides::PathBulk)
            for (int i = 0; i < 64; ++i)
                if (other->tx.write(chunk, now) == 0) break;

        for (auto& f : peers) {
            f->tx.tick(now);
            f->rx.tick(now);
        }
        if (other) {
            other->tx.tick(now);
            other->rx.tick(now);
        }
        for (auto& v : videos) v->play(now);
        if (back) back->play(now);

        for (auto& v : videos) v->retarget(now);
        if (back) back->retarget(now);
        if (t >= event && t < finish && t % ms(100) == Clock::duration::zero())
            for (auto& v : videos) v->estimates.push_back(v->tx.path_stats().bandwidth_bps / 1e6);
    }

    const double base  = sc.rtt / 2.0;
    const auto   to_ms = [](Clock::duration d) { return std::chrono::duration<double, std::milli>(d).count(); };
    const auto   deadline = ms(static_cast<long long>(base)) + Video::kJitterBudget;
    const auto   on_time = [&](const Video::Frame& f) { return f.arrived && f.arrived_at - f.captured <= deadline; };

    const auto measure = [&](Video& video) {
        // A frame that never arrived — dropped, or still undelivered when the run
        // ends — was not in time either.
        // Latency is of the frames that arrived; "late" counts the rest too.
        std::vector<double> latency, key_latency;
        size_t missing = 0, late_frames = 0;
        for (const Video::Frame& f : video.frames) {
            if (f.arrived) latency.push_back(to_ms(f.arrived_at - f.captured));
            else           ++missing;
            if (!on_time(f)) ++late_frames;
            if (f.key && f.arrived) key_latency.push_back(to_ms(f.arrived_at - f.captured));
        }
        if (latency.empty()) latency.push_back(2000);

        // The player: each frame shown at its deadline, or on arrival when later; a
        // frame that never came is never shown.
        const Clock::duration frame_every =
            std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(1)) / sc.fps;
        const Clock::duration freeze_at = (std::max)(frame_every * 3, frame_every + ms(150));
        double freeze_max = 0, frozen = 0;
        Clock::time_point shown_prev{};
        const auto freeze = [&](Clock::time_point shown) {
            if (shown_prev != Clock::time_point{} && shown - shown_prev > freeze_at) {
                freeze_max = (std::max)(freeze_max, to_ms(shown - shown_prev));
                frozen    += to_ms(shown - shown_prev) / 1000;
            }
            shown_prev = (std::max)(shown_prev, shown);
        };
        for (const Video::Frame& f : video.frames)
            if (f.arrived) freeze((std::max)(f.arrived_at, f.captured + deadline));
        // A stream whose last frames never came stands still until the last was due.
        if (!video.frames.empty() && !video.frames.back().arrived)
            freeze(video.frames.back().captured + deadline);

        double recover = -1;
        if (sc.has_event()) {
            recover = std::numeric_limits<double>::infinity();
            const size_t kSettled = static_cast<size_t>(sc.fps);
            const auto from = Clock::time_point{} + event_end;
            size_t run = 0;
            for (size_t i = 0; i < video.frames.size(); ++i) {
                const Video::Frame& f = video.frames[i];
                if (f.captured < from) continue;
                run = on_time(f) ? run + 1 : 0;
                if (run == kSettled) {
                    recover = to_ms(video.frames[i + 1 - kSettled].captured - from);
                    break;
                }
            }
        }

        std::sort(latency.begin(), latency.end());
        const auto q = [&](double f) { return latency[static_cast<size_t>(f * (latency.size() - 1))]; };
        const double frames = static_cast<double>((std::max)(video.frames.size(), size_t{1}));
        const double late   = late_frames * 100.0 / frames;
        const double secs   = std::chrono::duration<double>(Clock::time_point{} + finish - video.begin).count();
        const double fec = video.video_bytes ? video.tx.path_stats().live_repair_bytes * 100.0 / video.video_bytes : 0;
        std::sort(key_latency.begin(), key_latency.end());
        const double key_median = key_latency.empty() ? std::numeric_limits<double>::infinity()
                                                      : key_latency[(key_latency.size() - 1) / 2] - base;
        std::vector<double>& estimates = video.estimates;
        std::sort(estimates.begin(), estimates.end());
        const double estimate = estimates.empty() ? 0 : estimates[estimates.size() / 2];
        const auto   climb_from = sc.besides == Besides::RateRise ? Clock::time_point{} + event : video.begin;
        const double reach = video.reached == Clock::time_point{}
                                 ? std::numeric_limits<double>::infinity()
                                 : std::chrono::duration<double>(video.reached - climb_from).count();
        const double sent = static_cast<double>((std::max)(video.tx.conn()->recovery().next_pn(), uint64_t{1}));
        return RealtimeResult{q(0.5) - base, q(0.99) - base, late, missing * 100.0 / frames, freeze_max, frozen,
                              recover, video.video_bytes * 8.0 / secs / 1e6, fec, key_median,
                              video.tx.retransmits() * 100.0 / sent, estimate, reach};
    };
    std::vector<RealtimeResult> results;
    for (auto& v : videos) results.push_back(measure(*v));
    return results;
}

/// One video to one peer: the realtime tables' run.
RealtimeResult realtime(const Scene& sc) { return realtime_peers(sc).front(); }

void realtime_row(const char* name, const Scene& sc) {
    const auto runs = over_seeds([&] { return realtime(sc); });
    using R = RealtimeResult;
    row(name, {figure(each(runs, &R::median), 1), figure(each(runs, &R::p99), 1),
               late_cell(each(runs, &R::late)), figure(each(runs, &R::dropped), 1, "%"),
               figure(each(runs, &R::freeze_max), 0), figure(each(runs, &R::frozen), 1),
               sc.has_event() ? figure(each(runs, &R::recover), 0) : text("-"),
               figure(each(runs, &R::video), 2), figure(each(runs, &R::fec), 1, "%")});
}

/// One source shape across the conditions it is most sensitive to: a clean path
/// and a lossy one, a buffer too shallow to absorb a burst, and an adaptive
/// encoder on a clean path and through a capacity drop — which is where a rate
/// control that answers slowly, or overshoots, pays.
void profile_row(const Profile& p) {
    const Scene scenes[] = {
        Scene{}.shaped(p),
        Scene{}.shaped(p).lossy(0.01),
        Scene{}.shaped(p).buffer(0.5),
        Scene{}.shaped(p).adaptive(),
        Scene{}.shaped(p).adaptive().with(Besides::RateDrop),
    };
    std::vector<Cell> cells;
    for (const Scene& sc : scenes)
        cells.push_back(late_cell(each(over_seeds([&] { return realtime(sc); }), &RealtimeResult::late)));
    row(p.name, cells);
}

// ── realtime by class ───────────────────────────────────────────────────────

/// What a kind of video asks of the path: its rate, its frame rate, and how it
/// spreads the rate over frames. Resolution and codec reach the transport only
/// through these — a 4K60 call is a 40 Mbit/s source with a frame every 17 ms
/// and a keyframe of a few hundred KB.
struct VideoClass {
    const char* name;
    double      mbps;
    int         fps;
    Profile     profile;
};
/// A screen: mostly still, a slide change now and then, a large keyframe.
constexpr Profile kScreen{"screen", 20, 0.5, 30, 0, 1};
const VideoClass kVideoClasses[] = {
    {"call 720p30, 2.5 Mbit",         2.5, 30, kSteady},
    {"1080p30, 6 Mbit",               6,   30, kSteady},
    {"1080p60 game, 12 Mbit",         12,  60, kSteady},
    {"4K60, 40 Mbit",                 40,  60, kSteady},
    {"8K60 / near-lossless, 120",     120, 60, kSteady},
    {"screen share, 3 Mbit, 15 fps",  3,   15, kScreen},
};

/// The paths such video meets, from a phone's to a LAN.
struct PathClass {
    const char* name;
    double      link;      ///< Mbit/s
    int         rtt;       ///< ms
    double      loss;      ///< both ways
    int         burst_ms;  ///< 0 = independent losses
    double      late;      ///< share of datagrams held back late_ms, both ways
    int         late_ms;
};
const PathClass kPathClasses[] = {
    {"mobile",   15,   60, 0.01,  20, 0,   0},
    {"wi-fi",    50,   20, 0.005, 20, 0.2, 8},
    {"home",     100,  20, 0,     0,  0,   0},
    {"fiber",    500,  10, 0,     0,  0,   0},
    {"LAN",      1000,  1, 0,     0,  0,   0},
    {"far",      100, 200, 0.005, 0,  0,   0},
};

/// Every class of video over every kind of path, as a fixed-rate live source:
/// where each class stops fitting, and what of it goes first. A source above
/// 90% of the link is not run — it cannot fit, whatever the transport does.
void class_tables() {
    constexpr size_t kPaths = sizeof(kPathClasses) / sizeof(kPathClasses[0]);
    // Each cell's runs, one per seed; none where the source does not fit.
    std::vector<std::array<std::vector<RealtimeResult>, kPaths>> grid;
    for (const VideoClass& v : kVideoClasses) {
        grid.emplace_back();
        for (size_t i = 0; i < kPaths; ++i) {
            const PathClass& p = kPathClasses[i];
            if (v.mbps > 0.9 * p.link) continue;
            const Scene sc = Scene{}.over(p.link, p.rtt).lossy(p.loss, p.burst_ms)
                                 .jittery(p.late, p.late_ms).sending(v.mbps, v.fps).shaped(v.profile);
            grid.back()[i] = over_seeds([&] { return realtime(sc); });
        }
    }
    const auto table = [&](const char* key, const char* title, auto cell) {
        std::vector<const char*> names;
        for (const PathClass& p : kPathClasses) names.push_back(p.name);
        std::printf("\n%s%s%s\n  %-30s", col("\x1b[1m"), title, col("\x1b[0m"), "");
        for (const char* n : names) std::printf(" %9s", n);
        std::printf("\n  %-30s", "------------------------------");
        for (size_t i = 0; i < kPaths; ++i) std::printf(" %9s", "---------");
        std::printf("\n");
        begin_table(key, std::vector<std::string>(names.begin(), names.end()));
        for (size_t i = 0; i < grid.size(); ++i) {
            std::vector<Cell> cells;
            for (const auto& runs : grid[i]) cells.push_back(runs.empty() ? text("-") : cell(runs));
            row(kVideoClasses[i].name, cells);
        }
    };
    table("class_late", g_reliable_video ? "realtime by class — % of frames late (fixed-rate source, every frame reliable)"
                           : "realtime by class — % of frames late (fixed-rate live source)",
          [](const auto& runs) { return late_cell(each(runs, &RealtimeResult::late)); });
    table("class_keyframe", "realtime by class — keyframe latency over one-way delay, median ms",
          [](const auto& runs) { return figure(each(runs, &RealtimeResult::key_median), 1); });
    // (paths: mobile 15 Mbit/60 ms, 1% loss in 20 ms bursts; wi-fi 50 Mbit/20 ms,
    // 0.5% in bursts, a fifth of the datagrams 8 ms late (holding back those
    // behind them, as Wi-Fi's block-ack does: no reordering); home 100 Mbit/20 ms;
    // fiber 500 Mbit/10 ms; LAN 1 Gbit/1 ms; far 100 Mbit/200 ms, 0.5% loss.
    // Buffers 1 BDP, 8 packets at least. Classes: GOP 2 s, keyframe 5x a frame
    // (the screen 20x, mostly still, a slide change every 2 s). "-": the source
    // is above 90% of the link. A frame is due 100 ms after the one-way delay, as
    // above. A frame past SendOptions::kMaxLivePayload (4 MiB) is refused by the
    // API and never arrives. The lossy cells are one draw each (--seeds for
    // more).)

    // Reordering, which the wi-fi column above does not do: a datagram held back
    // there holds back those behind it, as a block-ack window does. Each cell is
    // one run, read twice: the frames it made late, and what it sent twice.
    struct Column {
        const char* name;
        Scene (*on)(Scene);
    };
    const Column columns[] = {
        {"none", [](Scene s) { return s; }},
        {"0.1%", [](Scene s) { return s.jittery(0.001, 8, true); }},
        {"1%", [](Scene s) { return s.jittery(0.01, 8, true); }},
        {"5%", [](Scene s) { return s.jittery(0.05, 8, true); }},
        {"1%+loss", [](Scene s) { return s.jittery(0.01, 8, true).lossy(0.005); }},
        {"0-10 ms", [](Scene s) { return s.scattered(10); }},
        {"0-10+loss", [](Scene s) { return s.scattered(10).lossy(0.005); }},
    };
    // Per class, per column, one run per seed.
    std::vector<std::pair<const VideoClass*, std::vector<std::vector<RealtimeResult>>>> runs;
    for (const VideoClass& v : kVideoClasses) {
        if (v.mbps > 45) continue;
        const Scene base = Scene{}.over(50, 20).sending(v.mbps, v.fps).shaped(v.profile);
        std::vector<std::vector<RealtimeResult>> cells;
        for (const Column& c : columns) cells.push_back(over_seeds([&] { return realtime(c.on(base)); }));
        runs.emplace_back(&v, std::move(cells));
    }
    const auto reorder_table = [&](const char* key, const char* title, auto cell) {
        std::printf("\n%s%s%s\n  %-30s", col("\x1b[1m"), title, col("\x1b[0m"), "");
        for (const Column& c : columns) std::printf(" %9s", c.name);
        std::printf("\n  %-30s", "------------------------------");
        for (size_t i = 0; i < std::size(columns); ++i) std::printf(" %9s", "---------");
        std::printf("\n");
        std::vector<std::string> names;
        for (const Column& c : columns) names.push_back(c.name);
        begin_table(key, names);
        for (const auto& [v, cells] : runs) {
            std::vector<Cell> shown;
            for (const auto& c : cells) shown.push_back(cell(c));
            row(v->name, shown);
        }
    };
    reorder_table("reorder_late", "realtime by class — % of frames late, 50 Mbit/20 ms, datagrams overtaken",
                  [](const auto& runs) { return late_cell(each(runs, &RealtimeResult::late)); });
    reorder_table("reorder_resent", "realtime by class — % of packets sent again, same runs",
                  [](const auto& runs) { return figure(each(runs, &RealtimeResult::resent), 1, "%"); });
    // (a share of the datagrams 8 ms late, both ways: overtaken by every one sent
    // in those 8 ms — at 40 Mbit/s some thirty. "0-10 ms": every datagram late
    // by its own draw from 0-10 ms, as over a path that keeps no order (per-packet
    // jitter, a bonded link): overtaken all the time. "+loss": 0.5% lost as
    // well, so FEC and repairs have real work. Loss detection reads three
    // packets acked past a hole as a loss until the path has shown that it
    // reorders; from then on it waits for as long as the path has been late,
    // live data and bulk alike, and FEC sizes its repairs knowing a loss is
    // found that much later. What turns up after all is no loss rate, so
    // reordering neither cuts the estimate nor buys repair symbols.)
}

/// Jitter with no queue behind it, under the three kinds of source: one that
/// sends its rate whatever happens, the adaptive one of the realtime table, and
/// one that sizes itself to the estimate. A path that delays a packet now and
/// then is no slower for it, so neither what the source may send nor what the
/// estimate says should move with the jitter.
void jitter_table() {
    struct Row {
        const char* name;
        Scene (*on)(Scene);
    };
    const Row rows[] = {
        {"none", [](Scene s) { return s; }},
        {"a fifth 8 ms late", [](Scene s) { return s.jittery(0.2, 8); }},
        {"5% 30 ms late", [](Scene s) { return s.jittery(0.05, 30); }},
        {"a tenth 20 ms late", [](Scene s) { return s.jittery(0.1, 20); }},
        {"a third 15 ms late", [](Scene s) { return s.jittery(0.3, 15); }},
        {"a tenth 20 ms, acks 4 ms", [](Scene s) { return s.jittery(0.1, 20).acks_bunched(4); }},
        {"0-10 ms, in order", [](Scene s) { return s.scattered(10, false); }},
        {"0-20 ms, in order", [](Scene s) { return s.scattered(20, false); }},
        {"0-40 ms, in order", [](Scene s) { return s.scattered(40, false); }},
        {"0-10 ms, reordered", [](Scene s) { return s.scattered(10); }},
        {"0-20 ms, reordered", [](Scene s) { return s.scattered(20); }},
    };
    // A deviation wants a delay to deviate from: these on a 50 ms round trip only.
    const Row normal[] = {
        {"none", [](Scene s) { return s; }},
        {"sd 5 ms, in order", [](Scene s) { return s.varied(5); }},
        {"sd 10 ms, in order", [](Scene s) { return s.varied(10); }},
        {"sd 15 ms, in order", [](Scene s) { return s.varied(15); }},
        {"sd 10 ms, reordered", [](Scene s) { return s.varied(10, true); }},
    };
    struct Over {
        const char* name;
        double      link;
        int         rtt;
        const Row*  rows;
        size_t      count;
    };
    const Over paths[] = {{"1 Gbit, 20 ms", 1000, 20, rows, std::size(rows)},
                          {"1 Gbit, 2 ms", 1000, 2, rows, std::size(rows)},
                          {"1 Gbit, 50 ms", 1000, 50, normal, std::size(normal)}};

    std::printf("\n%srealtime with jitter — a source of at most 8 Mbit/s, adaptive ones from 1%s\n",
                col("\x1b[1m"), col("\x1b[0m"));
    std::printf("  %-30s %9s %19s %39s\n", "", "fixed 8", "adaptive", "sized to the estimate");
    std::printf("  %-30s %9s %9s %9s %9s %9s %9s %9s\n", "", "late", "late", "Mbit/s", "late", "Mbit/s",
                "at 8 in", "estimate");
    std::printf("  %-30s", "------------------------------");
    for (int i = 0; i < 7; ++i) std::printf(" %9s", "---------");
    std::printf("\n");
    begin_table("jitter", {"fixed late", "adaptive late", "adaptive Mbit/s", "sized late",
                           "sized Mbit/s", "sized at 8 in", "sized estimate"});
    for (const Over& p : paths) {
        std::printf("  %s\n", p.name);
        g_table.group = p.name;
        for (const Row* r = p.rows; r != p.rows + p.count; ++r) {
            const Scene base  = r->on(Scene{}.over(p.link, p.rtt));
            const auto  fixed = over_seeds([&] { return realtime(Scene(base).sending(8, 30)); });
            const auto  adapt = over_seeds([&] { return realtime(Scene(base).adaptive()); });
            const auto  est   = over_seeds([&] { return realtime(Scene(base).following()); });
            using R = RealtimeResult;
            row(r->name, {late_cell(each(fixed, &R::late)),
                          late_cell(each(adapt, &R::late)), figure(each(adapt, &R::video), 2),
                          late_cell(each(est, &R::late)), figure(each(est, &R::video), 2),
                          figure(each(est, &R::reach), 1, "s"), figure(each(est, &R::estimate), 1)}, 4);
        }
    }
    // (every datagram, both ways: "late" ones held back that long past their
    // turn, holding back those behind them; "0-N ms" each late by its own draw,
    // kept in order — each also held back by those before it, as a radio that
    // waits for its medium does — or overtaking one another; "sd N" 25 ms one
    // way give or take a normal draw of that deviation, netem's delay 25ms Nms
    // distribution normal, in order as netem keeps it with a rate (a radio that
    // holds packets back and hands them on in bunches). Nothing is lost and
    // no queue is full: the path carries 1 Gbit/s whatever the jitter. "sized to
    // the estimate": 90% of PathStats::bandwidth_bps every 100 ms, up to 8;
    // "at 8 in" is how long after the first frame it first got there, "estimate"
    // the median of bandwidth_bps from 10 s on, Mbit/s. A source that sizes itself
    // to the estimate sees as much as the estimate shows; the adaptive one also
    // reads the round trip over the minimum as a queue, which jitter is too.
    // "acks 4 ms": what travels back handed over in bunches every 4 ms.)
}

/// The other side of jitter_table: live sources close to the link's rate, where
/// the sender must see its own bursts queue — Startup sends every burst at 2.77x
/// the estimate, a probe at 1.25x — and stop. A queue read wrongly as jitter
/// shows here as frames late; jitter read as a queue shows in jitter_table.
void near_rate_table() {
    struct Row {
        const char* name;
        Scene       scene;
    };
    const Row rows[] = {
        {"8 of 10 Mbit, 40 ms", Scene{}.over(10, 40).sending(8, 30)},
        {"up to 8 on 10 Mbit, 40 ms", Scene{}.over(10, 40).following(8)},
        {"4K60 on 50 Mbit, 20 ms", Scene{}.over(50, 20).sending(40, 60)},
        {"1.5 of 2 Mbit, 40 ms", Scene{}.over(2, 40).sending(1.5, 30)},
        {"up to 1.8 on 2 Mbit, 40 ms", Scene{}.over(2, 40).following(1.8)},
        {"0.8 of 1 Mbit, 40 ms", Scene{}.over(1, 40).sending(0.8, 30)},
        {"up to 0.9 on 1 Mbit, 40 ms", Scene{}.over(1, 40).following(0.9)},
    };
    struct Column {
        const char* name;
        Scene (*on)(Scene);
    };
    const Column columns[] = {
        {"none", [](Scene s) { return s; }},
        {"acks 4 ms", [](Scene s) { return s.acks_bunched(4); }},
        {"acks 8 ms", [](Scene s) { return s.acks_bunched(8); }},
        {"10% 20 ms", [](Scene s) { return s.jittery(0.1, 20); }},
        {"+ 1% loss", [](Scene s) { return s.jittery(0.1, 20).lossy(0.01); }},
        {"2% loss", [](Scene s) { return s.lossy(0.02); }},
    };
    std::printf("\n%srealtime near the link's rate — %% of frames late%s\n  %-30s", col("\x1b[1m"),
                col("\x1b[0m"), "");
    for (const Column& c : columns) std::printf(" %9s", c.name);
    std::printf("\n  %-30s", "------------------------------");
    for (size_t i = 0; i < std::size(columns); ++i) std::printf(" %9s", "---------");
    std::printf("\n");
    {
        std::vector<std::string> names;
        for (const Column& c : columns) names.push_back(c.name);
        begin_table("near_rate", names);
    }
    for (const Row& r : rows) {
        std::vector<Cell> cells;
        for (const Column& c : columns)
            cells.push_back(late_cell(each(over_seeds([&] { return realtime(c.on(r.scene)); }), &RealtimeResult::late)));
        row(r.name, cells);
    }
    // ("N of M": a fixed-rate source; "up to N": sized to the estimate, as in the
    // jitter table. "acks N ms": what travels back handed over in bunches every
    // N ms, as a Wi-Fi station's transmit opportunities or a receiver reading in
    // batches do — the round trip read off them falls along each bunch while the
    // queue in front of the frames grows. "10% 20 ms": a tenth of the datagrams
    // held back 20 ms, both ways, holding back those behind them; "+ 1% loss":
    // that, and 1% of the datagrams lost. "2% loss": random loss alone, which
    // buys repair symbols — they must fit in what the link has to spare. On 1-2
    // Mbit a frame is a few packets and two or three acknowledgements; a burst
    // that queues looks much like jitter there. The last three columns are one
    // draw each: compare them over seeds, --seeds=N.)
}

/// How fast a source sized to the estimate climbs to its ceiling: over long
/// round trips, which it climbs a share at a time, and after a link's capacity
/// rises, which only probes find. Jitter that ends a probe at its first late
/// acknowledgement shows here as a ceiling reached late or never.
void climb_table() {
    struct Row {
        const char* name;
        Scene       scene;
    };
    const Row rows[] = {
        {"1 Gbit, 20 ms", Scene{}.over(1000, 20)},
        {"1 Gbit, 100 ms", Scene{}.over(1000, 100)},
        {"1 Gbit, 200 ms", Scene{}.over(1000, 200)},
        {"10 Mbit, 40 ms, rises from 3", Scene{}.over(10, 40).with(Besides::RateRise)},
    };
    struct Column {
        const char* name;
        Scene (*on)(Scene);
    };
    const Column columns[] = {
        {"none", [](Scene s) { return s; }},
        {"a tenth 20 ms late", [](Scene s) { return s.jittery(0.1, 20); }},
        {"a third 15 ms late", [](Scene s) { return s.jittery(0.3, 15); }},
    };
    std::printf("\n%srealtime sized to the estimate, up to 8 Mbit/s — climbing after Startup%s\n  %-30s",
                col("\x1b[1m"), col("\x1b[0m"), "");
    for (const Column& c : columns) std::printf(" %19s", c.name);
    std::printf("\n  %-30s", "");
    for (size_t i = 0; i < std::size(columns); ++i) std::printf(" %9s %9s", "at 8 in", "estimate");
    std::printf("\n  %-30s", "------------------------------");
    for (size_t i = 0; i < 2 * std::size(columns); ++i) std::printf(" %9s", "---------");
    std::printf("\n");
    {
        std::vector<std::string> names;
        for (const Column& c : columns) {
            names.push_back(std::string(c.name) + " at 8 in");
            names.push_back(std::string(c.name) + " estimate");
        }
        begin_table("climb", names);
    }
    for (const Row& r : rows) {
        std::vector<Cell> cells;
        for (const Column& c : columns) {
            const auto runs = over_seeds([&] { return realtime(c.on(r.scene).following()); });
            cells.push_back(figure(each(runs, &RealtimeResult::reach), 1, "s"));
            cells.push_back(figure(each(runs, &RealtimeResult::estimate), 1));
        }
        row(r.name, cells);
    }
    // (the source of the jitter table: 90% of PathStats::bandwidth_bps every 100 ms,
    // up to 8, from 1. "at 8 in" is how long after the first frame it first got
    // there — on a link that rises, how long after the rise: the link carries 3
    // Mbit/s until 10 s, 10 after — and "estimate" the median of bandwidth_bps
    // from 10 s on, Mbit/s. A source that keeps to the estimate is app-limited,
    // and the estimate then shows only what its own frames, paced above it,
    // measure: it gains a share a round trip, so a long path is slow to climb
    // whatever the jitter. A link that rises once Startup is over is found only
    // by probes, at most 1.25x the estimate, each ended by the first
    // acknowledgement that looks queued past how late the path's
    // acknowledgements come back by themselves. Jitter as in the jitter table.)
}

/// One sender, a video to each of several peers — a call of many, or a stream
/// served from home: a connection to each, every one with its own controller,
/// all of them through the sender's one uplink. Nothing shares an estimate
/// between them, so what each gets is what their controllers settle on against
/// one another, and a peer that joins must find its share in a queue the
/// others already keep — its Startup sends at 2.77x what it has found.
void peers_table() {
    struct Row {
        const char* name;
        Scene       scene;
    };
    const Scene up = Scene{}.over(20, 40);
    const Row rows[] = {
        {"2.5 Mbit to 2 peers", Scene(up).sending(2.5, 30).to(2)},
        {"2.5 Mbit to 4 peers", Scene(up).sending(2.5, 30).to(4)},
        {"2.5 Mbit to 7 peers", Scene(up).sending(2.5, 30).to(7)},
        {"  4, joining 5 s apart", Scene(up).sending(2.5, 30).to(4, 5)},
        {"  7, joining 3 s apart", Scene(up).sending(2.5, 30).to(7, 3)},
        {"adaptive <=8 to 1 peer", Scene(up).adaptive()},
        {"adaptive <=8 to 2 peers", Scene(up).adaptive().to(2)},
        {"adaptive <=8 to 4 peers", Scene(up).adaptive().to(4)},
        {"adaptive <=8 to 8 peers", Scene(up).adaptive().to(8)},
        {"  4, joining 5 s apart", Scene(up).adaptive().to(4, 5)},
        {"  4, 1%", Scene(up).adaptive().to(4).lossy(0.01)},
        {"  4, + bulk flow on the path", Scene(up).adaptive().to(4).with(Besides::PathBulk)},
        {"sized to the estimate, 1 peer", Scene(up).following()},
        {"sized to the estimate, 2 peers", Scene(up).following().to(2)},
        {"sized to the estimate, 4 peers", Scene(up).following().to(4)},
        {"  4, joining 5 s apart", Scene(up).following().to(4, 5)},
        {"  4, 1%", Scene(up).following().to(4).lossy(0.01)},
        {"  4, sd 10 ms, in order", Scene(up).following().to(4).varied(10)},
    };
    heading("peers", "realtime to several peers — one uplink, 20 Mbit, 40 ms; the same video to each",
            {"late", "worst", "freeze ms", "video", "Jain", "fec"});
    for (const Row& r : rows) {
        struct Run { double late, worst, freeze, video, jain, fec; };
        const auto runs = over_seeds([&] {
            const std::vector<RealtimeResult> got = realtime_peers(r.scene);
            Run run{0, 0, 0, 0, 0, 0};
            std::vector<double> videos;
            double video_fec = 0;
            for (const RealtimeResult& p : got) {
                run.late  += p.late / got.size();
                run.worst  = (std::max)(run.worst, p.late);
                run.freeze = (std::max)(run.freeze, p.freeze_max);
                run.video += p.video;
                video_fec += p.video * p.fec;
                videos.push_back(p.video);
            }
            run.jain = jain(videos);
            run.fec  = run.video > 0 ? video_fec / run.video : 0;
            return run;
        });
        row(r.name, {late_cell(each(runs, [](const Run& x) { return x.late; })),
                     late_cell(each(runs, [](const Run& x) { return x.worst; })),
                     figure(each(runs, [](const Run& x) { return x.freeze; }), 0),
                     figure(each(runs, [](const Run& x) { return x.video; }), 2),
                     figure(each(runs, [](const Run& x) { return x.jain; }), 3),
                     figure(each(runs, [](const Run& x) { return x.fec; }), 1, "%")});
    }
    // ("late" is the share of frames late over every peer, "worst" that of the
    // peer worst off; "freeze" the longest any picture stood still; "video"
    // what the encoders produced together, Mbit/s; "Jain" how evenly, 1.0 an
    // even split; "fec" the repair symbols, a share of the video. Every peer
    // gets the realtime table's source; "adaptive" and "sized to the estimate"
    // ones each read their own connection's PathStats, up to 8 Mbit/s, so the
    // uplink cannot carry them all and they must share it. "joining N s apart":
    // a new connection every N s, its first frame a second later; each peer's
    // figures are over its own frames. Loss and jitter both ways, as above.)
}

/// Bufferbloat: a buffer of half a second at the link's rate, the depth of many
/// a home router's, with nothing to drop a burst that overshoots — what it
/// queues stays queued, in front of every frame after it.
void deep_table() {
    using X = Besides;
    const Scene deep = Scene{}.over(20, 40).buffer(12);
    heading("deep", "realtime over a deep buffer — 20 Mbit, 40 ms, half a second of buffer",
            {"median", "p99", "late", "dropped", "freeze ms", "frozen s", "recover", "video", "fec"});
    realtime_row("sized to the estimate, up to 8",  Scene(deep).following());
    realtime_row("  a tenth 20 ms late",            Scene(deep).following().jittery(0.1, 20));
    realtime_row("  a third 15 ms late",            Scene(deep).following().jittery(0.3, 15));
    realtime_row("  sd 10 ms, in order",            Scene(deep).following().varied(10));
    realtime_row("  + bulk flow on the path",       Scene(deep).following().with(X::PathBulk));
    realtime_row("  10 Mbit, a tenth 20 ms late",   Scene(deep).over(10, 40).following().jittery(0.1, 20));
    realtime_row("6 of 20 Mbit",                    Scene(deep).sending(6, 30));
    realtime_row("  a tenth 20 ms late",            Scene(deep).sending(6, 30).jittery(0.1, 20));
    realtime_row("  + bulk flow on the path",       Scene(deep).sending(6, 30).with(X::PathBulk));
    realtime_row("adaptive <=8",                    Scene(deep).adaptive());
    realtime_row("  + bulk flow on the path",       Scene(deep).adaptive().with(X::PathBulk));
    // (columns as in the first realtime table. A verification of a queue that may
    // be the path's own pads to the pacing rate: over a buffer like this its own
    // queue is what it must not feed on. A bulk flow fills the buffer: its round
    // trip, half a second, is past the frames' lifetime until it is gone.)
}

} // namespace

constexpr const char* kUsage =
    "usage: bench_path [--cc=bbr|reno] [--seeds=N|A-B] [--realtime] [--reliable-video] [--no-fec]\n"
    "                  [--no-color] [--benchmark_* flags]\n"
    "  --cc=bbr|reno     the congestion controller every row runs (compete rows name their own)\n"
    "  --seeds=N | A-B   run every row over seeds 1..N (or A..B), one thread each; cells are means\n"
    "  --realtime        only the realtime sections\n"
    "  --reliable-video  send every video frame reliably instead of as a live message\n"
    "  --no-fec          no repair symbols on live messages\n";

int main(int argc, char** argv) {
    bench::init(argc, argv);
    g_color = bench::color();

    bool realtime_only = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            std::fputs(kUsage, stdout);
            return 0;
        } else if (arg == "--no-color") {
            bench::set_color(false);
            g_color = false;
        } else if (arg == "--cc=reno") {
            g_algo = CongestionAlgorithm::Reno;
        } else if (arg == "--cc=bbr") {
            g_algo = CongestionAlgorithm::Bbr;
        } else if (arg == "--realtime") {
            realtime_only = true;
        } else if (arg == "--reliable-video") {
            g_reliable_video = true;
        } else if (arg == "--no-fec") {
            g_fec = false;
        } else if (arg.rfind("--seeds=", 0) == 0) {
            // N for 1..N, or A-B.
            unsigned lo = 1, hi = 0;
            if (std::sscanf(arg.c_str() + 8, "%u-%u", &lo, &hi) != 2) {
                lo = 1;
                hi = static_cast<unsigned>(std::strtoul(arg.c_str() + 8, nullptr, 10));
            }
            g_seeds.clear();
            for (unsigned s = lo; s <= hi; ++s) g_seeds.push_back(s);
            if (g_seeds.empty()) g_seeds.push_back(0);
        } else {
            std::fprintf(stderr, "bench_path: unknown argument '%s'\n%s", arg.c_str(), kUsage);
            return 2;
        }
    }
    t_seed = g_seeds.front();   // the memory section's one run

    g_variant = bench::slug(to_string(g_algo));
    if (g_reliable_video) g_variant += "+reliable";
    if (!g_fec) g_variant += "+nofec";

    std::string about = std::string("a model in virtual time, deterministic: compare builds, not networks; controller ") +
                        to_string(g_algo);
    if (g_seeds.size() > 1)
        about += "; seeds " + std::to_string(g_seeds.front()) + "-" + std::to_string(g_seeds.back()) +
                 ", each cell their mean, the line under it the least-most";
    else if (g_seeds.front() != 0)
        about += "; seed " + std::to_string(g_seeds.front());
    bench::banner("Path — the datagram transport against a path that pushes back", about);

    if (!realtime_only) {
    heading("bulk", "bulk — 20 s one way; buffer = 1 BDP unless the name says otherwise",
            "Mbit/s", "util", "retrans", "cwnd cuts", "dropped");
    bulk("10 Mbit,  20 ms",              10,  20, 0.0,    21, 20);
    bulk("10 Mbit, 100 ms",              10, 100, 0.0,   104, 20);
    bulk("50 Mbit,  50 ms",              50,  50, 0.0,   260, 20);
    bulk("100 Mbit, 100 ms",            100, 100, 0.0,  1041, 20);
    bulk("100 Mbit,  10 ms",            100,  10, 0.0,   104, 20);
    bulk("1 Gbit,     1 ms",           1000,   1, 0.0,   104, 20);
    bulk("1 Gbit,   100 ms",           1000, 100, 0.0, 10245, 20);
    bulk("1 Gbit,   100 ms, 0.1% loss",1000, 100, 0.001, 10245, 20);
    bulk("300 Mbit, 200 ms",            300, 200, 0.0,  6147, 20);
    bulk("10 Mbit, 100 ms, buffer 0.1", 10, 100, 0.0,     10, 20);
    bulk("10 Mbit, 100 ms, buffer 4",   10, 100, 0.0,    416, 20);
    bulk("10 Mbit, 100 ms, 0.1% loss",  10, 100, 0.001,  104, 20);
    bulk("10 Mbit, 100 ms, 1% loss",    10, 100, 0.01,   104, 20);
    bulk("50 Mbit,  20 ms, 1% overtaken", 50, 20, 0.0,    104, 20, 0.01);
    bulk("50 Mbit,  20 ms, 5% overtaken", 50, 20, 0.0,    104, 20, 0.05);
    bulk("100 Mbit, 50 ms, 1% overtaken",100, 50, 0.0,    520, 20, 0.01);
    bulk("50 Mbit,  20 ms, 1% loss",     50, 20, 0.01,   104, 20);
    bulk("50 Mbit,  20 ms, 1% loss+ovt", 50, 20, 0.01,   104, 20, 0.01);
    bulk("100 Mbit, 50 ms, 0.1% loss",  100, 50, 0.001,  520, 20);
    bulk("100 Mbit, 50 ms, 0.1% loss+ovt",100, 50, 0.001, 520, 20, 0.01);
    bulk("100 Mbit, 50 ms, sd 10 ms",   100, 50, 0.0,    520, 20, 0, 10);
    bulk("1 Gbit,   50 ms, sd 10 ms",  1000, 50, 0.0,   5122, 20, 0, 10);
    bulk("100 Mbit, 50 ms, sd 5, reord", 100, 50, 0.0,   520, 20, 0, 5, true);
    bulk("100 Mbit, 50 ms, sd 10, reord",100, 50, 0.0,   520, 20, 0, 10, true);
    // (a low utilisation with FEW reductions is a sender that never found the path;
    // a low one with MANY is a sender that keeps losing it. The two want opposite fixes.)
    // ("overtaken": that share of the datagrams 8 ms late and overtaken by those
    // behind, nothing lost — what a sender that takes reordering for loss pays.
    // "loss+ovt": the row above it with 1% overtaken as well. Once a path has
    // reordered, a loss is found by time alone, not by three packets past it:
    // what that later detection costs where both happen. "sd N": every
    // datagram, both ways, 25 ms one way give or take a normal draw of that
    // deviation — netem's delay 25ms Nms distribution normal — kept in order (a
    // radio that holds packets back and hands them on in bunches; netem with a
    // rate) or "reord", overtaking one another (netem without one).)

    heading("idle", "idle — 5 s of transfer, 10 s of silence, then transfer again",
            "cwnd grown", "on resume", "dropped", "retrans", "");
    idle("50 Mbit,  50 ms",  50,  50, 260, 5, 10);
    idle("10 Mbit, 100 ms",  10, 100, 104, 5, 10);
    idle("100 Mbit, 10 ms", 100,  10, 104, 5, 10);
    // (cwnd is in packets. A window that survives the silence unchanged is a window
    // nobody validated — the burst behind it goes out on ten-second-old information.)

    heading("loss", "loss — 10 Mbit, 100 ms, 1 BDP buffer; loss taken until it breaks",
            "Mbit/s", "util", "retrans", "cwnd cuts", "state");
    for (double l : {0.0, 0.005, 0.01, 0.02, 0.05, 0.10, 0.20, 0.30})
        loss_row(10, 100, l, 104, 20);
    // (loss here is applied to BOTH directions, so an acknowledgement is as
    // likely to go missing as the data it acknowledges. "died" means the peer
    // was declared gone — twelve attempts on one packet with nothing back.)

    heading("memory", "memory — what one connected pair holds (KiB, via the allocator)",
            "idle", "bulk peak", "hole peak", "growth", "");
    memory("10 Mbit, 100 ms, hole of 24",  10, 100, 104,  24);
    memory("50 Mbit,  50 ms, hole of 24",  50,  50, 260,  24);
    memory("100 Mbit, 100 ms, hole of 64",100, 100, 1041, 64);
    // (both ends, so this is a pair rather than a peer — and the two halves are
    // not alike: the sender holds the retransmission queue, the receiver the
    // reorder buffer. What dominates is neither: it is the send queue — twice the
    // congestion window, 2 MiB at least, of queued-but-unsent application data —
    // which is why the hole often adds little to a peak the queue had already set.)

    heading("delay", "delay — standing queue a bulk transfer keeps (ms over the base RTT)",
            "median", "p95", "max", "Mbit/s", "");
    delay("10 Mbit,  50 ms, buffer 4",     10,  50,  208, 15);
    delay("50 Mbit,  20 ms, buffer 4",     50,  20,  416, 15);
    delay("10 Mbit, 100 ms, buffer 1",     10, 100,  104, 15);
    // (what any other message to the same peer — or through the same home router —
    // waits behind while the transfer runs. A loss-based sender parks at the full
    // buffer; a model-based one near zero.)

    heading("compete", "compete — two flows, 20 Mbit, 40 ms, 1 BDP; the second joins at 5 s, 40 s",
            "flow A", "flow B", "util", "Jain", "retrans");
    compete("bbr  vs bbr",  CongestionAlgorithm::Bbr,  CongestionAlgorithm::Bbr,  20, 40, 83, 5, 40);
    compete("reno vs reno", CongestionAlgorithm::Reno, CongestionAlgorithm::Reno, 20, 40, 83, 5, 40);
    compete("bbr  vs reno", CongestionAlgorithm::Bbr,  CongestionAlgorithm::Reno, 20, 40, 83, 5, 40);
    compete("reno vs bbr",  CongestionAlgorithm::Reno, CongestionAlgorithm::Bbr,  20, 40, 83, 5, 40);
    compete("bbr  vs reno, buffer 4", CongestionAlgorithm::Bbr, CongestionAlgorithm::Reno,
            20, 40, 333, 5, 40);
    compete("bbr  vs bbr,  buffer 2", CongestionAlgorithm::Bbr, CongestionAlgorithm::Bbr,
            20, 40, 166, 5, 40);
    compete("bbr  vs bbr,  buffer 4", CongestionAlgorithm::Bbr, CongestionAlgorithm::Bbr,
            20, 40, 333, 5, 40);
    // (Mbit/s over the last 30 s, once both are running. Fixed per row, whatever
    // --cc says. Jain's index: 1.0 an even split, 0.5 one flow starving the other.
    // BBR against Reno is expected to be roughly even in a 1 BDP buffer and to give
    // ground in a deep one, where Reno's standing queue inflates the BDP BBR sees.)

    heading("tail", "tail — request/response, delivery time in ms",
            "median", "p90", "p99", "max", "p99-med");
    tail("64 B,   100 Mbit, 10 ms, 2%",  100,  10, 0.02, 300, 64);
    tail("64 B,   100 Mbit, 10 ms, 5%",  100,  10, 0.05, 300, 64);
    tail("64 B,   50 Mbit,  50 ms, 2%",   50,  50, 0.02, 300, 64);
    tail("64 B,   10 Mbit, 100 ms, 2%",   10, 100, 0.02, 300, 64);
    tail("24 KB,  100 Mbit, 10 ms, 2%",  100,  10, 0.02, 300, 24 * 1024);
    tail("24 KB,  100 Mbit, 10 ms, 5%",  100,  10, 0.05, 300, 24 * 1024);
    tail("24 KB,  50 Mbit,  50 ms, 2%",   50,  50, 0.02, 300, 24 * 1024);
    tail("24 KB,  10 Mbit, 100 ms, 2%",   10, 100, 0.02, 200, 24 * 1024);
    // (the 24 KB rows are the ones that separate probing the LAST unacknowledged
    // packet from probing the first: with one packet in flight they are the same
    // packet. A max at 1000.0 means the round never recovered inside the cap.)

    }

    heading("realtime", g_reliable_video
                ? "realtime — 30 s of video (30 fps, keyframe every 2 s), every frame reliable, ms over one-way delay"
                : "realtime — 30 s of live video (30 fps, keyframe every 2 s), ms over one-way delay",
            {"median", "p99", "late", "dropped", "freeze ms", "frozen s", "recover", "video", "fec"});
    using X = Besides;
    realtime_row("4 of 10 Mbit, 40 ms",            Scene{});
    realtime_row("  1%",                           Scene{}.lossy(0.01));
    realtime_row("  1% in 20 ms bursts",          Scene{}.lossy(0.01, 20));
    realtime_row("  3% in 100 ms fades",          Scene{}.lossy(0.03, 100));
    realtime_row("  5%",                           Scene{}.lossy(0.05));
    realtime_row("  200 ms, 1%",                   Scene{}.round_trip(200).lossy(0.01));
    realtime_row("  buffer 4",                     Scene{}.buffer(4));
    realtime_row("  + bulk flow on the path",      Scene{}.with(X::PathBulk));
    realtime_row("  + file to the same peer",      Scene{}.with(X::StreamBulk));
    realtime_row("  + video back the other way",   Scene{}.with(X::Duplex));
    realtime_row("  + link drops to 3 Mbit",       Scene{}.with(X::RateDrop));
    realtime_row("  + link swings 10/3 Mbit",      Scene{}.with(X::RateSwing));
    realtime_row("  + 0.3 s outage",               Scene{}.outage(300));
    realtime_row("  + 1 s outage",                 Scene{}.outage(1000));
    realtime_row("  + 3 s outage",                 Scene{}.outage(3000));
    realtime_row("  + NAT rebinds the receiver",   Scene{}.with(X::Rebind));
    realtime_row("  + receiver moves network",     Scene{}.roam(300));
    realtime_row("adaptive <=8 of 10, 40 ms",      Scene{}.adaptive());
    realtime_row("  1%",                           Scene{}.adaptive().lossy(0.01));
    realtime_row("  1% in 20 ms bursts",          Scene{}.adaptive().lossy(0.01, 20));
    realtime_row("  5%",                           Scene{}.adaptive().lossy(0.05));
    realtime_row("  5% in 20 ms bursts",          Scene{}.adaptive().lossy(0.05, 20));
    realtime_row("  3% in 100 ms fades",          Scene{}.adaptive().lossy(0.03, 100));
    realtime_row("  + bulk flow on the path",      Scene{}.adaptive().with(X::PathBulk));
    realtime_row("  + video back the other way",   Scene{}.adaptive().with(X::Duplex));
    realtime_row("  + link drops to 3 Mbit",       Scene{}.adaptive().with(X::RateDrop));
    realtime_row("  + link rises from 3 Mbit",     Scene{}.adaptive().with(X::RateRise));
    realtime_row("  + link swings 10/3 Mbit",      Scene{}.adaptive().with(X::RateSwing));
    realtime_row("  + 1 s outage",                 Scene{}.adaptive().outage(1000));
    realtime_row("  + 3 s outage",                 Scene{}.adaptive().outage(3000));
    realtime_row("  + receiver moves network",     Scene{}.adaptive().roam(300));
    // ("late" is the share of frames that landed more than 100 ms after the path
    // allowed, or never landed — a call shows neither; "dropped" is the share
    // that never did, and median and p99 are of the ones that did. "freeze" is
    // the longest the picture stood still and "frozen" all the time it did, by
    // WebRTC's rule: two shown frames more than max(3 frames, 1 frame + 150 ms)
    // apart. "late" is delay, "freeze" stutter: a stream can be smooth and
    // still a second behind. Events start at 10 s; "recover" is how long after
    // one ended it took until a full second of frames was on time again
    // ("never": it was not). Loss is both ways; in bursts or fades the same
    // mean loss comes as spells that lose everything, that long on average.
    // With --reliable-video every frame is reliable and in order on its lane: a
    // loss holds back the frames that follow it, and nothing stale is ever
    // dropped. Otherwise every frame is a live message due at capture + min RTT/2 + 100 ms: what
    // cannot make that is dropped, whole, and frames arrive in no order. A
    // dropped frame spoils nothing after it here — what a decoder does with a
    // gap is the codec's business. --reliable-video for every frame reliable.
    // "fec" is the repair symbols sent with the frames on a lossy path, as a
    // share of the video (--no-fec: none are).
    // A file to the same peer has a lane of its own. "adaptive" rows retarget
    // the encoder from PathStats every 100 ms, starting from 1 Mbit/s; video is
    // what it produced.)

    heading("shape", "realtime by source shape — % of frames late; 10 Mbit, 40 ms",
            "clean", "1% loss", "buf 0.5", "adaptive", "adapt drop");
    profile_row(kSteady);
    profile_row({"10x keyframe",                 10,   0,    0, 0, 1});
    profile_row({"intra refresh, no keyframes",   0,   0,    0, 0, 1});
    profile_row({"noisy frames, scene cuts",      5, 0.5, 120, 0, 1});
    profile_row({"slow rate control (1 s)",       5,   0,    0, 1, 1});
    profile_row({"3 temporal layers",             5,   0,    0, 0, 3});
    // (the first three columns are a fixed 4 Mbit/s source, buffer 1 BDP unless
    // "buf 0.5"; the last two the adaptive one of the table above, the second of
    // them through the drop to 3 Mbit. Every row produces the same rate — only its
    // spread over frames differs, which is all a codec changes for the path.
    // Temporal layers matter once a late frame can be dropped: a top-layer frame is
    // needed by nothing — but here a dropped frame of any layer costs the same, so
    // they only reshape.)

    class_tables();
    jitter_table();
    near_rate_table();
    climb_table();
    peers_table();
    deep_table();

    // note: acknowledgements in bunches, reordering, variable delay and competing
    // traffic only in the rows that say so. These are not predictions about a real
    // network — they are a comparison between builds, and only useful read that way.
    // For "does it survive a hostile network at all", put tools/badnet.sh in front
    // of bench_transport instead.
    return 0;
}
