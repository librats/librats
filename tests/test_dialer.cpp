#include <gtest/gtest.h>

#include "librats/node/dialer.h"
#include "librats/security/identity.h"
#include "librats/security/plaintext_security.h"
#include "librats/transport/connection.h"
#include "librats/transport/reactor_pool.h"
#include "test_loopback.h"
#include "test_status.h"

#include <degitx/async/thread_pool.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 15s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

/// A port nothing is listening on: bind one, read it back, hand it over closed.
/// A TCP dial there is refused immediately; a UDP one is simply never answered,
/// which is exactly how a network that swallows datagrams looks from here.
/// Free for UDP too: the system numbers the two apart, so a port free for TCP may
/// be the harness's own UDP socket, and the dial would reach itself.
uint16_t dead_port() {
    const auto loop = librats_test::make_loop();
    while (true) {
        const uint16_t port = librats_test::port_of(librats_test::loopback_listener(*loop));
        if (degitx::net::UdpSocket::bind(*loop, librats_test::loopback(port), {})) return port;
    }
}

/// A reactor pool plus the wiring Node normally provides: every attempt outcome
/// is fed back to the Dialer, which is what lets it move to the next transport
/// and report a target as failed exactly once.
class DialerHarness : public ConnectionDelegate {
public:
    DialerHarness(DialPolicy policy, bool with_udp)
        : security_(Identity::generate(), "test/1.0"), pool_(1, *this, security_) {
        EXPECT_OK(pool_.open());
        if (with_udp)
            pool_.first().listen_udp(librats_test::loopback_udp(pool_.first().loop()),
                                     AddressFamily::IPv4);
        dialer_ = std::make_unique<Dialer>(pool_, policy,
                                           [this](const std::string&, uint16_t) { ++failures_; });
        EXPECT_OK(pool_.start(resolver_.get()));
        dialer_->start();
    }

    ~DialerHarness() override {
        dialer_->stop();
        pool_.stop();
    }

    void dial(const std::string& host, uint16_t port) { dialer_->dial(host, port); }

    // — ConnectionDelegate: the same forwarding Node::Impl::on_established/on_closed do —
    void on_established(Connection& conn) override {
        ++established_;
        if (conn.role() == ConnRole::Outbound)
            dialer_->on_established(PeerRoute{conn.reactor_index(), conn.id()});
    }
    void on_frame(Connection&, const Frame&) override {}
    void on_closed(Connection& conn, CloseReason) override {
        if (conn.role() != ConnRole::Outbound) return;
        {
            // Only one attempt per target is ever in flight until it resolves (the
            // tests that care use a fallback delay far longer than they run), so the
            // order attempts END is the order they were STARTED — which is the only
            // way to observe the dialer's transport choice from outside.
            std::lock_guard<std::mutex> lock(ended_mutex_);
            ended_transports_.push_back(conn.transport());
        }
        ++attempts_ended_;
        dialer_->on_closed(PeerRoute{conn.reactor_index(), conn.id()});
    }
    void on_dial_aborted(uint8_t reactor, ConnId id, const std::string&, uint16_t) override {
        ++attempts_ended_;
        dialer_->on_closed(PeerRoute{reactor, id});
    }

    Dialer& dialer() { return *dialer_; }

    /// The transports whose attempts have resolved, in order — see on_closed().
    std::vector<TransportKind> ended_transports() const {
        std::lock_guard<std::mutex> lock(ended_mutex_);
        return ended_transports_;
    }

    std::atomic<int> failures_{0};       ///< targets reported as failed
    std::atomic<int> established_{0};
    std::atomic<int> attempts_ended_{0}; ///< individual attempts that resolved

private:
    PlaintextSecurity       security_;
    std::unique_ptr<degitx::async::ThreadPool> resolver_ =
        degitx::async::ThreadPool::create({.workers = 1}).value();
    ReactorPool             pool_;
    std::unique_ptr<Dialer> dialer_;

    mutable std::mutex         ended_mutex_;
    std::vector<TransportKind> ended_transports_;
};

DialPolicy policy_for(TransportKind preferred, std::chrono::milliseconds fallback) {
    DialPolicy p;
    p.preferred      = preferred;
    p.fallback_delay = fallback;
    return p;
}

} // namespace

// However many transports were raced, a target that nobody could reach is
// reported once — a redial policy counts these, so a duplicate is a real bug.
TEST(DialerTest, ReportsFailureExactlyOncePerTarget) {
    DialerHarness h(policy_for(TransportKind::Udp, 200ms), /*with_udp=*/true);
    const uint16_t port = dead_port();

    h.dial("127.0.0.1", port);

    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }))
        << "the dial never resolved (failures=" << h.failures_.load() << ")";
    EXPECT_GE(h.attempts_ended_.load(), 2) << "the fallback transport was never raced";

    // Nothing may arrive late: the second attempt resolving must not report again.
    // Both attempts have already ended by now (checked above), so this is watching
    // for a duplicate report rather than waiting for anything to happen — it costs
    // the window only when the test passes, and ends at the duplicate when it does
    // not.
    EXPECT_FALSE(wait_for([&] { return h.failures_.load() != 1; }, 300ms))
        << "the target was reported failed " << h.failures_.load() << " times";
    EXPECT_EQ(h.dialer().in_flight(), 0u) << "attempt bookkeeping leaked";
}

// A dial with nowhere to go must not vanish silently — the caller is waiting on
// exactly one answer, and no attempt is ever started.
TEST(DialerTest, FailsImmediatelyWhenNoTransportIsEnabled) {
    DialPolicy policy = policy_for(TransportKind::Udp, 200ms);
    policy.allow_tcp  = false;
    policy.allow_udp  = false;

    DialerHarness h(policy, /*with_udp=*/true);
    h.dial("127.0.0.1", dead_port());

    EXPECT_EQ(h.failures_.load(), 1) << "a dial with no transport must still resolve";
    EXPECT_EQ(h.dialer().in_flight(), 0u);
    EXPECT_FALSE(wait_for([&] { return h.attempts_ended_.load() != 0; }, 300ms))
        << "something was dialed anyway";
}

// A zero fallback delay means "the preferred transport or nothing": the other one
// must not be brought in, not even when the first fails fast.
TEST(DialerTest, ZeroFallbackDelayTriesOnlyThePreferredTransport) {
    DialerHarness h(policy_for(TransportKind::Tcp, 0ms), /*with_udp=*/true);

    h.dial("127.0.0.1", dead_port());

    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }, 5s));
    EXPECT_FALSE(wait_for([&] { return h.attempts_ended_.load() != 1; }, 300ms))
        << "the fallback ran despite being disabled";
    EXPECT_EQ(h.failures_.load(), 1);
}

// A transport the pool cannot provide never becomes an attempt at all, so the
// next one takes its place at once — waiting out a fallback delay for a dial that
// was never started would be pure latency.
TEST(DialerTest, SkipsAnUnavailableTransportWithoutWaitingForTheFallback) {
    // Prefer UDP, but give the pool no datagram socket to dial from.
    DialerHarness h(policy_for(TransportKind::Udp, 30s), /*with_udp=*/false);

    const auto start = std::chrono::steady_clock::now();
    h.dial("127.0.0.1", dead_port());

    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }, 10s))
        << "the dial stalled behind a fallback delay for a transport that was never tried";
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_LT(elapsed, 10s);
    EXPECT_EQ(h.attempts_ended_.load(), 1) << "only the reachable transport should be attempted";
}

// An unresolvable host dies before there is ever a Connection to report it on.
// The dialer still has to hear about it, or the target would wait out the
// establish deadline for an attempt that never began.
TEST(DialerTest, AnAbortedDialStillResolvesTheTarget) {
    DialPolicy policy = policy_for(TransportKind::Tcp, 0ms);
    DialerHarness h(policy, /*with_udp=*/false);

    h.dial("no-such-host.invalid", 1234);

    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }, 20s))
        << "a dial that never started never resolved";
    EXPECT_EQ(h.dialer().in_flight(), 0u);
}

// What identify says a peer accepts has to reach the dial, or the fallback delay
// is paid again on every reconnect to an address that already told us — and a
// reconnection policy redials the same handful of addresses for the life of the
// node. This pins the decision itself, before anything is dialed.
TEST(DialerTest, DialsTheTransportThePeerSaidItAccepts) {
    // TCP preferred, so choosing UDP can only come from what was remembered.
    DialerHarness h(policy_for(TransportKind::Tcp, 30s), /*with_udp=*/true);

    const std::vector<TransportKind> tcp_first{TransportKind::Tcp, TransportKind::Udp};
    const std::vector<TransportKind> udp_first{TransportKind::Udp, TransportKind::Tcp};

    // Nothing known: the policy decides, and the fallback is what discovers the rest.
    EXPECT_EQ(h.dialer().planned_order("10.0.0.1", 5000), tcp_first);

    // A peer that accepts only UDP: dial that first instead of rediscovering it.
    h.dialer().remember("10.0.0.1", 5000, PeerTransportUdp);
    EXPECT_EQ(h.dialer().planned_order("10.0.0.1", 5000), udp_first)
        << "what the peer said about itself never reached the dial";

    // A peer that accepts both says nothing the policy did not already decide.
    h.dialer().remember("10.0.0.1", 5000, PeerTransportTcp | PeerTransportUdp);
    EXPECT_EQ(h.dialer().planned_order("10.0.0.1", 5000), tcp_first)
        << "a peer that accepts everything overrode the configured preference";

    // Per address: one node's answer must not reorder a dial to another.
    EXPECT_EQ(h.dialer().planned_order("10.0.0.2", 5000), tcp_first);
}

// Knowledge can be stale — a peer restarts on a different config — so acting on
// it must never cost more than a fallback delay. The transport the peer did not
// claim is demoted, never dropped.
TEST(DialerTest, RememberedTransportsReorderRatherThanRemove) {
    // A fallback delay far longer than this test runs, so the queue — not the
    // timer — is what brings the second transport in, and the order attempts end
    // is exactly the order they were started.
    DialerHarness h(policy_for(TransportKind::Tcp, 60s), /*with_udp=*/true);
    const uint16_t port = dead_port();

    // A lie, in effect: nothing answers UDP there. The dial must still resolve,
    // and it must resolve by falling back to the transport that was demoted.
    h.dialer().remember("127.0.0.1", port, PeerTransportUdp);
    h.dial("127.0.0.1", port);

    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }, 40s))
        << "a stale transports hint left the target undialable";

    const std::vector<TransportKind> ended = h.ended_transports();
    ASSERT_EQ(ended.size(), 2u)
        << "the transport the peer did not claim was dropped instead of demoted";
    EXPECT_EQ(ended[0], TransportKind::Udp) << "the remembered transport was not tried first";
    EXPECT_EQ(ended[1], TransportKind::Tcp);
    EXPECT_EQ(h.dialer().in_flight(), 0u);
}

// The cache only ever holds something a peer actually said. A mask of 0 means
// "an older peer did not mention it", which must not be stored as "supports
// nothing" — that would be the opposite of the truth.
TEST(DialerTest, RemembersOnlyWhatAPeerActuallySaid) {
    DialerHarness h(policy_for(TransportKind::Udp, 200ms), /*with_udp=*/false);

    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4321), PeerTransportNone)
        << "an address nobody has met came back with an opinion";

    h.dialer().remember("10.0.0.1", 4321, PeerTransportNone);
    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4321), PeerTransportNone)
        << "'did not say' was stored as 'supports nothing'";

    h.dialer().remember("10.0.0.1", 4321, PeerTransportTcp | PeerTransportUdp);
    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4321),
              PeerTransportTcp | PeerTransportUdp);

    // A later report replaces the earlier one rather than merging with it: a peer
    // that has turned a transport off has to be able to say so.
    h.dialer().remember("10.0.0.1", 4321, PeerTransportTcp);
    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4321), PeerTransportTcp);

    // Keyed by address AND port — one node's answer must not speak for another's.
    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4322), PeerTransportNone);

    // A restart clears in-flight bookkeeping, but what the network told us about
    // an address is still true afterwards — and re-learning it would mean paying
    // the fallback delay once more for nothing.
    h.dialer().stop();
    h.dialer().start();
    EXPECT_EQ(h.dialer().known_transports("10.0.0.1", 4321), PeerTransportTcp);
}

// The cache is a cache, not a directory: a node meets far more addresses than it
// will ever redial — DHT and PEX hand it thousands — so it has a ceiling, and
// reaching it must cost the entry least likely to be wanted. Evicting the newest
// instead would throw away what was just learned about a peer still being talked
// to, and keep something from an hour ago that will never be dialed again; not
// evicting at all would make every address ever seen permanent.
TEST(DialerTest, AFullTransportsCacheEvictsTheOldestEntry) {
    DialerHarness h(policy_for(TransportKind::Udp, 200ms), /*with_udp=*/false);
    Dialer&       d = h.dialer();

    // Distinct addresses rather than distinct ports: the port is part of the key,
    // and reusing one host would not exercise a cache keyed by both.
    const auto host_at = [](size_t i) {
        return "10.1." + std::to_string(i / 256) + "." + std::to_string(i % 256);
    };

    // Fill it exactly to the ceiling, oldest first.
    for (size_t i = 0; i < Dialer::kMaxRemembered; ++i)
        d.remember(host_at(i), 5000, PeerTransportUdp);
    EXPECT_EQ(d.known_transports(host_at(0), 5000), PeerTransportUdp)
        << "the cache started dropping entries before it was full";

    // One past it. The newcomer has to be there, and paying for it must cost
    // exactly one entry — the first one learned.
    d.remember("10.9.9.9", 4000, PeerTransportTcp);
    EXPECT_EQ(d.known_transports("10.9.9.9", 4000), PeerTransportTcp)
        << "the entry that overflowed the cache was the one dropped";

    size_t survivors = 0;
    for (size_t i = 0; i < Dialer::kMaxRemembered; ++i)
        if (d.known_transports(host_at(i), 5000) == PeerTransportUdp) ++survivors;
    EXPECT_EQ(survivors, Dialer::kMaxRemembered - 1)
        << "a full cache did not make room for exactly one entry";
    EXPECT_EQ(d.known_transports(host_at(0), 5000), PeerTransportNone)
        << "the oldest entry outlived a newer one";

    // Re-learning an address already held is an update, not an insertion, so it
    // must not cost a neighbour — otherwise a peer re-identifying on a live
    // connection would slowly empty the cache around it.
    d.remember(host_at(1), 5000, PeerTransportTcp);
    EXPECT_EQ(d.known_transports(host_at(1), 5000), PeerTransportTcp);
    EXPECT_EQ(d.known_transports(host_at(2), 5000), PeerTransportUdp)
        << "updating an entry evicted another one";
}

// stop() drops every attempt, and start() must leave the dialer usable again —
// a Node can be restarted, and stale bookkeeping would strand the first redial.
TEST(DialerTest, SurvivesAStopStartCycle) {
    DialerHarness h(policy_for(TransportKind::Tcp, 0ms), /*with_udp=*/false);

    h.dial("127.0.0.1", dead_port());
    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 1; }, 5s));

    h.dialer().stop();
    EXPECT_EQ(h.dialer().in_flight(), 0u);

    h.dialer().start();
    h.dial("127.0.0.1", dead_port());
    ASSERT_TRUE(wait_for([&] { return h.failures_.load() == 2; }, 5s))
        << "the dialer stopped working after a restart";
}
