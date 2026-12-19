// PortMappingService: when a router is asked for ports, what others are told of them, and what is
// left when it stops. Most of it with a made-up router and by a clock set by hand.

#include "librats/nat/natpmp.h"
#include "librats/nat/upnp.h"
#include "librats/node/host_events.h"
#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/subsystems/port_mapping_service.h"

#include <degitx/async/clock.hpp>
#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/async/sleep.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_fake_router.h"
#include "test_paths.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace async = degitx::async;

namespace {

constexpr std::uint16_t kPort = 4001;
const IpAddress kOutside = IpAddress::v4(8, 8, 4, 4);

// Waits for what another thread is about to do.
template <class Predicate>
bool soon(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!predicate()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

// The part of a node that the service looks at.
class FakeNetwork final : public PeerNetwork {
public:
    std::uint8_t served = PeerTransportTcp | PeerTransportUdp;
    std::uint16_t port = kPort;

    const PeerId& local_id() const override { return id_; }
    std::uint16_t listen_port() const override { return port; }
    std::uint8_t transports() const override { return served; }
    const std::string& protocol() const override { return protocol_; }
    void connect(const Address& /*address*/) override {}
    bool send(const PeerId& /*to*/, MessageType /*type*/, ByteView /*payload*/,
              SendOptions /*options*/) override {
        return false;
    }
    bool broadcast(MessageType /*type*/, ByteView /*payload*/, SendOptions /*options*/) override {
        return false;
    }
    std::vector<PeerId> connected_peers() const override { return {}; }
    std::vector<PeerInfo> peers() const override { return {}; }
    void on(MessageType /*type*/, MessageHandler /*handler*/) override {}
    void on_peer_connected(PeerEventHandler /*handler*/) override {}
    void on_peer_disconnected(PeerDisconnectHandler /*handler*/) override {}
    void on_dial_failed(DialFailedHandler /*handler*/) override {}

private:
    PeerId id_;
    std::string protocol_ = "test/1";
};

// A router that does as told, and what it was asked: "find", "open UDP 4001", "close UDP 4001".
struct Router {
    std::mutex mutex;
    std::vector<std::string> asked; // guarded by mutex, as all of it
    Status found;                   // whether there is one
    Result<IpAddress> ip = kOutside;
    std::optional<Error> tcp_refused;
    std::optional<Error> udp_refused;
    std::chrono::seconds lease = 1h;
    std::uint16_t gives = 0; // the port it gives for any; 0: the one asked for
    bool hangs_on_close = false;

    template <class Change>
    void set(Change change) {
        const std::lock_guard lock(mutex);
        change(*this);
    }
    std::vector<std::string> take() {
        const std::lock_guard lock(mutex);
        return std::exchange(asked, {});
    }
    std::size_t count() {
        const std::lock_guard lock(mutex);
        return asked.size();
    }
};

class FakeMapper final : public PortMapper {
public:
    explicit FakeMapper(Router& router, PortMapTransport transport = PortMapTransport::UPnP)
        : router_(&router), transport_(transport) {}

    PortMapTransport transport() const noexcept override { return transport_; }

    async::Task<Status> find_router(async::ThreadPool& /*pool*/) override {
        const std::lock_guard lock(router_->mutex);
        router_->asked.emplace_back("find");
        co_return router_->found;
    }
    async::Task<Result<IpAddress>> external_ip() override {
        const std::lock_guard lock(router_->mutex);
        co_return router_->ip;
    }
    async::Task<Result<std::chrono::seconds>> open(PortMapping& mapping,
                                                   std::chrono::seconds /*lease*/) override {
        const std::lock_guard lock(router_->mutex);
        ask("open", mapping);
        const bool tcp = mapping.protocol == PortMapProtocol::TCP;
        if (const auto& refused = tcp ? router_->tcp_refused : router_->udp_refused) {
            co_return *refused;
        }
        mapping.state = PortMapping::State::Open;
        if (router_->gives != 0) {
            mapping.external_port = router_->gives;
        }
        co_return router_->lease;
    }
    async::Task<Status> close(PortMapping mapping) override {
        bool hangs = false;
        {
            const std::lock_guard lock(router_->mutex);
            ask("close", mapping);
            hangs = router_->hangs_on_close;
        }
        if (hangs) {
            co_return co_await async::sleep_for(1h);
        }
        co_return {};
    }

private:
    void ask(const char* what, const PortMapping& mapping) {
        router_->asked.push_back(
            std::format("{} {} {}", what, to_string(mapping.protocol), mapping.external_port));
    }

    Router* router_;
    PortMapTransport transport_;
};

using Asked = std::vector<std::string>;

// The service in a node's surroundings, with the time standing still between advance()s.
class PortMappingServiceTest : public ::testing::Test {
protected:
    struct Told {
        PortMapProtocol protocol;
        std::optional<IpAddress> ip;
        std::uint16_t port;
        friend bool operator==(const Told&, const Told&) = default;
    };

    ~PortMappingServiceTest() override {
        if (service_) {
            service_->stop();
            service_.reset();
        }
        runtime_.stop();
        EXPECT_OK(thread_->stop());
    }

    void start(PortMappingConfig config = {}, bool second = false) {
        ASSERT_OK(thread_->start());
        ASSERT_OK(runtime_.start(thread_->loop()));
        std::vector<std::unique_ptr<PortMapper>> mappers;
        mappers.push_back(std::make_unique<FakeMapper>(router_));
        if (second) {
            mappers.push_back(
                std::make_unique<FakeMapper>(other_router_, PortMapTransport::NatPMP));
        }
        service_ = std::make_unique<PortMappingService>(config, std::move(mappers));
        service_->on_result([this](const PortMapResult& result) {
            const std::lock_guard lock(mutex_);
            results_.push_back(result);
        });
        events_.on<PortMapped>([this](const PortMapped& mapped) {
            const std::lock_guard lock(mutex_);
            told_.push_back({mapped.protocol, mapped.external_ip, mapped.external_port});
        });
        service_->attach(context_);
        ASSERT_OK(service_->start());
        settle();
    }

    // Waits until the loop has done all there is to do at this time: every timer that is due, and
    // what followed from it.
    void settle() {
        std::promise<void> settled;
        async::Timer due;
        async::EventLoop& loop = thread_->loop();
        std::function<void(int)> turn = [&](int left) {
            if (left == 0) {
                settled.set_value();
            } else {
                loop.post([&turn, left] { turn(left - 1); });
            }
        };
        loop.post([&] { due = loop.add_timer(0s, [&] { turn(10); }); });
        settled.get_future().wait();
        // The last turn is over before its functions are gone.
        std::promise<void> over;
        loop.post([&] {
            due = {};
            over.set_value();
        });
        over.get_future().wait();
    }
    void advance(std::chrono::seconds time) {
        clock_.advance(time);
        settle();
    }

    std::vector<Told> told() {
        const std::lock_guard lock(mutex_);
        return std::exchange(told_, {});
    }
    std::vector<PortMapResult> results() {
        const std::lock_guard lock(mutex_);
        return std::exchange(results_, {});
    }

    async::ManualClock clock_;
    std::unique_ptr<async::LoopThread> thread_ =
        async::LoopThread::create({.loop = {.clock = &clock_}}).value();
    Runtime runtime_;
    FakeNetwork network_;
    EventBus events_;
    ServiceRegistry services_;
    NodeContext context_{network_, events_, services_, runtime_};
    Router router_;
    Router other_router_;
    std::unique_ptr<PortMappingService> service_;

private:
    std::mutex mutex_;
    std::vector<Told> told_;
    std::vector<PortMapResult> results_;
};

constexpr auto kTcp = PortMapProtocol::TCP;
constexpr auto kUdp = PortMapProtocol::UDP;
const Asked kOpened{"find", "open TCP 4001", "open UDP 4001"};
const Asked kRenewed{"open TCP 4001", "open UDP 4001"};
const Asked kClosed{"close TCP 4001", "close UDP 4001"};

} // namespace

TEST_F(PortMappingServiceTest, OpensThePortForEachTransportAndGivesItBack) {
    start();
    EXPECT_EQ(router_.take(), kOpened);
    EXPECT_EQ(told(), (std::vector<Told>{{kTcp, kOutside, kPort}, {kUdp, kOutside, kPort}}));
    EXPECT_EQ(service_->mapped_public_address(kTcp), (Address{kOutside, kPort}));
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, kPort}));
    const auto outcome = results();
    ASSERT_EQ(outcome.size(), 2U);
    EXPECT_TRUE(outcome[1].success);
    EXPECT_EQ(outcome[1].protocol, kUdp);
    EXPECT_EQ(outcome[1].internal_port, kPort);
    EXPECT_EQ(outcome[1].external_port, kPort);
    EXPECT_EQ(outcome[1].external_ip, kOutside);

    service_->stop();
    EXPECT_EQ(router_.take(), kClosed);
    EXPECT_FALSE(service_->mapped_public_address(kTcp));
    EXPECT_FALSE(service_->mapped_public_address(kUdp));
    // The node goes down: no call for others to announce another port now.
    EXPECT_TRUE(told().empty());

    // And once more, as a node that is started again.
    ASSERT_OK(service_->start());
    settle();
    EXPECT_EQ(router_.take(), kOpened);
}

TEST_F(PortMappingServiceTest, AsksOnlyForWhatTheNodeServes) {
    network_.served = PeerTransportTcp;
    start();
    EXPECT_EQ(router_.take(), (Asked{"find", "open TCP 4001"}));
    EXPECT_FALSE(service_->mapped_public_address(kUdp));
}

TEST_F(PortMappingServiceTest, DoesNothingWhenThereIsNothingToDo) {
    PortMappingConfig config;
    config.enabled = false;
    start(config);
    EXPECT_EQ(router_.take(), Asked{});
    service_->stop();

    network_.port = 0;
    service_ = std::make_unique<PortMappingService>();
    service_->attach(context_);
    EXPECT_OK(service_->start());
    service_->stop();
}

// No router, or one that is still starting: looked for again and again, less and less often.
TEST_F(PortMappingServiceTest, LooksForARouterAgainAndAgain) {
    router_.found = Error{Errc::not_found, "no router"};
    start();
    EXPECT_EQ(router_.take(), Asked{"find"});
    const auto outcome = results();
    ASSERT_EQ(outcome.size(), 2U);
    EXPECT_FALSE(outcome[0].success);
    EXPECT_EQ(outcome[0].error, "no router");

    for (const auto pause : {15s, 30s, 60s, 120s, 240s, 480s, 960s, 1800s, 1800s}) {
        advance(pause - 1s);
        EXPECT_EQ(router_.take(), Asked{}) << "before " << pause.count() << " s";
        advance(1s);
        EXPECT_EQ(router_.take(), Asked{"find"}) << "after " << pause.count() << " s";
    }
    EXPECT_TRUE(told().empty());

    router_.set([](Router& router) { router.found = Status{}; });
    advance(30min);
    EXPECT_EQ(router_.take(), kOpened);
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, kPort}));
}

TEST_F(PortMappingServiceTest, RenewsALeaseAtHalfItsTime) {
    router_.lease = 600s;
    start();
    EXPECT_EQ(router_.take(), kOpened);
    for (int i = 0; i < 3; ++i) {
        advance(299s);
        EXPECT_EQ(router_.take(), Asked{});
        advance(1s);
        EXPECT_EQ(router_.take(), kRenewed);
    }
    router_.set([](Router& router) { router.lease = 0s; }); // for good, says the router
    advance(300s);
    EXPECT_EQ(router_.take(), kRenewed);
    advance(30min);
    EXPECT_EQ(router_.take(), kRenewed) << "it forgets when it is restarted";
    router_.set([](Router& router) { router.lease = 1s; });
    advance(30min);
    EXPECT_EQ(router_.take(), kRenewed);
    advance(29s);
    EXPECT_EQ(router_.take(), Asked{}) << "not at a router's every whim";
    advance(1s);
    EXPECT_EQ(router_.take(), kRenewed);
}

// A router that does not renew is looked for at once; others hear of it only when that fails.
TEST_F(PortMappingServiceTest, ARouterThatStopsAnsweringIsLookedForAgain) {
    start();
    router_.take();
    told();
    const Error silent{Errc::timed_out, "no answer"};
    router_.set([&](Router& router) { router.tcp_refused = router.udp_refused = silent; });
    advance(30min);
    EXPECT_EQ(router_.take(),
              (Asked{"open TCP 4001", "open UDP 4001", "find", "open TCP 4001", "open UDP 4001"}));
    EXPECT_EQ(told(), (std::vector<Told>{{kTcp, std::nullopt, 0}, {kUdp, std::nullopt, 0}}));
    EXPECT_FALSE(service_->mapped_public_address(kUdp));

    advance(14s);
    EXPECT_EQ(router_.take(), Asked{});
    router_.set([](Router& router) {
        router.tcp_refused.reset();
        router.udp_refused.reset();
    });
    advance(1s);
    EXPECT_EQ(router_.take(), kOpened);
    EXPECT_EQ(told(), (std::vector<Told>{{kTcp, kOutside, kPort}, {kUdp, kOutside, kPort}}));
}

TEST_F(PortMappingServiceTest, ARouterMayRefuseOneOfTheTwo) {
    router_.tcp_refused = Error{Errc::permission_denied, "not TCP"};
    router_.gives = 50000;
    start();
    EXPECT_EQ(router_.take(), kOpened);
    EXPECT_FALSE(service_->mapped_public_address(kTcp));
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, 50000}));
    EXPECT_EQ(told(), (std::vector<Told>{{kUdp, kOutside, 50000}}));

    // It may think better of it, and of the other.
    router_.set([](Router& router) { std::swap(router.tcp_refused, router.udp_refused); });
    advance(30min);
    EXPECT_EQ(router_.take(), (Asked{"open TCP 4001", "open UDP 50000"}));
    EXPECT_EQ(told(), (std::vector<Told>{{kTcp, kOutside, 50000}, {kUdp, std::nullopt, 0}}));
}

// The network changed: the ports are given back and asked for anew, at once.
TEST_F(PortMappingServiceTest, ANetworkChangedBeginsItAnew) {
    start();
    router_.take();
    told();
    events_.emit(NetworkChanged{});
    settle();
    EXPECT_EQ(router_.take(), (Asked{"close TCP 4001", "close UDP 4001", "find", "open TCP 4001",
                                     "open UDP 4001"}));
    // Told again, as the others forgot theirs.
    EXPECT_EQ(told(), (std::vector<Told>{{kTcp, kOutside, kPort}, {kUdp, kOutside, kPort}}));
}

// And also in the middle of a long pause.
TEST_F(PortMappingServiceTest, ANetworkChangedEndsAPause) {
    router_.found = Error{Errc::not_found, "no router"};
    start();
    for (const auto pause : {15s, 30s, 60s, 120s}) {
        advance(pause);
    }
    router_.take();
    router_.set([](Router& router) { router.found = Status{}; });
    events_.emit(NetworkChanged{});
    settle();
    EXPECT_EQ(router_.take(), kOpened);
}

TEST_F(PortMappingServiceTest, ARouterBehindANatMakesNobodyReachable) {
    router_.ip = IpAddress::v4(100, 64, 1, 2); // carrier-grade NAT
    start();
    EXPECT_EQ(router_.take(), kOpened);
    EXPECT_TRUE(told().empty());
    EXPECT_FALSE(service_->mapped_public_address(kUdp));
    const auto outcome = results();
    ASSERT_EQ(outcome.size(), 2U);
    EXPECT_TRUE(outcome[0].success);
    EXPECT_EQ(outcome[0].external_ip, IpAddress::v4(100, 64, 1, 2));
}

// A router may not say its address: its port is worth telling all the same.
TEST_F(PortMappingServiceTest, ARouterMayNotSayWhereItIs) {
    router_.ip = Error{Errc::not_found, "no address"};
    start();
    EXPECT_EQ(told(),
              (std::vector<Told>{{kTcp, std::nullopt, kPort}, {kUdp, std::nullopt, kPort}}));
    EXPECT_FALSE(service_->mapped_public_address(kUdp));
}

// Both ways at once: others are told one port, and keep it when the other way fails.
TEST_F(PortMappingServiceTest, EitherWayIsEnough) {
    other_router_.gives = 50000;
    start({}, true);
    ASSERT_TRUE(soon([&] { return other_router_.count() == 3; }));
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, kPort}));
    told();
    const Error silent{Errc::timed_out, "no answer"};
    const auto fall_silent = [&](Router& router) {
        router.tcp_refused = router.udp_refused = silent;
        router.found = silent;
    };
    other_router_.set(fall_silent);
    advance(30min);
    for (const Told& what : told()) {
        EXPECT_EQ(what.port, kPort);
    }
    router_.set(fall_silent);
    other_router_.set([&](Router& router) {
        router.found = Status{};
        router.tcp_refused = router.udp_refused = std::nullopt;
    });
    advance(30min);
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, 50000}));
}

// The real ones, in a node, with a router on the loopback.
class PortMappingNodeTest : public ::testing::Test {
protected:
    PortMappingNodeTest() { EXPECT_OK(thread_->start()); }
    ~PortMappingNodeTest() override {
        tasks_.reset();
        EXPECT_OK(thread_->stop());
    }

    // A node whose service asks the router in both ways.
    std::unique_ptr<Node> make_node() {
        tasks_.emplace(thread_->loop());
        router_.run_on(*tasks_);
        NodeConfig config;
        config.bind_address = "127.0.0.1";
        config.enable_network_monitor = false;
        config.protocol = librats_test::test_protocol();
        auto node = std::make_unique<Node>(config);
        std::vector<std::unique_ptr<PortMapper>> mappers;
        mappers.push_back(std::make_unique<UpnpMapper>(router_.search_address()));
        mappers.push_back(std::make_unique<NatPmpMapper>(router_.natpmp_address()));
        auto service =
            std::make_unique<PortMappingService>(PortMappingConfig{}, std::move(mappers));
        service_ = service.get();
        service->on_result(
            [this](const PortMapResult& result) { opened_ += result.success ? 1 : 0; });
        node->add_subsystem(std::move(service));
        return node;
    }

    std::unique_ptr<async::LoopThread> thread_ = async::LoopThread::create().value();
    test::FakeRouter router_{thread_->loop()};
    std::optional<Tasks> tasks_;
    PortMappingService* service_ = nullptr; // the node's
    std::atomic<int> opened_{0};
};

TEST_F(PortMappingNodeTest, ANodesPortIsOpenedBothWaysAndGivenBack) {
    const auto node = make_node();
    ASSERT_OK(node->start());
    ASSERT_TRUE(soon([&] { return opened_ == 4; }));
    const std::uint16_t port = node->listen_port();
    EXPECT_EQ(router_.table().size(), 2U);
    EXPECT_EQ(router_.table().at({"TCP", port}).port, port);
    EXPECT_EQ(router_.table().at({"UDP", port}).port, port);
    EXPECT_EQ(service_->mapped_public_address(kUdp), (Address{kOutside, port}));
    node->stop();
    EXPECT_TRUE(router_.table().empty());
    const auto requests = router_.natpmp_requests();
    ASSERT_GE(requests.size(), 2U);
    EXPECT_EQ(requests.back().size(), 12U);
    EXPECT_EQ(requests.back()[11], 0) << "the last one takes the mapping back: for no time";
}

// The router went off with the ports open: giving them back is tried, and not for long.
TEST_F(PortMappingNodeTest, ARouterGoneHoldsUpNoStop) {
    const auto node = make_node();
    ASSERT_OK(node->start());
    ASSERT_TRUE(soon([&] { return opened_ == 4; }));
    router_.dead = true;
    const auto started = std::chrono::steady_clock::now();
    node->stop();
    EXPECT_LT(std::chrono::steady_clock::now() - started, 3s); // a second for each port
}

// Nor one that never was there, or a stop in the middle of looking for it.
TEST_F(PortMappingNodeTest, LookingForARouterHoldsUpNoStop) {
    router_.dead = true;
    const auto node = make_node();
    ASSERT_OK(node->start());
    std::this_thread::sleep_for(50ms);
    const auto started = std::chrono::steady_clock::now();
    node->stop();
    EXPECT_LT(std::chrono::steady_clock::now() - started, 1s);
    EXPECT_FALSE(service_->mapped_public_address(kTcp));
}
