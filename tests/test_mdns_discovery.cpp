// MdnsDiscovery: whom a node dials of those it hears of, and two nodes that find each other. All
// of it on the loopback interface: no other node on the network hears of these.

#include "librats/node/host_events.h"
#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/subsystems/mdns_discovery.h"

#include <degitx/async/loop_thread.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_address.h"
#include "test_multicast.h"
#include "test_paths.h"
#include "test_status.h"

using namespace librats;
using namespace librats::test;
using namespace std::chrono_literals;

namespace {

const std::string kType = "_librats._tcp.local";

using Heard = MdnsDiscovery::Heard;
constexpr std::optional<Address> kNobody;

const Address kV4 = make_address("192.168.1.5", 4001);
const Address kV6 = make_address("fe80::5", 4001);
const Address kOther = make_address("10.0.0.5", 4001);

class MdnsHeardTest : public ::testing::Test {
protected:
    std::optional<Address> hear(const Address& address, bool connected = false) {
        return heard_.announced("a", address, connected, now_);
    }

    Heard heard_;
    Heard::Clock::time_point now_{24h};
};

// A peer id that begins with `hex`.
PeerId id_like(const std::string& hex) {
    return PeerId::from_hex(hex + std::string(PeerId::kSize * 2 - hex.size(), '0')).value();
}

// What the subsystem sees of a node.
class FakeNetwork final : public PeerNetwork {
public:
    const PeerId& local_id() const override { return id_; }
    std::uint16_t listen_port() const override { return 4001; }
    const std::string& protocol() const override { return protocol_; }
    void connect(const Address& address) override {
        const std::lock_guard lock(mutex_);
        dialed_.push_back(address);
    }
    bool send(const PeerId& /*to*/, MessageType /*type*/, ByteView /*payload*/,
              SendOptions /*options*/) override {
        return false;
    }
    bool broadcast(MessageType /*type*/, ByteView /*payload*/, SendOptions /*options*/) override {
        return false;
    }
    std::vector<PeerId> connected_peers() const override {
        const std::lock_guard lock(mutex_);
        return peers_;
    }
    std::vector<PeerInfo> peers() const override { return {}; }
    void on(MessageType /*type*/, MessageHandler /*handler*/) override {}
    void on_peer_connected(PeerEventHandler /*handler*/) override {}
    void on_peer_disconnected(PeerDisconnectHandler /*handler*/) override {}
    void on_dial_failed(DialFailedHandler handler) override { dial_failed = std::move(handler); }

    void set_peers(std::vector<PeerId> peers) {
        const std::lock_guard lock(mutex_);
        peers_ = std::move(peers);
    }
    std::size_t dialed(const Address& address) const {
        const std::lock_guard lock(mutex_);
        return static_cast<std::size_t>(std::ranges::count(dialed_, address));
    }

    DialFailedHandler dial_failed;

private:
    PeerId id_ = id_like("aaaaaaaa");
    std::string protocol_ = "test/1";
    mutable std::mutex mutex_;
    std::vector<PeerId> peers_;
    std::vector<Address> dialed_;
};

class MdnsDiscoveryTest : public ::testing::Test {
protected:
    ~MdnsDiscoveryTest() override {
        if (discovery_) {
            discovery_->stop();
        }
        runtime_.stop();
        EXPECT_OK(thread_->stop());
    }

    void start(MdnsDiscovery::Config config = {}) {
        ASSERT_OK(thread_->start());
        ASSERT_OK(runtime_.start(thread_->loop()));
        discovery_ = std::make_unique<MdnsDiscovery>(std::move(config), [this] {
            return Result<Interfaces>(offline_ ? Interfaces{} : loopback_only());
        });
        discovery_->attach(context_);
        ASSERT_OK(discovery_->start());
    }

    // A node called `name` at `address` announces itself.
    void announce(const std::string& name, const Address& address, dns::Txt txt = {}) {
        const std::string instance = name + "." + kType;
        dns::Message message;
        message.response = true;
        message.answers = {
            {.name = kType, .data = dns::Ptr{instance}},
            {.name = instance, .data = dns::Srv{.host = name + ".local", .port = address.port}},
            {.name = instance, .data = std::move(txt)}};
        message.additionals = {{.name = name + ".local", .data = address.ip}};
        wire_.say(message);
    }

    std::unique_ptr<degitx::async::LoopThread> thread_ =
        degitx::async::LoopThread::create().value();
    Runtime runtime_;
    FakeNetwork network_;
    EventBus events_;
    ServiceRegistry services_;
    NodeContext context_{network_, events_, services_, runtime_};
    std::atomic<bool> offline_{false};
    MdnsWire wire_;
    std::unique_ptr<MdnsDiscovery> discovery_;
};

} // namespace

// ---- whom, and when ----

TEST_F(MdnsHeardTest, DialsANodeOnceThoughItIsHeardTwice) {
    EXPECT_EQ(hear(kV4), kV4);
    EXPECT_EQ(hear(kV6), kNobody); // the same announcement, over IPv6
    EXPECT_EQ(hear(kV4), kNobody);
    EXPECT_EQ(heard_.announced("b", kOther, false, now_), kOther);
}

// Some can never be reached, as those of another application, and they announce themselves for
// as long as they run.
TEST_F(MdnsHeardTest, DialsLessAndLessOften) {
    std::vector<int> dialed_at;
    for (int second = 0; second < 2000; ++second) {
        if (hear(kV4)) {
            dialed_at.push_back(second);
        }
        now_ += 1s;
    }
    EXPECT_EQ(dialed_at, (std::vector{0, 15, 45, 105, 225, 465, 945, 1545}));
}

TEST_F(MdnsHeardTest, TriesTheOtherAddressesWhenOneFails) {
    EXPECT_EQ(hear(kV4), kV4);
    EXPECT_EQ(hear(kV6), kNobody);
    EXPECT_EQ(hear(kOther), kNobody);
    EXPECT_EQ(heard_.failed(kV4), kNobody); // they were not known when it was dialed
    now_ += 15s;
    EXPECT_EQ(hear(kV4), kV4);
    EXPECT_EQ(heard_.failed(kV6), kNobody) << "somebody else's dial";
    EXPECT_EQ(heard_.failed(kV4), kOther);
    EXPECT_EQ(heard_.failed(kOther), kV6);
    EXPECT_EQ(heard_.failed(kV6), kNobody);
}

// It used to be dialed once and never again.
TEST_F(MdnsHeardTest, DialsANodeThatLeftAndCameBack) {
    EXPECT_EQ(hear(kV4), kV4);
    now_ += 1s;
    EXPECT_EQ(hear(kV4, true), kNobody);
    EXPECT_EQ(heard_.failed(kV4), kNobody);
    now_ += 1s;
    EXPECT_EQ(hear(kV4), kV4);
}

// Started anew on another port, it does not wait for what was the matter with the old one.
TEST_F(MdnsHeardTest, DialsANewAddressSooner) {
    for (int i = 0; i < 400; ++i) {
        static_cast<void>(hear(kV4));
        now_ += 1s; // the next dial of this one is minutes away
    }
    EXPECT_EQ(hear(kV4), kNobody);
    EXPECT_EQ(hear(kOther), kOther);
}

TEST_F(MdnsHeardTest, KeepsNoMoreThanItMay) {
    for (std::size_t i = 0; i < Heard::kMaxNodes + 10; ++i) {
        const auto dial = heard_.announced(std::to_string(i), kV4, false, now_);
        EXPECT_EQ(dial.has_value(), i < Heard::kMaxNodes) << i;
    }
    EXPECT_EQ(heard_.size(), Heard::kMaxNodes);
    now_ += Heard::kForgetAfter + 1s;
    EXPECT_EQ(heard_.announced("one more", kV4, false, now_), kV4);
    EXPECT_EQ(heard_.size(), 1U);

    for (std::uint16_t port = 1; port <= 100; ++port) {
        static_cast<void>(hear({.ip = kV4.ip, .port = port}));
    }
    now_ += 1h;
    EXPECT_TRUE(hear(kV4));
    std::size_t more = 0;
    for (auto next = heard_.failed(kV4); next; next = heard_.failed(*next)) {
        ++more;
    }
    EXPECT_EQ(more, Heard::kMaxAddresses - 1);
}

// ---- the subsystem ----

TEST_F(MdnsDiscoveryTest, DialsThoseItIsNotConnectedTo) {
    // One is known by its record, the other, an older one, by its name.
    network_.set_peers({id_like("bbbbbbbb"), id_like("cccccccc")});
    start();
    EXPECT_TRUE(discovery_->is_running());
    ASSERT_TRUE(soon([&] { return !wire_.announcements("rats-aaaaaaaa").empty(); }));
    EXPECT_EQ(std::get<dns::Txt>(wire_.announcements("rats-aaaaaaaa")[0].answers.at(2).data),
              (dns::Txt{{"id", "aaaaaaaa"}}));

    const Address named = make_address("10.0.0.1", 1);
    const Address older = make_address("10.0.0.2", 2);
    const Address stranger = make_address("10.0.0.3", 3);
    announce("my-server", named, {{"id", "bbbbbbbb"}});
    announce("rats-cccccccc", older);
    announce("rats-dddddddd", stranger);
    ASSERT_TRUE(soon([&] { return network_.dialed(stranger) == 1; }));
    EXPECT_EQ(network_.dialed(named), 0U);
    EXPECT_EQ(network_.dialed(older), 0U);

    network_.set_peers({});
    announce("my-server", named, {{"id", "bbbbbbbb"}});
    announce("rats-cccccccc", older);
    EXPECT_TRUE(soon([&] { return network_.dialed(named) == 1 && network_.dialed(older) == 1; }));

    discovery_->stop();
    EXPECT_FALSE(discovery_->is_running());
    const std::size_t before = wire_.announcements("rats-aaaaaaaa").size();
    ASSERT_OK(discovery_->start()); // as a node that is started again: it remembers nothing
    ASSERT_TRUE(soon([&] { return wire_.announcements("rats-aaaaaaaa").size() > before; }));
    announce("rats-dddddddd", stranger);
    EXPECT_TRUE(soon([&] { return network_.dialed(stranger) == 2; }));
}

TEST_F(MdnsDiscoveryTest, WorksOnceThereIsANetwork) {
    offline_ = true;
    start();
    const Address neighbour = make_address("10.0.0.1", 1);
    announce("rats-bbbbbbbb", neighbour);
    std::this_thread::sleep_for(50ms);
    EXPECT_EQ(network_.dialed(neighbour), 0U);
    EXPECT_TRUE(wire_.announcements("rats-aaaaaaaa").empty());

    offline_ = false;
    events_.emit(NetworkChanged{});
    ASSERT_TRUE(soon([&] { return !wire_.announcements("rats-aaaaaaaa").empty(); }));
    announce("rats-bbbbbbbb", neighbour);
    EXPECT_TRUE(soon([&] { return network_.dialed(neighbour) == 1; }));

    // On another network the same name is dialed at once, whatever came of it on this one.
    const std::size_t before = wire_.announcements("rats-aaaaaaaa").size();
    events_.emit(NetworkChanged{});
    ASSERT_TRUE(soon([&] { return wire_.announcements("rats-aaaaaaaa").size() > before; }));
    announce("rats-bbbbbbbb", neighbour);
    EXPECT_TRUE(soon([&] { return network_.dialed(neighbour) == 2; }));
}

// ---- nodes ----

TEST(MdnsNodeTest, TwoNodesFindEachOtherAndAgain) {
    const auto make_node = [] {
        NodeConfig config;
        config.protocol = librats_test::test_protocol();
        auto node = std::make_unique<Node>(config);
        node->add_subsystem(std::make_unique<MdnsDiscovery>(
            MdnsDiscovery::Config{}, [] { return Result<Interfaces>(loopback_only()); }));
        return node;
    };
    const auto a = make_node();
    const auto b = make_node();
    ASSERT_OK(a->start());
    ASSERT_OK(b->start());
    EXPECT_TRUE(soon([&] { return a->peer_count() == 1 && b->peer_count() == 1; }));

    b->stop();
    EXPECT_TRUE(soon([&] { return a->peer_count() == 0; }));
    ASSERT_OK(b->start());
    EXPECT_TRUE(soon([&] { return a->peer_count() == 1 && b->peer_count() == 1; }));
}

// With the networks this host really has.
TEST(MdnsNodeTest, StartsAndStopsOnTheHostsNetworks) {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    config.protocol = librats_test::test_protocol();
    Node node(config);
    auto added = std::make_unique<MdnsDiscovery>();
    const MdnsDiscovery* discovery = added.get();
    node.add_subsystem(std::move(added));
    ASSERT_OK(node.start());
    EXPECT_TRUE(discovery->is_running());
    node.stop();
    EXPECT_FALSE(discovery->is_running());
}
