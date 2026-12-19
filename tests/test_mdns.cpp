// MdnsClient: what it says and when, on the loopback interface. What the messages hold is tested
// without sockets in test_dns_message.cpp.

#include "librats/core/network.h"
#include "librats/mdns/mdns.h"
#include "librats/node/runtime.h"
#include "librats/node/tasks.h"

#include <degitx/async/clock.hpp>
#include <degitx/async/event_loop.hpp>
#include <degitx/async/loop_thread.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_multicast.h"
#include "test_status.h"

using namespace librats;
using namespace librats::test;
using namespace std::chrono_literals;

namespace async = degitx::async;

namespace {

// A client on a loop of its own, and what it heard.
class Running {
public:
    explicit Running(MdnsConfig config, Interfaces interfaces = loopback_only(),
                     async::Clock* clock = nullptr)
        : thread_(async::LoopThread::create({.loop = {.clock = clock}}).value()),
          interfaces_(std::move(interfaces)),
          client_(
              std::move(config),
              [this](const MdnsService& service) {
                  const std::lock_guard lock(mutex_);
                  heard_.push_back(service);
              },
              [this]() -> Result<Interfaces> {
                  const std::lock_guard lock(mutex_);
                  return interfaces_;
              }) {
        EXPECT_OK(thread_->start());
        EXPECT_OK(runtime_.start(thread_->loop()));
        std::promise<Status> opened;
        thread_->loop().post([&] { opened.set_value(client_.open(thread_->loop())); });
        EXPECT_OK(opened.get_future().get());
        tasks_.emplace(thread_->loop());
        tasks_->spawn(client_.run(runtime_.pool()));
    }
    Running(const Running&) = delete;
    Running& operator=(const Running&) = delete;
    Running(Running&&) = delete;
    Running& operator=(Running&&) = delete;
    ~Running() {
        stop();
        runtime_.stop();
        EXPECT_OK(thread_->stop());
    }

    void stop() { tasks_.reset(); }
    // Has the loop look at a clock that was set by hand.
    void look_at_the_clock() {
        thread_->loop().post([] {});
    }
    void move_to(Interfaces interfaces) {
        {
            const std::lock_guard lock(mutex_);
            interfaces_ = std::move(interfaces);
        }
        thread_->loop().post([this] { client_.network_changed(); });
    }
    std::vector<MdnsService> heard(const std::string& name) {
        const std::lock_guard lock(mutex_);
        std::vector<MdnsService> found;
        std::ranges::copy_if(heard_, std::back_inserter(found), [&](const MdnsService& service) {
            return service.service_name.starts_with(name);
        });
        return found;
    }

private:
    std::unique_ptr<async::LoopThread> thread_;
    Runtime runtime_;
    std::mutex mutex_;
    std::vector<MdnsService> heard_; // guarded by mutex_
    Interfaces interfaces_;          // too
    MdnsClient client_;
    std::optional<Tasks> tasks_;
};

class MdnsTest : public ::testing::Test {
protected:
    MdnsConfig config(const std::string& name, std::uint16_t port) const {
        return {.service_type = type_, .instance_name = name, .port = port, .txt = {}};
    }
    dns::Message question(std::size_t times = 1) const {
        dns::Message message;
        message.questions.assign(times, {.name = type_, .type = dns::RecordType::Ptr});
        return message;
    }
    dns::Message announcement(const std::string& name) const {
        const std::string instance = name + "." + type_;
        dns::Message message;
        message.response = true;
        message.answers = {{.name = type_, .data = dns::Ptr{instance}},
                           {.name = instance, .data = dns::Srv{.host = "h.local", .port = 1}}};
        return message;
    }

    // Unique, so that another run on this host cannot stand in for this one.
    const std::string tag_ =
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 1000000007);
    const std::string type_ = "_t" + tag_ + "._tcp.local";
};

// The same with the time standing still between advance()s.
class MdnsScheduleTest : public MdnsTest {
protected:
    // What is sent now has come back, and been heard by all, before the time goes on.
    static void settle() { std::this_thread::sleep_for(30ms); }
    void advance(async::Clock::Duration time) {
        clock_.advance(time);
        running_->look_at_the_clock();
        settle();
    }
    Running& start(MdnsConfig config) {
        running_ = std::make_unique<Running>(std::move(config), loopback_only(), &clock_);
        EXPECT_TRUE(soon([&] { return wire_.questions(type_) == 1; }));
        settle();
        return *running_;
    }

    // What it said of itself so far.
    std::size_t said() { return wire_.announcements("node." + type_).size(); }

    async::ManualClock clock_;
    MdnsWire wire_;
    std::unique_ptr<Running> running_;
};

} // namespace

// Two nodes on one host meet like any other two: they send from the same address, so nothing may
// be filtered by it, and multicast has to loop back. Each one also hears its own announcement
// and must not report it.
TEST_F(MdnsTest, TwoClientsOnOneHostFindEachOther) {
    // One name begins with the other: that does not make them one node.
    MdnsConfig first = config("same-host", 8201);
    first.txt = {{"version", "2.1"}, {"flag", ""}};
    Running a(first);
    Running b(config("same-host-b", 8202));
    EXPECT_TRUE(soon([&] { return !a.heard("same-host-b").empty(); })) << "a never heard b";
    EXPECT_TRUE(soon([&] { return !b.heard("same-host.").empty(); })) << "b never heard a";
    EXPECT_TRUE(a.heard("same-host.").empty()) << "a reported its own announcement";
    EXPECT_TRUE(b.heard("same-host-b").empty()) << "b reported its own announcement";

    const MdnsService found = b.heard("same-host.").front();
    EXPECT_EQ(found.address.port, 8201);
    EXPECT_TRUE(std::ranges::count(local_addresses(), found.address.ip))
        << found.address.ip.to_string();
    EXPECT_EQ(found.txt_records, first.txt);
    EXPECT_EQ(found.host_name, "same-host.local");
}

// IPv6 as well as IPv4, where the loopback interface takes multicast of it.
TEST_F(MdnsTest, SpeaksBothFamilies) {
    Interfaces only_v6 = loopback_only();
    for (auto& nic : only_v6) {
        std::erase_if(nic.addresses, [](const auto& address) { return address.ip.is_v4(); });
    }
    if (only_v6.empty() || only_v6[0].addresses.empty()) {
        GTEST_SKIP() << "no IPv6 here";
    }
    Running a(config("six-a", 8203), only_v6);
    Running b(config("six-b", 8204), only_v6);
    if (!soon([&] { return !a.heard("six-b").empty(); }, 3s)) {
        GTEST_SKIP() << "this system has no IPv6 multicast on its loopback interface";
    }
    EXPECT_EQ(a.heard("six-b").front().address, (Address{IpAddress::loopback(IpFamily::v6), 8204}));

    Running both(config("both", 8205));
    EXPECT_TRUE(soon([&] { return a.heard("both").size() == 1; }));
    EXPECT_TRUE(soon([&] { return !both.heard("six-b").empty(); }));
}

// A name is cut to what DNS can carry, for the packet and for recognizing it alike.
TEST_F(MdnsTest, KnowsItselfByALongName) {
    Running self(config(std::string(80, 'x'), 8206));
    Running other(config("other", 8207));
    EXPECT_TRUE(soon([&] { return !other.heard(std::string(63, 'x') + ".").empty(); }));
    EXPECT_TRUE(soon([&] { return !self.heard("other").empty(); }));
    EXPECT_TRUE(self.heard("x").empty());
}

TEST_F(MdnsTest, RefusesWhatDnsCannotCarry) {
    auto loop = async::EventLoop::create();
    ASSERT_OK(loop);
    MdnsConfig bad = config("node", 8208);
    bad.txt = {{"k", std::string(300, 'v')}};
    MdnsClient client(bad, {});
    EXPECT_EQ(client.open(**loop), Errc::invalid_argument);
}

// What comes for the group was sent on this network. To the host itself anybody on the Internet
// could send, and have us dial whoever it names.
TEST_F(MdnsTest, IgnoresWhatIsNotSentToTheGroup) {
    Running client(config("node", 8209));
    MdnsWire wire;
    ASSERT_TRUE(soon([&] { return !wire.announcements("node." + type_).empty(); }));
    // Of the sockets that share the port the system gives it to one: Linux to any, by the
    // sender's port; Windows as a rule to its own service, and then this shows nothing.
    auto loop = async::EventLoop::create();
    ASSERT_OK(loop);
    const Bytes stranger = dns::encode(announcement("stranger")).value();
    for (int i = 0; i < 50; ++i) {
        auto socket = degitx::net::UdpSocket::bind(
            **loop, {.ip = IpAddress::loopback(IpFamily::v4), .port = 0});
        ASSERT_OK(socket);
        EXPECT_OK(socket->try_send_to(std::as_bytes(std::span(stranger)),
                                      {.ip = IpAddress::loopback(IpFamily::v4), .port = 5353}));
    }
    wire.say(announcement("neighbour"));
    EXPECT_TRUE(soon([&] { return !client.heard("neighbour").empty(); }));
    EXPECT_TRUE(client.heard("stranger").empty());
}

// Nothing in a client polls, so it stops at once, though the next message is seconds away.
TEST_F(MdnsTest, StopsAtOnce) {
    double worst_ms = 0.0;
    for (int i = 0; i < 10; ++i) {
        Running client(config("stop", 8211));
        std::this_thread::sleep_for(20ms); // until it waits; before that it proves nothing
        const auto before = std::chrono::steady_clock::now();
        client.stop();
        const std::chrono::duration<double, std::milli> took =
            std::chrono::steady_clock::now() - before;
        worst_ms = (std::max)(worst_ms, took.count());
    }
    EXPECT_LT(worst_ms, 50.0);
}

// A machine that is offline when the node starts, and is then taken from one network to another.
TEST_F(MdnsTest, FollowsTheNetworks) {
    MdnsWire wire;
    Running client(config("traveller", 8212), Interfaces{});
    std::this_thread::sleep_for(50ms);
    EXPECT_TRUE(wire.announcements("traveller." + type_).empty());

    const auto addresses = [&](std::size_t since) {
        std::vector<IpAddress> listed;
        const dns::Message message = wire.announcements("traveller." + type_).at(since);
        for (const dns::Record& record : message.additionals) {
            listed.push_back(std::get<IpAddress>(record.data));
        }
        return listed;
    };
    Interfaces networks = loopback_only();
    networks[0].addresses = {{.ip = IpAddress::v4(10, 0, 0, 1), .prefix_length = 24}};
    client.move_to(networks);
    ASSERT_TRUE(soon([&] { return !wire.announcements("traveller." + type_).empty(); }));
    EXPECT_EQ(addresses(0), std::vector{IpAddress::v4(10, 0, 0, 1)});

    const std::size_t before = wire.announcements("traveller." + type_).size();
    networks[0].addresses = {{.ip = IpAddress::v4(10, 0, 0, 2), .prefix_length = 24}};
    client.move_to(networks);
    // At once and not with the next announcement, a minute later; and it still hears others.
    ASSERT_TRUE(soon([&] {
        return wire.announcements("traveller." + type_).size() > before &&
               addresses(wire.announcements("traveller." + type_).size() - 1) ==
                   std::vector{IpAddress::v4(10, 0, 0, 2)};
    }));
    wire.say(announcement("neighbour"));
    EXPECT_TRUE(soon([&] { return !client.heard("neighbour").empty(); }));

    client.move_to({});
    std::this_thread::sleep_for(50ms);
    const std::size_t heard = client.heard("neighbour").size();
    wire.say(announcement("neighbour"));
    std::this_thread::sleep_for(50ms);
    EXPECT_EQ(client.heard("neighbour").size(), heard);
}

// ---- when ----

// One datagram may get lost, so it asks again soon, and then less and less often.
TEST_F(MdnsScheduleTest, AsksAgainLessAndLessOften) {
    start(config("", 0));
    std::vector<int> asked_at{0};
    for (int second = 1; second <= 100; ++second) {
        const std::size_t before = wire_.questions(type_);
        advance(1s);
        if (wire_.questions(type_) > before) {
            asked_at.push_back(second);
        }
    }
    EXPECT_EQ(asked_at, (std::vector{0, 1, 3, 7, 15, 31, 61, 91}));
}

// A question is answered once, however many there are in it, after a short wait. There used to be
// an answer for each, and a pause for each in the thread that listens.
TEST_F(MdnsScheduleTest, AnswersAQuestionOnce) {
    start(config("node", 8301));
    EXPECT_EQ(said(), 1U);
    for (int i = 0; i < 5; ++i) { // between two of its own questions, at 3 and 7 seconds
        advance(1s);
    }
    const std::size_t before = said();
    wire_.say(question(100));
    settle();
    EXPECT_EQ(said(), before) << "without a wait";
    advance(120ms);
    EXPECT_EQ(said(), before + 1);

    // Asked again and again, it says the same once a second at most.
    for (int i = 0; i < 9; ++i) {
        wire_.say(question());
        settle();
        advance(100ms);
    }
    EXPECT_EQ(said(), before + 1);
    advance(100ms);
    EXPECT_EQ(said(), before + 2);
}

// Every node that asks has all of them answer, so one is enough: the others hear it too.
TEST_F(MdnsScheduleTest, LeavesTheQuestionToOthers) {
    start(config("node", 8302));
    advance(600ms);
    wire_.say(question());
    settle();
    for (int i = 0; i < 29; ++i) {
        advance(1s);
    }
    EXPECT_EQ(wire_.questions(type_), 2U) << "asked though it had just been asked";
    for (int i = 0; i < 9; ++i) { // it does not rely on the other one for ever
        advance(1s);
    }
    EXPECT_EQ(wire_.questions(type_), 3U);

    // One that knows some already and asks for the rest does not bring them all.
    dns::Message knowing = question();
    knowing.answers = announcement("known").answers;
    advance(10s);
    wire_.say(knowing);
    settle();
    advance(20s);
    EXPECT_EQ(wire_.questions(type_), 5U);
}

// Where nobody asks, it makes itself known all the same.
TEST_F(MdnsScheduleTest, AnnouncesItselfUnasked) {
    MdnsConfig quiet = config("node", 8303);
    quiet.ask_every = 3600s;
    start(quiet);
    advance(600ms);
    wire_.say(question()); // and does not ask itself any more, for an hour
    settle();
    advance(1s);
    const std::size_t before = said();
    advance(59s);
    EXPECT_EQ(said(), before);
    advance(1s);
    EXPECT_EQ(said(), before + 1);
}
