// MdnsClient on the network: these tests multicast on the local link. What the messages hold is
// tested without a network in test_dns_message.cpp.

#include "librats/core/network.h"
#include "librats/core/socket.h"
#include "librats/mdns/mdns.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <class Predicate>
bool wait_for(Predicate predicate, std::chrono::milliseconds timeout = 5s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!predicate()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(5ms);
    }
    return true;
}

// What a client reported. Declared before the client, whose receiver calls into it until it stops.
class Heard {
public:
    void listen_to(MdnsClient& client) {
        client.set_service_callback([this](const MdnsService& service, bool) {
            const std::lock_guard lock(mutex_);
            services_.push_back(service);
        });
    }

    std::size_t count(const std::string& name) {
        const std::lock_guard lock(mutex_);
        return static_cast<std::size_t>(std::ranges::count_if(
            services_, [&](const MdnsService& s) { return s.service_name.starts_with(name); }));
    }
    MdnsService last(const std::string& name) {
        const std::lock_guard lock(mutex_);
        MdnsService found;
        for (const MdnsService& service : services_) {
            if (service.service_name.starts_with(name)) {
                found = service;
            }
        }
        return found;
    }

private:
    std::mutex mutex_;
    std::vector<MdnsService> services_;
};

class MdnsTest : public ::testing::Test {
protected:
    // Unique, so that another run on the network cannot stand in for this one.
    const std::string tag_ =
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 1000000007);
    const std::string type_ = "_t" + tag_ + "._tcp.local";
};

} // namespace

TEST_F(MdnsTest, RunsAnnouncesAndStops) {
    MdnsClient client;
    EXPECT_EQ(client.announce_service("node", 8080), Errc::invalid_state);
    EXPECT_EQ(client.start_discovery(), Errc::invalid_state);
    EXPECT_EQ(client.query_services(), Errc::invalid_state);

    ASSERT_OK(client.start());
    EXPECT_TRUE(client.is_running());
    EXPECT_EQ(client.announce_service("node", 0), Errc::invalid_argument);
    EXPECT_EQ(client.announce_service("node", 8080, {{"k", std::string(300, 'v')}}),
              Errc::invalid_argument);
    EXPECT_FALSE(client.is_announcing());
    ASSERT_OK(client.announce_service("node", 8080));
    EXPECT_TRUE(client.is_announcing());
    ASSERT_OK(client.start_discovery());
    EXPECT_TRUE(client.is_discovering());

    client.stop_announcing();
    EXPECT_FALSE(client.is_announcing());
    ASSERT_OK(client.announce_service("node", 8080)); // and again
    client.stop();
    EXPECT_FALSE(client.is_running() || client.is_announcing() || client.is_discovering());
    ASSERT_OK(client.start());
    client.stop();
}

// Two nodes on one host meet like any other two: they send from the same address, so nothing may
// be filtered by it, and multicast has to loop back. Each one also hears its own announcement
// and must not report it.
TEST_F(MdnsTest, TwoClientsOnOneHostFindEachOther) {
    // One name begins with the other: that does not make them one node.
    const std::string name_a = "same-host-" + tag_;
    const std::string name_b = name_a + "-b";
    Heard by_a;
    Heard by_b;
    MdnsClient a;
    MdnsClient b;
    by_a.listen_to(a);
    by_b.listen_to(b);
    for (MdnsClient* client : {&a, &b}) {
        client->set_service_type(type_);
        ASSERT_OK(client->start());
        ASSERT_OK(client->start_discovery());
    }
    ASSERT_OK(a.announce_service(name_a, 8201, {{"version", "2.1"}, {"flag", ""}}));
    ASSERT_OK(b.announce_service(name_b, 8202));

    EXPECT_TRUE(wait_for([&] { return by_a.count(name_b) > 0; })) << "a never saw b";
    EXPECT_TRUE(wait_for([&] { return by_b.count(name_a + ".") > 0; })) << "b never saw a";
    EXPECT_EQ(by_a.count(name_a + "."), 0U) << "a reported its own announcement";
    EXPECT_EQ(by_b.count(name_b + "."), 0U) << "b reported its own announcement";

    const MdnsService found = by_b.last(name_a + ".");
    EXPECT_EQ(found.address.port, 8201);
    EXPECT_FALSE(found.address.ip.is_unspecified());
    EXPECT_EQ(found.txt_records,
              (std::map<std::string, std::string>{{"version", "2.1"}, {"flag", ""}}));
    EXPECT_EQ(b.get_discovered_services().size(), 1U);
}

// A name is cut to what DNS can carry, for the packet and for recognizing it alike.
TEST_F(MdnsTest, KnowsItselfByALongName) {
    const std::string name = std::string(80, 'x') + tag_;
    Heard by_self;
    Heard by_other;
    MdnsClient self;
    MdnsClient other;
    by_self.listen_to(self);
    by_other.listen_to(other);
    for (MdnsClient* client : {&self, &other}) {
        client->set_service_type(type_);
        ASSERT_OK(client->start());
    }
    ASSERT_OK(self.announce_service(name, 8203));
    EXPECT_TRUE(wait_for([&] { return by_other.count(std::string(63, 'x') + ".") > 0; }));
    self.stop(); // after it has read what the other one heard
    EXPECT_EQ(by_self.count("x"), 0U);
}

// A query gets one answer however many questions it has. There used to be one for each, sent
// from the receiver's thread with a pause in front: a packet of 600 questions made a node
// multicast for most of a minute, deaf to everything else.
TEST_F(MdnsTest, AnswersAQueryOnce) {
    const std::string name = "answers-" + tag_;
    Heard heard;
    MdnsClient node;
    MdnsClient listener;
    heard.listen_to(listener);
    for (MdnsClient* client : {&node, &listener}) {
        client->set_service_type(type_);
        ASSERT_OK(client->start());
    }
    ASSERT_OK(node.announce_service(name, 8204));
    ASSERT_TRUE(wait_for([&] { return heard.count(name) == 1; })) << "never announced";

    dns::Message query;
    query.questions.assign(100, {.name = type_, .type = dns::RecordType::Ptr});
    const Bytes packet = dns::encode(query).value();
    const socket_t sender = create_udp_socket(0, "", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(sender));
    for (const IpAddress& ip : local_addresses()) { // out of the interface the clients are on
        if (ip.is_v4() && !ip.is_loopback() && !ip.is_link_local()) {
            in_addr out{};
            std::memcpy(&out, ip.bytes().data(), sizeof(out));
            setsockopt(sender, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char*>(&out),
                       sizeof(out));
            break;
        }
    }
    const int ttl = 0; // this host only
    setsockopt(sender, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&ttl),
               sizeof(ttl));
    send_udp_data(sender, packet, Address{IpAddress::v4(224, 0, 0, 251), 5353},
                  AddressFamily::IPv4);
    close_socket(sender);

    EXPECT_TRUE(wait_for([&] { return heard.count(name) == 2; })) << "no answer";
    std::this_thread::sleep_for(500ms); // several pauses long
    EXPECT_EQ(heard.count(name), 2U);
}

// Nothing in a client polls, so stop() is as quick as waking its threads. With the waits of 100
// ms to 1 s there used to be, ten stops under 50 ms each would be next to impossible. Measured
// here, it is about 1 ms.
TEST_F(MdnsTest, StopDoesNotWaitOutAPollInterval) {
    double worst_ms = 0.0;
    for (int i = 0; i < 10; ++i) {
        MdnsClient client;
        client.set_service_type(type_);
        ASSERT_OK(client.start()) << "cycle " << i;
        ASSERT_OK(client.announce_service("stop-" + tag_, 8205));
        ASSERT_OK(client.start_discovery());
        std::this_thread::sleep_for(20ms); // until the threads wait; before that it proves nothing

        const auto before = std::chrono::steady_clock::now();
        client.stop();
        const std::chrono::duration<double, std::milli> took =
            std::chrono::steady_clock::now() - before;
        worst_ms = (std::max)(worst_ms, took.count());
    }
    EXPECT_LT(worst_ms, 50.0);
}
