// The two ways of asking a router for a port, NatPmpMapper and UpnpMapper, against a router on the
// loopback. When they are asked is PortMappingService's: test_port_mapping_service.cpp.

#include "librats/nat/natpmp.h"
#include "librats/nat/port_mapping.h"
#include "librats/nat/upnp.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/task.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/thread_pool.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/net/tcp.hpp>
#include <degitx/net/udp.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "test_address.h"
#include "test_fake_router.h"
#include "test_status.h"

using namespace librats;
using namespace std::chrono_literals;

namespace async = degitx::async;
namespace net = degitx::net;
namespace url = degitx::url;

namespace {

using test::FakeRouter;
using Datagram = FakeRouter::Datagram;
using State = PortMapping::State;

class PortMapTest : public ::testing::Test {
protected:
    // Runs `body`, a task, with the router running beside it.
    template <class Body>
    void with_router(Body body) {
        async::sync_wait(*loop_, [](PortMapTest& test, Body& then) -> async::Task<void> {
            async::TaskScope router(*test.loop_);
            test.router_->run(router);
            co_await then();
            router.request_stop();
            co_await router.join();
        }(*this, body));
    }

    std::unique_ptr<async::ThreadPool> pool_ = async::ThreadPool::create({.workers = 1}).value();
    std::unique_ptr<async::EventLoop> loop_ = async::EventLoop::create().value();
    std::unique_ptr<FakeRouter> router_ = std::make_unique<FakeRouter>(*loop_);
};

PortMapping udp_port(std::uint16_t internal, std::uint16_t external) {
    return {.protocol = PortMapProtocol::UDP, .internal_port = internal, .external_port = external};
}

// A device that is asked for its description and then says nothing.
async::Task<void> take_and_hold(net::TcpListener& listener, int& taken) {
    std::vector<net::TcpSocket> held;
    while (auto socket = co_await listener.accept()) {
        held.push_back(*std::move(socket));
        ++taken;
    }
}

} // namespace

TEST_F(PortMapTest, WordsForThem) {
    EXPECT_STREQ("TCP", to_string(PortMapProtocol::TCP));
    EXPECT_STREQ("UDP", to_string(PortMapProtocol::UDP));
    EXPECT_STREQ("UPnP", to_string(PortMapTransport::UPnP));
    EXPECT_STREQ("NAT-PMP", to_string(PortMapTransport::NatPMP));
}

TEST_F(PortMapTest, LikelyGatewayIsTheFirstHostOfTheNetwork) {
    const auto guess = [](const char* ip, std::uint8_t prefix) {
        const auto gateway =
            likely_gateway({.ip = IpAddress::parse(ip).value(), .prefix_length = prefix});
        return gateway ? gateway->to_string() : "none";
    };
    EXPECT_EQ(guess("192.168.1.57", 24), "192.168.1.1");
    EXPECT_EQ(guess("192.168.5.57", 16), "192.168.0.1");
    EXPECT_EQ(guess("10.20.30.200", 26), "10.20.30.193");
    EXPECT_EQ(guess("172.20.10.4", 28), "172.20.10.1");
    EXPECT_EQ(guess("10.0.0.2", 30), "10.0.0.1");

    EXPECT_EQ(guess("192.168.1.1", 24), "none"); // this host is it
    EXPECT_EQ(guess("10.0.0.2", 31), "none");    // point-to-point
    EXPECT_EQ(guess("100.64.0.7", 32), "none");
    EXPECT_EQ(guess("10.0.0.2", 0), "none"); // unknown
    EXPECT_EQ(guess("127.0.0.1", 8), "none");
    EXPECT_EQ(guess("169.254.3.4", 16), "none");
    EXPECT_EQ(guess("fd00::2", 64), "none");
}

// --- NAT-PMP ------------------------------------------------------------------------------------

TEST_F(PortMapTest, NatPmpSpeaksTheBytesOfTheRfc) {
    with_router([&]() -> async::Task<void> {
        NatPmpMapper mapper(router_->natpmp_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        EXPECT_EQ(co_await mapper.external_ip(), IpAddress::v4(8, 8, 4, 4));

        PortMapping mapping = udp_port(0xC001, 0xC002);
        EXPECT_EQ(co_await mapper.open(mapping, std::chrono::seconds{0x00010203}), 3600s);
        EXPECT_EQ(mapping.external_port, 0xC351)
            << "the port the router gave, not the one asked for";
        EXPECT_EQ(mapping.state, State::Open);

        EXPECT_OK(co_await mapper.close(mapping));
        mapping.protocol = PortMapProtocol::TCP;
        EXPECT_OK(co_await mapper.close(mapping));
    });
    EXPECT_EQ(router_->natpmp_requests(),
              (std::vector<Datagram>{
                  {0, 0},
                  {0, 0},
                  {0, 1, 0, 0, 0xC0, 0x01, 0xC0, 0x02, 0x00, 0x01, 0x02, 0x03},
                  {0, 1, 0, 0, 0xC0, 0x01, 0, 0, 0, 0, 0, 0},
                  {0, 2, 0, 0, 0xC0, 0x01, 0, 0, 0, 0, 0, 0},
              }));
}

TEST_F(PortMapTest, NatPmpAsksAgainUntilAnswered) {
    int asked = 0;
    router_->natpmp_reply = [&](const Datagram& request) -> std::optional<Datagram> {
        if (++asked < 3) {
            return std::nullopt; // lost
        }
        return FakeRouter::natpmp_answer(request);
    };
    with_router([&]() -> async::Task<void> {
        NatPmpMapper mapper(router_->natpmp_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
    });
    EXPECT_EQ(asked, 3);
}

TEST_F(PortMapTest, NatPmpSaysWhyItWasRefused) {
    router_->natpmp_reply = [](const Datagram& request) -> std::optional<Datagram> {
        Datagram reply = FakeRouter::natpmp_answer(request);
        if (request[1] != 0) {
            reply.resize(8); // a refusal may be the header alone
            reply[3] = 2;
        }
        return reply;
    };
    with_router([&]() -> async::Task<void> {
        NatPmpMapper mapper(router_->natpmp_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        PortMapping mapping = udp_port(4000, 4000);
        EXPECT_EQ(co_await mapper.open(mapping, 1h), Errc::permission_denied);
        EXPECT_EQ(mapping.state, State::Closed);
        EXPECT_EQ(mapping.external_port, 4000);
    });
}

// What is not the answer to this request is passed over, and the answer behind it is heard: one to
// another mapping, one cut short, and anything at all from somebody else.
TEST_F(PortMapTest, NatPmpTakesTheRoutersAnswerToThisRequestOnly) {
    with_router([&]() -> async::Task<void> {
        auto router = net::UdpSocket::bind(*loop_, make_address("127.0.0.1", 0)).value();
        auto stranger = net::UdpSocket::bind(*loop_, make_address("127.0.0.1", 0)).value();
        const auto answer = [&]() -> async::Task<void> {
            std::array<std::byte, 64> buffer{};
            const auto asked = co_await router.receive_from(buffer);
            const Datagram request{0, 1, 0, 0, 0x0F, 0xA0};
            Datagram reply = FakeRouter::natpmp_answer(request);
            Datagram forged = reply;
            forged[10] = 0x11; // another external port
            Datagram of_another = forged;
            of_another[8] = 0x77;
            const Datagram cut_short(reply.begin(), reply.begin() + 6);
            const auto send = [&](net::UdpSocket& from,
                                  const Datagram& datagram) -> async::Task<void> {
                EXPECT_OK(co_await from.send_to(std::as_bytes(std::span(datagram)), asked->from));
            };
            co_await send(stranger, forged);
            co_await send(router, of_another);
            co_await send(router, cut_short);
            co_await send(router, reply);
        };
        async::TaskScope answering(*loop_);
        NatPmpMapper mapper(router.local_address().value());
        const auto answer_search = [&]() -> async::Task<void> {
            std::array<std::byte, 64> buffer{};
            const auto asked = co_await router.receive_from(buffer);
            const Datagram reply = FakeRouter::natpmp_answer({0, 0});
            EXPECT_OK(co_await router.send_to(std::as_bytes(std::span(reply)), asked->from));
        };
        answering.spawn(answer_search());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        co_await answering.join();
        answering.spawn(answer());
        PortMapping mapping = udp_port(4000, 4000);
        EXPECT_OK(co_await mapper.open(mapping, 1h));
        EXPECT_EQ(mapping.external_port, 0xC351);
        co_await answering.join();
    });
}

TEST_F(PortMapTest, NatPmpEndsAtOnceWhenCancelled) {
    router_->natpmp_reply = [](const Datagram& request) -> std::optional<Datagram> {
        return request[1] == 0 ? std::optional(FakeRouter::natpmp_answer(request)) : std::nullopt;
    };
    with_router([&]() -> async::Task<void> {
        NatPmpMapper mapper(router_->natpmp_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        PortMapping mapping = udp_port(4000, 4000);
        const auto started = std::chrono::steady_clock::now();
        EXPECT_EQ(co_await async::with_timeout(mapper.open(mapping, 1h), 50ms), Errc::timed_out);
        EXPECT_LT(std::chrono::steady_clock::now() - started, 1s);
        EXPECT_EQ(mapping.state, State::Asked) << "the router may have opened it";
    });
}

// --- UPnP: what is read -------------------------------------------------------------------------

TEST_F(PortMapTest, XmlTextOfTheFirstSuchElement) {
    using upnp::xml_text;
    EXPECT_EQ(xml_text("<root><controlURL>/ctl/IPConn</controlURL></root>", "controlURL"),
              "/ctl/IPConn");
    EXPECT_EQ(xml_text("<Foo>  \n urn:x:1 \t </Foo>", "foo"), "urn:x:1");
    EXPECT_EQ(xml_text("<errorCode xmlns=\"x\">718</errorCode>", "errorCode"), "718");
    EXPECT_EQ(xml_text("<serviceList><service>a</service></serviceList>", "service"), "a");
    EXPECT_EQ(xml_text("<a>1</a>", "missing"), "");
    EXPECT_EQ(xml_text("<a>1", "a"), "");
    EXPECT_EQ(xml_text("<a", "a"), "");
    EXPECT_EQ(xml_text("", "a"), "");
}

TEST_F(PortMapTest, ADescriptionIsFetchedFromTheLocalNetworkOnly) {
    const auto found = [](std::string_view location) {
        const auto at = upnp::description_url(std::format(
            "HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: {}\r\nEXT:\r\n\r\n", location));
        return at ? at->str() : "none";
    };
    EXPECT_EQ(found("http://192.168.1.1:5000/rootDesc.xml"),
              "http://192.168.1.1:5000/rootDesc.xml");
    EXPECT_EQ(found(" http://10.0.0.1/ "), "http://10.0.0.1/");
    EXPECT_EQ(found("http://[fe80::1]:80/d"), "http://[fe80::1]:80/d");

    EXPECT_EQ(found("http://8.8.8.8/desc.xml"), "none");     // the Internet's
    EXPECT_EQ(found("http://example.com/desc.xml"), "none"); // anyone's
    EXPECT_EQ(found("http://0.0.0.0/"), "none");
    EXPECT_EQ(found("https://192.168.1.1/desc.xml"), "none");
    EXPECT_EQ(found("not a url"), "none");
    EXPECT_FALSE(upnp::description_url("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n"));
    EXPECT_FALSE(upnp::description_url(""));
}

TEST_F(PortMapTest, WhereARouterIsControlled) {
    const auto control = [](std::string_view given, std::string_view base) {
        const std::string description = std::format(
            "<root>{}<serviceList><service><serviceType>x</serviceType></service><service>"
            "<serviceType>URN:schemas-upnp-org:service:WANPPPConnection:1</serviceType>"
            "<controlURL>{}</controlURL></service></serviceList></root>",
            base.empty() ? "" : std::format("<URLBase>{}</URLBase>", base), given);
        const auto found = upnp::find_wan_service(
            description, url::Url::parse("http://192.168.1.1:5000/desc/root.xml").value());
        return found ? found->control.str() : std::string(degitx::to_string(found.error().code()));
    };
    EXPECT_EQ(control("/ctl/IPConn", ""), "http://192.168.1.1:5000/ctl/IPConn");
    EXPECT_EQ(control("ctl", ""), "http://192.168.1.1:5000/ctl");
    EXPECT_EQ(control("/ctl?a=1", "http://192.168.1.1:1900/"), "http://192.168.1.1:1900/ctl?a=1");
    EXPECT_EQ(control("ctl", "http://192.168.1.1:1900"), "http://192.168.1.1:1900/ctl");
    EXPECT_EQ(control("HTTP://10.0.0.1:80/ctl", ""), "HTTP://10.0.0.1:80/ctl");
    EXPECT_EQ(control("/ctl", "nonsense"), "http://192.168.1.1:5000/ctl");

    EXPECT_EQ(control("http://8.8.8.8/ctl", ""), "permission denied");
    EXPECT_EQ(control("//8.8.8.8/ctl", ""), "permission denied");
    EXPECT_EQ(control("", ""), "not found");
}

// Whatever it is cut to, or has in place of any one byte, it is read without going wrong.
TEST_F(PortMapTest, ADamagedAnswerIsOnlyAnAnswerLess) {
    const url::Url from = url::Url::parse("http://192.168.1.1:5000/").value();
    const std::string description =
        "<root><URLBase>http://192.168.1.1/</URLBase><service a=\"b\"><serviceType>"
        "urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/ctl</controlURL></service></root>";
    const std::string answer = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/d\r\n\r\n";
    const auto read = [&](std::string_view text) {
        const auto service = upnp::find_wan_service(text, from);
        const auto location = upnp::description_url(text);
        return (service ? 1 : 0) + (location ? 1 : 0);
    };
    for (const std::string& whole : {description, answer}) {
        ASSERT_EQ(read(whole), 1);
        for (std::size_t i = 0; i < whole.size(); ++i) {
            // Copies of their own size, so that a read past the end is one past the memory.
            const std::vector<char> cut(whole.begin(),
                                        whole.begin() + static_cast<std::ptrdiff_t>(i));
            EXPECT_LE(read({cut.data(), cut.size()}), 1);
            for (const char damage : {'<', '>', '/', ' ', '\0', '\xFF'}) {
                std::vector<char> changed(whole.begin(), whole.end());
                changed[i] = damage;
                EXPECT_LE(read({changed.data(), changed.size()}), 1);
            }
        }
    }
}

// --- UPnP: what is done -------------------------------------------------------------------------

TEST_F(PortMapTest, UpnpOpensAPortAndGivesItBack) {
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        EXPECT_EQ(co_await mapper.external_ip(), IpAddress::v4(8, 8, 4, 4));
        PortMapping mapping = udp_port(4001, 4001);
        EXPECT_EQ(co_await mapper.open(mapping, 1800s), 1800s);
        EXPECT_EQ(mapping.state, State::Open);
        EXPECT_EQ(router_->table(), (std::map<FakeRouter::Key, FakeRouter::Entry>{
                                        {{"UDP", 4001}, {"127.0.0.1", 4001, 1800}}}));
        EXPECT_OK(co_await mapper.close(mapping));
        EXPECT_TRUE(router_->table().empty());
    });
}

TEST_F(PortMapTest, UpnpTakesAnotherPortThanOneInUse) {
    const FakeRouter::Entry other{"192.168.1.77", 4001, 0};
    router_->set({"UDP", 4001}, other);
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        PortMapping mapping = udp_port(4001, 4001);
        EXPECT_OK(co_await mapper.open(mapping, 1h));
        EXPECT_GE(mapping.external_port, 49152);
        const auto table = router_->table();
        EXPECT_EQ(table.size(), 2U);
        EXPECT_EQ(table.at({"UDP", 4001}), other);
        EXPECT_EQ(table.at({"UDP", mapping.external_port}).port, 4001);
    });
}

TEST_F(PortMapTest, UpnpAsksForGoodWhereARouterKnowsNoLease) {
    router_->permanent_only = true;
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        PortMapping mapping = udp_port(4001, 4001);
        EXPECT_EQ(co_await mapper.open(mapping, 1h), 0s);
        EXPECT_EQ(router_->table().at({"UDP", 4001}).lease, 0U);
        EXPECT_EQ(mapping.external_port, 4001);
    });
}

// Cancelled before the router answered: it may have opened the port or not, and the port may even
// be somebody else's, whom a router would not ask before it closed it.
TEST_F(PortMapTest, UpnpGivesBackWhatItMayHaveGot) {
    router_->slow_action = "AddPortMapping";
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        PortMapping mapping = udp_port(4001, 4001);
        const auto open = [&](PortMapping& which) -> async::Task<void> {
            EXPECT_EQ(co_await async::with_timeout(mapper.open(which, 1h), 300ms), Errc::timed_out);
            EXPECT_EQ(which.state, State::Asked);
        };
        co_await open(mapping);
        EXPECT_EQ(router_->table().size(), 1U);
        EXPECT_OK(co_await mapper.close(mapping));
        EXPECT_TRUE(router_->table().empty());

        router_->set({"UDP", 4002}, {"192.168.1.77", 4002, 0});
        PortMapping others = udp_port(4002, 4002);
        co_await open(others);
        EXPECT_OK(co_await mapper.close(others));
        EXPECT_EQ(router_->table().size(), 1U);
    });
}

// A television that takes the connection and then its time is looked at beside the router, not
// before it.
TEST_F(PortMapTest, ASlowDeviceHoldsUpNobody) {
    with_router([&]() -> async::Task<void> {
        auto television = net::TcpListener::listen(*loop_, make_address("127.0.0.1", 0)).value();
        int taken = 0;
        async::TaskScope watching(*loop_);
        watching.spawn(take_and_hold(television, taken));
        int searches = 0;
        router_->location =
            std::format("http://{}/tv.xml", television.local_address().value().to_string());
        router_->on_search = [&] {
            if (++searches == 2) {
                router_->location.reset(); // the router answers second
            }
        };
        UpnpMapper mapper(router_->search_address());
        const auto started = std::chrono::steady_clock::now();
        EXPECT_OK(co_await mapper.find_router(*pool_));
        EXPECT_LT(std::chrono::steady_clock::now() - started, 1500ms);
        EXPECT_EQ(taken, 1);
        EXPECT_EQ(co_await mapper.external_ip(), IpAddress::v4(8, 8, 4, 4));
        watching.request_stop();
        co_await watching.join();
    });
}

// Small HTTP servers announce more than they send.
TEST_F(PortMapTest, ADescriptionCutShortIsReadAllTheSame) {
    with_router([&]() -> async::Task<void> {
        auto listener = net::TcpListener::listen(*loop_, make_address("127.0.0.1", 0)).value();
        async::TaskScope serving(*loop_);
        serving.spawn([](net::TcpListener& from) -> async::Task<void> {
            auto socket = co_await from.accept();
            std::array<std::byte, 2048> request{};
            EXPECT_OK(co_await socket->read_some(request));
            EXPECT_OK(co_await socket->write_all(std::string_view(
                "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n<root><service>"
                "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>"
                "<controlURL>/c</controlURL></service></root>")));
        }(listener));
        router_->location = std::format("http://{}/", listener.local_address().value().to_string());
        UpnpMapper mapper(router_->search_address());
        EXPECT_OK(co_await mapper.find_router(*pool_));
        co_await serving.join();
    });
}

// No device is a router, or none is there: asked three times, two seconds each, by the clock.
TEST_F(PortMapTest, UpnpGivesUpWithoutARouter) {
    async::ManualClock clock;
    loop_ = async::EventLoop::create({.clock = &clock}).value();
    router_ = std::make_unique<FakeRouter>(*loop_);
    router_->service = "urn:schemas-upnp-org:service:RenderingControl:1";
    int searches = 0;
    router_->on_search = [&] {
        if (++searches % 3 == 0) {
            clock.advance(2s);
        }
    };
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        EXPECT_EQ(co_await mapper.find_router(*pool_), Errc::not_found);
    });
    EXPECT_EQ(searches, 9);
}

TEST_F(PortMapTest, UpnpEndsAtOnceWhenCancelled) {
    router_->location = "";
    with_router([&]() -> async::Task<void> {
        UpnpMapper mapper(router_->search_address());
        const auto started = std::chrono::steady_clock::now();
        EXPECT_EQ(co_await async::with_timeout(mapper.find_router(*pool_), 50ms), Errc::timed_out);
        EXPECT_LT(std::chrono::steady_clock::now() - started, 1s);
    });
}
