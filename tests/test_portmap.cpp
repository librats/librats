/**
 * @file test_portmap.cpp
 * @brief Unit tests for automatic port forwarding (UPnP IGD + NAT-PMP)
 *
 * These tests exercise the public surface and lifecycle of the port mapping
 * backends. They do not assume a UPnP/NAT-PMP capable router is present on the
 * test network: discovery is allowed to fail, and the focus is that the workers
 * start, can be torn down promptly, and never crash or hang.
 */

#include <gtest/gtest.h>
#include "librats/nat/port_mapping.h"
#include "librats/nat/upnp.h"
#include "librats/nat/natpmp.h"
#include "librats/core/socket.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

using namespace librats;

class PortMapTest : public ::testing::Test {
protected:
    void SetUp() override { ASSERT_TRUE(init_socket_library()); }
    void TearDown() override { cleanup_socket_library(); }
};

// ----------------------------------------------------------------------------
// Shared vocabulary types
// ----------------------------------------------------------------------------

TEST_F(PortMapTest, ProtocolAndTransportStrings) {
    EXPECT_STREQ("TCP", to_string(PortMapProtocol::TCP));
    EXPECT_STREQ("UDP", to_string(PortMapProtocol::UDP));
    EXPECT_STREQ("UPnP", to_string(PortMapTransport::UPnP));
    EXPECT_STREQ("NAT-PMP", to_string(PortMapTransport::NatPMP));
}

TEST_F(PortMapTest, DefaultConfig) {
    PortMappingConfig cfg;
    EXPECT_TRUE(cfg.enabled);
    EXPECT_TRUE(cfg.enable_upnp);
    EXPECT_TRUE(cfg.enable_natpmp);
    EXPECT_EQ(3600u, cfg.lease_duration_seconds);
}

// ----------------------------------------------------------------------------
// Gateway detection
// ----------------------------------------------------------------------------

TEST_F(PortMapTest, LikelyGatewayIsTheFirstHostOfTheNetwork) {
    const auto guess = [](const char* ip, uint8_t prefix) {
        const auto gateway = likely_gateway({.ip = IpAddress::parse(ip).value(), .prefix_length = prefix});
        return gateway ? gateway->to_string() : "none";
    };
    EXPECT_EQ(guess("192.168.1.57", 24), "192.168.1.1");
    EXPECT_EQ(guess("192.168.5.57", 16), "192.168.0.1");
    EXPECT_EQ(guess("10.20.30.200", 26), "10.20.30.193");
    EXPECT_EQ(guess("172.20.10.4", 28), "172.20.10.1");
    EXPECT_EQ(guess("10.0.0.2", 30), "10.0.0.1");

    EXPECT_EQ(guess("192.168.1.1", 24), "none");  // this host is it
    EXPECT_EQ(guess("10.0.0.2", 31), "none");     // point-to-point
    EXPECT_EQ(guess("100.64.0.7", 32), "none");
    EXPECT_EQ(guess("10.0.0.2", 0), "none");      // unknown
    EXPECT_EQ(guess("127.0.0.1", 8), "none");
    EXPECT_EQ(guess("169.254.3.4", 16), "none");
    EXPECT_EQ(guess("fd00::2", 64), "none");
}

// ----------------------------------------------------------------------------
// NAT-PMP lifecycle
// ----------------------------------------------------------------------------

TEST_F(PortMapTest, NatPmpStartStopIsClean) {
    NatPmpClient client;
    client.set_gateway("192.0.2.1"); // TEST-NET-1: guaranteed not to answer
    client.add_mapping(PortMapProtocol::TCP, 51413);

    EXPECT_TRUE(client.start());
    EXPECT_FALSE(client.start()); // already running

    auto t0 = std::chrono::steady_clock::now();
    client.stop();
    auto elapsed = std::chrono::steady_clock::now() - t0;

    // stop() must be responsive even while discovery is in flight.
    EXPECT_LT(std::chrono::duration_cast<std::chrono::seconds>(elapsed).count(), 10);
    EXPECT_FALSE(client.is_running());
}

TEST_F(PortMapTest, NatPmpDuplicateMappingsIgnored) {
    NatPmpClient client;
    client.add_mapping(PortMapProtocol::TCP, 6881);
    client.add_mapping(PortMapProtocol::TCP, 6881); // duplicate, ignored
    // No external IP known before discovery succeeds.
    EXPECT_TRUE(client.external_ip().empty());
}

// ----------------------------------------------------------------------------
// UPnP lifecycle
// ----------------------------------------------------------------------------

TEST_F(PortMapTest, UpnpStartStopIsClean) {
    UpnpClient client;
    std::atomic<bool> callback_seen{false};
    client.set_callback([&](const PortMapResult& r) {
        EXPECT_EQ(PortMapTransport::UPnP, r.transport);
        callback_seen.store(true);
    });
    client.add_mapping(PortMapProtocol::TCP, 51413);

    EXPECT_TRUE(client.start());
    EXPECT_FALSE(client.start());

    auto t0 = std::chrono::steady_clock::now();
    client.stop();
    auto elapsed = std::chrono::steady_clock::now() - t0;

    // SSDP discovery uses bounded waits; teardown must still return quickly.
    EXPECT_LT(std::chrono::duration_cast<std::chrono::seconds>(elapsed).count(), 10);
    EXPECT_FALSE(client.is_running());
}

TEST_F(PortMapTest, DestructorStopsRunningWorker) {
    // Leaving scope with a running worker must not leak or hang.
    {
        NatPmpClient natpmp;
        natpmp.add_mapping(PortMapProtocol::UDP, 12345);
        natpmp.start();
    }
    {
        UpnpClient upnp;
        upnp.add_mapping(PortMapProtocol::TCP, 12345);
        upnp.start();
    }
    SUCCEED();
}

// ----------------------------------------------------------------------------
// UPnP XML / URL parsing (the most bug-prone part of the SSDP+SOAP plumbing)
// ----------------------------------------------------------------------------

TEST_F(PortMapTest, ExtractXmlTagBasic) {
    using upnp_detail::extract_xml_tag;
    std::string xml = "<root><controlURL>/ctl/IPConn</controlURL></root>";
    EXPECT_EQ("/ctl/IPConn", extract_xml_tag(xml, "controlURL"));
}

TEST_F(PortMapTest, ExtractXmlTagIsCaseInsensitiveAndTrims) {
    using upnp_detail::extract_xml_tag;
    std::string xml = "<Foo>  \n urn:schemas-upnp-org:service:WANIPConnection:1 \t </Foo>";
    EXPECT_EQ("urn:schemas-upnp-org:service:WANIPConnection:1",
              extract_xml_tag(xml, "foo"));
}

TEST_F(PortMapTest, ExtractXmlTagHandlesAttributesAndMissingTag) {
    using upnp_detail::extract_xml_tag;
    // Opening tag carries attributes; extraction must still find the '>' delimiter.
    std::string xml = "<errorCode xmlns=\"x\">718</errorCode>";
    EXPECT_EQ("718", extract_xml_tag(xml, "errorCode"));
    EXPECT_EQ("", extract_xml_tag(xml, "missing"));
}

TEST_F(PortMapTest, ParseHttpUrlVariants) {
    using upnp_detail::parse_http_url;
    std::string host, path;
    uint16_t port = 0;

    ASSERT_TRUE(parse_http_url("http://192.168.1.1:5000/rootDesc.xml", host, port, path));
    EXPECT_EQ("192.168.1.1", host);
    EXPECT_EQ(5000, port);
    EXPECT_EQ("/rootDesc.xml", path);

    ASSERT_TRUE(parse_http_url("http://192.168.0.1/desc", host, port, path));
    EXPECT_EQ("192.168.0.1", host);
    EXPECT_EQ(80, port); // default
    EXPECT_EQ("/desc", path);

    ASSERT_TRUE(parse_http_url("http://10.0.0.1", host, port, path));
    EXPECT_EQ("10.0.0.1", host);
    EXPECT_EQ(80, port);
    EXPECT_EQ("/", path); // default path

    // Wrong scheme / garbage must be rejected.
    EXPECT_FALSE(parse_http_url("https://10.0.0.1/desc", host, port, path));
    EXPECT_FALSE(parse_http_url("ftp://10.0.0.1", host, port, path));
    EXPECT_FALSE(parse_http_url("not a url", host, port, path));
}

TEST_F(PortMapTest, ResolveControlUrlAbsolute) {
    using upnp_detail::resolve_control_url;
    EXPECT_EQ("http://1.2.3.4:80/ctl",
              resolve_control_url("http://1.2.3.4:80/ctl", "", "10.0.0.1", 5000));
}

TEST_F(PortMapTest, ResolveControlUrlRootRelativeAgainstDescriptionHost) {
    using upnp_detail::resolve_control_url;
    // No URLBase -> resolve against the host:port the description came from.
    EXPECT_EQ("http://192.168.1.1:5000/ctl/IPConn",
              resolve_control_url("/ctl/IPConn", "", "192.168.1.1", 5000));
}

TEST_F(PortMapTest, ResolveControlUrlRelativeGetsLeadingSlash) {
    using upnp_detail::resolve_control_url;
    EXPECT_EQ("http://192.168.1.1:5000/ctl",
              resolve_control_url("ctl", "", "192.168.1.1", 5000));
}

TEST_F(PortMapTest, ResolveControlUrlUsesUrlBaseWithoutDoublingSlash) {
    using upnp_detail::resolve_control_url;
    // URLBase has a trailing slash and control URL is rooted: must not produce "//".
    EXPECT_EQ("http://192.168.1.1:1900/ctl/IPConn",
              resolve_control_url("/ctl/IPConn", "http://192.168.1.1:1900/", "192.168.1.1", 5000));
    EXPECT_EQ("http://192.168.1.1:1900/ctl/IPConn",
              resolve_control_url("ctl/IPConn", "http://192.168.1.1:1900", "192.168.1.1", 5000));
}

TEST_F(PortMapTest, ResolveControlUrlEmptyIsEmpty) {
    using upnp_detail::resolve_control_url;
    EXPECT_EQ("", resolve_control_url("", "", "192.168.1.1", 5000));
}

/// A gateway on the loopback that answers NAT-PMP (RFC 6886) and keeps what it was asked.
class FakeGateway {
public:
    FakeGateway() : socket_(create_udp_socket(NATPMP_PORT, "127.0.0.1", AddressFamily::IPv4)) {
        if (ready()) thread_ = std::thread([this] { run(); });
    }
    ~FakeGateway() {
        running_ = false;
        if (thread_.joinable()) thread_.join();
        if (ready()) close_socket(socket_);
    }
    bool ready() const { return is_valid_socket(socket_); }
    std::vector<std::vector<uint8_t>> requests() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return requests_;
    }

private:
    void run() {
        while (running_) {
            Address from;
            const auto request = receive_udp_data(socket_, 64, from, 50);
            if (request.size() < 2) continue;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                requests_.push_back(request);
            }
            // [version][op | 0x80][result:u16][epoch:u32], then the address, or the ports and lease.
            std::vector<uint8_t> reply{0, static_cast<uint8_t>(request[1] | 0x80), 0, 0, 0, 0, 0, 9};
            if (request[1] == 0) reply.insert(reply.end(), {203, 0, 113, 7});
            else                 reply.insert(reply.end(), {request[4], request[5], 0xC3, 0x51, 0, 0, 0x0E, 0x10});
            send_udp_data(socket_, reply, from.ip.to_string(), from.port, AddressFamily::IPv4);
        }
    }

    socket_t                          socket_;
    std::atomic<bool>                 running_{true};
    mutable std::mutex                mutex_;
    std::vector<std::vector<uint8_t>> requests_;
    std::thread                       thread_;
};

TEST_F(PortMapTest, NatPmpSpeaksTheBytesOfTheRfc) {
    FakeGateway gateway;
    if (!gateway.ready()) GTEST_SKIP() << "port " << NATPMP_PORT << " is in use here";
    std::mutex mutex;
    std::optional<PortMapResult> mapped;
    NatPmpClient client;
    client.set_gateway("127.0.0.1");
    client.set_lease_duration(0x00010203);
    client.add_mapping(PortMapProtocol::UDP, 0xC001, 0xC002);
    client.set_callback([&](const PortMapResult& result) {
        std::lock_guard<std::mutex> lock(mutex);
        mapped = result;
    });
    ASSERT_TRUE(client.start());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    const auto done = [&] { std::lock_guard<std::mutex> lock(mutex); return mapped.has_value(); };
    while (!done() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    ASSERT_TRUE(done());
    EXPECT_TRUE(mapped->success) << mapped->error;
    EXPECT_EQ(mapped->external_ip, "203.0.113.7");
    EXPECT_EQ(mapped->internal_port, 0xC001);
    EXPECT_EQ(mapped->external_port, 0xC351) << "the port the gateway gave, not the one asked for";
    client.stop();

    const std::vector<uint8_t> remove{0, 1, 0, 0, 0xC0, 0x01, 0, 0, 0, 0, 0, 0};
    const auto removed = [&] { const auto all = gateway.requests(); return !all.empty() && all.back() == remove; };
    while (!removed() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    EXPECT_TRUE(removed()) << "the mapping was not taken back";
    const auto requests = gateway.requests();
    ASSERT_GE(requests.size(), 3u);
    EXPECT_EQ(requests.front(), (std::vector<uint8_t>{0, 0}));
    EXPECT_NE(std::find(requests.begin(), requests.end(),
                        std::vector<uint8_t>{0, 1, 0, 0, 0xC0, 0x01, 0xC0, 0x02, 0x00, 0x01, 0x02, 0x03}),
              requests.end());
}
