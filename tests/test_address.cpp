#include "test_address.h"

#include "librats/core/address.h"
#include "librats/core/socket.h"
#include "librats/util/network_utils.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string_view>

// What librats adds to libdegitx's IpAddress and Address (whose own parsing, printing, order
// and hashing are tested there): host addresses, what counts as dialable or public, and the
// socket addresses on the way to and from the OS.

namespace {

using namespace librats;

constexpr AddressFamily kEveryFamily[] = {AddressFamily::IPv4, AddressFamily::IPv6,
                                          AddressFamily::DualStack};

TEST(Address, DialableNeedsAnAddressAndAPort) {
    EXPECT_TRUE(is_dialable(make_address("10.0.0.1", 1)));
    EXPECT_TRUE(is_dialable(make_address("::1", 65535)));
    EXPECT_FALSE(is_dialable(Address{}));
    EXPECT_FALSE(is_dialable(make_address("10.0.0.1", 0)));
    EXPECT_FALSE(is_dialable(make_address("0.0.0.0", 6881)));
    EXPECT_FALSE(is_dialable(make_address("::", 6881)));
}

TEST(HostAddress, ParsesNamesAndAddresses) {
    const auto name = HostAddress::parse("router.bittorrent.com:6881");
    ASSERT_TRUE(name);
    EXPECT_EQ(*name, (HostAddress{"router.bittorrent.com", 6881}));
    EXPECT_EQ(name->to_string(), "router.bittorrent.com:6881");

    const auto v6 = HostAddress::parse("[2001:db8::1]:25401");
    ASSERT_TRUE(v6);
    EXPECT_EQ(*v6, (HostAddress{"2001:db8::1", 25401})); // without the brackets
    EXPECT_EQ(v6->to_string(), "[2001:db8::1]:25401");
}

TEST(HostAddress, RejectsMalformed) {
    for (const std::string_view text :
         {"", ":", "host", "host:", "host:0", "host:99999", "host:+1", "host:1x", ":6881",
          "[]:6881", "[::1]", "[::1]:", "2001:db8::1:6881"}) {
        EXPECT_FALSE(HostAddress::parse(text)) << text;
    }
}

// ---- socket addresses ----

TEST(SocketAddress, RoundTripsWithinItsFamily) {
    sockaddr_storage storage;

    const Address v4 = make_address("203.0.113.7", 8080);
    EXPECT_EQ(to_sockaddr(v4, AddressFamily::IPv4, storage), socklen_t{sizeof(sockaddr_in)});
    EXPECT_EQ(storage.ss_family, AF_INET);
    EXPECT_EQ(address_from_sockaddr(storage), v4);

    const Address v6 = make_address("2001:db8::1", 9000);
    EXPECT_EQ(to_sockaddr(v6, AddressFamily::IPv6, storage), socklen_t{sizeof(sockaddr_in6)});
    EXPECT_EQ(storage.ss_family, AF_INET6);
    EXPECT_EQ(address_from_sockaddr(storage), v6);
}

// An IPv6 socket takes IPv6 addresses only, and reports an IPv4 peer the same way: the peer must
// come out equal to what an IPv4 socket would call it.
TEST(SocketAddress, IPv4IsMappedOnAnIPv6SocketAndUnwrappedBack) {
    const Address peer = make_address("198.51.100.9", 6881);
    for (const AddressFamily family : {AddressFamily::IPv6, AddressFamily::DualStack}) {
        sockaddr_storage storage;
        EXPECT_EQ(to_sockaddr(peer, family, storage), socklen_t{sizeof(sockaddr_in6)});
        ASSERT_EQ(storage.ss_family, AF_INET6);

        sockaddr_in6 in6{};
        std::memcpy(&in6, &storage, sizeof(in6));
        in6_addr expected{};
        ASSERT_EQ(inet_pton(AF_INET6, "::ffff:198.51.100.9", &expected), 1);
        EXPECT_EQ(std::memcmp(&in6.sin6_addr, &expected, sizeof(expected)), 0);

        EXPECT_EQ(address_from_sockaddr(storage), peer);
    }
}

// A link-local peer cannot be answered without the interface it was heard on. On any other
// address the zone says nothing and would make one peer look like two.
TEST(SocketAddress, KeepsTheZoneOfALinkLocalAddressOnly) {
    sockaddr_storage storage;
    const Address link_local = make_address("fe80::1%7", 6881);
    to_sockaddr(link_local, AddressFamily::DualStack, storage);
    sockaddr_in6 in6{};
    std::memcpy(&in6, &storage, sizeof(in6));
    EXPECT_EQ(in6.sin6_scope_id, 7u);
    EXPECT_EQ(address_from_sockaddr(storage), link_local);

    to_sockaddr(make_address("2001:db8::1%7", 6881), AddressFamily::DualStack, storage);
    EXPECT_EQ(address_from_sockaddr(storage), make_address("2001:db8::1", 6881));
}

TEST(SocketAddress, OverwritesWhateverTheStorageHeld) {
    for (const AddressFamily family : kEveryFamily) {
        sockaddr_storage dirty;
        std::memset(&dirty, 0xFF, sizeof(dirty));
        sockaddr_storage clean;
        std::memset(&clean, 0, sizeof(clean));
        to_sockaddr(make_address("192.0.2.1", 80), family, dirty);
        to_sockaddr(make_address("192.0.2.1", 80), family, clean);
        EXPECT_EQ(std::memcmp(&dirty, &clean, sizeof(clean)), 0);
    }
}

TEST(SocketAddress, AnotherFamilyIsNoAddress) {
    sockaddr_storage storage{};
    storage.ss_family = AF_UNSPEC;
    EXPECT_FALSE(address_from_sockaddr(storage));
}

// ---- public addresses ----

TEST(PublicAddress, RangesAreCutAtTheirBounds) {
    const auto is_public = [](std::string_view text) {
        return network_utils::is_public_ip(IpAddress::parse(text).value());
    };
    for (const std::string_view text :
         {"1.0.0.1", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.0.0.1",
          "128.0.0.1", "169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0",
          "192.167.255.255", "192.169.0.0", "223.255.255.255", "2606:4700::1111", "fec0::1",
          "::ffff:8.8.8.8"}) {
        EXPECT_TRUE(is_public(text)) << text;
    }
    for (const std::string_view text : {"0.0.0.0",
                                        "0.255.255.255",
                                        "10.0.0.0",
                                        "10.255.255.255",
                                        "100.64.0.0",
                                        "100.127.255.255",
                                        "127.0.0.1",
                                        "169.254.1.1",
                                        "172.16.0.0",
                                        "172.31.255.255",
                                        "192.168.0.0",
                                        "224.0.0.1",
                                        "239.255.255.255",
                                        "240.0.0.1",
                                        "255.255.255.255",
                                        "::",
                                        "::1",
                                        "fc00::1",
                                        "fdff::1",
                                        "fe80::1",
                                        "febf::1",
                                        "ff02::1",
                                        "::ffff:10.0.0.1"}) {
        EXPECT_FALSE(is_public(text)) << text;
    }
}

} // namespace
