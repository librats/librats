#include "test_address.h"

#include "librats/core/address.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <string_view>

// What librats adds to libdegitx's IpAddress and Address (whose own parsing, printing, order
// and hashing are tested there): host addresses, what counts as dialable, and the
// socket addresses on the way to and from the OS.

namespace {

using namespace librats;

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

} // namespace
