// The addresses of this host and those behind a name (core/network.h).

#include "librats/core/network.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

#include "test_status.h"

namespace {

using namespace librats;

TEST(Network, LocalAddressesIncludeLoopbackAndPutIpv4First) {
    const std::vector<IpAddress> addresses = local_addresses();
    EXPECT_NE(std::ranges::find(addresses, IpAddress::loopback(IpFamily::v4)), addresses.end());
    EXPECT_TRUE(std::ranges::is_partitioned(addresses, &IpAddress::is_v4));
    for (const IpAddress& address : addresses) {
        EXPECT_FALSE(address.is_unspecified() || address.is_multicast()) << address.to_string();
    }
}

// Where the host has both, the order of the families decides.
TEST(Network, ResolvesInTheOrderOfTheFamilies) {
    const auto v4 = resolve_host("localhost", {IpFamily::v4});
    ASSERT_OK(v4);
    EXPECT_TRUE(v4->is_v4() && v4->is_loopback()) << v4->to_string();

    const auto preferring_v4 = resolve_host("localhost", {IpFamily::v4, IpFamily::v6});
    ASSERT_OK(preferring_v4);
    EXPECT_TRUE(preferring_v4->is_v4());

    const auto preferring_v6 = resolve_host("localhost", {IpFamily::v6, IpFamily::v4});
    ASSERT_OK(preferring_v6); // IPv4 where the system has no IPv6
    EXPECT_TRUE(preferring_v6->is_loopback());
}

TEST(Network, NumericAddressesAreTakenAsTheyAre) {
    EXPECT_EQ(resolve_host("192.168.1.1", {IpFamily::v4, IpFamily::v6}),
              IpAddress::v4(192, 168, 1, 1));
    EXPECT_EQ(resolve_host("192.168.1.1", {IpFamily::v6, IpFamily::v4}),
              IpAddress::v4(192, 168, 1, 1));
    EXPECT_EQ(resolve_host("2001:db8::1", {IpFamily::v4, IpFamily::v6}),
              IpAddress::parse("2001:db8::1").value());
    // The other family, and nothing but it: not the mapped form some resolvers make up.
    EXPECT_EQ(resolve_host("127.0.0.1", {IpFamily::v6}), Errc::not_found);
    EXPECT_EQ(resolve_host("::1", {IpFamily::v4}), Errc::not_found);
}

TEST(Network, NamesThatLeadNowhereAreErrors) {
    const auto missing = resolve_host("no-such-host.invalid", {IpFamily::v4, IpFamily::v6});
    ASSERT_FALSE(missing);
    EXPECT_NE(missing.error().message().find("no-such-host.invalid"), std::string::npos)
        << missing.error().message();
    EXPECT_EQ(resolve_host("", {IpFamily::v4}), Errc::invalid_argument);
}

} // namespace
