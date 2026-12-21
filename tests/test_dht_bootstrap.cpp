#include <gtest/gtest.h>
#include "test_status.h"

#include "librats/dht/dht.h"
#include "test_address.h"

using namespace librats;

// DhtClient::bootstrap() takes numeric seeds: the engine matches a reply's source
// address verbatim against the address it queried (anti-spoofing). A client queries
// only the seeds of its own family; with none usable it says so. Names are resolved
// before it, by DhtDiscovery (test_dht_discovery.cpp).

TEST(DhtBootstrap, NotRunningIsRefused) {
    DhtClient client(0, "127.0.0.1", "", AddressFamily::IPv4);
    EXPECT_FALSE(client.bootstrap({make_address("127.0.0.1", 6881)}));
}

TEST(DhtBootstrap, TakesSeedsOfItsFamily) {
    DhtClient client(0, "127.0.0.1", "", AddressFamily::IPv4);
    ASSERT_OK(client.start());
    EXPECT_TRUE(client.bootstrap({make_address("2001:db8::1", 6881), make_address("127.0.0.1", 6881)}));
    client.stop();
}

TEST(DhtBootstrap, NoSeedOfItsFamilyIsRefused) {
    DhtClient client(0, "127.0.0.1", "", AddressFamily::IPv4);
    ASSERT_OK(client.start());
    EXPECT_FALSE(client.bootstrap({make_address("2001:db8::1", 6881)}));
    EXPECT_FALSE(client.bootstrap({make_address("127.0.0.1", 0)})) << "port 0 is no seed";
    EXPECT_FALSE(client.bootstrap({}));
    client.stop();
}
