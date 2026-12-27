#include <gtest/gtest.h>

#include "librats/subsystems/server_directory.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <string>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

using What  = ServerDirectory::What;
using Entry = ServerDirectory::Entry;
using Key   = ServerDirectory::Key;

PeerId id(uint8_t first) {
    std::array<uint8_t, PeerId::kSize> raw{};
    raw[0] = first;
    return *PeerId::from_bytes(ByteView(raw.data(), raw.size()));
}
Key key(uint8_t first) { return Key{first}; }
Address at(uint16_t port) { return {IpAddress::v4(192, 0, 2, 1), port}; }

const PeerId kOne = id(101), kTwo = id(102);
const PeerId kAnn = id(1), kBob = id(2);
const Key    kRoom = key(1), kOther = key(2);

size_t count(const ServerDirectory& directory, const Key& k) {
    return directory.count(k, [](const PeerId&) { return true; });
}

} // namespace

TEST(ServerDirectory, APeerAtTwoServersIsOnePeerUntilBothSayItIsGone) {
    ServerDirectory directory(100);
    auto news = directory.hear(kOne, true, true, {{What::Registered, kRoom, kAnn, {at(1)}}});
    ASSERT_EQ(news.size(), 1u);
    EXPECT_EQ(news[0].what, What::Registered);
    EXPECT_EQ(news[0].peer, kAnn);
    EXPECT_TRUE(directory.hear(kTwo, true, true, {{What::Registered, kRoom, kAnn, {at(2), at(1)}}}).empty())
        << "known already";
    EXPECT_EQ(count(directory, kRoom), 1u);
    EXPECT_EQ(directory.size(), 2u);

    const auto known = directory.under(kRoom);
    ASSERT_EQ(known.size(), 1u);
    EXPECT_EQ(known[0].endpoints, (std::vector<Address>{at(1), at(2)})) << "each server's view of it, once";
    EXPECT_EQ(known[0].servers.size(), 2u);

    EXPECT_TRUE(directory.hear(kOne, false, false, {{What::Gone, kRoom, kAnn, {}}}).empty());
    EXPECT_EQ(directory.servers_of(kRoom, kAnn), std::vector<PeerId>{kTwo});
    news = directory.hear(kTwo, false, false, {{What::Gone, kRoom, kAnn, {}}});
    ASSERT_EQ(news.size(), 1u);
    EXPECT_EQ(news[0].what, What::Gone);
    EXPECT_EQ(directory.size(), 0u);
}

TEST(ServerDirectory, AMoveIsNewsAndItsAddressTheNewOne) {
    ServerDirectory directory(100);
    directory.hear(kOne, true, true, {{What::Registered, kRoom, kAnn, {at(1)}}});
    const auto news = directory.hear(kOne, false, false, {{What::Moved, kRoom, kAnn, {at(7)}}});
    ASSERT_EQ(news.size(), 1u);
    EXPECT_EQ(news[0].what, What::Moved);
    EXPECT_EQ(directory.under(kRoom)[0].endpoints, std::vector<Address>{at(7)});
    // Told again as it is: nothing new.
    EXPECT_TRUE(directory.hear(kOne, false, false, {{What::Registered, kRoom, kAnn, {at(7)}}}).empty());
}

// All it has told anew, as its link comes back: who stayed is not gone for a
// moment, and who left while it was away is, once the last is told.
TEST(ServerDirectory, AServerThatTellsAllAnewDropsOnlyWhoIsGone) {
    ServerDirectory directory(100);
    directory.hear(kOne, true, true,
                   {{What::Registered, kRoom, kAnn, {at(1)}}, {What::Registered, kRoom, kBob, {at(2)}}});
    directory.hear(kTwo, true, true, {{What::Registered, kOther, kBob, {at(2)}}});
    directory.lost(kOne, ServerDirectory::Clock::now());
    EXPECT_TRUE(directory.hear(kOne, true, false, {{What::Registered, kRoom, kAnn, {at(1)}}}).empty());
    EXPECT_EQ(count(directory, kRoom), 2u) << "dropped before all was told";
    const auto news = directory.hear(kOne, false, true, {});
    ASSERT_EQ(news.size(), 1u);
    EXPECT_EQ(news[0].what, What::Gone);
    EXPECT_EQ(news[0].peer, kBob);
    EXPECT_EQ(count(directory, kOther), 1u) << "another server's";
    // Heard from again: no longer lost.
    EXPECT_TRUE(directory.expire(ServerDirectory::Clock::now() + 1h).empty());
}

TEST(ServerDirectory, ALostServersRecordsExpireAndAForgottenOnesGoAtOnce) {
    ServerDirectory directory(100);
    directory.hear(kOne, true, true, {{What::Registered, kRoom, kAnn, {at(1)}}});
    directory.hear(kTwo, true, true, {{What::Registered, kRoom, kBob, {at(2)}}});
    const auto now = ServerDirectory::Clock::now();
    directory.lost(kOne, now);
    EXPECT_TRUE(directory.expire(now - 1s).empty());
    EXPECT_EQ(directory.expire(now + 1s).size(), 1u);
    EXPECT_EQ(count(directory, kRoom), 1u);
    EXPECT_EQ(directory.forget(kTwo).size(), 1u);
    EXPECT_EQ(directory.size(), 0u);
}

TEST(ServerDirectory, OneServerIsHeardUpToItsMost) {
    ServerDirectory directory(1);
    directory.hear(kOne, true, true,
                   {{What::Registered, kRoom, kAnn, {at(1)}}, {What::Registered, kRoom, kBob, {at(2)}}});
    EXPECT_EQ(directory.size(), 1u);
    EXPECT_EQ(directory.refused(), 1u);
    directory.hear(kTwo, true, true, {{What::Registered, kRoom, kBob, {at(2)}}});
    EXPECT_EQ(directory.size(), 2u) << "one server's share taken by another's";
    EXPECT_EQ(directory.refused(), 1u);
}

// A key counts once for a peer, however many servers told of it.
TEST(ServerDirectory, PeersAreFoundByHowManyKeysTheyAreUnder) {
    ServerDirectory directory(100);
    directory.hear(kOne, true, true,
                   {{What::Registered, kRoom, kAnn, {at(1)}},
                    {What::Registered, kOther, kAnn, {at(1)}},
                    {What::Registered, kRoom, kBob, {at(2)}}});
    directory.hear(kTwo, true, true, {{What::Registered, kRoom, kBob, {at(2)}}});
    EXPECT_EQ(directory.peers(1).size(), 2u);
    EXPECT_EQ(directory.peers(2), std::vector<PeerId>{kAnn});
    EXPECT_TRUE(directory.peers(3).empty());
}

TEST(ServerDirectory, AFollowerIsToldAllThenEachChangeOnce) {
    ServerDirectory directory(100);
    EXPECT_FALSE(directory.next(kOne, 10)) << "follows nothing";
    directory.follow(kOne, {{kRoom, kAnn}, {kRoom, kBob}, {kOther, kAnn}});
    auto batch = directory.next(kOne, 2);
    ASSERT_TRUE(batch);
    EXPECT_TRUE(batch->first && !batch->last);
    EXPECT_EQ(batch->pairs.size(), 2u);
    batch = directory.next(kOne, 2);
    ASSERT_TRUE(batch);
    EXPECT_TRUE(!batch->first && batch->last);
    EXPECT_FALSE(directory.next(kOne, 2));

    directory.changed(kRoom, kAnn);
    directory.changed(kRoom, kAnn, /*moved=*/true);
    directory.changed(kRoom, kAnn);
    batch = directory.next(kOne, 10);
    ASSERT_TRUE(batch);
    EXPECT_TRUE(!batch->first && !batch->last);
    ASSERT_EQ(batch->pairs.size(), 1u);
    EXPECT_TRUE(batch->pairs[0].second) << "that it moved was forgotten";
    EXPECT_FALSE(directory.next(kOne, 10));

    // With nothing registered, that is what is told.
    directory.follow(kTwo, {});
    batch = directory.next(kTwo, 10);
    ASSERT_TRUE(batch);
    EXPECT_TRUE(batch->first && batch->last && batch->pairs.empty());
    EXPECT_FALSE(directory.next(kTwo, 10));
}
