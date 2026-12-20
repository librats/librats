#include <gtest/gtest.h>
#include "test_status.h"

#include "librats/subsystems/bittorrent.h"
#include "librats/bittorrent/client.h"
#include "librats/bittorrent/torrent_info.h"
#include "bt_test_torrent.h"
#include "librats/crypto/digest.h"
#include "test_paths.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>
#include <thread>

using namespace librats;
using librats::Bytes;

namespace {
namespace stdfs = std::filesystem;

Bytes make_data(std::size_t n, std::uint32_t seed) {
    Bytes d(n);
    for (std::size_t i = 0; i < n; ++i) { seed = seed * 1103515245u + 12345u; d[i] = std::uint8_t(seed >> 16); }
    return d;
}

std::string piece_hashes_for(const Bytes& data, std::uint32_t plen) {
    std::string pieces;
    for (std::size_t off = 0; off < data.size(); off += plen) {
        const std::size_t len = std::min<std::size_t>(plen, data.size() - off);
        auto h = librats::sha1(std::span{data.data() + off, len});
        pieces.append(reinterpret_cast<const char*>(h.data()), 20);
    }
    return pieces;
}

bittorrent::TorrentInfo build_and_seed(const std::string& name, const Bytes& data,
                                       std::uint32_t plen, const std::string& seed_dir) {
    stdfs::create_directories(seed_dir);
    std::ofstream out((stdfs::path(seed_dir) / name).string(), std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), std::streamsize(data.size()));
    out.close();
    const auto info = librats::test::single_file_info(name, std::int64_t(data.size()), plen,
                                                      piece_hashes_for(data, plen));
    return *bittorrent::TorrentInfo::from_info_dict(info, bittorrent::InfoHash{});
}
} // namespace

// The subsystem runs standalone (no Node attached): start() brings up the client,
// running DHT-less since no DhtService was provided.
TEST(BtSubsystem, LifecycleWithoutNode) {
    Bittorrent::Config cfg;
    cfg.client.listen_port = 0;
    Bittorrent bt(cfg);

    EXPECT_FALSE(bt.is_running());
    ASSERT_OK(bt.start());
    EXPECT_TRUE(bt.is_running());
    ASSERT_NE(bt.client(), nullptr);
    EXPECT_NE(bt.client()->listen_port(), 0);
    EXPECT_FALSE(bt.using_node_dht());   // no DhtService was attached
#ifdef RATS_DHT_SPIDER
    EXPECT_FALSE(bt.is_spider_mode());   // no DHT → spider is a no-op
#endif
    bt.stop();
    EXPECT_FALSE(bt.is_running());
}

// Drive the prepared metadata API: one subsystem seeds a torrent, another fetches
// just its metadata (BEP 9) from that peer through get_torrent_metadata_from_peer.
TEST(BtSubsystem, MetadataFetchFromPeer) {
    const std::string base = (stdfs::path(::testing::TempDir()) / librats_test::scratch_name("librats_bt_sub")).string();
    std::error_code ec;
    stdfs::remove_all(base, ec);
    const std::string seed_dir = (stdfs::path(base) / "seed").string();

    Bytes data = make_data(60000, 99);
    bittorrent::TorrentInfo info = build_and_seed("payload.bin", data, 16384, seed_dir);
    const std::string hex = info.info_hash_hex();

    Bittorrent::Config seed_cfg;
    seed_cfg.client.listen_port   = 0;
    seed_cfg.client.download_path = seed_dir;
    Bittorrent seeder(seed_cfg);
    ASSERT_OK(seeder.start());

    // Register the seed torrent on the client's own reactor thread.
    seeder.client()->reactor().post([&] { seeder.client()->add_torrent(info, seed_dir); });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));  // let it register + listen

    Bittorrent fetcher(Bittorrent::Config{});
    ASSERT_OK(fetcher.start());

    std::promise<std::tuple<bool, std::uint32_t, std::int64_t>> done;
    fetcher.get_torrent_metadata_from_peer(
        hex, "127.0.0.1", seeder.client()->listen_port(),
        [&](const bittorrent::TorrentInfo& md, bool ok, const std::string&) {
            done.set_value({ok, md.num_pieces(), md.total_size()});
        },
        15000);

    auto fut = done.get_future();
    ASSERT_EQ(fut.wait_for(std::chrono::seconds(20)), std::future_status::ready);
    auto [ok, pieces, total] = fut.get();
    EXPECT_TRUE(ok);
    EXPECT_EQ(pieces, info.num_pieces());
    EXPECT_EQ(total, info.total_size());

    fetcher.stop();
    seeder.stop();
    stdfs::remove_all(base, ec);
}

namespace {

// What a metadata callback was told, and how often.
struct Told {
    struct State {
        std::atomic<int> times{0};
        std::promise<std::pair<bool, std::string>> first;
    };
    std::shared_ptr<State> state = std::make_shared<State>();
    std::future<std::pair<bool, std::string>> answer = state->first.get_future();

    Bittorrent::MetadataCallback callback() {
        return [state = state](const bittorrent::TorrentInfo&, bool ok, const std::string& error) {
            if (state->times++ == 0) state->first.set_value({ok, error});
        };
    }
    std::pair<bool, std::string> get(std::chrono::seconds limit = std::chrono::seconds(20)) {
        if (answer.wait_for(limit) != std::future_status::ready) return {false, "never told"};
        return answer.get();
    }
};

struct MetadataRig {
    MetadataRig() {
        std::error_code ec;
        stdfs::remove_all(base, ec);
        info = build_and_seed("payload.bin", make_data(60000, 7), 16384, base + "/seed");
        Bittorrent::Config config;
        config.client.listen_port = 0;
        config.client.download_path = base + "/seed";
        seeder = std::make_unique<Bittorrent>(config);
        EXPECT_OK(seeder->start());
        seeder->client()->add_torrent_for_seeding(info, base + "/seed");
        config.client.download_path = base + "/down";
        fetcher = std::make_unique<Bittorrent>(config);
        EXPECT_OK(fetcher->start());
    }
    ~MetadataRig() {
        fetcher->stop();
        seeder->stop();
        std::error_code ec;
        stdfs::remove_all(base, ec);
    }
    void fetch(Told& told, int timeout_ms = 15000) {
        fetcher->get_torrent_metadata_from_peer(info.info_hash_hex(), "127.0.0.1",
                                                seeder->client()->listen_port(), told.callback(), timeout_ms);
    }

    std::string base = (stdfs::path(::testing::TempDir()) / librats_test::scratch_name("librats_bt_meta_rig")).string();
    bittorrent::TorrentInfo info;
    std::unique_ptr<Bittorrent> seeder, fetcher;
};

} // namespace

// The torrent was there before its metadata was asked for, and stays.
TEST(BtSubsystem, AskingForMetadataKeepsATorrentThatIsThere) {
    MetadataRig rig;
    bittorrent::Client& client = *rig.fetcher->client();
    ASSERT_NE(client.add_magnet("magnet:?xt=urn:btih:" + rig.info.info_hash_hex()), nullptr);
    Told first, second;
    rig.fetch(first);
    EXPECT_EQ(first.get(), std::pair(true, std::string()));
    EXPECT_TRUE(client.torrent_status(rig.info.info_hash()).exists);
    rig.fetch(second);  // known by now
    EXPECT_EQ(second.get(), std::pair(true, std::string()));
    EXPECT_TRUE(client.torrent_status(rig.info.info_hash()).exists);
}

TEST(BtSubsystem, ATorrentFetchedForItsMetadataIsGoneAfterwards) {
    MetadataRig rig;
    Told first, second;
    rig.fetch(first);
    rig.fetch(second);
    EXPECT_TRUE(first.get().first);
    EXPECT_TRUE(second.get().first);
    EXPECT_FALSE(rig.fetcher->client()->torrent_status(rig.info.info_hash()).exists);
    EXPECT_FALSE(stdfs::exists(rig.base + "/down/payload.bin"));
    EXPECT_EQ(first.state->times, 1);
    EXPECT_EQ(second.state->times, 1);
}

// Added while its metadata is fetched, a torrent is there for good, where it was asked to be.
TEST(BtSubsystem, AddingATorrentWhoseMetadataIsFetchedKeepsIt) {
    MetadataRig rig;
    bittorrent::Client& client = *rig.fetcher->client();
    Told told;
    rig.fetcher->get_torrent_metadata(rig.info.info_hash_hex(), told.callback(), 15000);  // of nobody
    bittorrent::Torrent* const torrent = client.add_torrent(rig.info, rig.base + "/kept");
    ASSERT_NE(torrent, nullptr);
    EXPECT_TRUE(told.get().first) << "known with the torrent";
    EXPECT_TRUE(client.torrent_status(rig.info.info_hash()).exists);
    client.reactor().post([&] { torrent->add_peer("127.0.0.1", rig.seeder->client()->listen_port()); });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!client.torrent_status(rig.info.info_hash()).is_complete && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_TRUE(client.torrent_status(rig.info.info_hash()).is_complete);
    EXPECT_TRUE(stdfs::exists(rig.base + "/kept/payload.bin"));
}

TEST(BtSubsystem, EveryMetadataCallbackIsCalledOnce) {
    MetadataRig rig;
    const std::string nobody(40, '1');
    Told late, stopped, bad_hash, bad_peer, removed;
    rig.fetcher->get_torrent_metadata(nobody, late.callback(), 50);
    EXPECT_EQ(late.get(), std::pair(false, std::string("metadata timeout")));
    rig.fetcher->get_torrent_metadata("what", bad_hash.callback());
    EXPECT_EQ(bad_hash.get(), std::pair(false, std::string("invalid info hash")));
    rig.fetcher->get_torrent_metadata_from_peer(nobody, "example.org", 1, bad_peer.callback());
    EXPECT_FALSE(bad_peer.get().first);
    rig.fetcher->get_torrent_metadata(nobody, removed.callback());
    rig.fetcher->client()->remove_torrent(*bittorrent::info_hash_from_hex(nobody));
    EXPECT_EQ(removed.get(), std::pair(false, std::string("the torrent was removed")));
    rig.fetcher->get_torrent_metadata(nobody, stopped.callback());
    rig.fetcher->stop();
    EXPECT_EQ(stopped.get(), std::pair(false, std::string("shutting down")));
    for (const Told* told : {&late, &stopped, &bad_hash, &bad_peer, &removed}) EXPECT_EQ(told->state->times, 1);
    ASSERT_OK(rig.fetcher->start());  // and again
    Told again;
    rig.fetch(again);
    EXPECT_TRUE(again.get().first);
}
