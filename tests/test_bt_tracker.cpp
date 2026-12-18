#include <gtest/gtest.h>

#include "librats/bittorrent/tracker.h"
#include "test_bytes.h"
#include "bt_test_torrent.h"
#include "librats/bittorrent/client.h"
#include "librats/bittorrent/torrent_info.h"
#include "librats/crypto/digest.h"
#include "librats/core/socket.h"

#include <degitx/core/endian.hpp>

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>
#include <thread>

using namespace librats;
using namespace librats::bittorrent;

namespace {

namespace stdfs = std::filesystem;

// A minimal in-process UDP tracker (BEP 15): answers connect, then announce with
// a single hard-coded peer. Just enough to drive the client offline.
class FakeUdpTracker {
public:
    FakeUdpTracker(std::string peer_ip, std::uint16_t peer_port)
        : peer_ip_(std::move(peer_ip)), peer_port_(peer_port) {
        sock_ = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
        port_ = std::uint16_t(get_bound_port(sock_));
        thread_ = std::thread([this] { run(); });
    }
    ~FakeUdpTracker() { stop(); }

    void stop() {
        running_ = false;
        if (thread_.joinable()) thread_.join();
        if (is_valid_socket(sock_)) { close_socket(sock_); sock_ = RATS_INVALID_SOCKET; }
    }
    std::uint16_t port() const { return port_; }
    // BEP 15 event codes: 0=none, 1=completed, 2=started, 3=stopped.
    bool saw_event(std::uint32_t ev) const { return (events_.load() & (1u << ev)) != 0; }

private:
    void run() {
        while (running_) {
            Address sender;
            Bytes req = receive_udp_data(sock_, 2048, sender, 100);
            if (req.size() < 16) continue;
            const std::uint32_t action = degitx::read_be<std::uint32_t>(req.data() + 8);
            const std::uint32_t tid    = degitx::read_be<std::uint32_t>(req.data() + 12);
            if (action == 0) {  // connect
                Bytes resp(16);
                degitx::write_be<std::uint32_t>(resp.data(), 0);
                degitx::write_be<std::uint32_t>(resp.data() + 4, tid);
                degitx::write_be<std::uint64_t>(resp.data() + 8, 0x1122334455667788ull);
                send_udp_data(sock_, resp, sender.ip.to_string(), sender.port, AddressFamily::IPv4);
            } else if (action == 1) {  // announce
                if (req.size() >= 84) events_.fetch_or(1u << degitx::read_be<std::uint32_t>(req.data() + 80));
                Bytes resp(26);
                degitx::write_be<std::uint32_t>(resp.data(), 1);
                degitx::write_be<std::uint32_t>(resp.data() + 4, tid);
                degitx::write_be<std::uint32_t>(resp.data() + 8, 1800);  // interval
                degitx::write_be<std::uint32_t>(resp.data() + 12, 0);    // leechers
                degitx::write_be<std::uint32_t>(resp.data() + 16, 1);    // seeders
                unsigned a, b, c, d;
                std::sscanf(peer_ip_.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d);
                resp[20] = std::uint8_t(a); resp[21] = std::uint8_t(b);
                resp[22] = std::uint8_t(c); resp[23] = std::uint8_t(d);
                degitx::write_be<std::uint16_t>(resp.data() + 24, peer_port_);
                send_udp_data(sock_, resp, sender.ip.to_string(), sender.port, AddressFamily::IPv4);
            }
        }
    }

    std::string       peer_ip_;
    std::uint16_t     peer_port_;
    socket_t          sock_ = RATS_INVALID_SOCKET;
    std::uint16_t     port_ = 0;
    std::atomic<bool>         running_{true};
    std::atomic<std::uint32_t> events_{0};   ///< bitmask of BEP15 event codes seen
    std::thread       thread_;
};

Bytes make_data(std::size_t n) {
    Bytes d(n);
    std::uint32_t x = 0x7AC4Eu;
    for (std::size_t i = 0; i < n; ++i) { x = x * 1103515245u + 12345u; d[i] = std::uint8_t(x >> 16); }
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

// Returns the raw info-dict bytes for a single-file torrent and writes the file.
Bytes build_info_and_seed(const std::string& name, const Bytes& data, std::uint32_t plen,
                          const std::string& seed_dir) {
    stdfs::create_directories(seed_dir);
    std::ofstream out((stdfs::path(seed_dir) / name).string(), std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), std::streamsize(data.size()));
    out.close();

    return librats::test::single_file_info(name, std::int64_t(data.size()), plen,
                                           piece_hashes_for(data, plen));
}

Bytes make_torrent(const Bytes& info_bytes, const std::string& announce) {
    Bytes out;
    auto put = [&](const std::string& s) { out.insert(out.end(), s.begin(), s.end()); };
    put("d8:announce");
    put(std::to_string(announce.size()) + ":" + announce);
    put("4:info");
    out.insert(out.end(), info_bytes.begin(), info_bytes.end());
    put("e");
    return out;
}

Bytes bytes_of(const std::string& text) { return Bytes(text.begin(), text.end()); }

} // namespace

TEST(BtTracker, BuildHttpAnnounceUrl) {
    TrackerRequest req;
    req.info_hash.fill(0xAB);
    req.peer_id.fill('x');
    req.port = 6881;
    req.left = 1000;
    req.event = TrackerEvent::Started;

    const std::string url = tracker_detail::build_http_announce_url("http://t/announce", req);
    EXPECT_NE(url.find("http://t/announce?"), std::string::npos);
    EXPECT_NE(url.find("info_hash=%ab%ab"), std::string::npos);
    EXPECT_NE(url.find("port=6881"), std::string::npos);
    EXPECT_NE(url.find("left=1000"), std::string::npos);
    EXPECT_NE(url.find("compact=1"), std::string::npos);
    EXPECT_NE(url.find("event=started"), std::string::npos);
}

TEST(BtTracker, ParseHttpResponse) {
    // peers: 1.2.3.4:81
    auto resp = tracker_detail::parse_http_response(
        bytes_of(std::string("d8:completei5e10:incompletei3e8:intervali1800e5:peers6:") +
                 std::string{1, 2, 3, 4, 0, 81} + "e"));
    EXPECT_TRUE(resp.success);
    EXPECT_EQ(resp.interval, 1800u);
    EXPECT_EQ(resp.complete, 5u);
    EXPECT_EQ(resp.incomplete, 3u);
    ASSERT_EQ(resp.peers.size(), 1u);
    EXPECT_EQ(resp.peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp.peers[0].port, 81u);
}

TEST(BtTracker, ParseHttpFailure) {
    auto resp = tracker_detail::parse_http_response(
        bytes_of("d14:failure reason22:torrent not registerede"));
    EXPECT_FALSE(resp.success);
    EXPECT_EQ(resp.failure_reason, "torrent not registered");
}

// The dictionary model of "peers": entries without a usable ip or port are skipped, and
// counts out of the 32-bit range are not taken.
TEST(BtTracker, ParseHttpDictPeers) {
    auto resp = tracker_detail::parse_http_response(bytes_of(
        "d8:completei-1e8:intervali99999999999e5:peersl"
        "d2:ip7:1.2.3.44:porti81eed2:ip7:5.6.7.84:porti70000eed4:porti82eed2:ipi1e4:porti83ee"
        "ee"));
    EXPECT_TRUE(resp.success);
    EXPECT_EQ(resp.complete, 0u);
    ASSERT_EQ(resp.peers.size(), 1u);
    EXPECT_EQ(resp.peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp.peers[0].port, 81u);
}

TEST(BtTracker, ParseHttpMalformed) {
    auto resp = tracker_detail::parse_http_response(bytes_of("d8:intervali1800e"));
    EXPECT_FALSE(resp.success);
    EXPECT_NE(resp.failure_reason.find("offset"), std::string::npos) << resp.failure_reason;
}

TEST(BtTracker, UdpAnnounceLoopback) {
    FakeUdpTracker fake("1.2.3.4", 6881);

    TrackerRequest req;
    req.info_hash.fill(0x11);
    req.peer_id = generate_peer_id();
    req.port = 12345;
    req.left = 500;
    req.event = TrackerEvent::Started;

    auto resp = announce_to_tracker("udp://127.0.0.1:" + std::to_string(fake.port()) + "/announce",
                                    req, 3000);
    ASSERT_TRUE(resp.success) << resp.failure_reason;
    EXPECT_EQ(resp.complete, 1u);
    ASSERT_EQ(resp.peers.size(), 1u);
    EXPECT_EQ(resp.peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp.peers[0].port, 6881u);
}

// End-to-end: the leecher is given *only* a tracker URL; it discovers the seeder
// through the tracker and downloads.
TEST(BtTracker, DiscoversSeederViaTrackerAndDownloads) {
    const std::string base = (stdfs::path(::testing::TempDir()) / "librats_trk").string();
    std::error_code ec;
    stdfs::remove_all(base, ec);
    const std::string seed_dir = (stdfs::path(base) / "seed").string();
    const std::string dl_dir   = (stdfs::path(base) / "down").string();
    stdfs::create_directories(dl_dir, ec);

    Bytes data = make_data(40000);
    Bytes info_bytes = build_info_and_seed("f.bin", data, 16384, seed_dir);

    Client seeder(Client::Config{0, seed_dir, "-LR0001-"});
    Client leecher(Client::Config{0, dl_dir, "-LR0002-"});
    seeder.open();
    leecher.open();

    // The fake tracker points everyone at the seeder.
    FakeUdpTracker fake("127.0.0.1", seeder.listen_port());
    const std::string announce = "udp://127.0.0.1:" + std::to_string(fake.port()) + "/announce";

    Torrent* st = seeder.add_torrent(*TorrentInfo::from_info_dict(info_bytes, InfoHash{}), seed_dir);
    Torrent* lt = leecher.add_torrent(*TorrentInfo::from_bytes(make_torrent(info_bytes, announce)), dl_dir);
    ASSERT_TRUE(st && lt);

    auto pump = [&](const std::function<bool()>& done) {
        for (int i = 0; i < 8000; ++i) {
            if (done()) return true;
            seeder.reactor().run_one(2);
            leecher.reactor().run_one(2);
        }
        return done();
    };

    ASSERT_TRUE(pump([&] { return st->state() == Torrent::State::Seeding; }));
    // No add_peer — the only way to find the seeder is the tracker.
    ASSERT_TRUE(pump([&] { return lt->is_complete(); }))
        << "progress=" << lt->progress() << " peers=" << lt->num_peers();

    std::ifstream f((stdfs::path(dl_dir) / "f.bin").string(), std::ios::binary);
    Bytes got((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    EXPECT_EQ(got, data);

    // The leecher must announce its lifecycle to the tracker (H12): started on
    // start, completed on finishing (async — pump for it), stopped on stop.
    EXPECT_TRUE(fake.saw_event(2));                            // started
    EXPECT_TRUE(pump([&] { return fake.saw_event(1); }));     // completed

    seeder.stop();
    leecher.stop();                                            // sends + drains "stopped"
    EXPECT_TRUE(fake.saw_event(3));                            // stopped
    fake.stop();
    stdfs::remove_all(base, ec);
}

// A tracker URL comes from an untrusted .torrent / magnet `tr=`. A non-numeric
// port must fail the announce gracefully, not throw std::stoi out of the detached
// worker thread (which would std::terminate the whole process). (C2-stoi)
TEST(BtTracker, MalformedPortFailsGracefully) {
    TrackerRequest req;  // defaults are fine; we never reach the network

    EXPECT_NO_THROW({
        EXPECT_FALSE(announce_to_tracker("udp://127.0.0.1:notaport/announce", req, 200).success);
        EXPECT_FALSE(announce_to_tracker("udp://127.0.0.1:/announce", req, 200).success);
        EXPECT_FALSE(announce_to_tracker("http://127.0.0.1:99999/announce", req, 200).success);
        EXPECT_FALSE(announce_to_tracker("http://127.0.0.1:0x50/announce", req, 200).success);
    });
}

// The two datagrams of BEP 15, byte for byte: FakeUdpTracker above reads them with the same
// functions that wrote them.
TEST(BtTracker, UdpRequestsAreTheBytesOfBep15) {
    using librats::test::hex;
    using librats::test::operator+;
    const socket_t server = create_udp_socket(0, "127.0.0.1", AddressFamily::IPv4);
    ASSERT_TRUE(is_valid_socket(server));
    Bytes connect, announce;
    std::thread tracker([&] {
        Address from;
        connect = receive_udp_data(server, 2048, from, 10000);
        const Bytes tid = librats::test::slice(connect, 12, 4);
        send_udp_data(server, hex("00000000") + tid + hex("0102030405060708"), from.ip.to_string(),
                      from.port, AddressFamily::IPv4);
        announce = receive_udp_data(server, 2048, from, 10000);
        send_udp_data(server, hex("00000001") + librats::test::slice(announce, 12, 4) +
                                  hex("00000708 00000002 00000003 01020304 1ae1"),
                      from.ip.to_string(), from.port, AddressFamily::IPv4);
    });
    TrackerRequest req;
    req.info_hash.fill(0xAB);
    req.peer_id.fill(0xCD);
    req.downloaded = 0x0102030405060708;
    req.left       = 0x1112131415161718;
    req.uploaded   = 0x2122232425262728;
    req.numwant    = 50;
    req.port       = 0x1AE1;
    req.event      = TrackerEvent::Started;
    const TrackerResponse resp = announce_to_tracker(
        "udp://127.0.0.1:" + std::to_string(get_bound_port(server)) + "/announce", req, 10000);
    tracker.join();
    close_socket(server);

    ASSERT_EQ(connect.size(), 16u);
    EXPECT_EQ(librats::test::slice(connect, 0, 12), hex("0000041727101980 00000000"));
    ASSERT_EQ(announce.size(), 98u);
    EXPECT_EQ(librats::test::slice(announce, 0, 12), hex("0102030405060708 00000001"));
    EXPECT_EQ(librats::test::slice(announce, 16, 72),
              Bytes(20, 0xAB) + Bytes(20, 0xCD) +
                  hex("0102030405060708 1112131415161718 2122232425262728 00000002 00000000"));
    EXPECT_EQ(librats::test::slice(announce, 92, 6), hex("00000032 1ae1"));

    ASSERT_TRUE(resp.success) << resp.failure_reason;
    EXPECT_EQ(resp.interval, 1800u);
    EXPECT_EQ(resp.incomplete, 2u);
    EXPECT_EQ(resp.complete, 3u);
    ASSERT_EQ(resp.peers.size(), 1u);
    EXPECT_EQ(resp.peers[0].to_string(), "1.2.3.4:6881");
}
