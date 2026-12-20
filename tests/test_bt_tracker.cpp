#include <gtest/gtest.h>

#include "librats/bittorrent/tracker.h"
#include "test_bytes.h"
#include "bt_test_torrent.h"
#include "librats/bittorrent/client.h"
#include "librats/bittorrent/torrent_info.h"
#include "librats/crypto/digest.h"
#include "test_sockets.h"
#include "test_status.h"
#include "test_paths.h"

#include <degitx/async/loop_thread.hpp>
#include <degitx/async/thread_pool.hpp>
#include <degitx/core/byte_io.hpp>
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
        : peer_ip_(std::move(peer_ip)), peer_port_(peer_port), thread_([this] { run(); }) {}
    ~FakeUdpTracker() { stop(); }

    void stop() {
        running_ = false;
        if (thread_.joinable()) thread_.join();
    }
    std::uint16_t port() const { return sock_.port(); }
    // BEP 15 event codes: 0=none, 1=completed, 2=started, 3=stopped.
    bool saw_event(std::uint32_t ev) const { return (events_.load() & (1u << ev)) != 0; }

private:
    void run() {
        while (running_) {
            Address sender;
            const Bytes req = sock_.receive(sender, std::chrono::milliseconds(100));
            if (req.size() < 16) continue;
            const std::uint32_t action = degitx::read_be<std::uint32_t>(req.data() + 8);
            const std::uint32_t tid    = degitx::read_be<std::uint32_t>(req.data() + 12);
            if (action == 0) {  // connect
                Bytes resp(16);
                degitx::write_be<std::uint32_t>(resp.data(), 0);
                degitx::write_be<std::uint32_t>(resp.data() + 4, tid);
                degitx::write_be<std::uint64_t>(resp.data() + 8, 0x1122334455667788ull);
                sock_.send(resp, sender);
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
                sock_.send(resp, sender);
            }
        }
    }

    std::string       peer_ip_;
    std::uint16_t     peer_port_;
    librats::test::UdpEnd sock_;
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

// One announce, waited for.
librats::Result<TrackerResponse> ask(const std::string& url, const TrackerRequest& request,
                                     std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
    const auto lookups = degitx::async::ThreadPool::create({.workers = 1}).value();
    const auto loop = degitx::async::EventLoop::create().value();
    Trackers trackers(*loop, *lookups, timeout);
    return degitx::async::sync_wait(*loop, trackers.ask(url, request));
}

TrackerRequest some_request() {
    TrackerRequest req;
    req.info_hash.fill(0xAB);
    req.peer_id.fill('x');
    req.port = 6881;
    return req;
}

// An HTTP server that answers one request with `response` and keeps what was asked.
class OneAnswer {
public:
    explicit OneAnswer(std::string response)
        : thread_([this, response = std::move(response)] {
              auto client = server_.accept();
              if (!client.is_open()) return;
              while (request_.find("\r\n\r\n") == std::string::npos) {
                  const Bytes part = client.receive();
                  if (part.empty()) return;
                  request_.append(part.begin(), part.end());
              }
              client.send(response);
              client.receive(std::chrono::seconds(2));  // until the other end is done
          }) {}
    ~OneAnswer() { if (thread_.joinable()) thread_.join(); }
    std::string url(const std::string& path = "/announce") const {
        return "http://127.0.0.1:" + std::to_string(server_.port()) + path;
    }
    std::string request() { thread_.join(); return request_; }

private:
    librats::test::TcpServer server_;
    std::string request_;
    std::thread thread_;
};

std::string http_ok(const std::string& body) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}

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
    EXPECT_NE(url.find("info_hash=%AB%AB"), std::string::npos);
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
    ASSERT_OK(resp);
    EXPECT_EQ(resp->interval, 1800u);
    EXPECT_EQ(resp->complete, 5u);
    EXPECT_EQ(resp->incomplete, 3u);
    ASSERT_EQ(resp->peers.size(), 1u);
    EXPECT_EQ(resp->peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp->peers[0].port, 81u);
}

TEST(BtTracker, ParseHttpFailure) {
    auto resp = tracker_detail::parse_http_response(
        bytes_of("d14:failure reason22:torrent not registerede"));
    ASSERT_FALSE(resp);
    EXPECT_EQ(resp.error().message(), "torrent not registered");
}

// The dictionary model of "peers": entries without a usable ip or port are skipped, and
// counts out of the 32-bit range are not taken.
TEST(BtTracker, ParseHttpDictPeers) {
    auto resp = tracker_detail::parse_http_response(bytes_of(
        "d8:completei-1e8:intervali99999999999e5:peersl"
        "d2:ip7:1.2.3.44:porti81eed2:ip7:5.6.7.84:porti70000eed4:porti82eed2:ipi1e4:porti83ee"
        "ee"));
    ASSERT_OK(resp);
    EXPECT_EQ(resp->complete, 0u);
    ASSERT_EQ(resp->peers.size(), 1u);
    EXPECT_EQ(resp->peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp->peers[0].port, 81u);
}

TEST(BtTracker, ParseHttpMalformed) {
    auto resp = tracker_detail::parse_http_response(bytes_of("d8:intervali1800e"));
    EXPECT_EQ(resp, Errc::parse_error);
}

TEST(BtTracker, UdpAnnounceLoopback) {
    FakeUdpTracker fake("1.2.3.4", 6881);

    TrackerRequest req;
    req.info_hash.fill(0x11);
    req.peer_id = generate_peer_id();
    req.port = 12345;
    req.left = 500;
    req.event = TrackerEvent::Started;

    auto resp = ask("udp://127.0.0.1:" + std::to_string(fake.port()) + "/announce", req);
    ASSERT_OK(resp);
    EXPECT_EQ(resp->complete, 1u);
    ASSERT_EQ(resp->peers.size(), 1u);
    EXPECT_EQ(resp->peers[0].ip.to_string(), "1.2.3.4");
    EXPECT_EQ(resp->peers[0].port, 6881u);
}

// End-to-end: the leecher is given *only* a tracker URL; it discovers the seeder
// through the tracker and downloads.
TEST(BtTracker, DiscoversSeederViaTrackerAndDownloads) {
    const std::string base = (stdfs::path(::testing::TempDir()) / librats_test::scratch_name("librats_trk")).string();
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
    const TrackerRequest req;  // defaults are fine; we never reach the network
    for (const char* url : {"udp://127.0.0.1:notaport/announce", "udp://127.0.0.1:/announce",
                            "http://127.0.0.1:99999/announce", "http://127.0.0.1:0x50/announce",
                            "udp://", "http://", "wss://127.0.0.1/announce", ""})
        EXPECT_FALSE(ask(url, req)) << url;
}

// The two datagrams of BEP 15, byte for byte: FakeUdpTracker above reads them with the same
// functions that wrote them.
TEST(BtTracker, UdpRequestsAreTheBytesOfBep15) {
    using librats::test::hex;
    using librats::test::operator+;
    librats::test::UdpEnd server;
    Bytes connect, announce;
    std::thread tracker([&] {
        Address from;
        connect = server.receive(from, std::chrono::seconds(10));
        const Bytes tid = librats::test::slice(connect, 12, 4);
        server.send(hex("00000000") + tid + hex("0102030405060708"), from);
        announce = server.receive(from, std::chrono::seconds(10));
        server.send(hex("00000001") + librats::test::slice(announce, 12, 4) +
                        hex("00000708 00000002 00000003 01020304 1ae1"), from);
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
    const auto resp = ask("udp://127.0.0.1:" + std::to_string(server.port()) + "/announce", req);
    tracker.join();

    ASSERT_EQ(connect.size(), 16u);
    EXPECT_EQ(librats::test::slice(connect, 0, 12), hex("0000041727101980 00000000"));
    ASSERT_EQ(announce.size(), 98u);
    EXPECT_EQ(librats::test::slice(announce, 0, 12), hex("0102030405060708 00000001"));
    EXPECT_EQ(librats::test::slice(announce, 16, 72),
              Bytes(20, 0xAB) + Bytes(20, 0xCD) +
                  hex("0102030405060708 1112131415161718 2122232425262728 00000002 00000000"));
    EXPECT_EQ(librats::test::slice(announce, 92, 6), hex("00000032 1ae1"));

    ASSERT_OK(resp);
    EXPECT_EQ(resp->interval, 1800u);
    EXPECT_EQ(resp->incomplete, 2u);
    EXPECT_EQ(resp->complete, 3u);
    ASSERT_EQ(resp->peers.size(), 1u);
    EXPECT_EQ(resp->peers[0].to_string(), "1.2.3.4:6881");
}

// A datagram is lost now and then, and anybody can send one to the socket that waits.
TEST(BtTracker, UdpAsksAgainAndListensToItsTrackerAlone) {
    using librats::test::hex;
    using librats::test::operator+;
    using librats::test::slice;
    librats::test::UdpEnd server, stranger;
    std::thread tracker([&] {
        Address from;
        const Bytes lost = server.receive(from, std::chrono::seconds(10));
        const Bytes again = server.receive(from, std::chrono::seconds(10));
        EXPECT_EQ(again, lost);
        const Bytes tid = slice(again, 12, 4);
        stranger.send(hex("00000003") + tid + librats::test::ascii("go away"), from);
        server.send(hex("00000000 00000000 ffffffffffffffff"), from);  // another transaction's
        server.send(hex("0000"), from);
        server.send(hex("00000000") + tid + hex("0102030405060708"), from);
        const Bytes announce = server.receive(from, std::chrono::seconds(10));
        EXPECT_EQ(slice(announce, 0, 8), hex("0102030405060708"));
        server.send(hex("00000003") + slice(announce, 12, 4) + librats::test::ascii("not here"), from);
    });
    const auto resp = ask("udp://127.0.0.1:" + std::to_string(server.port()), some_request());
    tracker.join();
    ASSERT_FALSE(resp);
    EXPECT_EQ(resp.error().message(), "not here");
}

TEST(BtTracker, GivesUpOnASilentTracker) {
    const librats::test::UdpEnd udp;
    const librats::test::TcpServer http;  // takes the connection and says nothing
    for (const std::string& url : {"udp://127.0.0.1:" + std::to_string(udp.port()),
                                   "http://127.0.0.1:" + std::to_string(http.port()) + "/announce"})
        EXPECT_EQ(ask(url, some_request(), std::chrono::milliseconds(300)), Errc::timed_out) << url;
}

// The threads for names may all be at names that nobody answers for. That is no fault of the other
// trackers: their time begins once their own name is known.
TEST(BtTracker, WaitingForALookupIsNotTheTrackersTime) {
    namespace async = degitx::async;
    constexpr std::chrono::milliseconds kTimeout{500};
    FakeUdpTracker udp("1.2.3.4", 6881);
    OneAnswer http(http_ok(std::string("d8:intervali900e5:peers6:") + std::string{1, 2, 3, 4, 0, 81} + "e"));
    std::string by_name = http.url();
    by_name.replace(by_name.find("127.0.0.1"), 9, "localhost");

    const auto lookups = async::ThreadPool::create({.workers = 1}).value();
    lookups->submit([&] { std::this_thread::sleep_for(3 * kTimeout); });
    const auto loop = async::EventLoop::create().value();
    Trackers trackers(*loop, *lookups, kTimeout);
    const std::string udp_url = "udp://localhost:" + std::to_string(udp.port());
    // Two that share a tracker, as torrents do: one lookup answers both.
    int answers = 0;
    const auto count = [&](const TrackerResponse& response) {
        EXPECT_EQ(response.peers.size(), 1u);
        ++answers;
    };
    trackers.announce({udp_url, by_name}, some_request(), count);
    trackers.announce({udp_url}, some_request(), count);
    bool idle = false;
    trackers.finish(std::chrono::seconds(20), [&] { idle = true; });
    while (!idle) ASSERT_OK(loop->run_once(std::chrono::milliseconds(50)));
    EXPECT_EQ(answers, 3);
}

// A name that is nobody's fails every announce that waits for it, and those alone.
TEST(BtTracker, AnUnknownNameFailsAllWhoAskedForIt) {
    namespace async = degitx::async;
    FakeUdpTracker udp("1.2.3.4", 6881);
    const auto lookups = async::ThreadPool::create({.workers = 2}).value();
    const auto loop = async::EventLoop::create().value();
    Trackers trackers(*loop, *lookups);
    int answers = 0;
    for (int torrent = 0; torrent < 3; ++torrent)
        trackers.announce({"udp://nobody.invalid:1", "http://nobody.invalid/announce",
                           "udp://127.0.0.1:" + std::to_string(udp.port())},
                          some_request(), [&](const TrackerResponse&) { ++answers; });
    bool idle = false;
    trackers.finish(std::chrono::seconds(60), [&] { idle = true; });
    while (!idle) ASSERT_OK(loop->run_once(std::chrono::milliseconds(50)));
    EXPECT_EQ(answers, 3);
}

// The ids are bytes, and go out as they are: escaped once, and not touched on the way.
TEST(BtTracker, AsksOverHttp) {
    OneAnswer server(http_ok(std::string("d8:intervali900e5:peers6:") + std::string{1, 2, 3, 4, 0, 81} + "e"));
    const auto resp = ask(server.url("/announce?key=a%2Fb"), some_request());
    ASSERT_OK(resp);
    EXPECT_EQ(resp->interval, 900u);
    ASSERT_EQ(resp->peers.size(), 1u);
    EXPECT_EQ(resp->peers[0].to_string(), "1.2.3.4:81");
    const std::string request = server.request();
    std::string hash;
    for (int i = 0; i < 20; ++i) hash += "%AB";
    EXPECT_EQ(request.rfind("GET /announce?key=a%2Fb&info_hash=" + hash + "&peer_id=xxxxxxxxxxxxxxxxxxxx&port=6881&", 0),
              0u) << request;
}

TEST(BtTracker, AnHttpErrorIsNoAnswer) {
    OneAnswer server("HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nde");
    EXPECT_EQ(ask(server.url(), some_request()), Errc::protocol_error);
}

TEST(BtTracker, AnAnswerWithoutAnEndIsCutOff) {
    OneAnswer server("HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\nd");
    EXPECT_EQ(ask(server.url(), some_request()), Errc::limit_exceeded);
}

// A peer may be given by name (BEP 3). One that is nobody's costs only itself.
TEST(BtTracker, LooksUpPeersGivenByName) {
    OneAnswer server(http_ok("d5:peersl"
                             "d2:ip9:localhost4:porti81ee"
                             "d2:ip12:nobody.inval4:porti82ee"
                             "d2:ip7:5.6.7.84:porti83eeee"));
    const auto resp = ask(server.url(), some_request());
    ASSERT_OK(resp);
    ASSERT_EQ(resp->peers.size(), 2u);
    EXPECT_EQ(resp->peers[0].to_string(), "5.6.7.8:83");
    EXPECT_TRUE(resp->peers[1].ip.is_loopback());
    EXPECT_EQ(resp->peers[1].port, 81);
}

#if !DEGITX_HAS_TLS
// Not in the clear instead: it would tell everybody on the way what is downloaded.
TEST(BtTracker, RefusesHttpsWithoutTls) {
    librats::test::TcpServer server;
    EXPECT_EQ(ask("https://127.0.0.1:" + std::to_string(server.port()) + "/announce", some_request()),
              Errc::unsupported);
}
#endif

TEST(BtTracker, TheNextAnnounceIsWithinReason) {
    const auto after = [](std::uint32_t interval, std::uint32_t least) {
        TrackerResponse response;
        response.interval = interval;
        response.min_interval = least;
        return response.next_announce().count();
    };
    EXPECT_EQ(after(900, 0), 900);
    EXPECT_EQ(after(900, 1200), 1200);
    EXPECT_EQ(after(0, 0), 1800);
    EXPECT_EQ(after(1, 0), 60);
    EXPECT_EQ(after(4000000000, 0), 3600);
}

// A torrent that is removed still says goodbye, and one whose tracker is silent holds up neither
// its removal nor, for long, the end of the session.
TEST(BtTracker, RemovingATorrentWaitsForNoTracker) {
    const std::string dir = (stdfs::path(::testing::TempDir()) / librats_test::scratch_name("librats_trk_bye")).string();
    FakeUdpTracker heard("1.2.3.4", 6881);
    const librats::test::UdpEnd silent;
    const Bytes info = build_info_and_seed("f.bin", make_data(1000), 16384, dir);
    const auto torrent = TorrentInfo::from_info_dict(info, InfoHash{});
    const std::string hash = torrent->info_hash_hex();

    Client client(Client::Config{0, dir, "-LR0001-"});
    client.start();
    const auto port = [](const auto& end) { return std::to_string(end.port()); };
    ASSERT_NE(client.add_magnet("magnet:?xt=urn:btih:" + hash + "&tr=udp://127.0.0.1:" + port(heard) +
                                "&tr=udp://127.0.0.1:" + port(silent)), nullptr);
    auto start = std::chrono::steady_clock::now();
    const auto took = [&] { return std::chrono::steady_clock::now() - start; };
    client.remove_torrent(torrent->info_hash());
    EXPECT_LT(took(), std::chrono::seconds(1));
    start = std::chrono::steady_clock::now();
    client.stop();
    EXPECT_LT(took(), std::chrono::seconds(4));
    EXPECT_TRUE(heard.saw_event(3)) << "never told that we have left";
    std::error_code ec;
    stdfs::remove_all(dir, ec);
}
