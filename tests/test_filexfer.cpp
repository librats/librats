#include <gtest/gtest.h>
#include "test_status.h"
#include "test_paths.h"
#include "test_raw_peer.h"

#include "librats/crypto/digest.h"
#include "librats/node/node.h"
#include "librats/subsystems/file_transfer.h"
#include "test_files.h"

#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 15s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(1ms);
    }
    return pred();
}

NodeConfig listening_config() {
    NodeConfig c; c.bind_address = "127.0.0.1"; c.security = NodeConfig::Security::Noise; c.protocol = librats_test::test_protocol(); return c;
}
NodeConfig dialing_config() { NodeConfig c = listening_config(); c.enable_listen = false; return c; }

std::vector<uint8_t> make_pattern(size_t n) {
    std::vector<uint8_t> v(n);
    for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>((i * 131 + 7) & 0xFF);
    return v;
}

std::vector<uint8_t> read_all(const std::string& path) { return test::read_file(path); }

// Big-endian writers, for hand-building a raw FileChunk payload that no honest
// sender would ever emit.
void put_u16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}
void put_u32(std::vector<uint8_t>& b, uint32_t v) { for (int i = 3; i >= 0; --i) b.push_back((v >> (i * 8)) & 0xFF); }
void put_u64(std::vector<uint8_t>& b, uint64_t v) { for (int i = 7; i >= 0; --i) b.push_back((v >> (i * 8)) & 0xFF); }

void put_name(std::vector<uint8_t>& b, const std::string& name) {
    put_u16(b, static_cast<uint16_t>(name.size()));
    b.insert(b.end(), name.begin(), name.end());
}

// Two connected nodes, each with a FileTransfer subsystem. `send` lives on the
// dialing client, `recv` on the listening server. Nodes stop on destruction.
struct Pair {
    std::unique_ptr<Node> server, client;
    FileTransfer* recv = nullptr;
    FileTransfer* send = nullptr;
};

Pair make_pair() {
    Pair p;
    p.server = std::make_unique<Node>(listening_config());
    p.client = std::make_unique<Node>(dialing_config());
    auto s = std::make_unique<FileTransfer>(".");
    auto c = std::make_unique<FileTransfer>(".");
    p.recv = s.get();
    p.send = c.get();
    p.server->add_subsystem(std::move(s));
    p.client->add_subsystem(std::move(c));
    return p;
}

bool bring_up(Pair& p) {
    if (!p.server->start() || !p.client->start()) return false;
    p.client->connect("127.0.0.1", p.server->listen_port());
    return wait_for([&] { return p.client->peer_count() == 1 && p.server->peer_count() == 1; });
}

} // namespace

// The path-traversal guard is the fix for the CRITICAL directory-manifest
// vulnerability: a peer must not be able to write outside the chosen directory.
TEST(FilexferUnit, IsSafeRelativePath) {
    EXPECT_TRUE(FileTransfer::is_safe_relative_path("a.txt"));
    EXPECT_TRUE(FileTransfer::is_safe_relative_path("sub/dir/file.bin"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path(""));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("/etc/passwd"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("../escape"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("a/../../b"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("..\\..\\x"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("C:\\windows"));
    EXPECT_FALSE(FileTransfer::is_safe_relative_path("a/./b"));
}

// send_file / send_directory on a path that does not exist starts no transfer.
TEST(FilexferTest, SendMissingPathIsNotFound) {
    Pair p = make_pair();
    ASSERT_TRUE(bring_up(p));
    EXPECT_EQ(p.send->send_file(p.server->local_id(), "no_such_file_12345.bin"), Errc::not_found);
    EXPECT_EQ(p.send->send_directory(p.server->local_id(), "no_such_dir_12345"), Errc::not_found);
}

// The sender can cancel an offer that the receiver never accepted; it completes
// unsuccessfully on the sender and no data is ever streamed.
TEST(FilexferTest, SenderCancelBeforeAccept) {
    const std::string src = "ft_precancel_src.bin";
    const auto content = make_pattern(512 * 1024);
    ASSERT_OK(test::write_file(src, content));

    Pair p = make_pair();
    std::atomic<bool> offered{false}, sdone{false}, sok{true};
    std::atomic<uint64_t> offer_id{0};
    // Receiver observes the offer but deliberately never accepts/rejects it.
    p.recv->on_offer([&](const FileTransfer::Offer& o) { offer_id = o.id; offered = true; });
    p.send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });
    ASSERT_TRUE(bring_up(p));

    const auto id_offer = p.send->send_file(p.server->local_id(), src);
    ASSERT_OK(id_offer);
    const uint64_t id = *id_offer;
    ASSERT_TRUE(wait_for([&] { return offered.load(); }));

    EXPECT_OK(p.send->cancel(p.server->local_id(), id));  // cancel from the sender side
    ASSERT_TRUE(wait_for([&] { return sdone.load(); }));
    EXPECT_FALSE(sok.load());

    test::remove(src);
}

// A zero-byte file round-trips: no chunks, just the per-file SHA marker.
TEST(FilexferTest, SendsEmptyFile) {
    const std::string src = "ft_empty_src.bin", dst = "ft_empty_dst.bin";
    ASSERT_OK(test::write_file(src, {}));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false}, sdone{false}, sok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    p.send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load() && sdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_TRUE(sok.load());
    EXPECT_TRUE(test::exists(dst));
    EXPECT_EQ(read_all(dst).size(), 0u);

    test::remove(src);
    test::remove(dst);
}

// A whole directory tree (with a subdirectory) is streamed and recreated under
// the chosen destination, every file intact.
TEST(FilexferTest, SendsDirectoryTree) {
    test::remove("ft_srcdir");
    test::remove("ft_dstdir");
    ASSERT_OK(degitx::sys::create_directories("ft_srcdir/sub"));
    const auto a = make_pattern(100 * 1024 + 7);
    const auto b = make_pattern(64 * 1024);            // exactly one chunk
    const auto c = make_pattern(5);
    ASSERT_OK(test::write_file("ft_srcdir/a.bin", a));
    ASSERT_OK(test::write_file("ft_srcdir/sub/b.bin", b));
    ASSERT_OK(test::write_file("ft_srcdir/sub/c.bin", c));

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_TRUE(o.is_directory);
        EXPECT_EQ(o.files.size(), 3u);
        EXPECT_OK(p.recv->accept(o.from, o.id, "ft_dstdir"));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_directory(p.server->local_id(), "ft_srcdir"));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all("ft_dstdir/a.bin"), a);
    EXPECT_EQ(read_all("ft_dstdir/sub/b.bin"), b);
    EXPECT_EQ(read_all("ft_dstdir/sub/c.bin"), c);

    test::remove("ft_srcdir");
    test::remove("ft_dstdir");
}

// Cancelling mid-transfer (from the receiver, on first progress) fails both
// sides cleanly and leaves no completed destination file.
TEST(FilexferTest, ReceiverCancelMidTransfer) {
    const std::string src = "ft_cancel_src.bin", dst = "ft_cancel_dst.bin";
    const auto content = make_pattern(4 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{true}, sdone{false}, sok{true}, cancelled{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_progress([&](const FileTransfer::Progress& pr) {
        if (pr.direction == FileTransfer::Direction::Receiving && pr.bytes_transferred > 0 &&
            !cancelled.exchange(true)) {
            static_cast<void>(p.recv->cancel(pr.peer, pr.id));
        }
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    p.send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load() && sdone.load(); }));
    EXPECT_FALSE(rok.load());
    EXPECT_FALSE(sok.load());
    EXPECT_NE(read_all(dst), content);  // destination never completed

    test::remove(src);
    test::remove(dst);
}

// Pausing an in-flight transfer halts streaming; resuming finishes it intact.
TEST(FilexferTest, PauseAndResume) {
    const std::string src = "ft_pause_src.bin", dst = "ft_pause_dst.bin";
    const auto content = make_pattern(4 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    const PeerId server_id = p.server->local_id();
    std::atomic<bool> rdone{false}, rok{false}, sdone{false}, sok{false}, paused{false};
    std::atomic<uint64_t> tid{0};

    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    p.send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });
    p.send->on_progress([&](const FileTransfer::Progress& pr) {
        if (pr.direction == FileTransfer::Direction::Sending && pr.bytes_transferred > 0 &&
            !paused.exchange(true)) {
            tid = pr.id;
            EXPECT_OK(p.send->pause(pr.peer, pr.id));
        }
    });
    ASSERT_TRUE(bring_up(p));

    const auto id_offer = p.send->send_file(server_id, src);
    ASSERT_OK(id_offer);
    const uint64_t id = *id_offer;
    ASSERT_TRUE(wait_for([&] { return paused.load(); }));
    std::this_thread::sleep_for(200ms);
    EXPECT_FALSE(sdone.load()) << "transfer completed while paused";

    EXPECT_OK(p.send->resume(server_id, id));
    ASSERT_TRUE(wait_for([&] { return rdone.load() && sdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_TRUE(sok.load());
    EXPECT_EQ(read_all(dst), content);

    test::remove(src);
    test::remove(dst);
}

// Progress snapshots carry timing/throughput: elapsed only advances, percent()
// stays in [0,100] and ends at 100, and the smoothed rate + ETA get populated.
// A brief pause stretches the transfer past one rate-sample window (250 ms) so
// the recent-rate EWMA is exercised deterministically rather than racing a
// sub-250 ms loopback transfer.
TEST(FilexferTest, ProgressReportsRateAndEta) {
    const std::string src = "ft_rate_src.bin", dst = "ft_rate_dst.bin";
    const auto content = make_pattern(4 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    const PeerId server_id = p.server->local_id();
    std::atomic<bool> rdone{false}, rok{false}, sdone{false}, sok{false}, paused{false};

    // Aggregated from the sender's progress snapshots (worker thread → guard m).
    std::mutex m;
    double  max_rate = 0.0, max_avg = 0.0;
    int64_t max_elapsed_ms = 0, last_elapsed_ms = -1;
    bool    saw_eta = false, bad_percent = false, elapsed_regressed = false;

    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    p.send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });
    p.send->on_progress([&](const FileTransfer::Progress& pr) {
        if (pr.direction != FileTransfer::Direction::Sending) return;
        {
            std::lock_guard<std::mutex> lk(m);
            const double pct = pr.percent();
            if (pct < 0.0 || pct > 100.0) bad_percent = true;
            const int64_t e = pr.elapsed.count();
            if (e < last_elapsed_ms) elapsed_regressed = true;
            last_elapsed_ms = e;
            max_elapsed_ms  = (std::max)(max_elapsed_ms, e);
            max_rate = (std::max)(max_rate, pr.transfer_rate_bps);
            max_avg  = (std::max)(max_avg,  pr.average_rate_bps);
            if (pr.estimated_time_remaining.count() > 0) saw_eta = true;
        }
        // Pause once, right after data starts — synchronously here (as in
        // PauseAndResume) so the sender can't race to completion first.
        if (pr.bytes_transferred > 0 && !paused.exchange(true)) static_cast<void>(p.send->pause(pr.peer, pr.id));
    });
    ASSERT_TRUE(bring_up(p));

    const auto id_offer = p.send->send_file(server_id, src);
    ASSERT_OK(id_offer);
    const uint64_t id = *id_offer;
    ASSERT_TRUE(wait_for([&] { return paused.load(); }));
    std::this_thread::sleep_for(350ms);                 // span > one 250 ms sample window
    EXPECT_OK(p.send->resume(server_id, id));

    ASSERT_TRUE(wait_for([&] { return rdone.load() && sdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_TRUE(sok.load());
    EXPECT_EQ(read_all(dst), content);                  // integrity still holds

    std::lock_guard<std::mutex> lk(m);
    EXPECT_FALSE(bad_percent)       << "percent() left [0,100]";
    EXPECT_FALSE(elapsed_regressed) << "elapsed went backwards";
    EXPECT_GT(max_elapsed_ms, 0)    << "elapsed never advanced";
    EXPECT_GT(max_avg,  0.0)        << "average rate never computed";
    EXPECT_GT(max_rate, 0.0)        << "recent rate never sampled";
    EXPECT_TRUE(saw_eta)            << "ETA never populated";

    test::remove(src);
    test::remove(dst);
}

// Several transfers between the same pair run concurrently and all succeed.
TEST(FilexferTest, ConcurrentTransfers) {
    const std::vector<std::pair<std::string, size_t>> specs = {
        {"ft_c0.bin", 300 * 1024}, {"ft_c1.bin", 17}, {"ft_c2.bin", 1024 * 1024 + 9}};
    std::vector<std::vector<uint8_t>> contents;
    for (auto& s : specs) {
        contents.push_back(make_pattern(s.second));
        ASSERT_OK(test::write_file(s.first, contents.back()));
    }

    Pair p = make_pair();
    std::atomic<int> completed{0}, ok_count{0};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, "ftd_" + o.name)); });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) {
        if (ok) ok_count.fetch_add(1);
        completed.fetch_add(1);
    });
    ASSERT_TRUE(bring_up(p));

    for (auto& s : specs) ASSERT_OK(p.send->send_file(p.server->local_id(), s.first));
    ASSERT_TRUE(wait_for([&] { return completed.load() == static_cast<int>(specs.size()); }));
    EXPECT_EQ(ok_count.load(), static_cast<int>(specs.size()));

    for (size_t i = 0; i < specs.size(); ++i)
        EXPECT_EQ(read_all("ftd_" + specs[i].first), contents[i]);

    for (auto& s : specs) { test::remove(s.first); test::remove("ftd_" + s.first); }
}

// Push a multi-MB file end to end (exercising the sliding window + progress
// acks) and verify the bytes arrive intact past the SHA-256 check.
TEST(FilexferTest, SendsFileWithIntegrity) {
    const std::string src = "ft_src.bin";
    const std::string dst = "ft_dst.bin";
    const auto content = make_pattern(2 * 1024 * 1024 + 123);  // ~2MB, not chunk-aligned
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Node server(listening_config());
    Node client(dialing_config());

    auto server_ft = std::make_unique<FileTransfer>(".");
    auto client_ft = std::make_unique<FileTransfer>(".");
    FileTransfer* recv = server_ft.get();
    FileTransfer* send = client_ft.get();
    server.add_subsystem(std::move(server_ft));
    client.add_subsystem(std::move(client_ft));

    std::atomic<bool> recv_done{false}, recv_ok{false};
    std::atomic<bool> send_done{false}, send_ok{false};

    recv->on_offer([&](const FileTransfer::Offer& offer) { EXPECT_OK(recv->accept(offer.from, offer.id, dst)); });
    recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { recv_ok = ok; recv_done = true; });
    send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { send_ok = ok; send_done = true; });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }));

    ASSERT_OK(send->send_file(server.local_id(), src));

    ASSERT_TRUE(wait_for([&] { return recv_done.load() && send_done.load(); }))
        << "transfer did not finish";
    EXPECT_TRUE(recv_ok.load());
    EXPECT_TRUE(send_ok.load());

    EXPECT_EQ(read_all(dst), content);

    client.stop();
    server.stop();
    test::remove(src);
    test::remove(dst);
}

// A rejected offer completes (unsuccessfully) on the sender without writing.
TEST(FilexferTest, RejectedOfferFailsCleanly) {
    const std::string src = "ft_reject_src.bin";
    const auto content = make_pattern(4096);
    ASSERT_OK(test::write_file(src, content));

    Node server(listening_config());
    Node client(dialing_config());

    auto server_ft = std::make_unique<FileTransfer>(".");
    auto client_ft = std::make_unique<FileTransfer>(".");
    FileTransfer* recv = server_ft.get();
    FileTransfer* send = client_ft.get();
    server.add_subsystem(std::move(server_ft));
    client.add_subsystem(std::move(client_ft));

    std::atomic<bool> send_done{false}, send_ok{true};
    recv->on_offer([&](const FileTransfer::Offer& offer) { EXPECT_OK(recv->reject(offer.from, offer.id)); });
    send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { send_ok = ok; send_done = true; });

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; }));

    ASSERT_OK(send->send_file(server.local_id(), src));
    ASSERT_TRUE(wait_for([&] { return send_done.load(); }));
    EXPECT_FALSE(send_ok.load());

    client.stop();
    server.stop();
    test::remove(src);
}

// A manifest file count is the peer's word. Reserving on it directly let a
// ~30-byte OFFER ask for hundreds of GB; the resulting throw unwound out of the
// reactor thread — which has no handler above it — and aborted the process. The
// count must be checked against the bytes actually behind it.
TEST(FilexferTest, HostileManifestCountIsRejected) {
    const std::string src = "ft_hostile_src.bin", dst = "ft_hostile_dst.bin";
    const auto content = make_pattern(128 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<int> offers{0};
    std::atomic<bool> rdone{false}, rok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        offers.fetch_add(1);
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    std::vector<uint8_t> m;
    m.push_back(1);                              // OP_OFFER
    put_u64(m, 9999);                            // id
    m.push_back(1);                              // is_directory
    put_u64(m, 0);                               // total
    put_u16(m, 4);                               // name_len
    m.insert(m.end(), {'e', 'v', 'i', 'l'});
    put_u32(m, 0xFFFFFFFFu);                     // file_count — nothing behind it
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(m));

    // The node must survive and keep serving: a real transfer over the same
    // connection still completes, and the hostile offer never reaches the app.
    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all(dst), content);
    EXPECT_EQ(offers.load(), 1) << "hostile offer must not reach the offer handler";

    test::remove(src);
    test::remove(dst);
}

// Transfer ids are per-sender — every node numbers its first offer 1 — so a temp
// path built from the id alone made two senders' first transfers share one file.
// The second truncated the first, and both SHA checks still passed, because the
// hash covers the network stream rather than the bytes on disk: silent
// corruption, with two ordinary peers and no attack.
TEST(FilexferTest, TempFilesDoNotCollideAcrossSenders) {
    const std::string src_a = "ft_ca_src.bin", src_b = "ft_cb_src.bin";
    const std::string dst_a = "ft_ca_dst.bin", dst_b = "ft_cb_dst.bin";
    const auto content_a = make_pattern(2 * 1024 * 1024);
    auto content_b = make_pattern(2 * 1024 * 1024 + 17);
    for (auto& b : content_b) b = static_cast<uint8_t>(~b);  // distinct from content_a
    ASSERT_OK(test::write_file(src_a, content_a));
    ASSERT_OK(test::write_file(src_b, content_b));
    test::remove(dst_a);
    test::remove(dst_b);

    // One receiver, two independent senders.
    auto server = std::make_unique<Node>(listening_config());
    auto ca = std::make_unique<Node>(dialing_config());
    auto cb = std::make_unique<Node>(dialing_config());
    auto s = std::make_unique<FileTransfer>(".");
    auto fa = std::make_unique<FileTransfer>(".");
    auto fb = std::make_unique<FileTransfer>(".");
    FileTransfer* recv = s.get();
    FileTransfer* send_a = fa.get();
    FileTransfer* send_b = fb.get();
    server->add_subsystem(std::move(s));
    ca->add_subsystem(std::move(fa));
    cb->add_subsystem(std::move(fb));

    std::atomic<int> completed{0}, ok_count{0};
    recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(recv->accept(o.from, o.id, o.name == src_a ? dst_a : dst_b));
    });
    recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) {
        if (ok) ok_count.fetch_add(1);
        completed.fetch_add(1);
    });

    ASSERT_OK(server->start());
    ASSERT_OK(ca->start());
    ASSERT_OK(cb->start());
    ca->connect("127.0.0.1", server->listen_port());
    cb->connect("127.0.0.1", server->listen_port());
    ASSERT_TRUE(wait_for([&] { return server->peer_count() == 2; }));

    const auto id_a_offer = send_a->send_file(server->local_id(), src_a);
    ASSERT_OK(id_a_offer);
    const uint64_t id_a = *id_a_offer;
    const auto id_b_offer = send_b->send_file(server->local_id(), src_b);
    ASSERT_OK(id_b_offer);
    const uint64_t id_b = *id_b_offer;
    ASSERT_NE(id_a, 0u);
    ASSERT_NE(id_b, 0u);
    EXPECT_EQ(id_a, id_b) << "both senders issue id 1 — that collision is the point of this test";

    ASSERT_TRUE(wait_for([&] { return completed.load() == 2; }));
    EXPECT_EQ(ok_count.load(), 2);
    EXPECT_EQ(read_all(dst_a), content_a);
    EXPECT_EQ(read_all(dst_b), content_b);

    test::remove(src_a);
    test::remove(src_b);
    test::remove(dst_a);
    test::remove(dst_b);
}

// #2 — Integrity is now enforced solely by the whole-file SHA-256, verified on the
// receiver's disk-writer thread. A sender whose data does not match its declared
// FILE_END digest must fail the transfer: no destination file, and the temp
// (.part) reclaimed. Driven with raw FileChunk frames (an honest sender can't
// produce this), the same technique as the hostile-manifest test.
TEST(FilexferTest, ShaMismatchRejectsAndReclaimsTemp) {
    const std::string dst = "ft_shamis_dst.bin";
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> offered{false}, rdone{false}, rok{true};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); offered = true; });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    const uint64_t id = 4242;
    const auto data = make_pattern(2048);  // fits one chunk

    // OFFER: single 2048-byte file.
    std::vector<uint8_t> off;
    off.push_back(1);                       // OP_OFFER
    put_u64(off, id);
    off.push_back(0);                       // is_directory = false
    put_u64(off, data.size());              // total
    put_u16(off, 5); off.insert(off.end(), {'f','.','b','i','n'});
    put_u32(off, 1);                        // file_count
    put_u16(off, 5); off.insert(off.end(), {'f','.','b','i','n'});
    put_u64(off, data.size());              // entry size
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(off));

    ASSERT_TRUE(wait_for([&] { return offered.load(); }));  // receiver has accepted → Active

    // CHUNK: the real bytes.
    std::vector<uint8_t> ch;
    ch.push_back(3);                        // OP_CHUNK
    put_u64(ch, id);
    put_u32(ch, 0);                         // file index
    put_u64(ch, 0);                         // offset
    ch.insert(ch.end(), data.begin(), data.end());
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(ch));

    // FILE_END: a deliberately WRONG digest.
    std::vector<uint8_t> fe;
    fe.push_back(4);                        // OP_FILE_END
    put_u64(fe, id);
    put_u32(fe, 0);
    fe.insert(fe.end(), librats::Sha256Digest{}.size(), 0xEE);
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(fe));

    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_FALSE(rok.load()) << "a bad SHA-256 must fail the transfer";
    EXPECT_FALSE(test::exists(dst)) << "corrupt data must never be placed at the destination";

    // The temp file is reclaimed by ~Incoming once the writer releases it.
    const std::string temp = degitx::sys::join_path(".",
        p.client->local_id().to_hex() + "." + std::to_string(id) + ".0.part");
    EXPECT_TRUE(wait_for([&] { return !test::exists(temp); }))
        << "partial temp file must be reclaimed on failure";

    test::remove(dst);
    test::remove(temp);
}

// #3 — A directory whose manifest interleaves an empty file between two non-empty
// ones. This exercises the writer's per-file handle switching, the SHA context
// reset between files, and the zero-byte FILE_END path landing while a handle
// from the previous file may still be around.
TEST(FilexferTest, SendsDirectoryWithEmptyFileBetween) {
    test::remove("ft_mixsrc");
    test::remove("ft_mixdst");
    ASSERT_OK(degitx::sys::create_directories("ft_mixsrc"));
    const auto a = make_pattern(70 * 1024 + 3);   // spans multiple chunks
    const auto z = make_pattern(9);
    ASSERT_OK(test::write_file("ft_mixsrc/a.bin", a));
    ASSERT_OK(test::write_file("ft_mixsrc/m_empty.bin", {}));  // sorts between a and z
    ASSERT_OK(test::write_file("ft_mixsrc/z.bin", z));

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_TRUE(o.is_directory);
        EXPECT_EQ(o.files.size(), 3u);
        EXPECT_OK(p.recv->accept(o.from, o.id, "ft_mixdst"));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_directory(p.server->local_id(), "ft_mixsrc"));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all("ft_mixdst/a.bin"), a);
    EXPECT_TRUE(test::exists("ft_mixdst/m_empty.bin"));
    EXPECT_EQ(read_all("ft_mixdst/m_empty.bin").size(), 0u);
    EXPECT_EQ(read_all("ft_mixdst/z.bin"), z);

    test::remove("ft_mixsrc");
    test::remove("ft_mixdst");
}

// #4 — Cancelling mid-transfer must reclaim the in-progress temp (.part) file.
// The reclamation moved into ~Incoming (after the disk writer releases its
// handle); this asserts the file is actually gone, which the existing cancel test
// does not check.
TEST(FilexferTest, CancelReclaimsTempFile) {
    const std::string src = "ft_reclaim_src.bin", dst = "ft_reclaim_dst.bin";
    const auto content = make_pattern(8 * 1024 * 1024);  // large enough to still be in flight
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, cancelled{false};
    std::atomic<uint64_t> tid{0};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { tid = o.id; EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_progress([&](const FileTransfer::Progress& pr) {
        if (pr.direction == FileTransfer::Direction::Receiving && pr.bytes_transferred > 0 &&
            !cancelled.exchange(true)) {
            static_cast<void>(p.recv->cancel(pr.peer, pr.id));
        }
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool, const std::string&) { rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    ASSERT_TRUE(cancelled.load());

    const std::string temp = degitx::sys::join_path(".",
        p.client->local_id().to_hex() + "." + std::to_string(tid.load()) + ".0.part");
    EXPECT_TRUE(wait_for([&] { return !test::exists(temp); }))
        << "cancelled transfer must not leave a .part temp behind";
    EXPECT_NE(read_all(dst), content);  // never completed

    test::remove(src);
    test::remove(dst);
    test::remove(temp);
}

// A transfer is named by (peer, id), not by id alone. Outgoing ids come from one
// node-wide counter, so every node's first transfer is id 1 — a peer that was
// never given that id can still name it. Before the lookup was scoped to the
// counterparty, any connected peer could cancel, complete or stall somebody
// else's transfer by guessing a small integer.
TEST(FilexferTest, ControlOpcodesFromAStrangerDoNotTouchAnotherPeersTransfer) {
    const std::string src = "ft_xpeer_src.bin", dst = "ft_xpeer_dst.bin";
    const auto content = make_pattern(4 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    // Two listening receivers and one dialing sender connected to both. Only the
    // first receiver is ever offered anything.
    auto receiver = std::make_unique<Node>(listening_config());
    auto stranger = std::make_unique<Node>(listening_config());
    auto sender = std::make_unique<Node>(dialing_config());

    auto rft = std::make_unique<FileTransfer>(".");
    auto sft = std::make_unique<FileTransfer>(".");
    FileTransfer* recv = rft.get();
    FileTransfer* send = sft.get();
    receiver->add_subsystem(std::move(rft));
    sender->add_subsystem(std::move(sft));
    // The stranger needs no FileTransfer of its own: it speaks the wire directly.

    std::atomic<bool> rdone{false}, rok{false}, sdone{false}, sok{false};
    std::atomic<uint64_t> offered{0};
    recv->on_offer([&](const FileTransfer::Offer& o) {
        offered = o.id;
        EXPECT_OK(recv->accept(o.from, o.id, dst));
    });
    recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    send->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { sok = ok; sdone = true; });

    ASSERT_OK(receiver->start());
    ASSERT_OK(stranger->start());
    ASSERT_OK(sender->start());
    sender->connect("127.0.0.1", receiver->listen_port());
    sender->connect("127.0.0.1", stranger->listen_port());
    ASSERT_TRUE(wait_for([&] { return sender->peer_count() == 2; }));

    const auto id_offer = send->send_file(receiver->local_id(), src);
    ASSERT_OK(id_offer);
    const uint64_t id = *id_offer;
    ASSERT_TRUE(wait_for([&] { return offered.load() == id; }));

    // The stranger names the sender's live transfer and tries to tear it down.
    // Every one of these must be ignored: they arrive from a peer that is not the
    // transfer's counterparty.
    for (uint8_t op : { uint8_t{7} /*CANCEL*/, uint8_t{8} /*PAUSE*/ }) {
        std::vector<uint8_t> m;
        m.push_back(op);
        put_u64(m, id);
        stranger->send(sender->local_id(), MessageType::FileChunk, ByteView(m));
    }
    {
        std::vector<uint8_t> m;  // COMPLETE(ok=0): "your transfer failed"
        m.push_back(6);
        put_u64(m, id);
        m.push_back(0);
        stranger->send(sender->local_id(), MessageType::FileChunk, ByteView(m));
    }

    ASSERT_TRUE(wait_for([&] { return rdone.load() && sdone.load(); }));
    EXPECT_TRUE(rok.load()) << "receiver's transfer was torn down by an unrelated peer";
    EXPECT_TRUE(sok.load()) << "sender's transfer was torn down by an unrelated peer";
    EXPECT_EQ(read_all(dst), content);

    test::remove(src);
    test::remove(dst);
}

// -- Resume -------------------------------------------------------------------
//
// A multi-gigabyte transfer does not always arrive in one piece, and an ordinary
// one starts from zero every time: the .part is reclaimed the moment a transfer
// fails, and its name carries the sender's transfer id, which is a different
// number on the next offer. accept_resume() takes a partial the *app* owns and
// asks the sender to start at its length.

// The prefix already on disk is kept, only the tail is streamed, and the file
// still comes out byte-identical -- which means both ends hashed the whole file,
// not just the part that crossed the wire.
TEST(FilexferTest, ResumesFromAPartialFile) {
    const std::string src = "ft_resume_src.bin", dst = "ft_resume_dst.bin", part = "ft_resume_dst.part";
    const auto content = make_pattern(3 * 1024 * 1024);
    const size_t have = 1024 * 1024;
    ASSERT_OK(test::write_file(src, content));
    ASSERT_OK(test::write_file(part, {content.data(), have}));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false}, accepted{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        accepted = p.recv->accept_resume(o.from, o.id, dst, part).has_value();
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(accepted.load());
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all(dst), content) << "a resumed download must still be the whole file";
    EXPECT_FALSE(test::exists(part)) << "the partial is what becomes the destination";
    EXPECT_EQ(p.send->stats().bytes_sent, content.size() - have) << "the prefix must not cross the wire twice";

    test::remove(src);
    test::remove(dst);
    test::remove(part);
}

// The whole point, end to end: a transfer that dies half way leaves its bytes
// behind, and a *new* transfer -- new nodes, new transfer id -- picks them up.
TEST(FilexferTest, PartialSurvivesAFailedTransferAndIsContinued) {
    const std::string src = "ft_cont_src.bin", dst = "ft_cont_dst.bin", part = "ft_cont_dst.part";
    const auto content = make_pattern(8 * 1024 * 1024);  // large enough to still be in flight
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);
    test::remove(part);

    {
        Pair p = make_pair();
        std::atomic<bool> rdone{false}, cancelled{false};
        p.recv->on_offer([&](const FileTransfer::Offer& o) {
            EXPECT_OK(p.recv->accept_resume(o.from, o.id, dst, part));
        });
        p.recv->on_progress([&](const FileTransfer::Progress& pr) {
            if (pr.direction == FileTransfer::Direction::Receiving && pr.bytes_transferred > 0 &&
                !cancelled.exchange(true)) {
                static_cast<void>(p.recv->cancel(pr.peer, pr.id));
            }
        });
        p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool, const std::string&) { rdone = true; });
        ASSERT_TRUE(bring_up(p));
        ASSERT_OK(p.send->send_file(p.server->local_id(), src));
        ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
        ASSERT_TRUE(cancelled.load());
    }

    // An ordinary transfer would have taken these bytes with it.
    ASSERT_TRUE(wait_for([&] { return test::exists(part); }))
        << "an app-owned partial must survive a failed transfer";
    const int64_t kept = static_cast<int64_t>(read_all(part).size());
    ASSERT_GT(kept, 0);
    ASSERT_LT(static_cast<size_t>(kept), content.size());
    EXPECT_FALSE(test::exists(dst));

    {
        Pair p = make_pair();
        std::atomic<bool> rdone{false}, rok{false};
        p.recv->on_offer([&](const FileTransfer::Offer& o) {
            EXPECT_OK(p.recv->accept_resume(o.from, o.id, dst, part));
        });
        p.recv->on_complete(
            [&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
        ASSERT_TRUE(bring_up(p));
        ASSERT_OK(p.send->send_file(p.server->local_id(), src));
        ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
        EXPECT_TRUE(rok.load());
        EXPECT_EQ(read_all(dst), content);
        EXPECT_LT(p.send->stats().bytes_sent, content.size()) << "the second attempt re-sent everything";
    }

    test::remove(src);
    test::remove(dst);
    test::remove(part);
}

// The resume request rides on the RESPONSE, where a sender from before the
// feature reads the fields it knows and ignores the rest -- so it streams from
// zero. That must cost the partial, not the transfer. Driven with raw FileChunk
// frames, the same technique as the hostile-manifest test, because an up-to-date
// sender cannot produce this.
TEST(FilexferTest, ResumeFallsBackWhenTheSenderStreamsFromZero) {
    const std::string dst = "ft_fallback_dst.bin", part = "ft_fallback_dst.part";
    const auto content = make_pattern(256 * 1024);
    const size_t have = 64 * 1024;
    ASSERT_OK(test::write_file(part, {content.data(), have}));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> offered{false}, rdone{false}, rok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(p.recv->accept_resume(o.from, o.id, dst, part));
        offered = true;
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    constexpr uint64_t kId = 4242;
    const std::string name = "raw.bin";
    std::vector<uint8_t> m;
    m.push_back(1);                                   // OP_OFFER
    put_u64(m, kId);
    m.push_back(0);                                   // is_directory
    put_u64(m, content.size());                       // total
    put_u16(m, static_cast<uint16_t>(name.size()));
    m.insert(m.end(), name.begin(), name.end());
    put_u32(m, 1);                                    // file_count
    put_u16(m, static_cast<uint16_t>(name.size()));
    m.insert(m.end(), name.begin(), name.end());
    put_u64(m, content.size());
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(m));

    // accept_resume() runs inside the offer handler, so by the time this fires the
    // receiver is already waiting for the tail -- and gets the head instead.
    ASSERT_TRUE(wait_for([&] { return offered.load(); }));

    constexpr size_t kChunk = 32 * 1024;
    for (size_t off = 0; off < content.size(); off += kChunk) {
        const size_t n = std::min<size_t>(kChunk, content.size() - off);
        std::vector<uint8_t> c;
        c.push_back(3);                               // OP_CHUNK
        put_u64(c, kId);
        put_u32(c, 0);                                // file_index
        put_u64(c, off);
        c.insert(c.end(), content.begin() + static_cast<std::ptrdiff_t>(off),
                 content.begin() + static_cast<std::ptrdiff_t>(off + n));
        p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(c));
    }
    const librats::Sha256Digest digest = librats::sha256(content);
    std::vector<uint8_t> e;
    e.push_back(4);                                   // OP_FILE_END
    put_u64(e, kId);
    put_u32(e, 0);
    e.insert(e.end(), digest.begin(), digest.end());
    p.client->send(p.server->local_id(), MessageType::FileChunk, ByteView(e));

    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(rok.load()) << "a sender that ignores the offset must still be able to deliver the file";
    EXPECT_EQ(read_all(dst), content) << "the stale prefix must not survive under the restarted stream";

    test::remove(dst);
    test::remove(part);
}

// A directory has no single position to resume from, so accept_resume() declines
// rather than guessing -- and declines without consuming the offer, which a plain
// accept() can still take.
TEST(FilexferTest, AcceptResumeDeclinesDirectoryOffers) {
    const std::string dir = "ft_rdir_src", out = "ft_rdir_dst";
    ASSERT_OK(degitx::sys::create_directories(dir));
    const auto a = make_pattern(4096);
    ASSERT_OK(test::write_file(degitx::sys::join_path(dir, "a.bin"), a));

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false}, declined{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        declined = p.recv->accept_resume(o.from, o.id, out, "ft_rdir_dst.part") == Errc::unsupported;
        EXPECT_OK(p.recv->accept(o.from, o.id, out));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_directory(p.server->local_id(), dir));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(declined.load());
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all(degitx::sys::join_path(out, "a.bin")), a);

    test::remove(degitx::sys::join_path(dir, "a.bin"));
    test::remove(degitx::sys::join_path(out, "a.bin"));
    EXPECT_FALSE(test::exists("ft_rdir_dst.part"));
}

// Nothing checks up front that a partial belongs to the file being offered --
// only the end-to-end SHA-256 does, and only after the tail has been fetched. A
// partial that fails it must not be kept: continuing from bytes already proven
// wrong fails the same way on every future attempt.
TEST(FilexferTest, APartialThatFailsTheHashIsNotKept) {
    const std::string src = "ft_badpart_src.bin", dst = "ft_badpart_dst.bin", part = "ft_badpart_dst.part";
    const auto content = make_pattern(1024 * 1024);
    auto wrong = make_pattern(256 * 1024);
    for (auto& b : wrong) b = static_cast<uint8_t>(~b);  // same length, different bytes
    ASSERT_OK(test::write_file(src, content));
    ASSERT_OK(test::write_file(part, wrong));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{true};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(p.recv->accept_resume(o.from, o.id, dst, part));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_FALSE(rok.load()) << "a partial of another file must fail the transfer";
    EXPECT_FALSE(test::exists(dst));
    EXPECT_TRUE(wait_for([&] { return !test::exists(part); }))
        << "a partial that failed the hash must not be left to fail again";

    test::remove(src);
    test::remove(dst);
    test::remove(part);
}

// The partial is a scratch file the verified bytes are moved *out* of, so it
// cannot also be the destination: finalizing clears whatever sits at the
// destination first, which with one path for both would delete the very file
// that just passed the hash. accept_resume() refuses the pair outright.
TEST(FilexferTest, AcceptResumeDeclinesThePartialAsDestination) {
    const std::string src = "ft_alias_src.bin", dst = "ft_alias_dst.bin";
    const auto content = make_pattern(256 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false}, declined{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        declined = p.recv->accept_resume(o.from, o.id, dst, dst) == Errc::invalid_argument;
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return rdone.load(); }));
    EXPECT_TRUE(declined.load()) << "partial == destination must be refused";
    EXPECT_TRUE(rok.load());
    EXPECT_EQ(read_all(dst), content);

    test::remove(src);
    test::remove(dst);
}

// A resumed send has to hash the prefix it is about to skip before it streams the
// tail, and that read outlives a pause arriving mid-way. Whatever the pause
// interrupts, the resumed send must hash the prefix again -- a digest covering
// only the tail would fail the receiver's whole-file check and, with it, throw
// away the partial this feature exists to keep.
//
// Sizes are chosen so the prefix hash takes long enough for the pause below to
// land inside it; it passing either way is harmless, it failing is the bug.
TEST(FilexferTest, PauseDuringThePrefixHashStillVerifies) {
    const std::string src = "ft_pauseseed_src.bin", dst = "ft_pauseseed_dst.bin",
                      part = "ft_pauseseed_dst.part";
    const auto content = make_pattern(28 * 1024 * 1024);
    const size_t have = 24 * 1024 * 1024;
    ASSERT_OK(test::write_file(src, content));
    ASSERT_OK(test::write_file(part, {content.data(), have}));
    test::remove(dst);

    Pair p = make_pair();
    std::atomic<bool> rdone{false}, rok{false}, accepted{false};
    std::atomic<uint64_t> offer_id{0};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        offer_id = o.id;
        accepted = p.recv->accept_resume(o.from, o.id, dst, part).has_value();
    });
    p.recv->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { rok = ok; rdone = true; });
    ASSERT_TRUE(bring_up(p));

    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return accepted.load(); }));
    // Not immediately: a pause the sender sees before it starts is the easy case.
    // Neither return value is checked: a pause that reaches the sender only after it
    // has queued the whole tail lets the in-flight bytes finish the transfer while
    // the receiver is paused, and there is then nothing left to pause or resume. A
    // pause that did stop the sender and a resume that failed to restart it would
    // never complete, which the wait below catches.
    std::this_thread::sleep_for(20ms);
    static_cast<void>(p.recv->pause(p.client->local_id(), offer_id.load()));
    std::this_thread::sleep_for(50ms);
    static_cast<void>(p.recv->resume(p.client->local_id(), offer_id.load()));

    ASSERT_TRUE(wait_for([&] { return rdone.load(); }, 60s));
    EXPECT_TRUE(rok.load()) << "the resumed send must re-hash the prefix it skipped";
    EXPECT_EQ(read_all(dst), content);

    test::remove(src);
    test::remove(dst);
    test::remove(part);
}

// The wire format of file_transfer.h, byte for byte, against a peer with no FileTransfer.
TEST(FilexferTest, TheSendersWireFormatIsTheOneDocumented) {
    using namespace librats::test;
    const std::string src = librats_test::scratch_name("ft_wire") + ".bin";
    ASSERT_OK(write_file(src, ascii("hello")));
    const Bytes name = hex("00") + Bytes{static_cast<uint8_t>(src.size())} + ascii(src);
    const Bytes sha = hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");

    Node node(RawPeer::config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<int> completed{0};
    files->on_complete([&](const librats::PeerId&, uint64_t, bool ok, const std::string&) { if (ok) ++completed; });
    ASSERT_OK(node.start());
    RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    ASSERT_OK(files->send_file(raw.id(), src));
    const Bytes id = hex("0000000000000001");
    EXPECT_EQ(raw.next(), hex("01") + id + hex("00 0000000000000005") + name + hex("00000001") +
                              name + hex("0000000000000005")) << "OFFER";
    raw.send(node, hex("02") + id + hex("01"));
    EXPECT_EQ(raw.next(), hex("03") + id + hex("00000000 0000000000000000") + ascii("hello")) << "CHUNK";
    EXPECT_EQ(raw.next(), hex("04") + id + hex("00000000") + sha) << "FILE_END";
    raw.send(node, hex("05") + id + hex("0000000000000005"));
    raw.send(node, hex("06") + id + hex("01"));
    EXPECT_TRUE(wait_for([&] { return completed == 1; }));

    // An accept that names the offset it has.
    ASSERT_OK(files->send_file(raw.id(), src));
    const Bytes next_id = hex("0000000000000002");
    EXPECT_EQ(slice(raw.next(), 0, 9), hex("01") + next_id);
    raw.send(node, hex("02") + next_id + hex("01 0000000000000002"));
    EXPECT_EQ(raw.next(), hex("03") + next_id + hex("00000000 0000000000000002") + ascii("llo"));
    EXPECT_EQ(raw.next(), hex("04") + next_id + hex("00000000") + sha);
    node.stop();
    test::remove(src);
}

TEST(FilexferTest, TheReceiversWireFormatIsTheOneDocumented) {
    using namespace librats::test;
    const std::string dst = librats_test::scratch_name("ft_wire") + ".bin";
    test::remove(dst);
    Node node(RawPeer::config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    files->on_offer([&](const FileTransfer::Offer& offer) {
        EXPECT_EQ(offer.name, "f.bin");
        EXPECT_EQ(offer.size, 5u);
        if (offer.id == 0x0102030405060708) EXPECT_OK(files->accept(offer.from, offer.id, dst));
        else                                EXPECT_OK(files->reject(offer.from, offer.id));
    });
    ASSERT_OK(node.start());
    RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    const Bytes manifest = hex("00 0000000000000005 0005") + ascii("f.bin") + hex("00000001 0005") +
                           ascii("f.bin") + hex("0000000000000005");
    const Bytes refused = hex("0102030405060709");
    raw.send(node, hex("01") + refused + manifest);
    EXPECT_EQ(raw.next(), hex("02") + refused + hex("00")) << "RESPONSE, no";

    const Bytes id = hex("0102030405060708");
    raw.send(node, hex("01") + id + manifest);
    EXPECT_EQ(raw.next(), hex("02") + id + hex("01")) << "RESPONSE, yes";
    raw.send(node, hex("03") + id + hex("00000000 0000000000000000") + ascii("hello"));
    EXPECT_EQ(raw.next(), hex("05") + id + hex("0000000000000005")) << "PROGRESS";
    raw.send(node, hex("04") + id + hex("00000000") +
                       hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"));
    EXPECT_EQ(raw.next(), hex("06") + id + hex("01")) << "COMPLETE";
    EXPECT_EQ(read_all(dst), ascii("hello"));
    node.stop();
    test::remove(dst);
}

// An application appends the offered name to its download directory, so a name that is a path
// never reaches it.
TEST(FilexferTest, RefusesANameThatIsAPath) {
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<int> offers{0};
    files->on_offer([&](const FileTransfer::Offer&) { ++offers; });
    ASSERT_OK(node.start());
    test::RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    uint8_t id = 0;
    for (const std::string& name : {std::string("../evil"), std::string("/etc/evil"), std::string(".."),
                                    std::string("a/b"), std::string("a\\.."), std::string("C:evil"),
                                    std::string("a\0b", 3)}) {
        ++id;
        Bytes offer = test::hex("01 00000000000000");
        offer.push_back(id);
        offer.push_back(0);  // a file
        put_u64(offer, 1);   // its size
        put_name(offer, name);
        put_u32(offer, 1);
        put_name(offer, "f");
        put_u64(offer, 1);
        raw.send(node, offer);
        Bytes refusal = test::hex("02 00000000000000");
        refusal.push_back(id);
        refusal.push_back(0);
        EXPECT_EQ(raw.next(), refusal) << name;
    }
    EXPECT_EQ(offers.load(), 0);
    node.stop();
}

// librats 3 on Windows split a path at its last '/' and looked for a '\' only without one, so
// it offers "C:/photos\cat.jpg" as "photos\cat.jpg".
TEST(FilexferTest, TakesTheLastPartOfANameWithBackslashes) {
    using test::operator+;
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::promise<std::string> offered;
    files->on_offer([&](const FileTransfer::Offer& offer) { offered.set_value(offer.name); });
    ASSERT_OK(node.start());
    test::RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    raw.send(node, test::hex("01 0000000000000001 00 0000000000000001 000e") +
                       test::ascii("photos\\cat.jpg") + test::hex("00000001 0007") +
                       test::ascii("cat.jpg") + test::hex("0000000000000001"));
    auto name = offered.get_future();
    ASSERT_EQ(name.wait_for(std::chrono::seconds(10)), std::future_status::ready);
    EXPECT_EQ(name.get(), "cat.jpg");
    node.stop();
}

// Sizes were 32-bit on Windows, and a file past 2 GiB "not a file".
TEST(FilexferTest, OffersAFilePastTwoGiB) {
    const std::string src = librats_test::scratch_name("ft_big");
    constexpr uint64_t kSize = (uint64_t{3} << 30) + 5;
    {
        auto file = degitx::sys::File::open(src, degitx::sys::OpenMode::write);
        ASSERT_OK(file);
        if (const Status resized = file->resize(kSize); !resized)
            GTEST_SKIP() << "cannot create a 3 GiB file here: " << resized.error().message();
    }
    Pair p = make_pair();
    std::atomic<uint64_t> offered{0};
    p.recv->on_offer([&](const FileTransfer::Offer& o) { offered = o.size; });
    ASSERT_TRUE(bring_up(p));
    EXPECT_OK(p.send->send_file(p.server->local_id(), src));
    EXPECT_TRUE(wait_for([&] { return offered.load() == kSize; })) << offered.load();
    p.client.reset();
    test::remove(src);
}

// Names are UTF-8 on every system: on Windows they went through the ANSI code page.
TEST(FilexferTest, SendsNamesBeyondAscii) {
    const std::string name = "\xD1\x84\xD0\xB8\xD0\xBB\xD1\x8C\xD0\xBC \xE6\x98\xA0.mkv";
    const std::string src = librats_test::scratch_name("ft_names_src"), dst = librats_test::scratch_name("ft_names_dst");
    test::remove(src);
    test::remove(dst);
    const auto content = make_pattern(1000);
    std::filesystem::create_directories(test::fs_path(src));
    std::ofstream(test::fs_path(src + "/" + name), std::ios::binary)
        .write(reinterpret_cast<const char*>(content.data()), std::streamsize(content.size()));

    Pair p = make_pair();
    std::atomic<bool> done{false}, ok{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        ASSERT_EQ(o.files.size(), 1u);
        EXPECT_EQ(o.files[0].relative_path, name);
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
    });
    p.recv->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { ok = success; done = true; });
    ASSERT_TRUE(bring_up(p));
    ASSERT_OK(p.send->send_directory(p.server->local_id(), src + "/"));
    ASSERT_TRUE(wait_for([&] { return done.load(); }));
    EXPECT_TRUE(ok.load());
    EXPECT_TRUE(std::filesystem::exists(test::fs_path(dst + "/" + name)));
    EXPECT_EQ(read_all(dst + "/" + name), content);
    test::remove(src);
    test::remove(dst);
}

// Transfers do not wait for each other: receivers that take nothing used to hold every sending
// thread there was, and nobody else got a file.
TEST(FilexferTest, StalledReceiversDoNotHoldUpTheOthers) {
    const std::string src = librats_test::scratch_name("ft_stall_src"), dst = librats_test::scratch_name("ft_stall_dst");
    const auto content = make_pattern(1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    FileTransfer::Config config;
    config.window_bytes = 128 * 1024;
    Node sender(listening_config());
    auto* files = sender.add_subsystem(std::make_unique<FileTransfer>(config));
    ASSERT_OK(sender.start());

    std::vector<std::unique_ptr<test::RawPeer>> stalled;
    for (int i = 0; i < 6; ++i) {
        stalled.push_back(std::make_unique<test::RawPeer>(MessageType::FileChunk));
        test::RawPeer& raw = *stalled.back();
        raw.connect(sender);
        const auto id = files->send_file(raw.id(), src);
        ASSERT_OK(id);
        Bytes accept{2};
        put_u64(accept, *id);
        accept.push_back(1);
        raw.send(sender, accept);
        EXPECT_FALSE(raw.next_op(0, 3).empty()) << "stalled receiver " << i << " never got its first chunk";
    }

    Node receiver(dialing_config());
    auto* receive = receiver.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<bool> done{false}, ok{false};
    receive->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(receive->accept(o.from, o.id, dst)); });
    receive->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { ok = success; done = true; });
    ASSERT_OK(receiver.start());
    receiver.connect("127.0.0.1", sender.listen_port());
    ASSERT_TRUE(wait_for([&] { return sender.peer(receiver.local_id()).has_value(); }));
    ASSERT_OK(files->send_file(receiver.local_id(), src));
    EXPECT_TRUE(wait_for([&] { return done.load(); }, 10s));
    EXPECT_TRUE(ok.load());
    EXPECT_EQ(read_all(dst), content);
    sender.stop();
    receiver.stop();
    test::remove(src);
    test::remove(dst);
}

// Each transfer has a window of its own, and together they are more than a link takes: the peer was
// dropped as a slow consumer, and every transfer with it.
TEST(FilexferTest, ManyTransfersDoNotOverrunTheLink) {
    constexpr int kFiles = 12;
    const std::string src = librats_test::scratch_name("ft_over_src"), dst = librats_test::scratch_name("ft_over_dst");
    const auto content = make_pattern(2 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));

    for (const TransportKind wire : {TransportKind::Tcp, TransportKind::Udp}) {
        SCOPED_TRACE(to_string(wire));
        NodeConfig config = dialing_config();
        config.preferred_transport = wire;
        config.transport_fallback_ms = 0;
        config.send_queue_limit = 512 * 1024;
        Node receiver(listening_config()), sender(config);
        auto* receive = receiver.add_subsystem(std::make_unique<FileTransfer>("."));
        auto* send = sender.add_subsystem(std::make_unique<FileTransfer>("."));
        std::atomic<int> done{0}, ok{0}, lost{0};
        receive->on_offer([&](const FileTransfer::Offer& o) {
            EXPECT_OK(receive->accept(o.from, o.id, dst + std::to_string(o.id)));
        });
        receive->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { if (success) ++ok; ++done; });
        sender.on_peer_disconnected([&](const PeerId&, CloseReason) { ++lost; });
        ASSERT_OK(receiver.start());
        ASSERT_OK(sender.start());
        sender.connect("127.0.0.1", receiver.listen_port());
        ASSERT_TRUE(wait_for([&] { return sender.peer_count() == 1 && receiver.peer_count() == 1; }));
        for (int i = 0; i < kFiles; ++i) ASSERT_OK(send->send_file(receiver.local_id(), src));
        EXPECT_TRUE(wait_for([&] { return done == kFiles || lost > 0; }, 30s));
        EXPECT_EQ(lost.load(), 0) << "the peer was dropped";
        EXPECT_EQ(ok.load(), kFiles);
        sender.stop();
        receiver.stop();
        for (int i = 1; i <= kFiles; ++i) {
            EXPECT_EQ(read_all(dst + std::to_string(i)), content);
            test::remove(dst + std::to_string(i));
        }
    }
    test::remove(src);
}

// The two ends are configured apart: a receiver that says what it has every 256 KiB left a sender
// that stops after 64 KiB waiting for good.
TEST(FilexferTest, AWindowSmallerThanTheReceiversProgressInterval) {
    const std::string src = librats_test::scratch_name("ft_window_src"), dst = librats_test::scratch_name("ft_window_dst");
    const auto content = make_pattern(1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    test::remove(dst);

    FileTransfer::Config small;
    small.window_bytes = 64 * 1024;
    Node receiver(listening_config()), sender(dialing_config());
    auto* receive = receiver.add_subsystem(std::make_unique<FileTransfer>("."));
    auto* send = sender.add_subsystem(std::make_unique<FileTransfer>(small));
    std::atomic<bool> done{false}, ok{false};
    receive->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(receive->accept(o.from, o.id, dst)); });
    receive->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { ok = success; done = true; });
    ASSERT_OK(receiver.start());
    ASSERT_OK(sender.start());
    sender.connect("127.0.0.1", receiver.listen_port());
    ASSERT_TRUE(wait_for([&] { return sender.peer_count() == 1 && receiver.peer_count() == 1; }));
    ASSERT_OK(send->send_file(receiver.local_id(), src));
    EXPECT_TRUE(wait_for([&] { return done.load(); }, 10s));
    EXPECT_TRUE(ok.load());
    EXPECT_EQ(read_all(dst), content);
    sender.stop();
    receiver.stop();
    test::remove(src);
    test::remove(dst);
}

namespace {

// The messages a sender would write, for a peer that does not keep to the rules.
Bytes raw_offer(uint64_t id, bool directory, uint64_t total, const std::vector<std::pair<std::string, uint64_t>>& files) {
    Bytes out{1};
    put_u64(out, id);
    out.push_back(directory ? 1 : 0);
    put_u64(out, total);
    put_name(out, "name");
    put_u32(out, static_cast<uint32_t>(files.size()));
    for (const auto& [path, size] : files) {
        put_name(out, path);
        put_u64(out, size);
    }
    return out;
}
Bytes raw_chunk(uint64_t id, uint64_t offset, size_t size) {
    Bytes out{3};
    put_u64(out, id);
    put_u32(out, 0);
    put_u64(out, offset);
    out.resize(out.size() + size, 'x');
    return out;
}
Bytes raw_message(uint8_t op, uint64_t id, const Bytes& body = {}) {
    Bytes out{op};
    put_u64(out, id);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

}  // namespace

// An application decides by the size it is shown, and by the one file it is shown.
TEST(FilexferTest, RefusesAnOfferThatDoesNotAddUp) {
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<int> offers{0};
    files->on_offer([&](const FileTransfer::Offer&) { ++offers; });
    ASSERT_OK(node.start());
    test::RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    constexpr uint64_t kHalf = uint64_t{1} << 63;
    const std::vector<Bytes> wrong = {
        raw_offer(1, true, 10, {{"a", 5}, {"b", 6}}),          // more than it says
        raw_offer(2, true, 10, {{"a", 5}, {"b", 4}}),          // less
        raw_offer(3, true, 10, {{"a", kHalf}, {"b", kHalf}, {"c", 10}}),  // the sum overflows to it
        raw_offer(4, false, 10, {{"a", 5}, {"b", 5}}),         // two files, and no directory
        raw_offer(5, false, 0, {}),                            // none
        raw_offer(6, true, 5, {{"../a", 5}}),                  // out of the destination
    };
    for (size_t i = 0; i < wrong.size(); ++i) {
        raw.send(node, wrong[i]);
        EXPECT_EQ(raw.next(), raw_message(2, i + 1, {0})) << i + 1;
    }
    EXPECT_EQ(offers.load(), 0);
    raw.send(node, raw_offer(7, true, 11, {{"a", 5}, {"b", 6}}));
    EXPECT_TRUE(wait_for([&] { return offers == 1; }));
    node.stop();
}

// Whatever a sender does out of turn ends its transfer, and leaves no file.
TEST(FilexferTest, AChunkOutOfTurnEndsTheTransfer) {
    const std::string dst = librats_test::scratch_name("ft_turn");
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<int> failed{0};
    files->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(files->accept(o.from, o.id, dst)); });
    files->on_complete([&](const PeerId&, uint64_t, bool ok, const std::string&) { if (!ok) ++failed; });
    ASSERT_OK(node.start());
    test::RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    Bytes other_file = raw_chunk(4, 0, 5);
    other_file[12] = 1;
    Bytes early_end = raw_message(4, 5, Bytes(4 + 32));
    const std::vector<Bytes> wrong = {raw_chunk(1, 5, 5), raw_chunk(2, 0, 11), raw_chunk(3, 0, 0), other_file, early_end};
    for (size_t i = 0; i < wrong.size(); ++i) {
        const uint64_t id = i + 1;
        raw.send(node, raw_offer(id, false, 10, {{"f", 10}}));
        ASSERT_EQ(raw.next(), raw_message(2, id, {1}));
        raw.send(node, wrong[i]);
        EXPECT_EQ(raw.next(), raw_message(6, id, {0})) << id;
    }
    EXPECT_TRUE(wait_for([&] { return failed == static_cast<int>(wrong.size()); }));
    EXPECT_FALSE(test::exists(dst));
    node.stop();
}

// What a sender that waits for nobody can make us keep is limited. The disk stands still here
// because on_progress does.
TEST(FilexferTest, ASenderThatIgnoresItsWindowIsCutOff) {
    const std::string dst = librats_test::scratch_name("ft_flood");
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>("."));
    std::atomic<bool> release{false}, failed{false};
    files->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(files->accept(o.from, o.id, dst)); });
    files->on_progress([&](const FileTransfer::Progress&) { wait_for([&] { return release.load(); }, 60s); });
    files->on_complete([&](const PeerId&, uint64_t, bool ok, const std::string&) { failed = !ok; });
    ASSERT_OK(node.start());

    Node flood(dialing_config());
    std::atomic<bool> refused{false}, accepted{false};
    flood.on(MessageType::FileChunk, [&](const Peer&, ByteView m) {
        const Bytes message = m.to_bytes();
        if (message == raw_message(2, 1, {1})) accepted = true;
        if (message == raw_message(6, 1, {0})) refused = true;
    });
    ASSERT_OK(flood.start());
    flood.connect("127.0.0.1", node.listen_port());
    ASSERT_TRUE(wait_for([&] { return flood.peer(node.local_id()) && node.peer(flood.local_id()); }));
    constexpr uint64_t kSize = uint64_t{1} << 30;
    constexpr size_t   kChunk = 1024 * 1024;
    flood.send(node.local_id(), MessageType::FileChunk, ByteView(raw_offer(1, false, kSize, {{"f", kSize}})));
    ASSERT_TRUE(wait_for([&] { return accepted.load(); }));
    uint64_t sent = 0;
    while (!refused && sent < kSize / 4) {
        if (!wait_for([&] { return refused || flood.peer_writable(node.local_id()); })) break;
        flood.send(node.local_id(), MessageType::FileChunk, ByteView(raw_chunk(1, sent, kChunk)));
        sent += kChunk;
    }
    EXPECT_TRUE(wait_for([&] { return refused.load(); })) << "took " << sent << " B without a word";
    release = true;
    EXPECT_TRUE(wait_for([&] { return failed.load(); }));
    flood.stop();
    node.stop();
    EXPECT_FALSE(test::exists(dst));
}

// on_progress and on_complete of one transfer come one at a time and in order, and by the time of
// on_complete nothing of the transfer is left: the application may start it anew at once.
TEST(FilexferTest, OnCompleteIsTheLastWord) {
    const std::string src = librats_test::scratch_name("ft_last_src"), dst = librats_test::scratch_name("ft_last_dst");
    ASSERT_OK(test::write_file(src, make_pattern(4 * 1024 * 1024)));
    Pair p = make_pair();
    const std::string temp = degitx::sys::join_path(".", p.client->local_id().to_hex() + ".1.0.part");
    std::atomic<int> inside{0}, together{0}, after{0}, done{0};
    std::atomic<bool> cancelled{false}, temp_seen{false}, temp_left{false};
    const auto enter = [&] { if (inside.fetch_add(1) != 0) ++together; if (done > 0) ++after; };
    p.recv->on_offer([&](const FileTransfer::Offer& o) { EXPECT_OK(p.recv->accept(o.from, o.id, dst)); });
    p.recv->on_progress([&](const FileTransfer::Progress& pr) {
        enter();
        if (!cancelled.exchange(true)) {
            temp_seen = test::exists(temp);
            EXPECT_OK(p.recv->cancel(pr.peer, pr.id));
            EXPECT_EQ(p.recv->cancel(pr.peer, pr.id), Errc::not_found);
        }
        std::this_thread::sleep_for(5ms);
        --inside;
    });
    p.recv->on_complete([&](const PeerId&, uint64_t, bool ok, const std::string&) {
        enter();
        EXPECT_FALSE(ok);
        temp_left = test::exists(temp);
        --inside;
        ++done;
    });
    ASSERT_TRUE(bring_up(p));
    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    ASSERT_TRUE(wait_for([&] { return done == 1; }));
    std::this_thread::sleep_for(50ms);
    EXPECT_TRUE(temp_seen.load());
    EXPECT_FALSE(temp_left.load());
    EXPECT_EQ(together.load(), 0);
    EXPECT_EQ(after.load(), 0);
    EXPECT_EQ(done.load(), 1);
    test::remove(src);
}

// The pause overtakes the answer to the offer, which is given on another thread.
TEST(FilexferTest, AcceptedAndPausedAtOnce) {
    const std::string src = librats_test::scratch_name("ft_ap_src"), dst = librats_test::scratch_name("ft_ap_dst");
    // More than the window: all of a smaller file may be on its way before the pause arrives.
    const auto content = make_pattern(6 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    Pair p = make_pair();
    std::atomic<bool> done{false}, ok{false}, paused{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
        EXPECT_OK(p.recv->pause(o.from, o.id));
        paused = true;
    });
    p.recv->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { ok = success; done = true; });
    ASSERT_TRUE(bring_up(p));
    const auto id = p.send->send_file(p.server->local_id(), src);
    ASSERT_OK(id);
    ASSERT_TRUE(wait_for([&] { return paused.load(); }));
    // Paused there too, and not before long: a resume from that side is then accepted.
    EXPECT_TRUE(wait_for([&] { return p.send->resume(p.server->local_id(), *id).has_value(); }));
    EXPECT_TRUE(wait_for([&] { return done.load(); }));
    EXPECT_TRUE(ok.load());
    EXPECT_EQ(read_all(dst), content);
    test::remove(src);
    test::remove(dst);
}

// The same with the answer sure to be on its way already: the pool gave it to the network thread,
// which is here, in the offer's handler. The pause must not go out before it, or it is lost.
TEST(FilexferTest, APauseDoesNotOvertakeTheAnswer) {
    const std::string src = librats_test::scratch_name("ft_po_src"), dst = librats_test::scratch_name("ft_po_dst");
    const auto content = make_pattern(12 * 1024 * 1024); // more than the window: it cannot end before the pause
    ASSERT_OK(test::write_file(src, content));
    Pair p = make_pair();
    std::atomic<bool> done{false}, ok{false}, paused{false};
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
        std::this_thread::sleep_for(100ms);
        EXPECT_OK(p.recv->pause(o.from, o.id));
        paused = true;
    });
    p.recv->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { ok = success; done = true; });
    ASSERT_TRUE(bring_up(p));
    const auto id = p.send->send_file(p.server->local_id(), src);
    ASSERT_OK(id);
    ASSERT_TRUE(wait_for([&] { return paused.load(); }));
    std::this_thread::sleep_for(300ms);
    EXPECT_FALSE(done.load()) << "the sender did not pause";
    EXPECT_OK(p.recv->resume(p.client->local_id(), *id));
    EXPECT_TRUE(wait_for([&] { return done.load(); }));
    EXPECT_TRUE(ok.load());
    EXPECT_EQ(read_all(dst), content);
    test::remove(src);
    test::remove(dst);
}

// A sender that cannot go on says so, and the receiver does not wait for its timeout.
TEST(FilexferTest, AFileGoneMissingEndsBothSides) {
    const std::string src = librats_test::scratch_name("ft_gone_src"), dst = librats_test::scratch_name("ft_gone_dst");
    ASSERT_OK(test::write_file(src, make_pattern(1000)));
    Pair p = make_pair();
    std::atomic<int> failed{0};
    const auto count = [&](const PeerId&, uint64_t, bool ok, const std::string&) { if (!ok) ++failed; };
    p.recv->on_offer([&](const FileTransfer::Offer& o) {
        test::remove(src);
        EXPECT_OK(p.recv->accept(o.from, o.id, dst));
    });
    p.recv->on_complete(count);
    p.send->on_complete(count);
    ASSERT_TRUE(bring_up(p));
    ASSERT_OK(p.send->send_file(p.server->local_id(), src));
    EXPECT_TRUE(wait_for([&] { return failed == 2; }, 10s));
    EXPECT_FALSE(test::exists(dst));
}

// Deadlines: an offer nobody answers, seen from both sides, and a receiver that falls silent.
TEST(FilexferTest, WhatStandsStillIsGivenUp) {
    const std::string src = librats_test::scratch_name("ft_still");
    ASSERT_OK(test::write_file(src, make_pattern(1000)));
    FileTransfer::Config config;
    config.offer_timeout_secs = 1;
    config.transfer_timeout_secs = 1;
    Node node(listening_config());
    auto* files = node.add_subsystem(std::make_unique<FileTransfer>(config));
    std::mutex m;
    std::vector<std::string> ended;
    files->on_offer([](const FileTransfer::Offer&) {});
    files->on_complete([&](const PeerId&, uint64_t, bool ok, const std::string& path) {
        EXPECT_FALSE(ok);
        const std::lock_guard<std::mutex> lock(m);
        ended.push_back(path);
    });
    ASSERT_OK(node.start());
    test::RawPeer raw(MessageType::FileChunk);
    raw.connect(node);

    raw.send(node, raw_offer(1, false, 5, {{"f", 5}}));
    EXPECT_EQ(raw.next(), raw_message(2, 1, {0})) << "ignored by the application: rejected";
    const auto id = files->send_file(raw.id(), src);
    ASSERT_OK(id);
    EXPECT_EQ(raw.next()[0], 1);
    EXPECT_EQ(raw.next(), raw_message(7, *id)) << "ignored by the receiver: taken back";
    const auto next = files->send_file(raw.id(), src);
    ASSERT_OK(next);
    EXPECT_EQ(raw.next()[0], 1);
    raw.send(node, raw_message(2, *next, {1}));
    EXPECT_EQ(raw.next()[0], 3);
    EXPECT_EQ(raw.next()[0], 4);
    EXPECT_EQ(raw.next(), raw_message(7, *next)) << "accepted, and then silence";
    EXPECT_TRUE(wait_for([&] { const std::lock_guard<std::mutex> lock(m); return ended.size() == 3; }));
    {
        const std::lock_guard<std::mutex> lock(m);
        EXPECT_EQ(ended, (std::vector<std::string>{"", src, src}));
    }
    node.stop();
    test::remove(src);
}

// A node stopped with transfers under way stops at once, leaves no temporary files, and transfers
// again once it is started again.
TEST(FilexferTest, StopsInTheMiddleAndStartsAgain) {
    const std::string src = librats_test::scratch_name("ft_mid_src"), dst = librats_test::scratch_name("ft_mid_dst");
    const std::string temps = librats_test::scratch_name("ft_mid_temp");
    const auto content = make_pattern(8 * 1024 * 1024);
    ASSERT_OK(test::write_file(src, content));
    Node receiver(listening_config());
    auto* receive = receiver.add_subsystem(std::make_unique<FileTransfer>(temps));
    std::atomic<int> accepted{0}, ok{0};
    std::atomic<bool> moving{false};
    receive->on_offer([&](const FileTransfer::Offer& o) {
        EXPECT_OK(receive->accept(o.from, o.id, dst + std::to_string(++accepted)));
    });
    receive->on_progress([&](const FileTransfer::Progress&) { moving = true; });
    receive->on_complete([&](const PeerId&, uint64_t, bool success, const std::string&) { if (success) ++ok; });
    for (int round = 0; round < 3; ++round) {
        SCOPED_TRACE(round);
        ASSERT_OK(receiver.start());
        Node sender(dialing_config());
        auto* send = sender.add_subsystem(std::make_unique<FileTransfer>("."));
        ASSERT_OK(sender.start());
        sender.connect("127.0.0.1", receiver.listen_port());
        ASSERT_TRUE(wait_for([&] { return sender.peer_count() == 1 && receiver.peer_count() == 1; }));
        moving = false;
        ok = 0;
        for (int i = 0; i < 3; ++i) ASSERT_OK(send->send_file(receiver.local_id(), src));
        ASSERT_TRUE(wait_for([&] { return moving.load(); }));
        if (round == 2) {
            EXPECT_TRUE(wait_for([&] { return ok == 3; }));
            EXPECT_EQ(read_all(dst + std::to_string(accepted)), content);
        }
        const auto before = std::chrono::steady_clock::now();
        if (round == 1) sender.stop();
        receiver.stop();
        EXPECT_LT(std::chrono::steady_clock::now() - before, 2s);
        EXPECT_TRUE(std::filesystem::is_empty(temps));
    }
    for (int i = 1; i <= accepted; ++i) test::remove(dst + std::to_string(i));
    test::remove(src);
    test::remove(temps);
}
