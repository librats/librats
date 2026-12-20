#include <gtest/gtest.h>

#include <degitx/async/thread_pool.hpp>

#include "librats/bittorrent/disk_io.h"
#include "librats/bittorrent/torrent_info.h"
#include "bt_test_torrent.h"
#include "librats/crypto/digest.h"

#include "test_files.h"
#include "test_status.h"

#include <degitx/sys/file.hpp>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <future>
#include <string>

using namespace librats::bittorrent;
using librats::Bytes;

namespace {

namespace stdfs = std::filesystem;

/// Deterministic pseudo-random payload so tests are reproducible.
Bytes make_data(std::size_t n) {
    Bytes d(n);
    std::uint32_t x = 0x12345678u;
    for (std::size_t i = 0; i < n; ++i) {
        x = x * 1103515245u + 12345u;
        d[i] = std::uint8_t(x >> 16);
    }
    return d;
}

std::string piece_hashes_for(const Bytes& data, std::uint32_t piece_length) {
    std::string pieces;
    const std::size_t n = (data.size() + piece_length - 1) / piece_length;
    for (std::size_t p = 0; p < n; ++p) {
        const std::size_t off = p * piece_length;
        const std::size_t len = std::min<std::size_t>(piece_length, data.size() - off);
        auto h = librats::sha1(std::span{data.data() + off, len});
        pieces.append(reinterpret_cast<const char*>(h.data()), 20);
    }
    return pieces;
}

TorrentInfo single_file_info(const std::string& name, const Bytes& data, std::uint32_t plen) {
    const auto info = librats::test::single_file_info(name, std::int64_t(data.size()), plen,
                                                      piece_hashes_for(data, plen));
    return *TorrentInfo::from_info_dict(info, InfoHash{});
}

TorrentInfo multi_file_info(const std::string& name,
                            const std::vector<std::pair<std::string, std::int64_t>>& layout,
                            const Bytes& data, std::uint32_t plen) {
    std::vector<librats::test::InfoFile> files;
    for (const auto& [path, size] : layout) files.push_back({{path}, size});
    const auto info = librats::test::multi_file_info(name, files, plen,
                                                     piece_hashes_for(data, plen));
    return *TorrentInfo::from_info_dict(info, InfoHash{});
}

class BtDiskIo : public ::testing::Test {
protected:
    void SetUp() override {
        const auto* ti = ::testing::UnitTest::GetInstance()->current_test_info();
        dir_ = (stdfs::path(::testing::TempDir()) /
                ("librats_bt_" + std::string(ti->test_suite_name()) + "_" + ti->name())).string();
        std::error_code ec;
        stdfs::remove_all(dir_, ec);
        stdfs::create_directories(dir_, ec);
    }
    void TearDown() override {
        std::error_code ec;
        stdfs::remove_all(dir_, ec);
    }

    // Write the whole payload, block by block, blocking until each write lands.
    void write_all(DiskIo& disk, const TorrentInfo& info, const Bytes& data) {
        const std::uint32_t plen = info.piece_length();
        for (std::uint32_t p = 0; p < info.num_pieces(); ++p) {
            const std::uint32_t ps = info.piece_size(p);
            for (std::uint32_t off = 0; off < ps; off += kBlockSize) {
                const std::uint32_t len = std::min(kBlockSize, ps - off);
                const std::size_t abs = std::size_t(p) * plen + off;
                Bytes block(data.begin() + std::ptrdiff_t(abs),
                            data.begin() + std::ptrdiff_t(abs + len));
                std::promise<bool> done;
                disk.async_write(p, off, std::move(block), [&](bool ok) { done.set_value(ok); });
                ASSERT_TRUE(done.get_future().get());
            }
        }
    }

    std::string dir_;
    std::unique_ptr<degitx::async::ThreadPool> pool_ =
        degitx::async::ThreadPool::create({.workers = 2}).value();
};

} // namespace

TEST_F(BtDiskIo, SingleFileWriteReadHashCheck) {
    Bytes data = make_data(32768 * 2 + 5000);  // 3 pieces (2 full + short)
    TorrentInfo info = single_file_info("payload.bin", data, 32768);
    ThreadedDiskIo disk(*pool_, info, dir_);

    write_all(disk, info, data);

    // Read each piece back and compare to the source.
    for (std::uint32_t p = 0; p < info.num_pieces(); ++p) {
        const std::uint32_t ps = info.piece_size(p);
        std::promise<std::pair<bool, Bytes>> pr;
        disk.async_read(p, 0, ps, [&](bool ok, Bytes d) { pr.set_value({ok, std::move(d)}); });
        auto [ok, got] = pr.get_future().get();
        ASSERT_TRUE(ok) << "piece " << p;
        Bytes want(data.begin() + std::ptrdiff_t(std::size_t(p) * info.piece_length()),
                   data.begin() + std::ptrdiff_t(std::size_t(p) * info.piece_length() + ps));
        EXPECT_EQ(got, want) << "piece " << p;
    }

    // Hashes must match the metadata.
    for (std::uint32_t p = 0; p < info.num_pieces(); ++p) {
        std::promise<std::pair<bool, std::array<std::uint8_t, 20>>> pr;
        disk.async_hash(p, [&](bool ok, std::array<std::uint8_t, 20> h) { pr.set_value({ok, h}); });
        auto [ok, h] = pr.get_future().get();
        ASSERT_TRUE(ok) << "piece " << p;
        EXPECT_EQ(h, info.piece_hash(p)) << "piece " << p;
    }

    // check_files should report every piece present.
    std::promise<Bitfield> pr;
    disk.async_check_files(Bitfield{}, nullptr, [&](Bitfield have) { pr.set_value(std::move(have)); });
    Bitfield have = pr.get_future().get();
    EXPECT_EQ(have.count(), info.num_pieces());
}

TEST_F(BtDiskIo, MultiFileWritesToCorrectFiles) {
    Bytes data = make_data(35000);
    TorrentInfo info = multi_file_info(
        "mydir", {{"a.bin", 10000}, {"b.bin", 20000}, {"c.bin", 5000}}, data, 16384);
    ThreadedDiskIo disk(*pool_, info, dir_);

    write_all(disk, info, data);

    // Every piece verifies (pieces span file boundaries).
    std::promise<Bitfield> pr;
    disk.async_check_files(Bitfield{}, nullptr, [&](Bitfield have) { pr.set_value(std::move(have)); });
    EXPECT_EQ(pr.get_future().get().count(), info.num_pieces());

    // The bytes must have landed in the right files at the right offsets.
    auto read_file = [&](const std::string& rel) {
        std::ifstream f((stdfs::path(dir_) / rel).string(), std::ios::binary);
        return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    Bytes a = read_file("mydir/a.bin");
    Bytes b = read_file("mydir/b.bin");
    Bytes c = read_file("mydir/c.bin");
    ASSERT_EQ(a.size(), 10000u);
    ASSERT_EQ(b.size(), 20000u);
    ASSERT_EQ(c.size(), 5000u);
    EXPECT_TRUE(std::equal(a.begin(), a.end(), data.begin()));
    EXPECT_TRUE(std::equal(b.begin(), b.end(), data.begin() + 10000));
    EXPECT_TRUE(std::equal(c.begin(), c.end(), data.begin() + 30000));
}

TEST_F(BtDiskIo, CheckFilesDetectsMissingPieces) {
    Bytes data = make_data(16384 * 4);  // 4 pieces
    TorrentInfo info = single_file_info("f.bin", data, 16384);
    ThreadedDiskIo disk(*pool_, info, dir_);

    // Write only pieces 0 and 2.
    for (std::uint32_t p : {0u, 2u}) {
        const std::size_t abs = std::size_t(p) * info.piece_length();
        Bytes block(data.begin() + std::ptrdiff_t(abs),
                    data.begin() + std::ptrdiff_t(abs + info.piece_size(p)));
        std::promise<bool> done;
        disk.async_write(p, 0, std::move(block), [&](bool ok) { done.set_value(ok); });
        ASSERT_TRUE(done.get_future().get());
    }

    std::promise<Bitfield> pr;
    disk.async_check_files(Bitfield{}, nullptr, [&](Bitfield have) { pr.set_value(std::move(have)); });
    Bitfield have = pr.get_future().get();
    EXPECT_EQ(have.count(), 2u);
    EXPECT_TRUE(have.get(0));
    EXPECT_FALSE(have.get(1));
    EXPECT_TRUE(have.get(2));
    EXPECT_FALSE(have.get(3));
}

TEST_F(BtDiskIo, CheckFilesTrustsResumeBitsWithoutHashing) {
    Bytes data = make_data(16384 * 3);
    TorrentInfo info = single_file_info("f.bin", data, 16384);
    ThreadedDiskIo disk(*pool_, info, dir_);

    // Nothing is on disk, but a trusted-have with all bits set is taken at face
    // value (fast resume) — no read, no hash.
    Bitfield trusted(info.num_pieces(), true);
    std::promise<Bitfield> pr;
    disk.async_check_files(trusted, nullptr, [&](Bitfield have) { pr.set_value(std::move(have)); });
    EXPECT_EQ(pr.get_future().get().count(), info.num_pieces());
}

TEST_F(BtDiskIo, ProgressReportsEveryPiece) {
    Bytes data = make_data(16384 * 3);
    TorrentInfo info = single_file_info("f.bin", data, 16384);
    ThreadedDiskIo disk(*pool_, info, dir_);

    std::atomic<std::uint32_t> last{0};
    std::promise<Bitfield> pr;
    disk.async_check_files(Bitfield{},
                           [&](std::uint32_t done, std::uint32_t total) {
                               EXPECT_EQ(total, info.num_pieces());
                               last = done;
                           },
                           [&](Bitfield have) { pr.set_value(std::move(have)); });
    pr.get_future().get();
    EXPECT_EQ(last.load(), info.num_pieces());
}

// Sizes were 32-bit on Windows: a file past 2 GiB looked missing there, so the first block
// written after a restart created it anew and lost all that had been downloaded.
TEST_F(BtDiskIo, KeepsWhatIsThereOfAFilePastTwoGiB) {
    constexpr std::uint32_t kPiece = 1u << 20;
    constexpr std::int64_t  kSize  = (std::int64_t{3} << 30) + 5;
    constexpr std::size_t   kPieces = std::size_t((kSize + kPiece - 1) / kPiece);
    const Bytes first = make_data(kPiece);
    std::string pieces = piece_hashes_for(first, kPiece);
    pieces.resize(kPieces * 20);  // the hashes of the others do not matter
    const TorrentInfo info = *TorrentInfo::from_info_dict(
        librats::test::single_file_info("film.mkv", kSize, kPiece, pieces), InfoHash{});

    const std::string path = dir_ + "/film.mkv";
    {
        auto file = degitx::sys::File::open(path, degitx::sys::OpenMode::write);
        ASSERT_OK(file);
        if (const librats::Status resized = file->resize(std::uint64_t(kSize)); !resized)
            GTEST_SKIP() << "cannot create a 3 GiB file here: " << resized.error().message();
        ASSERT_OK(file->write_at(0, std::as_bytes(std::span(first))));
    }

    ThreadedDiskIo disk(*pool_, info, dir_);
    std::promise<bool> written;
    disk.async_write(1, 0, make_data(kBlockSize), [&](bool ok) { written.set_value(ok); });
    ASSERT_TRUE(written.get_future().get());

    std::promise<std::array<std::uint8_t, 20>> hashed;
    disk.async_hash(0, [&](bool, std::array<std::uint8_t, 20> h) { hashed.set_value(h); });
    EXPECT_EQ(hashed.get_future().get(), info.piece_hash(0));
    EXPECT_EQ(degitx::sys::file_info(path)->size, std::uint64_t(kSize));
}

// What is already there longer than the torrent says is left alone, what is shorter is extended.
TEST_F(BtDiskIo, ExtendsAShortFileAndKeepsItsStart) {
    const Bytes data = make_data(40000);
    const TorrentInfo info = single_file_info("payload.bin", data, 16384);
    const std::string path = dir_ + "/payload.bin";
    ASSERT_OK(librats::test::write_file(path, {data.data(), 16384}));

    ThreadedDiskIo disk(*pool_, info, dir_);
    std::promise<bool> written;
    disk.async_write(2, 0, Bytes(data.begin() + 32768, data.end()), [&](bool ok) { written.set_value(ok); });
    ASSERT_TRUE(written.get_future().get());

    Bytes expected(data.begin(), data.begin() + 16384);
    expected.resize(32768, 0);
    expected.insert(expected.end(), data.begin() + 32768, data.end());
    EXPECT_EQ(librats::test::read_file(path), expected);
}

// A torrent removed is not waited for: what it had asked to be written is written all the same, and
// nobody is called.
TEST_F(BtDiskIo, FinishesItsWritesWithoutItsOwner) {
    const Bytes data = make_data(16384 * 8);
    const TorrentInfo info = single_file_info("f.bin", data, 16384);
    std::atomic<int> told{0};
    std::promise<void> go;
    std::shared_future<void> started = go.get_future().share();
    for (int i = 0; i < 2; ++i) pool_->submit([started] { started.wait(); });  // both workers
    {
        ThreadedDiskIo disk(*pool_, info, dir_);
        for (std::uint32_t p = 0; p < 8; ++p)
            disk.async_write(p, 0, Bytes(data.data() + p * 16384, data.data() + (p + 1) * 16384),
                             [&](bool) { ++told; });
        EXPECT_EQ(disk.queued_write_bytes(), data.size());
    }
    go.set_value();
    pool_.reset();  // does what it was given first
    EXPECT_EQ(librats::test::read_file(dir_ + "/f.bin"), data);
    EXPECT_EQ(told.load(), 0);
}

// A check of a large torrent takes the pool in steps, and ends with its torrent.
TEST_F(BtDiskIo, ACheckLetsOthersInAndEndsWithItsOwner) {
    constexpr std::uint32_t kPiece = 1u << 20;
    const Bytes data = make_data(kPiece * 32);
    const TorrentInfo info = single_file_info("f.bin", data, kPiece);
    ASSERT_OK(librats::test::write_file(dir_ + "/f.bin", data));
    const auto one = degitx::async::ThreadPool::create({.workers = 1}).value();
    std::atomic<std::uint32_t> checked{0};
    std::promise<void> done;
    auto held = std::make_shared<int>(0);  // for as long as there is work for this torrent
    const std::weak_ptr<int> working = held;
    {
        ThreadedDiskIo disk(*one, info, dir_,
                            [held = std::move(held)](std::function<void()> tell) { tell(); });
        std::promise<void> stepped;
        std::shared_future<void> first = stepped.get_future().share();
        disk.async_check_files(Bitfield{},
                               [&, first](std::uint32_t piece, std::uint32_t) {
                                   first.wait();
                                   checked = piece;
                               },
                               nullptr);
        one->submit([&] { done.set_value(); });  // after the first step
        stepped.set_value();
        done.get_future().wait();
        EXPECT_LE(checked.load(), 8u) << "the whole torrent went first";
    }
    std::promise<void> left;
    one->submit([&] { left.set_value(); });  // after the step that was next
    left.get_future().wait();
    EXPECT_TRUE(working.expired()) << "checked to the end for nobody";
}
