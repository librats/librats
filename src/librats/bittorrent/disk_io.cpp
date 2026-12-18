#include "librats/bittorrent/disk_io.h"

#include "librats/core/log.h"
#include "librats/crypto/digest.h"

#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <format>
#include <span>
#include <string_view>
#include <utility>

namespace librats::bittorrent {

using degitx::sys::File;
using degitx::sys::OpenMode;

ThreadedDiskIo::ThreadedDiskIo(const TorrentInfo& info, std::string save_path,
                               CompletionPoster poster, Config config)
    : files_(info.files())
    , piece_hashes_(info.piece_hashes())
    , save_path_(std::move(save_path))
    , poster_(std::move(poster))
    , ensured_(info.num_files(), 0) {
    const int n = (std::max)(1, config.num_threads);
    workers_.reserve(std::size_t(n));
    for (int i = 0; i < n; ++i) workers_.emplace_back([this] { worker_loop(); });
}

ThreadedDiskIo::~ThreadedDiskIo() {
    stop();
}

void ThreadedDiskIo::stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return;
        stopping_ = true;
    }
    cv_.notify_all();
    for (auto& t : workers_)
        if (t.joinable()) t.join();
    workers_.clear();
}

void ThreadedDiskIo::enqueue(std::function<void()> job) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) return;
        jobs_.push(std::move(job));
    }
    cv_.notify_one();
}

void ThreadedDiskIo::worker_loop() {
    for (;;) {
        std::function<void()> job;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return stopping_ || !jobs_.empty(); });
            if (stopping_ && jobs_.empty()) return;
            job = std::move(jobs_.front());
            jobs_.pop();
        }
        job();
    }
}

void ThreadedDiskIo::complete(std::function<void()> handler) {
    if (poster_) poster_(std::move(handler));
    else handler();
}

std::string ThreadedDiskIo::file_path(std::size_t file_index) const {
    return degitx::sys::join_path(save_path_, files_.file_at(file_index).path);
}

Status ThreadedDiskIo::ensure_file(std::size_t file_index) {
    std::lock_guard<std::mutex> lock(ensure_mutex_);
    if (ensured_[file_index]) return {};

    const std::string   path = file_path(file_index);
    const std::uint64_t size = std::uint64_t(files_.file_at(file_index).size);

    const std::string_view parent = degitx::sys::parent_path(path);
    if (!parent.empty()) DEGITX_TRY(degitx::sys::create_directories(parent));
    // What is there already is kept, and only made as long as the torrent says.
    DEGITX_TRY_ASSIGN(auto file, File::open(path, OpenMode::read_write));
    DEGITX_TRY_ASSIGN(const std::uint64_t have, file.size());
    if (have < size) {
        if (Status resized = file.resize(size); !resized)
            return std::move(resized).error().with_context("extending '{}' to {} bytes", path, size);
    }

    ensured_[file_index] = 1;
    return {};
}

Status ThreadedDiskIo::write_range(std::uint32_t piece, std::uint32_t offset, const Bytes& data) {
    const auto bytes = std::as_bytes(std::span(data));
    std::size_t in_pos = 0;
    for (const auto& s : files_.map_block(piece, offset, std::int64_t(data.size()))) {
        DEGITX_TRY(ensure_file(s.file_index));
        const std::string path = file_path(s.file_index);
        DEGITX_TRY_ASSIGN(auto file, File::open(path, OpenMode::read_write));
        const std::size_t size = std::size_t(s.size);
        if (Status written = file.write_at(std::uint64_t(s.offset), bytes.subspan(in_pos, size)); !written)
            return std::move(written).error().with_context("writing '{}'", path);
        in_pos += size;
    }
    if (in_pos != data.size()) return Error{Errc::invalid_argument, "the block is outside the torrent"};
    return {};
}

Status ThreadedDiskIo::read_range(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                                  Bytes& out, bool use_store) {
    out.assign(length, 0);
    const auto bytes = std::as_writable_bytes(std::span(out));
    std::size_t out_pos = 0;
    for (const auto& s : files_.map_block(piece, offset, std::int64_t(length))) {
        const std::string path = file_path(s.file_index);
        DEGITX_TRY_ASSIGN(const auto file, File::open(path, OpenMode::read));
        const std::size_t size = std::size_t(s.size);
        auto count = file.read_at(std::uint64_t(s.offset), bytes.subspan(out_pos, size));
        if (!count) return std::move(count).error().with_context("reading '{}'", path);
        if (*count != size)
            return Error{Errc::not_found, std::format("'{}' ends before byte {}", path,
                                                      std::uint64_t(s.offset) + size)};
        out_pos += size;
    }
    if (use_store) store_.overlay(piece, offset, out);
    return {};
}

void ThreadedDiskIo::async_read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                                DiskReadHandler handler) {
    enqueue([this, piece, offset, length, handler = std::move(handler)]() mutable {
        Bytes out;
        const Status read = read_range(piece, offset, length, out, /*use_store=*/true);
        if (!read) DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", read.error().message());
        complete([handler = std::move(handler), ok = read.has_value(), out = std::move(out)]() mutable {
            if (handler) handler(ok, std::move(out));
        });
    });
}

void ThreadedDiskIo::async_write(std::uint32_t piece, std::uint32_t offset, Bytes data,
                                 DiskWriteHandler handler) {
    // Park the block so reads/hashes see it before the write reaches disk, and
    // count it toward the pending-write total that drives backpressure (D-2).
    const std::size_t sz = data.size();
    store_.insert(piece, offset, data);
    queued_bytes_.fetch_add(sz, std::memory_order_relaxed);
    enqueue([this, piece, offset, sz, data = std::move(data), handler = std::move(handler)]() mutable {
        const Status written = write_range(piece, offset, data);
        if (!written) DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", written.error().message());
        store_.erase(piece, offset);
        queued_bytes_.fetch_sub(sz, std::memory_order_relaxed);
        complete([handler = std::move(handler), ok = written.has_value()]() mutable {
            if (handler) handler(ok);
        });
    });
}

void ThreadedDiskIo::async_hash(std::uint32_t piece, DiskHashHandler handler) {
    enqueue([this, piece, handler = std::move(handler)]() mutable {
        const std::uint32_t ps = files_.piece_size(piece);
        Bytes buf;
        const Status read = read_range(piece, 0, ps, buf, /*use_store=*/true);
        std::array<std::uint8_t, 20> digest{};
        if (read) digest = sha1(buf);
        else DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", read.error().message());
        complete([handler = std::move(handler), ok = read.has_value(), digest]() mutable {
            if (handler) handler(ok, digest);
        });
    });
}

void ThreadedDiskIo::async_check_files(Bitfield trusted_have, DiskCheckProgress progress,
                                       DiskCheckHandler handler) {
    enqueue([this, trusted_have = std::move(trusted_have), progress = std::move(progress),
             handler = std::move(handler)]() mutable {
        const std::uint32_t n = files_.num_pieces();
        const bool have_trust = trusted_have.size() == n;
        Bitfield have(n, false);

        for (std::uint32_t p = 0; p < n; ++p) {
            if (have_trust && trusted_have.get(p)) {
                have.set(p);  // fast resume: trust the saved bit, skip hashing
            } else {
                Bytes buf;
                // A missing or a short file is the ordinary case here: not downloaded yet.
                if (read_range(p, 0, files_.piece_size(p), buf, /*use_store=*/false)) {
                    const Sha1Digest digest = sha1(buf);
                    if (std::memcmp(digest.data(), piece_hashes_.data() + std::size_t(p) * 20, 20) == 0)
                        have.set(p);
                }
            }
            if (progress) {
                const std::uint32_t done = p + 1;
                complete([progress, done, n] { progress(done, n); });
            }
        }
        complete([handler = std::move(handler), have = std::move(have)]() mutable {
            if (handler) handler(std::move(have));
        });
    });
}

} // namespace librats::bittorrent
