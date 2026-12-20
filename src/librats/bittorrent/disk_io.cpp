#include "librats/bittorrent/disk_io.h"

#include "librats/bittorrent/file_storage.h"
#include "librats/bittorrent/store_buffer.h"
#include "librats/core/log.h"
#include "librats/core/result.h"
#include "librats/crypto/digest.h"

#include <degitx/async/thread_pool.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <atomic>
#include <format>
#include <mutex>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace librats::bittorrent {

namespace sys = degitx::sys;

namespace {

// What a check reads before others have their turn on the pool: a large torrent takes minutes.
constexpr std::uint64_t kCheckStep = std::uint64_t{4} * 1024 * 1024;

} // namespace

struct ThreadedDiskIo::Files : std::enable_shared_from_this<Files> {
    Files(degitx::async::ThreadPool& on, const TorrentInfo& info, std::string path,
          CompletionPoster to)
        : pool(&on),
          layout(info.files()),
          piece_hashes(info.piece_hashes()),
          save_path(std::move(path)),
          poster(std::move(to)),
          ensured(info.num_files(), false) {}

    // Runs `job(files)` on the pool.
    template <class Job>
    void submit(Job job) {
        // By pointer: a job with its data is more than the pool takes in place.
        pool->submit([files = shared_from_this(), job = std::make_unique<Job>(std::move(job))] {
            (*job)(*files);
        });
    }

    void complete(std::function<void()> handler) const {
        if (abandoned.load()) {
            return;
        }
        if (poster) {
            poster(std::move(handler));
        } else {
            handler();
        }
    }

    [[nodiscard]] std::string path_of(std::size_t file) const {
        return sys::join_path(save_path, layout.file_at(file).path);
    }

    Status ensure(std::size_t file);
    Status write(std::uint32_t piece, std::uint32_t offset, const Bytes& data);
    // With `pending`, what is still waiting to be written is read as if it were. Errc::not_found if
    // a file is missing or too short.
    Status read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length, Bytes& out,
                bool pending) const;

    degitx::async::ThreadPool* pool;
    const FileStorage layout;
    const Bytes piece_hashes; // SHA-1s, 20 bytes each
    const std::string save_path;
    const CompletionPoster poster;
    StoreBuffer store; // blocks on their way to the disk
    std::atomic<std::size_t> queued_bytes{0};
    std::atomic<bool> abandoned{false}; // nobody is there to be told

    std::mutex mutex;
    std::vector<bool> ensured; // by file: there, and as long as it should be
};

// Makes the file if it is not there, and as long as the torrent says. What is there is kept.
Status ThreadedDiskIo::Files::ensure(std::size_t file) {
    const std::lock_guard lock(mutex);
    if (ensured[file]) {
        return {};
    }
    const std::string path = path_of(file);
    const auto size = static_cast<std::uint64_t>(layout.file_at(file).size);
    if (const std::string_view parent = sys::parent_path(path); !parent.empty()) {
        DEGITX_TRY(sys::create_directories(parent));
    }
    DEGITX_TRY_ASSIGN(auto opened, sys::File::open(path, sys::OpenMode::read_write));
    DEGITX_TRY_ASSIGN(const std::uint64_t have, opened.size());
    if (have < size) {
        if (Status resized = opened.resize(size); !resized) {
            return std::move(resized).error().with_context("extending '{}' to {} bytes", path,
                                                           size);
        }
    }
    ensured[file] = true;
    return {};
}

Status ThreadedDiskIo::Files::write(std::uint32_t piece, std::uint32_t offset, const Bytes& data) {
    auto rest = std::as_bytes(std::span(data));
    for (const auto& part : layout.map_block(piece, offset, std::ssize(data))) {
        DEGITX_TRY(ensure(part.file_index));
        const std::string path = path_of(part.file_index);
        DEGITX_TRY_ASSIGN(auto file, sys::File::open(path, sys::OpenMode::read_write));
        const auto size = static_cast<std::size_t>(part.size);
        if (Status written =
                file.write_at(static_cast<std::uint64_t>(part.offset), rest.first(size));
            !written) {
            return std::move(written).error().with_context("writing '{}'", path);
        }
        rest = rest.subspan(size);
    }
    if (!rest.empty()) {
        return Error{Errc::invalid_argument, "the block is outside the torrent"};
    }
    return {};
}

Status ThreadedDiskIo::Files::read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                                   Bytes& out, bool pending) const {
    out.assign(length, 0);
    auto rest = std::as_writable_bytes(std::span(out));
    for (const auto& part : layout.map_block(piece, offset, length)) {
        const std::string path = path_of(part.file_index);
        DEGITX_TRY_ASSIGN(const auto file, sys::File::open(path, sys::OpenMode::read));
        const auto from = static_cast<std::uint64_t>(part.offset);
        const auto size = static_cast<std::size_t>(part.size);
        auto count = file.read_at(from, rest.first(size));
        if (!count) {
            return std::move(count).error().with_context("reading '{}'", path);
        }
        if (*count != size) {
            return Error{Errc::not_found,
                         std::format("'{}' ends before byte {}", path, from + size)};
        }
        rest = rest.subspan(size);
    }
    if (pending) {
        store.overlay(piece, offset, out);
    }
    return {};
}

ThreadedDiskIo::ThreadedDiskIo(degitx::async::ThreadPool& pool, const TorrentInfo& info,
                               std::string save_path, CompletionPoster poster)
    : files_(std::make_shared<Files>(pool, info, std::move(save_path), std::move(poster))) {}

ThreadedDiskIo::~ThreadedDiskIo() {
    files_->abandoned.store(true);
}

std::size_t ThreadedDiskIo::queued_write_bytes() const noexcept {
    return files_->queued_bytes.load();
}

void ThreadedDiskIo::async_read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                                DiskReadHandler handler) {
    files_->submit([=, handler = std::move(handler)](Files& files) {
        if (files.abandoned.load()) {
            return;
        }
        Bytes data;
        const Status read = files.read(piece, offset, length, data, /*pending=*/true);
        if (!read) {
            DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", read.error().message());
        }
        files.complete([handler, ok = read.has_value(), data = std::move(data)]() mutable {
            if (handler) {
                handler(ok, std::move(data));
            }
        });
    });
}

void ThreadedDiskIo::async_write(std::uint32_t piece, std::uint32_t offset, Bytes data,
                                 DiskWriteHandler handler) {
    // Seen by reads and hashes from now on, before it is on the disk.
    files_->store.insert(piece, offset, data);
    files_->queued_bytes.fetch_add(data.size());
    files_->submit([=, data = std::move(data), handler = std::move(handler)](Files& files) {
        const Status written = files.write(piece, offset, data);
        if (!written) {
            DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", written.error().message());
        }
        files.store.erase(piece, offset);
        files.queued_bytes.fetch_sub(data.size());
        files.complete([handler, ok = written.has_value()] {
            if (handler) {
                handler(ok);
            }
        });
    });
}

void ThreadedDiskIo::async_hash(std::uint32_t piece, DiskHashHandler handler) {
    files_->submit([=, handler = std::move(handler)](Files& files) {
        if (files.abandoned.load()) {
            return;
        }
        Bytes data;
        const Status read =
            files.read(piece, 0, files.layout.piece_size(piece), data, /*pending=*/true);
        std::array<std::uint8_t, 20> digest{};
        if (read) {
            digest = sha1(data);
        } else {
            DEGITX_LOG_ERROR(kLogBtDisk, "✗ {}", read.error().message());
        }
        files.complete([handler, ok = read.has_value(), digest] {
            if (handler) {
                handler(ok, digest);
            }
        });
    });
}

// A check under way, done in steps that each submit the next.
struct ThreadedDiskIo::Check {
    Bitfield trusted;
    DiskCheckProgress progress;
    DiskCheckHandler handler;
    Bitfield have;
    std::uint32_t next = 0;

    void operator()(Files& files) {
        const std::uint32_t pieces = files.layout.num_pieces();
        Bytes data;
        for (std::uint64_t bytes = 0; next < pieces && bytes < kCheckStep; ++next) {
            if (files.abandoned.load()) {
                return;
            }
            if (trusted.size() == pieces && trusted.get(next)) {
                have.set(next);
            } else {
                const std::uint32_t size = files.layout.piece_size(next);
                bytes += size;
                // A missing or a short file is the ordinary case here: not downloaded yet.
                if (files.read(next, 0, size, data, /*pending=*/false) &&
                    std::ranges::equal(
                        sha1(data),
                        std::span(files.piece_hashes).subspan(std::size_t{next} * 20, 20))) {
                    have.set(next);
                }
            }
            if (progress) {
                files.complete([tell = progress, done = next + 1, pieces] { tell(done, pieces); });
            }
        }
        if (next < pieces) {
            files.submit(std::move(*this));
            return;
        }
        files.complete([tell = std::move(handler), all = std::move(have)]() mutable {
            if (tell) {
                tell(std::move(all));
            }
        });
    }
};

void ThreadedDiskIo::async_check_files(Bitfield trusted_have, DiskCheckProgress progress,
                                       DiskCheckHandler handler) {
    files_->submit(Check{.trusted = std::move(trusted_have),
                         .progress = std::move(progress),
                         .handler = std::move(handler),
                         .have = Bitfield(files_->layout.num_pieces(), false)});
}

} // namespace librats::bittorrent
