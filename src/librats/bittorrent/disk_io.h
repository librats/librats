#pragma once

// DiskIo: the pieces of a torrent in its files, and the boundary between the network thread and
// the file system.
//
// The engine never blocks on the disk: it asks for reads, writes, hashes and checks, and is called
// back with the result. DiskIo is an interface so that a torrent can be tested against one in
// memory.
//
// ThreadedDiskIo does the work on a thread pool it shares with the other torrents: the files are on
// the same disks, and a torrent with threads of its own would cost two for as long as it seeds.
//
// Results are handed to a CompletionPoster, which takes them to the owner's thread. Without one the
// handlers run on the pool's.
//
// Offsets are relative to the piece; FileStorage::map_block() says which files that is.

#include "librats/bittorrent/bitfield.h"
#include "librats/bittorrent/torrent_info.h"
#include "librats/core/bytes.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace degitx::async {
class ThreadPool;
} // namespace degitx::async

namespace librats::bittorrent {

// Takes a completion to the owner's thread.
using CompletionPoster = std::function<void(std::function<void()>)>;

using DiskReadHandler = std::function<void(bool ok, Bytes data)>;
using DiskWriteHandler = std::function<void(bool ok)>;
using DiskHashHandler = std::function<void(bool ok, std::array<std::uint8_t, 20> sha1)>;
using DiskCheckProgress = std::function<void(std::uint32_t piece, std::uint32_t total)>;
using DiskCheckHandler = std::function<void(Bitfield have)>;

class DiskIo {
public:
    DiskIo() = default;
    DiskIo(const DiskIo&) = delete;
    DiskIo& operator=(const DiskIo&) = delete;
    DiskIo(DiskIo&&) = delete;
    DiskIo& operator=(DiskIo&&) = delete;

    // Nothing is called back any more. Writes asked for are still done; nobody waits for them.
    virtual ~DiskIo() = default;

    virtual void async_read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                            DiskReadHandler handler) = 0;

    virtual void async_write(std::uint32_t piece, std::uint32_t offset, Bytes data,
                             DiskWriteHandler handler) = 0;

    // The SHA-1 of a whole piece, for the caller to compare.
    virtual void async_hash(std::uint32_t piece, DiskHashHandler handler) = 0;

    // Which pieces are on the disk already. Those set in `trusted_have` are believed (fast resume),
    // the others are read and hashed. `progress`, if any, is called after every piece.
    virtual void async_check_files(Bitfield trusted_have, DiskCheckProgress progress,
                                   DiskCheckHandler handler) = 0;

    // Bytes taken for writing that are not on the disk yet. A torrent asks its peers for no more
    // blocks while this is high, or a fast network would fill the memory ahead of a slow disk.
    [[nodiscard]] virtual std::size_t queued_write_bytes() const noexcept { return 0; }
};

class ThreadedDiskIo final : public DiskIo {
public:
    // The pool must outlive what was asked for, which may be after this object is gone.
    ThreadedDiskIo(degitx::async::ThreadPool& pool, const TorrentInfo& info, std::string save_path,
                   CompletionPoster poster = {});
    ThreadedDiskIo(const ThreadedDiskIo&) = delete;
    ThreadedDiskIo& operator=(const ThreadedDiskIo&) = delete;
    ThreadedDiskIo(ThreadedDiskIo&&) = delete;
    ThreadedDiskIo& operator=(ThreadedDiskIo&&) = delete;
    ~ThreadedDiskIo() override;

    void async_read(std::uint32_t piece, std::uint32_t offset, std::uint32_t length,
                    DiskReadHandler handler) override;
    void async_write(std::uint32_t piece, std::uint32_t offset, Bytes data,
                     DiskWriteHandler handler) override;
    void async_hash(std::uint32_t piece, DiskHashHandler handler) override;
    void async_check_files(Bitfield trusted_have, DiskCheckProgress progress,
                           DiskCheckHandler handler) override;
    [[nodiscard]] std::size_t queued_write_bytes() const noexcept override;

private:
    struct Files;
    struct Check;

    std::shared_ptr<Files> files_; // the jobs' too
};

} // namespace librats::bittorrent
