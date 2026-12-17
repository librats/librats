#include "librats/subsystems/file_transfer.h"
#include "librats/crypto/digest.h"
#include "librats/node/node_context.h"
#include "librats/util/fs.h"
#include "librats/core/log.h"

#include <algorithm>
#include <cstring>
#include <format>
#include <span>
#include <vector>

namespace librats {

namespace {

enum : uint8_t {
    OP_OFFER = 1, OP_RESPONSE = 2, OP_CHUNK = 3, OP_FILE_END = 4,
    OP_PROGRESS = 5, OP_COMPLETE = 6, OP_CANCEL = 7, OP_PAUSE = 8, OP_RESUME = 9,
};

void put_u16(Bytes& b, uint16_t v) {
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}
void put_u32(Bytes& b, uint32_t v) { for (int i = 3; i >= 0; --i) b.push_back((v >> (i * 8)) & 0xFF); }
void put_u64(Bytes& b, uint64_t v) { for (int i = 7; i >= 0; --i) b.push_back((v >> (i * 8)) & 0xFF); }

struct Reader {
    const uint8_t* p;
    const uint8_t* end;
    bool ok = true;
    uint8_t  u8()  { if (p >= end) { ok = false; return 0; } return *p++; }
    uint16_t u16() { if (end - p < 2) { ok = false; return 0; } const auto v = static_cast<uint16_t>((p[0] << 8) | p[1]); p += 2; return v; }
    uint32_t u32() { if (end - p < 4) { ok = false; return 0; } uint32_t v = 0; for (int i = 0; i < 4; ++i) v = (v << 8) | *p++; return v; }
    uint64_t u64() { if (end - p < 8) { ok = false; return 0; } uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | *p++; return v; }
    ByteView bytes(size_t n) { if (size_t(end - p) < n) { ok = false; return {}; } ByteView v(p, n); p += n; return v; }
    ByteView rest() { ByteView v(p, size_t(end - p)); p = end; return v; }
    size_t   remaining() const { return size_t(end - p); }
};

// Smallest possible OFFER manifest entry on the wire: [path_len:u16][size:u64]
// with a zero-length path.
constexpr uint64_t kMinManifestEntry = 2 + 8;

// Recursively collect regular files under abs_dir, recording POSIX relative paths.
void scan_directory(const std::string& abs_dir, const std::string& rel_prefix,
                    std::vector<FileTransfer::FileEntry>& files, std::vector<std::string>& sources) {
    std::vector<DirectoryEntry> entries;
    if (!list_directory(abs_dir.c_str(), entries)) return;
    for (const auto& e : entries) {
        const std::string rel = rel_prefix.empty() ? e.name : rel_prefix + "/" + e.name;
        if (e.is_directory) {
            scan_directory(e.path, rel, files, sources);
        } else {
            const int64_t sz = get_file_size(e.path.c_str());
            files.push_back({rel, sz > 0 ? static_cast<uint64_t>(sz) : 0});
            sources.push_back(e.path);
        }
    }
}

} // namespace

// A relative path coming from a peer must not escape the destination directory.
bool FileTransfer::is_safe_relative_path(const std::string& p) {
    if (p.empty()) return false;
    if (p.front() == '/' || p.front() == '\\') return false;
    if (p.size() >= 2 && p[1] == ':') return false;  // Windows drive letter
    size_t start = 0;
    for (size_t i = 0; i <= p.size(); ++i) {
        if (i == p.size() || p[i] == '/' || p[i] == '\\') {
            std::string comp = p.substr(start, i - start);
            if (comp.empty() || comp == "." || comp == "..") return false;
            start = i + 1;
        }
    }
    return true;
}

FileTransfer::FileTransfer(std::string temp_dir) { config_.temp_directory = std::move(temp_dir); }
FileTransfer::FileTransfer(Config config) : config_(std::move(config)) {}
FileTransfer::~FileTransfer() { stop(); }

void FileTransfer::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    network_->on(MessageType::FileChunk,
                 [this](const Peer& peer, ByteView payload) { on_message(peer, payload); });
    network_->on_peer_disconnected([this](const PeerId& id, CloseReason) {
        // Fail every in-flight transfer with the departed peer and reclaim temps.
        std::vector<std::shared_ptr<Outgoing>> out;
        std::vector<std::shared_ptr<Incoming>> in;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& [tid, t] : outgoing_) if (t->peer == id) out.push_back(t);
            auto pit = incoming_.find(id);
            if (pit != incoming_.end())
                for (auto& [tid, t] : pit->second) in.push_back(t);
        }
        for (auto& t : out) finish_outgoing(t, false);
        for (auto& t : in)  finish_incoming(t, false, "peer disconnected");
    });
}

Status FileTransfer::start() {
    if (running_.exchange(true)) return {};
    const uint32_t n = std::max<uint32_t>(1, config_.worker_threads);
    for (uint32_t i = 0; i < n; ++i) workers_.emplace_back(&FileTransfer::worker_loop, this);
    const uint32_t d = std::max<uint32_t>(1, config_.disk_threads);
    for (uint32_t i = 0; i < d; ++i) disk_workers_.emplace_back(&FileTransfer::disk_worker_loop, this);
    maintenance_thread_ = std::thread(&FileTransfer::maintenance_loop, this);
    return {};
}

void FileTransfer::stop() {
    if (!running_.exchange(false)) return;

    queue_cv_.notify_all();
    maintenance_cv_.notify_all();
    disk_cv_.notify_all();

    // Wake any worker blocked on a transfer's window/wait so run_send returns.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& [id, t] : outgoing_) { std::lock_guard<std::mutex> lk(t->mtx); t->status = State::Cancelled; t->cv.notify_all(); }
    }
    for (auto& w : workers_) if (w.joinable()) w.join();
    workers_.clear();
    // Join the disk pool before dropping any Incoming, so no writer touches a temp
    // file while ~Incoming reclaims it.
    for (auto& w : disk_workers_) if (w.joinable()) w.join();
    disk_workers_.clear();
    if (maintenance_thread_.joinable()) maintenance_thread_.join();

    // Drop remaining transfers. ~Incoming closes any open handle and reclaims
    // un-finalized temp files.
    std::unordered_map<PeerId, std::unordered_map<uint64_t, std::shared_ptr<Incoming>>, PeerId::Hash> in;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        outgoing_.clear();
        in.swap(incoming_);
    }
    in.clear();
}

FileTransfer::Stats FileTransfer::stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

// ── lookups ───────────────────────────────────────────────────────────────────

std::shared_ptr<FileTransfer::Outgoing> FileTransfer::find_own_outgoing(uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = outgoing_.find(id);
    return it == outgoing_.end() ? nullptr : it->second;
}

std::shared_ptr<FileTransfer::Outgoing> FileTransfer::find_outgoing(const PeerId& peer, uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = outgoing_.find(id);
    if (it == outgoing_.end()) return nullptr;
    // The id alone found it; the peer is what proves the sender is entitled to it.
    // Outgoing ids come from one node-wide counter, so a peer that never received
    // this id can still name it — and every control opcode below would otherwise
    // act on a stranger's transfer.
    return it->second->peer == peer ? it->second : nullptr;
}

std::shared_ptr<FileTransfer::Incoming> FileTransfer::find_incoming(const PeerId& peer, uint64_t id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto pit = incoming_.find(peer);
    if (pit == incoming_.end()) return nullptr;
    auto it = pit->second.find(id);
    return it == pit->second.end() ? nullptr : it->second;
}

// ── small senders ─────────────────────────────────────────────────────────────

void FileTransfer::send_simple(const PeerId& peer, uint8_t op, uint64_t id) {
    Bytes m; m.push_back(op); put_u64(m, id); send_to(peer, m);
}
void FileTransfer::send_complete(const PeerId& peer, uint64_t id, bool ok) {
    Bytes m; m.push_back(OP_COMPLETE); put_u64(m, id); m.push_back(ok ? 1 : 0); send_to(peer, m);
}

// ── Sender: build + offer ───────────────────────────────────────────────────

Result<uint64_t> FileTransfer::send_file(const PeerId& to, const std::string& path) {
    if (!is_file(path.c_str()))
        return Error{Errc::not_found, std::format("'{}' is not a file", path)};
    const int64_t size = get_file_size(path.c_str());
    if (size < 0) return Error{Errc::io_error, std::format("cannot read the size of '{}'", path)};

    auto t = std::make_shared<Outgoing>();
    t->peer = to;
    t->name = get_filename_from_path(path.c_str());
    t->root = path;
    t->is_directory = false;
    t->files.push_back({t->name, static_cast<uint64_t>(size)});
    t->sources.push_back(path);
    t->total_bytes = static_cast<uint64_t>(size);
    return start_send(std::move(t));
}

Result<uint64_t> FileTransfer::send_directory(const PeerId& to, const std::string& dir_path) {
    if (!is_directory(dir_path.c_str()))
        return Error{Errc::not_found, std::format("'{}' is not a directory", dir_path)};

    auto t = std::make_shared<Outgoing>();
    t->name = get_filename_from_path(dir_path.c_str());
    t->root = dir_path;
    t->is_directory = true;
    scan_directory(dir_path, "", t->files, t->sources);
    for (const auto& f : t->files) t->total_bytes += f.size;
    t->peer = to;
    return start_send(std::move(t));
}

uint64_t FileTransfer::start_send(std::shared_ptr<Outgoing> t) {
    const uint64_t id = next_id_.fetch_add(1);
    t->id = id;
    t->last_activity = std::chrono::steady_clock::now();
    t->status = State::Pending;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        outgoing_.emplace(id, t);
    }

    Bytes m;
    m.push_back(OP_OFFER);
    put_u64(m, id);
    m.push_back(t->is_directory ? 1 : 0);
    put_u64(m, t->total_bytes);
    put_u16(m, static_cast<uint16_t>(t->name.size()));
    m.insert(m.end(), t->name.begin(), t->name.end());
    put_u32(m, static_cast<uint32_t>(t->files.size()));
    for (const auto& f : t->files) {
        put_u16(m, static_cast<uint16_t>(f.relative_path.size()));
        m.insert(m.end(), f.relative_path.begin(), f.relative_path.end());
        put_u64(m, f.size);
    }
    send_to(t->peer, m);
    DEGITX_LOG_INFO(kLogFileTransfer, "Offering {}{}' ({} file(s), {} B) [{}]",
                    (t->is_directory ? "directory '" : "file '"), t->name,
                    t->files.size(), t->total_bytes, id);
    return id;
}

void FileTransfer::queue_send(uint64_t id) {
    { std::lock_guard<std::mutex> lk(queue_mutex_); send_queue_.push(id); }
    queue_cv_.notify_one();
}

void FileTransfer::worker_loop() {
    while (running_.load()) {
        uint64_t id;
        {
            std::unique_lock<std::mutex> lk(queue_mutex_);
            queue_cv_.wait(lk, [this] { return !running_.load() || !send_queue_.empty(); });
            if (!running_.load()) return;
            id = send_queue_.front();
            send_queue_.pop();
        }
        auto t = find_own_outgoing(id);  // id came from our queue, not from a peer
        if (!t) continue;
        {
            std::lock_guard<std::mutex> lk(t->mtx);
            // Another worker owns it. That worker may already be on its way out of
            // run_send — it saw a pause that a resume has since undone — and would
            // then never look at the status again, so the wakeup is handed to it
            // rather than dropped.
            if (t->worker_active) { t->rerun = true; continue; }
            t->worker_active = true;
        }
        for (;;) {
            run_send(t);
            std::lock_guard<std::mutex> lk(t->mtx);
            if (!t->rerun || !running_.load()) { t->worker_active = false; t->rerun = false; break; }
            t->rerun = false;
        }
    }
}

void FileTransfer::run_send(const std::shared_ptr<Outgoing>& t) {
    // One send buffer reused for every chunk: the fixed CHUNK header is written in
    // place and the file data is read straight into the bytes that follow it, so a
    // chunk's payload is never copied between the disk read and the wire (the only
    // remaining copies are the transport's own framing + encryption). Reusing the
    // buffer also drops the per-chunk allocation.
    constexpr size_t kChunkHeader = 1 + 8 + 4 + 8;  // op + id + file_index + offset
    Bytes m;
    m.reserve(kChunkHeader + config_.chunk_size);

    // The source file is held open across all of its chunks (one open()/close()
    // per file instead of one per chunk) and read sequentially straight into the
    // reused send buffer.
    FileStream fp;
    size_t     open_idx = SIZE_MAX;

    while (running_.load()) {
        size_t      file_index;
        uint64_t    offset, file_size;
        std::string source;
        bool        seed_hash = false;
        {
            std::unique_lock<std::mutex> lk(t->mtx);
            if (t->status != State::Active) return;       // paused / cancelled / done
            if (t->cur_file >= t->files.size()) break;     // all data streamed
            file_index = t->cur_file;
            offset     = t->cur_offset;
            file_size  = t->files[file_index].size;
            source     = t->sources[file_index];
            if (t->hash_file != file_index) {
                t->hash.reset();
                // Resumed: the digest still has to cover the bytes the receiver
                // already has, which this send is about to skip over. hash_file is
                // the claim "this context already covers that prefix", so it is
                // published only once the seed below has actually finished: the
                // seed loop bails out on a pause, and claiming the file here would
                // make the resumed send skip the reseed and stream the tail into a
                // digest that never absorbed the head.
                seed_hash = offset > 0;
                if (!seed_hash) t->hash_file = file_index;
            }
        }

        if (seed_hash) {
            // Hashed into a local context and only then handed over: the transfer's
            // mutex is what the reactor thread takes to deliver acks and cancels, and
            // a multi-gigabyte prefix read is not something to hold it across.
            degitx::crypto::Sha256 seed;
            FileStream hp;
            std::vector<uint8_t> buf(64 * 1024);
            bool ok = hp.open_read(source.c_str());
            uint64_t left = offset;
            while (ok && left > 0) {
                {
                    std::lock_guard<std::mutex> lk(t->mtx);
                    if (t->status != State::Active) return;
                    // Hashing a multi-gigabyte prefix outlasts the idle timeout, and
                    // the maintenance thread cannot tell that work from silence.
                    t->last_activity = std::chrono::steady_clock::now();
                }
                if (!running_.load()) return;
                const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), left));
                if (hp.read(buf.data(), want) != want) { ok = false; break; }
                seed.update(std::as_bytes(std::span{buf.data(), want}));
                left -= want;
            }
            if (!ok) {
                DEGITX_LOG_ERROR(kLogFileTransfer, "cannot hash the first {} B of {}", offset,
                                 source);
                send_complete(t->peer, t->id, false);
                finish_outgoing(t, false);
                return;
            }
            std::lock_guard<std::mutex> lk(t->mtx);
            t->hash = seed;
            t->hash_file = file_index;
        }

        // Empty file: no chunks, just the per-file SHA (of the empty input).
        if (file_size == 0) {
            const Sha256Digest digest = sha256(std::span<const uint8_t>{});
            Bytes fe; fe.push_back(OP_FILE_END); put_u64(fe, t->id);
            put_u32(fe, static_cast<uint32_t>(file_index));
            fe.insert(fe.end(), digest.begin(), digest.end());
            send_to(t->peer, fe);
            fp.close(); open_idx = SIZE_MAX;
            std::lock_guard<std::mutex> lk(t->mtx);
            t->cur_file++; t->cur_offset = 0; t->files_done++;
            continue;
        }

        // (Re)open the source when we start a new file, seeking to the resume offset.
        if (open_idx != file_index) {
            fp.close();
            if (!fp.open_read(source.c_str()) || !fp.seek(offset)) {
                DEGITX_LOG_ERROR(kLogFileTransfer, "open/seek error on {} at {}", source, offset);
                send_complete(t->peer, t->id, false);
                finish_outgoing(t, false);
                return;
            }
            open_idx = file_index;
        }

        const uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(config_.chunk_size, file_size - offset));
        m.clear();
        m.push_back(OP_CHUNK);
        put_u64(m, t->id);
        put_u32(m, static_cast<uint32_t>(file_index));
        put_u64(m, offset);
        m.resize(kChunkHeader + want);  // no realloc: capacity was reserved up front
        if (fp.read(m.data() + kChunkHeader, want) != want) {
            DEGITX_LOG_ERROR(kLogFileTransfer, "read error on {} at {}", source, offset);
            send_complete(t->peer, t->id, false);
            finish_outgoing(t, false);
            return;
        }
        send_to(t->peer, m);

        bool file_done = false;
        Sha256Digest digest{};
        {
            std::lock_guard<std::mutex> lk(t->mtx);
            t->hash.update(std::as_bytes(std::span{m.data() + kChunkHeader, want}));
            t->cur_offset += want;
            t->bytes_done += want;
            t->last_activity = std::chrono::steady_clock::now();
            if (t->cur_offset >= file_size) {
                digest = to_uint8(t->hash.finish());
                t->cur_file++; t->cur_offset = 0; t->files_done++;
                file_done = true;
            }
        }
        { std::lock_guard<std::mutex> lk(stats_mutex_); stats_.bytes_sent += want; }

        if (file_done) {
            Bytes e; e.push_back(OP_FILE_END); put_u64(e, t->id);
            put_u32(e, static_cast<uint32_t>(file_index));
            e.insert(e.end(), digest.begin(), digest.end());
            send_to(t->peer, e);
        }
        emit_progress(t);

        // Backpressure: stay within `window_bytes` of the receiver's last ack.
        std::unique_lock<std::mutex> lk(t->mtx);
        while (running_.load() && t->status == State::Active &&
               t->bytes_done - t->acked >= config_.window_bytes) {
            t->cv.wait_for(lk, std::chrono::milliseconds(200));
        }
    }
    // All data streamed; the transfer stays Active until the receiver's COMPLETE
    // arrives (handled on the reactor thread), which calls finish_outgoing().
}

void FileTransfer::finish_outgoing(const std::shared_ptr<Outgoing>& t, bool success) {
    bool cancelled;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished) return;
        t->finished = true;
        cancelled = (t->status == State::Cancelled);
        if (!cancelled)
            t->status = success ? State::Completed : State::Failed;
        t->cv.notify_all();
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        outgoing_.erase(t->id);
    }
    { std::lock_guard<std::mutex> lk(stats_mutex_); success ? ++stats_.completed : ++stats_.failed; }
    emit_progress(t);
    if (cancelled)      DEGITX_LOG_INFO(kLogFileTransfer, "Send [{}] cancelled", t->id);
    else if (success)   DEGITX_LOG_INFO(kLogFileTransfer, "Send [{}] completed ({})", t->id, t->root);
    else                DEGITX_LOG_WARN(kLogFileTransfer, "Send [{}] failed", t->id);
    if (complete_handler_) complete_handler_(t->peer, t->id, success, t->root);
}

// ── Receiver ──────────────────────────────────────────────────────────────────

namespace {
Error no_transfer(uint64_t id) {
    return Error{Errc::not_found, std::format("no transfer {} with that peer", id)};
}
} // namespace

Status FileTransfer::accept(const PeerId& from, uint64_t id, const std::string& dest_path) {
    return accept_impl(from, id, dest_path, std::string());
}

Status FileTransfer::accept_resume(const PeerId& from, uint64_t id, const std::string& dest_path,
                                   const std::string& partial_path) {
    if (partial_path.empty()) return Error{Errc::invalid_argument, "no partial file to resume from"};
    // The partial cannot be the destination itself: finalizing clears whatever sits
    // at the destination before moving the verified bytes into place, which with
    // one path for both would delete the very file that just passed the hash.
    if (partial_path == dest_path)
        return Error{Errc::invalid_argument, "the partial file must not be the destination"};
    auto t = find_incoming(from, id);
    if (!t) return no_transfer(id);
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        // Single file only: the offset on the wire names one position in the
        // stream, and only a one-file transfer has an unambiguous one.
        if (t->is_directory || t->files.size() != 1)
            return Error{Errc::unsupported, "only a single-file transfer can be resumed"};
    }
    return accept_impl(from, id, dest_path, partial_path);
}

Status FileTransfer::accept_impl(const PeerId& from, uint64_t id, const std::string& dest_path,
                                 const std::string& partial_path) {
    auto t = find_incoming(from, id);
    if (!t) return no_transfer(id);
    bool empty_transfer = false;
    uint64_t resume_from = 0;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->status != State::Pending)
            return Error{Errc::invalid_state, std::format("transfer {} was answered already", id)};
        t->dest_root = dest_path;
        for (size_t i = 0; i < t->files.size(); ++i) {
            IncomingFile& f = t->files[i];
            f.final_path = t->is_directory ? combine_paths(dest_path, f.relative_path) : dest_path;
            // Transfer ids are only unique per sender (every node's first offer is
            // id 1), so the sender's PeerId is what keeps two peers' temp files
            // apart. Use the full hex: short_hex() is 32 bits, which a peer could
            // grind a keypair to collide with on purpose.
            //
            // A resuming caller supplies the path instead, because the name above
            // changes with every new offer and so can never be found again.
            f.temp_path  = partial_path.empty()
                ? combine_paths(config_.temp_directory,
                                from.to_hex() + "." + std::to_string(id) + "."
                                    + std::to_string(i) + ".part")
                : partial_path;
            f.keep_partial = !partial_path.empty();
        }
        if (!partial_path.empty() && !t->files.empty()) {
            IncomingFile& f = t->files[0];
            const int64_t have = get_file_size(partial_path.c_str());
            // A partial as long as the offered file is not a prefix to continue —
            // it is a finished download of something else, or wreckage. Start over.
            if (have > 0 && static_cast<uint64_t>(have) < f.size) {
                resume_from   = static_cast<uint64_t>(have);
                f.resume_offset = resume_from;
                f.enqueued    = resume_from;
                f.received    = resume_from;
                f.temp_created = true;
                t->bytes_done = resume_from;
                t->last_ack   = resume_from;
            }
        }
        t->status = State::Active;
        t->last_activity = std::chrono::steady_clock::now();
        empty_transfer = t->files.empty();
    }
    create_directories(config_.temp_directory.c_str());
    if (!partial_path.empty()) {
        const std::string parent = get_parent_directory(partial_path.c_str());
        if (!parent.empty()) create_directories(parent.c_str());
    }
    if (t->is_directory) create_directories(dest_path.c_str());

    // The offset rides on the accept, so one round trip still starts the stream.
    // It is appended rather than always present: a sender from before this existed
    // reads the three fields it knows and ignores the tail.
    Bytes m; m.push_back(OP_RESPONSE); put_u64(m, id); m.push_back(1);
    if (resume_from > 0) put_u64(m, resume_from);
    send_to(from, m);
    if (resume_from > 0)
        DEGITX_LOG_INFO(kLogFileTransfer, "Accepted transfer [{}] -> {}, resuming at {} B", id,
                        dest_path, resume_from);
    else
        DEGITX_LOG_INFO(kLogFileTransfer, "Accepted transfer [{}] -> {}", id, dest_path);

    if (empty_transfer) {  // e.g. an empty directory: done immediately
        send_complete(from, id, true);
        finish_incoming(t, true, "");
    }
    return {};
}

Status FileTransfer::reject(const PeerId& from, uint64_t id) {
    auto t = find_incoming(from, id);
    if (!t) return no_transfer(id);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto pit = incoming_.find(from);
        if (pit != incoming_.end()) pit->second.erase(id);
    }
    Bytes m; m.push_back(OP_RESPONSE); put_u64(m, id); m.push_back(0); send_to(from, m);
    if (complete_handler_) complete_handler_(from, id, false, "");
    return {};
}

// ── Receive-side disk writer (off the reactor thread) ─────────────────────────
//
// The reactor validates a chunk and pushes it into t->wq; the writer pool drains
// that queue on its own thread. `t->out`, `t->hash`, `t->out_idx` and
// `t->hashing_file` are writer-thread-only: a transfer's `scheduled` flag keeps
// exactly one worker draining it at a time, so these need no lock even though the
// worker touches them outside t->mtx.

FileTransfer::Incoming::~Incoming() {
    out.close();  // must precede the temp-file delete on Windows (can't unlink an open file)
    // keep_partial is the point of accept_resume(): the bytes received so far are
    // what the next attempt continues from, so a failure must leave them alone.
    for (auto& f : files)
        if (f.temp_created && !f.finalized && !f.keep_partial) delete_file(f.temp_path.c_str());
}

void FileTransfer::schedule_writer(const std::shared_ptr<Incoming>& t) {
    { std::lock_guard<std::mutex> lk(disk_mutex_); disk_ready_.push(t); }
    disk_cv_.notify_one();
}

void FileTransfer::disk_worker_loop() {
    while (running_.load()) {
        std::shared_ptr<Incoming> t;
        {
            std::unique_lock<std::mutex> lk(disk_mutex_);
            disk_cv_.wait(lk, [this] { return !running_.load() || !disk_ready_.empty(); });
            if (!running_.load()) return;
            t = std::move(disk_ready_.front());
            disk_ready_.pop();
        }
        if (t) drain_writes(t);
    }
}

void FileTransfer::drain_writes(const std::shared_ptr<Incoming>& t) {
    for (;;) {
        WriteJob job;
        {
            std::lock_guard<std::mutex> lk(t->mtx);
            if (t->finished) {                       // torn down elsewhere: drop pending work
                std::queue<WriteJob> empty; t->wq.swap(empty);
                t->queued_bytes = 0; t->scheduled = false;
                return;
            }
            if (t->wq.empty()) { t->scheduled = false; return; }
            job = std::move(t->wq.front());
            t->wq.pop();
        }
        if (job.is_file_end) process_file_end(t, job);
        else                 process_data(t, job);
    }
}

// Writer thread: (re)start the running digest for `fidx`. The SHA-256 covers the
// whole file rather than the session, so a resumed transfer has to fold in the
// prefix already on disk before the first new chunk is hashed.
bool FileTransfer::begin_hash(const std::shared_ptr<Incoming>& t, uint32_t fidx,
                              const std::string& path, uint64_t prefix) {
    t->hash.reset();
    t->hashing_file = static_cast<int>(fidx);
    if (prefix == 0) return true;

    FileStream in;
    if (!in.open_read(path.c_str())) return false;
    std::vector<uint8_t> buf(64 * 1024);
    uint64_t left = prefix;
    while (left > 0) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), left));
        if (in.read(buf.data(), want) != want) return false;
        t->hash.update(std::as_bytes(std::span{buf.data(), want}));
        left -= want;
        // Same reason as on the send side: this is work, and the maintenance thread
        // would otherwise read the whole read as a dead link.
        std::lock_guard<std::mutex> lk(t->mtx);
        t->last_activity = std::chrono::steady_clock::now();
    }
    return true;
}

void FileTransfer::process_data(const std::shared_ptr<Incoming>& t, WriteJob& job) {
    const uint32_t fidx = job.fidx;
    std::string temp_path;
    uint64_t resume_offset = 0;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished || fidx >= t->files.size()) return;
        temp_path = t->files[fidx].temp_path;
        resume_offset = t->files[fidx].resume_offset;
    }

    // Seed the digest before anything is written, so a partial that cannot be read
    // fails here instead of at the SHA check after the whole download. Such a
    // partial is not worth keeping either — drop it so the next attempt is clean.
    if (t->hashing_file != static_cast<int>(fidx) && !begin_hash(t, fidx, temp_path, resume_offset)) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "transfer {}: cannot read the partial {}", t->id,
                         temp_path);
        { std::lock_guard<std::mutex> lk(t->mtx); t->files[fidx].keep_partial = false; }
        send_complete(t->peer, t->id, false);
        finish_incoming(t, false, "cannot read the partial file");
        return;
    }

    // Open the temp file once per file, then write sequentially at the given offset.
    if (t->out_idx != fidx) {
        t->out.close();
        // Writes are positioned, never truncating, so anything left at this path
        // would survive under the new data and be renamed into place with a tail
        // that is not ours. A transfer starting at zero starts from no file at all.
        if (resume_offset == 0 && file_exists(temp_path.c_str())) delete_file(temp_path.c_str());
        if (!t->out.open_write(temp_path.c_str())) {
            send_complete(t->peer, t->id, false);
            finish_incoming(t, false, "cannot create temp file");
            return;
        }
        t->out_idx = fidx;
        { std::lock_guard<std::mutex> lk(t->mtx); t->files[fidx].temp_created = true; }
    }

    if (!t->out.write_at(job.offset, job.data.data(), job.data.size())) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "transfer {}: disk write failed", t->id);
        send_complete(t->peer, t->id, false);
        finish_incoming(t, false, "failed to write chunk to disk");
        return;
    }
    t->hash.update(std::as_bytes(std::span{job.data}));

    const uint64_t ack_interval =
        std::min<uint64_t>(config_.progress_interval, std::max<uint32_t>(1, config_.window_bytes / 2));
    bool send_ack = false; uint64_t ack_bytes = 0;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        IncomingFile& f = t->files[fidx];
        f.received += job.data.size();
        t->bytes_done += job.data.size();
        if (t->queued_bytes >= job.data.size()) t->queued_bytes -= job.data.size();
        t->last_activity = std::chrono::steady_clock::now();
        // Ack on the byte threshold, and always once a file's data is fully on disk
        // (keeps the sender's window moving across file boundaries).
        if (f.received >= f.size || t->bytes_done - t->last_ack >= ack_interval) {
            t->last_ack = t->bytes_done; ack_bytes = t->bytes_done; send_ack = true;
        }
    }
    { std::lock_guard<std::mutex> lk(stats_mutex_); stats_.bytes_received += job.data.size(); }

    if (send_ack) { Bytes m; m.push_back(OP_PROGRESS); put_u64(m, t->id); put_u64(m, ack_bytes); send_to(t->peer, m); }
    emit_progress(t);
}

void FileTransfer::process_file_end(const std::shared_ptr<Incoming>& t, WriteJob& job) {
    const uint32_t fidx = job.fidx;
    std::string final_path, temp_path, rel;
    uint64_t fsize = 0, resume_offset = 0;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished || fidx >= t->files.size()) return;
        IncomingFile& f = t->files[fidx];
        if (f.finalized) return;
        final_path = f.final_path; temp_path = f.temp_path; rel = f.relative_path; fsize = f.size;
        resume_offset = f.resume_offset;
    }

    // Whole-file SHA-256 over exactly the bytes on disk — the ones this session
    // wrote plus, on a resumed transfer, the prefix it started from (a file with
    // no data — an empty file — hashes the empty input).
    if (t->hashing_file != static_cast<int>(fidx) && !begin_hash(t, fidx, temp_path, resume_offset)) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "transfer {}: cannot read the partial {}", t->id,
                         temp_path);
        { std::lock_guard<std::mutex> lk(t->mtx); t->files[fidx].keep_partial = false; }
        send_complete(t->peer, t->id, false);
        finish_incoming(t, false, "cannot read the partial file");
        return;
    }
    const Sha256Digest local = to_uint8(t->hash.finish());
    t->hashing_file = -1;
    if (config_.verify_integrity && std::memcmp(local.data(), job.sha, local.size()) != 0) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "SHA-256 mismatch for {} on transfer {}", rel, t->id);
        // Whatever is on disk is provably not this file, so a resumable partial is
        // dropped here rather than kept: continuing from bytes that already failed
        // the check can only fail it again, every attempt, forever.
        { std::lock_guard<std::mutex> lk(t->mtx); t->files[fidx].keep_partial = false; }
        send_complete(t->peer, t->id, false);
        finish_incoming(t, false, "SHA-256 mismatch");
        return;
    }

    // Close the temp handle before moving it into place (Windows can't rename an
    // open file).
    if (t->out_idx == fidx) { t->out.close(); t->out_idx = SIZE_MAX; }

    const std::string parent = get_parent_directory(final_path.c_str());
    if (!parent.empty()) create_directories(parent.c_str());
    // Never when the partial IS the destination (accept_resume() refuses that, but
    // the delete is the one step here that destroys verified bytes).
    if (temp_path != final_path && file_exists(final_path.c_str()))
        delete_file(final_path.c_str());

    bool ok;
    if (fsize == 0) {
        ok = create_file_with_size(final_path.c_str(), 0);
        if (file_exists(temp_path.c_str())) delete_file(temp_path.c_str());
    } else {
        ok = rename_file(temp_path.c_str(), final_path.c_str());
        if (!ok) {  // rename fails across volumes; fall back to copy + delete
            ok = copy_file(temp_path.c_str(), final_path.c_str());
            if (ok) delete_file(temp_path.c_str());
        }
    }
    if (!ok) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "cannot place file {}", final_path);
        send_complete(t->peer, t->id, false);
        finish_incoming(t, false, "cannot write destination file");
        return;
    }

    bool all_done = false;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        IncomingFile& f = t->files[fidx];
        f.finalized = true;
        t->files_done++;
        all_done = true;
        for (const auto& ff : t->files) if (!ff.finalized) { all_done = false; break; }
    }
    emit_progress(t);

    if (all_done) {
        send_complete(t->peer, t->id, true);
        finish_incoming(t, true, "");
    }
}

void FileTransfer::finish_incoming(const std::shared_ptr<Incoming>& t, bool success, const std::string& error) {
    std::string dest;
    bool cancelled;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished) return;
        t->finished = true;
        cancelled = (t->status == State::Cancelled);
        if (!cancelled)
            t->status = success ? State::Completed : State::Failed;
        dest = t->dest_root;
        // Partial temp files are reclaimed by ~Incoming, once the disk writer has
        // released its handle — deleting here could race an in-flight write.
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto pit = incoming_.find(t->peer);
        if (pit != incoming_.end()) pit->second.erase(t->id);
    }
    { std::lock_guard<std::mutex> lk(stats_mutex_); success ? ++stats_.completed : ++stats_.failed; }
    emit_progress(t);
    if (cancelled)        DEGITX_LOG_INFO(kLogFileTransfer, "Receive [{}] cancelled", t->id);
    else if (success)     DEGITX_LOG_INFO(kLogFileTransfer, "Receive [{}] completed -> {}", t->id, dest);
    else if (error.empty()) DEGITX_LOG_WARN(kLogFileTransfer, "Receive [{}] failed", t->id);
    else                  DEGITX_LOG_WARN(kLogFileTransfer, "Receive [{}] failed: {}", t->id, error);
    if (complete_handler_) complete_handler_(t->peer, t->id, success, dest);
}

// ── Message dispatch (reactor thread) ────────────────────────────────────────

void FileTransfer::on_message(const Peer& peer, ByteView payload) {
    Reader r{payload.data(), payload.data() + payload.size()};
    const uint8_t op = r.u8();
    const PeerId from = peer.id();

    switch (op) {
        case OP_OFFER: {
            const uint64_t id    = r.u64();
            const bool     is_dir = r.u8() != 0;
            const uint64_t total = r.u64();
            const uint16_t nlen  = r.u16();
            ByteView nm = r.bytes(nlen);
            const uint32_t count = r.u32();
            if (!r.ok) return;
            // `count` is the peer's word. Reserving on it directly lets a ~30-byte
            // message ask for hundreds of GB; the resulting bad_alloc/length_error
            // would unwind out of the reactor thread, which has no handler above it,
            // and abort the process. Reject a count the rest of the payload cannot
            // possibly hold, then cap the speculative reserve so memory stays
            // proportional to the entries actually parsed.
            if (static_cast<uint64_t>(count) * kMinManifestEntry > r.remaining()) {
                DEGITX_LOG_WARN(kLogFileTransfer, "Dropping offer {} from {}: manifest claims {} "
                                "file(s) but only {} B remain", id,
                                from.short_hex(), count, r.remaining());
                return;
            }
            std::string name(reinterpret_cast<const char*>(nm.data()), nm.size());
            std::vector<FileEntry> files;
            files.reserve(std::min<uint32_t>(count, 4096));
            for (uint32_t i = 0; i < count; ++i) {
                const uint16_t plen = r.u16();
                ByteView pb = r.bytes(plen);
                const uint64_t sz = r.u64();
                if (!r.ok) return;
                files.push_back({std::string(reinterpret_cast<const char*>(pb.data()), pb.size()), sz});
            }
            handle_offer(from, id, is_dir, total, std::move(name), std::move(files));
            return;
        }
        case OP_RESPONSE: {
            const uint64_t id = r.u64();
            const uint8_t accepted = r.u8();
            if (!r.ok) return;
            // A receiver continuing an interrupted download appends the offset it
            // already has; anything older sends nothing and gets the whole file.
            uint64_t start = 0;
            if (r.remaining() >= 8) { const uint64_t v = r.u64(); if (r.ok) start = v; }
            auto t = find_outgoing(from, id);
            if (!t) return;
            if (!accepted) { finish_outgoing(t, false); return; }
            {
                std::lock_guard<std::mutex> lk(t->mtx);
                if (t->status == State::Pending) t->status = State::Active;
                // Only from a standing start, and only for a single file: a second
                // RESPONSE arriving mid-transfer must not rewind the stream, and the
                // offset names a position that only a one-file transfer has.
                if (start > 0 && !t->is_directory && t->files.size() == 1
                    && t->cur_file == 0 && t->cur_offset == 0 && start < t->files[0].size) {
                    t->cur_offset = start;
                    t->bytes_done = start;
                    t->acked      = start;
                    DEGITX_LOG_INFO(kLogFileTransfer, "Send [{}] resuming at {} B", id, start);
                }
                t->last_activity = std::chrono::steady_clock::now();
            }
            queue_send(id);
            return;
        }
        case OP_CHUNK: {
            const uint64_t id     = r.u64();
            const uint32_t fidx   = r.u32();
            const uint64_t offset = r.u64();
            ByteView data = r.rest();
            if (!r.ok) return;
            handle_chunk(from, id, fidx, offset, data);
            return;
        }
        case OP_FILE_END: {
            const uint64_t id   = r.u64();
            const uint32_t fidx = r.u32();
            ByteView sha = r.bytes(degitx::crypto::Sha256::kDigestSize);
            if (!r.ok) return;
            handle_file_end(from, id, fidx, sha.data());
            return;
        }
        case OP_PROGRESS: {
            const uint64_t id = r.u64();
            const uint64_t received = r.u64();
            if (!r.ok) return;
            auto t = find_outgoing(from, id);
            if (!t) return;
            { std::lock_guard<std::mutex> lk(t->mtx); t->acked = received; t->last_activity = std::chrono::steady_clock::now(); }
            t->cv.notify_all();
            return;
        }
        case OP_COMPLETE: {
            const uint64_t id = r.u64();
            const uint8_t ok = r.u8();
            if (!r.ok) return;
            if (auto t = find_outgoing(from, id)) finish_outgoing(t, ok != 0);
            return;
        }
        case OP_CANCEL: {
            const uint64_t id = r.u64();
            if (!r.ok) return;
            if (auto t = find_outgoing(from, id)) {
                { std::lock_guard<std::mutex> lk(t->mtx); t->status = State::Cancelled; t->cv.notify_all(); }
                finish_outgoing(t, false);
            }
            if (auto t = find_incoming(from, id)) {
                { std::lock_guard<std::mutex> lk(t->mtx); t->status = State::Cancelled; }
                finish_incoming(t, false, "cancelled by peer");
            }
            return;
        }
        case OP_PAUSE: {
            const uint64_t id = r.u64();
            if (!r.ok) return;
            if (auto t = find_outgoing(from, id)) { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Active) t->status = State::Paused; t->cv.notify_all(); }
            if (auto t = find_incoming(from, id)) { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Active) t->status = State::Paused; }
            return;
        }
        case OP_RESUME: {
            const uint64_t id = r.u64();
            if (!r.ok) return;
            if (auto t = find_outgoing(from, id)) {
                bool requeue = false;
                { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Paused) { t->status = State::Active; t->last_activity = std::chrono::steady_clock::now(); requeue = true; } t->cv.notify_all(); }
                if (requeue) queue_send(id);
            }
            if (auto t = find_incoming(from, id)) { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Paused) { t->status = State::Active; t->last_activity = std::chrono::steady_clock::now(); } }
            return;
        }
        default: return;
    }
}

void FileTransfer::handle_offer(const PeerId& from, uint64_t id, bool is_dir, uint64_t total,
                                std::string name, std::vector<FileEntry> files) {
    if (find_incoming(from, id)) return;  // duplicate offer

    // Validate every peer-supplied relative path in a directory manifest before
    // it can be used to build a destination path.
    if (is_dir) {
        for (const auto& f : files) {
            if (!is_safe_relative_path(f.relative_path)) {
                DEGITX_LOG_WARN(kLogFileTransfer, "Rejecting offer {} from {}: unsafe path in "
                                "manifest ('{}')", id, from.short_hex(),
                                f.relative_path);
                Bytes m; m.push_back(OP_RESPONSE); put_u64(m, id); m.push_back(0); send_to(from, m);
                return;
            }
        }
    }

    auto t = std::make_shared<Incoming>();
    t->id = id; t->peer = from; t->name = std::move(name); t->is_directory = is_dir;
    t->last_activity = std::chrono::steady_clock::now();
    t->files.reserve(files.size());
    for (auto& f : files) {
        IncomingFile inf; inf.relative_path = f.relative_path; inf.size = f.size;
        t->files.push_back(std::move(inf));
    }
    Offer offer{from, id, t->name, total, is_dir, std::move(files)};
    { std::lock_guard<std::mutex> lock(mutex_); incoming_[from].emplace(id, t); }

    if (offer_handler_) offer_handler_(offer);
    else                static_cast<void>(reject(from, id));  // no handler → auto-reject (it was just filed)
}

// Reactor thread: validate ordering + copy the chunk into the transfer's write
// queue, then hand it to the disk-writer pool. No disk I/O or hashing happens
// here — those would block the reactor, which serves every peer on this shard.
void FileTransfer::handle_chunk(const PeerId& from, uint64_t id, uint32_t fidx, uint64_t offset,
                                ByteView data) {
    auto t = find_incoming(from, id);
    if (!t) return;

    std::string fail;
    bool need_schedule = false;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished) return;
        if (t->status != State::Active && t->status != State::Paused) return;
        if (fidx >= t->files.size() || fidx != t->recv_file) {
            fail = "out-of-order file index";
        } else {
            IncomingFile& f = t->files[fidx];
            // A sender from before resume existed answers the request by streaming
            // from the top. Nothing of this session is on disk yet at that point, so
            // the partial is simply dropped and the file starts over: a resume that
            // did not happen, not a failed transfer.
            if (offset == 0 && f.resume_offset > 0 && f.enqueued == f.resume_offset
                && f.received == f.resume_offset) {
                DEGITX_LOG_INFO(kLogFileTransfer, "transfer {}: peer restarted from zero; "
                                "discarding the {} B partial", id,
                                f.resume_offset);
                t->bytes_done -= std::min<uint64_t>(t->bytes_done, f.resume_offset);
                t->last_ack = t->bytes_done;
                f.resume_offset = 0;
                f.enqueued = 0;
                f.received = 0;
            }
            if (offset != f.enqueued)                fail = "out-of-order chunk offset";
            else if (offset + data.size() > f.size)  fail = "chunk exceeds declared file size";
            else {
                WriteJob job;
                job.fidx = fidx; job.offset = offset; job.data = data.to_bytes();
                f.enqueued += data.size();
                t->queued_bytes += data.size();
                t->last_activity = std::chrono::steady_clock::now();
                t->wq.push(std::move(job));
                if (!t->scheduled) { t->scheduled = true; need_schedule = true; }
            }
        }
    }
    if (!fail.empty()) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "transfer {}: {}", id, fail);
        send_complete(from, id, false);
        finish_incoming(t, false, fail);
        return;
    }
    if (need_schedule) schedule_writer(t);
}

void FileTransfer::handle_file_end(const PeerId& from, uint64_t id, uint32_t fidx, const uint8_t* sha) {
    auto t = find_incoming(from, id);
    if (!t) return;
    std::string fail;
    bool need_schedule = false;
    {
        std::lock_guard<std::mutex> lk(t->mtx);
        if (t->finished || fidx >= t->files.size()) return;
        if (fidx != t->recv_file) {
            fail = "file-end out of order";
        } else {
            IncomingFile& f = t->files[fidx];
            if (f.enqueued != f.size) {       // all of the file's data must be queued first
                fail = "file-end before all data";
            } else {
                WriteJob job;
                job.fidx = fidx; job.is_file_end = true;
                std::memcpy(job.sha, sha, sizeof(job.sha));
                t->wq.push(std::move(job));
                t->recv_file++;               // subsequent chunks belong to the next file
                if (!t->scheduled) { t->scheduled = true; need_schedule = true; }
            }
        }
    }
    if (!fail.empty()) {
        DEGITX_LOG_ERROR(kLogFileTransfer, "transfer {}: {}", id, fail);
        send_complete(from, id, false);
        finish_incoming(t, false, fail);
        return;
    }
    if (need_schedule) schedule_writer(t);
}

// ── Control API (works from either side) ──────────────────────────────────────

Status FileTransfer::cancel(const PeerId& peer, uint64_t id) {
    bool acted = false;
    bool found = false;
    if (auto t = find_outgoing(peer, id)) {
        found = true;
        { std::lock_guard<std::mutex> lk(t->mtx); if (!t->finished) { t->status = State::Cancelled; t->cv.notify_all(); acted = true; } }
        if (acted) { send_simple(t->peer, OP_CANCEL, id); finish_outgoing(t, false); }
    }
    if (auto t = find_incoming(peer, id)) {
        found = true;
        bool a = false;
        { std::lock_guard<std::mutex> lk(t->mtx); if (!t->finished) { t->status = State::Cancelled; a = true; } }
        if (a) { send_simple(peer, OP_CANCEL, id); finish_incoming(t, false, "cancelled"); acted = true; }
    }
    if (acted) return {};
    if (!found) return no_transfer(id);
    return Error{Errc::invalid_state, std::format("transfer {} has finished", id)};
}

Status FileTransfer::pause(const PeerId& peer, uint64_t id) {
    bool found = false;
    if (auto t = find_outgoing(peer, id)) {
        found = true;
        bool ok = false;
        { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Active) { t->status = State::Paused; ok = true; t->cv.notify_all(); } }
        if (ok) { send_simple(t->peer, OP_PAUSE, id); return {}; }
    }
    if (auto t = find_incoming(peer, id)) {
        found = true;
        bool ok = false;
        { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Active) { t->status = State::Paused; ok = true; } }
        if (ok) { send_simple(peer, OP_PAUSE, id); return {}; }
    }
    if (!found) return no_transfer(id);
    return Error{Errc::invalid_state, std::format("transfer {} is not running", id)};
}

Status FileTransfer::resume(const PeerId& peer, uint64_t id) {
    bool found = false;
    if (auto t = find_outgoing(peer, id)) {
        found = true;
        bool ok = false;
        { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Paused) { t->status = State::Active; t->last_activity = std::chrono::steady_clock::now(); ok = true; t->cv.notify_all(); } }
        if (ok) { send_simple(t->peer, OP_RESUME, id); queue_send(id); return {}; }
    }
    if (auto t = find_incoming(peer, id)) {
        found = true;
        bool ok = false;
        { std::lock_guard<std::mutex> lk(t->mtx); if (t->status == State::Paused) { t->status = State::Active; t->last_activity = std::chrono::steady_clock::now(); ok = true; } }
        if (ok) { send_simple(peer, OP_RESUME, id); return {}; }
    }
    if (!found) return no_transfer(id);
    return Error{Errc::invalid_state, std::format("transfer {} is not paused", id)};
}

// ── Progress callbacks ────────────────────────────────────────────────────────

void FileTransfer::emit_progress(const std::shared_ptr<Outgoing>& t) {
    if (!progress_handler_) return;
    const auto now = std::chrono::steady_clock::now();
    Progress p;
    { std::lock_guard<std::mutex> lk(t->mtx);
      t->rate.sample(t->bytes_done, now);
      p.id = t->id; p.peer = t->peer; p.direction = Direction::Sending; p.status = t->status;
      p.bytes_transferred = t->bytes_done; p.total_bytes = t->total_bytes;
      p.files_completed = t->files_done; p.total_files = static_cast<uint32_t>(t->files.size());
      t->rate.fill(p, t->bytes_done, t->total_bytes, now); }
    progress_handler_(p);
}

void FileTransfer::emit_progress(const std::shared_ptr<Incoming>& t) {
    if (!progress_handler_) return;
    const auto now = std::chrono::steady_clock::now();
    Progress p;
    { std::lock_guard<std::mutex> lk(t->mtx);
      uint64_t total = 0; for (auto& f : t->files) total += f.size;
      t->rate.sample(t->bytes_done, now);
      p.id = t->id; p.peer = t->peer; p.direction = Direction::Receiving; p.status = t->status;
      p.bytes_transferred = t->bytes_done; p.total_bytes = total;
      p.files_completed = t->files_done; p.total_files = static_cast<uint32_t>(t->files.size());
      t->rate.fill(p, t->bytes_done, total, now); }
    progress_handler_(p);
}

// ── Maintenance: idle timeout + purge ────────────────────────────────────────

void FileTransfer::maintenance_loop() {
    while (running_.load()) {
        {
            std::unique_lock<std::mutex> lk(maintenance_mutex_);
            maintenance_cv_.wait_for(lk, std::chrono::seconds(2), [this] { return !running_.load(); });
        }
        if (!running_.load()) return;

        const auto now = std::chrono::steady_clock::now();

        // Two deadlines, because Pending and Active are waiting on different
        // things. An Active transfer is waiting on the wire, so silence means the
        // link is gone. A Pending one is waiting on the far side's application to
        // answer the offer, which legitimately takes longer than a network
        // round-trip — the app may be prompting a user or sitting behind a busy
        // event loop. Sharing one deadline meant an offer nobody had answered yet
        // was killed as if the peer had vanished.
        const uint32_t idle_timeout  = config_.transfer_timeout_secs;
        const uint32_t offer_timeout = config_.offer_timeout_secs;

        std::vector<std::shared_ptr<Outgoing>> out;
        std::vector<std::shared_ptr<Incoming>> in;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& [id, t] : outgoing_) out.push_back(t);
            for (auto& [peer, m] : incoming_) for (auto& [id, t] : m) in.push_back(t);
        }

        auto expired = [&](State status, std::chrono::steady_clock::time_point since) {
            const uint32_t limit = (status == State::Pending) ? offer_timeout : idle_timeout;
            return limit > 0
                && std::chrono::duration_cast<std::chrono::seconds>(now - since).count() > limit;
        };

        for (auto& t : out) {
            bool stale = false;
            { std::lock_guard<std::mutex> lk(t->mtx);
              if (!t->finished && t->status != State::Paused && expired(t->status, t->last_activity))
                  stale = true; }
            if (stale) { DEGITX_LOG_WARN(kLogFileTransfer, "outgoing transfer {} timed out", t->id); send_complete(t->peer, t->id, false); finish_outgoing(t, false); }
        }
        for (auto& t : in) {
            bool stale = false;
            { std::lock_guard<std::mutex> lk(t->mtx);
              if (!t->finished && t->status != State::Paused && expired(t->status, t->last_activity))
                  stale = true; }
            // A Pending incoming transfer is an offer our own app never answered.
            // It used to be exempt from every deadline and so leaked for the life
            // of the process; reclaiming it is a reject, not a network failure.
            bool pending = false;
            { std::lock_guard<std::mutex> lk(t->mtx); pending = (t->status == State::Pending); }
            if (stale && pending) {
                DEGITX_LOG_WARN(kLogFileTransfer, "incoming offer {} was never answered; rejecting",
                                t->id);
                static_cast<void>(reject(t->peer, t->id));  // gone already is as good
            } else if (stale) {
                DEGITX_LOG_WARN(kLogFileTransfer, "incoming transfer {} timed out", t->id); send_complete(t->peer, t->id, false); finish_incoming(t, false, "timed out");
            }
        }
    }
}

} // namespace librats
