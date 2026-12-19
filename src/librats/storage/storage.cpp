#include "librats/storage/storage.h"

#include "librats/core/log.h"
#include "librats/node/node_context.h"
#include "librats/node/runtime.h"
#include "librats/peer/peer.h"

#include <degitx/async/event_loop.hpp>
#include <degitx/async/offload.hpp>
#include <degitx/async/sleep.hpp>
#include <degitx/async/timeout.hpp>
#include <degitx/core/byte_io.hpp>
#include <degitx/core/crc.hpp>
#include <degitx/json/parse.hpp>
#include <degitx/json/writer.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <format>
#include <iterator>
#include <limits>
#include <span>
#include <string_view>
#include <utility>

namespace librats {

namespace async = degitx::async;
using namespace std::chrono_literals;

namespace {

constexpr std::uint8_t kEntry = 1;
constexpr std::uint8_t kRequest = 2;
constexpr std::uint8_t kChunk = 3;

constexpr std::uint8_t kLastChunk = 0x01;
constexpr std::size_t kChunkHeader = 1 + 1 + 4; // op, flags, count

// Far above what a peer's limits let it send.
constexpr std::size_t kMaxMessage = std::size_t{8} * 1024 * 1024;

constexpr std::string_view kFileMagic = "RATS";
constexpr std::uint32_t kFileVersion = 1;
constexpr std::size_t kFileHeader = 4 + 4 + 4; // magic, version, count

// What is copied out of the store at a time when it is saved, and what one peer is sent before the
// others have their turn.
constexpr std::size_t kPieceBytes = std::size_t{256} * 1024;
constexpr std::size_t kTurnBytes = std::size_t{2} * 1024 * 1024;

// A change is saved at once, and those right behind it together.
constexpr auto kSaveGap = 1s;

// CRC-32 over key, type, data, timestamp (big-endian), origin and the tombstone flag. Piece by
// piece: a value may be a megabyte, and has no reason to be copied for it.
std::uint32_t checksum_of(const StorageEntry& entry) {
    const auto type = static_cast<std::uint8_t>(entry.type);
    std::array<std::uint8_t, 8> timestamp{};
    degitx::write_be<std::uint64_t>(timestamp.data(), entry.timestamp_ms);
    const std::uint8_t deleted = entry.deleted ? 1 : 0;

    std::uint32_t crc = degitx::crc32(entry.key);
    crc = degitx::crc32(std::as_bytes(std::span{&type, 1}), crc);
    crc = degitx::crc32(std::as_bytes(std::span{entry.data}), crc);
    crc = degitx::crc32(std::as_bytes(std::span{timestamp}), crc);
    crc = degitx::crc32(entry.origin_peer_id, crc);
    return degitx::crc32(std::as_bytes(std::span{&deleted, 1}), crc);
}

// A field of an entry: [length:u32][bytes].
template <class Container>
void append_field(Bytes& out, const Container& field) {
    degitx::append_be(out, static_cast<std::uint32_t>(field.size()));
    out.insert(out.end(), field.begin(), field.end());
}
std::optional<std::string_view> read_field(degitx::ByteReader& in) {
    const auto size = in.read_be<std::uint32_t>();
    return size ? in.read_string(*size) : std::nullopt;
}

// A chunk without entries yet. The header by construction rather than reserve() and push_back():
// GCC 14 at -O2 reports a false -Wfree-nonheap-object on those.
Bytes empty_chunk() {
    Bytes chunk(kChunkHeader);
    chunk[0] = kChunk;
    return chunk;
}
void set_count(Bytes& chunk, std::uint32_t count) {
    degitx::write_be<std::uint32_t>(&chunk[2], count);
}

Bytes bytes_of(std::uint64_t number) {
    Bytes out(sizeof(number));
    degitx::write_be<std::uint64_t>(out.data(), number);
    return out;
}
// A number as bytes_of() wrote it; nothing for a value of another size.
template <class Number>
std::optional<Number> number_in(const StorageEntry* entry) {
    if (entry == nullptr || entry->data.size() != sizeof(std::uint64_t)) {
        return std::nullopt;
    }
    return std::bit_cast<Number>(degitx::read_be<std::uint64_t>(entry->data.data()));
}

StorageEntry value_entry(const std::string& key, StorageValueType type, Bytes data) {
    StorageEntry entry;
    entry.key = key;
    entry.type = type;
    entry.data = std::move(data);
    return entry;
}

StorageChangeEvent event_of(const StorageEntry& entry, Bytes replaced, bool is_remote) {
    return {.operation = entry.deleted ? StorageOperation::Delete : StorageOperation::Put,
            .key = entry.key,
            .type = entry.type,
            .old_data = std::move(replaced),
            .new_data = entry.data,
            .timestamp_ms = entry.timestamp_ms,
            .origin_peer_id = entry.origin_peer_id,
            .is_remote = is_remote};
}

std::uint64_t unix_time_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

StorageConfig within_limits(StorageConfig config) {
    config.max_value_size =
        (std::min<std::uint32_t>)(config.max_value_size, StorageConfig::kMaxValueSize);
    config.sync_batch_bytes =
        std::clamp<std::uint32_t>(config.sync_batch_bytes, StorageConfig::kMinSyncBatchBytes,
                                  StorageConfig::kMaxSyncBatchBytes);
    return config;
}

using Entries = std::map<std::string, StorageEntry>;

// What a store's file holds; `size` is how long it is.
Result<Entries> read_store(const std::string& path, std::uint64_t& size) {
    DEGITX_TRY_ASSIGN(const std::string text, degitx::sys::read_file(path));
    const ByteView file(text);
    size = file.size();

    degitx::ByteReader in(file.as_bytes());
    const auto magic = in.read_string(kFileMagic.size());
    const auto version = in.read_be<std::uint32_t>();
    const auto count = in.read_be<std::uint32_t>();
    if (!magic || !version || !count) {
        return Error{Errc::data_corrupted,
                     std::format("'{}' is {} bytes, shorter than its header", path, file.size())};
    }
    if (*magic != kFileMagic) {
        return Error{Errc::data_corrupted, std::format("'{}' is not a librats store", path)};
    }
    if (*version != kFileVersion) {
        return Error{Errc::unsupported,
                     std::format("'{}' is a version {} store; this build reads version {}", path,
                                 *version, kFileVersion)};
    }

    Entries entries;
    std::size_t offset = kFileHeader;
    for (std::uint32_t i = 0; i < *count; ++i) {
        StorageEntry entry;
        std::size_t length = 0;
        if (!StorageEntry::deserialize(file.data(), file.size(), offset, entry, length)) {
            return Error{Errc::data_corrupted,
                         std::format("'{}': entry {} of {}, at offset {}, is malformed or missing",
                                     path, i + 1, *count, offset)};
        }
        offset += length;
        if (!entry.verify_checksum()) {
            DEGITX_LOG_WARN(kLogStorage, "'{}': the checksum of '{}' is wrong; left out", path,
                            entry.key);
            continue;
        }
        std::string key = entry.key;
        entries.insert_or_assign(entries.end(), std::move(key), std::move(entry));
    }
    return entries;
}

// The event outlives the task: it is a member of the manager, which waits for its tasks.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): see above
async::Task<Status> wait_for(async::Event& event) {
    co_return co_await event.wait();
}

} // namespace

// ---- StorageEntry ----

StorageEntry::StorageEntry(std::string entry_key, StorageValueType value_type,
                           std::vector<std::uint8_t> value, std::uint64_t written_ms,
                           std::string writer)
    : key(std::move(entry_key)),
      type(value_type),
      data(std::move(value)),
      timestamp_ms(written_ms),
      origin_peer_id(std::move(writer)) {
    calculate_checksum();
}

void StorageEntry::calculate_checksum() {
    checksum = checksum_of(*this);
}

bool StorageEntry::verify_checksum() const {
    return checksum_of(*this) == checksum;
}

bool StorageEntry::wins_over(const StorageEntry& other) const {
    if (timestamp_ms != other.timestamp_ms) {
        return timestamp_ms > other.timestamp_ms;
    }
    return origin_peer_id > other.origin_peer_id;
}

std::size_t StorageEntry::serialized_size() const {
    return 4 + 4 + key.size() + 1 + 1 + 8 + 4 + origin_peer_id.size() + 4 + data.size() + 4;
}

// Reserves nothing: room for exactly one more entry each time would copy a batch over and over.
void StorageEntry::serialize_into(std::vector<std::uint8_t>& out) const {
    degitx::append_be(out, static_cast<std::uint32_t>(serialized_size() - 4));
    append_field(out, key);
    out.push_back(static_cast<std::uint8_t>(type));
    out.push_back(deleted ? 1 : 0);
    degitx::append_be<std::uint64_t>(out, timestamp_ms);
    append_field(out, origin_peer_id);
    append_field(out, data);
    degitx::append_be<std::uint32_t>(out, checksum);
}

std::vector<std::uint8_t> StorageEntry::serialize() const {
    std::vector<std::uint8_t> out;
    out.reserve(serialized_size());
    serialize_into(out);
    return out;
}

bool StorageEntry::deserialize(const std::uint8_t* bytes, std::size_t size, std::size_t offset,
                               StorageEntry& entry, std::size_t& bytes_read) {
    bytes_read = 0;
    degitx::ByteReader in(ByteView(bytes, size).as_bytes());
    if (!in.skip(offset)) {
        return false;
    }
    const auto length = in.read_be<std::uint32_t>();
    const auto body = length ? in.read_bytes(*length) : std::nullopt;
    if (!body) {
        return false;
    }

    degitx::ByteReader fields(*body);
    const auto key = read_field(fields);
    const auto type = fields.read_be<std::uint8_t>();
    const auto deleted = fields.read_be<std::uint8_t>();
    const auto timestamp_ms = fields.read_be<std::uint64_t>();
    const auto origin = read_field(fields);
    const auto value = read_field(fields);
    const auto checksum = fields.read_be<std::uint32_t>();
    if (!key || !type || !deleted || !timestamp_ms || !origin || !value || !checksum) {
        return false;
    }
    entry.key = *key;
    entry.type = static_cast<StorageValueType>(*type);
    entry.deleted = *deleted != 0;
    entry.timestamp_ms = *timestamp_ms;
    entry.origin_peer_id = *origin;
    entry.data.assign(value->begin(), value->end());
    entry.checksum = *checksum;

    // Whatever follows the checksum within the entry is skipped: room for a later field.
    bytes_read = 4 + body->size();
    return true;
}

bool StorageEntry::deserialize(const std::vector<std::uint8_t>& bytes, std::size_t offset,
                               StorageEntry& entry, std::size_t& bytes_read) {
    return deserialize(bytes.data(), bytes.size(), offset, entry, bytes_read);
}

std::string storage_value_type_to_string(StorageValueType type) {
    switch (type) {
    case StorageValueType::Binary:
        return "binary";
    case StorageValueType::String:
        return "string";
    case StorageValueType::Int64:
        return "int64";
    case StorageValueType::Double:
        return "double";
    case StorageValueType::Json:
        return "json";
    }
    return "unknown"; // a peer may send anything
}

StorageValueType string_to_storage_value_type(const std::string& name) {
    for (const StorageValueType type : {StorageValueType::String, StorageValueType::Int64,
                                        StorageValueType::Double, StorageValueType::Json}) {
        if (name == storage_value_type_to_string(type)) {
            return type;
        }
    }
    return StorageValueType::Binary;
}

// ---- The store's life ----

StorageManager::StorageManager(StorageConfig config) : config_(within_limits(std::move(config))) {
    if (const Status loaded = load(); !loaded) {
        DEGITX_LOG_ERROR(kLogStorage, "{}", loaded.error().message());
    }
}

StorageManager::~StorageManager() {
    StorageManager::stop();
}

void StorageManager::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    runtime_ = &ctx.runtime;
    if (!config_.enable_sync) {
        return;
    }
    network_->on(MessageType::Storage,
                 [this](const Peer& peer, ByteView payload) { on_message(peer.id(), payload); });
    network_->on_peer_connected([this](const Peer& peer) { on_connected(peer.id()); });
    network_->on_peer_rerouted([this](const Peer& peer) { on_rerouted(peer.id()); });
    network_->on_peer_disconnected([this](const PeerId& id, CloseReason) { on_disconnected(id); });
    network_->on_peer_writable([this](const Peer& peer) { on_writable(peer.id()); });
}

Status StorageManager::start() {
    if (config_.persist_to_disk) {
        if (Status made = make_directory(); !made) {
            return std::move(made).error().with_context("storage");
        }
    }
    const std::lock_guard lock(mutex_);
    if (!loaded_) {
        return Error(loaded_.error()).with_context("storage");
    }
    tasks_ = std::make_unique<Tasks>(runtime_->loop());
    if (config_.persist_to_disk) {
        tasks_->spawn(save_changes());
        if (dirty_) {
            notify(unsaved_);
        }
    }
    if (config_.enable_sync) {
        tasks_->spawn(serve_peers());
    }
    return {};
}

void StorageManager::stop() {
    std::unique_ptr<Tasks> tasks;
    {
        const std::lock_guard lock(mutex_);
        tasks = std::move(tasks_);
    }
    tasks.reset();
    {
        const std::lock_guard lock(mutex_);
        peers_.clear();
        if (stats_.sync_status == StorageSyncStatus::InProgress) {
            stats_.sync_status = StorageSyncStatus::NotStarted;
        }
    }
    save_if_changed();
}

// ---- The file ----

std::string StorageManager::file_path() const {
    return degitx::sys::join_path(config_.data_directory, config_.database_name + ".dat");
}

Status StorageManager::make_directory() const {
    return config_.data_directory.empty() ? Status()
                                          : degitx::sys::create_directories(config_.data_directory);
}

Status StorageManager::load() {
    if (!config_.persist_to_disk) {
        return {};
    }
    const std::lock_guard file_lock(save_mutex_);
    const std::string path = file_path();
    std::uint64_t size = 0;
    Result<Entries> entries = read_store(path, size);

    const std::lock_guard lock(mutex_);
    if (entries) {
        entries_ = *std::move(entries);
        dirty_ = false;
        stats_.disk_usage_bytes = size;
        loaded_ = Status();
        DEGITX_LOG_INFO(kLogStorage, "{} entries in '{}'", entries_.size(), path);
    } else if (entries == Errc::not_found) {
        loaded_ = Status();
    } else {
        loaded_ = std::move(entries).error();
    }
    return loaded_;
}

Status StorageManager::save() {
    if (!config_.persist_to_disk) {
        return {};
    }
    // One at a time: an older image must not land on top of a newer one.
    const std::lock_guard file_lock(save_mutex_);

    Bytes image(kFileMagic.begin(), kFileMagic.end());
    degitx::append_be<std::uint32_t>(image, kFileVersion);
    degitx::append_be<std::uint32_t>(image, 0); // the count
    {
        const std::lock_guard lock(mutex_);
        if (!loaded_) {
            return loaded_;
        }
        dirty_ = false; // what changes from here on is for the next time
        image.reserve(static_cast<std::size_t>(stats_.disk_usage_bytes) + kPieceBytes);
    }
    // The network threads write to the store as well: they get in between two pieces.
    std::uint32_t count = 0;
    for (Walk walk; !walk.done;) {
        Bytes piece;
        piece.reserve(kPieceBytes);
        {
            const std::lock_guard lock(mutex_);
            count += append_entries(piece, walk, kPieceBytes);
        }
        image.insert(image.end(), piece.begin(), piece.end());
    }
    degitx::write_be<std::uint32_t>(&image[kFileHeader - 4], count);

    Status saved = make_directory();
    if (saved) {
        saved = degitx::sys::write_file_atomic(
            file_path(), {reinterpret_cast<const char*>(image.data()), image.size()});
    }
    const std::lock_guard lock(mutex_);
    if (saved) {
        stats_.disk_usage_bytes = image.size();
        DEGITX_LOG_DEBUG(kLogStorage, "Saved {} entries, {} B", count, image.size());
    } else {
        changed();
    }
    return saved;
}

void StorageManager::save_if_changed() {
    {
        const std::lock_guard lock(mutex_);
        if (!dirty_) {
            return;
        }
    }
    if (const Status saved = save(); !saved) {
        DEGITX_LOG_ERROR(kLogStorage, "Not saved: {}", saved.error().message());
    }
}

async::Task<void> StorageManager::save_changes() {
    while (co_await unsaved_.wait()) {
        unsaved_.reset();
        const Clock::time_point began = Clock::now();
        co_await async::offload(runtime_->pool(), [this] { save_if_changed(); });
        // A save writes all there is: a large store that keeps changing must not do only that.
        const Clock::duration took = Clock::now() - began;
        if (!co_await async::sleep_for((std::max<Clock::duration>)(kSaveGap, 10 * took))) {
            co_return;
        }
    }
}

// ---- The store; with mutex_ held ----

const StorageEntry* StorageManager::find(const std::string& key) const {
    const auto it = entries_.find(key);
    return it == entries_.end() || it->second.deleted ? nullptr : &it->second;
}

const StorageEntry* StorageManager::find(const std::string& key, StorageValueType type) const {
    const StorageEntry* const entry = find(key);
    return entry != nullptr && entry->type == type ? entry : nullptr;
}

// Puts `entry` in the place of what its key holds, unless that wins.
bool StorageManager::store(const StorageEntry& entry, Bytes& replaced) {
    const auto it = entries_.lower_bound(entry.key);
    if (it == entries_.end() || it->first != entry.key) {
        entries_.emplace_hint(it, entry.key, entry);
    } else {
        if (!entry.wins_over(it->second)) {
            return false;
        }
        replaced = std::move(it->second.data);
        it->second = entry;
    }
    changed();
    return true;
}

// The entries from where the walk is, until `out` holds `limit` bytes. How many.
std::uint32_t StorageManager::append_entries(Bytes& out, Walk& walk, std::size_t limit) const {
    auto it = walk.last ? entries_.upper_bound(*walk.last) : entries_.begin();
    std::uint32_t count = 0;
    while (it != entries_.end() && out.size() < limit) {
        it->second.serialize_into(out);
        ++count;
        ++it;
    }
    walk.done = it == entries_.end();
    if (count != 0) {
        walk.last = std::prev(it)->first;
    }
    return count;
}

// Those a write is sent to: for one that is owed a snapshot it will be in there.
std::vector<PeerId> StorageManager::peers_up_to_date(const PeerId* except) const {
    std::vector<PeerId> ids;
    for (const auto& [id, peer] : peers_) {
        if (!peer.owed && (except == nullptr || id != *except)) {
            ids.push_back(id);
        }
    }
    return ids;
}

void StorageManager::owe(PeerState& peer) {
    peer.owed = true;
    notify(wake_);
}

void StorageManager::changed() {
    if (!dirty_) {
        dirty_ = true;
        notify(unsaved_);
    }
}

void StorageManager::notify(async::Event& event) {
    if (tasks_) {
        runtime_->loop().post([&event] { event.set(); });
    }
}

// ---- Writing ----

Status StorageManager::put(const std::string& key, const std::string& value) {
    return write(value_entry(key, StorageValueType::String, Bytes(value.begin(), value.end())));
}

Status StorageManager::put(const std::string& key, std::int64_t value) {
    return write(
        value_entry(key, StorageValueType::Int64, bytes_of(std::bit_cast<std::uint64_t>(value))));
}

Status StorageManager::put(const std::string& key, double value) {
    return write(
        value_entry(key, StorageValueType::Double, bytes_of(std::bit_cast<std::uint64_t>(value))));
}

Status StorageManager::put(const std::string& key, const std::vector<std::uint8_t>& value) {
    return write(value_entry(key, StorageValueType::Binary, value));
}

Status StorageManager::put_json(const std::string& key, const degitx::json::Value& value) {
    const std::string text = degitx::json::write(value);
    return write(value_entry(key, StorageValueType::Json, Bytes(text.begin(), text.end())));
}

Status StorageManager::remove(const std::string& key) {
    StorageEntry tombstone;
    tombstone.key = key;
    tombstone.deleted = true;
    return write(std::move(tombstone));
}

void StorageManager::clear() {
    for (const std::string& key : keys()) {
        static_cast<void>(remove(key)); // one that somebody else removed is gone as well
    }
}

std::size_t StorageManager::compact() {
    const std::lock_guard lock(mutex_);
    const std::size_t removed =
        std::erase_if(entries_, [](const auto& item) { return item.second.deleted; });
    if (removed != 0) {
        changed();
        DEGITX_LOG_INFO(kLogStorage, "Forgot {} tombstones", removed);
    }
    return removed;
}

// A write of the application's.
Status StorageManager::write(StorageEntry entry) {
    if (entry.key.empty()) {
        return Error{Errc::invalid_argument, "the key is empty"};
    }
    if (entry.data.size() > config_.max_value_size) {
        return Error{Errc::limit_exceeded, std::format("the value is {} bytes; the limit is {}",
                                                       entry.data.size(), config_.max_value_size)};
    }
    entry.timestamp_ms = unix_time_ms();
    if (network_ != nullptr) {
        entry.origin_peer_id = network_->local_id().to_hex();
    }
    entry.calculate_checksum(); // before the lock: the value may be large

    Bytes replaced;
    std::vector<PeerId> peers;
    {
        const std::lock_guard lock(mutex_);
        const auto held = entries_.find(entry.key);
        if (entry.deleted) {
            if (held == entries_.end() || held->second.deleted) {
                return Error{Errc::not_found, std::format("no key '{}'", entry.key)};
            }
            entry.type = held->second.type;
            entry.calculate_checksum();
        }
        // This write is the later one, whatever the clocks say: they count in milliseconds, and
        // that of the one who wrote before may be ahead.
        if (held != entries_.end() && held->second.timestamp_ms >= entry.timestamp_ms) {
            if (held->second.timestamp_ms == (std::numeric_limits<std::uint64_t>::max)()) {
                return Error{Errc::already_exists,
                             std::format("no write is later than that of '{}'", entry.key)};
            }
            entry.timestamp_ms = held->second.timestamp_ms + 1;
            entry.calculate_checksum();
        }
        store(entry, replaced);
        peers = peers_up_to_date(nullptr);
    }
    if (!peers.empty()) {
        Bytes message(1, kEntry);
        message.reserve(1 + entry.serialized_size());
        entry.serialize_into(message);
        send(peers, ByteView(message), 1);
    }
    if (change_callback_) {
        change_callback_(event_of(entry, std::move(replaced), /*is_remote=*/false));
    }
    return {};
}

// ---- Reading ----

std::optional<std::string> StorageManager::get_string(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    const StorageEntry* const entry = find(key, StorageValueType::String);
    if (entry == nullptr) {
        return std::nullopt;
    }
    return std::string(entry->data.begin(), entry->data.end());
}

std::optional<std::int64_t> StorageManager::get_int(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    return number_in<std::int64_t>(find(key, StorageValueType::Int64));
}

std::optional<double> StorageManager::get_double(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    return number_in<double>(find(key, StorageValueType::Double));
}

std::optional<std::vector<std::uint8_t>> StorageManager::get_binary(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    const StorageEntry* const entry = find(key, StorageValueType::Binary);
    return entry != nullptr ? std::optional(entry->data) : std::nullopt;
}

std::optional<degitx::json::Value> StorageManager::get_json(const std::string& key) const {
    std::string text;
    {
        const std::lock_guard lock(mutex_);
        const StorageEntry* const entry = find(key, StorageValueType::Json);
        if (entry == nullptr) {
            return std::nullopt;
        }
        text.assign(entry->data.begin(), entry->data.end());
    }
    // A peer's is stored as it came.
    auto value = degitx::json::parse(text);
    if (!value) {
        DEGITX_LOG_ERROR(kLogStorage, "The JSON under '{}' does not parse: {}", key,
                         value.error().message());
        return std::nullopt;
    }
    return *std::move(value);
}

std::optional<StorageValueType> StorageManager::get_type(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    const StorageEntry* const entry = find(key);
    return entry != nullptr ? std::optional(entry->type) : std::nullopt;
}

bool StorageManager::has(const std::string& key) const {
    const std::lock_guard lock(mutex_);
    return find(key) != nullptr;
}

std::vector<std::string> StorageManager::keys() const {
    return keys_with_prefix("");
}

std::vector<std::string> StorageManager::keys_with_prefix(const std::string& prefix) const {
    const std::lock_guard lock(mutex_);
    std::vector<std::string> found;
    for (auto it = entries_.lower_bound(prefix);
         it != entries_.end() && it->first.starts_with(prefix); ++it) {
        if (!it->second.deleted) {
            found.push_back(it->first);
        }
    }
    return found;
}

std::size_t StorageManager::size() const {
    const std::lock_guard lock(mutex_);
    return static_cast<std::size_t>(
        std::ranges::count_if(entries_, [](const auto& item) { return !item.second.deleted; }));
}

bool StorageManager::empty() const {
    return size() == 0;
}

// ---- What peers send; on a network thread ----

void StorageManager::on_message(const PeerId& from, ByteView payload) {
    if (payload.empty() || payload.size() > kMaxMessage) {
        DEGITX_LOG_WARN(kLogStorage, "A message of {} B from {} ignored", payload.size(),
                        from.short_hex());
        return;
    }
    switch (*payload.data()) {
    case kEntry:
        on_entry(from, payload);
        break;
    case kRequest:
        on_request(from);
        break;
    case kChunk:
        on_chunk(from, payload);
        break;
    default:
        DEGITX_LOG_WARN(kLogStorage, "Unknown message {} from {}", *payload.data(),
                        from.short_hex());
    }
}

void StorageManager::on_entry(const PeerId& from, ByteView payload) {
    StorageEntry entry;
    std::size_t size = 0;
    if (!StorageEntry::deserialize(payload.data(), payload.size(), 1, entry, size) ||
        !entry.verify_checksum()) {
        DEGITX_LOG_WARN(kLogStorage, "Malformed entry from {}", from.short_hex());
        return;
    }
    if (!take(from, entry)) {
        return;
    }
    std::vector<PeerId> others;
    {
        const std::lock_guard lock(mutex_);
        others = peers_up_to_date(&from);
    }
    // Where it is news it goes on, where it is not it ends: so it does not go round for ever.
    send(others, ByteView(payload.data(), 1 + size), 1);
}

void StorageManager::on_request(const PeerId& from) {
    const std::lock_guard lock(mutex_);
    ++stats_.sync_requests_received;
    const auto it = peers_.find(from);
    if (it == peers_.end()) {
        return;
    }
    it->second.has_store = true;
    if (!it->second.walk && !it->second.owed) { // else the answer is on its way
        owe(it->second);
    }
}

void StorageManager::on_chunk(const PeerId& from, ByteView payload) {
    if (payload.size() < kChunkHeader) {
        return;
    }
    const bool last = (payload.data()[1] & kLastChunk) != 0;
    const auto count = degitx::read_be<std::uint32_t>(payload.data() + 2);

    std::vector<std::string> news;
    std::size_t offset = kChunkHeader;
    for (std::uint32_t i = 0; i < count; ++i) {
        StorageEntry entry;
        std::size_t size = 0;
        if (!StorageEntry::deserialize(payload.data(), payload.size(), offset, entry, size)) {
            DEGITX_LOG_WARN(kLogStorage, "A chunk from {} is malformed at entry {} of {}",
                            from.short_hex(), i + 1, count);
            break;
        }
        offset += size;
        if (entry.verify_checksum() && take(from, entry)) {
            news.push_back(std::move(entry.key));
        }
    }
    pass_on(news, from);

    std::set<std::string> missed;
    {
        const std::lock_guard lock(mutex_);
        ++stats_.sync_chunks_received;
        if (!last) {
            return;
        }
        stats_.sync_status = StorageSyncStatus::Completed;
        stats_.last_sync_time = Clock::now();
        synced_ = true;
        if (const auto it = peers_.find(from); it != peers_.end()) {
            it->second.awaited = false;
            missed = std::exchange(it->second.missed, {});
        }
    }
    DEGITX_LOG_DEBUG(kLogStorage, "The snapshot of {} is complete", from.short_hex());
    send_entries({from}, {missed.begin(), missed.end()});
    if (sync_complete_callback_) {
        sync_complete_callback_(true, "");
    }
}

// An entry of a peer's. Whether it was news.
bool StorageManager::take(const PeerId& from, const StorageEntry& entry) {
    // The limits are those of a write here: this node would have to pass it on.
    if (entry.key.empty() || entry.data.size() > config_.max_value_size) {
        DEGITX_LOG_WARN(kLogStorage, "'{}' from {} refused: {} B, and the limit is {}", entry.key,
                        from.short_hex(), entry.data.size(), config_.max_value_size);
        return false;
    }
    Bytes replaced;
    {
        const std::lock_guard lock(mutex_);
        const bool news = store(entry, replaced);
        if (const auto it = peers_.find(from); it != peers_.end() && !it->second.missed.empty()) {
            if (!entries_.at(entry.key).wins_over(entry)) {
                it->second.missed.erase(entry.key); // it has what is here
            }
        }
        if (!news) {
            return false;
        }
        ++stats_.entries_synced;
    }
    if (change_callback_) {
        change_callback_(event_of(entry, std::move(replaced), /*is_remote=*/true));
    }
    return true;
}

// What a chunk from one peer brought, to the others. One whose own snapshot is still coming most
// likely has the same: it is sent what turns out not to be in there, when that is complete.
void StorageManager::pass_on(const std::vector<std::string>& keys, const PeerId& from) {
    if (keys.empty()) {
        return;
    }
    std::vector<PeerId> others;
    {
        const std::lock_guard lock(mutex_);
        for (const PeerId& id : peers_up_to_date(&from)) {
            PeerState& peer = peers_.at(id);
            if (!peer.has_store) {
                continue; // has not asked yet: when it does, this will be in the answer
            }
            if (peer.awaited) {
                peer.missed.insert(keys.begin(), keys.end());
            } else {
                others.push_back(id);
            }
        }
    }
    send_entries(others, keys);
}

// ---- What peers are sent ----

// What these keys hold now.
void StorageManager::send_entries(const std::vector<PeerId>& peers,
                                  const std::vector<std::string>& keys) {
    if (peers.empty()) {
        return;
    }
    for (auto key = keys.begin(); key != keys.end();) {
        Bytes chunk = empty_chunk();
        std::uint32_t count = 0;
        {
            const std::lock_guard lock(mutex_);
            for (; key != keys.end() && chunk.size() < config_.sync_batch_bytes; ++key) {
                if (const auto it = entries_.find(*key); it != entries_.end()) {
                    it->second.serialize_into(chunk);
                    ++count;
                }
            }
        }
        set_count(chunk, count);
        if (!send(peers, ByteView(chunk), count)) {
            return; // nobody is left who has room
        }
    }
}

// A peer without more room is owed a snapshot: to go on sending would get it disconnected. False
// if that is all of them.
bool StorageManager::send(const std::vector<PeerId>& peers, ByteView message,
                          std::uint64_t entries) {
    std::vector<PeerId> full;
    for (const PeerId& peer : peers) {
        if (!network_->send(peer, MessageType::Storage, message)) {
            full.push_back(peer);
        }
    }
    const std::lock_guard lock(mutex_);
    stats_.entries_sent += entries * peers.size();
    for (const PeerId& id : full) {
        if (const auto it = peers_.find(id); it != peers_.end() && !it->second.owed) {
            ++stats_.resyncs_scheduled;
            owe(it->second);
        }
    }
    return full.size() < peers.size();
}

async::Task<void> StorageManager::serve_peers() {
    Status waited;
    while (waited != Errc::cancelled) {
        wake_.reset(); // before it looks, so as not to miss what comes meanwhile
        Clock::time_point next = Clock::now() + 1h;
        const std::vector<PeerId> peers = peers_to_serve(Clock::now(), next);
        for (const PeerId& id : peers) {
            // Not on the loop: that thread encrypts what is sent.
            co_await async::offload(runtime_->pool(), [this, &id] { serve(id); });
        }
        if (peers.empty()) {
            waited = co_await async::with_deadline(wait_for(wake_), next);
        }
    }
}

// Those that can be sent some of their snapshot now. `next`: when there may be another.
std::vector<PeerId> StorageManager::peers_to_serve(Clock::time_point now, Clock::time_point& next) {
    const std::lock_guard lock(mutex_);
    std::vector<PeerId> ids;
    if (!tasks_) {
        return ids; // stopping
    }
    const std::chrono::milliseconds interval(config_.sync_min_interval_ms);
    for (auto& [id, peer] : peers_) {
        if (peer.owed && !peer.walk) {
            if (peer.served_at && now < *peer.served_at + interval) {
                next = (std::min)(next, *peer.served_at + interval);
                continue;
            }
            peer.owed = false;
            peer.walk = Walk{};
            peer.served_at = now;
        }
        if (peer.walk && !peer.full) {
            ids.push_back(id);
        }
    }
    return ids;
}

// Sends a peer chunks of its snapshot until it has no more room, or had its turn.
void StorageManager::serve(const PeerId& id) {
    for (std::size_t sent = 0; sent < kTurnBytes;) {
        {
            const std::lock_guard lock(mutex_);
            const auto it = peers_.find(id);
            if (it == peers_.end()) {
                return;
            }
            it->second.full = true; // before asking: on_writable() may overtake the answer
        }
        if (!network_->peer_writable(id)) {
            return;
        }
        Bytes chunk = empty_chunk();
        chunk.reserve(config_.sync_batch_bytes + kChunkHeader);
        std::uint32_t count = 0;
        {
            const std::lock_guard lock(mutex_);
            const auto it = peers_.find(id);
            if (it == peers_.end()) {
                return;
            }
            PeerState& peer = it->second;
            peer.full = false;
            if (!peer.walk) {
                return;
            }
            count = append_entries(chunk, *peer.walk, config_.sync_batch_bytes);
            if (peer.walk->done) {
                chunk[1] = kLastChunk;
                peer.walk.reset();
            }
            ++stats_.sync_chunks_sent;
            stats_.entries_sent += count;
        }
        set_count(chunk, count);
        sent += chunk.size();
        // Whether there is room for another is asked when there is another.
        static_cast<void>(network_->send(id, MessageType::Storage, ByteView(chunk)));
    }
}

// ---- Peers come and go; on a network thread ----

void StorageManager::on_connected(const PeerId& id) {
    {
        const std::lock_guard lock(mutex_);
        peers_[id] = {};
    }
    request_snapshot(id);
}

// What was on its way over the old link is lost, in both directions.
void StorageManager::on_rerouted(const PeerId& id) {
    {
        const std::lock_guard lock(mutex_);
        const auto it = peers_.find(id);
        if (it == peers_.end()) {
            return;
        }
        it->second.walk.reset();
        it->second.full = false;
        owe(it->second);
    }
    request_snapshot(id);
}

void StorageManager::on_disconnected(const PeerId& id) {
    {
        const std::lock_guard lock(mutex_);
        const auto it = peers_.find(id);
        if (it == peers_.end()) {
            return;
        }
        const bool awaited = it->second.awaited;
        peers_.erase(it);
        if (!awaited || stats_.sync_status != StorageSyncStatus::InProgress ||
            std::ranges::any_of(peers_, [](const auto& item) { return item.second.awaited; })) {
            return;
        }
        stats_.sync_status = StorageSyncStatus::Failed;
    }
    if (sync_complete_callback_) {
        sync_complete_callback_(
            false, std::format("peer {} left before its snapshot had arrived", id.short_hex()));
    }
}

void StorageManager::on_writable(const PeerId& id) {
    const std::lock_guard lock(mutex_);
    if (const auto it = peers_.find(id); it != peers_.end()) {
        it->second.full = false;
        if (it->second.walk) {
            notify(wake_);
        }
    }
}

void StorageManager::request_snapshot(const PeerId& id) {
    {
        const std::lock_guard lock(mutex_);
        const auto it = peers_.find(id);
        if (it == peers_.end()) {
            return;
        }
        it->second.awaited = true;
        ++stats_.sync_requests_sent;
        if (stats_.sync_status != StorageSyncStatus::Completed) {
            stats_.sync_status = StorageSyncStatus::InProgress;
        }
    }
    const std::array message{kRequest};
    // Queued even where there is no room, and a single byte.
    static_cast<void>(network_->send(id, MessageType::Storage, ByteView(message.data(), 1)));
}

Status StorageManager::request_sync() {
    if (!config_.enable_sync) {
        return Error{Errc::unsupported, "sync is disabled (StorageConfig::enable_sync)"};
    }
    if (network_ == nullptr) {
        return Error{Errc::invalid_state, "the store is not attached to a node"};
    }
    PeerId peer;
    {
        const std::lock_guard lock(mutex_);
        if (peers_.empty()) {
            return Error{Errc::not_connected, "no connected peer to sync from"};
        }
        peer = peers_.begin()->first;
        stats_.sync_status = StorageSyncStatus::InProgress;
    }
    request_snapshot(peer);
    return {};
}

// ---- What there is to know ----

StorageSyncStatus StorageManager::get_sync_status() const {
    const std::lock_guard lock(mutex_);
    return stats_.sync_status;
}

bool StorageManager::is_synced() const {
    const std::lock_guard lock(mutex_);
    return synced_;
}

void StorageManager::set_change_callback(StorageChangeCallback callback) {
    change_callback_ = std::move(callback);
}

void StorageManager::set_sync_complete_callback(StorageSyncCompleteCallback callback) {
    sync_complete_callback_ = std::move(callback);
}

StorageStatistics StorageManager::get_statistics() const {
    const std::lock_guard lock(mutex_);
    StorageStatistics stats = stats_;
    for (const auto& [key, entry] : entries_) {
        ++(entry.deleted ? stats.deleted_entries : stats.total_entries);
        stats.total_data_bytes += entry.data.size();
    }
    return stats;
}

degitx::json::Value StorageManager::get_statistics_json() const {
    const StorageStatistics stats = get_statistics();
    degitx::json::Value result;
    result["total_entries"] = stats.total_entries;
    result["deleted_entries"] = stats.deleted_entries;
    result["total_data_bytes"] = stats.total_data_bytes;
    result["disk_usage_bytes"] = stats.disk_usage_bytes;
    result["entries_synced"] = stats.entries_synced;
    result["entries_sent"] = stats.entries_sent;
    result["sync_requests_received"] = stats.sync_requests_received;
    result["sync_requests_sent"] = stats.sync_requests_sent;
    result["sync_chunks_sent"] = stats.sync_chunks_sent;
    result["sync_chunks_received"] = stats.sync_chunks_received;
    result["resyncs_scheduled"] = stats.resyncs_scheduled;
    switch (stats.sync_status) {
    case StorageSyncStatus::NotStarted:
        result["sync_status"] = "not_started";
        break;
    case StorageSyncStatus::InProgress:
        result["sync_status"] = "in_progress";
        break;
    case StorageSyncStatus::Completed:
        result["sync_status"] = "completed";
        break;
    case StorageSyncStatus::Failed:
        result["sync_status"] = "failed";
        break;
    }
    return result;
}

} // namespace librats
