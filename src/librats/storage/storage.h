#pragma once

// StorageManager: a key-value store that the connected nodes share.
//
//   auto* store = node.add_subsystem(std::make_unique<StorageManager>());
//   DEGITX_TRY(node.start());
//   DEGITX_TRY(store->put("greeting", "hello"));     // here, and on every peer with a store
//   if (const auto text = store->get_string("greeting")) { ... }
//
// Of two values written for one key the later one wins, on every node, whatever the order they
// arrive in. A write is sent to every peer, and a node passes on what was new to it, so a write
// reaches nodes its writer is not connected to. A key that is removed leaves a tombstone behind,
// which wins over older values as any write does.
//
// Two nodes that connect ask each other for all they have. Such a snapshot may be larger than what
// a connection holds, so it goes out in chunks, in the order of the keys, and only while the peer
// has room for more. A peer that has no room when something is written is owed a snapshot instead
// of the write: it holds the newest values either way.
//
// The values are in memory, and in one file if StorageConfig::persist_to_disk says so. The file is
// read by the constructor. While the node runs a change is saved soon after it was made, on the
// node's thread pool; a store without a node is saved by save() and by its destructor. A file that
// is there but cannot be read is never replaced: start() and save() fail with what is wrong.
//
// Wire format (MessageType::Storage payload), integers big-endian:
//   entry:    [1][entry]                              written just now
//   request:  [2]                                     send me all you have
//   chunk:    [3][flags:u8][count:u32][entry]*        flags bit 0: the last one of a snapshot
// File: "RATS" [version:u32 = 1][count:u32][entry]*
// Entry:
//   [length:u32 of what follows][key:u32 length, bytes][type:u8][deleted:u8][timestamp_ms:u64]
//   [origin:u32 length, bytes][data:u32 length, bytes][checksum:u32]
//
// Thread-safety: everything may be called from any thread, but for the two callbacks, which are to
// be set before the first write and before the node starts.

#include "librats/core/bytes.h"
#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <degitx/async/sync.hpp>
#include <degitx/json/value.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace librats {

class Runtime;

enum class StorageValueType : std::uint8_t {
    Binary = 1,
    String = 2,
    Int64 = 3,
    Double = 4,
    Json = 5,
};
RATS_API std::string storage_value_type_to_string(StorageValueType type);
// Binary for a name that is none of these.
RATS_API StorageValueType string_to_storage_value_type(const std::string& name);

enum class StorageOperation : std::uint8_t {
    Put = 1,
    Delete = 2,
};

enum class StorageSyncStatus : std::uint8_t {
    NotStarted, // no peer yet
    InProgress, // a peer was asked for its snapshot
    Completed,  // one has arrived
    Failed,     // the peers asked were gone before one had
};

// What a key holds, as it is kept, sent and saved.
struct RATS_API StorageEntry {
    std::string key;
    StorageValueType type = StorageValueType::Binary;
    std::vector<std::uint8_t> data;
    std::uint64_t timestamp_ms = 0; // since 1970, by the writer's clock
    std::string origin_peer_id;     // who wrote it, in hex; empty before the store had a node
    std::uint32_t checksum = 0;
    bool deleted = false; // a tombstone

    StorageEntry() = default;
    StorageEntry(std::string entry_key, StorageValueType value_type,
                 std::vector<std::uint8_t> value, std::uint64_t written_ms, std::string writer);

    void calculate_checksum();
    [[nodiscard]] bool verify_checksum() const;

    // Whether it replaces `other`: the later one, and of two at one time that of the larger id.
    [[nodiscard]] bool wins_over(const StorageEntry& other) const;

    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    void serialize_into(std::vector<std::uint8_t>& out) const; // appends
    [[nodiscard]] std::size_t serialized_size() const;

    // The entry at `offset`; `bytes_read` is how long it was. False if it is not whole: each field
    // has to end within the length the entry itself states.
    static bool deserialize(const std::uint8_t* bytes, std::size_t size, std::size_t offset,
                            StorageEntry& entry, std::size_t& bytes_read);
    static bool deserialize(const std::vector<std::uint8_t>& bytes, std::size_t offset,
                            StorageEntry& entry, std::size_t& bytes_read);
};

struct StorageChangeEvent {
    StorageOperation operation = StorageOperation::Put;
    std::string key;
    StorageValueType type = StorageValueType::Binary;
    std::vector<std::uint8_t> old_data; // empty if there was none
    std::vector<std::uint8_t> new_data; // of a Put
    std::uint64_t timestamp_ms = 0;
    std::string origin_peer_id;
    bool is_remote = false; // it came from a peer
};

struct StorageConfig {
    // A connection has no more room with a quarter of NodeConfig::send_queue_limit (8 MiB) waiting,
    // and is closed when all of it is. One value and one chunk have to stay well within that, so
    // larger limits than these are cut down to them.
    static constexpr std::uint32_t kMaxValueSize = 2 * 1024 * 1024;
    static constexpr std::uint32_t kMaxSyncBatchBytes = 2 * 1024 * 1024;
    static constexpr std::uint32_t kMinSyncBatchBytes = 16 * 1024;

    std::string data_directory = "./storage";   // made when it is needed
    std::string database_name = "rats_storage"; // the file's name without its ".dat"
    bool persist_to_disk = true;
    bool enable_sync = true;
    // A larger value is refused, from the application and from a peer.
    std::uint32_t max_value_size = 1024 * 1024;
    // A chunk of a snapshot ends with the entry that takes it past this.
    std::uint32_t sync_batch_bytes = 256 * 1024;
    // Between the starts of two snapshots for one peer, however often it asks.
    std::uint32_t sync_min_interval_ms = 5000;
};

struct StorageStatistics {
    std::size_t total_entries = 0;
    std::size_t deleted_entries = 0;    // tombstones
    std::uint64_t total_data_bytes = 0; // of the values
    std::uint64_t disk_usage_bytes = 0; // of the file, as last read or written
    std::uint64_t entries_synced = 0;   // new to this node, from peers
    std::uint64_t entries_sent = 0;
    std::uint64_t sync_requests_received = 0;
    std::uint64_t sync_requests_sent = 0;
    std::uint64_t sync_chunks_sent = 0;
    std::uint64_t sync_chunks_received = 0;
    std::uint64_t resyncs_scheduled = 0; // snapshots for peers that had no room for a write
    std::chrono::steady_clock::time_point last_sync_time;
    StorageSyncStatus sync_status = StorageSyncStatus::NotStarted;
};

using StorageChangeCallback = std::function<void(const StorageChangeEvent&)>;
using StorageSyncCompleteCallback =
    std::function<void(bool success, const std::string& error_message)>;

class RATS_API StorageManager final : public Subsystem {
public:
    explicit StorageManager(StorageConfig config = {});
    StorageManager(const StorageManager&) = delete;
    StorageManager& operator=(const StorageManager&) = delete;
    StorageManager(StorageManager&&) = delete;
    StorageManager& operator=(StorageManager&&) = delete;
    ~StorageManager() override; // saves what is not saved yet

    void attach(NodeContext& ctx) override;
    // Fails if the file could not be read (see load()) or its directory cannot be made.
    Status start() override;
    void stop() override;

    [[nodiscard]] const StorageConfig& get_config() const noexcept { return config_; }

    // Errc::invalid_argument for an empty key, limit_exceeded for a value over
    // StorageConfig::max_value_size.
    Status put(const std::string& key, const std::string& value);
    Status put(const std::string& key, std::int64_t value);
    Status put(const std::string& key, double value);
    Status put(const std::string& key, const std::vector<std::uint8_t>& value);
    Status put_json(const std::string& key, const degitx::json::Value& value);

    // Nothing if the key holds no value, or one of another type.
    [[nodiscard]] std::optional<std::string> get_string(const std::string& key) const;
    [[nodiscard]] std::optional<std::int64_t> get_int(const std::string& key) const;
    [[nodiscard]] std::optional<double> get_double(const std::string& key) const;
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> get_binary(const std::string& key) const;
    [[nodiscard]] std::optional<degitx::json::Value> get_json(const std::string& key) const;
    [[nodiscard]] std::optional<StorageValueType> get_type(const std::string& key) const;

    // Errc::not_found if the key holds no value.
    Status remove(const std::string& key);
    void clear(); // removes every key
    [[nodiscard]] bool has(const std::string& key) const;
    [[nodiscard]] std::vector<std::string> keys() const;
    [[nodiscard]] std::vector<std::string> keys_with_prefix(const std::string& prefix) const;
    [[nodiscard]] std::size_t size() const;
    [[nodiscard]] bool empty() const;

    // Writes the file now. What is written meanwhile may be in it or not.
    Status save();
    // Puts what is in the file in place of what the store holds; no file is success, and changes
    // nothing. Errc::data_corrupted or unsupported for a file that is no store this build can read.
    Status load();
    // Forgets the tombstones; how many. A peer that still has a removed key brings it back.
    std::size_t compact();

    // Asks a connected peer for all it has, as is done anyway when one connects. Errc::unsupported
    // with sync disabled, invalid_state without a node, not_connected without a peer.
    Status request_sync();
    [[nodiscard]] StorageSyncStatus get_sync_status() const;
    [[nodiscard]] bool is_synced() const; // a snapshot has arrived whole, ever

    // After each change, on the thread that made it: the caller's, or a network thread.
    void set_change_callback(StorageChangeCallback callback);
    // When a snapshot has arrived, or the peers asked for one have gone. On a network thread.
    void set_sync_complete_callback(StorageSyncCompleteCallback callback);

    [[nodiscard]] StorageStatistics get_statistics() const;
    [[nodiscard]] degitx::json::Value get_statistics_json() const;

private:
    using Clock = std::chrono::steady_clock;

    // A way through all entries in pieces, with the store free to change between them.
    struct Walk {
        std::optional<std::string> last; // the key it is at
        bool done = false;
    };

    struct PeerState {
        // What it is sent.
        bool owed = false;        // a snapshot is to start
        std::optional<Walk> walk; // one is under way
        bool full = false;        // until on_peer_writable
        std::optional<Clock::time_point> served_at;
        // What it has.
        bool has_store = false;       // it has asked too, so it knows this protocol
        bool awaited = false;         // its snapshot
        std::set<std::string> missed; // meanwhile new here from others, and not seen in it yet
    };

    void on_message(const PeerId& from, ByteView payload);
    void on_entry(const PeerId& from, ByteView payload);
    void on_request(const PeerId& from);
    void on_chunk(const PeerId& from, ByteView payload);
    void on_connected(const PeerId& id);
    void on_rerouted(const PeerId& id);
    void on_disconnected(const PeerId& id);
    void on_writable(const PeerId& id);

    // Until cancelled.
    degitx::async::Task<void> save_changes();
    degitx::async::Task<void> serve_peers();

    void save_if_changed();
    [[nodiscard]] std::vector<PeerId> peers_to_serve(Clock::time_point now,
                                                     Clock::time_point& next);
    void serve(const PeerId& id);

    Status write(StorageEntry entry);
    bool take(const PeerId& from, const StorageEntry& entry);
    void pass_on(const std::vector<std::string>& keys, const PeerId& from);
    void send_entries(const std::vector<PeerId>& peers, const std::vector<std::string>& keys);
    bool send(const std::vector<PeerId>& peers, ByteView message, std::uint64_t entries);
    void request_snapshot(const PeerId& id);

    // With mutex_ held.
    [[nodiscard]] const StorageEntry* find(const std::string& key) const;
    [[nodiscard]] const StorageEntry* find(const std::string& key, StorageValueType type) const;
    bool store(const StorageEntry& entry, std::vector<std::uint8_t>& replaced);
    std::uint32_t append_entries(Bytes& out, Walk& walk, std::size_t limit) const;
    [[nodiscard]] std::vector<PeerId> peers_up_to_date(const PeerId* except) const;
    void owe(PeerState& peer);
    void changed();
    void notify(degitx::async::Event& event);

    [[nodiscard]] std::string file_path() const;
    [[nodiscard]] Status make_directory() const;

    const StorageConfig config_;
    StorageChangeCallback change_callback_;
    StorageSyncCompleteCallback sync_complete_callback_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;

    std::mutex save_mutex_; // the file; taken before mutex_

    // All that follows, but for the events. Not held in a call to the network or the application.
    mutable std::mutex mutex_;
    std::map<std::string, StorageEntry> entries_; // in order, so that a key is a place in a Walk
    bool dirty_ = false;                          // the file does not have it all
    Status loaded_;                               // why the file must not be replaced
    std::unordered_map<PeerId, PeerState, PeerId::Hash> peers_;
    StorageStatistics stats_; // but for what is counted when asked
    bool synced_ = false;

    // The control loop's.
    degitx::async::Event unsaved_;
    degitx::async::Event wake_; // there may be a peer to serve

    std::unique_ptr<Tasks> tasks_; // while running; guarded by mutex_
};

} // namespace librats
