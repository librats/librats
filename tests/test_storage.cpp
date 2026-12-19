// StorageManager: alone, with a file, and among peers.

#include "librats/node/node.h"
#include "librats/node/node_context.h"
#include "librats/storage/storage.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_bytes.h"
#include "test_files.h"
#include "test_paths.h"
#include "test_raw_peer.h"
#include "test_status.h"

#ifdef RATS_STORAGE

using namespace librats;
using namespace std::chrono_literals;

namespace {

template <typename Pred>
bool wait_for(Pred pred, std::chrono::milliseconds timeout = 15s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(5ms);
    }
    return pred();
}

} // namespace

class StorageTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Named after the running case: TearDown deletes this directory, and ctest
        // runs the cases as concurrent processes in one working directory.
        test_dir_ = "./" + librats_test::scratch_name("test_storage_data");
        ASSERT_OK(degitx::sys::create_directories(test_dir_));
        cleanup_test_dir();
    }

    void TearDown() override {
        cleanup_test_dir();
        test::remove(test_dir_);
    }

    void cleanup_test_dir() {
        test::remove(test_dir_ + "/rats_storage.dat");
        test::remove(test_dir_ + "/rats_storage.idx");
        test::remove(test_dir_ + "/rats_storage.dat.tmp");
    }

    std::string test_dir_;
};

//=============================================================================
// StorageEntry Tests
//=============================================================================

TEST_F(StorageTest, EntrySerializationRoundtrip) {
    StorageEntry entry;
    entry.key = "test_key";
    entry.type = StorageValueType::String;
    entry.data = {'h', 'e', 'l', 'l', 'o'};
    entry.timestamp_ms = 1234567890123ULL;
    entry.origin_peer_id = "peer123";
    entry.deleted = false;
    entry.calculate_checksum();

    std::vector<uint8_t> serialized = entry.serialize();
    ASSERT_GT(serialized.size(), 0);

    StorageEntry restored;
    size_t bytes_read = 0;
    bool success = StorageEntry::deserialize(serialized, 0, restored, bytes_read);

    ASSERT_TRUE(success);
    EXPECT_EQ(restored.key, entry.key);
    EXPECT_EQ(restored.type, entry.type);
    EXPECT_EQ(restored.data, entry.data);
    EXPECT_EQ(restored.timestamp_ms, entry.timestamp_ms);
    EXPECT_EQ(restored.origin_peer_id, entry.origin_peer_id);
    EXPECT_EQ(restored.deleted, entry.deleted);
    EXPECT_EQ(restored.checksum, entry.checksum);
    EXPECT_EQ(bytes_read, serialized.size());
}

TEST_F(StorageTest, EntryChecksumVerification) {
    StorageEntry entry;
    entry.key = "checksum_test";
    entry.type = StorageValueType::Int64;
    entry.data = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A}; // 42 in big endian
    entry.timestamp_ms = 1000000;
    entry.origin_peer_id = "peer_abc";
    entry.calculate_checksum();

    EXPECT_TRUE(entry.verify_checksum());

    entry.data[0] = 0xFF;
    EXPECT_FALSE(entry.verify_checksum());
}

// The checksum is stored in the data file and sent with every synced entry, so its value is a
// format: CRC-32 (zlib's) over key, type, data, big-endian timestamp, origin peer and the deleted
// flag. The expected value was computed independently with Python's zlib.crc32.
TEST_F(StorageTest, EntryChecksumIsTheFormatsCrc32) {
    StorageEntry entry;
    entry.key = "checksum_test";
    entry.type = StorageValueType::Int64;
    entry.data = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A};
    entry.timestamp_ms = 1000000;
    entry.origin_peer_id = "peer_abc";
    entry.calculate_checksum();
    EXPECT_EQ(entry.checksum, 0x5afd6264U);
}

TEST_F(StorageTest, EntryLWWComparison) {
    StorageEntry older;
    older.key = "test";
    older.timestamp_ms = 1000;
    older.origin_peer_id = "peer_a";

    StorageEntry newer;
    newer.key = "test";
    newer.timestamp_ms = 2000;
    newer.origin_peer_id = "peer_b";

    EXPECT_TRUE(newer.wins_over(older));
    EXPECT_FALSE(older.wins_over(newer));

    StorageEntry same_time_a;
    same_time_a.key = "test";
    same_time_a.timestamp_ms = 1000;
    same_time_a.origin_peer_id = "peer_a";

    StorageEntry same_time_b;
    same_time_b.key = "test";
    same_time_b.timestamp_ms = 1000;
    same_time_b.origin_peer_id = "peer_b";

    EXPECT_TRUE(same_time_b.wins_over(same_time_a));
    EXPECT_FALSE(same_time_a.wins_over(same_time_b));
}

TEST_F(StorageTest, DeletedEntrySerializationRoundtrip) {
    StorageEntry entry;
    entry.key = "deleted_key";
    entry.type = StorageValueType::String;
    entry.data = {};
    entry.timestamp_ms = 9999999999ULL;
    entry.origin_peer_id = "deleter";
    entry.deleted = true;
    entry.calculate_checksum();

    std::vector<uint8_t> serialized = entry.serialize();

    StorageEntry restored;
    size_t bytes_read = 0;
    ASSERT_TRUE(StorageEntry::deserialize(serialized, 0, restored, bytes_read));

    EXPECT_EQ(restored.key, entry.key);
    EXPECT_TRUE(restored.deleted);
    EXPECT_TRUE(restored.data.empty());
}

//=============================================================================
// Value Type Conversion Tests
//=============================================================================

TEST_F(StorageTest, ValueTypeConversions) {
    EXPECT_EQ(storage_value_type_to_string(StorageValueType::Binary), "binary");
    EXPECT_EQ(storage_value_type_to_string(StorageValueType::String), "string");
    EXPECT_EQ(storage_value_type_to_string(StorageValueType::Int64), "int64");
    EXPECT_EQ(storage_value_type_to_string(StorageValueType::Double), "double");
    EXPECT_EQ(storage_value_type_to_string(StorageValueType::Json), "json");

    EXPECT_EQ(string_to_storage_value_type("binary"), StorageValueType::Binary);
    EXPECT_EQ(string_to_storage_value_type("string"), StorageValueType::String);
    EXPECT_EQ(string_to_storage_value_type("int64"), StorageValueType::Int64);
    EXPECT_EQ(string_to_storage_value_type("double"), StorageValueType::Double);
    EXPECT_EQ(string_to_storage_value_type("json"), StorageValueType::Json);

    EXPECT_EQ(string_to_storage_value_type("unknown"), StorageValueType::Binary);
}

//=============================================================================
// StorageManager Basic Operations Tests (standalone, no network)
//=============================================================================

class StorageManagerTest : public StorageTest {
protected:
    void SetUp() override {
        StorageTest::SetUp();

        config_.data_directory = test_dir_;
        config_.database_name = "test_storage";
        config_.persist_to_disk = true;
        config_.enable_sync = false; // standalone for unit tests
    }

    void TearDown() override {
        storage_.reset();

        test::remove(test_dir_ + "/test_storage.dat");
        test::remove(test_dir_ + "/test_storage.idx");
        test::remove(test_dir_ + "/test_storage.dat.tmp");

        StorageTest::TearDown();
    }

    std::unique_ptr<StorageManager> storage_;
    StorageConfig config_;
};

TEST_F(StorageManagerTest, PutAndGetString) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("key1", std::string("value1")));

    auto result = storage_->get_string("key1");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, "value1");

    auto missing = storage_->get_string("nonexistent");
    EXPECT_FALSE(missing.has_value());
}

TEST_F(StorageManagerTest, PutAndGetInt64) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("int_key", int64_t(42)));
    auto result = storage_->get_int("int_key");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, 42);

    ASSERT_OK(storage_->put("neg_key", int64_t(-12345)));
    auto neg_result = storage_->get_int("neg_key");
    ASSERT_TRUE(neg_result.has_value());
    EXPECT_EQ(*neg_result, -12345);

    ASSERT_OK(storage_->put("large_key", int64_t(9223372036854775807LL)));
    auto large_result = storage_->get_int("large_key");
    ASSERT_TRUE(large_result.has_value());
    EXPECT_EQ(*large_result, 9223372036854775807LL);
}

TEST_F(StorageManagerTest, PutAndGetDouble) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("double_key", 3.14159265359));
    auto result = storage_->get_double("double_key");
    ASSERT_TRUE(result.has_value());
    EXPECT_DOUBLE_EQ(*result, 3.14159265359);

    ASSERT_OK(storage_->put("zero", 0.0));
    auto zero_result = storage_->get_double("zero");
    ASSERT_TRUE(zero_result.has_value());
    EXPECT_DOUBLE_EQ(*zero_result, 0.0);
}

TEST_F(StorageManagerTest, PutAndGetBinary) {
    storage_ = std::make_unique<StorageManager>(config_);

    std::vector<uint8_t> binary_data = {0x00, 0x01, 0x02, 0xFF, 0xFE, 0x80};
    ASSERT_OK(storage_->put("binary_key", binary_data));

    auto result = storage_->get_binary("binary_key");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, binary_data);
}

TEST_F(StorageManagerTest, PutAndGetJson) {
    storage_ = std::make_unique<StorageManager>(config_);

    degitx::json::Value json_data = {{"name", "test"},
                                     {"count", 42},
                                     {"nested", {{"a", 1}, {"b", 2}}},
                                     {"array", {1, 2, 3, 4, 5}}};

    ASSERT_OK(storage_->put_json("json_key", json_data));

    auto result = storage_->get_json("json_key");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, json_data);
}

TEST_F(StorageManagerTest, TypeMismatchReturnsNullopt) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("str_key", std::string("hello")));

    EXPECT_FALSE(storage_->get_int("str_key").has_value());
    EXPECT_FALSE(storage_->get_double("str_key").has_value());
    EXPECT_FALSE(storage_->get_binary("str_key").has_value());
    EXPECT_FALSE(storage_->get_json("str_key").has_value());

    EXPECT_TRUE(storage_->get_string("str_key").has_value());
}

TEST_F(StorageManagerTest, DeleteKey) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("to_delete", std::string("value")));
    EXPECT_TRUE(storage_->has("to_delete"));

    ASSERT_OK(storage_->remove("to_delete"));
    EXPECT_FALSE(storage_->has("to_delete"));

    EXPECT_EQ(storage_->remove("nonexistent"), Errc::not_found);
    EXPECT_EQ(storage_->remove("to_delete"), Errc::not_found);
}

TEST_F(StorageManagerTest, HasKey) {
    storage_ = std::make_unique<StorageManager>(config_);

    EXPECT_FALSE(storage_->has("key"));

    ASSERT_OK(storage_->put("key", std::string("value")));
    EXPECT_TRUE(storage_->has("key"));

    ASSERT_OK(storage_->remove("key"));
    EXPECT_FALSE(storage_->has("key"));
}

TEST_F(StorageManagerTest, KeysAndSize) {
    storage_ = std::make_unique<StorageManager>(config_);

    EXPECT_EQ(storage_->size(), 0);
    EXPECT_TRUE(storage_->empty());

    ASSERT_OK(storage_->put("key1", std::string("v1")));
    ASSERT_OK(storage_->put("key2", std::string("v2")));
    ASSERT_OK(storage_->put("key3", std::string("v3")));

    EXPECT_EQ(storage_->size(), 3);
    EXPECT_FALSE(storage_->empty());

    auto all_keys = storage_->keys();
    EXPECT_EQ(all_keys.size(), 3);
    EXPECT_TRUE(std::find(all_keys.begin(), all_keys.end(), "key1") != all_keys.end());
    EXPECT_TRUE(std::find(all_keys.begin(), all_keys.end(), "key2") != all_keys.end());
    EXPECT_TRUE(std::find(all_keys.begin(), all_keys.end(), "key3") != all_keys.end());
}

TEST_F(StorageManagerTest, KeysWithPrefix) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("user:1", std::string("alice")));
    ASSERT_OK(storage_->put("user:2", std::string("bob")));
    ASSERT_OK(storage_->put("post:1", std::string("hello")));
    ASSERT_OK(storage_->put("post:2", std::string("world")));

    EXPECT_EQ(storage_->keys_with_prefix("user:").size(), 2);
    EXPECT_EQ(storage_->keys_with_prefix("post:").size(), 2);
    EXPECT_EQ(storage_->keys_with_prefix("comment:").size(), 0);
}

TEST_F(StorageManagerTest, Clear) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("k1", std::string("v1")));
    ASSERT_OK(storage_->put("k2", std::string("v2")));
    EXPECT_EQ(storage_->size(), 2);

    storage_->clear();
    EXPECT_EQ(storage_->size(), 0);
    EXPECT_TRUE(storage_->empty());
}

TEST_F(StorageManagerTest, UpdateExistingKey) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("key", std::string("original")));
    EXPECT_EQ(*storage_->get_string("key"), "original");

    ASSERT_OK(storage_->put("key", std::string("updated")));
    EXPECT_EQ(*storage_->get_string("key"), "updated");

    EXPECT_EQ(storage_->size(), 1);
}

//=============================================================================
// Persistence Tests
//=============================================================================

TEST_F(StorageManagerTest, SaveAndLoad) {
    {
        auto storage = std::make_unique<StorageManager>(config_);

        ASSERT_OK(storage->put("str", std::string("hello")));
        ASSERT_OK(storage->put("int", int64_t(42)));
        ASSERT_OK(storage->put("dbl", 3.14));
        ASSERT_OK(storage->put("bin", std::vector<uint8_t>{1, 2, 3}));
        ASSERT_OK(storage->put_json("json", degitx::json::Value({{"a", 1}})));

        ASSERT_OK(storage->save());
    }

    {
        auto storage = std::make_unique<StorageManager>(config_);

        EXPECT_EQ(storage->size(), 5);
        EXPECT_EQ(*storage->get_string("str"), "hello");
        EXPECT_EQ(*storage->get_int("int"), 42);
        EXPECT_DOUBLE_EQ(*storage->get_double("dbl"), 3.14);
        EXPECT_EQ(*storage->get_binary("bin"), (std::vector<uint8_t>{1, 2, 3}));
        EXPECT_EQ(*storage->get_json("json"), degitx::json::Value({{"a", 1}}));
    }
}

TEST_F(StorageManagerTest, PersistenceWithDeletedKeys) {
    {
        auto storage = std::make_unique<StorageManager>(config_);

        ASSERT_OK(storage->put("keep", std::string("value")));
        ASSERT_OK(storage->put("delete", std::string("gone")));
        ASSERT_OK(storage->remove("delete"));

        ASSERT_OK(storage->save());
    }

    {
        auto storage = std::make_unique<StorageManager>(config_);

        EXPECT_TRUE(storage->has("keep"));
        EXPECT_FALSE(storage->has("delete"));
        EXPECT_EQ(storage->size(), 1);
    }
}

TEST_F(StorageManagerTest, Compaction) {
    storage_ = std::make_unique<StorageManager>(config_);

    for (int i = 0; i < 10; i++) {
        ASSERT_OK(storage_->put("key" + std::to_string(i), std::string("value")));
    }
    for (int i = 0; i < 5; i++) {
        ASSERT_OK(storage_->remove("key" + std::to_string(i)));
    }

    EXPECT_EQ(storage_->size(), 5);

    size_t removed = storage_->compact();
    EXPECT_EQ(removed, 5);
    EXPECT_EQ(storage_->size(), 5);
}

//=============================================================================
// Statistics Tests
//=============================================================================

TEST_F(StorageManagerTest, Statistics) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("k1", std::string("value1")));
    ASSERT_OK(storage_->put("k2", std::string("value2")));
    ASSERT_OK(storage_->put("k3", std::string("value3")));
    ASSERT_OK(storage_->remove("k2"));

    auto stats = storage_->get_statistics();
    EXPECT_EQ(stats.total_entries, 2);
    EXPECT_EQ(stats.deleted_entries, 1);
    EXPECT_GT(stats.total_data_bytes, 0);
}

TEST_F(StorageManagerTest, StatisticsJson) {
    storage_ = std::make_unique<StorageManager>(config_);

    ASSERT_OK(storage_->put("key", std::string("value")));

    auto json_stats = storage_->get_statistics_json();
    EXPECT_TRUE(json_stats.contains("total_entries"));
    EXPECT_TRUE(json_stats.contains("deleted_entries"));
    EXPECT_TRUE(json_stats.contains("total_data_bytes"));
    EXPECT_TRUE(json_stats.contains("sync_status"));

    EXPECT_EQ(json_stats["total_entries"].get<int>(), 1);
    EXPECT_EQ(json_stats["sync_status"].get<std::string_view>(), "not_started");
}

//=============================================================================
// Edge Cases Tests
//=============================================================================

TEST_F(StorageManagerTest, EmptyKeyRejected) {
    storage_ = std::make_unique<StorageManager>(config_);

    EXPECT_EQ(storage_->put("", std::string("value")), Errc::invalid_argument);
    EXPECT_FALSE(storage_->has(""));
}

TEST_F(StorageManagerTest, LargeValue) {
    storage_ = std::make_unique<StorageManager>(config_);

    std::string large_value(1024 * 1024, 'x');
    ASSERT_OK(storage_->put("large", large_value));

    auto result = storage_->get_string("large");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->size(), large_value.size());
    EXPECT_EQ(*result, large_value);
}

TEST_F(StorageManagerTest, SpecialCharactersInKey) {
    storage_ = std::make_unique<StorageManager>(config_);

    std::string special_key = "key/with:special\nchars\t!@#$%";

    ASSERT_OK(storage_->put(special_key, std::string("value")));
    EXPECT_TRUE(storage_->has(special_key));
    EXPECT_EQ(*storage_->get_string(special_key), "value");
}

TEST_F(StorageManagerTest, BinaryValueWithNullBytes) {
    storage_ = std::make_unique<StorageManager>(config_);

    std::vector<uint8_t> binary_with_nulls = {0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00};
    ASSERT_OK(storage_->put("nullbytes", binary_with_nulls));

    auto result = storage_->get_binary("nullbytes");
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, binary_with_nulls);
}

//=============================================================================
// Change Callback Tests
//=============================================================================

TEST_F(StorageManagerTest, ChangeCallback) {
    storage_ = std::make_unique<StorageManager>(config_);

    StorageChangeEvent last_event;
    int callback_count = 0;

    storage_->set_change_callback([&](const StorageChangeEvent& event) {
        last_event = event;
        callback_count++;
    });

    ASSERT_OK(storage_->put("key", std::string("value")));
    EXPECT_EQ(callback_count, 1);
    EXPECT_EQ(last_event.operation, StorageOperation::Put);
    EXPECT_EQ(last_event.key, "key");
    EXPECT_EQ(last_event.type, StorageValueType::String);

    ASSERT_OK(storage_->remove("key"));
    EXPECT_EQ(callback_count, 2);
    EXPECT_EQ(last_event.operation, StorageOperation::Delete);
    EXPECT_EQ(last_event.key, "key");
}

//=============================================================================
// Network Replication Tests (two Nodes)
//=============================================================================

namespace {

NodeConfig storage_node_config(bool listen, size_t send_queue_limit = 0) {
    NodeConfig c;
    c.bind_address = "127.0.0.1";
    c.security = NodeConfig::Security::Noise;
    c.enable_listen = listen;
    c.protocol = librats_test::test_protocol();
    c.send_queue_limit = send_queue_limit;
    return c;
}

StorageConfig mem_storage_config() {
    StorageConfig c;
    c.persist_to_disk = false; // memory-only: no disk side effects in this test
    c.enable_sync = true;
    return c;
}

} // namespace

class StorageReplicationTest : public ::testing::Test {};

// A put on one node propagates to a connected peer.
TEST_F(StorageReplicationTest, PutPropagatesToPeer) {
    Node server(storage_node_config(true));
    Node client(storage_node_config(false));

    auto server_store = std::make_unique<StorageManager>(mem_storage_config());
    auto client_store = std::make_unique<StorageManager>(mem_storage_config());
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "peers did not connect";

    // Write on the server; the client should receive it via replication.
    ASSERT_OK(srv->put("shared_key", std::string("shared_value")));
    EXPECT_TRUE(wait_for([&] {
        auto v = cli->get_string("shared_key");
        return v.has_value() && *v == "shared_value";
    })) << "put did not replicate to peer";

    // A delete also propagates.
    ASSERT_OK(srv->remove("shared_key"));
    EXPECT_TRUE(wait_for([&] { return !cli->has("shared_key"); })) << "delete did not replicate";

    client.stop();
    server.stop();
}

// A peer that connects later catches up via the anti-entropy snapshot exchange.
TEST_F(StorageReplicationTest, SnapshotSyncOnConnect) {
    Node server(storage_node_config(true));
    Node client(storage_node_config(false));

    auto server_store = std::make_unique<StorageManager>(mem_storage_config());
    auto client_store = std::make_unique<StorageManager>(mem_storage_config());
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());

    // Pre-populate the server BEFORE the client connects.
    ASSERT_OK(srv->put("k1", std::string("v1")));
    ASSERT_OK(srv->put("k2", int64_t(99)));

    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not connect";

    EXPECT_TRUE(wait_for([&] {
        auto v1 = cli->get_string("k1");
        auto v2 = cli->get_int("k2");
        return v1.has_value() && *v1 == "v1" && v2.has_value() && *v2 == 99;
    })) << "client did not catch up via snapshot sync";

    client.stop();
    server.stop();
}

//=============================================================================
// Backpressure: a snapshot is a paced stream, not one message
//=============================================================================

namespace {

// Fills `store` with `count` values of `value_bytes` each, keyed k000000…
size_t fill(StorageManager& store, size_t count, size_t value_bytes, const char* prefix = "k") {
    const std::string value(value_bytes, 'v');
    char key[64];
    for (size_t i = 0; i < count; ++i) {
        std::snprintf(key, sizeof(key), "%s%06zu", prefix, i);
        EXPECT_OK(store.put(key, value)) << "put failed at " << i;
    }
    return count * value_bytes;
}

} // namespace

// The regression this whole design exists for. A database far larger than a
// connection's send high-water mark (8 MiB by default) used to be serialized
// into ONE sync response — which the transport answers by dropping the peer as
// a slow consumer, on every single connect. Streamed in bounded chunks it
// simply arrives, and the link survives.
TEST_F(StorageReplicationTest, OversizedDatabaseSyncsWithoutDroppingThePeer) {
    Node server(storage_node_config(true));
    Node client(storage_node_config(false));

    auto server_store = std::make_unique<StorageManager>(mem_storage_config());
    auto client_store = std::make_unique<StorageManager>(mem_storage_config());
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());

    // 12 MiB: past the 8 MiB high-water mark at which a connection drops its
    // peer, and past the 2 MiB mark at which send() starts answering "no room".
    constexpr size_t kEntries = 192;
    constexpr size_t kValue = 64 * 1024;
    fill(*srv, kEntries, kValue);

    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1 && server.peer_count() == 1; }))
        << "peers did not connect";

    ASSERT_TRUE(wait_for([&] { return cli->size() == kEntries; }, 60s))
        << "client received " << cli->size() << " of " << kEntries << " entries";

    // Every value arrived intact, not just every key.
    for (size_t i : {size_t(0), kEntries / 2, kEntries - 1}) {
        char key[64];
        std::snprintf(key, sizeof(key), "k%06zu", i);
        auto v = cli->get_string(key);
        ASSERT_TRUE(v.has_value()) << "missing " << key;
        EXPECT_EQ(v->size(), kValue) << "truncated " << key;
    }

    // The point: still connected. Under the old one-message snapshot the peer
    // was gone with CloseReason::SlowConsumer long before this line.
    EXPECT_EQ(client.peer_count(), 1u);
    EXPECT_EQ(server.peer_count(), 1u);

    // And it arrived as a stream: 12 MiB cannot fit in one 256 KiB chunk.
    EXPECT_GT(cli->get_statistics().sync_chunks_received, 1u);
    EXPECT_GT(srv->get_statistics().sync_chunks_sent, 1u);

    client.stop();
    server.stop();
}

// The same thing on a deliberately tiny send queue, so the pacing loop has to
// stop and resume many times over rather than a handful. Cheap to run, and it
// exercises the send()-said-no path densely.
TEST_F(StorageReplicationTest, SnapshotPacesAgainstATinySendQueue) {
    // 128 KiB queue: "no room" at 32 KiB, peer dropped at 128 KiB.
    Node server(storage_node_config(true, 128 * 1024));
    Node client(storage_node_config(false, 128 * 1024));

    StorageConfig cfg = mem_storage_config();
    cfg.sync_batch_bytes = 16 * 1024; // must stay under the 32 KiB low-water mark
    cfg.max_value_size = 16 * 1024;

    auto server_store = std::make_unique<StorageManager>(cfg);
    auto client_store = std::make_unique<StorageManager>(cfg);
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());

    constexpr size_t kEntries = 400;
    fill(*srv, kEntries, 4 * 1024); // 1.6 MiB — 12x the whole send queue

    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not connect";

    ASSERT_TRUE(wait_for([&] { return cli->size() == kEntries; }, 60s))
        << "client received " << cli->size() << " of " << kEntries << " entries";
    EXPECT_EQ(client.peer_count(), 1u);
    EXPECT_EQ(server.peer_count(), 1u);
    EXPECT_GT(srv->get_statistics().sync_chunks_sent, 10u) << "should have taken many chunks";

    client.stop();
    server.stop();
}

// Both ends ask for a snapshot on connect, so two large streams cross on the
// one link. Each is paced against that link independently and both converge.
TEST_F(StorageReplicationTest, SnapshotsCrossingInBothDirectionsConverge) {
    Node server(storage_node_config(true, 128 * 1024));
    Node client(storage_node_config(false, 128 * 1024));

    StorageConfig cfg = mem_storage_config();
    cfg.sync_batch_bytes = 16 * 1024;
    cfg.max_value_size = 16 * 1024;

    auto server_store = std::make_unique<StorageManager>(cfg);
    auto client_store = std::make_unique<StorageManager>(cfg);
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());

    // Disjoint key spaces, so the merged size is the sum and neither side can
    // pass by having simply kept its own data.
    constexpr size_t kEach = 200;
    fill(*srv, kEach, 4 * 1024, "server-");
    fill(*cli, kEach, 4 * 1024, "client-");

    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not connect";

    ASSERT_TRUE(wait_for([&] { return cli->size() == 2 * kEach && srv->size() == 2 * kEach; }, 60s))
        << "client has " << cli->size() << ", server has " << srv->size() << ", expected "
        << 2 * kEach << " on both";
    EXPECT_EQ(cli->keys_with_prefix("server-").size(), kEach);
    EXPECT_EQ(srv->keys_with_prefix("client-").size(), kEach);
    EXPECT_EQ(client.peer_count(), 1u);
    EXPECT_EQ(server.peer_count(), 1u);

    client.stop();
    server.stop();
}

// A burst of writes far bigger than the link can carry does not kill the peer:
// the writes that could not be sent individually are made good by the snapshot
// the congested peer is then owed.
TEST_F(StorageReplicationTest, WriteBurstOverflowingTheLinkStillConverges) {
    Node server(storage_node_config(true, 128 * 1024));
    Node client(storage_node_config(false, 128 * 1024));

    StorageConfig cfg = mem_storage_config();
    cfg.sync_batch_bytes = 16 * 1024;
    cfg.max_value_size = 16 * 1024;
    cfg.sync_min_interval_ms = 100; // re-sync promptly rather than every 5 s

    auto server_store = std::make_unique<StorageManager>(cfg);
    auto client_store = std::make_unique<StorageManager>(cfg);
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not connect";
    ASSERT_TRUE(wait_for([&] { return cli->is_synced(); })) << "initial sync did not finish";

    // Written as fast as put() will go, with no regard for the link at all —
    // which is exactly how an application uses a key-value store.
    constexpr size_t kEntries = 600;
    fill(*srv, kEntries, 4 * 1024);

    ASSERT_TRUE(wait_for([&] { return cli->size() == kEntries; }, 60s))
        << "client has " << cli->size() << " of " << kEntries;
    EXPECT_EQ(client.peer_count(), 1u) << "peer was dropped under the burst";
    EXPECT_EQ(server.peer_count(), 1u);

    client.stop();
    server.stop();
}

// A peer cannot make us store a value bigger than our own limit — the guard a
// local put() has always had, applied to the wire too.
TEST_F(StorageReplicationTest, RemoteEntryOverOurLimitIsRejected) {
    Node server(storage_node_config(true));
    Node client(storage_node_config(false));

    StorageConfig big_cfg = mem_storage_config();
    big_cfg.max_value_size = 512 * 1024;
    StorageConfig small_cfg = mem_storage_config();
    small_cfg.max_value_size = 16 * 1024;

    auto server_store = std::make_unique<StorageManager>(big_cfg);
    auto client_store = std::make_unique<StorageManager>(small_cfg);
    StorageManager* srv = server_store.get();
    StorageManager* cli = client_store.get();

    server.add_subsystem(std::move(server_store));
    client.add_subsystem(std::move(client_store));

    ASSERT_OK(server.start());
    ASSERT_OK(client.start());
    client.connect("127.0.0.1", server.listen_port());
    ASSERT_TRUE(wait_for([&] { return client.peer_count() == 1; })) << "did not connect";

    ASSERT_OK(srv->put("huge", std::string(256 * 1024, 'x')));
    ASSERT_OK(srv->put("small", std::string(1024, 'x')));

    // The value within the client's limit lands; the one past it never does.
    ASSERT_TRUE(wait_for([&] { return cli->has("small"); })) << "small value did not replicate";
    EXPECT_FALSE(cli->has("huge"));
    EXPECT_EQ(client.peer_count(), 1u) << "an oversized entry must not cost the link";

    client.stop();
    server.stop();
}

//=============================================================================
// Configuration limits
//=============================================================================

TEST_F(StorageManagerTest, ValueOverMaxSizeIsRejected) {
    StorageConfig cfg = config_;
    cfg.max_value_size = 4096;
    storage_ = std::make_unique<StorageManager>(cfg);

    EXPECT_OK(storage_->put("ok", std::string(4096, 'x')));
    EXPECT_EQ(storage_->put("too_big", std::string(4097, 'x')), Errc::limit_exceeded);
    EXPECT_FALSE(storage_->has("too_big"));
}

// A value or a chunk bigger than what a send queue reports room for would make
// the first link it travels on unwritable, so both are clamped rather than
// trusted — the old 16 MiB default was twice the mark that drops a peer.
TEST_F(StorageManagerTest, ConfigSizeLimitsAreClamped) {
    StorageConfig cfg = config_;
    cfg.max_value_size = 64 * 1024 * 1024;
    cfg.sync_batch_bytes = 64 * 1024 * 1024;
    storage_ = std::make_unique<StorageManager>(cfg);
    EXPECT_EQ(storage_->get_config().max_value_size, StorageConfig::kMaxValueSize);
    EXPECT_EQ(storage_->get_config().sync_batch_bytes, StorageConfig::kMaxSyncBatchBytes);

    // A batch too small to be worth its own framing is raised to the floor.
    cfg.max_value_size = 1024;
    cfg.sync_batch_bytes = 1;
    storage_.reset();
    storage_ = std::make_unique<StorageManager>(cfg);
    EXPECT_EQ(storage_->get_config().max_value_size, 1024u);
    EXPECT_EQ(storage_->get_config().sync_batch_bytes, StorageConfig::kMinSyncBatchBytes);

    // The default must already be safe against the default connection queue.
    const StorageConfig defaults;
    EXPECT_LE(defaults.max_value_size, StorageConfig::kMaxValueSize);
    EXPECT_LE(defaults.sync_batch_bytes, StorageConfig::kMaxSyncBatchBytes);
}

//=============================================================================
// Entry framing under hostile input
//=============================================================================

// An entry declares its own length, and every field is read against that length.
// A key length that reaches past the entry must fail rather than read on into
// whatever follows it in the batch.
TEST_F(StorageTest, DeserializeRejectsFieldReachingPastTheEntry) {
    StorageEntry entry;
    entry.key = "k";
    entry.type = StorageValueType::String;
    entry.data = {'v'};
    entry.timestamp_ms = 1;
    entry.origin_peer_id = "p";
    entry.calculate_checksum();

    std::vector<uint8_t> buf = entry.serialize();
    // Inflate the key length to cover the whole entry and then some.
    buf[4] = 0xFF;
    buf[5] = 0xFF;
    buf[6] = 0xFF;
    buf[7] = 0xFF;

    StorageEntry out;
    size_t bytes_read = 0;
    EXPECT_FALSE(StorageEntry::deserialize(buf, 0, out, bytes_read));

    // A total length past the end of the buffer is refused too.
    buf = entry.serialize();
    buf[0] = 0x7F;
    EXPECT_FALSE(StorageEntry::deserialize(buf, 0, out, bytes_read));
}

// Two entries back to back: the first must consume exactly its own bytes, so
// the second starts where it should. This is what walking a snapshot chunk does.
TEST_F(StorageTest, DeserializeStopsAtTheEntryBoundary) {
    StorageEntry a, b;
    a.key = "alpha";
    a.type = StorageValueType::String;
    a.data = {'1'};
    a.timestamp_ms = 10;
    a.origin_peer_id = "pa";
    a.calculate_checksum();
    b.key = "beta";
    b.type = StorageValueType::Binary;
    b.data = {9, 8, 7};
    b.timestamp_ms = 20;
    b.origin_peer_id = "pb";
    b.calculate_checksum();

    std::vector<uint8_t> buf;
    a.serialize_into(buf);
    const size_t first_size = buf.size();
    b.serialize_into(buf);

    EXPECT_EQ(first_size, a.serialized_size());
    EXPECT_EQ(buf.size(), a.serialized_size() + b.serialized_size());

    StorageEntry out;
    size_t read_a = 0, read_b = 0;
    ASSERT_TRUE(StorageEntry::deserialize(buf, 0, out, read_a));
    EXPECT_EQ(read_a, first_size);
    EXPECT_EQ(out.key, "alpha");
    EXPECT_TRUE(out.verify_checksum());

    ASSERT_TRUE(StorageEntry::deserialize(buf, read_a, out, read_b));
    EXPECT_EQ(read_a + read_b, buf.size());
    EXPECT_EQ(out.key, "beta");
    EXPECT_EQ(out.data, (std::vector<uint8_t>{9, 8, 7}));
    EXPECT_TRUE(out.verify_checksum());
}

// The pointer overload parses straight out of a receive buffer, at an offset,
// without the caller copying the payload into a vector first.
TEST_F(StorageTest, DeserializeFromRawBufferAtOffset) {
    StorageEntry entry;
    entry.key = "raw";
    entry.type = StorageValueType::Int64;
    entry.data = {0, 0, 0, 0, 0, 0, 0, 42};
    entry.timestamp_ms = 7;
    entry.origin_peer_id = "p";
    entry.calculate_checksum();

    std::vector<uint8_t> buf{0xAA, 0xBB}; // an opcode + flags byte ahead of it
    entry.serialize_into(buf);

    StorageEntry out;
    size_t bytes_read = 0;
    ASSERT_TRUE(StorageEntry::deserialize(buf.data(), buf.size(), 2, out, bytes_read));
    EXPECT_EQ(bytes_read, buf.size() - 2);
    EXPECT_EQ(out.key, "raw");
    EXPECT_EQ(out.data, entry.data);

    // One byte short of complete: refused, not read past.
    EXPECT_FALSE(StorageEntry::deserialize(buf.data(), buf.size() - 1, 2, out, bytes_read));
}

// The ordered map turns a prefix query into a range scan; the boundaries are
// what a scan gets wrong, so they are what this checks.
TEST_F(StorageManagerTest, KeysWithPrefixScansOnlyTheRange) {
    storage_ = std::make_unique<StorageManager>(config_);

    for (const char* k : {"a", "user", "user:1", "user:2", "user;", "usez", "zzz"}) {
        ASSERT_OK(storage_->put(k, std::string("v")));
    }

    auto found = storage_->keys_with_prefix("user:");
    std::sort(found.begin(), found.end());
    EXPECT_EQ(found, (std::vector<std::string>{"user:1", "user:2"}));

    found = storage_->keys_with_prefix("user");
    std::sort(found.begin(), found.end());
    EXPECT_EQ(found, (std::vector<std::string>{"user", "user:1", "user:2", "user;"}));

    EXPECT_TRUE(storage_->keys_with_prefix("nothing").empty());
    EXPECT_EQ(storage_->keys_with_prefix("").size(), 7u);
}

// The bytes an entry is on the wire and on disk; the checksum was computed with zlib.
TEST_F(StorageTest, AnEntryIsTheBytesItWas) {
    StorageEntry entry;
    entry.key = "k";
    entry.type = StorageValueType::Double;
    entry.data = {1, 2, 3};
    entry.timestamp_ms = 0x0102030405060708;
    entry.origin_peer_id = "peer";
    entry.calculate_checksum();
    EXPECT_EQ(entry.serialize(),
              librats::test::hex("00000022 00000001 6b 04 00 0102030405060708 00000004 70656572"
                                 " 00000003 010203 d617d26c"));
}

// A store written by an earlier build loads, and saving it again gives the same file.
TEST_F(StorageManagerTest, AStoreFileIsTheBytesItWas) {
    const auto entry_bytes = [](const char* key, StorageValueType type, std::vector<uint8_t> data) {
        StorageEntry entry;
        entry.key = key;
        entry.type = type;
        entry.data = std::move(data);
        entry.timestamp_ms = 7;
        entry.origin_peer_id = "p";
        entry.calculate_checksum();
        return entry.serialize();
    };
    std::vector<uint8_t> file = librats::test::hex("52415453 00000001 00000002"); // "RATS", 1, 2
    for (const auto& bytes :
         {entry_bytes("double", StorageValueType::Double, librats::test::hex("bff8000000000000")),
          entry_bytes("int", StorageValueType::Int64, librats::test::hex("fffffffffffffffe"))}) {
        file.insert(file.end(), bytes.begin(), bytes.end());
    }
    const std::string path = test_dir_ + "/test_storage.dat";
    ASSERT_OK(test::write_file(path, file));

    storage_ = std::make_unique<StorageManager>(config_);
    EXPECT_EQ(storage_->get_int("int"), -2);
    EXPECT_EQ(storage_->get_double("double"), -1.5);
    test::remove(path);
    ASSERT_OK(storage_->save());
    EXPECT_EQ(librats::test::read_file(path), file);
}

//=============================================================================
// What a store promises, whatever happens to its node, its file and its peers
//=============================================================================

namespace {

using test::ascii;
using test::hex;
using test::operator+;
using test::RawPeer;

// What a subsystem's PeerNetwork is to this one, but for what a test changes: whether a peer has
// room, and which handlers it hears from.
class MeddledNetwork final : public PeerNetwork {
public:
    PeerNetwork* real = nullptr;
    std::atomic<bool> room{true};
    std::atomic<bool> swallows{false}; // all that is sent, at its leisure
    std::atomic<int> asked_for_room{0};
    std::atomic<int> sent{0};
    PeerEventHandler writable;
    PeerEventHandler rerouted;

    const PeerId& local_id() const override { return real->local_id(); }
    std::uint16_t listen_port() const override { return real->listen_port(); }
    const std::string& protocol() const override { return real->protocol(); }
    void connect(const Address& address) override { real->connect(address); }
    bool send(const PeerId& to, MessageType type, ByteView payload, SendOptions options) override {
        ++sent;
        if (swallows) {
            std::this_thread::sleep_for(1ms);
            return true;
        }
        return real->send(to, type, payload, options) && room;
    }
    bool broadcast(MessageType type, ByteView payload, SendOptions options) override {
        return real->broadcast(type, payload, options);
    }
    std::vector<PeerId> connected_peers() const override { return real->connected_peers(); }
    std::vector<PeerInfo> peers() const override { return real->peers(); }
    void on(MessageType type, MessageHandler handler) override {
        real->on(type, std::move(handler));
    }
    void on_peer_connected(PeerEventHandler handler) override {
        real->on_peer_connected(std::move(handler));
    }
    void on_peer_disconnected(PeerDisconnectHandler handler) override {
        real->on_peer_disconnected(std::move(handler));
    }
    void on_dial_failed(DialFailedHandler handler) override {
        real->on_dial_failed(std::move(handler));
    }
    void on_peer_writable(PeerEventHandler handler) override { writable = std::move(handler); }
    void on_peer_rerouted(PeerEventHandler handler) override { rerouted = std::move(handler); }
    bool peer_writable(const PeerId& /*id*/) const override {
        ++const_cast<MeddledNetwork*>(this)->asked_for_room;
        return room;
    }
};

// A store on a network that the test meddles with.
class MeddledStore final : public Subsystem {
public:
    MeddledStore(StorageConfig config, MeddledNetwork& network)
        : store(std::move(config)), network_(&network) {}
    void attach(NodeContext& ctx) override {
        network_->real = &ctx.network;
        NodeContext meddled{*network_, ctx.events, ctx.services, ctx.runtime};
        store.attach(meddled);
    }
    Status start() override { return store.start(); }
    void stop() override { store.stop(); }

    StorageManager store;

private:
    MeddledNetwork* network_;
};

struct StoreNode {
    explicit StoreNode(StorageConfig config = mem_storage_config())
        : node(RawPeer::config()),
          store(*node.add_subsystem(std::make_unique<StorageManager>(std::move(config)))) {}

    void connect(StoreNode& to) { node.connect("127.0.0.1", to.node.listen_port()); }

    Node node;
    StorageManager& store;
};

// An entry as a peer sends it.
Bytes entry_message(const std::string& key, std::uint64_t timestamp_ms, const std::string& value) {
    const StorageEntry entry(key, StorageValueType::String, ascii(value), timestamp_ms, "peer");
    return hex("01") + entry.serialize();
}
Bytes chunk_message(bool last, const std::vector<StorageEntry>& entries) {
    Bytes message = last ? hex("03 01 000000") : hex("03 00 000000");
    message.push_back(static_cast<std::uint8_t>(entries.size()));
    for (const StorageEntry& entry : entries) {
        entry.serialize_into(message);
    }
    return message;
}
StorageEntry text_entry(const std::string& key, std::uint64_t timestamp_ms) {
    return {key, StorageValueType::String, ascii("value"), timestamp_ms, "peer"};
}
// The keys in a chunk or an entry message.
std::vector<std::string> keys_in(const Bytes& message) {
    std::vector<std::string> keys;
    std::size_t at = message.empty() ? 0 : (message[0] == 1 ? 1 : 6);
    StorageEntry entry;
    for (std::size_t size = 0; StorageEntry::deserialize(message, at, entry, size); at += size) {
        keys.push_back(entry.key);
    }
    return keys;
}
using Keys = std::vector<std::string>;

} // namespace

// ---- Writes ----

TEST_F(StorageManagerTest, EachWriteOfOneMillisecondCounts) {
    storage_ = std::make_unique<StorageManager>(config_);
    for (std::int64_t i = 0; i < 2000; ++i) {
        ASSERT_OK(storage_->put("key", i));
    }
    EXPECT_EQ(storage_->get_int("key"), 1999);
    ASSERT_OK(storage_->remove("key"));
    EXPECT_FALSE(storage_->has("key"));
    ASSERT_OK(storage_->put("key", std::int64_t{1}));
    EXPECT_EQ(storage_->get_int("key"), 1);
}

// The other's clock is ahead: what is written here afterwards is later all the same, for both.
TEST_F(StorageReplicationTest, AValueFromAFasterClockCanBeReplacedAndRemoved) {
    StoreNode node;
    ASSERT_OK(node.node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node.node));
    constexpr std::uint64_t kFarAhead = 4'000'000'000'000; // 2096
    peer.send(node.node, entry_message("key", kFarAhead, "theirs"));
    ASSERT_TRUE(wait_for([&] { return node.store.has("key"); }));

    ASSERT_OK(node.store.put("key", std::string("ours")));
    EXPECT_EQ(node.store.get_string("key"), "ours");
    const Bytes written = peer.next_op(0, 1);
    StorageEntry entry;
    std::size_t size = 0;
    ASSERT_TRUE(StorageEntry::deserialize(written, 1, entry, size));
    EXPECT_TRUE(entry.verify_checksum());
    EXPECT_EQ(entry.timestamp_ms, kFarAhead + 1);

    ASSERT_OK(node.store.remove("key"));
    const Bytes removed = peer.next_op(0, 1);
    ASSERT_TRUE(StorageEntry::deserialize(removed, 1, entry, size));
    EXPECT_TRUE(entry.verify_checksum());
    EXPECT_TRUE(entry.deleted);
    EXPECT_EQ(entry.timestamp_ms, kFarAhead + 2);

    // Nothing is later than this.
    peer.send(node.node, entry_message("end", ~std::uint64_t{0}, "theirs"));
    ASSERT_TRUE(wait_for([&] { return node.store.has("end"); }));
    EXPECT_EQ(node.store.put("end", std::string("ours")), Errc::already_exists);
}

// ---- The file ----

TEST_F(StorageManagerTest, AFileThatCannotBeReadIsLeftAsItIs) {
    const std::string path = test_dir_ + "/test_storage.dat";
    StorageEntry entry = text_entry("key", 7);
    for (const Bytes& bytes : {
             hex("52415453 00000002 00000000"),                     // of a later version
             ascii("a file of somebody else's"),                    //
             ascii("RATS"),                                         //
             hex("52415453 00000001 00000002") + entry.serialize(), // one of two entries
         }) {
        ASSERT_OK(test::write_file(path, bytes));
        {
            Node node(storage_node_config(false));
            auto& store = *node.add_subsystem(std::make_unique<StorageManager>(config_));
            const Status started = node.start();
            ASSERT_FALSE(started);
            EXPECT_NE(started.error().message().find("test_storage.dat"), std::string::npos)
                << started.error().message();
            ASSERT_OK(store.put("new", std::string("value")));
            EXPECT_EQ(store.save(), started.error().code());
        }
        EXPECT_EQ(test::read_file(path), bytes);
    }

    // With the file out of the way it goes on.
    storage_ = std::make_unique<StorageManager>(config_);
    ASSERT_OK(storage_->put("new", std::string("value")));
    EXPECT_EQ(storage_->load(), Errc::data_corrupted);
    test::remove(path);
    ASSERT_OK(storage_->load());
    ASSERT_OK(storage_->save());
    EXPECT_TRUE(StorageManager(config_).has("new"));
}

// An entry whose bytes went bad costs only itself.
TEST_F(StorageManagerTest, AnEntryWithAWrongChecksumIsLeftOut) {
    Bytes bad = text_entry("bad", 7).serialize();
    bad[bad.size() - 5] ^= 1; // its value's last byte
    ASSERT_OK(
        test::write_file(test_dir_ + "/test_storage.dat", hex("52415453 00000001 00000002") + bad +
                                                              text_entry("good", 7).serialize()));
    storage_ = std::make_unique<StorageManager>(config_);
    EXPECT_EQ(storage_->keys(), Keys{"good"});
}

TEST_F(StorageManagerTest, AStoreLargerThanOnePieceIsSavedWhole) {
    storage_ = std::make_unique<StorageManager>(config_);
    for (int i = 0; i < 300; ++i) {
        ASSERT_OK(storage_->put(std::to_string(i), std::string(5000, 'x')));
    }
    ASSERT_OK(storage_->remove("7"));
    ASSERT_OK(storage_->save());
    const StorageManager again(config_);
    EXPECT_EQ(again.keys(), storage_->keys());
    EXPECT_EQ(again.get_statistics().deleted_entries, 1u);
    EXPECT_EQ(again.get_statistics().disk_usage_bytes,
              test::read_file(test_dir_ + "/test_storage.dat").size());
    EXPECT_EQ(storage_->get_statistics().disk_usage_bytes, again.get_statistics().disk_usage_bytes);
}

// A running node saves what changes without being asked, and does so again after a restart.
TEST_F(StorageManagerTest, ANodeSavesItsStoreInEveryRun) {
    Node node(storage_node_config(false));
    auto& store = *node.add_subsystem(std::make_unique<StorageManager>(config_));
    const auto saved = [&](const std::string& key) {
        return wait_for([&] { return StorageManager(config_).has(key); });
    };
    ASSERT_OK(store.put("before", std::string("value")));
    ASSERT_OK(node.start());
    EXPECT_TRUE(saved("before"));
    ASSERT_OK(store.put("first", std::string("value")));
    EXPECT_TRUE(saved("first"));
    ASSERT_OK(store.put("last", std::string("value")));
    node.stop();
    EXPECT_TRUE(StorageManager(config_).has("last")) << "stop() did not save";

    ASSERT_OK(store.put("between", std::string("value")));
    ASSERT_OK(node.start());
    EXPECT_TRUE(saved("between"));
    ASSERT_OK(store.put("second", std::string("value")));
    EXPECT_TRUE(saved("second"));
    node.stop();
}

// A save that failed is tried again.
TEST_F(StorageManagerTest, ASaveThatFailedIsTriedAgain) {
    Node node(storage_node_config(false));
    auto& store = *node.add_subsystem(std::make_unique<StorageManager>(config_));
    ASSERT_OK(node.start());
    const std::string path = test_dir_ + "/test_storage.dat";
    ASSERT_OK(degitx::sys::create_directories(path + "/in the way"));
    ASSERT_OK(store.put("key", std::string("value")));
    EXPECT_FALSE(store.save());
    test::remove(path);
    EXPECT_TRUE(wait_for([&] { return StorageManager(config_).has("key"); }));
    node.stop();
}

// Without a node it is the application's to save, and the destructor's.
TEST_F(StorageManagerTest, AStoreWithoutANodeIsSavedAsItGoes) {
    storage_ = std::make_unique<StorageManager>(config_);
    ASSERT_OK(storage_->put("key", std::string("value")));
    storage_.reset();
    EXPECT_TRUE(StorageManager(config_).has("key"));
}

// ---- Peers ----

TEST_F(StorageReplicationTest, ARestartedNodeSyncsAgain) {
    StoreNode a;
    StoreNode b;
    ASSERT_OK(b.node.start());
    for (const std::string key : {"first", "second", "third"}) {
        ASSERT_OK(a.node.start());
        a.connect(b);
        ASSERT_OK(a.store.put(key, std::string("value")));
        EXPECT_TRUE(wait_for([&] { return b.store.has(key); })) << key;
        a.node.stop();
        EXPECT_EQ(a.store.request_sync(), Errc::not_connected);
        ASSERT_TRUE(wait_for([&] { return b.node.peer_count() == 0; }));
        ASSERT_OK(b.store.put("after " + key, std::string("value")));
    }
    EXPECT_TRUE(a.store.has("after second"));
}

// a - b - c: what b gets from c's snapshot is news for a as much as a write would be.
TEST_F(StorageReplicationTest, WhatASnapshotBringsGoesOnToTheOthers) {
    StoreNode a;
    StoreNode b;
    StoreNode c;
    ASSERT_OK(a.node.start());
    ASSERT_OK(b.node.start());
    a.connect(b);
    ASSERT_TRUE(wait_for([&] { return a.store.is_synced() && b.store.is_synced(); }));

    ASSERT_OK(c.store.put("removed", std::string("value")));
    ASSERT_OK(c.store.remove("removed"));
    ASSERT_OK(c.store.put("key", std::string("value")));
    ASSERT_OK(c.node.start());
    c.connect(b);
    EXPECT_TRUE(wait_for([&] { return a.store.has("key"); }));
    EXPECT_EQ(a.store.get_statistics().deleted_entries, 1u);
    EXPECT_FALSE(a.node.peer(c.node.local_id()));
}

// A peer that is still sending its own snapshot gets only what turns out not to be in it.
TEST_F(StorageReplicationTest, APeerIsNotSentWhatItsOwnSnapshotHas) {
    StoreNode node;
    ASSERT_OK(node.node.start());
    RawPeer late(MessageType::Storage);
    RawPeer other(MessageType::Storage);
    RawPeer mute(MessageType::Storage); // never asks for anything
    for (RawPeer* peer : {&late, &other, &mute}) {
        ASSERT_NO_FATAL_FAILURE(peer->connect(node.node));
        ASSERT_EQ(peer->next(), hex("02"));
    }
    for (RawPeer* peer : {&late, &other}) {
        peer->send(node.node, hex("02"));
        ASSERT_EQ(peer->next(), hex("03 01 00000000")); // nothing, and that is all
    }

    other.send(node.node,
               chunk_message(true, {text_entry("both", 5), text_entry("lacking", 5),
                                    text_entry("older there", 5), text_entry("newer there", 5)}));
    ASSERT_TRUE(wait_for([&] { return node.store.size() == 4; }));
    late.send(node.node, chunk_message(false, {text_entry("both", 5), text_entry("own", 5)}));
    EXPECT_EQ(keys_in(other.next()), Keys{"own"}) << "its snapshot is complete: at once";
    late.send(node.node,
              chunk_message(true, {text_entry("newer there", 6), text_entry("older there", 4)}));
    EXPECT_EQ(keys_in(other.next()), Keys{"newer there"});
    EXPECT_EQ(keys_in(late.next()), (Keys{"lacking", "older there"}));

    // One that never asked has perhaps no store, or is yet to ask for all there is.
    mute.send(node.node, chunk_message(true, {text_entry("from mute", 5)}));
    ASSERT_TRUE(wait_for([&] { return node.store.has("from mute"); }));
    ASSERT_OK(node.store.put("write", std::string("value")));
    EXPECT_EQ(keys_in(mute.next()), Keys{"write"});
}

// The bytes, in both directions.
TEST_F(StorageReplicationTest, TheMessagesAreTheBytesTheyWere) {
    StoreNode node;
    ASSERT_OK(node.node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node.node));
    ASSERT_EQ(peer.next(), hex("02"));
    const Bytes entry = text_entry("key", 5).serialize();
    peer.send(node.node, hex("01") + entry);
    peer.send(node.node, hex("02"));
    EXPECT_EQ(peer.next(), hex("03 01 00000001") + entry);

    // Nonsense changes nothing.
    Bytes spoilt = entry;
    spoilt[spoilt.size() - 5] ^= 1; // its value
    spoilt[8] = 'K';                // so that it is not the one above
    for (const Bytes& bad : {hex("01"), hex("01 00000005"), hex("03"), hex("03 00 ffffffff"),
                             hex("03 00 00000001 000000ff 00"), hex("09 01"), hex("01") + spoilt,
                             hex("03 00 00000001") + spoilt}) {
        peer.send(node.node, bad);
    }
    peer.send(node.node, entry_message("after", 5, "value"));
    ASSERT_TRUE(wait_for([&] { return node.store.has("after"); }));
    EXPECT_EQ(node.store.size(), 2u);
    EXPECT_FALSE(node.store.is_synced());
}

TEST_F(StorageReplicationTest, APeerThatLeavesBeforeItsSnapshotIsAFailedSync) {
    StoreNode node;
    std::mutex mutex;
    std::vector<std::string> ends; // guarded by mutex
    node.store.set_sync_complete_callback([&](bool success, const std::string& error) {
        const std::lock_guard lock(mutex);
        ends.push_back(success ? "complete" : error.empty() ? "no reason" : "failed");
    });
    const auto ended = [&](std::size_t count) {
        return wait_for([&] {
            const std::lock_guard lock(mutex);
            return ends.size() == count;
        });
    };
    ASSERT_OK(node.node.start());
    {
        RawPeer peer(MessageType::Storage);
        ASSERT_NO_FATAL_FAILURE(peer.connect(node.node));
        ASSERT_EQ(peer.next(), hex("02"));
        EXPECT_EQ(node.store.get_sync_status(), StorageSyncStatus::InProgress);
    }
    ASSERT_TRUE(ended(1));
    EXPECT_EQ(node.store.get_sync_status(), StorageSyncStatus::Failed);
    EXPECT_EQ(node.store.request_sync(), Errc::not_connected);
    {
        RawPeer peer(MessageType::Storage);
        ASSERT_NO_FATAL_FAILURE(peer.connect(node.node));
        EXPECT_TRUE(wait_for(
            [&] { return node.store.get_sync_status() == StorageSyncStatus::InProgress; }));
        peer.send(node.node, chunk_message(true, {}));
        ASSERT_TRUE(ended(2));
    }
    ASSERT_TRUE(wait_for([&] { return node.node.peer_count() == 0; }));
    EXPECT_EQ(node.store.get_sync_status(), StorageSyncStatus::Completed);
    node.node.stop();
    EXPECT_EQ(ends, (std::vector<std::string>{"failed", "complete"}));
}

// A peer without room is waited for, not asked again and again; and what it missed it gets.
TEST_F(StorageReplicationTest, APeerWithoutRoomIsWaitedFor) {
    MeddledNetwork network;
    Node node(RawPeer::config());
    StorageConfig config = mem_storage_config();
    config.sync_batch_bytes = StorageConfig::kMinSyncBatchBytes;
    config.sync_min_interval_ms = 0;
    auto& store = node.add_subsystem(std::make_unique<MeddledStore>(config, network))->store;
    std::mutex mutex;
    std::optional<Peer> known; // guarded by mutex
    node.on_peer_connected([&](const Peer& peer) {
        const std::lock_guard lock(mutex);
        known = peer;
    });
    ASSERT_OK(node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node));
    ASSERT_EQ(peer.next(), hex("02"));
    ASSERT_TRUE(wait_for([&] {
        const std::lock_guard lock(mutex);
        return known.has_value();
    }));

    network.room = false;
    const int sent = network.sent;
    ASSERT_OK(store.put("a", std::string("value"))); // sent, with "no room" for an answer
    ASSERT_OK(store.put("b", std::string("value"))); // so this one is not
    EXPECT_EQ(network.sent, sent + 1);
    EXPECT_EQ(store.get_statistics().resyncs_scheduled, 1u);
    ASSERT_TRUE(wait_for([&] { return network.asked_for_room > 0; }));
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(network.asked_for_room, 1);
    EXPECT_EQ(network.sent, sent + 1);

    network.room = true;
    network.writable(*known);
    EXPECT_EQ(keys_in(peer.next()), Keys{"a"});
    EXPECT_EQ(keys_in(peer.next()), (Keys{"a", "b"}));
    node.stop();
}

// Another link took over: what was on its way is lost, so both start again.
TEST_F(StorageReplicationTest, ANewLinkToAPeerStartsTheSyncAgain) {
    MeddledNetwork network;
    Node node(RawPeer::config());
    StorageConfig config = mem_storage_config();
    config.sync_batch_bytes = StorageConfig::kMinSyncBatchBytes;
    config.sync_min_interval_ms = 0;
    auto& store = node.add_subsystem(std::make_unique<MeddledStore>(config, network))->store;
    std::mutex mutex;
    std::optional<Peer> known; // guarded by mutex
    node.on_peer_connected([&](const Peer& peer) {
        const std::lock_guard lock(mutex);
        known = peer;
    });
    ASSERT_OK(store.put("a", std::string(20000, 'x')));
    ASSERT_OK(store.put("b", std::string(20000, 'x')));
    ASSERT_OK(node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node));
    ASSERT_EQ(peer.next(), hex("02"));
    peer.send(node, hex("02"));
    EXPECT_EQ(keys_in(peer.next()), Keys{"a"});
    EXPECT_EQ(keys_in(peer.next()), Keys{"b"});

    network.rerouted(*known);
    std::vector<Bytes> got = {peer.next(), peer.next(), peer.next()};
    EXPECT_EQ(std::erase(got, hex("02")), 1u) << "it did not ask again";
    EXPECT_EQ(keys_in(got.at(0)), Keys{"a"});
    EXPECT_EQ(keys_in(got.at(1)), Keys{"b"});
    node.stop();
}

// However often it asks.
TEST_F(StorageReplicationTest, APeerIsServedOnceInAnInterval) {
    StorageConfig config = mem_storage_config();
    config.sync_min_interval_ms = 700;
    StoreNode node(config);
    ASSERT_OK(node.node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node.node));
    ASSERT_EQ(peer.next(), hex("02"));
    const auto began = std::chrono::steady_clock::now();
    for (int i = 0; i < 20; ++i) {
        peer.send(node.node, hex("02"));
    }
    EXPECT_EQ(peer.next(), hex("03 01 00000000"));
    peer.send(node.node, hex("02"));
    EXPECT_EQ(peer.next(), hex("03 01 00000000"));
    EXPECT_GE(std::chrono::steady_clock::now() - began, 650ms);
    ASSERT_TRUE(wait_for([&] { return node.store.get_statistics().sync_requests_received == 21; }));
    EXPECT_EQ(peer.next(100ms), Bytes{});
}

// A node that stops does not finish a snapshot first, not even one that its peer has room for.
TEST_F(StorageReplicationTest, StopsInTheMiddleOfASnapshot) {
    MeddledNetwork network;
    Node node(RawPeer::config());
    StorageConfig config = mem_storage_config();
    config.sync_batch_bytes = StorageConfig::kMinSyncBatchBytes;
    auto& store = node.add_subsystem(std::make_unique<MeddledStore>(config, network))->store;
    constexpr std::size_t kEntries = 2000; // a chunk each
    fill(store, kEntries, StorageConfig::kMinSyncBatchBytes);
    ASSERT_OK(node.start());
    RawPeer peer(MessageType::Storage);
    ASSERT_NO_FATAL_FAILURE(peer.connect(node));
    ASSERT_EQ(peer.next(), hex("02"));
    network.swallows = true;
    peer.send(node, hex("02"));
    ASSERT_TRUE(wait_for([&] { return store.get_statistics().sync_chunks_sent > 10; }));
    node.stop();
    EXPECT_LT(store.get_statistics().sync_chunks_sent, kEntries / 2);
}

#endif // RATS_STORAGE
