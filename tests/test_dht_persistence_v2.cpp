#include <gtest/gtest.h>
#include "test_status.h"
#include "librats/dht/persistence.h"
#include "test_address.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

using namespace librats::dht;
using librats::Address;
using librats::Errc;

namespace {
NodeId nid(uint8_t v) { NodeId id; id.fill(v); return id; }

const NodeEntry* find_id(const std::vector<NodeEntry>& v, const NodeId& id) {
    auto it = std::find_if(v.begin(), v.end(), [&](const NodeEntry& n) { return n.id == id; });
    return it == v.end() ? nullptr : &*it;
}
}

TEST(DhtPersistenceV2, RoundTripKeepsIdAndConfirmedContacts) {
    const NodeId self = nid(0xAB);

    NodeEntry a(nid(0x10), make_address("1.2.3.4", 100)); a.record_success(50);
    NodeEntry b(nid(0x20), make_address("5.6.7.8", 200)); b.record_success();   // rtt unknown
    NodeEntry c(nid(0x30), make_address("9.9.9.9", 300));                       // unpinged → not saved
    const std::vector<NodeEntry> contacts = {a, b, c};

    const std::string path = "test_dht_persist_v2_tmp.json";
    ASSERT_OK(save_routing_table(path, self, contacts));

    NodeId loaded_self{};
    std::vector<NodeEntry> loaded;
    ASSERT_OK(load_routing_table(path, loaded_self, loaded));

    EXPECT_EQ(loaded_self, self);
    EXPECT_EQ(loaded.size(), 2u);  // only the two confirmed contacts

    const NodeEntry* la = find_id(loaded, nid(0x10));
    ASSERT_NE(la, nullptr);
    EXPECT_EQ(la->endpoint, make_address("1.2.3.4", 100));
    EXPECT_EQ(la->rtt, 50);
    EXPECT_TRUE(la->confirmed());

    const NodeEntry* lb = find_id(loaded, nid(0x20));
    ASSERT_NE(lb, nullptr);
    EXPECT_EQ(lb->rtt, NodeEntry::kRttUnknown);  // no rtt was saved

    EXPECT_EQ(find_id(loaded, nid(0x30)), nullptr);  // unconfirmed was dropped

    std::remove(path.c_str());
}

TEST(DhtPersistenceV2, MissingFileFails) {
    NodeId self{};
    std::vector<NodeEntry> contacts;
    EXPECT_EQ(load_routing_table("definitely_not_here_12345.json", self, contacts), Errc::not_found);
}

TEST(DhtPersistenceV2, MalformedFileFails) {
    const std::string path = "test_dht_persist_v2_bad.json";
    { std::ofstream f(path); f << "{ this is not valid json "; }

    NodeId self{};
    std::vector<NodeEntry> contacts;
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::parse_error);
    std::remove(path.c_str());
}

namespace {
void write_text(const std::string& path, const std::string& text) {
    std::ofstream(path, std::ios::binary) << text;
}
} // namespace

// A table written before 1.6 (the same schema, pretty-printed by the old writer) still loads.
TEST(DhtPersistenceV2, LoadsTheEarlierFormat) {
    const std::string path = "test_dht_persist_v2_old.json";
    write_text(path, "{\n  \"version\": 1,\n  \"node_id\": \"" + std::string(40, 'a') +
                         "\",\n  \"nodes\": [\n    {\n      \"id\": \"" + std::string(40, 'b') +
                         "\",\n      \"ip\": \"1.2.3.4\",\n      \"port\": 100,\n      \"rtt\": 50\n"
                         "    }\n  ]\n}");
    NodeId self{};
    std::vector<NodeEntry> contacts;
    ASSERT_OK(load_routing_table(path, self, contacts));
    EXPECT_EQ(self, nid(0xAA));
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].id, nid(0xBB));
    EXPECT_EQ(contacts[0].endpoint, make_address("1.2.3.4", 100));
    EXPECT_EQ(contacts[0].rtt, 50);
    std::remove(path.c_str());
}

// Regression: a field of the wrong type threw (caught, the whole table lost), an rtt or port out
// of range wrapped, and an id that was not hex became the all-zero id. Now such a contact is
// skipped and the rest load.
TEST(DhtPersistenceV2, UnusableContactsAreSkipped) {
    const std::string path = "test_dht_persist_v2_skip.json";
    const std::string good = std::string(40, 'c');
    write_text(path, R"({"version": 1, "nodes": [
        {"id": ")" + good + R"(", "ip": "1.2.3.4", "port": 100},
        {"id": ")" + good + R"(", "ip": "1.2.3.5", "port": "101"},
        {"id": ")" + good + R"(", "ip": "1.2.3.6", "port": 102, "rtt": 70000},
        {"id": ")" + good + R"(", "ip": "1.2.3.7", "port": 70000},
        {"id": "not hex", "ip": "1.2.3.8", "port": 104},
        {"id": ")" + good + R"(", "ip": "nowhere", "port": 105},
        {"ip": "1.2.3.9", "port": 106},
        7
    ]})");
    NodeId self = nid(0x11);  // no node_id in the file: kept
    std::vector<NodeEntry> contacts;
    ASSERT_OK(load_routing_table(path, self, contacts));
    EXPECT_EQ(self, nid(0x11));
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].endpoint, make_address("1.2.3.4", 100));
    std::remove(path.c_str());
}

// What fails the whole file, leaving the outputs alone.
TEST(DhtPersistenceV2, UnusableFilesAreRefused) {
    const std::string path = "test_dht_persist_v2_refused.json";
    NodeId self = nid(0x11);
    std::vector<NodeEntry> contacts;

    write_text(path, R"({"version": 2, "nodes": []})");
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::unsupported);
    write_text(path, R"({"version": 1, "node_id": "00zz", "nodes": []})");
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::parse_error);
    write_text(path, R"({"version": 1})");
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::parse_error);
    write_text(path, R"({"version": 1, "nodes": {}})");
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::parse_error);
    write_text(path, R"({"version": 1, "nodes": [], "nodes": []})");
    EXPECT_EQ(load_routing_table(path, self, contacts), Errc::parse_error);

    EXPECT_EQ(self, nid(0x11));
    EXPECT_TRUE(contacts.empty());
    std::remove(path.c_str());
}
