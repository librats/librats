#include "librats/dht/persistence.h"

#include "librats/core/log.h"

#include <degitx/json/bind.hpp>
#include <degitx/json/parse.hpp>
#include <degitx/sys/file.hpp>

#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace librats::dht {

namespace json = degitx::json;

namespace {

constexpr int kVersion = 1;

// One contact: {"id": "<40 hex>", "ip": "1.2.3.4", "port": 6881, "rtt": 50}; "rtt" is absent
// until the contact has answered.
struct SavedContact {
    std::string id;
    std::string ip;
    uint16_t port = 0;
    std::optional<uint16_t> rtt;
};
DEGITX_JSON_FIELDS(SavedContact, id, ip, port, rtt);

// The file: {"version": 1, "node_id": "<40 hex>", "nodes": [contact, ...]}.
struct SavedTable {
    int version = kVersion;
    std::optional<std::string> node_id;
    std::vector<SavedContact> nodes;
};
DEGITX_JSON_FIELDS(SavedTable, version, node_id, nodes);

// The same file read in two steps: the header strictly, then each contact on its own, so that
// one unusable contact is skipped rather than costing the whole table.
struct TableHeader {
    int version = 0;
    std::optional<std::string> node_id;
    json::Value nodes;
};
DEGITX_JSON_FIELDS(TableHeader, version, node_id, nodes);

std::optional<NodeEntry> to_entry(const SavedContact& saved) {
    const NodeId id = from_hex(saved.id);
    const auto ip = IpAddress::parse(saved.ip);
    if (id == NodeId{} || !ip || saved.port == 0) {
        return std::nullopt;
    }
    NodeEntry entry(id, Address{.ip = *ip, .port = saved.port});
    entry.record_success(saved.rtt.value_or(NodeEntry::kRttUnknown)); // saved = confirmed
    return entry;
}

} // namespace

Status save_routing_table(const std::string& path, const NodeId& self,
                          const std::vector<NodeEntry>& contacts) {
    SavedTable table{.version = kVersion, .node_id = to_hex(self), .nodes = {}};
    for (const NodeEntry& n : contacts) {
        if (!n.confirmed()) {
            continue; // only persist good contacts
        }
        table.nodes.push_back({.id = to_hex(n.id),
                               .ip = n.endpoint.ip.to_string(),
                               .port = n.endpoint.port,
                               .rtt = n.rtt != NodeEntry::kRttUnknown
                                          ? std::optional<uint16_t>(n.rtt)
                                          : std::nullopt});
    }
    if (auto written = degitx::sys::write_file_atomic(path, json::write(table, {.indent = 2}));
        !written) {
        return std::move(written).error().with_context("writing the routing table {}", path);
    }
    return {};
}

Status load_routing_table(const std::string& path, NodeId& self, std::vector<NodeEntry>& contacts) {
    auto text = degitx::sys::read_file(path);
    if (!text) {
        return std::move(text).error().with_context("reading the routing table {}", path);
    }
    auto header = json::parse<TableHeader>(*text);
    if (!header) {
        return std::move(header).error().with_context("routing table {}", path);
    }
    if (header->version != kVersion) {
        return Error{Errc::unsupported,
                     std::format("routing table {}: version {}, this build reads {}", path,
                                 header->version, kVersion)};
    }
    NodeId loaded_self = self;
    if (const std::optional<std::string>& node_id = header->node_id) {
        loaded_self = from_hex(*node_id);
        if (loaded_self == NodeId{}) {
            return Error{Errc::parse_error,
                         std::format("routing table {}: node_id is not 40 hex digits", path)};
        }
    }
    if (!header->nodes.is_array()) {
        return Error{Errc::parse_error,
                     std::format("routing table {}: nodes: expected an array, got {}", path,
                                 json::to_string(header->nodes.kind()))};
    }

    std::vector<NodeEntry> loaded;
    std::size_t skipped = 0;
    for (const json::Value& element : header->nodes.elements()) {
        auto saved = json::from_value<SavedContact>(element);
        std::optional<NodeEntry> entry = saved ? to_entry(*saved) : std::nullopt;
        if (!entry) {
            ++skipped;
            continue;
        }
        loaded.push_back(*entry);
    }
    // The loaded count is the facade's line; the skipped ones are only detail.
    if (skipped != 0) {
        DEGITX_LOG_DEBUG(kLogDht, "routing table {}: skipped {} unusable contact(s)", path,
                         skipped);
    }
    self = loaded_self;
    contacts = std::move(loaded);
    return {};
}

} // namespace librats::dht
