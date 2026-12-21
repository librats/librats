#pragma once

/**
 * @file dht.h
 * @brief Public DHT client — a thin facade over the dht::Node engine.
 *
 * `librats::DhtClient` wraps the engine (dht/node.h and its parts): a single-threaded,
 * lock-free dht::Node over a UdpTransport, on an event loop with a thread of its own.
 * The facade owns them and marshals every public call onto that thread, so its surface
 * is thread-safe.
 *
 * The engine lives in namespace librats::dht; this header exposes only what a
 * caller of the facade needs.
 */

#include "librats/util/rats_export.h"
#include "librats/core/address.h"
#include "librats/core/result.h"
#include "librats/dht/krpc.h"      // KrpcProtocol/KrpcMessage (wire format, used by tests)

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace librats {

// Standard BitTorrent DHT port. The public NodeId/InfoHash id types come from
// dht/krpc.h (included above), so the facade re-exposes them without duplicating
// the engine-internal dht::NodeId.
constexpr int DHT_PORT = 6881;

/// Discovered peers for an info-hash are delivered through this callback.
using PeerDiscoveryCallback = std::function<void(const std::vector<Address>& peers, const InfoHash& info_hash)>;

#ifdef RATS_DHT_SPIDER
/// Spider mode: invoked when a peer announces it has a torrent.
using SpiderAnnounceCallback = std::function<void(const InfoHash& info_hash, const Address& peer)>;
#endif

/**
 * Kademlia DHT client (BEP 5/32/42). One instance serves one address family.
 */
class RATS_API DhtClient {
public:
    DhtClient(int port = DHT_PORT, const std::string& bind_address = "",
              const std::string& data_directory = "",
              AddressFamily address_family = AddressFamily::IPv4);
    ~DhtClient();

    DhtClient(const DhtClient&) = delete;
    DhtClient& operator=(const DhtClient&) = delete;

    /// Open the UDP socket (the configured port, else an ephemeral one) and start
    /// the loop thread. Running already is success. @return the socket error.
    [[nodiscard]] Status start();
    void stop();
    bool is_running() const;
    uint16_t get_port() const;

    /// Join the DHT through `seeds`: numeric addresses, for the engine matches a reply's
    /// source verbatim against the address it queried (a name would have every reply
    /// dropped as a spoof). Those of the other family, and port 0, are left out.
    /// @return false when not running or none is usable.
    bool bootstrap(const std::vector<Address>& seeds);
    bool find_peers(const InfoHash& info_hash, PeerDiscoveryCallback callback);
    bool announce_peer(const InfoHash& info_hash, uint16_t port = 0, PeerDiscoveryCallback callback = nullptr);
    void cancel_search(const InfoHash& info_hash);

    NodeId get_node_id() const;
    void set_external_ip(const std::string& ip);
    std::string get_external_address() const;
    static bool verify_node_id_for_ip(const NodeId& id, const std::string& ip);
    static std::vector<HostAddress> get_default_bootstrap_nodes();

    size_t get_routing_table_size() const;
    bool is_search_active(const InfoHash& info_hash) const;

    AddressFamily address_family() const;
    bool is_ipv6() const;

    bool save_routing_table();
    bool load_routing_table();
    void set_data_directory(const std::string& directory);
    /// Another node's data directory: start() takes the contacts of the
    /// table saved there besides this one's own — never its node id, and
    /// nothing is written there. A node of a moment (no data directory of its
    /// own) so starts from the warm set of one that lasts.
    void set_seed_directory(const std::string& directory);

#ifdef RATS_DHT_SPIDER
    void set_spider_mode(bool enable);
    bool is_spider_mode() const;
    void set_spider_announce_callback(SpiderAnnounceCallback callback);
    void set_spider_ignore(bool ignore);
    bool is_spider_ignoring() const;
    void spider_walk();
    size_t get_spider_pool_size() const;
    size_t get_spider_visited_count() const;
    void clear_spider_state();
#endif

private:
    /// The table file of this node's data directory.
    std::string routing_table_file_path() const;
    /// The table file of `directory` for one family.
    static std::string table_path(const std::string& directory, bool ipv6);

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace librats
