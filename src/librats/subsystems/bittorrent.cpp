#include "librats/subsystems/bittorrent.h"
#include "librats/subsystems/dht_service.h"
#include "librats/node/node_context.h"
#include "librats/core/log.h"

#include <chrono>
#include <memory>
#include <utility>

namespace librats {

Bittorrent::Bittorrent(Config config) : config_(std::move(config)) {}

Bittorrent::Bittorrent(const bittorrent::Client::Config& client_config) {
    config_.client = client_config;
}

Bittorrent::~Bittorrent() { stop(); }

void Bittorrent::attach(NodeContext& ctx) {
    // We only need the service registry — to discover a sibling DhtDiscovery at
    // start(). BitTorrent runs its own transport, so it never touches ctx.network.
    services_ = &ctx.services;
}

Status Bittorrent::start() {
    if (client_) return {};  // already running
    client_ = std::make_unique<bittorrent::Client>(config_.client);
    if (Status ready = client_->reactor().status(); !ready) {
        client_.reset();
        return std::move(ready).error().with_context("BitTorrent");
    }

    // Borrow the node's DHT swarm if a DhtDiscovery published one and it is up.
    // set_external_dht() must be called before start(); otherwise the client runs
    // DHT-less (trackers/PEX/manual peers still work).
    shared_dht_ = false;
    if (config_.use_node_dht && services_) {
        if (auto* svc = services_->get<DhtService>()) {
            if (DhtClient* shared = svc->dht_client()) {
                client_->set_external_dht(shared);
                shared_dht_ = true;
            }
        }
    }
    DEGITX_LOG_INFO(kLogBtNode, "{}",
                    shared_dht_ ? "sharing the node's DHT swarm" : "running BitTorrent without a DHT");

    client_->start();
    return {};
}

void Bittorrent::stop() {
    if (!client_) return;

    client_->stop();   // never stops the borrowed external DHT (owner's lifecycle)
    client_.reset();
    shared_dht_ = false;
}

DhtClient* Bittorrent::active_dht() const {
    return client_ ? client_->get_dht_client() : nullptr;
}

//=============================================================================
// Spider mode wrappers
//=============================================================================

#ifdef RATS_DHT_SPIDER

void Bittorrent::set_spider_mode(bool enable) {
    if (auto* d = active_dht()) d->set_spider_mode(enable);
    else DEGITX_LOG_WARN(kLogBtNode, "set_spider_mode ignored: no shared DHT");
}

bool Bittorrent::is_spider_mode() const {
    auto* d = active_dht();
    return d && d->is_spider_mode();
}

void Bittorrent::set_spider_announce_callback(SpiderAnnounceCallback callback) {
    if (auto* d = active_dht()) d->set_spider_announce_callback(std::move(callback));
    else DEGITX_LOG_WARN(kLogBtNode, "set_spider_announce_callback ignored: no shared DHT");
}

void Bittorrent::set_spider_ignore(bool ignore) {
    if (auto* d = active_dht()) d->set_spider_ignore(ignore);
}

bool Bittorrent::is_spider_ignoring() const {
    auto* d = active_dht();
    return d && d->is_spider_ignoring();
}

void Bittorrent::spider_walk() {
    if (auto* d = active_dht()) d->spider_walk();
}

size_t Bittorrent::spider_pool_size() const {
    auto* d = active_dht();
    return d ? d->get_spider_pool_size() : 0;
}

size_t Bittorrent::spider_visited_count() const {
    auto* d = active_dht();
    return d ? d->get_spider_visited_count() : 0;
}

void Bittorrent::clear_spider_state() {
    if (auto* d = active_dht()) d->clear_spider_state();
}

#endif // RATS_DHT_SPIDER

//=============================================================================
// Metadata-only fetch (BEP 9)
//=============================================================================

void Bittorrent::get_torrent_metadata(const std::string& info_hash_hex,
                                      MetadataCallback callback, int timeout_ms) {
    fetch_metadata(info_hash_hex, std::nullopt, std::move(callback), timeout_ms);
}

void Bittorrent::get_torrent_metadata_from_peer(const std::string& info_hash_hex,
                                                const std::string& ip, uint16_t port,
                                                MetadataCallback callback, int timeout_ms) {
    const auto address = IpAddress::parse(ip);
    const Address peer{address.value_or(IpAddress{}), port};
    if (!is_dialable(peer)) {
        if (callback) callback(bittorrent::TorrentInfo{}, false, "not an address of a peer");
        return;
    }
    fetch_metadata(info_hash_hex, peer, std::move(callback), timeout_ms);
}

void Bittorrent::fetch_metadata(const std::string& info_hash_hex, std::optional<Address> peer,
                                MetadataCallback callback, int timeout_ms) {
    if (!callback) return;
    const auto info_hash = bittorrent::info_hash_from_hex(info_hash_hex);
    if (!client_ || !info_hash) {
        callback(bittorrent::TorrentInfo{}, false,
                 client_ ? "invalid info hash" : "bittorrent not running");
        return;
    }
    client_->fetch_metadata(*info_hash, peer, std::chrono::milliseconds(timeout_ms),
                            std::move(callback));
}

} // namespace librats
