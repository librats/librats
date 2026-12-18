#pragma once

// librats' log categories, on degitx::log (libdegitx's docs/components/log.md).
//
//   DEGITX_LOG_DEBUG(kLogUdp, "Accepted connection {} from {}", cid, from.to_string());
//
// Every category is "rats.<module>", so one level specification covers the library or any part
// of it: "warn,rats.dht=debug" turns the DHT (rats.dht.find, rats.dht.rpc, ...) up and
// everything else down. librats installs no sinks: an application adds its own with
// degitx::log::add_sink(), and the C ABI (rats_set_log_level, rats_set_log_file,
// rats_set_log_callback) does it for programs that reach librats through a binding.
//
// The macros are prefixed and the header defines nothing at global scope but the categories'
// registrations, so it may be included anywhere; by convention only .cpp files do.

#include <degitx/log/category.hpp>
#include <degitx/log/logger.hpp>

namespace librats {

// Node, transport and wire.
DEGITX_LOG_CATEGORY(kLogNode, "rats.node");
DEGITX_LOG_CATEGORY(kLogDialer, "rats.dialer");
DEGITX_LOG_CATEGORY(kLogReactor, "rats.reactor");
DEGITX_LOG_CATEGORY(kLogConnection, "rats.connection");
DEGITX_LOG_CATEGORY(kLogTransport, "rats.transport");
DEGITX_LOG_CATEGORY(kLogUdp, "rats.udp");
DEGITX_LOG_CATEGORY(kLogRouter, "rats.router");
DEGITX_LOG_CATEGORY(kLogNoise, "rats.noise");

// Platform: sockets, the poller, interfaces, files, HTTP.
DEGITX_LOG_CATEGORY(kLogSocket, "rats.socket");
DEGITX_LOG_CATEGORY(kLogPoller, "rats.poller");
DEGITX_LOG_CATEGORY(kLogNetworkUtils, "rats.network_utils");
DEGITX_LOG_CATEGORY(kLogNetmon, "rats.netmon");
DEGITX_LOG_CATEGORY(kLogFs, "rats.fs");
DEGITX_LOG_CATEGORY(kLogHttp, "rats.http");

// NAT traversal.
DEGITX_LOG_CATEGORY(kLogStun, "rats.stun");
DEGITX_LOG_CATEGORY(kLogUpnp, "rats.upnp");
DEGITX_LOG_CATEGORY(kLogNatpmp, "rats.natpmp");
DEGITX_LOG_CATEGORY(kLogPortmap, "rats.portmap");
DEGITX_LOG_CATEGORY(kLogPubsub, "rats.pubsub");
DEGITX_LOG_CATEGORY(kLogPunch, "rats.punch");
DEGITX_LOG_CATEGORY(kLogRendezvous, "rats.rendezvous");
DEGITX_LOG_CATEGORY(kLogRelay, "rats.relay");

// Subsystems.
DEGITX_LOG_CATEGORY(kLogFileTransfer, "rats.file_transfer");
DEGITX_LOG_CATEGORY(kLogMessageJson, "rats.message_json");
DEGITX_LOG_CATEGORY(kLogPex, "rats.pex");
DEGITX_LOG_CATEGORY(kLogReconnect, "rats.reconnect");
DEGITX_LOG_CATEGORY(kLogStorage, "rats.storage");
DEGITX_LOG_CATEGORY(kLogCapi, "rats.capi");

// Discovery. The DHT logs per component: the client and runner (rats.dht), lookups
// (rats.dht.find, rats.dht.traversal), the routing table (rats.dht.route), queries and
// timeouts (rats.dht.rpc), the KRPC codec (rats.dht.krpc) and the subsystem (rats.dht.discovery).
DEGITX_LOG_CATEGORY(kLogDht, "rats.dht");
DEGITX_LOG_CATEGORY(kLogDhtFind, "rats.dht.find");
DEGITX_LOG_CATEGORY(kLogDhtTraversal, "rats.dht.traversal");
DEGITX_LOG_CATEGORY(kLogDhtRoute, "rats.dht.route");
DEGITX_LOG_CATEGORY(kLogDhtRpc, "rats.dht.rpc");
DEGITX_LOG_CATEGORY(kLogDhtKrpc, "rats.dht.krpc");
DEGITX_LOG_CATEGORY(kLogDhtDiscovery, "rats.dht.discovery");
DEGITX_LOG_CATEGORY(kLogMdns, "rats.mdns");
DEGITX_LOG_CATEGORY(kLogMdnsDiscovery, "rats.mdns.discovery");

#ifdef RATS_BITTORRENT
// BitTorrent: the session (bt.client), one torrent (bt.torrent), a peer link (bt.peer), trackers,
// magnet metadata (bt.meta), disk I/O, piece selection, uTP and the Node subsystem (bt.node).
// Info-hashes render with short_hash(), peers as "ip:port".
DEGITX_LOG_CATEGORY(kLogBtClient, "rats.bt.client");
DEGITX_LOG_CATEGORY(kLogBtTorrent, "rats.bt.torrent");
DEGITX_LOG_CATEGORY(kLogBtPeer, "rats.bt.peer");
DEGITX_LOG_CATEGORY(kLogBtTracker, "rats.bt.tracker");
DEGITX_LOG_CATEGORY(kLogBtMeta, "rats.bt.meta");
DEGITX_LOG_CATEGORY(kLogBtDisk, "rats.bt.disk");
DEGITX_LOG_CATEGORY(kLogBtPicker, "rats.bt.picker");
DEGITX_LOG_CATEGORY(kLogBtUtp, "rats.bt.utp");
DEGITX_LOG_CATEGORY(kLogBtNode, "rats.bt.node");
#endif

} // namespace librats
