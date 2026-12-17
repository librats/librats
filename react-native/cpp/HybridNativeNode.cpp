#include "HybridNativeNode.hpp"

#include <librats/core/address.h>
#include <librats/core/bytes.h>
#include <librats/core/log_output.h>
#include <librats/core/types.h>
#include <librats/node/config.h>
#include <librats/node/nat_status.h>
#include <librats/node/node.h>
#include <librats/peer/peer.h>
#include <librats/peer/peer_id.h>
#include <librats/peer/peer_info.h>
#include <librats/subsystems/dht_discovery.h>
#include <librats/subsystems/file_transfer.h>
#include <librats/subsystems/hole_punch.h>
#include <librats/subsystems/mdns_discovery.h>
#include <librats/subsystems/message_json.h>
#include <librats/subsystems/peer_exchange.h>
#include <librats/subsystems/ping_service.h>
#include <librats/subsystems/port_mapping_service.h>
#include <librats/subsystems/pubsub.h>
#include <librats/subsystems/reconnection.h>
#include <librats/subsystems/relay.h>
#include <librats/util/network_utils.h>

#include <degitx/json/parse.hpp>
#include <degitx/json/writer.hpp>

#include <chrono>
#include <limits>
#include <stdexcept>
#include <utility>

namespace margelo::nitro::librats {

namespace rats = ::librats;

namespace {

// ── numbers from JS ─────────────────────────────────────────────────────────
// JS has one number type, so every count, size, port and id arrives as a double.
// A fraction, a negative or an out-of-range value is a bug on the JS side and is
// better as an exception than as a silent truncation.

uint64_t toUint(double value, const char* what, uint64_t max) {
  if (!(value >= 0) || value > static_cast<double>(max) ||
      value != static_cast<double>(static_cast<uint64_t>(value))) {
    throw std::invalid_argument(std::string(what) + " must be an integer in 0.." +
                                std::to_string(max));
  }
  return static_cast<uint64_t>(value);
}

uint16_t toPort(double value, const char* what = "port") {
  return static_cast<uint16_t>(toUint(value, what, 65535));
}

uint32_t toU32(double value, const char* what) {
  return static_cast<uint32_t>(toUint(value, what, (std::numeric_limits<uint32_t>::max)()));
}

/// 2^53: where a double stops holding every integer.
constexpr uint64_t kMaxSafe = uint64_t{1} << 53;

size_t toSize(double value, const char* what) {
  return static_cast<size_t>(toUint(value, what, kMaxSafe));
}

/// Transfer ids count up from 1 per sender, so every real one is far inside
/// 2^53 -- exact as a JS number, no bigint needed.
uint64_t toTransferId(double value) { return toUint(value, "transferId", kMaxSafe); }

// ── librats values to and from Nitro ────────────────────────────────────────

rats::PeerId parsePeer(const std::string& hex) {
  auto id = rats::PeerId::from_hex(hex);
  if (!id) throw std::invalid_argument("not a peer id: \"" + hex + "\"");
  return *id;
}

rats::ByteView viewOf(const std::shared_ptr<ArrayBuffer>& data) {
  if (data == nullptr) throw std::invalid_argument("data must be an ArrayBuffer");
  return rats::ByteView(data->data(), data->size());
}

/// A buffer JS owns, holding a copy: what librats hands a handler points into a
/// receive buffer that is reused as soon as the handler returns.
std::shared_ptr<ArrayBuffer> copyOf(rats::ByteView bytes) {
  if (bytes.empty()) return ArrayBuffer::allocate(0);
  return ArrayBuffer::copy(bytes.data(), bytes.size());
}

rats::SendOptions sendOptions(double lifetimeMs, size_t size) {
  rats::SendOptions options;
  options.lifetime = std::chrono::milliseconds(toU32(lifetimeMs, "lifetimeMs"));
  if (options.live() && size > rats::SendOptions::kMaxLivePayload) {
    throw std::invalid_argument("a live message carries at most 4 MiB");
  }
  return options;
}

std::vector<std::string> toHex(const std::vector<rats::PeerId>& ids) {
  std::vector<std::string> out;
  out.reserve(ids.size());
  for (const auto& id : ids) out.push_back(id.to_hex());
  return out;
}

std::vector<Transport> toTransports(uint8_t mask) {
  std::vector<Transport> out;
  if (mask & rats::PeerTransportUdp) out.push_back(Transport::UDP);
  if (mask & rats::PeerTransportTcp) out.push_back(Transport::TCP);
  return out;
}

rats::TransportKind toKind(Transport t) {
  return t == Transport::TCP ? rats::TransportKind::Tcp : rats::TransportKind::Udp;
}

CloseReason toReason(rats::CloseReason r) {
  using R = rats::CloseReason;
  switch (r) {
    case R::LocalClose:      return CloseReason::LOCAL;
    case R::PeerClosed:      return CloseReason::PEER_CLOSED;
    case R::PeerReset:       return CloseReason::PEER_RESET;
    case R::ConnectFailed:   return CloseReason::CONNECT_FAILED;
    case R::HandshakeFailed: return CloseReason::HANDSHAKE_FAILED;
    case R::ProtocolError:   return CloseReason::PROTOCOL_ERROR;
    case R::SlowConsumer:    return CloseReason::SLOW_CONSUMER;
    case R::ReactorShutdown: return CloseReason::SHUTDOWN;
    case R::DuplicateConn:   return CloseReason::DUPLICATE_CONNECTION;
    case R::PeerLimit:       return CloseReason::PEER_LIMIT;
    case R::IdleTimeout:     return CloseReason::IDLE_TIMEOUT;
    case R::DialSuperseded:  return CloseReason::DIAL_SUPERSEDED;
  }
  return CloseReason::PEER_RESET;
}

PathStats toPathStats(const rats::PathStats& s) {
  const auto d = [](uint64_t v) { return static_cast<double>(v); };
  return PathStats(d(s.bandwidth_bps), s.app_limited, d(s.pacing_bps), d(s.srtt_us),
                   d(s.min_rtt_us), d(s.queued_bytes), d(s.bytes_in_flight), s.loss,
                   d(s.bytes_delivered), d(s.bytes_lost), d(s.live_sent), d(s.live_expired),
                   d(s.live_repair_bytes));
}

PeerInfo toPeerInfo(const rats::PeerInfo& info) {
  PeerTransport transport = PeerTransport::TCP;
  switch (info.transport) {
    case rats::TransportKind::Udp:   transport = PeerTransport::UDP; break;
    case rats::TransportKind::Tcp:   transport = PeerTransport::TCP; break;
    case rats::TransportKind::Relay: transport = PeerTransport::RELAY; break;
  }
  std::vector<std::string> addresses;
  addresses.reserve(info.addresses.size());
  for (const auto& a : info.addresses) addresses.push_back(a.to_string());
  return PeerInfo(transport, toTransports(info.supported_transports),
                  info.direction == rats::ConnRole::Inbound ? PeerDirection::INBOUND
                                                            : PeerDirection::OUTBOUND,
                  std::move(addresses));
}

TransferStatus toStatus(rats::FileTransfer::State s) {
  using S = rats::FileTransfer::State;
  switch (s) {
    case S::Pending:   return TransferStatus::PENDING;
    case S::Active:    return TransferStatus::ACTIVE;
    case S::Paused:    return TransferStatus::PAUSED;
    case S::Completed: return TransferStatus::COMPLETED;
    case S::Failed:    return TransferStatus::FAILED;
    case S::Cancelled: return TransferStatus::CANCELLED;
  }
  return TransferStatus::FAILED;
}

FileOffer toOffer(const rats::FileTransfer::Offer& o) {
  std::vector<FileEntry> files;
  files.reserve(o.files.size());
  for (const auto& f : o.files) files.emplace_back(f.relative_path, static_cast<double>(f.size));
  return FileOffer(o.from.to_hex(), static_cast<double>(o.id), o.name,
                   static_cast<double>(o.size), o.is_directory, std::move(files));
}

FileProgress toProgress(const rats::FileTransfer::Progress& p) {
  return FileProgress(static_cast<double>(p.id), p.peer.to_hex(),
                      p.direction == rats::FileTransfer::Direction::Sending
                          ? TransferDirection::SENDING
                          : TransferDirection::RECEIVING,
                      toStatus(p.status), static_cast<double>(p.bytes_transferred),
                      static_cast<double>(p.total_bytes), static_cast<double>(p.files_completed),
                      static_cast<double>(p.total_files), p.percent(), p.transfer_rate_bps,
                      static_cast<double>(p.estimated_time_remaining.count()));
}

/// A literal is used as is; a hostname is resolved here, IPv4 first, so the
/// reconnection subsystem only ever holds resolved endpoints. Blocks on DNS for
/// a hostname -- pass literals from latency-sensitive code.
rats::Address resolve(const std::string& host, double port) {
  const uint16_t p = toPort(port);
  if (auto ip = rats::IpAddress::parse(host)) return rats::Address{*ip, p};
  std::string resolved = rats::network_utils::resolve_hostname(host);
  if (resolved.empty()) resolved = rats::network_utils::resolve_hostname_v6(host);
  if (auto ip = rats::IpAddress::parse(resolved)) return rats::Address{*ip, p};
  throw std::invalid_argument("cannot resolve host \"" + host + "\"");
}

degitx::json::Value parseJson(const std::string& text) {
  auto value = degitx::json::parse(text);
  if (!value) throw std::invalid_argument(value.error().message());
  return *std::move(value);
}

rats::NodeConfig toNodeConfig(const NodeConfig& c) {
  rats::NodeConfig cfg;
  if (c.protocol && !c.protocol->empty()) cfg.protocol = *c.protocol;
  if (c.dataDir) cfg.data_dir = *c.dataDir;
  if (c.security) {
    cfg.security = *c.security == Security::PLAINTEXT ? rats::NodeConfig::Security::Plaintext
                                                      : rats::NodeConfig::Security::Noise;
  }

  if (c.listenPort) cfg.listen_port = toPort(*c.listenPort, "listenPort");
  if (c.bindAddress) cfg.bind_address = *c.bindAddress;
  if (c.dialOnly) cfg.enable_listen = !*c.dialOnly;
  if (c.maxPeers) cfg.max_peers = toSize(*c.maxPeers, "maxPeers");

  if (c.transports) {
    if (c.transports->empty()) throw std::invalid_argument("transports must name at least one");
    cfg.enable_udp = cfg.enable_tcp = false;
    for (Transport t : *c.transports) (t == Transport::TCP ? cfg.enable_tcp : cfg.enable_udp) = true;
  }
  const auto enabled = [&cfg](rats::TransportKind k) {
    return k == rats::TransportKind::Tcp ? cfg.enable_tcp : cfg.enable_udp;
  };
  if (c.preferredTransport) {
    cfg.preferred_transport = toKind(*c.preferredTransport);
    if (!enabled(cfg.preferred_transport)) {
      throw std::invalid_argument("preferredTransport is not among transports");
    }
  } else if (!enabled(cfg.preferred_transport)) {
    cfg.preferred_transport = rats::TransportKind::Tcp;  // the default follows the transports
  }
  if (c.transportFallbackMs) {
    // NodeConfig spells "never" 0; JS spells it -1, keeping 0 for "at once".
    const double ms = *c.transportFallbackMs;
    cfg.transport_fallback_ms = ms == -1 ? 0 : (std::max)(toU32(ms, "transportFallbackMs"), 1u);
  }

  if (c.sendQueueLimit) cfg.send_queue_limit = toSize(*c.sendQueueLimit, "sendQueueLimit");
  if (c.pathSampleMs) cfg.path_sample_ms = toU32(*c.pathSampleMs, "pathSampleMs");

  if (c.congestionControl) {
    cfg.congestion_control = *c.congestionControl == CongestionControl::RENO
                                 ? rats::CongestionAlgorithm::Reno
                                 : rats::CongestionAlgorithm::Bbr;
  }
  if (c.udpReceiveWindow) cfg.udp_receive_window = toSize(*c.udpReceiveWindow, "udpReceiveWindow");
  if (c.udpReceiveBudget) cfg.udp_receive_budget = toSize(*c.udpReceiveBudget, "udpReceiveBudget");
  if (c.udpOffload) cfg.udp_offload = *c.udpOffload;
  if (c.udpIdleTimeoutMs) {
    cfg.udp_idle_timeout = std::chrono::milliseconds(toU32(*c.udpIdleTimeoutMs, "udpIdleTimeoutMs"));
  }

  if (c.reactorThreads) {
    cfg.reactor_threads = toSize(*c.reactorThreads, "reactorThreads");
    if (cfg.reactor_threads == 0) throw std::invalid_argument("reactorThreads must be at least 1");
  }
  if (c.networkMonitor) cfg.enable_network_monitor = *c.networkMonitor;
  return cfg;
}

}  // namespace

// ── lifecycle ───────────────────────────────────────────────────────────────

HybridNativeNode::HybridNativeNode() : HybridObject(TAG) {}

// Out of line so unique_ptr can destroy the forward-declared Node. Stopping joins
// the reactor threads: after this no handler can be running.
HybridNativeNode::~HybridNativeNode() {
  if (node_ != nullptr) node_->stop();
}

rats::Node& HybridNativeNode::node() {
  if (node_ == nullptr) throw std::logic_error("configure() has not been called");
  return *node_;
}

void HybridNativeNode::requireStopped(const char* what) const {
  if (started_.load()) {
    throw std::logic_error(std::string(what) +
                           " must come before start(): librats fixes its handlers and "
                           "subsystems when the node starts");
  }
}

template <class T, class Make>
void HybridNativeNode::enable(T*& slot, const char* what, Make&& make) {
  requireStopped(what);
  if (slot != nullptr) throw std::logic_error(std::string(what) + " was already called");
  slot = node().add_subsystem(make());
}

template <class T>
T& HybridNativeNode::require(T* slot, const char* enableCall) const {
  if (slot == nullptr) {
    throw std::logic_error(std::string("not enabled: call ") + enableCall + " before start()");
  }
  return *slot;
}

void HybridNativeNode::configure(const NodeConfig& config) {
  if (node_ != nullptr) throw std::logic_error("configure() may be called once");
  auto cfg = toNodeConfig(config);
  dataDir_ = cfg.data_dir;
  // The library's log goes to logcat (stderr on iOS), as it does through every binding.
  rats::log_output::use_defaults();
  node_ = std::make_unique<rats::Node>(std::move(cfg));
}

void HybridNativeNode::start() {
  if (started_.load()) return;
  if (rats::Status started = node().start(); !started) {
    throw std::runtime_error(started.error().message());
  }
  started_ = true;
}

void HybridNativeNode::stop() {
  if (node_ != nullptr) node_->stop();
  started_ = false;
}

bool HybridNativeNode::getIsRunning() { return started_.load(); }

// ── this node ───────────────────────────────────────────────────────────────

std::string HybridNativeNode::getLocalId() { return node().local_id().to_hex(); }
std::string HybridNativeNode::getProtocol() { return node().protocol(); }
double HybridNativeNode::getListenPort() { return node().listen_port(); }

std::vector<Transport> HybridNativeNode::getTransports() {
  return started_.load() ? toTransports(node().transports()) : std::vector<Transport>{};
}

NatMapping HybridNativeNode::getNatMapping() {
  switch (node().nat_status().udp_mapping()) {
    case rats::NatMapping::Open:                return NatMapping::OPEN;
    case rats::NatMapping::EndpointIndependent: return NatMapping::ENDPOINT_INDEPENDENT;
    case rats::NatMapping::EndpointDependent:   return NatMapping::ENDPOINT_DEPENDENT;
    case rats::NatMapping::Unknown:             break;
  }
  return NatMapping::UNKNOWN;
}

std::vector<std::string> HybridNativeNode::observedAddresses() {
  std::vector<std::string> out;
  for (const auto& a : node().observed_addresses()) out.push_back(a.to_string());
  return out;
}

// ── peers ───────────────────────────────────────────────────────────────────

void HybridNativeNode::connect(const std::string& host, double port) {
  node().connect(host, toPort(port));
}

bool HybridNativeNode::disconnect(const std::string& peerId) {
  auto peer = node().peer(parsePeer(peerId));
  if (!peer) return false;
  peer->disconnect();
  return true;
}

double HybridNativeNode::getPeerCount() { return static_cast<double>(node().peer_count()); }

std::vector<std::string> HybridNativeNode::peerIds() { return toHex(node().connected_peers()); }

std::optional<PeerInfo> HybridNativeNode::peerInfo(const std::string& peerId) {
  auto peer = node().peer(parsePeer(peerId));
  if (!peer) return std::nullopt;
  auto info = peer->info();
  if (!info) return std::nullopt;
  return toPeerInfo(*info);
}

double HybridNativeNode::getMaxPeers() { return static_cast<double>(node().max_peers()); }

void HybridNativeNode::setMaxPeers(double maxPeers) {
  node().set_max_peers(toSize(maxPeers, "maxPeers"));
}

// ── messaging ───────────────────────────────────────────────────────────────

bool HybridNativeNode::send(const std::string& peerId, const std::string& channel,
                            const std::shared_ptr<ArrayBuffer>& data, double lifetimeMs) {
  // Handing a JS-owned buffer straight through is safe: Node::send copies the
  // payload into the peer's queue before it returns.
  const auto payload = viewOf(data);
  return node().send(parsePeer(peerId), channel, payload, sendOptions(lifetimeMs, payload.size()));
}

bool HybridNativeNode::broadcast(const std::string& channel,
                                 const std::shared_ptr<ArrayBuffer>& data, double lifetimeMs) {
  const auto payload = viewOf(data);
  return node().broadcast(channel, payload, sendOptions(lifetimeMs, payload.size()));
}

bool HybridNativeNode::peerWritable(const std::string& peerId) {
  return node().peer_writable(parsePeer(peerId));
}

std::optional<PathStats> HybridNativeNode::pathStats(const std::string& peerId) {
  const auto stats = node().path_stats(parsePeer(peerId));
  if (!stats) return std::nullopt;
  return toPathStats(*stats);
}

// ── sinks ───────────────────────────────────────────────────────────────────

void HybridNativeNode::listenPeerEvents(const std::function<void(const PeerEvent&)>& sink) {
  requireStopped("listenPeerEvents()");
  if (peerEvents_) throw std::logic_error("listenPeerEvents() may be called once");
  auto& n = node();
  n.on_peer_connected([sink](const rats::Peer& peer) {
    sink(PeerEvent(PeerEventKind::CONNECTED, peer.id().to_hex(), std::nullopt, std::nullopt));
  });
  // A disconnect reports the id rather than a Peer: there is no connection left.
  n.on_peer_disconnected([sink](const rats::PeerId& id, rats::CloseReason reason) {
    sink(PeerEvent(PeerEventKind::DISCONNECTED, id.to_hex(), toReason(reason), std::nullopt));
  });
  n.on_dial_failed([sink](const rats::Address& address) {
    sink(PeerEvent(PeerEventKind::DIAL_FAILED, std::string(), std::nullopt, address.to_string()));
  });
  n.on_peer_writable([sink](const rats::Peer& peer) {
    sink(PeerEvent(PeerEventKind::WRITABLE, peer.id().to_hex(), std::nullopt, std::nullopt));
  });
  peerEvents_ = true;
}

void HybridNativeNode::listenChannel(
    const std::string& channel,
    const std::function<void(const std::string&, const std::string&,
                             const std::shared_ptr<ArrayBuffer>&)>& sink) {
  requireStopped("Listening to a new channel");
  // The router keeps one handler per channel; a second would replace the first.
  if (!channels_.insert(channel).second) {
    throw std::logic_error("channel \"" + channel + "\" already has a sink");
  }
  node().on(channel, [sink, channel](const rats::Peer& peer, rats::ByteView payload) {
    sink(peer.id().to_hex(), channel, copyOf(payload));
  });
}

void HybridNativeNode::listenPeerPath(
    const std::function<void(const std::string&, const PathStats&)>& sink) {
  requireStopped("onPeerPath()");
  if (peerPath_) throw std::logic_error("listenPeerPath() may be called once");
  node().on_peer_path([sink](const rats::Peer& peer, const rats::PathStats& stats) {
    sink(peer.id().to_hex(), toPathStats(stats));
  });
  peerPath_ = true;
}

// ── discovery and NAT traversal ─────────────────────────────────────────────

void HybridNativeNode::enableDht(double port, const std::optional<std::string>& discoveryKey) {
  const uint16_t dhtPort = toPort(port, "dht port");
  enable(dht_, "enableDht()", [&] {
    rats::DhtDiscovery::Config cfg;
    cfg.data_dir = dataDir_;  // the routing table lives beside the identity
    cfg.dht_port = dhtPort;
    if (discoveryKey) cfg.discovery_key = *discoveryKey;
    return std::make_unique<rats::DhtDiscovery>(std::move(cfg));
  });
}

void HybridNativeNode::dhtSetKeys(const std::vector<std::string>& keys) {
  for (const auto& key : keys) {
    if (key.empty()) throw std::invalid_argument("a DHT key must not be empty");
  }
  require(dht_, "enableDht()").set_keys(keys);  // any thread, before or after start
}

void HybridNativeNode::enableMdns() {
  enable(mdns_, "enableMdns()", [] { return std::make_unique<rats::MdnsDiscovery>(); });
}

void HybridNativeNode::enablePeerExchange() {
  enable(pex_, "enablePeerExchange()",
         [] { return std::make_unique<rats::PeerExchange>(rats::PeerExchange::Config{}); });
}

void HybridNativeNode::enablePortMapping(bool upnp, bool natpmp) {
  enable(portMapping_, "enablePortMapping()", [&] {
    rats::PortMappingConfig cfg;
    cfg.enable_upnp = upnp;
    cfg.enable_natpmp = natpmp;
    return std::make_unique<rats::PortMappingService>(cfg);
  });
}

void HybridNativeNode::enableHolePunch(bool serveRendezvous) {
  enable(holePunch_, "enableHolePunch()", [&] {
    rats::HolePunch::Config cfg;
    cfg.enable_relay = serveRendezvous;
    return std::make_unique<rats::HolePunch>(cfg);
  });
}

bool HybridNativeNode::punchPeer(const std::string& peerId) {
  return require(holePunch_, "enableHolePunch()").punch(parsePeer(peerId)).has_value();
}

void HybridNativeNode::enableRelay(bool serve) {
  enable(relay_, "enableRelay()", [&] {
    rats::Relay::Config cfg;
    cfg.serve = serve;
    return std::make_unique<rats::Relay>(cfg);
  });
}

bool HybridNativeNode::connectViaRelay(const std::string& peerId) {
  return require(relay_, "enableRelay()").connect_via_relay(parsePeer(peerId)).has_value();
}

// ── JSON messaging ──────────────────────────────────────────────────────────

void HybridNativeNode::enableJson() {
  enable(json_, "enableJson()", [] { return std::make_unique<rats::MessageJson>(); });
}

void HybridNativeNode::watchJson(
    const std::string& type,
    const std::function<void(const std::string&, const std::string&, const std::string&)>& sink) {
  require(json_, "enableJson()").on(type, [sink, type](const rats::PeerId& from,
                                                       const degitx::json::Value& data) {
    sink(from.to_hex(), type, degitx::json::write(data));
  });
}

void HybridNativeNode::unwatchJson(const std::string& type) {
  require(json_, "enableJson()").off(type);
}

bool HybridNativeNode::sendJson(const std::string& peerId, const std::string& type,
                                const std::string& json) {
  auto& messages = require(json_, "enableJson()");
  const auto id = parsePeer(peerId);
  const auto value = parseJson(json);
  if (!node().peer(id)) return false;
  messages.send(id, type, value);
  return true;
}

void HybridNativeNode::broadcastJson(const std::string& type, const std::string& json) {
  require(json_, "enableJson()").broadcast(type, parseJson(json));
}

// ── file transfer ───────────────────────────────────────────────────────────

void HybridNativeNode::enableFileTransfer(
    const FileTransferConfig& config, const std::function<void(const FileOffer&)>& onOffer,
    const std::function<void(const FileProgress&)>& onProgress,
    const std::function<void(const FileCompletion&)>& onComplete) {
  if (config.tempDirectory.empty()) {
    // The library would fall back to ".", which neither platform lets an app
    // write: every transfer would fail at its first temp file instead of here.
    throw std::invalid_argument("tempDirectory must not be empty");
  }
  enable(files_, "enableFileTransfer()", [&] {
    rats::FileTransfer::Config cfg;
    cfg.temp_directory = config.tempDirectory;
    if (config.chunkSize) cfg.chunk_size = toU32(*config.chunkSize, "chunkSize");
    if (config.windowBytes) cfg.window_bytes = toU32(*config.windowBytes, "windowBytes");
    if (config.transferTimeoutSecs) {
      cfg.transfer_timeout_secs = toU32(*config.transferTimeoutSecs, "transferTimeoutSecs");
    }
    if (config.offerTimeoutSecs) {
      cfg.offer_timeout_secs = toU32(*config.offerTimeoutSecs, "offerTimeoutSecs");
    }
    auto files = std::make_unique<rats::FileTransfer>(std::move(cfg));
    files->on_offer([onOffer](const rats::FileTransfer::Offer& o) { onOffer(toOffer(o)); });
    files->on_progress([onProgress](const rats::FileTransfer::Progress& p) { onProgress(toProgress(p)); });
    files->on_complete([onComplete](const rats::PeerId& peer, uint64_t id, bool success,
                                    const std::string& path) {
      onComplete(FileCompletion(static_cast<double>(id), peer.to_hex(), success, path));
    });
    return files;
  });
}

double HybridNativeNode::sendFile(const std::string& peerId, const std::string& path) {
  auto& files = require(files_, "enableFileTransfer()");
  // 0: the file cannot be read (the JS API's contract).
  return static_cast<double>(files.send_file(parsePeer(peerId), path).value_or(0));
}

double HybridNativeNode::sendDirectory(const std::string& peerId, const std::string& path) {
  auto& files = require(files_, "enableFileTransfer()");
  return static_cast<double>(files.send_directory(parsePeer(peerId), path).value_or(0));
}

void HybridNativeNode::acceptFile(const std::string& peerId, double transferId,
                                  const std::string& destPath) {
  // An offer that is gone, or answered already, needs nothing more from the caller.
  static_cast<void>(
      require(files_, "enableFileTransfer()").accept(parsePeer(peerId), toTransferId(transferId), destPath));
}

void HybridNativeNode::rejectFile(const std::string& peerId, double transferId) {
  static_cast<void>(require(files_, "enableFileTransfer()").reject(parsePeer(peerId), toTransferId(transferId)));
}

bool HybridNativeNode::pauseTransfer(const std::string& peerId, double transferId) {
  return require(files_, "enableFileTransfer()").pause(parsePeer(peerId), toTransferId(transferId)).has_value();
}

bool HybridNativeNode::resumeTransfer(const std::string& peerId, double transferId) {
  return require(files_, "enableFileTransfer()").resume(parsePeer(peerId), toTransferId(transferId)).has_value();
}

bool HybridNativeNode::cancelTransfer(const std::string& peerId, double transferId) {
  return require(files_, "enableFileTransfer()").cancel(parsePeer(peerId), toTransferId(transferId)).has_value();
}

TransferStats HybridNativeNode::transferStats() {
  const auto s = require(files_, "enableFileTransfer()").stats();
  return TransferStats(static_cast<double>(s.bytes_sent), static_cast<double>(s.bytes_received),
                       static_cast<double>(s.completed), static_cast<double>(s.failed));
}

// ── pub/sub ─────────────────────────────────────────────────────────────────

void HybridNativeNode::enablePubSub(const std::optional<PubSubConfig>& config) {
  enable(pubsub_, "enablePubSub()", [&] {
    rats::PubSub::Config cfg;
    if (config) {
      const auto& c = *config;
      const auto degree = [](double v, const char* what) {
        return static_cast<int>(toUint(v, what, 1000));
      };
      if (c.meshTarget) cfg.mesh_target = degree(*c.meshTarget, "meshTarget");
      if (c.meshLow) cfg.mesh_low = degree(*c.meshLow, "meshLow");
      if (c.meshHigh) cfg.mesh_high = degree(*c.meshHigh, "meshHigh");
      if (c.fanoutSize) cfg.fanout_size = degree(*c.fanoutSize, "fanoutSize");
      if (c.gossipFactor) cfg.gossip_factor = degree(*c.gossipFactor, "gossipFactor");
      if (c.heartbeatIntervalMs) {
        cfg.heartbeat_interval =
            std::chrono::milliseconds(toU32(*c.heartbeatIntervalMs, "heartbeatIntervalMs"));
      }
    }
    return std::make_unique<rats::PubSub>(std::move(cfg));
  });
}

void HybridNativeNode::subscribe(
    const std::string& topic,
    const std::function<void(const std::string&, const std::string&,
                             const std::shared_ptr<ArrayBuffer>&)>& sink) {
  require(pubsub_, "enablePubSub()")
      .subscribe(topic, [sink](const rats::PeerId& from, const std::string& t, rats::ByteView data) {
        sink(from.to_hex(), t, copyOf(data));
      });
}

void HybridNativeNode::unsubscribe(const std::string& topic) {
  require(pubsub_, "enablePubSub()").unsubscribe(topic);
}

void HybridNativeNode::publish(const std::string& topic, const std::shared_ptr<ArrayBuffer>& data) {
  require(pubsub_, "enablePubSub()").publish(topic, viewOf(data));
}

std::vector<std::string> HybridNativeNode::topicPeers(const std::string& topic) {
  return toHex(require(pubsub_, "enablePubSub()").peers_for_topic(topic));
}

std::vector<std::string> HybridNativeNode::meshPeers(const std::string& topic) {
  return toHex(require(pubsub_, "enablePubSub()").mesh_peers(topic));
}

// ── ping and reconnection ───────────────────────────────────────────────────

void HybridNativeNode::enablePing() {
  enable(ping_, "enablePing()", [] { return std::make_unique<rats::PingService>(); });
}

std::optional<double> HybridNativeNode::peerRttMs(const std::string& peerId) {
  const auto rtt = require(ping_, "enablePing()").last_rtt(parsePeer(peerId));
  if (!rtt) return std::nullopt;
  return static_cast<double>(rtt->count());
}

void HybridNativeNode::enableReconnect(double lostForMs) {
  const uint32_t lostFor = toU32(lostForMs, "lostForMs");
  enable(reconnect_, "enableReconnect()", [&] {
    rats::ReconnectionService::Config cfg;
    if (!dataDir_.empty()) cfg.store_path = dataDir_ + "/peers.json";
    cfg.lost_for = std::chrono::milliseconds(lostFor);
    return std::make_unique<rats::ReconnectionService>(cfg);
  });
}

void HybridNativeNode::addReconnect(const std::string& host, double port) {
  auto& reconnect = require(reconnect_, "enableReconnect()");
  reconnect.add(resolve(host, port));
}

void HybridNativeNode::removeReconnect(const std::string& host, double port) {
  auto& reconnect = require(reconnect_, "enableReconnect()");
  reconnect.remove(resolve(host, port));
}

}  // namespace margelo::nitro::librats
