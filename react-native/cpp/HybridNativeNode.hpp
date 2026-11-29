#pragma once

#include "HybridNativeNodeSpec.hpp"

#include <atomic>
#include <memory>
#include <string>
#include <unordered_set>

// librats headers stay out of this header so the generated Nitro code that
// includes it never sees them (logger.h's macros in particular); the node and
// its subsystems are held behind forward declarations.
namespace librats {
class Node;
class DhtDiscovery;
class MdnsDiscovery;
class PeerExchange;
class PortMappingService;
class HolePunch;
class Relay;
class MessageJson;
class FileTransfer;
class PubSub;
class PingService;
class ReconnectionService;
}  // namespace librats

namespace margelo::nitro::librats {

/**
 * One librats Node, for iOS and Android alike: librats is C++ and Nitro calls
 * C++ directly on both, so there is no per-platform glue. It drives the C++
 * `Node` API rather than the C ABI -- there is no FFI boundary to flatten here,
 * and going through C would only add hex formatting and copies.
 *
 * Threading. Methods are called on the JS thread. librats events fire on its
 * reactor threads and go straight to the sinks, which are async Nitro callbacks
 * that schedule themselves onto the JS thread. The lambdas handed to librats
 * capture only those sinks, never `this`, so an event in flight cannot touch a
 * HybridObject being destroyed; the destructor stops the node, which joins
 * every thread that could call them.
 */
class HybridNativeNode : public HybridNativeNodeSpec {
 public:
  HybridNativeNode();
  ~HybridNativeNode() override;

  void configure(const NodeConfig& config) override;
  void start() override;
  void stop() override;
  bool getIsRunning() override;

  std::string getLocalId() override;
  std::string getProtocol() override;
  double getListenPort() override;
  std::vector<Transport> getTransports() override;
  NatMapping getNatMapping() override;
  std::vector<std::string> observedAddresses() override;

  void connect(const std::string& host, double port) override;
  bool disconnect(const std::string& peerId) override;
  double getPeerCount() override;
  std::vector<std::string> peerIds() override;
  std::optional<PeerInfo> peerInfo(const std::string& peerId) override;
  double getMaxPeers() override;
  void setMaxPeers(double maxPeers) override;

  bool send(const std::string& peerId, const std::string& channel,
            const std::shared_ptr<ArrayBuffer>& data, double lifetimeMs) override;
  bool broadcast(const std::string& channel, const std::shared_ptr<ArrayBuffer>& data,
                 double lifetimeMs) override;
  bool peerWritable(const std::string& peerId) override;
  std::optional<PathStats> pathStats(const std::string& peerId) override;

  void listenPeerEvents(const std::function<void(const PeerEvent&)>& sink) override;
  void listenChannel(const std::string& channel,
                     const std::function<void(const std::string&, const std::string&,
                                              const std::shared_ptr<ArrayBuffer>&)>& sink) override;
  void listenPeerPath(const std::function<void(const std::string&, const PathStats&)>& sink) override;

  void enableDht(double port, const std::optional<std::string>& discoveryKey) override;
  void dhtSetKeys(const std::vector<std::string>& keys) override;
  void enableMdns() override;
  void enablePeerExchange() override;
  void enablePortMapping(bool upnp, bool natpmp) override;
  void enableHolePunch(bool serveRendezvous) override;
  bool punchPeer(const std::string& peerId) override;
  void enableRelay(bool serve) override;
  bool connectViaRelay(const std::string& peerId) override;

  void enableJson() override;
  void watchJson(const std::string& type,
                 const std::function<void(const std::string&, const std::string&,
                                          const std::string&)>& sink) override;
  void unwatchJson(const std::string& type) override;
  bool sendJson(const std::string& peerId, const std::string& type, const std::string& json) override;
  void broadcastJson(const std::string& type, const std::string& json) override;

  void enableFileTransfer(const FileTransferConfig& config,
                          const std::function<void(const FileOffer&)>& onOffer,
                          const std::function<void(const FileProgress&)>& onProgress,
                          const std::function<void(const FileCompletion&)>& onComplete) override;
  double sendFile(const std::string& peerId, const std::string& path) override;
  double sendDirectory(const std::string& peerId, const std::string& path) override;
  void acceptFile(const std::string& peerId, double transferId, const std::string& destPath) override;
  void rejectFile(const std::string& peerId, double transferId) override;
  bool pauseTransfer(const std::string& peerId, double transferId) override;
  bool resumeTransfer(const std::string& peerId, double transferId) override;
  bool cancelTransfer(const std::string& peerId, double transferId) override;
  TransferStats transferStats() override;

  void enablePubSub(const std::optional<PubSubConfig>& config) override;
  void subscribe(const std::string& topic,
                 const std::function<void(const std::string&, const std::string&,
                                          const std::shared_ptr<ArrayBuffer>&)>& sink) override;
  void unsubscribe(const std::string& topic) override;
  void publish(const std::string& topic, const std::shared_ptr<ArrayBuffer>& data) override;
  std::vector<std::string> topicPeers(const std::string& topic) override;
  std::vector<std::string> meshPeers(const std::string& topic) override;

  void enablePing() override;
  std::optional<double> peerRttMs(const std::string& peerId) override;
  void enableReconnect(double lostForMs) override;
  void addReconnect(const std::string& host, double port) override;
  void removeReconnect(const std::string& host, double port) override;

 private:
  /// The node; throws until configure() has built it.
  ::librats::Node& node();
  /// Throws once the node has started: librats reads its handler and subsystem
  /// tables from reactor threads without a lock, so they are fixed before start.
  void requireStopped(const char* what) const;
  /// Attach a subsystem once, before start; `slot` remembers it.
  template <class T, class Make>
  void enable(T*& slot, const char* what, Make&& make);
  /// The attached subsystem, or throws naming the enable call that was missed.
  template <class T>
  T& require(T* slot, const char* enableCall) const;

  std::unique_ptr<::librats::Node> node_;
  std::string dataDir_;
  /// Set by start() on success, cleared by stop(); configuration calls check it.
  std::atomic<bool> started_{false};
  bool peerEvents_ = false;
  bool peerPath_ = false;
  std::unordered_set<std::string> channels_;

  ::librats::DhtDiscovery* dht_ = nullptr;
  ::librats::MdnsDiscovery* mdns_ = nullptr;
  ::librats::PeerExchange* pex_ = nullptr;
  ::librats::PortMappingService* portMapping_ = nullptr;
  ::librats::HolePunch* holePunch_ = nullptr;
  ::librats::Relay* relay_ = nullptr;
  ::librats::MessageJson* json_ = nullptr;
  ::librats::FileTransfer* files_ = nullptr;
  ::librats::PubSub* pubsub_ = nullptr;
  ::librats::PingService* ping_ = nullptr;
  ::librats::ReconnectionService* reconnect_ = nullptr;
};

}  // namespace margelo::nitro::librats
