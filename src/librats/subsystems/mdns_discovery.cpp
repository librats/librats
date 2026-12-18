#include "librats/subsystems/mdns_discovery.h"
#include "librats/node/node_context.h"
#include "librats/core/log.h"

namespace librats {

MdnsDiscovery::MdnsDiscovery() : MdnsDiscovery(Config()) {}

MdnsDiscovery::MdnsDiscovery(Config config) : config_(std::move(config)) {}

MdnsDiscovery::~MdnsDiscovery() { stop(); }

void MdnsDiscovery::attach(NodeContext& ctx) { network_ = &ctx.network; }

Status MdnsDiscovery::start() {
    if (running_.exchange(true)) return {};

    const std::string instance = config_.instance_name.empty()
                                     ? "rats-" + network_->local_id().short_hex()
                                     : config_.instance_name;
    const uint16_t port = network_->listen_port();

    mdns_ = std::make_unique<MdnsClient>();
    mdns_->set_service_callback([this](const MdnsService& service, bool) { on_service(service); });
    Status started = mdns_->start();
    if (started && port != 0) started = mdns_->announce_service(instance, port);
    if (started) started = mdns_->start_discovery();
    if (!started) {
        running_.store(false);
        mdns_.reset();
    }
    return started;
}

void MdnsDiscovery::stop() {
    if (!running_.exchange(false)) return;
    if (mdns_) {
        mdns_->stop();
        mdns_.reset();
    }
}

bool MdnsDiscovery::is_running() const { return running_.load() && mdns_ && mdns_->is_running(); }

void MdnsDiscovery::on_service(const MdnsService& service) {
    // Our own announcement never gets here: MdnsClient knows its name.
    {
        std::lock_guard<std::mutex> lock(dialed_mutex_);
        if (!dialed_.insert(service.address).second) return;  // already dialed this address
    }
    DEGITX_LOG_DEBUG(kLogMdnsDiscovery, "Dialing discovered service {} at {}",
                     service.service_name, service.address.to_string());
    network_->connect(service.address);
}

} // namespace librats
