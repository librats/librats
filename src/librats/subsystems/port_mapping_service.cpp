#include "librats/subsystems/port_mapping_service.h"
#include "librats/node/node_context.h"
#include "librats/node/host_events.h"
#include "librats/nat/upnp.h"
#include "librats/nat/natpmp.h"
#include "librats/core/address.h"
#include "librats/core/log.h"

#include <vector>

namespace librats {

PortMappingService::PortMappingService(PortMappingConfig config) : config_(config) {}

PortMappingService::~PortMappingService() { stop(); }

void PortMappingService::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    events_ = &ctx.events;
    // On a host network change the LAN IP and/or gateway likely changed, so existing
    // UPnP/NAT-PMP leases are stale or aimed at the wrong internal address. Tear them
    // down and re-run discovery from scratch. The handler runs on the node's
    // maintenance thread (dedicated to recovery), so the blocking stop()/start() is
    // fine here.
    ctx.events.on<NetworkChanged>([this](const NetworkChanged&) {
        if (!config_.enabled) return;
        DEGITX_LOG_INFO(kLogPortmap, "Network changed — renewing port mappings");
        stop();
        if (network_) static_cast<void>(start());  // never fails: a mapping fails later, in handle_result
    });
}

Status PortMappingService::start() {
    if (!config_.enabled) {
        DEGITX_LOG_DEBUG(kLogPortmap, "Automatic port forwarding disabled by config");
        return {};
    }

    const uint16_t port = network_ ? network_->listen_port() : 0;
    if (port == 0) {
        DEGITX_LOG_WARN(kLogPortmap, "Skipping port mapping: node has no listen port");
        return {};
    }

    // One port, mapped under each protocol actually listening on it. Asking for a
    // protocol the node does not serve would install a mapping pointing at nothing,
    // so the node's own transports bitmask — the same one identify advertises — is
    // what decides.
    const uint8_t transports = network_->transports();
    std::vector<PortMapProtocol> protocols;
    if (transports & PeerTransportTcp) protocols.push_back(PortMapProtocol::TCP);
    if (transports & PeerTransportUdp) protocols.push_back(PortMapProtocol::UDP);
    if (protocols.empty()) {
        DEGITX_LOG_WARN(kLogPortmap, "Skipping port mapping: node reports no running transport");
        return {};
    }

    auto callback = [this](const PortMapResult& r) { handle_result(r); };

    std::unique_ptr<UpnpClient>   upnp;
    std::unique_ptr<NatPmpClient> natpmp;

    // external_port 0 means "same as internal" in both backends, which is what the
    // UDP mapping needs: peers learn our datagram endpoint from the port the NAT
    // rewrites our outbound traffic to (nat_status.h), and only a port-preserving
    // mapping makes that the same port the router forwards inbound. (A router that
    // rejects the port with a conflict makes UPnP fall back to a random one — still
    // dialable through mapped_public_address(), just no longer the observed one.)
    if (config_.enable_upnp) {
        upnp = std::make_unique<UpnpClient>();
        upnp->set_lease_duration(config_.lease_duration_seconds);
        upnp->set_callback(callback);
        for (PortMapProtocol proto : protocols)
            upnp->add_mapping(proto, port, /*external_port=*/0, "rats");
    }
    if (config_.enable_natpmp) {
        natpmp = std::make_unique<NatPmpClient>();
        natpmp->set_lease_duration(config_.lease_duration_seconds);
        natpmp->set_callback(callback);
        for (PortMapProtocol proto : protocols)
            natpmp->add_mapping(proto, port, /*external_port=*/0);
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (upnp_ || natpmp_) return {};  // already started
        upnp_   = std::move(upnp);
        natpmp_ = std::move(natpmp);
        // Start the workers under the lock so a result callback (which takes the
        // lock from its own thread) cannot observe a half-published state.
        if (upnp_)   upnp_->start();
        if (natpmp_) natpmp_->start();
    }

    std::string proto_list;
    for (PortMapProtocol proto : protocols) {
        if (!proto_list.empty()) proto_list += "+";
        proto_list += to_string(proto);
    }
    DEGITX_LOG_INFO(kLogPortmap, "Started automatic port forwarding for {} port {} (upnp={} "
                    "natpmp={} lease={}s)", proto_list, port, config_.enable_upnp,
                    config_.enable_natpmp, config_.lease_duration_seconds);
    return {};
}

void PortMappingService::stop() {
    // Move the clients out under the lock, then stop() them outside it: stop()
    // joins worker threads that call handle_result() (which re-takes mutex_), so
    // holding it across stop() would deadlock.
    std::unique_ptr<UpnpClient>   upnp;
    std::unique_ptr<NatPmpClient> natpmp;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        upnp   = std::move(upnp_);
        natpmp = std::move(natpmp_);
    }

    if (upnp || natpmp) DEGITX_LOG_INFO(kLogPortmap, "Removing port mappings and stopping backends");
    if (upnp)   upnp->stop();
    if (natpmp) natpmp->stop();

    // The backends have just torn their mappings down, so whatever public endpoint
    // they had established no longer exists. Forget it — NetworkChanged restarts us
    // through here, and reporting the pre-change mapping afterwards would hand out
    // an address that now points at a different LAN.
    {
        std::lock_guard<std::mutex> lock(mutex_);
        mapped_external_ip_.clear();
        mapped_external_tcp_port_ = 0;
        mapped_external_udp_port_ = 0;
    }
}

uint16_t& PortMappingService::external_port_slot(PortMapProtocol protocol) {
    return protocol == PortMapProtocol::TCP ? mapped_external_tcp_port_ : mapped_external_udp_port_;
}

void PortMappingService::handle_result(const PortMapResult& result) {
    // A gateway whose reported "external" IP is itself private means we're behind
    // a second NAT (double-NAT): the mapping forwards a port on the inner router,
    // but that doesn't make us reachable from the internet. Such a mapping must
    // NOT be recorded as a usable public endpoint.
    const auto external_ip = IpAddress::parse(result.external_ip);
    const bool ip_is_private =
        !result.external_ip.empty() && !(external_ip && external_ip->is_public());

    PortMapCallback user_cb;
    bool warn_double_nat = false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // Only successes are recorded, and a failure never clears an earlier one:
        // the two backends run in parallel against the same router, so a NAT-PMP
        // refusal routinely arrives after UPnP has already mapped the very same
        // port. Each protocol keeps its own slot — a router may take one and
        // refuse the other.
        if (result.success && !ip_is_private) {
            if (!result.external_ip.empty()) mapped_external_ip_ = result.external_ip;
            external_port_slot(result.protocol) = result.external_port;
        } else if (result.success && ip_is_private && !double_nat_warned_) {
            double_nat_warned_ = true;
            warn_double_nat = true;
        }
        user_cb = user_callback_;
    }

    if (result.success && ip_is_private) {
        DEGITX_LOG_INFO(kLogPortmap, "{} mapped {} port {} -> external {}:{} (gateway external IP "
                        "is private — not a usable public address)",
                        to_string(result.transport), to_string(result.protocol),
                        result.internal_port, result.external_ip,
                        result.external_port);
        if (warn_double_nat) {
            DEGITX_LOG_WARN(kLogPortmap, "Gateway reports a private external IP ({}) — likely "
                            "double-NAT. Port forwarding alone won't make this host "
                            "publicly reachable.", result.external_ip);
        }
    } else if (result.success) {
        DEGITX_LOG_INFO(kLogPortmap, "{} mapped {} port {} -> external {}:{}",
                        to_string(result.transport), to_string(result.protocol),
                        result.internal_port,
                        (result.external_ip.empty() ? "?" : result.external_ip),
                        result.external_port);
    } else {
        DEGITX_LOG_DEBUG(kLogPortmap, "{} mapping failed: {}", to_string(result.transport),
                         result.error);
    }

    // Invoke the user callback outside the lock to avoid re-entrancy deadlocks.
    if (result.success && !ip_is_private && events_)
        events_->emit(PortMapped{result.protocol, result.external_ip, result.external_port});
    if (user_cb) user_cb(result);
}

std::optional<std::pair<std::string, uint16_t>>
PortMappingService::mapped_public_address(PortMapProtocol protocol) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const uint16_t port = protocol == PortMapProtocol::TCP ? mapped_external_tcp_port_
                                                           : mapped_external_udp_port_;
    if (port == 0 || mapped_external_ip_.empty()) return std::nullopt;
    return std::make_pair(mapped_external_ip_, port);
}

} // namespace librats
