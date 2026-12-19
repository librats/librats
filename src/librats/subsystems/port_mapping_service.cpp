#include "librats/subsystems/port_mapping_service.h"

#include "librats/core/log.h"
#include "librats/nat/natpmp.h"
#include "librats/nat/upnp.h"
#include "librats/node/host_events.h"
#include "librats/node/node_context.h"

#include <degitx/async/sleep.hpp>
#include <degitx/async/task_scope.hpp>
#include <degitx/async/timeout.hpp>

#include <algorithm>
#include <chrono>
#include <string>

// A reference given to a task here outlives it: mappers are the service's, the rest the awaiting
// task's. NOLINTBEGIN(cppcoreguidelines-avoid-reference-coroutine-parameters): see above

namespace librats {

namespace async = degitx::async;

namespace {

using namespace std::chrono_literals;

constexpr std::chrono::seconds kFirstPause = 15s;
constexpr std::chrono::seconds kLongestPause = 30min;

// A lease is renewed at half its time. One shorter than a minute is not taken at its word; and a
// port open for good is asked for anyway, as a router that was restarted has forgotten it.
constexpr std::chrono::seconds kSoonestRenewal = 30s;
constexpr std::chrono::seconds kPermanentRenewal = 30min;

// For giving one port back. The router is either near and quick, or gone.
constexpr auto kCloseTime = 1s;

constexpr std::size_t slot(PortMapProtocol protocol) noexcept {
    return static_cast<std::size_t>(protocol);
}

std::vector<std::unique_ptr<PortMapper>> make_mappers(const PortMappingConfig& config) {
    std::vector<std::unique_ptr<PortMapper>> mappers;
    if (config.enable_upnp) {
        mappers.push_back(std::make_unique<UpnpMapper>());
    }
    if (config.enable_natpmp) {
        mappers.push_back(std::make_unique<NatPmpMapper>());
    }
    return mappers;
}

async::Task<void> close_all(PortMapper& mapper, std::vector<PortMapping> mappings) {
    for (const PortMapping& mapping : mappings) {
        if (mapping.state == PortMapping::State::Closed) {
            continue;
        }
        const Status closed = co_await async::with_timeout(mapper.close(mapping), kCloseTime);
        DEGITX_LOG_DEBUG(kLogPortmap, "{}: the router's {} port {} {}",
                         to_string(mapper.transport()), to_string(mapping.protocol),
                         mapping.external_port,
                         closed ? "is given back" : "stays open: " + closed.error().message());
    }
}

// Closes them although this task is cancelled: that is when ports are given back. So the work is
// another task's, of a scope that nobody cancels.
// task
async::Task<void> give_back(PortMapper& mapper, std::vector<PortMapping> mappings) {
    async::TaskScope uncancelled(co_await async::current_loop());
    uncancelled.spawn(close_all(mapper, std::move(mappings)));
    co_await uncancelled.join();
}

} // namespace

PortMappingService::PortMappingService(PortMappingConfig config)
    : PortMappingService(config, make_mappers(config)) {}

PortMappingService::PortMappingService(PortMappingConfig config,
                                       std::vector<std::unique_ptr<PortMapper>> mappers)
    : config_(config), mappers_(std::move(mappers)), public_(mappers_.size()) {}

PortMappingService::~PortMappingService() = default;

void PortMappingService::attach(NodeContext& ctx) {
    network_ = &ctx.network;
    events_ = &ctx.events;
    runtime_ = &ctx.runtime;
    // This host's address, or its router, may be another one now.
    ctx.events.on<NetworkChanged>([this](const NetworkChanged&) {
        runtime_->loop().post([this] { network_changed_.set(); });
    });
}

Status PortMappingService::start() {
    if (!config_.enabled || mappers_.empty()) {
        return {};
    }
    if (wanted().empty()) {
        DEGITX_LOG_WARN(kLogPortmap, "No port to ask the router for: the node does not listen");
        return {};
    }
    tasks_.emplace(runtime_->loop());
    tasks_->spawn(run());
    return {};
}

void PortMappingService::stop() {
    tasks_.reset();
}

std::vector<PortMapping> PortMappingService::wanted() const {
    std::vector<PortMapping> mappings;
    const std::uint16_t port = network_->listen_port();
    const auto want = [&](PortMapProtocol protocol, std::uint8_t transport) {
        // The same port outside: a peer takes the one our datagrams come from for the one to dial.
        if (port != 0 && (network_->transports() & transport) != 0) {
            mappings.push_back(
                {.protocol = protocol, .internal_port = port, .external_port = port});
        }
    };
    want(PortMapProtocol::TCP, PeerTransportTcp);
    want(PortMapProtocol::UDP, PeerTransportUdp);
    return mappings;
}

async::Task<void> PortMappingService::run() {
    async::EventLoop& loop = co_await async::current_loop();
    const async::StopToken stopped = co_await async::current_stop_token();
    while (!stopped.stop_requested()) {
        network_changed_.reset();
        async::TaskScope mapping(loop, stopped);
        for (std::size_t i = 0; i < mappers_.size(); ++i) {
            mapping.spawn(keep_ports_open(*mappers_[i], i));
        }
        if (co_await network_changed_.wait()) {
            DEGITX_LOG_INFO(kLogPortmap, "The network changed: asking the router for ports anew");
        }
        mapping.request_stop();
        co_await mapping.join();
    }
}

async::Task<void> PortMappingService::keep_ports_open(PortMapper& mapper, std::size_t index) {
    std::vector<PortMapping> mappings = wanted();
    std::chrono::seconds pause = kFirstPause;
    bool told = false;
    while (true) {
        bool opened = false;
        const Status ended = co_await use_router(mapper, index, mappings, opened);
        if (ended == Errc::cancelled) {
            break;
        }
        if (opened) {
            // It did open them, and then stopped answering. The ports may be open still, so nobody
            // is told otherwise unless it, or another router, cannot be found at once.
            DEGITX_LOG_DEBUG(kLogPortmap, "{}: {}; looking for the router again",
                             to_string(mapper.transport()), ended.error().message());
            pause = kFirstPause;
            told = false;
            continue;
        }
        for (PortMapping& mapping : mappings) {
            mapping.state = PortMapping::State::Closed;
            remember(index, mapping.protocol, {});
            announce(mapping.protocol);
        }
        if (!told) {
            DEGITX_LOG_INFO(kLogPortmap, "No port through {} ({}); trying again from time to time",
                            to_string(mapper.transport()), ended.error().message());
            told = true;
        }
        if (!co_await async::sleep_for(pause)) {
            break;
        }
        pause = (std::min)(pause * 2, kLongestPause);
    }
    // Cancelled. Nobody is told: the node stops, or its network changed, which they know.
    for (const PortMapping& mapping : mappings) {
        remember(index, mapping.protocol, {});
    }
    co_await give_back(mapper, std::move(mappings));
}

async::Task<Status> PortMappingService::use_router(PortMapper& mapper, std::size_t index,
                                                   std::vector<PortMapping>& mappings,
                                                   bool& opened) {
    const auto outcome = [&mapper](const PortMapping& mapping, const Status& status) {
        return PortMapResult{.transport = mapper.transport(),
                             .protocol = mapping.protocol,
                             .success = status.has_value(),
                             .internal_port = mapping.internal_port,
                             .external_port = mapping.external_port,
                             .external_ip = std::nullopt,
                             .error = status ? std::string{} : status.error().message()};
    };

    if (Status found = co_await mapper.find_router(runtime_->pool()); !found) {
        if (found != Errc::cancelled) {
            for (const PortMapping& mapping : mappings) {
                report(outcome(mapping, found));
            }
        }
        co_return found;
    }
    while (true) {
        // One that does not say may still forward ports.
        const Result<IpAddress> ip = co_await mapper.external_ip();
        const bool behind_nat = ip && !ip->is_public();
        if (behind_nat && !double_nat_warned_) {
            double_nat_warned_ = true;
            DEGITX_LOG_WARN(kLogPortmap,
                            "The router's own address, {}, is a private one: it is "
                            "behind another NAT, and a port open in it is not open to the "
                            "Internet",
                            ip->to_string());
        }

        Status failure;
        std::vector<PortMapProtocol> refused;
        auto renewal = (std::chrono::seconds::max)();
        for (PortMapping& mapping : mappings) {
            const Result<std::chrono::seconds> lease =
                co_await mapper.open(mapping, std::chrono::seconds{config_.lease_duration_seconds});
            if (lease == Errc::cancelled) {
                co_return Errc::cancelled;
            }
            PortMapResult result = outcome(mapping, lease ? Status{} : Status{lease.error()});
            if (ip) {
                result.external_ip = *ip;
            }
            if (lease) {
                opened = true;
                renewal =
                    (std::min)(renewal, *lease == 0s ? kPermanentRenewal
                                                     : (std::max)(*lease / 2, kSoonestRenewal));
                if (!behind_nat) {
                    remember(index, mapping.protocol,
                             {.ip = result.external_ip, .port = mapping.external_port});
                    announce(mapping.protocol);
                }
            } else {
                failure = lease.error();
                refused.push_back(mapping.protocol);
            }
            report(result);
        }
        if (refused.size() == mappings.size()) {
            co_return failure;
        }
        for (const PortMapProtocol protocol : refused) {
            remember(index, protocol, {});
            announce(protocol);
        }
        DEGITX_CO_TRY(co_await async::sleep_for(renewal));
    }
}

void PortMappingService::report(const PortMapResult& result) {
    if (result.success) {
        DEGITX_LOG_INFO(kLogPortmap, "{}: {} port {} is open at {}:{}", to_string(result.transport),
                        to_string(result.protocol), result.internal_port,
                        result.external_ip ? result.external_ip->to_string() : "the router",
                        result.external_port);
    } else {
        DEGITX_LOG_DEBUG(kLogPortmap, "{}: {} port {} is not open: {}", to_string(result.transport),
                         to_string(result.protocol), result.internal_port, result.error);
    }
    if (on_result_) {
        on_result_(result);
    }
}

void PortMappingService::remember(std::size_t index, PortMapProtocol protocol,
                                  const PublicPort& found) {
    const std::lock_guard lock(mutex_);
    public_[index][slot(protocol)] = found;
}

void PortMappingService::announce(PortMapProtocol protocol) {
    const PublicPort port = best(protocol);
    // Every time there is one, as whoever listens may have forgotten the last (NetworkChanged);
    // that there is none, once.
    if (port.port != 0 || announced_[slot(protocol)]) {
        announced_[slot(protocol)] = port.port != 0;
        events_->emit(
            PortMapped{.protocol = protocol, .external_ip = port.ip, .external_port = port.port});
    }
}

PortMappingService::PublicPort PortMappingService::best(PortMapProtocol protocol) const {
    const std::lock_guard lock(mutex_);
    for (const auto& ports : public_) {
        if (ports[slot(protocol)].port != 0) {
            return ports[slot(protocol)];
        }
    }
    return {};
}

std::optional<Address> PortMappingService::mapped_public_address(PortMapProtocol protocol) const {
    const PublicPort port = best(protocol);
    if (port.port == 0 || !port.ip) {
        return std::nullopt;
    }
    return Address{.ip = *port.ip, .port = port.port};
}

} // namespace librats

// NOLINTEND(cppcoreguidelines-avoid-reference-coroutine-parameters)
