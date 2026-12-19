#pragma once

// PortMapper: a way to ask the router for an open port. NatPmpMapper (natpmp.h) and UpnpMapper
// (upnp.h) are the two there are; PortMappingService decides when to ask what, and keeps it so.
//
//   DEGITX_CO_TRY(co_await mapper.find_router(pool));
//   PortMapping mapping{.protocol = PortMapProtocol::UDP, .internal_port = port,
//                       .external_port = port};
//   DEGITX_CO_TRY_ASSIGN(const std::chrono::seconds lease, co_await mapper.open(mapping, 1h));
//   ... mapping.external_port leads here for `lease`
//   co_await mapper.close(mapping);
//
// The calls are tasks of one event loop, one at a time, and bounded: each ends in a few seconds
// at most, whatever the router does. Cancelled, they end at once (Errc::cancelled).

#include "librats/core/address.h"
#include "librats/core/result.h"
#include "librats/nat/port_mapping.h"

#include <degitx/async/task.hpp>

#include <chrono>
#include <cstdint>

namespace degitx::async {
class ThreadPool;
} // namespace degitx::async

namespace librats {

struct PortMapping {
    enum class State : std::uint8_t {
        Closed,
        Asked, // and no answer seen: the router may have opened it
        Open,
    };

    PortMapProtocol protocol = PortMapProtocol::TCP;
    std::uint16_t internal_port = 0;
    std::uint16_t external_port = 0; // the one to ask for, then the one the router gave
    State state = State::Closed;
};

class PortMapper {
public:
    PortMapper() = default;
    PortMapper(const PortMapper&) = delete;
    PortMapper& operator=(const PortMapper&) = delete;
    PortMapper(PortMapper&&) = delete;
    PortMapper& operator=(PortMapper&&) = delete;
    virtual ~PortMapper() = default;

    [[nodiscard]] virtual PortMapTransport transport() const noexcept = 0;

    // Looks for a router that can be asked this way; the other calls go to the one found last.
    // `pool` is for what blocks, and must outlive the calls that follow.
    [[nodiscard]] virtual degitx::async::Task<Status>
    find_router(degitx::async::ThreadPool& pool) = 0;

    // The router's address on its outer side.
    [[nodiscard]] virtual degitx::async::Task<Result<IpAddress>> external_ip() = 0;

    // Opens `mapping`, or keeps it open for longer. The router may give another external port
    // than asked for. Returns how long it holds; zero: until the router forgets it.
    // `mapping` must outlive the task, and is right whenever it ends, cancelled or not.
    [[nodiscard]] virtual degitx::async::Task<Result<std::chrono::seconds>>
    open(PortMapping& mapping, std::chrono::seconds lease) = 0;

    // Takes back a mapping that open() got, or may have got.
    [[nodiscard]] virtual degitx::async::Task<Status> close(PortMapping mapping) = 0;
};

} // namespace librats
