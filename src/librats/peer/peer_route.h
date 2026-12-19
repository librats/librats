#pragma once

#include "librats/core/types.h" // ConnId

#include <cstdint>

namespace librats {

/// Where a peer's live connection lives: which reactor owns it, and its ConnId.
/// (reactor, conn) identifies a connection globally and is never reused while it
/// is alive, so it is the stable key for matching a teardown to a directory entry.
struct PeerRoute {
    uint8_t reactor = 0;
    ConnId conn = kInvalidConnId;

    bool operator==(const PeerRoute& o) const noexcept {
        return reactor == o.reactor && conn == o.conn;
    }
    bool operator!=(const PeerRoute& o) const noexcept { return !(*this == o); }
};

} // namespace librats
