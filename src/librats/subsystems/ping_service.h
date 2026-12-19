#pragma once

// PingService: who is alive, and how far away.
//
// Every `interval` it sends each connected peer a probe, which the peer's PingService sends back:
// the time that took is the round trip. The smallest complete subsystem, and the one to copy from:
// it knows the node only through its NodeContext, and waits on the node's event loop rather than
// in a thread of its own.
//
// Wire format (MessageType::Ping payload): [tag:u8][token:8 bytes], tag 0 = ping, 1 = pong. A pong
// carries the token of its ping back as it came, so only the sender ever reads it.

#include "librats/node/peer_network.h"
#include "librats/node/tasks.h"
#include "librats/peer/peer.h"
#include "librats/peer/peer_id.h"
#include "librats/util/rats_export.h"

#include <chrono>
#include <cstddef>
#include <mutex>
#include <optional>
#include <unordered_map>

namespace librats {

class Runtime;

class RATS_API PingService final : public Subsystem {
public:
    explicit PingService(std::chrono::milliseconds interval = std::chrono::seconds(10));
    ~PingService() override;

    void attach(NodeContext& ctx) override;
    Status start() override;
    void stop() override;

    // The last round trip measured to a connected peer, if one has been yet. Any thread.
    [[nodiscard]] std::optional<std::chrono::milliseconds> last_rtt(const PeerId& id) const;

    // How many of the connected peers have answered a ping. Any thread.
    [[nodiscard]] std::size_t alive_peer_count() const;

private:
    degitx::async::Task<void> ping_peers(); // runs until cancelled
    void handle(const Peer& peer, ByteView payload);

    std::chrono::milliseconds interval_;
    PeerNetwork* network_ = nullptr;
    Runtime* runtime_ = nullptr;

    mutable std::mutex mutex_;
    std::unordered_map<PeerId, std::chrono::milliseconds, PeerId::Hash> rtt_; // guarded by mutex_

    std::optional<Tasks> tasks_; // while running
};

} // namespace librats
