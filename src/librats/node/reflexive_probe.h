#pragma once

// ReflexiveProbe: where a STUN server sees the shared datagram socket, the endpoint that a NAT
// maps it to and a peer has to dial.
//
// A node behind a NAT announces itself somewhere (the DHT) for peers to dial. The address there
// has to be the one the NAT maps the node's *shared* datagram socket to: every UDP peer's packets
// go out of that socket, through one mapping. A NAT that keeps the port as it is makes that the
// listen port; most carrier-grade NATs do not, and only someone outside can say which it picked.
// NatStatus learns it from peers already connected; a node that no peer has reached yet asks
// STUN, from that very socket, or the answer is about another socket's mapping.
//
// So the request goes out through the mux (UdpMux::send_foreign) and the answer comes back with
// every other datagram of another protocol (UdpMux::on_foreign), matched by its transaction id:
// 96 random bits, which is what makes a forged answer (the datagram can come from anyone) a guess.
//
// Published in the node's ServiceRegistry as ReflexiveAddressService. It lives on the node's
// control loop, which is the mux's: on_datagram() comes there, and that is where to ask from.

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"
#include "librats/nat/stun.h"
#include "librats/util/rats_export.h"

#include <degitx/async/sync.hpp>
#include <degitx/async/task.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <utility>

namespace librats {

class ReflexiveAddressService {
public:
    virtual ~ReflexiveAddressService() = default;

    // Where the STUN server at `server` sees the shared datagram socket: the endpoint a peer
    // dials. Asks again until answered: give it a time with async::with_timeout. A task of the
    // node's control loop. Errc::not_connected without a datagram socket.
    [[nodiscard]] virtual degitx::async::Task<Result<Address>> udp_endpoint(Address server) = 0;
};

class RATS_API ReflexiveProbe final : public ReflexiveAddressService {
public:
    // Puts a datagram on the shared socket; false when there is none.
    using Send = std::function<bool(const Address& to, Bytes datagram)>;
    explicit ReflexiveProbe(Send send) : send_(std::move(send)) {}

    [[nodiscard]] degitx::async::Task<Result<Address>> udp_endpoint(Address server) override;

    // A datagram of another protocol from the shared socket: an answer, maybe.
    void on_datagram(ByteView datagram, const Address& from);

private:
    using TransactionId = std::array<std::uint8_t, STUN_TRANSACTION_ID_SIZE>;
    struct Waiting {
        std::optional<Address> seen;
        degitx::async::Event answered;
    };

    Send send_;
    std::map<TransactionId, Waiting*> waiting_; // the tasks' own, by request
};

} // namespace librats
