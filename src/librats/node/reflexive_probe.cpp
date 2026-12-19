#include "librats/node/reflexive_probe.h"

#include <degitx/async/timeout.hpp>
#include <degitx/core/scope_exit.hpp>

namespace librats {

namespace async = degitx::async;

namespace {

// NOLINTNEXTLINE(cppcoreguidelines-avoid-reference-coroutine-parameters): awaited at once
async::Task<Status> wait_for(async::Event& event) {
    co_return co_await event.wait();
}

} // namespace

async::Task<Result<Address>> ReflexiveProbe::udp_endpoint(Address server) {
    const StunMessage request(StunMessageType::BindingRequest);
    const Bytes datagram = request.serialize();

    Waiting waiting;
    waiting_.emplace(request.transaction_id, &waiting);
    const degitx::ScopeExit forget([&] { waiting_.erase(request.transaction_id); });

    while (true) {
        if (!send_(server, datagram)) {
            co_return Error{Errc::not_connected, "STUN: the node has no datagram socket"};
        }
        const Status answered =
            co_await async::with_timeout(wait_for(waiting.answered), kStunRepeat);
        if (waiting.seen) {
            co_return *waiting.seen;
        }
        if (answered != Errc::timed_out) {
            co_return answered.error();
        }
    }
}

void ReflexiveProbe::on_datagram(ByteView datagram, const Address& /*from*/) {
    const auto answer = read_stun_answer(datagram);
    if (!answer) {
        return;
    }
    const auto it = waiting_.find(answer->transaction_id);
    if (it == waiting_.end() || it->second->seen) {
        return;
    }
    it->second->seen = answer->seen;
    it->second->answered.set();
}

} // namespace librats
