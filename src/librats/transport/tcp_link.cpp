#include "librats/transport/tcp_link.h"

#include "librats/core/log.h"
#include "librats/transport/reactor.h"

#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace librats {

TcpLink::TcpLink(degitx::net::TcpSocket socket, Reactor& reactor)
    : socket_(std::move(socket)), reactor_(&reactor) {
    // Without either the link works, only less well. Nagle can go because the transport already
    // gathers a turn's messages into one write.
    for (const degitx::Status& set :
         {socket_.set_no_delay(true), socket_.set_unsent_limit(kUnsentLimit)}) {
        if (!set) {
            DEGITX_LOG_DEBUG(kLogTransport, "TCP option: {}", set.error().message());
        }
    }
}

degitx::Status TcpLink::watch(ConnRole role) {
    const auto interest =
        role == ConnRole::Outbound ? degitx::async::Interest::write : degitx::async::Interest::read;
    return socket_.watch(interest, [this](IoEvents events) {
        events_ = events;
        reactor_->dispatch_link_events(id_, events);
    });
}

Link::IoResult TcpLink::read(degitx::net::MutableBuffer into) {
    const auto result = socket_.try_read_some(into);
    if (!result) {
        return {.bytes = 0, .status = Status::Error};
    }
    if (result->would_block) {
        return {.bytes = 0, .status = Status::WouldBlock};
    }
    // Nothing read: the peer is done sending.
    return {.bytes = result->bytes, .status = result->bytes > 0 ? Status::Ok : Status::Closed};
}

Link::IoResult TcpLink::write(std::span<const degitx::net::ConstBuffer> slices) {
    const auto result = socket_.try_write_vectored(slices);
    if (!result) {
        return {.bytes = 0, .status = Status::Error};
    }
    // Nothing taken is a full send buffer too: the next writable event is when to try again.
    return {.bytes = result->bytes, .status = result->bytes > 0 ? Status::Ok : Status::WouldBlock};
}

bool TcpLink::connect_completed() {
    const degitx::Status connected = socket_.finish_connect(events_);
    if (!connected) {
        DEGITX_LOG_DEBUG(kLogTransport, "TCP connect: {}", connected.error().message());
    }
    return connected.has_value();
}

void TcpLink::want_write(bool on) {
    using degitx::async::Interest;
    const degitx::Status set = socket_.set_interest(on ? Interest::read_write : Interest::read);
    if (!set) {
        // The connection would wait for ever for an event nobody reports.
        DEGITX_LOG_WARN(kLogTransport, "TCP connection {}: {}", id_, set.error().message());
        reactor_->close(id_, CloseReason::PeerReset);
    }
}

std::optional<Address> TcpLink::remote_endpoint() const {
    auto address = socket_.peer_address();
    return address ? std::optional(*address) : std::nullopt;
}

PathStats TcpLink::path_stats() const {
    const auto measured = socket_.info();
    if (!measured) {
        return {}; // not on this system
    }
    const degitx::net::TcpInfo& info = *measured;
    PathStats s;
    s.valid = true;
    s.srtt_us = static_cast<uint32_t>(info.round_trip.count());
    s.min_rtt_us = static_cast<uint32_t>(info.min_round_trip.count());
    s.bytes_in_flight = info.bytes_in_flight;
    s.queued_bytes = info.bytes_unsent;
    s.bytes_delivered = info.bytes_acknowledged;
    // Retransmitted bytes stand in for lost ones: the kernel counts no other.
    s.bytes_lost = info.bytes_retransmitted;
    s.pacing_bps = info.pacing_rate.value_or(0) * 8;
    if (info.delivery_rate) {
        s.bandwidth_bps = *info.delivery_rate * 8;
        s.app_limited = info.app_limited;
    } else if (s.srtt_us > 0) {
        // A kernel that does not measure it: a window per round trip.
        s.bandwidth_bps = info.congestion_window * 8 * 1'000'000 / s.srtt_us;
    }
    return s;
}

} // namespace librats
