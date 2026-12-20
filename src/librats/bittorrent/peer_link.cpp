#include "librats/bittorrent/peer_link.h"

#include "librats/bittorrent/utp_manager.h"
#include "librats/core/log.h"

namespace librats::bittorrent {

// ---- TcpPeerLink -------------------------------------------------------------

void TcpPeerLink::start(Observer* obs) {
    obs_ = obs;
    if (const auto watched = socket_.watch(degitx::async::Interest::read,
                                           [this](IoEvents events) { on_io(events); });
        !watched)
        DEGITX_LOG_WARN(kLogBtClient, "{}", watched.error().message());
}

void TcpPeerLink::on_io(IoEvents events) {
    // The observer may close us from inside any of these, which clears obs_ — so
    // each step re-checks rather than assuming the link is still alive.
    if (events.writable() && obs_ != nullptr) obs_->on_link_writable();
    if (events.readable() && obs_ != nullptr) obs_->on_link_readable();
    if ((events.error() || events.hangup()) && obs_ != nullptr) obs_->on_link_error("socket error");
}

PeerLink::IoResult TcpPeerLink::read(degitx::net::MutableBuffer into) {
    if (!socket_.is_open()) return {0, Status::Error};
    const auto got = socket_.try_read_some(into);
    if (!got) return {0, Status::Error};
    if (got->would_block) return {0, Status::WouldBlock};
    return {got->bytes, got->bytes > 0 ? Status::Ok : Status::Closed};
}

PeerLink::IoResult TcpPeerLink::write(std::span<const degitx::net::ConstBuffer> slices) {
    if (!socket_.is_open()) return {0, Status::Error};
    const auto sent = socket_.try_write_vectored(slices);
    if (!sent) return {0, Status::Error};
    // Zero accepted is not an error: the socket buffer is full right now. Treated
    // the same as would-block, i.e. retry when the loop says we may.
    return {sent->bytes, sent->bytes > 0 ? Status::Ok : Status::WouldBlock};
}

void TcpPeerLink::want_write(bool on) {
    using degitx::async::Interest;
    if (on == want_write_ || !socket_.is_open()) return;
    want_write_ = on;
    if (const auto set = socket_.set_interest(on ? Interest::read_write : Interest::read); !set)
        DEGITX_LOG_WARN(kLogBtClient, "{}", set.error().message());
}

void TcpPeerLink::close() {
    obs_ = nullptr;
    socket_.close();
}

// ---- UtpPeerLink -------------------------------------------------------------

UtpPeerLink::UtpPeerLink(utp::Manager& manager, utp::Stream& stream)
    : manager_(manager), stream_(&stream) {}

UtpPeerLink::~UtpPeerLink() {
    close();
}

void UtpPeerLink::start(PeerLink::Observer* obs) {
    obs_ = obs;
    if (stream_ != nullptr) stream_->set_observer(this);
}

PeerLink::IoResult UtpPeerLink::read(degitx::net::MutableBuffer into) {
    if (stream_ == nullptr) return {0, Status::Error};
    const auto r = stream_->read(into);
    switch (r.status) {
        case utp::Stream::Status::Ok:         return {r.bytes, Status::Ok};
        case utp::Stream::Status::WouldBlock: return {0, Status::WouldBlock};
        case utp::Stream::Status::Eof:        return {0, Status::Closed};
        case utp::Stream::Status::Error:      break;
    }
    return {0, Status::Error};
}

PeerLink::IoResult UtpPeerLink::write(std::span<const degitx::net::ConstBuffer> slices) {
    if (stream_ == nullptr) return {0, Status::Error};
    const auto r = stream_->write(slices, utp::Stream::Clock::now());
    switch (r.status) {
        case utp::Stream::Status::Ok:         return {r.bytes, Status::Ok};
        case utp::Stream::Status::WouldBlock: return {0, Status::WouldBlock};
        case utp::Stream::Status::Eof:
        case utp::Stream::Status::Error:      break;
    }
    return {0, Status::Error};
}

void UtpPeerLink::close() {
    obs_ = nullptr;
    if (stream_ == nullptr) return;
    // Hand it back rather than delete it: the stream still owes the peer a FIN, and
    // the manager keeps it alive just long enough to deliver one.
    utp::Stream* s = stream_;
    stream_        = nullptr;
    manager_.release(*s);
}

void UtpPeerLink::on_utp_readable() {
    if (obs_ != nullptr) obs_->on_link_readable();
}

void UtpPeerLink::on_utp_writable() {
    if (obs_ != nullptr && want_write_) obs_->on_link_writable();
}

void UtpPeerLink::on_utp_error(const std::string& why) {
    if (obs_ != nullptr) obs_->on_link_error(why);
}

} // namespace librats::bittorrent
