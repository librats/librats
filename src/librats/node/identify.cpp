#include "librats/node/identify.h"

#include "librats/wire/address_codec.h"

#include <degitx/core/byte_io.hpp>

namespace librats {

Bytes IdentifyMessage::encode() const {
    Bytes out;
    out.push_back(kVersion);
    degitx::append_be<uint16_t>(out, listen_port);

    // Emit at most kMaxAddresses well-formed addresses; the count prefix matches.
    Bytes addr_blob;
    uint8_t emitted = 0;
    for (const Address& a : addresses) {
        if (emitted >= kMaxAddresses) break;
        if (!is_dialable(a)) continue;
        append_address(addr_blob, a);
        ++emitted;
    }
    out.push_back(emitted);
    out.insert(out.end(), addr_blob.begin(), addr_blob.end());

    // Observed address: an IP length of 0 means "none". Port 0 is meaningful here (the
    // observer could not tell), so this is not is_dialable().
    if (observed && !observed->ip.is_unspecified()) {
        append_address(out, *observed);
    } else {
        out.push_back(0);
    }

    // Appended last, where a decoder that predates it just ignores it.
    out.push_back(transports);
    return out;
}

std::optional<IdentifyMessage> IdentifyMessage::decode(ByteView in) {
    degitx::ByteReader body(in.as_bytes());

    const auto version = body.read_be<uint8_t>();
    if (version != kVersion) return std::nullopt;  // unknown/old → "no identify"

    const auto listen_port = body.read_be<uint16_t>();
    const auto count       = body.read_be<uint8_t>();
    if (!listen_port || !count || *count > kMaxAddresses) return std::nullopt;  // capped: never over-reserve

    IdentifyMessage msg;
    msg.listen_port = *listen_port;
    msg.addresses.reserve(*count);
    for (uint8_t i = 0; i < *count; ++i) {
        const auto address = read_address(body);
        if (!address) return std::nullopt;
        msg.addresses.push_back(*address);
    }

    if (body.empty()) return std::nullopt;
    if (body.remaining_bytes().front() == std::byte{0}) {
        static_cast<void>(body.skip(1));  // "none"; the byte is there, so this cannot fail
    } else {
        msg.observed = read_address(body);
        if (!msg.observed) return std::nullopt;
    }

    // Optional trailing extension. A sender that predates it leaves the field at
    // 0, which reads as "did not say" rather than "supports nothing".
    if (const auto transports = body.read_be<uint8_t>()) msg.transports = *transports;

    // Any further trailing bytes (a future extension) are tolerated and ignored.
    return msg;
}

} // namespace librats
