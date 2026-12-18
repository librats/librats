#include "librats/wire/address_codec.h"

#include <degitx/core/assert.hpp>

#include <array>
#include <cstdint>
#include <cstring>

namespace librats {

void append_address(Bytes& out, const Address& address) {
    const auto ip = address.ip.bytes();
    out.push_back(static_cast<std::uint8_t>(ip.size()));
    degitx::append_bytes(out, ip);
    degitx::append_be<std::uint16_t>(out, address.port);
}

std::optional<Address> read_address(degitx::ByteReader& in) {
    const auto length = in.read_be<std::uint8_t>();
    if (!length || (*length != 4 && *length != 16)) {
        return std::nullopt;
    }
    const auto bytes = in.read_bytes(*length);
    const auto port = in.read_be<std::uint16_t>();
    if (!bytes || !port) {
        return std::nullopt;
    }
    const auto ip = IpAddress::from_bytes(*bytes);
    if (!ip) {
        return std::nullopt;
    }
    return Address{.ip = *ip, .port = *port};
}

void append_compact_address(std::string& out, const Address& address) {
    std::array<char, kCompactV6Size> record{};
    const auto ip = address.ip.bytes();
    std::memcpy(record.data(), ip.data(), ip.size());
    degitx::write_be<std::uint16_t>(record.data() + ip.size(), address.port);
    out.append(record.data(), ip.size() + sizeof(address.port));
}

Address read_compact_address(std::string_view record) noexcept {
    DEGITX_ASSERT(record.size() == kCompactV4Size || record.size() == kCompactV6Size);
    const std::size_t address_size = record.size() - sizeof(std::uint16_t);
    const auto port = degitx::read_be<std::uint16_t>(record.data() + address_size);
    if (address_size == 4) {
        return {.ip = IpAddress::v4(degitx::read_be<std::uint32_t>(record.data())), .port = port};
    }
    std::array<std::uint8_t, 16> ip{};
    std::memcpy(ip.data(), record.data(), ip.size());
    return {.ip = IpAddress::v6(ip), .port = port};
}

std::vector<Address> read_compact_v4_addresses(std::string_view compact) {
    std::vector<Address> addresses;
    addresses.reserve(compact.size() / kCompactV4Size);
    for (; compact.size() >= kCompactV4Size; compact.remove_prefix(kCompactV4Size)) {
        addresses.push_back(read_compact_address(compact.substr(0, kCompactV4Size)));
    }
    return addresses;
}

} // namespace librats
