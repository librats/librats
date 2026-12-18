#pragma once

// Addresses on the wire, in two forms. The zone of a link-local address means nothing on another
// host and is in neither.
//
// librats' own messages (identify, hole punching, peer exchange, rendezvous) say how long the
// IP is, 7 bytes for IPv4 and 19 for IPv6:
//
//   [length:u8][ip: 4 or 16 bytes][port:u16, big-endian]
//
// The compact form of BitTorrent and its DHT (BEPs 5, 11, 15, 23, 32) leaves the length to the
// context, 6 bytes for IPv4 and 18 for IPv6:
//
//   [ip: 4 or 16 bytes][port:u16, big-endian]

#include "librats/core/address.h"
#include "librats/core/bytes.h"

#include <degitx/core/byte_io.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace librats {

inline constexpr std::size_t kMaxAddressSize = 1 + 16 + 2;

void append_address(Bytes& out, const Address& address);

// Reads one address. nullopt: the input is malformed, and how much of it was consumed is
// unspecified. The address is the sender's word and may lead nowhere: see is_dialable().
[[nodiscard]] std::optional<Address> read_address(degitx::ByteReader& in);

inline constexpr std::size_t kCompactV4Size = 4 + 2;
inline constexpr std::size_t kCompactV6Size = 16 + 2;

void append_compact_address(std::string& out, const Address& address);

// The address of one compact record: IPv4 if it is kCompactV4Size bytes long, IPv6 if
// kCompactV6Size. The caller has checked that it is one of the two.
[[nodiscard]] Address read_compact_address(std::string_view record) noexcept;

// A list of compact IPv4 addresses: every whole record, a partial one at the end ignored.
[[nodiscard]] std::vector<Address> read_compact_v4_addresses(std::string_view compact);

} // namespace librats
