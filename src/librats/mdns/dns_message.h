#pragma once

// DNS messages (RFC 1035) as mDNS service discovery uses them: questions, and the five record
// types that describe a service. Records of any other type are skipped when reading.
//
// Names are text, labels joined by '.', without the dot of the root. DNS compares them without
// regard to case: use same_name().

#include "librats/core/address.h"
#include "librats/core/bytes.h"
#include "librats/core/result.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace librats::dns {

// The largest mDNS message: 9000 bytes with the IPv4 and UDP headers (RFC 6762, section 17).
inline constexpr std::size_t kMaxMessageSize = 9000 - 28;
inline constexpr std::size_t kMaxLabelSize = 63;

// NOLINTNEXTLINE(performance-enum-size): its width on the wire
enum class RecordType : std::uint16_t {
    A = 1,
    Ptr = 12,
    Txt = 16,
    Aaaa = 28,
    Srv = 33,
    Any = 255, // in a question only
};

struct Question {
    std::string name;
    RecordType type = RecordType::Ptr;

    friend bool operator==(const Question&, const Question&) = default;
};

// A and AAAA: an IPv4 and an IPv6 address, without the zone a link-local one needs: that is the
// reader's to know. PTR: the name of one instance of a service. SRV: where that instance
// runs. TXT: what it says about itself, key to value.
struct Ptr {
    std::string instance;

    friend bool operator==(const Ptr&, const Ptr&) = default;
};
struct Srv {
    std::string host;
    std::uint16_t port = 0;

    friend bool operator==(const Srv&, const Srv&) = default;
};
using Txt = std::map<std::string, std::string>;

struct Record {
    std::string name;
    std::variant<IpAddress, Ptr, Srv, Txt> data;
    std::uint32_t ttl = 120; // seconds; 0 takes the record back

    friend bool operator==(const Record&, const Record&) = default;
};

struct Message {
    bool response = false;
    std::vector<Question> questions;
    std::vector<Record> answers;
    std::vector<Record> additionals;

    friend bool operator==(const Message&, const Message&) = default;
};

// Errc::invalid_argument for what DNS cannot carry: a label over 63 bytes or an empty one, a name
// over 255, a TXT entry over 255 or without a key, a message over kMaxMessageSize.
[[nodiscard]] Result<Bytes> encode(const Message& message);

// Reads a message anybody may have sent. Errc::parse_error unless all of it can be read.
[[nodiscard]] Result<Message> decode(ByteView packet);

// Whether two names are the same one: ASCII case and a final dot do not count.
[[nodiscard]] bool same_name(std::string_view a, std::string_view b) noexcept;

} // namespace librats::dns
