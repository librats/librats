#include "librats/mdns/dns_message.h"

#include <degitx/core/byte_io.hpp>

#include <algorithm>
#include <format>
#include <optional>
#include <utility>

namespace librats::dns {

namespace {

using degitx::ByteReader;

constexpr std::uint16_t kResponse = 0x8000;
constexpr std::uint16_t kAuthoritative = 0x0400;

constexpr std::uint16_t kClassInternet = 1;
// On a record only its owner sends: forget what was cached for this name and type.
constexpr std::uint16_t kCacheFlush = 0x8000;

constexpr std::size_t kMaxNameText = 253; // 255 bytes with the first length and the root
constexpr std::size_t kMaxTxtEntry = 255;

// The two top bits of a length byte mark a pointer to a name earlier in the message.
constexpr unsigned kPointerMark = 0xC0;
// More than any name can need (it has at most 127 labels), so a chain that goes round ends.
constexpr int kMaxPointers = 127;

std::string_view without_root(std::string_view name) noexcept {
    if (name.ends_with('.')) {
        name.remove_suffix(1);
    }
    return name;
}

constexpr char to_lower(char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

// ---- encoding ----

Error cannot_encode(std::string_view what) {
    return Error{Errc::invalid_argument, std::format("DNS message: {}", what)};
}

Status append_name(Bytes& out, std::string_view name) {
    name = without_root(name);
    if (name.size() > kMaxNameText) {
        return cannot_encode("a name is longer than 255 bytes");
    }
    while (!name.empty()) {
        const std::string_view label = name.substr(0, name.find('.'));
        if (label.empty() || label.size() > kMaxLabelSize) {
            return cannot_encode(std::format("'{}' is not 1 to 63 bytes long", label));
        }
        out.push_back(static_cast<std::uint8_t>(label.size()));
        out.insert(out.end(), label.begin(), label.end());
        name.remove_prefix((std::min)(label.size() + 1, name.size()));
    }
    out.push_back(0);
    return {};
}

Status append_data(Bytes& out, const IpAddress& address) {
    if (!address.is_v4()) {
        return cannot_encode("an A record holds an IPv4 address");
    }
    degitx::append_bytes(out, address.bytes());
    return {};
}

Status append_data(Bytes& out, const Ptr& ptr) {
    return append_name(out, ptr.instance);
}

Status append_data(Bytes& out, const Srv& srv) {
    degitx::append_be(out, std::uint16_t{0}); // priority
    degitx::append_be(out, std::uint16_t{0}); // weight
    degitx::append_be<std::uint16_t>(out, srv.port);
    return append_name(out, srv.host);
}

Status append_data(Bytes& out, const Txt& txt) {
    if (txt.empty()) {
        out.push_back(0); // a TXT record has at least one string
        return {};
    }
    for (const auto& [key, value] : txt) {
        if (key.empty() || key.find('=') != std::string::npos) {
            return cannot_encode(std::format("'{}' cannot be a TXT key", key));
        }
        const std::string entry = value.empty() ? key : std::format("{}={}", key, value);
        if (entry.size() > kMaxTxtEntry) {
            return cannot_encode(std::format("the TXT entry '{}' is over 255 bytes", key));
        }
        out.push_back(static_cast<std::uint8_t>(entry.size()));
        out.insert(out.end(), entry.begin(), entry.end());
    }
    return {};
}

constexpr RecordType type_of(const IpAddress& /*data*/) {
    return RecordType::A;
}
constexpr RecordType type_of(const Ptr& /*data*/) {
    return RecordType::Ptr;
}
constexpr RecordType type_of(const Srv& /*data*/) {
    return RecordType::Srv;
}
constexpr RecordType type_of(const Txt& /*data*/) {
    return RecordType::Txt;
}

Status append_record(Bytes& out, const Record& record) {
    DEGITX_TRY(append_name(out, record.name));
    const RecordType type = std::visit([](const auto& data) { return type_of(data); }, record.data);
    degitx::append_be(out, static_cast<std::uint16_t>(type));
    // Every instance of a service has a PTR of the same name, so none of them may have the
    // others' forgotten.
    const bool shared = type == RecordType::Ptr;
    degitx::append_be<std::uint16_t>(out, shared ? kClassInternet : kClassInternet | kCacheFlush);
    degitx::append_be<std::uint32_t>(out, record.ttl);

    const std::size_t length_at = out.size();
    degitx::append_be(out, std::uint16_t{0});
    const std::size_t data_at = out.size();
    DEGITX_TRY(
        std::visit([&out](const auto& data) { return append_data(out, data); }, record.data));
    if (out.size() > kMaxMessageSize) {
        return cannot_encode("it is too large");
    }
    degitx::write_be(out.data() + length_at, static_cast<std::uint16_t>(out.size() - data_at));
    return {};
}

// ---- decoding ----

Error malformed(std::string_view what) {
    return Error{Errc::parse_error, std::format("DNS message: malformed {}", what)};
}

std::optional<std::string> read_name(ByteReader& in, ByteView packet) {
    std::string name;
    ByteReader target; // where the last pointer led
    ByteReader* from = &in;
    int pointers = 0;
    while (true) {
        const auto length = from->read_be<std::uint8_t>();
        if (!length) {
            return std::nullopt;
        }
        if (*length == 0) {
            return name;
        }
        if (*length >= kPointerMark) {
            const auto low = from->read_be<std::uint8_t>();
            if (!low || ++pointers > kMaxPointers) {
                return std::nullopt;
            }
            target = ByteReader(packet.as_bytes());
            if (!target.skip(((*length - kPointerMark) << 8U) | *low)) {
                return std::nullopt;
            }
            from = &target;
            continue;
        }
        if (*length > kMaxLabelSize) {
            return std::nullopt;
        }
        const auto label = from->read_string(*length);
        if (!label) {
            return std::nullopt;
        }
        if (!name.empty()) {
            name += '.';
        }
        name += *label;
        if (name.size() > kMaxNameText) {
            return std::nullopt;
        }
    }
}

std::optional<Txt> read_txt(ByteReader& in) {
    Txt txt;
    while (!in.empty()) {
        const auto length = in.read_be<std::uint8_t>();
        const auto entry = in.read_string(length.value_or(0));
        if (!entry) {
            return std::nullopt;
        }
        // RFC 6763, section 6.4: an entry without a key means nothing, the first of a key counts.
        const std::size_t equals = entry->find('=');
        const std::string_view key = entry->substr(0, equals);
        if (!key.empty()) {
            txt.try_emplace(std::string(key),
                            equals == std::string_view::npos ? "" : entry->substr(equals + 1));
        }
    }
    return txt;
}

// Reads one record and appends it to `out`, unless its type is not one of ours.
bool read_record(ByteReader& in, ByteView packet, std::vector<Record>& out) {
    auto name = read_name(in, packet);
    const auto type = in.read_be<std::uint16_t>();
    const bool has_class = in.skip(sizeof(std::uint16_t));
    const auto ttl = in.read_be<std::uint32_t>();
    const auto length = in.read_be<std::uint16_t>();
    if (!name || !type || !has_class || !ttl || !length) {
        return false;
    }
    const auto bytes = in.read_bytes(*length);
    if (!bytes) {
        return false;
    }

    Record record{.name = std::move(*name), .data = {}, .ttl = *ttl};
    ByteReader data(*bytes);
    switch (static_cast<RecordType>(*type)) {
    case RecordType::A: {
        const auto address = IpAddress::from_bytes(*bytes);
        if (!address || !address->is_v4()) {
            return false;
        }
        record.data = *address;
        break;
    }
    case RecordType::Ptr: {
        auto instance = read_name(data, packet);
        if (!instance) {
            return false;
        }
        record.data = Ptr{std::move(*instance)};
        break;
    }
    case RecordType::Srv: {
        const bool has_order = data.skip(2 * sizeof(std::uint16_t)); // priority, weight
        const auto port = data.read_be<std::uint16_t>();
        auto host = read_name(data, packet);
        if (!has_order || !port || !host) {
            return false;
        }
        record.data = Srv{.host = std::move(*host), .port = *port};
        break;
    }
    case RecordType::Txt: {
        auto txt = read_txt(data);
        if (!txt) {
            return false;
        }
        record.data = std::move(*txt);
        break;
    }
    default:
        return true;
    }
    out.push_back(std::move(record));
    return true;
}

} // namespace

Result<Bytes> encode(const Message& message) {
    Bytes out;
    degitx::append_be(out, std::uint16_t{0}); // the id, which mDNS does not use
    degitx::append_be<std::uint16_t>(out, message.response ? kResponse | kAuthoritative : 0);
    degitx::append_be(out, static_cast<std::uint16_t>(message.questions.size()));
    degitx::append_be(out, static_cast<std::uint16_t>(message.answers.size()));
    degitx::append_be(out, std::uint16_t{0}); // authorities
    degitx::append_be(out, static_cast<std::uint16_t>(message.additionals.size()));

    for (const Question& question : message.questions) {
        DEGITX_TRY(append_name(out, question.name));
        degitx::append_be(out, static_cast<std::uint16_t>(question.type));
        degitx::append_be<std::uint16_t>(out, kClassInternet);
        if (out.size() > kMaxMessageSize) {
            return cannot_encode("it is too large");
        }
    }
    for (const auto* section : {&message.answers, &message.additionals}) {
        for (const Record& record : *section) {
            DEGITX_TRY(append_record(out, record));
        }
    }
    return out;
}

Result<Message> decode(ByteView packet) {
    ByteReader in(packet.as_bytes());
    const bool has_id = in.skip(sizeof(std::uint16_t));
    const auto flags = in.read_be<std::uint16_t>();
    const auto question_count = in.read_be<std::uint16_t>();
    const auto answer_count = in.read_be<std::uint16_t>();
    const auto authority_count = in.read_be<std::uint16_t>();
    const auto additional_count = in.read_be<std::uint16_t>();
    if (!has_id || !flags || !question_count || !answer_count || !authority_count ||
        !additional_count) {
        return malformed("header");
    }

    // The counts are the sender's word: nothing is allocated by them, only by what is read.
    Message message;
    message.response = (*flags & kResponse) != 0;
    for (unsigned i = 0; i < *question_count; ++i) {
        auto name = read_name(in, packet);
        const auto type = in.read_be<std::uint16_t>();
        if (!name || !type || !in.skip(sizeof(std::uint16_t))) {
            return malformed("question");
        }
        message.questions.push_back(
            {.name = std::move(*name), .type = static_cast<RecordType>(*type)});
    }
    // Authorities are what a host asks to own, not what it has: read over, not kept.
    std::vector<Record> authorities;
    for (const auto& [count, section] :
         {std::pair{*answer_count, &message.answers}, std::pair{*authority_count, &authorities},
          std::pair{*additional_count, &message.additionals}}) {
        for (unsigned i = 0; i < count; ++i) {
            if (!read_record(in, packet, *section)) {
                return malformed("record");
            }
        }
    }
    return message;
}

bool same_name(std::string_view a, std::string_view b) noexcept {
    return std::ranges::equal(without_root(a), without_root(b), {}, to_lower, to_lower);
}

} // namespace librats::dns
