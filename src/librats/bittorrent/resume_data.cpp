#include "librats/bittorrent/resume_data.h"

#include <degitx/bencode/bencode.hpp>

#include <algorithm>
#include <cstring>
#include <span>
#include <string_view>

namespace librats::bittorrent {

namespace {
constexpr std::string_view kFormatTag = "librats resume";

std::string_view as_text(const std::uint8_t* data, std::size_t size) {
    return {reinterpret_cast<const char*>(data), size};
}
} // namespace

Bytes ResumeData::encode() const {
    Bytes out;
    degitx::bencode::Writer w(out);
    w.begin_dict();
    w.key("downloaded"); w.value(std::int64_t(total_downloaded));
    w.key("format");     w.value(kFormatTag);
    if (!info_dict.empty()) { w.key("info"); w.value(std::span<const std::uint8_t>(info_dict)); }
    w.key("info-hash");  w.value(std::span<const std::uint8_t>(info_hash));
    w.key("name");       w.value(name);
    w.key("num-pieces"); w.value(have.size());
    w.key("pieces");     w.value(as_text(have.data(), have.data_size()));
    w.key("save-path");  w.value(save_path);
    w.key("uploaded");   w.value(std::int64_t(total_uploaded));
    w.key("version");    w.value(1);
    w.end_dict();
    return out;
}

std::optional<ResumeData> ResumeData::decode(const Bytes& data) {
    auto doc = degitx::bencode::decode(std::span<const std::uint8_t>(data));
    if (!doc) return std::nullopt;
    const degitx::bencode::Node d = doc->root();
    if (d.find("format").get_string() != kFormatTag) return std::nullopt;

    ResumeData rd;
    if (const auto ih = d.find("info-hash").get_string(); ih && ih->size() == rd.info_hash.size())
        std::memcpy(rd.info_hash.data(), ih->data(), ih->size());
    rd.name      = std::string(d.find("name").get_string().value_or(""));
    rd.save_path = std::string(d.find("save-path").get_string().value_or(""));
    if (const auto up = d.find("uploaded").get_integer(); up && *up >= 0) rd.total_uploaded = std::uint64_t(*up);
    if (const auto dn = d.find("downloaded").get_integer(); dn && *dn >= 0) rd.total_downloaded = std::uint64_t(*dn);

    const std::int64_t num_pieces = (std::max)(d.find("num-pieces").get_integer().value_or(0), std::int64_t{0});
    if (const auto bytes = d.find("pieces").get_string()) {
        // `num-pieces` is attacker-controlled and drives Bitfield::assign's
        // allocation independently of the `pieces` string length. A tiny file
        // claiming billions of pieces would allocate gigabytes (C4). A valid
        // record always has exactly ceil(num_pieces/8) bytes of bitfield, so
        // reject anything that doesn't match rather than trusting the count.
        if (std::uint64_t((num_pieces + 7) / 8) != bytes->size()) return std::nullopt;
        rd.have.assign(reinterpret_cast<const std::uint8_t*>(bytes->data()),
                       bytes->size(), std::size_t(num_pieces));
    }

    if (const auto info = d.find("info").get_string()) rd.info_dict.assign(info->begin(), info->end());

    return rd;
}

} // namespace librats::bittorrent
