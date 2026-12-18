#pragma once

// Bencoded info dictionaries for the BitTorrent tests to build torrents from.

#include "librats/core/bytes.h"

#include <degitx/bencode/bencode.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace librats::test {

// A single-file info dictionary: `pieces` is the concatenated SHA-1 of every piece.
inline Bytes single_file_info(const std::string& name, std::int64_t length,
                              std::uint32_t piece_length, const std::string& pieces) {
    Bytes out;
    degitx::bencode::Writer w(out);
    w.begin_dict();
    w.key("length");
    w.value(length);
    w.key("name");
    w.value(name);
    w.key("piece length");
    w.value(piece_length);
    w.key("pieces");
    w.value(pieces);
    w.end_dict();
    return out;
}

// One file of a multi-file torrent: its path under the torrent's directory, one element per
// component, and its length.
struct InfoFile {
    std::vector<std::string> path;
    std::int64_t length = 0;
};

// A multi-file info dictionary.
inline Bytes multi_file_info(const std::string& name, const std::vector<InfoFile>& files,
                             std::uint32_t piece_length, const std::string& pieces) {
    Bytes out;
    degitx::bencode::Writer w(out);
    w.begin_dict();
    w.key("files");
    w.begin_list();
    for (const InfoFile& file : files) {
        w.begin_dict();
        w.key("length");
        w.value(file.length);
        w.key("path");
        w.begin_list();
        for (const std::string& component : file.path) {
            w.value(component);
        }
        w.end_list();
        w.end_dict();
    }
    w.end_list();
    w.key("name");
    w.value(name);
    w.key("piece length");
    w.value(piece_length);
    w.key("pieces");
    w.value(pieces);
    w.end_dict();
    return out;
}

} // namespace librats::test
