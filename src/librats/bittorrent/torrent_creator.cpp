#include "librats/bittorrent/torrent_creator.h"

#include "librats/bittorrent/file_storage.h"
#include "librats/crypto/digest.h"
#include "librats/util/fs.h"

#include <degitx/bencode/bencode.hpp>

#include <ctime>

namespace librats::bittorrent {

namespace {

struct SourceFile {
    std::vector<std::string> components;  ///< path relative to the torrent root
    std::int64_t             size = 0;
    std::string              disk_path;   ///< where to read the bytes from
};

/// Recursively collect the regular files under @p dir, accumulating the path
/// components relative to the torrent root.
void scan_directory(const std::string& dir, std::vector<std::string> prefix,
                    std::vector<SourceFile>& out) {
    std::vector<DirectoryEntry> entries;
    if (!list_directory(dir.c_str(), entries)) return;
    for (const auto& e : entries) {
        if (e.name == "." || e.name == "..") continue;
        std::vector<std::string> comps = prefix;
        comps.push_back(e.name);
        const std::string child = combine_paths(dir, e.name);
        if (e.is_directory) scan_directory(child, std::move(comps), out);
        else out.push_back(SourceFile{std::move(comps), std::int64_t(get_file_size(child.c_str())), child});
    }
}

} // namespace

std::optional<TorrentInfo> TorrentCreator::create_from_path(const std::string& path, std::string* error,
                                                            const PieceHashProgress& on_progress) {
    auto fail = [&](const char* m) -> std::optional<TorrentInfo> { if (error) *error = m; return std::nullopt; };

    const std::string root_name = name_.empty() ? get_filename_from_path(path) : name_;
    if (root_name.empty()) return fail("empty torrent name");

    // Gather the source files and lay them out (the layout also drives reading).
    std::vector<SourceFile> sources;
    bool single_file = false;
    if (is_directory(path.c_str())) {
        scan_directory(path, {}, sources);
    } else if (is_file(path.c_str())) {
        single_file = true;
        sources.push_back(SourceFile{{root_name}, std::int64_t(get_file_size(path.c_str())), path});
    } else {
        return fail("path is neither a file nor a directory");
    }
    if (sources.empty()) return fail("no files to add");

    FileStorage layout;
    layout.set_piece_length(piece_length_);
    layout.set_name(root_name);
    std::vector<std::string> disk_paths;
    for (const auto& s : sources) {
        std::string rel = root_name;
        if (!single_file)
            for (const auto& c : s.components) { rel += '/'; rel += c; }
        if (!layout.add_file(rel, s.size)) return fail("file size overflow");
        disk_paths.push_back(s.disk_path);
    }

    // Hash every piece by reading the bytes it spans across the source files.
    const std::uint32_t total_pieces = layout.num_pieces();
    std::string pieces;
    pieces.reserve(std::size_t(total_pieces) * 20);
    for (std::uint32_t p = 0; p < total_pieces; ++p) {
        Bytes buf;
        buf.reserve(layout.piece_size(p));
        for (const auto& slice : layout.map_block(p, 0, layout.piece_size(p))) {
            Bytes chunk(std::size_t(slice.size));
            if (!read_file_chunk(disk_paths[slice.file_index], std::uint64_t(slice.offset),
                                 chunk.data(), chunk.size()))
                return fail("failed to read source file");
            buf.insert(buf.end(), chunk.begin(), chunk.end());
        }
        const Sha1Digest h = sha1(buf);
        pieces.append(reinterpret_cast<const char*>(h.data()), 20);
        if (on_progress) on_progress(p + 1, total_pieces);
    }

    // The .torrent: the optional top-level fields and the info dictionary, keys in
    // ascending order (canonical bencode).
    torrent_bytes_.clear();
    degitx::bencode::Writer w(torrent_bytes_);
    w.begin_dict();
    if (!trackers_.empty()) {
        w.key("announce"); w.value(trackers_.front());
        w.key("announce-list");
        w.begin_list();
        w.begin_list();
        for (const auto& t : trackers_) w.value(t);
        w.end_list();
        w.end_list();
    }
    if (!comment_.empty())    { w.key("comment");    w.value(comment_); }
    if (!created_by_.empty()) { w.key("created by"); w.value(created_by_); }
    w.key("creation date"); w.value(std::int64_t(std::time(nullptr)));
    w.key("info");
    w.begin_dict();
    if (single_file) {
        w.key("length"); w.value(sources[0].size);
    } else {
        w.key("files");
        w.begin_list();
        for (const auto& s : sources) {
            w.begin_dict();
            w.key("length"); w.value(s.size);
            w.key("path");
            w.begin_list();
            for (const auto& c : s.components) w.value(c);
            w.end_list();
            w.end_dict();
        }
        w.end_list();
    }
    w.key("name");         w.value(root_name);
    w.key("piece length"); w.value(piece_length_);
    w.key("pieces");       w.value(pieces);
    if (private_) { w.key("private"); w.value(1); }
    w.end_dict();
    w.end_dict();

    return TorrentInfo::from_bytes(torrent_bytes_);
}

} // namespace librats::bittorrent
