#include "librats/bittorrent/torrent_creator.h"

#include "librats/bittorrent/file_storage.h"
#include "librats/core/log.h"
#include "librats/crypto/digest.h"

#include <degitx/bencode/bencode.hpp>
#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <ctime>
#include <limits>
#include <span>
#include <string_view>
#include <utility>

namespace librats::bittorrent {

using degitx::sys::File;
using degitx::sys::FileType;
using degitx::sys::TreeFile;

std::optional<TorrentInfo> TorrentCreator::create_from_path(const std::string& path, std::string* error,
                                                            const PieceHashProgress& on_progress) {
    auto fail = [&](std::string m) -> std::optional<TorrentInfo> { if (error) *error = std::move(m); return std::nullopt; };

    const std::string root_name = name_.empty() ? std::string(degitx::sys::file_name(path)) : name_;
    if (root_name.empty()) return fail("empty torrent name");

    // Gather the source files and lay them out (the layout also drives reading).
    const auto info = degitx::sys::file_info(path);
    if (!info) return fail(info.error().message());
    std::vector<TreeFile> sources;
    const bool single_file = info->type == FileType::file;
    if (single_file) {
        sources.push_back(TreeFile{root_name, path, info->size});
    } else if (info->type == FileType::directory) {
        auto tree = degitx::sys::list_files(path);
        if (!tree) return fail(tree.error().message());
        for (const std::string& skipped : tree->skipped)
            DEGITX_LOG_WARN(kLogBtMeta, "leaving '{}' out of the torrent: neither a file nor a link to one", skipped);
        sources = std::move(tree->files);
    } else {
        return fail("path is neither a file nor a directory");
    }
    if (sources.empty()) return fail("no files to add");

    FileStorage layout;
    layout.set_piece_length(piece_length_);
    layout.set_name(root_name);
    for (const auto& s : sources) {
        const std::string rel = single_file ? root_name : root_name + '/' + s.relative_path;
        if (!std::in_range<std::int64_t>(s.size) || !layout.add_file(rel, std::int64_t(s.size)))
            return fail("file size overflow");
    }

    // Hash every piece by reading the bytes it spans across the source files.
    const std::uint32_t total_pieces = layout.num_pieces();
    std::string pieces;
    pieces.reserve(std::size_t(total_pieces) * 20);
    File        file;  // the source being read, open across the pieces it spans
    std::size_t open_index = std::numeric_limits<std::size_t>::max();
    Bytes       buf;
    for (std::uint32_t p = 0; p < total_pieces; ++p) {
        buf.resize(layout.piece_size(p));
        auto left = std::as_writable_bytes(std::span(buf));
        for (const auto& slice : layout.map_block(p, 0, layout.piece_size(p))) {
            const std::string& source = sources[slice.file_index].path;
            if (open_index != slice.file_index) {
                auto opened = File::open(source, degitx::sys::OpenMode::read);
                if (!opened) return fail(opened.error().message());
                file = *std::move(opened);
                open_index = slice.file_index;
            }
            const auto chunk = left.first(std::size_t(slice.size));
            const auto count = file.read_at(std::uint64_t(slice.offset), chunk);
            if (!count) return fail("reading '" + source + "': " + count.error().message());
            if (*count != chunk.size()) return fail("'" + source + "' became shorter while it was read");
            left = left.subspan(chunk.size());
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
        w.key("length"); w.value(std::int64_t(sources[0].size));
    } else {
        w.key("files");
        w.begin_list();
        for (const auto& s : sources) {
            w.begin_dict();
            w.key("length"); w.value(std::int64_t(s.size));
            w.key("path");
            w.begin_list();
            for (std::string_view rest = s.relative_path; !rest.empty();) {
                const std::size_t end = (std::min)(rest.find('/'), rest.size());
                w.value(rest.substr(0, end));
                rest.remove_prefix((std::min)(end + 1, rest.size()));
            }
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
