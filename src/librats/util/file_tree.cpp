#include "librats/util/file_tree.h"

#include "librats/core/log.h"

#include <degitx/sys/file.hpp>
#include <degitx/sys/paths.hpp>

#include <algorithm>
#include <cstddef>
#include <utility>

namespace librats {
namespace {

using degitx::sys::DirectoryEntry;
using degitx::sys::FileInfo;
using degitx::sys::FileType;

// A directory still to be listed.
struct Pending {
    std::string relative_path;
    std::string path;
};

} // namespace

Result<std::vector<TreeFile>> list_files(const std::string& directory) {
    std::vector<TreeFile> files;
    // A stack of its own rather than recursion: the depth is whatever is on the disk.
    std::vector<Pending> pending{{.relative_path = "", .path = directory}};
    while (!pending.empty()) {
        const Pending current = std::move(pending.back());
        pending.pop_back();
        DEGITX_TRY_ASSIGN(const std::vector<DirectoryEntry> entries,
                          degitx::sys::list_directory(current.path));
        const std::size_t first_directory = pending.size();
        for (const DirectoryEntry& entry : entries) {
            std::string relative = degitx::sys::join_path(current.relative_path, entry.name);
            std::string path = degitx::sys::join_path(current.path, entry.name);
            if (entry.type == FileType::directory) {
                pending.push_back({.relative_path = std::move(relative), .path = std::move(path)});
                continue;
            }
            const Result<FileInfo> info = degitx::sys::file_info(path);
            if (!info && (entry.type != FileType::symlink || info != Errc::not_found)) {
                return info.error();
            }
            if (!info || info->type != FileType::file) {
                DEGITX_LOG_WARN(kLogFiles, "leaving out '{}': {}", path,
                                !info ? "a link to nothing"
                                : info->type == FileType::directory
                                    ? "a link to a directory"
                                    : "neither a file nor a directory");
                continue;
            }
            files.push_back({.relative_path = std::move(relative),
                             .path = std::move(path),
                             .size = info->size});
        }
        // Taken from the back: the first by name goes last.
        std::reverse(pending.begin() + static_cast<std::ptrdiff_t>(first_directory), pending.end());
    }
    return files;
}

} // namespace librats
