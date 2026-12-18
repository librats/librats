// The files under a directory (util/file_tree.h).

#include "librats/util/file_tree.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

#include "test_files.h"
#include "test_paths.h"
#include "test_status.h"

namespace {

using namespace librats;

class FileTree : public ::testing::Test {
protected:
    void SetUp() override {
        test::remove(root_);
        ASSERT_OK(degitx::sys::create_directories(root_));
    }
    void TearDown() override { test::remove(root_); }

    void add(const std::string& relative, std::size_t size) const {
        const std::filesystem::path path = test::fs_path(root_ + "/" + relative);
        std::filesystem::create_directories(path.parent_path());
        ASSERT_OK(test::write_file(root_ + "/" + relative, Bytes(size, 7)));
    }

    // The relative paths with their sizes, in the order given.
    std::vector<std::string> list() const {
        std::vector<std::string> out;
        const auto files = list_files(root_);
        EXPECT_OK(files);
        for (const TreeFile& file : files.value_or(std::vector<TreeFile>())) {
            EXPECT_EQ(test::read_file(file.path).size(), file.size) << file.path;
            out.push_back(file.relative_path + ":" + std::to_string(file.size));
        }
        return out;
    }

    const std::string root_ = librats_test::scratch_name("file_tree");
};

TEST_F(FileTree, ListsFilesInTheOrderOfTheirNames) {
    EXPECT_EQ(list(), std::vector<std::string>());
    add("b/2.txt", 2);
    add("b/a/deep.txt", 3);
    add("z.txt", 1);
    add("a/1.txt", 0);
    add("\xD1\x84\xD0\xB8\xD0\xBB\xD1\x8C\xD0\xBC/\xD1\x84.mkv", 5); // Cyrillic names
    ASSERT_OK(degitx::sys::create_directories(root_ + "/empty"));
    EXPECT_EQ(list(), (std::vector<std::string>{
                          "z.txt:1", "a/1.txt:0", "b/2.txt:2", "b/a/deep.txt:3",
                          "\xD1\x84\xD0\xB8\xD0\xBB\xD1\x8C\xD0\xBC/\xD1\x84.mkv:5"}));
}

TEST_F(FileTree, AFileIsNotADirectory) {
    add("file", 1);
    EXPECT_FALSE(list_files(root_ + "/file"));
    EXPECT_EQ(list_files(root_ + "/missing"), Errc::not_found);
}

// A link back to a directory above used to be walked again and again.
TEST_F(FileTree, LinksToDirectoriesAreNotFollowed) {
    add("sub/file", 4);
    const std::filesystem::path root = test::fs_path(root_);
    std::error_code error;
    std::filesystem::create_directory_symlink("..", root / "sub" / "loop", error);
    if (!error) {
        std::filesystem::create_symlink("file", root / "sub" / "link", error);
    }
    if (!error) {
        std::filesystem::create_symlink("nowhere", root / "sub" / "dangling", error);
    }
    if (error) {
        GTEST_SKIP() << "cannot create symbolic links here: " << error.message();
    }
    EXPECT_EQ(list(), (std::vector<std::string>{"sub/file:4", "sub/link:4"}));
}

} // namespace
