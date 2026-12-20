// The C ABI's logging: the level, the file and the callback (rats.h, "Logging"). The logger
// itself is libdegitx's and tested there; these tests cover what librats adds to it.
// Each test case runs as its own process (gtest_discover_tests), so the process-wide logger
// starts clean in every one.

#include "librats/bindings/rats.h"
#include "librats/core/log.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include "test_paths.h"

namespace {

struct Captured {
    rats_log_level_t level = RATS_LOG_DEBUG;
    std::string category;
    std::string message;
};

void capture(void* user, rats_log_level_t level, const char* category, const char* message) {
    static_cast<std::vector<Captured>*>(user)->push_back({level, category, message});
}

std::string read_file(const std::filesystem::path& path) {
    const std::ifstream file(path, std::ios::binary);
    std::ostringstream text;
    text << file.rdbuf();
    return text.str();
}

class LoggingTest : public ::testing::Test {
protected:
    void SetUp() override { rats_set_log_callback(&capture, &records_); }

    void TearDown() override {
        rats_set_log_file(nullptr);
        rats_set_log_callback(nullptr, nullptr);
        rats_set_log_level(RATS_LOG_INFO);
    }

    std::vector<Captured> records_;
};

} // namespace

TEST_F(LoggingTest, CallbackGetsLevelCategoryAndMessage) {
    DEGITX_LOG_WARN(librats::kLogNode, "listening on port {}", 9000);

    ASSERT_EQ(records_.size(), 1U);
    EXPECT_EQ(records_[0].level, RATS_LOG_WARN);
    EXPECT_EQ(records_[0].category, "rats.node");
    EXPECT_EQ(records_[0].message, "listening on port 9000");
}

TEST_F(LoggingTest, LevelFiltersEveryCategory) {
    rats_set_log_level(RATS_LOG_WARN);
    DEGITX_LOG_INFO(librats::kLogNode, "info");
    DEGITX_LOG_DEBUG(librats::kLogDhtFind, "debug");
    DEGITX_LOG_ERROR(librats::kLogUdp, "error");

    ASSERT_EQ(records_.size(), 1U);
    EXPECT_EQ(records_[0].level, RATS_LOG_ERROR);
    EXPECT_EQ(records_[0].category, "rats.udp");

    rats_set_log_level(RATS_LOG_DEBUG);
    DEGITX_LOG_DEBUG(librats::kLogDhtFind, "now shown");
    ASSERT_EQ(records_.size(), 2U);
    EXPECT_EQ(records_[1].level, RATS_LOG_DEBUG);
    EXPECT_EQ(records_[1].category, "rats.dht.find");
}

TEST_F(LoggingTest, OutOfRangeLevelIsIgnored) {
    rats_set_log_level(RATS_LOG_ERROR);
    rats_set_log_level(static_cast<rats_log_level_t>(7));
    DEGITX_LOG_WARN(librats::kLogNode, "still filtered");
    EXPECT_TRUE(records_.empty());
}

// Messages quote what peers send, so the callback never sees a raw control character.
TEST_F(LoggingTest, MessagesAreEscapedToOneLine) {
    DEGITX_LOG_WARN(librats::kLogNode, "name {}", std::string("a\nb\x1b[31m\xff"));

    ASSERT_EQ(records_.size(), 1U);
    EXPECT_EQ(records_[0].message, "name a\\nb\\x1b[31m\xEF\xBF\xBD");
}

TEST_F(LoggingTest, ClearedCallbackIsNotCalled) {
    rats_set_log_callback(nullptr, nullptr);
    DEGITX_LOG_ERROR(librats::kLogNode, "to the console");
    EXPECT_TRUE(records_.empty());
}

TEST_F(LoggingTest, ReplacedCallbackIsNotCalled) {
    std::vector<Captured> second;
    rats_set_log_callback(&capture, &second);
    DEGITX_LOG_WARN(librats::kLogNode, "second");

    EXPECT_TRUE(records_.empty());
    ASSERT_EQ(second.size(), 1U);
    rats_set_log_callback(&capture, &records_); // before `second` goes away
}

// Changing the outputs waits for the delivery in progress, which here is the caller itself.
TEST_F(LoggingTest, OutputsCannotBeChangedFromTheCallback) {
    struct State {
        std::vector<Captured> records;
        rats_error_t refused = RATS_OK;
    } state;
    const auto meddle = [](void* user, rats_log_level_t level, const char* category,
                           const char* message) {
        auto& s = *static_cast<State*>(user);
        capture(&s.records, level, category, message);
        rats_set_log_level(RATS_LOG_ERROR);
        rats_set_log_file("never_created.log");
        s.refused = rats_set_log_callback(nullptr, nullptr);
    };
    ASSERT_EQ(rats_set_log_callback(meddle, &state), RATS_OK);
    DEGITX_LOG_WARN(librats::kLogNode, "first");
    EXPECT_EQ(state.refused, RATS_ERR_DECLINED);
    DEGITX_LOG_WARN(librats::kLogNode, "second");

    EXPECT_EQ(state.records.size(), 2U);
    EXPECT_FALSE(std::filesystem::exists("never_created.log"));
    EXPECT_EQ(rats_set_log_callback(&capture, &records_), RATS_OK); // before `state` goes away
}

TEST_F(LoggingTest, FileGetsLinesAndItsDirectoryIsCreated) {
    const std::filesystem::path dir = librats_test::scratch_name("log_dir");
    std::error_code ignored;
    std::filesystem::remove_all(dir, ignored);
    const std::filesystem::path path = dir / "nested" / "rats.log";

    rats_set_log_file(path.string().c_str());
    DEGITX_LOG_WARN(librats::kLogRelay, "to the file");
    rats_set_log_file(nullptr); // closes it
    DEGITX_LOG_WARN(librats::kLogRelay, "not to the file");

    const std::string text = read_file(path);
    EXPECT_NE(text.find("WARN"), std::string::npos) << text;
    EXPECT_NE(text.find("rats.relay: to the file\n"), std::string::npos) << text;
    EXPECT_EQ(text.find("not to the file"), std::string::npos) << text;
    // The file comes in addition to the callback.
    EXPECT_EQ(records_.size(), 2U);
    std::filesystem::remove_all(dir, ignored);
}

TEST_F(LoggingTest, FileThatCannotBeOpenedIsReported) {
    const std::filesystem::path dir = librats_test::scratch_name("log_dir");
    std::filesystem::create_directories(dir);

    rats_set_log_file(dir.string().c_str()); // a directory, not a file

    ASSERT_EQ(records_.size(), 1U);
    EXPECT_EQ(records_[0].level, RATS_LOG_WARN);
    EXPECT_EQ(records_[0].category, "rats.capi");
    EXPECT_NE(records_[0].message.find("Not logging to"), std::string::npos) << records_[0].message;
    std::error_code ignored;
    std::filesystem::remove_all(dir, ignored);
}
