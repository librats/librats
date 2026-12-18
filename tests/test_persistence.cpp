#include <gtest/gtest.h>

#include "librats/node/node.h"
#include "test_files.h"
#include "test_status.h"

#include <degitx/sys/paths.hpp>

#include <filesystem>
#include <string>

using namespace librats;

namespace {

NodeConfig persistent_config(const std::string& dir) {
    NodeConfig c;
    c.enable_listen = false;     // identity only; no networking needed
    c.data_dir = dir;
    return c;
}

std::string id_of(Node& n) { return n.local_id().to_hex(); }

} // namespace

// A node with a data_dir keeps the same self-certifying PeerId across restarts.
TEST(PersistenceTest, IdentityStableAcrossRestart) {
    const std::string dir = "rats_test_identity";
    test::remove(dir);  // start clean

    std::string first, second;
    { Node n(persistent_config(dir)); first = id_of(n); }   // generates + saves
    { Node n(persistent_config(dir)); second = id_of(n); }  // loads the same key

    EXPECT_EQ(first, second);
    EXPECT_EQ(first.size(), 64u);
    EXPECT_TRUE(test::exists(degitx::sys::join_path(dir, "identity.key")));

    test::remove(dir);
}

// A key that is there but cannot be read is not replaced: that would change who the node
// is for good, because of a trouble that may pass.
TEST(PersistenceTest, KeepsAKeyItCannotRead) {
    const std::string dir = "rats_test_identity_unreadable";
    test::remove(dir);
    const std::string key = degitx::sys::join_path(dir, "identity.key");
    ASSERT_OK(degitx::sys::create_directories(key));  // a directory: opening or reading it fails

    Node a(persistent_config(dir));
    Node b(persistent_config(dir));
    EXPECT_NE(a.local_id(), b.local_id()) << "both temporary";
    EXPECT_EQ(degitx::sys::file_info(key)->type, degitx::sys::FileType::directory);

    test::remove(dir);
}

#ifndef _WIN32
// The private key is nobody else's to read.
TEST(PersistenceTest, TheKeyIsForItsOwnerAlone) {
    using std::filesystem::perms;
    const std::string dir = "rats_test_identity_private";
    test::remove(dir);
    Node node(persistent_config(dir));
    EXPECT_EQ(std::filesystem::status(test::fs_path(dir + "/identity.key")).permissions(),
              perms::owner_read | perms::owner_write);
    test::remove(dir);
}
#endif

// Without a data_dir each node gets a fresh random identity.
TEST(PersistenceTest, EphemeralIdentitiesDiffer) {
    NodeConfig c; c.enable_listen = false;  // data_dir empty
    Node a(c);
    Node b(c);
    EXPECT_NE(a.local_id(), b.local_id());
}

// A corrupt key file is ignored and a fresh identity is generated + saved.
TEST(PersistenceTest, RegeneratesOnCorruptKey) {
    const std::string dir = "rats_test_identity_corrupt";
    test::remove(dir);
    ASSERT_OK(degitx::sys::create_directories(dir));
    const std::string key = degitx::sys::join_path(dir, "identity.key");
    ASSERT_OK(degitx::sys::write_file(key, "not a key"));

    std::string regenerated;
    { Node n(persistent_config(dir)); regenerated = id_of(n); }
    { Node n(persistent_config(dir)); EXPECT_EQ(regenerated, id_of(n)); }  // now stable

    test::remove(dir);
}
