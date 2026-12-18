#include <gtest/gtest.h>

#include "librats/bittorrent/torrent_info.h"
#include "bt_test_torrent.h"
#include "librats/crypto/digest.h"

#include <string>
#include <string_view>

using namespace librats::bittorrent;

namespace {

// Wrap an exactly-encoded info dict into a .torrent byte stream. We embed the
// provided info bytes verbatim (rather than re-encoding through a parent map),
// so SHA1(info_bytes) is, by construction, the info-hash the parser must report.
librats::Bytes make_torrent(const librats::Bytes& info_bytes, const std::string& announce) {
    librats::Bytes out;
    auto put = [&](const std::string& s) { out.insert(out.end(), s.begin(), s.end()); };
    put("d");
    put("8:announce");
    put(std::to_string(announce.size()) + ":" + announce);
    put("4:info");
    out.insert(out.end(), info_bytes.begin(), info_bytes.end());
    put("e");
    return out;
}

librats::Bytes single_file_info(const std::string& name, std::int64_t length,
                                std::uint32_t piece_length, std::uint32_t num_pieces) {
    return librats::test::single_file_info(name, length, piece_length,
                                           std::string(std::size_t(num_pieces) * 20, '\0'));
}

librats::Bytes bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

} // namespace

TEST(BtTorrentInfo, Sha1RawMatchesKnown) {
    // Cross-check the raw-digest SHA-1 used for info-hashes against a known vector.
    auto d = librats::sha1(std::span{reinterpret_cast<const std::uint8_t*>("abc"), 3});
    EXPECT_EQ(to_hex(d), "a9993e364706816aba3e25717850c26c9cd0d89d");
}

TEST(BtTorrentInfo, ParseSingleFile) {
    librats::Bytes info = single_file_info("hello.txt", 2500, 1024, 3);
    auto expected = librats::sha1(info);
    librats::Bytes torrent = make_torrent(info, "http://tracker.example/announce");

    auto ti = TorrentInfo::from_bytes(torrent);
    ASSERT_TRUE(ti.has_value());
    EXPECT_TRUE(ti->is_valid());
    EXPECT_TRUE(ti->has_metadata());
    EXPECT_EQ(ti->info_hash(), expected);
    EXPECT_EQ(ti->name(), "hello.txt");
    EXPECT_EQ(ti->total_size(), 2500);
    EXPECT_EQ(ti->num_files(), 1u);
    EXPECT_EQ(ti->num_pieces(), 3u);
    EXPECT_EQ(ti->piece_length(), 1024u);
    EXPECT_EQ(ti->announce(), "http://tracker.example/announce");
    EXPECT_EQ(ti->files().file_at(0).path, "hello.txt");
}

TEST(BtTorrentInfo, ParseMultiFile) {
    // 300 bytes => 1 piece
    librats::Bytes info_bytes = librats::test::multi_file_info(
        "mydir", {{{"a.txt"}, 100}, {{"sub", "b.txt"}, 200}}, 1024, std::string(20, '\0'));
    auto expected = librats::sha1(info_bytes);
    auto ti = TorrentInfo::from_bytes(make_torrent(info_bytes, "udp://t/announce"));

    ASSERT_TRUE(ti.has_value());
    EXPECT_EQ(ti->info_hash(), expected);
    EXPECT_EQ(ti->name(), "mydir");
    EXPECT_EQ(ti->num_files(), 2u);
    EXPECT_EQ(ti->total_size(), 300);
    EXPECT_EQ(ti->num_pieces(), 1u);
    // Paths are prefixed with the torrent (directory) name.
    EXPECT_EQ(ti->files().file_at(0).path, "mydir/a.txt");
    EXPECT_EQ(ti->files().file_at(1).path, "mydir/sub/b.txt");
}

TEST(BtTorrentInfo, PieceHashExtraction) {
    std::string pieces(40, '\0');
    pieces[0]  = 0x11;   // first byte of piece 0's hash
    pieces[20] = 0x22;   // first byte of piece 1's hash
    const librats::Bytes info = librats::test::single_file_info("f", 2048, 1024, pieces);

    auto ti = TorrentInfo::from_bytes(make_torrent(info, "http://t/a"));
    ASSERT_TRUE(ti.has_value());
    EXPECT_EQ(ti->piece_hash(0)[0], 0x11);
    EXPECT_EQ(ti->piece_hash(1)[0], 0x22);
    EXPECT_EQ(ti->piece_hash(99), (std::array<std::uint8_t, 20>{}));  // out of range => zeros
}

TEST(BtTorrentInfo, FromInfoDictVerifiesHash) {
    librats::Bytes info = single_file_info("x", 10, 16384, 1);
    auto good = librats::sha1(info);

    auto ok = TorrentInfo::from_info_dict(info, good);
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ(ok->info_hash(), good);

    InfoHash wrong = good;
    wrong[0] ^= 0xFF;
    EXPECT_FALSE(TorrentInfo::from_info_dict(info, wrong).has_value());

    // A zero "expected" means "don't check".
    EXPECT_TRUE(TorrentInfo::from_info_dict(info, InfoHash{}).has_value());
}

TEST(BtTorrentInfo, MagnetThenSetMetadata) {
    librats::Bytes info = single_file_info("movie.mkv", 5000, 2048, 3);
    auto ih = librats::sha1(info);

    auto ti = TorrentInfo::from_magnet("magnet:?xt=urn:btih:" + to_hex(ih) + "&dn=movie.mkv");
    ASSERT_TRUE(ti.has_value());
    EXPECT_TRUE(ti->is_valid());
    EXPECT_FALSE(ti->has_metadata());
    EXPECT_EQ(ti->info_hash(), ih);
    EXPECT_EQ(ti->num_files(), 0u);

    ASSERT_TRUE(ti->set_metadata(info));
    EXPECT_TRUE(ti->has_metadata());
    EXPECT_EQ(ti->num_files(), 1u);
    EXPECT_EQ(ti->total_size(), 5000);
    EXPECT_EQ(ti->info_hash(), ih);  // unchanged
}

TEST(BtTorrentInfo, SetMetadataRejectsWrongBytes) {
    librats::Bytes real  = single_file_info("a", 10, 16384, 1);
    librats::Bytes other = single_file_info("b", 99, 16384, 1);
    auto ih = librats::sha1(real);

    auto ti = TorrentInfo::from_magnet("magnet:?xt=urn:btih:" + to_hex(ih));
    ASSERT_TRUE(ti.has_value());
    EXPECT_FALSE(ti->set_metadata(other));   // hashes to a different info-hash
    EXPECT_FALSE(ti->has_metadata());
}

TEST(BtTorrentInfo, ToMagnetUri) {
    librats::Bytes info = single_file_info("name", 10, 16384, 1);
    auto ti = TorrentInfo::from_bytes(make_torrent(info, "http://tracker/announce"));
    ASSERT_TRUE(ti.has_value());
    const std::string uri = ti->to_magnet_uri();
    EXPECT_NE(uri.find("magnet:?xt=urn:btih:" + ti->info_hash_hex()), std::string::npos);
    EXPECT_NE(uri.find("tr=http://tracker/announce"), std::string::npos);
}

TEST(BtTorrentInfo, RejectsMalformed) {
    TorrentParseError err;
    EXPECT_FALSE(TorrentInfo::from_bytes(librats::Bytes{'x', 'y', 'z'}, &err).has_value());
    EXPECT_FALSE(err.message.empty());

    // Valid bencode but not a dict.
    EXPECT_FALSE(TorrentInfo::from_bytes(librats::Bytes{'i', '4', 'e'}).has_value());

    // Dict without an info key.
    librats::Bytes no_info = {'d', '1', ':', 'a', '1', ':', 'b', 'e'};
    EXPECT_FALSE(TorrentInfo::from_bytes(no_info).has_value());
}

// The info-hash is the SHA-1 of the info value exactly as the file has it: keys out of
// order and a length written with a leading zero are kept, not re-encoded.
TEST(BtTorrentInfo, NonCanonicalInfoKeepsItsBytes) {
    const librats::Bytes info =
        bytes_of("d4:name5:hello12:piece lengthi16384e6:lengthi10e6:pieces020:"
                 "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a"
                 "\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14" "e");
    auto ti = TorrentInfo::from_bytes(make_torrent(info, "http://t/a"));
    ASSERT_TRUE(ti.has_value());
    EXPECT_EQ(ti->info_dict_bytes(), info);
    EXPECT_EQ(ti->info_hash(), librats::sha1(info));
    EXPECT_EQ(ti->name(), "hello");
    EXPECT_EQ(ti->total_size(), 10);
}

// Optional fields of the wrong type or out of range are skipped, the torrent still loads.
TEST(BtTorrentInfo, IgnoresBadOptionalFields) {
    const librats::Bytes info = single_file_info("f", 10, 16384, 1);
    librats::Bytes torrent = bytes_of("d8:announcei5e7:comment3:abc4:info");
    torrent.insert(torrent.end(), info.begin(), info.end());
    const librats::Bytes tail =
        bytes_of("5:nodesll1:ai70000eel1:bi6881eel1:ci1ei2eee8:url-listli1e1:wee");
    torrent.insert(torrent.end(), tail.begin(), tail.end());

    auto ti = TorrentInfo::from_bytes(torrent);
    ASSERT_TRUE(ti.has_value());
    EXPECT_EQ(ti->announce(), "");
    EXPECT_EQ(ti->comment(), "abc");
    ASSERT_EQ(ti->dht_nodes().size(), 1u);  // port 70000 and a 3-element entry skipped
    EXPECT_EQ(ti->dht_nodes()[0].host, "b");
    EXPECT_EQ(ti->dht_nodes()[0].port, 6881);
    ASSERT_EQ(ti->web_seeds().size(), 1u);
    EXPECT_EQ(ti->web_seeds()[0], "w");
}

TEST(BtTorrentInfo, RejectsBadInfo) {
    TorrentParseError err;
    // info is not a dictionary.
    EXPECT_FALSE(TorrentInfo::from_bytes(bytes_of("d4:infoi1ee"), &err).has_value());
    // A repeated key, a truncated file, trailing bytes.
    const librats::Bytes info = single_file_info("f", 10, 16384, 1);
    librats::Bytes repeated = bytes_of("d4:info");
    repeated.insert(repeated.end(), info.begin(), info.end());
    librats::Bytes truncated = repeated;
    const librats::Bytes again = bytes_of("4:info");
    repeated.insert(repeated.end(), again.begin(), again.end());
    repeated.insert(repeated.end(), info.begin(), info.end());
    repeated.push_back('e');
    EXPECT_FALSE(TorrentInfo::from_bytes(repeated, &err).has_value());
    EXPECT_NE(err.message.find("offset"), std::string::npos) << err.message;
    EXPECT_FALSE(TorrentInfo::from_bytes(truncated).has_value());
    truncated.push_back('e');
    ASSERT_TRUE(TorrentInfo::from_bytes(truncated).has_value());
    truncated.push_back('x');
    EXPECT_FALSE(TorrentInfo::from_bytes(truncated).has_value());
    // A path component that would leave the download directory.
    const librats::Bytes escape = librats::test::multi_file_info(
        "d", {{{".."}, 10}}, 16384, std::string(20, '\0'));
    EXPECT_FALSE(TorrentInfo::from_info_dict(escape, InfoHash{}, &err).has_value());
    EXPECT_EQ(err.message, "unsafe file path");
}
