// DNS messages and what is read out of them: no sockets here, those are in test_mdns.cpp.

#include "librats/mdns/dns_message.h"
#include "librats/mdns/mdns.h"

#include <degitx/core/random.hpp>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "test_bytes.h"
#include "test_status.h"

using namespace librats;
using namespace librats::test;

namespace {

const std::string kType = "_librats._tcp.local";
const std::string kInstance = "node-a._librats._tcp.local";
constexpr IpAddress kSender = IpAddress::v4(192, 168, 1, 5);

// kType and kInstance on the wire.
Bytes type_bytes() {
    return hex("08") + ascii("_librats") + hex("04") + ascii("_tcp") + hex("05") + ascii("local") +
           hex("00");
}
Bytes instance_bytes() {
    return hex("06") + ascii("node-a") + type_bytes();
}

// A response that holds `records`, `answers` of them in the answer section.
Bytes response(std::uint16_t answers, const Bytes& records) {
    Bytes header = hex("0000 8400 0000");
    header.push_back(static_cast<std::uint8_t>(answers >> 8U));
    header.push_back(static_cast<std::uint8_t>(answers & 0xFFU));
    return header + hex("0000 0000") + records;
}

dns::Message announcement() {
    dns::Message message;
    message.response = true;
    message.answers = {
        {.name = kType, .data = dns::Ptr{kInstance}},
        {.name = kInstance, .data = dns::Srv{.host = "host.local", .port = 8080}},
        {.name = kInstance, .data = dns::Txt{{"flag", ""}, {"v", "1.0"}}},
    };
    message.additionals = {{.name = "host.local", .data = kSender}};
    return message;
}

// What an announcement looked like before the codec was rewritten, with two TXT entries. Only the
// class of the PTR differs (see AnnouncementBytes).
Bytes announcement_bytes(const Bytes& ptr_class) {
    return hex("0000 8400 0000 0003 0000 0001") +                                         //
           type_bytes() + hex("000c") + ptr_class + hex("00000078 001c") +                //
           instance_bytes() +                                                             //
           instance_bytes() + hex("0021 8001 00000078 0012 0000 0000 1f90") + hex("04") + //
           ascii("host") + hex("05") + ascii("local") + hex("00") +                       //
           instance_bytes() + hex("0010 8001 00000078 000b 04") + ascii("flag") +         //
           hex("05") + ascii("v=1.0") +                                                   //
           hex("04") + ascii("host") + hex("05") + ascii("local") +                       //
           hex("00 0001 8001 00000078 0004 c0a80105");
}

} // namespace

// ---- the bytes ----

TEST(DnsMessageTest, QueryBytes) {
    dns::Message query;
    query.questions = {{.name = kType, .type = dns::RecordType::Ptr}};
    EXPECT_EQ(dns::encode(query).value(),
              hex("0000 0000 0001 0000 0000 0000") + type_bytes() + hex("000c 0001"));
}

// A PTR is shared by every instance of the service, so it goes out without the cache-flush bit:
// with it, the caches of the network would keep one node of all.
TEST(DnsMessageTest, AnnouncementBytes) {
    EXPECT_EQ(dns::encode(announcement()).value(), announcement_bytes(hex("0001")));
}

TEST(DnsMessageTest, ReadsWhatItWritesAndWhatOlderNodesSend) {
    EXPECT_EQ(dns::decode(announcement_bytes(hex("0001"))).value(), announcement());
    EXPECT_EQ(dns::decode(announcement_bytes(hex("8001"))).value(), announcement());
}

TEST(DnsMessageTest, EmptyTxtIsOneEmptyString) {
    dns::Message message;
    message.response = true;
    message.answers = {{.name = "a", .data = dns::Txt{}}};
    EXPECT_EQ(dns::encode(message).value(),
              response(1, hex("01 61 00 0010 8001 00000078 0001 00")));
}

TEST(DnsMessageTest, AddressesOfBothFamilies) {
    const IpAddress v6 = IpAddress::parse("fe80::102").value();
    dns::Message message;
    message.response = true;
    message.answers = {{.name = "a", .data = v6}};
    const Bytes bytes = response(
        1, hex("01 61 00 001c 8001 00000078 0010 fe80 0000 0000 0000 0000 0000 0000 0102"));
    EXPECT_EQ(dns::encode(message).value(), bytes);
    EXPECT_EQ(dns::decode(bytes).value(), message);
    // An IPv4 address in a record for IPv6, and the other way round.
    EXPECT_EQ(dns::decode(response(1, hex("01 61 00 001c 0001 00000078 0004 01020304"))),
              Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("01 61 00 0001 0001 00000078 0010 fe80 0000 0000 0000") +
                                          hex("0000 0000 0000 0102"))),
              Errc::parse_error);
}

TEST(DnsMessageTest, TheRootsDotIsOptional) {
    dns::Message with;
    with.questions = {{.name = kType + "."}};
    dns::Message without;
    without.questions = {{.name = kType}};
    EXPECT_EQ(dns::encode(with).value(), dns::encode(without).value());
}

TEST(DnsMessageTest, RefusesWhatDnsCannotCarry) {
    const auto encoded = [](dns::Record record) {
        dns::Message message;
        message.answers = {std::move(record)};
        return dns::encode(message);
    };
    EXPECT_OK(encoded({.name = std::string(63, 'x'), .data = dns::Txt{}}));
    EXPECT_EQ(encoded({.name = std::string(64, 'x'), .data = dns::Txt{}}), Errc::invalid_argument);
    EXPECT_EQ(encoded({.name = "a..b", .data = dns::Txt{}}), Errc::invalid_argument);
    std::string long_name;
    for (int i = 0; i < 128; ++i) {
        long_name += "a.";
    }
    EXPECT_EQ(encoded({.name = long_name, .data = dns::Txt{}}), Errc::invalid_argument);

    EXPECT_OK(encoded({.name = "a", .data = dns::Txt{{"k", std::string(253, 'v')}}}));
    EXPECT_EQ(encoded({.name = "a", .data = dns::Txt{{"k", std::string(254, 'v')}}}),
              Errc::invalid_argument);
    EXPECT_EQ(encoded({.name = "a", .data = dns::Txt{{"", "v"}}}), Errc::invalid_argument);
    EXPECT_EQ(encoded({.name = "a", .data = dns::Txt{{"k=", "v"}}}), Errc::invalid_argument);

    dns::Txt large;
    for (int i = 0; i < 300; ++i) { // over 65535 bytes, which the record's length cannot say
        large[std::to_string(i)] = std::string(250, 'v');
    }
    EXPECT_EQ(encoded({.name = "a", .data = large}), Errc::invalid_argument);
}

// ---- reading what anybody may send ----

TEST(DnsMessageTest, FollowsPointers) {
    // The PTR names its service at 12 and its instance as "node-a" and a pointer to it.
    const Bytes packet = response(1, type_bytes() + hex("000c 0001 00000078 0009 06") +
                                         ascii("node-a") + hex("c00c"));
    const auto message = dns::decode(packet);
    ASSERT_OK(message);
    ASSERT_EQ(message->answers.size(), 1U);
    EXPECT_EQ(message->answers[0].name, kType);
    EXPECT_EQ(std::get<dns::Ptr>(message->answers[0].data).instance, kInstance);
}

TEST(DnsMessageTest, RefusesNamesThatDoNotEnd) {
    const Bytes tail = hex("0010 0001 00000078 0000");
    // A pointer to itself; one to a label in front of it; one past the end; half of one.
    EXPECT_EQ(dns::decode(response(1, hex("c00c") + tail)), Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("01 61 c00c") + tail)), Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("ffff") + tail)), Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("c0"))), Errc::parse_error);
    // A label of a reserved kind, and one that runs past the end.
    EXPECT_EQ(dns::decode(response(1, hex("40 61 00") + tail)), Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("3f 61 61"))), Errc::parse_error);
}

TEST(DnsMessageTest, RefusesRecordsThatLieAboutTheirData) {
    EXPECT_OK(dns::decode(response(1, hex("01 61 00 0001 0001 00000078 0004 01020304"))));
    // An address of three bytes, and one whose record ends in the middle of it.
    EXPECT_EQ(dns::decode(response(1, hex("01 61 00 0001 0001 00000078 0003 010203"))),
              Errc::parse_error);
    EXPECT_EQ(dns::decode(response(1, hex("01 61 00 0001 0001 00000078 0004 010203"))),
              Errc::parse_error);
    // An SRV without a target; a TXT string longer than its record, though not than the message.
    EXPECT_EQ(dns::decode(response(1, hex("01 61 00 0021 0001 00000078 0006 0000 0000 1f90"))),
              Errc::parse_error);
    EXPECT_EQ(dns::decode(response(2, hex("01 61 00 0010 0001 00000078 0002 09 61") +
                                          hex("01 61 00 0010 0001 00000078 0000"))),
              Errc::parse_error);
}

TEST(DnsMessageTest, RefusesEveryCutMessage) {
    const Bytes whole = announcement_bytes(hex("0001"));
    for (std::size_t size = 0; size < whole.size(); ++size) {
        EXPECT_EQ(dns::decode(slice(whole, 0, size)), Errc::parse_error) << size << " bytes";
    }
}

// The counts in the header used to reserve memory: 5.7 MB for these twelve bytes.
TEST(DnsMessageTest, CountsWithoutRecordsAreRefused) {
    EXPECT_EQ(dns::decode(hex("0000 8400 ffff ffff ffff ffff")), Errc::parse_error);
}

TEST(DnsMessageTest, SkipsOtherRecordsAndTheAuthorities) {
    const Bytes nsec = hex("01 61 00 002f 8001 00000078 0003 ffffff");
    const Bytes address = hex("01 61 00 0001 8001 00000078 0004 01020304");
    const Bytes packet =
        hex("0000 8400 0000 0001 0001 0001") + nsec + address + address; // one in each section
    const auto message = dns::decode(packet);
    ASSERT_OK(message);
    EXPECT_TRUE(message->answers.empty());
    EXPECT_EQ(message->additionals.size(), 1U);
}

TEST(DnsMessageTest, TxtEntries) {
    const Bytes data = hex("00") + hex("03") + ascii("k=1") + hex("03") + ascii("k=2") + hex("04") +
                       ascii("flag") + hex("02") + ascii("=x") + hex("05") + ascii("e=a=b");
    const Bytes packet =
        response(1, hex("01 61 00 0010 8001 00000078 0017") + data); // 23 bytes of entries
    const auto message = dns::decode(packet);
    ASSERT_OK(message);
    ASSERT_EQ(message->answers.size(), 1U);
    // An empty string ends nothing, the first of a key counts, an entry without one does not.
    EXPECT_EQ(std::get<dns::Txt>(message->answers[0].data),
              (dns::Txt{{"k", "1"}, {"flag", ""}, {"e", "a=b"}}));
}

// Whatever bytes are changed, reading ends and stays inside the message (the sanitizer builds see
// to the latter).
TEST(DnsMessageTest, SurvivesDamagedMessages) {
    const Bytes whole = announcement_bytes(hex("0001"));
    degitx::Xoshiro256PlusPlus rng(1);
    std::size_t readable = 0;
    for (int i = 0; i < 20000; ++i) {
        Bytes damaged = whole;
        for (int change = degitx::uniform_int(rng, 1, 4); change > 0; --change) {
            const auto at = degitx::uniform_int<std::size_t>(rng, 0, damaged.size() - 1);
            damaged[at] = static_cast<std::uint8_t>(degitx::uniform_int(rng, 0, 255));
        }
        if (const auto message = dns::decode(damaged)) {
            ++readable;
            static_cast<void>(find_services(*message, kType, kSender)); // it must only return
        }
    }
    EXPECT_GT(readable, 0U);
}

TEST(DnsMessageTest, NamesCompareWithoutCase) {
    EXPECT_TRUE(dns::same_name("_LibRats._tcp.local.", "_librats._TCP.local"));
    EXPECT_FALSE(dns::same_name("_librats._tcp.local", "x_librats._tcp.local"));
    EXPECT_FALSE(dns::same_name("_librats._tcp", "_librats._tcp.local"));
}

// ---- services ----

TEST(MdnsServicesTest, ReadsAnAnnouncement) {
    const auto services = find_services(announcement(), kType, kSender);
    ASSERT_EQ(services.size(), 1U);
    EXPECT_EQ(services[0].service_name, kInstance);
    EXPECT_EQ(services[0].host_name, "host.local");
    EXPECT_EQ(services[0].address, (Address{kSender, 8080}));
    EXPECT_EQ(services[0].txt_records, (dns::Txt{{"flag", ""}, {"v", "1.0"}}));
}

// Other responders answer with the PTR alone and put the rest into the additionals, and one that
// speaks for several hosts describes them all in one message.
TEST(MdnsServicesTest, KeepsSeveralInstancesApart) {
    dns::Message message;
    message.response = true;
    for (const std::string name : {"a", "b"}) {
        const std::string instance = name + "." + kType;
        const std::uint16_t port = name == "a" ? 1000 : 2000;
        message.answers.push_back({.name = kType, .data = dns::Ptr{instance}});
        message.additionals.push_back(
            {.name = instance, .data = dns::Srv{.host = name + ".local", .port = port}});
        message.additionals.push_back({.name = instance, .data = dns::Txt{{"name", name}}});
    }
    message.additionals.push_back({.name = "a.local", .data = IpAddress::v4(10, 0, 0, 1)});
    message.additionals.push_back({.name = "b.local", .data = IpAddress::v4(10, 0, 0, 2)});

    const auto services = find_services(message, kType, kSender);
    ASSERT_EQ(services.size(), 2U);
    EXPECT_EQ(services[0].address, (Address{IpAddress::v4(10, 0, 0, 1), 1000}));
    EXPECT_EQ(services[0].txt_records.at("name"), "a");
    EXPECT_EQ(services[1].address, (Address{IpAddress::v4(10, 0, 0, 2), 2000}));
    EXPECT_EQ(services[1].txt_records.at("name"), "b");
}

TEST(MdnsServicesTest, TakesTheSendersAddressUnlessTheRecordsKnowBetter) {
    const auto address_with = [](std::vector<IpAddress> listed) {
        dns::Message message = announcement();
        message.additionals.clear();
        for (const IpAddress& ip : listed) {
            message.additionals.push_back({.name = "host.local", .data = ip});
        }
        return find_services(message, kType, kSender).at(0).address.ip;
    };
    const IpAddress other = IpAddress::v4(10, 0, 0, 1);
    EXPECT_EQ(address_with({}), kSender);
    EXPECT_EQ(address_with({other}), other);
    EXPECT_EQ(address_with({other, kSender}), kSender);
    // Older nodes without an IPv4 address announced 0.0.0.0, which is whoever dials it.
    EXPECT_EQ(address_with({IpAddress::any(IpFamily::v4)}), kSender);
    EXPECT_EQ(address_with({IpAddress::loopback(IpFamily::v4)}), kSender);
    EXPECT_EQ(address_with({IpAddress::v4(224, 0, 0, 251)}), kSender);
}

// A link-local address is of use only with the interface it is on, which the records cannot say.
TEST(MdnsServicesTest, KnowsALinkLocalSenderByTheAddressItLists) {
    const IpAddress listed = IpAddress::parse("fe80::5").value();
    const IpAddress sender = IpAddress::parse("fe80::5%3").value();
    const IpAddress other = IpAddress::parse("fd00::5").value();
    dns::Message message = announcement();
    message.additionals = {{.name = "host.local", .data = kSender},
                           {.name = "host.local", .data = listed}};
    EXPECT_EQ(find_services(message, kType, sender).at(0).address, (Address{sender, 8080}));
    EXPECT_EQ(find_services(message, kType, other).at(0).address, (Address{kSender, 8080}));
    message.additionals = {{.name = "host.local", .data = listed}};
    EXPECT_EQ(find_services(message, kType, other).at(0).address, (Address{other, 8080}));
}

// Two nodes on a Linux host without a network: the sender's address is none at all.
TEST(MdnsServicesTest, FindsANodeOnThisHostOffline) {
    dns::Message message = announcement();
    message.additionals = {{.name = "host.local", .data = IpAddress::loopback(IpFamily::v4)}};
    EXPECT_EQ(find_services(message, kType, IpAddress{}).at(0).address.ip,
              IpAddress::loopback(IpFamily::v4));
    message.additionals.clear();
    EXPECT_TRUE(find_services(message, kType, IpAddress{}).empty());
}

TEST(MdnsServicesTest, IgnoresWhatCannotBeReachedOrIsNotOurs) {
    dns::Message message = announcement();
    EXPECT_TRUE(find_services(message, "_other._tcp.local", kSender).empty());

    message.answers[0].ttl = 0; // taken back
    EXPECT_TRUE(find_services(message, kType, kSender).empty());

    message = announcement();
    message.answers[1].data = dns::Srv{.host = "host.local", .port = 0};
    EXPECT_TRUE(find_services(message, kType, kSender).empty());

    message = announcement();
    message.answers[1].name = "somebody-else." + kType; // no SRV of the PTR's instance
    EXPECT_TRUE(find_services(message, kType, kSender).empty());
}
