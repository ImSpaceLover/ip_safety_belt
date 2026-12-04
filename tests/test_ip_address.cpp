#include "core/ip_address.hpp"
#include "test_framework.hpp"

using ipsb::IpAddress;

static std::string roundtrip(const char* s) {
    auto a = IpAddress::parse(s);
    return a ? a->to_string() : std::string("<invalid>");
}

TEST(ipv4_parse_and_format) {
    CHECK_EQ(roundtrip("192.0.2.1"), "192.0.2.1");
    CHECK_EQ(roundtrip("0.0.0.0"), "0.0.0.0");
    CHECK_EQ(roundtrip("255.255.255.255"), "255.255.255.255");
    CHECK(!IpAddress::parse("256.1.1.1"));
    CHECK(!IpAddress::parse("1.2.3"));
    CHECK(!IpAddress::parse("1.2.3.4.5"));
    CHECK(!IpAddress::parse("01.2.3.4"));
    CHECK(!IpAddress::parse("1..2.3"));
    CHECK(!IpAddress::parse(""));
    CHECK(!IpAddress::parse("example.com"));
}

TEST(ipv6_parse_and_canonical_format) {
    CHECK_EQ(roundtrip("2001:DB8:0:0:0:0:0:1"), "2001:db8::1");
    CHECK_EQ(roundtrip("::"), "::");
    CHECK_EQ(roundtrip("::1"), "::1");
    CHECK_EQ(roundtrip("fe80::"), "fe80::");
    CHECK_EQ(roundtrip("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1");  // single zero not compressed
    CHECK_EQ(roundtrip("2001:0:0:1:0:0:0:1"), "2001:0:0:1::1");           // longest run wins
    CHECK_EQ(roundtrip("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");     // first of equal runs
    CHECK_EQ(roundtrip("::ffff:192.0.2.1"), "::ffff:192.0.2.1");
    CHECK(!IpAddress::parse("1::2::3"));
    CHECK(!IpAddress::parse("1:2:3:4:5:6:7:8:9"));
    CHECK(!IpAddress::parse("1:2:3:4:5:6:7"));
    CHECK(!IpAddress::parse(":1:2:3:4:5:6:7"));
    CHECK(!IpAddress::parse("1:2:3:4:5:6:7:"));
    CHECK(!IpAddress::parse("12345::"));
    CHECK(!IpAddress::parse("fe80::1%eth0"));
    CHECK(!IpAddress::parse("1:2:3:4:5:6:7:8::"));
}

TEST(ip_classification) {
    CHECK(IpAddress::parse("8.8.8.8")->is_global_unicast());
    CHECK(!IpAddress::parse("10.1.2.3")->is_global_unicast());
    CHECK(!IpAddress::parse("172.16.0.1")->is_global_unicast());
    CHECK(IpAddress::parse("172.32.0.1")->is_global_unicast());
    CHECK(!IpAddress::parse("100.64.1.1")->is_global_unicast());
    CHECK(!IpAddress::parse("127.0.0.1")->is_global_unicast());
    CHECK(!IpAddress::parse("169.254.1.1")->is_global_unicast());
    CHECK(IpAddress::parse("2606:4700::1111")->is_global_unicast());
    CHECK(!IpAddress::parse("2001:db8::1")->is_global_unicast());
    CHECK(!IpAddress::parse("fd00::1")->is_global_unicast());
    CHECK(!IpAddress::parse("fe80::1")->is_global_unicast());
    CHECK(IpAddress::parse("::1")->is_loopback());
    CHECK(IpAddress::parse("::ffff:127.0.0.1")->is_loopback());
    CHECK(IpAddress::parse("::ffff:8.8.8.8")->unmapped() == *IpAddress::parse("8.8.8.8"));
    CHECK(*IpAddress::parse("1.2.3.4") != *IpAddress::parse("::ffff:1.2.3.4"));
}
