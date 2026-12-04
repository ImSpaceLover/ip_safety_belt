#include "core/dns_cache.hpp"
#include "core/dns_client_events.hpp"
#include "test_framework.hpp"

using namespace ipsb;
using namespace std::chrono_literals;

TEST(dns_client_event_with_cname_chain) {
    auto m = dns_message_from_client_event(
        "www.Example.com", 0, "type:  5 www.example.com.cdn.net;type:  5 edge.cdn.net;::ffff:93.184.215.14;2606:2800::1;",
        300s);
    CHECK(m.has_value());
    if (!m) return;
    CHECK_EQ(m->answers.size(), 4u);
    DnsAttributionCache cache;
    auto now = TimePoint{} + 100s;
    cache.ingest(*m, now, "etw");
    auto chains = cache.lookup(*IpAddress::parse("93.184.215.14"), now);
    CHECK_EQ(chains.size(), 1u);
    if (!chains.empty()) {
        CHECK_EQ(chains[0].names.front(), "www.example.com");
        CHECK_EQ(chains[0].names.back(), "edge.cdn.net");
        CHECK_EQ(chains[0].names.size(), 3u);
    }
    CHECK_EQ(cache.lookup(*IpAddress::parse("2606:2800::1"), now).size(), 1u);
}

TEST(dns_client_event_rejects_failures_and_empty) {
    CHECK(!dns_message_from_client_event("example.com", 9003, "", 300s));
    CHECK(!dns_message_from_client_event("example.com", 0, "", 300s));
    CHECK(!dns_message_from_client_event("example.com", 0, "type:  5 alias.example.net;", 300s));
    CHECK(!dns_message_from_client_event("bad..name", 0, "1.2.3.4;", 300s));
    auto m = dns_message_from_client_event("example.com", 0, "  1.2.3.4 ; ::; type: 16 txt;", 60s);
    CHECK(m && m->answers.size() == 1);
}
