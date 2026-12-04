#include "core/dns_cache.hpp"
#include "core/dns_message.hpp"
#include "test_framework.hpp"

using namespace ipsb;
using namespace std::chrono_literals;

static IpAddress ip(const char* s) { return *IpAddress::parse(s); }

TEST(dns_parse_built_response_with_cname_chain) {
    auto pkt = build_dns_response(0x1234, "www.Example.com", dns_type::A,
                                  {{"www.example.com", dns_type::CNAME, 300, {}, "example.cdn.net"},
                                   {"example.cdn.net", dns_type::A, 60, ip("203.0.113.7"), ""},
                                   {"example.cdn.net", dns_type::AAAA, 60, ip("2001:db8::7"), ""}});
    std::string err;
    auto m = parse_dns_message(pkt.data(), pkt.size(), &err);
    CHECK(m.has_value());
    if (!m) return;
    CHECK_EQ(m->id, 0x1234);
    CHECK(m->is_response);
    CHECK_EQ(m->questions.size(), 1u);
    CHECK_EQ(m->questions[0].name, "www.example.com");
    CHECK_EQ(m->answers.size(), 3u);
    CHECK_EQ(m->answers[0].cname_target, "example.cdn.net");
    CHECK(m->answers[1].address == ip("203.0.113.7"));
    CHECK(m->answers[2].address == ip("2001:db8::7"));
}

TEST(dns_parser_handles_compression_and_rejects_garbage) {
    // Hand-written response using a compression pointer to the question name.
    std::vector<std::uint8_t> p = {
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        3, 'f', 'o', 'o', 3, 'c', 'o', 'm', 0, 0x00, 0x01, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 9};
    auto m = parse_dns_message(p.data(), p.size());
    CHECK(m.has_value());
    if (m) {
        CHECK_EQ(m->answers.size(), 1u);
        CHECK_EQ(m->answers[0].owner, "foo.com");
        CHECK(m->answers[0].address == ip("198.51.100.9"));
    }

    // Self-referencing compression pointer must not loop forever.
    std::vector<std::uint8_t> loop = {0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1};
    CHECK(!parse_dns_message(loop.data(), loop.size()).has_value());

    // Truncated packets at every length must fail cleanly or parse.
    for (std::size_t n = 0; n < p.size(); ++n) (void)parse_dns_message(p.data(), n);
    std::vector<std::uint8_t> tiny = {1, 2, 3};
    CHECK(!parse_dns_message(tiny.data(), tiny.size()).has_value());
}

TEST(dns_cache_records_full_chains) {
    DnsAttributionCache cache;
    auto now = TimePoint{} + 1000s;
    auto pkt = build_dns_response(1, "www.example.com", dns_type::A,
                                  {{"www.example.com", dns_type::CNAME, 300, {}, "example.cdn.net"},
                                   {"example.cdn.net", dns_type::A, 60, ip("203.0.113.7"), ""}});
    cache.ingest(*parse_dns_message(pkt.data(), pkt.size()), now, "test");
    auto chains = cache.lookup(ip("203.0.113.7"), now);
    CHECK_EQ(chains.size(), 1u);
    if (chains.size() == 1) {
        CHECK_EQ(chains[0].names.size(), 2u);
        CHECK_EQ(chains[0].names.front(), "www.example.com");
        CHECK_EQ(chains[0].names.back(), "example.cdn.net");
        CHECK(!chains[0].stale);
    }
    // IPv4-mapped lookups resolve to the same entry.
    CHECK_EQ(cache.lookup(ip("::ffff:203.0.113.7"), now).size(), 1u);
    CHECK_EQ(cache.addresses_for("www.example.com", now).size(), 1u);
}

TEST(dns_cache_ttl_stale_and_expiry) {
    DnsCacheOptions opt;
    opt.min_ttl = 1s;
    opt.stale_grace = 30s;
    DnsAttributionCache cache(opt);
    auto t0 = TimePoint{} + 1000s;
    cache.add_mapping("a.example.com", ip("192.0.2.10"), 60s, t0, "seed");
    CHECK(!cache.lookup(ip("192.0.2.10"), t0 + 59s).at(0).stale);
    CHECK(cache.lookup(ip("192.0.2.10"), t0 + 61s).at(0).stale);
    CHECK(cache.lookup(ip("192.0.2.10"), t0 + 91s).empty());
    cache.expire(t0 + 91s);
    CHECK_EQ(cache.address_count(), 0u);
}

TEST(dns_cache_shared_address_keeps_both_roots) {
    DnsAttributionCache cache;
    auto now = TimePoint{} + 1000s;
    cache.add_mapping("example.com", ip("192.0.2.50"), 300s, now, "seed");
    cache.add_mapping("unrelated.org", ip("192.0.2.50"), 300s, now, "seed");
    CHECK_EQ(cache.lookup(ip("192.0.2.50"), now).size(), 2u);
}

TEST(dns_cache_ignores_failed_responses_and_queries) {
    DnsAttributionCache cache;
    auto now = TimePoint{} + 1000s;
    DnsMessage m;
    m.is_response = true;
    m.rcode = 3;  // NXDOMAIN
    DnsAnswer a;
    a.owner = "x.example.com";
    a.type = dns_type::A;
    a.ttl = 60;
    a.address = ip("192.0.2.1");
    m.answers.push_back(a);
    cache.ingest(m, now, "test");
    m.rcode = 0;
    m.is_response = false;
    cache.ingest(m, now, "test");
    CHECK_EQ(cache.address_count(), 0u);
}
