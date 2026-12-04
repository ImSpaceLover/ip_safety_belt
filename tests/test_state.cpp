#include "core/event_log.hpp"
#include "core/state_store.hpp"
#include "fixtures.hpp"
#include "test_framework.hpp"

using namespace ipsb;

TEST(state_roundtrip) {
    AppState s;
    DomainRule r;
    r.domain = "example.com";
    r.match = MatchMode::Exact;
    r.isp_ipv4 = IpAddress::parse("8.8.4.4");
    r.isp_ipv6 = IpAddress::parse("2606:4700::1");
    r.enabled = false;
    r.created_unix = 11;
    r.updated_unix = 22;
    s.rules.add(r);
    auto iface = fixtures::wireguard();
    iface.alias = "my vpn = work %";
    s.trust.set_trusted(iface, true, 33);
    s.trust.find(iface.guid)->tunnel_endpoints = {*IpAddress::parse("192.0.2.200"), *IpAddress::parse("2001:db8::9")};
    s.settings.ambiguous_domain = UncertaintyPolicy::Block;

    std::string text = serialize_state(s);
    std::string warnings;
    AppState back = parse_state(text, &warnings);
    CHECK_EQ(warnings, "");
    CHECK_EQ(back.rules.all().size(), 1u);
    const auto& br = back.rules.all().front();
    CHECK_EQ(br.domain, "example.com");
    CHECK(br.match == MatchMode::Exact);
    CHECK(!br.enabled);
    CHECK(br.isp_ipv4 == IpAddress::parse("8.8.4.4"));
    CHECK(br.isp_ipv6 == IpAddress::parse("2606:4700::1"));
    CHECK_EQ(br.created_unix, 11);
    CHECK_EQ(br.updated_unix, 22);
    const auto* t = back.trust.find(iface.guid);
    CHECK(t != nullptr);
    if (t) {
        CHECK_EQ(t->alias, "my vpn = work %");
        CHECK_EQ(t->description, "WireGuard Tunnel");
        CHECK_EQ(t->tunnel_endpoints.size(), 2u);
        CHECK(t->trusted);
    }
    CHECK(back.settings.ambiguous_domain == UncertaintyPolicy::Block);
    CHECK(back.settings.unknown_route == UncertaintyPolicy::LogAndLeaveUntouched);
    CHECK(back.settings.filtering_enabled);
    CHECK_EQ(serialize_state(back), text);
}

TEST(state_parser_skips_bad_records) {
    std::string warnings;
    auto s = parse_state("ipsb-state 1\nrule id=1 domain=bad..domain\ninterface guid=nope\nrule id=2 domain=ok.com\n"
                         "garbage line\n",
                         &warnings);
    CHECK_EQ(s.rules.all().size(), 1u);
    CHECK(s.trust.all().empty());
    CHECK(!warnings.empty());
}

TEST(event_log_capacity_throttle_and_clear) {
    EventLog log(3);
    for (int i = 0; i < 5; ++i) log.add(i, EventCategory::Rule, "1", "changed", "");
    CHECK_EQ(log.size(), 3u);
    CHECK_EQ(log.recent(1).front().unix_time, 4);
    CHECK(log.add_throttled("k", 60, 100, EventCategory::Connection, "", "blocked", "") != 0);
    CHECK(log.add_throttled("k", 60, 130, EventCategory::Connection, "", "blocked", "") == 0);
    CHECK(log.add_throttled("k", 60, 161, EventCategory::Connection, "", "blocked", "") != 0);
    log.clear();
    CHECK_EQ(log.size(), 0u);
}
