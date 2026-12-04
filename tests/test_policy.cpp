#include "core/policy.hpp"
#include "fixtures.hpp"
#include "test_framework.hpp"

using namespace ipsb;
using namespace fixtures;
using namespace std::chrono_literals;

namespace {

IpAddress ip(const char* s) { return *IpAddress::parse(s); }

struct World {
    RuleSet rules;
    DnsAttributionCache dns;
    TrustStore trust = trust_wireguard();
    NetworkSnapshot net = snapshot();
    PolicySettings settings;
    TimePoint now = TimePoint{} + 10000s;
    bool settling = false;
    std::vector<IpAddress> endpoints;

    World() {
        DomainRule r;
        r.domain = "example.com";
        r.match = MatchMode::IncludeSubdomains;
        rules.add(r);
        dns.add_mapping("example.com", ip("93.184.215.14"), 300s, now, "test");
        dns.add_mapping("example.com", ip("2606:2800:21f:cb07:6820:80da:af6b:8b2c"), 300s, now, "test");
        dns.add_mapping("unrelated.org", ip("198.51.100.20"), 300s, now, "test");
    }

    Decision run(const char* dest, std::optional<std::uint64_t> egress, std::optional<std::string> sni = {},
                 bool ech = false) {
        FlowContext f;
        f.destination = ip(dest);
        f.destination_port = 443;
        f.egress_luid = egress;
        f.tls_sni = std::move(sni);
        f.tls_ech = ech;
        PolicyInputs in{rules, dns, trust, net, settings, now, settling, endpoints};
        return decide(f, in);
    }
};

}  // namespace

// --- Spec 3.1 decision table / 14.1 core functional tests -----------------

TEST(configured_domain_over_direct_isp_is_blocked) {
    World w;
    auto d = w.run("93.184.215.14", kWifiLuid);
    CHECK(d.verdict == Verdict::Block);
    CHECK(d.reason == DecisionReason::DirectRoute);
}

TEST(configured_domain_over_trusted_vpn_is_allowed) {
    World w;
    auto d = w.run("93.184.215.14", kWireGuardLuid);
    CHECK(d.verdict == Verdict::Allow);
    CHECK(d.reason == DecisionReason::TrustedRoute);
}

TEST(configured_domain_over_untrusted_vpn_is_blocked) {
    World w;
    auto d = w.run("93.184.215.14", kTapLuid);
    CHECK(d.verdict == Verdict::Block);
    CHECK(d.reason == DecisionReason::UntrustedRoute);
}

TEST(configured_domain_unknown_route_is_logged_and_untouched) {
    World w;
    auto d = w.run("93.184.215.14", std::nullopt);
    CHECK(d.verdict == Verdict::Untouched);
    CHECK(d.uncertain);
    CHECK(d.reason == DecisionReason::RouteUnknown);
    w.settings.unknown_route = UncertaintyPolicy::Block;
    CHECK(w.run("93.184.215.14", std::nullopt).verdict == Verdict::Block);
}

TEST(unconfigured_domain_is_untouched_on_every_route) {
    World w;
    for (auto luid : {kWifiLuid, kWireGuardLuid, kTapLuid}) {
        auto d = w.run("198.51.100.20", luid);
        CHECK(d.verdict == Verdict::Untouched);
        CHECK(d.reason == DecisionReason::NotConfigured);
    }
}

TEST(ipv6_is_handled_like_ipv4) {
    World w;
    CHECK(w.run("2606:2800:21f:cb07:6820:80da:af6b:8b2c", kWifiLuid).verdict == Verdict::Block);
    CHECK(w.run("2606:2800:21f:cb07:6820:80da:af6b:8b2c", kWireGuardLuid).verdict == Verdict::Allow);
    CHECK(w.run("::ffff:93.184.215.14", kWifiLuid).verdict == Verdict::Block);
}

TEST(disabled_rule_stops_filtering) {
    World w;
    w.rules.set_enabled(w.rules.all().front().id, false, 1);
    CHECK(w.run("93.184.215.14", kWifiLuid).verdict == Verdict::Untouched);
}

TEST(emergency_disable_leaves_everything_untouched) {
    World w;
    w.settings.filtering_enabled = false;
    auto d = w.run("93.184.215.14", kWifiLuid);
    CHECK(d.verdict == Verdict::Untouched);
    CHECK(d.reason == DecisionReason::FilteringDisabled);
}

// --- VPN transitions (spec 6.4) --------------------------------------------

TEST(vpn_disconnect_blocks_again_and_connect_waits_for_settle) {
    World w;
    CHECK(w.run("93.184.215.14", kWireGuardLuid).verdict == Verdict::Allow);
    // VPN disconnects: the OS now routes the destination over Wi-Fi.
    w.net.interfaces[1].oper_up = false;
    CHECK(w.run("93.184.215.14", kWifiLuid).verdict == Verdict::Block);
    // A stale route still pointing at the downed tunnel never allows.
    CHECK(w.run("93.184.215.14", kWireGuardLuid).verdict == Verdict::Block);
    // VPN reconnects: trust withheld while settling, granted afterwards.
    w.net.interfaces[1].oper_up = true;
    w.settling = true;
    auto d = w.run("93.184.215.14", kWireGuardLuid);
    CHECK(d.verdict == Verdict::Block);
    CHECK(d.reason == DecisionReason::TrustPending);
    w.settling = false;
    CHECK(w.run("93.184.215.14", kWireGuardLuid).verdict == Verdict::Allow);
}

TEST(settle_tracker_window) {
    NetworkSettleTracker t(2000ms);
    auto t0 = TimePoint{} + 100s;
    CHECK(!t.settling(t0));
    t.on_change(t0);
    CHECK(t.settling(t0 + 1s));
    CHECK(!t.settling(t0 + 3s));
}

TEST(split_tunnel_is_decided_per_destination) {
    World w;
    w.dns.add_mapping("api.example.com", ip("203.0.113.80"), 300s, w.now, "test");
    // The VPN routes only 93.184.215.0/24; api.example.com bypasses it.
    CHECK(w.run("93.184.215.14", kWireGuardLuid).verdict == Verdict::Allow);
    CHECK(w.run("203.0.113.80", kWifiLuid).verdict == Verdict::Block);
}

TEST(two_vpns_only_trusted_one_allows) {
    World w;
    CHECK(w.run("93.184.215.14", kWireGuardLuid).verdict == Verdict::Allow);
    CHECK(w.run("93.184.215.14", kTapLuid).verdict == Verdict::Block);
}

// --- Outer VPN transport (spec 7.4 steps 1-2, 12.9) ------------------------

TEST(outer_vpn_transport_is_never_blocked) {
    World w;
    // Worst case: the VPN server's address is also attributed to a configured name.
    w.dns.add_mapping("vpn.example.com", ip("192.0.2.200"), 300s, w.now, "test");
    w.endpoints = {ip("192.0.2.200")};
    auto d = w.run("192.0.2.200", kWifiLuid);
    CHECK(d.verdict == Verdict::Allow);
    CHECK(d.reason == DecisionReason::VpnTransport);
}

// --- Attribution and collateral blocking (spec 7.2, 7.3) --------------------

TEST(shared_ip_is_ambiguous_and_untouched_by_default) {
    World w;
    w.dns.add_mapping("www.example.com", ip("198.51.100.77"), 300s, w.now, "test");
    w.dns.add_mapping("innocent.net", ip("198.51.100.77"), 300s, w.now, "test");
    auto d = w.run("198.51.100.77", kWifiLuid);
    CHECK(d.verdict == Verdict::Untouched);
    CHECK(d.reason == DecisionReason::AmbiguousAttribution);
    CHECK(d.uncertain);
    CHECK(d.attribution.kind == AttributionKind::Ambiguous);

    w.settings.ambiguous_domain = UncertaintyPolicy::Block;  // strict mode
    CHECK(w.run("198.51.100.77", kWifiLuid).verdict == Verdict::Block);
}

TEST(sni_resolves_shared_ip_ambiguity) {
    World w;
    w.dns.add_mapping("www.example.com", ip("198.51.100.77"), 300s, w.now, "test");
    w.dns.add_mapping("innocent.net", ip("198.51.100.77"), 300s, w.now, "test");
    CHECK(w.run("198.51.100.77", kWifiLuid, "www.example.com").verdict == Verdict::Block);
    CHECK(w.run("198.51.100.77", kWifiLuid, "innocent.net").verdict == Verdict::Untouched);
}

TEST(ech_outer_sni_is_not_trusted_for_attribution) {
    World w;
    // Outer SNI is the provider's public name; the address is unknown to DNS.
    auto d = w.run("203.0.113.99", kWifiLuid, "cloudflare-ech.com", true);
    CHECK(d.verdict == Verdict::Untouched);
    CHECK(d.attribution.kind == AttributionKind::Unknown);
    // And an outer SNI that happens to match a rule must not cause a block.
    d = w.run("203.0.113.99", kWifiLuid, "example.com", true);
    CHECK(d.verdict == Verdict::Untouched);
}

TEST(cname_hops_of_configured_domain_are_not_collateral) {
    World w;
    auto pkt = build_dns_response(7, "www.example.com", dns_type::A,
                                  {{"www.example.com", dns_type::CNAME, 300, {}, "example.edgecdn.net"},
                                   {"example.edgecdn.net", dns_type::A, 60, ip("203.0.113.30"), ""}});
    w.dns.ingest(*parse_dns_message(pkt.data(), pkt.size()), w.now, "dns-observed");
    auto d = w.run("203.0.113.30", kWifiLuid);
    CHECK(d.verdict == Verdict::Block);
    CHECK(d.attribution.kind == AttributionKind::Configured);
    CHECK_EQ(d.attribution.matched_name, "www.example.com");
}

TEST(direct_ip_access_without_dns_is_untouched) {
    World w;
    auto d = w.run("192.0.2.123", kWifiLuid);
    CHECK(d.verdict == Verdict::Untouched);
    CHECK(d.reason == DecisionReason::NoAttribution);
}

TEST(similar_looking_domains_are_not_blocked) {
    World w;
    w.dns.add_mapping("notexample.com", ip("198.51.100.5"), 300s, w.now, "test");
    w.dns.add_mapping("example.com.evil.net", ip("198.51.100.6"), 300s, w.now, "test");
    CHECK(w.run("198.51.100.5", kWifiLuid).verdict == Verdict::Untouched);
    CHECK(w.run("198.51.100.6", kWifiLuid).verdict == Verdict::Untouched);
}

TEST(stale_dns_mapping_still_attributes_within_grace) {
    World w;
    w.now += 400s;  // mappings had 300 s TTL; default grace is 10 minutes
    auto d = w.run("93.184.215.14", kWifiLuid);
    CHECK(d.verdict == Verdict::Block);
    CHECK(d.attribution.stale);
}

TEST(exact_rule_does_not_cover_subdomains) {
    World w;
    DomainRule r;
    r.domain = "exact.test";
    r.match = MatchMode::Exact;
    w.rules.add(r);
    w.dns.add_mapping("exact.test", ip("198.51.100.40"), 300s, w.now, "test");
    w.dns.add_mapping("www.exact.test", ip("198.51.100.41"), 300s, w.now, "test");
    CHECK(w.run("198.51.100.40", kWifiLuid).verdict == Verdict::Block);
    CHECK(w.run("198.51.100.41", kWifiLuid).verdict == Verdict::Untouched);
}

TEST(loopback_destinations_are_untouched) {
    World w;
    w.dns.add_mapping("local.example.com", ip("127.0.0.1"), 300s, w.now, "test");
    CHECK(w.run("127.0.0.1", kLoopbackLuid).verdict == Verdict::Untouched);
}
