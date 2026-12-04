#include "core/enforcement_plan.hpp"
#include "fixtures.hpp"
#include "test_framework.hpp"

using namespace ipsb;
using namespace fixtures;
using namespace std::chrono_literals;

namespace {

IpAddress ip(const char* s) { return *IpAddress::parse(s); }

struct PlanWorld {
    RuleSet rules;
    DnsAttributionCache dns;
    TrustStore trust = trust_wireguard();
    NetworkSnapshot net = snapshot();
    PolicySettings settings;
    TimePoint now = TimePoint{} + 10000s;
    bool settling = false;
    std::vector<IpAddress> endpoints;

    PlanWorld() {
        DomainRule r;
        r.domain = "example.com";
        rules.add(r);
        dns.add_mapping("www.example.com", ip("93.184.215.14"), 300s, now, "t");
        dns.add_mapping("example.com", ip("2606:2800::1"), 300s, now, "t");
        dns.add_mapping("unrelated.org", ip("198.51.100.20"), 300s, now, "t");
        dns.add_mapping("shop.example.com", ip("198.51.100.77"), 300s, now, "t");
        dns.add_mapping("innocent.net", ip("198.51.100.77"), 300s, now, "t");
    }
    EnforcementPlan plan() {
        PolicyInputs in{rules, dns, trust, net, settings, now, settling, endpoints};
        return build_enforcement_plan(in);
    }
};

}  // namespace

TEST(plan_blocks_configured_addresses_with_trusted_permit) {
    PlanWorld w;
    auto p = w.plan();
    CHECK_EQ(p.entries.size(), 2u);  // v4 + v6 of example.com; shared and unrelated excluded
    for (const auto& e : p.entries) {
        CHECK_EQ(e.permitted_luids.size(), 1u);
        CHECK(e.permitted_luids.front() == kWireGuardLuid);
        CHECK_EQ(e.domain, "example.com");
    }
    CHECK_EQ(p.skipped.size(), 1u);  // the shared CDN address
}

TEST(plan_has_no_permits_while_settling_or_vpn_down) {
    PlanWorld w;
    w.settling = true;
    for (const auto& e : w.plan().entries) CHECK(e.permitted_luids.empty());
    w.settling = false;
    w.net.interfaces[1].oper_up = false;
    for (const auto& e : w.plan().entries) CHECK(e.permitted_luids.empty());
    w.net.interfaces[1].oper_up = true;
    w.net.interfaces[1].description = "impostor";
    for (const auto& e : w.plan().entries) CHECK(e.permitted_luids.empty());
}

TEST(plan_strict_mode_and_off_switch_and_endpoints) {
    PlanWorld w;
    w.settings.ambiguous_domain = UncertaintyPolicy::Block;
    CHECK_EQ(w.plan().entries.size(), 3u);
    w.settings.ambiguous_domain = UncertaintyPolicy::LogAndLeaveUntouched;
    w.endpoints = {ip("93.184.215.14")};
    CHECK_EQ(w.plan().entries.size(), 1u);
    w.settings.filtering_enabled = false;
    CHECK(w.plan().entries.empty());
    w.settings.filtering_enabled = true;
    w.rules.set_enabled(w.rules.all().front().id, false, 0);
    CHECK(w.plan().entries.empty());
}

TEST(plan_diff) {
    PlanWorld w;
    auto before = w.plan().entries;
    w.settling = true;
    w.dns.add_mapping("api.example.com", ip("203.0.113.5"), 300s, w.now, "t");
    w.dns.add_mapping("example.com", ip("2606:2800::1"), 300s, w.now, "t");
    auto after = w.plan().entries;
    auto d = diff_plans(before, after);
    CHECK_EQ(d.added.size(), 1u);
    CHECK_EQ(d.changed.size(), 2u);  // permits withdrawn while settling
    CHECK(d.removed.empty());
    d = diff_plans(after, {});
    CHECK_EQ(d.removed.size(), 3u);
    CHECK(diff_plans(after, after).added.empty());
}

TEST(trust_stabilizer_withholds_only_new_interfaces) {
    using namespace std::chrono_literals;
    TrustStabilizer st(2000ms);
    auto net = snapshot();
    auto trust = trust_wireguard();
    auto t0 = TimePoint{} + 100s;
    st.update(net, trust, t0);  // VPN just came up
    CHECK(st.trusted_now() == std::vector<std::uint64_t>{kWireGuardLuid});
    CHECK(st.stable(t0 + 1s).empty());
    CHECK(st.next_change(t0 + 1s) == t0 + 2s);
    CHECK(st.stable(t0 + 2s) == std::vector<std::uint64_t>{kWireGuardLuid});

    // Unrelated churn (another update while the VPN stays up) keeps stability.
    st.update(net, trust, t0 + 10s);
    CHECK(st.stable(t0 + 10s) == std::vector<std::uint64_t>{kWireGuardLuid});

    // VPN disabled: trust is gone immediately.
    net.interfaces[1].oper_up = false;
    st.update(net, trust, t0 + 11s);
    CHECK(st.trusted_now().empty());
    CHECK(st.stable(t0 + 11s).empty());

    // Reconnect starts a fresh settle window.
    net.interfaces[1].oper_up = true;
    st.update(net, trust, t0 + 20s);
    CHECK(st.stable(t0 + 21s).empty());
    CHECK(!st.stable(t0 + 22s).empty());
}

TEST(plan_uses_explicit_permits) {
    PlanWorld w;
    std::vector<std::uint64_t> none;
    for (const auto& e : [&] {
             PolicyInputs in{w.rules, w.dns, w.trust, w.net, w.settings, w.now, false, w.endpoints};
             return build_enforcement_plan(in, &none).entries;
         }())
        CHECK(e.permitted_luids.empty());
}
