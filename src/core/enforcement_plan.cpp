#include "core/enforcement_plan.hpp"

#include <algorithm>
#include <map>

namespace isb {

EnforcementPlan build_enforcement_plan(const PolicyInputs& in) {
    EnforcementPlan plan;
    if (!in.settings.filtering_enabled || in.rules.enabled_count() == 0) return plan;

    std::vector<std::uint64_t> permitted;
    if (!in.network_settling) {
        for (const auto& i : in.network.interfaces)
            if (in.trust.check(i) == TrustStore::Check::Trusted) permitted.push_back(i.luid);
        std::sort(permitted.begin(), permitted.end());
    }

    for (const auto& address : in.dns.known_addresses(in.now)) {
        if (address.is_loopback() || address.is_multicast() || address.is_unspecified()) continue;
        if (std::find(in.tunnel_endpoints.begin(), in.tunnel_endpoints.end(), address) != in.tunnel_endpoints.end()) {
            plan.skipped.push_back({address, "VPN tunnel endpoint; outer transport is never filtered"});
            continue;
        }
        FlowContext f;
        f.destination = address;
        Attribution a = attribute(f, in.rules, in.dns, in.now);
        if (a.kind == AttributionKind::Ambiguous && in.settings.ambiguous_domain != UncertaintyPolicy::Block) {
            plan.skipped.push_back({address, a.detail + "; left untouched to avoid collateral blocking"});
            continue;
        }
        if (a.kind != AttributionKind::Configured && a.kind != AttributionKind::Ambiguous) continue;
        BlockEntry e;
        e.address = address;
        e.permitted_luids = permitted;
        e.rule_id = a.rule_id;
        e.domain = a.rule_domain;
        e.matched_name = a.matched_name;
        plan.entries.push_back(std::move(e));
    }
    return plan;
}

PlanDiff diff_plans(const std::vector<BlockEntry>& installed, const std::vector<BlockEntry>& desired) {
    PlanDiff d;
    std::map<IpAddress, const BlockEntry*> have, want;
    for (const auto& e : installed) have[e.address] = &e;
    for (const auto& e : desired) want[e.address] = &e;
    for (const auto& [addr, e] : want) {
        auto it = have.find(addr);
        if (it == have.end()) d.added.push_back(*e);
        else if (!it->second->same_enforcement(*e)) d.changed.push_back(*e);
    }
    for (const auto& [addr, e] : have)
        if (!want.count(addr)) d.removed.push_back(*e);
    return d;
}

}  // namespace isb
