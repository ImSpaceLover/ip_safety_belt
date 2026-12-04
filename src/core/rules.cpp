#include "core/rules.hpp"

#include <algorithm>

namespace ipsb {

std::int64_t RuleSet::add(DomainRule rule) {
    for (const auto& r : rules_)
        if (r.domain == rule.domain && r.match == rule.match) return 0;
    if (rule.id == 0) rule.id = next_id_;
    if (find(rule.id)) return 0;
    next_id_ = std::max(next_id_, rule.id + 1);
    rules_.push_back(std::move(rule));
    return rules_.back().id;
}

bool RuleSet::update(const DomainRule& rule) {
    for (const auto& r : rules_)
        if (r.id != rule.id && r.domain == rule.domain && r.match == rule.match) return false;
    if (auto* existing = find(rule.id)) {
        *existing = rule;
        return true;
    }
    return false;
}

bool RuleSet::remove(std::int64_t id) {
    auto it = std::find_if(rules_.begin(), rules_.end(), [&](const DomainRule& r) { return r.id == id; });
    if (it == rules_.end()) return false;
    rules_.erase(it);
    return true;
}

bool RuleSet::set_enabled(std::int64_t id, bool enabled, std::int64_t now_unix) {
    auto* r = find(id);
    if (!r) return false;
    r->enabled = enabled;
    r->updated_unix = now_unix;
    return true;
}

const DomainRule* RuleSet::find(std::int64_t id) const {
    for (const auto& r : rules_)
        if (r.id == id) return &r;
    return nullptr;
}

DomainRule* RuleSet::find(std::int64_t id) {
    for (auto& r : rules_)
        if (r.id == id) return &r;
    return nullptr;
}

const DomainRule* RuleSet::match(std::string_view name) const {
    const DomainRule* best = nullptr;
    for (const auto& r : rules_) {
        if (!r.enabled || !domain_matches(r.domain, r.match, name)) continue;
        if (!best || r.domain.size() > best->domain.size() ||
            (r.domain.size() == best->domain.size() && r.match == MatchMode::Exact))
            best = &r;
    }
    return best;
}

std::size_t RuleSet::enabled_count() const {
    return static_cast<std::size_t>(std::count_if(rules_.begin(), rules_.end(), [](const DomainRule& r) { return r.enabled; }));
}

std::vector<IspAddressMismatch> find_isp_address_mismatches(const RuleSet& rules,
                                                            const std::optional<IpAddress>& direct_ipv4,
                                                            const std::optional<IpAddress>& direct_ipv6) {
    std::vector<IspAddressMismatch> out;
    for (const auto& r : rules.all()) {
        if (r.isp_ipv4 && direct_ipv4 && *r.isp_ipv4 != *direct_ipv4)
            out.push_back({r.id, r.domain, AddressFamily::V4, *r.isp_ipv4, *direct_ipv4});
        if (r.isp_ipv6 && direct_ipv6 && *r.isp_ipv6 != *direct_ipv6)
            out.push_back({r.id, r.domain, AddressFamily::V6, *r.isp_ipv6, *direct_ipv6});
    }
    return out;
}

}  // namespace ipsb
