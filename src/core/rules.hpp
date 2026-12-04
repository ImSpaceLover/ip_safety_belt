// IP Safety Belt - domain rules.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/domain.hpp"
#include "core/ip_address.hpp"

namespace ipsb {

struct DomainRule {
    std::int64_t id = 0;
    std::string domain;  // normalized
    MatchMode match = MatchMode::IncludeSubdomains;
    // Public ISP identity recorded with "Use current public IP". This is
    // verification information only; filtering decisions use the route.
    std::optional<IpAddress> isp_ipv4;
    std::optional<IpAddress> isp_ipv6;
    bool enabled = true;
    std::int64_t created_unix = 0;
    std::int64_t updated_unix = 0;
};

class RuleSet {
public:
    // Adds a rule; assigns the id when rule.id == 0. Returns the id, or 0 if a
    // rule with the same domain and match mode already exists.
    std::int64_t add(DomainRule rule);
    bool update(const DomainRule& rule);  // replaces the rule with the same id
    bool remove(std::int64_t id);
    bool set_enabled(std::int64_t id, bool enabled, std::int64_t now_unix);

    const DomainRule* find(std::int64_t id) const;
    DomainRule* find(std::int64_t id);

    // The most specific enabled rule covering `name` (normalized), or nullptr.
    const DomainRule* match(std::string_view name) const;

    const std::vector<DomainRule>& all() const { return rules_; }
    std::size_t enabled_count() const;

private:
    std::vector<DomainRule> rules_;
    std::int64_t next_id_ = 1;
};

// A rule whose stored ISP address no longer equals the detected one. The
// application notifies the user and offers an update; it never rewrites the
// stored address on its own.
struct IspAddressMismatch {
    std::int64_t rule_id = 0;
    std::string domain;
    AddressFamily family = AddressFamily::V4;
    IpAddress stored;
    IpAddress detected;
};

// Only meaningful while the public IP was measured over the direct ISP path;
// callers must not pass addresses observed through a VPN.
std::vector<IspAddressMismatch> find_isp_address_mismatches(const RuleSet& rules,
                                                            const std::optional<IpAddress>& direct_ipv4,
                                                            const std::optional<IpAddress>& direct_ipv6);

}  // namespace ipsb
