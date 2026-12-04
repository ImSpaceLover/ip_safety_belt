// IP Safety Belt - enforcement plan: per configured-domain address, BLOCK remote == address,
// plus a higher-weight PERMIT when the local interface is a trusted LUID (spec 6.3 item 3).
// Ambiguous (shared) addresses are omitted by default so unrelated sites are never blocked.
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "core/policy.hpp"

namespace ipsb {

struct BlockEntry {
    IpAddress address;
    // Trusted operational interfaces allowed to reach this address; empty while settling.
    std::vector<std::uint64_t> permitted_luids;
    std::int64_t rule_id = 0;
    std::string domain;        // rule domain
    std::string matched_name;  // name that tied the address to the rule

    bool same_enforcement(const BlockEntry& o) const {
        return address == o.address && permitted_luids == o.permitted_luids;
    }
};

struct PlanNote {
    IpAddress address;
    std::string text;  // why an address related to a rule was NOT blocked
};

struct EnforcementPlan {
    std::vector<BlockEntry> entries;  // sorted by address
    std::vector<PlanNote> skipped;
};

// `permitted` overrides which interfaces get permits (see TrustStabilizer).
// When null, every trusted operational interface is permitted unless
// in.network_settling is set, in which case none is.
EnforcementPlan build_enforcement_plan(const PolicyInputs& in, const std::vector<std::uint64_t>* permitted = nullptr);

// Permits are granted only after an interface has been trusted and up for `window` (spec 6.4);
// an interface that stays up keeps its permits through unrelated network churn.
class TrustStabilizer {
public:
    explicit TrustStabilizer(std::chrono::milliseconds window = std::chrono::milliseconds(2000)) : window_(window) {}
    void update(const NetworkSnapshot& snapshot, const TrustStore& trust, TimePoint now);
    std::vector<std::uint64_t> trusted_now() const;           // sorted
    std::vector<std::uint64_t> stable(TimePoint now) const;   // sorted
    // Earliest time a currently unstable interface becomes stable.
    std::optional<TimePoint> next_change(TimePoint now) const;

private:
    std::chrono::milliseconds window_;
    std::map<std::uint64_t, TimePoint> since_;
};

struct PlanDiff {
    std::vector<BlockEntry> added;
    std::vector<BlockEntry> removed;
    std::vector<BlockEntry> changed;  // new version of entries whose permits changed
};

PlanDiff diff_plans(const std::vector<BlockEntry>& installed, const std::vector<BlockEntry>& desired);

}  // namespace ipsb
