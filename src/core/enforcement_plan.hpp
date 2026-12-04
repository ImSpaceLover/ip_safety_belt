// IP Safety Belt - enforcement plan.
//
// Translates the policy into the set of connect-time rules the enforcement
// layer installs (WFP at FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6 in phase 3):
//
//   for each address attributed to a configured domain:
//       BLOCK  remote == address
//       PERMIT remote == address AND local interface == <trusted LUID>   (higher weight)
//
// At connect time WFP knows the interface the flow really leaves on, so the
// permit matches exactly "the route for this destination selects the trusted
// interface" (spec 6.3 item 3) - including split tunnels - and "route unknown"
// cannot occur. Ambiguous (shared) addresses are omitted by default, so
// unrelated sites are never blocked (spec 7.2).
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
    // Interfaces on which connections to this address are permitted (the
    // operational, trusted ones). Empty while the network is settling.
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

// Tracks how long each interface has been continuously trusted and
// operational. Permits are granted only once an interface has been stable
// for `window` (spec 6.4: no allow window while a VPN is connecting), but an
// interface that stays up keeps its permits through unrelated network churn.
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
