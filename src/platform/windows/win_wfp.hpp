// IP Safety Belt - Windows Filtering Platform enforcement (phase 3 prototype).
//
// Installs user-mode WFP filters at FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6 - no
// callout driver. For each BlockEntry of the plan, in a private sublayer:
//
//   weight 2  BLOCK   remote address == A
//   weight 10 PERMIT  remote address == A AND local interface == trusted LUID
//
// The session is DYNAMIC: every filter disappears when the process exits,
// crashes, or is killed, which restores normal connectivity (spec 12.12).
// The phase 4 service will switch to persistent + boot-time filters.
//
// Requires administrator rights.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "core/enforcement_plan.hpp"

namespace ipsb::win {

class WfpEnforcer {
public:
    WfpEnforcer() = default;
    ~WfpEnforcer();
    WfpEnforcer(const WfpEnforcer&) = delete;
    WfpEnforcer& operator=(const WfpEnforcer&) = delete;

    bool open(std::string* error);
    void close();  // removes every filter this process installed
    bool is_open() const { return engine_ != nullptr; }

    // Brings the installed filters in line with `desired` in one transaction.
    bool apply(const std::vector<BlockEntry>& desired, PlanDiff* diff, std::string* error);

    std::vector<BlockEntry> installed() const;
    std::size_t filter_count() const;

private:
    struct Installed {
        BlockEntry entry;
        std::vector<std::uint64_t> filter_ids;
    };
    bool add_entry(const BlockEntry& e, Installed& out, std::string* error);
    bool remove_entry(const Installed& i, std::string* error);

    void* engine_ = nullptr;
    std::map<IpAddress, Installed> installed_;
};

// Compares the hard-coded WFP GUIDs with the Windows SDK's (MSVC builds only).
// Returns an empty string on success, otherwise a description of mismatches.
std::string wfp_constants_selftest();

}  // namespace ipsb::win
