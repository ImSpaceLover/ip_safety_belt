// IP Safety Belt - WFP enforcement at ALE_AUTH_CONNECT_V4/V6 (user mode, no callout driver).
// Per entry: weight 2 BLOCK remote == A; weight 10 PERMIT remote == A AND local LUID trusted.
// DYNAMIC session: all filters vanish if the process exits or is killed. Requires admin.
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
