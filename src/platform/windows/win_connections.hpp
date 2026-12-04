// IP Safety Belt - cutting open connections that lost their right to exist.
// ALE_AUTH_CONNECT only judges new connections. Changing WFP filters re-authorizes existing
// flows; IPv4 TCP is additionally reset via SetTcpEntry(DELETE_TCB). IPv6 has no user-mode
// equivalent and relies on re-authorization.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "core/enforcement_plan.hpp"
#include "core/network.hpp"

namespace ipsb::win {

struct OpenConnection {
    IpAddress local;
    std::uint16_t local_port = 0;
    IpAddress remote;
    std::uint16_t remote_port = 0;
    std::uint32_t pid = 0;
    std::uint64_t local_luid = 0;  // 0 when the local address belongs to no current interface
};

struct CutReport {
    std::vector<OpenConnection> cut;          // reset successfully
    std::vector<OpenConnection> uncuttable;   // IPv6: cannot be reset from user mode
    std::vector<std::string> errors;
};

// Resets every TCP connection to an address in `entries` whose local
// interface is not in `keep_luids` (trusted and operational right now).
CutReport cut_disallowed_connections(const std::vector<BlockEntry>& entries, const std::vector<std::uint64_t>& keep_luids,
                                     const NetworkSnapshot& snapshot);

}  // namespace ipsb::win
