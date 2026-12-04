// IP Safety Belt - cutting open connections that lost their right to exist.
//
// WFP at ALE_AUTH_CONNECT only judges NEW connections. When a trusted VPN is
// disabled (or a rule starts applying), connections that are already open to
// a configured domain's address must be cut as well:
//
//   * IPv4 TCP: reset with SetTcpEntry(MIB_TCP_STATE_DELETE_TCB). The
//     application sees an immediate "connection reset".
//   * IPv6 TCP and UDP (e.g. QUIC): Windows has no supported API to reset
//     them. They are reported; their packets are left to WFP re-authorization
//     of existing flows, which happens when the filter set changes.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "core/enforcement_plan.hpp"
#include "core/network.hpp"

namespace isb::win {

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

}  // namespace isb::win
