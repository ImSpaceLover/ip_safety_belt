#include "platform/windows/win_routes.hpp"

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

RouteLookup lookup_route(const IpAddress& destination) {
    RouteLookup r;
    SOCKADDR_INET dest = to_sockaddr_inet(destination.unmapped());
    MIB_IPFORWARD_ROW2 row{};
    SOCKADDR_INET source{};
    DWORD rc = GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &row, &source);
    if (rc != NO_ERROR) {
        r.error = "GetBestRoute2 failed: " + error_message(rc);
        return r;
    }
    r.interface_luid = row.InterfaceLuid.Value;
    r.next_hop = from_sockaddr_inet(row.NextHop);
    r.source_address = from_sockaddr_inet(source);
    r.prefix_length = row.DestinationPrefix.PrefixLength;
    return r;
}

IpAddress default_probe(AddressFamily family) {
    // Public resolver addresses; only the routing table is consulted.
    return family == AddressFamily::V4 ? *IpAddress::parse("8.8.8.8") : *IpAddress::parse("2001:4860:4860::8888");
}

}  // namespace ipsb::win
