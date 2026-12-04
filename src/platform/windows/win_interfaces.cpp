#include "platform/windows/win_interfaces.hpp"

#include <algorithm>
#include <vector>

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

bool capture_network_snapshot(NetworkSnapshot& out, std::string* error) {
    static std::uint64_t generation = 0;
    out = NetworkSnapshot{};

    const ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_ANYCAST;
    ULONG size = 32 * 1024;
    std::vector<unsigned char> buffer;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 4 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(size);
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                  reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
    }
    if (rc == ERROR_NO_DATA) {
        out.generation = ++generation;
        return true;
    }
    if (rc != NO_ERROR) {
        if (error) *error = "GetAdaptersAddresses failed: " + error_message(rc);
        return false;
    }

    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); a; a = a->Next) {
        InterfaceInfo i;
        i.guid = canonical_guid(a->AdapterName ? a->AdapterName : "");
        i.luid = a->Luid.Value;
        i.index = a->IfIndex;
        i.ipv6_index = a->Ipv6IfIndex;
        i.alias = a->FriendlyName ? to_utf8(a->FriendlyName) : std::string();
        i.description = a->Description ? to_utf8(a->Description) : std::string();
        i.if_type = a->IfType;
        i.tunnel_type = static_cast<std::uint32_t>(a->TunnelType);
        i.oper_up = a->OperStatus == IfOperStatusUp;
        i.physical_address = format_mac(a->PhysicalAddress, a->PhysicalAddressLength);
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next)
            if (auto ip = from_sockaddr(u->Address.lpSockaddr)) i.unicast.push_back(*ip);
        for (auto* g = a->FirstGatewayAddress; g; g = g->Next)
            if (auto ip = from_sockaddr(g->Address.lpSockaddr)) i.gateways.push_back(*ip);
        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next)
            if (auto ip = from_sockaddr(d->Address.lpSockaddr)) i.dns_servers.push_back(*ip);
        out.interfaces.push_back(std::move(i));
    }

    MIB_IPFORWARD_TABLE2* table = nullptr;
    if (GetIpForwardTable2(AF_UNSPEC, &table) == NO_ERROR && table) {
        for (ULONG k = 0; k < table->NumEntries; ++k) {
            const auto& row = table->Table[k];
            if (row.DestinationPrefix.PrefixLength != 0) continue;
            for (auto& i : out.interfaces) {
                if (i.luid != row.InterfaceLuid.Value) continue;
                if (row.DestinationPrefix.Prefix.si_family == AF_INET) i.default_route_v4 = true;
                if (row.DestinationPrefix.Prefix.si_family == AF_INET6) i.default_route_v6 = true;
            }
        }
        FreeMibTable(table);
    }

    out.generation = ++generation;
    return true;
}

std::vector<IpAddress> tunnel_endpoint_candidates(const NetworkSnapshot& snapshot) {
    std::vector<IpAddress> out;
    bool tunnel_up = std::any_of(snapshot.interfaces.begin(), snapshot.interfaces.end(), [](const InterfaceInfo& i) {
        return i.oper_up && (i.looks_like_vpn() || i.medium() == InterfaceMedium::Tunnel);
    });
    if (!tunnel_up) return out;

    MIB_IPFORWARD_TABLE2* table = nullptr;
    if (GetIpForwardTable2(AF_UNSPEC, &table) != NO_ERROR || !table) return out;
    for (ULONG k = 0; k < table->NumEntries; ++k) {
        const auto& row = table->Table[k];
        auto family = row.DestinationPrefix.Prefix.si_family;
        UINT8 full = family == AF_INET ? 32 : 128;
        if (row.DestinationPrefix.PrefixLength != full) continue;
        const auto* iface = snapshot.by_luid(row.InterfaceLuid.Value);
        if (!iface || iface->looks_like_vpn() || iface->medium() == InterfaceMedium::Loopback) continue;
        auto ip = from_sockaddr_inet(row.DestinationPrefix.Prefix);
        auto hop = from_sockaddr_inet(row.NextHop);
        // A host route through a gateway (not an on-link /32 for a local address).
        if (!ip || !ip->is_global_unicast() || !hop || hop->is_unspecified()) continue;
        if (std::find(out.begin(), out.end(), *ip) == out.end()) out.push_back(*ip);
    }
    FreeMibTable(table);
    return out;
}

}  // namespace ipsb::win
