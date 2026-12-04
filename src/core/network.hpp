// IP Safety Belt - network interfaces, trusted-interface store, and route
// classification. Everything here is platform-neutral; the Windows layer
// fills InterfaceInfo from GetAdaptersAddresses / GetIpForwardTable2 and
// answers "which interface does the route to X use" with GetBestRoute2.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/ip_address.hpp"

namespace ipsb {

// IANA ifType values used by Windows (ipifcons.h).
namespace if_type {
inline constexpr std::uint32_t Other = 1;
inline constexpr std::uint32_t Ethernet = 6;
inline constexpr std::uint32_t Ppp = 23;
inline constexpr std::uint32_t Loopback = 24;
inline constexpr std::uint32_t PropVirtual = 53;
inline constexpr std::uint32_t Ieee80211 = 71;
inline constexpr std::uint32_t Tunnel = 131;
inline constexpr std::uint32_t Ieee1394 = 144;
inline constexpr std::uint32_t WwanPp = 243;
inline constexpr std::uint32_t WwanPp2 = 244;
}  // namespace if_type

enum class InterfaceMedium { Ethernet, WiFi, Cellular, Tunnel, Virtual, Loopback, Other };
const char* to_string(InterfaceMedium medium);

struct InterfaceInfo {
    std::string guid;  // canonical "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"
    std::uint64_t luid = 0;
    std::uint32_t index = 0;       // IPv4 interface index (runtime reference only)
    std::uint32_t ipv6_index = 0;  // IPv6 interface index (runtime reference only)
    std::string alias;             // friendly name, e.g. "Wi-Fi" (user-renamable)
    std::string description;       // driver description, e.g. "WireGuard Tunnel"
    std::uint32_t if_type = 0;
    std::uint32_t tunnel_type = 0;
    bool oper_up = false;
    std::string physical_address;
    std::vector<IpAddress> unicast;
    std::vector<IpAddress> gateways;
    std::vector<IpAddress> dns_servers;
    bool default_route_v4 = false;
    bool default_route_v6 = false;

    InterfaceMedium medium() const;
    // Display heuristic ONLY. It is never used to grant trust (spec 6.3).
    bool looks_like_vpn() const;
};

struct NetworkSnapshot {
    std::vector<InterfaceInfo> interfaces;
    std::uint64_t generation = 0;

    const InterfaceInfo* by_luid(std::uint64_t luid) const;
    const InterfaceInfo* by_guid(std::string_view guid) const;
};

// Returns "{UPPER-CASE-GUID}" or "" when the text is not a GUID.
std::string canonical_guid(std::string_view text);

struct TrustedInterface {
    std::string guid;          // primary identity
    std::string alias;         // informational; may change without affecting trust
    std::string description;   // checked: a different adapter behind the same GUID is not trusted
    std::uint32_t if_type = 0; // checked as part of the identity
    // Optional VPN server addresses. Used to recognise the outer tunnel
    // transport so it is never filtered, and shown to the user.
    std::vector<IpAddress> tunnel_endpoints;
    bool trusted = true;
    std::int64_t created_unix = 0;
    std::int64_t updated_unix = 0;
};

class TrustStore {
public:
    // Marks an interface trusted/untrusted, capturing its identity.
    void set_trusted(const InterfaceInfo& iface, bool trusted, std::int64_t now_unix);
    bool remove(std::string_view guid);
    void upsert(TrustedInterface record);  // used when loading persisted state
    const TrustedInterface* find(std::string_view guid) const;
    TrustedInterface* find(std::string_view guid);
    const std::vector<TrustedInterface>& all() const { return records_; }

    enum class Check { NotTrusted, Trusted, NotOperational, IdentityMismatch };
    // Interface-level part of spec 6.3 (items 1 and 2). Item 3, "the route
    // for the destination selects it", is checked per flow by classify_egress.
    Check check(const InterfaceInfo& iface) const;

    std::vector<IpAddress> tunnel_endpoints() const;

private:
    std::vector<TrustedInterface> records_;
};

enum class RouteClass { TrustedVpn, Direct, UntrustedVpn, OtherNonTrusted, Unknown };
const char* to_string(RouteClass c);

struct RouteVerdict {
    RouteClass route = RouteClass::Unknown;
    const InterfaceInfo* iface = nullptr;
    std::string reason;
};

// Classifies the interface that the OS route selects for one destination.
RouteVerdict classify_egress(std::optional<std::uint64_t> egress_luid, const NetworkSnapshot& snapshot,
                             const TrustStore& trust);

enum class ConnectionStatus {
    Connecting,        // network changed recently; trust withheld until it settles
    TrustedVpnActive,  // default routes use a trusted VPN interface
    TrustedVpnPartial, // trusted VPN carries one address family, the other goes direct
    TrustedVpnSplit,   // trusted VPN up but default route is direct (split tunnel)
    Direct,
    UntrustedVpn,
    RouteUnknown,
    Offline,
};
const char* to_string(ConnectionStatus s);
std::string describe(ConnectionStatus s);

struct ConnectionSummary {
    ConnectionStatus status = ConnectionStatus::RouteUnknown;
    RouteVerdict ipv4;  // default-route egress for IPv4
    RouteVerdict ipv6;  // default-route egress for IPv6
    bool trusted_vpn_operational = false;
    std::string detail;
};

// default_egress_* are the interfaces the OS selects for a public test
// destination of each family (no packet is sent to determine this).
ConnectionSummary summarize_connection(const NetworkSnapshot& snapshot, const TrustStore& trust,
                                       std::optional<std::uint64_t> default_egress_v4,
                                       std::optional<std::uint64_t> default_egress_v6, bool settling);

}  // namespace ipsb
