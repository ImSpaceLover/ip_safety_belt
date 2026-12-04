#include "core/network.hpp"

#include <algorithm>
#include <cctype>

namespace ipsb {

const char* to_string(InterfaceMedium m) {
    switch (m) {
        case InterfaceMedium::Ethernet: return "Ethernet";
        case InterfaceMedium::WiFi: return "Wi-Fi";
        case InterfaceMedium::Cellular: return "Cellular";
        case InterfaceMedium::Tunnel: return "Tunnel";
        case InterfaceMedium::Virtual: return "Virtual";
        case InterfaceMedium::Loopback: return "Loopback";
        case InterfaceMedium::Other: return "Other";
    }
    return "Other";
}

namespace {

std::string lower_copy(std::string_view s) {
    std::string out(s);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool contains_any(const std::string& haystack, std::initializer_list<const char*> needles) {
    for (const char* n : needles)
        if (haystack.find(n) != std::string::npos) return true;
    return false;
}

}  // namespace

InterfaceMedium InterfaceInfo::medium() const {
    switch (if_type) {
        case if_type::Loopback: return InterfaceMedium::Loopback;
        case if_type::Ieee80211: return InterfaceMedium::WiFi;
        case if_type::WwanPp:
        case if_type::WwanPp2: return InterfaceMedium::Cellular;
        case if_type::Tunnel:
        case if_type::Ppp: return InterfaceMedium::Tunnel;
        case if_type::PropVirtual: return InterfaceMedium::Virtual;
        case if_type::Ethernet:
            // TAP-style VPN drivers and hypervisor switches present as Ethernet.
            if (looks_like_vpn()) return InterfaceMedium::Tunnel;
            if (contains_any(lower_copy(description), {"hyper-v", "virtualbox", "vmware", "virtual"}))
                return InterfaceMedium::Virtual;
            return InterfaceMedium::Ethernet;
        default: return InterfaceMedium::Other;
    }
}

bool InterfaceInfo::looks_like_vpn() const {
    if (if_type == if_type::Tunnel || if_type == if_type::Ppp) return true;
    std::string d = lower_copy(description) + " " + lower_copy(alias);
    return contains_any(d, {"vpn", "tunnel", "wireguard", "wintun", "tap-windows", "openvpn", "tap adapter",
                            "anyconnect", "fortinet", "globalprotect", "pangp", "nordlynx", "tailscale",
                            "zerotier", "juniper", "pulse secure", "sonicwall", "ikev2", "l2tp", "pptp", "sstp"});
}

const InterfaceInfo* NetworkSnapshot::by_luid(std::uint64_t luid) const {
    for (const auto& i : interfaces)
        if (i.luid == luid) return &i;
    return nullptr;
}

const InterfaceInfo* NetworkSnapshot::by_guid(std::string_view guid) const {
    std::string g = canonical_guid(guid);
    if (g.empty()) return nullptr;
    for (const auto& i : interfaces)
        if (i.guid == g) return &i;
    return nullptr;
}

std::string canonical_guid(std::string_view text) {
    std::string_view s = text;
    if (s.size() == 38 && s.front() == '{' && s.back() == '}') s = s.substr(1, 36);
    if (s.size() != 36) return "";
    std::string out = "{";
    for (std::size_t i = 0; i < 36; ++i) {
        char c = s[i];
        bool dash_pos = (i == 8 || i == 13 || i == 18 || i == 23);
        if (dash_pos) {
            if (c != '-') return "";
            out.push_back('-');
            continue;
        }
        if (!std::isxdigit(static_cast<unsigned char>(c))) return "";
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    out.push_back('}');
    return out;
}

void TrustStore::set_trusted(const InterfaceInfo& iface, bool trusted, std::int64_t now_unix) {
    if (auto* existing = find(iface.guid)) {
        existing->trusted = trusted;
        existing->alias = iface.alias;
        existing->description = iface.description;
        existing->if_type = iface.if_type;
        existing->updated_unix = now_unix;
        return;
    }
    TrustedInterface r;
    r.guid = canonical_guid(iface.guid);
    r.alias = iface.alias;
    r.description = iface.description;
    r.if_type = iface.if_type;
    r.trusted = trusted;
    r.created_unix = r.updated_unix = now_unix;
    if (r.guid.empty()) return;
    records_.push_back(std::move(r));
}

bool TrustStore::remove(std::string_view guid) {
    std::string g = canonical_guid(guid);
    auto it = std::find_if(records_.begin(), records_.end(), [&](const TrustedInterface& r) { return r.guid == g; });
    if (it == records_.end()) return false;
    records_.erase(it);
    return true;
}

void TrustStore::upsert(TrustedInterface record) {
    record.guid = canonical_guid(record.guid);
    if (record.guid.empty()) return;
    if (auto* existing = find(record.guid)) {
        *existing = std::move(record);
        return;
    }
    records_.push_back(std::move(record));
}

const TrustedInterface* TrustStore::find(std::string_view guid) const {
    std::string g = canonical_guid(guid);
    for (const auto& r : records_)
        if (r.guid == g) return &r;
    return nullptr;
}

TrustedInterface* TrustStore::find(std::string_view guid) {
    std::string g = canonical_guid(guid);
    for (auto& r : records_)
        if (r.guid == g) return &r;
    return nullptr;
}

TrustStore::Check TrustStore::check(const InterfaceInfo& iface) const {
    const auto* r = find(iface.guid);
    if (!r || !r->trusted) return Check::NotTrusted;
    if (r->description != iface.description || r->if_type != iface.if_type) return Check::IdentityMismatch;
    if (!iface.oper_up) return Check::NotOperational;
    return Check::Trusted;
}

std::vector<IpAddress> TrustStore::tunnel_endpoints() const {
    std::vector<IpAddress> out;
    for (const auto& r : records_)
        if (r.trusted) out.insert(out.end(), r.tunnel_endpoints.begin(), r.tunnel_endpoints.end());
    return out;
}

const char* to_string(RouteClass c) {
    switch (c) {
        case RouteClass::TrustedVpn: return "trusted-vpn";
        case RouteClass::Direct: return "direct";
        case RouteClass::UntrustedVpn: return "untrusted-vpn";
        case RouteClass::OtherNonTrusted: return "other-non-trusted";
        case RouteClass::Unknown: return "unknown";
    }
    return "unknown";
}

RouteVerdict classify_egress(std::optional<std::uint64_t> egress_luid, const NetworkSnapshot& snapshot,
                             const TrustStore& trust) {
    RouteVerdict v;
    if (!egress_luid) {
        v.reason = "the operating system returned no route for this destination";
        return v;
    }
    v.iface = snapshot.by_luid(*egress_luid);
    if (!v.iface) {
        v.reason = "the selected interface is not in the current interface snapshot (network is changing)";
        return v;
    }
    const auto& i = *v.iface;
    switch (trust.check(i)) {
        case TrustStore::Check::Trusted:
            v.route = RouteClass::TrustedVpn;
            v.reason = "route selects trusted interface '" + i.alias + "'";
            return v;
        case TrustStore::Check::NotOperational:
            v.route = RouteClass::OtherNonTrusted;
            v.reason = "trusted interface '" + i.alias + "' is not operational; trust is not granted";
            return v;
        case TrustStore::Check::IdentityMismatch:
            v.route = RouteClass::UntrustedVpn;
            v.reason = "interface '" + i.alias +
                       "' has a trusted GUID but a different adapter description/type; re-confirm trust";
            return v;
        case TrustStore::Check::NotTrusted: break;
    }
    switch (i.medium()) {
        case InterfaceMedium::Ethernet:
        case InterfaceMedium::WiFi:
        case InterfaceMedium::Cellular:
            v.route = RouteClass::Direct;
            v.reason = "route selects physical interface '" + i.alias + "' (direct ISP path)";
            return v;
        case InterfaceMedium::Tunnel:
            v.route = RouteClass::UntrustedVpn;
            v.reason = "route selects tunnel interface '" + i.alias + "', which is not marked trusted";
            return v;
        case InterfaceMedium::Loopback:
            v.route = RouteClass::Unknown;
            v.reason = "route selects the loopback interface";
            return v;
        case InterfaceMedium::Virtual:
            if (i.looks_like_vpn()) {
                v.route = RouteClass::UntrustedVpn;
                v.reason = "route selects virtual VPN interface '" + i.alias + "', which is not marked trusted";
            } else {
                // e.g. a Hyper-V external switch: the host's real uplink.
                v.route = RouteClass::Direct;
                v.reason = "route selects virtual switch interface '" + i.alias + "' (treated as the direct path)";
            }
            return v;
        case InterfaceMedium::Other:
            v.route = RouteClass::OtherNonTrusted;
            v.reason = "route selects interface '" + i.alias + "', which is not marked trusted";
            return v;
    }
    return v;
}

const char* to_string(ConnectionStatus s) {
    switch (s) {
        case ConnectionStatus::Connecting: return "connecting";
        case ConnectionStatus::TrustedVpnActive: return "trusted-vpn-active";
        case ConnectionStatus::TrustedVpnPartial: return "trusted-vpn-partial";
        case ConnectionStatus::TrustedVpnSplit: return "trusted-vpn-split-tunnel";
        case ConnectionStatus::Direct: return "direct";
        case ConnectionStatus::UntrustedVpn: return "untrusted-vpn";
        case ConnectionStatus::RouteUnknown: return "route-unknown";
        case ConnectionStatus::Offline: return "offline";
    }
    return "route-unknown";
}

std::string describe(ConnectionStatus s) {
    switch (s) {
        case ConnectionStatus::Connecting: return "Connecting - network changed, waiting for routes to settle";
        case ConnectionStatus::TrustedVpnActive: return "Trusted VPN active";
        case ConnectionStatus::TrustedVpnPartial:
            return "Trusted VPN active for one address family only; the other uses a non-trusted route";
        case ConnectionStatus::TrustedVpnSplit:
            return "Trusted VPN connected (split tunnel); decided per destination";
        case ConnectionStatus::Direct: return "Direct connection";
        case ConnectionStatus::UntrustedVpn: return "Untrusted VPN";
        case ConnectionStatus::RouteUnknown: return "Route unknown";
        case ConnectionStatus::Offline: return "Offline";
    }
    return "Route unknown";
}

ConnectionSummary summarize_connection(const NetworkSnapshot& snapshot, const TrustStore& trust,
                                       std::optional<std::uint64_t> default_egress_v4,
                                       std::optional<std::uint64_t> default_egress_v6, bool settling) {
    ConnectionSummary s;
    if (default_egress_v4) s.ipv4 = classify_egress(default_egress_v4, snapshot, trust);
    if (default_egress_v6) s.ipv6 = classify_egress(default_egress_v6, snapshot, trust);
    for (const auto& i : snapshot.interfaces)
        if (trust.check(i) == TrustStore::Check::Trusted) s.trusted_vpn_operational = true;

    if (settling) {
        s.status = ConnectionStatus::Connecting;
        return s;
    }

    std::vector<RouteClass> present;
    if (default_egress_v4) present.push_back(s.ipv4.route);
    if (default_egress_v6) present.push_back(s.ipv6.route);
    if (present.empty()) {
        s.status = ConnectionStatus::Offline;
        s.detail = "no default route for IPv4 or IPv6";
        return s;
    }
    auto count = [&](RouteClass c) { return std::count(present.begin(), present.end(), c); };
    auto trusted = count(RouteClass::TrustedVpn);

    if (trusted == static_cast<std::ptrdiff_t>(present.size())) {
        s.status = ConnectionStatus::TrustedVpnActive;
    } else if (trusted > 0) {
        s.status = ConnectionStatus::TrustedVpnPartial;
        s.detail = (s.ipv4.route == RouteClass::TrustedVpn ? "IPv6" : "IPv4") +
                   std::string(" default route does not use the trusted VPN; configured domains stay blocked on it");
    } else if (count(RouteClass::Unknown) > 0) {
        s.status = ConnectionStatus::RouteUnknown;
    } else if (s.trusted_vpn_operational) {
        s.status = ConnectionStatus::TrustedVpnSplit;
    } else if (count(RouteClass::UntrustedVpn) > 0) {
        s.status = ConnectionStatus::UntrustedVpn;
    } else if (count(RouteClass::Direct) > 0) {
        s.status = ConnectionStatus::Direct;
    } else {
        // Default route uses some other non-trusted interface (e.g. a bridge).
        s.status = ConnectionStatus::Direct;
        s.detail = "default route uses a non-trusted interface that is not a physical adapter";
    }
    return s;
}

}  // namespace ipsb
