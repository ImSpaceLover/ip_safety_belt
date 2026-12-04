// Shared test fixtures: a laptop with Wi-Fi, a trusted WireGuard tunnel and an
// untrusted OpenVPN TAP adapter.
#pragma once

#include "core/network.hpp"

namespace fixtures {

inline constexpr std::uint64_t kWifiLuid = 0x47000001;
inline constexpr std::uint64_t kWireGuardLuid = 0x35000002;
inline constexpr std::uint64_t kTapLuid = 0x06000003;
inline constexpr std::uint64_t kLoopbackLuid = 0x18000004;

inline ipsb::InterfaceInfo wifi() {
    ipsb::InterfaceInfo i;
    i.guid = "{11111111-1111-1111-1111-111111111111}";
    i.luid = kWifiLuid;
    i.index = 12;
    i.alias = "Wi-Fi";
    i.description = "Intel(R) Wi-Fi 6 AX201 160MHz";
    i.if_type = ipsb::if_type::Ieee80211;
    i.oper_up = true;
    return i;
}

inline ipsb::InterfaceInfo wireguard() {
    ipsb::InterfaceInfo i;
    i.guid = "{22222222-2222-2222-2222-222222222222}";
    i.luid = kWireGuardLuid;
    i.index = 30;
    i.alias = "work-vpn";
    i.description = "WireGuard Tunnel";
    i.if_type = ipsb::if_type::PropVirtual;
    i.oper_up = true;
    return i;
}

inline ipsb::InterfaceInfo tap() {
    ipsb::InterfaceInfo i;
    i.guid = "{33333333-3333-3333-3333-333333333333}";
    i.luid = kTapLuid;
    i.index = 31;
    i.alias = "Ethernet 3";
    i.description = "TAP-Windows Adapter V9";
    i.if_type = ipsb::if_type::Ethernet;
    i.oper_up = true;
    return i;
}

inline ipsb::InterfaceInfo loopback() {
    ipsb::InterfaceInfo i;
    i.guid = "{44444444-4444-4444-4444-444444444444}";
    i.luid = kLoopbackLuid;
    i.alias = "Loopback Pseudo-Interface 1";
    i.description = "Software Loopback Interface 1";
    i.if_type = ipsb::if_type::Loopback;
    i.oper_up = true;
    return i;
}

inline ipsb::NetworkSnapshot snapshot() {
    ipsb::NetworkSnapshot s;
    s.interfaces = {wifi(), wireguard(), tap(), loopback()};
    return s;
}

inline ipsb::TrustStore trust_wireguard() {
    ipsb::TrustStore t;
    t.set_trusted(wireguard(), true, 100);
    return t;
}

}  // namespace fixtures
