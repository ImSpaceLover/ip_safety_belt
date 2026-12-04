#include "core/network.hpp"
#include "fixtures.hpp"
#include "test_framework.hpp"

using namespace ipsb;
using namespace fixtures;

TEST(guid_canonicalization) {
    CHECK_EQ(canonical_guid("{abcdef01-2345-6789-abcd-ef0123456789}"), "{ABCDEF01-2345-6789-ABCD-EF0123456789}");
    CHECK_EQ(canonical_guid("abcdef01-2345-6789-abcd-ef0123456789"), "{ABCDEF01-2345-6789-ABCD-EF0123456789}");
    CHECK_EQ(canonical_guid("abcdef01-2345-6789-abcd-ef012345678"), "");
    CHECK_EQ(canonical_guid("{zbcdef01-2345-6789-abcd-ef0123456789}"), "");
}

TEST(medium_detection_is_display_only) {
    CHECK(wifi().medium() == InterfaceMedium::WiFi);
    CHECK(tap().medium() == InterfaceMedium::Tunnel);  // TAP presents as Ethernet
    CHECK(wireguard().looks_like_vpn());
    CHECK(!wifi().looks_like_vpn());
}

TEST(vpn_named_adapter_is_not_trusted_automatically) {
    auto snap = snapshot();
    TrustStore empty;
    auto v = classify_egress(kWireGuardLuid, snap, empty);
    CHECK(v.route == RouteClass::UntrustedVpn);
    v = classify_egress(kTapLuid, snap, empty);
    CHECK(v.route == RouteClass::UntrustedVpn);
}

TEST(trusted_interface_requires_operational_state) {
    auto snap = snapshot();
    auto trust = trust_wireguard();
    CHECK(classify_egress(kWireGuardLuid, snap, trust).route == RouteClass::TrustedVpn);
    snap.interfaces[1].oper_up = false;
    CHECK(classify_egress(kWireGuardLuid, snap, trust).route != RouteClass::TrustedVpn);
}

TEST(trusted_guid_with_different_adapter_identity_is_rejected) {
    auto snap = snapshot();
    auto trust = trust_wireguard();
    snap.interfaces[1].description = "Some Other Virtual Adapter";
    auto v = classify_egress(kWireGuardLuid, snap, trust);
    CHECK(v.route == RouteClass::UntrustedVpn);
    // Renaming the adapter (alias) does not affect trust.
    snap = snapshot();
    snap.interfaces[1].alias = "renamed";
    CHECK(classify_egress(kWireGuardLuid, snap, trust).route == RouteClass::TrustedVpn);
}

TEST(route_unknown_cases) {
    auto snap = snapshot();
    auto trust = trust_wireguard();
    CHECK(classify_egress(std::nullopt, snap, trust).route == RouteClass::Unknown);
    CHECK(classify_egress(0xdead, snap, trust).route == RouteClass::Unknown);
    CHECK(classify_egress(kLoopbackLuid, snap, trust).route == RouteClass::Unknown);
    CHECK(classify_egress(kWifiLuid, snap, trust).route == RouteClass::Direct);
}

TEST(connection_summary_states) {
    auto snap = snapshot();
    auto trust = trust_wireguard();
    CHECK(summarize_connection(snap, trust, kWifiLuid, kWifiLuid, false).status == ConnectionStatus::TrustedVpnSplit);
    CHECK(summarize_connection(snap, trust, kWireGuardLuid, kWireGuardLuid, false).status ==
          ConnectionStatus::TrustedVpnActive);
    CHECK(summarize_connection(snap, trust, kWireGuardLuid, std::nullopt, false).status ==
          ConnectionStatus::TrustedVpnActive);
    CHECK(summarize_connection(snap, trust, kWireGuardLuid, kWifiLuid, false).status ==
          ConnectionStatus::TrustedVpnPartial);
    CHECK(summarize_connection(snap, trust, kWireGuardLuid, kWireGuardLuid, true).status ==
          ConnectionStatus::Connecting);
    CHECK(summarize_connection(snap, trust, std::nullopt, std::nullopt, false).status == ConnectionStatus::Offline);

    TrustStore none;
    CHECK(summarize_connection(snap, none, kWifiLuid, std::nullopt, false).status == ConnectionStatus::Direct);
    CHECK(summarize_connection(snap, none, kTapLuid, std::nullopt, false).status == ConnectionStatus::UntrustedVpn);
    snap.interfaces[1].oper_up = false;
    CHECK(summarize_connection(snap, trust, kWifiLuid, std::nullopt, false).status == ConnectionStatus::Direct);
}
