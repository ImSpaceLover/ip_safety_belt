// IP Safety Belt - Windows network interface discovery.
#pragma once

#include <string>
#include <vector>

#include "core/network.hpp"

namespace ipsb::win {

// Enumerates adapters with GetAdaptersAddresses and marks which interfaces
// carry an IPv4/IPv6 default route (GetIpForwardTable2).
bool capture_network_snapshot(NetworkSnapshot& out, std::string* error);

// Host routes (/32, /128) to public addresses that leave through a
// non-tunnel interface. While a VPN is up these are almost always the routes
// to the VPN server, i.e. outer tunnel endpoints. Shown as suggestions only.
std::vector<IpAddress> tunnel_endpoint_candidates(const NetworkSnapshot& snapshot);

}  // namespace ipsb::win
