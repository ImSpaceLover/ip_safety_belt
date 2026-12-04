// IP Safety Belt - public IP detection over HTTPS (WinHTTP).
#pragma once

#include <optional>
#include <string>

#include "core/public_ip.hpp"

namespace ipsb::win {

struct PublicIpFetch {
    PublicIpObservation observation;  // .path is left Unknown; the caller classifies it
    // Endpoints of the connection WinHTTP used; local identifies the egress interface.
    std::optional<IpAddress> local_address;
    std::optional<IpAddress> remote_address;
};

// Tries the default endpoints for `family` in order; a plain GET with a generic User-Agent.
// Empty `via_proxy` bypasses all proxies (shows the OS route's address); "host:port" goes
// through that HTTP proxy (shows its exit address).
PublicIpFetch fetch_public_ip(AddressFamily family, unsigned timeout_ms = 5000, const std::string& via_proxy = {});

}  // namespace ipsb::win
