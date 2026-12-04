// IP Safety Belt - public IP detection over HTTPS (WinHTTP).
#pragma once

#include <optional>
#include <string>

#include "core/public_ip.hpp"

namespace ipsb::win {

struct PublicIpFetch {
    PublicIpObservation observation;  // .path is left Unknown; the caller classifies it
    // Addresses of the TCP connection WinHTTP actually used. The local
    // address identifies the egress interface of the check request.
    std::optional<IpAddress> local_address;
    std::optional<IpAddress> remote_address;
};

// Tries the default endpoints for `family` in order. Sends nothing but a
// plain HTTPS GET with a generic User-Agent (spec 13).
//
// With an empty `via_proxy` the request bypasses every proxy, so it shows the
// address of the route the OS picks (the ISP identity when that route is
// direct). With "host:port" it goes through that HTTP proxy instead and
// shows the address the proxy's traffic leaves from (e.g. a VPN server).
PublicIpFetch fetch_public_ip(AddressFamily family, unsigned timeout_ms = 5000, const std::string& via_proxy = {});

}  // namespace ipsb::win
