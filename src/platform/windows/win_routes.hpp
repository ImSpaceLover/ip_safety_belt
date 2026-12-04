// IP Safety Belt - per-destination route lookup.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "core/ip_address.hpp"

namespace ipsb::win {

struct RouteLookup {
    std::optional<std::uint64_t> interface_luid;
    std::optional<IpAddress> next_hop;
    std::optional<IpAddress> source_address;
    unsigned prefix_length = 0;
    std::string error;
};

// Asks the IP stack which route (and therefore which interface) it would use
// for `destination`, via GetBestRoute2. No packet is sent.
RouteLookup lookup_route(const IpAddress& destination);

// Probe destinations used to find the default-route egress per family.
IpAddress default_probe(AddressFamily family);

}  // namespace ipsb::win
