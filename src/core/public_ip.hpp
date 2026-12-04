// IP Safety Belt - public IP detection bookkeeping (spec section 4).
//
// The HTTPS fetch itself is platform code (WinHTTP on Windows). This module
// owns the endpoint list, response validation, history, and change detection.
#pragma once

#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "core/ip_address.hpp"
#include "core/network.hpp"

namespace ipsb {

struct PublicIpEndpoint {
    std::string host;
    std::string path;
    AddressFamily family;  // the endpoint only answers over this family
};

// Family-specific HTTPS endpoints, tried in order.
const std::vector<PublicIpEndpoint>& default_public_ip_endpoints(AddressFamily family);

// Validates a plain-text response body: one address of the expected family.
std::optional<IpAddress> parse_public_ip_response(std::string_view body, AddressFamily expected);

struct PublicIpObservation {
    AddressFamily family = AddressFamily::V4;
    std::optional<IpAddress> address;  // empty on failure
    std::string source;                // endpoint host
    std::string error;
    std::int64_t unix_time = 0;
    // Route class of the path the check request used. Only observations made
    // over RouteClass::Direct describe the ISP identity.
    RouteClass path = RouteClass::Unknown;
};

struct PublicIpChange {
    AddressFamily family = AddressFamily::V4;
    std::optional<IpAddress> previous;
    IpAddress current;
    RouteClass path = RouteClass::Unknown;
    bool direct_identity_changed = false;  // the ISP (direct path) address changed
};

class PublicIpTracker {
public:
    explicit PublicIpTracker(std::size_t history_limit = 500) : history_limit_(history_limit) {}

    // Records an observation; returns a change when the address differs from
    // the previous successful observation of the same family.
    std::optional<PublicIpChange> record(const PublicIpObservation& obs);

    std::optional<IpAddress> current(AddressFamily f) const { return slot(f).current; }
    std::optional<IpAddress> direct(AddressFamily f) const { return slot(f).direct; }
    std::optional<std::int64_t> last_success_unix(AddressFamily f) const { return slot(f).last_success; }
    const std::deque<PublicIpObservation>& history() const { return history_; }

private:
    struct Slot {
        std::optional<IpAddress> current;
        std::optional<IpAddress> direct;
        std::optional<std::int64_t> last_success;
    };
    Slot& slot(AddressFamily f) { return f == AddressFamily::V4 ? v4_ : v6_; }
    const Slot& slot(AddressFamily f) const { return f == AddressFamily::V4 ? v4_ : v6_; }

    Slot v4_, v6_;
    std::deque<PublicIpObservation> history_;
    std::size_t history_limit_;
};

}  // namespace ipsb
