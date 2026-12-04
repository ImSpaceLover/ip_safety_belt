#include "core/public_ip.hpp"

namespace ipsb {

const std::vector<PublicIpEndpoint>& default_public_ip_endpoints(AddressFamily family) {
    static const std::vector<PublicIpEndpoint> v4 = {
        {"api.ipify.org", "/", AddressFamily::V4},
        {"ipv4.icanhazip.com", "/", AddressFamily::V4},
    };
    static const std::vector<PublicIpEndpoint> v6 = {
        {"api6.ipify.org", "/", AddressFamily::V6},
        {"ipv6.icanhazip.com", "/", AddressFamily::V6},
    };
    return family == AddressFamily::V4 ? v4 : v6;
}

std::optional<IpAddress> parse_public_ip_response(std::string_view body, AddressFamily expected) {
    auto is_space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!body.empty() && is_space(body.front())) body.remove_prefix(1);
    while (!body.empty() && is_space(body.back())) body.remove_suffix(1);
    if (body.empty() || body.size() > 45) return std::nullopt;
    auto ip = IpAddress::parse(body);
    if (!ip) return std::nullopt;
    IpAddress a = ip->unmapped();
    if (a.family() != expected) return std::nullopt;
    if (!a.is_global_unicast()) return std::nullopt;
    return a;
}

std::optional<PublicIpChange> PublicIpTracker::record(const PublicIpObservation& obs) {
    history_.push_back(obs);
    while (history_.size() > history_limit_) history_.pop_front();
    if (!obs.address) return std::nullopt;

    Slot& s = slot(obs.family);
    s.last_success = obs.unix_time;
    std::optional<PublicIpChange> change;
    if (!s.current || *s.current != *obs.address) {
        PublicIpChange c;
        c.family = obs.family;
        c.previous = s.current;
        c.current = *obs.address;
        c.path = obs.path;
        change = c;
    }
    s.current = obs.address;

    if (obs.path == RouteClass::Direct) {
        std::optional<IpAddress> old_direct = s.direct;
        s.direct = obs.address;
        if (old_direct && *old_direct != *obs.address) {
            // Report the ISP-identity change against the old ISP address,
            // even if a VPN observation sat in between.
            change = PublicIpChange{obs.family, old_direct, *obs.address, obs.path, true};
        }
    }
    return change;
}

}  // namespace ipsb
