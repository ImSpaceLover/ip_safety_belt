// IP Safety Belt - address -> domain attribution cache built from DNS answers.
//
// Every address learned from DNS is stored together with the *resolution
// chains* that produced it. A chain starts at the name an application asked
// for (the root) and follows CNAMEs down to the owner of the A/AAAA record:
//
//     www.example.com -> example.com.cdn.net -> edge-12.cdn.net = 203.0.113.7
//
// Keeping whole chains lets the policy engine tell a CNAME hop of a
// configured domain (not "unrelated") apart from a genuinely different site
// that happens to share the same CDN address (ambiguous).
#pragma once

#include <chrono>
#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "core/dns_message.hpp"
#include "core/ip_address.hpp"

namespace ipsb {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

struct DnsCacheOptions {
    std::chrono::seconds min_ttl{10};
    std::chrono::seconds max_ttl{std::chrono::hours(24)};
    // Applications and the OS keep using answers for a while after the TTL
    // runs out (connection reuse, happy-eyeballs fallbacks, browser caches).
    // Within this window a mapping is still reported, but marked stale.
    std::chrono::seconds stale_grace{std::chrono::minutes(10)};
    std::size_t max_addresses = 100000;
    std::size_t max_chains_per_address = 64;
    std::size_t max_cname_depth = 16;
};

struct ResolutionChain {
    std::vector<std::string> names;  // names.front() = queried name, names.back() = address owner
    bool stale = false;
    std::string source;  // "dns-observed", "resolver-seed", ...
};

class DnsAttributionCache {
public:
    explicit DnsAttributionCache(DnsCacheOptions options = {});

    // Learns from a DNS response. Queries and failed responses are ignored.
    void ingest(const DnsMessage& message, TimePoint now, std::string_view source);

    // Learns a single name -> address mapping, e.g. from a local resolver call.
    void add_mapping(const std::string& name, const IpAddress& address, std::chrono::seconds ttl, TimePoint now,
                     std::string_view source);

    // All non-expired chains (including stale ones within the grace window)
    // that resolve to `address`. IPv4-mapped IPv6 addresses are unmapped.
    std::vector<ResolutionChain> lookup(const IpAddress& address, TimePoint now) const;

    // Addresses currently known for `name` (as root or anywhere in a chain).
    std::vector<IpAddress> addresses_for(std::string_view name, TimePoint now) const;

    // Every address with at least one live chain.
    std::vector<IpAddress> known_addresses(TimePoint now) const;

    void expire(TimePoint now);
    void clear();
    std::size_t address_count() const { return by_address_.size(); }

private:
    struct CnameEntry {
        std::string target;
        TimePoint expires;
    };
    struct ChainEntry {
        std::vector<std::string> names;
        TimePoint expires;
        std::string source;
    };

    std::chrono::seconds clamp_ttl(std::uint32_t ttl) const;
    bool alive(TimePoint expires, TimePoint now) const { return now <= expires + options_.stale_grace; }
    void record_address(const std::string& owner, const IpAddress& address, TimePoint expires, TimePoint now,
                        std::string_view source);

    DnsCacheOptions options_;
    std::unordered_map<std::string, CnameEntry> cnames_;  // alias -> target
    std::unordered_map<IpAddress, std::map<std::string, ChainEntry>> by_address_;  // root -> chain
};

}  // namespace ipsb
