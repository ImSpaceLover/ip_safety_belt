#include "core/dns_cache.hpp"

#include <algorithm>

#include "core/domain.hpp"

namespace ipsb {

DnsAttributionCache::DnsAttributionCache(DnsCacheOptions options) : options_(options) {}

std::chrono::seconds DnsAttributionCache::clamp_ttl(std::uint32_t ttl) const {
    auto t = std::chrono::seconds(ttl);
    if (t < options_.min_ttl) t = options_.min_ttl;
    if (t > options_.max_ttl) t = options_.max_ttl;
    return t;
}

void DnsAttributionCache::ingest(const DnsMessage& message, TimePoint now, std::string_view source) {
    if (!message.is_response || message.rcode != 0) return;

    for (const auto& a : message.answers) {
        if (a.type != dns_type::CNAME || a.cname_target.empty() || a.owner == a.cname_target) continue;
        cnames_[a.owner] = CnameEntry{a.cname_target, now + clamp_ttl(a.ttl)};
    }
    for (const auto& a : message.answers) {
        if (!a.address) continue;
        record_address(a.owner, *a.address, now + clamp_ttl(a.ttl), now, source);
    }
}

void DnsAttributionCache::add_mapping(const std::string& name, const IpAddress& address, std::chrono::seconds ttl,
                                      TimePoint now, std::string_view source) {
    auto n = normalize_observed_name(name);
    if (!n) return;
    auto clamped = clamp_ttl(static_cast<std::uint32_t>(std::max<long long>(0, ttl.count())));
    record_address(*n, address, now + clamped, now, source);
}

void DnsAttributionCache::record_address(const std::string& owner, const IpAddress& raw_address, TimePoint expires,
                                         TimePoint now, std::string_view source) {
    IpAddress address = raw_address.unmapped();

    // Reverse CNAME index restricted to live entries.
    std::unordered_map<std::string, std::vector<std::string>> aliases_of;
    for (const auto& [alias, entry] : cnames_) {
        if (alive(entry.expires, now)) aliases_of[entry.target].push_back(alias);
    }

    // Walk backwards from the owner to every root, carrying the chain and the
    // earliest expiry along the way. A chain is stored root-first.
    struct Partial {
        std::vector<std::string> reversed;  // owner first
        TimePoint expires;
    };
    std::vector<Partial> stack{{{owner}, expires}};
    std::vector<Partial> complete;
    while (!stack.empty() && complete.size() < options_.max_chains_per_address) {
        Partial p = std::move(stack.back());
        stack.pop_back();
        const std::string& head = p.reversed.back();
        auto it = aliases_of.find(head);
        bool extended = false;
        if (it != aliases_of.end() && p.reversed.size() <= options_.max_cname_depth) {
            for (const auto& alias : it->second) {
                if (std::find(p.reversed.begin(), p.reversed.end(), alias) != p.reversed.end()) continue;  // loop
                Partial q = p;
                q.reversed.push_back(alias);
                q.expires = std::min(q.expires, cnames_[alias].expires);
                stack.push_back(std::move(q));
                extended = true;
            }
        }
        if (!extended) complete.push_back(std::move(p));
    }

    if (by_address_.size() >= options_.max_addresses && !by_address_.count(address)) expire(now);
    if (by_address_.size() >= options_.max_addresses && !by_address_.count(address)) return;

    auto& chains = by_address_[address];
    for (auto& p : complete) {
        std::reverse(p.reversed.begin(), p.reversed.end());
        const std::string root = p.reversed.front();
        auto existing = chains.find(root);
        if (existing == chains.end() && chains.size() >= options_.max_chains_per_address) continue;
        if (existing != chains.end() && existing->second.expires > p.expires && existing->second.names == p.reversed)
            continue;  // keep the longer-lived identical chain
        chains[root] = ChainEntry{std::move(p.reversed), p.expires, std::string(source)};
    }
}

std::vector<ResolutionChain> DnsAttributionCache::lookup(const IpAddress& raw_address, TimePoint now) const {
    std::vector<ResolutionChain> out;
    auto it = by_address_.find(raw_address.unmapped());
    if (it == by_address_.end()) return out;
    for (const auto& [root, entry] : it->second) {
        if (!alive(entry.expires, now)) continue;
        out.push_back(ResolutionChain{entry.names, now > entry.expires, entry.source});
    }
    return out;
}

std::vector<IpAddress> DnsAttributionCache::addresses_for(std::string_view name, TimePoint now) const {
    std::vector<IpAddress> out;
    for (const auto& [address, chains] : by_address_) {
        for (const auto& [root, entry] : chains) {
            if (!alive(entry.expires, now)) continue;
            if (std::find(entry.names.begin(), entry.names.end(), name) != entry.names.end()) {
                out.push_back(address);
                break;
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<IpAddress> DnsAttributionCache::known_addresses(TimePoint now) const {
    std::vector<IpAddress> out;
    for (const auto& [address, chains] : by_address_) {
        for (const auto& [root, entry] : chains) {
            if (alive(entry.expires, now)) {
                out.push_back(address);
                break;
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

void DnsAttributionCache::expire(TimePoint now) {
    for (auto it = cnames_.begin(); it != cnames_.end();) {
        if (!alive(it->second.expires, now)) it = cnames_.erase(it);
        else ++it;
    }
    for (auto it = by_address_.begin(); it != by_address_.end();) {
        auto& chains = it->second;
        for (auto c = chains.begin(); c != chains.end();) {
            if (!alive(c->second.expires, now)) c = chains.erase(c);
            else ++c;
        }
        if (chains.empty()) it = by_address_.erase(it);
        else ++it;
    }
}

void DnsAttributionCache::clear() {
    cnames_.clear();
    by_address_.clear();
}

}  // namespace ipsb
