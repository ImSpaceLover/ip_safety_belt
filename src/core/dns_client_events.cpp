#include "core/dns_client_events.hpp"

#include "core/domain.hpp"

namespace ipsb {

namespace {

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\0')) s.remove_suffix(1);
    return s;
}

}  // namespace

std::optional<DnsMessage> dns_message_from_client_event(std::string_view query_name, std::uint32_t query_status,
                                                        std::string_view query_results,
                                                        std::chrono::seconds assumed_ttl) {
    if (query_status != 0) return std::nullopt;
    auto qname = normalize_observed_name(trim(query_name));
    if (!qname) return std::nullopt;

    DnsMessage m;
    m.is_response = true;
    m.questions.push_back({*qname, dns_type::A});
    const auto ttl = static_cast<std::uint32_t>(assumed_ttl.count() < 0 ? 0 : assumed_ttl.count());

    std::string owner = *qname;
    bool any_address = false;
    std::size_t pos = 0;
    while (pos < query_results.size()) {
        std::size_t end = query_results.find(';', pos);
        if (end == std::string_view::npos) end = query_results.size();
        std::string_view token = trim(query_results.substr(pos, end - pos));
        pos = end + 1;
        if (token.empty()) continue;

        if (token.substr(0, 5) == "type:") {
            // "type:  5 target.name" -> CNAME hop; other record types are ignored.
            std::string_view rest = trim(token.substr(5));
            std::size_t sp = rest.find(' ');
            if (sp == std::string_view::npos) continue;
            std::string_view type = rest.substr(0, sp);
            std::string_view name = trim(rest.substr(sp + 1));
            if (type != "5") continue;
            auto target = normalize_observed_name(name);
            if (!target || *target == owner) continue;
            DnsAnswer a;
            a.owner = owner;
            a.type = dns_type::CNAME;
            a.ttl = ttl;
            a.cname_target = *target;
            m.answers.push_back(a);
            owner = *target;
            continue;
        }
        if (auto ip = IpAddress::parse(token)) {
            IpAddress addr = ip->unmapped();
            if (addr.is_unspecified()) continue;
            DnsAnswer a;
            a.owner = owner;
            a.type = addr.is_v4() ? dns_type::A : dns_type::AAAA;
            a.ttl = ttl;
            a.address = addr;
            m.answers.push_back(a);
            any_address = true;
        }
    }
    if (!any_address) return std::nullopt;
    return m;
}

}  // namespace ipsb
