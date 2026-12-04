#include "core/state_store.hpp"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <sstream>

namespace ipsb {

namespace {

constexpr const char* kHeader = "ipsb-state 1";

std::string encode(std::string_view s) {
    std::string out;
    for (unsigned char c : s) {
        if (c <= 0x20 || c == '%' || c == '=' || c == 0x7f) {
            char buf[4];
            std::snprintf(buf, sizeof buf, "%%%02X", c);
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string decode(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            auto hex = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return -1;
            };
            int hi = hex(s[i + 1]), lo = hex(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>(hi * 16 + lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::map<std::string, std::string> parse_fields(std::string_view line) {
    std::map<std::string, std::string> f;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && line[i] == ' ') ++i;
        std::size_t end = line.find(' ', i);
        if (end == std::string_view::npos) end = line.size();
        std::string_view token = line.substr(i, end - i);
        if (auto eq = token.find('='); eq != std::string_view::npos)
            f[std::string(token.substr(0, eq))] = decode(token.substr(eq + 1));
        i = end;
    }
    return f;
}

std::int64_t to_i64(const std::string& s) { return s.empty() ? 0 : std::strtoll(s.c_str(), nullptr, 10); }

const char* policy_name(UncertaintyPolicy p) { return p == UncertaintyPolicy::Block ? "block" : "log"; }
UncertaintyPolicy policy_from(const std::string& s) {
    return s == "block" ? UncertaintyPolicy::Block : UncertaintyPolicy::LogAndLeaveUntouched;
}

}  // namespace

std::string serialize_state(const AppState& state) {
    std::ostringstream o;
    o << kHeader << "\n";
    o << "settings filtering_enabled=" << (state.settings.filtering_enabled ? 1 : 0)
      << " ambiguous_domain=" << policy_name(state.settings.ambiguous_domain)
      << " unknown_route=" << policy_name(state.settings.unknown_route) << "\n";
    for (const auto& r : state.rules.all()) {
        o << "rule id=" << r.id << " domain=" << encode(r.domain) << " match=" << to_string(r.match)
          << " enabled=" << (r.enabled ? 1 : 0) << " isp_ipv4=" << (r.isp_ipv4 ? r.isp_ipv4->to_string() : "")
          << " isp_ipv6=" << (r.isp_ipv6 ? r.isp_ipv6->to_string() : "") << " created=" << r.created_unix
          << " updated=" << r.updated_unix << "\n";
    }
    for (const auto& t : state.trust.all()) {
        std::string endpoints;
        for (const auto& e : t.tunnel_endpoints) {
            if (!endpoints.empty()) endpoints += ",";
            endpoints += e.to_string();
        }
        o << "interface guid=" << t.guid << " trusted=" << (t.trusted ? 1 : 0) << " if_type=" << t.if_type
          << " alias=" << encode(t.alias) << " description=" << encode(t.description)
          << " endpoints=" << endpoints << " created=" << t.created_unix << " updated=" << t.updated_unix << "\n";
    }
    for (const auto& p : state.proxies)
        o << "proxy program=" << encode(p.program) << " created=" << p.created_unix << "\n";
    return o.str();
}

AppState parse_state(std::string_view text, std::string* warnings) {
    AppState state;
    auto warn = [&](const std::string& w) {
        if (warnings) *warnings += w + "\n";
    };
    std::size_t pos = 0;
    int line_no = 0;
    while (pos <= text.size()) {
        std::size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        std::string_view line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = end + 1;
        ++line_no;
        if (line.empty() || line.front() == '#') continue;
        if (line_no == 1) {
            if (line != kHeader && line != "isb-state 1" /* before the ipsb rename */) warn("unexpected header; attempting to read anyway");
            continue;
        }
        std::string_view kind = line.substr(0, line.find(' '));
        auto f = parse_fields(line);
        if (kind == "settings") {
            if (f.count("filtering_enabled")) state.settings.filtering_enabled = f["filtering_enabled"] != "0";
            if (f.count("ambiguous_domain")) state.settings.ambiguous_domain = policy_from(f["ambiguous_domain"]);
            if (f.count("unknown_route")) state.settings.unknown_route = policy_from(f["unknown_route"]);
        } else if (kind == "rule") {
            auto parsed = parse_domain_input(f["domain"]);
            if (!parsed.domain) {
                warn("line " + std::to_string(line_no) + ": invalid rule domain: " + parsed.error);
                continue;
            }
            DomainRule r;
            r.id = to_i64(f["id"]);
            r.domain = *parsed.domain;
            r.match = f["match"] == "exact" ? MatchMode::Exact : MatchMode::IncludeSubdomains;
            r.enabled = f["enabled"] != "0";
            if (auto a = IpAddress::parse(f["isp_ipv4"]); a && a->is_v4()) r.isp_ipv4 = a;
            if (auto a = IpAddress::parse(f["isp_ipv6"]); a && a->is_v6()) r.isp_ipv6 = a;
            r.created_unix = to_i64(f["created"]);
            r.updated_unix = to_i64(f["updated"]);
            if (state.rules.add(r) == 0) warn("line " + std::to_string(line_no) + ": duplicate rule skipped");
        } else if (kind == "interface") {
            TrustedInterface t;
            t.guid = canonical_guid(f["guid"]);
            if (t.guid.empty()) {
                warn("line " + std::to_string(line_no) + ": invalid interface GUID");
                continue;
            }
            t.trusted = f["trusted"] != "0";
            t.if_type = static_cast<std::uint32_t>(to_i64(f["if_type"]));
            t.alias = f["alias"];
            t.description = f["description"];
            const std::string& eps = f["endpoints"];
            std::size_t s = 0;
            while (s < eps.size()) {
                std::size_t c = eps.find(',', s);
                if (c == std::string::npos) c = eps.size();
                if (auto a = IpAddress::parse(eps.substr(s, c - s))) t.tunnel_endpoints.push_back(*a);
                s = c + 1;
            }
            t.created_unix = to_i64(f["created"]);
            t.updated_unix = to_i64(f["updated"]);
            state.trust.upsert(std::move(t));
        } else if (kind == "proxy") {
            TrustedProxy p;
            p.program = f["program"];
            p.created_unix = to_i64(f["created"]);
            if (p.program.empty()) {
                warn("line " + std::to_string(line_no) + ": proxy without program");
                continue;
            }
            if (!find_trusted_proxy(state.proxies, p.program)) state.proxies.push_back(std::move(p));
        }
    }
    return state;
}

}  // namespace ipsb
