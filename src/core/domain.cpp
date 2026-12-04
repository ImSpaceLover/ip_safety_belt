#include "core/domain.hpp"

#include "core/ip_address.hpp"

#include <algorithm>

namespace ipsb {

const char* to_string(MatchMode mode) {
    return mode == MatchMode::Exact ? "exact" : "include-subdomains";
}

namespace {

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

std::string_view trim(std::string_view s) {
    auto is_space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
    return s;
}

// Validates an already lower-cased host name. Returns an error message or "".
std::string validate_host(std::string_view host) {
    if (host.empty()) return "domain is empty";
    if (host.size() > 253) return "domain is longer than 253 characters";
    std::size_t label_start = 0;
    std::size_t labels = 0;
    for (std::size_t i = 0; i <= host.size(); ++i) {
        if (i == host.size() || host[i] == '.') {
            std::string_view label = host.substr(label_start, i - label_start);
            if (label.empty()) return "domain contains an empty label";
            if (label.size() > 63) return "a domain label is longer than 63 characters";
            if (label.front() == '-' || label.back() == '-') return "a domain label starts or ends with '-'";
            ++labels;
            label_start = i + 1;
            continue;
        }
        unsigned char c = static_cast<unsigned char>(host[i]);
        if (c >= 0x80) return "non-ASCII domain; enter internationalized names in punycode (xn--...)";
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (c == '*') return "wildcards are not supported; use the include-subdomains option instead";
        if (!ok) return std::string("domain contains invalid character '") + static_cast<char>(c) + "'";
    }
    (void)labels;
    return "";
}

}  // namespace

DomainParseResult parse_domain_input(std::string_view input) {
    DomainParseResult r;
    std::string_view s = trim(input);

    // Accept pasted URLs: strip scheme, credentials, path, query, fragment, port.
    if (auto p = s.find("://"); p != std::string_view::npos) {
        s.remove_prefix(p + 3);
        r.note = "used the host name from the URL";
    }
    if (auto p = s.find_first_of("/?#"); p != std::string_view::npos) {
        s = s.substr(0, p);
        if (r.note.empty()) r.note = "ignored the path after the host name";
    }
    if (auto p = s.rfind('@'); p != std::string_view::npos) s.remove_prefix(p + 1);
    if (!s.empty() && s.front() == '[') {
        r.error = "IP addresses are not domains; direct-IP rules are out of scope";
        return r;
    }
    if (std::count(s.begin(), s.end(), ':') == 1) s = s.substr(0, s.find(':'));

    std::string host;
    host.reserve(s.size());
    for (char c : s) host.push_back(lower(c));
    if (!host.empty() && host.back() == '.') host.pop_back();

    if (IpAddress::parse(host)) {
        r.error = "IP addresses are not domains; direct-IP rules are out of scope";
        return r;
    }
    if (auto err = validate_host(host); !err.empty()) {
        r.error = err;
        return r;
    }
    if (host.find('.') == std::string::npos) {
        r.error = "enter a fully qualified domain such as example.com";
        return r;
    }
    r.domain = std::move(host);
    return r;
}

std::optional<std::string> normalize_observed_name(std::string_view name) {
    std::string host;
    host.reserve(name.size());
    for (char c : name) host.push_back(lower(c));
    if (!host.empty() && host.back() == '.') host.pop_back();
    if (!validate_host(host).empty()) return std::nullopt;
    return host;
}

bool domain_matches(std::string_view rule_domain, MatchMode mode, std::string_view candidate) {
    if (candidate == rule_domain) return true;
    if (mode == MatchMode::Exact) return false;
    if (candidate.size() <= rule_domain.size()) return false;
    std::size_t offset = candidate.size() - rule_domain.size();
    return candidate[offset - 1] == '.' && candidate.substr(offset) == rule_domain;
}

std::string describe_coverage(std::string_view rule_domain, MatchMode mode) {
    std::string d(rule_domain);
    if (mode == MatchMode::Exact)
        return "Only " + d + " itself. Subdomains such as www." + d + " are NOT covered.";
    return d + " and every name ending in ." + d + " (for example www." + d + ", api." + d +
           "). Names that merely contain the text, such as other" + d + ", are NOT covered.";
}

}  // namespace ipsb
