// IP Safety Belt - domain name normalization and rule matching.
#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace ipsb {

enum class MatchMode {
    Exact,              // only the configured name itself
    IncludeSubdomains,  // the configured name and every name below it
};

const char* to_string(MatchMode mode);

struct DomainParseResult {
    std::optional<std::string> domain;  // normalized, lower-case, no trailing dot
    std::string error;                  // set when domain is empty
    std::string note;                   // informational, e.g. "removed URL scheme"
};

// Normalizes user input into a canonical ASCII host name.
//  * trims whitespace, lower-cases, drops a single trailing dot
//  * accepts a pasted URL ("https://www.example.com:443/path") and keeps the host
//  * rejects IP literals, wildcards, and non-ASCII names (enter IDNs as punycode "xn--")
DomainParseResult parse_domain_input(std::string_view input);

// Normalizes a name observed on the wire (DNS answer, TLS SNI). Returns
// std::nullopt when the name is not a syntactically valid host name.
std::optional<std::string> normalize_observed_name(std::string_view name);

// True when `candidate` (already normalized) is covered by a rule for
// `rule_domain` (already normalized) under `mode`. Matching is label-based:
// "badexample.com" is never covered by "example.com".
bool domain_matches(std::string_view rule_domain, MatchMode mode, std::string_view candidate);

// Human-readable description of exactly which names a rule covers.
std::string describe_coverage(std::string_view rule_domain, MatchMode mode);

}  // namespace ipsb
