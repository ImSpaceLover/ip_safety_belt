// IP Safety Belt - NRPT rules routing configured-domain queries to the local DNS gate.
// Tagged "IpSafetyBelt"; they survive a killed process (fail closed) until cleanup or next start.
#pragma once

#include <string>
#include <vector>

#include "core/rules.hpp"

namespace ipsb::win {

// Replaces all IpSafetyBelt NRPT rules with rules for `rules` (enabled ones)
// and flushes the DNS client cache so old answers are re-resolved.
bool install_nrpt_rules(const RuleSet& rules, std::string* error);
bool remove_nrpt_rules(std::string* error);

// NRPT namespaces for one rule: "example.com" (exact) plus ".example.com"
// when subdomains are included.
std::vector<std::string> nrpt_namespaces(const DomainRule& rule);

}  // namespace ipsb::win
