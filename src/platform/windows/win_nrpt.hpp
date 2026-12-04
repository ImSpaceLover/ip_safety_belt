// IP Safety Belt - Name Resolution Policy Table rules that route the DNS
// queries for configured domains (and only those) to the local DNS gate.
//
// Rules are tagged with the comment "IpSafetyBelt". They are NOT removed
// automatically if the process is killed: configured domains then fail to
// resolve (fail closed) until `ipsb-netdiag cleanup` or the next start.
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
