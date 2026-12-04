// IP Safety Belt - system resolver (DnsQuery) used to seed domain attribution.
//
// Seeding gives the policy engine the addresses the *system* resolver returns
// for configured domains, including CNAME chains and remaining TTLs. It does
// not see applications that use their own encrypted resolver (DoH/DoT);
// those remain "unknown attribution" until passive DNS/SNI observation is
// added in phase 2.
#pragma once

#include <string>

#include "core/dns_message.hpp"

namespace ipsb::win {

// Returns a synthesized DnsMessage (A, AAAA and CNAME answers) for `name`.
bool resolve_with_system(const std::string& name, DnsMessage& out, std::string* error);

}  // namespace ipsb::win
