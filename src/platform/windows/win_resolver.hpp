// IP Safety Belt - system resolver (DnsQuery) used to seed domain attribution.
#pragma once

#include <string>

#include "core/dns_message.hpp"

namespace ipsb::win {

// Returns a synthesized DnsMessage (A, AAAA and CNAME answers) for `name`.
bool resolve_with_system(const std::string& name, DnsMessage& out, std::string* error);

}  // namespace ipsb::win
