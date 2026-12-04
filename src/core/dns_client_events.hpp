// IP Safety Belt - decoding of Windows DNS Client ETW results.
//
// "QueryResults" format:  type:  5 example.com.cdn.net;::ffff:93.184.215.14;2606:2800::1;
// CNAME targets appear as "type: 5 <name>" in chain order; IPv4 is written IPv4-mapped.
// TTLs are not included, so callers supply the TTL to assume.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "core/dns_message.hpp"

namespace ipsb {

// Returns a synthesized DNS response, or nullopt when the query failed,
// the name is invalid, or the results contain no address.
std::optional<DnsMessage> dns_message_from_client_event(std::string_view query_name, std::uint32_t query_status,
                                                        std::string_view query_results,
                                                        std::chrono::seconds assumed_ttl);

}  // namespace ipsb
