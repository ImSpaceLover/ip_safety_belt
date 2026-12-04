// IP Safety Belt - minimal, bounds-checked DNS wire-format parser.
//
// Only what domain attribution needs is decoded: the question section and
// A / AAAA / CNAME answer records. Every read is bounds-checked and name
// compression loops are rejected, so the parser is safe on hostile input.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/ip_address.hpp"

namespace ipsb {

namespace dns_type {
inline constexpr std::uint16_t A = 1;
inline constexpr std::uint16_t CNAME = 5;
inline constexpr std::uint16_t AAAA = 28;
}  // namespace dns_type

struct DnsQuestion {
    std::string name;  // normalized
    std::uint16_t type = 0;
};

struct DnsAnswer {
    std::string owner;  // normalized owner name
    std::uint16_t type = 0;
    std::uint32_t ttl = 0;
    std::optional<IpAddress> address;  // A / AAAA
    std::string cname_target;          // CNAME (normalized)
};

struct DnsMessage {
    std::uint16_t id = 0;
    bool is_response = false;
    std::uint8_t rcode = 0;
    bool truncated = false;
    std::vector<DnsQuestion> questions;
    std::vector<DnsAnswer> answers;  // only A, AAAA and CNAME are kept
};

std::optional<DnsMessage> parse_dns_message(const std::uint8_t* data, std::size_t size, std::string* error = nullptr);

// Builds a DNS response packet. Used by tests and the diagnostics tool to feed
// resolver results through the same code path as observed traffic.
struct DnsAnswerSpec {
    std::string owner;
    std::uint16_t type = 0;
    std::uint32_t ttl = 0;
    std::optional<IpAddress> address;
    std::string cname_target;
};
std::vector<std::uint8_t> build_dns_response(std::uint16_t id, const std::string& qname, std::uint16_t qtype,
                                             const std::vector<DnsAnswerSpec>& answers);

}  // namespace ipsb
