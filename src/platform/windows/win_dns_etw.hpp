// IP Safety Belt - passive DNS observation via the Microsoft-Windows-DNS-Client ETW provider.
// Misses apps that bypass the system resolver (own DoH/DoT, raw UDP/53). Requires admin.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

#include "core/dns_message.hpp"

namespace ipsb::win {

struct DnsObservation {
    std::uint32_t process_id = 0;
    std::uint16_t event_id = 0;
    std::string query_name;
    std::string raw_results;
    DnsMessage message;  // synthesized response (A/AAAA/CNAME)
};

class DnsEtwMonitor {
public:
    using Callback = std::function<void(const DnsObservation&)>;

    DnsEtwMonitor() = default;
    ~DnsEtwMonitor();
    DnsEtwMonitor(const DnsEtwMonitor&) = delete;
    DnsEtwMonitor& operator=(const DnsEtwMonitor&) = delete;

    // TTLs are not part of the ETW events; `assumed_ttl` is used instead.
    bool start(Callback callback, std::chrono::seconds assumed_ttl, std::string* error);
    void stop();

    std::uint64_t events_seen() const { return events_seen_; }

    // Called from the ETW consumer thread.
    void handle_event(void* event_record);

private:
    Callback callback_;
    std::chrono::seconds assumed_ttl_{600};
    std::uint64_t session_ = 0;
    std::uint64_t trace_ = 0;
    std::thread consumer_;
    std::atomic<std::uint64_t> events_seen_{0};
    bool running_ = false;
};

}  // namespace ipsb::win
