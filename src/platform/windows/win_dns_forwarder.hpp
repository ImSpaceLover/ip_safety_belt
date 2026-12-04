// IP Safety Belt - synchronous DNS gate for configured domains.
//
// A tiny DNS forwarder on 127.0.0.1:53. NRPT rules (win_nrpt.hpp) send the
// queries for configured domains - and only those - to it. For each query it:
//
//   1. forwards the original packet to the real upstream DNS server,
//   2. hands the upstream response to `before_reply`, which installs the WFP
//      filters for the returned addresses and returns once they are committed,
//   3. only then sends the response back to the Windows DNS client.
//
// So no application can learn a configured domain's address before the block
// for that address exists: there is no race window ("zero passthrough" for
// names resolved through the system resolver).
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "core/ip_address.hpp"

namespace ipsb::win {

class DnsForwarder {
public:
    // Called with the upstream response before it is released to the client.
    using BeforeReply = std::function<void(const std::vector<std::uint8_t>& response)>;
    // Returns the upstream servers to use right now (they follow the route).
    using UpstreamProvider = std::function<std::vector<IpAddress>()>;

    DnsForwarder() = default;
    ~DnsForwarder();
    DnsForwarder(const DnsForwarder&) = delete;
    DnsForwarder& operator=(const DnsForwarder&) = delete;

    bool start(UpstreamProvider upstreams, BeforeReply before_reply, std::string* error);
    void stop();

    std::uint64_t queries() const { return queries_; }
    std::uint64_t failures() const { return failures_; }

private:
    void udp_loop();
    void tcp_loop();
    std::vector<std::uint8_t> resolve(const std::vector<std::uint8_t>& query);

    UpstreamProvider upstreams_;
    BeforeReply before_reply_;
    std::uintptr_t udp_socket_ = ~std::uintptr_t(0);
    std::uintptr_t tcp_socket_ = ~std::uintptr_t(0);
    std::thread udp_thread_, tcp_thread_;
    std::mutex workers_mutex_;
    std::vector<std::thread> workers_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> queries_{0}, failures_{0};
};

// SERVFAIL reply for `query` (used when every upstream fails).
std::vector<std::uint8_t> dns_servfail(const std::vector<std::uint8_t>& query);

}  // namespace ipsb::win
