// IP Safety Belt - synchronous DNS gate for configured domains.
//
// DNS forwarder on 127.0.0.1:53 that NRPT routes configured-domain queries to. The upstream
// response is released only after `before_reply` has committed the WFP filters for its
// addresses, so no app learns an address before its block exists.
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
    // Receives diagnostic lines (worker failures). May be called from any thread.
    using LogLine = std::function<void(const std::string&)>;

    DnsForwarder() = default;
    ~DnsForwarder();
    DnsForwarder(const DnsForwarder&) = delete;
    DnsForwarder& operator=(const DnsForwarder&) = delete;

    bool start(UpstreamProvider upstreams, BeforeReply before_reply, LogLine log, std::string* error);
    void stop();

    std::uint64_t queries() const { return queries_; }
    std::uint64_t failures() const { return failures_; }

private:
    void udp_loop();
    void tcp_loop();
    std::vector<std::uint8_t> resolve(const std::vector<std::uint8_t>& query);
    void run_worker(std::function<void()> work);
    void report(const std::string& line);

    UpstreamProvider upstreams_;
    BeforeReply before_reply_;
    LogLine log_;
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
