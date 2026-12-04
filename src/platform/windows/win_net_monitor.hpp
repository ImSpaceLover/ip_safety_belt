// IP Safety Belt - route / interface / address change notifications.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>

namespace ipsb::win {

// Subscribes to NotifyRouteChange2, NotifyIpInterfaceChange and
// NotifyUnicastIpAddressChange. The OS invokes the callbacks on its own
// threads; they only bump a counter and wake the waiting consumer, which then
// re-reads the full state (spec 6.4: re-evaluate on every change).
class NetworkMonitor {
public:
    NetworkMonitor() = default;
    ~NetworkMonitor();
    NetworkMonitor(const NetworkMonitor&) = delete;
    NetworkMonitor& operator=(const NetworkMonitor&) = delete;

    bool start(std::string* error);
    void stop();

    // Waits until a change is reported, wake() is called, or the timeout
    // elapses. Returns the number of changes seen since the previous call.
    std::uint64_t wait(std::chrono::milliseconds timeout);
    void wake();

    void signal();  // called from OS callbacks

private:
    void* route_handle_ = nullptr;
    void* interface_handle_ = nullptr;
    void* address_handle_ = nullptr;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::uint64_t changes_ = 0;
    std::uint64_t consumed_ = 0;
    bool woken_ = false;
};

}  // namespace ipsb::win
