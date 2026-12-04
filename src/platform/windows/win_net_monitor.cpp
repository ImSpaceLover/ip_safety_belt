#include "platform/windows/win_net_monitor.hpp"

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

namespace {

VOID NETIOAPI_API_ on_route_change(PVOID ctx, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
    static_cast<NetworkMonitor*>(ctx)->signal();
}
VOID NETIOAPI_API_ on_interface_change(PVOID ctx, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<NetworkMonitor*>(ctx)->signal();
}
VOID NETIOAPI_API_ on_address_change(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
    static_cast<NetworkMonitor*>(ctx)->signal();
}

}  // namespace

NetworkMonitor::~NetworkMonitor() { stop(); }

bool NetworkMonitor::start(std::string* error) {
    HANDLE h = nullptr;
    DWORD rc = NotifyRouteChange2(AF_UNSPEC, on_route_change, this, FALSE, &h);
    if (rc != NO_ERROR) {
        if (error) *error = "NotifyRouteChange2 failed: " + error_message(rc);
        return false;
    }
    route_handle_ = h;

    h = nullptr;
    rc = NotifyIpInterfaceChange(AF_UNSPEC, on_interface_change, this, FALSE, &h);
    if (rc != NO_ERROR) {
        if (error) *error = "NotifyIpInterfaceChange failed: " + error_message(rc);
        stop();
        return false;
    }
    interface_handle_ = h;

    h = nullptr;
    rc = NotifyUnicastIpAddressChange(AF_UNSPEC, on_address_change, this, FALSE, &h);
    if (rc != NO_ERROR) {
        if (error) *error = "NotifyUnicastIpAddressChange failed: " + error_message(rc);
        stop();
        return false;
    }
    address_handle_ = h;
    return true;
}

void NetworkMonitor::stop() {
    // CancelMibChangeNotify2 waits for in-flight callbacks to finish.
    for (void** h : {&route_handle_, &interface_handle_, &address_handle_}) {
        if (*h) {
            CancelMibChangeNotify2(static_cast<HANDLE>(*h));
            *h = nullptr;
        }
    }
}

void NetworkMonitor::signal() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ++changes_;
    }
    cv_.notify_all();
}

void NetworkMonitor::wake() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        woken_ = true;
    }
    cv_.notify_all();
}

std::uint64_t NetworkMonitor::wait(std::chrono::milliseconds timeout) {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait_for(lock, timeout, [&] { return changes_ != consumed_ || woken_; });
    woken_ = false;
    std::uint64_t n = changes_ - consumed_;
    consumed_ = changes_;
    return n;
}

}  // namespace ipsb::win
