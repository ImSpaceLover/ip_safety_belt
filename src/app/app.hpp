// IP Safety Belt - application layer shared by the command-line tool
// (ipsb-netdiag) and the Windows service / tray app (ipsb).
//
// Holds the working context (state file, network snapshot, DNS cache, proxy
// state) and the enforcement engine that ties the platform pieces together:
// WFP filters, passive DNS, the synchronous DNS gate and connection cutting.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "core/dns_cache.hpp"
#include "core/enforcement_plan.hpp"
#include "core/event_log.hpp"
#include "core/network.hpp"
#include "core/proxy.hpp"
#include "core/public_ip.hpp"
#include "core/state_store.hpp"

namespace ipsb::win {
class NetworkMonitor;
}

namespace ipsb::app {

std::int64_t now_unix();
std::string clock_text(std::int64_t unix_time = now_unix());
std::string lower(std::string s);
std::string join(const std::vector<IpAddress>& v);

// %ProgramData%\IpSafetyBelt - shared by the service, the tray app and the CLI.
std::string data_directory();
std::string default_state_path();   // <data>\state.txt   (admin-writable)
std::string status_file_path();     // <data>\status.txt  (written by the service)
std::string events_file_path();     // <data>\events.log  (written by the service)

struct Context {
    std::string state_path;
    AppState state;
    NetworkSnapshot snapshot;
    DnsAttributionCache dns;
    PublicIpTracker public_ip;   // checks that bypass any proxy
    PublicIpTracker proxy_ip;    // checks made through the system proxy
    ProxyAssessment proxy;
    SystemProxyConfig proxy_config;
    EventLog log;
};

// A missing file is not an error (first run). Warnings go to `warnings`, or
// to stderr when it is null.
bool load_state(Context& ctx, std::string* warnings = nullptr);
// Atomic replace. Errors go to `error`, or to stderr when it is null.
bool save_state(const Context& ctx, std::string* error = nullptr);
bool refresh_snapshot(Context& ctx, std::string* error = nullptr);
const ProxyAssessment& refresh_proxy(Context& ctx);

std::string program_name(const std::string& path);
bool proxy_in_use(const ProxyAssessment& p);
const InterfaceInfo* find_interface(const NetworkSnapshot& snap, const std::string& token);
std::optional<std::uint64_t> egress_for(const IpAddress& a);
ConnectionSummary current_summary(const Context& ctx, bool settling);
std::string trust_label(const Context& ctx, const InterfaceInfo& i);
std::string describe_entry(const Context& ctx, const BlockEntry& e);
std::vector<IpAddress> pick_upstreams(const Context& ctx);
std::int64_t file_stamp(const std::string& path);

// ---------------------------------------------------------------------------
// Enforcement engine
// ---------------------------------------------------------------------------

struct EnforceOptions {
    int seconds = 0;       // 0 = until stopped
    bool sync_dns = true;  // NRPT + local DNS gate: zero race on new addresses
    bool cut = true;       // reset open connections that lose their permit
};

// Lets another thread (console handler, service control handler) stop the
// engine promptly.
class EngineControl {
public:
    void request_stop();
    bool stop_requested() const { return stop_; }
    void attach(win::NetworkMonitor* m);

private:
    std::atomic<bool> stop_{false};
    std::atomic<win::NetworkMonitor*> monitor_{nullptr};
};

struct EngineStatus {
    bool running = false;
    std::string connection;       // describe(ConnectionStatus)
    bool trusted_path = false;    // a trusted VPN or trusted proxy is active
    std::string proxy;            // ProxyAssessment::summary
    std::size_t blocked_addresses = 0;
    std::size_t filters = 0;
    std::size_t enabled_rules = 0;
    bool filtering_enabled = true;
    bool strict = false;
    bool passive_dns = false;
    bool dns_gate = false;
    std::uint64_t connections_cut = 0;
    std::int64_t started_unix = 0;
    std::int64_t updated_unix = 0;
    std::string last_error;
};

std::string serialize_status(const EngineStatus& s);
std::optional<EngineStatus> parse_status(const std::string& text);

using LogSink = std::function<void(const std::string& line)>;
using StatusSink = std::function<void(const EngineStatus& status)>;

// Runs until `control` is stopped (or opt.seconds elapse). Returns 0 on a
// clean stop, 1 when enforcement could not start. Every filter and DNS rule
// it installs is removed before it returns; the WFP filters are also bound to
// the process, so they disappear if it is killed.
int run_enforcement(Context& ctx, const EnforceOptions& opt, EngineControl& control, const LogSink& log,
                    const StatusSink& status = {});

}  // namespace ipsb::app
