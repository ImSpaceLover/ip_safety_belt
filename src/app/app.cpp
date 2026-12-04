#include "app/app.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>

#include "core/dns_message.hpp"
#include "core/policy.hpp"
#include "platform/windows/win_connections.hpp"
#include "platform/windows/win_dns_etw.hpp"
#include "platform/windows/win_dns_forwarder.hpp"
#include "platform/windows/win_interfaces.hpp"
#include "platform/windows/win_net_monitor.hpp"
#include "platform/windows/win_nrpt.hpp"
#include "platform/windows/win_proxy.hpp"
#include "platform/windows/win_resolver.hpp"
#include "platform/windows/win_routes.hpp"
#include "platform/windows/win_util.hpp"
#include "platform/windows/win_wfp.hpp"

namespace ipsb::app {

std::int64_t now_unix() { return static_cast<std::int64_t>(std::time(nullptr)); }

std::string clock_text(std::int64_t unix_time) {
    std::time_t t = static_cast<std::time_t>(unix_time);
    std::tm tm{};
    localtime_s(&tm, &t);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string join(const std::vector<IpAddress>& v) {
    std::string out;
    for (const auto& a : v) {
        if (!out.empty()) out += ", ";
        out += a.to_string();
    }
    return out.empty() ? "-" : out;
}

std::string data_directory() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    std::string base = (n > 0 && n < MAX_PATH) ? win::to_utf8(std::wstring_view(buf, n)) : "C:\\ProgramData";
    return base + "\\IpSafetyBelt";
}

std::string default_state_path() { return data_directory() + "\\state.txt"; }
std::string status_file_path() { return data_directory() + "\\status.txt"; }
std::string events_file_path() { return data_directory() + "\\events.log"; }


const ProxyAssessment& refresh_proxy(Context& ctx) {
    ctx.proxy_config = win::read_system_proxy();
    std::optional<ProxyListener> listener;
    if (const ProxyServer* srv = proxy_for_https(ctx.proxy_config)) listener = win::find_proxy_listener(*srv);
    ctx.proxy = assess_proxy(ctx.proxy_config, listener, ctx.state.proxies);
    return ctx.proxy;
}

std::string program_name(const std::string& path) {
    auto slash = path.find_last_of("\\/");
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

bool proxy_in_use(const ProxyAssessment& p) {
    return p.state == ProxyState::Trusted || p.state == ProxyState::Untrusted;
}

bool load_state(Context& ctx, std::string* warnings_out) {
    std::ifstream in(std::filesystem::path(win::to_wide(ctx.state_path)), std::ios::binary);
    if (!in) return true;  // first run
    std::stringstream ss;
    ss << in.rdbuf();
    std::string warnings;
    ctx.state = parse_state(ss.str(), &warnings);
    if (!warnings.empty()) {
        if (warnings_out) *warnings_out = warnings;
        else std::cerr << "warning: " << ctx.state_path << ":\n" << warnings;
    }
    return true;
}

bool save_state(const Context& ctx, std::string* error) {
    auto fail = [&](const std::string& msg) {
        if (error) *error = msg;
        else std::cerr << "error: " << msg << "\n";
        return false;
    };
    std::wstring path = win::to_wide(ctx.state_path);
    std::wstring dir = path.substr(0, path.find_last_of(L"\\/"));
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring tmp = path + L".tmp";
    {
        std::ofstream out(std::filesystem::path(tmp), std::ios::binary | std::ios::trunc);
        if (!out) return fail("cannot write " + ctx.state_path + " (administrator rights are needed to change settings)");
        out << serialize_state(ctx.state);
        if (!out) return fail("cannot write " + ctx.state_path);
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return fail("cannot replace " + ctx.state_path + ": " + win::error_message(GetLastError()));
    return true;
}

bool refresh_snapshot(Context& ctx, std::string* error) {
    std::string err;
    if (!win::capture_network_snapshot(ctx.snapshot, &err)) {
        if (error) *error = err;
        else std::cerr << "error: " << err << "\n";
        return false;
    }
    return true;
}

const InterfaceInfo* find_interface(const NetworkSnapshot& snap, const std::string& token) {
    if (auto* i = snap.by_guid(token)) return i;
    const InterfaceInfo* match = nullptr;
    for (const auto& i : snap.interfaces) {
        if (lower(i.alias) == lower(token) || std::to_string(i.index) == token) {
            if (match) return nullptr;  // ambiguous
            match = &i;
        }
    }
    return match;
}

std::optional<std::uint64_t> egress_for(const IpAddress& a) {
    return win::lookup_route(a).interface_luid;
}

ConnectionSummary current_summary(const Context& ctx, bool settling) {
    auto v4 = win::lookup_route(win::default_probe(AddressFamily::V4)).interface_luid;
    auto v6 = win::lookup_route(win::default_probe(AddressFamily::V6)).interface_luid;
    return summarize_connection(ctx.snapshot, ctx.state.trust, v4, v6, settling);
}

std::string trust_label(const Context& ctx, const InterfaceInfo& i) {
    switch (ctx.state.trust.check(i)) {
        case TrustStore::Check::Trusted: return "TRUSTED";
        case TrustStore::Check::NotOperational: return "trusted (not operational)";
        case TrustStore::Check::IdentityMismatch: return "trusted GUID, IDENTITY CHANGED - not trusted";
        case TrustStore::Check::NotTrusted: break;
    }
    return "not trusted";
}

std::string describe_entry(const Context& ctx, const BlockEntry& e) {
    std::string s = e.address.to_string() + " (" + e.matched_name + ", rule " + e.domain + "): blocked";
    if (e.permitted_luids.empty()) return s + " on every interface";
    s += " except via";
    for (auto luid : e.permitted_luids) {
        const auto* i = ctx.snapshot.by_luid(luid);
        s += " '" + (i ? i->alias : std::string("?")) + "'";
    }
    return s;
}


std::vector<IpAddress> pick_upstreams(const Context& ctx) {
    std::vector<IpAddress> out;
    auto add_from = [&](const InterfaceInfo& i) {
        for (const auto& d : i.dns_servers) {
            if (d.is_loopback() || d.is_unspecified() || d.is_link_local() || d.is_multicast()) continue;
            if (d.is_v6() && d.data()[0] == 0xfe && (d.data()[1] & 0xc0) == 0xc0) continue;  // fec0::/10
            if (std::find(out.begin(), out.end(), d) == out.end()) out.push_back(d);
        }
    };
    // Servers of the interface carrying default traffic first (the trusted VPN's
    // own DNS while it is the default route), then everything else that is up.
    auto v4 = egress_for(win::default_probe(AddressFamily::V4));
    if (v4)
        if (const auto* i = ctx.snapshot.by_luid(*v4)) add_from(*i);
    for (const auto& i : ctx.snapshot.interfaces)
        if (i.oper_up) add_from(i);
    return out;
}

std::int64_t file_stamp(const std::string& path) {
    WIN32_FILE_ATTRIBUTE_DATA a{};
    if (!GetFileAttributesExW(win::to_wide(path).c_str(), GetFileExInfoStandard, &a)) return 0;
    return (std::int64_t(a.ftLastWriteTime.dwHighDateTime) << 32) | a.ftLastWriteTime.dwLowDateTime;
}


void EngineControl::request_stop() {
    stop_ = true;
    if (auto* m = monitor_.load()) m->wake();
}

void EngineControl::attach(win::NetworkMonitor* m) {
    monitor_ = m;
    if (m && stop_) m->wake();
}

std::string serialize_status(const EngineStatus& s) {
    std::ostringstream o;
    auto line = [&](const char* k, const std::string& v) {
        std::string clean = v;
        for (auto& c : clean)
            if (c == '\n' || c == '\r') c = ' ';
        o << k << "=" << clean << "\n";
    };
    o << "ipsb-status 1\n";
    line("running", s.running ? "1" : "0");
    line("connection", s.connection);
    line("trusted_path", s.trusted_path ? "1" : "0");
    line("proxy", s.proxy);
    line("connection_code", std::to_string(s.connection_code));
    line("proxy_state", std::to_string(s.proxy_state));
    line("proxy_server", s.proxy_server);
    line("proxy_program", s.proxy_program);
    line("blocked_addresses", std::to_string(s.blocked_addresses));
    line("filters", std::to_string(s.filters));
    line("enabled_rules", std::to_string(s.enabled_rules));
    line("filtering_enabled", s.filtering_enabled ? "1" : "0");
    line("strict", s.strict ? "1" : "0");
    line("passive_dns", s.passive_dns ? "1" : "0");
    line("dns_gate", s.dns_gate ? "1" : "0");
    line("connections_cut", std::to_string(s.connections_cut));
    line("started", std::to_string(s.started_unix));
    line("updated", std::to_string(s.updated_unix));
    line("last_error", s.last_error);
    return o.str();
}

std::optional<EngineStatus> parse_status(const std::string& text) {
    std::istringstream in(text);
    std::string l;
    if (!std::getline(in, l) || l.rfind("ipsb-status 1", 0) != 0) return std::nullopt;
    EngineStatus s;
    auto num = [](const std::string& v) { return std::strtoll(v.c_str(), nullptr, 10); };
    while (std::getline(in, l)) {
        if (!l.empty() && l.back() == '\r') l.pop_back();
        auto eq = l.find('=');
        if (eq == std::string::npos) continue;
        std::string k = l.substr(0, eq), v = l.substr(eq + 1);
        if (k == "running") s.running = v == "1";
        else if (k == "connection") s.connection = v;
        else if (k == "trusted_path") s.trusted_path = v == "1";
        else if (k == "proxy") s.proxy = v;
        else if (k == "connection_code") s.connection_code = static_cast<int>(num(v));
        else if (k == "proxy_state") s.proxy_state = static_cast<int>(num(v));
        else if (k == "proxy_server") s.proxy_server = v;
        else if (k == "proxy_program") s.proxy_program = v;
        else if (k == "blocked_addresses") s.blocked_addresses = static_cast<std::size_t>(num(v));
        else if (k == "filters") s.filters = static_cast<std::size_t>(num(v));
        else if (k == "enabled_rules") s.enabled_rules = static_cast<std::size_t>(num(v));
        else if (k == "filtering_enabled") s.filtering_enabled = v == "1";
        else if (k == "strict") s.strict = v == "1";
        else if (k == "passive_dns") s.passive_dns = v == "1";
        else if (k == "dns_gate") s.dns_gate = v == "1";
        else if (k == "connections_cut") s.connections_cut = static_cast<std::uint64_t>(num(v));
        else if (k == "started") s.started_unix = num(v);
        else if (k == "updated") s.updated_unix = num(v);
        else if (k == "last_error") s.last_error = v;
    }
    return s;
}

int run_enforcement(Context& ctx, const EnforceOptions& opt, EngineControl& control, const LogSink& log_sink,
                    const StatusSink& status_sink) {
    auto log = [&](const std::string& line) { log_sink(line); };
    if (!ctx.state.settings.filtering_enabled) log("note: filtering is disabled in settings; nothing will be blocked.");
    // Configured addresses stay blocked long after their TTL: applications
    // keep using answers longer than they should (zero passthrough).
    DnsCacheOptions cache_opt;
    cache_opt.stale_grace = std::chrono::hours(24);
    ctx.dns = DnsAttributionCache(cache_opt);

    std::mutex m;  // guards ctx (dns, snapshot, state), wfp, stabilizer
    std::mutex upstream_mutex;
    std::vector<IpAddress> upstreams;
    win::NetworkMonitor monitor;
    win::WfpEnforcer wfp;
    win::DnsEtwMonitor etw;
    win::DnsForwarder forwarder;
    TrustStabilizer stabilizer;
    std::string err;

    EngineStatus status;
    status.running = true;
    status.started_unix = now_unix();
    std::optional<ConnectionSummary> summary_now;

    // Recomputes the plan, commits it to WFP, then cuts connections that are
    // no longer allowed. Caller holds `m`.
    auto enforce_now = [&](const char* trigger) {
        auto now = Clock::now();
        stabilizer.update(ctx.snapshot, ctx.state.trust, now);
        auto permitted = stabilizer.stable(now);
        auto endpoints = ctx.state.trust.tunnel_endpoints();
        PolicyInputs in{ctx.state.rules, ctx.dns, ctx.state.trust, ctx.snapshot, ctx.state.settings, now, false, endpoints};
        EnforcementPlan plan = build_enforcement_plan(in, &permitted);
        PlanDiff diff;
        std::string e;
        if (!wfp.apply(plan.entries, &diff, &e)) {
            log("error: " + e);
            return;
        }
        for (const auto& x : diff.added) log(std::string("+ ") + describe_entry(ctx, x) + "  [" + trigger + "]");
        for (const auto& x : diff.changed) log(std::string("~ ") + describe_entry(ctx, x) + "  [" + trigger + "]");
        for (const auto& x : diff.removed) log("- " + x.address.to_string() + " (" + x.domain + ") unblocked");
        status.blocked_addresses = wfp.installed().size();
        status.filters = wfp.filter_count();
        if (!opt.cut) return;
        auto report = win::cut_disallowed_connections(plan.entries, stabilizer.trusted_now(), ctx.snapshot);
        status.connections_cut += report.cut.size();
        for (const auto& c : report.cut)
            log("x cut TCP " + c.local.to_string() + ":" + std::to_string(c.local_port) + " -> " + c.remote.to_string() +
                ":" + std::to_string(c.remote_port) + " (pid " + std::to_string(c.pid) + ")");
        for (const auto& c : report.uncuttable)
            log("! IPv6 TCP to " + c.remote.to_string() + " (pid " + std::to_string(c.pid) +
                ") has no user-mode reset API; WFP re-authorization of the changed filters cuts it");
        for (const auto& x : report.errors) log("error: " + x);
    };

    auto publish = [&] {
        if (!status_sink) return;
        status.connection = summary_now ? describe(summary_now->status) : "";
        status.trusted_path = (summary_now && (summary_now->status == ConnectionStatus::TrustedVpnActive ||
                                               summary_now->status == ConnectionStatus::TrustedVpnPartial ||
                                               summary_now->status == ConnectionStatus::TrustedVpnSplit)) ||
                              ctx.proxy.state == ProxyState::Trusted;
        status.proxy = ctx.proxy.summary;
        status.connection_code = summary_now ? static_cast<int>(summary_now->status) : -1;
        status.proxy_state = static_cast<int>(ctx.proxy.state);
        status.proxy_server = ctx.proxy.server ? ctx.proxy.server->to_string() : "";
        status.proxy_program = ctx.proxy.program;
        status.enabled_rules = ctx.state.rules.enabled_count();
        status.filtering_enabled = ctx.state.settings.filtering_enabled;
        status.strict = ctx.state.settings.ambiguous_domain == UncertaintyPolicy::Block;
        status.updated_unix = now_unix();
        status_sink(status);
    };

    if (!monitor.start(&err) || !wfp.open(&err)) {
        log("error: " + err);
        status.running = false;
        status.last_error = err;
        if (status_sink) status_sink(status);
        return 1;
    }
    control.attach(&monitor);

    bool etw_ok = etw.start(
        [&](const win::DnsObservation& o) {
            {
                std::lock_guard<std::mutex> lock(m);
                ctx.dns.ingest(o.message, Clock::now(), "etw-dns-client");
            }
            monitor.wake();
        },
        std::chrono::seconds(600), &err);
    if (!etw_ok) log("warning: passive DNS unavailable: " + err);

    {
        std::lock_guard<std::mutex> lock(m);
        refresh_snapshot(ctx);
        std::lock_guard<std::mutex> ul(upstream_mutex);
        upstreams = pick_upstreams(ctx);
    }

    // Start the DNS gate first: rules left over from a crashed run already
    // point at it, and the seeding queries below may be routed through it.
    bool gate_ok = false;
    if (opt.sync_dns) {
        gate_ok = forwarder.start(
            [&] {
                std::lock_guard<std::mutex> ul(upstream_mutex);
                return upstreams;
            },
            [&](const std::vector<std::uint8_t>& response) {
                auto msg = parse_dns_message(response.data(), response.size());
                if (!msg) return;
                std::lock_guard<std::mutex> lock(m);
                ctx.dns.ingest(*msg, Clock::now(), "dns-gate");
                std::string qname = msg->questions.empty() ? std::string("?") : msg->questions[0].name;
                enforce_now(("dns-gate " + qname).c_str());
                std::size_t n = 0;
                for (const auto& a : msg->answers) n += a.address ? 1 : 0;
                log("gate answered " + qname + " (" + std::to_string(n) + " addresses) after committing filters");
            },
            &err);
        if (!gate_ok) log("warning: synchronous DNS gate unavailable (" + err + ")");
    }

    // Seed rule domains (outside `m`), block, cut.
    {
        std::vector<std::string> names;
        {
            std::lock_guard<std::mutex> lock(m);
            for (const auto& r : ctx.state.rules.all())
                if (r.enabled) names.insert(names.end(), {r.domain, "www." + r.domain});
        }
        std::vector<DnsMessage> answers(names.size());
        for (std::size_t k = 0; k < names.size(); ++k) win::resolve_with_system(names[k], answers[k], nullptr);
        std::lock_guard<std::mutex> lock(m);
        for (const auto& msg : answers) ctx.dns.ingest(msg, Clock::now(), "system-resolver");
        enforce_now("start");
    }

    if (gate_ok && !win::install_nrpt_rules(ctx.state.rules, &err)) {
        log("warning: synchronous DNS gate unavailable (" + err + "); new addresses are blocked after a short delay");
        forwarder.stop();
        gate_ok = false;
    }

    {
        std::lock_guard<std::mutex> lock(m);
        log("Enforcing: " + std::to_string(wfp.installed().size()) + " addresses, " +
            std::to_string(wfp.filter_count()) + " WFP filters" + (etw_ok ? ", passive DNS" : "") +
            (gate_ok ? ", synchronous DNS gate (zero race)" : "") + (opt.cut ? ", cutting disallowed connections" : "") +
            ".");
        log(refresh_proxy(ctx).summary);
        status.passive_dns = etw_ok;
        status.dns_gate = gate_ok;
        summary_now = current_summary(ctx, false);
        publish();
    }

    std::optional<ConnectionStatus> last_status;
    auto next_seed = Clock::now() + std::chrono::seconds(60);
    auto deadline = Clock::now() + std::chrono::seconds(opt.seconds > 0 ? opt.seconds : 365 * 24 * 3600);
    std::int64_t stamp = file_stamp(ctx.state_path);

    while (!control.stop_requested() && Clock::now() < deadline) {
        auto now = Clock::now();
        auto wake_at = std::min(next_seed, now + std::chrono::seconds(2));
        {
            std::lock_guard<std::mutex> lock(m);
            if (auto t = stabilizer.next_change(now)) wake_at = std::min(wake_at, *t);
        }
        auto timeout = std::clamp(std::chrono::duration_cast<std::chrono::milliseconds>(wake_at - now),
                                  std::chrono::milliseconds(20), std::chrono::milliseconds(2000));
        bool changed = monitor.wait(timeout) > 0;
        if (control.stop_requested()) break;

        // Live configuration changes (rules, trust, settings).
        bool config_changed = false, rules_changed = false;
        if (auto s = file_stamp(ctx.state_path); s != stamp) {
            stamp = s;
            std::lock_guard<std::mutex> lock(m);
            std::string before = serialize_state(ctx.state);
            AppState rules_before;
            rules_before.rules = ctx.state.rules;
            load_state(ctx, &err);
            if (serialize_state(ctx.state) != before) {
                log("Configuration reloaded");
                config_changed = true;
                AppState rules_after;
                rules_after.rules = ctx.state.rules;
                rules_changed = serialize_state(rules_before) != serialize_state(rules_after);
            }
        }

        // Re-resolve rule domains WITHOUT holding `m`: with the DNS gate active
        // these queries are answered by our own forwarder, which needs `m`.
        if (Clock::now() >= next_seed || rules_changed) {
            std::vector<std::string> domains;
            {
                std::lock_guard<std::mutex> lock(m);
                for (const auto& r : ctx.state.rules.all())
                    if (r.enabled) domains.push_back(r.domain);
            }
            std::vector<DnsMessage> answers(domains.size());
            for (std::size_t k = 0; k < domains.size(); ++k) win::resolve_with_system(domains[k], answers[k], nullptr);
            std::lock_guard<std::mutex> lock(m);
            for (const auto& msg : answers) ctx.dns.ingest(msg, Clock::now(), "system-resolver");
            ctx.dns.expire(Clock::now());
            next_seed = Clock::now() + std::chrono::seconds(60);
        }

        {
            std::lock_guard<std::mutex> lock(m);
            refresh_snapshot(ctx);
            {
                std::lock_guard<std::mutex> ul(upstream_mutex);
                upstreams = pick_upstreams(ctx);
            }
            auto summary = current_summary(ctx, false);
            summary_now = summary;
            if (!last_status || *last_status != summary.status) {
                log("Connection: " + describe(summary.status));
                last_status = summary.status;
            }
            std::string before = ctx.proxy.summary;
            if (refresh_proxy(ctx).summary != before) log(ctx.proxy.summary);
            enforce_now(changed ? "network change" : (config_changed ? "configuration" : "periodic"));
            publish();
        }
        if (rules_changed && gate_ok && !win::install_nrpt_rules(ctx.state.rules, &err)) log("warning: " + err);
    }

    if (gate_ok) {
        if (!win::remove_nrpt_rules(&err)) log("warning: " + err + " - run 'ipsb-netdiag cleanup'");
        forwarder.stop();
    }
    etw.stop();
    wfp.close();
    control.attach(nullptr);
    monitor.stop();
    log("Stopped. All IP Safety Belt filters and DNS rules removed.");
    status.running = false;
    status.blocked_addresses = status.filters = 0;
    publish();
    return 0;
}


}  // namespace ipsb::app
