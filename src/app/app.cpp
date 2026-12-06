#include "app/app.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <condition_variable>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>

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

void EngineControl::wake() {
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

namespace {

std::string ms_text(Clock::duration d) {
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(d).count()) + " ms";
}

std::string duration_text(std::int64_t seconds) {
    std::int64_t h = seconds / 3600, m = seconds % 3600 / 60, s = seconds % 60;
    if (h) return std::to_string(h) + "h " + std::to_string(m) + "m";
    if (m) return std::to_string(m) + "m " + std::to_string(s) + "s";
    return std::to_string(s) + "s";
}

std::string join_addresses(const std::vector<IpAddress>& v) {
    std::string out;
    for (const auto& a : v) out += (out.empty() ? "" : ", ") + a.to_string();
    return out.empty() ? "none" : out;
}

// One line per interface that is up, with what matters for trust and routing.
std::string describe_network(const NetworkSnapshot& snap, const TrustStore& trust) {
    std::string out;
    for (const auto& i : snap.interfaces) {
        if (!i.oper_up || i.if_type == 24) continue;  // 24 = software loopback
        std::string line = "  " + i.alias + " [" + i.description + "]";
        if (i.default_route_v4) line += " default-v4";
        if (i.default_route_v6) line += " default-v6";
        switch (trust.check(i)) {
            case TrustStore::Check::Trusted: line += " TRUSTED"; break;
            case TrustStore::Check::IdentityMismatch: line += " trusted-but-identity-changed"; break;
            default: break;
        }
        if (!i.dns_servers.empty()) line += " dns " + join_addresses(i.dns_servers);
        out += line + "\n";
    }
    if (!out.empty()) out.pop_back();
    return out;
}

std::string what_of(std::exception_ptr p) {
    try {
        if (p) std::rethrow_exception(p);
    } catch (const std::exception& e) {
        return e.what();
    } catch (...) {
    }
    return "unknown exception";
}

}  // namespace

int run_enforcement(Context& ctx, const EnforceOptions& opt, EngineControl& control, const LogSink& log_sink,
                    const StatusSink& status_sink) {
    auto log = [&](const std::string& line) { log_sink(line); };
    if (!ctx.state.settings.filtering_enabled) log("note: filtering is disabled in settings; nothing will be blocked.");
    // Configured addresses stay blocked long after their TTL: applications
    // keep using answers longer than they should (zero passthrough).
    DnsCacheOptions cache_opt;
    cache_opt.stale_grace = std::chrono::hours(24);
    ctx.dns = DnsAttributionCache(cache_opt);

    std::mutex m;  // guards ctx (dns, snapshot, state), wfp, stabilizer, status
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

    std::map<IpAddress, std::string> skipped_reported;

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
        auto t0 = Clock::now();
        if (!wfp.apply(plan.entries, &diff, &e)) {
            log("error: WFP update failed [" + std::string(trigger) + "]: " + e);
            status.last_error = e;
            return;
        }
        if (Clock::now() - t0 > std::chrono::seconds(1))
            log("slow: WFP update took " + ms_text(Clock::now() - t0) + " [" + trigger + "]");
        for (const auto& x : diff.added) log(std::string("+ ") + describe_entry(ctx, x) + "  [" + trigger + "]");
        for (const auto& x : diff.changed) log(std::string("~ ") + describe_entry(ctx, x) + "  [" + trigger + "]");
        std::map<IpAddress, std::string> skipped;
        for (const auto& n : plan.skipped) skipped[n.address] = n.text;
        for (const auto& x : diff.removed) {
            auto it = skipped.find(x.address);
            log("- " + x.address.to_string() + " (" + x.domain + ") unblocked" +
                (it != skipped.end() ? ": " + it->second : std::string(": no longer tied to a blocked domain")));
        }
        // Addresses tied to a blocked domain that are deliberately left open.
        // Reported once per address (and again when the reason changes).
        for (const auto& [addr, text] : skipped) {
            auto& last = skipped_reported[addr];
            if (last == text) continue;
            last = text;
            log("! " + addr.to_string() + " NOT blocked: " + text +
                (text.find("shared") != std::string::npos
                     ? ". Turn on strict mode (Network page) to block shared addresses, or add that domain too"
                     : ""));
        }
        for (auto it = skipped_reported.begin(); it != skipped_reported.end();)
            it = skipped.count(it->first) ? std::next(it) : skipped_reported.erase(it);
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

    // The status file is written by the main loop and, while the loop is
    // busy, refreshed by the heartbeat so the app does not show a false
    // "Not protected". `published_mutex` guards the last copy.
    std::mutex published_mutex;
    EngineStatus published;
    std::atomic<std::int64_t> loop_alive_unix{now_unix()};

    auto publish = [&] {  // caller holds `m`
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
        loop_alive_unix = status.updated_unix;
        std::lock_guard<std::mutex> pl(published_mutex);
        published = status;
        if (status_sink) status_sink(published);
    };

    log("Engine: starting network monitor and WFP session");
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
            try {
                {
                    std::lock_guard<std::mutex> lock(m);
                    ctx.dns.ingest(o.message, Clock::now(), "etw-dns-client");
                }
                monitor.wake();
            } catch (...) {
                log("error: passive DNS event for " + o.query_name + " failed: " + what_of(std::current_exception()));
            }
        },
        std::chrono::seconds(600), &err);
    if (!etw_ok) log("warning: passive DNS unavailable: " + err);

    {
        std::lock_guard<std::mutex> lock(m);
        if (!refresh_snapshot(ctx, &err)) log("error: network snapshot failed: " + err);
        std::lock_guard<std::mutex> ul(upstream_mutex);
        upstreams = pick_upstreams(ctx);
        log("Network at start:\n" + describe_network(ctx.snapshot, ctx.state.trust));
        log("DNS gate upstreams: " + join_addresses(upstreams));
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
                try {
                    auto msg = parse_dns_message(response.data(), response.size());
                    if (!msg) return;
                    std::lock_guard<std::mutex> lock(m);
                    ctx.dns.ingest(*msg, Clock::now(), "dns-gate");
                    std::string qname = msg->questions.empty() ? std::string("?") : msg->questions[0].name;
                    enforce_now(("dns-gate " + qname).c_str());
                    std::size_t n = 0;
                    for (const auto& a : msg->answers) n += a.address ? 1 : 0;
                    log("gate answered " + qname + " (" + std::to_string(n) + " addresses) after committing filters");
                } catch (...) {
                    log("error: DNS gate reply handling failed: " + what_of(std::current_exception()));
                }
            },
            [&](const std::string& line) { log("DNS gate: " + line); }, &err);
        if (!gate_ok) log("warning: synchronous DNS gate unavailable (" + err + ")");
    }

    auto rule_names = [&](bool with_www) {
        std::vector<std::string> names;
        std::lock_guard<std::mutex> lock(m);
        for (const auto& r : ctx.state.rules.all()) {
            if (!r.enabled) continue;
            names.push_back(r.domain);
            if (with_www) names.push_back("www." + r.domain);
        }
        return names;
    };

    // Resolves names through the system resolver WITHOUT holding `m` (with the
    // DNS gate active the queries come back to our own forwarder, which needs
    // `m`), then records the answers. Logs failures only when they change.
    std::string last_resolve_failures;
    auto resolve_names = [&](const std::vector<std::string>& names, const char* why) {
        auto t0 = Clock::now();
        auto gate_queries_before = forwarder.queries();
        std::vector<DnsMessage> answers(names.size());
        std::string failures;
        int failed = 0;
        for (std::size_t k = 0; k < names.size() && !control.stop_requested(); ++k) {
            auto q0 = Clock::now();
            std::string e;
            win::resolve_with_system(names[k], answers[k], &e);
            auto took = Clock::now() - q0;
            if (!e.empty()) {
                ++failed;
                failures += "\n  " + names[k] + ": " + e;
            }
            if (took > std::chrono::seconds(2)) failures += "\n  " + names[k] + ": slow (" + ms_text(took) + ")";
        }
        {
            std::lock_guard<std::mutex> lock(m);
            for (const auto& msg : answers) ctx.dns.ingest(msg, Clock::now(), "system-resolver");
            ctx.dns.expire(Clock::now());
        }
        std::string summary = failures.empty() ? std::string()
                                                : std::to_string(failed) + " of " + std::to_string(names.size()) +
                                                      " lookups failed" + failures +
                                                      (gate_ok && failed && forwarder.queries() == gate_queries_before
                                                           ? "\n  The DNS gate (127.0.0.1:53) received none of these "
                                                             "queries: another program (often a VPN in TUN mode) is "
                                                             "blocking or redirecting local DNS."
                                                           : "");
        if (summary != last_resolve_failures) {
            log(summary.empty() ? std::string("Resolver: all rule domains resolve again")
                                : "warning: resolver (" + std::string(why) + "): " + summary);
            last_resolve_failures = summary;
        }
        if (Clock::now() - t0 > std::chrono::seconds(5))
            log("slow: resolving " + std::to_string(names.size()) + " rule domains took " + ms_text(Clock::now() - t0) +
                " (" + why + ")");
    };

    // Seed rule domains, block, cut.
    resolve_names(rule_names(true), "start");
    {
        std::lock_guard<std::mutex> lock(m);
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

    // Background work that must never hold up the main loop:
    //  - re-resolving rule domains every 60 s (DNS can take many seconds when
    //    the network is changing, the VPN is reconnecting or after sleep);
    //  - the heartbeat that keeps the status file fresh and reports a stuck loop.
    std::mutex bg_mutex;
    std::condition_variable bg_cv;
    bool bg_stop = false, resolve_now = false;
    std::thread resolver([&] {
        std::unique_lock<std::mutex> lk(bg_mutex);
        while (!bg_stop) {
            bg_cv.wait_for(lk, std::chrono::seconds(60), [&] { return bg_stop || resolve_now; });
            if (bg_stop) break;
            resolve_now = false;
            lk.unlock();
            try {
                resolve_names(rule_names(false), "periodic");
                monitor.wake();
            } catch (...) {
                log("error: background resolve failed: " + what_of(std::current_exception()));
            }
            lk.lock();
        }
    });
    std::atomic<const char*> step{"idle"};
    std::thread heartbeat([&] {
        std::unique_lock<std::mutex> lk(bg_mutex);
        std::int64_t warned_at = 0;
        auto last_alive_log = Clock::now();
        while (!bg_stop) {
            bg_cv.wait_for(lk, std::chrono::seconds(3), [&] { return bg_stop; });
            if (bg_stop) break;
            lk.unlock();
            try {
                std::int64_t now = now_unix(), behind = now - loop_alive_unix.load();
                if (behind >= 10 && behind / 10 != warned_at / 10) {
                    warned_at = behind;
                    log("warning: main loop busy for " + std::to_string(behind) + " s in step '" + step.load() + "'");
                } else if (behind < 10) {
                    warned_at = 0;
                }
                // Keep the status fresh while the loop is merely slow; let it go
                // stale after 2 minutes so a real hang still shows in the app.
                if (behind >= 4 && behind < 120 && status_sink) {
                    std::lock_guard<std::mutex> pl(published_mutex);
                    EngineStatus s = published;
                    s.updated_unix = now;
                    status_sink(s);
                }
                if (Clock::now() - last_alive_log >= std::chrono::minutes(10)) {
                    last_alive_log = Clock::now();
                    std::lock_guard<std::mutex> pl(published_mutex);
                    log("Alive: up " + duration_text(now - published.started_unix) + ", " +
                        std::to_string(published.blocked_addresses) + " addresses, " +
                        std::to_string(published.filters) + " filters, gate " + std::to_string(forwarder.queries()) +
                        " queries / " + std::to_string(forwarder.failures()) + " upstream failures, " +
                        std::to_string(published.connections_cut) + " connections cut");
                }
            } catch (...) {
            }
            lk.lock();
        }
    });

    std::optional<ConnectionStatus> last_status;
    std::string last_network = [&] {
        std::lock_guard<std::mutex> lock(m);
        return describe_network(ctx.snapshot, ctx.state.trust);
    }();
    std::vector<IpAddress> last_upstreams = upstreams;
    std::uint64_t last_gate_failures = 0;
    bool snapshot_failing = false;
    auto deadline = Clock::now() + std::chrono::seconds(opt.seconds > 0 ? opt.seconds : 365 * 24 * 3600);
    std::int64_t stamp = file_stamp(ctx.state_path);

    while (!control.stop_requested() && Clock::now() < deadline) {
        try {
            step = "wait";
            auto now = Clock::now();
            auto wake_at = now + std::chrono::seconds(2);
            {
                std::lock_guard<std::mutex> lock(m);
                if (auto t = stabilizer.next_change(now)) wake_at = std::min(wake_at, *t);
            }
            auto timeout = std::clamp(std::chrono::duration_cast<std::chrono::milliseconds>(wake_at - now),
                                      std::chrono::milliseconds(20), std::chrono::milliseconds(2000));
            bool changed = monitor.wait(timeout) > 0;
            if (control.stop_requested()) break;

            auto t_start = Clock::now();
            std::string timings;
            auto lap = [&, t = t_start](const char* name) mutable {
                auto n = Clock::now();
                timings += std::string(timings.empty() ? "" : ", ") + name + " " + ms_text(n - t);
                t = n;
            };

            // Live configuration changes (rules, trust, settings).
            step = "configuration";
            bool config_changed = false, rules_changed = false;
            if (auto s = file_stamp(ctx.state_path); s != stamp) {
                stamp = s;
                std::lock_guard<std::mutex> lock(m);
                std::string before = serialize_state(ctx.state);
                AppState rules_before;
                rules_before.rules = ctx.state.rules;
                std::string warnings;
                load_state(ctx, &warnings);
                if (!warnings.empty()) log("warning: state file: " + warnings);
                if (serialize_state(ctx.state) != before) {
                    config_changed = true;
                    AppState rules_after;
                    rules_after.rules = ctx.state.rules;
                    rules_changed = serialize_state(rules_before) != serialize_state(rules_after);
                    log(std::string("Configuration reloaded") + (rules_changed ? " (domain rules changed)" : ""));
                }
            }
            if (rules_changed) {
                std::lock_guard<std::mutex> lk(bg_mutex);
                resolve_now = true;
                bg_cv.notify_all();
            }

            step = "lock";
            std::lock_guard<std::mutex> lock(m);
            lap("lock");
            step = "network snapshot";
            std::string snap_err;
            bool snap_ok = refresh_snapshot(ctx, &snap_err);
            if (!snap_ok && !snapshot_failing) log("error: network snapshot failed: " + snap_err);
            if (snap_ok && snapshot_failing) log("Network snapshot works again");
            snapshot_failing = !snap_ok;
            if (changed) {
                std::string net = describe_network(ctx.snapshot, ctx.state.trust);
                if (net != last_network) {
                    log("Network changed:\n" + (net.empty() ? std::string("  (no interface is up)") : net));
                    last_network = net;
                }
            }
            {
                std::lock_guard<std::mutex> ul(upstream_mutex);
                upstreams = pick_upstreams(ctx);
                if (upstreams != last_upstreams) {
                    log("DNS gate upstreams: " + join_addresses(upstreams));
                    last_upstreams = upstreams;
                }
            }
            if (auto f = forwarder.failures(); f != last_gate_failures) {
                log("warning: DNS gate could not reach any upstream for " + std::to_string(f - last_gate_failures) +
                    " queries (upstreams: " + join_addresses(last_upstreams) + "); those apps got SERVFAIL");
                last_gate_failures = f;
            }
            lap("snapshot");
            step = "connection check";
            auto summary = current_summary(ctx, false);
            summary_now = summary;
            if (!last_status || *last_status != summary.status) {
                auto route = [](const char* family, const RouteVerdict& v) {
                    return std::string(family) + ": " + to_string(v.route) + (v.reason.empty() ? "" : ", " + v.reason);
                };
                log("Connection: " + describe(summary.status) + " (" + route("IPv4", summary.ipv4) + "; " +
                    route("IPv6", summary.ipv6) + ")");
                last_status = summary.status;
            }
            lap("route");
            step = "proxy check";
            std::string before = ctx.proxy.summary;
            if (refresh_proxy(ctx).summary != before) log(ctx.proxy.summary);
            lap("proxy");
            step = "enforce";
            enforce_now(changed ? "network change" : (config_changed ? "configuration" : "periodic"));
            lap("enforce");
            step = "publish";
            publish();
            if (Clock::now() - t_start > std::chrono::milliseconds(1500))
                log("slow: loop took " + ms_text(Clock::now() - t_start) + " (" + timings + ")");
            step = "dns rules";
            if (rules_changed && gate_ok && !win::install_nrpt_rules(ctx.state.rules, &err)) log("warning: " + err);
        } catch (...) {
            log("error: unexpected failure in step '" + std::string(step.load()) +
                "': " + what_of(std::current_exception()) + " - continuing");
            Sleep(500);
        }
    }

    log(control.stop_requested() ? "Engine: stop requested, removing filters" : "Engine: run time over, removing filters");
    {
        std::lock_guard<std::mutex> lk(bg_mutex);
        bg_stop = true;
        bg_cv.notify_all();
    }
    resolver.join();
    heartbeat.join();
    if (gate_ok) {
        if (!win::remove_nrpt_rules(&err)) log("warning: " + err + " - run 'ipsb-netdiag cleanup'");
        forwarder.stop();
    }
    etw.stop();
    wfp.close();
    control.attach(nullptr);
    monitor.stop();
    log("Stopped. All IP Safety Belt filters and DNS rules removed.");
    std::lock_guard<std::mutex> lock(m);
    status.running = false;
    status.blocked_addresses = status.filters = 0;
    publish();
    return 0;
}


}  // namespace ipsb::app
