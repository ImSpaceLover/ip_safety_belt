// ipsb-netdiag - IP Safety Belt route-aware domain blocking (command-line tool).
//
// Enumerates interfaces, lets the user mark trusted VPN interfaces and
// trusted local proxies, manages domain rules, checks the public IP over
// HTTPS, shows what the route-aware policy engine decides for each configured
// domain, and - with `enforce` - blocks configured domains outside trusted
// VPN interfaces.

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "app/app.hpp"
#include "core/dns_cache.hpp"
#include "core/enforcement_plan.hpp"
#include "core/domain.hpp"
#include "core/event_log.hpp"
#include "core/network.hpp"
#include "core/policy.hpp"
#include "core/proxy.hpp"
#include "core/public_ip.hpp"
#include "core/rules.hpp"
#include "core/state_store.hpp"
#include "platform/windows/win_interfaces.hpp"
#include "platform/windows/win_net_monitor.hpp"
#include "platform/windows/win_public_ip.hpp"
#include "platform/windows/win_resolver.hpp"
#include "platform/windows/win_routes.hpp"
#include "platform/windows/win_util.hpp"
#include "platform/windows/win_dns_etw.hpp"
#include "platform/windows/win_wfp.hpp"
#include "platform/windows/win_connections.hpp"
#include "platform/windows/win_dns_forwarder.hpp"
#include "platform/windows/win_nrpt.hpp"
#include "platform/windows/win_proxy.hpp"

using namespace ipsb;
using namespace ipsb::app;

namespace {

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

int cmd_interfaces(Context& ctx, bool all) {
    if (!refresh_snapshot(ctx)) return 1;
    auto v4 = egress_for(win::default_probe(AddressFamily::V4));
    auto v6 = egress_for(win::default_probe(AddressFamily::V6));
    for (const auto& i : ctx.snapshot.interfaces) {
        bool interesting = i.oper_up || ctx.state.trust.find(i.guid) || all;
        if (!interesting || (!all && i.medium() == InterfaceMedium::Loopback)) continue;
        std::cout << i.alias << "\n";
        std::cout << "  GUID           " << i.guid << "\n";
        std::cout << "  Description    " << i.description << "\n";
        std::cout << "  Index / LUID   " << i.index << " / 0x" << std::hex << i.luid << std::dec << "\n";
        std::cout << "  Type           " << to_string(i.medium()) << " (ifType " << i.if_type << ")"
                  << (i.looks_like_vpn() ? ", looks like a VPN (informational only)" : "") << "\n";
        std::cout << "  State          " << (i.oper_up ? "up" : "down") << "\n";
        std::cout << "  Trust          " << trust_label(ctx, i) << "\n";
        std::cout << "  Addresses      " << join(i.unicast) << "\n";
        std::cout << "  Gateways       " << join(i.gateways) << "\n";
        std::cout << "  Default route  " << (i.default_route_v4 ? "IPv4 " : "") << (i.default_route_v6 ? "IPv6" : "")
                  << ((i.default_route_v4 || i.default_route_v6) ? "" : "-") << "\n";
        if ((v4 && *v4 == i.luid) || (v6 && *v6 == i.luid)) {
            std::cout << "  Carrying       default traffic for" << ((v4 && *v4 == i.luid) ? " IPv4" : "")
                      << ((v6 && *v6 == i.luid) ? " IPv6" : "") << "\n";
        }
        std::cout << "\n";
    }
    for (const auto& t : ctx.state.trust.all()) {
        if (!ctx.snapshot.by_guid(t.guid))
            std::cout << "Trusted interface " << t.guid << " (" << t.alias << ") is not present right now.\n";
    }
    return 0;
}

void print_route(const char* label, const RouteVerdict& v) {
    std::cout << label << (v.iface ? v.iface->alias : std::string("-")) << "  [" << to_string(v.route) << "]";
    if (!v.reason.empty()) std::cout << "  " << v.reason;
    std::cout << "\n";
}

int cmd_status(Context& ctx) {
    if (!refresh_snapshot(ctx)) return 1;
    auto s = current_summary(ctx, false);
    std::cout << "Connection       " << describe(s.status) << "\n";
    if (!s.detail.empty()) std::cout << "                 " << s.detail << "\n";
    print_route("IPv4 default     ", s.ipv4);
    print_route("IPv6 default     ", s.ipv6);
    std::cout << "Trusted VPN up   " << (s.trusted_vpn_operational ? "yes" : "no") << "\n";
    const auto& p = refresh_proxy(ctx);
    std::cout << "System proxy     " << p.summary << "\n";
    if (p.state == ProxyState::Trusted)
        std::cout << "                 Apps that use the system proxy (most browsers) reach configured domains\n"
                     "                 through it. Other apps, and anything the proxy itself sends direct, follow\n"
                     "                 the route above.\n";
    else if (p.state == ProxyState::Untrusted && !p.program.empty())
        std::cout << "                 If this is your VPN client in proxy mode: ipsb-netdiag trust-proxy\n";
    std::cout << "Filtering        " << (ctx.state.settings.filtering_enabled ? "enabled" : "DISABLED")
              << " (blocking happens only while 'ipsb-netdiag enforce' runs)\n";
    std::cout << "Enabled rules    " << ctx.state.rules.enabled_count() << "\n";
    auto candidates = win::tunnel_endpoint_candidates(ctx.snapshot);
    if (!candidates.empty())
        std::cout << "VPN endpoint candidates (host routes outside the tunnel): " << join(candidates) << "\n"
                  << "  add one with: ipsb-netdiag endpoint add <GUID> <address>\n";
    return 0;
}

RouteClass classify_check_path(const Context& ctx, const win::PublicIpFetch& f) {
    // Which interface owns the local address the HTTPS connection used?
    if (f.local_address) {
        for (const auto& i : ctx.snapshot.interfaces)
            if (std::find(i.unicast.begin(), i.unicast.end(), *f.local_address) != i.unicast.end())
                return classify_egress(i.luid, ctx.snapshot, ctx.state.trust).route;
    }
    if (f.remote_address) return classify_egress(egress_for(*f.remote_address), ctx.snapshot, ctx.state.trust).route;
    return RouteClass::Unknown;
}

void check_public_ip(Context& ctx, bool verbose) {
    for (AddressFamily fam : {AddressFamily::V4, AddressFamily::V6}) {
        auto f = win::fetch_public_ip(fam);
        f.observation.path = classify_check_path(ctx, f);
        auto change = ctx.public_ip.record(f.observation);
        const auto& o = f.observation;
        if (verbose || change) {
            std::cout << "[" << clock_text() << "] Public " << to_string(fam) << "  ";
            if (o.address)
                std::cout << o.address->to_string() << "  via " << to_string(o.path) << " path  (" << o.source << ")\n";
            else
                std::cout << "unavailable  (" << o.error << ")\n";
        }
        if (change && change->previous) {
            std::cout << "  ! Public " << to_string(fam) << " changed: " << change->previous->to_string() << " -> "
                      << change->current.to_string() << (change->direct_identity_changed ? "  (ISP address changed)" : "")
                      << "\n";
        }
        if (o.address && o.path == RouteClass::Direct) {
            auto mismatches = find_isp_address_mismatches(
                ctx.state.rules, fam == AddressFamily::V4 ? o.address : std::nullopt,
                fam == AddressFamily::V6 ? o.address : std::nullopt);
            for (const auto& m : mismatches)
                std::cout << "  ! Rule " << m.rule_id << " (" << m.domain << ") stored ISP " << to_string(m.family)
                          << " " << m.stored.to_string() << ", detected " << m.detected.to_string()
                          << ". Not changed automatically; update with: ipsb-netdiag rule use-current-ip " << m.rule_id
                          << "\n";
        }
    }
}

// Public IP as seen through the system proxy (the VPN exit, in proxy mode).
void check_public_ip_via_proxy(Context& ctx, bool verbose) {
    const auto& p = ctx.proxy;
    if (!proxy_in_use(p) || !p.server) return;
    std::string label = "via system proxy (" + (p.program.empty() ? p.server->to_string() : program_name(p.program)) +
                        (p.state == ProxyState::Trusted ? ", trusted)" : ", not trusted)");
    if (p.server->scheme == "socks") {
        if (verbose) std::cout << "[" << clock_text() << "] Public IP " << label << ": not checked (SOCKS-only proxy)\n";
        return;
    }
    for (AddressFamily fam : {AddressFamily::V4, AddressFamily::V6}) {
        auto f = win::fetch_public_ip(fam, 8000, p.server->to_string());
        auto change = ctx.proxy_ip.record(f.observation);
        const auto& o = f.observation;
        if (verbose || change) {
            std::cout << "[" << clock_text() << "] Public " << to_string(fam) << "  ";
            if (o.address)
                std::cout << o.address->to_string() << "  " << label << "  (" << o.source << ")\n";
            else
                std::cout << "unavailable " << label << "  (" << o.error << ")\n";
        }
        if (change && change->previous)
            std::cout << "  ! Public " << to_string(fam) << " through the proxy changed: " << change->previous->to_string()
                      << " -> " << change->current.to_string() << "\n";
    }
}

int cmd_public_ip(Context& ctx) {
    if (!refresh_snapshot(ctx)) return 1;
    refresh_proxy(ctx);
    check_public_ip(ctx, true);
    check_public_ip_via_proxy(ctx, true);
    return 0;
}

std::vector<IpAddress> resolve_into_cache(Context& ctx, const std::string& name, bool verbose) {
    DnsMessage m;
    std::string err;
    win::resolve_with_system(name, m, &err);
    if (verbose && !err.empty()) std::cerr << "resolver: " << err << "\n";
    ctx.dns.ingest(m, Clock::now(), "system-resolver");
    std::vector<IpAddress> out;
    for (const auto& a : m.answers)
        if (a.address && std::find(out.begin(), out.end(), *a.address) == out.end()) out.push_back(*a.address);
    if (verbose) {
        for (const auto& a : m.answers)
            if (!a.cname_target.empty()) std::cout << "  CNAME " << a.owner << " -> " << a.cname_target << "\n";
    }
    return out;
}

int cmd_route(Context& ctx, const std::vector<std::string>& targets) {
    if (!refresh_snapshot(ctx)) return 1;
    for (const auto& t : targets) {
        std::vector<IpAddress> addrs;
        if (auto ip = IpAddress::parse(t)) addrs.push_back(*ip);
        else addrs = resolve_into_cache(ctx, t, true);
        if (addrs.empty()) std::cout << t << ": no addresses\n";
        for (const auto& a : addrs) {
            auto r = win::lookup_route(a);
            auto v = classify_egress(r.interface_luid, ctx.snapshot, ctx.state.trust);
            std::cout << t << "  " << a.to_string() << "  -> " << (v.iface ? v.iface->alias : "?") << "  ["
                      << to_string(v.route) << "]";
            if (r.next_hop && !r.next_hop->is_unspecified()) std::cout << "  via " << r.next_hop->to_string();
            if (!r.error.empty()) std::cout << "  " << r.error;
            std::cout << "\n";
        }
    }
    return 0;
}

Decision evaluate(Context& ctx, const IpAddress& a, bool settling, std::optional<std::string> sni = {}) {
    FlowContext f;
    f.destination = a;
    f.destination_port = 443;
    f.egress_luid = egress_for(a);
    f.tls_sni = std::move(sni);
    auto endpoints = ctx.state.trust.tunnel_endpoints();
    PolicyInputs in{ctx.state.rules, ctx.dns, ctx.state.trust, ctx.snapshot, ctx.state.settings,
                    Clock::now(), settling, endpoints};
    return decide(f, in);
}

int cmd_check(Context& ctx, const std::vector<std::string>& names) {
    if (!refresh_snapshot(ctx)) return 1;
    refresh_proxy(ctx);
    for (const auto& raw : names) {
        auto parsed = parse_domain_input(raw);
        if (!parsed.domain) {
            std::cerr << raw << ": " << parsed.error << "\n";
            continue;
        }
        const auto& name = *parsed.domain;
        std::cout << name << "\n";
        auto addrs = resolve_into_cache(ctx, name, true);
        if (addrs.empty()) std::cout << "  no addresses from the system resolver\n";
        if (proxy_in_use(ctx.proxy) && ctx.state.rules.match(name)) {
            const auto& p = ctx.proxy;
            std::string who = p.program.empty() ? "pid " + std::to_string(p.pid) : program_name(p.program);
            if (proxy_bypassed(ctx.proxy_config.bypass, name))
                std::cout << "  via system proxy  bypassed (proxy exception list) - judged like any direct connection below\n";
            else if (p.state == ProxyState::Trusted)
                std::cout << "  via system proxy  allow (trusted-proxy) apps connect to " << p.server->to_string() << " ("
                          << who << "), which carries the request on.\n"
                          << "                    If the proxy's own routing sends this name direct, that connection is\n"
                          << "                    judged like any direct connection below.\n";
            else
                std::cout << "  via system proxy  not filtered: apps connect to " << p.server->to_string() << " (" << who
                          << "), which is NOT trusted.\n"
                          << "                    Its onward connections are judged like any direct connection below.\n"
                          << "                    If it is your VPN client in proxy mode: ipsb-netdiag trust-proxy\n";
        }
        for (const auto& a : addrs) {
            // Evaluate as a TLS connection to this name (SNI visible), and as
            // a connection where only the address is known.
            auto with_sni = evaluate(ctx, a, false, name);
            auto addr_only = evaluate(ctx, a, false);
            std::cout << "  " << a.to_string() << "\n";
            std::cout << "    with SNI      " << to_string(with_sni.verdict) << "  (" << to_string(with_sni.reason)
                      << ") " << with_sni.explanation << "\n";
            std::cout << "    address only  " << to_string(addr_only.verdict) << "  (" << to_string(addr_only.reason)
                      << ") " << addr_only.explanation << "\n";
        }
    }
    std::cout << "\nDry run: nothing was blocked. 'ipsb-netdiag enforce' applies these decisions.\n";
    return 0;
}

int cmd_trust(Context& ctx, const std::string& token, bool trusted) {
    if (!refresh_snapshot(ctx)) return 1;
    const auto* i = find_interface(ctx.snapshot, token);
    if (!i) {
        if (!trusted && ctx.state.trust.remove(token)) return save_state(ctx) ? 0 : 1;
        std::cerr << "error: no single interface matches '" << token
                  << "'. Use the GUID from 'ipsb-netdiag interfaces'.\n";
        return 1;
    }
    if (trusted && i->medium() != InterfaceMedium::Tunnel && i->medium() != InterfaceMedium::Virtual &&
        !i->looks_like_vpn()) {
        std::cout << "note: '" << i->alias << "' looks like a physical adapter. Trusting it would allow configured "
                     "domains over that path.\n";
    }
    ctx.state.trust.set_trusted(*i, trusted, now_unix());
    if (!save_state(ctx)) return 1;
    std::cout << (trusted ? "Trusted: " : "Untrusted: ") << i->alias << " " << i->guid << " (" << i->description
              << ")\n";
    return 0;
}

int cmd_proxy(Context& ctx) {
    const auto& p = refresh_proxy(ctx);
    const auto& c = ctx.proxy_config;
    std::cout << "System proxy     " << (c.enabled ? "on" : "off") << "\n";
    for (const auto& srv : c.servers)
        std::cout << "  Server         " << (srv.scheme.empty() ? "all" : srv.scheme) << " = " << srv.to_string() << "\n";
    if (!c.bypass.empty()) {
        std::cout << "  Exceptions     ";
        for (std::size_t i = 0; i < c.bypass.size(); ++i) std::cout << (i ? "; " : "") << c.bypass[i];
        std::cout << "\n";
    }
    if (!c.pac_url.empty()) std::cout << "  Setup script   " << c.pac_url << " (not evaluated)\n";
    if (c.auto_detect) std::cout << "  Auto-detect    on (not evaluated)\n";
    if (p.server) std::cout << "  Used for HTTPS " << p.server->to_string() << "\n";
    if (proxy_in_use(p))
        std::cout << "  Listening      " << (p.program.empty() ? "(program not readable - run as administrator)" : p.program)
                  << " (pid " << p.pid << ")\n";
    std::cout << "State            " << p.summary << "\n";
    if (!ctx.state.proxies.empty()) {
        std::cout << "Trusted proxy programs:\n";
        for (const auto& t : ctx.state.proxies) std::cout << "  " << t.program << "\n";
    }
    if (p.state == ProxyState::Untrusted && !p.program.empty())
        std::cout << "\nIf this is your VPN client in proxy mode, trust it with: ipsb-netdiag trust-proxy\n";
    return 0;
}

int cmd_trust_proxy(Context& ctx, const std::vector<std::string>& args, bool trusted) {
    std::string program;
    if (!args.empty()) {
        program = args[0];
    } else {
        const auto& p = refresh_proxy(ctx);
        if (!proxy_in_use(p)) {
            std::cerr << "error: " << p.summary << ". Turn on your VPN client's proxy mode first, or pass the program path.\n";
            return 1;
        }
        if (p.program.empty()) {
            std::cerr << "error: cannot read the path of pid " << p.pid
                      << " (it may run elevated). Run this as administrator, or pass the program path.\n";
            return 1;
        }
        program = p.program;
    }
    auto& list = ctx.state.proxies;
    auto it = std::find_if(list.begin(), list.end(), [&](const TrustedProxy& t) { return same_program(t.program, program); });
    if (trusted) {
        if (it == list.end()) list.push_back({program, now_unix()});
    } else {
        if (it == list.end()) {
            std::cerr << "error: '" << program << "' is not a trusted proxy program\n";
            return 1;
        }
        list.erase(it);
    }
    if (!save_state(ctx)) return 1;
    std::cout << (trusted ? "Trusted proxy program: " : "No longer trusted: ") << program << "\n";
    if (trusted)
        std::cout << "Apps that use the system proxy while this program serves it are reported as going through\n"
                     "your VPN. Connections the program itself makes directly are still blocked for configured domains.\n";
    return 0;
}

int cmd_endpoint(Context& ctx, const std::vector<std::string>& args) {
    if (args.size() != 3 || (args[0] != "add" && args[0] != "remove")) {
        std::cerr << "usage: ipsb-netdiag endpoint add|remove <GUID> <address>\n";
        return 2;
    }
    auto* t = ctx.state.trust.find(args[1]);
    auto ip = IpAddress::parse(args[2]);
    if (!t || !ip) {
        std::cerr << "error: unknown trusted interface GUID or invalid address\n";
        return 1;
    }
    auto& eps = t->tunnel_endpoints;
    auto it = std::find(eps.begin(), eps.end(), *ip);
    if (args[0] == "add" && it == eps.end()) eps.push_back(*ip);
    if (args[0] == "remove" && it != eps.end()) eps.erase(it);
    t->updated_unix = now_unix();
    return save_state(ctx) ? 0 : 1;
}

std::optional<IpAddress> current_direct_ip(Context& ctx, AddressFamily fam) {
    auto f = win::fetch_public_ip(fam);
    f.observation.path = classify_check_path(ctx, f);
    if (!f.observation.address) return std::nullopt;
    if (f.observation.path != RouteClass::Direct) {
        std::cout << "note: the " << to_string(fam) << " check used a " << to_string(f.observation.path)
                  << " path, so " << f.observation.address->to_string() << " is not the ISP address; not stored.\n";
        return std::nullopt;
    }
    return f.observation.address;
}

void print_rule(const DomainRule& r) {
    std::cout << "#" << r.id << "  " << r.domain << "  [" << to_string(r.match) << "]  "
              << (r.enabled ? "enabled" : "disabled") << "\n";
    std::cout << "     ISP IPv4 " << (r.isp_ipv4 ? r.isp_ipv4->to_string() : "-") << "   ISP IPv6 "
              << (r.isp_ipv6 ? r.isp_ipv6->to_string() : "-") << "\n";
    std::cout << "     Covers: " << describe_coverage(r.domain, r.match) << "\n";
    std::cout << "     Created " << clock_text(r.created_unix) << "   Updated " << clock_text(r.updated_unix) << "\n";
}

int cmd_rule(Context& ctx, const std::vector<std::string>& args) {
    auto usage = [] {
        std::cerr << "usage: ipsb-netdiag rule add <domain> [--exact] [--use-current-ip]\n"
                     "       ipsb-netdiag rule list\n"
                     "       ipsb-netdiag rule enable|disable|remove|use-current-ip <id>\n"
                     "       ipsb-netdiag rule edit <id> <domain> [--exact|--subdomains]\n";
        return 2;
    };
    if (args.empty()) return usage();
    const std::string& sub = args[0];
    auto has = [&](const char* flag) { return std::find(args.begin(), args.end(), flag) != args.end(); };

    if (sub == "list") {
        if (ctx.state.rules.all().empty()) std::cout << "No rules.\n";
        for (const auto& r : ctx.state.rules.all()) print_rule(r);
        return 0;
    }
    if (sub == "add") {
        if (args.size() < 2) return usage();
        auto parsed = parse_domain_input(args[1]);
        if (!parsed.domain) {
            std::cerr << "error: " << parsed.error << "\n";
            return 1;
        }
        if (!parsed.note.empty()) std::cout << "note: " << parsed.note << "\n";
        DomainRule r;
        r.domain = *parsed.domain;
        r.match = has("--exact") ? MatchMode::Exact : MatchMode::IncludeSubdomains;
        r.created_unix = r.updated_unix = now_unix();
        if (has("--use-current-ip")) {
            if (!refresh_snapshot(ctx)) return 1;
            r.isp_ipv4 = current_direct_ip(ctx, AddressFamily::V4);
            r.isp_ipv6 = current_direct_ip(ctx, AddressFamily::V6);
        }
        auto id = ctx.state.rules.add(r);
        if (!id) {
            std::cerr << "error: an identical rule already exists\n";
            return 1;
        }
        if (!save_state(ctx)) return 1;
        print_rule(*ctx.state.rules.find(id));
        return 0;
    }
    if (args.size() < 2) return usage();
    std::int64_t id = std::strtoll(args[1].c_str(), nullptr, 10);
    DomainRule* r = ctx.state.rules.find(id);
    if (!r) {
        std::cerr << "error: no rule #" << args[1] << "\n";
        return 1;
    }
    if (sub == "enable" || sub == "disable") {
        ctx.state.rules.set_enabled(id, sub == "enable", now_unix());
    } else if (sub == "remove") {
        ctx.state.rules.remove(id);
        std::cout << "Removed rule #" << id << "\n";
        return save_state(ctx) ? 0 : 1;
    } else if (sub == "use-current-ip") {
        if (!refresh_snapshot(ctx)) return 1;
        auto v4 = current_direct_ip(ctx, AddressFamily::V4);
        auto v6 = current_direct_ip(ctx, AddressFamily::V6);
        if (!v4 && !v6) {
            std::cerr << "error: no public IP measured over the direct ISP path; nothing stored\n";
            return 1;
        }
        if (v4) r->isp_ipv4 = v4;
        if (v6) r->isp_ipv6 = v6;
        r->updated_unix = now_unix();
    } else if (sub == "edit") {
        if (args.size() < 3) return usage();
        auto parsed = parse_domain_input(args[2]);
        if (!parsed.domain) {
            std::cerr << "error: " << parsed.error << "\n";
            return 1;
        }
        DomainRule copy = *r;
        copy.domain = *parsed.domain;
        if (has("--exact")) copy.match = MatchMode::Exact;
        if (has("--subdomains")) copy.match = MatchMode::IncludeSubdomains;
        copy.updated_unix = now_unix();
        if (!ctx.state.rules.update(copy)) {
            std::cerr << "error: an identical rule already exists\n";
            return 1;
        }
    } else {
        return usage();
    }
    if (!save_state(ctx)) return 1;
    print_rule(*ctx.state.rules.find(id));
    return 0;
}

// ---------------------------------------------------------------------------
// watch: continuous monitoring (spec 4.3, 6.4, 7)
// ---------------------------------------------------------------------------

std::atomic<bool> g_stop{false};
win::NetworkMonitor* g_monitor = nullptr;

BOOL WINAPI on_console_ctrl(DWORD) {
    g_stop = true;
    if (g_monitor) g_monitor->wake();
    return TRUE;
}

void diff_interfaces(const NetworkSnapshot& before, const NetworkSnapshot& after) {
    for (const auto& i : after.interfaces) {
        const auto* old = before.by_luid(i.luid);
        if (!old) std::cout << "[" << clock_text() << "] Interface added: " << i.alias << " (" << i.description << ")\n";
        else if (old->oper_up != i.oper_up)
            std::cout << "[" << clock_text() << "] Interface " << (i.oper_up ? "connected" : "disconnected") << ": "
                      << i.alias << "\n";
        else if (old->unicast != i.unicast)
            std::cout << "[" << clock_text() << "] Addresses changed on " << i.alias << ": " << join(i.unicast) << "\n";
    }
    for (const auto& i : before.interfaces)
        if (!after.by_luid(i.luid)) std::cout << "[" << clock_text() << "] Interface removed: " << i.alias << "\n";
}

int cmd_watch(Context& ctx, int interval_seconds) {
    win::NetworkMonitor monitor;
    std::string err;
    if (!monitor.start(&err)) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }
    g_monitor = &monitor;
    SetConsoleCtrlHandler(on_console_ctrl, TRUE);

    NetworkSettleTracker settle;
    if (!refresh_snapshot(ctx)) return 1;
    NetworkSnapshot previous = ctx.snapshot;
    std::optional<ConnectionStatus> last_status;
    std::map<std::string, std::string> last_verdicts;  // "rule|address" -> verdict text
    auto next_ip_check = Clock::now();
    auto next_dns_seed = Clock::now();
    bool reevaluate_after_settle = false;
    bool first_ip_check = true;

    std::cout << "Watching network changes (Ctrl+C to stop). Public IP every " << interval_seconds << " s.\n"
              << "Dry run: decisions are displayed, nothing is blocked.\n\n";

    while (!g_stop) {
        auto now = Clock::now();
        auto timeout = std::chrono::duration_cast<std::chrono::milliseconds>(std::min(next_ip_check, next_dns_seed) - now);
        if (settle.settling(now)) timeout = std::min(timeout, settle.window());
        timeout = std::clamp(timeout, std::chrono::milliseconds(200), std::chrono::milliseconds(60000));

        std::uint64_t changes = monitor.wait(timeout);
        if (g_stop) break;
        now = Clock::now();
        if (changes) {
            settle.on_change(now);
            reevaluate_after_settle = true;
        }

        if (!refresh_snapshot(ctx)) continue;
        diff_interfaces(previous, ctx.snapshot);
        previous = ctx.snapshot;

        bool settling = settle.settling(now);
        auto summary = current_summary(ctx, settling);
        if (!last_status || *last_status != summary.status) {
            std::cout << "[" << clock_text() << "] Connection: " << describe(summary.status);
            if (summary.ipv4.iface) std::cout << "  | IPv4 via " << summary.ipv4.iface->alias;
            if (summary.ipv6.iface) std::cout << "  | IPv6 via " << summary.ipv6.iface->alias;
            if (!summary.detail.empty()) std::cout << "  | " << summary.detail;
            std::cout << "\n";
            last_status = summary.status;
        }

        {
            std::string before = ctx.proxy.summary;
            const auto& p = refresh_proxy(ctx);
            if (p.summary != before) {
                std::cout << "[" << clock_text() << "] " << p.summary << "\n";
                if (proxy_in_use(p)) next_ip_check = std::min(next_ip_check, now);
            }
        }

        if (!settling && reevaluate_after_settle) {
            reevaluate_after_settle = false;
            next_ip_check = now;  // public IP may have changed with the route
            next_dns_seed = now;
        }

        if (now >= next_dns_seed) {
            ctx.dns.expire(now);
            for (const auto& r : ctx.state.rules.all())
                if (r.enabled) resolve_into_cache(ctx, r.domain, false);
            next_dns_seed = now + std::chrono::seconds(interval_seconds);
        }

        for (const auto& r : ctx.state.rules.all()) {
            if (!r.enabled) continue;
            for (const auto& a : ctx.dns.addresses_for(r.domain, now)) {
                auto d = evaluate(ctx, a, settling);
                std::string text = std::string(to_string(d.verdict)) + " (" + to_string(d.reason) + ")";
                std::string key = std::to_string(r.id) + "|" + a.to_string();
                if (last_verdicts[key] != text) {
                    std::cout << "[" << clock_text() << "] " << r.domain << " " << a.to_string() << ": " << text
                              << " - " << d.explanation << "\n";
                    last_verdicts[key] = text;
                }
            }
        }

        if (now >= next_ip_check && !settling) {
            check_public_ip(ctx, first_ip_check);  // afterwards only changes are printed
            check_public_ip_via_proxy(ctx, first_ip_check);
            first_ip_check = false;
            next_ip_check = Clock::now() + std::chrono::seconds(interval_seconds);
        }
    }
    monitor.stop();
    g_monitor = nullptr;
    std::cout << "Stopped.\n";
    return 0;
}

// ---------------------------------------------------------------------------
// dns-monitor: passive DNS via ETW (phase 2)
// ---------------------------------------------------------------------------

int cmd_dns_monitor(Context& ctx, int seconds, bool raw) {
    std::mutex m;
    win::DnsEtwMonitor etw;
    std::string err;
    std::uint64_t observed = 0;
    bool ok = etw.start(
        [&](const win::DnsObservation& o) {
            std::lock_guard<std::mutex> lock(m);
            ++observed;
            ctx.dns.ingest(o.message, Clock::now(), "etw-dns-client");
            std::string chain = o.message.questions.empty() ? o.query_name : o.message.questions[0].name;
            std::vector<IpAddress> addrs;
            for (const auto& a : o.message.answers) {
                if (!a.cname_target.empty()) chain += " -> " + a.cname_target;
                if (a.address) addrs.push_back(*a.address);
            }
            const DomainRule* r = nullptr;
            for (const auto& a : o.message.answers)
                if (!r) r = ctx.state.rules.match(a.owner);
            if (!r && !o.message.questions.empty()) r = ctx.state.rules.match(o.message.questions[0].name);
            std::cout << "[" << clock_text() << "] pid " << o.process_id << "  " << chain << " = " << join(addrs)
                      << (r ? "  [configured: " + r->domain + "]" : "") << "\n";
            if (raw) std::cout << "    event " << o.event_id << " results: " << o.raw_results << "\n";
            std::cout.flush();
        },
        std::chrono::seconds(600), &err);
    if (!ok) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }
    std::cout << "Observing system DNS resolutions"
              << (seconds > 0 ? " for " + std::to_string(seconds) + " s" : " (Ctrl+C to stop)") << "...\n";
    std::cout.flush();
    SetConsoleCtrlHandler(on_console_ctrl, TRUE);
    auto until = Clock::now() + std::chrono::seconds(seconds > 0 ? seconds : 365 * 24 * 3600);
    while (!g_stop && Clock::now() < until) Sleep(200);
    etw.stop();
    std::cout << "Stopped. " << observed << " resolutions observed (" << etw.events_seen()
              << " DNS client events).\n";
    return 0;
}

// ---------------------------------------------------------------------------
// enforce: WFP enforcement prototype (phase 3)
// ---------------------------------------------------------------------------

EngineControl* g_engine = nullptr;

BOOL WINAPI on_enforce_ctrl(DWORD) {
    if (g_engine) g_engine->request_stop();
    return TRUE;
}

int cmd_enforce(Context& ctx, const EnforceOptions& opt) {
    EngineControl control;
    g_engine = &control;
    SetConsoleCtrlHandler(on_enforce_ctrl, TRUE);
    std::cout << "Enforcing in this window; Ctrl+C stops and removes everything.\n"
                 "(The installed IP Safety Belt service does the same in the background.)\n";
    int rc = run_enforcement(ctx, opt, control, [](const std::string& line) {
        std::cout << "[" << clock_text() << "] " << line << "\n";
        std::cout.flush();
    });
    g_engine = nullptr;
    return rc;
}

int cmd_cleanup() {
    std::string err;
    if (!win::remove_nrpt_rules(&err)) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }
    std::cout << "Removed IP Safety Belt NRPT rules and flushed the DNS cache. (WFP filters never outlive the "
                 "process.)\n";
    return 0;
}

int cmd_strict(Context& ctx, const std::vector<std::string>& args) {
    if (args.size() != 1 || (args[0] != "on" && args[0] != "off")) {
        std::cerr << "usage: ipsb-netdiag strict on|off\n";
        return 2;
    }
    ctx.state.settings.ambiguous_domain = args[0] == "on" ? UncertaintyPolicy::Block : UncertaintyPolicy::LogAndLeaveUntouched;
    if (!save_state(ctx)) return 1;
    std::cout << "Strict mode " << args[0]
              << (args[0] == "on" ? ": addresses shared with unrelated domains are blocked too (may break other sites).\n"
                                  : ": shared addresses are left untouched.\n");
    return 0;
}

int cmd_selftest() {
    std::string r = win::wfp_constants_selftest();
    if (!r.empty()) {
        std::cerr << "selftest FAILED: " << r << "\n";
        return 1;
    }
    std::cout << "selftest passed\n";
    return 0;
}

int cmd_filtering(Context& ctx, const std::vector<std::string>& args) {
    if (args.size() != 1 || (args[0] != "on" && args[0] != "off")) {
        std::cerr << "usage: ipsb-netdiag filtering on|off\n";
        return 2;
    }
    ctx.state.settings.filtering_enabled = args[0] == "on";
    if (!save_state(ctx)) return 1;
    std::cout << "Filtering " << (ctx.state.settings.filtering_enabled ? "enabled" : "disabled") << ".\n";
    return 0;
}

void print_usage() {
    std::cout << "ipsb-netdiag " IPSB_VERSION " - IP Safety Belt route-aware domain blocking\n\n"
                 "usage: ipsb-netdiag [--state <file>] <command> [args]\n\n"
                 "  interfaces [--all]            List adapters: GUID, type, state, trust, default routes\n"
                 "  status                        Connection classification (direct / trusted VPN / ...)\n"
                 "  public-ip                     Detect public IPv4 and IPv6 over HTTPS\n"
                 "  route <host|address>...       Show the interface the OS route selects\n"
                 "  check <domain>...             Dry-run policy decision for each resolved address\n"
                 "  trust <GUID|alias|index>      Mark an interface as a trusted VPN\n"
                 "  untrust <GUID|alias|index>    Remove trust\n"
                 "  endpoint add|remove <GUID> <address>   VPN server address (outer transport)\n"
                 "  proxy                         System proxy and the program serving it (VPN proxy mode)\n"
                 "  trust-proxy [program]         Trust the program serving the system proxy (default: current)\n"
                 "  untrust-proxy [program]       Remove proxy trust\n"
                 "  rule add <domain> [--exact] [--use-current-ip]\n"
                 "  rule list | enable | disable | remove | use-current-ip <id>\n"
                 "  rule edit <id> <domain> [--exact|--subdomains]\n"
                 "  filtering on|off              Global switch (stored for the future service)\n"
                 "  watch [--interval <seconds>]  Monitor route/interface/public IP changes live (dry run)\n"
                 "  dns-monitor [--seconds N] [--raw]   Passive DNS via the DNS Client ETW provider (admin)\n"
                 "  enforce [--seconds N] [--no-sync-dns] [--no-cut]\n"
                 "                                BLOCK configured domains outside trusted VPNs via WFP (admin).\n"
                 "                                Configured names resolve through a local DNS gate that installs\n"
                 "                                the block before answering; open connections that lose their\n"
                 "                                permit (e.g. VPN disabled) are cut.\n"
                 "  strict on|off                 Also block addresses shared with unrelated domains\n"
                 "  cleanup                       Remove leftover DNS gate rules after a crash (admin)\n"
                 "  selftest                      Internal consistency checks\n\n"
                 "State file (default): " << default_state_path() << "\n"
                 "Only 'enforce' blocks traffic, and only while it runs: its WFP filters are\n"
                 "dynamic and disappear when it exits, crashes or is killed.\n";
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.push_back(win::to_utf8(argv[i]));

    Context ctx;
    ctx.state_path = default_state_path();
    if (args.size() >= 2 && args[0] == "--state") {
        ctx.state_path = args[1];
        args.erase(args.begin(), args.begin() + 2);
    }
    if (args.empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h") {
        print_usage();
        return args.empty() ? 2 : 0;
    }
    if (args[0] == "version" || args[0] == "--version") {
        std::cout << "ipsb-netdiag " IPSB_VERSION "\n";
        return 0;
    }
    if (!load_state(ctx)) return 1;

    const std::string cmd = args[0];
    std::vector<std::string> rest(args.begin() + 1, args.end());
    if (cmd == "interfaces") return cmd_interfaces(ctx, !rest.empty() && rest[0] == "--all");
    if (cmd == "status") return cmd_status(ctx);
    if (cmd == "public-ip") return cmd_public_ip(ctx);
    if (cmd == "route" && !rest.empty()) return cmd_route(ctx, rest);
    if (cmd == "check" && !rest.empty()) return cmd_check(ctx, rest);
    if (cmd == "trust" && rest.size() == 1) return cmd_trust(ctx, rest[0], true);
    if (cmd == "untrust" && rest.size() == 1) return cmd_trust(ctx, rest[0], false);
    if (cmd == "endpoint") return cmd_endpoint(ctx, rest);
    if (cmd == "proxy") return cmd_proxy(ctx);
    if (cmd == "trust-proxy" && rest.size() <= 1) return cmd_trust_proxy(ctx, rest, true);
    if (cmd == "untrust-proxy" && rest.size() <= 1) return cmd_trust_proxy(ctx, rest, false);
    if (cmd == "rule") return cmd_rule(ctx, rest);
    if (cmd == "filtering") return cmd_filtering(ctx, rest);
    auto int_flag = [&](const char* name, int fallback) {
        for (std::size_t i = 0; i + 1 < rest.size(); ++i)
            if (rest[i] == name) return std::atoi(rest[i + 1].c_str());
        return fallback;
    };
    auto has_flag = [&](const char* name) { return std::find(rest.begin(), rest.end(), name) != rest.end(); };
    if (cmd == "dns-monitor") return cmd_dns_monitor(ctx, int_flag("--seconds", 0), has_flag("--raw"));
    if (cmd == "enforce") {
        EnforceOptions o;
        o.seconds = int_flag("--seconds", 0);
        o.sync_dns = !has_flag("--no-sync-dns");
        o.cut = !has_flag("--no-cut");
        return cmd_enforce(ctx, o);
    }
    if (cmd == "cleanup") return cmd_cleanup();
    if (cmd == "strict") return cmd_strict(ctx, rest);
    if (cmd == "selftest") return cmd_selftest();
    if (cmd == "watch") {
        int interval = 60;
        if (rest.size() == 2 && rest[0] == "--interval") interval = std::max(10, std::atoi(rest[1].c_str()));
        return cmd_watch(ctx, interval);
    }
    print_usage();
    return 2;
}
