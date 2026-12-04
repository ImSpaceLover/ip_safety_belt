#include "core/proxy.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>

#include "core/ip_address.hpp"

namespace ipsb {

namespace {

std::string lower(std::string_view s) {
    std::string out(s);
    for (auto& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

std::optional<ProxyServer> parse_entry(std::string_view entry) {
    entry = trim(entry);
    if (entry.empty()) return std::nullopt;
    ProxyServer p;
    if (auto eq = entry.find('='); eq != std::string_view::npos) {
        p.scheme = lower(trim(entry.substr(0, eq)));
        entry = trim(entry.substr(eq + 1));
    }
    if (auto sep = entry.find("://"); sep != std::string_view::npos) {
        if (p.scheme.empty()) {
            std::string s = lower(entry.substr(0, sep));
            if (s == "socks" || s == "socks4" || s == "socks5") p.scheme = "socks";
        }
        entry.remove_prefix(sep + 3);
    }
    if (auto slash = entry.find('/'); slash != std::string_view::npos) entry = entry.substr(0, slash);
    std::string_view port_text;
    if (!entry.empty() && entry.front() == '[') {
        auto close = entry.find(']');
        if (close == std::string_view::npos) return std::nullopt;
        p.host = std::string(entry.substr(1, close - 1));
        std::string_view rest = entry.substr(close + 1);
        if (rest.size() < 2 || rest.front() != ':') return std::nullopt;
        port_text = rest.substr(1);
    } else {
        auto colon = entry.rfind(':');
        if (colon == std::string_view::npos || entry.find(':') != colon) return std::nullopt;
        p.host = std::string(entry.substr(0, colon));
        port_text = entry.substr(colon + 1);
    }
    if (p.host.empty() || port_text.empty() || port_text.size() > 5) return std::nullopt;
    unsigned long port = 0;
    for (char c : port_text) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
        port = port * 10 + static_cast<unsigned long>(c - '0');
    }
    if (port == 0 || port > 65535) return std::nullopt;
    p.port = static_cast<std::uint16_t>(port);
    return p;
}

bool wildcard_match(std::string_view pattern, std::string_view text) {
    // Iterative '*' matcher; both inputs already lower-case.
    std::size_t p = 0, t = 0, star = std::string_view::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == text[t] || pattern[p] == '?')) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

}  // namespace

std::string ProxyServer::to_string() const {
    bool v6 = host.find(':') != std::string::npos;
    return (v6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

std::vector<ProxyServer> parse_proxy_servers(std::string_view text) {
    std::vector<ProxyServer> out;
    std::size_t i = 0;
    while (i <= text.size()) {
        std::size_t end = text.find_first_of("; ", i);
        if (end == std::string_view::npos) end = text.size();
        if (auto p = parse_entry(text.substr(i, end - i))) out.push_back(std::move(*p));
        i = end + 1;
    }
    return out;
}

std::vector<std::string> parse_bypass_list(std::string_view text) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i <= text.size()) {
        std::size_t end = text.find_first_of("; \t\r\n", i);
        if (end == std::string_view::npos) end = text.size();
        auto item = trim(text.substr(i, end - i));
        if (!item.empty()) out.push_back(lower(item));
        i = end + 1;
    }
    return out;
}

bool proxy_bypassed(const std::vector<std::string>& bypass, std::string_view host) {
    std::string h = lower(host);
    while (!h.empty() && h.back() == '.') h.pop_back();
    for (const auto& raw : bypass) {
        std::string_view pattern = raw;
        if (pattern == "<local>") {
            if (h.find('.') == std::string::npos && h.find(':') == std::string::npos) return true;
            continue;
        }
        if (auto sep = pattern.find("://"); sep != std::string_view::npos) pattern.remove_prefix(sep + 3);
        if (wildcard_match(pattern, h)) return true;
    }
    return false;
}

bool is_local_proxy_host(std::string_view host) {
    std::string h = lower(host);
    if (h == "localhost") return true;
    auto a = IpAddress::parse(h);
    return a && a->is_loopback();
}

const ProxyServer* proxy_for_https(const SystemProxyConfig& config) {
    if (!config.enabled) return nullptr;
    for (const char* key : {"https", "", "socks"})
        for (const auto& s : config.servers)
            if (s.scheme == key) return &s;
    return nullptr;
}

bool same_program(std::string_view a, std::string_view b) {
    if (a.size() != b.size() || a.empty()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        char x = static_cast<char>(std::tolower(static_cast<unsigned char>(a[i] == '/' ? '\\' : a[i])));
        char y = static_cast<char>(std::tolower(static_cast<unsigned char>(b[i] == '/' ? '\\' : b[i])));
        if (x != y) return false;
    }
    return true;
}

const TrustedProxy* find_trusted_proxy(const std::vector<TrustedProxy>& trusted, std::string_view program) {
    for (const auto& t : trusted)
        if (same_program(t.program, program)) return &t;
    return nullptr;
}

const char* to_string(ProxyState s) {
    switch (s) {
        case ProxyState::None: return "none";
        case ProxyState::ScriptOnly: return "script-only";
        case ProxyState::Remote: return "remote";
        case ProxyState::NoListener: return "no-listener";
        case ProxyState::Untrusted: return "untrusted";
        case ProxyState::Trusted: return "trusted";
    }
    return "?";
}

ProxyAssessment assess_proxy(const SystemProxyConfig& config, const std::optional<ProxyListener>& listener,
                             const std::vector<TrustedProxy>& trusted) {
    ProxyAssessment a;
    const ProxyServer* server = proxy_for_https(config);
    if (!server) {
        // "Automatically detect settings" alone is the Windows default and
        // almost never finds a proxy; only an explicit setup script counts.
        if (!config.pac_url.empty()) {
            a.state = ProxyState::ScriptOnly;
            a.summary = "Proxy setup script " + config.pac_url + " (not evaluated)";
        } else {
            a.state = ProxyState::None;
            a.summary = "No system proxy";
        }
        return a;
    }
    a.server = *server;
    if (!is_local_proxy_host(server->host)) {
        a.state = ProxyState::Remote;
        a.summary = "System proxy " + server->to_string() + " is on another machine (not a local VPN client)";
        return a;
    }
    if (!listener) {
        a.state = ProxyState::NoListener;
        a.summary = "System proxy " + server->to_string() + " - nothing is listening (proxy app not running?)";
        return a;
    }
    a.pid = listener->pid;
    a.program = listener->program;
    std::string who = listener->program.empty() ? "pid " + std::to_string(listener->pid) : listener->program;
    if (!listener->program.empty() && find_trusted_proxy(trusted, listener->program)) {
        a.state = ProxyState::Trusted;
        a.summary = "Trusted proxy active: " + server->to_string() + " -> " + who;
    } else {
        a.state = ProxyState::Untrusted;
        a.summary = "System proxy " + server->to_string() + " -> " + who + " (not trusted)";
    }
    return a;
}

}  // namespace ipsb
