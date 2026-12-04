// IP Safety Belt - system proxy awareness ("proxy mode" VPN clients such as Xray/sing-box).
// Enforcement needs no special case: the proxy's onward connections are ordinary flows.
// A trusted proxy only changes reporting. Trust is bound to the listening program's full
// executable path - never to the port, which anything could open.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ipsb {

struct ProxyServer {
    std::string scheme;  // "" = all protocols, otherwise "http", "https", "socks", "ftp"
    std::string host;
    std::uint16_t port = 0;
    std::string to_string() const;  // "host:port" (IPv6 hosts bracketed)
};

// Parses the WinINet "ProxyServer" syntax:
//   "127.0.0.1:10809"
//   "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808"
//   "http://proxy:8080", "[::1]:8080", "socks=localhost:1080"
// Entries without a usable port are skipped (WinINet defaults are not guessed).
std::vector<ProxyServer> parse_proxy_servers(std::string_view text);

// Parses the WinINet "ProxyOverride" list (';' or whitespace separated).
std::vector<std::string> parse_bypass_list(std::string_view text);

// True when `host` bypasses the proxy: wildcard ('*') patterns matched
// case-insensitively, and "<local>" for names without a dot.
bool proxy_bypassed(const std::vector<std::string>& bypass, std::string_view host);

// True for loopback literals and "localhost".
bool is_local_proxy_host(std::string_view host);

struct SystemProxyConfig {
    bool enabled = false;  // a manual proxy is switched on
    std::vector<ProxyServer> servers;
    std::vector<std::string> bypass;
    std::string pac_url;   // automatic configuration script, if any
    bool auto_detect = false;
};

// The server an HTTPS request would use (https=, then the all-protocol entry,
// then socks=). Nullptr when no manual proxy applies.
const ProxyServer* proxy_for_https(const SystemProxyConfig& config);

struct TrustedProxy {
    std::string program;  // full executable path of the listening program
    std::int64_t created_unix = 0;
};

// Case-insensitive path comparison ('/' and '\' are equivalent).
bool same_program(std::string_view a, std::string_view b);
const TrustedProxy* find_trusted_proxy(const std::vector<TrustedProxy>& trusted, std::string_view program);

enum class ProxyState {
    None,         // no system proxy
    ScriptOnly,   // only a PAC script / auto-detect: per-URL, not evaluated
    Remote,       // proxy on another machine - not a local VPN client
    NoListener,   // local proxy configured but nothing listens on it
    Untrusted,    // local proxy run by a program that is not trusted
    Trusted,      // local proxy run by a trusted program
};
const char* to_string(ProxyState s);

struct ProxyAssessment {
    ProxyState state = ProxyState::None;
    std::optional<ProxyServer> server;
    std::string program;  // listening program (may be empty when unreadable)
    std::uint32_t pid = 0;
    std::string summary;  // one line for status output
};

struct ProxyListener {
    std::uint32_t pid = 0;
    std::string program;  // empty when the process could not be opened
};

ProxyAssessment assess_proxy(const SystemProxyConfig& config, const std::optional<ProxyListener>& listener,
                             const std::vector<TrustedProxy>& trusted);

}  // namespace ipsb
