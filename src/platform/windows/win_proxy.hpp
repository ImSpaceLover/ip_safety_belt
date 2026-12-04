// IP Safety Belt - Windows system proxy detection.
#pragma once

#include <optional>
#include <string>

#include "core/proxy.hpp"

namespace ipsb::win {

// The current user's system proxy (Settings > Network > Proxy). Read with
// WinHttpGetIEProxyConfigForCurrentUser, with the Internet Settings registry
// values as a fallback. An elevated process of the same user sees the same
// settings.
SystemProxyConfig read_system_proxy(std::string* error = nullptr);

// The process listening on host:port (TCP), where host is a loopback literal
// or "localhost". A listener on the unspecified address counts as well.
std::optional<ProxyListener> find_proxy_listener(const ProxyServer& server);

// Detects and assesses the system proxy in one step.
ProxyAssessment detect_proxy(const std::vector<TrustedProxy>& trusted);

}  // namespace ipsb::win
