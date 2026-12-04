#include "platform/windows/win_proxy.hpp"

#include <array>
#include <cstring>
#include <iterator>
#include <type_traits>
#include <vector>

#include "platform/windows/win_util.hpp"

#include <sddl.h>
#include <winhttp.h>
#include <wtsapi32.h>

namespace ipsb::win {

namespace {

std::string take(LPWSTR s) {
    if (!s) return {};
    std::string out = to_utf8(s);
    GlobalFree(s);
    return out;
}

std::optional<std::wstring> reg_string(HKEY root, const wchar_t* key, const wchar_t* name) {
    DWORD size = 0;
    if (RegGetValueW(root, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS)
        return std::nullopt;
    std::wstring v(size / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, key, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, v.data(), &size) != ERROR_SUCCESS)
        return std::nullopt;
    v.resize(wcsnlen(v.c_str(), v.size()));
    return v;
}

std::optional<DWORD> reg_dword(HKEY root, const wchar_t* key, const wchar_t* name) {
    DWORD v = 0, size = sizeof v;
    if (RegGetValueW(root, key, name, RRF_RT_REG_DWORD, nullptr, &v, &size) != ERROR_SUCCESS) return std::nullopt;
    return v;
}

constexpr wchar_t kInternetSettings[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

bool running_as_system() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    unsigned char buf[256];
    DWORD len = 0;
    bool system = false;
    if (GetTokenInformation(token, TokenUser, buf, sizeof buf, &len))
        system = IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, WinLocalSystemSid) != FALSE;
    CloseHandle(token);
    return system;
}

// SID of the user signed in at the console, for a service running as SYSTEM.
std::optional<std::wstring> console_user_sid() {
    DWORD session = WTSGetActiveConsoleSessionId();
    if (session == 0xFFFFFFFF) return std::nullopt;
    HANDLE token = nullptr;
    if (!WTSQueryUserToken(session, &token)) return std::nullopt;
    unsigned char buf[256];
    DWORD len = 0;
    std::optional<std::wstring> out;
    if (GetTokenInformation(token, TokenUser, buf, sizeof buf, &len)) {
        LPWSTR text = nullptr;
        if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &text)) {
            out = text;
            LocalFree(text);
        }
    }
    CloseHandle(token);
    return out;
}

std::string program_path(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[32768];
    DWORD len = static_cast<DWORD>(std::size(buf));
    std::string out;
    if (QueryFullProcessImageNameW(h, 0, buf, &len)) out = to_utf8(std::wstring_view(buf, len));
    CloseHandle(h);
    return out;
}

template <typename Row>
std::optional<DWORD> scan(ULONG family, std::uint16_t port, const std::optional<IpAddress>& want) {
    std::vector<unsigned char> buf;
    DWORD size = 0, rc = ERROR_INSUFFICIENT_BUFFER;
    for (int attempt = 0; attempt < 5 && rc == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
        buf.resize(size ? size : 16 * 1024);
        size = static_cast<DWORD>(buf.size());
        rc = GetExtendedTcpTable(buf.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_LISTENER, 0);
    }
    if (rc != NO_ERROR) return std::nullopt;
    auto net_port = [](DWORD p) { return static_cast<std::uint16_t>(((p & 0xff) << 8) | ((p >> 8) & 0xff)); };
    std::optional<DWORD> wildcard;
    if constexpr (std::is_same_v<Row, MIB_TCPROW_OWNER_PID>) {
        auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto& r = t->table[i];
            if (net_port(r.dwLocalPort) != port) continue;
            unsigned char b[4];
            std::memcpy(b, &r.dwLocalAddr, 4);
            IpAddress local = IpAddress::v4({b[0], b[1], b[2], b[3]});
            if (want && local == *want) return r.dwOwningPid;
            if (local.is_unspecified() || (!want && local.is_loopback())) wildcard = r.dwOwningPid;
        }
    } else {
        auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            const auto& r = t->table[i];
            if (net_port(r.dwLocalPort) != port) continue;
            std::array<std::uint8_t, 16> b{};
            std::memcpy(b.data(), r.ucLocalAddr, 16);
            IpAddress local = IpAddress::v6(b);
            if (want && local == *want) return r.dwOwningPid;
            if (local.is_unspecified() || (!want && local.is_loopback())) wildcard = r.dwOwningPid;
        }
    }
    return wildcard;
}

}  // namespace

SystemProxyConfig read_system_proxy(std::string* error) {
    SystemProxyConfig cfg;
    HKEY root = HKEY_CURRENT_USER;
    std::wstring key = kInternetSettings;
    bool service = running_as_system();
    if (service) {
        // SYSTEM's own proxy settings are not the user's: read the hive of
        // the user signed in at the console instead.
        auto sid = console_user_sid();
        if (!sid) return cfg;  // nobody signed in: no user proxy
        root = HKEY_USERS;
        key = *sid + L"\\" + kInternetSettings;
    }
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie{};
    if (!service && WinHttpGetIEProxyConfigForCurrentUser(&ie)) {
        std::string proxy = take(ie.lpszProxy);
        std::string bypass = take(ie.lpszProxyBypass);
        cfg.pac_url = take(ie.lpszAutoConfigUrl);
        cfg.auto_detect = ie.fAutoDetect != FALSE;
        cfg.servers = parse_proxy_servers(proxy);
        cfg.enabled = !cfg.servers.empty();
        cfg.bypass = parse_bypass_list(bypass);
    } else if (!service && error) {
        *error = "WinHttpGetIEProxyConfigForCurrentUser: " + error_message(GetLastError());
    }
    if (!cfg.enabled) {
        // Fallback: the values proxy clients write directly.
        auto enabled = reg_dword(root, key.c_str(), L"ProxyEnable");
        auto server = reg_string(root, key.c_str(), L"ProxyServer");
        if (enabled && *enabled && server) {
            cfg.servers = parse_proxy_servers(to_utf8(*server));
            cfg.enabled = !cfg.servers.empty();
            if (auto o = reg_string(root, key.c_str(), L"ProxyOverride"))
                cfg.bypass = parse_bypass_list(to_utf8(*o));
        }
        if (cfg.pac_url.empty())
            if (auto pac = reg_string(root, key.c_str(), L"AutoConfigURL")) cfg.pac_url = to_utf8(*pac);
    }
    return cfg;
}

std::optional<ProxyListener> find_proxy_listener(const ProxyServer& server) {
    if (!is_local_proxy_host(server.host)) return std::nullopt;
    std::optional<IpAddress> want = IpAddress::parse(server.host);  // nullopt for "localhost"
    std::optional<DWORD> pid;
    if (!want || want->is_v4()) pid = scan<MIB_TCPROW_OWNER_PID>(AF_INET, server.port, want);
    if (!pid && (!want || want->is_v6())) pid = scan<MIB_TCP6ROW_OWNER_PID>(AF_INET6, server.port, want);
    if (!pid) return std::nullopt;
    return ProxyListener{*pid, program_path(*pid)};
}

ProxyAssessment detect_proxy(const std::vector<TrustedProxy>& trusted) {
    SystemProxyConfig cfg = read_system_proxy();
    std::optional<ProxyListener> listener;
    if (const ProxyServer* s = proxy_for_https(cfg)) listener = find_proxy_listener(*s);
    return assess_proxy(cfg, listener, trusted);
}

}  // namespace ipsb::win
