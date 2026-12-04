#include "platform/windows/win_util.hpp"

#include <array>
#include <cstdio>
#include <cstring>

namespace ipsb::win {

std::string to_utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring to_wide(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string error_message(unsigned long code) {
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, reinterpret_cast<wchar_t*>(&buf), 0, nullptr);
    if (n == 0) {
        // WinHTTP (12xxx) error texts live in winhttp.dll, not the system table.
        if (HMODULE winhttp = GetModuleHandleW(L"winhttp.dll")) {
            n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE |
                                   FORMAT_MESSAGE_IGNORE_INSERTS,
                               winhttp, code, 0, reinterpret_cast<wchar_t*>(&buf), 0, nullptr);
        }
    }
    std::string msg = n ? to_utf8(std::wstring_view(buf, n)) : std::string("error");
    if (buf) LocalFree(buf);
    while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r' || msg.back() == ' ')) msg.pop_back();
    return msg + " (" + std::to_string(code) + ")";
}

std::optional<IpAddress> from_sockaddr(const sockaddr* sa) {
    if (!sa) return std::nullopt;
    if (sa->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(sa);
        std::array<std::uint8_t, 4> b{};
        std::memcpy(b.data(), &in->sin_addr, 4);
        return IpAddress::v4(b);
    }
    if (sa->sa_family == AF_INET6) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(sa);
        std::array<std::uint8_t, 16> b{};
        std::memcpy(b.data(), &in6->sin6_addr, 16);
        return IpAddress::v6(b);
    }
    return std::nullopt;
}

std::optional<IpAddress> from_sockaddr_inet(const SOCKADDR_INET& sa) {
    return from_sockaddr(reinterpret_cast<const sockaddr*>(&sa));
}

SOCKADDR_INET to_sockaddr_inet(const IpAddress& a) {
    SOCKADDR_INET s{};
    if (a.is_v4()) {
        s.Ipv4.sin_family = AF_INET;
        std::memcpy(&s.Ipv4.sin_addr, a.data(), 4);
    } else {
        s.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&s.Ipv6.sin6_addr, a.data(), 16);
    }
    return s;
}

std::string format_mac(const unsigned char* bytes, unsigned long length) {
    std::string out;
    char buf[4];
    for (unsigned long i = 0; i < length; ++i) {
        std::snprintf(buf, sizeof buf, i ? "-%02X" : "%02X", bytes[i]);
        out += buf;
    }
    return out;
}

}  // namespace ipsb::win
