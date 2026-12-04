// IP Safety Belt - small Windows helpers shared by the platform layer.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <optional>
#include <string>
#include <string_view>

#include "core/ip_address.hpp"

namespace ipsb::win {

std::string to_utf8(std::wstring_view w);
std::wstring to_wide(std::string_view s);
std::string error_message(unsigned long code);

std::optional<IpAddress> from_sockaddr(const sockaddr* sa);
std::optional<IpAddress> from_sockaddr_inet(const SOCKADDR_INET& sa);
SOCKADDR_INET to_sockaddr_inet(const IpAddress& a);

std::string format_mac(const unsigned char* bytes, unsigned long length);

}  // namespace ipsb::win
