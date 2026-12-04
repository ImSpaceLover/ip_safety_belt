// IP Safety Belt - portable IPv4/IPv6 address value type.
#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace ipsb {

enum class AddressFamily : std::uint8_t { V4, V6 };

const char* to_string(AddressFamily family);

// Value type holding either an IPv4 or an IPv6 address in network byte order.
// Parsing and formatting are implemented without OS socket APIs so the type
// behaves identically on every platform and in unit tests.
class IpAddress {
public:
    IpAddress() = default;  // 0.0.0.0

    static IpAddress v4(std::array<std::uint8_t, 4> bytes);
    static IpAddress v6(std::array<std::uint8_t, 16> bytes);

    // Accepts dotted-quad IPv4 and RFC 4291 IPv6 text (including "::" and an
    // embedded IPv4 tail). Zone identifiers ("%eth0") and brackets are rejected.
    static std::optional<IpAddress> parse(std::string_view text);

    AddressFamily family() const { return family_; }
    bool is_v4() const { return family_ == AddressFamily::V4; }
    bool is_v6() const { return family_ == AddressFamily::V6; }

    const std::uint8_t* data() const { return bytes_.data(); }
    std::size_t size() const { return is_v4() ? 4 : 16; }

    // RFC 5952 canonical text for IPv6, dotted quad for IPv4.
    std::string to_string() const;

    bool is_v4_mapped() const;
    // Converts ::ffff:a.b.c.d to a.b.c.d; returns *this otherwise.
    IpAddress unmapped() const;

    bool is_unspecified() const;
    bool is_loopback() const;
    bool is_link_local() const;
    bool is_private() const;    // RFC 1918, RFC 6598 CGNAT, IPv6 ULA fc00::/7
    bool is_multicast() const;
    // True for addresses that can plausibly be a public Internet identity.
    bool is_global_unicast() const;

    friend auto operator<=>(const IpAddress& a, const IpAddress& b) {
        if (auto c = a.family_ <=> b.family_; c != 0) return c;
        return a.bytes_ <=> b.bytes_;
    }
    friend bool operator==(const IpAddress& a, const IpAddress& b) {
        return a.family_ == b.family_ && a.bytes_ == b.bytes_;
    }

    std::size_t hash() const;

private:
    AddressFamily family_ = AddressFamily::V4;
    std::array<std::uint8_t, 16> bytes_{};  // IPv4 uses the first four bytes
};

}  // namespace ipsb

template <>
struct std::hash<ipsb::IpAddress> {
    std::size_t operator()(const ipsb::IpAddress& a) const noexcept { return a.hash(); }
};
