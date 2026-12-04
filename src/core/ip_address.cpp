#include "core/ip_address.hpp"

#include <cstdio>
#include <vector>

namespace ipsb {

const char* to_string(AddressFamily family) {
    return family == AddressFamily::V4 ? "IPv4" : "IPv6";
}

IpAddress IpAddress::v4(std::array<std::uint8_t, 4> bytes) {
    IpAddress a;
    a.family_ = AddressFamily::V4;
    for (std::size_t i = 0; i < 4; ++i) a.bytes_[i] = bytes[i];
    return a;
}

IpAddress IpAddress::v6(std::array<std::uint8_t, 16> bytes) {
    IpAddress a;
    a.family_ = AddressFamily::V6;
    a.bytes_ = bytes;
    return a;
}

namespace {

std::optional<std::array<std::uint8_t, 4>> parse_v4(std::string_view s) {
    std::array<std::uint8_t, 4> out{};
    std::size_t part = 0;
    std::size_t i = 0;
    while (true) {
        if (part >= 4 || i >= s.size()) return std::nullopt;
        std::size_t start = i;
        unsigned value = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            value = value * 10 + static_cast<unsigned>(s[i] - '0');
            if (value > 255 || i - start >= 3) return std::nullopt;
            ++i;
        }
        std::size_t len = i - start;
        if (len == 0) return std::nullopt;
        if (len > 1 && s[start] == '0') return std::nullopt;  // no octal-looking octets
        out[part++] = static_cast<std::uint8_t>(value);
        if (i == s.size()) break;
        if (s[i] != '.') return std::nullopt;
        ++i;
    }
    if (part != 4) return std::nullopt;
    return out;
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<std::array<std::uint8_t, 16>> parse_v6(std::string_view s) {
    if (s.size() < 2) return std::nullopt;
    std::vector<std::uint16_t> head;
    std::vector<std::uint16_t> tail;
    bool seen_gap = false;
    std::optional<std::array<std::uint8_t, 4>> v4_tail;

    std::size_t i = 0;
    if (s.substr(0, 2) == "::") {
        seen_gap = true;
        i = 2;
    } else if (s[0] == ':') {
        return std::nullopt;
    }

    while (i < s.size()) {
        auto& groups = seen_gap ? tail : head;
        // Embedded IPv4 tail?
        std::size_t next_colon = s.find(':', i);
        std::string_view token = s.substr(i, next_colon == std::string_view::npos ? std::string_view::npos : next_colon - i);
        if (token.find('.') != std::string_view::npos) {
            if (next_colon != std::string_view::npos) return std::nullopt;
            v4_tail = parse_v4(token);
            if (!v4_tail) return std::nullopt;
            i = s.size();
            break;
        }
        if (token.empty() || token.size() > 4) return std::nullopt;
        unsigned value = 0;
        for (char c : token) {
            int h = hex_value(c);
            if (h < 0) return std::nullopt;
            value = value * 16 + static_cast<unsigned>(h);
        }
        groups.push_back(static_cast<std::uint16_t>(value));
        i += token.size();
        if (i == s.size()) break;
        // s[i] == ':'
        if (i + 1 < s.size() && s[i + 1] == ':') {
            if (seen_gap) return std::nullopt;
            seen_gap = true;
            i += 2;
        } else {
            ++i;
            if (i == s.size()) return std::nullopt;  // trailing single colon
        }
    }

    std::size_t groups_needed = v4_tail ? 6 : 8;
    std::size_t have = head.size() + tail.size();
    if (seen_gap) {
        if (have >= groups_needed) return std::nullopt;  // "::" must stand for >= 1 group
    } else if (have != groups_needed) {
        return std::nullopt;
    }

    std::array<std::uint8_t, 16> out{};
    std::size_t pos = 0;
    for (auto g : head) {
        out[pos++] = static_cast<std::uint8_t>(g >> 8);
        out[pos++] = static_cast<std::uint8_t>(g & 0xff);
    }
    pos = (groups_needed - tail.size()) * 2;
    for (auto g : tail) {
        out[pos++] = static_cast<std::uint8_t>(g >> 8);
        out[pos++] = static_cast<std::uint8_t>(g & 0xff);
    }
    if (v4_tail) {
        for (std::size_t k = 0; k < 4; ++k) out[12 + k] = (*v4_tail)[k];
    }
    return out;
}

}  // namespace

std::optional<IpAddress> IpAddress::parse(std::string_view text) {
    if (text.empty() || text.size() > 45) return std::nullopt;
    if (text.find(':') != std::string_view::npos) {
        auto b = parse_v6(text);
        if (!b) return std::nullopt;
        return IpAddress::v6(*b);
    }
    auto b = parse_v4(text);
    if (!b) return std::nullopt;
    return IpAddress::v4(*b);
}

std::string IpAddress::to_string() const {
    char buf[64];
    if (is_v4()) {
        std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", bytes_[0], bytes_[1], bytes_[2], bytes_[3]);
        return buf;
    }
    std::uint16_t g[8];
    for (int k = 0; k < 8; ++k) g[k] = static_cast<std::uint16_t>((bytes_[2 * k] << 8) | bytes_[2 * k + 1]);

    // Longest run of zero groups (length >= 2), first one wins on ties (RFC 5952).
    int best_start = -1, best_len = 0;
    for (int k = 0; k < 8;) {
        if (g[k] != 0) { ++k; continue; }
        int start = k;
        while (k < 8 && g[k] == 0) ++k;
        if (k - start > best_len) { best_start = start; best_len = k - start; }
    }
    if (best_len < 2) best_start = -1;

    std::string out;
    bool mapped = is_v4_mapped();
    int last_group = mapped ? 6 : 8;
    for (int k = 0; k < last_group;) {
        if (k == best_start) {
            out += "::";
            k += best_len;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(buf, sizeof buf, "%x", g[k]);
        out += buf;
        ++k;
    }
    if (mapped) {
        if (out.back() != ':') out += ':';
        std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", bytes_[12], bytes_[13], bytes_[14], bytes_[15]);
        out += buf;
    }
    return out;
}

bool IpAddress::is_v4_mapped() const {
    if (!is_v6()) return false;
    for (int k = 0; k < 10; ++k)
        if (bytes_[k] != 0) return false;
    return bytes_[10] == 0xff && bytes_[11] == 0xff;
}

IpAddress IpAddress::unmapped() const {
    if (!is_v4_mapped()) return *this;
    return IpAddress::v4({bytes_[12], bytes_[13], bytes_[14], bytes_[15]});
}

bool IpAddress::is_unspecified() const {
    for (std::size_t k = 0; k < size(); ++k)
        if (bytes_[k] != 0) return false;
    return true;
}

bool IpAddress::is_loopback() const {
    if (is_v4()) return bytes_[0] == 127;
    if (is_v4_mapped()) return unmapped().is_loopback();
    for (int k = 0; k < 15; ++k)
        if (bytes_[k] != 0) return false;
    return bytes_[15] == 1;
}

bool IpAddress::is_link_local() const {
    if (is_v4()) return bytes_[0] == 169 && bytes_[1] == 254;
    if (is_v4_mapped()) return unmapped().is_link_local();
    return bytes_[0] == 0xfe && (bytes_[1] & 0xc0) == 0x80;
}

bool IpAddress::is_private() const {
    if (is_v4()) {
        const auto* b = bytes_.data();
        if (b[0] == 10) return true;
        if (b[0] == 172 && (b[1] & 0xf0) == 16) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] == 100 && (b[1] & 0xc0) == 64) return true;  // 100.64.0.0/10
        return false;
    }
    if (is_v4_mapped()) return unmapped().is_private();
    return (bytes_[0] & 0xfe) == 0xfc;
}

bool IpAddress::is_multicast() const {
    if (is_v4()) return (bytes_[0] & 0xf0) == 224;
    if (is_v4_mapped()) return unmapped().is_multicast();
    return bytes_[0] == 0xff;
}

bool IpAddress::is_global_unicast() const {
    if (is_v4_mapped()) return unmapped().is_global_unicast();
    if (is_unspecified() || is_loopback() || is_link_local() || is_private() || is_multicast()) return false;
    if (is_v4()) {
        if (bytes_[0] == 0 || bytes_[0] >= 240) return false;
        return true;
    }
    // 2000::/3 is the IANA global unicast range; 2001:db8::/32 is documentation.
    if ((bytes_[0] & 0xe0) != 0x20) return false;
    if (bytes_[0] == 0x20 && bytes_[1] == 0x01 && bytes_[2] == 0x0d && bytes_[3] == 0xb8) return false;
    return true;
}

std::size_t IpAddress::hash() const {
    // FNV-1a over family + bytes.
    std::size_t h = 1469598103934665603ull;
    auto mix = [&](std::uint8_t v) { h = (h ^ v) * 1099511628211ull; };
    mix(static_cast<std::uint8_t>(family_));
    for (std::size_t k = 0; k < size(); ++k) mix(bytes_[k]);
    return h;
}

}  // namespace ipsb
