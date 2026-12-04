#include "core/tls_client_hello.hpp"

#include <algorithm>

#include "core/domain.hpp"

namespace ipsb {

namespace {

constexpr std::uint8_t kHandshake = 22;
constexpr std::uint8_t kClientHello = 1;
constexpr std::uint16_t kExtServerName = 0;
constexpr std::uint16_t kExtAlpn = 16;
constexpr std::uint16_t kExtEch = 0xfe0d;
constexpr std::size_t kMaxHandshake = 16 * 1024;

struct Cursor {
    const std::uint8_t* p;
    std::size_t n;
    std::size_t i = 0;
    bool ok = true;

    std::size_t left() const { return i <= n ? n - i : 0; }
    std::uint32_t read(std::size_t bytes) {
        if (!ok || left() < bytes) {
            ok = false;
            return 0;
        }
        std::uint32_t v = 0;
        for (std::size_t k = 0; k < bytes; ++k) v = (v << 8) | p[i++];
        return v;
    }
    void skip(std::size_t bytes) {
        if (!ok || left() < bytes) {
            ok = false;
            return;
        }
        i += bytes;
    }
    Cursor sub(std::size_t bytes) {
        Cursor c{p + i, 0};
        if (!ok || left() < bytes) {
            ok = false;
            c.ok = false;
            return c;
        }
        c.n = bytes;
        i += bytes;
        return c;
    }
};

void parse_extensions(Cursor ext, ClientHelloInfo& out) {
    while (ext.ok && ext.left() >= 4) {
        auto type = static_cast<std::uint16_t>(ext.read(2));
        auto len = ext.read(2);
        Cursor body = ext.sub(len);
        if (!ext.ok) return;
        if (type == kExtEch) {
            out.ech = true;
        } else if (type == kExtServerName) {
            Cursor list = body.sub(body.read(2));
            while (list.ok && list.left() >= 3) {
                auto name_type = list.read(1);
                auto name_len = list.read(2);
                Cursor name = list.sub(name_len);
                if (!list.ok) break;
                if (name_type == 0 && !out.sni) {
                    std::string host(reinterpret_cast<const char*>(name.p), name.n);
                    out.sni = normalize_observed_name(host);
                }
            }
        } else if (type == kExtAlpn) {
            Cursor list = body.sub(body.read(2));
            while (list.ok && list.left() >= 1) {
                auto plen = list.read(1);
                Cursor proto = list.sub(plen);
                if (!list.ok) break;
                out.alpn.emplace_back(reinterpret_cast<const char*>(proto.p), proto.n);
            }
        }
    }
}

}  // namespace

ClientHelloResult parse_client_hello(const std::uint8_t* data, std::size_t size, ClientHelloInfo& out) {
    out = ClientHelloInfo{};
    if (size < 1) return ClientHelloResult::Incomplete;
    if (data[0] != kHandshake) return ClientHelloResult::NotTls;
    if (size >= 2 && data[1] != 3) return ClientHelloResult::NotTls;

    // Reassemble handshake bytes from consecutive handshake records.
    std::vector<std::uint8_t> hs;
    std::size_t pos = 0;
    std::size_t needed = 0;  // full handshake length once known
    while (true) {
        if (size - pos < 5) return ClientHelloResult::Incomplete;
        if (data[pos] != kHandshake || data[pos + 1] != 3) return ClientHelloResult::Malformed;
        std::size_t rec_len = (std::size_t(data[pos + 3]) << 8) | data[pos + 4];
        if (rec_len == 0 || rec_len > 16384 + 256) return ClientHelloResult::Malformed;
        std::size_t avail = std::min(rec_len, size - pos - 5);
        hs.insert(hs.end(), data + pos + 5, data + pos + 5 + avail);
        if (hs.size() >= 4 && needed == 0) {
            if (hs[0] != kClientHello) return ClientHelloResult::NotTls;
            needed = 4 + ((std::size_t(hs[1]) << 16) | (std::size_t(hs[2]) << 8) | hs[3]);
            if (needed > kMaxHandshake) return ClientHelloResult::Malformed;
        }
        if (needed && hs.size() >= needed) break;
        if (avail < rec_len) return ClientHelloResult::Incomplete;
        pos += 5 + rec_len;
        if (pos >= size) return ClientHelloResult::Incomplete;
    }

    Cursor c{hs.data() + 4, needed - 4};
    c.skip(2);   // legacy_version
    c.skip(32);  // random
    c.skip(c.read(1));  // session id
    c.skip(c.read(2));  // cipher suites
    c.skip(c.read(1));  // compression methods
    if (!c.ok) return ClientHelloResult::Malformed;
    if (c.left() == 0) return ClientHelloResult::Ok;  // no extensions, no SNI
    Cursor ext = c.sub(c.read(2));
    if (!c.ok) return ClientHelloResult::Malformed;
    parse_extensions(ext, out);
    return ClientHelloResult::Ok;
}

namespace {
void put16(std::vector<std::uint8_t>& v, std::size_t x) {
    v.push_back(static_cast<std::uint8_t>((x >> 8) & 0xff));
    v.push_back(static_cast<std::uint8_t>(x & 0xff));
}
}  // namespace

std::vector<std::uint8_t> build_client_hello(const std::string& sni, bool with_ech,
                                             const std::vector<std::string>& alpn) {
    std::vector<std::uint8_t> ext;
    if (!sni.empty()) {
        put16(ext, kExtServerName);
        put16(ext, sni.size() + 5);
        put16(ext, sni.size() + 3);
        ext.push_back(0);
        put16(ext, sni.size());
        ext.insert(ext.end(), sni.begin(), sni.end());
    }
    if (!alpn.empty()) {
        std::vector<std::uint8_t> list;
        for (const auto& a : alpn) {
            list.push_back(static_cast<std::uint8_t>(a.size()));
            list.insert(list.end(), a.begin(), a.end());
        }
        put16(ext, kExtAlpn);
        put16(ext, list.size() + 2);
        put16(ext, list.size());
        ext.insert(ext.end(), list.begin(), list.end());
    }
    if (with_ech) {
        put16(ext, kExtEch);
        put16(ext, 4);
        ext.insert(ext.end(), {0, 0, 1, 0});  // opaque payload
    }

    std::vector<std::uint8_t> body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0x11);  // random
    body.push_back(0);                  // session id
    put16(body, 2);
    put16(body, 0x1301);  // TLS_AES_128_GCM_SHA256
    body.push_back(1);
    body.push_back(0);  // null compression
    put16(body, ext.size());
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<std::uint8_t> hs = {kClientHello, static_cast<std::uint8_t>(body.size() >> 16),
                                    static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<std::uint8_t> rec = {kHandshake, 3, 1};
    put16(rec, hs.size());
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

}  // namespace ipsb
