#include "core/dns_message.hpp"

#include "core/domain.hpp"

namespace ipsb {

namespace {

class Reader {
public:
    Reader(const std::uint8_t* d, std::size_t n) : d_(d), n_(n) {}

    bool u8(std::size_t at, std::uint8_t& v) const {
        if (at >= n_) return false;
        v = d_[at];
        return true;
    }
    bool u16(std::size_t at, std::uint16_t& v) const {
        if (at + 2 > n_ || at + 2 < at) return false;
        v = static_cast<std::uint16_t>((d_[at] << 8) | d_[at + 1]);
        return true;
    }
    bool u32(std::size_t at, std::uint32_t& v) const {
        if (at + 4 > n_ || at + 4 < at) return false;
        v = (std::uint32_t(d_[at]) << 24) | (std::uint32_t(d_[at + 1]) << 16) | (std::uint32_t(d_[at + 2]) << 8) |
            std::uint32_t(d_[at + 3]);
        return true;
    }

    // Reads a possibly-compressed name starting at `at`. On success `next` is
    // the offset just after the name in the original (uncompressed) position.
    bool name(std::size_t at, std::string& out, std::size_t& next) const {
        out.clear();
        std::size_t pos = at;
        bool jumped = false;
        int jumps = 0;
        std::size_t total = 0;
        while (true) {
            std::uint8_t len;
            if (!u8(pos, len)) return false;
            if ((len & 0xc0) == 0xc0) {
                std::uint8_t lo;
                if (!u8(pos + 1, lo)) return false;
                std::size_t target = (std::size_t(len & 0x3f) << 8) | lo;
                if (!jumped) next = pos + 2;
                jumped = true;
                if (++jumps > 32 || target >= n_) return false;  // loop or out of range
                pos = target;
                continue;
            }
            if ((len & 0xc0) != 0) return false;  // reserved label types
            if (len == 0) {
                if (!jumped) next = pos + 1;
                return true;
            }
            if (pos + 1 + len > n_) return false;
            total += len + 1u;
            if (total > 255) return false;
            if (!out.empty()) out.push_back('.');
            out.append(reinterpret_cast<const char*>(d_ + pos + 1), len);
            pos += 1u + len;
        }
    }

    std::size_t size() const { return n_; }
    const std::uint8_t* data() const { return d_; }

private:
    const std::uint8_t* d_;
    std::size_t n_;
};

bool fail(std::string* error, const char* msg) {
    if (error) *error = msg;
    return false;
}

}  // namespace

std::optional<DnsMessage> parse_dns_message(const std::uint8_t* data, std::size_t size, std::string* error) {
    Reader r(data, size);
    DnsMessage m;
    std::uint16_t flags, qd, an;
    if (!r.u16(0, m.id) || !r.u16(2, flags) || !r.u16(4, qd) || !r.u16(6, an)) {
        fail(error, "DNS header truncated");
        return std::nullopt;
    }
    m.is_response = (flags & 0x8000) != 0;
    m.truncated = (flags & 0x0200) != 0;
    m.rcode = static_cast<std::uint8_t>(flags & 0x000f);

    std::size_t pos = 12;
    std::string name;
    for (unsigned i = 0; i < qd; ++i) {
        std::size_t next = 0;
        if (!r.name(pos, name, next)) {
            fail(error, "bad question name");
            return std::nullopt;
        }
        DnsQuestion q;
        std::uint16_t qclass;
        if (!r.u16(next, q.type) || !r.u16(next + 2, qclass)) {
            fail(error, "question truncated");
            return std::nullopt;
        }
        if (auto n = normalize_observed_name(name)) q.name = *n;
        m.questions.push_back(std::move(q));
        pos = next + 4;
    }

    for (unsigned i = 0; i < an; ++i) {
        std::size_t next = 0;
        if (!r.name(pos, name, next)) {
            fail(error, "bad answer name");
            return std::nullopt;
        }
        std::uint16_t type, klass, rdlen;
        std::uint32_t ttl;
        if (!r.u16(next, type) || !r.u16(next + 2, klass) || !r.u32(next + 4, ttl) || !r.u16(next + 8, rdlen)) {
            fail(error, "answer truncated");
            return std::nullopt;
        }
        std::size_t rdata = next + 10;
        if (rdata + rdlen > size) {
            fail(error, "answer data truncated");
            return std::nullopt;
        }
        pos = rdata + rdlen;
        if (klass != 1) continue;  // IN only

        auto owner = normalize_observed_name(name);
        if (!owner) continue;
        DnsAnswer a;
        a.owner = *owner;
        a.type = type;
        a.ttl = ttl > 0x7fffffffu ? 0 : ttl;  // RFC 2181: treat MSB-set TTL as zero

        if (type == dns_type::A && rdlen == 4) {
            a.address = IpAddress::v4({data[rdata], data[rdata + 1], data[rdata + 2], data[rdata + 3]});
        } else if (type == dns_type::AAAA && rdlen == 16) {
            std::array<std::uint8_t, 16> b{};
            for (int k = 0; k < 16; ++k) b[k] = data[rdata + k];
            a.address = IpAddress::v6(b);
        } else if (type == dns_type::CNAME) {
            std::string target;
            std::size_t ignored = 0;
            if (!r.name(rdata, target, ignored)) continue;
            auto t = normalize_observed_name(target);
            if (!t) continue;
            a.cname_target = *t;
        } else {
            continue;
        }
        m.answers.push_back(std::move(a));
    }
    return m;
}

namespace {

void put16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>(v >> 8));
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
}
void put32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    put16(out, static_cast<std::uint16_t>(v >> 16));
    put16(out, static_cast<std::uint16_t>(v & 0xffff));
}
void put_name(std::vector<std::uint8_t>& out, const std::string& name) {
    std::size_t start = 0;
    while (start <= name.size()) {
        std::size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        std::size_t len = dot - start;
        if (len > 0) {
            out.push_back(static_cast<std::uint8_t>(len));
            out.insert(out.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                       name.begin() + static_cast<std::ptrdiff_t>(dot));
        }
        start = dot + 1;
    }
    out.push_back(0);
}

}  // namespace

std::vector<std::uint8_t> build_dns_response(std::uint16_t id, const std::string& qname, std::uint16_t qtype,
                                             const std::vector<DnsAnswerSpec>& answers) {
    std::vector<std::uint8_t> out;
    put16(out, id);
    put16(out, 0x8180);  // response, recursion desired + available, NOERROR
    put16(out, 1);
    put16(out, static_cast<std::uint16_t>(answers.size()));
    put16(out, 0);
    put16(out, 0);
    put_name(out, qname);
    put16(out, qtype);
    put16(out, 1);
    for (const auto& a : answers) {
        put_name(out, a.owner);
        put16(out, a.type);
        put16(out, 1);
        put32(out, a.ttl);
        if (a.address) {
            put16(out, static_cast<std::uint16_t>(a.address->size()));
            out.insert(out.end(), a.address->data(), a.address->data() + a.address->size());
        } else {
            std::vector<std::uint8_t> rd;
            put_name(rd, a.cname_target);
            put16(out, static_cast<std::uint16_t>(rd.size()));
            out.insert(out.end(), rd.begin(), rd.end());
        }
    }
    return out;
}

}  // namespace ipsb
