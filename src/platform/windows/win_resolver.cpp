#include "platform/windows/win_resolver.hpp"

#include <array>
#include <cstring>

#include "core/domain.hpp"
#include "platform/windows/win_util.hpp"

#include <windns.h>

namespace ipsb::win {

namespace {

void collect(const std::string& name, WORD type, DnsMessage& out, std::string& errors) {
    PDNS_RECORDW records = nullptr;
    std::wstring wname = to_wide(name);
    DNS_STATUS rc = DnsQuery_W(wname.c_str(), type, DNS_QUERY_STANDARD, nullptr, &records, nullptr);
    if (rc != 0) {
        if (rc != DNS_INFO_NO_RECORDS && rc != DNS_ERROR_RCODE_NAME_ERROR) {
            if (!errors.empty()) errors += "; ";
            errors += (type == DNS_TYPE_A ? "A: " : "AAAA: ") + error_message(static_cast<unsigned long>(rc));
        }
        return;
    }
    for (PDNS_RECORDW r = records; r; r = r->pNext) {
        if (r->Flags.S.Section != DnsSectionAnswer || !r->pName) continue;
        auto owner = normalize_observed_name(to_utf8(r->pName));
        if (!owner) continue;
        DnsAnswer a;
        a.owner = *owner;
        a.type = r->wType;
        a.ttl = r->dwTtl;
        if (r->wType == DNS_TYPE_A) {
            std::array<std::uint8_t, 4> b{};
            std::memcpy(b.data(), &r->Data.A.IpAddress, 4);
            a.address = IpAddress::v4(b);
        } else if (r->wType == DNS_TYPE_AAAA) {
            std::array<std::uint8_t, 16> b{};
            std::memcpy(b.data(), &r->Data.AAAA.Ip6Address, 16);
            a.address = IpAddress::v6(b);
        } else if (r->wType == DNS_TYPE_CNAME && r->Data.CNAME.pNameHost) {
            auto target = normalize_observed_name(to_utf8(r->Data.CNAME.pNameHost));
            if (!target) continue;
            a.cname_target = *target;
        } else {
            continue;
        }
        out.answers.push_back(std::move(a));
    }
    DnsRecordListFree(records, DnsFreeRecordList);
}

}  // namespace

bool resolve_with_system(const std::string& name, DnsMessage& out, std::string* error) {
    out = DnsMessage{};
    out.is_response = true;
    out.questions.push_back({name, dns_type::A});
    std::string errors;
    collect(name, DNS_TYPE_A, out, errors);
    collect(name, DNS_TYPE_AAAA, out, errors);
    if (error) *error = errors;
    return !out.answers.empty();
}

}  // namespace ipsb::win
