#include "platform/windows/win_connections.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <set>

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

namespace {

std::uint64_t owning_luid(const NetworkSnapshot& snap, const IpAddress& local) {
    for (const auto& i : snap.interfaces)
        if (std::find(i.unicast.begin(), i.unicast.end(), local) != i.unicast.end()) return i.luid;
    return 0;
}

template <typename Table>
bool read_table(ULONG family, std::vector<unsigned char>& buf) {
    DWORD size = 0;
    DWORD rc = ERROR_INSUFFICIENT_BUFFER;
    for (int attempt = 0; attempt < 5 && rc == ERROR_INSUFFICIENT_BUFFER; ++attempt) {
        buf.resize(size ? size : 16 * 1024);
        size = static_cast<DWORD>(buf.size());
        rc = GetExtendedTcpTable(buf.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    }
    return rc == NO_ERROR;
}

std::uint16_t port(DWORD network_order) {
    return static_cast<std::uint16_t>(((network_order & 0xff) << 8) | ((network_order >> 8) & 0xff));
}

}  // namespace

CutReport cut_disallowed_connections(const std::vector<BlockEntry>& entries, const std::vector<std::uint64_t>& keep_luids,
                                     const NetworkSnapshot& snapshot) {
    CutReport report;
    if (entries.empty()) return report;
    std::set<IpAddress> blocked;
    for (const auto& e : entries) blocked.insert(e.address);
    auto keep = [&](std::uint64_t luid) {
        return luid != 0 && std::find(keep_luids.begin(), keep_luids.end(), luid) != keep_luids.end();
    };

    std::vector<unsigned char> buf;
    if (read_table<MIB_TCPTABLE_OWNER_PID>(AF_INET, buf)) {
        const auto* t = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD k = 0; k < t->dwNumEntries; ++k) {
            const auto& r = t->table[k];
            if (r.dwState == MIB_TCP_STATE_LISTEN || r.dwState == MIB_TCP_STATE_TIME_WAIT ||
                r.dwState == MIB_TCP_STATE_CLOSED)
                continue;
            std::array<std::uint8_t, 4> rb{}, lb{};
            std::memcpy(rb.data(), &r.dwRemoteAddr, 4);
            std::memcpy(lb.data(), &r.dwLocalAddr, 4);
            OpenConnection c{IpAddress::v4(lb), port(r.dwLocalPort), IpAddress::v4(rb), port(r.dwRemotePort),
                             r.dwOwningPid, 0};
            if (!blocked.count(c.remote)) continue;
            c.local_luid = owning_luid(snapshot, c.local);
            if (keep(c.local_luid)) continue;

            MIB_TCPROW row{};
            row.dwState = MIB_TCP_STATE_DELETE_TCB;
            row.dwLocalAddr = r.dwLocalAddr;
            row.dwLocalPort = r.dwLocalPort;
            row.dwRemoteAddr = r.dwRemoteAddr;
            row.dwRemotePort = r.dwRemotePort;
            DWORD rc = SetTcpEntry(&row);
            if (rc == NO_ERROR) report.cut.push_back(c);
            else report.errors.push_back("reset " + c.remote.to_string() + ": " + error_message(rc));
        }
    } else {
        report.errors.push_back("GetExtendedTcpTable(IPv4) failed");
    }

    if (read_table<MIB_TCP6TABLE_OWNER_PID>(AF_INET6, buf)) {
        const auto* t = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD k = 0; k < t->dwNumEntries; ++k) {
            const auto& r = t->table[k];
            if (r.dwState == MIB_TCP_STATE_LISTEN || r.dwState == MIB_TCP_STATE_TIME_WAIT ||
                r.dwState == MIB_TCP_STATE_CLOSED)
                continue;
            std::array<std::uint8_t, 16> rb{}, lb{};
            std::memcpy(rb.data(), r.ucRemoteAddr, 16);
            std::memcpy(lb.data(), r.ucLocalAddr, 16);
            OpenConnection c{IpAddress::v6(lb), port(r.dwLocalPort), IpAddress::v6(rb).unmapped(), port(r.dwRemotePort),
                             r.dwOwningPid, 0};
            if (!blocked.count(c.remote)) continue;
            c.local_luid = owning_luid(snapshot, IpAddress::v6(lb));
            if (keep(c.local_luid)) continue;
            report.uncuttable.push_back(c);
        }
    }
    return report;
}

}  // namespace ipsb::win
