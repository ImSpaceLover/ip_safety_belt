#include "platform/windows/win_dns_forwarder.hpp"

#include <chrono>
#include <cstring>

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

namespace {

constexpr int kUpstreamTimeoutMs = 2500;
std::atomic<int> g_active_workers{0};

SOCKET as_socket(std::uintptr_t s) { return static_cast<SOCKET>(s); }

bool send_all(SOCKET s, const std::uint8_t* p, std::size_t n) {
    while (n) {
        int w = send(s, reinterpret_cast<const char*>(p), static_cast<int>(n), 0);
        if (w <= 0) return false;
        p += w;
        n -= static_cast<std::size_t>(w);
    }
    return true;
}

bool recv_all(SOCKET s, std::uint8_t* p, std::size_t n) {
    while (n) {
        int r = recv(s, reinterpret_cast<char*>(p), static_cast<int>(n), 0);
        if (r <= 0) return false;
        p += r;
        n -= static_cast<std::size_t>(r);
    }
    return true;
}

sockaddr_storage to_storage(const IpAddress& a, std::uint16_t port, int& len) {
    sockaddr_storage ss{};
    SOCKADDR_INET si = to_sockaddr_inet(a);
    if (a.is_v4()) {
        si.Ipv4.sin_port = htons(port);
        std::memcpy(&ss, &si.Ipv4, sizeof(sockaddr_in));
        len = sizeof(sockaddr_in);
    } else {
        si.Ipv6.sin6_port = htons(port);
        std::memcpy(&ss, &si.Ipv6, sizeof(sockaddr_in6));
        len = sizeof(sockaddr_in6);
    }
    return ss;
}

void set_timeout(SOCKET s, int ms) {
    DWORD t = static_cast<DWORD>(ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&t), sizeof t);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&t), sizeof t);
}

std::vector<std::uint8_t> query_tcp(const IpAddress& server, const std::vector<std::uint8_t>& q) {
    int len = 0;
    auto addr = to_storage(server, 53, len);
    SOCKET s = socket(addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return {};
    set_timeout(s, kUpstreamTimeoutMs);
    std::vector<std::uint8_t> out;
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), len) == 0) {
        std::uint8_t hdr[2] = {static_cast<std::uint8_t>(q.size() >> 8), static_cast<std::uint8_t>(q.size())};
        std::uint8_t rh[2];
        if (send_all(s, hdr, 2) && send_all(s, q.data(), q.size()) && recv_all(s, rh, 2)) {
            out.resize((std::size_t(rh[0]) << 8) | rh[1]);
            if (!recv_all(s, out.data(), out.size())) out.clear();
        }
    }
    closesocket(s);
    return out;
}

std::vector<std::uint8_t> query_udp(const IpAddress& server, const std::vector<std::uint8_t>& q) {
    int len = 0;
    auto addr = to_storage(server, 53, len);
    SOCKET s = socket(addr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return {};
    set_timeout(s, kUpstreamTimeoutMs);
    std::vector<std::uint8_t> out;
    if (sendto(s, reinterpret_cast<const char*>(q.data()), static_cast<int>(q.size()), 0,
               reinterpret_cast<sockaddr*>(&addr), len) > 0) {
        std::vector<std::uint8_t> buf(65535);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kUpstreamTimeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            sockaddr_storage from{};
            int flen = sizeof from;
            int r = recvfrom(s, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                             reinterpret_cast<sockaddr*>(&from), &flen);
            if (r <= 0) break;
            if (r >= 12 && buf[0] == q[0] && buf[1] == q[1]) {  // matching transaction id
                out.assign(buf.begin(), buf.begin() + r);
                break;
            }
        }
    }
    closesocket(s);
    return out;
}

}  // namespace

std::vector<std::uint8_t> dns_servfail(const std::vector<std::uint8_t>& query) {
    std::vector<std::uint8_t> r = query;
    if (r.size() < 12) return {};
    r[2] = static_cast<std::uint8_t>(0x80 | (r[2] & 0x79));  // QR=1, keep opcode/RD
    r[3] = 0x82;                                             // RA=1, RCODE=SERVFAIL
    for (int k = 6; k < 12; ++k) r[k] = 0;                   // no answers/authority/additional
    return r;
}

DnsForwarder::~DnsForwarder() { stop(); }

void DnsForwarder::report(const std::string& line) {
    try {
        if (log_) log_(line);
    } catch (...) {
    }
}

// Runs one query on a worker thread. An exception here would end the whole
// service process, so every failure is caught and reported instead.
void DnsForwarder::run_worker(std::function<void()> work) {
    auto guarded = [this, work] {
        try {
            work();
        } catch (const std::exception& e) {
            report(std::string("worker failed: ") + e.what());
        } catch (...) {
            report("worker failed: unknown exception");
        }
    };
    if (g_active_workers >= 64) {
        guarded();  // back-pressure: handle inline
        return;
    }
    ++g_active_workers;
    try {
        std::thread([guarded] {
            guarded();
            --g_active_workers;
        }).detach();
    } catch (const std::exception& e) {
        --g_active_workers;
        report(std::string("cannot start worker thread (") + e.what() + "), answering inline");
        guarded();
    }
}

std::vector<std::uint8_t> DnsForwarder::resolve(const std::vector<std::uint8_t>& query) {
    ++queries_;
    if (query.size() < 12) return {};
    for (const auto& server : upstreams_()) {
        auto resp = query_udp(server, query);
        if (!resp.empty() && (resp[2] & 0x02)) resp = query_tcp(server, query);  // truncated
        if (!resp.empty()) {
            if (!running_) return {};  // shutting down: the engine state may be gone
            before_reply_(resp);       // blocks until the WFP filters are committed
            return resp;
        }
    }
    ++failures_;
    return dns_servfail(query);
}

bool DnsForwarder::start(UpstreamProvider upstreams, BeforeReply before_reply, LogLine log, std::string* error) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    upstreams_ = std::move(upstreams);
    before_reply_ = std::move(before_reply);
    log_ = std::move(log);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    BOOL exclusive = TRUE;
    setsockopt(u, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof exclusive);
    setsockopt(t, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof exclusive);
    if (u == INVALID_SOCKET || t == INVALID_SOCKET || bind(u, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 ||
        bind(t, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(t, 16) != 0) {
        if (error) *error = "cannot listen on 127.0.0.1:53: " + error_message(static_cast<unsigned long>(WSAGetLastError()));
        if (u != INVALID_SOCKET) closesocket(u);
        if (t != INVALID_SOCKET) closesocket(t);
        return false;
    }
    udp_socket_ = static_cast<std::uintptr_t>(u);
    tcp_socket_ = static_cast<std::uintptr_t>(t);
    running_ = true;
    auto keep_running = [this](void (DnsForwarder::*loop)(), const char* name) {
        while (running_) {
            try {
                (this->*loop)();
            } catch (const std::exception& e) {
                report(std::string(name) + " listener failed (" + e.what() + "), restarting");
                Sleep(100);
            } catch (...) {
                report(std::string(name) + " listener failed, restarting");
                Sleep(100);
            }
        }
    };
    udp_thread_ = std::thread([keep_running] { keep_running(&DnsForwarder::udp_loop, "UDP"); });
    tcp_thread_ = std::thread([keep_running] { keep_running(&DnsForwarder::tcp_loop, "TCP"); });
    return true;
}

void DnsForwarder::udp_loop() {
    std::vector<std::uint8_t> buf(65535);
    while (running_) {
        sockaddr_storage from{};
        int flen = sizeof from;
        int r = recvfrom(as_socket(udp_socket_), reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                         reinterpret_cast<sockaddr*>(&from), &flen);
        if (r <= 0) {
            if (!running_) break;
            continue;
        }
        std::vector<std::uint8_t> query(buf.begin(), buf.begin() + r);
        run_worker([this, query, from, flen] {
            auto resp = resolve(query);
            if (!resp.empty() && running_)
                sendto(as_socket(udp_socket_), reinterpret_cast<const char*>(resp.data()), static_cast<int>(resp.size()),
                       0, reinterpret_cast<const sockaddr*>(&from), flen);
        });
    }
}

void DnsForwarder::tcp_loop() {
    while (running_) {
        SOCKET c = accept(as_socket(tcp_socket_), nullptr, nullptr);
        if (c == INVALID_SOCKET) {
            if (!running_) break;
            continue;
        }
        run_worker([this, c] {
            set_timeout(c, 10000);
            std::uint8_t hdr[2];
            while (running_ && recv_all(c, hdr, 2)) {
                std::vector<std::uint8_t> q((std::size_t(hdr[0]) << 8) | hdr[1]);
                if (q.empty() || !recv_all(c, q.data(), q.size())) break;
                auto resp = resolve(q);
                if (resp.empty()) break;
                std::uint8_t rh[2] = {static_cast<std::uint8_t>(resp.size() >> 8), static_cast<std::uint8_t>(resp.size())};
                if (!send_all(c, rh, 2) || !send_all(c, resp.data(), resp.size())) break;
            }
            closesocket(c);
        });
    }
}

void DnsForwarder::stop() {
    if (!running_) return;
    running_ = false;
    closesocket(as_socket(udp_socket_));
    closesocket(as_socket(tcp_socket_));
    if (udp_thread_.joinable()) udp_thread_.join();
    if (tcp_thread_.joinable()) tcp_thread_.join();
    // In-flight workers reference the engine; wait for them (upstream timeouts
    // are 2.5 s per server, TCP clients 10 s).
    for (int i = 0; i < 300 && g_active_workers > 0; ++i) Sleep(50);
    if (g_active_workers > 0) report("stopped with " + std::to_string(g_active_workers.load()) + " queries still in flight");
}

}  // namespace ipsb::win
