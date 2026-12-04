#include "platform/windows/win_public_ip.hpp"

#include <ctime>
#include <string>

#include "platform/windows/win_util.hpp"

#include <winhttp.h>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

namespace isb::win {

namespace {

struct Handle {
    HINTERNET h = nullptr;
    explicit Handle(HINTERNET v) : h(v) {}
    ~Handle() {
        if (h) WinHttpCloseHandle(h);
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    explicit operator bool() const { return h != nullptr; }
};

struct HttpResult {
    std::string body;
    std::string error;
    std::optional<IpAddress> local, remote;
};

HttpResult https_get(HINTERNET session, const PublicIpEndpoint& ep) {
    HttpResult r;
    Handle connect(WinHttpConnect(session, to_wide(ep.host).c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
    if (!connect) {
        r.error = "connect: " + error_message(GetLastError());
        return r;
    }
    Handle request(WinHttpOpenRequest(connect.h, L"GET", to_wide(ep.path).c_str(), nullptr, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request) {
        r.error = "open request: " + error_message(GetLastError());
        return r;
    }
    // No cookies, no credentials: the request carries nothing but the GET.
    DWORD no_cookies = WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(request.h, WINHTTP_OPTION_DISABLE_FEATURE, &no_cookies, sizeof no_cookies);

    if (!WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr)) {
        r.error = "request: " + error_message(GetLastError());
        return r;
    }

    DWORD status = 0, len = sizeof status;
    WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                        &status, &len, WINHTTP_NO_HEADER_INDEX);
    if (status != 200) {
        r.error = "HTTP status " + std::to_string(status);
        return r;
    }

    WINHTTP_CONNECTION_INFO info{};
    DWORD info_len = sizeof info;
    info.cbSize = sizeof info;
    if (WinHttpQueryOption(request.h, WINHTTP_OPTION_CONNECTION_INFO, &info, &info_len)) {
        r.local = from_sockaddr(reinterpret_cast<const sockaddr*>(&info.LocalAddress));
        r.remote = from_sockaddr(reinterpret_cast<const sockaddr*>(&info.RemoteAddress));
    }

    char buf[128];
    while (r.body.size() < 256) {
        DWORD read = 0;
        if (!WinHttpReadData(request.h, buf, sizeof buf, &read) || read == 0) break;
        r.body.append(buf, read);
    }
    return r;
}

}  // namespace

PublicIpFetch fetch_public_ip(AddressFamily family, unsigned timeout_ms) {
    PublicIpFetch out;
    out.observation.family = family;
    out.observation.unix_time = static_cast<std::int64_t>(std::time(nullptr));

    Handle session(WinHttpOpen(L"IpSafetyBelt/" ISB_VERSION_W, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) {
        // Older Windows builds without automatic proxy support.
        session.h = WinHttpOpen(L"IpSafetyBelt/" ISB_VERSION_W, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!session) {
        out.observation.error = "WinHttpOpen: " + error_message(GetLastError());
        return out;
    }
    int t = static_cast<int>(timeout_ms);
    WinHttpSetTimeouts(session.h, t, t, t, t);

    std::string errors;
    for (const auto& ep : default_public_ip_endpoints(family)) {
        HttpResult r = https_get(session.h, ep);
        if (r.error.empty()) {
            if (auto ip = parse_public_ip_response(r.body, family)) {
                out.observation.address = ip;
                out.observation.source = ep.host;
                out.observation.error.clear();
                out.local_address = r.local;
                out.remote_address = r.remote;
                return out;
            }
            r.error = "unexpected response";
        }
        if (!errors.empty()) errors += "; ";
        errors += ep.host + ": " + r.error;
    }
    out.observation.error = errors;
    return out;
}

}  // namespace isb::win
