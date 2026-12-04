#include "core/proxy.hpp"
#include "core/state_store.hpp"
#include "test_framework.hpp"

using namespace ipsb;

TEST(proxy_parse_single_and_per_scheme) {
    auto a = parse_proxy_servers("127.0.0.1:10809");
    CHECK_EQ(a.size(), 1u);
    CHECK_EQ(a[0].scheme, "");
    CHECK_EQ(a[0].host, "127.0.0.1");
    CHECK_EQ(a[0].port, 10809);

    auto b = parse_proxy_servers("http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808");
    CHECK_EQ(b.size(), 3u);
    CHECK_EQ(b[2].scheme, "socks");
    CHECK_EQ(b[2].port, 10808);

    auto c = parse_proxy_servers("http://localhost:8080/ [::1]:3128 socks5://127.0.0.1:1080 bad noport: x:0 y:70000");
    CHECK_EQ(c.size(), 3u);
    CHECK_EQ(c[0].host, "localhost");
    CHECK_EQ(c[1].host, "::1");
    CHECK_EQ(c[1].to_string(), "[::1]:3128");
    CHECK_EQ(c[2].scheme, "socks");
}

TEST(proxy_https_selection) {
    SystemProxyConfig cfg;
    cfg.servers = parse_proxy_servers("socks=127.0.0.1:1080;http=127.0.0.1:8080");
    CHECK(proxy_for_https(cfg) == nullptr);  // not enabled
    cfg.enabled = true;
    CHECK_EQ(proxy_for_https(cfg)->port, 1080);  // no https= or all-protocol entry: socks
    cfg.servers = parse_proxy_servers("http=127.0.0.1:8080;https=127.0.0.1:8443");
    CHECK_EQ(proxy_for_https(cfg)->port, 8443);
    cfg.servers = parse_proxy_servers("127.0.0.1:10809");
    CHECK_EQ(proxy_for_https(cfg)->port, 10809);
    cfg.servers = parse_proxy_servers("http=127.0.0.1:8080");
    CHECK(proxy_for_https(cfg) == nullptr);  // http-only proxy is not used for https
}

TEST(proxy_bypass_list) {
    auto list = parse_bypass_list("localhost;127.*;10.*;*.LAN; <local> ;*.example.org");
    CHECK(proxy_bypassed(list, "localhost"));
    CHECK(proxy_bypassed(list, "127.0.0.1"));
    CHECK(proxy_bypassed(list, "printer"));  // <local>: no dot
    CHECK(proxy_bypassed(list, "nas.lan"));
    CHECK(proxy_bypassed(list, "www.example.org."));
    CHECK(!proxy_bypassed(list, "example.org"));
    CHECK(!proxy_bypassed(list, "example.com"));
    CHECK(!proxy_bypassed({}, "example.com"));
}

TEST(proxy_local_hosts) {
    CHECK(is_local_proxy_host("127.0.0.1"));
    CHECK(is_local_proxy_host("127.10.0.1"));
    CHECK(is_local_proxy_host("LOCALHOST"));
    CHECK(is_local_proxy_host("::1"));
    CHECK(!is_local_proxy_host("192.168.1.10"));
    CHECK(!is_local_proxy_host("proxy.corp"));
}

TEST(proxy_assessment_states) {
    std::vector<TrustedProxy> trusted{{"C:\\Program Files\\Happ\\core\\xray.exe", 1}};
    SystemProxyConfig cfg;
    CHECK(assess_proxy(cfg, std::nullopt, trusted).state == ProxyState::None);
    cfg.auto_detect = true;  // Windows default: not a proxy by itself
    CHECK(assess_proxy(cfg, std::nullopt, trusted).state == ProxyState::None);
    cfg.pac_url = "http://127.0.0.1/pac";
    CHECK(assess_proxy(cfg, std::nullopt, trusted).state == ProxyState::ScriptOnly);

    cfg.enabled = true;
    cfg.servers = parse_proxy_servers("proxy.corp:8080");
    CHECK(assess_proxy(cfg, std::nullopt, trusted).state == ProxyState::Remote);

    cfg.servers = parse_proxy_servers("127.0.0.1:10809");
    CHECK(assess_proxy(cfg, std::nullopt, trusted).state == ProxyState::NoListener);
    auto untrusted = assess_proxy(cfg, ProxyListener{42, "C:\\Tools\\other.exe"}, trusted);
    CHECK(untrusted.state == ProxyState::Untrusted);
    CHECK_EQ(untrusted.pid, 42u);
    // Unknown program (process could not be opened) is never trusted.
    CHECK(assess_proxy(cfg, ProxyListener{42, ""}, trusted).state == ProxyState::Untrusted);
    // Path comparison ignores case and slash direction.
    auto ok = assess_proxy(cfg, ProxyListener{7, "c:/program files/happ/core/XRAY.exe"}, trusted);
    CHECK(ok.state == ProxyState::Trusted);
    CHECK_EQ(ok.server->port, 10809);
}

TEST(proxy_state_roundtrip) {
    AppState s;
    s.proxies.push_back({"C:\\Program Files\\Happ\\core\\xray.exe", 5});
    auto back = parse_state(serialize_state(s));
    CHECK_EQ(back.proxies.size(), 1u);
    CHECK_EQ(back.proxies[0].program, "C:\\Program Files\\Happ\\core\\xray.exe");
    CHECK_EQ(back.proxies[0].created_unix, 5);
}

TEST(state_accepts_pre_rename_header) {
    std::string warnings;
    auto st = parse_state("isb-state 1\nrule id=1 domain=example.com match=subdomains enabled=1\n", &warnings);
    CHECK_EQ(warnings, "");
    CHECK_EQ(st.rules.all().size(), 1u);
}
