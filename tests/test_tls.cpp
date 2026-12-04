#include "core/tls_client_hello.hpp"
#include "test_framework.hpp"

using namespace ipsb;

TEST(client_hello_sni_and_alpn) {
    auto hello = build_client_hello("WWW.Example.com", false, {"h2", "http/1.1"});
    ClientHelloInfo info;
    CHECK(parse_client_hello(hello.data(), hello.size(), info) == ClientHelloResult::Ok);
    CHECK(info.sni == std::optional<std::string>("www.example.com"));
    CHECK(!info.ech);
    CHECK_EQ(info.alpn.size(), 2u);
}

TEST(client_hello_detects_ech) {
    auto hello = build_client_hello("cloudflare-ech.com", true);
    ClientHelloInfo info;
    CHECK(parse_client_hello(hello.data(), hello.size(), info) == ClientHelloResult::Ok);
    CHECK(info.ech);
    CHECK(info.sni == std::optional<std::string>("cloudflare-ech.com"));
}

TEST(client_hello_without_sni) {
    auto hello = build_client_hello("", false);
    ClientHelloInfo info;
    CHECK(parse_client_hello(hello.data(), hello.size(), info) == ClientHelloResult::Ok);
    CHECK(!info.sni);
}

TEST(client_hello_incomplete_not_tls_and_split_records) {
    auto hello = build_client_hello("example.com", false);
    ClientHelloInfo info;
    for (std::size_t n = 1; n < hello.size(); ++n)
        CHECK(parse_client_hello(hello.data(), n, info) == ClientHelloResult::Incomplete);

    const std::uint8_t http[] = {'G', 'E', 'T', ' ', '/'};
    CHECK(parse_client_hello(http, sizeof http, info) == ClientHelloResult::NotTls);

    // Split the handshake across two TLS records.
    std::vector<std::uint8_t> hs(hello.begin() + 5, hello.end());
    std::size_t half = hs.size() / 2;
    std::vector<std::uint8_t> two = {22, 3, 1, static_cast<std::uint8_t>(half >> 8), static_cast<std::uint8_t>(half)};
    two.insert(two.end(), hs.begin(), hs.begin() + static_cast<std::ptrdiff_t>(half));
    std::size_t rest = hs.size() - half;
    two.insert(two.end(), {22, 3, 1, static_cast<std::uint8_t>(rest >> 8), static_cast<std::uint8_t>(rest)});
    two.insert(two.end(), hs.begin() + static_cast<std::ptrdiff_t>(half), hs.end());
    CHECK(parse_client_hello(two.data(), two.size(), info) == ClientHelloResult::Ok);
    CHECK(info.sni == std::optional<std::string>("example.com"));
}

TEST(client_hello_garbage_never_crashes) {
    auto hello = build_client_hello("example.com", true, {"h2"});
    ClientHelloInfo info;
    for (std::size_t i = 5; i < hello.size(); ++i) {
        auto copy = hello;
        copy[i] ^= 0xff;
        (void)parse_client_hello(copy.data(), copy.size(), info);
        copy[i] = 0;
        (void)parse_client_hello(copy.data(), copy.size(), info);
    }
}
