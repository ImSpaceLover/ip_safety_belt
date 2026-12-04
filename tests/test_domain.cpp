#include "core/domain.hpp"
#include "test_framework.hpp"

using namespace ipsb;

static std::string norm(const char* s) {
    auto r = parse_domain_input(s);
    return r.domain ? *r.domain : "<error: " + r.error + ">";
}

TEST(domain_input_normalization) {
    CHECK_EQ(norm("Example.COM"), "example.com");
    CHECK_EQ(norm("  example.com.  "), "example.com");
    CHECK_EQ(norm("https://www.Example.com:8443/path?q=1#x"), "www.example.com");
    CHECK_EQ(norm("http://user:pw@example.com/"), "example.com");
    CHECK_EQ(norm("example.com/login"), "example.com");
    CHECK_EQ(norm("xn--bcher-kva.example"), "xn--bcher-kva.example");
    CHECK(!parse_domain_input("localhost").domain);
    CHECK(!parse_domain_input("1.2.3.4").domain);
    CHECK(!parse_domain_input("[2001:db8::1]").domain);
    CHECK(!parse_domain_input("*.example.com").domain);
    CHECK(!parse_domain_input("-bad.example.com").domain);
    CHECK(!parse_domain_input("a..b.com").domain);
    CHECK(!parse_domain_input("b\xc3\xbc" "cher.de").domain);
    CHECK(!parse_domain_input("").domain);
    CHECK(!parse_domain_input(std::string(64, 'a') + ".com").domain);
}

TEST(domain_matching_is_label_based) {
    CHECK(domain_matches("example.com", MatchMode::Exact, "example.com"));
    CHECK(!domain_matches("example.com", MatchMode::Exact, "www.example.com"));
    CHECK(domain_matches("example.com", MatchMode::IncludeSubdomains, "example.com"));
    CHECK(domain_matches("example.com", MatchMode::IncludeSubdomains, "www.example.com"));
    CHECK(domain_matches("example.com", MatchMode::IncludeSubdomains, "a.b.example.com"));
    CHECK(!domain_matches("example.com", MatchMode::IncludeSubdomains, "badexample.com"));
    CHECK(!domain_matches("example.com", MatchMode::IncludeSubdomains, "example.com.evil.net"));
    CHECK(!domain_matches("example.com", MatchMode::IncludeSubdomains, "com"));
}

TEST(domain_coverage_description_mentions_scope) {
    auto exact = describe_coverage("example.com", MatchMode::Exact);
    auto subs = describe_coverage("example.com", MatchMode::IncludeSubdomains);
    CHECK(exact.find("NOT covered") != std::string::npos);
    CHECK(subs.find("www.example.com") != std::string::npos);
}
