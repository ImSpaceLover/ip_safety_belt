#include "core/public_ip.hpp"
#include "core/rules.hpp"
#include "test_framework.hpp"

using namespace ipsb;

static IpAddress ip(const char* s) { return *IpAddress::parse(s); }

TEST(public_ip_response_validation) {
    CHECK(parse_public_ip_response("8.8.4.4\n", AddressFamily::V4) == ip("8.8.4.4"));
    CHECK(parse_public_ip_response("  2606:4700:4700::1111 \r\n", AddressFamily::V6) == ip("2606:4700:4700::1111"));
    CHECK(!parse_public_ip_response("8.8.4.4", AddressFamily::V6));
    CHECK(!parse_public_ip_response("192.168.1.10", AddressFamily::V4));
    CHECK(!parse_public_ip_response("<html>error</html>", AddressFamily::V4));
    CHECK(!parse_public_ip_response("", AddressFamily::V4));
    CHECK(!default_public_ip_endpoints(AddressFamily::V4).empty());
    CHECK(!default_public_ip_endpoints(AddressFamily::V6).empty());
}

TEST(public_ip_tracker_reports_changes) {
    PublicIpTracker t;
    PublicIpObservation o;
    o.family = AddressFamily::V4;
    o.address = ip("8.8.4.4");
    o.path = RouteClass::Direct;
    o.unix_time = 100;
    auto c = t.record(o);
    CHECK(c.has_value());
    CHECK(c && !c->previous);
    CHECK(c && !c->direct_identity_changed);
    CHECK(!t.record(o).has_value());  // unchanged

    // VPN connects: public IP changes but ISP identity does not.
    o.address = ip("1.0.0.1");
    o.path = RouteClass::TrustedVpn;
    c = t.record(o);
    CHECK(c && !c->direct_identity_changed);
    CHECK(t.direct(AddressFamily::V4) == ip("8.8.4.4"));

    // Back on the ISP with a new address: ISP identity changed vs. the old ISP address.
    o.address = ip("9.9.9.9");
    o.path = RouteClass::Direct;
    o.unix_time = 200;
    c = t.record(o);
    CHECK(c && c->direct_identity_changed);
    CHECK(c && c->previous == ip("8.8.4.4"));
    CHECK(t.last_success_unix(AddressFamily::V4) == 200);

    // Failure is recorded in history but changes nothing.
    PublicIpObservation fail;
    fail.family = AddressFamily::V4;
    fail.error = "timeout";
    CHECK(!t.record(fail).has_value());
    CHECK(t.current(AddressFamily::V4) == ip("9.9.9.9"));
    CHECK_EQ(t.history().size(), 5u);
}

TEST(isp_ip_mismatch_is_reported_not_rewritten) {
    RuleSet rules;
    DomainRule r;
    r.domain = "example.com";
    r.isp_ipv4 = ip("8.8.4.4");
    rules.add(r);
    auto m = find_isp_address_mismatches(rules, ip("9.9.9.9"), std::nullopt);
    CHECK_EQ(m.size(), 1u);
    CHECK(rules.all().front().isp_ipv4 == ip("8.8.4.4"));  // not silently changed
    CHECK(find_isp_address_mismatches(rules, ip("8.8.4.4"), std::nullopt).empty());
}
