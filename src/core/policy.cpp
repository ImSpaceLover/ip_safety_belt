#include "core/policy.hpp"

#include <algorithm>

#include "core/domain.hpp"

namespace ipsb {

const char* to_string(AttributionKind k) {
    switch (k) {
        case AttributionKind::NotConfigured: return "not-configured";
        case AttributionKind::Configured: return "configured";
        case AttributionKind::Ambiguous: return "ambiguous";
        case AttributionKind::Unknown: return "unknown";
    }
    return "unknown";
}

const char* to_string(Verdict v) {
    switch (v) {
        case Verdict::Untouched: return "untouched";
        case Verdict::Allow: return "allow";
        case Verdict::Block: return "block";
    }
    return "untouched";
}

const char* to_string(DecisionReason r) {
    switch (r) {
        case DecisionReason::FilteringDisabled: return "filtering-disabled";
        case DecisionReason::LocalDestination: return "local-destination";
        case DecisionReason::VpnTransport: return "vpn-transport";
        case DecisionReason::NotConfigured: return "not-configured";
        case DecisionReason::NoAttribution: return "no-attribution";
        case DecisionReason::AmbiguousAttribution: return "ambiguous-attribution";
        case DecisionReason::TrustedRoute: return "trusted-route";
        case DecisionReason::TrustPending: return "trust-pending";
        case DecisionReason::DirectRoute: return "direct-route";
        case DecisionReason::UntrustedRoute: return "untrusted-route";
        case DecisionReason::RouteUnknown: return "route-unknown";
    }
    return "unknown";
}

Attribution attribute(const FlowContext& flow, const RuleSet& rules, const DnsAttributionCache& dns, TimePoint now) {
    Attribution a;

    // 1. TLS SNI names this exact connection, so it beats address mappings.
    //    With ECH the visible SNI is only the provider's outer name.
    if (flow.tls_sni && !flow.tls_ech) {
        if (auto name = normalize_observed_name(*flow.tls_sni)) {
            a.from_sni = true;
            if (const auto* r = rules.match(*name)) {
                a.kind = AttributionKind::Configured;
                a.rule_id = r->id;
                a.rule_domain = r->domain;
                a.matched_name = *name;
                a.detail = "TLS SNI " + *name;
            } else {
                a.kind = AttributionKind::NotConfigured;
                a.detail = "TLS SNI " + *name + " has no rule";
            }
            return a;
        }
    }

    // 2. DNS answers observed for this address.
    auto chains = dns.lookup(flow.destination, now);
    if (chains.empty()) {
        a.kind = AttributionKind::Unknown;
        a.detail = flow.tls_ech ? "TLS uses Encrypted Client Hello and no DNS answer maps this address"
                                : "no DNS answer maps this address (direct IP, encrypted DNS, or a cached answer "
                                  "from before monitoring started)";
        return a;
    }

    bool any_configured = false, all_configured_stale = true;
    for (const auto& chain : chains) {
        const DomainRule* hit = nullptr;
        std::string hit_name;
        for (const auto& n : chain.names) {
            if ((hit = rules.match(n))) {
                hit_name = n;
                break;
            }
        }
        if (hit) {
            if (!any_configured) {
                a.rule_id = hit->id;
                a.rule_domain = hit->domain;
                a.matched_name = hit_name;
            }
            any_configured = true;
            all_configured_stale = all_configured_stale && chain.stale;
        } else {
            a.other_names.push_back(chain.names.front());
        }
    }

    if (!any_configured) {
        a.kind = AttributionKind::NotConfigured;
        a.detail = "address belongs to " + chains.front().names.front() +
                   (chains.size() > 1 ? " and other names" : "") + ", none configured";
        a.rule_id = 0;
        return a;
    }
    a.stale = all_configured_stale;
    if (!a.other_names.empty()) {
        a.kind = AttributionKind::Ambiguous;
        a.detail = "address is shared by configured name " + a.matched_name + " and unrelated name " +
                   a.other_names.front() + (a.other_names.size() > 1 ? " (and others)" : "");
        return a;
    }
    a.kind = AttributionKind::Configured;
    a.detail = "DNS maps this address to " + a.matched_name + (a.stale ? " (answer past its TTL)" : "");
    return a;
}

Decision decide(const FlowContext& flow, const PolicyInputs& in) {
    Decision d;
    const IpAddress dest = flow.destination.unmapped();

    if (!in.settings.filtering_enabled) {
        d.reason = DecisionReason::FilteringDisabled;
        d.explanation = "filtering is disabled";
        return d;
    }
    if (dest.is_loopback() || dest.is_multicast() || dest.is_unspecified()) {
        d.reason = DecisionReason::LocalDestination;
        d.explanation = "loopback/multicast destination";
        return d;
    }

    // Steps 1-2: the outer VPN transport must keep working. It is the packet
    // stream to a VPN server leaving on a non-tunnel interface.
    if (std::find(in.tunnel_endpoints.begin(), in.tunnel_endpoints.end(), dest) != in.tunnel_endpoints.end()) {
        auto rv = classify_egress(flow.egress_luid, in.network, in.trust);
        if (rv.route != RouteClass::TrustedVpn) {
            d.verdict = Verdict::Allow;
            d.reason = DecisionReason::VpnTransport;
            d.route = rv;
            d.explanation = "outer transport of a trusted VPN tunnel to " + dest.to_string();
            return d;
        }
    }

    // Steps 3-4: domain attribution.
    FlowContext f = flow;
    f.destination = dest;
    d.attribution = attribute(f, in.rules, in.dns, in.now);
    switch (d.attribution.kind) {
        case AttributionKind::NotConfigured:
            d.reason = DecisionReason::NotConfigured;
            d.explanation = d.attribution.detail;
            return d;
        case AttributionKind::Unknown:
            // Not a configured-domain uncertainty: nothing ties this flow to a
            // rule. Leave it alone; it is only interesting for diagnostics.
            d.reason = DecisionReason::NoAttribution;
            d.explanation = d.attribution.detail;
            return d;
        case AttributionKind::Ambiguous:
            d.uncertain = true;
            d.route = classify_egress(flow.egress_luid, in.network, in.trust);
            if (d.route.route == RouteClass::TrustedVpn && !in.network_settling) {
                // Would be allowed either way.
                d.verdict = Verdict::Allow;
                d.reason = DecisionReason::TrustedRoute;
                d.explanation = d.attribution.detail + "; " + d.route.reason;
                return d;
            }
            d.reason = DecisionReason::AmbiguousAttribution;
            if (in.settings.ambiguous_domain == UncertaintyPolicy::Block) {
                d.verdict = Verdict::Block;
                d.explanation = "strict mode: " + d.attribution.detail;
            } else {
                d.explanation = d.attribution.detail + "; left untouched to avoid collateral blocking";
            }
            return d;
        case AttributionKind::Configured: break;
    }

    // Steps 5-9: route decision for a configured domain.
    d.route = classify_egress(flow.egress_luid, in.network, in.trust);
    const std::string who = "configured domain " + d.attribution.matched_name;
    switch (d.route.route) {
        case RouteClass::TrustedVpn:
            if (in.network_settling) {
                d.verdict = Verdict::Block;
                d.reason = DecisionReason::TrustPending;
                d.explanation = who + ": " + d.route.reason + ", but the network is still settling";
                return d;
            }
            d.verdict = Verdict::Allow;
            d.reason = DecisionReason::TrustedRoute;
            d.explanation = who + ": " + d.route.reason;
            return d;
        case RouteClass::Direct:
            d.verdict = Verdict::Block;
            d.reason = DecisionReason::DirectRoute;
            d.explanation = who + ": " + d.route.reason;
            return d;
        case RouteClass::UntrustedVpn:
        case RouteClass::OtherNonTrusted:
            d.verdict = Verdict::Block;
            d.reason = DecisionReason::UntrustedRoute;
            d.explanation = who + ": " + d.route.reason;
            return d;
        case RouteClass::Unknown:
            d.uncertain = true;
            d.reason = DecisionReason::RouteUnknown;
            if (in.settings.unknown_route == UncertaintyPolicy::Block) {
                d.verdict = Verdict::Block;
                d.explanation = "strict mode: " + who + ": " + d.route.reason;
            } else {
                d.explanation = who + ": " + d.route.reason + "; left untouched";
            }
            return d;
    }
    return d;
}

}  // namespace ipsb
