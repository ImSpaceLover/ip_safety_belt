// IP Safety Belt - policy engine: the decision sequence from spec section 7.4.
//
// decide() is a pure function of its inputs so it can be exercised
// exhaustively in unit tests and reused unchanged by the enforcement layer
// (WFP / WinDivert) in later phases.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/dns_cache.hpp"
#include "core/ip_address.hpp"
#include "core/network.hpp"
#include "core/rules.hpp"

namespace ipsb {

enum class UncertaintyPolicy {
    LogAndLeaveUntouched,  // default (spec 3.1, 7.2, 12.7)
    Block,                 // "strict mode"; never the default
};

struct PolicySettings {
    bool filtering_enabled = true;  // emergency off switch (spec 12.12)
    UncertaintyPolicy ambiguous_domain = UncertaintyPolicy::LogAndLeaveUntouched;
    UncertaintyPolicy unknown_route = UncertaintyPolicy::LogAndLeaveUntouched;
};

enum class Protocol : std::uint8_t { Tcp = 6, Udp = 17, Other = 0 };

struct FlowContext {
    IpAddress destination;
    std::uint16_t destination_port = 0;
    Protocol protocol = Protocol::Tcp;
    // Interface the flow actually egresses on (from WFP connection metadata)
    // or, failing that, the interface the OS route selects for destination.
    std::optional<std::uint64_t> egress_luid;
    // Hostname from the TLS ClientHello, when visible.
    std::optional<std::string> tls_sni;
    // ClientHello carried an Encrypted Client Hello extension: the visible
    // SNI is then only the provider's public name, not the real host.
    bool tls_ech = false;
};

enum class AttributionKind {
    NotConfigured,  // destination belongs only to names without rules
    Configured,     // destination belongs only to configured names
    Ambiguous,      // shared address: configured AND unrelated names
    Unknown,        // no hostname information (direct IP, DoH/DoT, old cache, ECH)
};
const char* to_string(AttributionKind k);

struct Attribution {
    AttributionKind kind = AttributionKind::Unknown;
    std::int64_t rule_id = 0;
    std::string rule_domain;
    std::string matched_name;              // configured name that matched
    std::vector<std::string> other_names;  // unrelated names sharing the address
    bool from_sni = false;
    bool stale = false;  // derived only from DNS answers past their TTL
    std::string detail;
};

Attribution attribute(const FlowContext& flow, const RuleSet& rules, const DnsAttributionCache& dns, TimePoint now);

enum class Verdict { Untouched, Allow, Block };
const char* to_string(Verdict v);

enum class DecisionReason {
    FilteringDisabled,
    LocalDestination,
    VpnTransport,
    NotConfigured,
    NoAttribution,
    AmbiguousAttribution,
    TrustedRoute,
    TrustPending,  // trusted interface, but the network is still settling
    DirectRoute,
    UntrustedRoute,
    RouteUnknown,
};
const char* to_string(DecisionReason r);

struct Decision {
    Verdict verdict = Verdict::Untouched;
    DecisionReason reason = DecisionReason::NotConfigured;
    Attribution attribution;
    RouteVerdict route;
    // True when the outcome rests on incomplete information and should be
    // surfaced in logs and status (spec 12.10).
    bool uncertain = false;
    std::string explanation;
};

struct PolicyInputs {
    const RuleSet& rules;
    const DnsAttributionCache& dns;
    const TrustStore& trust;
    const NetworkSnapshot& network;
    const PolicySettings& settings;
    TimePoint now;
    bool network_settling = false;
    // Known outer-tunnel endpoints (VPN servers). Traffic to them on a
    // non-tunnel interface is the VPN transport itself and is never filtered.
    std::vector<IpAddress> tunnel_endpoints;
};

Decision decide(const FlowContext& flow, const PolicyInputs& in);

// Tracks network churn. Trust is withheld while routes are settling after a
// change, so a connecting/disconnecting VPN never opens an allow window.
class NetworkSettleTracker {
public:
    explicit NetworkSettleTracker(std::chrono::milliseconds window = std::chrono::milliseconds(2000))
        : window_(window) {}
    void on_change(TimePoint now) { last_change_ = now; changed_ = true; }
    bool settling(TimePoint now) const { return changed_ && now - last_change_ < window_; }
    std::chrono::milliseconds window() const { return window_; }

private:
    std::chrono::milliseconds window_;
    TimePoint last_change_{};
    bool changed_ = false;
};

}  // namespace ipsb
