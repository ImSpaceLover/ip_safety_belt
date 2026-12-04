// IP Safety Belt - plain-text persistence of rules, trusted interfaces, and
// settings for the phase 1 prototype. Phase 4 replaces this with SQLite owned
// by the service; the format is line-based so it is easy to inspect.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "core/network.hpp"
#include "core/policy.hpp"
#include "core/proxy.hpp"
#include "core/rules.hpp"

namespace ipsb {

struct AppState {
    RuleSet rules;
    TrustStore trust;
    PolicySettings settings;
    std::vector<TrustedProxy> proxies;  // trusted local proxy programs
};

std::string serialize_state(const AppState& state);

// Parses text produced by serialize_state. Unknown keys and lines are ignored
// for forward compatibility; malformed records are skipped and reported.
AppState parse_state(std::string_view text, std::string* warnings = nullptr);

}  // namespace ipsb
