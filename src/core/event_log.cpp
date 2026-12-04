#include "core/event_log.hpp"

namespace ipsb {

const char* to_string(EventCategory c) {
    switch (c) {
        case EventCategory::PublicIp: return "public-ip";
        case EventCategory::Interface: return "interface";
        case EventCategory::TrustedVpn: return "trusted-vpn";
        case EventCategory::Route: return "route";
        case EventCategory::Rule: return "rule";
        case EventCategory::Connection: return "connection";
        case EventCategory::Uncertainty: return "uncertainty";
        case EventCategory::Service: return "service";
    }
    return "service";
}

std::int64_t EventLog::add(std::int64_t unix_time, EventCategory category, std::string subject, std::string action,
                           std::string details) {
    Event e;
    e.id = next_id_++;
    e.unix_time = unix_time;
    e.category = category;
    e.subject = std::move(subject);
    e.action = std::move(action);
    e.details = std::move(details);
    events_.push_back(std::move(e));
    while (events_.size() > capacity_) events_.pop_front();
    return events_.back().id;
}

std::int64_t EventLog::add_throttled(const std::string& key, std::int64_t window_seconds, std::int64_t unix_time,
                                     EventCategory category, std::string subject, std::string action,
                                     std::string details) {
    auto it = last_seen_.find(key);
    if (it != last_seen_.end() && unix_time - it->second < window_seconds) return 0;
    last_seen_[key] = unix_time;
    if (last_seen_.size() > 4 * capacity_) last_seen_.clear();
    return add(unix_time, category, std::move(subject), std::move(action), std::move(details));
}

std::vector<Event> EventLog::recent(std::size_t max) const {
    std::vector<Event> out;
    for (auto it = events_.rbegin(); it != events_.rend() && out.size() < max; ++it) out.push_back(*it);
    return out;
}

void EventLog::clear() {
    events_.clear();
    last_seen_.clear();
}

}  // namespace ipsb
