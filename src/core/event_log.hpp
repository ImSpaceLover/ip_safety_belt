// IP Safety Belt - bounded in-memory event log (spec 10.4). Persisted to
// SQLite in phase 4. Only configured-domain decisions carry a host name;
// unrelated browsing is never recorded.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

namespace ipsb {

enum class EventCategory { PublicIp, Interface, TrustedVpn, Route, Rule, Connection, Uncertainty, Service };
const char* to_string(EventCategory c);

struct Event {
    std::int64_t id = 0;
    std::int64_t unix_time = 0;
    EventCategory category = EventCategory::Service;
    std::string subject;  // rule id, interface GUID, address family, ...
    std::string action;   // "blocked", "allowed", "changed", ...
    std::string details;
};

class EventLog {
public:
    explicit EventLog(std::size_t capacity = 5000) : capacity_(capacity) {}

    std::int64_t add(std::int64_t unix_time, EventCategory category, std::string subject, std::string action,
                     std::string details);

    // Like add(), but drops repeats of the same key within `window` seconds,
    // so a busy blocked connection does not flood the log.
    std::int64_t add_throttled(const std::string& key, std::int64_t window_seconds, std::int64_t unix_time,
                               EventCategory category, std::string subject, std::string action, std::string details);

    std::vector<Event> recent(std::size_t max) const;
    void clear();
    std::size_t size() const { return events_.size(); }

private:
    std::size_t capacity_;
    std::int64_t next_id_ = 1;
    std::deque<Event> events_;
    std::map<std::string, std::int64_t> last_seen_;
};

}  // namespace ipsb
