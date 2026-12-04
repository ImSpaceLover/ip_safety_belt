#include "platform/windows/win_dns_etw.hpp"

#include <cstring>
#include <vector>

#include "core/dns_client_events.hpp"
#include "platform/windows/win_util.hpp"

#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>

namespace ipsb::win {

namespace {

// Microsoft-Windows-DNS-Client
constexpr GUID kDnsClientProvider = {0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr wchar_t kSessionName[] = L"IpSafetyBelt-DnsClient";

struct SessionProperties {
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
};

void init_properties(SessionProperties& p) {
    ZeroMemory(&p, sizeof p);
    p.props.Wnode.BufferSize = sizeof p;
    p.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.props.Wnode.ClientContext = 1;  // QPC timestamps
    p.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p.props.FlushTimer = 1;  // deliver events within ~1 s
    p.props.LoggerNameOffset = offsetof(SessionProperties, name);
}

bool read_property(PEVENT_RECORD rec, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = reinterpret_cast<ULONGLONG>(name);
    d.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(rec, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size == 0 || size > 64 * 1024)
        return false;
    out.resize(size);
    return TdhGetProperty(rec, 0, nullptr, 1, &d, size, out.data()) == ERROR_SUCCESS;
}

std::string wide_property(PEVENT_RECORD rec, const wchar_t* name) {
    std::vector<BYTE> buf;
    if (!read_property(rec, name, buf)) return {};
    const auto* w = reinterpret_cast<const wchar_t*>(buf.data());
    std::size_t len = 0;
    while (len < buf.size() / sizeof(wchar_t) && w[len]) ++len;
    return to_utf8(std::wstring_view(w, len));
}

bool uint32_property(PEVENT_RECORD rec, const wchar_t* name, std::uint32_t& value) {
    std::vector<BYTE> buf;
    if (!read_property(rec, name, buf) || buf.size() < 4) return false;
    std::memcpy(&value, buf.data(), 4);
    return true;
}

VOID WINAPI on_event(PEVENT_RECORD rec) {
    if (rec && rec->UserContext) static_cast<DnsEtwMonitor*>(rec->UserContext)->handle_event(rec);
}

}  // namespace

DnsEtwMonitor::~DnsEtwMonitor() { stop(); }

void DnsEtwMonitor::handle_event(void* event_record) {
    auto* rec = static_cast<PEVENT_RECORD>(event_record);
    if (!IsEqualGUID(rec->EventHeader.ProviderId, kDnsClientProvider)) return;
    ++events_seen_;
    // 3008: query completed (includes cache hits). 3020: response from server.
    const USHORT id = rec->EventHeader.EventDescriptor.Id;
    if (id != 3008 && id != 3020) return;

    std::uint32_t status = 0;
    if (!uint32_property(rec, L"QueryStatus", status) && !uint32_property(rec, L"Status", status)) return;
    DnsObservation o;
    o.process_id = rec->EventHeader.ProcessId;
    o.event_id = id;
    o.query_name = wide_property(rec, L"QueryName");
    o.raw_results = wide_property(rec, L"QueryResults");
    auto m = dns_message_from_client_event(o.query_name, status, o.raw_results, assumed_ttl_);
    if (!m) return;
    o.message = std::move(*m);
    if (callback_) callback_(o);
}

bool DnsEtwMonitor::start(Callback callback, std::chrono::seconds assumed_ttl, std::string* error) {
    if (running_) return true;
    callback_ = std::move(callback);
    assumed_ttl_ = assumed_ttl;

    SessionProperties p;
    init_properties(p);
    // A previous instance may have crashed and left the session running.
    ControlTraceW(0, kSessionName, &p.props, EVENT_TRACE_CONTROL_STOP);

    init_properties(p);
    TRACEHANDLE session = 0;
    ULONG rc = StartTraceW(&session, kSessionName, &p.props);
    if (rc != ERROR_SUCCESS) {
        if (error)
            *error = "StartTrace failed: " + error_message(rc) +
                     (rc == ERROR_ACCESS_DENIED ? " - run as administrator" : "");
        return false;
    }
    session_ = session;

    rc = EnableTraceEx2(session, &kDnsClientProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                        ~0ull, 0, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "EnableTraceEx2 failed: " + error_message(rc);
        stop();
        return false;
    }

    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<wchar_t*>(kSessionName);
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = on_event;
    log.Context = this;
    TRACEHANDLE trace = OpenTraceW(&log);
    if (trace == static_cast<TRACEHANDLE>(~0ull)) {  // INVALID_PROCESSTRACE_HANDLE
        if (error) *error = "OpenTrace failed: " + error_message(GetLastError());
        stop();
        return false;
    }
    trace_ = trace;
    running_ = true;
    consumer_ = std::thread([trace] {
        TRACEHANDLE h = trace;
        ProcessTrace(&h, 1, nullptr, nullptr);  // returns when the session stops
    });
    return true;
}

void DnsEtwMonitor::stop() {
    if (session_) {
        SessionProperties p;
        init_properties(p);
        ControlTraceW(static_cast<TRACEHANDLE>(session_), nullptr, &p.props, EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
    }
    if (trace_) {
        CloseTrace(static_cast<TRACEHANDLE>(trace_));
        trace_ = 0;
    }
    if (consumer_.joinable()) consumer_.join();
    running_ = false;
}

}  // namespace ipsb::win
