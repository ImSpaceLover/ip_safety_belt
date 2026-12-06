#include <cstdio>
#include <exception>
#include <mutex>
#include <vector>

#include "gui/common.hpp"
#include "platform/windows/win_util.hpp"

namespace ipsb::gui {

namespace {

SERVICE_STATUS_HANDLE g_handle = nullptr;
SERVICE_STATUS g_status{};
app::EngineControl* g_control = nullptr;

void report(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0) {
    static DWORD checkpoint = 1;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exit_code;
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT
                               : 0;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    if (exit_code != NO_ERROR) {
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = exit_code;
    }
    SetServiceStatus(g_handle, &g_status);
}

// Append-only event log with one rotation (events.log -> events.log.1).
class EventFile {
public:
    explicit EventFile(std::wstring path) : path_(std::move(path)) {}
    void write(const std::string& line) {
        std::lock_guard<std::mutex> lock(m_);
        write_unlocked(line);
    }
    // For the crash handler: no locking (the crashing thread may hold the lock).
    void write_unlocked(const std::string& line) {
        SYSTEMTIME t;
        GetLocalTime(&t);
        char stamp[40];
        std::snprintf(stamp, sizeof stamp, "%04u-%02u-%02u %02u:%02u:%02u.%03u", t.wYear, t.wMonth, t.wDay, t.wHour,
                      t.wMinute, t.wSecond, t.wMilliseconds);
        std::string text = "[" + std::string(stamp) + "] " + line;
        for (std::size_t p = 0; (p = text.find('\n', p)) != std::string::npos; p += 2) text.insert(p, "\r");
        text += "\r\n";
        HANDLE h = CreateFileW(path_.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER size{};
        GetFileSizeEx(h, &size);
        DWORD written = 0;
        WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
        CloseHandle(h);
        if (size.QuadPart > 2 * 1024 * 1024) MoveFileExW(path_.c_str(), (path_ + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    }

private:
    std::wstring path_;
    std::mutex m_;
};

EventFile* g_events = nullptr;

void note(const std::string& line) {
    if (g_events) g_events->write(line);
}

std::string hex(std::uintptr_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

// Last words of a crashing process: what failed and where, so a crash report
// can be traced to a line of code. The SCM recovery actions restart us.
LONG WINAPI on_crash(EXCEPTION_POINTERS* info) {
    if (g_events && info && info->ExceptionRecord) {
        auto* rec = info->ExceptionRecord;
        auto addr = reinterpret_cast<std::uintptr_t>(rec->ExceptionAddress);
        std::string where = hex(addr);
        HMODULE mod = nullptr;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(rec->ExceptionAddress), &mod)) {
            wchar_t name[MAX_PATH] = {};
            GetModuleFileNameW(mod, name, MAX_PATH);
            std::wstring n = name;
            n = n.substr(n.find_last_of(L"\\/") + 1);
            where = win::to_utf8(n) + "+" + hex(addr - reinterpret_cast<std::uintptr_t>(mod));
        }
        g_events->write_unlocked("FATAL: service crashed: exception " + hex(rec->ExceptionCode) + " at " + where +
                                 " (thread " + std::to_string(GetCurrentThreadId()) +
                                 "). Windows will restart the service.");
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void on_terminate() {
    std::string what = "no active exception";
    if (auto p = std::current_exception()) {
        try {
            std::rethrow_exception(p);
        } catch (const std::exception& e) {
            what = e.what();
        } catch (...) {
            what = "unknown exception";
        }
    }
    if (g_events)
        g_events->write_unlocked("FATAL: unhandled C++ exception: " + what + " (thread " +
                                 std::to_string(GetCurrentThreadId()) + "). Windows will restart the service.");
    std::abort();
}

DWORD WINAPI control_handler(DWORD control, DWORD event_type, LPVOID, LPVOID) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
        case SERVICE_CONTROL_PRESHUTDOWN:
            note(control == SERVICE_CONTROL_STOP ? "Stop requested (Services, the app or 'sc stop')"
                                                 : "Windows is shutting down");
            report(SERVICE_STOP_PENDING, NO_ERROR, 30000);
            if (g_control) g_control->request_stop();
            return NO_ERROR;
        case SERVICE_CONTROL_POWEREVENT:
            if (event_type == PBT_APMSUSPEND) note("System is going to sleep");
            else if (event_type == PBT_APMRESUMEAUTOMATIC) note("System resumed from sleep");
            else if (event_type == PBT_APMRESUMESUSPEND) note("System resumed (user present)");
            else if (event_type == PBT_APMPOWERSTATUSCHANGE) note("Power source changed");
            if (g_control && (event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND))
                g_control->wake();
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void write_status(const app::EngineStatus& s) {
    static std::mutex m;
    static bool failing = false;
    std::lock_guard<std::mutex> lock(m);
    std::wstring path = win::to_wide(app::status_file_path());
    std::wstring tmp = path + L".tmp";
    std::string text = app::serialize_status(s);
    std::string error;
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "create: " + win::error_message(GetLastError());
    } else {
        DWORD written = 0;
        if (!WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr))
            error = "write: " + win::error_message(GetLastError());
        CloseHandle(h);
        if (error.empty() && !MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING))
            error = "replace: " + win::error_message(GetLastError());
    }
    // Antivirus or backup tools can hold the file for a moment; report the
    // first failure and the recovery, not every retry.
    if (!error.empty() && !failing) note("warning: cannot update status file (" + error + ")");
    if (error.empty() && failing) note("Status file updates work again");
    failing = !error.empty();
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_handle = RegisterServiceCtrlHandlerExW(kServiceName, control_handler, nullptr);
    if (!g_handle) return;
    report(SERVICE_START_PENDING, NO_ERROR, 30000);

    CreateDirectoryW(win::to_wide(app::data_directory()).c_str(), nullptr);
    EventFile events(win::to_wide(app::events_file_path()));
    g_events = &events;
    SetUnhandledExceptionFilter(on_crash);
    std::set_terminate(on_terminate);

    auto started = GetTickCount64();
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    events.write("Service starting (IP Safety Belt " IPSB_VERSION ", pid " + std::to_string(GetCurrentProcessId()) +
                 ", Windows up " + std::to_string(started / 60000) + " min, " + win::to_utf8(exe) + ")");

    // The marker exists only while the service runs. Finding it at start means
    // the previous run ended without cleanup: a crash, a forced kill or a
    // power loss (the last lines before this one show what it was doing).
    std::wstring marker = win::to_wide(app::data_directory()) + L"\\running.marker";
    if (GetFileAttributesW(marker.c_str()) != INVALID_FILE_ATTRIBUTES)
        events.write("warning: the previous run did not stop cleanly (crash, killed, or power loss)");
    HANDLE mh = CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (mh != INVALID_HANDLE_VALUE) CloseHandle(mh);

    app::Context ctx;
    ctx.state_path = app::default_state_path();
    std::string warnings;
    app::load_state(ctx, &warnings);
    if (!warnings.empty()) events.write("warning: state file: " + warnings);

    app::EngineControl control;
    g_control = &control;
    report(SERVICE_RUNNING);

    app::EnforceOptions opt;
    int rc = app::run_enforcement(
        ctx, opt, control, [&](const std::string& line) { events.write(line); },
        [&](const app::EngineStatus& s) { write_status(s); });
    g_control = nullptr;
    std::string ran = std::to_string((GetTickCount64() - started) / 1000) + " s";
    events.write(rc == 0 ? "Service stopped after " + ran
                         : "Service could not start enforcement after " + ran + "; Windows will retry");
    DeleteFileW(marker.c_str());
    g_events = nullptr;
    // A non-zero exit code lets the SCM recovery actions restart the service.
    report(SERVICE_STOPPED, rc == 0 ? NO_ERROR : 1);
}

}  // namespace

int run_service() {
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kServiceName), service_main}, {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : static_cast<int>(GetLastError());
}

ServiceState query_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return ServiceState::Unknown;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        return e == ERROR_SERVICE_DOES_NOT_EXIST ? ServiceState::NotInstalled : ServiceState::Unknown;
    }
    SERVICE_STATUS st{};
    ServiceState out = ServiceState::Unknown;
    if (QueryServiceStatus(svc, &st)) {
        switch (st.dwCurrentState) {
            case SERVICE_STOPPED: out = ServiceState::Stopped; break;
            case SERVICE_START_PENDING: out = ServiceState::Starting; break;
            case SERVICE_RUNNING: out = ServiceState::Running; break;
            case SERVICE_STOP_PENDING: out = ServiceState::Stopping; break;
            default: out = ServiceState::Unknown; break;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return out;
}

bool service_autostart() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool on = false;
    if (SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_CONFIG)) {
        DWORD needed = 0;
        QueryServiceConfigW(svc, nullptr, 0, &needed);
        std::vector<BYTE> buf(needed ? needed : sizeof(QUERY_SERVICE_CONFIGW));
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
        if (QueryServiceConfigW(svc, cfg, static_cast<DWORD>(buf.size()), &needed))
            on = cfg->dwStartType == SERVICE_AUTO_START;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return on;
}

}  // namespace ipsb::gui
