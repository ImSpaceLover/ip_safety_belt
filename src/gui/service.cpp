#include <vector>
#include <mutex>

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
        state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN : 0;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    if (exit_code != NO_ERROR) {
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = exit_code;
    }
    SetServiceStatus(g_handle, &g_status);
}

DWORD WINAPI control_handler(DWORD control, DWORD, LPVOID, LPVOID) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
        case SERVICE_CONTROL_PRESHUTDOWN:
            report(SERVICE_STOP_PENDING, NO_ERROR, 15000);
            if (g_control) g_control->request_stop();
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

// Append-only event log with one rotation (events.log -> events.log.1).
class EventFile {
public:
    explicit EventFile(std::wstring path) : path_(std::move(path)) {}
    void write(const std::string& line) {
        std::lock_guard<std::mutex> lock(m_);
        std::string text = "[" + app::clock_text() + "] " + line + "\r\n";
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

void write_status(const app::EngineStatus& s) {
    std::wstring path = win::to_wide(app::status_file_path());
    std::wstring tmp = path + L".tmp";
    std::string text = app::serialize_status(s);
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(h);
    MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
}

void WINAPI service_main(DWORD, LPWSTR*) {
    g_handle = RegisterServiceCtrlHandlerExW(kServiceName, control_handler, nullptr);
    if (!g_handle) return;
    report(SERVICE_START_PENDING, NO_ERROR, 30000);

    CreateDirectoryW(win::to_wide(app::data_directory()).c_str(), nullptr);
    EventFile events(win::to_wide(app::events_file_path()));
    events.write("Service starting (IP Safety Belt " IPSB_VERSION ")");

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
    events.write(rc == 0 ? "Service stopped" : "Service could not start enforcement");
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
