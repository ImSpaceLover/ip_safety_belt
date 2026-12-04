#include <filesystem>
#include <fstream>
#include <sstream>

#include "gui/common.hpp"
#include "platform/windows/win_util.hpp"

#include <shellapi.h>
#include <shlobj.h>

namespace ipsb::gui {

std::wstring self_path() {
    std::wstring buf(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(n);
    return buf;
}

std::wstring self_directory() {
    std::wstring p = self_path();
    return p.substr(0, p.find_last_of(L"\\/"));
}

bool is_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION e{};
    DWORD len = 0;
    bool elevated = GetTokenInformation(token, TokenElevation, &e, sizeof e, &len) && e.TokenIsElevated;
    CloseHandle(token);
    return elevated;
}

std::optional<unsigned long> run_elevated(const std::wstring& args, bool wait) {
    std::wstring exe = self_path();
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = args.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) return std::nullopt;  // declined or failed
    unsigned long code = 0;
    if (sei.hProcess) {
        if (wait) {
            WaitForSingleObject(sei.hProcess, INFINITE);
            DWORD c = 0;
            GetExitCodeProcess(sei.hProcess, &c);
            code = c;
        }
        CloseHandle(sei.hProcess);
    }
    return code;
}

std::wstring install_directory() {
    PWSTR pf = nullptr;
    std::wstring base = L"C:\\Program Files";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &pf))) base = pf;
    CoTaskMemFree(pf);
    return base + L"\\" + kInstallFolderName;
}

std::wstring installed_exe() { return install_directory() + L"\\ipsb.exe"; }

bool set_filtering(bool enabled, std::string* error) {
    app::Context ctx;
    ctx.state_path = app::default_state_path();
    std::string warnings;
    app::load_state(ctx, &warnings);
    ctx.state.settings.filtering_enabled = enabled;
    return app::save_state(ctx, error);
}

UiStatus read_ui_status() {
    UiStatus u;
    u.service = query_service();
    std::ifstream in(std::filesystem::path(win::to_wide(app::status_file_path())), std::ios::binary);
    if (in) {
        std::stringstream ss;
        ss << in.rdbuf();
        u.engine = app::parse_status(ss.str());
    }
    bool fresh = u.engine && u.engine->running && app::now_unix() - u.engine->updated_unix < 15;
    if (u.service == ServiceState::NotInstalled) {
        u.level = Level::NotProtected;
        u.headline = L"Not protected";
        u.detail = L"The IP Safety Belt service is not installed.";
    } else if (u.service != ServiceState::Running || !fresh) {
        u.level = Level::NotProtected;
        u.headline = L"Not protected";
        u.detail = u.service == ServiceState::Running ? L"The service is starting or not responding."
                                                      : L"The IP Safety Belt service is not running.";
        if (u.engine && !u.engine->last_error.empty()) u.detail += L" Last error: " + win::to_wide(u.engine->last_error);
    } else if (!u.engine->filtering_enabled) {
        u.level = Level::Paused;
        u.headline = L"Paused";
        u.detail = L"Protection is paused: configured domains are not blocked.";
    } else if (u.engine->trusted_path) {
        u.level = Level::ProtectedTrusted;
        u.headline = L"Protected - trusted VPN active";
        u.detail = L"Configured domains are allowed only through your trusted VPN or proxy.";
    } else {
        u.level = Level::Protected;
        u.headline = L"Protected - direct connection";
        u.detail = L"Configured domains are blocked on this connection.";
    }
    return u;
}

namespace {

bool has(const std::vector<std::wstring>& a, const wchar_t* flag) {
    for (const auto& x : a)
        if (x == flag) return true;
    return false;
}

}  // namespace

}  // namespace ipsb::gui

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    using namespace ipsb::gui;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
    LocalFree(argv);

    if (has(args, L"--service")) return run_service();
    bool quiet = has(args, L"--quiet");
    if (has(args, L"--install")) return install(quiet);
    if (has(args, L"--uninstall")) return uninstall(quiet, has(args, L"--purge"));
    if (has(args, L"--set-filtering")) {
        bool on = has(args, L"on");
        if (!is_elevated()) {
            auto rc = run_elevated(on ? L"--set-filtering on" : L"--set-filtering off");
            return rc ? static_cast<int>(*rc) : 1;
        }
        std::string err;
        if (!set_filtering(on, &err)) {
            if (!quiet) MessageBoxW(nullptr, ipsb::win::to_wide(err).c_str(), kProductName, MB_ICONERROR);
            return 1;
        }
        return 0;
    }
    if (has(args, L"--tray")) return run_ui(true, false, false);
    int tab = 0;
    for (std::size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == L"--tab") tab = _wtoi(args[i + 1].c_str());
    if (has(args, L"--window")) return run_ui(false, true, is_elevated(), tab);
    if (has(args, L"--settings")) {
        if (!is_elevated()) {
            run_elevated(L"--settings", false);
            return 0;
        }
        return run_ui(false, true, true);
    }

    // Double-click: install if needed, otherwise show the window and tray.
    if (!is_installed()) {
        int answer = MessageBoxW(nullptr,
                                 L"IP Safety Belt is not installed yet.\n\n"
                                 L"Install it now? It installs a Windows service that blocks the domains you "
                                 L"choose unless they go through a VPN you trust, and a tray icon.",
                                 kProductName, MB_YESNO | MB_ICONQUESTION);
        if (answer != IDYES) return 0;
        auto rc = run_elevated(L"--install");
        return rc ? static_cast<int>(*rc) : 1;
    }
    return run_ui(true, true, is_elevated());
}
