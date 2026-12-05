#include <filesystem>
#include <fstream>
#include <sstream>

#include "gui/common.hpp"
#include "gui/i18n.hpp"
#include "ipsb_version.h"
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
    u.autostart = service_autostart();
    std::ifstream in(std::filesystem::path(win::to_wide(app::status_file_path())), std::ios::binary);
    if (in) {
        std::stringstream ss;
        ss << in.rdbuf();
        u.engine = app::parse_status(ss.str());
    }
    bool fresh = u.engine && u.engine->running && app::now_unix() - u.engine->updated_unix < 15;
    if (u.service != ServiceState::Running || !fresh) u.level = Level::NotProtected;
    else if (!u.engine->filtering_enabled) u.level = Level::Paused;
    else if (u.engine->trusted_path) u.level = Level::ProtectedTrusted;
    else u.level = Level::Protected;
    return u;
}

namespace {

// Compares "1.2.3"-style versions: <0, 0 or >0.
int compare_versions(const std::wstring& a, const std::wstring& b) {
    std::wistringstream x(a), y(b);
    for (int i = 0; i < 3; ++i) {
        int p = 0, q = 0;
        wchar_t dot;
        x >> p;
        y >> q;
        if (p != q) return p < q ? -1 : 1;
        x >> dot;
        y >> dot;
    }
    return 0;
}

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
    if (has(args, L"--autostart") || has(args, L"--start-service")) {
        bool start = has(args, L"--start-service"), on = has(args, L"on");
        if (!is_elevated()) {
            auto rc = run_elevated(start ? L"--start-service" : on ? L"--autostart on" : L"--autostart off");
            return rc ? static_cast<int>(*rc) : 1;
        }
        std::string err;
        bool ok = start ? start_service(&err) : set_autostart(on, &err);
        if (!ok && !quiet) MessageBoxW(nullptr, ipsb::win::to_wide(err).c_str(), kProductName, MB_ICONERROR);
        return ok ? 0 : 1;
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
        int answer = MessageBoxW(nullptr, tr(S::InstallPrompt), kProductName, MB_YESNO | MB_ICONQUESTION);
        if (answer != IDYES) return 0;
        auto rc = run_elevated(L"--install");
        return rc ? static_cast<int>(*rc) : 1;
    }
    // Opened from a downloaded setup file while a copy is installed: upgrade it,
    // or hand over to the installed copy, never run alongside it. --handoff marks
    // the installed copy so it cannot hand over again.
    if (!has(args, L"--handoff") && lstrcmpiW(self_path().c_str(), installed_exe().c_str()) != 0) {
        std::wstring installed = installed_version();
        int cmp = installed.empty() ? 1 : compare_versions(IPSB_VERSION_W, installed);
        if (cmp != 0) {
            std::wstring text = installed.empty() ? trf(S::ReinstallPrompt, IPSB_VERSION_W)
                                : cmp > 0        ? trf(S::UpgradePrompt, installed, IPSB_VERSION_W)
                                                 : trf(S::DowngradePrompt, installed, IPSB_VERSION_W);
            UINT flags = MB_YESNO | (cmp > 0 ? MB_ICONQUESTION : MB_ICONWARNING | MB_DEFBUTTON2);
            if (MessageBoxW(nullptr, text.c_str(), kProductName, flags) == IDYES) {
                if (auto rc = run_elevated(L"--install")) return static_cast<int>(*rc);
            }
        }
        if (GetFileAttributesW(installed_exe().c_str()) != INVALID_FILE_ATTRIBUTES) {
            ShellExecuteW(nullptr, L"open", installed_exe().c_str(), L"--handoff", nullptr, SW_SHOWNORMAL);
            return 0;
        }
    }
    return run_ui(true, true, is_elevated());
}
