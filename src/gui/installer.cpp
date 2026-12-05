#include <filesystem>
#include <thread>

#include "gui/common.hpp"
#include "gui/i18n.hpp"
#include "platform/windows/win_nrpt.hpp"
#include "platform/windows/win_util.hpp"

#include <aclapi.h>
#include <shellapi.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

namespace ipsb::gui {

namespace {

// SYSTEM and Administrators: full control. Users: read only, so settings need admin rights.
constexpr wchar_t kDataDirSddl[] = L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)";

struct Report {
    bool quiet;
    std::wstring text;
    void step(const std::wstring& s) { text += s + L"\n"; }
};

bool fail(Report& r, const std::wstring& what) {
    std::wstring msg = what + L": " + win::to_wide(win::error_message(GetLastError()));
    if (!r.quiet)
        MessageBoxW(nullptr, (std::wstring(tr(S::InstallFailed)) + L"\n\n" + r.text + msg).c_str(), kProductName,
                    MB_ICONERROR);
    return false;
}

bool protect_data_directory() {
    std::wstring dir = win::to_wide(app::data_directory());
    CreateDirectoryW(dir.c_str(), nullptr);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kDataDirSddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    DWORD rc = SetNamedSecurityInfoW(dir.data(), SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                     dacl, nullptr);
    LocalFree(sd);
    SetLastError(rc);
    return rc == ERROR_SUCCESS;
}

bool same_path(const std::wstring& a, const std::wstring& b) { return lstrcmpiW(a.c_str(), b.c_str()) == 0; }

// Ends other ipsb.exe processes running from `exe` (tray icons, windows).
void close_running_copies(const std::wstring& exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (pe.th32ProcessID == GetCurrentProcessId() || lstrcmpiW(pe.szExeFile, L"ipsb.exe") != 0) continue;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE,
                               pe.th32ProcessID);
        if (!h) continue;
        wchar_t buf[MAX_PATH * 4];
        DWORD len = static_cast<DWORD>(std::size(buf));
        if (QueryFullProcessImageNameW(h, 0, buf, &len) && same_path(std::wstring(buf, len), exe)) {
            TerminateProcess(h, 0);
            WaitForSingleObject(h, 5000);
        }
        CloseHandle(h);
    }
    CloseHandle(snap);
}

bool wait_for_state(SC_HANDLE svc, DWORD want, int seconds) {
    for (int i = 0; i < seconds * 10; ++i) {
        SERVICE_STATUS st{};
        if (!QueryServiceStatus(svc, &st)) return false;
        if (st.dwCurrentState == want) return true;
        Sleep(100);
    }
    return false;
}

void stop_service(SC_HANDLE svc) {
    SERVICE_STATUS st{};
    if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        wait_for_state(svc, SERVICE_STOPPED, 30);
    }
}

bool set_reg_string(HKEY key, const wchar_t* name, const std::wstring& value) {
    return RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

bool set_reg_dword(HKEY key, const wchar_t* name, DWORD value) {
    return RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof value) == ERROR_SUCCESS;
}

std::wstring start_menu_shortcut() {
    PWSTR p = nullptr;
    std::wstring dir;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_CommonPrograms, 0, nullptr, &p))) dir = p;
    CoTaskMemFree(p);
    return dir.empty() ? L"" : dir + L"\\IP Safety Belt.lnk";
}

bool create_shortcut(const std::wstring& link, const std::wstring& target, const std::wstring& args) {
    HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    IShellLinkW* sl = nullptr;
    bool ok = false;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
                                   reinterpret_cast<void**>(&sl)))) {
        sl->SetPath(target.c_str());
        sl->SetArguments(args.c_str());
        sl->SetDescription(L"Route-aware domain blocking");
        sl->SetIconLocation(target.c_str(), 0);
        IPersistFile* pf = nullptr;
        if (SUCCEEDED(sl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&pf)))) {
            ok = SUCCEEDED(pf->Save(link.c_str(), TRUE));
            pf->Release();
        }
        sl->Release();
    }
    if (SUCCEEDED(init)) CoUninitialize();
    return ok;
}

// Launching via Explorer drops elevation.
void launch_unelevated(const std::wstring& exe) {
    ShellExecuteW(nullptr, L"open", L"explorer.exe", (L"\"" + exe + L"\"").c_str(), nullptr, SW_SHOWNORMAL);
}

}  // namespace

bool is_installed() { return query_service() != ServiceState::NotInstalled; }

std::wstring installed_version() {
    wchar_t buf[64]{};
    DWORD size = sizeof buf;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kUninstallKey, L"DisplayVersion", RRF_RT_REG_SZ, nullptr, buf, &size) !=
        ERROR_SUCCESS)
        return {};
    return buf;
}

int install(bool quiet) {
    if (!is_elevated()) {
        auto rc = run_elevated(quiet ? L"--install --quiet" : L"--install");
        return rc ? static_cast<int>(*rc) : 1;
    }
    Report r{quiet, {}};
    const std::wstring dir = install_directory();
    const std::wstring exe = installed_exe();

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return fail(r, L"Opening the service manager failed") ? 0 : 1;

    // Upgrade: stop the running service and close tray icons using the files.
    if (SC_HANDLE old = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS)) {
        stop_service(old);
        CloseServiceHandle(old);
        r.step(L"Stopped the running service");
    }
    close_running_copies(exe);

    CreateDirectoryW(dir.c_str(), nullptr);
    if (!same_path(self_path(), exe)) {
        if (!CopyFileW(self_path().c_str(), exe.c_str(), FALSE)) return fail(r, L"Copying ipsb.exe failed") ? 0 : 1;
        std::wstring cli = self_directory() + L"\\ipsb-netdiag.exe";
        if (GetFileAttributesW(cli.c_str()) != INVALID_FILE_ATTRIBUTES)
            CopyFileW(cli.c_str(), (dir + L"\\ipsb-netdiag.exe").c_str(), FALSE);
    }
    r.step(L"Installed to " + dir);

    if (!protect_data_directory()) return fail(r, L"Protecting the data folder failed") ? 0 : 1;
    r.step(L"Data folder " + win::to_wide(app::data_directory()) + L" (settings: administrators only)");

    std::wstring bin = L"\"" + exe + L"\" --service";
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    bool autostart = !svc || service_autostart();  // an upgrade keeps "Start with Windows"
    if (svc) {
        ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, autostart ? SERVICE_AUTO_START : SERVICE_DEMAND_START,
                             SERVICE_ERROR_NORMAL, bin.c_str(),
                             nullptr, nullptr, L"BFE\0\0", nullptr, nullptr, kServiceDisplayName);
    } else {
        svc = CreateServiceW(scm, kServiceName, kServiceDisplayName, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                             SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(), nullptr, nullptr, L"BFE\0\0",
                             nullptr, nullptr);
        if (!svc) {
            CloseServiceHandle(scm);
            return fail(r, L"Creating the service failed") ? 0 : 1;
        }
    }
    SERVICE_DESCRIPTIONW desc{const_cast<LPWSTR>(
        L"Blocks configured domains outside a trusted VPN or proxy.")};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    // Restart after any failure (crash or failed start): 2 s, 5 s, then every 30 s.
    SC_ACTION actions[3] = {{SC_ACTION_RESTART, 2000}, {SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}};
    SERVICE_FAILURE_ACTIONSW fa{};
    fa.dwResetPeriod = 24 * 3600;
    fa.cActions = 3;
    fa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
    SERVICE_PRESHUTDOWN_INFO pre{10000};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, &pre);
    if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return fail(r, L"Starting the service failed") ? 0 : 1;
    }
    wait_for_state(svc, SERVICE_RUNNING, 30);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    r.step(L"Service installed and started (starts with Windows)");

    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRunKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) ==
        ERROR_SUCCESS) {
        if (autostart) set_reg_string(key, kRunValue, L"\"" + exe + L"\" --tray");
        else RegDeleteValueW(key, kRunValue);
        RegCloseKey(key);
    }
    std::wstring link = start_menu_shortcut();
    if (!link.empty()) create_shortcut(link, exe, L"--window");

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kUninstallKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) ==
        ERROR_SUCCESS) {
        set_reg_string(key, L"DisplayName", kProductName);
        set_reg_string(key, L"DisplayVersion", IPSB_VERSION_W);
        set_reg_string(key, L"Publisher", L"IP Safety Belt");
        set_reg_string(key, L"DisplayIcon", exe);
        set_reg_string(key, L"InstallLocation", dir);
        set_reg_string(key, L"UninstallString", L"\"" + exe + L"\" --uninstall");
        set_reg_string(key, L"QuietUninstallString", L"\"" + exe + L"\" --uninstall --quiet");
        set_reg_dword(key, L"NoModify", 1);
        set_reg_dword(key, L"NoRepair", 1);
        set_reg_dword(key, L"EstimatedSize", 2048);
        RegCloseKey(key);
    }
    r.step(L"Tray icon, Start menu entry and uninstaller registered");

    if (!quiet) {
        MessageBoxW(nullptr, trf(S::InstallDone, IPSB_VERSION_W).c_str(), kProductName, MB_ICONINFORMATION);
        launch_unelevated(exe);
    }
    return 0;
}

bool start_service(std::string* error);

// Off: the service starts only on request and the tray icon no longer starts at
// sign-in (it would only report "not protected").
bool set_autostart(bool on, std::string* error) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE svc = scm ? OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG | SERVICE_START) : nullptr;
    bool ok = svc && ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, on ? SERVICE_AUTO_START : SERVICE_DEMAND_START,
                                          SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                          nullptr);
    if (!ok && error) *error = win::error_message(GetLastError());
    if (svc) CloseServiceHandle(svc);
    if (scm) CloseServiceHandle(scm);
    if (!ok) return false;
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRunKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) ==
        ERROR_SUCCESS) {
        if (on) set_reg_string(key, kRunValue, L"\"" + installed_exe() + L"\" --tray");
        else RegDeleteValueW(key, kRunValue);
        RegCloseKey(key);
    }
    if (on) start_service(nullptr);
    return true;
}

bool start_service(std::string* error) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE svc = scm ? OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS) : nullptr;
    bool ok = svc && (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING);
    if (!ok && error) *error = win::error_message(GetLastError());
    if (ok) wait_for_state(svc, SERVICE_RUNNING, 15);
    if (svc) CloseServiceHandle(svc);
    if (scm) CloseServiceHandle(scm);
    return ok;
}

int uninstall(bool quiet, bool purge) {
    if (!is_elevated()) {
        std::wstring args = L"--uninstall";
        if (quiet) args += L" --quiet";
        if (purge) args += L" --purge";
        auto rc = run_elevated(args);
        return rc ? static_cast<int>(*rc) : 1;
    }
    if (!quiet && MessageBoxW(nullptr, tr(purge ? S::UninstallPurgeConfirm : S::UninstallConfirm), kProductName,
                              MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
        return 1;

    const std::wstring dir = install_directory();
    const std::wstring exe = installed_exe();
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS)) {
        if (SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS | DELETE)) {
            stop_service(svc);
            DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    close_running_copies(exe);
    std::string err;
    win::remove_nrpt_rules(&err);  // normally already removed by the stopping service

    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRunKey, 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
        RegDeleteValueW(key, kRunValue);
        RegCloseKey(key);
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kUninstallKey);
    std::wstring link = start_menu_shortcut();
    if (!link.empty()) DeleteFileW(link.c_str());

    DeleteFileW((dir + L"\\ipsb-netdiag.exe").c_str());
    std::wstring data = win::to_wide(app::data_directory());
    if (purge) {
        std::error_code ec;
        std::filesystem::remove_all(std::filesystem::path(data), ec);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\IpSafetyBelt");  // language choice
    }
    // This executable may be the installed one: delete it after we exit.
    std::wstring cmd = L"cmd.exe /c ping -n 3 127.0.0.1 >nul & del /f /q \"" + exe + L"\" & rmdir /s /q \"" + dir + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (!quiet) MessageBoxW(nullptr, tr(S::UninstallDone), kProductName, MB_ICONINFORMATION);
    return 0;
}

}  // namespace ipsb::gui
