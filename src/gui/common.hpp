// IP Safety Belt - ipsb.exe: Windows service, tray icon, settings window and
// self-installer in one executable.
//
//   ipsb.exe                     open the window (and the tray icon); offers
//                                to install when the service is missing
//   ipsb.exe --tray              tray icon only (started at sign-in)
//   ipsb.exe --window            window only
//   ipsb.exe --settings          window with editing enabled (elevated)
//   ipsb.exe --service           run as the Windows service (started by SCM)
//   ipsb.exe --install [--quiet]
//   ipsb.exe --uninstall [--quiet] [--purge]
//   ipsb.exe --set-filtering on|off      (elevated helper for pause/resume)
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "app/app.hpp"

namespace ipsb::gui {

inline constexpr wchar_t kServiceName[] = L"ipsb";
inline constexpr wchar_t kServiceDisplayName[] = L"IP Safety Belt";
inline constexpr wchar_t kProductName[] = L"IP Safety Belt";
inline constexpr wchar_t kInstallFolderName[] = L"IP Safety Belt";
inline constexpr wchar_t kUninstallKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\IpSafetyBelt";
inline constexpr wchar_t kRunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
inline constexpr wchar_t kRunValue[] = L"IP Safety Belt";

// --- process / elevation helpers (main.cpp) ---------------------------------
std::wstring self_path();
std::wstring self_directory();
bool is_elevated();
// Re-runs this executable elevated with `args` and waits. Returns its exit
// code, or nullopt when the user declined the UAC prompt.
std::optional<unsigned long> run_elevated(const std::wstring& args, bool wait = true);
std::wstring install_directory();  // %ProgramFiles%\IP Safety Belt
std::wstring installed_exe();      // <install dir>\ipsb.exe

// --- service (service.cpp) --------------------------------------------------
int run_service();  // called with --service

enum class ServiceState { NotInstalled, Stopped, Starting, Running, Stopping, Unknown };
ServiceState query_service();

// --- installer (installer.cpp) ----------------------------------------------
int install(bool quiet);
int uninstall(bool quiet, bool purge);
bool is_installed();

// --- settings helpers (shared by window and --set-filtering) ----------------
bool set_filtering(bool enabled, std::string* error);

// --- user interface (ui.cpp) ------------------------------------------------
int run_ui(bool tray, bool window, bool editable, int initial_tab = 0);

// Status as the UI presents it.
enum class Level { Protected, ProtectedTrusted, Paused, NotProtected };
struct UiStatus {
    Level level = Level::NotProtected;
    std::wstring headline;
    std::wstring detail;
    std::optional<app::EngineStatus> engine;
    ServiceState service = ServiceState::Unknown;
};
UiStatus read_ui_status();

}  // namespace ipsb::gui
