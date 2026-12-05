// ipsb.exe: service, tray icon, window and installer in one executable.
// Flags: --tray --window --settings --service --install --uninstall [--purge]
//        --set-filtering on|off [--quiet]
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

// --- main.cpp ---
std::wstring self_path();
std::wstring self_directory();
bool is_elevated();
// Returns the exit code, or nullopt if UAC was declined.
std::optional<unsigned long> run_elevated(const std::wstring& args, bool wait = true);
std::wstring install_directory();  // %ProgramFiles%\IP Safety Belt
std::wstring installed_exe();      // <install dir>\ipsb.exe

// --- service.cpp ---
int run_service();

enum class ServiceState { NotInstalled, Stopped, Starting, Running, Stopping, Unknown };
ServiceState query_service();
bool service_autostart();

// --- installer.cpp ---
int install(bool quiet);
int uninstall(bool quiet, bool purge);
bool is_installed();
std::wstring installed_version();  // "" if unknown
bool set_autostart(bool on, std::string* error);  // elevated
bool start_service(std::string* error);           // elevated

bool set_filtering(bool enabled, std::string* error);  // main.cpp

// --- ui.cpp ---
int run_ui(bool tray, bool window, bool editable, int initial_tab = 0);

enum class Level { Protected, ProtectedTrusted, Paused, NotProtected };
struct UiStatus {
    Level level = Level::NotProtected;
    std::optional<app::EngineStatus> engine;
    ServiceState service = ServiceState::Unknown;
    bool autostart = false;
};
UiStatus read_ui_status();

}  // namespace ipsb::gui
