#include "platform/windows/win_nrpt.hpp"

#include "platform/windows/win_util.hpp"

namespace ipsb::win {

namespace {

constexpr const char* kRemoveCommand =
    "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'IpSafetyBelt' } | Remove-DnsClientNrptRule -Force; ";

// Runs a PowerShell snippet. Only validated domain names (letters, digits,
// '-', '_', '.') are ever interpolated, so no quoting issues can arise.
bool run_powershell(const std::string& script, std::string* error) {
    std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" +
                       to_wide("$ErrorActionPreference='Stop'; " + script) + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        if (error) *error = "cannot start powershell.exe: " + error_message(GetLastError());
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (wait != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wait != WAIT_OBJECT_0 || code != 0) {
        if (error) *error = "NRPT update failed (exit code " + std::to_string(code) + ")";
        return false;
    }
    return true;
}

}  // namespace

std::vector<std::string> nrpt_namespaces(const DomainRule& rule) {
    std::vector<std::string> out = {rule.domain};
    if (rule.match == MatchMode::IncludeSubdomains) out.push_back("." + rule.domain);
    return out;
}

bool install_nrpt_rules(const RuleSet& rules, std::string* error) {
    std::string script = kRemoveCommand;
    for (const auto& r : rules.all()) {
        if (!r.enabled) continue;
        std::string ns;
        for (const auto& n : nrpt_namespaces(r)) ns += (ns.empty() ? "'" : ",'") + n + "'";
        script += "Add-DnsClientNrptRule -Namespace " + ns +
                  " -NameServers '127.0.0.1' -Comment 'IpSafetyBelt' -DisplayName 'IP Safety Belt' | Out-Null; ";
    }
    script += "Clear-DnsClientCache";
    return run_powershell(script, error);
}

bool remove_nrpt_rules(std::string* error) { return run_powershell(std::string(kRemoveCommand) + "Clear-DnsClientCache", error); }

}  // namespace ipsb::win
