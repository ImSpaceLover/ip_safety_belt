// UI translations. Logs and the command-line tool stay in English.
#pragma once

#include <string>
#include <vector>

namespace ipsb::gui {

enum class S {
    NotProtected, SvcNotInstalled, SvcNotResponding, SvcNotRunning, LastError,
    Paused, PausedDetail, ProtTrusted, ProtTrustedDetail, ProtDirect, ProtDirectDetail,
    InstallPrompt, InstallDone, InstallFailed, UninstallConfirm, UninstallDone,
    NavStatus, NavDomains, NavNetwork, NavActivity, Language,
    SubStatus, SubDomains, SubNetwork, SubActivity,
    Details, RowService, RowConnection, RowProxy, RowDomains, RowBlocked, RowNewAddresses, RowStrict, RowCut,
    RowUpdated,
    SvcRunning, SvcStopped, SvcStarting, SvcStopping, SvcUnknown, On, Off, GateOn, GateOff, FiltersFmt,
    Conn0, Conn1, Conn2, Conn3, Conn4, Conn5, Conn6, Conn7,
    ProxyNone, ProxyScript, ProxyRemote, ProxyNoListener, ProxyUntrusted, ProxyTrusted,
    PauseBtn, ResumeBtn, UnlockBtn, LockedBar,
    AddBtn, IncludeSub, ToggleBtn, RemoveBtn, ColDomain, ColCovers, ColStatus, CoversSub, CoversExact, RuleOn,
    RuleOff, InvalidDomain, AlreadyListed, NoDomains,
    Adapters, ColAdapter, ColDescription, ColType, ColState, ColTrust, ColDefault, Up, Down, Yes,
    TrustTrusted, TrustNot, TrustDown, TrustMismatch,
    Med0, Med1, Med2, Med3, Med4, Med5, Med6,
    TrustBtn, UntrustBtn, RefreshBtn, PhysicalWarn,
    ProxyCard, ProxyCardDesc, TrustProxyBtn, UntrustProxyBtn,
    StrictTitle, StrictDesc,
    NoActivity, TrayOpen, TrayHide, NotifyRestored, SaveFailed,
    AutostartTitle, AutostartDesc, StartSvcBtn,
    UninstallTitle, UninstallDesc, UninstallBtn, UninstallPurgeConfirm,
    CopyBtn, CopyAllBtn, SelectAll, Copied, UpgradePrompt, DowngradePrompt, ReinstallPrompt,
    Count_
};

struct LanguageInfo {
    const wchar_t* code;
    const wchar_t* native_name;
};

const std::vector<LanguageInfo>& languages();
// Saved choice (HKCU), otherwise the Windows display language, otherwise English.
std::wstring current_language();
void set_language(const std::wstring& code);  // saves the choice

const wchar_t* tr(S id);
// tr() with {0}, {1} replaced.
std::wstring trf(S id, const std::wstring& a0, const std::wstring& a1 = L"");

}  // namespace ipsb::gui
