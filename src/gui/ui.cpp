// Tray icon and main window. The window runs unelevated and read-only;
// "Unlock editing" reopens it elevated because the settings file is admin-only.
#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <sstream>
#include <thread>

#include "gui/common.hpp"
#include "gui/i18n.hpp"
#include "ipsb_version.h"
#include "platform/windows/win_interfaces.hpp"
#include "platform/windows/win_routes.hpp"
#include "platform/windows/win_util.hpp"

#include <commctrl.h>
#include <dwmapi.h>
#include <objidl.h>
#include <shellapi.h>
#include <uxtheme.h>
#include <windowsx.h>

namespace Gdiplus {
using std::max;
using std::min;
}  // namespace Gdiplus
#include <gdiplus.h>

namespace ipsb::gui {

namespace {

// --- Palette (dark, chat-app style) ---
constexpr COLORREF kRail = RGB(0x1E, 0x1F, 0x22);
constexpr COLORREF kSide = RGB(0x2B, 0x2D, 0x31);
constexpr COLORREF kMain = RGB(0x31, 0x33, 0x38);
constexpr COLORREF kCard = RGB(0x2B, 0x2D, 0x31);
constexpr COLORREF kInput = RGB(0x1E, 0x1F, 0x22);
constexpr COLORREF kPanel = RGB(0x23, 0x24, 0x28);
constexpr COLORREF kHover = RGB(0x35, 0x37, 0x3C);
constexpr COLORREF kSelected = RGB(0x40, 0x42, 0x49);
constexpr COLORREF kDivider = RGB(0x3F, 0x41, 0x47);
constexpr COLORREF kText = RGB(0xF2, 0xF3, 0xF5);
constexpr COLORREF kText2 = RGB(0xDB, 0xDE, 0xE1);
constexpr COLORREF kMuted = RGB(0x94, 0x9B, 0xA4);
constexpr COLORREF kAccent = RGB(0x58, 0x65, 0xF2);
constexpr COLORREF kAccentHot = RGB(0x47, 0x52, 0xC4);
constexpr COLORREF kGrey = RGB(0x4E, 0x50, 0x58);
constexpr COLORREF kGreyHot = RGB(0x6D, 0x6F, 0x78);
constexpr COLORREF kGreen = RGB(0x23, 0xA5, 0x5A);
constexpr COLORREF kRed = RGB(0xF2, 0x3F, 0x43);
constexpr COLORREF kRedBtn = RGB(0xDA, 0x37, 0x3C);
constexpr COLORREF kYellow = RGB(0xF0, 0xB2, 0x32);
constexpr COLORREF kSwitchOff = RGB(0x80, 0x84, 0x8E);

COLORREF level_color(Level l) {
    switch (l) {
        case Level::ProtectedTrusted: return kGreen;
        case Level::Protected: return kAccent;
        case Level::Paused: return kYellow;
        case Level::NotProtected: break;
    }
    return kRed;
}

COLORREF mix(COLORREF a, COLORREF b, double t) {
    auto m = [t](int x, int y) { return static_cast<int>(x + (y - x) * t); };
    return RGB(m(GetRValue(a), GetRValue(b)), m(GetGValue(a), GetGValue(b)), m(GetBValue(a), GetBValue(b)));
}

// --- Shield icon (red shield, blue stripe, white dot) with a status badge ---
struct Rgb {
    int r, g, b;
};

bool in_shield(double x, double y) {
    if (y < 0.08 || y > 0.95) return false;
    double half;
    if (y < 0.55) {
        half = y < 0.15 ? 0.40 - 0.05 * (0.55 - y) / 0.47 : 0.40;
    } else {
        double t = (y - 0.55) / 0.40;
        half = t < 1 ? 0.40 * std::pow(1 - t * t, 0.9) : 0;
    }
    return std::abs(x - 0.5) <= half;
}

Rgb shield_color(double x, double y, bool grey) {
    Rgb c;
    if ((x - 0.5) * (x - 0.5) + (y - 0.48) * (y - 0.48) < 0.095 * 0.095) {
        c = {255, 255, 255};
    } else if (std::abs((x - 0.5) * 0.8 + (y - 0.48)) < 0.09) {
        c = {0x1F, 0x4E, 0xB4};
    } else {
        double shade = 1 - 0.22 * y;
        c = {int(0xD7 * shade), int(0x26 * shade), int(0x2E * shade)};
    }
    if (grey) {
        int l = (c.r * 30 + c.g * 59 + c.b * 11) / 100;
        l = 110 + l / 3;
        c = {l, l, l};
    }
    return c;
}

HICON make_icon(int size, Level level) {
    bool grey = level == Level::NotProtected;
    std::optional<Rgb> badge;
    if (level == Level::ProtectedTrusted) badge = Rgb{0x23, 0xA5, 0x5A};
    if (level == Level::Paused) badge = Rgb{0xF0, 0xB2, 0x32};

    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof bi;
    bi.bV5Width = size;
    bi.bV5Height = -size;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    void* bits = nullptr;
    HDC dc = GetDC(nullptr);
    HBITMAP color = CreateDIBSection(dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, dc);
    if (!color) return nullptr;
    auto* px = static_cast<std::uint32_t*>(bits);
    const int ss = 4;
    for (int py = 0; py < size; ++py) {
        for (int pxl = 0; pxl < size; ++pxl) {
            int r = 0, g = 0, b = 0, n = 0;
            for (int sy = 0; sy < ss; ++sy)
                for (int sx = 0; sx < ss; ++sx) {
                    double x = (pxl + (sx + 0.5) / ss) / size, y = (py + (sy + 0.5) / ss) / size;
                    std::optional<Rgb> c;
                    if (badge) {
                        double dx = x - 0.76, dy = y - 0.76;
                        double d2 = dx * dx + dy * dy;
                        if (d2 < 0.23 * 0.23) c = d2 < 0.18 * 0.18 ? *badge : Rgb{0x2B, 0x2D, 0x31};
                    }
                    if (!c && in_shield(x, y)) c = shield_color(x, y, grey);
                    if (c) {
                        r += c->r;
                        g += c->g;
                        b += c->b;
                        ++n;
                    }
                }
            std::uint32_t a = static_cast<std::uint32_t>(255 * n / (ss * ss));
            std::uint32_t pr = n ? r / (ss * ss) : 0, pg = n ? g / (ss * ss) : 0, pb = n ? b / (ss * ss) : 0;
            px[py * size + pxl] = (a << 24) | (pr << 16) | (pg << 8) | pb;  // premultiplied
        }
    }
    HBITMAP mask = CreateBitmap(size, size, 1, 1, nullptr);
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmColor = color;
    ii.hbmMask = mask;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color);
    DeleteObject(mask);
    return icon;
}

HICON cached_icon(int size, Level level) {
    static std::map<std::pair<int, int>, HICON> cache;
    auto& h = cache[{size, static_cast<int>(level)}];
    if (!h) h = make_icon(size, level);
    return h;
}

// --- Status text ---
std::wstring W(const std::string& s) { return win::to_wide(s); }

std::wstring headline(const UiStatus& s) {
    switch (s.level) {
        case Level::ProtectedTrusted: return tr(S::ProtTrusted);
        case Level::Protected: return tr(S::ProtDirect);
        case Level::Paused: return tr(S::Paused);
        case Level::NotProtected: break;
    }
    return tr(S::NotProtected);
}

std::wstring detail(const UiStatus& s) {
    switch (s.level) {
        case Level::ProtectedTrusted: return tr(S::ProtTrustedDetail);
        case Level::Protected: return tr(S::ProtDirectDetail);
        case Level::Paused: return tr(S::PausedDetail);
        case Level::NotProtected: break;
    }
    std::wstring d = s.service == ServiceState::NotInstalled ? tr(S::SvcNotInstalled)
                     : s.service == ServiceState::Running    ? tr(S::SvcNotResponding)
                                                             : tr(S::SvcNotRunning);
    if (s.engine && !s.engine->last_error.empty())
        d += std::wstring(L"\n") + tr(S::LastError) + L" " + W(s.engine->last_error);
    return d;
}

std::wstring service_text(ServiceState s) {
    switch (s) {
        case ServiceState::Running: return tr(S::SvcRunning);
        case ServiceState::Stopped: return tr(S::SvcStopped);
        case ServiceState::Starting: return tr(S::SvcStarting);
        case ServiceState::Stopping: return tr(S::SvcStopping);
        case ServiceState::NotInstalled: return L"—";
        case ServiceState::Unknown: break;
    }
    return tr(S::SvcUnknown);
}

std::wstring connection_text(int code) {
    if (code < 0 || code > 7) return L"—";
    return tr(static_cast<S>(static_cast<int>(S::Conn0) + code));
}

std::wstring proxy_text(int state, const std::string& server, const std::string& program) {
    std::wstring srv = W(server), prog = W(app::program_name(program));
    switch (static_cast<ProxyState>(state)) {
        case ProxyState::None: return tr(S::ProxyNone);
        case ProxyState::ScriptOnly: return tr(S::ProxyScript);
        case ProxyState::Remote: return trf(S::ProxyRemote, srv);
        case ProxyState::NoListener: return trf(S::ProxyNoListener, srv);
        case ProxyState::Untrusted: return trf(S::ProxyUntrusted, srv, prog);
        case ProxyState::Trusted: return trf(S::ProxyTrusted, srv, prog);
    }
    return tr(S::ProxyNone);
}

std::wstring proxy_text(const ProxyAssessment& p) {
    return proxy_text(static_cast<int>(p.state), p.server ? p.server->to_string() : "", p.program);
}

S trust_text(TrustStore::Check c) {
    switch (c) {
        case TrustStore::Check::Trusted: return S::TrustTrusted;
        case TrustStore::Check::NotOperational: return S::TrustDown;
        case TrustStore::Check::IdentityMismatch: return S::TrustMismatch;
        case TrustStore::Check::NotTrusted: break;
    }
    return S::TrustNot;
}

std::vector<std::string> read_event_tail(std::size_t max_lines) {
    std::vector<std::string> lines;
    HANDLE h = CreateFileW(W(app::events_file_path()).c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return lines;
    LARGE_INTEGER size{};
    GetFileSizeEx(h, &size);
    const LONGLONG want = 96 * 1024;
    LARGE_INTEGER pos{};
    pos.QuadPart = size.QuadPart > want ? size.QuadPart - want : 0;
    SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    std::string data(static_cast<std::size_t>(size.QuadPart - pos.QuadPart), '\0');
    DWORD read = 0;
    ReadFile(h, data.data(), static_cast<DWORD>(data.size()), &read, nullptr);
    CloseHandle(h);
    data.resize(read);
    std::istringstream in(data);
    std::string l;
    bool partial = pos.QuadPart > 0;
    while (std::getline(in, l)) {
        if (partial) {
            partial = false;
            continue;
        }
        if (!l.empty() && l.back() == '\r') l.pop_back();
        if (!l.empty()) lines.push_back(l);
    }
    if (lines.size() > max_lines) lines.erase(lines.begin(), lines.end() - static_cast<long>(max_lines));
    return lines;
}

void pause_or_resume(Level level) {
    bool resume = level == Level::Paused;
    std::thread([resume] { run_elevated(resume ? L"--set-filtering on" : L"--set-filtering off"); }).detach();
}

// --- Drawing helpers ---
Gdiplus::Color gp(COLORREF c) { return Gdiplus::Color(255, GetRValue(c), GetGValue(c), GetBValue(c)); }

void round_rect(HDC dc, const RECT& r, int radius, COLORREF fill) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    float x = float(r.left), y = float(r.top), w = float(r.right - r.left), h = float(r.bottom - r.top);
    float d = std::min({radius * 2.f, w, h});
    Gdiplus::SolidBrush brush(gp(fill));
    if (d <= 1) {
        g.FillRectangle(&brush, x, y, w, h);
        return;
    }
    Gdiplus::GraphicsPath p;
    p.AddArc(x, y, d, d, 180, 90);
    p.AddArc(x + w - d, y, d, d, 270, 90);
    p.AddArc(x + w - d, y + h - d, d, d, 0, 90);
    p.AddArc(x, y + h - d, d, d, 90, 90);
    p.CloseFigure();
    g.FillPath(&brush, &p);
}

void circle(HDC dc, float cx, float cy, float rad, COLORREF fill) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    Gdiplus::SolidBrush brush(gp(fill));
    g.FillEllipse(&brush, cx - rad, cy - rad, rad * 2, rad * 2);
}

void fill(HDC dc, const RECT& r, COLORREF c) {
    SetDCBrushColor(dc, c);
    FillRect(dc, &r, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

void text(HDC dc, const std::wstring& s, RECT r, HFONT font, COLORREF color, UINT flags) {
    HGDIOBJ old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &r, flags | DT_NOPREFIX);
    SelectObject(dc, old);
}

int text_height(HDC dc, const std::wstring& s, HFONT font, int width) {
    RECT r{0, 0, std::max(width, 1), 0};
    HGDIOBJ old = SelectObject(dc, font);
    DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, old);
    return r.bottom;
}

int text_width(HDC dc, const std::wstring& s, HFONT font) {
    RECT r{0, 0, 0, 0};
    HGDIOBJ old = SelectObject(dc, font);
    DrawTextW(dc, s.c_str(), static_cast<int>(s.size()), &r, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, old);
    return r.right;
}

bool font_exists(const wchar_t* face) {
    LOGFONTW lf{};
    lf.lfCharSet = DEFAULT_CHARSET;
    lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    bool found = false;
    HDC dc = GetDC(nullptr);
    EnumFontFamiliesExW(
        dc, &lf, [](const LOGFONTW*, const TEXTMETRICW*, DWORD, LPARAM p) -> int {
            *reinterpret_cast<bool*>(p) = true;
            return 0;
        },
        reinterpret_cast<LPARAM>(&found), 0);
    ReleaseDC(nullptr, dc);
    return found;
}

// Undocumented uxtheme exports (Windows 10 1903+) that switch menus,
// scrollbars and common controls to their dark variants.
void enable_dark_app_mode() {
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ux) return;
    using SetPreferredAppMode = int(WINAPI*)(int);
    using FlushMenuThemes = void(WINAPI*)();
    if (auto f = reinterpret_cast<SetPreferredAppMode>(reinterpret_cast<void*>(GetProcAddress(ux, MAKEINTRESOURCEA(135))))) f(2);
    if (auto f = reinterpret_cast<FlushMenuThemes>(reinterpret_cast<void*>(GetProcAddress(ux, MAKEINTRESOURCEA(136))))) f();
}

void allow_dark(HWND h) {
    static auto fn = [] {
        using Fn = bool(WINAPI*)(HWND, bool);
        HMODULE ux = GetModuleHandleW(L"uxtheme.dll");
        return ux ? reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(ux, MAKEINTRESOURCEA(133)))) : nullptr;
    }();
    if (fn) fn(h, true);
}

void dark_title_bar(HWND h) {
    BOOL on = TRUE;
    if (FAILED(DwmSetWindowAttribute(h, 20, &on, sizeof on))) DwmSetWindowAttribute(h, 19, &on, sizeof on);
    COLORREF caption = kRail, txt = kText;
    DwmSetWindowAttribute(h, 35, &caption, sizeof caption);  // Windows 11 caption color
    DwmSetWindowAttribute(h, 36, &txt, sizeof txt);
}

// --- Main window ---
constexpr UINT WM_TRAY = WM_APP + 1;
constexpr UINT WM_OPEN_WINDOW = WM_APP + 2;
constexpr UINT WM_NET_DONE = WM_APP + 3;
constexpr UINT WM_STATUS_NOW = WM_APP + 4;
constexpr wchar_t kTrayClass[] = L"IpsbTrayWindow";
constexpr wchar_t kMainClass[] = L"IpsbMainWindow";
constexpr UINT_PTR kTimerRefresh = 1;
constexpr UINT_PTR kTimerCopied = 2;
int g_initial_page = 0;

enum : int {
    IDC_PAUSE = 100,
    IDC_ELEVATE,
    IDC_RULES,
    IDC_RULE_EDIT,
    IDC_RULE_SUBDOMAINS,
    IDC_RULE_ADD,
    IDC_RULE_TOGGLE,
    IDC_RULE_REMOVE,
    IDC_IFACES,
    IDC_TRUST,
    IDC_UNTRUST,
    IDC_REFRESH,
    IDC_PROXY_TRUST,
    IDC_PROXY_UNTRUST,
    IDC_STRICT,
    IDC_EVENTS,
    IDC_AUTOSTART,
    IDC_UNINSTALL,
    IDC_COPY,
    IDC_COPY_ALL,
};

enum class Kind { Primary, Secondary, Danger, Toggle };

struct Button {
    Kind kind;
    S label;
    const wchar_t* glyph;
    COLORREF surface = kMain;
    bool on = false;
    bool show_label = true;
};

struct NetResult {
    bool ok = false;
    NetworkSnapshot snapshot;
    std::optional<std::uint64_t> v4;
    ProxyAssessment proxy;
};

class MainWindow {
public:
    MainWindow(bool editable, bool quit_on_close) : editable_(editable), quit_on_close_(quit_on_close) {}
    bool create();
    HWND hwnd() const { return hwnd_; }

private:
    static LRESULT CALLBACK proc(HWND, UINT, WPARAM, LPARAM);
    static LRESULT CALLBACK control_proc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
    LRESULT handle(UINT, WPARAM, LPARAM);
    HWND add(const wchar_t* cls, DWORD style, int id, DWORD ex = 0);
    HWND add_button(int id, Kind kind, S label, const wchar_t* glyph = nullptr);
    HWND add_list(int id);
    void make_fonts();
    void apply_language();
    void layout();
    void place(int id, int x, int y, int w, int h, COLORREF surface = kCard);
    int button_width(int id);
    void show_page(int page);
    void paint(HDC dc);
    void paint_sidebar(HDC dc);
    void paint_status(HDC dc);
    void draw_card(HDC dc, const RECT& r) { round_rect(dc, r, s(8), kCard); }
    void draw_button(const DRAWITEMSTRUCT* d);
    void draw_event(const DRAWITEMSTRUCT* d);
    LRESULT list_custom_draw(NMLVCUSTOMDRAW* cd);
    void refresh_status(bool force);
    void reload_state_if_changed();
    void fill_rules();
    void fill_network();
    void start_network_refresh();
    void refresh_events();
    bool save();
    void on_command(int id, int code);
    void update_buttons();
    void show_language_menu();
    void copy_events(bool all);
    void show_events_menu(POINT pt);
    void fit_columns(int id, std::initializer_list<int> percent);
    void set_on(int id, bool on);
    int s(int v) const { return MulDiv(v, dpi_, 96); }
    std::optional<std::int64_t> selected_rule() const;
    const InterfaceInfo* selected_interface() const;
    std::vector<std::pair<std::wstring, std::wstring>> status_rows() const;
    RECT content_rect() const;

    bool editable_;
    bool quit_on_close_;
    HWND hwnd_ = nullptr;
    int dpi_ = 96;
    int page_ = 0;
    HFONT f_body_ = nullptr, f_bold_ = nullptr, f_small_ = nullptr, f_caps_ = nullptr, f_title_ = nullptr,
          f_hero_ = nullptr, f_icon_ = nullptr, f_icon_big_ = nullptr;
    HBRUSH br_card_ = nullptr, br_input_ = nullptr;
    std::map<int, HWND> c_;
    std::map<int, Button> buttons_;
    std::vector<std::vector<int>> pages_ = std::vector<std::vector<int>>(4);
    std::vector<int> edit_only_;
    HWND hot_ = nullptr;
    int hover_nav_ = -1;
    bool tracking_ = false;

    RECT nav_[4]{}, lang_btn_{}, hero_{}, details_{}, input_card_{}, rules_card_{}, ifaces_card_{}, proxy_card_{},
        strict_card_{}, autostart_card_{}, uninstall_card_{}, events_card_{}, locked_{}, field_{};
    int subtitle_h_ = 0;

    app::Context ctx_;
    std::int64_t stamp_ = -1;
    UiStatus status_;
    std::string status_key_;
    std::vector<std::string> events_;
    std::int64_t events_stamp_ = -2;
    std::optional<std::uint64_t> v4_;
    bool net_busy_ = false;
    bool elevating_ = false;  // an elevated --autostart/--start-service is running
    bool net_loaded_ = false;
    int tick_ = 0;
    std::vector<bool> rule_enabled_;
    std::vector<TrustStore::Check> iface_check_;
};

const wchar_t* kNavGlyph[4] = {L"\xEA18", L"\xE774", L"\xE968", L"\xE81C"};
const S kNavName[4] = {S::NavStatus, S::NavDomains, S::NavNetwork, S::NavActivity};
const S kNavSub[4] = {S::SubStatus, S::SubDomains, S::SubNetwork, S::SubActivity};

bool MainWindow::create() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kMainClass;
    wc.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    wc.hIconSm = static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    RegisterClassExW(&wc);

    HDC dc = GetDC(nullptr);
    dpi_ = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    RECT work{0, 0, 1920, 1080};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int width = std::min(s(1000), static_cast<int>(work.right - work.left));
    int height = std::min(s(780), static_cast<int>(work.bottom - work.top));
    std::wstring title = std::wstring(kProductName) + (editable_ ? L" (admin)" : L"");
    hwnd_ = CreateWindowExW(0, kMainClass, title.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT,
                            CW_USEDEFAULT, width, height, nullptr, nullptr, GetModuleHandleW(nullptr), this);
    return hwnd_ != nullptr;
}

LRESULT CALLBACK MainWindow::proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    MainWindow* self = nullptr;
    if (m == WM_NCCREATE) {
        self = static_cast<MainWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        self->hwnd_ = h;
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    }
    return self ? self->handle(m, w, l) : DefWindowProcW(h, m, w, l);
}

// Hover tracking and hand cursor for buttons, Enter in the domain box, and
// header text color for the list views.
LRESULT CALLBACK MainWindow::control_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR ref) {
    auto* self = reinterpret_cast<MainWindow*>(ref);
    int id = GetDlgCtrlID(h);
    switch (m) {
        case WM_MOUSEMOVE:
            if (self->hot_ != h && self->buttons_.count(id)) {
                HWND old = self->hot_;
                self->hot_ = h;
                TRACKMOUSEEVENT t{sizeof t, TME_LEAVE, h, 0};
                TrackMouseEvent(&t);
                InvalidateRect(h, nullptr, FALSE);
                if (old) InvalidateRect(old, nullptr, FALSE);
            }
            break;
        case WM_MOUSELEAVE:
            if (self->hot_ == h) {
                self->hot_ = nullptr;
                InvalidateRect(h, nullptr, FALSE);
            }
            break;
        case WM_SETCURSOR:
            if (self->buttons_.count(id) && IsWindowEnabled(h)) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_RBUTTONDOWN:
            if (id == IDC_EVENTS) {
                LRESULT hit = SendMessageW(h, LB_ITEMFROMPOINT, 0, l);
                int item = LOWORD(hit);
                if (!HIWORD(hit) && SendMessageW(h, LB_GETSEL, item, 0) <= 0) {
                    SendMessageW(h, LB_SETSEL, FALSE, -1);
                    SendMessageW(h, LB_SETSEL, TRUE, item);
                    SendMessageW(h, LB_SETCARETINDEX, item, FALSE);
                    self->update_buttons();
                }
                SetFocus(h);
            }
            break;
        case WM_KEYDOWN:
            if (id == IDC_EVENTS && GetKeyState(VK_CONTROL) < 0 && (w == 'C' || w == 'A')) {
                if (w == 'C') self->copy_events(false);
                else SendMessageW(h, LB_SETSEL, TRUE, -1);
                self->update_buttons();
                return 0;
            }
            if (id == IDC_RULE_EDIT && w == VK_RETURN) {
                PostMessageW(self->hwnd_, WM_COMMAND, MAKEWPARAM(IDC_RULE_ADD, BN_CLICKED), 0);
                return 0;
            }
            break;
        case WM_CHAR:
            if (id == IDC_RULE_EDIT && w == L'\r') return 0;
            break;
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(l);
            if (nm->code == NM_CUSTOMDRAW && nm->hwndFrom == ListView_GetHeader(h)) {
                auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(l);
                if (cd->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                    // The dark header theme ignores the text color, so draw the item ourselves.
                    wchar_t buf[128]{};
                    HDITEMW hi{};
                    hi.mask = HDI_TEXT;
                    hi.pszText = buf;
                    hi.cchTextMax = 128;
                    Header_GetItem(nm->hwndFrom, static_cast<int>(cd->dwItemSpec), &hi);
                    RECT r = cd->rc;
                    fill(cd->hdc, r, kCard);
                    fill(cd->hdc, RECT{r.left, r.bottom - 1, r.right, r.bottom}, kDivider);
                    r.left += self->s(10);
                    text(cd->hdc, buf, r, self->f_caps_, kMuted, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
                    return CDRF_SKIPDEFAULT;
                }
            }
            break;
        }
    }
    return DefSubclassProc(h, m, w, l);
}

HWND MainWindow::add(const wchar_t* cls, DWORD style, int id, DWORD ex) {
    HWND h = CreateWindowExW(ex, cls, L"", WS_CHILD | style, 0, 0, 10, 10, hwnd_,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f_body_), TRUE);
    SetWindowSubclass(h, control_proc, 1, reinterpret_cast<DWORD_PTR>(this));
    allow_dark(h);
    c_[id] = h;
    return h;
}

HWND MainWindow::add_button(int id, Kind kind, S label, const wchar_t* glyph) {
    buttons_[id] = Button{kind, label, glyph};
    return add(L"BUTTON", BS_OWNERDRAW | WS_TABSTOP, id);
}

HWND MainWindow::add_list(int id) {
    HWND lv = add(WC_LISTVIEWW, LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP, id);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    SetWindowTheme(lv, L"DarkMode_Explorer", nullptr);
    HWND header = ListView_GetHeader(lv);
    allow_dark(header);
    SetWindowTheme(header, L"DarkMode_ItemsView", nullptr);
    SetWindowLongPtrW(header, GWL_STYLE, GetWindowLongPtrW(header, GWL_STYLE) | HDS_NOSIZING);
    ListView_SetBkColor(lv, kCard);
    ListView_SetTextBkColor(lv, kCard);
    ListView_SetTextColor(lv, kText2);
    // A 1-pixel-wide image list is the standard way to get taller rows.
    ListView_SetImageList(lv, ImageList_Create(1, s(34), ILC_COLOR32, 1, 1), LVSIL_SMALL);
    return lv;
}

void MainWindow::make_fonts() {
    const wchar_t* face = L"Segoe UI";
    auto font = [&](int px, int weight, const wchar_t* f = nullptr) {
        LOGFONTW lf{};
        lf.lfHeight = -s(px);
        lf.lfWeight = weight;
        lf.lfQuality = f ? ANTIALIASED_QUALITY : CLEARTYPE_QUALITY;
        lf.lfCharSet = DEFAULT_CHARSET;
        lstrcpynW(lf.lfFaceName, f ? f : face, LF_FACESIZE);
        return CreateFontIndirectW(&lf);
    };
    const wchar_t* icons = font_exists(L"Segoe Fluent Icons") ? L"Segoe Fluent Icons" : L"Segoe MDL2 Assets";
    f_body_ = font(15, FW_NORMAL);
    f_bold_ = font(15, FW_SEMIBOLD);
    f_small_ = font(13, FW_NORMAL);
    f_caps_ = font(12, FW_BOLD);
    f_title_ = font(16, FW_SEMIBOLD);
    f_hero_ = font(24, FW_BOLD);
    f_icon_ = font(16, FW_NORMAL, icons);
    f_icon_big_ = font(20, FW_NORMAL, icons);
}

LRESULT MainWindow::handle(UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_CREATE: {
            dark_title_bar(hwnd_);
            make_fonts();
            br_card_ = CreateSolidBrush(kCard);
            br_input_ = CreateSolidBrush(kInput);

            pages_[0] = {IDC_PAUSE, IDC_AUTOSTART, IDC_UNINSTALL};
            add_button(IDC_UNINSTALL, Kind::Danger, S::UninstallBtn, L"\xE74D");
            add_button(IDC_PAUSE, Kind::Secondary, S::PauseBtn, L"\xE769");
            add_button(IDC_AUTOSTART, Kind::Toggle, S::AutostartTitle);
            buttons_[IDC_AUTOSTART].show_label = false;

            HWND rules = add_list(IDC_RULES);
            for (int i = 0; i < 3; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_WIDTH;
                col.cx = s(i == 0 ? 250 : i == 1 ? 260 : 150);
                ListView_InsertColumn(rules, i, &col);
            }
            HWND edit = add(L"EDIT", ES_AUTOHSCROLL | WS_TABSTOP, IDC_RULE_EDIT);
            SendMessageW(edit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"example.com"));
            add_button(IDC_RULE_SUBDOMAINS, Kind::Toggle, S::IncludeSub);
            buttons_[IDC_RULE_SUBDOMAINS].on = true;
            add_button(IDC_RULE_ADD, Kind::Primary, S::AddBtn, L"\xE710");
            add_button(IDC_RULE_TOGGLE, Kind::Secondary, S::ToggleBtn, L"\xE7E8");
            add_button(IDC_RULE_REMOVE, Kind::Danger, S::RemoveBtn, L"\xE74D");
            pages_[1] = {IDC_RULES, IDC_RULE_EDIT, IDC_RULE_SUBDOMAINS, IDC_RULE_ADD, IDC_RULE_TOGGLE, IDC_RULE_REMOVE};

            HWND ifs = add_list(IDC_IFACES);
            for (int i = 0; i < 6; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_WIDTH;
                const int widths[] = {150, 210, 90, 70, 150, 110};
                col.cx = s(widths[i]);
                ListView_InsertColumn(ifs, i, &col);
            }
            add_button(IDC_TRUST, Kind::Primary, S::TrustBtn, L"\xE73E");
            add_button(IDC_UNTRUST, Kind::Secondary, S::UntrustBtn, L"\xE711");
            add_button(IDC_REFRESH, Kind::Secondary, S::RefreshBtn, L"\xE72C");
            add_button(IDC_PROXY_TRUST, Kind::Primary, S::TrustProxyBtn, L"\xE73E");
            add_button(IDC_PROXY_UNTRUST, Kind::Secondary, S::UntrustProxyBtn, L"\xE711");
            add_button(IDC_STRICT, Kind::Toggle, S::StrictTitle);
            buttons_[IDC_STRICT].show_label = false;
            pages_[2] = {IDC_IFACES, IDC_TRUST, IDC_UNTRUST, IDC_REFRESH, IDC_PROXY_TRUST, IDC_PROXY_UNTRUST, IDC_STRICT};

            HWND lb = add(L"LISTBOX",
                          LBS_OWNERDRAWFIXED | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT | LBS_EXTENDEDSEL |
                              LBS_NOTIFY | WS_VSCROLL | WS_TABSTOP,
                          IDC_EVENTS);
            SetWindowTheme(lb, L"DarkMode_Explorer", nullptr);
            add_button(IDC_COPY, Kind::Secondary, S::CopyBtn, L"\xE8C8");
            add_button(IDC_COPY_ALL, Kind::Secondary, S::CopyAllBtn, L"\xE8C8");
            pages_[3] = {IDC_EVENTS, IDC_COPY, IDC_COPY_ALL};

            add_button(IDC_ELEVATE, Kind::Primary, S::UnlockBtn, L"\xE785");
            edit_only_ = {IDC_RULE_EDIT,  IDC_RULE_SUBDOMAINS, IDC_RULE_ADD,    IDC_RULE_TOGGLE,  IDC_RULE_REMOVE,
                          IDC_TRUST,      IDC_UNTRUST,         IDC_PROXY_TRUST, IDC_PROXY_UNTRUST};
            if (!editable_) EnableWindow(c_[IDC_STRICT], FALSE);

            ctx_.state_path = app::default_state_path();
            apply_language();
            reload_state_if_changed();
            refresh_status(true);
            refresh_events();
            show_page(std::clamp(g_initial_page, 0, 3));
            SetTimer(hwnd_, kTimerRefresh, 1000, nullptr);
            return 0;
        }
        case WM_SIZE:
            layout();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mm = reinterpret_cast<MINMAXINFO*>(l);
            mm->ptMinTrackSize = {s(820), s(560)};
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(hwnd_, &ps);
            RECT rc;
            GetClientRect(hwnd_, &rc);
            HDC mem = CreateCompatibleDC(dc);
            HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
            HGDIOBJ old = SelectObject(mem, bmp);
            paint(mem);
            BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd_, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            POINT pt{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
            int hover = -1;
            for (int i = 0; i < 4; ++i)
                if (PtInRect(&nav_[i], pt)) hover = i;
            if (PtInRect(&lang_btn_, pt)) hover = 4;
            if (!tracking_) {
                TRACKMOUSEEVENT t{sizeof t, TME_LEAVE, hwnd_, 0};
                tracking_ = TrackMouseEvent(&t);
            }
            if (hover != hover_nav_) {
                hover_nav_ = hover;
                RECT side{0, 0, s(240), 1 << 15};
                InvalidateRect(hwnd_, &side, FALSE);
            }
            return 0;
        }
        case WM_MOUSELEAVE:
            tracking_ = false;
            if (hover_nav_ != -1) {
                hover_nav_ = -1;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        case WM_SETCURSOR:
            if (reinterpret_cast<HWND>(w) == hwnd_ && LOWORD(l) == HTCLIENT && hover_nav_ >= 0) {
                SetCursor(LoadCursorW(nullptr, IDC_HAND));
                return TRUE;
            }
            break;
        case WM_LBUTTONUP: {
            POINT pt{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
            for (int i = 0; i < 4; ++i)
                if (PtInRect(&nav_[i], pt)) show_page(i);
            if (PtInRect(&lang_btn_, pt)) show_language_menu();
            return 0;
        }
        case WM_KEYDOWN:
            if (GetKeyState(VK_CONTROL) < 0 && w == VK_TAB) show_page((page_ + (GetKeyState(VK_SHIFT) < 0 ? 3 : 1)) % 4);
            return 0;
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(l);
            if (nm->code == NM_CUSTOMDRAW && (nm->idFrom == IDC_RULES || nm->idFrom == IDC_IFACES))
                return list_custom_draw(reinterpret_cast<NMLVCUSTOMDRAW*>(l));
            if (nm->code == LVN_ITEMCHANGED) update_buttons();
            return 0;
        }
        case WM_MEASUREITEM: {
            auto* mi = reinterpret_cast<MEASUREITEMSTRUCT*>(l);
            if (mi->CtlID == IDC_EVENTS) mi->itemHeight = s(28);
            return TRUE;
        }
        case WM_DRAWITEM: {
            auto* d = reinterpret_cast<DRAWITEMSTRUCT*>(l);
            if (d->CtlID == IDC_EVENTS) draw_event(d);
            else draw_button(d);
            return TRUE;
        }
        case WM_CTLCOLOREDIT: {
            HDC dc = reinterpret_cast<HDC>(w);
            SetTextColor(dc, kText);
            SetBkColor(dc, kInput);
            return reinterpret_cast<LRESULT>(br_input_);
        }
        case WM_CTLCOLORLISTBOX: {
            HDC dc = reinterpret_cast<HDC>(w);
            SetTextColor(dc, kText2);
            SetBkColor(dc, kCard);
            return reinterpret_cast<LRESULT>(br_card_);
        }
        case WM_CONTEXTMENU:
            if (reinterpret_cast<HWND>(w) == c_[IDC_EVENTS]) {
                HWND lb = c_[IDC_EVENTS];
                POINT pt{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
                if (l == -1) {  // menu key: open at the caret line
                    RECT ir{};
                    int caret = static_cast<int>(SendMessageW(lb, LB_GETCARETINDEX, 0, 0));
                    SendMessageW(lb, LB_GETITEMRECT, std::max(caret, 0), reinterpret_cast<LPARAM>(&ir));
                    pt = POINT{ir.left + s(24), ir.bottom};
                    ClientToScreen(lb, &pt);
                }
                show_events_menu(pt);
                return 0;
            }
            break;
        case WM_COMMAND:
            if (LOWORD(w) == IDC_EVENTS && HIWORD(w) == LBN_SELCHANGE) update_buttons();
            on_command(LOWORD(w), HIWORD(w));
            return 0;
        case WM_TIMER:
            if (w == kTimerCopied) {
                KillTimer(hwnd_, kTimerCopied);
                buttons_[IDC_COPY].label = S::CopyBtn;
                buttons_[IDC_COPY_ALL].label = S::CopyAllBtn;
                buttons_[IDC_COPY].glyph = buttons_[IDC_COPY_ALL].glyph = L"\xE8C8";
                InvalidateRect(c_[IDC_COPY], nullptr, FALSE);
                InvalidateRect(c_[IDC_COPY_ALL], nullptr, FALSE);
                return 0;
            }
            ++tick_;
            reload_state_if_changed();
            refresh_status(false);
            if (tick_ % 2 == 0) refresh_events();
            if (page_ == 2 && tick_ % 5 == 0) start_network_refresh();
            return 0;
        case WM_NET_DONE: {
            std::unique_ptr<NetResult> r(reinterpret_cast<NetResult*>(l));
            net_busy_ = false;
            if (r->ok) {
                ctx_.snapshot = std::move(r->snapshot);
                ctx_.proxy = r->proxy;
                v4_ = r->v4;
                net_loaded_ = true;
                fill_network();
                layout();
                InvalidateRect(hwnd_, &proxy_card_, FALSE);
            }
            return 0;
        }
        case WM_STATUS_NOW:
            elevating_ = false;
            refresh_status(true);
            return 0;
        case WM_CLOSE:
            DestroyWindow(hwnd_);
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd_, kTimerRefresh);
            for (HFONT f : {f_body_, f_bold_, f_small_, f_caps_, f_title_, f_hero_, f_icon_, f_icon_big_}) DeleteObject(f);
            DeleteObject(br_card_);
            DeleteObject(br_input_);
            SetWindowLongPtrW(hwnd_, GWLP_USERDATA, 0);
            hwnd_ = nullptr;
            if (quit_on_close_) PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd_, m, w, l);
}

RECT MainWindow::content_rect() const {
    RECT rc;
    GetClientRect(hwnd_, &rc);
    return RECT{s(240) + s(24), s(48) + s(16), rc.right - s(24), rc.bottom - s(24)};
}

void MainWindow::place(int id, int x, int y, int w, int h, COLORREF surface) {
    if (auto it = buttons_.find(id); it != buttons_.end()) it->second.surface = surface;
    SetWindowPos(c_[id], nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
}

int MainWindow::button_width(int id) {
    const Button& b = buttons_[id];
    HDC dc = GetDC(hwnd_);
    int w = text_width(dc, tr(b.label), f_bold_) + s(32) + (b.glyph ? s(24) : 0);
    if (b.kind == Kind::Toggle) w = (b.show_label ? text_width(dc, tr(b.label), f_body_) + s(12) : 0) + s(44);
    ReleaseDC(hwnd_, dc);
    return std::max(w, b.kind == Kind::Toggle ? s(44) : s(96));
}

void MainWindow::layout() {
    if (!hwnd_ || c_.empty()) return;
    RECT rc;
    GetClientRect(hwnd_, &rc);
    HDC dc = GetDC(hwnd_);
    const int gap = s(16), pad = s(20), bh = s(36);

    for (int i = 0; i < 4; ++i) nav_[i] = RECT{s(8), s(60) + i * s(40), s(232), s(60) + i * s(40) + s(36)};
    lang_btn_ = RECT{s(240) - s(48), rc.bottom - s(52), s(240) - s(12), rc.bottom - s(16)};

    RECT c = content_rect();
    int cw = c.right - c.left;
    subtitle_h_ = text_height(dc, tr(kNavSub[page_]), f_body_, cw);
    int y = c.top + subtitle_h_ + gap;
    bool locked = !editable_ && (page_ == 1 || page_ == 2);
    if (locked) {
        int unlock_w = button_width(IDC_ELEVATE);
        int text_w = cw - unlock_w - s(80);
        int th = text_height(dc, tr(S::LockedBar), f_body_, text_w);
        int h = std::max(s(56), th + s(24));
        locked_ = RECT{c.left, y, c.right, y + h};
        place(IDC_ELEVATE, c.right - pad - unlock_w + s(8), y + (h - bh) / 2, unlock_w, bh);
        y += h + gap;
    } else {
        locked_ = RECT{};
    }

    // Status
    {
        int text_left = c.left + pad + s(96) + pad;
        int tw = c.right - pad - text_left;
        int hh = text_height(dc, headline(status_), f_hero_, tw);
        int dh = text_height(dc, detail(status_), f_body_, tw);
        int h = std::max(s(96), hh + s(6) + dh + s(18) + bh) + 2 * s(24);
        hero_ = RECT{c.left, c.top + subtitle_h_ + gap, c.right, c.top + subtitle_h_ + gap + h};
        place(IDC_PAUSE, text_left, hero_.bottom - s(24) - bh, button_width(IDC_PAUSE), bh);

        auto rows = status_rows();
        int cols = cw > s(640) ? 3 : 2;
        int cell_w = (cw - 2 * pad) / cols;
        int dy = hero_.bottom + gap + s(44);
        for (std::size_t i = 0; i < rows.size(); i += cols) {
            int row_h = 0;
            for (std::size_t k = i; k < std::min(rows.size(), i + cols); ++k)
                row_h = std::max(row_h, text_height(dc, rows[k].second, f_body_, cell_w - s(16)));
            dy += s(20) + row_h + s(14);
        }
        details_ = RECT{c.left, hero_.bottom + gap, c.right, dy + s(6)};
        int half = (cw - gap) / 2, inner = half - 2 * pad;
        int ah = s(20) + s(24) + text_height(dc, tr(S::AutostartDesc), f_small_, inner - s(60)) + s(20);
        int uh = s(20) + s(24) + text_height(dc, tr(S::UninstallDesc), f_small_, inner) + s(12) + bh + s(20);
        int ch = std::max(ah, uh), top = details_.bottom + gap;
        autostart_card_ = RECT{c.left, top, c.left + half, top + ch};
        uninstall_card_ = RECT{c.right - half, top, c.right, top + ch};
        place(IDC_AUTOSTART, autostart_card_.right - pad - s(44), top + s(20), s(44), s(26));
        place(IDC_UNINSTALL, uninstall_card_.left + pad, uninstall_card_.bottom - pad - bh, button_width(IDC_UNINSTALL),
              bh);
    }

    // Domains
    {
        int top = y;
        if (editable_) {
            input_card_ = RECT{c.left, top, c.right, top + s(76)};
            int fy = top + (s(76) - bh) / 2;
            int add_w = button_width(IDC_RULE_ADD), sub_w = button_width(IDC_RULE_SUBDOMAINS);
            int field_w = std::max(s(160), cw - 2 * pad - add_w - sub_w - 2 * s(16));
            field_ = RECT{c.left + pad, fy, c.left + pad + field_w, fy + bh};
            int eh = s(22);
            place(IDC_RULE_EDIT, field_.left + s(12), fy + (bh - eh) / 2, field_w - s(24), eh, kInput);
            place(IDC_RULE_SUBDOMAINS, field_.right + s(16), fy, sub_w, bh);
            place(IDC_RULE_ADD, c.right - pad - add_w, fy, add_w, bh);
            top = input_card_.bottom + gap;
        }
        int bottom = c.bottom - (editable_ ? bh + gap : 0);
        rules_card_ = RECT{c.left, top, c.right, bottom};
        place(IDC_RULES, c.left + s(8), top + s(8), cw - s(16), bottom - top - s(16));
        fit_columns(IDC_RULES, {36, 40, 24});
        int rx = c.right - button_width(IDC_RULE_REMOVE);
        place(IDC_RULE_REMOVE, rx, c.bottom - bh, button_width(IDC_RULE_REMOVE), bh, kMain);
        place(IDC_RULE_TOGGLE, rx - s(8) - button_width(IDC_RULE_TOGGLE), c.bottom - bh, button_width(IDC_RULE_TOGGLE),
              bh, kMain);
    }

    // Network: adapters list, action row, then proxy and strict-mode cards side by side.
    {
        int half = (cw - gap) / 2;
        int inner = half - 2 * pad;
        int ph = s(20) + s(24) + text_height(dc, tr(S::ProxyCardDesc), f_small_, inner) + s(10) +
                 text_height(dc, proxy_text(ctx_.proxy), f_body_, inner) + s(20);
        int pbw1 = button_width(IDC_PROXY_TRUST), pbw2 = button_width(IDC_PROXY_UNTRUST);
        bool one_row = pbw1 + s(8) + pbw2 <= inner;
        if (editable_) ph += one_row ? bh : 2 * bh + s(8);
        ph += s(20);
        int sh = s(20) + s(24) + text_height(dc, tr(S::StrictDesc), f_small_, inner - s(60)) + s(20);
        int ch = std::max(ph, sh);
        int cards_top = c.bottom - ch;
        proxy_card_ = RECT{c.left, cards_top, c.left + half, c.bottom};
        strict_card_ = RECT{c.right - half, cards_top, c.right, c.bottom};
        int row_y = cards_top - gap - bh;
        ifaces_card_ = RECT{c.left, y, c.right, row_y - s(12)};
        place(IDC_IFACES, c.left + s(8), y + s(8), cw - s(16), std::max(s(60), row_y - s(12) - y - s(16)));
        fit_columns(IDC_IFACES, {17, 31, 12, 9, 18, 13});
        int x = c.left;
        place(IDC_TRUST, x, row_y, button_width(IDC_TRUST), bh, kMain);
        x += button_width(IDC_TRUST) + s(8);
        place(IDC_UNTRUST, x, row_y, button_width(IDC_UNTRUST), bh, kMain);
        place(IDC_REFRESH, c.right - button_width(IDC_REFRESH), row_y, button_width(IDC_REFRESH), bh, kMain);
        int by = proxy_card_.bottom - pad - (one_row ? bh : 2 * bh + s(8));
        place(IDC_PROXY_TRUST, proxy_card_.left + pad, by, pbw1, bh);
        if (one_row) place(IDC_PROXY_UNTRUST, proxy_card_.left + pad + pbw1 + s(8), by, pbw2, bh);
        else place(IDC_PROXY_UNTRUST, proxy_card_.left + pad, by + bh + s(8), pbw2, bh);
        place(IDC_STRICT, strict_card_.right - pad - s(44), strict_card_.top + s(20), s(44), s(26));
    }

    // Activity
    int eb = c.bottom - bh - gap;
    events_card_ = RECT{c.left, y, c.right, eb};
    place(IDC_EVENTS, c.left + s(8), y + s(8), cw - s(16), eb - y - s(16));
    int caw = button_width(IDC_COPY_ALL), cw1 = button_width(IDC_COPY);
    place(IDC_COPY_ALL, c.right - caw, c.bottom - bh, caw, bh, kMain);
    place(IDC_COPY, c.right - caw - s(8) - cw1, c.bottom - bh, cw1, bh, kMain);

    ReleaseDC(hwnd_, dc);
}

void MainWindow::show_page(int page) {
    page_ = page;
    for (int p = 0; p < 4; ++p)
        for (int id : pages_[p]) {
            bool visible = p == page;
            if (!editable_ && std::find(edit_only_.begin(), edit_only_.end(), id) != edit_only_.end()) visible = false;
            if (id == IDC_EVENTS && events_.empty()) visible = false;
            ShowWindow(c_[id], visible ? SW_SHOWNA : SW_HIDE);
        }
    ShowWindow(c_[IDC_ELEVATE], !editable_ && (page == 1 || page == 2) ? SW_SHOWNA : SW_HIDE);
    layout();
    if (page == 2 && !net_loaded_) start_network_refresh();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::apply_language() {
    auto set_cols = [](HWND lv, std::initializer_list<S> names) {
        int i = 0;
        for (S n : names) {
            LVCOLUMNW col{};
            col.mask = LVCF_TEXT;
            col.pszText = const_cast<LPWSTR>(tr(n));
            ListView_SetColumn(lv, i++, &col);
        }
    };
    set_cols(c_[IDC_RULES], {S::ColDomain, S::ColCovers, S::ColStatus});
    set_cols(c_[IDC_IFACES], {S::ColAdapter, S::ColDescription, S::ColType, S::ColState, S::ColTrust, S::ColDefault});
    for (auto& [id, b] : buttons_) SetWindowTextW(c_[id], tr(b.label));  // accessible names
    fill_rules();
    fill_network();
    update_buttons();
    layout();
    InvalidateRect(hwnd_, nullptr, FALSE);
    for (auto& [id, h] : c_) InvalidateRect(h, nullptr, TRUE);
}

void MainWindow::show_language_menu() {
    HMENU menu = CreatePopupMenu();
    std::wstring cur = current_language();
    int i = 1;
    for (const auto& lang : languages())
        AppendMenuW(menu, MF_STRING | (cur == lang.code ? MF_CHECKED : 0), i++, lang.native_name);
    POINT pt{lang_btn_.left, lang_btn_.top};
    ClientToScreen(hwnd_, &pt);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (cmd > 0 && cmd <= languages().size()) {
        set_language(languages()[cmd - 1].code);
        apply_language();
    }
}

std::vector<std::pair<std::wstring, std::wstring>> MainWindow::status_rows() const {
    std::vector<std::pair<std::wstring, std::wstring>> rows;
    rows.emplace_back(tr(S::RowService), service_text(status_.service));
    if (const auto& e = status_.engine) {
        rows.emplace_back(tr(S::RowConnection), connection_text(e->connection_code));
        rows.emplace_back(tr(S::RowProxy), proxy_text(e->proxy_state, e->proxy_server, e->proxy_program));
        rows.emplace_back(tr(S::RowDomains), std::to_wstring(e->enabled_rules));
        rows.emplace_back(tr(S::RowBlocked),
                          trf(S::FiltersFmt, std::to_wstring(e->blocked_addresses), std::to_wstring(e->filters)));
        rows.emplace_back(tr(S::RowNewAddresses), tr(e->dns_gate ? S::GateOn : S::GateOff));
        rows.emplace_back(tr(S::RowStrict), tr(e->strict ? S::On : S::Off));
        rows.emplace_back(tr(S::RowCut), std::to_wstring(e->connections_cut));
        rows.emplace_back(tr(S::RowUpdated), e->updated_unix ? W(app::clock_text(e->updated_unix)) : L"—");
    }
    return rows;
}

// --- Painting ---
void MainWindow::paint(HDC dc) {
    RECT rc;
    GetClientRect(hwnd_, &rc);
    fill(dc, rc, kMain);
    paint_sidebar(dc);

    RECT c = content_rect();
    RECT header{s(240), 0, rc.right, s(48)};
    fill(dc, header, kMain);
    fill(dc, RECT{s(240), s(48), rc.right, s(48) + 1}, kRail);
    text(dc, kNavGlyph[page_], RECT{c.left, 0, c.left + s(28), s(48)}, f_icon_big_, kMuted,
         DT_SINGLELINE | DT_VCENTER);
    text(dc, tr(kNavName[page_]), RECT{c.left + s(34), 0, c.right, s(48)}, f_title_, kText,
         DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    text(dc, tr(kNavSub[page_]), RECT{c.left, c.top, c.right, c.top + subtitle_h_}, f_body_, kMuted, DT_WORDBREAK);

    if (locked_.bottom > locked_.top) {
        round_rect(dc, locked_, s(8), mix(kCard, kYellow, 0.10));
        text(dc, L"\xE72E", RECT{locked_.left + s(20), locked_.top, locked_.left + s(44), locked_.bottom}, f_icon_,
             kYellow, DT_SINGLELINE | DT_VCENTER);
        RECT tr_{locked_.left + s(52), locked_.top, locked_.right - button_width(IDC_ELEVATE) - s(28), locked_.bottom};
        int th = text_height(dc, tr(S::LockedBar), f_body_, tr_.right - tr_.left);
        tr_.top += (tr_.bottom - tr_.top - th) / 2;
        text(dc, tr(S::LockedBar), tr_, f_body_, kText2, DT_WORDBREAK);
    }

    const int pad = s(20);
    switch (page_) {
        case 0:
            paint_status(dc);
            break;
        case 1:
            if (editable_) {
                draw_card(dc, input_card_);
                round_rect(dc, field_, s(4), kInput);
            }
            draw_card(dc, rules_card_);
            if (ctx_.state.rules.all().empty())
                text(dc, tr(S::NoDomains), RECT{rules_card_.left, rules_card_.top + s(70), rules_card_.right,
                                                rules_card_.top + s(110)},
                     f_body_, kMuted, DT_CENTER | DT_SINGLELINE);
            break;
        case 2: {
            draw_card(dc, ifaces_card_);
            for (const RECT* r : {&proxy_card_, &strict_card_}) draw_card(dc, *r);
            int inner = proxy_card_.right - proxy_card_.left - 2 * pad;
            RECT t{proxy_card_.left + pad, proxy_card_.top + s(20), proxy_card_.right - pad, proxy_card_.top + s(44)};
            text(dc, tr(S::ProxyCard), t, f_bold_, kText, DT_SINGLELINE | DT_END_ELLIPSIS);
            int dh = text_height(dc, tr(S::ProxyCardDesc), f_small_, inner);
            t = RECT{t.left, t.bottom, t.right, t.bottom + dh};
            text(dc, tr(S::ProxyCardDesc), t, f_small_, kMuted, DT_WORDBREAK);
            std::wstring pv = net_loaded_ ? proxy_text(ctx_.proxy) : L"…";
            int vh = text_height(dc, pv, f_body_, inner);
            t = RECT{t.left, t.bottom + s(10), t.right, t.bottom + s(10) + vh};
            COLORREF pc = ctx_.proxy.state == ProxyState::Trusted     ? kGreen
                          : ctx_.proxy.state == ProxyState::Untrusted ? kYellow
                                                                      : kText2;
            text(dc, pv, t, f_body_, pc, DT_WORDBREAK);

            RECT st{strict_card_.left + pad, strict_card_.top + s(20), strict_card_.right - pad - s(60),
                    strict_card_.top + s(44)};
            text(dc, tr(S::StrictTitle), st, f_bold_, kText, DT_SINGLELINE | DT_END_ELLIPSIS);
            int sh = text_height(dc, tr(S::StrictDesc), f_small_, st.right - st.left);
            text(dc, tr(S::StrictDesc), RECT{st.left, st.bottom, st.right, st.bottom + sh}, f_small_, kMuted,
                 DT_WORDBREAK);
            break;
        }
        case 3:
            draw_card(dc, events_card_);
            if (events_.empty())
                text(dc, tr(S::NoActivity), RECT{events_card_.left, events_card_.top + s(70), events_card_.right,
                                                 events_card_.top + s(110)},
                     f_body_, kMuted, DT_CENTER | DT_SINGLELINE);
            break;
    }
}

void MainWindow::paint_sidebar(HDC dc) {
    RECT rc;
    GetClientRect(hwnd_, &rc);
    const int w = s(240);
    fill(dc, RECT{0, 0, w, rc.bottom}, kSide);

    // Header with the app name.
    fill(dc, RECT{0, s(48), w, s(48) + 1}, kRail);
    DrawIconEx(dc, s(16), s(12), cached_icon(s(24), Level::Protected), s(24), s(24), 0, nullptr, DI_NORMAL);
    text(dc, kProductName, RECT{s(50), 0, w - s(8), s(48)}, f_title_, kText, DT_SINGLELINE | DT_VCENTER);

    for (int i = 0; i < 4; ++i) {
        const RECT& r = nav_[i];
        bool sel = i == page_, hot = i == hover_nav_;
        if (sel || hot) round_rect(dc, r, s(4), sel ? kSelected : kHover);
        COLORREF fg = sel ? kText : hot ? kText2 : kMuted;
        text(dc, kNavGlyph[i], RECT{r.left + s(12), r.top, r.left + s(36), r.bottom}, f_icon_, fg,
             DT_SINGLELINE | DT_VCENTER);
        text(dc, tr(kNavName[i]), RECT{r.left + s(44), r.top, r.right - s(8), r.bottom}, sel ? f_bold_ : f_body_, fg,
             DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }

    // Bottom panel: live status and the language button.
    RECT panel{0, rc.bottom - s(68), w, rc.bottom};
    fill(dc, panel, kPanel);
    DrawIconEx(dc, s(12), panel.top + s(16), cached_icon(s(36), status_.level), s(36), s(36), 0, nullptr, DI_NORMAL);
    RECT l1{s(56), panel.top + s(14), lang_btn_.left - s(4), panel.top + s(34)};
    text(dc, headline(status_), l1, f_bold_, level_color(status_.level), DT_SINGLELINE | DT_END_ELLIPSIS);
    RECT l2{s(56), l1.bottom, lang_btn_.left - s(4), l1.bottom + s(20)};
    text(dc, std::wstring(L"v") + IPSB_VERSION_W + (editable_ ? L" · admin" : L""), l2, f_small_, kMuted,
         DT_SINGLELINE | DT_END_ELLIPSIS);
    if (hover_nav_ == 4) round_rect(dc, lang_btn_, s(4), kSelected);
    text(dc, L"\xE774", lang_btn_, f_icon_, hover_nav_ == 4 ? kText : kMuted, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
}

void MainWindow::paint_status(HDC dc) {
    const int pad = s(20);
    COLORREF lc = level_color(status_.level);
    round_rect(dc, hero_, s(8), mix(kCard, lc, 0.08));
    RECT bar{hero_.left, hero_.top, hero_.left + s(4), hero_.bottom};
    round_rect(dc, RECT{hero_.left, hero_.top, hero_.left + s(8), hero_.bottom}, s(4), lc);
    fill(dc, RECT{bar.right, hero_.top, hero_.left + s(8), hero_.bottom}, mix(kCard, lc, 0.08));

    int icon = s(96);
    int icy = hero_.top + (hero_.bottom - hero_.top - icon) / 2;
    circle(dc, hero_.left + pad + icon / 2.f, icy + icon / 2.f, icon / 2.f, mix(kCard, lc, 0.18));
    DrawIconEx(dc, hero_.left + pad + s(16), icy + s(16), cached_icon(s(64), status_.level), s(64), s(64), 0, nullptr,
               DI_NORMAL);
    int left = hero_.left + pad + icon + pad, right = hero_.right - pad;
    int hh = text_height(dc, headline(status_), f_hero_, right - left);
    RECT t{left, hero_.top + s(24), right, hero_.top + s(24) + hh};
    text(dc, headline(status_), t, f_hero_, kText, DT_WORDBREAK);
    int dh = text_height(dc, detail(status_), f_body_, right - left);
    text(dc, detail(status_), RECT{left, t.bottom + s(6), right, t.bottom + s(6) + dh}, f_body_, kText2, DT_WORDBREAK);

    draw_card(dc, details_);
    text(dc, tr(S::Details), RECT{details_.left + pad, details_.top + s(16), details_.right, details_.top + s(36)},
         f_caps_, kMuted, DT_SINGLELINE);
    auto rows = status_rows();
    int cw = details_.right - details_.left;
    int cols = cw > s(640) ? 3 : 2;
    int cell_w = (cw - 2 * pad) / cols;
    int y = details_.top + s(44);
    for (std::size_t i = 0; i < rows.size(); i += cols) {
        int row_h = 0;
        for (std::size_t k = i; k < std::min(rows.size(), i + cols); ++k)
            row_h = std::max(row_h, text_height(dc, rows[k].second, f_body_, cell_w - s(16)));
        for (std::size_t k = i; k < std::min(rows.size(), i + cols); ++k) {
            int x = details_.left + pad + static_cast<int>(k - i) * cell_w;
            text(dc, rows[k].first, RECT{x, y, x + cell_w - s(16), y + s(18)}, f_small_, kMuted,
                 DT_SINGLELINE | DT_END_ELLIPSIS);
            text(dc, rows[k].second, RECT{x, y + s(20), x + cell_w - s(16), y + s(20) + row_h}, f_body_, kText,
                 DT_WORDBREAK);
        }
        y += s(20) + row_h + s(14);
    }

    draw_card(dc, autostart_card_);
    RECT at{autostart_card_.left + pad, autostart_card_.top + s(20), autostart_card_.right - pad - s(60),
            autostart_card_.top + s(44)};
    text(dc, tr(S::AutostartTitle), at, f_bold_, kText, DT_SINGLELINE | DT_END_ELLIPSIS);
    int ah = text_height(dc, tr(S::AutostartDesc), f_small_, at.right - at.left);
    text(dc, tr(S::AutostartDesc), RECT{at.left, at.bottom, at.right, at.bottom + ah}, f_small_, kMuted, DT_WORDBREAK);

    draw_card(dc, uninstall_card_);
    RECT ut{uninstall_card_.left + pad, uninstall_card_.top + s(20), uninstall_card_.right - pad,
            uninstall_card_.top + s(44)};
    text(dc, tr(S::UninstallTitle), ut, f_bold_, kText, DT_SINGLELINE | DT_END_ELLIPSIS);
    int uh = text_height(dc, tr(S::UninstallDesc), f_small_, ut.right - ut.left);
    text(dc, tr(S::UninstallDesc), RECT{ut.left, ut.bottom, ut.right, ut.bottom + uh}, f_small_, kMuted, DT_WORDBREAK);
}

void MainWindow::draw_button(const DRAWITEMSTRUCT* d) {
    auto it = buttons_.find(static_cast<int>(d->CtlID));
    if (it == buttons_.end()) return;
    const Button& b = it->second;
    RECT r = d->rcItem;
    HDC dc = d->hDC;
    int w = r.right - r.left, h = r.bottom - r.top;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, w, h);
    HGDIOBJ old = SelectObject(mem, bmp);
    RECT box{0, 0, w, h};
    fill(mem, box, b.surface);

    bool disabled = d->itemState & ODS_DISABLED;
    bool hot = d->hwndItem == hot_ && !disabled;
    bool pressed = (d->itemState & ODS_SELECTED) != 0;
    bool focus = (d->itemState & ODS_FOCUS) && !(d->itemState & ODS_NOFOCUSRECT);

    if (b.kind == Kind::Toggle) {
        int tw = s(40), th = s(24);
        RECT track{0, (h - th) / 2, tw, (h - th) / 2 + th};
        COLORREF col = b.on ? kGreen : kSwitchOff;
        if (disabled) col = mix(b.surface, col, 0.5);
        round_rect(mem, track, th / 2, col);
        float knob = th / 2.f - s(3);
        float kx = b.on ? track.right - th / 2.f : track.left + th / 2.f;
        circle(mem, kx, (track.top + track.bottom) / 2.f, knob, disabled ? mix(b.surface, kText, 0.6) : RGB(255, 255, 255));
        if (b.show_label)
            text(mem, tr(b.label), RECT{tw + s(12), 0, w, h}, f_body_, disabled ? kMuted : kText2,
                 DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    } else {
        COLORREF bg = b.kind == Kind::Primary ? (hot ? kAccentHot : kAccent)
                      : b.kind == Kind::Danger ? (hot ? RGB(0xA1, 0x28, 0x28) : kRedBtn)
                                               : (hot ? kGreyHot : kGrey);
        if (pressed) bg = mix(bg, RGB(0, 0, 0), 0.15);
        if (disabled) bg = mix(b.surface, bg, 0.45);
        if (focus) round_rect(mem, box, s(5), kText);
        RECT inner = focus ? RECT{2, 2, w - 2, h - 2} : box;
        round_rect(mem, inner, s(4), bg);
        COLORREF fg = disabled ? mix(bg, kText, 0.5) : RGB(255, 255, 255);
        std::wstring label = tr(b.label);
        int lw = text_width(mem, label, f_bold_) + (b.glyph ? s(24) : 0);
        int x = std::max(s(8), (w - lw) / 2);
        if (b.glyph) {
            text(mem, b.glyph, RECT{x, 0, x + s(20), h}, f_icon_, fg, DT_SINGLELINE | DT_VCENTER);
            x += s(24);
        }
        text(mem, label, RECT{x, 0, w - s(8), h}, f_bold_, fg, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    }
    BitBlt(dc, r.left, r.top, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
}

void MainWindow::draw_event(const DRAWITEMSTRUCT* d) {
    if (d->itemID == static_cast<UINT>(-1)) return;
    RECT r = d->rcItem;
    fill(d->hDC, r, kCard);
    RECT hl{r.left + 2, r.top + 1, r.right - 2, r.bottom - 1};
    if (d->itemState & ODS_FOCUS) round_rect(d->hDC, hl, s(4), kMuted);  // keyboard caret: outline
    if (d->itemState & ODS_FOCUS) hl = RECT{hl.left + 1, hl.top + 1, hl.right - 1, hl.bottom - 1};
    if (d->itemState & (ODS_SELECTED | ODS_FOCUS))
        round_rect(d->hDC, hl, s(4), (d->itemState & ODS_SELECTED) ? kSelected : kCard);
    if (d->itemID >= events_.size()) return;
    std::wstring line = W(events_[d->itemID]);
    std::wstring time, msg = line;
    if (!line.empty() && line[0] == L'[') {
        auto close = line.find(L"] ");
        if (close != std::wstring::npos) {
            time = line.substr(1, close - 1);
            msg = line.substr(close + 2);
        }
    }
    auto starts = [&](const wchar_t* p) { return msg.rfind(p, 0) == 0; };
    COLORREF color = kText2;
    if (starts(L"error") || starts(L"FATAL")) color = kRed;
    else if (starts(L"warning") || starts(L"slow") || starts(L"x cut") || starts(L"!")) color = kYellow;
    else if (starts(L"+ ") || starts(L"Enforcing")) color = RGB(0xC9, 0xCD, 0xFB);
    else if (starts(L"- ")) color = kMuted;
    else if (starts(L"Connection")) color = RGB(0x7D, 0xD3, 0x9C);
    int tw = s(160);
    std::size_t space = time.find(L' ');
    if (space != std::wstring::npos) time = time.substr(space + 1);  // date is noise in a live log
    text(d->hDC, time, RECT{r.left + s(12), r.top, r.left + tw, r.bottom}, f_small_, kMuted,
         DT_SINGLELINE | DT_VCENTER);
    text(d->hDC, msg, RECT{r.left + s(12) + s(80), r.top, r.right - s(8), r.bottom}, f_body_, color,
         DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
}

LRESULT MainWindow::list_custom_draw(NMLVCUSTOMDRAW* cd) {
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT: return CDRF_NOTIFYITEMDRAW;
        case CDDS_ITEMPREPAINT: return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_ITEMPREPAINT | CDDS_SUBITEM: {
            auto row = static_cast<std::size_t>(cd->nmcd.dwItemSpec);
            cd->clrText = kText2;
            if (cd->nmcd.hdr.idFrom == IDC_RULES && row < rule_enabled_.size()) {
                if (!rule_enabled_[row]) cd->clrText = kMuted;
                else if (cd->iSubItem == 0) cd->clrText = kText;
                else if (cd->iSubItem == 2) cd->clrText = RGB(0xC9, 0xCD, 0xFB);
            }
            if (cd->nmcd.hdr.idFrom == IDC_IFACES && row < iface_check_.size()) {
                auto c = iface_check_[row];
                if (cd->iSubItem == 0) cd->clrText = kText;
                if (cd->iSubItem == 4)
                    cd->clrText = c == TrustStore::Check::Trusted            ? kGreen
                                  : c == TrustStore::Check::IdentityMismatch ? kRed
                                  : c == TrustStore::Check::NotOperational   ? kYellow
                                                                             : kMuted;
            }
            return CDRF_DODEFAULT;
        }
    }
    return CDRF_DODEFAULT;
}

// Columns keep their share of the list's width as the window is resized.
void MainWindow::fit_columns(int id, std::initializer_list<int> percent) {
    HWND lv = c_[id];
    RECT rc;
    GetClientRect(lv, &rc);
    int width = rc.right - rc.left, used = 0, i = 0, n = static_cast<int>(percent.size());
    for (int p : percent) {
        int w = i == n - 1 ? width - used : width * p / 100;
        ListView_SetColumnWidth(lv, i++, std::max(w, 0));
        used += w;
    }
}

void copy_to_clipboard(HWND owner, const std::wstring& t) {
    if (!OpenClipboard(owner)) return;
    EmptyClipboard();
    if (HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, (t.size() + 1) * sizeof(wchar_t))) {
        memcpy(GlobalLock(mem), t.c_str(), (t.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(mem);
        if (!SetClipboardData(CF_UNICODETEXT, mem)) GlobalFree(mem);
    }
    CloseClipboard();
}

void MainWindow::copy_events(bool all) {
    HWND lb = c_[IDC_EVENTS];
    std::wstring out;
    for (std::size_t i = 0; i < events_.size(); ++i)
        if (all || SendMessageW(lb, LB_GETSEL, i, 0) > 0) out += W(events_[i]) + L"\r\n";
    if (out.empty()) return;
    copy_to_clipboard(hwnd_, out);
    int id = all ? IDC_COPY_ALL : IDC_COPY;
    buttons_[id].label = S::Copied;
    buttons_[id].glyph = L"\xE73E";
    InvalidateRect(c_[id], nullptr, FALSE);
    SetTimer(hwnd_, kTimerCopied, 1500, nullptr);
}

void MainWindow::show_events_menu(POINT pt) {
    HWND lb = c_[IDC_EVENTS];
    bool any = SendMessageW(lb, LB_GETSELCOUNT, 0, 0) > 0;
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | (any ? 0 : MF_GRAYED), 1, (std::wstring(tr(S::CopyBtn)) + L"\tCtrl+C").c_str());
    AppendMenuW(menu, MF_STRING, 2, tr(S::CopyAllBtn));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, (std::wstring(tr(S::SelectAll)) + L"\tCtrl+A").c_str());
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) copy_events(false);
    if (cmd == 2) copy_events(true);
    if (cmd == 3) {
        SendMessageW(lb, LB_SETSEL, TRUE, -1);
        update_buttons();
    }
}

// --- Data ---
void MainWindow::refresh_status(bool force) {
    UiStatus st = read_ui_status();
    std::string key = std::to_string(static_cast<int>(st.level)) + "/" + std::to_string(static_cast<int>(st.service)) +
                      "/" + (st.autostart ? "a" : "m") + "/" + (st.engine ? app::serialize_status(*st.engine) : "");
    if (!force && key == status_key_) return;
    bool layout_changed = st.level != status_.level || force;
    status_ = std::move(st);
    status_key_ = key;
    Button& pause = buttons_[IDC_PAUSE];
    S old_label = pause.label;
    bool paused = status_.level == Level::Paused;
    bool stopped = status_.service == ServiceState::Stopped;
    pause.label = stopped ? S::StartSvcBtn : paused ? S::ResumeBtn : S::PauseBtn;
    pause.kind = stopped || paused ? Kind::Primary : Kind::Secondary;
    pause.glyph = stopped || paused ? L"\xE768" : L"\xE769";
    EnableWindow(c_[IDC_PAUSE],
                 !elevating_ && (stopped || (status_.service == ServiceState::Running && status_.engine)));
    SetWindowTextW(c_[IDC_PAUSE], tr(pause.label));
    if (!elevating_) set_on(IDC_AUTOSTART, status_.autostart);
    EnableWindow(c_[IDC_AUTOSTART], !elevating_ && status_.service != ServiceState::NotInstalled);
    EnableWindow(c_[IDC_UNINSTALL], status_.service != ServiceState::NotInstalled);
    if (pause.label != old_label) layout_changed = true;
    if (layout_changed) layout();
    InvalidateRect(c_[IDC_PAUSE], nullptr, FALSE);
    if (page_ == 0) InvalidateRect(hwnd_, nullptr, FALSE);
    else {
        RECT rc;
        GetClientRect(hwnd_, &rc);
        RECT panel{0, rc.bottom - s(68), s(240), rc.bottom};
        InvalidateRect(hwnd_, &panel, FALSE);
    }
}

void MainWindow::reload_state_if_changed() {
    std::int64_t st = app::file_stamp(ctx_.state_path);
    if (st == stamp_) return;
    stamp_ = st;
    std::string warnings;
    ctx_.state = AppState{};
    app::load_state(ctx_, &warnings);
    fill_rules();
    fill_network();
    set_on(IDC_STRICT, ctx_.state.settings.ambiguous_domain == UncertaintyPolicy::Block);
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::set_on(int id, bool on) {
    buttons_[id].on = on;
    InvalidateRect(c_[id], nullptr, FALSE);
}

bool MainWindow::save() {
    std::string err;
    if (!app::save_state(ctx_, &err)) {
        MessageBoxW(hwnd_, (std::wstring(tr(S::SaveFailed)) + L"\n\n" + W(err)).c_str(), kProductName, MB_ICONERROR);
        stamp_ = -1;
        reload_state_if_changed();
        return false;
    }
    stamp_ = app::file_stamp(ctx_.state_path);
    fill_rules();
    fill_network();
    InvalidateRect(hwnd_, nullptr, FALSE);
    return true;
}

void set_item(HWND lv, int row, int col, const std::wstring& t, LPARAM param = 0) {
    if (col == 0) {
        LVITEMW it{};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = row;
        it.pszText = const_cast<LPWSTR>(t.c_str());
        it.lParam = param;
        ListView_InsertItem(lv, &it);
    } else {
        ListView_SetItemText(lv, row, col, const_cast<LPWSTR>(t.c_str()));
    }
}

void MainWindow::fill_rules() {
    HWND lv = c_[IDC_RULES];
    if (!lv) return;
    auto sel = selected_rule();
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);
    rule_enabled_.clear();
    int row = 0;
    for (const auto& r : ctx_.state.rules.all()) {
        std::wstring d = W(r.domain);
        set_item(lv, row, 0, d, static_cast<LPARAM>(r.id));
        set_item(lv, row, 1, trf(r.match == MatchMode::Exact ? S::CoversExact : S::CoversSub, d));
        set_item(lv, row, 2, tr(r.enabled ? S::RuleOn : S::RuleOff));
        rule_enabled_.push_back(r.enabled);
        if (sel && *sel == r.id) ListView_SetItemState(lv, row, LVIS_SELECTED, LVIS_SELECTED);
        ++row;
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    fit_columns(IDC_RULES, {36, 40, 24});
    update_buttons();
}

void MainWindow::fill_network() {
    HWND lv = c_[IDC_IFACES];
    if (!lv) return;
    std::string sel_guid;
    if (const auto* i = selected_interface()) sel_guid = i->guid;
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);
    iface_check_.clear();
    int row = 0;
    for (std::size_t k = 0; k < ctx_.snapshot.interfaces.size(); ++k) {
        const auto& i = ctx_.snapshot.interfaces[k];
        bool trusted_record = ctx_.state.trust.find(i.guid) != nullptr;
        if (i.medium() == InterfaceMedium::Loopback || (!i.oper_up && !trusted_record)) continue;
        auto check = ctx_.state.trust.check(i);
        set_item(lv, row, 0, W(i.alias), static_cast<LPARAM>(k));
        set_item(lv, row, 1, W(i.description));
        set_item(lv, row, 2, std::wstring(tr(static_cast<S>(static_cast<int>(S::Med0) + static_cast<int>(i.medium())))) +
                                 (i.looks_like_vpn() ? L" · VPN?" : L""));
        set_item(lv, row, 3, tr(i.oper_up ? S::Up : S::Down));
        set_item(lv, row, 4, tr(trust_text(check)));
        set_item(lv, row, 5, (v4_ && *v4_ == i.luid) ? tr(S::Yes) : L"");
        iface_check_.push_back(check);
        if (i.guid == sel_guid) ListView_SetItemState(lv, row, LVIS_SELECTED, LVIS_SELECTED);
        ++row;
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
    fit_columns(IDC_IFACES, {17, 31, 12, 9, 18, 13});
    update_buttons();
}

// Adapter enumeration and the proxy-listener lookup can take a moment, so
// they run off the UI thread.
void MainWindow::start_network_refresh() {
    if (net_busy_) return;
    net_busy_ = true;
    HWND h = hwnd_;
    auto proxies = ctx_.state.proxies;
    std::thread([h, proxies] {
        auto r = std::make_unique<NetResult>();
        app::Context c;
        c.state.proxies = proxies;
        std::string err;
        r->ok = app::refresh_snapshot(c, &err);
        r->v4 = app::egress_for(win::default_probe(AddressFamily::V4));
        r->proxy = app::refresh_proxy(c);
        r->snapshot = std::move(c.snapshot);
        if (PostMessageW(h, WM_NET_DONE, 0, reinterpret_cast<LPARAM>(r.get()))) r.release();
    }).detach();
}

void MainWindow::refresh_events() {
    std::int64_t st = app::file_stamp(app::events_file_path());
    if (st == events_stamp_) return;
    events_stamp_ = st;
    HWND lb = c_[IDC_EVENTS];
    if (GetCapture() == lb) {  // a drag-select is in progress: try again on the next tick
        events_stamp_ = -2;
        return;
    }
    RECT rc;
    GetClientRect(lb, &rc);
    int per_page = std::max(1, static_cast<int>(rc.bottom / std::max(1, s(28))));
    int top = static_cast<int>(SendMessageW(lb, LB_GETTOPINDEX, 0, 0));
    bool at_bottom = events_.empty() || top + per_page >= static_cast<int>(events_.size());

    auto fresh = read_event_tail(500);
    // The new tail is usually the old one with lines appended and the oldest
    // trimmed. Patching the list in place keeps selection, caret and anchor.
    std::size_t trim = 0;
    bool patch = false;
    if (!events_.empty()) {
        for (std::size_t k = fresh.size(); k-- > 0;) {
            if (fresh[k] != events_.back()) continue;
            std::size_t kept = k + 1;
            if (kept <= events_.size() &&
                std::equal(fresh.begin(), fresh.begin() + static_cast<long>(kept), events_.end() - static_cast<long>(kept))) {
                trim = events_.size() - kept;
                patch = true;
            }
            break;
        }
    }
    SendMessageW(lb, WM_SETREDRAW, FALSE, 0);
    if (patch) {
        for (std::size_t i = 0; i < trim; ++i) SendMessageW(lb, LB_DELETESTRING, 0, 0);
        for (std::size_t i = events_.size() - trim; i < fresh.size(); ++i)
            SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(W(fresh[i]).c_str()));
        top = std::max(0, top - static_cast<int>(trim));
    } else {
        SendMessageW(lb, LB_RESETCONTENT, 0, 0);
        for (const auto& l : fresh) SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(W(l).c_str()));
        top = 0;
    }
    events_ = std::move(fresh);
    int last = events_.empty() ? 0 : static_cast<int>(events_.size()) - 1;
    SendMessageW(lb, LB_SETTOPINDEX, at_bottom ? last : top, 0);
    SendMessageW(lb, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(lb, nullptr, FALSE);
    if (page_ == 3) {
        ShowWindow(lb, events_.empty() ? SW_HIDE : SW_SHOWNA);
        InvalidateRect(hwnd_, &events_card_, FALSE);
    }
    update_buttons();
}

void MainWindow::update_buttons() {
    if (c_.empty()) return;
    EnableWindow(c_[IDC_COPY], SendMessageW(c_[IDC_EVENTS], LB_GETSELCOUNT, 0, 0) > 0);
    EnableWindow(c_[IDC_COPY_ALL], !events_.empty());
    if (!editable_) return;
    bool rule = selected_rule().has_value();
    EnableWindow(c_[IDC_RULE_TOGGLE], rule);
    EnableWindow(c_[IDC_RULE_REMOVE], rule);
    const InterfaceInfo* i = selected_interface();
    bool trusted = i && ctx_.state.trust.find(i->guid) && ctx_.state.trust.find(i->guid)->trusted;
    EnableWindow(c_[IDC_TRUST], i && !trusted);
    EnableWindow(c_[IDC_UNTRUST], i && trusted);
    EnableWindow(c_[IDC_PROXY_TRUST], ctx_.proxy.state == ProxyState::Untrusted && !ctx_.proxy.program.empty());
    EnableWindow(c_[IDC_PROXY_UNTRUST], !ctx_.state.proxies.empty());
}

std::optional<std::int64_t> MainWindow::selected_rule() const {
    auto it = c_.find(IDC_RULES);
    if (it == c_.end()) return std::nullopt;
    int row = ListView_GetNextItem(it->second, -1, LVNI_SELECTED);
    if (row < 0) return std::nullopt;
    LVITEMW item{};
    item.mask = LVIF_PARAM;
    item.iItem = row;
    ListView_GetItem(it->second, &item);
    return static_cast<std::int64_t>(item.lParam);
}

const InterfaceInfo* MainWindow::selected_interface() const {
    auto it = c_.find(IDC_IFACES);
    if (it == c_.end()) return nullptr;
    int row = ListView_GetNextItem(it->second, -1, LVNI_SELECTED);
    if (row < 0) return nullptr;
    LVITEMW item{};
    item.mask = LVIF_PARAM;
    item.iItem = row;
    ListView_GetItem(it->second, &item);
    auto k = static_cast<std::size_t>(item.lParam);
    return k < ctx_.snapshot.interfaces.size() ? &ctx_.snapshot.interfaces[k] : nullptr;
}

void MainWindow::on_command(int id, int code) {
    if (code != BN_CLICKED) return;
    switch (id) {
        case IDC_PAUSE:
            if (status_.service == ServiceState::Stopped) {
                elevating_ = true;
                EnableWindow(c_[IDC_PAUSE], FALSE);
                EnableWindow(c_[IDC_AUTOSTART], FALSE);
                HWND h = hwnd_;
                std::thread([h] {
                    run_elevated(L"--start-service");
                    PostMessageW(h, WM_STATUS_NOW, 0, 0);
                }).detach();
            } else {
                pause_or_resume(status_.level);
            }
            return;
        case IDC_UNINSTALL:
            // The uninstaller asks for confirmation, then closes every running copy, this one included.
            run_elevated(L"--uninstall --purge", false);
            return;
        case IDC_AUTOSTART: {
            bool on = !buttons_[id].on;
            set_on(id, on);  // the refresh after the elevated run shows the real setting
            elevating_ = true;
            EnableWindow(c_[IDC_PAUSE], FALSE);
            EnableWindow(c_[IDC_AUTOSTART], FALSE);
            HWND h = hwnd_;
            std::thread([on, h] {
                run_elevated(on ? L"--autostart on" : L"--autostart off");
                PostMessageW(h, WM_STATUS_NOW, 0, 0);
            }).detach();
            return;
        }
        case IDC_ELEVATE:
            // The elevated copy replaces this window; the tray icon stays.
            if (run_elevated(L"--settings", false)) DestroyWindow(hwnd_);
            return;
        case IDC_COPY:
            copy_events(false);
            return;
        case IDC_COPY_ALL:
            copy_events(true);
            return;
        case IDC_REFRESH:
            start_network_refresh();
            return;
        case IDC_RULE_SUBDOMAINS:
            set_on(id, !buttons_[id].on);
            return;
        case IDC_RULE_ADD: {
            wchar_t buf[512];
            GetWindowTextW(c_[IDC_RULE_EDIT], buf, 512);
            auto parsed = parse_domain_input(win::to_utf8(buf));
            if (!parsed.domain) {
                MessageBoxW(hwnd_, (std::wstring(tr(S::InvalidDomain)) + L"\n\n" + W(parsed.error)).c_str(),
                            kProductName, MB_ICONWARNING);
                return;
            }
            DomainRule r;
            r.domain = *parsed.domain;
            r.match = buttons_[IDC_RULE_SUBDOMAINS].on ? MatchMode::IncludeSubdomains : MatchMode::Exact;
            r.created_unix = r.updated_unix = app::now_unix();
            if (ctx_.state.rules.add(r) == 0) {
                MessageBoxW(hwnd_, tr(S::AlreadyListed), kProductName, MB_ICONINFORMATION);
                return;
            }
            if (save()) SetWindowTextW(c_[IDC_RULE_EDIT], L"");
            return;
        }
        case IDC_RULE_TOGGLE:
        case IDC_RULE_REMOVE: {
            auto rid = selected_rule();
            if (!rid) return;
            if (id == IDC_RULE_REMOVE) ctx_.state.rules.remove(*rid);
            else if (const auto* r = ctx_.state.rules.find(*rid))
                ctx_.state.rules.set_enabled(*rid, !r->enabled, app::now_unix());
            save();
            return;
        }
        case IDC_TRUST:
        case IDC_UNTRUST: {
            const auto* i = selected_interface();
            if (!i) return;
            if (id == IDC_TRUST && i->medium() != InterfaceMedium::Tunnel && i->medium() != InterfaceMedium::Virtual &&
                !i->looks_like_vpn() &&
                MessageBoxW(hwnd_, trf(S::PhysicalWarn, W(i->alias)).c_str(), kProductName,
                            MB_YESNO | MB_ICONWARNING) != IDYES)
                return;
            ctx_.state.trust.set_trusted(*i, id == IDC_TRUST, app::now_unix());
            save();
            return;
        }
        case IDC_PROXY_TRUST: {
            const auto& p = ctx_.proxy;
            if (p.program.empty()) return;
            if (!find_trusted_proxy(ctx_.state.proxies, p.program))
                ctx_.state.proxies.push_back({p.program, app::now_unix()});
            if (save()) start_network_refresh();
            return;
        }
        case IDC_PROXY_UNTRUST: {
            auto& list = ctx_.state.proxies;
            auto it = std::find_if(list.begin(), list.end(),
                                   [&](const TrustedProxy& t) { return same_program(t.program, ctx_.proxy.program); });
            if (it != list.end()) list.erase(it);
            else list.clear();
            if (save()) start_network_refresh();
            return;
        }
        case IDC_STRICT:
            if (!editable_) return;
            set_on(id, !buttons_[id].on);
            ctx_.state.settings.ambiguous_domain =
                buttons_[id].on ? UncertaintyPolicy::Block : UncertaintyPolicy::LogAndLeaveUntouched;
            save();
            return;
    }
}

// --- Tray ---
class Tray {
public:
    explicit Tray(bool open_window) : open_window_(open_window) {}
    bool create();
    void open_main_window();

private:
    static LRESULT CALLBACK proc(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);
    void update();
    void add_icon();
    void notify(const std::wstring& title, const std::wstring& body, DWORD flags);
    void show_menu();

    bool open_window_;
    HWND hwnd_ = nullptr;
    UINT taskbar_created_ = 0;
    std::optional<Level> level_;
    UiStatus status_;
    std::unique_ptr<MainWindow> window_;
    ULONGLONG started_ = GetTickCount64();
    int bad_ticks_ = 0;
    bool warned_ = false;
};

bool Tray::create() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kTrayClass;
    RegisterClassExW(&wc);
    taskbar_created_ = RegisterWindowMessageW(L"TaskbarCreated");
    hwnd_ = CreateWindowExW(0, kTrayClass, kProductName, 0, 0, 0, 0, 0, nullptr, nullptr, GetModuleHandleW(nullptr),
                            this);
    return hwnd_ != nullptr;
}

LRESULT CALLBACK Tray::proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    Tray* self = nullptr;
    if (m == WM_NCCREATE) {
        self = static_cast<Tray*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        self->hwnd_ = h;
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<Tray*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    }
    return self ? self->handle(m, w, l) : DefWindowProcW(h, m, w, l);
}

void Tray::add_icon() {
    status_ = read_ui_status();
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof nid;
    nid.hWnd = hwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = cached_icon(GetSystemMetrics(SM_CXSMICON), status_.level);
    lstrcpynW(nid.szTip, (std::wstring(kProductName) + L": " + headline(status_)).c_str(), 128);
    Shell_NotifyIconW(NIM_ADD, &nid);
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
    level_ = status_.level;
}

void Tray::notify(const std::wstring& title, const std::wstring& body, DWORD flags) {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof nid;
    nid.hWnd = hwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    lstrcpynW(nid.szInfoTitle, title.c_str(), 64);
    lstrcpynW(nid.szInfo, body.c_str(), 256);
    nid.dwInfoFlags = flags;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

// Only losing protection is worth interrupting the user for (and getting it
// back after that). VPN on/off and pausing change the icon silently.
void Tray::update() {
    status_ = read_ui_status();
    if (!level_ || *level_ != status_.level) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof nid;
        nid.hWnd = hwnd_;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.hIcon = cached_icon(GetSystemMetrics(SM_CXSMICON), status_.level);
        lstrcpynW(nid.szTip, (std::wstring(kProductName) + L": " + headline(status_)).c_str(), 128);
        Shell_NotifyIconW(NIM_MODIFY, &nid);
        level_ = status_.level;
    }
    bool by_choice = !status_.autostart && status_.service == ServiceState::Stopped;
    if (status_.level == Level::NotProtected && !by_choice) {
        // Ignore short gaps such as a service restart, and the first minute after sign-in.
        if (!warned_ && ++bad_ticks_ >= 5 && GetTickCount64() - started_ > 60000) {
            notify(headline(status_), detail(status_), NIIF_WARNING);
            warned_ = true;
        }
        return;
    }
    bad_ticks_ = 0;
    if (status_.level == Level::NotProtected) {
        warned_ = false;
        return;
    }
    if (warned_ && status_.level != Level::Paused) notify(tr(S::NotifyRestored), headline(status_), NIIF_INFO);
    warned_ = false;
}

void Tray::open_main_window() {
    if (window_ && window_->hwnd()) {
        ShowWindow(window_->hwnd(), SW_RESTORE);
        SetForegroundWindow(window_->hwnd());
        return;
    }
    if (HWND other = FindWindowW(kMainClass, nullptr)) {  // e.g. the elevated settings window
        ShowWindow(other, SW_RESTORE);
        SetForegroundWindow(other);
        return;
    }
    window_ = std::make_unique<MainWindow>(is_elevated(), false);
    if (window_->create()) {
        ShowWindow(window_->hwnd(), SW_SHOWNORMAL);
        SetForegroundWindow(window_->hwnd());
    }
}

void Tray::show_menu() {
    status_ = read_ui_status();
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, headline(status_).c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 1, tr(S::TrayOpen));
    if (status_.service == ServiceState::Running)
        AppendMenuW(menu, MF_STRING, 2, tr(status_.level == Level::Paused ? S::ResumeBtn : S::PauseBtn));
    if (status_.service == ServiceState::Stopped) AppendMenuW(menu, MF_STRING, 4, tr(S::StartSvcBtn));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, tr(S::TrayHide));
    SetMenuDefaultItem(menu, 1, FALSE);
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd_);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) open_main_window();
    if (cmd == 2) pause_or_resume(status_.level);
    if (cmd == 3) DestroyWindow(hwnd_);
    if (cmd == 4) std::thread([] { run_elevated(L"--start-service"); }).detach();
}

LRESULT Tray::handle(UINT m, WPARAM w, LPARAM l) {
    if (m == taskbar_created_ && taskbar_created_) {
        add_icon();  // Explorer restarted
        return 0;
    }
    switch (m) {
        case WM_CREATE:
            add_icon();
            SetTimer(hwnd_, kTimerRefresh, 2000, nullptr);
            if (open_window_) PostMessageW(hwnd_, WM_OPEN_WINDOW, 0, 0);
            return 0;
        case WM_OPEN_WINDOW:
            open_main_window();
            return 0;
        case WM_TIMER:
            update();
            return 0;
        case WM_TRAY:
            switch (LOWORD(l)) {
                case WM_LBUTTONUP:
                case NIN_SELECT:
                case NIN_KEYSELECT:
                    open_main_window();
                    break;
                case WM_CONTEXTMENU:
                case WM_RBUTTONUP:
                    show_menu();
                    break;
            }
            return 0;
        case WM_DESTROY: {
            KillTimer(hwnd_, kTimerRefresh);
            NOTIFYICONDATAW nid{};
            nid.cbSize = sizeof nid;
            nid.hWnd = hwnd_;
            nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            if (window_ && window_->hwnd()) DestroyWindow(window_->hwnd());
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd_, m, w, l);
}

int message_loop() {
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        HWND top = GetAncestor(msg.hwnd, GA_ROOT);
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB && GetKeyState(VK_CONTROL) < 0 && top) {
            SendMessageW(top, WM_KEYDOWN, msg.wParam, msg.lParam);
            continue;
        }
        if (!top || !IsDialogMessageW(top, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}

}  // namespace

int run_ui(bool tray, bool window, bool editable, int initial_page) {
    g_initial_page = initial_page;
    INITCOMMONCONTROLSEX icc{sizeof icc, ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    enable_dark_app_mode();
    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR gdiplus = 0;
    Gdiplus::GdiplusStartup(&gdiplus, &gsi, nullptr);
    struct GdiplusGuard {
        ULONG_PTR token;
        ~GdiplusGuard() { Gdiplus::GdiplusShutdown(token); }
    } guard{gdiplus};

    if (tray) {
        HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\IpSafetyBeltTray");
        if (GetLastError() == ERROR_ALREADY_EXISTS) {  // one tray icon per session: hand the request over
            if (window)
                if (HWND existing = FindWindowW(kTrayClass, nullptr)) PostMessageW(existing, WM_OPEN_WINDOW, 0, 0);
            if (mutex) CloseHandle(mutex);
            return 0;
        }
        Tray t(window);
        if (!t.create()) return 1;
        message_loop();
        if (mutex) CloseHandle(mutex);
        return 0;
    }

    if (!editable)
        if (HWND existing = FindWindowW(kMainClass, nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
            return 0;
        }
    MainWindow w(editable, true);
    if (!w.create()) return 1;
    ShowWindow(w.hwnd(), SW_SHOWNORMAL);
    return message_loop();
}

}  // namespace ipsb::gui
