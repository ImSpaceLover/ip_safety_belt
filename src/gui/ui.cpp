// Tray icon and main window of ipsb.exe.
//
// The window runs with the user's normal rights and shows everything. Changing
// settings needs administrator rights (the settings file is protected), so in
// a non-elevated window the editing controls are disabled and "Edit
// settings..." reopens the window elevated. The service picks up saved
// changes within about two seconds.
#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <thread>

#include "gui/common.hpp"
#include "platform/windows/win_interfaces.hpp"
#include "platform/windows/win_routes.hpp"
#include "platform/windows/win_util.hpp"

#include <commctrl.h>
#include <shellapi.h>
#include <windowsx.h>

namespace ipsb::gui {

namespace {

// ---------------------------------------------------------------------------
// Shield icon (same design as the application icon: red shield, blue
// stripe, white dot), drawn at runtime with a status badge.
// ---------------------------------------------------------------------------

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
    if (level == Level::ProtectedTrusted) badge = Rgb{0x22, 0xA5, 0x4B};
    if (level == Level::Paused) badge = Rgb{0xF2, 0xA3, 0x1B};

    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof bi;
    bi.bV5Width = size;
    bi.bV5Height = -size;  // top-down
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
                        if (d2 < 0.23 * 0.23) c = d2 < 0.18 * 0.18 ? *badge : Rgb{255, 255, 255};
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
            // Premultiplied alpha.
            std::uint32_t pr = n ? r / (ss * ss) : 0, pg = n ? g / (ss * ss) : 0, pb = n ? b / (ss * ss) : 0;
            px[py * size + pxl] = (a << 24) | (pr << 16) | (pg << 8) | pb;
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

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

constexpr UINT WM_TRAY = WM_APP + 1;
constexpr UINT WM_OPEN_WINDOW = WM_APP + 2;
constexpr wchar_t kTrayClass[] = L"IpsbTrayWindow";
constexpr wchar_t kMainClass[] = L"IpsbMainWindow";
constexpr UINT_PTR kTimerRefresh = 1;
int g_initial_tab = 0;

std::wstring W(const std::string& s) { return win::to_wide(s); }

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
    bool first = pos.QuadPart > 0;
    while (std::getline(in, l)) {
        if (first) {  // partial line
            first = false;
            continue;
        }
        if (!l.empty() && l.back() == '\r') l.pop_back();
        if (!l.empty()) lines.push_back(l);
    }
    if (lines.size() > max_lines) lines.erase(lines.begin(), lines.end() - static_cast<long>(max_lines));
    return lines;
}

void pause_or_resume(const UiStatus& s) {
    bool resume = s.level == Level::Paused;
    std::thread([resume] { run_elevated(resume ? L"--set-filtering on" : L"--set-filtering off"); }).detach();
}

// ---------------------------------------------------------------------------
// Main window
// ---------------------------------------------------------------------------

enum : int {
    IDC_TABS = 100,
    IDC_BANNER,
    IDC_DETAIL,
    IDC_INFO,
    IDC_PAUSE,
    IDC_ELEVATE,
    IDC_NOTE,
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
    IDC_PROXY_INFO,
    IDC_PROXY_TRUST,
    IDC_PROXY_UNTRUST,
    IDC_STRICT,
    IDC_EVENTS,
};

class MainWindow {
public:
    MainWindow(bool editable, bool quit_on_close) : editable_(editable), quit_on_close_(quit_on_close) {}
    bool create();
    HWND hwnd() const { return hwnd_; }

private:
    static LRESULT CALLBACK proc(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);
    HWND add(const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD ex = 0);
    void layout();
    void show_tab(int tab);
    void refresh_status();
    void refresh_rules();
    void refresh_network();
    void refresh_events();
    void reload_state_if_changed();
    bool save();
    void on_command(int id);
    int scale(int v) const { return MulDiv(v, dpi_, 96); }
    std::optional<std::int64_t> selected_rule() const;
    const InterfaceInfo* selected_interface() const;

    bool editable_;
    bool quit_on_close_;
    HWND hwnd_ = nullptr;
    HFONT font_ = nullptr, big_font_ = nullptr;
    HBRUSH banner_brush_ = nullptr;
    COLORREF banner_color_ = RGB(0x88, 0x88, 0x88);
    int dpi_ = 96;
    int tab_ = 0;
    std::vector<std::vector<HWND>> pages_ = std::vector<std::vector<HWND>>(4);
    std::map<int, HWND> c_;
    app::Context ctx_;
    std::int64_t stamp_ = -1;
    UiStatus status_;
    std::size_t events_shown_ = 0;
    std::string last_event_;
    int network_tick_ = 0;
};

HWND MainWindow::add(const wchar_t* cls, const wchar_t* text, DWORD style, int id, DWORD ex) {
    HWND h = CreateWindowExW(ex, cls, text, WS_CHILD | style, 0, 0, 10, 10, hwnd_,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
    SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font_), TRUE);
    c_[id] = h;
    return h;
}

bool MainWindow::create() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    wc.lpszClassName = kMainClass;
    wc.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
    wc.hIconSm = static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1), IMAGE_ICON,
                                               GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    RegisterClassExW(&wc);

    HDC dc = GetDC(nullptr);
    dpi_ = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(nullptr, dc);
    std::wstring title = std::wstring(kProductName) + L" " IPSB_VERSION_W + (editable_ ? L" - Administrator" : L"");
    hwnd_ = CreateWindowExW(0, kMainClass, title.c_str(), WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT,
                            CW_USEDEFAULT, scale(820), scale(560), nullptr, nullptr, GetModuleHandleW(nullptr), this);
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

void add_column(HWND lv, int index, const wchar_t* text, int width) {
    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = const_cast<LPWSTR>(text);
    col.cx = width;
    ListView_InsertColumn(lv, index, &col);
}

void set_item(HWND lv, int row, int col, const std::wstring& text, LPARAM param = 0) {
    if (col == 0) {
        LVITEMW it{};
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = row;
        it.pszText = const_cast<LPWSTR>(text.c_str());
        it.lParam = param;
        ListView_InsertItem(lv, &it);
    } else {
        ListView_SetItemText(lv, row, col, const_cast<LPWSTR>(text.c_str()));
    }
}

LRESULT MainWindow::handle(UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_CREATE: {
            NONCLIENTMETRICSW ncm{};
            ncm.cbSize = sizeof ncm;
            SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0);
            font_ = CreateFontIndirectW(&ncm.lfMessageFont);
            LOGFONTW big = ncm.lfMessageFont;
            big.lfHeight = -MulDiv(15, dpi_, 72);
            big.lfWeight = FW_SEMIBOLD;
            big_font_ = CreateFontIndirectW(&big);

            HWND tabs = add(WC_TABCONTROLW, L"", WS_VISIBLE | WS_CLIPSIBLINGS, IDC_TABS);
            const wchar_t* names[] = {L"Status", L"Domains", L"Network", L"Activity"};
            for (int i = 0; i < 4; ++i) {
                TCITEMW t{};
                t.mask = TCIF_TEXT;
                t.pszText = const_cast<LPWSTR>(names[i]);
                TabCtrl_InsertItem(tabs, i, &t);
            }
            // Status
            pages_[0] = {add(L"STATIC", L"", SS_LEFT | SS_CENTERIMAGE, IDC_BANNER),
                         add(L"STATIC", L"", SS_LEFT, IDC_DETAIL), add(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, IDC_INFO),
                         add(L"BUTTON", L"Pause protection", BS_PUSHBUTTON | WS_TABSTOP, IDC_PAUSE)};
            SendMessageW(c_[IDC_BANNER], WM_SETFONT, reinterpret_cast<WPARAM>(big_font_), TRUE);
            {
                int stop = 110;  // dialog units
                SendMessageW(c_[IDC_INFO], EM_SETTABSTOPS, 1, reinterpret_cast<LPARAM>(&stop));
            }
            // Domains
            HWND rules = add(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP,
                             IDC_RULES);
            ListView_SetExtendedListViewStyle(rules, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            add_column(rules, 0, L"Domain", scale(260));
            add_column(rules, 1, L"Covers", scale(250));
            add_column(rules, 2, L"Status", scale(100));
            HWND edit = add(L"EDIT", L"", ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, IDC_RULE_EDIT, WS_EX_CLIENTEDGE);
            SendMessageW(edit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"example.com"));
            HWND sub = add(L"BUTTON", L"Include subdomains", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_RULE_SUBDOMAINS);
            Button_SetCheck(sub, BST_CHECKED);
            pages_[1] = {rules, edit, sub, add(L"BUTTON", L"Add", BS_DEFPUSHBUTTON | WS_TABSTOP, IDC_RULE_ADD),
                         add(L"BUTTON", L"Enable / disable", BS_PUSHBUTTON | WS_TABSTOP, IDC_RULE_TOGGLE),
                         add(L"BUTTON", L"Remove", BS_PUSHBUTTON | WS_TABSTOP, IDC_RULE_REMOVE)};
            // Network
            HWND ifs = add(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER | WS_TABSTOP,
                           IDC_IFACES);
            ListView_SetExtendedListViewStyle(ifs, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            add_column(ifs, 0, L"Adapter", scale(150));
            add_column(ifs, 1, L"Description", scale(220));
            add_column(ifs, 2, L"Type", scale(70));
            add_column(ifs, 3, L"State", scale(50));
            add_column(ifs, 4, L"Trust", scale(110));
            add_column(ifs, 5, L"Default traffic", scale(90));
            pages_[2] = {ifs,
                         add(L"BUTTON", L"Trust as VPN", BS_PUSHBUTTON | WS_TABSTOP, IDC_TRUST),
                         add(L"BUTTON", L"Untrust", BS_PUSHBUTTON | WS_TABSTOP, IDC_UNTRUST),
                         add(L"BUTTON", L"Refresh", BS_PUSHBUTTON | WS_TABSTOP, IDC_REFRESH),
                         add(L"STATIC", L"", SS_LEFT, IDC_PROXY_INFO),
                         add(L"BUTTON", L"Trust proxy program", BS_PUSHBUTTON | WS_TABSTOP, IDC_PROXY_TRUST),
                         add(L"BUTTON", L"Untrust proxy", BS_PUSHBUTTON | WS_TABSTOP, IDC_PROXY_UNTRUST),
                         add(L"BUTTON", L"Strict mode: also block addresses shared with other sites",
                             BS_AUTOCHECKBOX | WS_TABSTOP, IDC_STRICT)};
            // Activity
            pages_[3] = {add(L"LISTBOX", L"",
                             LBS_NOINTEGRALHEIGHT | LBS_NOSEL | WS_VSCROLL | WS_HSCROLL | WS_BORDER, IDC_EVENTS)};
            SendMessageW(c_[IDC_EVENTS], LB_SETHORIZONTALEXTENT, scale(1400), 0);
            // Common
            add(L"STATIC",
                editable_ ? L"Changes are saved immediately; the service applies them within a few seconds."
                          : L"Viewing only. Changing settings needs administrator rights.",
                SS_LEFT | WS_VISIBLE, IDC_NOTE);
            add(L"BUTTON", L"Edit settings...", BS_PUSHBUTTON | WS_TABSTOP | (editable_ ? 0 : WS_VISIBLE), IDC_ELEVATE);
            if (!editable_) SendMessageW(c_[IDC_ELEVATE], BCM_SETSHIELD, 0, TRUE);
            for (int id : {IDC_RULE_EDIT, IDC_RULE_SUBDOMAINS, IDC_RULE_ADD, IDC_RULE_TOGGLE, IDC_RULE_REMOVE, IDC_TRUST,
                           IDC_UNTRUST, IDC_PROXY_TRUST, IDC_PROXY_UNTRUST, IDC_STRICT})
                EnableWindow(c_[id], editable_);

            ctx_.state_path = app::default_state_path();
            reload_state_if_changed();
            refresh_status();
            refresh_rules();
            refresh_network();
            refresh_events();
            tab_ = std::clamp(g_initial_tab, 0, 3);
            TabCtrl_SetCurSel(c_[IDC_TABS], tab_);
            show_tab(tab_);
            SetTimer(hwnd_, kTimerRefresh, 2000, nullptr);
            return 0;
        }
        case WM_SIZE:
            layout();
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mm = reinterpret_cast<MINMAXINFO*>(l);
            mm->ptMinTrackSize = {scale(640), scale(440)};
            return 0;
        }
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(l);
            if (nm->idFrom == IDC_TABS && nm->code == TCN_SELCHANGE) show_tab(TabCtrl_GetCurSel(c_[IDC_TABS]));
            return 0;
        }
        case WM_COMMAND:
            on_command(LOWORD(w));
            return 0;
        case WM_TIMER:
            reload_state_if_changed();
            refresh_status();
            refresh_events();
            if (++network_tick_ % 3 == 0 && tab_ == 2) refresh_network();
            return 0;
        case WM_CTLCOLORSTATIC: {
            HWND ctl = reinterpret_cast<HWND>(l);
            HDC dc = reinterpret_cast<HDC>(w);
            if (ctl == c_[IDC_BANNER]) {
                SetTextColor(dc, RGB(255, 255, 255));
                SetBkColor(dc, banner_color_);
                return reinterpret_cast<LRESULT>(banner_brush_);
            }
            if (ctl != c_[IDC_NOTE]) {
                // Controls on the tab pages sit on the page's window color.
                SetBkColor(dc, GetSysColor(COLOR_WINDOW));
                SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
                return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd_);
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd_, kTimerRefresh);
            if (banner_brush_) DeleteObject(banner_brush_);
            DeleteObject(font_);
            DeleteObject(big_font_);
            hwnd_ = nullptr;
            if (quit_on_close_) PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd_, m, w, l);
}

void MainWindow::layout() {
    RECT rc;
    GetClientRect(hwnd_, &rc);
    const int m = scale(10), bh = scale(28), bw = scale(150);
    int W = rc.right, H = rc.bottom;
    MoveWindow(c_[IDC_TABS], m, m, W - 2 * m, H - 2 * m - bh - m, TRUE);
    RECT page{m, m, W - m, H - 2 * m - bh};
    TabCtrl_AdjustRect(c_[IDC_TABS], FALSE, &page);
    int x = page.left + scale(6), y = page.top + scale(6), w = page.right - page.left - scale(12),
        h = page.bottom - page.top - scale(12);
    // Footer
    MoveWindow(c_[IDC_NOTE], m, H - m - bh + scale(6), W - 3 * m - bw, bh, TRUE);
    MoveWindow(c_[IDC_ELEVATE], W - m - bw, H - m - bh, bw, bh, TRUE);
    // Status
    MoveWindow(c_[IDC_BANNER], x, y, w, scale(48), TRUE);
    MoveWindow(c_[IDC_DETAIL], x, y + scale(56), w, scale(40), TRUE);
    MoveWindow(c_[IDC_INFO], x, y + scale(100), w, h - scale(100) - bh - scale(8), TRUE);
    MoveWindow(c_[IDC_PAUSE], x, y + h - bh, bw, bh, TRUE);
    // Domains
    int row = y + h - bh;
    MoveWindow(c_[IDC_RULES], x, y, w, h - bh - scale(8), TRUE);
    MoveWindow(c_[IDC_RULE_EDIT], x, row + scale(2), scale(220), bh - scale(4), TRUE);
    MoveWindow(c_[IDC_RULE_SUBDOMAINS], x + scale(228), row, scale(140), bh, TRUE);
    MoveWindow(c_[IDC_RULE_ADD], x + scale(372), row, scale(70), bh, TRUE);
    MoveWindow(c_[IDC_RULE_TOGGLE], x + w - scale(230), row, scale(130), bh, TRUE);
    MoveWindow(c_[IDC_RULE_REMOVE], x + w - scale(92), row, scale(92), bh, TRUE);
    // Network
    int list_h = h - 3 * bh - scale(40);
    MoveWindow(c_[IDC_IFACES], x, y, w, list_h, TRUE);
    int r1 = y + list_h + scale(6);
    MoveWindow(c_[IDC_TRUST], x, r1, scale(120), bh, TRUE);
    MoveWindow(c_[IDC_UNTRUST], x + scale(126), r1, scale(90), bh, TRUE);
    MoveWindow(c_[IDC_REFRESH], x + w - scale(90), r1, scale(90), bh, TRUE);
    int r2 = r1 + bh + scale(10);
    MoveWindow(c_[IDC_PROXY_INFO], x, r2 + scale(5), w - scale(310), bh, TRUE);
    MoveWindow(c_[IDC_PROXY_TRUST], x + w - scale(300), r2, scale(160), bh, TRUE);
    MoveWindow(c_[IDC_PROXY_UNTRUST], x + w - scale(134), r2, scale(134), bh, TRUE);
    MoveWindow(c_[IDC_STRICT], x, r2 + bh + scale(8), w, bh, TRUE);
    // Activity
    MoveWindow(c_[IDC_EVENTS], x, y, w, h, TRUE);
}

void MainWindow::show_tab(int tab) {
    tab_ = tab;
    for (int i = 0; i < 4; ++i)
        for (HWND h : pages_[i]) ShowWindow(h, i == tab ? SW_SHOW : SW_HIDE);
    if (tab == 2) refresh_network();
    if (tab == 3) refresh_events();
}

void MainWindow::reload_state_if_changed() {
    std::int64_t s = app::file_stamp(ctx_.state_path);
    if (s == stamp_) return;
    stamp_ = s;
    std::string warnings;
    ctx_.state = AppState{};
    app::load_state(ctx_, &warnings);
    refresh_rules();
    Button_SetCheck(c_[IDC_STRICT],
                    ctx_.state.settings.ambiguous_domain == UncertaintyPolicy::Block ? BST_CHECKED : BST_UNCHECKED);
    if (tab_ == 2) refresh_network();
}

bool MainWindow::save() {
    std::string err;
    if (!app::save_state(ctx_, &err)) {
        MessageBoxW(hwnd_, W(err).c_str(), kProductName, MB_ICONERROR);
        stamp_ = -1;
        reload_state_if_changed();
        return false;
    }
    stamp_ = app::file_stamp(ctx_.state_path);
    refresh_rules();
    refresh_network();
    return true;
}

void MainWindow::refresh_status() {
    status_ = read_ui_status();
    COLORREF color = RGB(0x80, 0x80, 0x80);
    switch (status_.level) {
        case Level::ProtectedTrusted: color = RGB(0x1E, 0x8E, 0x3E); break;
        case Level::Protected: color = RGB(0x1F, 0x4E, 0xB4); break;
        case Level::Paused: color = RGB(0xC7, 0x7C, 0x02); break;
        case Level::NotProtected: color = RGB(0xC6, 0x28, 0x28); break;
    }
    if (color != banner_color_ || !banner_brush_) {
        if (banner_brush_) DeleteObject(banner_brush_);
        banner_brush_ = CreateSolidBrush(color);
        banner_color_ = color;
        InvalidateRect(c_[IDC_BANNER], nullptr, TRUE);
    }
    SetWindowTextW(c_[IDC_BANNER], (L"   " + status_.headline).c_str());
    SetWindowTextW(c_[IDC_DETAIL], status_.detail.c_str());

    std::wstring info;
    auto line = [&](const wchar_t* k, const std::wstring& v) { info += std::wstring(k) + L"\t" + v + L"\r\n"; };
    const wchar_t* svc = L"unknown";
    switch (status_.service) {
        case ServiceState::NotInstalled: svc = L"not installed"; break;
        case ServiceState::Stopped: svc = L"stopped"; break;
        case ServiceState::Starting: svc = L"starting"; break;
        case ServiceState::Running: svc = L"running"; break;
        case ServiceState::Stopping: svc = L"stopping"; break;
        case ServiceState::Unknown: break;
    }
    line(L"Service:", svc);
    if (const auto& e = status_.engine) {
        line(L"Connection:", W(e->connection.empty() ? "-" : e->connection));
        line(L"System proxy:", W(e->proxy.empty() ? "-" : e->proxy));
        line(L"Enabled domains:", std::to_wstring(e->enabled_rules));
        line(L"Blocked addresses:", std::to_wstring(e->blocked_addresses) + L" (" + std::to_wstring(e->filters) +
                                        L" filters)");
        line(L"New addresses:", e->dns_gate ? L"blocked before the app receives them (DNS gate)"
                                            : L"blocked shortly after they are seen");
        line(L"Strict mode:", e->strict ? L"on" : L"off");
        line(L"Connections cut:", std::to_wstring(e->connections_cut));
        if (e->updated_unix) line(L"Updated:", W(app::clock_text(e->updated_unix)));
    }
    // Tab stops make the two columns line up.
    SetWindowTextW(c_[IDC_INFO], info.c_str());
    SetWindowTextW(c_[IDC_PAUSE], status_.level == Level::Paused ? L"Resume protection" : L"Pause protection");
    EnableWindow(c_[IDC_PAUSE], status_.level != Level::NotProtected || status_.service == ServiceState::Running);
}

void MainWindow::refresh_rules() {
    HWND lv = c_[IDC_RULES];
    if (!lv) return;
    auto sel = selected_rule();
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);
    int row = 0;
    for (const auto& r : ctx_.state.rules.all()) {
        set_item(lv, row, 0, W(r.domain), static_cast<LPARAM>(r.id));
        set_item(lv, row, 1, r.match == MatchMode::Exact ? L"only " + W(r.domain) : W(r.domain) + L" and subdomains");
        set_item(lv, row, 2, r.enabled ? L"blocked off-VPN" : L"disabled");
        if (sel && *sel == r.id) ListView_SetItemState(lv, row, LVIS_SELECTED, LVIS_SELECTED);
        ++row;
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
}

void MainWindow::refresh_network() {
    HWND lv = c_[IDC_IFACES];
    if (!lv) return;
    std::string err;
    if (!app::refresh_snapshot(ctx_, &err)) return;
    std::string sel_guid;
    if (const auto* i = selected_interface()) sel_guid = i->guid;
    auto v4 = app::egress_for(win::default_probe(AddressFamily::V4));
    SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(lv);
    int row = 0;
    for (std::size_t k = 0; k < ctx_.snapshot.interfaces.size(); ++k) {
        const auto& i = ctx_.snapshot.interfaces[k];
        bool trusted_record = ctx_.state.trust.find(i.guid) != nullptr;
        if (i.medium() == InterfaceMedium::Loopback || (!i.oper_up && !trusted_record)) continue;
        set_item(lv, row, 0, W(i.alias), static_cast<LPARAM>(k));
        set_item(lv, row, 1, W(i.description));
        set_item(lv, row, 2, W(to_string(i.medium())) + (i.looks_like_vpn() ? L" (VPN?)" : L""));
        set_item(lv, row, 3, i.oper_up ? L"up" : L"down");
        set_item(lv, row, 4, W(app::trust_label(ctx_, i)));
        set_item(lv, row, 5, (v4 && *v4 == i.luid) ? L"yes" : L"");
        if (i.guid == sel_guid) ListView_SetItemState(lv, row, LVIS_SELECTED, LVIS_SELECTED);
        ++row;
    }
    SendMessageW(lv, WM_SETREDRAW, TRUE, 0);

    const auto& p = app::refresh_proxy(ctx_);
    SetWindowTextW(c_[IDC_PROXY_INFO], (L"System proxy: " + W(p.summary)).c_str());
    if (editable_) {
        EnableWindow(c_[IDC_PROXY_TRUST], p.state == ProxyState::Untrusted && !p.program.empty());
        EnableWindow(c_[IDC_PROXY_UNTRUST], !ctx_.state.proxies.empty());
    }
}

void MainWindow::refresh_events() {
    HWND lb = c_[IDC_EVENTS];
    auto lines = read_event_tail(400);
    std::string last = lines.empty() ? "" : lines.back();
    if (last == last_event_ && lines.size() == events_shown_) return;
    last_event_ = last;
    events_shown_ = lines.size();
    SendMessageW(lb, WM_SETREDRAW, FALSE, 0);
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (const auto& l : lines) SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(W(l).c_str()));
    if (lines.empty())
        SendMessageW(lb, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"No activity recorded yet."));
    SendMessageW(lb, LB_SETTOPINDEX, lines.empty() ? 0 : lines.size() - 1, 0);
    SendMessageW(lb, WM_SETREDRAW, TRUE, 0);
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

void MainWindow::on_command(int id) {
    switch (id) {
        case IDC_PAUSE:
            pause_or_resume(status_);
            return;
        case IDC_ELEVATE:
            run_elevated(L"--settings", false);
            return;
        case IDC_REFRESH:
            refresh_network();
            return;
        case IDC_RULE_ADD: {
            wchar_t buf[512];
            GetWindowTextW(c_[IDC_RULE_EDIT], buf, 512);
            auto parsed = parse_domain_input(win::to_utf8(buf));
            if (!parsed.domain) {
                MessageBoxW(hwnd_, (L"Not a valid domain: " + W(parsed.error)).c_str(), kProductName, MB_ICONWARNING);
                return;
            }
            DomainRule r;
            r.domain = *parsed.domain;
            r.match = Button_GetCheck(c_[IDC_RULE_SUBDOMAINS]) == BST_CHECKED ? MatchMode::IncludeSubdomains
                                                                              : MatchMode::Exact;
            r.created_unix = r.updated_unix = app::now_unix();
            if (ctx_.state.rules.add(r) == 0) {
                MessageBoxW(hwnd_, L"That domain is already in the list.", kProductName, MB_ICONINFORMATION);
                return;
            }
            if (save()) SetWindowTextW(c_[IDC_RULE_EDIT], L"");
            return;
        }
        case IDC_RULE_TOGGLE:
        case IDC_RULE_REMOVE: {
            auto rid = selected_rule();
            if (!rid) return;
            if (id == IDC_RULE_REMOVE) {
                ctx_.state.rules.remove(*rid);
            } else if (const auto* r = ctx_.state.rules.find(*rid)) {
                ctx_.state.rules.set_enabled(*rid, !r->enabled, app::now_unix());
            }
            save();
            return;
        }
        case IDC_TRUST:
        case IDC_UNTRUST: {
            const auto* i = selected_interface();
            if (!i) return;
            if (id == IDC_TRUST && i->medium() != InterfaceMedium::Tunnel && i->medium() != InterfaceMedium::Virtual &&
                !i->looks_like_vpn() &&
                MessageBoxW(hwnd_,
                            (L"'" + W(i->alias) +
                             L"' looks like a physical adapter, not a VPN.\n\nTrusting it allows the configured "
                             L"domains over that connection. Continue?")
                                .c_str(),
                            kProductName, MB_YESNO | MB_ICONWARNING) != IDYES)
                return;
            ctx_.state.trust.set_trusted(*i, id == IDC_TRUST, app::now_unix());
            save();
            return;
        }
        case IDC_PROXY_TRUST: {
            const auto& p = app::refresh_proxy(ctx_);
            if (p.program.empty()) return;
            if (!find_trusted_proxy(ctx_.state.proxies, p.program))
                ctx_.state.proxies.push_back({p.program, app::now_unix()});
            save();
            return;
        }
        case IDC_PROXY_UNTRUST: {
            const auto& p = app::refresh_proxy(ctx_);
            auto& list = ctx_.state.proxies;
            auto it = std::find_if(list.begin(), list.end(),
                                   [&](const TrustedProxy& t) { return same_program(t.program, p.program); });
            if (it != list.end()) list.erase(it);
            else if (!list.empty()) list.clear();  // untrust what is listed when the proxy is off
            save();
            return;
        }
        case IDC_STRICT:
            ctx_.state.settings.ambiguous_domain =
                Button_GetCheck(c_[IDC_STRICT]) == BST_CHECKED ? UncertaintyPolicy::Block
                                                               : UncertaintyPolicy::LogAndLeaveUntouched;
            save();
            return;
    }
}

// ---------------------------------------------------------------------------
// Tray
// ---------------------------------------------------------------------------

class Tray {
public:
    explicit Tray(bool open_window) : open_window_(open_window) {}
    bool create();
    void open_main_window();

private:
    static LRESULT CALLBACK proc(HWND, UINT, WPARAM, LPARAM);
    LRESULT handle(UINT, WPARAM, LPARAM);
    void update(bool force);
    void add_icon();
    void show_menu();

    bool open_window_;
    HWND hwnd_ = nullptr;
    UINT taskbar_created_ = 0;
    std::optional<Level> level_;
    UiStatus status_;
    HICON icons_[4]{};
    std::unique_ptr<MainWindow> window_;
};

bool Tray::create() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kTrayClass;
    RegisterClassExW(&wc);
    int sz = GetSystemMetrics(SM_CXSMICON);
    for (int i = 0; i < 4; ++i) icons_[i] = make_icon(sz, static_cast<Level>(i));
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
    nid.hIcon = icons_[static_cast<int>(status_.level)];
    lstrcpynW(nid.szTip, (std::wstring(kProductName) + L": " + status_.headline).c_str(), 128);
    Shell_NotifyIconW(NIM_ADD, &nid);
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
    level_ = status_.level;
}

void Tray::update(bool force) {
    status_ = read_ui_status();
    if (!force && level_ && *level_ == status_.level) return;
    bool announce = level_.has_value();
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof nid;
    nid.hWnd = hwnd_;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.hIcon = icons_[static_cast<int>(status_.level)];
    lstrcpynW(nid.szTip, (std::wstring(kProductName) + L": " + status_.headline).c_str(), 128);
    if (announce) {
        nid.uFlags |= NIF_INFO;
        lstrcpynW(nid.szInfoTitle, status_.headline.c_str(), 64);
        lstrcpynW(nid.szInfo, status_.detail.c_str(), 256);
        nid.dwInfoFlags = status_.level == Level::NotProtected ? NIIF_WARNING : NIIF_INFO;
    }
    Shell_NotifyIconW(NIM_MODIFY, &nid);
    level_ = status_.level;
}

void Tray::open_main_window() {
    if (window_ && window_->hwnd()) {
        ShowWindow(window_->hwnd(), SW_RESTORE);
        SetForegroundWindow(window_->hwnd());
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
    AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status_.headline.c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 1, L"Open IP Safety Belt");
    if (status_.service == ServiceState::Running)
        AppendMenuW(menu, MF_STRING, 2, status_.level == Level::Paused ? L"Resume protection" : L"Pause protection...");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, L"Hide tray icon");
    SetMenuDefaultItem(menu, 1, FALSE);
    POINT pt;
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd_);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd_, nullptr);
    DestroyMenu(menu);
    if (cmd == 1) open_main_window();
    if (cmd == 2) pause_or_resume(status_);
    if (cmd == 3) DestroyWindow(hwnd_);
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
            update(false);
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
    (void)w;
    return DefWindowProcW(hwnd_, m, w, l);
}

}  // namespace

int run_ui(bool tray, bool window, bool editable, int initial_tab) {
    g_initial_tab = initial_tab;
    INITCOMMONCONTROLSEX icc{sizeof icc, ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    if (tray) {
        // One tray icon per user session: hand the request to it.
        HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\IpSafetyBeltTray");
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            if (window)
                if (HWND existing = FindWindowW(kTrayClass, nullptr)) PostMessageW(existing, WM_OPEN_WINDOW, 0, 0);
            if (mutex) CloseHandle(mutex);
            return 0;
        }
        Tray t(window);
        if (!t.create()) return 1;
        MSG msg;
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(GetActiveWindow(), &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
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
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!w.hwnd() || !IsDialogMessageW(w.hwnd(), &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}

}  // namespace ipsb::gui
