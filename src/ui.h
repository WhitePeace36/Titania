/* Shared helpers for the user32/comctl32 controls drawn by Titania (non-client area, scroll bars,
 * menus, list and tree views): calls into the builtin user32/gdi32 exports and common structures. */
#pragma once
#include "titania.h"
#include "nls.h"
#include "user.h"
#include <string>
#include <vector>
#include <wctype.h>

typedef DWORD COLORREF;

namespace tt_ui {

template <class F> inline F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
/* a cached pointer to a builtin export: UI(dll, name, type) declares name_ */
#define UI(dll, n, ...) using n##_t = __VA_ARGS__; static n##_t n##_ = nullptr; if (!n##_) n##_ = tt_ui::api<n##_t>(dll, #n)

#define UI_LOWORD(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define UI_HIWORD(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define UI_MAKELONG(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))

typedef LRESULT (WINAPI *wndproc_t)(HWND, UINT, WPARAM, LPARAM);
struct PAINTSTRUCT_ { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; };
struct SCROLLINFO_ { UINT cbSize, fMask; int nMin, nMax; UINT nPage; int nPos, nTrackPos; };
struct TEXTMETRICW_ { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang,
                      tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
                      BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; };
struct NMHDR_ { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
struct CREATESTRUCTW_ { void *params; HINSTANCE inst; HMENU menu; HWND parent; int cy, cx, y, x; LONG style; const WCHAR *name, *cls; DWORD exstyle; };
inline bool read_createstruct(LPARAM lp, CREATESTRUCTW_ *out)
{
    if (!lp || !tt_mem_readable((const void *)lp, sizeof *out)) return false;
    memcpy(out, (const void *)lp, sizeof *out);
    return true;
}

inline LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return SendMessageW_(h, m, w, l); }
inline BOOL post(HWND h, UINT m, WPARAM w, LPARAM l) { UI("user32", PostMessageW, BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return PostMessageW_(h, m, w, l); }
inline LRESULT defproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    tt_window *win = tt_window_get(h);
    UI("user32", DefWindowProcW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    UI("user32", DefWindowProcA, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    return win && !win->unicode ? DefWindowProcA_(h, m, w, l) : DefWindowProcW_(h, m, w, l);
}
inline void invalidate(HWND h) { UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL)); InvalidateRect_(h, nullptr, TRUE); }
inline void client_rect(HWND h, RECT *r) { UI("user32", GetClientRect, BOOL (WINAPI *)(HWND, RECT *)); *r = {}; GetClientRect_(h, r); }
inline DWORD style_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->style : 0; }
inline HWND parent_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->parent : nullptr; }
inline HWND notify_target(HWND h) { tt_window *w = tt_window_get(h); return !w ? nullptr : w->parent ? w->parent : (w->owner && tt_window_get(w->owner) ? w->owner : nullptr); }
inline UINT id_of(HWND h) { tt_window *w = tt_window_get(h); return w ? (UINT)w->id : 0; }
inline bool enabled(HWND h) { tt_window *w = tt_window_get(h); return w && w->enabled; }
inline bool key_down(int vk) { UI("user32", GetKeyState, SHORT (WINAPI *)(int)); return GetKeyState_(vk) < 0; }
inline HWND set_capture(HWND h) { UI("user32", SetCapture, HWND (WINAPI *)(HWND)); return SetCapture_(h); }
inline HWND get_capture() { UI("user32", GetCapture, HWND (WINAPI *)(void)); return GetCapture_(); }
inline void release_capture() { UI("user32", ReleaseCapture, BOOL (WINAPI *)(void)); ReleaseCapture_(); }
inline HWND set_focus(HWND h) { UI("user32", SetFocus, HWND (WINAPI *)(HWND)); return SetFocus_(h); }
inline HWND get_focus() { UI("user32", GetFocus, HWND (WINAPI *)(void)); return GetFocus_(); }
inline int metric(int i) { UI("user32", GetSystemMetrics, int (WINAPI *)(int)); return GetSystemMetrics_(i); }
inline DWORD syscolor(int i) { UI("user32", GetSysColor, DWORD (WINAPI *)(int)); return GetSysColor_(i); }
inline HANDLE sysbrush(int i) { UI("user32", GetSysColorBrush, HANDLE (WINAPI *)(int)); return GetSysColorBrush_(i); }
inline HANDLE default_font() { UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int)); return GetStockObject_(17 /* DEFAULT_GUI_FONT */); }
inline bool screen_to_client(HWND h, POINT *p) { UI("user32", ScreenToClient, BOOL (WINAPI *)(HWND, POINT *)); return ScreenToClient_(h, p); }
inline bool client_to_screen(HWND h, POINT *p) { UI("user32", ClientToScreen, BOOL (WINAPI *)(HWND, POINT *)); return ClientToScreen_(h, p); }
inline bool window_rect(HWND h, RECT *r) { UI("user32", GetWindowRect, BOOL (WINAPI *)(HWND, RECT *)); return GetWindowRect_(h, r); }
inline bool peek(MSG *m, HWND h, UINT a, UINT b, UINT f) { UI("user32", PeekMessageW, BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT)); return PeekMessageW_(m, h, a, b, f); }
inline LRESULT dispatch(const MSG *m) { UI("user32", DispatchMessageW, LRESULT (WINAPI *)(const MSG *)); return DispatchMessageW_(m); }
inline void translate(const MSG *m) { UI("user32", TranslateMessage, BOOL (WINAPI *)(const MSG *)); TranslateMessage_(m); }
/* wait for input or until ms pass (-1: forever) */
inline void wait_input(DWORD ms) { UI("user32", MsgWaitForMultipleObjects, DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD, DWORD)); MsgWaitForMultipleObjects_(0, nullptr, FALSE, ms, 0x4FF /* QS_ALLINPUT */); }
inline uint64_t now_ms() { return tt_monotonic_100ns() / 10000; }
inline bool pt_in(const RECT &r, POINT p) { return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom; }
inline bool rect_empty(const RECT &r) { return r.right <= r.left || r.bottom <= r.top; }
inline int muldiv(int a, int b, int c) { return c ? (int)(((long long)a * b + (c > 0 ? c / 2 : -c / 2)) / c) : -1; }
inline std::u16string window_text(HWND h) { tt_window *w = tt_window_get(h); return w && w->title ? std::u16string((const char16_t *)w->title) : std::u16string(); }
/* WM_NOTIFY to the parent; the codes are negative */
inline LRESULT notify(HWND h, NMHDR_ *nm, UINT code)
{
    nm->hwndFrom = h; nm->idFrom = id_of(h); nm->code = code;
    HWND p = notify_target(h);
    return p ? send(p, 0x004E /* WM_NOTIFY */, nm->idFrom, (LPARAM)nm) : 0;
}

/* GDI through the builtin exports */
struct gdi {
    HDC dc;
    explicit gdi(HDC d) : dc(d) {}
    void fill(const RECT &r, HANDLE br) { UI("user32", FillRect, int (WINAPI *)(HDC, const RECT *, HANDLE)); FillRect_(dc, &r, br); }
    void fill_color(const RECT &r, DWORD c)
    {
        UI("gdi32", CreateSolidBrush, HANDLE (WINAPI *)(DWORD)); UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        HANDLE b = CreateSolidBrush_(c); fill(r, b); DeleteObject_(b);
    }
    void frame(const RECT &r, HANDLE br) { UI("user32", FrameRect, int (WINAPI *)(HDC, const RECT *, HANDLE)); FrameRect_(dc, &r, br); }
    void edge(RECT r, UINT e, UINT f) { UI("user32", DrawEdge, BOOL (WINAPI *)(HDC, RECT *, UINT, UINT)); DrawEdge_(dc, &r, e, f); }
    void fctl(RECT r, UINT type, UINT st) { UI("user32", DrawFrameControl, BOOL (WINAPI *)(HDC, RECT *, UINT, UINT)); DrawFrameControl_(dc, &r, type, st); }
    int text(const std::u16string &s, RECT r, UINT f) { UI("user32", DrawTextW, int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT)); return DrawTextW_(dc, (LPCWSTR)s.c_str(), (int)s.size(), &r, f); }
    int text_rect(const std::u16string &s, RECT *r, UINT f) { UI("user32", DrawTextW, int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT)); return DrawTextW_(dc, (LPCWSTR)s.c_str(), (int)s.size(), r, f); }
    SIZE extent(const char16_t *s, int n) { UI("gdi32", GetTextExtentPoint32W, BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *)); SIZE sz = {}; if (n > 0) GetTextExtentPoint32W_(dc, (LPCWSTR)s, n, &sz); return sz; }
    int width(const std::u16string &s) { return extent(s.c_str(), (int)s.size()).cx; }
    void out(int x, int y, const std::u16string &s) { UI("gdi32", TextOutW, BOOL (WINAPI *)(HDC, int, int, LPCWSTR, int)); if (!s.empty()) TextOutW_(dc, x, y, (LPCWSTR)s.c_str(), (int)s.size()); }
    void focus(const RECT &r) { UI("user32", DrawFocusRect, BOOL (WINAPI *)(HDC, const RECT *)); DrawFocusRect_(dc, &r); }
    DWORD fg(DWORD c) { UI("gdi32", SetTextColor, DWORD (WINAPI *)(HDC, DWORD)); return SetTextColor_(dc, c); }
    DWORD bg(DWORD c) { UI("gdi32", SetBkColor, DWORD (WINAPI *)(HDC, DWORD)); return SetBkColor_(dc, c); }
    int mode(int m) { UI("gdi32", SetBkMode, int (WINAPI *)(HDC, int)); return SetBkMode_(dc, m); }
    HANDLE select(HANDLE o) { UI("gdi32", SelectObject, HANDLE (WINAPI *)(HDC, HANDLE)); return o ? SelectObject_(dc, o) : nullptr; }
    int line_height() { UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *)); TEXTMETRICW_ tm = {}; GetTextMetricsW_(dc, &tm); return tm.tmHeight > 0 ? tm.tmHeight : 16; }
    void line(int x0, int y0, int x1, int y1, DWORD c) { RECT r = { x0, y0, x1, y1 }; fill_color(r, c); }
    void blit(int x, int y, int w, int h, HDC src, int sx, int sy) { UI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD)); BitBlt_(dc, x, y, w, h, src, sx, sy, 0x00CC0020); }
};
/* a window DC (whole window or client area), released at scope end */
struct window_dc {
    HWND h; HDC dc;
    window_dc(HWND w, bool whole)
        : h(w)
    {
        UI("user32", GetWindowDC, HDC (WINAPI *)(HWND)); UI("user32", GetDC, HDC (WINAPI *)(HWND));
        dc = whole ? GetWindowDC_(w) : GetDC_(w);
    }
    ~window_dc() { UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC)); if (dc) ReleaseDC_(h, dc); }
};
struct painter {
    HWND h; PAINTSTRUCT_ ps; HDC dc;
    explicit painter(HWND w) : h(w) { UI("user32", BeginPaint, HDC (WINAPI *)(HWND, PAINTSTRUCT_ *)); dc = BeginPaint_(h, &ps); }
    ~painter() { UI("user32", EndPaint, BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *)); EndPaint_(h, &ps); }
};

/* ---- common controls ---- */

constexpr COLORREF CLR_NONE_ = 0xFFFFFFFF, CLR_DEFAULT_ = 0xFF000000;
#define LPSTR_TEXTCALLBACK_ ((void *)(LONG_PTR)-1)
constexpr int I_IMAGECALLBACK_ = -1;

/* text from a message parameter in either character set; nullptr when it is LPSTR_TEXTCALLBACK */
inline std::u16string text_in(const void *p, bool ansi)
{
    if (!p || p == LPSTR_TEXTCALLBACK_) return u"";
    if (!ansi) return std::u16string((const char16_t *)p);
    tt::A16 w((const char *)p);   /* the ANSI code page */
    return std::u16string((const char16_t *)w.c_str());
}
/* copy into a caller's buffer of n characters; the characters copied (without the terminator) */
inline int text_out(const std::u16string &s, void *buf, int n, bool ansi)
{
    if (!buf || n <= 0) return 0;
    if (!ansi) {
        int k = (int)s.size() < n - 1 ? (int)s.size() : n - 1;
        memcpy(buf, s.data(), (size_t)k * 2); ((WCHAR *)buf)[k] = 0;
        return k;
    }
    tt::A8 u((const WCHAR *)s.c_str());
    int len = (int)strlen(u.c_str()), k = len < n - 1 ? len : n - 1;
    memcpy(buf, u.c_str(), (size_t)k); ((char *)buf)[k] = 0;
    return k;
}
inline int ci_compare(const std::u16string &a, const std::u16string &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) { wint_t x = tt_downcase16_hot(a[i]), y = tt_downcase16_hot(b[i]); if (x != y) return x < y ? -1 : 1; }
    return a.size() == b.size() ? 0 : a.size() < b.size() ? -1 : 1;
}
inline bool ci_prefix(const std::u16string &s, const std::u16string &p)
{
    if (p.size() > s.size()) return false;
    for (size_t i = 0; i < p.size(); i++) if (tt_downcase16_hot(s[i]) != tt_downcase16_hot(p[i])) return false;
    return true;
}
/* the parent's character set for notifications (WM_NOTIFYFORMAT), asked once at creation */
inline bool parent_unicode(HWND h)
{
    HWND p = notify_target(h);
    if (!p) return true;
    LRESULT r = send(p, 0x0055 /* WM_NOTIFYFORMAT */, (WPARAM)h, 3 /* NF_QUERY */);
    if (r == 1 /* NFR_ANSI */) return false;
    if (r == 2 /* NFR_UNICODE */) return true;
    tt_window *w = tt_window_get(p);
    return !w || w->unicode;
}
inline SIZE il_size(HANDLE il)
{
    UI("comctl32", ImageList_GetIconSize, BOOL (WINAPI *)(HANDLE, int *, int *));
    int cx = 0, cy = 0;
    if (il && ImageList_GetIconSize_) ImageList_GetIconSize_(il, &cx, &cy);
    return { cx, cy };
}
inline void il_draw(HANDLE il, int i, HDC dc, int x, int y, UINT style)
{
    UI("comctl32", ImageList_Draw, BOOL (WINAPI *)(HANDLE, int, HDC, int, int, UINT));
    if (il && i >= 0 && ImageList_Draw_) ImageList_Draw_(il, i, dc, x, y, style);
}
inline int font_height(HWND h, HANDLE font)
{
    window_dc d(h, false);
    if (!d.dc) return 16;
    gdi g(d.dc);
    HANDLE o = g.select(font ? font : default_font());
    int lh = g.line_height();
    g.select(o);
    return lh;
}
inline int string_width(HWND h, HANDLE font, const std::u16string &s)
{
    window_dc d(h, false);
    if (!d.dc || s.empty()) return 0;
    gdi g(d.dc);
    HANDLE o = g.select(font ? font : default_font());
    int w = g.width(s);
    g.select(o);
    return w;
}

/* per-window control state behind the window's extra bytes (cbWndExtra = sizeof(void *)) */
/* ctl_attached: the slot holds the control's pointer; before that its bytes are whatever a superclass procedure stored */
template <class T> inline T *ctl_get(HWND h) { tt_window *w = tt_window_get(h); return w && w->extra && w->ctl_attached ? *(T **)w->extra : nullptr; }
template <class T> inline T *ctl_attach(HWND h) { tt_window *w = tt_window_get(h); if (!w || !w->extra) return nullptr; if (w->ctl_attached && *(T **)w->extra) return *(T **)w->extra; T *t = new T(); *(T **)w->extra = t; w->ctl_attached = true; return t; }
template <class T> inline void ctl_detach(HWND h) { tt_window *w = tt_window_get(h); if (!w || !w->extra || !w->ctl_attached) return; delete *(T **)w->extra; *(T **)w->extra = nullptr; }
inline UINT_PTR set_timer(HWND h, UINT_PTR id, UINT ms) { UI("user32", SetTimer, UINT_PTR (WINAPI *)(HWND, UINT_PTR, UINT, void *)); return SetTimer_(h, id, ms, nullptr); }
inline void kill_timer(HWND h, UINT_PTR id) { UI("user32", KillTimer, BOOL (WINAPI *)(HWND, UINT_PTR)); KillTimer_(h, id); }
inline DWORD exstyle_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->exstyle : 0; }
inline LONG set_long(HWND h, int idx, LONG v) { UI("user32", SetWindowLongW, LONG (WINAPI *)(HWND, int, LONG)); return SetWindowLongW_(h, idx, v); }
inline bool set_window_pos(HWND h, HWND after, int x, int y, int cx, int cy, UINT f) { UI("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT)); return SetWindowPos_(h, after, x, y, cx, cy, f); }
inline void update_window(HWND h) { UI("user32", UpdateWindow, BOOL (WINAPI *)(HWND)); UpdateWindow_(h); }
inline void invalidate_rect(HWND h, const RECT &r, bool erase = true) { UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL)); InvalidateRect_(h, &r, erase); }
inline bool win_alive(HWND h) { tt_window *w = tt_window_get(h); return w && !w->destroyed; }
inline bool is_visible(HWND h) { tt_window *w = tt_window_get(h); return w && w->visible; }
/* WM_COMMAND to the parent */
inline void command(HWND h, UINT code) { HWND p = notify_target(h); if (p) send(p, 0x0111, (WPARAM)(DWORD)UI_MAKELONG(id_of(h), code), (LPARAM)h); }
/* the paint DC of WM_PAINT/WM_PRINTCLIENT: wParam's DC, or BeginPaint */
template <class F> inline void paint_with(HWND h, WPARAM wp, F f) { if (wp) { f((HDC)wp); return; } painter p(h); if (p.dc) f(p.dc); }

/* in-place label editing (list view, tree view): an EDIT child over the label. Enter accepts, Escape
 * cancels, losing the focus accepts; the control gets LABEL_EDIT_END (wParam TRUE: cancelled). */
constexpr UINT LABEL_EDIT_END = 0x7F10;
inline LRESULT WINAPI label_edit_subclass(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    UI("comctl32", DefSubclassProc, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    HWND owner = (HWND)ref;
    switch (m) {
    case 0x0087: return DefSubclassProc_(h, m, wp, lp) | 0x4 /* DLGC_WANTALLKEYS */;
    case 0x0100:   /* WM_KEYDOWN */
        if (wp == 0x0D || wp == 0x1B) { post(owner, LABEL_EDIT_END, wp == 0x1B, (LPARAM)h); return 0; }
        break;
    case 0x0102: if (wp == '\r' || wp == 0x1B) return 0; break;   /* no beep */
    case 0x0008: post(owner, LABEL_EDIT_END, FALSE, (LPARAM)h); break;   /* WM_KILLFOCUS */
    }
    return DefSubclassProc_(h, m, wp, lp);
}
inline HWND label_edit_create(HWND owner, const std::u16string &text, RECT r, HANDLE font, bool ansi)
{
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    UI("user32", CreateWindowExA, HWND (WINAPI *)(DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    UI("comctl32", SetWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR, DWORD_PTR));
    int lh = font_height(owner, font) + 4;
    if (r.bottom - r.top < lh) r.bottom = r.top + lh;
    DWORD st = 0x40000000 /* WS_CHILD */ | 0x00800000 /* WS_BORDER */ | 0x80 /* ES_AUTOHSCROLL */;
    HWND e;
    if (ansi) { tt::A8 a((const WCHAR *)text.c_str()); e = CreateWindowExA_(0, "Edit", a.c_str(), st, r.left, r.top, r.right - r.left, r.bottom - r.top, owner, nullptr, nullptr, nullptr); }
    else e = CreateWindowExW_(0, (const WCHAR *)u"Edit", (const WCHAR *)text.c_str(), st, r.left, r.top, r.right - r.left, r.bottom - r.top, owner, nullptr, nullptr, nullptr);
    if (!e) return nullptr;
    send(e, 0x0030 /* WM_SETFONT */, (WPARAM)(font ? font : default_font()), FALSE);
    SetWindowSubclass_(e, (void *)label_edit_subclass, 1, (DWORD_PTR)owner);
    send(e, 0x00B1 /* EM_SETSEL */, 0, -1);
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    ShowWindow_(e, 5);
    set_focus(e);
    return e;
}
/* the edit's text, and the window gone (without its focus loss ending the edit again) */
inline std::u16string label_edit_finish(HWND e)
{
    UI("comctl32", RemoveWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR));
    UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
    UI("user32", GetWindowTextLengthW, int (WINAPI *)(HWND));
    UI("user32", GetWindowTextW, int (WINAPI *)(HWND, WCHAR *, int));
    int n = GetWindowTextLengthW_(e);
    std::u16string s((size_t)(n > 0 ? n : 0), u'\0');
    if (n > 0) { std::vector<WCHAR> b((size_t)n + 1); GetWindowTextW_(e, b.data(), n + 1); s.assign((const char16_t *)b.data(), (size_t)n); }
    RemoveWindowSubclass_(e, (void *)label_edit_subclass, 1);
    DestroyWindow_(e);
    return s;
}

enum { COLOR_SCROLLBAR = 0, COLOR_ACTIVECAPTION = 2, COLOR_MENU = 4, COLOR_WINDOW = 5, COLOR_WINDOWFRAME = 6, COLOR_MENUTEXT = 7, COLOR_WINDOWTEXT = 8,
       COLOR_CAPTIONTEXT = 9, COLOR_HIGHLIGHT = 13, COLOR_HIGHLIGHTTEXT = 14, COLOR_BTNFACE = 15, COLOR_BTNSHADOW = 16, COLOR_GRAYTEXT = 17,
       COLOR_BTNTEXT = 18, COLOR_BTNHIGHLIGHT = 20, COLOR_3DDKSHADOW = 21, COLOR_MENUHILIGHT = 29, COLOR_MENUBAR = 30 };

}   // namespace tt_ui
