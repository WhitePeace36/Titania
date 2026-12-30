/*
 * Standard controls (user32): BUTTON, STATIC and EDIT, plus the caret API.
 *
 * The classes are registered lazily like LISTBOX (tt_system_class_proc in controls.cpp). Text lives
 * in the window title (WM_SETTEXT reaches DefWindowProc), so Get/SetWindowText and WM_GETTEXT work
 * unchanged for both character sets. Per-window state hangs off the window's extra bytes.
 *
 *   BUTTON  push/default push, check box, 3-state, radio (auto variants), group box, owner-draw:
 *           BM_* messages, mouse and space-bar clicks, BN_CLICKED, auto-radio groups, WM_GETDLGCODE.
 *   STATIC  text (alignment, no-wrap, ellipsis, no-prefix), rectangles/frames, etched lines, icon
 *           and bitmap images (STM_*), owner-draw, SS_NOTIFY clicks.
 *   EDIT    single- and multi-line text: selection, caret, keyboard editing (words, Home/End,
 *           Delete/Backspace), mouse selection, clipboard, undo, limits, password/number/case
 *           styles, EM_* messages and EN_* notifications.
 *   Caret   CreateCaret/DestroyCaret/SetCaretPos/GetCaretPos/Show/HideCaret per thread; EDIT draws
 *           its caret itself.
 */
#include "titania.h"
#include "nls.h"
#include "user.h"
#include "controls_ref.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/k32_alloc.h"
#include "util/unwind_undo.h"
#include <climits>
#include <algorithm>
#include <string>
#include <vector>
#include <wctype.h>

extern "C" void tt_set_real_class(HWND, const char *);
int WINAPI tt_path_word_break(LPWSTR s, int cur, int len, int code);   /* comctl32.cpp: SetPathWordBreakProc */
bool tt_is_combobox(HWND h);                                            /* combobox.cpp */

namespace {

#define LOWORD_(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD_(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG_(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define FN(dll, T, n) using n##_t = T; static n##_t n##_ = nullptr; if (!n##_) n##_ = api<n##_t>(dll, #n)

typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT_;
typedef struct { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; } DRAWITEMSTRUCT_;
typedef struct { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang,
                 tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
                 BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; } TEXTMETRICW_;

LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return tt_send_raw(h, m, w, l); }   /* untranslated: the strings are in the windows' own kind (c->unicode / w->unicode) */
void invalidate(HWND h) { FN("user32", BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect); InvalidateRect_(h, nullptr, TRUE); }
LRESULT def(HWND h, UINT m, WPARAM w, LPARAM l)
{
    tt_window *win = tt_window_get(h);
    FN("user32", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), DefWindowProcW);
    FN("user32", LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), DefWindowProcA);
    return win && !win->unicode ? DefWindowProcA_(h, m, w, l) : DefWindowProcW_(h, m, w, l);
}
DWORD style_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->style : 0; }
DWORD exstyle_of(HWND h) { tt_window *w = tt_window_get(h); return w ? w->exstyle : 0; }
int sys_metric(int i) { FN("user32", int (WINAPI *)(int), GetSystemMetrics); return GetSystemMetrics_ ? GetSystemMetrics_(i) : 0; }
void set_style(HWND h, DWORD s) { FN("user32", LONG_PTR (WINAPI *)(HWND, int, LONG_PTR), SetWindowLongPtrW); SetWindowLongPtrW_(h, -16 /* GWL_STYLE */, (LONG_PTR)s); }
bool enabled(HWND h) { tt_window *w = tt_window_get(h); return w && w->enabled; }
HWND parent_of(HWND h) { tt_window *w = tt_window_get(h); return w ? (w->parent ? w->parent : w->owner) : nullptr; }
UINT id_of(HWND h) { tt_window *w = tt_window_get(h); return w ? (UINT)w->id : 0; }
void notify(HWND h, UINT code) { if (HWND p = parent_of(h)) send(p, 0x0111 /* WM_COMMAND */, (WPARAM)MAKELONG_(id_of(h), code), (LPARAM)h); }
std::u16string title(HWND h) { tt_window *w = tt_window_get(h); return w && w->title ? std::u16string((const char16_t *)w->title) : std::u16string(); }
void client(HWND h, RECT *r) { FN("user32", BOOL (WINAPI *)(HWND, RECT *), GetClientRect); *r = {}; GetClientRect_(h, r); }
bool key_down(int vk) { FN("user32", SHORT (WINAPI *)(int), GetKeyState); return GetKeyState_(vk) < 0; }
void beep() { FN("user32", BOOL (WINAPI *)(UINT), MessageBeep); MessageBeep_(0); }
using tt::ctl_base;
template <class T> using ctl_ref = tt::CtlRef<T>;
template <class T> T *state(HWND h) { return tt::ctl_state<T>(h); }
template <class T> T *attach(HWND h) { return tt::ctl_attach<T>(h); }
template <class T> void detach(HWND h) { tt::ctl_detach<T>(h); }

/* GDI wrappers */
struct gdi {
    HDC dc;
    gdi(HDC d) : dc(d) {}
    void fill(const RECT &r, HANDLE br) { FN("user32", int (WINAPI *)(HDC, const RECT *, HANDLE), FillRect); FillRect_(dc, &r, br); }
    void frame(const RECT &r, HANDLE br) { FN("user32", int (WINAPI *)(HDC, const RECT *, HANDLE), FrameRect); FrameRect_(dc, &r, br); }
    void edge(RECT r, UINT e, UINT f) { FN("user32", BOOL (WINAPI *)(HDC, RECT *, UINT, UINT), DrawEdge); DrawEdge_(dc, &r, e, f); }
    int text(const std::u16string &s, RECT r, UINT f) { FN("user32", int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT), DrawTextW); return DrawTextW_(dc, (LPCWSTR)s.c_str(), (int)s.size(), &r, f); }
    void out(int x, int y, const char16_t *s, int n) { FN("gdi32", BOOL (WINAPI *)(HDC, int, int, LPCWSTR, int), TextOutW); if (n > 0) TextOutW_(dc, x, y, (LPCWSTR)s, n); }
    int width(const char16_t *s, int n) { FN("gdi32", BOOL (WINAPI *)(HDC, LPCWSTR, int, SIZE *), GetTextExtentPoint32W); SIZE sz = {}; if (n > 0) GetTextExtentPoint32W_(dc, (LPCWSTR)s, n, &sz); return sz.cx; }
    void focus(const RECT &r) { FN("user32", BOOL (WINAPI *)(HDC, const RECT *), DrawFocusRect); DrawFocusRect_(dc, &r); }
    void fctl(RECT r, UINT type, UINT st) { FN("user32", BOOL (WINAPI *)(HDC, RECT *, UINT, UINT), DrawFrameControl); DrawFrameControl_(dc, &r, type, st); }
    DWORD fg(DWORD c) { FN("gdi32", DWORD (WINAPI *)(HDC, DWORD), SetTextColor); return SetTextColor_(dc, c); }
    DWORD bg(DWORD c) { FN("gdi32", DWORD (WINAPI *)(HDC, DWORD), SetBkColor); return SetBkColor_(dc, c); }
    int mode(int m) { FN("gdi32", int (WINAPI *)(HDC, int), SetBkMode); return SetBkMode_(dc, m); }
    HANDLE select(HANDLE o) { FN("gdi32", HANDLE (WINAPI *)(HDC, HANDLE), SelectObject); return o ? SelectObject_(dc, o) : nullptr; }
    int line_height() { FN("gdi32", BOOL (WINAPI *)(HDC, TEXTMETRICW_ *), GetTextMetricsW); TEXTMETRICW_ tm = {}; GetTextMetricsW_(dc, &tm); return tm.tmHeight > 0 ? tm.tmHeight : 16; }
};
DWORD syscolor(int i) { FN("user32", DWORD (WINAPI *)(int), GetSysColor); return GetSysColor_(i); }
HANDLE sysbrush(int i) { FN("user32", HANDLE (WINAPI *)(int), GetSysColorBrush); return GetSysColorBrush_(i); }
HANDLE default_font() { FN("gdi32", HANDLE (WINAPI *)(int), GetStockObject); return GetStockObject_(17 /* DEFAULT_GUI_FONT */); }
/* the background brush the parent asks for (WM_CTLCOLOR*), else a system color */
HANDLE ctl_brush(HWND h, HDC dc, UINT msg, int color)
{
    HWND p = parent_of(h);
    HANDLE b = (HANDLE)send(p ? p : h, msg, (WPARAM)dc, (LPARAM)h);
    return b ? b : sysbrush(color);
}

void painter_release_dc_unwind(void *p)
{
    if (!p) return;
    FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
    if (ReleaseDC_) ReleaseDC_(nullptr, (HDC)p);
}
void painter_end_paint_unwind(void *p)
{
    HDC dc = (HDC)p;
    if (!dc) return;
    FN("user32", HWND (WINAPI *)(HDC), WindowFromDC);
    FN("user32", BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *), EndPaint);
    FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
    HWND w = WindowFromDC_ ? WindowFromDC_(dc) : nullptr;
    if (w && EndPaint_) { PAINTSTRUCT_ ps = {}; ps.hdc = dc; EndPaint_(w, &ps); }
    else if (ReleaseDC_) ReleaseDC_(nullptr, dc);
}

/* WM_PAINT's BeginPaint/EndPaint, the caller's DC (WM_PAINT/WM_PRINTCLIENT with one), or (now) a window DC for
 * drawing outside WM_PAINT; unwind-safe across parent WM_CTLCOLOR* / WM_DRAWITEM / NM_CUSTOMDRAW callbacks. */
struct painter {
    HWND h; PAINTSTRUCT_ ps; HDC dc; HDC given; bool now;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) explicit painter(HWND w, bool now_ = false, HDC given_ = nullptr)
        : h(w), dc(given_), given(given_), now(now_), undo(nullptr, now_ ? painter_release_dc_unwind : painter_end_paint_unwind)
    {
        if (given) return;
        if (now) { FN("user32", HDC (WINAPI *)(HWND), GetDC); dc = GetDC_(h); }
        else { FN("user32", HDC (WINAPI *)(HWND, PAINTSTRUCT_ *), BeginPaint); dc = BeginPaint_(h, &ps); }
        if (dc) undo.held(dc);
    }
    __attribute__((always_inline)) ~painter()
    {
        undo.end();
        if (given) return;
        if (now) { FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC); if (dc) ReleaseDC_(h, dc); }
        else { FN("user32", BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *), EndPaint); EndPaint_(h, &ps); }
    }
};
struct dc_save_unwind {
    HDC dc; int saved; bool restore_font; HANDLE old;
    static void run(void *p) {
        auto *s = (dc_save_unwind *)p;
        if (!s) return;
        FN("gdi32", BOOL (WINAPI *)(HDC, int), RestoreDC);
        if (s->saved && RestoreDC_) RestoreDC_(s->dc, s->saved);
        if (s->restore_font && s->old) {
            FN("gdi32", HANDLE (WINAPI *)(HDC, HANDLE), SelectObject);
            if (SelectObject_) SelectObject_(s->dc, s->old);
        }
        delete s;
    }
};
/* Unwind-safe SaveDC + IntersectClipRect guard (restores caller/parent DC clip & font even on SEH unwind). */
struct dc_clip_guard {
    HDC dc; int saved; bool restore_font; HANDLE old;
    dc_save_unwind *uw;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) dc_clip_guard(HDC d, const RECT &r, bool rf = false, HANDLE of = nullptr)
        : dc(d), saved(0), restore_font(rf), old(of), uw(nullptr), undo(nullptr, dc_save_unwind::run)
    {
        FN("gdi32", int (WINAPI *)(HDC), SaveDC);
        FN("gdi32", int (WINAPI *)(HDC, int, int, int, int), IntersectClipRect);
        saved = SaveDC_ ? SaveDC_(dc) : 0;
        if (IntersectClipRect_) IntersectClipRect_(dc, r.left, r.top, r.right, r.bottom);
        if (saved || (restore_font && old)) {
            uw = new (std::nothrow) dc_save_unwind{ dc, saved, restore_font, old };
            if (uw) undo.held(uw);
        }
    }
    __attribute__((always_inline)) ~dc_clip_guard()
    {
        undo.end();
        delete uw;
        FN("gdi32", BOOL (WINAPI *)(HDC, int), RestoreDC);
        if (saved && RestoreDC_) RestoreDC_(dc, saved);
        if (restore_font && old) {
            FN("gdi32", HANDLE (WINAPI *)(HDC, HANDLE), SelectObject);
            if (SelectObject_) SelectObject_(dc, old);
        }
    }
};
/* EVENT_OBJECT_STATECHANGE / UIA_ToggleToggleStatePropertyId / EVENT_OBJECT_INVOKED for the control's client object */
void win_event(HWND h, DWORD ev) { FN("user32", void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent); NotifyWinEvent_(ev, h, -4 /* OBJID_CLIENT */, 0); }
void state_event(HWND h) { win_event(h, 0x800A); }
bool is_visible(HWND h) { FN("user32", BOOL (WINAPI *)(HWND), IsWindowVisible); return IsWindowVisible_ && IsWindowVisible_(h); }

enum { COLOR_WINDOW = 5, COLOR_WINDOWFRAME = 6, COLOR_WINDOWTEXT = 8, COLOR_HIGHLIGHT = 13, COLOR_HIGHLIGHTTEXT = 14, COLOR_BTNFACE = 15,
       COLOR_3DSHADOW = 16, COLOR_GRAYTEXT = 17, COLOR_BTNTEXT = 18, COLOR_3DHILIGHT = 20, COLOR_3DDKSHADOW = 21 };
enum { DT_CENTER = 1, DT_RIGHT = 2, DT_VCENTER = 4, DT_BOTTOM = 8, DT_WORDBREAK = 0x10, DT_SINGLELINE = 0x20, DT_EXPANDTABS = 0x40,
       DT_NOPREFIX = 0x800, DT_CALCRECT = 0x400, DT_EDITCONTROL = 0x2000, DT_PATH_ELLIPSIS = 0x4000, DT_END_ELLIPSIS = 0x8000, DT_WORD_ELLIPSIS = 0x40000 };
enum { WM_SETFOCUS_ = 7, WM_KILLFOCUS_ = 8, WM_ENABLE_ = 0xA, WM_SETTEXT_ = 0xC, WM_GETTEXT_ = 0xD, WM_GETTEXTLENGTH_ = 0xE, WM_PAINT_ = 0xF,
       WM_ERASEBKGND_ = 0x14, WM_NCCREATE_ = 0x81, WM_NCDESTROY_ = 0x82, WM_NCHITTEST_ = 0x84, WM_GETDLGCODE_ = 0x87, WM_KEYDOWN_ = 0x100,
       WM_KEYUP_ = 0x101, WM_CHAR_ = 0x102, WM_SETFONT_ = 0x30, WM_GETFONT_ = 0x31, WM_MOUSEMOVE_ = 0x200, WM_LBUTTONDOWN_ = 0x201,
       WM_LBUTTONUP_ = 0x202, WM_LBUTTONDBLCLK_ = 0x203, WM_CAPTURECHANGED_ = 0x215, WM_CUT_ = 0x300, WM_COPY_ = 0x301, WM_PASTE_ = 0x302,
       WM_CLEAR_ = 0x303, WM_UNDO_ = 0x304, WM_CTLCOLOREDIT_ = 0x133, WM_CTLCOLORBTN_ = 0x135, WM_CTLCOLORSTATIC_ = 0x138, WM_DRAWITEM_ = 0x2B };
enum { DLGC_WANTARROWS = 1, DLGC_WANTTAB = 2, DLGC_WANTALLKEYS = 4, DLGC_HASSETSEL = 8, DLGC_DEFPUSHBUTTON = 0x10, DLGC_UNDEFPUSHBUTTON = 0x20,
       DLGC_RADIOBUTTON = 0x40, DLGC_WANTCHARS = 0x80, DLGC_STATIC = 0x100, DLGC_BUTTON = 0x2000 };
constexpr LRESULT HTTRANSPARENT = -1, HTCLIENT = 1;

void set_capture(HWND h) { FN("user32", HWND (WINAPI *)(HWND), SetCapture); SetCapture_(h); }
void release_capture() { FN("user32", BOOL (WINAPI *)(void), ReleaseCapture); ReleaseCapture_(); }
void set_focus(HWND h) { FN("user32", HWND (WINAPI *)(HWND), SetFocus); SetFocus_(h); }
bool inside(HWND h, LPARAM lp) { RECT c; client(h, &c); int x = (short)LOWORD_(lp), y = (short)HIWORD_(lp); return x >= c.left && x < c.right && y >= c.top && y < c.bottom; }

/* ================================================================== BUTTON */

enum { BS_PUSHBUTTON, BS_DEFPUSHBUTTON, BS_CHECKBOX, BS_AUTOCHECKBOX, BS_RADIOBUTTON, BS_3STATE, BS_AUTO3STATE, BS_GROUPBOX,
       BS_USERBUTTON, BS_AUTORADIOBUTTON, BS_PUSHBOX, BS_OWNERDRAW, BS_SPLITBUTTON, BS_DEFSPLITBUTTON, BS_COMMANDLINK, BS_DEFCOMMANDLINK,
       BS_TYPEMASK = 0xF };
constexpr DWORD BS_LEFTTEXT = 0x20, BS_LEFT = 0x100, BS_RIGHT = 0x200, BS_CENTER = 0x300, BS_TOP = 0x400, BS_BOTTOM = 0x800, BS_VCENTER = 0xC00,
    BS_MULTILINE = 0x2000, BS_NOTIFY = 0x4000, BS_FLAT = 0x8000, WS_TABSTOP_ = 0x10000, WS_GROUP_ = 0x20000;
constexpr UINT BST_CHECKED = 1, BST_INDETERMINATE = 2, BST_PUSHED = 4, BST_FOCUS = 8;

struct BUTTON_IMAGELIST_ { HANDLE himl; RECT margin; UINT uAlign; };
struct BUTTON_SPLITINFO_ { UINT mask; HANDLE himlGlyph; UINT uSplitStyle; SIZE size; };
struct button {
    /* First 3 fields match Windows comctl32 v6 button window-extra descriptor (GetWindowLongPtr(h, 0)). */
    HWND self = nullptr;
    HWND parent = nullptr;
    LONG style = 0;
    uint32_t refs = 1;
    bool dead = false;
    UINT state = 0;
    HANDLE font = nullptr, image = nullptr;
    int image_type = 0;
    bool mouse = false, key = false, hot = false, dont_click = false, has_note = false;
    HANDLE himl = nullptr;
    RECT iml_margin = {}, text_margin = {};
    UINT iml_align = 0;
    UINT split_mask = 0, split_style = 0;
    HANDLE split_glyph = nullptr;
    SIZE split_size = {};
    std::u16string note;
    bool v6 = false;   /* made with comctl32 v6 active: it invalidates for a later WM_PAINT; user32's draws at once */
};
static_assert(offsetof(button, self) == 0 && offsetof(button, parent) == sizeof(HWND) && offsetof(button, style) == 2 * sizeof(HWND),
              "v6 button descriptor ABI");

int btype(HWND h) { return (int)(style_of(h) & BS_TYPEMASK); }
bool is_check(int t) { return t == BS_CHECKBOX || t == BS_AUTOCHECKBOX || t == BS_3STATE || t == BS_AUTO3STATE; }
bool is_radio(int t) { return t == BS_RADIOBUTTON || t == BS_AUTORADIOBUTTON; }

HWND sibling(HWND h, UINT cmd) { FN("user32", HWND (WINAPI *)(HWND, UINT), GetWindow); return GetWindow_(h, cmd); }
/* uncheck the other auto radio buttons of h's group (WS_GROUP to the next WS_GROUP) */
void uncheck_group(HWND h)
{
    HWND first = h;
    for (HWND p = h; p; p = sibling(p, 3 /* GW_HWNDPREV */)) { first = p; if (style_of(p) & WS_GROUP_) break; }
    for (HWND c = first; c; c = sibling(c, 2 /* GW_HWNDNEXT */)) {
        if (c != first && (style_of(c) & WS_GROUP_)) break;
        if (c == h) continue;
        if (send(c, WM_GETDLGCODE_, 0, 0) & DLGC_RADIOBUTTON)
            send(c, 0x00F1 /* BM_SETCHECK */, 0, 0);
    }
}
void button_toggle_check(HWND h, button *b)
{
    switch (btype(h)) {
    case BS_AUTOCHECKBOX: send(h, 0x00F1, (b->state & BST_CHECKED) ? 0 : 1, 0); break;
    case BS_AUTO3STATE: send(h, 0x00F1, (b->state & BST_CHECKED) ? 2 : (b->state & BST_INDETERMINATE) ? 0 : 1, 0); break;
    case BS_AUTORADIOBUTTON:
        send(h, WM_GETDLGCODE_, 0, 0);
        if (b->dead) return;
        send(h, 0x00F1, 1, 0);
        if (b->dead) return;
        uncheck_group(h);
        break;
    }
}
void button_notify_click(HWND h, button *b)
{
    if (b->dead) return;
    if (b->v6) win_event(h, 0x8013 /* EVENT_OBJECT_INVOKED */);
    if (b->dead) return;
    HWND p = parent_of(h);
    if (p || b->v6)
        send(p ? p : h, 0x0111 /* WM_COMMAND */, (WPARAM)MAKELONG_(id_of(h), 0 /* BN_CLICKED */), (LPARAM)h);
}
void button_click(HWND h)
{
    ctl_ref<button> br(state<button>(h));
    button *b = br.get();
    if (!b || b->dead) return;
    button_toggle_check(h, b);
    button_notify_click(h, b);
}
LRESULT button_customdraw(HWND h, button *b, HDC dc, const RECT &r, DWORD stage, bool dis)
{
    HWND par = parent_of(h);
    if (!par) return 0;
    struct NmHdr { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
    struct NmCustomDraw { NmHdr hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
    tt::GuestScratch<NmCustomDraw> cd;
    if (!cd) return 0;
    tt::UnwindUndo cd_u(cd.heap ? (void *)cd.get() : nullptr, tt_heap_free);
    cd->hdr.hwndFrom = h; cd->hdr.idFrom = id_of(h); cd->hdr.code = (UINT)-12 /* NM_CUSTOMDRAW */;
    cd->dwDrawStage = stage; cd->hdc = dc; cd->rc = r;
    if (b->state & BST_PUSHED) cd->uItemState |= 0x1 /* CDIS_SELECTED */;
    if (dis) cd->uItemState |= 0x4 /* CDIS_DISABLED */;
    if (b->state & BST_FOCUS) cd->uItemState |= 0x10 /* CDIS_FOCUS */;
    if (b->hot) cd->uItemState |= 0x40 /* CDIS_HOT */;
    return send(par, 0x004E /* WM_NOTIFY */, cd->hdr.idFrom, (LPARAM)cd.get());
}
void button_paint(HWND h, button *b, bool now = false, HDC given = nullptr, UINT od_action = 1 /* ODA_DRAWENTIRE */)
{
    painter p(h, now, given);
    if (!p.dc) return;
    gdi g(p.dc);
    RECT r; client(h, &r);
    DWORD st = style_of(h);
    int t = btype(h);
    bool dis = !enabled(h);
    HANDLE old = g.select(b->font ? b->font : default_font());
    /* CS_PARENTDC shares the parent's visrgn: clip strictly to client rect after selecting the font so
     * caller DCs (WM_PAINT/WM_PRINTCLIENT) keep the button font while having their clip restored even on SEH unwind. */
    dc_clip_guard dcg(p.dc, r, !given, old);
    std::u16string text = title(h);
    UINT halign = (st & BS_CENTER) == BS_LEFT ? 0 : (st & BS_CENTER) == BS_RIGHT ? DT_RIGHT : DT_CENTER;
    UINT valign = (st & BS_VCENTER) == BS_TOP ? 0 : (st & BS_VCENTER) == BS_BOTTOM ? DT_BOTTOM : DT_VCENTER;
    UINT lines = (st & BS_MULTILINE) ? DT_WORDBREAK : DT_SINGLELINE;
    g.mode(1 /* TRANSPARENT */);
    g.fg(syscolor(dis ? COLOR_GRAYTEXT : COLOR_BTNTEXT));
    bool use_cd = b->v6 && !given && t != BS_OWNERDRAW && t != BS_GROUPBOX && t != BS_USERBUTTON;
    LRESULT cd_erase = 0, cd_paint = 0;
    if (use_cd) {
        cd_erase = button_customdraw(h, b, p.dc, r, 3 /* CDDS_PREERASE */, dis);
        if (b->dead || (cd_erase & 4 /* CDRF_SKIPDEFAULT */)) return;
    }
    auto themed_parent_bg = [&]() -> bool {
        if (!b->v6) return false;
        typedef BOOL (WINAPI *ita_t)(void);
        typedef LONG (WINAPI *dtpb_t)(HWND, HDC, const RECT *);
        static void *s_ita, *s_dtpb;
        auto pIta = (ita_t)tt_cached_builtin(&s_ita, "uxtheme", "IsThemeActive");
        auto pDtpb = (dtpb_t)tt_cached_builtin(&s_dtpb, "uxtheme", "DrawThemeParentBackground");
        if (!pIta || !pIta() || !pDtpb) return false;
        pDtpb(h, p.dc, &r);
        return true;
    };
    if (t == BS_OWNERDRAW) {
        ctl_brush(h, p.dc, WM_CTLCOLORBTN_, COLOR_BTNFACE);
        if (b->dead) return;
        if (HWND par = parent_of(h)) {
            tt::GuestScratch<DRAWITEMSTRUCT_> di;
            if (di) {
                tt::UnwindUndo di_u(di.heap ? (void *)di.get() : nullptr, tt_heap_free);
                *di.get() = { 4 /* ODT_BUTTON */, id_of(h), 0, od_action,
                              (UINT)(((b->state & BST_PUSHED) ? 1 : 0) | ((b->state & BST_FOCUS) ? 0x10 : 0) | (dis ? 4 : 0)), h, p.dc, r, 0 };
                send(par, WM_DRAWITEM_, id_of(h), (LPARAM)di.get());
            }
        }
    } else if (t == BS_USERBUTTON && !b->v6) {
        HANDLE br = ctl_brush(h, p.dc, WM_CTLCOLORBTN_, COLOR_BTNFACE);
        if (b->dead) return;
        g.fill(r, br);
        notify(h, od_action == 2 /* ODA_SELECT */ ? ((b->state & BST_PUSHED) ? 2 /* BN_HILITE */ : 3 /* BN_UNHILITE */) : 1 /* BN_PAINT */);
    } else if (t == BS_GROUPBOX) {
        HANDLE br = ctl_brush(h, p.dc, WM_CTLCOLORSTATIC_, COLOR_BTNFACE);
        if (b->dead) return;
        bool drew_bg = themed_parent_bg();
        if (b->dead) return;
        if (!drew_bg) g.fill(r, br);
        int lh = g.line_height();
        RECT f = r; f.top += lh / 2;
        g.edge(f, 0x2 | 0x4 /* EDGE_ETCHED */, 0xF /* BF_RECT */);
        if (!text.empty()) {
            RECT tr = { r.left + 8, r.top, r.right - 8, r.top + lh };
            RECT calc = tr; g.text(text, calc, DT_SINGLELINE | DT_CALCRECT);
            if (halign == DT_RIGHT) tr.left = tr.right - (calc.right - calc.left);
            else if (halign == DT_CENTER && !(st & BS_LEFT)) tr.left = (r.left + r.right - (calc.right - calc.left)) / 2;
            tr.right = tr.left + (calc.right - calc.left) + 2;
            g.fill(tr, br);
            g.text(text, tr, DT_SINGLELINE);
        }
    } else if (is_check(t) || is_radio(t) || t == BS_PUSHBOX) {
        themed_parent_bg();
        if (b->dead) return;
        HANDLE br = ctl_brush(h, p.dc, WM_CTLCOLORSTATIC_, COLOR_BTNFACE);
        if (b->dead) return;
        g.fill(r, br);
        if (use_cd && (cd_erase & 0x40 /* CDRF_NOTIFYPOSTERASE */)) {
            button_customdraw(h, b, p.dc, r, 4 /* CDDS_POSTERASE */, dis);
            if (b->dead) return;
        }
        if (use_cd) {
            cd_paint = button_customdraw(h, b, p.dc, r, 1 /* CDDS_PREPAINT */, dis);
            if (b->dead) return;
        }
        if (!(cd_paint & 4 /* CDRF_SKIPDEFAULT */)) {
            int box = 13;
            RECT br_r = { r.left, (r.top + r.bottom - box) / 2, r.left + box, (r.top + r.bottom - box) / 2 + box };
            if (st & BS_LEFTTEXT) { br_r.right = r.right; br_r.left = r.right - box; }
            UINT fs = is_radio(t) ? 0x4 /* DFCS_BUTTONRADIO */ : (t == BS_3STATE || t == BS_AUTO3STATE) ? 0x8 /* DFCS_BUTTON3STATE */ : 0;
            if (b->state & (BST_CHECKED | BST_INDETERMINATE)) fs |= 0x400;       /* DFCS_CHECKED */
            if (b->state & BST_PUSHED) fs |= 0x200;                             /* DFCS_PUSHED */
            else if (b->hot) fs |= 0x1000;                                      /* DFCS_HOT */
            if (dis) fs |= 0x100;                                               /* DFCS_INACTIVE */
            if (st & BS_FLAT) fs |= 0x4000;                                     /* DFCS_FLAT */
            g.fctl(br_r, 4 /* DFC_BUTTON */, fs);
            RECT tr = r;
            if (st & BS_LEFTTEXT) tr.right = br_r.left - 4; else tr.left = br_r.right + 4;
            UINT ha = (st & BS_CENTER) == BS_CENTER ? DT_CENTER : (st & BS_CENTER) == BS_RIGHT ? DT_RIGHT : 0;
            g.text(text, tr, ha | valign | lines);
            if (b->state & BST_FOCUS) { RECT fr = tr; g.text(text, fr, ha | lines | DT_CALCRECT); int hgt = fr.bottom - fr.top; fr.top = (tr.top + tr.bottom - hgt) / 2 - 1; fr.bottom = fr.top + hgt + 2; fr.left -= 1; fr.right += 1; g.focus(fr); }
        }
        if (use_cd && (cd_paint & 0x10 /* CDRF_NOTIFYPOSTPAINT */)) button_customdraw(h, b, p.dc, r, 2 /* CDDS_POSTPAINT */, dis);
    } else {                                                                /* push buttons */
        themed_parent_bg();
        if (b->dead) return;
        HANDLE br = ctl_brush(h, p.dc, WM_CTLCOLORBTN_, COLOR_BTNFACE);
        if (b->dead) return;
        g.fill(r, br);
        if (use_cd && (cd_erase & 0x40 /* CDRF_NOTIFYPOSTERASE */)) {
            button_customdraw(h, b, p.dc, r, 4 /* CDDS_POSTERASE */, dis);
            if (b->dead) return;
        }
        if (use_cd) {
            cd_paint = button_customdraw(h, b, p.dc, r, 1 /* CDDS_PREPAINT */, dis);
            if (b->dead) return;
        }
        if (!(cd_paint & 4 /* CDRF_SKIPDEFAULT */)) {
            RECT e = r;
            bool def = t == BS_DEFPUSHBUTTON;
            if (def) { g.frame(e, sysbrush(COLOR_WINDOWFRAME)); e.left++; e.top++; e.right--; e.bottom--; }
            if (b->state & BST_PUSHED) { g.frame(e, sysbrush(COLOR_3DSHADOW)); }
            else g.edge(e, (st & BS_FLAT) ? 0x2 /* BDR_SUNKENOUTER */ : 0x1 | 0x4 /* EDGE_RAISED */, 0xF);
            RECT tr = r; tr.left += 4; tr.right -= 4;
            if (b->state & BST_PUSHED) { tr.left++; tr.top++; tr.right++; tr.bottom++; }
            g.text(text, tr, halign | valign | lines);
            if (b->state & BST_FOCUS) { RECT fr = { r.left + 3, r.top + 3, r.right - 3, r.bottom - 3 }; g.focus(fr); }
        }
        if (use_cd && (cd_paint & 0x10 /* CDRF_NOTIFYPOSTPAINT */)) button_customdraw(h, b, p.dc, r, 2 /* CDDS_POSTPAINT */, dis);
    }
}
/* a state change shows: comctl32 v6's button invalidates (no erase), user32's draws a visible one now (Windows) */
void button_redraw(HWND h, button *b, UINT od_action = 1 /* ODA_DRAWENTIRE */)
{
    FN("user32", BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect);
    if (!is_visible(h)) return;
    if (b->v6) InvalidateRect_(h, nullptr, FALSE);
    else button_paint(h, b, true, nullptr, od_action);
}
LRESULT WINAPI button_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    ctl_ref<button> br(state<button>(h));
    button *b = br.get();
    if (!b && m != WM_NCCREATE_) return def(h, m, wp, lp);
    int t = btype(h);
    switch (m) {
    case WM_NCCREATE_: {
        if (!comctl_v6_active()) tt_set_real_class(h, "Button");
        DWORD orig_style = style_of(h);
        /* Windows XP+ turns BS_USERBUTTON into BS_PUSHBUTTON at window creation. */
        if (t == BS_USERBUTTON) {
            if (tt_window *bw = tt_window_get(h)) bw->style = (bw->style & ~(DWORD)BS_TYPEMASK) | BS_PUSHBUTTON;
        }
        if (button *nb = attach<button>(h)) {
            nb->self = h;
            nb->parent = parent_of(h);
            nb->style = (LONG)orig_style;
            nb->v6 = comctl_v6_active();
            nb->split_glyph = (HANDLE)(uintptr_t)0x36;
            nb->split_style = 2 /* BCSS_STRETCH */;
            nb->split_size = { sys_metric(72 /* SM_CYMENUCHECK */), 0 };
        }
        /* Windows themed (comctl32 v6) Button enables dialog texture on its parent at creation (ETDT_ENABLE) */
        if (comctl_v6_active()) if (tt_window *bw = tt_window_get(h); bw && bw->parent) {
            typedef LONG (WINAPI *etdt_t)(HWND, DWORD);
            if (auto etdt = (etdt_t)tt_builtin_lookup("uxtheme", "EnableThemeDialogTexture")) etdt(bw->parent, 2 /* ETDT_ENABLE */);
        }
        return def(h, m, wp, lp);
    }
    case 0x007D /* WM_STYLECHANGED */: b->style = (LONG)style_of(h); return 0;
    case 0x031A /* WM_THEMECHANGED */: invalidate(h); return 0;
    case WM_NCDESTROY_: detach<button>(h); return def(h, m, wp, lp);
    case WM_GETDLGCODE_:
        if (t == BS_SPLITBUTTON) return DLGC_BUTTON | DLGC_UNDEFPUSHBUTTON | DLGC_WANTARROWS;
        if (t == BS_DEFSPLITBUTTON) return DLGC_BUTTON | DLGC_DEFPUSHBUTTON | DLGC_WANTARROWS;
        if (t == BS_PUSHBUTTON || t == BS_PUSHBOX || t == BS_USERBUTTON || t == BS_COMMANDLINK)
            return DLGC_BUTTON | DLGC_UNDEFPUSHBUTTON;
        if (t == BS_DEFPUSHBUTTON || t == BS_DEFCOMMANDLINK)
            return DLGC_BUTTON | DLGC_DEFPUSHBUTTON;
        if (is_radio(t)) return DLGC_BUTTON | DLGC_RADIOBUTTON;
        if (t == BS_GROUPBOX) return DLGC_STATIC;
        return DLGC_BUTTON;
    case WM_NCHITTEST_: return t == BS_GROUPBOX ? HTTRANSPARENT : HTCLIENT;
    case WM_ERASEBKGND_:
        if (b->v6 && t == BS_OWNERDRAW && wp) {
            RECT r; client(h, &r);
            HANDLE br = ctl_brush(h, (HDC)wp, WM_CTLCOLORBTN_, COLOR_BTNFACE);
            if (!b->dead) gdi((HDC)wp).fill(r, br);
        }
        return 1;
    case WM_PAINT_: button_paint(h, b, false, (HDC)wp); return 0;
    case 0x0318 /* WM_PRINTCLIENT */: if (wp) button_paint(h, b, false, (HDC)wp); return 0;
    case WM_ENABLE_: invalidate(h); return 0;
    case WM_SETTEXT_: {
        bool classic_vis = !b->v6 && is_visible(h);
        auto prep_ctlcolor = [&](UINT cmsg) {
            FN("user32", HDC (WINAPI *)(HWND), GetDC);
            FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
            if (HDC dc = GetDC_ ? GetDC_(h) : nullptr) {
                ctl_brush(h, dc, cmsg, COLOR_BTNFACE);
                if (ReleaseDC_) ReleaseDC_(h, dc);
            }
        };
        if (classic_vis && t == BS_GROUPBOX) prep_ctlcolor(WM_CTLCOLORSTATIC_);
        if (b->dead) return 0;
        LRESULT r = def(h, m, wp, lp);
        if (!b->dead) {
            if (classic_vis) {
                UINT cmsg = (t == BS_GROUPBOX || is_check(t) || is_radio(t) || t == BS_PUSHBOX) ? WM_CTLCOLORSTATIC_ : WM_CTLCOLORBTN_;
                prep_ctlcolor(cmsg);
                if (!b->dead) button_paint(h, b, true, nullptr);
            } else {
                button_redraw(h, b);
            }
        }
        return r;
    }
    case WM_SETFONT_: b->font = (HANDLE)wp; if (lp && is_visible(h)) invalidate(h); return 0;
    case WM_GETFONT_: return (LRESULT)b->font;
    case WM_SETFOCUS_: {
        b->state |= BST_FOCUS;
        if (t == BS_OWNERDRAW && is_visible(h)) button_paint(h, b, true, nullptr, 4 /* ODA_FOCUS */);
        else button_redraw(h, b, 4 /* ODA_FOCUS */);
        if (b->dead) return 0;
        if (style_of(h) & BS_NOTIFY) notify(h, 6 /* BN_SETFOCUS */);
        if (b->dead) return 0;
        if (is_radio(t) && !(b->state & BST_CHECKED) && !b->mouse && !b->dont_click) notify(h, 0 /* BN_CLICKED */);
        return 0;
    }
    case WM_KILLFOCUS_: {
        b->state &= ~BST_FOCUS;
        if (b->mouse || b->key) { b->mouse = b->key = false; b->state &= ~BST_PUSHED; release_capture(); if (b->dead) return 0; }
        button_redraw(h, b, 4 /* ODA_FOCUS */);
        if (b->dead) return 0;
        if (style_of(h) & BS_NOTIFY) notify(h, 7 /* BN_KILLFOCUS */);
        FN("user32", BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect);
        if (!b->dead && !b->v6) InvalidateRect_(h, nullptr, FALSE);   /* user32's paints once more (Windows) */
        return 0;
    }
    case WM_LBUTTONDBLCLK_:
        if ((style_of(h) & BS_NOTIFY) || is_radio(t) || t == BS_OWNERDRAW) { notify(h, 5 /* BN_DOUBLECLICKED */); return 0; }
        [[fallthrough]];
    case WM_LBUTTONDOWN_:
        set_capture(h);
        if (b->dead) return 0;
        b->mouse = true;
        set_focus(h);
        if (b->dead) return 0;
        send(h, 0x00F3 /* BM_SETSTATE */, TRUE, 0);
        return 0;
    case WM_MOUSEMOVE_:
        if (!b->hot && (is_check(t) || is_radio(t))) {   /* hot until WM_MOUSELEAVE */
            FN("user32", BOOL (WINAPI *)(void *), TrackMouseEvent);
            struct { DWORD cb, flags; HWND h; DWORD hover; } tme = { sizeof tme, 2 /* TME_LEAVE */, h, 0 };
            if (TrackMouseEvent_(&tme)) { b->hot = true; invalidate(h); }
        }
        if (b->mouse) { UINT before = b->state; if (inside(h, lp)) b->state |= BST_PUSHED; else b->state &= ~BST_PUSHED; if (before != b->state) invalidate(h); }
        return 0;
    case WM_LBUTTONUP_: {
        if (!b->mouse) return 0;
        bool pushed = (b->state & BST_PUSHED) != 0;
        b->mouse = false;
        if (pushed) send(h, 0x00F3 /* BM_SETSTATE */, FALSE, 0);
        if (b->dead) return 0;
        bool do_click = pushed && inside(h, lp);
        if (do_click) button_toggle_check(h, b);
        if (b->dead) return 0;
        release_capture();
        if (b->dead) return 0;
        if (do_click) button_notify_click(h, b);
        return 0;
    }
    case 0x02A3:   /* WM_MOUSELEAVE */
        if (b->hot) { b->hot = false; invalidate(h); }
        return 0;
    case WM_CAPTURECHANGED_:
        if ((b->mouse || b->key) && (HWND)lp != h) { b->mouse = false; b->key = false; b->state &= ~BST_PUSHED; invalidate(h); }
        return 0;
    case WM_KEYDOWN_:
        if (wp == 0x20 /* VK_SPACE */ && !(lp & 0x40000000) && t != BS_GROUPBOX) {
            set_capture(h);
            if (b->dead) return 0;
            b->key = true; b->state |= BST_PUSHED; invalidate(h);
        } else if (wp == 0x28 /* VK_DOWN */ && b->v6) {
            send(h, 0x1606 /* BCM_SETDROPDOWNSTATE */, TRUE, 0);
            if (b->dead) return 0;
            if (HWND par = parent_of(h)) {
                struct NmHdr { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
                struct NmBcDropDown { NmHdr hdr; RECT rcButton; };
                static_assert(sizeof(NmBcDropDown) == (TT_64 ? 40 : 28), "NMBCDROPDOWN ABI");
                tt::GuestScratch<NmBcDropDown> nm;
                if (nm) {
                    tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
                    nm->hdr.hwndFrom = h; nm->hdr.idFrom = id_of(h); nm->hdr.code = (UINT)-1248 /* BCN_DROPDOWN */;
                    client(h, &nm->rcButton);
                    send(par, 0x004E /* WM_NOTIFY */, nm->hdr.idFrom, (LPARAM)nm.get());
                }
            }
            if (!b->dead) send(h, 0x1606 /* BCM_SETDROPDOWNSTATE */, FALSE, 0);
        }
        return 0;
    case WM_KEYUP_:
        if (wp == 0x20 && b->key) { b->key = false; b->state &= ~BST_PUSHED; release_capture(); if (!b->dead) { invalidate(h); button_click(h); } }
        return 0;
    case 0x00F0: return is_check(t) || is_radio(t) ? (b->state & 3) : 0;                       /* BM_GETCHECK */
    case 0x00F1: {                                                                             /* BM_SETCHECK */
        if (!is_check(t) && !is_radio(t)) return 0;
        /* any other value is the highest state: BST_INDETERMINATE for 3-state buttons, else BST_CHECKED (Win11 26100) */
        UINT v = (UINT)wp, top = (t == BS_3STATE || t == BS_AUTO3STATE) ? 2u : 1u;
        if (v > top) v = top;
        if (is_radio(t)) {
            DWORD s = style_of(h), ns = v ? (s | WS_TABSTOP_) : (s & ~WS_TABSTOP_);
            if (b->v6) set_style(h, ns);
            else if (tt_window *bw = tt_window_get(h)) bw->style = ns;
            if (b->dead) return 0;
            b->style = (LONG)style_of(h);
        }
        if (b->dead) return 0;
        if ((b->state & 3) != v) {
            b->state = (b->state & ~3u) | v;
            button_redraw(h, b);
            if (!b->dead && b->v6) win_event(h, 30086 /* UIA_ToggleToggleStatePropertyId */);
            if (!b->dead) state_event(h);
        }
        return 0;
    }
    case 0x00F2: return b->state & (3 | BST_PUSHED | BST_FOCUS | 0x0400 /* BST_DROPDOWNPUSHED */); /* BM_GETSTATE */
    case 0x00F3: {                                                                             /* BM_SETSTATE */
        if (wp) b->state |= BST_PUSHED; else b->state &= ~BST_PUSHED;
        bool vis = is_visible(h);
        if (t == BS_USERBUTTON && b->v6) { notify(h, wp ? 2 /* BN_HILITE */ : 3 /* BN_UNHILITE */); if (b->dead) return 0; }
        button_redraw(h, b, 2 /* ODA_SELECT */);   /* (Windows: also when it did not change) */
        if (b->dead) return 0;
        if (t == BS_USERBUTTON && !b->v6 && !vis) { notify(h, wp ? 2 /* BN_HILITE */ : 3 /* BN_UNHILITE */); if (b->dead) return 0; }
        state_event(h);
        return 0;
    }
    case 0x00F4: {                                                                             /* BM_SETSTYLE */
        DWORD req_t = (DWORD)wp & BS_TYPEMASK;
        DWORD new_t = (b->v6 && t >= BS_SPLITBUTTON && req_t <= BS_DEFPUSHBUTTON) ? (((DWORD)t & ~(DWORD)BS_DEFPUSHBUTTON) | req_t) : req_t;
        DWORD ns = (style_of(h) & ~(DWORD)BS_TYPEMASK) | new_t;
        if (b->v6) set_style(h, ns);   /* comctl32 v6: SetWindowLong (WM_STYLECHANGING/ED); user32 changes it quietly */
        else if (tt_window *w = tt_window_get(h)) w->style = ns;
        if (b->dead) return 0;
        b->style = (LONG)style_of(h);
        state_event(h);
        if (lp) invalidate(h);
        return 0;
    }
    case 0x00F5:                                                                               /* BM_CLICK */
        if (!enabled(h)) return 0;
        send(h, WM_LBUTTONDOWN_, 0, 0);
        if (!b->dead) send(h, WM_LBUTTONUP_, 0, 0);
        return 0;
    case 0x00F6: {                                                                             /* BM_GETIMAGE */
        DWORD st = style_of(h);
        if (wp == 0 /* IMAGE_BITMAP */) return ((b->v6 || (st & 0x80u /* BS_BITMAP */)) && b->image_type == 0) ? (LRESULT)b->image : 0;
        if (wp == 1 /* IMAGE_ICON */) return ((b->v6 || (st & 0x40u /* BS_ICON */)) && b->image_type == 1) ? (LRESULT)b->image : 0;
        return 0;
    }
    case 0x00F7: {                                                                             /* BM_SETIMAGE */
        DWORD st = style_of(h);
        if (wp == 0 /* IMAGE_BITMAP */ && !b->v6 && !(st & 0x80u /* BS_BITMAP */)) return 0;
        if (wp == 1 /* IMAGE_ICON */ && !b->v6 && !(st & 0x40u /* BS_ICON */)) return 0;
        if (wp != 0 && wp != 1) return 0;
        HANDLE o = (b->image_type == (int)wp) ? b->image : nullptr;
        b->image = (HANDLE)lp; b->image_type = (int)wp;
        invalidate(h);
        return (LRESULT)o;
    }
    case 0x00F8: b->dont_click = wp != 0; return 0;                                            /* BM_SETDONTCLICK */
    case 0x1601: {                                                                             /* BCM_GETIDEALSIZE */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(SIZE))) return FALSE;
        SIZE req = {};
        memcpy(&req, (const void *)lp, sizeof(SIZE));
        DWORD st = style_of(h);
        bool cmd_link = (t == BS_COMMANDLINK || t == BS_DEFCOMMANDLINK);
        bool push_like = (t == BS_PUSHBUTTON || t == BS_DEFPUSHBUTTON || t == BS_SPLITBUTTON ||
                          t == BS_DEFSPLITBUTTON || cmd_link);
        RECT rc = {}; client(h, &rc);
        if (t == BS_3STATE || t == BS_AUTO3STATE || t == BS_GROUPBOX || t == BS_PUSHBOX || t == BS_OWNERDRAW) {
            SIZE out = { rc.right - rc.left, rc.bottom - rc.top };
            memcpy((void *)lp, &out, sizeof(SIZE));
            return TRUE;
        }
        std::u16string txt = title(h);
        if (!cmd_link && txt.empty() && !b->himl && !b->image) {
            SIZE out = { rc.right - rc.left, rc.bottom - rc.top };
            memcpy((void *)lp, &out, sizeof(SIZE));
            return TRUE;
        }
        FN("user32", HDC (WINAPI *)(HWND), GetDC);
        FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
        FN("user32", int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT), DrawTextW);
        int64_t img_w = 0, img_h = 0;
        if (b->himl) {
            FN("comctl32", BOOL (WINAPI *)(HANDLE, int *, int *), ImageList_GetIconSize);
            int iw = 0, ih = 0;
            if (ImageList_GetIconSize_ && ImageList_GetIconSize_(b->himl, &iw, &ih)) {
                img_w = (int64_t)iw + b->iml_margin.left + b->iml_margin.right;
                img_h = (int64_t)ih + b->iml_margin.top + b->iml_margin.bottom;
            }
        } else if (b->image && (push_like || (st & (0x80u /* BS_BITMAP */ | 0x40u /* BS_ICON */)))) {
            FN("gdi32", int (WINAPI *)(HANDLE, int, void *), GetObjectW);
            struct { LONG type, w, h, stride; WORD planes, bpp; void *bits; } bm = {};
            if (b->image_type == 0 /* IMAGE_BITMAP */) {
                if (GetObjectW_ && GetObjectW_(b->image, sizeof bm, &bm)) { img_w = bm.w; img_h = bm.h < 0 ? -(int64_t)bm.h : (int64_t)bm.h; }
            } else if (b->image_type == 1 /* IMAGE_ICON */) {
                FN("user32", BOOL (WINAPI *)(HANDLE, void *), GetIconInfo);
                FN("gdi32", BOOL (WINAPI *)(HANDLE), DeleteObject);
                struct { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; } ii = {};
                if (GetIconInfo_ && GetIconInfo_(b->image, &ii)) {
                    HANDLE hb = ii.hbmColor ? ii.hbmColor : ii.hbmMask;
                    if (hb && GetObjectW_ && GetObjectW_(hb, sizeof bm, &bm)) {
                        img_w = bm.w;
                        int64_t bh = bm.h < 0 ? -(int64_t)bm.h : (int64_t)bm.h;
                        img_h = ii.hbmColor ? bh : (bh / 2);
                    }
                    if (DeleteObject_) { if (ii.hbmColor) DeleteObject_(ii.hbmColor); if (ii.hbmMask) DeleteObject_(ii.hbmMask); }
                }
            }
        }
        HDC dc = GetDC_ ? GetDC_(h) : nullptr;
        LONG text_w = 0, text_h = 0, tm_h = 16;
        auto clamp_pos = [](int64_t v) -> LONG { return v < 0 ? 0 : (v > 0x7FFFFFFF ? 0x7FFFFFFF : (LONG)v); };
        if (cmd_link) {
            int64_t glyph_w = img_w > 0 ? img_w : 20;
            int64_t pad_x = glyph_w + 16 + (int64_t)b->text_margin.left + b->text_margin.right;
            int64_t note_w = 0, note_h = 0;
            if (dc) {
                gdi g(dc);
                HANDLE old = g.select(b->font ? b->font : default_font());
                tm_h = g.line_height();
                int64_t avail = req.cx > pad_x ? req.cx - pad_x : 0;
                if (!txt.empty() && DrawTextW_) {
                    RECT tr = { 0, 0, avail > 0 ? (LONG)avail : 0, 0 };
                    DrawTextW_(dc, (LPCWSTR)txt.c_str(), (int)txt.size(), &tr, DT_CALCRECT | (avail > 0 ? DT_WORDBREAK : DT_SINGLELINE));
                    text_w = tr.right - tr.left; text_h = tr.bottom - tr.top;
                }
                if (text_h < tm_h) text_h = tm_h;
                if (!b->note.empty() && DrawTextW_) {
                    RECT nr = { 0, 0, avail > 0 ? (LONG)avail : 0, 0 };
                    DrawTextW_(dc, (LPCWSTR)b->note.c_str(), (int)b->note.size(), &nr, DT_CALCRECT | (avail > 0 ? DT_WORDBREAK : DT_SINGLELINE));
                    note_w = nr.right - nr.left; note_h = nr.bottom - nr.top;
                }
                g.select(old);
                ReleaseDC_(h, dc);
            } else { text_h = tm_h; }
            int64_t cy = std::max<int64_t>((int64_t)text_h + note_h, img_h) + 12 + b->text_margin.top + b->text_margin.bottom;
            int64_t cx = 0;
            if (req.cx > 0) {
                if (req.cx <= pad_x) cx = req.cx;
                else cx = std::min<int64_t>(req.cx, std::max<int64_t>(text_w, note_w) + pad_x);
            }
            SIZE out = { clamp_pos(cx), clamp_pos(cy) };
            memcpy((void *)lp, &out, sizeof(SIZE));
            return TRUE;
        }
        if (dc) {
            gdi g(dc);
            HANDLE old = g.select(b->font ? b->font : default_font());
            tm_h = g.line_height();
            if (!txt.empty() && DrawTextW_) {
                RECT tr = { 0, 0, req.cx > 0 ? req.cx : 0, 0 };
                UINT flags = DT_CALCRECT;
                if (req.cx > 0) flags |= DT_WORDBREAK;
                else if (!(st & BS_MULTILINE)) flags |= DT_SINGLELINE;
                DrawTextW_(dc, (LPCWSTR)txt.c_str(), (int)txt.size(), &tr, flags);
                text_w = tr.right - tr.left;
                text_h = tr.bottom - tr.top;
            }
            if (text_h < tm_h) text_h = tm_h;
            g.select(old);
            ReleaseDC_(h, dc);
        }
        int64_t cx = text_w, cy = text_h;
        if (b->himl) {
            if (b->iml_align == 2 || b->iml_align == 3) { cx = std::max<int64_t>(text_w, img_w); cy = (int64_t)text_h + img_h; }
            else if (b->iml_align == 4) { cx = std::max<int64_t>(text_w, img_w); cy = std::max<int64_t>(text_h, img_h); }
            else { cx = (int64_t)text_w + img_w; cy = std::max<int64_t>(text_h, img_h); }
        } else if (img_w > 0 || img_h > 0) {
            bool stacked = ((st & BS_CENTER) == 0 || (st & BS_CENTER) == BS_CENTER) && ((st & BS_VCENTER) != 0) && ((st & BS_VCENTER) != BS_VCENTER);
            if (stacked) { cx = std::max<int64_t>(text_w, img_w); cy = (int64_t)text_h + img_h; }
            else { cx = (int64_t)text_w + img_w; cy = std::max<int64_t>(text_h, img_h); }
        }
        if (t == BS_SPLITBUTTON || t == BS_DEFSPLITBUTTON) {
            int64_t sw = ((b->split_mask & 8u) && b->split_size.cx > 0) ? std::min<LONG>(b->split_size.cx, 32768) : 16;
            cx += sw * 2 + sys_metric(45 /* SM_CXEDGE */);
        }
        if (push_like) { cx += 8; cy += 6; }
        else if (is_check(t) || is_radio(t)) { cx += 16; }
        cx += (int64_t)b->text_margin.left + b->text_margin.right;
        cy += (int64_t)b->text_margin.top + b->text_margin.bottom;
        SIZE out = { clamp_pos(cx), clamp_pos(cy) };
        memcpy((void *)lp, &out, sizeof(SIZE));
        return TRUE;
    }
    case 0x1602: {                                                                             /* BCM_SETIMAGELIST */
        if (!lp || !tt_mem_readable((const void *)lp, sizeof(BUTTON_IMAGELIST_))) return FALSE;
        BUTTON_IMAGELIST_ il = {};
        memcpy(&il, (const void *)lp, sizeof il);
        b->himl = il.himl; b->iml_margin = il.margin; b->iml_align = il.uAlign;
        invalidate(h);
        return TRUE;
    }
    case 0x1603: {                                                                             /* BCM_GETIMAGELIST */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(BUTTON_IMAGELIST_))) return FALSE;
        BUTTON_IMAGELIST_ il = { b->himl, b->iml_margin, b->iml_align };
        memcpy((void *)lp, &il, sizeof il);
        return TRUE;
    }
    case 0x1604: {                                                                             /* BCM_SETTEXTMARGIN */
        if (!lp || !tt_mem_readable((const void *)lp, sizeof(RECT))) return FALSE;
        memcpy(&b->text_margin, (const void *)lp, sizeof(RECT));
        invalidate(h);
        return TRUE;
    }
    case 0x1605: {                                                                             /* BCM_GETTEXTMARGIN */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE;
        memcpy((void *)lp, &b->text_margin, sizeof(RECT));
        return TRUE;
    }
    case 0x1606: {                                                                             /* BCM_SETDROPDOWNSTATE */
        if (wp) b->state |= 0x0400 /* BST_DROPDOWNPUSHED */;
        else b->state &= ~0x0400u;
        button_redraw(h, b);
        if (b->dead) return TRUE;
        /* Win11 comctl32 v6 emits two EVENT_OBJECT_STATECHANGE notifications on dropdown state change (comctl32:button). */
        state_event(h);
        if (!b->dead) state_event(h);
        return TRUE;
    }
    case 0x1609: {                                                                             /* BCM_SETNOTE */
        if (t != BS_COMMANDLINK && t != BS_DEFCOMMANDLINK) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
        if (!lp) b->note.clear();
        else {
            size_t len = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)lp, (size_t)INT_MAX, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            b->note.assign((const char16_t *)lp, len);
        }
        b->has_note = true;
        tt_set_last_error(0 /* NO_ERROR */);
        invalidate(h);
        return TRUE;
    }
    case 0x160A: {                                                                             /* BCM_GETNOTE */
        if (t != BS_COMMANDLINK && t != BS_DEFCOMMANDLINK) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
        if (!b->has_note || !wp || !lp || !tt_mem_writable((void *)wp, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD cap = 0; memcpy(&cap, (const void *)wp, sizeof cap);
        DWORD need = (DWORD)b->note.size() + 1;
        if (cap == 0) { memcpy((void *)wp, &need, sizeof need); tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return FALSE; }
        size_t probe_chars = std::min<size_t>(cap, need);
        if (!tt_mem_writable((void *)lp, probe_chars * sizeof(WCHAR))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (cap < need) {
            if (cap > 1) memcpy((void *)lp, b->note.data(), (size_t)(cap - 1) * sizeof(WCHAR));
            ((WCHAR *)lp)[cap - 1] = 0;
            memcpy((void *)wp, &need, sizeof need);
            tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */);
            return FALSE;
        }
        if (!b->note.empty()) memcpy((void *)lp, b->note.data(), b->note.size() * sizeof(WCHAR));
        ((WCHAR *)lp)[b->note.size()] = 0;
        tt_set_last_error(0 /* NO_ERROR */);
        return TRUE;
    }
    case 0x160B: {                                                                             /* BCM_GETNOTELENGTH */
        if (t != BS_COMMANDLINK && t != BS_DEFCOMMANDLINK) return 0;
        return b->has_note ? (LRESULT)b->note.size() : 0;
    }
    case 0x1607: {                                                                             /* BCM_SETSPLITINFO */
        if (!lp) return TRUE;
        if (!tt_mem_readable((const void *)lp, sizeof(BUTTON_SPLITINFO_))) return FALSE;
        BUTTON_SPLITINFO_ si = {};
        memcpy(&si, (const void *)lp, sizeof si);
        if (si.mask & 4u /* BCSIF_STYLE */) b->split_style = si.uSplitStyle;
        if (si.mask & 1u /* BCSIF_GLYPH */) {
            b->split_glyph = si.himlGlyph;
            if (!(si.mask & 4u)) b->split_style &= ~8u /* BCSS_IMAGE */;
        } else if (si.mask & 2u /* BCSIF_IMAGE */) {
            b->split_glyph = si.himlGlyph;
            if (!(si.mask & 4u)) b->split_style |= 8u /* BCSS_IMAGE */;
        }
        int border_w = sys_metric(45 /* SM_CXEDGE */) * 2;
        int def_cx = sys_metric(72 /* SM_CYMENUCHECK */);
        if (b->split_style & 8u /* BCSS_IMAGE */) {
            FN("comctl32", BOOL (WINAPI *)(HANDLE, int *, int *), ImageList_GetIconSize);
            int iw = 0, ih = 0;
            def_cx = (b->split_glyph && ImageList_GetIconSize_ && ImageList_GetIconSize_(b->split_glyph, &iw, &ih)) ? (iw + border_w) : border_w;
        }
        if (si.mask & 8u /* BCSIF_SIZE */) {
            b->split_size.cx = si.size.cx > 0 ? si.size.cx : def_cx;
            b->split_size.cy = si.size.cy;
        } else if (si.mask & 7u) {
            b->split_size = { def_cx, 0 };
        }
        b->split_mask |= si.mask;
        invalidate(h);
        return TRUE;
    }
    case 0x1608: {                                                                             /* BCM_GETSPLITINFO */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(BUTTON_SPLITINFO_))) return FALSE;
        BUTTON_SPLITINFO_ si = {};
        memcpy(&si, (const void *)lp, sizeof si);
        if (si.mask & 3u) si.himlGlyph = b->split_glyph;
        if (si.mask & 4u) si.uSplitStyle = b->split_style;
        if (si.mask & 8u) si.size = b->split_size;
        memcpy((void *)lp, &si, sizeof si);
        return TRUE;
    }
    }
    return def(h, m, wp, lp);
}

/* ================================================================== STATIC */

enum { SS_LEFT, SS_CENTER, SS_RIGHT, SS_ICON, SS_BLACKRECT, SS_GRAYRECT, SS_WHITERECT, SS_BLACKFRAME, SS_GRAYFRAME, SS_WHITEFRAME,
       SS_USERITEM, SS_SIMPLE, SS_LEFTNOWORDWRAP, SS_OWNERDRAW, SS_BITMAP, SS_ENHMETAFILE, SS_ETCHEDHORZ, SS_ETCHEDVERT, SS_ETCHEDFRAME,
       SS_TYPEMASK = 0x1F };
constexpr DWORD SS_NOPREFIX = 0x80, SS_NOTIFY = 0x100, SS_CENTERIMAGE = 0x200, SS_SUNKEN = 0x1000, SS_EDITCONTROL = 0x2000, SS_ELLIPSISMASK = 0xC000;

struct stat_ : ctl_base { HANDLE font = nullptr, icon = nullptr, bitmap = nullptr, emf = nullptr; bool bitmap_owned = false, v6 = false; };

/* comctl32 v6 Static SS_BITMAP: if a 32bpp bitmap has any non-zero alpha byte, create a
 * premultiplied 32bpp DIB section (bmBits != NULL, rounded (c * a + 127) / 255). Otherwise
 * (including user32 / comctl32 v5) keep the original HBITMAP directly. */
HANDLE static_prepare_bitmap(HANDLE bmp, bool *out_created)
{
    *out_created = false;
    if (!bmp || !comctl_v6_active()) return bmp;
    FN("gdi32", int (WINAPI *)(HANDLE, int, void *), GetObjectW);
    FN("gdi32", HDC (WINAPI *)(HDC), CreateCompatibleDC);
    FN("gdi32", BOOL (WINAPI *)(HDC), DeleteDC);
    FN("gdi32", int (WINAPI *)(HDC, HANDLE, UINT, UINT, void *, void *, UINT), GetDIBits);
    FN("gdi32", HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD), CreateDIBSection);
    struct { LONG type, w, h, stride; WORD planes, bpp; void *bits; } bm = {};
    if (!GetObjectW_ || !CreateCompatibleDC_ || !DeleteDC_ || !GetDIBits_ || !CreateDIBSection_) return bmp;
    if (!GetObjectW_(bmp, sizeof bm, &bm) || bm.bpp != 32 || bm.w <= 0 || bm.h <= 0) return bmp;
    size_t npix = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)bm.w, (size_t)bm.h, &npix) || !tt::checked_mul(npix, (size_t)4, &nbytes) || nbytes > UINT32_MAX)
        return bmp;
    struct { DWORD size; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD clr, imp; } bih = {};
    bih.size = sizeof bih; bih.w = bm.w; bih.h = bm.h; bih.planes = 1; bih.bpp = 32; bih.comp = 0; bih.img = (DWORD)nbytes;
    BYTE *px = (BYTE *)malloc(nbytes);
    if (!px) return bmp;
    HDC dc = CreateCompatibleDC_(nullptr);
    if (!dc) { free(px); return bmp; }
    int got = GetDIBits_(dc, bmp, 0, (UINT)bm.h, px, &bih, 0 /* DIB_RGB_COLORS */);
    if (got <= 0) { DeleteDC_(dc); free(px); return bmp; }
    bool has_alpha = false;
    for (size_t i = 3; i < nbytes; i += 4) if (px[i] != 0) { has_alpha = true; break; }
    if (!has_alpha) { DeleteDC_(dc); free(px); return bmp; }
    void *dib_bits = nullptr;
    HANDLE dib = CreateDIBSection_(dc, &bih, 0 /* DIB_RGB_COLORS */, &dib_bits, nullptr, 0);
    DeleteDC_(dc);
    if (!dib || !dib_bits) {
        if (dib) {
            FN("gdi32", BOOL (WINAPI *)(HANDLE), DeleteObject);
            if (DeleteObject_) DeleteObject_(dib);
        }
        free(px);
        return bmp;
    }
    BYTE *dst = (BYTE *)dib_bits;
    for (size_t i = 0; i < nbytes; i += 4) {
        UINT a = px[i + 3];
        dst[i + 0] = (BYTE)((px[i + 0] * a + 127u) / 255u);
        dst[i + 1] = (BYTE)((px[i + 1] * a + 127u) / 255u);
        dst[i + 2] = (BYTE)((px[i + 2] * a + 127u) / 255u);
        dst[i + 3] = (BYTE)a;
    }
    free(px);
    *out_created = true;
    return dib;
}

void static_load_image(HWND h, stat_ *s, HINSTANCE inst, const WCHAR *name)
{
    int t = (int)(style_of(h) & SS_TYPEMASK);
    if (!name || (t != SS_ICON && t != SS_BITMAP)) return;
    const WCHAR *res = name[0] == 0xFFFF ? (const WCHAR *)(ULONG_PTR)name[1] : name;     /* dialog templates give {0xFFFF, id} */
    if (!res || (!((ULONG_PTR)res >> 16) && !(ULONG_PTR)res) || (((ULONG_PTR)res >> 16) && !res[0])) return;
    FN("user32", HANDLE (WINAPI *)(HINSTANCE, LPCWSTR, UINT, int, int, UINT), LoadImageW);
    if (t == SS_ICON) s->icon = LoadImageW_(inst, res, 1 /* IMAGE_ICON */, 0, 0, 0x40 /* LR_DEFAULTSIZE */ | 0x8000 /* LR_SHARED */);
    else {
        HANDLE loaded = LoadImageW_(inst, res, 0 /* IMAGE_BITMAP */, 0, 0, 0);
        bool created = false;
        HANDLE prep = static_prepare_bitmap(loaded, &created);
        if (created && loaded && prep != loaded) {
            FN("gdi32", BOOL (WINAPI *)(HANDLE), DeleteObject);
            if (DeleteObject_) DeleteObject_(loaded);
        }
        s->bitmap = prep;
        s->bitmap_owned = prep != nullptr;
    }
}
void static_paint(HWND h, stat_ *s)
{
    painter p(h);
    if (!p.dc) return;
    gdi g(p.dc);
    RECT r; client(h, &r);
    FN("gdi32", int (WINAPI *)(HDC, int, int, int, int), IntersectClipRect);
    if (IntersectClipRect_) IntersectClipRect_(p.dc, r.left, r.top, r.right, r.bottom);
    DWORD st = style_of(h);
    int t = (int)(st & SS_TYPEMASK);
    bool dis = !enabled(h);
    HANDLE bg = ctl_brush(h, p.dc, WM_CTLCOLORSTATIC_, COLOR_BTNFACE);
    if (s->dead) return;
    switch (t) {
    case SS_BLACKRECT: g.fill(r, sysbrush(COLOR_3DDKSHADOW)); break;
    case SS_GRAYRECT: g.fill(r, sysbrush(COLOR_3DSHADOW)); break;
    case SS_WHITERECT: g.fill(r, sysbrush(COLOR_3DHILIGHT)); break;
    case SS_BLACKFRAME: g.frame(r, sysbrush(COLOR_3DDKSHADOW)); break;
    case SS_GRAYFRAME: g.frame(r, sysbrush(COLOR_3DSHADOW)); break;
    case SS_WHITEFRAME: g.frame(r, sysbrush(COLOR_3DHILIGHT)); break;
    case SS_ETCHEDHORZ: g.edge(r, 0x2 | 0x4, 0x2 /* BF_TOP */); break;
    case SS_ETCHEDVERT: g.edge(r, 0x2 | 0x4, 0x1 /* BF_LEFT */); break;
    case SS_ETCHEDFRAME: g.edge(r, 0x2 | 0x4, 0xF); break;
    case SS_OWNERDRAW: {
        if (HWND par = parent_of(h)) {
            tt::GuestScratch<DRAWITEMSTRUCT_> di;
            if (di) {
                tt::UnwindUndo di_u(di.heap ? (void *)di.get() : nullptr, tt_heap_free);
                *di.get() = { 5 /* ODT_STATIC */, id_of(h), 0, 1, (UINT)(dis ? 4 : 0), h, p.dc, r, 0 };
                send(par, WM_DRAWITEM_, id_of(h), (LPARAM)di.get());
            }
        }
        break;
    }
    case SS_ICON:
        g.fill(r, bg);
        if (s->icon) {
            FN("user32", BOOL (WINAPI *)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT), DrawIconEx);
            int sz = 32, x = r.left, y = r.top;
            if (st & SS_CENTERIMAGE) { x = (r.left + r.right - sz) / 2; y = (r.top + r.bottom - sz) / 2; }
            DrawIconEx_(p.dc, x, y, s->icon, 0, 0, 0, nullptr, 3 /* DI_NORMAL */);
        }
        break;
    case SS_BITMAP:
        if (s->bitmap || s->v6) g.fill(r, bg);
        if (s->bitmap) {
            FN("gdi32", HDC (WINAPI *)(HDC), CreateCompatibleDC);
            FN("gdi32", BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD), BitBlt);
            FN("gdi32", BOOL (WINAPI *)(HDC), DeleteDC);
            FN("gdi32", int (WINAPI *)(HANDLE, int, void *), GetObjectW);
            struct { LONG type, w, h, stride; WORD planes, bpp; void *bits; } bm = {};
            if (GetObjectW_(s->bitmap, sizeof bm, &bm)) {
                HDC mem = CreateCompatibleDC_(p.dc);
                gdi m(mem);
                HANDLE o = m.select(s->bitmap);
                int x = r.left, y = r.top;
                if (st & SS_CENTERIMAGE) { x = (r.left + r.right - bm.w) / 2; y = (r.top + r.bottom - bm.h) / 2; }
                BitBlt_(p.dc, x, y, bm.w, bm.h, mem, 0, 0, 0x00CC0020 /* SRCCOPY */);
                m.select(o);
                DeleteDC_(mem);
            }
        }
        break;
    case SS_ENHMETAFILE: case SS_USERITEM: g.fill(r, bg); break;
    default: {                                                               /* text */
        g.fill(r, bg);
        HANDLE old = g.select(s->font ? s->font : default_font());
        g.mode(1);
        g.fg(syscolor(dis ? COLOR_GRAYTEXT : COLOR_WINDOWTEXT));
        UINT f = t == SS_CENTER ? DT_CENTER | DT_WORDBREAK : t == SS_RIGHT ? DT_RIGHT | DT_WORDBREAK : t == SS_SIMPLE ? DT_SINGLELINE
               : t == SS_LEFTNOWORDWRAP ? DT_EXPANDTABS : DT_WORDBREAK | DT_EXPANDTABS;
        if (st & SS_NOPREFIX) f |= DT_NOPREFIX;
        if ((st & SS_EDITCONTROL) && t != SS_SIMPLE) f |= DT_EDITCONTROL;
        if ((st & SS_CENTERIMAGE) && t != SS_SIMPLE) f = (f & ~(UINT)DT_WORDBREAK) | DT_SINGLELINE | DT_VCENTER;
        switch (st & SS_ELLIPSISMASK) {
        case 0x4000: f = (f & ~(UINT)DT_WORDBREAK) | DT_END_ELLIPSIS | DT_SINGLELINE; break;
        case 0x8000: f = (f & ~(UINT)DT_WORDBREAK) | DT_PATH_ELLIPSIS | DT_SINGLELINE; break;
        case 0xC000: f = (f & ~(UINT)DT_WORDBREAK) | DT_WORD_ELLIPSIS | DT_SINGLELINE; break;
        }
        g.text(title(h), r, f);
        g.select(old);
    }
    }
    if (st & SS_SUNKEN) g.edge(r, 0x2 /* BDR_SUNKENOUTER */, 0xF);
}
static void static_ctl_brush_clipped(HWND h, HDC dc)
{
    RECT r; client(h, &r);
    FN("gdi32", int (WINAPI *)(HDC, int, int, int, int), IntersectClipRect);
    if (IntersectClipRect_) IntersectClipRect_(dc, r.left, r.top, r.right, r.bottom);
    ctl_brush(h, dc, WM_CTLCOLORSTATIC_, COLOR_BTNFACE);
}
LRESULT WINAPI static_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    ctl_ref<stat_> sr(state<stat_>(h));
    stat_ *s = sr.get();
    if (m == 0 || m == WM_NCCREATE_ || m == 0x0001 /* WM_CREATE */)
        if (!comctl_v6_active()) tt_set_real_class(h, "Static");
    if (!s && m != WM_NCCREATE_) return def(h, m, wp, lp);
    int t = (int)(style_of(h) & SS_TYPEMASK);
    switch (m) {
    case WM_NCCREATE_: {
        tt_window *w = tt_window_get(h);
        if (w && (t == SS_ETCHEDHORZ || t == SS_ETCHEDVERT || (style_of(h) & SS_SUNKEN)))
            w->exstyle |= 0x00020000 /* WS_EX_STATICEDGE */;
        s = attach<stat_>(h);
        if (s) s->v6 = comctl_v6_active();
        struct cs_ { void *param; HINSTANCE inst; void *menu; HWND parent; int cy, cx, y, x; LONG style; const WCHAR *name; const WCHAR *cls; DWORD ex; };
        cs_ cs = {};
        bool has_cs = lp && tt_mem_readable((const void *)lp, sizeof cs);
        if (has_cs) memcpy(&cs, (const void *)lp, sizeof cs);
        if (s && has_cs && w && w->unicode) static_load_image(h, s, cs.inst, cs.name);
        else if (s && has_cs && w && (ULONG_PTR)cs.name >> 16) {   /* an ANSI window (DialogBox*A): "\xFF" + id or a name */
            const unsigned char *a = (const unsigned char *)cs.name;
            if (tt_mem_readable(a, 2) && a[0] == 0xFF) {
                unsigned lo = a[1], hi = tt_mem_readable(a, 3) ? a[2] : 0;
                if (lo || hi) { WCHAR ord[3] = { 0xFFFF, (WCHAR)(lo | (hi << 8)), 0 }; static_load_image(h, s, cs.inst, ord); }
            } else if (tt_mem_readable(a, 1)) {
                size_t alen = 0;
                if (tt_safe_cstrnlen((const char *)a, INT_MAX, &alen)) {
                    std::string astr((const char *)a, alen);
                    if (WCHAR *n = tt_acp2w(astr.c_str(), -1)) { static_load_image(h, s, cs.inst, n); free(n); }
                }
            }
        }
        /* Windows themed (comctl32 v6) Static enables dialog texture on its parent at creation (ETDT_ENABLE) */
        if (comctl_v6_active() && w && w->parent) {
            typedef LONG (WINAPI *etdt_t)(HWND, DWORD);
            if (auto etdt = (etdt_t)tt_builtin_lookup("uxtheme", "EnableThemeDialogTexture")) etdt(w->parent, 2 /* ETDT_ENABLE */);
        }
        return def(h, m, wp, lp);
    }
    case 0x0083 /* WM_NCCALCSIZE */: {
        LRESULT r = def(h, m, wp, lp);
        if (lp && (t == SS_ETCHEDHORZ || t == SS_ETCHEDVERT)) {
            RECT *rc = (RECT *)lp;
            if (t == SS_ETCHEDHORZ) rc->bottom = rc->top;
            if (t == SS_ETCHEDVERT) rc->right = rc->left;
        }
        return r;
    }
    case WM_NCDESTROY_:
        if (s->bitmap && s->bitmap_owned) {
            FN("gdi32", BOOL (WINAPI *)(HANDLE), DeleteObject);
            if (DeleteObject_) DeleteObject_(s->bitmap);
            s->bitmap = nullptr;
            s->bitmap_owned = false;
        }
        detach<stat_>(h);
        return def(h, m, wp, lp);
    case WM_GETDLGCODE_: return DLGC_STATIC;
    case 0x031A /* WM_THEMECHANGED */: invalidate(h); return 0;
    case WM_NCHITTEST_: return (style_of(h) & SS_NOTIFY) ? HTCLIENT : HTTRANSPARENT;
    case WM_ERASEBKGND_: return 1;
    case WM_PAINT_: static_paint(h, s); return 0;
    case 0x0085 /* WM_NCPAINT */: {
        LRESULT r = def(h, m, wp, lp);
        if ((t == SS_ETCHEDHORZ || t == SS_ETCHEDVERT) && !s->dead) {
            FN("user32", HDC (WINAPI *)(HWND), GetWindowDC);
            FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
            if (HDC dc = GetWindowDC_ ? GetWindowDC_(h) : nullptr) {
                static_ctl_brush_clipped(h, dc);
                if (ReleaseDC_) ReleaseDC_(h, dc);
            }
        }
        return r;
    }
    case WM_ENABLE_:
        invalidate(h);
        if (style_of(h) & SS_NOTIFY) notify(h, wp ? 2 /* STN_ENABLE */ : 3 /* STN_DISABLE */);
        return 0;
    case WM_SETTEXT_: { LRESULT r = def(h, m, wp, lp); if (!s->dead) invalidate(h); return r; }
    case WM_SETFONT_: s->font = (HANDLE)wp; if (lp) invalidate(h); return 0;
    case WM_GETFONT_: return (LRESULT)s->font;
    case WM_LBUTTONDOWN_: if (style_of(h) & SS_NOTIFY) notify(h, 0 /* STN_CLICKED */); return 0;
    case WM_LBUTTONDBLCLK_: if (style_of(h) & SS_NOTIFY) notify(h, 1 /* STN_DBLCLK */); return 0;
    case 0x0170: {                                                                                                            /* STM_SETICON */
        if (t != SS_ICON) return 0;
        HANDLE o = s->icon; s->icon = (HANDLE)wp;
        invalidate(h);
        if (style_of(h) & 0x10000000u /* WS_VISIBLE */) {
            FN("user32", HDC (WINAPI *)(HWND), GetDC);
            FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
            if (HDC dc = GetDC_ ? GetDC_(h) : nullptr) { static_ctl_brush_clipped(h, dc); if (ReleaseDC_) ReleaseDC_(h, dc); }
        }
        return (LRESULT)o;
    }
    case 0x0171: return t == SS_ICON ? (LRESULT)s->icon : 0;                                                                  /* STM_GETICON */
    case 0x0172: {                                                                                                            /* STM_SETIMAGE */
        HANDLE o;
        if (wp == 0 /* IMAGE_BITMAP */ && t == SS_BITMAP) {
            o = s->bitmap;
            if ((HANDLE)lp != s->bitmap) {
                bool created = false;
                s->bitmap = static_prepare_bitmap((HANDLE)lp, &created);
                s->bitmap_owned = created;
            }
        }
        else if ((wp == 1 || wp == 2) && t == SS_ICON) { o = s->icon; s->icon = (HANDLE)lp; }
        else if (wp == 3 /* IMAGE_ENHMETAFILE */ && t == SS_ENHMETAFILE) { o = s->emf; s->emf = (HANDLE)lp; }
        else return 0;
        invalidate(h);
        if (style_of(h) & 0x10000000u /* WS_VISIBLE */) {
            FN("user32", HDC (WINAPI *)(HWND), GetDC);
            FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
            if (HDC dc = GetDC_ ? GetDC_(h) : nullptr) { static_ctl_brush_clipped(h, dc); if (ReleaseDC_) ReleaseDC_(h, dc); }
        }
        return (LRESULT)o;
    }
    case 0x0173:                                                                                                              /* STM_GETIMAGE */
        if (wp == 0 && t == SS_BITMAP) return (LRESULT)s->bitmap;
        if ((wp == 1 || wp == 2) && t == SS_ICON) return (LRESULT)s->icon;
        if (wp == 3 && t == SS_ENHMETAFILE) return (LRESULT)s->emf;
        return 0;
    }
    return def(h, m, wp, lp);
}

/* ================================================================== EDIT */

constexpr DWORD ES_CENTER = 1, ES_RIGHT = 2, ES_MULTILINE = 4, ES_UPPERCASE = 8, ES_LOWERCASE = 0x10, ES_PASSWORD = 0x20,
    ES_AUTOHSCROLL = 0x80, ES_NOHIDESEL = 0x100, ES_READONLY = 0x800, ES_WANTRETURN = 0x1000, ES_NUMBER = 0x2000;
enum { EN_SETFOCUS = 0x100, EN_KILLFOCUS = 0x200, EN_CHANGE = 0x300, EN_UPDATE = 0x400, EN_MAXTEXT = 0x501 };

struct edit : ctl_base {
    std::u16string text, undo_del;
    size_t undo_pos = 0, undo_ins_len = 0;
    int anchor = 0, caret = 0, undo_anchor = 0, undo_caret = 0;
    UINT limit = 30000;                 /* Windows' initial limit */
    bool modified = false, can_undo = false, focused = false, mouse = false;
    bool created = false, in_dialog = false, no_redraw = false, in_killfocus = false;
    UINT ime_status = 0;
    WCHAR password = 0;
    HANDLE font = nullptr;
    HANDLE hloc = nullptr;              /* EM_GETHANDLE / EM_SETHANDLE backing LMEM_MOVEABLE buffer (owned until WM_NCDESTROY) */
    bool v6 = false;                    /* true when created under comctl32 v6 */
    bool hloc_unicode = false;          /* true for Unicode windows or comctl32 v6 Edit controls */
    int lmargin = 0, rmargin = 0, scroll_x = 0, top_line = 0;
    RECT fmt_rect = {};
    bool has_fmt_rect = false;
    void *wordbreak = nullptr;          /* EM_SETWORDBREAKPROC: the program's EDITWORDBREAKPROC (A or W as the window) */
    std::vector<int> lines;
    bool lines_dirty = true, last_wrap_on = false;
    int last_wrap_w = -1;
};


void edit_sync_to_hloc(edit *e)
{
    if (!e->hloc) return;
    DWORD saved = tt_get_last_error();
    tt_set_last_error(0);
    SIZE_T cur_sz = tt_LocalSize(e->hloc);
    if (!cur_sz && tt_get_last_error() == ERROR_INVALID_HANDLE) {
        e->hloc = nullptr;
        tt_set_last_error(saved);
        return;
    }
    if (e->hloc_unicode) {
        size_t need = (e->text.size() + 1) * sizeof(WCHAR);
        if (cur_sz < need) {
            HANDLE r = tt_LocalReAlloc(e->hloc, need, 0x0042 /* LMEM_MOVEABLE | LMEM_ZEROINIT */);
            if (!r) { tt_set_last_error(saved); return; }
            e->hloc = r;
        }
        if (void *p = tt_LocalLock(e->hloc)) {
            memcpy(p, e->text.c_str(), need);
            tt_LocalUnlock(e->hloc);
        }
    } else {
        char *a = tt_w2acp((const WCHAR *)e->text.c_str(), -1);
        if (!a) { tt_set_last_error(saved); return; }
        size_t need = strlen(a) + 1;
        if (cur_sz < need) {
            HANDLE r = tt_LocalReAlloc(e->hloc, need, 0x0042 /* LMEM_MOVEABLE | LMEM_ZEROINIT */);
            if (!r) { free(a); tt_set_last_error(saved); return; }
            e->hloc = r;
        }
        if (void *p = tt_LocalLock(e->hloc)) {
            memcpy(p, a, need);
            tt_LocalUnlock(e->hloc);
        }
        free(a);
    }
    tt_set_last_error(saved);
}

void edit_sync_from_hloc(HWND h, edit *e)
{
    if (!e->hloc) return;
    DWORD saved = tt_get_last_error();
    tt_set_last_error(0);
    SIZE_T sz = tt_LocalSize(e->hloc);
    void *p = tt_LocalLock(e->hloc);
    if (!p) {
        if (tt_get_last_error() == ERROR_INVALID_HANDLE) e->hloc = nullptr;
        tt_set_last_error(saved);
        return;
    }
    std::u16string cur;
    if (e->hloc_unicode) {
        const char16_t *w = (const char16_t *)p;
        size_t maxc = sz / sizeof(char16_t), len = 0;
        while (len < maxc && w[len]) len++;
        cur.assign(w, len);
    } else {
        const char *a = (const char *)p;
        size_t len = 0;
        while (len < sz && a[len]) len++;
        std::string tmp(a, len);
        if (WCHAR *w = tt_acp2w(tmp.c_str(), -1)) { cur = (const char16_t *)w; free(w); }
    }
    tt_LocalUnlock(e->hloc);
    tt_set_last_error(saved);
    if (cur != e->text) {
        e->text = std::move(cur);
        e->anchor = std::min(e->anchor, (int)e->text.size());
        e->caret = std::min(e->caret, (int)e->text.size());
        e->can_undo = false; e->undo_del.clear(); e->undo_pos = 0; e->undo_ins_len = 0;
        e->lines_dirty = true;
    }
}

bool multiline(HWND h) { return style_of(h) & ES_MULTILINE; }
bool edit_wraps(HWND h)
{
    DWORD st = style_of(h);
    return (st & ES_MULTILINE) && !(st & (ES_AUTOHSCROLL | 0x00100000u /* WS_HSCROLL */));
}
int wrap_width(HWND h, const edit *e)
{
    if (e->has_fmt_rect) return e->fmt_rect.right - e->fmt_rect.left - e->lmargin - e->rmargin;
    RECT c; client(h, &c);
    return (c.right - c.left) - e->lmargin - e->rmargin - 2;
}
int sel_lo(const edit *e) { return e->anchor < e->caret ? e->anchor : e->caret; }
int sel_hi(const edit *e) { return e->anchor < e->caret ? e->caret : e->anchor; }
HANDLE edit_sys_font() { FN("gdi32", HANDLE (WINAPI *)(int), GetStockObject); return GetStockObject_(13 /* SYSTEM_FONT */); }
struct measure {
    HDC dc; gdi g; HANDLE old; HWND hwnd;
    tt::UnwindUndo undo;
    __attribute__((always_inline)) measure(HWND h, edit *e)
        : dc(nullptr), g(nullptr), old(nullptr), hwnd(h), undo(nullptr, painter_release_dc_unwind)
    {
        FN("user32", HDC (WINAPI *)(HWND), GetDC);
        dc = GetDC_(h);
        if (dc) undo.held(dc);
        g.dc = dc;
        old = g.select(e->font ? e->font : edit_sys_font());
    }
    __attribute__((always_inline)) ~measure()
    {
        undo.end();
        FN("user32", int (WINAPI *)(HWND, HDC), ReleaseDC);
        g.select(old);
        if (dc) ReleaseDC_(hwnd, dc);
    }
};
/* Wrap text[from..end) into e->lines (caller already pushed `from` as the starting line). */
void wrap_range(HWND h, edit *e, size_t from, size_t end, int ww, gdi *gd)
{
    const auto &t = e->text;
    auto run = [&](gdi &g) {
        FN("gdi32", BOOL (WINAPI *)(HDC, TEXTMETRICW_ *), GetTextMetricsW);
        TEXTMETRICW_ tm = {};
        if (GetTextMetricsW_ && g.dc) GetTextMetricsW_(g.dc, &tm);
        int max_cw = tm.tmMaxCharWidth > 0 ? tm.tmMaxCharWidth : 0;
        int ave_cw = tm.tmAveCharWidth > 0 ? tm.tmAveCharWidth : 8;
        auto push_wrapped = [&](size_t p0, size_t p1) {
            if (p0 >= p1) return;
            /* Fast path: when even worst-case widest glyphs fit inside ww, skip GDI measurement completely. */
            if (max_cw > 0 && (int64_t)(p1 - p0) * max_cw <= ww) return;
            size_t cur = p0;
            while (cur < p1) {
                size_t rem = p1 - cur;
                if (max_cw > 0 && (int64_t)rem * max_cw <= ww) break;
                size_t lo = 0, hi = std::min(rem, std::max<size_t>(1, (size_t)ww / (size_t)ave_cw));
                if (g.width(t.c_str() + cur, (int)hi) <= ww) {
                    for (;;) {
                        lo = hi;
                        if (hi == rem) break;
                        hi = std::min(rem, hi * 2);
                        if (g.width(t.c_str() + cur, (int)hi) > ww) break;
                    }
                    if (lo == rem) break;
                }
                while (lo + 1 < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (g.width(t.c_str() + cur, (int)mid) <= ww) lo = mid;
                    else hi = mid;
                }
                size_t fit = lo;
                auto is_pair = [&](size_t i) {
                    return i + 1 < rem && (t[cur + i] & 0xFC00) == 0xD800 && (t[cur + i + 1] & 0xFC00) == 0xDC00;
                };
                if (fit == 0 || (fit == 1 && is_pair(0))) fit = is_pair(0) ? 2 : 1;
                else if (fit > 1 && is_pair(fit - 1)) fit--;
                size_t brk = fit;
                if (fit < rem && (t[cur + fit] == u' ' || t[cur + fit] == u'\t')) {
                    size_t sp = fit;
                    while (sp < rem && (t[cur + sp] == u' ' || t[cur + sp] == u'\t')) sp++;
                    brk = sp;
                } else {
                    size_t k = fit;
                    while (k > 0 && t[cur + k - 1] != u' ' && t[cur + k - 1] != u'\t') k--;
                    if (k > 0) brk = k;
                }
                if (cur + brk >= p1) break;
                cur += brk;
                e->lines.push_back((int)cur);
            }
        };
        size_t p0 = from;
        for (size_t i = from; i < end; i++) {
            if (i + 1 < end && t[i] == u'\r' && t[i + 1] == u'\n') {
                push_wrapped(p0, i);
                p0 = i + 2;
                e->lines.push_back((int)p0);
                i++;
            }
        }
        push_wrapped(p0, end);
    };
    if (gd) run(*gd);
    else { measure m(h, e); run(m.g); }
}
/* line starts of a multi-line text: hard breaks on "\r\n" (lone '\n'/'\r' is text, Win11 26100),
 * plus soft word-wrap when !ES_AUTOHSCROLL && !WS_HSCROLL and formatting width > 0. */
const std::vector<int> &ensure_lines(HWND h, edit *e, gdi *gd = nullptr)
{
    bool wrap = edit_wraps(h);
    int ww = wrap ? wrap_width(h, e) : 0;
    if (e->lines_dirty || wrap != e->last_wrap_on || (wrap && ww != e->last_wrap_w)) {
        e->lines.clear();
        e->lines.push_back(0);
        const auto &t = e->text;
        if (wrap && ww > 0 && !t.empty()) {
            wrap_range(h, e, 0, t.size(), ww, gd);
        } else {
            for (size_t i = 0; i + 1 < t.size(); i++)
                if (t[i] == u'\r' && t[i + 1] == u'\n') { e->lines.push_back((int)i + 2); i++; }
        }
        e->last_wrap_on = wrap;
        e->last_wrap_w = ww;
        e->lines_dirty = false;
    }
    return e->lines;
}
int line_of(const std::vector<int> &ls, int pos)
{
    auto it = std::upper_bound(ls.begin(), ls.end(), pos);
    return it == ls.begin() ? 0 : (int)(it - ls.begin()) - 1;
}
/* where line l's text ends: before its hard "\r\n" or at the next soft-wrapped line start */
int line_end(const std::u16string &t, const std::vector<int> &ls, int l)
{
    if (l + 1 >= (int)ls.size()) return (int)t.size();
    int next = ls[l + 1];
    return (next - ls[l] >= 2 && t[next - 2] == u'\r' && t[next - 1] == u'\n') ? next - 2 : next;
}
std::u16string shown(const edit *e, HWND h, int from, int to)
{
    std::u16string s = e->text.substr(from, to - from);
    if ((style_of(h) & ES_PASSWORD) && !multiline(h)) s.assign(s.size(), e->password ? (char16_t)e->password : u'*');
    return s;
}
int x_of(gdi &g, const edit *e, HWND h, int line_start, int pos) { std::u16string s = shown(e, h, line_start, pos); return g.width(s.c_str(), (int)s.size()); }
int char_at(gdi &g, const edit *e, HWND h, int ls, int le, int x)
{
    std::u16string s = shown(e, h, ls, le);
    int n = (int)s.size();
    if (n <= 0 || x < 0) return ls;
    int wlo = 0, whi = g.width(s.c_str(), n);
    if (x >= whi) return le;
    int lo = 0, hi = n;
    while (lo + 1 < hi) {
        int mid = lo + (hi - lo) / 2;
        int w = g.width(s.c_str(), mid);
        if (w <= x) { lo = mid; wlo = w; }
        else { hi = mid; whi = w; }
    }
    return x < wlo + (whi - wlo + 1) / 2 ? ls + lo : ls + hi;
}
int text_origin(HWND h, edit *e, gdi &g)
{
    RECT c; client(h, &c);
    int x = c.left + e->lmargin;
    if (multiline(h)) return x;
    DWORD st = style_of(h);
    int w = x_of(g, e, h, 0, (int)e->text.size()), avail = c.right - e->rmargin - x;
    if (st & ES_RIGHT) return w < avail ? c.right - e->rmargin - w : x - e->scroll_x;
    if (st & ES_CENTER) return w < avail ? x + (avail - w) / 2 : x - e->scroll_x;
    return x - e->scroll_x;
}
/* multi-line: the visible lines, the first one clamped, and the vertical scroll bar (WS_VSCROLL) */
int visible_lines(HWND h, edit *e)
{
    measure m(h, e);
    RECT c; client(h, &c);
    int n = (c.bottom - c.top) / m.g.line_height();
    return n > 0 ? n : 1;
}
void vscroll_update(HWND h, edit *e)
{
    if (!multiline(h)) return;
    if (!(style_of(h) & 0x00200000 /* WS_VSCROLL */) && e->top_line == 0) return;
    int lines = (int)ensure_lines(h, e).size(), vis = visible_lines(h, e), hi = lines - vis > 0 ? lines - vis : 0;
    if (e->top_line > hi) e->top_line = hi;
    if (e->top_line < 0) e->top_line = 0;
    if (style_of(h) & 0x00200000 /* WS_VSCROLL */) {
        struct { UINT cbSize, fMask; int nMin, nMax; UINT nPage; int nPos, nTrackPos; } si = { 28, 0xF /* SIF_RANGE | SIF_PAGE | SIF_POS | SIF_DISABLENOSCROLL */, 0, lines - 1, (UINT)vis, e->top_line, 0 };
        FN("user32", int (WINAPI *)(HWND, int, const void *, BOOL), SetScrollInfo);
        SetScrollInfo_(h, 1 /* SB_VERT */, &si, TRUE);
    }
}
void caret_update(HWND h, edit *e);
/* scroll a multi-line control by `delta` lines; the lines it moved */
int scroll_lines(HWND h, edit *e, int delta)
{
    int old = e->top_line;
    e->top_line += delta;
    vscroll_update(h, e);
    if (e->top_line != old) { caret_update(h, e); invalidate(h); }
    return e->top_line - old;
}
/* keep the caret inside the visible part of the control */
void scroll_to_caret(HWND h, edit *e)
{
    if (multiline(h)) {
        int l = line_of(ensure_lines(h, e), e->caret), vis = visible_lines(h, e);
        if (l < e->top_line) e->top_line = l;
        else if (l >= e->top_line + vis) e->top_line = l - vis + 1;
        vscroll_update(h, e);
        return;
    }
    measure m(h, e);
    RECT c; client(h, &c);
    int avail = c.right - c.left - e->lmargin - e->rmargin, cx = x_of(m.g, e, h, 0, e->caret);
    if (avail <= 0) return;
    if (cx - e->scroll_x > avail) e->scroll_x = cx - avail;
    if (cx < e->scroll_x) e->scroll_x = cx;
    if (e->scroll_x < 0) e->scroll_x = 0;
}
void caret_update(HWND h, edit *e)
{
    if (!e->focused) return;
    measure m(h, e);
    int lh = m.g.line_height(), x, y = 0;
    if (multiline(h)) {
        const auto &ls = ensure_lines(h, e, &m.g);
        int l = line_of(ls, e->caret);
        x = 1 + e->lmargin + x_of(m.g, e, h, ls[l], e->caret);
        y = (l - e->top_line) * lh;
    } else x = text_origin(h, e, m.g) + x_of(m.g, e, h, 0, e->caret);
    FN("user32", BOOL (WINAPI *)(int, int), SetCaretPos);
    SetCaretPos_(x, y);
}
void changed(HWND h, edit *e, bool notify_change)
{
    e->modified = true;
    edit_sync_to_hloc(e);
    scroll_to_caret(h, e);
    caret_update(h, e);
    invalidate(h);
    win_event(h, 0x800Eu /* EVENT_OBJECT_VALUECHANGE */);
    if (e->dead) return;
    if (notify_change) { notify(h, EN_UPDATE); if (e->dead) return; notify(h, EN_CHANGE); }
}
/* replace the selection; false (EN_MAXTEXT) if the limit left no room */
bool replace_sel(HWND h, edit *e, std::u16string ins, bool undoable, bool notify_change)
{
    DWORD st = style_of(h);
    if (st & ES_UPPERCASE) for (auto &c : ins) c = (char16_t)tt_upcase16_hot(c);
    if (st & ES_LOWERCASE) for (auto &c : ins) c = (char16_t)tt_downcase16_hot(c);
    int lo = sel_lo(e), hi = sel_hi(e);
    size_t keep = e->text.size() - (size_t)(hi - lo);
    bool truncated = false;
    if (keep + ins.size() > e->limit) { ins.resize(keep >= e->limit ? 0 : e->limit - keep); truncated = true; }
    if (multiline(h) && !(st & 0x0040u /* ES_AUTOVSCROLL */) && !ins.empty()) {
        RECT cr; client(h, &cr);
        if (cr.bottom > cr.top) {
            int vis = visible_lines(h, e);
            int cur_lines = (int)ensure_lines(h, e).size();
            /* Local \r\n delta across the affected splice [left, right) — no pairs cross left or right. */
            size_t left = (lo > 0 && e->text[(size_t)lo - 1] == u'\r') ? (size_t)lo - 1 : (size_t)lo;
            size_t right = ((size_t)hi < e->text.size() && e->text[(size_t)hi] == u'\n') ? (size_t)hi + 1 : (size_t)hi;
            int old_crlf = 0;
            for (size_t i = left; i + 1 < right; i++)
                if (e->text[i] == u'\r' && e->text[i + 1] == u'\n') { old_crlf++; i++; }
            int new_crlf = 0;
            bool prev_cr = (left < (size_t)lo);
            for (size_t i = 0; i < ins.size(); i++) {
                if (prev_cr && ins[i] == u'\n') { new_crlf++; prev_cr = false; }
                else prev_cr = (ins[i] == u'\r');
            }
            if (prev_cr && right > (size_t)hi) new_crlf++;
            int cand_lines = cur_lines + (new_crlf - old_crlf);
            if (cand_lines > vis && cand_lines > cur_lines) {
                std::u16string().swap(ins);
                if (notify_change) { notify(h, EN_UPDATE); if (e->dead) return false; }
                notify(h, EN_MAXTEXT);
                if (e->dead) return false;
                if (notify_change) notify(h, EN_CHANGE);
                return false;
            }
        }
    }
    if (truncated && ins.empty() && hi == lo) { std::u16string().swap(ins); notify(h, EN_MAXTEXT); return false; }
    if (undoable) {
        if (e->can_undo && lo < hi &&
            (size_t)lo >= e->undo_pos && (size_t)hi <= e->undo_pos + e->undo_ins_len) {
            /* Win11 26100: replacing/deleting within the pending UNDO_INSERT span adjusts
             * that span instead of copying just-inserted text into undo_del. */
            e->undo_ins_len = e->undo_ins_len - (size_t)(hi - lo) + ins.size();
            if (e->undo_del.empty() && e->undo_ins_len == 0) {
                e->can_undo = false;
                e->undo_pos = 0;
            }
        } else {
            e->undo_pos = (size_t)lo;
            e->undo_del.assign(e->text, (size_t)lo, (size_t)(hi - lo));
            e->undo_ins_len = ins.size();
            e->undo_anchor = e->anchor; e->undo_caret = e->caret; e->can_undo = true;
        }
    } else {
        e->can_undo = false; e->undo_del.clear(); e->undo_pos = 0; e->undo_ins_len = 0;
    }
    size_t old_sz = e->text.size();
    bool pure_append = (lo == hi && (size_t)lo == old_sz && !e->lines_dirty);
    e->text.replace(lo, hi - lo, ins);
    if (pure_append) {
        bool wrap = edit_wraps(h);
        int ww = wrap ? wrap_width(h, e) : 0;
        if (wrap != e->last_wrap_on || (wrap && ww != e->last_wrap_w)) {
            e->lines_dirty = true;
        } else if (wrap && ww > 0) {
            while (e->lines.size() > 1) {
                int bk = e->lines.back();
                if (bk >= 2 && e->text[(size_t)bk - 2] == u'\r' && e->text[(size_t)bk - 1] == u'\n') break;
                e->lines.pop_back();
            }
            wrap_range(h, e, (size_t)e->lines.back(), e->text.size(), ww, nullptr);
        } else {
            size_t start = old_sz > 0 && e->text[old_sz - 1] == u'\r' ? old_sz - 1 : old_sz;
            for (size_t i = start; i + 1 < e->text.size(); i++)
                if (e->text[i] == u'\r' && e->text[i + 1] == u'\n') { e->lines.push_back((int)i + 2); i++; }
        }
    } else {
        e->lines_dirty = true;
    }
    e->anchor = e->caret = lo + (int)ins.size();
    std::u16string().swap(ins);
    changed(h, e, notify_change);
    if (e->dead) return true;
    if (truncated) notify(h, EN_MAXTEXT);
    return true;
}
std::u16string from_lparam(HWND h, LPARAM lp)
{
    if (!lp) return {};
    constexpr size_t MAX_EDIT_STR = 0x7FFFFFFEu;
    tt_window *w = tt_window_get(h);
    size_t len = 0;
    if (w && w->unicode) {
        if (!tt_safe_cwcsnlen((const WCHAR *)lp, MAX_EDIT_STR, &len) || !len) return {};
        return std::u16string((const char16_t *)lp, len);
    }
    if (!tt_safe_cstrnlen((const char *)lp, MAX_EDIT_STR, &len) || !len) return {};
    WCHAR *u = tt_acp2w((const char *)lp, (int)len);   /* an ANSI window: the ANSI code page */
    if (!u) return {};
    std::u16string s((const char16_t *)u);
    free(u);
    return s;
}
bool is_word(char16_t c) { return c == u'_' || (tt_ctype1(c) & 0x104) /* C1_ALPHA | C1_DIGIT */; }
int word_left(const std::u16string &t, int p) { while (p > 0 && !is_word(t[p - 1])) p--; while (p > 0 && is_word(t[p - 1])) p--; return p; }
int word_right(const std::u16string &t, int p) { int n = (int)t.size(); while (p < n && is_word(t[p])) p++; while (p < n && !is_word(t[p])) p++; return p; }
/* Ctrl+Left/Right: with an EM_SETWORDBREAKPROC procedure Windows asks it (WB_LEFT 0 / WB_RIGHT 1) about the caret's
 * line, passing that line and the caret's offset in it, in the edit's own text form (EM_GETHANDLE's): an ANSI user32
 * edit's procedure gets the line in the ANSI code page. comctl32's SetPathWordBreakProc procedure reads WCHARs, so it
 * always gets them. At the line's start (end) the caret moves to the previous line's end (the next line's start). */
int edit_word_move(HWND h, edit *e, int c, bool left)
{
    if (!e->wordbreak || !tt_code_callable(e->wordbreak)) return left ? word_left(e->text, c) : word_right(e->text, c);
    const auto &ls = ensure_lines(h, e);
    int ln = line_of(ls, c), st = ls[ln], len = line_end(e->text, ls, ln) - st;
    if (left && c <= st) return ln > 0 ? line_end(e->text, ls, ln - 1) : 0;
    if (!left && c >= st + len) return ln + 1 < (int)ls.size() ? ls[ln + 1] : (int)e->text.size();
    int r = 0;
    if (e->hloc_unicode || e->wordbreak == (void *)tt_path_word_break) {
        WCHAR *wbuf = (WCHAR *)tt_heap_alloc(((size_t)len + 1) * sizeof(WCHAR), false);
        if (!wbuf) return left ? word_left(e->text, c) : word_right(e->text, c);
        if (len > 0) memcpy(wbuf, e->text.data() + st, (size_t)len * sizeof(WCHAR));
        wbuf[len] = 0;
        {
            tt::UnwindUndo wbuf_undo(wbuf, tt_heap_free);
            tt::AppCall app;
            r = ((int (WINAPI *)(WCHAR *, int, int, int))e->wordbreak)(wbuf, c - st, len, left ? 0 : 1);
        }
        tt_heap_free(wbuf);
        if (e->dead) return 0;
    } else {
        /* offsets are bytes there: map the caret in and the answer back (DBCS code pages) */
        char *a = tt_w2acp((const WCHAR *)(e->text.c_str() + st), len);
        char *pre = tt_w2acp((const WCHAR *)(e->text.c_str() + st), c - st);
        if (!a || !pre) { free(a); free(pre); return left ? word_left(e->text, c) : word_right(e->text, c); }
        int pre_len = (int)strlen(pre);
        free(pre);
        int alen = (int)strlen(a);
        char *ga = (char *)tt_heap_alloc((size_t)alen + 1, false);
        if (!ga) { free(a); return left ? word_left(e->text, c) : word_right(e->text, c); }
        memcpy(ga, a, (size_t)alen + 1);
        free(a);
        {
            tt::UnwindUndo ga_undo(ga, tt_heap_free);
            tt::AppCall app;
            r = ((int (WINAPI *)(char *, int, int, int))e->wordbreak)(ga, pre_len, alen, left ? 0 : 1);
        }
        if (e->dead) { tt_heap_free(ga); return 0; }
        WCHAR *u = r > 0 ? tt_acp2w(ga, r < alen ? r : alen) : nullptr;
        if (r > 0) r = u ? (int)tt_wcslen(u) : 0;
        free(u); tt_heap_free(ga);
    }
    /* the procedure may have changed the text (SetWindowText) or destroyed the window: stay inside the current text */
    int sz = e->dead ? 0 : (int)e->text.size(), p = st + (r < 0 ? 0 : r > len ? len : r);
    return p > sz ? sz : p;
}

void clipboard_set(HWND h, const std::u16string &s)
{
    FN("user32", BOOL (WINAPI *)(HWND), OpenClipboard);
    FN("user32", BOOL (WINAPI *)(void), EmptyClipboard);
    FN("user32", HANDLE (WINAPI *)(UINT, HANDLE), SetClipboardData);
    FN("user32", BOOL (WINAPI *)(void), CloseClipboard);
    if (!OpenClipboard_(h)) return;
    EmptyClipboard_();
    size_t bytes = (s.size() + 1) * sizeof(char16_t);
    HANDLE g = tt_GlobalAlloc(2 /* GMEM_MOVEABLE */, bytes);
    if (g) {
        if (void *p = tt_GlobalLock(g)) {
            memcpy(p, s.c_str(), bytes);
            tt_GlobalUnlock(g);
            if (!SetClipboardData_(13 /* CF_UNICODETEXT */, g)) tt_GlobalFree(g);
        } else {
            tt_GlobalFree(g);
        }
    }
    CloseClipboard_();
}
std::u16string clipboard_get(HWND h)
{
    FN("user32", BOOL (WINAPI *)(HWND), OpenClipboard);
    FN("user32", HANDLE (WINAPI *)(UINT), GetClipboardData);
    FN("user32", BOOL (WINAPI *)(void), CloseClipboard);
    std::u16string s;
    if (!OpenClipboard_(h)) return s;
    if (HANDLE g = GetClipboardData_(13)) {
        SIZE_T bytes = tt_GlobalSize(g);
        if (bytes >= sizeof(char16_t)) {
            if (const char16_t *p = (const char16_t *)tt_GlobalLock(g)) {
                size_t max_chars = bytes / sizeof(char16_t), len = 0;
                while (len < max_chars && p[len] != 0) len++;
                s.assign(p, len);
                tt_GlobalUnlock(g);
            }
        }
    }
    CloseClipboard_();
    return s;
}

void edit_paint(HWND h, edit *e)
{
    painter p(h);
    if (!p.dc) return;
    gdi g(p.dc);
    RECT c; client(h, &c);
    /* CS_PARENTDC shares the parent's visrgn: clip strictly to client rect so partial bottom/right lines never bleed onto the parent. */
    dc_clip_guard cg(p.dc, c);
    DWORD st = style_of(h);
    bool dis = !enabled(h), ro = st & ES_READONLY;
    HANDLE bg = ctl_brush(h, p.dc, dis || ro ? WM_CTLCOLORSTATIC_ : WM_CTLCOLOREDIT_, dis || ro ? COLOR_BTNFACE : COLOR_WINDOW);
    if (e->dead) return;
    g.fill(c, bg);
    HANDLE old = g.select(e->font ? e->font : edit_sys_font());
    int lh = g.line_height();
    bool show_sel = sel_lo(e) != sel_hi(e) && (e->focused || (st & ES_NOHIDESEL));
    auto run = [&](int x, int y, int from, int to, bool sel) {
        if (from >= to) return x;
        std::u16string s = shown(e, h, from, to);
        int w = g.width(s.c_str(), (int)s.size());
        if (sel) { RECT r = { x, y, x + w, y + lh }; g.fill(r, sysbrush(COLOR_HIGHLIGHT)); g.fg(syscolor(COLOR_HIGHLIGHTTEXT)); }
        else g.fg(syscolor(dis ? COLOR_GRAYTEXT : COLOR_WINDOWTEXT));
        g.mode(1);
        g.out(x, y, s.c_str(), (int)s.size());
        return x + w;
    };
    auto draw_line = [&](int x, int y, int ls, int le) {
        int lo = show_sel ? sel_lo(e) : le, hi = show_sel ? sel_hi(e) : le;
        int a = lo < ls ? ls : lo > le ? le : lo, b = hi < ls ? ls : hi > le ? le : hi;
        x = run(x, y, ls, a, false);
        x = run(x, y, a, b, true);
        run(x, y, b, le, false);
    };
    if (multiline(h)) {
        const auto &ls = ensure_lines(h, e, &g);
        int x0 = (e->has_fmt_rect ? e->fmt_rect.left : c.left + 1) + e->lmargin;
        int y0 = e->has_fmt_rect ? e->fmt_rect.top : c.top;
        for (int l = e->top_line, y = y0; l < (int)ls.size() && y < c.bottom; l++, y += lh)
            draw_line(x0, y, ls[l], line_end(e->text, ls, l));
    } else draw_line(text_origin(h, e, g), (c.bottom - c.top - lh) / 2 > 0 ? (c.bottom - c.top - lh) / 2 : 0, 0, (int)e->text.size());
    if (e->focused && sel_lo(e) == sel_hi(e)) {                      /* the caret, drawn by the control */
        FN("user32", BOOL (WINAPI *)(POINT *), GetCaretPos);
        tt::GuestScratch<POINT> cp_s;
        POINT cp = {};
        if (cp_s) {
            tt::UnwindUndo undo_cp(cp_s.heap ? (void *)cp_s.ptr : nullptr, tt_heap_free);
            if (GetCaretPos_(cp_s.get())) cp = *cp_s.get();
            undo_cp.end();
        }
        int y0 = multiline(h) ? cp.y : ((c.bottom - c.top - lh) / 2 > 0 ? (c.bottom - c.top - lh) / 2 : 0);
        RECT cr = { cp.x, y0, cp.x + 1, y0 + lh };
        g.fill(cr, sysbrush(COLOR_WINDOWTEXT));
    }
    g.select(old);
}
void set_sel(HWND h, edit *e, int a, int c, bool paint_ctlcolor = false)
{
    int n = (int)e->text.size();
    int na = a < 0 ? 0 : a > n ? n : a;
    int nc = c < 0 ? 0 : c > n ? n : c;
    bool sel_changed = (na != e->anchor || nc != e->caret) && (e->anchor != e->caret || na != nc);
    e->anchor = na;
    e->caret = nc;
    scroll_to_caret(h, e);
    caret_update(h, e);
    invalidate(h);
    if (paint_ctlcolor && sel_changed && !multiline(h) && !e->no_redraw && is_visible(h) &&
        (e->focused || e->in_killfocus || (style_of(h) & ES_NOHIDESEL))) {
        measure mm(h, e);
        bool st_clr = !enabled(h) || (style_of(h) & ES_READONLY);
        ctl_brush(h, mm.dc, st_clr ? WM_CTLCOLORSTATIC_ : WM_CTLCOLOREDIT_, st_clr ? COLOR_BTNFACE : COLOR_WINDOW);
    }
}
void edit_key(HWND h, edit *e, WPARAM vk)
{
    bool shift = key_down(0x10), ctrl = key_down(0x11), ml = multiline(h);
    int n = (int)e->text.size(), c = e->caret;
    const auto &ls = ensure_lines(h, e);
    switch (vk) {
    case 0x25: c = ctrl ? edit_word_move(h, e, c, true) : (!shift && sel_lo(e) != sel_hi(e)) ? sel_lo(e) : c > 0 ? c - 1 : 0;   /* VK_LEFT */
        if (e->dead) return;
        if (c > 0 && c < (int)e->text.size() && e->text[c - 1] == u'\r' && e->text[c] == u'\n') c--;
        break;
    case 0x27: c = ctrl ? edit_word_move(h, e, c, false) : (!shift && sel_lo(e) != sel_hi(e)) ? sel_hi(e) : c < n ? c + 1 : n;  /* VK_RIGHT */
        if (e->dead) return;
        if (c > 0 && c < (int)e->text.size() && e->text[c - 1] == u'\r' && e->text[c] == u'\n') c++;
        break;
    case 0x24: c = ctrl || !ml ? 0 : ls[line_of(ls, c)]; break;                                                        /* VK_HOME */
    case 0x23: c = ctrl || !ml ? n : line_end(e->text, ls, line_of(ls, c)); break;                                     /* VK_END */
    case 0x26: case 0x28: {                                                                                             /* VK_UP/DOWN */
        if (!ml) { c = vk == 0x26 ? (c > 0 ? c - 1 : 0) : (c < n ? c + 1 : n); break; }
        int l = line_of(ls, c), nl = vk == 0x26 ? l - 1 : l + 1;
        if (nl < 0 || nl >= (int)ls.size()) break;
        measure m(h, e);
        int x = x_of(m.g, e, h, ls[l], c);
        c = char_at(m.g, e, h, ls[nl], line_end(e->text, ls, nl), x);
        break;
    }
    case 0x21: case 0x22: {                                                                                             /* VK_PRIOR/NEXT */
        if (!ml) return;
        int vis = visible_lines(h, e), d = vk == 0x21 ? -vis : vis;
        int l = line_of(ls, c), nl = l + d;
        if (nl < 0) nl = 0;
        if (nl >= (int)ls.size()) nl = (int)ls.size() - 1;
        e->top_line += d;
        measure m(h, e);
        int x = x_of(m.g, e, h, ls[l], c);
        c = char_at(m.g, e, h, ls[nl], line_end(e->text, ls, nl), x);
        break;
    }
    case 0x2E:                                                                                                          /* VK_DELETE */
        if (style_of(h) & ES_READONLY) { beep(); return; }
        if (shift) { send(h, WM_CUT_, 0, 0); return; }
        if (sel_lo(e) == sel_hi(e)) { if (c >= n) return; e->anchor = c + ((c + 1 < n && e->text[c] == u'\r' && e->text[c + 1] == u'\n') ? 2 : 1); }
        replace_sel(h, e, u"", true, true);
        return;
    case 0x09: /* VK_TAB in multiline dialog edit */
        if (ml && e->in_dialog && !ctrl) {
            if (HWND p = parent_of(h)) send(p, 0x0028 /* WM_NEXTDLGCTL */, shift ? 1 : 0, 0);
        }
        return;
    case 0x1B: /* VK_ESCAPE in multiline dialog edit */
        if (ml && e->in_dialog) {
            if (HWND p = parent_of(h)) {
                FN("user32", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), PostMessageW);
                if (PostMessageW_) PostMessageW_(p, 0x0010 /* WM_CLOSE */, 0, 0);
            }
        }
        return;
    case 0x0D: /* VK_RETURN in multiline dialog edit without ES_WANTRETURN */
        if (ml && e->in_dialog && !(style_of(h) & ES_WANTRETURN) && !ctrl) {
            if (HWND p = parent_of(h)) {
                LRESULT dr = send(p, 0x0400 /* DM_GETDEFID */, 0, 0);
                if (HIWORD_(dr) == 0x534B /* DC_HASDEFID */) {
                    FN("user32", HWND (WINAPI *)(HWND, int), GetDlgItem);
                    FN("user32", BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM), PostMessageW);
                    HWND btn = GetDlgItem_ ? GetDlgItem_(p, LOWORD_(dr)) : nullptr;
                    if (btn) {
                        send(p, 0x0028 /* WM_NEXTDLGCTL */, (WPARAM)btn, TRUE);
                        if (PostMessageW_) PostMessageW_(p, 0x0111 /* WM_COMMAND */, MAKELONG_(LOWORD_(dr), 0), (LPARAM)btn);
                    }
                }
            }
        }
        return;
    case 0x2D:                                                                                                          /* VK_INSERT */
        if (ctrl) send(h, WM_COPY_, 0, 0); else if (shift) send(h, WM_PASTE_, 0, 0);
        return;
    default: return;
    }
    if (e->dead) return;   /* the program's word-break procedure destroyed the window */
    set_sel(h, e, shift ? e->anchor : c, c);
}
void edit_char(HWND h, edit *e, WPARAM ch)
{
    DWORD st = style_of(h);
    bool ml = multiline(h);
    switch (ch) {
    case 1: set_sel(h, e, 0, (int)e->text.size()); return;                     /* Ctrl+A */
    case 3: send(h, WM_COPY_, 0, 0); return;                                   /* Ctrl+C */
    case 0x16: send(h, WM_PASTE_, 0, 0); return;                               /* Ctrl+V */
    case 0x18: send(h, WM_CUT_, 0, 0); return;                                 /* Ctrl+X */
    case 0x1A: send(h, WM_UNDO_, 0, 0); return;                                /* Ctrl+Z */
    }
    if (st & ES_READONLY) { beep(); return; }
    if (ch == 8) {                                                             /* Backspace */
        if (sel_lo(e) == sel_hi(e)) {
            int c = e->caret;
            if (!c) return;
            e->anchor = c - ((c >= 2 && e->text[c - 2] == u'\r' && e->text[c - 1] == u'\n') ? 2 : 1);
        }
        replace_sel(h, e, u"", true, true);
        return;
    }
    if (ch == '\r') { if (ml && (!e->in_dialog || (st & ES_WANTRETURN))) replace_sel(h, e, u"\r\n", true, true); return; }
    if (ch == '\n') { if (ml) replace_sel(h, e, u"\r\n", true, true); return; }
    if (ch == '\t') { if (ml && !e->in_dialog) replace_sel(h, e, u"\t", true, true); return; }
    if (ch < 0x20) return;
    if ((st & ES_NUMBER) && !(ch >= '0' && ch <= '9')) { beep(); return; }
    replace_sel(h, e, std::u16string(1, (char16_t)ch), true, true);
}
void edit_update_font_margins(HWND h, edit *e, UINT flags)
{
    if (!e->font) {
        if (flags & 1) e->lmargin = 0;
        if (flags & 2) e->rmargin = 0;
        return;
    }
    measure mm(h, e);
    FN("gdi32", BOOL (WINAPI *)(HDC, const WCHAR *, int, SIZE *), GetTextExtentPoint32W);
    SIZE sz = {};
    static const char16_t alpha[] = u"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    int cx = 8;
    if (GetTextExtentPoint32W_ && GetTextExtentPoint32W_(mm.g.dc, (const WCHAR *)alpha, 52, &sz) && sz.cx > 0)
        cx = (sz.cx / 26 + 1) / 2;
    int lm = cx / 2, rm = cx / 2;
    RECT cr; client(h, &cr);
    int cw = (cr.right > cr.left) ? (cr.right - cr.left) : 80;
    if (cw < lm + rm + cx * 2) return;
    if (flags & 1) e->lmargin = lm;
    if (flags & 2) e->rmargin = rm;
}
LRESULT WINAPI edit_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    ctl_ref<edit> er(state<edit>(h));
    edit *e = er.get();
    if (!e && m != WM_NCCREATE_) return def(h, m, wp, lp);
    switch (m) {
    case WM_NCCREATE_: {
        if (!comctl_v6_active()) tt_set_real_class(h, "Edit");
        LRESULT r = def(h, m, wp, lp);
        if ((e = attach<edit>(h))) {
            e->text = title(h);
            DWORD st = style_of(h);
            if (st & ES_UPPERCASE) for (auto &c : e->text) c = (char16_t)tt_upcase16_hot(c);
            if (st & ES_LOWERCASE) for (auto &c : e->text) c = (char16_t)tt_downcase16_hot(c);
            tt_window *w = tt_window_get(h);
            e->v6 = comctl_v6_active();
            e->hloc_unicode = (w && w->unicode) || e->v6;
            if (st & ES_PASSWORD) e->password = '*';
        }
        return r;
    }
    case 0x0001: /* WM_CREATE */
        e->created = true;
        if (!multiline(h) && !e->text.empty()) { notify(h, EN_UPDATE); if (!e->dead) notify(h, EN_CHANGE); }
        return 0;
    case 0x0002: /* WM_DESTROY */
        return e->v6 ? 1 : 0;
    case 0x031A: /* WM_THEMECHANGED */
        invalidate(h);
        return 0;
    case 0x0083: /* WM_NCCALCSIZE */
        if ((style_of(h) & 0x00800000u /* WS_BORDER */) && !(exstyle_of(h) & 0x200u /* WS_EX_CLIENTEDGE */) &&
            !(style_of(h) & (0x00200000u | 0x00100000u | 0x00400000u /* WS_DLGFRAME */ | 0x00040000u)))
            return 0;
        return def(h, m, wp, lp);
    case WM_NCDESTROY_:
        if (e->hloc) {
            DWORD saved = tt_get_last_error();
            tt_LocalFree(e->hloc);
            tt_set_last_error(saved);
            e->hloc = nullptr;
        }
        if (!e->v6) def(h, WM_SETTEXT_, 0, (LPARAM)u"");
        detach<edit>(h);
        return def(h, m, wp, lp);
    case WM_GETDLGCODE_: {
        LRESULT code = DLGC_WANTCHARS | DLGC_HASSETSEL | DLGC_WANTARROWS;
        if (multiline(h)) {
            code |= DLGC_WANTALLKEYS;
            if (lp) e->in_dialog = true;
        }
        return code;
    }
    case WM_ERASEBKGND_: return 1;
    case 0x000B: /* WM_SETREDRAW */ e->no_redraw = (wp == 0); return def(h, m, wp, lp);
    case WM_PAINT_: edit_paint(h, e); return 0;
    case WM_ENABLE_: invalidate(h); return 0;
    case WM_SETFONT_:
        e->font = (HANDLE)wp;
        if (e->font) edit_update_font_margins(h, e, 3);
        e->lines_dirty = true;
        scroll_to_caret(h, e);
        caret_update(h, e);
        if (lp) invalidate(h);
        return 0;
    case WM_GETFONT_: return (LRESULT)e->font;
    case WM_SETTEXT_: {
        e->text = from_lparam(h, lp);
        DWORD st = style_of(h);
        if (st & ES_UPPERCASE) for (auto &c : e->text) c = (char16_t)tt_upcase16_hot(c);
        if (st & ES_LOWERCASE) for (auto &c : e->text) c = (char16_t)tt_downcase16_hot(c);
        e->lines_dirty = true;
        e->anchor = e->caret = 0;
        e->scroll_x = 0; e->top_line = 0;
        e->can_undo = false; e->undo_del.clear(); e->undo_pos = 0; e->undo_ins_len = 0;
        edit_sync_to_hloc(e);
        e->modified = false;
        vscroll_update(h, e);
        caret_update(h, e);
        invalidate(h);
        if (!multiline(h) && !e->no_redraw) { notify(h, EN_UPDATE); if (!e->dead) notify(h, EN_CHANGE); }
        return TRUE;
    }
    case 0x000D: {                                                                           /* WM_GETTEXT */
        if (e->hloc) edit_sync_from_hloc(h, e);
        int cap = (int)wp;
        if (!lp || cap <= 0) return 0;
        tt_window *w = tt_window_get(h);
        if (w && w->unicode) {
            int n = (int)e->text.size();
            if (n >= cap) n = cap - 1;
            if (!tt_mem_writable((void *)lp, (size_t)(n + 1) * 2)) return 0;
            if (n) memcpy((void *)lp, e->text.c_str(), (size_t)n * 2);
            WCHAR z = 0; memcpy((BYTE *)lp + (size_t)n * 2, &z, 2);
            return n;
        }
        char *a = tt_w2acp((const WCHAR *)e->text.c_str(), -1);
        if (!a) return 0;
        int n = (int)strlen(a);
        if (n >= cap) n = cap - 1;
        if (!tt_mem_writable((void *)lp, (size_t)n + 1)) { free(a); return 0; }
        if (n) memcpy((void *)lp, a, (size_t)n);
        ((char *)lp)[n] = 0;
        free(a);
        return n;
    }
    case 0x000E: {                                                                           /* WM_GETTEXTLENGTH */
        if (e->hloc) edit_sync_from_hloc(h, e);
        tt_window *w = tt_window_get(h);
        if (w && w->unicode) return (LRESULT)e->text.size();
        char *a = tt_w2acp((const WCHAR *)e->text.c_str(), -1);
        if (!a) return 0;
        LRESULT n = (LRESULT)strlen(a);
        free(a);
        return n;
    }
    case WM_SETFOCUS_: {
        e->focused = true;
        FN("user32", BOOL (WINAPI *)(HWND, HANDLE, int, int), CreateCaret);
        FN("user32", BOOL (WINAPI *)(HWND), ShowCaret);
        measure mm(h, e);
        if (!multiline(h) && !tt_is_combobox(parent_of(h)) && is_visible(h)) {
            bool st_clr = !enabled(h) || (style_of(h) & ES_READONLY);
            ctl_brush(h, mm.dc, st_clr ? WM_CTLCOLORSTATIC_ : WM_CTLCOLOREDIT_, st_clr ? COLOR_BTNFACE : COLOR_WINDOW);
            if (e->dead) return 0;
        }
        CreateCaret_(h, nullptr, 1, mm.g.line_height());
        ShowCaret_(h);
        caret_update(h, e);
        invalidate(h);
        notify(h, EN_SETFOCUS);
        return 0;
    }
    case WM_KILLFOCUS_: {
        e->focused = false;
        FN("user32", BOOL (WINAPI *)(void), DestroyCaret);
        DestroyCaret_();
        FN("user32", BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect);
        if (InvalidateRect_) InvalidateRect_(h, nullptr, FALSE);
        HWND p = parent_of(h);
        if (tt_is_combobox(p)) {
            bool prev_kf = e->in_killfocus;
            e->in_killfocus = true;
            send(p, 0x0167 /* CBEC_KILLCOMBOFOCUS */, wp, 0);
            if (!e->dead) e->in_killfocus = prev_kf;
        } else notify(h, EN_KILLFOCUS);
        return 0;
    }
    case WM_KEYDOWN_: edit_key(h, e, wp); return 1;   /* Win11 26100: TRUE */
    case WM_CHAR_: edit_char(h, e, wp); return 1;     /* Win11 26100: TRUE */
    case 0x007B: {                                                                           /* WM_CONTEXTMENU */
        if (!e->focused) { set_focus(h); if (e->dead) return 0; }
        FN("user32", HMENU (WINAPI *)(void), CreatePopupMenu);
        FN("user32", BOOL (WINAPI *)(HMENU, UINT, UINT_PTR, const WCHAR *), AppendMenuW);
        FN("user32", BOOL (WINAPI *)(HMENU, UINT, int, int, int, HWND, const RECT *), TrackPopupMenu);
        FN("user32", BOOL (WINAPI *)(HMENU), DestroyMenu);
        if (!CreatePopupMenu_ || !AppendMenuW_ || !TrackPopupMenu_ || !DestroyMenu_) return 0;
        HMENU hm = CreatePopupMenu_();
        if (!hm) return 0;
        tt::UnwindUndo hm_undo(hm, [](void *p) {
            FN("user32", BOOL (WINAPI *)(HMENU), DestroyMenu);
            if (DestroyMenu_) DestroyMenu_((HMENU)p);
        });
        DWORD st = style_of(h);
        bool ro = (st & ES_READONLY) != 0, pw = (st & ES_PASSWORD) != 0;
        bool has_sel = sel_lo(e) != sel_hi(e);
        AppendMenuW_(hm, e->can_undo && !ro ? 0u : 1u, WM_UNDO_, (const WCHAR *)u"&Undo");
        AppendMenuW_(hm, 0x800u, 0, nullptr);
        AppendMenuW_(hm, has_sel && !ro && !pw ? 0u : 1u, WM_CUT_, (const WCHAR *)u"Cu&t");
        AppendMenuW_(hm, has_sel && !pw ? 0u : 1u, WM_COPY_, (const WCHAR *)u"&Copy");
        AppendMenuW_(hm, !ro ? 0u : 1u, WM_PASTE_, (const WCHAR *)u"&Paste");
        AppendMenuW_(hm, has_sel && !ro ? 0u : 1u, WM_CLEAR_, (const WCHAR *)u"&Delete");
        AppendMenuW_(hm, 0x800u, 0, nullptr);
        AppendMenuW_(hm, (sel_lo(e) == 0 && sel_hi(e) == (int)e->text.size()) || e->text.empty() ? 1u : 0u, 0x00B1 /* EM_SETSEL */, (const WCHAR *)u"Select &All");
        int x = (short)LOWORD_(lp), y = (short)HIWORD_(lp);
        if (x == -1 && y == -1) {
            RECT wr = {};
            FN("user32", BOOL (WINAPI *)(HWND, RECT *), GetWindowRect);
            if (GetWindowRect_) GetWindowRect_(h, &wr);
            x = wr.left; y = wr.top;
        }
        UINT cmd = (UINT)TrackPopupMenu_(hm, 0x0100u /* TPM_RETURNCMD */ | 0x0002u, x, y, 0, h, nullptr);
        hm_undo.end();
        DestroyMenu_(hm);
        if (e->dead) return 0;
        if (cmd == 0x00B1) send(h, 0x00B1, 0, -1);
        else if (cmd) send(h, cmd, 0, 0);
        return 0;
    }
    case WM_LBUTTONDOWN_: case WM_LBUTTONDBLCLK_: case WM_MOUSEMOVE_: {
        if (m == WM_MOUSEMOVE_ && !e->mouse) return def(h, m, wp, lp);
        if (m == WM_LBUTTONDOWN_) {
            if (multiline(h)) {
                set_capture(h);
                if (e->dead) return 0;
                e->mouse = true;
                set_focus(h);
                if (e->dead) return 0;
            } else {
                set_focus(h);
                if (e->dead) return 0;
                set_capture(h);
                if (e->dead) return 0;
                e->mouse = true;
            }
        } else if (m == WM_LBUTTONDBLCLK_) {
            set_capture(h);
            if (e->dead) return 0;
            e->mouse = true;
        }
        measure mm(h, e);
        int x = (short)LOWORD_(lp), y = (short)HIWORD_(lp), pos;
        if (multiline(h)) {
            const auto &ls = ensure_lines(h, e, &mm.g);
            int l = e->top_line + (y < 0 ? 0 : y / mm.g.line_height());
            if (l >= (int)ls.size()) l = (int)ls.size() - 1;
            pos = char_at(mm.g, e, h, ls[l], line_end(e->text, ls, l), x - 1 - e->lmargin);
        } else pos = char_at(mm.g, e, h, 0, (int)e->text.size(), x - text_origin(h, e, mm.g));
        if (m == WM_LBUTTONDBLCLK_) set_sel(h, e, word_left(e->text, pos < (int)e->text.size() && is_word(e->text[pos]) ? pos + 1 : pos), word_right(e->text, pos));
        else set_sel(h, e, (m == WM_MOUSEMOVE_ || (wp & 4 /* MK_SHIFT */)) ? e->anchor : pos, pos);
        return 0;
    }
    case WM_LBUTTONUP_: if (e->mouse) { e->mouse = false; release_capture(); } return 0;
    case WM_CAPTURECHANGED_: if ((HWND)lp != h) e->mouse = false; return 0;
    case WM_CUT_: if (sel_lo(e) != sel_hi(e) && !(style_of(h) & (ES_READONLY | ES_PASSWORD))) { send(h, WM_COPY_, 0, 0); if (!e->dead) replace_sel(h, e, u"", true, true); } return 0;
    case WM_COPY_:
        if (sel_lo(e) != sel_hi(e) && !(style_of(h) & ES_PASSWORD)) clipboard_set(h, e->text.substr(sel_lo(e), sel_hi(e) - sel_lo(e)));
        return 0;
    case WM_PASTE_:   /* a single-line edit pastes the first line; EM_REPLACESEL inserts line breaks too (Win11 26100) */
        if (!(style_of(h) & ES_READONLY)) {
            std::u16string s = clipboard_get(h);
            if (e->dead) return 0;
            if (!multiline(h)) { size_t cut = s.find_first_of(u"\r\n"); if (cut != std::u16string::npos) s.resize(cut); }
            if (!s.empty() || sel_lo(e) != sel_hi(e)) replace_sel(h, e, std::move(s), true, true);
        }
        return 0;
    case WM_CLEAR_: if (sel_lo(e) != sel_hi(e) && !(style_of(h) & ES_READONLY)) replace_sel(h, e, u"", true, true); return 0;
    case WM_UNDO_: case 0x00C7: {                                                            /* EM_UNDO */
        if (!e->can_undo) return !multiline(h);   /* a single-line edit answers TRUE all the same (Win11 26100) */
        if (e->undo_pos <= e->text.size() && e->undo_ins_len <= e->text.size() - e->undo_pos) {
            std::u16string cur_ins = e->text.substr(e->undo_pos, e->undo_ins_len);
            e->text.replace(e->undo_pos, e->undo_ins_len, e->undo_del);
            e->undo_ins_len = e->undo_del.size();
            e->undo_del = std::move(cur_ins);
        }
        std::swap(e->anchor, e->undo_anchor); std::swap(e->caret, e->undo_caret);
        int tlen = (int)e->text.size();
        if (e->anchor > tlen) e->anchor = tlen;
        if (e->caret > tlen) e->caret = tlen;
        e->lines_dirty = true;
        changed(h, e, true);
        return TRUE;
    }
    case 0x00B0: {                                                                           /* EM_GETSEL */
        DWORD lo = (DWORD)sel_lo(e), hi = (DWORD)sel_hi(e);
        if (wp) *(DWORD *)wp = lo;
        if (lp) *(DWORD *)lp = hi;
        return lo > 0xFFFF || hi > 0xFFFF ? -1 : MAKELONG_(lo, hi);
    }
    case 0x00B1: {                                                                           /* EM_SETSEL */
        /* both ends unsigned, clamped to the text: -5 is its end (Win11 26100); a start of -1 deselects */
        UINT a = (UINT)wp, c = (UINT)lp, n = (UINT)e->text.size();
        if (a == 0xFFFFFFFFu) { set_sel(h, e, e->caret, e->caret, true); return 1; }
        UINT lo = a < n ? a : n, hi = c < n ? c : n;
        if (lo > hi) std::swap(lo, hi);
        set_sel(h, e, (int)lo, (int)hi, true);
        return 1;
    }
    case 0x00B7: scroll_to_caret(h, e); caret_update(h, e); invalidate(h); return TRUE;    /* EM_SCROLLCARET */
    case 0x00B6:                                                                             /* EM_LINESCROLL: lp lines down */
        if (!multiline(h)) return FALSE;
        scroll_lines(h, e, (int)lp);
        return TRUE;
    case 0x00B5: {                                                                           /* EM_SCROLL */
        if (!multiline(h)) return FALSE;
        int vis = visible_lines(h, e), d;
        switch (wp) { case 0: d = -1; break; case 1: d = 1; break; case 2: d = -vis; break; case 3: d = vis; break; default: return FALSE; }
        int moved = scroll_lines(h, e, d);
        return moved ? MAKELONG_((WORD)(short)moved, TRUE) : 0;
    }
    case 0x0115: {                                                                           /* WM_VSCROLL */
        if (!multiline(h)) return 0;
        int vis = visible_lines(h, e), lines = (int)ensure_lines(h, e).size();
        switch (LOWORD_(wp)) {
        case 0: scroll_lines(h, e, -1); break;                       /* SB_LINEUP */
        case 1: scroll_lines(h, e, 1); break;                        /* SB_LINEDOWN */
        case 2: scroll_lines(h, e, -vis); break;                     /* SB_PAGEUP */
        case 3: scroll_lines(h, e, vis); break;                      /* SB_PAGEDOWN */
        case 4: case 5: scroll_lines(h, e, (int)HIWORD_(wp) - e->top_line); break;   /* SB_THUMBPOSITION, SB_THUMBTRACK */
        case 6: scroll_lines(h, e, -e->top_line); break;             /* SB_TOP */
        case 7: scroll_lines(h, e, lines); break;                    /* SB_BOTTOM */
        default: return 0;
        }
        if (HWND p = parent_of(h)) send(p, 0x0111, (WPARAM)MAKELONG_(id_of(h), 0x602 /* EN_VSCROLL */), (LPARAM)h);
        return 0;
    }
    case 0x020A:                                                                             /* WM_MOUSEWHEEL: three lines a notch */
        if (!multiline(h)) return def(h, m, wp, lp);
        scroll_lines(h, e, -(short)HIWORD_(wp) / 120 * 3);
        return 0;
    case 0x0005: e->lines_dirty = true; vscroll_update(h, e); caret_update(h, e); return 1;  /* WM_SIZE */
    case 0x00B8: return e->modified;                                                         /* EM_GETMODIFY */
    case 0x00B9: e->modified = wp != 0; return 0;                                            /* EM_SETMODIFY */
    case 0x00BA: return multiline(h) ? (LRESULT)ensure_lines(h, e).size() : 1;               /* EM_GETLINECOUNT */
    case 0x00BB: {                                                                           /* EM_LINEINDEX */
        if (!multiline(h)) return 0;   /* any line of a single-line edit starts at 0 (Win11 26100) */
        const auto &ls = ensure_lines(h, e);
        int l = (int)wp == -1 ? line_of(ls, e->caret) : (int)wp;
        return l >= 0 && l < (int)ls.size() ? ls[l] : -1;
    }
    case 0x00C1: {                                                                           /* EM_LINELENGTH */
        if (!multiline(h)) return (LRESULT)e->text.size();
        const auto &ls = ensure_lines(h, e);
        if ((int)wp == -1) {                                                                 /* unselected chars on the selected lines */
            int la = line_of(ls, sel_lo(e)), lb = line_of(ls, sel_hi(e));
            return (sel_lo(e) - ls[la]) + (line_end(e->text, ls, lb) - sel_hi(e));
        }
        int l = line_of(ls, (int)wp);
        return line_end(e->text, ls, l) - ls[l];
    }
    case 0x00BC: {                                                                           /* EM_SETHANDLE */
        if (!multiline(h) || !wp) return 0;
        /* Per Windows/MSDN contract, EM_SETHANDLE never LocalFrees the previous handle (the caller
         * already retrieved & freed it via EM_GETHANDLE); WM_NCDESTROY owns the attached handle. */
        e->hloc = (HANDLE)wp;
        edit_sync_from_hloc(h, e);
        e->anchor = e->caret = 0;
        e->scroll_x = 0; e->top_line = 0;
        e->modified = false; e->can_undo = false; e->undo_del.clear(); e->undo_pos = 0; e->undo_ins_len = 0;
        vscroll_update(h, e);
        caret_update(h, e);
        invalidate(h);
        return 0;
    }
    case 0x00BD: {                                                                           /* EM_GETHANDLE */
        if (!multiline(h)) return 0;
        if (!e->hloc) {
            size_t init_sz = e->hloc_unicode ? (e->text.size() + 1) * sizeof(WCHAR) : std::max<size_t>(e->text.size() + 1, 32);
            e->hloc = tt_LocalAlloc(0x0042 /* LMEM_MOVEABLE | LMEM_ZEROINIT */, init_sz);
            if (!e->hloc) return 0;
            edit_sync_to_hloc(e);
        }
        return (LRESULT)e->hloc;
    }
    case 0x00C2: replace_sel(h, e, from_lparam(h, lp), wp != 0, true); return 1;              /* EM_REPLACESEL */
    case 0x00C4: {                                                                           /* EM_GETLINE */
        if (!lp) return 0;
        int ls0 = 0, le = (int)e->text.size();
        if (multiline(h)) {
            const auto &ls = ensure_lines(h, e);
            if ((int)wp < 0 || (int)wp >= (int)ls.size()) return 0;
            ls0 = ls[wp]; le = line_end(e->text, ls, (int)wp);
        }
        WORD cap = 0;
        if (!tt_peek_copy(&cap, (const void *)lp, sizeof cap)) return 0;
        int n = le - ls0 < cap ? le - ls0 : cap;
        tt_window *w = tt_window_get(h);
        if (w && w->unicode) {
            if (n > 0 && !tt_poke_copy((void *)lp, e->text.c_str() + ls0, (size_t)n * 2)) return 0;
            return n;
        }
        std::u16string s = e->text.substr(ls0, le - ls0);
        char *a = tt_w2acp((const WCHAR *)s.c_str(), -1);
        if (!a) return 0;
        int alen = (int)strlen(a);
        int an = alen < cap ? alen : cap;
        bool ok = an == 0 || tt_poke_copy((void *)lp, a, (size_t)an);
        free(a);
        return ok ? an : 0;
    }
    case 0x00C5: {                                                                           /* EM_(SET)LIMITTEXT */
        UINT lim = (UINT)wp;
        if (multiline(h)) e->limit = lim ? lim : 0xFFFFFFFFu;
        else e->limit = lim && lim < 0x7FFFFFFEu ? lim : 0x7FFFFFFEu;   /* single-line: at most 0x7FFFFFFE (Win11 26100) */
        return 1;
    }
    case 0x00D5: return (LRESULT)e->limit;                                                    /* EM_GETLIMITTEXT */
    case 0x00C6: return e->can_undo;                                                         /* EM_CANUNDO */
    case 0x00CD: e->can_undo = false; e->undo_del.clear(); e->undo_pos = 0; e->undo_ins_len = 0; return 0; /* EM_EMPTYUNDOBUFFER */
    case 0x00CE: return multiline(h) ? e->top_line : 0;                                      /* EM_GETFIRSTVISIBLELINE */
    case 0x00CF: set_style(h, wp ? style_of(h) | ES_READONLY : style_of(h) & ~ES_READONLY); invalidate(h); return TRUE;   /* EM_SETREADONLY */
    case 0x00CC:                                                                             /* EM_SETPASSWORDCHAR */
        e->password = (WCHAR)wp;
        set_style(h, wp ? style_of(h) | ES_PASSWORD : style_of(h) & ~ES_PASSWORD);
        invalidate(h);
        return 1;
    case 0x00D0: e->wordbreak = (void *)lp; return 1;                                         /* EM_SETWORDBREAKPROC (NULL: the default) */
    case 0x00D1: return (LRESULT)e->wordbreak;                                                /* EM_GETWORDBREAKPROC */
    case 0x00D2: return (style_of(h) & ES_PASSWORD) ? e->password : 0;                        /* EM_GETPASSWORDCHAR */
    case 0x00B2: {                                                                           /* EM_GETRECT */
        if (lp && tt_mem_writable((void *)lp, sizeof(RECT))) {
            RECT r = {};
            if (!e->created) {
                r = {};
            } else if (e->has_fmt_rect) {
                r = e->fmt_rect;
            } else {
                client(h, &r);
                if (r.right <= r.left && r.bottom <= r.top) {
                    r = {};
                } else {
                    DWORD st = style_of(h), ex = exstyle_of(h);
                    int b = sys_metric(6 /* SM_CYBORDER */) + 1;
                    int bx = (ex & 0x200 /* WS_EX_CLIENTEDGE */) ? 1 : (st & 0x00800000 /* WS_BORDER */) ? b : 0;
                    int by = bx;
                    measure mm(h, e);
                    int lh = mm.g.line_height();
                    int ch = r.bottom - r.top;
                    int incr = ch - lh;
                    int top = (incr >= 2 * by) ? by : 0;
                    r.left += bx + e->lmargin;
                    r.right -= bx + e->rmargin;
                    r.top = top;
                    if (!multiline(h)) {
                        r.bottom = top + (ch < lh ? ch : lh);
                    } else {
                        int avail = (incr >= 2 * by) ? (ch - 2 * by) : ch;
                        int h_out = avail >= lh ? (avail / lh) * lh : lh;
                        r.bottom = top + h_out;
                    }
                    if (r.right < r.left) r.right = r.left;
                    if (r.bottom < r.top) r.bottom = r.top;
                }
            }
            memcpy((void *)lp, &r, sizeof(RECT));
        }
        return 0;
    }
    case 0x00B3: case 0x00B4: {                                                              /* EM_SETRECT / EM_SETRECTNP */
        if (!multiline(h)) return 0;
        if (lp) {
            if (!tt_mem_readable((const void *)lp, sizeof(RECT))) return 0;
            RECT nr;
            memcpy(&nr, (const void *)lp, sizeof(RECT));
            measure mm(h, e);
            FN("gdi32", BOOL (WINAPI *)(HDC, TEXTMETRICW_ *), GetTextMetricsW);
            TEXTMETRICW_ tm = {};
            GetTextMetricsW_(mm.g.dc, &tm);
            int lh = tm.tmHeight > 0 ? tm.tmHeight : 16;
            int min_w = std::max<int>(tm.tmAveCharWidth > 0 ? tm.tmAveCharWidth * 2 : 12, tm.tmMaxCharWidth);
            if ((nr.right - nr.left) < min_w || (nr.bottom - nr.top) < lh) {
                e->has_fmt_rect = false;
            } else {
                e->fmt_rect = nr;
                e->has_fmt_rect = true;
            }
        } else {
            client(h, &e->fmt_rect);
            e->has_fmt_rect = false;
        }
        e->lines_dirty = true;
        vscroll_update(h, e);
        caret_update(h, e);
        if (m == 0x00B3) invalidate(h);
        return 0;
    }
    case 0x00D3: {                                                                           /* EM_SETMARGINS */
        UINT font_bits = 0;
        if (wp & 1) {
            if (wp == 0xFFFF || LOWORD_(lp) == 0xFFFF) font_bits |= 1;
            else e->lmargin = LOWORD_(lp);
        }
        if (wp & 2) {
            if (wp == 0xFFFF || HIWORD_(lp) == 0xFFFF) font_bits |= 2;
            else e->rmargin = HIWORD_(lp);
        }
        if (font_bits) edit_update_font_margins(h, e, font_bits);
        e->lines_dirty = true;
        vscroll_update(h, e);
        caret_update(h, e);
        invalidate(h);
        return 0;
    }
    case 0x00D4: return MAKELONG_(e->lmargin, e->rmargin);                                   /* EM_GETMARGINS */
    case 0x00D8:                                                                             /* EM_SETIMESTATUS */
        if (wp == 1 /* EMSIS_COMPOSITIONSTRING */) e->ime_status = (UINT)lp & 0xFFFFu;
        return 1;
    case 0x00D9:                                                                             /* EM_GETIMESTATUS */
        return wp == 1 /* EMSIS_COMPOSITIONSTRING */ ? (LRESULT)e->ime_status : 1;
    case 0x010F: {                                                                           /* WM_IME_COMPOSITION */
        if ((e->ime_status & 1u /* EIMES_GETCOMPSTRATONCE */) && (lp & 0x0800 /* GCS_RESULTSTR */)) {
            FN("imm32", HANDLE (WINAPI *)(HWND), ImmGetContext);
            FN("imm32", LONG (WINAPI *)(HANDLE, DWORD, void *, DWORD), ImmGetCompositionStringW);
            FN("imm32", BOOL (WINAPI *)(HWND, HANDLE), ImmReleaseContext);
            if (ImmGetContext_ && ImmGetCompositionStringW_ && ImmReleaseContext_) {
                if (HANDLE himc = ImmGetContext_(h)) {
                    LONG cb = ImmGetCompositionStringW_(himc, 0x0800, nullptr, 0);
                    std::u16string s;
                    if (cb > 0) {
                        s.resize((size_t)cb / 2);
                        LONG got = ImmGetCompositionStringW_(himc, 0x0800, s.data(), (DWORD)(s.size() * 2));
                        s.resize(got > 0 ? (size_t)got / 2 : 0);
                    }
                    ImmReleaseContext_(h, himc);
                    if (!s.empty() && !(style_of(h) & ES_READONLY)) replace_sel(h, e, std::move(s), true, true);
                    return 0;
                }
            }
        }
        return def(h, m, wp, lp);
    }
    case 0x00D6: {                                                                           /* EM_POSFROMCHAR */
        int pos = (int)wp;
        if (pos < 0 || pos >= (int)e->text.size()) return -1;
        measure mm(h, e);
        int y0 = e->has_fmt_rect ? e->fmt_rect.top : ((style_of(h) & 0x00800000u /* WS_BORDER */) ? 1 : 0);
        if (!multiline(h)) return MAKELONG_(text_origin(h, e, mm.g) + x_of(mm.g, e, h, 0, pos), y0);
        const auto &ls = ensure_lines(h, e, &mm.g);
        int l = line_of(ls, pos);
        int x0 = e->has_fmt_rect ? e->fmt_rect.left : 1;
        return MAKELONG_(x0 + e->lmargin + x_of(mm.g, e, h, ls[l], pos), y0 + (l - e->top_line) * mm.g.line_height());
    }
    case 0x00D7: {                                                                           /* EM_CHARFROMPOS */
        measure mm(h, e);
        int x = (short)LOWORD_(lp), y = (short)HIWORD_(lp);
        if (!multiline(h)) return MAKELONG_(char_at(mm.g, e, h, 0, (int)e->text.size(), x - text_origin(h, e, mm.g)), 0);
        const auto &ls = ensure_lines(h, e, &mm.g);
        int l = e->top_line + (y < 0 ? 0 : y / mm.g.line_height());
        if (l >= (int)ls.size()) l = (int)ls.size() - 1;
        return MAKELONG_(char_at(mm.g, e, h, ls[l], line_end(e->text, ls, l), x - 1 - e->lmargin), l);
    }
    case 0x00C3: return 0;                                                                   /* EM_LINESCROLL */
    case 0x00C9: return multiline(h) ? line_of(ensure_lines(h, e), (int)wp == -1 ? e->caret : (int)wp) : 0;   /* EM_LINEFROMCHAR */
    }
    return def(h, m, wp, lp);
}

/* ================================================================== caret */

struct caret_ { HWND hwnd = nullptr; int w = 0, h = 0, x = 0, y = 0, hidden = 0; HANDLE bitmap = nullptr; };
__thread caret_ caret;
UINT blink_ms = 530;

} // namespace

extern WINAPI void tt_imm_caret_changed(void);

/* the calling thread's caret for GetGUIThreadInfo */
bool tt_caret_info(HWND *h, RECT *r, bool *visible)
{
    if (!caret.hwnd) return false;
    *h = caret.hwnd; *r = (RECT){ caret.x, caret.y, caret.x + caret.w, caret.y + caret.h }; *visible = caret.hidden <= 0;
    return true;
}
static WINAPI BOOL tt_CreateCaret(HWND h, HANDLE bmp, int w, int hgt)
{
    tt_window *win = tt_window_get(h);
    if (!win) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (win->thread != tt_ensure_thread()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    caret = caret_();
    caret.hwnd = h; caret.bitmap = bmp; caret.hidden = 1;     /* created hidden, as on Windows */
    caret.w = w ? w : 1; caret.h = hgt ? hgt : 16;
    tt_imm_caret_changed();
    return TRUE;
}
static WINAPI BOOL tt_DestroyCaret(void)
{
    if (!caret.hwnd) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    int x = caret.x, y = caret.y;
    caret = caret_();
    caret.x = x; caret.y = y;   /* GetCaretPos still reads the last position (Win11 26100) */
    tt_imm_caret_changed();
    return TRUE;
}
static WINAPI BOOL tt_SetCaretPos(int x, int y)
{
    if (!caret.hwnd) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    caret.x = x; caret.y = y;
    tt_imm_caret_changed();
    return TRUE;
}
static WINAPI BOOL tt_GetCaretPos(POINT *pt)
{
    NTSTATUS pst = 0;
    if (!pt || !tt_probe_write_range(pt, sizeof *pt, &pst)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    pt->x = caret.x; pt->y = caret.y;                         /* without a caret: the last one's position, at first (0, 0) */
    return TRUE;
}
static WINAPI BOOL tt_HideCaret(HWND h)
{
    if (!caret.hwnd || (h && h != caret.hwnd)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    caret.hidden++;
    return TRUE;
}
static WINAPI BOOL tt_ShowCaret(HWND h)
{
    if (!caret.hwnd || (h && h != caret.hwnd)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (caret.hidden) { caret.hidden--; tt_imm_caret_changed(); }
    return TRUE;
}
static WINAPI UINT tt_GetCaretBlinkTime(void) { return blink_ms; }
/* Win11 26100 accepts 0 (leaving LastError untouched); -1 (INFINITE) means no blinking */
static WINAPI BOOL tt_SetCaretBlinkTime(UINT ms) { blink_ms = ms; return TRUE; }

/* what a program reads as these classes' procedure: thunks in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_stdctrls, (void *)button_proc, (void *)static_proc, (void *)edit_proc)
/* class lookup for controls.cpp's tt_system_class_proc */
WNDPROC tt_stdctrl_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    auto is = [&](const char *s) {
        size_t i = 0;
        for (; s[i] && name[i]; i++) if (tt_downcase16_hot(name[i]) != (wint_t)s[i]) return false;
        return !s[i] && !name[i];
    };
    if (is("button") || is("static") || is("edit")) *wnd_extra = (int)sizeof(void *);
    if (is("button")) { *style = 0x8 /* CS_DBLCLKS */ | 0x80 /* CS_PARENTDC */ | 0x1 | 0x2 /* CS_VREDRAW | CS_HREDRAW */; return (WNDPROC)button_proc; }
    if (is("static")) { *style = 0x8 | 0x80; return (WNDPROC)static_proc; }
    if (is("edit")) { *style = 0x8 | 0x80; return (WNDPROC)edit_proc; }
    return nullptr;
}

static WINAPI LRESULT tt_EditWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp, BOOL fAnsi)
{
    (void)fAnsi;
    return edit_proc(h, m, wp, lp);
}

TT_EXPORTS("user32", stdctrls,
    TT_X(CreateCaret), TT_X(DestroyCaret), TT_X(SetCaretPos), TT_X(GetCaretPos), TT_X(HideCaret), TT_X(ShowCaret),
    TT_X(GetCaretBlinkTime), TT_X(SetCaretBlinkTime), TT_X(EditWndProc))
