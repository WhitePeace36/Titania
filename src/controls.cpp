/*
 * Standard controls (user32), starting with what VCL and installer frameworks rely on:
 *   - LISTBOX (and ComboLBox): items with strings and item data, single/multiple/extended selection,
 *     sorting, owner-draw (fixed and variable: WM_MEASUREITEM / WM_DRAWITEM / WM_DELETEITEM to the
 *     parent), LBS_NODATA counts, top index and scrolling, keyboard and mouse selection with LBN_*
 *     notifications, plain painting of string items.
 *
 * System classes are registered lazily by user32 (tt_system_class_proc): CreateWindow("LISTBOX")
 * and GetClassInfo(0, "LISTBOX") (used for superclassing) both see the real window procedure.
 * Messages arrive unconverted; a listbox created by an ANSI window/class takes char strings.
 */
#include "titania.h"
#include "nls.h"
#include "user.h"
#include "xwindow.h"
#include "controls_ref.h"
#include <wctype.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include <new>

#define LOWORD(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))
#define MAKEWPARAM(a, b) ((WPARAM)(DWORD)MAKELONG(a, b))
template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define U32(T, n) using n##_t = T; static n##_t n##_ = nullptr; if (!n##_) n##_ = api<n##_t>("user32", #n)

typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
static LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return tt_send_raw(h, m, w, l); }   /* untranslated: the strings are in the windows' own kind (c->unicode / w->unicode) */
static void invalidate(HWND h) { U32(BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect); if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE); }

/* ------------------------------------------------------------------ scroll bars (scrollbar.cpp) */

#define SB_VERT 1
#define SIF_RANGE 0x1
#define SIF_PAGE 0x2
#define SIF_POS 0x4
typedef struct { UINT cbSize, fMask; int nMin, nMax; UINT nPage; int nPos, nTrackPos; } SCROLLINFO_;
static int tt_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL redraw) { U32(int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL), SetScrollInfo); return SetScrollInfo_(h, bar, si, redraw); }
void tt_scroll_forget(HWND h);

/* ------------------------------------------------------------------ list box */

#define LB_OKAY 0
#define LB_ERR (-1)
#define LBS_NOTIFY 0x1
#define LBS_SORT 0x2
#define LBS_NOREDRAW 0x4
#define LBS_MULTIPLESEL 0x8
#define LBS_OWNERDRAWFIXED 0x10
#define LBS_OWNERDRAWVARIABLE 0x20
#define LBS_HASSTRINGS 0x40
#define LBS_EXTENDEDSEL 0x800
#define LBS_NODATA 0x2000
#define LBS_NOSEL 0x4000
#define LBN_SELCHANGE 1
#define LBN_DBLCLK 2
#define LBN_SETFOCUS 4
#define LBN_KILLFOCUS 5
#define ODT_LISTBOX 2
#define ODA_DRAWENTIRE 1
#define ODS_SELECTED 1
#define ODS_DISABLED 4
#define ODS_FOCUS 0x10

typedef struct { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; } MEASUREITEMSTRUCT_;
typedef struct { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; } DRAWITEMSTRUCT_;
typedef struct { UINT CtlType, CtlID, itemID; HWND hwndItem; ULONG_PTR itemData; } DELETEITEMSTRUCT_;
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT_;
typedef struct { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang,
                 tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar; BYTE tmItalic, tmUnderlined,
                 tmStruckOut, tmPitchAndFamily, tmCharSet; } TEXTMETRICW_;

namespace {
struct lb_item { std::u16string text; ULONG_PTR data = 0; int height = 0; bool sel = false; };
struct listbox : tt::ctl_base {
    HWND hwnd, parent;
    DWORD style;
    UINT id;
    bool ansi;
    std::vector<lb_item> items;
    int nodata_count = 0;          /* LBS_NODATA: items exist only as a count */
    int cur = -1, anchor = -1, caret = -1, top = 0;
    int item_height = 16;
    HANDLE font = nullptr;
    bool focused = false, redraw = true;
    int locale = 0x409;
};
}
static pthread_mutex_t lb_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, listbox *> lb_map;
using lb_ref = tt::CtlRef<listbox>;
static lb_ref lb_get(HWND h)
{
    tt::ScopedLock l(lb_lock);
    auto it = lb_map.find(h);
    if (it == lb_map.end()) return {};
    return lb_ref(it->second);
}
void tt_listbox_forget(HWND h)
{
    listbox *b = nullptr;
    {
        tt::ScopedLock l(lb_lock);
        auto it = lb_map.find(h);
        if (it == lb_map.end()) return;
        b = it->second;
        b->dead = true;
        lb_map.erase(it);
    }
    tt::ctl_release(b);
}
static bool lb_alive(HWND h, const listbox *b)
{
    if (!b || b->dead) return false;
    tt::ScopedLock l(lb_lock);
    auto it = lb_map.find(h);
    return it != lb_map.end() && it->second == b;
}

static bool owner_draw(const listbox *b) { return b->style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE); }
static bool has_strings(const listbox *b) { return !owner_draw(b) || (b->style & LBS_HASSTRINGS); }
static bool multi(const listbox *b) { return !(b->style & LBS_NOSEL) && (b->style & (LBS_MULTIPLESEL | LBS_EXTENDEDSEL)); }
static int count(const listbox *b) { return (b->style & LBS_NODATA) && owner_draw(b) && !has_strings(b) ? b->nodata_count : (int)b->items.size(); }

static std::u16string from_param(const listbox *b, LPARAM lp)
{
    if (!lp) return u"";
    if (!b->ansi) return std::u16string((const char16_t *)lp);
    WCHAR *w = tt_acp2w((const char *)lp, -1);   /* an ANSI list box: the ANSI code page */
    std::u16string s((const char16_t *)w);
    free(w);
    return s;
}
static int text_out(const listbox *b, const std::u16string &s, LPARAM lp)
{
    if (b->ansi) {
        char *u = tt_w2acp((const WCHAR *)s.c_str(), -1);
        size_t n = strlen(u);
        if (lp) memcpy((char *)lp, u, n + 1);
        free(u);
        return (int)n;
    }
    if (lp) memcpy((void *)lp, s.c_str(), (s.size() + 1) * 2);
    return (int)s.size();
}
static int text_len(const listbox *b, const std::u16string &s)
{
    if (!b->ansi) return (int)s.size();
    char *u = tt_w2acp((const WCHAR *)s.c_str(), -1);
    int n = (int)strlen(u);
    free(u);
    return n;
}
static int ci_compare(const std::u16string &a, const std::u16string &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        wint_t x = tt_downcase16_hot(a[i]), y = tt_downcase16_hot(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() == b.size() ? 0 : a.size() < b.size() ? -1 : 1;
}
static bool prefix_match(const std::u16string &item, const std::u16string &p)
{
    if (p.size() > item.size()) return false;
    for (size_t i = 0; i < p.size(); i++) if (tt_downcase16_hot(item[i]) != tt_downcase16_hot(p[i])) return false;
    return true;
}

static void client_rect(HWND h, RECT *r) { U32(BOOL (WINAPI *)(HWND, RECT *), GetClientRect); *r = {}; if (GetClientRect_) GetClientRect_(h, r); }
static void redraw(listbox *b) { if (b->redraw && !(b->style & LBS_NOREDRAW)) invalidate(b->hwnd); }
static int height_of(const listbox *b, int i)
{
    if ((b->style & LBS_OWNERDRAWVARIABLE) && i >= 0 && i < (int)b->items.size() && b->items[i].height > 0) return b->items[i].height;
    return b->item_height;
}
static int visible_rows(const listbox *b)
{
    RECT r; client_rect(b->hwnd, &r);
    int h = r.bottom - r.top, n = 0, y = 0;
    for (int i = b->top; i < count(b) && y < h; i++, n++) y += height_of(b, i);
    if (!n) n = b->item_height > 0 ? (h + b->item_height - 1) / b->item_height : 1;
    return n > 0 ? n : 1;
}
static void update_scroll(listbox *b)
{
    SCROLLINFO_ si = { sizeof si, SIF_RANGE | SIF_PAGE | SIF_POS, 0, count(b) ? count(b) - 1 : 0, (UINT)visible_rows(b), b->top, 0 };
    tt_SetScrollInfo(b->hwnd, SB_VERT, &si, TRUE);
}
static void set_top(listbox *b, int top)
{
    int n = count(b), rows = visible_rows(b), hi = n - rows;
    if (hi < 0) hi = 0;
    if (top > hi) top = hi;
    if (top < 0) top = 0;
    if (top != b->top) { b->top = top; redraw(b); }
    update_scroll(b);
}
static void ensure_visible(listbox *b, int i)
{
    if (i < 0) return;
    if (i < b->top) set_top(b, i);
    else { int rows = visible_rows(b); if (i >= b->top + rows) set_top(b, i - rows + 1); }
}
static bool item_rect(const listbox *b, int i, RECT *out)
{
    RECT c; client_rect(b->hwnd, &c);
    int y = 0;
    if (i >= b->top) for (int k = b->top; k < i; k++) y += height_of(b, k);
    else for (int k = i; k < b->top; k++) y -= height_of(b, k);
    *out = { c.left, y, c.right, y + height_of(b, i) };
    return i >= 0 && i < count(b);
}
static int item_at(const listbox *b, int y)
{
    if (y < 0) return b->top > 0 ? b->top - 1 : 0;
    int yy = 0;
    for (int i = b->top; i < count(b); i++) { int h = height_of(b, i); if (y < yy + h) return i; yy += h; }
    return count(b) ? count(b) - 1 : -1;
}
static void notify(listbox *b, int code)
{
    if (!(b->style & LBS_NOTIFY) || !b->parent) return;
    send(b->parent, 0x0111 /* WM_COMMAND */, MAKEWPARAM(b->id, code), (LPARAM)b->hwnd);
}
static void measure(listbox *b, int i)
{
    if (!owner_draw(b) || !b->parent) return;
    MEASUREITEMSTRUCT_ mi = { ODT_LISTBOX, b->id, (UINT)i, 0, (UINT)b->item_height, i >= 0 && i < (int)b->items.size() ? b->items[i].data : 0 };
    if (has_strings(b) && i >= 0 && i < (int)b->items.size()) mi.itemData = (ULONG_PTR)b->items[i].data;
    send(b->parent, 0x002C /* WM_MEASUREITEM */, b->id, (LPARAM)&mi);
    if (b->dead) return;
    if (i < 0) { if (mi.itemHeight) b->item_height = (int)mi.itemHeight; }
    else if (i < (int)b->items.size()) b->items[i].height = (int)(mi.itemHeight ? mi.itemHeight : (UINT)b->item_height);
}
static void delete_notify_item(HWND hw, HWND par, UINT id, bool od, int i, ULONG_PTR data)
{
    if (!par || (!od && !data)) return;
    DELETEITEMSTRUCT_ di = { ODT_LISTBOX, id, (UINT)i, hw, data };
    send(par, 0x002D /* WM_DELETEITEM */, id, (LPARAM)&di);
}
static int insert(listbox *b, int at, LPARAM lp, bool sorted)
{
    lb_item it;
    if (has_strings(b)) it.text = from_param(b, lp); else it.data = (ULONG_PTR)lp;
    int n = (int)b->items.size();
    if (sorted && (b->style & LBS_SORT)) {
        at = 0;
        if (has_strings(b)) { while (at < n && ci_compare(b->items[at].text, it.text) <= 0) at++; }
        else at = n;   /* owner-draw without strings would ask WM_COMPAREITEM; append */
    } else if (at > n) return LB_ERR;   /* past the end (Windows); -1 appends */
    else if (at < 0) at = n;
    b->items.insert(b->items.begin() + at, it);
    if ((b->style & LBS_NODATA) && owner_draw(b) && !has_strings(b)) b->nodata_count = (int)b->items.size();
    if (b->cur >= at) b->cur++;
    if (b->caret >= at) b->caret++;
    if (b->anchor >= at) b->anchor++;
    if (b->style & LBS_OWNERDRAWVARIABLE) {
        measure(b, at);
        if (b->dead) return LB_ERR;
    }
    update_scroll(b);
    redraw(b);
    HWND hw = b->hwnd;
    U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
    if (NotifyWinEvent_) NotifyWinEvent_(0x8000 /* EVENT_OBJECT_CREATE */, hw, -4 /* OBJID_CLIENT */, at + 1);
    return at;
}
static void select_only(listbox *b, int i)
{
    for (auto &it : b->items) it.sel = false;
    if (i >= 0 && i < (int)b->items.size()) b->items[i].sel = true;
}
static int set_cur(listbox *b, int i, bool by_user)
{
    if (b->style & LBS_NOSEL) return LB_ERR;
    if (i < -1 || i >= count(b)) i = -1;
    if (!multi(b)) { b->cur = i; select_only(b, i); }
    b->caret = i; if (i >= 0) b->anchor = i;
    ensure_visible(b, i);
    redraw(b);
    if (by_user) notify(b, LBN_SELCHANGE);
    return i < 0 && !by_user ? LB_ERR : i;
}

static void paint(listbox *b)
{
    U32(HDC (WINAPI *)(HWND, PAINTSTRUCT_ *), BeginPaint);
    U32(BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *), EndPaint);
    U32(int (WINAPI *)(HDC, const RECT *, HANDLE), FillRect);
    U32(HANDLE (WINAPI *)(int), GetSysColorBrush);
    U32(DWORD (WINAPI *)(int), GetSysColor);
    U32(int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT), DrawTextW);
    U32(BOOL (WINAPI *)(HDC, const RECT *), DrawFocusRect);
    typedef DWORD (WINAPI *col_t)(HDC, DWORD);
    col_t SetTextColor_ = api<col_t>("gdi32", "SetTextColor"), SetBkColor_ = api<col_t>("gdi32", "SetBkColor");
    typedef int (WINAPI *mode_t)(HDC, int);
    mode_t SetBkMode_ = api<mode_t>("gdi32", "SetBkMode");
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    sel_t SelectObject_ = api<sel_t>("gdi32", "SelectObject");
    if (!BeginPaint_ || !EndPaint_) return;
    PAINTSTRUCT_ ps;
    HDC dc = BeginPaint_(b->hwnd, &ps);
    if (!dc) return;
    RECT c; client_rect(b->hwnd, &c);
    typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
    if (icr_t IntersectClipRect_ = api<icr_t>("gdi32", "IntersectClipRect")) IntersectClipRect_(dc, c.left, c.top, c.right, c.bottom);
    HANDLE old_font = b->font && SelectObject_ ? SelectObject_(dc, b->font) : nullptr;
    /* background: the parent (or self if parentless, as on Windows) may supply a brush via WM_CTLCOLORLISTBOX */
    HANDLE bg = (HANDLE)send(b->parent ? b->parent : b->hwnd, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd);
    if (b->dead) { if (old_font && SelectObject_) SelectObject_(dc, old_font); EndPaint_(b->hwnd, &ps); return; }
    if (!bg && GetSysColorBrush_) bg = GetSysColorBrush_(5 /* COLOR_WINDOW */);
    if (FillRect_ && bg) FillRect_(dc, &c, bg);
    tt_window *w = tt_window_get(b->hwnd);
    bool disabled = w && !w->enabled;
    int y = 0;
    for (int i = b->top; i < count(b) && y < c.bottom; i++) {
        int h = height_of(b, i);
        RECT r = { c.left, y, c.right, y + h };
        bool sel = multi(b) ? (i < (int)b->items.size() && b->items[i].sel) : i == b->cur;
        bool foc = b->focused && i == (multi(b) ? b->caret : b->cur);
        if (owner_draw(b)) {
            DRAWITEMSTRUCT_ di = { ODT_LISTBOX, b->id, (UINT)i, ODA_DRAWENTIRE, (UINT)((sel ? ODS_SELECTED : 0) | (foc ? ODS_FOCUS : 0) | (disabled ? ODS_DISABLED : 0)),
                                   b->hwnd, dc, r, i < (int)b->items.size() ? b->items[i].data : 0 };
            if (b->parent) send(b->parent, 0x002B /* WM_DRAWITEM */, b->id, (LPARAM)&di);
            if (b->dead) break;
        } else if (i < (int)b->items.size()) {
            if (sel && FillRect_ && GetSysColorBrush_) FillRect_(dc, &r, GetSysColorBrush_(13 /* COLOR_HIGHLIGHT */));
            if (SetBkMode_) SetBkMode_(dc, 1 /* TRANSPARENT */);
            if (SetTextColor_ && GetSysColor_) SetTextColor_(dc, GetSysColor_(disabled ? 17 /* GRAYTEXT */ : sel ? 14 /* HIGHLIGHTTEXT */ : 8 /* WINDOWTEXT */));
            RECT tr = r; tr.left += 2;
            if (DrawTextW_) DrawTextW_(dc, (LPCWSTR)b->items[i].text.c_str(), (int)b->items[i].text.size(), &tr, 0x24 /* DT_SINGLELINE|DT_VCENTER */ | 0x800 /* DT_NOPREFIX */);
            if (foc && DrawFocusRect_) DrawFocusRect_(dc, &r);
        }
        y += h;
    }
    (void)SetBkColor_;
    if (old_font && SelectObject_) SelectObject_(dc, old_font);
    EndPaint_(b->hwnd, &ps);
}
static void font_height(listbox *b)
{
    if (owner_draw(b)) return;
    U32(HDC (WINAPI *)(HWND), GetDC);
    U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
    typedef BOOL (WINAPI *tm_t)(HDC, TEXTMETRICW_ *);
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    tm_t tm = api<tm_t>("gdi32", "GetTextMetricsW");
    sel_t so = api<sel_t>("gdi32", "SelectObject");
    if (!GetDC_ || !tm) return;
    HDC dc = GetDC_(b->hwnd);
    if (!dc) return;
    HANDLE old = b->font && so ? so(dc, b->font) : nullptr;
    TEXTMETRICW_ m = {};
    if (tm(dc, &m) && m.tmHeight > 0) b->item_height = m.tmHeight;
    if (old && so) so(dc, old);
    if (ReleaseDC_) ReleaseDC_(b->hwnd, dc);
}
static void select_range(listbox *b, int a, int z, bool on)
{
    if (a > z) { int t = a; a = z; z = t; }
    for (int i = a < 0 ? 0 : a; i <= z && i < (int)b->items.size(); i++) b->items[i].sel = on;
}
static void click(listbox *b, int i, WPARAM keys, bool from_key = false)
{
    if (i < 0) return;
    if (multi(b)) {
        if (b->style & LBS_EXTENDEDSEL) {
            if ((keys & 0x4 /* MK_SHIFT */) && b->anchor >= 0) { if (!(keys & 0x8)) select_only(b, -1); select_range(b, b->anchor, i, true); }
            else if (keys & 0x8 /* MK_CONTROL */) { if (i < (int)b->items.size()) b->items[i].sel = !b->items[i].sel; b->anchor = i; }
            else { select_only(b, i); b->anchor = i; }
            b->caret = i;
        } else {
            /* LBS_MULTIPLESEL: click toggles and updates anchor; arrow key moves caret only */
            if (!from_key) {
                if (i < (int)b->items.size()) b->items[i].sel = !b->items[i].sel;
                b->anchor = i;
            }
            b->caret = i;
        }
    } else {
        b->cur = i;
        if (!(b->style & LBS_NOSEL)) select_only(b, i);
        b->caret = i;
        b->anchor = i;
    }
    ensure_visible(b, i);
    redraw(b);
    if (!(b->style & LBS_NOSEL)) notify(b, LBN_SELCHANGE);
}

static LRESULT listbox_msg(listbox *b, UINT m, WPARAM wp, LPARAM lp)
{
    int n = count(b);
    bool valid = (int)wp >= 0 && (int)wp < n;
    switch (m) {
    case 0x0180: return insert(b, -1, lp, true);                                   /* LB_ADDSTRING */
    case 0x0181: return insert(b, (int)wp, lp, false);                             /* LB_INSERTSTRING */
    case 0x0182: {                                                                 /* LB_DELETESTRING */
        int idx = (int)wp;
        if (!valid || idx >= (int)b->items.size()) return LB_ERR;
        HWND hw = b->hwnd, par = b->parent; UINT id = b->id; bool od = owner_draw(b);
        ULONG_PTR data = b->items[(size_t)idx].data;
        b->items.erase(b->items.begin() + idx);
        if ((b->style & LBS_NODATA) && owner_draw(b) && !has_strings(b)) b->nodata_count = (int)b->items.size();
        if (b->cur == idx) b->cur = -1; else if (b->cur > idx) b->cur--;
        if (b->caret >= idx && b->caret > 0) b->caret--;
        if (b->anchor >= (int)b->items.size()) b->anchor = (int)b->items.size() - 1;
        delete_notify_item(hw, par, id, od, idx, data);
        if (!lb_alive(hw, b)) return LB_ERR;
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_) {
            NotifyWinEvent_(0x8001 /* EVENT_OBJECT_DESTROY */, hw, -4 /* OBJID_CLIENT */, idx + 1);
            if (!lb_alive(hw, b)) return LB_ERR;
        }
        if (b->items.empty()) {
            send(hw, 0x0184 /* LB_RESETCONTENT */, 0, 0);
            if (!lb_alive(hw, b)) return LB_ERR;
            return 0;
        }
        set_top(b, b->top);
        redraw(b);
        return (LRESULT)b->items.size();
    }
    case 0x0184: {                                                                 /* LB_RESETCONTENT */
        std::vector<lb_item> old;
        old.swap(b->items);
        b->nodata_count = 0; b->cur = b->caret = b->anchor = -1; b->top = 0;
        HWND hw = b->hwnd, par = b->parent; UINT id = b->id; bool od = owner_draw(b);
        for (int i = 0; i < (int)old.size(); i++) {
            delete_notify_item(hw, par, id, od, i, old[i].data);
            if (!lb_alive(hw, b)) return 0;
        }
        update_scroll(b); redraw(b);
        return 0;
    }
    case 0x0185:                                                                   /* LB_SETSEL (wp: on, lp: index or -1) */
        if (!multi(b)) return LB_ERR;
        if ((int)lp == -1) { for (auto &it : b->items) it.sel = wp != 0; }
        else if ((int)lp >= 0 && (int)lp < (int)b->items.size()) { b->items[(int)lp].sel = wp != 0; b->caret = (int)lp; if (wp) b->anchor = (int)lp; }
        else return LB_ERR;
        redraw(b);
        return 0;
    case 0x0186:                                                                   /* LB_SETCURSEL */
        if (multi(b)) return LB_ERR;
        if ((int)wp < -1 || (int)wp >= n) return LB_ERR;   /* out of range: the selection stays (Win11 26100) */
        return set_cur(b, (int)wp, false);
    case 0x0187:                                                                   /* LB_GETSEL */
        if (!valid) return LB_ERR;
        if (multi(b)) return (int)wp < (int)b->items.size() && b->items[(int)wp].sel;
        return (int)wp == b->cur;
    case 0x0188: return multi(b) ? (b->caret >= 0 ? b->caret : 0) : b->cur;        /* LB_GETCURSEL */
    case 0x0189:                                                                   /* LB_GETTEXT */
        if (!valid || (int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        if (!has_strings(b)) { if (lp && tt_mem_writable((void *)lp, sizeof(ULONG_PTR))) *(ULONG_PTR *)lp = b->items[(int)wp].data; return sizeof(ULONG_PTR); }
        return text_out(b, b->items[(int)wp].text, lp);
    case 0x018A:                                                                   /* LB_GETTEXTLEN */
        if (!valid || (int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        return has_strings(b) ? text_len(b, b->items[(int)wp].text) : (LRESULT)sizeof(ULONG_PTR);
    case 0x018B: return n;                                                         /* LB_GETCOUNT */
    case 0x018F: case 0x01A2: case 0x018C: {                                       /* LB_FINDSTRING / LB_FINDSTRINGEXACT / LB_SELECTSTRING */
        if (!n) return LB_ERR;
        int start = (int)wp < -1 || (int)wp >= n ? -1 : (int)wp;
        std::u16string key = has_strings(b) ? from_param(b, lp) : u"";
        if (has_strings(b) && key.empty()) return LB_ERR;   /* an empty string finds nothing (Win11 26100) */
        for (int k = 1; k <= n; k++) {
            int i = (start + k) % n;
            if (i >= (int)b->items.size()) continue;
            bool hit = has_strings(b) ? (m == 0x01A2 ? !ci_compare(b->items[i].text, key) : prefix_match(b->items[i].text, key))
                                      : b->items[i].data == (ULONG_PTR)lp;
            if (!hit) continue;
            if (m == 0x018C) { if (multi(b)) { b->items[i].sel = true; b->caret = i; redraw(b); } else set_cur(b, i, false); }
            return i;
        }
        return LB_ERR;
    }
    case 0x018E: return b->top;                                                    /* LB_GETTOPINDEX */
    case 0x0197: if ((int)wp < 0 || ((int)wp >= n && n)) return LB_ERR; set_top(b, (int)wp); return 0;   /* LB_SETTOPINDEX */
    case 0x0190: {                                                                 /* LB_GETSELCOUNT */
        if (!multi(b)) return LB_ERR;
        int k = 0; for (auto &it : b->items) k += it.sel;
        return k;
    }
    case 0x0191: {                                                                 /* LB_GETSELITEMS */
        if (!multi(b)) return LB_ERR;
        int k = 0;
        for (auto &it : b->items) if (it.sel && k < (int)wp) k++;
        if (k && (!lp || !tt_mem_writable((void *)lp, (size_t)k * sizeof(int)))) return LB_ERR;
        k = 0;
        for (int i = 0; i < (int)b->items.size() && k < (int)wp; i++) if (b->items[i].sel) ((int *)lp)[k++] = i;
        return k;
    }
    case 0x0183: case 0x019B: {                                                    /* LB_SELITEMRANGEEX / LB_SELITEMRANGE */
        if (!multi(b)) return LB_ERR;
        if (m == 0x019B) select_range(b, LOWORD(lp), HIWORD(lp), wp != 0);
        else if ((int)lp >= (int)wp) select_range(b, (int)wp, (int)lp, true);
        else select_range(b, (int)lp, (int)wp, false);
        redraw(b);
        return 0;
    }
    case 0x0192: return TRUE;                                                      /* LB_SETTABSTOPS */
    case 0x0193: return 0;                                                         /* LB_GETHORIZONTALEXTENT */
    case 0x0194: case 0x0195: return 0;                                            /* LB_SETHORIZONTALEXTENT / LB_SETCOLUMNWIDTH */
    case 0x0198: {                                                                 /* LB_GETITEMRECT */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT)) || (int)wp < 0 || ((int)wp >= n && n)) return LB_ERR;
        item_rect(b, (int)wp, (RECT *)lp);
        return 0;
    }
    case 0x0199:                                                                   /* LB_GETITEMDATA */
        if (!valid) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        return (int)wp < (int)b->items.size() ? (LRESULT)b->items[(int)wp].data : 0;
    case 0x019A:                                                                   /* LB_SETITEMDATA */
        if ((int)wp == -1) { for (auto &it : b->items) it.data = (ULONG_PTR)lp; return 0; }
        if (!valid || (int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        b->items[(int)wp].data = (ULONG_PTR)lp;
        return 0;
    case 0x019C: if (!valid) return LB_ERR; b->anchor = (int)wp; return 0;         /* LB_SETANCHORINDEX */
    case 0x019D: return b->anchor;                                                 /* LB_GETANCHORINDEX */
    case 0x019E: if (!valid) return LB_ERR; b->caret = (int)wp; ensure_visible(b, (int)wp); redraw(b); return 0;   /* LB_SETCARETINDEX */
    case 0x019F: return b->caret >= 0 ? b->caret : 0;                              /* LB_GETCARETINDEX */
    case 0x01A0:                                                                   /* LB_SETITEMHEIGHT */
        if (LOWORD(lp) == 0 || LOWORD(lp) > 255) return LB_ERR;
        if ((b->style & LBS_OWNERDRAWVARIABLE) && (int)wp >= 0 && (int)wp < (int)b->items.size()) b->items[(int)wp].height = LOWORD(lp);
        else b->item_height = LOWORD(lp);
        update_scroll(b); redraw(b);
        return 0;
    case 0x01A1:                                                                   /* LB_GETITEMHEIGHT */
        if ((b->style & LBS_OWNERDRAWVARIABLE) && n && !valid) return LB_ERR;
        return height_of(b, (int)wp);
    case 0x01A5: { int o = b->locale; b->locale = (int)wp; return o; }            /* LB_SETLOCALE */
    case 0x01A6: return b->locale;                                                 /* LB_GETLOCALE */
    case 0x01A7:                                                                   /* LB_SETCOUNT (LBS_NODATA) */
        if (!(b->style & LBS_NODATA) || has_strings(b)) return LB_ERR;
        b->nodata_count = (int)wp; update_scroll(b); redraw(b);
        return 0;
    case 0x01A8:                                                                   /* LB_INITSTORAGE */
        if (wp > 0x1000000) return -2;   /* LB_ERRSPACE (bug: a huge count std::terminate'd in reserve) */
        b->items.reserve(b->items.size() + std::min<WPARAM>(wp, 0x10000)); return (LRESULT)(b->items.size() + wp);   /* a hint */
    case 0x01A9: {                                                                 /* LB_ITEMFROMPOINT */
        int y = (short)HIWORD(lp), i = item_at(b, y);
        RECT c; client_rect(b->hwnd, &c);
        bool outside = y < 0 || y >= c.bottom || (short)LOWORD(lp) < 0 || (short)LOWORD(lp) >= c.right;
        return MAKELONG(i < 0 ? 0 : i, outside ? 1 : 0);
    }
    case 0x01B2: return 1;                                                         /* LB_GETLISTBOXINFO: items per column */
    }
    return -2;   /* not a list box message */
}

typedef LRESULT (WINAPI *defproc_t)(HWND, UINT, WPARAM, LPARAM);
extern "C" void tt_set_real_class(HWND h, const char *cls);
static LRESULT WINAPI listbox_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    U32(defproc_t, DefWindowProcW);
    lb_ref br = lb_get(h);
    listbox *b = br.get();
    if (!b) {
        if (m != 0x0081 /* WM_NCCREATE */ && m != 0x0001 /* WM_CREATE */) return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
        tt_set_real_class(h, "ListBox");
        tt_window *w = tt_window_get(h);
        b = new (std::nothrow) listbox();
        if (!b) return m == 0x0081 ? FALSE : -1;
        b->hwnd = h;
        b->parent = w ? w->parent : nullptr;
        b->style = w ? w->style : 0;
        b->id = w ? (UINT)w->id : 0;
        b->ansi = w && !w->unicode;
        if ((b->style & LBS_OWNERDRAWVARIABLE) && (b->style & LBS_OWNERDRAWFIXED)) b->style &= ~LBS_OWNERDRAWVARIABLE;
        if (b->style & LBS_EXTENDEDSEL) b->style &= ~LBS_MULTIPLESEL;
        b->refs = 2;   /* 1 for lb_map, 1 for local br */
        { tt::ScopedLock l(lb_lock); lb_map[h] = b; }
        br = lb_ref(b, lb_ref::adopt_t{});
        font_height(b);
        if (b->style & LBS_OWNERDRAWFIXED) {
            measure(b, -1);
            if (b->dead) return m == 0x0081 ? FALSE : -1;
        }
    }
    if (m >= 0x0180 && m <= 0x01B2) {
        if (tt_window *w = tt_window_get(h)) {
            constexpr DWORD frozen = LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS | LBS_NODATA |
                                     LBS_MULTIPLESEL | LBS_EXTENDEDSEL | LBS_NOSEL;
            b->style = (b->style & frozen) | (w->style & ~frozen);
        }
        LRESULT r = listbox_msg(b, m, wp, lp);
        if (r != -2 || m == 0x01A8) return r;   /* LB_INITSTORAGE's -2 is LB_ERRSPACE, not "unhandled" */
    }
    switch (m) {
    case 0x0081: return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : TRUE;    /* WM_NCCREATE */
    case 0x0001: return 0;                                                         /* WM_CREATE */
    case 0x000F: paint(b); return 0;                                               /* WM_PAINT */
    case 0x0014: return 1;                                                         /* WM_ERASEBKGND: painted with the items */
    case 0x0030: b->font = (HANDLE)wp; font_height(b); if (lp) redraw(b); return 0;  /* WM_SETFONT */
    case 0x0031: return (LRESULT)b->font;                                          /* WM_GETFONT */
    case 0x000B: b->redraw = wp != 0; if (wp) redraw(b); return 0;                 /* WM_SETREDRAW */
    case 0x0005: set_top(b, b->top); return 0;                                     /* WM_SIZE */
    case 0x0087: return 0x0001 | 0x0080 /* DLGC_WANTARROWS | DLGC_WANTCHARS */;    /* WM_GETDLGCODE */
    case 0x0007: b->focused = true; redraw(b); notify(b, LBN_SETFOCUS); return 0;   /* WM_SETFOCUS */
    case 0x0008: b->focused = false; redraw(b); notify(b, LBN_KILLFOCUS); return 0; /* WM_KILLFOCUS */
    case 0x0201: {                                                                 /* WM_LBUTTONDOWN */
        U32(HWND (WINAPI *)(HWND), SetFocus);
        if (SetFocus_) SetFocus_(h);
        if (!lb_alive(h, b)) return 0;
        click(b, item_at(b, (short)HIWORD(lp)), wp);
        return 0;
    }
    case 0x0203: notify(b, LBN_DBLCLK); return 0;                                  /* WM_LBUTTONDBLCLK */
    case 0x020A: {                                                                 /* WM_MOUSEWHEEL */
        int d = (short)HIWORD(wp);
        set_top(b, b->top - d / 120 * 3);
        return 0;
    }
    case 0x0115: {                                                                 /* WM_VSCROLL */
        int rows = visible_rows(b);
        switch (LOWORD(wp)) {
        case 0: set_top(b, b->top - 1); break;                                     /* SB_LINEUP */
        case 1: set_top(b, b->top + 1); break;                                     /* SB_LINEDOWN */
        case 2: set_top(b, b->top - rows); break;                                  /* SB_PAGEUP */
        case 3: set_top(b, b->top + rows); break;                                  /* SB_PAGEDOWN */
        case 4: case 5: set_top(b, HIWORD(wp)); break;                             /* SB_THUMBPOSITION / THUMBTRACK */
        case 6: set_top(b, 0); break;                                              /* SB_TOP */
        case 7: set_top(b, count(b)); break;                                       /* SB_BOTTOM */
        }
        return 0;
    }
    case 0x0100: {                                                                 /* WM_KEYDOWN */
        int cur = multi(b) ? b->caret : b->cur, nn = count(b), rows = visible_rows(b), to = cur;
        switch (wp) {
        case 0x26: to = cur - 1; break;                                            /* VK_UP */
        case 0x28: to = cur + 1; break;                                            /* VK_DOWN */
        case 0x21: to = cur - rows; break;                                         /* VK_PRIOR */
        case 0x22: to = cur + rows; break;                                         /* VK_NEXT */
        case 0x24: to = 0; break;                                                  /* VK_HOME */
        case 0x23: to = nn - 1; break;                                             /* VK_END */
        case 0x20: if (b->style & LBS_MULTIPLESEL) click(b, cur, 0); return 0;     /* VK_SPACE */
        default: return 0;
        }
        if (!nn) return 0;
        if (to < 0) to = 0;
        if (to >= nn) to = nn - 1;
        if (to != cur) click(b, to, 0, true);
        return 0;
    }
    case 0x0082: {                                                                 /* WM_NCDESTROY */
        b->dead = true;
        std::vector<lb_item> old;
        old.swap(b->items);
        HWND hw = b->hwnd, par = b->parent; UINT id = b->id; bool od = owner_draw(b);
        tt_listbox_forget(h);
        for (int i = 0; i < (int)old.size(); i++) delete_notify_item(hw, par, id, od, i, old[i].data);
        tt_scroll_forget(h);
        return 0;
    }
    }
    return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
}

/* what a program reads as these classes' procedure: thunks in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_controls, (void *)listbox_proc)
/* the window procedure of a system class, or NULL (user32 registers these lazily) */
WNDPROC tt_system_class_proc(const WCHAR *name, int *wnd_extra, UINT *style, int *kind)
{
    *kind = -1;   /* both kinds unless said otherwise */
    auto is = [&](const char *s) {
        size_t i = 0;
        for (; s[i] && name[i]; i++) if (tt_downcase16_hot(name[i]) != (wint_t)s[i]) return false;
        return !s[i] && !name[i];
    };
    if (is("listbox"))   { *wnd_extra = (int)sizeof(void *); *style = 0x8 /* CS_DBLCLKS */ | 0x80 /* CS_PARENTDC */; return (WNDPROC)listbox_proc; }
    if (is("combolbox")) { *wnd_extra = (int)sizeof(void *); *style = 0x8 /* CS_DBLCLKS */ | 0x800 /* CS_SAVEBITS */; return (WNDPROC)listbox_proc; }
    extern WNDPROC tt_stdctrl_class_proc(const WCHAR *, int *, UINT *);   /* stdctrls.cpp */
    extern WNDPROC tt_dialog_class_proc(const WCHAR *, int *, UINT *);    /* dialog.cpp */
    extern WNDPROC tt_combobox_class_proc(const WCHAR *, int *, UINT *);  /* combobox.cpp */
    extern WNDPROC tt_scrollbar_class_proc(const WCHAR *, int *, UINT *); /* scrollbar.cpp */
    extern WNDPROC tt_menu_class_proc(const WCHAR *, int *, UINT *);      /* menu.cpp: #32768 */
    if (WNDPROC p = tt_menu_class_proc(name, wnd_extra, style)) return p;
    if (WNDPROC p = tt_scrollbar_class_proc(name, wnd_extra, style)) return p;
    if (WNDPROC p = tt_stdctrl_class_proc(name, wnd_extra, style)) return p;
    if (WNDPROC p = tt_combobox_class_proc(name, wnd_extra, style)) return p;
    /* RichEdit: loading riched20/msftedit/riched32 registers the classes; this covers windows created
     * before */
    extern WNDPROC tt_richedit_class_proc(const WCHAR *, int *, UINT *);  /* richedit.cpp */
    /* RichEdit's kind goes by the class name as on Windows (RichEdit20A / RichEdit: ANSI, RichEdit20W /
     * RICHEDIT50W: Unicode), not by the creating API (review 99 N2: an ANSI-made RichEdit20W answered
     * EM_GETTEXTRANGE in ANSI) */
    if (WNDPROC p = tt_richedit_class_proc(name, wnd_extra, style)) { size_t n = 0; while (name[n]) n++; *kind = n && (name[n - 1] | 0x20) == 'w'; return p; }
    return tt_dialog_class_proc(name, wnd_extra, style);
}

/* ------------------------------------------------------------------ small user32 helpers */

static WINAPI int tt_GetDlgCtrlID(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return (int)w->id;
    tt_xwin_info xi;
    if (tt_xwin_query(h, &xi)) return (int)xi.id;
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return 0;
}
static WINAPI BOOL tt_ReplyMessage(LRESULT r) { return tt_user_reply_message(r); }
bool tt_window_update_region(HWND h, pixman_region32_t *out, bool erase);   /* user32.cpp */
/* the update region's bounding box (client coordinates); erase: WM_ERASEBKGND first if one is due */
static WINAPI BOOL tt_GetUpdateRect(HWND h, RECT *r, BOOL erase)
{
    pixman_region32_t u; pixman_region32_init(&u);
    if (!tt_window_update_region(h, &u, erase)) {
        pixman_region32_fini(&u);
        if (tt_xwin_owner(h, NULL)) { if (r) *r = RECT{}; return FALSE; }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    bool any = pixman_region32_not_empty(&u);
    if (r) { pixman_box32_t *e = pixman_region32_extents(&u); *r = any ? RECT{ e->x1, e->y1, e->x2, e->y2 } : RECT{}; }
    pixman_region32_fini(&u);
    return any;
}
static WINAPI LRESULT tt_DefFrameProcW(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { (void)client; U32(defproc_t, DefWindowProcW); return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefFrameProcA(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { (void)client; U32(defproc_t, DefWindowProcA); return DefWindowProcA_ ? DefWindowProcA_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefMDIChildProcW(HWND h, UINT m, WPARAM wp, LPARAM lp) { U32(defproc_t, DefWindowProcW); return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefMDIChildProcA(HWND h, UINT m, WPARAM wp, LPARAM lp) { U32(defproc_t, DefWindowProcA); return DefWindowProcA_ ? DefWindowProcA_(h, m, wp, lp) : 0; }
extern const void *const tt_defmdichildproc_a = (const void *)tt_DefMDIChildProcA;   /* user32.cpp takes_unicode: an ANSI procedure */
extern const void *const tt_defmdichildproc_w = (const void *)tt_DefMDIChildProcW;
static WINAPI BOOL tt_TranslateMDISysAccel(HWND h, void *msg)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!msg || !tt_mem_readable(msg, sizeof(MSG))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    MSG m = {};
    memcpy(&m, msg, sizeof m);
    if (m.message != 0x0100 /* WM_KEYDOWN */ && m.message != 0x0104 /* WM_SYSKEYDOWN */) return FALSE;
    U32(SHORT (WINAPI *)(int), GetKeyState);
    if (!GetKeyState_ || GetKeyState_(0x11 /* VK_CONTROL */) >= 0 || GetKeyState_(0x12 /* VK_MENU */) < 0) return FALSE;
    U32(LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM), SendMessageW);
    if (!SendMessageW_) return FALSE;
    if (m.wParam == 0x73 /* VK_F4 */) {
        if (GetKeyState_(0x10 /* VK_SHIFT */) < 0) return FALSE;
        HWND active = (HWND)(ULONG_PTR)SendMessageW_(h, 0x0229 /* WM_MDIGETACTIVE */, 0, 0);
        if (!active) return FALSE;
        SendMessageW_(active, 0x0112 /* WM_SYSCOMMAND */, 0xF060 /* SC_CLOSE */, 0);
        return TRUE;
    }
    if (m.wParam == 0x75 /* VK_F6 */ || m.wParam == 0x09 /* VK_TAB */) {
        BOOL prev = (GetKeyState_(0x10 /* VK_SHIFT */) < 0) ? TRUE : FALSE;
        HWND active = (HWND)(ULONG_PTR)SendMessageW_(h, 0x0229 /* WM_MDIGETACTIVE */, 0, 0);
        SendMessageW_(h, 0x0224 /* WM_MDINEXT */, (WPARAM)active, (LPARAM)prev);
        return TRUE;
    }
    return FALSE;
}
/* ExitWindowsEx: validate flags and broadcast WM_QUERYENDSESSION / WM_ENDSESSION to top-level windows
 * of this process, stopping if a window vetoes when EWX_FORCE is not set. Never reboot/logout the host. */
static WINAPI BOOL exit_windows_collect(HWND h, LPARAM lp)
{
    auto *list = reinterpret_cast<std::vector<HWND> *>(lp);
    if (tt_window_get(h)) list->push_back(h);
    return TRUE;
}
static WINAPI BOOL tt_ExitWindowsEx(UINT flags, DWORD reason)
{
    (void)reason;
    static constexpr UINT EWX_VALID_MASK =
        0x00000001u /* EWX_SHUTDOWN */ | 0x00000002u /* EWX_REBOOT */ | 0x00000004u /* EWX_FORCE */ |
        0x00000008u /* EWX_POWEROFF */ | 0x00000010u /* EWX_FORCEIFHUNG */ | 0x00000020u /* EWX_QUICKRESOLVE */ |
        0x00000040u /* EWX_RESTARTAPPS */ | 0x00400000u /* EWX_HYBRID_SHUTDOWN */ |
        0x01000000u /* EWX_BOOTOPTIONS */ | 0x04000000u /* EWX_ARSO */;
    if (flags & ~EWX_VALID_MASK) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    U32(BOOL (WINAPI *)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM), EnumWindows);
    U32(LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *), SendMessageTimeoutW);
    std::vector<HWND> tops;
    if (EnumWindows_) EnumWindows_(exit_windows_collect, (LPARAM)&tops);

    bool force = (flags & 0x04u /* EWX_FORCE */) != 0;
    bool is_logoff = (flags & (0x01u | 0x02u | 0x08u)) == 0;
    LPARAM end_lp = (is_logoff ? (LPARAM)0x80000000u /* ENDSESSION_LOGOFF */ : 0) |
                    (force ? (LPARAM)0x40000000u /* ENDSESSION_CRITICAL */ : 0);

    if (!force && SendMessageTimeoutW_) {
        std::vector<HWND> queried;
        for (HWND h : tops) {
            if (!tt_window_get(h)) continue;
            DWORD_PTR res = 1;
            LRESULT ok = SendMessageTimeoutW_(h, 0x0011 /* WM_QUERYENDSESSION */, 0, end_lp,
                                              0x0002 /* SMTO_ABORTIFHUNG */, 5000, &res);
            queried.push_back(h);
            if (!ok || res == 0) {
                for (HWND qh : queried) {
                    if (!tt_window_get(qh)) continue;
                    DWORD_PTR dummy = 0;
                    SendMessageTimeoutW_(qh, 0x0016 /* WM_ENDSESSION */, FALSE, end_lp,
                                         0x0002 /* SMTO_ABORTIFHUNG */, 5000, &dummy);
                }
                tt_set_last_error(1223 /* ERROR_CANCELLED */);
                return FALSE;
            }
        }
    }
    if (SendMessageTimeoutW_) {
        for (HWND h : tops) {
            if (!tt_window_get(h)) continue;
            DWORD_PTR dummy = 0;
            SendMessageTimeoutW_(h, 0x0016 /* WM_ENDSESSION */, TRUE, end_lp,
                                 0x0002 /* SMTO_ABORTIFHUNG */, 5000, &dummy);
        }
    }
    tt_set_last_error(0);
    return TRUE;
}

/* dialog base units of the system font (8x16 at 96 DPI, as Windows with Segoe UI/MS Shell Dlg) */
static WINAPI LONG tt_GetDialogBaseUnits(void) { return MAKELONG(8, 16); }
/* InSendMessage / InSendMessageEx: tracks active incoming cross-thread SendMessage/SendNotifyMessage/SendMessageCallback frames */
static WINAPI BOOL tt_InSendMessage(void) { return tt_user_in_send_message_ex(NULL) != 0; }
static WINAPI DWORD tt_InSendMessageEx(void *reserved) { return tt_user_in_send_message_ex(reserved); }
/* the update region itself (client coordinates); NULLREGION, SIMPLEREGION or COMPLEXREGION */
static WINAPI int tt_GetUpdateRgn(HWND h, HANDLE rgn, BOOL erase)
{
    pixman_region32_t u; pixman_region32_init(&u);
    int type = 0;   /* ERROR */
    if (tt_window_update_region(h, &u, erase)) {
        int n = pixman_region32_n_rects(&u);
        if (tt_gdi_region_set(rgn, &u)) type = n == 0 ? 1 : n == 1 ? 2 : 3;
    } else if (tt_xwin_owner(h, NULL)) {
        if (tt_gdi_region_set(rgn, &u)) type = 1;
    } else tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    pixman_region32_fini(&u);
    return type;
}
TT_EXPORTS("user32", controls,
    TT_X(InSendMessage), TT_X(InSendMessageEx), TT_X(GetUpdateRgn),
    TT_X(GetDialogBaseUnits),
    TT_X(GetDlgCtrlID), TT_X(ReplyMessage), TT_X(GetUpdateRect),
    TT_X(DefFrameProcW), TT_X(DefFrameProcA), TT_X(DefMDIChildProcW), TT_X(DefMDIChildProcA), TT_X(TranslateMDISysAccel),
    TT_X(ExitWindowsEx))
