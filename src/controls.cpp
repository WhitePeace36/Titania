/*
 * Standard controls (user32), starting with what VCL and installer frameworks rely on:
 *   - LISTBOX (and ComboLBox): items with strings and item data, single/multiple/extended selection,
 *     sorting, owner-draw (fixed and variable: WM_MEASUREITEM / WM_DRAWITEM / WM_DELETEITEM to the
 *     parent), LBS_NODATA counts, top index and scrolling, keyboard and mouse selection with LBN_*
 *     notifications, plain painting of string items.
 *   - The scroll bar API (Get/SetScrollInfo, -Pos, -Range, ShowScrollBar, EnableScrollBar,
 *     GetScrollBarInfo, ScrollWindow(Ex)) and comctl32's FlatSB_* wrappers. Scroll state is kept per
 *     window; scroll bars are not drawn in the non-client area yet.
 *
 * System classes are registered lazily by user32 (tt_system_class_proc): CreateWindow("LISTBOX")
 * and GetClassInfo(0, "LISTBOX") (used for superclassing) both see the real window procedure.
 * Messages arrive unconverted; a listbox created by an ANSI window/class takes char strings.
 */
#include "titania.h"
#include "user.h"
#include <wctype.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#define LOWORD(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))
#define MAKEWPARAM(a, b) ((WPARAM)(DWORD)MAKELONG(a, b))
template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
#define U32(T, n) using n##_t = T; static n##_t n##_ = nullptr; if (!n##_) n##_ = api<n##_t>("user32", #n)

typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
static LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { U32(send_t, SendMessageW); return SendMessageW_ ? SendMessageW_(h, m, w, l) : 0; }
static void invalidate(HWND h) { U32(BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect); if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE); }

/* ------------------------------------------------------------------ scroll bars */

#define SB_HORZ 0
#define SB_VERT 1
#define SB_CTL  2
#define SB_BOTH 3
#define SIF_RANGE 0x1
#define SIF_PAGE 0x2
#define SIF_POS 0x4
#define SIF_DISABLENOSCROLL 0x8
#define SIF_TRACKPOS 0x10
#define WS_VSCROLL_ 0x00200000
#define WS_HSCROLL_ 0x00100000

typedef struct { UINT cbSize, fMask; int nMin, nMax; UINT nPage; int nPos, nTrackPos; } SCROLLINFO_;
struct sb_state { int min = 0, max = 100, pos = 0, track = 0; UINT page = 0; bool enabled = true; };
struct sb_pair { sb_state bar[3]; };
static std::mutex sb_lock;
static std::unordered_map<HWND, sb_pair> sb_map;

static int clamp_pos(const sb_state &s, int pos)
{
    int hi = s.max - (s.page ? (int)s.page - 1 : 0);
    if (hi < s.min) hi = s.min;
    return pos < s.min ? s.min : pos > hi ? hi : pos;
}
static sb_state *bar_of(HWND h, int bar)
{
    if (bar < 0 || bar > 2 || !tt_window_get(h)) return nullptr;
    return &sb_map[h].bar[bar];
}
void tt_scroll_forget(HWND h) { std::lock_guard<std::mutex> l(sb_lock); sb_map.erase(h); }

static WINAPI int tt_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL redraw)
{
    (void)redraw;
    if (!si) return 0;
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (si->fMask & SIF_RANGE) { s->min = si->nMin; s->max = si->nMax; }
    if (si->fMask & SIF_PAGE) { int span = s->max - s->min + 1; s->page = si->nPage > (UINT)(span > 0 ? span : 0) ? (UINT)(span > 0 ? span : 0) : si->nPage; }
    if (si->fMask & SIF_POS) s->pos = si->nPos;
    s->pos = clamp_pos(*s, s->pos);
    return s->pos;
}
static WINAPI BOOL tt_GetScrollInfo(HWND h, int bar, SCROLLINFO_ *si)
{
    if (!si) return FALSE;
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (si->fMask & SIF_RANGE) { si->nMin = s->min; si->nMax = s->max; }
    if (si->fMask & SIF_PAGE) si->nPage = s->page;
    if (si->fMask & SIF_POS) si->nPos = s->pos;
    if (si->fMask & SIF_TRACKPOS) si->nTrackPos = s->track ? s->track : s->pos;
    return TRUE;
}
static WINAPI int tt_SetScrollPos(HWND h, int bar, int pos, BOOL redraw)
{
    (void)redraw;
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    int old = s->pos;
    s->pos = clamp_pos(*s, pos);
    return old;
}
static WINAPI int tt_GetScrollPos(HWND h, int bar)
{
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    return s->pos;
}
static WINAPI BOOL tt_SetScrollRange(HWND h, int bar, int lo, int hi, BOOL redraw)
{
    (void)redraw;
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    s->min = lo; s->max = hi; s->pos = clamp_pos(*s, s->pos);
    return TRUE;
}
static WINAPI BOOL tt_GetScrollRange(HWND h, int bar, int *lo, int *hi)
{
    std::lock_guard<std::mutex> l(sb_lock);
    sb_state *s = bar_of(h, bar);
    if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (lo) *lo = s->min;
    if (hi) *hi = s->max;
    return TRUE;
}
static WINAPI BOOL tt_ShowScrollBar(HWND h, int bar, BOOL show)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    DWORD bits = bar == SB_HORZ ? WS_HSCROLL_ : bar == SB_VERT ? WS_VSCROLL_ : bar == SB_BOTH ? (WS_HSCROLL_ | WS_VSCROLL_) : 0;
    if (show) w->style |= bits; else w->style &= ~bits;
    return TRUE;
}
static WINAPI BOOL tt_EnableScrollBar(HWND h, UINT bar, UINT arrows)
{
    std::lock_guard<std::mutex> l(sb_lock);
    for (int b = 0; b < 3; b++) {
        if (!(bar == (UINT)b || (bar == SB_BOTH && b < 2))) continue;
        sb_state *s = bar_of(h, b);
        if (!s) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        s->enabled = arrows != 3 /* ESB_DISABLE_BOTH */;
    }
    return TRUE;
}
/* SCROLLBARINFO { DWORD cbSize; RECT rcScrollBar; int dxyLineButton, xyThumbTop, xyThumbBottom, reserved; DWORD rgstate[6]; } */
static WINAPI BOOL tt_GetScrollBarInfo(HWND h, LONG obj, void *out)
{
    struct sbi { DWORD cb; RECT rc; int line, top, bottom, reserved; DWORD state[6]; } *o = (sbi *)out;
    tt_window *w = tt_window_get(h);
    if (!w || !o) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    memset(&o->rc, 0, sizeof *o - sizeof(DWORD));
    bool vert = obj == (LONG)0xFFFFFFFB /* OBJID_VSCROLL */;
    DWORD bit = vert ? WS_VSCROLL_ : WS_HSCROLL_;
    if (obj == (LONG)0xFFFFFFFB || obj == (LONG)0xFFFFFFFA /* OBJID_HSCROLL */) {
        if (!(w->style & bit)) o->state[0] = 0x8000 /* STATE_SYSTEM_INVISIBLE */;
    }
    o->line = 17;
    return TRUE;
}
static WINAPI BOOL tt_ScrollWindow(HWND h, int dx, int dy, const RECT *r, const RECT *clip) { (void)dx; (void)dy; (void)r; (void)clip; invalidate(h); return TRUE; }
static WINAPI int tt_ScrollWindowEx(HWND h, int dx, int dy, const RECT *r, const RECT *clip, HANDLE rgn, RECT *upd, UINT f)
{
    (void)dx; (void)dy; (void)r; (void)clip; (void)rgn; (void)f;
    invalidate(h);   /* repaint everything: correct, only slower than a blit */
    if (upd) { U32(BOOL (WINAPI *)(HWND, RECT *), GetClientRect); if (GetClientRect_) GetClientRect_(h, upd); }
    return 2;   /* SIMPLEREGION */
}
/* comctl32 flat scroll bars: plain scroll bars */
static WINAPI BOOL tt_InitializeFlatSB(HWND h) { (void)h; return TRUE; }
static WINAPI LONG tt_UninitializeFlatSB(HWND h) { (void)h; return 0; }
static WINAPI int tt_FlatSB_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL r) { return tt_SetScrollInfo(h, bar, si, r); }
static WINAPI BOOL tt_FlatSB_GetScrollInfo(HWND h, int bar, SCROLLINFO_ *si) { return tt_GetScrollInfo(h, bar, si); }
static WINAPI int tt_FlatSB_SetScrollPos(HWND h, int bar, int pos, BOOL r) { return tt_SetScrollPos(h, bar, pos, r); }
static WINAPI int tt_FlatSB_GetScrollPos(HWND h, int bar) { return tt_GetScrollPos(h, bar); }
static WINAPI int tt_FlatSB_SetScrollRange(HWND h, int bar, int lo, int hi, BOOL r) { return tt_SetScrollRange(h, bar, lo, hi, r); }
static WINAPI BOOL tt_FlatSB_GetScrollRange(HWND h, int bar, int *lo, int *hi) { return tt_GetScrollRange(h, bar, lo, hi); }
static WINAPI BOOL tt_FlatSB_ShowScrollBar(HWND h, int bar, BOOL s) { return tt_ShowScrollBar(h, bar, s); }
static WINAPI BOOL tt_FlatSB_EnableScrollBar(HWND h, int bar, UINT a) { return tt_EnableScrollBar(h, (UINT)bar, a); }
static WINAPI BOOL tt_FlatSB_SetScrollProp(HWND h, UINT p, INT_PTR v, BOOL r) { (void)h; (void)p; (void)v; (void)r; return TRUE; }
static WINAPI BOOL tt_FlatSB_GetScrollProp(HWND h, UINT p, int *v) { (void)h; (void)p; if (v) *v = 0; return TRUE; }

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
struct listbox {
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
static std::mutex lb_lock;
static std::unordered_map<HWND, listbox *> lb_map;
static listbox *lb_get(HWND h) { std::lock_guard<std::mutex> l(lb_lock); auto it = lb_map.find(h); return it == lb_map.end() ? nullptr : it->second; }

static bool owner_draw(const listbox *b) { return b->style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE); }
static bool has_strings(const listbox *b) { return !owner_draw(b) || (b->style & LBS_HASSTRINGS); }
static bool multi(const listbox *b) { return b->style & (LBS_MULTIPLESEL | LBS_EXTENDEDSEL); }
static int count(const listbox *b) { return (b->style & LBS_NODATA) && owner_draw(b) && !has_strings(b) ? b->nodata_count : (int)b->items.size(); }

static std::u16string from_param(const listbox *b, LPARAM lp)
{
    if (!lp) return u"";
    if (!b->ansi) return std::u16string((const char16_t *)lp);
    WCHAR *w = tt_u2w((const char *)lp, -1);
    std::u16string s((const char16_t *)w);
    free(w);
    return s;
}
static int text_out(const listbox *b, const std::u16string &s, LPARAM lp)
{
    if (b->ansi) {
        char *u = tt_w2u((const WCHAR *)s.c_str(), -1);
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
    char *u = tt_w2u((const WCHAR *)s.c_str(), -1);
    int n = (int)strlen(u);
    free(u);
    return n;
}
static int ci_compare(const std::u16string &a, const std::u16string &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        wint_t x = towlower(a[i]), y = towlower(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() == b.size() ? 0 : a.size() < b.size() ? -1 : 1;
}
static bool prefix_match(const std::u16string &item, const std::u16string &p)
{
    if (p.size() > item.size()) return false;
    for (size_t i = 0; i < p.size(); i++) if (towlower(item[i]) != towlower(p[i])) return false;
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
    if (i < 0) { if (mi.itemHeight) b->item_height = (int)mi.itemHeight; }
    else if (i < (int)b->items.size()) b->items[i].height = (int)(mi.itemHeight ? mi.itemHeight : (UINT)b->item_height);
}
static void delete_notify(listbox *b, int i)
{
    if (!b->parent || i < 0 || i >= (int)b->items.size()) return;
    if (!owner_draw(b) && !b->items[i].data) return;
    DELETEITEMSTRUCT_ di = { ODT_LISTBOX, b->id, (UINT)i, b->hwnd, b->items[i].data };
    send(b->parent, 0x002D /* WM_DELETEITEM */, b->id, (LPARAM)&di);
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
    } else if (at < 0 || at > n) at = n;
    b->items.insert(b->items.begin() + at, it);
    if (b->cur >= at) b->cur++;
    if (b->caret >= at) b->caret++;
    if (b->anchor >= at) b->anchor++;
    if (b->style & LBS_OWNERDRAWVARIABLE) measure(b, at);
    update_scroll(b);
    redraw(b);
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
    HANDLE old_font = b->font && SelectObject_ ? SelectObject_(dc, b->font) : nullptr;
    /* background: the parent may supply a brush via WM_CTLCOLORLISTBOX */
    HANDLE bg = b->parent ? (HANDLE)send(b->parent, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd) : nullptr;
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
static void click(listbox *b, int i, WPARAM keys)
{
    if (i < 0 || (b->style & LBS_NOSEL)) return;
    if (b->style & LBS_MULTIPLESEL) { if (i < (int)b->items.size()) b->items[i].sel = !b->items[i].sel; b->caret = i; }
    else if (b->style & LBS_EXTENDEDSEL) {
        if ((keys & 0x4 /* MK_SHIFT */) && b->anchor >= 0) { if (!(keys & 0x8)) select_only(b, -1); select_range(b, b->anchor, i, true); }
        else if (keys & 0x8 /* MK_CONTROL */) { if (i < (int)b->items.size()) b->items[i].sel = !b->items[i].sel; b->anchor = i; }
        else { select_only(b, i); b->anchor = i; }
        b->caret = i;
    } else { b->cur = i; select_only(b, i); b->caret = i; }
    ensure_visible(b, i);
    redraw(b);
    notify(b, LBN_SELCHANGE);
}

static LRESULT listbox_msg(listbox *b, UINT m, WPARAM wp, LPARAM lp)
{
    int n = count(b);
    bool valid = (int)wp >= 0 && (int)wp < n;
    switch (m) {
    case 0x0180: return insert(b, -1, lp, true);                                   /* LB_ADDSTRING */
    case 0x0181: return insert(b, (int)wp, lp, false);                             /* LB_INSERTSTRING */
    case 0x0182:                                                                   /* LB_DELETESTRING */
        if (!valid || (int)wp >= (int)b->items.size()) return LB_ERR;
        delete_notify(b, (int)wp);
        b->items.erase(b->items.begin() + (int)wp);
        if (b->cur == (int)wp) b->cur = -1; else if (b->cur > (int)wp) b->cur--;
        if (b->caret >= (int)wp && b->caret > 0) b->caret--;
        if (b->anchor >= (int)b->items.size()) b->anchor = (int)b->items.size() - 1;
        set_top(b, b->top);
        redraw(b);
        return (LRESULT)b->items.size();
    case 0x0184:                                                                   /* LB_RESETCONTENT */
        for (int i = 0; i < (int)b->items.size(); i++) delete_notify(b, i);
        b->items.clear(); b->nodata_count = 0; b->cur = b->caret = b->anchor = -1; b->top = 0;
        update_scroll(b); redraw(b);
        return 0;
    case 0x0185:                                                                   /* LB_SETSEL (wp: on, lp: index or -1) */
        if (!multi(b)) return LB_ERR;
        if ((int)lp == -1) { for (auto &it : b->items) it.sel = wp != 0; }
        else if ((int)lp >= 0 && (int)lp < (int)b->items.size()) { b->items[(int)lp].sel = wp != 0; b->caret = (int)lp; if (wp) b->anchor = (int)lp; }
        else return LB_ERR;
        redraw(b);
        return 0;
    case 0x0186: return multi(b) ? LB_ERR : set_cur(b, (int)wp, false);          /* LB_SETCURSEL */
    case 0x0187:                                                                   /* LB_GETSEL */
        if (!valid) return LB_ERR;
        if (multi(b)) return (int)wp < (int)b->items.size() && b->items[(int)wp].sel;
        return (int)wp == b->cur;
    case 0x0188: return multi(b) ? b->caret : b->cur;                              /* LB_GETCURSEL */
    case 0x0189:                                                                   /* LB_GETTEXT */
        if (!valid || (int)wp >= (int)b->items.size()) return LB_ERR;
        if (!has_strings(b)) { if (lp) *(ULONG_PTR *)lp = b->items[(int)wp].data; return sizeof(ULONG_PTR); }
        return text_out(b, b->items[(int)wp].text, lp);
    case 0x018A:                                                                   /* LB_GETTEXTLEN */
        if (!valid || (int)wp >= (int)b->items.size()) return LB_ERR;
        return has_strings(b) ? text_len(b, b->items[(int)wp].text) : (LRESULT)sizeof(ULONG_PTR);
    case 0x018B: return n;                                                         /* LB_GETCOUNT */
    case 0x018F: case 0x01A2: case 0x018C: {                                       /* LB_FINDSTRING / LB_FINDSTRINGEXACT / LB_SELECTSTRING */
        if (!n) return LB_ERR;
        int start = (int)wp < -1 || (int)wp >= n ? -1 : (int)wp;
        std::u16string key = has_strings(b) ? from_param(b, lp) : u"";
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
        if (!lp || (int)wp < 0 || ((int)wp >= n && n)) return LB_ERR;
        item_rect(b, (int)wp, (RECT *)lp);
        return 0;
    }
    case 0x0199:                                                                   /* LB_GETITEMDATA */
        if (!valid) return LB_ERR;
        return (int)wp < (int)b->items.size() ? (LRESULT)b->items[(int)wp].data : 0;
    case 0x019A:                                                                   /* LB_SETITEMDATA */
        if ((int)wp == -1) { for (auto &it : b->items) it.data = (ULONG_PTR)lp; return 0; }
        if (!valid || (int)wp >= (int)b->items.size()) return LB_ERR;
        b->items[(int)wp].data = (ULONG_PTR)lp;
        return 0;
    case 0x019C: if (!valid) return LB_ERR; b->anchor = (int)wp; return 0;         /* LB_SETANCHORINDEX */
    case 0x019D: return b->anchor;                                                 /* LB_GETANCHORINDEX */
    case 0x019E: if (!valid) return LB_ERR; b->caret = (int)wp; ensure_visible(b, (int)wp); redraw(b); return 0;   /* LB_SETCARETINDEX */
    case 0x019F: return b->caret >= 0 ? b->caret : (multi(b) ? 0 : b->cur);         /* LB_GETCARETINDEX */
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
    case 0x01A8: b->items.reserve(b->items.size() + wp); return (LRESULT)(b->items.size() + wp);   /* LB_INITSTORAGE */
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
static LRESULT WINAPI listbox_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    U32(defproc_t, DefWindowProcW);
    listbox *b = lb_get(h);
    if (!b) {
        if (m != 0x0081 /* WM_NCCREATE */ && m != 0x0001 /* WM_CREATE */) return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
        tt_window *w = tt_window_get(h);
        b = new listbox();
        b->hwnd = h;
        b->parent = w ? w->parent : nullptr;
        b->style = w ? w->style : 0;
        b->id = w ? (UINT)w->id : 0;
        b->ansi = w && !w->unicode;
        if ((b->style & LBS_OWNERDRAWVARIABLE) && (b->style & LBS_OWNERDRAWFIXED)) b->style &= ~LBS_OWNERDRAWFIXED;
        if (b->style & LBS_EXTENDEDSEL) b->style &= ~LBS_MULTIPLESEL;
        { std::lock_guard<std::mutex> l(lb_lock); lb_map[h] = b; }
        font_height(b);
        if (b->style & LBS_OWNERDRAWFIXED) measure(b, -1);
    }
    if (m >= 0x0180 && m <= 0x01B2) {
        if (tt_window *w = tt_window_get(h)) b->style = (b->style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS | LBS_NODATA)) |
                                                        (w->style & ~(DWORD)(LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE | LBS_HASSTRINGS | LBS_NODATA));
        LRESULT r = listbox_msg(b, m, wp, lp);
        if (r != -2) return r;
    }
    switch (m) {
    case 0x0081: return TRUE;                                                      /* WM_NCCREATE */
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
        if (to != cur) click(b, to, 0);
        return 0;
    }
    case 0x0082: {                                                                 /* WM_NCDESTROY */
        for (int i = 0; i < (int)b->items.size(); i++) delete_notify(b, i);
        { std::lock_guard<std::mutex> l(lb_lock); lb_map.erase(h); }
        tt_scroll_forget(h);
        delete b;
        return 0;
    }
    }
    return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0;
}

/* the window procedure of a system class, or NULL (user32 registers these lazily) */
WNDPROC tt_system_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    auto is = [&](const char *s) {
        size_t i = 0;
        for (; s[i] && name[i]; i++) if (towlower(name[i]) != (wint_t)s[i]) return false;
        return !s[i] && !name[i];
    };
    if (is("listbox") || is("combolbox")) { *wnd_extra = (int)sizeof(void *); *style = 0x8 /* CS_DBLCLKS */ | 0x80 /* CS_PARENTDC */; return (WNDPROC)listbox_proc; }
    return nullptr;
}

/* ------------------------------------------------------------------ small user32 helpers */

static WINAPI int tt_GetDlgCtrlID(HWND h) { tt_window *w = tt_window_get(h); if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; } return (int)w->id; }
static WINAPI BOOL tt_HideCaret(HWND h) { (void)h; return TRUE; }
static WINAPI BOOL tt_ShowCaret(HWND h) { (void)h; return TRUE; }
static WINAPI BOOL tt_ReplyMessage(LRESULT r) { (void)r; return FALSE; }   /* not inside a cross-thread SendMessage */
static WINAPI BOOL tt_ShowOwnedPopups(HWND h, BOOL show) { (void)h; (void)show; return TRUE; }
static WINAPI BOOL tt_GetUpdateRect(HWND h, RECT *r, BOOL erase)
{
    (void)erase;
    tt_window *w = tt_window_get(h);
    if (!w) return FALSE;
    if (r) { if (w->needs_paint) client_rect(h, r); else *r = {}; }
    return w->needs_paint;
}
static WINAPI LRESULT tt_DefFrameProcW(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { (void)client; U32(defproc_t, DefWindowProcW); return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefFrameProcA(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { (void)client; U32(defproc_t, DefWindowProcA); return DefWindowProcA_ ? DefWindowProcA_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefMDIChildProcW(HWND h, UINT m, WPARAM wp, LPARAM lp) { U32(defproc_t, DefWindowProcW); return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : 0; }
static WINAPI LRESULT tt_DefMDIChildProcA(HWND h, UINT m, WPARAM wp, LPARAM lp) { U32(defproc_t, DefWindowProcA); return DefWindowProcA_ ? DefWindowProcA_(h, m, wp, lp) : 0; }
static WINAPI BOOL tt_TranslateMDISysAccel(HWND h, void *msg) { (void)h; (void)msg; return FALSE; }
static WINAPI BOOL tt_IsDialogMessageA(HWND h, void *msg) { U32(BOOL (WINAPI *)(HWND, void *), IsDialogMessageW); return IsDialogMessageW_ ? IsDialogMessageW_(h, msg) : FALSE; }
/* OEM conversion: ASCII is identical in CP437/850; other bytes are passed through */
static WINAPI BOOL tt_CharToOemBuffA(const char *s, char *d, DWORD n) { if (!s || !d) return FALSE; memmove(d, s, n); return TRUE; }
static WINAPI BOOL tt_ExitWindowsEx(UINT f, DWORD r) { (void)f; (void)r; tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }

/* dialog base units of the system font (8x16 at 96 DPI, as Windows with Segoe UI/MS Shell Dlg) */
static WINAPI LONG tt_GetDialogBaseUnits(void) { return MAKELONG(8, 16); }
static WINAPI BOOL tt_MapDialogRect(HWND h, RECT *r)
{
    (void)h;   /* without a dialog manager, every dialog uses the system font's units */
    if (!r) return FALSE;
    r->left = r->left * 8 / 4; r->right = r->right * 8 / 4;
    r->top = r->top * 16 / 8; r->bottom = r->bottom * 16 / 8;
    return TRUE;
}
/* a cross-thread SendMessage runs inside the receiver's message retrieval; Titania does not track that, so
 * handlers see "not sent from another thread" (ISMEX_NOSEND), the common case */
static WINAPI BOOL tt_InSendMessage(void) { return FALSE; }
static WINAPI DWORD tt_InSendMessageEx(void *reserved) { (void)reserved; return 0; }
/* the update region is the whole client area while a paint is pending */
static WINAPI int tt_GetUpdateRgn(HWND h, HANDLE rgn, BOOL erase)
{
    (void)erase;
    tt_window *w = tt_window_get(h);
    if (!w || !rgn) return 0;   /* ERROR */
    typedef BOOL (WINAPI *srr_t)(HANDLE, int, int, int, int);
    srr_t set = api<srr_t>("gdi32", "SetRectRgn");
    RECT r = {};
    if (w->needs_paint) client_rect(h, &r);
    if (set) set(rgn, r.left, r.top, r.right, r.bottom);
    return w->needs_paint && r.right > r.left && r.bottom > r.top ? 2 /* SIMPLEREGION */ : 1 /* NULLREGION */;
}
TT_EXPORTS("user32", controls,
    TT_X(InSendMessage), TT_X(InSendMessageEx), TT_X(GetUpdateRgn),
    TT_X(GetDialogBaseUnits), TT_X(MapDialogRect),
    TT_X(SetScrollInfo), TT_X(GetScrollInfo), TT_X(SetScrollPos), TT_X(GetScrollPos), TT_X(SetScrollRange), TT_X(GetScrollRange),
    TT_X(ShowScrollBar), TT_X(EnableScrollBar), TT_X(GetScrollBarInfo), TT_X(ScrollWindow), TT_X(ScrollWindowEx),
    TT_X(GetDlgCtrlID), TT_X(HideCaret), TT_X(ShowCaret), TT_X(ReplyMessage), TT_X(ShowOwnedPopups), TT_X(GetUpdateRect),
    TT_X(DefFrameProcW), TT_X(DefFrameProcA), TT_X(DefMDIChildProcW), TT_X(DefMDIChildProcA), TT_X(TranslateMDISysAccel),
    TT_X(IsDialogMessageA), TT_X(CharToOemBuffA), TT_X(ExitWindowsEx))
TT_EXPORTS("comctl32", flatsb,
    TT_X(InitializeFlatSB), TT_X(UninitializeFlatSB), TT_X(FlatSB_SetScrollInfo), TT_X(FlatSB_GetScrollInfo), TT_X(FlatSB_SetScrollPos),
    TT_X(FlatSB_GetScrollPos), TT_X(FlatSB_SetScrollRange), TT_X(FlatSB_GetScrollRange), TT_X(FlatSB_ShowScrollBar),
    TT_X(FlatSB_EnableScrollBar), TT_X(FlatSB_SetScrollProp), TT_X(FlatSB_GetScrollProp))
