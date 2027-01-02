/*
 * Standard controls (user32), starting with what VCL and installer frameworks rely on:
 *   - LISTBOX (and ComboLBox): items with strings and item data, single/multiple/extended selection,
 *     sorting, owner-draw (fixed and variable: WM_MEASUREITEM / WM_DRAWITEM / WM_DELETEITEM to the
 *     parent), LBS_NODATA counts, top index and scrolling, keyboard and mouse selection with LBN_*
 *     notifications, plain painting of string items.
 *   - MDI: the MDICLIENT class, DefFrameProc, DefMDIChildProc and TranslateMDISysAccel.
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
#include "util/box_vec.h"
#include "util/counting_bloom.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_scratch.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <wctype.h>
#include <algorithm>
#include <climits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

#define LOWORD(l) ((WORD)((ULONG_PTR)(l) & 0xFFFF))
#define HIWORD(l) ((WORD)(((ULONG_PTR)(l) >> 16) & 0xFFFF))
#define MAKELONG(a, b) ((LONG)(((WORD)(a)) | ((DWORD)((WORD)(b))) << 16))
#define MAKEWPARAM(a, b) ((WPARAM)(DWORD)MAKELONG(a, b))
#define CTRL_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define U32(T, n) using n##_t = T; static void *n##_slot_ = nullptr; n##_t n##_ = (n##_t)tt_cached_builtin(&n##_slot_, "user32", "" #n)

typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
static LRESULT send(HWND h, UINT m, WPARAM w, LPARAM l) { return tt_send_raw(h, m, w, l); }   /* untranslated: the strings are in the windows' own kind (c->unicode / w->unicode) */
static void invalidate(HWND h) { U32(BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect); if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE); }

/* ------------------------------------------------------------------ scroll bars (scrollbar.cpp) */

#define SB_HORZ 0
#define SB_VERT 1
#define SIF_RANGE 0x1
#define SIF_PAGE 0x2
#define SIF_POS 0x4
#define SIF_DISABLENOSCROLL 0x8
#define WS_HSCROLL_ 0x00100000u
#define WS_VSCROLL_ 0x00200000u
typedef struct { UINT cbSize, fMask; int nMin, nMax; UINT nPage; int nPos, nTrackPos; } SCROLLINFO_;
static int tt_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL redraw) { U32(int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL), SetScrollInfo); return SetScrollInfo_(h, bar, si, redraw); }
void tt_scroll_forget(HWND h);

/* ------------------------------------------------------------------ list box */

#define LB_OKAY 0
#define LB_ERR (-1)
#define LB_ERRSPACE (-2)
#define LBS_NOTIFY 0x1
#define LBS_SORT 0x2
#define LBS_NOREDRAW 0x4
#define LBS_MULTIPLESEL 0x8
#define LBS_OWNERDRAWFIXED 0x10
#define LBS_OWNERDRAWVARIABLE 0x20
#define LBS_HASSTRINGS 0x40
#define LBS_NOINTEGRALHEIGHT 0x100
#define LBS_MULTICOLUMN 0x200
#define LBS_EXTENDEDSEL 0x800
#define LBS_DISABLENOSCROLL 0x1000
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
typedef struct { UINT CtlType, CtlID; HWND hwndItem; UINT itemID1; ULONG_PTR itemData1; UINT itemID2; ULONG_PTR itemData2; DWORD dwLocaleId; } COMPAREITEMSTRUCT_;
typedef struct { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; } WINDOWPOS_;
typedef struct { DWORD dwFileAttributes, ftC[2], ftA[2], ftW[2], nHigh, nLow, r0, r1; WCHAR cFileName[260], cAlt[14]; } LB_FIND_DATAW_;
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT_;
typedef struct { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight, tmOverhang,
                 tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar; BYTE tmItalic, tmUnderlined,
                 tmStruckOut, tmPitchAndFamily, tmCharSet; } TEXTMETRICW_;

namespace {
struct lb_item { std::u16string text; ULONG_PTR data = 0; int height = 0; bool sel = false; };
struct lb_sel_span { int lo, hi; }; /* sorted, disjoint, non-adjacent inclusive spans */
struct listbox : tt::ctl_base {
    HWND hwnd, parent;
    DWORD style;
    UINT id;
    bool ansi;
    bool v6 = false;
    std::vector<lb_item> items;
    std::vector<lb_sel_span> nodata_sel; /* sorted disjoint inclusive selection spans for LBS_NODATA */
    int nodata_count = 0;          /* LBS_NODATA: items exist only as a count */
    int capacity = 0;              /* LB_INITSTORAGE reserved slot count */
    int cur = -1, anchor = -1, caret = -1, top = 0;
    int item_height = 16;
    int col_width = 120;
    int horz_extent = 0, horz_pos = 0;
    HANDLE font = nullptr;
    bool focused = false, redraw = true, dirty_redraw = false, captured = false;
    bool orig_hscroll = false, horz_extent_set = false;
    int locale = 0x409;
    DWORD search_tick = 0;
    WCHAR search_buf[64] = {};
    int search_len = 0;
};
}
static pthread_mutex_t lb_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, listbox *> lb_map;
static tt::CountingBloom<2048> lb_bloom;
using lb_ref = tt::CtlRef<listbox>;
static inline __attribute__((always_inline)) lb_ref lb_get(HWND h)
{
    if (!lb_bloom.may_match((uintptr_t)h)) return {};
    listbox *b = nullptr;
    {
        tt::SysvScopedLock l(lb_lock);
        auto it = lb_map.find(h);
        if (it != lb_map.end()) {
            b = it->second;
            __atomic_add_fetch(&b->refs, 1u, __ATOMIC_RELAXED);
        }
    }
    return lb_ref(b, lb_ref::adopt_t{});
}
static void mdi_forget(HWND h);   /* MDI section below */
void tt_listbox_forget(HWND h)
{
    mdi_forget(h);
    if (!lb_bloom.may_match((uintptr_t)h)) return;
    listbox *b = nullptr;
    {
        tt::SysvScopedLock l(lb_lock);
        auto it = lb_map.find(h);
        if (it == lb_map.end()) return;
        b = it->second;
        b->dead = true;
        lb_map.erase(it);
        lb_bloom.remove_locked((uintptr_t)h);
    }
    tt::ctl_release(b);
}
static bool lb_alive(HWND h, const listbox *b)
{
    if (!b || b->dead || !lb_bloom.may_match((uintptr_t)h)) return false;
    tt::SysvScopedLock l(lb_lock);
    auto it = lb_map.find(h);
    return it != lb_map.end() && it->second == b;
}

static bool owner_draw(const listbox *b) { return b->style & (LBS_OWNERDRAWFIXED | LBS_OWNERDRAWVARIABLE); }
static bool has_strings(const listbox *b) { return !owner_draw(b) || (b->style & LBS_HASSTRINGS); }
static bool is_nodata(const listbox *b) { return (b->style & LBS_NODATA) && (b->style & LBS_OWNERDRAWFIXED) && !(b->style & (LBS_HASSTRINGS | LBS_SORT)); }
static bool multi(const listbox *b) { return !(b->style & LBS_NOSEL) && (b->style & (LBS_MULTIPLESEL | LBS_EXTENDEDSEL)); }
static int count(const listbox *b) { return is_nodata(b) ? b->nodata_count : (int)b->items.size(); }

static int from_param(const listbox *b, LPARAM lp, std::u16string &out)
{
    out.clear();
    if (!lp) return 0;
    bool oom = false;
    if (!b->ansi) {
        if (!tt_peek_guest_wstr((const WCHAR *)lp, out, false, &oom))
            return oom ? LB_ERRSPACE : LB_ERR;
        return 0;
    }
    std::string astr;
    if (!tt_peek_guest_astr((const char *)lp, astr, false, &oom))
        return oom ? LB_ERRSPACE : LB_ERR;
    if (astr.empty()) return 0;
    WCHAR *w = tt_acp2w(astr.c_str(), -1);   /* an ANSI list box: the ANSI code page */
    if (!w) return LB_ERRSPACE;
    size_t wlen = tt_wcslen(w);
    if (!tt::try_str_reserve(out, wlen)) { free(w); return LB_ERRSPACE; }
    out.assign((const char16_t *)w, wlen);
    free(w);
    return 0;
}
static bool stage_lb_text(const listbox *b, const std::u16string &s, tt::GuestScratchBuf &buf)
{
    if (b->ansi) {
        char *a = tt_w2acp((const WCHAR *)s.c_str(), -1);
        if (!a) return false;
        size_t sz = strlen(a) + 1u;
        bool ok = buf.alloc(sz);
        if (ok) memcpy(buf.get(), a, sz);
        free(a);
        return ok;
    }
    size_t sz = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &sz) || !buf.alloc(sz)) return false;
    memcpy(buf.get(), s.c_str(), sz);
    return true;
}
static int text_out(const listbox *b, const std::u16string &s, LPARAM lp)
{
    if (b->ansi) {
        char *u = tt_w2acp((const WCHAR *)s.c_str(), -1);
        if (!u) return 0;
        size_t n = strlen(u);
        if (lp && !tt_poke_copy((void *)lp, u, n + 1)) { free(u); return LB_ERR; }
        free(u);
        return (int)n;
    }
    if (lp && !tt_poke_copy((void *)lp, s.c_str(), (s.size() + 1) * 2)) return LB_ERR;
    return (int)s.size();
}
static int text_len(const listbox *b, const std::u16string &s)
{
    if (!b->ansi) return (int)s.size();
    char *u = tt_w2acp((const WCHAR *)s.c_str(), -1);
    if (!u) return 0;
    int n = (int)strlen(u);
    free(u);
    return n;
}
static int lb_entry_rank(const std::u16string &s)
{
    if (!s.empty() && s[0] == u'[') return (s.size() >= 2 && s[1] == u'-') ? 2 : 1;
    return 0;
}
static int lb_compare(const listbox *b, const std::u16string &a, const std::u16string &c, bool for_sort)
{
    if (for_sort) {
        int ra = lb_entry_rank(a), rc = lb_entry_rank(c);
        if (ra != rc) return ra < rc ? -1 : 1;
    }
    typedef int (WINAPI *csw_t)(DWORD, DWORD, const WCHAR *, int, const WCHAR *, int);
    csw_t csw = CTRL_API("kernel32", "CompareStringW", csw_t);
    if (csw) {
        int r = csw((DWORD)b->locale, 1 /* NORM_IGNORECASE */, (const WCHAR *)a.c_str(), (int)a.size(), (const WCHAR *)c.c_str(), (int)c.size());
        if (r) return r - 2;
    }
    size_t n = a.size() < c.size() ? a.size() : c.size();
    for (size_t i = 0; i < n; i++) {
        wint_t x = tt_downcase16_hot(a[i]), y = tt_downcase16_hot(c[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() == c.size() ? 0 : a.size() < c.size() ? -1 : 1;
}
static bool prefix_match(const listbox *b, const std::u16string &item, const std::u16string &p)
{
    const char16_t *s = item.c_str();
    size_t slen = item.size();
    if (!p.empty() && p[0] != u'[' && slen >= 1 && s[0] == u'[') {
        s++; slen--;
        if (slen >= 1 && s[0] == u'-') { s++; slen--; }
    }
    if (p.size() > slen) return false;
    typedef int (WINAPI *csw_t)(DWORD, DWORD, const WCHAR *, int, const WCHAR *, int);
    csw_t csw = CTRL_API("kernel32", "CompareStringW", csw_t);
    if (csw) {
        int r = csw((DWORD)b->locale, 1 /* NORM_IGNORECASE */, (const WCHAR *)s, (int)p.size(), (const WCHAR *)p.c_str(), (int)p.size());
        if (r) return r == 2;
    }
    for (size_t i = 0; i < p.size(); i++) if (tt_downcase16_hot(s[i]) != tt_downcase16_hot(p[i])) return false;
    return true;
}

static void client_rect(HWND h, RECT *r) { U32(BOOL (WINAPI *)(HWND, RECT *), GetClientRect); *r = {}; if (GetClientRect_) GetClientRect_(h, r); }
static void redraw(listbox *b)
{
    if (!b->redraw) { b->dirty_redraw = true; return; }
    if (!(b->style & LBS_NOREDRAW)) invalidate(b->hwnd);
}
static int height_of(const listbox *b, int i)
{
    if ((b->style & LBS_OWNERDRAWVARIABLE) && i >= 0 && i < (int)b->items.size() && b->items[i].height > 0) return b->items[i].height;
    return b->item_height;
}
static int items_per_col(const listbox *b)
{
    RECT r; client_rect(b->hwnd, &r);
    int h = r.bottom - r.top;
    int ipc = b->item_height > 0 ? h / b->item_height : 1;
    return ipc > 0 ? ipc : 1;
}
static int visible_cols(const listbox *b)
{
    RECT r; client_rect(b->hwnd, &r);
    int cw = b->col_width > 0 ? b->col_width : 120;
    int vc = (r.right - r.left) / cw;
    return vc > 0 ? vc : 1;
}
static int visible_rows(const listbox *b)
{
    RECT r; client_rect(b->hwnd, &r);
    int h = r.bottom - r.top;
    if (b->style & LBS_MULTICOLUMN) return items_per_col(b) * visible_cols(b);
    if (!(b->style & LBS_OWNERDRAWVARIABLE)) {
        int n = b->item_height > 0 ? h / b->item_height : 1;
        return n > 0 ? n : 1;
    }
    int n = 0, y = 0, cnt = count(b);
    for (int i = b->top; i < cnt; i++) {
        int ih = height_of(b, i);
        if (y + ih > h) break;
        y += ih;
        n++;
    }
    return n > 0 ? n : 1;
}
static bool nodata_sel_has(const listbox *b, int i)
{
    auto it = std::lower_bound(b->nodata_sel.begin(), b->nodata_sel.end(), i,
                               [](const lb_sel_span &s, int v) { return s.hi < v; });
    return it != b->nodata_sel.end() && it->lo <= i;
}
static void nodata_sel_range(listbox *b, int a, int z, bool on)
{
    if (!multi(b) || a > z) return;
    if (on) {
        std::vector<lb_sel_span> next;
        if (!tt::try_vec_grow(next, b->nodata_sel.size() + 1)) return;
        int64_t lo = a, hi = z;
        bool inserted = false;
        for (const auto &s : b->nodata_sel) {
            if ((int64_t)s.hi + 1 < lo) {
                next.push_back(s);
            } else if ((int64_t)s.lo > hi + 1) {
                if (!inserted) { next.push_back({ (int)lo, (int)hi }); inserted = true; }
                next.push_back(s);
            } else {
                if (s.lo < lo) lo = s.lo;
                if (s.hi > hi) hi = s.hi;
            }
        }
        if (!inserted) next.push_back({ (int)lo, (int)hi });
        b->nodata_sel.swap(next);
    } else {
        if (b->nodata_sel.empty()) return;
        std::vector<lb_sel_span> next;
        if (!tt::try_vec_grow(next, b->nodata_sel.size() + 1)) return;
        for (const auto &s : b->nodata_sel) {
            if (s.hi < a || s.lo > z) {
                next.push_back(s);
            } else {
                if (s.lo < a) next.push_back({ s.lo, a - 1 });
                if (s.hi > z) next.push_back({ z + 1, s.hi });
            }
        }
        b->nodata_sel.swap(next);
    }
}
static int nodata_sel_count(const listbox *b)
{
    int64_t total = 0;
    for (const auto &s : b->nodata_sel) total += (int64_t)s.hi - s.lo + 1;
    return total > INT_MAX ? INT_MAX : (int)total;
}
static bool sel_get(const listbox *b, int i)
{
    if (i < 0 || i >= count(b)) return false;
    if (is_nodata(b)) return multi(b) && nodata_sel_has(b, i);
    return i < (int)b->items.size() && b->items[(size_t)i].sel;
}
static void sel_set(listbox *b, int i, bool on)
{
    if (i < 0 || i >= count(b)) return;
    if (is_nodata(b)) {
        nodata_sel_range(b, i, i, on);
    } else if (i < (int)b->items.size()) {
        b->items[(size_t)i].sel = on;
    }
}
static void sel_set_all(listbox *b, bool on)
{
    if (is_nodata(b)) {
        b->nodata_sel.clear();
        if (multi(b) && on && b->nodata_count > 0 && tt::try_vec_grow(b->nodata_sel, 1))
            b->nodata_sel.push_back({ 0, b->nodata_count - 1 });
    } else {
        for (auto &it : b->items) it.sel = on;
    }
}
static void nodata_sel_shift_insert(listbox *b, int at)
{
    if (!multi(b) || b->nodata_sel.empty()) return;
    std::vector<lb_sel_span> next;
    if (!tt::try_vec_grow(next, b->nodata_sel.size() + 1)) return;
    for (const auto &s : b->nodata_sel) {
        if (s.hi < at) {
            next.push_back(s);
        } else if (s.lo >= at) {
            if (s.lo < INT_MAX) next.push_back({ s.lo + 1, s.hi < INT_MAX ? s.hi + 1 : INT_MAX });
        } else {
            next.push_back({ s.lo, at - 1 });
            if (at < INT_MAX) next.push_back({ at + 1, s.hi < INT_MAX ? s.hi + 1 : INT_MAX });
        }
    }
    b->nodata_sel.swap(next);
}
static void nodata_sel_shift_delete(listbox *b, int idx)
{
    if (b->nodata_sel.empty()) return;
    std::vector<lb_sel_span> next;
    if (!tt::try_vec_grow(next, b->nodata_sel.size())) return;
    for (const auto &s : b->nodata_sel) {
        lb_sel_span ns;
        if (s.hi < idx) {
            ns = s;
        } else if (s.lo > idx) {
            ns = { s.lo - 1, s.hi - 1 };
        } else {
            if (s.lo == s.hi) continue;
            ns = { s.lo, s.hi - 1 };
        }
        if (!next.empty() && (int64_t)next.back().hi + 1 == (int64_t)ns.lo) next.back().hi = ns.hi;
        else next.push_back(ns);
    }
    b->nodata_sel.swap(next);
}
static void update_hscroll(listbox *b)
{
    if (!b->orig_hscroll || (!b->horz_extent_set && !(b->style & LBS_DISABLENOSCROLL))) return;
    RECT r; client_rect(b->hwnd, &r);
    int w = r.right - r.left;
    if (b->horz_pos > b->horz_extent - w) b->horz_pos = b->horz_extent > w ? b->horz_extent - w : 0;
    if (b->horz_pos < 0) b->horz_pos = 0;
    UINT mask = SIF_RANGE | SIF_PAGE | SIF_POS | ((b->style & LBS_DISABLENOSCROLL) ? SIF_DISABLENOSCROLL : 0);
    SCROLLINFO_ si = { sizeof si, mask, 0, b->horz_extent > 0 ? b->horz_extent - 1 : 0, (UINT)(w > 0 ? w : 1), b->horz_pos, 0 };
    tt_SetScrollInfo(b->hwnd, SB_HORZ, &si, TRUE);
}
static void update_scroll(listbox *b)
{
    int n = count(b);
    if (n < 0) n = 0;
    if (b->style & LBS_MULTICOLUMN) {
        int ipc = items_per_col(b), vc = visible_cols(b);
        int64_t cols64 = n > 0 ? ((int64_t)n + ipc - 1) / ipc : 0;
        int cols = cols64 > INT_MAX ? INT_MAX : (int)cols64;
        UINT mask = SIF_RANGE | SIF_PAGE | SIF_POS | ((b->style & LBS_DISABLENOSCROLL) ? SIF_DISABLENOSCROLL : 0);
        SCROLLINFO_ si = { sizeof si, mask, 0, cols > 0 ? cols - 1 : 0, (UINT)vc, b->top / ipc, 0 };
        tt_SetScrollInfo(b->hwnd, SB_HORZ, &si, TRUE);
        return;
    }
    UINT mask = SIF_RANGE | SIF_PAGE | SIF_POS | ((b->style & LBS_DISABLENOSCROLL) ? SIF_DISABLENOSCROLL : 0);
    SCROLLINFO_ si = { sizeof si, mask, 0, n > 0 ? n - 1 : 0, (UINT)visible_rows(b), b->top, 0 };
    tt_SetScrollInfo(b->hwnd, SB_VERT, &si, TRUE);
}
static void set_top(listbox *b, int top)
{
    int n = count(b);
    if (n < 0) n = 0;
    if (b->style & LBS_MULTICOLUMN) {
        int ipc = items_per_col(b), vc = visible_cols(b);
        int64_t cols64 = n > 0 ? ((int64_t)n + ipc - 1) / ipc : 0;
        int cols = cols64 > INT_MAX ? INT_MAX : (int)cols64;
        int max_col = cols - vc;
        if (max_col < 0) max_col = 0;
        int col = top > 0 ? top / ipc : 0;
        if (col > max_col) col = max_col;
        int64_t top64 = (int64_t)col * ipc;
        top = top64 > INT_MAX ? INT_MAX : (int)top64;
    } else {
        int rows = visible_rows(b), hi = n - rows;
        if (hi < 0) hi = 0;
        if (top > hi) top = hi;
        if (top < 0) top = 0;
    }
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
    return i >= 0 && i < count(b) && out->top < c.bottom && out->bottom > c.top;
}
static int item_at(const listbox *b, int y)
{
    if (y < 0) return b->top;
    int yy = 0, n = count(b);
    for (int i = b->top; i < n; i++) { int h = height_of(b, i); if (y < yy + h) return i; yy += h; }
    return n ? n - 1 : -1;
}
static void notify(listbox *b, int code)
{
    if (!(b->style & LBS_NOTIFY) || !b->parent) return;
    send(b->parent, 0x0111 /* WM_COMMAND */, MAKEWPARAM(b->id, code), (LPARAM)b->hwnd);
}
static void measure(listbox *b, int i)
{
    if (!owner_draw(b) || !b->parent) return;
    tt::GuestScratch<MEASUREITEMSTRUCT_> mi;
    if (!mi) return;
    tt::UnwindUndo mi_undo(mi.heap ? mi.get() : nullptr, tt::GuestScratchBuf::free_buf);
    tt::GuestScratchBuf txt;
    ULONG_PTR data = 0;
    if (i >= 0 && i < (int)b->items.size()) {
        if (has_strings(b)) {
            if (stage_lb_text(b, b->items[i].text, txt)) data = (ULONG_PTR)txt.get();
        } else {
            data = b->items[i].data;
        }
    }
    *mi.get() = { ODT_LISTBOX, b->id, (UINT)i, 0, (UINT)b->item_height, data };
    send(b->parent, 0x002C /* WM_MEASUREITEM */, b->id, (LPARAM)mi.get());
    if (b->dead) return;
    if (i < 0) { if (mi->itemHeight) b->item_height = (int)mi->itemHeight; }
    else if (i < (int)b->items.size()) b->items[i].height = (int)(mi->itemHeight ? mi->itemHeight : (UINT)b->item_height);
}
static void delete_notify_item(HWND hw, HWND par, UINT id, bool od, int i, ULONG_PTR data)
{
    if (!par || (!od && !data)) return;
    tt::GuestScratch<DELETEITEMSTRUCT_> di;
    if (!di) return;
    tt::UnwindUndo di_undo(di.heap ? di.get() : nullptr, tt::GuestScratchBuf::free_buf);
    *di.get() = { ODT_LISTBOX, id, (UINT)i, hw, data };
    send(par, 0x002D /* WM_DELETEITEM */, id, (LPARAM)di.get());
}
static int insert_item(listbox *b, int at, lb_item &&it, bool sorted)
{
    int n = (int)b->items.size();
    if (sorted && (b->style & LBS_SORT)) {
        if (has_strings(b)) {
            auto pos = std::upper_bound(b->items.begin(), b->items.end(), it.text,
                [&](const std::u16string &val, const lb_item &elem) {
                    return lb_compare(b, elem.text, val, true) > 0;
                });
            at = (int)(pos - b->items.begin());
        } else if (b->parent) {
            tt::GuestScratch<COMPAREITEMSTRUCT_> cis;
            if (!cis) return LB_ERRSPACE;
            tt::UnwindUndo cis_undo(cis.heap ? cis.get() : nullptr, tt::GuestScratchBuf::free_buf);
            int lo = 0, hi = n - 1;
            while (lo <= hi) {
                int mid = (lo + hi) / 2;
                if (mid >= (int)b->items.size()) { hi = (int)b->items.size() - 1; continue; }
                *cis.get() = { ODT_LISTBOX, b->id, b->hwnd, (UINT)mid, b->items[mid].data, (UINT)-1, it.data, (DWORD)b->locale };
                int r = (int)send(b->parent, 0x0039 /* WM_COMPAREITEM */, b->id, (LPARAM)cis.get());
                if (b->dead) return LB_ERR;
                if (r < 0) lo = mid + 1;
                else if (r > 0) hi = mid - 1;
                else { lo = mid; break; }
                hi = std::min(hi, (int)b->items.size() - 1);
            }
            at = std::min(lo, (int)b->items.size());
        } else {
            at = n;
        }
    } else if (at > n) return LB_ERR;   /* past the end (Windows); -1 appends */
    else if (at < 0) at = n;
    at = std::clamp(at, 0, (int)b->items.size());
    if (!tt::try_vec_grow(b->items, b->items.size() + 1u)) return LB_ERRSPACE;
    b->items.insert(b->items.begin() + at, std::move(it));
    if (b->capacity < (int)b->items.size()) b->capacity = (int)b->items.size();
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
static int insert(listbox *b, int at, LPARAM lp, bool sorted)
{
    if (is_nodata(b)) {
        int n = b->nodata_count;
        if (n < 0 || n >= INT_MAX) return LB_ERR;
        if (sorted) at = n;
        else if (at > n) return LB_ERR;
        else if (at < 0) at = n;
        b->nodata_count++;
        nodata_sel_shift_insert(b, at);
        if (b->capacity < b->nodata_count) b->capacity = b->nodata_count;
        if (b->cur >= at) b->cur++;
        if (b->caret >= at) b->caret++;
        if (b->anchor >= at) b->anchor++;
        update_scroll(b);
        redraw(b);
        HWND hw = b->hwnd;
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_) NotifyWinEvent_(0x8000 /* EVENT_OBJECT_CREATE */, hw, -4 /* OBJID_CLIENT */, at + 1);
        return at;
    }
    lb_item it;
    if (has_strings(b)) {
        int fp = from_param(b, lp, it.text);
        if (fp < 0) return fp;
    } else it.data = (ULONG_PTR)lp;
    return insert_item(b, at, std::move(it), sorted);
}
static int lb_dir(listbox *b, UINT attrs, LPARAM lp)
{
    std::u16string spec;
    int fp = from_param(b, lp, spec);
    if (fp < 0) return fp;
    if (spec.empty()) spec = u"*";
    typedef HANDLE (WINAPI *fff_t)(LPCWSTR, LB_FIND_DATAW_ *);
    typedef BOOL (WINAPI *fnf_t)(HANDLE, LB_FIND_DATAW_ *);
    typedef BOOL (WINAPI *fc_t)(HANDLE);
    typedef DWORD (WINAPI *gld_t)(void);
    fff_t pFff = CTRL_API("kernel32", "FindFirstFileW", fff_t);
    fnf_t pFnf = CTRL_API("kernel32", "FindNextFileW", fnf_t);
    fc_t  pFc  = CTRL_API("kernel32", "FindClose", fc_t);
    gld_t pGld = CTRL_API("kernel32", "GetLogicalDrives", gld_t);
    if (!pFff || !pFnf || !pFc) return LB_ERR;

    bool excl = (attrs & 0x8000u /* DDL_EXCLUSIVE */) != 0;
    bool want_dirs = (attrs & 0x0010u /* DDL_DIRECTORY */) != 0;
    bool want_drives = (attrs & 0x4000u /* DDL_DRIVES */) != 0;
    UINT file_mask = attrs & 0x0027u; /* RO|HIDDEN|SYSTEM|ARCHIVE */
    std::vector<std::u16string> files, dirs;
    if (!excl || want_dirs || file_mask) {
        LB_FIND_DATAW_ fd = {};
        HANDLE hf = pFff((LPCWSTR)spec.c_str(), &fd);
        if (hf != (HANDLE)(intptr_t)-1) {
            do {
                bool is_dir = (fd.dwFileAttributes & 0x10u) != 0;
                if (is_dir) {
                    if (!want_dirs) continue;
                    if (fd.cFileName[0] == '.' && fd.cFileName[1] == 0) continue;
                    if ((fd.dwFileAttributes & 0x02u) && !(attrs & 0x0002u)) continue;
                    if ((fd.dwFileAttributes & 0x04u) && !(attrs & 0x0004u)) continue;
                    std::u16string d = u"["; d += (const char16_t *)fd.cFileName; d += u"]";
                    if (!tt::try_vec_grow(dirs, dirs.size() + 1u)) { pFc(hf); return LB_ERRSPACE; }
                    dirs.push_back(std::move(d));
                } else {
                    if (excl && !file_mask) continue;
                    if ((fd.dwFileAttributes & 0x02u) && !(attrs & 0x0002u)) continue;
                    if ((fd.dwFileAttributes & 0x04u) && !(attrs & 0x0004u)) continue;
                    if (!tt::try_vec_grow(files, files.size() + 1u)) { pFc(hf); return LB_ERRSPACE; }
                    files.emplace_back((const char16_t *)fd.cFileName);
                }
            } while (pFnf(hf, &fd));
            pFc(hf);
        }
    }
    auto cmp = [b](const std::u16string &x, const std::u16string &y) { return lb_compare(b, x, y, true) < 0; };
    std::sort(files.begin(), files.end(), cmp);
    std::sort(dirs.begin(), dirs.end(), cmp);
    auto add_u16 = [&](const std::u16string &s) -> int {
        if (is_nodata(b)) return insert(b, -1, 0, true);
        lb_item it;
        if (has_strings(b)) {
            if (!tt::try_str_reserve(it.text, s.size())) return LB_ERRSPACE;
            it.text = s;
        }
        return insert_item(b, -1, std::move(it), true);
    };
    int last = LB_ERR;
    for (auto &s : files) { int r = add_u16(s); if (r == LB_ERRSPACE) return LB_ERRSPACE; if (r >= 0) last = r; if (b->dead) return LB_ERR; }
    for (auto &s : dirs)  { int r = add_u16(s); if (r == LB_ERRSPACE) return LB_ERRSPACE; if (r >= 0) last = r; if (b->dead) return LB_ERR; }
    if (want_drives && pGld) {
        DWORD mask = pGld();
        for (int i = 0; i < 26; i++) {
            if (mask & (1u << i)) {
                std::u16string drv = { u'[', u'-', (char16_t)(u'a' + i), u'-', u']' };
                int r = add_u16(drv);
                if (r == LB_ERRSPACE) return LB_ERRSPACE;
                if (r >= 0) last = r;
                if (b->dead) return LB_ERR;
            }
        }
    }
    return last;
}
static void select_only(listbox *b, int i)
{
    sel_set_all(b, false);
    if (i >= 0 && i < count(b)) sel_set(b, i, true);
}
static void draw_od_item(listbox *b, HDC dc, const RECT &c, bool disabled, int idx, UINT action, bool sel, bool foc, bool ctlcolor)
{
    if (idx < b->top || idx >= count(b)) return;
    int y = 0;
    for (int k = b->top; k < idx; k++) y += height_of(b, k);
    if (y >= c.bottom) return;
    if (ctlcolor) {
        send(b->parent ? b->parent : b->hwnd, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd);
        if (b->dead) return;
    }
    RECT r = { c.left, y, c.right, y + height_of(b, idx) };
    tt::GuestScratch<DRAWITEMSTRUCT_> di;
    if (!di) return;
    tt::UnwindUndo di_undo(di.heap ? di.get() : nullptr, tt::GuestScratchBuf::free_buf);
    *di.get() = { ODT_LISTBOX, b->id, (UINT)idx, action,
        (UINT)((sel ? ODS_SELECTED : 0) | (foc ? ODS_FOCUS : 0) | (disabled ? ODS_DISABLED : 0)),
        b->hwnd, dc, r, idx < (int)b->items.size() ? b->items[idx].data : 0 };
    send(b->parent, 0x002B /* WM_DRAWITEM */, b->id, (LPARAM)di.get());
}
static void lb_release_dc_unwind(void *p)
{
    if (!p) return;
    U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
    if (ReleaseDC_) ReleaseDC_(nullptr, (HDC)p);
}
static void lb_end_paint_unwind(void *p)
{
    HDC dc = (HDC)p;
    if (!dc) return;
    U32(HWND (WINAPI *)(HDC), WindowFromDC);
    U32(BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *), EndPaint);
    U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
    HWND w = WindowFromDC_ ? WindowFromDC_(dc) : nullptr;
    if (w && EndPaint_) { PAINTSTRUCT_ ps = {}; ps.hdc = dc; EndPaint_(w, &ps); }
    else if (ReleaseDC_) ReleaseDC_(nullptr, dc);
}
static void draw_focus_item(listbox *b, int idx, bool foc)
{
    if (!b->redraw || !owner_draw(b) || !b->parent || idx < 0 || idx >= count(b)) return;
    U32(BOOL (WINAPI *)(HWND), IsWindowVisible);
    U32(HDC (WINAPI *)(HWND), GetDC);
    U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
    if (!IsWindowVisible_ || !IsWindowVisible_(b->hwnd) || !GetDC_ || !ReleaseDC_) return;
    if (HDC dc = GetDC_(b->hwnd)) {
        tt::UnwindUndo dc_undo(dc, lb_release_dc_unwind);
        RECT c; client_rect(b->hwnd, &c);
        typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
        if (icr_t IntersectClipRect_ = CTRL_API("gdi32", "IntersectClipRect", icr_t)) IntersectClipRect_(dc, c.left, c.top, c.right, c.bottom);
        tt_window *w = tt_window_get(b->hwnd);
        bool disabled = w && !w->enabled;
        bool sel = multi(b) ? sel_get(b, idx) : idx == b->cur;
        draw_od_item(b, dc, c, disabled, idx, 4 /* ODA_FOCUS */, sel, foc, false);
        dc_undo.end();
        ReleaseDC_(b->hwnd, dc);
    }
}
static int set_cur(listbox *b, int i, bool by_user, bool defer_notify = false)
{
    int prev = b->cur;
    if (i < -1 || i >= count(b)) i = -1;
    if (!multi(b)) { b->cur = i; select_only(b, i); }
    b->caret = i;
    if (by_user && i >= 0) b->anchor = i;
    ensure_visible(b, i);
    if (b->redraw) {
        U32(BOOL (WINAPI *)(HWND), IsWindowVisible);
        U32(HDC (WINAPI *)(HWND), GetDC);
        U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
        if (IsWindowVisible_ && IsWindowVisible_(b->hwnd) && GetDC_ && ReleaseDC_) {
            if (HDC dc = GetDC_(b->hwnd)) {
                tt::UnwindUndo dc_undo(dc, lb_release_dc_unwind);
                if (owner_draw(b) && b->parent) {
                    RECT c; client_rect(b->hwnd, &c);
                    typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
                    if (icr_t IntersectClipRect_ = CTRL_API("gdi32", "IntersectClipRect", icr_t)) IntersectClipRect_(dc, c.left, c.top, c.right, c.bottom);
                    tt_window *w = tt_window_get(b->hwnd);
                    bool disabled = w && !w->enabled;
                    if (b->focused && prev >= 0 && prev != i) draw_od_item(b, dc, c, disabled, prev, 4 /* ODA_FOCUS */, true, false, false);
                    if (!b->dead && prev >= 0 && prev != i) draw_od_item(b, dc, c, disabled, prev, 2 /* ODA_SELECT */, false, false, true);
                    if (!b->dead && i >= 0) draw_od_item(b, dc, c, disabled, i, 2 /* ODA_SELECT */, true, false, true);
                    if (!b->dead && b->focused && i >= 0) draw_od_item(b, dc, c, disabled, i, 4 /* ODA_FOCUS */, true, true, false);
                } else {
                    send(b->parent ? b->parent : b->hwnd, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd);
                }
                dc_undo.end();
                ReleaseDC_(b->hwnd, dc);
                if (b->dead) return LB_ERR;
            }
        }
    }
    if (i >= 0) {
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_) {
            NotifyWinEvent_(0x8005 /* EVENT_OBJECT_FOCUS */, b->hwnd, -4 /* OBJID_CLIENT */, i + 1);
            if (!b->dead) NotifyWinEvent_(0x8006 /* EVENT_OBJECT_SELECTION */, b->hwnd, -4 /* OBJID_CLIENT */, i + 1);
        }
        if (b->dead) return LB_ERR;
    }
    redraw(b);
    if (by_user && !defer_notify && !(b->style & LBS_NOSEL)) notify(b, LBN_SELCHANGE);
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
    col_t SetTextColor_ = CTRL_API("gdi32", "SetTextColor", col_t), SetBkColor_ = CTRL_API("gdi32", "SetBkColor", col_t);
    typedef int (WINAPI *mode_t)(HDC, int);
    mode_t SetBkMode_ = CTRL_API("gdi32", "SetBkMode", mode_t);
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    sel_t SelectObject_ = CTRL_API("gdi32", "SelectObject", sel_t);
    if (!BeginPaint_ || !EndPaint_) return;
    PAINTSTRUCT_ ps;
    HDC dc = BeginPaint_(b->hwnd, &ps);
    if (!dc) return;
    tt::UnwindUndo paint_undo(dc, lb_end_paint_unwind);
    if (!b->redraw) { paint_undo.end(); EndPaint_(b->hwnd, &ps); return; }
    RECT c; client_rect(b->hwnd, &c);
    typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
    if (icr_t IntersectClipRect_ = CTRL_API("gdi32", "IntersectClipRect", icr_t)) IntersectClipRect_(dc, c.left, c.top, c.right, c.bottom);
    HANDLE old_font = b->font && SelectObject_ ? SelectObject_(dc, b->font) : nullptr;
    /* background: the parent (or self if parentless, as on Windows) may supply a brush via WM_CTLCOLORLISTBOX */
    HANDLE bg = (HANDLE)send(b->parent ? b->parent : b->hwnd, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd);
    if (b->dead) { if (old_font && SelectObject_) SelectObject_(dc, old_font); paint_undo.end(); EndPaint_(b->hwnd, &ps); return; }
    if (!bg && GetSysColorBrush_) bg = GetSysColorBrush_(5 /* COLOR_WINDOW */);
    if (FillRect_ && bg) FillRect_(dc, &c, bg);
    tt_window *w = tt_window_get(b->hwnd);
    bool disabled = w && !w->enabled;
    int y = 0;
    for (int i = b->top; i < count(b) && y < c.bottom; i++) {
        int h = height_of(b, i);
        RECT r = { c.left, y, c.right, y + h };
        bool sel = multi(b) ? sel_get(b, i) : i == b->cur;
        bool foc = b->focused && i == (multi(b) ? b->caret : b->cur);
        if (owner_draw(b)) {
            if (b->parent) {
                tt::GuestScratch<DRAWITEMSTRUCT_> di;
                if (di) {
                    tt::UnwindUndo di_undo(di.heap ? di.get() : nullptr, tt::GuestScratchBuf::free_buf);
                    *di.get() = { ODT_LISTBOX, b->id, (UINT)i, ODA_DRAWENTIRE, (UINT)((sel ? ODS_SELECTED : 0) | (foc ? ODS_FOCUS : 0) | (disabled ? ODS_DISABLED : 0)),
                                  b->hwnd, dc, r, i < (int)b->items.size() ? b->items[i].data : 0 };
                    send(b->parent, 0x002B /* WM_DRAWITEM */, b->id, (LPARAM)di.get());
                }
            }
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
    paint_undo.end();
    EndPaint_(b->hwnd, &ps);
}
static void font_height(listbox *b)
{
    if (owner_draw(b)) return;
    U32(HDC (WINAPI *)(HWND), GetDC);
    U32(int (WINAPI *)(HWND, HDC), ReleaseDC);
    typedef BOOL (WINAPI *tm_t)(HDC, TEXTMETRICW_ *);
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    tm_t tm = CTRL_API("gdi32", "GetTextMetricsW", tm_t);
    sel_t so = CTRL_API("gdi32", "SelectObject", sel_t);
    if (!GetDC_ || !tm) return;
    HDC dc = GetDC_(b->hwnd);
    if (!dc) return;
    HANDLE old = b->font && so ? so(dc, b->font) : nullptr;
    TEXTMETRICW_ m = {};
    if (tm(dc, &m) && m.tmHeight > 0) {
        b->item_height = m.tmHeight;
        if (m.tmAveCharWidth > 0) b->col_width = 15 * m.tmAveCharWidth;
    }
    if (old && so) so(dc, old);
    if (ReleaseDC_) ReleaseDC_(b->hwnd, dc);
}
static void select_range(listbox *b, int a, int z, bool on)
{
    if (a > z) { int t = a; a = z; z = t; }
    int n = count(b);
    if (a < 0) a = 0;
    if (z >= n) z = n - 1;
    if (a > z) return;
    if (is_nodata(b)) {
        if (!multi(b)) return;
        if (a == 0 && z == n - 1) { sel_set_all(b, on); return; }
        nodata_sel_range(b, a, z, on);
        return;
    }
    for (int i = a; i <= z; i++) sel_set(b, i, on);
}
static void click(listbox *b, int i, WPARAM keys, bool from_key = false, bool defer_notify = false)
{
    if (i < 0) return;
    if (multi(b)) {
        if (b->style & LBS_EXTENDEDSEL) {
            if ((keys & 0x4 /* MK_SHIFT */) && b->anchor >= 0) { if (!(keys & 0x8)) select_only(b, -1); select_range(b, b->anchor, i, true); }
            else if (keys & 0x8 /* MK_CONTROL */) { sel_set(b, i, !sel_get(b, i)); b->anchor = i; }
            else { select_only(b, i); b->anchor = i; }
            b->caret = i;
        } else {
            /* LBS_MULTIPLESEL: click toggles and updates anchor; arrow key moves caret only */
            if (!from_key) {
                sel_set(b, i, !sel_get(b, i));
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
    if (!defer_notify && !(b->style & LBS_NOSEL)) notify(b, LBN_SELCHANGE);
}

static LRESULT listbox_msg(listbox *b, UINT m, WPARAM wp, LPARAM lp, bool *handled)
{
    *handled = true;
    int n = count(b);
    bool valid = (int)wp >= 0 && (int)wp < n;
    switch (m) {
    case 0x0180: return insert(b, -1, lp, true);                                   /* LB_ADDSTRING */
    case 0x0181: return insert(b, (int)wp, lp, false);                             /* LB_INSERTSTRING */
    case 0x0182: {                                                                 /* LB_DELETESTRING */
        int idx = (int)wp;
        if (!valid) return LB_ERR;
        HWND hw = b->hwnd, par = b->parent; UINT id = b->id; bool od = owner_draw(b);
        ULONG_PTR data = 0;
        if (is_nodata(b)) {
            b->nodata_count--;
            nodata_sel_shift_delete(b, idx);
        } else {
            if (idx >= (int)b->items.size()) return LB_ERR;
            data = b->items[(size_t)idx].data;
            b->items.erase(b->items.begin() + idx);
        }
        int rem = count(b);
        if (b->cur == idx) b->cur = -1; else if (b->cur > idx) b->cur--;
        if (b->caret >= idx && b->caret > 0) b->caret--;
        if (b->anchor >= rem) b->anchor = rem - 1;
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_) {
            NotifyWinEvent_(0x8001 /* EVENT_OBJECT_DESTROY */, hw, -4 /* OBJID_CLIENT */, idx + 1);
            if (!lb_alive(hw, b)) return LB_ERR;
        }
        if (rem == 0 && count(b) == 0) {
            send(hw, 0x0184 /* LB_RESETCONTENT */, 0, 0);
            if (!lb_alive(hw, b)) return LB_ERR;
            delete_notify_item(hw, par, id, od, idx, data);
            if (!lb_alive(hw, b)) return LB_ERR;
            return count(b);
        }
        delete_notify_item(hw, par, id, od, idx, data);
        if (!lb_alive(hw, b)) return LB_ERR;
        set_top(b, b->top);
        redraw(b);
        return count(b);
    }
    case 0x0184: {                                                                 /* LB_RESETCONTENT */
        std::vector<lb_item> old;
        old.swap(b->items);
        b->nodata_count = 0; b->nodata_sel.clear(); b->cur = b->caret = b->anchor = -1; b->top = 0;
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
        if ((int)lp == -1) { sel_set_all(b, wp != 0); }
        else if ((int)lp >= 0 && (int)lp < n) { sel_set(b, (int)lp, wp != 0); b->caret = (int)lp; if (wp) b->anchor = (int)lp; }
        else return LB_ERR;
        redraw(b);
        return 0;
    case 0x0186:                                                                   /* LB_SETCURSEL */
        if (multi(b)) return LB_ERR;
        if ((int)wp < -1 || (int)wp >= n) return LB_ERR;   /* out of range: the selection stays (Win11 26100) */
        return set_cur(b, (int)wp, false);
    case 0x0187:                                                                   /* LB_GETSEL */
        if (!valid) return LB_ERR;
        if (multi(b)) return sel_get(b, (int)wp);
        return (int)wp == b->cur;
    case 0x0188: return multi(b) ? (b->caret >= 0 ? b->caret : 0) : b->cur;        /* LB_GETCURSEL */
    case 0x0189:                                                                   /* LB_GETTEXT */
        if (!valid) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        if (is_nodata(b)) { if (lp) { ULONG_PTR z = 0; if (!tt_poke_copy((void *)lp, &z, sizeof z)) return LB_ERR; } return sizeof(ULONG_PTR); }
        if ((int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        if (!has_strings(b)) { if (lp) { ULONG_PTR d = b->items[(int)wp].data; if (!tt_poke_copy((void *)lp, &d, sizeof d)) return LB_ERR; } return sizeof(ULONG_PTR); }
        return text_out(b, b->items[(int)wp].text, lp);
    case 0x018A:                                                                   /* LB_GETTEXTLEN */
        if (!valid) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        /* Win11 26100 (x64 & WOW64 x86): comctl32 v6 returns 8 on LBS_NODATA even under WOW64; user32 v5 returns sizeof(ULONG_PTR). */
        if (is_nodata(b)) return b->v6 ? 8 : (LRESULT)sizeof(ULONG_PTR);
        if ((int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        return has_strings(b) ? text_len(b, b->items[(int)wp].text) : (LRESULT)sizeof(ULONG_PTR);
    case 0x018B: return n;                                                         /* LB_GETCOUNT */
    case 0x018D: return lb_dir(b, (UINT)wp, lp);                                   /* LB_DIR */
    case 0x018F: case 0x01A2: case 0x018C: {                                       /* LB_FINDSTRING / LB_FINDSTRINGEXACT / LB_SELECTSTRING */
        if (is_nodata(b)) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return LB_ERR; }
        if (!n) return LB_ERR;
        int start = (int)wp < -1 || (int)wp >= n ? -1 : (int)wp;
        std::u16string key;
        if (has_strings(b)) {
            int fp = from_param(b, lp, key);
            if (fp < 0 || key.empty()) return LB_ERR;   /* an empty string finds nothing (Win11 26100) */
        }
        for (int k = 1; k <= n; k++) {
            int i = (start + k) % n;
            if (i >= (int)b->items.size()) continue;
            bool hit = has_strings(b) ? (m == 0x01A2 ? !lb_compare(b, b->items[i].text, key, false) : prefix_match(b, b->items[i].text, key))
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
        if (n <= 0) return 0;
        if (is_nodata(b)) return nodata_sel_count(b);
        int k = 0; for (int i = 0; i < (int)b->items.size(); i++) k += b->items[(size_t)i].sel;
        return k;
    }
    case 0x0191: {                                                                 /* LB_GETSELITEMS */
        if (!multi(b)) return LB_ERR;
        int lim = (int)wp;
        if (lim <= 0 || n <= 0) return 0;
        if (is_nodata(b)) {
            int k = std::min(nodata_sel_count(b), lim);
            if (!k) return 0;
            size_t bytes = 0;
            if (!lp || !tt::checked_mul((size_t)k, sizeof(int), &bytes)) return LB_ERR;
            std::vector<int> out;
            if (!tt::try_vec_grow(out, (size_t)k)) return LB_ERRSPACE;
            for (const auto &s : b->nodata_sel) {
                for (int i = s.lo; i <= s.hi && (int)out.size() < k; i++) out.push_back(i);
                if ((int)out.size() >= k) break;
            }
            if (!out.empty() && !tt_poke_copy((void *)lp, out.data(), out.size() * sizeof(int))) return LB_ERR;
            return (LRESULT)out.size();
        }
        int k = 0;
        for (int i = 0; i < n && k < lim; i++) if (sel_get(b, i)) k++;
        if (!k) return 0;
        size_t bytes = 0;
        if (!lp || !tt::checked_mul((size_t)k, sizeof(int), &bytes)) return LB_ERR;
        std::vector<int> out;
        if (!tt::try_vec_grow(out, (size_t)k)) return LB_ERRSPACE;
        for (int i = 0; i < n && (int)out.size() < k; i++) if (sel_get(b, i)) out.push_back(i);
        if (!out.empty() && !tt_poke_copy((void *)lp, out.data(), out.size() * sizeof(int))) return LB_ERR;
        return (LRESULT)out.size();
    }
    case 0x0183: case 0x019B: {                                                    /* LB_SELITEMRANGEEX / LB_SELITEMRANGE */
        if (!multi(b)) return LB_ERR;
        if (m == 0x019B) select_range(b, LOWORD(lp), HIWORD(lp), wp != 0);
        else if ((int)lp >= (int)wp) select_range(b, (int)wp, (int)lp, true);
        else select_range(b, (int)lp, (int)wp, false);
        redraw(b);
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_) NotifyWinEvent_(0x8009 /* EVENT_OBJECT_SELECTIONWITHIN */, b->hwnd, -4 /* OBJID_CLIENT */, 0);
        return 0;
    }
    case 0x0192: return TRUE;                                                      /* LB_SETTABSTOPS */
    case 0x0193: return b->horz_extent;                                            /* LB_GETHORIZONTALEXTENT */
    case 0x0194: b->horz_extent = (int)wp; b->horz_extent_set = true; update_hscroll(b); return 0; /* LB_SETHORIZONTALEXTENT */
    case 0x0195: if ((int)wp > 0) b->col_width = (int)wp; update_scroll(b); redraw(b); return 0; /* LB_SETCOLUMNWIDTH */
    case 0x0198: {                                                                 /* LB_GETITEMRECT */
        if (!lp || (int)wp < 0 || ((int)wp >= n && n)) return LB_ERR;
        RECT r = {};
        bool vis = item_rect(b, (int)wp, &r);
        if (!tt_poke_copy((void *)lp, &r, sizeof r)) return LB_ERR;
        return vis ? 1 : 0;
    }
    case 0x0199:                                                                   /* LB_GETITEMDATA */
        if (!valid) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        if (is_nodata(b)) return 0;
        return (int)wp < (int)b->items.size() ? (LRESULT)b->items[(int)wp].data : 0;
    case 0x019A:                                                                   /* LB_SETITEMDATA */
        if ((int)wp == -1) { for (auto &it : b->items) it.data = (ULONG_PTR)lp; return TRUE; }
        if (!valid) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        if (is_nodata(b)) return TRUE;
        if ((int)wp >= (int)b->items.size()) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return LB_ERR; }
        b->items[(int)wp].data = (ULONG_PTR)lp;
        return TRUE;
    case 0x019C: if (!valid) return LB_ERR; b->anchor = (int)wp; return 0;         /* LB_SETANCHORINDEX */
    case 0x019D: return b->anchor;                                                 /* LB_GETANCHORINDEX */
    case 0x019E: if (!valid) return LB_ERR; b->caret = (int)wp; ensure_visible(b, (int)wp); redraw(b); return 0;   /* LB_SETCARETINDEX */
    case 0x019F: return b->caret >= 0 ? b->caret : 0;                              /* LB_GETCARETINDEX */
    case 0x01A0: {                                                                 /* LB_SETITEMHEIGHT */
        UINT h_val = LOWORD(lp), max_h = b->v6 ? 65535u : 255u;
        if (h_val == 0 || h_val > max_h) return LB_ERR;
        if ((b->style & LBS_OWNERDRAWVARIABLE) && (int)wp >= 0 && (int)wp < (int)b->items.size()) b->items[(int)wp].height = (int)h_val;
        else b->item_height = (int)h_val;
        update_scroll(b); redraw(b);
        return 0;
    }
    case 0x01A1:                                                                   /* LB_GETITEMHEIGHT */
        if ((b->style & LBS_OWNERDRAWVARIABLE) && n && !valid) return LB_ERR;
        return height_of(b, (int)wp);
    case 0x01A5: { int o = b->locale; b->locale = (int)wp; return o; }            /* LB_SETLOCALE */
    case 0x01A6: return b->locale;                                                 /* LB_GETLOCALE */
    case 0x01A7: {                                                                 /* LB_SETCOUNT (LBS_NODATA) */
        if (!is_nodata(b)) { if (!b->v6) tt_set_last_error(1433 /* ERROR_SETCOUNT_ON_BAD_LB */); return LB_ERR; }
        /* Win11 accepts negative counts (user32:listbox:2004 / comctl32:listbox:2192); clamp selection/scroll safely. */
        b->nodata_count = (int)wp;
        if (b->nodata_count <= 0) { b->nodata_sel.clear(); }
        else {
            while (!b->nodata_sel.empty() && b->nodata_sel.back().lo >= b->nodata_count) b->nodata_sel.pop_back();
            if (!b->nodata_sel.empty() && b->nodata_sel.back().hi >= b->nodata_count) b->nodata_sel.back().hi = b->nodata_count - 1;
        }
        if (b->nodata_count > b->capacity) b->capacity = b->nodata_count;
        update_scroll(b); redraw(b);
        return 0;
    }
    case 0x01A8: {                                                                 /* LB_INITSTORAGE */
        if (wp > (WPARAM)INT_MAX) return -2;   /* LB_ERRSPACE */
        int64_t cur_n = n > 0 ? n : 0;
        int64_t want = cur_n + (int64_t)wp;
        if (want > INT_MAX) return -2;
        if (!is_nodata(b)) {
            size_t item_bytes = 0, total_bytes = 0;
            if (__builtin_mul_overflow((size_t)want, sizeof(lb_item), &item_bytes) ||
                __builtin_add_overflow(item_bytes, (size_t)(DWORD)lp, &total_bytes) ||
                !tt::try_alloc_probe(total_bytes))
                return -2;
        }
        if ((int)want > b->capacity) {
            if (!is_nodata(b) && !tt::try_vec_grow(b->items, (size_t)std::min<int64_t>(want, 0x10000)))
                return -2;
            b->capacity = (int)want;
        }
        return b->capacity;
    }
    case 0x01A9: {                                                                 /* LB_ITEMFROMPOINT */
        if (n <= 0) return 0x1FFFF;
        int x = (short)LOWORD(lp), y = (short)HIWORD(lp);
        RECT c; client_rect(b->hwnd, &c);
        bool outside = x < 0 || x >= c.right || y < 0 || y >= c.bottom;
        int idx = b->top;
        if (y >= 0) {
            int yy = 0, last_vis = b->top;
            bool matched = false;
            for (int k = b->top; k < n && yy < c.bottom; k++) {
                last_vis = k;
                int h = height_of(b, k);
                if (y < yy + h) { idx = k; matched = true; break; }
                yy += h;
            }
            if (!matched) { idx = last_vis; outside = true; }
        }
        return MAKELONG(idx, outside ? 1 : 0);
    }
    case 0x01B2: return items_per_col(b);                                          /* LB_GETLISTBOXINFO: items per column */
    }
    *handled = false;
    return 0;   /* not a list box message */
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
        if (!comctl_v6_active()) tt_set_real_class(h, "ListBox");
        tt_window *w = tt_window_get(h);
        b = new (std::nothrow) listbox();
        if (!b) return m == 0x0081 ? FALSE : -1;
        b->hwnd = h;
        b->parent = w ? w->parent : nullptr;
        b->style = w ? w->style : 0;
        b->id = w ? (UINT)w->id : 0;
        b->ansi = w && !w->unicode;
        b->v6 = comctl_v6_active();
        b->orig_hscroll = (b->style & WS_HSCROLL_) != 0;
        if ((b->style & LBS_OWNERDRAWVARIABLE) && (b->style & LBS_OWNERDRAWFIXED)) b->style &= ~LBS_OWNERDRAWVARIABLE;
        if (b->style & LBS_EXTENDEDSEL) b->style &= ~LBS_MULTIPLESEL;
        if (b->orig_hscroll && !(b->style & LBS_DISABLENOSCROLL) && w) w->style &= ~WS_HSCROLL_;
        b->refs = 2;   /* 1 for lb_map, 1 for local br */
        {
            tt::SysvScopedLock l(lb_lock);
            auto it = lb_map.find(h);
            if (it == lb_map.end()) {
                if (!tt::try_hash_insert_probe(lb_map)) {
                    l.unlock();
                    delete b;
                    return m == 0x0081 ? FALSE : -1;
                }
                lb_map.emplace(h, b);
                lb_bloom.add_locked((uintptr_t)h);
            } else {
                it->second = b;
            }
        }
        br = lb_ref(b, lb_ref::adopt_t{});
        font_height(b);
        if (b->orig_hscroll && (b->style & LBS_DISABLENOSCROLL)) update_hscroll(b);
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
        bool handled = false;
        LRESULT r = listbox_msg(b, m, wp, lp, &handled);
        if (handled) return r;
    }
    switch (m) {
    case 0x0081: return DefWindowProcW_ ? DefWindowProcW_(h, m, wp, lp) : TRUE;    /* WM_NCCREATE */
    case 0x0001: return 0;                                                         /* WM_CREATE */
    case 0x000F: paint(b); return 0;                                               /* WM_PAINT */
    case 0x0014: {                                                                 /* WM_ERASEBKGND */
        HDC dc = (HDC)wp;
        if (dc) {
            HANDLE bg = (HANDLE)send(b->parent ? b->parent : b->hwnd, 0x0134 /* WM_CTLCOLORLISTBOX */, (WPARAM)dc, (LPARAM)b->hwnd);
            if (!b->dead) {
                U32(int (WINAPI *)(HDC, const RECT *, HANDLE), FillRect);
                U32(HANDLE (WINAPI *)(int), GetSysColorBrush);
                if (!bg && GetSysColorBrush_) bg = GetSysColorBrush_(5 /* COLOR_WINDOW */);
                RECT c; client_rect(b->hwnd, &c);
                if (FillRect_ && bg) FillRect_(dc, &c, bg);
            }
        }
        return 1;
    }
    case 0x0030: b->font = (HANDLE)wp; font_height(b); if (lp) redraw(b); return 0;  /* WM_SETFONT */
    case 0x0031: return (LRESULT)b->font;                                          /* WM_GETFONT */
    case 0x000B:                                                                   /* WM_SETREDRAW */
        b->redraw = wp != 0;
        if (!wp) b->dirty_redraw = false;
        else if (b->dirty_redraw) { b->dirty_redraw = false; if (!(b->style & LBS_NOREDRAW)) invalidate(b->hwnd); }
        return 0;
    case 0x0046: {                                                                 /* WM_WINDOWPOSCHANGING */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(WINDOWPOS_))) return 0;
        WINDOWPOS_ *pos = (WINDOWPOS_ *)lp;
        if (!(pos->flags & 1 /* SWP_NOSIZE */) && !(b->style & LBS_NOINTEGRALHEIGHT) &&
            !(b->style & LBS_OWNERDRAWVARIABLE) && b->item_height > 0) {
            if (tt_window *w = tt_window_get(h)) {
                U32(BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD), AdjustWindowRectEx);
                RECT rc = { 0, 0, 0, 0 };
                if (AdjustWindowRectEx_) AdjustWindowRectEx_(&rc, w->style & ~(WS_HSCROLL_ | WS_VSCROLL_), FALSE, w->exstyle);
                int nc_h = rc.bottom - rc.top;
                int ch = pos->cy - nc_h;
                if (ch > 0) pos->cy = (ch / b->item_height) * b->item_height + nc_h;
            }
        }
        return 0;
    }
    case 0x0005: set_top(b, b->top); update_hscroll(b); return 0;                  /* WM_SIZE */
    case 0x0087: return 0x0001 | 0x0080 /* DLGC_WANTARROWS | DLGC_WANTCHARS */;    /* WM_GETDLGCODE */
    case 0x0007: {                                                                 /* WM_SETFOCUS */
        b->focused = true;
        int fi = multi(b) ? b->caret : b->cur;
        if (fi < 0 && count(b) > 0) fi = 0;
        draw_focus_item(b, fi, true);
        if (!lb_alive(h, b)) return 0;
        redraw(b);
        notify(b, LBN_SETFOCUS);
        if (!lb_alive(h, b)) return 0;
        U32(void (WINAPI *)(DWORD, HWND, LONG, LONG), NotifyWinEvent);
        if (NotifyWinEvent_ && fi >= 0 && fi < count(b))
            NotifyWinEvent_(0x8005 /* EVENT_OBJECT_FOCUS */, b->hwnd, -4 /* OBJID_CLIENT */, fi + 1);
        return 0;
    }
    case 0x0008: {                                                                 /* WM_KILLFOCUS */
        b->focused = false;
        bool was_cap = b->captured;
        if (was_cap) {
            b->captured = false;
            U32(HWND (WINAPI *)(void), GetCapture);
            U32(BOOL (WINAPI *)(void), ReleaseCapture);
            if (GetCapture_ && ReleaseCapture_ && GetCapture_() == h) ReleaseCapture_();
            if (!lb_alive(h, b)) return 0;
        }
        redraw(b);
        if (was_cap && !(b->style & LBS_NOSEL)) {
            notify(b, LBN_SELCHANGE);
            if (!lb_alive(h, b)) return 0;
        }
        notify(b, LBN_KILLFOCUS);
        return 0;
    }
    case 0x0201: {                                                                 /* WM_LBUTTONDOWN */
        U32(HWND (WINAPI *)(HWND), SetCapture);
        U32(HWND (WINAPI *)(HWND), SetFocus);
        if (SetFocus_) SetFocus_(h);
        if (!lb_alive(h, b)) return 0;
        int idx = item_at(b, (short)HIWORD(lp));
        if (b->parent && !(b->style & 0x8000 /* LBS_COMBOBOX */)) {
            LRESULT tr = send(b->parent, 0x0131 /* WM_LBTRACKPOINT */, (WPARAM)(idx >= 0 ? idx : 0), lp);
            if (!lb_alive(h, b) || tr == 2) return 0;
        }
        if (SetCapture_) {
            SetCapture_(h);
            if (!lb_alive(h, b)) return 0;
            b->captured = true;
        }
        bool defer = !(b->style & 0x8000 /* LBS_COMBOBOX */);
        if (idx >= 0 && idx < count(b)) {
            if (!multi(b)) set_cur(b, idx, true, defer);
            else click(b, idx, wp, false, defer);
        }
        return 0;
    }
    case 0x0202:                                                                   /* WM_LBUTTONUP */
        if (b->captured) {
            b->captured = false;
            U32(HWND (WINAPI *)(void), GetCapture);
            U32(BOOL (WINAPI *)(void), ReleaseCapture);
            if (GetCapture_ && ReleaseCapture_ && GetCapture_() == h) ReleaseCapture_();
            if (!lb_alive(h, b)) return 0;
            if (!(b->style & 0x8000 /* LBS_COMBOBOX */) && !(b->style & LBS_NOSEL)) notify(b, LBN_SELCHANGE);
        }
        return 0;
    case 0x0215: b->captured = false; return 0;                                    /* WM_CAPTURECHANGED */
    case 0x0203: if (item_at(b, (short)HIWORD(lp)) >= 0) notify(b, LBN_DBLCLK); return 0; /* WM_LBUTTONDBLCLK */
    case 0x0102: {                                                                 /* WM_CHAR */
        if (wp < 0x20 || !has_strings(b) || !count(b)) return 0;
        int nn = count(b), idx = LB_ERR;
        std::u16string key;
        int start = multi(b) ? b->caret : b->cur;
        if (b->style & LBS_SORT) {
            typedef DWORD (WINAPI *gtc_t)(void);
            gtc_t pGtc = CTRL_API("kernel32", "GetTickCount", gtc_t);
            DWORD now = pGtc ? pGtc() : 0;
            if (now - b->search_tick >= 2000 || b->search_len >= 62) b->search_len = 0;
            b->search_tick = now;
            b->search_buf[b->search_len++] = (WCHAR)wp;
            b->search_buf[b->search_len] = 0;
            key.assign((const char16_t *)b->search_buf, (size_t)b->search_len);
            start = -1;
        } else {
            key.assign(1, (char16_t)wp);
        }
        for (int k = 1; k <= nn; k++) {
            int i = (start + k) % nn;
            if (i < (int)b->items.size() && prefix_match(b, b->items[i].text, key)) { idx = i; break; }
        }
        if (idx >= 0) click(b, idx, 0, true);
        return 0;
    }
    case 0x007D: /* WM_STYLECHANGED */
    case 0x031A: /* WM_THEMECHANGED */
        { U32(BOOL (WINAPI *)(HWND, const RECT *, BOOL), InvalidateRect); if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE); return 0; }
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
extern "C" DWORD tt_listbox_info(HWND h)
{
    lb_ref br = lb_get(h);
    return (br && !br->v6) ? (DWORD)items_per_col(br.get()) : 0;
}
TT_IMAGE_PROCS("user32", wndproc_controls, (void *)listbox_proc)
static LRESULT WINAPI mdiclient_proc(HWND h, UINT m, WPARAM wp, LPARAM lp);   /* MDI section below */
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
    if (is("mdiclient")) { *wnd_extra = 2 * (int)sizeof(void *); *style = 0; return (WNDPROC)mdiclient_proc; }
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
    tt_window *w = tt_window_get(h);
    if (r && !tt_mem_writable(r, sizeof(*r))) {
        if (!w && !tt_xwin_owner(h, NULL)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        else tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    pixman_region32_t u; pixman_region32_init(&u);
    if (!tt_window_update_region(h, &u, erase)) {
        pixman_region32_fini(&u);
        if (tt_xwin_owner(h, NULL)) { if (r) *r = RECT{}; return FALSE; }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    bool any = pixman_region32_not_empty(&u);
    bool nc_or_int = w && !__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) &&
                     (__atomic_load_n(&w->ncpaint_dirty, __ATOMIC_ACQUIRE) || __atomic_load_n(&w->internal_paint, __ATOMIC_ACQUIRE));
    if (r) { pixman_box32_t *e = pixman_region32_extents(&u); *r = any ? RECT{ e->x1, e->y1, e->x2, e->y2 } : RECT{}; }
    pixman_region32_fini(&u);
    return (any || nc_or_int) ? TRUE : FALSE;
}
/* ------------------------------------------------------------------ MDI: MDICLIENT, DefFrameProc, DefMDIChildProc
 * A client's state lives in mdi_map, copied out under mdi_lock and never held across a message. Its children are
 * its WS_EX_MDICHILD children: their control IDs (idFirstChild + n, closing gaps; while there is a Window menu every
 * refresh puts the listed ones, visible and enabled, first) keep the creation order the Window menu lists them in;
 * z-order is WM_MDINEXT's order. */
namespace {
constexpr UINT WM_CREATE_ = 0x0001, WM_DESTROY_ = 0x0002, WM_SIZE_ = 0x0005, WM_SETFOCUS_ = 0x0007, WM_SETREDRAW_ = 0x000B,
    WM_SETTEXT_ = 0x000C, WM_GETTEXT_ = 0x000D, WM_GETTEXTLENGTH_ = 0x000E, WM_CLOSE_ = 0x0010, WM_ERASEBKGND_ = 0x0014,
    WM_CHILDACTIVATE_ = 0x0022, WM_GETMINMAXINFO_ = 0x0024, WM_MDICALCCHILDSCROLL_ = 0x003F,
    WM_WINDOWPOSCHANGED_ = 0x0047, WM_NCCREATE_ = 0x0081, WM_NCDESTROY_ = 0x0082, WM_NCACTIVATE_ = 0x0086,
    WM_SYSCHAR_ = 0x0106, WM_COMMAND_ = 0x0111, WM_SYSCOMMAND_ = 0x0112, WM_MENUCHAR_ = 0x0120, WM_LBUTTONDOWN_ = 0x0201,
    WM_PARENTNOTIFY_ = 0x0210, WM_NEXTMENU_ = 0x0213, WM_MDICREATE_ = 0x0220, WM_MDIDESTROY_ = 0x0221,
    WM_MDIACTIVATE_ = 0x0222, WM_MDIRESTORE_ = 0x0223, WM_MDINEXT_ = 0x0224, WM_MDIMAXIMIZE_ = 0x0225,
    WM_MDITILE_ = 0x0226, WM_MDICASCADE_ = 0x0227, WM_MDIICONARRANGE_ = 0x0228, WM_MDIGETACTIVE_ = 0x0229,
    WM_MDISETMENU_ = 0x0230, WM_MDIREFRESHMENU_ = 0x0234;
constexpr UINT SC_SIZE_ = 0xF000, SC_MOVE_ = 0xF010, SC_MINIMIZE_ = 0xF020, SC_MAXIMIZE_ = 0xF030, SC_NEXTWINDOW_ = 0xF040,
    SC_PREVWINDOW_ = 0xF050, SC_CLOSE_ = 0xF060, SC_KEYMENU_ = 0xF100, SC_RESTORE_ = 0xF120;
constexpr DWORD WS_MINIMIZE_ = 0x20000000, WS_VISIBLE_ = 0x10000000, WS_DISABLED_ = 0x08000000,
    WS_MAXIMIZEBOX_ = 0x00010000, WS_EX_MDICHILD_ = 0x40;
constexpr int GWL_STYLE_ = -16, GWL_EXSTYLE_ = -20, GWLP_ID_ = -12, GCL_STYLE_ = -26, GCLP_HBRBACKGROUND_ = -10;
constexpr UINT GW_HWNDNEXT_ = 2, GW_OWNER_ = 4, GW_CHILD_ = 5;
constexpr UINT SWP_NOSIZE_ = 0x1, SWP_NOMOVE_ = 0x2, SWP_NOZORDER_ = 0x4, SWP_NOREDRAW_ = 0x8, SWP_NOACTIVATE_ = 0x10,
    SWP_FRAMECHANGED_ = 0x20, SWP_SHOWWINDOW_ = 0x40, SWP_HIDEWINDOW_ = 0x80;
constexpr int SW_HIDE_ = 0, SW_SHOWNORMAL_ = 1, SW_MAXIMIZE_ = 3, SW_SHOWNOACTIVATE_ = 4, SW_SHOW_ = 5, SW_NORMALNA_ = 0xCC;
constexpr UINT MF_BYCOMMAND_ = 0, MF_GRAYED_ = 0x1, MF_DISABLED_ = 0x2, MF_BITMAP_ = 0x4, MF_CHECKED_ = 0x8,
    MF_BYPOSITION_ = 0x400, MF_SEPARATOR_ = 0x800, MF_HELP_ = 0x4000;
constexpr UINT MIIM_ID_ = 0x2, MIIM_SUBMENU_ = 0x4, MIIM_DATA_ = 0x20, MIIM_BITMAP_ = 0x80, MIIM_FTYPE_ = 0x100;
constexpr INT_PTR HBMMENU_SYSTEM_ = 1, HBMMENU_MBAR_RESTORE_ = 2, HBMMENU_MBAR_MINIMIZE_ = 3, HBMMENU_MBAR_CLOSE_ = 5,
    HBMMENU_MBAR_CLOSE_D_ = 6, HBMMENU_MBAR_MINIMIZE_D_ = 7;
constexpr WPARAM SIZE_MINIMIZED_ = 1, SIZE_MAXIMIZED_ = 2;
constexpr WPARAM VK_TAB_ = 0x09, VK_SPACE_ = 0x20, VK_LEFT_ = 0x25, VK_RIGHT_ = 0x27, VK_F4_ = 0x73, VK_F6_ = 0x75;
const HWND HWND_TOP_ = nullptr, HWND_BOTTOM_ = (HWND)1;

struct mdi_pod {
    HWND active = nullptr, raw_active = nullptr, maxed = nullptr;  /* active/maximized child; raw_active stays across raw DestroyWindow */
    HWND pending = nullptr;                       /* created visible, its creation not completed yet (mdi_created) */
    bool maxed_gone = false;                      /* Windows: the maximized child went by WM_MDIDESTROY while not active and
                                                   * still counts as maximized (mdi_destroy) */
    bool has_scroll = false, scroll_pending = false;
    HMENU win_menu = nullptr;
    UINT first = 0;                               /* CLIENTCREATESTRUCT idFirstChild */
    bool titled = false;                          /* title holds the frame's own title (without " - [child]") */
};
struct mdi_info : mdi_pod {
    std::u16string title, frame_caption;
};
struct mdi_create { const void *cls, *title; HANDLE owner; int x, y, cx, cy; DWORD style; LPARAM lp; };   /* MDICREATESTRUCTA/W */
struct mdi_nextmenu { HMENU in, next; HWND wnd; };                                                       /* MDINEXTMENU */
struct mdi_mii { UINT cbSize, fMask, fType, fState, wID; HMENU sub; HANDLE checked, unchecked; ULONG_PTR data; WCHAR *text; UINT cch; HANDLE bmp; };   /* MENUITEMINFOW */
#define MDI_USER32_FUNCS(X) \
    X(LRESULT, SendMessageW, HWND, UINT, WPARAM, LPARAM) \
    X(BOOL, PostMessageW, HWND, UINT, WPARAM, LPARAM) \
    X(LRESULT, DefWindowProcW, HWND, UINT, WPARAM, LPARAM) \
    X(LRESULT, DefWindowProcA, HWND, UINT, WPARAM, LPARAM) \
    X(LONG, GetWindowLongW, HWND, int) \
    X(LONG_PTR, GetWindowLongPtrW, HWND, int) \
    X(LONG_PTR, SetWindowLongPtrW, HWND, int, LONG_PTR) \
    X(ULONG_PTR, GetClassLongPtrW, HWND, int) \
    X(HWND, GetParent, HWND) \
    X(HWND, GetWindow, HWND, UINT) \
    X(BOOL, SetWindowPos, HWND, HWND, int, int, int, int, UINT) \
    X(HANDLE, BeginDeferWindowPos, int) \
    X(HANDLE, DeferWindowPos, HANDLE, HWND, HWND, int, int, int, int, UINT) \
    X(BOOL, EndDeferWindowPos, HANDLE) \
    X(BOOL, ShowWindow, HWND, int) \
    X(BOOL, MoveWindow, HWND, int, int, int, int, BOOL) \
    X(BOOL, IsWindowEnabled, HWND) \
    X(BOOL, IsZoomed, HWND) \
    X(BOOL, IsIconic, HWND) \
    X(BOOL, GetClientRect, HWND, RECT *) \
    X(BOOL, AdjustWindowRectEx, RECT *, DWORD, BOOL, DWORD) \
    X(HWND, SetFocus, HWND) \
    X(HWND, GetActiveWindow, void) \
    X(SHORT, GetKeyState, int) \
    X(HWND, ChildWindowFromPoint, HWND, POINT) \
    X(int, InternalGetWindowText, HWND, WCHAR *, int) \
    X(HWND, CreateWindowExA, DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HMENU, HANDLE, void *) \
    X(HWND, CreateWindowExW, DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HANDLE, void *) \
    X(BOOL, DestroyWindow, HWND) \
    X(HMENU, GetMenu, HWND) \
    X(BOOL, SetMenu, HWND, HMENU) \
    X(BOOL, IsMenu, HMENU) \
    X(int, GetMenuItemCount, HMENU) \
    X(UINT, GetMenuItemID, HMENU, int) \
    X(BOOL, GetMenuItemInfoW, HMENU, UINT, BOOL, mdi_mii *) \
    X(BOOL, InsertMenuItemW, HMENU, UINT, BOOL, const mdi_mii *) \
    X(BOOL, AppendMenuW, HMENU, UINT, UINT_PTR, const WCHAR *) \
    X(BOOL, RemoveMenu, HMENU, UINT, UINT) \
    X(UINT, GetMenuState, HMENU, UINT, UINT) \
    X(HMENU, GetSystemMenu, HWND, BOOL) \
    X(BOOL, EnableMenuItem, HMENU, UINT, UINT) \
    X(BOOL, SetMenuDefaultItem, HMENU, UINT, UINT) \
    X(BOOL, DrawMenuBar, HWND) \
    X(HBRUSH, GetSysColorBrush, int) \
    X(int, FillRect, HDC, const RECT *, HBRUSH) \
    X(WORD, CascadeChildWindows, HWND, UINT) \
    X(WORD, TileChildWindows, HWND, UINT) \
    X(UINT, ArrangeIconicWindows, HWND) \
    X(INT_PTR, DialogBoxIndirectParamW, HANDLE, const void *, HWND, void *, LPARAM) \
    X(BOOL, EndDialog, HWND, INT_PTR) \
    X(HWND, GetDlgItem, HWND, int)
#define MDI_FN(r, n, ...) r (WINAPI *n)(__VA_ARGS__);
struct mdi_user32 {   /* only function pointers: mdi_api checks them all */
    MDI_USER32_FUNCS(MDI_FN)
};
#undef MDI_FN
pthread_mutex_t mdi_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, mdi_info> mdi_map;   /* MDI clients, from WM_NCCREATE to WM_NCDESTROY */
tt::CountingBloom<2048> mdi_bloom;
}  // namespace
static void mdi_forget(HWND h)
{
    if (!mdi_bloom.may_match((uintptr_t)h)) return;
    tt::SysvScopedLock l(mdi_lock);
    if (mdi_map.erase(h)) mdi_bloom.remove_locked((uintptr_t)h);
}   /* NCDESTROY, or no NCDESTROY (thread end) */

/* the user32 functions MDI calls, NULL if one is missing (then MDI does nothing rather than crash) */
static mdi_user32 g_mdi_u;
static int g_mdi_ready = 0;
static bool g_mdi_ok = false;
static pthread_once_t g_mdi_once = PTHREAD_ONCE_INIT;
static void mdi_api_init_once()
{
    bool ok = true;
#define MDI_LOAD(r, n, ...) do { static void *slot_##n = nullptr; g_mdi_u.n = (r (WINAPI *)(__VA_ARGS__))tt_cached_builtin(&slot_##n, "user32", "" #n); if (!g_mdi_u.n) ok = false; } while (0);
    MDI_USER32_FUNCS(MDI_LOAD)
#undef MDI_LOAD
    g_mdi_ok = ok;
    __atomic_store_n(&g_mdi_ready, 1, __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) void mdi_api_init_slow() { pthread_once(&g_mdi_once, mdi_api_init_once); }
static const mdi_user32 *mdi_api()
{
    if (__builtin_expect(!__atomic_load_n(&g_mdi_ready, __ATOMIC_ACQUIRE), 0)) mdi_api_init_slow();
    return g_mdi_ok ? &g_mdi_u : nullptr;
}
static bool mdi_child_of(const mdi_user32 *u, HWND client, HWND h)
{
    return h && u->GetParent(h) == client && (u->GetWindowLongW(h, GWL_EXSTYLE_) & WS_EX_MDICHILD_);
}
/* client's state; an active or maximized child that is gone (destroyed without DefMDIChildProc) reads as none */
static bool mdi_get_pod(const mdi_user32 *u, HWND client, mdi_pod *out)
{
    if (!mdi_bloom.may_match((uintptr_t)client)) return false;
    {
        tt::SysvScopedLock l(mdi_lock);
        auto it = mdi_map.find(client);
        if (it == mdi_map.end()) return false;
        *out = static_cast<const mdi_pod &>(it->second);
    }
    out->raw_active = out->active;
    if (!mdi_child_of(u, client, out->active)) out->active = nullptr;
    if (!mdi_child_of(u, client, out->maxed)) out->maxed = nullptr;
    return true;
}
static bool mdi_get(const mdi_user32 *u, HWND client, mdi_info *out)
{
    if (!mdi_bloom.may_match((uintptr_t)client)) return false;
    {
        tt::SysvScopedLock l(mdi_lock);
        auto it = mdi_map.find(client);
        if (it == mdi_map.end()) return false;
        *out = it->second;
    }
    out->raw_active = out->active;
    if (!mdi_child_of(u, client, out->active)) out->active = nullptr;
    if (!mdi_child_of(u, client, out->maxed)) out->maxed = nullptr;
    return true;
}
template <class F> static void mdi_set(HWND client, F f)
{
    if (!mdi_bloom.may_match((uintptr_t)client)) return;
    tt::SysvScopedLock l(mdi_lock);
    auto it = mdi_map.find(client);
    if (it != mdi_map.end()) f(it->second);
}
/* the client's MDI children in z-order (top first), skip left out */
static std::vector<HWND> mdi_kids(const mdi_user32 *u, HWND client, HWND skip)
{
    std::vector<HWND> v;
    for (HWND h = u->GetWindow(client, GW_CHILD_); h; h = u->GetWindow(h, GW_HWNDNEXT_))
        if (h != skip && (u->GetWindowLongW(h, GWL_EXSTYLE_) & WS_EX_MDICHILD_) && !u->GetWindow(h, GW_OWNER_)) v.push_back(h);
    return v;
}
/* WM_MDINEXT's pick after h in z-order, wrapping round: the first (next) or the last visible enabled child that
 * has none of the mask styles */
static HWND mdi_next(const mdi_user32 *u, HWND client, HWND h, bool next, DWORD mask)
{
    std::vector<HWND> z = mdi_kids(u, client, nullptr);
    size_t n = z.size(), at = 0;
    while (at < n && z[at] != h) at++;
    size_t start = at < n ? at + 1 : 0, count = at < n ? n - 1 : n;
    HWND last = nullptr;
    for (size_t k = 0; k < count; k++) {
        HWND c = z[(start + k) % n];
        if ((u->GetWindowLongW(c, GWL_STYLE_) & (mask | WS_DISABLED_ | WS_VISIBLE_)) != WS_VISIBLE_) continue;
        if (next) return c;
        last = c;
    }
    return last;
}
static bool mdi_close_enabled(const mdi_user32 *u, HWND child)
{
    if (u->GetClassLongPtrW(child, GCL_STYLE_) & 0x200 /* CS_NOCLOSE */) return false;
    HMENU sys = u->GetSystemMenu(child, FALSE);
    UINT st = sys ? u->GetMenuState(sys, SC_CLOSE_, MF_BYCOMMAND_) : 0;
    return st != 0xFFFFFFFFu && !(st & (MF_GRAYED_ | MF_DISABLED_));
}
/* a maximized child's minimize, restore and close buttons (menu.cpp keeps such bitmap items rightmost, in this order)
 * and its system menu (first) in the frame's menu bar */
static void mdi_augment(const mdi_user32 *u, HWND frame, HWND child, bool redraw = true)
{
    HMENU bar = u->GetMenu(frame), sys = u->GetSystemMenu(child, FALSE);
    if (!bar || !sys) return;
    /* append the three buttons before inserting HBMMENU_SYSTEM at 0: in an empty bar menu.cpp's insert_at would
     * otherwise back up past HBMMENU_SYSTEM and put the buttons ahead of it */
    u->AppendMenuW(bar, MF_HELP_ | MF_BITMAP_, SC_CLOSE_, (const WCHAR *)(mdi_close_enabled(u, child) ? HBMMENU_MBAR_CLOSE_ : HBMMENU_MBAR_CLOSE_D_));
    u->AppendMenuW(bar, MF_HELP_ | MF_BITMAP_, SC_RESTORE_, (const WCHAR *)HBMMENU_MBAR_RESTORE_);
    u->AppendMenuW(bar, MF_HELP_ | MF_BITMAP_, SC_MINIMIZE_, (const WCHAR *)HBMMENU_MBAR_MINIMIZE_);
    mdi_mii mi = { sizeof mi, MIIM_SUBMENU_ | MIIM_DATA_ | MIIM_BITMAP_ };
    mi.sub = sys;
    mi.data = (ULONG_PTR)child;   /* HBMMENU_SYSTEM draws the icon of the window in the item data */
    mi.bmp = (HANDLE)HBMMENU_SYSTEM_;
    if (!u->InsertMenuItemW(bar, 0, TRUE, &mi)) return;
    for (UINT sc : { SC_SIZE_, SC_MOVE_, SC_MAXIMIZE_ }) u->EnableMenuItem(sys, sc, MF_BYCOMMAND_ | MF_GRAYED_);
    u->SetMenuDefaultItem(sys, SC_CLOSE_, FALSE);
    u->SetWindowPos(child, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED_ | SWP_NOACTIVATE_ | SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOZORDER_);
    if (redraw) u->DrawMenuBar(frame);
}
/* undoes one mdi_augment as Windows does: only while the bar ends in a close button, the three buttons at its end and
 * the system menu first, whichever child they came from (a set left by a gone maximized child stays until then);
 * removes, never destroys (the system menu stays the child's), and never an item of the program's own */
static void mdi_unaugment(const mdi_user32 *u, HWND frame, HWND child = nullptr, bool redraw = true)
{
    HMENU bar = u->GetMenu(frame);
    int n = bar ? u->GetMenuItemCount(bar) : 0;
    if (n < 4 || u->GetMenuItemID(bar, n - 1) != SC_CLOSE_) return;
    auto ours = [&](int i, bool sys) {
        mdi_mii mi = { sizeof mi, MIIM_ID_ | MIIM_SUBMENU_ | MIIM_BITMAP_ };
        if (!u->GetMenuItemInfoW(bar, (UINT)i, TRUE, &mi)) return false;
        INT_PTR b = (INT_PTR)mi.bmp;
        if (sys) return b == HBMMENU_SYSTEM_ && mi.sub != nullptr;
        return !mi.sub && (mi.wID == SC_CLOSE_ || mi.wID == SC_RESTORE_ || mi.wID == SC_MINIMIZE_) &&
               (b == HBMMENU_MBAR_RESTORE_ || b == HBMMENU_MBAR_MINIMIZE_ || b == HBMMENU_MBAR_CLOSE_ ||
                b == HBMMENU_MBAR_CLOSE_D_ || b == HBMMENU_MBAR_MINIMIZE_D_);
    };
    bool any = false;
    for (int i = n - 1; i >= n - 3; i--)
        if (ours(i, false)) any = u->RemoveMenu(bar, (UINT)i, MF_BYPOSITION_) || any;
    if (ours(0, true)) any = u->RemoveMenu(bar, 0, MF_BYPOSITION_) || any;
    if (any) {
        if (child) u->SetWindowPos(child, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED_ | SWP_NOACTIVATE_ | SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOZORDER_);
        if (redraw) u->DrawMenuBar(frame);
    }
}
/* the frame's caption: its own title, plus " - [child title]" while a child is maximized.
 * Stored on mdi_info and served by DefFrameProc(WM_GETTEXT/WM_GETTEXTLENGTH) so updating it does not emit
 * a spurious wine-only EVENT_OBJECT_NAMECHANGE; redraw triggers SWP_FRAMECHANGED on the frame as Win11 does. */
static void mdi_frame_text(const mdi_user32 *u, HWND client, HWND frame, bool retake, bool redraw = false)
{
    {
        mdi_info ci;
        if (!mdi_get(u, client, &ci)) return;
        if (retake || !ci.titled) {
            WCHAR buf[256];
            int n = u->InternalGetWindowText(frame, buf, 256);
            ci.title.assign((const char16_t *)buf, n > 0 ? (size_t)n : 0);
            mdi_set(client, [&](mdi_info &i) { i.title = ci.title; i.titled = true; });
            if (retake && !ci.maxed) {
                mdi_set(client, [](mdi_info &i) { i.frame_caption.clear(); });
                return;
            }
        }
        std::u16string cap;
        WCHAR c[160];
        int n = ci.maxed ? u->InternalGetWindowText(ci.maxed, c, 160) : 0;
        if (n > 0) { cap = ci.title; cap += u" - ["; cap.append((const char16_t *)c, (size_t)n); cap += u"]"; }
        mdi_set(client, [&](mdi_info &i) { i.frame_caption = cap; });
        if (tt_window *fw = tt_window_get(frame)) {
            if (struct tt_wl_window *wl = __atomic_load_n(&fw->wl, __ATOMIC_ACQUIRE)) {
                const std::u16string &shown = cap.empty() ? ci.title : cap;
                if (char *utf8 = tt_w2u((const WCHAR *)shown.c_str(), (int)shown.size())) {
                    tt_wl_set_title(wl, utf8);
                    free(utf8);
                }
            }
        }
    }
    if (redraw)
        u->SetWindowPos(frame, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED_ | SWP_NOACTIVATE_ | SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOZORDER_);
}
/* WM_MDIREFRESHMENU: renumbers the children and rebuilds the Window menu's child list (Windows: what follows its
 * last separator if the item after that has idFirstChild; then the visible enabled children "&1 title" .. "&9 title"
 * and "&More Windows...", the others renumbered behind them; with no Window menu only the gaps close). none: only
 * removes the list (the client goes, or another Window menu takes over). */
static LRESULT mdi_refresh(const mdi_user32 *u, HWND client, HWND skip, bool none = false)
{
    mdi_pod ci;
    if (!mdi_get_pod(u, client, &ci)) return 0;
    tt::BoxVec<std::pair<UINT, HWND>> kids_b;
    if (!kids_b.v) return 0;
    auto &kids = *kids_b.v;   /* (ID - idFirstChild, child): creation order */
    if (!none)
        for (HWND h : mdi_kids(u, client, skip)) {
            if (!tt::try_vec_grow(kids, kids.size() + 1u)) break;
            kids.push_back({ (UINT)u->GetWindowLongPtrW(h, GWLP_ID_) - ci.first, h });
        }
    std::stable_sort(kids.begin(), kids.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
    auto listed = [&](HWND h) { return (u->GetWindowLongW(h, GWL_STYLE_) & (WS_VISIBLE_ | WS_DISABLED_)) == WS_VISIBLE_; };
    HMENU m = ci.win_menu;
    bool menu = m && u->IsMenu(m);
    if (menu) std::stable_partition(kids.begin(), kids.end(), [&](const auto &k) { return listed(k.second); });
    for (size_t k = 0; k < kids.size(); k++)
        if (kids[k].first != k) u->SetWindowLongPtrW(kids[k].second, GWLP_ID_, (LONG_PTR)(ci.first + (UINT)k));
    HMENU frame_menu = u->GetMenu(u->GetParent(client));   /* live: the app may SetMenu the frame itself */
    if (!menu) return (LRESULT)frame_menu;
    int count = u->GetMenuItemCount(m);
    for (int i = 0; i + 1 < count; i++) {
        mdi_mii mi = { sizeof mi, MIIM_FTYPE_ };
        if (u->GetMenuItemInfoW(m, (UINT)i, TRUE, &mi) && (mi.fType & MF_SEPARATOR_) && u->GetMenuItemID(m, i + 1) == ci.first) {
            while (u->RemoveMenu(m, (UINT)i, MF_BYPOSITION_)) {}
            break;
        }
    }
    UINT shown = 0;
    for (const auto &k : kids) {
        if (!listed(k.second)) break;   /* the listed ones come first */
        if (shown == 9) {   /* "&More Windows..." opens a modal child selector dialog in DefFrameProc */
            u->AppendMenuW(m, 0, ci.first + shown, (const WCHAR *)u"&More Windows...");
            break;
        }
        if (!shown) u->AppendMenuW(m, MF_SEPARATOR_, 0, nullptr);
        WCHAR buf[3 + 160] = { '&', (WCHAR)('1' + shown), ' ' };
        u->InternalGetWindowText(k.second, buf + 3, 160);
        u->AppendMenuW(m, k.second == ci.active ? MF_CHECKED_ : 0, ci.first + shown, buf);
        shown++;
    }
    return (LRESULT)frame_menu;
}
/* Windows' MDI activation (WM_CHILDACTIVATE, or none when the last active child goes): the old child hears first,
 * while WM_MDIGETACTIVE still answers it, the new one last. When switching to another child while one is maximized,
 * Win11 maximizes the new child first (whose WM_SIZE restores the previous maximized child) before bringing it to top. */
static void mdi_activate(const mdi_user32 *u, HWND client, HWND child)
{
    mdi_pod ci;
    if (!mdi_get_pod(u, client, &ci) || (child && ci.active == child) || (!child && !ci.raw_active)) return;
    HWND prev = ci.active, frame = u->GetParent(client);
    bool frame_active = u->GetActiveWindow() == frame;
    if (prev) {
        u->SendMessageW(prev, WM_NCACTIVATE_, FALSE, 0);
        u->SendMessageW(prev, WM_MDIACTIVATE_, (WPARAM)prev, (LPARAM)child);
    }
    mdi_set(client, [&](mdi_info &i) { i.active = child; });   /* before the switch: its own WM_CHILDACTIVATE finds it done */
    if (child) {
        /* Windows: with another child maximized (or a maximized one gone by WM_MDIDESTROY) the new active one is maximized */
        if (mdi_get_pod(u, client, &ci) && (ci.maxed || ci.maxed_gone) && ci.maxed != child &&
            (u->GetWindowLongW(child, GWL_STYLE_) & WS_MAXIMIZEBOX_))
            u->ShowWindow(child, SW_MAXIMIZE_);
        u->SetWindowPos(child, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
    }
    mdi_refresh(u, client, nullptr);
    if (!child) return;
    if (frame_active) {
        u->SendMessageW(child, WM_NCACTIVATE_, TRUE, 0);
        /* the client hands the focus to the active child; with the focus already there Windows sends WM_SETFOCUS itself */
        if (u->SetFocus(client) == client) u->SendMessageW(client, WM_SETFOCUS_, (WPARAM)client, 0);
    }
    u->SendMessageW(child, WM_MDIACTIVATE_, (WPARAM)prev, (LPARAM)child);
}
/* the end of a visible child's creation (Windows: in CreateWindowEx, once it is shown, as ShowWindow does not
 * activate children): the Window menu lists it and it becomes the active child. false: nothing was pending. */
static bool mdi_created(const mdi_user32 *u, HWND client, HWND child)
{
    bool due = false;
    mdi_set(client, [&](mdi_info &i) { if (i.pending == child) { i.pending = nullptr; due = true; } });
    if (!due) return false;
    u->SendMessageW(client, WM_MDIREFRESHMENU_, 0, 0);
    mdi_pod ci;
    if (!(u->GetWindowLongW(child, GWL_STYLE_) & WS_VISIBLE_) || !mdi_get_pod(u, client, &ci)) return true;
    if (u->IsIconic(child) && ci.active) return true;   /* Windows: a minimized one leaves the active child active */
    u->SetWindowPos(child, HWND_TOP_, 0, 0, 0, 0, SWP_SHOWWINDOW_ | SWP_NOMOVE_ | SWP_NOSIZE_);
    /* Windows adds a maximized child's system menu to the bar and redraws the frame after activation */
    if (u->IsZoomed(child) && mdi_get_pod(u, client, &ci) && ci.maxed == child) {
        HWND frame = u->GetParent(client);
        mdi_augment(u, frame, child, false);
        u->SetWindowPos(frame, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED_ | SWP_NOACTIVATE_ | SWP_NOSIZE_ | SWP_NOMOVE_ | SWP_NOZORDER_);
    }
    return true;
}
extern "C" void tt_mdi_child_created(HWND client, HWND child)
{
    const mdi_user32 *u = mdi_api();
    if (u && client && child) mdi_created(u, client, child);
}
/* child is no longer maximized (restored, minimized, destroyed): the frame's menu bar and caption lose it */
static void mdi_unmaximized(const mdi_user32 *u, HWND client, HWND child, bool redraw = true)
{
    mdi_pod ci;
    if (!mdi_get_pod(u, client, &ci) || ci.maxed != child) return;
    mdi_set(client, [](mdi_info &i) { i.maxed = nullptr; });
    HWND frame = u->GetParent(client);
    mdi_unaugment(u, frame, redraw ? child : nullptr, false);
    mdi_frame_text(u, client, frame, false, redraw);
}
static LRESULT mdi_destroy(const mdi_user32 *u, HWND client, HWND child)
{
    mdi_pod ci;
    if (!mdi_get_pod(u, client, &ci) || !mdi_child_of(u, client, child)) return 0;
    if (child == ci.active) {
        if (HWND next = mdi_next(u, client, child, true, 0)) {
            tt_window *cw = tt_window_get(client);
            if (ci.maxed && cw && cw->visible && !cw->no_redraw) {
                cw->no_redraw = true;
                cw->style &= ~WS_VISIBLE_;
            }
            if (HANDLE dwp = u->BeginDeferWindowPos(2)) {
                if (HANDLE d2 = u->DeferWindowPos(dwp, next, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_)) dwp = d2;
                if (HANDLE d2 = u->DeferWindowPos(dwp, child, HWND_BOTTOM_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_)) dwp = d2;
                u->EndDeferWindowPos(dwp);
            } else {
                u->SetWindowPos(next, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
            }
            mdi_unmaximized(u, client, child);   /* (the next one has no maximize box) */
            u->ShowWindow(client, SW_SHOW_);
            u->SendMessageW(client, WM_MDIREFRESHMENU_, 0, 0);
        } else {   /* Windows: the maximized child, whichever it is, is no longer the maximized one */
            u->ShowWindow(child, SW_HIDE_);
            if (ci.maxed) mdi_unmaximized(u, client, ci.maxed);
            else if (ci.maxed_gone) {
                mdi_set(client, [](mdi_info &i) { i.maxed_gone = false; });
                HWND frame = u->GetParent(client);
                mdi_unaugment(u, frame, nullptr, false);
                mdi_frame_text(u, client, frame, false, true);
            }
            mdi_set(client, [](mdi_info &i) { i.maxed_gone = false; });
            mdi_activate(u, client, nullptr);
            if (u->IsZoomed(child)) {
                u->ShowWindow(child, SW_SHOWNORMAL_);
                mdi_set(client, [&](mdi_info &i) { if (i.active == child) i.active = nullptr; });
            }
            u->SetFocus(client);
            u->SendMessageW(client, WM_MDIREFRESHMENU_, 0, 0);
        }
    } else if (child == ci.maxed) {
        /* Windows restores nothing here: its bar items and caption stay, WM_MDIGETACTIVE still reports a maximized
         * child and the next child activated is maximized */
        mdi_set(client, [](mdi_info &i) { i.maxed = nullptr; i.maxed_gone = true; });
    }
    u->DestroyWindow(child);
    mdi_refresh(u, client, nullptr);
    return 0;
}
/* a maximized child's window rect: its client area is the MDI client's */
static RECT mdi_max_rect(const mdi_user32 *u, HWND client, HWND child)
{
    RECT r = {};
    u->GetClientRect(client, &r);
    u->AdjustWindowRectEx(&r, (DWORD)u->GetWindowLongW(child, GWL_STYLE_), FALSE, (DWORD)u->GetWindowLongW(child, GWL_EXSTYLE_));
    return r;
}
/* WM_MDISETMENU: a NULL frame menu keeps it, a NULL Window menu takes the child list away (Win11); the answer is the
 * previous frame menu */
static LRESULT mdi_setmenu(const mdi_user32 *u, HWND client, const mdi_pod &ci, HMENU frame_menu, HMENU win_menu)
{
    if ((frame_menu && !u->IsMenu(frame_menu)) || (win_menu && !u->IsMenu(win_menu))) {
        tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */);
        return 0;
    }
    HWND frame = u->GetParent(client);
    HMENU old = u->GetMenu(frame);
    if (win_menu != ci.win_menu) {
        mdi_refresh(u, client, nullptr, true);
        mdi_set(client, [&](mdi_info &i) { i.win_menu = win_menu; });
        mdi_refresh(u, client, nullptr);
    }
    if (frame_menu && frame_menu != old) {
        if (ci.maxed) mdi_unaugment(u, frame);
        u->SetMenu(frame, frame_menu);
        if (ci.maxed) mdi_augment(u, frame, ci.maxed);
    }
    return (LRESULT)old;
}

static LRESULT WINAPI mdiclient_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    const mdi_user32 *u = mdi_api();
    if (!u) return 0;
    tt_window *w = tt_window_get(h);
    bool uni = !w || w->unicode;   /* a system control: strings in the creating API's kind */
    auto def = [&] { return uni ? u->DefWindowProcW(h, m, wp, lp) : u->DefWindowProcA(h, m, wp, lp); };
    if (m == WM_NCCREATE_) {
        tt_set_real_class(h, "MDIClient");
        {
            mdi_info init;
            init.has_scroll = w && (w->style & (WS_HSCROLL_ | WS_VSCROLL_)) != 0;
            tt::SysvScopedLock l(mdi_lock);
            auto it = mdi_map.find(h);
            if (it == mdi_map.end()) {
                if (!tt::try_hash_insert_probe(mdi_map))
                    return FALSE;
                mdi_map.emplace(h, std::move(init));
                mdi_bloom.add_locked((uintptr_t)h);
            } else {
                it->second = std::move(init);
            }
        }
        return def();
    }
    if (m == WM_NCDESTROY_) {
        mdi_forget(h);
        return def();
    }
    mdi_pod ci;
    if (!mdi_get_pod(u, h, &ci)) { tt_set_real_class(h, "MDIClient"); return def(); }
    switch (m) {
    case WM_CREATE_: {   /* CREATESTRUCT.lpCreateParams: CLIENTCREATESTRUCT { hWindowMenu, idFirstChild } */
        void *ccs = nullptr;
        HMENU win_menu = nullptr;
        UINT first = 0;
        if (lp && tt_mem_readable((void *)lp, sizeof ccs)) memcpy(&ccs, (void *)lp, sizeof ccs);
        if (ccs && tt_mem_readable(ccs, sizeof win_menu + sizeof first)) {
            memcpy(&win_menu, ccs, sizeof win_menu);
            memcpy(&first, (char *)ccs + sizeof win_menu, sizeof first);
        }
        mdi_set(h, [&](mdi_info &i) { i.win_menu = win_menu; i.first = first; });
        return 0;
    }
    case WM_DESTROY_:
        if (ci.maxed) mdi_unmaximized(u, h, ci.maxed);
        mdi_refresh(u, h, nullptr, true);
        break;
    case WM_MDICREATE_: {
        mdi_create cs;
        if (!lp || !tt_mem_readable((void *)lp, sizeof cs)) return 0;
        memcpy(&cs, (void *)lp, sizeof cs);
        HWND child = uni ? u->CreateWindowExW(WS_EX_MDICHILD_, (const WCHAR *)cs.cls, (const WCHAR *)cs.title, cs.style,
                                              cs.x, cs.y, cs.cx, cs.cy, h, nullptr, cs.owner, (void *)cs.lp)
                         : u->CreateWindowExA(WS_EX_MDICHILD_, (const char *)cs.cls, (const char *)cs.title, cs.style,
                                              cs.x, cs.y, cs.cx, cs.cy, h, nullptr, cs.owner, (void *)cs.lp);
        if (child) mdi_created(u, h, child);   /* its procedure kept WM_WINDOWPOSCHANGED from DefMDIChildProc */
        return (LRESULT)child;
    }
    case WM_MDIDESTROY_: return mdi_destroy(u, h, (HWND)wp);
    case WM_MDIACTIVATE_:   /* through WM_CHILDACTIVATE, as a click would */
        if ((HWND)wp != ci.active && mdi_child_of(u, h, (HWND)wp)) u->SetWindowPos((HWND)wp, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
        return 0;
    case WM_MDIGETACTIVE_:
        if (lp) {   /* BOOL *: whether a child is the maximized one (Windows: not only the active one) */
            BOOL z = ci.maxed || ci.maxed_gone;
            if (tt_mem_writable((void *)lp, sizeof z)) memcpy((void *)lp, &z, sizeof z);
        }
        return (LRESULT)ci.raw_active;
    case WM_MDINEXT_: {   /* wParam: the child to go on from (0: the active one); lParam != 0: the previous one */
        HWND from = wp ? (HWND)wp : ci.active;
        if (!mdi_child_of(u, h, from)) return 0;
        HWND to = mdi_next(u, h, from, !lp, 0);
        if (to && to != ci.active) u->SetWindowPos(to, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
        if (to && !lp) u->SetWindowPos(from, HWND_BOTTOM_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_);
        return 0;
    }
    case WM_MDICALCCHILDSCROLL_: {
        mdi_set(h, [](mdi_info &i) { i.scroll_pending = false; });
        if (!ci.has_scroll || ci.maxed) return 0;
        RECT cr = {};
        u->GetClientRect(h, &cr);
        int min_x = 0, min_y = 0, max_x = cr.right, max_y = cr.bottom;
        for (HWND c : mdi_kids(u, h, nullptr)) {
            tt_window *cw = tt_window_get(c);
            if (!cw || cw->destroyed || !(cw->style & WS_VISIBLE_)) continue;
            if (cw->rect.left < min_x) min_x = cw->rect.left;
            if (cw->rect.top < min_y) min_y = cw->rect.top;
            if (cw->rect.right > max_x) max_x = cw->rect.right;
            if (cw->rect.bottom > max_y) max_y = cw->rect.bottom;
        }
        SCROLLINFO_ si = { sizeof si, SIF_RANGE | SIF_PAGE | SIF_POS, min_x, max_x > min_x ? max_x - 1 : min_x, (UINT)(cr.right > 0 ? cr.right : 1), 0, 0 };
        tt_SetScrollInfo(h, SB_HORZ, &si, TRUE);
        si = { sizeof si, SIF_RANGE | SIF_PAGE | SIF_POS, min_y, max_y > min_y ? max_y - 1 : min_y, (UINT)(cr.bottom > 0 ? cr.bottom : 1), 0, 0 };
        tt_SetScrollInfo(h, SB_VERT, &si, TRUE);
        return 0;
    }
    case WM_MDIMAXIMIZE_:
    case WM_MDIRESTORE_:
        if (mdi_child_of(u, h, (HWND)wp)) u->ShowWindow((HWND)wp, m == WM_MDIMAXIMIZE_ ? SW_MAXIMIZE_ : SW_SHOWNORMAL_);
        return 0;
    case WM_MDITILE_:
    case WM_MDICASCADE_:
        if (ci.maxed) u->ShowWindow(ci.maxed, SW_SHOWNORMAL_);
        return (m == WM_MDITILE_ ? u->TileChildWindows(h, (UINT)wp) : u->CascadeChildWindows(h, (UINT)wp)) != 0;
    case WM_MDIICONARRANGE_: u->ArrangeIconicWindows(h); return 0;
    case WM_MDISETMENU_: return mdi_setmenu(u, h, ci, (HMENU)wp, (HMENU)lp);
    case WM_MDIREFRESHMENU_: return mdi_refresh(u, h, nullptr);
    case WM_SETFOCUS_:
        if (ci.active && !u->IsIconic(ci.active)) u->SetFocus(ci.active);
        return 0;
    case WM_NCACTIVATE_:
        if (ci.active) u->SendMessageW(ci.active, m, wp, lp);
        break;
    case WM_SIZE_:   /* a maximized child keeps filling the client */
        if (ci.active && u->IsZoomed(ci.active)) {
            RECT r = { 0, 0, (LONG)LOWORD(lp), (LONG)HIWORD(lp) };
            u->AdjustWindowRectEx(&r, (DWORD)u->GetWindowLongW(ci.active, GWL_STYLE_), FALSE, (DWORD)u->GetWindowLongW(ci.active, GWL_EXSTYLE_));
            u->MoveWindow(ci.active, r.left, r.top, r.right - r.left, r.bottom - r.top, TRUE);
        }
        break;
    case WM_PARENTNOTIFY_:   /* a click into a child activates it */
        if (LOWORD(wp) == WM_LBUTTONDOWN_) {
            POINT pt = { (short)LOWORD(lp), (short)HIWORD(lp) };
            HWND c = u->ChildWindowFromPoint(h, pt);
            if (c != ci.active && mdi_child_of(u, h, c)) u->SetWindowPos(c, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
        }
        return 0;
    case WM_ERASEBKGND_:   /* Windows' MDICLIENT class brush: COLOR_APPWORKSPACE */
        if (!u->GetClassLongPtrW(h, GCLP_HBRBACKGROUND_)) {
            RECT r = {};
            u->GetClientRect(h, &r);
            u->FillRect((HDC)wp, &r, u->GetSysColorBrush(12 /* COLOR_APPWORKSPACE */));
            return 1;
        }
        break;
    }
    return def();
}
TT_IMAGE_PROCS("user32", wndproc_mdiclient, (void *)mdiclient_proc)

struct mdi_more_ctx {
    const mdi_user32 *u;
    std::vector<HWND> kids;
    HWND active;
    HWND chosen;
};
static INT_PTR WINAPI mdi_more_dlg_proc(HWND dlg, UINT m, WPARAM wp, LPARAM lp)
{
    const mdi_user32 *u = mdi_api();
    if (!u) return 0;
    constexpr int GWLP_USERDATA_ = -21;
    constexpr int ID_LIST_ = 100, ID_OK_ = 1, ID_CANCEL_ = 2;
    if (m == 0x0110 /* WM_INITDIALOG */) {
        u->SetWindowLongPtrW(dlg, GWLP_USERDATA_, lp);
        auto *ctx = (mdi_more_ctx *)lp;
        HWND lb = u->GetDlgItem(dlg, ID_LIST_);
        if (ctx && lb) {
            int sel = 0;
            for (HWND c : ctx->kids) {
                WCHAR title[256] = {};
                u->InternalGetWindowText(c, title, 256);
                LRESULT idx = u->SendMessageW(lb, 0x0180 /* LB_ADDSTRING */, 0, (LPARAM)title);
                if (idx >= 0) {
                    u->SendMessageW(lb, 0x019A /* LB_SETITEMDATA */, (WPARAM)idx, (LPARAM)c);
                    if (c == ctx->active) sel = (int)idx;
                }
            }
            u->SendMessageW(lb, 0x0186 /* LB_SETCURSEL */, (WPARAM)sel, 0);
        }
        return 1;
    }
    if (m == WM_COMMAND_) {
        WORD cid = LOWORD(wp), code = HIWORD(wp);
        if (cid == ID_OK_ || (cid == ID_LIST_ && code == 2 /* LBN_DBLCLK */)) {
            auto *ctx = (mdi_more_ctx *)u->GetWindowLongPtrW(dlg, GWLP_USERDATA_);
            HWND lb = u->GetDlgItem(dlg, ID_LIST_);
            if (ctx && lb) {
                LRESULT sel = u->SendMessageW(lb, 0x0188 /* LB_GETCURSEL */, 0, 0);
                if (sel >= 0) ctx->chosen = (HWND)u->SendMessageW(lb, 0x0199 /* LB_GETITEMDATA */, (WPARAM)sel, 0);
            }
            u->EndDialog(dlg, 1);
            return 1;
        }
        if (cid == ID_CANCEL_) {
            u->EndDialog(dlg, 0);
            return 1;
        }
    }
    if (m == WM_CLOSE_) {
        u->EndDialog(dlg, 0);
        return 1;
    }
    return 0;
}
TT_IMAGE_PROCS("user32", dlgproc_mdi_more, (void *)mdi_more_dlg_proc)

static void mdi_more_windows_dialog(const mdi_user32 *u, HWND frame, HWND client, HWND active, std::vector<HWND> &listed)
{
    struct MoreDlgState {
        std::vector<uint8_t> tpl;
        mdi_more_ctx ctx;
    };
    auto *ms = new (std::nothrow) MoreDlgState{ {}, { u, std::move(listed), active, nullptr } };
    if (!ms) return;
    tt::UnwindUndo ms_undo(ms, [](void *x) { delete static_cast<MoreDlgState *>(x); });
    auto &tpl = ms->tpl;
    tpl.reserve(256);
    auto put16 = [&](uint16_t v) { tpl.push_back((uint8_t)(v & 0xFF)); tpl.push_back((uint8_t)(v >> 8)); };
    auto put32 = [&](uint32_t v) { put16((uint16_t)(v & 0xFFFF)); put16((uint16_t)(v >> 16)); };
    auto align4 = [&]() { while (tpl.size() & 3u) tpl.push_back(0); };
    auto put_wstr = [&](const char16_t *s) { while (*s) put16((uint16_t)*s++); put16(0); };
    auto add_item = [&](DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls_atom, const char16_t *text) {
        align4();
        put32(style);
        put32(0); /* dwExtendedStyle */
        put16((uint16_t)x); put16((uint16_t)y); put16((uint16_t)cx); put16((uint16_t)cy);
        put16(id);
        put16(0xFFFFu); put16(cls_atom);
        put_wstr(text);
        put16(0); /* creation data len */
    };
    /* DLGTEMPLATE: WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_MODALFRAME|DS_CENTER|WS_VISIBLE */
    put32(0x90C80880u);
    put32(0); /* dwExtendedStyle */
    put16(3); /* cdit */
    put16(0); put16(0); put16(220); put16(150);
    put16(0); /* menu */
    put16(0); /* class */
    put_wstr(u"Select Window");
    /* ListBox (ID 100): WS_CHILD|WS_VISIBLE|WS_BORDER|WS_VSCROLL|WS_TABSTOP|LBS_NOTIFY */
    add_item(0x50A10001u, 7, 7, 206, 114, 100, 0x0083u, u"");
    /* OK (ID 1): WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_DEFPUSHBUTTON */
    add_item(0x50010001u, 108, 128, 50, 14, 1, 0x0080u, u"OK");
    /* Cancel (ID 2): WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_PUSHBUTTON */
    add_item(0x50010000u, 163, 128, 50, 14, 2, 0x0080u, u"Cancel");

    INT_PTR dr = u->DialogBoxIndirectParamW(nullptr, ms->tpl.data(), frame, (void *)mdi_more_dlg_proc, (LPARAM)&ms->ctx);
    HWND chosen = (dr == 1) ? ms->ctx.chosen : nullptr;
    ms_undo.end();
    delete ms;
    if (chosen && mdi_child_of(u, client, chosen))
        u->SendMessageW(client, WM_MDIACTIVATE_, (WPARAM)chosen, 0);
}

static LRESULT frame_proc(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp, bool uni)
{
    const mdi_user32 *u = mdi_api();
    if (!u) return 0;
    auto def = [&] { return uni ? u->DefWindowProcW(h, m, wp, lp) : u->DefWindowProcA(h, m, wp, lp); };
    mdi_pod ci;
    switch (m) {
    case WM_SIZE_:   /* the client fills the frame's client area (minimized, that is 0x0: the client keeps its size) */
        if (client && wp != SIZE_MINIMIZED_) u->MoveWindow(client, 0, 0, LOWORD(lp), HIWORD(lp), TRUE);
        return def();
    case WM_SETFOCUS_:
        if (client) u->SetFocus(client);
        return def();
    case WM_COMMAND_: case WM_NCACTIVATE_: case WM_SETTEXT_: case WM_GETTEXT_: case WM_GETTEXTLENGTH_: case WM_NEXTMENU_: case WM_MENUCHAR_: case WM_SYSCOMMAND_:
        if (client && mdi_get_pod(u, client, &ci)) break;
        [[fallthrough]];
    default:
        return def();
    }
    switch (m) {
    case WM_COMMAND_: {
        UINT id = LOWORD(wp);
        bool in_kids = false;
        bool open_more = false;
        HWND target = nullptr;
        tt::BoxVec<HWND> ordered_b;
        {
            std::vector<HWND> kids = mdi_kids(u, client, nullptr);
            if (id - ci.first < kids.size()) {   /* a child chosen in the Window menu (or "&More Windows..." at +9) */
                in_kids = true;
                if (id == ci.first + 9) {
                    std::vector<std::pair<UINT, HWND>> listed;
                    for (HWND c : kids) {
                        if ((u->GetWindowLongW(c, GWL_STYLE_) & (WS_VISIBLE_ | WS_DISABLED_)) == WS_VISIBLE_)
                            listed.push_back({ (UINT)u->GetWindowLongPtrW(c, GWLP_ID_) - ci.first, c });
                    }
                    if (listed.size() > 9 && ordered_b.v && tt::try_vec_grow(*ordered_b.v, listed.size())) {
                        std::stable_sort(listed.begin(), listed.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
                        for (const auto &p : listed) ordered_b.v->push_back(p.second);
                        open_more = true;
                    }
                }
                if (!open_more) {
                    for (HWND c : kids)
                        if ((UINT)u->GetWindowLongPtrW(c, GWLP_ID_) == id) { target = c; break; }
                }
            }
        }
        if (open_more) {
            mdi_more_windows_dialog(u, h, client, ci.active, *ordered_b.v);
            return 0;
        }
        if (target) u->SendMessageW(client, WM_MDIACTIVATE_, (WPARAM)target, 0);
        if (!in_kids && ci.maxed && (id & 0xF00F) == 0xF000) {   /* the maximized child's system menu and buttons in the bar */
            switch (id) {
            case SC_CLOSE_:
                if (!mdi_close_enabled(u, ci.maxed)) break;
                [[fallthrough]];
            case SC_SIZE_: case SC_MOVE_: case SC_MINIMIZE_: case SC_MAXIMIZE_: case SC_NEXTWINDOW_: case SC_PREVWINDOW_: case SC_RESTORE_:
                return u->SendMessageW(ci.maxed, WM_SYSCOMMAND_, wp, lp);
            }
        }
        return def();
    }
    case WM_NCACTIVATE_:
        u->SendMessageW(client, m, wp, lp);
        return def();
    case WM_SETTEXT_: {
        LRESULT r = def();
        mdi_frame_text(u, client, h, true);
        return r;
    }
    case WM_GETTEXTLENGTH_: {
        std::u16string fc;
        {
            tt::SysvScopedLock l(mdi_lock);
            auto it = mdi_map.find(client);
            if (it != mdi_map.end()) fc = it->second.frame_caption;
        }
        if (!fc.empty()) {
            if (uni) return (LRESULT)fc.size();
            char *a = tt_w2acp((const WCHAR *)fc.c_str(), -1);
            LRESULT n = a ? (LRESULT)strlen(a) : 0;
            free(a);
            return n;
        }
        break;
    }
    case WM_GETTEXT_: {
        std::u16string fc;
        {
            tt::SysvScopedLock l(mdi_lock);
            auto it = mdi_map.find(client);
            if (it != mdi_map.end()) fc = it->second.frame_caption;
        }
        if (!fc.empty()) {
            if ((int)wp <= 0 || !lp) return 0;
            if (uni) {
                size_t n = std::min<size_t>(fc.size(), (size_t)wp - 1);
                if (!tt_mem_writable((void *)lp, (n + 1) * sizeof(WCHAR))) return 0;
                if (n) memcpy((void *)lp, fc.data(), n * sizeof(WCHAR));
                ((WCHAR *)lp)[n] = 0;
                return (LRESULT)n;
            }
            char *a = tt_w2acp((const WCHAR *)fc.c_str(), -1);
            if (!a) return 0;
            size_t n = std::min<size_t>(strlen(a), (size_t)wp - 1);
            if (!tt_mem_writable((void *)lp, n + 1)) { free(a); return 0; }
            if (n) memcpy((void *)lp, a, n);
            ((char *)lp)[n] = 0;
            free(a);
            return (LRESULT)n;
        }
        break;
    }
    case WM_NEXTMENU_: {   /* the active child's system menu sits between the frame's system menu and its menu bar */
        mdi_nextmenu nm;
        if (!lp || !tt_mem_writable((void *)lp, sizeof nm)) return 0;
        memcpy(&nm, (void *)lp, sizeof nm);
        if (!u->IsIconic(h) && ci.active && !u->IsZoomed(ci.active) &&
            ((wp == VK_LEFT_ && u->GetMenu(h) == nm.in) || (wp == VK_RIGHT_ && u->GetSystemMenu(h, FALSE) == nm.in))) {
            nm.next = u->GetSystemMenu(ci.active, FALSE);
            nm.wnd = ci.active;
            memcpy((void *)lp, &nm, sizeof nm);
        }
        return 0;
    }
    case WM_MENUCHAR_:   /* Alt+'-': the active child's system menu */
        if (LOWORD(wp) == '-' && !u->IsIconic(h)) {
            if (ci.maxed) return MAKELONG(0, 2 /* MNC_EXECUTE: item 0, its system menu in the bar */);
            if (ci.active) {
                u->PostMessageW(ci.active, WM_SYSCOMMAND_, SC_KEYMENU_, VK_SPACE_);
                return MAKELONG(0, 1 /* MNC_CLOSE */);
            }
        }
        return def();
    case WM_SYSCOMMAND_:
        if ((wp & 0xFFF0) == SC_NEXTWINDOW_ || (wp & 0xFFF0) == SC_PREVWINDOW_) {
            u->SendMessageW(client, WM_MDINEXT_, 0, (wp & 0xFFF0) == SC_PREVWINDOW_);
            return 0;
        }
        return def();
    }
    return def();
}
static WINAPI LRESULT tt_DefFrameProcW(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { return frame_proc(h, client, m, wp, lp, true); }
static WINAPI LRESULT tt_DefFrameProcA(HWND h, HWND client, UINT m, WPARAM wp, LPARAM lp) { return frame_proc(h, client, m, wp, lp, false); }

static LRESULT mdichild_proc(HWND h, UINT m, WPARAM wp, LPARAM lp, bool uni)
{
    const mdi_user32 *u = mdi_api();
    if (!u) return 0;
    auto def = [&] { return uni ? u->DefWindowProcW(h, m, wp, lp) : u->DefWindowProcA(h, m, wp, lp); };
    switch (m) {
    case WM_WINDOWPOSCHANGED_: {   /* shown or hidden: the Window menu lists the visible children */
        LRESULT r = def();
        HWND client = u->GetParent(h);
        mdi_pod ci;
        bool is_mdi = mdi_get_pod(u, client, &ci);
        uint32_t flags = 0;   /* WINDOWPOS.flags */
        if (is_mdi && lp && tt_peek_u32((const char *)lp + 2 * sizeof(HWND) + 4 * sizeof(int), &flags) && (flags & (SWP_SHOWWINDOW_ | SWP_HIDEWINDOW_))) {
            if (ci.pending != h) mdi_refresh(u, client, nullptr);
        }
        if (is_mdi && mdi_child_of(u, client, h) && !ci.scroll_pending) {
            bool post = false;
            mdi_set(client, [&](mdi_info &i) { if (!i.scroll_pending) { i.scroll_pending = true; post = true; } });
            if (post && !u->PostMessageW(client, WM_MDICALCCHILDSCROLL_, 0, 0))
                mdi_set(client, [](mdi_info &i) { i.scroll_pending = false; });
        }
        return r;
    }
    case WM_NCCREATE_: case WM_SETTEXT_: case WM_GETMINMAXINFO_: case WM_MENUCHAR_: case WM_CLOSE_: case WM_SETFOCUS_:
    case WM_CHILDACTIVATE_: case WM_SYSCOMMAND_: case WM_SIZE_: case WM_NEXTMENU_: case WM_SYSCHAR_: case WM_DESTROY_:
        break;
    default:
        return def();
    }
    HWND client = u->GetParent(h);
    mdi_pod ci;
    if (!mdi_get_pod(u, client, &ci)) return def();
    switch (m) {
    case WM_NCCREATE_:   /* a new child's ID comes after the others' (they are idFirstChild + 0 .. n - 1) */
        if (u->GetWindowLongW(h, GWL_EXSTYLE_) & WS_EX_MDICHILD_) {
            u->SetWindowLongPtrW(h, GWLP_ID_, (LONG_PTR)(ci.first + (UINT)mdi_kids(u, client, h).size()));
            uint32_t style = 0;   /* CREATESTRUCT.style: WS_VISIBLE, shown at the end of CreateWindowEx */
            if (lp && tt_peek_u32((const char *)lp + 4 * sizeof(void *) + 4 * sizeof(int), &style) && (style & WS_VISIBLE_)) {
                mdi_set(client, [&](mdi_info &i) { i.pending = h; });
                if (ci.maxed) {   /* Windows restores the maximized child first: a new one is maximized only by its style */
                    u->ShowWindow(ci.maxed, SW_SHOWNOACTIVATE_);
                    mdi_unmaximized(u, client, ci.maxed);   /* (its procedure may keep WM_SIZE from DefMDIChildProc) */
                }
            }
        }
        return def();
    case WM_SETTEXT_: {
        LRESULT r = def();
        if (ci.maxed == h) mdi_frame_text(u, client, u->GetParent(client), false);
        mdi_refresh(u, client, nullptr);
        return r;
    }
    case WM_GETMINMAXINFO_: {   /* maximized, the child's client area is the MDI client's */
        if (!lp || !tt_mem_writable((void *)lp, 5 * sizeof(POINT))) return 0;
        RECT r = mdi_max_rect(u, client, h);
        POINT size = { r.right - r.left, r.bottom - r.top }, pos = { r.left, r.top };
        memcpy((char *)lp + sizeof(POINT), &size, sizeof size);      /* MINMAXINFO.ptMaxSize */
        memcpy((char *)lp + 2 * sizeof(POINT), &pos, sizeof pos);    /* MINMAXINFO.ptMaxPosition */
        return 0;
    }
    case WM_MENUCHAR_: return MAKELONG(0, 1 /* MNC_CLOSE: an MDI child has no menu bar */);
    case WM_CLOSE_:
        u->SendMessageW(client, WM_MDIDESTROY_, (WPARAM)h, 0);
        return 0;
    case WM_SETFOCUS_:
        if (ci.active != h) mdi_activate(u, client, h);
        return def();
    case WM_CHILDACTIVATE_:
        if (u->IsWindowEnabled(h)) mdi_activate(u, client, h);
        return 0;
    case WM_SYSCOMMAND_:
        switch (wp & 0xFFF0) {
        case SC_MOVE_:
            if (ci.maxed == h) return 0;
            break;
        case SC_MAXIMIZE_:   /* maximized already: the frame maximizes */
            if (ci.maxed == h) return u->SendMessageW(u->GetParent(client), m, wp, lp);
            break;
        case SC_NEXTWINDOW_:
        case SC_PREVWINDOW_:
            u->SendMessageW(client, WM_MDINEXT_, (WPARAM)ci.active, (wp & 0xFFF0) == SC_PREVWINDOW_);
            return 0;
        }
        return def();
    case WM_SIZE_:   /* where the maximized state changes hands */
        if (ci.maxed == h && wp != SIZE_MAXIMIZED_) mdi_unmaximized(u, client, h);
        if (wp == SIZE_MAXIMIZED_ && ci.maxed != h && mdi_child_of(u, client, h)) {
            HWND frame = u->GetParent(client);
            HWND prev_max = ci.maxed;
            mdi_set(client, [&](mdi_info &i) { i.maxed = h; i.maxed_gone = false; });
            if (prev_max) {   /* one maximized child at a time: restore previous without extra frame redraw */
                u->SendMessageW(prev_max, WM_SETREDRAW_, FALSE, 0);
                u->ShowWindow(prev_max, SW_NORMALNA_);
                u->SendMessageW(prev_max, WM_SETREDRAW_, TRUE, 0);
                if (!mdi_get_pod(u, client, &ci) || ci.maxed != h) return def();
                mdi_unaugment(u, frame, nullptr, false);
            }
            if (ci.pending != h) mdi_augment(u, frame, h, false);   /* one still in creation: mdi_created adds it */
            mdi_frame_text(u, client, frame, false, true);
            if (!mdi_get_pod(u, client, &ci) || ci.maxed != h) return def();
            if (u->IsZoomed(h)) {   /* fill the client only if not already sized to mdi_max_rect */
                RECT r = mdi_max_rect(u, client, h);
                tt_window *hw = tt_window_get(h);
                if (!hw || hw->rect.left != r.left || hw->rect.top != r.top || hw->rect.right != r.right || hw->rect.bottom != r.bottom)
                    u->MoveWindow(h, r.left, r.top, r.right - r.left, r.bottom - r.top, TRUE);
                if (ci.active != h && ci.pending != h && (u->GetWindowLongW(h, GWL_STYLE_) & WS_VISIBLE_))
                    u->SetWindowPos(h, HWND_TOP_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_);
            }
        }
        if (wp == SIZE_MINIMIZED_) {
            if (u->GetWindow(h, GW_HWNDNEXT_) != nullptr)
                u->SetWindowPos(h, HWND_BOTTOM_, 0, 0, 0, 0, SWP_NOMOVE_ | SWP_NOSIZE_ | SWP_NOACTIVATE_ | SWP_NOREDRAW_);
            if (ci.active == h)
                u->SendMessageW(h, WM_CHILDACTIVATE_, 0, 0);
        }
        return def();
    case WM_NEXTMENU_: {   /* left: the frame's system menu, right: its menu bar */
        mdi_nextmenu nm;
        if (!lp || !tt_mem_writable((void *)lp, sizeof nm)) return 0;
        memcpy(&nm, (void *)lp, sizeof nm);
        HWND frame = u->GetParent(client);
        if (wp == VK_LEFT_) nm.next = u->GetSystemMenu(frame, FALSE);
        if (wp == VK_RIGHT_) nm.next = u->GetMenu(frame);
        nm.wnd = frame;
        memcpy((void *)lp, &nm, sizeof nm);
        return 0;
    }
    case WM_SYSCHAR_:   /* Alt+'-': the child's system menu */
        if (wp == '-') {
            u->SendMessageW(h, WM_SYSCOMMAND_, SC_KEYMENU_, VK_SPACE_);
            return 0;
        }
        return def();
    case WM_DESTROY_:
        mdi_unmaximized(u, client, h, false);
        mdi_set(client, [&](mdi_info &i) {
            if (i.pending == h) i.pending = nullptr;   /* its creation failed */
        });
        mdi_refresh(u, client, h);
        return def();
    }
    return def();
}
static WINAPI LRESULT tt_DefMDIChildProcW(HWND h, UINT m, WPARAM wp, LPARAM lp) { return mdichild_proc(h, m, wp, lp, true); }
static WINAPI LRESULT tt_DefMDIChildProcA(HWND h, UINT m, WPARAM wp, LPARAM lp) { return mdichild_proc(h, m, wp, lp, false); }
extern const void *const tt_defmdichildproc_a = (const void *)tt_DefMDIChildProcA;   /* user32.cpp takes_unicode: an ANSI procedure */
extern const void *const tt_defmdichildproc_w = (const void *)tt_DefMDIChildProcW;
/* Ctrl+F4 closes the active child, Ctrl+F6 / Ctrl+Tab go to the next one, with Shift to the previous one */
static WINAPI BOOL tt_TranslateMDISysAccel(HWND h, void *msg)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!msg || !tt_mem_readable(msg, sizeof(MSG))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    MSG m = {};
    memcpy(&m, msg, sizeof m);
    if (m.message != 0x0100 /* WM_KEYDOWN */ && m.message != 0x0104 /* WM_SYSKEYDOWN */) return FALSE;
    const mdi_user32 *u = mdi_api();
    mdi_info ci;
    if (!u || !mdi_get(u, h, &ci) || !ci.active || !u->IsWindowEnabled(ci.active)) return FALSE;
    if (u->GetKeyState(0x11 /* VK_CONTROL */) >= 0 || u->GetKeyState(0x12 /* VK_MENU */) < 0) return FALSE;
    WPARAM cmd;
    if (m.wParam == VK_F6_ || m.wParam == VK_TAB_) cmd = u->GetKeyState(0x10 /* VK_SHIFT */) < 0 ? SC_PREVWINDOW_ : SC_NEXTWINDOW_;
    else if (m.wParam == VK_F4_ && u->GetKeyState(0x10 /* VK_SHIFT */) >= 0 && mdi_close_enabled(u, ci.active)) cmd = SC_CLOSE_;
    else return FALSE;
    u->SendMessageW(ci.active, WM_SYSCOMMAND_, cmd, (LPARAM)m.wParam);
    return TRUE;
}
/* ExitWindowsEx: validate flags and broadcast WM_QUERYENDSESSION / WM_ENDSESSION to top-level windows
 * of this process, stopping if a window vetoes when EWX_FORCE is not set. Never reboot/logout the host. */
static WINAPI BOOL exit_windows_collect(HWND h, LPARAM lp)
{
    auto *list = reinterpret_cast<std::vector<HWND> *>(lp);
    if (tt_window_get(h) && tt::try_vec_grow(*list, list->size() + 1u)) list->push_back(h);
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
    tt::BoxVec<HWND> tops;
    if (!tops.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (EnumWindows_) EnumWindows_(exit_windows_collect, (LPARAM)tops.v);

    bool force = (flags & 0x04u /* EWX_FORCE */) != 0;
    bool is_logoff = (flags & (0x01u | 0x02u | 0x08u)) == 0;
    LPARAM end_lp = (is_logoff ? (LPARAM)0x80000000u /* ENDSESSION_LOGOFF */ : 0) |
                    (force ? (LPARAM)0x40000000u /* ENDSESSION_CRITICAL */ : 0);

    if (!force && SendMessageTimeoutW_) {
        tt::BoxVec<HWND> queried;
        if (!queried.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::GuestScratch<DWORD_PTR> res;
        if (!res) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::UnwindUndo res_undo(res.heap ? res.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        for (HWND h : *tops.v) {
            if (!tt_window_get(h)) continue;
            *res.get() = 1;
            LRESULT ok = SendMessageTimeoutW_(h, 0x0011 /* WM_QUERYENDSESSION */, 0, end_lp,
                                              0x0002 /* SMTO_ABORTIFHUNG */, 5000, res.get());
            if (tt::try_vec_grow(*queried.v, queried.v->size() + 1u)) queried.v->push_back(h);
            if (!ok || *res.get() == 0) {
                for (HWND qh : *queried.v) {
                    if (!tt_window_get(qh)) continue;
                    SendMessageTimeoutW_(qh, 0x0016 /* WM_ENDSESSION */, FALSE, end_lp,
                                         0x0002 /* SMTO_ABORTIFHUNG */, 5000, nullptr);
                }
                res_undo.end();
                tt_set_last_error(1223 /* ERROR_CANCELLED */);
                return FALSE;
            }
        }
        res_undo.end();
    }
    if (SendMessageTimeoutW_) {
        for (HWND h : *tops.v) {
            if (!tt_window_get(h)) continue;
            SendMessageTimeoutW_(h, 0x0016 /* WM_ENDSESSION */, TRUE, end_lp,
                                 0x0002 /* SMTO_ABORTIFHUNG */, 5000, nullptr);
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
