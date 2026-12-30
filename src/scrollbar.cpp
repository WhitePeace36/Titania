/*
 * Scroll bars (user32): the window scroll bars in the non-client area (WS_HSCROLL / WS_VSCROLL), the
 * SCROLLBAR control class, and the API on both (Get/SetScrollInfo, -Pos, -Range, ShowScrollBar,
 * EnableScrollBar, GetScrollBarInfo), ScrollWindow(Ex) and comctl32's FlatSB_* wrappers.
 *
 *  - State as on Windows: a window created with WS_HSCROLL or WS_VSCROLL (or given a range later)
 *    has both bars' state, range 0..100 by default; a SCROLLBAR control starts at 0..0.
 *    SetScrollInfo/SetScrollRange show a window's bar when its range becomes scrollable and hide it
 *    when not (SIF_DISABLENOSCROLL disables it instead); the client area follows.
 *  - Drawing: arrows (DrawFrameControl DFC_SCROLL), the shaft and a proportional thumb, pressed
 *    parts while tracking, disabled arrows (ESB_DISABLE_*). Window bars are drawn by WM_NCPAINT and
 *    redrawn at once when their state changes.
 *  - Tracking: a click on an arrow or the shaft sends SB_LINE* / SB_PAGE* with auto-repeat (200 ms,
 *    then 50 ms), dragging the thumb SB_THUMBTRACK (GetScrollInfo's nTrackPos follows) and on release
 *    SB_THUMBPOSITION, then SB_ENDSCROLL. Window bars notify the window (WM_HSCROLL / WM_VSCROLL with
 *    lParam 0), controls their parent (lParam = the control). The loop dispatches other messages.
 *  - SCROLLBAR keyboard: arrows, Page Up/Down, Home/End.
 */
#include "ui.h"
#include "xwindow.h"
#include "util/box_vec.h"
#include "util/guest_copy.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <mutex>
#include <unordered_map>
#include <vector>

using namespace tt_ui;
extern uint32_t tt_richedit_dirty_scroll_count;
WINAPI __attribute__((noinline, cold)) void tt_richedit_flush_scroll_if_dirty(HWND h);
static inline void flush_deferred_scroll(HWND h)
{
    if (__builtin_expect(__atomic_load_n(&tt_richedit_dirty_scroll_count, __ATOMIC_ACQUIRE) != 0, 0))
        tt_richedit_flush_scroll_if_dirty(h);
}

#define SB_HORZ 0
#define SB_VERT 1
#define SB_CTL  2
#define SB_BOTH 3
#define SIF_RANGE 0x1
#define SIF_PAGE 0x2
#define SIF_POS 0x4
#define SIF_DISABLENOSCROLL 0x8
#define SIF_TRACKPOS 0x10
#define SIF_ALL 0x17
#define SIF_RETURNPREV 0x1000
#define ESB_DISABLE_LTUP 1
#define ESB_DISABLE_RTDN 2
#define ESB_DISABLE_BOTH 3
#define WS_VSCROLL_ 0x00200000u
#define WS_HSCROLL_ 0x00100000u
#define SBS_VERT 0x1
#define SBS_TOPALIGN 0x2
#define SBS_BOTTOMALIGN 0x4
#define SBS_SIZEBOX 0x8
#define SBS_SIZEGRIP 0x10
#define WM_HSCROLL_ 0x0114
#define WM_VSCROLL_ 0x0115
#define WSB_PROP_CYVSCROLL 0x00000001u
#define WSB_PROP_CXHSCROLL 0x00000002u
#define WSB_PROP_CYHSCROLL 0x00000004u
#define WSB_PROP_CXVSCROLL 0x00000008u
#define WSB_PROP_CXHTHUMB  0x00000010u
#define WSB_PROP_CYVTHUMB  0x00000020u
#define WSB_PROP_VBKGCOLOR 0x00000040u
#define WSB_PROP_HBKGCOLOR 0x00000080u
#define WSB_PROP_VSTYLE    0x00000100u
#define WSB_PROP_HSTYLE    0x00000200u
#define WSB_PROP_WINSTYLE  0x00000400u
#define WSB_PROP_PALETTE   0x00000800u
#define WSB_PROP_MASK      0x00000FFFu
enum { SB_LINEUP, SB_LINEDOWN, SB_PAGEUP, SB_PAGEDOWN, SB_THUMBPOSITION, SB_THUMBTRACK, SB_TOP, SB_BOTTOM, SB_ENDSCROLL };
enum { HIT_NOWHERE, HIT_TOP_ARROW, HIT_TOP_RECT, HIT_THUMB, HIT_BOTTOM_RECT, HIT_BOTTOM_ARROW };

extern "C" void tt_set_real_class(HWND, const char *);
extern "C" bool tt_xproc_scroll_query(HWND h, uint32_t kind, uint32_t bar_or_obj, uint32_t fmask, void *out_buf, size_t out_cap);
extern "C" bool tt_xproc_scroll_call(HWND h, uint32_t op, uint32_t wp, uint32_t lp, uint64_t a0, uint64_t a1, LRESULT *res);
namespace {
struct sb_info { int min = 0, max = 100, pos = 0; UINT page = 0, flags = 0; };
/* What a window's bar looks like. at: the window on the screen, so that a bar whose window went elsewhere without a repaint is
 * drawn there. All zero: not known */
struct look {
    int rect[4], at[2], arrow, thumb, thumb_len;
    UINT up, down;   /* DFCS_INACTIVE, DFCS_PUSHED of the arrows */
    bool dark1, dark2;
    bool operator==(const look &) const = default;
};
/* on_screen: what draw() left there; two draws at once (busy, draws) leave it unknown */
struct sb_win { sb_info bar[3]; bool std = false, ctl = false; look on_screen[2] = {}; int busy[2] = {}; uint32_t draws[2] = {}; };
struct flat_sb {
    int cyvscroll = 0, cxhscroll = 0, cyhscroll = 0, cxvscroll = 0;
    int cxhthumb = 0, cyvthumb = 0;
    int vbkgcolor = 0, hbkgcolor = 0;
    int vstyle = 0, hstyle = 0;
    int winstyle = 0;
    INT_PTR palette = 0;
};
pthread_rwlock_t sb_lock = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<HWND, sb_win> sb_map;
std::unordered_map<HWND, flat_sb> flat_map;

template <typename M>
bool sb_map_probe_insert(const M &m)
{
    size_t need = sizeof(typename M::value_type) + 4u * sizeof(void *);
    const size_t bc = m.bucket_count();
    if (m.size() >= bc || bc - m.size() <= 1u) {
        size_t rb = 0;
        size_t nb = bc > 16u ? bc : 16u;
        if (__builtin_mul_overflow(nb, 3u * sizeof(void *), &rb) || need > SIZE_MAX - rb) return false;
        need += rb;
    }
    return tt::try_alloc_probe(need);
}

/* the bar being tracked (one mouse, one at a time) */
struct tracking { HWND hwnd = nullptr; int bar = -1, hit = HIT_NOWHERE, val = 0; bool pressed = false; };
tracking track;
alignas(64) uint64_t sb_bloom = 0, flat_bloom = 0;
inline uint64_t sb_bloom_bits(HWND h)
{
    uint64_t x = (uint64_t)(uintptr_t)h * 0x9e3779b97f4a7c15ull;
    x ^= x >> 33;
    return (1ull << (x & 63u)) | (1ull << ((x >> 6) & 63u));
}
inline bool sb_bloom_may_match(uint64_t bloom, HWND h)
{
    if (!bloom) return false;
    uint64_t bits = sb_bloom_bits(h);
    return (bloom & bits) == bits;
}
inline void sb_bloom_add_locked(HWND h)
{
    __atomic_store_n(&sb_bloom, __atomic_load_n(&sb_bloom, __ATOMIC_RELAXED) | sb_bloom_bits(h), __ATOMIC_SEQ_CST);
}
void sb_bloom_sync_locked()
{
    if (sb_map.empty()) { __atomic_store_n(&sb_bloom, 0ull, __ATOMIC_RELEASE); return; }
    if (sb_map.size() > 32) return;
    uint64_t b = 0;
    for (const auto &kv : sb_map) b |= sb_bloom_bits(kv.first);
    __atomic_store_n(&sb_bloom, b, __ATOMIC_RELEASE);
}
inline void flat_bloom_add_locked(HWND h)
{
    __atomic_store_n(&flat_bloom, __atomic_load_n(&flat_bloom, __ATOMIC_RELAXED) | sb_bloom_bits(h), __ATOMIC_SEQ_CST);
}
void flat_bloom_sync_locked()
{
    if (flat_map.empty()) { __atomic_store_n(&flat_bloom, 0ull, __ATOMIC_RELEASE); return; }
    if (flat_map.size() > 32) return;
    uint64_t b = 0;
    for (const auto &kv : flat_map) b |= sb_bloom_bits(kv.first);
    __atomic_store_n(&flat_bloom, b, __ATOMIC_RELEASE);
}

sb_info *info_of(HWND h, int bar, bool alloc)   /* sb_lock held */
{
    if (bar < 0 || bar > 2) return nullptr;
    auto it = sb_map.find(h);
    if (bar == SB_CTL) return it != sb_map.end() && it->second.ctl ? &it->second.bar[SB_CTL] : nullptr;
    if (it != sb_map.end() && it->second.std) return &it->second.bar[bar];
    if (!alloc) return nullptr;
    if (it == sb_map.end() && !sb_map_probe_insert(sb_map)) return nullptr;
    sb_win &w = it != sb_map.end() ? it->second : sb_map[h];
    w.std = true;
    w.bar[SB_HORZ] = w.bar[SB_VERT] = sb_info();
    sb_bloom_add_locked(h);
    /* Dekker pair with user32_window.cpp w->destroyed SEQ_CST exchange */
    tt_window *tw = tt_window_get(h);
    if (!tw || __atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
        sb_map.erase(h);
        sb_bloom_sync_locked();
        return nullptr;
    }
    return &w.bar[bar];
}
int max_pos(const sb_info &s) { int64_t hi = (int64_t)s.max - (s.page > 1 ? (int64_t)s.page - 1 : 0); return hi < s.min ? s.min : (int)hi; }
bool scrollable(const sb_info &s) { return (int64_t)s.min < (int64_t)s.max - (s.page > 1 ? (int64_t)s.page - 1 : 0); }
/* 64-bit rounded MulDiv for full 32-bit scrollbar ranges (INT_MIN..INT_MAX) without 32-bit overflow or truncation */
int64_t muldiv64(int64_t a, int64_t b, int64_t c)
{
    if (c <= 0) return 0;
    bool neg = (a < 0) != (b < 0);
    uint64_t ua = a < 0 ? (uint64_t)(-(a + 1)) + 1 : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(b + 1)) + 1 : (uint64_t)b;
    uint64_t uc = (uint64_t)c;
    uint64_t q = (ua / uc) * ub, rem = ua % uc;
    q += (ub / uc) * rem;
    uint64_t r2 = ub % uc;
    uint64_t frac = (r2 == 0 || rem <= (UINT64_MAX - uc / 2) / r2)
        ? (rem * r2 + uc / 2) / uc
        : (uint64_t)(((long double)rem * (long double)r2 + (long double)(uc / 2)) / (long double)uc);
    uint64_t res = q + frac;
    return neg ? (int64_t)(0ULL - res) : (int64_t)res;
}

/* geometry of a bar in its rectangle: arrows, thumb (0 length: none) */
struct geom { RECT r; bool vert; int len, arrow, thumb_pos, thumb_len; };
geom layout(const sb_info &s, const RECT &r, bool vert, bool enabled)
{
    geom g; g.r = r; g.vert = vert;
    g.len = vert ? r.bottom - r.top : r.right - r.left;
    int thick = vert ? r.right - r.left : r.bottom - r.top;
    g.arrow = metric(vert ? 20 /* SM_CYVSCROLL */ : 21 /* SM_CXHSCROLL */);
    if (g.arrow <= 0) g.arrow = thick;
    if (2 * g.arrow > g.len) g.arrow = g.len / 2;
    int shaft = g.len - 2 * g.arrow;
    g.thumb_pos = g.arrow; g.thumb_len = 0;
    int64_t range = (int64_t)max_pos(s) - (int64_t)s.min;
    if (!enabled || (s.flags & ESB_DISABLE_BOTH) == ESB_DISABLE_BOTH || range <= 0 || shaft < 8) return g;
    int64_t span = (int64_t)s.max - (int64_t)s.min + 1;
    int tl = s.page ? (int)muldiv64(shaft, (int64_t)s.page, span) : metric(vert ? 9 /* SM_CYVTHUMB */ : 10 /* SM_CXHTHUMB */);
    if (tl < 8) tl = 8;
    if (tl > shaft) return g;   /* no room to move: no thumb */
    g.thumb_len = tl;
    int p = s.pos < s.min ? s.min : s.pos > max_pos(s) ? max_pos(s) : s.pos;
    g.thumb_pos = g.arrow + (int)muldiv64(shaft - tl, (int64_t)p - (int64_t)s.min, range);
    return g;
}
int hit_test(const geom &g, POINT pt)
{
    if (!pt_in(g.r, pt)) return HIT_NOWHERE;
    int v = g.vert ? pt.y - g.r.top : pt.x - g.r.left;
    if (v < g.arrow) return HIT_TOP_ARROW;
    if (v >= g.len - g.arrow) return HIT_BOTTOM_ARROW;
    if (!g.thumb_len) return v < g.len / 2 ? HIT_TOP_RECT : HIT_BOTTOM_RECT;
    if (v < g.thumb_pos) return HIT_TOP_RECT;
    if (v >= g.thumb_pos + g.thumb_len) return HIT_BOTTOM_RECT;
    return HIT_THUMB;
}
int thumb_val(const sb_info &s, const geom &g, int thumb_pos)
{
    int shaft = g.len - 2 * g.arrow, room = shaft - g.thumb_len;
    int64_t range = (int64_t)max_pos(s) - (int64_t)s.min;
    if (room <= 0) return s.min;
    int64_t v = (int64_t)s.min + muldiv64((int64_t)(thumb_pos - g.arrow), range, room);
    int hi = max_pos(s);
    return v < s.min ? s.min : v > hi ? hi : (int)v;
}
RECT part_rect(const geom &g, int a, int b)   /* [a, b) along the bar */
{
    RECT r = g.r;
    if (g.vert) { r.top = g.r.top + a; r.bottom = g.r.top + b; } else { r.left = g.r.left + a; r.right = g.r.left + b; }
    return r;
}

/* where a bar is drawn and in which coordinates: window coordinates (non-client bars) or client
 * coordinates (controls) */
bool bar_rect(HWND h, int bar, RECT *r, bool *vert)
{
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    if (bar == SB_CTL) { client_rect(h, r); *vert = w->style & SBS_VERT; return true; }
    tt_nc_parts p; tt_nc_layout(w, &p);
    *r = bar == SB_VERT ? p.vscroll : p.hscroll;
    *vert = bar == SB_VERT;
    return !rect_empty(*r);
}
bool bar_enabled(HWND h, int bar) { return bar != SB_CTL || enabled(h); }

/* what the bar has to look like now; false: it has no place */
bool look_of(HWND h, int bar, sb_info *s, geom *g, look *k)
{
    RECT r; bool vert;
    if (!bar_rect(h, bar, &r, &vert) || rect_empty(r)) return false;
    RECT wr = {};
    if (bar != SB_CTL) window_rect(h, &wr);
    bool en = bar_enabled(h, bar);
    tracking t;
    {
        tt::ScopedRdLock l(sb_lock);
        sb_info *i = info_of(h, bar, false);
        *s = i ? *i : sb_info();
        if (!i) { s->max = bar == SB_CTL ? 0 : 100; }
        if (track.hwnd == h && track.bar == bar) t = track;
    }
    *g = layout(*s, r, vert, en);
    int tp = g->thumb_pos;
    if (g->thumb_len && t.hit == HIT_THUMB) {   /* the thumb follows the drag */
        int64_t range = (int64_t)max_pos(*s) - (int64_t)s->min;
        int room = g->len - 2 * g->arrow - g->thumb_len;
        tp = g->arrow + (range > 0 ? (int)muldiv64(room, (int64_t)t.val - (int64_t)s->min, range) : 0);
    }
    *k = { { (int)r.left, (int)r.top, (int)r.right, (int)r.bottom }, { (int)wr.left, (int)wr.top }, g->arrow, tp, g->thumb_len,
           (!en || (s->flags & ESB_DISABLE_LTUP) ? 0x100u /* DFCS_INACTIVE */ : 0) | (t.pressed && t.hit == HIT_TOP_ARROW ? 0x200u | 0x4000u /* DFCS_PUSHED | DFCS_FLAT */ : 0),
           (!en || (s->flags & ESB_DISABLE_RTDN) ? 0x100u : 0) | (t.pressed && t.hit == HIT_BOTTOM_ARROW ? 0x200u | 0x4000u : 0),
           t.pressed && t.hit == HIT_TOP_RECT, t.pressed && t.hit == HIT_BOTTOM_RECT };
    return true;
}
void draw_parts(HWND h, HDC dc, int bar, const geom &ge, const look &k)
{
    gdi g(dc);
    bool vert = ge.vert;
    g.fctl(part_rect(ge, 0, ge.arrow), 3 /* DFC_SCROLL */, (vert ? 0 /* DFCS_SCROLLUP */ : 2 /* DFCS_SCROLLLEFT */) | k.up);
    g.fctl(part_rect(ge, ge.len - ge.arrow, ge.len), 3, (vert ? 1 /* DFCS_SCROLLDOWN */ : 3 /* DFCS_SCROLLRIGHT */) | k.down);
    int a = ge.arrow, b = ge.len - ge.arrow;
    if (b <= a) return;
    HANDLE shaft = nullptr;
    if (bar == SB_CTL) {
        HWND owner = parent_of(h);
        shaft = (HANDLE)send(owner ? owner : h, 0x0137 /* WM_CTLCOLORSCROLLBAR */, (WPARAM)dc, (LPARAM)h);
    }
    if (!shaft) shaft = sysbrush(COLOR_SCROLLBAR);
    if (!ge.thumb_len) { g.fill(part_rect(ge, a, b), shaft); return; }
    HANDLE dark = sysbrush(COLOR_3DDKSHADOW);
    g.fill(part_rect(ge, a, k.thumb), k.dark1 ? dark : shaft);
    g.fill(part_rect(ge, k.thumb + ge.thumb_len, b), k.dark2 ? dark : shaft);
    g.edge(part_rect(ge, k.thumb, k.thumb + ge.thumb_len), 0x5 /* EDGE_RAISED */, 0x80F /* BF_RECT | BF_MIDDLE */);
}
/* whole: dc is not clipped to a part of the bar */
void draw(HWND h, HDC dc, int bar, bool whole = true)
{
    sb_info s; geom ge; look k;
    if (!look_of(h, bar, &s, &ge, &k)) return;
    if (bar == SB_CTL) {
        tt_window *w = tt_window_get(h);
        if (w && (w->style & (SBS_SIZEBOX | SBS_SIZEGRIP))) {   /* a size box: face color, grip */
            gdi g(dc);
            g.fill(ge.r, sysbrush(COLOR_BTNFACE));
            if (w->style & SBS_SIZEGRIP) g.fctl(ge.r, 3 /* DFC_SCROLL */, 8 /* DFCS_SCROLLSIZEGRIP */);
            return;
        }
        draw_parts(h, dc, bar, ge, k);
        return;
    }
    look before = {}; uint32_t mine = 0; bool alone = false;
    {
        tt::ScopedWrLock l(sb_lock);
        if (auto it = sb_map.find(h); it != sb_map.end()) {
            sb_win &w = it->second;
            before = w.on_screen[bar]; w.on_screen[bar] = {};
            alone = !w.busy[bar]++; mine = ++w.draws[bar];
        }
    }
    draw_parts(h, dc, bar, ge, k);
    if (!mine) return;
    tt::ScopedWrLock l(sb_lock);
    auto it = sb_map.find(h);
    if (it == sb_map.end() || !it->second.busy[bar]) return;   /* another window with this handle */
    sb_win &w = it->second;
    if (!--w.busy[bar] && alone && w.draws[bar] == mine && (whole || before == k)) w.on_screen[bar] = k;
}
bool shows_already(HWND h, int bar)
{
    sb_info s; geom ge; look k;
    if (bar == SB_CTL || !look_of(h, bar, &s, &ge, &k)) return false;
    tt::ScopedRdLock l(sb_lock);
    auto it = sb_map.find(h);
    return it != sb_map.end() && it->second.on_screen[bar] == k;
}
void sb_release_dc_unwind(void *p)
{
    if (!p) return;
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    if (ReleaseDC_) ReleaseDC_(nullptr, (HDC)p);
}
void sb_end_paint_unwind(void *p)
{
    HDC dc = (HDC)p;
    if (!dc) return;
    UI("user32", WindowFromDC, HWND (WINAPI *)(HDC));
    UI("user32", EndPaint, BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *));
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    HWND w = WindowFromDC_ ? WindowFromDC_(dc) : nullptr;
    if (w && EndPaint_) { PAINTSTRUCT_ ps = {}; ps.hdc = dc; EndPaint_(w, &ps); }
    else if (ReleaseDC_) ReleaseDC_(nullptr, dc);
}
void sb_track_unwind(void *p)
{
    HWND h = (HWND)p;
    if (!h) return;
    {
        tt::ScopedWrLock l(sb_lock);
        if (track.hwnd == h) track = tracking();
    }
    if (get_capture() == h) release_capture();
}
void redraw(HWND h, int bar)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->visible) return;
    if (bar != SB_CTL && !(w->style & (bar == SB_VERT ? WS_VSCROLL_ : WS_HSCROLL_))) return;
    window_dc d(h, bar != SB_CTL);
    if (d.dc) {
        tt::UnwindUndo dc_undo(d.dc, sb_release_dc_unwind);
        draw(h, d.dc, bar);
    }
}

/* a window bar appears or goes away: the client area changes */
bool show_bar(HWND h, int bar, bool show)
{
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    DWORD bits = bar == SB_HORZ ? WS_HSCROLL_ : bar == SB_VERT ? WS_VSCROLL_ : bar == SB_BOTH ? (WS_HSCROLL_ | WS_VSCROLL_) : 0;
    DWORD ns = show ? (w->style | bits) : (w->style & ~bits);
    if (ns == w->style) return false;
    w->style = ns;
    tt_window_frame_changed(h);
    return true;
}

int set_info(HWND h, int bar, const SCROLLINFO_ *arg, BOOL redraw_now)
{
    if (!arg) return 0;
    SCROLLINFO_ copy = {}, *si = &copy;   /* program memory is read without sb_lock: a fault would leave it locked */
    constexpr size_t in_bytes = sizeof(SCROLLINFO_) - sizeof(int);   /* Win11 ignores cbSize in SetScrollInfo; nTrackPos is output-only */
    if (!tt_mem_readable(arg, in_bytes)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    memcpy(&copy, arg, in_bytes);
    if (si->fMask & ~(SIF_ALL | SIF_DISABLENOSCROLL | SIF_RETURNPREV)) return 0;
    int ret, action = 0;   /* 1 refresh, 2 hide, 4 show */
    UINT new_flags;
    /* SIF_DISABLENOSCROLL sets a SCROLLBAR control's arrows only when redrawn while really visible, and never
     * its window's enabled state: only EnableScrollBar changes that (Wine user32:scroll 658/680/684, Win11 26100) */
    bool ctl_arrows = true;
    if (bar == SB_CTL && (si->fMask & SIF_DISABLENOSCROLL)) {
        UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
        ctl_arrows = redraw_now && IsWindowVisible_(h);
    }
    {
        tt::ScopedWrLock l(sb_lock);
        bool fresh = info_of(h, bar, false) == nullptr;
        sb_info *s = info_of(h, bar, true);
        if (!s) return 0;
        int prev = s->pos;
        if ((si->fMask & SIF_PAGE) && s->page != si->nPage) { s->page = si->nPage; action |= 1; }
        if ((si->fMask & SIF_POS) && s->pos != si->nPos) { s->pos = si->nPos; action |= 1; }
        if (si->fMask & SIF_RANGE) {
            if (si->nMax < si->nMin) si->nMax = si->nMin;   /* an inverted range is empty at its minimum (Win11 26100) */
            if (s->min != si->nMin || s->max != si->nMax) { s->min = si->nMin; s->max = si->nMax; action |= 1; }
        }
        int64_t span = (int64_t)s->max - (int64_t)s->min + 1;
        if ((int64_t)s->page > span) s->page = (UINT)span;
        if (s->pos < s->min) s->pos = s->min;
        else if (s->pos > max_pos(*s)) s->pos = max_pos(*s);
        if ((si->fMask & SIF_ALL) && (si->fMask & (SIF_RANGE | SIF_PAGE | SIF_DISABLENOSCROLL))) {
            new_flags = s->flags;
            if (!scrollable(*s)) {
                if (si->fMask & SIF_DISABLENOSCROLL) { new_flags = ESB_DISABLE_BOTH; action |= 1; }
                else if (bar != SB_CTL && (action & 1)) action = 2;
            } else if (si->fMask != SIF_PAGE) {
                new_flags = 0;
                if (bar != SB_CTL && (fresh || (action & 1) || !(w->style & (bar == SB_VERT ? WS_VSCROLL_ : WS_HSCROLL_)))) action |= 4;
            }
            if (ctl_arrows && s->flags != new_flags) { s->flags = new_flags; action |= 1; }
        }
        ret = (si->fMask & SIF_RETURNPREV) ? prev : s->pos;
    }
    if (action & 2) show_bar(h, bar, false);
    else if ((action & 4) && show_bar(h, bar, true)) {}
    else if ((redraw_now || (action & 1)) && !shows_already(h, bar)) redraw(h, bar);   /* a list adds an item: mostly the same thumb */
    if (redraw_now && bar != SB_CTL) {
        if (tt_window *w2 = tt_window_get(h); w2 && !w2->destroyed &&
            (w2->style & (bar == SB_HORZ ? WS_HSCROLL_ : WS_VSCROLL_))) {
            UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
            if (NotifyWinEvent_) NotifyWinEvent_(0x800Eu /* EVENT_OBJECT_VALUECHANGE */, h, bar == SB_HORZ ? -6 /* OBJID_HSCROLL */ : -5 /* OBJID_VSCROLL */, 0);
        }
    }
    return ret;
}
LRESULT scroll_msg(HWND h, int bar, int code, int pos)
{
    bool vert; RECT r;
    bar_rect(h, bar, &r, &vert);
    if (bar == SB_HORZ) vert = false; else if (bar == SB_VERT) vert = true;
    WPARAM wp = (WPARAM)(DWORD)UI_MAKELONG(code, pos);
    if (bar == SB_CTL) { HWND p = parent_of(h); return p ? send(p, vert ? WM_VSCROLL_ : WM_HSCROLL_, wp, (LPARAM)h) : 0; }
    return send(h, vert ? WM_VSCROLL_ : WM_HSCROLL_, wp, 0);
}
/* the bar's state and geometry right now */
bool current(HWND h, int bar, sb_info *s, geom *g)
{
    RECT r; bool vert;
    if (!bar_rect(h, bar, &r, &vert)) return false;
    tt::ScopedWrLock l(sb_lock);
    sb_info *i = info_of(h, bar, bar != SB_CTL);
    if (!i) return false;
    *s = *i;
    *g = layout(*s, r, vert, bar_enabled(h, bar));
    return true;
}

/* Modal tracking from a button press at pt (window coordinates for window bars, client
 * coordinates for controls) until the button is released. */
void track_bar(HWND h, int bar, POINT pt)
{
    sb_info s; geom g;
    if (!current(h, bar, &s, &g)) return;
    int hit = hit_test(g, pt);
    if (hit == HIT_NOWHERE) return;
    if ((hit == HIT_TOP_ARROW && (s.flags & ESB_DISABLE_LTUP)) || (hit == HIT_BOTTOM_ARROW && (s.flags & ESB_DISABLE_RTDN))) return;
    if (!bar_enabled(h, bar) || (s.flags & ESB_DISABLE_BOTH) == ESB_DISABLE_BOTH) return;
    tt_window *w = tt_window_get(h);
    LONG cl = bar == SB_CTL ? 0 : w->client.left, ct = bar == SB_CTL ? 0 : w->client.top;   /* client -> bar coordinates */
    int grab = (g.vert ? pt.y - g.r.top : pt.x - g.r.left) - g.thumb_pos;
    tt::UnwindUndo track_undo(nullptr, sb_track_unwind);
    {
        tt::ScopedWrLock l(sb_lock);
        track.hwnd = h; track.bar = bar; track.hit = hit; track.val = s.pos; track.pressed = true;
        track_undo.held(h);
    }
    set_capture(h);
    redraw(h, bar);
    auto act = [&](int what) {
        switch (what) {
        case HIT_TOP_ARROW: scroll_msg(h, bar, SB_LINEUP, 0); break;
        case HIT_BOTTOM_ARROW: scroll_msg(h, bar, SB_LINEDOWN, 0); break;
        case HIT_TOP_RECT: scroll_msg(h, bar, SB_PAGEUP, 0); break;
        case HIT_BOTTOM_RECT: scroll_msg(h, bar, SB_PAGEDOWN, 0); break;
        }
    };
    act(hit);
    uint64_t due = now_ms() + 200;   /* auto-repeat: first after 200 ms, then every 50 ms */
    POINT cur = pt;
    bool done = false;
    tt::GuestScratch<MSG> m_buf;
    tt::UnwindUndo m_undo(m_buf.heap ? (void *)m_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    MSG *mp = m_buf ? m_buf.get() : &m_buf.local;
    while (!done) {
        if (get_capture() != h || !tt_window_get(h)) break;
        if (peek(mp, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
            if (mp->message == 0x0012 /* WM_QUIT */) { UI("user32", PostQuitMessage, void (WINAPI *)(int)); PostQuitMessage_((int)mp->wParam); break; }
            if (tt_msg_filter(mp, 5 /* MSGF_SCROLLBAR */)) continue;
            if (mp->message == 0x0200 /* WM_MOUSEMOVE */ || mp->message == 0x0202 /* WM_LBUTTONUP */) {
                if (mp->message == 0x0200 && !(mp->wParam & 1 /* MK_LBUTTON */)) continue;
                cur = { (short)UI_LOWORD(mp->lParam) + cl, (short)UI_HIWORD(mp->lParam) + ct };
                if (mp->hwnd != h) { POINT sp = { (short)UI_LOWORD(mp->lParam), (short)UI_HIWORD(mp->lParam) }; client_to_screen(mp->hwnd, &sp); screen_to_client(h, &sp); cur = { sp.x + cl, sp.y + ct }; }
                if (!current(h, bar, &s, &g)) break;
                if (hit == HIT_THUMB) {
                    int v = thumb_val(s, g, (g.vert ? cur.y - g.r.top : cur.x - g.r.left) - grab);
                    RECT wide = g.r;   /* Windows snaps back when the pointer goes far from the bar */
                    if (g.vert) { wide.left -= 8 * (g.r.right - g.r.left); wide.right += 8 * (g.r.right - g.r.left); }
                    else { wide.top -= 8 * (g.r.bottom - g.r.top); wide.bottom += 8 * (g.r.bottom - g.r.top); }
                    if (!pt_in(wide, cur)) v = s.pos;
                    bool changed;
                    { tt::ScopedWrLock l(sb_lock); changed = track.val != v; track.val = v; }
                    if (changed && mp->message == 0x0200) { scroll_msg(h, bar, SB_THUMBTRACK, v); redraw(h, bar); }
                } else {
                    bool over = hit_test(g, cur) == hit;
                    bool changed;
                    { tt::ScopedWrLock l(sb_lock); changed = track.pressed != over; track.pressed = over; }
                    if (changed) redraw(h, bar);
                }
                if (mp->message == 0x0202) done = true;
                continue;
            }
            if (mp->message == 0x0100 /* WM_KEYDOWN */ && mp->wParam == 0x1B /* VK_ESCAPE */) continue;
            translate(mp); dispatch(mp);
            continue;
        }
        uint64_t now = now_ms();
        if (hit != HIT_THUMB && now >= due) {
            if (current(h, bar, &s, &g) && hit_test(g, cur) == hit) act(hit);
            due = now + 50;
            continue;
        }
        wait_input(hit == HIT_THUMB ? 0xFFFFFFFF : (DWORD)(due - now));
    }
    int final_val;
    { tt::ScopedRdLock l(sb_lock); final_val = track.val; }
    if (hit == HIT_THUMB) scroll_msg(h, bar, SB_THUMBPOSITION, final_val);
    scroll_msg(h, bar, SB_ENDSCROLL, 0);
    { tt::ScopedWrLock l(sb_lock); track = tracking(); }
    track_undo.end();
    if (get_capture() == h) release_capture();
    redraw(h, bar);
}
}   // namespace

/* ------------------------------------------------------------------ for user32 */

void tt_scroll_forget(HWND h)
{
    uint64_t sb = __atomic_load_n(&sb_bloom, __ATOMIC_SEQ_CST);
    uint64_t fl = __atomic_load_n(&flat_bloom, __ATOMIC_SEQ_CST);
    if (!sb_bloom_may_match(sb, h) && !sb_bloom_may_match(fl, h)) return;
    tt::ScopedWrLock l(sb_lock);
    if (sb_map.erase(h)) sb_bloom_sync_locked();
    if (flat_map.erase(h)) flat_bloom_sync_locked();
}
/* a window created with WS_HSCROLL or WS_VSCROLL has its bars' state from the start */
void tt_scroll_created(HWND h, DWORD style)
{
    if (!(style & (WS_HSCROLL_ | WS_VSCROLL_))) {
        uint64_t sb = __atomic_load_n(&sb_bloom, __ATOMIC_SEQ_CST);
        uint64_t fl = __atomic_load_n(&flat_bloom, __ATOMIC_SEQ_CST);
        if (!sb_bloom_may_match(sb, h) && !sb_bloom_may_match(fl, h)) return;
    }
    tt::ScopedWrLock l(sb_lock);
    bool sb_erased = sb_map.erase(h) != 0;   /* nothing left from an earlier window with this handle */
    if (flat_map.erase(h)) flat_bloom_sync_locked();
    if (style & (WS_HSCROLL_ | WS_VSCROLL_)) info_of(h, SB_VERT, true);
    else if (sb_erased) sb_bloom_sync_locked();
}
void tt_scroll_paint_nc(HWND h, HDC dc, bool whole) { draw(h, dc, SB_HORZ, whole); draw(h, dc, SB_VERT, whole); }
void tt_scroll_track_nc(HWND h, int bar, POINT screen)
{
    tt_window *w = tt_window_get(h);
    if (!w) return;
    RECT wr; window_rect(h, &wr);
    track_bar(h, bar, { screen.x - wr.left, screen.y - wr.top });
}

/* ------------------------------------------------------------------ API */

/* The functions on a scroll bar control (SB_CTL) are messages to it, as on Windows: a subclass procedure sees them and
 * a window of another class may answer (Wine user32:msg test_scroll_messages). get_info, get_pos and get_range are
 * what the bars and the control's own procedure use */
static LRESULT sbm(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    return send(h, msg, wp, lp);
}
static WINAPI int tt_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL redraw_now)
{
    if (!si) return 0;
    UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    if (h == GetDesktopWindow_()) return 0;
    if (!tt_window_get(h)) {
        if (bar == SB_CTL || !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        if (bar < 0 || bar > 2 || !tt_mem_readable(si, sizeof *si) || (si->cbSize != sizeof *si && si->cbSize != sizeof *si - 4)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        LRESULT r = 0;
        uint32_t wp = ((uint32_t)bar & 0xFFFFu) | (redraw_now ? 0x10000u : 0u);
        uint64_t a0 = (uint64_t)(uint32_t)si->nMin | ((uint64_t)(uint32_t)si->nMax << 32);
        uint64_t a1 = (uint64_t)(uint32_t)si->nPage | ((uint64_t)(uint32_t)si->nPos << 32);
        return tt_xproc_scroll_call(h, 1, wp, si->fMask, a0, a1, &r) ? (int)r : 0;
    }
    if (bar == SB_CTL) return (int)sbm(h, 0x00E9 /* SBM_SETSCROLLINFO */, (WPARAM)redraw_now, (LPARAM)si);
    if (bar < 0 || bar > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return set_info(h, bar, si, redraw_now);
}
static BOOL get_info(HWND h, int bar, SCROLLINFO_ *si)
{
    if (!si) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    if (h == GetDesktopWindow_()) return FALSE;
    bool local = tt_window_get(h) != nullptr;
    if (!local && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!tt_mem_readable(si, sizeof(DWORD) * 2)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD hdr[2];
    memcpy(hdr, si, sizeof hdr);
    UINT cb = hdr[0], mask = hdr[1];
    if ((bar < 0 || bar > (local ? SB_CTL : SB_VERT)) || (mask & ~(SIF_ALL | SIF_DISABLENOSCROLL | SIF_RETURNPREV))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    size_t need_write = 0;
    if ((mask & SIF_TRACKPOS) && cb == sizeof *si) need_write = sizeof *si;
    else if (mask & SIF_POS) need_write = offsetof(SCROLLINFO_, nPos) + sizeof(si->nPos);
    else if (mask & SIF_PAGE) need_write = offsetof(SCROLLINFO_, nPage) + sizeof(si->nPage);
    else if (mask & SIF_RANGE) need_write = offsetof(SCROLLINFO_, nMax) + sizeof(si->nMax);
    if (need_write && !tt_mem_writable(si, need_write)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!local) {
        SCROLLINFO_ got = {};
        if (!tt_xproc_scroll_query(h, 1, (uint32_t)bar, mask, &got, sizeof got)) return FALSE;
        if (mask & SIF_RANGE) { si->nMin = got.nMin; si->nMax = got.nMax; }
        if (mask & SIF_PAGE) si->nPage = got.nPage;
        if (mask & SIF_POS) si->nPos = got.nPos;
        if ((mask & SIF_TRACKPOS) && cb == sizeof *si) si->nTrackPos = got.nTrackPos;
        return (mask & SIF_ALL) != 0;
    }
    flush_deferred_scroll(h);
    sb_info now, *s = &now;
    int track_pos;
    {
        tt::ScopedRdLock l(sb_lock);
        sb_info *i = info_of(h, bar, false);
        if (!i) { tt_set_last_error(1447 /* ERROR_NO_SCROLLBARS */); return FALSE; }
        now = *i;
        track_pos = track.hwnd == h && track.bar == bar && track.hit == HIT_THUMB ? track.val : now.pos;
    }
    if (mask & SIF_RANGE) { si->nMin = s->min; si->nMax = s->max; }
    if (mask & SIF_PAGE) si->nPage = (UINT)s->page;
    if (mask & SIF_POS) si->nPos = s->pos;
    if ((mask & SIF_TRACKPOS) && cb == sizeof *si) si->nTrackPos = track_pos;
    return (mask & SIF_ALL) != 0;
}
static WINAPI BOOL tt_GetScrollInfo(HWND h, int bar, SCROLLINFO_ *si)
{
    if (bar == SB_CTL) {
        if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        if (!si) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        send(h, 0x00EA /* SBM_GETSCROLLINFO */, 0, (LPARAM)si);
        return TRUE;
    }
    return get_info(h, bar, si);
}
static WINAPI int tt_SetScrollPos(HWND h, int bar, int pos, BOOL redraw_now)
{
    SCROLLINFO_ si = { sizeof si, SIF_POS | SIF_RETURNPREV, 0, 0, 0, pos, 0 };
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    return tt_SetScrollInfo(h, bar, &si, redraw_now);
}
static int get_pos(HWND h, int bar)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        SCROLLINFO_ got = {};
        if (!tt_xproc_scroll_query(h, 1, (uint32_t)bar, SIF_POS, &got, sizeof got)) return 0;
        return got.nPos;
    }
    flush_deferred_scroll(h);
    tt::ScopedRdLock l(sb_lock);
    sb_info *s = info_of(h, bar, false);
    return s ? s->pos : 0;
}
static WINAPI int tt_GetScrollPos(HWND h, int bar) { return bar == SB_CTL ? (int)sbm(h, 0x00E1 /* SBM_GETPOS */, 0, 0) : get_pos(h, bar); }
static WINAPI BOOL tt_SetScrollRange(HWND h, int bar, int lo, int hi, BOOL redraw_now)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if ((UINT)hi - (UINT)lo > 0x7FFFFFFFu) { tt_set_last_error(1448 /* ERROR_INVALID_SCROLLBAR_RANGE */); return FALSE; }   /* documented: at most MAXLONG */
    SCROLLINFO_ si = { sizeof si, SIF_RANGE, lo, hi, 0, 0, 0 };
    tt_set_last_error(0);
    tt_SetScrollInfo(h, bar, &si, redraw_now);
    return TRUE;
}
static BOOL get_range(HWND h, int bar, int *lo, int *hi)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (bar < 0 || bar > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((lo && !tt_mem_writable(lo, sizeof *lo)) || (hi && !tt_mem_writable(hi, sizeof *hi))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    if (!w) {
        SCROLLINFO_ got = {};
        int min = 0, max = 0;
        if (tt_xproc_scroll_query(h, 1, (uint32_t)bar, SIF_RANGE, &got, sizeof got)) {
            min = got.nMin; max = got.nMax;
        } else if (tt_get_last_error() != 1447 /* ERROR_NO_SCROLLBARS */) {
            return FALSE;
        }
        if ((lo && !tt_poke_copy(lo, &min, sizeof min)) || (hi && !tt_poke_copy(hi, &max, sizeof max))) {
            tt_set_last_error(ERROR_NOACCESS); return FALSE;
        }
        return TRUE;
    }
    flush_deferred_scroll(h);
    int min = 0, max = 0;   /* no state yet: ERROR_NO_SCROLLBARS */
    {
        tt::ScopedRdLock l(sb_lock);
        sb_info *s = info_of(h, bar, false);
        if (!s) {
            if (bar != SB_CTL) tt_set_last_error(1447 /* ERROR_NO_SCROLLBARS */);
        } else {
            min = s->min; max = s->max;
        }
    }
    if (lo) *lo = min;
    if (hi) *hi = max;
    return TRUE;
}
static WINAPI BOOL tt_GetScrollRange(HWND h, int bar, int *lo, int *hi)
{
    if (bar == SB_CTL) {
        if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        send(h, 0x00E3 /* SBM_GETRANGE */, (WPARAM)lo, (LPARAM)hi);
        return TRUE;
    }
    return get_range(h, bar, lo, hi);
}
static WINAPI BOOL tt_ShowScrollBar(HWND h, int bar, BOOL show)
{
    if (!tt_window_get(h)) {
        if (bar == SB_CTL || !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        if (bar < 0 || bar > SB_BOTH) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        LRESULT r = 0;
        return tt_xproc_scroll_call(h, 2, (uint32_t)bar, show ? 1u : 0u, 0, 0, &r) ? (BOOL)r : FALSE;
    }
    if (bar == SB_CTL) { UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int)); ShowWindow_(h, show ? 5 /* SW_SHOW */ : 0); return TRUE; }
    if (bar < 0 || bar > SB_BOTH) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    show_bar(h, bar, show);
    return TRUE;
}
static BOOL enable_bar(HWND h, UINT bar, UINT arrows)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (bar == SB_CTL || !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        if (bar > SB_BOTH) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        LRESULT r = 0;
        return tt_xproc_scroll_call(h, 3, bar, arrows, 0, 0, &r) ? (BOOL)r : FALSE;
    }
    arrows &= ESB_DISABLE_BOTH;
    bool changed = false;
    {
        tt::ScopedWrLock l(sb_lock);
        if (bar == SB_CTL && !info_of(h, SB_CTL, false)) return FALSE;
        if (bar > SB_BOTH) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        for (int b = 0; b < 3; b++) {
            if (!(bar == (UINT)b || (bar == SB_BOTH && b < 2))) continue;
            sb_info *s = info_of(h, b, true);
            if (!s) continue;
            UINT cur = s->flags;
            if (b == SB_CTL && !w->enabled) cur = ESB_DISABLE_BOTH;
            if (cur != arrows) changed = true;
            s->flags = arrows;
        }
    }
    if (!changed) return FALSE;
    if (bar == SB_CTL && (arrows == ESB_DISABLE_BOTH || arrows == 0)) { UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL)); EnableWindow_(h, arrows == 0); }
    if (bar == SB_BOTH) { redraw(h, SB_HORZ); redraw(h, SB_VERT); } else redraw(h, (int)bar);
    return TRUE;
}
static WINAPI BOOL tt_EnableScrollBar(HWND h, UINT bar, UINT arrows)
{
    /* SB_CTL dispatches SBM_ENABLE_ARROWS: a non-scrollbar returns FALSE with LastError untouched (Win11 26100) */
    return bar == SB_CTL ? (BOOL)sbm(h, 0x00E4 /* SBM_ENABLE_ARROWS */, arrows, 0) : enable_bar(h, bar, arrows);
}
struct SCROLLBARINFO_ { DWORD cbSize; RECT rcScrollBar; int dxyLineButton, xyThumbTop, xyThumbBottom, reserved; DWORD rgstate[6]; };
static_assert(sizeof(SCROLLBARINFO_) == 60, "SCROLLBARINFO");
static WINAPI BOOL tt_GetScrollBarInfo(HWND h, LONG obj, SCROLLBARINFO_ *o)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!o) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, o, sizeof cb)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (cb != sizeof *o) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!w) {
        SCROLLBARINFO_ got = {};
        if (!tt_xproc_scroll_query(h, 2, (uint32_t)obj, 0, &got, sizeof got)) return FALSE;
        if (!tt_poke_copy(o, &got, sizeof got)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    flush_deferred_scroll(h);
    int bar = obj == (LONG)0xFFFFFFFB /* OBJID_VSCROLL */ ? SB_VERT : obj == (LONG)0xFFFFFFFA /* OBJID_HSCROLL */ ? SB_HORZ : obj == (LONG)0xFFFFFFFC /* OBJID_CLIENT */ ? SB_CTL : -1;
    if (bar < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (bar == SB_CTL) { tt::ScopedRdLock l(sb_lock); if (!info_of(h, SB_CTL, false)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } }
    SCROLLBARINFO_ out = {};
    out.cbSize = sizeof out;
    RECT r; bool vert;
    bool has = bar_rect(h, bar, &r, &vert);
    sb_info s; geom g; tracking tr;
    { tt::ScopedRdLock l(sb_lock); sb_info *i = info_of(h, bar, false); s = i ? *i : sb_info(); tr = track; }
    if (!has) { r = {}; vert = bar == SB_VERT; }
    g = layout(s, r, vert, bar_enabled(h, bar));
    RECT wr; window_rect(h, &wr);
    POINT org = { wr.left, wr.top };
    if (bar == SB_CTL) { org = { 0, 0 }; client_to_screen(h, &org); }
    out.rcScrollBar = { r.left + org.x, r.top + org.y, r.right + org.x, r.bottom + org.y };
    out.dxyLineButton = g.arrow;
    out.xyThumbTop = g.thumb_len ? g.thumb_pos : 0;
    out.xyThumbBottom = g.thumb_len ? g.thumb_pos + g.thumb_len : 0;
    bool invisible = (bar == SB_HORZ && !(w->style & WS_HSCROLL_)) || (bar == SB_VERT && !(w->style & WS_VSCROLL_));
    if (invisible) out.rgstate[0] |= 0x8000 /* STATE_SYSTEM_INVISIBLE */;
    if (!scrollable(s) || (s.flags & ESB_DISABLE_BOTH) == ESB_DISABLE_BOTH) out.rgstate[0] |= invisible ? 0x10000 /* STATE_SYSTEM_OFFSCREEN */ : 0x1 /* STATE_SYSTEM_UNAVAILABLE */;
    if (bar == SB_CTL && !w->enabled) out.rgstate[0] |= 0x1;
    bool tracked = tr.hwnd == h && tr.bar == bar && tr.pressed;
    if (tracked && tr.hit == HIT_TOP_ARROW) out.rgstate[1] |= 0x8 /* STATE_SYSTEM_PRESSED */;
    if (s.flags & ESB_DISABLE_LTUP) out.rgstate[1] |= 0x1;
    if (s.pos == s.min) out.rgstate[2] |= 0x8000;
    if (tracked && tr.hit == HIT_TOP_RECT) out.rgstate[2] |= 0x8;
    if (tracked && tr.hit == HIT_THUMB) out.rgstate[3] |= 0x8;
    if (s.pos >= max_pos(s)) out.rgstate[4] |= 0x8000;
    if (tracked && tr.hit == HIT_BOTTOM_RECT) out.rgstate[4] |= 0x8;
    if (tracked && tr.hit == HIT_BOTTOM_ARROW) out.rgstate[5] |= 0x8;
    if (s.flags & ESB_DISABLE_RTDN) out.rgstate[5] |= 0x1;
    if (!tt_poke_copy(o, &out, sizeof out)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

/* Host-thread (no TEB!) read-only query handler for cross-process GetScrollInfo / GetScrollBarInfo */
extern "C" bool tt_scrollbar_xquery(HWND h, uint32_t kind, uint32_t bar_or_obj, uint32_t fmask, void *out_buf, size_t *out_len, DWORD *err)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) { *err = ERROR_INVALID_WINDOW_HANDLE; return false; }
    if (kind == 1) {
        int bar = (int)bar_or_obj;
        if (bar < 0 || bar > 1 || (fmask & ~(SIF_ALL | SIF_DISABLENOSCROLL | SIF_RETURNPREV))) { *err = ERROR_INVALID_PARAMETER; return false; }
        sb_info now;
        int track_pos;
        {
            tt::ScopedRdLock l(sb_lock);
            sb_info *i = info_of(h, bar, false);
            if (!i) { *err = 1447 /* ERROR_NO_SCROLLBARS */; return false; }
            now = *i;
            track_pos = track.hwnd == h && track.bar == bar && track.hit == HIT_THUMB ? track.val : now.pos;
        }
        SCROLLINFO_ si = {};
        si.cbSize = sizeof si;
        si.fMask = fmask;
        si.nMin = now.min; si.nMax = now.max; si.nPage = now.page; si.nPos = now.pos; si.nTrackPos = track_pos;
        memcpy(out_buf, &si, sizeof si);
        *out_len = sizeof si;
        return true;
    }
    if (kind == 2) {
        LONG obj = (LONG)bar_or_obj;
        int bar = obj == (LONG)0xFFFFFFFB /* OBJID_VSCROLL */ ? SB_VERT : obj == (LONG)0xFFFFFFFA /* OBJID_HSCROLL */ ? SB_HORZ : obj == (LONG)0xFFFFFFFC /* OBJID_CLIENT */ ? SB_CTL : -1;
        if (bar < 0) { *err = ERROR_INVALID_PARAMETER; return false; }
        sb_info s;
        {
            tt::ScopedRdLock l(sb_lock);
            sb_info *pi = info_of(h, bar, false);
            if (bar == SB_CTL && !pi) { *err = ERROR_INVALID_PARAMETER; return false; }
            s = pi ? *pi : sb_info();
        }
        SCROLLBARINFO_ o = {};
        o.cbSize = sizeof o;
        RECT r = {};
        bool vert = (bar == SB_VERT);
        POINT org = { w->rect.left, w->rect.top };
        if (bar == SB_CTL) {
            r = { 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
            vert = (w->style & SBS_VERT) != 0;
            org = { w->rect.left + w->client.left, w->rect.top + w->client.top };
        } else {
            /* Compute directly from w->client (already inset for frame/menu/edge/bars) — never call tt_nc_layout/menu/GDI on host thread */
            int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
            if (bar == SB_VERT && (w->style & WS_VSCROLL_) && w->client.bottom > w->client.top) {
                if (w->exstyle & 0x4000 /* WS_EX_LEFTSCROLLBAR */) {
                    if (w->client.left >= 17) r = { w->client.left - 17, w->client.top, w->client.left, w->client.bottom };
                } else if (w->client.right + 17 <= ww) {
                    r = { w->client.right, w->client.top, w->client.right + 17, w->client.bottom };
                }
            } else if (bar == SB_HORZ && (w->style & WS_HSCROLL_) && w->client.right > w->client.left) {
                if (w->client.bottom + 17 <= hh) r = { w->client.left, w->client.bottom, w->client.right, w->client.bottom + 17 };
            }
        }
        geom g = {};
        g.r = r; g.vert = vert;
        g.len = vert ? r.bottom - r.top : r.right - r.left;
        g.arrow = g.len > 0 ? (g.len / 2 < 17 ? g.len / 2 : 17) : 0;
        int shaft = g.len - 2 * g.arrow;
        int64_t range = (int64_t)max_pos(s) - (int64_t)s.min;
        bool en = (bar != SB_CTL) || w->enabled;
        if (en && (s.flags & ESB_DISABLE_BOTH) != ESB_DISABLE_BOTH && range > 0 && shaft >= 8) {
            int64_t span = (int64_t)s.max - (int64_t)s.min + 1;
            int tl = s.page ? (int)muldiv64(shaft, (int64_t)s.page, span) : 17;
            if (tl < 8) tl = 8;
            if (tl <= shaft) {
                g.thumb_len = tl;
                g.thumb_pos = g.arrow + (int)muldiv64(shaft - tl, (int64_t)s.pos - (int64_t)s.min, range);
            }
        }
        o.rcScrollBar = { r.left + org.x, r.top + org.y, r.right + org.x, r.bottom + org.y };
        o.dxyLineButton = g.arrow;
        o.xyThumbTop = g.thumb_len ? g.thumb_pos : 0;
        o.xyThumbBottom = g.thumb_len ? g.thumb_pos + g.thumb_len : 0;
        bool invisible = (bar == SB_HORZ && !(w->style & WS_HSCROLL_)) || (bar == SB_VERT && !(w->style & WS_VSCROLL_));
        if (invisible) o.rgstate[0] |= 0x8000 /* STATE_SYSTEM_INVISIBLE */;
        if (!scrollable(s) || (s.flags & ESB_DISABLE_BOTH) == ESB_DISABLE_BOTH) o.rgstate[0] |= invisible ? 0x10000 /* STATE_SYSTEM_OFFSCREEN */ : 0x1 /* STATE_SYSTEM_UNAVAILABLE */;
        if (bar == SB_CTL && !w->enabled) o.rgstate[0] |= 0x1;
        if (s.flags & ESB_DISABLE_LTUP) o.rgstate[1] |= 0x1;
        if (s.pos == s.min) o.rgstate[2] |= 0x8000;
        if (s.pos >= max_pos(s)) o.rgstate[4] |= 0x8000;
        if (s.flags & ESB_DISABLE_RTDN) o.rgstate[5] |= 0x1;
        memcpy(out_buf, &o, sizeof o);
        *out_len = sizeof o;
        return true;
    }
    *err = ERROR_INVALID_PARAMETER;
    return false;
}

extern "C" LRESULT tt_scrollbar_xcall(HWND h, uint32_t op, uint32_t wp, uint32_t lp, uint64_t a0, uint64_t a1)
{
    if (op == 1) {
        SCROLLINFO_ si = {};
        si.cbSize = sizeof si;
        si.fMask = lp;
        si.nMin = (int)(int32_t)(uint32_t)a0;
        si.nMax = (int)(int32_t)(uint32_t)(a0 >> 32);
        si.nPage = (UINT)(uint32_t)a1;
        si.nPos = (int)(int32_t)(uint32_t)(a1 >> 32);
        return (LRESULT)tt_SetScrollInfo(h, (int)(int16_t)(wp & 0xFFFFu), &si, (wp & 0x10000u) ? TRUE : FALSE);
    }
    if (op == 2) return (LRESULT)tt_ShowScrollBar(h, (int)(int32_t)wp, lp ? TRUE : FALSE);
    if (op == 3) return (LRESULT)tt_EnableScrollBar(h, (UINT)wp, (UINT)lp);
    return 0;
}

extern "C" { int tt_scroll_window_update(HWND h, int dx, int dy, const RECT *moved, const RECT *clip, void *out_hrgn, RECT *out_rect, bool invalidate, bool erase); }
/* ScrollWindowEx: moves the pixels of the client area (or of `scroll`) by dx, dy inside `clip`;
 * what the move uncovers is the update region (returned, and invalidated with SW_INVALIDATE). */
static WINAPI int tt_ScrollWindowEx(HWND h, int dx, int dy, const RECT *scroll, const RECT *clip, HANDLE rgn, RECT *upd, UINT flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if ((scroll && !tt_mem_readable(scroll, sizeof(RECT))) || (clip && !tt_mem_readable(clip, sizeof(RECT))) ||
        (upd && !tt_mem_writable(upd, sizeof(RECT)))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    UI("user32", IntersectRect, BOOL (WINAPI *)(RECT *, const RECT *, const RECT *));
    UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
    UI("user32", GetWindow, HWND (WINAPI *)(HWND, UINT));
    UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    RECT cr; client_rect(h, &cr);
    RECT src = scroll ? *scroll : cr, cl = cr;
    if (clip) IntersectRect_(&cl, &cr, clip);
    RECT moved = src; IntersectRect_(&moved, &src, &cl);
    RECT dst = { moved.left + dx, moved.top + dy, moved.right + dx, moved.bottom + dy };
    IntersectRect_(&dst, &dst, &cl);
    bool visible = IsWindowVisible_(h) != FALSE;
    if (visible && !rect_empty(dst)) {   /* pixels move inside the window surface */
        window_dc d(h, false);
        if (d.dc) gdi(d.dc).blit(dst.left, dst.top, dst.right - dst.left, dst.bottom - dst.top, d.dc, dst.left - dx, dst.top - dy);
    }
    if (flags & 0x1 /* SW_SCROLLCHILDREN */) {
        tt::BoxVec<HWND> children;
        if (children.v) {
            for (HWND c = GetWindow_(h, 5 /* GW_CHILD */); c; c = GetWindow_(c, 2 /* GW_HWNDNEXT */)) {
                if (!tt::try_vec_grow(*children.v, children.v->size() + 1)) break;
                children.v->push_back(c);
            }
            for (HWND c : *children.v) {
                tt_window *cw = tt_window_get(c);
                if (!cw || cw->destroyed) continue;
                RECT x;
                RECT cr = tt_rect_load(&cw->rect);
                if (scroll && !IntersectRect_(&x, &cr, &src)) continue;
                cr.left += dx; cr.right += dx;
                cr.top += dy; cr.bottom += dy;
                tt_rect_store(&cw->rect, cr);
                if (!scroll) {
                    RECT cc = tt_rect_load(&cw->client);
                    LPARAM mv = (LPARAM)(((uint32_t)(uint16_t)(cr.top + cc.top) << 16) |
                                         (uint32_t)(uint16_t)(cr.left + cc.left));
                    SendMessageW_(c, 0x0003 /* WM_MOVE */, 0, mv);
                }
            }
        }
        if (!tt_window_get(h)) return 0;
    }
    if (!visible) {
        if (rgn) {
            UI("gdi32", SetRectRgn, BOOL (WINAPI *)(HANDLE, int, int, int, int));
            SetRectRgn_(rgn, 0, 0, 0, 0);
        }
        if (upd) *upd = {};
        return 1 /* NULLREGION */;
    }
    if ((w->style & 0x02000000u /* WS_CLIPCHILDREN */) && !(flags & 0x1 /* SW_SCROLLCHILDREN */)) {
        std::vector<RECT> kids;
        for (HWND c = GetWindow_(h, 5 /* GW_CHILD */); c; c = GetWindow_(c, 2 /* GW_HWNDNEXT */)) {
            tt_window *cw = tt_window_get(c);
            if (cw && !cw->destroyed && (cw->style & 0x10000000u /* WS_VISIBLE */) && tt::try_vec_grow(kids, kids.size() + 1))
                kids.push_back(tt_rect_load(&cw->rect));
        }
        if (!kids.empty()) {
            UI("gdi32", CreateRectRgn, HANDLE (WINAPI *)(int, int, int, int));
            UI("gdi32", CombineRgn, int (WINAPI *)(HANDLE, HANDLE, HANDLE, int));
            UI("gdi32", OffsetRgn, int (WINAPI *)(HANDLE, int, int));
            UI("gdi32", GetRgnBox, int (WINAPI *)(HANDLE, RECT *));
            UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
            UI("user32", GetUpdateRgn, int (WINAPI *)(HWND, HANDLE, BOOL));
            UI("user32", RedrawWindow, BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT));
            bool inv = (flags & (0x2 /* SW_INVALIDATE */ | 0x4 /* SW_ERASE */)) != 0;
            bool erase = (flags & 0x4 /* SW_ERASE */) != 0;
            HANDLE vis = CreateRectRgn_(cl.left, cl.top, cl.right, cl.bottom);
            for (const RECT &kr : kids) {
                HANDLE crgn = CreateRectRgn_(kr.left, kr.top, kr.right, kr.bottom);
                CombineRgn_(vis, vis, crgn, 4 /* RGN_DIFF */);
                DeleteObject_(crgn);
            }
            kids.clear();
            kids.shrink_to_fit();
            HANDLE src_r = CreateRectRgn_(moved.left, moved.top, moved.right, moved.bottom);
            HANDLE all = CreateRectRgn_(0, 0, 0, 0);
            CombineRgn_(all, src_r, vis, 1 /* RGN_AND */);
            HANDLE dst_valid = CreateRectRgn_(0, 0, 0, 0);
            CombineRgn_(dst_valid, all, nullptr, 5 /* RGN_COPY */);
            OffsetRgn_(dst_valid, dx, dy);
            CombineRgn_(dst_valid, dst_valid, vis, 1 /* RGN_AND */);
            HANDLE dst_area = CreateRectRgn_(0, 0, 0, 0);
            CombineRgn_(dst_area, src_r, nullptr, 5 /* RGN_COPY */);
            OffsetRgn_(dst_area, dx, dy);
            CombineRgn_(dst_area, dst_area, vis, 1 /* RGN_AND */);
            HANDLE res = CreateRectRgn_(0, 0, 0, 0);
            CombineRgn_(res, all, dst_area, 2 /* RGN_OR */);
            int type = CombineRgn_(res, res, dst_valid, 4 /* RGN_DIFF */);
            if (inv && GetUpdateRgn_) {
                HANDLE cur_upd = CreateRectRgn_(0, 0, 0, 0);
                if (GetUpdateRgn_(h, cur_upd, FALSE) > 1) {
                    HANDLE shifted = CreateRectRgn_(0, 0, 0, 0), kept = CreateRectRgn_(0, 0, 0, 0);
                    CombineRgn_(shifted, cur_upd, all, 1 /* RGN_AND */);
                    OffsetRgn_(shifted, dx, dy);
                    CombineRgn_(shifted, shifted, vis, 1 /* RGN_AND */);
                    CombineRgn_(kept, cur_upd, vis, 1 /* RGN_AND */);
                    CombineRgn_(res, res, shifted, 2 /* RGN_OR */);
                    type = CombineRgn_(res, res, kept, 2 /* RGN_OR */);
                    DeleteObject_(shifted); DeleteObject_(kept);
                }
                DeleteObject_(cur_upd);
            }
            if (inv && type > 1 && RedrawWindow_)
                RedrawWindow_(h, nullptr, res, 0x0001u /* RDW_INVALIDATE */ | (erase ? 0x0004u /* RDW_ERASE */ : 0u));
            if (rgn) CombineRgn_(rgn, res, nullptr, 5 /* RGN_COPY */);
            if (upd) {
                if (type > 1) GetRgnBox_(res, upd); else *upd = {};
            }
            DeleteObject_(vis); DeleteObject_(src_r); DeleteObject_(all);
            DeleteObject_(dst_valid); DeleteObject_(dst_area); DeleteObject_(res);
            return type > 0 ? type : 1;
        }
    }
    return tt_scroll_window_update(h, dx, dy, &moved, &cl, rgn, upd,
                                   (flags & (0x2 /* SW_INVALIDATE */ | 0x4 /* SW_ERASE */)) != 0,
                                   (flags & 0x4 /* SW_ERASE */) != 0);
}
/* ScrollDC: the same on a device context, in its (MM_TEXT) coordinates; without a scroll rectangle
 * the DC's clip box is scrolled */
static WINAPI BOOL tt_ScrollDC(HDC dc, int dx, int dy, const RECT *scroll, const RECT *clip, HANDLE rgn, RECT *upd)
{
    UI("gdi32", GetClipBox, int (WINAPI *)(HDC, RECT *));
    UI("gdi32", LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
    UI("gdi32", SaveDC, int (WINAPI *)(HDC));
    UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
    UI("gdi32", GetMapMode, int (WINAPI *)(HDC));
    UI("gdi32", GetViewportOrgEx, BOOL (WINAPI *)(HDC, POINT *));
    UI("gdi32", GetWindowOrgEx, BOOL (WINAPI *)(HDC, POINT *));
    UI("gdi32", GetWorldTransform, BOOL (WINAPI *)(HDC, void *));
    UI("gdi32", SetGraphicsMode, int (WINAPI *)(HDC, int));
    UI("gdi32", ModifyWorldTransform, BOOL (WINAPI *)(HDC, const void *, DWORD));
    UI("gdi32", SetMapMode, int (WINAPI *)(HDC, int));
    UI("gdi32", SetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UI("gdi32", SetWindowOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UI("gdi32", GetLayout, DWORD (WINAPI *)(HDC));
    UI("gdi32", SetLayout, DWORD (WINAPI *)(HDC, DWORD));
    UI("gdi32", CreateRectRgn, HANDLE (WINAPI *)(int, int, int, int));
    UI("gdi32", CombineRgn, int (WINAPI *)(HANDLE, HANDLE, HANDLE, int));
    UI("gdi32", OffsetRgn, int (WINAPI *)(HANDLE, int, int));
    UI("gdi32", GetRandomRgn, int (WINAPI *)(HDC, HANDLE, int));
    UI("gdi32", GetDCOrgEx, BOOL (WINAPI *)(HDC, POINT *));
    UI("gdi32", GetRgnBox, int (WINAPI *)(HANDLE, RECT *));
    UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    UI("user32", IntersectRect, BOOL (WINAPI *)(RECT *, const RECT *, const RECT *));
    UI("user32", WindowFromDC, HWND (WINAPI *)(HDC));
    UI("user32", GetAncestor, HWND (WINAPI *)(HWND, UINT));
    if ((scroll && !tt_mem_readable(scroll, sizeof(RECT))) || (clip && !tt_mem_readable(clip, sizeof(RECT))) ||
        (upd && !tt_mem_writable(upd, sizeof(RECT)))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    RECT box;
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    UI("gdi32", GetObjectType, DWORD (WINAPI *)(HANDLE));
    if (rgn && GetObjectType_(rgn) != 8 /* OBJ_REGION */) return FALSE;   /* a bad or deleted region: nothing moves (Win11) */
    if (GetClipBox_(dc, &box) == 0 /* ERROR */) return FALSE;
    const bool rtl = GetLayout_ && (GetLayout_(dc) & 1u /* LAYOUT_RTL */);
    auto to_dev = [&](RECT r) {
        if (LPtoDP_) LPtoDP_(dc, (POINT *)&r, 2);
        if (rtl) { r.left++; r.right++; }
        if (r.left > r.right) std::swap(r.left, r.right);
        if (r.top > r.bottom) std::swap(r.top, r.bottom);
        return r;
    };
    int ddx = dx, ddy = dy;
    if (LPtoDP_) {
        POINT dpt[2] = { { 0, 0 }, { dx, dy } };
        LPtoDP_(dc, dpt, 2);
        ddx = dpt[1].x - dpt[0].x;
        ddy = dpt[1].y - dpt[0].y;
    }
    bool identity = !rtl && (!GetMapMode_ || GetMapMode_(dc) == 1 /* MM_TEXT */);
    if (identity) {
        POINT vo = {}, wo = {};
        struct { float m11, m12, m21, m22, dx, dy; } xf = { 1, 0, 0, 1, 0, 0 };
        if ((GetViewportOrgEx_ && GetViewportOrgEx_(dc, &vo) && (vo.x || vo.y)) ||
            (GetWindowOrgEx_ && GetWindowOrgEx_(dc, &wo) && (wo.x || wo.y)) ||
            (GetWorldTransform_ && GetWorldTransform_(dc, &xf) &&
             (xf.m11 != 1.0f || xf.m12 != 0.0f || xf.m21 != 0.0f || xf.m22 != 1.0f || xf.dx != 0.0f || xf.dy != 0.0f)))
            identity = false;
    }
    RECT dbox = to_dev(box);
    RECT src = scroll ? to_dev(*scroll) : dbox;
    RECT cl = clip ? to_dev(*clip) : src;
    RECT moved; if (!IntersectRect_(&moved, &src, &cl)) moved = {};
    RECT dst = { moved.left + ddx, moved.top + ddy, moved.right + ddx, moved.bottom + ddy };
    if (!IntersectRect_(&dst, &dst, &cl)) dst = {};
    if (!rect_empty(dst)) {
        if (identity) {
            gdi(dc).blit(dst.left, dst.top, dst.right - dst.left, dst.bottom - dst.top, dc, dst.left - ddx, dst.top - ddy);
        } else {
            int saved = SaveDC_ ? SaveDC_(dc) : 0;
            if (saved) {
                if (rtl && SetLayout_) SetLayout_(dc, 0);
                if (SetGraphicsMode_) SetGraphicsMode_(dc, 2 /* GM_ADVANCED */);
                if (ModifyWorldTransform_) ModifyWorldTransform_(dc, nullptr, 1 /* MWT_IDENTITY */);
                if (SetMapMode_) SetMapMode_(dc, 1 /* MM_TEXT */);
                if (SetViewportOrgEx_) SetViewportOrgEx_(dc, 0, 0, nullptr);
                if (SetWindowOrgEx_) SetWindowOrgEx_(dc, 0, 0, nullptr);
            }
            gdi(dc).blit(dst.left, dst.top, dst.right - dst.left, dst.bottom - dst.top, dc, dst.left - ddx, dst.top - ddy);
            if (saved && RestoreDC_) RestoreDC_(dc, saved);
        }
    }
    HANDLE vis = CreateRectRgn_(cl.left, cl.top, cl.right, cl.bottom);
    HANDLE tmp = CreateRectRgn_(0, 0, 0, 0);
    HWND hw = WindowFromDC_ ? WindowFromDC_(dc) : nullptr;
    POINT org = {};
    RECT sr = {};
    tt_window *top_w = nullptr;
    if (hw) {
        if (GetDCOrgEx_) GetDCOrgEx_(dc, &org);
        HWND top = GetAncestor_ ? GetAncestor_(hw, 2 /* GA_ROOT */) : hw;
        top_w = tt_window_get(top ? top : hw);
        if (top_w) tt_window_surface_rect(top_w, &sr);
    }
    if (GetRandomRgn_ && GetRandomRgn_(dc, tmp, 4 /* SYSRGN */) == 1) {
        if (top_w) OffsetRgn_(tmp, -(sr.left + org.x), -(sr.top + org.y));
        CombineRgn_(vis, vis, tmp, 1 /* RGN_AND */);
    }
    if (hw && top_w) {
        if (tt_window *w = tt_window_get(hw); w && !w->destroyed && w->cls && (w->cls->style & 0x80u /* CS_PARENTDC */)) {
            LONG cx = 0, cy = 0;
            tt_window_client_origin(w, &cx, &cy);
            if (sr.left + org.x == cx && sr.top + org.y == cy) {
                UI("user32", GetWindow, HWND (WINAPI *)(HWND, UINT));
                if (w->parent && (w->style & 0x04000000u /* WS_CLIPSIBLINGS */) && GetWindow_) {
                    LONG ox = w->rect.left + w->client.left, oy = w->rect.top + w->client.top;
                    for (HWND s = GetWindow_(w->parent, 5 /* GW_CHILD */); s && s != hw; s = GetWindow_(s, 2 /* GW_HWNDNEXT */)) {
                        tt_window *sw = tt_window_get(s);
                        if (!sw || sw->destroyed || !(sw->style & 0x10000000u /* WS_VISIBLE */)) continue;
                        HANDLE srgn = CreateRectRgn_(sw->rect.left - ox, sw->rect.top - oy, sw->rect.right - ox, sw->rect.bottom - oy);
                        CombineRgn_(vis, vis, srgn, 4 /* RGN_DIFF */);
                        DeleteObject_(srgn);
                    }
                }
                if ((w->style & 0x02000000u /* WS_CLIPCHILDREN */) && GetWindow_) {
                    for (HWND c = GetWindow_(hw, 5 /* GW_CHILD */); c; c = GetWindow_(c, 2 /* GW_HWNDNEXT */)) {
                        tt_window *cw = tt_window_get(c);
                        if (!cw || cw->destroyed || !(cw->style & 0x10000000u /* WS_VISIBLE */)) continue;
                        HANDLE crgn = CreateRectRgn_(cw->rect.left, cw->rect.top, cw->rect.right, cw->rect.bottom);
                        CombineRgn_(vis, vis, crgn, 4 /* RGN_DIFF */);
                        DeleteObject_(crgn);
                    }
                }
            }
        }
    }
    if (GetRandomRgn_ && GetRandomRgn_(dc, tmp, 3 /* APIRGN */) == 1)
        CombineRgn_(vis, vis, tmp, 1 /* RGN_AND */);
    HANDLE src_r = CreateRectRgn_(moved.left, moved.top, moved.right, moved.bottom);
    HANDLE all = CreateRectRgn_(0, 0, 0, 0);
    CombineRgn_(all, src_r, vis, 1 /* RGN_AND */);
    HANDLE got = CreateRectRgn_(0, 0, 0, 0);
    CombineRgn_(got, all, nullptr, 5 /* RGN_COPY */);
    OffsetRgn_(got, ddx, ddy);
    CombineRgn_(got, got, vis, 1 /* RGN_AND */);
    HANDLE dst_area = CreateRectRgn_(0, 0, 0, 0);
    CombineRgn_(dst_area, src_r, nullptr, 5 /* RGN_COPY */);
    OffsetRgn_(dst_area, ddx, ddy);
    CombineRgn_(dst_area, dst_area, vis, 1 /* RGN_AND */);
    CombineRgn_(all, all, dst_area, 2 /* RGN_OR */);
    CombineRgn_(all, all, got, 4 /* RGN_DIFF */);
    if (rgn) CombineRgn_(rgn, all, nullptr, 5 /* RGN_COPY */);
    if (upd) GetRgnBox_(all, upd);
    DeleteObject_(vis); DeleteObject_(tmp); DeleteObject_(src_r);
    DeleteObject_(all); DeleteObject_(got); DeleteObject_(dst_area);
    return TRUE;
}
static WINAPI BOOL tt_ScrollWindow(HWND h, int dx, int dy, const RECT *r, const RECT *clip)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    RECT rb, cb;
    const RECT *rp = r, *cp = clip;
    if (w->cls && (w->cls->style & (0x20u /* CS_OWNDC */ | 0x40u /* CS_CLASSDC */))) {
        UI("user32", GetDC, HDC (WINAPI *)(HWND));
        UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
        UI("gdi32", LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
        if (HDC dc = GetDC_ ? GetDC_(h) : nullptr) {
            if (LPtoDP_) {
                POINT pts[2] = { { 0, 0 }, { dx, dy } };
                LPtoDP_(dc, pts, 2);
                dx = pts[1].x - pts[0].x; dy = pts[1].y - pts[0].y;
                if (r && tt_mem_readable(r, sizeof *r)) {
                    rb = *r; LPtoDP_(dc, (POINT *)&rb, 2);
                    if (rb.left > rb.right) std::swap(rb.left, rb.right);
                    if (rb.top > rb.bottom) std::swap(rb.top, rb.bottom);
                    rp = &rb;
                }
                if (clip && tt_mem_readable(clip, sizeof *clip)) {
                    cb = *clip; LPtoDP_(dc, (POINT *)&cb, 2);
                    if (cb.left > cb.right) std::swap(cb.left, cb.right);
                    if (cb.top > cb.bottom) std::swap(cb.top, cb.bottom);
                    cp = &cb;
                }
            }
            if (ReleaseDC_) ReleaseDC_(h, dc);
        }
    }
    return tt_ScrollWindowEx(h, dx, dy, rp, cp, nullptr, nullptr, 0x2 | 0x4 | (r ? 0 : 0x1)) != 0;
}

/* ------------------------------------------------------------------ SCROLLBAR control */

static LRESULT WINAPI scrollbar_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE: insufficient cbWndExtra aborts creation (Win11 26100, user32:scroll 780/792) */
        tt_window *win = tt_window_get(h);
        if (!win || win->wnd_extra < (int)sizeof(void *)) return FALSE;
        if (!comctl_v6_active()) tt_set_real_class(h, "ScrollBar");
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        {
            tt::ScopedWrLock l(sb_lock);
            auto it = sb_map.find(h);
            if (it == sb_map.end() && !sb_map_probe_insert(sb_map)) return FALSE;
            sb_win &w = it != sb_map.end() ? it->second : sb_map[h];
            w = sb_win(); w.ctl = true; w.bar[SB_CTL].max = 0;
            if (has_cs && (cs.style & 0x08000000 /* WS_DISABLED */)) w.bar[SB_CTL].flags = ESB_DISABLE_BOTH;
            sb_bloom_add_locked(h);
        }
        return TRUE;
    }
    case 0x031A: { /* WM_THEMECHANGED */
        UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
        if (InvalidateRect_) InvalidateRect_(h, nullptr, TRUE);
        return 0;
    }
    case 0x0001: {   /* WM_CREATE: aligned bars take the standard thickness; also tag real class for subclasses skipping WM_NCCREATE (user32:class:2693) */
        if (!comctl_v6_active()) tt_set_real_class(h, "ScrollBar");
        CREATESTRUCTW_ cs = {};
        if (!read_createstruct(lp, &cs)) return 0;
        UI("user32", MoveWindow, BOOL (WINAPI *)(HWND, int, int, int, int, BOOL));
        int cx = metric(2 /* SM_CXVSCROLL */) + 1, cy = metric(3 /* SM_CYHSCROLL */) + 1;
        LONG st = cs.style;
        if (st & (SBS_SIZEBOX | SBS_SIZEGRIP)) {
            if (st & SBS_TOPALIGN) MoveWindow_(h, cs.x, cs.y, cx, cy, FALSE);
            else if (st & SBS_BOTTOMALIGN) MoveWindow_(h, cs.x + cs.cx - cx, cs.y + cs.cy - cy, cx, cy, FALSE);
        } else if (st & SBS_VERT) {
            if (st & SBS_TOPALIGN) MoveWindow_(h, cs.x, cs.y, cx, cs.cy, FALSE);
            else if (st & SBS_BOTTOMALIGN) MoveWindow_(h, cs.x + cs.cx - cx, cs.y, cx, cs.cy, FALSE);
        } else {
            if (st & SBS_TOPALIGN) MoveWindow_(h, cs.x, cs.y, cs.cx, cy, FALSE);
            else if (st & SBS_BOTTOMALIGN) MoveWindow_(h, cs.x, cs.y + cs.cy - cy, cs.cx, cy, FALSE);
        }
        return 0;
    }
    case 0x0082: tt_scroll_forget(h); return defproc(h, m, wp, lp);   /* WM_NCDESTROY */
    case 0x000F: {   /* WM_PAINT */
        if (wp) { draw(h, (HDC)wp, SB_CTL); return 0; }
        painter p(h);
        if (p.dc) {
            tt::UnwindUndo p_undo(p.dc, sb_end_paint_unwind);
            draw(h, p.dc, SB_CTL);
        }
        return 0;
    }
    case 0x0014: return 1;   /* WM_ERASEBKGND: the paint covers everything */
    case 0x0087: return 0x1; /* WM_GETDLGCODE: DLGC_WANTARROWS */
    case 0x000A: {           /* WM_ENABLE */
        { tt::ScopedWrLock l(sb_lock); if (sb_info *s = info_of(h, SB_CTL, false)) s->flags = wp ? 0 : ESB_DISABLE_BOTH; }
        redraw(h, SB_CTL);
        return 0;
    }
    case 0x0201: case 0x0203: {   /* WM_LBUTTONDOWN, WM_LBUTTONDBLCLK */
        if (style_of(h) & SBS_SIZEGRIP) { if (HWND p = parent_of(h)) send(p, 0x0112 /* WM_SYSCOMMAND */, 0xF000 + 8 /* SC_SIZE + WMSZ_BOTTOMRIGHT */, lp); return 0; }
        if (style_of(h) & 0x10000 /* WS_TABSTOP */) set_focus(h);
        track_bar(h, SB_CTL, { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) });
        return 0;
    }
    case 0x0100: {   /* WM_KEYDOWN */
        int code;
        switch (wp) {
        case 0x21: code = SB_PAGEUP; break;      /* VK_PRIOR */
        case 0x22: code = SB_PAGEDOWN; break;    /* VK_NEXT */
        case 0x24: code = SB_TOP; break;         /* VK_HOME */
        case 0x23: code = SB_BOTTOM; break;      /* VK_END */
        case 0x25: case 0x26: code = SB_LINEUP; break;    /* VK_LEFT, VK_UP */
        case 0x27: case 0x28: code = SB_LINEDOWN; break;  /* VK_RIGHT, VK_DOWN */
        default: return 0;
        }
        scroll_msg(h, SB_CTL, code, 0);
        scroll_msg(h, SB_CTL, SB_ENDSCROLL, 0);
        return 0;
    }
    case 0x00E0: {   /* SBM_SETPOS (wp pos, lp redraw) */
        SCROLLINFO_ si = { sizeof si, SIF_POS | SIF_RETURNPREV, 0, 0, 0, (int)wp, 0 };
        return set_info(h, SB_CTL, &si, (BOOL)lp);
    }
    case 0x00E1: return get_pos(h, SB_CTL);                    /* SBM_GETPOS */
    case 0x00E2: case 0x00E6: {                                         /* SBM_SETRANGE, SBM_SETRANGEREDRAW */
        int old = get_pos(h, SB_CTL);
        SCROLLINFO_ si = { sizeof si, SIF_RANGE, (int)wp, (int)lp, 0, 0, 0 };
        set_info(h, SB_CTL, &si, m == 0x00E6);
        int now = get_pos(h, SB_CTL);
        return old != now ? old : 0;
    }
    case 0x00E3: return get_range(h, SB_CTL, (int *)wp, (int *)lp);   /* SBM_GETRANGE */
    case 0x00E4: return enable_bar(h, SB_CTL, (UINT)wp);                      /* SBM_ENABLE_ARROWS */
    case 0x00E9: return set_info(h, SB_CTL, (SCROLLINFO_ *)lp, (BOOL)wp);     /* SBM_SETSCROLLINFO */
    case 0x00EA: return get_info(h, SB_CTL, (SCROLLINFO_ *)lp);       /* SBM_GETSCROLLINFO */
    case 0x00EB: return tt_GetScrollBarInfo(h, (LONG)0xFFFFFFFC, (SCROLLBARINFO_ *)lp);   /* SBM_GETSCROLLBARINFO */
    }
    return defproc(h, m, wp, lp);
}
/* what a program reads as these classes' procedure: thunks in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_scrollbar, (void *)scrollbar_proc)
WNDPROC tt_scrollbar_class_proc(const WCHAR *name, int *wnd_extra, UINT *style)
{
    static const char n[] = "scrollbar";
    size_t i = 0;
    for (; n[i] && name[i]; i++) if ((name[i] | 0x20) != n[i]) return nullptr;
    if (n[i] || name[i]) return nullptr;
    *wnd_extra = (int)sizeof(void *);
    *style = 0x8 /* CS_DBLCLKS */ | 0x1 | 0x2 /* CS_VREDRAW | CS_HREDRAW */ | 0x80 /* CS_PARENTDC */;
    return (WNDPROC)scrollbar_proc;
}

/* comctl32 flat scroll bars: per-HWND property storage over the standard scroll bar state */
static WINAPI BOOL tt_InitializeFlatSB(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    DWORD st = w->style;
    if (sb_bloom_may_match(__atomic_load_n(&flat_bloom, __ATOMIC_ACQUIRE), h)) {
        tt::ScopedRdLock l(sb_lock);
        if (flat_map.find(h) != flat_map.end()) return TRUE;
    }
    flat_sb f;
    f.cyvscroll = metric(20 /* SM_CYVSCROLL */);
    f.cxhscroll = metric(21 /* SM_CXHSCROLL */);
    f.cyhscroll = metric(3 /* SM_CYHSCROLL */);
    f.cxvscroll = metric(2 /* SM_CXVSCROLL */);
    f.cxhthumb = metric(10 /* SM_CXHTHUMB */);
    f.cyvthumb = metric(9 /* SM_CYVTHUMB */);
    f.vbkgcolor = f.hbkgcolor = (int)syscolor(0 /* COLOR_SCROLLBAR */);
    f.vstyle = f.hstyle = 0;   /* FSB_REGULAR_MODE */
    f.winstyle = (int)(st & (WS_HSCROLL_ | WS_VSCROLL_));
    f.palette = 0;
    tt::ScopedWrLock l(sb_lock);
    tt_window *tw = tt_window_get(h);
    if (!tw || __atomic_load_n(&tw->destroyed, __ATOMIC_ACQUIRE)) return FALSE;
    if (flat_map.find(h) != flat_map.end()) return TRUE;
    if (!sb_map_probe_insert(flat_map)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    auto [it, inserted] = flat_map.emplace(h, f);
    (void)inserted;
    flat_bloom_add_locked(h);
    /* Dekker pair with user32_window.cpp w->destroyed SEQ_CST exchange */
    if (__atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
        flat_map.erase(it);
        flat_bloom_sync_locked();
        return FALSE;
    }
    return TRUE;
}
static WINAPI LONG tt_UninitializeFlatSB(HWND h)
{
    if (!tt_window_get(h)) return (LONG)0x80004005;   /* E_FAIL */
    tt::ScopedWrLock l(sb_lock);
    if (track.hwnd == h) return (LONG)0x80004005;     /* E_FAIL: bar currently in use */
    auto it = flat_map.find(h);
    if (it == flat_map.end()) return 1;               /* S_FALSE: InitializeFlatSB not called */
    flat_map.erase(it);
    flat_bloom_sync_locked();
    return 0;                                         /* S_OK */
}
static WINAPI int tt_FlatSB_SetScrollInfo(HWND h, int bar, const SCROLLINFO_ *si, BOOL r)
{
    if (!tt_window_get(h) || !si) return 0;
    return tt_SetScrollInfo(h, bar, si, r);
}
static WINAPI BOOL tt_FlatSB_GetScrollInfo(HWND h, int bar, SCROLLINFO_ *si)
{
    if (!tt_window_get(h) || !si) return FALSE;
    return tt_GetScrollInfo(h, bar, si);
}
static WINAPI int tt_FlatSB_SetScrollPos(HWND h, int bar, int pos, BOOL r) { return tt_SetScrollPos(h, bar, pos, r); }
static WINAPI int tt_FlatSB_GetScrollPos(HWND h, int bar) { return tt_GetScrollPos(h, bar); }
static WINAPI int tt_FlatSB_SetScrollRange(HWND h, int bar, int lo, int hi, BOOL r) { return tt_SetScrollRange(h, bar, lo, hi, r); }
static WINAPI BOOL tt_FlatSB_GetScrollRange(HWND h, int bar, int *lo, int *hi)
{
    if (!lo || !hi) return FALSE;
    return tt_GetScrollRange(h, bar, lo, hi);
}
static WINAPI BOOL tt_FlatSB_ShowScrollBar(HWND h, int bar, BOOL s) { return tt_ShowScrollBar(h, bar, s); }
static WINAPI BOOL tt_FlatSB_EnableScrollBar(HWND h, int bar, UINT a) { return tt_EnableScrollBar(h, (UINT)bar, a); }
static WINAPI BOOL tt_FlatSB_SetScrollProp(HWND h, UINT p, INT_PTR v, BOOL r)
{
    if (!tt_window_get(h) || !p || (p & ~WSB_PROP_MASK)) return FALSE;
    int def_cyv = 0, def_cxh = 0, def_cyh = 0, def_cxv = 0, def_cxht = 0, def_cyvt = 0;
    if (v < 0) {
        if (p & WSB_PROP_CYVSCROLL) def_cyv = metric(20);
        if (p & WSB_PROP_CXHSCROLL) def_cxh = metric(21);
        if (p & WSB_PROP_CYHSCROLL) def_cyh = metric(3);
        if (p & WSB_PROP_CXVSCROLL) def_cxv = metric(2);
        if (p & WSB_PROP_CXHTHUMB)  def_cxht = metric(10);
        if (p & WSB_PROP_CYVTHUMB)  def_cyvt = metric(9);
    }
    {
        tt::ScopedWrLock l(sb_lock);
        auto it = flat_map.find(h);
        if (it == flat_map.end()) return FALSE;
        flat_sb &f = it->second;
        if (p & WSB_PROP_CYVSCROLL) f.cyvscroll = v < 0 ? def_cyv : (int)v;
        if (p & WSB_PROP_CXHSCROLL) f.cxhscroll = v < 0 ? def_cxh : (int)v;
        if (p & WSB_PROP_CYHSCROLL) f.cyhscroll = v < 0 ? def_cyh : (int)v;
        if (p & WSB_PROP_CXVSCROLL) f.cxvscroll = v < 0 ? def_cxv : (int)v;
        if (p & WSB_PROP_CXHTHUMB)  f.cxhthumb  = v < 0 ? def_cxht : (int)v;
        if (p & WSB_PROP_CYVTHUMB)  f.cyvthumb  = v < 0 ? def_cyvt : (int)v;
        if (p & WSB_PROP_VBKGCOLOR) f.vbkgcolor = (int)v;
        if (p & WSB_PROP_HBKGCOLOR) f.hbkgcolor = (int)v;
        if (p & WSB_PROP_VSTYLE)    f.vstyle    = (int)v;
        if (p & WSB_PROP_HSTYLE)    f.hstyle    = (int)v;
        if (p & WSB_PROP_WINSTYLE)  f.winstyle  = (int)(v & (WS_HSCROLL_ | WS_VSCROLL_));
        if (p & WSB_PROP_PALETTE)   f.palette   = v;
    }
    if (r) { redraw(h, SB_HORZ); redraw(h, SB_VERT); }
    return TRUE;
}
static WINAPI BOOL tt_FlatSB_GetScrollPropPtr(HWND h, UINT p, INT_PTR *v)
{
    if (!v || !tt_window_get(h)) return FALSE;
    if (!sb_bloom_may_match(__atomic_load_n(&flat_bloom, __ATOMIC_ACQUIRE), h)) return FALSE;
    flat_sb f;
    {
        tt::ScopedRdLock l(sb_lock);
        auto it = flat_map.find(h);
        if (it == flat_map.end()) return FALSE;
        f = it->second;
    }
    INT_PTR val = 0;
    switch (p) {
    case WSB_PROP_CYVSCROLL: val = (INT_PTR)f.cyvscroll; break;
    case WSB_PROP_CXHSCROLL: val = (INT_PTR)f.cxhscroll; break;
    case WSB_PROP_CYHSCROLL: val = (INT_PTR)f.cyhscroll; break;
    case WSB_PROP_CXVSCROLL: val = (INT_PTR)f.cxvscroll; break;
    case WSB_PROP_CXHTHUMB:  val = (INT_PTR)f.cxhthumb;  break;
    case WSB_PROP_CYVTHUMB:  val = (INT_PTR)f.cyvthumb;  break;
    case WSB_PROP_VBKGCOLOR: val = (INT_PTR)f.vbkgcolor; break;
    case WSB_PROP_HBKGCOLOR: val = (INT_PTR)f.hbkgcolor; break;
    case WSB_PROP_VSTYLE:    val = (INT_PTR)f.vstyle;    break;
    case WSB_PROP_HSTYLE:    val = (INT_PTR)f.hstyle;    break;
    case WSB_PROP_WINSTYLE:  val = (INT_PTR)f.winstyle;  break;
    case WSB_PROP_PALETTE:   val = (INT_PTR)f.palette;   break;
    default: return FALSE;
    }
    return tt_poke(v, val) ? TRUE : FALSE;
}
static WINAPI BOOL tt_FlatSB_GetScrollProp(HWND h, UINT p, int *v)
{
    if (!v) return FALSE;
    INT_PTR val = 0;
    if (!tt_FlatSB_GetScrollPropPtr(h, p, &val)) return FALSE;
    return tt_poke(v, (int)val) ? TRUE : FALSE;
}

TT_EXPORTS("user32", scrollbar,
    TT_X(SetScrollInfo), TT_X(GetScrollInfo), TT_X(SetScrollPos), TT_X(GetScrollPos), TT_X(SetScrollRange), TT_X(GetScrollRange),
    TT_X(ShowScrollBar), TT_X(EnableScrollBar), TT_X(GetScrollBarInfo), TT_X(ScrollWindow), TT_X(ScrollWindowEx), TT_X(ScrollDC))
TT_EXPORTS("comctl32", flatsb,
    TT_X(InitializeFlatSB), TT_X(UninitializeFlatSB), TT_X(FlatSB_SetScrollInfo), TT_X(FlatSB_GetScrollInfo), TT_X(FlatSB_SetScrollPos),
    TT_X(FlatSB_GetScrollPos), TT_X(FlatSB_SetScrollRange), TT_X(FlatSB_GetScrollRange), TT_X(FlatSB_ShowScrollBar),
    TT_X(FlatSB_EnableScrollBar), TT_X(FlatSB_SetScrollProp), TT_X(FlatSB_GetScrollProp), TT_X(FlatSB_GetScrollPropPtr))
