/*
 * comctl32: the trackbar (msctls_trackbar32), classic look.
 *
 *  - Range (TBM_SETRANGE 16-bit signed, TBM_SETRANGEMIN/MAX 32-bit), position (clamped), line and
 *    page sizes (the default page is a fifth of the range), tics (TBS_AUTOTICKS with
 *    TBM_SETTICFREQ, TBM_SETTIC, TBM_GETTIC/TBM_GETTICPOS/TBM_GETNUMTICS/TBM_GETPTICS, TBM_CLEARTICS),
 *    selection range (TBS_ENABLESELRANGE), thumb length (TBS_FIXEDLENGTH), thumb and channel
 *    rectangles, buddies (placed left/above and right/below), tooltip window, Unicode format.
 *  - Keyboard: arrows, Page Up/Down, Home/End (TBS_DOWNISLEFT swaps), each followed by TB_ENDTRACK
 *    on key release. Mouse: dragging the thumb (TB_THUMBTRACK, then TB_THUMBPOSITION and
 *    TB_ENDTRACK and NM_RELEASEDCAPTURE), a click beside it pages towards the pointer, repeating.
 *  - Notifications are WM_HSCROLL (WM_VSCROLL with TBS_VERT) to the parent with the trackbar as
 *    lParam, as on Windows.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cmath>
#include <limits.h>
#include <vector>

using namespace tt_ui;

namespace {

enum { TBS_AUTOTICKS = 1, TBS_VERT = 2, TBS_TOP = 4, TBS_BOTH = 8, TBS_NOTICKS = 0x10, TBS_ENABLESELRANGE = 0x20, TBS_FIXEDLENGTH = 0x40,
       TBS_NOTHUMB = 0x80, TBS_TOOLTIPS = 0x100, TBS_REVERSED = 0x200, TBS_DOWNISLEFT = 0x400 };
enum { TB_LINEUP, TB_LINEDOWN, TB_PAGEUP, TB_PAGEDOWN, TB_THUMBPOSITION, TB_THUMBTRACK, TB_TOP, TB_BOTTOM, TB_ENDTRACK };
enum { NM_RELEASEDCAPTURE = -16, NM_TOOLTIPSCREATED = -19 };
constexpr UINT_PTR PAGE_TIMER = 0x7155;

struct trackbar : tt::ctl_base {
    HWND hwnd = nullptr, buddy_la = nullptr, buddy_rb = nullptr, tips = nullptr;
    LONG lo = 0, hi = 100, pos = 0, line = 1, page = 20, sel_lo = 0, sel_hi = 0;
    UINT freq = 1, thumb_len = 0;
    std::vector<DWORD> tics;
    bool user_page = false, dragging = false, focused = false, unicode = true, sel_valid = false;
    int paging = 0;   /* -1/1 while a click pages towards the pointer */
    int tip_side = 0;
    RECT channel = {}, thumb = {};
};

DWORD tb_style(trackbar *t) { return style_of(t->hwnd); }
void notify_scroll(trackbar *t, WPARAM code)
{
    HWND p = notify_target(t->hwnd);
    if (p) send(p, (tb_style(t) & TBS_VERT) ? 0x0115 : 0x0114, code, (LPARAM)t->hwnd);
}
void update_page(trackbar *t) { if (t->user_page) return; t->page = (LONG)(((int64_t)t->hi - (int64_t)t->lo) / 5); if (!t->page) t->page = 1; }
void recalc_tics(trackbar *t)
{
    t->tics.clear();
    if (!t->freq || t->hi <= t->lo) return;
    uint64_t span = (uint64_t)((int64_t)t->hi - (int64_t)t->lo);
    uint64_t n = span / t->freq;
    if (n && span % t->freq == 0) n--;   /* the last tic is the end mark */
    /* Win32 TBM_GETTIC/TBM_GETNUMTICS index with signed 32-bit int; spans exceeding INT_MAX cannot be indexed. */
    if (n > (uint64_t)INT_MAX || !tt::try_vec_grow(t->tics, (size_t)n)) return;
    int64_t tic = (int64_t)t->lo + (int64_t)t->freq;
    for (uint64_t i = 0; i < n; i++, tic += (int64_t)t->freq) t->tics.push_back((DWORD)(LONG)tic);
}
void calc_channel(trackbar *t)
{
    RECT c; client_rect(t->hwnd, &c);
    DWORD st = tb_style(t);
    int offthumb = (int)t->thumb_len / 4, offedge = offthumb + 3;
    int cy = (st & TBS_ENABLESELRANGE) ? offthumb * 3 : 4;
    RECT &ch = t->channel;
    int start = (st & TBS_ENABLESELRANGE) ? ((int)t->thumb_len - cy + 2) / 2 : (int)t->thumb_len / 2 - 1;
    if (st & TBS_BOTH) start += (st & TBS_NOTICKS) ? 1 : 9;
    else if (st & TBS_TOP) start += (st & TBS_NOTICKS) ? 2 : 10;
    if (st & TBS_VERT) { ch.top = c.top + offedge; ch.bottom = c.bottom - offedge; ch.left = c.left + start; ch.right = ch.left + cy; }
    else { ch.left = c.left + offedge; ch.right = c.right - offedge; ch.top = c.top + start; ch.bottom = ch.top + cy; }
}
void calc_thumb(trackbar *t, LONG pos, RECT *r)
{
    DWORD st = tb_style(t);
    int64_t range = (int64_t)t->hi - (int64_t)t->lo; if (!range) range = 1;
    int tw = ((int)t->thumb_len / 2) | 1;
    int side = ((st & (TBS_BOTH | TBS_TOP)) && !(st & TBS_NOTICKS)) ? 10 : 2;
    if (st & TBS_VERT) {
        int hgt = t->channel.bottom - t->channel.top - tw;
        r->left = side; r->right = side + (int)t->thumb_len;
        r->top = t->channel.top + (int)((int64_t)hgt * ((int64_t)pos - (int64_t)t->lo) / range); r->bottom = r->top + tw;
    } else {
        int wid = t->channel.right - t->channel.left - tw;
        r->left = t->channel.left + (int)((int64_t)wid * ((int64_t)pos - (int64_t)t->lo) / range); r->right = r->left + tw;
        r->top = side; r->bottom = side + (int)t->thumb_len;
    }
}
void update_thumb(trackbar *t) { calc_thumb(t, t->pos, &t->thumb); }
void init_thumb(trackbar *t)
{
    DWORD st = tb_style(t);
    if (!(st & TBS_FIXEDLENGTH) || t->thumb_len == 0) {
        t->thumb_len = (st & TBS_ENABLESELRANGE) ? 23 : 21;
        if (!(st & TBS_FIXEDLENGTH)) {
            RECT c; client_rect(t->hwnd, &c);
            int size = (st & TBS_VERT) ? c.right - c.left : c.bottom - c.top;
            if (size < (int)t->thumb_len) t->thumb_len = (UINT)(size > 9 ? size - 5 : 4);
        }
    }
    calc_channel(t);
    update_thumb(t);
}
void paint_now(HWND h)
{
    UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
    InvalidateRect_(h, nullptr, FALSE);
    UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
    if (IsWindowVisible_(h)) update_window(h);   /* nothing is painted in a hidden parent (Win11 26100) */
}
void redraw(trackbar *t) { update_thumb(t); invalidate(t->hwnd); }
/* max first, then min: with an inverted range (lo > hi) Windows leaves the thumb at lo */
void clamp(trackbar *t) { if (t->pos > t->hi) t->pos = t->hi; if (t->pos < t->lo) t->pos = t->lo; }
void clamp_sel_lo(trackbar *t) { if (t->sel_valid && (tb_style(t) & TBS_ENABLESELRANGE) && t->sel_lo < t->lo) t->sel_lo = t->lo; }
void clamp_sel_hi(trackbar *t) { if (t->sel_valid && (tb_style(t) & TBS_ENABLESELRANGE) && t->sel_hi > t->hi) t->sel_hi = t->hi; }

LONG place_to_pos(trackbar *t, int place)
{
    bool vert = tb_style(t) & TBS_VERT;
    double range = (double)t->hi - (double)t->lo;
    double off = vert ? (t->thumb.bottom - t->thumb.top) / 2 : (t->thumb.right - t->thumb.left) / 2;
    double width = vert ? t->channel.bottom - t->channel.top - off * 2 - 1 : t->channel.right - t->channel.left - off * 2 - 1;
    double p = width > 0 ? range * (place - (vert ? t->channel.top : t->channel.left) - off) / width : 0;
    p += t->lo;
    if (p > t->hi) p = t->hi; else if (p < t->lo) p = t->lo;
    return (LONG)floor(p + 0.5);
}
int tic_place(trackbar *t, LONG tic)
{
    bool vert = tb_style(t) & TBS_VERT;
    int64_t range = (int64_t)t->hi - (int64_t)t->lo; if (range <= 0) range = 1;
    int off = vert ? (t->thumb.bottom - t->thumb.top) / 2 : (t->thumb.right - t->thumb.left) / 2;
    int width = vert ? t->channel.bottom - t->channel.top - off * 2 : t->channel.right - t->channel.left - off * 2;
    return (vert ? t->channel.top : t->channel.left) + off + (int)((int64_t)width * ((int64_t)tic - (int64_t)t->lo) / range);
}

void paint(trackbar *t, HDC dc)
{
    gdi g(dc);
    DWORD st = tb_style(t);
    bool vert = st & TBS_VERT;
    HWND hw = t->hwnd;
    RECT c; client_rect(hw, &c);
    HWND p = notify_target(hw);
    HANDLE br = p ? (HANDLE)send(p, 0x0138 /* WM_CTLCOLORSTATIC */, (WPARAM)dc, (LPARAM)hw) : nullptr;
    if (t->dead) return;
    if (br) g.fill(c, br); else g.fill(c, sysbrush(COLOR_BTNFACE));
    if (p) {
        struct NMCUSTOMDRAW_ { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
        NMCUSTOMDRAW_ cd = {};
        cd.dwDrawStage = 1 /* CDDS_PREPAINT */; cd.hdc = dc; cd.rc = c;
        if (t->focused) cd.uItemState |= 0x10 /* CDIS_FOCUS */;
        if (!enabled(hw)) cd.uItemState |= 0x4 /* CDIS_DISABLED */;
        LRESULT cdr = notify(hw, &cd, (UINT)-12 /* NM_CUSTOMDRAW */);
        if (t->dead || (cdr & 4 /* CDRF_SKIPDEFAULT */)) return;
    }
    g.edge(t->channel, 0x2 | 0x8 /* EDGE_SUNKEN */, 0xF);
    if ((st & TBS_ENABLESELRANGE) && t->sel_hi > t->sel_lo) {
        RECT s = t->channel; s.left++; s.top++; s.right--; s.bottom--;
        if (vert) { s.top = tic_place(t, t->sel_lo); s.bottom = tic_place(t, t->sel_hi); }
        else { s.left = tic_place(t, t->sel_lo); s.right = tic_place(t, t->sel_hi); }
        g.fill(s, sysbrush(COLOR_HIGHLIGHT));
    }
    if (!(st & TBS_NOTICKS)) {
        DWORD fgc = syscolor(COLOR_BTNTEXT);
        auto tick_at = [&](int at, int len) {
            bool before = (st & TBS_TOP) || (st & TBS_BOTH), after = !(st & TBS_TOP) || (st & TBS_BOTH);
            if (vert) {
                if (after) g.line(t->thumb.right + 1, at, t->thumb.right + 1 + len, at + 1, fgc);
                if (before) g.line(t->thumb.left - 1 - len, at, t->thumb.left - 1, at + 1, fgc);
            } else {
                if (after) g.line(at, t->thumb.bottom + 1, at + 1, t->thumb.bottom + 1 + len, fgc);
                if (before) g.line(at, t->thumb.top - 1 - len, at + 1, t->thumb.top - 1, fgc);
            }
        };
        tick_at(tic_place(t, t->lo), 4); tick_at(tic_place(t, t->hi), 4);
        int last_at = (int)0x80000000;
        for (DWORD v : t->tics) {
            int at = tic_place(t, (LONG)v);
            if (at == last_at) continue;
            last_at = at;
            tick_at(at, 3);
        }
    }
    if (!(st & TBS_NOTHUMB)) {
        g.fill(t->thumb, sysbrush(t->dragging ? COLOR_BTNHIGHLIGHT : COLOR_BTNFACE));
        g.edge(t->thumb, 0x1 | 0x4 /* EDGE_RAISED */, 0xF);
    }
    if (t->focused) g.focus(c);
}

bool line_or_page(trackbar *t, LONG delta, int code)
{
    LONG o = t->pos;
    if ((delta < 0 && t->pos == t->lo) || (delta > 0 && t->pos == t->hi)) return false;
    int64_t np = (int64_t)t->pos + (int64_t)delta;
    if (np > t->hi) np = t->hi;
    if (np < t->lo) np = t->lo;
    t->pos = (LONG)np;
    notify_scroll(t, (WPARAM)code);
    if (t->dead) return false;
    if (o != t->pos) redraw(t);
    return true;
}

void key(trackbar *t, WPARAM vk)
{
    DWORD st = tb_style(t);
    bool dil = st & TBS_DOWNISLEFT, vert = st & TBS_VERT;
    auto up = [&] { line_or_page(t, -t->line, TB_LINEUP); };
    auto down = [&] { line_or_page(t, t->line, TB_LINEDOWN); };
    switch (vk) {
    case 0x26: if (!vert && dil) down(); else up(); break;    /* VK_UP */
    case 0x25: if (vert && dil) down(); else up(); break;     /* VK_LEFT */
    case 0x28: if (!vert && dil) up(); else down(); break;    /* VK_DOWN */
    case 0x27: if (vert && dil) up(); else down(); break;     /* VK_RIGHT */
    case 0x22: if (!vert && dil) line_or_page(t, -t->page, TB_PAGEUP); else line_or_page(t, t->page, TB_PAGEDOWN); break;   /* VK_NEXT */
    case 0x21: if (!vert && dil) line_or_page(t, t->page, TB_PAGEDOWN); else line_or_page(t, -t->page, TB_PAGEUP); break;   /* VK_PRIOR */
    case 0x24: if (t->pos != t->lo) { t->pos = t->lo; notify_scroll(t, TB_TOP); if (!t->dead) redraw(t); } break;      /* VK_HOME */
    case 0x23: if (t->pos != t->hi) { t->pos = t->hi; notify_scroll(t, TB_BOTTOM); if (!t->dead) redraw(t); } break;   /* VK_END */
    }
}

/* page towards the pointer until the thumb reaches it */
void auto_page(trackbar *t, POINT pt)
{
    bool vert = tb_style(t) & TBS_VERT;
    int place = vert ? pt.y : pt.x;
    int lo = vert ? t->thumb.top : t->thumb.left, hi = vert ? t->thumb.bottom : t->thumb.right;
    if (t->paging < 0 && place < lo) line_or_page(t, -t->page, TB_PAGEUP);
    else if (t->paging > 0 && place >= hi) line_or_page(t, t->page, TB_PAGEDOWN);
}

void notify_simple(trackbar *t, int code) { NMHDR_ nm = {}; notify(t->hwnd, &nm, (UINT)code); }

LRESULT WINAPI trackbar_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<trackbar> ref = tt::ctl_pin<trackbar>(h);
    trackbar *t = ref.get();
    if (!t && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: t = tt::ctl_attach<trackbar>(h); if (!t) return FALSE; ref = tt::ctl_pin<trackbar>(h); t->hwnd = h; return defproc(h, m, wp, lp);
    case 0x0001: {   /* WM_CREATE */
        bool uni = parent_unicode(h);
        if (!ref.alive()) return -1;
        t->unicode = uni;
        init_thumb(t);
        if (tb_style(t) & TBS_TOOLTIPS) {
            UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
            HWND tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000 | 1 | 2 /* WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX */,
                                         (int)0x80000000, (int)0x80000000, (int)0x80000000, (int)0x80000000, h, nullptr, nullptr, nullptr);
            if (!ref.alive()) {
                if (tips) { UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND)); DestroyWindow_(tips); }
                return -1;
            }
            t->tips = tips;
        }
        return 0;
    }
    case 0x0082: {
        kill_timer(h, PAGE_TIMER);
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        HWND tips = t->tips;
        t->tips = nullptr;
        tt::ctl_detach<trackbar>(h);
        if (tips) DestroyWindow_(tips);
        return defproc(h, m, wp, lp);
    }
    case 0x0014: return 1;   /* WM_ERASEBKGND: WM_PAINT fills it (one WM_CTLCOLORSTATIC, comctl32:misc:1027) */
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(t, dc); }); return 0;
    case 0x031A: { /* WM_THEMECHANGED: repaint without erase (comctl32:misc:677) */
        typedef BOOL (WINAPI *ir_t)(HWND, const RECT *, BOOL);
        static void *ir_slot_;
        if (auto fn = (ir_t)tt_cached_builtin(&ir_slot_, "user32", "InvalidateRect")) fn(h, nullptr, FALSE);
        return 0;
    }
    case 0x0005: init_thumb(t); paint_now(h); return 0;   /* WM_SIZE */
    case 0x007D: {   /* WM_STYLECHANGED: Windows paints at once, then again without erasing (comctl32:misc:1250) */
        init_thumb(t); if (tb_style(t) & TBS_AUTOTICKS) recalc_tics(t);
        send(h, 0x000F /* WM_PAINT */, 0, 0);
        UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
        if (win_alive(h)) InvalidateRect_(h, nullptr, FALSE);
        return 0;
    }
    case 0x000A: invalidate(h); return 0;   /* WM_ENABLE */
    case 0x0087: return 1;   /* WM_GETDLGCODE: DLGC_WANTARROWS */
    case 0x0007: t->focused = true; invalidate(h); return 0;
    case 0x0008: t->focused = false; invalidate(h); return 0;
    case 0x0100: key(t, wp); return 0;
    case 0x0101:   /* WM_KEYUP: the end of a keyboard move */
        if (wp == 0x25 || wp == 0x26 || wp == 0x27 || wp == 0x28 || wp == 0x21 || wp == 0x22 || wp == 0x24 || wp == 0x23) notify_scroll(t, TB_ENDTRACK);
        return 0;
    case 0x0201: {   /* WM_LBUTTONDOWN */
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        set_focus(h);
        if (!ref.alive()) return 0;
        if (pt_in(t->thumb, pt)) { set_capture(h); if (!ref.alive()) return 0; t->dragging = true; invalidate(h); return 0; }
        bool vert = tb_style(t) & TBS_VERT;
        int place = vert ? pt.y : pt.x;
        int dir = place < (vert ? t->thumb.top : t->thumb.left) ? -1 : place >= (vert ? t->thumb.bottom : t->thumb.right) ? 1 : 0;
        if (!dir) return 0;
        set_capture(h);
        if (!ref.alive()) return 0;
        t->paging = dir;
        auto_page(t, pt);
        if (!ref.alive()) return 0;
        set_timer(h, PAGE_TIMER, 100);
        return 0;
    }
    case 0x0200: {   /* WM_MOUSEMOVE */
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        if (t->paging) { auto_page(t, pt); return 0; }
        if (!t->dragging) return 0;
        LONG np = place_to_pos(t, (tb_style(t) & TBS_VERT) ? pt.y : pt.x);
        if (np == t->pos) return 0;
        t->pos = np; redraw(t);
        notify_scroll(t, TB_THUMBTRACK | ((WPARAM)(WORD)t->pos << 16));
        if (!ref.alive()) return 0;
        update_window(h);
        return 0;
    }
    case 0x0202: {   /* WM_LBUTTONUP */
        if (t->dragging) {
            notify_scroll(t, TB_THUMBPOSITION | ((WPARAM)(WORD)t->pos << 16));
            if (!ref.alive()) return 0;
            notify_scroll(t, TB_ENDTRACK);
            if (!ref.alive()) return 0;
            t->dragging = false;
            release_capture();
            if (!ref.alive()) return 0;
            notify_simple(t, NM_RELEASEDCAPTURE);
            if (!ref.alive()) return 0;
            invalidate(h);
        }
        if (t->paging) {
            kill_timer(h, PAGE_TIMER);
            t->paging = 0;
            notify_scroll(t, TB_ENDTRACK);
            if (!ref.alive()) return 0;
            release_capture();
            if (!ref.alive()) return 0;
            notify_simple(t, NM_RELEASEDCAPTURE);
        }
        return 0;
    }
    case 0x0215:   /* WM_CAPTURECHANGED */
        if ((HWND)lp == h) return 0;
        if (t->dragging || t->paging) { kill_timer(h, PAGE_TIMER); t->dragging = false; t->paging = 0; notify_scroll(t, TB_ENDTRACK); if (ref.alive()) invalidate(h); }
        return 0;
    case 0x0113: {   /* WM_TIMER */
        if (wp != PAGE_TIMER || !t->paging) return 0;
        UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
        tt::GuestScratch<POINT> pt;
        if (pt && GetCursorPos_(pt.ptr) && screen_to_client(h, pt.ptr)) auto_page(t, *pt.ptr);
        return 0;
    }
    case 0x0400 + 0: return t->pos;     /* TBM_GETPOS */
    case 0x0400 + 1: return t->lo;      /* TBM_GETRANGEMIN */
    case 0x0400 + 2: return t->hi;      /* TBM_GETRANGEMAX */
    case 0x0400 + 3: {   /* TBM_GETTIC */
        if ((int)wp < 0 || (size_t)wp >= t->tics.size()) return -1;
        return (LONG)t->tics[wp];
    }
    case 0x0400 + 4: {   /* TBM_SETTIC */
        if ((LONG)lp < t->lo || (LONG)lp > t->hi) return FALSE;
        if (t->tics.size() >= (size_t)INT_MAX || !tt::try_vec_grow(t->tics, t->tics.size() + 1)) return FALSE;
        t->tics.push_back((DWORD)lp);
        UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
        InvalidateRect_(h, nullptr, FALSE);
        return TRUE;
    }
    case 0x0400 + 5: {   /* TBM_SETPOS: Windows repaints synchronously when wParam!=0 and raw lParam differs from pos */
        LONG o = t->pos, req = (LONG)lp;
        t->pos = req; clamp(t);
        LONG npos = t->pos;
        if (wp && req != o) {
            update_thumb(t);
            paint_now(h);
            if (ref.alive() && npos != o) {
                UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
                if (NotifyWinEvent_) NotifyWinEvent_(0x800E /* EVENT_OBJECT_VALUECHANGE */, h, -4 /* OBJID_CLIENT */, 0);
            }
        }
        return 0;
    }
    case 0x0400 + 6: {   /* TBM_SETRANGE: signed 16-bit limits */
        LONG lo = (short)UI_LOWORD(lp), hi = (short)UI_HIWORD(lp);
        bool ch = lo != t->lo || hi != t->hi;
        t->lo = lo; t->hi = hi; clamp(t); clamp_sel_lo(t); clamp_sel_hi(t); update_page(t);
        if (ch && (tb_style(t) & TBS_AUTOTICKS)) recalc_tics(t);
        update_thumb(t);
        if (wp) paint_now(h);
        return 0;
    }
    case 0x0400 + 7: {   /* TBM_SETRANGEMIN */
        bool ch = t->lo != (LONG)lp;
        t->lo = (LONG)lp; clamp(t); clamp_sel_lo(t);   /* above the max too: 165 in 103..50 rests at 103 (Win11 26100) */
        update_page(t);
        if (ch && (tb_style(t) & TBS_AUTOTICKS)) recalc_tics(t);
        update_thumb(t);
        if (wp) paint_now(h);
        return 0;
    }
    case 0x0400 + 8: {   /* TBM_SETRANGEMAX */
        bool ch = t->hi != (LONG)lp;
        LONG right = std::max((LONG)lp, t->lo);
        t->hi = (LONG)lp; if (t->pos > right) t->pos = right;
        clamp_sel_hi(t);
        update_page(t);
        if (ch && (tb_style(t) & TBS_AUTOTICKS)) recalc_tics(t);
        update_thumb(t);
        if (wp) paint_now(h);
        return 0;
    }
    case 0x0400 + 9: t->tics.clear(); if (wp) paint_now(h); return 0;   /* TBM_CLEARTICS */
    case 0x0400 + 10:   /* TBM_SETSEL */
        if (!(tb_style(t) & TBS_ENABLESELRANGE)) { t->sel_lo = t->sel_hi = 0; t->sel_valid = false; return 0; }
        t->sel_lo = std::max((LONG)(short)UI_LOWORD(lp), t->lo); t->sel_hi = std::min((LONG)(short)UI_HIWORD(lp), t->hi);
        t->sel_valid = true;
        if (wp) paint_now(h);
        return 0;
    case 0x0400 + 11:   /* TBM_SETSELSTART */
        if (!(tb_style(t) & TBS_ENABLESELRANGE)) { t->sel_lo = 0; return 0; }
        t->sel_lo = std::max((LONG)lp, t->lo); t->sel_valid = true; if (wp) paint_now(h);
        return 0;
    case 0x0400 + 12:   /* TBM_SETSELEND */
        if (!(tb_style(t) & TBS_ENABLESELRANGE)) { t->sel_hi = 0; return 0; }
        t->sel_hi = std::min((LONG)lp, t->hi); t->sel_valid = true; if (wp) paint_now(h);
        return 0;
    case 0x0400 + 14: return t->tics.empty() ? 0 : (LRESULT)t->tics.data();   /* TBM_GETPTICS */
    case 0x0400 + 15: {   /* TBM_GETTICPOS: client coordinate of a tic */
        if ((int)wp < 0 || (size_t)wp >= t->tics.size()) return -1;
        return tic_place(t, (LONG)t->tics[wp]);
    }
    case 0x0400 + 16: return (tb_style(t) & TBS_NOTICKS) ? 0 : (LRESULT)t->tics.size() + 2;   /* TBM_GETNUMTICS: with both ends */
    case 0x0400 + 17: return t->sel_lo;   /* TBM_GETSELSTART */
    case 0x0400 + 18: return t->sel_hi;   /* TBM_GETSELEND */
    case 0x0400 + 19: t->sel_lo = t->sel_hi = 0; t->sel_valid = false; if (wp) paint_now(h); return 0;   /* TBM_CLEARSEL */
    case 0x0400 + 20:   /* TBM_SETTICFREQ */
        if (tb_style(t) & TBS_AUTOTICKS) { t->freq = (WORD)wp; recalc_tics(t); }
        update_thumb(t); paint_now(h);
        return 0;
    case 0x0400 + 21: {   /* TBM_SETPAGESIZE: -1 returns to the default */
        LONG o = t->page;
        if ((LONG)lp == -1) { t->user_page = false; update_page(t); } else { t->user_page = true; t->page = (LONG)lp; }
        return o;
    }
    case 0x0400 + 22: return t->page;   /* TBM_GETPAGESIZE */
    case 0x0400 + 23: { LONG o = t->line; t->line = (LONG)lp; return o; }   /* TBM_SETLINESIZE */
    case 0x0400 + 24: return t->line;   /* TBM_GETLINESIZE */
    case 0x0400 + 25: if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE; *(RECT *)lp = t->thumb; return TRUE;     /* TBM_GETTHUMBRECT */
    case 0x0400 + 26: if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE; *(RECT *)lp = t->channel; return TRUE;   /* TBM_GETCHANNELRECT */
    case 0x0400 + 27:   /* TBM_SETTHUMBLENGTH */
        if (tb_style(t) & TBS_FIXEDLENGTH) { t->thumb_len = (UINT)wp; calc_channel(t); update_thumb(t); paint_now(h); }
        return 0;
    case 0x0400 + 28: return t->thumb_len;   /* TBM_GETTHUMBLENGTH */
    case 0x0400 + 29: t->tips = (HWND)wp; return 0;   /* TBM_SETTOOLTIPS */
    case 0x0400 + 30: return (LRESULT)t->tips;        /* TBM_GETTOOLTIPS */
    case 0x0400 + 31: { int o = t->tip_side; t->tip_side = (int)wp; return o; }   /* TBM_SETTIPSIDE */
    case 0x0400 + 32: {   /* TBM_SETBUDDY: wParam TRUE = left or above */
        HWND &b = wp ? t->buddy_la : t->buddy_rb;
        HWND o = b; b = (HWND)lp;
        if (b) {
            HWND parent = parent_of(h);
            RECT self, br; window_rect(h, &self); window_rect(b, &br);
            POINT o0 = { 0, 0 }; if (parent) client_to_screen(parent, &o0);
            int bw = br.right - br.left, bh = br.bottom - br.top, x, y;
            bool vert = tb_style(t) & TBS_VERT;
            if (vert) { x = self.left - o0.x + (t->channel.left + t->channel.right) / 2 - bw / 2; y = wp ? self.top - o0.y - bh : self.bottom - o0.y; }
            else { x = wp ? self.left - o0.x - bw : self.right - o0.x; y = self.top - o0.y + (t->channel.top + t->channel.bottom) / 2 - bh / 2; }
            set_window_pos(b, nullptr, x, y, 0, 0, 0x0001 | 0x0004 | 0x0010 /* SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE */);
            if (!ref.alive()) return (LRESULT)o;
        }
        paint_now(h);
        return (LRESULT)o;
    }
    case 0x0400 + 33: return (LRESULT)(wp ? t->buddy_la : t->buddy_rb);   /* TBM_GETBUDDY */
    case 0x0400 + 34: {   /* TBM_SETPOSNOTIFY: set and notify (TB_THUMBPOSITION) */
        LONG o = t->pos; t->pos = (LONG)lp; clamp(t);
        if (o != t->pos) { redraw(t); notify_scroll(t, TB_THUMBPOSITION | ((WPARAM)(WORD)t->pos << 16)); }
        return 0;
    }
    case 0x2005: { bool o = t->unicode; t->unicode = wp != 0; return o; }
    case 0x2006: return t->unicode;
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_trackbar_proc(void) { return (WNDPROC)trackbar_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_trackbar, (void *)trackbar_proc)
