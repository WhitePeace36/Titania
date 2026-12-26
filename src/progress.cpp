/*
 * comctl32: the progress bar (msctls_progress32), classic look.
 *
 *  - PBM_SETRANGE / PBM_SETRANGE32 / PBM_GETRANGE, PBM_SETPOS / PBM_DELTAPOS / PBM_STEPIT /
 *    PBM_SETSTEP / PBM_GETSTEP / PBM_GETPOS (the position is clamped to the range; PBM_STEPIT wraps
 *    around as on Windows), bar and background colours, PBM_SETSTATE / PBM_GETSTATE.
 *  - PBS_MARQUEE with PBM_SETMARQUEE: a group of blocks that moves on a timer (default 30 ms);
 *    PBM_SETPOS on a marquee bar advances it and returns 1.
 *  - Painting: blocks, or one bar with PBS_SMOOTH; PBS_VERTICAL fills from the bottom; a new
 *    position repaints only the stretch between the old and the new end. The control
 *    gets WS_EX_STATICEDGE at creation like the unthemed Windows control.
 */
#include "ui.h"
#include "controls_ref.h"

using namespace tt_ui;

namespace {

enum { PBS_SMOOTH = 1, PBS_VERTICAL = 4, PBS_MARQUEE = 8 };
enum { PBST_NORMAL = 1, PBST_ERROR = 2, PBST_PAUSED = 3 };
constexpr UINT_PTR MARQUEE_TIMER = 0x7154;
constexpr int MARQUEE_BLOCKS = 5, GAP = 2;

struct progress : tt::ctl_base {
    int lo = 0, hi = 100, pos = 0, step = 10, marquee_pos = 0;
    bool marquee = false;
    COLORREF bar = CLR_DEFAULT_, bk = CLR_DEFAULT_;
    HANDLE font = nullptr;
    UINT state = PBST_NORMAL;
};

void clamp(progress *p) { if (p->pos < p->lo) p->pos = p->lo; if (p->pos > p->hi) p->pos = p->hi; }

int block_size(const RECT &r, bool vertical)
{
    int thick = vertical ? r.right - r.left : r.bottom - r.top;
    int b = thick * 2 / 3;
    return b < 1 ? 1 : b;
}

void paint(HWND h, progress *p, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(h, &c);
    DWORD st = style_of(h);
    bool vertical = st & PBS_VERTICAL;
    COLORREF bkc = p->bk == CLR_DEFAULT_ ? syscolor(COLOR_BTNFACE) : p->bk;
    COLORREF barc = p->bar == CLR_DEFAULT_ ? syscolor(COLOR_HIGHLIGHT) : p->bar;
    if (p->state == PBST_ERROR && p->bar == CLR_DEFAULT_) barc = 0x0000C0;
    else if (p->state == PBST_PAUSED && p->bar == CLR_DEFAULT_) barc = 0x00C0C0;
    g.fill_color(c, bkc);
    RECT r = c;
    r.left++; r.top++; r.right--; r.bottom--;   /* a one-pixel margin inside the edge */
    if (rect_empty(r)) return;
    int len = vertical ? r.bottom - r.top : r.right - r.left;
    int blk = block_size(r, vertical), unit = blk + GAP;
    bool smooth = st & PBS_SMOOTH;
    auto bar_part = [&](int from, int to) {   /* along the bar, from the start (left, or bottom) */
        if (to > len) to = len;
        if (from < 0) from = 0;
        if (to <= from) return;
        RECT b = r;
        if (vertical) { b.bottom = r.bottom - from; b.top = r.bottom - to; }
        else { b.left = r.left + from; b.right = r.left + to; }
        g.fill_color(b, barc);
    };
    if (st & PBS_MARQUEE) {
        int width = smooth ? len / 5 : MARQUEE_BLOCKS * unit;
        int start = p->marquee_pos;
        if (smooth) { bar_part(start, start + width); if (start + width > len) bar_part(0, start + width - len); return; }
        for (int i = 0; i < MARQUEE_BLOCKS; i++) {
            int s = (start + i * unit) % (len + unit);
            bar_part(s, s + blk);
        }
        return;
    }
    int64_t span = (int64_t)p->hi - p->lo;
    if (span <= 0) return;
    int filled = (int)(((int64_t)p->pos - p->lo) * len / span);
    if (smooth) { bar_part(0, filled); return; }
    for (int s = 0; s < filled; s += unit) bar_part(s, s + blk);
}

void advance_marquee(HWND h, progress *p)
{
    RECT c; client_rect(h, &c);
    bool vertical = style_of(h) & PBS_VERTICAL;
    int len = (vertical ? c.bottom - c.top : c.right - c.left) - 2;
    if (len <= 0) return;
    int blk = block_size({ 0, 0, c.right - c.left - 2, c.bottom - c.top - 2 }, vertical);
    int stepw = (style_of(h) & PBS_SMOOTH) ? 2 : blk + GAP;
    p->marquee_pos += stepw;
    if (p->marquee_pos >= len + ((style_of(h) & PBS_SMOOTH) ? 0 : blk + GAP)) p->marquee_pos = 0;
    invalidate(h);
}

/* a new position repaints only the part of the bar between the old and the new end (Windows does the
 * same): the rest of the bar is not touched, painted or presented again */
void changed(HWND h, progress *p, int old)
{
    if (old == p->pos) return;
    RECT c; client_rect(h, &c);
    invalidate_rect(h, c, p->pos < old);
    update_window(h);
    if (p->dead) return;
    UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
    if (NotifyWinEvent_) NotifyWinEvent_(0x800E /* EVENT_OBJECT_VALUECHANGE */, h, -4 /* OBJID_CLIENT */, 0);
}

LRESULT set_range(HWND h, progress *p, int lo, int hi)
{
    LRESULT r = (DWORD)UI_MAKELONG(p->lo, p->hi);
    if (p->lo == lo && p->hi == hi) return r;
    p->lo = lo; p->hi = hi;
    clamp(p);
    invalidate(h);
    return r;
}

LRESULT WINAPI progress_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<progress> ref = tt::ctl_pin<progress>(h);
    progress *p = ref.get();
    if (!p && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081:   /* WM_NCCREATE */
        if (!tt::ctl_attach<progress>(h)) return FALSE;
        ref = tt::ctl_pin<progress>(h);
        /* unthemed: a static edge instead of a client edge */
        set_long(h, -20, (LONG)((exstyle_of(h) & ~(0x200u /* WS_EX_CLIENTEDGE */ | 0x100u /* WS_EX_WINDOWEDGE */)) | 0x20000 /* WS_EX_STATICEDGE */));
        if (!ref.alive()) return FALSE;
        return defproc(h, m, wp, lp);
    case 0x0082: kill_timer(h, MARQUEE_TIMER); tt::ctl_detach<progress>(h); return defproc(h, m, wp, lp);
    case 0x0014: return 1;   /* WM_ERASEBKGND: painted in WM_PAINT */
    case 0x031A: invalidate(h); return 0;   /* WM_THEMECHANGED */
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(h, p, dc); }); return 0;   /* WM_PAINT, WM_PRINTCLIENT */
    case 0x0030: { HANDLE o = p->font; p->font = (HANDLE)wp; return (LRESULT)o; }   /* WM_SETFONT: returns the old font */
    case 0x0031: return (LRESULT)p->font;
    case 0x0113: if (wp == MARQUEE_TIMER) advance_marquee(h, p); return 0;   /* WM_TIMER */
    case 0x0400 + 1: return set_range(h, p, (int)UI_LOWORD(lp), (int)UI_HIWORD(lp));   /* PBM_SETRANGE: 16-bit, unsigned */
    case 0x0400 + 2: {   /* PBM_SETPOS */
        if (style_of(h) & PBS_MARQUEE) { advance_marquee(h, p); return 1; }
        int old = p->pos; p->pos = (int)wp; clamp(p); changed(h, p, old);
        return (UINT)old;
    }
    case 0x0400 + 3: {   /* PBM_DELTAPOS */
        int old = p->pos;
        if (wp) {
            int64_t next = (int64_t)p->pos + (int)wp;
            if (next < p->lo) next = p->lo;
            if (next > p->hi) next = p->hi;
            p->pos = (int)next;
            changed(h, p, old);
        }
        return (UINT)old;
    }
    case 0x0400 + 4: { int old = p->step; p->step = (int)wp; return old; }   /* PBM_SETSTEP */
    case 0x0400 + 5: {   /* PBM_STEPIT: past the end it wraps around */
        int old = p->pos;
        int64_t span = (int64_t)p->hi - p->lo;
        if (span > 0) {
            int64_t next = (int64_t)p->pos + p->step;
            if (next > p->hi) next = (next - p->lo) % span + p->lo;
            else if (next < p->lo) next = (next - p->lo) % span + p->hi;
            p->pos = (int)next;
            changed(h, p, old);
        }
        return (UINT)old;
    }
    case 0x0400 + 6: return set_range(h, p, (int)wp, (int)lp);   /* PBM_SETRANGE32 */
    case 0x0400 + 7: {   /* PBM_GETRANGE: wParam TRUE asks for the low limit */
        if (lp && tt_mem_writable((void *)lp, 2 * sizeof(int))) { ((int *)lp)[0] = p->lo; ((int *)lp)[1] = p->hi; }
        return wp ? p->lo : p->hi;
    }
    case 0x0400 + 8: return p->pos;   /* PBM_GETPOS */
    case 0x0400 + 9: { COLORREF o = p->bar; p->bar = (COLORREF)lp; invalidate(h); return o; }   /* PBM_SETBARCOLOR */
    case 0x2001: { COLORREF o = p->bk; p->bk = (COLORREF)lp; invalidate(h); return o; }        /* PBM_SETBKCOLOR (CCM_SETBKCOLOR) */
    case 0x0400 + 10: {   /* PBM_SETMARQUEE */
        if (wp) { p->marquee = true; set_timer(h, MARQUEE_TIMER, lp ? (UINT)lp : 30); }
        else { p->marquee = false; kill_timer(h, MARQUEE_TIMER); }
        return p->marquee;
    }
    case 0x0400 + 13: return p->step;   /* PBM_GETSTEP */
    case 0x0400 + 14: return p->bk;     /* PBM_GETBKCOLOR */
    case 0x0400 + 15: return p->bar;    /* PBM_GETBARCOLOR */
    case 0x0400 + 16: {   /* PBM_SETSTATE: the previous state, 0 for an unknown one */
        if (wp != PBST_NORMAL && wp != PBST_ERROR && wp != PBST_PAUSED) return 0;
        UINT o = p->state; p->state = (UINT)wp;
        if (o != p->state) {
            UI("user32", RedrawWindow, BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT));
            if (RedrawWindow_) RedrawWindow_(h, nullptr, nullptr, 0x0001 | 0x0002 | 0x0004 /* RDW_INVALIDATE | RDW_INTERNALPAINT | RDW_ERASE */);
            else invalidate(h);
            if (!ref.alive()) return o;
            UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
            if (NotifyWinEvent_) NotifyWinEvent_(0x800A /* EVENT_OBJECT_STATECHANGE */, h, -4 /* OBJID_CLIENT */, 0);
        }
        return o;
    }
    case 0x0400 + 17: return p->state;   /* PBM_GETSTATE */
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_progress_proc(void) { return (WNDPROC)progress_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_progress, (void *)progress_proc)
