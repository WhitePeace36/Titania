/*
 * comctl32: the up-down control (msctls_updown32) and CreateUpDownControl, classic look.
 *
 *  - Range (UDM_SETRANGE 16-bit, UDM_SETRANGE32; the default is 100..0, so "up" counts down until
 *    the application sets a range, as on Windows), position (UDM_SETPOS/UDM_SETPOS32 clamp and return
 *    the old position, UDM_GETPOS/UDM_GETPOS32 read the buddy first and report errors), base 10/16,
 *    acceleration table (UDM_SETACCEL/UDM_GETACCEL, default 0s:1, 2s:5, 5s:20), Unicode format.
 *  - Buddy (UDM_SETBUDDY, UDS_AUTOBUDDY takes the previous window in z-order): UDS_ALIGNLEFT/RIGHT
 *    place the control beside the buddy and shrink the buddy; UDS_SETBUDDYINT keeps the buddy's text
 *    (or a list box's selection) in sync, with thousands separators unless UDS_NOTHOUSANDS, "0x%08X"
 *    in base 16; UDS_ARROWKEYS subclasses the buddy so Up/Down and the wheel step the value.
 *  - Mouse: pressing an arrow steps once, then repeats (500 ms, then the acceleration table) while
 *    the pointer stays on it; UDS_WRAP wraps at the ends.
 *  - Every step asks the parent with UDN_DELTAPOS (non-zero refuses; the parent may change iDelta),
 *    then sends WM_VSCROLL (WM_HSCROLL with UDS_HORZ) SB_THUMBPOSITION; releasing the button sends
 *    SB_ENDSCROLL.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <vector>
#include <cwchar>

using namespace tt_ui;

namespace {

enum { UDS_WRAP = 1, UDS_SETBUDDYINT = 2, UDS_ALIGNRIGHT = 4, UDS_ALIGNLEFT = 8, UDS_AUTOBUDDY = 0x10, UDS_ARROWKEYS = 0x20, UDS_HORZ = 0x40,
       UDS_NOTHOUSANDS = 0x80, UDS_HOTTRACK = 0x100 };
enum { FLAG_INCR = 1, FLAG_DECR = 2, FLAG_MOUSEIN = 4, FLAG_PRESSED = 8 };
enum { TIMER_AUTOREPEAT = 1, TIMER_ACCEL = 2, TIMER_AUTOPRESS = 3 };
enum { BUDDY_UNKNOWN, BUDDY_LISTBOX, BUDDY_EDIT };
constexpr int UDN_DELTAPOS = -722, DEFAULT_WIDTH = 16, BUDDY_BORDER = 2, BUDDY_SPACER = 2;
struct UDACCEL_ { UINT nSec, nInc; };
struct NMUPDOWN_ { NMHDR_ hdr; int iPos, iDelta; };

struct updown : tt::ctl_base {
    HWND hwnd = nullptr, notify = nullptr, buddy = nullptr;
    int cur = 0, lo = 100, hi = 0, base = 10, buddy_type = BUDDY_UNKNOWN, flags = 0, accel_index = -1;
    bool buddy_int = false, unicode = true;
    std::vector<UDACCEL_> accel{ { 0, 1 }, { 2, 5 }, { 5, 20 } };
};

DWORD ud_style(updown *u) { return style_of(u->hwnd); }
/* base 16 compares unsigned (Win11 26100: -20 is inside -10..0, 7 is outside -10..INT_MAX and clamps to INT_MAX) */
template <class T> bool in_range(T lo, T hi, T v) { return hi > lo ? lo <= v && v <= hi : hi <= v && v <= lo; }
template <class T> T clamp_range(T lo, T hi, T v)
{
    if (in_range(lo, hi, v)) return v;
    if ((lo < hi && v < lo) || (lo > hi && v > lo)) return lo;
    return hi;
}
bool in_bounds(updown *u, int v) { return u->base == 16 ? in_range((unsigned)u->lo, (unsigned)u->hi, (unsigned)v) : in_range(u->lo, u->hi, v); }
int clamp_val(updown *u, int v)
{
    return u->base == 16 ? (int)clamp_range((unsigned)u->lo, (unsigned)u->hi, (unsigned)v) : clamp_range(u->lo, u->hi, v);
}
WCHAR thousand_sep()
{
    UI("kernel32", GetLocaleInfoW, int (WINAPI *)(DWORD, DWORD, WCHAR *, int));
    WCHAR s[4] = { ',' };
    if (GetLocaleInfoW_ && GetLocaleInfoW_(0x400 /* LOCALE_USER_DEFAULT */, 0xF /* LOCALE_STHOUSAND */, s, 4) > 0 && s[0]) return s[0];
    return ',';
}
bool has_buddy_border(updown *u) { return (ud_style(u) & (UDS_ALIGNLEFT | UDS_ALIGNRIGHT)) && u->buddy_type == BUDDY_EDIT; }

std::u16string buddy_text(HWND b)
{
    struct Buf64 { WCHAR s[64]; };
    tt::GuestScratch<Buf64> gb;
    if (!gb) return {};
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    LRESULT n = send(b, 0x000D /* WM_GETTEXT */, 64, (LPARAM)gb->s);
    if (n <= 0) return {};
    if (n > 63) n = 63;
    return std::u16string((const char16_t *)gb->s, (size_t)n);
}

bool get_buddy_int(updown *u)
{
    if (!u->buddy_int || !win_alive(u->buddy)) return false;
    int v;
    if (u->buddy_type == BUDDY_LISTBOX) {
        v = (int)send(u->buddy, 0x019F /* LB_GETCARETINDEX */, 0, 0);
        if (u->dead || v < 0) return false;
    } else {
        std::u16string t = buddy_text(u->buddy), clean;
        if (u->dead) return false;
        WCHAR sep = thousand_sep();
        for (char16_t c : t) if (c != sep) clean += c;
        if (clean.empty() || clean.size() > 30) return false;
        char buf[32]; size_t i = 0;
        for (char16_t c : clean) buf[i++] = c < 128 ? (char)c : '?';
        buf[i] = 0;
        char *end;
        long long lv = strtoll(buf, &end, u->base);   /* "0xFFFFFFEC" is -20 on i386 too */
        if (*end) return false;
        v = (int)lv;
        if (!in_bounds(u, v)) { u->cur = clamp_val(u, v); return false; }   /* Windows keeps the clamped value */
    }
    u->cur = v;
    return true;
}
bool set_buddy_int(updown *u)
{
    if (!u->buddy_int || !win_alive(u->buddy)) return false;
    if (u->buddy_type == BUDDY_LISTBOX) return send(u->buddy, 0x0186 /* LB_SETCURSEL */, (WPARAM)u->cur, 0) != -1;
    char txt[24];
    if (u->base == 16) snprintf(txt, sizeof txt, "0x%08X", (unsigned)u->cur); else snprintf(txt, sizeof txt, "%d", u->cur);
    std::u16string s;
    int len = (int)strlen(txt);
    if (u->base == 10 && !(ud_style(u) & UDS_NOTHOUSANDS) && len > 3) {
        int neg = txt[0] == '-', digits = len - neg;
        WCHAR sep = thousand_sep();
        if (neg) s += u'-';
        for (int i = 0; i < digits; i++) {
            if (i && (digits - i) % 3 == 0) s += (char16_t)sep;
            s += (char16_t)txt[neg + i];
        }
    } else for (int i = 0; i < len; i++) s += (char16_t)txt[i];
    if (ci_compare(buddy_text(u->buddy), s) == 0 || u->dead) return false;
    UI("user32", SetWindowTextW, BOOL (WINAPI *)(HWND, const WCHAR *));
    size_t bytes = (s.size() + 1u) * sizeof(WCHAR);
    WCHAR *gs = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!gs) return false;
    tt::UnwindUndo gs_u(gs, tt_heap_free);
    memcpy(gs, s.c_str(), bytes);
    BOOL ok = SetWindowTextW_(u->buddy, gs);
    gs_u.end();
    tt_heap_free(gs);
    return ok != FALSE;
}
bool offset_val(updown *u, int delta)
{
    if (!in_bounds(u, u->cur + delta)) {
        if (ud_style(u) & UDS_WRAP)
            delta += (delta < 0 ? -1 : 1) * (u->hi < u->lo ? -1 : 1) * (u->lo - u->hi) + (delta < 0 ? 1 : -1);
        else if ((u->hi > u->lo && u->cur + delta > u->hi) || (u->hi < u->lo && u->cur + delta < u->hi)) delta = u->hi - u->cur;
        else delta = u->lo - u->cur;
    }
    u->cur += delta;
    return delta != 0;
}
void do_action(updown *u, int delta, int action)
{
    delta *= (action & FLAG_INCR ? 1 : -1) * (u->hi < u->lo ? -1 : 1);
    if ((action & FLAG_INCR) && (action & FLAG_DECR)) delta = 0;
    NMUPDOWN_ nm = {};
    nm.iPos = u->cur; nm.iDelta = delta;
    nm.hdr.hwndFrom = u->hwnd; nm.hdr.idFrom = id_of(u->hwnd); nm.hdr.code = (UINT)UDN_DELTAPOS;
    LRESULT veto = send_struct(u->notify, 0x004E, nm.hdr.idFrom, &nm);
    if (u->dead) return;
    if (!veto && offset_val(u, nm.iDelta)) {
        set_buddy_int(u);
        if (u->dead) return;
    }
    send(u->notify, (ud_style(u) & UDS_HORZ) ? 0x0114 : 0x0115, (WPARAM)(DWORD)UI_MAKELONG(4 /* SB_THUMBPOSITION */, u->cur), (LPARAM)u->hwnd);
}

void arrow_rect(updown *u, RECT *r, int arrow)
{
    client_rect(u->hwnd, r);
    DWORD st = ud_style(u);
    if (has_buddy_border(u)) {
        if (st & UDS_ALIGNLEFT) r->left += BUDDY_BORDER; else r->right -= BUDDY_BORDER;
        r->top += BUDDY_BORDER; r->bottom -= BUDDY_BORDER;
    }
    if (win_alive(u->buddy)) { if (st & UDS_ALIGNLEFT) r->right -= BUDDY_SPACER; else if (st & UDS_ALIGNRIGHT) r->left += BUDDY_SPACER; }
    if (st & UDS_HORZ) { int s = (r->right - r->left) / 2; if (arrow & FLAG_INCR) r->left = r->right - s; else r->right = r->left + s; }
    else { int s = (r->bottom - r->top) / 2; if (arrow & FLAG_INCR) r->bottom = r->top + s; else r->top = r->bottom - s; }
}
int arrow_at(updown *u, POINT pt)
{
    RECT r;
    arrow_rect(u, &r, FLAG_INCR); if (pt_in(r, pt)) return FLAG_INCR;
    arrow_rect(u, &r, FLAG_DECR); if (pt_in(r, pt)) return FLAG_DECR;
    return 0;
}

void paint(updown *u, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(u->hwnd, &c);
    DWORD st = ud_style(u);
    g.fill(c, sysbrush(COLOR_BTNFACE));
    if (has_buddy_border(u)) {   /* continue the buddy's sunken edge around the arrows */
        RECT b = c;
        if (st & UDS_ALIGNLEFT) b.right += 2; else b.left -= 2;
        g.edge(b, 0x2 | 0x8 /* EDGE_SUNKEN */, 0xF);
    }
    bool dis = !enabled(u->hwnd);
    for (int a : { FLAG_INCR, FLAG_DECR }) {
        RECT r; arrow_rect(u, &r, a);
        bool pressed = (u->flags & FLAG_PRESSED) && (u->flags & a);
        UINT type = (st & UDS_HORZ) ? (a == FLAG_INCR ? 3 /* DFCS_SCROLLRIGHT */ : 2 /* DFCS_SCROLLLEFT */) : (a == FLAG_INCR ? 0 /* DFCS_SCROLLUP */ : 1 /* DFCS_SCROLLDOWN */);
        g.fctl(r, 3 /* DFC_SCROLL */, type | (pressed ? 0x200 /* DFCS_PUSHED */ : 0) | (dis ? 0x100 /* DFCS_INACTIVE */ : 0));
    }
}

bool cancel_mode(updown *u)
{
    if (!(u->flags & FLAG_PRESSED)) return false;
    u->flags &= ~FLAG_PRESSED;
    kill_timer(u->hwnd, TIMER_AUTOREPEAT); kill_timer(u->hwnd, TIMER_ACCEL); kill_timer(u->hwnd, TIMER_AUTOPRESS);
    if (get_capture() == u->hwnd) release_capture();
    if (u->dead) return true;
    invalidate(u->hwnd);
    return true;
}
LRESULT key_pressed(updown *u, WPARAM vk)
{
    int arrow = vk == 0x26 ? FLAG_INCR : vk == 0x28 ? FLAG_DECR : 0;
    if (!arrow) return 1;
    get_buddy_int(u);
    if (u->dead) return 0;
    u->flags = (u->flags & ~(FLAG_INCR | FLAG_DECR)) | FLAG_PRESSED | arrow;
    invalidate(u->hwnd);
    set_timer(u->hwnd, TIMER_AUTOPRESS, 250);
    do_action(u, u->accel.empty() ? 1 : (int)u->accel[0].nInc, arrow);
    return 0;
}
void wheel(updown *u, WPARAM wp)
{
    int d = (short)UI_HIWORD(wp) / 120;
    if (wp & (4 | 8) /* MK_SHIFT | MK_CONTROL */) return;
    if (d) { get_buddy_int(u); if (!u->dead) do_action(u, d < 0 ? -d : d, d > 0 ? FLAG_INCR : FLAG_DECR); }
}

/* the buddy's subclass for UDS_ARROWKEYS */
LRESULT WINAPI buddy_subclass(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    UI("comctl32", DefSubclassProc, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    HWND self = (HWND)ref;
    tt::CtlRef<updown> pin = tt::ctl_pin<updown>(self);
    updown *u = pin.get();
    if (u && m == 0x0100 /* WM_KEYDOWN */ && (wp == 0x26 || wp == 0x28) && enabled(self)) { key_pressed(u, wp); return 0; }
    if (u && m == 0x020A /* WM_MOUSEWHEEL */) { wheel(u, wp); return 0; }
    return DefSubclassProc_(h, m, wp, lp);
}
void reset_subclass(updown *u)
{
    if (!u->buddy) return;
    UI("comctl32", RemoveWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR));
    RemoveWindowSubclass_(u->buddy, (void *)buddy_subclass, 1);
}

HWND set_buddy(updown *u, HWND bud)
{
    HWND old = u->buddy;
    reset_subclass(u);
    if (!win_alive(bud)) bud = nullptr;
    u->buddy = bud;
    DWORD st = ud_style(u);
    if (bud) {
        u->buddy_type = BUDDY_UNKNOWN;
        UI("user32", GetClassNameW, int (WINAPI *)(HWND, WCHAR *, int));
        WCHAR cls[40];
        if (GetClassNameW_(bud, cls, 40)) {
            std::u16string c((const char16_t *)cls);
            if (!ci_compare(c, u"Edit")) u->buddy_type = BUDDY_EDIT;
            else if (!ci_compare(c, u"ListBox")) u->buddy_type = BUDDY_LISTBOX;
        }
        if (st & UDS_ARROWKEYS) {
            UI("comctl32", SetWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR, DWORD_PTR));
            SetWindowSubclass_(bud, (void *)buddy_subclass, 1, (DWORD_PTR)u->hwnd);
        }
        RECT br; window_rect(bud, &br);
        HWND bp = parent_of(bud);
        POINT o = { 0, 0 }; if (bp) client_to_screen(bp, &o);
        br.left -= o.x; br.right -= o.x; br.top -= o.y; br.bottom -= o.y;
        int x;
        if (st & UDS_ALIGNLEFT) { x = br.left; br.left += DEFAULT_WIDTH; }
        else if (st & UDS_ALIGNRIGHT) { br.right -= DEFAULT_WIDTH; x = br.right; }
        else return old;
        set_window_pos(bud, nullptr, br.left, br.top, br.right - br.left, br.bottom - br.top, 0x0010 | 0x0004);
        if (u->dead) return old;
        int w = DEFAULT_WIDTH;
        DWORD new_st = st, new_ex = exstyle_of(u->hwnd);
        if (has_buddy_border(u)) {
            if (st & UDS_ALIGNLEFT) w += BUDDY_BORDER; else x -= BUDDY_BORDER;
            new_st &= ~0x00800000u /* WS_BORDER */;
            new_ex &= ~0x00020200u /* WS_EX_CLIENTEDGE | WS_EX_STATICEDGE */;
        }
        set_long(u->hwnd, -16 /* GWL_STYLE */, (LONG)new_st);
        if (u->dead) return old;
        set_long(u->hwnd, -20 /* GWL_EXSTYLE */, (LONG)new_ex);
        if (u->dead) return old;
        set_window_pos(u->hwnd, nullptr, x, br.top, w, br.bottom - br.top, 0x0010 | 0x0020 | 0x0004 /* SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_NOZORDER */);
    }
    return old;
}

int get_pos(updown *u, BOOL *err, bool clamp)
{
    bool ok = get_buddy_int(u);
    if (u->dead) { if (err && tt_mem_writable(err, sizeof(BOOL))) *err = TRUE; return 0; }
    int v = u->cur;
    if (!in_bounds(u, v)) { if (clamp) v = clamp_val(u, v); ok = false; }
    if (err && tt_mem_writable(err, sizeof(BOOL))) *err = !ok;
    return v;
}
int set_pos(updown *u, int pos)
{
    int ret = u->cur;
    u->cur = clamp_val(u, pos);
    set_buddy_int(u);
    if (u->dead) return ret;
    UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
    if (NotifyWinEvent_) NotifyWinEvent_(0x800E /* EVENT_OBJECT_VALUECHANGE */, u->hwnd, -4 /* OBJID_CLIENT */, 0);
    return ret;   /* the old position as it was, even outside a range set since (Win11 26100) */
}

LRESULT WINAPI updown_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<updown> ref = tt::ctl_pin<updown>(h);
    updown *u = ref.get();
    if (!u && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {
        u = tt::ctl_attach<updown>(h);
        if (!u) return FALSE;
        ref = tt::ctl_pin<updown>(h);
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        u->hwnd = h; u->notify = has_cs ? cs.parent : parent_of(h);
        u->buddy_int = (has_cs ? (DWORD)cs.style : style_of(h)) & UDS_SETBUDDYINT;
        set_long(h, -16, (LONG)(style_of(h) & ~0x00800000u /* WS_BORDER */));
        if (!ref.alive()) return FALSE;
        return defproc(h, m, wp, lp);
    }
    case 0x0001: {   /* WM_CREATE */
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        bool uni = parent_unicode(h);
        if (!ref.alive()) return -1;
        u->unicode = uni;
        if (has_cs) {
            if (!(ud_style(u) & UDS_HORZ)) set_window_pos(h, nullptr, 0, 0, DEFAULT_WIDTH, cs.cy, 0x0200 | 0x0004 | 0x0002 /* SWP_NOOWNERZORDER | SWP_NOZORDER | SWP_NOMOVE */);
            else set_window_pos(h, nullptr, 0, 0, cs.cx, cs.cy <= 2 ? 0 : std::min(cs.cy, DEFAULT_WIDTH), 0x0200 | 0x0004 | 0x0002);
            if (!ref.alive()) return -1;
        }
        if (ud_style(u) & UDS_AUTOBUDDY) { UI("user32", GetWindow, HWND (WINAPI *)(HWND, UINT)); set_buddy(u, GetWindow_(h, 3 /* GW_HWNDPREV */)); }
        return 0;
    }
    case 0x0002: reset_subclass(u); return 0;   /* WM_DESTROY */
    case 0x0082: cancel_mode(u); tt::ctl_detach<updown>(h); return defproc(h, m, wp, lp);
    case 0x000A: if (!wp) { cancel_mode(u); if (!ref.alive()) return 0; } invalidate(h); return 0;   /* WM_ENABLE */
    case 0x0014: return 1;
    case 0x031A: invalidate(h); return 0;   /* WM_THEMECHANGED */
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(u, dc); }); return 0;
    case 0x0113: {   /* WM_TIMER */
        if (wp == TIMER_AUTOPRESS) { kill_timer(h, TIMER_AUTOPRESS); u->flags &= ~(FLAG_PRESSED | FLAG_INCR | FLAG_DECR); invalidate(h); return 0; }
        if (wp != TIMER_AUTOREPEAT && wp != TIMER_ACCEL) return 0;
        auto accel_delay_ms = [](UINT nsec) -> UINT {
            uint64_t ms = (uint64_t)nsec * 1000ull + 1ull;
            return ms > 0x7FFFFFFFull ? 0x7FFFFFFFu : (UINT)ms;
        };
        if (wp == TIMER_AUTOREPEAT) {
            kill_timer(h, TIMER_AUTOREPEAT);
            UINT delay;
            if (u->accel.empty()) { u->accel_index = -1; delay = 50; }
            else { u->accel_index = 0; delay = accel_delay_ms(u->accel[0].nSec); }
            set_timer(h, TIMER_ACCEL, delay);
        }
        if (u->flags & FLAG_MOUSEIN) {
            int step = (u->accel_index >= 0 && (size_t)u->accel_index < u->accel.size()) ? (int)u->accel[(size_t)u->accel_index].nInc : 1;
            do_action(u, step, u->flags & (FLAG_INCR | FLAG_DECR));
            if (!ref.alive()) return 0;
            if (u->accel_index >= 0 && (size_t)u->accel_index + 1 < u->accel.size()) {
                kill_timer(h, TIMER_ACCEL);
                u->accel_index++;
                set_timer(h, TIMER_ACCEL, accel_delay_ms(u->accel[(size_t)u->accel_index].nSec));
            }
        }
        return 0;
    }
    case 0x001F: return cancel_mode(u);   /* WM_CANCELMODE */
    case 0x0202:   /* WM_LBUTTONUP */
        if (get_capture() != h) return 0;
        if ((u->flags & FLAG_MOUSEIN) && (u->flags & (FLAG_INCR | FLAG_DECR))) {
            if (u->buddy_type == BUDDY_EDIT) {
                send(u->buddy, 0x00B1 /* EM_SETSEL */, 0, (LPARAM)(DWORD)UI_MAKELONG(0, -1));
                if (!ref.alive()) return 0;
            }
            send(u->notify, (ud_style(u) & UDS_HORZ) ? 0x0114 : 0x0115, (WPARAM)(DWORD)UI_MAKELONG(8 /* SB_ENDSCROLL */, u->cur), (LPARAM)h);
            if (!ref.alive()) return 0;
        }
        cancel_mode(u);
        return 0;
    case 0x0201: case 0x0200: case 0x02A3: {   /* WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_MOUSELEAVE */
        if (!enabled(h)) return 0;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int old = u->flags;
        int arrow = m == 0x02A3 ? 0 : arrow_at(u, pt);
        u->flags &= ~(FLAG_MOUSEIN | FLAG_INCR | FLAG_DECR);
        if (arrow) u->flags |= FLAG_MOUSEIN | arrow;
        else if (u->accel_index != -1) u->accel_index = u->accel.empty() ? -1 : 0;
        if (m == 0x0201) {
            if (u->buddy_type == BUDDY_EDIT) {
                set_focus(u->buddy);
                if (!ref.alive()) return 0;
            }
            if (u->flags & (FLAG_INCR | FLAG_DECR)) {
                get_buddy_int(u);
                if (!ref.alive()) return 0;
                set_capture(h);
                if (!ref.alive()) return 0;
                u->flags |= FLAG_PRESSED;
                invalidate(h);
                do_action(u, u->accel.empty() ? 1 : (int)u->accel[0].nInc, u->flags & (FLAG_INCR | FLAG_DECR));
                if (!ref.alive()) return 0;
                set_timer(h, TIMER_AUTOREPEAT, 500);
            }
        } else if (old != u->flags) invalidate(h);
        return 0;
    }
    case 0x020A: wheel(u, wp); return 0;
    case 0x0100: if ((ud_style(u) & UDS_ARROWKEYS) && enabled(h)) return key_pressed(u, wp); return 0;
    case 0x0400 + 108: {   /* UDM_GETACCEL */
        if (wp && lp) {
            size_t n = wp < u->accel.size() ? wp : u->accel.size();
            size_t bytes = 0;
            if (n && tt::checked_mul(n, sizeof(UDACCEL_), &bytes))
                (void)tt_poke_copy((void *)lp, u->accel.data(), bytes);
        }
        return (LRESULT)u->accel.size();
    }
    case 0x0400 + 107: {   /* UDM_SETACCEL */
        size_t bytes = 0;
        if (!wp || !lp || !tt::checked_mul((size_t)wp, sizeof(UDACCEL_), &bytes) ||
            !tt_mem_readable((const void *)lp, bytes))
            return FALSE;
        tt::TryBuf tmp;
        if (!tmp.resize(bytes) || !tt_peek_copy(tmp.data(), (const void *)lp, bytes))
            return FALSE;
        if (!tt::try_vec_grow(u->accel, (size_t)wp))
            return FALSE;
        const auto *src = reinterpret_cast<const UDACCEL_ *>(tmp.data());
        u->accel.assign(src, src + (size_t)wp);
        if (u->accel_index >= 0 && (size_t)u->accel_index >= u->accel.size())
            u->accel_index = (int)(u->accel.size() - 1);
        return TRUE;
    }
    case 0x0400 + 110: return u->base;   /* UDM_GETBASE */
    case 0x0400 + 109: {   /* UDM_SETBASE: 10 or 16, else 0 */
        if (wp != 10 && wp != 16) return 0;
        int o = u->base; u->base = (int)wp;
        if (o != u->base) set_buddy_int(u);
        return o;
    }
    case 0x0400 + 106: return (LRESULT)u->buddy;              /* UDM_GETBUDDY */
    case 0x0400 + 105: return (LRESULT)set_buddy(u, (HWND)wp); /* UDM_SETBUDDY */
    case 0x0400 + 104: { BOOL err; int p = get_pos(u, &err, true); return (LRESULT)(DWORD)UI_MAKELONG(p, err); }   /* UDM_GETPOS */
    case 0x0400 + 103: return set_pos(u, (short)UI_LOWORD(lp));   /* UDM_SETPOS */
    case 0x0400 + 102: return (LRESULT)(DWORD)UI_MAKELONG(u->hi, u->lo);   /* UDM_GETRANGE: LOWORD upper, HIWORD lower */
    case 0x0400 + 101: u->hi = (short)UI_LOWORD(lp); u->lo = (short)UI_HIWORD(lp); return 0;   /* UDM_SETRANGE */
    case 0x0400 + 112: if (wp) (void)tt_poke_copy((void *)wp, &u->lo, sizeof(int)); if (lp) (void)tt_poke_copy((void *)lp, &u->hi, sizeof(int)); return 0;    /* UDM_GETRANGE32 */
    case 0x0400 + 111: u->lo = (int)wp; u->hi = (int)lp; return 0;                         /* UDM_SETRANGE32 */
    case 0x0400 + 114: return get_pos(u, (BOOL *)lp, false);   /* UDM_GETPOS32: unlike UDM_GETPOS, Windows does not clamp to a range set later */
    case 0x0400 + 113: return set_pos(u, (int)lp);       /* UDM_SETPOS32 */
    case 0x2005: { bool o = u->unicode; u->unicode = wp != 0; return o; }
    case 0x2006: return u->unicode;
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_updown_proc(void) { return (WNDPROC)updown_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_updown, (void *)updown_proc)

static WINAPI HWND tt_CreateUpDownControl(DWORD style, int x, int y, int cx, int cy, HWND parent, int id, HINSTANCE inst, HWND buddy,
                                          int upper, int lower, int pos)
{
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    HWND h = CreateWindowExW_(0, (const WCHAR *)u"msctls_updown32", nullptr, style, x, y, cx, cy, parent, (HMENU)(INT_PTR)id, inst, nullptr);
    if (h) {
        if (buddy) send(h, 0x0400 + 105, (WPARAM)buddy, 0);
        send(h, 0x0400 + 101, 0, (LPARAM)(DWORD)UI_MAKELONG(upper, lower));
        send(h, 0x0400 + 103, 0, (LPARAM)(DWORD)UI_MAKELONG(pos, 0));
    }
    return h;
}

TT_EXPORTS("comctl32", comctl32_updown, TT_X(CreateUpDownControl), { "#16", (void *)tt_CreateUpDownControl })
