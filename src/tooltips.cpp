/*
 * comctl32: tooltips (tooltips_class32), classic look.
 *
 *  - Tools in both character sets (TTM_ADDTOOL / DELTOOL / NEWTOOLRECT / GETTOOLINFO / SETTOOLINFO
 *    / UPDATETIPTEXT / GETTEXT / ENUMTOOLS / GETCURRENTTOOL / GETTOOLCOUNT / HITTEST): a rectangle in
 *    a window or a whole window (TTF_IDISHWND); text as a string, a string resource or
 *    LPSTR_TEXTCALLBACK (TTN_GETDISPINFO in the tool window's character set, which may keep the
 *    answer with TTF_DI_SETITEM).
 *  - Showing: the owner relays its mouse messages (TTM_RELAYEVENT, or TTF_SUBCLASS subclasses the
 *    tool window). The tip appears after the initial delay below the pointer (TTF_CENTERTIP: centred
 *    below the tool), moves on to other tools after the reshow delay and hides after the autopop
 *    delay, on a click, or when the pointer leaves; TTN_SHOW (non-zero: the owner placed the tip)
 *    and TTN_POP go to the tool window. TTS_ALWAYSTIP shows tips for inactive windows too;
 *    TTM_ACTIVATE turns showing off and on.
 *  - Tracking tips (TTF_TRACK with TTM_TRACKACTIVATE / TTM_TRACKPOSITION, TTF_ABSOLUTE), TTM_POPUP,
 *    TTM_POP, TTM_UPDATE.
 *  - Delays (TTM_SETDELAYTIME / GETDELAYTIME; TTDT_AUTOMATIC derives them from the initial delay),
 *    colours, maximum width (word-wrapped multi-line tips), margins, title (TTM_SETTITLE /
 *    GETTITLE), TTM_GETBUBBLESIZE, TTM_ADJUSTRECT, TTM_WINDOWFROMPOINT.
 *  - The tip is a WS_POPUP | WS_BORDER window owned by the tooltip's owner; WM_NCHITTEST is
 *    HTTRANSPARENT over a TTF_TRANSPARENT tool.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include <new>
#include <vector>

using namespace tt_ui;

namespace {

enum { TTS_ALWAYSTIP = 1, TTS_NOPREFIX = 2, TTS_NOANIMATE = 0x10, TTS_NOFADE = 0x20, TTS_BALLOON = 0x40, TTS_CLOSE = 0x80 };
/* TTF_UNICODE: comctl32's own flag, set on tools whose window takes Unicode notifications (TTM_GETTOOLINFO reports it) */
enum { TTF_IDISHWND = 1, TTF_CENTERTIP = 2, TTF_RTLREADING = 4, TTF_SUBCLASS = 0x10, TTF_TRACK = 0x20, TTF_UNICODE = 0x40, TTF_ABSOLUTE = 0x80,
       TTF_TRANSPARENT = 0x100, TTF_PARSELINKS = 0x1000, TTF_DI_SETITEM = 0x8000 };
enum { TTDT_AUTOMATIC, TTDT_RESHOW, TTDT_AUTOPOP, TTDT_INITIAL };
enum { TTN_GETDISPINFOA = -520, TTN_GETDISPINFOW = -530, TTN_SHOW = -521, TTN_POP = -522 };
enum { TIMER_SHOW = 1, TIMER_HIDE = 2, TIMER_LEAVE = 3 };
constexpr int COLOR_INFOTEXT = 23, COLOR_INFOBK = 24;
/* TTTOOLINFOA/W: the same layout; V1 ends after lpszText, V2 after lParam */
struct TTTOOLINFO_ { UINT cbSize, uFlags; HWND hwnd; UINT_PTR uId; RECT rect; HINSTANCE hinst; void *lpszText; LPARAM lParam; void *lpReserved; };
constexpr UINT TTTOOLINFO_V1_SIZE = offsetof(TTTOOLINFO_, lParam), TTTOOLINFO_V2_SIZE = offsetof(TTTOOLINFO_, lpReserved);
struct TTHITTESTINFO_ { HWND hwnd; POINT pt; TTTOOLINFO_ ti; };
struct NMTTDISPINFOW_ { NMHDR_ hdr; void *lpszText; WCHAR szText[80]; HINSTANCE hinst; UINT uFlags; LPARAM lParam; };
struct NMTTDISPINFOA_ { NMHDR_ hdr; void *lpszText; char szText[80]; HINSTANCE hinst; UINT uFlags; LPARAM lParam; };
struct TTGETTITLE_ { DWORD dwSize; UINT uTitleBitmap, cch; WCHAR *pszTitle; };

struct tool {
    UINT flags = 0;
    HWND hwnd = nullptr;
    UINT_PTR id = 0;
    RECT rect = {};
    HINSTANCE hinst = nullptr;
    std::u16string text;
    void *res = nullptr;          /* LPSTR_TEXTCALLBACK or a resource id */
    LPARAM lparam = 0;
    bool unicode_notify = true;   /* the tool window's character set for TTN_GETDISPINFO */
    HWND subclassed = nullptr;    /* the window TTF_SUBCLASS hooked (flags may change later) */
    bool text_null = false;
};
struct tooltip : tt::ctl_base {
    HWND hwnd = nullptr;
    std::vector<tool> tools;
    /* what Windows' tool array holds past its end since the last TTM_ADDTOOL (TTM_DELTOOL moves the last tool into
     * the hole and leaves its old slot as it was): a TTM_ADDTOOL with a short cbSize keeps the bytes it does not copy */
    tool ghost;
    bool has_ghost = false;
    int current = -1, track = -1, hover = -1;   /* shown tool, tracking tool, tool under the pointer */
    bool active = true, tracking = false, shown = false;
    int delay[4] = { 0, 100, 5000, 500 };
    bool auto_delay = true;
    COLORREF bk = 0xFFFFFFFF, fg = 0xFFFFFFFF;
    int max_width = -1;
    RECT margin = {};
    bool v6 = false;   /* created under a comctl32 v6 activation context */
    HANDLE font = nullptr;
    std::u16string tip, title;
    UINT title_icon = 0;
    POINT track_pos = {};
    HWND last_hwnd = nullptr; POINT last_pt = {};
};

constexpr int PAD_X = 4, PAD_Y = 2;   /* text inset inside the border, as the classic tip */

int find_tool(tooltip *t, HWND hwnd, UINT_PTR id)
{
    for (size_t i = 0; i < t->tools.size(); i++) {
        const tool &x = t->tools[i];
        if (x.hwnd == hwnd && x.id == id) return (int)i;
        if ((x.flags & TTF_IDISHWND) && x.id == id && (HWND)id == hwnd) return (int)i;
    }
    return -1;
}
bool snap_toolinfo(const TTTOOLINFO_ *ti, TTTOOLINFO_ *out, bool *has_v2 = nullptr)
{
    if (has_v2) *has_v2 = false;
    if (!ti || !tt_peek_copy(out, ti, TTTOOLINFO_V1_SIZE)) return false;
    if (out->cbSize >= TTTOOLINFO_V2_SIZE &&
        tt_peek_copy((uint8_t *)out + TTTOOLINFO_V1_SIZE, (const uint8_t *)ti + TTTOOLINFO_V1_SIZE,
                     TTTOOLINFO_V2_SIZE - TTTOOLINFO_V1_SIZE)) {
        if (has_v2) *has_v2 = true;
    }
    return true;
}
int find_info(tooltip *t, const TTTOOLINFO_ *ti)
{
    TTTOOLINFO_ snap = {};
    if (!ti || !tt_peek_copy(&snap, ti, offsetof(TTTOOLINFO_, uId) + sizeof(ti->uId))) return -1;
    return find_tool(t, snap.hwnd, snap.uId);
}

std::u16string load_res(HINSTANCE inst, UINT id)
{
    UI("user32", LoadStringW, int (WINAPI *)(HINSTANCE, UINT, WCHAR *, int));
    WCHAR buf[1024]; buf[0] = 0;
    int n = LoadStringW_(inst, id, buf, 1024);
    return n > 0 ? std::u16string((const char16_t *)buf, (size_t)n) : u"";
}
bool is_res(const void *p) { return p && p != LPSTR_TEXTCALLBACK_ && (ULONG_PTR)p < 0x10000; }

void set_text(tool &x, const void *p, bool ansi)
{
    x.res = nullptr; x.text.clear(); x.text_null = (p == nullptr);
    if (p == LPSTR_TEXTCALLBACK_ || is_res(p)) x.res = (void *)p;
    else if (p) x.text = text_in(p, ansi);
}

/* the text for tool i, asking the tool window for callbacks */
std::u16string text_of(tooltip *t, int i)
{
    if (i < 0 || i >= (int)t->tools.size()) return {};
    if (is_res(t->tools[(size_t)i].res)) return load_res(t->tools[(size_t)i].hinst, (UINT)(ULONG_PTR)t->tools[(size_t)i].res);
    if (t->tools[(size_t)i].res != LPSTR_TEXTCALLBACK_) return t->tools[(size_t)i].text;
    HWND th = t->tools[(size_t)i].hwnd;
    UINT_PTR tid = t->tools[(size_t)i].id;
    HINSTANCE hinst = t->tools[(size_t)i].hinst;
    UINT flags = t->tools[(size_t)i].flags;
    LPARAM lparam = t->tools[(size_t)i].lparam;
    bool uni = t->tools[(size_t)i].unicode_notify;
    if (uni) {
        tt::GuestScratch<NMTTDISPINFOW_> di;
        if (!di) return {};
        tt::UnwindUndo di_u(di.heap ? (void *)di.get() : nullptr, tt_heap_free);
        di->hdr.hwndFrom = t->hwnd; di->hdr.idFrom = tid; di->hdr.code = (UINT)TTN_GETDISPINFOW;
        di->lpszText = di->szText; di->hinst = hinst; di->uFlags = flags; di->lParam = lparam;
        send(th, 0x004E, tid, (LPARAM)di.get());
        if (t->dead) return {};
        std::u16string s;
        if (is_res(di->lpszText)) s = load_res(di->hinst, (UINT)(ULONG_PTR)di->lpszText);
        else if (di->lpszText && di->lpszText != LPSTR_TEXTCALLBACK_) s = text_in(di->lpszText, false);
        if (di->uFlags & TTF_DI_SETITEM) {
            int idx = find_tool(t, th, tid);
            if (idx >= 0) { t->tools[(size_t)idx].res = nullptr; t->tools[(size_t)idx].text = s; }
        }
        return s;
    }
    tt::GuestScratch<NMTTDISPINFOA_> di;
    if (!di) return {};
    tt::UnwindUndo di_u(di.heap ? (void *)di.get() : nullptr, tt_heap_free);
    di->hdr.hwndFrom = t->hwnd; di->hdr.idFrom = tid; di->hdr.code = (UINT)TTN_GETDISPINFOA;
    di->lpszText = di->szText; di->hinst = hinst; di->uFlags = flags; di->lParam = lparam;
    send(th, 0x004E, tid, (LPARAM)di.get());
    if (t->dead) return {};
    std::u16string s;
    if (is_res(di->lpszText)) s = load_res(di->hinst, (UINT)(ULONG_PTR)di->lpszText);
    else if (di->lpszText && di->lpszText != LPSTR_TEXTCALLBACK_) s = text_in(di->lpszText, true);
    if (di->uFlags & TTF_DI_SETITEM) {
        int idx = find_tool(t, th, tid);
        if (idx >= 0) { t->tools[(size_t)idx].res = nullptr; t->tools[(size_t)idx].text = s; }
    }
    return s;
}

UINT draw_flags(tooltip *t)
{
    UINT f = 0x800 * !!(style_of(t->hwnd) & TTS_NOPREFIX);   /* DT_NOPREFIX */
    if (t->max_width >= 0) f |= 0x10;   /* DT_WORDBREAK */
    else f |= 0x20;                     /* DT_SINGLELINE */
    return f | 0x40;                    /* DT_EXPANDTABS */
}

SIZE text_size(tooltip *t, const std::u16string &s)
{
    window_dc d(t->hwnd, false);
    SIZE sz = { 0, 0 };
    if (!d.dc) return sz;
    gdi g(d.dc);
    HANDLE of = g.select(t->font ? t->font : default_font());
    RECT r = { 0, 0, t->max_width >= 0 ? t->max_width : 0x7FFF, 0 };
    g.text_rect(s.empty() ? std::u16string(u" ") : s, &r, draw_flags(t) | 0x400 /* DT_CALCRECT */);
    sz.cx = r.right - r.left; sz.cy = r.bottom - r.top;
    if (!t->title.empty()) {
        RECT tr = { 0, 0, 0x7FFF, 0 };
        g.text_rect(t->title, &tr, 0x20 | 0x400);
        if (tr.right > sz.cx) sz.cx = tr.right;
        sz.cy += tr.bottom + 2;
    }
    g.select(of);
    return sz;
}
/* the window size for the current text: text, padding, margins, the border */
SIZE bubble_size(tooltip *t, const std::u16string &s)
{
    SIZE ts = text_size(t, s);
    int b = 2 * metric(5 /* SM_CXBORDER */);
    return { ts.cx + 2 * PAD_X + t->margin.left + t->margin.right + b, ts.cy + 2 * PAD_Y + t->margin.top + t->margin.bottom + b };
}

void notify_tool(tooltip *t, int i, int code)
{
    if (i < 0 || i >= (int)t->tools.size()) return;
    HWND th = t->tools[(size_t)i].hwnd;
    UINT_PTR tid = t->tools[(size_t)i].id;
    NMHDR_ nm = {}; nm.hwndFrom = t->hwnd; nm.idFrom = tid; nm.code = (UINT)code;
    send_struct(th, 0x004E, nm.idFrom, &nm);
}

RECT tool_screen_rect(tooltip *t, int i)
{
    tool &x = t->tools[(size_t)i];
    RECT r;
    if (x.flags & TTF_IDISHWND) { window_rect((HWND)x.id, &r); return r; }
    r = x.rect;
    POINT a = { r.left, r.top }, b = { r.right, r.bottom };
    client_to_screen(x.hwnd, &a); client_to_screen(x.hwnd, &b);
    return { a.x, a.y, b.x, b.y };
}

void hide(tooltip *t)
{
    kill_timer(t->hwnd, TIMER_HIDE);
    kill_timer(t->hwnd, TIMER_LEAVE);
    if (!t->shown) return;
    int was = t->current;
    t->shown = false;
    t->current = -1;
    notify_tool(t, was, TTN_POP);
    if (t->dead) return;
    set_window_pos(t->hwnd, nullptr, 0, 0, 0, 0, 0x0080 | 0x0001 | 0x0002 | 0x0004 | 0x0010 /* SWP_HIDEWINDOW | NOSIZE | NOMOVE | NOZORDER | NOACTIVATE */);
}

struct BoxU16 {
    std::u16string *s;
    tt::UnwindUndo u;
    __attribute__((always_inline)) explicit BoxU16(std::u16string &&v)
        : s(new (std::nothrow) std::u16string(std::move(v))),
          u(s, [](void *p) { delete static_cast<std::u16string *>(p); }) {}
    __attribute__((always_inline)) ~BoxU16() { reset(); }
    __attribute__((always_inline)) void reset() { if (s) { u.end(); delete s; s = nullptr; } }
    BoxU16(const BoxU16 &) = delete;
    BoxU16 &operator=(const BoxU16 &) = delete;
};

void show(tooltip *t, int i, bool track)
{
    if (i < 0 || i >= (int)t->tools.size()) return;
    HWND th = t->tools[(size_t)i].hwnd;
    UINT_PTR tid = t->tools[(size_t)i].id;
    BoxU16 sp(text_of(t, i));
    if (t->dead || !sp.s || sp.s->empty()) return;
    i = find_tool(t, th, tid);
    if (i < 0) return;
    if (t->shown && t->current != i) {
        hide(t);
        if (t->dead) return;
        i = find_tool(t, th, tid);
        if (i < 0) return;
    }
    bool was_shown = t->shown && (style_of(t->hwnd) & 0x10000000u /* WS_VISIBLE */) != 0;
    bool text_changed = !was_shown || t->tip != *sp.s;
    t->tip = *sp.s;
    t->current = i;
    UINT xflags = t->tools[(size_t)i].flags;
    HWND xhwnd = t->tools[(size_t)i].hwnd;
    UINT_PTR xid = t->tools[(size_t)i].id;
    HWND bind_hwnd = xhwnd ? xhwnd : ((xflags & TTF_IDISHWND) ? (HWND)xid : nullptr);
    tt_user_bind_popup_parent(t->hwnd, bind_hwnd);
    SIZE sz = bubble_size(t, *sp.s);
    sp.reset();
    UINT show_flag = was_shown ? 0u : 0x0040u /* SWP_SHOWWINDOW */;
    NMHDR_ nm = {}; nm.hwndFrom = t->hwnd; nm.idFrom = xid; nm.code = (UINT)TTN_SHOW;
    LRESULT placed = send_struct(xhwnd, 0x004E, xid, &nm);
    if (t->dead) return;
    if (placed) {   /* the owner placed it */
        RECT wr; window_rect(t->hwnd, &wr);
        set_window_pos(t->hwnd, (HWND)-1 /* HWND_TOPMOST */, wr.left, wr.top, sz.cx, sz.cy, 0x0002 | 0x0010 | 0x0200 | show_flag /* NOMOVE | NOACTIVATE | NOOWNERZORDER */);
    } else {
        i = find_tool(t, th, tid);
        if (i < 0) return;
        xflags = t->tools[(size_t)i].flags;
        int x0, y0;
        if (track && (xflags & TTF_TRACK)) {
            x0 = t->track_pos.x; y0 = t->track_pos.y;
            if (xflags & TTF_CENTERTIP) { x0 -= sz.cx / 2; y0 -= sz.cy / 2; }
            if (!(xflags & TTF_ABSOLUTE)) {   /* keep off the tool */
                RECT tr = tool_screen_rect(t, i);
                if (x0 + sz.cx > tr.left && x0 < tr.right && y0 + sz.cy > tr.top && y0 < tr.bottom) x0 = tr.right;
            }
        } else if (xflags & TTF_CENTERTIP) {
            RECT tr = tool_screen_rect(t, i);
            x0 = (tr.left + tr.right - sz.cx) / 2; y0 = tr.bottom + 2;
        } else {
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
            POINT p = {};
            {
                tt::GuestScratch<POINT> pt;
                if (GetCursorPos_ && pt && GetCursorPos_(pt.get())) p = *pt.get();
            }
            x0 = p.x; y0 = p.y + 20;
        }
        set_window_pos(t->hwnd, (HWND)-1, x0, y0, sz.cx, sz.cy, 0x0010 | 0x0200 | show_flag /* NOACTIVATE | NOOWNERZORDER */);
    }
    if (t->dead) return;
    t->shown = true;
    if (text_changed) {
        invalidate(t->hwnd);
        update_window(t->hwnd);
        if (t->dead) return;
    }
    if (!track) set_timer(t->hwnd, TIMER_HIDE, (UINT)t->delay[TTDT_AUTOPOP]);
    set_timer(t->hwnd, TIMER_LEAVE, 100);
}

void paint(tooltip *t, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(t->hwnd, &c);
    g.fill_color(c, t->bk == 0xFFFFFFFF ? syscolor(COLOR_INFOBK) : t->bk);
    HANDLE of = g.select(t->font ? t->font : default_font());
    g.mode(1);
    g.fg(t->fg == 0xFFFFFFFF ? syscolor(COLOR_INFOTEXT) : t->fg);
    RECT r = { c.left + PAD_X + t->margin.left, c.top + PAD_Y + t->margin.top, c.right - PAD_X - t->margin.right, c.bottom - PAD_Y - t->margin.bottom };
    if (!t->title.empty()) {
        RECT tr = r;
        int h = g.text_rect(t->title, &tr, 0x20 | 0x400);
        g.text(t->title, r, 0x20);
        r.top += h + 2;
    }
    g.text(t->tip, r, draw_flags(t));
    g.select(of);
}

/* the tool under pt (screen coordinates) in window h */
int hit(tooltip *t, HWND h, POINT spt)
{
    for (size_t i = 0; i < t->tools.size(); i++) {
        tool &x = t->tools[i];
        if (x.flags & TTF_TRACK) continue;
        if (x.flags & TTF_IDISHWND) { if ((HWND)x.id == h) return (int)i; continue; }
        if (x.hwnd != h) continue;
        POINT p = spt; screen_to_client(h, &p);
        if (pt_in(x.rect, p)) return (int)i;
    }
    return -1;
}

bool window_active(HWND h)
{
    UI("user32", GetActiveWindow, HWND (WINAPI *)(void));
    UI("user32", GetAncestor, HWND (WINAPI *)(HWND, UINT));
    HWND a = GetActiveWindow_();
    return a && GetAncestor_(h, 2 /* GA_ROOT */) == a;
}

void relay(tooltip *t, const MSG *m)
{
    if (!m || !t->active || !tt_mem_readable(m, sizeof(*m))) return;
    switch (m->message) {
    case 0x0201: case 0x0204: case 0x0207: case 0x0202: case 0x0205: case 0x0208:   /* buttons pop the tip */
        kill_timer(t->hwnd, TIMER_SHOW);
        if (!t->tracking) { hide(t); if (t->dead) return; }
        t->hover = -1;
        return;
    case 0x0200: {   /* WM_MOUSEMOVE */
        if (!(style_of(t->hwnd) & TTS_ALWAYSTIP) && !window_active(m->hwnd)) return;
        POINT p = { (short)UI_LOWORD(m->lParam), (short)UI_HIWORD(m->lParam) };
        client_to_screen(m->hwnd, &p);
        int i = hit(t, m->hwnd, p);
        t->last_hwnd = m->hwnd; t->last_pt = p;
        if (i == t->hover) return;
        t->hover = i;
        kill_timer(t->hwnd, TIMER_SHOW);
        if (i < 0) { if (!t->tracking) hide(t); return; }
        set_timer(t->hwnd, TIMER_SHOW, (UINT)(t->shown ? t->delay[TTDT_RESHOW] : t->delay[TTDT_INITIAL]));
        return;
    }
    }
}

LRESULT WINAPI tool_subclass(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    UI("comctl32", DefSubclassProc, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    if ((m >= 0x0200 && m <= 0x0209) && win_alive((HWND)ref)) {
        MSG msg = {}; msg.hwnd = h; msg.message = m; msg.wParam = wp; msg.lParam = lp;
        send_struct((HWND)ref, 0x0400 + 7 /* TTM_RELAYEVENT */, 0, &msg);
    }
    return DefSubclassProc_(h, m, wp, lp);
}
void subclass_tool(tooltip *t, tool &x, bool on)
{
    HWND target = (x.flags & TTF_IDISHWND) ? (HWND)x.id : x.hwnd;
    if (on && target && !x.subclassed && (x.flags & TTF_SUBCLASS)) {
        UI("comctl32", SetWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR, DWORD_PTR));
        if (SetWindowSubclass_(target, (void *)tool_subclass, (UINT_PTR)t->hwnd, (DWORD_PTR)t->hwnd)) x.subclassed = target;
    } else if (!on && x.subclassed) {
        UI("comctl32", RemoveWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR));
        bool other = false;   /* another tool of this tooltip still relays through the same window */
        for (tool &o : t->tools) if (&o != &x && o.subclassed == x.subclassed) other = true;
        if (!other) RemoveWindowSubclass_(x.subclassed, (void *)tool_subclass, (UINT_PTR)t->hwnd);
        x.subclassed = nullptr;
    }
}

bool query_unicode(HWND h)
{
    if (!h) return true;
    LRESULT r = send(h, 0x0055 /* WM_NOTIFYFORMAT */, 0, 3 /* NF_QUERY */);
    if (r == 1) return false;
    if (r == 2) return true;
    tt_window *w = tt_window_get(h);
    return !w || w->unicode;
}

LRESULT add_tool(tooltip *t, const TTTOOLINFO_ *ti, bool ansi)
{
    TTTOOLINFO_ snap = {};
    bool has_v2 = false;
    if (!snap_toolinfo(ti, &snap, &has_v2)) return FALSE;
    UINT cb = snap.cbSize;
    size_t max_sz = t->v6 ? sizeof(TTTOOLINFO_) : TTTOOLINFO_V2_SIZE;
    if (!ansi && cb > max_sz) return FALSE;
    /* Windows copies cbSize bytes over the new slot (Win11 26100: cbSize 12 leaves uId, rect, ... as the slot had them)
     * and always takes lpszText. The A message thunks to a W struct first: every V1 field, lParam from V2 on. */
    tool x = t->has_ghost ? t->ghost : tool();
    t->has_ghost = false;
    TTTOOLINFO_ c = {};
    c.uFlags = x.flags; c.hwnd = x.hwnd; c.uId = x.id; c.rect = x.rect; c.hinst = x.hinst; c.lParam = x.lparam;
    size_t n = ansi ? (cb <= TTTOOLINFO_V1_SIZE ? TTTOOLINFO_V1_SIZE : TTTOOLINFO_V2_SIZE)
                    : std::min<size_t>(cb, TTTOOLINFO_V2_SIZE);
    if (n > TTTOOLINFO_V1_SIZE && !has_v2) n = TTTOOLINFO_V1_SIZE;
    void *lpsz_text = snap.lpszText;
    memcpy(&c, &snap, n);
    x = tool();
    x.flags = c.uFlags; x.hwnd = c.hwnd; x.id = c.uId; x.rect = c.rect; x.hinst = c.hinst; x.lparam = c.lParam;
    set_text(x, lpsz_text, ansi);
    x.unicode_notify = query_unicode(x.hwnd);
    if (t->dead) return FALSE;
    if (x.unicode_notify) x.flags |= TTF_UNICODE;
    t->tools.push_back(x);
    subclass_tool(t, t->tools.back(), true);
    return TRUE;
}

void fill_info(tooltip *t, int i, TTTOOLINFO_ *ti, UINT cb, bool ansi, bool with_text)
{
    TTTOOLINFO_ out = {};
    if (!ti || !tt_peek_copy(&out, ti, TTTOOLINFO_V1_SIZE)) return;
    bool want_v2 = (cb >= TTTOOLINFO_V2_SIZE) && tt_mem_writable(ti, TTTOOLINFO_V2_SIZE);
    if (want_v2 && !tt_peek_copy((uint8_t *)&out + TTTOOLINFO_V1_SIZE, (const uint8_t *)ti + TTTOOLINFO_V1_SIZE,
                                 TTTOOLINFO_V2_SIZE - TTTOOLINFO_V1_SIZE))
        want_v2 = false;
    void *orig_text_buf = out.lpszText;
    tool &x = t->tools[(size_t)i];
    out.uFlags = x.flags; out.hwnd = x.hwnd; out.uId = x.id; out.rect = x.rect; out.hinst = x.hinst;
    if (want_v2) out.lParam = x.lparam;
    if (x.res) out.lpszText = x.res;
    else if (x.text_null) out.lpszText = nullptr;
    if (!tt_poke_copy(ti, &out, want_v2 ? TTTOOLINFO_V2_SIZE : TTTOOLINFO_V1_SIZE)) return;
    if (!x.res && !x.text_null && with_text && orig_text_buf)
        text_out(x.text, orig_text_buf, ansi ? 81 : (int)x.text.size() + 1, ansi);
}

void del_tool(tooltip *t, int i)
{
    if (i < 0 || i >= (int)t->tools.size()) return;
    if (t->current == i) {
        HWND th = t->tools[(size_t)i].hwnd;
        UINT_PTR tid = t->tools[(size_t)i].id;
        hide(t);
        if (t->dead) return;
        i = find_tool(t, th, tid);
        if (i < 0) return;
    }
    subclass_tool(t, t->tools[(size_t)i], false);
    /* Windows moves the last tool into the hole; its old slot keeps its contents (ghost) */
    int last = (int)t->tools.size() - 1;
    tool old = t->tools[(size_t)last];
    old.subclassed = nullptr;
    if (i != last) t->tools[(size_t)i] = std::move(t->tools[(size_t)last]);
    t->tools.pop_back();
    t->ghost = std::move(old); t->has_ghost = true;
    auto fix = [i, last](int &v) { if (v == i) v = -1; else if (v == last) v = i; };
    fix(t->current); fix(t->track); fix(t->hover);
}

void set_delay(tooltip *t, WPARAM which, int v)
{
    UI("user32", GetDoubleClickTime, UINT (WINAPI *)(void));
    switch (which) {
    case TTDT_AUTOMATIC: {
        int base = v < 0 ? (int)GetDoubleClickTime_() : v;
        t->delay[TTDT_INITIAL] = base; t->delay[TTDT_RESHOW] = base / 5; t->delay[TTDT_AUTOPOP] = base * 10;
        t->auto_delay = v < 0;
        break;
    }
    case TTDT_RESHOW: t->delay[TTDT_RESHOW] = v < 0 ? (int)GetDoubleClickTime_() / 5 : v; break;
    case TTDT_AUTOPOP: t->delay[TTDT_AUTOPOP] = v < 0 ? (int)GetDoubleClickTime_() * 10 : v; break;
    case TTDT_INITIAL: t->delay[TTDT_INITIAL] = v < 0 ? (int)GetDoubleClickTime_() : v; break;
    }
}

LRESULT WINAPI tooltip_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<tooltip> ref = tt::ctl_pin<tooltip>(h);
    tooltip *t = ref.get();
    if (!t && m != 0x0081) return defproc(h, m, wp, lp);
    bool ansi = false;
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE: always a bordered popup tool window */
        t = tt::ctl_attach<tooltip>(h);
        if (!t) return FALSE;
        ref = tt::ctl_pin<tooltip>(h);
        t->hwnd = h;
        t->v6 = comctl_v6_active();
        DWORD orig_st = style_of(h);
        DWORD new_st = (orig_st & ~(0x40000000u /* WS_CHILD */ | 0x01000000u /* WS_MAXIMIZE */ | 0x00800000u /* WS_BORDER */ | 0x00400000u /* WS_DLGFRAME */))
                     | 0x80000000u /* WS_POPUP */ | 0x04000000u /* WS_CLIPSIBLINGS */
                     | (!t->v6 && !(orig_st & TTS_BALLOON) ? 0x00800000u /* WS_BORDER */ : 0u);
        set_long(h, -16, (LONG)new_st);
        if (!ref.alive()) return FALSE;
        set_long(h, -20, (LONG)(exstyle_of(h) | 0x80 /* WS_EX_TOOLWINDOW */));
        if (!ref.alive()) return FALSE;
        set_delay(t, TTDT_AUTOMATIC, -1);
        return defproc(h, m, wp, lp);
    }
    case 0x0082: {
        kill_timer(h, TIMER_SHOW); kill_timer(h, TIMER_HIDE); kill_timer(h, TIMER_LEAVE);
        for (tool &x : t->tools) subclass_tool(t, x, false);
        tt::ctl_detach<tooltip>(h);
        return defproc(h, m, wp, lp);
    }
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(t, dc); }); return 0;
    case 0x0030: t->font = (HANDLE)wp; if (t->shown) invalidate(h); return 0;
    case 0x0031: return (LRESULT)t->font;
    case 0x0084:   /* WM_NCHITTEST */
        if (t->current >= 0 && t->current < (int)t->tools.size() && (t->tools[(size_t)t->current].flags & TTF_TRANSPARENT)) return -1;
        return defproc(h, m, wp, lp);
    case 0x0021: return 3;   /* WM_MOUSEACTIVATE: MA_NOACTIVATE */
    case 0x0200: case 0x0201: case 0x0204: hide(t); return 0;   /* the pointer reached the tip */
    case 0x001F: kill_timer(h, TIMER_SHOW); t->hover = -1; t->tracking = false; hide(t); return 0;   /* WM_CANCELMODE */
    case 0x0113:   /* WM_TIMER */
        if (wp == TIMER_SHOW) { kill_timer(h, TIMER_SHOW); if (t->hover >= 0 && t->active) show(t, t->hover, false); }
        else if (wp == TIMER_HIDE) { if (!t->tracking) hide(t); }
        else if (wp == TIMER_LEAVE && !t->tracking && t->current >= 0) {   /* hide when the pointer left the tool */
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *)); UI("user32", WindowFromPoint, HWND (WINAPI *)(POINT));
            POINT p = {};
            {
                tt::GuestScratch<POINT> pt;
                if (GetCursorPos_ && pt && GetCursorPos_(pt.get())) p = *pt.get();
            }
            HWND under = WindowFromPoint_(p);
            if (!ref.alive()) return 0;
            if (under != h && hit(t, under, p) != t->current) { t->hover = -1; hide(t); }
        }
        return 0;
    case 0x0400 + 1:   /* TTM_ACTIVATE */
        t->active = wp != 0;
        if (!t->active) { kill_timer(h, TIMER_SHOW); hide(t); }
        return 0;
    case 0x0400 + 3: set_delay(t, wp, (short)UI_LOWORD(lp)); return 0;   /* TTM_SETDELAYTIME */
    case 0x0400 + 21: return wp <= 3 ? t->delay[wp == TTDT_AUTOMATIC ? (WPARAM)TTDT_INITIAL : wp] : -1;   /* TTM_GETDELAYTIME */
    case 0x0400 + 4: ansi = true; [[fallthrough]];
    case 0x0400 + 50: return add_tool(t, (const TTTOOLINFO_ *)lp, ansi);   /* TTM_ADDTOOLA/W */
    case 0x0400 + 5: case 0x0400 + 51: {   /* TTM_DELTOOLA/W */
        TTTOOLINFO_ snap = {};
        if (!snap_toolinfo((const TTTOOLINFO_ *)lp, &snap)) return 0;
        size_t max_sz = t->v6 ? sizeof(TTTOOLINFO_) : TTTOOLINFO_V2_SIZE;
        if (m == 0x0400 + 51 && snap.cbSize > max_sz) return 0;
        del_tool(t, find_tool(t, snap.hwnd, snap.uId));
        return 0;
    }
    case 0x0400 + 6: case 0x0400 + 52: {   /* TTM_NEWTOOLRECTA/W */
        TTTOOLINFO_ snap = {};
        if (!snap_toolinfo((const TTTOOLINFO_ *)lp, &snap)) return 0;
        int i = snap.cbSize >= TTTOOLINFO_V1_SIZE ? find_tool(t, snap.hwnd, snap.uId) : -1;
        if (i >= 0) t->tools[(size_t)i].rect = snap.rect;
        return 0;
    }
    case 0x0400 + 7: relay(t, (const MSG *)lp); return 0;   /* TTM_RELAYEVENT */
    case 0x0400 + 8: ansi = true; [[fallthrough]];
    case 0x0400 + 53: {   /* TTM_GETTOOLINFOA/W */
        TTTOOLINFO_ *ti = (TTTOOLINFO_ *)lp;
        TTTOOLINFO_ snap = {};
        if (!snap_toolinfo(ti, &snap)) return FALSE;
        UINT cb = snap.cbSize;
        if (cb > sizeof(TTTOOLINFO_)) return FALSE;
        size_t max_sz = t->v6 ? sizeof(TTTOOLINFO_) : TTTOOLINFO_V2_SIZE;
        if (!ansi && cb > max_sz) return FALSE;
        int i = find_tool(t, snap.hwnd, snap.uId);
        if (i < 0) return FALSE;
        if (cb >= TTTOOLINFO_V1_SIZE) fill_info(t, i, ti, cb, ansi, true);   /* a short one: TRUE, nothing filled (Win11) */
        if (ansi && cb > max_sz) return FALSE;   /* v5 TTM_GETTOOLINFOA with V3 cbSize fills fields and returns FALSE (Win11) */
        return TRUE;
    }
    case 0x0400 + 9: ansi = true; [[fallthrough]];
    case 0x0400 + 54: {   /* TTM_SETTOOLINFOA/W */
        TTTOOLINFO_ snap = {};
        bool has_v2 = false;
        if (!snap_toolinfo((const TTTOOLINFO_ *)lp, &snap, &has_v2)) return 0;
        if (snap.cbSize < TTTOOLINFO_V1_SIZE) return 0;
        int i = find_tool(t, snap.hwnd, snap.uId);
        if (i < 0) return 0;
        tool &x = t->tools[(size_t)i];
        /* only the fields change: TTF_SUBCLASS neither subclasses nor unsubclasses here (Windows; DELTOOL undoes it) */
        x.flags = snap.uFlags | (x.unicode_notify ? (UINT)TTF_UNICODE : 0u); x.rect = snap.rect; x.hinst = snap.hinst;
        if (has_v2) x.lparam = snap.lParam;
        set_text(x, snap.lpszText, ansi);
        if (t->current == i && t->shown) show(t, i, t->tracking);
        return 0;
    }
    case 0x0400 + 10: ansi = true; [[fallthrough]];
    case 0x0400 + 55: {   /* TTM_HITTESTA/W */
        TTHITTESTINFO_ *hi = (TTHITTESTINFO_ *)lp;
        TTHITTESTINFO_ hsnap = {};
        if (!hi || !tt_peek_copy(&hsnap, hi, offsetof(TTHITTESTINFO_, ti) + sizeof(UINT))) return FALSE;
        POINT p = hsnap.pt; client_to_screen(hsnap.hwnd, &p);
        int i = hit(t, hsnap.hwnd, p);
        if (i < 0) return FALSE;
        if (hsnap.ti.cbSize >= TTTOOLINFO_V1_SIZE) fill_info(t, i, &hi->ti, hsnap.ti.cbSize, ansi, false);
        return TRUE;
    }
    case 0x0400 + 11: ansi = true; [[fallthrough]];
    case 0x0400 + 56: {   /* TTM_GETTEXTA/W: wParam is the buffer size in characters (comctl32 6) */
        TTTOOLINFO_ snap = {};
        if (!snap_toolinfo((const TTTOOLINFO_ *)lp, &snap) || !snap.lpszText) return 0;
        void *out_buf = snap.lpszText;
        int i = find_tool(t, snap.hwnd, snap.uId);
        if (i < 0) return 0;
        std::u16string s = text_of(t, i);
        if (!ref.alive()) return 0;
        if (!(style_of(h) & TTS_NOPREFIX)) {
            size_t tab = s.find(u'\t');
            if (tab != std::u16string::npos) s.resize(tab);
        }
        int n = wp ? (int)wp : (ansi ? 81 : (int)s.size() + 1);
        if (n <= 0) return 0;
        size_t need = 0;
        if (ansi) {
            tt::A8 a((const WCHAR *)s.c_str());
            if (!a.c_str()) return 0;
            need = std::min<size_t>(strlen(a.c_str()), (size_t)(n - 1)) + 1;
        } else {
            need = (std::min<size_t>(s.size(), (size_t)(n - 1)) + 1) * sizeof(WCHAR);
        }
        if (!tt_mem_writable(out_buf, need)) return 0;
        text_out(s, out_buf, n, ansi);
        return 0;
    }
    case 0x0400 + 12: ansi = true; [[fallthrough]];
    case 0x0400 + 57: {   /* TTM_UPDATETIPTEXTA/W */
        TTTOOLINFO_ snap = {};
        if (!snap_toolinfo((const TTTOOLINFO_ *)lp, &snap) || snap.cbSize < TTTOOLINFO_V1_SIZE) return 0;
        int i = find_tool(t, snap.hwnd, snap.uId);
        if (i < 0) return 0;
        tool &x = t->tools[(size_t)i];
        x.hinst = snap.hinst;
        set_text(x, snap.lpszText, ansi);
        if (t->current == i && t->shown) show(t, i, t->tracking);
        return 0;
    }
    case 0x0400 + 13: return (LRESULT)t->tools.size();   /* TTM_GETTOOLCOUNT */
    case 0x0400 + 14: ansi = true; [[fallthrough]];
    case 0x0400 + 58: {   /* TTM_ENUMTOOLSA/W */
        TTTOOLINFO_ *ti = (TTTOOLINFO_ *)lp;
        UINT cb = 0;
        if (!ti || wp >= t->tools.size() || !tt_peek_copy(&cb, &ti->cbSize, sizeof cb)) return FALSE;
        if (cb >= TTTOOLINFO_V1_SIZE) fill_info(t, (int)wp, ti, cb, ansi, true);   /* a short one: TRUE, nothing filled (Win11) */
        return TRUE;
    }
    case 0x0400 + 15: ansi = true; [[fallthrough]];
    case 0x0400 + 59: {   /* TTM_GETCURRENTTOOLA/W */
        int i = t->shown ? t->current : -1;
        if (i < 0) return FALSE;
        TTTOOLINFO_ *ti = (TTTOOLINFO_ *)lp;
        UINT cb = 0;
        if (ti && tt_peek_copy(&cb, &ti->cbSize, sizeof cb) && cb >= TTTOOLINFO_V1_SIZE)
            fill_info(t, i, ti, cb, ansi, true);
        return TRUE;
    }
    case 0x0400 + 16: { UI("user32", WindowFromPoint, HWND (WINAPI *)(POINT)); POINT pt = {}; return (lp && tt_peek_copy(&pt, (const void *)lp, sizeof(pt))) ? (LRESULT)WindowFromPoint_(pt) : 0; }   /* TTM_WINDOWFROMPOINT */
    case 0x0400 + 17: {   /* TTM_TRACKACTIVATE */
        if (wp) {
            const TTTOOLINFO_ *ti = (const TTTOOLINFO_ *)lp;
            int i = find_info(t, ti);
            if (i < 0) return 0;
            t->track = i; t->tracking = true;
            show(t, i, true);
        } else {
            t->tracking = false; t->track = -1;
            hide(t);
        }
        return 0;
    }
    case 0x0400 + 18:   /* TTM_TRACKPOSITION */
        t->track_pos = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        if (t->tracking && t->track >= 0) show(t, t->track, true);
        return 0;
    case 0x0400 + 19: t->bk = (COLORREF)wp; if (t->shown) invalidate(h); return 0;   /* TTM_SETTIPBKCOLOR */
    case 0x0400 + 20: t->fg = (COLORREF)wp; if (t->shown) invalidate(h); return 0;   /* TTM_SETTIPTEXTCOLOR */
    case 0x0400 + 22: return t->bk == 0xFFFFFFFF ? syscolor(COLOR_INFOBK) : t->bk;   /* TTM_GETTIPBKCOLOR */
    case 0x0400 + 23: return t->fg == 0xFFFFFFFF ? syscolor(COLOR_INFOTEXT) : t->fg; /* TTM_GETTIPTEXTCOLOR */
    case 0x0400 + 24: { int o = t->max_width; t->max_width = (int)lp; return o; }   /* TTM_SETMAXTIPWIDTH */
    case 0x0400 + 25: return t->max_width;                                          /* TTM_GETMAXTIPWIDTH */
    case 0x0400 + 26: { RECT mr = {}; if (lp && tt_peek_copy(&mr, (const void *)lp, sizeof(mr))) t->margin = mr; return 0; }   /* TTM_SETMARGIN */
    case 0x0400 + 27: if (lp) (void)tt_poke_copy((void *)lp, &t->margin, sizeof(t->margin)); return 0;                         /* TTM_GETMARGIN */
    case 0x0400 + 28: kill_timer(h, TIMER_SHOW); t->hover = -1; hide(t); return 0;  /* TTM_POP */
    case 0x0400 + 29: if (t->shown && t->current >= 0) { show(t, t->current, t->tracking); if (ref.alive()) { invalidate(h); update_window(h); } } return 0;   /* TTM_UPDATE */
    case 0x0400 + 30: {   /* TTM_GETBUBBLESIZE */
        const TTTOOLINFO_ *ti = (const TTTOOLINFO_ *)lp;
        int i = find_info(t, ti);
        if (i < 0) return 0;
        std::u16string txt = text_of(t, i);
        if (!ref.alive()) return 0;
        SIZE s = bubble_size(t, txt);
        return (LRESULT)(DWORD)UI_MAKELONG(s.cx, s.cy);
    }
    case 0x0400 + 31: {   /* TTM_ADJUSTRECT: TRUE text -> window rectangle */
        RECT *r = (RECT *)lp;
        if (!r || !tt_mem_writable(r, sizeof *r)) return FALSE;
        int dx = PAD_X + metric(5), dy = PAD_Y + metric(6);
        if (style_of(h) & TTS_BALLOON) { dx += 8; dy += 8; }
        if (!t->v6) {   /* v6 leaves TTM_SETMARGIN and title out (only v5 adjusts for them) */
            const RECT &mg = t->margin;
            if (wp) { r->left -= mg.left; r->right += mg.right; r->top -= mg.top; r->bottom += mg.bottom; }
            else { r->left += mg.left; r->right -= mg.right; r->top += mg.top; r->bottom -= mg.bottom; }
            if (!t->title.empty()) { dx += 6; dy += 16; }
        }
        if (wp) { r->left -= dx; r->right += dx; r->top -= dy; r->bottom += dy; }
        else { r->left += dx; r->right -= dx; r->top += dy; r->bottom -= dy; }
        return TRUE;
    }
    case 0x0400 + 32: ansi = true; [[fallthrough]];
    case 0x0400 + 33:   /* TTM_SETTITLEA/W: wParam the icon (TTI_*), lParam the title */
        t->title_icon = (UINT)wp;
        t->title = text_in((const void *)lp, ansi);
        if (t->shown) invalidate(h);
        return TRUE;
    case 0x0400 + 34: {   /* TTM_POPUP: the tool under the pointer, now */
        int i = t->hover >= 0 ? t->hover : t->current;
        if (i >= 0) show(t, i, false);
        return 0;
    }
    case 0x0400 + 35: {   /* TTM_GETTITLE */
        TTGETTITLE_ *g = (TTGETTITLE_ *)lp;
        if (!g || !tt_mem_writable(g, sizeof(*g))) return 0;
        TTGETTITLE_ snap = {};
        memcpy(&snap, g, sizeof(snap));
        g->uTitleBitmap = t->title_icon;
        if (snap.pszTitle && snap.cch) {
            UINT cch = snap.cch > (UINT)INT_MAX ? (UINT)INT_MAX : snap.cch;
            size_t need = (std::min<size_t>(t->title.size(), (size_t)(cch - 1)) + 1) * sizeof(WCHAR);
            if (tt_mem_writable(snap.pszTitle, need))
                text_out(t->title, snap.pszTitle, (int)cch, false);
        }
        return 0;
    }
    case 0x200B: return 0;   /* TTM_SETWINDOWTHEME */
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_tooltip_proc(void) { return (WNDPROC)tooltip_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_tooltips, (void *)tooltip_proc)
