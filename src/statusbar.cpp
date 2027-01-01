/*
 * comctl32: the status bar (msctls_statusbar32), classic look, and CreateStatusWindow /
 * DrawStatusText.
 *
 *  - Parts (SB_SETPARTS / SB_GETPARTS: right edges, -1 to the end), per-part text in both
 *    character sets with the SBT_* drawing types (SB_SETTEXT / SB_GETTEXT / SB_GETTEXTLENGTH return
 *    MAKELONG(length, type); SBT_OWNERDRAW parts keep the caller's value and get WM_DRAWITEM), tabs
 *    centre or right-align the text, icons, simple mode (SB_SIMPLE with SBN_SIMPLEMODECHANGE, part
 *    SB_SIMPLEID), SB_GETRECT, borders, minimum height, background colour.
 *  - The bar keeps itself at the bottom of its parent across the parent's width when it gets WM_SIZE
 *    (unless CCS_NORESIZE), with its height from the font, and offers a size grip (SBARS_SIZEGRIP:
 *    WM_NCHITTEST gives HTBOTTOMRIGHT there).
 *  - Mouse: NM_CLICK / NM_DBLCLK / NM_RCLICK / NM_RDBLCLK with NMMOUSE (the part under the pointer).
 *  - WM_SETTEXT / WM_GETTEXT work on part 0.
 *  - SBT_TOOLTIPS creates a tooltip window (NM_TOOLTIPSCREATED) and keeps one tool per part.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/guest_probe.h"
#include <vector>

using namespace tt_ui;

namespace {

enum { SBT_NOBORDERS = 0x100, SBT_POPOUT = 0x200, SBT_RTLREADING = 0x400, SBT_NOTABPARSING = 0x800, SBT_OWNERDRAW = 0x1000 };
enum { SBARS_SIZEGRIP = 0x100, SBT_TOOLTIPS = 0x800, CCS_TOP = 1, CCS_NOMOVEY = 2, CCS_BOTTOM = 3, CCS_NORESIZE = 4, CCS_NOPARENTALIGN = 8 };
constexpr int SB_SIMPLEID = 0xFF;
enum { NM_CLICK = -2, NM_DBLCLK = -3, NM_RCLICK = -5, NM_RDBLCLK = -6, NM_TOOLTIPSCREATED = -19, SBN_SIMPLEMODECHANGE = -880 };

struct part {
    int x = -1;
    RECT bound = {};
    std::u16string text;
    LPARAM owner_data = 0;   /* SBT_OWNERDRAW: the caller's value */
    WORD type = 0;
    HANDLE icon = nullptr;
};
struct statusbar : tt::ctl_base {
    HWND hwnd = nullptr, notify = nullptr, tips = nullptr;
    std::vector<part> parts;
    part simple_part;
    bool simple = false, unicode = true;
    int hborder = 0, vborder = 2, gap = 2, min_height = 0, height = 0;
    HANDLE font = nullptr;
    COLORREF bk = CLR_DEFAULT_;
};
struct NMMOUSE_ { NMHDR_ hdr; DWORD_PTR dwItemSpec, dwItemData; POINT pt; LPARAM dwHitInfo; };
struct NMTOOLTIPSCREATED_ { NMHDR_ hdr; HWND hwndToolTips; };
struct DRAWITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; };
struct TTTOOLINFOW_ { UINT cbSize, uFlags; HWND hwnd; UINT_PTR uId; RECT rect; HINSTANCE hinst; void *lpszText; LPARAM lParam; };

int compute_height(statusbar *s)
{
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    window_dc d(s->hwnd, false);
    TEXTMETRICW_ tm = {};
    if (d.dc) { gdi g(d.dc); HANDLE o = g.select(s->font ? s->font : default_font()); GetTextMetricsW_(d.dc, &tm); g.select(o); }
    if (tm.tmHeight <= 0) tm.tmHeight = 16;
    int margin = tm.tmInternalLeading ? tm.tmInternalLeading : 2;
    int h = tm.tmHeight + margin + 2 * metric(6 /* SM_CYBORDER */);
    return (h > s->min_height ? h : s->min_height) + s->vborder;
}

void tip_rect(statusbar *s, int i)
{
    if (!s->tips) return;
    TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = s->hwnd; ti.uId = (UINT_PTR)i; ti.rect = s->parts[(size_t)i].bound;
    send_struct(s->tips, 0x0400 + 52 /* TTM_NEWTOOLRECTW */, 0, &ti);
}

void layout(statusbar *s)
{
    RECT r; client_rect(s->hwnd, &r);
    r.left += s->hborder; r.top += s->vborder;
    s->simple_part.bound = r;
    for (size_t i = 0; i < s->parts.size(); i++) {
        RECT &b = s->parts[i].bound;
        b.top = r.top; b.bottom = r.bottom;
        b.left = i == 0 ? 0 : s->parts[i - 1].bound.right + s->gap;
        b.right = s->parts[i].x == -1 ? r.right : s->parts[i].x;
        tip_rect(s, (int)i);
        if (s->dead) return;
    }
}

void draw_part(statusbar *s, HDC dc, part &p, int index)
{
    gdi g(dc);
    RECT r = p.bound;
    WORD type = p.type;
    if (!(type & SBT_NOBORDERS)) g.edge(r, (type & SBT_POPOUT) ? 4 /* BDR_RAISEDINNER */ : 2 /* BDR_SUNKENOUTER */, 0xF /* BF_RECT */);
    if (type & SBT_OWNERDRAW) {
        DRAWITEMSTRUCT_ di = {};
        di.CtlID = id_of(s->hwnd); di.itemID = (UINT)index; di.hwndItem = s->hwnd; di.hDC = dc; di.rcItem = r; di.itemData = (ULONG_PTR)p.owner_data;
        send_struct(s->notify, 0x002B /* WM_DRAWITEM */, di.CtlID, &di);
        return;
    }
    r.left += 2; r.right -= 2; r.top += 1; r.bottom -= 1;
    if (p.icon) {
        int cy = r.bottom - r.top, sz = cy < 16 ? cy : 16;
        UI("user32", DrawIconEx, BOOL (WINAPI *)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT));
        DrawIconEx_(dc, r.left, r.top + (cy - sz) / 2, p.icon, sz, sz, 0, nullptr, 3);
        r.left += sz + 2;
    }
    if (p.text.empty()) return;
    g.mode(1 /* TRANSPARENT */);
    g.fg(syscolor(COLOR_BTNTEXT));
    /* tabs split the text into left, centred and right-aligned pieces */
    std::u16string piece[3]; int k = 0;
    if (p.type & SBT_NOTABPARSING) piece[0] = p.text;
    else for (char16_t c : p.text) { if (c == u'\t' && k < 2) k++; else piece[k] += c; }
    UINT base = 0x20 | 0x4 | 0x800 | 0x8000;   /* DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS */
    if (!piece[0].empty()) g.text(piece[0], r, base);
    if (!piece[1].empty()) g.text(piece[1], r, base | 1 /* DT_CENTER */);
    if (!piece[2].empty()) g.text(piece[2], r, base | 2 /* DT_RIGHT */);
}

void paint(statusbar *s, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(s->hwnd, &c);
    if (s->bk == CLR_DEFAULT_) g.fill(c, sysbrush(COLOR_BTNFACE)); else g.fill_color(c, s->bk);
    HANDLE of = g.select(s->font ? s->font : default_font());
    if (s->simple) {
        draw_part(s, dc, s->simple_part, SB_SIMPLEID);
        if (s->dead) { g.select(of); return; }
    } else {
        for (size_t i = 0; i < s->parts.size(); i++) {
            draw_part(s, dc, s->parts[i], (int)i);
            if (s->dead) { g.select(of); return; }
        }
    }
    if (style_of(s->hwnd) & SBARS_SIZEGRIP) {
        RECT gr = c; gr.left = gr.right - metric(2 /* SM_CXVSCROLL */); gr.top = gr.bottom - metric(3 /* SM_CYHSCROLL */);
        if (gr.top < c.top) gr.top = c.top;
        g.fctl(gr, 3 /* DFC_SCROLL */, 8 /* DFCS_SCROLLSIZEGRIP */);
    }
    g.select(of);
}

part *part_at(statusbar *s, int i, bool allow_simple)
{
    if (allow_simple && i == SB_SIMPLEID) return &s->simple_part;
    if (i < 0 || i >= (int)s->parts.size()) return nullptr;
    return s->simple ? &s->simple_part : &s->parts[(size_t)i];
}

BOOL set_text(statusbar *s, int i, WORD type, const void *text, bool ansi)
{
    part *p = i == SB_SIMPLEID ? &s->simple_part : (i >= 0 && i < (int)s->parts.size() ? &s->parts[(size_t)i] : nullptr);
    if (!p) return FALSE;
    p->type = type;
    if (type & SBT_OWNERDRAW) { p->owner_data = (LPARAM)text; p->text.clear(); }
    else {
        p->text = text_in(text, ansi);
        for (char16_t &c : p->text) if (c < u' ' && c != u'\t') c = u' ';   /* control characters show as spaces */
    }
    invalidate_rect(s->hwnd, p->bound, false);
    update_window(s->hwnd);
    return TRUE;
}

LRESULT get_text(statusbar *s, int i, void *buf, bool ansi)
{
    part *p = part_at(s, i, false);
    if (!p) return 0;
    if (p->type & SBT_OWNERDRAW) return p->owner_data;
    int len = (int)p->text.size();
    if (ansi) {
        tt::A8 u((const WCHAR *)p->text.c_str());
        if (!u.c_str()) return 0;
        len = (int)strlen(u.c_str());
        if (buf) {
            if (!tt_mem_writable(buf, (size_t)len + 1)) return 0;
            memcpy(buf, u.c_str(), (size_t)len + 1);
        }
    } else if (buf) {
        size_t bytes = (p->text.size() + 1) * sizeof(WCHAR);
        if (!tt_mem_writable(buf, bytes)) return 0;
        memcpy(buf, p->text.c_str(), bytes);
    }
    return (LRESULT)(DWORD)UI_MAKELONG(len, p->type);
}

int hit_part(statusbar *s, POINT pt)
{
    if (s->simple) return SB_SIMPLEID;
    for (size_t i = 0; i < s->parts.size(); i++) if (pt_in(s->parts[i].bound, pt)) return (int)i;
    return -1;
}

LRESULT mouse_notify(statusbar *s, int code, UINT m, WPARAM wp, LPARAM lp)
{
    NMMOUSE_ nm = {};
    nm.pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
    nm.dwItemSpec = (DWORD_PTR)(LONG_PTR)hit_part(s, nm.pt);
    nm.dwHitInfo = 0x30000;
    nm.hdr.hwndFrom = s->hwnd; nm.hdr.idFrom = id_of(s->hwnd); nm.hdr.code = (UINT)code;
    LRESULT r = send_struct(s->notify, 0x004E, nm.hdr.idFrom, &nm);
    if (s->dead) return 0;
    if (!r) return defproc(s->hwnd, m, wp, lp);
    return 0;
}

void relay_to_tip(statusbar *s, UINT m, WPARAM wp, LPARAM lp)
{
    if (!s->tips) return;
    MSG msg = {}; msg.hwnd = s->hwnd; msg.message = m; msg.wParam = wp; msg.lParam = lp;
    send_struct(s->tips, 0x0400 + 7 /* TTM_RELAYEVENT */, 0, &msg);
}

void sync_tools(statusbar *s, size_t old)
{
    if (!s->tips) return;
    struct ToolWithEmpty { TTTOOLINFOW_ ti; WCHAR empty; };
    tt::GuestScratch<ToolWithEmpty> g;
    if (!g) return;
    tt::UnwindUndo g_u(g.heap ? (void *)g.get() : nullptr, tt_heap_free);
    g->ti.cbSize = sizeof(g->ti); g->ti.hwnd = s->hwnd; g->ti.lpszText = &g->empty;
    for (size_t i = old; i < s->parts.size(); i++) { g->ti.uId = i; send(s->tips, 0x0400 + 50 /* TTM_ADDTOOLW */, 0, (LPARAM)&g->ti); if (s->dead) return; }
    for (size_t i = old; i-- > s->parts.size();) { g->ti.uId = i; send(s->tips, 0x0400 + 51 /* TTM_DELTOOLW */, 0, (LPARAM)&g->ti); if (s->dead) return; }
}

bool parent_size(statusbar *s, WPARAM how)
{
    if (how != 0 /* SIZE_RESTORED */ && how != 2 /* SIZE_MAXIMIZED */) return false;
    if (style_of(s->hwnd) & CCS_NORESIZE) return false;
    RECT pr; if (!s->notify) return false;
    client_rect(s->notify, &pr);
    set_window_pos(s->hwnd, nullptr, pr.left, pr.bottom - s->height, pr.right - pr.left, s->height, 0x0014 /* SWP_NOZORDER | SWP_NOACTIVATE */);
    if (s->dead) return true;
    layout(s);
    if (s->dead) return true;
    invalidate(s->hwnd);
    return true;
}

LRESULT WINAPI status_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<statusbar> ref = tt::ctl_pin<statusbar>(h);
    statusbar *s = ref.get();
    if (!s && m != 0x0081) return defproc(h, m, wp, lp);
    int idx = (int)(wp & 0xFF);
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        s = tt::ctl_attach<statusbar>(h);
        if (!s) return FALSE;
        ref = tt::ctl_pin<statusbar>(h);
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        s->hwnd = h; s->notify = has_cs ? cs.parent : parent_of(h);
        s->parts.resize(1);
        s->min_height = metric(31 /* SM_CYSIZE */) & ~1;
        set_long(h, -16, (LONG)(style_of(h) & ~0x00800000u /* WS_BORDER */));
        if (!ref.alive()) return FALSE;
        return defproc(h, m, wp, lp);
    }
    case 0x0001: {   /* WM_CREATE */
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        bool uni = notify_target(h) ? parent_unicode(h) : false;
        if (!ref.alive()) return -1;
        s->unicode = uni;
        tt_window *w = tt_window_get(h);
        if (has_cs && cs.name && w && w->title) s->parts[0].text = (const char16_t *)w->title;
        s->height = compute_height(s);
        layout(s);
        if (!ref.alive()) return -1;
        if (style_of(h) & SBT_TOOLTIPS) {
            UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
            HWND tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000 /* WS_POPUP */ | 1 /* TTS_ALWAYSTIP */,
                                         (int)0x80000000, (int)0x80000000, (int)0x80000000, (int)0x80000000, h, nullptr, nullptr, nullptr);
            if (!ref.alive()) {
                if (tips) { UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND)); DestroyWindow_(tips); }
                return -1;
            }
            s->tips = tips;
            if (s->tips) {
                NMTOOLTIPSCREATED_ nm = {}; nm.hwndToolTips = s->tips;
                nm.hdr.hwndFrom = h; nm.hdr.idFrom = id_of(h); nm.hdr.code = (UINT)NM_TOOLTIPSCREATED;
                send_struct(s->notify, 0x004E, nm.hdr.idFrom, &nm);
                if (!ref.alive()) return -1;
                sync_tools(s, 0);
            }
        }
        return 0;
    }
    case 0x0082: {   /* WM_NCDESTROY */
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        HWND tips = s->tips;
        s->tips = nullptr;
        tt::ctl_detach<statusbar>(h);
        if (tips) DestroyWindow_(tips);
        return defproc(h, m, wp, lp);
    }
    case 0x0014: return 1;
    case 0x031A: invalidate(h); return 0;   /* WM_THEMECHANGED */
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(s, dc); }); return 0;
    case 0x0005: if (parent_size(s, wp) || !ref.alive()) return 0; layout(s); if (!ref.alive()) return 0; return defproc(h, m, wp, lp);   /* WM_SIZE */
    case 0x0030: s->font = (HANDLE)wp; s->height = compute_height(s); send(h, 0x0005, 0, 0); if (!ref.alive()) return 0; if (UI_LOWORD(lp)) invalidate(h); return 0;
    case 0x0031: return (LRESULT)(s->font ? s->font : default_font());
    case 0x000C: {   /* WM_SETTEXT: part 0 */
        defproc(h, m, wp, lp);
        if (!ref.alive() || s->parts.empty()) return TRUE;
        tt_window *w = tt_window_get(h);
        s->parts[0].text = w && w->title ? std::u16string((const char16_t *)w->title) : u"";
        s->parts[0].type &= ~SBT_OWNERDRAW;
        invalidate_rect(h, s->parts[0].bound, false);
        return TRUE;
    }
    case 0x000D: {   /* WM_GETTEXT (status_proc is RegisterClassW: user32_xlate translates A callers) */
        const std::u16string &t = s->parts[0].text;
        int n = (int)wp;
        if (!lp || n <= 0) return 0;
        size_t need = (std::min<size_t>(t.size(), (size_t)(n - 1)) + 1) * sizeof(WCHAR);
        if (!tt_mem_writable((void *)lp, need)) return 0;
        return text_out(t, (void *)lp, n, false);
    }
    case 0x000E: {   /* WM_GETTEXTLENGTH */
        return (LRESULT)s->parts[0].text.size();
    }
    case 0x0084: {   /* WM_NCHITTEST: the size grip resizes the parent */
        if ((style_of(h) & SBARS_SIZEGRIP) && !(style_of(s->notify) & 0x01000000 /* WS_MAXIMIZE */)) {
            POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
            screen_to_client(h, &pt);
            RECT c; client_rect(h, &c);
            if (pt.x >= c.right - metric(2)) return (exstyle_of(h) & 0x400000 /* WS_EX_LAYOUTRTL */) ? 16 : 17;   /* HTBOTTOMLEFT / HTBOTTOMRIGHT */
        }
        return defproc(h, m, wp, lp);
    }
    case 0x00A1: case 0x00A2: post(s->notify, m, wp, lp); return 0;   /* WM_NCLBUTTONDOWN/UP: the parent sizes itself */
    case 0x0200: relay_to_tip(s, m, wp, lp); return 0;
    case 0x0202: return mouse_notify(s, NM_CLICK, m, wp, lp);
    case 0x0203: return mouse_notify(s, NM_DBLCLK, m, wp, lp);
    case 0x0205: return mouse_notify(s, NM_RCLICK, m, wp, lp);
    case 0x0206: return mouse_notify(s, NM_RDBLCLK, m, wp, lp);
    case 0x0055: {   /* WM_NOTIFYFORMAT */
        if (lp == 4 /* NF_REQUERY */) {
            bool u = notify_target(h) ? parent_unicode(h) : false;
            if (!ref.alive()) return u ? 2 : 1;
            s->unicode = u;
        }
        return s->unicode ? 2 : 1;
    }
    case 0x0400 + 1: return set_text(s, idx, (WORD)(wp & 0xFF00), (const void *)lp, true);    /* SB_SETTEXTA */
    case 0x0400 + 11: return set_text(s, idx, (WORD)(wp & 0xFF00), (const void *)lp, false);  /* SB_SETTEXTW */
    case 0x0400 + 2: return get_text(s, idx, (void *)lp, true);    /* SB_GETTEXTA */
    case 0x0400 + 13: return get_text(s, idx, (void *)lp, false);  /* SB_GETTEXTW */
    case 0x0400 + 3: case 0x0400 + 12: {   /* SB_GETTEXTLENGTHA/W */
        part *p = part_at(s, idx, false);
        if (!p) return 0;
        int len = (p->type & SBT_OWNERDRAW) ? 0 : (int)p->text.size();
        if (m == 0x0403 && !(p->type & SBT_OWNERDRAW)) { tt::A8 u((const WCHAR *)p->text.c_str()); if (!u.c_str()) return 0; len = (int)strlen(u.c_str()); }
        return (LRESULT)(DWORD)UI_MAKELONG(len, p->type);
    }
    case 0x0400 + 4: {   /* SB_SETPARTS */
        int n = (int)wp;
        if (n <= 0 || n > 256 || !lp) return FALSE;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)n, sizeof(int), &bytes) || !tt_mem_readable((const void *)lp, bytes)) return FALSE;
        int xs[256];
        memcpy(xs, (const void *)lp, bytes);
        size_t old = s->parts.size();
        s->parts.resize((size_t)n);
        for (int i = 0; i < n; i++) {
            int x = xs[i];
            if (x == -1 && i && i + 1 < n) x = s->parts[(size_t)i - 1].x;   /* "to the end" only for the last part (Win11 26100) */
            s->parts[(size_t)i].x = x;
        }
        sync_tools(s, old);
        if (!ref.alive()) return TRUE;
        layout(s);
        if (!ref.alive()) return TRUE;
        invalidate(h);
        return TRUE;
    }
    case 0x0400 + 6: {   /* SB_GETPARTS */
        if (lp) {
            int n = (int)wp < (int)s->parts.size() ? (int)wp : (int)s->parts.size();
            if (n > 0) {
                size_t bytes = 0;
                if (__builtin_mul_overflow((size_t)n, sizeof(int), &bytes) || !tt_mem_writable((void *)lp, bytes)) return 0;
                for (int i = 0; i < n; i++) ((int *)lp)[i] = s->parts[(size_t)i].x;
            }
        }
        return (LRESULT)s->parts.size();
    }
    case 0x0400 + 7: if (!lp || !tt_mem_writable((void *)lp, 3 * sizeof(int))) return FALSE; ((int *)lp)[0] = s->hborder; ((int *)lp)[1] = s->vborder; ((int *)lp)[2] = s->gap; return TRUE;   /* SB_GETBORDERS */
    case 0x0400 + 5: if (!lp || !tt_mem_readable((const void *)lp, 3 * sizeof(int))) return FALSE; s->hborder = ((int *)lp)[0]; s->vborder = ((int *)lp)[1]; s->gap = ((int *)lp)[2]; layout(s); if (ref.alive()) invalidate(h); return TRUE;   /* SB_SETBORDERS */
    case 0x0400 + 8: {   /* SB_SETMINHEIGHT: takes effect at the next WM_SIZE */
        int ys = metric(31) & ~1;
        s->min_height = (int)wp > ys ? (int)wp : ys;
        s->height = compute_height(s);
        return TRUE;
    }
    case 0x0400 + 9: {   /* SB_SIMPLE: returns 0 (Win11 26100) */
        if (s->simple == (wp != 0)) return 0;
        s->simple = wp != 0;
        NMHDR_ nm = {}; nm.hwndFrom = h; nm.idFrom = id_of(h); nm.code = (UINT)SBN_SIMPLEMODECHANGE;
        send_struct(s->notify, 0x004E, 0, &nm);
        if (!ref.alive()) return 0;
        invalidate(h);
        return 0;
    }
    case 0x0400 + 10: {   /* SB_GETRECT */
        if (idx < 0 || idx >= (int)s->parts.size() || !lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE;
        *(RECT *)lp = s->simple ? s->simple_part.bound : s->parts[(size_t)idx].bound;
        return TRUE;
    }
    case 0x0400 + 14: return s->simple;   /* SB_ISSIMPLE */
    case 0x0400 + 15: {   /* SB_SETICON: -1 is the simple part */
        int i = (int)wp;
        if (i < -1 || i >= (int)s->parts.size()) return FALSE;
        part &p = i == -1 ? s->simple_part : s->parts[(size_t)i];
        p.icon = (HANDLE)lp;
        invalidate_rect(h, p.bound, false);
        return TRUE;
    }
    case 0x0400 + 20: { int i = (int)wp; if (i < -1 || i >= (int)s->parts.size()) return 0; return (LRESULT)(i == -1 ? s->simple_part.icon : s->parts[(size_t)i].icon); }   /* SB_GETICON */
    case 0x0400 + 16: case 0x0400 + 17: {   /* SB_SETTIPTEXTA/W */
        if (!s->tips) return 0;
        TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = h; ti.uId = wp; ti.lpszText = (void *)lp;
        send_struct(s->tips, m == 0x0410 ? 0x0400 + 12 /* TTM_UPDATETIPTEXTA */ : 0x0400 + 57 /* TTM_UPDATETIPTEXTW */, 0, &ti);
        return 0;
    }
    case 0x0400 + 18: case 0x0400 + 19: {   /* SB_GETTIPTEXTA/W: LOWORD part, HIWORD buffer size */
        int n = UI_HIWORD(wp);
        if (!lp || n <= 0) return 0;
        WCHAR *buf = static_cast<WCHAR *>(tt_heap_alloc(1025u * sizeof(WCHAR), true));
        if (!buf) return 0;
        tt::UnwindUndo buf_u(buf, tt_heap_free);
        if (s->tips) {
            TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = h; ti.uId = UI_LOWORD(wp); ti.lpszText = buf;
            send_struct(s->tips, 0x0400 + 56 /* TTM_GETTEXTW */, 1024, &ti);
        }
        buf[1024] = 0;
        std::u16string out((const char16_t *)buf);
        buf_u.end();
        tt_heap_free(buf);
        bool ansi = (m == 0x0412);
        size_t need = 0;
        if (ansi) {
            tt::A8 a((const WCHAR *)out.c_str());
            if (!a.c_str()) return 0;
            need = std::min<size_t>(strlen(a.c_str()), (size_t)(n - 1)) + 1;
        } else {
            need = (std::min<size_t>(out.size(), (size_t)(n - 1)) + 1) * sizeof(WCHAR);
        }
        if (!tt_mem_writable((void *)lp, need)) return 0;
        text_out(out, (void *)lp, n, ansi);
        return 0;
    }
    case 0x2001: { COLORREF o = s->bk; s->bk = (COLORREF)lp; invalidate(h); return o; }   /* SB_SETBKCOLOR */
    case 0x2005: { bool o = s->unicode; s->unicode = wp != 0; return o; }               /* SB_SETUNICODEFORMAT */
    case 0x2006: return s->unicode;
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_status_proc(void) { return (WNDPROC)status_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_statusbar, (void *)status_proc)

/* CreateStatusWindow: a visible status bar child at the bottom of the parent */
static WINAPI HWND tt_CreateStatusWindowW(LONG style, const WCHAR *text, HWND parent, UINT id)
{
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    return CreateWindowExW_(0, (const WCHAR *)u"msctls_statusbar32", text, (DWORD)style, (int)0x80000000, (int)0x80000000, (int)0x80000000,
                            (int)0x80000000, parent, (HMENU)(UINT_PTR)id, nullptr, nullptr);
}
static WINAPI HWND tt_CreateStatusWindowA(LONG style, const char *text, HWND parent, UINT id)
{
    std::string s;
    if (text && !tt_read_guest_astr(text, s)) {
        tt_set_last_error(ERROR_NOACCESS);
        return nullptr;
    }
    tt::A16 w(text ? s.c_str() : "");
    if (text && !w.c_str()) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return tt_CreateStatusWindowW(style, text ? w.c_str() : nullptr, parent, id);
}
/* DrawStatusText: one part's frame and text as the status bar draws it */
static void draw_status_text_w_host(HDC dc, const RECT &rc, const std::u16string *text, UINT flags)
{
    gdi g(dc);
    RECT r = rc;
    if (!(flags & SBT_NOBORDERS)) g.edge(r, (flags & SBT_POPOUT) ? 4 : 2, 0xF | 0x800 /* BF_RECT | BF_ADJUST */);
    if (!(flags & SBT_NOBORDERS)) { r.left++; r.top++; r.right--; r.bottom--; }
    if (!text) return;
    r.left += 3;
    std::u16string piece[3]; int k = 0;
    for (char16_t ch : *text) { if (ch == u'\t' && k < 2) k++; else piece[k] += ch; }
    int om = g.mode(1);
    UINT base = 0x20 | 0x4 | 0x800;
    if (!piece[0].empty()) g.text(piece[0], r, base);
    if (!piece[1].empty()) g.text(piece[1], r, base | 1);
    if (!piece[2].empty()) g.text(piece[2], r, base | 2);
    g.mode(om);
}
static WINAPI void tt_DrawStatusTextW(HDC dc, const RECT *rc, const WCHAR *text, UINT flags)
{
    RECT r{};
    if (!dc || !rc || !tt_probe_peek_copy(&r, rc, sizeof(r))) return;
    std::u16string wtext;
    if (text && !tt_peek_guest_wstr(text, wtext)) return;
    draw_status_text_w_host(dc, r, text ? &wtext : nullptr, flags);
}
static WINAPI void tt_DrawStatusTextA(HDC dc, const RECT *rc, const char *text, UINT flags)
{
    RECT r{};
    if (!dc || !rc || !tt_probe_peek_copy(&r, rc, sizeof(r))) return;
    if (!text) { draw_status_text_w_host(dc, r, nullptr, flags); return; }
    std::string atext;
    if (!tt_peek_guest_astr(text, atext) || atext.size() > (size_t)INT32_MAX) return;
    tt::A16 w(atext.c_str(), (int)atext.size());
    if (!w.c_str()) return;
    std::u16string wtext((const char16_t *)w.c_str());
    draw_status_text_w_host(dc, r, &wtext, flags);
}

TT_EXPORTS("comctl32", comctl32_status,
    TT_X(CreateStatusWindowW), TT_X(CreateStatusWindowA), { "CreateStatusWindow", (void *)tt_CreateStatusWindowA },
    TT_X(DrawStatusTextW), TT_X(DrawStatusTextA), { "DrawStatusText", (void *)tt_DrawStatusTextA }, { "#5", (void *)tt_DrawStatusTextA }, { "#6", (void *)tt_CreateStatusWindowA })
