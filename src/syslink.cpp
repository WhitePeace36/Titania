/*
 * comctl32: the link control (SysLink).
 *
 *  - The window text is markup: <a>, <a href="...">, <a id="..."> (in either order, quoted) mark
 *    links, the rest is plain text; WM_GETTEXT returns the markup, WM_SETTEXT parses it again.
 *  - LM_GETITEM / LM_SETITEM (LITEM: index or id, state, id and URL), LM_HITTEST, LM_GETIDEALHEIGHT
 *    and LM_GETIDEALSIZE (the height for a width).
 *  - Painting: the text wrapped at word boundaries, links in COLOR_HOTLIGHT and underlined, the
 *    focused link with a focus rectangle; LWS_TRANSPARENT leaves the background to the parent,
 *    LWS_RIGHT aligns right.
 *  - Mouse: a click on a link focuses it and sends NM_CLICK (NMLINK) on release; the hand cursor over
 *    links. Keyboard: Tab / Shift+Tab move between links (and on to the next control after the
 *    last), Enter sends NM_RETURN (not with LWS_IGNORERETURN), Space NM_CLICK.
 */
#include "ui.h"
#include "util/sysv_lock.h"
#include "controls_ref.h"
#include "nls.h"
#include "com.h"
#include "util/guest_copy.h"
#include "util/oleaut_decl.h"
#include "util/try_alloc.h"
#include <pthread.h>
#include <atomic>
#include <memory>
#include <new>
#include <vector>

using namespace tt_ui;

static LRESULT tt_syslink_get_object(HWND h, WPARAM wp);

namespace {

enum { LWS_TRANSPARENT = 1, LWS_IGNORERETURN = 2, LWS_NOPREFIX = 4, LWS_USEVISUALSTYLE = 8, LWS_USECUSTOMTEXT = 0x10, LWS_RIGHT = 0x20 };
enum { LIF_ITEMINDEX = 1, LIF_STATE = 2, LIF_ITEMID = 4, LIF_URL = 8 };
enum { LIS_FOCUSED = 1, LIS_ENABLED = 2, LIS_VISITED = 4, LIS_HOTTRACK = 8, LIS_DEFAULTCOLORS = 0x10 };
enum { NM_CLICK = -2, NM_RETURN = -4 };
constexpr int MAX_LINKID_TEXT = 48, L_MAX_URL_LENGTH = 2048 + 32 + 4;
constexpr int COLOR_HOTLIGHT = 26;
struct LITEM_ { UINT mask; int iLink; UINT state, stateMask; WCHAR szID[MAX_LINKID_TEXT]; WCHAR szUrl[L_MAX_URL_LENGTH]; };
struct LHITTESTINFO_ { POINT pt; LITEM_ item; };
struct NMLINK_ { NMHDR_ hdr; LITEM_ item; };

struct link { std::u16string id, url; UINT state = LIS_ENABLED; std::vector<RECT> rects; };
struct run { std::u16string text; int link = -1; };   /* plain text, or part of link `link` */
struct syslink : tt::ctl_base {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;   /* guards runs, links, font, focus, layout_gen for cross-thread IAccessible */
    HWND hwnd = nullptr;
    std::u16string markup;
    std::vector<run> runs;
    std::vector<link> links;
    uint64_t layout_gen = 0;
    int focus = -1, pressed = -1;
    HANDLE font = nullptr;
    bool focused = false;
    ~syslink() { pthread_mutex_destroy(&mu); }
};

/* attribute value after name= in a tag body */
std::u16string attr(const std::u16string &tag, const char16_t *name)
{
    size_t nl = std::char_traits<char16_t>::length(name);
    for (size_t i = 0; i + nl < tag.size(); i++) {
        bool match = true;
        for (size_t k = 0; k < nl && match; k++) match = tt_downcase16_hot((WCHAR)tag[i + k]) == (WCHAR)name[k];
        if (!match || (i && tag[i - 1] != u' ' && tag[i - 1] != u'\t')) continue;
        size_t j = i + nl;
        while (j < tag.size() && tag[j] == u' ') j++;
        if (j >= tag.size() || tag[j] != u'=') continue;
        j++;
        while (j < tag.size() && tag[j] == u' ') j++;
        if (j < tag.size() && (tag[j] == u'"' || tag[j] == u'\'')) {
            char16_t q = tag[j++];
            size_t e = tag.find(q, j);
            return tag.substr(j, e == std::u16string::npos ? std::u16string::npos : e - j);
        }
        size_t e = j; while (e < tag.size() && tag[e] != u' ' && tag[e] != u'>') e++;
        return tag.substr(j, e - j);
    }
    return u"";
}
void parse(syslink *s)
{
    std::vector<run> new_runs;
    std::vector<link> new_links;
    const std::u16string &t = s->markup;
    int cur = -1;
    std::u16string text;
    auto flush = [&] { if (!text.empty()) { new_runs.push_back({ text, cur }); text.clear(); } };
    for (size_t i = 0; i < t.size(); i++) {
        if (t[i] == u'<') {
            size_t e = t.find(u'>', i);
            if (e != std::u16string::npos) {
                std::u16string tag = t.substr(i + 1, e - i - 1);
                if (cur < 0 && !tag.empty() && (tag[0] == u'a' || tag[0] == u'A') && (tag.size() == 1 || tag[1] == u' ')) {
                    flush();
                    link l; l.id = attr(tag, u"id"); l.url = attr(tag, u"href");
                    new_links.push_back(std::move(l));
                    cur = (int)new_links.size() - 1;
                    i = e;
                    continue;
                }
                if (cur >= 0 && (tag == u"/a" || tag == u"/A")) { flush(); cur = -1; i = e; continue; }
            }
        }
        text += t[i];
    }
    flush();
    tt::SysvScopedLock lk(s->mu);
    /* states that applications set survive a new text for the same links */
    for (size_t i = 0; i < new_links.size() && i < s->links.size(); i++) new_links[i].state = s->links[i].state;
    s->runs = std::move(new_runs);
    s->links = std::move(new_links);
    s->layout_gen++;
    if (s->focus >= (int)s->links.size()) s->focus = -1;
}

/* lay the runs out in width w: word by word; with a DC, each link's rectangles are kept */
int layout(syslink *s, HDC dc, int w, bool draw, int *max_x_out = nullptr, bool update_rects = true)
{
    std::vector<run> runs;
    std::vector<UINT> lstates;
    HANDLE font = nullptr;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock lk(s->mu);
        if (!tt::try_vec_grow(runs, s->runs.size()) || !tt::try_vec_grow(lstates, s->links.size()))
            return 0;
        for (const run &rn : s->runs) {
            std::u16string txt;
            if (!tt::try_str_reserve(txt, rn.text.size())) return 0;
            txt.assign(rn.text);
            runs.push_back({ std::move(txt), rn.link });
        }
        font = s->font;
        gen = s->layout_gen;
        lstates.resize(s->links.size());
        for (size_t i = 0; i < s->links.size(); i++) lstates[i] = s->links[i].state;
    }
    gdi g(dc);
    HANDLE of = font ? g.select(font) : nullptr;
    int lh = g.line_height(), x = 0, y = 0, max_x = 0;
    DWORD st = style_of(s->hwnd);
    bool prefix = !(st & LWS_NOPREFIX);
    std::vector<std::vector<RECT>> new_rects(lstates.size());
    /* words with their link; a line's words are placed when it is full (LWS_RIGHT shifts them) */
    struct word { std::u16string text; int link; int x, w; bool space_before; };
    std::vector<word> line;
    auto emit = [&](bool last) {
        int shift = 0;
        if (!line.empty()) {
            int line_end = line.back().x + line.back().w;
            if (line_end > max_x) max_x = line_end;
            if (st & LWS_RIGHT) shift = w - line_end;
        }
        for (word &wd : line) {
            RECT r = { wd.x + shift, y, wd.x + shift + wd.w, y + lh };
            if (wd.link >= 0 && (size_t)wd.link < new_rects.size()) new_rects[(size_t)wd.link].push_back(r);
            if (draw) {
                bool islink = wd.link >= 0 && (size_t)wd.link < lstates.size();
                UINT lst = islink ? lstates[(size_t)wd.link] : 0;
                g.fg(syscolor(!enabled(s->hwnd) || (islink && !(lst & LIS_ENABLED)) ? COLOR_GRAYTEXT : islink ? COLOR_HOTLIGHT : COLOR_WINDOWTEXT));
                g.text(wd.text, r, 0x20 | (prefix ? 0 : 0x800));
                if (islink) g.line(r.left, r.bottom - 2, r.right, r.bottom - 1, syscolor(lst & LIS_ENABLED ? COLOR_HOTLIGHT : COLOR_GRAYTEXT));
            }
        }
        line.clear();
        if (!last) { y += lh; x = 0; }
    };
    for (const run &r : runs) {
        size_t i = 0;
        while (i < r.text.size()) {
            if (r.text[i] == u'\n' || r.text[i] == u'\r') { emit(false); i += (r.text[i] == u'\r' && i + 1 < r.text.size() && r.text[i + 1] == u'\n') ? 2 : 1; continue; }
            size_t ws_start = i;
            bool space = false;
            while (i < r.text.size() && (r.text[i] == u' ' || r.text[i] == u'\t')) { space = true; i++; }
            size_t j = i;
            while (j < r.text.size() && r.text[j] != u' ' && r.text[j] != u'\t' && r.text[j] != u'\n' && r.text[j] != u'\r') j++;
            std::u16string wtext;
            if (i == j && space) wtext = r.text.substr(ws_start, i - ws_start);
            else wtext = (space && x > 0 ? u" " : u"") + r.text.substr(i, j - i);
            if (wtext.empty()) { i = j; continue; }
            RECT m = { 0, 0, 0, 0 };
            g.text_rect(wtext, &m, 0x400 | 0x20 | (prefix ? 0 : 0x800));
            int ww = m.right;
            if (x > 0 && x + ww > w) {   /* wraps: the leading space goes */
                emit(false);
                if (wtext[0] == u' ') { wtext.erase(0, 1); m = { 0, 0, 0, 0 }; g.text_rect(wtext, &m, 0x400 | 0x20); ww = m.right; }
            }
            line.push_back({ wtext, r.link, x, ww, space });
            x += ww;
            i = j;
        }
    }
    emit(true);
    if (of) g.select(of);
    if (update_rects) {
        tt::SysvScopedLock lk(s->mu);
        if (s->layout_gen == gen && s->links.size() == new_rects.size()) {
            for (size_t i = 0; i < new_rects.size(); i++) s->links[i].rects = std::move(new_rects[i]);
        }
    }
    if (max_x_out) *max_x_out = max_x;
    return y + lh;
}

void relayout(syslink *s)
{
    window_dc d(s->hwnd, false);
    if (!d.dc) return;
    RECT c; client_rect(s->hwnd, &c);
    layout(s, d.dc, c.right - c.left, false);
}

void send_notify(syslink *s, int i, int code);
void relayout(syslink *s);

bool notify_ctlcolor_and_cd(syslink *s, HDC dc, const RECT &c, bool fill_bg)
{
    HWND h = s->hwnd;
    HWND p = notify_target(h);
    if (p && !(style_of(h) & LWS_TRANSPARENT)) {
        HANDLE br = (HANDLE)send(p, 0x0138 /* WM_CTLCOLORSTATIC */, (WPARAM)dc, (LPARAM)h);
        if (s->dead) return false;
        if (fill_bg) gdi(dc).fill(c, br ? br : sysbrush(COLOR_BTNFACE));
    }
    struct { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; } cd = {};
    cd.dwDrawStage = 1 /* CDDS_PREPAINT */; cd.hdc = dc; cd.rc = c;
    notify(h, &cd, (UINT)-12 /* NM_CUSTOMDRAW */);
    return !s->dead;
}

void paint(syslink *s, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(s->hwnd, &c);
    if (!notify_ctlcolor_and_cd(s, dc, c, true)) return;
    g.mode(1);
    layout(s, dc, c.right - c.left, true);
    if (s->focused) {
        std::vector<RECT> frects;
        {
            tt::SysvScopedLock lk(s->mu);
            if (s->focus >= 0 && (size_t)s->focus < s->links.size()) {
                const auto &src = s->links[(size_t)s->focus].rects;
                if (tt::try_vec_grow(frects, src.size())) frects.assign(src.begin(), src.end());
            }
        }
        for (const RECT &r : frects) g.focus(r);
    }
}

int hit(syslink *s, POINT p)
{
    tt::SysvScopedLock lk(s->mu);
    for (size_t i = 0; i < s->links.size(); i++) for (const RECT &r : s->links[i].rects) if (pt_in(r, p)) return (int)i;
    return -1;
}
void fill_item(syslink *s, int i, LITEM_ *it)
{
    link &l = s->links[(size_t)i];
    it->iLink = i;
    it->state = l.state | (i == s->focus ? LIS_FOCUSED : 0);
    text_out(l.id, it->szID, MAX_LINKID_TEXT, false);
    text_out(l.url, it->szUrl, L_MAX_URL_LENGTH, false);
}
void send_notify(syslink *s, int i, int code)
{
    NMLINK_ *nm = static_cast<NMLINK_ *>(tt_heap_alloc(sizeof(NMLINK_), true));
    if (!nm) return;
    tt::UnwindUndo nm_u(nm, tt_heap_free);
    bool ok = false;
    {
        tt::SysvScopedLock lk(s->mu);
        if (i >= 0 && i < (int)s->links.size()) {
            nm->item.mask = LIF_ITEMINDEX | LIF_STATE | LIF_ITEMID | LIF_URL;
            fill_item(s, i, &nm->item);
            ok = true;
        }
    }
    if (ok) notify(s->hwnd, nm, (UINT)code);
    nm_u.end();
    tt_heap_free(nm);
}
/* the link an LITEM names: by index, else by id */
int find(syslink *s, const LITEM_ *it)
{
    if (!it) return -1;
    if (it->mask & LIF_ITEMINDEX) return it->iLink >= 0 && it->iLink < (int)s->links.size() ? it->iLink : -1;
    if (it->mask & LIF_ITEMID) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(it->szID, MAX_LINKID_TEXT, &n)) return -1;
        std::u16string id((const char16_t *)it->szID, n);
        for (size_t i = 0; i < s->links.size(); i++) if (s->links[i].id == id) return (int)i;
    }
    return -1;
}
int next_link(syslink *s, int from, int dir)
{
    for (int i = from + dir; i >= 0 && i < (int)s->links.size(); i += dir) if (s->links[(size_t)i].state & LIS_ENABLED) return i;
    return -1;
}

LRESULT WINAPI syslink_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<syslink> ref = tt::ctl_pin<syslink>(h);
    syslink *s = ref.get();
    if (!s && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {
        s = tt::ctl_attach<syslink>(h);
        if (!s) return FALSE;
        ref = tt::ctl_pin<syslink>(h);
        s->hwnd = h;
        const CREATESTRUCTW_ *cs = (const CREATESTRUCTW_ *)lp;
        LRESULT r = defproc(h, m, wp, lp);
        if (!ref.alive()) return r;
        tt_window *w = tt_window_get(h);
        (void)cs;
        if (w && w->title) s->markup = (const char16_t *)w->title;
        parse(s);
        return r;
    }
    case 0x0001: {
        relayout(s);
        window_dc d(h, false);
        if (d.dc) { RECT c; client_rect(h, &c); notify_ctlcolor_and_cd(s, d.dc, c, false); }
        return 0;
    }
    case 0x003D: {   /* WM_GETOBJECT */
        if ((LONG)lp == -4 /* OBJID_CLIENT */) return tt_syslink_get_object(h, wp);
        return defproc(h, m, wp, lp);
    }
    case 0x0082: tt::ctl_detach<syslink>(h); return defproc(h, m, wp, lp);
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(s, dc); }); return 0;
    case 0x0005: {
        relayout(s);
        UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
        if (InvalidateRect_) InvalidateRect_(h, nullptr, FALSE);
        return 0;
    }
    case 0x000C: {   /* WM_SETTEXT */
        LRESULT r = defproc(h, m, wp, lp);
        if (!ref.alive()) return r;
        tt_window *w = tt_window_get(h);
        s->markup = w && w->title ? std::u16string((const char16_t *)w->title) : u"";
        parse(s); relayout(s); invalidate(h);
        return r;
    }
    case 0x0030: { { tt::SysvScopedLock lk(s->mu); s->font = (HANDLE)wp; } relayout(s); if (lp) invalidate(h); return 0; }
    case 0x0031: { tt::SysvScopedLock lk(s->mu); return (LRESULT)s->font; }
    case 0x0007: {   /* WM_SETFOCUS: the first link (Shift+Tab: the last) */
        s->focused = true;
        bool shift = key_down(0x10);
        {
            tt::SysvScopedLock lk(s->mu);
            if (s->focus < 0) s->focus = shift ? next_link(s, (int)s->links.size(), -1) : next_link(s, -1, 1);
        }
        invalidate(h);
        return 0;
    }
    case 0x0008: s->focused = false; invalidate(h); return 0;
    case 0x0087: {   /* WM_GETDLGCODE: Tab stays inside while there are more links that way */
        LRESULT r = 0x80;   /* DLGC_WANTCHARS */
        const MSG *msg = (lp && tt_mem_readable((const void *)lp, sizeof(MSG))) ? (const MSG *)lp : nullptr;
        if (msg && msg->message == 0x0100 && msg->wParam == 0x09 && next_link(s, s->focus, key_down(0x10) ? -1 : 1) >= 0) r |= 0x2 /* DLGC_WANTTAB */;
        if (msg && msg->message == 0x0100 && msg->wParam == 0x0D && !(style_of(h) & LWS_IGNORERETURN) && s->focus >= 0) r |= 0x4 /* DLGC_WANTALLKEYS */;
        return r;
    }
    case 0x0100:   /* WM_KEYDOWN */
        if (wp == 0x09) {
            bool shift = key_down(0x10);
            bool moved = false;
            {
                tt::SysvScopedLock lk(s->mu);
                int n = next_link(s, s->focus, shift ? -1 : 1);
                if (n >= 0) { s->focus = n; moved = true; }
            }
            if (moved) invalidate(h);
            return 0;
        }
        if (wp == 0x0D && !(style_of(h) & LWS_IGNORERETURN)) { send_notify(s, s->focus, NM_RETURN); return 0; }
        if (wp == 0x20) { send_notify(s, s->focus, NM_CLICK); return 0; }
        return 0;
    case 0x0201: {   /* WM_LBUTTONDOWN */
        POINT p = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hit(s, p);
        bool en = false;
        if (i >= 0) {
            tt::SysvScopedLock lk(s->mu);
            if ((size_t)i < s->links.size() && (s->links[(size_t)i].state & LIS_ENABLED)) {
                s->focus = i;
                en = true;
            }
        }
        if (en) {
            s->pressed = i;
            set_focus(h);
            if (!ref.alive()) return 0;
            set_capture(h);
            if (!ref.alive()) return 0;
            invalidate(h);
        }
        return 0;
    }
    case 0x0202: {   /* WM_LBUTTONUP */
        if (get_capture() == h) { release_capture(); if (!ref.alive()) return 0; }
        POINT p = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hit(s, p), was = s->pressed;
        s->pressed = -1;
        if (i >= 0 && i == was) send_notify(s, i, NM_CLICK);
        return 0;
    }
    case 0x0020: {   /* WM_SETCURSOR: the hand over links */
        if (UI_LOWORD(lp) == 1) {
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *)); UI("user32", SetCursor, HANDLE (WINAPI *)(HANDLE)); UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
            POINT p = {};
            {
                tt::GuestScratch<POINT> pt;
                if (GetCursorPos_ && pt && GetCursorPos_(pt.get())) p = *pt.get();
            }
            screen_to_client(h, &p);
            if (hit(s, p) >= 0) { SetCursor_(LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32649 /* IDC_HAND */)); return TRUE; }
        }
        return defproc(h, m, wp, lp);
    }
    case 0x0084: {   /* WM_NCHITTEST: transparent away from links unless it has the focus */
        return defproc(h, m, wp, lp);
    }
    case 0x0400 + 0x300: {   /* LM_HITTEST */
        LHITTESTINFO_ *hi = (LHITTESTINFO_ *)lp;
        if (!hi || !tt_mem_readable(hi, sizeof(*hi)) || !tt_mem_writable(hi, sizeof(*hi))) return FALSE;
        int i = hit(s, hi->pt);
        if (i < 0) return FALSE;
        hi->item.mask = LIF_ITEMINDEX | LIF_STATE | LIF_ITEMID | LIF_URL;
        fill_item(s, i, &hi->item);
        return TRUE;
    }
    case 0x0400 + 0x301: {   /* LM_GETIDEALHEIGHT / LM_GETIDEALSIZE: wParam the width, lParam a SIZE */
        if (lp && !tt_mem_writable((void *)lp, sizeof(SIZE))) return 0;
        if (s->markup.empty()) {
            if (lp) { ((SIZE *)lp)->cx = 0; ((SIZE *)lp)->cy = 0; }
            return -1;
        }
        window_dc d(h, false);
        RECT c; client_rect(h, &c);
        int w = wp ? (int)wp : c.right - c.left;
        int max_x = 0;
        int height = d.dc ? layout(s, d.dc, w, false, &max_x, wp == 0) : 0;
        if (lp) {
            ((SIZE *)lp)->cx = w > 0 ? std::min(w, max_x) : max_x;
            ((SIZE *)lp)->cy = height;
        }
        return height;
    }
    case 0x0400 + 0x302: {   /* LM_SETITEM */
        std::unique_ptr<LITEM_> it_copy(new (std::nothrow) LITEM_{});
        if (!lp || !it_copy || !tt_peek_copy(it_copy.get(), (const void *)lp, sizeof *it_copy)) return FALSE;
        {
            tt::SysvScopedLock lk(s->mu);
            int i = find(s, it_copy.get());
            if (i < 0) return FALSE;
            link &l = s->links[(size_t)i];
            if (it_copy->mask & LIF_STATE) {
                UINT st = (l.state | (i == s->focus ? LIS_FOCUSED : 0)) & ~it_copy->stateMask;
                st |= it_copy->state & it_copy->stateMask;
                if (st & LIS_FOCUSED) s->focus = i; else if (s->focus == i) s->focus = -1;
                l.state = st & ~(UINT)LIS_FOCUSED;
            }
            if ((it_copy->mask & LIF_ITEMID) && (it_copy->mask & LIF_ITEMINDEX)) {
                size_t n = 0;
                if (tt_safe_wcsnlen(it_copy->szID, MAX_LINKID_TEXT, &n)) {
                    if (!tt::try_str_reserve(l.id, n)) return FALSE;
                    l.id.assign((const char16_t *)it_copy->szID, n);
                }
            }
            if (it_copy->mask & LIF_URL) {
                size_t n = 0;
                if (tt_safe_wcsnlen(it_copy->szUrl, L_MAX_URL_LENGTH, &n)) {
                    if (!tt::try_str_reserve(l.url, n)) return FALSE;
                    l.url.assign((const char16_t *)it_copy->szUrl, n);
                }
            }
        }
        invalidate(h);
        return TRUE;
    }
    case 0x0400 + 0x303: {   /* LM_GETITEM */
        std::unique_ptr<LITEM_> it_copy(new (std::nothrow) LITEM_{});
        if (!lp || !it_copy || !tt_peek_copy(it_copy.get(), (const void *)lp, sizeof *it_copy)) return FALSE;
        {
            tt::SysvScopedLock lk(s->mu);
            int i = find(s, it_copy.get());
            if (i < 0) return FALSE;
            link &l = s->links[(size_t)i];
            if (it_copy->mask & LIF_STATE) it_copy->state = (l.state | (i == s->focus ? LIS_FOCUSED : 0)) & it_copy->stateMask;
            if (it_copy->mask & LIF_ITEMID) text_out(l.id, it_copy->szID, MAX_LINKID_TEXT, false);
            if (it_copy->mask & LIF_URL) text_out(l.url, it_copy->szUrl, L_MAX_URL_LENGTH, false);
            if (it_copy->mask & LIF_ITEMINDEX) it_copy->iLink = i;
        }
        return tt_poke_copy((void *)lp, it_copy.get(), sizeof *it_copy) ? TRUE : FALSE;
    }
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

namespace tt_syslink_acc {

struct SlVar {
    USHORT vt, r1, r2, r3;
    union {
        LONG lVal;
        alignas(8) uint64_t u64;
        void *pdispVal;
        WCHAR *bstrVal;
        struct { void *pvRecord; void *pRecInfo; } brecord;
    };
};
static_assert(sizeof(SlVar) == (TT_64 ? 24 : 16), "SlVar size");

struct IDispatch_sl : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID *, WCHAR **, UINT, DWORD, LONG *) = 0;
    virtual HRESULT WINAPI Invoke(LONG, const GUID *, DWORD, WORD, void *, SlVar *, void *, UINT *) = 0;
};

struct IAccessible_sl : IDispatch_sl {
    virtual HRESULT WINAPI get_accParent(IDispatch_sl **) = 0;
    virtual HRESULT WINAPI get_accChildCount(LONG *) = 0;
    virtual HRESULT WINAPI get_accChild(SlVar, IDispatch_sl **) = 0;
    virtual HRESULT WINAPI get_accName(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI get_accValue(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI get_accDescription(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI get_accRole(SlVar, SlVar *) = 0;
    virtual HRESULT WINAPI get_accState(SlVar, SlVar *) = 0;
    virtual HRESULT WINAPI get_accHelp(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI get_accHelpTopic(WCHAR **, SlVar, LONG *) = 0;
    virtual HRESULT WINAPI get_accKeyboardShortcut(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI get_accFocus(SlVar *) = 0;
    virtual HRESULT WINAPI get_accSelection(SlVar *) = 0;
    virtual HRESULT WINAPI get_accDefaultAction(SlVar, WCHAR **) = 0;
    virtual HRESULT WINAPI accSelect(LONG, SlVar) = 0;
    virtual HRESULT WINAPI accLocation(LONG *, LONG *, LONG *, LONG *, SlVar) = 0;
    virtual HRESULT WINAPI accNavigate(LONG, SlVar, SlVar *) = 0;
    virtual HRESULT WINAPI accHitTest(LONG, LONG, SlVar *) = 0;
    virtual HRESULT WINAPI accDoDefaultAction(SlVar) = 0;
    virtual HRESULT WINAPI put_accName(SlVar, WCHAR *) = 0;
    virtual HRESULT WINAPI put_accValue(SlVar, WCHAR *) = 0;
};

struct IOleWindow_sl : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) = 0;
};

TT_GUID(IID_IDispatch_sl, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAccessible_sl, 0x618736E0, 0x3C3D, 0x11CF, 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(IID_IOleWindow_sl, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static WCHAR *alloc_bstr(const std::u16string &s) { return tt_alloc_bstr(s); }

class SysLinkAccessible final : public IAccessible_sl, public IOleWindow_sl {
    std::atomic<LONG> ref_{1};
    HWND hwnd_;
    __attribute__((always_inline)) tt::CtlRef<syslink> pin() const { return tt::ctl_pin<syslink>(hwnd_); }
    static bool child_id(const SlVar &v, LONG *out)
    {
        if (v.vt != 3 /* VT_I4 */) return false;
        *out = v.lVal;
        return true;
    }
public:
    explicit SysLinkAccessible(HWND h) : hwnd_(h) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return (HRESULT)0x80004003u /* E_POINTER */;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return (HRESULT)0x80004003u /* E_POINTER */;
        if (*piid == IID_IUnknown || *piid == IID_IDispatch_sl || *piid == IID_IAccessible_sl) {
            AddRef();
            *out = static_cast<IAccessible_sl *>(this);
            return 0;
        }
        if (*piid == IID_IOleWindow_sl) {
            AddRef();
            *out = static_cast<IOleWindow_sl *>(this);
            return 0;
        }
        return (HRESULT)0x80004002u /* E_NOINTERFACE */;
    }
    ULONG WINAPI AddRef() override { return (ULONG)ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = (ULONG)ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (!r) delete this;
        return r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *p) override { if (!p || !tt_mem_writable(p, sizeof *p)) return (HRESULT)0x80070057u; *p = 0; return 0; }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof *p)) *p = nullptr; return (HRESULT)0x8002000Bu; }
    HRESULT WINAPI GetIDsOfNames(const GUID *, WCHAR **, UINT, DWORD, LONG *) override { return (HRESULT)0x80004001u; }
    HRESULT WINAPI Invoke(LONG, const GUID *, DWORD, WORD, void *, SlVar *, void *, UINT *) override { return (HRESULT)0x80004001u; }
    HRESULT WINAPI get_accParent(IDispatch_sl **pp) override { if (pp && tt_mem_writable(pp, sizeof *pp)) *pp = nullptr; return 1 /* S_FALSE */; }
    HRESULT WINAPI get_accChildCount(LONG *cnt) override
    {
        if (!cnt || !tt_mem_writable(cnt, sizeof *cnt)) return (HRESULT)0x80004003u;
        auto r = pin();
        syslink *s = r.get();
        LONG n = 0;
        if (s) {
            tt::SysvScopedLock lk(s->mu);
            n = (LONG)s->links.size();
        }
        *cnt = n;
        return 0;
    }
    HRESULT WINAPI get_accChild(SlVar v, IDispatch_sl **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof *pp)) return (HRESULT)0x80004003u;
        *pp = nullptr;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
        }
        return 1 /* S_FALSE */;
    }
    HRESULT WINAPI get_accName(SlVar v, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return (HRESULT)0x80004003u;
        *out = nullptr;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        std::u16string name;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
            size_t total = 0;
            for (const run &rn : s->runs) {
                if (id == 0 || rn.link == id - 1) {
                    if (!tt::checked_add(total, rn.text.size(), &total)) return (HRESULT)0x8007000Eu;
                }
            }
            if (!tt::try_str_reserve(name, total)) return (HRESULT)0x8007000Eu;
            if (id == 0) {
                for (const run &rn : s->runs) name += rn.text;
            } else {
                for (const run &rn : s->runs) if (rn.link == id - 1) name += rn.text;
            }
        }
        WCHAR *b = alloc_bstr(name);
        if (!b) return (HRESULT)0x8007000Eu;
        if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return (HRESULT)0x80004003u; }
        return 0;
    }
    HRESULT WINAPI get_accValue(SlVar, WCHAR **out) override { if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return 1; }
    HRESULT WINAPI get_accDescription(SlVar, WCHAR **out) override { if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return 1; }
    HRESULT WINAPI get_accRole(SlVar v, SlVar *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return (HRESULT)0x80004003u;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
        }
        memset(out, 0, sizeof *out);
        out->vt = 3 /* VT_I4 */;
        out->lVal = (id == 0) ? 10 /* ROLE_SYSTEM_CLIENT */ : 30 /* ROLE_SYSTEM_LINK */;
        return 0;
    }
    HRESULT WINAPI get_accState(SlVar v, SlVar *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return (HRESULT)0x80004003u;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
        }
        memset(out, 0, sizeof *out);
        out->vt = 3 /* VT_I4 */;
        out->lVal = (id == 0) ? 0x00100000 /* STATE_SYSTEM_FOCUSABLE */
                              : (0x00100000 | 0x00400000 /* STATE_SYSTEM_FOCUSABLE | STATE_SYSTEM_LINKED */);
        return 0;
    }
    HRESULT WINAPI get_accHelp(SlVar, WCHAR **out) override { if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return 1; }
    HRESULT WINAPI get_accHelpTopic(WCHAR **out, SlVar, LONG *pid) override { if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; if (pid && tt_mem_writable(pid, sizeof *pid)) *pid = 0; return 1; }
    HRESULT WINAPI get_accKeyboardShortcut(SlVar, WCHAR **out) override { if (out && tt_mem_writable(out, sizeof *out)) *out = nullptr; return 1; }
    HRESULT WINAPI get_accFocus(SlVar *out) override { if (out && tt_mem_writable(out, sizeof *out)) memset(out, 0, sizeof *out); return 1; }
    HRESULT WINAPI get_accSelection(SlVar *out) override { if (out && tt_mem_writable(out, sizeof *out)) memset(out, 0, sizeof *out); return 1; }
    HRESULT WINAPI get_accDefaultAction(SlVar v, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return (HRESULT)0x80004003u;
        *out = nullptr;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
        }
        if (id == 0) return 1 /* S_FALSE */;
        WCHAR *b = alloc_bstr(u"Click");
        if (!b) return (HRESULT)0x8007000Eu;
        if (!tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return (HRESULT)0x80004003u; }
        return 0;
    }
    HRESULT WINAPI accSelect(LONG, SlVar) override { return 1; }
    HRESULT WINAPI accLocation(LONG *px, LONG *py, LONG *pcx, LONG *pcy, SlVar v) override
    {
        if (!px || !py || !pcx || !pcy ||
            !tt_mem_writable(px, sizeof *px) || !tt_mem_writable(py, sizeof *py) ||
            !tt_mem_writable(pcx, sizeof *pcx) || !tt_mem_writable(pcy, sizeof *pcy))
            return (HRESULT)0x80004003u;
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id < 0) return (HRESULT)0x80070057u;
        std::vector<RECT> rs;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
            if (id > 0) {
                const auto &src = s->links[(size_t)(id - 1)].rects;
                if (!tt::try_vec_grow(rs, src.size())) return (HRESULT)0x8007000Eu;
                rs.assign(src.begin(), src.end());
            }
        }
        if (id == 0) {
            RECT rc = {};
            window_rect(hwnd_, &rc);
            *px = rc.left; *py = rc.top; *pcx = rc.right - rc.left; *pcy = rc.bottom - rc.top;
            return 0;
        }
        if (rs.empty()) {
            relayout(s);
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
            const auto &src = s->links[(size_t)(id - 1)].rects;
            if (!tt::try_vec_grow(rs, src.size())) return (HRESULT)0x8007000Eu;
            rs.assign(src.begin(), src.end());
        }
        RECT u = {};
        for (size_t k = 0; k < rs.size(); k++) {
            if (k == 0) u = rs[k];
            else {
                if (rs[k].left < u.left) u.left = rs[k].left;
                if (rs[k].top < u.top) u.top = rs[k].top;
                if (rs[k].right > u.right) u.right = rs[k].right;
                if (rs[k].bottom > u.bottom) u.bottom = rs[k].bottom;
            }
        }
        POINT pt = { u.left, u.top };
        client_to_screen(hwnd_, &pt);
        *px = pt.x; *py = pt.y; *pcx = u.right - u.left; *pcy = u.bottom - u.top;
        return 0;
    }
    HRESULT WINAPI accNavigate(LONG, SlVar, SlVar *out) override { if (out && tt_mem_writable(out, sizeof *out)) memset(out, 0, sizeof *out); return 1; }
    HRESULT WINAPI accHitTest(LONG, LONG, SlVar *out) override { if (out && tt_mem_writable(out, sizeof *out)) memset(out, 0, sizeof *out); return 1; }
    HRESULT WINAPI accDoDefaultAction(SlVar v) override
    {
        LONG id = 0;
        auto r = pin();
        syslink *s = r.get();
        if (!child_id(v, &id) || !s || id <= 0) return (HRESULT)0x80070057u /* E_INVALIDARG */;
        {
            tt::SysvScopedLock lk(s->mu);
            if (id > (LONG)s->links.size()) return (HRESULT)0x80070057u;
        }
        send_notify(s, (int)(id - 1), NM_CLICK);
        return 0;
    }
    HRESULT WINAPI put_accName(SlVar, WCHAR *) override { return (HRESULT)0x80004001u; }
    HRESULT WINAPI put_accValue(SlVar, WCHAR *) override { return (HRESULT)0x80004001u; }
    HRESULT WINAPI GetWindow(HWND *phwnd) override
    {
        if (!phwnd || !tt_mem_writable(phwnd, sizeof *phwnd)) return (HRESULT)0x80004003u;
        *phwnd = hwnd_;
        return 0;
    }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return (HRESULT)0x80004001u; }
};

}   // namespace tt_syslink_acc

static LRESULT tt_syslink_get_object(HWND h, WPARAM wp)
{
    UI("oleacc", LresultFromObject, LRESULT (WINAPI *)(const GUID *, WPARAM, tt::IUnknown *));
    if (!LresultFromObject_) return 0;
    auto *acc = new (std::nothrow) tt_syslink_acc::SysLinkAccessible(h);
    if (!acc) return 0;
    LRESULT lr = LresultFromObject_(&tt_syslink_acc::IID_IAccessible_sl, wp, static_cast<tt_syslink_acc::IAccessible_sl *>(acc));
    acc->Release();
    return lr;
}

WNDPROC tt_syslink_proc(void) { return (WNDPROC)syslink_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_syslink, (void *)syslink_proc)
