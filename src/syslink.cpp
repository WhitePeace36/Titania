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
#include "nls.h"
#include <vector>

using namespace tt_ui;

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
struct syslink {
    HWND hwnd = nullptr;
    std::u16string markup;
    std::vector<run> runs;
    std::vector<link> links;
    int focus = -1, pressed = -1;
    HANDLE font = nullptr;
    bool focused = false;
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
    std::vector<link> old = s->links;
    s->runs.clear(); s->links.clear();
    const std::u16string &t = s->markup;
    int cur = -1;
    std::u16string text;
    auto flush = [&] { if (!text.empty()) { s->runs.push_back({ text, cur }); text.clear(); } };
    for (size_t i = 0; i < t.size(); i++) {
        if (t[i] == u'<') {
            size_t e = t.find(u'>', i);
            if (e != std::u16string::npos) {
                std::u16string tag = t.substr(i + 1, e - i - 1);
                if (cur < 0 && !tag.empty() && (tag[0] == u'a' || tag[0] == u'A') && (tag.size() == 1 || tag[1] == u' ')) {
                    flush();
                    link l; l.id = attr(tag, u"id"); l.url = attr(tag, u"href");
                    s->links.push_back(l);
                    cur = (int)s->links.size() - 1;
                    i = e;
                    continue;
                }
                if (cur >= 0 && (tag == u"/a" || tag == u"/A")) { flush(); cur = -1; i = e; continue; }
            }
        }
        text += t[i];
    }
    flush();
    /* states that applications set survive a new text for the same links */
    for (size_t i = 0; i < s->links.size() && i < old.size(); i++) s->links[i].state = old[i].state;
    if (s->focus >= (int)s->links.size()) s->focus = -1;
}

/* lay the runs out in width w: word by word; with a DC, each link's rectangles are kept */
int layout(syslink *s, HDC dc, int w, bool draw, int *max_x_out = nullptr)
{
    gdi g(dc);
    HANDLE of = s->font ? g.select(s->font) : nullptr;
    int lh = g.line_height(), x = 0, y = 0, max_x = 0;
    DWORD st = style_of(s->hwnd);
    bool prefix = !(st & LWS_NOPREFIX);
    for (link &l : s->links) l.rects.clear();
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
            if (wd.link >= 0) s->links[(size_t)wd.link].rects.push_back(r);
            if (draw) {
                bool islink = wd.link >= 0;
                UINT lst = islink ? s->links[(size_t)wd.link].state : 0;
                g.fg(syscolor(!enabled(s->hwnd) || (islink && !(lst & LIS_ENABLED)) ? COLOR_GRAYTEXT : islink ? COLOR_HOTLIGHT : COLOR_WINDOWTEXT));
                g.text(wd.text, r, 0x20 | (prefix ? 0 : 0x800));
                if (islink) g.line(r.left, r.bottom - 2, r.right, r.bottom - 1, syscolor(lst & LIS_ENABLED ? COLOR_HOTLIGHT : COLOR_GRAYTEXT));
            }
        }
        line.clear();
        if (!last) { y += lh; x = 0; }
    };
    for (const run &r : s->runs) {
        size_t i = 0;
        while (i < r.text.size()) {
            if (r.text[i] == u'\n' || (r.text[i] == u'\r' && i + 1 < r.text.size() && r.text[i + 1] == u'\n')) { emit(false); i += r.text[i] == u'\r' ? 2 : 1; continue; }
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

void paint(syslink *s, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(s->hwnd, &c);
    if (!(style_of(s->hwnd) & LWS_TRANSPARENT)) {
        HWND p = notify_target(s->hwnd);
        HANDLE br = p ? (HANDLE)send(p, 0x0138 /* WM_CTLCOLORSTATIC */, (WPARAM)dc, (LPARAM)s->hwnd) : nullptr;
        g.fill(c, br ? br : sysbrush(COLOR_BTNFACE));
    }
    g.mode(1);
    layout(s, dc, c.right - c.left, true);
    if (s->focused && s->focus >= 0) for (const RECT &r : s->links[(size_t)s->focus].rects) g.focus(r);
}

int hit(syslink *s, POINT p)
{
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
    if (i < 0 || i >= (int)s->links.size()) return;
    NMLINK_ nm = {};
    nm.item.mask = LIF_ITEMINDEX | LIF_STATE | LIF_ITEMID | LIF_URL;
    fill_item(s, i, &nm.item);
    notify(s->hwnd, &nm.hdr, (UINT)code);
}
/* the link an LITEM names: by index, else by id */
int find(syslink *s, const LITEM_ *it)
{
    if (!it) return -1;
    if (it->mask & LIF_ITEMINDEX) return it->iLink >= 0 && it->iLink < (int)s->links.size() ? it->iLink : -1;
    if (it->mask & LIF_ITEMID) {
        std::u16string id((const char16_t *)it->szID);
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
    syslink *s = ctl_get<syslink>(h);
    if (!s && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {
        s = ctl_attach<syslink>(h);
        if (!s) return FALSE;
        s->hwnd = h;
        const CREATESTRUCTW_ *cs = (const CREATESTRUCTW_ *)lp;
        LRESULT r = defproc(h, m, wp, lp);
        tt_window *w = tt_window_get(h);
        (void)cs;
        if (w && w->title) s->markup = (const char16_t *)w->title;
        parse(s);
        return r;
    }
    case 0x0001: relayout(s); return 0;
    case 0x0082: ctl_detach<syslink>(h); return defproc(h, m, wp, lp);
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(s, dc); }); return 0;
    case 0x0005: relayout(s); invalidate(h); return 0;
    case 0x000C: {   /* WM_SETTEXT */
        LRESULT r = defproc(h, m, wp, lp);
        tt_window *w = tt_window_get(h);
        s->markup = w && w->title ? std::u16string((const char16_t *)w->title) : u"";
        parse(s); relayout(s); invalidate(h);
        return r;
    }
    case 0x0030: s->font = (HANDLE)wp; relayout(s); if (lp) invalidate(h); return 0;
    case 0x0031: return (LRESULT)s->font;
    case 0x0007:   /* WM_SETFOCUS: the first link (Shift+Tab: the last) */
        s->focused = true;
        if (s->focus < 0) s->focus = key_down(0x10) ? next_link(s, (int)s->links.size(), -1) : next_link(s, -1, 1);
        invalidate(h);
        return 0;
    case 0x0008: s->focused = false; invalidate(h); return 0;
    case 0x0087: {   /* WM_GETDLGCODE: Tab stays inside while there are more links that way */
        LRESULT r = 0x80;   /* DLGC_WANTCHARS */
        const MSG *msg = (const MSG *)lp;
        if (msg && msg->message == 0x0100 && msg->wParam == 0x09 && next_link(s, s->focus, key_down(0x10) ? -1 : 1) >= 0) r |= 0x2 /* DLGC_WANTTAB */;
        if (msg && msg->message == 0x0100 && msg->wParam == 0x0D && !(style_of(h) & LWS_IGNORERETURN) && s->focus >= 0) r |= 0x4 /* DLGC_WANTALLKEYS */;
        return r;
    }
    case 0x0100:   /* WM_KEYDOWN */
        if (wp == 0x09) { int n = next_link(s, s->focus, key_down(0x10) ? -1 : 1); if (n >= 0) { s->focus = n; invalidate(h); } return 0; }
        if (wp == 0x0D && !(style_of(h) & LWS_IGNORERETURN)) { send_notify(s, s->focus, NM_RETURN); return 0; }
        if (wp == 0x20) { send_notify(s, s->focus, NM_CLICK); return 0; }
        return 0;
    case 0x0201: {   /* WM_LBUTTONDOWN */
        POINT p = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hit(s, p);
        if (i >= 0 && (s->links[(size_t)i].state & LIS_ENABLED)) {
            s->focus = i; s->pressed = i;
            set_focus(h); set_capture(h);
            invalidate(h);
        }
        return 0;
    }
    case 0x0202: {   /* WM_LBUTTONUP */
        if (get_capture() == h) release_capture();
        POINT p = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hit(s, p), was = s->pressed;
        s->pressed = -1;
        if (i >= 0 && i == was) send_notify(s, i, NM_CLICK);
        return 0;
    }
    case 0x0020: {   /* WM_SETCURSOR: the hand over links */
        if (UI_LOWORD(lp) == 1) {
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *)); UI("user32", SetCursor, HANDLE (WINAPI *)(HANDLE)); UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
            POINT p; GetCursorPos_(&p); screen_to_client(h, &p);
            if (hit(s, p) >= 0) { SetCursor_(LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32649 /* IDC_HAND */)); return TRUE; }
        }
        return defproc(h, m, wp, lp);
    }
    case 0x0084: {   /* WM_NCHITTEST: transparent away from links unless it has the focus */
        return defproc(h, m, wp, lp);
    }
    case 0x0400 + 0x300: {   /* LM_HITTEST */
        LHITTESTINFO_ *hi = (LHITTESTINFO_ *)lp;
        if (!hi) return FALSE;
        int i = hit(s, hi->pt);
        if (i < 0) return FALSE;
        hi->item.mask = LIF_ITEMINDEX | LIF_STATE | LIF_ITEMID | LIF_URL;
        fill_item(s, i, &hi->item);
        return TRUE;
    }
    case 0x0400 + 0x301: {   /* LM_GETIDEALHEIGHT / LM_GETIDEALSIZE: wParam the width, lParam a SIZE */
        if (s->markup.empty()) {
            if (lp) { ((SIZE *)lp)->cx = 0; ((SIZE *)lp)->cy = 0; }
            return -1;
        }
        window_dc d(h, false);
        RECT c; client_rect(h, &c);
        int w = wp ? (int)wp : c.right - c.left;
        int max_x = 0;
        int height = d.dc ? layout(s, d.dc, w, false, &max_x) : 0;
        if (lp) {
            ((SIZE *)lp)->cx = w > 0 ? std::min(w, max_x) : max_x;
            ((SIZE *)lp)->cy = height;
        }
        if (d.dc && wp) relayout(s);
        return height;
    }
    case 0x0400 + 0x302: {   /* LM_SETITEM */
        LITEM_ *it = (LITEM_ *)lp;
        int i = find(s, it);
        if (i < 0) return FALSE;
        link &l = s->links[(size_t)i];
        if (it->mask & LIF_STATE) {
            UINT st = (l.state | (i == s->focus ? LIS_FOCUSED : 0)) & ~it->stateMask;
            st |= it->state & it->stateMask;
            if (st & LIS_FOCUSED) s->focus = i; else if (s->focus == i) s->focus = -1;
            l.state = st & ~(UINT)LIS_FOCUSED;
        }
        if ((it->mask & LIF_ITEMID) && (it->mask & LIF_ITEMINDEX)) l.id = (const char16_t *)it->szID;
        if (it->mask & LIF_URL) l.url = (const char16_t *)it->szUrl;
        invalidate(h);
        return TRUE;
    }
    case 0x0400 + 0x303: {   /* LM_GETITEM */
        LITEM_ *it = (LITEM_ *)lp;
        int i = find(s, it);
        if (i < 0) return FALSE;
        link &l = s->links[(size_t)i];
        if (it->mask & LIF_STATE) it->state = (l.state | (i == s->focus ? LIS_FOCUSED : 0)) & it->stateMask;
        if (it->mask & LIF_ITEMID) text_out(l.id, it->szID, MAX_LINKID_TEXT, false);
        if (it->mask & LIF_URL) text_out(l.url, it->szUrl, L_MAX_URL_LENGTH, false);
        if (it->mask & LIF_ITEMINDEX) it->iLink = i;
        return TRUE;
    }
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_syslink_proc(void) { return (WNDPROC)syslink_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_syslink, (void *)syslink_proc)
