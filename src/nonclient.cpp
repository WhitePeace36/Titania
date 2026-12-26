/*
 * The non-client area (user32): what DefWindowProc does for WM_NCHITTEST, WM_NCPAINT, the
 * non-client mouse messages, WM_SYSCOMMAND's scroll and menu commands and the menu keys.
 *
 * Geometry comes from tt_nc_layout (user32.cpp). A toplevel's caption and borders are drawn by the
 * compositor (server-side decorations); inside its surface Titania draws the menu bar, the client
 * edge and the scroll bars. Child windows get their whole frame drawn here: borders (WS_BORDER,
 * WS_DLGFRAME, WS_THICKFRAME, WS_EX_STATICEDGE), a caption (MDI-style children), the client edge.
 *
 * Mouse input reaches the non-client messages through the hit test done when a thread retrieves
 * its input (user32.cpp, hit_test_input). A click on a scroll bar or the menu bar becomes
 * WM_SYSCOMMAND (SC_VSCROLL / SC_HSCROLL / SC_MOUSEMENU), as on Windows, so applications can
 * intercept it; DefWindowProc then tracks the bar (scrollbar.cpp) or the menu (menu.cpp). A press on
 * the caption or a sizing border becomes SC_MOVE / SC_SIZE, which the compositor runs (user32.cpp,
 * move_size_loop).
 */
#include "ui.h"
#include "util/unwind_undo.h"

namespace {
void nc_release_dc_unwind(void *p)
{
    HDC dc = (HDC)p;
    if (!dc) return;
    UI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, HANDLE));
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    if (SelectClipRgn_) SelectClipRgn_(dc, nullptr);
    if (ReleaseDC_) ReleaseDC_(nullptr, dc);
}
void nc_delete_obj_unwind(void *p)
{
    if (!p) return;
    UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    if (DeleteObject_) DeleteObject_(p);
}
void nc_release_cap_unwind(void *p)
{
    HWND h = (HWND)p;
    if (!h) return;
    UI("user32", GetCapture, HWND (WINAPI *)(void));
    UI("user32", ReleaseCapture, BOOL (WINAPI *)(void));
    if (GetCapture_ && ReleaseCapture_ && GetCapture_() == h) ReleaseCapture_();
}
} // namespace

using namespace tt_ui;

void tt_scroll_paint_nc(HWND h, HDC dc, bool whole);                 /* scrollbar.cpp */
void tt_scroll_track_nc(HWND h, int bar, POINT screen);
void tt_menu_paint_bar(HWND h, HDC dc, const RECT &r);   /* menu.cpp */
void tt_menu_track_bar(HWND h, POINT screen);
void tt_menu_track_key(HWND h, WCHAR ch);

enum { HTERROR = -2, HTTRANSPARENT = -1, HTNOWHERE = 0, HTCLIENT = 1, HTCAPTION = 2, HTSYSMENU = 3, HTSIZE = 4, HTMENU = 5, HTHSCROLL = 6,
       HTVSCROLL = 7, HTLEFT = 10, HTRIGHT = 11, HTTOP = 12, HTTOPLEFT = 13, HTTOPRIGHT = 14, HTBOTTOM = 15, HTBOTTOMLEFT = 16,
       HTBOTTOMRIGHT = 17, HTBORDER = 18 };
constexpr DWORD WS_CHILD_ = 0x40000000, WS_THICKFRAME_ = 0x40000, WS_DLGFRAME_ = 0x400000, WS_BORDER_ = 0x800000;

static POINT window_origin(tt_window *w)
{
    LONG x, y; tt_window_client_origin(w, &x, &y);
    RECT wc = tt_rect_load(&w->client);
    return { x - wc.left, y - wc.top };
}

LRESULT tt_nc_hittest(HWND h, POINT pt)
{
    tt_window *w = tt_window_get(h);
    if (!w) return HTNOWHERE;
    POINT o = window_origin(w);
    POINT p = { pt.x - o.x, pt.y - o.y };
    RECT r = tt_rect_load(&w->rect), wc = tt_rect_load(&w->client);
    RECT wr = { 0, 0, r.right - r.left, r.bottom - r.top };
    if (!pt_in(wr, p)) return HTNOWHERE;
    if (pt_in(wc, p)) return HTCLIENT;
    tt_nc_parts n; tt_nc_layout(w, &n);
    if (pt_in(n.caption, p)) {
        if ((w->style & 0x00080000u /* WS_SYSMENU */) && !(w->exstyle & 0x00000080u /* WS_EX_TOOLWINDOW */) &&
            p.x < n.caption.left + (n.caption.bottom - n.caption.top))
            return HTSYSMENU;
        return HTCAPTION;
    }
    if (!pt_in(n.frame, p)) {
        if (!tt_is_child(w) && p.y < n.frame.top && p.y >= n.border && p.x >= n.border && p.x < wr.right - n.border) return HTCAPTION;
        if (w->style & WS_THICKFRAME_) {   /* sizing borders, corners a caption-height long */
            int c = 16;
            bool l = p.x < n.frame.left, r = p.x >= n.frame.right, t = p.y < n.border, b = p.y >= n.frame.bottom;
            if (t || b) { if (p.x < c) return t ? HTTOPLEFT : HTBOTTOMLEFT; if (p.x >= wr.right - c) return t ? HTTOPRIGHT : HTBOTTOMRIGHT; return t ? HTTOP : HTBOTTOM; }
            if (l || r) { if (p.y < c) return l ? HTTOPLEFT : HTTOPRIGHT; if (p.y >= wr.bottom - c) return l ? HTBOTTOMLEFT : HTBOTTOMRIGHT; return l ? HTLEFT : HTRIGHT; }
        }
        return HTBORDER;
    }
    if (pt_in(n.menu, p)) return HTMENU;
    if (pt_in(n.vscroll, p)) return HTVSCROLL;
    if (pt_in(n.hscroll, p)) return HTHSCROLL;
    if (pt_in(n.sizebox, p)) return HTSIZE;
    return HTNOWHERE;   /* the client edge, or a non-client area the window made itself */
}

void tt_nc_paint(HWND h, WPARAM wp)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->visible) return;
    tt_nc_parts n; tt_nc_layout(w, &n);
    bool child = tt_is_child(w);
    if (!(child && n.border > 0) && rect_empty(n.caption) && rect_empty(n.menu) && rect_empty(n.edge) && rect_empty(n.vscroll) && rect_empty(n.hscroll)) return;
    window_dc d(h, true);
    if (!d.dc) return;
    tt::UnwindUndo dc_undo(d.dc, nc_release_dc_unwind);
    HANDLE clip = nullptr;
    tt::UnwindUndo clip_undo(nullptr, nc_delete_obj_unwind);
    POINT orig = window_origin(w);
    if (wp > 1) {
        UI("gdi32", CreateRectRgn, HANDLE (WINAPI *)(int, int, int, int));
        UI("gdi32", CombineRgn, int (WINAPI *)(HANDLE, HANDLE, HANDLE, int));
        UI("gdi32", OffsetRgn, int (WINAPI *)(HANDLE, int, int));
        UI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, HANDLE));
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        if (CreateRectRgn_ && CombineRgn_ && OffsetRgn_ && SelectClipRgn_ && DeleteObject_) {
            HANDLE tmp = CreateRectRgn_(0, 0, 0, 0);
            if (tmp) {
                if (CombineRgn_(tmp, (HANDLE)wp, nullptr, 5 /* RGN_COPY */) != 0) {
                    OffsetRgn_(tmp, -orig.x, -orig.y);
                    SelectClipRgn_(d.dc, tmp);
                    clip = tmp;
                    clip_undo.held(clip);
                } else {
                    DeleteObject_(tmp);
                }
            }
        }
    }
    gdi g(d.dc);
    RECT r0 = tt_rect_load(&w->rect);
    RECT wr = { 0, 0, r0.right - r0.left, r0.bottom - r0.top };
    if (child && n.border > 0) {
        RECT r = wr;
        bool stat = w->exstyle & 0x20000 /* WS_EX_STATICEDGE */;
        if ((w->style & WS_THICKFRAME_) || (w->style & WS_DLGFRAME_) || (w->exstyle & 0x1 /* WS_EX_DLGMODALFRAME */)) {
            int b = n.border - (stat ? 1 : 0);
            RECT strips[4] = { { 0, 0, wr.right, b }, { 0, wr.bottom - b, wr.right, wr.bottom }, { 0, 0, b, wr.bottom }, { wr.right - b, 0, wr.right, wr.bottom } };
            for (RECT &s : strips) g.fill(s, sysbrush(COLOR_BTNFACE));
            g.edge(wr, 0x5 /* EDGE_RAISED */, 0xF /* BF_RECT */);
            r = { b, b, wr.right - b, wr.bottom - b };
        } else if (w->style & WS_BORDER_) {
            g.frame(wr, sysbrush(COLOR_WINDOWFRAME));
            r = { 1, 1, wr.right - 1, wr.bottom - 1 };
        }
        if (stat) g.edge(r, 0x2 /* BDR_SUNKENOUTER */, 0xF);
    }
    if (!rect_empty(n.caption)) {
        g.fill(n.caption, sysbrush(COLOR_ACTIVECAPTION));
        RECT tr = { n.caption.left + 4, n.caption.top, n.caption.right - 2, n.caption.bottom };
        HANDLE of = g.select(default_font());
        DWORD ofg = g.fg(syscolor(COLOR_CAPTIONTEXT)); int om = g.mode(1 /* TRANSPARENT */);
        g.text(window_text(h), tr, 0x20 | 0x4 | 0x800 | 0x8000 /* DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS */);
        g.fg(ofg); g.mode(om); g.select(of);
    }
    if (!rect_empty(n.menu)) tt_menu_paint_bar(h, d.dc, n.menu);
    if (!rect_empty(n.edge)) g.edge(n.edge, 0xA /* EDGE_SUNKEN */, 0xF);
    bool unclip_scroll = false;
    if (clip) {
        UI("gdi32", RectInRegion, BOOL (WINAPI *)(HANDLE, const RECT *));
        UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
        UI("uxtheme", IsThemeActive, BOOL (WINAPI *)(void));
        tt::GuestScratch<POINT> cur;
        if (RectInRegion_ && GetCursorPos_ && cur && (!IsThemeActive_ || IsThemeActive_()) && GetCursorPos_(cur.get())) {
            POINT p = { cur->x - orig.x, cur->y - orig.y };
            if ((!rect_empty(n.hscroll) && RectInRegion_(clip, &n.hscroll) && pt_in(n.hscroll, p)) ||
                (!rect_empty(n.vscroll) && RectInRegion_(clip, &n.vscroll) && pt_in(n.vscroll, p))) {
                UI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, HANDLE));
                if (SelectClipRgn_) { SelectClipRgn_(d.dc, nullptr); unclip_scroll = true; }
            }
        }
    }
    tt_scroll_paint_nc(h, d.dc, !clip || unclip_scroll);
    if (unclip_scroll) {
        UI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, HANDLE));
        if (SelectClipRgn_) SelectClipRgn_(d.dc, clip);
    }
    if (!rect_empty(n.sizebox)) {
        if (tt_window *w2 = tt_window_get(h)) {
            g.fill(n.sizebox, sysbrush(COLOR_BTNFACE));
            if (!child && (w2->style & WS_THICKFRAME_)) g.fctl(n.sizebox, 3 /* DFC_SCROLL */, 8 /* DFCS_SCROLLSIZEGRIP */);
        }
    }
    if (clip) {
        UI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, HANDLE));
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        if (SelectClipRgn_) SelectClipRgn_(d.dc, nullptr);
        clip_undo.end();
        if (DeleteObject_) DeleteObject_(clip);
    }
    dc_undo.end();
}

/* WM_NCLBUTTONDOWN and friends: scroll bars and the menu bar run through WM_SYSCOMMAND */
LRESULT tt_nc_mouse(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x00A4 /* WM_NCRBUTTONDOWN */ && (wp == HTCAPTION || wp == HTSYSMENU)) {
        UI("user32", SetCapture, HWND (WINAPI *)(HWND));
        UI("user32", GetCapture, HWND (WINAPI *)(void));
        UI("user32", ReleaseCapture, BOOL (WINAPI *)(void));
        UI("user32", PeekMessageW, BOOL (WINAPI *)(MSG *, HWND, UINT, UINT, UINT));
        UI("user32", WaitMessage, BOOL (WINAPI *)(void));
        UI("user32", DispatchMessageW, LRESULT (WINAPI *)(const MSG *));
        if (SetCapture_ && GetCapture_ && ReleaseCapture_ && PeekMessageW_ && WaitMessage_ && DispatchMessageW_) {
            tt::GuestScratch<MSG> msg_buf;
            tt::UnwindUndo msg_undo(msg_buf.heap ? (void *)msg_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
            MSG *mp = msg_buf ? msg_buf.get() : &msg_buf.local;
            tt::UnwindUndo cap_undo(nullptr, nc_release_cap_unwind);
            SetCapture_(h);
            cap_undo.held(h);
            bool fire_ctx = false;
            LPARAM up_lp = lp;
            while (tt_window_get(h) && GetCapture_() == h) {
                if (!PeekMessageW_(mp, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                    WaitMessage_();
                    continue;
                }
                if (mp->message == 0x0012 /* WM_QUIT */) {
                    UI("user32", PostQuitMessage, void (WINAPI *)(int));
                    if (PostQuitMessage_) PostQuitMessage_((int)mp->wParam);
                    break;
                }
                if (mp->message == 0x0205 /* WM_RBUTTONUP */ || mp->message == 0x00A5 /* WM_NCRBUTTONUP */) {
                    POINT pt = mp->pt;
                    LPARAM spt = (LPARAM)(uint32_t)(((uint32_t)(uint16_t)pt.y << 16) | (uint32_t)(uint16_t)pt.x);
                    LRESULT ht = tt_nc_hittest(h, pt);
                    if (ht == HTCAPTION || ht == HTSYSMENU) { fire_ctx = true; up_lp = spt; }
                    break;
                }
                if (mp->message == 0x001F /* WM_CANCELMODE */) break;
                DispatchMessageW_(mp);
            }
            cap_undo.end();
            if (GetCapture_() == h) ReleaseCapture_();
            if (fire_ctx && tt_window_get(h)) send(h, 0x007B /* WM_CONTEXTMENU */, (WPARAM)h, up_lp);
        }
        return 0;
    }
    if (m != 0x00A1 /* WM_NCLBUTTONDOWN */ && m != 0x00A3 /* WM_NCLBUTTONDBLCLK */) return 0;
    switch (wp) {
    case HTVSCROLL: send(h, 0x0112 /* WM_SYSCOMMAND */, 0xF070 /* SC_VSCROLL */ + HTVSCROLL, lp); break;
    case HTHSCROLL: send(h, 0x0112, 0xF080 /* SC_HSCROLL */ + HTHSCROLL, lp); break;
    case HTMENU: send(h, 0x0112, 0xF090 /* SC_MOUSEMENU */ + HTMENU, lp); break;
    case HTCAPTION: if (m == 0x00A1) send(h, 0x0112, 0xF010 /* SC_MOVE */ + HTCAPTION, lp); break;   /* the compositor moves it */
    case HTLEFT: case HTRIGHT: case HTTOP: case HTTOPLEFT: case HTTOPRIGHT: case HTBOTTOM: case HTBOTTOMLEFT: case HTBOTTOMRIGHT:
        if (m == 0x00A1) send(h, 0x0112, 0xF000 /* SC_SIZE */ + (wp - HTLEFT + 1) /* WMSZ_LEFT ... WMSZ_BOTTOMRIGHT */, lp);
        break;
    }
    return 0;
}

bool tt_nc_syscommand(HWND h, WPARAM wp, LPARAM lp)
{
    POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
    switch (wp & 0xFFF0) {
    case 0xF070: tt_scroll_track_nc(h, 1 /* SB_VERT */, pt); return true;   /* SC_VSCROLL */
    case 0xF080: tt_scroll_track_nc(h, 0 /* SB_HORZ */, pt); return true;   /* SC_HSCROLL */
    case 0xF090: tt_menu_track_bar(h, pt); return true;                     /* SC_MOUSEMENU */
    case 0xF100: tt_menu_track_key(h, (WCHAR)lp); return true;              /* SC_KEYMENU */
    }
    return false;
}

/* Alt pressed and released alone, or F10, opens the menu bar; Alt+letter its matching menu */
static thread_local bool alt_alone;
bool tt_nc_key(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case 0x0104:   /* WM_SYSKEYDOWN */
        if (wp != 0x12 /* VK_MENU */) alt_alone = false;
        else if (!(lp & (1 << 30))) alt_alone = true;   /* not a repeat */
        return false;
    case 0x0105:   /* WM_SYSKEYUP */
        if ((wp == 0x12 || wp == 0x79 /* VK_F10 */) && (alt_alone || wp == 0x79)) { alt_alone = false; send(h, 0x0112, 0xF100 /* SC_KEYMENU */, 0); return true; }
        alt_alone = false;
        return false;
    case 0x0106:   /* WM_SYSCHAR */
        alt_alone = false;
        if (!(lp & (1 << 29)) || !wp || wp == '\t' || wp == 0x1B) return false;
        if (wp == ' ' && tt_is_child_style(style_of(h))) { if (HWND p = parent_of(h)) send(p, 0x0106, wp, lp); return true; }
        send(h, 0x0112, 0xF100, (LPARAM)wp);
        return true;
    }
    return false;
}
