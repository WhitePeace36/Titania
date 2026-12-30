/*
 * comctl32: the tab control (SysTabControl32), classic look.
 *
 *  - Items in both character sets (TCM_INSERTITEM / SETITEM / GETITEM / DELETEITEM /
 *    DELETEALLITEMS) with text, image, state (TCIS_BUTTONPRESSED / TCIS_HIGHLIGHTED) and the
 *    application data (TCM_SETITEMEXTRA bytes, lParam by default).
 *  - Selection and focus: TCM_SETCURSEL (no notifications), TCM_SETCURFOCUS (TCN_SELCHANGING, which
 *    may refuse, then TCN_SELCHANGE, unless TCS_BUTTONS), TCM_GETCURSEL / GETCURFOCUS, DESELECTALL,
 *    HIGHLIGHTITEM; the first item inserted (outside TCS_BUTTONS: any inserted while nothing has the focus) is selected.
 *  - Layout: tab width from the text, the image and the padding (TCM_SETPADDING), the minimum width
 *    (TCM_SETMINTABWIDTH), TCS_FIXEDWIDTH with TCM_SETITEMSIZE, multi-line rows (TCS_MULTILINE,
 *    evened out unless TCS_RAGGEDRIGHT), TCS_BUTTONS / TCS_FLATBUTTONS, TCS_BOTTOM;
 *    TCM_GETITEMRECT, TCM_GETROWCOUNT, TCM_HITTEST, TCM_ADJUSTRECT. A single-line strip wider than the
 *    control scrolls with an up-down child, as on Windows.
 *  - Keyboard: Left/Right (and Up/Down), Home/End with TCN_KEYDOWN first. Mouse: a click selects
 *    (TCS_FOCUSONBUTTONDOWN also takes the focus), NM_CLICK / NM_RCLICK.
 *  - TCS_OWNERDRAWFIXED tabs are drawn by the parent (WM_DRAWITEM with ODT_TAB); TCS_TOOLTIPS keeps a
 *    tooltip tool per tab.
 */
#include "ui.h"
#include "controls_ref.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstddef>
#include <vector>

using namespace tt_ui;

namespace {

enum { TCS_SCROLLOPPOSITE = 1, TCS_BOTTOM = 2, TCS_MULTISELECT = 4, TCS_FLATBUTTONS = 8, TCS_FORCEICONLEFT = 0x10, TCS_FORCELABELLEFT = 0x20,
       TCS_HOTTRACK = 0x40, TCS_VERTICAL = 0x80, TCS_BUTTONS = 0x100, TCS_MULTILINE = 0x200, TCS_FIXEDWIDTH = 0x400, TCS_RAGGEDRIGHT = 0x800,
       TCS_FOCUSONBUTTONDOWN = 0x1000, TCS_OWNERDRAWFIXED = 0x2000, TCS_TOOLTIPS = 0x4000, TCS_FOCUSNEVER = 0x8000 };
enum { TCIF_TEXT = 1, TCIF_IMAGE = 2, TCIF_RTLREADING = 4, TCIF_PARAM = 8, TCIF_STATE = 0x10 };
enum { TCIS_BUTTONPRESSED = 1, TCIS_HIGHLIGHTED = 2 };
enum { TCHT_NOWHERE = 1, TCHT_ONITEMICON = 2, TCHT_ONITEMLABEL = 4, TCHT_ONITEM = 6 };
enum { TCN_KEYDOWN = -550, TCN_SELCHANGE = -551, TCN_SELCHANGING = -552, TCN_FOCUSCHANGE = -554 };
enum { NM_CLICK = -2, NM_RCLICK = -5, NM_TOOLTIPSCREATED = -19 };
constexpr int SELECTED_TAB_OFFSET = 2, DISPLAY_AREA_PADDINGX = 2, DISPLAY_AREA_PADDINGY = 2, CONTROL_BORDER_SIZEX = 2, CONTROL_BORDER_SIZEY = 2,
              BUTTON_SPACINGX = 3, BUTTON_SPACINGY = 3, FLAT_BTN_SPACINGX = 8, DEFAULT_PADDING_X = 6, MIN_CHAR_LENGTH = 6;
constexpr UINT_PTR UPDOWN_ID = 1;

struct TCITEM_ { UINT mask; DWORD dwState, dwStateMask; void *pszText; int cchTextMax, iImage; LPARAM lParam; };
struct TCHITTESTINFO_ { POINT pt; UINT flags; };
#pragma pack(push, 1)
struct NMTCKEYDOWN_ { NMHDR_ hdr; WORD wVKey; UINT flags; };
#pragma pack(pop)
struct DRAWITEMSTRUCT_ { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; };
struct TTTOOLINFOW_ { UINT cbSize, uFlags; HWND hwnd; UINT_PTR uId; RECT rect; HINSTANCE hinst; void *lpszText; LPARAM lParam; };

struct item {
    std::u16string text; bool has_text = false;
    int image = -1;
    DWORD state = 0;
    std::vector<BYTE> extra;
    RECT rect = {};   /* left/right along its row; top = row */
};
struct tabctl : tt::ctl_base {
    HWND hwnd = nullptr, notify = nullptr, tips = nullptr, updown = nullptr;
    std::vector<item> items;
    int sel = -1, focus = -1, hot = -1, leftmost = 0, rows = 0;
    UINT extra = sizeof(LPARAM);
    int tab_h = 0, tab_w = 0, min_w = -1;
    bool width_set = false, height_set = false, scrolling = false, unicode = true, focused = false, redraw = true;
    int hpad = DEFAULT_PADDING_X, vpad = 3;
    HANDLE il = nullptr, font = nullptr;
    DWORD ex = 0;
};

DWORD tc_style(tabctl *t) { return style_of(t->hwnd); }
HANDLE tab_font(tabctl *t)
{
    if (t->font) return t->font;
    UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int));
    return GetStockObject_(13 /* SYSTEM_FONT */);
}
int default_tab_h(tabctl *t)
{
    DWORD st = tc_style(t);
    window_dc d(t->hwnd, false);
    gdi g(d.dc);
    HANDLE of = d.dc ? g.select(tab_font(t)) : nullptr;
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    TEXTMETRICW_ tm = {};
    if (d.dc) GetTextMetricsW_(d.dc, &tm);
    if (d.dc) g.select(of);
    if (tm.tmHeight <= 0) tm.tmHeight = 16;
    SIZE icon = il_size(t->il);
    int ih = tm.tmHeight > icon.cy ? tm.tmHeight + 2 : icon.cy;
    return ih + ((st & TCS_BUTTONS) ? 2 : 1) * t->vpad;
}
LRESULT tc_notify(tabctl *t, int code)
{
    /* TCN_SELCHANGING/TCN_SELCHANGE go to GetParent (WS_CHILD parent only); other notifications use cs->hwndParent. */
    HWND p = (code == TCN_SELCHANGING || code == TCN_SELCHANGE) ? parent_of(t->hwnd) : (t->notify ? t->notify : notify_target(t->hwnd));
    if (!p) return 0;
    tt::GuestScratch<NMHDR_> nm;
    if (!nm) return 0;
    tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
    nm->hwndFrom = t->hwnd; nm->idFrom = id_of(t->hwnd); nm->code = (UINT)code;
    return send(p, 0x004E /* WM_NOTIFY */, nm->idFrom, (LPARAM)nm.get());
}
void redraw(tabctl *t) { if (t->redraw) invalidate(t->hwnd); }

void tip_relay(tabctl *t, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!t->tips) return;
    tt::GuestScratch<MSG> msg;
    if (!msg) return;
    tt::UnwindUndo msg_u(msg.heap ? (void *)msg.get() : nullptr, tt_heap_free);
    msg->hwnd = h; msg->message = m; msg->wParam = wp; msg->lParam = lp;
    send(t->tips, 0x0400 + 7, 0, (LPARAM)msg.get());
}

void tip_sync(tabctl *t)
{
    if (!t->tips) return;
    UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    int have = (int)send(t->tips, 0x0400 + 13 /* TTM_GETTOOLCOUNT */, 0, 0);
    if (t->dead) return;
    tt::GuestScratch<TTTOOLINFOW_> ti;
    if (!ti) return;
    tt::UnwindUndo ti_u(ti.heap ? (void *)ti.get() : nullptr, tt_heap_free);
    ti->cbSize = sizeof(TTTOOLINFOW_); ti->hwnd = t->hwnd; ti->lpszText = LPSTR_TEXTCALLBACK_;
    for (int i = have; i < (int)t->items.size(); i++) { ti->uId = (UINT_PTR)i; send(t->tips, 0x0400 + 50, 0, (LPARAM)ti.get()); if (t->dead) return; }
    for (int i = have - 1; i >= (int)t->items.size(); i--) { ti->uId = (UINT_PTR)i; send(t->tips, 0x0400 + 51, 0, (LPARAM)ti.get()); if (t->dead) return; }
}

/* place the tabs: widths along rows (rect.top holds the row until item_rect) */
void set_bounds(tabctl *t);
RECT item_rect(tabctl *t, int i)
{
    RECT c; client_rect(t->hwnd, &c);
    DWORD st = tc_style(t);
    RECT r = t->items[(size_t)i].rect;
    int row = r.top;
    int yoff = (st & TCS_BUTTONS) ? 0 : SELECTED_TAB_OFFSET;
    int step = t->tab_h - ((st & TCS_BUTTONS) ? 0 : 2) + ((st & TCS_BUTTONS) ? BUTTON_SPACINGY : 0);
    if (st & TCS_BOTTOM) { r.bottom = c.bottom - yoff - row * step; r.top = r.bottom - t->tab_h; }
    else { r.top = c.top + yoff + row * step; r.bottom = r.top + t->tab_h; }
    int shift = (!t->items.empty() && t->leftmost < (int)t->items.size()) ? t->items[(size_t)t->leftmost].rect.left : 0;
    r.left -= shift; r.right -= shift;
    r.left += SELECTED_TAB_OFFSET; r.right += SELECTED_TAB_OFFSET;
    return r;
}
void set_bounds(tabctl *t)
{
    DWORD st = tc_style(t);
    RECT c; client_rect(t->hwnd, &c);
    window_dc d(t->hwnd, false);
    gdi g(d.dc);
    HANDLE of = d.dc ? g.select(tab_font(t)) : nullptr;
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
    TEXTMETRICW_ tm = {};
    if (d.dc) GetTextMetricsW_(d.dc, &tm);
    if (tm.tmHeight <= 0) { tm.tmHeight = 16; tm.tmAveCharWidth = 7; }
    int dpi = (d.dc && GetDeviceCaps_) ? GetDeviceCaps_(d.dc, 88 /* LOGPIXELSX */) : 96;
    if (dpi <= 0) dpi = 96;
    if (!t->width_set) t->tab_w = dpi;
    int min_default = tm.tmAveCharWidth * MIN_CHAR_LENGTH + DEFAULT_PADDING_X * 2;
    SIZE icon = il_size(t->il);
    if (!t->height_set && !t->items.empty()) {
        int ih = tm.tmHeight > icon.cy ? tm.tmHeight + 2 : icon.cy;
        t->tab_h = ih + ((st & TCS_BUTTONS) ? 2 : 1) * t->vpad;
    }
    int icon_w_fixed = t->il ? icon.cx + 4 : 0;
    int x = 0, rows = t->items.empty() ? 0 : 1;
    bool wraps = st & (TCS_MULTILINE | TCS_VERTICAL);
    for (item &it : t->items) {
        int w;
        if (st & TCS_FIXEDWIDTH) {
            w = std::max(t->width_set ? t->tab_w : dpi, icon_w_fixed);
        } else if (!it.has_text) {
            if (t->min_w < 0) w = min_default - (DEFAULT_PADDING_X - t->hpad) * 2;
            else {
                w = t->min_w;
                if (t->il && t->hpad > 1 && t->min_w > 0 && t->min_w < min_default)
                    w += 3 /* EXTRA_ICON_PADDING */ * (t->hpad - 1);
            }
        } else {
            SIZE s = d.dc ? g.extent(it.text.c_str(), (int)it.text.size()) : SIZE{ (LONG)it.text.size() * 7, 0 };
            int pad_mult = t->il ? 3 : 2;
            int min_eff = t->min_w < 0 ? (min_default - (DEFAULT_PADDING_X - t->hpad) * pad_mult) : t->min_w;
            w = (int)s.cx + (t->il ? (int)icon.cx : 0) + pad_mult * t->hpad;
            w = std::max(w, min_eff);
        }
        it.rect.left = x; it.rect.right = x + w;
        if (wraps && it.rect.right > c.right - CONTROL_BORDER_SIZEX - DISPLAY_AREA_PADDINGX && x > 0) { it.rect.left = 0; it.rect.right = w; rows++; }
        it.rect.top = rows - 1; it.rect.bottom = 0;
        x = it.rect.right + ((st & TCS_BUTTONS) ? BUTTON_SPACINGX + ((st & TCS_FLATBUTTONS) ? FLAT_BTN_SPACINGX : 0) : 0);
    }
    if (d.dc) g.select(of);
    t->rows = rows;
    /* multi-line: the same number of tabs in each row, stretched to the width (not with TCS_RAGGEDRIGHT) */
    if (wraps && rows > 1 && !(st & TCS_RAGGEDRIGHT)) {
        int n = (int)t->items.size(), per = n / rows, rem = n % rows, k = 0;
        for (int r = 0; r < rows; r++) {
            int cnt = per + (r < rem ? 1 : 0), xx = 0, total = 0;
            for (int j = 0; j < cnt; j++) total += t->items[(size_t)(k + j)].rect.right - t->items[(size_t)(k + j)].rect.left;
            int avail = c.right - c.left - 2 * SELECTED_TAB_OFFSET, extra = cnt ? (avail - total) / cnt : 0;
            if (extra < 0) extra = 0;
            for (int j = 0; j < cnt; j++) {
                item &it = t->items[(size_t)(k + j)];
                int w = it.rect.right - it.rect.left + extra;
                if (j == cnt - 1 && r != rows) w = std::max(w, avail - xx);
                it.rect.left = xx; it.rect.right = xx + w; it.rect.top = r;
                xx += w;
            }
            k += cnt;
        }
    }
    /* single line wider than the control: an up-down scrolls it */
    t->scrolling = !wraps && x + 2 * SELECTED_TAB_OFFSET > c.right;
    if (!t->scrolling) t->leftmost = 0;
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    if (t->scrolling) {
        int uw = 2 * metric(2 /* SM_CXVSCROLL */), uh = t->tab_h - SELECTED_TAB_OFFSET;
        if (!t->updown) {
            UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
            HWND ud = CreateWindowExW_(0, (const WCHAR *)u"msctls_updown32", nullptr, 0x40000000 | 0x10000000 | 0x40 /* WS_CHILD | WS_VISIBLE | UDS_HORZ */,
                                       c.right - uw, (st & TCS_BOTTOM) ? c.bottom - uh : 0, uw, uh, t->hwnd, (HMENU)UPDOWN_ID, nullptr, nullptr);
            if (t->dead) {
                if (ud) { UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND)); DestroyWindow_(ud); }
                return;
            }
            t->updown = ud;
        } else {
            set_window_pos(t->updown, nullptr, c.right - uw, (st & TCS_BOTTOM) ? c.bottom - uh : 0, uw, uh, 0x0004 | 0x0010);
            if (t->dead) return;
            ShowWindow_(t->updown, 5 /* SW_SHOW */);
            if (t->dead) return;
        }
        if (t->updown) {
            int last = 0;   /* the first tab that can lead while the rest still fill the strip */
            for (int i = (int)t->items.size() - 1; i >= 0; i--) if (x - t->items[(size_t)i].rect.left <= c.right - uw) last = i;
            send(t->updown, 0x0400 + 111 /* UDM_SETRANGE32 */, 0, last);
            if (t->dead) return;
            send(t->updown, 0x0400 + 113 /* UDM_SETPOS32 */, 0, t->leftmost);
            if (t->dead) return;
        }
    } else if (t->updown) { ShowWindow_(t->updown, 0); if (t->dead) return; }
    if (t->tips && !t->items.empty()) {
        tt::GuestScratch<TTTOOLINFOW_> ti;
        if (ti) {
            tt::UnwindUndo ti_u(ti.heap ? (void *)ti.get() : nullptr, tt_heap_free);
            for (size_t i = 0; i < t->items.size(); i++) {
                *ti.get() = {};
                ti->cbSize = sizeof(TTTOOLINFOW_); ti->hwnd = t->hwnd; ti->uId = i; ti->rect = item_rect(t, (int)i);
                send(t->tips, 0x0400 + 52, 0, (LPARAM)ti.get());
                if (t->dead) return;
            }
        }
    }
}

int hit(tabctl *t, POINT p, UINT *flags)
{
    for (size_t i = 0; i < t->items.size(); i++) {
        if ((int)i < t->leftmost && t->scrolling) continue;
        RECT r = item_rect(t, (int)i);
        if (pt_in(r, p)) { if (flags) *flags = TCHT_ONITEM; return (int)i; }
    }
    if (flags) *flags = TCHT_NOWHERE;
    return -1;
}

void tab_winevent(HWND h, DWORD ev, int child)
{
    UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
    if (NotifyWinEvent_) NotifyWinEvent_(ev, h, -4 /* OBJID_CLIENT */, child);
}
void set_cur_focus(tabctl *t, int i)
{
    if (tc_style(t) & TCS_BUTTONS) {
        if (i < 0 || i >= (int)t->items.size()) return;
        for (item &it : t->items) it.state &= ~TCIS_BUTTONPRESSED;
        t->items[(size_t)i].state |= TCIS_BUTTONPRESSED;
        if (t->focus != i) {
            t->focus = i;
            tc_notify(t, TCN_FOCUSCHANGE);
            if (t->dead) return;
            tab_winevent(t->hwnd, 0x8005 /* EVENT_OBJECT_FOCUS */, i + 1);
            if (t->dead) return;
            redraw(t);
        }
        return;
    }
    HWND hw = t->hwnd;
    if (i < 0) {
        for (item &it : t->items) it.state &= ~TCIS_BUTTONPRESSED;
        t->focus = -1;
        if (t->sel != -1) {
            t->sel = -1;
            tc_notify(t, TCN_SELCHANGE);
            if (t->dead) return;
            tab_winevent(hw, 0x8006 /* EVENT_OBJECT_SELECTION */, 0);
            if (t->dead) return;
            redraw(t);
        }
        return;
    }
    if (i >= (int)t->items.size()) return;
    if (t->sel != i || t->focus == -1) {   /* nothing is sent for the selected tab */
        if (tc_notify(t, TCN_SELCHANGING)) return;
        if (t->dead || i >= (int)t->items.size()) return;
        for (item &it : t->items) it.state &= ~TCIS_BUTTONPRESSED;
        t->items[(size_t)i].state |= TCIS_BUTTONPRESSED;
        t->focus = i; t->sel = i;
        tc_notify(t, TCN_SELCHANGE);
        if (t->dead) return;
        tab_winevent(hw, 0x8006 /* EVENT_OBJECT_SELECTION */, i + 1);
        if (t->dead) return;
        redraw(t);
    }
}

void paint_tab(tabctl *t, HDC dc, int i)
{
    gdi g(dc);
    DWORD st = tc_style(t);
    item &it = t->items[(size_t)i];
    RECT r = item_rect(t, i);
    bool selected = i == t->sel;
    if (st & TCS_BUTTONS) {
        bool down = selected || (it.state & TCIS_BUTTONPRESSED);
        if (st & TCS_FLATBUTTONS) { if (down) g.edge(r, 0x2 | 0x8, 0xF); }
        else g.edge(r, down ? 0x2 | 0x8 : 0x1 | 0x4, 0xF);
        if (down) { r.left++; r.top++; r.right++; r.bottom++; }
    } else {
        if (selected) { r.left -= SELECTED_TAB_OFFSET; r.right += SELECTED_TAB_OFFSET; if (st & TCS_BOTTOM) r.bottom += SELECTED_TAB_OFFSET; else r.top -= SELECTED_TAB_OFFSET; }
        RECT f = r;
        if (st & TCS_BOTTOM) f.top -= 1; else f.bottom += 1;
        g.fill(f, sysbrush(COLOR_BTNFACE));
        DWORD hi = syscolor(COLOR_BTNHIGHLIGHT), sh = syscolor(COLOR_BTNSHADOW), dk = syscolor(COLOR_3DDKSHADOW);
        if (st & TCS_BOTTOM) {
            g.line(r.left, r.top, r.left + 1, r.bottom - 2, hi);
            g.line(r.left + 2, r.bottom - 1, r.right - 2, r.bottom, dk);
            g.line(r.left + 1, r.bottom - 2, r.right - 2, r.bottom - 1, sh);
            g.line(r.right - 1, r.top, r.right, r.bottom - 2, dk);
            g.line(r.right - 2, r.top, r.right - 1, r.bottom - 2, sh);
        } else {
            g.line(r.left, r.top + 2, r.left + 1, r.bottom, hi);
            g.line(r.left + 2, r.top, r.right - 2, r.top + 1, hi);
            g.line(r.left + 1, r.top + 1, r.left + 2, r.top + 2, hi);
            g.line(r.right - 1, r.top + 2, r.right, r.bottom, dk);
            g.line(r.right - 2, r.top + 1, r.right - 1, r.bottom, sh);
        }
    }
    if (st & TCS_OWNERDRAWFIXED) {
        if (t->notify) {
            tt::GuestScratch<DRAWITEMSTRUCT_> di;
            if (!di) return;
            tt::UnwindUndo di_u(di.heap ? (void *)di.get() : nullptr, tt_heap_free);
            di->CtlType = 101 /* ODT_TAB */; di->CtlID = id_of(t->hwnd); di->itemID = (UINT)i; di->itemAction = 1 /* ODA_DRAWENTIRE */;
            di->itemState = selected ? 1 /* ODS_SELECTED */ : 0; di->hwndItem = t->hwnd; di->hDC = dc; di->rcItem = r;
            void *extra_g = nullptr;
            if (t->extra > sizeof(LPARAM) && !it.extra.empty()) {
                extra_g = tt_heap_alloc(it.extra.size(), false);
                if (extra_g) memcpy(extra_g, it.extra.data(), it.extra.size());
                di->itemData = (ULONG_PTR)extra_g;
            } else if (t->extra <= sizeof(LPARAM)) {
                ULONG_PTR data = 0;
                /* Windows 64-bit comctl32 TAB_DrawItem copies only 4 bytes (sizeof(DWORD)) into
                 * DRAWITEMSTRUCT::itemData when cbInfo <= sizeof(LPARAM); match this quirk intentionally. */
                size_t n = std::min<size_t>(it.extra.size(), sizeof(DWORD));
                if (n) memcpy(&data, it.extra.data(), n);
                di->itemData = data;
            }
            tt::UnwindUndo extra_u(extra_g, tt_heap_free);
            UI("gdi32", SaveDC, int (WINAPI *)(HDC));
            UI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
            UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
            int saved = SaveDC_ ? SaveDC_(dc) : 0;
            if (IntersectClipRect_) IntersectClipRect_(dc, r.left + 2, r.top + 2, r.right - 2, r.bottom - 2);
            send(t->notify, 0x002B, di->CtlID, (LPARAM)di.get());
            if (saved && RestoreDC_) RestoreDC_(dc, saved);
            extra_u.end();
            if (extra_g) tt_heap_free(extra_g);
        }
        return;
    }
    RECT c = r; c.left += t->hpad; c.right -= t->hpad;
    if (t->il && it.image >= 0) {
        SIZE s = il_size(t->il);
        il_draw(t->il, it.image, dc, c.left, c.top + (c.bottom - c.top - s.cy) / 2, 1);
        c.left += s.cx + ((st & TCS_FIXEDWIDTH) ? 4 : t->hpad);
    }
    if (it.has_text) {
        HANDLE of = g.select(tab_font(t));
        g.mode(1);
        g.fg(syscolor((it.state & TCIS_HIGHLIGHTED) ? COLOR_HIGHLIGHT : enabled(t->hwnd) ? COLOR_BTNTEXT : COLOR_GRAYTEXT));
        UINT f = 0x20 | 0x4 | ((st & TCS_FIXEDWIDTH) && !(st & TCS_FORCELABELLEFT) ? 1 : (st & TCS_FIXEDWIDTH) ? 0 : 1);   /* DT_SINGLELINE | DT_VCENTER, centred */
        g.text(it.text, c, f);
        g.select(of);
    }
    if (selected && t->focused && !(st & TCS_FOCUSNEVER)) { RECT fr = item_rect(t, i); fr.left += 3; fr.right -= 3; fr.top += 3; fr.bottom -= 2; g.focus(fr); }
}

void paint(tabctl *t, HDC dc)
{
    gdi g(dc);
    DWORD st = tc_style(t);
    RECT c; client_rect(t->hwnd, &c);
    HWND p = t->notify;
    /* themed (v6): the parent paints under it (WM_ERASEBKGND + WM_PRINTCLIENT, comctl32:misc:1027) */
    UI("uxtheme", IsThemeActive, BOOL (WINAPI *)(void));
    UI("uxtheme", DrawThemeParentBackground, LONG (WINAPI *)(HWND, HDC, const RECT *));
    if (IsThemeActive_ && DrawThemeParentBackground_ && IsThemeActive_()) {
        DrawThemeParentBackground_(t->hwnd, dc, &c);
        if (t->dead) return;
    } else {
        HANDLE br = p ? (HANDLE)send(p, 0x0138 /* WM_CTLCOLORSTATIC */, (WPARAM)dc, (LPARAM)t->hwnd) : nullptr;
        if (t->dead) return;
        g.fill(c, br ? br : sysbrush(COLOR_BTNFACE));
    }
    if (!(st & TCS_BUTTONS)) {   /* the display area's frame */
        RECT a = c;
        int band = t->rows * (t->tab_h - 2) + (t->rows ? 2 : 0);
        if (st & TCS_BOTTOM) a.bottom -= band - SELECTED_TAB_OFFSET; else a.top += band - SELECTED_TAB_OFFSET;
        if (!t->items.empty() || true) g.edge(a, 0x1 | 0x4 /* EDGE_RAISED */, 0xF | 0x1000 /* BF_SOFT */);
    }
    for (int i = (int)t->items.size() - 1; i >= 0; i--) {
        if (i >= (int)t->items.size() || i == t->sel) continue;
        if (t->scrolling && i < t->leftmost) continue;
        paint_tab(t, dc, i);
        if (t->dead) return;
    }
    if (t->sel >= 0 && t->sel < (int)t->items.size() && !(t->scrolling && t->sel < t->leftmost)) paint_tab(t, dc, t->sel);
}

int insert(tabctl *t, int at, const TCITEM_ *ti, bool ansi)
{
    if (!ti || at < 0 || !tt_mem_readable(ti, offsetof(TCITEM_, lParam))) return -1;
    const UINT mask = __atomic_load_n(&ti->mask, __ATOMIC_RELAXED);
    if (at > (int)t->items.size()) at = (int)t->items.size();
    item it;
    if (mask & TCIF_TEXT) { it.text = text_in(ti->pszText, ansi); it.has_text = ti->pszText && ti->pszText != LPSTR_TEXTCALLBACK_; }
    it.image = (mask & TCIF_IMAGE) ? ti->iImage : -1;
    if (t->extra > 0) {
        if (!tt::try_vec_grow(it.extra, t->extra)) return -1;
        it.extra.assign(t->extra, 0);
        /* the extra bytes follow iImage; copied fault-safe, whatever another thread does to mask */
        if ((mask & TCIF_PARAM) && !tt_peek_copy(it.extra.data(), &ti->lParam, t->extra)) return -1;
    }
    if (!tt::try_vec_grow(t->items, t->items.size() + 1)) return -1;
    t->items.insert(t->items.begin() + at, std::move(it));
    if (at <= t->sel) t->sel++;
    /* Windows focuses a new item while nothing has the focus, which selects it outside TCS_BUTTONS */
    if (t->items.size() == 1 || (t->focus == -1 && t->sel == -1 && !(tc_style(t) & TCS_BUTTONS))) {
        t->sel = at; t->items[(size_t)at].state |= TCIS_BUTTONPRESSED;
    }
    set_bounds(t);
    if (t->dead) return at;
    tip_sync(t);
    if (t->dead) return at;
    redraw(t);
    tab_winevent(t->hwnd, 0x8000 /* EVENT_OBJECT_CREATE */, at + 1);
    if (t->dead) return at;
    if (t->focus == -1 && at < (int)t->items.size()) t->focus = at;
    return at;
}

LRESULT get_item(tabctl *t, int i, TCITEM_ *ti, bool ansi)
{
    if (!ti || !tt_mem_writable(ti, offsetof(TCITEM_, lParam))) return FALSE;
    const UINT mask = __atomic_load_n(&ti->mask, __ATOMIC_RELAXED);   /* once: the extra bytes are copied fault-safe */
    if (i < 0 || i >= (int)t->items.size()) {
        if (mask & TCIF_IMAGE) ti->iImage = 0;
        if ((mask & TCIF_PARAM) && t->extra > 0) tt_poke_zero(&ti->lParam, t->extra);
        if (mask & TCIF_STATE) ti->dwState = 0;
        return FALSE;
    }
    item &it = t->items[(size_t)i];
    if ((mask & TCIF_PARAM) && !it.extra.empty() && !tt_mem_writable(&ti->lParam, it.extra.size()))
        return FALSE;
    if (mask & TCIF_TEXT) {
        if (ti->pszText && ti->cchTextMax > 0) text_out(it.text, ti->pszText, ti->cchTextMax, ansi);
    }
    if (mask & TCIF_IMAGE) ti->iImage = it.image;
    if ((mask & TCIF_PARAM) && !it.extra.empty() && !tt_poke_copy(&ti->lParam, it.extra.data(), it.extra.size())) return FALSE;
    if (mask & TCIF_STATE) ti->dwState = it.state & ti->dwStateMask;
    return TRUE;
}
LRESULT set_item(tabctl *t, int i, const TCITEM_ *ti, bool ansi)
{
    if (!ti || i < 0 || i >= (int)t->items.size() || !tt_mem_readable(ti, offsetof(TCITEM_, lParam))) return FALSE;
    item &it = t->items[(size_t)i];
    const UINT mask = __atomic_load_n(&ti->mask, __ATOMIC_RELAXED);   /* once: the extra bytes are copied fault-safe, first */
    if ((mask & TCIF_PARAM) && !it.extra.empty() &&
        (!tt_mem_readable(&ti->lParam, it.extra.size()) || !tt_peek_copy(it.extra.data(), &ti->lParam, it.extra.size())))
        return FALSE;
    if (mask & TCIF_TEXT) { it.text = text_in(ti->pszText, ansi); it.has_text = ti->pszText && ti->pszText != LPSTR_TEXTCALLBACK_; }
    if (mask & TCIF_IMAGE) it.image = ti->iImage;
    if (mask & TCIF_STATE) it.state = (it.state & ~ti->dwStateMask) | (ti->dwState & ti->dwStateMask);
    set_bounds(t);
    if (!t->dead) redraw(t);
    return TRUE;
}

void key(tabctl *t, WPARAM vk)
{
    {
        tt::GuestScratch<NMTCKEYDOWN_> nm;
        if (nm) {
            tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
            nm->wVKey = (WORD)vk;
            notify(t->hwnd, &nm->hdr, (UINT)TCN_KEYDOWN);
        }
    }
    if (t->dead) return;
    int n = (int)t->items.size();
    if (!n) return;
    int cur = (tc_style(t) & TCS_BUTTONS) ? t->focus : t->sel, to = cur;
    switch (vk) {
    case 0x25: case 0x26: to = cur > 0 ? cur - 1 : cur; break;        /* VK_LEFT, VK_UP */
    case 0x27: case 0x28: to = cur < n - 1 ? cur + 1 : cur; break;    /* VK_RIGHT, VK_DOWN */
    case 0x24: to = 0; break;
    case 0x23: to = n - 1; break;
    default: return;
    }
    if (to != cur && to >= 0) {
        set_cur_focus(t, to);
        if (t->dead) return;
        if (t->scrolling && to < t->leftmost) { t->leftmost = to; set_bounds(t); if (!t->dead) redraw(t); }
    }
}

LRESULT WINAPI tab_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<tabctl> ref = tt::ctl_pin<tabctl>(h);
    tabctl *t = ref.get();
    if (!t && m != 0x0081) return defproc(h, m, wp, lp);
    bool ansi = false;
    switch (m) {
    case 0x0081: {
        t = tt::ctl_attach<tabctl>(h);
        if (!t) return FALSE;
        ref = tt::ctl_pin<tabctl>(h);
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        t->hwnd = h; t->notify = has_cs ? cs.parent : parent_of(h);
        DWORD st = style_of(h) | 0x04000000 /* WS_CLIPSIBLINGS */;
        if (st & TCS_VERTICAL) st |= TCS_MULTILINE;
        set_long(h, -16, (LONG)st);
        if (!ref.alive()) return FALSE;
        return defproc(h, m, wp, lp);
    }
    case 0x0001: {
        bool uni = parent_unicode(h);
        if (!ref.alive()) return -1;
        t->unicode = uni;
        if (tc_style(t) & TCS_TOOLTIPS) {
            UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
            HWND tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000 | 1, (int)0x80000000, (int)0x80000000, (int)0x80000000,
                                         (int)0x80000000, h, nullptr, nullptr, nullptr);
            if (!ref.alive()) {
                if (tips) { UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND)); DestroyWindow_(tips); }
                return -1;
            }
            t->tips = tips;
            if (t->tips) {
                struct NmTipsCreated { NMHDR_ hdr; HWND tips; };
                tt::GuestScratch<NmTipsCreated> nm;
                if (nm) {
                    tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
                    nm->tips = t->tips;
                    notify(h, &nm->hdr, (UINT)NM_TOOLTIPSCREATED);
                }
                if (!ref.alive()) return -1;
            }
        }
        set_bounds(t);
        return 0;
    }
    case 0x0082: {
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        HWND tips = t->tips;
        t->tips = nullptr;
        tt::ctl_detach<tabctl>(h);
        if (tips) DestroyWindow_(tips);
        return defproc(h, m, wp, lp);
    }
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(t, dc); }); return 0;
    case 0x0005: set_bounds(t); if (ref.alive()) redraw(t); return 0;
    case 0x007D: { /* WM_STYLECHANGED */
        DWORD ss[2] = {};
        if (wp == (WPARAM)-16 && lp && tt_mem_readable((const void *)lp, sizeof ss)) memcpy(ss, (const void *)lp, sizeof ss);
        if (wp == (WPARAM)-16 && (!lp || ((ss[0] ^ ss[1]) & 0xFFFFu))) { set_bounds(t); if (ref.alive()) redraw(t); }
        return 0;
    }
    case 0x031A: invalidate(h); return 0; /* WM_THEMECHANGED */
    case 0x0030: t->font = (HANDLE)wp; set_bounds(t); if (ref.alive() && UI_LOWORD(lp)) redraw(t); return 0;
    case 0x0031: return (LRESULT)t->font;
    case 0x000B: t->redraw = wp != 0; if (wp) invalidate(h); return 0;
    case 0x0087: return 0x1 | 0x80;   /* WM_GETDLGCODE: DLGC_WANTARROWS | DLGC_WANTCHARS */
    case 0x0007: t->focused = true; redraw(t); return 0;
    case 0x0008: t->focused = false; redraw(t); return 0;
    case 0x0100: key(t, wp); return 0;
    case 0x0114: {   /* WM_HSCROLL from the up-down */
        if ((HWND)lp != t->updown || UI_LOWORD(wp) != 4 /* SB_THUMBPOSITION */) return 0;
        int pos = (short)UI_HIWORD(wp);
        if (pos >= 0 && pos < (int)t->items.size() && pos != t->leftmost) { t->leftmost = pos; set_bounds(t); if (ref.alive()) redraw(t); }
        return 0;
    }
    case 0x0201: {   /* WM_LBUTTONDOWN */
        POINT p = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        if (t->tips) { tip_relay(t, h, m, wp, lp); if (!ref.alive()) return 0; }
        if ((tc_style(t) & TCS_FOCUSONBUTTONDOWN) && !(tc_style(t) & TCS_FOCUSNEVER)) { set_focus(h); if (!ref.alive()) return 0; }
        int i = hit(t, p, nullptr);
        if (i < 0) return 0;
        DWORD st = tc_style(t);
        if ((st & TCS_BUTTONS) && (st & TCS_MULTISELECT) && key_down(0x11)) {   /* Ctrl+click toggles a button */
            t->items[(size_t)i].state ^= TCIS_BUTTONPRESSED; redraw(t);
            return 0;
        }
        if (i != t->sel) {
            if (tc_notify(t, TCN_SELCHANGING)) return 0;
            if (!ref.alive() || i >= (int)t->items.size()) return 0;
            if (st & TCS_BUTTONS) for (item &it : t->items) it.state &= ~TCIS_BUTTONPRESSED;
            t->sel = i; t->focus = i;
            tc_notify(t, TCN_SELCHANGE);
            if (!ref.alive()) return 0;
            redraw(t);
        }
        return 0;
    }
    case 0x0202: case 0x0205: {   /* WM_LBUTTONUP, WM_RBUTTONUP */
        if (t->tips) { tip_relay(t, h, m, wp, lp); if (!ref.alive()) return 0; }
        LRESULT nr = tc_notify(t, m == 0x0202 ? NM_CLICK : NM_RCLICK);
        if (!ref.alive()) return 0;
        if (m == 0x0205 && !nr) return defproc(h, m, wp, lp);
        return 0;
    }
    case 0x0200: if (t->tips) tip_relay(t, h, m, wp, lp); return 0;
    case 0x004E: return t->notify ? send(t->notify, m, wp, lp) : 0;   /* tooltip requests go to the parent */
    case 0x1302: return (LRESULT)t->il;   /* TCM_GETIMAGELIST */
    case 0x1303: { HANDLE o = t->il; t->il = (HANDLE)lp; set_bounds(t); if (ref.alive()) redraw(t); return (LRESULT)o; }   /* TCM_SETIMAGELIST */
    case 0x1304: return (LRESULT)t->items.size();   /* TCM_GETITEMCOUNT */
    case 0x1305: ansi = true; [[fallthrough]];
    case 0x133C: return get_item(t, (int)wp, (TCITEM_ *)lp, ansi);   /* TCM_GETITEMA/W */
    case 0x1306: ansi = true; [[fallthrough]];
    case 0x133D: return set_item(t, (int)wp, (const TCITEM_ *)lp, ansi);   /* TCM_SETITEMA/W */
    case 0x1307: ansi = true; [[fallthrough]];
    case 0x133E: return insert(t, (int)wp, (const TCITEM_ *)lp, ansi);   /* TCM_INSERTITEMA/W */
    case 0x1308: {   /* TCM_DELETEITEM */
        int i = (int)wp;
        if (i < 0 || i >= (int)t->items.size()) return FALSE;
        t->items.erase(t->items.begin() + i);
        if (t->items.empty()) { t->sel = -1; t->focus = -1; }
        if (i == t->sel) t->sel = -1; else if (i < t->sel) t->sel--;
        if (i == t->focus) t->focus = -1; else if (i < t->focus) t->focus--;
        if (t->leftmost >= (int)t->items.size()) t->leftmost = 0;
        set_bounds(t); if (!ref.alive()) return TRUE;
        tip_sync(t); if (!ref.alive()) return TRUE;
        redraw(t);
        tab_winevent(h, 0x8001 /* EVENT_OBJECT_DESTROY */, i + 1);
        return TRUE;
    }
    case 0x1309: t->items.clear(); t->sel = t->focus = -1; t->leftmost = 0; set_bounds(t); if (!ref.alive()) return TRUE; tip_sync(t); if (ref.alive()) redraw(t); return TRUE;   /* TCM_DELETEALLITEMS */
    case 0x130A: {   /* TCM_GETITEMRECT */
        int i = (int)wp;
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT))) return FALSE;
        if (i < 0 || i >= (int)t->items.size()) {
            int h_eff = t->tab_h > 0 ? t->tab_h : default_tab_h(t);
            *(RECT *)lp = { 0, 0, 0, h_eff };
            return FALSE;
        }
        *(RECT *)lp = item_rect(t, i);
        return TRUE;
    }
    case 0x130B: return t->sel;   /* TCM_GETCURSEL */
    case 0x130C: {   /* TCM_SETCURSEL: no notifications; the previous selection, -1 for a bad index */
        int i = (int)wp, o = t->sel;
        if (i < 0) {
            if (o >= 0 && o < (int)t->items.size()) t->items[(size_t)o].state &= ~TCIS_BUTTONPRESSED;
            t->sel = -1;
            if (!(tc_style(t) & TCS_BUTTONS)) t->focus = -1;
            if (o != -1) {
                tab_winevent(h, 0x8006 /* EVENT_OBJECT_SELECTION */, 0);
                if (ref.alive()) redraw(t);
            }
            return o;
        }
        if (i >= (int)t->items.size()) return -1;
        if (i != o) {
            if (o >= 0 && o < (int)t->items.size()) t->items[(size_t)o].state &= ~TCIS_BUTTONPRESSED;
            t->items[(size_t)i].state |= TCIS_BUTTONPRESSED;
            t->sel = i;
            if (!(tc_style(t) & TCS_BUTTONS)) t->focus = i;
            if (t->scrolling && i < t->leftmost) { t->leftmost = i; set_bounds(t); if (!ref.alive()) return o; }
            tab_winevent(h, 0x8006 /* EVENT_OBJECT_SELECTION */, i + 1);
            if (ref.alive()) redraw(t);
        }
        return o;
    }
    case 0x130D: { TCHITTESTINFO_ *hi = (TCHITTESTINFO_ *)lp; if (!hi || !tt_mem_writable(hi, sizeof(*hi))) return -1; return hit(t, hi->pt, &hi->flags); }   /* TCM_HITTEST */
    case 0x130E: {   /* TCM_SETITEMEXTRA: only while there are no items */
        if (!t->items.empty() || (int)wp < 0 || wp > (WPARAM)INT_MAX) return FALSE;
        t->extra = (UINT)wp;
        return TRUE;
    }
    case 0x1328: {   /* TCM_ADJUSTRECT */
        RECT *r = (RECT *)lp;
        if (!r || !tt_mem_writable(r, sizeof(*r))) return -1;
        DWORD st = tc_style(t);
        int band = t->tab_h * t->rows + ((st & TCS_BUTTONS) ? 3 * (t->rows - 1) : 0);
        if (wp) {
            if (st & TCS_BOTTOM) r->bottom += t->tab_h * t->rows; else r->top -= band;
            r->left -= DISPLAY_AREA_PADDINGX + CONTROL_BORDER_SIZEX; r->right += DISPLAY_AREA_PADDINGX + CONTROL_BORDER_SIZEX;
            r->top -= DISPLAY_AREA_PADDINGY + CONTROL_BORDER_SIZEY; r->bottom += DISPLAY_AREA_PADDINGY + CONTROL_BORDER_SIZEY;
        } else {
            r->left += DISPLAY_AREA_PADDINGX + CONTROL_BORDER_SIZEX; r->right -= DISPLAY_AREA_PADDINGX + CONTROL_BORDER_SIZEX;
            r->top += DISPLAY_AREA_PADDINGY + CONTROL_BORDER_SIZEY; r->bottom -= DISPLAY_AREA_PADDINGY + CONTROL_BORDER_SIZEY;
            if (st & TCS_BOTTOM) r->bottom -= t->tab_h * t->rows; else r->top += band;
        }
        return 0;
    }
    case 0x1329: {   /* TCM_SETITEMSIZE: the old size */
        if (!t->width_set) {
            window_dc d(h, false);
            UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
            int dpi = (d.dc && GetDeviceCaps_) ? GetDeviceCaps_(d.dc, 88 /* LOGPIXELSX */) : 96;
            t->tab_w = dpi > 0 ? dpi : 96;
        }
        LRESULT o = (DWORD)UI_MAKELONG(t->tab_w, t->tab_h);
        int w = std::max<int>(0, (short)UI_LOWORD(lp));
        int hh = std::max<int>(0, (short)UI_HIWORD(lp));
        bool changed = !t->width_set || !t->height_set || w != t->tab_w || hh != t->tab_h;
        t->tab_w = w; t->width_set = true;
        if (hh) { t->tab_h = hh; t->height_set = true; }
        if (changed) { set_bounds(t); if (ref.alive()) redraw(t); }
        return o;
    }
    case 0x132A: {   /* TCM_REMOVEIMAGE */
        int img = (int)wp;
        UI("comctl32", ImageList_Remove, BOOL (WINAPI *)(HANDLE, int));
        if (!t->il || img < 0) return 0;
        ImageList_Remove_(t->il, img);
        for (item &it : t->items) { if (it.image == img) it.image = -1; else if (it.image > img) it.image--; }
        redraw(t);
        return 0;
    }
    case 0x132B: t->hpad = (short)UI_LOWORD(lp); t->vpad = (short)UI_HIWORD(lp); return 0;   /* TCM_SETPADDING */
    case 0x132C: return t->rows;   /* TCM_GETROWCOUNT */
    case 0x132D: return (LRESULT)t->tips;   /* TCM_GETTOOLTIPS */
    case 0x132E: t->tips = (HWND)wp; return 0;   /* TCM_SETTOOLTIPS */
    case 0x132F: return t->focus;   /* TCM_GETCURFOCUS */
    case 0x1330: set_cur_focus(t, (int)wp); return 0;   /* TCM_SETCURFOCUS */
    case 0x1331: {   /* TCM_SETMINTABWIDTH: the old width */
        int o = t->min_w;
        if (o < 0) {
            TEXTMETRICW_ tm = {};
            window_dc d(h, false);
            if (d.dc) {
                gdi g(d.dc);
                HANDLE of = g.select(tab_font(t));
                UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
                GetTextMetricsW_(d.dc, &tm);
                g.select(of);
            }
            o = tm.tmAveCharWidth * MIN_CHAR_LENGTH + t->hpad * 2;
        }
        t->min_w = (int)lp;
        set_bounds(t); if (ref.alive()) redraw(t);
        return o;
    }
    case 0x1332: {   /* TCM_DESELECTALL: buttons only; wParam TRUE keeps the selected one */
        if (!(tc_style(t) & TCS_BUTTONS)) return 0;
        for (size_t i = 0; i < t->items.size(); i++) if (!(wp && (int)i == t->sel)) t->items[i].state &= ~TCIS_BUTTONPRESSED;
        if (!wp) t->sel = -1;
        redraw(t);
        return 0;
    }
    case 0x1333: {   /* TCM_HIGHLIGHTITEM */
        int i = (int)wp;
        if (i < 0 || i >= (int)t->items.size()) return FALSE;
        if (UI_LOWORD(lp)) t->items[(size_t)i].state |= TCIS_HIGHLIGHTED; else t->items[(size_t)i].state &= ~TCIS_HIGHLIGHTED;
        redraw(t);
        return TRUE;
    }
    case 0x1334: { DWORD o = t->ex, mask = wp ? (DWORD)wp : 0xFFFFFFFF; t->ex = (t->ex & ~mask) | ((DWORD)lp & mask); return o; }   /* TCM_SETEXTENDEDSTYLE */
    case 0x1335: return t->ex;   /* TCM_GETEXTENDEDSTYLE */
    case 0x2005: { bool o = t->unicode; t->unicode = wp != 0; return o; }
    case 0x2006: return t->unicode;
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_tab_proc(void) { return (WNDPROC)tab_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_tab, (void *)tab_proc)
