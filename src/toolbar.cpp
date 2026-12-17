/*
 * comctl32: the toolbar (ToolbarWindow32), CreateToolbarEx / CreateToolbar / CreateMappedBitmap,
 * classic look.
 *
 *  - Buttons (TB_ADDBUTTONS / INSERTBUTTON in both character sets, with the TB_BUTTONSTRUCTSIZE
 *    the application gave), DELETEBUTTON, MOVEBUTTON, GETBUTTON, BUTTONCOUNT, COMMANDTOINDEX,
 *    SETCMDID, CHANGEBITMAP / GETBITMAP, the state messages (ENABLE / CHECK / PRESS / HIDE /
 *    INDETERMINATE / MARK and the matching IS* queries, SETSTATE / GETSTATE), GETBUTTONINFO /
 *    SETBUTTONINFO (TBIF_BYINDEX), button text (strings from TB_ADDSTRING, double-null lists or a
 *    delimited string resource, or a string pointer in iString), GETBUTTONTEXT, GETSTRING.
 *  - Images: TB_ADDBITMAP (HBITMAP, bitmap resources, the standard bitmaps' image counts),
 *    REPLACEBITMAP, LOADIMAGES, image lists (normal, hot, disabled, pressed).
 *  - Layout: button/bitmap sizes, padding, button width limits, indent, BTNS_AUTOSIZE, separators
 *    (their width from iBitmap), TBSTATE_WRAP, TBSTYLE_WRAPABLE, TB_SETROWS / GETROWS, TBSTYLE_LIST
 *    (text right of the image), BTNS_SHOWTEXT with TBSTYLE_EX_MIXEDBUTTONS, drop-down arrows
 *    (TBSTYLE_EX_DRAWDDARROWS, BTNS_WHOLEDROPDOWN), TB_AUTOSIZE (CCS_TOP / CCS_BOTTOM / NOMOVEY /
 *    NORESIZE / NOPARENTALIGN / NODIVIDER), GETITEMRECT / GETRECT, HITTEST, GETMAXSIZE,
 *    GETIDEALSIZE, metrics, insert mark.
 *  - Mouse: pressing and releasing a button (check buttons toggle, check groups keep one checked)
 *    sends WM_COMMAND to the parent, with TBN_BEGINDRAG / TBN_ENDDRAG / NM_RELEASEDCAPTURE / NM_LDOWN
 *    / NM_CLICK (NMMOUSE) / NM_RCLICK; drop-down buttons send TBN_DROPDOWN (TBDDRET_TREATPRESSED
 *    continues as a press); flat toolbars hot-track (TBN_HOTITEMCHANGE, TB_SETHOTITEM).
 *  - Tooltips (TBSTYLE_TOOLTIPS): created on demand (TB_GETTOOLTIPS or the first mouse move) with
 *    NM_TOOLTIPSCREATED, one tool per button; the tip text comes from TBN_GETINFOTIP, the button text
 *    (TBSTYLE_EX_MIXEDBUTTONS) or TTN_GETDISPINFO forwarded to the parent.
 *  - TB_MAPACCELERATOR (the &-mnemonic), NM_CUSTOMDRAW (pre-paint and item stages).
 */
#include "ui.h"
#include "nls.h"
#include "controls_ref.h"
#include <vector>

using namespace tt_ui;

namespace {

enum { BTNS_BUTTON = 0, BTNS_SEP = 1, BTNS_CHECK = 2, BTNS_GROUP = 4, BTNS_DROPDOWN = 8, BTNS_AUTOSIZE = 0x10, BTNS_NOPREFIX = 0x20,
       BTNS_SHOWTEXT = 0x40, BTNS_WHOLEDROPDOWN = 0x80 };
enum { TBSTATE_CHECKED = 1, TBSTATE_PRESSED = 2, TBSTATE_ENABLED = 4, TBSTATE_HIDDEN = 8, TBSTATE_INDETERMINATE = 0x10, TBSTATE_WRAP = 0x20,
       TBSTATE_ELLIPSES = 0x40, TBSTATE_MARKED = 0x80 };
enum { CCS_TOP = 1, CCS_NOMOVEY = 2, CCS_BOTTOM = 3, CCS_NORESIZE = 4, CCS_NOPARENTALIGN = 8, CCS_ADJUSTABLE = 0x20, CCS_NODIVIDER = 0x40,
       CCS_VERT = 0x80, TBSTYLE_TOOLTIPS = 0x100, TBSTYLE_WRAPABLE = 0x200, TBSTYLE_ALTDRAG = 0x400, TBSTYLE_FLAT = 0x800,
       TBSTYLE_LIST = 0x1000, TBSTYLE_CUSTOMERASE = 0x2000, TBSTYLE_TRANSPARENT = 0x8000 };
enum { TBSTYLE_EX_DRAWDDARROWS = 1, TBSTYLE_EX_MIXEDBUTTONS = 8, TBSTYLE_EX_HIDECLIPPEDBUTTONS = 0x10, TBSTYLE_EX_DOUBLEBUFFER = 0x80 };
enum { TBN_GETBUTTONINFOA = -700, TBN_BEGINDRAG = -701, TBN_ENDDRAG = -702, TBN_TOOLBARCHANGE = -708, TBN_DROPDOWN = -710,
       TBN_HOTITEMCHANGE = -713, TBN_DELETINGBUTTON = -715, TBN_GETINFOTIPA = -718, TBN_GETINFOTIPW = -719 };
enum { NM_CLICK = -2, NM_DBLCLK = -3, NM_RCLICK = -5, NM_RDBLCLK = -6, NM_CUSTOMDRAW = -12, NM_RELEASEDCAPTURE = -16, NM_TOOLTIPSCREATED = -19,
       NM_LDOWN = -20 };
enum { TBIF_IMAGE = 1, TBIF_TEXT = 2, TBIF_STATE = 4, TBIF_STYLE = 8, TBIF_LPARAM = 0x10, TBIF_COMMAND = 0x20, TBIF_SIZE = 0x40 };
constexpr DWORD TBIF_BYINDEX = 0x80000000;
enum { TTN_GETDISPINFOA = -520, TTN_GETDISPINFOW = -530 };
enum { HICF_MOUSE = 1, HICF_LEAVING = 0x20 };
constexpr int SEPARATOR_WIDTH = 8, TOP_BORDER = 2, BOTTOM_BORDER = 2, DDARROW_WIDTH = 11, DEFPAD_CX = 7, DEFPAD_CY = 6, DEFLISTGAP = 4,
              LISTPAD_CY = 9, NONLIST_NOTEXT_OFFSET = 2, NOWHERE = -1;
#define HINST_COMMCTRL_ ((HINSTANCE)(LONG_PTR)-1)
#define I_IMAGENONE_ (-2)

struct TBBUTTON_ { int iBitmap, idCommand; BYTE fsState, fsStyle; BYTE bReserved[sizeof(void *) - 2]; DWORD_PTR dwData; INT_PTR iString; };
struct TBADDBITMAP_ { HINSTANCE hInst; UINT_PTR nID; };
struct TBREPLACEBITMAP_ { HINSTANCE hInstOld; UINT_PTR nIDOld; HINSTANCE hInstNew; UINT_PTR nIDNew; int nButtons; };
struct TBBUTTONINFO_ { UINT cbSize; DWORD dwMask; int idCommand, iImage; BYTE fsState, fsStyle; WORD cx; DWORD_PTR lParam; void *pszText; int cchText; };
struct NMTOOLBAR_ { NMHDR_ hdr; int iItem; TBBUTTON_ tbButton; int cchText; void *pszText; RECT rcButton; };
struct NMMOUSE_ { NMHDR_ hdr; DWORD_PTR dwItemSpec, dwItemData; POINT pt; LPARAM dwHitInfo; };
struct NMTBHOTITEM_ { NMHDR_ hdr; int idOld, idNew; DWORD dwFlags; };
struct NMTBGETINFOTIP_ { NMHDR_ hdr; void *pszText; int cchTextMax, iItem; LPARAM lParam; };
struct NMTTDISPINFOW_ { NMHDR_ hdr; void *lpszText; WCHAR szText[80]; HINSTANCE hinst; UINT uFlags; LPARAM lParam; };
struct NMTTDISPINFOA_ { NMHDR_ hdr; void *lpszText; char szText[80]; HINSTANCE hinst; UINT uFlags; LPARAM lParam; };
struct TTTOOLINFOW_ { UINT cbSize, uFlags; HWND hwnd; UINT_PTR uId; RECT rect; HINSTANCE hinst; void *lpszText; LPARAM lParam; void *lpReserved; };
struct TBINSERTMARK_ { int iButton; DWORD dwFlags; };
struct TBMETRICS_ { UINT cbSize; DWORD dwMask; int cxPad, cyPad, cxBarPad, cyBarPad, cxButtonSpacing, cyButtonSpacing; };
struct NMCUSTOMDRAW_ { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
struct NMTBCUSTOMDRAW_ { NMCUSTOMDRAW_ nmcd; HANDLE hbrMonoDither, hbrLines; HANDLE hpenLines; COLORREF clrText, clrMark, clrTextHighlight, clrBtnFace, clrBtnHighlight, clrHighlightHotTrack;
                         RECT rcText; int nStringBkMode, nHLStringBkMode, iListGap; };
struct bitmap_info { HINSTANCE inst; UINT_PTR id; int count; };

struct button {
    int image = 0, id = 0;
    BYTE state = 0, style = 0;
    DWORD_PTR data = 0;
    INT_PTR str = -1;              /* string index, or -1 */
    std::u16string text;           /* iString was a pointer: the button's own text */
    bool has_text = false;
    int cx = 0;                    /* TBIF_SIZE */
    RECT rect = {};
    bool dd_pressed = false;
};
struct toolbar : tt::ctl_base {
    HWND hwnd = nullptr, notify = nullptr, tips = nullptr;
    std::vector<button> buttons;
    std::vector<std::u16string> strings;
    std::vector<bitmap_info> bitmaps;
    HANDLE il[4] = {};             /* normal, hot, disabled, pressed */
    HANDLE il_own = nullptr;       /* the list TB_ADDBITMAP made */
    UINT struct_size = sizeof(TBBUTTON_);
    int bmp_w = 16, bmp_h = 16, btn_w = 23, btn_h = 22, user_btn_w = 0, user_btn_h = 0;
    int cx_min = -1, cx_max = -1, indent = 0, top_margin = TOP_BORDER, rows = 1, max_text_rows = 1, list_gap = DEFLISTGAP;
    SIZE pad = { DEFPAD_CX, DEFPAD_CY };
    DWORD ex = 0, dt_flags = 0;
    int hot = -1, down = -1, old_hit = -1;
    bool unicode = true, captured = false, redraw = true, anchor = false;
    HANDLE font = nullptr;
    TBINSERTMARK_ mark = { -1, 0 };
    COLORREF mark_color = 0;
    RECT bound = {};
};

DWORD tb_style(toolbar *t) { return style_of(t->hwnd); }
bool is_sep(const button &b) { return b.style & BTNS_SEP; }
LRESULT tb_notify(toolbar *t, NMHDR_ *nm, int c)
{
    nm->hwndFrom = t->hwnd; nm->idFrom = id_of(t->hwnd); nm->code = (UINT)c;
    return t->notify ? send(t->notify, 0x004E, nm->idFrom, (LPARAM)nm) : 0;
}
int index_of(toolbar *t, int id, bool by_index)
{
    if (by_index) return id >= 0 && id < (int)t->buttons.size() ? id : -1;
    for (size_t i = 0; i < t->buttons.size(); i++) if (t->buttons[i].id == id) return (int)i;
    return -1;
}
const std::u16string *text_of(toolbar *t, const button &b)
{
    if (b.has_text) return &b.text;
    if (b.str >= 0 && b.str < (INT_PTR)t->strings.size()) return &t->strings[(size_t)b.str];
    return nullptr;
}
/* the text drawn on a button: with TBSTYLE_EX_MIXEDBUTTONS only BTNS_SHOWTEXT buttons show theirs */
const std::u16string *shown_text(toolbar *t, const button &b)
{
    if ((t->ex & TBSTYLE_EX_MIXEDBUTTONS) && !(b.style & BTNS_SHOWTEXT)) return nullptr;
    const std::u16string *s = text_of(t, b);
    return s && !s->empty() ? s : nullptr;
}
bool has_ddarrow(toolbar *t, const button &b) { return ((t->ex & TBSTYLE_EX_DRAWDDARROWS) && (b.style & BTNS_DROPDOWN)) || (b.style & BTNS_WHOLEDROPDOWN); }
bool valid_il(toolbar *t) { HANDLE il = t->il[0]; if (!il) return false; UI("comctl32", ImageList_GetImageCount, int (WINAPI *)(HANDLE)); return ImageList_GetImageCount_(il) > 0; }

SIZE text_extent(toolbar *t, const std::u16string &s)
{
    window_dc d(t->hwnd, false);
    SIZE sz = { 0, 0 };
    if (!d.dc) return sz;
    gdi g(d.dc);
    HANDLE of = g.select(t->font ? t->font : default_font());
    RECT r = { 0, 0, 0, 0 };
    g.text_rect(s, &r, 0x400 | 0x20 | ((tb_style(t) & 0) ? 0 : 0));   /* DT_CALCRECT | DT_SINGLELINE */
    sz.cx = r.right; sz.cy = r.bottom;
    g.select(of);
    return sz;
}
SIZE max_string(toolbar *t)
{
    SIZE m = { 0, 0 };
    for (const button &b : t->buttons) {
        if (is_sep(b) || (b.state & TBSTATE_HIDDEN)) continue;
        const std::u16string *s = shown_text(t, b);
        if (!s) continue;
        SIZE e = text_extent(t, *s);
        if (e.cx > m.cx) m.cx = e.cx;
        if (e.cy > m.cy) m.cy = e.cy;
    }
    return m;
}
SIZE measure(toolbar *t, SIZE str, bool has_bitmap, bool valid)
{
    SIZE s;
    if (tb_style(t) & TBSTYLE_LIST) {
        s.cy = std::max(has_bitmap ? t->bmp_h : 0, (int)str.cy);
        s.cy += valid ? (has_bitmap ? DEFPAD_CY : LISTPAD_CY) : t->pad.cy;
        s.cx = 2 * metric(45 /* SM_CXEDGE */) + t->bmp_w + t->list_gap;
        if (str.cx > 0) s.cx += str.cx + t->pad.cx;
    } else if (has_bitmap) {
        s.cy = t->bmp_h + DEFPAD_CY;
        if (str.cy > 0) s.cy += 1 + str.cy;
        s.cx = t->pad.cx + std::max((int)str.cx, t->bmp_w);
    } else {
        s.cy = str.cy + t->pad.cy + NONLIST_NOTEXT_OFFSET;
        s.cx = t->pad.cx + std::max(2 * metric(45) + (int)str.cx, t->bmp_w);
    }
    return s;
}
int autosize_width(toolbar *t, const button &b)
{
    const std::u16string *s = shown_text(t, b);
    SIZE str = s ? text_extent(t, *s) : SIZE{ 0, 0 };
    bool has_img = b.image != I_IMAGENONE_ && valid_il(t);
    int w;
    if (tb_style(t) & TBSTYLE_LIST) w = 2 * metric(45) + (has_img ? t->bmp_w + t->list_gap : 0) + (str.cx ? str.cx + t->pad.cx : t->pad.cx / 2);
    else w = t->pad.cx + std::max((int)str.cx, has_img ? t->bmp_w : 0);
    return w;
}

void tooltip_rect(toolbar *t, const button &b)
{
    if (!t->tips || is_sep(b)) return;
    TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = t->hwnd; ti.uId = (UINT_PTR)b.id; ti.rect = b.rect;
    send(t->tips, 0x0400 + 52 /* TTM_NEWTOOLRECTW */, 0, (LPARAM)&ti);
}
void tooltip_add(toolbar *t, const button &b)
{
    if (!t->tips || is_sep(b)) return;
    TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = t->hwnd; ti.uId = (UINT_PTR)b.id; ti.lpszText = LPSTR_TEXTCALLBACK_; ti.rect = b.rect;
    send(t->tips, 0x0400 + 50 /* TTM_ADDTOOLW */, 0, (LPARAM)&ti);
}
void tooltip_del(toolbar *t, const button &b)
{
    if (!t->tips || is_sep(b)) return;
    TTTOOLINFOW_ ti = {}; ti.cbSize = sizeof ti; ti.hwnd = t->hwnd; ti.uId = (UINT_PTR)b.id;
    send(t->tips, 0x0400 + 51 /* TTM_DELTOOLW */, 0, (LPARAM)&ti);
}
void create_tooltips(toolbar *t)
{
    if (t->tips || !(tb_style(t) & TBSTYLE_TOOLTIPS)) return;
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    t->tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000, (int)0x80000000, (int)0x80000000, (int)0x80000000,
                               (int)0x80000000, t->hwnd, nullptr, nullptr, nullptr);
    if (!t->tips) return;
    struct { NMHDR_ hdr; HWND tips; } nm = {}; nm.tips = t->tips;
    tb_notify(t, &nm.hdr, NM_TOOLTIPSCREATED);
    for (const button &b : t->buttons) tooltip_add(t, b);
}

/* wrap the rows at the client width (TBSTYLE_WRAPABLE) */
void wrap(toolbar *t)
{
    if (!(tb_style(t) & TBSTYLE_WRAPABLE) || t->buttons.empty()) return;
    RECT c; client_rect(t->hwnd, &c);
    int width = c.right - c.left;
    if (width <= 0) return;
    for (button &b : t->buttons) b.state &= ~TBSTATE_WRAP;
    int x = t->indent;
    for (size_t i = 0; i < t->buttons.size(); i++) {
        button &b = t->buttons[i];
        if (b.state & TBSTATE_HIDDEN) continue;
        int cx = is_sep(b) ? (b.cx > 0 ? b.cx : b.image > 0 ? b.image : SEPARATOR_WIDTH) : (b.cx ? b.cx : (b.style & BTNS_AUTOSIZE) ? autosize_width(t, b) : t->btn_w);
        if (!is_sep(b) && !b.cx && has_ddarrow(t, b)) cx += DDARROW_WIDTH;
        if (x + cx > width && x > t->indent && i > 0) {
            /* wrap before this button: on the previous visible one (a separator just before takes it) */
            size_t k = i - 1;
            while (k > 0 && (t->buttons[k].state & TBSTATE_HIDDEN)) k--;
            t->buttons[k].state |= TBSTATE_WRAP;
            x = t->indent;
            if (is_sep(b)) { b.state |= TBSTATE_WRAP; continue; }
        }
        x += cx;
    }
}
void layout(toolbar *t)
{
    wrap(t);
    int x = t->indent, y = t->top_margin, rows = 0, seprows = 0;
    t->bound = { x, y, x, y + t->btn_h };
    for (size_t i = 0; i < t->buttons.size(); i++) {
        button &b = t->buttons[i];
        if (b.state & TBSTATE_HIDDEN) { b.rect = {}; tooltip_rect(t, b); continue; }
        int cx, cy = t->btn_h;
        if (is_sep(b)) {
            if (tb_style(t) & CCS_VERT) { cy = b.image > 0 ? b.image : SEPARATOR_WIDTH; cx = b.cx > 0 ? b.cx : t->btn_w; }
            else cx = b.cx > 0 ? b.cx : b.image > 0 ? b.image : SEPARATOR_WIDTH;
        } else {
            cx = b.cx ? b.cx : (b.style & BTNS_AUTOSIZE) ? autosize_width(t, b) : t->btn_w;
            if (!b.cx && has_ddarrow(t, b)) cx += DDARROW_WIDTH;
        }
        b.rect = { x, y, x + cx, y + cy };
        if (t->bound.right < x + cx) t->bound.right = x + cx;
        if (t->bound.bottom < y + cy) t->bound.bottom = y + cy;
        tooltip_rect(t, b);
        if (b.state & TBSTATE_WRAP) {
            if (!is_sep(b)) y += cy;
            else { y += (tb_style(t) & CCS_VERT) ? cy : cy + (b.cx > 0 ? b.cx : SEPARATOR_WIDTH) * 2 / 3; seprows++; }
            x = t->indent;
            if (i != t->buttons.size() - 1) rows++;
        } else x += cx;
    }
    t->rows = rows + seprows + 1;
}
void calc(toolbar *t)
{
    SIZE str = max_string(t);
    bool valid = valid_il(t);
    SIZE s = measure(t, str, true, valid);
    t->btn_w = s.cx; t->btn_h = s.cy;
    if (t->user_btn_w > t->btn_w) t->btn_w = t->user_btn_w;
    if (t->user_btn_h > t->btn_h) t->btn_h = t->user_btn_h;
    t->top_margin = (tb_style(t) & TBSTYLE_FLAT) ? 0 : TOP_BORDER;
    if (t->cx_min >= 0 && t->btn_w < t->cx_min) t->btn_w = t->cx_min;
    if (t->cx_max > 0 && t->btn_w > t->cx_max) t->btn_w = t->cx_max;
    layout(t);
}
void refresh(toolbar *t) { calc(t); if (t->redraw) invalidate(t->hwnd); }

void autosize(toolbar *t)
{
    DWORD st = tb_style(t);
    if (!(st & CCS_NORESIZE)) {
        HWND parent = parent_of(t->hwnd);
        if (!parent || !t->redraw) return;
        RECT wr, cr, pr; window_rect(t->hwnd, &wr); client_rect(t->hwnd, &cr); client_rect(parent, &pr);
        int bx = (wr.right - wr.left) - (cr.right - cr.left), by = (wr.bottom - wr.top) - (cr.bottom - cr.top);
        int x = pr.left, y = pr.top, cx = pr.right - pr.left, cy = TOP_BORDER + t->rows * t->btn_h + BOTTOM_BORDER;
        POINT o = { 0, 0 }; client_to_screen(parent, &o);
        if ((st & CCS_BOTTOM) == CCS_NOMOVEY) y = wr.top - o.y;
        if ((st & CCS_BOTTOM) == CCS_BOTTOM) y = pr.bottom - (wr.bottom - wr.top);
        UINT flags = 0x0004 | 0x0010;   /* SWP_NOZORDER | SWP_NOACTIVATE */
        if (st & CCS_NOPARENTALIGN) flags |= 0x0002;   /* SWP_NOMOVE */
        if (!(st & CCS_NOMOVEY) && !(st & CCS_NODIVIDER)) y += metric(46 /* SM_CYEDGE */);
        set_window_pos(t->hwnd, nullptr, x, y, cx + bx, cy + by, flags);
    }
    if (st & TBSTYLE_WRAPABLE) { layout(t); invalidate(t->hwnd); }
}

/* ---- painting ---- */

void draw_arrow(gdi &g, int cx, int cy, DWORD color)
{
    for (int i = 0; i < 3; i++) g.line(cx - 2 + i, cy - 1 + i, cx + 3 - i, cy + i, color);
}
void draw_button(toolbar *t, HDC dc, size_t i)
{
    gdi g(dc);
    button &b = t->buttons[i];
    DWORD st = tb_style(t);
    RECT r = b.rect;
    if (is_sep(b)) {
        if (st & TBSTYLE_FLAT) {
            if (st & CCS_VERT) { RECT l = { r.left, (r.top + r.bottom) / 2 - 1, r.right, (r.top + r.bottom) / 2 + 1 }; g.edge(l, 0x2 /* BDR_SUNKENOUTER */, 0x2 | 0x8 /* BF_TOP | BF_BOTTOM */); }
            else { RECT l = { (r.left + r.right) / 2 - 1, r.top, (r.left + r.right) / 2 + 1, r.bottom }; g.edge(l, 0x2, 0x1 | 0x4 /* BF_LEFT | BF_RIGHT */); }
        }
        return;
    }
    NMTBCUSTOMDRAW_ cd = {};
    cd.nmcd.dwDrawStage = 0x10001 /* CDDS_ITEMPREPAINT */; cd.nmcd.hdc = dc; cd.nmcd.rc = r; cd.nmcd.dwItemSpec = (DWORD_PTR)b.id; cd.nmcd.lItemlParam = (LPARAM)b.data;
    cd.nmcd.uItemState = ((b.state & TBSTATE_CHECKED) ? 8 : 0) | ((b.state & TBSTATE_PRESSED) ? 1 : 0) | (!(b.state & TBSTATE_ENABLED) ? 4 : 0) | ((int)i == t->hot ? 0x40 : 0);
    cd.clrText = syscolor(COLOR_BTNTEXT);
    LRESULT cdr = tb_notify(t, &cd.nmcd.hdr, NM_CUSTOMDRAW);
    if (t->dead || i >= t->buttons.size() || (cdr & 4 /* CDRF_SKIPDEFAULT */)) return;
    const button &cb = t->buttons[i];
    bool enabled_ = cb.state & TBSTATE_ENABLED, pressed = cb.state & TBSTATE_PRESSED, checked = cb.state & TBSTATE_CHECKED;
    bool hot = (int)i == t->hot && enabled_;
    bool arrow = has_ddarrow(t, cb) && !(cb.style & BTNS_WHOLEDROPDOWN);
    RECT face = r, arrow_r = r;
    if (arrow) { face.right -= DDARROW_WIDTH; arrow_r.left = face.right; }
    /* the frame */
    if (checked && !pressed) {
        g.fill_color(face, syscolor(COLOR_BTNHIGHLIGHT));
        g.edge(face, (st & TBSTYLE_FLAT) ? 0x2 /* BDR_SUNKENOUTER */ : 0xA /* EDGE_SUNKEN */, 0xF);
    } else if (pressed) {
        g.edge(face, (st & TBSTYLE_FLAT) ? 0x2 : 0xA, 0xF);
    } else if (!(st & TBSTYLE_FLAT)) {
        g.edge(face, 0x5 /* EDGE_RAISED */, 0xF);
    } else if (hot) {
        g.edge(face, 0x4 /* BDR_RAISEDINNER */, 0xF);
    }
    if (arrow) {
        if (cb.dd_pressed) g.edge(arrow_r, (st & TBSTYLE_FLAT) ? 0x2 : 0xA, 0xF);
        else if (!(st & TBSTYLE_FLAT) || hot) g.edge(arrow_r, (st & TBSTYLE_FLAT) ? 0x4 : 0x5, 0xF);
        draw_arrow(g, (arrow_r.left + arrow_r.right) / 2, (arrow_r.top + arrow_r.bottom) / 2, syscolor(enabled_ ? COLOR_BTNTEXT : COLOR_GRAYTEXT));
    }
    int off = pressed || (checked && !(st & TBSTYLE_FLAT)) ? 1 : 0;
    /* image and text */
    const std::u16string *s = shown_text(t, cb);
    bool list = st & TBSTYLE_LIST;
    RECT content = face;
    if (cb.style & BTNS_WHOLEDROPDOWN) { content.right -= DDARROW_WIDTH; draw_arrow(g, content.right + DDARROW_WIDTH / 2, (r.top + r.bottom) / 2, syscolor(COLOR_BTNTEXT)); }
    int img_x, img_y;
    bool has_img = cb.image != I_IMAGENONE_ && t->il[0];
    if (list) { img_x = content.left + metric(45) + 1; img_y = content.top + (content.bottom - content.top - t->bmp_h) / 2; }
    else { img_x = content.left + (content.right - content.left - t->bmp_w) / 2; img_y = content.top + DEFPAD_CY / 2; }
    if (has_img) {
        HANDLE il = t->il[0];
        if (!enabled_ && t->il[2]) il = t->il[2];
        else if (hot && t->il[1]) il = t->il[1];
        else if (pressed && t->il[3]) il = t->il[3];
        il_draw(il, cb.image & 0xFFFF, dc, img_x + off, img_y + off, enabled_ ? 1 /* ILD_TRANSPARENT */ : 1);
    }
    if (s) {
        HANDLE of = g.select(t->font ? t->font : default_font());
        g.mode(1);
        g.fg(enabled_ ? cd.clrText : syscolor(COLOR_GRAYTEXT));
        RECT tr = content;
        UINT f = t->dt_flags ? t->dt_flags : (list ? (0x20 | 0x4 | 0x8000) : (0x1 | 0x8000));
        if (cb.style & BTNS_NOPREFIX) f |= 0x800;
        if (list) { tr.left = (has_img || valid_il(t) ? img_x + t->bmp_w + t->list_gap : content.left + t->pad.cx / 2); tr.right -= 2; }
        else { tr.top = img_y + (valid_il(t) ? t->bmp_h + 1 : 0); tr.bottom -= 1; f |= 0x20 * (t->max_text_rows <= 1); }
        tr.left += off; tr.right += off; tr.top += off; tr.bottom += off;
        g.text(*s, tr, f);
        g.select(of);
    }
    if (t->mark.iButton == (int)i) {   /* the insert mark */
        int x = (t->mark.dwFlags & 1 /* TBIMHT_AFTER */) ? r.right : r.left;
        g.line(x - 1, r.top, x + 1, r.bottom, t->mark_color);
    }
}
void paint(toolbar *t, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(t->hwnd, &c);
    NMTBCUSTOMDRAW_ cd = {};
    cd.nmcd.dwDrawStage = 1 /* CDDS_PREPAINT */; cd.nmcd.hdc = dc; cd.nmcd.rc = c;
    LRESULT r = tb_notify(t, &cd.nmcd.hdr, NM_CUSTOMDRAW);
    if (t->dead || (r & 4)) return;
    if (!(tb_style(t) & TBSTYLE_TRANSPARENT)) g.fill(c, sysbrush(COLOR_BTNFACE));
    for (size_t i = 0; i < t->buttons.size(); i++) {
        if (!(t->buttons[i].state & TBSTATE_HIDDEN)) draw_button(t, dc, i);
        if (t->dead) break;
    }
}
void invalidate_button(toolbar *t, int i) { if (i >= 0 && i < (int)t->buttons.size() && t->redraw) invalidate_rect(t->hwnd, t->buttons[(size_t)i].rect); }

/* ---- buttons ---- */

bool add_buttons(toolbar *t, int at, int n, const BYTE *src, bool ansi)
{
    if (!src || n < 0) return false;
    if (at < 0 || at > (int)t->buttons.size()) at = (int)t->buttons.size();
    UINT step = t->struct_size >= offsetof(TBBUTTON_, dwData) ? t->struct_size : sizeof(TBBUTTON_);
    for (int k = 0; k < n; k++) {
        TBBUTTON_ tb = {};
        memcpy(&tb, src + (size_t)k * step, std::min<size_t>(step, sizeof tb));
        if (step < sizeof tb) {   /* the old 20-byte TBBUTTON (32-bit): dwData and iString right after fsStyle and two reserved bytes */
            const BYTE *p = src + (size_t)k * step;
            tb.dwData = *(const DWORD *)(p + 12); tb.iString = (INT_PTR)*(const LONG *)(p + 16);
        }
        button b;
        b.image = tb.iBitmap; b.id = tb.idCommand; b.state = tb.fsState; b.style = tb.fsStyle; b.data = tb.dwData;
        if (is_sep(b)) {   /* Win11 26100: a separator keeps no string; a negative width becomes the default */
            if (b.image < 0) b.image = SEPARATOR_WIDTH;
            b.str = -1;
        } else if (tb.iString != -1 && (ULONG_PTR)tb.iString >= 0x10000) { b.text = text_in((const void *)tb.iString, ansi); b.has_text = true; }
        else b.str = tb.iString;
        t->buttons.insert(t->buttons.begin() + at + k, b);
        tooltip_add(t, t->buttons[(size_t)(at + k)]);
    }
    if (t->hot >= at) t->hot += n;
    refresh(t);
    return true;
}
void fill_tbbutton(toolbar *t, const button &b, TBBUTTON_ *out)
{
    memset(out, 0, sizeof *out);
    out->iBitmap = b.image; out->idCommand = b.id; out->fsState = b.state; out->fsStyle = b.style; out->dwData = b.data;
    out->iString = b.has_text ? (INT_PTR)b.text.c_str() : b.str;
}
void delete_button(toolbar *t, int i)
{
    if (i < 0 || i >= (int)t->buttons.size()) return;
    NMTOOLBAR_ nm = {}; nm.iItem = t->buttons[(size_t)i].id; fill_tbbutton(t, t->buttons[(size_t)i], &nm.tbButton);
    tb_notify(t, &nm.hdr, TBN_DELETINGBUTTON);
    if (t->dead || i >= (int)t->buttons.size()) return;
    tooltip_del(t, t->buttons[(size_t)i]);
    if (t->dead || i >= (int)t->buttons.size()) return;
    t->buttons.erase(t->buttons.begin() + i);
    if (t->hot == i) t->hot = -1; else if (t->hot > i) t->hot--;
    if (t->down == i) t->down = -1; else if (t->down > i) t->down--;
    refresh(t);
}
/* the checked button of i's group (BTNS_GROUP neighbours, not separated) */
int checked_in_group(toolbar *t, int i)
{
    int n = (int)t->buttons.size();
    if (i < 0 || i >= n) return -1;
    for (int k = i; k >= 0 && (t->buttons[(size_t)k].style & BTNS_GROUP); k--)
        if (!is_sep(t->buttons[(size_t)k]) && (t->buttons[(size_t)k].state & TBSTATE_CHECKED)) return k;
    for (int k = i + 1; k < n && (t->buttons[(size_t)k].style & BTNS_GROUP); k++)
        if (!is_sep(t->buttons[(size_t)k]) && (t->buttons[(size_t)k].state & TBSTATE_CHECKED)) return k;
    return -1;
}
int hit_test(toolbar *t, POINT p, bool *is_button)
{
    if (is_button) *is_button = false;
    for (size_t i = 0; i < t->buttons.size(); i++) {
        const button &b = t->buttons[i];
        if (b.state & TBSTATE_HIDDEN) continue;
        if (!pt_in(b.rect, p)) continue;
        if (is_sep(b)) return -(int)i;
        if (is_button) *is_button = true;
        return (int)i;
    }
    return NOWHERE;
}
void set_hot(toolbar *t, int i, DWORD reason)
{
    if (t->hot >= (int)t->buttons.size()) t->hot = -1;
    /* the mouse never makes a separator or a disabled button hot; TB_SETHOTITEM may try (Windows) */
    if (i >= (int)t->buttons.size() || ((reason & HICF_MOUSE) && i >= 0
        && (is_sep(t->buttons[(size_t)i]) || !(t->buttons[(size_t)i].state & TBSTATE_ENABLED)))) i = -1;
    if (i == t->hot) return;
    NMTBHOTITEM_ nm = {};
    nm.idOld = t->hot >= 0 ? t->buttons[(size_t)t->hot].id : 0;
    nm.idNew = i >= 0 ? t->buttons[(size_t)i].id : 0;
    nm.dwFlags = reason | (t->hot < 0 ? 0x10 /* HICF_ENTERING */ : 0) | (i < 0 ? HICF_LEAVING : 0);
    if (tb_notify(t, &nm.hdr, TBN_HOTITEMCHANGE) || t->dead) return;   /* refused or destroyed */
    /* a disabled button is announced with its id but does not become hot (Windows) */
    if (i >= (int)t->buttons.size() || (i >= 0 && !(t->buttons[(size_t)i].state & TBSTATE_ENABLED))) i = -1;
    int old = t->hot < (int)t->buttons.size() ? t->hot : -1;
    t->hot = i;
    invalidate_button(t, old); invalidate_button(t, i);
}

int add_bitmap(toolbar *t, int count, const TBADDBITMAP_ *ab)
{
    if (!ab) return -1;
    bitmap_info info = { ab->hInst, ab->nID, count };
    UI("comctl32", ImageList_Create, HANDLE (WINAPI *)(int, int, UINT, int, int));
    UI("comctl32", ImageList_Add, int (WINAPI *)(HANDLE, HANDLE, HANDLE));
    UI("comctl32", ImageList_AddMasked, int (WINAPI *)(HANDLE, HANDLE, COLORREF));
    UI("comctl32", ImageList_SetImageCount, BOOL (WINAPI *)(HANDLE, UINT));
    UI("comctl32", ImageList_GetImageCount, int (WINAPI *)(HANDLE));
    if (ab->hInst == HINST_COMMCTRL_) {
        switch (ab->nID) {   /* the standard bitmaps: IDB_STD_*, IDB_VIEW_*, IDB_HIST_* */
        case 0: case 1: case 2: case 3: info.count = 15; break;
        case 4: case 5: case 6: case 7: info.count = 12; break;
        case 8: case 9: info.count = 5; break;
        default: return -1;
        }
        int sz = (ab->nID & 1) ? 24 : 16;
        t->bmp_w = t->bmp_h = sz;
    }
    int sum = 0;
    for (const bitmap_info &b : t->bitmaps) {
        if (b.inst == info.inst && b.id == info.id) return sum;   /* already there */
        sum += b.count;
    }
    if (!t->il[0]) { t->il_own = ImageList_Create_(t->bmp_w, t->bmp_h, 0x20 | 1 /* ILC_COLOR32 | ILC_MASK */, info.count, 2); t->il[0] = t->il_own; }
    HANDLE il = t->il[0];
    if (!il) return -1;
    int before = ImageList_GetImageCount_(il);
    if (ab->hInst == HINST_COMMCTRL_) ImageList_SetImageCount_(il, (UINT)(before + info.count));   /* no comctl32 bitmap resources: empty images */
    else {
        HANDLE bmp = nullptr;
        bool owned = false;
        if (!ab->hInst) bmp = (HANDLE)ab->nID;
        else { UI("user32", LoadBitmapW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *)); bmp = LoadBitmapW_(ab->hInst, (const WCHAR *)ab->nID); owned = true; }
        if (!bmp) return -1;
        ImageList_AddMasked_(il, bmp, 0x00C0C0C0);   /* the classic button-face mask colour */
        if (owned) { UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(bmp); }
        /* Windows keeps every image of the bitmap even past wParam; wParam 0 adds one, a larger wParam pads */
        int added = ImageList_GetImageCount_(il) - before;
        if (count == 0 && added > 1) ImageList_SetImageCount_(il, (UINT)(before + 1));
        else if (count > added) ImageList_SetImageCount_(il, (UINT)(before + count));
    }
    if (!info.count) info.count = ImageList_GetImageCount_(il) - before;
    t->bitmaps.push_back(info);
    invalidate(t->hwnd);
    return sum;
}

int add_strings(toolbar *t, HINSTANCE inst, LPARAM lp, bool ansi)
{
    int first = (int)t->strings.size();
    bool was_empty = t->strings.empty();
    if ((ULONG_PTR)lp < 0x10000) {
        if (!inst) return -1;
        UI("user32", LoadStringW, int (WINAPI *)(HINSTANCE, UINT, WCHAR *, int));
        WCHAR buf[512]; int len = LoadStringW_(inst, (UINT)lp, buf, 512);
        if (len <= 0) return -1;
        if (len == 1) return first;
        WCHAR delim = buf[0];
        std::u16string cur;
        for (int i = 1; i < len - 1; i++) {   /* buf[0] delimits strings; Windows overwrites buf[len-1] with NUL first */
            if (buf[i] == delim) { t->strings.push_back(cur); cur.clear(); }
            else cur += (char16_t)buf[i];
        }
    } else if (ansi) {
        for (const char *p = (const char *)lp; *p; p += strlen(p) + 1) t->strings.push_back(text_in(p, true));
    } else {
        for (const char16_t *p = (const char16_t *)lp; *p; p += std::char_traits<char16_t>::length(p) + 1) t->strings.push_back(p);
    }
    if ((int)t->strings.size() > first || was_empty) { t->user_btn_w = 0; t->user_btn_h = 0; calc(t); }
    return first;
}

LRESULT get_button_info(toolbar *t, WPARAM id, TBBUTTONINFO_ *bi, bool ansi)
{
    if (!bi || bi->cbSize != sizeof(TBBUTTONINFO_)) return -1;
    int i = index_of(t, (int)id, bi->dwMask & TBIF_BYINDEX);
    if (i < 0) return -1;
    button &b = t->buttons[(size_t)i];
    if (bi->dwMask & TBIF_COMMAND) bi->idCommand = b.id;
    if (bi->dwMask & TBIF_IMAGE) bi->iImage = b.image;
    if (bi->dwMask & TBIF_LPARAM) bi->lParam = b.data;
    if (bi->dwMask & TBIF_SIZE) bi->cx = (WORD)(is_sep(b) ? b.cx : b.rect.right - b.rect.left);
    if (bi->dwMask & TBIF_STATE) bi->fsState = b.state;
    if (bi->dwMask & TBIF_STYLE) bi->fsStyle = b.style;
    if ((bi->dwMask & TBIF_TEXT) && bi->pszText) {   /* only the button's own text, not the string list */
        if (b.has_text) text_out(b.text, bi->pszText, bi->cchText, ansi);
        else if (bi->cchText > 0) { if (ansi) *(char *)bi->pszText = 0; else *(WCHAR *)bi->pszText = 0; }
    }
    return i;
}
LRESULT set_button_info(toolbar *t, WPARAM id, const TBBUTTONINFO_ *bi, bool ansi)
{
    if (!bi || bi->cbSize != sizeof(TBBUTTONINFO_)) return FALSE;
    int i = index_of(t, (int)id, bi->dwMask & TBIF_BYINDEX);
    if (i < 0) return FALSE;
    button &b = t->buttons[(size_t)i];
    bool relayout = false;
    if (bi->dwMask & TBIF_COMMAND) { tooltip_del(t, b); b.id = bi->idCommand; tooltip_add(t, b); }
    if (bi->dwMask & TBIF_IMAGE) b.image = bi->iImage;
    if (bi->dwMask & TBIF_LPARAM) b.data = bi->lParam;
    if (bi->dwMask & TBIF_SIZE) { b.cx = bi->cx; relayout = true; }
    if (bi->dwMask & TBIF_STATE) { if ((b.state ^ bi->fsState) & TBSTATE_HIDDEN) relayout = true; b.state = bi->fsState; }
    if (bi->dwMask & TBIF_STYLE) { b.style = bi->fsStyle; relayout = true; }
    if (bi->dwMask & TBIF_TEXT) {
        if (bi->pszText == LPSTR_TEXTCALLBACK_ || !bi->pszText) { b.has_text = false; b.str = -1; b.text.clear(); }
        else { b.text = text_in(bi->pszText, ansi); b.has_text = true; }
        relayout = true;
    }
    if (relayout) refresh(t); else invalidate_button(t, i);
    return TRUE;
}

/* TTN_GETDISPINFO from our tooltip: TBN_GETINFOTIP, the button text, else the parent's answer */
LRESULT tip_text(toolbar *t, NMHDR_ *nm, bool ansi_tip)
{
    int i = index_of(t, (int)nm->idFrom, false);
    if (i < 0) return 0;
    button &b = t->buttons[(size_t)i];
    std::u16string s;
    if (t->unicode) {
        WCHAR buf[1025] = {};
        NMTBGETINFOTIP_ g = {}; g.pszText = buf; g.cchTextMax = 1024; g.iItem = b.id; g.lParam = (LPARAM)b.data;
        tb_notify(t, &g.hdr, TBN_GETINFOTIPW);
        if (g.pszText && *(WCHAR *)g.pszText) s = text_in(g.pszText, false);
    } else {
        char buf[1025] = {};
        NMTBGETINFOTIP_ g = {}; g.pszText = buf; g.cchTextMax = 1024; g.iItem = b.id; g.lParam = (LPARAM)b.data;
        tb_notify(t, &g.hdr, TBN_GETINFOTIPA);
        if (g.pszText && *(char *)g.pszText) s = text_in(g.pszText, true);
    }
    if (s.empty() && (t->ex & TBSTYLE_EX_MIXEDBUTTONS) && !(b.style & BTNS_SHOWTEXT)) { const std::u16string *bt = text_of(t, b); if (bt) s = *bt; }
    static thread_local std::u16string keep;   /* longer than the 80-character buffer */
    if (!s.empty()) {
        if (ansi_tip) { NMTTDISPINFOA_ *di = (NMTTDISPINFOA_ *)nm; text_out(s, di->szText, 80, true); di->lpszText = di->szText; }
        else { NMTTDISPINFOW_ *di = (NMTTDISPINFOW_ *)nm; keep = s; di->lpszText = (void *)keep.c_str(); }
        return 0;
    }
    /* forward: Unicode parents get TTN_GETDISPINFOW (then A if that gave nothing), ANSI ones A */
    if (!ansi_tip) {
        NMTTDISPINFOW_ *di = (NMTTDISPINFOW_ *)nm;
        if (t->unicode) {
            LRESULT r = send(t->notify, 0x004E, nm->idFrom, (LPARAM)di);
            if (di->lpszText && ((ULONG_PTR)di->lpszText < 0x10000 || *(WCHAR *)di->lpszText)) return r;
        }
        NMTTDISPINFOA_ a = {};
        a.hdr = di->hdr; a.hdr.code = (UINT)TTN_GETDISPINFOA; a.lpszText = a.szText; a.hinst = di->hinst; a.uFlags = di->uFlags; a.lParam = di->lParam;
        LRESULT r = send(t->notify, 0x004E, nm->idFrom, (LPARAM)&a);
        di->hinst = a.hinst;
        if ((ULONG_PTR)a.lpszText < 0x10000) di->lpszText = a.lpszText;
        else { keep = text_in(a.lpszText, true); di->lpszText = (void *)keep.c_str(); }
        return r;
    }
    return send(t->notify, 0x004E, nm->idFrom, (LPARAM)nm);
}

int map_accelerator(toolbar *t, WCHAR ch)
{
    for (size_t i = 0; i < t->buttons.size(); i++) {
        const std::u16string *s = text_of(t, t->buttons[i]);
        if (!s) continue;
        for (size_t k = 0; k + 1 < s->size(); k++) {
            if ((*s)[k] != u'&') continue;
            if ((*s)[k + 1] == u'&') { k++; continue; }
            if (tt_upcase16_hot((*s)[k + 1]) == tt_upcase16_hot(ch)) return t->buttons[i].id;
            break;
        }
    }
    return -1;
}

void relay(toolbar *t, UINT m, WPARAM wp, LPARAM lp)
{
    if (!t->tips) return;
    MSG msg = {}; msg.hwnd = t->hwnd; msg.message = m; msg.wParam = wp; msg.lParam = lp;
    send(t->tips, 0x0400 + 7, 0, (LPARAM)&msg);
}

LRESULT mouse_notify(toolbar *t, int c, int hit, bool is_button, POINT pt)
{
    NMMOUSE_ nm = {};
    nm.dwHitInfo = hit;
    if (!is_button) nm.dwItemSpec = (DWORD_PTR)-1;
    else { nm.dwItemSpec = (DWORD_PTR)(LONG_PTR)t->buttons[(size_t)hit].id; nm.dwItemData = t->buttons[(size_t)hit].data; }
    client_to_screen(t->hwnd, &pt);
    nm.pt = pt;
    return tb_notify(t, &nm.hdr, c);
}

void lbutton_down(toolbar *t, WPARAM wp, LPARAM lp)
{
    relay(t, 0x0201, wp, lp);
    if (t->dead) return;
    POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
    bool is_button;
    int hit = hit_test(t, pt, &is_button);
    if (is_button) {
        button &b = t->buttons[(size_t)hit];
        RECT ar = b.rect; ar.left = std::max(b.rect.left, b.rect.right - DDARROW_WIDTH);
        bool dd = (b.state & TBSTATE_ENABLED) && ((b.style & BTNS_WHOLEDROPDOWN)
                  || ((b.style & BTNS_DROPDOWN) && (!(t->ex & TBSTYLE_EX_DRAWDDARROWS) || pt_in(ar, pt))));
        bool pressed_path = true;
        if (dd) {
            if (b.style & BTNS_WHOLEDROPDOWN) b.state |= TBSTATE_PRESSED; else b.dd_pressed = true;
            invalidate_button(t, hit); update_window(t->hwnd);
            if (t->dead || hit >= (int)t->buttons.size()) return;
            NMTOOLBAR_ nm = {}; nm.iItem = t->buttons[(size_t)hit].id; nm.rcButton = t->buttons[(size_t)hit].rect;
            LRESULT r = tb_notify(t, &nm.hdr, TBN_DROPDOWN);
            if (t->dead || hit >= (int)t->buttons.size()) return;   /* the handler destroyed or changed the toolbar */
            button &b2 = t->buttons[(size_t)hit];
            if (r != 2 /* TBDDRET_TREATPRESSED */) {
                if (b2.style & BTNS_WHOLEDROPDOWN) b2.state &= ~TBSTATE_PRESSED; else b2.dd_pressed = false;
                invalidate_button(t, hit);
                MSG m;   /* a toggle: drop the clicks queued meanwhile */
                while (peek(&m, t->hwnd, 0x0201, 0x0201, 1) || peek(&m, t->hwnd, 0x0203, 0x0203, 1)) {}
                pressed_path = false;
            }
        }
        if (pressed_path) {
            set_capture(t->hwnd);
            if (t->dead || hit >= (int)t->buttons.size()) return;
            t->captured = true; t->down = hit; t->old_hit = hit;
            t->buttons[(size_t)hit].state |= TBSTATE_PRESSED;
            set_hot(t, hit, HICF_MOUSE);
            if (t->dead || hit >= (int)t->buttons.size()) return;
            invalidate_button(t, hit);
            update_window(t->hwnd);
            if (t->dead || hit >= (int)t->buttons.size()) return;
        }
        if (pressed_path) {
            NMTOOLBAR_ nm = {}; nm.iItem = t->buttons[(size_t)hit].id;
            tb_notify(t, &nm.hdr, TBN_BEGINDRAG);
            if (t->dead) return;
        } else return;
    }
    if (is_button && (hit < 0 || hit >= (int)t->buttons.size())) is_button = false;
    if (!mouse_notify(t, NM_LDOWN, hit, is_button, pt) && !t->dead) defproc(t->hwnd, 0x0201, wp, lp);
}

void lbutton_up(toolbar *t, WPARAM wp, LPARAM lp)
{
    relay(t, 0x0202, wp, lp);
    if (t->dead) return;
    POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
    bool is_button;
    int hit = hit_test(t, pt, &is_button);
    if (t->down >= 0 && t->down < (int)t->buttons.size()) {
        int down = t->down;
        bool clicked = hit == down;
        button &b = t->buttons[(size_t)down];
        b.state &= ~TBSTATE_PRESSED;
        int old = -1;
        if (clicked && (b.style & BTNS_CHECK) && (b.state & TBSTATE_ENABLED)) {
            if (b.style & BTNS_GROUP) {
                old = checked_in_group(t, down);
                if (old != down && old != -1) t->buttons[(size_t)old].state &= ~TBSTATE_CHECKED;
                b.state |= TBSTATE_CHECKED;
            } else b.state ^= TBSTATE_CHECKED;
        }
        invalidate_button(t, old); invalidate_button(t, down);
        int id = b.id;
        bool en = b.state & TBSTATE_ENABLED;
        if (t->captured) { t->captured = false; t->down = -1; release_capture(); }
        t->down = -1;
        if (t->dead) return;
        NMHDR_ nm = {}; tb_notify(t, &nm, NM_RELEASEDCAPTURE);
        if (t->dead) return;
        NMTOOLBAR_ nt = {}; nt.iItem = id; tb_notify(t, &nt.hdr, TBN_ENDDRAG);
        if (t->dead) return;
        if (clicked && en) {
            HWND self = t->hwnd;
            send(t->notify, 0x0111, (WPARAM)(DWORD)UI_MAKELONG(id, 0 /* BN_CLICKED */), (LPARAM)self);
            if (t->dead) return;
        }
    }
    if (is_button && (hit < 0 || hit >= (int)t->buttons.size())) is_button = false;
    if (!mouse_notify(t, NM_CLICK, hit, is_button, pt) && !t->dead) defproc(t->hwnd, 0x0202, wp, lp);
}

LRESULT WINAPI toolbar_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<toolbar> tr = tt::ctl_pin<toolbar>(h);
    toolbar *t = tr.get();
    if (!t && m != 0x0081) return defproc(h, m, wp, lp);
    bool ansi = false;
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        t = tt::ctl_attach<toolbar>(h);
        if (!t) return FALSE;
        tr = tt::CtlRef<toolbar>(t);
        const CREATESTRUCTW_ *cs = (const CREATESTRUCTW_ *)lp;
        t->hwnd = h; t->notify = cs->parent;
        DWORD add = 0;
        if ((cs->style & TBSTYLE_FLAT) && !(cs->style & TBSTYLE_TRANSPARENT)) add |= TBSTYLE_TRANSPARENT;
        if (!(cs->style & (CCS_TOP | CCS_NOMOVEY))) { add |= CCS_TOP; set_long(h, -16, (LONG)(cs->style | add)); }
        t->top_margin = (cs->style & TBSTYLE_FLAT) ? 0 : TOP_BORDER;
        return defproc(h, m, wp, lp);
    }
    case 0x0001: t->unicode = parent_unicode(h); return 0;
    case 0x0082: {
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        UI("comctl32", ImageList_Destroy, BOOL (WINAPI *)(HANDLE));
        HWND tips = t->tips; t->tips = nullptr;
        HANDLE il_own = t->il_own; t->il_own = nullptr;
        tt::ctl_detach<toolbar>(h);
        if (tips) DestroyWindow_(tips);
        if (il_own) ImageList_Destroy_(il_own);
        return defproc(h, m, wp, lp);
    }
    case 0x0014: return 1;
    case 0x000F: case 0x0318: paint_with(h, wp, [&](HDC dc) { paint(t, dc); }); return 0;
    case 0x0005: autosize(t); return 0;   /* WM_SIZE: keeps its place along the parent */
    case 0x0030: t->font = (HANDLE)wp; refresh(t); return TRUE;
    case 0x0031: return (LRESULT)t->font;
    case 0x007D:   /* WM_STYLECHANGED */
        if (wp == (WPARAM)-16) {
            if (!(tb_style(t) & TBSTYLE_WRAPABLE)) for (button &b : t->buttons) b.state &= ~TBSTATE_WRAP;
            layout(t);
            invalidate(h);
        }
        return 0;
    case 0x0055: if (lp == 4 /* NF_REQUERY */) t->unicode = parent_unicode(h); return t->unicode ? 2 : 1;   /* WM_NOTIFYFORMAT */
    case 0x004E: {   /* WM_NOTIFY from our tooltip */
        NMHDR_ *nm = (NMHDR_ *)lp;
        if (nm && nm->hwndFrom == t->tips) {
            if (nm->code == (UINT)TTN_GETDISPINFOW) return tip_text(t, nm, false);
            if (nm->code == (UINT)TTN_GETDISPINFOA) return tip_text(t, nm, true);
        }
        return t->notify ? send(t->notify, m, wp, lp) : 0;
    }
    case 0x0201: lbutton_down(t, wp, lp); return 0;
    case 0x0203: lbutton_down(t, wp, lp); return 0;   /* a double click presses again */
    case 0x0202: lbutton_up(t, wp, lp); return 0;
    case 0x0204: case 0x0205: case 0x0206: {   /* right button */
        relay(t, m, wp, lp);
        if (t->dead || m == 0x0204) return 0;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        bool is_button; int hit = hit_test(t, pt, &is_button);
        if (!mouse_notify(t, m == 0x0205 ? NM_RCLICK : NM_RDBLCLK, hit, is_button, pt) && !t->dead) return defproc(h, m, wp, lp);
        return 0;
    }
    case 0x0200: {   /* WM_MOUSEMOVE */
        create_tooltips(t);
        if (t->dead) return 0;
        relay(t, m, wp, lp);
        if (t->dead) return 0;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        bool is_button; int hit = hit_test(t, pt, &is_button);
        if ((tb_style(t) & TBSTYLE_FLAT) && !t->captured) {
            UI("user32", TrackMouseEvent, BOOL (WINAPI *)(void *));
            struct { DWORD cb, flags; HWND h; DWORD hover; } tme = { sizeof tme, 2 /* TME_LEAVE */, h, 0 };
            TrackMouseEvent_(&tme);
            if (!t->anchor || is_button) { set_hot(t, is_button ? hit : -1, HICF_MOUSE); if (t->dead) return 0; }
        }
        if (t->captured && t->down >= 0 && t->down < (int)t->buttons.size()) {   /* pressed while the pointer stays on the button */
            button &b = t->buttons[(size_t)t->down];
            bool on = hit == t->down;
            bool was = b.state & TBSTATE_PRESSED;
            if (on != was) { if (on) b.state |= TBSTATE_PRESSED; else b.state &= ~TBSTATE_PRESSED; invalidate_button(t, t->down); }
        }
        return 0;
    }
    case 0x02A3: if (!t->anchor) set_hot(t, -1, HICF_MOUSE); return 0;   /* WM_MOUSELEAVE */
    case 0x0215:   /* WM_CAPTURECHANGED */
        if ((HWND)lp == h) return 0;
        if (t->down >= 0 && t->down < (int)t->buttons.size()) { t->buttons[(size_t)t->down].state &= ~TBSTATE_PRESSED; invalidate_button(t, t->down); }
        t->down = -1; t->captured = false;
        return 0;
    case 0x0084: return 1;   /* WM_NCHITTEST: HTCLIENT */
    case 0x0400 + 1: case 0x0400 + 2: case 0x0400 + 3: case 0x0400 + 4: case 0x0400 + 5: case 0x0400 + 6: {   /* TB_ENABLEBUTTON ... TB_MARKBUTTON */
        int i = index_of(t, (int)wp, false);
        if (i < 0) return FALSE;
        static const BYTE bit[] = { 0, TBSTATE_ENABLED, TBSTATE_CHECKED, TBSTATE_PRESSED, TBSTATE_HIDDEN, TBSTATE_INDETERMINATE, TBSTATE_MARKED };
        button &b = t->buttons[(size_t)i];
        BYTE f = bit[m - 0x0400];
        bool on = UI_LOWORD(lp) != 0;
        if (m == 0x0403 && !(b.state & TBSTATE_ENABLED)) return FALSE;   /* Win11: TB_PRESSBUTTON leaves a disabled button alone */
        BYTE old = b.state;
        if (m == 0x0402 && on && (b.style & BTNS_GROUP)) {   /* TB_CHECKBUTTON: one per group */
            int o = checked_in_group(t, i);
            if (o == i) return TRUE;
            if (o >= 0) { t->buttons[(size_t)o].state &= ~TBSTATE_CHECKED; invalidate_button(t, o); }
        }
        if (on) b.state |= f; else b.state &= ~f;
        if (m == 0x0401 && !on) b.state &= ~TBSTATE_PRESSED;
        if (old != b.state) { if (f == TBSTATE_HIDDEN) refresh(t); else invalidate_button(t, i); }
        return TRUE;
    }
    case 0x0400 + 9: case 0x0400 + 10: case 0x0400 + 11: case 0x0400 + 12: case 0x0400 + 13: case 0x0400 + 14: {   /* TB_ISBUTTON* */
        int i = index_of(t, (int)wp, false);
        if (i < 0) return -1;
        static const BYTE bit[] = { TBSTATE_ENABLED, TBSTATE_CHECKED, TBSTATE_PRESSED, TBSTATE_HIDDEN, TBSTATE_INDETERMINATE, TBSTATE_MARKED };
        return t->buttons[(size_t)i].state & bit[m - 0x0409];
    }
    case 0x0400 + 17: {   /* TB_SETSTATE */
        int i = index_of(t, (int)wp, false);
        if (i < 0) return FALSE;
        button &b = t->buttons[(size_t)i];
        bool hid = (b.state ^ (BYTE)lp) & TBSTATE_HIDDEN;
        b.state = (BYTE)lp;
        if (hid) refresh(t); else invalidate_button(t, i);
        return TRUE;
    }
    case 0x0400 + 18: { int i = index_of(t, (int)wp, false); return i < 0 ? -1 : t->buttons[(size_t)i].state; }   /* TB_GETSTATE */
    case 0x0400 + 19: return add_bitmap(t, (int)wp, (const TBADDBITMAP_ *)lp);   /* TB_ADDBITMAP */
    case 0x0400 + 20: ansi = true; [[fallthrough]];
    case 0x0400 + 68: return add_buttons(t, -1, (int)wp, (const BYTE *)lp, ansi);   /* TB_ADDBUTTONSA/W */
    case 0x0400 + 21: ansi = true; [[fallthrough]];
    case 0x0400 + 67: return add_buttons(t, (int)wp, 1, (const BYTE *)lp, ansi);    /* TB_INSERTBUTTONA/W */
    case 0x0400 + 22: if ((int)wp < 0 || wp >= t->buttons.size()) return FALSE; delete_button(t, (int)wp); return TRUE;   /* TB_DELETEBUTTON */
    case 0x0400 + 23: {   /* TB_GETBUTTON */
        if ((int)wp < 0 || wp >= t->buttons.size() || !lp) return FALSE;
        TBBUTTON_ tb; fill_tbbutton(t, t->buttons[wp], &tb);
        memcpy((void *)lp, &tb, std::min<size_t>(t->struct_size, sizeof tb));
        return TRUE;
    }
    case 0x0400 + 24: return (LRESULT)t->buttons.size();   /* TB_BUTTONCOUNT */
    case 0x0400 + 25: return index_of(t, (int)wp, false);  /* TB_COMMANDTOINDEX */
    case 0x0400 + 26: case 0x0400 + 76: return FALSE;      /* TB_SAVERESTOREA/W: not kept */
    case 0x0400 + 27: return FALSE;                        /* TB_CUSTOMIZE: no dialog */
    case 0x0400 + 28: ansi = true; [[fallthrough]];
    case 0x0400 + 77: return add_strings(t, (HINSTANCE)wp, lp, ansi);   /* TB_ADDSTRINGA/W */
    case 0x0400 + 29: {   /* TB_GETITEMRECT: by index */
        if ((int)wp < 0 || wp >= t->buttons.size() || !lp) return FALSE;
        const button &b = t->buttons[wp];
        if (b.state & TBSTATE_HIDDEN) return FALSE;
        *(RECT *)lp = b.rect;
        return TRUE;
    }
    case 0x0400 + 51: {   /* TB_GETRECT: by command */
        int i = index_of(t, (int)wp, false);
        if (i < 0 || !lp) return FALSE;
        *(RECT *)lp = t->buttons[(size_t)i].rect;
        return TRUE;
    }
    case 0x0400 + 30: t->struct_size = (UINT)wp; return 0;   /* TB_BUTTONSTRUCTSIZE */
    case 0x0400 + 31: {   /* TB_SETBUTTONSIZE */
        int w = UI_LOWORD(lp), hh = UI_HIWORD(lp);
        int min_w = t->bmp_w + t->pad.cx, min_h = t->bmp_h + t->pad.cy;
        if (w < min_w) w = min_w;
        if (hh < min_h) hh = min_h;
        t->user_btn_w = w; t->user_btn_h = hh; t->btn_w = w; t->btn_h = hh;
        layout(t); invalidate(h);
        return TRUE;
    }
    case 0x0400 + 32: {   /* TB_SETBITMAPSIZE */
        short w = (short)UI_LOWORD(lp), hh = (short)UI_HIWORD(lp);
        if (w < 0 || hh < 0) return FALSE;   /* fails for negative sizes */
        t->bmp_w = w ? w : 1; t->bmp_h = hh ? hh : 1;
        t->user_btn_w = 0; t->user_btn_h = 0;
        if (t->il_own) { UI("comctl32", ImageList_SetIconSize, BOOL (WINAPI *)(HANDLE, int, int)); UI("comctl32", ImageList_GetImageCount, int (WINAPI *)(HANDLE));
                         if (!ImageList_GetImageCount_(t->il_own)) ImageList_SetIconSize_(t->il_own, t->bmp_w, t->bmp_h); }
        refresh(t);
        return TRUE;
    }
    case 0x0400 + 33: autosize(t); return 0;   /* TB_AUTOSIZE */
    case 0x0400 + 35: create_tooltips(t); return (LRESULT)t->tips;   /* TB_GETTOOLTIPS */
    case 0x0400 + 36: t->tips = (HWND)wp; return 0;                  /* TB_SETTOOLTIPS */
    case 0x0400 + 37: { HWND o = t->notify; t->notify = (HWND)wp; return (LRESULT)o; }   /* TB_SETPARENT */
    case 0x0400 + 39: {   /* TB_SETROWS: LOWORD rows, HIWORD larger (TRUE) */
        int want = UI_LOWORD(wp);
        if (want < 1) want = 1;
        int n = 0; for (const button &b : t->buttons) if (!(b.state & TBSTATE_HIDDEN)) n++;
        int per = n ? (n + want - 1) / want : 1;
        for (button &b : t->buttons) b.state &= ~TBSTATE_WRAP;
        int k = 0;
        for (size_t i = 0; i < t->buttons.size(); i++) {
            if (t->buttons[i].state & TBSTATE_HIDDEN) continue;
            if (++k % per == 0 && i + 1 < t->buttons.size()) t->buttons[i].state |= TBSTATE_WRAP;
        }
        layout(t);
        if (lp) *(RECT *)lp = t->bound;
        invalidate(h);
        return 0;
    }
    case 0x0400 + 40: return t->rows;   /* TB_GETROWS */
    case 0x0400 + 41: return 0;         /* TB_GETBITMAPFLAGS: no large-bitmap preference */
    case 0x0400 + 42: {   /* TB_SETCMDID */
        if ((int)wp < 0 || wp >= t->buttons.size()) return FALSE;
        button &b = t->buttons[wp];
        tooltip_del(t, b); b.id = (int)lp; tooltip_add(t, b);
        return TRUE;
    }
    case 0x0400 + 43: {   /* TB_CHANGEBITMAP */
        int i = index_of(t, (int)wp, false);
        if (i < 0) return FALSE;
        t->buttons[(size_t)i].image = (int)lp; invalidate_button(t, i);
        return TRUE;
    }
    case 0x0400 + 44: { int i = index_of(t, (int)wp, false); return i < 0 ? -1 : t->buttons[(size_t)i].image; }   /* TB_GETBITMAP */
    case 0x0400 + 45: ansi = true; [[fallthrough]];
    case 0x0400 + 75: {   /* TB_GETBUTTONTEXTA/W: the length, -1 without a button */
        int i = index_of(t, (int)wp, false);
        if (i < 0) return -1;
        const std::u16string *s = text_of(t, t->buttons[(size_t)i]);
        std::u16string e;
        if (!s) s = &e;
        int len = (int)s->size();
        if (ansi) { tt::A8 u((const WCHAR *)s->c_str()); len = (int)strlen(u.c_str()); if (lp) memcpy((void *)lp, u.c_str(), (size_t)len + 1); }
        else if (lp) memcpy((void *)lp, s->c_str(), (s->size() + 1) * 2);
        return len;
    }
    case 0x0400 + 46: {   /* TB_REPLACEBITMAP */
        const TBREPLACEBITMAP_ *rb = (const TBREPLACEBITMAP_ *)lp;
        if (!rb) return FALSE;
        int first = 0, k = -1;
        for (size_t i = 0; i < t->bitmaps.size(); i++) { if (t->bitmaps[i].inst == rb->hInstOld && t->bitmaps[i].id == rb->nIDOld) { k = (int)i; break; } first += t->bitmaps[i].count; }
        if (k < 0 || !t->il[0]) return FALSE;
        HANDLE bmp = rb->hInstNew ? nullptr : (HANDLE)rb->nIDNew;
        if (rb->hInstNew) { UI("user32", LoadBitmapW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *)); bmp = LoadBitmapW_(rb->hInstNew, (const WCHAR *)rb->nIDNew); }
        if (!bmp) return FALSE;
        UI("comctl32", ImageList_Replace, BOOL (WINAPI *)(HANDLE, int, HANDLE, HANDLE));
        for (int j = 0; j < t->bitmaps[(size_t)k].count; j++) ImageList_Replace_(t->il[0], first + j, bmp, nullptr);
        if (rb->hInstNew) { UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(bmp); }   /* the image list copied it */
        t->bitmaps[(size_t)k].inst = rb->hInstNew; t->bitmaps[(size_t)k].id = rb->nIDNew;
        invalidate(h);
        return TRUE;
    }
    case 0x0400 + 47: t->indent = (int)wp; layout(t); invalidate(h); return TRUE;   /* TB_SETINDENT */
    case 0x0400 + 48: { HANDLE o = t->il[0]; t->il[0] = (HANDLE)lp; SIZE s = il_size(t->il[0]); if (s.cx) { t->bmp_w = s.cx; t->bmp_h = s.cy; } refresh(t); return (LRESULT)o; }   /* TB_SETIMAGELIST */
    case 0x0400 + 49: return (LRESULT)t->il[0];   /* TB_GETIMAGELIST */
    case 0x0400 + 50: { TBADDBITMAP_ ab = { HINST_COMMCTRL_, wp }; add_bitmap(t, 0, &ab); return 0; }   /* TB_LOADIMAGES */
    case 0x0400 + 52: { HANDLE o = t->il[1]; t->il[1] = (HANDLE)lp; invalidate(h); return (LRESULT)o; }   /* TB_SETHOTIMAGELIST */
    case 0x0400 + 53: return (LRESULT)t->il[1];
    case 0x0400 + 54: { HANDLE o = t->il[2]; t->il[2] = (HANDLE)lp; invalidate(h); return (LRESULT)o; }   /* TB_SETDISABLEDIMAGELIST */
    case 0x0400 + 55: return (LRESULT)t->il[2];
    case 0x0400 + 104: { HANDLE o = t->il[3]; t->il[3] = (HANDLE)lp; invalidate(h); return (LRESULT)o; }   /* TB_SETPRESSEDIMAGELIST */
    case 0x0400 + 105: return (LRESULT)t->il[3];
    case 0x0400 + 98: return t->il[0] ? 1 : 0;   /* TB_GETIMAGELISTCOUNT */
    case 0x0400 + 56: set_long(h, -16, (LONG)lp); return 0;   /* TB_SETSTYLE */
    case 0x0400 + 57: return tb_style(t);                     /* TB_GETSTYLE */
    case 0x0400 + 58: return (LRESULT)(DWORD)UI_MAKELONG(t->btn_w, t->btn_h);   /* TB_GETBUTTONSIZE */
    case 0x0400 + 59: t->cx_min = (short)UI_LOWORD(lp); t->cx_max = (short)UI_HIWORD(lp); refresh(t); return TRUE;   /* TB_SETBUTTONWIDTH */
    case 0x0400 + 60: t->max_text_rows = (int)wp; refresh(t); return TRUE;   /* TB_SETMAXTEXTROWS */
    case 0x0400 + 61: return t->max_text_rows;                              /* TB_GETTEXTROWS */
    case 0x0400 + 63: ansi = false; return get_button_info(t, wp, (TBBUTTONINFO_ *)lp, false);   /* TB_GETBUTTONINFOW */
    case 0x0400 + 65: return get_button_info(t, wp, (TBBUTTONINFO_ *)lp, true);                  /* TB_GETBUTTONINFOA */
    case 0x0400 + 64: return set_button_info(t, wp, (const TBBUTTONINFO_ *)lp, false);          /* TB_SETBUTTONINFOW */
    case 0x0400 + 66: return set_button_info(t, wp, (const TBBUTTONINFO_ *)lp, true);           /* TB_SETBUTTONINFOA */
    case 0x0400 + 69: return lp ? hit_test(t, *(const POINT *)lp, nullptr) : NOWHERE;            /* TB_HITTEST */
    case 0x0400 + 70: { DWORD o = t->dt_flags; t->dt_flags = (t->dt_flags & ~(DWORD)wp) | ((DWORD)lp & (DWORD)wp); invalidate(h); return o; }   /* TB_SETDRAWTEXTFLAGS */
    case 0x0400 + 71: return t->hot;   /* TB_GETHOTITEM */
    case 0x0400 + 72: case 0x0400 + 94: {   /* TB_SETHOTITEM, TB_SETHOTITEM2 */
        int o = t->hot;
        if ((int)wp >= (int)t->buttons.size()) return o;   /* past the last button: nothing happens */
        if ((tb_style(t) & TBSTYLE_FLAT)) set_hot(t, (int)wp < 0 ? -1 : (int)wp, m == 0x0400 + 94 ? (DWORD)lp : 0);
        return o;
    }
    case 0x0400 + 73: { bool o = t->anchor; t->anchor = wp != 0; return o; }   /* TB_SETANCHORHIGHLIGHT */
    case 0x0400 + 74: return t->anchor;
    case 0x0400 + 78: case 0x0400 + 90: {   /* TB_MAPACCELERATORA/W */
        int id = map_accelerator(t, (WCHAR)wp);
        if (id == -1 || !lp) return FALSE;
        *(UINT *)lp = (UINT)id;
        return TRUE;
    }
    case 0x0400 + 79: if (lp) *(TBINSERTMARK_ *)lp = t->mark; return 0;   /* TB_GETINSERTMARK */
    case 0x0400 + 80: if (lp) { invalidate_button(t, t->mark.iButton); t->mark = *(const TBINSERTMARK_ *)lp; invalidate_button(t, t->mark.iButton); } return 0;   /* TB_SETINSERTMARK */
    case 0x0400 + 81: {   /* TB_INSERTMARKHITTEST */
        if (!wp || !lp) return FALSE;
        POINT p = *(const POINT *)wp;
        TBINSERTMARK_ *im = (TBINSERTMARK_ *)lp;
        for (size_t i = 0; i < t->buttons.size(); i++) {
            const RECT &r = t->buttons[i].rect;
            if (p.y < r.top || p.y >= r.bottom) continue;
            if (p.x >= r.left && p.x < r.right) {
                im->iButton = (int)i; im->dwFlags = p.x >= (r.left + r.right) / 2 ? 1 : 0;
                return TRUE;
            }
        }
        im->iButton = t->buttons.empty() ? -1 : (int)t->buttons.size() - 1; im->dwFlags = 1 | 0x80000000 /* TBIMHT_AFTER | TBIMHT_BACKGROUND */;
        return FALSE;
    }
    case 0x0400 + 82: {   /* TB_MOVEBUTTON */
        int from = (int)wp, to = (int)lp, n = (int)t->buttons.size();
        if (from < 0 || from >= n || to < 0) return FALSE;
        if (to >= n) to = n - 1;
        button b = t->buttons[(size_t)from];
        t->buttons.erase(t->buttons.begin() + from);
        t->buttons.insert(t->buttons.begin() + to, b);
        refresh(t);
        return TRUE;
    }
    case 0x0400 + 83: {   /* TB_GETMAXSIZE */
        if (!lp) return FALSE;
        SIZE *s = (SIZE *)lp;
        int w = 0, hh = 0;
        for (const button &b : t->buttons) { if (b.state & TBSTATE_HIDDEN) continue; w = std::max(w, (int)b.rect.right); hh = std::max(hh, (int)b.rect.bottom); }
        s->cx = w; s->cy = hh;
        return TRUE;
    }
    case 0x0400 + 99: {   /* TB_GETIDEALSIZE: wParam TRUE the height */
        if (!lp) return FALSE;
        SIZE *s = (SIZE *)lp;
        if (wp) s->cy = t->rows * t->btn_h; else { int w = 0; for (const button &b : t->buttons) if (!(b.state & TBSTATE_HIDDEN)) w += b.rect.right - b.rect.left; s->cx = w + t->indent; }
        return TRUE;
    }
    case 0x0400 + 84: { DWORD o = t->ex; t->ex = (DWORD)lp; refresh(t); return o; }   /* TB_SETEXTENDEDSTYLE */
    case 0x0400 + 85: return t->ex;   /* TB_GETEXTENDEDSTYLE */
    case 0x0400 + 86: return (LRESULT)(DWORD)UI_MAKELONG(t->pad.cx, t->pad.cy);   /* TB_GETPADDING */
    case 0x0400 + 87: {   /* TB_SETPADDING: the old padding */
        LRESULT o = (DWORD)UI_MAKELONG(t->pad.cx, t->pad.cy);
        t->pad.cx = UI_LOWORD(lp); t->pad.cy = UI_HIWORD(lp);
        return o;
    }
    case 0x0400 + 88: { COLORREF o = t->mark_color; t->mark_color = (COLORREF)lp; return o; }   /* TB_SETINSERTMARKCOLOR */
    case 0x0400 + 89: return t->mark_color;
    case 0x0400 + 91: ansi = false; [[fallthrough]];
    case 0x0400 + 92: {   /* TB_GETSTRINGW/A: MAKEWPARAM(buffer length, index); the length or -1 */
        if (m == 0x0400 + 92) ansi = true;
        int idx = UI_HIWORD(wp), len = UI_LOWORD(wp);
        if (idx < 0 || idx >= (int)t->strings.size()) return -1;
        if (!lp) return (LRESULT)t->strings[(size_t)idx].size();
        return text_out(t->strings[(size_t)idx], (void *)lp, len, ansi);
    }
    case 0x0400 + 96: t->list_gap = (int)wp; refresh(t); return 0;   /* TB_SETLISTGAP */
    case 0x0400 + 101: {   /* TB_GETMETRICS */
        TBMETRICS_ *mt = (TBMETRICS_ *)lp;
        if (!mt) return 0;
        if (mt->dwMask & 1) { mt->cxPad = t->pad.cx; mt->cyPad = t->pad.cy; }
        if (mt->dwMask & 2) { mt->cxBarPad = 0; mt->cyBarPad = 0; }
        if (mt->dwMask & 4) { mt->cxButtonSpacing = 0; mt->cyButtonSpacing = 0; }
        return 0;
    }
    case 0x0400 + 102: {   /* TB_SETMETRICS */
        const TBMETRICS_ *mt = (const TBMETRICS_ *)lp;
        if (mt && (mt->dwMask & 1)) { t->pad.cx = mt->cxPad; t->pad.cy = mt->cyPad; refresh(t); }
        return 0;
    }
    case 0x2005: { bool o = t->unicode; t->unicode = wp != 0; return o; }   /* TB_SETUNICODEFORMAT */
    case 0x2006: return t->unicode;
    case 0x000B: t->redraw = wp != 0; if (wp) invalidate(h); return 0;   /* WM_SETREDRAW */
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_toolbar_proc(void) { return (WNDPROC)toolbar_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_toolbar, (void *)toolbar_proc)

static WINAPI HWND tt_CreateToolbarEx(HWND parent, DWORD style, UINT id, int nbitmaps, HINSTANCE bminst, UINT_PTR bmid, const void *buttons,
                                      int nbuttons, int dx_button, int dy_button, int dx_bitmap, int dy_bitmap, UINT struct_size)
{
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    HWND h = CreateWindowExW_(0, (const WCHAR *)u"ToolbarWindow32", nullptr, style | 0x40000000 /* WS_CHILD */, 0, 0, 100, 30, parent,
                              (HMENU)(UINT_PTR)id, nullptr, nullptr);
    if (!h) return nullptr;
    send(h, 0x0400 + 30, struct_size, 0);
    if (dx_bitmap < 0) dx_bitmap = 16;
    if (dy_bitmap < 0) dy_bitmap = 16;
    if (dx_button < 0) dx_button = dx_bitmap;
    if (dy_button < 0) dy_button = dy_bitmap;
    if (dx_button < dx_bitmap) dx_button = dx_bitmap;
    if (dy_button < dy_bitmap) dy_button = dy_bitmap;
    send(h, 0x0400 + 32, 0, (LPARAM)(DWORD)UI_MAKELONG(dx_bitmap, dy_bitmap));
    send(h, 0x0400 + 31, 0, (LPARAM)(DWORD)UI_MAKELONG(dx_button, dy_button));
    if (nbitmaps > 0 || bminst == HINST_COMMCTRL_) { TBADDBITMAP_ ab = { bminst, bmid }; send(h, 0x0400 + 19, (WPARAM)nbitmaps, (LPARAM)&ab); }
    if (nbuttons > 0) send(h, 0x0400 + 68, (WPARAM)nbuttons, (LPARAM)buttons);
    return h;
}
static WINAPI HWND tt_CreateToolbar(HWND parent, DWORD style, UINT id, int nbitmaps, HINSTANCE bminst, UINT_PTR bmid, const void *buttons, int nbuttons)
{
    return tt_CreateToolbarEx(parent, style | 0x0004 /* CCS_NODIVIDER */, id, nbitmaps, bminst, bmid, buttons, nbuttons, 0, 0, 0, 0, 20 /* TBBUTTON_V1 */);
}
/* CreateMappedBitmap: a bitmap resource with colours replaced (the default map turns the classic
 * black/grey/white into the current 3D colours) */
struct COLORMAP_ { COLORREF from, to; };
static WINAPI HANDLE tt_CreateMappedBitmap(HINSTANCE inst, INT_PTR id, UINT flags, const COLORMAP_ *map, int nmaps)
{
    (void)flags;
    UI("user32", LoadImageW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *, UINT, int, int, UINT));
    HANDLE bmp = LoadImageW_(inst, (const WCHAR *)id, 0 /* IMAGE_BITMAP */, 0, 0, 0x2000 /* LR_CREATEDIBSECTION */);
    if (!bmp) {
        if (!inst && tt_get_last_error() == 1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */)
            tt_set_last_error(1812 /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
        return nullptr;
    }
    COLORMAP_ def[4] = { { 0x000000, syscolor(COLOR_BTNTEXT) }, { 0x808080, syscolor(COLOR_BTNSHADOW) }, { 0xC0C0C0, syscolor(COLOR_BTNFACE) },
                         { 0xFFFFFF, syscolor(COLOR_BTNHIGHLIGHT) } };
    if (!map) { map = def; nmaps = 4; }
    struct DIBSECTION_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } ds = {};
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
    if (GetObjectW_(bmp, sizeof ds, &ds) && ds.bits && ds.bpp == 32) {
        DWORD *px = (DWORD *)ds.bits;
        long n = (long)ds.width * (ds.height < 0 ? -ds.height : ds.height);
        for (long i = 0; i < n; i++) {
            DWORD c = px[i] & 0xFFFFFF, rgb = ((c & 0xFF) << 16) | (c & 0xFF00) | (c >> 16);   /* BGRX -> COLORREF */
            for (int k = 0; k < nmaps; k++) if (map[k].from == rgb) {
                DWORD to = map[k].to; px[i] = (px[i] & 0xFF000000) | ((to & 0xFF) << 16) | (to & 0xFF00) | ((to >> 16) & 0xFF);
                break;
            }
        }
    }
    return bmp;
}

TT_EXPORTS("comctl32", comctl32_toolbar, TT_X(CreateToolbarEx), TT_X(CreateToolbar), { "#7", (void *)tt_CreateToolbar }, TT_X(CreateMappedBitmap),
    { "#8", (void *)tt_CreateMappedBitmap })
