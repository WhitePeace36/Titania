/*
 * comctl32: the header control (SysHeader32) and the list view (SysListView32).
 *
 * Header: items (text, width, format with alignment and sort arrows, image, lParam, order), HDM_*
 * in both character sets, HDM_LAYOUT, hit-testing, painting, clicks (HDN_ITEMCLICK), divider
 * dragging (HDN_BEGINTRACK / HDN_ITEMCHANGING / HDN_ITEMCHANGED / HDN_ENDTRACK) and double clicks
 * (HDN_DIVIDERDBLCLICK).
 *
 * List view: the four views (icon, small icon, list, report with a header child), items with text
 * (or LPSTR_TEXTCALLBACK), image (or I_IMAGECALLBACK), lParam, state, indent and subitems; columns;
 * owner-data (virtual) lists; sorting (LVS_SORT*, LVM_SORTITEMS, LVM_SORTITEMSEX); single and
 * multiple selection, focus and selection mark with LVN_ITEMCHANGING / LVN_ITEMCHANGED; check boxes
 * (LVS_EX_CHECKBOXES, state image 1/2); find, hit-test and item/subitem rectangles; scrolling with
 * the window's scroll bars; keyboard (arrows, Home/End, Page Up/Down, Space, Ctrl+A, type-ahead)
 * and mouse (click, Ctrl/Shift clicks, double click, right click, drag start); notifications to the
 * parent in its character set (WM_NOTIFYFORMAT): LVN_*, NM_CLICK / NM_DBLCLK / NM_RCLICK /
 * NM_RETURN / NM_SETFOCUS / NM_KILLFOCUS and NM_CUSTOMDRAW (item and subitem stages, colors).
 * Painting: images through the image lists, text with ellipses, selection, focus rectangle, grid
 * lines, check boxes.
 * Groups (LVM_*GROUP*, LVIF_GROUPID): group view in the report and icon views (not list view, like
 * Windows) lays each shown group out as a header band over its items; collapsed, hidden and empty
 * groups and ungrouped items take no room; a click on a collapsible header opens or closes it.
 */
#include "ui.h"
#include "nls.h"
#include "controls_ref.h"
#include "merge_sort.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sent_text.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

using namespace tt_ui;

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

namespace {

std::u16string lv_text_in(const void *p, bool ansi)
{
    if (!p || p == LPSTR_TEXTCALLBACK_) return u"";
    size_t n = 0;
    if (!ansi) {
        if (!tt_safe_cwcsnlen((const WCHAR *)p, SIZE_MAX / sizeof(WCHAR), &n)) return u"";
        std::u16string out;
        size_t bytes = 0;
        if (n && (!tt::checked_mul(n, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(out, n) || !tt_peek_copy(&out[0], p, bytes)))
            return u"";
        return out;
    }
    if (!tt_safe_cstrnlen((const char *)p, SIZE_MAX, &n)) return u"";
    std::string a;
    if (n && (!tt::try_str_reset_resize(a, n) || !tt_peek_copy(&a[0], p, n))) return u"";
    std::u16string out;
    if (!a.empty() && !tt_acp_to_u16(a, out)) return u"";
    return out;
}
int lv_text_out(const std::u16string &s, void *buf, int n, bool ansi)
{
    if (!buf || n <= 0) return 0;
    if (!ansi) {
        int k = (int)s.size() < n - 1 ? (int)s.size() : n - 1;
        if (!tt_mem_writable(buf, (size_t)(k + 1) * sizeof(WCHAR))) return 0;
        if (k) memcpy(buf, s.data(), (size_t)k * sizeof(WCHAR));
        ((WCHAR *)buf)[k] = 0;
        return k;
    }
    tt::A8 u((const WCHAR *)s.c_str());
    const char *cs = u.c_str();
    if (!cs) { if (tt_mem_writable(buf, 1)) *(char *)buf = 0; return 0; }
    int len = (int)strlen(cs), k = len < n - 1 ? len : n - 1;
    if (!tt_mem_writable(buf, (size_t)(k + 1))) return 0;
    if (k) memcpy(buf, cs, (size_t)k);
    ((char *)buf)[k] = 0;
    return k;
}

/* ================================================================== header */

struct HDITEMW_ { UINT mask; int cxy; void *pszText; HANDLE hbm; int cchTextMax, fmt; LPARAM lParam; int iImage, iOrder; UINT type; void *pvFilter; UINT state; };
struct NMHEADER_ { NMHDR_ hdr; int iItem, iButton; HDITEMW_ *pitem; };
struct HDLAYOUT_ { RECT *prc; struct { HWND hwnd, after; int x, y, cx, cy; UINT flags; } *pwpos; };
struct HDHITTESTINFO_ { POINT pt; UINT flags; int iItem; };
enum { HDI_WIDTH = 1, HDI_TEXT = 2, HDI_FORMAT = 4, HDI_LPARAM = 8, HDI_BITMAP = 0x10, HDI_IMAGE = 0x20, HDI_ORDER = 0x80 };
size_t hd_item_bytes(UINT mask, bool is_insert)
{
    size_t need = is_insert ? (offsetof(HDITEMW_, lParam) + sizeof(LPARAM)) : sizeof(UINT);
    if (mask & HDI_WIDTH) need = std::max(need, offsetof(HDITEMW_, cxy) + sizeof(int));
    if (mask & HDI_TEXT) need = std::max(need, offsetof(HDITEMW_, cchTextMax) + sizeof(int));
    if (mask & HDI_BITMAP) need = std::max(need, offsetof(HDITEMW_, hbm) + sizeof(HANDLE));
    if (mask & HDI_FORMAT) need = std::max(need, offsetof(HDITEMW_, fmt) + sizeof(int));
    if (mask & HDI_LPARAM) need = std::max(need, offsetof(HDITEMW_, lParam) + sizeof(LPARAM));
    if (mask & HDI_IMAGE) need = std::max(need, offsetof(HDITEMW_, iImage) + sizeof(int));
    if (mask & HDI_ORDER) need = std::max(need, offsetof(HDITEMW_, iOrder) + sizeof(int));
    return need;
}
bool hd_read_item(const HDITEMW_ *it, HDITEMW_ *out, bool is_insert)
{
    UINT mask = 0;
    if (!it || !tt_peek_u32(&it->mask, &mask)) return false;
    size_t need = hd_item_bytes(mask, is_insert);
    *out = {};
    if (!tt_mem_readable(it, need) || !tt_peek_copy(out, it, need)) return false;
    out->mask = mask;
    return true;
}
enum { HDF_RIGHT = 1, HDF_CENTER = 2, HDF_SORTDOWN = 0x200, HDF_SORTUP = 0x400, HDF_IMAGE = 0x800, HDF_BITMAP = 0x2000, HDF_STRING = 0x4000 };
enum { HHT_NOWHERE = 1, HHT_ONHEADER = 2, HHT_ONDIVIDER = 4, HHT_ONDIVOPEN = 8, HHT_ABOVE = 0x100, HHT_BELOW = 0x200, HHT_TORIGHT = 0x400, HHT_TOLEFT = 0x800 };

struct hd_item { std::u16string text; HANDLE hbm = nullptr; int cxy = 0, fmt = 0, image = -1, order = 0; LPARAM lparam = 0; bool cb = false; };
struct header : tt::ctl_base {
    HWND hwnd;
    std::vector<hd_item> items;
    std::vector<int> order;   /* display position -> index */
    HANDLE font = nullptr, il = nullptr;
    bool unicode_notify = true;
    int pressed = -1, track = -1, track_start_x = 0, track_start_w = 0, hot_div = -1, filter_timeout = 1000;
};
int hd_height(header *d)
{
    if (!d->font) {
        UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int));
        return font_height(d->hwnd, GetStockObject_(13 /* SYSTEM_FONT */)) + 4;
    }
    return font_height(d->hwnd, d->font) + 6;
}
/* the item rectangles in display order */
RECT hd_rect(header *d, int index)
{
    RECT c; client_rect(d->hwnd, &c);
    int x = 0;
    for (int pos = 0; pos < (int)d->order.size(); pos++) {
        int i = d->order[pos];
        if (i == index) return { x, 0, x + d->items[i].cxy, c.bottom };
        x += d->items[i].cxy;
    }
    return {};
}
LRESULT hd_notify(header *d, UINT code_w, int item, int button, HDITEMW_ *it)
{
    UINT code = d->unicode_notify ? code_w : code_w + 20;   /* HDN_*A = HDN_*W + 20 */
    struct NmHdrItem { NMHEADER_ nm; HDITEMW_ item; };
    tt::GuestScratch<NmHdrItem> gs;
    if (!gs) return 0;
    tt::UnwindUndo gs_u(gs.heap ? (void *)gs.get() : nullptr, tt_heap_free);
    gs->nm.iItem = item; gs->nm.iButton = button;
    if (it) { gs->item = *it; gs->nm.pitem = &gs->item; }
    LRESULT r = notify(d->hwnd, &gs->nm, code);
    if (it) *it = gs->item;
    return r;
}
bool hd_fill(header *d, int i, HDITEMW_ *it, bool ansi)
{
    UINT mask = 0;
    if (!it || !tt_peek_u32(&it->mask, &mask)) return false;
    if (mask & ~0x3FFu) mask &= 0x1Fu;   /* Win11: unknown mask bits restrict to comctl32 4.0 fields (header.c:769) */
    size_t need = hd_item_bytes(mask, false);
    if (!tt_mem_writable(it, need)) return false;
    const hd_item &x = d->items[i];
    if (mask & HDI_WIDTH) it->cxy = x.cxy;
    if (mask & HDI_FORMAT) it->fmt = x.fmt;
    if (mask & HDI_LPARAM) it->lParam = x.lparam;
    if (mask & HDI_BITMAP) it->hbm = x.hbm;
    if (mask & HDI_IMAGE) it->iImage = x.image;
    if (mask & HDI_ORDER) it->iOrder = x.order;
    if (mask & HDI_TEXT) { if (x.cb) it->pszText = LPSTR_TEXTCALLBACK_; else lv_text_out(x.text, it->pszText, it->cchTextMax, ansi); }
    return true;
}
void hd_apply(header *d, hd_item &x, const HDITEMW_ *it, bool ansi, bool is_insert = false)
{
    if (is_insert || (it->mask & HDI_WIDTH)) x.cxy = it->cxy < 0 ? 0 : it->cxy;
    if (is_insert || (it->mask & HDI_FORMAT)) x.fmt = it->fmt;
    if (is_insert || (it->mask & HDI_LPARAM)) x.lparam = it->lParam;
    if (it->mask & HDI_BITMAP) x.hbm = it->hbm;
    if (it->mask & HDI_IMAGE) x.image = it->iImage;
    if (it->mask & HDI_TEXT) { x.cb = it->pszText == LPSTR_TEXTCALLBACK_; x.text = lv_text_in(it->pszText, ansi); }
    if (is_insert) {
        if ((it->mask & HDI_TEXT) && it->pszText) x.fmt |= HDF_STRING; else x.fmt &= ~HDF_STRING;
        if ((it->mask & HDI_BITMAP) && it->hbm) x.fmt |= HDF_BITMAP; else x.fmt &= ~HDF_BITMAP;
        if (it->mask & HDI_IMAGE) x.fmt |= HDF_IMAGE;
    } else {
        if (it->mask & HDI_TEXT) { if (it->pszText) x.fmt |= HDF_STRING; else x.fmt &= ~HDF_STRING; }
        if (it->mask & HDI_BITMAP) { if (it->hbm) x.fmt |= HDF_BITMAP; else x.fmt &= ~HDF_BITMAP; }
        if (it->mask & HDI_IMAGE) x.fmt |= HDF_IMAGE;
    }
    (void)d;
}
void hd_winevent(HWND h, DWORD ev, int child)
{
    UI("user32", NotifyWinEvent, void (WINAPI *)(DWORD, HWND, LONG, LONG));
    if (NotifyWinEvent_) NotifyWinEvent_(ev, h, -4 /* OBJID_CLIENT */, child);
}
void hd_renumber(header *d) { for (int pos = 0; pos < (int)d->order.size(); pos++) d->items[d->order[pos]].order = pos; }
int hd_insert(header *d, int at, const HDITEMW_ *it, bool ansi)
{
    HDITEMW_ snap{};
    if (!hd_read_item(it, &snap, true) || !snap.mask) return -1;
    if (at < 0) return -1;
    if (at > (int)d->items.size()) at = (int)d->items.size();
    hd_item x; hd_apply(d, x, &snap, ansi, true);
    d->items.insert(d->items.begin() + at, x);
    for (int &o : d->order) if (o >= at) o++;
    int pos = (snap.mask & HDI_ORDER) && snap.iOrder >= 0 && snap.iOrder <= (int)d->order.size() ? snap.iOrder : at;
    if (pos > (int)d->order.size()) pos = (int)d->order.size();
    d->order.insert(d->order.begin() + pos, at);
    hd_renumber(d);
    hd_winevent(d->hwnd, 0x8000 /* EVENT_OBJECT_CREATE */, at + 1);
    invalidate(d->hwnd);
    return at;
}
struct HD_CUSTOMDRAW_ { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
void hd_paint(header *d, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(d->hwnd, &c);
    HD_CUSTOMDRAW_ nm = {};
    nm.dwDrawStage = 1 /* CDDS_PREPAINT */; nm.hdc = dc; nm.rc = c;
    LRESULT cdrf = notify(d->hwnd, &nm, (UINT)-12 /* NM_CUSTOMDRAW */);
    if (d->dead) return;
    if (!(cdrf & 0x4 /* CDRF_SKIPDEFAULT */)) g.fill(c, sysbrush(COLOR_BTNFACE));
    HANDLE of = g.select(d->font ? d->font : default_font());
    int om = g.mode(1);
    g.fg(syscolor(COLOR_BTNTEXT));
    bool buttons = style_of(d->hwnd) & 0x2 /* HDS_BUTTONS */;
    for (int pos = 0; pos < (int)d->order.size(); pos++) {
        int i = d->order[pos];
        if (i < 0 || i >= (int)d->items.size()) continue;
        RECT r = hd_rect(d, i);
        if (rect_empty(r)) continue;
        if (d->items[i].fmt & 0x8000 /* HDF_OWNERDRAW */) {
            if (!(cdrf & 0x4 /* CDRF_SKIPDEFAULT */)) {
                UI("user32", GetDlgCtrlID, int (WINAPI *)(HWND));
                struct { UINT CtlType, CtlID, itemID, itemAction, itemState; HWND hwndItem; HDC hDC; RECT rcItem; ULONG_PTR itemData; } dis = {};
                dis.CtlType = 100 /* ODT_HEADER */; dis.CtlID = GetDlgCtrlID_ ? (UINT)GetDlgCtrlID_(d->hwnd) : 0u; dis.itemID = (UINT)i;
                dis.itemAction = 1 /* ODA_DRAWENTIRE */; dis.hwndItem = d->hwnd; dis.hDC = dc; dis.rcItem = r; dis.itemData = (ULONG_PTR)d->items[i].lparam;
                send_struct(notify_target(d->hwnd), 0x002B /* WM_DRAWITEM */, dis.CtlID, &dis);
                if (d->dead) { g.mode(om); g.select(of); return; }
            }
            continue;
        }
        LRESULT icdrf = 0;
        LPARAM item_lp = d->items[i].lparam;
        if (cdrf & 0x20 /* CDRF_NOTIFYITEMDRAW */) {
            HD_CUSTOMDRAW_ inm = {};
            inm.dwDrawStage = 0x10001 /* CDDS_ITEMPREPAINT */; inm.hdc = dc; inm.rc = r;
            inm.dwItemSpec = (DWORD_PTR)i; inm.uItemState = (buttons && d->pressed == i) ? 1u /* CDIS_SELECTED */ : 0u;
            inm.lItemlParam = item_lp;
            icdrf = notify(d->hwnd, &inm, (UINT)-12 /* NM_CUSTOMDRAW */);
            if (d->dead) { g.mode(om); g.select(of); return; }
        }
        if (i < 0 || i >= (int)d->items.size()) continue;
        if (!(cdrf & 0x4 /* CDRF_SKIPDEFAULT */) && !(icdrf & 0x4 /* CDRF_SKIPDEFAULT */)) {
            const hd_item &x = d->items[i];
            g.edge(r, (buttons && d->pressed == i) ? 0xA /* EDGE_SUNKEN */ : 0x5 /* EDGE_RAISED */, 0xF | 0x800 /* BF_RECT | BF_MIDDLE */);
            RECT t = { r.left + 6, r.top, r.right - 6, r.bottom };
            if (x.image >= 0 && (x.fmt & HDF_IMAGE) && d->il) { SIZE s = il_size(d->il); il_draw(d->il, x.image, dc, t.left, (r.top + r.bottom - s.cy) / 2, 0); t.left += s.cx + 4; }
            if (x.fmt & (HDF_SORTUP | HDF_SORTDOWN)) {   /* a sort arrow at the right */
                int cx = t.right - 5, cy = (r.top + r.bottom) / 2;
                for (int k = 0; k < 4; k++) {
                    int y = (x.fmt & HDF_SORTUP) ? cy - 2 + k : cy + 1 - k;
                    g.line(cx - k, y, cx + k + 1, y + 1, syscolor(COLOR_BTNSHADOW));
                }
                t.right -= 14;
            }
            UINT al = (x.fmt & 3) == HDF_RIGHT ? 0x2 : (x.fmt & 3) == HDF_CENTER ? 0x1 : 0;
            g.text(x.text, t, al | 0x4 | 0x20 | 0x8000 /* DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS */);
        }
        if (icdrf & 0x10 /* CDRF_NOTIFYPOSTPAINT */) {
            HD_CUSTOMDRAW_ pnm = {};
            pnm.dwDrawStage = 0x10002 /* CDDS_ITEMPOSTPAINT */; pnm.hdc = dc; pnm.rc = r;
            pnm.dwItemSpec = (DWORD_PTR)i;
            pnm.lItemlParam = (i >= 0 && i < (int)d->items.size()) ? d->items[i].lparam : item_lp;
            notify(d->hwnd, &pnm, (UINT)-12 /* NM_CUSTOMDRAW */);
            if (d->dead) { g.mode(om); g.select(of); return; }
        }
    }
    if (cdrf & 0x10 /* CDRF_NOTIFYPOSTPAINT */) {
        HD_CUSTOMDRAW_ pnm = {};
        pnm.dwDrawStage = 2 /* CDDS_POSTPAINT */; pnm.hdc = dc; pnm.rc = c;
        notify(d->hwnd, &pnm, (UINT)-12 /* NM_CUSTOMDRAW */);
    }
    g.mode(om); g.select(of);
}
int hd_hittest(header *d, POINT pt, UINT *flags)
{
    RECT c; client_rect(d->hwnd, &c);
    *flags = 0;
    if (pt.y < c.top) *flags |= HHT_ABOVE;
    if (pt.y >= c.bottom) *flags |= HHT_BELOW;
    if (pt.x < c.left) *flags |= HHT_TOLEFT;
    if (*flags) return -1;
    for (int pos = 0; pos < (int)d->order.size(); pos++) {
        int i = d->order[pos];
        RECT r = hd_rect(d, i);
        if (pt.x >= r.right - 4 && pt.x < r.right + 4) { *flags = HHT_ONDIVIDER; return i; }   /* the divider at its right edge */
        if (pt.x >= r.left && pt.x < r.right) { *flags = HHT_ONHEADER; return i; }
    }
    *flags = pt.x >= c.right ? HHT_TORIGHT : HHT_NOWHERE;
    return -1;
}
LRESULT WINAPI header_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<header> dr = tt::ctl_pin<header>(h);
    header *d = dr.get();
    if (!d && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        d = tt::ctl_attach<header>(h);
        if (!d) return FALSE;
        dr = tt::CtlRef<header>(d);
        d->hwnd = h;
        return TRUE;
    }
    case 0x0001: d->unicode_notify = parent_unicode(h); return 0;   /* WM_CREATE */
    case 0x0082: tt::ctl_detach<header>(h); return defproc(h, m, wp, lp);
    case 0x000F: { painter p(h); if (p.dc) hd_paint(d, p.dc); return 0; }
    case 0x0014: return 1;
    case 0x0030: d->font = (HANDLE)wp; if (lp) invalidate(h); return 0;   /* WM_SETFONT */
    case 0x0031: return (LRESULT)d->font;
    case 0x007D: /* WM_STYLECHANGED */
    case 0x031A: /* WM_THEMECHANGED */
        invalidate(h);
        return 0;
    case 0x003D: /* WM_GETOBJECT */
        if ((DWORD)lp == 0xFFFFFFF4u /* OBJID_QUERYCLASSNAMEIDX */) return comctl_v6_active() ? 0 : 0x10011;
        return defproc(h, m, wp, lp);
    case 0x1200: return (LRESULT)d->items.size();                       /* HDM_GETITEMCOUNT */
    case 0x1201: case 0x120A:
        if (lp && tt_mem_readable((const void *)lp, sizeof(UINT)) && ((const HDITEMW_ *)lp)->mask && (int)wp < 0) {
            /* Windows 11 26100 comctl32!Header_OnInsertItem dereferences DSA_GetItemPtr(hdsa, i-1) == NULL on i < 0. */
            dr = tt::CtlRef<header>();
            ULONG_PTR info[2] = { 0, 0 };
            tt_RaiseException(0xC0000005u, 0, 2, info);
            return -1;
        }
        return hd_insert(d, (int)wp, (const HDITEMW_ *)lp, m == 0x1201);   /* HDM_INSERTITEMA/W */
    case 0x1202: {                                                       /* HDM_DELETEITEM */
        int i = (int)wp;
        if (i < 0 || i >= (int)d->items.size()) return FALSE;
        d->items.erase(d->items.begin() + i);
        d->order.erase(std::find(d->order.begin(), d->order.end(), i));
        for (int &o : d->order) if (o > i) o--;
        hd_renumber(d);
        hd_winevent(h, 0x8001 /* EVENT_OBJECT_DESTROY */, i + 1);
        invalidate(h);
        return TRUE;
    }
    case 0x1203: case 0x120B: {                                          /* HDM_GETITEMA/W */
        int i = (int)wp;
        if (!lp || i < 0 || i >= (int)d->items.size()) return FALSE;
        return hd_fill(d, i, (HDITEMW_ *)lp, m == 0x1203) ? TRUE : FALSE;
    }
    case 0x1204: case 0x120C: {                                          /* HDM_SETITEMA/W */
        int i = (int)wp;
        HDITEMW_ snap{};
        if (i < 0 || i >= (int)d->items.size() || !hd_read_item((const HDITEMW_ *)lp, &snap, false)) return FALSE;
        bool in_ansi = (m == 0x1204);
        HDITEMW_ copy = snap;
        void *conv_buf = nullptr;
        if ((copy.mask & HDI_TEXT) && copy.pszText && copy.pszText != LPSTR_TEXTCALLBACK_ && (in_ansi == d->unicode_notify)) {
            if (d->unicode_notify) {
                std::u16string wconv = lv_text_in(copy.pszText, true);
                size_t bytes = 0;
                if (!tt::checked_mul(wconv.size() + 1u, sizeof(WCHAR), &bytes)) return FALSE;
                conv_buf = tt_heap_alloc(bytes, false);
                if (!conv_buf) return FALSE;
                memcpy(conv_buf, wconv.c_str(), bytes);
                copy.pszText = conv_buf;
            } else {
                std::u16string tmp = lv_text_in(copy.pszText, false);
                size_t bytes = tmp.size() * 3u + 2u;
                conv_buf = tt_heap_alloc(bytes, true);
                if (!conv_buf) return FALSE;
                lv_text_out(tmp, conv_buf, (int)bytes, true);
                copy.pszText = conv_buf;
            }
        }
        tt::UnwindUndo conv_u(conv_buf, tt_heap_free);
        if (hd_notify(d, (UINT)-320 /* HDN_ITEMCHANGINGW */, i, 0, &copy) || d->dead || i >= (int)d->items.size()) {
            conv_u.end();
            if (conv_buf) tt_heap_free(conv_buf);
            return FALSE;
        }
        hd_apply(d, d->items[i], &snap, in_ansi);
        if ((snap.mask & HDI_ORDER) && snap.iOrder >= 0 && snap.iOrder < (int)d->order.size()) {
            d->order.erase(std::find(d->order.begin(), d->order.end(), i));
            d->order.insert(d->order.begin() + snap.iOrder, i);
            hd_renumber(d);
        }
        hd_notify(d, (UINT)-321 /* HDN_ITEMCHANGEDW */, i, 0, &copy);
        conv_u.end();
        if (conv_buf) tt_heap_free(conv_buf);
        if (!d->dead) invalidate(h);
        return TRUE;
    }
    case 0x1205: {                                                       /* HDM_LAYOUT */
        HDLAYOUT_ snap{};
        if (!lp || !tt_mem_readable((const void *)lp, sizeof snap) || !tt_peek_copy(&snap, (const void *)lp, sizeof snap) ||
            !snap.prc || !snap.pwpos ||
            !tt_mem_writable(snap.prc, sizeof(*snap.prc)) || !tt_mem_writable(snap.pwpos, sizeof(*snap.pwpos)))
            return FALSE;
        RECT rc{};
        if (!tt_peek_copy(&rc, snap.prc, sizeof rc)) return FALSE;
        int hh = (style_of(h) & 0x8 /* HDS_HIDDEN */) ? 0 : hd_height(d);
        snap.pwpos->after = nullptr;
        snap.pwpos->x = rc.left; snap.pwpos->y = rc.top;
        snap.pwpos->cx = rc.right - rc.left; snap.pwpos->cy = hh;
        snap.pwpos->flags = 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */;
        snap.prc->top = rc.top + hh;
        return TRUE;
    }
    case 0x1206: {                                                       /* HDM_HITTEST */
        HDHITTESTINFO_ *hi = (HDHITTESTINFO_ *)lp;
        if (!hi || !tt_mem_writable(hi, sizeof *hi)) return -1;
        hi->iItem = hd_hittest(d, hi->pt, &hi->flags);
        return hi->iItem;
    }
    case 0x1207: {                                                       /* HDM_GETITEMRECT */
        int i = (int)wp;
        if (!lp || !tt_mem_writable((void *)lp, sizeof(RECT)) || i < 0 || i >= (int)d->items.size()) return FALSE;
        *(RECT *)lp = hd_rect(d, i);
        return TRUE;
    }
    case 0x1208: { HANDLE o = d->il; d->il = (HANDLE)lp; invalidate(h); return (LRESULT)o; }   /* HDM_SETIMAGELIST */
    case 0x1209: return (LRESULT)d->il;                                                       /* HDM_GETIMAGELIST */
    case 0x120F: return (int)wp >= 0 && (int)wp < (int)d->order.size() ? d->order[(size_t)(int)wp] : (LRESULT)wp;   /* HDM_ORDERTOINDEX */
    case 0x1210: {                                                       /* HDM_CREATEDRAGIMAGE */
        int i = (int)wp;
        if (i < 0 || i >= (int)d->items.size()) return 0;
        RECT r = hd_rect(d, i);
        int w = std::max(1, (int)(r.right - r.left)), hh = std::max(1, (int)(r.bottom - r.top));
        UI("comctl32", ImageList_Create, void *(WINAPI *)(int, int, UINT, int, int));
        UI("comctl32", ImageList_SetImageCount, BOOL (WINAPI *)(void *, UINT));
        void *iml = ImageList_Create_ ? ImageList_Create_(w, hh, 0x21 /* ILC_COLOR32 | ILC_MASK */, 1, 1) : nullptr;
        if (iml && ImageList_SetImageCount_) ImageList_SetImageCount_(iml, 1);
        return (LRESULT)iml;
    }
    case 0x1211: {                                                       /* HDM_GETORDERARRAY */
        int n = (int)d->order.size();
        if (!lp || (size_t)wp != d->order.size()) return FALSE;
        if (n > 0 && !tt_mem_writable((void *)lp, (size_t)n * sizeof(int))) return FALSE;
        for (int k = 0; k < n; k++) ((int *)lp)[k] = d->order[(size_t)k];
        return TRUE;
    }
    case 0x1212: {                                                       /* HDM_SETORDERARRAY */
        if (!lp || (size_t)wp != d->order.size()) return FALSE;
        const int *arr = (const int *)lp;
        int n = (int)d->order.size();
        if (n > 0) {
            size_t bytes = 0;
            std::vector<int> snap;
            if (!tt::checked_mul((size_t)n, sizeof(int), &bytes) || !tt::try_vec_grow(snap, (size_t)n))
                return FALSE;
            snap.resize((size_t)n);
            if (!tt_peek_copy(snap.data(), arr, bytes))
                return FALSE;
            std::vector<uint8_t> seen;
            bool perm = tt::try_vec_grow(seen, (size_t)n);
            if (perm) {
                seen.assign((size_t)n, 0);
                for (int k = 0; k < n; k++) {
                    int val = snap[(size_t)k];
                    if (val < 0 || val >= n || seen[(size_t)val]) { perm = false; break; }
                    seen[(size_t)val] = 1;
                }
            }
            if (perm) {
                d->order.swap(snap);
            } else {
                for (int k = 0; k < n; k++) {
                    int val = snap[(size_t)k];
                    if (val >= 0 && val < n) {
                        auto it_pos = std::find(d->order.begin(), d->order.end(), val);
                        if (it_pos != d->order.end()) {
                            d->order.erase(it_pos);
                            d->order.insert(d->order.begin() + k, val);
                        }
                    }
                }
            }
        }
        hd_renumber(d);
        hd_winevent(h, 0x8004 /* EVENT_OBJECT_REORDER */, 0);
        invalidate(h);
        return TRUE;
    }
    case 0x1213: {                                                       /* HDM_SETHOTDIVIDER */
        if (wp) {
            int x = (short)UI_LOWORD(lp), div = 0, acc = 0;
            for (int pos = 0; pos < (int)d->order.size(); pos++) {
                int w = d->items[(size_t)d->order[(size_t)pos]].cxy;
                if (x >= acc + w / 2) div = pos + 1;
                acc += w;
            }
            d->hot_div = div;
            return div;
        }
        d->hot_div = (int)lp;
        return (LRESULT)d->hot_div;
    }
    case 0x1216: {                                                       /* HDM_SETFILTERCHANGETIMEOUT */
        int old = d->filter_timeout;
        if (lp) d->filter_timeout = (int)lp;
        return old;
    }
    case 0x2005: { bool o = d->unicode_notify; d->unicode_notify = wp != 0; return o; }   /* CCM_SETUNICODEFORMAT */
    case 0x2006: return d->unicode_notify;                                                 /* CCM_GETUNICODEFORMAT */
    case 0x0055:                                                                           /* WM_NOTIFYFORMAT */
        if (lp == 4 /* NF_REQUERY */) d->unicode_notify = parent_unicode(h);
        return d->unicode_notify ? 2 : 1;
    case 0x0201: {   /* WM_LBUTTONDOWN */
        UINT f; POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hd_hittest(d, pt, &f);
        if (i < 0) return 0;
        if (f == HHT_ONDIVIDER) {
            HDITEMW_ it = {}; it.mask = HDI_WIDTH; it.cxy = d->items[i].cxy;
            if (hd_notify(d, (UINT)-326 /* HDN_BEGINTRACKW */, i, 0, &it)) return 0;
            if (d->dead || i >= (int)d->items.size()) return 0;
            d->track = i; d->track_start_x = pt.x; d->track_start_w = d->items[i].cxy;
        } else if (style_of(h) & 0x2 /* HDS_BUTTONS */) { d->pressed = i; invalidate(h); }
        set_capture(h);
        return 0;
    }
    case 0x0200:   /* WM_MOUSEMOVE */
        if (d->track >= 0) {
            int nw = d->track_start_w + ((short)UI_LOWORD(lp) - d->track_start_x);
            if (nw < 0) nw = 0;
            HDITEMW_ it = {}; it.mask = HDI_WIDTH; it.cxy = nw;
            if (!hd_notify(d, (UINT)-320 /* HDN_ITEMCHANGINGW */, d->track, 0, &it)) {
                if (d->dead || d->track < 0 || d->track >= (int)d->items.size()) return 0;
                d->items[d->track].cxy = nw;
                hd_notify(d, (UINT)-321 /* HDN_ITEMCHANGEDW */, d->track, 0, &it);
                if (!d->dead) invalidate(h);
            }
        }
        return 0;
    case 0x0202: {   /* WM_LBUTTONUP */
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        if (d->track >= 0 && d->track < (int)d->items.size()) {
            HDITEMW_ it = {}; it.mask = HDI_WIDTH; it.cxy = d->items[d->track].cxy;
            int t = d->track; d->track = -1;
            hd_notify(d, (UINT)-327 /* HDN_ENDTRACKW */, t, 0, &it);
        } else if (d->pressed >= 0) {
            int p = d->pressed; d->pressed = -1; invalidate(h);
            UINT f; if (hd_hittest(d, pt, &f) == p && f == HHT_ONHEADER) hd_notify(d, (UINT)-322 /* HDN_ITEMCLICKW */, p, 0, nullptr);
        }
        if (!d->dead && get_capture() == h) release_capture();
        return 0;
    }
    case 0x0203: {   /* WM_LBUTTONDBLCLK */
        UINT f; POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int i = hd_hittest(d, pt, &f);
        if (i >= 0 && f == HHT_ONDIVIDER) hd_notify(d, (UINT)-325 /* HDN_DIVIDERDBLCLICKW */, i, 0, nullptr);
        else if (i >= 0) header_proc(h, 0x0201, wp, lp);
        return 0;
    }
    }
    return defproc(h, m, wp, lp);
}

/* ================================================================== list view */

struct LVITEMW_ {
    UINT mask; int iItem, iSubItem; UINT state, stateMask; void *pszText; int cchTextMax, iImage; LPARAM lParam; int iIndent;
    int iGroupId; UINT cColumns; UINT *puColumns; int *piColFmt; int iGroup;
};
static_assert(sizeof(LVITEMW_) == (sizeof(void *) == 8 ? 88 : 60), "LVITEMW layout");
static LVITEMW_ copy_base_lvitem(const LVITEMW_ *li)
{
    LVITEMW_ r = {};
    r.mask = li->mask; r.iItem = li->iItem; r.iSubItem = li->iSubItem; r.state = li->state; r.stateMask = li->stateMask;
    r.pszText = li->pszText; r.cchTextMax = li->cchTextMax; r.iImage = li->iImage; r.lParam = li->lParam; r.iIndent = li->iIndent;
    return r;
}
struct LVCOLUMNW_ { UINT mask; int fmt, cx; void *pszText; int cchTextMax, iSubItem, iImage, iOrder, cxMin, cxDefault, cxIdeal; };
static_assert(sizeof(LVCOLUMNW_) == (TT_64 ? 56 : 44) && offsetof(LVCOLUMNW_, cxMin) == (TT_64 ? 40 : 32) &&
              offsetof(LVCOLUMNW_, cxDefault) == (TT_64 ? 44 : 36) && offsetof(LVCOLUMNW_, cxIdeal) == (TT_64 ? 48 : 40), "LVCOLUMN layout");
struct LVFINDINFOW_ { UINT flags; const void *psz; LPARAM lParam; POINT pt; UINT vkDirection; };
struct LVHITTESTINFO_ { POINT pt; UINT flags; int iItem, iSubItem; };
struct NMLISTVIEW_ { NMHDR_ hdr; int iItem, iSubItem; UINT uNewState, uOldState, uChanged; POINT ptAction; LPARAM lParam; };
struct NMITEMACTIVATE_ { NMHDR_ hdr; int iItem, iSubItem; UINT uNewState, uOldState, uChanged; POINT ptAction; LPARAM lParam; UINT uKeyFlags; };
struct NMLVDISPINFOW_ { NMHDR_ hdr; LVITEMW_ item; };
struct NMLVFINDITEMW_ { NMHDR_ hdr; int iStart; LVFINDINFOW_ lvfi; };
struct NMLVSCROLL_ { NMHDR_ hdr; int dx, dy; };
#pragma pack(push, 1)
struct NMLVKEYDOWN_ { NMHDR_ hdr; WORD wVKey; UINT flags; };
#pragma pack(pop)
struct NMCUSTOMDRAW_ { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
struct NMLVCUSTOMDRAW_ { NMCUSTOMDRAW_ nmcd; COLORREF clrText, clrTextBk; int iSubItem; DWORD dwItemType; COLORREF clrFace; int iIconEffect, iIconPhase, iPartId, iStateId; RECT rcText; UINT uAlign; };

enum { LVIF_TEXT = 1, LVIF_IMAGE = 2, LVIF_PARAM = 4, LVIF_STATE = 8, LVIF_INDENT = 0x10, LVIF_NORECOMPUTE = 0x800, LVIF_DI_SETITEM = 0x1000 };
enum { LVIS_FOCUSED = 1, LVIS_SELECTED = 2, LVIS_CUT = 4, LVIS_DROPHILITED = 8, LVIS_OVERLAYMASK = 0xF00, LVIS_STATEIMAGEMASK = 0xF000 };
enum { LVS_TYPEMASK = 3, LVS_SINGLESEL = 4, LVS_SHOWSELALWAYS = 8, LVS_SORTASCENDING = 0x10, LVS_SORTDESCENDING = 0x20, LVS_OWNERDATA = 0x1000,
       LVS_NOSCROLL = 0x2000, LVS_NOCOLUMNHEADER = 0x4000, LVS_NOSORTHEADER = 0x8000, LVS_EDITLABELS = 0x200 };
enum { LV_ICON = 0, LV_REPORT = 1, LV_SMALLICON = 2, LV_LIST = 3 };
enum { LVS_EX_GRIDLINES = 1, LVS_EX_SUBITEMIMAGES = 2, LVS_EX_CHECKBOXES = 4, LVS_EX_HEADERDRAGDROP = 0x10, LVS_EX_FULLROWSELECT = 0x20 };
enum { LVCF_FMT = 1, LVCF_WIDTH = 2, LVCF_TEXT = 4, LVCF_SUBITEM = 8, LVCF_IMAGE = 0x10, LVCF_ORDER = 0x20,
       LVCF_MINWIDTH = 0x40, LVCF_DEFAULTWIDTH = 0x80, LVCF_IDEALWIDTH = 0x100 };
enum { LVHT_NOWHERE = 1, LVHT_ONITEMICON = 2, LVHT_ONITEMLABEL = 4, LVHT_ONITEMSTATEICON = 8, LVHT_ABOVE = 8, LVHT_BELOW = 0x10, LVHT_TORIGHT = 0x20, LVHT_TOLEFT = 0x40 };
enum { LVN_ITEMCHANGING = -100, LVN_ITEMCHANGED = -101, LVN_INSERTITEM = -102, LVN_DELETEITEM = -103, LVN_DELETEALLITEMS = -104, LVN_COLUMNCLICK = -108,
       LVN_BEGINDRAG = -109, LVN_BEGINRDRAG = -111, LVN_ITEMACTIVATE = -114, LVN_GETDISPINFOA = -150, LVN_GETDISPINFOW = -177, LVN_KEYDOWN = -155,
       LVN_ODFINDITEMA = -152, LVN_ODFINDITEMW = -179, LVN_BEGINSCROLL = -180, LVN_ENDSCROLL = -181,
       LVN_BEGINLABELEDITA = -105, LVN_ENDLABELEDITA = -106, LVN_BEGINLABELEDITW = -175, LVN_ENDLABELEDITW = -176 };
struct LVINSERTMARK_ { UINT cbSize; DWORD dwFlags; int iItem; DWORD dwReserved; };
/* groups (LVGROUP is Unicode only); the Vista+ fields exist only when cbSize covers the whole struct */
struct LVGROUP_ {
    UINT cbSize, mask; void *pszHeader; int cchHeader; void *pszFooter; int cchFooter; int iGroupId; UINT stateMask, state, uAlign;
    void *pszSubtitle; UINT cchSubtitle; void *pszTask; UINT cchTask; void *pszDescriptionTop; UINT cchDescriptionTop;
    void *pszDescriptionBottom; UINT cchDescriptionBottom; int iTitleImage, iExtendedImage, iFirstItem; UINT cItems; void *pszSubsetTitle; UINT cchSubsetTitle;
};
constexpr size_t LVGROUP_V5 = offsetof(LVGROUP_, uAlign) + sizeof(UINT);   /* LVGROUP_V5_SIZE */
static_assert(sizeof(LVGROUP_) == (sizeof(void *) == 8 ? 152 : 96) && LVGROUP_V5 == (sizeof(void *) == 8 ? 52 : 40), "LVGROUP layout");
struct LVGROUPMETRICS_ { UINT cbSize, mask, Left, Top, Right, Bottom; COLORREF crLeft, crTop, crRight, crBottom, crHeader, crFooter; };
static_assert(sizeof(LVGROUPMETRICS_) == 48, "LVGROUPMETRICS layout");
enum { LVIF_GROUPID = 0x100, I_GROUPIDCALLBACK = -1, I_GROUPIDNONE = -2 };
enum { LVGF_HEADER = 1, LVGF_FOOTER = 2, LVGF_STATE = 4, LVGF_ALIGN = 8, LVGF_GROUPID = 0x10, LVGF_SUBTITLE = 0x100, LVGF_TASK = 0x200,
       LVGF_DESCRIPTIONTOP = 0x400, LVGF_DESCRIPTIONBOTTOM = 0x800, LVGF_TITLEIMAGE = 0x1000, LVGF_EXTENDEDIMAGE = 0x2000, LVGF_ITEMS = 0x4000 };
enum { LVGS_COLLAPSED = 1, LVGS_HIDDEN = 2, LVGS_NOHEADER = 4, LVGS_COLLAPSIBLE = 8 };
enum { LVGMF_BORDERSIZE = 1, LVGMF_BORDERCOLOR = 2, LVGMF_TEXTCOLOR = 4 };
typedef int (WINAPI *group_compare_t)(int, int, void *);   /* PFNLVGROUPCOMPARE: application code */
constexpr UINT_PTR EDIT_TIMER = 0x7F11;
enum { NM_CLICK = -2, NM_DBLCLK = -3, NM_RETURN = -4, NM_RCLICK = -5, NM_RDBLCLK = -6, NM_SETFOCUS = -7, NM_KILLFOCUS = -8, NM_CUSTOMDRAW = -12, NM_HOVER = -13 };

struct lv_sub { std::u16string text; bool cb = false; int image = 0; UINT state = 0; };
struct lv_item { std::u16string text; bool cb = false; int image = 0; LPARAM lparam = 0; UINT state = 0; int indent = 0; int group = I_GROUPIDNONE; std::vector<lv_sub> subs; POINT pos = { 0, 0 }; bool placed = false; UINT id = 0; };
struct lv_group { int id = 0; UINT state = 0, align = 0; int title_image = -1, ext_image = -1; int cached_citems = 0, cached_first = -1; std::u16string header, footer, subtitle, task, desc_top, desc_bottom; };
/* the group view layout in document coordinates: empty rects for items and groups not shown; for report
 * views only the rows (top, bottom) count, the columns give x. order: the shown items top to bottom. */
struct lv_layout { std::vector<RECT> item, group; std::vector<int> order; int key[5] = {}; };
struct lv_col { std::u16string text; int fmt = 0, cx = 10, sub = 0, image = -1, cx_min = 0, cx_default = 0, cx_ideal = 0; };
struct listview : tt::ctl_base {
    HWND hwnd, header = nullptr;
    DWORD ex = 0;
    bool unicode_notify = true, focused = false, redraw = true, in_scroll = false, dragging = false, scroll_dirty = false, ending_edit = false, v6 = false, any_placed = false, created = false;
    bool hdr_quiet = false;            /* LVM_SETCOLUMN's own header change: its HDN_ITEMCHANGING/ED stay inside */
    int view_mode = -1;                /* -1: derive from GWL_STYLE & LVS_TYPEMASK; >=0: set by LVM_SETVIEW */
    HANDLE hot_cursor = nullptr, bk_hbm = nullptr;
    std::vector<lv_item> items;
    int od_count = 0;                  /* LVS_OWNERDATA: the item count */
    std::map<int, UINT> od_state;      /* LVS_OWNERDATA: coalesced state runs [start, next_start) in [0, od_count) */
    std::vector<lv_col> cols;
    HANDLE font = nullptr, il[3] = {};
    COLORREF bk = CLR_DEFAULT_, fg = CLR_DEFAULT_, textbk = CLR_DEFAULT_;
    int focus = -1, mark = -1, hot = -1, selected_col = -1;
    int top = 0, xoff = 0, yoff = 0;   /* first visible row (report, list: column), horizontal and icon-view offsets */
    int list_cx = 0, cached_list_cx = -1, cached_font_h = -1;   /* list view column width & font height (-1: invalid) */
    int last_list_cx = 0; bool measuring = false;   /* list_col_width: the last result; it runs now */
    int icon_cx = -1, icon_cy = -1;    /* custom LVM_SETICONSPACING (-1: default) */
    int version = 0;                   /* CCM_SETVERSION / CCM_GETVERSION (v5) */
    UINT next_item_id = 0;             /* monotonic item ID for LVM_MAPINDEXTOID */
    UINT cbmask = 0;                   /* LVM_SETCALLBACKMASK */
    POINT down = {}; int down_item = -1;
    std::u16string search; uint64_t search_time = 0;
    HWND edit = nullptr; int edit_item = -1, click_item = -1;   /* label editing; a click on the selected label starts it */
    std::u16string edit_orig; bool edit_dirty = false;
    DWORD hover_time = 0xFFFFFFFFu;    /* HOVER_DEFAULT */
    LVINSERTMARK_ mark_im = { sizeof(LVINSERTMARK_), 0, -1, 0 };
    COLORREF mark_color = 0;
    std::vector<lv_group> groups;      /* LVM_INSERTGROUP order */
    std::unordered_map<int, int> group_idx;   /* group id -> first index in groups */
    bool group_items_dirty = true;     /* per-group cached_citems/cached_first need one O(G+N) refresh */
    bool group_view = false, gl_dirty = true;
    bool group_list = false;           /* Windows makes its group list at the first insert and frees it in LVM_REMOVEALLGROUPS */
    lv_layout gl;
    /* Win11 defaults: a 12-pixel top border, CLR_NONE borders */
    LVGROUPMETRICS_ gm = { sizeof(LVGROUPMETRICS_), 0, 0, 12, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0 };
};
DWORD lv_style(listview *v) { return style_of(v->hwnd); }
int view(listview *v) { return v->view_mode >= 0 ? v->view_mode : (int)(lv_style(v) & LVS_TYPEMASK); }
bool owner_data(listview *v) { return lv_style(v) & LVS_OWNERDATA; }
int count(listview *v) { return owner_data(v) ? v->od_count : (int)v->items.size(); }
bool valid(listview *v, int i) { return i >= 0 && i < count(v); }
int od_run_end(const listview *v, std::map<int, UINT>::const_iterator it)
{
    auto nx = std::next(it);
    return nx == v->od_state.end() ? v->od_count : nx->first;
}
UINT od_state_get(listview *v, int i)
{
    if (v->od_state.empty()) return 0;
    auto it = v->od_state.upper_bound(i);
    return it == v->od_state.begin() ? 0 : std::prev(it)->second;
}
void od_split(listview *v, int pos)
{
    if (pos <= 0 || pos >= v->od_count || v->od_state.empty()) return;
    auto it = v->od_state.upper_bound(pos);
    if (it != v->od_state.begin()) {
        auto prev = std::prev(it);
        if (prev->first < pos) v->od_state.emplace_hint(it, pos, prev->second);
    }
}
void od_apply_range(listview *v, int lo, int hi, UINT mask, UINT st)
{
    if (lo < 0) lo = 0;
    if (hi >= v->od_count) hi = v->od_count - 1;
    if (lo > hi || v->od_state.empty()) return;
    od_split(v, lo);
    if (hi + 1 < v->od_count) od_split(v, hi + 1);
    UINT val = st & mask;
    auto it = v->od_state.find(lo);
    auto stop = (hi + 1 < v->od_count) ? v->od_state.find(hi + 1) : v->od_state.end();
    for (; it != stop; ) {
        it->second = (it->second & ~mask) | val;
        if (it != v->od_state.begin() && std::prev(it)->second == it->second) it = v->od_state.erase(it);
        else ++it;
    }
    if (stop != v->od_state.end() && stop != v->od_state.begin() && std::prev(stop)->second == stop->second)
        v->od_state.erase(stop);
}
void od_state_set(listview *v, int i, UINT st) { od_apply_range(v, i, i, 0xFFFFFFFFu, st); }
void od_apply_all(listview *v, UINT mask, UINT st) { od_apply_range(v, 0, v->od_count - 1, mask, st); }
void state_set(listview *v, int i, UINT st)
{
    if (owner_data(v)) od_state_set(v, i, st);
    else v->items[(size_t)i].state = st;
}
/* the state of item i; false: there is no such item. One look at the window style for both */
bool state_at(listview *v, int i, UINT *st)
{
    bool od = owner_data(v);
    if (i < 0 || i >= (od ? v->od_count : (int)v->items.size())) return false;
    *st = od ? od_state_get(v, i) : v->items[(size_t)i].state;
    return true;
}
UINT state_of(listview *v, int i) { UINT s; return state_at(v, i, &s) ? s : 0; }
void redraw(listview *v) { if (v->redraw) invalidate(v->hwnd); }

template <class T>
LRESULT lv_notify(listview *v, T *nm, int code) { return notify(v->hwnd, nm, (UINT)code); }
/* LVN_GETDISPINFO for the parts of an item the parent keeps (text, image, state) */
void dispinfo(listview *v, int i, int sub, UINT mask, std::u16string *text, int *image, UINT *state, int *indent, int *group = nullptr, UINT state_mask_override = 0)
{
    struct DispBuf { NMLVDISPINFOW_ di; WCHAR wbuf[261]; char abuf[261]; };
    tt::GuestScratch<DispBuf> gb;
    if (!gb) return;
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    NMLVDISPINFOW_ &di = gb->di;
    di.item.mask = mask; di.item.iItem = i; di.item.iSubItem = sub; di.item.iGroupId = I_GROUPIDNONE;   /* no answer: no group */
    di.item.lParam = !owner_data(v) && valid(v, i) ? v->items[(size_t)i].lparam : 0;
    di.item.stateMask = state_mask_override ? state_mask_override : v->cbmask;
    if ((mask & LVIF_IMAGE) && !owner_data(v)) di.item.iImage = I_IMAGECALLBACK_;   /* a parent that leaves it gets the callback back */
    gb->wbuf[0] = gb->wbuf[260] = 0; gb->abuf[0] = gb->abuf[260] = 0;
    di.item.pszText = v->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf;
    di.item.cchTextMax = 260;
    lv_notify(v, &di, v->unicode_notify ? LVN_GETDISPINFOW : LVN_GETDISPINFOA);
    bool out_wide = (int)di.hdr.code == LVN_GETDISPINFOW;
    if ((mask & LVIF_TEXT) && text) *text = di.item.pszText && di.item.pszText != LPSTR_TEXTCALLBACK_ ? lv_text_in(di.item.pszText, !out_wide) : u"";
    if ((mask & LVIF_IMAGE) && image) *image = di.item.iImage;
    if ((mask & LVIF_STATE) && state) *state = di.item.state;
    if ((mask & LVIF_INDENT) && indent) *indent = di.item.iIndent;
    if ((mask & LVIF_GROUPID) && group) *group = di.item.iGroupId;
}
std::u16string item_text(listview *v, int i, int sub)
{
    if (!valid(v, i)) return u"";
    if (owner_data(v)) { std::u16string t; dispinfo(v, i, sub, LVIF_TEXT, &t, nullptr, nullptr, nullptr); return t; }
    lv_item &it = v->items[(size_t)i];
    if (sub == 0) { if (!it.cb) return it.text; }
    else if ((size_t)sub > it.subs.size() || !it.subs[(size_t)sub - 1].cb) return (size_t)sub <= it.subs.size() ? it.subs[(size_t)sub - 1].text : u"";
    std::u16string t; dispinfo(v, i, sub, LVIF_TEXT, &t, nullptr, nullptr, nullptr);
    return t;
}
int item_image(listview *v, int i, int sub)
{
    if (!valid(v, i)) return -1;
    int img;
    if (owner_data(v)) img = I_IMAGECALLBACK_;
    else if (sub == 0) img = v->items[(size_t)i].image;
    else img = (size_t)sub <= v->items[(size_t)i].subs.size() ? v->items[(size_t)i].subs[(size_t)sub - 1].image : -1;
    if (img == I_IMAGECALLBACK_) dispinfo(v, i, sub, LVIF_IMAGE, nullptr, &img, nullptr, nullptr);
    return img;
}

/* ------------------------------------------------------------------ geometry */

int lv_font_height(listview *v)
{
    if (v->cached_font_h > 0) return v->cached_font_h;
    window_dc d(v->hwnd, false);
    if (!d.dc) return 16;
    gdi g(d.dc);
    HANDLE o = g.select(v->font ? v->font : default_font());
    int lh = g.line_height();
    g.select(o);
    v->cached_font_h = lh;
    return lh;
}
int row_height(listview *v)
{
    int h = lv_font_height(v) + 3;
    SIZE s = il_size(v->il[1]);
    if (s.cy + 1 > h) h = s.cy + 1;
    if ((v->ex & LVS_EX_CHECKBOXES) && h < 17) h = 17;
    return h;
}
int header_height(listview *v)
{
    if (view(v) != LV_REPORT || !v->header || (lv_style(v) & LVS_NOCOLUMNHEADER)) return 0;
    RECT r; window_rect(v->header, &r);
    return r.bottom - r.top;
}
int total_width(listview *v) { int w = 0; for (lv_col &c : v->cols) w += c.cx; return w; }
/* The columns in display order (the header's order). The header is a window the program can subclass and change on its
 * own: an answer that names a column the list view does not have counts as none. */
std::vector<int> col_order(listview *v)
{
    std::vector<int> o(v->cols.size());
    auto plain = [&] { o.resize(v->cols.size()); for (size_t k = 0; k < o.size(); k++) o[k] = (int)k; };
    plain();
    if (v->header && o.size()) {
        size_t obytes = 0;
        if (tt::checked_mul(o.size(), sizeof(int), &obytes)) {
            if (int *go = static_cast<int *>(tt_heap_alloc(obytes, false))) {
                tt::UnwindUndo go_u(go, tt_heap_free);
                memcpy(go, o.data(), obytes);
                send(v->header, 0x1211 /* HDM_GETORDERARRAY */, o.size(), (LPARAM)go);
                memcpy(o.data(), go, obytes);
                go_u.end();
                tt_heap_free(go);
            }
        }
        for (int k : o) if (k < 0 || (size_t)k >= v->cols.size()) { plain(); break; }
    }
    return o;
}
struct col_span_t { int left, width; };
col_span_t col_span(listview *v, int c)
{
    if (v->header && c >= 0 && c < (int)v->cols.size()) {
        RECT hr = {};
        if (send_struct(v->header, 0x1207 /* HDM_GETITEMRECT */, (WPARAM)c, &hr))
            return { hr.left, hr.right - hr.left };
        if (v->dead) return { 0, 0 };
    }
    int x = 0;
    for (int k : col_order(v)) {
        if (v->dead || k < 0 || (size_t)k >= v->cols.size()) return { 0, 0 };
        if (k == c) return { x, v->cols[(size_t)k].cx };
        x += v->cols[(size_t)k].cx;
    }
    return { x, (c >= 0 && (size_t)c < v->cols.size()) ? v->cols[(size_t)c].cx : 0 };
}
int state_w(listview *v) { SIZE s = il_size(v->il[2]); return s.cx ? s.cx : (v->ex & LVS_EX_CHECKBOXES) ? 16 : 0; }
int small_w(listview *v) { return il_size(v->il[1]).cx; }
int list_col_width(listview *v)
{
    if (v->list_cx) return v->list_cx;
    /* owner-data lists are cached too (else each bounds() sends up to 2000 LVN_GETDISPINFO): their programs
       report changes with LVM_SETITEMCOUNT, LVM_REDRAWITEMS and LVM_UPDATE, which clear the cache */
    bool can_cache = true;
    if (v->cached_list_cx >= 0) return v->cached_list_cx;
    /* a callback below asks for a rectangle: the width from before, not a measurement within the measurement without end */
    if (v->measuring) return std::max({ v->last_list_cx, 6 * lv_font_height(v) + 12, 100 });
    v->cached_list_cx = -2;   /* measuring: a callback below that clears the cache (-1) keeps this result out */
    int w = 0, n = count(v), lim = n < 2000 ? n : 2000;
    if (n == 0) {
        if (v->cached_list_cx == -2) v->cached_list_cx = 8;
        return 8;
    }
    tt_unwind_entry raised(v, [](void *p) { ((listview *)p)->measuring = false; });   /* LVN_GETDISPINFO may leave with an exception or longjmp */
    v->measuring = true;
    if (lim > 0) {
        window_dc d(v->hwnd, false);
        if (d.dc) {
            gdi g(d.dc);
            HANDLE of = g.select(v->font ? v->font : default_font());
            for (int i = 0; i < lim; i++) {
                if (v->dead || !valid(v, i)) break;
                if (can_cache && !owner_data(v) && v->items[(size_t)i].cb) can_cache = false;
                int tw = g.width(item_text(v, i, 0));
                if (v->dead) break;
                if (tw > w) w = tw;
            }
            g.select(of);
        } else {
            can_cache = false;
        }
    }
    int min_w = std::max(6 * lv_font_height(v) + 12, 100);
    int res = std::max(w + small_w(v) + state_w(v) + 12, min_w);
    v->measuring = false;
    v->last_list_cx = res;
    if (v->cached_list_cx == -2) v->cached_list_cx = can_cache ? res : -1;
    return res;
}
SIZE default_icon_spacing(listview *v)
{
    SIZE s = il_size(v->il[0]);
    int pad_x = metric(38 /* SM_CXICONSPACING */) - metric(11 /* SM_CXICON */);
    int pad_y = metric(39 /* SM_CYICONSPACING */) - metric(12 /* SM_CYICON */);
    return { pad_x + s.cx, pad_y + s.cy };
}
SIZE raw_icon_spacing(listview *v)
{
    SIZE d = default_icon_spacing(v);
    return { v->icon_cx >= 0 ? v->icon_cx : d.cx, v->icon_cy >= 0 ? v->icon_cy : d.cy };
}
SIZE icon_spacing(listview *v)
{
    SIZE d = default_icon_spacing(v);
    int cx = (v->icon_cx > 0 && v->icon_cx < 0x8000) ? v->icon_cx : (d.cx > 0 ? d.cx : 75);
    int cy = (v->icon_cy > 0 && v->icon_cy < 0x8000) ? v->icon_cy : (d.cy > 0 ? d.cy : 75);
    return { cx, cy };
}
int rows_per_column(listview *v) { RECT c; client_rect(v->hwnd, &c); int n = (c.bottom - c.top) / row_height(v); return n > 0 ? n : 1; }
int cells_per_row(listview *v, int cw) { RECT c; client_rect(v->hwnd, &c); int n = (c.right - c.left) / (cw > 0 ? cw : 1); return n > 0 ? n : 1; }
/* ---- group view: groups in their order, each a header band and its items; list views show no groups */
bool grouped(listview *v) { return v->v6 && v->group_view && !owner_data(v) && view(v) != LV_LIST; }
void rebuild_group_idx(listview *v)
{
    v->group_idx.clear();
    for (size_t k = 0; k < v->groups.size(); k++) v->group_idx.try_emplace(v->groups[k].id, (int)k);
}
int group_index(listview *v, int id)
{
    auto it = v->group_idx.find(id);
    return it != v->group_idx.end() ? it->second : -1;
}
int group_header_h(listview *v) { return lv_font_height(v) + 10; }
int group_w(listview *v) { RECT c; client_rect(v->hwnd, &c); int t = view(v) == LV_REPORT ? total_width(v) : 0; return t > c.right ? t : (int)c.right; }
const lv_layout &glayout(listview *v)
{
    int vw = view(v), rh = row_height(v), hh = group_header_h(v);
    SIZE cell = vw == LV_REPORT ? SIZE{ 0, rh } : vw == LV_SMALLICON ? SIZE{ list_col_width(v), rh } : icon_spacing(v);   /* may call back */
    RECT c; client_rect(v->hwnd, &c);
    lv_layout &L = v->gl;
    int key[5] = { vw, (int)cell.cx, (int)cell.cy, vw == LV_REPORT ? 0 : (int)c.right, hh };
    size_t n = v->items.size(), ng = v->groups.size();
    if (!v->gl_dirty && L.item.size() == n && L.group.size() == ng && !memcmp(key, L.key, sizeof key)) return L;
    /* a change the callbacks below make marks it dirty again; a layout query from them sees an empty one */
    memcpy(L.key, key, sizeof key); v->gl_dirty = false;
    L.item.assign(n, RECT{}); L.group.assign(ng, RECT{}); L.order.clear();
    /* I_GROUPIDCALLBACK: the parent names the group (LVN_GETDISPINFO, LVIF_GROUPID) */
    std::vector<int> grp(n);
    for (size_t k = 0; k < n && k < v->items.size(); k++) {
        grp[k] = v->items[k].group;
        if (grp[k] == I_GROUPIDCALLBACK) { dispinfo(v, (int)k, 0, LVIF_GROUPID, nullptr, nullptr, nullptr, nullptr, &grp[k]); if (v->dead) return L; }
    }
    n = v->items.size(); ng = v->groups.size(); grp.resize(n, I_GROUPIDNONE);
    L.item.assign(n, RECT{}); L.group.assign(ng, RECT{}); L.order.clear();
    /* bucket the items by group (in item order) through the ids sorted once */
    std::vector<std::pair<int, int>> ids(ng);
    for (size_t g = 0; g < ng; g++) ids[g] = { v->groups[g].id, (int)g };
    std::sort(ids.begin(), ids.end());
    std::vector<int> gi(n, -1), start(ng + 1, 0);
    for (size_t k = 0; k < n; k++) {
        auto it = std::lower_bound(ids.begin(), ids.end(), std::make_pair(grp[k], -1));
        if (it != ids.end() && it->first == grp[k]) { gi[k] = it->second; start[(size_t)it->second + 1]++; }
    }
    for (size_t g = 0; g < ng; g++) start[g + 1] += start[g];
    std::vector<int> order((size_t)start[ng]), fill(start.begin(), start.end() - 1);
    for (size_t k = 0; k < n; k++) if (gi[k] >= 0) order[(size_t)fill[(size_t)gi[k]]++] = (int)k;
    L.order.reserve(order.size());
    int per = cell.cx > 0 && c.right / cell.cx > 0 ? (int)(c.right / cell.cx) : 1, y = 0;
    for (size_t g = 0; g < ng; g++) {
        const lv_group &gr = v->groups[g];
        int first = start[g], num = start[g + 1] - first, top = y;
        if (!num || (gr.state & LVGS_HIDDEN)) continue;   /* empty groups are not shown */
        if (!(gr.state & LVGS_NOHEADER)) y += hh;
        if (!(gr.state & LVGS_COLLAPSED)) {
            for (int j = 0; j < num; j++) {
                int x = vw == LV_REPORT ? 0 : (j % per) * cell.cx, yy = y + (vw == LV_REPORT ? j : j / per) * cell.cy;
                L.item[(size_t)order[(size_t)(first + j)]] = { x, yy, x + cell.cx, yy + cell.cy };
                L.order.push_back(order[(size_t)(first + j)]);
            }
            y += (vw == LV_REPORT ? num : (num + per - 1) / per) * cell.cy;
        }
        L.group[g] = { 0, top, 0, y };
    }
    return L;
}
/* the document's height in group view */
int glayout_h(const lv_layout &L) { int h = 0; for (const RECT &r : L.group) if (r.bottom > h) h = r.bottom; return h; }
/* the shown items whose rows cross client y0..y1, top to bottom: a binary search, then only those rows */
std::vector<int> gvisible(listview *v, int y0, int y1)
{
    std::vector<int> out;
    const lv_layout &L = glayout(v);
    if (v->dead) return out;
    int dy = header_height(v) - v->yoff;
    auto it = std::partition_point(L.order.begin(), L.order.end(), [&](int i) { return L.item[(size_t)i].bottom + dy <= y0; });
    for (; it != L.order.end() && L.item[(size_t)*it].top + dy < y1; ++it) out.push_back(*it);
    return out;
}
/* a group's whole band (header and items) in client coordinates; false when it is not shown */
bool group_band(listview *v, int gi, RECT *out)
{
    if (!grouped(v) || gi < 0) return false;
    const lv_layout &L = glayout(v);
    if (v->dead || (size_t)gi >= L.group.size() || (size_t)gi >= v->groups.size()) return false;
    RECT d = L.group[(size_t)gi];
    if (d.bottom <= d.top) return false;
    int dy = header_height(v) - v->yoff;
    *out = { -v->xoff, d.top + dy, group_w(v) - v->xoff, d.bottom + dy };
    return true;
}
/* the whole item (LVIR_BOUNDS) in client coordinates */
/* a report row's top for any item index (LVM_GETSUBITEMRECT takes any): 32-bit wrap as on Windows, no overflow */
int report_row_y(listview *v, int i) { return (int)(header_height(v) + ((long long)i - v->top) * row_height(v)); }
RECT bounds(listview *v, int i)
{
    if (grouped(v)) {
        const lv_layout &L = glayout(v);
        if (v->dead || !valid(v, i) || (size_t)i >= L.item.size()) return {};
        RECT r = L.item[(size_t)i];
        if (view(v) == LV_REPORT) { r.left = 0; r.right = total_width(v); }
        int dy = header_height(v) - v->yoff;
        return { r.left - v->xoff, r.top + dy, r.right - v->xoff, r.bottom + dy };
    }
    switch (view(v)) {
    case LV_REPORT: { int rh = row_height(v), y = report_row_y(v, i); return { -v->xoff, y, total_width(v) - v->xoff, (int)((long long)y + rh) }; }
    case LV_LIST: { int rows = rows_per_column(v), cw = list_col_width(v), rh = row_height(v); int c = i / rows - v->top, r = i % rows; return { c * cw, r * rh, c * cw + cw, r * rh + rh }; }
    case LV_SMALLICON: {
        int cw = list_col_width(v), rh = row_height(v), per = cells_per_row(v, cw);
        if (!owner_data(v) && valid(v, i) && v->items[(size_t)i].placed) { POINT p = v->items[(size_t)i].pos;   /* LVN_GETDISPINFO may shrink the list */ return { p.x - v->xoff, p.y - v->yoff, p.x - v->xoff + cw, p.y - v->yoff + rh }; }
        return { (i % per) * cw - v->xoff, (i / per) * rh - v->yoff, (i % per) * cw + cw - v->xoff, (i / per) * rh + rh - v->yoff };
    }
    default: {
        SIZE sp = icon_spacing(v); int per = cells_per_row(v, sp.cx);
        POINT p = { (i % per) * sp.cx, (i / per) * sp.cy };
        if (!owner_data(v) && valid(v, i) && v->items[(size_t)i].placed) p = v->items[(size_t)i].pos;
        return { p.x - v->xoff, p.y - v->yoff, p.x - v->xoff + sp.cx, p.y - v->yoff + sp.cy };
    }
    }
}
/* the parts of an item: LVIR_ICON (1), LVIR_LABEL (2), LVIR_SELECTBOUNDS (3), LVIR_BOUNDS (0) */
RECT part(listview *v, int i, int code)
{
    RECT b = bounds(v, i);
    if (code == 0) return b;
    int indent = !owner_data(v) && valid(v, i) ? v->items[(size_t)i].indent : 0;
    if (view(v) == LV_ICON) {
        SIZE s = il_size(v->il[0]); if (!s.cx) s = { 32, 32 };
        RECT icon = { b.left + (b.right - b.left - s.cx) / 2, b.top + 2, 0, 0 }; icon.right = icon.left + s.cx; icon.bottom = icon.top + s.cy;
        RECT label = { b.left + 2, icon.bottom + 2, b.right - 2, b.bottom - 2 };
        if (code == 1) return icon;
        if (code == 2) return label;
        return { label.left, icon.top, label.right, label.bottom };
    }
    int base_x = b.left;
    int lr = b.right;
    if (view(v) == LV_REPORT) {
        if (!v->cols.empty()) {
            col_span_t cs0 = col_span(v, 0);
            if (v->dead) return {};
            base_x = (cs0.left - v->xoff) + 2;   /* REPORT_MARGINX */
            lr = cs0.left - v->xoff + cs0.width;
        } else {
            base_x = b.left + 2;
        }
    }
    int x = base_x + state_w(v) + indent * (small_w(v) ? small_w(v) : 16);
    RECT icon = { x, b.top, x + small_w(v), b.bottom };
    RECT label = { icon.right, b.top, lr, b.bottom };
    if (code == 1) return icon;
    if (code == 2) return label;
    if (view(v) == LV_REPORT) {
        if (v->ex & LVS_EX_FULLROWSELECT) return { icon.left, b.top, b.right, b.bottom };
        std::u16string txt = item_text(v, i, 0);
        if (v->dead || !valid(v, i)) return {};
        if (txt.empty()) return { icon.left, b.top, label.right, b.bottom };
        int tw = string_width(v->hwnd, v->font, txt) + 12;
        int sr = std::min<int>(label.right, label.left + tw);
        if (sr < icon.left) sr = icon.left;
        return { icon.left, b.top, sr, b.bottom };
    }
    return { icon.left, b.top, label.right, b.bottom };
}
RECT sub_rect(listview *v, int i, int sub, int code)
{
    RECT b = bounds(v, i);
    if (sub == 0) return code == 0 ? b : part(v, i, code);
    if (sub < 0 || (size_t)sub >= v->cols.size()) return {};
    col_span_t cs = col_span(v, sub);
    if (v->dead) return {};
    int l = cs.left - v->xoff;
    RECT r = { l, b.top, l + cs.width, b.bottom };
    if (code == 1) { int iw = (v->ex & LVS_EX_SUBITEMIMAGES) ? small_w(v) : 0; return { r.left, r.top, r.left + iw, r.bottom }; }
    if (code == 2) { int iw = (v->ex & LVS_EX_SUBITEMIMAGES) ? small_w(v) : 0; return { r.left + iw, r.top, r.right, r.bottom }; }
    return r;
}
/* LVM_GETITEMRECT; r->left holds the LVIR_* code on entry */
bool get_item_rect(listview *v, int i, RECT *r)
{
    if (!valid(v, i) || r->left < 0 || r->left > 3) return false;
    if (grouped(v)) { RECT b = bounds(v, i); if (b.bottom <= b.top) return false; }   /* Win11: an item not shown (no group) has no rect */
    RECT res = part(v, i, r->left);
    if (v->dead || !valid(v, i)) return false;
    *r = res;
    return true;
}
/* hit-testing in client coordinates */
int hittest(listview *v, POINT pt, UINT *flags, int *sub, bool subitem_msg = false)
{
    RECT c; client_rect(v->hwnd, &c);
    *flags = 0;
    if (subitem_msg && sub && view(v) == LV_REPORT) {
        int col = -1;
        for (size_t k = 0; k < v->cols.size(); k++) {
            col_span_t cs = col_span(v, (int)k);
            if (v->dead) { *sub = -1; *flags = LVHT_NOWHERE; return -1; }
            int l = cs.left - v->xoff;
            if (pt.x >= l && pt.x < l + cs.width) { col = (int)k; break; }
        }
        if (col < 0) { *sub = -1; *flags = LVHT_NOWHERE; return -1; }
        int hh = header_height(v), rh = row_height(v), n = count(v);
        int dy = pt.y - hh, row = -1;
        *sub = col;
        if (grouped(v)) {   /* the row of a shown item; none under the column header */
            std::vector<int> on = dy < 0 ? std::vector<int>() : gvisible(v, pt.y, pt.y + 1);
            if (!on.empty()) row = on[0];
            n = count(v);
        } else if (dy < 0) {
            int above = dy / rh;
            if (above == 0) {
                row = v->top;
            } else if (v->top == 0 && above <= -2) {
                *flags = LVHT_ONITEMLABEL;
                return above;
            } else {
                *flags = LVHT_NOWHERE;
                return -1;
            }
        } else {
            row = v->top + dy / rh;
        }
        if (row >= 0 && row < n) {
            if (col == 0) {
                RECT ic = part(v, row, 1);
                int stl = ic.left - state_w(v);
                if (state_w(v) && pt.x >= stl && pt.x < ic.left) *flags = LVHT_ONITEMSTATEICON;
                else if (pt.x >= ic.left && pt.x < ic.right) *flags = LVHT_ONITEMICON;
                else *flags = LVHT_ONITEMLABEL;
            } else {
                *flags = LVHT_ONITEMLABEL;
            }
            return row;
        }
        *flags = LVHT_NOWHERE;
        return -1;
    }
    if (sub) *sub = 0;
    if (pt.y < c.top) *flags |= LVHT_ABOVE;
    if (pt.y >= c.bottom) *flags |= LVHT_BELOW;
    if (pt.x < c.left) *flags |= LVHT_TOLEFT;
    if (pt.x >= c.right) *flags |= LVHT_TORIGHT;
    if (*flags) return -1;
    if (view(v) == LV_REPORT && pt.y < c.top + header_height(v)) { *flags = LVHT_NOWHERE; return -1; }
    int n = count(v), first = 0, last = n;
    bool grp = grouped(v);
    std::vector<int> on;   /* group view: the shown items on pt's row */
    if (grp) { on = gvisible(v, pt.y, pt.y + 1); last = (int)on.size(); }
    else if (view(v) == LV_REPORT) { int rh = row_height(v); first = v->top + (pt.y - header_height(v)) / rh; last = first + 1; if (first >= n) first = last = n; }
    for (int k = first; k < last && (grp || k < n); k++) {
        int i = grp ? on[(size_t)k] : k;
        if (!valid(v, i)) break;
        RECT b = bounds(v, i);
        if (!pt_in(b, pt)) continue;
        RECT st = { part(v, i, 1).left - state_w(v), b.top, part(v, i, 1).left, b.bottom };
        RECT ic = part(v, i, 1), lb = part(v, i, 2);
        if (view(v) != LV_ICON && state_w(v) && pt_in(st, pt)) *flags = LVHT_ONITEMSTATEICON;
        else if (pt_in(ic, pt)) *flags = LVHT_ONITEMICON;
        else if (pt_in(lb, pt)) *flags = LVHT_ONITEMLABEL;
        else if (view(v) == LV_REPORT && (v->ex & LVS_EX_FULLROWSELECT)) *flags = LVHT_ONITEMICON | LVHT_ONITEMLABEL | LVHT_ONITEMSTATEICON;
        else continue;
        if (sub && view(v) == LV_REPORT) {
            for (size_t k = 0; k < v->cols.size(); k++) {
                RECT s = sub_rect(v, i, (int)k, 0);
                if (k && pt.x >= s.left && pt.x < s.right) { *sub = (int)k; break; }
            }
        }
        if (v->dead || !valid(v, i)) break;   /* bounds() callbacks shrank the list */
        return i;
    }
    *flags = LVHT_NOWHERE;
    return -1;
}
int per_page(listview *v)
{
    if (!v->created) return 0;
    RECT c; client_rect(v->hwnd, &c);
    switch (view(v)) {
    case LV_REPORT: { int n = (c.bottom - c.top - header_height(v)) / row_height(v); return n > 0 ? n : 0; }
    case LV_LIST: {
        int cw = v->list_cx ? v->list_cx : std::max(list_col_width(v), 6 * lv_font_height(v) + 12);
        int cols = (c.right - c.left) / (cw > 0 ? cw : 1);
        return (cols > 0 ? cols : 1) * rows_per_column(v);
    }
    default: return count(v);
    }
}

/* ------------------------------------------------------------------ scrolling */

void update_scroll(listview *v)
{
    if (v->in_scroll || (lv_style(v) & LVS_NOSCROLL)) return;
    /* without redraw, or after a group view change (a whole relayout, O(n)), the bars wait for flush_scroll:
     * filling a grouped list stays O(1) per item */
    if (!v->redraw || (grouped(v) && v->gl_dirty)) { v->scroll_dirty = true; return; }
    v->scroll_dirty = false;
    tt_unwind_entry raised(v, [](void *p) { ((listview *)p)->in_scroll = false; });   /* as in list_col_width */
    v->in_scroll = true;
    UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL));
    RECT c; client_rect(v->hwnd, &c);
    int n = count(v);
    SCROLLINFO_ vs = { sizeof vs, 0x7, 0, 0, 0, 0, 0 }, hs = vs;
    switch (grouped(v) ? -1 : view(v)) {
    case -1: {   /* group view: pixels, below the column header in report view */
        int maxy = glayout_h(glayout(v)), maxx = view(v) == LV_REPORT ? total_width(v) : (int)c.right, ph = c.bottom - header_height(v);
        if (v->dead) { v->in_scroll = false; return; }
        if (v->yoff > maxy - ph) v->yoff = maxy - ph > 0 ? maxy - ph : 0;   /* a group closed or emptied */
        if (v->xoff > maxx - c.right) v->xoff = maxx - c.right > 0 ? maxx - c.right : 0;
        vs.nMax = maxy ? maxy - 1 : 0; vs.nPage = (UINT)(ph > 0 ? ph : 1); vs.nPos = v->yoff;
        hs.nMax = maxx ? maxx - 1 : 0; hs.nPage = (UINT)(c.right > 0 ? c.right : 1); hs.nPos = v->xoff;
        break;
    }
    case LV_REPORT: {
        int pp = per_page(v);
        if (v->top > n - pp) v->top = n - pp > 0 ? n - pp : 0;
        vs.nMax = n ? n - 1 : 0; vs.nPage = (UINT)(pp > 0 ? pp : 1); vs.nPos = v->top;
        int tw = total_width(v), cw = c.right - c.left;
        if (v->xoff > tw - cw) v->xoff = tw - cw > 0 ? tw - cw : 0;
        hs.nMax = tw ? tw - 1 : 0; hs.nPage = (UINT)(cw > 0 ? cw : 1); hs.nPos = v->xoff;
        break;
    }
    case LV_LIST: {
        int vis = (c.right - c.left) / list_col_width(v), rows = rows_per_column(v);
        n = count(v);   /* LVN_GETDISPINFO may have shrunk the list */
        int cols = (n + rows - 1) / rows;
        if (vis < 1) vis = 1;
        if (v->top > cols - vis) v->top = cols - vis > 0 ? cols - vis : 0;
        hs.nMax = cols ? cols - 1 : 0; hs.nPage = (UINT)vis; hs.nPos = v->top;
        break;
    }
    default: {
        int maxx = 0, maxy = 0;
        bool od = owner_data(v);
        if (view(v) == LV_SMALLICON) {
            int cw = list_col_width(v), rh = row_height(v), per = cells_per_row(v, cw);
            n = count(v);   /* LVN_GETDISPINFO may have shrunk the list */
            if (n > 0) {
                if (od || !v->any_placed) {
                    maxx = std::min(n, per) * cw;
                    maxy = ((n - 1) / per + 1) * rh;
                } else {
                    for (int i = 0; i < n; i++) {
                        int rx, by;
                        if (v->items[(size_t)i].placed) { rx = v->items[(size_t)i].pos.x + cw; by = v->items[(size_t)i].pos.y + rh; }
                        else { rx = (i % per) * cw + cw; by = (i / per) * rh + rh; }
                        if (rx > maxx) maxx = rx;
                        if (by > maxy) maxy = by;
                    }
                }
            }
        } else {
            SIZE sp = icon_spacing(v); int per = cells_per_row(v, sp.cx);
            if (n > 0) {
                if (od || !v->any_placed) {
                    maxx = std::min(n, per) * sp.cx;
                    maxy = ((n - 1) / per + 1) * sp.cy;
                } else {
                    for (int i = 0; i < n; i++) {
                        int rx, by;
                        if (v->items[(size_t)i].placed) { rx = v->items[(size_t)i].pos.x + sp.cx; by = v->items[(size_t)i].pos.y + sp.cy; }
                        else { rx = (i % per) * sp.cx + sp.cx; by = (i / per) * sp.cy + sp.cy; }
                        if (rx > maxx) maxx = rx;
                        if (by > maxy) maxy = by;
                    }
                }
            }
        }
        vs.nMax = maxy ? maxy - 1 : 0; vs.nPage = (UINT)(c.bottom > 0 ? c.bottom : 1); vs.nPos = v->yoff;
        hs.nMax = maxx ? maxx - 1 : 0; hs.nPage = (UINT)(c.right > 0 ? c.right : 1); hs.nPos = v->xoff;
        break;
    }
    }
    SetScrollInfo_(v->hwnd, 1 /* SB_VERT */, &vs, TRUE);
    SetScrollInfo_(v->hwnd, 0 /* SB_HORZ */, &hs, TRUE);
    v->in_scroll = false;
}
/* the deferred scroll bars, before a paint or a scroll reads them */
void flush_scroll(listview *v)
{
    if (!v->scroll_dirty || !v->redraw) return;
    if (grouped(v)) glayout(v);
    if (!v->dead) update_scroll(v);
}
void layout_header(listview *v)
{
    if (!v->header) return;
    UI("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    if (view(v) != LV_REPORT || (lv_style(v) & LVS_NOCOLUMNHEADER)) { ShowWindow_(v->header, 0); return; }
    struct HdWinPos { HWND hwnd, after; int x, y, cx, cy; UINT flags; };
    struct HdLayoutBuf { HDLAYOUT_ l; RECT c; HdWinPos wp; };
    HdWinPos wp = {};
    {
        tt::GuestScratch<HdLayoutBuf> gb;
        if (!gb) return;
        tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
        client_rect(v->hwnd, &gb->c);
        gb->l = { &gb->c, (decltype(HDLAYOUT_::pwpos))&gb->wp };
        send(v->header, 0x1205 /* HDM_LAYOUT */, 0, (LPARAM)&gb->l);
        wp = gb->wp;
    }
    if (v->dead) return;
    SetWindowPos_(v->header, nullptr, wp.x - v->xoff, wp.y, wp.cx + v->xoff, wp.cy, 0x14);
    ShowWindow_(v->header, 5 /* SW_SHOW */);
}
void scroll_to(listview *v, int top, int xoff, int yoff)
{
    if (top < 0) top = 0;
    if (xoff < 0) xoff = 0;
    if (yoff < 0) yoff = 0;
    if (top == v->top && xoff == v->xoff && yoff == v->yoff) return;
    bool hx = xoff != v->xoff;
    v->top = top; v->xoff = xoff; v->yoff = yoff;
    if (grouped(v)) { glayout(v); if (v->dead) return; }   /* a fresh layout: update_scroll clamps now, not at the next paint */
    update_scroll(v);
    if (hx) layout_header(v);
    redraw(v);
}
void ensure_visible(listview *v, int i, bool partial)
{
    if (!valid(v, i)) return;
    RECT c; client_rect(v->hwnd, &c);
    switch (grouped(v) ? -1 : view(v)) {
    case LV_REPORT: {
        int pp = per_page(v);
        if (i < v->top) scroll_to(v, i, v->xoff, v->yoff);
        else if (pp > 0 && i >= v->top + pp && !(partial && i == v->top + pp)) scroll_to(v, i - pp + 1, v->xoff, v->yoff);
        break;
    }
    case LV_LIST: {
        int rows = rows_per_column(v), col = i / rows, vis = (c.right - c.left) / list_col_width(v);
        if (vis < 1) vis = 1;
        if (col < v->top) scroll_to(v, col, 0, 0);
        else if (col >= v->top + vis) scroll_to(v, col - vis + 1, 0, 0);
        break;
    }
    default: {
        RECT b = bounds(v, i);
        if (v->dead || b.bottom <= b.top) return;   /* in a collapsed or hidden group */
        int x = v->xoff, y = v->yoff, t = header_height(v);
        if (b.top < t) y += b.top - t; else if (b.bottom > c.bottom) y += b.bottom - c.bottom;
        if (b.left < 0) x += b.left; else if (b.right > c.right) x += b.right - c.right;
        scroll_to(v, v->top, x, y);
    }
    }
}

/* ------------------------------------------------------------------ state changes */

/* set an item's state bits; LVN_ITEMCHANGING may refuse. False: refused or nothing changed. */
bool set_state(listview *v, int i, UINT st, UINT mask, POINT pt = { 0, 0 })
{
    if (!valid(v, i)) return false;
    UINT old = state_of(v, i), nw = (old & ~mask) | (st & mask);
    NMLISTVIEW_ nm = {};
    nm.iItem = i; nm.uNewState = nw; nm.uOldState = old; nm.uChanged = LVIF_STATE; nm.ptAction = pt;
    nm.lParam = owner_data(v) ? 0 : v->items[(size_t)i].lparam;
    if (!owner_data(v) && lv_notify(v, &nm, LVN_ITEMCHANGING)) return false;
    if (v->dead || !valid(v, i)) return false;
    if (nw == old) return false;
    state_set(v, i, nw);
    if ((nw & LVIS_FOCUSED) && !(old & LVIS_FOCUSED)) {
        if (v->focus < 0 && v->mark < 0) v->mark = i;   /* the first focus starts the selection mark (Windows) */
        int of = v->focus; v->focus = i;
        if (of != i && valid(v, of)) { set_state(v, of, 0, LVIS_FOCUSED); if (v->dead || !valid(v, i)) return true; }
    } else if (!(nw & LVIS_FOCUSED) && (old & LVIS_FOCUSED) && v->focus == i) v->focus = -1;
    if ((nw & LVIS_SELECTED) && !(old & LVIS_SELECTED) && (lv_style(v) & LVS_SINGLESEL)) {
        if (owner_data(v)) {
            int other_sel = 0;
            for (auto it = v->od_state.begin(); it != v->od_state.end(); ++it) {
                if (!(it->second & LVIS_SELECTED)) continue;
                int s = it->first, e = od_run_end(v, it);
                other_sel += e - s - (i >= s && i < e ? 1 : 0);
                if (other_sel > 64) break;
            }
            if (other_sel > 64) {
                od_apply_all(v, LVIS_SELECTED, 0);
                if (valid(v, i)) od_state_set(v, i, state_of(v, i) | LVIS_SELECTED);
            } else if (other_sel > 0) {
                std::vector<int> sel;
                sel.reserve((size_t)other_sel);
                for (auto it = v->od_state.begin(); it != v->od_state.end(); ++it) {
                    if (!(it->second & LVIS_SELECTED)) continue;
                    int s = it->first, e = od_run_end(v, it);
                    for (int k = s; k < e; k++) if (k != i) sel.push_back(k);
                }
                for (int k : sel) { set_state(v, k, 0, LVIS_SELECTED); if (v->dead) return true; }
            }
        } else {
            for (int k = 0; k < count(v); k++) {
                if (k != i && (state_of(v, k) & LVIS_SELECTED)) { set_state(v, k, 0, LVIS_SELECTED); if (v->dead) return true; }
            }
        }
    }
    if (!valid(v, i)) return true;
    nm.uNewState = state_of(v, i);
    lv_notify(v, &nm, LVN_ITEMCHANGED);
    if (!v->dead && owner_data(v) && valid(v, i) && ((nw ^ old) & (LVIS_SELECTED | LVIS_FOCUSED)))
        dispinfo(v, i, 0, LVIF_TEXT, nullptr, nullptr, nullptr, nullptr);
    if (!v->dead) redraw(v);
    return true;
}
void od_deselect_all(listview *v)
{
    int n = v->od_count, lo = n, hi = -1;
    for (auto it = v->od_state.begin(); it != v->od_state.end(); ) {
        if (it->second & LVIS_SELECTED) {
            int end = od_run_end(v, it);
            if (it->first < lo) lo = it->first;
            if (end - 1 > hi) hi = end - 1;
            it->second &= ~(UINT)LVIS_SELECTED;
            if (it != v->od_state.begin() && std::prev(it)->second == it->second) {
                it = v->od_state.erase(it);
                continue;
            }
        } else if (it != v->od_state.begin() && std::prev(it)->second == it->second) {
            it = v->od_state.erase(it);
            continue;
        }
        ++it;
    }
    if (hi < lo) return;
    struct NMLVCACHEHINT_ { NMHDR_ hdr; int iFrom, iTo; } ch = {};
    ch.iFrom = lo; ch.iTo = hi;
    lv_notify(v, &ch, (UINT)-113 /* LVN_ODCACHEHINT */);
    if (v->dead) return;
    NMLISTVIEW_ nm = {};
    nm.iItem = -1; nm.uNewState = 0; nm.uOldState = LVIS_SELECTED; nm.uChanged = LVIF_STATE;
    lv_notify(v, &nm, LVN_ITEMCHANGED);
}
void select_only(listview *v, int i)
{
    if (owner_data(v)) {
        od_deselect_all(v);
        if (v->dead) return;
        if (valid(v, i)) set_state(v, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        return;
    }
    for (int k = 0; k < count(v); k++) {
        if (k != i && (state_of(v, k) & LVIS_SELECTED)) { set_state(v, k, 0, LVIS_SELECTED); if (v->dead) return; }
    }
    if (valid(v, i)) set_state(v, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
}
void select_range(listview *v, int a, int b)
{
    if (a > b) std::swap(a, b);
    if (owner_data(v)) {
        od_deselect_all(v);
        if (v->dead) return;
        int n = count(v);
        a = std::max(0, a); b = std::min(n - 1, b);
        if (a > b) return;
        if (a == b) { set_state(v, a, LVIS_SELECTED, LVIS_SELECTED); return; }
        od_apply_range(v, a, b, LVIS_SELECTED, LVIS_SELECTED);
        struct { NMHDR_ hdr; int iFrom, iTo; UINT uNewState, uOldState; } od = {};
        od.iFrom = a; od.iTo = b; od.uNewState = LVIS_SELECTED; od.uOldState = 0;
        lv_notify(v, &od, (UINT)-115 /* LVN_ODSTATECHANGED */);
        if (!v->dead) redraw(v);
        return;
    }
    for (int k = 0; k < count(v); k++) {
        UINT want = k >= a && k <= b ? LVIS_SELECTED : 0;
        if ((state_of(v, k) & LVIS_SELECTED) != want) { set_state(v, k, want, LVIS_SELECTED); if (v->dead) return; }
    }
}
int selected_count(listview *v)
{
    if (owner_data(v)) {
        int n = 0;
        for (auto it = v->od_state.begin(); it != v->od_state.end(); ++it)
            if (it->second & LVIS_SELECTED) n += od_run_end(v, it) - it->first;
        return n;
    }
    int n = 0; for (int k = 0; k < count(v); k++) if (v->items[(size_t)k].state & LVIS_SELECTED) n++; return n;
}
/* indices after an insertion at i (+1) or a deletion at i (-1) */
void shift_index(int &x, int i, int d) { if (x < 0) return; if (d > 0 && x >= i) x++; else if (d < 0) { if (x == i) x = -1; else if (x > i) x--; } }

/* ------------------------------------------------------------------ items */

size_t lv_item_bytes(UINT mask, bool v6, bool for_get)
{
    size_t need = offsetof(LVITEMW_, iSubItem) + sizeof(int);
    if (mask & LVIF_STATE) need = std::max(need, offsetof(LVITEMW_, stateMask) + sizeof(UINT));
    if (mask & LVIF_TEXT) need = std::max(need, for_get ? (offsetof(LVITEMW_, cchTextMax) + sizeof(int))
                                                        : (offsetof(LVITEMW_, pszText) + sizeof(void *)));
    if (mask & LVIF_IMAGE) need = std::max(need, offsetof(LVITEMW_, iImage) + sizeof(int));
    if (mask & LVIF_PARAM) need = std::max(need, offsetof(LVITEMW_, lParam) + sizeof(LPARAM));
    if (mask & LVIF_INDENT) need = std::max(need, offsetof(LVITEMW_, iIndent) + sizeof(int));
    if (v6 && (mask & LVIF_GROUPID)) need = std::max(need, offsetof(LVITEMW_, iGroupId) + sizeof(int));
    return need;
}
bool lv_read_item(const LVITEMW_ *li, bool v6, LVITEMW_ *out)
{
    UINT mask = 0;
    if (!li || !tt_peek_u32(&li->mask, &mask)) return false;
    size_t need = lv_item_bytes(mask, v6, false);
    *out = {};
    if (!tt_mem_readable(li, need) || !tt_peek_copy(out, li, need)) return false;
    out->mask = mask;
    return true;
}
size_t lv_col_bytes(UINT mask, bool v6, bool for_get)
{
    size_t need = sizeof(UINT);
    if (mask & LVCF_FMT) need = std::max(need, offsetof(LVCOLUMNW_, fmt) + sizeof(int));
    if (mask & LVCF_WIDTH) need = std::max(need, offsetof(LVCOLUMNW_, cx) + sizeof(int));
    if (mask & LVCF_TEXT) need = std::max(need, for_get ? (offsetof(LVCOLUMNW_, cchTextMax) + sizeof(int))
                                                        : (offsetof(LVCOLUMNW_, pszText) + sizeof(void *)));
    if (mask & LVCF_SUBITEM) need = std::max(need, offsetof(LVCOLUMNW_, iSubItem) + sizeof(int));
    if (mask & LVCF_IMAGE) need = std::max(need, offsetof(LVCOLUMNW_, iImage) + sizeof(int));
    if (mask & LVCF_ORDER) need = std::max(need, offsetof(LVCOLUMNW_, iOrder) + sizeof(int));
    if (v6 && (mask & LVCF_MINWIDTH)) need = std::max(need, offsetof(LVCOLUMNW_, cxMin) + sizeof(int));
    if (v6 && (mask & LVCF_DEFAULTWIDTH)) need = std::max(need, offsetof(LVCOLUMNW_, cxDefault) + sizeof(int));
    if (v6 && (mask & LVCF_IDEALWIDTH)) need = std::max(need, offsetof(LVCOLUMNW_, cxIdeal) + sizeof(int));
    return need;
}
bool lv_read_col(const LVCOLUMNW_ *lc, bool v6, LVCOLUMNW_ *out)
{
    UINT mask = 0;
    if (!lc || !tt_peek_u32(&lc->mask, &mask)) return false;
    size_t need = lv_col_bytes(mask, v6, false);
    *out = {};
    if (!tt_mem_readable(lc, need) || !tt_peek_copy(out, lc, need)) return false;
    out->mask = mask;
    return true;
}

void apply_item(listview *v, lv_item &it, const LVITEMW_ *li, bool ansi)
{
    if (li->mask & LVIF_TEXT) { it.cb = li->pszText == LPSTR_TEXTCALLBACK_; it.text = lv_text_in(li->pszText, ansi); }
    if (li->mask & LVIF_IMAGE) it.image = li->iImage;
    if (li->mask & LVIF_PARAM) it.lparam = li->lParam;
    if (li->mask & LVIF_INDENT) it.indent = li->iIndent;
    if (li->mask & LVIF_STATE) it.state = (it.state & ~li->stateMask) | (li->state & li->stateMask);
    (void)v;
}
int insert_item(listview *v, const LVITEMW_ *li_in, bool ansi)
{
    LVITEMW_ snap{};
    if (!lv_read_item(li_in, v->v6, &snap) || snap.iSubItem || snap.iItem < 0) return -1;
    const LVITEMW_ *li = &snap;
    if (owner_data(v)) {
        int n = v->od_count;
        int at = li->iItem > n ? n : li->iItem;
        UINT ist = (v->ex & LVS_EX_CHECKBOXES) ? 0x1000u : 0u;
        if (n == 0 || v->od_state.empty()) {
            v->od_state.clear();
            v->od_state[0] = ist;
            v->od_count = 1;
        } else if (at == n) {
            if (v->od_state.rbegin()->second != ist) v->od_state[n] = ist;
            v->od_count = n + 1;
        } else {
            od_split(v, at);
            for (auto it = v->od_state.end(); it != v->od_state.begin(); ) {
                --it;
                if (it->first < at) break;
                auto next_it = std::next(it);
                auto nh = v->od_state.extract(it);
                nh.key() += 1;
                it = v->od_state.insert(next_it, std::move(nh));
            }
            auto next = v->od_state.lower_bound(at);
            bool same_prev = (next != v->od_state.begin() && std::prev(next)->second == ist);
            bool same_next = (next != v->od_state.end() && next->second == ist);
            if (same_prev && same_next) {
                v->od_state.erase(next);
            } else if (!same_prev && same_next) {
                auto next_it = std::next(next);
                auto nh = v->od_state.extract(next);
                nh.key() = at;
                v->od_state.insert(next_it, std::move(nh));
            } else if (!same_prev && !same_next) {
                v->od_state.emplace_hint(next, at, ist);
            }
            v->od_count = n + 1;
        }
        v->cached_list_cx = -1;
        shift_index(v->focus, at, 1); shift_index(v->mark, at, 1); shift_index(v->hot, at, 1);
        if ((li->mask & LVIF_STATE) && (li->state & li->stateMask)) {
            set_state(v, at, li->state, li->stateMask);
            if (v->dead) return at;
        }
        NMLISTVIEW_ nm = {}; nm.iItem = at;
        lv_notify(v, &nm, LVN_INSERTITEM);
        if (!v->dead) { update_scroll(v); redraw(v); }
        return at;
    }
    lv_item it;
    if (v->ex & LVS_EX_CHECKBOXES) it.state = 0x1000;   /* unchecked */
    UINT st = 0;
    bool has_state = false;
    LVITEMW_ copy = copy_base_lvitem(li);
    if (copy.mask & LVIF_STATE) { st = copy.state; has_state = true; copy.mask &= ~LVIF_STATE; }
    apply_item(v, it, &copy, ansi);
    if (v->v6 && (li->mask & LVIF_GROUPID)) {   /* read only with the flag: older LVITEMs end before iGroupId */
        it.group = li->iGroupId;
        if (it.group != I_GROUPIDNONE && it.group != I_GROUPIDCALLBACK && group_index(v, it.group) < 0) return -1;   /* Win11: no such group */
    }
    if (has_state) {
        UINT non_sel = st & ~(UINT)(LVIS_FOCUSED | LVIS_SELECTED);
        if (v->ex & LVS_EX_CHECKBOXES) non_sel &= ~(UINT)LVIS_STATEIMAGEMASK;   /* LVS_EX_CHECKBOXES forces 0x1000 on insert */
        if (non_sel & LVIS_STATEIMAGEMASK) it.state = (it.state & ~LVIS_STATEIMAGEMASK) | non_sel;
        else it.state |= non_sel;
    }
    int n = (int)v->items.size(), at = li->iItem > n ? n : li->iItem;
    DWORD s = lv_style(v);
    if ((s & (LVS_SORTASCENDING | LVS_SORTDESCENDING)) && !it.cb) {   /* sorted lists place by text */
        bool desc = s & LVS_SORTDESCENDING;
        auto pos = std::upper_bound(v->items.begin(), v->items.end(), it.text,
            [&](const std::u16string &val, const lv_item &elem) {
                int c = ci_compare(val, elem.text);
                return desc ? c > 0 : c < 0;
            });
        at = (int)(pos - v->items.begin());
    }
    it.id = v->next_item_id++;
    bool it_cb = it.cb;
    LPARAM it_lp = it.lparam;
    v->items.insert(v->items.begin() + at, std::move(it));
    v->gl_dirty = true; v->group_items_dirty = true;
    if (v->cached_list_cx == -2) v->cached_list_cx = -1;   /* inserted while list_col_width measures */
    if (v->cached_list_cx >= 0) {
        int vw = view(v);
        if (!v->redraw || (vw != LV_LIST && vw != LV_SMALLICON) || it_cb || (at < 2000 && v->items.size() > 2000)) v->cached_list_cx = -1;
        else if (at < 2000) {
            int min_w = std::max(6 * lv_font_height(v) + 12, 100);
            int cw = std::max(string_width(v->hwnd, v->font, v->items[(size_t)at].text) + small_w(v) + state_w(v) + 12, min_w);
            if (cw > v->cached_list_cx) v->cached_list_cx = cw;
        }
    }
    shift_index(v->focus, at, 1); shift_index(v->mark, at, 1); shift_index(v->hot, at, 1);
    if (has_state && (st & (LVIS_SELECTED | LVIS_FOCUSED))) {
        set_state(v, at, st, st & (LVIS_SELECTED | LVIS_FOCUSED));
        if (v->dead) return at;
    }
    NMLISTVIEW_ nm = {}; nm.iItem = at; nm.lParam = it_lp;
    lv_notify(v, &nm, LVN_INSERTITEM);
    if (v->dead) return at;
    hd_winevent(v->hwnd, 0x8000 /* EVENT_OBJECT_CREATE */, at + 1);
    if (!grouped(v) && (view(v) == LV_LIST || (v->any_placed && (view(v) == LV_ICON || view(v) == LV_SMALLICON)))) v->scroll_dirty = true;
    else update_scroll(v);
    redraw(v);
    return at;
}
bool delete_item(listview *v, int i)
{
    if (!valid(v, i)) return false;
    bool was_focused = (v->focus == i) || ((state_of(v, i) & LVIS_FOCUSED) != 0);
    set_state(v, i, 0, LVIS_SELECTED | LVIS_FOCUSED);
    if (v->dead || !valid(v, i)) return false;
    state_set(v, i, state_of(v, i) & ~(UINT)LVIS_FOCUSED);
    NMLISTVIEW_ nm = {}; nm.iItem = i; nm.lParam = owner_data(v) ? 0 : v->items[(size_t)i].lparam;
    lv_notify(v, &nm, LVN_DELETEITEM);
    if (v->dead || !valid(v, i)) return false;
    if (owner_data(v)) {
        if (v->od_count <= 1) {
            v->od_state.clear();
            v->od_count = 0;
        } else {
            od_split(v, i);
            if (i + 1 < v->od_count) od_split(v, i + 1);
            auto it = v->od_state.find(i);
            if (it != v->od_state.end()) it = v->od_state.erase(it);
            else it = v->od_state.lower_bound(i);
            if (it != v->od_state.begin() && it != v->od_state.end() && std::prev(it)->second == it->second)
                it = v->od_state.erase(it);
            while (it != v->od_state.end()) {
                auto next_it = std::next(it);
                auto nh = v->od_state.extract(it);
                nh.key() -= 1;
                v->od_state.insert(next_it, std::move(nh));
                it = next_it;
            }
            v->od_count--;
        }
    }
    else v->items.erase(v->items.begin() + i);
    v->cached_list_cx = -1; v->gl_dirty = true; v->group_items_dirty = true;
    shift_index(v->focus, i, -1); shift_index(v->mark, i, -1); shift_index(v->hot, i, -1);
    if (was_focused && count(v) > 0 && v->focus < 0) {
        int nf = i < count(v) ? i : count(v) - 1;
        set_state(v, nf, LVIS_FOCUSED, LVIS_FOCUSED);
        if (v->dead) return true;
    }
    hd_winevent(v->hwnd, 0x8001 /* EVENT_OBJECT_DESTROY */, i + 1);
    update_scroll(v);
    redraw(v);
    return true;
}
bool delete_all(listview *v, bool in_ncdestroy = false)
{
    NMLISTVIEW_ nm = {}; nm.iItem = -1;
    bool quiet = lv_notify(v, &nm, LVN_DELETEALLITEMS) != 0;
    if (!in_ncdestroy && v->dead) return true;
    if (!quiet && !owner_data(v)) {
        for (int i = (int)v->items.size(); i-- > 0; ) {   /* the last first; what the handler adds is not visited (Windows 11, sweep173 list.*) */
            if (i >= (int)v->items.size()) continue;   /* the handler deleted items */
            NMLISTVIEW_ d = {}; d.iItem = i; d.lParam = v->items[(size_t)i].lparam;
            lv_notify(v, &d, LVN_DELETEITEM);
            if (!in_ncdestroy && v->dead) return true;
        }
    }
    v->items.clear(); v->od_state.clear(); v->od_count = 0;
    v->cached_list_cx = -1; v->gl_dirty = true; v->group_items_dirty = true; v->any_placed = false;
    v->focus = v->mark = v->hot = -1; v->top = 0; v->xoff = v->yoff = 0;
    if (!in_ncdestroy && !v->dead) {
        hd_winevent(v->hwnd, 0x8004 /* EVENT_OBJECT_REORDER */, 0);
        if (!v->dead) hd_winevent(v->hwnd, 0x8001 /* EVENT_OBJECT_DESTROY */, 0);
        if (!v->dead) hd_winevent(v->hwnd, 0x8000 /* EVENT_OBJECT_CREATE */, 0);
    }
    if (!v->dead) {
        update_scroll(v);
        redraw(v);
    }
    return true;
}
bool get_item(listview *v, LVITEMW_ *li, bool ansi)
{
    UINT mask = 0;
    if (!li || !tt_peek_u32(&li->mask, &mask)) return false;
    size_t need = lv_item_bytes(mask, v->v6, true);
    if (!tt_mem_writable(li, need)) return false;
    LVITEMW_ snap{};
    if (!tt_peek_copy(&snap, li, need) || !valid(v, snap.iItem)) return false;
    snap.mask = mask;
    int i = snap.iItem, sub = snap.iSubItem;
    if (sub < 0) return false;
    if (snap.mask & LVIF_TEXT) {
        bool is_cb = owner_data(v) || (sub == 0 ? v->items[(size_t)i].cb
                                                : ((size_t)sub <= v->items[(size_t)i].subs.size()
                                                       ? v->items[(size_t)i].subs[(size_t)(sub - 1)].cb
                                                       : ((size_t)sub < v->cols.size())));
        if ((snap.mask & LVIF_NORECOMPUTE) && is_cb) {
            li->pszText = LPSTR_TEXTCALLBACK_;
        } else {
            std::u16string t;
            if (!owner_data(v) && sub > 0 && (size_t)sub > v->items[(size_t)i].subs.size() && (size_t)sub < v->cols.size())
                dispinfo(v, i, sub, LVIF_TEXT, &t, nullptr, nullptr, nullptr);
            else
                t = item_text(v, i, sub);
            if (snap.pszText && snap.cchTextMax == 0) {
                if (tt_mem_writable(snap.pszText, ansi ? 1 : 2)) {
                    if (ansi) *(char *)snap.pszText = 0; else *(WCHAR *)snap.pszText = 0;
                }
            } else {
                lv_text_out(t, snap.pszText, snap.cchTextMax, ansi);
            }
            if (v->dead || !valid(v, i)) return false;
        }
    }
    if ((snap.mask & LVIF_IMAGE) && (sub == 0 || (v->ex & LVS_EX_SUBITEMIMAGES))) {   /* else iImage stays the caller's */
        li->iImage = item_image(v, i, sub);
        if (v->dead || !valid(v, i)) return false;
    }
    if (snap.mask & LVIF_PARAM) li->lParam = owner_data(v) ? 0 : v->items[(size_t)i].lparam;
    if (snap.mask & LVIF_STATE) {
        UINT ask = v->cbmask & snap.stateMask;
        UINT st = 0;
        if (sub == 0) st = state_of(v, i);
        else if (!owner_data(v) && (size_t)sub <= v->items[(size_t)i].subs.size()) st = v->items[(size_t)i].subs[(size_t)(sub - 1)].state;
        if (ask) {
            UINT cs = 0;
            dispinfo(v, i, sub, LVIF_STATE, nullptr, nullptr, &cs, nullptr, nullptr, ask);
            if (v->dead || !valid(v, i)) return false;
            st = (st & ~ask) | (cs & ask);
        }
        li->state = st & snap.stateMask;
    }
    if (sub == 0 && (snap.mask & LVIF_INDENT)) {
        int ind = owner_data(v) ? 0 : v->items[(size_t)i].indent;
        if (ind == -1 /* I_INDENTCALLBACK */) {
            dispinfo(v, i, 0, LVIF_INDENT, nullptr, nullptr, nullptr, &ind);
            if (v->dead || !valid(v, i)) return false;
        }
        li->iIndent = ind;
    }
    if (v->v6 && (snap.mask & LVIF_GROUPID)) li->iGroupId = owner_data(v) ? I_GROUPIDNONE : v->items[(size_t)i].group;
    return true;
}
bool set_item(listview *v, const LVITEMW_ *li_in, bool ansi)
{
    LVITEMW_ snap{};
    if (!lv_read_item(li_in, v->v6, &snap) || !valid(v, snap.iItem)) return false;
    const LVITEMW_ *li = &snap;
    if (owner_data(v)) return false;   /* LVM_SETITEM / LVM_SETITEMTEXT unsupported on LVS_OWNERDATA */
    int i = li->iItem, sub = li->iSubItem;
    if (sub < 0 || (sub > 0 && (size_t)sub >= v->cols.size())) return false;
    lv_item &it = v->items[(size_t)i];
    if (sub > 0) {
        if (li->mask & (LVIF_PARAM | LVIF_INDENT)) return false;
        if (it.subs.size() < (size_t)sub) it.subs.resize((size_t)sub);
        lv_sub &s = it.subs[(size_t)sub - 1];
        if (li->mask & LVIF_TEXT) { s.cb = li->pszText == LPSTR_TEXTCALLBACK_; s.text = lv_text_in(li->pszText, ansi); }
        if (li->mask & LVIF_IMAGE) s.image = li->iImage;
        if (li->mask & LVIF_STATE) s.state = (s.state & ~li->stateMask) | (li->state & li->stateMask);
        redraw(v);
        return true;
    }
    UINT changed = 0;
    if ((li->mask & LVIF_TEXT) && (li->pszText == LPSTR_TEXTCALLBACK_ || it.cb || lv_text_in(li->pszText, ansi) != it.text)) changed |= LVIF_TEXT;
    if ((li->mask & LVIF_IMAGE) && li->iImage != it.image) changed |= LVIF_IMAGE;
    if ((li->mask & LVIF_PARAM) && li->lParam != it.lparam) changed |= LVIF_PARAM;
    if ((li->mask & LVIF_INDENT) && li->iIndent != it.indent) changed |= LVIF_INDENT;
    if (changed) {
        NMLISTVIEW_ nm = {}; nm.iItem = i; nm.uChanged = changed; nm.lParam = it.lparam;
        if (!owner_data(v) && lv_notify(v, &nm, LVN_ITEMCHANGING)) return false;
        if (v->dead || !valid(v, i)) return false;
        LVITEMW_ c = copy_base_lvitem(li); c.mask &= ~(UINT)LVIF_STATE;
        apply_item(v, v->items[(size_t)i], &c, ansi);
        if (changed & LVIF_TEXT) {
            v->cached_list_cx = -1;
            if (view(v) == LV_LIST || view(v) == LV_SMALLICON) update_scroll(v);
            if (v->dead || !valid(v, i)) return true;
        }
        nm.lParam = v->items[(size_t)i].lparam;
        lv_notify(v, &nm, LVN_ITEMCHANGED);
        if (v->dead) return true;
    }
    /* Win11 ignores a group that does not exist (and I_GROUPIDCALLBACK) here and still returns TRUE */
    if (v->v6 && (li->mask & LVIF_GROUPID) && valid(v, i) && v->items[(size_t)i].group != li->iGroupId
        && (li->iGroupId == I_GROUPIDNONE || group_index(v, li->iGroupId) >= 0)) {
        v->items[(size_t)i].group = li->iGroupId; v->gl_dirty = true; v->group_items_dirty = true;
        if (grouped(v)) { update_scroll(v); if (v->dead) return true; }
    }
    if (li->mask & LVIF_STATE) { set_state(v, i, li->state, li->stateMask); if (v->dead) return true; }
    redraw(v);
    return true;
}
int next_item(listview *v, int start, UINT flags)
{
    int n = count(v);
    UINT want = flags & 0xFF;
    auto ok = [&](UINT s) { return (!(want & 1) || (s & LVIS_FOCUSED)) && (!(want & 2) || (s & LVIS_SELECTED)) && (!(want & 4) || (s & LVIS_CUT)) && (!(want & 8) || (s & LVIS_DROPHILITED)); };
    int step = 1;
    if (flags & 0xF00) {   /* LVNI_ABOVE / BELOW / TOLEFT / TORIGHT: geometric neighbours */
        if (start < 0 || start >= n) return -1;
        RECT b = bounds(v, start);
        int best = -1, bestd = 0x7FFFFFFF;
        UINT s;
        for (int i = 0; !v->dead && state_at(v, i, &s); i++) {   /* bounds() can call the program, which deletes items */
            if (i == start || !ok(s)) continue;
            RECT r = bounds(v, i);
            if (r.bottom <= r.top) continue;   /* in a collapsed or hidden group */
            int dx = r.left - b.left, dy = r.top - b.top, d;
            bool x_overlap = (r.left == r.right && b.left == b.right) ? (r.left == b.left) : (r.right > b.left && r.left < b.right);
            bool y_overlap = (r.top == r.bottom && b.top == b.bottom) ? (r.top == b.top) : (r.bottom > b.top && r.top < b.bottom);
            if (flags & 0x100) { if (dy >= 0 || !x_overlap) continue; d = -dy; }
            else if (flags & 0x200) { if (dy <= 0 || !x_overlap) continue; d = dy; }
            else if (flags & 0x400) { if (dx >= 0 || !y_overlap) continue; d = -dx; }
            else { if (dx <= 0 || !y_overlap) continue; d = dx; }
            if (d < bestd) { bestd = d; best = i; }
        }
        return !v->dead && valid(v, best) ? best : -1;
    }
    if (start >= n) return -1;
    int first = start < 0 ? 0 : start + step;
    if (owner_data(v)) {
        if (first < 0 || first >= n || v->od_state.empty()) return -1;
        auto it = v->od_state.upper_bound(first);
        if (it != v->od_state.begin()) --it;
        for (; it != v->od_state.end(); ++it)
            if (ok(it->second)) return it->first < first ? first : it->first;
        return -1;
    }
    for (int i = first; i >= 0 && i < n; i += step) if (ok(state_of(v, i))) return i;
    return -1;
}

int find_item(listview *v, int start, const LVFINDINFOW_ *arg, bool ansi)
{
    if (!arg || !tt_mem_readable(arg, sizeof *arg)) return -1;
    const LVFINDINFOW_ own = *arg, *fi = &own;   /* LVN_GETDISPINFO below runs the program: its struct is read once */
    if (owner_data(v)) {
        NMLVFINDITEMW_ nm = {};
        nm.iStart = start;
        nm.lvfi = *fi;
        if (!(fi->flags & (0x2 | 0x4 | 0x8)))
            return (int)lv_notify(v, &nm, v->unicode_notify ? LVN_ODFINDITEMW : LVN_ODFINDITEMA);
        if (v->unicode_notify) {
            std::u16string ws = lv_text_in(fi->psz, ansi);
            size_t bytes = 0;
            if (!tt::checked_mul(ws.size() + 1u, sizeof(WCHAR), &bytes)) return -1;
            WCHAR *gw = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (!gw) return -1;
            tt::UnwindUndo gw_u(gw, tt_heap_free);
            memcpy(gw, ws.c_str(), bytes);
            nm.lvfi.psz = gw;
            int r = (int)lv_notify(v, &nm, LVN_ODFINDITEMW);
            gw_u.end();
            tt_heap_free(gw);
            return r;
        }
        std::u16string ws = lv_text_in(fi->psz, ansi);
        tt::A8 conv((const WCHAR *)ws.c_str());
        const char *as = conv.c_str() ? conv.c_str() : "";
        size_t bytes = strlen(as) + 1u;
        char *ga = static_cast<char *>(tt_heap_alloc(bytes, false));
        if (!ga) return -1;
        tt::UnwindUndo ga_u(ga, tt_heap_free);
        memcpy(ga, as, bytes);
        nm.lvfi.psz = ga;
        int r = (int)lv_notify(v, &nm, LVN_ODFINDITEMA);
        ga_u.end();
        tt_heap_free(ga);
        return r;
    }
    int n = count(v);
    if (start < -1) start = -1;
    if (start >= n) return -1;
    bool by_text = (fi->flags & (0x2 | 0x4 | 0x8)) != 0;
    bool prefix = (fi->flags & (0x4 | 0x8)) != 0;
    tt::Box<std::u16string> sb;
    if (!sb) return -1;
    if (by_text) *sb = lv_text_in(fi->psz, ansi);
    for (int k = 0; k < n; k++) {
        int i = start + 1 + k;
        if (i >= n) { if (!(fi->flags & 0x20 /* LVFI_WRAP */)) break; i -= n; }
        if (fi->flags & 0x1 /* LVFI_PARAM */) { if (v->items[(size_t)i].lparam == fi->lParam) return i; continue; }
        if (by_text) {
            if (v->dead || !valid(v, i)) return -1;
            std::u16string t = item_text(v, i, 0);
            if (v->dead) return -1;
            if (prefix ? ci_prefix(t, *sb) : ci_compare(t, *sb) == 0) return i;
        }
    }
    return -1;
}

/* a header notification to the parent; an ANSI parent gets HDN_*A and ANSI item text in the very struct (Windows
 * converts in place and restores the text pointer afterwards) */
LRESULT forward_header(listview *v, NMHEADER_ *nh)
{
    HWND p = notify_target(v->hwnd);
    if (!p) return 0;
    int code = (int)nh->hdr.code;
    if (v->unicode_notify || code > -320 || code < -328) return send(p, 0x004E, nh->hdr.idFrom, (LPARAM)nh);
    HDITEMW_ *it = nh->pitem;
    if (it && tt_mem_writable(it, offsetof(HDITEMW_, hbm)) && (it->mask & HDI_TEXT) && it->pszText && it->pszText != LPSTR_TEXTCALLBACK_) {
        void *wtext = it->pszText;
        tt::A8 conv((const WCHAR *)wtext);
        if (conv.c_str()) {
            size_t alen = strlen(conv.c_str()) + 1u;
            if (char *abuf = static_cast<char *>(tt_heap_alloc(alen, false))) {
                memcpy(abuf, conv.c_str(), alen);
                tt::UnwindUndo u(abuf, tt_heap_free);
                it->pszText = abuf;
                nh->hdr.code = (UINT)(code + 20);
                LRESULT r = send(p, 0x004E, nh->hdr.idFrom, (LPARAM)nh);
                it->pszText = wtext;
                u.end();
                tt_heap_free(abuf);
                return r;
            }
        }
    }
    nh->hdr.code = (UINT)(code + 20);
    return send(p, 0x004E, nh->hdr.idFrom, (LPARAM)nh);
}
LRESULT lv_send_hditem(HWND header, UINT msg, WPARAM wp, HDITEMW_ hi, const std::u16string *text)
{
    WCHAR *g_txt = nullptr;
    if (text && (hi.mask & HDI_TEXT)) {
        size_t bytes = 0;
        if (!tt::checked_mul(text->size() + 1u, sizeof(WCHAR), &bytes)) return 0;
        g_txt = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
        if (!g_txt) return 0;
        memcpy(g_txt, text->c_str(), bytes);
        hi.pszText = g_txt;
    }
    tt::UnwindUndo txt_u(g_txt, tt_heap_free);
    LRESULT r = send_struct(header, msg, wp, &hi);
    txt_u.end();
    if (g_txt) tt_heap_free(g_txt);
    return r;
}
void ensure_header(listview *v)
{
    if (v->header || v->dead) return;
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    DWORD hs = 0x40000000 /* WS_CHILD */ | 0x40 /* HDS_DRAGDROP */ | 0x80 /* HDS_FULLDRAG */ | ((lv_style(v) & 0x8000 /* LVS_NOSORTHEADER */) ? 0 : 0x2 /* HDS_BUTTONS */);
    v->header = CreateWindowExW_(0, (const WCHAR *)u"SysHeader32", nullptr, hs, 0, 0, 0, 0, v->hwnd, nullptr, nullptr, nullptr);
    if (!v->header || v->dead) return;
    send(v->header, 0x2005 /* CCM_SETUNICODEFORMAT */, TRUE, 0);   /* the header talks Unicode to us; forward_header converts */
    send(v->header, 0x0030, (WPARAM)(v->font ? v->font : default_font()), 0);
    if (v->il[1]) send(v->header, 0x1208 /* HDM_SETIMAGELIST */, 0, (LPARAM)v->il[1]);
    for (size_t k = 0; k < v->cols.size() && !v->dead; k++) {
        const lv_col c = v->cols[k];   /* the header is the program's to subclass: it can delete the column */
        HDITEMW_ hi = {}; hi.mask = HDI_WIDTH | HDI_TEXT | HDI_FORMAT; hi.cxy = c.cx; hi.fmt = HDF_STRING | (c.fmt & 3);
        lv_send_hditem(v->header, 0x120A /* HDM_INSERTITEMW */, (WPARAM)k, hi, &c.text);
    }
    if (!v->dead) layout_header(v);
}

/* ------------------------------------------------------------------ columns */

/* Version 5.82, a program without a manifest: these messages do not exist, and the group of an item and the three widths
 * after iOrder are ignored (Windows 11 26100, this suite's tests on it and sweep173 list.v5.*) */
bool only_v6(UINT m)
{
    /* not recorded, they answer as in version 6: LVM_GETGROUPINFO, _SETGROUPMETRICS, _ENABLEGROUPVIEW, _INSERTGROUPSORTED, _ISGROUPVIEWENABLED, _MAPIDTOINDEX */
    if (m == 0x1095 || m == 0x109B || m == 0x109D || m == 0x109F) return false;
    return m == 0x105C || m == 0x105D || m == 0x1062 || (m >= 0x1091 && m <= 0x10A1) /* groups */ || m == 0x10B4 || m == 0x10B6 || m == 0x10D3;
}

int insert_column(listview *v, int at, const LVCOLUMNW_ *lc_in, bool ansi)
{
    LVCOLUMNW_ snap{};
    if (!lv_read_col(lc_in, v->v6, &snap) || at < 0) return -1;
    const LVCOLUMNW_ *lc = &snap;
    if (at > (int)v->cols.size()) at = (int)v->cols.size();
    bool had_header = v->header != nullptr;
    lv_col c;
    if (lc->mask & LVCF_FMT) c.fmt = lc->fmt;
    if (lc->mask & LVCF_WIDTH) c.cx = lc->cx < 0 ? 0 : lc->cx;
    if (lc->mask & LVCF_TEXT) c.text = lv_text_in(lc->pszText, ansi);
    if (lc->mask & LVCF_IMAGE) c.image = lc->iImage;
    if (v->v6 && (lc->mask & LVCF_MINWIDTH)) c.cx_min = lc->cxMin;
    if (v->v6 && (lc->mask & LVCF_DEFAULTWIDTH)) c.cx_default = lc->cxDefault;
    if (v->v6 && (lc->mask & LVCF_IDEALWIDTH)) c.cx_ideal = lc->cxIdeal;
    c.sub = (lc->mask & LVCF_SUBITEM) ? lc->iSubItem : at;
    if (at == 0) c.fmt &= ~3;   /* the first column is always left-aligned */
    v->cols.insert(v->cols.begin() + at, c);
    if (at > 0) for (lv_item &it : v->items) if (it.subs.size() >= (size_t)at) it.subs.insert(it.subs.begin() + (at - 1), lv_sub());
    if (!had_header) {
        ensure_header(v);
        if (v->dead) return at;
    } else if (v->header) {
        HDITEMW_ hi = {}; hi.mask = HDI_WIDTH | HDI_TEXT | HDI_FORMAT; hi.cxy = c.cx; hi.fmt = HDF_STRING | (c.fmt & 3);
        if (lc->mask & LVCF_ORDER) { hi.mask |= HDI_ORDER; hi.iOrder = lc->iOrder; }
        lv_send_hditem(v->header, 0x120A /* HDM_INSERTITEMW */, (WPARAM)at, hi, &c.text);
        if (v->dead) return at;
    }
    update_scroll(v); redraw(v);
    return at;
}
bool get_column(listview *v, int i, LVCOLUMNW_ *lc, bool ansi)
{
    UINT mask = 0;
    if (!lc || i < 0 || i >= (int)v->cols.size() || !tt_peek_u32(&lc->mask, &mask)) return false;
    size_t need = lv_col_bytes(mask, v->v6, true);
    if (!tt_mem_writable(lc, need)) return false;
    LVCOLUMNW_ snap{};
    if (!tt_peek_copy(&snap, lc, need)) return false;
    snap.mask = mask;
    lv_col &c = v->cols[(size_t)i];
    if (snap.mask & LVCF_FMT) lc->fmt = c.fmt;
    if (snap.mask & LVCF_WIDTH) lc->cx = c.cx;
    if (snap.mask & LVCF_TEXT) lv_text_out(c.text, snap.pszText, snap.cchTextMax, ansi);
    if (snap.mask & LVCF_SUBITEM) lc->iSubItem = c.sub;
    if (snap.mask & LVCF_IMAGE) lc->iImage = c.image;
    if (v->v6 && (snap.mask & LVCF_MINWIDTH)) lc->cxMin = c.cx_min;
    if (v->v6 && (snap.mask & LVCF_DEFAULTWIDTH)) lc->cxDefault = c.cx_default;
    if (v->v6 && (snap.mask & LVCF_IDEALWIDTH)) lc->cxIdeal = c.cx_ideal;
    /* last: asks the header, and c may be gone afterwards */
    if (snap.mask & LVCF_ORDER) { std::vector<int> o = col_order(v); lc->iOrder = (int)(std::find(o.begin(), o.end(), i) - o.begin()); }
    return true;
}
bool set_column(listview *v, int i, const LVCOLUMNW_ *lc_in, bool ansi, bool quiet = true)
{
    LVCOLUMNW_ snap{};
    if (i < 0 || i >= (int)v->cols.size() || !lv_read_col(lc_in, v->v6, &snap)) return false;
    const LVCOLUMNW_ *lc = &snap;
    lv_col &c = v->cols[(size_t)i];
    HDITEMW_ hi = {};
    if (lc->mask & LVCF_FMT) { c.fmt = i == 0 ? (lc->fmt & ~3) : lc->fmt; hi.mask |= HDI_FORMAT; hi.fmt = HDF_STRING | (c.fmt & 3); }
    int new_cx = -1;
    if (lc->mask & LVCF_WIDTH) { new_cx = lc->cx < 0 ? 0 : lc->cx; hi.mask |= HDI_WIDTH; hi.cxy = new_cx; if (!v->header) c.cx = new_cx; }
    std::u16string text;   /* the header's message shows it, not c.text: a header notification can set the column again */
    if (lc->mask & LVCF_TEXT) { c.text = text = lv_text_in(lc->pszText, ansi); hi.mask |= HDI_TEXT; }
    if (lc->mask & LVCF_SUBITEM) c.sub = lc->iSubItem;
    if (lc->mask & LVCF_IMAGE) c.image = lc->iImage;
    if (v->v6 && (lc->mask & LVCF_MINWIDTH)) c.cx_min = lc->cxMin;
    if (v->v6 && (lc->mask & LVCF_DEFAULTWIDTH)) c.cx_default = lc->cxDefault;
    if (v->v6 && (lc->mask & LVCF_IDEALWIDTH)) c.cx_ideal = lc->cxIdeal;
    if (v->header && hi.mask) {
        static_assert(alignof(listview) >= 2, "listview alignment for tagged UnwindUndo");
        bool prev = false;   /* LVM_SETCOLUMN from a header notification nests */
        tt::UnwindUndo q_undo([&]() -> void * {
            prev = v->hdr_quiet;
            return (void *)((uintptr_t)v | (prev ? 1u : 0u));
        }, [](void *p) {
            auto u = (uintptr_t)p;
            ((listview *)(u & ~(uintptr_t)1u))->hdr_quiet = (u & 1u) != 0;
        });
        v->hdr_quiet = quiet;
        lv_send_hditem(v->header, 0x120C /* HDM_SETITEMW */, (WPARAM)i, hi, (hi.mask & HDI_TEXT) ? &text : nullptr);
        q_undo.back();
        q_undo.end();
        v->hdr_quiet = prev;
        if (v->dead) return true;
        if (new_cx >= 0 && i < (int)v->cols.size()) v->cols[(size_t)i].cx = new_cx;
    }
    update_scroll(v); redraw(v);
    return true;
}
bool set_column_width(listview *v, int i, int cx, bool quiet = true)
{
    if (view(v) == LV_LIST) { if (i != 0 || cx < 0) return false; v->list_cx = cx; update_scroll(v); redraw(v); return true; }
    if (view(v) != LV_REPORT || i < 0 || i >= (int)v->cols.size()) return false;
    if (cx == -1 || cx == -2) {   /* LVSCW_AUTOSIZE, LVSCW_AUTOSIZE_USEHEADER */
        int w = 0, n = count(v);
        window_dc d(v->hwnd, false);
        if (d.dc) {
            gdi g(d.dc);
            HANDLE of = g.select(v->font ? v->font : default_font());
            for (int k = 0; k < n; k++) {
                if (v->dead || !valid(v, k) || (i > 0 && (size_t)i >= v->cols.size())) break;
                int tw = g.width(item_text(v, k, i));
                if (v->dead) break;
                if (tw > w) w = tw;
            }
            if (v->dead || i >= (int)v->cols.size()) { g.select(of); return false; }
            w += 12 + (i == 0 ? small_w(v) + state_w(v) : 0);
            if (cx == -2) {
                int hw = g.width(v->cols[(size_t)i].text) + 12;
                if (hw > w) w = hw;
            }
            g.select(of);
        } else {
            w += 12 + (i == 0 ? small_w(v) + state_w(v) : 0);
        }
        if (cx == -2 && i == (int)v->cols.size() - 1) {   /* the last column fills the rest */
            RECT c; client_rect(v->hwnd, &c);
            int rest = c.right - (total_width(v) - v->cols[(size_t)i].cx);
            if (rest > w) w = rest;
        }
        cx = w;
    }
    if (cx < 0) cx = 0;
    LVCOLUMNW_ lc = {}; lc.mask = LVCF_WIDTH; lc.cx = cx;
    return set_column(v, i, &lc, false, quiet);
}

/* ------------------------------------------------------------------ painting */

COLORREF real(COLORREF c, int sys) { return c == CLR_DEFAULT_ ? syscolor(sys) : c; }
void draw_check(HDC dc, RECT r, bool on)
{
    int s = 13; RECT b = { r.left + (r.right - r.left - s) / 2, r.top + (r.bottom - r.top - s) / 2, 0, 0 }; b.right = b.left + s; b.bottom = b.top + s;
    gdi(dc).fctl(b, 4 /* DFC_BUTTON */, 0 /* DFCS_BUTTONCHECK */ | (on ? 0x400 /* DFCS_CHECKED */ : 0) | 0x4000 /* DFCS_FLAT */);
}
void paint_item(listview *v, HDC dc, int i, bool cd_items)
{
    gdi g(dc);
    UINT st = state_of(v, i);
    bool sel = (st & LVIS_SELECTED) && (v->focused || (lv_style(v) & LVS_SHOWSELALWAYS) || (st & LVIS_DROPHILITED));
    COLORREF fg = real(v->fg, COLOR_WINDOWTEXT), bk = v->textbk == CLR_DEFAULT_ ? CLR_NONE_ : v->textbk;
    NMLVCUSTOMDRAW_ cd = {};
    LRESULT r = 0;
    if (cd_items) {
        cd.nmcd.lItemlParam = owner_data(v) ? 0 : v->items[(size_t)i].lparam;   /* before bounds(): its LVN_GETDISPINFO may shrink the list */
        cd.nmcd.dwDrawStage = 0x10001 /* CDDS_ITEMPREPAINT */; cd.nmcd.hdc = dc; cd.nmcd.rc = bounds(v, i); cd.nmcd.dwItemSpec = (DWORD_PTR)i;
        cd.nmcd.uItemState = ((st & LVIS_SELECTED) ? 1 /* CDIS_SELECTED */ : 0) | ((st & LVIS_FOCUSED) && v->focused ? 0x10 /* CDIS_FOCUS */ : 0);
        if (v->dead || !valid(v, i)) return;
        cd.clrText = CLR_DEFAULT_; cd.clrTextBk = CLR_DEFAULT_;
        r = lv_notify(v, &cd, NM_CUSTOMDRAW);
        if (v->dead || !valid(v, i) || (r & 4 /* CDRF_SKIPDEFAULT */)) return;
        if (cd.clrText != CLR_DEFAULT_) fg = cd.clrText;
        if (cd.clrTextBk != CLR_DEFAULT_) bk = cd.clrTextBk;
        if (!(cd.nmcd.uItemState & 1)) sel = false;
    }
    bool full = view(v) == LV_REPORT && (v->ex & LVS_EX_FULLROWSELECT);
    HANDLE selbrush = sysbrush(v->focused ? COLOR_HIGHLIGHT : COLOR_BTNFACE);
    COLORREF selfg = syscolor(v->focused ? COLOR_HIGHLIGHTTEXT : COLOR_WINDOWTEXT);
    int ncols = view(v) == LV_REPORT ? (v->cols.empty() ? 1 : (int)v->cols.size()) : 1;
    bool sub_cd = cd_items && view(v) == LV_REPORT && !(lv_style(v) & 0x0400 /* LVS_OWNERDRAWFIXED */) && (r & 0x20 /* CDRF_NOTIFYSUBITEMDRAW */);
    for (int sub = 0; sub < ncols; sub++) {
        if (v->dead || !valid(v, i) || (sub > 0 && (size_t)sub >= v->cols.size())) return;
        COLORREF sfg = fg, sbk = bk;
        LRESULT rs = 0;
        if (sub_cd) {
            cd.nmcd.dwDrawStage = 0x30001 /* CDDS_SUBITEM | CDDS_ITEMPREPAINT */; cd.iSubItem = sub; cd.nmcd.rc = sub_rect(v, i, sub, 0);
            rs = lv_notify(v, &cd, NM_CUSTOMDRAW);
            if (v->dead || !valid(v, i) || (sub > 0 && (size_t)sub >= v->cols.size())) return;
            if (rs & 4) continue;
            if (cd.clrText != CLR_DEFAULT_) sfg = cd.clrText;
            if (cd.clrTextBk != CLR_DEFAULT_) sbk = cd.clrTextBk;
        }
        RECT cell = sub == 0 && view(v) != LV_REPORT ? bounds(v, i) : sub_rect(v, i, sub, 0);
        if (v->dead || !valid(v, i)) return;
        RECT lab = sub == 0 ? part(v, i, 2) : sub_rect(v, i, sub, 2);
        if (v->dead || !valid(v, i)) return;
        if (view(v) == LV_REPORT && sub == 0 && !v->cols.empty()) {
            col_span_t cs0 = col_span(v, 0);
            if (v->dead || !valid(v, i)) return;
            int l = cs0.left - v->xoff;
            cell.left = l; cell.right = l + cs0.width;
        }
        bool hl = sel && (sub == 0 || full);
        if (sbk != CLR_NONE_ && !hl && view(v) == LV_REPORT) g.fill_color(cell, sbk);
        if (sub == 0) {
            if (view(v) != LV_ICON && state_w(v)) {
                RECT sr = { part(v, i, 1).left - state_w(v), cell.top, part(v, i, 1).left, cell.bottom };
                int simg = (int)((st & LVIS_STATEIMAGEMASK) >> 12);
                if (v->il[2] && simg) il_draw(v->il[2], simg - 1, dc, sr.left, sr.top + (sr.bottom - sr.top - il_size(v->il[2]).cy) / 2, 0);
                else if ((v->ex & LVS_EX_CHECKBOXES) && simg) draw_check(dc, sr, simg == 2);
            }
            int img = item_image(v, i, 0);
            if (v->dead || !valid(v, i)) return;
            HANDLE il = view(v) == LV_ICON ? v->il[0] : v->il[1];
            RECT ir = part(v, i, 1);
            if (il && img >= 0) il_draw(il, img, dc, ir.left, ir.top + (ir.bottom - ir.top - il_size(il).cy) / 2, (sel ? 0x4 /* ILD_SELECTED */ : 0) | (st & LVIS_OVERLAYMASK));
        } else if ((v->ex & LVS_EX_SUBITEMIMAGES) && v->il[1]) {
            int img = item_image(v, i, sub);
            if (v->dead || !valid(v, i) || (size_t)sub >= v->cols.size()) return;
            RECT ir = sub_rect(v, i, sub, 1);
            if (v->il[1] && img >= 0) il_draw(v->il[1], img, dc, ir.left, ir.top + (ir.bottom - ir.top - il_size(v->il[1]).cy) / 2, 0);
        }
        int hl_left = (hl && full && sub == 0) ? part(v, i, 3).left : 0;
        if (v->dead || !valid(v, i) || (sub > 0 && (size_t)sub >= v->cols.size())) return;
        {
            std::u16string t = item_text(v, i, sub);
            if (v->dead || !valid(v, i) || (sub > 0 && (size_t)sub >= v->cols.size())) return;
            RECT tr = { lab.left + 2, lab.top, lab.right - 2, lab.bottom };
            if (sbk != CLR_NONE_ && !hl && view(v) != LV_REPORT) {
                RECT br = view(v) == LV_ICON ? lab : RECT{ lab.left, lab.top, std::min<int>(lab.right, tr.left + g.width(t) + 2), lab.bottom };
                g.fill_color(br, sbk);
            }
            if (hl) {
                RECT hr = full ? (sub == 0 ? RECT{ hl_left, cell.top, cell.right, cell.bottom } : cell) : RECT{ tr.left - 2, tr.top, tr.left + g.width(t) + 4, tr.bottom };
                if (!full && hr.right > lab.right) hr.right = lab.right;
                if (view(v) == LV_ICON) hr = lab;
                g.bg(syscolor(v->focused ? COLOR_HIGHLIGHT : COLOR_BTNFACE));
                g.fill(hr, selbrush);
            }
            g.fg(hl ? selfg : sfg);
            int om = g.mode(1);
            UINT al = 0x800 | 0x8000 /* DT_NOPREFIX | DT_END_ELLIPSIS */;
            if (view(v) == LV_ICON) al |= 0x1 | 0x10 /* DT_CENTER | DT_WORDBREAK */;
            else {
                al |= 0x4 | 0x20;   /* DT_VCENTER | DT_SINGLELINE */
                int fmt = view(v) == LV_REPORT && (size_t)sub < v->cols.size() ? v->cols[(size_t)sub].fmt & 3 : 0;
                if (fmt == 1) al |= 0x2; else if (fmt == 2) al |= 0x1;   /* LVCFMT_RIGHT, LVCFMT_CENTER */
            }
            g.text(t, tr, al);
            g.mode(om);
        }
        if (sub_cd && (rs & 0x10 /* CDRF_NOTIFYPOSTPAINT */)) {
            cd.nmcd.dwDrawStage = 0x30002 /* CDDS_SUBITEM | CDDS_ITEMPOSTPAINT */; cd.iSubItem = sub; cd.nmcd.rc = sub_rect(v, i, sub, 0);
            lv_notify(v, &cd, NM_CUSTOMDRAW);
            if (v->dead || !valid(v, i)) return;
        }
    }
    if ((st & LVIS_FOCUSED) && v->focused) {
        RECT fr = full ? RECT{ part(v, i, 3).left, bounds(v, i).top, bounds(v, i).right, bounds(v, i).bottom } : part(v, i, view(v) == LV_ICON ? 2 : 3);
        if (v->dead || !valid(v, i)) return;
        if (!full && view(v) != LV_ICON) {
            RECT l = part(v, i, 2);
            std::u16string ft = item_text(v, i, 0);
            if (v->dead || !valid(v, i)) return;
            int tw = g.width(ft) + 4;
            if (l.left + tw < l.right) fr.right = l.left + tw;
        }
        g.focus(fr);
    }
    if (cd_items && (r & 0x10 /* CDRF_NOTIFYPOSTPAINT */)) { cd.nmcd.dwDrawStage = 0x10002 /* CDDS_ITEMPOSTPAINT */; cd.iSubItem = 0; cd.nmcd.rc = bounds(v, i); lv_notify(v, &cd, NM_CUSTOMDRAW); }
}
/* group headers: the text in the header color (LVGMF_TEXTCOLOR) over a rule of the same color */
void paint_groups(listview *v, gdi &g, const RECT &c)
{
    COLORREF col = (v->gm.mask & LVGMF_TEXTCOLOR) ? v->gm.crHeader : syscolor(26 /* COLOR_HOTLIGHT */);
    int hh = group_header_h(v);
    const lv_layout &L = glayout(v);   /* once: the loop below only reads it */
    if (v->dead) return;
    int dy = header_height(v) - v->yoff, w = group_w(v);
    for (size_t k = 0; k < v->groups.size() && k < L.group.size(); k++) {
        const lv_group &gr = v->groups[k];
        RECT b = { -v->xoff, L.group[k].top + dy, w - v->xoff, L.group[k].top + dy + hh };
        if (L.group[k].bottom <= L.group[k].top || (gr.state & LVGS_NOHEADER) || b.bottom <= c.top || b.top >= c.bottom) continue;
        UINT al = 0x20 | 0x4 | 0x800 | 0x8000;   /* DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS */
        if (gr.align & 2 /* LVGA_HEADER_CENTER */) al |= 0x1; else if (gr.align & 4 /* LVGA_HEADER_RIGHT */) al |= 0x2;
        g.fg(col);
        g.text(gr.header, { b.left + 4, b.top, b.right - 4, b.bottom - 2 }, al);
        g.line(b.left + 4, b.bottom - 2, b.right - 4, b.bottom - 1, col);
    }
}
bool mark_rect(listview *v, RECT *out);
void paint(listview *v, HDC dc, bool erase_bk = true)
{
    gdi g(dc);
    RECT c; client_rect(v->hwnd, &c);
    c.top += header_height(v);   /* the header paints itself */
    if (erase_bk && v->bk != CLR_NONE_) g.fill_color(c, real(v->bk, COLOR_WINDOW));
    HANDLE of = g.select(v->font ? v->font : default_font());
    int old_bk_mode = g.mode(1 /* TRANSPARENT */);
    NMLVCUSTOMDRAW_ cd = {};
    cd.nmcd.dwDrawStage = 1 /* CDDS_PREPAINT */; cd.nmcd.hdc = dc; cd.nmcd.rc = c;
    LRESULT r = lv_notify(v, &cd, NM_CUSTOMDRAW);
    if (v->dead) { g.mode(old_bk_mode); g.select(of); return; }
    if (!(r & 4 /* CDRF_SKIPDEFAULT */)) {
        int n = count(v), first = 0, last = n;
        bool grp = grouped(v);
        std::vector<int> shown;   /* group view: only the rows in the client area */
        if (grp) {
            paint_groups(v, g, c);
            if (!v->dead) shown = gvisible(v, c.top, c.bottom);
            if (v->dead) { g.mode(old_bk_mode); g.select(of); return; }
            last = (int)shown.size();
        }
        else if (view(v) == LV_REPORT) { first = v->top; last = v->top + per_page(v) + 1; }
        else if (view(v) == LV_LIST) { int rows = rows_per_column(v); first = v->top * rows; last = first + per_page(v) + rows; }
        if (last > n) last = n;
        for (int k = first; k < last; k++) {
            int i = grp ? shown[(size_t)k] : k;
            if (v->dead || !valid(v, i)) break;
            RECT b = bounds(v, i);
            if (v->dead || !valid(v, i)) break;
            if (b.bottom <= c.top || b.top >= c.bottom || (grp && b.bottom <= b.top)) continue;
            if ((b.right > b.left) && (b.right <= c.left || b.left >= c.right)) continue;
            paint_item(v, dc, i, (r & 0x20 /* CDRF_NOTIFYITEMDRAW */) != 0);
            if (v->dead) break;
        }
        if (!v->dead && !grp && view(v) == LV_REPORT && (v->ex & LVS_EX_GRIDLINES)) {
            DWORD gc = syscolor(COLOR_BTNFACE);
            int rh = row_height(v), x = -v->xoff;
            for (int k : col_order(v)) { x += v->cols[(size_t)k].cx; g.line(x - 1, c.top, x, c.bottom, gc); }
            for (int y = c.top + rh - 1; y < c.bottom; y += rh) g.line(c.left, y, c.right, y + 1, gc);
        }
    }
    if (!v->dead) {
        RECT mr;
        if (mark_rect(v, &mr)) g.fill_color(mr, v->mark_color);
        if (r & 0x10 /* CDRF_NOTIFYPOSTPAINT */) { cd.nmcd.dwDrawStage = 2 /* CDDS_POSTPAINT */; lv_notify(v, &cd, NM_CUSTOMDRAW); }
    }
    g.mode(old_bk_mode);
    g.select(of);
}

/* ------------------------------------------------------------------ input */

void activate(listview *v, int i, int sub, POINT pt, UINT code)
{
    NMITEMACTIVATE_ nm = {};
    nm.iItem = i; nm.iSubItem = sub; nm.ptAction = pt;
    nm.lParam = valid(v, i) && !owner_data(v) ? v->items[(size_t)i].lparam : 0;
    if (key_down(0x12)) nm.uKeyFlags |= 1 /* LVKF_ALT */;
    if (key_down(0x11)) nm.uKeyFlags |= 2 /* LVKF_CONTROL */;
    if (key_down(0x10)) nm.uKeyFlags |= 4 /* LVKF_SHIFT */;
    lv_notify(v, &nm, (int)code);
}
void toggle_check(listview *v, int i)
{
    UINT s = state_of(v, i), img = (s & LVIS_STATEIMAGEMASK) >> 12;
    set_state(v, i, (img == 2 ? 1u : 2u) << 12, LVIS_STATEIMAGEMASK);
}
void click(listview *v, POINT pt, bool right)
{
    UINT f; int sub;
    int i = hittest(v, pt, &f, &sub);
    if (v->dead) return;
    bool multi = !(lv_style(v) & LVS_SINGLESEL), ctrl = key_down(0x11), shift = key_down(0x10);
    if (i < 0) {
        if (!ctrl || !multi) {
            if (owner_data(v)) od_deselect_all(v);
            else for (int k = 0; k < count(v); k++) if (state_of(v, k) & LVIS_SELECTED) { set_state(v, k, 0, LVIS_SELECTED); if (v->dead) return; }
        }
        return;
    }
    if (!right && (f & LVHT_ONITEMSTATEICON) && (v->ex & LVS_EX_CHECKBOXES)) { toggle_check(v, i); return; }
    if (right) { if (!(state_of(v, i) & LVIS_SELECTED)) select_only(v, i); else set_state(v, i, LVIS_FOCUSED, LVIS_FOCUSED); v->mark = i; return; }
    if (multi && ctrl) { set_state(v, i, (state_of(v, i) & LVIS_SELECTED) ? LVIS_FOCUSED : LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED); v->mark = i; }
    else if (multi && shift && valid(v, v->mark)) { select_range(v, v->mark, i); set_state(v, i, LVIS_FOCUSED, LVIS_FOCUSED); }
    else { select_only(v, i); v->mark = i; }
}
/* label editing: LVN_BEGINLABELEDIT may refuse; LVN_ENDLABELEDIT gets the new text (NULL when cancelled or unmodified)
 * and a non-zero answer keeps it */
LRESULT WINAPI lv_edit_subclass(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id;
    UI("comctl32", DefSubclassProc, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    HWND owner = (HWND)ref;
    switch (m) {
    case 0x0087: return DefSubclassProc_(h, m, wp, lp) | 0x4 /* DLGC_WANTALLKEYS */;
    case 0x000C: /* WM_SETTEXT */
    case 0x0300: case 0x0302: case 0x0303: case 0x0304: /* WM_CUT/PASTE/CLEAR/UNDO */
        if (listview *v = tt::ctl_state<listview>(owner)) v->edit_dirty = true;
        break;
    case 0x0100:   /* WM_KEYDOWN */
        if (wp == 0x0D || wp == 0x1B) { send(owner, LABEL_EDIT_END, wp == 0x1B, (LPARAM)h); return 0; }
        break;
    case 0x0102:
        if (wp == '\r' || wp == 0x1B) return 0;   /* no beep */
        if (listview *v = tt::ctl_state<listview>(owner)) v->edit_dirty = true;
        break;
    }
    return DefSubclassProc_(h, m, wp, lp);
}
[[gnu::noinline]] void end_edit(listview *v, bool cancel)
{
    tt_undo_left();
    if (!v->edit || v->ending_edit) return;
    tt::UnwindUndo e_undo(v, [](void *p) { ((listview *)p)->ending_edit = false; });
    v->ending_edit = true;
    HWND e = v->edit; int i = v->edit_item;
    bool had_focus = get_focus() == e;
    std::u16string t = tt::window_text(e);
    bool send_text = !cancel && (v->edit_dirty || t != v->edit_orig);
    NMLVDISPINFOW_ di = {};
    di.item.mask = LVIF_PARAM | LVIF_STATE | LVIF_TEXT; di.item.iItem = i; di.item.stateMask = ~0u;
    if (valid(v, i)) { di.item.state = state_of(v, i); if (!owner_data(v)) di.item.lParam = v->items[(size_t)i].lparam; }
    void *g_buf = nullptr;
    if (send_text) {
        if (v->unicode_notify) {
            size_t cnt = t.size() + 1u, bytes = 0;
            if (tt::checked_mul(cnt, sizeof(WCHAR), &bytes)) g_buf = tt_heap_alloc(bytes, true);
            if (g_buf) { lv_text_out(t, g_buf, (int)cnt, false); di.item.pszText = g_buf; di.item.cchTextMax = (int)cnt; }
        } else {
            size_t cnt = t.size() * 3u + 1u;
            g_buf = tt_heap_alloc(cnt, true);
            if (g_buf) { lv_text_out(t, g_buf, (int)cnt, true); di.item.pszText = g_buf; di.item.cchTextMax = (int)cnt; }
        }
    }
    tt::UnwindUndo gbuf_u(g_buf, tt_heap_free);
    LRESULT r = lv_notify(v, &di, v->unicode_notify ? LVN_ENDLABELEDITW : LVN_ENDLABELEDITA);
    gbuf_u.end();
    if (g_buf) tt_heap_free(g_buf);
    if (v->edit == e) { v->edit = nullptr; v->edit_item = -1; v->edit_dirty = false; }
    if (!v->dead && send_text && r && valid(v, i) && !owner_data(v) && !v->items[(size_t)i].cb) {
        size_t tbytes = 0;
        if (tt::checked_mul(t.size() + 1u, sizeof(WCHAR), &tbytes)) {
            if (WCHAR *gt = static_cast<WCHAR *>(tt_heap_alloc(tbytes, false))) {
                tt::UnwindUndo gt_u(gt, tt_heap_free);
                memcpy(gt, t.c_str(), tbytes);
                tt::GuestScratch<LVITEMW_> si;
                if (si) {
                    tt::UnwindUndo si_u(si.heap ? (void *)si.get() : nullptr, tt_heap_free);
                    si->mask = LVIF_TEXT; si->iItem = i; si->pszText = gt;
                    set_item(v, si.get(), false);
                }
                gt_u.end();
                tt_heap_free(gt);
            }
        }
    }
    if (!v->dead) {
        UI("comctl32", RemoveWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR));
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        RemoveWindowSubclass_(e, (void *)lv_edit_subclass, 1);
        invalidate(v->hwnd);
        update_window(v->hwnd);
        if (!v->dead && had_focus) set_focus(v->hwnd);
        DestroyWindow_(e);
    }
    e_undo.back();
    e_undo.end();
    v->ending_edit = false;
}
HWND edit_label(listview *v, int i)
{
    kill_timer(v->hwnd, EDIT_TIMER);
    if (v->edit) end_edit(v, true);
    if (v->dead || !valid(v, i)) return nullptr;
    if (!(lv_style(v) & LVS_EDITLABELS)) return nullptr;
    if (get_focus() != v->hwnd) return nullptr;
    tt::Box<std::u16string> tb;
    if (!tb) return nullptr;
    *tb = item_text(v, i, 0);
    if (v->dead || !valid(v, i)) return nullptr;
    RECT r = part(v, i, 2 /* LVIR_LABEL */);
    int lh = lv_font_height(v) + 3;
    if (v->dead || !valid(v, i)) return nullptr;   /* part() can call the program */
    if (r.bottom - r.top < lh) r.bottom = r.top + lh;
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    UI("comctl32", SetWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR, DWORD_PTR));
    DWORD st = 0x40000000 /* WS_CHILD */ | 0x04000000 /* WS_CLIPSIBLINGS */ | 0x00800000 /* WS_BORDER */ | 0x80 /* ES_AUTOHSCROLL */;
    HWND e = CreateWindowExW_(0, (const WCHAR *)u"Edit", (const WCHAR *)tb->c_str(), st, -1, -1, 0, 0, v->hwnd, nullptr, nullptr, nullptr);
    if (!e || v->dead) return nullptr;
    v->edit = e; v->edit_item = i; v->edit_orig = *tb; v->edit_dirty = false;
    send(e, 0x00C5 /* EM_LIMITTEXT */, 259, 0);
    send(e, 0x0030 /* WM_SETFONT */, (WPARAM)(v->font ? v->font : default_font()), FALSE);
    SetWindowSubclass_(e, (void *)lv_edit_subclass, 1, (DWORD_PTR)v->hwnd);
    if (v->header) set_window_pos(e, v->header, 0, 0, 0, 0, 0x13 /* SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE */);
    struct BeginEditBuf { NMLVDISPINFOW_ di; WCHAR wbuf[1024]; char abuf[1024]; };
    tt::GuestScratch<BeginEditBuf> gb;
    if (!gb) return nullptr;
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    gb->di.item.mask = LVIF_PARAM | LVIF_STATE | LVIF_TEXT; gb->di.item.iItem = i; gb->di.item.stateMask = ~0u; gb->di.item.state = state_of(v, i);
    if (!owner_data(v) && valid(v, i)) gb->di.item.lParam = v->items[(size_t)i].lparam;   /* the edit's messages can have deleted it */
    lv_text_out(*tb, v->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf, 1024, !v->unicode_notify);
    tb->clear();
    gb->di.item.pszText = v->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf; gb->di.item.cchTextMax = 1024;
    if (lv_notify(v, &gb->di, v->unicode_notify ? LVN_BEGINLABELEDITW : LVN_BEGINLABELEDITA)) {
        if (!v->dead && v->edit == e) {
            UI("comctl32", RemoveWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR));
            UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
            RemoveWindowSubclass_(e, (void *)lv_edit_subclass, 1);
            v->edit = nullptr; v->edit_item = -1;
            DestroyWindow_(e);
        }
        return nullptr;
    }
    if (v->dead || v->edit != e) return nullptr;
    send(e, 0x00B1 /* EM_SETSEL */, 0, -1);
    ShowWindow_(e, 5);
    if (!v->dead && v->edit == e) set_window_pos(e, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
    if (!v->dead && v->edit == e) set_focus(e);
    return v->edit;
}
/* the insert mark: a two-pixel bar before or after an item (along the rows in report and list views) */
bool mark_rect(listview *v, RECT *out)
{
    int i = v->mark_im.iItem;
    if (!valid(v, i)) return false;
    RECT b = bounds(v, i);
    bool after = v->mark_im.dwFlags & 1 /* LVIM_AFTER */;
    if (view(v) == LV_REPORT || view(v) == LV_LIST) { int y = after ? b.bottom : b.top; *out = { b.left, y - 1, b.right, y + 1 }; }
    else { int x = after ? b.right : b.left; *out = { x - 1, b.top, x + 1, b.bottom }; }
    return true;
}
/* group view: Home, End, PageUp, PageDown (and Up, Down in report view) move over the shown items only.
 * The new item, -1 for none, -2 for a key this does not handle. */
int group_key(listview *v, WPARAM vk, int cur, int pp)
{
    bool ud = vk == 0x26 || vk == 0x28;
    if (!ud && vk != 0x24 && vk != 0x23 && vk != 0x21 && vk != 0x22) return -2;
    const lv_layout &L = glayout(v);
    if (v->dead || L.order.empty()) return -1;
    size_t last = L.order.size() - 1, p = (size_t)(std::find(L.order.begin(), L.order.end(), cur) - L.order.begin()), k;
    if (p > last) return L.order[vk == 0x23 ? last : 0];   /* no focus, or it is not shown: from the ends */
    if (ud && view(v) != LV_REPORT) return -2;             /* icon views: by position */
    size_t step = view(v) == LV_REPORT && pp > 1 ? (size_t)pp - 1 : (size_t)pp;
    switch (vk) {
    case 0x24: k = 0; break;                                   /* VK_HOME */
    case 0x23: k = last; break;                                /* VK_END */
    case 0x26: k = p ? p - 1 : 0; break;                       /* VK_UP */
    case 0x28: k = p < last ? p + 1 : last; break;             /* VK_DOWN */
    case 0x21: k = p > step ? p - step : 0; break;             /* VK_PRIOR */
    default: k = last - p > step ? p + step : last; break;     /* VK_NEXT */
    }
    return L.order[k];
}
void key(listview *v, WPARAM vk)
{
    NMLVKEYDOWN_ kd = {}; kd.wVKey = (WORD)vk;
    lv_notify(v, &kd, LVN_KEYDOWN);
    if (v->dead) return;
    if (vk == 0x71 /* VK_F2 */ && (lv_style(v) & LVS_EDITLABELS)) { if (valid(v, v->focus)) edit_label(v, v->focus); return; }
    int n = count(v);
    if (!n) return;
    int cur = valid(v, v->focus) ? v->focus : -1, nw = cur;
    int pp = per_page(v); if (pp < 1) pp = 1;
    bool multi = !(lv_style(v) & LVS_SINGLESEL), ctrl = key_down(0x11), shift = key_down(0x10);
    int vw = view(v);
    bool rows = (vw == LV_REPORT && !grouped(v)) || vw == LV_LIST;   /* group view moves by position */
    int gk = grouped(v) ? group_key(v, vk, cur, pp) : -2;
    if (v->dead || gk == -1) return;
    if (gk >= 0) nw = gk;
    else switch (vk) {
    case 0x26: nw = cur < 0 ? 0 : (rows ? cur - 1 : next_item(v, cur, 0x100)); if (nw < 0) nw = cur; break;   /* VK_UP */
    case 0x28: nw = cur < 0 ? 0 : (rows ? cur + 1 : next_item(v, cur, 0x200)); if (nw < 0) nw = cur; break;   /* VK_DOWN */
    case 0x25: if (vw == LV_REPORT) { scroll_to(v, v->top, v->xoff - 20, v->yoff); return; } nw = cur < 0 ? 0 : (vw == LV_LIST ? cur - rows_per_column(v) : next_item(v, cur, 0x400)); break;
    case 0x27: if (vw == LV_REPORT) { scroll_to(v, v->top, v->xoff + 20, v->yoff); return; } nw = cur < 0 ? 0 : (vw == LV_LIST ? cur + rows_per_column(v) : next_item(v, cur, 0x800)); break;
    case 0x24: nw = 0; break;                                          /* VK_HOME */
    case 0x23: nw = n - 1; break;                                      /* VK_END */
    case 0x21: nw = cur < 0 ? 0 : cur - pp + (vw == LV_REPORT ? 1 : 0); break;   /* VK_PRIOR */
    case 0x22: nw = cur < 0 ? 0 : cur + pp - (vw == LV_REPORT ? 1 : 0); break;   /* VK_NEXT */
    case 0x20:                                                         /* VK_SPACE */
        if (!valid(v, cur)) return;
        if (v->ex & LVS_EX_CHECKBOXES) {
            UINT nimg = (((state_of(v, cur) & LVIS_STATEIMAGEMASK) >> 12) != 2 ? 2u : 1u) << 12;
            if (owner_data(v)) {
                bool any = false;
                for (auto it = v->od_state.begin(); it != v->od_state.end(); ) {
                    if (it->second & LVIS_SELECTED) {
                        UINT ns = (it->second & ~(UINT)LVIS_STATEIMAGEMASK) | nimg;
                        if (ns != it->second) { it->second = ns; any = true; }
                        if (it != v->od_state.begin() && std::prev(it)->second == it->second) {
                            it = v->od_state.erase(it);
                            continue;
                        }
                    } else if (it != v->od_state.begin() && std::prev(it)->second == it->second) {
                        it = v->od_state.erase(it);
                        continue;
                    }
                    ++it;
                }
                if (any) {
                    NMLISTVIEW_ nm = {};
                    nm.iItem = -1; nm.uNewState = nimg; nm.uOldState = nimg ^ (3u << 12); nm.uChanged = LVIF_STATE;
                    lv_notify(v, &nm, LVN_ITEMCHANGED);
                }
                if (!v->dead && valid(v, cur) && (state_of(v, cur) & LVIS_STATEIMAGEMASK) != nimg)
                    set_state(v, cur, nimg, LVIS_STATEIMAGEMASK);
                if (!v->dead) redraw(v);
            } else {
                for (int k = 0; !v->dead && k < count(v); k++) if (k == cur || (state_of(v, k) & LVIS_SELECTED)) set_state(v, k, nimg, LVIS_STATEIMAGEMASK);
            }
        }
        else if (ctrl && multi) set_state(v, cur, state_of(v, cur) ^ LVIS_SELECTED, LVIS_SELECTED);
        else set_state(v, cur, LVIS_SELECTED, LVIS_SELECTED);
        return;
    case 0x0D: { NMHDR_ nm = {}; lv_notify(v, &nm, NM_RETURN); if (!v->dead && valid(v, cur)) activate(v, cur, 0, { 0, 0 }, LVN_ITEMACTIVATE); return; }   /* VK_RETURN */
    case 'A': if (ctrl && multi) {
        if (owner_data(v)) {
            if (count(v) > 0) {
                od_apply_all(v, LVIS_SELECTED, LVIS_SELECTED);
                NMLISTVIEW_ nm = {}; nm.iItem = -1; nm.uNewState = LVIS_SELECTED; nm.uOldState = 0; nm.uChanged = LVIF_STATE;
                lv_notify(v, &nm, LVN_ITEMCHANGED);
                if (!v->dead) redraw(v);
            }
        } else {
            for (int k = 0; k < count(v); k++) if (!(state_of(v, k) & LVIS_SELECTED)) { set_state(v, k, LVIS_SELECTED, LVIS_SELECTED); if (v->dead) return; }
        }
    } return;
    default: return;
    }
    if (nw < 0) nw = 0;
    if (nw >= n) nw = n - 1;
    if (multi && shift) { if (!valid(v, v->mark)) v->mark = cur < 0 ? nw : cur; select_range(v, v->mark, nw); if (!v->dead) set_state(v, nw, LVIS_FOCUSED, LVIS_FOCUSED); }
    else if (multi && ctrl) set_state(v, nw, LVIS_FOCUSED, LVIS_FOCUSED);
    else { select_only(v, nw); if (!v->dead) v->mark = nw; }
    if (!v->dead) ensure_visible(v, nw, false);
}
void type_ahead(listview *v, WCHAR ch)
{
    if (ch < 0x20) return;
    uint64_t now = now_ms();
    if (now - v->search_time > 1000) v->search.clear();
    v->search_time = now;
    v->search += (char16_t)ch;
    int n = count(v), start = valid(v, v->focus) ? v->focus : -1;
    bool same = v->search.size() > 1 && std::all_of(v->search.begin(), v->search.end(), [&](char16_t c) { return tt_downcase16_hot(c) == tt_downcase16_hot(v->search[0]); });
    std::u16string want = same ? v->search.substr(0, 1) : v->search;
    for (int k = 0; k < n; k++) {
        int i = (start + (same || v->search.size() == 1 ? 1 : 0) + k + n) % n;
        if (v->dead || !valid(v, i)) return;
        std::u16string t = item_text(v, i, 0);
        if (v->dead || !valid(v, i)) return;
        if (ci_prefix(t, want)) { select_only(v, i); if (!v->dead) { v->mark = i; ensure_visible(v, i, false); } return; }
    }
}

void style_changed(listview *v) { v->cached_list_cx = -1; v->top = 0; v->xoff = v->yoff = 0; if (view(v) == LV_REPORT) { ensure_header(v); if (v->dead) return; } layout_header(v); update_scroll(v); redraw(v); }
int set_view(listview *v, int nv)
{
    if (nv < 0 || nv > 3) return -1;   /* LV_VIEW_TILE is not offered */
    if (view(v) == nv) return 1;
    v->view_mode = nv;
    style_changed(v);
    if (!v->dead) hd_winevent(v->hwnd, 0x8004 /* EVENT_OBJECT_REORDER */, 0);
    return 1;
}

/* the sort callbacks are application code (CALLBACK) */
typedef int (WINAPI *compare_t)(LPARAM, LPARAM, LPARAM);
bool sort_items(listview *v, compare_t cmp, LPARAM data, bool by_index)
{
    if (owner_data(v)) return false;
    if (!cmp) return true;
    if (!tt_code_callable((const void *)cmp)) return false;
    tt::BoxVec<int> idx_b;
    if (!idx_b.v || !tt::try_vec_grow(*idx_b.v, v->items.size())) return false;
    std::vector<int> &idx = *idx_b.v;
    idx.resize(v->items.size());
    for (size_t k = 0; k < idx.size(); k++) idx[k] = (int)k;
    /* the items stay where they are while the callback runs: LVM_SORTITEMSEX passes their indices */
    bool ok = tt::merge_sort(idx.data(), idx.size(), [&](int a, int b) {
        if (v->dead || (size_t)a >= v->items.size() || (size_t)b >= v->items.size()) return a < b;
        LPARAM la = by_index ? (LPARAM)a : v->items[(size_t)a].lparam;
        LPARAM lb = by_index ? (LPARAM)b : v->items[(size_t)b].lparam;
        tt::AppCall app;
        return cmp(la, lb, data) < 0;
    });
    if (!ok || v->dead || idx.size() != v->items.size()) return false;
    std::vector<lv_item> sorted; sorted.reserve(idx.size());
    for (int k : idx) sorted.push_back(std::move(v->items[(size_t)k]));
    v->items.swap(sorted);
    v->gl_dirty = true; v->group_items_dirty = true;
    if (v->items.size() > 2000) v->cached_list_cx = -1;
    v->focus = -1;
    for (size_t k = 0; k < v->items.size(); k++) if (v->items[k].state & LVIS_FOCUSED) v->focus = (int)k;
    v->mark = v->focus;
    redraw(v);
    return true;
}

/* ------------------------------------------------------------------ groups */

void groups_changed(listview *v) { v->gl_dirty = true; v->group_items_dirty = true; update_scroll(v); if (!v->dead) redraw(v); }
/* the bytes of a caller's LVGROUP to use: the whole struct, the pre-Vista part (LVGROUP_V5_SIZE) or 0 (unusable) */
size_t lvgroup_size(const void *p, bool write)
{
    UINT cb;
    if (!p || !tt_mem_readable(p, sizeof cb)) return 0;
    memcpy(&cb, p, sizeof cb);
    size_t n = cb >= sizeof(LVGROUP_) ? sizeof(LVGROUP_) : cb >= LVGROUP_V5 ? LVGROUP_V5 : 0;
    return n && (write ? tt_mem_writable(const_cast<void *>(p), n) : tt_mem_readable(p, n)) ? n : 0;
}
void apply_group(lv_group &gr, const LVGROUP_ &g, bool full)
{
    if (g.mask & LVGF_HEADER) gr.header = lv_text_in(g.pszHeader, false);
    if (g.mask & LVGF_FOOTER) gr.footer = lv_text_in(g.pszFooter, false);
    if (g.mask & LVGF_STATE) gr.state = (gr.state & ~g.stateMask) | (g.state & g.stateMask);
    if (g.mask & LVGF_ALIGN) gr.align = g.uAlign;
    if (!full) return;
    if (g.mask & LVGF_SUBTITLE) gr.subtitle = lv_text_in(g.pszSubtitle, false);
    if (g.mask & LVGF_TASK) gr.task = lv_text_in(g.pszTask, false);
    if (g.mask & LVGF_DESCRIPTIONTOP) gr.desc_top = lv_text_in(g.pszDescriptionTop, false);
    if (g.mask & LVGF_DESCRIPTIONBOTTOM) gr.desc_bottom = lv_text_in(g.pszDescriptionBottom, false);
    if (g.mask & LVGF_TITLEIMAGE) gr.title_image = g.iTitleImage;
    if (g.mask & LVGF_EXTENDEDIMAGE) gr.ext_image = g.iExtendedImage;
}
/* LVM_INSERTGROUP(SORTED): the new index; -1 without an id or for I_GROUPIDNONE / I_GROUPIDCALLBACK (Win11 takes an id in use) */
int insert_group(listview *v, int at, const void *p, group_compare_t cmp = nullptr, void *data = nullptr)
{
    LVGROUP_ g = {};
    size_t n = lvgroup_size(p, false);
    if (!n || owner_data(v)) return -1;
    memcpy(&g, p, n);
    if (!(g.mask & LVGF_GROUPID) || g.iGroupId == I_GROUPIDNONE || g.iGroupId == I_GROUPIDCALLBACK) return -1;
    lv_group *gr = new (std::nothrow) lv_group();
    if (!gr) return -1;
    tt::UnwindUndo gr_undo(gr, [](void *p) { delete static_cast<lv_group *>(p); });
    struct GrDel { lv_group *p; tt::UnwindUndo &u; ~GrDel() { u.end(); delete p; } } gr_del{ gr, gr_undo };
    gr->id = g.iGroupId;
    apply_group(*gr, g, n == sizeof g);
    if (cmp) {   /* before the first group that sorts after it; the callbacks may change the groups */
        if (!tt_code_callable((const void *)cmp)) return -1;
        int before = 0; bool found = false;
        for (size_t k = 0; k < v->groups.size() && !found; k++) {
            int other = v->groups[k].id;
            int r;
            { tt::AppCall app; r = cmp(gr->id, other, data); }
            if (r < 0) { before = other; found = true; }
            if (v->dead) return -1;
        }
        at = found ? group_index(v, before) : -1;
    }
    if (at < 0 || at > (int)v->groups.size()) at = (int)v->groups.size();
    bool at_end = (at == (int)v->groups.size());
    int new_id = gr->id;
    v->groups.insert(v->groups.begin() + at, std::move(*gr));
    if (at_end) v->group_idx.try_emplace(new_id, at);
    else rebuild_group_idx(v);
    v->group_list = true;
    groups_changed(v);
    return at;
}
/* LVM_SETGROUPINFO: the group's (new) id or -1 */
int set_group(listview *v, int id, const void *p)
{
    LVGROUP_ g = {};
    size_t n = lvgroup_size(p, false);
    int gi = group_index(v, id);
    if (!n || gi < 0) return -1;
    memcpy(&g, p, n);
    if ((g.mask & LVGF_GROUPID) && g.iGroupId != id) {   /* a new id: its items go with it */
        if (group_index(v, g.iGroupId) >= 0) return -1;
        for (lv_item &it : v->items) if (it.group == id) it.group = g.iGroupId;
        v->groups[(size_t)gi].id = g.iGroupId;
        rebuild_group_idx(v);
        id = g.iGroupId;
    }
    apply_group(v->groups[(size_t)gi], g, n == sizeof g);
    groups_changed(v);
    return id;
}
/* LVM_GETGROUPINFO(BYINDEX) */
bool get_group(listview *v, int gi, void *p)
{
    LVGROUP_ g = {};
    size_t n = lvgroup_size(p, true);
    if (!n || gi < 0 || (size_t)gi >= v->groups.size()) return false;
    memcpy(&g, p, n);
    const lv_group &gr = v->groups[(size_t)gi];
    auto cch = [](UINT c) { return (int)std::min<UINT>(c, 0x7FFFFFFF); };
    if (g.mask & LVGF_HEADER) lv_text_out(gr.header, g.pszHeader, g.cchHeader, false);
    if (g.mask & LVGF_FOOTER) lv_text_out(gr.footer, g.pszFooter, g.cchFooter, false);
    if (g.mask & LVGF_GROUPID) g.iGroupId = gr.id;
    if (g.mask & LVGF_STATE) g.state = gr.state & g.stateMask;
    if (g.mask & LVGF_ALIGN) g.uAlign = gr.align;
    if (n == sizeof g) {
        if (g.mask & LVGF_SUBTITLE) lv_text_out(gr.subtitle, g.pszSubtitle, cch(g.cchSubtitle), false);
        if (g.mask & LVGF_TASK) lv_text_out(gr.task, g.pszTask, cch(g.cchTask), false);
        if (g.mask & LVGF_DESCRIPTIONTOP) lv_text_out(gr.desc_top, g.pszDescriptionTop, cch(g.cchDescriptionTop), false);
        if (g.mask & LVGF_DESCRIPTIONBOTTOM) lv_text_out(gr.desc_bottom, g.pszDescriptionBottom, cch(g.cchDescriptionBottom), false);
        if (g.mask & LVGF_TITLEIMAGE) g.iTitleImage = gr.title_image;
        if (g.mask & LVGF_EXTENDEDIMAGE) g.iExtendedImage = gr.ext_image;
        if (g.mask & LVGF_ITEMS) {
            if (v->group_items_dirty) {
                for (lv_group &x : v->groups) { x.cached_citems = 0; x.cached_first = -1; }
                for (size_t k = 0; k < v->items.size(); k++) {
                    int idx = group_index(v, v->items[k].group);
                    if (idx >= 0) {
                        lv_group &tg = v->groups[(size_t)idx];
                        if (!tg.cached_citems++) tg.cached_first = (int)k;
                    }
                }
                if (v->group_idx.size() != v->groups.size()) {
                    for (lv_group &x : v->groups) {
                        int first_gi = group_index(v, x.id);
                        if (first_gi >= 0) {
                            x.cached_citems = v->groups[(size_t)first_gi].cached_citems;
                            x.cached_first = v->groups[(size_t)first_gi].cached_first;
                        }
                    }
                }
                v->group_items_dirty = false;
            }
            g.cItems = (UINT)gr.cached_citems;
            g.iFirstItem = gr.cached_first;
        }
    }
    memcpy(p, &g, n);
    return true;
}
/* LVM_REMOVEGROUP: its items stay, without a group */
int remove_group(listview *v, int id)
{
    int gi = group_index(v, id);
    if (gi < 0) return -1;
    v->groups.erase(v->groups.begin() + gi);
    rebuild_group_idx(v);
    for (lv_item &it : v->items) if (it.group == id) it.group = I_GROUPIDNONE;
    groups_changed(v);
    return gi;
}
bool sort_groups(listview *v, group_compare_t cmp, void *data)
{
    if (!cmp || !tt_code_callable((const void *)cmp) || !v->group_list) return false;   /* Win11: no group list yet, or freed by LVM_REMOVEALLGROUPS */
    tt::BoxVec<int> ids_b;
    if (!ids_b.v || !tt::try_vec_grow(*ids_b.v, v->groups.size())) return false;
    std::vector<int> &ids = *ids_b.v;
    for (const lv_group &g : v->groups) ids.push_back(g.id);
    bool ok = tt::merge_sort(ids.data(), ids.size(), [&](int a, int b) {
        if (v->dead) return false;
        tt::AppCall app;
        return cmp(a, b, data) < 0;
    });
    if (!ok || v->dead) return false;
    /* the callbacks may have added or removed groups: the survivors in sorted order, new ones after them */
    std::vector<lv_group> out;
    out.reserve(v->groups.size());
    std::vector<uint8_t> taken(v->groups.size(), 0);
    for (int id : ids) {
        int gi = group_index(v, id);
        if (gi >= 0 && !taken[(size_t)gi]) {
            taken[(size_t)gi] = 1;
            out.push_back(std::move(v->groups[(size_t)gi]));
        } else if (gi >= 0) {
            for (size_t k = (size_t)gi + 1; k < v->groups.size(); k++) {
                if (!taken[k] && v->groups[k].id == id) { taken[k] = 1; out.push_back(std::move(v->groups[k])); break; }
            }
        }
    }
    for (size_t k = 0; k < v->groups.size(); k++) if (!taken[k]) out.push_back(std::move(v->groups[k]));
    v->groups.swap(out);
    rebuild_group_idx(v);
    groups_changed(v);
    return true;
}
/* LVM_GETGROUPRECT: LVGGR_GROUP (0), LVGGR_HEADER (1), LVGGR_LABEL (2); a collapsed group is only its header */
bool group_rect(listview *v, int id, int type, RECT *out)
{
    int gi = group_index(v, id);
    RECT b;
    if (gi < 0 || !group_band(v, gi, &b)) return false;
    if (group_index(v, id) != gi) return false;   /* the layout called back and changed the groups */
    const lv_group &gr = v->groups[(size_t)gi];
    int hh = (gr.state & LVGS_NOHEADER) ? 0 : group_header_h(v);
    if (type == 0) { *out = b; return true; }
    if (!hh || (type != 1 && type != 2)) return false;   /* LVGGR_SUBSETLINK: subsets are not offered */
    b.bottom = b.top + hh;
    if (type == 2) { int r = b.left + 4 + string_width(v->hwnd, v->font, gr.header); if (r < b.right) b.right = r; b.left += 4; }
    *out = b;
    return true;
}
/* the group whose header is at pt, or -1 */
int group_hit(listview *v, POINT pt)
{
    for (int k = 0; grouped(v) && k < (int)v->groups.size(); k++) {
        RECT b;
        if (!group_band(v, k, &b)) { if (v->dead) return -1; continue; }
        if (!(v->groups[(size_t)k].state & LVGS_NOHEADER) && pt.y >= b.top && pt.y < b.top + group_header_h(v) && pt.x >= b.left && pt.x < b.right) return k;
    }
    return -1;
}

LRESULT WINAPI listview_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<listview> vr = tt::ctl_pin<listview>(h);
    listview *v = vr.get();
    if (!v && m != 0x0081) return defproc(h, m, wp, lp);
    if (only_v6(m) && !v->v6) return 0;
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        v = tt::ctl_attach<listview>(h);
        if (!v) return FALSE;
        vr = tt::CtlRef<listview>(v);
        v->hwnd = h;
        v->v6 = comctl_v6_active();
        return defproc(h, m, wp, lp);
    }
    case 0x0001: {   /* WM_CREATE */
        v->created = true;
        HWND par = notify_target(h);
        LRESULT nf = par ? send(par, 0x0055 /* WM_NOTIFYFORMAT */, (WPARAM)h, 3 /* NF_QUERY */) : 0;
        if (v->dead) return -1;
        v->unicode_notify = (nf == 2 /* NFR_UNICODE */);
        CREATESTRUCTW_ cs = {};
        bool has_cs = read_createstruct(lp, &cs);
        DWORD st = lv_style(v);
        if (has_cs && ((cs.style & LVS_TYPEMASK) != (st & LVS_TYPEMASK))) {
            set_long(h, -16, (LONG)((st & ~(DWORD)LVS_TYPEMASK) | (cs.style & LVS_TYPEMASK)));
            st = lv_style(v);
        }
        if (view(v) == LV_REPORT && (v->v6 || (st & 0x10000000 /* WS_VISIBLE */))) {
            ensure_header(v);
            if (v->dead) return -1;
        }
        if ((st & 0x0400 /* LVS_OWNERDRAWFIXED */) && view(v) == LV_REPORT && par) {
            UI("user32", GetDlgCtrlID, int (WINAPI *)(HWND));
            struct { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; } mis = {};
            mis.CtlType = 102 /* ODT_LISTVIEW */;
            mis.CtlID = GetDlgCtrlID_ ? (UINT)GetDlgCtrlID_(h) : 0u;
            mis.itemHeight = (UINT)lv_font_height(v);
            send_struct(par, 0x002C /* WM_MEASUREITEM */, mis.CtlID, &mis);
            if (v->dead) return -1;
        }
        update_scroll(v);
        return 0;
    }
    case 0x0002: {   /* WM_DESTROY */
        if (!owner_data(v)) delete_all(v, true);
        else { v->items.clear(); v->od_state.clear(); v->od_count = 0; v->group_items_dirty = true; }
        return defproc(h, m, wp, lp);
    }
    case 0x0018: {   /* WM_SHOWWINDOW */
        if (wp && view(v) == LV_REPORT) ensure_header(v);
        return defproc(h, m, wp, lp);
    }
    case 0x0082: {
        if (v->bk_hbm) { UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(v->bk_hbm); v->bk_hbm = nullptr; }
        tt::ctl_detach<listview>(h);
        return defproc(h, m, wp, lp);
    }
    case 0x000F: {
        if (!v->redraw) { if (!wp) { painter p(h); } return 0; }
        flush_scroll(v); if (v->dead) return 0;
        if (wp) { paint(v, (HDC)wp); return 0; }
        if (v->header && (style_of(v->header) & 0x10000000 /* WS_VISIBLE */)) {
            update_window(v->header);
            if (v->dead) return 0;
            RECT hr = {};
            client_rect(v->header, &hr);
            if (hr.right > hr.left && hr.bottom > hr.top) {
                UI("user32", ValidateRect, BOOL (WINAPI *)(HWND, const RECT *));
                if (ValidateRect_) ValidateRect_(h, &hr);
            }
        }
        painter p(h); if (p.dc) paint(v, p.dc);
        return 0;
    }
    case 0x0318: { flush_scroll(v); if (wp && !v->dead) paint(v, (HDC)wp, false); return 0; }   /* WM_PRINTCLIENT */
    case 0x0014: {   /* WM_ERASEBKGND */
        if (v->bk == CLR_NONE_) {
            HWND p = notify_target(h);
            return p ? send(p, 0x0014, wp, lp) : 1;
        }
        return 1;
    }
    case 0x0111: {   /* WM_COMMAND from label edit control */
        if (v->edit && (HWND)lp == v->edit) {
            if (UI_HIWORD(wp) == 0x0200 /* EN_KILLFOCUS */) end_edit(v, false);
            return 0;
        }
        break;
    }
    case 0x02A1: {   /* WM_MOUSEHOVER */
        if (HWND p = parent_of(h)) send(p, 0x0087 /* WM_GETDLGCODE */, 0, 0);
        if (v->dead) return 0;
        NMHDR_ nm = {};
        LRESULT hr = lv_notify(v, &nm, NM_HOVER);
        if (!v->dead && !hr && (v->ex & (0x0008 | 0x0040 | 0x0080 /* LVS_EX_TRACKSELECT | ONECLICKACTIVATE | TWOCLICKACTIVATE */))) {
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
            UI("user32", ScreenToClient, BOOL (WINAPI *)(HWND, POINT *));
            tt::GuestScratch<POINT> pt;
            if (pt && GetCursorPos_(pt.ptr) && ScreenToClient_(h, pt.ptr)) {
                UINT f = 0; int i = hittest(v, *pt.ptr, &f, nullptr);
                if (!v->dead && i >= 0) select_only(v, i);
            }
        }
        return 0;
    }
    case 0x0005: layout_header(v); update_scroll(v); redraw(v); return 0;   /* WM_SIZE */
    case 0x007C: {                                                          /* WM_STYLECHANGING */
        if (wp == (WPARAM)-16 && lp && tt_mem_writable((void *)lp, 2 * sizeof(DWORD))) {
            DWORD *ss = (DWORD *)lp;
            ss[1] = (ss[1] & ~(DWORD)LVS_OWNERDATA) | (ss[0] & (DWORD)LVS_OWNERDATA);
        }
        return 0;
    }
    case 0x007D: {                                                          /* WM_STYLECHANGED */
        DWORD ss[2] = {};                                                   /* STYLESTRUCT: SetWindowLong sends it also for the same style */
        if (wp == (WPARAM)-16 && lp && tt_mem_readable((const void *)lp, sizeof ss)) memcpy(ss, (const void *)lp, sizeof ss);
        if (wp == (WPARAM)-16 && (!lp || ((ss[0] ^ ss[1]) & 0xFFFFu))) {
            if (!lp || ((ss[0] ^ ss[1]) & LVS_TYPEMASK)) v->view_mode = -1;
            UI("user32", RedrawWindow, BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT));
            if (RedrawWindow_) RedrawWindow_(h, nullptr, nullptr, 0x0001 | 0x0004 | 0x0200 /* RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW */);
            if (!v->dead) style_changed(v);
        }
        return 0;
    }
    case 0x031A: invalidate(h); return 0;                                   /* WM_THEMECHANGED */
    case 0x2007: {                                                          /* CCM_SETVERSION */
        if (v->v6) return 6;
        int nv = (int)wp;
        if (nv >= 6 || nv < 0) return -1;
        int prev = v->version;
        v->version = nv;
        return prev;
    }
    case 0x2008: return v->v6 ? 6 : v->version;                             /* CCM_GETVERSION */
    case 0x0030: v->font = (HANDLE)wp; v->cached_list_cx = -1; v->cached_font_h = -1; if (v->header) { send(v->header, 0x0030, (WPARAM)(v->font ? v->font : default_font()), lp); if (v->dead) return 0; } layout_header(v); update_scroll(v); if (lp) redraw(v); return 0;
    case 0x0031: return (LRESULT)v->font;
    case 0x000B: v->redraw = wp != 0; if (wp) { if (v->scroll_dirty) { v->scroll_dirty = false; update_scroll(v); } invalidate(h); } return 0;      /* WM_SETREDRAW */
    case 0x0087: return 0x1 | 0x80;                                         /* WM_GETDLGCODE: DLGC_WANTARROWS | DLGC_WANTCHARS */
    case 0x0055:                                                            /* WM_NOTIFYFORMAT */
        if (lp == 4 /* NF_REQUERY */) v->unicode_notify = parent_unicode(h);
        return v->unicode_notify || (v->header && (HWND)wp == v->header) ? 2 : 1;
    case 0x0007: { v->focused = true; redraw(v); NMHDR_ nm = {}; lv_notify(v, &nm, NM_SETFOCUS); return 0; }
    case 0x0008: { v->focused = false; redraw(v); NMHDR_ nm = {}; lv_notify(v, &nm, NM_KILLFOCUS); return 0; }
    case 0x0100: key(v, wp); return 0;
    case 0x0102: type_ahead(v, (WCHAR)wp); return 0;
    case 0x0201: case 0x0204: {   /* WM_LBUTTONDOWN, WM_RBUTTONDOWN */
        kill_timer(h, EDIT_TIMER);
        set_focus(h);
        if (v->dead) return 0;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        int gh = m == 0x0201 ? group_hit(v, pt) : -1;
        if (v->dead) return 0;
        if (gh >= 0) {   /* a group header: a collapsible group opens or closes */
            if (v->groups[(size_t)gh].state & LVGS_COLLAPSIBLE) { v->groups[(size_t)gh].state ^= LVGS_COLLAPSED; groups_changed(v); }
            return 0;
        }
        {   /* a plain click on the label of the selected, focused item may start editing it */
            UINT f0; int i0 = hittest(v, pt, &f0, nullptr);
            if (v->dead) return 0;
            v->click_item = m == 0x0201 && valid(v, i0) && (f0 & LVHT_ONITEMLABEL) && (state_of(v, i0) & (LVIS_SELECTED | LVIS_FOCUSED)) == (LVIS_SELECTED | LVIS_FOCUSED)
                            && !key_down(0x10) && !key_down(0x11) ? i0 : -1;
        }
        click(v, pt, m == 0x0204);
        if (v->dead) return 0;
        UINT f; v->down = pt; v->down_item = hittest(v, pt, &f, nullptr); v->dragging = false;
        if (v->dead) return 0;
        set_capture(h);
        return 0;
    }
    case 0x0200: {   /* WM_MOUSEMOVE: track hover/leave and drag threshold */
        if (v->ex & (0x0008 | 0x0040 | 0x0080 /* LVS_EX_TRACKSELECT | ONECLICKACTIVATE | TWOCLICKACTIVATE */)) {
            UI("user32", TrackMouseEvent, BOOL (WINAPI *)(void *));
            struct Tme { DWORD cb, flags; HWND hwnd; DWORD hover; };
            tt::GuestScratch<Tme> tme;
            if (tme) {
                *tme.get() = { sizeof(Tme), 2 /* TME_LEAVE */, h, v->hover_time };
                TrackMouseEvent_(tme.get());
            }
        }
        if (get_capture() == h && valid(v, v->down_item) && !v->dragging) {
            int dx = (short)UI_LOWORD(lp) - v->down.x, dy = (short)UI_HIWORD(lp) - v->down.y;
            if (dx * dx + dy * dy > 16) {
                v->dragging = true;
                NMLISTVIEW_ nm = {}; nm.iItem = v->down_item; nm.ptAction = v->down;
                lv_notify(v, &nm, (wp & 2 /* MK_RBUTTON */) ? LVN_BEGINRDRAG : LVN_BEGINDRAG);
            }
        }
        return 0;
    }
    case 0x0202: case 0x0205: {   /* WM_LBUTTONUP, WM_RBUTTONUP */
        bool was = get_capture() == h;
        if (was) release_capture();
        if (v->dead) return 0;
        if (!was || v->dragging) { v->dragging = false; return m == 0x0205 ? defproc(h, m, wp, lp) : 0; }
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        UINT f; int sub; int i = hittest(v, pt, &f, &sub);
        if (v->dead) return 0;
        if (m == 0x0202 && i >= 0 && i == v->click_item && (f & LVHT_ONITEMLABEL) && (lv_style(v) & LVS_EDITLABELS)) {
            UI("user32", GetDoubleClickTime, UINT (WINAPI *)(void));
            set_timer(h, EDIT_TIMER, GetDoubleClickTime_());   /* unless a double click follows */
        }
        activate(v, i, sub, pt, m == 0x0202 ? NM_CLICK : NM_RCLICK);
        if (v->dead) return 0;
        return m == 0x0205 ? defproc(h, m, wp, lp) : 0;   /* WM_CONTEXTMENU follows a right click */
    }
    case 0x0203: case 0x0206: {   /* WM_LBUTTONDBLCLK, WM_RBUTTONDBLCLK */
        kill_timer(h, EDIT_TIMER); v->click_item = -1;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        UINT f; int sub; int i = hittest(v, pt, &f, &sub);
        if (v->dead) return 0;
        if (m == 0x0203 && i >= 0 && (f & LVHT_ONITEMSTATEICON) && (v->ex & LVS_EX_CHECKBOXES)) { toggle_check(v, i); return 0; }
        activate(v, i, sub, pt, m == 0x0203 ? NM_DBLCLK : NM_RDBLCLK);
        if (!v->dead && m == 0x0203 && i >= 0) activate(v, i, sub, pt, LVN_ITEMACTIVATE);
        return 0;
    }
    case 0x020A: {   /* WM_MOUSEWHEEL */
        int notches = -(short)UI_HIWORD(wp) / 120;
        if (view(v) == LV_REPORT && !grouped(v)) scroll_to(v, v->top + notches * 3, v->xoff, v->yoff);
        else if (view(v) == LV_LIST) scroll_to(v, v->top + notches, 0, 0);
        else scroll_to(v, v->top, v->xoff, v->yoff + notches * 3 * row_height(v));
        return 0;
    }
    case 0x0114: case 0x0115: {   /* WM_HSCROLL, WM_VSCROLL */
        UI("user32", GetScrollInfo, BOOL (WINAPI *)(HWND, int, SCROLLINFO_ *));
        flush_scroll(v);
        if (v->dead) return 0;
        bool vert = m == 0x0115;
        SCROLLINFO_ si = { sizeof si, 0x17, 0, 0, 0, 0, 0 };
        GetScrollInfo_(h, vert ? 1 : 0, &si);
        int pos = si.nPos, line = 1, page = si.nPage > 0 ? (int)si.nPage : 1;
        bool grp = grouped(v);
        if (view(v) == LV_REPORT && !vert) line = 20;
        if (view(v) == LV_ICON || view(v) == LV_SMALLICON || (grp && vert)) line = row_height(v);
        switch (UI_LOWORD(wp)) {
        case 0: pos -= line; break; case 1: pos += line; break; case 2: pos -= page; break; case 3: pos += page; break;
        case 5: pos = si.nTrackPos; break; case 4: pos = (short)UI_HIWORD(wp) >= 0 ? si.nTrackPos : pos; break;
        case 6: pos = si.nMin; break; case 7: pos = si.nMax; break; default: return 0;
        }
        if (view(v) == LV_REPORT && !grp) { if (vert) scroll_to(v, pos, v->xoff, 0); else scroll_to(v, v->top, pos, 0); }
        else if (view(v) == LV_LIST) { if (!vert) scroll_to(v, pos, 0, 0); }
        else { if (vert) scroll_to(v, 0, v->xoff, pos); else scroll_to(v, 0, pos, v->yoff); }
        return 0;
    }
    case 0x004E: {   /* WM_NOTIFY from the header */
        NMHEADER_ *nh = (NMHEADER_ *)lp;
        NMHEADER_ nh_snap{};
        if (!v->header || !nh || !tt_probe_peek_copy(&nh_snap, nh, sizeof nh_snap) || nh_snap.hdr.hwndFrom != v->header) return 0;
        int code = (int)nh_snap.hdr.code, w = code <= -300 && code >= -308 ? code - 20 : code;   /* HDN_*A -> HDN_*W */
        switch (w) {
        case -322: {   /* HDN_ITEMCLICK: LVN_COLUMNCLICK first */
            NMLISTVIEW_ nm = {}; nm.iItem = -1; nm.iSubItem = nh_snap.iItem;
            lv_notify(v, &nm, LVN_COLUMNCLICK);
            if (v->dead) return 0;
            break;
        }
        case -325: set_column_width(v, nh_snap.iItem, -1, false); if (v->dead) return 0; break;   /* HDN_DIVIDERDBLCLICK: autosize first */
        case -310: if (!(v->ex & LVS_EX_HEADERDRAGDROP)) return 1; break;               /* HDN_BEGINDRAG: no reordering */
        /* Windows keeps HDN_ITEMDBLCLICK, BEGINTRACK, BEGIN/ENDFILTEREDIT, ITEMSTATEICONCLICK, ITEMKEYDOWN and header NM_CUSTOMDRAW inside */
        case -12: case -323: case -326: case -314: case -315: case -316: case -317: return 0;
        }
        const int col = nh_snap.iItem;   /* read once: the painting below runs the program */
        if (w == -321 && nh_snap.pitem && col >= 0 && col < (int)v->cols.size()) {
            struct HdiPrefix { UINT mask; int cxy; };
            static_assert(offsetof(HDITEMW_, mask) == offsetof(HdiPrefix, mask) &&
                          offsetof(HDITEMW_, cxy) == offsetof(HdiPrefix, cxy));
            HdiPrefix hdi{};
            if (tt_probe_peek_copy(&hdi, nh_snap.pitem, sizeof hdi) && (hdi.mask & HDI_WIDTH)) {
                int new_cx = hdi.cxy;
                if (v->cols[(size_t)col].cx != new_cx) {
                    update_window(h);
                    if (v->dead || col >= (int)v->cols.size()) return 0;
                    v->cols[(size_t)col].cx = new_cx;   /* HDN_ITEMCHANGED: a column was resized */
                    update_scroll(v); redraw(v);
                    update_window(h);
                    if (v->dead) return 0;
                }
            }
        }
        LRESULT pr = v->hdr_quiet && (w == -320 || w == -321) ? 0 : forward_header(v, nh);
        return pr;
    }
    /* ---- LVM_* ---- */
    case 0x1000: return (LRESULT)real(v->bk, COLOR_WINDOW);                                   /* LVM_GETBKCOLOR */
    case 0x1001: v->bk = (COLORREF)lp; return TRUE;                                           /* LVM_SETBKCOLOR */
    case 0x1002: return wp < 3 ? (LRESULT)v->il[wp] : 0;                                      /* LVM_GETIMAGELIST */
    case 0x1003: {                                                                             /* LVM_SETIMAGELIST */
        if (wp >= 3) return 0;
        HANDLE o = v->il[wp]; v->il[wp] = (HANDLE)lp; v->cached_list_cx = -1;
        if (wp == 1 && v->header) send(v->header, 0x1208 /* HDM_SETIMAGELIST */, 0, lp);
        if (v->dead) return (LRESULT)o;
        update_scroll(v); redraw(v);
        return (LRESULT)o;
    }
    case 0x1004: return count(v);                                                              /* LVM_GETITEMCOUNT */
    case 0x1005: case 0x104B: return get_item(v, (LVITEMW_ *)lp, m == 0x1005);               /* LVM_GETITEMA/W */
    case 0x1006: case 0x104C: return set_item(v, (const LVITEMW_ *)lp, m == 0x1006);         /* LVM_SETITEMA/W */
    case 0x1007: case 0x104D: return insert_item(v, (const LVITEMW_ *)lp, m == 0x1007);      /* LVM_INSERTITEMA/W */
    case 0x1008: if ((int)wp == v->edit_item) { end_edit(v, true); if (v->dead) return FALSE; } return delete_item(v, (int)wp);                                               /* LVM_DELETEITEM */
    case 0x1009: end_edit(v, true); if (v->dead) return FALSE; return delete_all(v);                                                         /* LVM_DELETEALLITEMS */
    case 0x100A: return v->cbmask;                                                             /* LVM_GETCALLBACKMASK */
    case 0x100B: v->cbmask = (UINT)wp; return TRUE;                                            /* LVM_SETCALLBACKMASK */
    case 0x100C: return next_item(v, (int)wp, (UINT)UI_LOWORD(lp));                           /* LVM_GETNEXTITEM */
    case 0x100D: case 0x1053: return find_item(v, (int)wp, (const LVFINDINFOW_ *)lp, m == 0x100D);   /* LVM_FINDITEMA/W */
    case 0x100E: {                                                                             /* LVM_GETITEMRECT */
        RECT *r = (RECT *)lp;
        return r && tt_mem_writable(r, sizeof *r) && get_item_rect(v, (int)wp, r);
    }
    case 0x100F: case 0x1031: {                                                                /* LVM_SETITEMPOSITION(32) */
        if (!valid(v, (int)wp) || owner_data(v) || (view(v) != LV_ICON && view(v) != LV_SMALLICON)) return FALSE;
        if (m == 0x1031 && (!lp || !tt_mem_readable((void *)lp, sizeof(POINT)))) return FALSE;
        POINT p = m == 0x1031 ? *(POINT *)lp : POINT{ (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        lv_item &it = v->items[(size_t)(int)wp];
        it.pos = { p.x + v->xoff, p.y + v->yoff }; it.placed = true;
        v->any_placed = true;
        update_scroll(v); redraw(v);
        return TRUE;
    }
    case 0x1010: {                                                                             /* LVM_GETITEMPOSITION */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(POINT)) || !valid(v, (int)wp)) return FALSE;
        RECT b = bounds(v, (int)wp);
        if (v->dead) return FALSE;
        int x = b.left;
        if (view(v) == LV_REPORT) {
            if (!v->cols.empty()) {
                col_span_t cs0 = col_span(v, 0);
                if (v->dead) return FALSE;
                x = (cs0.left - v->xoff) + 2;
            } else {
                x = b.left + 2;
            }
        }
        *(POINT *)lp = { x, b.top };
        return TRUE;
    }
    case 0x1011: case 0x1057: return lp ? string_width(h, v->font, lv_text_in((const void *)lp, m == 0x1011)) : 0;   /* LVM_GETSTRINGWIDTHA/W */
    case 0x1012: case 0x1039: {                                                                /* LVM_HITTEST, LVM_SUBITEMHITTEST */
        LVHITTESTINFO_ *hi = (LVHITTESTINFO_ *)lp;
        size_t hsz = m == 0x1039 ? sizeof(*hi) : (offsetof(LVHITTESTINFO_, iItem) + sizeof(int));
        if (!hi || !tt_mem_writable(hi, hsz)) return -1;
        POINT hpt{};
        if (!tt_peek_copy(&hpt, &hi->pt, sizeof hpt)) return -1;
        int sub = 0;
        UINT hfl = 0;
        int hit = hittest(v, hpt, &hfl, m == 0x1039 ? &sub : nullptr, m == 0x1039);
        if (v->dead) return -1;
        hi->flags = hfl;
        hi->iItem = hit;
        if (m == 0x1039) hi->iSubItem = sub;
        else if (v->v6 && wp == (WPARAM)-1 && hi->iItem < 0) hi->flags = LVHT_NOWHERE;   /* Win11: the group form reports no ABOVE / TOLEFT bits */
        return hi->iItem;
    }
    case 0x1013: if (!valid(v, (int)wp)) return FALSE; ensure_visible(v, (int)wp, lp != 0); return TRUE;   /* LVM_ENSUREVISIBLE */
    case 0x1014: {                                                                             /* LVM_SCROLL: pixels */
        int dx = (int)wp, dy = (int)lp;
        NMLVSCROLL_ ns = {}; ns.dx = dx; ns.dy = dy;
        if (v->v6) lv_notify(v, &ns, LVN_BEGINSCROLL);
        if (v->dead) return TRUE;
        if (view(v) == LV_REPORT && !grouped(v)) { int rh = row_height(v); scroll_to(v, v->top + (dy >= 0 ? (dy + rh - 1) / rh : -((-dy + rh - 1) / rh)), v->xoff + dx, 0); }
        else if (view(v) == LV_LIST) { int cw = list_col_width(v); scroll_to(v, v->top + (dx >= 0 ? (dx + cw - 1) / cw : -((-dx + cw - 1) / cw)), 0, 0); }
        else scroll_to(v, 0, v->xoff + dx, v->yoff + dy);
        if (v->v6 && !v->dead) lv_notify(v, &ns, LVN_ENDSCROLL);
        return TRUE;
    }
    case 0x1015: if (owner_data(v)) v->cached_list_cx = -1; redraw(v); return TRUE;                 /* LVM_REDRAWITEMS */
    case 0x1016: if (!owner_data(v)) { for (lv_item &it : v->items) it.placed = false; v->any_placed = false; } update_scroll(v); redraw(v); return TRUE;   /* LVM_ARRANGE */
    case 0x1018: return (LRESULT)v->edit;                                                      /* LVM_GETEDITCONTROL */
    case 0x1017: case 0x1076: return (LRESULT)edit_label(v, (int)wp);                           /* LVM_EDITLABELA/W: -1 cancels */
    case 0x10B3: end_edit(v, false); return v->v6;   /* LVM_CANCELEDITLABEL. Not recorded: whether version 5.82, which answers 0, ends the edit */
    case LABEL_EDIT_END: if ((HWND)lp == v->edit) end_edit(v, wp != 0); return 0;
    case 0x0113:   /* WM_TIMER: the delayed start of editing after a click */
        if (wp == EDIT_TIMER) { kill_timer(h, EDIT_TIMER); if ((lv_style(v) & LVS_EDITLABELS) && valid(v, v->click_item)) edit_label(v, v->click_item); v->click_item = -1; }
        return 0;
    case 0x10A6: {   /* LVM_SETINSERTMARK */
        LVINSERTMARK_ snap{};
        if (!lp || !tt_mem_readable((const void *)lp, sizeof snap) || !tt_peek_copy(&snap, (const void *)lp, sizeof snap) || snap.cbSize != sizeof(LVINSERTMARK_)) return FALSE;
        RECT o; bool had = mark_rect(v, &o);
        v->mark_im = snap;
        if (had) invalidate_rect(h, o);
        if (mark_rect(v, &o)) invalidate_rect(h, o);
        return TRUE;
    }
    case 0x10A7: {   /* LVM_GETINSERTMARK */
        LVINSERTMARK_ *im = (LVINSERTMARK_ *)lp;
        if (!im || !tt_mem_writable(im, sizeof *im) || im->cbSize != sizeof(LVINSERTMARK_)) return FALSE;
        im->dwFlags = v->mark_im.dwFlags; im->iItem = v->mark_im.iItem; im->dwReserved = 0;
        return TRUE;
    }
    case 0x10A8: {   /* LVM_INSERTMARKHITTEST: the item nearest to the point, and its side */
        const POINT *pt_in = (const POINT *)wp; LVINSERTMARK_ *im = (LVINSERTMARK_ *)lp;
        POINT pt{};
        if (!pt_in || !im || !tt_mem_readable(pt_in, sizeof pt) || !tt_peek_copy(&pt, pt_in, sizeof pt) ||
            !tt_mem_writable(im, sizeof *im) || im->cbSize != sizeof(LVINSERTMARK_)) return FALSE;
        int best = -1; int64_t bestd = INT64_MAX;
        bool rows = view(v) == LV_REPORT || view(v) == LV_LIST;
        for (int i = 0; i < count(v); i++) {
            RECT b = bounds(v, i);
            if (v->dead) return FALSE;
            int64_t cx = ((int64_t)b.left + b.right) / 2 - pt.x, cy = ((int64_t)b.top + b.bottom) / 2 - pt.y;
            int64_t d = cx * cx + cy * cy;
            if (d < bestd) { bestd = d; best = i; }
        }
        im->iItem = best; im->dwFlags = 0;
        if (best >= 0 && valid(v, best)) {
            RECT b = bounds(v, best);
            if (v->dead) return FALSE;
            if (rows ? pt.y >= ((int64_t)b.top + b.bottom) / 2 : pt.x >= ((int64_t)b.left + b.right) / 2) im->dwFlags = 1;
        }
        return best >= 0;
    }
    case 0x10A9: { RECT r; if (!lp || !tt_mem_writable((void *)lp, sizeof r) || !mark_rect(v, &r)) return FALSE; *(RECT *)lp = r; return TRUE; }   /* LVM_GETINSERTMARKRECT */
    case 0x10AA: { COLORREF o = v->mark_color; v->mark_color = (COLORREF)lp; RECT r; if (mark_rect(v, &r)) invalidate_rect(h, r); return o; }   /* LVM_SETINSERTMARKCOLOR */
    case 0x10AB: return v->mark_color;   /* LVM_GETINSERTMARKCOLOR */
    case 0x1019: case 0x105F: return get_column(v, (int)wp, (LVCOLUMNW_ *)lp, m == 0x1019);  /* LVM_GETCOLUMNA/W */
    case 0x101A: case 0x1060: return set_column(v, (int)wp, (const LVCOLUMNW_ *)lp, m == 0x101A);   /* LVM_SETCOLUMNA/W */
    case 0x101B: case 0x1061: return insert_column(v, (int)wp, (const LVCOLUMNW_ *)lp, m == 0x101B);   /* LVM_INSERTCOLUMNA/W */
    case 0x101C: {                                                                             /* LVM_DELETECOLUMN */
        int i = (int)wp;
        if (i < 0 || i >= (int)v->cols.size()) return FALSE;
        v->cols.erase(v->cols.begin() + i);
        if (i > 0) for (lv_item &it : v->items) if (it.subs.size() >= (size_t)i) it.subs.erase(it.subs.begin() + (i - 1));
        if (i == 0) { v->cached_list_cx = -1; for (lv_item &it : v->items) { if (!it.subs.empty()) { it.text = it.subs[0].text; it.cb = it.subs[0].cb; it.subs.erase(it.subs.begin()); } } }
        if (v->header) { send(v->header, 0x1202 /* HDM_DELETEITEM */, wp, 0); if (v->dead) return TRUE; }
        update_scroll(v); redraw(v);
        return TRUE;
    }
    case 0x101D:                                                                               /* LVM_GETCOLUMNWIDTH */
        if (view(v) == LV_LIST) return list_col_width(v);
        return view(v) == LV_REPORT && (int)wp >= 0 && (int)wp < (int)v->cols.size() ? v->cols[(size_t)(int)wp].cx : 0;
    case 0x101E: return set_column_width(v, (int)wp, (short)UI_LOWORD(lp));                   /* LVM_SETCOLUMNWIDTH */
    case 0x101F: return (LRESULT)v->header;                                                    /* LVM_GETHEADER */
    case 0x1021: {                                                                             /* LVM_CREATEDRAGIMAGE */
        POINT *pt = (POINT *)lp;
        if (!valid(v, (int)wp) || !pt || !tt_mem_writable(pt, sizeof *pt)) return 0;
        UI("comctl32", ImageList_Create, HANDLE (WINAPI *)(int, int, UINT, int, int));
        UI("comctl32", ImageList_SetImageCount, BOOL (WINAPI *)(HANDLE, UINT));
        RECT r = bounds(v, (int)wp);
        if (v->dead) return 0;
        *pt = { r.left, r.top };
        int w = std::max(1, (int)(r.right - r.left)), hh = std::max(1, (int)(r.bottom - r.top));
        HANDLE himl = ImageList_Create_(w, hh, 0x21 /* ILC_COLOR32 | ILC_MASK */, 1, 1);
        if (himl && ImageList_SetImageCount_) ImageList_SetImageCount_(himl, 1);
        return (LRESULT)himl;
    }
    case 0x1022: {                                                                             /* LVM_GETVIEWRECT */
        RECT *r = (RECT *)lp;
        if (!r || !tt_mem_writable(r, sizeof *r)) return FALSE;
        int n = count(v), vw = view(v);
        if (grouped(v)) {
            int hgt = glayout_h(glayout(v)), w = vw == LV_REPORT ? total_width(v) : group_w(v);
            if (v->dead) return FALSE;
            *r = { -v->xoff, -v->yoff, w - v->xoff, hgt - v->yoff };
            return TRUE;
        }
        if (vw == LV_REPORT) {
            *r = { 0x7FFFFFFF, 0, 0, 0 };
            return TRUE;
        }
        if (vw == LV_LIST) {
            int maxr = 0, maxb = 0;
            if (n > 0) {
                int rows = rows_per_column(v), cw = list_col_width(v), rh = row_height(v);
                int rr = ((n - 1) / rows - v->top + 1) * cw;
                int bb = (n < rows ? n : rows) * rh;
                if (rr > maxr) maxr = rr;
                if (bb > maxb) maxb = bb;
            }
            *r = { 0, 0, maxr, maxb };
            return TRUE;
        }
        if (!n) { *r = { 0, 0, 0, 0 }; return TRUE; }
        int l = 0x7FFFFFFF, t = 0x7FFFFFFF, rr = 0, b = 0;
        bool od = owner_data(v);
        if (vw == LV_SMALLICON) {
            int cw = list_col_width(v), rh = row_height(v), per = cells_per_row(v, cw);
            n = count(v);   /* LVN_GETDISPINFO may have shrunk the list */
            for (int i = 0; i < n; i++) {
                int xl, yt;
                if (!od && v->items[(size_t)i].placed) { xl = v->items[(size_t)i].pos.x - v->xoff; yt = v->items[(size_t)i].pos.y - v->yoff; }
                else { xl = (i % per) * cw - v->xoff; yt = (i / per) * rh - v->yoff; }
                l = std::min(l, xl); t = std::min(t, yt); rr = std::max(rr, xl + cw); b = std::max(b, yt + rh);
            }
        } else {
            SIZE sp = icon_spacing(v); int per = cells_per_row(v, sp.cx);
            for (int i = 0; i < n; i++) {
                int xl, yt;
                if (!od && v->items[(size_t)i].placed) { xl = v->items[(size_t)i].pos.x - v->xoff; yt = v->items[(size_t)i].pos.y - v->yoff; }
                else { xl = (i % per) * sp.cx - v->xoff; yt = (i / per) * sp.cy - v->yoff; }
                l = std::min(l, xl); t = std::min(t, yt); rr = std::max(rr, xl + sp.cx); b = std::max(b, yt + sp.cy);
            }
        }
        *r = { l, t, rr, b };
        return TRUE;
    }
    case 0x1023: return (LRESULT)real(v->fg, COLOR_WINDOWTEXT);                                /* LVM_GETTEXTCOLOR */
    case 0x1024: v->fg = (COLORREF)lp; return TRUE;                                            /* LVM_SETTEXTCOLOR */
    case 0x1025: return (LRESULT)(v->textbk == CLR_DEFAULT_ ? real(v->bk, COLOR_WINDOW) : v->textbk);   /* LVM_GETTEXTBKCOLOR */
    case 0x1026: v->textbk = (COLORREF)lp; return TRUE;                                        /* LVM_SETTEXTBKCOLOR */
    case 0x1027:                                                                               /* LVM_GETTOPINDEX */
        if (grouped(v)) {   /* the first shown item below the column header */
            if (view(v) != LV_REPORT) return 0;
            RECT c; client_rect(h, &c);
            std::vector<int> on = gvisible(v, header_height(v), c.bottom);
            return on.empty() ? 0 : on[0];
        }
        return view(v) == LV_REPORT ? v->top : view(v) == LV_LIST ? v->top * rows_per_column(v) : 0;
    case 0x1028: return per_page(v);                                                           /* LVM_GETCOUNTPERPAGE */
    case 0x1029: {                                                                             /* LVM_GETORIGIN */
        if (!lp || !tt_mem_writable((void *)lp, sizeof(POINT))) return FALSE;
        if (!v->v6 && (view(v) == LV_REPORT || view(v) == LV_LIST)) return FALSE;
        *(POINT *)lp = { v->xoff, view(v) == LV_REPORT ? v->top * row_height(v) : v->yoff };
        return TRUE;
    }
    case 0x102A: if (!valid(v, (int)wp)) return FALSE; if (owner_data(v)) v->cached_list_cx = -1; redraw(v); return TRUE;                 /* LVM_UPDATE */
    case 0x102B: {                                                                             /* LVM_SETITEMSTATE (-1: all) */
        const LVITEMW_ *li = (const LVITEMW_ *)lp;
        constexpr size_t st_sz = offsetof(LVITEMW_, stateMask) + sizeof(UINT);
        LVITEMW_ snap{};
        if (!li || !tt_mem_readable(li, st_sz) || !tt_peek_copy(&snap, li, st_sz)) return FALSE;
        UINT mask = snap.stateMask, st = snap.state & mask;
        if ((int)wp == -1) {
            /* no item list may focus every item, nor select every item under LVS_SINGLESEL (Win11 26100) */
            if ((st & LVIS_FOCUSED) || ((lv_style(v) & LVS_SINGLESEL) && (st & LVIS_SELECTED))) return FALSE;
            if (owner_data(v)) {
                if (mask & LVIS_SELECTED) {
                    if (st & LVIS_SELECTED) {
                        int n = count(v);
                        if (n > 0) {
                            od_apply_all(v, LVIS_SELECTED, LVIS_SELECTED);
                            NMLISTVIEW_ nm = {};
                            nm.iItem = -1; nm.uNewState = LVIS_SELECTED; nm.uOldState = 0; nm.uChanged = LVIF_STATE;
                            lv_notify(v, &nm, LVN_ITEMCHANGED);
                            if (v->dead) return TRUE;
                        }
                    } else {
                        od_deselect_all(v);
                        if (v->dead) return TRUE;
                    }
                }
                if (mask & LVIS_FOCUSED) {
                    if (v->focus >= 0 && v->focus < count(v)) {
                        int oldf = v->focus;
                        set_state(v, oldf, 0, LVIS_FOCUSED);
                        if (v->dead) return TRUE;
                        NMLISTVIEW_ nm = {};
                        nm.iItem = -1; nm.uNewState = 0; nm.uOldState = LVIS_FOCUSED; nm.uChanged = LVIF_STATE;
                        lv_notify(v, &nm, LVN_ITEMCHANGED);
                        if (v->dead) return TRUE;
                    }
                }
                UINT other_mask = mask & ~(UINT)(LVIS_SELECTED | LVIS_FOCUSED);
                if (other_mask) {
                    int n = count(v);
                    if (n > 0) {
                        UINT other_st = st & other_mask;
                        od_apply_all(v, other_mask, other_st);
                        NMLISTVIEW_ nm = {};
                        nm.iItem = -1; nm.uNewState = other_st; nm.uOldState = other_st ? 0 : other_mask; nm.uChanged = LVIF_STATE;
                        lv_notify(v, &nm, LVN_ITEMCHANGED);
                        if (v->dead) return TRUE;
                    }
                }
                redraw(v);
                return TRUE;
            }
            for (int k = 0; k < count(v); k++) {
                if (snap.state == 0 && (state_of(v, k) & mask) == 0) continue;
                set_state(v, k, snap.state, mask);
                if (v->dead) return TRUE;
            }
            return TRUE;
        }
        if (!valid(v, (int)wp)) return FALSE;
        set_state(v, (int)wp, snap.state, mask);
        return TRUE;
    }
    case 0x102C: {                                                                             /* LVM_GETITEMSTATE */
        if (!valid(v, (int)wp)) return 0;
        UINT mask = (UINT)lp, st = state_of(v, (int)wp);
        UINT ask = v->cbmask & mask;
        if (ask) {
            UINT cs = 0;
            dispinfo(v, (int)wp, 0, LVIF_STATE, nullptr, nullptr, &cs, nullptr, nullptr, ask);
            st = (st & ~ask) | (cs & ask);
        }
        return st & mask;
    }
    case 0x102D: case 0x1073: {                                                                /* LVM_GETITEMTEXTA/W */
        const LVITEMW_ *li = (const LVITEMW_ *)lp;
        constexpr size_t gtsz = offsetof(LVITEMW_, cchTextMax) + sizeof(int);
        LVITEMW_ snap{};
        if (!li || !tt_mem_readable(li, gtsz) || !tt_peek_copy(&snap, li, gtsz) || !valid(v, (int)wp)) return 0;
        if (snap.iSubItem < 0 || (snap.iSubItem > 0 && (size_t)snap.iSubItem >= v->cols.size())) return 0;
        std::u16string txt = item_text(v, (int)wp, snap.iSubItem);
        return lv_text_out(txt, snap.pszText, snap.cchTextMax, m == 0x102D);
    }
    case 0x102E: case 0x1074: {                                                                /* LVM_SETITEMTEXTA/W */
        const LVITEMW_ *li = (const LVITEMW_ *)lp;
        constexpr size_t stsz = offsetof(LVITEMW_, pszText) + sizeof(void *);
        LVITEMW_ snap{};
        if (!li || !tt_mem_readable(li, stsz) || !tt_peek_copy(&snap, li, stsz)) return FALSE;
        LVITEMW_ c = {}; c.mask = LVIF_TEXT; c.iItem = (int)wp; c.iSubItem = snap.iSubItem; c.pszText = snap.pszText;
        return set_item(v, &c, m == 0x102E);
    }
    case 0x102F: {                                                                             /* LVM_SETITEMCOUNT */
        if (!owner_data(v)) { (void)tt::try_vec_grow(v->items, std::min<size_t>(wp, 0x10000)); return TRUE; } /* a hint: never std::terminate on a huge count */
        int n = (int)wp, prev = v->od_count;
        /* Win11 comctl32 documented LVS_OWNERDATA limit (100,000,000 items; pinned by wave_974 & test_h13_w8d_ctl_con_1440) */
        if (n < 0 || n > 100000000) return FALSE;
        UINT def = (v->ex & LVS_EX_CHECKBOXES) ? 0x1000u : 0u;
        if (n == 0) {
            v->od_state.clear();
        } else if (n < prev) {
            v->od_state.erase(v->od_state.lower_bound(n), v->od_state.end());
        } else if (n > prev) {
            if (prev == 0 || v->od_state.empty()) {
                if (v->od_state.find(0) == v->od_state.end() &&
                    !tt::try_alloc_probe(sizeof(std::pair<const int, UINT>) + 64u)) return FALSE;
                v->od_state[0] = def;
            } else if (v->od_state.rbegin()->second != def) {
                if (v->od_state.find(prev) == v->od_state.end() &&
                    !tt::try_alloc_probe(sizeof(std::pair<const int, UINT>) + 64u)) return FALSE;
                v->od_state[prev] = def;
            }
        }
        v->od_count = n; v->cached_list_cx = -1;
        if (v->focus >= n) v->focus = -1;
        if (v->mark >= n) v->mark = -1;
        if (n > prev) hd_winevent(h, 0x8000 /* EVENT_OBJECT_CREATE */, n);
        update_scroll(v); redraw(v);
        return TRUE;
    }
    case 0x1030: return sort_items(v, (compare_t)lp, (LPARAM)wp, false);                       /* LVM_SORTITEMS */
    case 0x1051: return sort_items(v, (compare_t)lp, (LPARAM)wp, true);                        /* LVM_SORTITEMSEX */
    case 0x1032: return selected_count(v);                                                     /* LVM_GETSELECTEDCOUNT */
    case 0x1033: {                                                                             /* LVM_GETITEMSPACING */
        if (wp) { int w = list_col_width(v); return UI_MAKELONG(w, row_height(v)); }
        SIZE s = raw_icon_spacing(v); return UI_MAKELONG((WORD)s.cx, (WORD)s.cy);
    }
    case 0x1035: {                                                                             /* LVM_SETICONSPACING */
        SIZE old = raw_icon_spacing(v);
        if (lp == (LPARAM)-1) {
            v->icon_cx = -1; v->icon_cy = -1;
        } else {
            int nx = (int)(WORD)UI_LOWORD(lp), ny = (int)(WORD)UI_HIWORD(lp);
            if (nx != 0) v->icon_cx = nx;
            if (ny != 0) v->icon_cy = ny;
        }
        v->gl_dirty = true; update_scroll(v); redraw(v);
        return UI_MAKELONG((WORD)old.cx, (WORD)old.cy);
    }
    case 0x1040: {                                                                             /* LVM_APPROXIMATEVIEWRECT */
        int n = (int)wp;
        if (n == -1) n = count(v);
        int max_x = (short)UI_LOWORD(lp), max_y = (short)UI_HIWORD(lp);
        int vw = view(v);
        if (vw == LV_REPORT) {
            if (!v->header && !(lv_style(v) & LVS_NOCOLUMNHEADER)) ensure_header(v);
            int hh = header_height(v);
            if (!hh && !(lv_style(v) & LVS_NOCOLUMNHEADER)) hh = lv_font_height(v) + 6;
            hh += metric(3 /* SM_CYHSCROLL */) + 4;
            int w = total_width(v);
            int h = hh + n * row_height(v);
            return UI_MAKELONG((WORD)w, (WORD)h);
        }
        if (vw == LV_ICON) {
            SIZE sp = icon_spacing(v);
            int per_row = (max_x > 0 && sp.cx > 0) ? std::max(1, max_x / (int)sp.cx) : std::max(1, n);
            int cols = n <= 0 ? 1 : (n < per_row ? n : per_row);
            int rows = n <= 0 ? 0 : (n + per_row - 1) / per_row;
            return UI_MAKELONG((WORD)(cols * sp.cx + 2), (WORD)(rows * sp.cy + 2));
        }
        int cw = list_col_width(v), rh = row_height(v);
        if (vw == LV_LIST) {
            int per_col = (max_y > 0 && rh > 0) ? std::max(1, max_y / rh) : std::max(1, n);
            int rows = n <= 0 ? 0 : (n < per_col ? n : per_col);
            int cols = n <= 0 ? 1 : (n + per_col - 1) / per_col;
            return UI_MAKELONG((WORD)(cols * cw + 2), (WORD)(rows * rh + 2));
        }
        int per_row = (max_x > 0 && cw > 0) ? std::max(1, max_x / cw) : std::max(1, n);
        int cols = n <= 0 ? 1 : (n < per_row ? n : per_row);
        int rows = n <= 0 ? 0 : (n + per_row - 1) / per_row;
        return UI_MAKELONG((WORD)(cols * cw + 2), (WORD)(rows * rh + 2));
    }
    case 0x1036: {                                                                             /* LVM_SETEXTENDEDLISTVIEWSTYLE */
        DWORD mask = wp ? (DWORD)wp : 0xFFFFFFFF, old = v->ex;
        v->ex = (v->ex & ~mask) | ((DWORD)lp & mask);
        if (view(v) == LV_REPORT && (v->ex & (LVS_EX_HEADERDRAGDROP | LVS_EX_GRIDLINES | LVS_EX_FULLROWSELECT))) {
            ensure_header(v);
            if (v->dead) return old;
        }
        if ((v->ex ^ old) & LVS_EX_CHECKBOXES) v->cached_list_cx = -1;
        if ((v->ex & LVS_EX_CHECKBOXES) && !(old & LVS_EX_CHECKBOXES)) {   /* enabling resets every item to unchecked (0x1000) */
            if (owner_data(v)) od_apply_all(v, LVIS_STATEIMAGEMASK, 0x1000u);
            else for (lv_item &it : v->items) it.state = (it.state & ~(UINT)LVIS_STATEIMAGEMASK) | 0x1000u;
        }
        update_scroll(v); redraw(v);
        return old;
    }
    case 0x1037: return v->ex;                                                                 /* LVM_GETEXTENDEDLISTVIEWSTYLE */
    case 0x1038: {                                                                             /* LVM_GETSUBITEMRECT */
        RECT *r = (RECT *)lp;
        if (!r || !tt_mem_writable(r, sizeof *r)) return FALSE;
        int sub = r->top, code = r->left;
        if (sub == 0) return get_item_rect(v, (int)wp, r);   /* the item itself, in every view */
        /* a subitem's rect is computed for any item index, existing or not (Windows) */
        if (view(v) != LV_REPORT || sub < 0 || code < 0 || code > 3) return FALSE;
        if ((size_t)sub >= v->cols.size()) {   /* no such column: an empty rect at the item's row */
            int y = report_row_y(v, (int)wp);
            *r = { -v->xoff, y, -v->xoff, (int)((long long)y + row_height(v)) };
            return TRUE;
        }
        *r = sub_rect(v, (int)wp, sub, code == 3 ? 0 : code);
        return TRUE;
    }
    case 0x103A: if (!v->header) return FALSE; { LRESULT r = send(v->header, 0x1212, wp, lp); if (!v->dead) redraw(v); return r; }   /* LVM_SETCOLUMNORDERARRAY */
    case 0x103B: return v->header ? send(v->header, 0x1211, wp, lp) : FALSE;                   /* LVM_GETCOLUMNORDERARRAY */
    case 0x103C: { int o = v->hot; v->hot = (int)wp; return o; }                               /* LVM_SETHOTITEM */
    case 0x103D: return v->hot;                                                                /* LVM_GETHOTITEM */
    case 0x103E: { HANDLE o = v->hot_cursor; v->hot_cursor = (HANDLE)lp; return (LRESULT)o; }   /* LVM_SETHOTCURSOR */
    case 0x103F: {                                                                              /* LVM_GETHOTCURSOR */
        if (!v->hot_cursor) {
            UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
            v->hot_cursor = LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32649 /* IDC_HAND */);
        }
        return (LRESULT)v->hot_cursor;
    }
    case 0x1042: return v->mark;                                                               /* LVM_GETSELECTIONMARK */
    case 0x1043: {                                                                              /* LVM_SETSELECTIONMARK */
        int o = v->mark, nm = (int)lp;
        if (nm >= -1 && nm < count(v)) v->mark = nm;
        return o;
    }
    case 0x1044: case 0x108A: {                                                                 /* LVM_SETBKIMAGEA/W */
        struct LVBKIMAGE_ { ULONG ulFlags; HANDLE hbm; void *pszImage; UINT cchImageMax; int xOff, yOff; };
        const LVBKIMAGE_ *bi = (const LVBKIMAGE_ *)lp;
        if (!bi || !tt_mem_readable(bi, sizeof *bi)) return FALSE;
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
        /* Win11 26100 (listview.c:7660,7663): delete stored bk_hbm unconditionally before validating bi->hbm */
        if (v->bk_hbm) { DeleteObject_(v->bk_hbm); v->bk_hbm = nullptr; }
        if ((bi->ulFlags & 3) == 1 /* LVBKIF_SOURCE_HBITMAP */ && bi->hbm) {
            BYTE bm[32];
            if (!GetObjectW_(bi->hbm, sizeof bm, bm)) return FALSE;
            v->bk_hbm = bi->hbm;
            return v->v6 ? TRUE : FALSE;
        }
        return FALSE;
    }
    case 0x1045: case 0x108B: {                                                                 /* LVM_GETBKIMAGEA/W */
        struct LVBKIMAGE_ { ULONG ulFlags; HANDLE hbm; void *pszImage; UINT cchImageMax; int xOff, yOff; };
        LVBKIMAGE_ *bi = (LVBKIMAGE_ *)lp;
        if (!bi || !tt_mem_writable(bi, sizeof *bi)) return FALSE;
        bi->ulFlags = v->bk_hbm ? 1 : 0;
        bi->hbm = v->bk_hbm;
        return TRUE;
    }
    case 0x1047: { DWORD o = v->hover_time; v->hover_time = (DWORD)lp; return (LRESULT)o; }    /* LVM_SETHOVERTIME */
    case 0x1048: return (LRESULT)v->hover_time;                                                /* LVM_GETHOVERTIME */
    case 0x108C: v->selected_col = (int)wp; redraw(v); return 1;                               /* LVM_SETSELECTEDCOLUMN */
    case 0x108E: return v->v6 ? set_view(v, (int)wp) : 0;                                      /* LVM_SETVIEW (v6 only) */
    case 0x108F: return v->v6 ? view(v) : 0;                                                   /* LVM_GETVIEW (v6 only) */
    case 0x10AE: return v->selected_col;                                                       /* LVM_GETSELECTEDCOLUMN */
    case 0x10B4: {                                                                             /* LVM_MAPINDEXTOID */
        if (owner_data(v) || !valid(v, (int)wp)) return (LRESULT)-1;
        return v->items[(size_t)(int)wp].id;
    }
    case 0x10B5: {                                                                             /* LVM_MAPIDTOINDEX */
        if (owner_data(v)) return (LRESULT)-1;
        for (size_t k = 0; k < v->items.size(); k++) if (v->items[k].id == (UINT)wp) return (LRESULT)k;
        return (LRESULT)-1;
    }
    case 0x10D3: {                                                                             /* LVM_GETNEXTITEMINDEX */
        struct LVITEMINDEX_ { int iItem, iGroup; };
        auto *idx = (LVITEMINDEX_ *)wp;
        if (!idx || !tt_mem_writable(idx, sizeof *idx)) return FALSE;
        int ni = next_item(v, idx->iItem, (UINT)UI_LOWORD(lp));
        idx->iItem = ni; idx->iGroup = 0;
        return ni >= 0;
    }
    case 0x10B6: {                                                                             /* LVM_ISITEMVISIBLE */
        if (!valid(v, (int)wp)) return FALSE;
        RECT c; client_rect(h, &c); c.top += header_height(v);
        RECT b = bounds(v, (int)wp);
        if (v->dead) return FALSE;
        return b.bottom > c.top && b.top < c.bottom && b.right > c.left && b.left < c.right && !(grouped(v) && b.bottom <= b.top);
    }
    /* ---- groups ---- */
    case 0x109D: {                                                                             /* LVM_ENABLEGROUPVIEW: 1 changed, 0 unchanged, -1 failed */
        if (owner_data(v)) return -1;   /* virtual lists have no groups */
        if (v->group_view == (wp != 0)) return 0;
        v->group_view = wp != 0;
        if (!v->v6) return 1;   /* the items stay where they are */
        v->top = 0; v->yoff = 0;
        groups_changed(v);
        return 1;
    }
    case 0x10AF: return v->group_view && !owner_data(v);                                      /* LVM_ISGROUPVIEWENABLED */
    case 0x1091: return insert_group(v, (int)wp, (const void *)lp);                           /* LVM_INSERTGROUP */
    case 0x109F: {                                                                             /* LVM_INSERTGROUPSORTED: LVINSERTGROUPSORTED */
        const char *p = (const char *)wp;
        group_compare_t cmp; void *data;
        if (!p || !tt_mem_readable(p, 2 * sizeof(void *))) return -1;
        memcpy(&cmp, p, sizeof cmp); memcpy(&data, p + sizeof(void *), sizeof data);
        return cmp ? insert_group(v, -1, p + 2 * sizeof(void *), cmp, data) : -1;
    }
    case 0x1093: return set_group(v, (int)wp, (const void *)lp);                              /* LVM_SETGROUPINFO */
    case 0x1095: { int gi = group_index(v, (int)wp); return get_group(v, gi, (void *)lp) ? v->groups[(size_t)gi].id : -1; }   /* LVM_GETGROUPINFO: the id */
    case 0x1099: return get_group(v, (int)wp, (void *)lp);                                    /* LVM_GETGROUPINFOBYINDEX */
    case 0x1096: return remove_group(v, (int)wp);                                             /* LVM_REMOVEGROUP */
    case 0x10A0:                                                                               /* LVM_REMOVEALLGROUPS: the items stay, without groups */
        v->groups.clear(); v->group_idx.clear(); v->group_list = false;
        for (lv_item &it : v->items) if (it.group != I_GROUPIDCALLBACK) it.group = I_GROUPIDNONE;
        groups_changed(v);
        return 1;
    case 0x10A1: return group_index(v, (int)wp) >= 0;                                         /* LVM_HASGROUP */
    case 0x1098: return (LRESULT)v->groups.size();                                             /* LVM_GETGROUPCOUNT */
    case 0x105C: { int gi = group_index(v, (int)wp); return gi < 0 ? 0 : v->groups[(size_t)gi].state & (UINT)lp; }   /* LVM_GETGROUPSTATE */
    case 0x109E: return sort_groups(v, (group_compare_t)wp, (void *)lp);                      /* LVM_SORTGROUPS */
    case 0x1062: {                                                                             /* LVM_GETGROUPRECT: the type comes in top */
        RECT *r = (RECT *)lp, out;
        if (!r || !tt_mem_writable(r, sizeof *r) || !group_rect(v, (int)wp, r->top, &out)) return FALSE;
        *r = out;
        return TRUE;
    }
    case 0x109B: case 0x109C: {                                                                /* LVM_SETGROUPMETRICS, LVM_GETGROUPMETRICS */
        LVGROUPMETRICS_ *gm = (LVGROUPMETRICS_ *)lp, in;
        if (!gm || !(m == 0x109B ? tt_mem_readable(gm, sizeof in) : tt_mem_writable(gm, sizeof in))) return 0;
        memcpy(&in, gm, sizeof in);
        if (in.cbSize < sizeof in) return 0;
        LVGROUPMETRICS_ &s = m == 0x109B ? v->gm : in, &f = m == 0x109B ? in : v->gm;   /* to, from */
        if (in.mask & LVGMF_BORDERSIZE) { s.Left = f.Left; s.Top = f.Top; s.Right = f.Right; s.Bottom = f.Bottom; }
        if (in.mask & LVGMF_BORDERCOLOR) { s.crLeft = f.crLeft; s.crTop = f.crTop; s.crRight = f.crRight; s.crBottom = f.crBottom; }
        if (in.mask & LVGMF_TEXTCOLOR) { s.crHeader = f.crHeader; s.crFooter = f.crFooter; }
        if (m == 0x109B) { v->gm.mask |= in.mask & 7; redraw(v); }
        else memcpy(gm, &in, sizeof in);
        return 0;
    }
    case 0x109A: case 0x1097: return 0;   /* LVM_MOVEITEMTOGROUP, LVM_MOVEGROUP: not implemented by Windows either */
    case 0x2005: { bool o = v->unicode_notify; v->unicode_notify = wp != 0; return o; }      /* CCM_SETUNICODEFORMAT */
    case 0x2006: return v->unicode_notify;                                                     /* CCM_GETUNICODEFORMAT */
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_header_proc(void) { return (WNDPROC)header_proc; }
WNDPROC tt_listview_proc(void) { return (WNDPROC)listview_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_listview, (void *)header_proc, (void *)listview_proc)
