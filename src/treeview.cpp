/*
 * comctl32: the tree view (SysTreeView32).
 *
 * Items form a tree under an invisible root; HTREEITEM is the item's address, validated against the
 * set of live items. Items have text (or LPSTR_TEXTCALLBACK), images (normal, selected, or
 * I_IMAGECALLBACK), lParam, state (selected, expanded, expanded-once, bold, cut, drop-highlighted,
 * state image for TVS_CHECKBOXES) and a children count (or I_CHILDRENCALLBACK).
 *
 *  - TVM_* in both character sets: insert (TVI_FIRST / TVI_LAST / TVI_SORT / after an item), delete
 *    (TVN_DELETEITEM for every item, the selection moves on), get/set item, expand / collapse /
 *    toggle / collapse-reset (TVN_ITEMEXPANDING can refuse, TVN_ITEMEXPANDED; a TVM_EXPAND notifies
 *    only until the item has been expanded once, as on Windows), select (caret with
 *    TVN_SELCHANGING / TVN_SELCHANGED, drop highlight, first visible), the TVGN_* navigation,
 *    item rectangles, hit-testing, ensure-visible, sorting (by text or with a callback), indent,
 *    item height, colours, image lists, counts.
 *  - Keyboard: arrows (Left collapses or goes to the parent, Right expands or goes to the first
 *    child), Home/End, Page Up/Down, + - *, Space for check boxes, Enter (NM_RETURN), type-ahead,
 *    TVN_KEYDOWN. Mouse: buttons toggle, clicks select (NM_CLICK), check boxes toggle, double clicks
 *    toggle unless NM_DBLCLK is handled, right clicks (NM_RCLICK, then WM_CONTEXTMENU), drag start
 *    (TVN_BEGINDRAG / TVN_BEGINRDRAG).
 *  - Painting: dotted lines, +/- buttons, check boxes or state images, images, text, the selection
 *    (full row with TVS_FULLROWSELECT), NM_CUSTOMDRAW (prepaint and item stages, colours).
 *  - Scrolling through the window's scroll bars and the wheel.
 */
#include "ui.h"
#include "controls_ref.h"
#include "merge_sort.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/retire_drain.h"
#include "util/take_msg.h"
#include "util/try_alloc.h"
#include "util/guest_probe.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <mutex>
#include <new>
#include <set>
#include <unordered_set>
#include <vector>

using namespace tt_ui;

namespace {

#define TVI_ROOT_ ((void *)(ULONG_PTR)-0x10000)
#define TVI_FIRST_ ((void *)(ULONG_PTR)-0xFFFF)
#define TVI_LAST_ ((void *)(ULONG_PTR)-0xFFFE)
#define TVI_SORT_ ((void *)(ULONG_PTR)-0xFFFD)
enum { TVIF_TEXT = 1, TVIF_IMAGE = 2, TVIF_PARAM = 4, TVIF_STATE = 8, TVIF_HANDLE = 0x10, TVIF_SELECTEDIMAGE = 0x20, TVIF_CHILDREN = 0x40, TVIF_INTEGRAL = 0x80,
       TVIF_STATEEX = 0x100, TVIF_EXPANDEDIMAGE = 0x200 };
enum { TVIS_SELECTED = 2, TVIS_CUT = 4, TVIS_DROPHILITED = 8, TVIS_BOLD = 0x10, TVIS_EXPANDED = 0x20, TVIS_EXPANDEDONCE = 0x40, TVIS_EXPANDPARTIAL = 0x80,
       TVIS_STATEIMAGEMASK = 0xF000 };
enum { TVS_HASBUTTONS = 1, TVS_HASLINES = 2, TVS_LINESATROOT = 4, TVS_DISABLEDRAGDROP = 0x10, TVS_SHOWSELALWAYS = 0x20, TVS_NOTOOLTIPS = 0x80, TVS_CHECKBOXES = 0x100,
       TVS_SINGLEEXPAND = 0x400, TVS_FULLROWSELECT = 0x1000, TVS_NOSCROLL = 0x2000, TVS_NONEVENHEIGHT = 0x4000 };
enum { TVHT_NOWHERE = 1, TVHT_ONITEMICON = 2, TVHT_ONITEMLABEL = 4, TVHT_ONITEMINDENT = 8, TVHT_ONITEMBUTTON = 0x10, TVHT_ONITEMRIGHT = 0x20,
       TVHT_ONITEMSTATEICON = 0x40, TVHT_ABOVE = 0x100, TVHT_BELOW = 0x200, TVHT_TORIGHT = 0x400, TVHT_TOLEFT = 0x800 };
/* notification codes: the ANSI ones; the Unicode codes are 49 lower */
enum { TVN_BEGINLABELEDIT = -410, TVN_ENDLABELEDIT = -411, TVS_EDITLABELS = 8 };
constexpr UINT_PTR EDIT_TIMER = 0x7F11;
enum { TVN_SELCHANGING = -401, TVN_SELCHANGED = -402, TVN_GETDISPINFO = -403, TVN_ITEMEXPANDING = -405, TVN_ITEMEXPANDED = -406,
       TVN_BEGINDRAG = -407, TVN_BEGINRDRAG = -408, TVN_DELETEITEM = -409, TVN_KEYDOWN = -412, TVN_SINGLEEXPAND = -415,
       TVN_ITEMCHANGINGW = -417, TVN_ITEMCHANGEDW = -419 };
enum { NM_CLICK = -2, NM_DBLCLK = -3, NM_RETURN = -4, NM_RCLICK = -5, NM_SETFOCUS = -7, NM_KILLFOCUS = -8, NM_CUSTOMDRAW = -12 };
enum { TVC_UNKNOWN = 0, TVC_BYMOUSE = 1, TVC_BYKEYBOARD = 2 };
struct NMTVITEMCHANGE_ { NMHDR_ hdr; UINT uChanged; void *hItem; UINT uStateNew, uStateOld; LPARAM lParam; };

struct TVITEMW_ { UINT mask; void *hItem; UINT state, stateMask; void *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam; };
struct TVITEMEXW_ {
    UINT mask; void *hItem; UINT state, stateMask; void *pszText; int cchTextMax, iImage, iSelectedImage, cChildren; LPARAM lParam;
    int iIntegral; UINT uStateEx; HWND hwnd; int iExpandedImage, iReserved;
};
struct TVINSERTSTRUCTW_ { void *hParent, *hInsertAfter; union { TVITEMEXW_ itemex; TVITEMW_ item; }; };
static_assert(sizeof(TVITEMW_) == (TT_64 ? 56 : 40) && sizeof(TVITEMEXW_) == (TT_64 ? 80 : 60) && sizeof(TVINSERTSTRUCTW_) == (TT_64 ? 96 : 68), "TVITEM/TVINSERTSTRUCT layout");
static_assert(offsetof(TVITEMEXW_, iIntegral) == (TT_64 ? 56 : 40) && offsetof(TVITEMEXW_, uStateEx) == (TT_64 ? 60 : 44) &&
              offsetof(TVITEMEXW_, hwnd) == (TT_64 ? 64 : 48) && offsetof(TVITEMEXW_, iExpandedImage) == (TT_64 ? 72 : 52) &&
              offsetof(TVINSERTSTRUCTW_, item) == (TT_64 ? 16 : 8), "TVITEMEX/TVINSERTSTRUCT offsets");
using TVITEMN_ = TVITEMW_;   /* TVITEM in notifications */
struct NMTREEVIEW_ { NMHDR_ hdr; UINT action; TVITEMN_ itemOld, itemNew; POINT ptDrag; };
struct NMTVDISPINFO_ { NMHDR_ hdr; TVITEMN_ item; };
#pragma pack(push, 1)
struct NMTVKEYDOWN_ { NMHDR_ hdr; WORD wVKey; UINT flags; };
#pragma pack(pop)
struct TVHITTESTINFO_ { POINT pt; UINT flags; void *hItem; };
struct NMCUSTOMDRAW_ { NMHDR_ hdr; DWORD dwDrawStage; HDC hdc; RECT rc; DWORD_PTR dwItemSpec; UINT uItemState; LPARAM lItemlParam; };
struct NMTVCUSTOMDRAW_ { NMCUSTOMDRAW_ nmcd; COLORREF clrText, clrTextBk; int iLevel; };
typedef int (WINAPI *compare_t)(LPARAM, LPARAM, LPARAM);
struct TVSORTCB_ { void *hParent; compare_t lpfnCompare; LPARAM lParam; };

/* Layout prefix matches Windows HTREEITEM (_ITEM_DATA / _ITEM_DATA_V6):
 * parent, next_sib, first_child at offsets 0, ptr, 2*ptr; width at 5*ptr+6 (v5) and 6*ptr+10 (v6). */
struct node;
struct sort_probe { const std::u16string *text; };
struct node_sort_cmp {
    using is_transparent = void;
    bool operator()(const node *a, const node *b) const;
    bool operator()(const node *a, const sort_probe &p) const;
    bool operator()(const sort_probe &p, const node *b) const;
};
using sort_set_t = std::set<node *, node_sort_cmp>;

struct node {
    node *parent = nullptr, *next_sib = nullptr, *first_child = nullptr;
    node *prev_sib = nullptr;
    void *pad_ptr1_ = nullptr;
    DWORD pad_dw_v5_ = 0;
    WORD pad_w_v5_ = 0, width_v5_ = 0;
#if TT_64
    DWORD pad_dw_v6_[2] = {};
#else
    DWORD pad_dw_v6_ = 0;
#endif
    WORD pad_w_v6_ = 0, width_v6_ = 0;
    node *last_child = nullptr;
    size_t kid_count = 0;
    sort_set_t *sort_idx = nullptr;
    uint64_t sort_seq = 0;
    bool sorted_ci = true;
    std::u16string text; bool cb = false;
    int image = 0, selimage = 0, children = 0;   /* children: 0/1 as set, -1 I_CHILDRENCALLBACK, -2 from the kids */
    LPARAM lparam = 0;
    UINT state = 0;
    int integral = 1;
    UINT state_ex = 0;
    int exp_image = 0xFFFE;   /* (WORD)I_IMAGENONE */
    int cached_w = -1;
    uint64_t vis_gen = 0;
    int vis_row = -1;
    DWORD owner_tid = 0;
    bool deleting = false;
    ~node() { delete sort_idx; }
};
inline bool node_sort_cmp::operator()(const node *a, const node *b) const
{
    int c = ci_compare(a->text, b->text);
    return c != 0 ? c < 0 : a->sort_seq < b->sort_seq;
}
inline bool node_sort_cmp::operator()(const node *a, const sort_probe &p) const
{
    return ci_compare(a->text, *p.text) <= 0;
}
inline bool node_sort_cmp::operator()(const sort_probe &p, const node *b) const
{
    return ci_compare(*p.text, b->text) < 0;
}
static inline void invalidate_sort_idx(node *p)
{
    if (!p) return;
    if (p->sort_idx) { delete p->sort_idx; p->sort_idx = nullptr; }
    p->sorted_ci = false;
}
static inline void kids_snapshot(const node *p, std::vector<node *> &out)
{
    out.clear();
    out.reserve(p->kid_count);
    for (node *k = p->first_child; k; k = k->next_sib) out.push_back(k);
}
static inline void link_child_first(node *p, node *n)
{
    n->prev_sib = nullptr;
    n->next_sib = p->first_child;
    if (p->first_child) p->first_child->prev_sib = n;
    else p->last_child = n;
    p->first_child = n;
    p->kid_count++;
}
static inline void link_child_last(node *p, node *n)
{
    n->prev_sib = p->last_child;
    n->next_sib = nullptr;
    if (p->last_child) p->last_child->next_sib = n;
    else p->first_child = n;
    p->last_child = n;
    p->kid_count++;
}
static inline void link_child_after(node *p, node *after, node *n)
{
    n->prev_sib = after;
    n->next_sib = after->next_sib;
    if (after->next_sib) after->next_sib->prev_sib = n;
    else p->last_child = n;
    after->next_sib = n;
    p->kid_count++;
}
static inline void link_child_before(node *p, node *before, node *n)
{
    n->prev_sib = before->prev_sib;
    n->next_sib = before;
    if (before->prev_sib) before->prev_sib->next_sib = n;
    else p->first_child = n;
    before->prev_sib = n;
    p->kid_count++;
}
static inline void unlink_child(node *p, node *n)
{
    if (n->prev_sib) n->prev_sib->next_sib = n->next_sib;
    else if (p->first_child == n) p->first_child = n->next_sib;
    if (n->next_sib) n->next_sib->prev_sib = n->prev_sib;
    else if (p->last_child == n) p->last_child = n->prev_sib;
    n->prev_sib = n->next_sib = nullptr;
    if (p->kid_count > 0) p->kid_count--;
}
static_assert(offsetof(node, parent) == 0 && offsetof(node, next_sib) == sizeof(void *) &&
              offsetof(node, first_child) == 2 * sizeof(void *) &&
              offsetof(node, width_v5_) == 5 * sizeof(void *) + 6 &&
              offsetof(node, width_v6_) == 6 * sizeof(void *) + 10, "HTREEITEM layout");

pthread_mutex_t g_tv_nodes_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<node *> g_tv_live_nodes;

struct treeview : tt::ctl_base {
    HWND hwnd;
    node root;
    std::unordered_set<node *> live;
    node *sel = nullptr, *drop = nullptr;
    int top = 0, xoff = 0, vis_count = -1;           /* first visible row, horizontal offset, cached visible count (-1 invalid) */
    std::vector<node *> vis_cache;
    uint64_t vis_gen = 0;
    bool vis_dirty = true;
    int indent = 19, item_h = 0, cached_font_h = -1;     /* item_h 0: from the font; cached_font_h: -1 invalid */
    HANDLE il[3] = {}, own_state_il = nullptr, font = nullptr;
    COLORREF bk = CLR_DEFAULT_, fg = CLR_DEFAULT_, line = CLR_DEFAULT_;
    DWORD ex = 0;
    bool unicode_notify = true, focused = false, redraw = true, in_scroll = false, dragging = false, deleting = false, scroll_dirty = false;
    POINT down = {}; node *down_item = nullptr;
    std::u16string search; uint64_t search_time = 0;
    HWND edit = nullptr, tips = nullptr; node *edit_item = nullptr, *click_item = nullptr;   /* label editing & tooltips */
    node *mark = nullptr; bool mark_after = false; COLORREF mark_color = 0;   /* the insert mark */
    UINT scroll_time = 100;
    uint64_t next_sort_seq = 0;
    treeview *next_retired = nullptr;
};
treeview *g_tv_retired_head = nullptr;
void tv_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_tv_drain_hook, tv_drain_retired)
void tv_repush_retired(void *p)
{
    auto *list = static_cast<treeview *>(p);
    if (!list) return;
    treeview *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    treeview *h = __atomic_load_n(&g_tv_retired_head, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_tv_retired_head, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_tv_drain_hook);
}
void tv_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_tv_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_tv_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, tv_repush_retired, /*at_end=*/true);
    treeview *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_tv_retired_head, (treeview *)nullptr, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        treeview *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush_u.held(list);
        }
        delete cur;
    }
    repush_u.end();
}
void tv_retire(treeview *t)
{
    treeview *h = __atomic_load_n(&g_tv_retired_head, __ATOMIC_RELAXED);
    do { t->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_tv_retired_head, &h, t, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_tv_drain_hook);
}
DWORD tv_style(treeview *t) { return style_of(t->hwnd); }
node *item_of(treeview *t, void *h) { node *n = (node *)h; return n && t->live.count(n) ? n : nullptr; }
node *any_live_item(treeview *t, void *h)
{
    if (node *n = item_of(t, h)) return n;
    node *n = (node *)h;
    if (!n) return nullptr;
    UI("kernel32", GetCurrentThreadId, DWORD (WINAPI *)(void));
    DWORD cur_tid = GetCurrentThreadId_();
    tt::ScopedLock lk(g_tv_nodes_mu);
    return (g_tv_live_nodes.count(n) && n->owner_tid == cur_tid) ? n : nullptr;
}
void set_cached_w(node *n, int w)
{
    n->cached_w = w;
    WORD ww = w > 0 ? (WORD)w : 0;
    n->width_v5_ = ww;
    n->width_v6_ = ww;
}
void ensure_checkbox_imagelist(treeview *t)
{
    if (t->il[2]) return;
    UI("comctl32", ImageList_Create, HANDLE (WINAPI *)(int, int, UINT, int, int));
    UI("comctl32", ImageList_Add, int (WINAPI *)(HANDLE, HANDLE, HANDLE));
    UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC));
    UI("gdi32", CreateCompatibleBitmap, HANDLE (WINAPI *)(HDC, int, int));
    UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    HANDLE himl = ImageList_Create_(13, 13, 0x0021 /* ILC_COLOR32 | ILC_MASK */, 3, 1);
    if (himl) {
        HDC dc = CreateCompatibleDC_(nullptr);
        if (dc) {
            HANDLE bm = CreateCompatibleBitmap_(dc, 39, 13);
            if (bm) { ImageList_Add_(himl, bm, nullptr); DeleteObject_(bm); }
            DeleteDC_(dc);
        }
        t->il[2] = himl;
        t->own_state_il = himl;
    }
    for (node *n : t->live)
        n->state = (n->state & ~(UINT)TVIS_STATEIMAGEMASK) | (1u << 12);
}
void redraw(treeview *t) { if (t->redraw) invalidate(t->hwnd); }
int level_of(const node *n) { int l = 0; for (const node *p = n->parent; p && p->parent; p = p->parent) l++; return l; }
bool expanded(const node *n) { return n->state & TVIS_EXPANDED; }

UINT code(treeview *t, int ansi_code) { return (UINT)(t->unicode_notify ? ansi_code - 49 : ansi_code); }
template <class T>
LRESULT tv_notify(treeview *t, T *nm, int c) { return notify(t->hwnd, nm, (UINT)c); }
void fill_tvitem(TVITEMN_ *it, node *n)
{
    if (!n) return;
    it->mask = TVIF_HANDLE | TVIF_STATE | TVIF_PARAM | TVIF_IMAGE | TVIF_SELECTEDIMAGE;
    it->hItem = n; it->state = n->state; it->stateMask = 0xFFFF; it->lParam = n->lparam; it->iImage = n->image; it->iSelectedImage = n->selimage;
}
std::u16string tv_text_in(const void *p, bool ansi);
int tv_text_out(const std::u16string &s, void *buf, int n, bool ansi);
/* TVN_GETDISPINFO for the parts the parent keeps */
void dispinfo(treeview *t, node *n, UINT mask, std::u16string *text, int *image, int *selimage, int *children, UINT *out_state = nullptr)
{
    struct DispBuf { NMTVDISPINFO_ di; WCHAR wbuf[1025]; char abuf[1025]; };
    tt::GuestScratch<DispBuf> gb;
    if (!gb) return;
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    NMTVDISPINFO_ &di = gb->di;
    di.item.mask = mask; di.item.hItem = n; di.item.state = n->state; di.item.lParam = n->lparam;
    gb->wbuf[0] = gb->wbuf[1024] = 0; gb->abuf[0] = gb->abuf[1024] = 0;
    di.item.pszText = t->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf;
    di.item.cchTextMax = 1024;
    tv_notify(t, &di, (int)code(t, TVN_GETDISPINFO));
    bool resp_ansi = di.hdr.code == (UINT)TVN_GETDISPINFO;
    if ((mask & TVIF_TEXT) && text) *text = di.item.pszText && di.item.pszText != LPSTR_TEXTCALLBACK_ ? tv_text_in(di.item.pszText, resp_ansi) : u"";
    if ((mask & TVIF_IMAGE) && image) *image = di.item.iImage;
    if ((mask & TVIF_SELECTEDIMAGE) && selimage) *selimage = di.item.iSelectedImage;
    if ((mask & TVIF_CHILDREN) && children) *children = di.item.cChildren;
    if ((di.item.mask & TVIF_STATE) && out_state)
        *out_state = (*out_state & ~di.item.stateMask) | (di.item.state & di.item.stateMask);
}
std::u16string text_of(treeview *t, node *n) { if (!n->cb) return n->text; std::u16string s; dispinfo(t, n, TVIF_TEXT, &s, nullptr, nullptr, nullptr); return s; }
int image_of(treeview *t, node *n, bool sel)
{
    int img = sel ? n->selimage : n->image;
    if (img == I_IMAGECALLBACK_) dispinfo(t, n, sel ? TVIF_SELECTEDIMAGE : TVIF_IMAGE, nullptr, &img, &img, nullptr);
    return img;
}
bool has_children(treeview *t, node *n)
{
    if (n->children == -2) return n->first_child != nullptr;
    if (n->children == -1) { int c = 0; dispinfo(t, n, TVIF_CHILDREN, nullptr, nullptr, nullptr, &c); return c != 0; }
    return n->children != 0 || n->first_child != nullptr;
}

/* the rows on screen: every item whose ancestors are expanded (cached across unchanged structure/expand state) */
inline void invalidate_vis(treeview *t) { t->vis_dirty = true; t->vis_count = -1; }
const std::vector<node *> &visible_cached(treeview *t)
{
    if (!t->vis_dirty) return t->vis_cache;
    t->vis_cache.clear();
    t->vis_gen++;
    std::vector<node *> stack;
    stack.reserve(t->root.kid_count);
    for (node *k = t->root.last_child; k; k = k->prev_sib) stack.push_back(k);
    while (!stack.empty()) {
        node *n = stack.back(); stack.pop_back();
        n->vis_gen = t->vis_gen;
        n->vis_row = (int)t->vis_cache.size();
        t->vis_cache.push_back(n);
        if (expanded(n)) for (node *k = n->last_child; k; k = k->prev_sib) stack.push_back(k);
    }
    t->vis_count = (int)t->vis_cache.size();
    t->vis_dirty = false;
    return t->vis_cache;
}
int row_of(treeview *t, node *n)
{
    if (!n) return -1;
    visible_cached(t);
    return n->vis_gen == t->vis_gen ? n->vis_row : -1;
}
int tv_font_height(treeview *t)
{
    if (t->cached_font_h > 0) return t->cached_font_h;
    window_dc d(t->hwnd, false);
    if (!d.dc) return 16;
    gdi g(d.dc);
    HANDLE o = g.select(t->font ? t->font : default_font());
    int lh = g.line_height();
    g.select(o);
    t->cached_font_h = lh;
    return lh;
}
int item_height(treeview *t)
{
    if (t->item_h > 0) return t->item_h;
    int h = tv_font_height(t) + 3;
    SIZE s = il_size(t->il[0]);
    if (s.cy > h) h = s.cy;
    if (!(tv_style(t) & TVS_NONEVENHEIGHT)) h &= ~1;
    return h > 0 ? h : 16;
}
int rows_visible(treeview *t) { RECT c; client_rect(t->hwnd, &c); return (c.bottom - c.top) / item_height(t); }
bool root_lines(treeview *t) { DWORD s = tv_style(t); return (s & TVS_LINESATROOT) && (s & (TVS_HASLINES | TVS_HASBUTTONS)); }
int state_w(treeview *t) { return (tv_style(t) & TVS_CHECKBOXES) || t->il[2] ? 16 : 0; }
int image_w(treeview *t) { SIZE s = il_size(t->il[0]); return s.cx ? s.cx + 3 : 0; }
/* where an item's parts start (client coordinates) */
int item_x(treeview *t, node *n) { return -t->xoff + (level_of(n) + (root_lines(t) ? 1 : 0)) * t->indent; }
HANDLE make_bold_font(HANDLE base)
{
    struct LOGFONTW_ { LONG h, w, esc, ori, weight; BYTE it, ul, so, cs, op, cp, q, pf; WCHAR face[32]; } lf;
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *)); UI("gdi32", CreateFontIndirectW, HANDLE (WINAPI *)(const void *));
    if (GetObjectW_(base, sizeof lf, &lf)) { lf.weight = 700; return CreateFontIndirectW_(&lf); }
    return nullptr;
}
RECT text_rect(treeview *t, node *n, int row)
{
    int h = item_height(t), x = item_x(t, n) + state_w(t) + image_w(t), y = (row - t->top) * h;
    int w = (!n->cb && n->cached_w >= 0) ? n->cached_w : -1;
    if (w < 0) {
        std::u16string txt = text_of(t, n);   /* TVN_GETDISPINFO runs before acquiring HDC/HFONT (SEH unwind safe) */
        w = 0;
        if (!t->dead && item_of(t, n)) {
            window_dc d(t->hwnd, false);
            if (d.dc) {
                gdi g(d.dc);
                HANDLE base = t->font ? t->font : default_font();
                HANDLE bold = (n->state & TVIS_BOLD) ? make_bold_font(base) : nullptr;
                HANDLE o = g.select(bold ? bold : base);
                w = g.width(txt) + 4;
                g.select(o);
                if (bold) { UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(bold); }
                if (!n->cb) set_cached_w(n, w);
            }
        }
    }
    return { x, y, x + w, y + h };
}

/* ------------------------------------------------------------------ scrolling */

void unwind_in_scroll(void *p)
{
    auto *t = (treeview *)p;
    if (!t) return;
    __atomic_store_n(&t->in_scroll, false, __ATOMIC_RELEASE);
    if (__atomic_sub_fetch(&t->refs, 1u, __ATOMIC_ACQ_REL) == 0)
        tv_retire(t);
}
void unwind_deleting(void *p)
{
    auto *t = (treeview *)p;
    if (!t) return;
    __atomic_store_n(&t->deleting, false, __ATOMIC_RELEASE);
    if (__atomic_sub_fetch(&t->refs, 1u, __ATOMIC_ACQ_REL) == 0)
        tv_retire(t);
}
void unwind_node_deleting(void *p)
{
    node *n = (node *)p;
    tt::ScopedLock lk(g_tv_nodes_mu);
    if (g_tv_live_nodes.count(n)) n->deleting = false;
}
struct FlagDone {
    treeview *t; bool treeview::*flag; tt::UnwindUndo &u;
    ~FlagDone()
    {
        bool del = false;
        {
            tt::NoStop ns;
            u.end();
            __atomic_store_n(&(t->*flag), false, __ATOMIC_RELEASE);
            del = (__atomic_sub_fetch(&t->refs, 1u, __ATOMIC_ACQ_REL) == 0);
        }
        if (del) delete t;
        tv_drain_retired();
    }
};

struct TvGdiGuard {
    HWND hwnd = nullptr;
    HDC dc = nullptr;
    HANDLE orig_font = nullptr;
    HANDLE bold_font = nullptr;
    static void cleanup(void *p)
    {
        auto *g = static_cast<TvGdiGuard *>(p);
        if (!g) return;
        UI("gdi32", SelectObject, HANDLE (WINAPI *)(HDC, HANDLE));
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
        if (g->dc && g->orig_font) { SelectObject_(g->dc, g->orig_font); g->orig_font = nullptr; }
        if (g->bold_font) { DeleteObject_(g->bold_font); g->bold_font = nullptr; }
        if (g->hwnd && g->dc) { ReleaseDC_(g->hwnd, g->dc); g->dc = nullptr; }
        delete g;
    }
};
std::u16string tv_text_in(const void *p, bool ansi)
{
    if (!p || p == LPSTR_TEXTCALLBACK_) return {};
    if (!ansi) {
        std::u16string out;
        if (!tt_peek_guest_wstr((const WCHAR *)p, out)) return {};
        return out;
    }
    std::string tmp;
    if (!tt_peek_guest_astr((const char *)p, tmp)) return {};
    tt::A16 w(tmp.c_str());
    if (!w.c_str()) return {};
    size_t wlen = tt_wcslen(w.c_str());
    std::u16string out;
    if (tt::try_str_reserve(out, wlen)) out.assign((const char16_t *)w.c_str(), wlen);
    return out;
}
int tv_text_out(const std::u16string &s, void *buf, int n, bool ansi)
{
    if (!buf || n <= 0) return 0;
    if (!ansi) {
        int k = (int)s.size() < n - 1 ? (int)s.size() : n - 1;
        if (!tt_mem_writable(buf, (size_t)(k + 1) * 2)) return 0;
        if (k) memcpy(buf, s.data(), (size_t)k * 2);
        ((WCHAR *)buf)[k] = 0;
        return k;
    }
    tt::A8 u((const WCHAR *)s.c_str());
    if (!u.c_str()) return 0;
    int len = (int)strlen(u.c_str()), k = len < n - 1 ? len : n - 1;
    if (!tt_mem_writable(buf, (size_t)k + 1)) return 0;
    if (k) memcpy(buf, u.c_str(), (size_t)k);
    ((char *)buf)[k] = 0;
    return k;
}
[[gnu::noinline]] void update_scroll(treeview *t)
{
    tt_undo_left();
    if (t->in_scroll || (tv_style(t) & TVS_NOSCROLL)) return;
    if (!t->redraw) { t->scroll_dirty = true; return; }
    t->scroll_dirty = false;
    tt::UnwindUndo scroll_undo((void *)nullptr, unwind_in_scroll, /*at_end=*/true);
    {
        tt::NoStop ns;
        __atomic_add_fetch(&t->refs, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&t->in_scroll, true, __ATOMIC_RELEASE);
        scroll_undo.held(t);
    }
    FlagDone scroll_done{ t, &treeview::in_scroll, scroll_undo };
    const std::vector<node *> &v = visible_cached(t);
    int n = (int)v.size(), pp = rows_visible(t);
    t->vis_count = n;
    if (t->top > n - pp) t->top = n - pp > 0 ? n - pp : 0;
    if (t->top < 0) t->top = 0;
    UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL));
    UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
    BOOL vis = IsWindowVisible_(t->hwnd);
    SCROLLINFO_ vs = { sizeof vs, 0x7, 0, n ? n - 1 : 0, (UINT)(pp > 0 ? pp : 1), t->top, 0 };
    SetScrollInfo_(t->hwnd, 1 /* SB_VERT */, &vs, vis);
    if (t->dead) return;
    const std::vector<node *> &v2 = visible_cached(t);
    int maxw = 0;
    size_t lim = v2.size();
    bool rl = root_lines(t);
    int extra_x = state_w(t) + image_w(t);
    bool need_dc = false;
    for (size_t r = 0; r < lim; r++) if (v2[r]->cb || v2[r]->cached_w < 0) { need_dc = true; break; }
    if (!need_dc) {
        for (size_t r = 0; r < lim; r++) {
            node *nd = v2[r];
            int right = (level_of(nd) + (rl ? 1 : 0)) * t->indent + extra_x + nd->cached_w;
            if (right > maxw) maxw = right;
        }
    } else {
        tt::BoxVec<node *> snap_b;
        if (snap_b.v && tt::try_vec_grow(*snap_b.v, lim)) {
            snap_b.v->assign(v2.begin(), v2.end());
            auto &snap = *snap_b.v;
            UI("user32", GetDC, HDC (WINAPI *)(HWND));
            HDC hdc = GetDC_(t->hwnd);
            HANDLE base = t->font ? t->font : default_font();
            bool cur_bold = false;
            if (hdc) {
                auto *gg = new (std::nothrow) TvGdiGuard();
                if (!gg) { UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC)); ReleaseDC_(t->hwnd, hdc); }
                else {
                    gg->hwnd = t->hwnd;
                    gg->dc = hdc;
                    tt::UnwindUndo gdi_undo(gg, TvGdiGuard::cleanup);
                    gdi g(gg->dc);
                    gg->orig_font = g.select(base);
                    for (size_t r = 0; r < lim; r++) {
                        node *nd = snap[r];
                        if (!item_of(t, nd)) continue;
                        int w = (!nd->cb && nd->cached_w >= 0) ? nd->cached_w : -1;
                        if (w < 0) {
                            bool is_bold = (nd->state & TVIS_BOLD) != 0;
                            if (is_bold && !gg->bold_font) gg->bold_font = make_bold_font(base);
                            if (is_bold != cur_bold) { g.select(is_bold && gg->bold_font ? gg->bold_font : base); cur_bold = is_bold; }
                            w = g.width(text_of(t, nd)) + 4;
                            if (t->dead) break;
                            if (!item_of(t, nd)) continue;
                            if (!nd->cb) set_cached_w(nd, w);
                        }
                        int right = (level_of(nd) + (rl ? 1 : 0)) * t->indent + extra_x + w;
                        if (right > maxw) maxw = right;
                    }
                    gdi_undo.end();
                    TvGdiGuard::cleanup(gg);
                }
            }
        }
    }
    if (t->dead) return;
    RECT c; client_rect(t->hwnd, &c);
    if (t->xoff > maxw - c.right) t->xoff = maxw - c.right > 0 ? maxw - c.right : 0;
    SCROLLINFO_ hs = { sizeof hs, 0x7, 0, maxw ? maxw - 1 : 0, (UINT)(c.right > 0 ? c.right : 1), t->xoff, 0 };
    if (!(tv_style(t) & 0x8000 /* TVS_NOHSCROLL */)) SetScrollInfo_(t->hwnd, 0 /* SB_HORZ */, &hs, vis);
}
void changed(treeview *t) { update_scroll(t); redraw(t); }
void flush_scroll(treeview *t)
{
    if (!t->scroll_dirty || !t->redraw) return;
    update_scroll(t);
}
bool is_visible(const treeview *t, const node *n)
{
    for (const node *p = n->parent; p && p != &t->root; p = p->parent)
        if (!expanded(p)) return false;
    return true;
}
void scroll_to(treeview *t, int top, int xoff)
{
    if (top < 0) top = 0;
    if (xoff < 0) xoff = 0;
    if (top == t->top && xoff == t->xoff) return;
    t->top = top; t->xoff = xoff;
    changed(t);
}

/* ------------------------------------------------------------------ expanding and selecting */

bool expand(treeview *t, node *n, UINT how, bool user, bool kb = false, bool close_sibs = true);
bool select(treeview *t, node *n, UINT cause);
[[gnu::noinline]] void delete_node(treeview *t, node *n);
/* the parents of n are expanded; true if one was */
bool expand_parents(treeview *t, node *n)
{
    bool any = false;
    tt::BoxVec<node *> chain_b;
    if (!chain_b.v) return false;
    auto &chain = *chain_b.v;
    for (node *p = n->parent; p && p->parent; p = p->parent) {
        if (!tt::try_vec_grow(chain, chain.size() + 1u)) break;
        chain.push_back(p);
    }
    for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
        /* TVN_ITEMEXPANDING handlers often delete and re-add children: the chain (and n) may be gone */
        if (t->dead || !item_of(t, n) || !item_of(t, *it)) return any;
        if (!expanded(*it)) { expand(t, *it, 2, true, false, false); any = true; }
    }
    return any;
}
bool ensure_visible(treeview *t, node *n)
{
    bool expanded_any = expand_parents(t, n);
    if (t->dead || !item_of(t, n)) return expanded_any;
    int r = row_of(t, n), pp = rows_visible(t);
    if (r < 0) return expanded_any;
    int prev_top = t->top;
    if (r < t->top) scroll_to(t, r, t->xoff);
    else if (pp > 0 && r >= t->top + pp) scroll_to(t, r - pp + 1, t->xoff);
    return expanded_any || t->top != prev_top;
}
bool inside(const node *n, const node *anc) { for (const node *p = n; p; p = p->parent) if (p == anc) return true; return false; }
/* TVE_COLLAPSE 1, TVE_EXPAND 2, TVE_TOGGLE 3, TVE_COLLAPSERESET 0x8000, TVE_EXPANDPARTIAL 0x4000 */
bool expand(treeview *t, node *n, UINT how, bool user, bool kb, bool close_sibs)
{
    UINT op = how & 3;
    if (op == 3) op = expanded(n) ? 1 : 2;
    if (op != 1 && op != 2) return false;
    if (op == 2 && (!has_children(t, n) || t->dead || !item_of(t, n))) return false;   /* TVN_GETDISPINFO may delete n */
    if (!kb && op == 2 && expanded(n) && !(how & 0x4000)) return true;
    if (!kb && op == 1 && !expanded(n) && !(how & 0x8000)) return false;   /* nothing to collapse: FALSE (Win11 26100) */
    bool was_expanded = expanded(n);
    bool tell = user || !(n->state & TVIS_EXPANDEDONCE);   /* TVM_EXPAND notifies until the item was expanded once */
    NMTREEVIEW_ nm = {};
    nm.action = op; fill_tvitem(&nm.itemNew, n);
    if (tell && tv_notify(t, &nm, (int)code(t, TVN_ITEMEXPANDING))) return false;
    if (t->dead || !item_of(t, n)) return false;
    if (op == 2) {
        if (!n->first_child) return false;   /* dynamic children not added -> no expansion or TVN_ITEMEXPANDED */
        invalidate_vis(t);
        n->state |= TVIS_EXPANDED;
        if (how & 0x4000) n->state |= TVIS_EXPANDPARTIAL;
        if ((tv_style(t) & TVS_SINGLEEXPAND) && user && close_sibs && n->parent) {   /* the siblings close */
            tt::BoxVec<node *> sibs_b;
            if (sibs_b.v && tt::try_vec_grow(*sibs_b.v, n->parent->kid_count)) {
                kids_snapshot(n->parent, *sibs_b.v);
                for (node *s : *sibs_b.v) {
                    if (s != n && item_of(t, s) && expanded(s)) expand(t, s, 1, true, false, false);
                    if (t->dead || !item_of(t, n)) return true;
                }
            }
        }
    } else {
        if (kb && !was_expanded && !(how & 0x8000)) return false;   /* keyboard collapse on collapsed node: TVN_ITEMEXPANDING only */
        invalidate_vis(t);
        n->state &= ~(UINT)(TVIS_EXPANDED | TVIS_EXPANDPARTIAL);
        if (t->sel && t->sel != n && inside(t->sel, n)) {
            select(t, n, TVC_UNKNOWN);   /* the selection may not hide */
            if (t->dead || !item_of(t, n)) return true;
        }
        if (how & 0x8000) {   /* TVE_COLLAPSERESET: the children go */
            tt::BoxVec<node *> kids_b;
            if (kids_b.v && tt::try_vec_grow(*kids_b.v, n->kid_count)) {
                kids_snapshot(n, *kids_b.v);
                for (node *k : *kids_b.v) {
                    if (item_of(t, k)) delete_node(t, k);
                    if (t->dead || !item_of(t, n)) return true;
                }
            }
            n->state &= ~(UINT)TVIS_EXPANDEDONCE;
        }
    }
    fill_tvitem(&nm.itemNew, n);
    if (tell) tv_notify(t, &nm, (int)code(t, TVN_ITEMEXPANDED));
    if (t->dead || !item_of(t, n)) return true;
    if (op == 2) n->state |= TVIS_EXPANDEDONCE;   /* set AFTER TVN_ITEMEXPANDED */
    changed(t);
    return true;
}
bool tv_item_change_v6(treeview *t, node *n, UINT new_state)
{
    if (!comctl_v6_active() || !n || !item_of(t, n)) {
        if (n) { if ((n->state ^ new_state) & TVIS_EXPANDED) invalidate_vis(t); n->state = new_state; }
        return true;
    }
    NMTVITEMCHANGE_ ic = {};
    ic.uChanged = TVIF_STATE;
    ic.hItem = n;
    ic.uStateNew = new_state;
    ic.uStateOld = n->state;
    ic.lParam = n->lparam;
    if (tv_notify(t, &ic, TVN_ITEMCHANGINGW)) return false;
    if (t->dead || !item_of(t, n)) return false;
    if ((n->state ^ new_state) & TVIS_EXPANDED) invalidate_vis(t);
    n->state = new_state;
    tv_notify(t, &ic, TVN_ITEMCHANGEDW);
    return !t->dead && item_of(t, n);
}
bool select(treeview *t, node *n, UINT cause)
{
    if (n == t->sel) { if (n) ensure_visible(t, n); return true; }
    NMTREEVIEW_ nm = {};
    nm.action = cause; fill_tvitem(&nm.itemOld, t->sel); fill_tvitem(&nm.itemNew, n);
    if (tv_notify(t, &nm, (int)code(t, TVN_SELCHANGING))) return false;
    if (t->dead || (n && !item_of(t, n))) return false;
    node *old = t->sel;
    if (old && item_of(t, old)) {
        tv_item_change_v6(t, old, old->state & ~(UINT)TVIS_SELECTED);
        if (t->dead) return true;
        if (n && !item_of(t, n)) return false;
    }
    t->sel = n;
    bool paint_now = false;
    if (n) {
        tv_item_change_v6(t, n, n->state | TVIS_SELECTED);
        if (t->dead) return true;
        if (item_of(t, n)) paint_now = ensure_visible(t, n);
        if (t->dead) return true;
        if (!item_of(t, n)) { n = nullptr; memset(&nm.itemNew, 0, sizeof nm.itemNew); }   /* deleted by a TVN_ITEMEXPANDING handler; delete_node moved t->sel */
    }
    fill_tvitem(&nm.itemOld, old && item_of(t, old) ? old : nullptr); fill_tvitem(&nm.itemNew, n);
    if (!old || !item_of(t, old)) memset(&nm.itemOld, 0, sizeof nm.itemOld);
    tv_notify(t, &nm, (int)code(t, TVN_SELCHANGED));
    if (!t->dead && (tv_style(t) & TVS_SINGLEEXPAND) && n != old) {
        LRESULT sr = tv_notify(t, &nm, TVN_SINGLEEXPAND);
        if (t->dead) return true;
        if (!(sr & 1 /* TVNRET_SKIPOLD */) && old && item_of(t, old)) {
            for (node *p = old; p && p != &t->root && item_of(t, p); ) {
                if (n && item_of(t, n) && inside(n, p)) break;
                node *parent = p->parent;
                if (expanded(p)) {
                    expand(t, p, 1, true, false, false);
                    if (t->dead) return true;
                }
                p = parent;
            }
        }
        if (!(sr & 2 /* TVNRET_SKIPNEW */) && n && item_of(t, n) && !expanded(n) && has_children(t, n) && !t->dead && item_of(t, n)) {
            expand(t, n, 2, true, false, false);
            if (t->dead) return true;
        }
    }
    if (!t->dead) {
        redraw(t);
        if (paint_now && t->redraw) {
            UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
            if (IsWindowVisible_ && IsWindowVisible_(t->hwnd)) update_window(t->hwnd);
        }
    }
    return true;
}

/* ------------------------------------------------------------------ items */

[[gnu::noinline]] void delete_node(treeview *t, node *n)
{
    tt_undo_left();
    if (!item_of(t, n) || n->deleting) return;
    tt::UnwindUndo node_undo(n, unwind_node_deleting);
    n->deleting = true;
    while (item_of(t, n) && n->last_child) {
        node *child = nullptr;
        for (node *k = n->last_child; k; k = k->prev_sib) {
            if (!k->deleting) { child = k; break; }
        }
        if (!child) break;
        delete_node(t, child);
    }
    if (!item_of(t, n)) return;
    NMTREEVIEW_ nm = {};
    nm.action = 0;
    nm.itemOld.mask = TVIF_HANDLE | TVIF_PARAM;
    nm.itemOld.hItem = n;
    nm.itemOld.lParam = n->lparam;
    tv_notify(t, &nm, (int)code(t, TVN_DELETEITEM));
    if (!item_of(t, n)) return;
    if (t->sel == n) {   /* the selection moves to a neighbour, else to the parent */
        node *p = n->parent;
        node *to = n->next_sib ? n->next_sib : n->prev_sib ? n->prev_sib : (p && p->parent ? p : nullptr);
        if (!t->deleting && !t->dead && to && !to->deleting) select(t, to, TVC_UNKNOWN);
        if (!item_of(t, n)) return;
        if (t->sel == n) t->sel = nullptr;
    }
    if (t->drop == n) t->drop = nullptr;
    if (t->down_item == n) t->down_item = nullptr;
    if (t->edit_item == n) t->edit_item = nullptr;
    if (t->click_item == n) t->click_item = nullptr;
    if (t->mark == n) t->mark = nullptr;
    if (node *p = n->parent) {
        if (p->sort_idx) p->sort_idx->erase(n);
        unlink_child(p, n);
        if (!p->first_child) { delete p->sort_idx; p->sort_idx = nullptr; p->sorted_ci = true; }
    }
    for (node *k = n->first_child; k; ) { node *nx = k->next_sib; k->parent = nullptr; k->prev_sib = k->next_sib = nullptr; k = nx; }
    n->first_child = n->last_child = nullptr;
    n->kid_count = 0;
    invalidate_sort_idx(n);
    t->live.erase(n);
    { tt::ScopedLock lk(g_tv_nodes_mu); g_tv_live_nodes.erase(n); }
    invalidate_vis(t);
    delete n;
}
void apply(treeview *t, node *n, const TVITEMW_ *it, bool ansi)
{
    if (it->mask & TVIF_TEXT) {
        if (n->parent) invalidate_sort_idx(n->parent);
        n->cb = !it->pszText || it->pszText == LPSTR_TEXTCALLBACK_;
        n->text = n->cb ? std::u16string() : tv_text_in(it->pszText, ansi);
        set_cached_w(n, -1);
    }
    if (it->mask & TVIF_IMAGE) n->image = it->iImage;
    if (it->mask & TVIF_SELECTEDIMAGE) n->selimage = it->iSelectedImage;
    if (it->mask & TVIF_CHILDREN) n->children = it->cChildren == -1 /* I_CHILDRENCALLBACK */ ? -1 : it->cChildren ? 1 : 0;
    if (it->mask & TVIF_PARAM) n->lparam = it->lParam;
    if ((it->mask & TVIF_INTEGRAL) && tt_mem_readable(it, offsetof(TVITEMEXW_, iIntegral) + sizeof(int))) {
        int ig = ((const TVITEMEXW_ *)it)->iIntegral; n->integral = ig > 0 ? ig : 1;
    }
    if ((it->mask & TVIF_STATEEX) && tt_mem_readable(it, offsetof(TVITEMEXW_, uStateEx) + sizeof(UINT)))
        n->state_ex = ((const TVITEMEXW_ *)it)->uStateEx;
    if ((it->mask & TVIF_EXPANDEDIMAGE) && tt_mem_readable(it, offsetof(TVITEMEXW_, iExpandedImage) + sizeof(int)))
        n->exp_image = ((const TVITEMEXW_ *)it)->iExpandedImage;
    if (it->mask & TVIF_STATE) {
        UINT m = it->stateMask & ~(UINT)TVIS_SELECTED;   /* the selection goes through TVM_SELECTITEM */
        if (m & TVIS_BOLD) set_cached_w(n, -1);
        if (m & TVIS_EXPANDED) invalidate_vis(t);
        n->state = (n->state & ~m) | (it->state & m);
    }
    (void)t;
}
[[gnu::noinline]] node *insert(treeview *t, const TVINSERTSTRUCTW_ *is, bool ansi)
{
    if (!is || t->dead || !tt_mem_readable(is, offsetof(TVINSERTSTRUCTW_, item) + sizeof(TVITEMW_))) return nullptr;
    node *parent = !is->hParent || is->hParent == TVI_ROOT_ ? &t->root : item_of(t, is->hParent);
    tt_undo_left();
    if (!parent || parent->deleting) return nullptr;
    node *n = new (std::nothrow) node();
    if (!n) return nullptr;
    UI("kernel32", GetCurrentThreadId, DWORD (WINAPI *)(void));
    n->owner_tid = GetCurrentThreadId_();
    n->children = -2;
    if (tv_style(t) & TVS_CHECKBOXES) n->state = 0x1000;   /* unchecked */
    apply(t, n, &is->item, ansi);
    if (is->item.mask & TVIF_STATE) n->state &= ~(UINT)TVIS_SELECTED;
    n->parent = parent;
    if (is->hInsertAfter == TVI_FIRST_) {
        if (parent->kid_count > 0 || n->cb) invalidate_sort_idx(parent);
        link_child_first(parent, n);
    } else if (is->hInsertAfter == TVI_SORT_) {
        if (parent->sorted_ci && !n->cb) {
            if (parent->kid_count == 0) {
                link_child_last(parent, n);
            } else {
                if (!parent->sort_idx) {
                    parent->sort_idx = new (std::nothrow) sort_set_t();
                    if (parent->sort_idx) {
                        for (node *k = parent->first_child; k; k = k->next_sib) {
                            k->sort_seq = ++t->next_sort_seq;
                            parent->sort_idx->insert(k);
                        }
                    }
                }
                if (parent->sort_idx) {
                    auto it = parent->sort_idx->lower_bound(sort_probe{ &n->text });
                    node *before = (it != parent->sort_idx->end()) ? *it : nullptr;
                    n->sort_seq = ++t->next_sort_seq;
                    parent->sort_idx->insert(it, n);
                    if (before) link_child_before(parent, before, n);
                    else link_child_last(parent, n);
                } else {
                    parent->sorted_ci = false;
                    node *before = nullptr;
                    for (node *cand = parent->first_child; cand; cand = cand->next_sib) {
                        if (ci_compare(cand->text, n->text) > 0) { before = cand; break; }
                    }
                    if (before) link_child_before(parent, before, n);
                    else link_child_last(parent, n);
                }
            }
        } else {
            if (n->cb) invalidate_sort_idx(parent);
            std::u16string s = text_of(t, n);
            if (t->dead || (parent != &t->root && (!item_of(t, parent) || parent->deleting))) { delete n; return nullptr; }
            std::vector<node *> snap; kids_snapshot(parent, snap);
            node *before = nullptr;
            for (node *cand : snap) {
                if (!item_of(t, cand) || cand->parent != parent) continue;
                std::u16string cs = text_of(t, cand);
                if (t->dead || (parent != &t->root && (!item_of(t, parent) || parent->deleting))) { delete n; return nullptr; }
                if (ci_compare(cs, s) > 0 && item_of(t, cand) && cand->parent == parent) { before = cand; break; }
            }
            if (before && item_of(t, before) && before->parent == parent) link_child_before(parent, before, n);
            else link_child_last(parent, n);
        }
    } else if (is->hInsertAfter == TVI_LAST_) {
        if (parent->kid_count > 0 || n->cb) invalidate_sort_idx(parent);
        link_child_last(parent, n);
    } else {
        if (parent->kid_count > 0 || n->cb) invalidate_sort_idx(parent);
        node *after = item_of(t, is->hInsertAfter);
        if (after && after->parent == parent) link_child_after(parent, after, n);
        else link_child_last(parent, n);
    }
    {
        tt::ScopedLock lk(g_tv_nodes_mu);
        if (!tt::try_hash_insert_probe(g_tv_live_nodes)) {
            lk.unlock();
            if (parent->sort_idx) parent->sort_idx->erase(n);
            unlink_child(parent, n);
            delete n;
            return nullptr;
        }
        g_tv_live_nodes.insert(n);
    }
    if (!tt::try_hash_insert_probe(t->live)) {
        {
            tt::ScopedLock lk(g_tv_nodes_mu);
            g_tv_live_nodes.erase(n);
        }
        if (parent->sort_idx) parent->sort_idx->erase(n);
        unlink_child(parent, n);
        delete n;
        return nullptr;
    }
    t->live.insert(n);
    if (is_visible(t, n)) {
        t->vis_dirty = true;
        if (t->vis_count >= 0) {
            t->vis_count++;
            if (!(tv_style(t) & TVS_NOSCROLL)) {
                t->scroll_dirty = true;
                tt_undo_left();
                if (t->redraw && !t->in_scroll) {
                    tt::UnwindUndo scroll_undo((void *)nullptr, unwind_in_scroll, /*at_end=*/true);
                    {
                        tt::NoStop ns;
                        __atomic_add_fetch(&t->refs, 1u, __ATOMIC_RELAXED);
                        __atomic_store_n(&t->in_scroll, true, __ATOMIC_RELEASE);
                        scroll_undo.held(t);
                    }
                    FlagDone scroll_done{ t, &treeview::in_scroll, scroll_undo };
                    int pp = rows_visible(t);
                    UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL));
                    UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
                    SCROLLINFO_ vs = { sizeof vs, 0x7, 0, t->vis_count - 1, (UINT)(pp > 0 ? pp : 1), t->top, 0 };
                    SetScrollInfo_(t->hwnd, 1 /* SB_VERT */, &vs, IsWindowVisible_(t->hwnd));
                }
            }
            if (!t->dead) redraw(t);
        } else {
            changed(t);
        }
    } else if (parent->kid_count == 1) redraw(t);
    return n;
}
bool get_item(treeview *t, TVITEMW_ *it, bool ansi)
{
    if (!it || !tt_mem_writable(it, sizeof(TVITEMW_))) return false;
    node *n = any_live_item(t, it->hItem);
    if (!n) return false;
    it->state = n->state;   /* Windows always populates state even when TVIF_STATE is not requested */
    UINT cb_mask = 0;
    if ((it->mask & TVIF_TEXT) && n->cb) cb_mask |= TVIF_TEXT;
    if ((it->mask & TVIF_IMAGE) && n->image == I_IMAGECALLBACK_) cb_mask |= TVIF_IMAGE;
    if ((it->mask & TVIF_SELECTEDIMAGE) && n->selimage == I_IMAGECALLBACK_) cb_mask |= TVIF_SELECTEDIMAGE;
    if ((it->mask & TVIF_CHILDREN) && n->children == -1) cb_mask |= TVIF_CHILDREN;
    std::u16string cb_text;
    int cb_img = n->image, cb_sel = n->selimage, cb_kids = n->children;
    if (cb_mask) {
        dispinfo(t, n, cb_mask,
                 (cb_mask & TVIF_TEXT) ? &cb_text : nullptr,
                 (cb_mask & TVIF_IMAGE) ? &cb_img : nullptr,
                 (cb_mask & TVIF_SELECTEDIMAGE) ? &cb_sel : nullptr,
                 (cb_mask & TVIF_CHILDREN) ? &cb_kids : nullptr,
                 &it->state);
        if (t->dead || !any_live_item(t, n)) return false;
    }
    if (it->mask & TVIF_TEXT)
        tv_text_out((cb_mask & TVIF_TEXT) ? cb_text : n->text, it->pszText, it->cchTextMax, ansi);
    if (it->mask & TVIF_IMAGE) it->iImage = (cb_mask & TVIF_IMAGE) ? cb_img : n->image;
    if (it->mask & TVIF_SELECTEDIMAGE) it->iSelectedImage = (cb_mask & TVIF_SELECTEDIMAGE) ? cb_sel : n->selimage;
    if (it->mask & TVIF_CHILDREN) it->cChildren = (cb_mask & TVIF_CHILDREN) ? cb_kids : (n->children == -2 ? (n->first_child ? 1 : 0) : n->children);
    if (it->mask & TVIF_PARAM) it->lParam = n->lparam;
    if ((it->mask & TVIF_INTEGRAL) && tt_mem_writable(it, offsetof(TVITEMEXW_, iIntegral) + sizeof(int)))
        ((TVITEMEXW_ *)it)->iIntegral = n->integral;
    if ((it->mask & TVIF_STATEEX) && tt_mem_writable(it, offsetof(TVITEMEXW_, uStateEx) + sizeof(UINT)))
        ((TVITEMEXW_ *)it)->uStateEx = n->state_ex;
    if ((it->mask & TVIF_EXPANDEDIMAGE) && tt_mem_writable(it, offsetof(TVITEMEXW_, iExpandedImage) + sizeof(int)))
        ((TVITEMEXW_ *)it)->iExpandedImage = n->exp_image;
    return true;
}
node *next_item(treeview *t, UINT flag, node *n)
{
    switch (flag) {
    case 0: return t->root.first_child;                                                  /* TVGN_ROOT */
    case 1: return n ? n->next_sib : nullptr;                                            /* TVGN_NEXT */
    case 2: return n ? n->prev_sib : nullptr;                                            /* TVGN_PREVIOUS */
    case 3: return n && n->parent != &t->root ? n->parent : nullptr;                     /* TVGN_PARENT */
    case 4: { node *p = n ? n : &t->root; return p->first_child; }                       /* TVGN_CHILD */
    case 5: {                                                                            /* TVGN_FIRSTVISIBLE */
        flush_scroll(t);
        const std::vector<node *> &v = visible_cached(t);
        return t->top < (int)v.size() ? v[(size_t)t->top] : nullptr;
    }
    case 6: {                                                                            /* TVGN_NEXTVISIBLE */
        if (!n || !is_visible(t, n)) return nullptr;
        if (expanded(n) && n->first_child) return n->first_child;
        for (node *cur = n; cur && cur != &t->root; cur = cur->parent)
            if (cur->next_sib) return cur->next_sib;
        return nullptr;
    }
    case 7: {                                                                            /* TVGN_PREVIOUSVISIBLE */
        if (!n || !is_visible(t, n)) return nullptr;
        if (!n->prev_sib) return n->parent != &t->root ? n->parent : nullptr;
        node *cur = n->prev_sib;
        while (expanded(cur) && cur->last_child) cur = cur->last_child;
        return cur;
    }
    case 8: return t->drop;                                                              /* TVGN_DROPHILITE */
    case 9: return t->sel;                                                               /* TVGN_CARET */
    case 0xA: {                                                                          /* TVGN_LASTVISIBLE */
        if (!t->root.last_child) return nullptr;
        node *cur = t->root.last_child;
        while (expanded(cur) && cur->last_child) cur = cur->last_child;
        return cur;
    }
    case 0xB: return t->sel;                                                             /* TVGN_NEXTSELECTED */
    }
    return nullptr;
}
void sort_kids(treeview *t, node *p, compare_t cmp, LPARAM data, bool recurse)
{
    if (t->dead || (p != &t->root && (!item_of(t, p) || p->deleting))) return;
    if (cmp && !tt_code_callable((const void *)cmp)) return;
    tt::BoxVec<node *> snap_b;
    if (!snap_b.v) return;
    std::vector<node *> &snap = *snap_b.v;
    kids_snapshot(p, snap);
    if (snap.size() > 1) {
        std::vector<node *> ordered;
        if (cmp) {
            tt::BoxVec<std::pair<node *, LPARAM>> pairs_b;
            if (!pairs_b.v || !tt::try_vec_grow(*pairs_b.v, snap.size())) return;
            std::vector<std::pair<node *, LPARAM>> &pairs = *pairs_b.v;
            for (node *k : snap) pairs.push_back({ k, k->lparam });
            bool ok = tt::merge_sort(pairs.data(), pairs.size(), [&](const auto &a, const auto &b) {
                if (t->dead) return false;
                tt::AppCall app;
                return cmp(a.second, b.second, data) < 0;
            });
            if (!ok || t->dead || (p != &t->root && (!item_of(t, p) || p->deleting))) return;
            ordered.reserve(pairs.size());
            for (const auto &pr : pairs) ordered.push_back(pr.first);
        } else {
            tt::BoxVec<std::pair<node *, std::u16string>> keys_b;
            if (!keys_b.v || !tt::try_vec_grow(*keys_b.v, snap.size())) return;
            std::vector<std::pair<node *, std::u16string>> &keys = *keys_b.v;
            for (node *k : snap) {
                if (t->dead) return;
                if (!item_of(t, k)) continue;
                std::u16string s = text_of(t, k);
                if (t->dead) return;
                if (item_of(t, k)) keys.push_back({ k, std::move(s) });
            }
            if (t->dead || (p != &t->root && (!item_of(t, p) || p->deleting))) return;
            std::stable_sort(keys.begin(), keys.end(), [](const auto &a, const auto &b) {
                return ci_compare(a.second, b.second) < 0;
            });
            ordered.reserve(keys.size());
            for (const auto &kv : keys) ordered.push_back(kv.first);
        }
        std::vector<node *> cur_list; kids_snapshot(p, cur_list);
        std::unordered_set<node *> cur(cur_list.begin(), cur_list.end());
        std::unordered_set<node *> seen;
        seen.reserve(cur_list.size());
        std::vector<node *> merged;
        merged.reserve(cur_list.size());
        for (node *k : ordered) {
            if (cur.count(k) && seen.insert(k).second)
                merged.push_back(k);
        }
        bool had_late = false;
        for (node *k : cur_list) {
            if (seen.insert(k).second) {
                merged.push_back(k);
                had_late = true;
            }
        }
        p->first_child = merged.empty() ? nullptr : merged.front();
        p->last_child = merged.empty() ? nullptr : merged.back();
        p->kid_count = merged.size();
        bool all_static = !cmp && !had_late;
        for (size_t i = 0; i < merged.size(); i++) {
            merged[i]->prev_sib = i ? merged[i - 1] : nullptr;
            merged[i]->next_sib = i + 1 < merged.size() ? merged[i + 1] : nullptr;
            if (merged[i]->cb) all_static = false;
        }
        delete p->sort_idx; p->sort_idx = nullptr;
        p->sorted_ci = all_static;
        invalidate_vis(t);
    }
    if (recurse) {
        tt::BoxVec<node *> rec_b;
        if (!rec_b.v) return;
        std::vector<node *> &rec = *rec_b.v;
        kids_snapshot(p, rec);
        for (node *k : rec) {
            if (t->dead) return;
            if (item_of(t, k) && !k->deleting) sort_kids(t, k, cmp, data, true);
        }
    }
}
node *hittest(treeview *t, POINT pt, UINT *flags)
{
    RECT c; client_rect(t->hwnd, &c);
    *flags = 0;
    if (pt.y < c.top) *flags |= TVHT_ABOVE;
    if (pt.y >= c.bottom) *flags |= TVHT_BELOW;
    if (pt.x < c.left) *flags |= TVHT_TOLEFT;
    if (pt.x >= c.right) *flags |= TVHT_TORIGHT;
    if (*flags) return nullptr;
    const std::vector<node *> &v = visible_cached(t);
    int row = t->top + pt.y / item_height(t);
    if (row < 0 || row >= (int)v.size()) { *flags = TVHT_NOWHERE; return nullptr; }
    node *n = v[(size_t)row];
    int x = item_x(t, n);
    RECT tr = text_rect(t, n, row);   /* TVN_GETDISPINFO here and in has_children may delete n */
    if (t->dead || !item_of(t, n)) { *flags = TVHT_NOWHERE; return nullptr; }
    if (pt.x < x) {
        bool btn = pt.x >= x - t->indent && (tv_style(t) & TVS_HASBUTTONS) && has_children(t, n);
        if (t->dead || !item_of(t, n)) { *flags = TVHT_NOWHERE; return nullptr; }
        *flags = btn && (n->parent != &t->root || root_lines(t)) ? TVHT_ONITEMBUTTON : TVHT_ONITEMINDENT;
    }
    else if (pt.x < x + state_w(t)) *flags = TVHT_ONITEMSTATEICON;
    else if (pt.x < x + state_w(t) + image_w(t)) *flags = TVHT_ONITEMICON;
    else if (pt.x < tr.right) *flags = TVHT_ONITEMLABEL;
    else *flags = TVHT_ONITEMRIGHT;
    return n;
}

/* ------------------------------------------------------------------ painting */

void dotted(gdi &g, int x0, int y0, int x1, int y1, DWORD c)
{
    if (x0 == x1) { for (int y = y0; y < y1; y += 2) g.line(x0, y, x0 + 1, y + 1, c); }
    else for (int x = x0; x < x1; x += 2) g.line(x, y0, x + 1, y0 + 1, c);
}
void paint(treeview *t, HDC dc)
{
    gdi g(dc);
    RECT c; client_rect(t->hwnd, &c);
    COLORREF bk = t->bk == CLR_DEFAULT_ ? syscolor(COLOR_WINDOW) : t->bk;
    g.fill_color(c, bk);
    HANDLE base = t->font ? t->font : default_font();
    auto *gg = new (std::nothrow) TvGdiGuard();
    if (!gg) return;
    gg->dc = dc;
    gg->orig_font = g.select(base);
    tt::UnwindUndo gdi_undo(gg, TvGdiGuard::cleanup);
    NMTVCUSTOMDRAW_ cd = {};
    cd.nmcd.dwDrawStage = 1 /* CDDS_PREPAINT */; cd.nmcd.hdc = dc; cd.nmcd.rc = c;
    LRESULT r = tv_notify(t, &cd, NM_CUSTOMDRAW);
    if (t->dead) { gdi_undo.end(); TvGdiGuard::cleanup(gg); return; }
    DWORD st = tv_style(t);
    COLORREF lc = t->line == CLR_DEFAULT_ ? syscolor(COLOR_GRAYTEXT) : t->line;
    const std::vector<node *> &vc = visible_cached(t);
    int h = item_height(t), rows = rows_visible(t) + 1;
    int sw = state_w(t), iw = image_w(t);
    if (!(r & 4 /* CDRF_SKIPDEFAULT */)) {
    int start = t->top < 0 ? 0 : t->top;
    int end = (int)vc.size() < start + rows ? (int)vc.size() : start + rows;
    std::vector<node *> page;
    if (start < end) page.assign(vc.begin() + start, vc.begin() + end);
    for (int row = start; row < end; row++) {
        if (t->dead) break;
        node *n = page[(size_t)(row - start)];
        if (!item_of(t, n)) continue;
        int y = (row - t->top) * h, x = item_x(t, n), mid = y + h / 2;
        bool top_level = n->parent == &t->root;
        bool sel = (n->state & TVIS_SELECTED) && (t->focused || (st & TVS_SHOWSELALWAYS));
        bool hl = sel || (n->state & TVIS_DROPHILITED);
        COLORREF def_fg = hl && (t->focused || (n->state & TVIS_DROPHILITED)) ? syscolor(COLOR_HIGHLIGHTTEXT) : (t->fg == CLR_DEFAULT_ ? syscolor(COLOR_WINDOWTEXT) : t->fg);
        COLORREF def_bk = hl ? syscolor(t->focused || (n->state & TVIS_DROPHILITED) ? COLOR_HIGHLIGHT : COLOR_BTNFACE) : bk;
        COLORREF fg = def_fg, tbk = CLR_NONE_;
        LRESULT ri = 0;
        if (r & 0x20 /* CDRF_NOTIFYITEMDRAW */) {
            cd.nmcd.dwDrawStage = 0x10001; cd.nmcd.rc = { c.left, y, c.right, y + h }; cd.nmcd.dwItemSpec = (DWORD_PTR)n; cd.nmcd.lItemlParam = n->lparam;
            cd.nmcd.uItemState = (sel ? 1 : 0) | ((n == t->sel && t->focused) ? 0x10 : 0); cd.iLevel = level_of(n);
            cd.clrText = def_fg; cd.clrTextBk = def_bk;
            g.fg(def_fg); g.bg(def_bk);
            ri = tv_notify(t, &cd, NM_CUSTOMDRAW);
            if (t->dead) break;
            if (!item_of(t, n) || (ri & 4)) { g.select(base); g.fg(def_fg); g.bg(def_bk); continue; }
            if (cd.clrText != CLR_DEFAULT_) fg = cd.clrText;
            if (cd.clrTextBk != CLR_DEFAULT_ && cd.clrTextBk != def_bk) tbk = cd.clrTextBk;
            if (!(cd.nmcd.uItemState & 1)) hl = sel = (n->state & TVIS_DROPHILITED) != 0;
        }
        if (st & TVS_HASLINES) {   /* the lines: to the parent, to the next sibling, from the ancestors */
            if (!top_level || root_lines(t)) {
                int lx = x - t->indent / 2;
                dotted(g, lx, mid, x, mid, lc);
                bool last = n->next_sib == nullptr, first = n->prev_sib == nullptr;
                dotted(g, lx, first && top_level ? mid : y, lx, last ? mid : y + h, lc);
            }
            for (node *a = n->parent; a && a->parent && (a->parent != &t->root || root_lines(t)); a = a->parent)
                if (a->next_sib != nullptr) { int ax = item_x(t, a) - t->indent / 2; dotted(g, ax, y, ax, y + h, lc); }
        }
        bool kids = (st & TVS_HASBUTTONS) && (!top_level || root_lines(t)) && has_children(t, n);
        if (t->dead) break;
        if (!item_of(t, n)) continue;
        if (kids) {   /* the +/- box */
            int bx = x - t->indent / 2;
            RECT b = { bx - 4, mid - 4, bx + 5, mid + 5 };
            g.fill_color(b, bk);
            g.frame(b, sysbrush(COLOR_BTNSHADOW));
            g.line(bx - 2, mid, bx + 3, mid + 1, syscolor(COLOR_WINDOWTEXT));
            if (!expanded(n)) g.line(bx, mid - 2, bx + 1, mid + 3, syscolor(COLOR_WINDOWTEXT));
        }
        int cx = x;
        if (sw) {
            int simg = (int)((n->state & TVIS_STATEIMAGEMASK) >> 12);
            if (t->il[2] && simg) il_draw(t->il[2], simg, dc, cx, y + (h - il_size(t->il[2]).cy) / 2, 0);
            else if ((st & TVS_CHECKBOXES) && simg) { RECT b = { cx + 1, mid - 6, cx + 14, mid + 7 }; g.fctl(b, 4 /* DFC_BUTTON */, (simg == 2 ? 0x400 : 0) | 0x4000); }
            cx += sw;
        }
        if (t->il[0]) {
            int img = image_of(t, n, sel);
            if (t->dead) break;
            if (!item_of(t, n)) continue;
            if (img >= 0 && t->il[0]) il_draw(t->il[0], img, dc, cx, y + (h - il_size(t->il[0]).cy) / 2, 0);
            cx += iw;
        }
        HANDLE ob = nullptr;
        if (n->state & TVIS_BOLD) {
            if (!gg->bold_font) gg->bold_font = make_bold_font(base);
            if (gg->bold_font) ob = g.select(gg->bold_font);
        }
        std::u16string txt_str = text_of(t, n);
        if (t->dead) { if (ob) g.select(ob); break; }
        if (!item_of(t, n)) { if (ob) g.select(ob); continue; }
        int tw = (!n->cb && n->cached_w >= 0) ? n->cached_w : -1;
        if (tw < 0) {
            tw = g.width(txt_str) + 4;
            if (!n->cb) set_cached_w(n, tw);
        }
        RECT tr = { cx, y, cx + tw, y + h };
        if ((st & TVS_FULLROWSELECT) && hl) tr = { cx, y, c.right, y + h };
        if (hl) g.fill(tr, sysbrush(t->focused || (n->state & TVIS_DROPHILITED) ? COLOR_HIGHLIGHT : COLOR_BTNFACE));
        else if (tbk != CLR_NONE_) g.fill_color(tr, tbk);
        g.fg(hl && (t->focused || (n->state & TVIS_DROPHILITED)) ? syscolor(COLOR_HIGHLIGHTTEXT) : fg);
        int om = g.mode(1);
        RECT txt = { tr.left + 2, y, tr.right, y + h };
        g.text(txt_str, txt, 0x4 | 0x20 | 0x800 /* DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX */);
        g.mode(om);
        if (ob) g.select(ob);
        if (n == t->sel && t->focused) g.focus(tr);
        if (ri & 0x10 /* CDRF_NOTIFYPOSTPAINT */) {
            g.select(base); g.fg(def_fg); g.bg(def_bk);
            cd.nmcd.dwDrawStage = 0x10002; tv_notify(t, &cd, NM_CUSTOMDRAW);
            if (t->dead) break;
        } else if (ri & 2 /* CDRF_NEWFONT */) {
            g.select(base);
        }
    }
    }
    if (!t->dead && t->mark && t->live.count(t->mark)) {   /* the insert mark: a bar above or below the item's label */
        int row = row_of(t, t->mark);
        if (row >= 0) {
            RECT tr = text_rect(t, t->mark, row);
            if (!t->dead && t->mark && item_of(t, t->mark)) {
                int yy = t->mark_after ? tr.bottom : tr.top;
                RECT mr = { item_x(t, t->mark), yy - 1, tr.right, yy + 1 };
                g.fill_color(mr, t->mark_color);
            }
        }
    }
    if (!t->dead && (r & 0x10)) { cd.nmcd.dwDrawStage = 2 /* CDDS_POSTPAINT */; tv_notify(t, &cd, NM_CUSTOMDRAW); }
    gdi_undo.end();
    TvGdiGuard::cleanup(gg);
}

/* ------------------------------------------------------------------ label editing */

/* TVN_BEGINLABELEDIT may refuse; TVN_ENDLABELEDIT gets the new text (NULL when cancelled) and a
 * non-zero answer keeps it */
void end_edit(treeview *t, bool cancel)
{
    if (!t->edit) return;
    HWND e = t->edit; node *n = t->edit_item;
    t->edit = nullptr; t->edit_item = nullptr;
    bool had_focus = get_focus() == e;
    WCHAR sbuf[260] = {};
    size_t slen = 0;
    {
        std::u16string s = label_edit_finish(e);
        slen = std::min<size_t>(s.size(), 259);   /* MAX_PATH - 1 limit on Windows */
        if (slen) memcpy(sbuf, s.data(), slen * sizeof(WCHAR));
        sbuf[slen] = 0;
    }
    if (t->dead) return;
    if (had_focus || !get_focus()) set_focus(t->hwnd);
    if (t->dead || !item_of(t, n)) return;
    struct EndEditBuf { NMTVDISPINFO_ di; WCHAR wbuf[261]; char abuf[261]; };
    tt::GuestScratch<EndEditBuf> gb;
    if (!gb) return;
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    gb->di.item.mask = TVIF_HANDLE | TVIF_STATE | TVIF_PARAM | (cancel ? 0u : (UINT)TVIF_TEXT);
    gb->di.item.hItem = n; gb->di.item.state = n->state; gb->di.item.lParam = n->lparam;
    if (!cancel) {
        if (t->unicode_notify) { memcpy(gb->wbuf, sbuf, (slen + 1) * sizeof(WCHAR)); gb->di.item.pszText = gb->wbuf; gb->di.item.cchTextMax = 260; }
        else { std::u16string tmp((const char16_t *)sbuf, slen); tv_text_out(tmp, gb->abuf, 260, true); gb->di.item.pszText = gb->abuf; gb->di.item.cchTextMax = 260; }
    }
    LRESULT r = tv_notify(t, &gb->di, (int)code(t, TVN_ENDLABELEDIT));
    if (!t->dead && !cancel && r && item_of(t, n) && !n->cb) {
        if (n->parent) invalidate_sort_idx(n->parent);
        if (gb->di.item.pszText && gb->di.item.pszText != LPSTR_TEXTCALLBACK_) n->text = tv_text_in(gb->di.item.pszText, !t->unicode_notify);
        else n->text.assign((const char16_t *)sbuf, slen);
        set_cached_w(n, -1); changed(t);
    }
}
HWND edit_label(treeview *t, node *n)
{
    kill_timer(t->hwnd, EDIT_TIMER);
    if (t->edit) end_edit(t, true);
    if (t->dead || !n || !item_of(t, n)) return nullptr;
    ensure_visible(t, n);
    if (t->dead || !item_of(t, n)) return nullptr;
    tt::Box<std::u16string> sb;
    if (!sb) return nullptr;
    *sb = text_of(t, n);
    if (t->dead || !item_of(t, n)) return nullptr;
    int row = row_of(t, n);
    if (row < 0) return nullptr;
    RECT r = text_rect(t, n, row);
    if (t->dead || !item_of(t, n)) return nullptr;
    RECT c; client_rect(t->hwnd, &c);
    if (r.right < r.left + 80) r.right = std::min((int)c.right, (int)r.left + 80);   /* room to type */
    UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
    UI("comctl32", SetWindowSubclass, BOOL (WINAPI *)(HWND, void *, UINT_PTR, DWORD_PTR));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    int lh = font_height(t->hwnd, t->font) + 4;
    if (r.bottom - r.top < lh) r.bottom = r.top + lh;
    DWORD est = 0x40000000 /* WS_CHILD */ | 0x00800000 /* WS_BORDER */ | 0x80 /* ES_AUTOHSCROLL */;
    HWND ed = CreateWindowExW_(0, (const WCHAR *)u"Edit", (const WCHAR *)sb->c_str(), est, r.left, r.top, r.right - r.left, r.bottom - r.top, t->hwnd, nullptr, nullptr, nullptr);
    if (!ed) return nullptr;
    auto abort_unowned = [&]() -> HWND {
        if (win_alive(ed)) label_edit_finish(ed);
        return nullptr;
    };
    if (t->dead || t->edit || !win_alive(ed)) return abort_unowned();
    send(ed, 0x0030 /* WM_SETFONT */, (WPARAM)(t->font ? t->font : default_font()), FALSE);
    if (t->dead || t->edit || !win_alive(ed)) return abort_unowned();
    SetWindowSubclass_(ed, (void *)label_edit_subclass, 1, (DWORD_PTR)t->hwnd);
    send(ed, 0x00C5 /* EM_SETLIMITTEXT */, 259 /* MAX_PATH - 1 */, 0);
    if (t->dead || t->edit || !win_alive(ed) || !item_of(t, n)) return abort_unowned();
    t->edit = ed;
    t->edit_item = n;
    auto keep_edit = [&]() -> bool {
        if (t->dead || t->edit != ed) return false;
        if (!win_alive(ed)) { t->edit = nullptr; t->edit_item = nullptr; return false; }
        return true;
    };
    auto cancel_edit = [&]() -> HWND {
        if (!t->dead && t->edit == ed) {
            t->edit = nullptr;
            t->edit_item = nullptr;
            if (win_alive(ed)) label_edit_finish(ed);
        }
        return nullptr;
    };
    struct BeginEditBuf { NMTVDISPINFO_ di; WCHAR wbuf[260]; char abuf[260]; };
    tt::GuestScratch<BeginEditBuf> gb;
    if (!gb) return cancel_edit();
    tt::UnwindUndo gb_u(gb.heap ? (void *)gb.get() : nullptr, tt_heap_free);
    gb->di.item.mask = TVIF_HANDLE | TVIF_STATE | TVIF_PARAM | TVIF_TEXT; gb->di.item.hItem = n; gb->di.item.state = n->state; gb->di.item.lParam = n->lparam;
    tv_text_out(*sb, t->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf, 260, !t->unicode_notify);
    sb->clear();
    gb->di.item.pszText = t->unicode_notify ? (void *)gb->wbuf : (void *)gb->abuf; gb->di.item.cchTextMax = 260;
    if (tv_notify(t, &gb->di, (int)code(t, TVN_BEGINLABELEDIT))) return cancel_edit();
    if (!keep_edit() || !item_of(t, n)) return cancel_edit();
    send(ed, 0x00B1 /* EM_SETSEL */, 0, -1);
    if (!keep_edit()) return nullptr;
    /* Focus before showing so WM_KILLFOCUS/UpdateWindow and Edit WM_SETFOCUS emit EN_SETFOCUS before WM_CTLCOLOREDIT (Win11). */
    set_focus(ed);
    if (!keep_edit()) return nullptr;
    ShowWindow_(ed, 5 /* SW_SHOW */);
    if (!keep_edit()) return nullptr;
    return ed;
}

/* ------------------------------------------------------------------ input */

void toggle_check(treeview *t, node *n)
{
    int cnt = 3;
    if (t->il[2]) {
        UI("comctl32", ImageList_GetImageCount, int (WINAPI *)(HANDLE));
        cnt = ImageList_GetImageCount_(t->il[2]);
    }
    UINT img = (n->state & TVIS_STATEIMAGEMASK) >> 12;
    UINT next = cnt > 1 ? (img % (UINT)(cnt - 1)) + 1u : (img == 2 ? 1u : 2u);
    n->state = (n->state & ~(UINT)TVIS_STATEIMAGEMASK) | (next << 12);
    redraw(t);
}
void key(treeview *t, WPARAM vk)
{
    NMTVKEYDOWN_ kd = {}; kd.wVKey = (WORD)vk;
    tv_notify(t, &kd, TVN_KEYDOWN);
    if (t->dead) return;
    if (vk == 0x71 /* VK_F2 */ && (tv_style(t) & TVS_EDITLABELS)) { if (t->sel) edit_label(t, t->sel); return; }
    const std::vector<node *> &v = visible_cached(t);
    if (v.empty()) return;
    node *n = t->sel;
    int r = n ? row_of(t, n) : -1, pp = rows_visible(t);
    if (pp < 1) pp = 1;
    node *to = nullptr;
    switch (vk) {
    case 0x26: to = r <= 0 ? v[0] : v[(size_t)r - 1]; break;                                        /* VK_UP */
    case 0x28: to = r < 0 ? v[0] : r + 1 < (int)v.size() ? v[(size_t)r + 1] : v.back(); break;      /* VK_DOWN */
    case 0x24: to = v[0]; break;                                                                     /* VK_HOME */
    case 0x23: to = v.back(); break;                                                                 /* VK_END */
    case 0x21: to = v[(size_t)std::max(0, r - pp + 1)]; break;                                       /* VK_PRIOR */
    case 0x22: to = v[(size_t)std::min((int)v.size() - 1, std::max(0, r) + pp - 1)]; break;          /* VK_NEXT */
    case 0x25:                                                                                       /* VK_LEFT */
        if (!n) return;
        if (expanded(n)) { expand(t, n, 1, true); return; }
        to = n->parent != &t->root ? n->parent : nullptr;
        break;
    case 0x27:                                                                                       /* VK_RIGHT */
        if (!n) return;
        if (!expanded(n)) { expand(t, n, 2, true); return; }
        to = n->first_child;
        break;
    case 0x6B: if (n) expand(t, n, 2, true, true); return;                                           /* VK_ADD */
    case 0x6D: if (n) expand(t, n, 1, true, true); return;                                           /* VK_SUBTRACT */
    case 0x6A: {                                                                                     /* VK_MULTIPLY: everything below */
        if (!n) return;
        tt::BoxVec<node *> todo_b;
        if (!todo_b.v || !tt::try_vec_grow(*todo_b.v, 1)) return;
        auto &todo = *todo_b.v;
        todo.push_back(n);
        while (!todo.empty()) {
            node *x = todo.back(); todo.pop_back();
            if (!item_of(t, x)) continue;
            expand(t, x, 2, true);
            if (t->dead) return;
            if (item_of(t, x)) for (node *k = x->first_child; k; k = k->next_sib) {
                if (!tt::try_vec_grow(todo, todo.size() + 1)) return;
                todo.push_back(k);
            }
        }
        return;
    }
    case 0x20: if (n && (tv_style(t) & TVS_CHECKBOXES)) toggle_check(t, n); return;                 /* VK_SPACE */
    case 0x0D: { NMHDR_ nm = {}; tv_notify(t, &nm, NM_RETURN); return; }
    default: return;
    }
    if (to) select(t, to, TVC_BYKEYBOARD);
}
void type_ahead(treeview *t, WCHAR ch)
{
    if (ch < 0x20) return;
    uint64_t now = now_ms();
    if (now - t->search_time > 1000) t->search.clear();
    t->search_time = now;
    t->search += (char16_t)ch;
    std::vector<node *> v = visible_cached(t);
    int n = (int)v.size(), start = t->sel ? row_of(t, t->sel) : -1;
    for (int k = 0; k < n; k++) {
        int i = (start + (t->search.size() == 1 ? 1 : 0) + k + n) % n;
        node *cand = v[(size_t)i];
        if (!item_of(t, cand)) continue;
        std::u16string s = text_of(t, cand);
        if (t->dead) return;
        if (!item_of(t, cand)) continue;
        if (ci_prefix(s, t->search)) { select(t, cand, TVC_BYKEYBOARD); return; }
    }
}

LRESULT WINAPI treeview_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt::CtlRef<treeview> tr = tt::ctl_pin<treeview>(h);
    treeview *t = tr.get();
    if (!t && m != 0x0081) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        t = tt::ctl_attach<treeview>(h);
        if (!t) return FALSE;
        tr = tt::CtlRef<treeview>(t);
        t->hwnd = h;
        return defproc(h, m, wp, lp);
    }
    case 0x0001: {
        t->unicode_notify = parent_unicode(h);
        if (!(tv_style(t) & TVS_NOTOOLTIPS)) {
            UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
            t->tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000u | 1u | 2u,
                                       (int)0x80000000, (int)0x80000000, (int)0x80000000, (int)0x80000000, h, nullptr, nullptr, nullptr);
        }
        update_scroll(t);
        return 0;
    }
    case 0x0002: {   /* WM_DESTROY */
        if (t->tips) {
            HWND tp = t->tips; t->tips = nullptr;
            UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
            DestroyWindow_(tp);
        }
        return defproc(h, m, wp, lp);
    }
    case 0x0082: {   /* WM_NCDESTROY */
        tt_undo_left_below();
        tt::ctl_detach<treeview>(h);
        t->deleting = true;
        for (;;) {
            node *child = nullptr;
            for (node *k = t->root.last_child; k; k = k->prev_sib) {
                if (!k->deleting) { child = k; break; }
            }
            if (!child) break;
            delete_node(t, child);
        }
        t->vis_cache.clear();
        if (t->own_state_il && t->il[2] == t->own_state_il) {
            UI("comctl32", ImageList_Destroy, BOOL (WINAPI *)(HANDLE));
            ImageList_Destroy_(t->own_state_il);
            t->il[2] = t->own_state_il = nullptr;
        }
        return defproc(h, m, wp, lp);
    }
    case 0x0318: /* WM_PRINTCLIENT */
    case 0x000F: {
        if ((tv_style(t) & TVS_CHECKBOXES) && !t->il[2]) ensure_checkbox_imagelist(t);
        flush_scroll(t); if (t->dead) return 0;
        if (wp) { paint(t, (HDC)wp); return 0; }
        struct TvPaintEnd {
            HWND h; PAINTSTRUCT_ ps;
            static void cleanup(void *x)
            {
                auto *ep = static_cast<TvPaintEnd *>(x);
                if (!ep) return;
                UI("user32", EndPaint, BOOL (WINAPI *)(HWND, const PAINTSTRUCT_ *));
                EndPaint_(ep->h, &ep->ps);
                delete ep;
            }
        };
        auto *pe = new (std::nothrow) TvPaintEnd{ h, {} };
        if (!pe) { painter p(h); if (p.dc) paint(t, p.dc); return 0; }
        UI("user32", BeginPaint, HDC (WINAPI *)(HWND, PAINTSTRUCT_ *));
        HDC pdc = BeginPaint_(h, &pe->ps);
        tt::UnwindUndo paint_undo(pe, TvPaintEnd::cleanup);
        if (pdc) paint(t, pdc);
        paint_undo.end();
        TvPaintEnd::cleanup(pe);
        return 0;
    }
    case 0x0014: return 1;
    case 0x031A: invalidate(h); return 0;   /* WM_THEMECHANGED */
    case 0x0005: changed(t); return 0;
    case 0x0030: t->font = (HANDLE)wp; t->cached_font_h = -1; for (node *n : t->live) set_cached_w(n, -1); changed(t); return 0;
    case 0x0031: return (LRESULT)t->font;
    case 0x000B: t->redraw = wp != 0; if (wp) { if (t->scroll_dirty) { t->scroll_dirty = false; update_scroll(t); } invalidate(h); } return 0;
    case 0x007D: {   /* WM_STYLECHANGED */
        if (wp == (WPARAM)(INT_PTR)-16 && lp && tt_mem_readable((const void *)lp, 2 * sizeof(DWORD))) {
            const DWORD *ss = (const DWORD *)lp; /* [0]=styleOld, [1]=styleNew */
            bool was_no = (ss[0] & TVS_NOTOOLTIPS) != 0, now_no = (ss[1] & TVS_NOTOOLTIPS) != 0;
            if (!was_no && now_no) {
                if (t->tips) {
                    HWND tp = t->tips; t->tips = nullptr;
                    UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
                    DestroyWindow_(tp);
                }
            } else if (was_no && !now_no) {
                UI("user32", CreateWindowExW, HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *));
                t->tips = CreateWindowExW_(0, (const WCHAR *)u"tooltips_class32", nullptr, 0x80000000u | 1u | 2u,
                                           (int)0x80000000, (int)0x80000000, (int)0x80000000, (int)0x80000000, h, nullptr, nullptr, nullptr);
            }
            if (!(ss[0] & TVS_CHECKBOXES) && (ss[1] & TVS_CHECKBOXES))
                ensure_checkbox_imagelist(t);
        }
        return 0;
    }
    case 0x0111: {   /* WM_COMMAND */
        if (UI_HIWORD(wp) == 0x0200 /* EN_KILLFOCUS */ && t->edit && (HWND)lp == t->edit)
            end_edit(t, false);
        return 0;
    }
    case 0x0087: return 0x1 | 0x80;   /* DLGC_WANTARROWS | DLGC_WANTCHARS */
    case 0x0007: { t->focused = true; redraw(t); NMHDR_ nm = {}; tv_notify(t, &nm, NM_SETFOCUS); return 0; }
    case 0x0008: {
        t->focused = false;
        if (t->redraw) {
            UI("user32", InvalidateRect, BOOL (WINAPI *)(HWND, const RECT *, BOOL));
            if (InvalidateRect_) InvalidateRect_(t->hwnd, nullptr, FALSE);
            if (t->sel) {
                UI("user32", IsWindowVisible, BOOL (WINAPI *)(HWND));
                UI("user32", UpdateWindow, BOOL (WINAPI *)(HWND));
                if (IsWindowVisible_(t->hwnd)) UpdateWindow_(t->hwnd);
            }
        }
        NMHDR_ nm = {};
        if (!t->dead) tv_notify(t, &nm, NM_KILLFOCUS);
        return 0;
    }
    case 0x0100: key(t, wp); return 0;
    case 0x0102: type_ahead(t, (WCHAR)wp); return 0;
    case 0x0201: case 0x0204: {   /* WM_LBUTTONDOWN, WM_RBUTTONDOWN */
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        UINT f; node *n = hittest(t, pt, &f);
        if (t->dead) return 0;
        t->down = pt; t->down_item = nullptr; t->dragging = false;
        if (n && m == 0x0201 && (f & TVHT_ONITEMBUTTON)) { set_focus(h); if (!t->dead && item_of(t, n)) expand(t, n, 3, true); return 0; }
        if (n && m == 0x0201 && (f & TVHT_ONITEMSTATEICON) && (tv_style(t) & TVS_CHECKBOXES)) { set_focus(h); if (!t->dead && item_of(t, n)) toggle_check(t, n); return 0; }
        kill_timer(h, EDIT_TIMER);
        t->click_item = n && m == 0x0201 && (f & TVHT_ONITEMLABEL) && n == t->sel ? n : nullptr;   /* a second click on the selection */
        bool on_item = n && ((f & (TVHT_ONITEMICON | TVHT_ONITEMLABEL | TVHT_ONITEMSTATEICON)) || (tv_style(t) & TVS_FULLROWSELECT));
        if (on_item && item_of(t, n)) t->down_item = n;
        set_capture(h);
        if (t->dead) return 0;
        /* Modal click/drag detect if button-up is already queued (matches Windows capture-release before NM_CLICK/NM_RCLICK) */
        struct MSG_ { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; };
        UINT up_msg = m == 0x0201 ? 0x0202u : 0x0205u;
        MSG_ qmsg = {};
        if (tt_user_take_msg(&qmsg, h, up_msg, up_msg)) {
            if (get_capture() == h) release_capture();
            if (t->dead) return 0;
            NMHDR_ nm = {};
            LRESULT r = tv_notify(t, &nm, m == 0x0201 ? NM_CLICK : NM_RCLICK);
            if (t->dead) return 0;
            if (m == 0x0201 && !r) {
                set_focus(h);
                if (!t->dead && on_item && item_of(t, n)) select(t, n, TVC_BYMOUSE);
                if (!t->dead && t->click_item && (tv_style(t) & TVS_EDITLABELS)) {
                    POINT up_pt = { (short)UI_LOWORD(qmsg.lParam), (short)UI_HIWORD(qmsg.lParam) };
                    UINT uf; node *un = hittest(t, up_pt, &uf);
                    UI("user32", GetDoubleClickTime, UINT (WINAPI *)(void));
                    if (!t->dead && un == t->click_item && (uf & TVHT_ONITEMLABEL)) set_timer(h, EDIT_TIMER, GetDoubleClickTime_());
                }
            } else if (m == 0x0204 && !r) {
                POINT up_pt = { (short)UI_LOWORD(qmsg.lParam), (short)UI_HIWORD(qmsg.lParam) };
                client_to_screen(h, &up_pt);
                if (HWND par = parent_of(h)) send(par, 0x007B /* WM_CONTEXTMENU */, (WPARAM)h, UI_MAKELONG(up_pt.x, up_pt.y));
            }
            return 0;
        }
        if (m == 0x0201) {
            set_focus(h);
            if (!t->dead && on_item && item_of(t, n)) select(t, n, TVC_BYMOUSE);
        }
        return 0;
    }
    case 0x0200:
        if (get_capture() == h && t->down_item && item_of(t, t->down_item) && !t->dragging && !(tv_style(t) & TVS_DISABLEDRAGDROP)) {
            int dx = (short)UI_LOWORD(lp) - t->down.x, dy = (short)UI_HIWORD(lp) - t->down.y;
            if (dx * dx + dy * dy > 16) {
                t->dragging = true;
                NMTREEVIEW_ nm = {}; nm.action = TVC_BYMOUSE; fill_tvitem(&nm.itemNew, t->down_item); nm.ptDrag = t->down;
                tv_notify(t, &nm, (int)code(t, (wp & 2) ? TVN_BEGINRDRAG : TVN_BEGINDRAG));
            }
        }
        return 0;
    case 0x0202: case 0x0205: {   /* WM_LBUTTONUP, WM_RBUTTONUP */
        bool was = get_capture() == h;
        if (was) release_capture();
        if (t->dead) return 0;
        if (!was || t->dragging) { t->dragging = false; return 0; }
        NMHDR_ nm = {};
        if (m == 0x0202 && t->click_item && (tv_style(t) & TVS_EDITLABELS)) {
            POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
            UINT f; node *n = hittest(t, pt, &f);
            if (t->dead) return 0;
            UI("user32", GetDoubleClickTime, UINT (WINAPI *)(void));
            if (n == t->click_item && (f & TVHT_ONITEMLABEL)) set_timer(h, EDIT_TIMER, GetDoubleClickTime_());
        }
        LRESULT r = tv_notify(t, &nm, m == 0x0202 ? NM_CLICK : NM_RCLICK);
        if (!t->dead && m == 0x0205 && !r) {   /* not handled: the context menu */
            POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) }; client_to_screen(h, &pt);
            if (HWND par = parent_of(h)) send(par, 0x007B /* WM_CONTEXTMENU */, (WPARAM)h, UI_MAKELONG(pt.x, pt.y));
        }
        return 0;
    }
    case 0x0203: {   /* WM_LBUTTONDBLCLK */
        kill_timer(h, EDIT_TIMER); t->click_item = nullptr;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        UINT f; node *n = hittest(t, pt, &f);
        if (t->dead) return 0;
        NMHDR_ nm = {};
        if (n && (f & TVHT_ONITEMSTATEICON) && (tv_style(t) & TVS_CHECKBOXES)) { toggle_check(t, n); return 0; }
        if (!tv_notify(t, &nm, NM_DBLCLK) && !t->dead && n && item_of(t, n) && (f & (TVHT_ONITEMICON | TVHT_ONITEMLABEL))) expand(t, n, 3, true);
        return 0;
    }
    case 0x020A: flush_scroll(t); if (!t->dead) scroll_to(t, t->top - (short)UI_HIWORD(wp) / 120 * 3, t->xoff); return 0;
    case 0x0114: case 0x0115: {
        flush_scroll(t);
        if (t->dead) return 0;
        UI("user32", GetScrollInfo, BOOL (WINAPI *)(HWND, int, SCROLLINFO_ *));
        bool vert = m == 0x0115;
        SCROLLINFO_ si = { sizeof si, 0x17, 0, 0, 0, 0, 0 };
        GetScrollInfo_(h, vert ? 1 : 0, &si);
        int pos = si.nPos, line = vert ? 1 : 10, page = si.nPage > 0 ? (int)si.nPage : 1;
        switch (UI_LOWORD(wp)) {
        case 0: pos -= line; break; case 1: pos += line; break; case 2: pos -= page; break; case 3: pos += page; break;
        case 4: case 5: pos = si.nTrackPos; break; case 6: pos = si.nMin; break; case 7: pos = si.nMax; break; default: return 0;
        }
        if (vert) scroll_to(t, pos, t->xoff); else scroll_to(t, t->top, pos);
        return 0;
    }
    /* ---- TVM_* ---- */
    case 0x1100: case 0x1132: return (LRESULT)insert(t, (const TVINSERTSTRUCTW_ *)lp, m == 0x1100);   /* TVM_INSERTITEMA/W */
    case 0x1101: {                                                                                    /* TVM_DELETEITEM */
        tt_undo_left_below();
        if (!lp || (void *)lp == TVI_ROOT_) {   /* everything: the selection does not wander from item to item meanwhile */
            {
                tt::UnwindUndo del_undo((void *)nullptr, unwind_deleting, /*at_end=*/true);
                {
                    tt::NoStop ns;
                    __atomic_add_fetch(&t->refs, 1u, __ATOMIC_RELAXED);
                    __atomic_store_n(&t->deleting, true, __ATOMIC_RELEASE);
                    del_undo.held(t);
                }
                FlagDone del_done{ t, &treeview::deleting, del_undo };
                for (;;) {
                    node *child = nullptr;
                    for (node *k = t->root.last_child; k; k = k->prev_sib) {
                        if (!k->deleting) { child = k; break; }
                    }
                    if (!child) break;
                    delete_node(t, child);
                }
            }
            t->sel = t->drop = nullptr; t->top = t->xoff = 0;
            if (!t->dead) changed(t);
            return TRUE;
        }
        node *n = item_of(t, (void *)lp);
        if (!n) return FALSE;
        delete_node(t, n);
        if (!t->dead) changed(t);
        return TRUE;
    }
    case 0x1102: { node *n = item_of(t, (void *)lp); return n ? expand(t, n, (UINT)wp, false) : FALSE; }   /* TVM_EXPAND */
    case 0x1104: {                                                                                    /* TVM_GETITEMRECT */
        flush_scroll(t);
        if (t->dead) return FALSE;
        RECT *r = (RECT *)lp;
        if (!r || !tt_mem_writable(r, sizeof(*r))) return FALSE;
        void *hitem = nullptr;
        memcpy(&hitem, r, sizeof(hitem));
        node *n = item_of(t, hitem);
        if (!n) return FALSE;
        int row = row_of(t, n);
        if (row < 0) return FALSE;   /* inside a collapsed parent */
        if (wp) {
            RECT tr = text_rect(t, n, row);
            if (t->dead || !tt_mem_writable(r, sizeof(*r))) return FALSE;
            *r = tr;
        } else { RECT c; client_rect(h, &c); int ih = item_height(t); *r = { 0, (row - t->top) * ih, c.right, (row - t->top + 1) * ih }; }
        return TRUE;
    }
    case 0x1105: return (LRESULT)t->live.size();                                                     /* TVM_GETCOUNT */
    case 0x1106: return t->indent;                                                                   /* TVM_GETINDENT */
    case 0x1107: {                                                                                    /* TVM_SETINDENT */
        int min_ind = std::max<int>((int)il_size(t->il[0]).cx, 17);
        t->indent = (int)wp < min_ind ? min_ind : (int)wp;
        changed(t);
        return 0;
    }
    case 0x1108: return wp <= 2 ? (LRESULT)t->il[wp] : 0;                                            /* TVM_GETIMAGELIST */
    case 0x1109: { if (wp > 2) return 0; HANDLE o = t->il[wp]; t->il[wp] = (HANDLE)lp; changed(t); return (LRESULT)o; }   /* TVM_SETIMAGELIST */
    case 0x110A: {                                                                                    /* TVM_GETNEXTITEM */
        node *n = (lp && (void *)lp != TVI_ROOT_) ? item_of(t, (void *)lp) : nullptr;
        if (lp && !n && !((void *)lp == TVI_ROOT_ && wp == 4) && wp != 0 && wp != 5 && wp != 8 && wp != 9 && wp != 0xA) return 0;
        return (LRESULT)next_item(t, (UINT)wp, n);
    }
    case 0x110B: {                                                                                    /* TVM_SELECTITEM */
        node *n = lp ? item_of(t, (void *)lp) : nullptr;
        if (lp && !n) return FALSE;
        switch (wp & 0xFF) {
        case 9: return select(t, n, TVC_UNKNOWN);                                                    /* TVGN_CARET */
        case 8:                                                                                       /* TVGN_DROPHILITE */
            if (t->drop && item_of(t, t->drop)) t->drop->state &= ~(UINT)TVIS_DROPHILITED;
            t->drop = n; if (n) n->state |= TVIS_DROPHILITED;
            redraw(t);
            return TRUE;
        case 5: if (!n) return FALSE; expand_parents(t, n); if (t->dead || !item_of(t, n)) return FALSE; scroll_to(t, row_of(t, n), t->xoff); return TRUE;   /* TVGN_FIRSTVISIBLE */
        }
        return FALSE;
    }
    case 0x110C: case 0x113E: return get_item(t, (TVITEMW_ *)lp, m == 0x110C);                      /* TVM_GETITEMA/W */
    case 0x110D: case 0x113F: {                                                                       /* TVM_SETITEMA/W */
        TVITEMW_ *it = (TVITEMW_ *)lp;
        if (!it || !tt_mem_readable(it, sizeof(TVITEMW_))) return FALSE;
        node *n = item_of(t, it->hItem);
        if (!n) return FALSE;
        apply(t, n, it, m == 0x110D);
        changed(t);
        return TRUE;
    }
    case 0x110E: case 0x1141: return (LRESULT)edit_label(t, item_of(t, (void *)lp));             /* TVM_EDITLABELA/W */
    case 0x110F: return (LRESULT)t->edit;                                                           /* TVM_GETEDITCONTROL */
    case 0x1116: { bool was = t->edit != nullptr; end_edit(t, wp != 0); return was; }                /* TVM_ENDEDITLABELNOW: wParam TRUE cancels */
    case LABEL_EDIT_END: if ((HWND)lp == t->edit) end_edit(t, wp != 0); return 0;
    case 0x0113:   /* WM_TIMER: the delayed start of editing after a click */
        if (wp == EDIT_TIMER) { kill_timer(h, EDIT_TIMER); if ((tv_style(t) & TVS_EDITLABELS) && item_of(t, t->click_item) && t->click_item == t->sel) edit_label(t, t->click_item); t->click_item = nullptr; }
        return 0;
    case 0x1110: flush_scroll(t); return rows_visible(t);                                             /* TVM_GETVISIBLECOUNT */
    case 0x1111: {                                                                                    /* TVM_HITTEST */
        flush_scroll(t);
        if (t->dead) return 0;
        TVHITTESTINFO_ *hi = (TVHITTESTINFO_ *)lp;
        if (!hi || !tt_mem_writable(hi, sizeof(*hi))) return 0;
        POINT pt = hi->pt;
        UINT fl = 0;
        node *hn = hittest(t, pt, &fl);
        if (t->dead || !tt_mem_writable(hi, sizeof(*hi))) return 0;
        hi->flags = fl;
        hi->hItem = hn;
        return (LRESULT)hn;
    }
    case 0x1112: return 0;                                                                           /* TVM_CREATEDRAGIMAGE */
    case 0x1113: {                                                                                    /* TVM_SORTCHILDREN */
        node *p = !lp || (void *)lp == TVI_ROOT_ ? &t->root : item_of(t, (void *)lp);
        if (!p || !p->first_child) return FALSE;
        sort_kids(t, p, nullptr, 0, false);
        if (!t->dead) changed(t);
        return TRUE;
    }
    case 0x1114: { node *n = item_of(t, (void *)lp); if (!n) return FALSE; ensure_visible(t, n); return TRUE; }   /* TVM_ENSUREVISIBLE */
    case 0x1115: {                                                                                    /* TVM_SORTCHILDRENCB */
        const TVSORTCB_ *s = (const TVSORTCB_ *)lp;
        if (!s || !tt_mem_readable(s, sizeof(*s))) return FALSE;
        TVSORTCB_ scb;
        memcpy(&scb, s, sizeof(scb));
        if (!scb.lpfnCompare || !tt_code_callable((const void *)scb.lpfnCompare)) return FALSE;
        node *p = !scb.hParent || scb.hParent == TVI_ROOT_ ? &t->root : item_of(t, scb.hParent);
        if (!p || !p->first_child) return FALSE;
        sort_kids(t, p, scb.lpfnCompare, scb.lParam, wp != 0);
        if (!t->dead) changed(t);
        return TRUE;
    }
    case 0x1118: { HWND o = t->tips; t->tips = (HWND)wp; return (LRESULT)o; }                         /* TVM_SETTOOLTIPS */
    case 0x1119: return (LRESULT)t->tips;                                                            /* TVM_GETTOOLTIPS */
    case 0x111A: {   /* TVM_SETINSERTMARK: wParam TRUE after the item; no item removes the mark */
        node *n = item_of(t, (void *)lp);
        if (lp && !n) return FALSE;
        t->mark = n; t->mark_after = wp != 0;
        redraw(t);
        return TRUE;
    }
    case 0x1125: { COLORREF o = t->mark_color; t->mark_color = (COLORREF)lp; redraw(t); return o; }   /* TVM_SETINSERTMARKCOLOR */
    case 0x1126: return t->mark_color;                                                               /* TVM_GETINSERTMARKCOLOR */
    case 0x111B: {                                                                                    /* TVM_SETITEMHEIGHT */
        int o = item_height(t);
        int nh = (int)(short)wp;
        t->item_h = nh == -1 ? 0 : (nh < 1 ? 1 : nh);
        if (t->item_h > 1 && !(tv_style(t) & TVS_NONEVENHEIGHT)) t->item_h &= ~1;
        changed(t);
        return o;
    }
    case 0x111C: return item_height(t);                                                              /* TVM_GETITEMHEIGHT */
    case 0x111D: { COLORREF o = t->bk; t->bk = (COLORREF)lp; redraw(t); return o == CLR_DEFAULT_ ? -1 : (LRESULT)o; }   /* TVM_SETBKCOLOR */
    case 0x111E: { COLORREF o = t->fg; t->fg = (COLORREF)lp; redraw(t); return o == CLR_DEFAULT_ ? -1 : (LRESULT)o; }   /* TVM_SETTEXTCOLOR */
    case 0x111F: return t->bk == CLR_DEFAULT_ ? -1 : (LRESULT)t->bk;                                 /* TVM_GETBKCOLOR */
    case 0x1120: return t->fg == CLR_DEFAULT_ ? -1 : (LRESULT)t->fg;                                 /* TVM_GETTEXTCOLOR */
    case 0x1121: { UINT o = t->scroll_time; t->scroll_time = (UINT)wp; return o; }                   /* TVM_SETSCROLLTIME */
    case 0x1122: return t->scroll_time;                                                              /* TVM_GETSCROLLTIME */
    case 0x1127: { node *n = item_of(t, (void *)wp); return n ? (LRESULT)(n->state & (UINT)lp) : 0; }   /* TVM_GETITEMSTATE */
    case 0x1128: { COLORREF o = t->line; t->line = (COLORREF)lp; redraw(t); return (LRESULT)o; }    /* TVM_SETLINECOLOR */
    case 0x1129: return (LRESULT)t->line;                                                            /* TVM_GETLINECOLOR */
    case 0x112C: { DWORD mask = wp ? (DWORD)wp : 0xFFFFFFFF; t->ex = (t->ex & ~mask) | ((DWORD)lp & mask); redraw(t); return 0; }   /* TVM_SETEXTENDEDSTYLE: S_OK */
    case 0x112D: return t->ex;                                                                       /* TVM_GETEXTENDEDSTYLE */
    case 0x2005: { bool o = t->unicode_notify; t->unicode_notify = wp != 0; return o; }
    case 0x2006: return t->unicode_notify;
    }
    return defproc(h, m, wp, lp);
}

}   // namespace

WNDPROC tt_treeview_proc(void) { return (WNDPROC)treeview_proc; }
TT_IMAGE_PROCS("comctl32", wndproc_treeview, (void *)treeview_proc)
