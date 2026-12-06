/*
 * comctl32: common control registration, window subclassing (SetWindowSubclass family), image
 * lists, TrackMouseEvent, icon loading helpers and task dialogs.
 *
 * Common controls are registered as window classes so CreateWindow on them succeeds. Real
 * controls, one file each: list view and header (listview.cpp), tree view (treeview.cpp), progress
 * bar, status bar, trackbar, up-down, hot key, tooltips, toolbar, tab control (and property sheets,
 * propsheet.cpp), SysLink; DPA/DSA in dpa.cpp; the others act like plain windows for
 * now. Image lists keep their images (icons and bitmap strips) and answer every query;
 * drawing them goes through DrawIconEx/BitBlt. Task dialogs are shown as message boxes.
 */
#include "titania.h"
#include "user.h"
#include "com.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <algorithm>

typedef DWORD COLORREF;
typedef LRESULT (WINAPI *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *SUBCLASSPROC_)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

namespace {
template <class F> F u32(const char *name) { return (F)tt_builtin_lookup("user32", name); }
template <class F> F g32(const char *name) { return (F)tt_builtin_lookup("gdi32", name); }
}

/* ================================================================== registration */

static pthread_once_t classes_once = PTHREAD_ONCE_INIT;
static void register_classes(void)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *rc_t)(const WNDCLASSW_ *);
    static void *rc_slot_; rc_t const rc = (rc_t)tt_cached_builtin(&rc_slot_, "user32", "RegisterClassW");
    dwp_t dwp = u32<dwp_t>("DefWindowProcW");
    if (!rc || !dwp) return;
    static const char *const names[] = { "SysListView32", "SysTreeView32", "SysTabControl32", "msctls_statusbar32", "ToolbarWindow32",
        "tooltips_class32", "msctls_trackbar32", "msctls_updown32", "msctls_progress32", "ReBarWindow32", "SysHeader32", "SysLink",
        "ComboBoxEx32", "SysDateTimePick32", "SysMonthCal32", "SysIPAddress32", "SysPager", "SysAnimate32", "msctls_hotkey32", "NativeFontCtl" };
    /* the controls Titania implements (one source file each) */
    extern WNDPROC_ tt_listview_proc(void), tt_header_proc(void), tt_treeview_proc(void), tt_progress_proc(void), tt_status_proc(void),
        tt_trackbar_proc(void), tt_updown_proc(void), tt_hotkey_proc(void), tt_tooltip_proc(void), tt_toolbar_proc(void), tt_tab_proc(void), tt_syslink_proc(void);
    static const struct { const char *name; WNDPROC_ (*proc)(void); } procs[] = {
        { "SysListView32", tt_listview_proc }, { "SysHeader32", tt_header_proc }, { "SysTreeView32", tt_treeview_proc },
        { "msctls_progress32", tt_progress_proc }, { "msctls_statusbar32", tt_status_proc }, { "msctls_trackbar32", tt_trackbar_proc },
        { "msctls_updown32", tt_updown_proc }, { "msctls_hotkey32", tt_hotkey_proc }, { "tooltips_class32", tt_tooltip_proc },
        { "ToolbarWindow32", tt_toolbar_proc }, { "SysTabControl32", tt_tab_proc }, { "SysLink", tt_syslink_proc },
    };
    for (const char *n : names) {
        WCHAR *w = tt_u2w(n, -1);
        WNDCLASSW_ wc = {};
        wc.style = 0x4008 /* CS_GLOBALCLASS | CS_DBLCLKS */; wc.proc = (WNDPROC_)dwp; wc.cbWndExtra = sizeof(void *); wc.name = w;
        for (const auto &p : procs) if (!strcmp(n, p.name)) wc.proc = p.proc();
        if (wc.proc != (WNDPROC_)dwp) wc.cursor = u32<HANDLE (WINAPI *)(HINSTANCE, const WCHAR *)>("LoadCursorW")(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */);
        rc(&wc);
        free(w);
    }
}
static WINAPI void tt_InitCommonControls(void) { pthread_once(&classes_once, register_classes); }
static WINAPI BOOL tt_InitCommonControlsEx(const DWORD *icc) { if (icc && icc[0] < 8) return FALSE; pthread_once(&classes_once, register_classes); return TRUE; }
static WORD mui_lang;
static WINAPI void tt_InitMUILanguage(WORD lang) { __atomic_store_n(&mui_lang, lang, __ATOMIC_RELEASE); }
static WINAPI WORD tt_GetMUILanguage(void) { return __atomic_load_n(&mui_lang, __ATOMIC_ACQUIRE); }

/* ================================================================== subclassing */

namespace {
enum ChainState : uint8_t { CHAIN_INSTALLING, CHAIN_INSTALLED, CHAIN_UNINSTALLING };
struct subclass { SUBCLASSPROC_ proc; UINT_PTR id; DWORD_PTR ref; bool removed; };
struct subclass_chain {
    WNDPROC_ original = NULL;
    std::vector<subclass> procs;   /* procs.back() runs first */
    bool ansi = false;             /* the window's kind before subclassing */
    ChainState state = CHAIN_INSTALLING;
    bool pending_uninstall = false;
    bool destroyed = false;        /* WM_NCDESTROY observed: never cancel pending uninstall */
    uint32_t active_calls = 0;     /* in-flight subclass_wndproc invocations holding procs indices */
};
pthread_mutex_t sub_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t sub_cond = PTHREAD_COND_INITIALIZER;
std::unordered_map<HWND, std::shared_ptr<subclass_chain>> *chains;
/* DefSubclassProc continues from the subclass currently running on this thread */
struct active { HWND hwnd; std::shared_ptr<subclass_chain> chain; int level; };
thread_local std::vector<active> running;

void restore_wndproc(HWND h, WNDPROC_ orig, bool ansi)
{
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *swl_slot_, *swla_slot_;
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW"), swla = (swl_t)tt_cached_builtin(&swla_slot_, "user32", "SetWindowLongPtrA");
    if (orig) (ansi ? swla : swl)(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)orig);
}

LRESULT call_chain(const std::shared_ptr<subclass_chain> &c, HWND h, int level, UINT msg, WPARAM w, LPARAM l)
{
    typedef LRESULT (WINAPI *cwp_t)(WNDPROC_, HWND, UINT, WPARAM, LPARAM);
    static void *cwp_slot_; cwp_t const cwp = (cwp_t)tt_cached_builtin(&cwp_slot_, "user32", "CallWindowProcW");
    subclass s = {}; WNDPROC_ original = NULL;
    {
        /* the lock only covers the lookup: the procedures may send this window more messages */
        tt::ScopedLock lk(sub_lock);
        original = c->original;
        if (level >= (int)c->procs.size()) level = (int)c->procs.size() - 1;
        while (level >= 0 && c->procs[(size_t)level].removed) level--;
        if (level >= 0) s = c->procs[(size_t)level];
    }
    if (level < 0) return original ? cwp(original, h, msg, w, l) : 0;
    running.push_back({ h, c, level });
    LRESULT r = s.proc(h, msg, w, l, s.id, s.ref);
    running.pop_back();
    return r;
}
}
static WINAPI LRESULT subclass_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    std::shared_ptr<subclass_chain> c;
    WNDPROC_ passthrough = NULL;
    int top = -1;
    {
        tt::ScopedLock lk(sub_lock);
        while (chains) {
            auto it = chains->find(h);
            if (it == chains->end()) break;
            if (it->second->state == CHAIN_INSTALLING) { pthread_cond_wait(&sub_cond, &sub_lock); continue; }
            if (it->second->state == CHAIN_UNINSTALLING) { passthrough = it->second->original; break; }
            c = it->second;
            c->active_calls++;
            top = (int)c->procs.size() - 1;
            break;
        }
    }
    if (!c) {
        if (!passthrough) return 0;
        typedef LRESULT (WINAPI *cwp_t)(WNDPROC_, HWND, UINT, WPARAM, LPARAM);
        static void *cwp_slot_; cwp_t const cwp = (cwp_t)tt_cached_builtin(&cwp_slot_, "user32", "CallWindowProcW");
        return cwp(passthrough, h, msg, w, l);
    }
    LRESULT r = call_chain(c, h, top, msg, w, l);
    WNDPROC_ orig = NULL; bool ansi = false, do_restore = false;
    {
        tt::ScopedLock lk(sub_lock);
        if (msg == 0x0082 /* WM_NCDESTROY */) {
            c->destroyed = true;
            c->pending_uninstall = true;
            for (subclass &s : c->procs) s.removed = true;
        }
        if (--c->active_calls == 0) {
            auto &v = c->procs;
            v.erase(std::remove_if(v.begin(), v.end(), [](const subclass &s) { return s.removed; }), v.end());
            if (c->pending_uninstall || v.empty()) {
                if (chains) {
                    auto it = chains->find(h);
                    if (it != chains->end() && it->second == c && c->state == CHAIN_INSTALLED) {
                        c->state = CHAIN_UNINSTALLING;
                        orig = c->original; ansi = c->ansi; do_restore = true;
                    }
                }
            }
        }
    }
    if (do_restore) {
        restore_wndproc(h, orig, ansi);
        tt::ScopedLock lk(sub_lock);
        if (chains) {
            auto it = chains->find(h);
            if (it != chains->end() && it->second == c) chains->erase(it);
        }
        pthread_cond_broadcast(&sub_cond);
    }
    return r;
}
static WINAPI BOOL tt_SetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR ref)
{
    if (!h || !proc) return FALSE;
    std::shared_ptr<subclass_chain> fresh;
    {
        tt::ScopedLock lk(sub_lock);
        if (!chains) chains = new std::unordered_map<HWND, std::shared_ptr<subclass_chain>>();
        for (;;) {
            auto it = chains->find(h);
            if (it == chains->end()) {
                fresh = std::make_shared<subclass_chain>();
                fresh->procs.push_back({ proc, id, ref, false });
                (*chains)[h] = fresh;
                break;
            }
            if (it->second->state != CHAIN_INSTALLED) { pthread_cond_wait(&sub_cond, &sub_lock); continue; }
            auto &c = it->second;
            if (!c->destroyed) c->pending_uninstall = false;
            for (subclass &s : c->procs) if (!s.removed && s.proc == proc && s.id == id) { s.ref = ref; return TRUE; }   /* update the data */
            c->procs.push_back({ proc, id, ref, false });
            return TRUE;
        }
    }
    /* First install for this window: swap GWLP_WNDPROC outside sub_lock while other callers wait on sub_cond. */
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *swl_slot_, *swla_slot_;
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW"), swla = (swl_t)tt_cached_builtin(&swla_slot_, "user32", "SetWindowLongPtrA");
    static BOOL (WINAPI *is_unicode)(HWND) = u32<BOOL (WINAPI *)(HWND)>("IsWindowUnicode");
    bool ansi = !is_unicode(h);
    WNDPROC_ orig = (WNDPROC_)(ansi ? swla : swl)(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)subclass_wndproc);
    {
        tt::ScopedLock lk(sub_lock);
        if (!orig || orig == subclass_wndproc) {
            auto it = chains->find(h);
            if (it != chains->end() && it->second == fresh) chains->erase(it);
            pthread_cond_broadcast(&sub_cond);
            return FALSE;
        }
        fresh->ansi = ansi;
        fresh->original = orig;
        fresh->state = CHAIN_INSTALLED;
        pthread_cond_broadcast(&sub_cond);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR *ref)
{
    tt::ScopedLock lk(sub_lock);
    if (!chains) return FALSE;
    for (;;) {
        auto it = chains->find(h);
        if (it == chains->end()) return FALSE;
        if (it->second->state != CHAIN_INSTALLED) { pthread_cond_wait(&sub_cond, &sub_lock); continue; }
        for (subclass &s : it->second->procs) if (!s.removed && s.proc == proc && s.id == id) { if (ref) *ref = s.ref; return TRUE; }
        return FALSE;
    }
}
static WINAPI BOOL tt_RemoveWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id)
{
    bool found = false, do_restore = false;
    WNDPROC_ orig = NULL; bool ansi = false;
    std::shared_ptr<subclass_chain> c;
    {
        tt::ScopedLock lk(sub_lock);
        if (!chains) return FALSE;
        auto it = chains->find(h);
        while (it != chains->end() && it->second->state != CHAIN_INSTALLED) {
            pthread_cond_wait(&sub_cond, &sub_lock);
            it = chains->find(h);
        }
        if (it == chains->end()) return FALSE;
        c = it->second;
        auto &v = c->procs;
        for (size_t i = 0; i < v.size(); i++) {
            if (!v[i].removed && v[i].proc == proc && v[i].id == id) {
                found = true;
                if (c->active_calls > 0) {
                    /* Mark as tombstone so active call_chain levels remain valid; compacted when active_calls == 0. */
                    v[i].removed = true;
                } else {
                    v.erase(v.begin() + (long)i);
                }
                break;
            }
        }
        if (found) {
            bool any_live = false;
            for (const subclass &s : v) if (!s.removed) { any_live = true; break; }
            if (!any_live) {
                if (c->active_calls > 0) {
                    c->pending_uninstall = true;
                } else {
                    c->state = CHAIN_UNINSTALLING;
                    orig = c->original; ansi = c->ansi; do_restore = true;
                }
            }
        }
    }
    if (do_restore) {
        restore_wndproc(h, orig, ansi);
        tt::ScopedLock lk(sub_lock);
        if (chains) {
            auto it = chains->find(h);
            if (it != chains->end() && it->second == c) chains->erase(it);
        }
        pthread_cond_broadcast(&sub_cond);
    }
    return found;
}
static WINAPI LRESULT tt_DefSubclassProc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    for (auto it = running.rbegin(); it != running.rend(); ++it) {
        if (it->hwnd == h) {
            std::shared_ptr<subclass_chain> c = it->chain;
            int next_level = it->level - 1;
            return call_chain(c, h, next_level, msg, w, l);
        }
    }
    std::shared_ptr<subclass_chain> c;
    {
        tt::ScopedLock lk(sub_lock);
        if (chains) { auto it = chains->find(h); if (it != chains->end() && it->second->state != CHAIN_INSTALLING) c = it->second; }
    }
    return c ? call_chain(c, h, -1, msg, w, l) : 0;
}

/* ================================================================== image lists */

namespace {
/* a bitmap strip the list copied from the application's bitmap (and its mask), shared by its images */
struct strip {
    HANDLE bmp = nullptr, mask = nullptr;
    ~strip()
    {
        typedef BOOL (WINAPI *do_t)(HANDLE);
        static do_t del = g32<do_t>("DeleteObject");
        if (bmp) del(bmp);
        if (mask) del(mask);
    }
};
/* an icon, or image `index` of a bitmap strip, drawn through its mask or with a key colour */
struct image { HANDLE icon = nullptr; std::shared_ptr<strip> s; int index = 0; COLORREF key = 0xFFFFFFFF; };
struct imagelist { uint32_t magic; int cx, cy; UINT flags; int grow; std::vector<image> images; COLORREF bk; int overlay[16]; void *filter_fn = nullptr; LPARAM filter_lp = 0; };
constexpr uint32_t IL_MAGIC = 0x534C4D49;   /* "IMLS" */
constexpr COLORREF CLR_NONE_ = 0xFFFFFFFF, CLR_DEFAULT_ = 0xFF000000;
constexpr UINT ILC_MASK = 1;
imagelist *il(void *h) { imagelist *p = (imagelist *)h; return p && p->magic == IL_MAGIC ? p : NULL; }
struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; };
bool bitmap_info(HANDLE bmp, BITMAP_ *b)
{
    typedef int (WINAPI *go_t)(HANDLE, int, void *);
    static go_t go = g32<go_t>("GetObjectW");
    *b = {};
    return bmp && go && go(bmp, sizeof *b, b) && b->width > 0;
}
/* a private copy: applications delete their bitmap right after adding it */
HANDLE copy_bitmap(HANDLE src)
{
    BITMAP_ b;
    if (!bitmap_info(src, &b)) return nullptr;
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC); typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    static ccdc_t ccdc = g32<ccdc_t>("CreateCompatibleDC"); static so_t so = g32<so_t>("SelectObject"); static bb_t bb = g32<bb_t>("BitBlt");
    static dd_t dd = g32<dd_t>("DeleteDC"); static cb_t cb = g32<cb_t>("CreateBitmap");
    HDC s = ccdc(NULL), d = ccdc(NULL);
    HANDLE c = cb(b.width, b.height, 1, b.bpp == 1 ? 1 : 32, NULL);
    if (c) {
        HANDLE os = so(s, src), od = so(d, c);
        bb(d, 0, 0, b.width, b.height, s, 0, 0, 0x00CC0020);
        so(s, os); so(d, od);
    }
    dd(s); dd(d);
    return c;
}
/* the colour of a bitmap's top-left pixel (CLR_DEFAULT as a mask colour) */
COLORREF corner_pixel(HANDLE bmp)
{
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef DWORD (WINAPI *gp_t)(HDC, int, int); typedef BOOL (WINAPI *dd_t)(HDC);
    static ccdc_t ccdc = g32<ccdc_t>("CreateCompatibleDC"); static so_t so = g32<so_t>("SelectObject"); static gp_t gp = g32<gp_t>("GetPixel"); static dd_t dd = g32<dd_t>("DeleteDC");
    HDC dc = ccdc(NULL);
    HANDLE o = so(dc, bmp);
    COLORREF c = gp(dc, 0, 0);
    so(dc, o); dd(dc);
    return c;
}
void fill_bk(HDC dc, int x, int y, int cx, int cy, COLORREF bk)
{
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HANDLE); typedef HANDLE (WINAPI *csb_t)(DWORD); typedef BOOL (WINAPI *do_t)(HANDLE);
    HANDLE br = g32<csb_t>("CreateSolidBrush")(bk); RECT r = { x, y, x + cx, y + cy }; u32<fr_t>("FillRect")(dc, &r, br); g32<do_t>("DeleteObject")(br);
}
}
static WINAPI void *tt_ImageList_Create(int cx, int cy, UINT flags, int initial, int grow)
{
    if (cx <= 0 || cy <= 0) return NULL;
    imagelist *p = new imagelist{ IL_MAGIC, cx, cy, flags, grow, {}, CLR_NONE_, {} };
    for (int &o : p->overlay) o = -1;
    p->images.reserve((size_t)(initial > 0 ? initial : 4));
    return p;
}
static void destroy_icon(HANDLE icon)
{
    if (!icon) return;
    typedef BOOL (WINAPI *di_t)(HANDLE);
    static void *di_slot_; di_t const di = (di_t)tt_cached_builtin(&di_slot_, "user32", "DestroyIcon");
    if (di) di(icon);
}
static WINAPI BOOL tt_ImageList_Destroy(void *h)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    for (image &i : p->images) destroy_icon(i.icon);
    tt::kill_magic(p->magic); delete p;
    return TRUE;
}
static WINAPI int tt_ImageList_GetImageCount(void *h) { imagelist *p = il(h); return p ? (int)p->images.size() : 0; }
static WINAPI BOOL tt_ImageList_SetImageCount(void *h, UINT n)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    for (size_t k = n; k < p->images.size(); k++) destroy_icon(p->images[k].icon);
    p->images.resize(n);
    return TRUE;
}
/* a bitmap strip adds width / cx images; the mask is a 1-bpp bitmap or a key colour */
static int add_bitmap(imagelist *p, HANDLE bmp, HANDLE mask, COLORREF key)
{
    BITMAP_ b;
    if (!bitmap_info(bmp, &b)) return -1;
    auto st = std::make_shared<strip>();
    st->bmp = copy_bitmap(bmp);
    if (!st->bmp) return -1;
    if ((p->flags & ILC_MASK) && mask) st->mask = copy_bitmap(mask);
    if (!(p->flags & ILC_MASK)) key = CLR_NONE_;
    else if (key == CLR_DEFAULT_) key = corner_pixel(bmp);
    int first = (int)p->images.size(), n = b.width / p->cx;
    for (int i = 0; i < (n > 0 ? n : 1); i++) { image im; im.s = st; im.index = i; im.key = key; p->images.push_back(im); }
    return first;
}
static WINAPI int tt_ImageList_Add(void *h, HANDLE bmp, HANDLE mask) { imagelist *p = il(h); return p ? add_bitmap(p, bmp, mask, CLR_NONE_) : -1; }
static WINAPI int tt_ImageList_AddMasked(void *h, HANDLE bmp, COLORREF key) { imagelist *p = il(h); return p ? add_bitmap(p, bmp, nullptr, key) : -1; }
static WINAPI int tt_ImageList_ReplaceIcon(void *h, int i, HANDLE icon)
{
    imagelist *p = il(h);
    if (!p || !icon) return -1;
    if (i >= 0 && (size_t)i >= p->images.size()) return -1;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    HANDLE copy = ci ? ci(icon) : icon;   /* the list owns a copy; the caller may destroy its icon */
    image im; im.icon = copy;
    if (i < 0) { p->images.push_back(im); return (int)p->images.size() - 1; }
    destroy_icon(p->images[(size_t)i].icon);
    p->images[(size_t)i] = im;
    return i;
}
static WINAPI int tt_ImageList_AddIcon(void *h, HANDLE icon) { return tt_ImageList_ReplaceIcon(h, -1, icon); }
static WINAPI BOOL tt_ImageList_Replace(void *h, int i, HANDLE bmp, HANDLE mask)
{
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    auto st = std::make_shared<strip>();
    st->bmp = copy_bitmap(bmp);
    if (!st->bmp) return FALSE;
    if ((p->flags & ILC_MASK) && mask) st->mask = copy_bitmap(mask);
    image im; im.s = st;
    destroy_icon(p->images[(size_t)i].icon);
    p->images[(size_t)i] = im;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_Remove(void *h, int i)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    if (i < 0) { for (image &im : p->images) destroy_icon(im.icon); p->images.clear(); return TRUE; }
    if ((size_t)i >= p->images.size()) return FALSE;
    destroy_icon(p->images[(size_t)i].icon);
    p->images.erase(p->images.begin() + i);
    return TRUE;
}
static WINAPI HANDLE tt_ImageList_GetIcon(void *h, int i, UINT flags)
{
    (void)flags;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size() || !p->images[(size_t)i].icon) return NULL;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    return ci ? ci(p->images[(size_t)i].icon) : NULL;   /* the caller destroys what it gets */
}
static WINAPI BOOL tt_ImageList_GetIconSize(void *h, int *cx, int *cy) { imagelist *p = il(h); if (!p || !cx || !cy) return FALSE; *cx = p->cx; *cy = p->cy; return TRUE; }
static WINAPI BOOL tt_ImageList_SetIconSize(void *h, int cx, int cy)
{
    imagelist *p = il(h);
    if (!p || cx <= 0 || cy <= 0) return FALSE;
    for (image &im : p->images) destroy_icon(im.icon);
    p->cx = cx; p->cy = cy; p->images.clear();
    return TRUE;
}
struct IMAGEINFO_ { HANDLE hbmImage, hbmMask; int Unused1, Unused2; LONG left, top, right, bottom; };
static WINAPI BOOL tt_ImageList_GetImageInfo(void *h, int i, IMAGEINFO_ *info)
{
    imagelist *p = il(h);
    if (!p || !info || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    memset(info, 0, sizeof *info);
    const image &im = p->images[(size_t)i];
    if (im.s) { info->hbmImage = im.s->bmp; info->hbmMask = im.s->mask; }
    info->left = im.index * p->cx; info->right = info->left + p->cx; info->bottom = p->cy;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_GetImageRect(void *h, int i, RECT *r)
{
    imagelist *p = il(h);
    if (!p || !r || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    const image &im = p->images[(size_t)i];
    *r = { im.index * p->cx, 0, im.index * p->cx + p->cx, p->cy };
    return TRUE;
}
static WINAPI COLORREF tt_ImageList_SetBkColor(void *h, COLORREF c) { imagelist *p = il(h); if (!p) return CLR_NONE_; COLORREF o = p->bk; p->bk = c; return o; }
static WINAPI COLORREF tt_ImageList_GetBkColor(void *h) { imagelist *p = il(h); return p ? p->bk : CLR_NONE_; }
static WINAPI UINT tt_ImageList_GetFlags(void *h) { imagelist *p = il(h); return p ? p->flags : 0; }
static WINAPI BOOL tt_ImageList_SetFlags(void *h, UINT f) { imagelist *p = il(h); if (!p) return FALSE; p->flags = f; return TRUE; }
/* overlay images 1..15 for INDEXTOOVERLAYMASK(n) in the drawing style */
static WINAPI BOOL tt_ImageList_SetOverlayImage(void *h, int i, int overlay)
{
    imagelist *p = il(h);
    if (!p || overlay < 1 || overlay > 15 || i < -1 || i >= (int)p->images.size()) return FALSE;
    p->overlay[overlay] = i;
    return TRUE;
}
static void draw_one(imagelist *p, const image &im, HDC dc, int x, int y, int cx, int cy, COLORREF bk, UINT style)
{
    bool transparent = (style & 1 /* ILD_TRANSPARENT */) || bk == CLR_NONE_;
    if (im.icon) {
        typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
        static void *die_slot_; die_t const die = (die_t)tt_cached_builtin(&die_slot_, "user32", "DrawIconEx");
        if (!transparent) fill_bk(dc, x, y, cx, cy, bk);
        if (die) die(dc, x, y, im.icon, cx, cy, 0, NULL, (style & 0x10 /* ILD_MASK */) ? 1 /* DI_MASK */ : 3 /* DI_NORMAL */);
        return;
    }
    if (!im.s || !im.s->bmp) return;
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD); typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *tb_t)(HDC, int, int, int, int, HDC, int, int, int, int, UINT); typedef BOOL (WINAPI *mb_t)(HDC, int, int, int, int, HDC, int, int, HANDLE, int, int, DWORD);
    static ccdc_t ccdc = g32<ccdc_t>("CreateCompatibleDC"); static so_t so = g32<so_t>("SelectObject"); static bb_t bb = g32<bb_t>("BitBlt"); static dd_t dd = g32<dd_t>("DeleteDC");
    static tb_t tblt = g32<tb_t>("GdiTransparentBlt"); static mb_t mblt = g32<mb_t>("MaskBlt");
    HDC src = ccdc(dc);
    HANDLE old = so(src, im.s->bmp);
    int sx = im.index * p->cx;
    bool masked = (p->flags & ILC_MASK) && !(style & 0x20 /* ILD_IMAGE */) && (im.s->mask || im.key != CLR_NONE_);
    if (masked && !transparent) fill_bk(dc, x, y, cx, cy, bk);   /* ILD_NORMAL with a background colour: the mask shows it */
    if (!masked) bb(dc, x, y, cx, cy, src, sx, 0, 0x00CC0020 /* SRCCOPY */);
    else if (im.s->mask) mblt(dc, x, y, cx, cy, src, sx, 0, im.s->mask, sx, 0, 0xAACC0020 /* MAKEROP4(SRCCOPY, dest) */);
    else tblt(dc, x, y, cx, cy, src, sx, 0, cx, cy, im.key);
    so(src, old);
    dd(src);
}
static WINAPI BOOL tt_ImageList_DrawEx(void *h, int i, HDC dc, int x, int y, int dx, int dy, COLORREF bk, COLORREF fg, UINT style)
{
    (void)fg;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    int cx = dx > 0 ? std::min(dx, p->cx) : p->cx, cy = dy > 0 ? std::min(dy, p->cy) : p->cy;
    if (bk == CLR_DEFAULT_) bk = p->bk;
    draw_one(p, p->images[(size_t)i], dc, x, y, cx, cy, bk, style);
    int ov = (int)((style >> 8) & 0xF);   /* INDEXTOOVERLAYMASK */
    if (ov && p->overlay[ov] >= 0 && p->overlay[ov] < (int)p->images.size()) draw_one(p, p->images[(size_t)p->overlay[ov]], dc, x, y, cx, cy, CLR_NONE_, style | 1);
    return TRUE;
}
static WINAPI BOOL tt_ImageList_Draw(void *h, int i, HDC dc, int x, int y, UINT style) { return tt_ImageList_DrawEx(h, i, dc, x, y, 0, 0, CLR_DEFAULT_, CLR_DEFAULT_, style); }
struct IMAGELISTDRAWPARAMS_ { DWORD cbSize; void *himl; int i; HDC hdcDst; int x, y, cx, cy, xBitmap, yBitmap; COLORREF rgbBk, rgbFg; UINT fStyle; DWORD dwRop, fState, Frame; COLORREF crEffect; };
static WINAPI BOOL tt_ImageList_DrawIndirect(IMAGELISTDRAWPARAMS_ *d)
{
    if (!d || d->cbSize < offsetof(IMAGELISTDRAWPARAMS_, fState)) return FALSE;
    return tt_ImageList_DrawEx(d->himl, d->i, d->hdcDst, d->x, d->y, d->cx, d->cy, d->rgbBk, d->rgbFg, d->fStyle);
}
/* ImageList_Copy: ILCF_MOVE (0) copies src's image over dst's, ILCF_SWAP (1) exchanges them */
static WINAPI BOOL tt_ImageList_Copy(void *dst, int id, void *src, int is, UINT flags)
{
    imagelist *d = il(dst), *s = il(src);
    if (!d || !s || id < 0 || is < 0 || (size_t)id >= d->images.size() || (size_t)is >= s->images.size()) return FALSE;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    if (flags & 1) { std::swap(d->images[(size_t)id], s->images[(size_t)is]); return TRUE; }
    image im = s->images[(size_t)is];
    if (im.icon) im.icon = ci(im.icon);
    destroy_icon(d->images[(size_t)id].icon);
    d->images[(size_t)id] = im;
    return TRUE;
}
/* ImageList_LoadImage: a bitmap (or icon) resource or file, cut into cx-wide images */
static WINAPI void *tt_ImageList_LoadImageW(HINSTANCE inst, const WCHAR *name, int cx, int grow, COLORREF mask, UINT type, UINT flags)
{
    typedef HANDLE (WINAPI *li_t)(HINSTANCE, const WCHAR *, UINT, int, int, UINT);
    static void *li_slot_; li_t const li = (li_t)tt_cached_builtin(&li_slot_, "user32", "LoadImageW");
    HANDLE img = li(inst, name, type, 0, 0, flags | (type == 0 ? 0x2000 /* LR_CREATEDIBSECTION */ : 0));
    if (!img) return NULL;
    void *list = NULL;
    if (type == 0 /* IMAGE_BITMAP */) {
        BITMAP_ b;
        if (bitmap_info(img, &b)) {
            if (cx <= 0) cx = b.height;
            int n = cx > 0 ? b.width / cx : 0;
            list = tt_ImageList_Create(cx, b.height, (mask != CLR_NONE_ ? ILC_MASK : 0) | 0x20 /* ILC_COLOR32 */, n, grow);
            if (list) { if (mask != CLR_NONE_) tt_ImageList_AddMasked(list, img, mask); else tt_ImageList_Add(list, img, NULL); }
        }
        typedef BOOL (WINAPI *do_t)(HANDLE); g32<do_t>("DeleteObject")(img);
    } else {
        int sz = cx > 0 ? cx : 32;
        list = tt_ImageList_Create(sz, sz, ILC_MASK | 0x20, 1, grow);
        if (list) tt_ImageList_ReplaceIcon(list, -1, img);
        typedef BOOL (WINAPI *di_t)(HANDLE); u32<di_t>("DestroyIcon")(img);
    }
    return list;
}
static WINAPI void *tt_ImageList_LoadImageA(HINSTANCE inst, const char *name, int cx, int grow, COLORREF mask, UINT type, UINT flags)
{
    if ((ULONG_PTR)name < 0x10000) return tt_ImageList_LoadImageW(inst, (const WCHAR *)name, cx, grow, mask, type, flags);
    tt::A16 w(name);
    return tt_ImageList_LoadImageW(inst, w.c_str(), cx, grow, mask, type, flags);
}
static WINAPI void *tt_ImageList_Duplicate(void *h)
{
    imagelist *p = il(h);
    if (!p) return NULL;
    imagelist *c = new imagelist(*p);
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    for (image &im : c->images) if (im.icon && ci) im.icon = ci(im.icon);
    return c;
}
/* image list dragging: tracks the active temporary drag image list, coordinates, hotspot, lock window and visibility */
namespace {
struct drag_state {
    imagelist *himl = nullptr;
    HWND hwnd = nullptr;
    int x = 0, y = 0;
    int dx_hot = 0, dy_hot = 0;
    bool active = false;
    bool visible = false;
};
pthread_mutex_t drag_lock = PTHREAD_MUTEX_INITIALIZER;
drag_state drag;
}
static WINAPI BOOL tt_ImageList_BeginDrag(void *h, int i, int x, int y)
{
    imagelist *src = il(h);
    if (!src || i < 0 || (size_t)i >= src->images.size()) return FALSE;
    imagelist *tmp = (imagelist *)tt_ImageList_Create(src->cx, src->cy, src->flags, 1, 1);
    if (!tmp) return FALSE;
    tmp->bk = src->bk;
    image im = src->images[(size_t)i];
    if (im.icon) {
        typedef HANDLE (WINAPI *ci_t)(HANDLE);
        static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
        if (ci) im.icon = ci(im.icon);
    }
    tmp->images.push_back(im);
    bool busy = false;
    {
        tt::ScopedLock l(drag_lock);
        if (drag.active) {
            busy = true;
        } else {
            drag.himl = tmp;
            drag.hwnd = nullptr;
            drag.x = 0;
            drag.y = 0;
            drag.dx_hot = x;
            drag.dy_hot = y;
            drag.active = true;
            drag.visible = false;
        }
    }
    if (busy) {
        tt_ImageList_Destroy(tmp);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragEnter(HWND w, int x, int y)
{
    if (!w) {
        typedef HWND (WINAPI *gdw_t)(void);
        static void *gdw_slot_; gdw_t const gdw = (gdw_t)tt_cached_builtin(&gdw_slot_, "user32", "GetDesktopWindow");
        if (gdw) w = gdw();
    }
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.hwnd = w;
    drag.x = x;
    drag.y = y;
    drag.visible = true;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragMove(int x, int y)
{
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.x = x;
    drag.y = y;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragLeave(HWND w)
{
    (void)w;
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.visible = false;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragShowNolock(BOOL show)
{
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.visible = (show != FALSE);
    return TRUE;
}
static WINAPI void tt_ImageList_EndDrag(void)
{
    imagelist *old = nullptr;
    {
        tt::ScopedLock l(drag_lock);
        old = drag.himl;
        drag = drag_state{};
    }
    if (old) tt_ImageList_Destroy(old);
}
static WINAPI void *tt_ImageList_GetDragImage(POINT *pt, POINT *hotspot)
{
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return NULL;
    if (pt) { pt->x = drag.x; pt->y = drag.y; }
    if (hotspot) { hotspot->x = drag.dx_hot; hotspot->y = drag.dy_hot; }
    return drag.himl;
}

/* ================================================================== misc */

static WINAPI BOOL tt__TrackMouseEvent(void *tme)
{
    typedef BOOL (WINAPI *tme_t)(void *);
    static void *t_slot_; tme_t const t = (tme_t)tt_cached_builtin(&t_slot_, "user32", "TrackMouseEvent");
    return t ? t(tme) : FALSE;
}
/* LoadIconMetric (#380): LIM_SMALL 0 / LIM_LARGE 1; LoadIconWithScaleDown (#381) */
static WINAPI LONG tt_LoadIconWithScaleDown(HINSTANCE inst, const WCHAR *name, int cx, int cy, HANDLE *icon)
{
    if (!icon) return (LONG)0x80004003;
    typedef HANDLE (WINAPI *li_t)(HINSTANCE, const WCHAR *, UINT, int, int, UINT);
    static void *li_slot_; li_t const li = (li_t)tt_cached_builtin(&li_slot_, "user32", "LoadImageW");
    *icon = li ? li(inst, name, 1 /* IMAGE_ICON */, cx, cy, 0) : NULL;
    return *icon ? 0 : (LONG)0x80070714;   /* HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) */
}
static WINAPI LONG tt_LoadIconMetric(HINSTANCE inst, const WCHAR *name, int metric, HANDLE *icon)
{
    int s = metric == 0 ? 16 : 32;
    return tt_LoadIconWithScaleDown(inst, name, s, s, icon);
}

/* TASKDIALOGCONFIG (packed): shown as a message box with the matching buttons */
#pragma pack(push, 1)
struct TASKDIALOG_BUTTON_ { int id; const WCHAR *text; };
struct TASKDIALOGCONFIG_ {
    UINT cbSize; HWND parent; HINSTANCE inst; DWORD flags, common_buttons; const WCHAR *title; void *main_icon;
    const WCHAR *main_instruction, *content; UINT cButtons; const TASKDIALOG_BUTTON_ *buttons; int default_button;
};
#pragma pack(pop)
static int task_dialog(HWND parent, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD common, UINT ncustom, const TASKDIALOG_BUTTON_ *custom, int *pressed)
{
    auto str = [](const WCHAR *s) { return (uintptr_t)s >> 16 ? std::u16string((const char16_t *)s) : std::u16string(); };   /* resource ids show as empty */
    std::u16string text = str(main);
    if (!str(content).empty()) text += (text.empty() ? u"" : u"\n\n") + str(content);
    for (UINT i = 0; custom && i < ncustom; i++) text += u"\n[" + str(custom[i].text) + u"]";
    UINT mb = 0;   /* MB_OK */
    if ((common & 2) && (common & 4)) mb = (common & 8) ? 3 /* MB_YESNOCANCEL */ : 4 /* MB_YESNO */;
    else if ((common & 0x10) && (common & 8)) mb = 5;   /* MB_RETRYCANCEL */
    else if ((common & 1) && (common & 8)) mb = 1;      /* MB_OKCANCEL */
    typedef int (WINAPI *mb_t)(HWND, const WCHAR *, const WCHAR *, UINT);
    static void *mbox_slot_; mb_t const mbox = (mb_t)tt_cached_builtin(&mbox_slot_, "user32", "MessageBoxW");
    std::u16string t = str(title);
    int r = mbox ? mbox(parent, (const WCHAR *)text.c_str(), (const WCHAR *)t.c_str(), mb) : 1;
    if (custom && ncustom && r == 1) r = custom[0].id;   /* OK stands for the first custom button */
    if (pressed) *pressed = r;
    return r;
}
static WINAPI LONG tt_TaskDialogIndirect(const TASKDIALOGCONFIG_ *c, int *button, int *radio, BOOL *verify)
{
    if (!c || c->cbSize < sizeof(TASKDIALOGCONFIG_)) return (LONG)0x80070057;
    if (radio) *radio = 0;
    if (verify) *verify = FALSE;
    task_dialog(c->parent, c->title, c->main_instruction, c->content, c->common_buttons ? c->common_buttons : 1, c->cButtons, c->buttons, button);
    return 0;
}
static WINAPI LONG tt_TaskDialog(HWND parent, HINSTANCE inst, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD buttons, const WCHAR *icon, int *pressed)
{
    (void)inst; (void)icon;
    task_dialog(parent, title, main, content, buttons ? buttons : 1, 0, NULL, pressed);
    return 0;
}

/* ================================================================== additional comctl32 exports */

static WINAPI void *tt_ImageList_Merge(void *h1, int i1, void *h2, int i2, int dx, int dy)
{
    imagelist *p1 = il(h1), *p2 = il(h2);
    if (!p1 || !p2 || i1 < 0 || i2 < 0 || (size_t)i1 >= p1->images.size() || (size_t)i2 >= p2->images.size())
        return NULL;
    int64_t x0 = std::min<int64_t>(0, dx), y0 = std::min<int64_t>(0, dy);
    int64_t x1 = std::max<int64_t>(p1->cx, (int64_t)dx + p2->cx);
    int64_t y1 = std::max<int64_t>(p1->cy, (int64_t)dy + p2->cy);
    int64_t w64 = x1 - x0, h64 = y1 - y0;
    if (w64 <= 0 || h64 <= 0 || w64 > 4096 || h64 > 4096) return NULL;
    int w = (int)w64, h = (int)h64;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
    auto pCb = g32<cb_t>("CreateBitmap");
    auto pSo = g32<so_t>("SelectObject");
    auto pDd = g32<dd_t>("DeleteDC");
    auto pDo = g32<do_t>("DeleteObject");
    if (!pCcdc || !pCb || !pSo || !pDd || !pDo) return NULL;

    HDC dc = pCcdc(NULL);
    HANDLE bmp = pCb(w, h, 1, 32, NULL);
    if (!dc || !bmp) { if (bmp) pDo(bmp); if (dc) pDd(dc); return NULL; }
    HANDLE old = pSo(dc, bmp);
    fill_bk(dc, 0, 0, w, h, p1->bk == CLR_NONE_ ? 0 : p1->bk);
    tt_ImageList_DrawEx(h1, i1, dc, (int)(-x0), (int)(-y0), p1->cx, p1->cy, CLR_NONE_, CLR_NONE_, 1 /* ILD_TRANSPARENT */);
    tt_ImageList_DrawEx(h2, i2, dc, (int)((int64_t)dx - x0), (int)((int64_t)dy - y0), p2->cx, p2->cy, CLR_NONE_, CLR_NONE_, 1 /* ILD_TRANSPARENT */);
    pSo(dc, old);
    pDd(dc);

    void *res = tt_ImageList_Create(w, h, (p1->flags | p2->flags) | 0x20 /* ILC_COLOR32 */, 1, 1);
    if (res) tt_ImageList_Add(res, bmp, NULL);
    pDo(bmp);
    return res;
}

static WINAPI BOOL tt_ImageList_SetDragCursorImage(void *himlDrag, int iDrag, int dxHotspot, int dyHotspot)
{
    imagelist *snap = nullptr;
    {
        tt::ScopedLock l(drag_lock);
        if (!drag.active || !drag.himl) return FALSE;
        snap = (imagelist *)tt_ImageList_Duplicate(drag.himl);
    }
    if (!snap) return FALSE;
    imagelist *merged = (imagelist *)tt_ImageList_Merge(snap, 0, himlDrag, iDrag, dxHotspot, dyHotspot);
    tt_ImageList_Destroy(snap);
    if (!merged) return FALSE;
    imagelist *old = nullptr;
    {
        tt::ScopedLock l(drag_lock);
        if (!drag.active) {
            old = merged;
        } else {
            old = drag.himl;
            drag.himl = merged;
            drag.dx_hot = dxHotspot;
            drag.dy_hot = dyHotspot;
        }
    }
    if (old) tt_ImageList_Destroy(old);
    return old != merged ? TRUE : FALSE;
}

static WINAPI BOOL tt_ImageList_SetFilter(void *h, void *pfnFilter, LPARAM lParam)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    p->filter_fn = pfnFilter;
    p->filter_lp = lParam;
    return TRUE;
}

namespace {

struct com_IStream;
struct com_IStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(com_IStream *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IStream *);
    ULONG (WINAPI *Release)(com_IStream *);
    HRESULT (WINAPI *Read)(com_IStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(com_IStream *, const void *, ULONG, ULONG *);
};
struct com_IStream { const com_IStreamVtbl *lpVtbl; };

bool stm_write_all(com_IStream *s, const void *buf, ULONG cb)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (cb > 0) {
        ULONG wr = 0;
        if (s->lpVtbl->Write(s, p, cb, &wr) < 0 || wr == 0) return false;
        p += wr; cb -= wr;
    }
    return true;
}

bool stm_read_all(com_IStream *s, void *buf, ULONG cb)
{
    uint8_t *p = (uint8_t *)buf;
    while (cb > 0) {
        ULONG rd = 0;
        if (s->lpVtbl->Read(s, p, cb, &rd) < 0 || rd == 0) return false;
        p += rd; cb -= rd;
    }
    return true;
}

#pragma pack(push, 1)
struct il_stream_hdr {
    uint16_t magic;   /* 0x4C49 = "IL" */
    uint16_t version; /* 0x0101 */
    uint16_t count;
    uint16_t max_count;
    uint16_t grow;
    uint16_t cx;
    uint16_t cy;
    uint32_t bk;
    uint16_t flags;
    int16_t overlay[4];
};
#pragma pack(pop)

/* IImageList / IImageList2 COM wrapper for HIMAGELIST_QueryInterface */
const GUID IID_IUnknown_il = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const GUID IID_IImageList_il = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
const GUID IID_IImageList2_il = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };

struct IMAGELISTSTATS_ {
    DWORD cbSize;
    int cAlloc;
    int cUsed;
    int cStandby;
};
static_assert(sizeof(IMAGELISTSTATS_) == 16, "IMAGELISTSTATS layout");

struct com_IUnknown_il;
struct com_IUnknownVtbl_il {
    HRESULT (WINAPI *QueryInterface)(com_IUnknown_il *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IUnknown_il *);
    ULONG (WINAPI *Release)(com_IUnknown_il *);
};
struct com_IUnknown_il { const com_IUnknownVtbl_il *lpVtbl; };

struct com_IImageList;
struct com_IImageListVtbl {
    /* IUnknown (slots 0..2) */
    HRESULT (WINAPI *QueryInterface)(com_IImageList *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IImageList *);
    ULONG (WINAPI *Release)(com_IImageList *);
    /* IImageList (slots 3..31) */
    HRESULT (WINAPI *Add)(com_IImageList *, HANDLE, HANDLE, int *);
    HRESULT (WINAPI *ReplaceIcon)(com_IImageList *, int, HANDLE, int *);
    HRESULT (WINAPI *SetOverlayImage)(com_IImageList *, int, int);
    HRESULT (WINAPI *Replace)(com_IImageList *, int, HANDLE, HANDLE);
    HRESULT (WINAPI *AddMasked)(com_IImageList *, HANDLE, COLORREF, int *);
    HRESULT (WINAPI *Draw)(com_IImageList *, IMAGELISTDRAWPARAMS_ *);
    HRESULT (WINAPI *Remove)(com_IImageList *, int);
    HRESULT (WINAPI *GetIcon)(com_IImageList *, int, UINT, HANDLE *);
    HRESULT (WINAPI *GetImageInfo)(com_IImageList *, int, IMAGEINFO_ *);
    HRESULT (WINAPI *Copy)(com_IImageList *, int, void *, int, UINT);
    HRESULT (WINAPI *Merge)(com_IImageList *, int, void *, int, int, int, const GUID *, void **);
    HRESULT (WINAPI *Clone)(com_IImageList *, const GUID *, void **);
    HRESULT (WINAPI *GetImageRect)(com_IImageList *, int, RECT *);
    HRESULT (WINAPI *GetIconSize)(com_IImageList *, int *, int *);
    HRESULT (WINAPI *SetIconSize)(com_IImageList *, int, int);
    HRESULT (WINAPI *GetImageCount)(com_IImageList *, int *);
    HRESULT (WINAPI *SetImageCount)(com_IImageList *, UINT);
    HRESULT (WINAPI *SetBkColor)(com_IImageList *, COLORREF, COLORREF *);
    HRESULT (WINAPI *GetBkColor)(com_IImageList *, COLORREF *);
    HRESULT (WINAPI *BeginDrag)(com_IImageList *, int, int, int);
    HRESULT (WINAPI *EndDrag)(com_IImageList *);
    HRESULT (WINAPI *DragEnter)(com_IImageList *, HWND, int, int);
    HRESULT (WINAPI *DragLeave)(com_IImageList *, HWND);
    HRESULT (WINAPI *DragMove)(com_IImageList *, int, int);
    HRESULT (WINAPI *SetDragCursorImage)(com_IImageList *, void *, int, int, int);
    HRESULT (WINAPI *DragShowNolock)(com_IImageList *, BOOL);
    HRESULT (WINAPI *GetDragImage)(com_IImageList *, POINT *, POINT *, const GUID *, void **);
    HRESULT (WINAPI *GetItemFlags)(com_IImageList *, int, DWORD *);
    HRESULT (WINAPI *GetOverlayImage)(com_IImageList *, int, int *);
    /* IImageList2 (slots 32..43) */
    HRESULT (WINAPI *Resize)(com_IImageList *, int, int);
    HRESULT (WINAPI *GetOriginalSize)(com_IImageList *, int, DWORD, int *, int *);
    HRESULT (WINAPI *SetOriginalSize)(com_IImageList *, int, int, int);
    HRESULT (WINAPI *SetCallback)(com_IImageList *, void *);
    HRESULT (WINAPI *GetCallback)(com_IImageList *, const GUID *, void **);
    HRESULT (WINAPI *ForceImagePresent)(com_IImageList *, int, DWORD);
    HRESULT (WINAPI *DiscardImages)(com_IImageList *, int, int, DWORD);
    HRESULT (WINAPI *PreloadImages)(com_IImageList *, IMAGELISTDRAWPARAMS_ *);
    HRESULT (WINAPI *GetStatistics)(com_IImageList *, IMAGELISTSTATS_ *);
    HRESULT (WINAPI *Initialize)(com_IImageList *, int, int, UINT, int, int);
    HRESULT (WINAPI *Replace2)(com_IImageList *, int, HANDLE, HANDLE, void *, DWORD);
    HRESULT (WINAPI *ReplaceFromImageList)(com_IImageList *, int, void *, int, void *, DWORD);
};
struct com_IImageList {
    const com_IImageListVtbl *lpVtbl;
    LONG ref;
    void *himl;
    bool owns_himl;
    com_IUnknown_il *callback;
};

extern const com_IImageListVtbl iml_vtbl;

void *iml_unwrap(void *u)
{
    if (!u || !tt_mem_readable(u, sizeof(com_IImageList))) return nullptr;
    com_IImageList *c = (com_IImageList *)u;
    if (c->lpVtbl != &iml_vtbl) return nullptr;
    return c->himl;
}

HRESULT iml_wrap_new(void *himl, bool owns_himl, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return (HRESULT)0x80004003;
    *ppv = nullptr;
    if (!il(himl) || !riid || !tt_mem_readable(riid, sizeof(GUID))) return (HRESULT)0x80070057;
    if (memcmp(riid, &IID_IUnknown_il, sizeof(GUID)) &&
        memcmp(riid, &IID_IImageList_il, sizeof(GUID)) &&
        memcmp(riid, &IID_IImageList2_il, sizeof(GUID)))
        return (HRESULT)0x80004002;
    com_IImageList *obj = new (std::nothrow) com_IImageList{ &iml_vtbl, 1, himl, owns_himl, nullptr };
    if (!obj) return (HRESULT)0x8007000E;
    *ppv = obj;
    return 0;
}

HRESULT WINAPI iml_QI(com_IImageList *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return (HRESULT)0x80004003;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return (HRESULT)0x80070057;
    if (!memcmp(riid, &IID_IUnknown_il, sizeof(GUID)) ||
        !memcmp(riid, &IID_IImageList_il, sizeof(GUID)) ||
        !memcmp(riid, &IID_IImageList2_il, sizeof(GUID))) {
        __atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED);
        *ppv = self;
        return 0;
    }
    return (HRESULT)0x80004002;
}
ULONG WINAPI iml_AddRef(com_IImageList *self) { return (ULONG)__atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED); }
ULONG WINAPI iml_Release(com_IImageList *self)
{
    LONG r = __atomic_sub_fetch(&self->ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        if (self->callback && self->callback->lpVtbl && self->callback->lpVtbl->Release)
            self->callback->lpVtbl->Release(self->callback);
        if (self->owns_himl && self->himl) tt_ImageList_Destroy(self->himl);
        delete self;
    }
    return (ULONG)r;
}
HRESULT WINAPI iml_Add(com_IImageList *s, HANDLE b, HANDLE m, int *pi) { int r = tt_ImageList_Add(s->himl, b, m); if (pi) *pi = r; return r >= 0 ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_ReplaceIcon(com_IImageList *s, int i, HANDLE ic, int *pi) { int r = tt_ImageList_ReplaceIcon(s->himl, i, ic); if (pi) *pi = r; return r >= 0 ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_SetOverlayImage(com_IImageList *s, int i, int ov) { return tt_ImageList_SetOverlayImage(s->himl, i, ov) ? 0 : (HRESULT)0x80070057; }
HRESULT WINAPI iml_Replace(com_IImageList *s, int i, HANDLE b, HANDLE m) { return tt_ImageList_Replace(s->himl, i, b, m) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_AddMasked(com_IImageList *s, HANDLE b, COLORREF c, int *pi) { int r = tt_ImageList_AddMasked(s->himl, b, c); if (pi) *pi = r; return r >= 0 ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_Draw(com_IImageList *s, IMAGELISTDRAWPARAMS_ *d) { if (!d) return (HRESULT)0x80070057; IMAGELISTDRAWPARAMS_ cp = *d; cp.himl = s->himl; return tt_ImageList_DrawIndirect(&cp) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_Remove(com_IImageList *s, int i) { return tt_ImageList_Remove(s->himl, i) ? 0 : (HRESULT)0x80070057; }
HRESULT WINAPI iml_GetIcon(com_IImageList *s, int i, UINT f, HANDLE *out) { if (!out) return (HRESULT)0x80004003; *out = tt_ImageList_GetIcon(s->himl, i, f); return *out ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_GetImageInfo(com_IImageList *s, int i, IMAGEINFO_ *inf) { return tt_ImageList_GetImageInfo(s->himl, i, inf) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_Copy(com_IImageList *s, int dst, void *src, int isrc, UINT f)
{
    void *sh = src ? iml_unwrap(src) : s->himl;
    if (!sh) return (HRESULT)0x80070057;
    return tt_ImageList_Copy(s->himl, dst, sh, isrc, f) ? 0 : (HRESULT)0x80004005;
}
HRESULT WINAPI iml_Merge(com_IImageList *s, int i1, void *u2, int i2, int dx, int dy, const GUID *riid, void **ppv)
{
    void *h2 = u2 ? iml_unwrap(u2) : s->himl;
    if (!h2) return (HRESULT)0x80070057;
    void *m = tt_ImageList_Merge(s->himl, i1, h2, i2, dx, dy);
    if (!m) return (HRESULT)0x80004005;
    HRESULT hr = iml_wrap_new(m, true, riid, ppv);
    if (hr < 0) tt_ImageList_Destroy(m);
    return hr;
}
HRESULT WINAPI iml_Clone(com_IImageList *s, const GUID *riid, void **ppv)
{
    void *c = tt_ImageList_Duplicate(s->himl);
    if (!c) return (HRESULT)0x80004005;
    HRESULT hr = iml_wrap_new(c, true, riid, ppv);
    if (hr < 0) tt_ImageList_Destroy(c);
    return hr;
}
HRESULT WINAPI iml_GetImageRect(com_IImageList *s, int i, RECT *r) { return tt_ImageList_GetImageRect(s->himl, i, r) ? 0 : (HRESULT)0x80070057; }
HRESULT WINAPI iml_GetIconSize(com_IImageList *s, int *cx, int *cy) { return tt_ImageList_GetIconSize(s->himl, cx, cy) ? 0 : (HRESULT)0x80070057; }
HRESULT WINAPI iml_SetIconSize(com_IImageList *s, int cx, int cy) { return tt_ImageList_SetIconSize(s->himl, cx, cy) ? 0 : (HRESULT)0x80070057; }
HRESULT WINAPI iml_GetImageCount(com_IImageList *s, int *pi) { if (!pi) return (HRESULT)0x80004003; *pi = tt_ImageList_GetImageCount(s->himl); return 0; }
HRESULT WINAPI iml_SetImageCount(com_IImageList *s, UINT n) { return tt_ImageList_SetImageCount(s->himl, n) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_SetBkColor(com_IImageList *s, COLORREF c, COLORREF *old) { COLORREF o = tt_ImageList_SetBkColor(s->himl, c); if (old) *old = o; return 0; }
HRESULT WINAPI iml_GetBkColor(com_IImageList *s, COLORREF *out) { if (!out) return (HRESULT)0x80004003; *out = tt_ImageList_GetBkColor(s->himl); return 0; }
HRESULT WINAPI iml_BeginDrag(com_IImageList *s, int i, int x, int y) { return tt_ImageList_BeginDrag(s->himl, i, x, y) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_EndDrag(com_IImageList *) { tt_ImageList_EndDrag(); return 0; }
HRESULT WINAPI iml_DragEnter(com_IImageList *, HWND w, int x, int y) { return tt_ImageList_DragEnter(w, x, y) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_DragLeave(com_IImageList *, HWND w) { return tt_ImageList_DragLeave(w) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_DragMove(com_IImageList *, int x, int y) { return tt_ImageList_DragMove(x, y) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_SetDragCursorImage(com_IImageList *, void *u, int i, int x, int y)
{
    void *uh = iml_unwrap(u);
    if (!uh) return (HRESULT)0x80070057;
    return tt_ImageList_SetDragCursorImage(uh, i, x, y) ? 0 : (HRESULT)0x80004005;
}
HRESULT WINAPI iml_DragShowNolock(com_IImageList *, BOOL show) { return tt_ImageList_DragShowNolock(show) ? 0 : (HRESULT)0x80004005; }
HRESULT WINAPI iml_GetDragImage(com_IImageList *, POINT *pt, POINT *hot, const GUID *riid, void **ppv)
{
    void *d = tt_ImageList_GetDragImage(pt, hot);
    if (!d) return (HRESULT)0x80004005;
    return iml_wrap_new(d, false, riid, ppv);
}
HRESULT WINAPI iml_GetItemFlags(com_IImageList *, int, DWORD *pf) { if (pf) *pf = 0; return 0; }
HRESULT WINAPI iml_GetOverlayImage(com_IImageList *s, int ov, int *pi)
{
    imagelist *p = il(s->himl);
    if (!p || !pi || ov < 1 || ov > 15) return (HRESULT)0x80070057;
    *pi = p->overlay[ov];
    return 0;
}
/* IImageList2 methods (slots 32..43) */
HRESULT WINAPI iml_Resize(com_IImageList *s, int cx, int cy)
{
    return tt_ImageList_SetIconSize(s->himl, cx, cy) ? 0 : (HRESULT)0x80070057;
}
HRESULT WINAPI iml_GetOriginalSize(com_IImageList *s, int image, DWORD flags, int *cx, int *cy)
{
    (void)flags;
    imagelist *p = il(s->himl);
    if (!p || !cx || !cy || image < 0 || (size_t)image >= p->images.size()) return (HRESULT)0x80070057;
    *cx = p->cx; *cy = p->cy;
    return 0;
}
HRESULT WINAPI iml_SetOriginalSize(com_IImageList *s, int image, int cx, int cy)
{
    imagelist *p = il(s->himl);
    if (!p || image < 0 || (size_t)image >= p->images.size() || cx <= 0 || cy <= 0) return (HRESULT)0x80070057;
    return 0;
}
HRESULT WINAPI iml_SetCallback(com_IImageList *s, void *cb_ptr)
{
    com_IUnknown_il *cb = (com_IUnknown_il *)cb_ptr;
    if (cb) {
        if (!tt_mem_readable(cb, sizeof(void *)) || !cb->lpVtbl || !tt_mem_readable(cb->lpVtbl, sizeof(com_IUnknownVtbl_il)))
            return (HRESULT)0x80070057;
        if (cb->lpVtbl->AddRef) cb->lpVtbl->AddRef(cb);
    }
    if (s->callback && s->callback->lpVtbl && s->callback->lpVtbl->Release)
        s->callback->lpVtbl->Release(s->callback);
    s->callback = cb;
    return 0;
}
HRESULT WINAPI iml_GetCallback(com_IImageList *s, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return (HRESULT)0x80004003;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return (HRESULT)0x80070057;
    if (!s->callback || !s->callback->lpVtbl || !s->callback->lpVtbl->QueryInterface) return (HRESULT)0x80004002;
    return s->callback->lpVtbl->QueryInterface(s->callback, riid, ppv);
}
HRESULT WINAPI iml_ForceImagePresent(com_IImageList *s, int image, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s->himl);
    if (!p || image < 0 || (size_t)image >= p->images.size()) return (HRESULT)0x80070057;
    return 0;
}
HRESULT WINAPI iml_DiscardImages(com_IImageList *s, int first, int last, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s->himl);
    if (!p || first < 0 || (last >= 0 && last < first)) return (HRESULT)0x80070057;
    return 0;
}
HRESULT WINAPI iml_PreloadImages(com_IImageList *s, IMAGELISTDRAWPARAMS_ *params)
{
    imagelist *p = il(s->himl);
    if (!p || !params) return (HRESULT)0x80070057;
    return 0;
}
HRESULT WINAPI iml_GetStatistics(com_IImageList *s, IMAGELISTSTATS_ *stats)
{
    imagelist *p = il(s->himl);
    if (!p || !stats || !tt_mem_writable(stats, sizeof(IMAGELISTSTATS_)) || stats->cbSize != sizeof(IMAGELISTSTATS_))
        return (HRESULT)0x80070057;
    stats->cAlloc = (int)p->images.size();
    stats->cUsed = (int)p->images.size();
    stats->cStandby = 0;
    return 0;
}
HRESULT WINAPI iml_Initialize(com_IImageList *s, int cx, int cy, UINT flags, int initial, int grow)
{
    (void)initial;
    imagelist *p = il(s->himl);
    if (!p || cx <= 0 || cy <= 0) return (HRESULT)0x80070057;
    for (image &im : p->images) destroy_icon(im.icon);
    p->images.clear();
    p->cx = cx; p->cy = cy; p->flags = flags; p->grow = grow > 0 ? grow : 1;
    return 0;
}
HRESULT WINAPI iml_Replace2(com_IImageList *s, int i, HANDLE img, HANDLE mask, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    return tt_ImageList_Replace(s->himl, i, img, mask) ? 0 : (HRESULT)0x80004005;
}
HRESULT WINAPI iml_ReplaceFromImageList(com_IImageList *s, int i, void *src_iml, int src, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    void *sh = iml_unwrap(src_iml);
    if (!sh) return (HRESULT)0x80070057;
    return tt_ImageList_Copy(s->himl, i, sh, src, 0) ? 0 : (HRESULT)0x80004005;
}
const com_IImageListVtbl iml_vtbl = {
    iml_QI, iml_AddRef, iml_Release, iml_Add, iml_ReplaceIcon, iml_SetOverlayImage, iml_Replace, iml_AddMasked,
    iml_Draw, iml_Remove, iml_GetIcon, iml_GetImageInfo, iml_Copy, iml_Merge, iml_Clone, iml_GetImageRect,
    iml_GetIconSize, iml_SetIconSize, iml_GetImageCount, iml_SetImageCount, iml_SetBkColor, iml_GetBkColor,
    iml_BeginDrag, iml_EndDrag, iml_DragEnter, iml_DragLeave, iml_DragMove, iml_SetDragCursorImage,
    iml_DragShowNolock, iml_GetDragImage, iml_GetItemFlags, iml_GetOverlayImage,
    iml_Resize, iml_GetOriginalSize, iml_SetOriginalSize, iml_SetCallback, iml_GetCallback,
    iml_ForceImagePresent, iml_DiscardImages, iml_PreloadImages, iml_GetStatistics,
    iml_Initialize, iml_Replace2, iml_ReplaceFromImageList
};
} // namespace

static WINAPI HRESULT tt_HIMAGELIST_QueryInterface(void *himl, const GUID *riid, void **ppv)
{
    return iml_wrap_new(himl, false, riid, ppv);
}

static WINAPI BOOL tt_ImageList_Write(void *h, void *pstm_ptr)
{
    imagelist *p = il(h);
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!p || !stm || !stm->lpVtbl || !stm->lpVtbl->Write) return FALSE;
    size_t count = p->images.size();
    if (count > 0xFFFF || p->cx <= 0 || p->cy <= 0 || p->cx > 4096 || p->cy > 4096) return FALSE;
    uint64_t total_w64 = (uint64_t)count * (uint64_t)p->cx;
    uint64_t pix_bytes64 = total_w64 * (uint64_t)p->cy * 4ull;
    if (count > 0 && (total_w64 > 32768ull || pix_bytes64 > 64ull * 1024ull * 1024ull)) return FALSE;

    il_stream_hdr hdr = {};
    hdr.magic = 0x4C49u; /* "IL" */
    hdr.version = 0x0101u;
    hdr.count = (uint16_t)count;
    hdr.max_count = (uint16_t)count;
    hdr.grow = (uint16_t)(p->grow > 0 ? p->grow : 1);
    hdr.cx = (uint16_t)p->cx;
    hdr.cy = (uint16_t)p->cy;
    hdr.bk = p->bk;
    hdr.flags = (uint16_t)(p->flags & 0xFFFFu);
    for (int i = 0; i < 4; i++) hdr.overlay[i] = (int16_t)p->overlay[i + 1];
    if (!stm_write_all(stm, &hdr, sizeof hdr)) return FALSE;
    if (count == 0) return TRUE;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
    auto pCdib = g32<cdib_t>("CreateDIBSection");
    auto pSo = g32<so_t>("SelectObject");
    auto pDd = g32<dd_t>("DeleteDC");
    auto pDo = g32<do_t>("DeleteObject");
    if (!pCcdc || !pCdib || !pSo || !pDd || !pDo) return FALSE;

    int total_w = (int)total_w64;
    uint32_t pix_bytes = (uint32_t)pix_bytes64;
    HDC dc = pCcdc(NULL);
    struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
        40, total_w, -p->cy, 1, 32, 0, 0, 0, 0, 0, 0
    };
    void *bits = nullptr;
    HANDLE dib = dc ? pCdib(dc, &bi, 0, &bits, NULL, 0) : NULL;
    if (!dib || !bits) { if (dib) pDo(dib); if (dc) pDd(dc); return FALSE; }
    HANDLE old = pSo(dc, dib);
    memset(bits, 0, (size_t)pix_bytes);
    for (size_t i = 0; i < count; i++)
        tt_ImageList_DrawEx(h, (int)i, dc, (int)i * p->cx, 0, p->cx, p->cy, p->bk == CLR_NONE_ ? 0 : p->bk, CLR_NONE_, 0);
    pSo(dc, old);
    pDd(dc);

    bool ok = stm_write_all(stm, &pix_bytes, sizeof pix_bytes) && stm_write_all(stm, bits, pix_bytes);
    pDo(dib);
    return ok ? TRUE : FALSE;
}

static WINAPI void *tt_ImageList_Read(void *pstm_ptr)
{
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!stm || !stm->lpVtbl || !stm->lpVtbl->Read) return NULL;
    il_stream_hdr hdr = {};
    if (!stm_read_all(stm, &hdr, sizeof hdr)) return NULL;
    if (hdr.magic != 0x4C49u || hdr.cx == 0 || hdr.cy == 0 || hdr.cx > 4096 || hdr.cy > 4096) return NULL;
    uint64_t total_w64 = (uint64_t)hdr.count * (uint64_t)hdr.cx;
    uint64_t expected64 = total_w64 * (uint64_t)hdr.cy * 4ull;
    if (hdr.count > 0 && (total_w64 > 32768ull || expected64 > 64ull * 1024ull * 1024ull)) return NULL;

    void *h = tt_ImageList_Create(hdr.cx, hdr.cy, hdr.flags | 0x20 /* ILC_COLOR32 */, hdr.count ? hdr.count : 1, hdr.grow ? hdr.grow : 1);
    if (!h) return NULL;
    tt_ImageList_SetBkColor(h, hdr.bk);
    if (hdr.count == 0) return h;

    uint32_t pix_bytes = 0;
    if (!stm_read_all(stm, &pix_bytes, sizeof pix_bytes) || (uint64_t)pix_bytes != expected64) {
        tt_ImageList_Destroy(h);
        return NULL;
    }
    std::vector<uint8_t> buf((size_t)pix_bytes);
    if (!stm_read_all(stm, buf.data(), pix_bytes)) {
        tt_ImageList_Destroy(h);
        return NULL;
    }
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
    auto pCdib = g32<cdib_t>("CreateDIBSection");
    auto pDd = g32<dd_t>("DeleteDC");
    auto pDo = g32<do_t>("DeleteObject");
    HDC dc = pCcdc ? pCcdc(NULL) : NULL;
    struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
        40, (LONG)total_w64, -(LONG)hdr.cy, 1, 32, 0, 0, 0, 0, 0, 0
    };
    void *bits = nullptr;
    HANDLE dib = (dc && pCdib) ? pCdib(dc, &bi, 0, &bits, NULL, 0) : NULL;
    if (dc && pDd) pDd(dc);
    if (!dib || !bits) { if (dib && pDo) pDo(dib); tt_ImageList_Destroy(h); return NULL; }
    memcpy(bits, buf.data(), (size_t)pix_bytes);
    tt_ImageList_Add(h, dib, NULL);
    pDo(dib);
    for (int i = 0; i < 4; i++)
        if (hdr.overlay[i] >= 0) tt_ImageList_SetOverlayImage(h, hdr.overlay[i], i + 1);
    return h;
}

static WINAPI void tt_GetEffectiveClientRect(HWND hWnd, RECT *lprc, const int *lpInfo)
{
    if (!lprc || !tt_mem_writable(lprc, sizeof(RECT))) return;
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef BOOL (WINAPI *isv_t)(HWND);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    auto pGcr = u32<gcr_t>("GetClientRect");
    auto pGdi = u32<gdi_t>("GetDlgItem");
    auto pIsv = u32<isv_t>("IsWindowVisible");
    auto pGwr = u32<gwr_t>("GetWindowRect");
    auto pMwp = u32<mwp_t>("MapWindowPoints");
    if (!pGcr || !pGcr(hWnd, lprc)) return;
    if (!lpInfo) return;
    /* lpInfo is pairs of (show_flag, ctrl_id), terminated by (0, 0); skip first 2 ints (menu/main) per Windows */
    for (const int *p = lpInfo + 2; p[0] || p[1]; p += 2) {
        if (!p[0]) continue;
        HWND child = pGdi ? pGdi(hWnd, p[1]) : NULL;
        if (!child || (pIsv && !pIsv(child))) continue;
        RECT wr = {};
        if (!pGwr || !pGwr(child, &wr)) continue;
        if (pMwp) pMwp(NULL, hWnd, (POINT *)&wr, 2);
        if (wr.left <= lprc->left && wr.right >= lprc->right) {
            if (wr.top <= lprc->top && wr.bottom > lprc->top) lprc->top = wr.bottom;
            else if (wr.bottom >= lprc->bottom && wr.top < lprc->bottom) lprc->bottom = wr.top;
        } else if (wr.top <= lprc->top && wr.bottom >= lprc->bottom) {
            if (wr.left <= lprc->left && wr.right > lprc->left) lprc->left = wr.right;
            else if (wr.right >= lprc->right && wr.left < lprc->right) lprc->right = wr.left;
        }
    }
}

static WINAPI BOOL tt_ShowHideMenuCtl(HWND hWnd, UINT_PTR uFlags, int *lpInfo)
{
    if (!hWnd || !lpInfo) return FALSE;
    typedef HANDLE (WINAPI *gm_t)(HWND);
    typedef DWORD (WINAPI *cmi_t)(HANDLE, UINT, UINT);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    auto pGm = u32<gm_t>("GetMenu");
    auto pCmi = u32<cmi_t>("CheckMenuItem");
    auto pGdi = u32<gdi_t>("GetDlgItem");
    auto pSw = u32<sw_t>("ShowWindow");
    HANDLE hmenu = pGm ? pGm(hWnd) : NULL;
    for (int *p = lpInfo + 2; p[0] || p[1]; p += 2) {
        if ((UINT_PTR)(UINT)p[0] == uFlags) {
            HWND child = pGdi ? pGdi(hWnd, p[1]) : NULL;
            if (!child) return FALSE;
            BOOL checked = FALSE;
            if (hmenu && pCmi) {
                DWORD prev = pCmi(hmenu, (UINT)uFlags, 0 /* MF_BYCOMMAND | MF_UNCHECKED */);
                checked = !(prev & 8 /* MF_CHECKED */);
                pCmi(hmenu, (UINT)uFlags, checked ? 8u /* MF_CHECKED */ : 0u);
            }
            if (pSw) pSw(child, checked ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI void tt_MenuHelp(UINT uMsg, WPARAM wParam, LPARAM lParam, HANDLE hMainMenu, HINSTANCE hInst, HWND hwndStatus, UINT *lpwIDs)
{
    if (uMsg != 0x011F /* WM_MENUSELECT */ || !hwndStatus || !lpwIDs) return;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef int (WINAPI *ls_t)(HINSTANCE, UINT, WCHAR *, int);
    auto pSm = u32<sm_t>("SendMessageW");
    auto pLs = u32<ls_t>("LoadStringW");
    if (!pSm) return;
    UINT flags = (UINT)((wParam >> 16) & 0xFFFFu);
    UINT item = (UINT)(wParam & 0xFFFFu);
    if (flags == 0xFFFFu && !lParam) {
        pSm(hwndStatus, 0x0409 /* SB_SIMPLE */, FALSE, 0);
        return;
    }
    pSm(hwndStatus, 0x0409 /* SB_SIMPLE */, TRUE, 0);
    WCHAR buf[256] = {};
    UINT id = 0;
    if (flags & 0x0010u /* MF_POPUP */) {
        if ((HANDLE)lParam == hMainMenu) id = lpwIDs[1] + item;
    } else if (!(flags & 0x0800u /* MF_SEPARATOR */)) {
        id = lpwIDs[0] + item;
    }
    if (id && pLs) pLs(hInst, id, buf, 256);
    pSm(hwndStatus, 0x040B /* SB_SETTEXTW */, 255 /* SB_SIMPLEID */ | 0x0100 /* SBT_NOBORDERS */, (LPARAM)buf);
}

static pthread_mutex_t g_draglist_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, bool> g_draglists;

static WINAPI BOOL tt_MakeDragList(HWND hLB)
{
    if (!tt_window_get(hLB)) return FALSE;
    typedef UINT (WINAPI *rwm_t)(LPCWSTR);
    auto pRwm = u32<rwm_t>("RegisterWindowMessageW");
    if (pRwm) {
        static const WCHAR msg[] = { 'c','o','m','m','c','t','r','l','_','D','r','a','g','L','i','s','t','M','s','g',0 };
        pRwm(msg);
    }
    tt::ScopedLock l(g_draglist_lock);
    g_draglists[hLB] = true;
    return TRUE;
}

static WINAPI int tt_LBItemFromPt(HWND hLB, POINT pt, BOOL bAutoScroll)
{
    if (!tt_window_get(hLB)) return -1;
    typedef BOOL (WINAPI *stc_t)(HWND, POINT *);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    auto pStc = u32<stc_t>("ScreenToClient");
    auto pGcr = u32<gcr_t>("GetClientRect");
    auto pSm = u32<sm_t>("SendMessageW");
    if (!pStc || !pGcr || !pSm) return -1;
    POINT client = pt;
    pStc(hLB, &client);
    RECT rc = {};
    pGcr(hLB, &rc);
    if (client.x < rc.left || client.x >= rc.right || client.y < rc.top || client.y >= rc.bottom) {
        if (bAutoScroll && client.x >= rc.left && client.x < rc.right) {
            int top = (int)pSm(hLB, 0x018E /* LB_GETTOPINDEX */, 0, 0);
            if (client.y < rc.top && top > 0) pSm(hLB, 0x0197 /* LB_SETTOPINDEX */, (WPARAM)(top - 1), 0);
            else if (client.y >= rc.bottom) pSm(hLB, 0x0197 /* LB_SETTOPINDEX */, (WPARAM)(top + 1), 0);
        }
        return -1;
    }
    LRESULT res = pSm(hLB, 0x01A9 /* LB_ITEMFROMPOINT */, 0, (LPARAM)(((DWORD)(WORD)client.y << 16) | (WORD)client.x));
    return ((res >> 16) & 0xFFFF) ? -1 : (int)(res & 0xFFFF);
}

static WINAPI void tt_DrawInsert(HWND handParent, HWND hLB, int nItem)
{
    if (!tt_window_get(handParent) || !tt_window_get(hLB)) return;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *ir_t)(HWND, const RECT *, BOOL);
    auto pSm = u32<sm_t>("SendMessageW");
    auto pGwr = u32<gwr_t>("GetWindowRect");
    auto pMwp = u32<mwp_t>("MapWindowPoints");
    auto pGdc = u32<gdc_t>("GetDC");
    auto pRdc = u32<rdc_t>("ReleaseDC");
    auto pIr = u32<ir_t>("InvalidateRect");
    RECT lbrc = {};
    if (!pGwr || !pGwr(hLB, &lbrc)) return;
    if (pMwp) pMwp(NULL, handParent, (POINT *)&lbrc, 2);
    RECT band = { lbrc.left - 16, lbrc.top - 8, lbrc.left, lbrc.bottom + 8 };
    if (pIr) pIr(handParent, &band, TRUE);
    if (nItem < 0 || !pSm || !pGdc || !pRdc) return;
    RECT irc = {};
    if (pSm(hLB, 0x0198 /* LB_GETITEMRECT */, (WPARAM)nItem, (LPARAM)&irc) == -1) return;
    int y = lbrc.top + irc.top;
    HDC dc = pGdc(handParent);
    if (dc) {
        fill_bk(dc, lbrc.left - 12, y - 2, 10, 4, 0x000000);
        pRdc(handParent, dc);
    }
}

/* MRU list (ordinals 400, 401, 403) */
namespace {
struct MRUINFOW_ {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HANDLE hKey;
    LPCWSTR lpszSubKey;
    int (WINAPI *lpfnCompare)(LPCWSTR, LPCWSTR);
};
struct mru_list {
    uint32_t magic = 0x55524D43u; /* "CMRU" */
    UINT max_items = 0;
    UINT flags = 0;
    std::vector<std::u16string> items;
};
pthread_mutex_t g_mru_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, mru_list *> g_mrus;
} // namespace

static WINAPI HANDLE tt_CreateMRUListW(const void *lpmi_ptr)
{
    const MRUINFOW_ *mi = (const MRUINFOW_ *)lpmi_ptr;
    if (!mi || !tt_mem_readable(mi, sizeof(MRUINFOW_)) || mi->cbSize < sizeof(MRUINFOW_))
        return NULL;
    mru_list *m = new (std::nothrow) mru_list();
    if (!m) return NULL;
    m->max_items = mi->uMax > 0 ? mi->uMax : 1;
    m->flags = mi->fFlags;
    tt::ScopedLock l(g_mru_lock);
    g_mrus[(HANDLE)m] = m;
    return (HANDLE)m;
}

static WINAPI int tt_AddMRUStringW(HANDLE hMRU, LPCWSTR szString)
{
    if (!hMRU || !szString) return -1;
    std::u16string s((const char16_t *)szString);
    tt::ScopedLock l(g_mru_lock);
    auto it = g_mrus.find(hMRU);
    if (it == g_mrus.end()) return -1;
    mru_list *m = it->second;
    for (size_t i = 0; i < m->items.size(); i++) {
        if (m->items[i] == s) {
            m->items.erase(m->items.begin() + (long)i);
            break;
        }
    }
    m->items.insert(m->items.begin(), s);
    if (m->items.size() > m->max_items) m->items.resize(m->max_items);
    return 0;
}

static WINAPI int tt_EnumMRUListW(HANDLE hMRU, int nItem, void *lpData, UINT uLen)
{
    if (!hMRU) return -1;
    tt::ScopedLock l(g_mru_lock);
    auto it = g_mrus.find(hMRU);
    if (it == g_mrus.end()) return -1;
    mru_list *m = it->second;
    if (nItem < 0) return (int)m->items.size();
    if ((size_t)nItem >= m->items.size()) return -1;
    const std::u16string &s = m->items[(size_t)nItem];
    if (!lpData || uLen == 0) return (int)s.size();
    size_t copy = std::min(s.size(), (size_t)(uLen - 1));
    if (!tt_mem_writable(lpData, (copy + 1) * sizeof(WCHAR))) return -1;
    if (copy) memcpy(lpData, s.data(), copy * sizeof(WCHAR));
    ((WCHAR *)lpData)[copy] = 0;
    return (int)copy;
}

static WINAPI BOOL tt_RegisterClassNameW(LPCWSTR lpClassName)
{
    if (!lpClassName) return FALSE;
    pthread_once(&classes_once, register_classes);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef BOOL (WINAPI *gci_t)(HINSTANCE, LPCWSTR, WNDCLASSW_ *);
    auto pGci = u32<gci_t>("GetClassInfoW");
    WNDCLASSW_ wc = {};
    return pGci && pGci(NULL, lpClassName, &wc) ? TRUE : FALSE;
}

TT_EXPORTS("comctl32", comctl32,
    TT_X(InitCommonControls), { "#17", (void *)tt_InitCommonControls }, TT_X(InitCommonControlsEx), TT_X(InitMUILanguage), TT_X(GetMUILanguage),
    TT_X(SetWindowSubclass), TT_X(GetWindowSubclass), TT_X(RemoveWindowSubclass), TT_X(DefSubclassProc),
    { "#410", (void *)tt_SetWindowSubclass }, { "#411", (void *)tt_GetWindowSubclass }, { "#412", (void *)tt_RemoveWindowSubclass }, { "#413", (void *)tt_DefSubclassProc },
    TT_X(ImageList_Create), TT_X(ImageList_Destroy), TT_X(ImageList_GetImageCount), TT_X(ImageList_SetImageCount), TT_X(ImageList_Add),
    TT_X(ImageList_AddMasked), TT_X(ImageList_ReplaceIcon), TT_X(ImageList_Replace), TT_X(ImageList_Remove), TT_X(ImageList_GetIcon),
    TT_X(ImageList_GetIconSize), TT_X(ImageList_SetIconSize), TT_X(ImageList_GetImageInfo), TT_X(ImageList_SetBkColor), TT_X(ImageList_GetBkColor),
    TT_X(ImageList_Draw), TT_X(ImageList_DrawEx), TT_X(ImageList_Duplicate), TT_X(ImageList_BeginDrag), TT_X(ImageList_DragEnter),
    TT_X(ImageList_DragMove), TT_X(ImageList_DragLeave), TT_X(ImageList_DragShowNolock), TT_X(ImageList_EndDrag), TT_X(ImageList_GetDragImage),
    TT_X(ImageList_AddIcon), TT_X(ImageList_GetImageRect), TT_X(ImageList_GetFlags), TT_X(ImageList_SetFlags), TT_X(ImageList_SetOverlayImage),
    TT_X(ImageList_DrawIndirect), TT_X(ImageList_Copy), TT_X(ImageList_LoadImageW), TT_X(ImageList_LoadImageA), { "ImageList_LoadImage", (void *)tt_ImageList_LoadImageA },
    TT_X(ImageList_Merge), TT_X(ImageList_Read), TT_X(ImageList_Write), TT_X(ImageList_SetDragCursorImage), TT_X(ImageList_SetFilter),
    TT_X(HIMAGELIST_QueryInterface),
    TT_X(MenuHelp), { "#2", (void *)tt_MenuHelp },
    TT_X(ShowHideMenuCtl), { "#3", (void *)tt_ShowHideMenuCtl },
    TT_X(GetEffectiveClientRect), { "#4", (void *)tt_GetEffectiveClientRect },
    TT_X(MakeDragList), { "#13", (void *)tt_MakeDragList },
    TT_X(LBItemFromPt), { "#14", (void *)tt_LBItemFromPt },
    TT_X(DrawInsert), { "#15", (void *)tt_DrawInsert },
    TT_X(CreateMRUListW), { "#400", (void *)tt_CreateMRUListW },
    TT_X(AddMRUStringW), { "#401", (void *)tt_AddMRUStringW },
    TT_X(EnumMRUListW), { "#403", (void *)tt_EnumMRUListW },
    TT_X(RegisterClassNameW),
    TT_X(_TrackMouseEvent), TT_X(LoadIconWithScaleDown), TT_X(LoadIconMetric), { "#380", (void *)tt_LoadIconMetric }, { "#381", (void *)tt_LoadIconWithScaleDown },
    TT_X(TaskDialogIndirect), TT_X(TaskDialog), { "#344", (void *)tt_TaskDialog }, { "#345", (void *)tt_TaskDialogIndirect })
