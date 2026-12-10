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
#include "nls.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <memory>
#include <algorithm>
#include <climits>
#include <new>

typedef DWORD COLORREF;
typedef LRESULT (WINAPI *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *SUBCLASSPROC_)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

namespace {
template <class F> F u32(const char *name) { return (F)tt_builtin_lookup("user32", name); }
template <class F> F g32(const char *name) { return (F)tt_builtin_lookup("gdi32", name); }
}

/* ================================================================== registration */

static pthread_once_t classes_once = PTHREAD_ONCE_INIT;
static const char *const class_names[] = { "SysListView32", "SysTreeView32", "SysTabControl32", "msctls_statusbar32", "ToolbarWindow32",
    "tooltips_class32", "msctls_trackbar32", "msctls_updown32", "msctls_progress32", "ReBarWindow32", "SysHeader32", "SysLink",
    "ComboBoxEx32", "SysDateTimePick32", "SysMonthCal32", "SysIPAddress32", "SysPager", "SysAnimate32", "msctls_hotkey32", "NativeFontCtl" };
static LRESULT WINAPI animate_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef HANDLE (WINAPI *gp_t)(HWND, const WCHAR *);
    typedef BOOL (WINAPI *sp_t)(HWND, const WCHAR *, HANDLE);
    typedef HANDLE (WINAPI *rp_t)(HWND, const WCHAR *);
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HANDLE (WINAPI *frw_t)(HMODULE, const WCHAR *, const WCHAR *);
    typedef HANDLE (WINAPI *fra_t)(HMODULE, const char *, const char *);
    typedef HMODULE (WINAPI *gmw_t)(const WCHAR *);
    static void *s_gp, *s_sp, *s_rp, *s_dwp, *s_frw, *s_fra, *s_gmw;
    auto pGp = (gp_t)tt_cached_builtin(&s_gp, "user32", "GetPropW");
    auto pSp = (sp_t)tt_cached_builtin(&s_sp, "user32", "SetPropW");
    auto pRp = (rp_t)tt_cached_builtin(&s_rp, "user32", "RemovePropW");
    auto pDwp = (dwp_t)tt_cached_builtin(&s_dwp, "user32", "DefWindowProcW");
    static const WCHAR kState[] = { 'T', 'T', '_', 'A', 'N', 'I', 'M', 0 };
    uintptr_t st = pGp ? (uintptr_t)pGp(h, kState) : 0; /* bit 0: open, bit 1: playing */
    if (m == 0x0464 /* ACM_OPENA */ || m == 0x0467 /* ACM_OPENW */) {
        if (!lp) {
            if (pSp) pSp(h, kState, (HANDLE)0);
            return 0;
        }
        HMODULE inst = (HMODULE)wp;
        auto pFrw = (frw_t)tt_cached_builtin(&s_frw, "kernel32", "FindResourceW");
        auto pFra = (fra_t)tt_cached_builtin(&s_fra, "kernel32", "FindResourceA");
        auto pGmw = (gmw_t)tt_cached_builtin(&s_gmw, "kernel32", "GetModuleHandleW");
        HANDLE res = nullptr;
        if (m == 0x0464 && pFra) res = pFra(inst, (const char *)lp, "AVI");
        else if (pFrw) res = pFrw(inst, (const WCHAR *)lp, (const WCHAR *)u"AVI");
        if (!res && inst && pGmw && inst == pGmw((const WCHAR *)u"shell32.dll") && ((uintptr_t)lp >> 16) == 0) {
            WORD id = (WORD)(uintptr_t)lp;
            if ((id >= 150 && id <= 152) || (id >= 160 && id <= 170)) res = (HANDLE)1;
        }
        if (!res) {
            if (pSp) pSp(h, kState, (HANDLE)0);
            tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */);
            return 0;
        }
        if (pSp) pSp(h, kState, (HANDLE)1);
        return 1;
    }
    if (m == 0x0465 /* ACM_PLAY */) {
        if (!(st & 1)) return 0;
        if (pSp) pSp(h, kState, (HANDLE)3);
        return 1;
    }
    if (m == 0x0466 /* ACM_STOP */) {
        if (!(st & 1)) return 0;
        if (pSp) pSp(h, kState, (HANDLE)1);
        return 1;
    }
    if (m == 0x0468 /* ACM_ISPLAYING */) return (st & 2) ? 1 : 0;
    if (m == 0x0082 /* WM_NCDESTROY */ && pRp) pRp(h, kState);
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_animate, (void *)animate_proc)
static WNDPROC_ tt_animate_proc(void) { return animate_proc; }

static void register_classes(void)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *rc_t)(const WNDCLASSW_ *);
    static void *rc_slot_; rc_t const rc = (rc_t)tt_cached_builtin(&rc_slot_, "user32", "RegisterClassW");
    dwp_t dwp = u32<dwp_t>("DefWindowProcW");
    if (!rc || !dwp) return;
    /* the controls Titania implements (one source file each) */
    extern WNDPROC_ tt_listview_proc(void), tt_header_proc(void), tt_treeview_proc(void), tt_progress_proc(void), tt_status_proc(void),
        tt_trackbar_proc(void), tt_updown_proc(void), tt_hotkey_proc(void), tt_tooltip_proc(void), tt_toolbar_proc(void), tt_tab_proc(void), tt_syslink_proc(void), tt_monthcal_proc(void);
    static const struct { const char *name; WNDPROC_ (*proc)(void); } procs[] = {
        { "SysListView32", tt_listview_proc }, { "SysHeader32", tt_header_proc }, { "SysTreeView32", tt_treeview_proc },
        { "msctls_progress32", tt_progress_proc }, { "msctls_statusbar32", tt_status_proc }, { "msctls_trackbar32", tt_trackbar_proc },
        { "msctls_updown32", tt_updown_proc }, { "msctls_hotkey32", tt_hotkey_proc }, { "tooltips_class32", tt_tooltip_proc },
        { "ToolbarWindow32", tt_toolbar_proc }, { "SysTabControl32", tt_tab_proc }, { "SysLink", tt_syslink_proc },
        { "SysMonthCal32", tt_monthcal_proc }, { "SysAnimate32", tt_animate_proc },
    };
    for (const char *n : class_names) {
        WCHAR *w = tt_u2w(n, -1);
        WNDCLASSW_ wc = {};
        wc.style = 0x4008 /* CS_GLOBALCLASS | CS_DBLCLKS */; wc.proc = (WNDPROC_)dwp; wc.cbWndExtra = sizeof(void *); wc.name = w;
        for (const auto &p : procs) if (!strcmp(n, p.name)) wc.proc = p.proc();
        if (wc.proc != (WNDPROC_)dwp) wc.cursor = u32<HANDLE (WINAPI *)(HINSTANCE, const WCHAR *)>("LoadCursorW")(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */);
        rc(&wc);
        free(w);
    }
}
static bool comctl32_mod_loaded;
/* registers the classes when name is one of them (user32.cpp, a window of a class nobody registered) */
bool tt_comctl32_register(const WCHAR *name)
{
    for (const char *n : class_names) {
        size_t i = 0;
        while (n[i] && tt_downcase16_hot((WCHAR)(unsigned char)n[i]) == tt_downcase16_hot(name[i])) i++;
        if (!n[i] && !name[i]) {
            /* Ensure comctl32.dll is loaded before RegisterClassW (outside pthread_once to avoid
             * AB-BA deadlock with tt_loader_lock / DllMain) so TT_IMAGE_PROCS thunks resolve into comctl32. */
            if (!__atomic_load_n(&comctl32_mod_loaded, __ATOMIC_ACQUIRE)) {
                if (tt_load_library("comctl32.dll", nullptr))
                    __atomic_store_n(&comctl32_mod_loaded, true, __ATOMIC_RELEASE);
            }
            pthread_once(&classes_once, register_classes);
            return true;
        }
    }
    return false;
}
static WINAPI void tt_InitCommonControls(void) { pthread_once(&classes_once, register_classes); }
static WINAPI BOOL tt_InitCommonControlsEx(const DWORD *icc) { if (icc && icc[0] < 8) return FALSE; pthread_once(&classes_once, register_classes); return TRUE; }
static WORD mui_lang;
static WINAPI void tt_InitMUILanguage(WORD lang) { __atomic_store_n(&mui_lang, lang, __ATOMIC_RELEASE); }
static WINAPI WORD tt_GetMUILanguage(void) { return __atomic_load_n(&mui_lang, __ATOMIC_ACQUIRE); }

/* ================================================================== subclassing */

static WINAPI LRESULT subclass_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l);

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

/* Returns true if subclass_wndproc was restored (or window is gone), false if an external proc sits on top. */
bool restore_wndproc(HWND h, WNDPROC_ orig, bool ansi)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *gwl_slot_, *swl_slot_, *swla_slot_;
    gwl_t const gwl = (gwl_t)tt_cached_builtin(&gwl_slot_, "user32", "GetWindowLongPtrW");
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW"), swla = (swl_t)tt_cached_builtin(&swla_slot_, "user32", "SetWindowLongPtrA");
    if (!orig) return true;
    WNDPROC_ cur = gwl ? (WNDPROC_)gwl(h, -4 /* GWLP_WNDPROC */) : NULL;
    if (!cur) return true;
    if (tt_builtin_thunk_target((const void *)cur) != (const void *)subclass_wndproc) return false;
    (ansi ? swla : swl)(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)orig);
    return true;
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
        bool restored = restore_wndproc(h, orig, ansi);
        tt::ScopedLock lk(sub_lock);
        if (restored || c->destroyed) {
            if (chains) {
                auto it = chains->find(h);
                if (it != chains->end() && it->second == c) chains->erase(it);
            }
        } else {
            c->state = CHAIN_INSTALLED;
            c->pending_uninstall = false;
        }
        pthread_cond_broadcast(&sub_cond);
    }
    return r;
}
/* as a program reads it from a window with subclasses (GWLP_WNDPROC): a thunk in comctl32's image, as Windows'
 * master subclass procedure is (include/titania.h) */
TT_IMAGE_PROCS("comctl32", wndproc_subclass, (void *)subclass_wndproc)
static WINAPI BOOL tt_SetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR ref)
{
    if (!h || !proc) return FALSE;
    std::shared_ptr<subclass_chain> fresh;
    {
        tt::ScopedLock lk(sub_lock);
        if (!chains) {
            chains = new (std::nothrow) std::unordered_map<HWND, std::shared_ptr<subclass_chain>>();
            if (!chains) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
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
    /* First install for this window: always install subclass_wndproc via SetWindowLongPtrW (Windows
     * converts an ANSI window to Unicode while subclassed and restores the original proc on uninstall). */
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *swl_slot_;
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW");
    static BOOL (WINAPI *is_unicode)(HWND) = u32<BOOL (WINAPI *)(HWND)>("IsWindowUnicode");
    bool ansi = !is_unicode(h);
    WNDPROC_ orig = (WNDPROC_)swl(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)subclass_wndproc);
    {
        tt::ScopedLock lk(sub_lock);
        if (!orig || tt_builtin_thunk_target((const void *)orig) == (const void *)subclass_wndproc) {   /* the old value reads as its image thunk */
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
    if (ref) *ref = 0;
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
        bool restored = restore_wndproc(h, orig, ansi);
        tt::ScopedLock lk(sub_lock);
        if (restored || c->destroyed) {
            if (chains) {
                auto it = chains->find(h);
                if (it != chains->end() && it->second == c) chains->erase(it);
            }
        } else {
            c->state = CHAIN_INSTALLED;
            c->pending_uninstall = false;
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
struct image { HANDLE icon = nullptr; std::shared_ptr<strip> s; int index = 0; COLORREF key = 0xFFFFFFFF; int orig_cx = 0, orig_cy = 0; };
struct imagelist { uint32_t magic; int cx, cy; UINT flags; int grow; std::vector<image> images; COLORREF bk; int overlay[16]; void *filter_fn = nullptr; LPARAM filter_lp = 0; DWORD palette[256] = {}; bool palette_set = false; };
constexpr uint32_t IL_MAGIC = 0x534C4D49;   /* "IMLS" */
constexpr COLORREF CLR_NONE_ = 0xFFFFFFFF, CLR_DEFAULT_ = 0xFF000000;
constexpr UINT ILC_MASK = 1;
struct com_IImageList;
com_IImageList *iml_from_handle(void *h);
com_IImageList *iml_alloc(imagelist *state);
ULONG WINAPI iml_Release(com_IImageList *self);
imagelist *il(void *h);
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
static imagelist *il_alloc_state(int cx, int cy, UINT flags, int initial, int grow)
{
    if (cx <= 0 || cy <= 0 || cx > 32768 || cy > 32768) return nullptr;
    imagelist *p = new (std::nothrow) imagelist{ IL_MAGIC, cx, cy, flags, grow > 0 ? grow : 1, {}, CLR_NONE_, {} };
    if (!p) return nullptr;
    for (int &o : p->overlay) o = -1;
    p->images.reserve((size_t)(initial > 0 ? std::min(initial, 65535) : 4));
    return p;
}
static WINAPI void *tt_ImageList_Create(int cx, int cy, UINT flags, int initial, int grow)
{
    imagelist *p = il_alloc_state(cx, cy, flags, initial, grow);
    if (!p) return NULL;
    com_IImageList *obj = iml_alloc(p);
    if (!obj) { tt::kill_magic(p->magic); delete p; return NULL; }
    return obj;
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
    com_IImageList *c = iml_from_handle(h);
    if (!c) return FALSE;
    iml_Release(c);
    return TRUE;
}
static WINAPI int tt_ImageList_GetImageCount(void *h) { imagelist *p = il(h); return p ? (int)p->images.size() : 0; }
static WINAPI BOOL tt_ImageList_SetImageCount(void *h, UINT n)
{
    imagelist *p = il(h);
    if (!p || n > 65535u) return FALSE;
    for (size_t k = n; k < p->images.size(); k++) destroy_icon(p->images[k].icon);
    p->images.resize(n);
    return TRUE;
}
/* a bitmap strip adds width / cx images; the mask is a 1-bpp bitmap or a key colour */
static int add_bitmap(imagelist *p, HANDLE bmp, HANDLE mask, COLORREF key)
{
    if (!p || p->cx <= 0 || p->cy <= 0) return -1;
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
static WINAPI BOOL tt_ImageList_GetIconSize(void *h, int *cx, int *cy) { imagelist *p = il(h); if (!p || !cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return FALSE; *cx = p->cx; *cy = p->cy; return TRUE; }
static WINAPI BOOL tt_ImageList_SetIconSize(void *h, int cx, int cy)
{
    imagelist *p = il(h);
    if (!p || cx <= 0 || cy <= 0 || cx > 32768 || cy > 32768) return FALSE;
    for (image &im : p->images) destroy_icon(im.icon);
    p->cx = cx; p->cy = cy; p->images.clear();
    return TRUE;
}
struct IMAGEINFO_ { HANDLE hbmImage, hbmMask; int Unused1, Unused2; LONG left, top, right, bottom; };
static WINAPI BOOL tt_ImageList_GetImageInfo(void *h, int i, IMAGEINFO_ *info)
{
    imagelist *p = il(h);
    if (!p || !info || !tt_mem_writable(info, sizeof(IMAGEINFO_)) || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    memset(info, 0, sizeof *info);
    const image &im = p->images[(size_t)i];
    if (im.s) { info->hbmImage = im.s->bmp; info->hbmMask = im.s->mask; }
    info->left = im.index * p->cx; info->right = info->left + p->cx; info->bottom = p->cy;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_GetImageRect(void *h, int i, RECT *r)
{
    imagelist *p = il(h);
    if (!p || !r || !tt_mem_writable(r, sizeof(RECT)) || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    const image &im = p->images[(size_t)i];
    *r = { im.index * p->cx, 0, im.index * p->cx + p->cx, p->cy };
    return TRUE;
}
static WINAPI COLORREF tt_ImageList_SetBkColor(void *h, COLORREF c) { imagelist *p = il(h); if (!p) return CLR_NONE_; COLORREF o = p->bk; p->bk = c; return o; }
static WINAPI COLORREF tt_ImageList_GetBkColor(void *h) { imagelist *p = il(h); return p ? p->bk : CLR_NONE_; }
static WINAPI UINT tt_ImageList_GetFlags(void *h) { imagelist *p = il(h); return p ? p->flags : 0; }
static WINAPI BOOL tt_ImageList_SetFlags(void *h, UINT f) { imagelist *p = il(h); if (!p) return FALSE; p->flags = f; return TRUE; }
/* overlay images 1..15 for INDEXTOOVERLAYMASK(n) in the drawing style */
static WINAPI int tt_ImageList_SetColorTable(void *h, int start, int len, const DWORD *prgb)
{
    imagelist *p = il(h);
    if (!p || !prgb || start < 0 || len <= 0) return 0;
    UINT col = p->flags & 0xFEu;
    int max_entries = (col == 0x04 /* ILC_COLOR4 */) ? 16 : (col == 0x08 /* ILC_COLOR8 */) ? 256 : 0;
    if (!max_entries || start >= max_entries) return 0;
    int count = std::min(len, max_entries - start);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(DWORD), &bytes) || !tt_mem_readable(prgb, bytes)) return 0;
    memcpy(p->palette + start, prgb, bytes);
    p->palette_set = true;
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef UINT (WINAPI *sdct_t)(HDC, UINT, UINT, const void *);
    typedef BOOL (WINAPI *dd_t)(HDC);
    auto ccdc = g32<ccdc_t>("CreateCompatibleDC");
    auto so = g32<so_t>("SelectObject");
    auto sdct = g32<sdct_t>("SetDIBColorTable");
    auto dd = g32<dd_t>("DeleteDC");
    if (ccdc && so && sdct && dd && !p->images.empty()) {
        HDC dc = ccdc(NULL);
        if (dc) {
            HANDLE prev_bmp = nullptr;
            for (const image &im : p->images) {
                if (im.s && im.s->bmp && im.s->bmp != prev_bmp) {
                    prev_bmp = im.s->bmp;
                    HANDLE old = so(dc, im.s->bmp);
                    sdct(dc, (UINT)start, (UINT)count, prgb);
                    so(dc, old);
                }
            }
            dd(dc);
        }
    }
    return count;
}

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
    constexpr DWORD kV5Size = (DWORD)offsetof(IMAGELISTDRAWPARAMS_, fState);
    if (!d || !tt_mem_readable(d, sizeof(DWORD)) || d->cbSize < kV5Size) return FALSE;
    DWORD copy_sz = std::min(d->cbSize, (DWORD)sizeof(IMAGELISTDRAWPARAMS_));
    if (!tt_mem_readable(d, copy_sz)) return FALSE;
    IMAGELISTDRAWPARAMS_ cp = {};
    memcpy(&cp, d, copy_sz);
    return tt_ImageList_DrawEx(cp.himl, cp.i, cp.hdcDst, cp.x, cp.y, cp.cx, cp.cy, cp.rgbBk, cp.rgbFg, cp.fStyle);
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
    imagelist *c = new (std::nothrow) imagelist(*p);
    if (!c) return NULL;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    for (image &im : c->images) if (im.icon && ci) im.icon = ci(im.icon);
    com_IImageList *obj = iml_alloc(c);
    if (!obj) {
        for (image &im : c->images) destroy_icon(im.icon);
        tt::kill_magic(c->magic);
        delete c;
        return NULL;
    }
    return obj;
}
/* image list dragging: tracks the active temporary drag image list, coordinates, hotspot, lock window and visibility */
namespace {
struct drag_state {
    com_IImageList *himl = nullptr;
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
    com_IImageList *tmp = (com_IImageList *)tt_ImageList_Create(src->cx, src->cy, src->flags, 1, 1);
    if (!tmp) return FALSE;
    imagelist *tp = il(tmp);
    tp->bk = src->bk;
    image im = src->images[(size_t)i];
    if (im.icon) {
        typedef HANDLE (WINAPI *ci_t)(HANDLE);
        static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
        if (ci) im.icon = ci(im.icon);
    }
    tp->images.push_back(im);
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
    com_IImageList *old = nullptr;
    {
        tt::ScopedLock l(drag_lock);
        old = drag.himl;
        drag = drag_state{};
    }
    if (old) tt_ImageList_Destroy(old);
}
static WINAPI void *tt_ImageList_GetDragImage(POINT *pt, POINT *hotspot)
{
    if (pt && !tt_mem_writable(pt, sizeof(POINT))) return NULL;
    if (hotspot && !tt_mem_writable(hotspot, sizeof(POINT))) return NULL;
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

/* TASKDIALOGCONFIG (1-byte packed on both x86_64 and i386 per Windows commctrl.h) */
#pragma pack(push, 1)
struct TASKDIALOG_BUTTON_ { int id; const WCHAR *text; };
typedef LONG (WINAPI *PFTASKDIALOGCALLBACK_)(HWND, UINT, WPARAM, LPARAM, LONG_PTR);
struct TASKDIALOGCONFIG_ {
    UINT cbSize;
    HWND parent;
    HINSTANCE inst;
    DWORD flags, common_buttons;
    const WCHAR *title;
    void *main_icon;
    const WCHAR *main_instruction, *content;
    UINT cButtons;
    const TASKDIALOG_BUTTON_ *buttons;
    int default_button;
    UINT cRadioButtons;
    const TASKDIALOG_BUTTON_ *radio_buttons;
    int default_radio_button;
    const WCHAR *verification_text;
    const WCHAR *expanded_info;
    const WCHAR *expanded_control_text;
    const WCHAR *collapsed_control_text;
    void *footer_icon;
    const WCHAR *footer;
    PFTASKDIALOGCALLBACK_ callback;
    LONG_PTR callback_data;
    UINT cx_width;
};
#pragma pack(pop)
static_assert(sizeof(TASKDIALOG_BUTTON_) == (TT_64 ? 12 : 8), "TASKDIALOG_BUTTON ABI size");
static_assert(sizeof(TASKDIALOGCONFIG_) == (TT_64 ? 160 : 96), "TASKDIALOGCONFIG ABI size");

namespace {

enum {
    TD_TDF_ALLOW_CANCELLATION = 0x0008,
    TD_TDF_USE_COMMAND_LINKS = 0x0010,
    TD_TDF_USE_COMMAND_LINKS_NO_ICON = 0x0020,
    TD_TDF_VERIFICATION_CHECKED = 0x0100,
    TD_TDF_SHOW_PROGRESS_BAR = 0x0200,
    TD_TDF_SHOW_MARQUEE_PROGRESS_BAR = 0x0400,
    TD_TDF_NO_DEFAULT_RADIO = 0x4000,

    TD_TDCBF_OK = 0x01,
    TD_TDCBF_YES = 0x02,
    TD_TDCBF_NO = 0x04,
    TD_TDCBF_CANCEL = 0x08,
    TD_TDCBF_RETRY = 0x10,
    TD_TDCBF_CLOSE = 0x20,

    TD_TDM_NAVIGATE_PAGE = 0x0400 + 101,
    TD_TDM_CLICK_BUTTON = 0x0400 + 102,
    TD_TDM_SET_MARQUEE_PROGRESS_BAR = 0x0400 + 103,
    TD_TDM_SET_PROGRESS_BAR_STATE = 0x0400 + 104,
    TD_TDM_SET_PROGRESS_BAR_RANGE = 0x0400 + 105,
    TD_TDM_SET_PROGRESS_BAR_POS = 0x0400 + 106,
    TD_TDM_SET_ELEMENT_TEXT = 0x0400 + 108,
    TD_TDM_CLICK_RADIO_BUTTON = 0x0400 + 110,
    TD_TDM_ENABLE_BUTTON = 0x0400 + 111,
    TD_TDM_ENABLE_RADIO_BUTTON = 0x0400 + 112,
    TD_TDM_CLICK_VERIFICATION = 0x0400 + 113,
    TD_TDM_UPDATE_ELEMENT_TEXT = 0x0400 + 114,

    TD_TDN_CREATED = 0,
    TD_TDN_NAVIGATED = 1,
    TD_TDN_BUTTON_CLICKED = 2,
    TD_TDN_TIMER = 4,
    TD_TDN_DESTROYED = 5,
    TD_TDN_RADIO_BUTTON_CLICKED = 6,
    TD_TDN_DIALOG_CONSTRUCTED = 7,
    TD_TDN_VERIFICATION_CLICKED = 8,
    TD_TDN_HELP = 9,
    TD_TDF_CALLBACK_TIMER = 0x0800,

    TD_TDE_CONTENT = 0,
    TD_TDE_EXPANDED_INFO = 1,
    TD_TDE_FOOTER = 2,
    TD_TDE_MAIN_INSTRUCTION = 3,

    TD_ID_MAIN = 0xF001,
    TD_ID_CONTENT = 0xF002,
    TD_ID_EXPANDED = 0xF003,
    TD_ID_FOOTER = 0xF004,
    TD_ID_VERIFY = 0xF005,
};

struct td_btn {
    int td_id;
    WORD ctrl_id;
    std::u16string text;
    bool cmdlink;
    HWND hwnd;
};

struct td_state {
    TASKDIALOGCONFIG_ cfg = {};
    std::u16string title, main_text, content_text, expanded_text, footer_text, verify_text;
    std::vector<td_btn> btns;
    std::vector<td_btn> radios;
    int default_btn_idx = 0;
    int selected_radio_idx = -1;
    bool has_verify = false;
    bool allow_cancel = false;
    bool has_timer = false;
    uint64_t timer_start_ms = 0;
    bool ended = false;
    bool destroyed = false;
    int result_btn = 1;
    int result_radio = 0;
    BOOL result_verify = FALSE;
    int pb_state = 1 /* PBST_NORMAL */, pb_lo = 0, pb_hi = 100, pb_pos = 0;
    bool pb_marquee = false;
    uint32_t nav_gen = 0;
    HWND main_hwnd = nullptr, content_hwnd = nullptr, expanded_hwnd = nullptr, footer_hwnd = nullptr, verify_hwnd = nullptr;
};

static bool td_populate_state(td_state &st, const TASKDIALOGCONFIG_ *c);

static const WCHAR TD_PROP[] = { 'T', 'T', '_', 'T', 'D', 'L', 'G', 0 };

static std::u16string td_load_str(HINSTANCE inst, const WCHAR *s)
{
    if (!s) return {};
    if (((uintptr_t)s >> 16) == 0) {
        if (!inst) return {};
        typedef int (WINAPI *ls_t)(HINSTANCE, UINT, WCHAR *, int);
        static void *slot_; auto pLs = (ls_t)tt_cached_builtin(&slot_, "user32", "LoadStringW");
        if (!pLs) return {};
        WCHAR buf[1024];
        int n = pLs(inst, (UINT)(uintptr_t)s, buf, 1024);
        return n > 0 ? std::u16string((const char16_t *)buf, (size_t)n) : std::u16string();
    }
    size_t n = 0;
    if (!tt_safe_wcsnlen(s, 32767, &n)) return {};
    return std::u16string((const char16_t *)s, n);
}

static LRESULT td_send(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_; auto pSm = (sm_t)tt_cached_builtin(&slot_, "user32", "SendMessageW");
    return pSm ? pSm(h, m, wp, lp) : 0;
}

static LONG td_notify(td_state *st, HWND h, UINT n, WPARAM wp, LPARAM lp)
{
    if (!st || !st->cfg.callback) return 0;
    return st->cfg.callback(h, n, wp, lp, st->cfg.callback_data);
}

static void td_finish_button(td_state *st, HWND h, int td_id)
{
    if (!st || st->ended) return;
    if (td_notify(st, h, TD_TDN_BUTTON_CLICKED, (WPARAM)td_id, 0) == 1 /* S_FALSE */) return;
    if (st->ended) return;
    st->result_btn = td_id;
    st->ended = true;
    typedef BOOL (WINAPI *ed_t)(HWND, INT_PTR);
    static void *slot_; auto pEd = (ed_t)tt_cached_builtin(&slot_, "user32", "EndDialog");
    if (pEd) pEd(h, 1);
}

static void td_layout(HWND dlg, td_state *st)
{
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef int (WINAPI *dt_t)(HDC, const WCHAR *, int, RECT *, UINT);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    typedef BOOL (WINAPI *awr_t)(RECT *, DWORD, BOOL, DWORD);
    typedef int (WINAPI *gsm_t)(int);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    auto pGdc = u32<gdc_t>("GetDC");
    auto pRdc = u32<rdc_t>("ReleaseDC");
    auto pDt = u32<dt_t>("DrawTextW");
    auto pSwp = u32<swp_t>("SetWindowPos");
    auto pSw = u32<sw_t>("ShowWindow");
    auto pAwr = u32<awr_t>("AdjustWindowRectEx");
    auto pGsm = u32<gsm_t>("GetSystemMetrics");
    auto pSo = g32<so_t>("SelectObject");
    if (!pGdc || !pRdc || !pDt || !pSwp || !pSw || !pAwr) return;

    int scrw = pGsm ? pGsm(0) : 1024;
    int scrh = pGsm ? pGsm(1) : 768;
    if (scrw < 400) scrw = 1024;
    if (scrh < 300) scrh = 768;
    int maxw = st->cfg.cx_width ? std::max<int>((int)std::min<UINT>(st->cfg.cx_width, 2000u) * 2, 320) : std::min(std::max(scrw * 2 / 5, 420), 640);
    const int margin = 14, gap = 8;

    HANDLE font = (HANDLE)td_send(dlg, 0x0031 /* WM_GETFONT */, 0, 0);
    HDC dc = pGdc(dlg);
    if (!dc) return;
    HANDLE oldf = (font && pSo) ? pSo(dc, font) : nullptr;

    int fh = 15;
    auto measure = [&](const std::u16string &s, int w, int &ow, int &oh) {
        if (s.empty()) { ow = 0; oh = 0; return; }
        RECT r = { 0, 0, w, 0 };
        pDt(dc, (const WCHAR *)s.c_str(), -1, &r, 0x0400 /* DT_CALCRECT */ | 0x0010 /* DT_WORDBREAK */ | 0x0800 /* DT_NOPREFIX */);
        ow = (int)(r.right - r.left);
        oh = std::max<int>((int)(r.bottom - r.top), fh);
    };

    int std_bw = 80, std_bh = 26, n_std = 0, n_cmd = 0;
    for (const auto &b : st->btns) {
        if (b.cmdlink) { n_cmd++; continue; }
        n_std++;
        RECT r = { 0, 0, 0, 0 };
        UINT dt_flags = 0x0400u | (b.text.find(u'\n') == std::u16string::npos ? 0x0020u /* DT_SINGLELINE */ : 0u);
        pDt(dc, (const WCHAR *)b.text.c_str(), -1, &r, dt_flags);
        std_bw = std::max(std_bw, (int)(r.right - r.left) + 28);
        int h_btn = (int)(r.bottom - r.top);
        if (dt_flags & 0x0020u) fh = std::max(fh, h_btn);
        std_bh = std::max(std_bh, h_btn + 12);
    }
    int bh = std::max(fh + 12, 26);
    std_bh = std::max(std_bh, bh);
    int std_row_w = n_std ? (n_std * std_bw + (n_std - 1) * gap) : 0;
    int cw = std::max(maxw, std_row_w + 2 * margin);
    int inner_w = cw - 2 * margin;
    int y = margin;

    auto place_static = [&](HWND hw, const std::u16string &s) {
        if (!hw) return;
        if (s.empty()) { pSw(hw, 0 /* SW_HIDE */); return; }
        int tw = 0, th = 0;
        measure(s, inner_w, tw, th);
        th = std::min(th, scrh / 3);
        pSwp(hw, nullptr, margin, y, inner_w, th, 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
        pSw(hw, 5 /* SW_SHOW */);
        y += th + gap;
    };
    place_static(st->main_hwnd, st->main_text);
    place_static(st->content_hwnd, st->content_text);
    place_static(st->expanded_hwnd, st->expanded_text);

    for (auto &r : st->radios) {
        if (!r.hwnd) continue;
        pSwp(r.hwnd, nullptr, margin + 8, y, inner_w - 8, bh, 0x14);
        y += bh + 4;
    }
    if (!st->radios.empty()) y += 4;

    if (n_cmd) {
        for (auto &b : st->btns) {
            if (!b.cmdlink || !b.hwnd) continue;
            int tw = 0, th = 0;
            measure(b.text, inner_w - 20, tw, th);
            int ch_btn = std::max(th + 14, bh + 8);
            pSwp(b.hwnd, nullptr, margin, y, inner_w, ch_btn, 0x14);
            y += ch_btn + 6;
        }
        y += 4;
    }

    if (st->has_verify && st->verify_hwnd) {
        pSwp(st->verify_hwnd, nullptr, margin, y, inner_w, bh, 0x14);
        y += bh + gap;
    }

    if (n_std) {
        int bx = cw - margin - std_row_w;
        for (auto &b : st->btns) {
            if (b.cmdlink || !b.hwnd) continue;
            pSwp(b.hwnd, nullptr, bx, y, std_bw, std_bh, 0x14);
            bx += std_bw + gap;
        }
        y += std_bh + margin;
    } else {
        y += margin - gap;
    }

    place_static(st->footer_hwnd, st->footer_text);
    if (!st->footer_text.empty()) y += margin - gap;

    if (oldf && pSo) pSo(dc, oldf);
    pRdc(dlg, dc);

    RECT wr = { 0, 0, cw, std::max(y, 80) };
    tt_window *w = tt_window_get(dlg);
    pAwr(&wr, w ? w->style : 0, FALSE, w ? w->exstyle : 0);
    int ww = (int)(wr.right - wr.left), wh = (int)(wr.bottom - wr.top);
    pSwp(dlg, nullptr, std::max(0, (scrw - ww) / 2), std::max(0, (scrh - wh) / 2), ww, wh, 0x14);
}

static INT_PTR WINAPI td_dlg_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    typedef HANDLE (WINAPI *gp_t)(HWND, const WCHAR *);
    typedef BOOL (WINAPI *sp_t)(HWND, const WCHAR *, HANDLE);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef HWND (WINAPI *sf_t)(HWND);
    typedef BOOL (WINAPI *ew_t)(HWND, BOOL);
    typedef BOOL (WINAPI *swt_t)(HWND, const WCHAR *);
    auto get_st = [&](HWND w) -> td_state * {
        static void *slot_; auto pGp = (gp_t)tt_cached_builtin(&slot_, "user32", "GetPropW");
        return pGp ? (td_state *)pGp(w, TD_PROP) : nullptr;
    };

    switch (msg) {
    case 0x0110 /* WM_INITDIALOG */: {
        td_state *st = (td_state *)lp;
        if (!st) return FALSE;
        static void *sp_slot_; auto pSp = (sp_t)tt_cached_builtin(&sp_slot_, "user32", "SetPropW");
        static void *gdi_slot_; auto pGdi = (gdi_t)tt_cached_builtin(&gdi_slot_, "user32", "GetDlgItem");
        static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
        if (pSp) pSp(h, TD_PROP, (HANDLE)st);
        if (pGdi) {
            st->main_hwnd = pGdi(h, TD_ID_MAIN);
            st->content_hwnd = pGdi(h, TD_ID_CONTENT);
            st->expanded_hwnd = pGdi(h, TD_ID_EXPANDED);
            st->footer_hwnd = pGdi(h, TD_ID_FOOTER);
            st->verify_hwnd = pGdi(h, TD_ID_VERIFY);
            for (auto &b : st->btns) b.hwnd = pGdi(h, b.ctrl_id);
            for (auto &r : st->radios) r.hwnd = pGdi(h, r.ctrl_id);
        }
        if (st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size() &&
            !(st->cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            if (HWND rh = st->radios[(size_t)st->selected_radio_idx].hwnd)
                td_send(rh, 0x00F1 /* BM_SETCHECK */, 1, 0);
        }
        if (st->has_verify && st->verify_hwnd && st->result_verify)
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, 1, 0);

        HWND def_hw = nullptr;
        if (!st->btns.empty()) {
            size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
            def_hw = st->btns[di].hwnd;
            td_send(h, 0x0401 /* DM_SETDEFID */, (WPARAM)st->btns[di].ctrl_id, 0);
            if (def_hw) td_send(def_hw, 0x00F4 /* BM_SETSTYLE */, 1 /* BS_DEFPUSHBUTTON */, TRUE);
        }
        td_layout(h, st);
        uint32_t gen = st->nav_gen;
        td_notify(st, h, TD_TDN_DIALOG_CONSTRUCTED, 0, 0);
        if (!st->ended && st->nav_gen == gen) td_notify(st, h, TD_TDN_CREATED, 0, 0);
        if (!st->ended && st->nav_gen == gen && st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size())
            td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[(size_t)st->selected_radio_idx].td_id, 0);
        if (!st->ended && st->nav_gen == gen && (st->cfg.flags & TD_TDF_CALLBACK_TIMER)) {
            typedef UINT_PTR (WINAPI *st_t)(HWND, UINT_PTR, UINT, void *);
            static void *st_slot_; auto pSt = (st_t)tt_cached_builtin(&st_slot_, "user32", "SetTimer");
            st->timer_start_ms = tt_monotonic_100ns() / 10000;
            st->has_timer = true;
            if (pSt) pSt(h, 1, 200, nullptr);
        }
        if (!st->ended && st->nav_gen == gen && def_hw && pSf) pSf(def_hw);
        return FALSE;
    }
    case 0x0113 /* WM_TIMER */: {
        td_state *st = get_st(h);
        if (st && st->has_timer && !st->ended && wp == 1) {
            uint64_t now = tt_monotonic_100ns() / 10000;
            DWORD elapsed = (DWORD)(now - st->timer_start_ms);
            if (td_notify(st, h, TD_TDN_TIMER, (WPARAM)elapsed, 0) == 1 /* S_FALSE */)
                st->timer_start_ms = tt_monotonic_100ns() / 10000;
        }
        return TRUE;
    }
    case 0x004D /* WM_KEYF1 */:
    case 0x0053 /* WM_HELP */: {
        td_state *st = get_st(h);
        if (st && !st->ended) td_notify(st, h, TD_TDN_HELP, 0, 0);
        return TRUE;
    }
    case 0x0111 /* WM_COMMAND */: {
        td_state *st = get_st(h);
        if (!st || st->ended) return TRUE;
        WORD cid = (WORD)(wp & 0xFFFFu);
        WORD code = (WORD)((wp >> 16) & 0xFFFFu);
        HWND src = (HWND)lp;
        if (src) {
            if (code != 0 /* BN_CLICKED */) return FALSE;
            if (st->has_verify && src == st->verify_hwnd) {
                st->result_verify = td_send(src, 0x00F0 /* BM_GETCHECK */, 0, 0) ? TRUE : FALSE;
                td_notify(st, h, TD_TDN_VERIFICATION_CLICKED, (WPARAM)st->result_verify, 0);
                return TRUE;
            }
            for (size_t i = 0; i < st->radios.size(); i++) {
                if (st->radios[i].hwnd == src) {
                    st->selected_radio_idx = (int)i;
                    st->result_radio = st->radios[i].td_id;
                    td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[i].td_id, 0);
                    return TRUE;
                }
            }
            for (const auto &b : st->btns) {
                if (b.hwnd == src) { td_finish_button(st, h, b.td_id); return TRUE; }
            }
        }
        if (cid == 2 /* IDCANCEL */) {
            if (st->allow_cancel) td_finish_button(st, h, 2 /* IDCANCEL */);
            return TRUE;
        }
        if (cid == 1 /* IDOK */) {
            for (const auto &b : st->btns) {
                if (b.td_id == 1) { td_finish_button(st, h, 1); return TRUE; }
            }
            if (!st->btns.empty()) {
                size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
                td_finish_button(st, h, st->btns[di].td_id);
            }
            return TRUE;
        }
        for (const auto &b : st->btns) {
            if (b.ctrl_id == cid) { td_finish_button(st, h, b.td_id); return TRUE; }
        }
        for (size_t i = 0; i < st->radios.size(); i++) {
            if (st->radios[i].ctrl_id == cid) {
                st->selected_radio_idx = (int)i;
                st->result_radio = st->radios[i].td_id;
                td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[i].td_id, 0);
                return TRUE;
            }
        }
        return FALSE;
    }
    case 0x0010 /* WM_CLOSE */: {
        td_state *st = get_st(h);
        if (st && st->allow_cancel) td_finish_button(st, h, 2 /* IDCANCEL */);
        return TRUE;
    }
    case TD_TDM_NAVIGATE_PAGE: {
        td_state *st = get_st(h);
        const TASKDIALOGCONFIG_ *nc = (const TASKDIALOGCONFIG_ *)lp;
        if (!st || st->ended || !nc || !tt_mem_readable(nc, sizeof *nc)) return TRUE;
        td_state next;
        if (!td_populate_state(next, nc)) return TRUE;
        if (st->has_timer) {
            typedef BOOL (WINAPI *kt_t)(HWND, UINT_PTR);
            static void *kt_slot_; auto pKt = (kt_t)tt_cached_builtin(&kt_slot_, "user32", "KillTimer");
            if (pKt) pKt(h, 1);
            st->has_timer = false;
        }
        typedef BOOL (WINAPI *dw_t)(HWND);
        typedef HWND (WINAPI *cwe_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
        static void *dw_slot_; auto pDw = (dw_t)tt_cached_builtin(&dw_slot_, "user32", "DestroyWindow");
        static void *cwe_slot_; auto pCwe = (cwe_t)tt_cached_builtin(&cwe_slot_, "user32", "CreateWindowExW");
        static void *swt_slot_; auto pSwt = (swt_t)tt_cached_builtin(&swt_slot_, "user32", "SetWindowTextW");
        static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
        if (pDw) {
            if (st->verify_hwnd) { pDw(st->verify_hwnd); st->verify_hwnd = nullptr; }
            for (auto &b : st->btns) if (b.hwnd) pDw(b.hwnd);
            for (auto &r : st->radios) if (r.hwnd) pDw(r.hwnd);
        }
        st->cfg = next.cfg;
        st->title = std::move(next.title);
        st->main_text = std::move(next.main_text);
        st->content_text = std::move(next.content_text);
        st->expanded_text = std::move(next.expanded_text);
        st->footer_text = std::move(next.footer_text);
        st->verify_text = std::move(next.verify_text);
        st->btns = std::move(next.btns);
        st->radios = std::move(next.radios);
        st->default_btn_idx = next.default_btn_idx;
        st->selected_radio_idx = next.selected_radio_idx;
        st->has_verify = next.has_verify;
        st->allow_cancel = next.allow_cancel;
        st->result_btn = next.result_btn;
        st->result_radio = next.result_radio;
        st->result_verify = next.result_verify;
        st->pb_state = next.pb_state;
        st->pb_lo = next.pb_lo;
        st->pb_hi = next.pb_hi;
        st->pb_pos = next.pb_pos;
        st->pb_marquee = next.pb_marquee;
        st->verify_hwnd = nullptr;
        if (pSwt) {
            pSwt(h, (const WCHAR *)st->title.c_str());
            if (st->main_hwnd) pSwt(st->main_hwnd, (const WCHAR *)st->main_text.c_str());
            if (st->content_hwnd) pSwt(st->content_hwnd, (const WCHAR *)st->content_text.c_str());
            if (st->expanded_hwnd) pSwt(st->expanded_hwnd, (const WCHAR *)st->expanded_text.c_str());
            if (st->footer_hwnd) pSwt(st->footer_hwnd, (const WCHAR *)st->footer_text.c_str());
        }
        HANDLE font = (HANDLE)td_send(h, 0x0031 /* WM_GETFONT */, 0, 0);
        if (pCwe) {
            for (size_t i = 0; i < st->radios.size(); i++) {
                DWORD rs = 0x50000000u | 0x0009u | 0x00010000u | (i == 0 ? 0x00020000u : 0u);
                st->radios[i].hwnd = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->radios[i].text.c_str(), rs, 0, 0, 1, 1, h, (HMENU)(uintptr_t)st->radios[i].ctrl_id, nullptr, nullptr);
                if (st->radios[i].hwnd && font) td_send(st->radios[i].hwnd, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
            }
            if (st->has_verify) {
                st->verify_hwnd = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->verify_text.c_str(), 0x50000000u | 0x0003u | 0x00010000u | 0x00020000u, 0, 0, 1, 1, h, (HMENU)(uintptr_t)TD_ID_VERIFY, nullptr, nullptr);
                if (st->verify_hwnd && font) td_send(st->verify_hwnd, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
            }
            for (size_t i = 0; i < st->btns.size(); i++) {
                DWORD bs = 0x50000000u | 0x00010000u | (i == 0 ? 0x00020000u : 0u);
                if (st->btns[i].cmdlink || st->btns[i].text.find(u'\n') != std::u16string::npos) bs |= 0x2000u;
                st->btns[i].hwnd = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->btns[i].text.c_str(), bs, 0, 0, 1, 1, h, (HMENU)(uintptr_t)st->btns[i].ctrl_id, nullptr, nullptr);
                if (st->btns[i].hwnd && font) td_send(st->btns[i].hwnd, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
            }
        }
        if (st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size() &&
            !(st->cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            if (HWND rh = st->radios[(size_t)st->selected_radio_idx].hwnd)
                td_send(rh, 0x00F1 /* BM_SETCHECK */, 1, 0);
        }
        if (st->has_verify && st->verify_hwnd && st->result_verify)
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, 1, 0);
        HWND def_hw = nullptr;
        if (!st->btns.empty()) {
            size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
            def_hw = st->btns[di].hwnd;
            td_send(h, 0x0401 /* DM_SETDEFID */, (WPARAM)st->btns[di].ctrl_id, 0);
            if (def_hw) td_send(def_hw, 0x00F4 /* BM_SETSTYLE */, 1 /* BS_DEFPUSHBUTTON */, TRUE);
        }
        td_layout(h, st);
        uint32_t gen = ++st->nav_gen;
        td_notify(st, h, TD_TDN_DIALOG_CONSTRUCTED, 0, 0);
        if (!st->ended && st->nav_gen == gen && st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size())
            td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[(size_t)st->selected_radio_idx].td_id, 0);
        if (!st->ended && st->nav_gen == gen) td_notify(st, h, TD_TDN_NAVIGATED, 0, 0);
        if (!st->ended && st->nav_gen == gen && (st->cfg.flags & TD_TDF_CALLBACK_TIMER)) {
            typedef UINT_PTR (WINAPI *st_t)(HWND, UINT_PTR, UINT, void *);
            static void *st_slot_; auto pSt = (st_t)tt_cached_builtin(&st_slot_, "user32", "SetTimer");
            st->timer_start_ms = tt_monotonic_100ns() / 10000;
            st->has_timer = true;
            if (pSt) pSt(h, 1, 200, nullptr);
        }
        if (!st->ended && st->nav_gen == gen && def_hw && pSf) pSf(def_hw);
        return TRUE;
    }
    case TD_TDM_SET_MARQUEE_PROGRESS_BAR:
    case TD_TDM_SET_PROGRESS_BAR_STATE:
    case TD_TDM_SET_PROGRESS_BAR_RANGE:
    case TD_TDM_SET_PROGRESS_BAR_POS: {
        td_state *st = get_st(h);
        LONG_PTR res = 0;
        if (st) {
            if (msg == TD_TDM_SET_MARQUEE_PROGRESS_BAR) {
                st->pb_marquee = (wp != 0);
            } else if (msg == TD_TDM_SET_PROGRESS_BAR_STATE) {
                res = st->pb_state;
                st->pb_state = (int)wp;
            } else if (msg == TD_TDM_SET_PROGRESS_BAR_RANGE) {
                res = (LONG_PTR)(DWORD)(((DWORD)(uint16_t)st->pb_hi << 16) | (uint16_t)st->pb_lo);
                st->pb_lo = (uint16_t)(lp & 0xFFFFu);
                st->pb_hi = (uint16_t)((lp >> 16) & 0xFFFFu);
            } else if (!st->pb_marquee) {
                res = st->pb_pos;
                st->pb_pos = (int)wp;
            }
        }
        typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
        static void *swl_slot_; auto pSwl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW");
        if (pSwl) pSwl(h, 0 /* DWLP_MSGRESULT */, res);
        return TRUE;
    }
    case TD_TDM_CLICK_BUTTON: {
        td_state *st = get_st(h);
        if (st) td_finish_button(st, h, (int)wp);
        return TRUE;
    }
    case TD_TDM_CLICK_RADIO_BUTTON: {
        td_state *st = get_st(h);
        if (!st) return TRUE;
        int want_id = (int)wp;
        int found = -1;
        for (size_t i = 0; i < st->radios.size(); i++) {
            if (st->radios[i].td_id == want_id) { found = (int)i; break; }
        }
        if (found < 0) return TRUE;
        for (size_t i = 0; i < st->radios.size(); i++) {
            bool match = ((int)i == found);
            if (st->radios[i].hwnd) td_send(st->radios[i].hwnd, 0x00F1 /* BM_SETCHECK */, match ? 1 : 0, 0);
        }
        st->selected_radio_idx = found;
        st->result_radio = want_id;
        td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)want_id, 0);
        return TRUE;
    }
    case TD_TDM_ENABLE_BUTTON: {
        td_state *st = get_st(h);
        if (!st) return TRUE;
        static void *ew_slot_; auto pEw = (ew_t)tt_cached_builtin(&ew_slot_, "user32", "EnableWindow");
        for (const auto &b : st->btns) {
            if (b.td_id == (int)wp && b.hwnd && pEw) { pEw(b.hwnd, lp != 0); break; }
        }
        return TRUE;
    }
    case TD_TDM_ENABLE_RADIO_BUTTON: {
        td_state *st = get_st(h);
        if (!st) return TRUE;
        static void *ew_slot_; auto pEw = (ew_t)tt_cached_builtin(&ew_slot_, "user32", "EnableWindow");
        for (const auto &r : st->radios) {
            if (r.td_id == (int)wp && r.hwnd && pEw) { pEw(r.hwnd, lp != 0); break; }
        }
        return TRUE;
    }
    case TD_TDM_CLICK_VERIFICATION: {
        td_state *st = get_st(h);
        if (!st || !st->has_verify) return TRUE;
        st->result_verify = (wp != 0) ? TRUE : FALSE;
        if (st->verify_hwnd) {
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, st->result_verify ? 1 : 0, 0);
            if (lp) {
                static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
                if (pSf) pSf(st->verify_hwnd);
            }
        }
        td_notify(st, h, TD_TDN_VERIFICATION_CLICKED, (WPARAM)st->result_verify, 0);
        return TRUE;
    }
    case TD_TDM_SET_ELEMENT_TEXT:
    case TD_TDM_UPDATE_ELEMENT_TEXT: {
        td_state *st = get_st(h);
        if (!st) return TRUE;
        std::u16string s = td_load_str(st->cfg.inst, (const WCHAR *)lp);
        HWND target = nullptr;
        switch ((int)wp) {
        case TD_TDE_CONTENT: st->content_text = s; target = st->content_hwnd; break;
        case TD_TDE_EXPANDED_INFO: st->expanded_text = s; target = st->expanded_hwnd; break;
        case TD_TDE_FOOTER: st->footer_text = s; target = st->footer_hwnd; break;
        case TD_TDE_MAIN_INSTRUCTION: st->main_text = s; target = st->main_hwnd; break;
        default: break;
        }
        static void *swt_slot_; auto pSwt = (swt_t)tt_cached_builtin(&swt_slot_, "user32", "SetWindowTextW");
        if (target && pSwt) pSwt(target, (const WCHAR *)s.c_str());
        if (msg == TD_TDM_SET_ELEMENT_TEXT) td_layout(h, st);
        return TRUE;
    }
    case 0x0002 /* WM_DESTROY */: {
        td_state *st = get_st(h);
        if (st && st->has_timer) {
            typedef BOOL (WINAPI *kt_t)(HWND, UINT_PTR);
            static void *kt_slot_; auto pKt = (kt_t)tt_cached_builtin(&kt_slot_, "user32", "KillTimer");
            if (pKt) pKt(h, 1);
            st->has_timer = false;
        }
        if (st && !st->destroyed) {
            st->destroyed = true;
            td_notify(st, h, TD_TDN_DESTROYED, 0, 0);
        }
        typedef HANDLE (WINAPI *rp_t)(HWND, const WCHAR *);
        static void *rp_slot_; auto pRp = (rp_t)tt_cached_builtin(&rp_slot_, "user32", "RemovePropW");
        if (pRp) pRp(h, TD_PROP);
        return FALSE;
    }
    }
    return FALSE;
}

static void td_put_w(std::vector<WORD> &t, const char16_t *s) { do t.push_back(*s); while (*s++); }
static void td_put_item(std::vector<WORD> &t, DWORD style, WORD id, WORD cls, const char16_t *text)
{
    while (t.size() & 1) t.push_back(0);
    style |= 0x50000000u;   /* WS_CHILD | WS_VISIBLE */
    t.push_back((WORD)style); t.push_back((WORD)(style >> 16));
    t.push_back(0); t.push_back(0);
    t.push_back(0); t.push_back(0); t.push_back(1); t.push_back(1);
    t.push_back(id);
    t.push_back(0xFFFF); t.push_back(cls);
    td_put_w(t, text);
    t.push_back(0);
}

static bool td_populate_state(td_state &st, const TASKDIALOGCONFIG_ *c)
{
    TASKDIALOGCONFIG_ cfg = {};
    memcpy(&cfg, c, sizeof cfg);
    if (cfg.cButtons > 1024u || (cfg.cButtons && (!cfg.buttons || !tt_mem_readable(cfg.buttons, cfg.cButtons * sizeof(TASKDIALOG_BUTTON_)))))
        return false;
    if (cfg.cRadioButtons > 1024u || (cfg.cRadioButtons && (!cfg.radio_buttons || !tt_mem_readable(cfg.radio_buttons, cfg.cRadioButtons * sizeof(TASKDIALOG_BUTTON_)))))
        return false;

    st.cfg = cfg;
    st.title = td_load_str(st.cfg.inst, st.cfg.title);
    st.main_text = td_load_str(st.cfg.inst, st.cfg.main_instruction);
    st.content_text = td_load_str(st.cfg.inst, st.cfg.content);
    st.expanded_text = td_load_str(st.cfg.inst, st.cfg.expanded_info);
    st.footer_text = td_load_str(st.cfg.inst, st.cfg.footer);
    st.verify_text = td_load_str(st.cfg.inst, st.cfg.verification_text);
    st.has_verify = !st.verify_text.empty();
    st.result_verify = (st.cfg.flags & TD_TDF_VERIFICATION_CHECKED) ? TRUE : FALSE;
    st.pb_state = 1;
    st.pb_lo = 0;
    st.pb_hi = 100;
    st.pb_pos = 0;
    st.pb_marquee = (st.cfg.flags & TD_TDF_SHOW_MARQUEE_PROGRESS_BAR) != 0;
    st.btns.clear();
    st.radios.clear();
    st.selected_radio_idx = -1;
    st.result_radio = 0;

    WORD next_dyn_id = 0xE000;
    std::vector<WORD> used_ids;
    auto alloc_cid = [&](int td_id, bool for_radio) -> WORD {
        if (td_id > 0 && td_id < 0xE000 && (!for_radio || (td_id != 1 && td_id != 2))) {
            WORD w = (WORD)td_id;
            if (std::find(used_ids.begin(), used_ids.end(), w) == used_ids.end()) {
                used_ids.push_back(w);
                return w;
            }
        }
        WORD w = next_dyn_id++;
        used_ids.push_back(w);
        return w;
    };

    bool use_cmdlinks = (st.cfg.flags & (TD_TDF_USE_COMMAND_LINKS | TD_TDF_USE_COMMAND_LINKS_NO_ICON)) != 0;
    for (UINT i = 0; i < st.cfg.cButtons; i++) {
        TASKDIALOG_BUTTON_ tb = {};
        memcpy(&tb, &st.cfg.buttons[i], sizeof tb);
        std::u16string txt = td_load_str(st.cfg.inst, tb.text);
        st.btns.push_back({ tb.id, alloc_cid(tb.id, false), std::move(txt), use_cmdlinks, nullptr });
    }
    static const struct { DWORD flag; int id; const char16_t *label; } common_tbl[] = {
        { TD_TDCBF_OK, 1, u"OK" },
        { TD_TDCBF_YES, 6, u"Yes" },
        { TD_TDCBF_NO, 7, u"No" },
        { TD_TDCBF_RETRY, 4, u"Retry" },
        { TD_TDCBF_CANCEL, 2, u"Cancel" },
        { TD_TDCBF_CLOSE, 8, u"Close" },
    };
    for (const auto &cb_ent : common_tbl) {
        if (st.cfg.common_buttons & cb_ent.flag)
            st.btns.push_back({ cb_ent.id, alloc_cid(cb_ent.id, false), cb_ent.label, false, nullptr });
    }
    if (st.btns.empty())
        st.btns.push_back({ 1, alloc_cid(1, false), u"OK", false, nullptr });

    for (UINT i = 0; i < st.cfg.cRadioButtons; i++) {
        TASKDIALOG_BUTTON_ rb = {};
        memcpy(&rb, &st.cfg.radio_buttons[i], sizeof rb);
        std::u16string txt = td_load_str(st.cfg.inst, rb.text);
        st.radios.push_back({ rb.id, alloc_cid(rb.id, true), std::move(txt), false, nullptr });
    }

    st.default_btn_idx = 0;
    if (st.cfg.default_button != 0) {
        for (size_t i = 0; i < st.btns.size(); i++) {
            if (st.btns[i].td_id == st.cfg.default_button) { st.default_btn_idx = (int)i; break; }
        }
    }
    st.result_btn = st.btns[(size_t)st.default_btn_idx].td_id;

    if (!st.radios.empty()) {
        if (!(st.cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            st.selected_radio_idx = 0;
            if (st.cfg.default_radio_button != 0) {
                for (size_t i = 0; i < st.radios.size(); i++) {
                    if (st.radios[i].td_id == st.cfg.default_radio_button) { st.selected_radio_idx = (int)i; break; }
                }
            }
            st.result_radio = st.radios[(size_t)st.selected_radio_idx].td_id;
        } else if (st.cfg.default_radio_button != 0) {
            for (size_t i = 0; i < st.radios.size(); i++) {
                if (st.radios[i].td_id == st.cfg.default_radio_button) {
                    st.selected_radio_idx = (int)i;
                    st.result_radio = st.radios[i].td_id;
                    break;
                }
            }
        }
    }

    st.allow_cancel = (st.cfg.flags & TD_TDF_ALLOW_CANCELLATION) != 0;
    if (!st.allow_cancel) {
        for (const auto &b : st.btns) if (b.td_id == 2 /* IDCANCEL */) { st.allow_cancel = true; break; }
    }
    return true;
}

} // namespace

TT_IMAGE_PROCS("comctl32", dlgproc_taskdialog, (void *)td_dlg_proc)

static WINAPI LONG tt_TaskDialogIndirect(const TASKDIALOGCONFIG_ *c, int *button, int *radio, BOOL *verify)
{
    if (!c || !tt_mem_readable(c, sizeof(UINT))) return (LONG)0x80070057;
    UINT cb = 0;
    memcpy(&cb, c, sizeof cb);
    if (cb != sizeof(TASKDIALOGCONFIG_) || !tt_mem_readable(c, sizeof(TASKDIALOGCONFIG_))) return (LONG)0x80070057;
    if (button && !tt_mem_writable(button, sizeof(int))) return (LONG)0x80070057;
    if (radio && !tt_mem_writable(radio, sizeof(int))) return (LONG)0x80070057;
    if (verify && !tt_mem_writable(verify, sizeof(BOOL))) return (LONG)0x80070057;

    td_state st;
    if (!td_populate_state(st, c)) return (LONG)0x80070057;

    {
        char *tc = tt_w2u((const WCHAR *)st.title.c_str(), -1);
        char *mc = tt_w2u((const WCHAR *)st.main_text.c_str(), -1);
        tt_log("TaskDialog [%s]: %s (%zu buttons)\n", tc ? tc : "", mc ? mc : "", st.btns.size());
        free(tc); free(mc);
    }

    if (!st.cfg.callback && tt_msgbox_auto()) {
        if (button) *button = st.result_btn;
        if (radio) *radio = st.result_radio;
        if (verify) *verify = st.result_verify;
        return 0;
    }

    bool always_statics = (st.cfg.callback != nullptr);
    bool has_main = always_statics || !st.main_text.empty();
    bool has_content = always_statics || !st.content_text.empty();
    bool has_expanded = always_statics || !st.expanded_text.empty();
    bool has_footer = always_statics || !st.footer_text.empty();
    WORD nitems = (WORD)((has_main ? 1 : 0) + (has_content ? 1 : 0) + (has_expanded ? 1 : 0) + (has_footer ? 1 : 0)
                         + (st.has_verify ? 1 : 0) + st.radios.size() + st.btns.size());

    std::vector<WORD> tpl;
    DWORD dstyle = 0x80000000u | 0x00C00000u | 0x00080000u | 0x00000040u | 0x00000080u | 0x00000100u; /* WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_SETFONT|DS_MODALFRAME|DS_NOIDLEMSG */
    DWORD dex = 0x00010000u | 0x00000100u; /* WS_EX_CONTROLPARENT|WS_EX_WINDOWEDGE */
    tpl.push_back((WORD)dstyle); tpl.push_back((WORD)(dstyle >> 16));
    tpl.push_back((WORD)dex); tpl.push_back((WORD)(dex >> 16));
    tpl.push_back(nitems);
    tpl.push_back(0); tpl.push_back(0); tpl.push_back(220); tpl.push_back(120);
    tpl.push_back(0); tpl.push_back(0);
    td_put_w(tpl, st.title.c_str());
    tpl.push_back(8); td_put_w(tpl, u"MS Shell Dlg");

    DWORD st_style = 0x0080u /* SS_NOPREFIX */ | 0x2000u /* SS_EDITCONTROL */;
    if (has_main) td_put_item(tpl, st_style, TD_ID_MAIN, 0x82, st.main_text.c_str());
    if (has_content) td_put_item(tpl, st_style, TD_ID_CONTENT, 0x82, st.content_text.c_str());
    if (has_expanded) td_put_item(tpl, st_style, TD_ID_EXPANDED, 0x82, st.expanded_text.c_str());
    if (has_footer) td_put_item(tpl, st_style, TD_ID_FOOTER, 0x82, st.footer_text.c_str());
    for (size_t i = 0; i < st.radios.size(); i++) {
        DWORD rs = 0x0009u /* BS_AUTORADIOBUTTON */ | 0x00010000u /* WS_TABSTOP */ | (i == 0 ? 0x00020000u /* WS_GROUP */ : 0u);
        td_put_item(tpl, rs, st.radios[i].ctrl_id, 0x80, st.radios[i].text.c_str());
    }
    if (st.has_verify)
        td_put_item(tpl, 0x0003u /* BS_AUTOCHECKBOX */ | 0x00010000u | 0x00020000u, TD_ID_VERIFY, 0x80, st.verify_text.c_str());
    for (size_t i = 0; i < st.btns.size(); i++) {
        DWORD bs = 0x00010000u /* WS_TABSTOP */ | (i == 0 ? 0x00020000u /* WS_GROUP */ : 0u);
        if (st.btns[i].cmdlink || st.btns[i].text.find(u'\n') != std::u16string::npos) bs |= 0x2000u /* BS_MULTILINE */;
        td_put_item(tpl, bs, st.btns[i].ctrl_id, 0x80, st.btns[i].text.c_str());
    }

    typedef INT_PTR (WINAPI *dbip_t)(HINSTANCE, const void *, HWND, void *, LPARAM);
    static void *db_slot_; auto pDbip = (dbip_t)tt_cached_builtin(&db_slot_, "user32", "DialogBoxIndirectParamW");
    if (!pDbip) return (LONG)0x80004005;
    INT_PTR r = pDbip(nullptr, tpl.data(), st.cfg.parent, (void *)td_dlg_proc, (LPARAM)&st);
    if (r < 0 && !st.ended) return (LONG)0x80004005;
    if (button) *button = st.result_btn;
    if (radio) *radio = st.result_radio;
    if (verify) *verify = st.result_verify;
    return 0;
}
static WINAPI LONG tt_TaskDialog(HWND parent, HINSTANCE inst, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD buttons, const WCHAR *icon, int *pressed)
{
    TASKDIALOGCONFIG_ cfg = {};
    cfg.cbSize = sizeof cfg;
    cfg.parent = parent;
    cfg.inst = inst;
    cfg.common_buttons = buttons;
    cfg.title = title;
    cfg.main_icon = (void *)icon;
    cfg.main_instruction = main;
    cfg.content = content;
    return tt_TaskDialogIndirect(&cfg, pressed, nullptr, nullptr);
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
    com_IImageList *snap = nullptr;
    {
        tt::ScopedLock l(drag_lock);
        if (!drag.active || !drag.himl) return FALSE;
        snap = (com_IImageList *)tt_ImageList_Duplicate(drag.himl);
    }
    if (!snap) return FALSE;
    com_IImageList *merged = (com_IImageList *)tt_ImageList_Merge(snap, 0, himlDrag, iDrag, dxHotspot, dyHotspot);
    tt_ImageList_Destroy(snap);
    if (!merged) return FALSE;
    com_IImageList *old = nullptr;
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

HRESULT stm_write_all_hr(com_IStream *s, const void *buf, ULONG cb)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (cb > 0) {
        ULONG wr = 0;
        HRESULT hr = s->lpVtbl->Write(s, p, cb, &wr);
        if (hr < 0) return hr;
        if (wr == 0 || wr > cb) return E_FAIL;
        p += wr; cb -= wr;
    }
    return S_OK;
}

HRESULT stm_read_all_hr(com_IStream *s, void *buf, ULONG cb)
{
    uint8_t *p = (uint8_t *)buf;
    while (cb > 0) {
        ULONG rd = 0;
        HRESULT hr = s->lpVtbl->Read(s, p, cb, &rd);
        if (hr < 0) return hr;
        if (rd == 0 || rd > cb) return E_FAIL;
        p += rd; cb -= rd;
    }
    return S_OK;
}

constexpr DWORD ILP_NORMAL_ = 0;
constexpr DWORD ILP_DOWNLEVEL_ = 1;
constexpr uint16_t IL_STREAM_MAGIC = 0x4C49u; /* "IL" */
constexpr uint16_t IL_STREAM_VER_V5 = 0x0101u;
constexpr uint16_t IL_STREAM_VER_V6 = 0x0600u;

#pragma pack(push, 1)
struct il_stream_hdr {
    uint16_t magic;   /* 0x4C49 = "IL" */
    uint16_t version; /* 0x0101 (downlevel/v5) or 0x0600 (v6 extended) */
    uint16_t count;
    uint16_t max_count;
    uint16_t grow;
    uint16_t cx;
    uint16_t cy;
    uint32_t bk;
    uint16_t flags;
    int16_t overlay[4];
};
static_assert(sizeof(il_stream_hdr) == 28, "ILHEAD size");

struct il_stream_v6_ext {
    uint32_t flags;       /* full 32-bit ILC_* flags */
    int16_t overlay[11];  /* overlays 5..15 */
};
static_assert(sizeof(il_stream_v6_ext) == 26, "IL v6 ext size");

struct il_bmfh {
    uint16_t bfType;      /* 0x4D42 = "BM" */
    uint32_t bfSize;
    uint16_t bfReserved1;
    uint16_t bfReserved2;
    uint32_t bfOffBits;
};
static_assert(sizeof(il_bmfh) == 14, "BITMAPFILEHEADER size");

struct il_bmih {
    uint32_t biSize;      /* 40 */
    int32_t  biWidth;
    int32_t  biHeight;
    uint16_t biPlanes;    /* 1 */
    uint16_t biBitCount;
    uint32_t biCompression;
    uint32_t biSizeImage;
    int32_t  biXPelsPerMeter;
    int32_t  biYPelsPerMeter;
    uint32_t biClrUsed;
    uint32_t biClrImportant;
};
static_assert(sizeof(il_bmih) == 40, "BITMAPINFOHEADER size");
#pragma pack(pop)

/* IImageList / IImageList2 COM wrapper for HIMAGELIST_QueryInterface & ImageList_CoCreateInstance */
const GUID IID_IUnknown_il = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const GUID IID_IImageList_il = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
const GUID IID_IImageList2_il = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
const GUID CLSID_ImageList_il = { 0x7c476ba2, 0x02b1, 0x48f4, { 0x80, 0x48, 0xb2, 0x46, 0x19, 0xdd, 0xc0, 0x58 } };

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
    uint32_t magic;
    LONG ref;
    imagelist *state;
    com_IUnknown_il *callback;
};

extern const com_IImageListVtbl iml_vtbl;

com_IImageList *iml_from_handle(void *h)
{
    if (!h || !tt_mem_readable(h, sizeof(com_IImageList))) return nullptr;
    com_IImageList *c = (com_IImageList *)h;
    if (c->lpVtbl != &iml_vtbl || c->magic != IL_MAGIC) return nullptr;
    return c;
}

com_IImageList *iml_alloc(imagelist *state)
{
    return new (std::nothrow) com_IImageList{ &iml_vtbl, IL_MAGIC, 1, state, nullptr };
}

imagelist *il(void *h)
{
    com_IImageList *c = iml_from_handle(h);
    if (!c) return nullptr;
    imagelist *p = __atomic_load_n(&c->state, __ATOMIC_ACQUIRE);
    return (p && p->magic == IL_MAGIC) ? p : nullptr;
}

bool iml_iid_supported(const GUID *riid)
{
    return !memcmp(riid, &IID_IUnknown_il, sizeof(GUID)) ||
           !memcmp(riid, &IID_IImageList_il, sizeof(GUID)) ||
           !memcmp(riid, &IID_IImageList2_il, sizeof(GUID));
}

HRESULT iml_create_empty(const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!iml_iid_supported(riid)) return E_NOINTERFACE;
    com_IImageList *obj = iml_alloc(nullptr);
    if (!obj) return E_OUTOFMEMORY;
    *ppv = obj;
    return S_OK;
}

HRESULT WINAPI iml_QI(com_IImageList *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (iml_iid_supported(riid)) {
        __atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
ULONG WINAPI iml_AddRef(com_IImageList *self) { return (ULONG)__atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED); }
ULONG WINAPI iml_Release(com_IImageList *self)
{
    LONG r = __atomic_sub_fetch(&self->ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        if (self->callback && self->callback->lpVtbl && self->callback->lpVtbl->Release)
            self->callback->lpVtbl->Release(self->callback);
        imagelist *p = __atomic_exchange_n(&self->state, (imagelist *)nullptr, __ATOMIC_ACQ_REL);
        if (p) {
            for (image &i : p->images) destroy_icon(i.icon);
            tt::kill_magic(p->magic);
            delete p;
        }
        self->lpVtbl = nullptr;
        tt::kill_magic(self->magic);
        delete self;
    }
    return (ULONG)r;
}
HRESULT WINAPI iml_Add(com_IImageList *s, HANDLE b, HANDLE m, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_Add(s, b, m);
    if (pi) *pi = r;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_ReplaceIcon(com_IImageList *s, int i, HANDLE ic, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_ReplaceIcon(s, i, ic);
    if (pi) *pi = r;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_SetOverlayImage(com_IImageList *s, int i, int ov) { return tt_ImageList_SetOverlayImage(s, i, ov) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_Replace(com_IImageList *s, int i, HANDLE b, HANDLE m) { return tt_ImageList_Replace(s, i, b, m) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_AddMasked(com_IImageList *s, HANDLE b, COLORREF c, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_AddMasked(s, b, c);
    if (pi) *pi = r;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Draw(com_IImageList *s, IMAGELISTDRAWPARAMS_ *d)
{
    constexpr DWORD kV5Size = (DWORD)offsetof(IMAGELISTDRAWPARAMS_, fState);
    if (!d || !tt_mem_readable(d, sizeof(DWORD)) || d->cbSize < kV5Size) return E_INVALIDARG;
    DWORD copy_sz = std::min(d->cbSize, (DWORD)sizeof(IMAGELISTDRAWPARAMS_));
    if (!tt_mem_readable(d, copy_sz)) return E_INVALIDARG;
    IMAGELISTDRAWPARAMS_ cp = {};
    memcpy(&cp, d, copy_sz);
    cp.cbSize = sizeof(cp);
    cp.himl = s;
    return tt_ImageList_DrawIndirect(&cp) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Remove(com_IImageList *s, int i) { return tt_ImageList_Remove(s, i) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_GetIcon(com_IImageList *s, int i, UINT f, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HANDLE))) return E_POINTER;
    *out = tt_ImageList_GetIcon(s, i, f);
    return *out ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_GetImageInfo(com_IImageList *s, int i, IMAGEINFO_ *inf)
{
    if (!inf || !tt_mem_writable(inf, sizeof(IMAGEINFO_))) return E_POINTER;
    return tt_ImageList_GetImageInfo(s, i, inf) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Copy(com_IImageList *s, int dst, void *src, int isrc, UINT f)
{
    com_IImageList *sh = src ? iml_from_handle(src) : s;
    if (!sh) return E_INVALIDARG;
    return tt_ImageList_Copy(s, dst, sh, isrc, f) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Merge(com_IImageList *s, int i1, void *u2, int i2, int dx, int dy, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    com_IImageList *h2 = u2 ? iml_from_handle(u2) : s;
    if (!h2) return E_INVALIDARG;
    if (!iml_iid_supported(riid)) return E_NOINTERFACE;
    void *m = tt_ImageList_Merge(s, i1, h2, i2, dx, dy);
    if (!m) return E_FAIL;
    *ppv = m;
    return S_OK;
}
HRESULT WINAPI iml_Clone(com_IImageList *s, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!iml_iid_supported(riid)) return E_NOINTERFACE;
    void *c = tt_ImageList_Duplicate(s);
    if (!c) return E_FAIL;
    *ppv = c;
    return S_OK;
}
HRESULT WINAPI iml_GetImageRect(com_IImageList *s, int i, RECT *r)
{
    if (!r || !tt_mem_writable(r, sizeof(RECT))) return E_POINTER;
    return tt_ImageList_GetImageRect(s, i, r) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_GetIconSize(com_IImageList *s, int *cx, int *cy)
{
    if (!cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return E_INVALIDARG;
    if (!il(s)) { *cx = 0; *cy = 0; return S_OK; }
    return tt_ImageList_GetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_SetIconSize(com_IImageList *s, int cx, int cy) { return tt_ImageList_SetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_GetImageCount(com_IImageList *s, int *pi) { if (!pi || !tt_mem_writable(pi, sizeof(int))) return E_POINTER; *pi = tt_ImageList_GetImageCount(s); return S_OK; }
HRESULT WINAPI iml_SetImageCount(com_IImageList *s, UINT n) { return tt_ImageList_SetImageCount(s, n) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_SetBkColor(com_IImageList *s, COLORREF c, COLORREF *old)
{
    if (old && !tt_mem_writable(old, sizeof(COLORREF))) return E_POINTER;
    COLORREF o = tt_ImageList_SetBkColor(s, c);
    if (old) *old = o;
    return S_OK;
}
HRESULT WINAPI iml_GetBkColor(com_IImageList *s, COLORREF *out)
{
    if (!out || !tt_mem_writable(out, sizeof(COLORREF))) return E_POINTER;
    *out = tt_ImageList_GetBkColor(s);
    return S_OK;
}
HRESULT WINAPI iml_BeginDrag(com_IImageList *s, int i, int x, int y) { return tt_ImageList_BeginDrag(s, i, x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_EndDrag(com_IImageList *) { tt_ImageList_EndDrag(); return S_OK; }
HRESULT WINAPI iml_DragEnter(com_IImageList *, HWND w, int x, int y) { return tt_ImageList_DragEnter(w, x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_DragLeave(com_IImageList *, HWND w) { return tt_ImageList_DragLeave(w) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_DragMove(com_IImageList *, int x, int y) { return tt_ImageList_DragMove(x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_SetDragCursorImage(com_IImageList *, void *u, int i, int x, int y)
{
    com_IImageList *uh = iml_from_handle(u);
    if (!uh) return E_INVALIDARG;
    return tt_ImageList_SetDragCursorImage(uh, i, x, y) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_DragShowNolock(com_IImageList *, BOOL show) { return tt_ImageList_DragShowNolock(show) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_GetDragImage(com_IImageList *, POINT *pt, POINT *hot, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (pt && !tt_mem_writable(pt, sizeof(POINT))) return E_POINTER;
    if (hot && !tt_mem_writable(hot, sizeof(POINT))) return E_POINTER;
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return E_FAIL;
    HRESULT hr = iml_QI(drag.himl, riid, ppv);
    if (hr >= 0) {
        if (pt) { pt->x = drag.x; pt->y = drag.y; }
        if (hot) { hot->x = drag.dx_hot; hot->y = drag.dy_hot; }
    }
    return hr;
}
HRESULT WINAPI iml_GetItemFlags(com_IImageList *, int, DWORD *pf)
{
    if (pf && !tt_mem_writable(pf, sizeof(DWORD))) return E_POINTER;
    if (pf) *pf = 0;
    return S_OK;
}
HRESULT WINAPI iml_GetOverlayImage(com_IImageList *s, int ov, int *pi)
{
    if (!pi || !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    imagelist *p = il(s);
    if (!p || ov < 1 || ov > 15) return E_INVALIDARG;
    *pi = p->overlay[ov];
    return S_OK;
}
/* IImageList2 methods (slots 32..43) */
HRESULT WINAPI iml_Resize(com_IImageList *s, int cx, int cy)
{
    return tt_ImageList_SetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_GetOriginalSize(com_IImageList *s, int image, DWORD flags, int *cx, int *cy)
{
    (void)flags;
    if (!cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return E_INVALIDARG;
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size()) return E_INVALIDARG;
    const struct image &im = p->images[(size_t)image];
    *cx = im.orig_cx > 0 ? im.orig_cx : p->cx;
    *cy = im.orig_cy > 0 ? im.orig_cy : p->cy;
    return S_OK;
}
HRESULT WINAPI iml_SetOriginalSize(com_IImageList *s, int image, int cx, int cy)
{
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size() || cx <= 0 || cy <= 0) return E_INVALIDARG;
    p->images[(size_t)image].orig_cx = cx;
    p->images[(size_t)image].orig_cy = cy;
    return S_OK;
}
HRESULT WINAPI iml_SetCallback(com_IImageList *s, void *cb_ptr)
{
    com_IUnknown_il *cb = (com_IUnknown_il *)cb_ptr;
    if (cb) {
        if (!tt_mem_readable(cb, sizeof(void *)) || !cb->lpVtbl || !tt_mem_readable(cb->lpVtbl, sizeof(com_IUnknownVtbl_il)))
            return E_INVALIDARG;
        if (cb->lpVtbl->AddRef) cb->lpVtbl->AddRef(cb);
    }
    if (s->callback && s->callback->lpVtbl && s->callback->lpVtbl->Release)
        s->callback->lpVtbl->Release(s->callback);
    s->callback = cb;
    return S_OK;
}
HRESULT WINAPI iml_GetCallback(com_IImageList *s, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!s->callback || !s->callback->lpVtbl || !s->callback->lpVtbl->QueryInterface) return E_NOINTERFACE;
    return s->callback->lpVtbl->QueryInterface(s->callback, riid, ppv);
}
HRESULT WINAPI iml_ForceImagePresent(com_IImageList *s, int image, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size()) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI iml_DiscardImages(com_IImageList *s, int first, int last, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s);
    if (!p || first < 0 || (last >= 0 && last < first)) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI iml_PreloadImages(com_IImageList *s, IMAGELISTDRAWPARAMS_ *params)
{
    imagelist *p = il(s);
    constexpr DWORD kV5Size = (DWORD)offsetof(IMAGELISTDRAWPARAMS_, fState);
    if (!p || !params || !tt_mem_readable(params, sizeof(DWORD)) || params->cbSize < kV5Size) return E_INVALIDARG;
    DWORD copy_sz = std::min(params->cbSize, (DWORD)sizeof(IMAGELISTDRAWPARAMS_));
    if (!tt_mem_readable(params, copy_sz)) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI iml_GetStatistics(com_IImageList *s, IMAGELISTSTATS_ *stats)
{
    if (!stats || !tt_mem_writable(stats, sizeof(IMAGELISTSTATS_)) || stats->cbSize != sizeof(IMAGELISTSTATS_))
        return E_INVALIDARG;
    imagelist *p = il(s);
    if (!p) {
        stats->cAlloc = 0; stats->cUsed = 0; stats->cStandby = 0;
        return S_OK;
    }
    stats->cAlloc = (int)p->images.size();
    stats->cUsed = (int)p->images.size();
    stats->cStandby = 0;
    return S_OK;
}
HRESULT WINAPI iml_Initialize(com_IImageList *s, int cx, int cy, UINT flags, int initial, int grow)
{
    if (!s || cx <= 0 || cy <= 0 || cx > 32768 || cy > 32768 || initial < 0 || grow < 0)
        return E_INVALIDARG;
    imagelist *p = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
    if (!p) {
        imagelist *fresh = il_alloc_state(cx, cy, flags, initial, grow > 0 ? grow : 1);
        if (!fresh) return E_OUTOFMEMORY;
        imagelist *expected = nullptr;
        if (__atomic_compare_exchange_n(&s->state, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return S_OK;
        tt::kill_magic(fresh->magic);
        delete fresh;
        return (HRESULT)0x8000FFFF; /* E_UNEXPECTED: lost concurrent initialization race */
    }
    if (p->magic != IL_MAGIC) return E_FAIL;
    for (image &im : p->images) destroy_icon(im.icon);
    p->images.clear();
    p->cx = cx; p->cy = cy; p->flags = flags; p->grow = grow > 0 ? grow : 1;
    p->bk = CLR_NONE_;
    for (int &o : p->overlay) o = -1;
    if (initial > 0) p->images.reserve((size_t)std::min(initial, 65535));
    return S_OK;
}
HRESULT WINAPI iml_Replace2(com_IImageList *s, int i, HANDLE img, HANDLE mask, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    return tt_ImageList_Replace(s, i, img, mask) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_ReplaceFromImageList(com_IImageList *s, int i, void *src_iml, int src, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    com_IImageList *sh = iml_from_handle(src_iml);
    if (!sh) return E_INVALIDARG;
    return tt_ImageList_Copy(s, i, sh, src, 0) ? S_OK : E_FAIL;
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

static HRESULT iml_com_factory(const GUID &iid, void **out)
{
    return iml_create_empty(&iid, out);
}
TT_COM_CLASS(ImageList, CLSID_ImageList_il, iml_com_factory)

static WINAPI HRESULT tt_ImageList_CoCreateInstance(const GUID *rclsid, const void *punkOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !tt_mem_readable(rclsid, sizeof(GUID)) || !riid || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (memcmp(rclsid, &CLSID_ImageList_il, sizeof(GUID)) != 0)
        return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    if (punkOuter) return CLASS_E_NOAGGREGATION;
    return iml_create_empty(riid, ppv);
}

static WINAPI HRESULT tt_HIMAGELIST_QueryInterface(void *himl, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    com_IImageList *c = iml_from_handle(himl);
    if (!c) return E_INVALIDARG;
    return iml_QI(c, riid, ppv);
}

namespace {
HRESULT il_write_color_dib(com_IStream *stm, int w, int h, const uint8_t *bgra_topdown, bool write_24bpp)
{
    uint16_t bpp = write_24bpp ? 24u : 32u;
    uint64_t row_bits = 0, img_bytes64 = 0, total_size = 0;
    if (!tt::checked_mul((uint64_t)w, (uint64_t)bpp, &row_bits)) return E_FAIL;
    uint64_t stride64 = ((row_bits + 31ull) / 32ull) * 4ull;
    if (!tt::checked_mul(stride64, (uint64_t)h, &img_bytes64) || img_bytes64 > 64ull * 1024ull * 1024ull)
        return E_FAIL;
    const uint64_t hdr_bytes = sizeof(il_bmfh) + sizeof(il_bmih);
    if (!tt::checked_add(hdr_bytes, img_bytes64, &total_size) || total_size > 0xFFFFFFFFull)
        return E_FAIL;

    il_bmfh bmfh = { 0x4D42u /* "BM" */, (uint32_t)total_size, 0, 0, (uint32_t)hdr_bytes };
    il_bmih bmih = { sizeof(il_bmih), w, h, 1u, bpp, 0u /* BI_RGB */, (uint32_t)img_bytes64, 0, 0, 0, 0 };
    HRESULT hr = stm_write_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;

    if (!write_24bpp) {
        size_t src_stride = (size_t)w * 4u;
        for (int y = h - 1; y >= 0; y--) {
            hr = stm_write_all_hr(stm, bgra_topdown + (size_t)y * src_stride, (ULONG)src_stride);
            if (hr < 0) return hr;
        }
    } else {
        std::vector<uint8_t> row((size_t)stride64, 0);
        size_t src_stride = (size_t)w * 4u;
        for (int y = h - 1; y >= 0; y--) {
            const uint8_t *s = bgra_topdown + (size_t)y * src_stride;
            for (int x = 0; x < w; x++) {
                row[(size_t)x * 3u + 0u] = s[(size_t)x * 4u + 0u];
                row[(size_t)x * 3u + 1u] = s[(size_t)x * 4u + 1u];
                row[(size_t)x * 3u + 2u] = s[(size_t)x * 4u + 2u];
            }
            hr = stm_write_all_hr(stm, row.data(), (ULONG)stride64);
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}

HRESULT il_write_mask_dib(com_IStream *stm, int w, int h, const uint8_t *mask_bgra_topdown)
{
    uint64_t stride64 = (((uint64_t)w + 31ull) / 32ull) * 4ull;
    uint64_t img_bytes64 = 0, total_size = 0;
    if (!tt::checked_mul(stride64, (uint64_t)h, &img_bytes64) || img_bytes64 > 16ull * 1024ull * 1024ull)
        return E_FAIL;
    const uint64_t hdr_bytes = sizeof(il_bmfh) + sizeof(il_bmih) + 2u * sizeof(uint32_t);
    if (!tt::checked_add(hdr_bytes, img_bytes64, &total_size) || total_size > 0xFFFFFFFFull)
        return E_FAIL;

    il_bmfh bmfh = { 0x4D42u /* "BM" */, (uint32_t)total_size, 0, 0, (uint32_t)hdr_bytes };
    il_bmih bmih = { sizeof(il_bmih), w, h, 1u, 1u, 0u /* BI_RGB */, (uint32_t)img_bytes64, 0, 0, 2u, 0 };
    uint32_t pal[2] = { 0x00000000u, 0x00FFFFFFu };
    HRESULT hr = stm_write_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, pal, sizeof(pal));
    if (hr < 0) return hr;

    std::vector<uint8_t> row((size_t)stride64, 0);
    size_t src_stride = (size_t)w * 4u;
    for (int y = h - 1; y >= 0; y--) {
        memset(row.data(), 0, (size_t)stride64);
        const uint8_t *s = mask_bgra_topdown + (size_t)y * src_stride;
        for (int x = 0; x < w; x++) {
            uint32_t px = 0;
            memcpy(&px, s + (size_t)x * 4u, 4);
            if ((px & 0x00FFFFFFu) != 0)
                row[(size_t)(x >> 3)] |= (uint8_t)(0x80u >> (x & 7));
        }
        hr = stm_write_all_hr(stm, row.data(), (ULONG)stride64);
        if (hr < 0) return hr;
    }
    return S_OK;
}

HRESULT il_read_dib(com_IStream *stm, HANDLE *out_dib, int *out_w, int *out_h, bool require_1bpp = false)
{
    *out_dib = nullptr; *out_w = 0; *out_h = 0;
    il_bmfh bmfh = {};
    il_bmih bmih = {};
    HRESULT hr = stm_read_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    if (bmfh.bfType != 0x4D42u) return E_FAIL;
    hr = stm_read_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;
    if (bmih.biSize != sizeof(il_bmih) || bmih.biPlanes != 1u || bmih.biCompression != 0u)
        return E_FAIL;
    if (require_1bpp) {
        if (bmih.biBitCount != 1u) return E_FAIL;
    } else if (bmih.biBitCount != 1 && bmih.biBitCount != 4 && bmih.biBitCount != 8 &&
               bmih.biBitCount != 16 && bmih.biBitCount != 24 && bmih.biBitCount != 32) {
        return E_FAIL;
    }
    int64_t h64 = bmih.biHeight < 0 ? -(int64_t)bmih.biHeight : (int64_t)bmih.biHeight;
    if (bmih.biWidth <= 0 || bmih.biWidth > 32768 || h64 <= 0 || h64 > 4096)
        return E_FAIL;

    uint32_t pal_count = 0;
    if (bmih.biBitCount <= 8) {
        uint32_t max_pal = 1u << bmih.biBitCount;
        if (bmih.biClrUsed > max_pal) return E_FAIL;
        pal_count = bmih.biClrUsed ? bmih.biClrUsed : max_pal;
    } else {
        if (bmih.biClrUsed > 256u) return E_FAIL;
        pal_count = bmih.biClrUsed;
    }
    uint64_t pal_bytes = (uint64_t)pal_count * 4ull;
    uint64_t min_off = sizeof(il_bmfh) + sizeof(il_bmih) + pal_bytes;
    if (bmfh.bfOffBits < min_off || bmfh.bfOffBits > min_off + 4096ull)
        return E_FAIL;

    struct { il_bmih hdr; uint32_t colors[256]; } bmi = {};
    bmi.hdr = bmih;
    if (pal_count > 0) {
        hr = stm_read_all_hr(stm, bmi.colors, (ULONG)pal_bytes);
        if (hr < 0) return hr;
    }
    uint64_t pad = bmfh.bfOffBits - min_off;
    if (pad > 0) {
        std::vector<uint8_t> skip((size_t)pad);
        hr = stm_read_all_hr(stm, skip.data(), (ULONG)pad);
        if (hr < 0) return hr;
    }

    uint64_t row_bits = 0, img_bytes64 = 0;
    if (!tt::checked_mul((uint64_t)bmih.biWidth, (uint64_t)bmih.biBitCount, &row_bits)) return E_FAIL;
    uint64_t stride64 = ((row_bits + 31ull) / 32ull) * 4ull;
    if (!tt::checked_mul(stride64, (uint64_t)h64, &img_bytes64) || img_bytes64 == 0 || img_bytes64 > 64ull * 1024ull * 1024ull)
        return E_FAIL;

    std::vector<uint8_t> raw((size_t)img_bytes64);
    hr = stm_read_all_hr(stm, raw.data(), (ULONG)img_bytes64);
    if (hr < 0) return hr;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
    auto pCdib = g32<cdib_t>("CreateDIBSection");
    auto pDd = g32<dd_t>("DeleteDC");
    auto pDo = g32<do_t>("DeleteObject");
    if (!pCcdc || !pCdib || !pDd || !pDo) return E_FAIL;

    HDC dc = pCcdc(NULL);
    void *bits = nullptr;
    HANDLE dib = dc ? pCdib(dc, &bmi, 0 /* DIB_RGB_COLORS */, &bits, NULL, 0) : NULL;
    if (dc) pDd(dc);
    if (!dib || !bits) { if (dib) pDo(dib); return E_OUTOFMEMORY; }
    memcpy(bits, raw.data(), (size_t)img_bytes64);
    *out_dib = dib;
    *out_w = bmih.biWidth;
    *out_h = (int)h64;
    return S_OK;
}

HRESULT il_write_stream(void *h, DWORD dwFlags, void *pstm_ptr)
{
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!stm || !tt_mem_readable(stm, sizeof(com_IStream)) ||
        !stm->lpVtbl || !tt_mem_readable(stm->lpVtbl, sizeof(com_IStreamVtbl)) || !stm->lpVtbl->Write)
        return E_INVALIDARG;
    imagelist *p = il(h);
    if (!p) return E_INVALIDARG;

    size_t count = p->images.size();
    if (count > 0xFFFF || p->cx <= 0 || p->cy <= 0 || p->cx > 4096 || p->cy > 4096) return E_FAIL;
    size_t strip_count = count > 0 ? count : 1;
    uint64_t total_w64 = 0, pix_count64 = 0, pix_bytes64 = 0;
    if (!tt::checked_mul((uint64_t)strip_count, (uint64_t)p->cx, &total_w64) || total_w64 > 32768ull) return E_FAIL;
    if (!tt::checked_mul(total_w64, (uint64_t)p->cy, &pix_count64) ||
        !tt::checked_mul(pix_count64, 4ull, &pix_bytes64) || pix_bytes64 > 64ull * 1024ull * 1024ull)
        return E_FAIL;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
    auto pCdib = g32<cdib_t>("CreateDIBSection");
    auto pSo = g32<so_t>("SelectObject");
    auto pBb = g32<bb_t>("BitBlt");
    auto pDd = g32<dd_t>("DeleteDC");
    auto pDo = g32<do_t>("DeleteObject");
    auto pDie = u32<die_t>("DrawIconEx");
    if (!pCcdc || !pCdib || !pSo || !pBb || !pDd || !pDo) return E_FAIL;

    int total_w = (int)total_w64;
    struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
        40, total_w, -p->cy, 1, 32, 0, 0, 0, 0, 0, 0
    };
    HDC dc = pCcdc(NULL);
    void *color_bits = nullptr;
    HANDLE color_dib = dc ? pCdib(dc, &bi, 0, &color_bits, NULL, 0) : NULL;
    if (!color_dib || !color_bits) { if (color_dib) pDo(color_dib); if (dc) pDd(dc); return E_OUTOFMEMORY; }

    HANDLE old_color = pSo(dc, color_dib);
    memset(color_bits, 0, (size_t)pix_bytes64);
    bool has_mask = (p->flags & ILC_MASK) != 0;
    for (size_t i = 0; i < count; i++) {
        COLORREF draw_bk = has_mask ? 0 : (p->bk == CLR_NONE_ ? 0 : p->bk);
        UINT style = has_mask ? 0x20u /* ILD_IMAGE */ : 0u;
        tt_ImageList_DrawEx(h, (int)i, dc, (int)i * p->cx, 0, p->cx, p->cy, draw_bk, CLR_NONE_, style);
    }
    pSo(dc, old_color);

    HANDLE mask_dib = nullptr;
    void *mask_bits = nullptr;
    if (has_mask) {
        mask_dib = pCdib(dc, &bi, 0, &mask_bits, NULL, 0);
        if (!mask_dib || !mask_bits) {
            if (mask_dib) pDo(mask_dib);
            pDd(dc); pDo(color_dib);
            return E_OUTOFMEMORY;
        }
        HANDLE old_mask = pSo(dc, mask_dib);
        /* Titania's draw_one/MaskBlt convention: 1 (white) = opaque, 0 (black) = transparent */
        uint32_t *mpx_all = (uint32_t *)mask_bits;
        for (size_t k = 0; k < (size_t)pix_count64; k++) mpx_all[k] = 0x00FFFFFFu;
        HDC src_dc = pCcdc(NULL);
        for (size_t i = 0; i < count; i++) {
            const image &im = p->images[i];
            int dx = (int)i * p->cx;
            if (im.icon) {
                /* DI_MASK writes white for transparent and black for opaque; invert to 1 = opaque */
                for (int y = 0; y < p->cy; y++)
                    for (int x = 0; x < p->cx; x++)
                        mpx_all[(size_t)y * (size_t)total_w + (size_t)(dx + x)] = 0;
                if (pDie) pDie(dc, dx, 0, im.icon, p->cx, p->cy, 0, NULL, 1 /* DI_MASK */);
                for (int y = 0; y < p->cy; y++)
                    for (int x = 0; x < p->cx; x++)
                        mpx_all[(size_t)y * (size_t)total_w + (size_t)(dx + x)] ^= 0x00FFFFFFu;
            } else if (im.s && im.s->mask && src_dc) {
                HANDLE om = pSo(src_dc, im.s->mask);
                pBb(dc, dx, 0, p->cx, p->cy, src_dc, im.index * p->cx, 0, 0x00CC0020 /* SRCCOPY */);
                pSo(src_dc, om);
            } else if (im.s && im.s->bmp && im.key != CLR_NONE_) {
                uint32_t key_rgb = ((im.key & 0xFFu) << 16) | (im.key & 0xFF00u) | ((im.key >> 16) & 0xFFu);
                const uint32_t *cpx = (const uint32_t *)color_bits;
                for (int y = 0; y < p->cy; y++) {
                    for (int x = 0; x < p->cx; x++) {
                        size_t idx = (size_t)y * (size_t)total_w + (size_t)(dx + x);
                        mpx_all[idx] = ((cpx[idx] & 0x00FFFFFFu) == key_rgb) ? 0u : 0x00FFFFFFu;
                    }
                }
            }
        }
        if (src_dc) pDd(src_dc);
        pSo(dc, old_mask);
    }
    pDd(dc);

    il_stream_hdr hdr = {};
    hdr.magic = IL_STREAM_MAGIC;
    hdr.version = (dwFlags == ILP_DOWNLEVEL_) ? IL_STREAM_VER_V5 : IL_STREAM_VER_V6;
    hdr.count = (uint16_t)count;
    hdr.max_count = (uint16_t)strip_count;
    hdr.grow = (uint16_t)(p->grow > 0 ? std::min(p->grow, 0xFFFF) : 1);
    hdr.cx = (uint16_t)p->cx;
    hdr.cy = (uint16_t)p->cy;
    hdr.bk = p->bk;
    hdr.flags = (uint16_t)(p->flags & 0xFFFFu);
    for (int i = 0; i < 4; i++) hdr.overlay[i] = (int16_t)p->overlay[i + 1];

    HRESULT hr = stm_write_all_hr(stm, &hdr, sizeof(hdr));
    if (hr >= 0) {
        bool write_24 = (dwFlags == ILP_DOWNLEVEL_) && ((p->flags & 0xFEu) == 0x20u);
        hr = il_write_color_dib(stm, total_w, p->cy, (const uint8_t *)color_bits, write_24);
    }
    if (hr >= 0 && has_mask)
        hr = il_write_mask_dib(stm, total_w, p->cy, (const uint8_t *)mask_bits);
    if (hr >= 0 && dwFlags == ILP_NORMAL_) {
        il_stream_v6_ext ext = {};
        ext.flags = p->flags;
        for (int i = 0; i < 11; i++) ext.overlay[i] = (int16_t)p->overlay[i + 5];
        hr = stm_write_all_hr(stm, &ext, sizeof(ext));
    }

    if (mask_dib) pDo(mask_dib);
    pDo(color_dib);
    return hr;
}

HRESULT il_read_stream(DWORD dwFlags, void *pstm_ptr, void **out_himl)
{
    *out_himl = nullptr;
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!stm || !tt_mem_readable(stm, sizeof(com_IStream)) ||
        !stm->lpVtbl || !tt_mem_readable(stm->lpVtbl, sizeof(com_IStreamVtbl)) || !stm->lpVtbl->Read)
        return E_INVALIDARG;

    il_stream_hdr hdr = {};
    HRESULT hr = stm_read_all_hr(stm, &hdr, sizeof(hdr));
    if (hr < 0) return hr;
    if (hdr.magic != IL_STREAM_MAGIC) return E_FAIL;
    if (hdr.version != IL_STREAM_VER_V5 && hdr.version != IL_STREAM_VER_V6) return E_FAIL;
    if (hdr.cx == 0 || hdr.cy == 0 || hdr.cx > 4096 || hdr.cy > 4096) return E_FAIL;

    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pDo = g32<do_t>("DeleteObject");
    if (!pDo) return E_FAIL;

    HANDLE color_dib = nullptr, mask_dib = nullptr;
    int cw = 0, ch = 0, mw = 0, mh = 0;
    hr = il_read_dib(stm, &color_dib, &cw, &ch);
    if (hr < 0) return hr;

    bool has_mask = (hdr.flags & ILC_MASK) != 0;
    if (has_mask) {
        hr = il_read_dib(stm, &mask_dib, &mw, &mh, true);
        if (hr < 0) { pDo(color_dib); return hr; }
        if (mw < cw || mh < ch) { pDo(mask_dib); pDo(color_dib); return E_FAIL; }
    }

    il_stream_v6_ext ext = {};
    bool has_v6_ext = (hdr.version == IL_STREAM_VER_V6);
    if (has_v6_ext) {
        hr = stm_read_all_hr(stm, &ext, sizeof(ext));
        if (hr < 0 || (ext.flags & 0xFFFFu) != (uint32_t)hdr.flags) {
            if (mask_dib) pDo(mask_dib);
            pDo(color_dib);
            return hr < 0 ? hr : E_FAIL;
        }
    }

    UINT final_flags = (has_v6_ext && dwFlags == ILP_NORMAL_) ? ext.flags : (UINT)hdr.flags;
    void *h = tt_ImageList_Create(hdr.cx, hdr.cy, final_flags, hdr.count ? hdr.count : 1, hdr.grow ? hdr.grow : 1);
    if (!h) {
        if (mask_dib) pDo(mask_dib);
        pDo(color_dib);
        return E_OUTOFMEMORY;
    }
    tt_ImageList_SetBkColor(h, hdr.bk);

    if (hdr.count > 0) {
        int cols = cw / hdr.cx;
        int rows = ch / hdr.cy;
        uint64_t cap = 0, flat_w64 = 0, flat_px64 = 0, flat_bytes64 = 0;
        if (cols <= 0 || rows <= 0 || !tt::checked_mul((uint64_t)cols, (uint64_t)rows, &cap) || cap < (uint64_t)hdr.count ||
            !tt::checked_mul((uint64_t)hdr.count, (uint64_t)hdr.cx, &flat_w64) || flat_w64 > 32768ull ||
            !tt::checked_mul(flat_w64, (uint64_t)hdr.cy, &flat_px64) ||
            !tt::checked_mul(flat_px64, 4ull, &flat_bytes64) || flat_bytes64 > 64ull * 1024ull * 1024ull) {
            tt_ImageList_Destroy(h);
            if (mask_dib) pDo(mask_dib);
            pDo(color_dib);
            return E_FAIL;
        }
        if (rows == 1 && cols == (int)hdr.count && cw == (int)flat_w64 && ch == (int)hdr.cy) {
            if (tt_ImageList_Add(h, color_dib, mask_dib) < 0) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
        } else {
            /* Repack multi-row or padded strip into exact hdr.count x 1 horizontal strip */
            typedef HDC (WINAPI *ccdc_t)(HDC);
            typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
            typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
            typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
            typedef BOOL (WINAPI *dd_t)(HDC);
            auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
            auto pCb = g32<cb_t>("CreateBitmap");
            auto pSo = g32<so_t>("SelectObject");
            auto pBb = g32<bb_t>("BitBlt");
            auto pDd = g32<dd_t>("DeleteDC");
            if (!pCcdc || !pCb || !pSo || !pBb || !pDd) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
            HDC sdc = pCcdc(NULL);
            HDC ddc = pCcdc(NULL);
            HANDLE flat_c = (sdc && ddc) ? pCb((int)flat_w64, hdr.cy, 1, 32, NULL) : NULL;
            HANDLE flat_m = (flat_c && mask_dib) ? pCb((int)flat_w64, hdr.cy, 1, 1, NULL) : NULL;
            if (!flat_c || (mask_dib && !flat_m)) {
                if (flat_m) pDo(flat_m);
                if (flat_c) pDo(flat_c);
                if (sdc) pDd(sdc);
                if (ddc) pDd(ddc);
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_OUTOFMEMORY;
            }
            HANDLE os = pSo(sdc, color_dib), od = pSo(ddc, flat_c);
            for (int i = 0; i < (int)hdr.count; i++) {
                int sx = (i % cols) * hdr.cx, sy = (i / cols) * hdr.cy;
                pBb(ddc, i * hdr.cx, 0, hdr.cx, hdr.cy, sdc, sx, sy, 0x00CC0020 /* SRCCOPY */);
            }
            pSo(sdc, os); pSo(ddc, od);
            if (mask_dib && flat_m) {
                os = pSo(sdc, mask_dib); od = pSo(ddc, flat_m);
                for (int i = 0; i < (int)hdr.count; i++) {
                    int sx = (i % cols) * hdr.cx, sy = (i / cols) * hdr.cy;
                    pBb(ddc, i * hdr.cx, 0, hdr.cx, hdr.cy, sdc, sx, sy, 0x00CC0020 /* SRCCOPY */);
                }
                pSo(sdc, os); pSo(ddc, od);
            }
            pDd(sdc); pDd(ddc);
            int added = tt_ImageList_Add(h, flat_c, flat_m);
            if (flat_m) pDo(flat_m);
            pDo(flat_c);
            if (added < 0) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
        }
    }

    if (mask_dib) pDo(mask_dib);
    pDo(color_dib);

    for (int i = 0; i < 4; i++) {
        if (hdr.overlay[i] >= 0 && hdr.overlay[i] < (int)hdr.count)
            tt_ImageList_SetOverlayImage(h, hdr.overlay[i], i + 1);
    }
    if (has_v6_ext && dwFlags == ILP_NORMAL_) {
        for (int i = 0; i < 11; i++) {
            if (ext.overlay[i] >= 0 && ext.overlay[i] < (int)hdr.count)
                tt_ImageList_SetOverlayImage(h, ext.overlay[i], i + 5);
        }
    }
    *out_himl = h;
    return S_OK;
}
} // namespace

static WINAPI BOOL tt_ImageList_Write(void *h, void *pstm_ptr)
{
    return il_write_stream(h, ILP_DOWNLEVEL_, pstm_ptr) == S_OK ? TRUE : FALSE;
}

static WINAPI HRESULT tt_ImageList_WriteEx(void *h, DWORD dwFlags, void *pstm_ptr)
{
    return il_write_stream(h, dwFlags, pstm_ptr);
}

static WINAPI void *tt_ImageList_Read(void *pstm_ptr)
{
    void *h = nullptr;
    return il_read_stream(ILP_NORMAL_, pstm_ptr, &h) == S_OK ? h : NULL;
}

static WINAPI HRESULT tt_ImageList_ReadEx(DWORD dwFlags, void *pstm_ptr, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!iml_iid_supported(riid)) return E_NOINTERFACE;
    void *h = nullptr;
    HRESULT hr = il_read_stream(dwFlags, pstm_ptr, &h);
    if (hr < 0) return hr;
    *ppv = h;
    return S_OK;
}

/* comctl32 v6 DrawShadowText: soft alpha-blended shadow at (ixOffset, iyOffset) + foreground text */
static WINAPI int tt_DrawShadowText(HDC hdc, LPCWSTR pszText, UINT cch, RECT *prc, DWORD dwFlags,
                                    COLORREF crText, COLORREF crShadow, int ixOffset, int iyOffset)
{
    constexpr DWORD DT_CENTER_ = 0x00000001u, DT_RIGHT_ = 0x00000002u;
    constexpr DWORD DT_VCENTER_ = 0x00000004u, DT_BOTTOM_ = 0x00000008u;
    constexpr DWORD DT_SINGLELINE_ = 0x00000020u, DT_NOCLIP_ = 0x00000100u;
    constexpr DWORD DT_CALCRECT_ = 0x00000400u, DT_MODIFYSTRING_ = 0x00010000u;

    if (!hdc || !pszText || !prc) return 0;
    bool calc_only = (dwFlags & DT_CALCRECT_) != 0;
    if (calc_only ? !tt_mem_writable(prc, sizeof(RECT)) : !tt_mem_readable(prc, sizeof(RECT)))
        return 0;

    size_t max_chars = (cch == (UINT)-1) ? 65536u : (size_t)cch;
    if (cch != (UINT)-1 && (cch == 0 || cch > (UINT)INT_MAX)) return 0;
    size_t actual_len = 0;
    if (!tt_safe_wcsnlen(pszText, max_chars, &actual_len) || actual_len == 0) return 0;
    int n = (int)std::min(actual_len, (size_t)INT_MAX);

    typedef int (WINAPI *dtw_t)(HDC, LPCWSTR, int, RECT *, UINT);
    typedef int (WINAPI *sbm_t)(HDC, int);
    typedef COLORREF (WINAPI *stc_t)(HDC, COLORREF);
    typedef HANDLE (WINAPI *gco_t)(HDC, UINT);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    struct BLENDFUNCTION_ { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; };
    static_assert(sizeof(BLENDFUNCTION_) == 4, "BLENDFUNCTION size");
    typedef BOOL (WINAPI *ab_t)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION_);

    auto pDtw = u32<dtw_t>("DrawTextW");
    auto pSbm = g32<sbm_t>("SetBkMode");
    auto pStc = g32<stc_t>("SetTextColor");
    if (!pDtw || !pSbm || !pStc) return 0;

    dwFlags &= ~DT_MODIFYSTRING_;
    if (calc_only)
        return pDtw(hdc, pszText, n, prc, dwFlags);

    int old_bk = pSbm(hdc, 1 /* TRANSPARENT */);
    if (old_bk == 0) return 0;
    COLORREF old_clr = pStc(hdc, crText);

    RECT rc = *prc;
    RECT calc = rc;
    int measured_h = pDtw(hdc, pszText, n, &calc, dwFlags | DT_CALCRECT_);
    if (measured_h <= 0) {
        pStc(hdc, old_clr);
        pSbm(hdc, old_bk);
        return 0;
    }

    int64_t calc_w = (int64_t)calc.right - (int64_t)calc.left;
    int64_t calc_h = (int64_t)calc.bottom - (int64_t)calc.top;
    int64_t rc_w = (int64_t)rc.right - (int64_t)rc.left;
    int64_t rc_h = (int64_t)rc.bottom - (int64_t)rc.top;
    int64_t bx0 = rc.left;
    if (dwFlags & DT_CENTER_) bx0 = (int64_t)rc.left + (rc_w - calc_w) / 2;
    else if (dwFlags & DT_RIGHT_) bx0 = (int64_t)rc.right - calc_w;
    int64_t by0 = rc.top;
    if ((dwFlags & DT_SINGLELINE_) && (dwFlags & DT_VCENTER_)) by0 = (int64_t)rc.top + (rc_h - calc_h) / 2;
    else if ((dwFlags & DT_SINGLELINE_) && (dwFlags & DT_BOTTOM_)) by0 = (int64_t)rc.bottom - calc_h;
    int64_t bx1 = bx0 + calc_w;
    int64_t by1 = by0 + calc_h;
    if (!(dwFlags & DT_NOCLIP_)) {
        if (bx0 < rc.left) bx0 = rc.left;
        if (by0 < rc.top) by0 = rc.top;
        if (bx1 > rc.right) bx1 = rc.right;
        if (by1 > rc.bottom) by1 = rc.bottom;
    }

    if (bx1 > bx0 && by1 > by0) {
        constexpr int pad = 2;
        int64_t ox64 = bx0 - pad, oy64 = by0 - pad;
        int64_t dw64 = (bx1 - bx0) + 2 * pad, dh64 = (by1 - by0) + 2 * pad;
        int64_t dx64 = ox64 + (int64_t)ixOffset, dy64 = oy64 + (int64_t)iyOffset;
        uint64_t pixels64 = 0;

        auto pGco = g32<gco_t>("GetCurrentObject");
        auto pCcdc = g32<ccdc_t>("CreateCompatibleDC");
        auto pCdib = g32<cdib_t>("CreateDIBSection");
        auto pSo = g32<so_t>("SelectObject");
        auto pDd = g32<dd_t>("DeleteDC");
        auto pDo = g32<do_t>("DeleteObject");
        auto pAb = g32<ab_t>("GdiAlphaBlend");

        bool drew_shadow = false;
        if (pGco && pCcdc && pCdib && pSo && pDd && pDo && pAb &&
            dw64 > 0 && dh64 > 0 && dw64 <= 8192 && dh64 <= 8192 &&
            tt::checked_mul((uint64_t)dw64, (uint64_t)dh64, &pixels64) && pixels64 <= 16ull * 1024ull * 1024ull &&
            ox64 >= (int64_t)INT_MIN / 2 && ox64 <= (int64_t)INT_MAX / 2 &&
            oy64 >= (int64_t)INT_MIN / 2 && oy64 <= (int64_t)INT_MAX / 2 &&
            dx64 >= (int64_t)INT_MIN / 2 && dx64 <= (int64_t)INT_MAX / 2 &&
            dy64 >= (int64_t)INT_MIN / 2 && dy64 <= (int64_t)INT_MAX / 2) {
            int dw = (int)dw64, dh = (int)dh64;
            HDC memdc = pCcdc(hdc);
            struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
                40, dw, -dh, 1, 32, 0, 0, 0, 0, 0, 0
            };
            void *bits_ptr = nullptr;
            HANDLE dib = memdc ? pCdib(memdc, &bi, 0, &bits_ptr, NULL, 0) : NULL;
            if (dib && bits_ptr) {
                HANDLE old_bmp = pSo(memdc, dib);
                HANDLE hfont = pGco(hdc, 6 /* OBJ_FONT */);
                HANDLE old_font = hfont ? pSo(memdc, hfont) : NULL;
                uint32_t *bits = (uint32_t *)bits_ptr;
                memset(bits, 0, (size_t)pixels64 * sizeof(uint32_t));
                pSbm(memdc, 1 /* TRANSPARENT */);
                pStc(memdc, 0x00FFFFFFu);
                auto clamp32 = [](int64_t v) -> LONG {
                    if (v < (int64_t)INT_MIN / 2) return INT_MIN / 2;
                    if (v > (int64_t)INT_MAX / 2) return INT_MAX / 2;
                    return (LONG)v;
                };
                RECT drc = {
                    clamp32((int64_t)rc.left - ox64), clamp32((int64_t)rc.top - oy64),
                    clamp32((int64_t)rc.right - ox64), clamp32((int64_t)rc.bottom - oy64)
                };
                pDtw(memdc, pszText, n, &drc, dwFlags);

                std::vector<uint8_t> cov((size_t)pixels64);
                for (size_t i = 0; i < (size_t)pixels64; i++) {
                    uint32_t px = bits[i];
                    uint8_t r = (uint8_t)((px >> 16) & 0xFFu);
                    uint8_t g = (uint8_t)((px >> 8) & 0xFFu);
                    uint8_t b = (uint8_t)(px & 0xFFu);
                    cov[i] = std::max(r, std::max(g, b));
                }

                uint32_t sr = crShadow & 0xFFu;
                uint32_t sg = (crShadow >> 8) & 0xFFu;
                uint32_t sb = (crShadow >> 16) & 0xFFu;
                static const uint32_t k3[3][3] = { { 1, 2, 1 }, { 2, 8, 2 }, { 1, 2, 1 } };
                for (int y = 0; y < dh; y++) {
                    for (int x = 0; x < dw; x++) {
                        uint32_t acc = 0;
                        for (int ky = -1; ky <= 1; ky++) {
                            int yy = y + ky;
                            if (yy < 0 || yy >= dh) continue;
                            const uint8_t *row = cov.data() + (size_t)yy * (size_t)dw;
                            for (int kx = -1; kx <= 1; kx++) {
                                int xx = x + kx;
                                if (xx < 0 || xx >= dw) continue;
                                acc += (uint32_t)row[xx] * k3[ky + 1][kx + 1];
                            }
                        }
                        if (acc == 0) {
                            bits[(size_t)y * (size_t)dw + (size_t)x] = 0;
                        } else {
                            uint32_t a = (acc * 200u + 2550u) / 5100u;
                            if (a > 255u) a = 255u;
                            uint32_t pr = (sr * a + 127u) / 255u;
                            uint32_t pg = (sg * a + 127u) / 255u;
                            uint32_t pb = (sb * a + 127u) / 255u;
                            bits[(size_t)y * (size_t)dw + (size_t)x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
                        }
                    }
                }

                BLENDFUNCTION_ bf = { 0 /* AC_SRC_OVER */, 0, 255, 1 /* AC_SRC_ALPHA */ };
                drew_shadow = pAb(hdc, (int)dx64, (int)dy64, dw, dh, memdc, 0, 0, dw, dh, bf) != FALSE;

                if (old_font) pSo(memdc, old_font);
                pSo(memdc, old_bmp);
                pDo(dib);
            } else if (dib) {
                pDo(dib);
            }
            if (memdc) pDd(memdc);
        }

        if (!drew_shadow) {
            auto clamp32 = [](int64_t v) -> LONG {
                if (v < (int64_t)INT_MIN / 2) return INT_MIN / 2;
                if (v > (int64_t)INT_MAX / 2) return INT_MAX / 2;
                return (LONG)v;
            };
            RECT srect = {
                clamp32((int64_t)rc.left + ixOffset), clamp32((int64_t)rc.top + iyOffset),
                clamp32((int64_t)rc.right + ixOffset), clamp32((int64_t)rc.bottom + iyOffset)
            };
            pStc(hdc, crShadow);
            pDtw(hdc, pszText, n, &srect, dwFlags);
        }
    }

    pStc(hdc, crText);
    int ret = pDtw(hdc, pszText, n, &rc, dwFlags);
    pStc(hdc, old_clr);
    pSbm(hdc, old_bk);
    return ret;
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

/* MRU list (ordinals 151-157, 167, 169, 400-404) */
namespace {
enum { MRU_BINARY_ = 1, MRU_CACHEWRITE_ = 2 };
struct MRUINFOA_ {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HANDLE hKey;
    LPCSTR lpszSubKey;
    void *lpfnCompare;
};
struct MRUINFOW_ {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HANDLE hKey;
    LPCWSTR lpszSubKey;
    void *lpfnCompare;
};
struct mru_slot {
    bool used = false;
    std::vector<BYTE> data;   /* NUL-terminated UTF-16 for string, raw bytes for binary */
};
constexpr UINT MRU_MAX_DATA_ = 1024u * 1024u;
struct mru_list {
    uint32_t magic = 0x55524D43u; /* "CMRU" */
    uint64_t gen = 0;         /* bumped on every mutation to detect TOCTOU across lock drops */
    UINT max_items = 0;
    UINT flags = 0;
    bool unicode = false;
    bool dirty = false;
    HANDLE reg_key = nullptr;
    void *cmp_fn = nullptr;
    std::string order;        /* most-recent first; each char is 'a' + slot */
    mru_slot slots[29];
};
pthread_mutex_t g_mru_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, mru_list *> g_mrus;

template <class F> F a32(const char *name) { return (F)tt_builtin_lookup("advapi32", name); }

void mru_write_order(mru_list *m)
{
    if (!m->reg_key) return;
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto pSet = a32<rsv_t>("RegSetValueExW");
    if (!pSet) return;
    std::u16string worder;
    worder.reserve(m->order.size() + 1);
    for (char c : m->order) worder.push_back((char16_t)(unsigned char)c);
    pSet(m->reg_key, (LPCWSTR)u"MRUList", 0, 1 /* REG_SZ */, (const BYTE *)worder.c_str(), (DWORD)((worder.size() + 1) * sizeof(WCHAR)));
    m->dirty = false;
}

void mru_write_slot(mru_list *m, int slot)
{
    if (!m->reg_key || slot < 0 || slot >= 29) return;
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto pSet = a32<rsv_t>("RegSetValueExW");
    if (!pSet) return;
    WCHAR name[2] = { (WCHAR)(u'a' + slot), 0 };
    const auto &d = m->slots[slot].data;
    DWORD type = (m->flags & MRU_BINARY_) ? 3 /* REG_BINARY */ : 1 /* REG_SZ */;
    pSet(m->reg_key, name, 0, type, d.empty() ? (const BYTE *)"" : d.data(), (DWORD)d.size());
}

void mru_load_from_reg(mru_list *m)
{
    if (!m->reg_key) return;
    typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    auto pQry = a32<rqv_t>("RegQueryValueExW");
    if (!pQry) return;
    WCHAR obuf[64] = {};
    DWORD otype = 0, osz = sizeof(obuf);
    if (pQry(m->reg_key, (LPCWSTR)u"MRUList", nullptr, &otype, (BYTE *)obuf, &osz) != 0 || otype != 1)
        return;
    size_t nchars = osz / sizeof(WCHAR);
    for (size_t i = 0; i < nchars && obuf[i] && m->order.size() < m->max_items; i++) {
        int slot = (int)obuf[i] - 'a';
        if (slot < 0 || slot >= (int)m->max_items || m->slots[slot].used) continue;
        WCHAR name[2] = { (WCHAR)obuf[i], 0 };
        DWORD vtype = 0, vsz = 0;
        if (pQry(m->reg_key, name, nullptr, &vtype, nullptr, &vsz) != 0 || vsz > MRU_MAX_DATA_) continue;
        std::vector<BYTE> buf(vsz);
        if (vsz > 0) {
            DWORD got_sz = vsz;
            if (pQry(m->reg_key, name, nullptr, &vtype, buf.data(), &got_sz) != 0) continue;
            if (got_sz < buf.size()) buf.resize(got_sz);
        }
        if (!(m->flags & MRU_BINARY_)) {
            /* Pad odd byte lengths before ensuring a 2-byte WCHAR NUL terminator so WCHAR reads never over-read. */
            if (buf.size() & 1u) buf.push_back(0);
            if (buf.size() < 2 || buf[buf.size() - 2] != 0 || buf[buf.size() - 1] != 0) {
                buf.push_back(0); buf.push_back(0);
            }
        }
        m->slots[slot].used = true;
        m->slots[slot].data = std::move(buf);
        m->order.push_back((char)('a' + slot));
    }
}

HANDLE mru_create_impl(const void *lpmi_ptr, bool unicode)
{
    DWORD saved_err = tt_get_last_error();
    if (!lpmi_ptr) return NULL;
    HANDLE hKey = nullptr;
    UINT uMax = 0, fFlags = 0;
    void *cmp = nullptr;
    std::u16string subkey;
    if (unicode) {
        const MRUINFOW_ *mi = (const MRUINFOW_ *)lpmi_ptr;
        if (!tt_mem_readable(mi, sizeof *mi) || !mi->hKey || !mi->lpszSubKey) { tt_set_last_error(saved_err); return NULL; }
        size_t len = 0;
        if (!tt_safe_cwcsnlen(mi->lpszSubKey, 32768, &len)) { tt_set_last_error(saved_err); return NULL; }
        subkey.assign((const char16_t *)mi->lpszSubKey, len);
        hKey = mi->hKey; uMax = mi->uMax; fFlags = mi->fFlags; cmp = mi->lpfnCompare;
    } else {
        const MRUINFOA_ *mi = (const MRUINFOA_ *)lpmi_ptr;
        if (!tt_mem_readable(mi, sizeof *mi) || !mi->hKey || !mi->lpszSubKey) { tt_set_last_error(saved_err); return NULL; }
        size_t len = 0;
        if (!tt_safe_cstrnlen(mi->lpszSubKey, 32768, &len)) { tt_set_last_error(saved_err); return NULL; }
        std::string sa(mi->lpszSubKey, len);
        WCHAR *w = tt_acp2w(sa.c_str(), -1);
        if (!w) { tt_set_last_error(saved_err); return NULL; }
        subkey = (const char16_t *)w;
        free(w);
        hKey = mi->hKey; uMax = mi->uMax; fFlags = mi->fFlags; cmp = mi->lpfnCompare;
    }

    typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    auto pCreateKey = a32<rck_t>("RegCreateKeyExW");
    HANDLE reg_key = nullptr;
    if (pCreateKey) {
        DWORD disp = 0;
        if (pCreateKey(hKey, (LPCWSTR)subkey.c_str(), 0, nullptr, 0, 0x000F003F /* KEY_ALL_ACCESS */, nullptr, &reg_key, &disp) != 0) {
            tt_set_last_error(saved_err);
            return NULL;
        }
    }

    mru_list *m = new (std::nothrow) mru_list();
    if (!m) {
        if (reg_key) { typedef LONG (WINAPI *rclk_t)(HANDLE); if (auto pClose = a32<rclk_t>("RegCloseKey")) pClose(reg_key); }
        tt_set_last_error(saved_err);
        return NULL;
    }
    m->max_items = uMax > 29 ? 29 : uMax;
    m->flags = fFlags;
    m->unicode = unicode;
    m->reg_key = reg_key;
    m->cmp_fn = cmp;
    if (m->max_items > 0) mru_load_from_reg(m);
    {
        tt::ScopedLock l(g_mru_lock);
        g_mrus[(HANDLE)m] = m;
    }
    tt_set_last_error(saved_err);
    return (HANDLE)m;
}

struct mru_cand {
    int slot;
    size_t order_pos;
    std::vector<BYTE> data;
};

int mru_find_match_unlocked(const std::vector<mru_cand> &cands, void *cmp_fn, bool unicode,
                            const std::u16string &sw, const std::string &sa, size_t *out_pos)
{
    for (const auto &c : cands) {
        const WCHAR *cw = c.data.size() >= sizeof(WCHAR) ? (const WCHAR *)c.data.data() : (const WCHAR *)u"";
        bool eq = false;
        if (cmp_fn) {
            if (unicode) {
                typedef int (WINAPI *cmpw_t)(LPCWSTR, LPCWSTR);
                eq = ((cmpw_t)cmp_fn)((LPCWSTR)sw.c_str(), cw) == 0;
            } else {
                typedef int (WINAPI *cmpa_t)(LPCSTR, LPCSTR);
                tt::A8 ca(cw);
                eq = ((cmpa_t)cmp_fn)(sa.c_str(), ca.c_str()) == 0;
            }
        } else {
            const char16_t *a = sw.c_str(), *b = (const char16_t *)cw;
            while (*a && *b && tt_downcase16_hot(*a) == tt_downcase16_hot(*b)) { a++; b++; }
            eq = (*a == 0 && *b == 0);
        }
        if (eq) {
            if (out_pos) *out_pos = c.order_pos;
            return c.slot;
        }
    }
    return -1;
}

int mru_find_bin_unlocked(const std::vector<mru_cand> &cands, void *cmp_fn,
                          const void *data, UINT cb, size_t *out_pos)
{
    static const BYTE empty_byte = 0;
    const void *a_ptr = data ? data : (const void *)&empty_byte;
    for (const auto &c : cands) {
        bool eq = false;
        if (cmp_fn) {
            typedef int (WINAPI *cmpb_t)(const void *, const void *, UINT);
            UINT min_cb = std::min<UINT>(cb, (UINT)c.data.size());
            const void *b_ptr = c.data.empty() ? (const void *)&empty_byte : (const void *)c.data.data();
            eq = ((cmpb_t)cmp_fn)(a_ptr, b_ptr, min_cb) == 0;
        } else {
            eq = (c.data.size() == cb) && (cb == 0 || memcmp(c.data.data(), a_ptr, cb) == 0);
        }
        if (eq) {
            if (out_pos) *out_pos = c.order_pos;
            return c.slot;
        }
    }
    return -1;
}

int mru_add_string_impl(HANDLE hMRU, const void *str_ptr, bool unicode)
{
    DWORD saved_err = tt_get_last_error();
    if (!hMRU) { tt_set_last_error(saved_err); return -1; }
    if (!str_ptr) {
        tt::ScopedLock l(g_mru_lock);
        bool valid = (g_mrus.find(hMRU) != g_mrus.end());
        tt_set_last_error(saved_err);
        return valid ? 0 : -1;
    }
    std::u16string sw;
    std::string sa;
    if (unicode) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)str_ptr, 65536, &len)) { tt_set_last_error(saved_err); return -1; }
        sw.assign((const char16_t *)str_ptr, len);
        tt::A8 tmp((const WCHAR *)sw.c_str());
        sa = tmp.c_str();
    } else {
        size_t len = 0;
        if (!tt_safe_cstrnlen((const char *)str_ptr, 65536, &len)) { tt_set_last_error(saved_err); return -1; }
        sa.assign((const char *)str_ptr, len);
        WCHAR *w = tt_acp2w(sa.c_str(), -1);
        if (!w) { tt_set_last_error(saved_err); return -1; }
        sw = (const char16_t *)w;
        free(w);
    }

    std::vector<mru_cand> cands;
    for (int attempt = 0; attempt < 4; attempt++) {
        cands.clear();
        void *cmp_fn = nullptr;
        bool list_unicode = unicode;
        uint64_t snap_gen = 0;
        {
            tt::ScopedLock l(g_mru_lock);
            auto it = g_mrus.find(hMRU);
            if (it == g_mrus.end()) { tt_set_last_error(saved_err); return -1; }
            mru_list *m = it->second;
            if (m->max_items == 0) { tt_set_last_error(saved_err); return -1; }
            snap_gen = m->gen;
            cmp_fn = m->cmp_fn;
            list_unicode = m->unicode;
            for (size_t i = 0; i < m->order.size(); i++) {
                int s = m->order[i] - 'a';
                if (s >= 0 && s < 29 && m->slots[s].used) cands.push_back({ s, i, m->slots[s].data });
            }
        }

        /* Run caller comparator outside g_mru_lock (fault/re-entrancy safe) */
        size_t found_pos = 0;
        int found_slot = mru_find_match_unlocked(cands, cmp_fn, list_unicode, sw, sa, &found_pos);

        tt::ScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) { tt_set_last_error(saved_err); return -1; }
        mru_list *m = it->second;
        if (m->max_items == 0) { tt_set_last_error(saved_err); return -1; }
        if (m->gen != snap_gen && attempt + 1 < 4) continue;

        int slot = -1;
        bool valid_found = found_slot >= 0 && found_slot < 29 && m->gen == snap_gen &&
                           m->slots[found_slot].used &&
                           m->order.find((char)('a' + found_slot)) != std::string::npos;
        if (valid_found) {
            slot = found_slot;
            size_t pos = m->order.find((char)('a' + slot));
            if (pos != std::string::npos) m->order.erase(m->order.begin() + (long)pos);
            m->order.insert(m->order.begin(), (char)('a' + slot));
        } else {
            if (m->order.size() < m->max_items) {
                for (int s = 0; s < (int)m->max_items; s++) {
                    if (!m->slots[s].used) { slot = s; break; }
                }
            }
            if (slot < 0) {
                if (m->order.empty()) { tt_set_last_error(saved_err); return -1; }
                slot = m->order.back() - 'a';
                m->order.pop_back();
                if (slot < 0 || slot >= 29) { tt_set_last_error(saved_err); return -1; }
            }
            m->slots[slot].used = true;
            m->slots[slot].data.resize((sw.size() + 1) * sizeof(WCHAR));
            memcpy(m->slots[slot].data.data(), sw.c_str(), (sw.size() + 1) * sizeof(WCHAR));
            m->order.insert(m->order.begin(), (char)('a' + slot));
            mru_write_slot(m, slot);
        }
        m->gen++;
        if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
        else mru_write_order(m);
        tt_set_last_error(saved_err);
        return slot;
    }
    tt_set_last_error(saved_err);
    return -1;
}

int mru_enum_impl(HANDLE hMRU, int nItem, void *lpData, UINT uLen, bool unicode)
{
    if (!hMRU) return -1;
    tt::ScopedLock l(g_mru_lock);
    auto it = g_mrus.find(hMRU);
    if (it == g_mrus.end()) return -1;
    mru_list *m = it->second;
    if (nItem < 0 || !lpData) return (int)m->order.size();
    if ((size_t)nItem >= m->order.size()) return -1;
    int slot = m->order[(size_t)nItem] - 'a';
    if (slot < 0 || slot >= 29 || !m->slots[slot].used) return -1;
    const auto &d = m->slots[slot].data;
    if (m->flags & MRU_BINARY_) {
        UINT copy = std::min<UINT>(uLen, (UINT)d.size());
        if (copy && !tt_mem_writable(lpData, copy)) return -1;
        if (copy) memcpy(lpData, d.data(), copy);
        return (int)copy;
    }
    const WCHAR *sw = d.size() >= sizeof(WCHAR) ? (const WCHAR *)d.data() : (const WCHAR *)u"";
    if (unicode) {
        size_t full_len = tt_wcslen(sw);
        if (uLen > 0) {
            size_t copy = std::min(full_len, (size_t)(uLen - 1));
            if (!tt_mem_writable(lpData, (copy + 1) * sizeof(WCHAR))) return -1;
            if (copy) memcpy(lpData, sw, copy * sizeof(WCHAR));
            ((WCHAR *)lpData)[copy] = 0;
        }
        return (int)full_len;
    } else {
        tt::A8 sa(sw);
        size_t full_len = strlen(sa.c_str());
        if (uLen > 0) {
            size_t copy = std::min(full_len, (size_t)(uLen - 1));
            if (!tt_mem_writable(lpData, copy + 1)) return -1;
            if (copy) memcpy(lpData, sa.c_str(), copy);
            ((char *)lpData)[copy] = 0;
        }
        return (int)full_len;
    }
}

int mru_find_string_impl(HANDLE hMRU, const void *str_ptr, int *lpRegNum, bool unicode)
{
    if (!hMRU || !str_ptr) return -1;
    std::u16string sw;
    std::string sa;
    if (unicode) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)str_ptr, 65536, &len)) return -1;
        sw.assign((const char16_t *)str_ptr, len);
        tt::A8 tmp((const WCHAR *)sw.c_str());
        sa = tmp.c_str();
    } else {
        size_t len = 0;
        if (!tt_safe_cstrnlen((const char *)str_ptr, 65536, &len)) return -1;
        sa.assign((const char *)str_ptr, len);
        WCHAR *w = tt_acp2w(sa.c_str(), -1);
        if (!w) return -1;
        sw = (const char16_t *)w;
        free(w);
    }
    std::vector<mru_cand> cands;
    void *cmp_fn = nullptr;
    bool list_unicode = unicode;
    {
        tt::ScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return -1;
        mru_list *m = it->second;
        cmp_fn = m->cmp_fn;
        list_unicode = m->unicode;
        for (size_t i = 0; i < m->order.size(); i++) {
            int s = m->order[i] - 'a';
            if (s >= 0 && s < 29 && m->slots[s].used) cands.push_back({ s, i, m->slots[s].data });
        }
    }
    size_t pos = 0;
    int slot = mru_find_match_unlocked(cands, cmp_fn, list_unicode, sw, sa, &pos);
    if (slot < 0) return -1;
    if (lpRegNum && tt_mem_writable(lpRegNum, sizeof(int))) *lpRegNum = slot;
    return (int)pos;
}
} // namespace

static WINAPI HANDLE tt_CreateMRUListW(const void *lpmi_ptr) { return mru_create_impl(lpmi_ptr, true); }
static WINAPI HANDLE tt_CreateMRUListA(const void *lpmi_ptr) { return mru_create_impl(lpmi_ptr, false); }
static WINAPI HANDLE tt_CreateMRUListLazyW(const void *lpmi_ptr, DWORD, DWORD, DWORD) { return mru_create_impl(lpmi_ptr, true); }
static WINAPI HANDLE tt_CreateMRUListLazyA(const void *lpmi_ptr, DWORD, DWORD, DWORD) { return mru_create_impl(lpmi_ptr, false); }

static WINAPI void tt_FreeMRUList(HANDLE hMRU)
{
    if (!hMRU) return;
    mru_list *m = nullptr;
    {
        tt::ScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return;
        m = it->second;
        g_mrus.erase(it);
    }
    if (m->dirty) mru_write_order(m);
    if (m->reg_key) {
        typedef LONG (WINAPI *rclk_t)(HANDLE);
        if (auto pClose = a32<rclk_t>("RegCloseKey")) pClose(m->reg_key);
    }
    tt::kill_magic(m->magic);
    delete m;
}

static WINAPI int tt_AddMRUStringW(HANDLE hMRU, LPCWSTR szString) { return mru_add_string_impl(hMRU, szString, true); }
static WINAPI int tt_AddMRUStringA(HANDLE hMRU, LPCSTR szString) { return mru_add_string_impl(hMRU, szString, false); }
static WINAPI int tt_EnumMRUListW(HANDLE hMRU, int nItem, void *lpData, UINT uLen) { return mru_enum_impl(hMRU, nItem, lpData, uLen, true); }
static WINAPI int tt_EnumMRUListA(HANDLE hMRU, int nItem, void *lpData, UINT uLen) { return mru_enum_impl(hMRU, nItem, lpData, uLen, false); }
static WINAPI int tt_FindMRUStringW(HANDLE hMRU, LPCWSTR szString, int *lpRegNum) { return mru_find_string_impl(hMRU, szString, lpRegNum, true); }
static WINAPI int tt_FindMRUStringA(HANDLE hMRU, LPCSTR szString, int *lpRegNum) { return mru_find_string_impl(hMRU, szString, lpRegNum, false); }

static WINAPI int tt_AddMRUData(HANDLE hMRU, const void *lpData, UINT cbData)
{
    if (!hMRU || !lpData || cbData > MRU_MAX_DATA_) return -1;
    if (cbData > 0 && !tt_mem_readable(lpData, cbData)) return -1;
    BYTE *in_buf = cbData ? (BYTE *)malloc(cbData) : nullptr;
    if (cbData && !in_buf) return -1;
    if (cbData) memcpy(in_buf, lpData, cbData);
    const void *cmp_in = cbData ? (const void *)in_buf : lpData;

    std::vector<mru_cand> cands;
    int result = -1;
    for (int attempt = 0; attempt < 4; attempt++) {
        cands.clear();
        void *cmp_fn = nullptr;
        uint64_t snap_gen = 0;
        {
            tt::ScopedLock l(g_mru_lock);
            auto it = g_mrus.find(hMRU);
            if (it == g_mrus.end()) { free(in_buf); return -1; }
            mru_list *m = it->second;
            if (m->max_items == 0) { free(in_buf); return -1; }
            snap_gen = m->gen;
            cmp_fn = m->cmp_fn;
            for (size_t i = 0; i < m->order.size(); i++) {
                int s = m->order[i] - 'a';
                if (s >= 0 && s < 29 && m->slots[s].used) cands.push_back({ s, i, m->slots[s].data });
            }
        }
        size_t found_pos = 0;
        int found_slot = mru_find_bin_unlocked(cands, cmp_fn, cmp_in, cbData, &found_pos);

        tt::ScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) { free(in_buf); return -1; }
        mru_list *m = it->second;
        if (m->max_items == 0) { free(in_buf); return -1; }
        if (m->gen != snap_gen && attempt + 1 < 4) continue;

        int slot = -1;
        bool valid_found = found_slot >= 0 && found_slot < 29 && m->gen == snap_gen &&
                           m->slots[found_slot].used &&
                           m->order.find((char)('a' + found_slot)) != std::string::npos;
        if (valid_found) {
            slot = found_slot;
            size_t pos = m->order.find((char)('a' + slot));
            if (pos != std::string::npos) m->order.erase(m->order.begin() + (long)pos);
            m->order.insert(m->order.begin(), (char)('a' + slot));
        } else {
            if (m->order.size() < m->max_items) {
                for (int s = 0; s < (int)m->max_items; s++) {
                    if (!m->slots[s].used) { slot = s; break; }
                }
            }
            if (slot < 0) {
                if (m->order.empty()) { free(in_buf); return -1; }
                slot = m->order.back() - 'a';
                m->order.pop_back();
                if (slot < 0 || slot >= 29) { free(in_buf); return -1; }
            }
            m->slots[slot].used = true;
            if (cbData) m->slots[slot].data.assign(in_buf, in_buf + cbData);
            else m->slots[slot].data.clear();
            m->order.insert(m->order.begin(), (char)('a' + slot));
            mru_write_slot(m, slot);
        }
        m->gen++;
        if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
        else mru_write_order(m);
        result = slot;
        break;
    }
    free(in_buf);
    return result;
}

static WINAPI int tt_FindMRUData(HANDLE hMRU, const void *lpData, UINT cbData, int *lpRegNum)
{
    if (!hMRU || !lpData || cbData > MRU_MAX_DATA_) return -1;
    if (cbData > 0 && !tt_mem_readable(lpData, cbData)) return -1;
    BYTE *in_buf = cbData ? (BYTE *)malloc(cbData) : nullptr;
    if (cbData && !in_buf) return -1;
    if (cbData) memcpy(in_buf, lpData, cbData);
    const void *cmp_in = cbData ? (const void *)in_buf : lpData;

    std::vector<mru_cand> cands;
    void *cmp_fn = nullptr;
    {
        tt::ScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) { free(in_buf); return -1; }
        mru_list *m = it->second;
        cmp_fn = m->cmp_fn;
        for (size_t i = 0; i < m->order.size(); i++) {
            int s = m->order[i] - 'a';
            if (s >= 0 && s < 29 && m->slots[s].used) cands.push_back({ s, i, m->slots[s].data });
        }
    }
    size_t pos = 0;
    int slot = mru_find_bin_unlocked(cands, cmp_fn, cmp_in, cbData, &pos);
    free(in_buf);
    if (slot < 0) return -1;
    if (lpRegNum && tt_mem_writable(lpRegNum, sizeof(int))) *lpRegNum = slot;
    return (int)pos;
}

static WINAPI BOOL tt_DelMRUString(HANDLE hMRU, int nItem)
{
    if (!hMRU || nItem < 0) return FALSE;
    tt::ScopedLock l(g_mru_lock);
    auto it = g_mrus.find(hMRU);
    if (it == g_mrus.end()) return FALSE;
    mru_list *m = it->second;
    if ((size_t)nItem >= m->order.size()) return FALSE;
    int slot = m->order[(size_t)nItem] - 'a';
    m->order.erase(m->order.begin() + nItem);
    m->gen++;
    if (slot >= 0 && slot < 29) {
        m->slots[slot].used = false;
        m->slots[slot].data.clear();
        if (m->reg_key) {
            typedef LONG (WINAPI *rdv_t)(HANDLE, LPCWSTR);
            if (auto pDel = a32<rdv_t>("RegDeleteValueW")) {
                WCHAR name[2] = { (WCHAR)(u'a' + slot), 0 };
                pDel(m->reg_key, name);
            }
        }
    }
    if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
    else mru_write_order(m);
    return TRUE;
}

static WINAPI HRESULT tt_DllGetVersion_comctl32(void *pdvi)
{
    struct DLLVERSIONINFO_ { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; };
    struct DLLVERSIONINFO2_ { DLLVERSIONINFO_ info1; DWORD dwFlags; alignas(8) ULONGLONG ullVersion; };
    if (!pdvi || !tt_mem_readable(pdvi, sizeof(DWORD))) return E_INVALIDARG;
    DWORD cb = 0;
    memcpy(&cb, pdvi, sizeof cb);
    if (cb != sizeof(DLLVERSIONINFO_) && cb != sizeof(DLLVERSIONINFO2_)) return E_INVALIDARG;
    if (!tt_mem_writable(pdvi, cb)) return E_INVALIDARG;

    /* Check whether the active activation context redirects comctl32.dll (v6 manifest) */
    bool v6 = false;
    typedef BOOL (WINAPI *facss_t)(DWORD, const void *, ULONG, LPCWSTR, void *);
    if (auto pFind = (facss_t)tt_builtin_lookup("kernel32", "FindActCtxSectionStringW")) {
        struct { ULONG cbSize; DWORD pad[31]; } kd = {};
        kd.cbSize = sizeof kd;
        DWORD saved = tt_get_last_error();
        v6 = pFind(0, nullptr, 2 /* ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION */, (LPCWSTR)u"comctl32.dll", &kd) != 0;
        tt_set_last_error(saved);
    }

    DLLVERSIONINFO2_ out = {};
    out.info1.cbSize = cb;
    out.info1.dwMajorVersion = v6 ? 6 : 5;
    out.info1.dwMinorVersion = v6 ? 10 : 82;
    out.info1.dwBuildNumber = 19041;
    out.info1.dwPlatformID = 2 /* DLLVER_PLATFORM_NT */;
    out.dwFlags = 0;
    out.ullVersion = ((ULONGLONG)out.info1.dwMajorVersion << 48) | ((ULONGLONG)out.info1.dwMinorVersion << 32)
                   | ((ULONGLONG)out.info1.dwBuildNumber << 16) | 1ULL;
    memcpy(pdvi, &out, cb);
    return S_OK;
}

static WINAPI BOOL tt_FlatSB_GetScrollPropPtr(HWND h, UINT index, INT_PTR *pValue)
{
    if (!pValue || !tt_mem_writable(pValue, sizeof(INT_PTR))) return FALSE;
    typedef BOOL (WINAPI *gsp_t)(HWND, UINT, int *);
    static void *s_gsp;
    auto pGsp = (gsp_t)tt_cached_builtin(&s_gsp, "comctl32", "FlatSB_GetScrollProp");
    if (!pGsp) return FALSE;
    int v = 0;
    if (!pGsp(h, index, &v)) return FALSE;
    *pValue = (index == 0x0800u /* WSB_PROP_PALETTE */) ? (INT_PTR)(uintptr_t)(uint32_t)v : (INT_PTR)v;
    return TRUE;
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
    TT_X(ImageList_Merge), TT_X(ImageList_Read), TT_X(ImageList_ReadEx), TT_X(ImageList_Write), TT_X(ImageList_WriteEx),
    TT_X(ImageList_SetDragCursorImage), TT_X(ImageList_SetFilter), TT_X(ImageList_SetColorTable), { "#390", (void *)tt_ImageList_SetColorTable },
    TT_X(ImageList_CoCreateInstance), TT_X(HIMAGELIST_QueryInterface), TT_X(DrawShadowText),
    { "DllGetVersion", (void *)tt_DllGetVersion_comctl32 },
    TT_X(MenuHelp), { "#2", (void *)tt_MenuHelp },
    TT_X(ShowHideMenuCtl), { "#3", (void *)tt_ShowHideMenuCtl },
    TT_X(GetEffectiveClientRect), { "#4", (void *)tt_GetEffectiveClientRect },
    TT_X(MakeDragList), { "#13", (void *)tt_MakeDragList },
    TT_X(LBItemFromPt), { "#14", (void *)tt_LBItemFromPt },
    TT_X(DrawInsert), { "#15", (void *)tt_DrawInsert },
    TT_X(CreateMRUListA), { "#151", (void *)tt_CreateMRUListA },
    TT_X(FreeMRUList), { "#152", (void *)tt_FreeMRUList },
    TT_X(AddMRUStringA), { "#153", (void *)tt_AddMRUStringA },
    TT_X(EnumMRUListA), { "#154", (void *)tt_EnumMRUListA },
    TT_X(FindMRUStringA), { "#155", (void *)tt_FindMRUStringA },
    TT_X(DelMRUString), { "#156", (void *)tt_DelMRUString },
    { "#157", (void *)tt_CreateMRUListLazyA },
    TT_X(AddMRUData), { "#167", (void *)tt_AddMRUData },
    TT_X(FindMRUData), { "#169", (void *)tt_FindMRUData },
    TT_X(CreateMRUListW), { "#400", (void *)tt_CreateMRUListW },
    TT_X(AddMRUStringW), { "#401", (void *)tt_AddMRUStringW },
    TT_X(FindMRUStringW), { "#402", (void *)tt_FindMRUStringW },
    TT_X(EnumMRUListW), { "#403", (void *)tt_EnumMRUListW },
    { "#404", (void *)tt_CreateMRUListLazyW },
    TT_X(RegisterClassNameW), TT_X(FlatSB_GetScrollPropPtr),
    TT_X(_TrackMouseEvent), TT_X(LoadIconWithScaleDown), TT_X(LoadIconMetric), { "#380", (void *)tt_LoadIconMetric }, { "#381", (void *)tt_LoadIconWithScaleDown },
    TT_X(TaskDialogIndirect), TT_X(TaskDialog), { "#344", (void *)tt_TaskDialog }, { "#345", (void *)tt_TaskDialogIndirect })
