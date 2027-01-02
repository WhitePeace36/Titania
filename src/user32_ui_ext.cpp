/*
 * user32_ui_ext.cpp: additional user32.dll exports covering P3-2 core UI parity —
 * window animation/tiling/cascading/MDI/icon arrangement, BroadcastSystemMessage*,
 * DlgDirList/Select*, DrawCaption/DrawCaptionTemp/DrawMenuBarTemp/CalcMenuBar,
 * ExcludeUpdateRgn, GetAltTabInfo*, GetWindowWord/SetWindowWord, InternalGetWindowText/Icon,
 * PrivateExtractIcons*, Register/DeregisterShellHookWindow, SetSystemCursor, SetProcessDefaultLayout,
 * SetWindowCompositionAttribute, SetWindowsHook/UnhookWindowsHook, system timers, IME/WINNLS helpers,
 * and undocumented shell/desktop/hook/compat helpers.
 */
#include "user32_internal.h"
#include "util/box_vec.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/sid.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include "proclist.h"
#include <map>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <algorithm>
#include <cmath>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

typedef HANDLE HGDIOBJ;
typedef HANDLE HFONT;
#ifndef WS_CLIPSIBLINGS
#define WS_CLIPSIBLINGS 0x04000000u
#endif

DWORD g_proc_default_layout = 0;   /* SetProcessDefaultLayout; CreateWindowEx reads it (user32_window.cpp) */

namespace {

template <class F> F u_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}

pthread_mutex_t uext_lock = PTHREAD_MUTEX_INITIALIZER;
DWORD g_debug_error_level = 0;
HWND g_progman_hwnd = nullptr;
HWND g_taskman_hwnd = nullptr;
HWND g_shell_hwnd = nullptr;
HWND g_shell_lv_hwnd = nullptr;
std::unordered_map<int, HWND> g_shell_hwnds;   /* per-desktop shell window */
HWND g_logon_notify_hwnd = nullptr;
DWORD g_logon_pid = 0;
DWORD g_services_pid = 0;
std::unordered_set<HWND> g_shell_hooks;
std::unordered_map<HWND, HMENU> g_sys_menus;
std::unordered_map<DWORD, HCURSOR> g_sys_cursors;
std::unordered_map<HWND, bool> g_winnls_enabled;
std::unordered_map<HWND, std::unordered_map<DWORD, std::vector<uint8_t>>> g_comp_attrs;
struct legacy_hook_rec { int id; void *fn; HANDLE hhook; DWORD tid; };
std::vector<legacy_hook_rec> g_legacy_hooks;
bool g_user_api_hook_set = false;
std::vector<uint8_t> g_user_api_hook_bytes;
std::unordered_map<HWND, HWND> g_delegated_input;
size_t g_delegated_input_prune_at = 4096;
std::unordered_map<DWORD, DWORD> g_sys_thread_flags;
std::unordered_map<DWORD, int> g_msg_queue_size;
std::unordered_map<DWORD, DWORD> g_launch_fg_policy;
size_t g_launch_fg_policy_prune_at = 4096;
std::map<ULONG_PTR, std::vector<DWORD>> g_saved_sys_colors;
ULONG_PTR g_next_syscolor_handle = 1;
DWORD g_app_compat_flags = 0;
DWORD g_app_compat_flags2 = 0;
std::unordered_set<HWND> g_print_redirected;
std::unordered_set<HWND> g_intercept_windows;
std::unordered_set<DWORD> g_touchpad_threads;
std::unordered_set<HWND> g_touchpad_windows;
uint64_t g_workstation_lock_count = 0;
std::unordered_map<HANDLE, std::unordered_set<HWND>> g_job_hwnd_grants;
std::unordered_map<HANDLE, std::unordered_set<HANDLE>> g_job_other_grants;
struct winsta_user_rec { uint32_t luid_lo; int32_t luid_hi; std::vector<uint8_t> sid; };
std::unordered_map<std::u16string, winsta_user_rec> g_winsta_users;
uint32_t g_uext_hwnd_live = 0;
uint32_t g_uext_tid_live = 0;

WINAPI void uext_sync_hwnd_live_locked()
{
    uint32_t live = (!g_shell_hooks.empty() || !g_sys_menus.empty() || !g_winnls_enabled.empty() ||
                     !g_delegated_input.empty() || !g_print_redirected.empty() ||
                     !g_intercept_windows.empty() || !g_touchpad_windows.empty() ||
                     !g_comp_attrs.empty() || !g_job_hwnd_grants.empty() || g_progman_hwnd || g_taskman_hwnd ||
                     g_shell_hwnd || !g_shell_hwnds.empty() || g_shell_lv_hwnd ||
                     g_logon_notify_hwnd) ? 1u : 0u;
    __atomic_store_n(&g_uext_hwnd_live, live, __ATOMIC_RELEASE);
}

WINAPI void uext_sync_tid_live_locked()
{
    uint32_t live = (!g_sys_thread_flags.empty() || !g_msg_queue_size.empty() ||
                     !g_touchpad_threads.empty() || !g_legacy_hooks.empty()) ? 1u : 0u;
    __atomic_store_n(&g_uext_tid_live, live, __ATOMIC_RELEASE);
}

void uext_erase_legacy_hooks_tid_locked(DWORD tid)
{
    g_legacy_hooks.erase(
        std::remove_if(g_legacy_hooks.begin(), g_legacy_hooks.end(),
            [tid](const legacy_hook_rec &r) { return r.tid == tid; }),
        g_legacy_hooks.end());
}

void uext_prune_dead_legacy_hooks_locked()
{
    uint32_t mask = __atomic_load_n(&tt_user32::hook_mask, __ATOMIC_ACQUIRE);
    g_legacy_hooks.erase(
        std::remove_if(g_legacy_hooks.begin(), g_legacy_hooks.end(),
            [mask](const legacy_hook_rec &r) {
                return r.id < tt_user32::WH_MSGFILTER_ || r.id > tt_user32::WH_MOUSE_LL_ ||
                       !(mask & tt_user32::HOOK_BIT(r.id));
            }),
        g_legacy_hooks.end());
}

extern "C" void tt_user32_ui_ext_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_uext_hwnd_live, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(uext_lock);
    g_shell_hooks.erase(h);
    g_sys_menus.erase(h);
    g_winnls_enabled.erase(h);
    g_delegated_input.erase(h);
    for (auto it = g_delegated_input.begin(); it != g_delegated_input.end(); )
        it = (it->second == h) ? g_delegated_input.erase(it) : std::next(it);
    g_print_redirected.erase(h);
    g_intercept_windows.erase(h);
    g_touchpad_windows.erase(h);
    g_comp_attrs.erase(h);
    for (auto it = g_job_hwnd_grants.begin(); it != g_job_hwnd_grants.end(); ) {
        it->second.erase(h);
        it = it->second.empty() ? g_job_hwnd_grants.erase(it) : std::next(it);
    }
    if (g_progman_hwnd == h) g_progman_hwnd = nullptr;
    if (g_taskman_hwnd == h) g_taskman_hwnd = nullptr;
    if (g_shell_hwnd == h) g_shell_hwnd = nullptr;
    for (auto it = g_shell_hwnds.begin(); it != g_shell_hwnds.end(); )
        it = (it->second == h) ? g_shell_hwnds.erase(it) : std::next(it);
    if (g_shell_lv_hwnd == h) g_shell_lv_hwnd = nullptr;
    if (g_logon_notify_hwnd == h) g_logon_notify_hwnd = nullptr;
    uext_sync_hwnd_live_locked();
}
/* UnhookWindowsHookEx took a hook off: its record goes too, or records of removed hooks could push a live one out at the cap */
extern "C" WINAPI void tt_user32_ui_ext_hook_removed(HANDLE hh)
{
    if (!__atomic_load_n(&g_uext_tid_live, __ATOMIC_ACQUIRE)) return;
    tt::ScopedLock l(uext_lock);
    g_legacy_hooks.erase(std::remove_if(g_legacy_hooks.begin(), g_legacy_hooks.end(), [hh](const legacy_hook_rec &r) { return r.hhook == hh; }),
                         g_legacy_hooks.end());
    uext_sync_tid_live_locked();
}
extern "C" void tt_user32_ui_ext_thread_exit(DWORD tid)
{
    if (!tid || !__atomic_load_n(&g_uext_tid_live, __ATOMIC_ACQUIRE)) return;
    tid = tt_win_id(tid);   /* (kept as GetCurrentThreadId gives it) */
    tt::SysvScopedLock l(uext_lock);
    g_sys_thread_flags.erase(tid);
    g_msg_queue_size.erase(tid);
    g_touchpad_threads.erase(tid);
    uext_erase_legacy_hooks_tid_locked(tid);
    uext_sync_tid_live_locked();
}
DWORD g_max_touchpad_sensitivity = 0;
int32_t g_imm_entry_table_init = 0;
HINSTANCE g_user32_hinst = nullptr;
const void *g_wow_handlers = nullptr;
UINT g_last_signal_code = 0;
DWORD g_last_signal_id = 0;

std::u16string acp_to_u16(const char *s)
{
    if (!s || !s[0]) return u"";
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return u"";
    std::u16string out((const char16_t *)w);
    free(w);
    return out;
}

std::string u16_to_acp(const std::u16string &s)
{
    if (s.empty()) return "";
    char *a = tt_w2acp((const WCHAR *)s.c_str(), (int)s.size());
    if (!a) return "";
    std::string out(a);
    free(a);
    return out;
}

bool copy_wstr_trunc(LPWSTR dst, int cch, const std::u16string &s)
{
    if (!dst || cch <= 0) return false;
    size_t n = std::min(s.size(), (size_t)(cch - 1));
    WCHAR nul = 0;
    if (!tt_mem_writable(dst, (n + 1) * sizeof(WCHAR))) return false;
    if (n && !tt_poke_copy(dst, s.data(), n * sizeof(WCHAR))) return false;
    return tt_poke_copy(dst + n, &nul, sizeof(WCHAR));
}

bool copy_astr_trunc(LPSTR dst, int cch, const std::string &s)
{
    if (!dst || cch <= 0) return false;
    size_t n = std::min(s.size(), (size_t)(cch - 1));
    char nul = 0;
    if (!tt_mem_writable(dst, n + 1)) return false;
    if (n && !tt_poke_copy(dst, s.data(), n)) return false;
    return tt_poke_copy(dst + n, &nul, 1);
}

} // namespace

/* ---- Window animation, popup query, iconic arrangement, cascade/tile ---- */

static WINAPI BOOL tt_AnimateWindow(HWND hwnd, DWORD dwTime, DWORD dwFlags)
{
    (void)dwTime;
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    typedef BOOL (WINAPI *ir_t)(HWND, const RECT *, BOOL);
    static void *s1, *s2;
    auto pSw = u_fn<sw_t>(&s1, "user32", "ShowWindow");
    auto pIr = u_fn<ir_t>(&s2, "user32", "InvalidateRect");
    if (!pSw) return FALSE;
    if (dwFlags & 0x00010000u /* AW_HIDE */) {
        pSw(hwnd, SW_HIDE);
    } else {
        pSw(hwnd, (dwFlags & 0x00020000u /* AW_ACTIVATE */) ? SW_SHOWNORMAL : 4 /* SW_SHOWNOACTIVATE */);
        if (pIr) {
            tt_window *aw = tt_window_get(hwnd);
            if (aw && !tt_window_is_unredirected_layered(aw)) pIr(hwnd, nullptr, TRUE);
        }
    }
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_AnyPopup(void)
{
    typedef BOOL (WINAPI *ew_t)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    static void *slot_;
    auto pEw = u_fn<ew_t>(&slot_, "user32", "EnumWindows");
    if (!pEw) return FALSE;
    BOOL found = FALSE;
    pEw([](HWND h, LPARAM lp) WINAPI -> BOOL {
        tt_window *w = tt_window_get(h);
        if (w && w->visible && w->owner) {
            *(BOOL *)lp = TRUE;
            return FALSE;
        }
        return TRUE;
    }, (LPARAM)&found);
    return found;
}

/* w is a child of parent; a top-level window (parent NULL) is the desktop's */
static bool arrange_parent_is(const tt_window *w, HWND parent)
{
    HWND desk = tt_user32::tt_GetDesktopWindow();
    return parent == desk ? (!w->parent || w->parent == desk) && !w->message_only : w->parent == parent;
}

/* minimized children from the corner and in the direction SPI_GETMINIMIZEDMETRICS names, top of the
 * Z order first (a minimized window went to its bottom); returns how many it placed (user32:win:13437) */
static WINAPI UINT tt_ArrangeIconicWindows(HWND hWnd)
{
    typedef HWND (WINAPI *gdw_t)(void);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *ecw_t)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef int (WINAPI *gsm_t)(int);
    typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
    static void *s1, *s2, *s3, *s4, *s5, *s6;
    auto pGdw = u_fn<gdw_t>(&s1, "user32", "GetDesktopWindow");
    auto pGcr = u_fn<gcr_t>(&s2, "user32", "GetClientRect");
    auto pEcw = u_fn<ecw_t>(&s3, "user32", "EnumChildWindows");
    auto pSwp = u_fn<swp_t>(&s4, "user32", "SetWindowPos");
    auto pGsm = u_fn<gsm_t>(&s5, "user32", "GetSystemMetrics");
    auto pSpi = u_fn<spi_t>(&s6, "user32", "SystemParametersInfoW");
    if (!hWnd || (!tt_window_get(hWnd) && (!pGdw || hWnd != pGdw()))) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!pGcr || !pEcw || !pSwp || !pGsm) return 0;
    tt::BoxVec<HWND> list;
    if (!list.v) return 0;
    struct collect_t { HWND parent; std::vector<HWND> *list; } col{ hWnd, list.v };
    pEcw(hWnd, [](HWND child, LPARAM lp) WINAPI -> BOOL {
        auto *c = (collect_t *)lp;
        tt_window *w = tt_window_get(child);
        if (w && arrange_parent_is(w, c->parent) && w->visible && w->minimized &&
            tt::try_vec_grow(*c->list, c->list->size() + 1))
            c->list->push_back(child);
        return TRUE;
    }, (LPARAM)&col);
    if (list.v->empty()) return 0;
    struct { UINT cb; int w, hgap, vgap, arrange; } mm = { sizeof mm, 0, 0, 0, 0 };
    if (!pSpi || !pSpi(0x2B /* SPI_GETMINIMIZEDMETRICS */, sizeof mm, &mm, 0)) mm = { sizeof mm, 0, 0, 0, 0 };
    RECT cr = {};
    pGcr(hWnd, &cr);
    int cx = pGsm(57 /* SM_CXMINIMIZED */), cy = pGsm(58 /* SM_CYMINIMIZED */);
    bool right = mm.arrange & 1 /* ARW_*RIGHT */, top = mm.arrange & 2 /* ARW_TOP* */, vert = mm.arrange & 4 /* ARW_UP/DOWN */;
    int dx = right ? -(cx + mm.hgap) : cx + mm.hgap, dy = top ? cy + mm.vgap : -(cy + mm.vgap);
    int x0 = right ? cr.right - mm.hgap - cx : cr.left + mm.hgap, y0 = top ? cr.top + mm.vgap : cr.bottom - mm.vgap - cy;
    int x = x0, y = y0;
    for (HWND h : *list.v) {
        if (!vert && (x < cr.left || x + cx > cr.right)) { x = x0; y += dy; }
        if (vert && (y < cr.top || y + cy > cr.bottom)) { y = y0; x += dx; }
        pSwp(h, nullptr, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE);
        if (vert) y += dy; else x += dx;
    }
    return (UINT)list.v->size();
}

namespace {
/* the children Cascade/TileWindows move: the parent's own, visible, with a whole caption, enabled with
 * MDITILE_SKIPDISABLED, not minimized; top of the Z order first (user32:win:14300, 14494) */
void collect_arrange_kids(HWND parent, UINT wHow, UINT cKids, const HWND *lpKids, std::vector<HWND> &res)
{
    auto take = [&](HWND h) {
        tt_window *w = tt_window_get(h);
        if (!w || !arrange_parent_is(w, parent) || !w->visible || w->minimized || (w->style & WS_CAPTION) != WS_CAPTION) return;
        if ((wHow & 2 /* MDITILE_SKIPDISABLED */) && !w->enabled) return;
        if (tt::try_vec_grow(res, res.size() + 1)) res.push_back(h);
    };
    if (lpKids && cKids > 0) {
        size_t bytes = 0;
        if ((size_t)cKids > SIZE_MAX / sizeof(HWND)) return;
        bytes = (size_t)cKids * sizeof(HWND);
        if (!tt_mem_readable(lpKids, bytes)) return;
        std::vector<HWND> kids;
        if (!tt::try_vec_grow(kids, cKids)) return;
        kids.resize(cKids);
        if (!tt_peek_copy(kids.data(), lpKids, bytes)) return;   /* one snapshot of the caller's array */
        for (HWND h : kids) take(h);
        return;
    }
    typedef BOOL (WINAPI *ecw_t)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    static void *slot_;
    auto pEcw = u_fn<ecw_t>(&slot_, "user32", "EnumChildWindows");
    if (!pEcw) return;
    std::vector<HWND> all;
    pEcw(parent, [](HWND h, LPARAM lp) WINAPI -> BOOL {
        auto *v = (std::vector<HWND> *)lp;
        if (tt::try_vec_grow(*v, v->size() + 1)) v->push_back(h);
        return TRUE;
    }, (LPARAM)&all);
    for (HWND h : all) take(h);
}
WINAPI bool arrange_target(HWND &parent, const RECT *lpRect, RECT *rc)
{
    typedef HWND (WINAPI *gdw_t)(void);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    static void *s1, *s2;
    auto pGdw = u_fn<gdw_t>(&s1, "user32", "GetDesktopWindow");
    auto pGcr = u_fn<gcr_t>(&s2, "user32", "GetClientRect");
    HWND desk = pGdw ? pGdw() : nullptr;
    if (!parent) parent = desk;
    else if (parent != desk && !tt_window_get(parent)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    *rc = { 0, 0, 800, 600 };
    if (lpRect && tt_mem_readable(lpRect, sizeof(RECT))) *rc = *lpRect;
    else if (pGcr) pGcr(parent, rc);
    return true;
}
/* a window without a sizing border keeps its size */
UINT arrange_size_flags(HWND h) { tt_window *w = tt_window_get(h); return w && !(w->style & WS_THICKFRAME) ? SWP_NOSIZE : 0; }
} // namespace

/* bottom of the Z order at the corner, each next one a caption plus a dialog frame further, back to the
 * edge when the cascade size would cross it (user32:win:14300) */
static WINAPI WORD tt_CascadeWindows(HWND hwndParent, UINT wHow, const RECT *lpRect, UINT cKids, const HWND *lpKids)
{
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef int (WINAPI *gsm_t)(int);
    static void *s3, *s4;
    auto pSwp = u_fn<swp_t>(&s3, "user32", "SetWindowPos");
    auto pGsm = u_fn<gsm_t>(&s4, "user32", "GetSystemMetrics");
    RECT rc;
    if (!arrange_target(hwndParent, lpRect, &rc)) return 0;
    tt::BoxVec<HWND> kids;
    if (!kids.v) return 0;
    collect_arrange_kids(hwndParent, wHow, cKids, lpKids, *kids.v);
    if (kids.v->empty() || !pSwp || !pGsm) return 0;
    int step = pGsm(4 /* SM_CYCAPTION */) + pGsm(8 /* SM_CYDLGFRAME */);
    int ww = std::max<int>(100, (rc.right - rc.left) * 3 / 4), wh = std::max<int>(100, (rc.bottom - rc.top) * 3 / 4);
    int x = rc.left, y = rc.top;
    for (auto it = kids.v->rbegin(); it != kids.v->rend(); ++it) {
        pSwp(*it, nullptr, x, y, ww, wh, SWP_NOZORDER | SWP_NOACTIVATE | arrange_size_flags(*it));
        x += step; y += step;
        if (x + ww > rc.right) x = rc.left;
        if (y + wh > rc.bottom) y = rc.top;
    }
    return (WORD)kids.v->size();
}

/* columns filled top to bottom, top of the Z order first: floor(sqrt(n)) columns (MDITILE_HORIZONTAL) or
 * that many rows; the last n % columns columns get one more (user32:win:14494, 14535, 14584) */
static WINAPI WORD tt_TileWindows(HWND hwndParent, UINT wHow, const RECT *lpRect, UINT cKids, const HWND *lpKids)
{
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    static void *s3;
    auto pSwp = u_fn<swp_t>(&s3, "user32", "SetWindowPos");
    RECT rc;
    if (!arrange_target(hwndParent, lpRect, &rc)) return 0;
    tt::BoxVec<HWND> kids;
    if (!kids.v) return 0;
    collect_arrange_kids(hwndParent, wHow, cKids, lpKids, *kids.v);
    if (kids.v->empty() || !pSwp) return 0;
    int n = (int)kids.v->size(), k = std::max(1, (int)std::sqrt((double)n));
    while ((k + 1) * (k + 1) <= n) k++;
    while (k * k > n) k--;
    int cols = (wHow & 1 /* MDITILE_HORIZONTAL */) ? k : n / k, base = n / cols, extra = n % cols;
    int cw = (rc.right - rc.left) / cols, i = 0;
    for (int c = 0; c < cols; c++) {
        int rows = base + (c >= cols - extra ? 1 : 0), ch = (rc.bottom - rc.top) / rows;
        for (int r = 0; r < rows; r++, i++)
            pSwp((*kids.v)[i], nullptr, rc.left + c * cw, rc.top + r * ch, cw, ch, SWP_NOZORDER | SWP_NOACTIVATE | arrange_size_flags((*kids.v)[i]));
    }
    return (WORD)n;
}

static WINAPI WORD tt_CascadeChildWindows(HWND parent, UINT action)
{
    return tt_CascadeWindows(parent, action, nullptr, 0, nullptr);
}

static WINAPI WORD tt_TileChildWindows(HWND parent, UINT action)
{
    return tt_TileWindows(parent, action, nullptr, 0, nullptr);
}

/* ---- BroadcastSystemMessage* ---- */

namespace {
struct BSMINFO_ {
    UINT cbSize;
    HANDLE hdesk;
    HWND hwnd;
    struct { DWORD LowPart; LONG HighPart; } luid;
};

WINAPI LONG broadcast_sys_msg(DWORD flags, DWORD *lpInfo, UINT msg, WPARAM wp, LPARAM lp, BSMINFO_ *pbsm, bool wide)
{
    if (flags & ~0x000007FFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (pbsm) {
        if (!tt_mem_writable(pbsm, sizeof(BSMINFO_)) || pbsm->cbSize != sizeof(BSMINFO_)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return -1;
        }
        pbsm->hdesk = nullptr;
        pbsm->hwnd = nullptr;
    }
    if (lpInfo && !tt_mem_writable(lpInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    DWORD recips = lpInfo ? *lpInfo : 0x00000008u /* BSM_APPLICATIONS */;
    if (flags & 0x00000001u /* BSF_QUERY */) flags &= ~0x00000010u /* BSF_POSTMESSAGE */;
    typedef BOOL (WINAPI *ew_t)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    typedef BOOL (WINAPI *pm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LRESULT (WINAPI *smt_t)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    typedef DWORD (WINAPI *wtp_t)(HWND, DWORD *);
    typedef DWORD (WINAPI *gcp_t)(void);
    static void *s1, *s2, *s3, *s4, *s5, *s6, *s7, *s8, *s9, *s10, *s11;
    auto pEw = u_fn<ew_t>(&s1, "user32", "EnumWindows");
    auto pPm = wide ? u_fn<pm_t>(&s2, "user32", "PostMessageW") : u_fn<pm_t>(&s3, "user32", "PostMessageA");
    auto pSm = wide ? u_fn<sm_t>(&s4, "user32", "SendMessageW") : u_fn<sm_t>(&s5, "user32", "SendMessageA");
    auto pSnm = wide ? u_fn<pm_t>(&s6, "user32", "SendNotifyMessageW") : u_fn<pm_t>(&s7, "user32", "SendNotifyMessageA");
    auto pSmt = wide ? u_fn<smt_t>(&s8, "user32", "SendMessageTimeoutW") : u_fn<smt_t>(&s9, "user32", "SendMessageTimeoutA");
    auto pWtp = u_fn<wtp_t>(&s10, "user32", "GetWindowThreadProcessId");
    auto pGcp = u_fn<gcp_t>(&s11, "kernel32", "GetCurrentProcessId");
    if (!pEw || !pPm || !pSm) return 1;
    if (recips == 0) recips = 0x00000008u; /* BSM_APPLICATIONS */
    DWORD self_pid = (flags & 0x00000002u /* BSF_IGNORECURRENTTASK */) && pGcp ? pGcp() : 0;
    tt::BoxVec<HWND> wins;
    if (!wins.v) return 0;
    pEw([](HWND h, LPARAM l) WINAPI -> BOOL {
        auto *v = (std::vector<HWND> *)l;
        if (tt::try_vec_grow(*v, v->size() + 1)) v->push_back(h);
        return TRUE;
    }, (LPARAM)wins.v);
    for (HWND h : *wins.v) {
        if ((flags & 0x00000002u /* BSF_IGNORECURRENTTASK */) && pWtp) {
            DWORD pid = 0;
            pWtp(h, &pid);
            if (pid == self_pid) continue;
        }
        if (flags & 0x00000010u /* BSF_POSTMESSAGE */) {
            pPm(h, msg, wp, lp);
        } else if (flags & 0x00000008u /* BSF_NOHANG */) {
            if (flags & 0x00000001u /* BSF_QUERY */) {
                if (pSmt) {
                    tt::GuestScratch<DWORD_PTR> r_buf;
                    if (r_buf) {
                        *r_buf.get() = 0;
                        tt::UnwindUndo r_undo(r_buf.heap ? (void *)r_buf.get() : nullptr, [](void *p) { tt_heap_free(p); });
                        LRESULT ok = pSmt(h, msg, wp, lp, 0x0002u /* SMTO_ABORTIFHUNG */, 500, r_buf.get());
                        r_undo.end();
                        if (ok && *r_buf.get() == 0x424D5144 /* BROADCAST_QUERY_DENY */) {
                            if (pbsm) tt_poke(&pbsm->hwnd, h);
                            return 0;
                        }
                    }
                }
            } else if (pSnm) {
                if (!pSnm(h, msg, wp, lp) && tt_get_last_error() == 1159 /* ERROR_MESSAGE_SYNC_ONLY */ && pSmt) {
                    pSmt(h, msg, wp, lp, 0x0002u /* SMTO_ABORTIFHUNG */, 500, nullptr);
                }
            } else {
                pPm(h, msg, wp, lp);
            }
        } else {
            LRESULT r = pSm(h, msg, wp, lp);
            if ((flags & 0x00000001u /* BSF_QUERY */) && r == 0x424D5144 /* BROADCAST_QUERY_DENY */) {
                if (pbsm) tt_poke(&pbsm->hwnd, h);
                return 0;
            }
        }
    }
    if (lpInfo) tt_poke(lpInfo, recips);
    return 1;
}
} // namespace

static WINAPI LONG tt_BroadcastSystemMessageExW(DWORD flags, DWORD *lpInfo, UINT msg, WPARAM wp, LPARAM lp, void *pbsm)
{
    return broadcast_sys_msg(flags, lpInfo, msg, wp, lp, (BSMINFO_ *)pbsm, true);
}
static WINAPI LONG tt_BroadcastSystemMessageExA(DWORD flags, DWORD *lpInfo, UINT msg, WPARAM wp, LPARAM lp, void *pbsm)
{
    return broadcast_sys_msg(flags, lpInfo, msg, wp, lp, (BSMINFO_ *)pbsm, false);
}
static WINAPI LONG tt_BroadcastSystemMessageW(DWORD flags, DWORD *lpInfo, UINT msg, WPARAM wp, LPARAM lp)
{
    return broadcast_sys_msg(flags, lpInfo, msg, wp, lp, nullptr, true);
}
static WINAPI LONG tt_BroadcastSystemMessageA(DWORD flags, DWORD *lpInfo, UINT msg, WPARAM wp, LPARAM lp)
{
    return broadcast_sys_msg(flags, lpInfo, msg, wp, lp, nullptr, false);
}

/* ---- CreateMDIWindowA/W ---- */

static WINAPI HWND tt_CreateMDIWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle,
                                        int X, int Y, int nWidth, int nHeight, HWND hWndParent, HINSTANCE hInstance, LPARAM lParam)
{
    typedef HWND (WINAPI *cw_t)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    static void *slot_;
    auto pCw = u_fn<cw_t>(&slot_, "user32", "CreateWindowExW");
    if (!pCw) return nullptr;
    return pCw(0x00000040u /* WS_EX_MDICHILD */, lpClassName, lpWindowName, dwStyle, X, Y, nWidth, nHeight, hWndParent, nullptr, hInstance, (void *)lParam);
}

static WINAPI HWND tt_CreateMDIWindowA(LPCSTR lpClassName, LPCSTR lpWindowName, DWORD dwStyle,
                                        int X, int Y, int nWidth, int nHeight, HWND hWndParent, HINSTANCE hInstance, LPARAM lParam)
{
    typedef HWND (WINAPI *cw_t)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    static void *slot_;
    auto pCw = u_fn<cw_t>(&slot_, "user32", "CreateWindowExA");
    if (!pCw) return nullptr;
    return pCw(0x00000040u /* WS_EX_MDICHILD */, lpClassName, lpWindowName, dwStyle, X, Y, nWidth, nHeight, hWndParent, nullptr, hInstance, (void *)lParam);
}

/* ---- Shell hook registration ---- */

static WINAPI BOOL tt_RegisterShellHookWindow(HWND hwnd)
{
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock l(uext_lock);
    if (g_shell_hooks.find(hwnd) == g_shell_hooks.end()) {
        if (!tt::try_hash_insert_probe(g_shell_hooks)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_shell_hooks.insert(hwnd);
    }
    uext_sync_hwnd_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_DeregisterShellHookWindow(HWND hwnd)
{
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock l(uext_lock);
    BOOL ok = g_shell_hooks.erase(hwnd) ? TRUE : FALSE;
    uext_sync_hwnd_live_locked();
    return ok;
}

/* ---- DlgDirList* and DlgDirSelect* ---- */

namespace {
struct DlgBoxU16 {
    std::u16string *s;
    tt::UnwindUndo u;
    __attribute__((always_inline)) DlgBoxU16() : s(new (std::nothrow) std::u16string()),
        u(s, [](void *p) { delete static_cast<std::u16string *>(p); }) {}
    __attribute__((always_inline)) ~DlgBoxU16() { u.end(); delete s; }
    DlgBoxU16(const DlgBoxU16 &) = delete;
    DlgBoxU16 &operator=(const DlgBoxU16 &) = delete;
};

int dlg_dir_list_impl(HWND hDlg, std::u16string &spec, int nIDList, int nIDStatic, UINT uFileType, bool combo)
{
    typedef BOOL (WINAPI *scd_t)(LPCWSTR);
    typedef DWORD (WINAPI *gcd_t)(DWORD, LPWSTR);
    typedef DWORD (WINAPI *gfa_t)(LPCWSTR);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *sdit_t)(HWND, int, LPCWSTR);
    static void *s1, *s2, *s3, *s7, *s8, *s9;
    auto pScd = u_fn<scd_t>(&s1, "kernel32", "SetCurrentDirectoryW");
    auto pGcd = u_fn<gcd_t>(&s2, "kernel32", "GetCurrentDirectoryW");
    auto pGfa = u_fn<gfa_t>(&s3, "kernel32", "GetFileAttributesW");
    auto pGdi = u_fn<gdi_t>(&s7, "user32", "GetDlgItem");
    auto pSm  = u_fn<sm_t>(&s8, "user32", "SendMessageW");
    auto pSdit = u_fn<sdit_t>(&s9, "user32", "SetDlgItemTextW");
    if (!tt_window_get(hDlg) || !pGdi || !pSm) return 0;

    DlgBoxU16 wild_box;
    if (!wild_box.s) return 0;
    std::u16string &wild = *wild_box.s;
    wild = u"*";
    if (!spec.empty()) {
        /* Uppercase path spec as Windows DlgDirList does */
        for (char16_t &ch : spec) if (ch >= u'a' && ch <= u'z') ch = (char16_t)(ch - 32);
        bool has_wild = spec.find_first_of(u"*?") != std::u16string::npos;
        if (!has_wild && pGfa) {
            DWORD fa = pGfa((LPCWSTR)spec.c_str());
            if (fa != 0xFFFFFFFFu && (fa & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */)) {
                if (pScd && !pScd((LPCWSTR)spec.c_str())) return 0;
                wild = u"*";
                spec = wild;
                goto dir_done;
            }
            tt_set_last_error(1417 /* ERROR_NO_WILDCARD_CHARACTERS */);
            return 0;
        }
        size_t sep = spec.find_last_of(u"\\/:");
        if (sep != std::u16string::npos) {
            std::u16string dir = spec.substr(0, sep + 1);
            std::u16string tail = spec.substr(sep + 1);
            if (pScd && !dir.empty()) {
                if (!pScd((LPCWSTR)dir.c_str())) return 0;
            }
            wild = tail.empty() ? u"*" : tail;
            spec = wild;
        } else {
            wild = spec;
        }
    }
dir_done:
    if (nIDStatic && pGcd && pSdit) {
        WCHAR cwd[260] = {};
        if (pGcd(260, cwd)) pSdit(hDlg, nIDStatic, cwd);
    }
    if (!nIDList) return 1;
    HWND ctl = pGdi(hDlg, nIDList);
    if (!ctl) return 0;

    UINT msg_reset = combo ? 0x014B /* CB_RESETCONTENT */ : 0x0184 /* LB_RESETCONTENT */;
    UINT msg_dir   = combo ? 0x0145 /* CB_DIR */          : 0x018D /* LB_DIR */;
    pSm(ctl, msg_reset, 0, 0);

    /* On Windows XP+, DDL_DRIVES alone (without DDL_DIRECTORY) implies DDL_EXCLUSIVE */
    UINT ft = uFileType;
    if ((ft & 0x4000u) && !(ft & 0x0010u) && !(ft & 0x0027u)) ft |= 0x8000u;

    /* Populate files matching wildcard (unless exclusive without file bits) */
    bool excl = (ft & 0x8000u) != 0;
    UINT file_bits = ft & 0x0027u;
    if (!excl || file_bits) {
        pSm(ctl, msg_dir, (WPARAM)(ft & ~(0x0010u | 0x4000u)), (LPARAM)wild.c_str());
    }
    /* Directories and drives always use "*" regardless of file wildcard */
    if (ft & 0x0010u) {
        pSm(ctl, msg_dir, (WPARAM)(0x0010u | 0x8000u | (ft & 0x0006u)), (LPARAM)u"*");
    }
    if (ft & 0x4000u) {
        pSm(ctl, msg_dir, (WPARAM)(0x4000u | 0x8000u), (LPARAM)u"*");
    }
    return 1;
}

BOOL dlg_dir_select_impl(HWND hDlg, std::u16string &out, int idCtl, bool combo)
{
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *s1, *s2;
    auto pGdi = u_fn<gdi_t>(&s1, "user32", "GetDlgItem");
    auto pSm  = u_fn<sm_t>(&s2, "user32", "SendMessageW");
    if (!tt_window_get(hDlg) || !pGdi || !pSm) return FALSE;
    HWND ctl = pGdi(hDlg, idCtl);
    if (!ctl) return FALSE;
    UINT msg_sel = combo ? 0x0147 /* CB_GETCURSEL */ : 0x0188 /* LB_GETCURSEL */;
    UINT msg_len = combo ? 0x0149 /* CB_GETLBTEXTLEN */ : 0x018A /* LB_GETTEXTLEN */;
    UINT msg_txt = combo ? 0x0148 /* CB_GETLBTEXT */ : 0x0189 /* LB_GETTEXT */;
    LRESULT idx = pSm(ctl, msg_sel, 0, 0);
    if (idx < 0) return FALSE;
    LRESULT len = pSm(ctl, msg_len, (WPARAM)idx, 0);
    if (len < 0) return FALSE;
    size_t need_chars = 0, need = 0;
    if (!tt::checked_add((size_t)len, (size_t)1u, &need_chars) ||
        !tt::checked_mul(need_chars, sizeof(WCHAR), &need)) return FALSE;
    size_t alloc_sz = need < tt::ItemText::SMALL ? tt::ItemText::SMALL : need;
    void *gbuf = tt_heap_alloc(alloc_sz, true);
    if (!gbuf) return FALSE;
    tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
    if (pSm(ctl, msg_txt, (WPARAM)idx, (LPARAM)gbuf) < 0) { gbuf_undo.end(); tt_heap_free(gbuf); return FALSE; }
    ((WCHAR *)gbuf)[(size_t)len] = 0;
    if (!tt::try_alloc_probe(need)) { gbuf_undo.end(); tt_heap_free(gbuf); return FALSE; }
    std::u16string s((const char16_t *)gbuf);
    gbuf_undo.end();
    tt_heap_free(gbuf);
    if (s.size() >= 2 && s.front() == u'[' && s.back() == u']') {
        std::u16string inner = s.substr(1, s.size() - 2);
        if (inner.size() == 3 && inner[0] == u'-' && inner[2] == u'-') {
            out = std::u16string(1, inner[1]) + u":";
        } else {
            out = inner + u"\\";
        }
        return TRUE;
    }
    out = s;
    return FALSE;
}
} // namespace

static WINAPI int tt_DlgDirListW(HWND hDlg, LPWSTR lpPathSpec, int nIDListBox, int nIDStaticPath, UINT uFileType)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    DlgBoxU16 sp_box;
    if (!sp_box.s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string &sp = *sp_box.s;
    if (lpPathSpec && !tt_read_guest_wstr(lpPathSpec, sp)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    size_t orig_len = sp.size();
    int r = dlg_dir_list_impl(hDlg, sp, nIDListBox, nIDStaticPath, uFileType, false);
    if (r && lpPathSpec) {
        int cap = (int)(std::min(orig_len, (size_t)INT_MAX - 1) + 1);
        copy_wstr_trunc(lpPathSpec, cap, sp);
    }
    return r;
}
static WINAPI int tt_DlgDirListA(HWND hDlg, LPSTR lpPathSpec, int nIDListBox, int nIDStaticPath, UINT uFileType)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    DlgBoxU16 sp_box;
    if (!sp_box.s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string &sp = *sp_box.s;
    size_t orig_len = 0;
    if (lpPathSpec) {
        std::string raw;
        if (!tt_read_guest_astr(lpPathSpec, raw)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        orig_len = raw.size();
        if (!raw.empty()) sp = acp_to_u16(raw.c_str());
    }
    int r = dlg_dir_list_impl(hDlg, sp, nIDListBox, nIDStaticPath, uFileType, false);
    if (r && lpPathSpec) {
        std::string a = u16_to_acp(sp);
        int cap = (int)(std::min(orig_len, (size_t)INT_MAX - 1) + 1);
        copy_astr_trunc(lpPathSpec, cap, a);
    }
    return r;
}
static WINAPI int tt_DlgDirListComboBoxW(HWND hDlg, LPWSTR lpPathSpec, int nIDComboBox, int nIDStaticPath, UINT uFileType)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    DlgBoxU16 sp_box;
    if (!sp_box.s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string &sp = *sp_box.s;
    if (lpPathSpec && !tt_read_guest_wstr(lpPathSpec, sp)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    size_t orig_len = sp.size();
    int r = dlg_dir_list_impl(hDlg, sp, nIDComboBox, nIDStaticPath, uFileType, true);
    if (r && lpPathSpec) {
        int cap = (int)(std::min(orig_len, (size_t)INT_MAX - 1) + 1);
        copy_wstr_trunc(lpPathSpec, cap, sp);
    }
    return r;
}
static WINAPI int tt_DlgDirListComboBoxA(HWND hDlg, LPSTR lpPathSpec, int nIDComboBox, int nIDStaticPath, UINT uFileType)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    DlgBoxU16 sp_box;
    if (!sp_box.s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::u16string &sp = *sp_box.s;
    size_t orig_len = 0;
    if (lpPathSpec) {
        std::string raw;
        if (!tt_read_guest_astr(lpPathSpec, raw)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        orig_len = raw.size();
        if (!raw.empty()) sp = acp_to_u16(raw.c_str());
    }
    int r = dlg_dir_list_impl(hDlg, sp, nIDComboBox, nIDStaticPath, uFileType, true);
    if (r && lpPathSpec) {
        std::string a = u16_to_acp(sp);
        int cap = (int)(std::min(orig_len, (size_t)INT_MAX - 1) + 1);
        copy_astr_trunc(lpPathSpec, cap, a);
    }
    return r;
}
static WINAPI BOOL tt_DlgDirSelectExW(HWND hDlg, LPWSTR lpString, int chCount, int idListBox)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(1421 /* ERROR_CONTROL_ID_NOT_FOUND */); return FALSE; }
    std::u16string out;
    BOOL is_dir = dlg_dir_select_impl(hDlg, out, idListBox, false);
    copy_wstr_trunc(lpString, chCount, out);
    return is_dir;
}
static WINAPI BOOL tt_DlgDirSelectExA(HWND hDlg, LPSTR lpString, int chCount, int idListBox)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(1421 /* ERROR_CONTROL_ID_NOT_FOUND */); return FALSE; }
    std::u16string out;
    BOOL is_dir = dlg_dir_select_impl(hDlg, out, idListBox, false);
    copy_astr_trunc(lpString, chCount, u16_to_acp(out));
    return is_dir;
}
static WINAPI BOOL tt_DlgDirSelectComboBoxExW(HWND hDlg, LPWSTR lpString, int cchOut, int idComboBox)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    std::u16string out;
    BOOL is_dir = dlg_dir_select_impl(hDlg, out, idComboBox, true);
    copy_wstr_trunc(lpString, cchOut, out);
    return is_dir;
}
static WINAPI BOOL tt_DlgDirSelectComboBoxExA(HWND hDlg, LPSTR lpString, int cchOut, int idComboBox)
{
    if (!tt_window_get(hDlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    std::u16string out;
    BOOL is_dir = dlg_dir_select_impl(hDlg, out, idComboBox, true);
    copy_astr_trunc(lpString, cchOut, u16_to_acp(out));
    return is_dir;
}

/* ---- DrawAnimatedRects, DrawCaption / DrawCaptionTemp*, DrawMenuBarTemp, CalcMenuBar ---- */

static WINAPI BOOL tt_DrawAnimatedRects(HWND hwnd, int idAni, const RECT *lprcFrom, const RECT *lprcTo)
{
    if (hwnd && !tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!lprcFrom || !lprcTo ||
        !tt_mem_readable(lprcFrom, sizeof(RECT)) || !tt_mem_readable(lprcTo, sizeof(RECT))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!hwnd) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (idAni != 3 /* IDANI_CAPTION */) return FALSE;
    return TRUE;
}

static WINAPI int tt_InternalGetWindowText(HWND hWnd, LPWSTR pString, int cchMaxCount)
{
    tt_window *w = tt_window_get(hWnd);
    if (!w) {
        if (tt_xwin_owner(hWnd, NULL)) {
            if (!pString || cchMaxCount <= 0) return 0;
            typedef int (WINAPI *gwt_t)(HWND, LPWSTR, int);
            static void *slot_;
            auto fn = u_fn<gwt_t>(&slot_, "user32", "GetWindowTextW");
            return fn ? fn(hWnd, pString, cchMaxCount) : 0;
        }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (!pString || cchMaxCount <= 0) return 0;
    return tt_user32::title_text_w(hWnd, pString, cchMaxCount);
}

static WINAPI HICON tt_InternalGetWindowIcon(HWND hwnd, UINT iconType)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) { if (!tt_xwin_owner(hwnd, NULL)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return nullptr; }
    if (iconType > 2 /* ICON_SMALL=0, ICON_BIG=1, ICON_SMALL2=2 */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    DWORD saved = tt_get_last_error();
    typedef HICON (WINAPI *li_t)(HINSTANCE, LPCWSTR);
    typedef HICON (WINAPI *ci_t)(HICON);
    static void *s_li, *s_ci;
    auto pLi = u_fn<li_t>(&s_li, "user32", "LoadIconW");
    auto pCi = u_fn<ci_t>(&s_ci, "user32", "CopyIcon");
    HICON src = nullptr;
    if (iconType == 0 /* ICON_SMALL */ || iconType == 2 /* ICON_SMALL2 */) {
        if (w->icon_small) src = w->icon_small;
        else if (w->icon_small2) src = w->icon_small2;
        else if (w->cls && w->cls->icon_sm) src = w->cls->icon_sm;
        else if (w->cls && w->cls->icon_sm_intern) src = w->cls->icon_sm_intern;
    } else {
        if (w->icon_big) src = w->icon_big;
        else if (w->cls && w->cls->icon) src = w->cls->icon;
    }
    if (!src && pLi) src = pLi(nullptr, (LPCWSTR)(ULONG_PTR)32512 /* IDI_APPLICATION */);
    HICON ret = (src && pCi) ? pCi(src) : src;
    tt_set_last_error(saved);
    return ret;
}

static WINAPI BOOL tt_DrawCaptionTempW(HWND hwnd, HDC hdc, const RECT *rect, HFONT hFont, HICON hIcon, LPCWSTR str, UINT uFlags)
{
    typedef DWORD (WINAPI *got_t)(HGDIOBJ);
    static void *s_got;
    auto pGot = u_fn<got_t>(&s_got, "gdi32", "GetObjectType");
    if (!hdc || (pGot && !pGot((HGDIOBJ)hdc))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!rect || !tt_mem_readable(rect, sizeof(RECT))) return FALSE;
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef DWORD (WINAPI *gsc_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    typedef int (WINAPI *sbm_t)(HDC, int);
    typedef DWORD (WINAPI *stc_t)(HDC, DWORD);
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    typedef int (WINAPI *dt_t)(HDC, LPCWSTR, int, RECT *, UINT);
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HICON, int, int, UINT, HBRUSH, UINT);
    static void *s1, *s2, *s3, *s4, *s5, *s6, *s7, *s8;
    auto pGscb = u_fn<gscb_t>(&s1, "user32", "GetSysColorBrush");
    auto pGsc  = u_fn<gsc_t>(&s2, "user32", "GetSysColor");
    auto pFr   = u_fn<fr_t>(&s3, "user32", "FillRect");
    auto pSbm  = u_fn<sbm_t>(&s4, "gdi32", "SetBkMode");
    auto pStc  = u_fn<stc_t>(&s5, "gdi32", "SetTextColor");
    auto pSo   = u_fn<so_t>(&s6, "gdi32", "SelectObject");
    auto pDt   = u_fn<dt_t>(&s7, "user32", "DrawTextW");
    auto pDie  = u_fn<die_t>(&s8, "user32", "DrawIconEx");
    bool active = (uFlags & 0x0001u /* DC_ACTIVE */) != 0;
    if (pGscb && pFr) pFr(hdc, rect, pGscb(active ? 2 /* COLOR_ACTIVECAPTION */ : 3 /* COLOR_INACTIVECAPTION */));
    RECT tr = *rect;
    tr.left += 2; tr.right -= 2;
    if (uFlags & 0x0004u /* DC_ICON */) {
        HICON ic = hIcon ? hIcon : (hwnd ? tt_InternalGetWindowIcon(hwnd, 0) : nullptr);
        if (ic && pDie) {
            int sz = std::max<int>(1, std::min<int>(16, tr.bottom - tr.top - 2));
            pDie(hdc, tr.left, tr.top + (tr.bottom - tr.top - sz) / 2, ic, sz, sz, 0, nullptr, 3 /* DI_NORMAL */);
            tr.left += sz + 4;
        }
        if (!hIcon && ic) {
            typedef BOOL (WINAPI *di_t)(HICON);
            static void *s_di;
            if (auto pDi = u_fn<di_t>(&s_di, "user32", "DestroyIcon")) pDi(ic);
        }
    }
    if ((uFlags & 0x0008u /* DC_TEXT */) && pDt) {
        WCHAR buf[256] = {};
        std::u16string str_copy;
        LPCWSTR txt = str;
        if (txt) {
            bool oom = false;
            if (!tt_peek_guest_wstr(txt, str_copy, false, &oom)) {
                tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
                return FALSE;
            }
            txt = reinterpret_cast<LPCWSTR>(str_copy.c_str());
        } else if (hwnd) { tt_InternalGetWindowText(hwnd, buf, 256); txt = buf; }
        if (txt && txt[0]) {
            HGDIOBJ oldf = (hFont && pSo) ? pSo(hdc, hFont) : nullptr;
            int oldm = pSbm ? pSbm(hdc, 1 /* TRANSPARENT */) : 0;
            DWORD oldc = (pStc && pGsc) ? pStc(hdc, pGsc(active ? 9 /* COLOR_CAPTIONTEXT */ : 19 /* COLOR_INACTIVECAPTIONTEXT */)) : 0;
            pDt(hdc, txt, -1, &tr, 0x0024u /* DT_SINGLELINE | DT_VCENTER */ | 0x0800u /* DT_NOPREFIX */);
            if (pStc) pStc(hdc, oldc);
            if (pSbm) pSbm(hdc, oldm);
            if (oldf && pSo) pSo(hdc, oldf);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_DrawCaptionTempA(HWND hwnd, HDC hdc, const RECT *rect, HFONT hFont, HICON hIcon, LPCSTR str, UINT uFlags)
{
    std::string snap;
    if (str) {
        bool oom = false;
        if (!tt_peek_guest_astr(str, snap, false, &oom)) {
            if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            /* Match Win26100: invalid HDC fails with ERROR_INVALID_HANDLE before touching str */
            typedef DWORD (WINAPI *got_t)(HGDIOBJ);
            static void *s_got;
            auto pGot = u_fn<got_t>(&s_got, "gdi32", "GetObjectType");
            if (!hdc || (pGot && !pGot((HGDIOBJ)hdc))) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
            tt_set_last_error(ERROR_NOACCESS_);
            return FALSE;
        }
    }
    std::u16string w = str ? acp_to_u16(snap.c_str()) : u"";
    return tt_DrawCaptionTempW(hwnd, hdc, rect, hFont, hIcon, str ? (LPCWSTR)w.c_str() : nullptr, uFlags);
}

static WINAPI BOOL tt_DrawCaption(HWND hwnd, HDC hdc, const RECT *lprect, UINT flags)
{
    return tt_DrawCaptionTempW(hwnd, hdc, lprect, nullptr, nullptr, nullptr, flags);
}

static WINAPI DWORD tt_CalcMenuBar(HWND hwnd, DWORD left, DWORD right, DWORD top, RECT *rect)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w && !tt_xwin_owner(hwnd, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    typedef HMENU (WINAPI *gm_t)(HWND);
    typedef int (WINAPI *gsm_t)(int);
    static void *s1, *s2;
    auto pGm = u_fn<gm_t>(&s1, "user32", "GetMenu");
    auto pGsm = u_fn<gsm_t>(&s2, "user32", "GetSystemMetrics");
    HMENU m = (w && pGm) ? pGm(hwnd) : nullptr;
    DWORD h = m ? (DWORD)(pGsm ? pGsm(15 /* SM_CYMENU */) : 20) : 0;
    if (rect && tt_mem_writable(rect, sizeof(RECT))) {
        rect->left = (LONG)left;
        rect->top = (LONG)top;
        rect->right = (LONG)right;
        rect->bottom = (LONG)(top + h);
    }
    return h;
}

static WINAPI DWORD tt_DrawMenuBarTemp(HWND hwnd, HDC hdc, RECT *rect, HMENU hMenu, HFONT hFont)
{
    (void)hFont;
    if (!hdc || !rect || !tt_mem_writable(rect, sizeof(RECT))) return 0;
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    typedef int (WINAPI *gsm_t)(int);
    typedef HMENU (WINAPI *gm_t)(HWND);
    static void *s1, *s2, *s3, *s4;
    auto pGscb = u_fn<gscb_t>(&s1, "user32", "GetSysColorBrush");
    auto pFr   = u_fn<fr_t>(&s2, "user32", "FillRect");
    auto pGsm  = u_fn<gsm_t>(&s3, "user32", "GetSystemMetrics");
    auto pGm   = u_fn<gm_t>(&s4, "user32", "GetMenu");
    if (!hMenu && hwnd && pGm) hMenu = pGm(hwnd);
    if (!hMenu) return 0;
    int h = pGsm ? pGsm(15 /* SM_CYMENU */) : 20;
    rect->bottom = rect->top + h;
    if (pGscb && pFr) pFr(hdc, rect, pGscb(4 /* COLOR_MENU */));
    return (DWORD)h;
}

/* ---- ExcludeUpdateRgn, PaintDesktop, OpenIcon ---- */

static WINAPI int tt_ExcludeUpdateRgn(HDC hDC, HWND hWnd)
{
    if (!tt_window_get(hWnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0 /* ERROR */; }
    if (!hDC) return 0 /* ERROR */;
    typedef HGDIOBJ (WINAPI *crr_t)(int, int, int, int);
    typedef int (WINAPI *gur_t)(HWND, HGDIOBJ, BOOL);
    typedef int (WINAPI *escr_t)(HDC, HGDIOBJ, int);
    typedef BOOL (WINAPI *do_t)(HGDIOBJ);
    static void *s1, *s2, *s3, *s4;
    auto pCrr = u_fn<crr_t>(&s1, "gdi32", "CreateRectRgn");
    auto pGur = u_fn<gur_t>(&s2, "user32", "GetUpdateRgn");
    auto pEscr = u_fn<escr_t>(&s3, "gdi32", "ExtSelectClipRgn");
    auto pDo = u_fn<do_t>(&s4, "gdi32", "DeleteObject");
    if (!pCrr || !pGur || !pEscr || !pDo) return 0;
    HGDIOBJ rgn = pCrr(0, 0, 0, 0);
    if (!rgn) return 0;
    int r = pGur(hWnd, rgn, FALSE);
    if (r != 0 /* ERROR */) r = pEscr(hDC, rgn, 4 /* RGN_DIFF */);
    pDo(rgn);
    return r;
}

static WINAPI TT_NOSP BOOL tt_PaintDesktop(HDC hdc)
{
    if (!hdc) return FALSE;
    typedef int (WINAPI *gcb_t)(HDC, RECT *);
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    static void *s1, *s2, *s3;
    auto pGcb = u_fn<gcb_t>(&s1, "gdi32", "GetClipBox");
    auto pGscb = u_fn<gscb_t>(&s2, "user32", "GetSysColorBrush");
    auto pFr = u_fn<fr_t>(&s3, "user32", "FillRect");
    RECT rc = {};
    if (!pGcb || pGcb(hdc, &rc) == 0 /* ERROR */) return FALSE;
    if (pGscb && pFr) pFr(hdc, &rc, pGscb(1 /* COLOR_DESKTOP */));
    return TRUE;
}

static WINAPI BOOL tt_PaintMonitor(HMONITOR hMonitor, HDC hdc, const RECT *lprcClip)
{
    if (!hdc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (hMonitor) {
        int mi = monitor_index(hMonitor);
        if (mi < 0 || mi >= tt_wl_monitor_count()) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    RECT rc = {};
    if (lprcClip) {
        if (!tt_peek_copy(&rc, lprcClip, sizeof(RECT))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    } else {
        typedef int (WINAPI *gcb_t)(HDC, RECT *);
        static void *s1;
        auto pGcb = u_fn<gcb_t>(&s1, "gdi32", "GetClipBox");
        if (!pGcb || pGcb(hdc, &rc) == 0 /* ERROR */) return FALSE;
    }
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    static void *s2, *s3;
    auto pGscb = u_fn<gscb_t>(&s2, "user32", "GetSysColorBrush");
    auto pFr = u_fn<fr_t>(&s3, "user32", "FillRect");
    if (pGscb && pFr) pFr(hdc, &rc, pGscb(1 /* COLOR_DESKTOP */));
    return TRUE;
}

static WINAPI BOOL tt_OpenIcon(HWND hWnd)
{
    tt_window *w = tt_window_get(hWnd);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    static void *slot_;
    auto pSw = u_fn<sw_t>(&slot_, "user32", "ShowWindow");
    if (w->minimized && pSw) pSw(hWnd, SW_RESTORE);
    return TRUE;
}

/* ---- GetAltTabInfo*, GetKBCodePage, GetListBoxInfo, ProcessDefaultLayout, WindowWord ---- */

struct ALTTABINFO_ {
    DWORD cbSize;
    int cItems, cColumns, cRows, iColFocus, iRowFocus, cxItem, cyItem;
    POINT ptStart;
};
static_assert(sizeof(ALTTABINFO_) == 40, "ALTTABINFO layout");

static WINAPI BOOL tt_GetAltTabInfoW(HWND hwnd, int iItem, ALTTABINFO_ *pati, LPWSTR pszItemText, UINT cchItemText)
{
    if (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, NULL)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    ALTTABINFO_ ati = {};
    if (!pati || !tt_mem_writable(pati, sizeof(ALTTABINFO_)) || !tt_peek_copy(&ati, pati, sizeof(ALTTABINFO_)) || ati.cbSize != sizeof(ALTTABINFO_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef BOOL (WINAPI *ew_t)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    static void *slot_;
    auto pEw = u_fn<ew_t>(&slot_, "user32", "EnumWindows");
    std::vector<HWND> items;
    if (pEw) {
        pEw([](HWND h, LPARAM l) WINAPI -> BOOL {
            tt_window *w = tt_window_get(h);
            if (w && w->visible && !w->owner && !(w->exstyle & WS_EX_TOOLWINDOW))
                ((std::vector<HWND> *)l)->push_back(h);
            return TRUE;
        }, (LPARAM)&items);
    }
    ati.cItems = (int)items.size();
    ati.cColumns = std::min<int>(7, std::max<int>(1, ati.cItems));
    ati.cRows = ati.cItems ? (ati.cItems + ati.cColumns - 1) / ati.cColumns : 0;
    ati.iColFocus = 0;
    ati.iRowFocus = 0;
    ati.cxItem = 43;
    ati.cyItem = 43;
    ati.ptStart = { 0, 0 };
    if (!tt_poke_copy(pati, &ati, sizeof(ALTTABINFO_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pszItemText && cchItemText > 0) {
        HWND target = (iItem >= 0 && (size_t)iItem < items.size()) ? items[(size_t)iItem] : hwnd;
        int cch = cchItemText > 0x7FFFFFFFu ? 0x7FFFFFFF : (int)cchItemText;
        if (target && (tt_window_get(target) || tt_xwin_owner(target, NULL))) tt_InternalGetWindowText(target, pszItemText, cch);
        else { WCHAR z = 0; (void)tt_poke_copy(pszItemText, &z, sizeof(WCHAR)); }
    }
    return TRUE;
}

static WINAPI BOOL tt_GetAltTabInfoA(HWND hwnd, int iItem, ALTTABINFO_ *pati, LPSTR pszItemText, UINT cchItemText)
{
    if (!pszItemText || cchItemText == 0)
        return tt_GetAltTabInfoW(hwnd, iItem, pati, nullptr, 0);
    size_t want = cchItemText > 0x7FFFFFFFu ? 0x7FFFFFFFu : (size_t)cchItemText;
    WCHAR sbuf[260] = {};
    size_t cap = std::min<size_t>(want, 260u);
    BOOL ok = tt_GetAltTabInfoW(hwnd, iItem, pati, sbuf, (UINT)cap);
    if (!ok) return FALSE;
    const WCHAR *wsrc = sbuf;
    std::vector<WCHAR> wbuf;
    while (cap < want && cap >= 2 && wsrc[cap - 2] != 0) {
        size_t next_cap = cap <= want / 2 ? cap * 2 : want;
        if (!tt::try_vec_grow(wbuf, next_cap)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        wbuf.assign(next_cap, 0);
        cap = next_cap;
        if (!tt_GetAltTabInfoW(hwnd, iItem, pati, wbuf.data(), (UINT)cap)) return FALSE;
        wsrc = wbuf.data();
    }
    copy_astr_trunc(pszItemText, (int)want, u16_to_acp(std::u16string((const char16_t *)wsrc)));
    return TRUE;
}

static WINAPI UINT tt_GetKBCodePage(void)
{
    typedef UINT (WINAPI *gocp_t)(void);
    static void *slot_;
    auto fn = u_fn<gocp_t>(&slot_, "kernel32", "GetOEMCP");
    return fn ? fn() : 437u;
}

extern "C" DWORD tt_listbox_info(HWND);
static WINAPI DWORD tt_GetListBoxInfo(HWND hwnd)
{
    if (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (DWORD n = tt_listbox_info(hwnd)) return n;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto pSm = u_fn<sm_t>(&slot_, "user32", "SendMessageW");
    if (!pSm) return 0;
    LRESULT r = pSm(hwnd, 0x01B2 /* LB_GETLISTBOXINFO */, 0, 0);
    return (DWORD)r;
}

static WINAPI BOOL tt_GetProcessDefaultLayout(DWORD *pdwDefaultLayout)
{
    DWORD v = __atomic_load_n(&g_proc_default_layout, __ATOMIC_ACQUIRE);
    if (!pdwDefaultLayout || !tt_poke((uint32_t *)pdwDefaultLayout, (uint32_t)v)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

/* any value is kept and read back; only LAYOUT_RTL means something to CreateWindowEx (Windows, Wine) */
static WINAPI BOOL tt_SetProcessDefaultLayout(DWORD dwDefaultLayout)
{
    __atomic_store_n(&g_proc_default_layout, dwDefaultLayout, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI WORD tt_GetWindowWord(HWND hWnd, int nIndex)
{
    tt_window *w = tt_window_get(hWnd);
    if (!w) {
        tt_xwin_info xi = {};
        if (!tt_user32::foreign(hWnd, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        tt_set_last_error(ERROR_INVALID_INDEX);
        return 0;
    }
    if (nIndex >= 0) {
        if (!extra_ok(w, nIndex, sizeof(WORD))) {
            tt_set_last_error(ERROR_INVALID_INDEX);
            return 0;
        }
        WORD val = 0;
        extra_copy(w, nIndex, &val, nullptr, sizeof(WORD));
        return val;
    }
    if (nIndex == -21 /* GWLP_USERDATA */) return (WORD)(uintptr_t)w->userdata;
    tt_set_last_error(ERROR_INVALID_INDEX);
    return 0;
}

static WINAPI WORD tt_SetWindowWord(HWND hWnd, int nIndex, WORD wNewWord)
{
    tt_window *w = tt_window_get(hWnd);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (nIndex >= 0) {
        if (!extra_ok(w, nIndex, sizeof(WORD))) {
            tt_set_last_error(ERROR_INVALID_INDEX);
            return 0;
        }
        WORD old = 0;
        extra_copy(w, nIndex, &old, &wNewWord, sizeof(WORD));
        return old;
    }
    if (nIndex == -21 /* GWLP_USERDATA */) {
        WORD old = (WORD)(uintptr_t)w->userdata;
        /* Win11 26100 (user32:win win.c:7229-7254): preserves bits 16..31, clears bits 32..63 on x64 */
        w->userdata = (LONG_PTR)((((uint32_t)(uintptr_t)w->userdata) & 0xFFFF0000u) | (uint32_t)wNewWord);
        return old;
    }
    tt_set_last_error(ERROR_INVALID_INDEX);
    return 0;
}

/* ---- LockWorkStation, OemKeyScan, PrivateExtractIcons*, SetSystemCursor, UserHandleGrantAccess ---- */

static WINAPI TT_NOSP BOOL tt_LockWorkStation(void)
{
    /* Never lock the host Linux desktop; validate Win32 interactive window station state only. */
    typedef HANDLE (WINAPI *gpws_t)(void);
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *s1, *s2;
    auto pGpws = u_fn<gpws_t>(&s1, "user32", "GetProcessWindowStation");
    auto pGuoi = u_fn<guoi_t>(&s2, "user32", "GetUserObjectInformationW");
    if (pGpws && pGuoi) {
        HANDLE hw = pGpws();
        struct { BOOL fInherit; BOOL fReserved; DWORD dwFlags; } uof{};
        DWORD need = 0;
        if (!hw || !pGuoi(hw, 1 /* UOI_FLAGS */, &uof, sizeof uof, &need) || !(uof.dwFlags & 1u /* WSF_VISIBLE */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }
    tt::ScopedLock l(uext_lock);
    g_workstation_lock_count++;
    return TRUE;
}

static WINAPI TT_NOSP DWORD tt_OemKeyScan(WORD wOemChar)
{
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    typedef SHORT (WINAPI *vks_t)(WCHAR);
    typedef UINT (WINAPI *mvk_t)(UINT, UINT);
    static void *s1, *s2, *s3;
    auto pM2w = u_fn<m2w_t>(&s1, "kernel32", "MultiByteToWideChar");
    auto pVks = u_fn<vks_t>(&s2, "user32", "VkKeyScanW");
    auto pMvk = u_fn<mvk_t>(&s3, "user32", "MapVirtualKeyW");
    if (!pM2w || !pVks || !pMvk) return (DWORD)-1;
    char ch = (char)(wOemChar & 0xFF);
    WCHAR wc = 0;
    /* as OemToCharBuffW converts: the control codes are glyphs and have no key (Wine user32:input test_OemKeyScan) */
    if (pM2w(1 /* CP_OEMCP */, 0x1 | 0x4 /* MB_PRECOMPOSED | MB_USEGLYPHCHARS */, &ch, 1, &wc, 1) != 1) return (DWORD)-1;
    SHORT vk = pVks(wc);
    if (vk == -1) return (DWORD)-1;
    UINT sc = pMvk((UINT)(vk & 0xFF), 0 /* MAPVK_VK_TO_VSC */);
    DWORD shift = (DWORD)((vk >> 8) & 0x7);
    return (sc & 0xFFFFu) | (shift << 16);
}

static WINAPI TT_NOSP UINT tt_PrivateExtractIconsW(LPCWSTR szFileName, int nIconIndex, int cxIcon, int cyIcon,
                                           HICON *phicon, UINT *piconid, UINT nIcons, UINT flags)
{
    (void)flags;
    if (!szFileName) return 0;
    size_t fn_len = 0;
    if (!tt_safe_cwcsnlen(szFileName, SIZE_MAX / sizeof(WCHAR), &fn_len)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (!fn_len) return (UINT)-1;
    typedef UINT (WINAPI *eie_t)(LPCWSTR, int, HICON *, HICON *, UINT);
    static void *slot_;
    auto pEie = u_fn<eie_t>(&slot_, "shell32", "ExtractIconExW");
    if (!pEie) return 0;
    if (!phicon) {
        return pEie(szFileName, -1, nullptr, nullptr, 0);
    }
    if (nIcons == 0) return 0;
    bool two_sizes = ((cxIcon >> 16) != 0) || ((cyIcon >> 16) != 0);
    if (two_sizes && (nIcons & 1u)) return 0;
    UINT cnt = pEie(szFileName, nIconIndex, phicon, nullptr, nIcons);
    if (cnt != (UINT)-1 && piconid && (size_t)cnt <= SIZE_MAX / sizeof(UINT) && tt_mem_writable(piconid, (size_t)cnt * sizeof(UINT))) {
        for (UINT i = 0; i < cnt; i++) piconid[i] = (UINT)(nIconIndex >= 0 ? nIconIndex + (int)i : (int)i);
    }
    return cnt;
}

static WINAPI UINT tt_PrivateExtractIconsA(LPCSTR szFileName, int nIconIndex, int cxIcon, int cyIcon,
                                           HICON *phicon, UINT *piconid, UINT nIcons, UINT flags)
{
    if (!szFileName) return 0;
    std::string acopy;
    bool oom = false;
    if (!tt_peek_guest_astr(szFileName, acopy, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return 0;
    }
    if (acopy.empty()) return (UINT)-1;
    std::u16string w;
    if (!tt_acp_to_u16(acopy, w)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    return tt_PrivateExtractIconsW(reinterpret_cast<LPCWSTR>(w.c_str()), nIconIndex, cxIcon, cyIcon, phicon, piconid, nIcons, flags);
}

static WINAPI UINT tt_PrivateExtractIconExW(LPCWSTR lpszFile, int nIconIndex, HICON *phiconLarge, HICON *phiconSmall, UINT nIcons)
{
    typedef UINT (WINAPI *eie_t)(LPCWSTR, int, HICON *, HICON *, UINT);
    static void *slot_;
    auto pEie = u_fn<eie_t>(&slot_, "shell32", "ExtractIconExW");
    return pEie ? pEie(lpszFile, nIconIndex, phiconLarge, phiconSmall, nIcons) : 0;
}

static WINAPI UINT tt_PrivateExtractIconExA(LPCSTR lpszFile, int nIconIndex, HICON *phiconLarge, HICON *phiconSmall, UINT nIcons)
{
    typedef UINT (WINAPI *eie_t)(LPCSTR, int, HICON *, HICON *, UINT);
    static void *slot_;
    auto pEie = u_fn<eie_t>(&slot_, "shell32", "ExtractIconExA");
    return pEie ? pEie(lpszFile, nIconIndex, phiconLarge, phiconSmall, nIcons) : 0;
}

static WINAPI BOOL tt_SetSystemCursor(HCURSOR hcur, DWORD id)
{
    if (!hcur || id < 32512u || id > 32651u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef HCURSOR (WINAPI *ci_t)(HCURSOR);
    typedef BOOL (WINAPI *dc_t)(HCURSOR);
    static void *s1, *s2;
    auto pCi = u_fn<ci_t>(&s1, "user32", "CopyIcon");
    auto pDc = u_fn<dc_t>(&s2, "user32", "DestroyCursor");
    HCURSOR copy = pCi ? pCi(hcur) : hcur;
    if (pCi && !copy) {
        tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */);
        return FALSE;
    }
    HCURSOR prev = nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(uext_lock);
        auto it = g_sys_cursors.find(id);
        if (it != g_sys_cursors.end()) {
            prev = it->second;
            it->second = copy;
        } else if (!tt::try_hash_insert_probe(g_sys_cursors)) {
            oom = true;
        } else {
            g_sys_cursors.emplace(id, copy);
        }
    }
    if (oom) {
        if (copy != hcur && pDc) pDc(copy);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (prev && pDc) pDc(prev);
    if (copy != hcur && pDc) pDc(hcur);
    return TRUE;
}

static bool valid_user_handle_for_grant(HANDLE h)
{
    if (!h) return false;
    if (tt_window_get((HWND)h) || tt_xwin_owner((HWND)h, NULL)) return true;
    typedef BOOL (WINAPI *ismenu_t)(HMENU);
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *gmi_t)(HANDLE, void *);
    typedef BOOL (WINAPI *gii_t)(HANDLE, void *);
    typedef BOOL (WINAPI *delobj_t)(HANDLE);
    static void *s1, *s2, *s3, *s4, *s5;
    DWORD saved = tt_get_last_error();
    auto pIsMenu = u_fn<ismenu_t>(&s1, "user32", "IsMenu");
    if (pIsMenu && pIsMenu((HMENU)h)) { tt_set_last_error(saved); return true; }
    auto pGuoi = u_fn<guoi_t>(&s2, "user32", "GetUserObjectInformationW");
    if (pGuoi) {
        struct { BOOL fInherit; BOOL fReserved; DWORD dwFlags; } uof{};
        DWORD need = 0;
        if (pGuoi(h, 1 /* UOI_FLAGS */, &uof, sizeof uof, &need)) { tt_set_last_error(saved); return true; }
    }
    auto pGmi = u_fn<gmi_t>(&s3, "user32", "GetMonitorInfoW");
    if (pGmi) {
        struct { DWORD cbSize; RECT rcMonitor; RECT rcWork; DWORD dwFlags; } mi{};
        mi.cbSize = sizeof mi;
        if (pGmi(h, &mi)) { tt_set_last_error(saved); return true; }
    }
    auto pGii = u_fn<gii_t>(&s4, "user32", "GetIconInfo");
    if (pGii) {
        struct { BOOL fIcon; DWORD xHotspot; DWORD yHotspot; HANDLE hbmMask; HANDLE hbmColor; } ii{};
        if (pGii(h, &ii)) {
            auto pDel = u_fn<delobj_t>(&s5, "gdi32", "DeleteObject");
            if (pDel) {
                if (ii.hbmMask) pDel(ii.hbmMask);
                if (ii.hbmColor) pDel(ii.hbmColor);
            }
            tt_set_last_error(saved);
            return true;
        }
    }
    tt_set_last_error(saved);
    return false;
}

static WINAPI BOOL tt_UserHandleGrantAccess(HANDLE hUserHandle, HANDLE hJob, BOOL bGrant)
{
    if (!valid_user_handle_for_grant(hUserHandle) || !hJob) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef BOOL (WINAPI *qijo_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *s_qijo;
    auto pQijo = u_fn<qijo_t>(&s_qijo, "kernel32", "QueryInformationJobObject");
    DWORD ui_flags = 0, ret_len = 0;
    /* Win11 26100 (S145-OPEN-3): fails with ERROR_INVALID_PARAMETER (87) for bad handles or jobs lacking JOB_OBJECT_UILIMIT_HANDLES. */
    if (!pQijo || !pQijo(hJob, 4 /* JobObjectBasicUIRestrictions */, &ui_flags, sizeof ui_flags, &ret_len) ||
        !(ui_flags & 1u /* JOB_OBJECT_UILIMIT_HANDLES */)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool is_hwnd = (tt_window_get((HWND)hUserHandle) != nullptr);
    tt::SysvScopedLock l(uext_lock);
    if (is_hwnd) {
        if (bGrant) {
            auto it = g_job_hwnd_grants.find(hJob);
            bool inserted_outer = false;
            if (it == g_job_hwnd_grants.end()) {
                if (!tt::try_hash_insert_probe(g_job_hwnd_grants)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                it = g_job_hwnd_grants.emplace(hJob, decltype(g_job_hwnd_grants)::mapped_type{}).first;
                inserted_outer = true;
            }
            if (it->second.find((HWND)hUserHandle) == it->second.end()) {
                if (!tt::try_hash_insert_probe(it->second)) {
                    if (inserted_outer) g_job_hwnd_grants.erase(it);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                it->second.insert((HWND)hUserHandle);
            }
        } else {
            auto it = g_job_hwnd_grants.find(hJob);
            if (it != g_job_hwnd_grants.end()) {
                it->second.erase((HWND)hUserHandle);
                if (it->second.empty()) g_job_hwnd_grants.erase(it);
            }
        }
        uext_sync_hwnd_live_locked();
    } else {
        if (bGrant) {
            auto it = g_job_other_grants.find(hJob);
            bool inserted_outer = false;
            if (it == g_job_other_grants.end()) {
                if (!tt::try_hash_insert_probe(g_job_other_grants)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                it = g_job_other_grants.emplace(hJob, decltype(g_job_other_grants)::mapped_type{}).first;
                inserted_outer = true;
            }
            if (it->second.find(hUserHandle) == it->second.end()) {
                if (!tt::try_hash_insert_probe(it->second)) {
                    if (inserted_outer) g_job_other_grants.erase(it);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                it->second.insert(hUserHandle);
            }
        } else {
            auto it = g_job_other_grants.find(hJob);
            if (it != g_job_other_grants.end()) {
                it->second.erase(hUserHandle);
                if (it->second.empty()) g_job_other_grants.erase(it);
            }
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetAdditionalForegroundBoostProcesses(HWND top_level_window, DWORD process_handle_count, HANDLE *process_handle_array)
{
    if (!tt_window_get(top_level_window)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (process_handle_count > 0 && (!process_handle_array || (size_t)process_handle_count > SIZE_MAX / sizeof(HANDLE) ||
        !tt_mem_readable(process_handle_array, (size_t)process_handle_count * sizeof(HANDLE)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

/* ---- Legacy IME / WINNLS helpers ---- */

static WINAPI LRESULT tt_SendIMEMessageExW(HWND hwnd, LPARAM lParam)
{
    (void)lParam;
    return tt_window_get(hwnd) ? 0 : 0;
}
static WINAPI LRESULT tt_SendIMEMessageExA(HWND hwnd, LPARAM lParam)
{
    return tt_SendIMEMessageExW(hwnd, lParam);
}

static WINAPI BOOL tt_WINNLSEnableIME(HWND hwnd, BOOL bFlag)
{
    tt::SysvScopedLock l(uext_lock);
    bool prev = true;
    auto it = g_winnls_enabled.find(hwnd);
    if (it != g_winnls_enabled.end()) {
        prev = it->second;
        it->second = (bFlag != FALSE);
    } else {
        if (!tt::try_hash_insert_probe(g_winnls_enabled)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_winnls_enabled.emplace(hwnd, bFlag != FALSE);
    }
    uext_sync_hwnd_live_locked();
    return prev ? TRUE : FALSE;
}

static WINAPI BOOL tt_WINNLSGetEnableStatus(HWND hwnd)
{
    tt::ScopedLock l(uext_lock);
    auto it = g_winnls_enabled.find(hwnd);
    return (it == g_winnls_enabled.end() || it->second) ? TRUE : FALSE;
}

static WINAPI UINT tt_WINNLSGetIMEHotkey(HWND hwnd)
{
    if (hwnd && !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    {
        tt::ScopedLock l(uext_lock);
        auto it = g_winnls_enabled.find(hwnd);
        if (it != g_winnls_enabled.end() && !it->second) return 0;
    }
    typedef UINT (WINAPI *ihk_t)(HWND);
    static void *slot_;
    auto fn = u_fn<ihk_t>(&slot_, "imm32", "ImmWINNLSGetIMEHotkey");
    return fn ? fn(hwnd) : 0;
}

/* ---- Undocumented & internal user32 helpers ---- */

static WINAPI BOOL tt_AlignRects(RECT *rects, DWORD count, DWORD primary, DWORD flags)
{
    (void)flags;
    if (!rects || count == 0 || primary >= count || (size_t)count > SIZE_MAX / sizeof(RECT) ||
        !tt_mem_writable(rects, (size_t)count * sizeof(RECT))) return FALSE;
    /* Shift all rects so primary sits at (0, 0) if needed, and resolve simple horizontal overlap */
    LONG ox = rects[primary].left, oy = rects[primary].top;
    if (ox != 0 || oy != 0) {
        for (DWORD i = 0; i < count; i++) {
            rects[i].left -= ox; rects[i].right -= ox;
            rects[i].top -= oy;  rects[i].bottom -= oy;
        }
    }
    return TRUE;
}

static WINAPI TT_NOSP void tt_CalcChildScroll(HWND hwnd, int scroll)
{
    if (!tt_window_get(hwnd)) return;
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *ecw_t)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    typedef BOOL (WINAPI *ssb_t)(HWND, int, BOOL);
    static void *s1, *s2, *s3, *s4, *s5;
    auto pGcr = u_fn<gcr_t>(&s1, "user32", "GetClientRect");
    auto pEcw = u_fn<ecw_t>(&s2, "user32", "EnumChildWindows");
    auto pGwr = u_fn<gwr_t>(&s3, "user32", "GetWindowRect");
    auto pMwp = u_fn<mwp_t>(&s4, "user32", "MapWindowPoints");
    auto pSsb = u_fn<ssb_t>(&s5, "user32", "ShowScrollBar");
    if (!pGcr || !pEcw || !pGwr || !pMwp || !pSsb) return;
    RECT cr = {}, bounds = { 0, 0, 0, 0 };
    pGcr(hwnd, &cr);
    struct st_t { HWND p; RECT b; bool any; gwr_t gwr; mwp_t mwp; } st{ hwnd, bounds, false, pGwr, pMwp };
    pEcw(hwnd, [](HWND h, LPARAM lp) WINAPI -> BOOL {
        auto *s = (st_t *)lp;
        tt_window *w = tt_window_get(h);
        if (!w || w->parent != s->p || !w->visible) return TRUE;
        RECT r = {};
        if (!s->gwr(h, &r)) return TRUE;
        s->mwp(nullptr, s->p, (POINT *)&r, 2);
        if (!s->any) { s->b = r; s->any = true; }
        else {
            if (r.left < s->b.left) s->b.left = r.left;
            if (r.top < s->b.top) s->b.top = r.top;
            if (r.right > s->b.right) s->b.right = r.right;
            if (r.bottom > s->b.bottom) s->b.bottom = r.bottom;
        }
        return TRUE;
    }, (LPARAM)&st);
    if (scroll == 0 /* SB_HORZ */ || scroll == 3 /* SB_BOTH */)
        pSsb(hwnd, 0, st.any && (st.b.left < cr.left || st.b.right > cr.right));
    if (scroll == 1 /* SB_VERT */ || scroll == 3 /* SB_BOTH */)
        pSsb(hwnd, 1, st.any && (st.b.top < cr.top || st.b.bottom > cr.bottom));
}

static WINAPI void tt_ScrollChildren(HWND hwnd, UINT uMsg, WPARAM wParam)
{
    if (!tt_window_get(hwnd)) return;
    int bar = (uMsg == 0x0114 /* WM_HSCROLL */) ? 0 : 1;
    typedef int (WINAPI *gsp_t)(HWND, int);
    typedef int (WINAPI *ssp_t)(HWND, int, int, BOOL);
    typedef BOOL (WINAPI *sw_t)(HWND, int, int, const RECT *, const RECT *);
    static void *s1, *s2, *s3;
    auto pGsp = u_fn<gsp_t>(&s1, "user32", "GetScrollPos");
    auto pSsp = u_fn<ssp_t>(&s2, "user32", "SetScrollPos");
    auto pSw  = u_fn<sw_t>(&s3, "user32", "ScrollWindow");
    if (!pGsp || !pSsp || !pSw) return;
    int pos = pGsp(hwnd, bar), npos = pos;
    switch (LOWORD_(wParam)) {
    case 0 /* SB_LINEUP */:   npos -= 16; break;
    case 1 /* SB_LINEDOWN */: npos += 16; break;
    case 2 /* SB_PAGEUP */:   npos -= 64; break;
    case 3 /* SB_PAGEDOWN */: npos += 64; break;
    case 4 /* SB_THUMBPOSITION */: case 5 /* SB_THUMBTRACK */: npos = (short)HIWORD_(wParam); break;
    default: return;
    }
    if (npos != pos) {
        pSsp(hwnd, bar, npos, TRUE);
        pSw(hwnd, bar == 0 ? (pos - npos) : 0, bar == 1 ? (pos - npos) : 0, nullptr, nullptr);
    }
}

static WINAPI BOOL tt_ChangeMenuW(HMENU hMenu, UINT cmd, LPCWSTR lpszNewItem, UINT cmdInsert, UINT flags)
{
    typedef BOOL (WINAPI *am_t)(HMENU, UINT, UINT_PTR, LPCWSTR);
    typedef BOOL (WINAPI *dm_t)(HMENU, UINT, UINT);
    typedef BOOL (WINAPI *mm_t)(HMENU, UINT, UINT, UINT_PTR, LPCWSTR);
    typedef BOOL (WINAPI *rm_t)(HMENU, UINT, UINT);
    typedef BOOL (WINAPI *im_t)(HMENU, UINT, UINT, UINT_PTR, LPCWSTR);
    static void *s1, *s2, *s3, *s4, *s5;
    if (flags & 0x0100u /* MF_APPEND */) { auto f = u_fn<am_t>(&s1, "user32", "AppendMenuW"); return f ? f(hMenu, flags & ~0x0100u, cmdInsert, lpszNewItem) : FALSE; }
    if (flags & 0x0200u /* MF_DELETE */) { auto f = u_fn<dm_t>(&s2, "user32", "DeleteMenu"); return f ? f(hMenu, cmd, flags & ~0x0200u) : FALSE; }
    if (flags & 0x0080u /* MF_CHANGE */) { auto f = u_fn<mm_t>(&s3, "user32", "ModifyMenuW"); return f ? f(hMenu, cmd, flags & ~0x0080u, cmdInsert, lpszNewItem) : FALSE; }
    if (flags & 0x1000u /* MF_REMOVE */) { auto f = u_fn<rm_t>(&s4, "user32", "RemoveMenu"); return f ? f(hMenu, cmd, flags & ~0x1000u) : FALSE; }
    auto f = u_fn<im_t>(&s5, "user32", "InsertMenuW");
    return f ? f(hMenu, cmd, flags, cmdInsert, lpszNewItem) : FALSE;
}

static WINAPI BOOL tt_ChangeMenuA(HMENU hMenu, UINT cmd, LPCSTR lpszNewItem, UINT cmdInsert, UINT flags)
{
    typedef BOOL (WINAPI *am_t)(HMENU, UINT, UINT_PTR, LPCSTR);
    typedef BOOL (WINAPI *dm_t)(HMENU, UINT, UINT);
    typedef BOOL (WINAPI *mm_t)(HMENU, UINT, UINT, UINT_PTR, LPCSTR);
    typedef BOOL (WINAPI *rm_t)(HMENU, UINT, UINT);
    typedef BOOL (WINAPI *im_t)(HMENU, UINT, UINT, UINT_PTR, LPCSTR);
    static void *s1, *s2, *s3, *s4, *s5;
    if (flags & 0x0100u) { auto f = u_fn<am_t>(&s1, "user32", "AppendMenuA"); return f ? f(hMenu, flags & ~0x0100u, cmdInsert, lpszNewItem) : FALSE; }
    if (flags & 0x0200u) { auto f = u_fn<dm_t>(&s2, "user32", "DeleteMenu"); return f ? f(hMenu, cmd, flags & ~0x0200u) : FALSE; }
    if (flags & 0x0080u) { auto f = u_fn<mm_t>(&s3, "user32", "ModifyMenuA"); return f ? f(hMenu, cmd, flags & ~0x0080u, cmdInsert, lpszNewItem) : FALSE; }
    if (flags & 0x1000u) { auto f = u_fn<rm_t>(&s4, "user32", "RemoveMenu"); return f ? f(hMenu, cmd, flags & ~0x1000u) : FALSE; }
    auto f = u_fn<im_t>(&s5, "user32", "InsertMenuA");
    return f ? f(hMenu, cmd, flags, cmdInsert, lpszNewItem) : FALSE;
}

static WINAPI LPWSTR tt_CharNextExW(WORD codepage, LPCWSTR ptr, DWORD flags)
{
    (void)codepage; (void)flags;
    if (!ptr) return nullptr;
    return (LPWSTR)(*ptr ? ptr + 1 : ptr);
}

static WINAPI LPWSTR tt_CharPrevExW(WORD codepage, LPCWSTR start, LPCWSTR ptr, DWORD flags)
{
    (void)codepage; (void)flags;
    return (LPWSTR)(ptr > start ? ptr - 1 : ptr);
}

static WINAPI BOOL tt_DelegateInput(void *a, void *b, void *c, void *d, void *e, void *f)
{
    (void)c; (void)d; (void)e; (void)f;
    if (!a || !b || a == b) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HWND src = (HWND)a, dst = (HWND)b;
    if (!tt_window_get(src) || !tt_window_get(dst)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(uext_lock);
    auto existing = g_delegated_input.find(src);
    if (existing != g_delegated_input.end()) {
        existing->second = dst;
        return TRUE;
    }
    if (g_delegated_input.size() >= g_delegated_input_prune_at) {
        for (auto it = g_delegated_input.begin(); it != g_delegated_input.end();) {
            if (!tt_window_get(it->first) || !tt_window_get(it->second))
                it = g_delegated_input.erase(it);
            else
                ++it;
        }
        size_t sz = g_delegated_input.size();
        g_delegated_input_prune_at = std::max<size_t>(4096, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    if (!tt::try_hash_insert_probe(g_delegated_input)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    g_delegated_input.emplace(src, dst);
    uext_sync_hwnd_live_locked();
    return TRUE;
}
static WINAPI BOOL tt_UndelegateInput(void *a, void *b)
{
    if (!a) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HWND src = (HWND)a;
    tt::SysvScopedLock l(uext_lock);
    auto it = g_delegated_input.find(src);
    if (it != g_delegated_input.end()) {
        if (!b || it->second == (HWND)b) {
            g_delegated_input.erase(it);
            uext_sync_hwnd_live_locked();
            return TRUE;
        }
    }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

struct DROPSTRUCT_U32_ {
    HWND hwndSource;
    HWND hwndSink;
    DWORD wFmt;
    ULONG_PTR dwData;
    POINT ptDrop;
    DWORD dwControlData;
};
static_assert(sizeof(DROPSTRUCT_U32_) == (TT_64 ? 48 : 28), "DROPSTRUCT ABI size");

static WINAPI TT_NOSP DWORD tt_DragObject(HWND hwndParent, HWND hwndFrom, UINT fmt, ULONG_PTR data, HCURSOR hcur)
{
    (void)hcur;
    if ((hwndParent && !tt_window_get(hwndParent)) || !tt_window_get(hwndFrom)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    typedef BOOL (WINAPI *gcp_t)(POINT *);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *s1, *s2;
    auto pGcp = u_fn<gcp_t>(&s1, "user32", "GetCursorPos");
    auto pSm = u_fn<sm_t>(&s2, "user32", "SendMessageW");
    HWND target = hwndParent ? hwndParent : hwndFrom;
    DROPSTRUCT_U32_ di = {};
    di.hwndSource = hwndFrom;
    di.hwndSink = target;
    di.wFmt = fmt;
    di.dwData = data;
    if (pGcp) {
        tt::GuestScratch<POINT> pt;
        if (pt && pGcp(pt.get())) di.ptDrop = *pt.get();
    }
    LRESULT q = pSm ? pSm(target, 0x022B /* WM_QUERYDROPOBJECT */, (WPARAM)0, (LPARAM)&di) : 0;
    if (!q) return 0;
    LRESULT d = pSm(target, 0x022A /* WM_DROPOBJECT */, (WPARAM)0, (LPARAM)&di);
    return d ? (DWORD)d : (DWORD)q;
}

static WINAPI DWORD tt_GetAppCompatFlags(HANDLE hTask, DWORD dwFlags)
{
    (void)dwFlags;
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *slot_;
    auto pGtid = u_fn<gtid_t>(&slot_, "kernel32", "GetCurrentThreadId");
    DWORD cur = pGtid ? pGtid() : 0;
    if (hTask && (ULONG_PTR)hTask != (ULONG_PTR)cur) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    return __atomic_load_n(&g_app_compat_flags, __ATOMIC_ACQUIRE);
}
static WINAPI DWORD tt_GetAppCompatFlags2(WORD wVersion)
{
    if (wVersion < 0x0400) return 0;
    return __atomic_load_n(&g_app_compat_flags2, __ATOMIC_ACQUIRE);
}

struct WINDOWPLACEMENT_ {
    UINT length, flags, showCmd;
    POINT ptMinPosition, ptMaxPosition;
    RECT rcNormalPosition;
};

static WINAPI TT_NOSP UINT tt_GetInternalWindowPos(HWND hwnd, RECT *rectWnd, POINT *ptIcon)
{
    typedef BOOL (WINAPI *gwp_t)(HWND, WINDOWPLACEMENT_ *);
    static void *slot_;
    auto pGwp = u_fn<gwp_t>(&slot_, "user32", "GetWindowPlacement");
    WINDOWPLACEMENT_ wp = {};
    wp.length = sizeof wp;
    if (!pGwp || !pGwp(hwnd, &wp)) return 0;
    if (rectWnd && tt_mem_writable(rectWnd, sizeof(RECT))) *rectWnd = wp.rcNormalPosition;
    if (ptIcon && tt_mem_writable(ptIcon, sizeof(POINT))) *ptIcon = wp.ptMinPosition;
    return wp.showCmd;
}

static WINAPI TT_NOSP void tt_SetInternalWindowPos(HWND hwnd, UINT showCmd, RECT *rect, POINT *pt)
{
    typedef BOOL (WINAPI *gwp_t)(HWND, WINDOWPLACEMENT_ *);
    typedef BOOL (WINAPI *swp_t)(HWND, const WINDOWPLACEMENT_ *);
    static void *s1, *s2;
    auto pGwp = u_fn<gwp_t>(&s1, "user32", "GetWindowPlacement");
    auto pSwp = u_fn<swp_t>(&s2, "user32", "SetWindowPlacement");
    if (!pGwp || !pSwp) return;
    WINDOWPLACEMENT_ wp = {};
    wp.length = sizeof wp;
    if (!pGwp(hwnd, &wp)) return;
    wp.showCmd = showCmd;
    if (rect && tt_mem_readable(rect, sizeof(RECT))) wp.rcNormalPosition = *rect;
    if (pt && tt_mem_readable(pt, sizeof(POINT))) { wp.ptMinPosition = *pt; wp.flags |= 1 /* WPF_SETMINPOSITION */; }
    pSwp(hwnd, &wp);
}

static WINAPI HWND tt_GetProgmanWindow(void) { tt::ScopedLock l(uext_lock); return g_progman_hwnd; }
static WINAPI HWND tt_SetProgmanWindow(HWND hwnd) { tt::ScopedLock l(uext_lock); g_progman_hwnd = hwnd; uext_sync_hwnd_live_locked(); return hwnd; }
static WINAPI HWND tt_GetTaskmanWindow(void) { tt::ScopedLock l(uext_lock); return g_taskman_hwnd; }
static WINAPI HWND tt_SetTaskmanWindow(HWND hwnd) { tt::ScopedLock l(uext_lock); g_taskman_hwnd = hwnd; uext_sync_hwnd_live_locked(); return hwnd; }
extern "C" WINAPI HWND tt_get_shell_window_for_desk(int desk)
{
    tt::SysvScopedLock l(uext_lock);
    auto it = g_shell_hwnds.find(desk);
    if (it == g_shell_hwnds.end()) return nullptr;
    HWND h = it->second;
    if (!h || !tt_window_get(h)) { g_shell_hwnds.erase(it); uext_sync_hwnd_live_locked(); return nullptr; }
    return h;
}
static BOOL set_shell_window_common(HWND hwnd, HWND hwndListView, bool set_lv)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w || w->destroyed) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (w->exstyle & 0x8u /* WS_EX_TOPMOST */) return FALSE;
    int desk = desktop_window_obj(hwnd);
    {
        tt::ScopedLock l(uext_lock);
        auto it = g_shell_hwnds.find(desk);
        if (it != g_shell_hwnds.end() && it->second && tt_window_get(it->second)) return FALSE;
        if (it != g_shell_hwnds.end()) {
            it->second = hwnd;
        } else {
            if (!tt::try_hash_insert_probe(g_shell_hwnds)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_shell_hwnds.emplace(desk, hwnd);
        }
        g_shell_hwnd = hwnd;
        if (set_lv) g_shell_lv_hwnd = hwndListView;
        uext_sync_hwnd_live_locked();
    }
    tt_SetWindowPos(hwnd, (HWND)1 /* HWND_BOTTOM */, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    return TRUE;
}
static WINAPI BOOL tt_SetShellWindow(HWND hwnd) { return set_shell_window_common(hwnd, nullptr, false); }
static WINAPI BOOL tt_SetShellWindowEx(HWND hwndShell, HWND hwndListView) { return set_shell_window_common(hwndShell, hwndListView, true); }

static WINAPI BOOL tt_IsWindowRedirectedForPrint(HWND hwnd)
{
    if (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, NULL)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::ScopedLock l(uext_lock);
    return g_print_redirected.count(hwnd) ? TRUE : FALSE;
}

extern WINAPI UINT_PTR tt_set_timer_ex(HWND h, UINT_PTR id, UINT ms, void *proc, ULONG tol, bool sys);
extern WINAPI BOOL tt_kill_timer_ex(HWND h, UINT_PTR id, bool sys);
static WINAPI UINT_PTR tt_SetSystemTimer(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, void *lpTimerFunc)
{
    return tt_set_timer_ex(hWnd, nIDEvent, uElapse, lpTimerFunc, 0, true);
}
static WINAPI BOOL tt_KillSystemTimer(HWND hWnd, UINT_PTR nIDEvent)
{
    return tt_kill_timer_ex(hWnd, nIDEvent, true);
}

static WINAPI HANDLE tt_LoadKeyboardLayoutEx(HANDLE hkl, LPCWSTR pwszKLID, UINT Flags)
{
    return tt_user32::load_keyboard_layout_ex_impl(hkl, pwszKLID, Flags);
}

static WINAPI void tt_LoadLocalFonts(void) {}

static WINAPI UINT tt_RealGetWindowClass(HWND hwnd, LPSTR pszType, UINT cchType)
{
    typedef UINT (WINAPI *rgwc_t)(HWND, LPSTR, UINT);
    static void *slot_;
    auto fn = u_fn<rgwc_t>(&slot_, "user32", "RealGetWindowClassA");
    return fn ? fn(hwnd, pszType, cchType) : 0;
}

static WINAPI BOOL tt_RegisterLogonProcess(DWORD dwProcessId, BOOL bRegister)
{
    tt::ScopedLock l(uext_lock);
    g_logon_pid = bRegister ? dwProcessId : 0;
    return TRUE;
}
static WINAPI BOOL tt_RegisterServicesProcess(DWORD dwProcessId)
{
    tt::ScopedLock l(uext_lock);
    g_services_pid = dwProcessId;
    return TRUE;
}
static WINAPI void tt_RegisterSystemThread(DWORD flags, DWORD reserved)
{
    if (reserved != 0) return;
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *slot_;
    auto pGtid = u_fn<gtid_t>(&slot_, "kernel32", "GetCurrentThreadId");
    DWORD tid = pGtid ? pGtid() : 0;
    tt::SysvScopedLock l(uext_lock);
    DWORD masked = flags & 3u /* RST_DONTATTACHQUEUE | RST_DONTJOURNALATTACH */;
    auto it = g_sys_thread_flags.find(tid);
    if (it != g_sys_thread_flags.end()) it->second = masked;
    else if (tt::try_hash_insert_probe(g_sys_thread_flags)) g_sys_thread_flags.emplace(tid, masked);
    uext_sync_tid_live_locked();
}
static WINAPI BOOL tt_RegisterTasklist(HWND hwnd) { tt_SetTaskmanWindow(hwnd); return TRUE; }

static WINAPI BOOL tt_RegisterUserApiHook(const void *new_hook)
{
    if (!new_hook || !tt_mem_readable(new_hook, sizeof(DWORD))) return FALSE;
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, new_hook, sizeof sz)) return FALSE;
    if (sz < sizeof(DWORD) || !tt_mem_readable(new_hook, sz)) return FALSE;
    std::vector<uint8_t> copy;
    if (!tt::try_vec_grow(copy, sz)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    copy.resize(sz);
    if (!tt_peek_copy(copy.data(), new_hook, sz)) return FALSE;
    tt::SysvScopedLock l(uext_lock);
    g_user_api_hook_bytes = std::move(copy);
    g_user_api_hook_set = true;
    return TRUE;
}

static WINAPI void tt_UnregisterUserApiHook(void)
{
    tt::ScopedLock l(uext_lock);
    g_user_api_hook_set = false;
    g_user_api_hook_bytes.clear();
}

static WINAPI void tt_SetDebugErrorLevel(DWORD dwLevel)
{
    __atomic_store_n(&g_debug_error_level, dwLevel, __ATOMIC_RELEASE);
}

static WINAPI BOOL tt_SetDeskWallpaper(const char *filename)
{
    typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
    static void *slot_;
    auto fn = u_fn<spi_t>(&slot_, "user32", "SystemParametersInfoA");
    return fn ? fn(0x0014 /* SPI_SETDESKWALLPAPER */, 0, (void *)filename, 0) : TRUE;
}

static WINAPI BOOL tt_SetLogonNotifyWindow(HWND hwnd)
{
    tt::ScopedLock l(uext_lock);
    g_logon_notify_hwnd = hwnd;
    uext_sync_hwnd_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_SetMessageQueue(int cMessagesMax)
{
    if (cMessagesMax < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *slot_;
    auto pGtid = u_fn<gtid_t>(&slot_, "kernel32", "GetCurrentThreadId");
    DWORD tid = pGtid ? pGtid() : 0;
    tt::SysvScopedLock l(uext_lock);
    int val = cMessagesMax ? cMessagesMax : 8;
    auto it = g_msg_queue_size.find(tid);
    if (it != g_msg_queue_size.end()) {
        it->second = val;
    } else {
        if (!tt::try_hash_insert_probe(g_msg_queue_size)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_msg_queue_size.emplace(tid, val);
    }
    uext_sync_tid_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_SetProcessLaunchForegroundPolicy(DWORD pid, DWORD policy)
{
    if (!pid || !tt_process_scope(tt_linux_id(pid))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Win11 26100 (user32:win): policy values above 2 (e.g. 4) or callers without foreground
     * activation permission fail with ERROR_ACCESS_DENIED. */
    if (policy > 2u || !tt_wl_may_activate()) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    tt::SysvScopedLock l(uext_lock);
    if (policy == 0u) {
        g_launch_fg_policy.erase(pid);
        return TRUE;
    }
    auto fit = g_launch_fg_policy.find(pid);
    if (fit != g_launch_fg_policy.end()) {
        fit->second = policy;
        return TRUE;
    }
    if (g_launch_fg_policy.size() >= g_launch_fg_policy_prune_at) {
        for (auto it = g_launch_fg_policy.begin(); it != g_launch_fg_policy.end(); )
            it = !tt_process_scope(tt_linux_id(it->first)) ? g_launch_fg_policy.erase(it) : std::next(it);
        size_t sz = g_launch_fg_policy.size();
        g_launch_fg_policy_prune_at = std::max<size_t>(4096, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
    }
    if (!tt::try_hash_insert_probe(g_launch_fg_policy)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    g_launch_fg_policy.emplace(pid, policy);
    return TRUE;
}

static WINAPI ULONG_PTR tt_SetSysColorsTemp(const DWORD *pPens, const HBRUSH *pBrushes, ULONG_PTR n)
{
    typedef DWORD (WINAPI *gsc_t)(int);
    typedef BOOL (WINAPI *ssc_t)(int, const int *, const DWORD *);
    static void *s1, *s2;
    auto pGsc = u_fn<gsc_t>(&s1, "user32", "GetSysColor");
    auto pSsc = u_fn<ssc_t>(&s2, "user32", "SetSysColors");
    if (!pPens) {
        /* Restore previously saved system colors from handle n */
        std::vector<DWORD> saved;
        {
            tt::SysvScopedLock l(uext_lock);
            auto it = g_saved_sys_colors.find(n);
            if (it == g_saved_sys_colors.end()) {
                tt_set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            saved = std::move(it->second);
            g_saved_sys_colors.erase(it);
        }
        if (pSsc && !saved.empty()) {
            std::vector<int> idx;
            if (!tt::try_vec_grow(idx, saved.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return 0;
            }
            idx.resize(saved.size());
            for (size_t i = 0; i < saved.size(); i++) idx[i] = (int)i;
            pSsc((int)saved.size(), idx.data(), saved.data());
        }
        return 1;
    }
    if (n == 0 || n > 31) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(DWORD), &bytes) || !tt_mem_readable(pPens, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (pBrushes) {
        size_t bbytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(HBRUSH), &bbytes) || !tt_mem_readable(pBrushes, bbytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    std::vector<DWORD> backup, apply;
    std::vector<int> idx;
    if (!tt::try_vec_grow(backup, (size_t)n) || !tt::try_vec_grow(apply, (size_t)n) || !tt::try_vec_grow(idx, (size_t)n)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    backup.resize((size_t)n);
    apply.resize((size_t)n);
    idx.resize((size_t)n);
    if (!tt_peek_copy(apply.data(), pPens, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (size_t i = 0; i < (size_t)n; i++) {
        idx[i] = (int)i;
        backup[i] = pGsc ? pGsc((int)i) : 0;
    }
    if (pSsc) pSsc((int)n, idx.data(), apply.data());
    ULONG_PTR handle = 0;
    {
        tt::SysvScopedLock l(uext_lock);
        if (tt::try_alloc_probe(sizeof(decltype(g_saved_sys_colors)::value_type) + 64u)) {
            handle = ++g_next_syscolor_handle;
            g_saved_sys_colors.emplace(handle, std::move(backup));
        }
    }
    if (!handle) {
        if (pSsc) pSsc((int)n, idx.data(), backup.data());
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    return handle;
}

static WINAPI BOOL tt_SetSystemMenu(HWND hwnd, HMENU hMenu)
{
    if (!tt_window_get(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::SysvScopedLock l(uext_lock);
    auto it = g_sys_menus.find(hwnd);
    if (it != g_sys_menus.end()) {
        it->second = hMenu;
    } else {
        if (!tt::try_hash_insert_probe(g_sys_menus)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_sys_menus.emplace(hwnd, hMenu);
    }
    uext_sync_hwnd_live_locked();
    return TRUE;
}

struct WINDOWCOMPOSITIONATTRIBDATA_ {
    DWORD Attrib;
    void *pvData;
    SIZE_T cbData;
};

bool tt_user32_get_comp_attr(tt_window *w, DWORD attrib, std::vector<uint8_t> &out)
{
    if (!w) return false;
    tt::SysvScopedLock l(uext_lock);
    auto wit = g_comp_attrs.find(w->hwnd);
    if (wit == g_comp_attrs.end()) return false;
    auto ait = wit->second.find(attrib);
    if (ait == wit->second.end()) return false;
    if (!tt::try_vec_grow(out, ait->second.size())) return false;
    out.assign(ait->second.begin(), ait->second.end());
    return true;
}

static WINAPI BOOL tt_SetWindowCompositionAttribute(HWND hwnd, const WINDOWCOMPOSITIONATTRIBDATA_ *pAttrData)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    WINDOWCOMPOSITIONATTRIBDATA_ d{};
    NTSTATUS pst = 0;
    if (!pAttrData || !tt_probe_read_range(pAttrData, sizeof(d), &pst) || !tt_peek_copy(&d, pAttrData, sizeof(d))) {
        tt_set_last_error(pAttrData ? 998u /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> payload;
    if (d.cbData > 0) {
        if (!d.pvData) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read_range(d.pvData, d.cbData, &pst)) {
            tt_set_last_error(998u /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (!tt::try_vec_grow(payload, d.cbData)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        payload.resize(d.cbData);
        if (!tt_peek_copy(payload.data(), d.pvData, d.cbData)) {
            tt_set_last_error(998u /* ERROR_NOACCESS */);
            return FALSE;
        }
    }
    tt::SysvScopedLock l(uext_lock);
    auto wit = g_comp_attrs.find(w->hwnd);
    if (wit == g_comp_attrs.end()) {
        size_t inner_need = sizeof(std::pair<const DWORD, std::vector<uint8_t>>) + 64u + 16u * 3u * sizeof(void *);
        if (!tt::try_hash_insert_probe(g_comp_attrs, inner_need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        wit = g_comp_attrs.emplace(w->hwnd, std::unordered_map<DWORD, std::vector<uint8_t>>{}).first;
        wit->second.emplace(d.Attrib, std::move(payload));
    } else {
        auto ait = wit->second.find(d.Attrib);
        if (ait != wit->second.end()) {
            ait->second = std::move(payload);
        } else {
            if (!tt::try_hash_insert_probe(wit->second)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            wit->second.emplace(d.Attrib, std::move(payload));
        }
    }
    uext_sync_hwnd_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_SetWindowStationUser(HANDLE hwinsta, void *luid, void *psid, DWORD cbSid)
{
    if (!hwinsta) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *s_guoi;
    auto pGuoi = u_fn<guoi_t>(&s_guoi, "user32", "GetUserObjectInformationW");
    WCHAR type_buf[64] = {};
    WCHAR name_buf[256] = {};
    DWORD need = 0;
    if (!pGuoi || !pGuoi(hwinsta, 3 /* UOI_TYPE */, type_buf, sizeof type_buf, &need)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    static const char16_t ws_type[] = u"WindowStation";
    if (memcmp(type_buf, ws_type, sizeof ws_type) != 0) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    /* Win11 26100 (S145-OPEN-3): restricted to the registered logon process (ERROR_ACCESS_DENIED otherwise). */
    typedef DWORD (WINAPI *gcpid_t)(void);
    static void *s_gcpid;
    auto pGcpid = u_fn<gcpid_t>(&s_gcpid, "kernel32", "GetCurrentProcessId");
    DWORD my_pid = pGcpid ? pGcpid() : 0;
    DWORD logon_pid = 0;
    {
        tt::SysvScopedLock l(uext_lock);
        logon_pid = g_logon_pid;
    }
    if (!my_pid || logon_pid != my_pid) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    need = 0;
    pGuoi(hwinsta, 2 /* UOI_NAME */, name_buf, sizeof name_buf, &need);
    if (!luid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    NTSTATUS pst = 0;
    struct { uint32_t lo; int32_t hi; } lv{};
    if (!tt_peek_copy(&lv, luid, sizeof lv)) { tt_set_last_error(998u /* ERROR_NOACCESS */); return FALSE; }
    std::vector<uint8_t> sid;
    if (cbSid > 0) {
        if (!psid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_probe_read_range(psid, cbSid, &pst)) { tt_set_last_error(998u /* ERROR_NOACCESS */); return FALSE; }
        if (cbSid < 8u || cbSid > 68u /* SECURITY_MAX_SID_SIZE */) {
            tt_set_last_error(1337u /* ERROR_INVALID_SID */);
            return FALSE;
        }
        uint8_t sbuf[68];
        if (!tt_peek_copy(sbuf, psid, cbSid)) { tt_set_last_error(998u /* ERROR_NOACCESS */); return FALSE; }
        if (!tt_sid_valid(sbuf, cbSid)) {
            tt_set_last_error(1337u /* ERROR_INVALID_SID */);
            return FALSE;
        }
        sid.assign(sbuf, sbuf + cbSid);
    } else if (psid != nullptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string key;
    size_t klen = tt_wcslen(name_buf);
    if (!tt::try_str_reserve(key, klen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    key.assign((const char16_t *)name_buf, klen);
    tt::SysvScopedLock l(uext_lock);
    auto it = g_winsta_users.find(key);
    if (it != g_winsta_users.end()) {
        it->second = winsta_user_rec{ lv.lo, lv.hi, std::move(sid) };
    } else {
        if (!tt::try_hash_insert_probe(g_winsta_users)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_winsta_users.emplace(std::move(key), winsta_user_rec{ lv.lo, lv.hi, std::move(sid) });
    }
    return TRUE;
}

namespace {
WINAPI HANDLE set_windows_hook_impl(int idHook, void *lpfn, bool wide)
{
    typedef HANDLE (WINAPI *swh_t)(int, void *, HINSTANCE, DWORD);
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *s1, *s2, *s3;
    auto pSwh = wide ? u_fn<swh_t>(&s1, "user32", "SetWindowsHookExW")
                     : u_fn<swh_t>(&s2, "user32", "SetWindowsHookExA");
    auto pGtid = u_fn<gtid_t>(&s3, "kernel32", "GetCurrentThreadId");
    if (!pSwh || !pGtid) return nullptr;
    if (__atomic_load_n(&g_uext_tid_live, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(uext_lock);
        if (!g_legacy_hooks.empty()) {
            uext_prune_dead_legacy_hooks_locked();
            uext_sync_tid_live_locked();
        }
    }
    DWORD tid = pGtid();
    HANDLE hh = pSwh(idHook, lpfn, nullptr, tid);
    if (hh) {
        bool oom = false;
        {
            tt::SysvScopedLock l(uext_lock);
            if (!tt::try_vec_grow(g_legacy_hooks, g_legacy_hooks.size() + 1)) {
                oom = true;
            } else {
                g_legacy_hooks.push_back({ idHook, lpfn, hh, tid });
                uext_sync_tid_live_locked();
            }
        }
        if (oom) {
            typedef BOOL (WINAPI *uwh_t)(HANDLE);
            static void *s_uwh;
            if (auto pUwh = u_fn<uwh_t>(&s_uwh, "user32", "UnhookWindowsHookEx")) pUwh(hh);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    }
    return hh;
}
} // namespace
static WINAPI HANDLE tt_SetWindowsHookW(int idHook, void *lpfn)
{
    return set_windows_hook_impl(idHook, lpfn, true);
}
static WINAPI HANDLE tt_SetWindowsHookA(int idHook, void *lpfn)
{
    return set_windows_hook_impl(idHook, lpfn, false);
}

static WINAPI BOOL tt_UnhookWindowsHook(int nCode, void *pfnFilterProc)
{
    typedef BOOL (WINAPI *uwh_t)(HANDLE);
    static void *slot_;
    auto pUwh = u_fn<uwh_t>(&slot_, "user32", "UnhookWindowsHookEx");
    if (!pUwh) return FALSE;
    for (;;) {
        HANDLE hh = nullptr;
        {
            tt::SysvScopedLock l(uext_lock);
            uext_prune_dead_legacy_hooks_locked();
            for (size_t i = g_legacy_hooks.size(); i > 0; i--) {
                if (g_legacy_hooks[i - 1].id == nCode && g_legacy_hooks[i - 1].fn == pfnFilterProc) {
                    hh = g_legacy_hooks[i - 1].hhook;
                    g_legacy_hooks.erase(g_legacy_hooks.begin() + (long)(i - 1));
                    break;
                }
            }
            uext_sync_tid_live_locked();
        }
        if (!hh) return FALSE;
        if (pUwh(hh)) return TRUE;
    }
}

static WINAPI BOOL tt_User32InitializeImmEntryTable(DWORD magic)
{
    if (magic != 0x19650412u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    __atomic_store_n(&g_imm_entry_table_init, 1, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_UserClientDllInitialize(HINSTANCE hinst, DWORD reason, void *reserved)
{
    (void)reserved;
    if (reason > 3u) return FALSE;
    if (reason == 1u /* DLL_PROCESS_ATTACH */) {
        tt::SysvScopedLock l(uext_lock);
        g_user32_hinst = hinst;
    } else if (reason == 3u /* DLL_THREAD_DETACH */) {
        typedef DWORD (WINAPI *gtid_t)(void);
        static void *slot_;
        auto pGtid = u_fn<gtid_t>(&slot_, "kernel32", "GetCurrentThreadId");
        DWORD tid = pGtid ? pGtid() : 0;
        tt::SysvScopedLock l(uext_lock);
        g_sys_thread_flags.erase(tid);
        g_msg_queue_size.erase(tid);
        uext_erase_legacy_hooks_tid_locked(tid);
        uext_sync_tid_live_locked();
    }
    return TRUE;
}

static WINAPI UINT tt_UserRealizePalette(HDC hdc)
{
    typedef UINT (WINAPI *rp_t)(HDC);
    static void *slot_;
    auto fn = u_fn<rp_t>(&slot_, "gdi32", "RealizePalette");
    return fn ? fn(hdc) : (UINT)-1;
}

static WINAPI BOOL tt_UserRegisterWowHandlers(const void *in, void *out)
{
    if (!in || !out || !tt_mem_readable(in, sizeof(void *)) || !tt_poke((void **)out, (void *)nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::ScopedLock l(uext_lock);
        g_wow_handlers = in;
    }
    return TRUE;
}

static WINAPI DWORD tt_UserSignalProc(UINT uCode, DWORD dwThreadOrProcessID, DWORD dwFlags, HMODULE hMod)
{
    (void)dwFlags; (void)hMod;
    if (uCode == 0 && dwThreadOrProcessID == 0)
        return ERROR_INVALID_PARAMETER;
    tt::ScopedLock l(uext_lock);
    g_last_signal_code = uCode;
    g_last_signal_id = dwThreadOrProcessID;
    return 0;
}

/* Win11 26100 i386 user32!ConvertToInterceptWindow (@4 = 1 arg); x64 keeps (HWND, BOOL) for win32u forwarder. */
#if TT_64
static WINAPI BOOL tt_ConvertToInterceptWindow(HWND hwnd, BOOL fConvert)
#else
static WINAPI BOOL tt_ConvertToInterceptWindow(HWND hwnd)
#endif
{
#if !TT_64
    BOOL fConvert = TRUE;
#endif
    if (!hwnd || !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(uext_lock);
    if (fConvert) {
        if (g_intercept_windows.find(hwnd) == g_intercept_windows.end()) {
            if (!tt::try_hash_insert_probe(g_intercept_windows)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_intercept_windows.insert(hwnd);
        }
    } else g_intercept_windows.erase(hwnd);
    uext_sync_hwnd_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_IsInterceptWindow(HWND hwnd, BOOL *pfIntercept)
{
    if (!hwnd || (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, NULL))) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pfIntercept) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL val = FALSE;
    {
        tt::ScopedLock l(uext_lock);
        val = g_intercept_windows.count(hwnd) ? TRUE : FALSE;
    }
    if (!tt_poke((uint32_t *)pfIntercept, (uint32_t)val)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnterMoveSizeLoop(HWND hwnd, POINT pt, UINT hitTest)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (w->thread != tt_current() || (w->style & WS_DISABLED) || w->maximized || w->fullscreen)
        return FALSE;
    if (w->parent && tt_window_get(w->parent))
        return FALSE;
    UINT sc = 0;
    bool is_resize = false;
    if (hitTest == 0u || hitTest == 2u /* HTCAPTION */) {
        sc = (hitTest == 2u) ? 0xF012u /* SC_MOVE | HTCAPTION */ : 0xF010u /* SC_MOVE */;
    } else if (hitTest >= 10u /* HTLEFT */ && hitTest <= 17u /* HTBOTTOMRIGHT */) {
        sc = 0xF000u /* SC_SIZE */ + (hitTest - 9u);
        is_resize = true;
    } else {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (is_resize && (!(w->style & 0x00040000u /* WS_THICKFRAME */) || !w->visible))
        return FALSE;
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    static void *s_dwp;
    auto pDwp = u_fn<dwp_t>(&s_dwp, "user32", "DefWindowProcW");
    if (!pDwp) return FALSE;
    tt_set_last_error(0);
    LPARAM lp = (LPARAM)((((DWORD)(WORD)pt.y) << 16) | (WORD)pt.x);
    pDwp(hwnd, 0x0112u /* WM_SYSCOMMAND */, (WPARAM)sc, lp);
    return TRUE;
}

static WINAPI BOOL tt_RegisterTouchpadCapableThread(BOOL fCapable)
{
    static void *s_gtid;
    auto pGtid = u_fn<DWORD (WINAPI *)(void)>(&s_gtid, "kernel32", "GetCurrentThreadId");
    DWORD tid = pGtid ? pGtid() : 0;
    tt::SysvScopedLock l(uext_lock);
    if (fCapable) {
        if (g_touchpad_threads.find(tid) == g_touchpad_threads.end()) {
            if (!tt::try_hash_insert_probe(g_touchpad_threads)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_touchpad_threads.insert(tid);
        }
    } else g_touchpad_threads.erase(tid);
    uext_sync_tid_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_RegisterTouchpadCapableWindow(HWND hwnd, BOOL fCapable)
{
    if (!hwnd || !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(uext_lock);
    if (fCapable) {
        if (g_touchpad_windows.find(hwnd) == g_touchpad_windows.end()) {
            if (!tt::try_hash_insert_probe(g_touchpad_windows)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_touchpad_windows.insert(hwnd);
        }
    } else g_touchpad_windows.erase(hwnd);
    uext_sync_hwnd_live_locked();
    return TRUE;
}

static WINAPI BOOL tt_SetMaxTouchpadSensitivity(BOOL forceMaxSensitivity)
{
    tt::ScopedLock l(uext_lock);
    g_max_touchpad_sensitivity = forceMaxSensitivity ? 1u : 0u;
    return TRUE;
}

TT_EXPORTS("user32", user32_ui_ext,
    TT_X(AnimateWindow), TT_X(AnyPopup), TT_X(ArrangeIconicWindows),
    { "BroadcastSystemMessage", (void *)tt_BroadcastSystemMessageA },
    TT_X(BroadcastSystemMessageA), TT_X(BroadcastSystemMessageW),
    TT_X(BroadcastSystemMessageExA), TT_X(BroadcastSystemMessageExW),
    TT_X(CascadeWindows), TT_X(TileWindows),
    TT_X(CascadeChildWindows), TT_X(TileChildWindows),
    TT_X(CreateMDIWindowA), TT_X(CreateMDIWindowW),
    TT_X(RegisterShellHookWindow), TT_X(DeregisterShellHookWindow),
    TT_X(DlgDirListA), TT_X(DlgDirListW), TT_X(DlgDirListComboBoxA), TT_X(DlgDirListComboBoxW),
    TT_X(DlgDirSelectExA), TT_X(DlgDirSelectExW), TT_X(DlgDirSelectComboBoxExA), TT_X(DlgDirSelectComboBoxExW),
    TT_X(DrawAnimatedRects), TT_X(DrawCaption), TT_X(DrawCaptionTempA), TT_X(DrawCaptionTempW),
    TT_X(CalcMenuBar), TT_X(DrawMenuBarTemp),
    TT_X(ExcludeUpdateRgn), TT_X(PaintDesktop), TT_X(PaintMonitor), TT_X(OpenIcon),
    { "GetAltTabInfo", (void *)tt_GetAltTabInfoA }, TT_X(GetAltTabInfoA), TT_X(GetAltTabInfoW),
    TT_X(GetKBCodePage), TT_X(GetListBoxInfo),
    TT_X(GetProcessDefaultLayout), TT_X(SetProcessDefaultLayout),
    TT_X(GetWindowWord), TT_X(SetWindowWord),
    TT_X(InternalGetWindowText), TT_X(InternalGetWindowIcon),
    TT_X(LockWorkStation), TT_X(OemKeyScan),
    TT_X(PrivateExtractIconsA), TT_X(PrivateExtractIconsW),
    TT_X(PrivateExtractIconExA), TT_X(PrivateExtractIconExW),
    TT_X(SetSystemCursor), TT_X(UserHandleGrantAccess),
    TT_X(SetAdditionalForegroundBoostProcesses),
    TT_X(SendIMEMessageExA), TT_X(SendIMEMessageExW),
    TT_X(WINNLSEnableIME), TT_X(WINNLSGetEnableStatus), TT_X(WINNLSGetIMEHotkey),
    TT_X(AlignRects), TT_X(CalcChildScroll), TT_X(ScrollChildren),
    TT_X(ChangeMenuA), TT_X(ChangeMenuW),
    TT_X(CharNextExW), TT_X(CharPrevExW),
    TT_X(DelegateInput), TT_X(UndelegateInput), TT_X(DragObject),
    TT_X(GetAppCompatFlags), TT_X(GetAppCompatFlags2),
    TT_X(GetInternalWindowPos), TT_X(SetInternalWindowPos),
    TT_X(GetProgmanWindow), TT_X(SetProgmanWindow),
    TT_X(GetTaskmanWindow), TT_X(SetTaskmanWindow),
    TT_X(SetShellWindow), TT_X(SetShellWindowEx),
    TT_X(IsWindowRedirectedForPrint),
    TT_X(SetSystemTimer), TT_X(KillSystemTimer),
    TT_X(LoadKeyboardLayoutEx), TT_X(LoadLocalFonts),
    TT_X(RealGetWindowClass),
    TT_X(RegisterLogonProcess), TT_X(RegisterServicesProcess),
    TT_X(RegisterSystemThread), TT_X(RegisterTasklist),
    TT_X(RegisterUserApiHook), TT_X(UnregisterUserApiHook),
    TT_X(SetDebugErrorLevel), TT_X(SetDeskWallpaper),
    TT_X(SetLogonNotifyWindow), TT_X(SetMessageQueue),
    TT_X(SetProcessLaunchForegroundPolicy), TT_X(SetSysColorsTemp),
    TT_X(SetSystemMenu), TT_X(SetWindowCompositionAttribute),
    TT_X(SetWindowStationUser),
    TT_X(SetWindowsHookA), TT_X(SetWindowsHookW), TT_X(UnhookWindowsHook),
    TT_X(User32InitializeImmEntryTable), TT_X(UserClientDllInitialize),
    TT_X(UserRealizePalette), TT_X(UserRegisterWowHandlers), TT_X(UserSignalProc),
    TT_X(ConvertToInterceptWindow), TT_X(IsInterceptWindow), TT_X(EnterMoveSizeLoop),
    TT_X(RegisterTouchpadCapableThread), TT_X(RegisterTouchpadCapableWindow), TT_X(SetMaxTouchpadSensitivity))
