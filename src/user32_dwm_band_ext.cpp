/*
 * user32_dwm_band_ext.cpp: Wave U32-1 (Topic 556) — user32.dll Window Bands,
 * DWM/DirectComposition/Visual Identifiers, win32u direct wrappers, documented
 * user32 gaps, and CoreWindow/Modern Shell window actions (57 exports; paired
 * with gSharedInfo/gapfnScSendMessage in loader.cpp and SetProcessRestrictionExemption
 * in user32_misc.cpp for 59 missing + 1 stub = 60 items).
 */
#include "user32_internal.h"
#include "display.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <pthread.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern bool tt_user32_restriction_exemption_enabled(void); /* src/user32_misc.cpp */
extern bool tt_user32_get_comp_attr(tt_window *w, DWORD attrib, std::vector<uint8_t> &out); /* src/user32_ui_ext.cpp */

namespace {

constexpr DWORD U32_ERR_ACCESS_DENIED         = 5u;
constexpr DWORD U32_ERR_INVALID_HANDLE        = 6u;
constexpr DWORD U32_ERR_NOT_ENOUGH_MEMORY     = 8u;
constexpr DWORD U32_ERR_INVALID_PARAMETER     = 87u;
constexpr DWORD U32_ERR_INSUFFICIENT_BUFFER   = 122u;
constexpr DWORD U32_ERR_ALREADY_EXISTS        = 183u;
constexpr DWORD U32_ERR_NOACCESS              = 998u;
constexpr DWORD U32_ERR_NOT_FOUND             = 1168u;
constexpr DWORD U32_ERR_INVALID_WINDOW_HANDLE = 1400u;

constexpr DWORD ZBID_DEFAULT_          = 0u;
constexpr DWORD ZBID_DESKTOP_          = 1u;
constexpr DWORD ZBID_ABOVELOCK_UX_     = 18u;

constexpr UINT CURSOR_SCALING_NONE_    = 1u;
constexpr UINT CURSOR_SCALING_DEFAULT_ = 2u;

constexpr UINT TDF_REGISTER_           = 1u;
constexpr UINT TDF_UNREGISTER_         = 2u;

struct WINDOWCOMPOSITIONATTRIBDATA_ {
    DWORD Attrib;
    void *pvData;
    SIZE_T cbData;
};

struct PROCESS_UICONTEXT_INFORMATION_ {
    DWORD Context;
    DWORD Flags;
};

struct LUID_ {
    DWORD LowPart;
    LONG HighPart;
};

struct U32_GUID_ {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
};

struct DcompTargetKey {
    tt_window *w;
    bool topmost;
    bool operator==(const DcompTargetKey &o) const { return w == o.w && topmost == o.topmost; }
};

struct DcompTargetKeyHash {
    size_t operator()(const DcompTargetKey &k) const {
        return std::hash<uintptr_t>{}((uintptr_t)k.w) ^ (k.topmost ? 0x9e3779b9u : 0u);
    }
};

struct TransitionState {
    DWORD a2, a3, a4, a5, a6, a7;
};

struct MoveSizeState {
    UINT mode;
    LPARAM lparam;
};

pthread_mutex_t g_u32_ext_lock = PTHREAD_MUTEX_INITIALIZER;

/* All 15 per-window containers are keyed by live tt_window* (never freed; w->destroyed set atomically
 * on DestroyWindow) so recycled HWND values can never inherit stale state from dead windows. */
std::unordered_map<tt_window *, DWORD> g_window_bands;
std::unordered_map<tt_window *, DWORD> g_window_band_flags;
std::unordered_set<tt_window *> g_tooltip_dismiss;
std::unordered_map<tt_window *, TransitionState> g_comp_transitions;
std::unordered_map<tt_window *, U32_GUID_> g_visual_ids;
std::unordered_map<DcompTargetKey, HANDLE, DcompTargetKeyHash> g_dcomp_targets;
uintptr_t g_next_dcomp_target = 0x44430001u;
std::unordered_map<tt_window *, BOOL> g_overlay_windows;
std::unordered_map<tt_window *, DWORD> g_suppressed_actions;
std::unordered_map<tt_window *, DWORD> g_last_window_action;
std::unordered_map<tt_window *, DWORD> g_shell_mgmt_behavior;
std::unordered_map<tt_window *, MoveSizeState> g_move_size_state;
std::unordered_set<tt_window *> g_display_change_suppressed;
std::unordered_set<tt_window *> g_cloaked_notify;
std::unordered_set<tt_window *> g_custom_dock_targets;
std::unordered_set<tt_window *> g_core_windows;
std::vector<HWND> g_covered_windows;

uint64_t g_dwm_update_id = 1;
uint32_t g_dwm_kernel_started = 1;
uint32_t g_dwm_screen_updates_locked = 0;
uint32_t g_dwm_notifications_enabled = 1;
uint32_t g_dwm_composited = 1;
uint32_t g_dwm_remote_occluded = 0;
uint32_t g_dwm_hittest_release_gen = 0;
uint32_t g_start_glass_flags = 0;
uint32_t g_redirection_started = 1;
HANDLE g_remote_occlusion_event = nullptr;

__thread UINT tl_cursor_creation_scaling = CURSOR_SCALING_DEFAULT_;

template <class F>
static inline F u32_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}


static inline DWORD current_tid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "kernel32", "GetCurrentThreadId");
    return fn ? fn() : 0u;
}

static inline DWORD current_pid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "kernel32", "GetCurrentProcessId");
    return fn ? fn() : 0u;
}

static inline HWND desktop_hwnd(void)
{
    typedef HWND (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "user32", "GetDesktopWindow");
    return fn ? fn() : HWND_FROM_INDEX(DESKTOP_INDEX);
}

static inline bool guid_equal(const U32_GUID_ &a, const U32_GUID_ &b)
{
    return memcmp(&a, &b, sizeof(U32_GUID_)) == 0;
}

static inline bool valid_wnd_or_foreign(HWND hwnd, tt_window **out_w, tt_xwin_info *out_xi)
{
    tt_window *w = tt_window_get(hwnd);
    if (w) {
        if (out_w) *out_w = w;
        return true;
    }
    if (out_w) *out_w = nullptr;
    tt_xwin_info xi{};
    if (tt_user32::foreign(hwnd, &xi)) {
        if (out_xi) *out_xi = xi;
        return true;
    }
    return false;
}

static inline bool window_dead(const tt_window *w)
{
    return !w || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
}

static void prune_dead_windows_locked(void)
{
    /* amortized (each insert calls this): a sweep costs the maps' size, so it runs once per that many calls */
    static size_t prune_calls, prune_every = 64;
    if (++prune_calls < prune_every) return;
    prune_calls = 0;
    size_t left = 0;
    auto prune_map = [&left](auto &m) {
        for (auto it = m.begin(); it != m.end(); ) {
            if (window_dead(it->first)) it = m.erase(it);
            else ++it;
        }
        left += m.size();
    };
    auto prune_set = [&left](auto &s) {
        for (auto it = s.begin(); it != s.end(); ) {
            if (window_dead(*it)) it = s.erase(it);
            else ++it;
        }
        left += s.size();
    };
    prune_map(g_window_bands);
    prune_map(g_window_band_flags);
    prune_set(g_tooltip_dismiss);
    prune_map(g_comp_transitions);
    prune_map(g_visual_ids);
    prune_map(g_overlay_windows);
    prune_map(g_suppressed_actions);
    prune_map(g_last_window_action);
    prune_map(g_shell_mgmt_behavior);
    prune_map(g_move_size_state);
    prune_set(g_display_change_suppressed);
    prune_set(g_cloaked_notify);
    prune_set(g_custom_dock_targets);
    prune_set(g_core_windows);
    for (auto it = g_dcomp_targets.begin(); it != g_dcomp_targets.end(); ) {
        if (window_dead(it->first.w)) it = g_dcomp_targets.erase(it);
        else ++it;
    }
    left += g_dcomp_targets.size();
    prune_every = left > 64 ? left : 64;
}

static bool probe_window_strings(const WCHAR *lpClassName, const WCHAR *lpWindowName)
{
    if (!lpClassName) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return false;
    }
    if ((uintptr_t)lpClassName > 0xFFFFu && !tt_safe_cwcsnlen(lpClassName, SIZE_MAX, nullptr)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return false;
    }
    if (lpWindowName && !tt_safe_cwcsnlen(lpWindowName, SIZE_MAX, nullptr)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return false;
    }
    return true;
}

} // namespace

/* ============================================================================
 * 1. win32u Direct Wrappers (3 exports)
 * ============================================================================ */

static WINAPI HANDLE tt_DeferWindowPosAndBand(HANDLE hdwp, HWND hwnd, HWND after,
                                              int x, int y, int cx, int cy,
                                              UINT flags, UINT band)
{
    if (band > ZBID_ABOVELOCK_UX_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_window *w = tt_window_get(hwnd);
    if (w && band != ZBID_DEFAULT_ && band != ZBID_DESKTOP_ && tt_is_child(w)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef HANDLE (WINAPI *fn_t)(HANDLE, HWND, HWND, int, int, int, int, UINT, UINT, UINT);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserDeferWindowPosAndBand");
    HANDLE res = fn ? fn(hdwp, hwnd, after, x, y, cx, cy, flags, band, 0u) : nullptr;
    if (res && band != ZBID_DEFAULT_) {
        tt_window *lw = tt_window_get(hwnd);
        if (lw && !tt_is_child(lw)) {
            tt::SysvScopedLock l(g_u32_ext_lock);
            prune_dead_windows_locked();
            auto it = g_window_bands.find(lw);
            if (it != g_window_bands.end()) it->second = band;
            else if (tt::try_hash_insert_probe(g_window_bands)) g_window_bands.emplace(lw, band);
        }
    }
    return res;
}

static WINAPI BOOL tt_EndDeferWindowPosEx(HANDLE hdwp, BOOL bAsync)
{
    typedef BOOL (WINAPI *fn_t)(HANDLE, BOOL);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserEndDeferWindowPosEx");
    return fn ? fn(hdwp, bAsync) : FALSE;
}

/* -noname user32 #2561/#2705/#2546: Windows' user32 forwards them to their win32u system calls */
static WINAPI BOOL tt_EnableMouseInPointerForThread(void)
{
    typedef BOOL (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserEnableMouseInPointerForThread");
    return fn ? fn() : FALSE;
}

static WINAPI BOOL tt_IsChildWindowDpiMessageEnabled(HWND hwnd)
{
    typedef BOOL (WINAPI *fn_t)(HWND);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserIsChildWindowDpiMessageEnabled");
    return fn ? fn(hwnd) : FALSE;
}

static WINAPI BOOL tt_RegisterTouchPadCapable(BOOL capable)
{
    typedef BOOL (WINAPI *fn_t)(BOOL);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserRegisterTouchPadCapable");
    return fn ? fn(capable) : FALSE;
}

static WINAPI int tt_GetWindowRgnEx(HWND hwnd, HANDLE hrgn, UINT flags)
{
    if (flags != 0u) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    typedef int (WINAPI *fn_t)(HWND, HANDLE, UINT);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "win32u", "NtUserGetWindowRgnEx");
    return fn ? fn(hwnd, hrgn, flags) : 0;
}

/* ============================================================================
 * 2. Documented user32 Exports (3 exports)
 * ============================================================================ */

static WINAPI BOOL tt_IsWow64Message(void)
{
    /* Native 64-bit / same-arch message queue: messages do not originate from a WOW64 cross-arch sender. */
    tt_thread *t = tt_ensure_thread();
    return (t && tt_user32::queue_of(t) == nullptr) ? FALSE : FALSE;
}

static WINAPI BOOL tt_RegisterForTooltipDismissNotification(HWND hwnd, UINT tdFlags)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (tdFlags != TDF_REGISTER_ && tdFlags != TDF_UNREGISTER_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    if (tdFlags == TDF_REGISTER_) {
        prune_dead_windows_locked();
        if (g_tooltip_dismiss.find(w) == g_tooltip_dismiss.end()) {
            if (!tt::try_hash_insert_probe(g_tooltip_dismiss)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_tooltip_dismiss.insert(w);
        }
        return TRUE;
    }
    if (g_tooltip_dismiss.erase(w) == 0) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI UINT tt_SetThreadCursorCreationScaling(UINT cursorDpi)
{
    if (cursorDpi != CURSOR_SCALING_NONE_ &&
        cursorDpi != CURSOR_SCALING_DEFAULT_ &&
        (cursorDpi < 96u || cursorDpi > 960u)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0u;
    }
    UINT prev = tl_cursor_creation_scaling;
    tl_cursor_creation_scaling = cursorDpi;
    return prev;
}

/* ============================================================================
 * 3. Window Bands, Creation, TopLevel, Region & Composition (14 exports)
 * ============================================================================ */

static WINAPI HWND tt_CreateWindowInBand(DWORD dwExStyle, const WCHAR *lpClassName, const WCHAR *lpWindowName,
                                         DWORD dwStyle, int x, int y, int nWidth, int nHeight,
                                         HWND hWndParent, HMENU hMenu, HINSTANCE hInstance,
                                         void *lpParam, DWORD dwBand)
{
    if (dwBand > ZBID_ABOVELOCK_UX_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!probe_window_strings(lpClassName, lpWindowName)) return nullptr;
    typedef HWND (WINAPI *fn_t)(DWORD, const WCHAR *, const WCHAR *, DWORD,
                                int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "user32", "CreateWindowExW");
    if (!fn) return nullptr;
    HWND hwnd = fn(dwExStyle, lpClassName, lpWindowName, dwStyle,
                   x, y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);
    if (hwnd) {
        tt_window *w = tt_window_get(hwnd);
        if (w) {
            DWORD eff_band = (tt_is_child(w) || dwBand == ZBID_DEFAULT_) ? ZBID_DESKTOP_ : dwBand;
            bool oom = false;
            {
                tt::SysvScopedLock l(g_u32_ext_lock);
                prune_dead_windows_locked();
                auto it = g_window_bands.find(w);
                if (it != g_window_bands.end()) {
                    it->second = eff_band;
                } else if (!tt::try_hash_insert_probe(g_window_bands)) {
                    oom = true;
                } else {
                    g_window_bands.emplace(w, eff_band);
                }
            }
            if (oom) {
                typedef BOOL (WINAPI *dw_t)(HWND);
                static void *dw_slot = nullptr;
                if (auto dw_fn = u32_fn<dw_t>(&dw_slot, "user32", "DestroyWindow")) dw_fn(hwnd);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
        }
    }
    return hwnd;
}

static WINAPI HWND tt_CreateWindowInBandEx(DWORD dwExStyle, const WCHAR *lpClassName, const WCHAR *lpWindowName,
                                           DWORD dwStyle, int x, int y, int nWidth, int nHeight,
                                           HWND hWndParent, HMENU hMenu, HINSTANCE hInstance,
                                           void *lpParam, DWORD dwBand, DWORD dwInternalFlag)
{
    if (dwBand > ZBID_ABOVELOCK_UX_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    HWND hwnd = tt_CreateWindowInBand(dwExStyle, lpClassName, lpWindowName, dwStyle,
                                      x, y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam, dwBand);
    if (hwnd && dwInternalFlag) {
        tt_window *w = tt_window_get(hwnd);
        if (w) {
            bool oom = false;
            {
                tt::SysvScopedLock l(g_u32_ext_lock);
                prune_dead_windows_locked();
                auto it = g_window_band_flags.find(w);
                if (it != g_window_band_flags.end()) {
                    it->second = dwInternalFlag;
                } else if (!tt::try_hash_insert_probe(g_window_band_flags)) {
                    g_window_bands.erase(w);
                    oom = true;
                } else {
                    g_window_band_flags.emplace(w, dwInternalFlag);
                }
            }
            if (oom) {
                typedef BOOL (WINAPI *dw_t)(HWND);
                static void *dw_slot = nullptr;
                if (auto dw_fn = u32_fn<dw_t>(&dw_slot, "user32", "DestroyWindow")) dw_fn(hwnd);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
        }
    }
    return hwnd;
}

static WINAPI HWND tt_CreateWindowIndirect(const void *pParam)
{
    if (!pParam) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    CREATESTRUCTW cs{};
    if (!tt_peek_copy(&cs, pParam, sizeof(cs))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return nullptr;
    }
    if (!probe_window_strings((const WCHAR *)cs.lpszClass, (const WCHAR *)cs.lpszName)) return nullptr;
    typedef HWND (WINAPI *fn_t)(DWORD, const WCHAR *, const WCHAR *, DWORD,
                                int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "user32", "CreateWindowExW");
    if (!fn) return nullptr;
    return fn(cs.dwExStyle, (const WCHAR *)cs.lpszClass, (const WCHAR *)cs.lpszName, (DWORD)cs.style,
              cs.x, cs.y, cs.cx, cs.cy, cs.hwndParent, cs.hMenu, cs.hInstance, cs.lpCreateParams);
}

static WINAPI HWND tt_GetTopLevelWindow(HWND hwnd)
{
    if (!hwnd) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    if (hwnd == desktop_hwnd()) return nullptr;
    tt_window *w = nullptr;
    tt_xwin_info xi{};
    if (!valid_wnd_or_foreign(hwnd, &w, &xi)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    HWND root = tt_user32::tt_GetAncestor(hwnd, 2u /* GA_ROOT */);
    if (!root || root == desktop_hwnd()) return nullptr;
    return root;
}

static WINAPI BOOL tt_GetWindowBand(HWND hwnd, DWORD *pdwBand)
{
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pdwBand) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pdwBand, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    DWORD band = ZBID_DESKTOP_;
    if (w) {
        tt::SysvScopedLock l(g_u32_ext_lock);
        auto it = g_window_bands.find(w);
        if (it != g_window_bands.end()) band = it->second;
    }
    if (!tt_poke_copy(pdwBand, &band, sizeof(band))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetWindowCompositionAttribute(HWND hwnd, void *pAttrData)
{
    tt_window *w = nullptr;
    tt_xwin_info xi{};
    if (!valid_wnd_or_foreign(hwnd, &w, &xi)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pAttrData) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    WINDOWCOMPOSITIONATTRIBDATA_ d{};
    if (!tt_peek_copy(&d, pAttrData, sizeof(d))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (d.Attrib == 0u || d.Attrib > 64u) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (d.cbData > 0u) {
        if (!d.pvData) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_write(d.pvData, d.cbData)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    std::vector<uint8_t> stored;
    if (w && tt_user32_get_comp_attr(w, d.Attrib, stored)) {
        if (stored.size() > d.cbData) {
            tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (d.cbData > 0u) {
            if (!tt_poke_zero(d.pvData, d.cbData) ||
                (!stored.empty() && !tt_poke_copy(d.pvData, stored.data(), stored.size()))) {
                tt_set_last_error(U32_ERR_NOACCESS);
                return FALSE;
            }
        }
        return TRUE;
    }
    if (d.cbData > 0u && !tt_poke_zero(d.pvData, d.cbData)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    bool poke_ok = true;
    if (d.Attrib == 1u /* WCA_NCRENDERING_ENABLED */ && d.cbData >= sizeof(BOOL)) {
        BOOL on = TRUE;
        poke_ok = tt_poke_copy(d.pvData, &on, sizeof(on));
    } else if (d.Attrib == 8u /* WCA_EXTENDED_FRAME_BOUNDS */ && d.cbData >= sizeof(RECT)) {
        RECT r = w ? w->rect : xi.window;
        poke_ok = tt_poke_copy(d.pvData, &r, sizeof(r));
    } else if (d.Attrib == 14u /* WCA_CLOAKED */ && d.cbData >= sizeof(DWORD)) {
        DWORD cloaked = 0u;
        poke_ok = tt_poke_copy(d.pvData, &cloaked, sizeof(cloaked));
    }
    if (!poke_ok) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetWindowCompositionInfo(HWND hwnd, void *pCompInfo)
{
    if (!valid_wnd_or_foreign(hwnd, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pCompInfo) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD first = 0u;
    if (!tt_peek_copy(&first, pCompInfo, sizeof(first))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    size_t sz = (first >= 8u && first <= 1024u) ? (size_t)first : (2u * sizeof(DWORD));
    BYTE out_buf[1024] = {};
    DWORD composited = __atomic_load_n(&g_dwm_composited, __ATOMIC_RELAXED) ? 1u : 0u;
    if (first >= 8u && first <= 1024u) {
        memcpy(out_buf, &first, sizeof(first));
        memcpy(out_buf + sizeof(DWORD), &composited, sizeof(composited));
    } else {
        memcpy(out_buf, &composited, sizeof(composited));
    }
    if (!tt_poke_copy(pCompInfo, out_buf, sz)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetWindowMinimizeRect(HWND hwnd, RECT *lprc)
{
    tt_window *w = nullptr;
    tt_xwin_info xi{};
    if (!valid_wnd_or_foreign(hwnd, &w, &xi)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!lprc) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lprc, sizeof(RECT))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    int mi = w ? tt_user32::window_monitor(w) : xi.monitor;
    if (mi < 0 || mi >= tt_wl_monitor_count()) mi = 0;
    RECT m = tt_user32::monitor_rect(mi);
    int64_t bar_h = 40;
    int64_t btn_w = 160;
    int64_t mw = (int64_t)m.right - (int64_t)m.left;
    int64_t mh = (int64_t)m.bottom - (int64_t)m.top;
    RECT out{};
    out.left = m.left;
    out.top = (mh > bar_h) ? (LONG)((int64_t)m.bottom - bar_h) : m.top;
    out.right = (mw > btn_w) ? (LONG)((int64_t)m.left + btn_w) : m.right;
    out.bottom = m.bottom;
    if (!tt_poke_copy(lprc, &out, sizeof(out))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_GetWindowProcessHandle(HWND hwnd, DWORD dwDesiredAccess)
{
    tt_window *w = nullptr;
    tt_xwin_info xi{};
    if (!valid_wnd_or_foreign(hwnd, &w, &xi)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    DWORD pid = w ? current_pid() : tt_win_id(tt_xwin_owner(hwnd, nullptr));
    if (!pid) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    DWORD access = dwDesiredAccess ? dwDesiredAccess : 0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */;
    typedef HANDLE (WINAPI *fn_t)(DWORD, BOOL, DWORD);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "kernel32", "OpenProcess");
    return fn ? fn(access, FALSE, pid) : nullptr;
}

static WINAPI BOOL tt_IsInDesktopWindowBand(HWND hwnd)
{
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    DWORD band = ZBID_DESKTOP_;
    if (w) {
        tt::SysvScopedLock l(g_u32_ext_lock);
        auto it = g_window_bands.find(w);
        if (it != g_window_bands.end()) band = it->second;
    }
    return (band == ZBID_DESKTOP_ || band == ZBID_DEFAULT_) ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsTopLevelWindow(HWND hwnd)
{
    if (!hwnd || hwnd == desktop_hwnd()) return FALSE;
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_xwin_info xi{};
        if (tt_user32::foreign(hwnd, &xi))
            return (!tt_is_child_style(xi.style) && (!xi.parent || (HWND)(uintptr_t)xi.parent == desktop_hwnd())) ? TRUE : FALSE;
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    return (!tt_is_child(w) && !w->message_only) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SetWindowBand(HWND hwnd, HWND hwndInsertAfter, DWORD dwBand)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwBand == ZBID_DEFAULT_ || dwBand > ZBID_ABOVELOCK_UX_ || tt_is_child(w)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (hwndInsertAfter) {
        intptr_t sv = (intptr_t)hwndInsertAfter;
        bool special = (sv == 1 /* HWND_BOTTOM */ || sv == -1 /* HWND_TOPMOST */ || sv == -2 /* HWND_NOTOPMOST */);
        if (!special && !tt_window_get(hwndInsertAfter) && !tt_xwin_owner(hwndInsertAfter, nullptr)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
        static void *slot = nullptr;
        auto fn = u32_fn<swp_t>(&slot, "user32", "SetWindowPos");
        if (!fn || !fn(hwnd, hwndInsertAfter, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE))
            return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_window_bands.find(w);
    if (it == g_window_bands.end()) {
        if (!tt::try_hash_insert_probe(g_window_bands)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_window_bands.emplace(w, dwBand);
    } else {
        it->second = dwBand;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetWindowCompositionTransition(HWND hwnd, DWORD a2, DWORD a3, DWORD a4,
                                                     DWORD a5, DWORD a6, DWORD a7)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_comp_transitions.find(w);
    if (it == g_comp_transitions.end()) {
        if (!tt::try_hash_insert_probe(g_comp_transitions)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_comp_transitions.emplace(w, TransitionState{ a2, a3, a4, a5, a6, a7 });
    } else {
        it->second = { a2, a3, a4, a5, a6, a7 };
    }
    return TRUE;
}

static WINAPI int tt_SetWindowRgnEx(HWND hwnd, HANDLE hrgn, UINT uFlags)
{
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    typedef int (WINAPI *fn_t)(HWND, HANDLE, BOOL);
    static void *slot = nullptr;
    auto fn = u32_fn<fn_t>(&slot, "user32", "SetWindowRgn");
    return fn ? fn(hwnd, hrgn, (uFlags & 1u) ? TRUE : FALSE) : 0;
}

/* ============================================================================
 * 4. DComposition, Visual Identifiers, DWM & Redirection (24 exports)
 * ============================================================================ */

static WINAPI BOOL tt_AddVisualIdentifier(HWND hwnd, const U32_GUID_ *pVisualId)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pVisualId) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    U32_GUID_ id{};
    if (!tt_probe_read(pVisualId, sizeof(id)) || !tt_peek_copy(&id, pVisualId, sizeof(id))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_visual_ids.find(w);
    if (it == g_visual_ids.end()) {
        if (!tt::try_hash_insert_probe(g_visual_ids)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_visual_ids.emplace(w, id);
    } else {
        it->second = id;
    }
    return TRUE;
}

static WINAPI BOOL tt_RemoveVisualIdentifier(HWND hwnd)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    if (g_visual_ids.erase(w) == 0) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CreateDCompositionHwndTarget(HWND hwnd, BOOL bTopmost, HANDLE *phTarget)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!phTarget) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(phTarget, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    HANDLE h = nullptr;
    DcompTargetKey key{ w, bTopmost != FALSE };
    {
        tt::SysvScopedLock l(g_u32_ext_lock);
        prune_dead_windows_locked();
        if (g_dcomp_targets.find(key) != g_dcomp_targets.end()) {
            tt_set_last_error(U32_ERR_ALREADY_EXISTS);
            return FALSE;
        }
        if (!tt::try_hash_insert_probe(g_dcomp_targets)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        h = (HANDLE)(g_next_dcomp_target++);
        g_dcomp_targets.emplace(key, h);
    }
    if (!tt_poke_copy(phTarget, &h, sizeof(h))) {
        tt::SysvScopedLock l(g_u32_ext_lock);
        auto it = g_dcomp_targets.find(key);
        if (it != g_dcomp_targets.end() && it->second == h) g_dcomp_targets.erase(it);
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DestroyDCompositionHwndTarget(HWND hwnd, BOOL bTopmost)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    DcompTargetKey key{ w, bTopmost != FALSE };
    if (g_dcomp_targets.erase(key) == 0) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetDCompositionHwndBitmap(HWND hwnd, HANDLE *phBitmap)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!phBitmap) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(phBitmap, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    int64_t bw64 = (int64_t)w->rect.right - (int64_t)w->rect.left;
    int64_t bh64 = (int64_t)w->rect.bottom - (int64_t)w->rect.top;
    if (bw64 > INT_MAX || bh64 > INT_MAX) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    int bw = bw64 < 1 ? 1 : (int)bw64;
    int bh = bh64 < 1 ? 1 : (int)bh64;
    typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    static void *slot = nullptr;
    auto fn = u32_fn<cb_t>(&slot, "gdi32", "CreateBitmap");
    HANDLE hbmp = fn ? fn(bw, bh, 1u, 32u, nullptr) : nullptr;
    if (!hbmp) return FALSE;
    if (!tt_poke_copy(phBitmap, &hbmp, sizeof(hbmp))) {
        typedef BOOL (WINAPI *do_t)(HANDLE);
        static void *do_slot = nullptr;
        auto pDo = u32_fn<do_t>(&do_slot, "gdi32", "DeleteObject");
        if (pDo) pDo(hbmp);
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI int tt_DwmGetDxRgn(HWND hwnd, HANDLE hrgn, DWORD dwFlags)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (!hrgn) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    (void)dwFlags;
    typedef int (WINAPI *gwr_t)(HWND, HANDLE);
    static void *s_gwr = nullptr;
    auto pGwr = u32_fn<gwr_t>(&s_gwr, "user32", "GetWindowRgn");
    if (pGwr) {
        int rk = pGwr(hwnd, hrgn);
        if (rk != 0) return rk;
    }
    typedef BOOL (WINAPI *srr_t)(HANDLE, int, int, int, int);
    static void *s_srr = nullptr;
    auto pSrr = u32_fn<srr_t>(&s_srr, "gdi32", "SetRectRgn");
    if (!pSrr) return 0;
    int64_t ww64 = (int64_t)w->rect.right - (int64_t)w->rect.left;
    int64_t wh64 = (int64_t)w->rect.bottom - (int64_t)w->rect.top;
    int ww = ww64 < 0 ? 0 : (ww64 > INT_MAX ? INT_MAX : (int)ww64);
    int wh = wh64 < 0 ? 0 : (wh64 > INT_MAX ? INT_MAX : (int)wh64);
    if (!pSrr(hrgn, 0, 0, ww, wh)) return 0;
    return (ww > 0 && wh > 0) ? 2 /* SIMPLEREGION */ : 1 /* NULLREGION */;
}

static WINAPI BOOL tt_DwmGetDxSharedSurface(HWND hwnd, HANDLE *phSurface, LUID_ *pAdapterLuid,
                                            ULONG *pFmtWindow, ULONG *pPresentFlags,
                                            ULONGLONG *pWin32kUpdateId)
{
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (phSurface && !tt_probe_write(phSurface, sizeof(HANDLE))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (pAdapterLuid && !tt_probe_write(pAdapterLuid, sizeof(LUID_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (pFmtWindow && !tt_probe_write(pFmtWindow, sizeof(ULONG))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (pPresentFlags && !tt_probe_write(pPresentFlags, sizeof(ULONG))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (pWin32kUpdateId && !tt_probe_write(pWin32kUpdateId, sizeof(ULONGLONG))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (phSurface) {
        HANDLE h = nullptr;
        if (!tt_poke_copy(phSurface, &h, sizeof(h))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
    }
    if (pAdapterLuid) {
        tt_display_adapter a = {};
        tt_display_adapter_info(&a);
        LUID_ luid{ a.luid_low, a.luid_high };
        if (!tt_poke_copy(pAdapterLuid, &luid, sizeof(luid))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
    }
    if (pFmtWindow) {
        ULONG fmt = 87u; /* DXGI_FORMAT_B8G8R8A8_UNORM */
        if (!tt_poke_copy(pFmtWindow, &fmt, sizeof(fmt))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
    }
    if (pPresentFlags) {
        ULONG pf = 0u;
        if (!tt_poke_copy(pPresentFlags, &pf, sizeof(pf))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
    }
    if (pWin32kUpdateId) {
        ULONGLONG uid = __atomic_add_fetch(&g_dwm_update_id, 1u, __ATOMIC_RELAXED);
        if (!tt_poke_copy(pWin32kUpdateId, &uid, sizeof(uid))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

static WINAPI HANDLE tt_DwmGetRemoteSessionOcclusionEvent(void)
{
    HANDLE cur = __atomic_load_n(&g_remote_occlusion_event, __ATOMIC_ACQUIRE);
    if (cur) return cur;
    typedef HANDLE (WINAPI *ce_t)(void *, BOOL, BOOL, const WCHAR *);
    static void *slot = nullptr;
    auto fn = u32_fn<ce_t>(&slot, "kernel32", "CreateEventW");
    if (!fn) return nullptr;
    HANDLE ev = fn(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return nullptr;
    HANDLE expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_remote_occlusion_event, &expected, ev, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        static void *s_ch = nullptr;
        auto pClose = u32_fn<ch_t>(&s_ch, "kernel32", "CloseHandle");
        if (pClose) pClose(ev);
        return expected;
    }
    return ev;
}

static WINAPI DWORD tt_DwmGetRemoteSessionOcclusionState(void)
{
    return __atomic_load_n(&g_dwm_remote_occluded, __ATOMIC_RELAXED);
}

static WINAPI NTSTATUS tt_DwmKernelShutdown(void)
{
    __atomic_store_n(&g_dwm_kernel_started, 0u, __ATOMIC_RELEASE);
    return 0; /* STATUS_SUCCESS */
}

static WINAPI NTSTATUS tt_DwmKernelStartup(void)
{
    __atomic_store_n(&g_dwm_kernel_started, 1u, __ATOMIC_RELEASE);
    return 0; /* STATUS_SUCCESS */
}

static WINAPI BOOL tt_DwmLockScreenUpdates(BOOL bLock)
{
    __atomic_store_n(&g_dwm_screen_updates_locked, bLock ? 1u : 0u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_DwmValidateWindow(HWND hwnd, ULONG flags)
{
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    (void)flags;
    typedef BOOL (WINAPI *vr_t)(HWND, const RECT *);
    static void *slot = nullptr;
    auto fn = u32_fn<vr_t>(&slot, "user32", "ValidateRect");
    if (fn) fn(hwnd, nullptr);
    return TRUE;
}

/* Win11 26100 user32!DwmWindowNotificationsEnabled (@4 = 1 arg). */
static WINAPI BOOL tt_DwmWindowNotificationsEnabled(HWND hwnd)
{
    (void)hwnd;
    return __atomic_load_n(&g_dwm_notifications_enabled, __ATOMIC_RELAXED) ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsServerSideWindow(HWND hwnd)
{
    if (hwnd == desktop_hwnd()) return TRUE;
    if (!valid_wnd_or_foreign(hwnd, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_IsThreadDesktopComposited(void)
{
    return __atomic_load_n(&g_dwm_composited, __ATOMIC_RELAXED) ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsWindowInDestroy(HWND hwnd)
{
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    return (w && (w->destroying || w->destroyed)) ? TRUE : FALSE;
}

static WINAPI BOOL tt_MapPointsByVisualIdentifier(HWND hwnd, const U32_GUID_ *pVisualId,
                                                  const POINT *pPtsIn, POINT *pPtsOut, UINT cPoints)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if ((size_t)cPoints > SIZE_MAX / sizeof(POINT)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    U32_GUID_ req_id{};
    bool has_req = false;
    if (pVisualId) {
        if (!tt_peek_copy(&req_id, pVisualId, sizeof(req_id))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        has_req = true;
    }
    size_t bytes = (size_t)cPoints * sizeof(POINT);
    if (bytes > 0u) {
        if (!pPtsIn || !pPtsOut) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(pPtsIn, bytes) || !tt_probe_write(pPtsOut, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    if (has_req) {
        tt::SysvScopedLock l(g_u32_ext_lock);
        auto it = g_visual_ids.find(w);
        if (it != g_visual_ids.end() && !guid_equal(it->second, req_id)) {
            tt_set_last_error(U32_ERR_NOT_FOUND);
            return FALSE;
        }
    }
    if (bytes > 0u) {
        std::vector<POINT> pts;
        if (!tt::try_vec_grow(pts, cPoints)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        pts.resize(cPoints);
        if (!tt_peek_copy(pts.data(), pPtsIn, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        LONG ox = 0, oy = 0;
        tt_user32::client_origin(w, &ox, &oy);
        for (UINT i = 0; i < cPoints; i++) {
            pts[i].x = (LONG)((uint32_t)pts[i].x + (uint32_t)ox);
            pts[i].y = (LONG)((uint32_t)pts[i].y + (uint32_t)oy);
        }
        if (!tt_poke_copy(pPtsOut, pts.data(), bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI int tt_MapVisualRelativePoints(HWND hwndFrom, const U32_GUID_ *pVisFrom,
                                             HWND hwndTo, const U32_GUID_ *pVisTo,
                                             const POINT *pPtsIn, POINT *pPtsOut, UINT cPoints)
{
    if (hwndFrom && hwndFrom != desktop_hwnd() && !tt_window_get(hwndFrom)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (hwndTo && hwndTo != desktop_hwnd() && !tt_window_get(hwndTo)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if ((size_t)cPoints > SIZE_MAX / sizeof(POINT)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (pVisFrom && !tt_probe_read(pVisFrom, sizeof(U32_GUID_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    if (pVisTo && !tt_probe_read(pVisTo, sizeof(U32_GUID_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    size_t bytes = (size_t)cPoints * sizeof(POINT);
    if (bytes > 0u) {
        if (!pPtsIn || !pPtsOut) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(pPtsIn, bytes) || !tt_probe_write(pPtsOut, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        if (pPtsIn != pPtsOut && !tt_copy_guest(pPtsOut, pPtsIn, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }
    if (cPoints == 0u) {
        tt_set_last_error(0u);
        return 1;
    }
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    static void *slot = nullptr;
    auto fn = u32_fn<mwp_t>(&slot, "user32", "MapWindowPoints");
    tt_set_last_error(0u);
    return fn ? fn(hwndFrom, hwndTo, pPtsOut, cPoints) : 0;
}

static WINAPI BOOL tt_NotifyOverlayWindow(HWND hwnd, BOOL bShow)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_overlay_windows.find(w);
    if (it != g_overlay_windows.end()) {
        it->second = bShow ? TRUE : FALSE;
    } else {
        if (!tt::try_hash_insert_probe(g_overlay_windows)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_overlay_windows.emplace(w, bShow ? TRUE : FALSE);
    }
    return TRUE;
}

static WINAPI BOOL tt_ReleaseDwmHitTestWaiters(void)
{
    __atomic_add_fetch(&g_dwm_hittest_release_gen, 1u, __ATOMIC_RELAXED);
    return TRUE;
}

static WINAPI BOOL tt_ShowStartGlass(DWORD dwFlags)
{
    __atomic_store_n(&g_start_glass_flags, dwFlags, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_SignalRedirectionStartComplete(void)
{
    __atomic_store_n(&g_redirection_started, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_WaitForRedirectionStartComplete(void)
{
    return __atomic_load_n(&g_redirection_started, __ATOMIC_ACQUIRE) ? TRUE : FALSE;
}

/* ============================================================================
 * 5. CoreWindow & Modern Shell Window Actions (13 exports)
 * ============================================================================ */

static WINAPI BOOL tt_ApplyWindowAction(HWND hwnd, const void *pAction)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pAction) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD action_kind = 0u;
    if (!tt_probe_read(pAction, sizeof(DWORD)) || !tt_peek_copy(&action_kind, pAction, sizeof(action_kind))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_suppressed_actions.find(w);
    if (it != g_suppressed_actions.end() && action_kind && (it->second & action_kind) == action_kind) {
        tt_set_last_error(U32_ERR_ACCESS_DENIED);
        return FALSE;
    }
    auto lit = g_last_window_action.find(w);
    if (lit == g_last_window_action.end()) {
        if (!tt::try_hash_insert_probe(g_last_window_action)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_last_window_action.emplace(w, action_kind);
    } else {
        lit->second = action_kind;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnableWindowShellWindowManagementBehavior(HWND hwnd, DWORD dwBehavior, BOOL bEnable)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_shell_mgmt_behavior.find(w);
    if (it == g_shell_mgmt_behavior.end()) {
        if (!tt::try_hash_insert_probe(g_shell_mgmt_behavior)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        it = g_shell_mgmt_behavior.emplace(w, 0u).first;
    }
    if (bEnable) it->second |= dwBehavior;
    else it->second &= ~dwBehavior;
    return TRUE;
}

static WINAPI BOOL tt_GetProcessUIContextInformation(HANDLE hProcess, void *pInfo)
{
    if (!hProcess) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (hProcess != (HANDLE)(LONG_PTR)-1) {
        typedef DWORD (WINAPI *gpid_t)(HANDLE);
        static void *slot = nullptr;
        auto fn = u32_fn<gpid_t>(&slot, "kernel32", "GetProcessId");
        if (!fn || fn(hProcess) == 0u) {
            tt_set_last_error(U32_ERR_INVALID_HANDLE);
            return FALSE;
        }
    }
    if (!pInfo) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pInfo, sizeof(PROCESS_UICONTEXT_INFORMATION_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    uint32_t ctx = 0u; /* PROCESS_UICONTEXT_DESKTOP */
    uint32_t flags = tt_user32_restriction_exemption_enabled() ? 2u /* PROCESS_UIF_RESTRICTIONS_DISABLED */ : 0u;
    static_assert(sizeof(PROCESS_UICONTEXT_INFORMATION_) == 8u);
    if (!tt_poke((uint32_t *)pInfo, ctx) || !tt_poke((uint32_t *)pInfo + 1, flags)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetSuppressedWindowActions(HWND hwnd, DWORD *pdwActions)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pdwActions) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pdwActions, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    DWORD actions = 0u;
    {
        tt::ScopedLock l(g_u32_ext_lock);
        auto it = g_suppressed_actions.find(w);
        if (it != g_suppressed_actions.end()) actions = it->second;
    }
    if (!tt_poke((uint32_t *)pdwActions, (uint32_t)actions)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SuppressWindowActions(HWND hwnd, DWORD dwActions)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_suppressed_actions.find(w);
    if (it == g_suppressed_actions.end()) {
        if (!tt::try_hash_insert_probe(g_suppressed_actions)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_suppressed_actions.emplace(w, dwActions);
    } else {
        it->second = dwActions;
    }
    return TRUE;
}

static WINAPI BOOL tt_InternalStartMoveSize(HWND hwnd, UINT uMode, LPARAM lParam)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    auto it = g_move_size_state.find(w);
    if (it == g_move_size_state.end()) {
        if (!tt::try_hash_insert_probe(g_move_size_state)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_move_size_state.emplace(w, MoveSizeState{ uMode, lParam });
    } else {
        it->second = { uMode, lParam };
    }
    return TRUE;
}

static WINAPI BOOL tt_IsWindowDisplayChangeSuppressed(HWND hwnd)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::ScopedLock l(g_u32_ext_lock);
    return g_display_change_suppressed.count(w) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SuppressWindowDisplayChange(HWND hwnd, BOOL bSuppress)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    if (bSuppress) {
        prune_dead_windows_locked();
        if (!g_display_change_suppressed.count(w)) {
            if (!tt::try_hash_insert_probe(g_display_change_suppressed)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_display_change_suppressed.insert(w);
        }
    } else {
        g_display_change_suppressed.erase(w);
    }
    return TRUE;
}

static WINAPI BOOL tt_RaiseLowerShellWindow(HWND hwnd, BOOL bRaise)
{
    if (!tt_window_get(hwnd)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    static void *slot = nullptr;
    auto fn = u32_fn<swp_t>(&slot, "user32", "SetWindowPos");
    if (!fn) return FALSE;
    HWND insert_after = bRaise ? (HWND)(LONG_PTR)0 /* HWND_TOP */ : (HWND)(LONG_PTR)1 /* HWND_BOTTOM */;
    return fn(hwnd, insert_after, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

static WINAPI BOOL tt_RegisterCloakedNotification(HWND hwnd, BOOL bRegister)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (w->thread && tt_win_id(w->thread->tid) != current_tid()) {
        tt_set_last_error(U32_ERR_ACCESS_DENIED);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    if (bRegister) {
        prune_dead_windows_locked();
        if (!g_cloaked_notify.count(w)) {
            if (!tt::try_hash_insert_probe(g_cloaked_notify)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_cloaked_notify.insert(w);
        }
    } else {
        g_cloaked_notify.erase(w);
    }
    return TRUE;
}

/* Win11 26100 user32!RegisterForCustomDockTargets (@4 = 1 arg). */
static WINAPI BOOL tt_RegisterForCustomDockTargets(HWND hwnd)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    prune_dead_windows_locked();
    if (!g_custom_dock_targets.count(w)) {
        if (!tt::try_hash_insert_probe(g_custom_dock_targets)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_custom_dock_targets.insert(w);
    }
    return TRUE;
}

static WINAPI BOOL tt_SetCoreWindow(HWND hwnd, BOOL bCoreWindow)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    if (bCoreWindow) {
        prune_dead_windows_locked();
        if (!g_core_windows.count(w)) {
            if (!tt::try_hash_insert_probe(g_core_windows)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_core_windows.insert(w);
        }
    } else {
        g_core_windows.erase(w);
    }
    return TRUE;
}

/* Win11 26100 user32!SetCoveredWindowStates (@12 = 3 args). */
static WINAPI BOOL tt_SetCoveredWindowStates(const HWND *pHwnds, UINT cHwnds, DWORD dwFlags)
{
    (void)dwFlags;
    if (cHwnds > 0u && !pHwnds) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cHwnds, sizeof(HWND), &bytes) ||
        (size_t)cHwnds > std::vector<HWND>().max_size()) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::vector<HWND> local;
    if (cHwnds > 0u) {
        if (!tt_probe_read(pHwnds, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        if (!tt::try_alloc_probe(bytes)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        local.resize(cHwnds);
        if (!tt_peek_copy(local.data(), pHwnds, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }
    tt::SysvScopedLock l(g_u32_ext_lock);
    g_covered_windows = std::move(local);
    return TRUE;
}

TT_EXPORTS("user32", user32_dwm_band_ext,
    /* win32u direct wrappers (3) */
    TT_X(DeferWindowPosAndBand),
    TT_X(EndDeferWindowPosEx),
    TT_X(GetWindowRgnEx),
    TT_X(EnableMouseInPointerForThread), TT_X(IsChildWindowDpiMessageEnabled), TT_X(RegisterTouchPadCapable),
    /* Documented user32 exports (3) */
    TT_X(IsWow64Message),
    TT_X(RegisterForTooltipDismissNotification),
    TT_X(SetThreadCursorCreationScaling),
    /* Window bands, creation, toplevel, region & composition (14) */
    TT_X(CreateWindowInBand),
    TT_X(CreateWindowInBandEx),
    TT_X(CreateWindowIndirect),
    TT_X(GetTopLevelWindow),
    TT_X(GetWindowBand),
    TT_X(GetWindowCompositionAttribute),
    TT_X(GetWindowCompositionInfo),
    TT_X(GetWindowMinimizeRect),
    TT_X(GetWindowProcessHandle),
    TT_X(IsInDesktopWindowBand),
    TT_X(IsTopLevelWindow),
    TT_X(SetWindowBand),
    TT_X(SetWindowCompositionTransition),
    TT_X(SetWindowRgnEx),
    /* DComposition, visual identifiers, DWM & redirection (24) */
    TT_X(AddVisualIdentifier),
    TT_X(CreateDCompositionHwndTarget),
    TT_X(DestroyDCompositionHwndTarget),
    TT_X(DwmGetDxRgn),
    TT_X(DwmGetDxSharedSurface),
    TT_X(DwmGetRemoteSessionOcclusionEvent),
    TT_X(DwmGetRemoteSessionOcclusionState),
    TT_X(DwmKernelShutdown),
    TT_X(DwmKernelStartup),
    TT_X(DwmLockScreenUpdates),
    TT_X(DwmValidateWindow),
    TT_X(DwmWindowNotificationsEnabled),
    TT_X(GetDCompositionHwndBitmap),
    TT_X(IsServerSideWindow),
    TT_X(IsThreadDesktopComposited),
    TT_X(IsWindowInDestroy),
    TT_X(MapPointsByVisualIdentifier),
    TT_X(MapVisualRelativePoints),
    TT_X(NotifyOverlayWindow),
    TT_X(ReleaseDwmHitTestWaiters),
    TT_X(RemoveVisualIdentifier),
    TT_X(ShowStartGlass),
    TT_X(SignalRedirectionStartComplete),
    TT_X(WaitForRedirectionStartComplete),
    /* CoreWindow & modern shell window actions (13) */
    TT_X(ApplyWindowAction),
    TT_X(EnableWindowShellWindowManagementBehavior),
    TT_X(GetProcessUIContextInformation),
    TT_X(GetSuppressedWindowActions),
    TT_X(InternalStartMoveSize),
    TT_X(IsWindowDisplayChangeSuppressed),
    TT_X(RaiseLowerShellWindow),
    TT_X(RegisterCloakedNotification),
    TT_X(RegisterForCustomDockTargets),
    TT_X(SetCoreWindow),
    TT_X(SetCoveredWindowStates),
    TT_X(SuppressWindowActions),
    TT_X(SuppressWindowDisplayChange))
