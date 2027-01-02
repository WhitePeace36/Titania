/*
 * user32_shell_legacy_ext.cpp: Wave U32-4 (Topic 564) — final 58 user32.dll exports:
 * Shell/Activation/Capability controls (11), Ghost/Frost/BSDR/WER/Clipboard security (11),
 * MessageQueue/Hooks/CSR/ClientServer/Callbacks (14), Legacy Menus/Drawing/DDE/Sound/Display (14),
 * and OneCore Transform/ICS/SET/SoftModalMessageBox/Diagnostics (8).
 */
#include "user32_internal.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "proclist.h"
#include "nls.h"
#include <limits.h>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include "util/win_id.h"

extern bool tt_dde_query_qos(HWND hwndClient, void *out_qos);          /* src/dde.cpp */
extern bool tt_user_query_active_sent(MSG *out);                       /* src/user32_xlate.cpp */
extern bool tt_user32_restriction_exemption_enabled(void);             /* src/user32_misc.cpp */
extern WNDPROC tt_menu_class_proc(const WCHAR *name, int *extra, UINT *style); /* src/menu.cpp */
extern void tt_menu_paint_bar(HWND h, HDC dc, const RECT &r);          /* src/menu.cpp */

namespace {

/* ---- Win32 / NTSTATUS constants ---- */
constexpr DWORD U32_ERR_ACCESS_DENIED         = 5u;
constexpr DWORD U32_ERR_INVALID_HANDLE        = 6u;
constexpr DWORD U32_ERR_NOT_ENOUGH_MEMORY     = 8u;
constexpr DWORD U32_ERR_INVALID_PARAMETER     = 87u;
constexpr DWORD U32_ERR_INSUFFICIENT_BUFFER   = 122u;
constexpr DWORD U32_ERR_ALREADY_EXISTS        = 183u;
constexpr DWORD U32_ERR_NOACCESS              = 998u;
constexpr DWORD U32_ERR_INVALID_FLAGS         = 1004u;
constexpr DWORD U32_ERR_NOT_FOUND             = 1168u;
constexpr DWORD U32_ERR_INVALID_WINDOW_HANDLE = 1400u;
constexpr DWORD U32_ERR_INVALID_MENU_HANDLE   = 1401u;
constexpr DWORD U32_ERR_INVALID_MSGBOX_STYLE  = 1438u;
constexpr DWORD U32_ERR_INVALID_THREAD_ID     = 1444u;

constexpr NTSTATUS U32_STATUS_SUCCESS                = 0x00000000;
constexpr NTSTATUS U32_STATUS_INVALID_INFO_CLASS     = (NTSTATUS)0xC0000003u;
constexpr NTSTATUS U32_STATUS_ACCESS_VIOLATION       = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS U32_STATUS_INVALID_HANDLE         = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS U32_STATUS_INVALID_PARAMETER      = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS U32_STATUS_ACCESS_DENIED          = (NTSTATUS)0xC0000022u;
constexpr NTSTATUS U32_STATUS_INFO_LENGTH_MISMATCH   = (NTSTATUS)0xC0000004u;
constexpr NTSTATUS U32_STATUS_INSUFFICIENT_RESOURCES = (NTSTATUS)0xC000009Au;

/* ---- Exact ABI structs ---- */
struct SQOS_U32_ {
    DWORD Length;
    DWORD ImpersonationLevel;
    BYTE ContextTrackingMode;
    BYTE EffectiveOnly;
    BYTE Pad[2];
};
static_assert(sizeof(SQOS_U32_) == 12, "SECURITY_QUALITY_OF_SERVICE size");

struct CLIPBOARD_METADATA_U32_ {
    DWORD cbSize;
    DWORD dwSequenceNumber;
    UINT uFormat;
    DWORD dwOwnerPid;
    DWORD dwFlags;
    DWORD dwDataSize;
};
static_assert(sizeof(CLIPBOARD_METADATA_U32_) == 24, "CLIPBOARD_METADATA_U32_ size");

struct BSMINFO_U32_ {
    UINT cbSize;
    HANDLE hdesk;
    HWND hwnd;
    struct { DWORD LowPart; LONG HighPart; } luid;
};
static_assert(sizeof(BSMINFO_U32_) == (TT_64 ? 32 : 20), "BSMINFO size");

struct DEVMODEW_U32_ {
    WCHAR dmDeviceName[32];
    WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD dmFields;
    POINT dmPosition;
    DWORD dmDisplayOrientation, dmDisplayFixedOutput;
    short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32];
    WORD dmLogPixels;
    DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
};
struct DEVMODEA_U32_ {
    char dmDeviceName[32];
    WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD dmFields;
    POINT dmPosition;
    DWORD dmDisplayOrientation, dmDisplayFixedOutput;
    short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    char dmFormName[32];
    WORD dmLogPixels;
    DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
};
static_assert(sizeof(DEVMODEW_U32_) == 220 && sizeof(DEVMODEA_U32_) == 156 &&
              offsetof(DEVMODEW_U32_, dmICMMethod) == 188 && offsetof(DEVMODEA_U32_, dmICMMethod) == 124, "DEVMODE layout");

struct MSGBOXPARAMSW_U32_ {
    UINT cbSize;
    HWND hwndOwner;
    HINSTANCE hInstance;
    LPCWSTR lpszText;
    LPCWSTR lpszCaption;
    DWORD dwStyle;
    LPCWSTR lpszIcon;
    DWORD_PTR dwContextHelpId;
    void *lpfnMsgBoxCallback;
    DWORD dwLanguageId;
};
static_assert(sizeof(MSGBOXPARAMSW_U32_) == (TT_64 ? 80 : 40), "MSGBOXPARAMSW size");

struct MSGBOXDATA_U32_ {
    MSGBOXPARAMSW_U32_ mbp;
    HWND pwndOwner;
    DWORD dwPadding;
    WORD wLanguageId;
    int *pidButton;
    LPCWSTR *ppszButtonText;
    DWORD cButtons;
    UINT DefButton;
    UINT CancelId;
    DWORD dwTimeout;
};
static_assert(offsetof(MSGBOXDATA_U32_, pwndOwner) == (TT_64 ? 0x50 : 0x28), "MSGBOXDATA pwndOwner offset");
static_assert(offsetof(MSGBOXDATA_U32_, wLanguageId) == (TT_64 ? 0x5C : 0x30), "MSGBOXDATA wLanguageId offset");
static_assert(offsetof(MSGBOXDATA_U32_, pidButton) == (TT_64 ? 0x60 : 0x34), "MSGBOXDATA pidButton offset");
static_assert(offsetof(MSGBOXDATA_U32_, cButtons) == (TT_64 ? 0x70 : 0x3C), "MSGBOXDATA cButtons offset");
static_assert(offsetof(MSGBOXDATA_U32_, dwTimeout) == (TT_64 ? 0x7C : 0x48), "MSGBOXDATA dwTimeout offset");
static_assert(sizeof(MSGBOXDATA_U32_) == (TT_64 ? 0x80 : 0x4C), "MSGBOXDATA size");

struct CONSOLE_FOREGROUND_U32_ {
    HANDLE hProcess;
    BOOL bForeground;
};

struct CONSOLE_WINDOW_OWNER_U32_ {
    HWND hwnd;
    DWORD dwProcessId;
    DWORD dwThreadId;
};

struct CONSOLE_END_TASK_U32_ {
    HANDLE ProcessId;
    HWND hwnd;
    DWORD ConsoleEventCode;
    DWORD ConsoleFlags;
};

struct MigrateState {
    HMONITOR monitor;
    DWORD flags;
};

struct ConsoleOwnerState {
    DWORD pid;
    DWORD tid;
};

struct ShellHotKeyEntry {
    tt_window *w;
    HWND hwnd;
    DWORD tid;
    int id;
    UINT mods;
    UINT vk;
    HWND target;
    DWORD flags;
};

/* ---- Synchronization & State ---- */
pthread_mutex_t g_u32_sh_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mb_strings_lock = PTHREAD_MUTEX_INITIALIZER;

/* Shell & activation state */
uint32_t g_fg_activation_allowed = 0;
uint32_t g_fg_activation_gen = 0;
uint32_t g_network_capabilities = 0;
tt_window *g_shell_change_notify_w = nullptr;
HWND g_shell_change_notify_hwnd = nullptr;
std::unordered_map<uintptr_t, DWORD> g_fg_redir_map;
std::unordered_map<DWORD, DWORD> g_shell_fg_boost;
std::unordered_map<tt_window *, DWORD> g_wnd_obj_caps;
std::unordered_map<std::u16string, DWORD> g_named_obj_caps;
std::unordered_map<uintptr_t, DWORD> g_other_obj_caps;
std::unordered_map<tt_window *, std::unordered_map<UINT, DWORD>> g_wnd_msg_caps;
std::unordered_map<tt_window *, MigrateState> g_migrated_windows;
std::vector<ShellHotKeyEntry> g_shell_hotkeys;

/* Ghost / Frost / BSDR / WER state */
std::unordered_map<tt_window *, tt_window *> g_hung_to_ghost;
std::unordered_map<tt_window *, tt_window *> g_ghost_to_hung;
std::unordered_map<tt_window *, tt_window *> g_crashed_to_frost;
std::unordered_map<tt_window *, tt_window *> g_frost_to_crashed;
std::unordered_map<tt_window *, HWND> g_frosted_windows;
tt_window *g_bsdr_w = nullptr;
HWND g_bsdr_hwnd = nullptr;
LPARAM g_bsdr_lparam = 0;
std::unordered_map<tt_window *, DWORD> g_wer_dialogs;

/* Message pump hook / CSR / Console / Server state */
uint32_t g_ctx_user32_inited = 0;
uint32_t g_console_control_seq = 0;
std::unordered_map<tt_window *, ConsoleOwnerState> g_console_wnd_owners;
void *g_mph_proc = nullptr;
uint32_t g_mph_refcount = 0;
const void *g_server_fn_table = nullptr;
uint32_t g_server_fn_set_count = 0;
__thread bool tl_client_thread_setup = false;
__thread bool tl_client_thread_connected = false;

/* Sound / ReaderMode / OneCore / ICS / Diagnostics state */
uint32_t g_sound_connected = 1;
uint32_t g_sound_connect_count = 1;
uint32_t g_last_sound_event = 0;
uint32_t g_sound_event_count = 0;
uint32_t g_reader_mode_count = 0;
uint32_t g_onecore_transform_mode = 0;
void *g_ics_proc = nullptr;
uint32_t g_vrip_count = 0;
uint32_t g_vtag_count = 0;

/* Guest-accessible read-only MB_GetString table (11 standard button strings) */
constexpr UINT MB_STRING_COUNT_ = sizeof tt_mb_button_text / sizeof *tt_mb_button_text;
uint32_t g_mb_strings_ready = 0;
const WCHAR *g_mb_string_ptrs[MB_STRING_COUNT_] = {};

/* ---- Utility helpers ---- */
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

static inline bool window_dead(const tt_window *w)
{
    return !w || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
}

/* Validates full 64-bit HWND (rejecting forged non-zero upper 32 bits on x64). */
static inline bool hwnd_high_bits_valid(HWND h)
{
    if (!h) return false;
#if TT_64
    if (((uintptr_t)h >> 32) != 0) return false;
#endif
    return true;
}

static inline tt_window *get_live_window(HWND h)
{
    if (!hwnd_high_bits_valid(h)) return nullptr;
    tt_window *w = tt_window_get(h);
    if (!w || w->hwnd != h || window_dead(w)) return nullptr;
    return w;
}

static inline bool valid_wnd_or_foreign(HWND h, tt_window **out_w, tt_xwin_info *out_xi)
{
    if (out_w) *out_w = nullptr;
    if (!hwnd_high_bits_valid(h)) return false;
    tt_window *w = get_live_window(h);
    if (w) {
        if (out_w) *out_w = w;
        return true;
    }
    tt_xwin_info xi{};
    if (tt_user32::foreign(h, &xi)) {
        if (out_xi) *out_xi = xi;
        return true;
    }
    return false;
}

static inline bool pid_is_live(DWORD pid)
{
    if (pid == 0 || pid > (DWORD)INT_MAX) return false;
    if (pid == current_pid()) return true;
    return tt_process_scope(tt_linux_id(pid)) != 0;
}

static inline LONG clamp_i32(int64_t v)
{
    if (v < (int64_t)INT_MIN) return (LONG)INT_MIN;
    if (v > (int64_t)INT_MAX) return (LONG)INT_MAX;
    return (LONG)v;
}

static bool is_valid_dc(HDC hdc)
{
    if (!hdc || (intptr_t)hdc < 0) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot = nullptr;
    auto fn = u32_fn<got_t>(&slot, "gdi32", "GetObjectType");
    if (!fn) return false;
    DWORD t = fn((HANDLE)hdc);
    return t == 3u /* OBJ_DC */ || t == 4u /* OBJ_METADC */ ||
           t == 10u /* OBJ_MEMDC */ || t == 12u /* OBJ_ENHMETADC */;
}

static void prune_dead_windows_locked(void)
{
    if (g_shell_change_notify_w && window_dead(g_shell_change_notify_w)) {
        g_shell_change_notify_w = nullptr;
        g_shell_change_notify_hwnd = nullptr;
    }
    if (g_bsdr_w && window_dead(g_bsdr_w)) {
        g_bsdr_w = nullptr;
        g_bsdr_hwnd = nullptr;
        g_bsdr_lparam = 0;
    }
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
    prune_map(g_wnd_obj_caps);
    prune_map(g_wnd_msg_caps);
    prune_map(g_migrated_windows);
    prune_map(g_frosted_windows);
    prune_map(g_wer_dialogs);
    prune_map(g_console_wnd_owners);

    auto prune_bijection = [&left](auto &fwd, auto &rev) {
        for (auto it = fwd.begin(); it != fwd.end(); ) {
            if (window_dead(it->first) || window_dead(it->second)) {
                auto rit = rev.find(it->second);
                if (rit != rev.end() && rit->second == it->first) rev.erase(rit);
                it = fwd.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = rev.begin(); it != rev.end(); ) {
            if (window_dead(it->first) || window_dead(it->second)) it = rev.erase(it);
            else ++it;
        }
        left += fwd.size() + rev.size();
    };
    prune_bijection(g_hung_to_ghost, g_ghost_to_hung);
    prune_bijection(g_crashed_to_frost, g_frost_to_crashed);

    g_shell_hotkeys.erase(
        std::remove_if(g_shell_hotkeys.begin(), g_shell_hotkeys.end(),
                       [](const ShellHotKeyEntry &e) { return e.w && window_dead(e.w); }),
        g_shell_hotkeys.end());
    left += g_shell_hotkeys.size();
    prune_every = left > 64 ? left : 64;
}

static void evict_bijection_window_locked(std::unordered_map<tt_window *, tt_window *> &fwd,
                                          std::unordered_map<tt_window *, tt_window *> &rev,
                                          tt_window *w)
{
    auto fit = fwd.find(w);
    if (fit != fwd.end()) {
        rev.erase(fit->second);
        fwd.erase(fit);
    }
    auto rit = rev.find(w);
    if (rit != rev.end()) {
        fwd.erase(rit->second);
        rev.erase(rit);
    }
}

static bool init_mb_strings_once(void)
{
    if (__atomic_load_n(&g_mb_strings_ready, __ATOMIC_ACQUIRE)) return true;

    DWORD saved_err = tt_get_last_error();

    typedef void *(WINAPI *va_t)(void *, SIZE_T, DWORD, DWORD);
    typedef BOOL (WINAPI *vp_t)(void *, SIZE_T, DWORD, DWORD *);
    typedef BOOL (WINAPI *vf_t)(void *, SIZE_T, DWORD);
    static void *s_va = nullptr, *s_vp = nullptr, *s_vf = nullptr;
    auto pVa = u32_fn<va_t>(&s_va, "kernel32", "VirtualAlloc");
    auto pVp = u32_fn<vp_t>(&s_vp, "kernel32", "VirtualProtect");
    auto pVf = u32_fn<vf_t>(&s_vf, "kernel32", "VirtualFree");

    void *page = nullptr;
    const WCHAR *local_ptrs[MB_STRING_COUNT_] = {};
    if (pVa) {
        page = pVa(nullptr, 4096u, 0x3000u /* MEM_COMMIT | MEM_RESERVE */, 0x04u /* PAGE_READWRITE */);
    }
    if (page) {
        WCHAR *dst = (WCHAR *)page;
        for (UINT i = 0; i < MB_STRING_COUNT_; i++) {
            local_ptrs[i] = dst;
            const char16_t *src = tt_mb_button_text[i];
            while (*src) *dst++ = (WCHAR)*src++;
            *dst++ = 0;
        }
        if (pVp) {
            DWORD old_prot = 0;
            pVp(page, 4096u, 0x02u /* PAGE_READONLY */, &old_prot);
        }
    }

    bool ready = false;
    bool free_spare = false;
    pthread_mutex_lock(&g_mb_strings_lock);
    if (__atomic_load_n(&g_mb_strings_ready, __ATOMIC_RELAXED)) {
        ready = true;
        free_spare = (page != nullptr);
    } else if (page) {
        for (UINT i = 0; i < MB_STRING_COUNT_; i++) {
            g_mb_string_ptrs[i] = local_ptrs[i];
        }
        __atomic_store_n(&g_mb_strings_ready, 1u, __ATOMIC_RELEASE);
        ready = true;
    }
    pthread_mutex_unlock(&g_mb_strings_lock);

    if (free_spare && pVf) {
        pVf(page, 0, 0x8000u /* MEM_RELEASE */);
    }
    tt_set_last_error(saved_err);
    return ready;
}

static bool query_user_obj_name_lower(HANDLE h, std::u16string &out)
{
    if (!h || (intptr_t)h < 0) return false;
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *slot = nullptr;
    auto fn = u32_fn<guoi_t>(&slot, "user32", "GetUserObjectInformationW");
    if (!fn) return false;
    DWORD saved_err = tt_get_last_error();
    WCHAR buf[128] = {};
    DWORD needed = 0;
    BOOL ok = fn(h, 2 /* UOI_NAME */, buf, sizeof(buf), &needed);
    tt_set_last_error(saved_err);
    if (!ok) return false;
    out.clear();
    for (size_t i = 0; i < 127 && buf[i]; i++) {
        out.push_back((char16_t)tt_downcase16_hot(buf[i]));
    }
    return !out.empty();
}

static int auto_answer_msgbox(UINT style)
{
    switch (style & 0xFu) {
    case 0: return 1;  /* IDOK */
    case 1: return 1;  /* IDOK */
    case 2: return 5;  /* IDIGNORE */
    case 3: return 6;  /* IDYES */
    case 4: return 6;  /* IDYES */
    case 5: return 2;  /* IDCANCEL */
    case 6: return 11; /* IDCONTINUE */
    default: return 0;
    }
}

} // namespace

/* ============================================================================
 * 1. Shell, Activation & Capability Controls (11 exports)
 * ============================================================================ */

static WINAPI BOOL tt_AllowForegroundActivation(void)
{
    __atomic_store_n(&g_fg_activation_allowed, 1u, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_fg_activation_gen, 1u, __ATOMIC_RELAXED);
    return TRUE;
}

static WINAPI HWND tt_GetShellChangeNotifyWindow(void)
{
    tt_window *w = nullptr;
    HWND hwnd = nullptr;
    pthread_mutex_lock(&g_u32_sh_lock);
    if (g_shell_change_notify_w) {
        if (window_dead(g_shell_change_notify_w)) {
            g_shell_change_notify_w = nullptr;
            g_shell_change_notify_hwnd = nullptr;
        } else {
            w = g_shell_change_notify_w;
            hwnd = g_shell_change_notify_hwnd;
        }
    } else {
        hwnd = g_shell_change_notify_hwnd;
    }
    pthread_mutex_unlock(&g_u32_sh_lock);

    if (hwnd && !w) {
        tt_xwin_info xi{};
        if (!tt_user32::foreign(hwnd, &xi)) {
            pthread_mutex_lock(&g_u32_sh_lock);
            if (!g_shell_change_notify_w && g_shell_change_notify_hwnd == hwnd) {
                g_shell_change_notify_hwnd = nullptr;
            }
            pthread_mutex_unlock(&g_u32_sh_lock);
            return nullptr;
        }
    }
    return hwnd;
}

static WINAPI BOOL tt_SetShellChangeNotifyWindow(HWND hwnd)
{
    if (!hwnd) {
        pthread_mutex_lock(&g_u32_sh_lock);
        g_shell_change_notify_w = nullptr;
        g_shell_change_notify_hwnd = nullptr;
        pthread_mutex_unlock(&g_u32_sh_lock);
        return TRUE;
    }
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    if (w && window_dead(w)) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    g_shell_change_notify_w = w;
    g_shell_change_notify_hwnd = hwnd;
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static bool valid_non_pseudo_kobj(HANDLE h)
{
    /* Reject process/thread/token pseudo-handles before untyped tt_handle_get(h, 0) (which accepts -2). */
    LONG_PTR v = (LONG_PTR)h;
    if (!h || v < 0) return false;
    tt_object *o = tt_handle_get(h, 0);
    if (!o) return false;
    tt_object_release(o);
    return true;
}

static WINAPI BOOL tt_SetForegroundRedirectionForActivationObject(HANDLE hActivationObject, DWORD dwTargetPid)
{
    if (!hActivationObject || (intptr_t)hActivationObject < 0) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    bool valid_obj = valid_wnd_or_foreign((HWND)hActivationObject, nullptr, nullptr) ||
                     valid_non_pseudo_kobj(hActivationObject);
    if (!valid_obj) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (dwTargetPid != 0 && !pid_is_live(dwTargetPid)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    if (dwTargetPid == 0) {
        g_fg_redir_map.erase((uintptr_t)hActivationObject);
    } else {
        auto it = g_fg_redir_map.find((uintptr_t)hActivationObject);
        if (it != g_fg_redir_map.end()) {
            it->second = dwTargetPid;
        } else {
            if (!tt::try_hash_insert_probe(g_fg_redir_map)) {
                pthread_mutex_unlock(&g_u32_sh_lock);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_fg_redir_map.emplace((uintptr_t)hActivationObject, dwTargetPid);
        }
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

/* Win11 26100 user32!SetUserObjectCapability (@16 = 4 args). */
static WINAPI BOOL tt_SetUserObjectCapability(HANDLE hObject, DWORD dwCapability, BOOL bEnable, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hObject || (intptr_t)hObject < 0) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    tt_window *w = nullptr;
    if (valid_wnd_or_foreign((HWND)hObject, &w, nullptr)) {
        pthread_mutex_lock(&g_u32_sh_lock);
        prune_dead_windows_locked();
        if (w) {
            if (window_dead(w)) {
                pthread_mutex_unlock(&g_u32_sh_lock);
                tt_set_last_error(U32_ERR_INVALID_HANDLE);
                return FALSE;
            }
            if (bEnable) {
                auto it = g_wnd_obj_caps.find(w);
                if (it != g_wnd_obj_caps.end()) it->second |= dwCapability;
                else if (tt::try_hash_insert_probe(g_wnd_obj_caps)) g_wnd_obj_caps.emplace(w, dwCapability);
                else { pthread_mutex_unlock(&g_u32_sh_lock); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
            } else {
                auto it = g_wnd_obj_caps.find(w);
                if (it != g_wnd_obj_caps.end()) {
                    it->second &= ~dwCapability;
                    if (it->second == 0) g_wnd_obj_caps.erase(it);
                }
            }
        } else {
            if (bEnable) {
                auto it = g_other_obj_caps.find((uintptr_t)hObject);
                if (it != g_other_obj_caps.end()) it->second |= dwCapability;
                else if (tt::try_hash_insert_probe(g_other_obj_caps)) g_other_obj_caps.emplace((uintptr_t)hObject, dwCapability);
                else { pthread_mutex_unlock(&g_u32_sh_lock); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
            } else {
                auto it = g_other_obj_caps.find((uintptr_t)hObject);
                if (it != g_other_obj_caps.end()) {
                    it->second &= ~dwCapability;
                    if (it->second == 0) g_other_obj_caps.erase(it);
                }
            }
        }
        pthread_mutex_unlock(&g_u32_sh_lock);
        return TRUE;
    }

    std::u16string obj_name;
    if (query_user_obj_name_lower(hObject, obj_name)) {
        pthread_mutex_lock(&g_u32_sh_lock);
        if (bEnable) {
            auto it = g_named_obj_caps.find(obj_name);
            if (it != g_named_obj_caps.end()) it->second |= dwCapability;
            else if (tt::try_hash_insert_probe(g_named_obj_caps)) g_named_obj_caps.emplace(std::move(obj_name), dwCapability);
            else { pthread_mutex_unlock(&g_u32_sh_lock); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
        } else {
            auto it = g_named_obj_caps.find(obj_name);
            if (it != g_named_obj_caps.end()) {
                it->second &= ~dwCapability;
                if (it->second == 0) g_named_obj_caps.erase(it);
            }
        }
        pthread_mutex_unlock(&g_u32_sh_lock);
        return TRUE;
    }

    if (valid_non_pseudo_kobj(hObject)) {
        pthread_mutex_lock(&g_u32_sh_lock);
        if (bEnable) {
            auto it = g_other_obj_caps.find((uintptr_t)hObject);
            if (it != g_other_obj_caps.end()) it->second |= dwCapability;
            else if (tt::try_hash_insert_probe(g_other_obj_caps)) g_other_obj_caps.emplace((uintptr_t)hObject, dwCapability);
            else { pthread_mutex_unlock(&g_u32_sh_lock); tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
        } else {
            auto it = g_other_obj_caps.find((uintptr_t)hObject);
            if (it != g_other_obj_caps.end()) {
                it->second &= ~dwCapability;
                if (it->second == 0) g_other_obj_caps.erase(it);
            }
        }
        pthread_mutex_unlock(&g_u32_sh_lock);
        return TRUE;
    }

    tt_set_last_error(U32_ERR_INVALID_HANDLE);
    return FALSE;
}

/* Win11 26100 user32!SetWindowMessageCapability (@16 = 4 args). */
static WINAPI BOOL tt_SetWindowMessageCapability(HWND hwnd, UINT message, DWORD dwCapability, DWORD dwFlags)
{
    (void)dwFlags;
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!w) return TRUE; /* foreign window validated */
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (window_dead(w)) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    auto &msg_map = g_wnd_msg_caps[w];
    if (dwCapability == 0) {
        msg_map.erase(message);
        if (msg_map.empty()) g_wnd_msg_caps.erase(w);
    } else {
        msg_map[message] = dwCapability;
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_ShellForegroundBoostProcess(HANDLE hProcess, DWORD dwBoostFlags)
{
    if (!hProcess) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    DWORD pid = 0;
    if (hProcess == (HANDLE)(LONG_PTR)-1) {
        pid = current_pid();
    } else if ((intptr_t)hProcess < 0) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    } else {
        tt_object *o = tt_handle_get(hProcess, TT_OBJ_PROCESS);
        if (!o) {
            tt_set_last_error(U32_ERR_INVALID_HANDLE);
            return FALSE;
        }
        typedef DWORD (WINAPI *gpid_t)(HANDLE);
        static void *slot = nullptr;
        auto pGpid = u32_fn<gpid_t>(&slot, "kernel32", "GetProcessId");
        pid = pGpid ? pGpid(hProcess) : current_pid();
        tt_object_release(o);
    }
    if (pid == 0) pid = current_pid();

    pthread_mutex_lock(&g_u32_sh_lock);
    auto it = g_shell_fg_boost.find(pid);
    if (it == g_shell_fg_boost.end()) {
        if (!tt::try_hash_insert_probe(g_shell_fg_boost)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_shell_fg_boost.emplace(pid, dwBoostFlags);
    } else {
        it->second = dwBoostFlags;
    }
    pthread_mutex_unlock(&g_u32_sh_lock);

    __atomic_store_n(&g_fg_activation_allowed, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_ShellMigrateWindow(HWND hwnd, HMONITOR hMonitor, DWORD dwFlags)
{
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    int target_mon = -1;
    if (hMonitor) {
        target_mon = tt_user32::monitor_index(hMonitor);
        if (target_mon < 0 || target_mon >= tt_wl_monitor_count()) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (w) {
        if (target_mon >= 0 && tt_user32::window_monitor(w) != target_mon) {
            RECT mr = tt_user32::monitor_rect(target_mon);
            tt_SetWindowPos(hwnd, nullptr, (int)mr.left, (int)mr.top, 0, 0,
                            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
        pthread_mutex_lock(&g_u32_sh_lock);
        prune_dead_windows_locked();
        if (window_dead(w)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        auto mit = g_migrated_windows.find(w);
        if (mit != g_migrated_windows.end()) {
            mit->second = { hMonitor, dwFlags };
        } else {
            if (!tt::try_hash_insert_probe(g_migrated_windows)) {
                pthread_mutex_unlock(&g_u32_sh_lock);
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_migrated_windows.emplace(w, MigrateState{ hMonitor, dwFlags });
        }
        pthread_mutex_unlock(&g_u32_sh_lock);
    }
    return TRUE;
}

/* Win11 26100 user32!ShellRegisterHotKey (@20 = 5 args). */
static WINAPI BOOL tt_ShellRegisterHotKey(HWND hWnd, int id, UINT fsModifiers, UINT vk,
                                          HWND hWndTarget)
{
    tt_window *w = nullptr;
    if (hWnd) {
        w = get_live_window(hWnd);
        if (!w) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    if (hWndTarget && !valid_wnd_or_foreign(hWndTarget, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    typedef BOOL (WINAPI *rhk_t)(HWND, int, UINT, UINT);
    static void *slot = nullptr;
    auto pRhk = u32_fn<rhk_t>(&slot, "user32", "RegisterHotKey");
    if (!pRhk) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Mask to standard RegisterHotKey modifier bits (MOD_ALT..MOD_WIN | MOD_NOREPEAT) */
    if (!pRhk(hWnd, id, fsModifiers & 0x400Fu, vk)) {
        return FALSE;
    }
    DWORD tid = current_tid();
    bool oom = false;
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (!w || !window_dead(w)) {
        bool updated = false;
        for (auto &e : g_shell_hotkeys) {
            if (e.w == w && e.id == id && (w || e.tid == tid)) {
                e.mods = fsModifiers;
                e.vk = vk;
                e.target = hWndTarget;
                e.flags = 0u;
                updated = true;
                break;
            }
        }
        if (!updated) {
            if (!tt::try_vec_grow(g_shell_hotkeys, g_shell_hotkeys.size() + 1)) {
                oom = true;
            } else {
                g_shell_hotkeys.push_back({ w, hWnd, tid, id, fsModifiers, vk, hWndTarget, 0u });
            }
        }
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    if (oom) {
        typedef BOOL (WINAPI *uhk_t)(HWND, int);
        static void *uhk_slot = nullptr;
        if (auto pUhk = u32_fn<uhk_t>(&uhk_slot, "user32", "UnregisterHotKey")) pUhk(hWnd, id);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

/* Exact 6-arg i386 ABI verified against MinGW libuser32.a (ShellSetWindowPos@24). */
static WINAPI BOOL tt_ShellSetWindowPos(HWND hwnd, HWND hwndInsertAfter, int x, int y, int cx, UINT flags)
{
    tt_window *w = nullptr;
    tt_xwin_info xi{};
    if (!valid_wnd_or_foreign(hwnd, &w, &xi)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    int64_t h64 = w ? ((int64_t)w->rect.bottom - (int64_t)w->rect.top)
                    : ((int64_t)xi.window.bottom - (int64_t)xi.window.top);
    int cy = (int)clamp_i32(h64 > 0 ? h64 : 0);
    return tt_SetWindowPos(hwnd, hwndInsertAfter, x, y, cx, cy, flags);
}

static WINAPI BOOL tt_RegisterNetworkCapabilities(DWORD dwCapabilities, void *pReserved)
{
    if (pReserved && !tt_probe_read(pReserved, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    __atomic_store_n(&g_network_capabilities, dwCapabilities, __ATOMIC_RELEASE);
    return TRUE;
}

/* ============================================================================
 * 2. Ghost / Frost / BSDR / Error Reporting / Clipboard Security (11 exports)
 * ============================================================================ */

static WINAPI BOOL tt_CheckProcessForClipboardAccess(DWORD dwProcessId, BOOL *pbAllowed)
{
    if (!pbAllowed) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pbAllowed, sizeof(BOOL))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!pid_is_live(dwProcessId)) {
        BOOL allowed = FALSE;
        if (!tt_poke_copy(pbAllowed, &allowed, sizeof(allowed))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD saved_err = tt_get_last_error();
    typedef HWND (WINAPI *gfg_t)(void);
    typedef DWORD (WINAPI *wtpid_t)(HWND, DWORD *);
    static void *s_gfg = nullptr, *s_wtpid = nullptr;
    auto pGfg = u32_fn<gfg_t>(&s_gfg, "user32", "GetForegroundWindow");
    auto pWtpid = u32_fn<wtpid_t>(&s_wtpid, "user32", "GetWindowThreadProcessId");
    HWND fg = pGfg ? pGfg() : nullptr;
    DWORD fg_pid = 0;
    if (fg && pWtpid) pWtpid(fg, &fg_pid);
    tt_set_last_error(saved_err);
    BOOL allowed = (fg && fg_pid == dwProcessId) ? TRUE : FALSE;
    if (!tt_poke_copy(pbAllowed, &allowed, sizeof(allowed))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI NTSTATUS tt_GetClipboardAccessToken(HANDLE *phToken, DWORD dwDesiredAccess)
{
    if (!phToken) return U32_STATUS_INVALID_PARAMETER;
    if (!tt_probe_write(phToken, sizeof(HANDLE))) return U32_STATUS_ACCESS_VIOLATION;

    DWORD saved_err = tt_get_last_error();
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    static void *slot = nullptr;
    auto pOpt = u32_fn<opt_t>(&slot, "advapi32", "OpenProcessToken");
    if (!pOpt) {
        tt_set_last_error(saved_err);
        return U32_STATUS_INSUFFICIENT_RESOURCES;
    }
    HANDLE tok = nullptr;
    DWORD access = dwDesiredAccess ? dwDesiredAccess : 0x0008u /* TOKEN_QUERY */;
    BOOL ok = pOpt((HANDLE)(LONG_PTR)-1, access, &tok);
    DWORD err = ok ? 0u : tt_get_last_error();
    tt_set_last_error(saved_err);
    if (!ok) {
        return err == U32_ERR_ACCESS_DENIED ? U32_STATUS_ACCESS_DENIED : U32_STATUS_INSUFFICIENT_RESOURCES;
    }
    if (!tt_poke_copy(phToken, &tok, sizeof(tok))) {
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        static void *s_ch = nullptr;
        auto pCh = u32_fn<ch_t>(&s_ch, "kernel32", "CloseHandle");
        if (pCh) pCh(tok);
        tt_set_last_error(saved_err);
        return U32_STATUS_ACCESS_VIOLATION;
    }
    return U32_STATUS_SUCCESS;
}

/* Win11 26100 user32!GetClipboardMetadata (@8 = 2 args). */
static WINAPI BOOL tt_GetClipboardMetadata(UINT uFormat, void *pMetadata)
{
    if (!pMetadata) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr DWORD need = (DWORD)sizeof(CLIPBOARD_METADATA_U32_);
    if (!tt_probe_write(pMetadata, need)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    typedef DWORD (WINAPI *seq_t)(void);
    typedef HWND (WINAPI *own_t)(void);
    typedef BOOL (WINAPI *avail_t)(UINT);
    typedef DWORD (WINAPI *wtpid_t)(HWND, DWORD *);
    static void *s_seq = nullptr, *s_own = nullptr, *s_avail = nullptr, *s_wtpid = nullptr;
    auto pSeq = u32_fn<seq_t>(&s_seq, "user32", "GetClipboardSequenceNumber");
    auto pOwn = u32_fn<own_t>(&s_own, "user32", "GetClipboardOwner");
    auto pAvail = u32_fn<avail_t>(&s_avail, "user32", "IsClipboardFormatAvailable");
    auto pWtpid = u32_fn<wtpid_t>(&s_wtpid, "user32", "GetWindowThreadProcessId");

    CLIPBOARD_METADATA_U32_ md{};
    md.cbSize = need;
    md.dwSequenceNumber = pSeq ? pSeq() : 0u;
    md.uFormat = uFormat;
    HWND owner = pOwn ? pOwn() : nullptr;
    if (owner && pWtpid) {
        DWORD owner_pid = 0;
        pWtpid(owner, &owner_pid);
        md.dwOwnerPid = owner_pid;
    }
    BOOL avail = (uFormat != 0 && pAvail) ? pAvail(uFormat) : FALSE;
    if (avail) {
        md.dwFlags = 1u;
        if (!md.dwOwnerPid) md.dwOwnerPid = current_pid();
    }
    if (!tt_poke_copy(pMetadata, &md, need)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RegisterGhostWindow(HWND hwndHung, HWND hwndGhost)
{
    tt_window *wHung = get_live_window(hwndHung);
    if (!wHung) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt_window *wGhost = nullptr;
    if (hwndGhost) {
        wGhost = get_live_window(hwndGhost);
        if (!wGhost) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        if (wGhost == wHung) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (window_dead(wHung) || (wGhost && window_dead(wGhost))) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (wGhost) {
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(g_hung_to_ghost, &n1) ||
            !tt::hash_insert_probe_bytes(g_ghost_to_hung, &n2) ||
            __builtin_add_overflow(n1, n2, &total) ||
            !tt::try_alloc_probe(total)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    /* Evict any existing hung or ghost role for wHung (and wGhost if non-NULL) */
    evict_bijection_window_locked(g_hung_to_ghost, g_ghost_to_hung, wHung);
    if (wGhost) {
        evict_bijection_window_locked(g_hung_to_ghost, g_ghost_to_hung, wGhost);
        g_hung_to_ghost.emplace(wHung, wGhost);
        g_ghost_to_hung.emplace(wGhost, wHung);
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI HWND tt_GhostWindowFromHungWindow(HWND hwndHung)
{
    tt_window *wHung = nullptr;
    if (!valid_wnd_or_foreign(hwndHung, &wHung, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    if (!wHung) return nullptr;
    HWND result = nullptr;
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    auto it = g_hung_to_ghost.find(wHung);
    if (it != g_hung_to_ghost.end()) {
        if (window_dead(it->second)) {
            g_ghost_to_hung.erase(it->second);
            g_hung_to_ghost.erase(it);
        } else {
            result = it->second->hwnd;
        }
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return result;
}

static WINAPI HWND tt_HungWindowFromGhostWindow(HWND hwndGhost)
{
    tt_window *wGhost = nullptr;
    if (!valid_wnd_or_foreign(hwndGhost, &wGhost, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return nullptr;
    }
    if (!wGhost) return nullptr;
    HWND result = nullptr;
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    auto it = g_ghost_to_hung.find(wGhost);
    if (it != g_ghost_to_hung.end()) {
        if (window_dead(it->second)) {
            g_hung_to_ghost.erase(it->second);
            g_ghost_to_hung.erase(it);
        } else {
            result = it->second->hwnd;
        }
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return result;
}

static WINAPI BOOL tt_RegisterFrostWindow(HWND hwndCrashed, HWND hwndFrost)
{
    tt_window *wCrashed = get_live_window(hwndCrashed);
    if (!wCrashed) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt_window *wFrost = nullptr;
    if (hwndFrost) {
        wFrost = get_live_window(hwndFrost);
        if (!wFrost) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        if (wFrost == wCrashed) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (window_dead(wCrashed) || (wFrost && window_dead(wFrost))) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (wFrost) {
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(g_crashed_to_frost, &n1) ||
            !tt::hash_insert_probe_bytes(g_frost_to_crashed, &n2) ||
            __builtin_add_overflow(n1, n2, &total) ||
            !tt::try_alloc_probe(total)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    evict_bijection_window_locked(g_crashed_to_frost, g_frost_to_crashed, wCrashed);
    if (wFrost) {
        evict_bijection_window_locked(g_crashed_to_frost, g_frost_to_crashed, wFrost);
        g_crashed_to_frost.emplace(wCrashed, wFrost);
        g_frost_to_crashed.emplace(wFrost, wCrashed);
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_FrostCrashedWindow(HWND hwndToFrost, HWND hwndOwner)
{
    tt_window *w = get_live_window(hwndToFrost);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt_window *wOwner = nullptr;
    if (hwndOwner && !valid_wnd_or_foreign(hwndOwner, &wOwner, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (window_dead(w) || (wOwner && window_dead(wOwner))) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    auto fit = g_frosted_windows.find(w);
    const bool need_frost = (fit == g_frosted_windows.end());
    const bool do_bij = (wOwner && wOwner != w);
    size_t need = 0, b = 0;
    if (need_frost && (!tt::hash_insert_probe_bytes(g_frosted_windows, &b) || __builtin_add_overflow(need, b, &need))) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (do_bij) {
        if (!tt::hash_insert_probe_bytes(g_crashed_to_frost, &b) || __builtin_add_overflow(need, b, &need) ||
            !tt::hash_insert_probe_bytes(g_frost_to_crashed, &b) || __builtin_add_overflow(need, b, &need)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    if (need && !tt::try_alloc_probe(need)) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (fit != g_frosted_windows.end()) fit->second = hwndOwner;
    else g_frosted_windows.emplace(w, hwndOwner);
    if (do_bij) {
        evict_bijection_window_locked(g_crashed_to_frost, g_frost_to_crashed, w);
        evict_bijection_window_locked(g_crashed_to_frost, g_frost_to_crashed, wOwner);
        g_crashed_to_frost.emplace(w, wOwner);
        g_frost_to_crashed.emplace(wOwner, w);
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_RegisterBSDRWindow(HWND hwnd, LPARAM lParam)
{
    if (!hwnd) {
        pthread_mutex_lock(&g_u32_sh_lock);
        g_bsdr_w = nullptr;
        g_bsdr_hwnd = nullptr;
        g_bsdr_lparam = 0;
        pthread_mutex_unlock(&g_u32_sh_lock);
        return TRUE;
    }
    tt_window *w = nullptr;
    if (!valid_wnd_or_foreign(hwnd, &w, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    if (w && window_dead(w)) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    g_bsdr_w = w;
    g_bsdr_hwnd = hwnd;
    g_bsdr_lparam = lParam;
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI HWND tt_QueryBSDRWindow(void)
{
    tt_window *w = nullptr;
    HWND hwnd = nullptr;
    pthread_mutex_lock(&g_u32_sh_lock);
    if (g_bsdr_w) {
        if (window_dead(g_bsdr_w)) {
            g_bsdr_w = nullptr;
            g_bsdr_hwnd = nullptr;
            g_bsdr_lparam = 0;
        } else {
            w = g_bsdr_w;
            hwnd = g_bsdr_hwnd;
        }
    } else {
        hwnd = g_bsdr_hwnd;
    }
    pthread_mutex_unlock(&g_u32_sh_lock);

    if (hwnd && !w) {
        tt_xwin_info xi{};
        if (!tt_user32::foreign(hwnd, &xi)) {
            pthread_mutex_lock(&g_u32_sh_lock);
            if (!g_bsdr_w && g_bsdr_hwnd == hwnd) {
                g_bsdr_hwnd = nullptr;
                g_bsdr_lparam = 0;
            }
            pthread_mutex_unlock(&g_u32_sh_lock);
            return nullptr;
        }
    }
    return hwnd;
}

static WINAPI BOOL tt_RegisterErrorReportingDialog(HWND hwnd, DWORD dwFlags)
{
    tt_window *w = get_live_window(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    prune_dead_windows_locked();
    if (window_dead(w)) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    auto it = g_wer_dialogs.find(w);
    if (it != g_wer_dialogs.end()) {
        it->second = dwFlags;
    } else {
        if (!tt::try_hash_insert_probe(g_wer_dialogs)) {
            pthread_mutex_unlock(&g_u32_sh_lock);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_wer_dialogs.emplace(w, dwFlags);
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

/* ============================================================================
 * 3. Message Queue, Hooks, CSR, Client/Server Bootstrap & Callbacks (14 exports)
 * ============================================================================ */

static WINAPI BOOL tt_ClientThreadConnect(void)
{
    (void)my_queue();
    tl_client_thread_connected = true;
    return TRUE;
}

static WINAPI BOOL tt_ClientThreadSetup(void)
{
    (void)my_queue();
    tl_client_thread_setup = true;
    return TRUE;
}

static WINAPI BOOL tt_CtxInitUser32(void)
{
    (void)my_queue();
    __atomic_store_n(&g_ctx_user32_inited, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI NTSTATUS tt_ConsoleControl(DWORD Command, void *ConsoleInformation, ULONG ConsoleInformationLength)
{
    if (Command > 12u) return U32_STATUS_INVALID_INFO_CLASS;
    if (ConsoleInformationLength > 0) {
        if (!ConsoleInformation) return U32_STATUS_INVALID_PARAMETER;
        if (!tt_probe_read(ConsoleInformation, ConsoleInformationLength)) return U32_STATUS_ACCESS_VIOLATION;
    }

    DWORD saved_err = tt_get_last_error();
    NTSTATUS status = U32_STATUS_SUCCESS;

    switch (Command) {
    case 5u: { /* ConsoleSetForeground */
        if (ConsoleInformationLength < sizeof(CONSOLE_FOREGROUND_U32_)) {
            status = U32_STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        CONSOLE_FOREGROUND_U32_ cf{};
        if (!tt_peek_copy(&cf, ConsoleInformation, sizeof(cf))) {
            status = U32_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (cf.hProcess && cf.hProcess != (HANDLE)(LONG_PTR)-1) {
            if ((intptr_t)cf.hProcess < 0) {
                status = U32_STATUS_INVALID_HANDLE;
                break;
            }
            tt_object *o = tt_handle_get(cf.hProcess, TT_OBJ_PROCESS);
            if (!o) {
                status = U32_STATUS_INVALID_HANDLE;
                break;
            }
            tt_object_release(o);
        }
        if (cf.bForeground) {
            __atomic_store_n(&g_fg_activation_allowed, 1u, __ATOMIC_RELEASE);
        }
        __atomic_add_fetch(&g_console_control_seq, 1u, __ATOMIC_RELAXED);
        break;
    }
    case 6u: { /* ConsoleSetWindowOwner */
        if (ConsoleInformationLength < sizeof(CONSOLE_WINDOW_OWNER_U32_)) {
            status = U32_STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        CONSOLE_WINDOW_OWNER_U32_ cwo{};
        if (!tt_peek_copy(&cwo, ConsoleInformation, sizeof(cwo))) {
            status = U32_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (cwo.hwnd) {
            tt_window *w = get_live_window(cwo.hwnd);
            if (!w) {
                status = U32_STATUS_INVALID_HANDLE;
                break;
            }
            pthread_mutex_lock(&g_u32_sh_lock);
            prune_dead_windows_locked();
            if (window_dead(w)) {
                pthread_mutex_unlock(&g_u32_sh_lock);
                status = U32_STATUS_INVALID_HANDLE;
                break;
            }
            auto it = g_console_wnd_owners.find(w);
            if (it != g_console_wnd_owners.end()) {
                it->second = { cwo.dwProcessId, cwo.dwThreadId };
            } else {
                if (!tt::try_hash_insert_probe(g_console_wnd_owners)) {
                    pthread_mutex_unlock(&g_u32_sh_lock);
                    status = (NTSTATUS)0xC0000017u; /* STATUS_NO_MEMORY */
                    break;
                }
                g_console_wnd_owners.emplace(w, decltype(g_console_wnd_owners)::mapped_type{ cwo.dwProcessId, cwo.dwThreadId });
            }
            pthread_mutex_unlock(&g_u32_sh_lock);
        }
        __atomic_add_fetch(&g_console_control_seq, 1u, __ATOMIC_RELAXED);
        break;
    }
    case 7u: { /* ConsoleEndTask */
        if (ConsoleInformationLength < sizeof(CONSOLE_END_TASK_U32_)) {
            status = U32_STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        CONSOLE_END_TASK_U32_ cet{};
        if (!tt_peek_copy(&cet, ConsoleInformation, sizeof(cet))) {
            status = U32_STATUS_ACCESS_VIOLATION;
            break;
        }
        if (cet.hwnd && !valid_wnd_or_foreign(cet.hwnd, nullptr, nullptr)) {
            status = U32_STATUS_INVALID_HANDLE;
            break;
        }
        __atomic_add_fetch(&g_console_control_seq, 1u, __ATOMIC_RELAXED);
        break;
    }
    default:
        __atomic_add_fetch(&g_console_control_seq, 1u, __ATOMIC_RELAXED);
        break;
    }

    tt_set_last_error(saved_err);
    return status;
}

/* Win11 26100 user32!CreateSystemThreads (@4 = 1 arg). */
static WINAPI BOOL tt_CreateSystemThreads(void *pParam)
{
    if (pParam && (uintptr_t)pParam >= 0x10000u && !tt_probe_read(pParam, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!pParam) {
        (void)my_queue();
        return TRUE;
    }
    if (!tt_user32_restriction_exemption_enabled()) {
        tt_set_last_error(U32_ERR_ACCESS_DENIED);
        return FALSE;
    }
    (void)my_queue();
    return TRUE;
}

static WINAPI LONG tt_CsrBroadcastSystemMessageExW(DWORD dwFlags, DWORD *lpdwRecipients,
                                                  UINT uiMessage, WPARAM wParam,
                                                  LPARAM lParam, void *pBSMInfo)
{
    if (lpdwRecipients && !tt_probe_write(lpdwRecipients, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return -1;
    }
    if (pBSMInfo) {
        if (!tt_probe_write(pBSMInfo, sizeof(BSMINFO_U32_))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return -1;
        }
    }
    typedef LONG (WINAPI *bsm_t)(DWORD, DWORD *, UINT, WPARAM, LPARAM, void *);
    static void *slot = nullptr;
    auto pBsm = u32_fn<bsm_t>(&slot, "user32", "BroadcastSystemMessageExW");
    if (!pBsm) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return -1;
    }
    /* Forward caller's own validated guest pointers (never host stack pointers). */
    return pBsm(dwFlags, lpdwRecipients, uiMessage, wParam, lParam, pBSMInfo);
}

static WINAPI HWND tt_GetSendMessageReceiver(DWORD dwThreadId)
{
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    tt_thread *target = nullptr;
    std::vector<tt_thread *> live_threads;

    bool oom = false;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (!t->finished) {
                if (!tt::try_vec_grow(live_threads, live_threads.size() + 1)) { oom = true; break; }
                tt_thread_ref(t);
                live_threads.push_back(t);
                if (t->tid == tt_linux_id(tid)) target = t;
            }
        }
    }
    if (oom) {
        for (tt_thread *t : live_threads) tt_thread_unref(t);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    HWND found = nullptr;
    if (!target) {
        for (tt_thread *t : live_threads) tt_thread_unref(t);
        tt_set_last_error(U32_ERR_INVALID_THREAD_ID);
        return nullptr;
    }

    for (tt_thread *t : live_threads) {
        if (found) break;
        /* Never construct queue_ref(t) on a non-GUI thread (queue_of lazily allocates/attaches a tt_msgq). */
        struct tt_msgq *raw = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
        if (!raw || raw == &dead_queue) continue;
        queue_ref qr(t);
        if (!qr.q || qr.q == &dead_queue) continue;
        msgq_lock(qr.q);
        for (tt_sent *s = qr.q->sent; s; s = s->next) {
            if (s->sender == target && s->kind == SENT_WAIT &&
                __atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 0) {
                found = s->hwnd;
                break;
            }
        }
        msgq_unlock(qr.q);
    }

    for (tt_thread *t : live_threads) tt_thread_unref(t);
    return found;
}

static WINAPI BOOL tt_IsThreadMessageQueueAttached(DWORD dwThreadId)
{
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    bool found = false;
    struct tt_msgq *q = nullptr;

    {
        tt::ScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (!t->finished && t->tid == tt_linux_id(tid)) {
                found = true;
                q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
                break;
            }
        }
    }

    if (!found) {
        tt_set_last_error(U32_ERR_INVALID_THREAD_ID);
        return FALSE;
    }
    return (q != nullptr && q != &dead_queue) ? TRUE : FALSE;
}

static WINAPI BOOL tt_QuerySendMessage(MSG *pMsg)
{
    if (!pMsg) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pMsg, sizeof(MSG))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    MSG active{};
    if (!tt_user_query_active_sent(&active)) {
        return FALSE;
    }
    if (!tt_poke_copy(pMsg, &active, sizeof(active))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RegisterMessagePumpHook(void *pfnHook)
{
    if (!pfnHook) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pfnHook, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    if (g_mph_refcount > 0 && g_mph_proc != pfnHook) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_ALREADY_EXISTS);
        return FALSE;
    }
    if (g_mph_refcount == UINT32_MAX) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    g_mph_proc = pfnHook;
    g_mph_refcount++;
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_UnregisterMessagePumpHook(void)
{
    pthread_mutex_lock(&g_u32_sh_lock);
    if (g_mph_refcount == 0) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    g_mph_refcount--;
    if (g_mph_refcount == 0) {
        g_mph_proc = nullptr;
    }
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_ServerSetFunctionPointers(const void *pFnTable)
{
    if (!pFnTable) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    void *first_entry = nullptr;
    if (!tt_peek_ptr(pFnTable, &first_entry)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (first_entry && !tt_probe_read(first_entry, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    g_server_fn_table = pFnTable;
    g_server_fn_set_count++;
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI BOOL tt_TranslateMessageEx(const MSG *lpMsg, UINT flags)
{
    if (!lpMsg) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    MSG m{};
    if (!tt_probe_read(lpMsg, sizeof(MSG)) || !tt_peek_copy(&m, lpMsg, sizeof(m))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (flags & ~0x0000FFFFu) {
        tt_set_last_error(U32_ERR_INVALID_FLAGS);
        return FALSE;
    }
    return tt_TranslateMessage(&m);
}

static WINAPI LRESULT tt_WNDPROC_CALLBACK(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    tt_window *w = get_live_window(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    WNDPROC p = __atomic_load_n(&w->proc, __ATOMIC_ACQUIRE);
    if (!p) return tt_DefWindowProcW(hwnd, msg, wParam, lParam);
    if (!runtime_proc((const void *)p) && !tt_code_callable((const void *)p)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    /* Invoke the exact probed WNDPROC pointer (avoiding TOCTOU re-read of w->proc). */
    return call_proc_in_ctx(w, p, w->hwnd, msg, wParam, lParam);
}

/* ============================================================================
 * 4. Legacy Menus, Dialogs, Drawing, DDE, Sound & Display Modes (14 exports)
 * ============================================================================ */

static WINAPI BOOL tt_DdeGetQualityOfService(HWND hwndClient, HWND hwndServer, void *pqos)
{
    if (!pqos) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pqos, sizeof(SQOS_U32_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!get_live_window(hwndClient)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (hwndServer && !valid_wnd_or_foreign(hwndServer, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    SQOS_U32_ qos{};
    if (!tt_dde_query_qos(hwndClient, &qos)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!tt_poke_copy(pqos, &qos, sizeof(qos))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI NTSTATUS tt_DoSoundConnect(void)
{
    __atomic_store_n(&g_sound_connected, 1u, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_sound_connect_count, 1u, __ATOMIC_RELAXED);
    return U32_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_DoSoundDisconnect(void)
{
    __atomic_store_n(&g_sound_connected, 0u, __ATOMIC_RELEASE);
    return U32_STATUS_SUCCESS;
}

static WINAPI BOOL tt_PlaySoundEvent(DWORD dwSoundId, HWND hwnd, DWORD dwFlags)
{
    (void)dwFlags;
    if (hwnd && !valid_wnd_or_foreign(hwnd, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    __atomic_store_n(&g_last_sound_event, dwSoundId, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_sound_event_count, 1u, __ATOMIC_RELAXED);

    if (!__atomic_load_n(&g_sound_connected, __ATOMIC_ACQUIRE) || !tt_user_get_beep()) {
        return TRUE;
    }
    UINT beep_type = 0u; /* MB_OK / SystemDefault */
    switch (dwSoundId) {
    case 1u: beep_type = 0x10u; break; /* SystemHand */
    case 2u: beep_type = 0x20u; break; /* SystemQuestion */
    case 3u: beep_type = 0x30u; break; /* SystemExclamation */
    case 4u: beep_type = 0x40u; break; /* SystemAsterisk */
    default: beep_type = 0u;    break;
    }
    typedef BOOL (WINAPI *mb_t)(UINT);
    static void *slot = nullptr;
    auto pMb = u32_fn<mb_t>(&slot, "user32", "MessageBeep");
    if (pMb) pMb(beep_type);
    return TRUE;
}

static WINAPI BOOL tt_DrawFrame(HDC hdc, RECT *lprc, int clFrame, DWORD cmd)
{
    if (!lprc) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(lprc, sizeof(RECT))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!is_valid_dc(hdc)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (clFrame < 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    RECT rc{};
    if (!tt_peek_copy(&rc, lprc, sizeof(rc))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (clFrame == 0 || rc.right <= rc.left || rc.bottom <= rc.top) {
        return TRUE;
    }

    int64_t width = (int64_t)rc.right - (int64_t)rc.left;
    int64_t height = (int64_t)rc.bottom - (int64_t)rc.top;
    int64_t fx = (int64_t)clFrame;
    int64_t fy = (int64_t)clFrame;
    if (fx * 2 > width) fx = (width + 1) / 2;
    if (fy * 2 > height) fy = (height + 1) / 2;

    /* 4 non-overlapping bands so DF_PATINVERT (XOR) does not double-invert corners */
    RECT bands[4];
    int nb = 0;
    /* Top */
    bands[nb++] = { rc.left, rc.top, rc.right, clamp_i32((int64_t)rc.top + fy) };
    /* Bottom (only if strictly below top band) */
    int64_t bot_top = (int64_t)rc.bottom - fy;
    if (bot_top < (int64_t)rc.top + fy) bot_top = (int64_t)rc.top + fy;
    if (bot_top < rc.bottom) {
        bands[nb++] = { rc.left, clamp_i32(bot_top), rc.right, rc.bottom };
    }
    /* Middle vertical span for Left and Right bands */
    int64_t mid_top = (int64_t)rc.top + fy;
    int64_t mid_bot = bot_top;
    if (mid_bot > mid_top) {
        bands[nb++] = { rc.left, clamp_i32(mid_top), clamp_i32((int64_t)rc.left + fx), clamp_i32(mid_bot) };
        int64_t right_left = (int64_t)rc.right - fx;
        if (right_left < (int64_t)rc.left + fx) right_left = (int64_t)rc.left + fx;
        if (right_left < rc.right) {
            bands[nb++] = { clamp_i32(right_left), clamp_i32(mid_top), rc.right, clamp_i32(mid_bot) };
        }
    }

    if (cmd & 0x0002u /* DF_PATINVERT */) {
        typedef BOOL (WINAPI *ir_t)(HDC, const RECT *);
        static void *slot = nullptr;
        auto pIr = u32_fn<ir_t>(&slot, "user32", "InvertRect");
        if (!pIr) return FALSE;
        for (int i = 0; i < nb; i++) pIr(hdc, &bands[i]);
        return TRUE;
    }

    int color_idx = (cmd & 0xF8u) ? (int)((cmd & 0xF8u) >> 3) : 6 /* COLOR_WINDOWFRAME */;
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    static void *s_br = nullptr, *s_fr = nullptr;
    auto pBr = u32_fn<gscb_t>(&s_br, "user32", "GetSysColorBrush");
    auto pFr = u32_fn<fr_t>(&s_fr, "user32", "FillRect");
    if (!pBr || !pFr) return FALSE;
    HBRUSH hbr = pBr(color_idx);
    if (!hbr) hbr = pBr(6 /* COLOR_WINDOWFRAME */);
    if (!hbr) return FALSE;
    for (int i = 0; i < nb; i++) pFr(hdc, &bands[i], hbr);
    return TRUE;
}

static WINAPI BOOL tt_EnterReaderModeHelper(HWND hwnd)
{
    tt_window *w = get_live_window(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    __atomic_add_fetch(&g_reader_mode_count, 1u, __ATOMIC_RELAXED);
    /* Complete cleanly without blocking on an absent interactive mouse capture in headless runs. */
    return TRUE;
}

static WINAPI BOOL tt_EnumDisplayDeviceModesW(LPCWSTR lpszDeviceName, DWORD iModeNum, DEVMODEW_U32_ *lpDevMode)
{
    if (!lpDevMode) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr size_t disp_sz = offsetof(DEVMODEW_U32_, dmICMMethod);
    if (!tt_probe_write(lpDevMode, disp_sz)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::u16string dev_copy;
    if (lpszDeviceName) {
        bool oom = false;
        if (!tt_peek_guest_wstr(lpszDeviceName, dev_copy, false, &oom)) {
            tt_set_last_error(oom ? U32_ERR_NOT_ENOUGH_MEMORY : U32_ERR_NOACCESS);
            return FALSE;
        }
        if (dev_copy.size() > 256u) dev_copy.resize(256u);
    }
    typedef BOOL (WINAPI *eds_t)(LPCWSTR, DWORD, DEVMODEW_U32_ *, DWORD);
    static void *slot = nullptr;
    auto pEds = u32_fn<eds_t>(&slot, "user32", "EnumDisplaySettingsExW");
    if (!pEds) return FALSE;
    struct DevModeScratchW { DEVMODEW_U32_ dm; WCHAR dev[257]; };
    tt::GuestScratch<DevModeScratchW> sc;
    if (!sc) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (lpszDeviceName) {
        if (!dev_copy.empty()) memcpy(sc->dev, dev_copy.data(), dev_copy.size() * sizeof(WCHAR));
        sc->dev[dev_copy.size()] = 0;
    }
    BOOL ok = pEds(lpszDeviceName ? sc->dev : nullptr, iModeNum, &sc->dm, 0u);
    if (!ok) return FALSE;
    if (!tt_probe_poke_copy(lpDevMode, &sc->dm, disp_sz)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnumDisplayDeviceModesA(LPCSTR lpszDeviceName, DWORD iModeNum, DEVMODEA_U32_ *lpDevMode)
{
    if (!lpDevMode) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr size_t disp_sz = offsetof(DEVMODEA_U32_, dmICMMethod);
    if (!tt_probe_write(lpDevMode, disp_sz)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::string dev_copy;
    if (lpszDeviceName) {
        bool oom = false;
        if (!tt_peek_guest_astr(lpszDeviceName, dev_copy, false, &oom)) {
            tt_set_last_error(oom ? U32_ERR_NOT_ENOUGH_MEMORY : U32_ERR_NOACCESS);
            return FALSE;
        }
        if (dev_copy.size() > 256u) dev_copy.resize(256u);
    }
    typedef BOOL (WINAPI *eds_t)(LPCSTR, DWORD, DEVMODEA_U32_ *, DWORD);
    static void *slot = nullptr;
    auto pEds = u32_fn<eds_t>(&slot, "user32", "EnumDisplaySettingsExA");
    if (!pEds) return FALSE;
    struct DevModeScratchA { DEVMODEA_U32_ dm; char dev[257]; };
    tt::GuestScratch<DevModeScratchA> sc;
    if (!sc) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (lpszDeviceName) {
        if (!dev_copy.empty()) memcpy(sc->dev, dev_copy.data(), dev_copy.size());
        sc->dev[dev_copy.size()] = 0;
    }
    BOOL ok = pEds(lpszDeviceName ? sc->dev : nullptr, iModeNum, &sc->dm, 0u);
    if (!ok) return FALSE;
    if (!tt_probe_poke_copy(lpDevMode, &sc->dm, disp_sz)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_GetMenuIndex(HMENU hMenu, HMENU hSubMenu)
{
    if (!hMenu || !hSubMenu) {
        tt_set_last_error(U32_ERR_INVALID_MENU_HANDLE);
        return 0xFFFFFFFFu;
    }
    typedef int (WINAPI *gmic_t)(HMENU);
    typedef HMENU (WINAPI *gsm_t)(HMENU, int);
    static void *s_cnt = nullptr, *s_sub = nullptr;
    auto pCnt = u32_fn<gmic_t>(&s_cnt, "user32", "GetMenuItemCount");
    auto pSub = u32_fn<gsm_t>(&s_sub, "user32", "GetSubMenu");
    if (!pCnt || !pSub) return 0xFFFFFFFFu;
    int count = pCnt(hMenu);
    if (count < 0) return 0xFFFFFFFFu; /* GetMenuItemCount already set ERROR_INVALID_MENU_HANDLE */
    for (int i = 0; i < count; i++) {
        if (pSub(hMenu, i) == hSubMenu) return (DWORD)i;
    }
    return 0xFFFFFFFFu;
}

static WINAPI LPCWSTR tt_MB_GetString(UINT wBtn)
{
    if (wBtn >= MB_STRING_COUNT_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!init_mb_strings_once()) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return g_mb_string_ptrs[wBtn];
}

static LRESULT menu_wnd_proc_common(HWND hWnd, HWND hWndOwner, UINT uMsg,
                                    WPARAM wParam, LPARAM lParam, bool unicode)
{
    (void)hWndOwner;
    switch (uMsg) {
    case 0x0081u: /* WM_NCCREATE */
    case 0x0014u: /* WM_ERASEBKGND */
    case 0x0021u: /* WM_MOUSEACTIVATE */
    case 0x001Fu: /* WM_CANCELMODE */
    case 0x000Fu: /* WM_PAINT */
    case 0x01E1u: /* MN_GETHMENU */ {
        int extra = 0;
        UINT style = 0;
        WNDPROC mp = tt_menu_class_proc((const WCHAR *)u"#32768", &extra, &style);
        if (mp) return mp(hWnd, uMsg, wParam, lParam);
        break;
    }
    default:
        break;
    }
    return unicode ? tt_DefWindowProcW(hWnd, uMsg, wParam, lParam)
                   : tt_DefWindowProcA(hWnd, uMsg, wParam, lParam);
}

static WINAPI LRESULT tt_MenuWindowProcW(HWND hWnd, HWND hWndOwner, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    return menu_wnd_proc_common(hWnd, hWndOwner, uMsg, wParam, lParam, true);
}

static WINAPI LRESULT tt_MenuWindowProcA(HWND hWnd, HWND hWndOwner, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    return menu_wnd_proc_common(hWnd, hWndOwner, uMsg, wParam, lParam, false);
}

static WINAPI BOOL tt_PaintMenuBar(HWND hWnd, HDC hDC, ULONG left, ULONG right, ULONG top, BOOL bActive)
{
    (void)bActive;
    tt_window *w = get_live_window(hWnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!is_valid_dc(hDC)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    int64_t l = (int64_t)(int32_t)left;
    int64_t r = (int64_t)(int32_t)right;
    int64_t t = (int64_t)(int32_t)top;
    int64_t width = r - l;
    if (width <= 0) {
        width = (int64_t)w->rect.right - (int64_t)w->rect.left;
        if (width < 0) width = 0;
    }
    if (width > 32767) width = 32767;
    int mh = tt_menu_bar_height(hWnd, (int)width);
    if (mh <= 0) mh = 20;
    RECT bar = { clamp_i32(l), clamp_i32(t), clamp_i32(l + width), clamp_i32(t + (int64_t)mh) };
    tt_menu_paint_bar(hWnd, hDC, bar);
    return TRUE;
}

static WINAPI BOOL tt_ResetDisplay(void)
{
    typedef LONG (WINAPI *cds_t)(LPCWSTR, void *, HWND, DWORD, void *);
    static void *slot = nullptr;
    auto pCds = u32_fn<cds_t>(&slot, "user32", "ChangeDisplaySettingsExW");
    if (!pCds) return FALSE;
    LONG r = pCds(nullptr, nullptr, nullptr, 0u, nullptr);
    return r == 0 /* DISP_CHANGE_SUCCESSFUL */ ? TRUE : FALSE;
}

/* ============================================================================
 * 5. OneCore Transform, ICS, SET, SoftModalMessageBox & Diagnostics (8 exports)
 * ============================================================================ */

static WINAPI BOOL tt_EnableOneCoreTransformMode(void)
{
    __atomic_store_n(&g_onecore_transform_mode, 1u, __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI BOOL tt_IsOneCoreTransformMode(void)
{
    return __atomic_load_n(&g_onecore_transform_mode, __ATOMIC_ACQUIRE) ? TRUE : FALSE;
}

static WINAPI BOOL tt_CheckBannedOneCoreTransformApi(DWORD dwApiId)
{
    if (!__atomic_load_n(&g_onecore_transform_mode, __ATOMIC_ACQUIRE)) {
        return FALSE;
    }
    return dwApiId != 0u ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsSETEnabled(void)
{
    /* Windows 10 22H2 (19045): Sets (tabbed shell) is retired / disabled by policy.
     * Query the standard TabbedShell policy key if present; otherwise FALSE. */
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *rgv_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
    static void *slot = nullptr;
    auto pRgv = u32_fn<rgv_t>(&slot, "advapi32", "RegGetValueW");
    BOOL enabled = FALSE;
    if (pRgv) {
        /* RegGetValueW in advapi32 does not probe host pointers; query HKLM\Software\Policies\Microsoft\Windows\EdgeUI */
        DWORD val = 0, cb = sizeof(val);
        LONG st = pRgv((HANDLE)(LONG_PTR)0x80000002u /* HKEY_LOCAL_MACHINE */,
                       (LPCWSTR)u"Software\\Policies\\Microsoft\\Windows\\EdgeUI",
                       (LPCWSTR)u"AllowTabbedShell",
                       0x00000010u /* RRF_RT_REG_DWORD */,
                       nullptr, &val, &cb);
        if (st == 0 && val != 0) enabled = TRUE;
    }
    tt_set_last_error(saved_err);
    return enabled;
}

static WINAPI BOOL tt_PrivateRegisterICSProc(void *pfnICSProc)
{
    if (!pfnICSProc) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pfnICSProc, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    pthread_mutex_lock(&g_u32_sh_lock);
    if (g_ics_proc && g_ics_proc != pfnICSProc) {
        pthread_mutex_unlock(&g_u32_sh_lock);
        tt_set_last_error(U32_ERR_ALREADY_EXISTS);
        return FALSE;
    }
    g_ics_proc = pfnICSProc;
    pthread_mutex_unlock(&g_u32_sh_lock);
    return TRUE;
}

static WINAPI int tt_SoftModalMessageBox(void *pMsgBoxData)
{
    if (!pMsgBoxData) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    /* SoftModalMessageBox always requires a full MSGBOXDATA structure. */
    MSGBOXDATA_U32_ ext{};
    if (!tt_peek_copy(&ext, pMsgBoxData, sizeof(ext))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    const MSGBOXPARAMSW_U32_ &mbp = ext.mbp;
    if (mbp.cbSize < sizeof(MSGBOXPARAMSW_U32_)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (mbp.hwndOwner && !valid_wnd_or_foreign(mbp.hwndOwner, nullptr, nullptr)) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if (mbp.lpfnMsgBoxCallback && !tt_probe_read(mbp.lpfnMsgBoxCallback, 1)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    if ((mbp.dwStyle & 0x80u /* MB_USERICON */) && mbp.lpszIcon && ((uintptr_t)mbp.lpszIcon > 0xFFFFu)) {
        size_t ilen = 0;
        if (!tt_peek_len(mbp.lpszIcon, &ilen)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }

    auto peek_wstr = [](LPCWSTR s, std::unique_ptr<WCHAR[]> &out, DWORD &err) -> bool {
        size_t len = 0, cnt = 0, bytes = 0;
        if (!tt_peek_len(s, &len)) { err = U32_ERR_NOACCESS; return false; }
        if (!tt::checked_add(len, (size_t)1, &cnt) || !tt::checked_mul(len, sizeof(WCHAR), &bytes)) {
            err = U32_ERR_NOT_ENOUGH_MEMORY;
            return false;
        }
        std::unique_ptr<WCHAR[]> tmp(new (std::nothrow) WCHAR[cnt]);
        if (!tmp) { err = U32_ERR_NOT_ENOUGH_MEMORY; return false; }
        if (bytes && !tt_peek_copy(tmp.get(), s, bytes)) { err = U32_ERR_NOACCESS; return false; }
        tmp[len] = 0;
        out = std::move(tmp);
        return true;
    };

    std::unique_ptr<WCHAR[]> text_buf, caption_buf;
    static const WCHAR kEmptyW[1] = { 0 };
    static const WCHAR kErrorW[6] = { 'E', 'r', 'r', 'o', 'r', 0 };
    if (mbp.lpszText && ((uintptr_t)mbp.lpszText > 0xFFFFu)) {
        DWORD err = 0;
        if (!peek_wstr(mbp.lpszText, text_buf, err)) {
            tt_set_last_error(err);
            return 0;
        }
    }
    if (mbp.lpszCaption && ((uintptr_t)mbp.lpszCaption > 0xFFFFu)) {
        DWORD err = 0;
        if (!peek_wstr(mbp.lpszCaption, caption_buf, err)) {
            tt_set_last_error(err);
            return 0;
        }
    }

    std::unique_ptr<int[]> btn_ids;
    DWORD btn_count = 0;
    if (ext.cButtons > 0) {
        size_t ids_bytes = 0;
        if (!ext.pidButton || !tt::checked_mul((size_t)ext.cButtons, sizeof(int), &ids_bytes)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(ext.pidButton, ids_bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        btn_ids.reset(new (std::nothrow) int[ext.cButtons]);
        if (!btn_ids) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        if (!tt_peek_copy(btn_ids.get(), ext.pidButton, ids_bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        btn_count = ext.cButtons;

        if (ext.ppszButtonText) {
            size_t ptrs_bytes = 0;
            if (!tt::checked_mul((size_t)ext.cButtons, sizeof(LPCWSTR), &ptrs_bytes) ||
                !tt_probe_read(ext.ppszButtonText, ptrs_bytes)) {
                tt_set_last_error(U32_ERR_NOACCESS);
                return 0;
            }
            for (DWORD i = 0; i < ext.cButtons; i++) {
                LPCWSTR btxt = nullptr;
                if (!tt_peek_copy(&btxt, ext.ppszButtonText + i, sizeof(btxt))) {
                    tt_set_last_error(U32_ERR_NOACCESS);
                    return 0;
                }
                if (btxt && ((uintptr_t)btxt > 0xFFFFu)) {
                    size_t blen = 0;
                    if (!tt_peek_len(btxt, &blen)) {
                        tt_set_last_error(U32_ERR_NOACCESS);
                        return 0;
                    }
                }
            }
        }
    }

    if (tt_msgbox_auto()) {
        const WCHAR *cw = caption_buf ? caption_buf.get() : (!mbp.lpszCaption ? kErrorW : kEmptyW);
        const WCHAR *tw = text_buf ? text_buf.get() : kEmptyW;
        char *c = tt_w2u(cw, -1);
        char *t = tt_w2u(tw, -1);
        tt_log("SoftModalMessageBox [%s]: %s\n", c ? c : "", t ? t : "");
        free(c);
        free(t);
        if (btn_count > 0) {
            UINT idx = ext.DefButton < btn_count ? ext.DefButton : 0u;
            return btn_ids[idx];
        }
        int ans = auto_answer_msgbox(mbp.dwStyle);
        if (ans == 0) {
            tt_set_last_error(U32_ERR_INVALID_MSGBOX_STYLE);
            return 0;
        }
        return ans;
    }

    typedef int (WINAPI *mbto_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
    static void *slot = nullptr;
    auto pMbto = u32_fn<mbto_t>(&slot, "user32", "MessageBoxTimeoutW");
    if (!pMbto) return auto_answer_msgbox(mbp.dwStyle);
    WORD lang = ext.wLanguageId ? ext.wLanguageId : (WORD)mbp.dwLanguageId;
    LPCWSTR text_arg = text_buf ? text_buf.get() : mbp.lpszText;
    LPCWSTR cap_arg = caption_buf ? caption_buf.get() : (!mbp.lpszCaption ? kErrorW : mbp.lpszCaption);
    return pMbto(mbp.hwndOwner, text_arg, cap_arg, mbp.dwStyle, lang, ext.dwTimeout);
}

static WINAPI void tt_VRipOutput(void)
{
    __atomic_add_fetch(&g_vrip_count, 1u, __ATOMIC_RELAXED);
    TT_TRACE("user32!VRipOutput()\n");
}

static WINAPI void tt_VTagOutput(void)
{
    __atomic_add_fetch(&g_vtag_count, 1u, __ATOMIC_RELAXED);
    TT_TRACE("user32!VTagOutput()\n");
}

/* ============================================================================
 * Export Registration — ALL 58 Wave U32-4 Exports
 * ============================================================================ */

TT_EXPORTS("user32", user32_shell_legacy_ext,
    /* 1. Shell, Activation & Capability Controls (11) */
    TT_X(AllowForegroundActivation),
    TT_X(GetShellChangeNotifyWindow),
    TT_X(SetForegroundRedirectionForActivationObject),
    TT_X(SetShellChangeNotifyWindow),
    TT_X(SetUserObjectCapability),
    TT_X(SetWindowMessageCapability),
    TT_X(ShellForegroundBoostProcess),
    TT_X(ShellMigrateWindow),
    TT_X(ShellRegisterHotKey),
    TT_X(ShellSetWindowPos),
    TT_X(RegisterNetworkCapabilities),
    /* 2. Ghost / Frost / BSDR / Error Reporting / Clipboard Security (11) */
    TT_X(CheckProcessForClipboardAccess),
    TT_X(FrostCrashedWindow),
    TT_X(GetClipboardAccessToken),
    TT_X(GetClipboardMetadata),
    TT_X(GhostWindowFromHungWindow),
    TT_X(HungWindowFromGhostWindow),
    TT_X(QueryBSDRWindow),
    TT_X(RegisterBSDRWindow),
    TT_X(RegisterErrorReportingDialog),
    TT_X(RegisterFrostWindow),
    TT_X(RegisterGhostWindow),
    /* 3. Message Queue, Hooks, CSR, Client/Server Bootstrap & Callbacks (14) */
    TT_X(ClientThreadConnect),
    TT_X(ClientThreadSetup),
    TT_X(ConsoleControl),
    TT_X(CreateSystemThreads),
    TT_X(CsrBroadcastSystemMessageExW),
    TT_X(CtxInitUser32),
    TT_X(GetSendMessageReceiver),
    TT_X(IsThreadMessageQueueAttached),
    TT_X(QuerySendMessage),
    TT_X(RegisterMessagePumpHook),
    TT_X(ServerSetFunctionPointers),
    TT_X(TranslateMessageEx),
    TT_X(UnregisterMessagePumpHook),
    TT_X(WNDPROC_CALLBACK),
    /* 4. Legacy Menus, Dialogs, Drawing, DDE, Sound & Display Modes (14) */
    TT_X(DdeGetQualityOfService),
    TT_X(DoSoundConnect),
    TT_X(DoSoundDisconnect),
    TT_X(DrawFrame),
    TT_X(EnterReaderModeHelper),
    TT_X(EnumDisplayDeviceModesA),
    TT_X(EnumDisplayDeviceModesW),
    TT_X(GetMenuIndex),
    TT_X(MB_GetString),
    TT_X(MenuWindowProcA),
    TT_X(MenuWindowProcW),
    TT_X(PaintMenuBar),
    TT_X(PlaySoundEvent),
    TT_X(ResetDisplay),
    /* 5. OneCore Transform, ICS, SET, SoftModalMessageBox & Diagnostics (8) */
    TT_X(CheckBannedOneCoreTransformApi),
    TT_X(EnableOneCoreTransformMode),
    TT_X(IsOneCoreTransformMode),
    TT_X(IsSETEnabled),
    TT_X(PrivateRegisterICSProc),
    TT_X(SoftModalMessageBox),
    TT_X(VRipOutput),
    TT_X(VTagOutput))
