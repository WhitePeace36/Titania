/*
 * user32_mag_desk_ime_ext.cpp: Wave U32-3 (Topic 562) — user32.dll
 *   1. Magnification & Desktop Color Transform (13 exports)
 *   2. Shutdown Reason & UI Warnings (8 exports)
 *   3. Desktop, WindowStation, Session & MMCSS (16 exports)
 *   4. IME, LPK, TSF, DBCS, MBCS & Remote Fonts (18 exports)
 * = 55 exports total.
 */
#include "user32_internal.h"
#include "util/rwlock.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/code_ptr.h"
#include "proclist.h"
#include "util/k32_alloc.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <cmath>
#include <limits.h>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- Win32 / NTSTATUS constants ---- */
constexpr DWORD U32_ERR_ACCESS_DENIED            = 5u;
constexpr DWORD U32_ERR_INVALID_HANDLE           = 6u;
constexpr DWORD U32_ERR_NOT_ENOUGH_MEMORY        = 8u;
constexpr DWORD U32_ERR_NOT_SUPPORTED            = 50u;
constexpr DWORD U32_ERR_INVALID_PARAMETER        = 87u;
constexpr DWORD U32_ERR_INSUFFICIENT_BUFFER      = 122u;
constexpr DWORD U32_ERR_NOACCESS                 = 998u;
constexpr DWORD U32_ERR_INVALID_FLAGS            = 1004u;
constexpr DWORD U32_ERR_NO_SHUTDOWN_IN_PROGRESS  = 1116u;
constexpr DWORD U32_ERR_NOT_FOUND                = 1168u;
constexpr DWORD U32_ERR_INVALID_WINDOW_HANDLE    = 1400u;

constexpr NTSTATUS U32_STATUS_SUCCESS            = 0x00000000;
constexpr NTSTATUS U32_STATUS_ACCESS_VIOLATION   = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS U32_STATUS_INVALID_HANDLE     = (NTSTATUS)0xC0000008u;
constexpr NTSTATUS U32_STATUS_INVALID_CID        = (NTSTATUS)0xC000000Bu;
constexpr NTSTATUS U32_STATUS_INVALID_PARAMETER  = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS U32_STATUS_ACCESS_DENIED      = (NTSTATUS)0xC0000022u;
constexpr NTSTATUS U32_STATUS_BUFFER_TOO_SMALL   = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS U32_STATUS_NOT_FOUND          = (NTSTATUS)0xC0000225u;

/* ---- Magnification ABI structures ---- */
struct MAGTRANSFORM_U32_ {
    float v[3][3];
};
struct MAGCOLOREFFECT_U32_ {
    float transform[5][5];
};
static_assert(sizeof(MAGTRANSFORM_U32_) == 36, "MAGTRANSFORM ABI");
static_assert(sizeof(MAGCOLOREFFECT_U32_) == 100, "MAGCOLOREFFECT ABI");

constexpr DWORD MAG_CTRL_STOP_                = 0u;
constexpr DWORD MAG_CTRL_START_               = 1u;
constexpr DWORD MAG_CTRL_RESET_               = 2u;
constexpr DWORD MAG_CTRL_QUERY_               = 3u;
constexpr DWORD MAG_CTRL_SET_INPUT_TRANSFORM_ = 4u;
constexpr DWORD MAG_CTRL_GET_INPUT_TRANSFORM_ = 5u;

constexpr DWORD MAG_CTX_SOURCE_               = 1u;
constexpr DWORD MAG_CTX_TRANSFORM_            = 2u;
constexpr DWORD MAG_CTX_COLOREFFECT_          = 3u;
constexpr DWORD MAG_CTX_FILTERLIST_           = 4u;
constexpr DWORD MAG_CTX_SMOOTHING_            = 5u;

/* ---- Shutdown Reason ABI structures (reason.h / Shutdown Event Tracker) ---- */
constexpr DWORD SHTDN_REASON_FLAG_COMMENT_REQUIRED_          = 0x01000000u;
constexpr DWORD SHTDN_REASON_FLAG_DIRTY_PROBLEM_ID_REQUIRED_ = 0x02000000u;
constexpr DWORD SHTDN_REASON_FLAG_CLEAN_UI_                  = 0x04000000u;
constexpr DWORD SHTDN_REASON_FLAG_DIRTY_UI_                  = 0x08000000u;
constexpr DWORD SHTDN_REASON_FLAG_PLANNED_                   = 0x80000000u;

constexpr DWORD SHTDN_REASON_MAJOR_OTHER_            = 0x00000000u;
constexpr DWORD SHTDN_REASON_MAJOR_HARDWARE_         = 0x00010000u;
constexpr DWORD SHTDN_REASON_MAJOR_OPERATINGSYSTEM_  = 0x00020000u;
constexpr DWORD SHTDN_REASON_MAJOR_SOFTWARE_         = 0x00030000u;
constexpr DWORD SHTDN_REASON_MAJOR_APPLICATION_      = 0x00040000u;
constexpr DWORD SHTDN_REASON_MAJOR_SYSTEM_           = 0x00050000u;
constexpr DWORD SHTDN_REASON_MAJOR_POWER_            = 0x00060000u;
constexpr DWORD SHTDN_REASON_MAJOR_LEGACY_API_       = 0x00070000u;

constexpr DWORD SHTDN_REASON_MINOR_OTHER_            = 0x00000000u;
constexpr DWORD SHTDN_REASON_MINOR_MAINTENANCE_      = 0x00000001u;
constexpr DWORD SHTDN_REASON_MINOR_INSTALLATION_     = 0x00000002u;
constexpr DWORD SHTDN_REASON_MINOR_UPGRADE_          = 0x00000003u;
constexpr DWORD SHTDN_REASON_MINOR_RECONFIG_         = 0x00000004u;
constexpr DWORD SHTDN_REASON_MINOR_HUNG_             = 0x00000005u;
constexpr DWORD SHTDN_REASON_MINOR_UNSTABLE_         = 0x00000006u;
constexpr DWORD SHTDN_REASON_MINOR_DISK_             = 0x00000007u;
constexpr DWORD SHTDN_REASON_MINOR_NETWORKCARD_      = 0x00000009u;
constexpr DWORD SHTDN_REASON_MINOR_CORDUNPLUGGED_    = 0x0000000bu;
constexpr DWORD SHTDN_REASON_MINOR_ENVIRONMENT_      = 0x0000000cu;
constexpr DWORD SHTDN_REASON_MINOR_BLUESCREEN_       = 0x0000000fu;
constexpr DWORD SHTDN_REASON_MINOR_SERVICEPACK_      = 0x00000010u;
constexpr DWORD SHTDN_REASON_MINOR_HOTFIX_           = 0x00000011u;
constexpr DWORD SHTDN_REASON_MINOR_SECURITYFIX_      = 0x00000012u;
constexpr DWORD SHTDN_REASON_MINOR_SECURITY_         = 0x00000013u;
constexpr DWORD SHTDN_REASON_MINOR_NETWORK_CONN_     = 0x00000014u;

constexpr int MAX_REASON_NAME_LEN_    = 64;
constexpr int MAX_REASON_DESC_LEN_    = 256;
constexpr int MAX_REASON_BUGID_LEN_   = 32;
constexpr int MAX_REASON_COMMENT_LEN_ = 512;
constexpr int MAX_NUM_REASONS_        = 256;

struct REASON_U32_ {
    DWORD dwCode;
    WCHAR szName[MAX_REASON_NAME_LEN_];
    WCHAR szDesc[MAX_REASON_DESC_LEN_];
};
static_assert(sizeof(REASON_U32_) == 4 + 128 + 512, "REASON_U32_ ABI");

struct REASONDATA_U32_ {
    REASON_U32_ **rgReasons;
    int cReasons;
    int cReasonCapacity;
    int cMaxReasons;
};
static_assert(sizeof(REASONDATA_U32_) == (TT_64 ? 24 : 16), "REASONDATA_U32_ ABI");

struct SHUTDOWN_REASON_HDR_ {
    DWORD cbSize;
    DWORD uFlags;
    DWORD dwReasonCode;
};
static_assert(sizeof(SHUTDOWN_REASON_HDR_) == 12, "SHUTDOWN_REASON_HDR_ ABI");

struct SHUTDOWN_REASON_FULL_ {
    DWORD cbSize;
    DWORD uFlags;
    DWORD dwReasonCode;
    DWORD dwEventType;
    DWORD dwEventID;
    WCHAR szComment[MAX_REASON_COMMENT_LEN_];
    WCHAR szBugID[MAX_REASON_BUGID_LEN_];
};
static_assert(sizeof(SHUTDOWN_REASON_FULL_) == 20 + 1024 + 64, "SHUTDOWN_REASON_FULL_ ABI");

struct BuiltinReasonDef {
    DWORD code;
    const char *name;
    const char *desc;
};

const BuiltinReasonDef k_builtin_reasons[] = {
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OTHER_ | SHTDN_REASON_MINOR_OTHER_,
      "Other (Planned)", "Shutdown or restart for an unspecified planned reason." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_FLAG_DIRTY_UI_ | SHTDN_REASON_MAJOR_OTHER_ | SHTDN_REASON_MINOR_OTHER_,
      "Other (Unplanned)", "Shutdown or restart for an unspecified unplanned reason." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_HARDWARE_ | SHTDN_REASON_MINOR_MAINTENANCE_,
      "Hardware: Maintenance (Planned)", "Scheduled hardware maintenance." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_HARDWARE_ | SHTDN_REASON_MINOR_MAINTENANCE_,
      "Hardware: Maintenance (Unplanned)", "Unscheduled hardware maintenance." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_HARDWARE_ | SHTDN_REASON_MINOR_INSTALLATION_,
      "Hardware: Installation (Planned)", "Installing new hardware." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_UPGRADE_,
      "Operating System: Upgrade (Planned)", "Planned operating system upgrade." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_RECONFIG_,
      "Operating System: Reconfiguration (Planned)", "Planned operating system reconfiguration." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_RECONFIG_,
      "Operating System: Reconfiguration (Unplanned)", "Unplanned operating system reconfiguration." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_HOTFIX_,
      "Operating System: Hotfix (Planned)", "Applying an operating system hotfix." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_SERVICEPACK_,
      "Operating System: Service pack (Planned)", "Installing an operating system service pack." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_SECURITYFIX_,
      "Operating System: Security fix (Planned)", "Applying a security fix." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_FLAG_DIRTY_UI_ | SHTDN_REASON_FLAG_COMMENT_REQUIRED_ | SHTDN_REASON_MAJOR_OPERATINGSYSTEM_ | SHTDN_REASON_MINOR_SECURITYFIX_,
      "Operating System: Security fix (Unplanned)", "Applying an emergency security fix." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_APPLICATION_ | SHTDN_REASON_MINOR_MAINTENANCE_,
      "Application: Maintenance (Planned)", "Planned application maintenance." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_APPLICATION_ | SHTDN_REASON_MINOR_INSTALLATION_,
      "Application: Installation (Planned)", "Installing an application." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_APPLICATION_ | SHTDN_REASON_MINOR_HUNG_,
      "Application: Unresponsive", "An application stopped responding." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_APPLICATION_ | SHTDN_REASON_MINOR_UNSTABLE_,
      "Application: Unstable", "An application became unstable." },
    { SHTDN_REASON_FLAG_DIRTY_UI_ | SHTDN_REASON_FLAG_COMMENT_REQUIRED_ | SHTDN_REASON_FLAG_DIRTY_PROBLEM_ID_REQUIRED_ | SHTDN_REASON_MAJOR_SYSTEM_ | SHTDN_REASON_MINOR_BLUESCREEN_,
      "System Failure: Stop error", "The system restarted after a bugcheck." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_FLAG_COMMENT_REQUIRED_ | SHTDN_REASON_MAJOR_SYSTEM_ | SHTDN_REASON_MINOR_SECURITY_,
      "Security issue", "A security issue required a restart." },
    { SHTDN_REASON_FLAG_CLEAN_UI_ | SHTDN_REASON_MAJOR_SYSTEM_ | SHTDN_REASON_MINOR_NETWORK_CONN_,
      "Loss of network connectivity (Unplanned)", "Network connectivity was lost." },
    { SHTDN_REASON_FLAG_DIRTY_UI_ | SHTDN_REASON_MAJOR_POWER_ | SHTDN_REASON_MINOR_CORDUNPLUGGED_,
      "Power Failure: Cord Unplugged", "Power was disconnected unexpectedly." },
    { SHTDN_REASON_FLAG_DIRTY_UI_ | SHTDN_REASON_MAJOR_POWER_ | SHTDN_REASON_MINOR_ENVIRONMENT_,
      "Power Failure: Environment", "An environmental power failure occurred." },
    { SHTDN_REASON_FLAG_PLANNED_ | SHTDN_REASON_MAJOR_LEGACY_API_ | SHTDN_REASON_MINOR_OTHER_,
      "Legacy API shutdown", "Shutdown initiated by a legacy API call." },
};

/* ---- Desktop / WinSta / Token ABI structures ---- */
struct UNICODE_STRING_U32_ {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
};
static_assert(sizeof(UNICODE_STRING_U32_) == (TT_64 ? 16 : 8), "UNICODE_STRING ABI");

struct LUID_U32_ {
    DWORD LowPart;
    LONG HighPart;
};
static_assert(sizeof(LUID_U32_) == 8, "LUID ABI");

/* ---- WINNLS32 IMEPROA / IMEPROW (winnls32.h) ---- */
struct DATETIME_U32_ {
    WORD year;
    WORD month;
    WORD day;
    WORD hour;
    WORD min;
    WORD sec;
};
static_assert(sizeof(DATETIME_U32_) == 12, "DATETIME ABI");

struct IMEPROA_U32_ {
    HWND hWnd;
    DATETIME_U32_ InstDate;
    UINT wVersion;
    BYTE szDescription[50];
    BYTE szName[80];
    BYTE szOptions[30];
};
struct IMEPROW_U32_ {
    HWND hWnd;
    DATETIME_U32_ InstDate;
    UINT wVersion;
    WCHAR szDescription[50];
    WCHAR szName[80];
    WCHAR szOptions[30];
};
static_assert(sizeof(IMEPROA_U32_) == (TT_64 ? 184 : 180), "IMEPROA ABI");
static_assert(sizeof(IMEPROW_U32_) == (TT_64 ? 344 : 340), "IMEPROW ABI");

struct LPK_HOOKS_U32_ {
    void *lpfnLpkTabbedTextOut;
    void *lpfnLpkPSMTextOut;
    void *lpfnLpkDrawTextEx;
    void *lpfnLpkEditControl;
};
static_assert(sizeof(LPK_HOOKS_U32_) == 4 * sizeof(void *), "LPK_HOOKS ABI");

struct RecordedShutdownEntry {
    DWORD flags;
    DWORD code;
    std::u16string comment;
    std::u16string bug_id;
};

struct DesktopThumbState {
    HANDLE desktop = nullptr;
    HANDLE bitmap = nullptr;
    DWORD width = 0;
    DWORD height = 0;
    DWORD flags = 0;
    uint32_t gen = 0;
};

/* ---- Helper functions ---- */
static inline MAGTRANSFORM_U32_ mag_identity_transform(void)
{
    MAGTRANSFORM_U32_ t{};
    t.v[0][0] = 1.0f;
    t.v[1][1] = 1.0f;
    t.v[2][2] = 1.0f;
    return t;
}

static inline MAGCOLOREFFECT_U32_ mag_identity_color(void)
{
    MAGCOLOREFFECT_U32_ c{};
    for (int i = 0; i < 5; i++) c.transform[i][i] = 1.0f;
    return c;
}

static inline bool color_effect_finite(const MAGCOLOREFFECT_U32_ &c)
{
    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 5; j++) {
            if (!std::isfinite(c.transform[i][j])) return false;
        }
    }
    return true;
}

static inline IMEPROW_U32_ default_ime_profile(void)
{
    IMEPROW_U32_ p{};
    p.hWnd = nullptr;
    p.InstDate = { 2024, 1, 1, 0, 0, 0 };
    p.wVersion = 0x0003000Au; /* 3.10 */
    const char *desc = "Titania IME";
    const char *name = "MSIME";
    for (size_t i = 0; desc[i] && i + 1 < 50; i++) p.szDescription[i] = (WCHAR)(unsigned char)desc[i];
    for (size_t i = 0; name[i] && i + 1 < 80; i++) p.szName[i] = (WCHAR)(unsigned char)name[i];
    return p;
}

template <class F>
static inline F cached_fn(void **slot, const char *dll, const char *name)
{
    return (F)tt_cached_builtin(slot, dll, name);
}


static inline DWORD current_tid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = cached_fn<fn_t>(&slot, "kernel32", "GetCurrentThreadId");
    return fn ? fn() : 0u;
}

static inline DWORD current_pid(void)
{
    typedef DWORD (WINAPI *fn_t)(void);
    static void *slot = nullptr;
    auto fn = cached_fn<fn_t>(&slot, "kernel32", "GetCurrentProcessId");
    return fn ? fn() : 0u;
}

static inline bool window_dead(const tt_window *w)
{
    return !w || __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
}

template <bool Sysv = false>
static uint64_t find_live_thread_serial(DWORD tid)
{
    if (tid == 0) return tt_ensure_thread()->serial;
    uint64_t ser = 0;
    std::conditional_t<Sysv, tt::SysvScopedRdLock, tt::ScopedRdLock> rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->tid == tt_linux_id(tid) && !t->finished) {
            ser = t->serial;
            break;
        }
    }
    return ser;
}

static bool is_thread_serial_live(uint64_t ser)
{
    bool live = false;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (t->serial == ser && !t->finished) {
            live = true;
            break;
        }
    }
    return live;
}

static bool query_user_obj_str(HANDLE h, int index, std::u16string &out)
{
    if (!h) return false;
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *slot = nullptr;
    auto fn = cached_fn<guoi_t>(&slot, "user32", "GetUserObjectInformationW");
    if (!fn) return false;
    WCHAR buf[128] = {};
    DWORD needed = 0;
    if (!fn(h, index, buf, sizeof(buf), &needed)) return false;
    buf[127] = 0;
    out.assign((const char16_t *)buf);
    return true;
}

static bool is_valid_desktop_handle(HANDLE h)
{
    std::u16string type;
    return query_user_obj_str(h, 3 /* UOI_TYPE */, type) && type == u"Desktop";
}

static bool query_winsta_lower_name(HANDLE h, std::u16string &out)
{
    std::u16string type;
    if (!query_user_obj_str(h, 3 /* UOI_TYPE */, type) || type != u"WindowStation") return false;
    if (!query_user_obj_str(h, 2 /* UOI_NAME */, out) || out.empty()) return false;
    for (auto &ch : out) {
        if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch + 32);
    }
    return true;
}

static inline int clamp_i64_to_int(int64_t v)
{
    if (v < (int64_t)INT_MIN) return INT_MIN;
    if (v > (int64_t)INT_MAX) return INT_MAX;
    return (int)v;
}

static bool is_valid_dc_handle(HDC hdc)
{
    if (!hdc) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot = nullptr;
    auto fn = cached_fn<got_t>(&slot, "gdi32", "GetObjectType");
    if (!fn) return false;
    DWORD t = fn((HANDLE)hdc);
    return t == 3u /* OBJ_DC */ || t == 4u /* OBJ_METADC */ ||
           t == 10u /* OBJ_MEMDC */ || t == 12u /* OBJ_ENHMETADC */;
}

static void copy_ascii_to_wbuf(const char *src, WCHAR *dst, size_t dst_cch)
{
    if (!dst || dst_cch == 0) return;
    size_t i = 0;
    for (; src && src[i] && i + 1 < dst_cch; i++) {
        dst[i] = (WCHAR)(unsigned char)src[i];
    }
    dst[i] = 0;
}

static bool wcs_ieq(const WCHAR *a, const WCHAR *b)
{
    while (*a && *b) {
        WCHAR ca = (*a >= 'A' && *a <= 'Z') ? (WCHAR)(*a + 32) : *a;
        WCHAR cb = (*b >= 'A' && *b <= 'Z') ? (WCHAR)(*b + 32) : *b;
        if (ca != cb) return false;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

/* ---- Synchronized state (NEVER hold locks across probes, Win32 calls, alloc/free, or callbacks) ---- */
pthread_mutex_t g_u32_mag_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_mag_active = false;
double g_mag_scale = 1.0;
int g_mag_xoff = 0;
int g_mag_yoff = 0;
DWORD g_mag_sampling_mode = 0;
bool g_mag_sampling_set = false;
DWORD g_mag_dwm_offset_flags = 0;
uint32_t g_mag_dwm_offset_gen = 0;
bool g_mag_input_xform_enabled = false;
RECT g_mag_input_src = {};
RECT g_mag_input_dst = {};
MAGCOLOREFFECT_U32_ g_mag_color_effect = mag_identity_color();
std::unordered_map<tt_window *, std::unordered_map<DWORD, std::vector<BYTE>>> g_mag_lens_ctx;
std::unordered_map<tt_window *, BOOL> g_mirror_rendering;

pthread_mutex_t g_u32_shutdown_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_shutdown_pending = false;
DWORD g_last_exit_warning_flags = 0;
RecordedShutdownEntry g_last_shutdown_reason;
std::unordered_map<void *, std::vector<void *>> g_reason_allocs;

pthread_mutex_t g_u32_desk_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::u16string, uint32_t> g_winsta_lock_counts;
std::unordered_map<std::u16string, ULONG_PTR> g_desktop_ids;
ULONG_PTR g_next_desktop_id = 2u; /* Default = 1 */
HANDLE g_session_port_handle = nullptr;
tt_object *g_session_port_obj = nullptr;
DesktopThumbState g_desktop_thumb;
DWORD g_last_fade_time = 0;
DWORD g_last_fade_flags = 0;
uint32_t g_session_mmcss_enabled = 0;
uint32_t g_per_user_params_gen = 0;
DWORD g_per_user_params_flags = 0;

pthread_mutex_t g_u32_ime_lock = PTHREAD_MUTEX_INITIALIZER;
IMEPROW_U32_ g_default_ime = default_ime_profile();
std::unordered_map<tt_window *, IMEPROW_U32_> g_window_ime_profiles;
LPK_HOOKS_U32_ g_lpk_hooks = {};
bool g_lpk_hooks_installed = false;
std::unordered_set<uint64_t> g_tsf_aware_threads;
uint32_t g_remote_fonts_load_count = 0;

static inline size_t next_prune_limit(size_t live, size_t floor_n = 64u)
{
    size_t doubled = (live <= SIZE_MAX / 2u) ? live * 2u : SIZE_MAX;
    return doubled > floor_n ? doubled : floor_n;
}

static size_t g_mag_lens_prune_limit = 64u;
static size_t g_mirror_prune_limit = 64u;
static size_t g_ime_prof_prune_limit = 64u;
static size_t g_tsf_prune_limit = 64u;

static void prune_mag_dead_windows_locked(void)
{
    if (g_mag_lens_ctx.size() > g_mag_lens_prune_limit) {
        for (auto it = g_mag_lens_ctx.begin(); it != g_mag_lens_ctx.end(); ) {
            if (window_dead(it->first)) it = g_mag_lens_ctx.erase(it);
            else ++it;
        }
        g_mag_lens_prune_limit = next_prune_limit(g_mag_lens_ctx.size());
    }
    if (g_mirror_rendering.size() > g_mirror_prune_limit) {
        for (auto it = g_mirror_rendering.begin(); it != g_mirror_rendering.end(); ) {
            if (window_dead(it->first)) it = g_mirror_rendering.erase(it);
            else ++it;
        }
        g_mirror_prune_limit = next_prune_limit(g_mirror_rendering.size());
    }
}

static void prune_ime_dead_windows_locked(void)
{
    if (g_window_ime_profiles.size() > g_ime_prof_prune_limit) {
        for (auto it = g_window_ime_profiles.begin(); it != g_window_ime_profiles.end(); ) {
            if (window_dead(it->first)) it = g_window_ime_profiles.erase(it);
            else ++it;
        }
        g_ime_prof_prune_limit = next_prune_limit(g_window_ime_profiles.size());
    }
}

static void prune_tsf_dead_threads(void)
{
    std::vector<uint64_t> snap;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        size_t n = g_tsf_aware_threads.size();
        if (n <= g_tsf_prune_limit) return;
        if (!tt::try_vec_grow(snap, n)) {
            g_tsf_prune_limit = next_prune_limit(n);
            return;
        }
        snap.assign(g_tsf_aware_threads.begin(), g_tsf_aware_threads.end());
    }
    size_t w = 0;
    for (size_t i = 0; i < snap.size(); ++i) {
        if (!is_thread_serial_live(snap[i])) snap[w++] = snap[i];
    }
    snap.resize(w);
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        for (uint64_t ser : snap) g_tsf_aware_threads.erase(ser);
        g_tsf_prune_limit = next_prune_limit(g_tsf_aware_threads.size());
    }
}

} // namespace

/* ============================================================================
 * 1. Magnification & Desktop Color Transform (13 exports)
 * ============================================================================ */

static WINAPI BOOL tt_ControlMagnification(DWORD dwControl, void *pData)
{
    if (dwControl > MAG_CTRL_GET_INPUT_TRANSFORM_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwControl == MAG_CTRL_QUERY_) {
        if (pData && !tt_probe_write(pData, sizeof(DWORD))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        BOOL active = FALSE;
        {
            tt::SysvScopedLock l(g_u32_mag_lock);
            active = g_mag_active ? TRUE : FALSE;
        }
        if (pData) {
            DWORD val = (DWORD)active;
            if (!tt_poke_copy(pData, &val, sizeof(val))) {
                tt_set_last_error(U32_ERR_NOACCESS);
                return FALSE;
            }
        }
        return TRUE;
    }
    if (dwControl == MAG_CTRL_SET_INPUT_TRANSFORM_) {
        struct MagInputXform_ { BOOL enabled; RECT src; RECT dst; };
        if (!pData) {
            tt::SysvScopedLock l(g_u32_mag_lock);
            g_mag_input_xform_enabled = false;
            g_mag_input_src = {};
            g_mag_input_dst = {};
            return TRUE;
        }
        MagInputXform_ in{};
        if (!tt_peek_copy(&in, pData, sizeof(in))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        {
            tt::SysvScopedLock l(g_u32_mag_lock);
            g_mag_input_xform_enabled = (in.enabled != FALSE);
            g_mag_input_src = in.src;
            g_mag_input_dst = in.dst;
        }
        return TRUE;
    }
    if (dwControl == MAG_CTRL_GET_INPUT_TRANSFORM_) {
        struct MagInputXform_ { BOOL enabled; RECT src; RECT dst; };
        if (!pData) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        MagInputXform_ out{};
        {
            tt::SysvScopedLock l(g_u32_mag_lock);
            out.enabled = g_mag_input_xform_enabled ? TRUE : FALSE;
            out.src = g_mag_input_src;
            out.dst = g_mag_input_dst;
        }
        if (!tt_poke_copy(pData, &out, sizeof(out))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    if (pData && !tt_probe_read(pData, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        if (dwControl == MAG_CTRL_START_) {
            g_mag_active = true;
        } else if (dwControl == MAG_CTRL_STOP_) {
            g_mag_active = false;
        } else if (dwControl == MAG_CTRL_RESET_) {
            g_mag_active = false;
            g_mag_scale = 1.0;
            g_mag_xoff = 0;
            g_mag_yoff = 0;
            g_mag_sampling_mode = 0;
            g_mag_sampling_set = false;
            g_mag_color_effect = mag_identity_color();
            g_mag_input_xform_enabled = false;
            g_mag_input_src = {};
            g_mag_input_dst = {};
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMagnificationDesktopColorEffect(MAGCOLOREFFECT_U32_ *pEffect)
{
    if (!pEffect) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pEffect, sizeof(MAGCOLOREFFECT_U32_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    MAGCOLOREFFECT_U32_ copy;
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        copy = g_mag_color_effect;
    }
    if (!tt_poke_copy(pEffect, &copy, sizeof(copy))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMagnificationDesktopColorEffect(const MAGCOLOREFFECT_U32_ *pEffect)
{
    MAGCOLOREFFECT_U32_ eff = mag_identity_color();
    if (pEffect) {
        if (!tt_peek_copy(&eff, pEffect, sizeof(eff))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        if (!color_effect_finite(eff)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        g_mag_color_effect = eff;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMagnificationDesktopMagnification(double *pScale, int *pxOffset, int *pyOffset)
{
    if (!pScale || !pxOffset || !pyOffset) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pScale, sizeof(double)) ||
        !tt_probe_write(pxOffset, sizeof(int)) ||
        !tt_probe_write(pyOffset, sizeof(int))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    double scale;
    int xoff, yoff;
    {
        tt::ScopedLock l(g_u32_mag_lock);
        scale = g_mag_scale;
        xoff = g_mag_xoff;
        yoff = g_mag_yoff;
    }
    uint64_t scale_bits = 0;
    memcpy(&scale_bits, &scale, sizeof(scale_bits));
    if (!tt_poke((uint32_t *)pScale, (uint32_t)scale_bits) ||
        !tt_poke((uint32_t *)pScale + 1, (uint32_t)(scale_bits >> 32)) ||
        !tt_poke((uint32_t *)pxOffset, (uint32_t)xoff) ||
        !tt_poke((uint32_t *)pyOffset, (uint32_t)yoff)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMagnificationDesktopMagnification(double scale, int xOffset, int yOffset)
{
    if (!(scale >= 1.0 && scale <= 4096.0)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::ScopedLock l(g_u32_mag_lock);
        g_mag_scale = scale;
        g_mag_xoff = xOffset;
        g_mag_yoff = yOffset;
        g_mag_active = (scale > 1.0 || xOffset != 0 || yOffset != 0);
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMagnificationDesktopSamplingMode(DWORD *pMode)
{
    if (!pMode) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pMode, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    DWORD mode;
    bool avail;
    {
        tt::ScopedLock l(g_u32_mag_lock);
        avail = g_mag_active || g_mag_sampling_set;
        mode = g_mag_sampling_mode;
    }
    if (!avail) {
        tt_set_last_error(U32_ERR_NOT_SUPPORTED);
        return FALSE;
    }
    if (!tt_poke(pMode, mode)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMagnificationDesktopSamplingMode(DWORD dwMode)
{
    if (dwMode > 1u) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::ScopedLock l(g_u32_mag_lock);
        g_mag_sampling_mode = dwMode;
        g_mag_sampling_set = true;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMagnificationLensCtxInformation(HWND hwnd, DWORD dwInfoType, void *pBuffer, SIZE_T cbSize)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwInfoType == 0 || !pBuffer || cbSize == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pBuffer, (size_t)cbSize)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::vector<BYTE> out;
    bool found = false, too_small = false, oom = false;
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        auto wit = g_mag_lens_ctx.find(w);
        if (wit != g_mag_lens_ctx.end()) {
            auto iit = wit->second.find(dwInfoType);
            if (iit != wit->second.end()) {
                found = true;
                if (cbSize < iit->second.size()) {
                    too_small = true;
                } else if (!tt::try_vec_grow(out, iit->second.size())) {
                    oom = true;
                } else {
                    out = iit->second;
                }
            }
        }
    }
    if (oom) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (too_small) {
        tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!found) {
        if (dwInfoType == MAG_CTX_SOURCE_) {
            if (cbSize < sizeof(RECT)) { tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER); return FALSE; }
            RECT z{};
            if (!tt_poke_copy(pBuffer, &z, sizeof(z))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
            return TRUE;
        }
        if (dwInfoType == MAG_CTX_TRANSFORM_) {
            if (cbSize < sizeof(MAGTRANSFORM_U32_)) { tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER); return FALSE; }
            MAGTRANSFORM_U32_ id = mag_identity_transform();
            if (!tt_poke_copy(pBuffer, &id, sizeof(id))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
            return TRUE;
        }
        if (dwInfoType == MAG_CTX_COLOREFFECT_) {
            if (cbSize < sizeof(MAGCOLOREFFECT_U32_)) { tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER); return FALSE; }
            MAGCOLOREFFECT_U32_ id = mag_identity_color();
            if (!tt_poke_copy(pBuffer, &id, sizeof(id))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
            return TRUE;
        }
        if (dwInfoType == MAG_CTX_SMOOTHING_) {
            if (cbSize < sizeof(DWORD)) { tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER); return FALSE; }
            DWORD zero = 0;
            if (!tt_poke_copy(pBuffer, &zero, sizeof(zero))) { tt_set_last_error(U32_ERR_NOACCESS); return FALSE; }
            return TRUE;
        }
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    if (cbSize < out.size()) {
        tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(pBuffer, out.data(), out.size())) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMagnificationLensCtxInformation(HWND hwnd, DWORD dwInfoType, const void *pBuffer, SIZE_T cbSize)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (dwInfoType == 0 || !pBuffer || cbSize == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((dwInfoType == MAG_CTX_SOURCE_ && cbSize != sizeof(RECT)) ||
        (dwInfoType == MAG_CTX_TRANSFORM_ && cbSize != sizeof(MAGTRANSFORM_U32_)) ||
        (dwInfoType == MAG_CTX_COLOREFFECT_ && cbSize != sizeof(MAGCOLOREFFECT_U32_)) ||
        (dwInfoType == MAG_CTX_SMOOTHING_ && cbSize != sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pBuffer, (size_t)cbSize)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::vector<BYTE> copy;
    if (!tt::try_vec_grow(copy, (size_t)cbSize)) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    copy.resize((size_t)cbSize);
    if (!tt_peek_copy(copy.data(), pBuffer, (size_t)cbSize)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (dwInfoType == MAG_CTX_COLOREFFECT_) {
        MAGCOLOREFFECT_U32_ eff{};
        memcpy(&eff, copy.data(), sizeof(eff));
        if (!color_effect_finite(eff)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        if (window_dead(w)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        prune_mag_dead_windows_locked();
        auto wit = g_mag_lens_ctx.find(w);
        if (wit == g_mag_lens_ctx.end()) {
            std::unordered_map<DWORD, std::vector<BYTE>> empty_inner;
            size_t b_outer = 0, b_inner = 0, need = 0;
            if (!tt::hash_insert_probe_bytes(g_mag_lens_ctx, &b_outer) ||
                !tt::hash_insert_probe_bytes(empty_inner, &b_inner) ||
                !tt::checked_add(b_outer, b_inner, &need) ||
                !tt::try_alloc_probe(need)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            wit = g_mag_lens_ctx.emplace(w, std::move(empty_inner)).first;
            wit->second.emplace(dwInfoType, std::move(copy));
        } else {
            auto iit = wit->second.find(dwInfoType);
            if (iit != wit->second.end()) {
                iit->second = std::move(copy);
            } else {
                if (!tt::try_hash_insert_probe(wit->second)) {
                    tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                wit->second.emplace(dwInfoType, std::move(copy));
            }
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetDesktopColorTransform(const void *pTransform)
{
    return tt_SetMagnificationDesktopColorEffect((const MAGCOLOREFFECT_U32_ *)pTransform);
}

static WINAPI BOOL tt_SetFullscreenMagnifierOffsetsDWMUpdated(DWORD dwFlags, int xOffset, int yOffset)
{
    tt::ScopedLock l(g_u32_mag_lock);
    g_mag_dwm_offset_flags = dwFlags;
    g_mag_xoff = xOffset;
    g_mag_yoff = yOffset;
    g_mag_dwm_offset_gen++;
    return TRUE;
}

static WINAPI BOOL tt_SetMagnificationDesktopMagnifierOffsetsDWMUpdated(const void *pOffsets)
{
    POINT pt = {};
    bool has_pt = false;
    if (pOffsets) {
        if ((uintptr_t)pOffsets >= 0x10000u) {
            uint32_t px = 0, py = 0;
            if (!tt_peek_u32(pOffsets, &px) || !tt_peek_u32((const BYTE *)pOffsets + 4, &py)) {
                tt_set_last_error(U32_ERR_NOACCESS);
                return FALSE;
            }
            pt.x = (LONG)px;
            pt.y = (LONG)py;
            has_pt = true;
        }
    }
    {
        tt::ScopedLock l(g_u32_mag_lock);
        if (has_pt) {
            g_mag_xoff = (int)pt.x;
            g_mag_yoff = (int)pt.y;
        } else {
            g_mag_dwm_offset_flags = (DWORD)((uintptr_t)pOffsets & 0xFFFFu);
        }
        g_mag_dwm_offset_gen++;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMirrorRendering(HWND hwnd, BOOL fMirror)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) {
        tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_u32_mag_lock);
        if (window_dead(w)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        prune_mag_dead_windows_locked();
        if (fMirror) {
            auto it = g_mirror_rendering.find(w);
            if (it != g_mirror_rendering.end()) {
                it->second = TRUE;
            } else {
                if (!tt::try_hash_insert_probe(g_mirror_rendering)) {
                    tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                g_mirror_rendering.emplace(w, TRUE);
            }
        } else {
            g_mirror_rendering.erase(w);
        }
    }
    return TRUE;
}

/* ============================================================================
 * 2. Shutdown Reason & UI Warnings (8 exports)
 * ============================================================================ */

static WINAPI BOOL tt_BuildReasonArray(REASONDATA_U32_ *pData, BOOL bForUI, BOOL bPlanned)
{
    if (!pData) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pData, sizeof(REASONDATA_U32_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    std::vector<const BuiltinReasonDef *> selected;
    for (const auto &def : k_builtin_reasons) {
        bool is_planned = (def.code & SHTDN_REASON_FLAG_PLANNED_) != 0;
        bool is_clean_ui = (def.code & SHTDN_REASON_FLAG_CLEAN_UI_) != 0;
        bool is_dirty_ui = (def.code & SHTDN_REASON_FLAG_DIRTY_UI_) != 0;
        if (bForUI && !is_clean_ui && !is_dirty_ui) continue;
        if (bPlanned && !is_planned) continue;
        selected.push_back(&def);
    }
    if (selected.empty()) selected.push_back(&k_builtin_reasons[0]);

    size_t arr_bytes = 0;
    if (!tt::checked_mul(selected.size(), sizeof(REASON_U32_ *), &arr_bytes)) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    auto **arr = (REASON_U32_ **)tt_LocalAlloc(0x0040u /* LPTR */, arr_bytes);
    if (!arr) {
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::vector<void *> tracked_items;
    tracked_items.reserve(selected.size());
    for (size_t i = 0; i < selected.size(); i++) {
        auto *item = (REASON_U32_ *)tt_LocalAlloc(0x0040u /* LPTR */, sizeof(REASON_U32_));
        if (!item) {
            for (void *prev : tracked_items) tt_LocalFree(prev);
            tt_LocalFree(arr);
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        item->dwCode = selected[i]->code;
        copy_ascii_to_wbuf(selected[i]->name, item->szName, MAX_REASON_NAME_LEN_);
        copy_ascii_to_wbuf(selected[i]->desc, item->szDesc, MAX_REASON_DESC_LEN_);
        arr[i] = item;
        tracked_items.push_back((void *)item);
    }

    bool tracked = false;
    {
        tt::SysvScopedLock l(g_u32_shutdown_lock);
        if (tt::try_hash_insert_probe(g_reason_allocs)) {
            g_reason_allocs.emplace((void *)arr, std::move(tracked_items));
            tracked = true;
        }
    }
    if (!tracked) {
        for (void *prev : tracked_items) tt_LocalFree(prev);
        tt_LocalFree(arr);
        tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    REASONDATA_U32_ out_data{};
    out_data.rgReasons = arr;
    out_data.cReasons = (int)selected.size();
    out_data.cReasonCapacity = (int)selected.size();
    out_data.cMaxReasons = MAX_NUM_REASONS_;
    if (!tt_poke_copy(pData, &out_data, sizeof(out_data))) {
        std::vector<void *> rollback_items;
        {
            tt::SysvScopedLock l(g_u32_shutdown_lock);
            auto it = g_reason_allocs.find((void *)arr);
            if (it != g_reason_allocs.end()) {
                rollback_items = std::move(it->second);
                g_reason_allocs.erase(it);
            }
        }
        for (void *prev : rollback_items) tt_LocalFree(prev);
        tt_LocalFree(arr);
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void tt_DestroyReasons(REASONDATA_U32_ *pData)
{
    if (!pData) return;
    REASONDATA_U32_ data{};
    if (!tt_probe_write(pData, sizeof(REASONDATA_U32_)) || !tt_peek_copy(&data, pData, sizeof(data))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return;
    }
    void *arr = (void *)data.rgReasons;
    data.rgReasons = nullptr;
    data.cReasons = 0;
    data.cReasonCapacity = 0;
    if (!tt_poke_copy(pData, &data, sizeof(data))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return;
    }
    if (!arr) return;

    std::vector<void *> tracked_items;
    bool found = false;
    {
        tt::SysvScopedLock l(g_u32_shutdown_lock);
        auto it = g_reason_allocs.find(arr);
        if (it != g_reason_allocs.end()) {
            tracked_items = std::move(it->second);
            g_reason_allocs.erase(it);
            found = true;
        }
    }
    if (!found) return;

    for (void *item : tracked_items) {
        if (item) tt_LocalFree(item);
    }
    tt_LocalFree(arr);
}

static WINAPI BOOL tt_CancelShutdown(void)
{
    bool was_pending = false;
    RecordedShutdownEntry old;
    {
        tt::SysvScopedLock l(g_u32_shutdown_lock);
        if (g_shutdown_pending) {
            g_shutdown_pending = false;
            old = std::move(g_last_shutdown_reason);
            was_pending = true;
        }
    }
    if (!was_pending) {
        tt_set_last_error(U32_ERR_NO_SHUTDOWN_IN_PROGRESS);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_DisplayExitWindowsWarnings(ULONG uFlags)
{
    constexpr ULONG EWX_VALID_MASK_ =
        0x00000001u | 0x00000002u | 0x00000004u | 0x00000008u |
        0x00000010u | 0x00000020u | 0x00000040u | 0x00400000u |
        0x01000000u | 0x04000000u;
    if (uFlags & ~EWX_VALID_MASK_) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::ScopedLock l(g_u32_shutdown_lock);
        g_last_exit_warning_flags = (DWORD)uFlags;
    }
    TT_TRACE("DisplayExitWindowsWarnings(%#x)\n", (unsigned)uFlags);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_GetReasonTitleFromReasonCode(DWORD dwCode, WCHAR *lpTitle, DWORD dwTitleLen)
{
    if (!lpTitle || dwTitleLen == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t buf_bytes = 0;
    if (!tt::checked_mul((size_t)dwTitleLen, sizeof(WCHAR), &buf_bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpTitle, buf_bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    const char *title = nullptr;
    const DWORD core_mask = 0x80FFFFFFu;
    for (const auto &def : k_builtin_reasons) {
        if ((def.code & core_mask) == (dwCode & core_mask)) {
            title = def.name;
            break;
        }
    }
    if (!title) {
        const DWORD majmin_mask = 0x00FFFFFFu;
        for (const auto &def : k_builtin_reasons) {
            if ((def.code & majmin_mask) == (dwCode & majmin_mask)) {
                title = def.name;
                break;
            }
        }
    }
    if (!title) {
        DWORD major = dwCode & 0x00FF0000u;
        bool planned = (dwCode & SHTDN_REASON_FLAG_PLANNED_) != 0;
        switch (major) {
        case SHTDN_REASON_MAJOR_HARDWARE_:        title = planned ? "Hardware (Planned)" : "Hardware (Unplanned)"; break;
        case SHTDN_REASON_MAJOR_OPERATINGSYSTEM_: title = planned ? "Operating System (Planned)" : "Operating System (Unplanned)"; break;
        case SHTDN_REASON_MAJOR_SOFTWARE_:        title = planned ? "Software (Planned)" : "Software (Unplanned)"; break;
        case SHTDN_REASON_MAJOR_APPLICATION_:     title = planned ? "Application (Planned)" : "Application (Unplanned)"; break;
        case SHTDN_REASON_MAJOR_SYSTEM_:          title = planned ? "System (Planned)" : "System (Unplanned)"; break;
        case SHTDN_REASON_MAJOR_POWER_:           title = "Power Failure"; break;
        case SHTDN_REASON_MAJOR_LEGACY_API_:      title = "Legacy API shutdown"; break;
        default:                                  title = planned ? "Other (Planned)" : "Other (Unplanned)"; break;
        }
    }

    size_t needed = strlen(title) + 1u;
    if ((size_t)dwTitleLen < needed) {
        tt_set_last_error(U32_ERR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    copy_ascii_to_wbuf(title, lpTitle, (size_t)dwTitleLen);
    return TRUE;
}

static WINAPI BOOL tt_ReasonCodeNeedsBugID(DWORD dwCode)
{
    if (dwCode & SHTDN_REASON_FLAG_DIRTY_PROBLEM_ID_REQUIRED_) return TRUE;
    for (const auto &def : k_builtin_reasons) {
        if ((def.code & 0x80FFFFFFu) == (dwCode & 0x80FFFFFFu) &&
            (def.code & SHTDN_REASON_FLAG_DIRTY_PROBLEM_ID_REQUIRED_)) {
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI BOOL tt_ReasonCodeNeedsComment(DWORD dwCode)
{
    if (dwCode & SHTDN_REASON_FLAG_COMMENT_REQUIRED_) return TRUE;
    for (const auto &def : k_builtin_reasons) {
        if ((def.code & 0x80FFFFFFu) == (dwCode & 0x80FFFFFFu) &&
            (def.code & SHTDN_REASON_FLAG_COMMENT_REQUIRED_)) {
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI BOOL tt_RecordShutdownReason(const void *pReason)
{
    if (!pReason) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    SHUTDOWN_REASON_HDR_ hdr{};
    if (!tt_peek_copy(&hdr, pReason, sizeof(hdr))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (hdr.cbSize < sizeof(SHUTDOWN_REASON_HDR_) || hdr.cbSize > 4096u) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(pReason, (size_t)hdr.cbSize)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }

    RecordedShutdownEntry rec;
    rec.flags = hdr.uFlags;
    rec.code = hdr.dwReasonCode;
    if (hdr.cbSize >= sizeof(SHUTDOWN_REASON_FULL_)) {
        SHUTDOWN_REASON_FULL_ full{};
        if (!tt_peek_copy(&full, pReason, sizeof(full))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        full.szComment[MAX_REASON_COMMENT_LEN_ - 1] = 0;
        full.szBugID[MAX_REASON_BUGID_LEN_ - 1] = 0;
        rec.comment.assign((const char16_t *)full.szComment);
        rec.bug_id.assign((const char16_t *)full.szBugID);
    }

    RecordedShutdownEntry old;
    {
        tt::SysvScopedLock l(g_u32_shutdown_lock);
        old = std::move(g_last_shutdown_reason);
        g_last_shutdown_reason = std::move(rec);
        g_shutdown_pending = true;
    }
    TT_TRACE("RecordShutdownReason(flags=%#x, code=%#x)\n", hdr.uFlags, hdr.dwReasonCode);
    return TRUE;
}

/* ============================================================================
 * 3. Desktop, WindowStation, Session & MMCSS (16 exports)
 * ============================================================================ */

static WINAPI NTSTATUS tt_CheckProcessSession(DWORD dwProcessId)
{
    if (dwProcessId == 0 || dwProcessId > (DWORD)INT_MAX) {
        return U32_STATUS_INVALID_PARAMETER;
    }
    DWORD saved_err = tt_get_last_error();
    DWORD self = current_pid();
    if (dwProcessId != self) {
        if (!tt_process_scope(tt_linux_id(dwProcessId))) {
            tt_set_last_error(saved_err);
            return U32_STATUS_INVALID_CID;
        }
    }
    typedef BOOL (WINAPI *pids_t)(DWORD, DWORD *);
    static void *slot = nullptr;
    auto fn = cached_fn<pids_t>(&slot, "kernel32", "ProcessIdToSessionId");
    DWORD my_sid = 1u, target_sid = 1u;
    NTSTATUS res = U32_STATUS_SUCCESS;
    if (fn) {
        if (!fn(self, &my_sid)) my_sid = 1u;
        if (!fn(dwProcessId, &target_sid)) res = U32_STATUS_INVALID_CID;
        else res = (my_sid == target_sid) ? U32_STATUS_SUCCESS : U32_STATUS_ACCESS_DENIED;
    }
    tt_set_last_error(saved_err);
    return res;
}

static bool get_desktop_id_internal(HANDLE hDesktop, ULONG_PTR *pDesktopId);
static WINAPI BOOL tt_CheckWindowThreadDesktop(HWND hwnd, DWORD dwThreadId)
{
    typedef HWND (WINAPI *gdw_t)(void);
    static void *s_gdw = nullptr;
    auto pGdw = cached_fn<gdw_t>(&s_gdw, "user32", "GetDesktopWindow");
    bool is_desktop_wnd = (hwnd != nullptr && pGdw && hwnd == pGdw());

    tt_window *w = is_desktop_wnd ? nullptr : tt_window_get(hwnd);
    tt_xwin_info xi{};
    bool is_foreign = false;
    if (!w && !is_desktop_wnd) {
        if (!tt_user32::foreign(hwnd, &xi)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        is_foreign = true;
    }
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    typedef HANDLE (WINAPI *gtd_t)(DWORD);
    static void *s_gtd = nullptr;
    auto pGtd = cached_fn<gtd_t>(&s_gtd, "user32", "GetThreadDesktop");
    if (!pGtd) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE target_desk = pGtd(tid);
    if (!target_desk) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE win_desk = nullptr;
    ULONG_PTR id = 0, target_id = 0;
    if (!is_foreign && w && w->thread && w->thread->tid) {
        win_desk = pGtd(tt_win_id(w->thread->tid));
        if (win_desk && win_desk != target_desk) get_desktop_id_internal(win_desk, &id);   /* each thread can have its own handle */
    }
    if (!win_desk) {
        /* Desktop window, foreign window, or exited-owner window sits on the builtin "Default" desktop */
        typedef HANDLE (WINAPI *odw_t)(const WCHAR *, DWORD, BOOL, DWORD);
        typedef BOOL (WINAPI *cd_t)(HANDLE);
        static void *s_odw = nullptr, *s_cd = nullptr;
        auto pOdw = cached_fn<odw_t>(&s_odw, "user32", "OpenDesktopW");
        auto pCd = cached_fn<cd_t>(&s_cd, "user32", "CloseDesktop");
        static const WCHAR k_default[] = { 'D','e','f','a','u','l','t', 0 };
        if (pOdw) {
            win_desk = pOdw(k_default, 0, FALSE, 0);
            get_desktop_id_internal(win_desk, &id);   /* another handle than the thread's of the same desktop: compared by its ID */
            if (win_desk && pCd) pCd(win_desk);
        }
    }
    if (win_desk != target_desk && !(id && get_desktop_id_internal(target_desk, &target_id) && id == target_id)) {
        tt_set_last_error(U32_ERR_ACCESS_DENIED);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnableSessionForMMCSS(BOOL bEnable)
{
    __atomic_store_n(&g_session_mmcss_enabled, bEnable ? 1u : 0u, __ATOMIC_RELEASE);
    tt_set_last_error(0);
    return TRUE;
}

static bool get_desktop_id_internal(HANDLE hDesktop, ULONG_PTR *pDesktopId)
{
    if (!is_valid_desktop_handle(hDesktop)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return false;
    }
    std::u16string name;
    if (!query_user_obj_str(hDesktop, 2 /* UOI_NAME */, name) || name.empty()) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return false;
    }
    for (auto &ch : name) {
        if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch + 32);
    }
    ULONG_PTR id = 1u;
    bool inserted = false;
    std::u16string rollback_key;
    if (name != u"default") {
        if (!tt::try_str_reserve(rollback_key, name.size())) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return false;
        }
        rollback_key = name;
        tt::SysvScopedLock l(g_u32_desk_lock);
        auto it = g_desktop_ids.find(name);
        if (it != g_desktop_ids.end()) {
            id = it->second;
        } else {
            if (!tt::try_hash_insert_probe(g_desktop_ids)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return false;
            }
            id = g_next_desktop_id++;
            g_desktop_ids.emplace(std::move(name), id);
            inserted = true;
        }
    }
    if (!tt_poke_copy(pDesktopId, &id, sizeof(id))) {
        if (inserted) {
            tt::SysvScopedLock l(g_u32_desk_lock);
            auto it = g_desktop_ids.find(rollback_key);
            if (it != g_desktop_ids.end() && it->second == id) {
                g_desktop_ids.erase(it);
                if (g_next_desktop_id == id + 1u) g_next_desktop_id = id;
            }
        }
        tt_set_last_error(U32_ERR_NOACCESS);
        return false;
    }
    return true;
}

static WINAPI BOOL tt_GetDesktopID(HANDLE hDesktop, ULONG_PTR *pDesktopId)
{
    if (!pDesktopId) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pDesktopId, sizeof(ULONG_PTR))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    if (!is_valid_desktop_handle(hDesktop)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    /* Win11 26100 NtUserGetDesktopID requires SeTcbPrivilege (p8r5 desk_id_check: d1=0). */
    if (!tt_privilege_enabled(7 /* SeTcbPrivilege */)) {
        tt_set_last_error(U32_ERR_ACCESS_DENIED);
        return FALSE;
    }
    return get_desktop_id_internal(hDesktop, pDesktopId) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_GetInputDesktop(void)
{
    return tt_user32::get_input_desktop();
}

static WINAPI BOOL tt_GetWinStationInfo(void *pInfo)
{
    if (!pInfo) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(pInfo, sizeof(DWORD))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    typedef HANDLE (WINAPI *gpws_t)(void);
    typedef BOOL (WINAPI *guoi_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *s_gpws = nullptr, *s_guoi = nullptr;
    auto pGpws = cached_fn<gpws_t>(&s_gpws, "user32", "GetProcessWindowStation");
    auto pGuoi = cached_fn<guoi_t>(&s_guoi, "user32", "GetUserObjectInformationW");
    HANDLE ws = pGpws ? pGpws() : nullptr;
    DWORD flags = 1u; /* WSF_VISIBLE */
    if (ws && pGuoi) {
        DWORD uoi[3] = {};
        DWORD needed = 0;
        if (pGuoi(ws, 1 /* UOI_FLAGS */, uoi, sizeof(uoi), &needed)) {
            flags = uoi[2];
        }
    }
    std::u16string ws_name;
    if (ws && query_winsta_lower_name(ws, ws_name)) {
        tt::SysvScopedLock l(g_u32_desk_lock);
        auto it = g_winsta_lock_counts.find(ws_name);
        if (it != g_winsta_lock_counts.end() && it->second > 0) {
            flags |= 0x0002u; /* WSF_LOCKED */
        }
    }
    if (!tt_poke_copy(pInfo, &flags, sizeof(flags))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_LockWindowStation(HANDLE hWinSta)
{
    std::u16string ws_name;
    if (!query_winsta_lower_name(hWinSta, ws_name)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_u32_desk_lock);
        auto it = g_winsta_lock_counts.find(ws_name);
        if (it != g_winsta_lock_counts.end()) {
            it->second++;
        } else {
            if (!tt::try_hash_insert_probe(g_winsta_lock_counts)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_winsta_lock_counts.emplace(std::move(ws_name), 1u);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_UnlockWindowStation(HANDLE hWinSta)
{
    std::u16string ws_name;
    if (!query_winsta_lower_name(hWinSta, ws_name)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_u32_desk_lock);
        auto it = g_winsta_lock_counts.find(ws_name);
        if (it != g_winsta_lock_counts.end()) {
            if (it->second > 1u) it->second--;
            else g_winsta_lock_counts.erase(it);
        }
    }
    return TRUE;
}

static WINAPI HANDLE tt_OpenThreadDesktop(DWORD dwThreadId, DWORD dwFlags, BOOL fInherit, DWORD dwDesiredAccess)
{
    if (dwFlags & ~1u /* DF_ALLOWOTHERACCOUNTHOOK */) {
        tt_set_last_error(U32_ERR_INVALID_FLAGS);
        return nullptr;
    }
    if (dwThreadId == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef HANDLE (WINAPI *gtd_t)(DWORD);
    typedef HANDLE (WINAPI *odw_t)(const WCHAR *, DWORD, BOOL, DWORD);
    static void *s_gtd = nullptr, *s_odw = nullptr;
    auto pGtd = cached_fn<gtd_t>(&s_gtd, "user32", "GetThreadDesktop");
    auto pOdw = cached_fn<odw_t>(&s_odw, "user32", "OpenDesktopW");
    if (!pGtd || !pOdw) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    HANDLE hDesk = pGtd(dwThreadId);
    if (!hDesk) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return nullptr;
    }
    std::u16string name;
    if (!query_user_obj_str(hDesk, 2 /* UOI_NAME */, name) || name.empty()) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return nullptr;
    }
    return pOdw((const WCHAR *)name.c_str(), dwFlags, fInherit, dwDesiredAccess);
}

static WINAPI NTSTATUS tt_RegisterSessionPort(HANDLE hPort)
{
    if (!hPort || (intptr_t)hPort < 0) {
        return U32_STATUS_INVALID_HANDLE;
    }
    tt_object *obj = tt_handle_get(hPort, 0);
    if (!obj) {
        return U32_STATUS_INVALID_HANDLE;
    }
    tt_object *old = nullptr;
    {
        tt::ScopedLock l(g_u32_desk_lock);
        old = g_session_port_obj;
        g_session_port_obj = obj;
        g_session_port_handle = hPort;
    }
    if (old) tt_object_release(old);
    return U32_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_UnregisterSessionPort(void)
{
    tt_object *old = nullptr;
    {
        tt::ScopedLock l(g_u32_desk_lock);
        if (!g_session_port_obj) return U32_STATUS_NOT_FOUND;
        old = g_session_port_obj;
        g_session_port_obj = nullptr;
        g_session_port_handle = nullptr;
    }
    tt_object_release(old);
    return U32_STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_ResolveDesktopForWOW(UNICODE_STRING_U32_ *pDesktopName)
{
    if (!pDesktopName) return U32_STATUS_INVALID_PARAMETER;
    UNICODE_STRING_U32_ u{};
    if (!tt_probe_write(pDesktopName, sizeof(UNICODE_STRING_U32_)) ||
        !tt_peek_copy(&u, pDesktopName, sizeof(u))) {
        return U32_STATUS_ACCESS_VIOLATION;
    }
    if ((u.Length & 1u) != 0 || (u.MaximumLength & 1u) != 0 || u.Length > u.MaximumLength) {
        return U32_STATUS_INVALID_PARAMETER;
    }
    std::u16string req;
    if (u.Length > 0) {
        if (!u.Buffer) return U32_STATUS_INVALID_PARAMETER;
        size_t req_chars = u.Length / sizeof(WCHAR);
        if (!tt::try_str_reserve(req, req_chars)) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
        req.resize(req_chars);
        if (!tt_peek_copy(req.data(), u.Buffer, u.Length)) return U32_STATUS_ACCESS_VIOLATION;
        while (!req.empty() && req.back() == 0) req.pop_back();
    }

    DWORD saved_err = tt_get_last_error();
    typedef HANDLE (WINAPI *gpws_t)(void);
    typedef HANDLE (WINAPI *gtd_t)(DWORD);
    static void *s_gpws = nullptr, *s_gtd = nullptr;
    auto pGpws = cached_fn<gpws_t>(&s_gpws, "user32", "GetProcessWindowStation");
    auto pGtd = cached_fn<gtd_t>(&s_gtd, "user32", "GetThreadDesktop");

    std::u16string cur_ws = u"WinSta0";
    std::u16string cur_desk = u"Default";
    if (pGpws) {
        std::u16string tmp;
        if (query_user_obj_str(pGpws(), 2 /* UOI_NAME */, tmp) && !tmp.empty()) cur_ws = tmp;
    }
    if (pGtd) {
        std::u16string tmp;
        if (query_user_obj_str(pGtd(current_tid()), 2 /* UOI_NAME */, tmp) && !tmp.empty()) cur_desk = tmp;
    }
    tt_set_last_error(saved_err);

    std::u16string resolved;
    if (req.empty()) {
        resolved = cur_ws + u"\\" + cur_desk;
    } else {
        size_t sep = req.find(u'\\');
        if (sep == std::u16string::npos) {
            resolved = cur_ws + u"\\" + req;
        } else {
            std::u16string ws_part = req.substr(0, sep);
            std::u16string desk_part = req.substr(sep + 1);
            if (ws_part.empty()) ws_part = cur_ws;
            if (desk_part.empty()) desk_part = cur_desk;
            resolved = ws_part + u"\\" + desk_part;
        }
    }

    size_t need_bytes = 0;
    if (!tt::checked_mul(resolved.size(), sizeof(WCHAR), &need_bytes) || need_bytes > 0xFFFEu) {
        return U32_STATUS_BUFFER_TOO_SMALL;
    }
    if (!u.Buffer || (size_t)u.MaximumLength < need_bytes) {
        return U32_STATUS_BUFFER_TOO_SMALL;
    }
    size_t write_bytes = need_bytes;
    bool write_nul = ((size_t)u.MaximumLength >= need_bytes + sizeof(WCHAR));
    if (write_nul) write_bytes += sizeof(WCHAR);
    if (!tt_probe_write(u.Buffer, write_bytes)) {
        return U32_STATUS_ACCESS_VIOLATION;
    }
    if (need_bytes > 0 && !tt_poke_copy(u.Buffer, resolved.data(), need_bytes)) {
        return U32_STATUS_ACCESS_VIOLATION;
    }
    if (write_nul) {
        WCHAR nul = 0;
        if (!tt_poke_copy((BYTE *)u.Buffer + need_bytes, &nul, sizeof(nul))) {
            return U32_STATUS_ACCESS_VIOLATION;
        }
    }
    u.Length = (USHORT)need_bytes;
    if (!tt_poke_copy(pDesktopName, &u, sizeof(u))) {
        return U32_STATUS_ACCESS_VIOLATION;
    }
    return U32_STATUS_SUCCESS;
}

static WINAPI BOOL tt_SwitchDesktopWithFade(HANDLE hDesktop, DWORD dwFadeTime, DWORD dwFlags)
{
    typedef BOOL (WINAPI *sd_t)(HANDLE);
    static void *s_sd = nullptr;
    auto pSd = cached_fn<sd_t>(&s_sd, "user32", "SwitchDesktop");
    if (!pSd || !pSd(hDesktop)) {
        return FALSE;
    }
    {
        tt::ScopedLock l(g_u32_desk_lock);
        g_last_fade_time = dwFadeTime;
        g_last_fade_flags = dwFlags;
    }
    return TRUE;
}

static WINAPI BOOL tt_UpdateDefaultDesktopThumbnail(HANDLE hDesktop, HANDLE hBitmap, DWORD dwWidth, DWORD dwHeight, DWORD dwFlags)
{
    HANDLE desk = hDesktop ? hDesktop : tt_GetInputDesktop();
    if (!is_valid_desktop_handle(desk)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (hBitmap) {
        typedef DWORD (WINAPI *got_t)(HANDLE);
        static void *s_got = nullptr;
        auto pGot = cached_fn<got_t>(&s_got, "gdi32", "GetObjectType");
        if (!pGot || pGot(hBitmap) != 7u /* OBJ_BITMAP */) {
            tt_set_last_error(U32_ERR_INVALID_HANDLE);
            return FALSE;
        }
        if (dwWidth == 0 || dwHeight == 0 || dwWidth > 32768u || dwHeight > 32768u) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    {
        tt::SysvScopedLock l(g_u32_desk_lock);
        g_desktop_thumb.desktop = desk;
        g_desktop_thumb.bitmap = hBitmap;
        g_desktop_thumb.width = hBitmap ? dwWidth : 0u;
        g_desktop_thumb.height = hBitmap ? dwHeight : 0u;
        g_desktop_thumb.flags = dwFlags;
        g_desktop_thumb.gen++;
    }
    return TRUE;
}

static WINAPI BOOL tt_UpdatePerUserSystemParameters(DWORD dwFlags)
{
    {
        tt::ScopedLock l(g_u32_desk_lock);
        g_per_user_params_flags = dwFlags;
        g_per_user_params_gen++;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI NTSTATUS tt__UserTestTokenForInteractive(HANDLE hToken, LUID_U32_ *pAuthId)
{
    if (pAuthId && !tt_probe_write(pAuthId, sizeof(LUID_U32_))) {
        return U32_STATUS_ACCESS_VIOLATION;
    }
    if (!hToken) {
        return U32_STATUS_INVALID_HANDLE;
    }
    typedef BOOL (WINAPI *gti_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *s_gti = nullptr;
    auto pGti = cached_fn<gti_t>(&s_gti, "advapi32", "GetTokenInformation");
    if (!pGti) return U32_STATUS_INVALID_HANDLE;

    DWORD saved_err = tt_get_last_error();
    DWORD session_id = 0;
    DWORD ret_len = 0;
    if (!pGti(hToken, 12 /* TokenSessionId */, &session_id, sizeof(session_id), &ret_len)) {
        DWORD err = tt_get_last_error();
        tt_set_last_error(saved_err);
        return (err == U32_ERR_ACCESS_DENIED) ? U32_STATUS_ACCESS_DENIED : U32_STATUS_INVALID_HANDLE;
    }
    if (session_id == 0) {
        tt_set_last_error(saved_err);
        return U32_STATUS_ACCESS_DENIED;
    }
    alignas(8) BYTE stats[56] = {};
    if (!pGti(hToken, 10 /* TokenStatistics */, stats, sizeof(stats), &ret_len) || ret_len < 16u) {
        tt_set_last_error(saved_err);
        return U32_STATUS_INVALID_HANDLE;
    }
    tt_set_last_error(saved_err);
    if (pAuthId) {
        LUID_U32_ auth{};
        memcpy(&auth, stats + 8, sizeof(auth));
        if (!tt_poke_copy(pAuthId, &auth, sizeof(auth))) return U32_STATUS_ACCESS_VIOLATION;
    }
    return U32_STATUS_SUCCESS;
}

/* ============================================================================
 * 4. IME, LPK, TSF, DBCS, MBCS & Remote Fonts (18 exports)
 * ============================================================================ */

extern WINAPI bool tt_acp_dbcs_ms(void);
static WINAPI BOOL tt_CheckDBCSEnabledExt(void)
{
    return tt_acp_dbcs_ms() ? TRUE : FALSE;
}

static WINAPI BOOL tt_CliImmSetHotKey(DWORD dwID, UINT uModifiers, UINT uVirtualKey, HANDLE hKL)
{
    if (dwID == 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef BOOL (WINAPI *ishk_t)(DWORD, UINT, UINT, void *);
    static void *s_ishk = nullptr;
    auto fn = cached_fn<ishk_t>(&s_ishk, "imm32", "ImmSetHotKey");
    if (!fn) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    return fn(dwID, uModifiers, uVirtualKey, (void *)hKL);
}

static void ime_w_to_a(const IMEPROW_U32_ &w, IMEPROA_U32_ &a)
{
    memset(&a, 0, sizeof(a));
    a.hWnd = w.hWnd;
    a.InstDate = w.InstDate;
    a.wVersion = w.wVersion;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
    static void *s_w2m = nullptr;
    auto fn = cached_fn<w2m_t>(&s_w2m, "kernel32", "WideCharToMultiByte");
    if (fn) {
        DWORD saved_err = tt_get_last_error();
        fn(0 /* CP_ACP */, 0, w.szDescription, -1, (LPSTR)a.szDescription, (int)sizeof(a.szDescription), nullptr, nullptr);
        fn(0 /* CP_ACP */, 0, w.szName, -1, (LPSTR)a.szName, (int)sizeof(a.szName), nullptr, nullptr);
        fn(0 /* CP_ACP */, 0, w.szOptions, -1, (LPSTR)a.szOptions, (int)sizeof(a.szOptions), nullptr, nullptr);
        tt_set_last_error(saved_err);
    }
    a.szDescription[sizeof(a.szDescription) - 1] = 0;
    a.szName[sizeof(a.szName) - 1] = 0;
    a.szOptions[sizeof(a.szOptions) - 1] = 0;
}

static void ime_a_to_w(const IMEPROA_U32_ &a, IMEPROW_U32_ &w)
{
    memset(&w, 0, sizeof(w));
    w.hWnd = a.hWnd;
    w.InstDate = a.InstDate;
    w.wVersion = a.wVersion;
    typedef int (WINAPI *m2w_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    static void *s_m2w = nullptr;
    auto fn = cached_fn<m2w_t>(&s_m2w, "kernel32", "MultiByteToWideChar");
    if (fn) {
        DWORD saved_err = tt_get_last_error();
        char desc[50], name[80], opts[30];
        memcpy(desc, a.szDescription, sizeof(desc)); desc[49] = 0;
        memcpy(name, a.szName, sizeof(name)); name[79] = 0;
        memcpy(opts, a.szOptions, sizeof(opts)); opts[29] = 0;
        fn(0 /* CP_ACP */, 0, desc, -1, w.szDescription, 50);
        fn(0 /* CP_ACP */, 0, name, -1, w.szName, 80);
        fn(0 /* CP_ACP */, 0, opts, -1, w.szOptions, 30);
        tt_set_last_error(saved_err);
    }
    w.szDescription[49] = 0;
    w.szName[79] = 0;
    w.szOptions[29] = 0;
}

static WINAPI BOOL tt_IMPGetIMEW(HWND hWnd, IMEPROW_U32_ *lpIme)
{
    tt_window *w = nullptr;
    if (hWnd) {
        w = tt_window_get(hWnd);
        if (!w) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpIme, sizeof(IMEPROW_U32_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    IMEPROW_U32_ copy;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (w) {
            auto it = g_window_ime_profiles.find(w);
            copy = (it != g_window_ime_profiles.end()) ? it->second : g_default_ime;
        } else {
            copy = g_default_ime;
        }
    }
    if (!tt_poke_copy(lpIme, &copy, sizeof(copy))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_IMPGetIMEA(HWND hWnd, IMEPROA_U32_ *lpIme)
{
    tt_window *w = nullptr;
    if (hWnd) {
        w = tt_window_get(hWnd);
        if (!w) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpIme, sizeof(IMEPROA_U32_))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    IMEPROW_U32_ copy;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (w) {
            auto it = g_window_ime_profiles.find(w);
            copy = (it != g_window_ime_profiles.end()) ? it->second : g_default_ime;
        } else {
            copy = g_default_ime;
        }
    }
    IMEPROA_U32_ out{};
    ime_w_to_a(copy, out);
    if (!tt_poke_copy(lpIme, &out, sizeof(out))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_IMPSetIMEW(HWND hWnd, const IMEPROW_U32_ *lpIme)
{
    tt_window *w = nullptr;
    if (hWnd) {
        w = tt_window_get(hWnd);
        if (!w) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROW_U32_ in{};
    if (!tt_peek_copy(&in, lpIme, sizeof(in))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    in.szDescription[49] = 0;
    in.szName[79] = 0;
    in.szOptions[29] = 0;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (w && window_dead(w)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        prune_ime_dead_windows_locked();
        if (w) {
            auto it = g_window_ime_profiles.find(w);
            if (it != g_window_ime_profiles.end()) {
                it->second = in;
            } else {
                if (!tt::try_hash_insert_probe(g_window_ime_profiles)) {
                    tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                g_window_ime_profiles.emplace(w, in);
            }
        } else g_default_ime = in;
    }
    return TRUE;
}

static WINAPI BOOL tt_IMPSetIMEA(HWND hWnd, const IMEPROA_U32_ *lpIme)
{
    tt_window *w = nullptr;
    if (hWnd) {
        w = tt_window_get(hWnd);
        if (!w) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROA_U32_ ina{};
    if (!tt_peek_copy(&ina, lpIme, sizeof(ina))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    IMEPROW_U32_ inw{};
    ime_a_to_w(ina, inw);
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (w && window_dead(w)) {
            tt_set_last_error(U32_ERR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
        prune_ime_dead_windows_locked();
        if (w) {
            auto it = g_window_ime_profiles.find(w);
            if (it != g_window_ime_profiles.end()) {
                it->second = inw;
            } else {
                if (!tt::try_hash_insert_probe(g_window_ime_profiles)) {
                    tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                g_window_ime_profiles.emplace(w, inw);
            }
        } else g_default_ime = inw;
    }
    return TRUE;
}

static WINAPI BOOL tt_IMPQueryIMEW(IMEPROW_U32_ *lpIme)
{
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROW_U32_ query{};
    if (!tt_probe_write(lpIme, sizeof(IMEPROW_U32_)) || !tt_peek_copy(&query, lpIme, sizeof(query))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    query.szName[79] = 0;

    IMEPROW_U32_ match{};
    bool found = false;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (query.szName[0] == 0 || wcs_ieq(query.szName, g_default_ime.szName)) {
            match = g_default_ime;
            found = true;
        } else {
            for (const auto &kv : g_window_ime_profiles) {
                if (!window_dead(kv.first) && wcs_ieq(query.szName, kv.second.szName)) {
                    match = kv.second;
                    found = true;
                    break;
                }
            }
        }
    }
    if (!found) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    if (!tt_poke_copy(lpIme, &match, sizeof(match))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_IMPQueryIMEA(IMEPROA_U32_ *lpIme)
{
    if (!lpIme) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROA_U32_ qa{};
    if (!tt_probe_write(lpIme, sizeof(IMEPROA_U32_)) || !tt_peek_copy(&qa, lpIme, sizeof(qa))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    IMEPROW_U32_ qw{};
    ime_a_to_w(qa, qw);

    IMEPROW_U32_ match{};
    bool found = false;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (qw.szName[0] == 0 || wcs_ieq(qw.szName, g_default_ime.szName)) {
            match = g_default_ime;
            found = true;
        } else {
            for (const auto &kv : g_window_ime_profiles) {
                if (!window_dead(kv.first) && wcs_ieq(qw.szName, kv.second.szName)) {
                    match = kv.second;
                    found = true;
                    break;
                }
            }
        }
    }
    if (!found) {
        tt_set_last_error(U32_ERR_NOT_FOUND);
        return FALSE;
    }
    IMEPROA_U32_ out{};
    ime_w_to_a(match, out);
    if (!tt_poke_copy(lpIme, &out, sizeof(out))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI void tt_InitializeLpkHooks(const LPK_HOOKS_U32_ *pHooks)
{
    if (!pHooks) {
        tt::SysvScopedLock l(g_u32_ime_lock);
        g_lpk_hooks = {};
        g_lpk_hooks_installed = false;
        return;
    }
    LPK_HOOKS_U32_ copy{};
    if (!tt_peek_copy(&copy, pHooks, sizeof(copy))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return;
    }
    void *const fn_ptrs[3] = {
        copy.lpfnLpkTabbedTextOut,
        copy.lpfnLpkPSMTextOut,
        copy.lpfnLpkDrawTextEx,
    };
    for (void *fn : fn_ptrs) {
        if (fn && !tt_code_callable(fn)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return;
        }
    }
    if (copy.lpfnLpkEditControl && !tt_probe_read(copy.lpfnLpkEditControl, 1u)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return;
    }
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        g_lpk_hooks = copy;
        g_lpk_hooks_installed = true;
    }
}

static WINAPI BOOL tt_MakeThreadTSFEventAware(DWORD dwThreadId)
{
    uint64_t ser = find_live_thread_serial<true>(dwThreadId);
    if (!ser) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    prune_tsf_dead_threads();
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (g_tsf_aware_threads.find(ser) == g_tsf_aware_threads.end()) {
            if (!tt::try_hash_insert_probe(g_tsf_aware_threads)) {
                tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_tsf_aware_threads.insert(ser);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_RemoveThreadTSFEventAwareness(DWORD dwThreadId)
{
    uint64_t ser = find_live_thread_serial<true>(dwThreadId);
    if (!ser) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        g_tsf_aware_threads.erase(ser);
    }
    return TRUE;
}

static WINAPI BOOL tt_IsThreadTSFEventAware(DWORD dwThreadId)
{
    uint64_t ser = find_live_thread_serial(dwThreadId);
    if (!ser) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock l(g_u32_ime_lock);
    return g_tsf_aware_threads.count(ser) ? TRUE : FALSE;
}

static WINAPI void tt_LoadRemoteFonts(void)
{
    typedef BOOL (WINAPI *gaif_t)(void);
    static void *s_gaif = nullptr;
    auto fn = cached_fn<gaif_t>(&s_gaif, "gdi32", "GdiAddInitialFonts");
    if (fn) fn();
    __atomic_add_fetch(&g_remote_fonts_load_count, 1u, __ATOMIC_RELAXED);
}

static WINAPI int tt_MBToWCSEx(WORD wCodePage, LPCSTR pMBString, int nMBCount, LPWSTR *ppUnicodeString, int nUnicodeCount, BOOL bAllocate)
{
    if (!pMBString || nMBCount < -1 || (!bAllocate && nUnicodeCount < 0)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (bAllocate) {
        if (!ppUnicodeString) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(ppUnicodeString, sizeof(LPWSTR))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    } else if (nUnicodeCount > 0) {
        if (!ppUnicodeString) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(ppUnicodeString, sizeof(LPWSTR))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }
    if (nMBCount == 0) return 0;
    if (nMBCount == -1) {
        size_t slen = 0;
        if (!tt_safe_cstrnlen(pMBString, SIZE_MAX, &slen)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    } else {
        if (!tt_probe_read(pMBString, (size_t)nMBCount)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }

    typedef int (WINAPI *m2w_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    static void *s_m2w = nullptr;
    auto pM2w = cached_fn<m2w_t>(&s_m2w, "kernel32", "MultiByteToWideChar");
    if (!pM2w) return 0;

    UINT cp = (UINT)wCodePage;
    int needed = pM2w(cp, 0, pMBString, nMBCount, nullptr, 0);
    if (needed <= 0) return 0;

    if (bAllocate) {
        if (needed >= INT_MAX) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        size_t alloc_cch = (nMBCount == -1) ? (size_t)needed : (size_t)needed + 1u;
        size_t alloc_bytes = 0;
        if (!tt::checked_mul(alloc_cch, sizeof(WCHAR), &alloc_bytes)) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        LPWSTR out = (LPWSTR)tt_LocalAlloc(0x0040u /* LPTR */, alloc_bytes);
        if (!out) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        int written = pM2w(cp, 0, pMBString, nMBCount, out, needed);
        if (written <= 0) {
            DWORD err = tt_get_last_error();
            tt_LocalFree(out);
            tt_set_last_error(err);
            return 0;
        }
        if (nMBCount != -1) out[written] = 0;
        if (!tt_poke_copy(ppUnicodeString, &out, sizeof(out))) {
            tt_LocalFree(out);
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        return written;
    }

    if (nUnicodeCount == 0) return needed;
    LPWSTR dst = nullptr;
    if (!tt_peek_copy(&dst, ppUnicodeString, sizeof(dst))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    if (!dst) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    size_t dst_bytes = 0;
    if (!tt::checked_mul((size_t)nUnicodeCount, sizeof(WCHAR), &dst_bytes)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_probe_write(dst, dst_bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    return pM2w(cp, 0, pMBString, nMBCount, dst, nUnicodeCount);
}

static WINAPI int tt_MBToWCSExt(LPCSTR pMBString, int nMBCount, LPWSTR *ppUnicodeString, int nUnicodeCount, BOOL bAllocate)
{
    return tt_MBToWCSEx(0 /* CP_ACP */, pMBString, nMBCount, ppUnicodeString, nUnicodeCount, bAllocate);
}

static WINAPI int tt_WCSToMBEx(WORD wCodePage, LPCWSTR pUnicodeString, int nUnicodeCount, LPSTR *ppMBString, int nMBCount, BOOL bAllocate)
{
    if (!pUnicodeString || nUnicodeCount < -1 || (!bAllocate && nMBCount < 0)) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (bAllocate) {
        if (!ppMBString) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(ppMBString, sizeof(LPSTR))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    } else if (nMBCount > 0) {
        if (!ppMBString) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(ppMBString, sizeof(LPSTR))) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }
    if (nUnicodeCount == 0) return 0;
    if (nUnicodeCount == -1) {
        size_t wlen = 0;
        if (!tt_safe_cwcsnlen(pUnicodeString, SIZE_MAX / sizeof(WCHAR), &wlen)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    } else {
        size_t in_bytes = 0;
        if (!tt::checked_mul((size_t)nUnicodeCount, sizeof(WCHAR), &in_bytes)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(pUnicodeString, in_bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }

    typedef int (WINAPI *w2m_t)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
    static void *s_w2m = nullptr;
    auto pW2m = cached_fn<w2m_t>(&s_w2m, "kernel32", "WideCharToMultiByte");
    if (!pW2m) return 0;

    UINT cp = (UINT)wCodePage;
    int needed = pW2m(cp, 0, pUnicodeString, nUnicodeCount, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return 0;

    if (bAllocate) {
        if (needed >= INT_MAX) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        size_t alloc_bytes = (nUnicodeCount == -1) ? (size_t)needed : (size_t)needed + 1u;
        LPSTR out = (LPSTR)tt_LocalAlloc(0x0040u /* LPTR */, alloc_bytes);
        if (!out) {
            tt_set_last_error(U32_ERR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        int written = pW2m(cp, 0, pUnicodeString, nUnicodeCount, out, needed, nullptr, nullptr);
        if (written <= 0) {
            DWORD err = tt_get_last_error();
            tt_LocalFree(out);
            tt_set_last_error(err);
            return 0;
        }
        if (nUnicodeCount != -1) out[written] = 0;
        if (!tt_poke_copy(ppMBString, &out, sizeof(out))) {
            tt_LocalFree(out);
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        return written;
    }

    if (nMBCount == 0) return needed;
    LPSTR dst = nullptr;
    if (!tt_peek_copy(&dst, ppMBString, sizeof(dst))) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    if (!dst) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_probe_write(dst, (size_t)nMBCount)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return 0;
    }
    return pW2m(cp, 0, pUnicodeString, nUnicodeCount, dst, nMBCount, nullptr, nullptr);
}

static WINAPI BOOL tt_UserLpkPSMTextOut(HDC hdc, int xLeft, int yTop, LPCWSTR lpString, int cchString, DWORD dwFlags)
{
    if (!is_valid_dc_handle(hdc)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (!lpString || cchString < -1) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t slen = 0;
    if (cchString == -1) {
        if (!tt_safe_cwcsnlen(lpString, SIZE_MAX / sizeof(WCHAR), &slen)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        if (slen > (size_t)INT_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    } else {
        slen = (size_t)cchString;
        size_t bytes = 0;
        if (!tt::checked_mul(slen, sizeof(WCHAR), &bytes)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (bytes > 0 && !tt_probe_read(lpString, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
    }

    void *hook_fn = nullptr;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (g_lpk_hooks_installed) hook_fn = g_lpk_hooks.lpfnLpkPSMTextOut;
    }
    if (hook_fn) {
        if (!tt_code_callable(hook_fn)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return FALSE;
        }
        typedef BOOL (WINAPI *lpk_psm_t)(HDC, int, int, LPCWSTR, int, DWORD);
        tt::AppCall app;
        return ((lpk_psm_t)hook_fn)(hdc, xLeft, yTop, lpString, (int)slen, dwFlags);
    }

    if (slen == 0) return TRUE;

    /* Snapshot guest string and strip '&' mnemonic prefix unless DT_NOPREFIX (0x0800) */
    size_t in_bytes = 0;
    if (!tt::checked_mul(slen, sizeof(WCHAR), &in_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::u16string src;
    if (!tt::try_str_reset_resize(src, slen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_peek_copy(src.data(), lpString, in_bytes)) {
        tt_set_last_error(U32_ERR_NOACCESS);
        return FALSE;
    }
    std::u16string clean;
    if (!tt::try_str_reserve(clean, slen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    int prefix_idx = -1;
    bool no_prefix = (dwFlags & 0x00000800u /* DT_NOPREFIX */) != 0;
    for (size_t i = 0; i < slen; i++) {
        char16_t c = src[i];
        if (!no_prefix && c == u'&') {
            if (i + 1 < slen && src[i + 1] == u'&') {
                clean.push_back(u'&');
                i++;
            } else if (i + 1 < slen) {
                prefix_idx = (int)clean.size();
            }
        } else {
            clean.push_back(c);
        }
    }

    typedef BOOL (WINAPI *eto_t)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);
    static void *s_eto = nullptr;
    auto pEto = cached_fn<eto_t>(&s_eto, "gdi32", "ExtTextOutW");
    if (!pEto) return FALSE;

    bool prefix_only = (dwFlags & 0x00200000u /* DT_PREFIXONLY */) != 0;
    bool hide_prefix = (dwFlags & 0x00100000u /* DT_HIDEPREFIX */) != 0;
    if (!prefix_only && !clean.empty()) {
        if (!pEto(hdc, xLeft, yTop, 0, nullptr, (LPCWSTR)clean.c_str(), (UINT)clean.size(), nullptr)) {
            return FALSE;
        }
    }
    if (prefix_idx >= 0 && !hide_prefix && (size_t)prefix_idx < clean.size()) {
        typedef BOOL (WINAPI *gtep_t)(HDC, LPCWSTR, int, SIZE *);
        static void *s_gtep = nullptr;
        auto pGtep = cached_fn<gtep_t>(&s_gtep, "gdi32", "GetTextExtentPoint32W");
        if (pGtep) {
            SIZE pre = {}, ch = {};
            if (prefix_idx > 0) pGtep(hdc, (LPCWSTR)clean.c_str(), prefix_idx, &pre);
            pGtep(hdc, (LPCWSTR)(clean.c_str() + prefix_idx), 1, &ch);
            typedef BOOL (WINAPI *mte_t)(HDC, int, int, POINT *);
            typedef BOOL (WINAPI *lt_t)(HDC, int, int);
            static void *s_mte = nullptr, *s_lt = nullptr;
            auto pMte = cached_fn<mte_t>(&s_mte, "gdi32", "MoveToEx");
            auto pLt = cached_fn<lt_t>(&s_lt, "gdi32", "LineTo");
            if (pMte && pLt && ch.cx > 0 && ch.cy > 0) {
                int ux0 = clamp_i64_to_int((int64_t)xLeft + (int64_t)pre.cx);
                int ux1 = clamp_i64_to_int((int64_t)xLeft + (int64_t)pre.cx + (int64_t)ch.cx);
                int uy = clamp_i64_to_int((int64_t)yTop + (int64_t)ch.cy - 1);
                POINT old_pos{};
                BOOL saved_pos = pMte(hdc, ux0, uy, &old_pos);
                pLt(hdc, ux1, uy);
                if (saved_pos) pMte(hdc, (int)old_pos.x, (int)old_pos.y, nullptr);
            }
        }
    }
    return TRUE;
}

static WINAPI LONG tt_UserLpkTabbedTextOut(HDC hdc, int x, int y, LPCWSTR lpString, int nCount,
                                           int nTabPositions, const INT *lpnTabStopPositions, int iTabOrigin,
                                           BOOL fDrawTheText, int iCharWidth, int iCharHeight, int iCharset)
{
    if (!is_valid_dc_handle(hdc)) {
        tt_set_last_error(U32_ERR_INVALID_HANDLE);
        return 0;
    }
    if (!lpString || nCount < -1 || nTabPositions < 0) {
        tt_set_last_error(U32_ERR_INVALID_PARAMETER);
        return 0;
    }
    size_t slen = 0;
    if (nCount == -1) {
        if (!tt_safe_cwcsnlen(lpString, SIZE_MAX / sizeof(WCHAR), &slen)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        if (slen > (size_t)INT_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
    } else {
        slen = (size_t)nCount;
        size_t bytes = 0;
        if (!tt::checked_mul(slen, sizeof(WCHAR), &bytes)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (bytes > 0 && !tt_probe_read(lpString, bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }
    if (nTabPositions > 0) {
        if (!lpnTabStopPositions) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        size_t tab_bytes = 0;
        if (!tt::checked_mul((size_t)nTabPositions, sizeof(INT), &tab_bytes)) {
            tt_set_last_error(U32_ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_read(lpnTabStopPositions, tab_bytes)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
    }

    void *hook_fn = nullptr;
    {
        tt::SysvScopedLock l(g_u32_ime_lock);
        if (g_lpk_hooks_installed) hook_fn = g_lpk_hooks.lpfnLpkTabbedTextOut;
    }
    if (hook_fn) {
        if (!tt_code_callable(hook_fn)) {
            tt_set_last_error(U32_ERR_NOACCESS);
            return 0;
        }
        typedef LONG (WINAPI *lpk_tto_t)(HDC, int, int, LPCWSTR, int, int, const INT *, int, BOOL, int, int, int);
        tt::AppCall app;
        return ((lpk_tto_t)hook_fn)(hdc, x, y, lpString, (int)slen, nTabPositions, lpnTabStopPositions,
                                    iTabOrigin, fDrawTheText, iCharWidth, iCharHeight, iCharset);
    }

    if (slen == 0) return 0;

    LONG res = 0;
    if (fDrawTheText) {
        typedef LONG (WINAPI *tto_t)(HDC, int, int, LPCWSTR, int, int, const INT *, int);
        static void *s_tto = nullptr;
        auto fn = cached_fn<tto_t>(&s_tto, "user32", "TabbedTextOutW");
        if (fn) res = fn(hdc, x, y, lpString, (int)slen, nTabPositions, lpnTabStopPositions, iTabOrigin);
    } else {
        typedef DWORD (WINAPI *gtte_t)(HDC, LPCWSTR, int, int, const INT *);
        static void *s_gtte = nullptr;
        auto fn = cached_fn<gtte_t>(&s_gtte, "user32", "GetTabbedTextExtentW");
        if (fn) res = (LONG)fn(hdc, lpString, (int)slen, nTabPositions, lpnTabStopPositions);
    }
    if (iCharHeight > 0 && (((DWORD)res >> 16) == 0)) {
        res = (LONG)(((DWORD)res & 0xFFFFu) | ((DWORD)(iCharHeight & 0xFFFF) << 16));
    }
    return res;
}

/* ============================================================================
 * Export Table — Wave U32-3 (55 exports)
 * ============================================================================ */

TT_EXPORTS("user32", user32_mag_desk_ime_ext,
    /* Magnification & Desktop Color Transform (13) */
    TT_X(ControlMagnification),
    TT_X(GetMagnificationDesktopColorEffect),
    TT_X(GetMagnificationDesktopMagnification),
    TT_X(GetMagnificationDesktopSamplingMode),
    TT_X(GetMagnificationLensCtxInformation),
    TT_X(SetDesktopColorTransform),
    TT_X(SetFullscreenMagnifierOffsetsDWMUpdated),
    TT_X(SetMagnificationDesktopColorEffect),
    TT_X(SetMagnificationDesktopMagnification),
    TT_X(SetMagnificationDesktopMagnifierOffsetsDWMUpdated),
    TT_X(SetMagnificationDesktopSamplingMode),
    TT_X(SetMagnificationLensCtxInformation),
    TT_X(SetMirrorRendering),
    /* Shutdown Reason & UI Warnings (8) */
    TT_X(BuildReasonArray),
    TT_X(CancelShutdown),
    TT_X(DestroyReasons),
    TT_X(DisplayExitWindowsWarnings),
    TT_X(GetReasonTitleFromReasonCode),
    TT_X(ReasonCodeNeedsBugID),
    TT_X(ReasonCodeNeedsComment),
    TT_X(RecordShutdownReason),
    /* Desktop, WindowStation, Session & MMCSS (16) */
    TT_X(CheckProcessSession),
    TT_X(CheckWindowThreadDesktop),
    TT_X(EnableSessionForMMCSS),
    TT_X(GetDesktopID),
    TT_X(GetInputDesktop),
    TT_X(GetWinStationInfo),
    TT_X(LockWindowStation),
    TT_X(OpenThreadDesktop),
    TT_X(RegisterSessionPort),
    TT_X(ResolveDesktopForWOW),
    TT_X(SwitchDesktopWithFade),
    TT_X(UnlockWindowStation),
    TT_X(UnregisterSessionPort),
    TT_X(UpdateDefaultDesktopThumbnail),
    TT_X(UpdatePerUserSystemParameters),
    TT_X(_UserTestTokenForInteractive),
    /* IME, LPK, TSF, DBCS, MBCS & Remote Fonts (18) */
    TT_X(CheckDBCSEnabledExt),
    TT_X(CliImmSetHotKey),
    TT_X(IMPGetIMEA),
    TT_X(IMPGetIMEW),
    TT_X(IMPQueryIMEA),
    TT_X(IMPQueryIMEW),
    TT_X(IMPSetIMEA),
    TT_X(IMPSetIMEW),
    TT_X(InitializeLpkHooks),
    TT_X(IsThreadTSFEventAware),
    TT_X(LoadRemoteFonts),
    TT_X(MBToWCSEx),
    TT_X(MBToWCSExt),
    TT_X(MakeThreadTSFEventAware),
    TT_X(RemoveThreadTSFEventAwareness),
    TT_X(UserLpkPSMTextOut),
    TT_X(UserLpkTabbedTextOut),
    TT_X(WCSToMBEx))
