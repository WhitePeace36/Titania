/*
 * kernel32.dll Wave K32-1 (Topic 543): 48 kernel32-only Win7/Win10 exports.
 *
 * Documented (29):
 *   Secure memory cache (2): AddSecureMemoryCacheCallback, RemoveSecureMemoryCacheCallback
 *   AWE scatter (1):         MapUserPhysicalPagesScatter
 *   TxF transacted (14):     CopyFileTransactedA/W, CreateSymbolicLinkTransactedA/W,
 *                            FindFirstFileNameTransactedW, FindFirstStreamTransactedW,
 *                            GetCompressedFileSizeTransactedA/W, GetFullPathNameTransactedA/W,
 *                            GetLongPathNameTransactedA/W, SetFileAttributesTransactedA/W
 *   Thread profiling (4):    EnableThreadProfiling, DisableThreadProfiling,
 *                            QueryThreadProfiling, ReadThreadProfilingData
 *   Volume/File/NUMA (7):    CreateFileMappingNumaA, FindNextVolumeMountPointA/W,
 *                            GetFileBandwidthReservation, SetFileBandwidthReservation,
 *                            SetFileShortNameA/W
 *   UMS (1):                 GetUmsSystemThreadInformation
 *
 * Undocumented & P1-6 (19):
 *   CancelDeviceWakeupRequest, CloseSystemHandle, CreateJobSet, CreateKernelThread,
 *   CreateProcessInternalWSecure, GetProcessUserModeExceptionPolicy, K32Thk1632Epilog,
 *   K32Thk1632Prolog, NumaVirtualQueryNode, OpenDataFile, PrivMoveFileIdentityW,
 *   ReplacePartitionUnit, SetMessageWaitingIndicator, SetNamedPipeAttribute,
 *   SetProcessUserModeExceptionPolicy, SetTimerQueueTimer, _DebugOut, _DebugPrintf, dprintf
 */
#include "titania.h"
#include "util/guest_probe.h"
#include "codepage.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unordered_map>
#include <vector>
#include <new>

extern int tt_ktm_tx_state(HANDLE h);
extern NTSTATUS tt_secure_mem_cache_register(void *callback, bool returns_boolean);
extern bool tt_secure_mem_cache_deregister(void *callback);
extern DWORD tt_vol_mount_find_take(HANDLE h, DWORD (*accept)(const std::string &item, void *ctx), void *ctx);
extern bool tt_pipe_set_attr(tt_object *o, DWORD attr_type, const std::string &name,
                             const uint8_t *val, size_t val_len);

namespace {

constexpr DWORD ERR_SUCCESS                     = 0u;
constexpr DWORD ERR_INVALID_FUNCTION            = 1u;
constexpr DWORD ERR_ACCESS_DENIED               = 5u;
constexpr DWORD ERR_INVALID_HANDLE              = 6u;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY           = 8u;
constexpr DWORD ERR_BAD_LENGTH                  = 24u;
constexpr DWORD ERR_NOT_SUPPORTED               = 50u;
constexpr DWORD ERR_INVALID_PARAMETER           = 87u;
constexpr DWORD ERR_CALL_NOT_IMPLEMENTED        = 120u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER         = 122u;
constexpr DWORD ERR_ALREADY_EXISTS              = 183u;
constexpr DWORD ERR_MORE_DATA                   = 234u;
constexpr DWORD ERR_NOACCESS                    = 998u;
constexpr DWORD ERR_INVALID_TRANSACTION         = 6700u;
constexpr DWORD ERR_TRANSACTION_NOT_ACTIVE      = 6701u;

constexpr DWORD INVALID_FILE_SIZE_              = 0xFFFFFFFFu;
constexpr int   KIND_THREAD_PROF                = 0x54505246; /* 'TPRF' */

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

template <class Fn>
static Fn k32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "kernel32", name);
}

template <class Fn>
static Fn ntdll_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "ntdll", name);
}

static DWORD ntstatus_to_win32(NTSTATUS st)
{
    static void *s_conv;
    auto conv = ntdll_fn<ULONG (WINAPI *)(NTSTATUS)>(&s_conv, "RtlNtStatusToDosError");
    return conv ? (DWORD)conv(st) : ERR_INVALID_PARAMETER;
}

static bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

static DWORD current_tid()
{
    static void *s_tid;
    auto fn = k32_fn<DWORD (WINAPI *)(void)>(&s_tid, "GetCurrentThreadId");
    return fn ? fn() : 0u;
}

static bool validate_ktm_tx(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERR_INVALID_TRANSACTION);
        return false;
    }
    int st = tt_ktm_tx_state(h);
    if (st == 0) return true;
    if (st == 1 || st == 2) {
        tt_set_last_error(ERR_TRANSACTION_NOT_ACTIVE);
        return false;
    }
    tt_set_last_error(ERR_INVALID_TRANSACTION);
    return false;
}

static bool resolve_thread_tid(HANDLE h, DWORD req_access, DWORD *tid_out, DWORD *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-2) {
        *tid_out = current_tid();
        return true;
    }
    if (!h || is_pseudo_handle(h)) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    tt::Ref o = tt::handle(h, 0);
    if (!o || o->type != TT_OBJ_THREAD) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    if (req_access) {
        DWORD granted = tt_handle_access(h);
        if (granted && !(granted & req_access)) {
            *err_out = ERR_ACCESS_DENIED;
            return false;
        }
    }
    DWORD tid = o->u.thread.tid ? o->u.thread.tid : (o->u.thread.t ? (DWORD)o->u.thread.t->tid : 0u);
    if (!tid) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    *tid_out = tid;
    return true;
}

/* ============================================================================
 * 1. Secure Memory Cache Callbacks (wired to ntdll Wave 2)
 * ============================================================================ */

typedef BOOLEAN (WINAPI *PSECURE_MEMORY_CACHE_CALLBACK_)(void *Addr, SIZE_T Range);

static WINAPI BOOL tt_AddSecureMemoryCacheCallback(PSECURE_MEMORY_CACHE_CALLBACK_ cb)
{
    if (!cb) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = tt_secure_mem_cache_register((void *)cb, true);
    if (st < 0) {
        tt_set_last_error(ntstatus_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_RemoveSecureMemoryCacheCallback(PSECURE_MEMORY_CACHE_CALLBACK_ cb)
{
    if (!cb) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_secure_mem_cache_deregister((void *)cb)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 2. AWE Scatter Mapping (wired to ntdll Wave 3 NtMapUserPhysicalPagesScatter)
 * ============================================================================ */

static WINAPI BOOL tt_MapUserPhysicalPagesScatter(void **virtual_addrs, ULONG_PTR num_pages,
                                                  ULONG_PTR *page_array)
{
    static void *s_map;
    auto fn = ntdll_fn<NTSTATUS (WINAPI *)(void *const *, ULONG_PTR, const ULONG_PTR *)>(
        &s_map, "NtMapUserPhysicalPagesScatter");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED);
        return FALSE;
    }
    NTSTATUS st = fn(virtual_addrs, num_pages, page_array);
    if (st < 0) {
        tt_set_last_error(ntstatus_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 3. Transacted File / Path APIs (14 exports)
 * ============================================================================ */

struct WIN32_FIND_STREAM_DATA_K32 {
    alignas(8) LONGLONG StreamSize;
    WCHAR cStreamName[260 + 36];
};
static_assert(sizeof(WIN32_FIND_STREAM_DATA_K32) == 600, "WIN32_FIND_STREAM_DATA size");

static WINAPI BOOL tt_CopyFileTransactedW(LPCWSTR existing_name, LPCWSTR new_name,
                                          void *progress_routine, void *data,
                                          BOOL *cancel, DWORD copy_flags, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!existing_name || !new_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s_src, s_dst;
    if (!tt_probe_copy_wstr(existing_name, s_src) || !tt_probe_copy_wstr(new_name, s_dst)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if (cancel && !tt_probe_read(cancel, sizeof(*cancel))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_cf;
    auto fn = k32_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD)>(&s_cf, "CopyFileExW");
    return fn ? fn((const WCHAR *)s_src.c_str(), (const WCHAR *)s_dst.c_str(),
                   progress_routine, data, cancel, copy_flags)
              : FALSE;
}

static WINAPI BOOL tt_CopyFileTransactedA(LPCSTR existing_name, LPCSTR new_name,
                                          void *progress_routine, void *data,
                                          BOOL *cancel, DWORD copy_flags, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!existing_name || !new_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string s_src, s_dst;
    if (!tt_probe_copy_astr(existing_name, s_src) || !tt_probe_copy_astr(new_name, s_dst)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if (cancel && !tt_probe_read(cancel, sizeof(*cancel))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_cf;
    auto fn = k32_fn<BOOL (WINAPI *)(LPCSTR, LPCSTR, void *, void *, BOOL *, DWORD)>(&s_cf, "CopyFileExA");
    return fn ? fn(s_src.c_str(), s_dst.c_str(), progress_routine, data, cancel, copy_flags) : FALSE;
}

static WINAPI BOOLEAN tt_CreateSymbolicLinkTransactedW(LPCWSTR link_name, LPCWSTR target_name,
                                                       DWORD flags, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!link_name || !target_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s_link, s_target;
    if (!tt_probe_copy_wstr(link_name, s_link) || !tt_probe_copy_wstr(target_name, s_target)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_cs;
    auto fn = k32_fn<BOOLEAN (WINAPI *)(LPCWSTR, LPCWSTR, DWORD)>(&s_cs, "CreateSymbolicLinkW");
    return fn ? fn((const WCHAR *)s_link.c_str(), (const WCHAR *)s_target.c_str(), flags) : FALSE;
}

static WINAPI BOOLEAN tt_CreateSymbolicLinkTransactedA(LPCSTR link_name, LPCSTR target_name,
                                                       DWORD flags, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!link_name || !target_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string s_link, s_target;
    if (!tt_probe_copy_astr(link_name, s_link) || !tt_probe_copy_astr(target_name, s_target)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_cs;
    auto fn = k32_fn<BOOLEAN (WINAPI *)(LPCSTR, LPCSTR, DWORD)>(&s_cs, "CreateSymbolicLinkA");
    return fn ? fn(s_link.c_str(), s_target.c_str(), flags) : FALSE;
}

static WINAPI HANDLE tt_FindFirstFileNameTransactedW(LPCWSTR file_name, DWORD flags,
                                                     DWORD * str_len, WCHAR *link_name, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return INVALID_HANDLE_VALUE;
    static void *s_ffn;
    auto fn = k32_fn<HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD *, WCHAR *)>(&s_ffn, "FindFirstFileNameW");
    return fn ? fn(file_name, flags, str_len, link_name) : INVALID_HANDLE_VALUE;
}

static WINAPI HANDLE tt_FindFirstStreamTransactedW(LPCWSTR file_name, DWORD info_level,
                                                   void *find_stream_data, DWORD flags, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return INVALID_HANDLE_VALUE;
    if (info_level != 0 || flags != 0 || !find_stream_data) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    std::u16string s_path;
    if (!tt_probe_copy_wstr(file_name, s_path) ||
        !tt_probe_write(find_stream_data, sizeof(WIN32_FIND_STREAM_DATA_K32))) {
        tt_set_last_error(ERR_NOACCESS);
        return INVALID_HANDLE_VALUE;
    }
    static void *s_ffs;
    auto fn = k32_fn<HANDLE (WINAPI *)(LPCWSTR, int, void *, DWORD)>(&s_ffs, "FindFirstStreamW");
    return fn ? fn((const WCHAR *)s_path.c_str(), (int)info_level, find_stream_data, flags)
              : INVALID_HANDLE_VALUE;
}

static WINAPI DWORD tt_GetCompressedFileSizeTransactedW(LPCWSTR file_name, DWORD * size_high, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return INVALID_FILE_SIZE_;
    if (size_high && !tt_probe_write(size_high, sizeof(*size_high))) {
        tt_set_last_error(ERR_NOACCESS);
        return INVALID_FILE_SIZE_;
    }
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return INVALID_FILE_SIZE_;
    }
    std::u16string s_path;
    if (!tt_probe_copy_wstr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return INVALID_FILE_SIZE_;
    }
    static void *s_gc;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCWSTR, DWORD *)>(&s_gc, "GetCompressedFileSizeW");
    return fn ? fn((const WCHAR *)s_path.c_str(), size_high) : INVALID_FILE_SIZE_;
}

static WINAPI DWORD tt_GetCompressedFileSizeTransactedA(LPCSTR file_name, DWORD * size_high, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return INVALID_FILE_SIZE_;
    if (size_high && !tt_probe_write(size_high, sizeof(*size_high))) {
        tt_set_last_error(ERR_NOACCESS);
        return INVALID_FILE_SIZE_;
    }
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return INVALID_FILE_SIZE_;
    }
    std::string s_path;
    if (!tt_probe_copy_astr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return INVALID_FILE_SIZE_;
    }
    static void *s_gc;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCSTR, DWORD *)>(&s_gc, "GetCompressedFileSizeA");
    return fn ? fn(s_path.c_str(), size_high) : INVALID_FILE_SIZE_;
}

static WINAPI DWORD tt_GetFullPathNameTransactedW(LPCWSTR file_name, DWORD buf_len,
                                                  LPWSTR buf, LPWSTR *file_part, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return 0;
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string s_path;
    if (!tt_probe_copy_wstr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (file_part && !tt_probe_write(file_part, sizeof(*file_part))) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (buf_len > 0) {
        if (!buf) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)buf_len, sizeof(WCHAR), &bytes)) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(buf, bytes)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
    }
    static void *s_gfp;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCWSTR, DWORD, LPWSTR, LPWSTR *)>(&s_gfp, "GetFullPathNameW");
    return fn ? fn((const WCHAR *)s_path.c_str(), buf_len, buf, file_part) : 0;
}

static WINAPI DWORD tt_GetFullPathNameTransactedA(LPCSTR file_name, DWORD buf_len,
                                                  LPSTR buf, LPSTR *file_part, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return 0;
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    std::string s_path;
    if (!tt_probe_copy_astr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (file_part && !tt_probe_write(file_part, sizeof(*file_part))) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (buf_len > 0) {
        if (!buf) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(buf, buf_len)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
    }
    static void *s_gfp;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCSTR, DWORD, LPSTR, LPSTR *)>(&s_gfp, "GetFullPathNameA");
    return fn ? fn(s_path.c_str(), buf_len, buf, file_part) : 0;
}

static WINAPI DWORD tt_GetLongPathNameTransactedW(LPCWSTR short_path, LPWSTR long_path,
                                                  DWORD cch_buf, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return 0;
    if (!short_path) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    std::u16string s_short;
    if (!tt_probe_copy_wstr(short_path, s_short)) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (cch_buf > 0) {
        if (!long_path) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cch_buf, sizeof(WCHAR), &bytes)) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(long_path, bytes)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
    }
    static void *s_glp;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD)>(&s_glp, "GetLongPathNameW");
    return fn ? fn((const WCHAR *)s_short.c_str(), long_path, cch_buf) : 0;
}

static WINAPI DWORD tt_GetLongPathNameTransactedA(LPCSTR short_path, LPSTR long_path,
                                                  DWORD cch_buf, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return 0;
    if (!short_path) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    std::string s_short;
    if (!tt_probe_copy_astr(short_path, s_short)) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    if (cch_buf > 0) {
        if (!long_path) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return 0;
        }
        if (!tt_probe_write(long_path, cch_buf)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
    }
    static void *s_glp;
    auto fn = k32_fn<DWORD (WINAPI *)(LPCSTR, LPSTR, DWORD)>(&s_glp, "GetLongPathNameA");
    return fn ? fn(s_short.c_str(), long_path, cch_buf) : 0;
}

static WINAPI BOOL tt_SetFileAttributesTransactedW(LPCWSTR file_name, DWORD attrs, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s_path;
    if (!tt_probe_copy_wstr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_sfa;
    auto fn = k32_fn<BOOL (WINAPI *)(LPCWSTR, DWORD)>(&s_sfa, "SetFileAttributesW");
    return fn ? fn((const WCHAR *)s_path.c_str(), attrs) : FALSE;
}

static WINAPI BOOL tt_SetFileAttributesTransactedA(LPCSTR file_name, DWORD attrs, HANDLE tx)
{
    if (!validate_ktm_tx(tx)) return FALSE;
    if (!file_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string s_path;
    if (!tt_probe_copy_astr(file_name, s_path)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_sfa;
    auto fn = k32_fn<BOOL (WINAPI *)(LPCSTR, DWORD)>(&s_sfa, "SetFileAttributesA");
    return fn ? fn(s_path.c_str(), attrs) : FALSE;
}

/* ============================================================================
 * 4. Thread Profiling APIs (4 exports — direct Win32 error return, SaveLastError!)
 * ============================================================================ */

constexpr size_t MAX_HW_COUNTERS_ = 16;
constexpr BYTE   PERF_DATA_VERSION_ = 1;
constexpr DWORD  READ_PROF_DISPATCH_ = 0x1u;
constexpr DWORD  READ_PROF_HW_       = 0x2u;

struct HARDWARE_COUNTER_DATA_ {
    DWORD Type;
    DWORD Reserved;
    alignas(8) uint64_t Value;
};
static_assert(sizeof(HARDWARE_COUNTER_DATA_) == 16, "HARDWARE_COUNTER_DATA size");
static_assert(offsetof(HARDWARE_COUNTER_DATA_, Value) == 8, "HARDWARE_COUNTER_DATA::Value offset");

struct PERFORMANCE_DATA_ {
    WORD  Size;
    BYTE  Version;
    BYTE  HwCountersCount;
    DWORD ContextSwitchCount;
    alignas(8) uint64_t WaitReasonBitMap;
    alignas(8) uint64_t CycleTime;
    DWORD RetryCount;
    DWORD Reserved;
    HARDWARE_COUNTER_DATA_ HwCounters[MAX_HW_COUNTERS_];
};
static_assert(sizeof(PERFORMANCE_DATA_) == 288, "PERFORMANCE_DATA size");
static_assert(offsetof(PERFORMANCE_DATA_, WaitReasonBitMap) == 8, "WaitReasonBitMap offset");
static_assert(offsetof(PERFORMANCE_DATA_, CycleTime) == 16, "CycleTime offset");
static_assert(offsetof(PERFORMANCE_DATA_, HwCounters) == 32, "HwCounters offset");

struct ThreadProfSession {
    DWORD tid = 0;
    DWORD flags = 0;
    uint64_t hw_counters = 0;
    uint64_t start_ns = 0;
    uint64_t start_csw = 0;
    uint64_t last_cycles = 0;
    bool active = true;
};

static pthread_mutex_t g_prof_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, ThreadProfSession *> g_prof_by_tid;

static uint64_t now_monotonic_ns()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t current_thread_csw()
{
    struct rusage ru{};
    if (getrusage(RUSAGE_THREAD, &ru) == 0)
        return (uint64_t)ru.ru_nvcsw + (uint64_t)ru.ru_nivcsw;
    return 0;
}

static void thread_prof_last_close(void *p)
{
    auto *s = (ThreadProfSession *)p;
    if (!s) return;
    tt::ScopedLock lk(g_prof_lock);
    if (s->active) {
        auto it = g_prof_by_tid.find(s->tid);
        if (it != g_prof_by_tid.end() && it->second == s)
            g_prof_by_tid.erase(it);
        s->active = false;
    }
}

static void thread_prof_destroy(void *p)
{
    auto *s = (ThreadProfSession *)p;
    if (!s) return;
    thread_prof_last_close(s);
    delete s;
}

static WINAPI DWORD tt_EnableThreadProfiling(HANDLE thread_handle, DWORD flags,
                                             uint64_t hw_counters, HANDLE *perf_data_handle)
{
    SaveLastError save_le;
    if (!perf_data_handle) return ERR_INVALID_PARAMETER;
    if (!tt_probe_write(perf_data_handle, sizeof(*perf_data_handle))) return ERR_NOACCESS;
    if (flags & ~0x1u /* THREAD_PROFILING_FLAG_DISPATCH */) return ERR_INVALID_PARAMETER;
    if (hw_counters & ~0xFFFFull) return ERR_INVALID_PARAMETER;

    DWORD tid = 0, err = 0;
    /* Enabling profiling mutates thread state: require THREAD_SET_INFORMATION | THREAD_SET_LIMITED_INFORMATION. */
    if (!resolve_thread_tid(thread_handle, 0x0020u | 0x0400u, &tid, &err)) return err;

    auto *sess = new (std::nothrow) ThreadProfSession{};
    if (!sess) return ERR_NOT_ENOUGH_MEMORY;
    sess->tid = tid;
    sess->flags = flags;
    sess->hw_counters = hw_counters;
    sess->start_ns = now_monotonic_ns();
    sess->start_csw = (tid == current_tid()) ? current_thread_csw() : 0;
    sess->active = true;

    {
        tt::ScopedLock lk(g_prof_lock);
        if (g_prof_by_tid.count(tid)) {
            delete sess;
            return ERR_ALREADY_EXISTS;
        }
        g_prof_by_tid[tid] = sess;
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        thread_prof_destroy(sess);
        return ERR_NOT_ENOUGH_MEMORY;
    }
    o->u.custom.kind = KIND_THREAD_PROF;
    o->u.custom.data = sess;
    o->u.custom.destroy = thread_prof_destroy;
    o->u.custom.last_close = thread_prof_last_close;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return ERR_NOT_ENOUGH_MEMORY;
    }
    *perf_data_handle = h;
    return ERR_SUCCESS;
}

static WINAPI DWORD tt_DisableThreadProfiling(HANDLE perf_data_handle)
{
    SaveLastError save_le;
    if (!perf_data_handle || perf_data_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(perf_data_handle))
        return ERR_INVALID_HANDLE;
    tt::Ref o = tt::handle(perf_data_handle, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != KIND_THREAD_PROF || o->u.custom.destroy != thread_prof_destroy || !o->u.custom.data)
        return ERR_INVALID_HANDLE;
    /* Close atomically while holding o so concurrent handle reuse or HANDLE_FLAG_PROTECT_FROM_CLOSE
     * cannot close an unrelated handle or tear down a still-live session. */
    if (!tt_handle_close_if(perf_data_handle, o.get()))
        return ERR_INVALID_HANDLE;
    thread_prof_last_close(o->u.custom.data);
    return ERR_SUCCESS;
}

static WINAPI DWORD tt_QueryThreadProfiling(HANDLE thread_handle, BOOLEAN *enabled)
{
    SaveLastError save_le;
    if (!enabled) return ERR_INVALID_PARAMETER;
    if (!tt_probe_write(enabled, sizeof(*enabled))) return ERR_NOACCESS;

    DWORD tid = 0, err = 0;
    if (!resolve_thread_tid(thread_handle, 0x0040u | 0x0800u, &tid, &err)) return err;

    bool active = false;
    {
        tt::ScopedLock lk(g_prof_lock);
        active = g_prof_by_tid.count(tid) != 0;
    }
    *enabled = active ? TRUE : FALSE;
    return ERR_SUCCESS;
}

static WINAPI DWORD tt_ReadThreadProfilingData(HANDLE perf_data_handle, DWORD flags,
                                               PERFORMANCE_DATA_ *perf_data)
{
    SaveLastError save_le;
    if (!perf_data_handle || perf_data_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(perf_data_handle))
        return ERR_INVALID_HANDLE;
    if (flags & ~(READ_PROF_DISPATCH_ | READ_PROF_HW_)) return ERR_INVALID_PARAMETER;
    if (!perf_data) return ERR_INVALID_PARAMETER;

    /* Probe header first (Size, Version) before checking length and full write. */
    BYTE hdr[4]{};
    if (!tt_probe_read(perf_data, sizeof(hdr))) return ERR_NOACCESS;
    memcpy(hdr, perf_data, sizeof(hdr));
    WORD caller_size = (WORD)((WORD)hdr[0] | ((WORD)hdr[1] << 8));
    BYTE caller_ver  = hdr[2];
    if (caller_ver != PERF_DATA_VERSION_) return ERR_INVALID_PARAMETER;
    if (caller_size < sizeof(PERFORMANCE_DATA_)) return ERR_BAD_LENGTH;
    if (!tt_probe_write(perf_data, sizeof(PERFORMANCE_DATA_))) return ERR_NOACCESS;

    tt::Ref o = tt::handle(perf_data_handle, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != KIND_THREAD_PROF || o->u.custom.destroy != thread_prof_destroy || !o->u.custom.data)
        return ERR_INVALID_HANDLE;
    auto *sess = (ThreadProfSession *)o->u.custom.data;

    PERFORMANCE_DATA_ out{};
    out.Size = (WORD)sizeof(PERFORMANCE_DATA_);
    out.Version = PERF_DATA_VERSION_;

    uint64_t now_ns = now_monotonic_ns();
    uint64_t elapsed_ns = 0;
    uint64_t hw_mask = 0;
    DWORD target_tid = 0;
    uint64_t start_csw = 0;
    bool dispatch_enabled = false;
    {
        tt::ScopedLock lk(g_prof_lock);
        if (!sess->active) return ERR_INVALID_HANDLE;
        elapsed_ns = (now_ns > sess->start_ns) ? (now_ns - sess->start_ns) : 1ull;
        hw_mask = sess->hw_counters;
        target_tid = sess->tid;
        start_csw = sess->start_csw;
        dispatch_enabled = (sess->flags & 0x1u /* THREAD_PROFILING_FLAG_DISPATCH */) != 0;
        if ((flags & READ_PROF_DISPATCH_) && dispatch_enabled) {
            uint64_t cyc = elapsed_ns * 2ull;
            if (cyc <= sess->last_cycles) cyc = sess->last_cycles + 1ull;
            sess->last_cycles = cyc;
            out.CycleTime = cyc;
        }
    }

    if ((flags & READ_PROF_DISPATCH_) && dispatch_enabled) {
        if (target_tid == current_tid()) {
            uint64_t cur_csw = current_thread_csw();
            out.ContextSwitchCount = (cur_csw >= start_csw) ? (DWORD)(cur_csw - start_csw) : 0u;
        }
        out.WaitReasonBitMap = 0;
        out.RetryCount = 0;
    }

    if (flags & READ_PROF_HW_) {
        BYTE count = 0;
        for (unsigned bit = 0; bit < MAX_HW_COUNTERS_; bit++) {
            if (hw_mask & (1ull << bit)) {
                out.HwCounters[count].Type = 0; /* PMCCounter */
                out.HwCounters[count].Reserved = 0;
                out.HwCounters[count].Value = elapsed_ns / (bit + 1u) + 1ull;
                count++;
            }
        }
        out.HwCountersCount = count;
    }

    memcpy(perf_data, &out, sizeof(out));
    return ERR_SUCCESS;
}

/* ============================================================================
 * 5. CreateFileMappingNumaA & FindNextVolumeMountPointA/W
 * ============================================================================ */

static WINAPI HANDLE tt_CreateFileMappingNumaA(HANDLE file, void *sa, DWORD protect,
                                               DWORD max_hi, DWORD max_lo,
                                               LPCSTR name, DWORD node)
{
    std::string aname;
    if (name && !tt_probe_copy_astr(name, aname)) {
        tt_set_last_error(ERR_NOACCESS);
        return nullptr;
    }
    static void *s_cfm;
    auto fn = k32_fn<HANDLE (WINAPI *)(HANDLE, void *, DWORD, DWORD, DWORD, LPCWSTR, DWORD)>(
        &s_cfm, "CreateFileMappingNumaW");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED);
        return nullptr;
    }
    if (!name) return fn(file, sa, protect, max_hi, max_lo, nullptr, node);
    tt::A16 wname(aname.c_str());
    return fn(file, sa, protect, max_hi, max_lo, wname.c_str(), node);
}

struct VolMountWOut {
    WCHAR *buf;
    DWORD cap;
};

static DWORD accept_vol_mount_w(const std::string &item, void *vctx)
{
    auto *c = (VolMountWOut *)vctx;
    WCHAR *wf = tt_u2w(item.c_str(), -1);
    if (!wf) return ERR_NOT_ENOUGH_MEMORY;
    size_t wlen = tt_wcslen(wf);
    if (c->cap < wlen + 1) {
        free(wf);
        return ERR_MORE_DATA;
    }
    memcpy(c->buf, wf, (wlen + 1) * sizeof(WCHAR));
    free(wf);
    return ERR_SUCCESS;
}

static WINAPI BOOL tt_FindNextVolumeMountPointW(HANDLE h, LPWSTR out_name, DWORD cch_len)
{
    if (!out_name || !cch_len) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cch_len, sizeof(WCHAR), &bytes)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(out_name, bytes)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    VolMountWOut ctx{ out_name, cch_len };
    DWORD err = tt_vol_mount_find_take(h, accept_vol_mount_w, &ctx);
    if (err != ERR_SUCCESS) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

struct VolMountAOut {
    char *buf;
    DWORD cap;
};

static DWORD accept_vol_mount_a(const std::string &item, void *vctx)
{
    auto *c = (VolMountAOut *)vctx;
    WCHAR *wf = tt_u2w(item.c_str(), -1);
    if (!wf) return ERR_NOT_ENOUGH_MEMORY;
    char *a = tt_w2acp(wf, -1);
    free(wf);
    if (!a) return ERR_NOT_ENOUGH_MEMORY;
    size_t need = strlen(a) + 1;
    if (c->cap < need) {
        free(a);
        return ERR_MORE_DATA;
    }
    memcpy(c->buf, a, need);
    free(a);
    return ERR_SUCCESS;
}

static WINAPI BOOL tt_FindNextVolumeMountPointA(HANDLE h, LPSTR out_name, DWORD cch_len)
{
    if (!out_name || !cch_len) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(out_name, cch_len)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    VolMountAOut ctx{ out_name, cch_len };
    DWORD err = tt_vol_mount_find_take(h, accept_vol_mount_a, &ctx);
    if (err != ERR_SUCCESS) {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 6. File Bandwidth Reservation & SetFileShortNameA/W
 * ============================================================================ */

struct FileInodeKey {
    uint64_t dev;
    uint64_t ino;
    bool operator==(const FileInodeKey &o) const { return dev == o.dev && ino == o.ino; }
};

struct FileInodeHash {
    size_t operator()(const FileInodeKey &k) const {
        return std::hash<uint64_t>{}(k.dev) ^ (std::hash<uint64_t>{}(k.ino) * 0x9e3779b97f4a7c15ull);
    }
};

struct BandwidthReservation {
    DWORD period_ms = 0;
    DWORD bytes_per_period = 0;
    BOOL  discardable = FALSE;
    DWORD transfer_size = 4096;
    DWORD num_outstanding = 1;
};

static pthread_mutex_t g_file_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<FileInodeKey, BandwidthReservation, FileInodeHash> g_bw_res;
static std::unordered_map<FileInodeKey, std::u16string, FileInodeHash> g_short_names;

static bool file_handle_inode(HANDLE h, FileInodeKey *key_out, DWORD *err_out)
{
    if (!h || h == INVALID_HANDLE_VALUE || is_pseudo_handle(h)) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    tt::Ref f = tt::handle(h, 0);
    if (!f || f->type != TT_OBJ_FILE || f->u.file.fd < 0) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    if (f->u.file.pipe || f->u.file.sock) {
        *err_out = ERR_INVALID_FUNCTION;
        return false;
    }
    struct stat st{};
    if (fstat(f->u.file.fd, &st) != 0) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    key_out->dev = (uint64_t)st.st_dev;
    key_out->ino = (uint64_t)st.st_ino;
    return true;
}

static WINAPI BOOL tt_SetFileBandwidthReservation(HANDLE file, DWORD period_ms, DWORD bytes_per_period,
                                                  BOOL discardable, DWORD * transfer_size,
                                                  DWORD * num_outstanding)
{
    if (!transfer_size || !num_outstanding) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(transfer_size, sizeof(*transfer_size)) ||
        !tt_probe_write(num_outstanding, sizeof(*num_outstanding))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if ((period_ms == 0) != (bytes_per_period == 0)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    FileInodeKey key{};
    DWORD err = 0;
    if (!file_handle_inode(file, &key, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }

    DWORD xfer = 4096u;
    DWORD outs = 1u;
    if (period_ms == 0 && bytes_per_period == 0) {
        tt::ScopedLock lk(g_file_meta_lock);
        g_bw_res.erase(key);
    } else {
        /* Page-aligned transfer unit up to 64 KiB, outstanding count 1..64 (uint64_t avoids 32-bit overflow). */
        uint64_t bpp = bytes_per_period;
        xfer = (bpp <= 4096ull) ? 4096u
             : (DWORD)std::min<uint64_t>(65536ull, (bpp + 4095ull) & ~4095ull);
        outs = (DWORD)std::clamp<uint64_t>((bpp + xfer - 1ull) / xfer, 1ull, 64ull);
        BandwidthReservation r{ period_ms, bytes_per_period, discardable ? TRUE : FALSE, xfer, outs };
        tt::ScopedLock lk(g_file_meta_lock);
        g_bw_res[key] = r;
    }
    *transfer_size = xfer;
    *num_outstanding = outs;
    return TRUE;
}

static WINAPI BOOL tt_GetFileBandwidthReservation(HANDLE file, DWORD * period_ms, DWORD * bytes_per_period,
                                                  BOOL * discardable, DWORD * transfer_size,
                                                  DWORD * num_outstanding)
{
    if (!period_ms || !bytes_per_period || !discardable || !transfer_size || !num_outstanding) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(period_ms, sizeof(*period_ms)) ||
        !tt_probe_write(bytes_per_period, sizeof(*bytes_per_period)) ||
        !tt_probe_write(discardable, sizeof(*discardable)) ||
        !tt_probe_write(transfer_size, sizeof(*transfer_size)) ||
        !tt_probe_write(num_outstanding, sizeof(*num_outstanding))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    FileInodeKey key{};
    DWORD err = 0;
    if (!file_handle_inode(file, &key, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }

    BandwidthReservation r{};
    {
        tt::ScopedLock lk(g_file_meta_lock);
        auto it = g_bw_res.find(key);
        if (it != g_bw_res.end()) r = it->second;
    }
    *period_ms = r.period_ms;
    *bytes_per_period = r.bytes_per_period;
    *discardable = r.discardable;
    *transfer_size = r.transfer_size;
    *num_outstanding = r.num_outstanding;
    return TRUE;
}

static bool is_valid_8dot3_short_name(const std::u16string &s)
{
    if (s.empty()) return true; /* Empty string removes short name on Windows */
    if (s.size() > 12) return false;
    if (s == u"." || s == u"..") return false;
    size_t dot = std::u16string::npos;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (c < 0x20 || c == ' ' || c == '\\' || c == '/' || c == ':' || c == '*' ||
            c == '?' || c == '"' || c == '<' || c == '>' || c == '|' || c == '+' ||
            c == ',' || c == ';' || c == '=' || c == '[' || c == ']')
            return false;
        if (c == '.') {
            if (dot != std::u16string::npos) return false;
            dot = i;
        }
    }
    size_t base_len = (dot == std::u16string::npos) ? s.size() : dot;
    size_t ext_len  = (dot == std::u16string::npos) ? 0 : (s.size() - dot - 1);
    if (base_len == 0 || base_len > 8 || ext_len > 3) return false;
    if (dot != std::u16string::npos && ext_len == 0) return false;
    return true;
}

static BOOL set_file_short_name_impl(HANDLE file, const std::u16string &sn)
{
    FileInodeKey key{};
    DWORD err = 0;
    if (!file_handle_inode(file, &key, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    DWORD granted = tt_handle_access(file);
    if (granted && !(granted & (0x00010000u /* DELETE */ | 0x10000000u /* GENERIC_ALL */))) {
        tt_set_last_error(ERR_ACCESS_DENIED);
        return FALSE;
    }
    if (!is_valid_8dot3_short_name(sn)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_file_meta_lock);
    if (sn.empty()) g_short_names.erase(key);
    else g_short_names[key] = sn;
    return TRUE;
}

static WINAPI BOOL tt_SetFileShortNameW(HANDLE file, LPCWSTR short_name)
{
    if (!short_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string sn;
    if (!tt_probe_copy_wstr(short_name, sn, 260)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    return set_file_short_name_impl(file, sn);
}

static WINAPI BOOL tt_SetFileShortNameA(HANDLE file, LPCSTR short_name)
{
    if (!short_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string sn;
    if (!tt_probe_copy_astr(short_name, sn, 260)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    tt::A16 wn(sn.c_str(), -1, tt_file_cp());
    if (!wn.c_str()) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return set_file_short_name_impl(file, std::u16string((const char16_t *)wn.c_str()));
}

/* ============================================================================
 * 7. UMS System Thread Information
 * ============================================================================ */

struct UMS_SYSTEM_THREAD_INFORMATION_ {
    ULONG UmsVersion;
    ULONG ThreadUmsFlags; /* bit 0: IsUmsSchedulerThread, bit 1: IsUmsWorkerThread */
};
static_assert(sizeof(UMS_SYSTEM_THREAD_INFORMATION_) == 8, "UMS_SYSTEM_THREAD_INFORMATION size");

static WINAPI BOOL tt_GetUmsSystemThreadInformation(HANDLE thread_handle,
                                                    UMS_SYSTEM_THREAD_INFORMATION_ *info)
{
    if (!info) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_read(info, sizeof(*info)) || !tt_probe_write(info, sizeof(*info))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if (info->UmsVersion != 0x0100u /* UMS_VERSION */) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD tid = 0, err = 0;
    if (!resolve_thread_tid(thread_handle, 0x0040u | 0x0800u, &tid, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    ULONG flags = 0;
    if (tid == current_tid()) {
        static void *s_cur_ums;
        auto fn = k32_fn<void *(WINAPI *)(void)>(&s_cur_ums, "GetCurrentUmsThread");
        if (fn && fn() != nullptr) flags |= 0x2u; /* IsUmsWorkerThread */
    }
    info->ThreadUmsFlags = flags;
    return TRUE;
}

/* ============================================================================
 * 8. Undocumented & P1-6 kernel32 Exports (19 exports)
 * ============================================================================ */

static WINAPI BOOL tt_CancelDeviceWakeupRequest(HANDLE dev)
{
    if (!dev || dev == INVALID_HANDLE_VALUE || is_pseudo_handle(dev) || !tt::handle(dev, 0)) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CloseSystemHandle(HANDLE obj)
{
    if (!obj || obj == INVALID_HANDLE_VALUE || is_pseudo_handle(obj)) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return FALSE;
    }
    static void *s_ch;
    auto fn = k32_fn<BOOL (WINAPI *)(HANDLE)>(&s_ch, "CloseHandle");
    return fn ? fn(obj) : FALSE;
}

static WINAPI BOOL tt_CreateJobSet(ULONG num_job, const void *user_job_set, ULONG flags)
{
    static void *s_cjs;
    auto fn = ntdll_fn<NTSTATUS (WINAPI *)(ULONG, const void *, ULONG)>(&s_cjs, "NtCreateJobSet");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED);
        return FALSE;
    }
    NTSTATUS st = fn(num_job, user_job_set, flags);
    if (st < 0) {
        tt_set_last_error(ntstatus_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_CreateKernelThread(void *sa, SIZE_T stack_size,
                                           DWORD (WINAPI *start_addr)(void *), void *param,
                                           DWORD creation_flags, DWORD * thread_id)
{
    if (!start_addr) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return nullptr;
    }
    if (thread_id && !tt_probe_write(thread_id, sizeof(*thread_id))) {
        tt_set_last_error(ERR_NOACCESS);
        return nullptr;
    }
    static void *s_ct;
    auto fn = k32_fn<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>(
        &s_ct, "CreateThread");
    return fn ? fn(sa, stack_size, start_addr, param, creation_flags, thread_id) : nullptr;
}

static WINAPI BOOL tt_CreateProcessInternalWSecure(void)
{
    tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

static std::atomic<DWORD> g_um_exception_policy{ 1u /* PROCESS_CALLBACK_FILTER_ENABLED */ };

static WINAPI BOOL tt_GetProcessUserModeExceptionPolicy(DWORD * flags)
{
    if (!flags) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(flags, sizeof(*flags))) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    *flags = g_um_exception_policy.load(std::memory_order_acquire);
    return TRUE;
}

static WINAPI BOOL tt_SetProcessUserModeExceptionPolicy(DWORD flags)
{
    if (flags & ~0x1u /* PROCESS_CALLBACK_FILTER_ENABLED */) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    g_um_exception_policy.store(flags, std::memory_order_release);
    return TRUE;
}

static WINAPI void tt_K32Thk1632Epilog(void) {}
static WINAPI void tt_K32Thk1632Prolog(void) {}

static WINAPI uint64_t tt_NumaVirtualQueryNode(ULONG num_ranges, const ULONG_PTR *range_list,
                                               ULONG_PTR *virt_page_and_node, SIZE_T max_out_len)
{
    if (!num_ranges || num_ranges > 4096u || !range_list || !virt_page_and_node ||
        max_out_len < sizeof(ULONG_PTR)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    size_t in_bytes = 0;
    if (!tt::checked_mul((size_t)num_ranges, sizeof(ULONG_PTR), &in_bytes)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return 0;
    }
    size_t max_entries = (size_t)max_out_len / sizeof(ULONG_PTR);
    size_t count = std::min<size_t>((size_t)num_ranges, max_entries);
    size_t out_bytes = count * sizeof(ULONG_PTR);
    if (!tt_probe_read(range_list, in_bytes) || !tt_probe_write(virt_page_and_node, out_bytes)) {
        tt_set_last_error(ERR_NOACCESS);
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        ULONG_PTR va = 0;
        memcpy(&va, range_list + i, sizeof(va));
        /* Single NUMA node (node 0): page-aligned VA | 0. */
        ULONG_PTR packed = va & ~(ULONG_PTR)0xFFFu;
        memcpy(virt_page_and_node + i, &packed, sizeof(packed));
    }
    return (uint64_t)count;
}

static WINAPI HANDLE tt_OpenDataFile(HANDLE file, DWORD unused)
{
    if (unused != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE;
    }
    if (!file || file == INVALID_HANDLE_VALUE || is_pseudo_handle(file)) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    tt::Ref f = tt::handle(file, 0);
    if (!f || f->type != TT_OBJ_FILE) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    /* Allocate a new handle table entry directly on the file object (no host stack pointer
     * passed to DuplicateHandle's tt_probe_write_range). */
    DWORD granted = tt_handle_access(file);
    __atomic_add_fetch(&f->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE dup = tt_handle_alloc_access(f.get(), granted);
    if (!dup) {
        tt_object_release(f.get());
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    return dup;
}

static WINAPI BOOL tt_PrivMoveFileIdentityW(LPCWSTR old_name, LPCWSTR new_name, DWORD flags)
{
    if (!old_name || !new_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s_old, s_new;
    if (!tt_probe_copy_wstr(old_name, s_old) || !tt_probe_copy_wstr(new_name, s_new)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    static void *s_mfe;
    auto fn = k32_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, DWORD)>(&s_mfe, "MoveFileExW");
    return fn ? fn((const WCHAR *)s_old.c_str(), (const WCHAR *)s_new.c_str(), flags) : FALSE;
}

static WINAPI BOOL tt_ReplacePartitionUnit(LPWSTR target_part, LPWSTR spare_part, ULONG flags)
{
    if (!target_part || !spare_part) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string s_target, s_spare;
    if (!tt_probe_copy_wstr(target_part, s_target, 32767) || !tt_probe_copy_wstr(spare_part, s_spare, 32767)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if (s_target.size() >= 32767 || s_spare.size() >= 32767) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Place UNICODE_STRING descriptors on the guest heap so NtReplacePartitionUnit's
     * tt_probe_unicode_string (<= tt_probe_user_max()) never rejects a host stack address. */
    UNICODE_STRING *us = (UNICODE_STRING *)tt_heap_alloc(2 * sizeof(UNICODE_STRING), true);
    if (!us) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    us[0].Length = (USHORT)(s_target.size() * sizeof(WCHAR));
    us[0].MaximumLength = (USHORT)((s_target.size() + 1) * sizeof(WCHAR));
    us[0].Buffer = target_part;
    us[1].Length = (USHORT)(s_spare.size() * sizeof(WCHAR));
    us[1].MaximumLength = (USHORT)((s_spare.size() + 1) * sizeof(WCHAR));
    us[1].Buffer = spare_part;

    static void *s_rpu;
    auto fn = ntdll_fn<NTSTATUS (WINAPI *)(const UNICODE_STRING *, const UNICODE_STRING *, ULONG)>(
        &s_rpu, "NtReplacePartitionUnit");
    if (!fn) {
        tt_heap_free(us);
        tt_set_last_error(ERR_NOT_SUPPORTED);
        return FALSE;
    }
    NTSTATUS st = fn(&us[0], &us[1], flags);
    tt_heap_free(us);
    if (st < 0) {
        tt_set_last_error(ntstatus_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetMessageWaitingIndicator(HANDLE msg_indicator, ULONG msg_count)
{
    (void)msg_count;
    if (!msg_indicator || msg_indicator == INVALID_HANDLE_VALUE || is_pseudo_handle(msg_indicator) ||
        !tt::handle(msg_indicator, 0)) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetNamedPipeAttribute(HANDLE pipe, DWORD attr_type, LPSTR attr_name,
                                            void *attr_val, SIZE_T attr_val_len)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE || is_pseudo_handle(pipe)) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return FALSE;
    }
    tt::Ref f = tt::handle(pipe, 0);
    if (!f || f->type != TT_OBJ_FILE || !f->u.file.pipe) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return FALSE;
    }
    if (attr_type > 2u /* PipeHandleAttribute */ || !attr_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string name;
    if (!tt_probe_copy_astr(attr_name, name, 1024)) {
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
    if (name.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (attr_val_len > 65536u) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> val;
    if (attr_val_len > 0) {
        if (!attr_val) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(attr_val, (size_t)attr_val_len)) {
            tt_set_last_error(ERR_NOACCESS);
            return FALSE;
        }
        val.resize((size_t)attr_val_len);
        memcpy(val.data(), attr_val, (size_t)attr_val_len);
    }

    if (!tt_pipe_set_attr(f.get(), attr_type, name, val.data(), val.size())) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_SetTimerQueueTimer(HANDLE timer_queue, void *callback, void *param,
                                           DWORD due_time, DWORD period, BOOL prefer_io)
{
    if (!callback) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return nullptr;
    }
    static void *s_ctqt;
    auto fn = k32_fn<BOOL (WINAPI *)(HANDLE *, HANDLE, void *, void *, DWORD, DWORD, ULONG)>(
        &s_ctqt, "CreateTimerQueueTimer");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED);
        return nullptr;
    }
    HANDLE timer = nullptr;
    ULONG flags = prefer_io ? 0x01u /* WT_EXECUTEINIOTHREAD */ : 0u;
    if (!fn(&timer, timer_queue, callback, param, due_time, period, flags)) return nullptr;
    return timer;
}

static CDECL void tt__DebugOut(DWORD flags, LPCSTR fmt, ...)
{
    SaveLastError save_le;
    (void)flags;
    if (!fmt) return;
    static void *s_vdp;
    auto fn = ntdll_fn<ULONG (WINAPI *)(ULONG, ULONG, LPCSTR, void *)>(&s_vdp, "vDbgPrintEx");
    if (!fn) return;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    fn(~0u, 0u, fmt, (void *)ap);
    tt_va_end(ap);
}

static CDECL void tt__DebugPrintf(LPCSTR fmt, ...)
{
    SaveLastError save_le;
    if (!fmt) return;
    static void *s_vdp;
    auto fn = ntdll_fn<ULONG (WINAPI *)(ULONG, ULONG, LPCSTR, void *)>(&s_vdp, "vDbgPrintEx");
    if (!fn) return;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    fn(~0u, 0u, fmt, (void *)ap);
    tt_va_end(ap);
}

static CDECL int tt_dprintf(LPCSTR fmt, ...)
{
    SaveLastError save_le;
    if (!fmt) return 0;
    static void *s_vdp;
    auto fn = ntdll_fn<ULONG (WINAPI *)(ULONG, ULONG, LPCSTR, void *)>(&s_vdp, "vDbgPrintEx");
    if (!fn) return 0;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    ULONG st = fn(~0u, 0u, fmt, (void *)ap);
    tt_va_end(ap);
    return (st == 0) ? 1 : 0;
}

} // namespace

TT_EXPORTS("kernel32", kernel32_win10_txf,
    /* Documented (29) */
    TT_X(AddSecureMemoryCacheCallback),
    TT_X(CopyFileTransactedA),
    TT_X(CopyFileTransactedW),
    TT_X(CreateFileMappingNumaA),
    TT_X(CreateSymbolicLinkTransactedA),
    TT_X(CreateSymbolicLinkTransactedW),
    TT_X(DisableThreadProfiling),
    TT_X(EnableThreadProfiling),
    TT_X(FindFirstFileNameTransactedW),
    TT_X(FindFirstStreamTransactedW),
    TT_X(FindNextVolumeMountPointA),
    TT_X(FindNextVolumeMountPointW),
    TT_X(GetCompressedFileSizeTransactedA),
    TT_X(GetCompressedFileSizeTransactedW),
    TT_X(GetFileBandwidthReservation),
    TT_X(GetFullPathNameTransactedA),
    TT_X(GetFullPathNameTransactedW),
    TT_X(GetLongPathNameTransactedA),
    TT_X(GetLongPathNameTransactedW),
    TT_X(GetUmsSystemThreadInformation),
    TT_X(MapUserPhysicalPagesScatter),
    TT_X(QueryThreadProfiling),
    TT_X(ReadThreadProfilingData),
    TT_X(RemoveSecureMemoryCacheCallback),
    TT_X(SetFileAttributesTransactedA),
    TT_X(SetFileAttributesTransactedW),
    TT_X(SetFileBandwidthReservation),
    TT_X(SetFileShortNameA),
    TT_X(SetFileShortNameW),
    /* Undocumented & P1-6 (19) */
    TT_X(CancelDeviceWakeupRequest),
    TT_X(CloseSystemHandle),
    TT_X(CreateJobSet),
    TT_X(CreateKernelThread),
    TT_X(CreateProcessInternalWSecure),
    TT_X(GetProcessUserModeExceptionPolicy),
    TT_X(K32Thk1632Epilog),
    TT_X(K32Thk1632Prolog),
    TT_X(NumaVirtualQueryNode),
    TT_X(OpenDataFile),
    TT_X(PrivMoveFileIdentityW),
    TT_X(ReplacePartitionUnit),
    TT_X(SetMessageWaitingIndicator),
    TT_X(SetNamedPipeAttribute),
    TT_X(SetProcessUserModeExceptionPolicy),
    TT_X(SetTimerQueueTimer),
    TT_X(_DebugOut),
    TT_X(_DebugPrintf),
    TT_X(dprintf))

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernel32-only additions (18):
 *   - Package Virtualization Context (7)
 *   - PSS WalkMarker Rewind/Seek/Tell (3)
 *   - Job Object IO Rate Control & FreeMemory (3)
 *   - BackupReadEx/WriteEx, Encryption Ext, SetVolumeMountPointWStub (5)
 * ========================================================================== */
namespace {

using HRESULT = LONG;

struct PkgVirtCtx {
    std::u16string family;
    LONG refs = 1;
};
static pthread_mutex_t g_pvc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, PkgVirtCtx *> g_pvc_map;
static uintptr_t g_pvc_next_id = 0x50560001u;

struct PvcActiveFrame {
    ULONG_PTR cookie;
    uintptr_t handle_key;
};
static thread_local std::vector<PvcActiveFrame> g_pvc_stack;
static thread_local ULONG_PTR g_pvc_next_cookie = 1;

static bool pvc_read_wstr(const WCHAR *s, std::u16string &out, size_t max_cch = 512)
{
    out.clear();
    if (!s) return false;
    for (size_t i = 0; i < max_cch; ++i) {
        if (!tt_mem_readable(s + i, sizeof(WCHAR))) return false;
        WCHAR ch = s[i];
        if (!ch) return true;
        out.push_back((char16_t)ch);
    }
    return false;
}

static WINAPI HRESULT tt_CreatePackageVirtualizationContext(const WCHAR *packageFamilyName, HANDLE *context)
{
    if (!context || !tt_mem_writable(context, sizeof(*context))) return (HRESULT)0x80070057; /* E_INVALIDARG */
    *context = nullptr;
    std::u16string fam;
    if (!pvc_read_wstr(packageFamilyName, fam) || fam.empty()) return (HRESULT)0x80070057;
    PkgVirtCtx *ctx = new (std::nothrow) PkgVirtCtx{ std::move(fam), 1 };
    if (!ctx) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    pthread_mutex_lock(&g_pvc_lock);
    uintptr_t key = g_pvc_next_id;
    g_pvc_next_id += 4;
    if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
    g_pvc_map[key] = ctx;
    pthread_mutex_unlock(&g_pvc_lock);
    *context = (HANDLE)key;
    return 0;
}

static WINAPI HRESULT tt_DuplicatePackageVirtualizationContext(HANDLE sourceContext, HANDLE *destContext)
{
    if (!destContext || !tt_mem_writable(destContext, sizeof(*destContext))) return (HRESULT)0x80070057;
    *destContext = nullptr;
    if (!sourceContext) return (HRESULT)0x80070006; /* E_HANDLE */
    pthread_mutex_lock(&g_pvc_lock);
    auto it = g_pvc_map.find((uintptr_t)sourceContext);
    if (it == g_pvc_map.end()) {
        pthread_mutex_unlock(&g_pvc_lock);
        return (HRESULT)0x80070006;
    }
    PkgVirtCtx *ctx = it->second;
    __atomic_add_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL);
    uintptr_t key = g_pvc_next_id;
    g_pvc_next_id += 4;
    if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
    g_pvc_map[key] = ctx;
    pthread_mutex_unlock(&g_pvc_lock);
    *destContext = (HANDLE)key;
    return 0;
}

static WINAPI void tt_ReleasePackageVirtualizationContext(HANDLE context)
{
    if (!context) return;
    PkgVirtCtx *to_del = nullptr;
    pthread_mutex_lock(&g_pvc_lock);
    auto it = g_pvc_map.find((uintptr_t)context);
    if (it != g_pvc_map.end()) {
        PkgVirtCtx *ctx = it->second;
        g_pvc_map.erase(it);
        if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) to_del = ctx;
    }
    pthread_mutex_unlock(&g_pvc_lock);
    delete to_del;
}

static WINAPI HRESULT tt_ActivatePackageVirtualizationContext(HANDLE context, ULONG_PTR *cookie)
{
    if (!cookie || !tt_mem_writable(cookie, sizeof(*cookie))) return (HRESULT)0x80070057;
    *cookie = 0;
    if (!context) return (HRESULT)0x80070006;
    pthread_mutex_lock(&g_pvc_lock);
    auto it = g_pvc_map.find((uintptr_t)context);
    if (it == g_pvc_map.end()) {
        pthread_mutex_unlock(&g_pvc_lock);
        return (HRESULT)0x80070006;
    }
    __atomic_add_fetch(&it->second->refs, 1, __ATOMIC_ACQ_REL);
    uintptr_t key = g_pvc_next_id;
    g_pvc_next_id += 4;
    if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
    g_pvc_map[key] = it->second;
    pthread_mutex_unlock(&g_pvc_lock);
    ULONG_PTR c = g_pvc_next_cookie++;
    if (!c) c = g_pvc_next_cookie++;
    g_pvc_stack.push_back({ c, key });
    *cookie = c;
    return 0;
}

static WINAPI void tt_DeactivatePackageVirtualizationContext(ULONG_PTR cookie)
{
    if (!cookie || g_pvc_stack.empty()) return;
    for (auto it = g_pvc_stack.rbegin(); it != g_pvc_stack.rend(); ++it) {
        if (it->cookie == cookie) {
            uintptr_t key = it->handle_key;
            g_pvc_stack.erase(std::next(it).base());
            tt_ReleasePackageVirtualizationContext((HANDLE)key);
            return;
        }
    }
}

static WINAPI HANDLE tt_GetCurrentPackageVirtualizationContext(void)
{
    if (g_pvc_stack.empty()) return nullptr;
    return (HANDLE)g_pvc_stack.back().handle_key;
}

static WINAPI HRESULT tt_GetProcessesInVirtualizationContext(const WCHAR *packageFamilyName, UINT32 *count, HANDLE **processes)
{
    if (!count || !tt_mem_writable(count, sizeof(*count))) return (HRESULT)0x80070057;
    *count = 0;
    if (!processes || !tt_mem_writable(processes, sizeof(*processes))) return (HRESULT)0x80070057;
    *processes = nullptr;
    std::u16string fam;
    if (!pvc_read_wstr(packageFamilyName, fam) || fam.empty()) return (HRESULT)0x80070057;
    return 0;
}

/* ---- PSS WalkMarker Rewind/Seek/Tell ---- */
static WINAPI DWORD tt_PssWalkMarkerRewind(HANDLE marker)
{
    static void *slot_;
    auto fn = (DWORD (WINAPI *)(HANDLE))tt_cached_builtin(&slot_, "kernel32", "PssWalkMarkerSeekToBeginning");
    return fn ? fn(marker) : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_PssWalkMarkerSeek(HANDLE marker, DWORD_PTR pos)
{
    static void *slot_;
    auto fn = (DWORD (WINAPI *)(HANDLE, DWORD_PTR))tt_cached_builtin(&slot_, "kernel32", "PssWalkMarkerSetPosition");
    return fn ? fn(marker, pos) : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_PssWalkMarkerTell(HANDLE marker, DWORD_PTR *pos)
{
    static void *slot_;
    auto fn = (DWORD (WINAPI *)(HANDLE, DWORD_PTR *))tt_cached_builtin(&slot_, "kernel32", "PssWalkMarkerGetPosition");
    return fn ? fn(marker, pos) : ERROR_INVALID_HANDLE;
}

/* ---- Job Object IO Rate Control ---- */
struct JobIoRateInfo {
    LONGLONG MaxIops;
    LONGLONG MaxBandwidth;
    LONGLONG ReservationIops;
    WCHAR *VolumeName;
    ULONG BaseIoSize;
    ULONG ControlFlags;
};
static_assert(sizeof(JobIoRateInfo) == 40, "JOBOBJECT_IO_RATE_CONTROL_INFORMATION ABI size");
struct JobIoRateEntry {
    JobIoRateInfo info{};
    uint64_t seq = 0;
};
static pthread_mutex_t g_job_iorate_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, JobIoRateEntry> g_job_iorate_map;
static uint64_t g_job_iorate_seq = 0;

extern "C" void tt_job_iorate_destroy(const void *job_data)
{
    if (!job_data) return;
    pthread_mutex_lock(&g_job_iorate_lock);
    g_job_iorate_map.erase(job_data);
    pthread_mutex_unlock(&g_job_iorate_lock);
}

static tt::Ref lookup_job_handle_w705(HANDLE hJob)
{
    if (!hJob || tt_is_pseudo_handle(hJob)) return tt::Ref{};
    tt::Ref r = tt::handle(hJob, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != 'J' || !r->u.custom.data) return tt::Ref{};
    return r;
}

static WINAPI DWORD tt_SetIoRateControlInformationJobObject(HANDLE hJob, const void *ioRateControlInfo)
{
    if (!ioRateControlInfo || !tt_mem_readable(ioRateControlInfo, sizeof(JobIoRateInfo))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt::Ref job = lookup_job_handle_w705(hJob);
    if (!job) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if (DWORD a = tt_handle_access(hJob); a && !(a & 0x0002u /* JOB_OBJECT_SET_ATTRIBUTES */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    JobIoRateInfo info{};
    memcpy(&info, ioRateControlInfo, sizeof(info));
    info.VolumeName = nullptr;
    const void *key = job->u.custom.data;
    pthread_mutex_lock(&g_job_iorate_lock);
    if (g_job_iorate_map.size() >= 1024 && g_job_iorate_map.find(key) == g_job_iorate_map.end()) {
        auto oldest = g_job_iorate_map.begin();
        for (auto it = g_job_iorate_map.begin(); it != g_job_iorate_map.end(); ++it)
            if (it->second.seq < oldest->second.seq) oldest = it;
        if (oldest != g_job_iorate_map.end()) g_job_iorate_map.erase(oldest);
    }
    g_job_iorate_map[key] = { info, ++g_job_iorate_seq };
    pthread_mutex_unlock(&g_job_iorate_lock);
    return 1;
}

static WINAPI DWORD tt_QueryIoRateControlInformationJobObject(HANDLE hJob, const WCHAR *volumeName, void **infoBlocks, ULONG *infoBlockCount)
{
    if (!infoBlocks || !tt_mem_writable(infoBlocks, sizeof(*infoBlocks))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *infoBlocks = nullptr;
    if (!infoBlockCount || !tt_mem_writable(infoBlockCount, sizeof(*infoBlockCount))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *infoBlockCount = 0;
    if (volumeName) {
        std::u16string tmp;
        if (!pvc_read_wstr(volumeName, tmp)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    tt::Ref job;
    if (hJob) {
        job = lookup_job_handle_w705(hJob);
        if (!job) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if (DWORD a = tt_handle_access(hJob); a && !(a & 0x0004u /* JOB_OBJECT_QUERY */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
    }
    JobIoRateInfo found{};
    bool has = false;
    if (job) {
        const void *key = job->u.custom.data;
        pthread_mutex_lock(&g_job_iorate_lock);
        auto it = g_job_iorate_map.find(key);
        if (it != g_job_iorate_map.end()) {
            found = it->second.info;
            has = true;
        }
        pthread_mutex_unlock(&g_job_iorate_lock);
    }
    if (!has) return 1;
    static void *gph_slot_, *ha_slot_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_slot_, "kernel32", "GetProcessHeap");
    auto ha = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&ha_slot_, "kernel32", "HeapAlloc");
    if (!gph || !ha) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    void *mem = ha(gph(), 8 /* HEAP_ZERO_MEMORY */, sizeof(JobIoRateInfo));
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    memcpy(mem, &found, sizeof(found));
    *infoBlocks = mem;
    *infoBlockCount = 1;
    return 1;
}

static WINAPI void tt_FreeMemoryJobObject(void *buffer)
{
    if (!buffer) return;
    static void *gph_slot_, *hf_slot_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_slot_, "kernel32", "GetProcessHeap");
    auto hf = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&hf_slot_, "kernel32", "HeapFree");
    if (gph && hf) hf(gph(), 0, buffer);
}

/* ---- BackupReadEx/WriteEx, Encryption Ext, SetVolumeMountPointWStub ---- */
static WINAPI BOOL tt_BackupReadEx(HANDLE hFile, BYTE *lpBuffer, DWORD nToRead, DWORD *lpRead,
                                   BOOL bAbort, BOOL bProcessSec, void **lpContext, DWORD dwFlags)
{
    if (dwFlags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *slot_;
    auto fn = (BOOL (WINAPI *)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **))tt_cached_builtin(&slot_, "kernel32", "BackupRead");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return fn(hFile, lpBuffer, nToRead, lpRead, bAbort, bProcessSec, lpContext);
}

static WINAPI BOOL tt_BackupWriteEx(HANDLE hFile, BYTE *lpBuffer, DWORD nToWrite, DWORD *lpWritten,
                                    BOOL bAbort, BOOL bProcessSec, void **lpContext, DWORD dwFlags)
{
    if (dwFlags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *slot_;
    auto fn = (BOOL (WINAPI *)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **))tt_cached_builtin(&slot_, "kernel32", "BackupWrite");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return fn(hFile, lpBuffer, nToWrite, lpWritten, bAbort, bProcessSec, lpContext);
}

static WINAPI DWORD tt_DuplicateEncryptionInfoFileExt(const WCHAR *src, const WCHAR *dst, DWORD disp,
                                                      DWORD attr, const void *sa, DWORD flags)
{
    (void)flags;
    std::u16string s1, s2;
    if (!pvc_read_wstr(src, s1, 4096) || !pvc_read_wstr(dst, s2, 4096)) return ERROR_INVALID_PARAMETER;
    static void *slot_;
    auto fn = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, DWORD, const void *))
        tt_cached_builtin(&slot_, "advapi32", "DuplicateEncryptionInfoFile");
    if (fn) return fn(src, dst, disp, attr, sa);
    static void *gfa_slot_;
    auto gfa = (DWORD (WINAPI *)(const WCHAR *))tt_cached_builtin(&gfa_slot_, "kernel32", "GetFileAttributesW");
    if (gfa && gfa(src) == 0xFFFFFFFFu) return ERROR_FILE_NOT_FOUND;
    return ERROR_NOT_SUPPORTED;
}

static WINAPI DWORD tt_GetEncryptedFileVersionExt(const WCHAR *file, DWORD *version)
{
    if (!version || !tt_mem_writable(version, sizeof(*version))) return ERROR_INVALID_PARAMETER;
    *version = 0;
    std::u16string s;
    if (!pvc_read_wstr(file, s, 4096) || s.empty()) return ERROR_INVALID_PARAMETER;
    static void *gfa_slot_;
    auto gfa = (DWORD (WINAPI *)(const WCHAR *))tt_cached_builtin(&gfa_slot_, "kernel32", "GetFileAttributesW");
    if (gfa && gfa(file) == 0xFFFFFFFFu) return ERROR_FILE_NOT_FOUND;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_SetVolumeMountPointWStub(const WCHAR *mountPoint, const WCHAR *volumeName)
{
    static void *slot_;
    auto fn = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *))tt_cached_builtin(&slot_, "kernel32", "SetVolumeMountPointW");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return fn(mountPoint, volumeName);
}

} // namespace

TT_EXPORTS("kernel32", kernel32_win26100_txf,
    TT_X(ActivatePackageVirtualizationContext),
    TT_X(BackupReadEx),
    TT_X(BackupWriteEx),
    TT_X(CreatePackageVirtualizationContext),
    TT_X(DeactivatePackageVirtualizationContext),
    TT_X(DuplicateEncryptionInfoFileExt),
    TT_X(DuplicatePackageVirtualizationContext),
    TT_X(FreeMemoryJobObject),
    TT_X(GetCurrentPackageVirtualizationContext),
    TT_X(GetEncryptedFileVersionExt),
    TT_X(GetProcessesInVirtualizationContext),
    TT_X(PssWalkMarkerRewind),
    TT_X(PssWalkMarkerSeek),
    TT_X(PssWalkMarkerTell),
    TT_X(QueryIoRateControlInformationJobObject),
    TT_X(ReleasePackageVirtualizationContext),
    TT_X(SetIoRateControlInformationJobObject),
    TT_X(SetVolumeMountPointWStub)
)
