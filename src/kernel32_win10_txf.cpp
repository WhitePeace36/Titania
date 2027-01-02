/*
 * kernel32.dll Wave K32-1 (Topic 543): 44 kernel32-only Win7/Win10 exports (thread profiling: thread_profiling.cpp).
 *
 * Documented (25):
 *   Secure memory cache (2): AddSecureMemoryCacheCallback, RemoveSecureMemoryCacheCallback
 *   AWE scatter (1):         MapUserPhysicalPagesScatter
 *   TxF transacted (14):     CopyFileTransactedA/W, CreateSymbolicLinkTransactedA/W,
 *                            FindFirstFileNameTransactedW, FindFirstStreamTransactedW,
 *                            GetCompressedFileSizeTransactedA/W, GetFullPathNameTransactedA/W,
 *                            GetLongPathNameTransactedA/W, SetFileAttributesTransactedA/W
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
#include "util/keep_last_error.h"
#include "util/code_ptr.h"
#include "util/handle_rights.h"
#include "util/named_object.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "codepage.h"
#include "util/sysv_lock.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>
#include <new>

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
constexpr DWORD ERR_NOT_SUPPORTED               = 50u;
constexpr DWORD ERR_INVALID_PARAMETER           = 87u;
constexpr DWORD ERR_CALL_NOT_IMPLEMENTED        = 120u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER         = 122u;
constexpr DWORD ERR_MORE_DATA                   = 234u;
constexpr DWORD ERR_NOACCESS                    = 998u;
constexpr DWORD ERR_INVALID_TRANSACTION         = 6700u;
constexpr DWORD ERR_TRANSACTION_NOT_ACTIVE      = 6701u;

constexpr DWORD INVALID_FILE_SIZE_              = 0xFFFFFFFFu;

using SaveLastError = tt::KeepLastError;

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
    DWORD granted; tt::Ref o = tt_ref_rights(h, 0, &granted);
    if (!o || o->type != TT_OBJ_THREAD) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    if (req_access) {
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
    *tid_out = tt_win_id(tid);
    return true;
}

/* ============================================================================
 * 1. Secure Memory Cache Callbacks (wired to ntdll Wave 2)
 * ============================================================================ */

typedef BOOLEAN (WINAPI *PSECURE_MEMORY_CACHE_CALLBACK_)(void *Addr, SIZE_T Range);

static WINAPI BOOL tt_AddSecureMemoryCacheCallback(PSECURE_MEMORY_CACHE_CALLBACK_ cb)
{
    if (!cb || !tt_code_callable((const void *)cb)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    NTSTATUS st = tt_secure_mem_cache_register((void *)cb, true);
    if (st < 0) {
        tt_set_last_nt_error(st);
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
        tt_set_last_nt_error(st);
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
 * 5. CreateFileMappingNumaA & FindNextVolumeMountPointA/W
 * ============================================================================ */

static WINAPI HANDLE tt_CreateFileMappingNumaA(HANDLE file, void *sa, DWORD protect,
                                               DWORD max_hi, DWORD max_lo,
                                               LPCSTR name, DWORD node)
{
    std::string aname;
    DWORD perr = ERR_NOACCESS;
    if (name && !tt_probe_copy_astr_err(name, aname, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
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
    if (!wname.c_str()) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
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
    if (!tt_poke_copy(c->buf, wf, (wlen + 1) * sizeof(WCHAR))) {
        free(wf);
        return ERR_NOACCESS;
    }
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
    if (!tt_poke_copy(c->buf, a, need)) {
        free(a);
        return ERR_NOACCESS;
    }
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
    uint64_t gen = 0;
};

static pthread_mutex_t g_file_meta_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<FileInodeKey, BandwidthReservation, FileInodeHash> g_bw_res;
static uint64_t g_bw_res_gen = 0;
static std::unordered_map<FileInodeKey, std::u16string, FileInodeHash> g_short_names;

static bool file_handle_inode(HANDLE h, FileInodeKey *key_out, DWORD *err_out, DWORD *rights = nullptr)
{
    if (!h || h == INVALID_HANDLE_VALUE || is_pseudo_handle(h)) {
        *err_out = ERR_INVALID_HANDLE;
        return false;
    }
    DWORD granted; tt::Ref f = tt_ref_rights(h, 0, &granted);
    if (rights) *rights = granted;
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
    bool did_set = false, had_prev = false;
    BandwidthReservation prev{};
    uint64_t gen = 0;
    if (period_ms == 0 && bytes_per_period == 0) {
        tt::SysvScopedLock lk(g_file_meta_lock);
        g_bw_res.erase(key);
    } else {
        /* Page-aligned transfer unit up to 64 KiB, outstanding count 1..64 (uint64_t avoids 32-bit overflow). */
        uint64_t bpp = bytes_per_period;
        xfer = (bpp <= 4096ull) ? 4096u
             : (DWORD)std::min<uint64_t>(65536ull, (bpp + 4095ull) & ~4095ull);
        outs = (DWORD)std::clamp<uint64_t>((bpp + xfer - 1ull) / xfer, 1ull, 64ull);
        tt::SysvScopedLock lk(g_file_meta_lock);
        auto it = g_bw_res.find(key);
        if (it == g_bw_res.end() && !tt::try_hash_insert_probe(g_bw_res)) {
            lk.unlock();
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        gen = ++g_bw_res_gen;
        BandwidthReservation r{ period_ms, bytes_per_period, discardable ? TRUE : FALSE, xfer, outs, gen };
        if (it == g_bw_res.end()) {
            g_bw_res.emplace(key, r);
        } else {
            had_prev = true;
            prev = it->second;
            it->second = r;
        }
        did_set = true;
    }
    if (!tt_poke_copy(transfer_size, &xfer, sizeof(xfer)) ||
        !tt_poke_copy(num_outstanding, &outs, sizeof(outs))) {
        if (did_set) {
            tt::SysvScopedLock lk(g_file_meta_lock);
            auto it = g_bw_res.find(key);
            if (it != g_bw_res.end() && it->second.gen == gen) {
                if (had_prev) it->second = prev;
                else g_bw_res.erase(it);
            }
        }
        tt_set_last_error(ERR_NOACCESS);
        return FALSE;
    }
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
        tt::SysvScopedLock lk(g_file_meta_lock);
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
    DWORD err = 0, granted;
    if (!file_handle_inode(file, &key, &err, &granted)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (granted && !(granted & (0x00010000u /* DELETE */ | 0x10000000u /* GENERIC_ALL */))) {
        tt_set_last_error(ERR_ACCESS_DENIED);
        return FALSE;
    }
    if (!is_valid_8dot3_short_name(sn)) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string sn_copy;
    if (!sn.empty()) {
        if (!tt::try_str_reserve(sn_copy, sn.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        sn_copy.assign(sn);
    }
    tt::SysvScopedLock lk(g_file_meta_lock);
    if (sn_copy.empty()) {
        g_short_names.erase(key);
    } else {
        auto it = g_short_names.find(key);
        if (it != g_short_names.end()) {
            it->second = std::move(sn_copy);
        } else {
            if (!tt::try_hash_insert_probe(g_short_names)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_short_names.emplace(key, std::move(sn_copy));
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetFileShortNameW(HANDLE file, LPCWSTR short_name)
{
    if (!short_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string sn;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(short_name, sn, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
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
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(short_name, sn, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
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
        tt_set_last_nt_error(st);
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
    if (!num_ranges || !range_list || !virt_page_and_node ||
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
        void *raw = nullptr;
        if (!tt_peek_ptr(range_list + i, &raw)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
        /* Single NUMA node (node 0): page-aligned VA | 0. */
        ULONG_PTR packed = (ULONG_PTR)raw & ~(ULONG_PTR)0xFFFu;
        if (!tt_poke(virt_page_and_node + i, packed)) {
            tt_set_last_error(ERR_NOACCESS);
            return 0;
        }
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
    DWORD granted; tt::Ref f = tt_ref_rights(file, 0, &granted);
    if (!f || f->type != TT_OBJ_FILE) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    /* Pin handle count before allocating so concurrent last-CloseHandle cannot run tt_io_last_close
     * and leave us resurrecting handles 0 -> 1. */
    if (!tt_object_handle_pin(f.get())) {
        tt_set_last_error(ERR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    HANDLE dup = tt_handle_alloc_counted(f.get(), granted, false, true);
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
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(target_part, s_target, SIZE_MAX, &perr) ||
        !tt_probe_copy_wstr_err(spare_part, s_spare, SIZE_MAX, &perr)) {
        tt_set_last_error(perr ? perr : ERR_NOACCESS);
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
        tt_set_last_nt_error(st);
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
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(attr_name, name, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (name.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::TryBuf val;
    if (attr_val_len > 0) {
        if (!attr_val) {
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(attr_val, (size_t)attr_val_len)) {
            tt_set_last_error(ERR_NOACCESS);
            return FALSE;
        }
        BYTE chunk[2048];
        for (size_t off = 0; off < (size_t)attr_val_len; ) {
            size_t n = (size_t)attr_val_len - off;
            if (n > sizeof chunk) n = sizeof chunk;
            if (!tt_peek_copy(chunk, (const BYTE *)attr_val + off, n)) {
                tt_set_last_error(ERR_NOACCESS);
                return FALSE;
            }
            if (!val.append(chunk, n)) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            off += n;
        }
    }

    if (!tt_pipe_set_attr(f.get(), attr_type, name, (const uint8_t *)val.data(), val.size())) {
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
    /* Documented (25) */
    TT_X(AddSecureMemoryCacheCallback),
    TT_X(CopyFileTransactedA),
    TT_X(CopyFileTransactedW),
    TT_X(CreateFileMappingNumaA),
    TT_X(CreateSymbolicLinkTransactedA),
    TT_X(CreateSymbolicLinkTransactedW),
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
static bool g_pvc_alive = true;
struct PvcAliveGuard {
    ~PvcAliveGuard() { __atomic_store_n(&g_pvc_alive, false, __ATOMIC_RELEASE); }
};
static PvcAliveGuard g_pvc_alive_guard;
static uintptr_t g_pvc_next_id = 0x50560001u;

struct PvcActiveFrame {
    ULONG_PTR cookie;
    uintptr_t handle_key;
};
static WINAPI void tt_ReleasePackageVirtualizationContext(HANDLE context);
struct PvcThreadSlot {
    tt_thread *owner = nullptr;   /* pinned via tt_thread_ref */
    uint64_t serial = 0;
    std::vector<PvcActiveFrame> frames;
    PvcThreadSlot *prev = nullptr, *next = nullptr;
};
static PvcThreadSlot *g_pvc_slots_head = nullptr;   /* protected by g_pvc_lock */
static void pvc_drain_hook(void);
TT_RETIRE_DRAIN_HOOK(g_pvc_drain_hook, pvc_drain_hook)

static void pvc_destroy_slot(PvcThreadSlot *s)
{
    if (!s) return;
    if (__atomic_load_n(&g_pvc_alive, __ATOMIC_ACQUIRE)) {
        while (!s->frames.empty()) {
            uintptr_t key = s->frames.back().handle_key;
            s->frames.pop_back();
            tt_ReleasePackageVirtualizationContext((HANDLE)key);
        }
    }
    tt_thread *ow = s->owner;
    s->owner = nullptr;
    delete s;
    if (ow) tt_thread_unref(ow);
}
static void pvc_repush_slots(void *p)
{
    auto *rem = static_cast<PvcThreadSlot *>(p);
    if (!rem) return;
    {
        tt::PlainLock l(g_pvc_lock);
        while (rem) {
            PvcThreadSlot *s = rem;
            rem = s->next;
            s->prev = nullptr;
            s->next = g_pvc_slots_head;
            if (g_pvc_slots_head) g_pvc_slots_head->prev = s;
            g_pvc_slots_head = s;
        }
    }
    tt_retire_drain_mark(&g_pvc_drain_hook);
}
/* 100% host-only drain hook: releases active PkgVirtCtx stacks of finished/terminated threads. */
static void pvc_drain_hook(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_pvc_slots_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(!__atomic_load_n(&g_pvc_alive, __ATOMIC_ACQUIRE), 0)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_pvc_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, pvc_repush_slots, /*at_end=*/true);
    PvcThreadSlot *dead = nullptr;
    bool any_live = false;
    {
        tt::SysvScopedLock l(g_pvc_lock);
        for (PvcThreadSlot *s = g_pvc_slots_head; s; ) {
            PvcThreadSlot *nx = s->next;
            if (s->owner && __atomic_load_n(&s->owner->finished, __ATOMIC_ACQUIRE) != 0) {
                if (s->prev) s->prev->next = s->next; else g_pvc_slots_head = s->next;
                if (s->next) s->next->prev = s->prev;
                s->prev = nullptr;
                s->next = dead;
                dead = s;
            }
            s = nx;
        }
        any_live = (g_pvc_slots_head != nullptr);
        repush.held(dead);
    }
    while (dead) {
        PvcThreadSlot *s = dead;
        if (__atomic_load_n(&g_pvc_alive, __ATOMIC_ACQUIRE)) {
            while (!s->frames.empty()) {
                uintptr_t key;
                {
                    tt::NoStop ns;
                    key = s->frames.back().handle_key;
                    s->frames.pop_back();
                }
                tt_ReleasePackageVirtualizationContext((HANDLE)key);
            }
        }
        {
            tt::NoStop ns;
            dead = s->next;
            repush.held(dead);
            s->next = nullptr;
        }
        pvc_destroy_slot(s);
    }
    repush.end();
    if (any_live) tt_retire_drain_mark(&g_pvc_drain_hook);
}
struct PvcStack {
    uint64_t serial = 0;
    PvcThreadSlot *slot = nullptr;
    ~PvcStack() {
        if (!slot || !__atomic_load_n(&g_pvc_alive, __ATOMIC_ACQUIRE)) return;
        PvcThreadSlot *target = slot;
        slot = nullptr;
        PvcThreadSlot *found = nullptr;
        {
            tt::SysvScopedLock l(g_pvc_lock);
            for (PvcThreadSlot *s = g_pvc_slots_head; s; s = s->next) {
                if (s == target && s->serial == serial) {
                    if (s->prev) s->prev->next = s->next; else g_pvc_slots_head = s->next;
                    if (s->next) s->next->prev = s->prev;
                    s->prev = s->next = nullptr;
                    found = s;
                    break;
                }
            }
        }
        pvc_destroy_slot(found);
    }
};
static thread_local PvcStack g_pvc_stack;
static thread_local ULONG_PTR g_pvc_next_cookie = 1;

static bool pvc_read_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

static WINAPI HRESULT tt_CreatePackageVirtualizationContext(const WCHAR *packageFamilyName, HANDLE *context)
{
    if (!context || !tt_mem_writable(context, sizeof(*context))) return (HRESULT)0x80070057; /* E_INVALIDARG */
    if (!tt_poke(context, (HANDLE)nullptr)) return (HRESULT)0x80070057;
    std::u16string fam;
    if (!pvc_read_wstr(packageFamilyName, fam) || fam.empty()) return (HRESULT)0x80070057;
    PkgVirtCtx *ctx = new (std::nothrow) PkgVirtCtx{ std::move(fam), 1 };
    if (!ctx) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    uintptr_t key = 0;
    {
        tt::SysvScopedLock l(g_pvc_lock);
        if (!tt::try_hash_insert_probe(g_pvc_map)) { delete ctx; return (HRESULT)0x8007000E; }
        key = g_pvc_next_id;
        g_pvc_next_id += 4;
        if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
        g_pvc_map[key] = ctx;
    }
    if (!tt_poke(context, (HANDLE)key)) {
        tt_ReleasePackageVirtualizationContext((HANDLE)key);
        return (HRESULT)0x80070057;
    }
    return 0;
}

static WINAPI HRESULT tt_DuplicatePackageVirtualizationContext(HANDLE sourceContext, HANDLE *destContext)
{
    if (!destContext || !tt_mem_writable(destContext, sizeof(*destContext))) return (HRESULT)0x80070057;
    if (!tt_poke(destContext, (HANDLE)nullptr)) return (HRESULT)0x80070057;
    if (!sourceContext) return (HRESULT)0x80070006; /* E_HANDLE */
    uintptr_t key = 0;
    {
        tt::SysvScopedLock l(g_pvc_lock);
        auto it = g_pvc_map.find((uintptr_t)sourceContext);
        if (it == g_pvc_map.end()) return (HRESULT)0x80070006;
        if (!tt::try_hash_insert_probe(g_pvc_map)) return (HRESULT)0x8007000E;
        PkgVirtCtx *ctx = it->second;
        __atomic_add_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL);
        key = g_pvc_next_id;
        g_pvc_next_id += 4;
        if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
        g_pvc_map[key] = ctx;
    }
    if (!tt_poke(destContext, (HANDLE)key)) {
        tt_ReleasePackageVirtualizationContext((HANDLE)key);
        return (HRESULT)0x80070057;
    }
    return 0;
}

static WINAPI void tt_ReleasePackageVirtualizationContext(HANDLE context)
{
    if (!context) return;
    PkgVirtCtx *to_del = nullptr;
    {
        tt::ScopedLock l(g_pvc_lock);
        auto it = g_pvc_map.find((uintptr_t)context);
        if (it != g_pvc_map.end()) {
            PkgVirtCtx *ctx = it->second;
            g_pvc_map.erase(it);
            if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) to_del = ctx;
        }
    }
    delete to_del;
}

static WINAPI HRESULT tt_ActivatePackageVirtualizationContext(HANDLE context, ULONG_PTR *cookie)
{
    pvc_drain_hook();
    if (!cookie || !tt_mem_writable(cookie, sizeof(*cookie))) return (HRESULT)0x80070057;
    if (!tt_poke(cookie, (ULONG_PTR)0)) return (HRESULT)0x80070057;
    if (!context) return (HRESULT)0x80070006;
    PvcThreadSlot *slot = g_pvc_stack.slot;
    bool new_slot = false;
    if (!slot) {
        slot = new (std::nothrow) PvcThreadSlot();
        if (!slot) return (HRESULT)0x8007000E;
        new_slot = true;
    }
    uintptr_t key = 0;
    ULONG_PTR c = g_pvc_next_cookie++;
    if (!c) c = g_pvc_next_cookie++;
    tt_thread *me = new_slot && tt_thread_has_teb() ? tt_current() : nullptr;
    uint64_t ser = me ? me->serial : ((uint64_t)(uintptr_t)pthread_self() | (1ull << 63));
    {
        tt::SysvScopedLock l(g_pvc_lock);
        auto it = g_pvc_map.find((uintptr_t)context);
        if (it == g_pvc_map.end()) {
            if (new_slot) delete slot;
            return (HRESULT)0x80070006;
        }
        if (!tt::try_vec_grow(slot->frames, slot->frames.size() + 1u) ||
            !tt::try_hash_insert_probe(g_pvc_map)) {
            if (new_slot) delete slot;
            return (HRESULT)0x8007000E;
        }
        __atomic_add_fetch(&it->second->refs, 1, __ATOMIC_ACQ_REL);
        key = g_pvc_next_id;
        g_pvc_next_id += 4;
        if (!g_pvc_next_id) g_pvc_next_id = 0x50560001u;
        g_pvc_map[key] = it->second;
        slot->frames.push_back({ c, key });
        if (new_slot) {
            if (me) tt_thread_ref(me);
            slot->owner = me;
            slot->serial = ser;
            slot->next = g_pvc_slots_head;
            if (g_pvc_slots_head) g_pvc_slots_head->prev = slot;
            g_pvc_slots_head = slot;
            g_pvc_stack.serial = ser;
            g_pvc_stack.slot = slot;
        }
    }
    if (new_slot && me) tt_retire_drain_mark(&g_pvc_drain_hook);
    if (!tt_poke(cookie, c)) {
        tt_thread *ow = nullptr;
        PvcThreadSlot *del_slot = nullptr;
        PkgVirtCtx *to_del = nullptr;
        {
            tt::SysvScopedLock l(g_pvc_lock);
            slot->frames.pop_back();
            if (slot->frames.empty()) {
                g_pvc_stack.slot = nullptr;
                if (slot->prev) slot->prev->next = slot->next; else g_pvc_slots_head = slot->next;
                if (slot->next) slot->next->prev = slot->prev;
                slot->prev = slot->next = nullptr;
                ow = slot->owner;
                slot->owner = nullptr;
                del_slot = slot;
            }
            auto it = g_pvc_map.find(key);
            if (it != g_pvc_map.end()) {
                PkgVirtCtx *ctx = it->second;
                g_pvc_map.erase(it);
                if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) to_del = ctx;
            }
        }
        if (ow) tt_thread_unref(ow);
        delete del_slot;
        delete to_del;
        return (HRESULT)0x80070057;
    }
    return 0;
}

static WINAPI void tt_DeactivatePackageVirtualizationContext(ULONG_PTR cookie)
{
    PvcThreadSlot *slot = g_pvc_stack.slot;
    if (!cookie || !slot || slot->frames.empty()) return;
    tt_thread *ow = nullptr;
    PvcThreadSlot *del_slot = nullptr;
    PkgVirtCtx *to_del = nullptr;
    {
        tt::SysvScopedLock l(g_pvc_lock);
        for (auto it = slot->frames.rbegin(); it != slot->frames.rend(); ++it) {
            if (it->cookie == cookie) {
                uintptr_t key = it->handle_key;
                slot->frames.erase(std::next(it).base());
                if (slot->frames.empty()) {
                    g_pvc_stack.slot = nullptr;
                    if (slot->prev) slot->prev->next = slot->next; else g_pvc_slots_head = slot->next;
                    if (slot->next) slot->next->prev = slot->prev;
                    slot->prev = slot->next = nullptr;
                    ow = slot->owner;
                    slot->owner = nullptr;
                    del_slot = slot;
                }
                auto mit = g_pvc_map.find(key);
                if (mit != g_pvc_map.end()) {
                    PkgVirtCtx *ctx = mit->second;
                    g_pvc_map.erase(mit);
                    if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) to_del = ctx;
                }
                break;
            }
        }
    }
    if (ow) tt_thread_unref(ow);
    delete del_slot;
    delete to_del;
}

static WINAPI HANDLE tt_GetCurrentPackageVirtualizationContext(void)
{
    PvcThreadSlot *slot = g_pvc_stack.slot;
    if (!slot || slot->frames.empty()) return nullptr;
    return (HANDLE)slot->frames.back().handle_key;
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

/* ---- Job Object IO Rate Control: taken, not enforced, and nobody can read it back (tt_QueryIoRateControlInformationJobObject) ---- */
struct JobIoRateInfo {
    LONGLONG MaxIops;
    LONGLONG MaxBandwidth;
    LONGLONG ReservationIops;
    WCHAR *VolumeName;
    ULONG BaseIoSize;
    ULONG ControlFlags;
};
static_assert(sizeof(JobIoRateInfo) == 40, "JOBOBJECT_IO_RATE_CONTROL_INFORMATION ABI size");

static tt::Ref lookup_job_handle_w705(HANDLE hJob, DWORD *rights)
{
    if (!hJob || tt_is_pseudo_handle(hJob)) return tt::Ref{};
    tt::Ref r = tt_ref_rights(hJob, TT_OBJ_CUSTOM, rights);
    if (!r || r->u.custom.kind != 'J' || !r->u.custom.data) return tt::Ref{};
    return r;
}

static WINAPI DWORD tt_SetIoRateControlInformationJobObject(HANDLE hJob, const void *ioRateControlInfo)
{
    if (!ioRateControlInfo || !tt_mem_readable(ioRateControlInfo, sizeof(JobIoRateInfo))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    DWORD rights;
    tt::Ref job = lookup_job_handle_w705(hJob, &rights);
    if (!job) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if (!tt_rights_any(rights, 0x0002u /* JOB_OBJECT_SET_ATTRIBUTES */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    return 1;
}

/* Windows 11 26100: 0 for a job with and without such limits, both outputs untouched (own-tests wave_1302:95, wave_1344:528, 555) */
static WINAPI DWORD tt_QueryIoRateControlInformationJobObject(HANDLE hJob, const WCHAR *volumeName, void **infoBlocks, ULONG *infoBlockCount)
{
    if (!infoBlocks || !tt_mem_writable(infoBlocks, sizeof(*infoBlocks))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const auto none = [&](DWORD err) -> DWORD {
        *infoBlocks = nullptr;
        if (infoBlockCount && tt_mem_writable(infoBlockCount, sizeof(*infoBlockCount))) *infoBlockCount = 0;
        if (err) tt_set_last_error(err);
        return !err;
    };
    if (!infoBlockCount || !tt_mem_writable(infoBlockCount, sizeof(*infoBlockCount))) return none(ERROR_INVALID_PARAMETER);
    if (std::u16string tmp; volumeName && !pvc_read_wstr(volumeName, tmp)) return none(ERROR_INVALID_PARAMETER);
    if (!hJob) return none(0);
    DWORD rights;
    if (!lookup_job_handle_w705(hJob, &rights)) return none(ERROR_INVALID_HANDLE);
    if (!tt_rights_any(rights, 0x0004u /* JOB_OBJECT_QUERY */)) return none(ERROR_ACCESS_DENIED);
    tt_set_last_error(ERROR_BAD_LENGTH);
    return 0;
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
                                   DWORD dwFlags, void **lpContext)
{
    if (dwFlags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *slot_;
    auto fn = (BOOL (WINAPI *)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **))tt_cached_builtin(&slot_, "kernel32", "BackupRead");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return fn(hFile, lpBuffer, nToRead, lpRead, (dwFlags & 1u) ? TRUE : FALSE, (dwFlags & 2u) ? TRUE : FALSE, lpContext);
}

static WINAPI BOOL tt_BackupWriteEx(HANDLE hFile, BYTE *lpBuffer, DWORD nToWrite, DWORD *lpWritten,
                                    DWORD dwFlags, void **lpContext)
{
    if (dwFlags & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *slot_;
    auto fn = (BOOL (WINAPI *)(HANDLE, BYTE *, DWORD, DWORD *, BOOL, BOOL, void **))tt_cached_builtin(&slot_, "kernel32", "BackupWrite");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return fn(hFile, lpBuffer, nToWrite, lpWritten, (dwFlags & 1u) ? TRUE : FALSE, (dwFlags & 2u) ? TRUE : FALSE, lpContext);
}

static WINAPI DWORD tt_DuplicateEncryptionInfoFileExt(const WCHAR *src, const WCHAR *dst, DWORD disp,
                                                      DWORD attr, const void *sa)
{
    std::u16string s1, s2;
    if (!pvc_read_wstr(src, s1) || !pvc_read_wstr(dst, s2)) return ERROR_INVALID_PARAMETER;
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
    if (!version || !tt_poke(version, (DWORD)0)) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!pvc_read_wstr(file, s) || s.empty()) return ERROR_INVALID_PARAMETER;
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
