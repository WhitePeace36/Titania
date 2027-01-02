/*
 * Topic 542: kernelbase.dll Wave KB-1 — Win10/11 Security, Enclave, CFG/CET,
 * Signing, BadMemory, ProtectedPolicy, DelayLoad, Wow64, ACE & TokenCap exports.
 *
 * Implements all 48 exact KB-1 exports (plan-kernel-waves.md) plus 5 Win10/11
 * API-set closure exports (LoadEnclaveImageA/W, SetProcessValidCallTargetsForMappedView,
 * SetProcessDynamicEHContinuationTargets, SetProcessDynamicEnforcedCetCompatibleRanges)
 * completing api-ms-win-core-processthreads-l1-1-4 (53 exports total).
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/guest_copy.h"
#include "util/guid_hash.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/pe_view.h"
#include "util/sd_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "fingerprint.h"
#include "nt_hook_call.h"
#include "nt_internal.h"

extern WINAPI FARPROC tt_gpa_internal(HMODULE h, LPCSTR name);   /* loader_api.cpp */
extern FARPROC tt_gpa_via_hooked_ldr(HMODULE h, LPCSTR lpProcName, const void *caller, bool *handled);
extern HMODULE tt_gmh_a_internal(LPCSTR name);

#include <algorithm>
#include <atomic>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include "util/random.h"
#include "util/sysv_lock.h"
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern DWORD tt_get_process_affinity_update_mode(void);
extern bool tt_is_wine_name(const char *n);
extern bool tt_wine_name_allowed(const void *caller);
extern bool tt_is_builtin_dll(const char *lname);
extern WINAPI void *tt_builtin_export_hookable(void **slot, const char *dll, const char *name);

extern "C" void *tt_encode_pointer(void *);
extern "C" void *tt_decode_pointer(void *);
extern NTSTATUS tt_create_lowbox_token_ex(HANDLE base_token, bool to_primary, const BYTE *pkg_bytes, size_t pkg_len,
                                          const std::vector<std::pair<std::vector<BYTE>, DWORD>> &cap_in,
                                          HANDLE *out, tt::Ref *hold_out);

namespace {

typedef LONG HRESULT;
typedef HANDLE HKEY;

#ifndef ERROR_INVALID_ADDRESS
#define ERROR_INVALID_ADDRESS 487
#endif
#ifndef ERROR_BAD_EXE_FORMAT
#define ERROR_BAD_EXE_FORMAT 193
#endif
#ifndef ERROR_NO_IMPERSONATION_TOKEN_KB1
#define ERROR_NO_IMPERSONATION_TOKEN_KB1 1309
#endif
#ifndef ERROR_ALLOTTED_SPACE_EXCEEDED_KB1
#define ERROR_ALLOTTED_SPACE_EXCEEDED_KB1 1344
#endif
#ifndef ERROR_RESOURCE_TYPE_NOT_FOUND_KB1
#define ERROR_RESOURCE_TYPE_NOT_FOUND_KB1 1813
#endif
#ifndef ERROR_NOT_FOUND_KB1
#define ERROR_NOT_FOUND_KB1 1168
#endif
#ifndef ERROR_INVALID_ACL_KB1
#define ERROR_INVALID_ACL_KB1 1336
#endif
#ifndef ERROR_INVALID_SID_KB1
#define ERROR_INVALID_SID_KB1 1337
#endif
#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif
#ifndef E_POINTER
#define E_POINTER ((HRESULT)0x80004003)
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG ((HRESULT)0x80070057)
#endif
#ifndef E_ACCESSDENIED
#define E_ACCESSDENIED ((HRESULT)0x80070005)
#endif

constexpr HRESULT HR_FROM_WIN32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

constexpr NTSTATUS ST_OK_KB1               = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION_KB1 = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_PARAM_KB1    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_INVALID_IMAGE_KB1    = (NTSTATUS)0xC000007B;
constexpr NTSTATUS ST_DLL_NOT_FOUND_KB1    = (NTSTATUS)0xC0000135;
constexpr NTSTATUS ST_NOT_IMPLEMENTED_KB1  = (NTSTATUS)0xC0000002;
constexpr DWORD    ST_COMMITMENT_LIMIT_KB1 = 0xC000012Du;

using SaveLastError = tt::KeepLastError;

static bool check_process_handle(HANDLE h, DWORD want_access, DWORD *pid_out, DWORD *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-1) {
        if (pid_out) *pid_out = (DWORD)getpid();
        return true;
    }
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    if (!o) {
        if (err_out) *err_out = ERROR_INVALID_HANDLE;
        return false;
    }
    if (want_access && !tt_rights_any(rights, want_access)) {
        if (err_out) *err_out = ERROR_ACCESS_DENIED;
        return false;
    }
    if (pid_out) *pid_out = o->u.process.pid ? (DWORD)o->u.process.pid : (DWORD)getpid();
    return true;
}

/* Validate a PE image on an open POSIX fd via pread (never modifies fd offset). */
static bool validate_pe_fd(int fd)
{
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 64) return false;
    BYTE dos[64];
    ssize_t r;
    do { r = pread(fd, dos, sizeof dos, 0); } while (r < 0 && errno == EINTR);
    if (r != (ssize_t)sizeof dos) return false;
    if (dos[0] != 'M' || dos[1] != 'Z') return false;
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, dos + 60, 4);
    if (e_lfanew < 64 || (uint64_t)e_lfanew + 26 > (uint64_t)st.st_size) return false;
    BYTE pe[26];
    do { r = pread(fd, pe, sizeof pe, (off_t)e_lfanew); } while (r < 0 && errno == EINTR);
    if (r != (ssize_t)sizeof pe) return false;
    if (pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) return false;
    uint16_t machine = 0, opt_magic = 0;
    memcpy(&machine, pe + 4, 2);
    memcpy(&opt_magic, pe + 24, 2);
    if (machine != 0x8664u && machine != 0x014Cu && machine != 0xAA64u) return false;
    if (opt_magic != 0x010Bu && opt_magic != 0x020Bu) return false;
    return true;
}

/* ============================================================================
 * 1. Enclave APIs (5 exports — all kernelbase-only)
 * ============================================================================ */

static WINAPI void *tt_CreateEnclave(HANDLE hProcess, void *lpAddress, SIZE_T dwSize, SIZE_T dwInitialCommitment,
                                     DWORD flEnclaveType, const void *lpEnclaveInformation, DWORD dwInfoLength,
                                     DWORD *lpEnclaveError)
{
    typedef NTSTATUS (WINAPI *fn_t)(HANDLE, void **, ULONG_PTR, SIZE_T, SIZE_T, ULONG, void *, ULONG, ULONG *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ntdll", "NtCreateEnclave");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return nullptr; }
    tt::GuestScratch<void *> base;
    if (!base) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    *base.get() = lpAddress;
    NTSTATUS st = fn(hProcess, base.get(), 0, dwSize, dwInitialCommitment, flEnclaveType,
                     (void *)lpEnclaveInformation, dwInfoLength, lpEnclaveError);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return nullptr;
    }
    return *base.get();
}

static WINAPI BOOL tt_LoadEnclaveData(HANDLE hProcess, void *lpAddress, const void *lpBuffer, SIZE_T nSize,
                                      DWORD flProtect, const void *lpPageInformation, DWORD dwInfoLength,
                                      SIZE_T *lpNumberOfBytesWritten, DWORD *lpEnclaveError)
{
    typedef NTSTATUS (WINAPI *fn_t)(HANDLE, void *, void *, SIZE_T, ULONG, void *, ULONG, SIZE_T *, ULONG *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ntdll", "NtLoadEnclaveData");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    NTSTATUS st = fn(hProcess, lpAddress, (void *)lpBuffer, nSize, flProtect,
                     (void *)lpPageInformation, dwInfoLength, lpNumberOfBytesWritten, lpEnclaveError);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_InitializeEnclave(HANDLE hProcess, void *lpAddress, const void *lpEnclaveInformation,
                                        DWORD dwInfoLength, DWORD *lpEnclaveError)
{
    typedef NTSTATUS (WINAPI *fn_t)(HANDLE, void *, void *, ULONG, ULONG *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ntdll", "NtInitializeEnclave");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    NTSTATUS st = fn(hProcess, lpAddress, (void *)lpEnclaveInformation, dwInfoLength, lpEnclaveError);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

/* Overflow-safe 64-bit RVA -> pointer helper (prevents 32-bit size_t wraparound on i386). */
static const BYTE *rva_ptr64(const BYTE *base, uint64_t off)
{
    if (off > (uint64_t)UINTPTR_MAX) return nullptr;
    uintptr_t res = 0;
    if (__builtin_add_overflow((uintptr_t)base, (uintptr_t)off, &res)) return nullptr;
    return (const BYTE *)res;
}

static BOOL load_enclave_image_w_impl(void *lpEnclaveAddress, const std::u16string &path)
{
    if (!lpEnclaveAddress || path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_cfw = nullptr, *s_ch = nullptr;
    auto pCreateFileW = (cfw_t)tt_cached_builtin(&s_cfw, "kernel32", "CreateFileW");
    auto pCloseHandle = (ch_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
    if (!pCreateFileW || !pCloseHandle) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    HANDLE hf = pCreateFileW(reinterpret_cast<const WCHAR *>(path.c_str()), 0x80000000u /* GENERIC_READ */, 0x5u /* READ|DELETE */,
                             nullptr, 3u /* OPEN_EXISTING */, 0x80u /* NORMAL */, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        /* Preserve CreateFileW's exact LastError (ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND / ...) */
        return FALSE;
    }
    bool valid_pe = false;
    {
        tt::Ref o = tt::handle(hf, TT_OBJ_FILE);
        if (o && o->u.file.fd >= 0 && !o->u.file.pipe && !o->u.file.sock && !o->u.file.is_dir)
            valid_pe = validate_pe_fd(o->u.file.fd);
    }
    pCloseHandle(hf);
    if (!valid_pe) {
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_LoadEnclaveImageW(void *lpEnclaveAddress, const WCHAR *lpImageName)
{
    if (!lpEnclaveAddress) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string path;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(lpImageName, path, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    return load_enclave_image_w_impl(lpEnclaveAddress, path);
}

static WINAPI BOOL tt_LoadEnclaveImageA(void *lpEnclaveAddress, const char *lpImageName)
{
    if (!lpEnclaveAddress) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string apath;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(lpImageName, apath, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (apath.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR *wpath = tt_acp2w(apath.c_str(), -1);
    if (!wpath) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    /* Copy converted host string without passing a host pointer into guest tt_probe_read_range (M3). */
    size_t wlen = 0;
    while (wpath[wlen]) wlen++;
    std::u16string path;
    if (!tt::try_str_reserve(path, wlen)) {
        free(wpath);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    path.assign((const char16_t *)wpath, wlen);
    free(wpath);
    return load_enclave_image_w_impl(lpEnclaveAddress, path);
}

/* ============================================================================
 * 2. CFG / CET / LongJump & Code Integrity Signing (6 exports)
 * ============================================================================ */

struct CFG_CALL_TARGET_INFO_ {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
};
static_assert(sizeof(CFG_CALL_TARGET_INFO_) == 2 * sizeof(ULONG_PTR), "CFG_CALL_TARGET_INFO size");

struct PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_ {
    ULONG_PTR TargetAddress;
    ULONG_PTR Flags;
};
static_assert(sizeof(PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_) == 2 * sizeof(ULONG_PTR), "PROCESS_DYNAMIC_EH_CONTINUATION_TARGET size");

struct PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_ {
    ULONG_PTR BaseAddress;
    SIZE_T    Size;
    DWORD     Flags;
};
static_assert(sizeof(PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_) == (TT_64 ? 24 : 12), "PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE size");

struct MBI_KB1_ {
    void     *BaseAddress;
    void     *AllocationBase;
    DWORD     AllocationProtect;
#if TT_64
    WORD      PartitionId;
    WORD      _pad0;
#endif
    SIZE_T    RegionSize;
    DWORD     State;
    DWORD     Protect;
    DWORD     Type;
};

static bool vquery_region(const void *addr, MBI_KB1_ *out)
{
    SIZE_T ret = 0;
    return tt_nt_query_virtual_memory_internal((HANDLE)(LONG_PTR)-1, (void *)addr, 0 /* MemoryBasicInformation */,
                                               out, sizeof *out, &ret) >= 0 && ret >= sizeof *out;
}

static BOOL set_valid_call_targets_impl(HANDLE hProcess, void *VirtualAddress, SIZE_T RegionSize,
                                        ULONG NumberOfOffsets, CFG_CALL_TARGET_INFO_ *OffsetInformation)
{
    DWORD pid = 0, perr = 0;
    if (!check_process_handle(hProcess, 0x0008u /* PROCESS_VM_OPERATION */, &pid, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    uintptr_t va = (uintptr_t)VirtualAddress;
    if (!va || RegionSize == 0 || va + RegionSize < va) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pid == (DWORD)getpid()) {
        MBI_KB1_ mbi{};
        if (!vquery_region(VirtualAddress, &mbi) || mbi.State == 0x10000u /* MEM_FREE */) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (NumberOfOffsets == 0) return TRUE;
    if (!OffsetInformation) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t total_bytes = 0;
    if (__builtin_mul_overflow((size_t)NumberOfOffsets, sizeof(CFG_CALL_TARGET_INFO_), &total_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(OffsetInformation, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    /* Copy locally with fallible allocation to avoid TOCTOU double-fetch and std::terminate on OOM */
    auto *items = tt::can_alloc_hw(total_bytes)
        ? static_cast<CFG_CALL_TARGET_INFO_ *>(malloc(total_bytes)) : nullptr;
    if (!items) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::Malloc<CFG_CALL_TARGET_INFO_> guard(items);
    if (!tt_peek_copy(items, OffsetInformation, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    for (ULONG i = 0; i < NumberOfOffsets; i++) {
        if (items[i].Offset >= RegionSize || (items[i].Flags & ~0x1Fu) != 0) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        items[i].Flags |= 0x02u; /* CFG_CALL_TARGET_PROCESSED */
    }
    if (!tt_poke_copy(OffsetInformation, items, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetProcessValidCallTargets(HANDLE hProcess, void *VirtualAddress, SIZE_T RegionSize,
                                                 ULONG NumberOfOffsets, CFG_CALL_TARGET_INFO_ *OffsetInformation)
{
    return set_valid_call_targets_impl(hProcess, VirtualAddress, RegionSize, NumberOfOffsets, OffsetInformation);
}

static WINAPI BOOL tt_SetProcessValidCallTargetsForMappedView(HANDLE Process, void *VirtualAddress, SIZE_T RegionSize,
                                                              ULONG NumberOfOffsets, CFG_CALL_TARGET_INFO_ *OffsetInformation,
                                                              HANDLE Section, uint64_t ExpectedFileOffset)
{
    if (!Section || Section == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::Ref sec = tt::handle(Section, TT_OBJ_MAPPING);
    if (!sec) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if ((ExpectedFileOffset & 0xFFFull) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return set_valid_call_targets_impl(Process, VirtualAddress, RegionSize, NumberOfOffsets, OffsetInformation);
}

struct CetRangeHash {
    size_t operator()(const std::pair<ULONG_PTR, SIZE_T> &k) const noexcept {
        return std::hash<ULONG_PTR>{}(k.first) ^ (std::hash<SIZE_T>{}(k.second) * 0x9e3779b9u);
    }
};
static pthread_mutex_t g_cet_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<ULONG_PTR> g_eh_continuation_targets;
static std::unordered_set<std::pair<ULONG_PTR, SIZE_T>, CetRangeHash> g_cet_enforced_ranges;

template <class S>
static bool try_probe_uset_insert(const S &set, size_t add_count) noexcept
{
    if (!add_count) return true;
    if (add_count == 1u) return tt::try_hash_insert_probe(set);
    size_t next_sz = 0, extra = 0, rehash = 0;
    if (!tt::checked_add(set.size(), add_count, &next_sz) ||
        !tt::checked_mul(add_count - 1u, sizeof(typename S::value_type) + (size_t)64u, &extra) ||
        !tt::checked_mul(std::max<size_t>(next_sz, (size_t)16u), (size_t)3u * sizeof(void *), &rehash) ||
        !tt::checked_add(extra, rehash, &extra))
        return false;
    return tt::try_hash_insert_probe(set, extra);
}

static WINAPI BOOL tt_SetProcessDynamicEHContinuationTargets(HANDLE Process, USHORT NumberOfTargets,
                                                             PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_ *Targets)
{
    DWORD perr = 0;
    if (!check_process_handle(Process, 0x0200u /* PROCESS_SET_INFORMATION */, nullptr, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (NumberOfTargets == 0) return TRUE;
    if (!Targets) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t total_bytes = (size_t)NumberOfTargets * sizeof(PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_);
    if (!tt_probe_write(Targets, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto *items = tt::can_alloc_hw(total_bytes)
        ? static_cast<PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_ *>(malloc(total_bytes)) : nullptr;
    if (!items) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::Malloc<PROCESS_DYNAMIC_EH_CONTINUATION_TARGET_> guard(items);
    if (!tt_peek_copy(items, Targets, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    size_t add_count = 0;
    for (USHORT i = 0; i < NumberOfTargets; i++) {
        if (items[i].TargetAddress == 0 || (items[i].Flags & ~0x3u) != 0) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (items[i].Flags & 0x1u) add_count++;
    }
    {
        tt::SysvScopedLock lk(g_cet_mu);
        if (!try_probe_uset_insert(g_eh_continuation_targets, add_count)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (USHORT i = 0; i < NumberOfTargets; i++) {
            if (items[i].Flags & 0x1u /* DYNAMIC_EH_CONTINUATION_TARGET_ADD */) {
                g_eh_continuation_targets.insert(items[i].TargetAddress);
            } else {
                g_eh_continuation_targets.erase(items[i].TargetAddress);
            }
            items[i].Flags |= 0x2u; /* DYNAMIC_EH_CONTINUATION_TARGET_PROCESSED */
        }
    }
    if (!tt_poke_copy(Targets, items, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetProcessDynamicEnforcedCetCompatibleRanges(HANDLE Process, USHORT NumberOfRanges,
                                                                   PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_ *Ranges)
{
    DWORD perr = 0;
    if (!check_process_handle(Process, 0x0200u /* PROCESS_SET_INFORMATION */, nullptr, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (NumberOfRanges == 0) return TRUE;
    if (!Ranges) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t total_bytes = (size_t)NumberOfRanges * sizeof(PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_);
    if (!tt_probe_write(Ranges, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    auto *items = tt::can_alloc_hw(total_bytes)
        ? static_cast<PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_ *>(malloc(total_bytes)) : nullptr;
    if (!items) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::Malloc<PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_> guard(items);
    if (!tt_peek_copy(items, Ranges, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    size_t add_count = 0;
    for (USHORT i = 0; i < NumberOfRanges; i++) {
        ULONG_PTR base = items[i].BaseAddress;
        SIZE_T sz = items[i].Size;
        if (base == 0 || sz == 0 || base + sz < base || (items[i].Flags & ~0x3u) != 0) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (items[i].Flags & 0x1u) add_count++;
    }
    {
        tt::SysvScopedLock lk(g_cet_mu);
        if (!try_probe_uset_insert(g_cet_enforced_ranges, add_count)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (USHORT i = 0; i < NumberOfRanges; i++) {
            auto key = std::make_pair(items[i].BaseAddress, items[i].Size);
            if (items[i].Flags & 0x1u /* DYNAMIC_ENFORCED_ADDRESS_RANGE_ADD */) {
                g_cet_enforced_ranges.insert(key);
            } else {
                g_cet_enforced_ranges.erase(key);
            }
            items[i].Flags |= 0x2u; /* DYNAMIC_ENFORCED_ADDRESS_RANGE_PROCESSED */
        }
    }
    if (!tt_poke_copy(Ranges, items, total_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GuardCheckLongJumpTarget(void *TargetAddress, DWORD Flags)
{
    if (!TargetAddress || (Flags & ~1u) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    MBI_KB1_ mbi{};
    if (!vquery_region(TargetAddress, &mbi) || mbi.State != 0x1000u /* MEM_COMMIT */) {
        tt_set_last_error(ERROR_INVALID_ADDRESS);
        return FALSE;
    }
    DWORD base_prot = mbi.Protect & 0xFFu;
    if (base_prot == 0x01u /* PAGE_NOACCESS */ || (mbi.Protect & 0x100u /* PAGE_GUARD */)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetCachedSigningLevel(HANDLE File, ULONG *Flags, ULONG *SigningLevel,
                                            BYTE *Thumbprint, ULONG *ThumbprintSize, ULONG *ThumbprintAlgorithm)
{
    /* Win32 takes PULONG SigningLevel (4B), while NtGetCachedSigningLevel takes BYTE* (1B). */
    if (!Flags || !SigningLevel) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(Flags, sizeof *Flags) || !tt_probe_write(SigningLevel, sizeof *SigningLevel)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (Thumbprint && !ThumbprintSize) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ULONG tsz = 0;
    if (ThumbprintSize) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_val(ThumbprintSize, &tsz, &pst) || !tt_probe_write(ThumbprintSize, sizeof tsz)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (Thumbprint && tsz && !tt_probe_write(Thumbprint, tsz)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (ThumbprintAlgorithm && !tt_probe_write(ThumbprintAlgorithm, sizeof *ThumbprintAlgorithm)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    typedef NTSTATUS (WINAPI *fn_t)(HANDLE, ULONG *, BYTE *, BYTE *, ULONG *, ULONG *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ntdll", "NtGetCachedSigningLevel");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    struct gcs_scratch_t { ULONG flags; BYTE level; ULONG tsz; };
    tt::GuestScratch<gcs_scratch_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ULONG *nt_tsz = ThumbprintSize;
    if (!Thumbprint && ThumbprintSize) {
        sc->tsz = 0;
        nt_tsz = &sc->tsz;
    }
    NTSTATUS st = fn(File, &sc->flags, &sc->level, Thumbprint, nt_tsz, ThumbprintAlgorithm);
    if (!Thumbprint && ThumbprintSize && (st == 0 || st == (NTSTATUS)0xC0000023u))
        memcpy(ThumbprintSize, &sc->tsz, sizeof sc->tsz);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    memcpy(Flags, &sc->flags, sizeof sc->flags);
    ULONG sl = sc->level;
    memcpy(SigningLevel, &sl, sizeof sl);
    return TRUE;
}

/* ============================================================================
 * 3. Security ACEs, Token Capability & ELAM (4 exports — all kernelbase-only)
 * ============================================================================ */

struct ACL_KB1_ {
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
};
static_assert(sizeof(ACL_KB1_) == 8, "ACL size");

struct alignas(8) CLAIM_FQBN_KB1_ {
    uint64_t Version;
    WCHAR   *Name;
};
static_assert(sizeof(CLAIM_FQBN_KB1_) == 16, "CLAIM_SECURITY_ATTRIBUTE_FQBN_VALUE ABI size");

struct CLAIM_OCTET_KB1_ {
    void *pValue;
    DWORD ValueLength;
};
static_assert(sizeof(CLAIM_OCTET_KB1_) == (TT_64 ? 16 : 8), "CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE ABI size");

struct CLAIM_ATTR_V1_KB1_ {
    WCHAR *Name;
    WORD   ValueType;
    WORD   Reserved;
    DWORD  Flags;
    DWORD  ValueCount;
    union {
        int64_t         *pInt64;
        uint64_t        *pUint64;
        WCHAR          **ppString;
        CLAIM_FQBN_KB1_ *pFqbn;
        CLAIM_OCTET_KB1_ *pOctetString;
    } Values;
};
static_assert(sizeof(CLAIM_ATTR_V1_KB1_) == (TT_64 ? 32 : 20), "CLAIM_SECURITY_ATTRIBUTE_V1 ABI size");

struct CLAIM_ATTRS_INFO_KB1_ {
    WORD  Version;
    WORD  Reserved;
    DWORD AttributeCount;
    CLAIM_ATTR_V1_KB1_ *pAttributeV1;
};
static_assert(sizeof(CLAIM_ATTRS_INFO_KB1_) == (TT_64 ? 16 : 12), "CLAIM_SECURITY_ATTRIBUTES_INFORMATION ABI size");

/* Safely snapshot & validate an ACL (4-byte alignment enforced) and return its first free offset (M2). */
static bool acl_find_end(ACL_KB1_ *acl, ACL_KB1_ *hdr_out, size_t *end_off_out, DWORD *err_out)
{
    if (!acl) { if (err_out) *err_out = ERROR_INVALID_PARAMETER; return false; }
    ACL_KB1_ hdr{};
    NTSTATUS st = 0;
    if (!tt_probe_read_val(acl, &hdr, &st)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || hdr.AclSize < sizeof(ACL_KB1_) || (hdr.AclSize & 3u) != 0) {
        if (err_out) *err_out = ERROR_INVALID_ACL_KB1;
        return false;
    }
    if (!tt_probe_write(acl, hdr.AclSize)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, hdr.AclSize)) { if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    snap.resize(hdr.AclSize);
    if (!tt_peek_copy(snap.data(), acl, hdr.AclSize)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    const BYTE *base = snap.data();
    size_t off = sizeof(ACL_KB1_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (hdr.AclSize - off < 4u) { if (err_out) *err_out = ERROR_INVALID_ACL_KB1; return false; }
        WORD sz = 0;
        memcpy(&sz, base + off + 2, 2);
        if (sz < 4u || (sz & 3u) != 0 || (size_t)sz > (size_t)hdr.AclSize - off) {
            if (err_out) *err_out = ERROR_INVALID_ACL_KB1;
            return false;
        }
        off += sz;
    }
    *hdr_out = hdr;
    *end_off_out = off;
    return true;
}

static WINAPI BOOL tt_AddScopedPolicyIDAce(ACL_KB1_ *pAcl, DWORD dwAceRevision, DWORD AceFlags,
                                           DWORD AccessMask, void *pSid)
{
    static void *s_fn;
    auto fn = (NTSTATUS (WINAPI *)(ACL_KB1_ *, ULONG, ULONG, DWORD, const void *))
        tt_cached_builtin(&s_fn, "ntdll", "RtlAddScopedPolicyIDAce");
    if (!fn) {
        tt_set_last_error(ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    NTSTATUS st = fn(pAcl, dwAceRevision, AceFlags, AccessMask, pSid);
    if (st < 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static bool append_aligned4_bounded(std::vector<BYTE> &buf, const void *src, size_t len,
                                    size_t max_bytes, DWORD *err_out)
{
    size_t padded = len;
    if (padded & 3u) {
        size_t pad = 4u - (padded & 3u);
        if (!tt::checked_add(padded, pad, &padded)) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
    }
    if (padded > max_bytes - buf.size()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t need = buf.size() + padded;
    if (need > buf.capacity()) {
        size_t cap = buf.capacity() ? buf.capacity() * 2u : 256u;
        if (cap < need) cap = need;
        if (cap > max_bytes) cap = max_bytes;
        if (!tt::try_alloc_probe(cap)) {
            cap = need;
            if (!tt::try_alloc_probe(cap)) {
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
        }
        buf.reserve(cap);
    }
    if (len) {
        size_t pos = buf.size();
        buf.resize(pos + len);
        memcpy(buf.data() + pos, src, len);
    }
    while (buf.size() & 3u) buf.push_back(0);
    return true;
}

static bool append_wstr_aligned4_bounded(std::vector<BYTE> &buf, const std::u16string &s,
                                         size_t max_bytes, DWORD *err_out)
{
    size_t raw_bytes = 0, padded = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &raw_bytes)) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    padded = (raw_bytes + 3u) & ~(size_t)3u;
    if (padded > max_bytes - buf.size()) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t need = buf.size() + padded;
    if (need > buf.capacity()) {
        size_t cap = buf.capacity() ? buf.capacity() * 2u : 256u;
        if (cap < need) cap = need;
        if (cap > max_bytes) cap = max_bytes;
        if (!tt::try_alloc_probe(cap)) {
            cap = need;
            if (!tt::try_alloc_probe(cap)) {
                if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
        }
        buf.reserve(cap);
    }
    size_t pos = buf.size();
    buf.resize(pos + padded, 0);
    if (!s.empty()) memcpy(buf.data() + pos, s.data(), s.size() * sizeof(WCHAR));
    return true;
}

static bool serialize_resource_attr(const CLAIM_ATTRS_INFO_KB1_ *info_ptr, std::vector<BYTE> &rel_out, DWORD *err_out)
{
    /* Genuine Windows 11 16-bit ACE wire limit (AceSize <= 0xFFFF, payload <= 0xFF00). */
    constexpr size_t kMaxAceAttrBytes = 0xFF00u;
    rel_out.clear();
    if (!info_ptr) { if (err_out) *err_out = ERROR_INVALID_PARAMETER; return false; }
    CLAIM_ATTRS_INFO_KB1_ info{};
    NTSTATUS st = 0;
    if (!tt_probe_read_val(info_ptr, &info, &st)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    if (info.Version != 1u || info.Reserved != 0u || info.AttributeCount != 1u || !info.pAttributeV1) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    CLAIM_ATTR_V1_KB1_ attr{};
    if (!tt_probe_read_val(info.pAttributeV1, &attr, &st)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    if (attr.Reserved != 0u || attr.ValueCount == 0u ||
        (attr.Flags & ~(0x3Fu | 0xFFFF0000u)) != 0u) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    /* Header is 16B + 4*ValueCount; must fit within the 16-bit ACE payload limit. */
    size_t offs_sz = 0, hdr_sz = 0;
    if (!tt::checked_mul((size_t)attr.ValueCount, sizeof(DWORD), &offs_sz) ||
        !tt::checked_add((size_t)16u, offs_sz, &hdr_sz) ||
        hdr_sz > kMaxAceAttrBytes) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }

    std::u16string name;
    if (!tt_probe_copy_wstr_err(attr.Name, name, kMaxAceAttrBytes / sizeof(WCHAR), err_out)) return false;
    if (name.empty()) { if (err_out) *err_out = ERROR_INVALID_PARAMETER; return false; }

    if (!tt::try_alloc_probe(hdr_sz)) { if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    rel_out.reserve(hdr_sz);
    rel_out.assign(hdr_sz, 0);

    DWORD name_off = (DWORD)rel_out.size();
    if (!append_wstr_aligned4_bounded(rel_out, name, kMaxAceAttrBytes, err_out)) return false;

    if (!tt::try_alloc_probe(offs_sz)) { if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY; return false; }
    std::vector<DWORD> val_offs;
    val_offs.resize(attr.ValueCount, 0);

    switch (attr.ValueType) {
    case 1u: /* INT64 */
    case 2u: /* UINT64 */
    case 6u: /* BOOLEAN */ {
        size_t bytes = 0;
        if (!attr.Values.pUint64 || !tt::checked_mul((size_t)attr.ValueCount, sizeof(uint64_t), &bytes)) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!tt_probe_read(attr.Values.pUint64, bytes)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
        for (DWORD i = 0; i < attr.ValueCount; i++) {
            uint64_t v = 0;
            if (!tt_peek_copy(&v, attr.Values.pUint64 + i, sizeof(v))) {
                if (err_out) *err_out = ERROR_NOACCESS;
                return false;
            }
            val_offs[i] = (DWORD)rel_out.size();
            if (!append_aligned4_bounded(rel_out, &v, sizeof(v), kMaxAceAttrBytes, err_out)) return false;
        }
        break;
    }
    case 3u: /* STRING */ {
        size_t pbytes = 0;
        if (!attr.Values.ppString || !tt::checked_mul((size_t)attr.ValueCount, sizeof(WCHAR *), &pbytes)) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!tt_probe_read(attr.Values.ppString, pbytes)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
        for (DWORD i = 0; i < attr.ValueCount; i++) {
            WCHAR *sp = nullptr;
            if (!tt_peek_copy(&sp, attr.Values.ppString + i, sizeof(sp))) {
                if (err_out) *err_out = ERROR_NOACCESS;
                return false;
            }
            std::u16string sv;
            if (!tt_probe_copy_wstr_err(sp, sv, (kMaxAceAttrBytes - rel_out.size()) / sizeof(WCHAR), err_out))
                return false;
            val_offs[i] = (DWORD)rel_out.size();
            if (!append_wstr_aligned4_bounded(rel_out, sv, kMaxAceAttrBytes, err_out)) return false;
        }
        break;
    }
    case 4u: /* FQBN */ {
        size_t fbytes = 0;
        if (!attr.Values.pFqbn || !tt::checked_mul((size_t)attr.ValueCount, sizeof(CLAIM_FQBN_KB1_), &fbytes)) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!tt_probe_read(attr.Values.pFqbn, fbytes)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
        for (DWORD i = 0; i < attr.ValueCount; i++) {
            CLAIM_FQBN_KB1_ fv{};
            if (!tt_peek_copy(&fv, attr.Values.pFqbn + i, sizeof(fv))) {
                if (err_out) *err_out = ERROR_NOACCESS;
                return false;
            }
            size_t avail = kMaxAceAttrBytes - rel_out.size();
            if (avail < sizeof(uint64_t) + sizeof(DWORD)) {
                if (err_out) *err_out = ERROR_INVALID_PARAMETER;
                return false;
            }
            std::u16string fn;
            if (!tt_probe_copy_wstr_err(fv.Name, fn, (avail - sizeof(uint64_t) - sizeof(DWORD)) / sizeof(WCHAR), err_out))
                return false;
            /* Relative CLAIM_SECURITY_ATTRIBUTE_FQBN_VALUE: { DWORD64 Version; DWORD NameOffset; } */
            val_offs[i] = (DWORD)rel_out.size();
            DWORD fqbn_name_off = (DWORD)(rel_out.size() + sizeof(uint64_t) + sizeof(DWORD));
            if (!append_aligned4_bounded(rel_out, &fv.Version, sizeof(uint64_t), kMaxAceAttrBytes, err_out)) return false;
            if (!append_aligned4_bounded(rel_out, &fqbn_name_off, sizeof(DWORD), kMaxAceAttrBytes, err_out)) return false;
            if (!append_wstr_aligned4_bounded(rel_out, fn, kMaxAceAttrBytes, err_out)) return false;
        }
        break;
    }
    case 5u:    /* SID */
    case 0x10u: /* OCTET_STRING */ {
        size_t obytes = 0;
        if (!attr.Values.pOctetString || !tt::checked_mul((size_t)attr.ValueCount, sizeof(CLAIM_OCTET_KB1_), &obytes)) {
            if (err_out) *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!tt_probe_read(attr.Values.pOctetString, obytes)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
        for (DWORD i = 0; i < attr.ValueCount; i++) {
            CLAIM_OCTET_KB1_ ov{};
            if (!tt_peek_copy(&ov, attr.Values.pOctetString + i, sizeof(ov))) {
                if (err_out) *err_out = ERROR_NOACCESS;
                return false;
            }
            size_t vlen = ov.ValueLength;
            size_t padded_vlen = 0;
            if (vlen > kMaxAceAttrBytes ||
                !tt::checked_add(vlen, (size_t)3u, &padded_vlen)) {
                if (err_out) *err_out = ERROR_INVALID_PARAMETER;
                return false;
            }
            padded_vlen &= ~(size_t)3u;
            if (sizeof(DWORD) + padded_vlen > kMaxAceAttrBytes - rel_out.size()) {
                if (err_out) *err_out = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (vlen && !tt_probe_read(ov.pValue, vlen)) {
                if (err_out) *err_out = ERROR_NOACCESS;
                return false;
            }
            std::vector<BYTE> data;
            if (vlen) {
                if (!tt::try_alloc_probe(vlen)) {
                    if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
                    return false;
                }
                data.resize(vlen);
                if (!tt_peek_copy(data.data(), ov.pValue, vlen)) {
                    if (err_out) *err_out = ERROR_NOACCESS;
                    return false;
                }
            }
            if (attr.ValueType == 5u && (data.size() < 8u || data[0] != 1u || data[1] > 15u || data.size() != 8u + 4u * (size_t)data[1])) {
                if (err_out) *err_out = ERROR_INVALID_SID_KB1;
                return false;
            }
            val_offs[i] = (DWORD)rel_out.size();
            DWORD dlen = ov.ValueLength;
            if (!append_aligned4_bounded(rel_out, &dlen, sizeof(dlen), kMaxAceAttrBytes, err_out)) return false;
            if (!append_aligned4_bounded(rel_out, data.data(), data.size(), kMaxAceAttrBytes, err_out)) return false;
        }
        break;
    }
    default:
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }

    if (rel_out.size() > kMaxAceAttrBytes) {
        if (err_out) *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    memcpy(rel_out.data() + 0,  &name_off, 4);
    memcpy(rel_out.data() + 4,  &attr.ValueType, 2);
    WORD zero_res = 0;
    memcpy(rel_out.data() + 6,  &zero_res, 2);
    memcpy(rel_out.data() + 8,  &attr.Flags, 4);
    memcpy(rel_out.data() + 12, &attr.ValueCount, 4);
    memcpy(rel_out.data() + 16, val_offs.data(), offs_sz);
    return true;
}

static WINAPI BOOL tt_AddResourceAttributeAce(ACL_KB1_ *pAcl, DWORD dwAceRevision, DWORD AceFlags,
                                              DWORD AccessMask, void *pSid,
                                              const CLAIM_ATTRS_INFO_KB1_ *pAttributeInfo, DWORD *pReturnLength)
{
    if (dwAceRevision < 2u || dwAceRevision > 4u || (AceFlags & ~0x1Fu) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pReturnLength && !tt_probe_write(pReturnLength, sizeof *pReturnLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(pSid, sid_bytes, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    std::vector<BYTE> rel_attr;
    if (!serialize_resource_attr(pAttributeInfo, rel_attr, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    size_t ace_len = 8u + sid_bytes.size() + rel_attr.size();
    if (ace_len > 0xFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ACL_KB1_ hdr{};
    size_t end_off = 0;
    if (!acl_find_end(pAcl, &hdr, &end_off, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    /* M1: pReturnLength receives the total ACL buffer size required/used (end_off + ace_len). */
    size_t total_acl_len = end_off + ace_len;
    if (pReturnLength) {
        DWORD rl = (DWORD)total_acl_len;
        if (!tt_poke_copy(pReturnLength, &rl, sizeof rl)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (hdr.AceCount == 0xFFFFu || total_acl_len > 0xFFFFu) {
        tt_set_last_error(ERROR_ALLOTTED_SPACE_EXCEEDED_KB1);
        return FALSE;
    }
    if (ace_len > (size_t)hdr.AclSize - end_off) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    std::vector<BYTE> ace;
    if (!tt::try_vec_grow(ace, ace_len)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ace.resize(ace_len);
    ace[0] = 0x12u; /* SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE */
    ace[1] = (BYTE)AceFlags;
    WORD wl = (WORD)ace_len;
    memcpy(ace.data() + 2, &wl, 2);
    memcpy(ace.data() + 4, &AccessMask, 4);
    memcpy(ace.data() + 8, sid_bytes.data(), sid_bytes.size());
    memcpy(ace.data() + 8 + sid_bytes.size(), rel_attr.data(), rel_attr.size());
    if (dwAceRevision > hdr.AclRevision) hdr.AclRevision = (BYTE)dwAceRevision;
    hdr.AceCount++;
    if (!tt_poke_copy((BYTE *)pAcl + end_off, ace.data(), ace.size()) ||
        !tt_poke_copy(pAcl, &hdr, sizeof hdr)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CheckTokenCapability(HANDLE TokenHandle, void *CapabilitySidToCheck, BOOL *HasCapability)
{
    if (!HasCapability) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL init_false = FALSE;
    if (!tt_probe_write(HasCapability, sizeof *HasCapability) ||
        !tt_poke_copy(HasCapability, &init_false, sizeof init_false)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(CapabilitySidToCheck, sid_bytes, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    /* Windows capability SIDs live under SECURITY_APP_PACKAGE_AUTHORITY (S-1-15-3-*) */
    bool is_cap_sid = (sid_bytes[1] >= 2 &&
                       sid_bytes[2] == 0 && sid_bytes[3] == 0 && sid_bytes[4] == 0 &&
                       sid_bytes[5] == 0 && sid_bytes[6] == 0 && sid_bytes[7] == 15);
    if (is_cap_sid) {
        DWORD sub0 = 0;
        memcpy(&sub0, sid_bytes.data() + 8, 4);
        if (sub0 != 3u) is_cap_sid = false;
    }
    if (!is_cap_sid) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    static void *s_gti = nullptr;
    auto pGTI = (gti_t)tt_cached_builtin(&s_gti, "advapi32", "GetTokenInformation");
    if (!pGTI) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    DWORD rlen = 0;
    if (TokenHandle) {
        DWORD ttype = 0;
        if (!pGTI(TokenHandle, 8u /* TokenType */, &ttype, sizeof ttype, &rlen)) {
            /* Preserves ERROR_INVALID_HANDLE / ERROR_ACCESS_DENIED */
            return FALSE;
        }
        if (ttype != 2u /* TokenImpersonation */) {
            tt_set_last_error(ERROR_NO_IMPERSONATION_TOKEN_KB1);
            return FALSE;
        }
    }
    DWORD is_ac = 0;
    bool ac_ok = false;
    {
        SaveLastError guard;
        HANDLE eff_tok = TokenHandle ? TokenHandle : (HANDLE)(LONG_PTR)-6 /* GetCurrentThreadEffectiveToken */;
        ac_ok = pGTI(eff_tok, 29u /* TokenIsAppContainer */, &is_ac, sizeof is_ac, &rlen) != 0;
    }
    if (ac_ok && is_ac) {
        typedef BOOL (WINAPI *ctme_t)(HANDLE, const void *, DWORD, BOOL *);
        static void *s_ctme = nullptr;
        auto pCTME = (ctme_t)tt_cached_builtin(&s_ctme, "kernelbase", "CheckTokenMembershipEx");
        if (!pCTME) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        return pCTME(TokenHandle, sid_bytes.data(), 1u /* CTMF_INCLUDE_APPCONTAINER */, HasCapability);
    }
    /* Non-AppContainer desktop tokens hold all capabilities on Windows. */
    BOOL yes = TRUE;
    if (!tt_poke_copy(HasCapability, &yes, sizeof yes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_InstallELAMCertificateInfo(HANDLE ELAMFile)
{
    if (!ELAMFile || ELAMFile == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    DWORD acc = 0;
    tt::Ref o = tt_ref_rights(ELAMFile, TT_OBJ_FILE, &acc);
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock || o->u.file.is_dir) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (acc && !(acc & 0x1u /* FILE_READ_DATA */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!validate_pe_fd(o->u.file.fd)) {
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }
    /* Valid PE image without a MICROSOFTELAMCERTIFICATEINFO driver resource. */
    tt_set_last_error(ERROR_RESOURCE_TYPE_NOT_FOUND_KB1);
    return FALSE;
}

/* ============================================================================
 * 4. Protected Policy & Bad Memory Notification (5 exports — kernelbase-only)
 * ============================================================================ */

struct GuidKey_ {
    uint64_t lo, hi;
    bool operator==(const GuidKey_ &o) const { return lo == o.lo && hi == o.hi; }
};
static pthread_mutex_t g_policy_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<GuidKey_, ULONG_PTR, tt::GuidHash> g_protected_policies;

static bool read_guid_key(const void *p, GuidKey_ *out, DWORD *err_out)
{
    if (!p) { if (err_out) *err_out = ERROR_INVALID_PARAMETER; return false; }
    if (!tt_probe_read(p, 16u)) { if (err_out) *err_out = ERROR_NOACCESS; return false; }
    uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    const BYTE *b = (const BYTE *)p;
    if (!tt_peek_u32(b, &w0) || !tt_peek_u32(b + 4, &w1) ||
        !tt_peek_u32(b + 8, &w2) || !tt_peek_u32(b + 12, &w3)) {
        if (err_out) *err_out = ERROR_NOACCESS;
        return false;
    }
    out->lo = (uint64_t)w0 | ((uint64_t)w1 << 32);
    out->hi = (uint64_t)w2 | ((uint64_t)w3 << 32);
    return true;
}

static WINAPI BOOL tt_SetProtectedPolicy(const void *PolicyGuid, ULONG_PTR PolicyValue, ULONG_PTR *OldPolicyValue)
{
    GuidKey_ key{};
    DWORD err = 0;
    if (!read_guid_key(PolicyGuid, &key, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (OldPolicyValue && !tt_probe_write(OldPolicyValue, sizeof *OldPolicyValue)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ULONG_PTR old_val = 0;
    {
        tt::SysvScopedLock lk(g_policy_mu);
        auto it = g_protected_policies.find(key);
        if (it != g_protected_policies.end()) {
            old_val = it->second;
            it->second = PolicyValue;
        } else {
            if (!tt::try_hash_insert_probe(g_protected_policies)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            g_protected_policies.emplace(key, PolicyValue);
        }
    }
    if (OldPolicyValue && !tt_probe_write_val(OldPolicyValue, old_val)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_QueryProtectedPolicy(const void *PolicyGuid, ULONG_PTR *PolicyValue)
{
    GuidKey_ key{};
    DWORD err = 0;
    if (!read_guid_key(PolicyGuid, &key, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (!PolicyValue) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(PolicyValue, sizeof *PolicyValue)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ULONG_PTR val = 0;
    bool found = false;
    {
        tt::ScopedLock lk(g_policy_mu);
        auto it = g_protected_policies.find(key);
        if (it != g_protected_policies.end()) {
            val = it->second;
            found = true;
        }
    }
    if (!tt_probe_write_val(PolicyValue, val)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!found) {
        tt_set_last_error(ERROR_NOT_FOUND_KB1);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMemoryErrorHandlingCapabilities(ULONG *Capabilities)
{
    if (!Capabilities) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write_val(Capabilities, (ULONG)0)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static pthread_mutex_t g_badmem_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_badmem_next_id = 0x424D0001u;
static std::unordered_map<uintptr_t, void *> g_badmem_regs;

static WINAPI void *tt_RegisterBadMemoryNotification(void *Callback)
{
    if (!Callback) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!tt_probe_read(Callback, 1u)) {
        tt_set_last_error(ERROR_NOACCESS);
        return nullptr;
    }
    tt::SysvScopedLock lk(g_badmem_mu);
    if (!tt::try_hash_insert_probe(g_badmem_regs)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t start = g_badmem_next_id;
    uintptr_t h = 0;
    do {
        uintptr_t cand = g_badmem_next_id++;
        if (cand && g_badmem_regs.find(cand) == g_badmem_regs.end()) { h = cand; break; }
    } while (g_badmem_next_id != start);
    if (!h) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    g_badmem_regs.emplace(h, Callback);
    return (void *)h;
}

static WINAPI BOOL tt_UnregisterBadMemoryNotification(void *RegistrationHandle)
{
    if (!RegistrationHandle) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_badmem_mu);
    auto it = g_badmem_regs.find((uintptr_t)RegistrationHandle);
    if (it == g_badmem_regs.end()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    g_badmem_regs.erase(it);
    return TRUE;
}

/* ============================================================================
 * 5. Delay-Load & Loader APIs (4 exports — all kernelbase-only)
 * ============================================================================ */

static __attribute__((noinline)) WINAPI void *tt_GetProcAddressForCaller(HMODULE hModule, const char *lpProcName,
                                                                         void *CallerAddress)
{
    const void *caller = CallerAddress ? CallerAddress : __builtin_return_address(0);
    if (((uintptr_t)lpProcName >> 16) != 0) {
        char pfx[8] = {};
        if (tt_peek_copy(pfx, lpProcName, 7) && memcmp(pfx, "wglWine", 7) == 0 && !tt_wine_name_allowed(caller)) {
            tt_set_last_error(ERROR_PROC_NOT_FOUND);
            return nullptr;
        }
    }
    bool handled = false;
    FARPROC hr = tt_gpa_via_hooked_ldr(hModule, lpProcName, caller, &handled);
    if (handled) return (void *)hr;

    if (!lpProcName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (((uintptr_t)lpProcName >> 16) != 0) {
        std::string pname;
        DWORD perr = 0;
        if (!tt_probe_copy_astr_err(lpProcName, pname, SIZE_MAX, &perr)) {
            tt_set_last_error(perr);
            return nullptr;
        }
        return (void *)tt_gpa_internal(hModule, pname.c_str());
    }
    return (void *)tt_gpa_internal(hModule, lpProcName);
}

/* Check whether an image mapped with LOAD_LIBRARY_AS_IMAGE_RESOURCE exports proc (without running DllMain). */
static bool image_resource_has_export(HMODULE img_res, bool by_ord, const char *ord_or_name)
{
    const BYTE *base = (const BYTE *)((uintptr_t)img_res & ~(uintptr_t)3);
    const uint8_t *nt_p = tt_pe_probe_nt(base);
    if (!nt_p) return false;
    uint16_t magic = 0;
    constexpr uint16_t want_magic = TT_64 ? 0x020Bu : 0x010Bu;
    if (!tt_peek_u16(nt_p + 24u, &magic) || magic != want_magic) return false;
    uint32_t exp_rva = 0, exp_sz = 0;
    if (!tt_pe_probe_dir(nt_p, 0, &exp_rva, &exp_sz) || !exp_rva || exp_sz < 40u) return false;
    const BYTE *ed_p = rva_ptr64(base, exp_rva);
    if (!ed_p || !tt_probe_read(ed_p, 40u)) return false;
    uint32_t ord_base = 0, num_funcs = 0, num_names = 0, addr_funcs = 0, addr_names = 0, addr_ords = 0;
    memcpy(&ord_base,   ed_p + 16, 4);
    memcpy(&num_funcs,  ed_p + 20, 4);
    memcpy(&num_names,  ed_p + 24, 4);
    memcpy(&addr_funcs, ed_p + 28, 4);
    memcpy(&addr_names, ed_p + 32, 4);
    memcpy(&addr_ords,  ed_p + 36, 4);
    if (!num_funcs || !addr_funcs) return false;
    if (by_ord) {
        uint32_t ord = (uint32_t)(uintptr_t)ord_or_name;
        if (ord < ord_base || ord - ord_base >= num_funcs) return false;
        const BYTE *fp = rva_ptr64(base, (uint64_t)addr_funcs + (uint64_t)(ord - ord_base) * 4ull);
        uint32_t rva = 0;
        NTSTATUS pst = 0;
        return fp && tt_probe_read_val((const uint32_t *)fp, &rva, &pst) && rva != 0;
    }
    if (!num_names || !addr_names || !addr_ords) return false;
    uint32_t capped = std::min<uint32_t>(num_names, 65536u);
    for (uint32_t i = 0; i < capped; i++) {
        const BYTE *np = rva_ptr64(base, (uint64_t)addr_names + (uint64_t)i * 4ull);
        uint32_t nrva = 0;
        NTSTATUS pst = 0;
        if (!np || !tt_probe_read_val((const uint32_t *)np, &nrva, &pst) || !nrva) continue;
        const BYTE *sp = rva_ptr64(base, nrva);
        std::string nm;
        if (!sp || !tt_probe_copy_astr_err((const char *)sp, nm, SIZE_MAX, nullptr)) continue;
        if (nm == ord_or_name) {
            const BYTE *op = rva_ptr64(base, (uint64_t)addr_ords + (uint64_t)i * 2ull);
            uint16_t oi = 0;
            if (!op || !tt_probe_read_val((const uint16_t *)op, &oi, &pst) || oi >= num_funcs) return false;
            const BYTE *fp = rva_ptr64(base, (uint64_t)addr_funcs + (uint64_t)oi * 4ull);
            uint32_t frva = 0;
            return fp && tt_probe_read_val((const uint32_t *)fp, &frva, &pst) && frva != 0;
        }
    }
    return false;
}

static __attribute__((noinline)) WINAPI BOOL tt_QueryOptionalDelayLoadedAPI(HMODULE hParentModule, const char *lpDllName,
                                                                            const char *lpProcName, DWORD Reserved)
{
    if (Reserved != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string dll_name;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(lpDllName, dll_name, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (dll_name.empty() || !lpProcName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string proc_name;
    bool by_ord = (((uintptr_t)lpProcName >> 16) == 0);
    if (!by_ord) {
        if (!tt_probe_copy_astr_err(lpProcName, proc_name, SIZE_MAX, &perr)) {
            tt_set_last_error(perr);
            return FALSE;
        }
        if (proc_name.empty()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (hParentModule) {
        WORD mz = 0;
        NTSTATUS pst = 0;
        if (!tt_probe_read_val((const WORD *)hParentModule, &mz, &pst) || mz != 0x5A4Du) {
            tt_set_last_error(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }
    /* Minor #6: enforce __wine_* / wglWine* caller gating. */
    const void *caller = hParentModule ? (const void *)hParentModule : __builtin_return_address(0);
    if (!by_ord && tt_is_wine_name(proc_name.c_str()) && !tt_wine_name_allowed(caller)) {
        tt_set_last_error(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    typedef HMODULE (WINAPI *llea_t)(const char *, HANDLE, DWORD);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    typedef BOOL (WINAPI *iasi_t)(const char *);
    static void *s_llea = nullptr, *s_fl = nullptr, *s_iasi = nullptr;
    auto pLLE  = (llea_t)tt_cached_builtin(&s_llea, "kernel32", "LoadLibraryExA");
    auto pFL   = (fl_t)tt_cached_builtin(&s_fl, "kernel32", "FreeLibrary");
    auto pIASI = (iasi_t)tt_cached_builtin(&s_iasi, "kernelbase", "IsApiSetImplemented");
    /* 1. Already-loaded module: zero side effects. */
    HMODULE mod = nullptr;
    {
        SaveLastError guard;
        mod = tt_gmh_a_internal(dll_name.c_str());
    }
    if (mod) {
        void *sym = nullptr;
        {
            SaveLastError guard;
            sym = (void *)tt_gpa_internal(mod, by_ord ? lpProcName : proc_name.c_str());
        }
        if (!sym) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return FALSE; }
        return TRUE;
    }
    /* 2. Unloaded builtin or implemented API-set: query builtin table directly (never runs DllMain). */
    std::string lname = dll_name;
    for (char &c : lname) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    std::string bare = lname;
    if (bare.size() > 4 && bare.compare(bare.size() - 4, 4, ".dll") == 0) bare.resize(bare.size() - 4);
    bool is_apiset = (pIASI && (bare.compare(0, 4, "api-") == 0 || bare.compare(0, 4, "ext-") == 0) &&
                      pIASI(bare.c_str()));
    if (is_apiset || tt_is_builtin_dll(lname.c_str()) || tt_is_builtin_dll(bare.c_str())) {
        char ord_buf[16];
        const char *sym_name = proc_name.c_str();
        if (by_ord) {
            snprintf(ord_buf, sizeof ord_buf, "#%u", (unsigned)(uintptr_t)lpProcName);
            sym_name = ord_buf;
        }
        void *sym = tt_builtin_lookup(bare.c_str(), sym_name);
        if (!sym) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return FALSE; }
        return TRUE;
    }
    /* 3. Unloaded on-disk DLL: map with LOAD_LIBRARY_AS_IMAGE_RESOURCE (0x20) so DllMain never runs (Minor #6). */
    HMODULE img = nullptr;
    if (pLLE) {
        SaveLastError guard;
        img = pLLE(dll_name.c_str(), nullptr, 0x20u /* LOAD_LIBRARY_AS_IMAGE_RESOURCE */);
    }
    if (!img) {
        tt_set_last_error(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    bool found = image_resource_has_export(img, by_ord, by_ord ? lpProcName : proc_name.c_str());
    if (pFL) {
        SaveLastError guard;
        pFL(img);
    }
    if (!found) {
        tt_set_last_error(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

struct DELAY_DESC_KB1_ {
    DWORD Attributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
};
static_assert(sizeof(DELAY_DESC_KB1_) == 32, "IMAGE_DELAYLOAD_DESCRIPTOR size");

static WINAPI NTSTATUS tt_ResolveDelayLoadsFromDll(void *ParentBase, const char *TargetDllName, ULONG Flags)
{
    if (Flags != 0 || !ParentBase || !TargetDllName) return ST_INVALID_PARAM_KB1;
    std::string target;
    {
        DWORD perr = 0;
        if (!tt_probe_copy_astr_err(TargetDllName, target, SIZE_MAX, &perr)) {
            if (perr == ERROR_NOACCESS) return ST_ACCESS_VIOLATION_KB1;
            if (perr == ERROR_NOT_ENOUGH_MEMORY) return (NTSTATUS)0xC0000017u;
            return ST_INVALID_PARAM_KB1;
        }
        if (target.empty()) return ST_INVALID_PARAM_KB1;
    }
    bool wildcard = (target == "*");

    SaveLastError guard;
    const BYTE *base = (const BYTE *)ParentBase;
    BYTE dos[64];
    if (!tt_peek_copy(dos, base, sizeof dos)) return ST_ACCESS_VIOLATION_KB1;
    if (dos[0] != 'M' || dos[1] != 'Z') return ST_INVALID_IMAGE_KB1;
    int32_t e_lfanew_s = 0;
    memcpy(&e_lfanew_s, dos + 60, 4);
    if (e_lfanew_s < 64) return ST_INVALID_IMAGE_KB1;
    uint32_t e_lfanew = (uint32_t)e_lfanew_s;

    const BYTE *nt_p = rva_ptr64(base, e_lfanew);
    BYTE nthdr[26];
    if (!nt_p || !tt_peek_copy(nthdr, nt_p, sizeof nthdr)) return ST_ACCESS_VIOLATION_KB1;
    if (nthdr[0] != 'P' || nthdr[1] != 'E' || nthdr[2] != 0 || nthdr[3] != 0) return ST_INVALID_IMAGE_KB1;
    uint16_t magic = 0;
    memcpy(&magic, nthdr + 24, 2);
    /* C1: enforce native PE architecture magic (PE32+ on x64, PE32 on i386). */
    constexpr uint16_t want_magic = TT_64 ? 0x020Bu : 0x010Bu;
    if (magic != want_magic) return ST_INVALID_IMAGE_KB1;
    constexpr size_t dd_off = TT_64 ? (24u + 108u) : (24u + 92u);

    const BYTE *dd_p = rva_ptr64(nt_p, dd_off);
    if (!dd_p || !tt_probe_read(dd_p, 4 + 14 * 8)) return ST_OK_KB1;
    uint32_t num_dd = 0;
    memcpy(&num_dd, dd_p, 4);
    if (num_dd <= 13u) return ST_OK_KB1;
    uint32_t dir_rva = 0, dir_sz = 0;
    memcpy(&dir_rva, dd_p + 4 + 13 * 8, 4);
    memcpy(&dir_sz,  dd_p + 4 + 13 * 8 + 4, 4);
    if (!dir_rva || dir_sz < sizeof(DELAY_DESC_KB1_)) return ST_OK_KB1;

    typedef void *(WINAPI *rdla_t)(void *, const void *, void *, void *, void **, ULONG);
    typedef HMODULE (WINAPI *gmha_t)(const char *);
    static void *s_rdla = nullptr, *s_gmha = nullptr;
    auto pRDLA = (rdla_t)tt_cached_builtin(&s_rdla, "kernelbase", "ResolveDelayLoadedAPI");
    auto pGMH  = (gmha_t)tt_cached_builtin(&s_gmha, "kernel32", "GetModuleHandleA");
    if (!pRDLA) return ST_NOT_IMPLEMENTED_KB1;

    constexpr ULONG_PTR ORD_BIT = (ULONG_PTR)1 << (sizeof(ULONG_PTR) * 8u - 1u);
    bool any_failed = false;
    uint32_t max_descs = std::min<uint32_t>(dir_sz / (uint32_t)sizeof(DELAY_DESC_KB1_), 512u);
    for (uint32_t i = 0; i < max_descs; i++) {
        /* C1: 64-bit arithmetic prevents 32-bit size_t wraparound on i386. */
        const BYTE *dp_raw = rva_ptr64(base, (uint64_t)dir_rva + (uint64_t)i * (uint64_t)sizeof(DELAY_DESC_KB1_));
        if (!dp_raw) return ST_ACCESS_VIOLATION_KB1;
        const DELAY_DESC_KB1_ *dp = (const DELAY_DESC_KB1_ *)dp_raw;
        DELAY_DESC_KB1_ d{};
        NTSTATUS pst = 0;
        if (!tt_probe_read_val(dp, &d, &pst)) return ST_ACCESS_VIOLATION_KB1;
        if (!d.DllNameRVA && !d.ImportAddressTableRVA && !d.ImportNameTableRVA) break;
        if (!(d.Attributes & 1u) || !d.DllNameRVA || !d.ImportAddressTableRVA || !d.ImportNameTableRVA) continue;
        const BYTE *dn_p = rva_ptr64(base, d.DllNameRVA);
        std::string dname;
        {
            DWORD perr = 0;
            if (!dn_p || !tt_probe_copy_astr_err((const char *)dn_p, dname, SIZE_MAX, &perr))
                return perr == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017u : ST_ACCESS_VIOLATION_KB1;
        }
        if (!wildcard && strcasecmp(dname.c_str(), target.c_str()) != 0) continue;

        /* C1: probe ModuleHandleRVA slot writable before ResolveDelayLoadedAPI touches it. */
        const BYTE *slot_p = nullptr;
        if (d.ModuleHandleRVA) {
            slot_p = rva_ptr64(base, d.ModuleHandleRVA);
            if (!slot_p || !tt_probe_write(const_cast<BYTE *>(slot_p), sizeof(HMODULE)))
                return ST_ACCESS_VIOLATION_KB1;
        }
        const BYTE *iat_p = rva_ptr64(base, d.ImportAddressTableRVA);
        const BYTE *int_p = rva_ptr64(base, d.ImportNameTableRVA);
        if (!iat_p || !int_p) return ST_ACCESS_VIOLATION_KB1;
        void **iat = (void **)const_cast<BYTE *>(iat_p);
        for (size_t j = 0; j < 4096u; j++) {
            const BYTE *ep = rva_ptr64(int_p, (uint64_t)j * sizeof(ULONG_PTR));
            ULONG_PTR entry = 0;
            if (!ep || !tt_probe_read_val((const ULONG_PTR *)ep, &entry, &pst)) return ST_ACCESS_VIOLATION_KB1;
            if (entry == 0) break;
            const BYTE *tp = rva_ptr64(iat_p, (uint64_t)j * sizeof(void *));
            if (!tp || !tt_probe_write(const_cast<BYTE *>(tp), sizeof(void *))) return ST_ACCESS_VIOLATION_KB1;
            /* C1: probe IMAGE_IMPORT_BY_NAME string before ResolveDelayLoadedAPI reads it. */
            if (!(entry & ORD_BIT)) {
                const BYTE *name_p = rva_ptr64(base, (uint64_t)(DWORD)entry + 2ull);
                std::string sym_name;
                DWORD perr = 0;
                if (!name_p || !tt_probe_copy_astr_err((const char *)name_p, sym_name, SIZE_MAX, &perr))
                    return perr == ERROR_NOT_ENOUGH_MEMORY ? (NTSTATUS)0xC0000017u : ST_ACCESS_VIOLATION_KB1;
            }
            pRDLA(ParentBase, dp, nullptr, nullptr, iat + j, 0);
        }
        /* Minor #7: detect unloadable target DLL and report STATUS_DLL_NOT_FOUND. */
        HMODULE loaded_mod = nullptr;
        if (slot_p && !tt_peek_copy(&loaded_mod, slot_p, sizeof loaded_mod))
            return ST_ACCESS_VIOLATION_KB1;
        if (!loaded_mod && pGMH) loaded_mod = pGMH(dname.c_str());
        if (!loaded_mod) any_failed = true;
    }
    return any_failed ? ST_DLL_NOT_FOUND_KB1 : ST_OK_KB1;
}

static WINAPI void *tt_DelayLoadFailureHookLookup(const char *pszDllName, const char *pszProcName, void *pReserved)
{
    (void)pReserved;
    if (!pszDllName || !pszProcName) return nullptr;
    std::string dll;
    if (!tt_probe_copy_astr_err(pszDllName, dll, SIZE_MAX, nullptr) || dll.empty()) return nullptr;
    bool by_ord = (((uintptr_t)pszProcName >> 16) == 0);
    std::string proc;
    if (!by_ord) {
        if (!tt_probe_copy_astr_err(pszProcName, proc, SIZE_MAX, nullptr) || proc.empty()) return nullptr;
    }
    typedef void *(WINAPI *dlfh_t)(const char *, const char *);
    static void *s_dlfh = nullptr;
    auto pDLFH = (dlfh_t)tt_cached_builtin(&s_dlfh, "kernelbase", "DelayLoadFailureHook");
    if (!pDLFH) return nullptr;
    return pDLFH(dll.c_str(), by_ord ? pszProcName : proc.c_str());
}

/* ============================================================================
 * 6. Process / Thread / Wow64 / FileIO / System Info (8 exports)
 * ============================================================================ */

static WINAPI BOOL tt_IsProcessCritical(HANDLE hProcess, BOOL *Critical)
{
    if (!Critical) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(Critical, sizeof *Critical)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD perr = 0;
    if (!check_process_handle(hProcess, 0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, nullptr, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    tt::GuestScratch<ULONG> break_on_term;
    if (!break_on_term) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_ntdll_hooked_qip(hProcess, 29 /* ProcessBreakOnTermination */, break_on_term.get(), sizeof(ULONG), nullptr, &st))
        st = tt_nt_query_info_process_internal(hProcess, 29u, break_on_term.get(), sizeof(ULONG), nullptr);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    BOOL res = *break_on_term.get() ? TRUE : FALSE;
    memcpy(Critical, &res, sizeof res);
    return TRUE;
}

static WINAPI BOOL tt_QueryProcessAffinityUpdateMode(HANDLE hProcess, DWORD *lpdwFlags)
{
    if (!lpdwFlags) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(lpdwFlags, sizeof *lpdwFlags)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD perr = 0;
    if (!check_process_handle(hProcess, 0x1400u /* PROCESS_QUERY_(LIMITED_)INFORMATION */, nullptr, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    DWORD mode = tt_get_process_affinity_update_mode();
    memcpy(lpdwFlags, &mode, sizeof mode);
    return TRUE;
}

struct alignas(8) SYS_PROC_CYCLE_TIME_INFO_KB1_ {
    uint64_t CycleTime;
};
static_assert(sizeof(SYS_PROC_CYCLE_TIME_INFO_KB1_) == 8, "SYSTEM_PROCESSOR_CYCLE_TIME_INFORMATION size");

static WINAPI BOOL tt_GetProcessorSystemCycleTime(USHORT Group, SYS_PROC_CYCLE_TIME_INFO_KB1_ *Buffer,
                                                   DWORD *ReturnedLength)
{
    if (!ReturnedLength) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cap = 0;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(ReturnedLength, &cap, &pst) || !tt_probe_write(ReturnedLength, sizeof cap)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (Group != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int n = tt_ncpus();
    if (n < 1) n = 1;
    DWORD need = (DWORD)((size_t)n * sizeof(SYS_PROC_CYCLE_TIME_INFO_KB1_));
    memcpy(ReturnedLength, &need, sizeof need);
    if (!Buffer || cap < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_write(Buffer, need)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    std::vector<tt_cpu_time> c((size_t)n);
    tt_cpu_times(c.data(), n);
    uint64_t mhz = tt_fp::cpu_mhz();
    if (!mhz) mhz = 1000u;
    std::vector<SYS_PROC_CYCLE_TIME_INFO_KB1_> out((size_t)n);
    for (int i = 0; i < n; i++) {
        uint64_t total_100ns = c[(size_t)i].kernel + c[(size_t)i].user;
        out[(size_t)i].CycleTime = (total_100ns / 10u) * mhz + ((total_100ns % 10u) * mhz) / 10u;
    }
    memcpy(Buffer, out.data(), need);
    return TRUE;
}

static WINAPI BOOL tt_SetFileIoOverlappedRange(HANDLE FileHandle, BYTE *OverlappedRangeStart, ULONG Length)
{
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::Ref o = tt::handle(FileHandle, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0 || o->u.file.pipe || o->u.file.sock || o->u.file.is_dir) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!o->u.file.overlapped) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uintptr_t a = (uintptr_t)OverlappedRangeStart;
    if (!a || Length == 0 || a + Length < a) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(OverlappedRangeStart, Length)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_Wow64SuspendThread(HANDLE hThread)
{
    typedef NTSTATUS (WINAPI *fn_t)(HANDLE, ULONG *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "ntdll", "RtlWow64SuspendThread");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return (DWORD)-1; }
    tt::GuestScratch<ULONG> prev;
    if (!prev) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (DWORD)-1; }
    static void *s_hk;
    void *hk = tt_ntdll_hooked(&s_hk, "RtlWow64SuspendThread");   /* a program's hook on it */
    NTSTATUS st;
    if (hk) {
        tt::UnwindUndo prev_undo(prev.heap ? (void *)prev.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        st = tt_hooked_nt(hk, hThread, prev.get());
        prev_undo.end();
    } else {
        st = fn(hThread, prev.get());
    }
    if (st != 0) {
        tt_set_last_nt_error(st);
        return (DWORD)-1;
    }
    return *prev.get();
}

static thread_local USHORT tl_wow64_default_guest_machine = TT_64 ? 0x8664u : 0x014Cu;

static WINAPI USHORT tt_Wow64SetThreadDefaultGuestMachine(USHORT Machine)
{
    if (Machine != 0x014Cu /* I386 */ && Machine != 0x8664u /* AMD64 */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0; /* IMAGE_FILE_MACHINE_UNKNOWN */
    }
    USHORT prev = tl_wow64_default_guest_machine;
    tl_wow64_default_guest_machine = Machine;
    return prev;
}

static WINAPI BOOL tt_SetComputerNameEx2W(int NameType, DWORD Flags, const WCHAR *lpBuffer)
{
    if (Flags != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    typedef BOOL (WINAPI *fn_t)(int, const WCHAR *);
    static void *slot = nullptr;
    auto fn = (fn_t)tt_cached_builtin(&slot, "kernelbase", "SetComputerNameExW");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    return fn(NameType, lpBuffer);
}

static WINAPI void tt_TerminateProcessOnMemoryExhaustion(SIZE_T FailedAllocationSize)
{
    (void)FailedAllocationSize;
    typedef NTSTATUS (WINAPI *tp_t)(HANDLE, NTSTATUS);
    static void *slot = nullptr;
    auto fn = (tp_t)tt_cached_builtin(&slot, "ntdll", "NtTerminateProcess");
    static void *s_hk;
    if (void *hk = tt_ntdll_hooked(&s_hk, "NtTerminateProcess")) tt_hooked_nt(hk, (HANDLE)(LONG_PTR)-1, (NTSTATUS)ST_COMMITMENT_LIMIT_KB1);
    else if (fn) fn((HANDLE)(LONG_PTR)-1, (NTSTATUS)ST_COMMITMENT_LIMIT_KB1);
    _exit((int)(ST_COMMITMENT_LIMIT_KB1 & 0xFFu));
}

/* ============================================================================
 * 8. OS Boot / Manufacturing / CEIP / WTS / Alignment (6 exports)
 * ============================================================================ */

static bool read_hklm_dword(const WCHAR *subkey, const WCHAR *valname, DWORD *out)
{
    SaveLastError guard;
    typedef LONG (WINAPI *ro_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *rq_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HKEY);
    static void *s_ro = nullptr, *s_rq = nullptr, *s_rc = nullptr;
    auto pOpen  = (ro_t)tt_cached_builtin(&s_ro, "advapi32", "RegOpenKeyExW");
    auto pQuery = (rq_t)tt_cached_builtin(&s_rq, "advapi32", "RegQueryValueExW");
    auto pClose = (rc_t)tt_cached_builtin(&s_rc, "advapi32", "RegCloseKey");
    if (!pOpen || !pQuery || !pClose) return false;
    HKEY hk = nullptr;
    if (pOpen((HKEY)(ULONG_PTR)0x80000002u /* HKLM */, subkey, 0, 0x20019u /* KEY_READ */, &hk) != 0 || !hk)
        return false;
    DWORD type = 0, val = 0, sz = sizeof val;
    LONG r = pQuery(hk, valname, nullptr, &type, (BYTE *)&val, &sz);
    pClose(hk);
    if (r == 0 && type == 4u /* REG_DWORD */ && sz == sizeof val) {
        *out = val;
        return true;
    }
    return false;
}

static WINAPI BOOL tt_CeipIsOptedIn(void)
{
    DWORD v = 0;
    if (read_hklm_dword((const WCHAR *)u"SOFTWARE\\Microsoft\\SQMClient\\Windows", (const WCHAR *)u"CEIPEnable", &v))
        return v != 0 ? TRUE : FALSE;
    return FALSE;
}

static WINAPI BOOL tt_GetOsSafeBootMode(DWORD *Flags)
{
    if (!Flags) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(Flags, sizeof *Flags)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    uint8_t sb = 0; /* Normal boot (KUSER_SHARED_DATA.SafeBootMode UCHAR at +0x2EC) */
    if (tt_kuser_page()) tt_probe_peek_copy(&sb, (const void *)(uintptr_t)0x7FFE02ECu, sizeof sb);
    DWORD mode = sb;
    if (!tt_probe_poke_copy(Flags, &mode, sizeof mode)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetOsManufacturingMode(BOOL *pbEnabled)
{
    if (!pbEnabled) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL en = FALSE;
    if (!tt_probe_poke_copy(pbEnabled, &en, sizeof en)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_WTSGetServiceSessionId(void)
{
    return 0u; /* Session 0 is always the Windows services session */
}

static WINAPI BOOLEAN tt_WTSIsServerContainer(void)
{
    return 0; /* Not running inside a Windows Server Container */
}

static WINAPI void tt___misaligned_access(void)
{
    /* x86/x64 handle unaligned memory accesses natively in hardware */
}

/* ============================================================================
 * 9. Developer Mode / Sideloading / SharedLocal Policy (7 exports — HRESULT)
 * ============================================================================ */

static std::atomic<int> g_dev_mode_state{-1};    /* -1: unset (check registry, default 0), 0/1: explicit */
static std::atomic<int> g_sideload_state{-1};    /* -1: unset (check registry, default 1 on Win10 2004+) */

static bool dev_mode_enabled_impl(void)
{
    int st = g_dev_mode_state.load(std::memory_order_acquire);
    if (st >= 0) return st != 0;
    DWORD v = 0;
    if (read_hklm_dword((const WCHAR *)u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock",
                        (const WCHAR *)u"AllowDevelopmentWithoutDevLicense", &v))
        return v != 0;
    return false;
}

static WINAPI HRESULT tt_IsDeveloperModeEnabled(BOOL *isEnabled)
{
    SaveLastError guard;
    if (!isEnabled) return E_INVALIDARG;
    if (!tt_probe_write(isEnabled, sizeof *isEnabled)) return E_POINTER;
    BOOL res = dev_mode_enabled_impl() ? TRUE : FALSE;
    memcpy(isEnabled, &res, sizeof res);
    return S_OK;
}

static WINAPI HRESULT tt_IsDeveloperModePolicyApplied(BOOL *isPolicyApplied)
{
    SaveLastError guard;
    if (!isPolicyApplied) return E_INVALIDARG;
    if (!tt_probe_write(isPolicyApplied, sizeof *isPolicyApplied)) return E_POINTER;
    BOOL res = FALSE;
    memcpy(isPolicyApplied, &res, sizeof res);
    return S_OK;
}

static WINAPI HRESULT tt_SetIsDeveloperModeEnabled(BOOL isEnabled)
{
    g_dev_mode_state.store(isEnabled ? 1 : 0, std::memory_order_release);
    return S_OK;
}

static WINAPI HRESULT tt_IsSideloadingEnabled(BOOL *isEnabled)
{
    SaveLastError guard;
    if (!isEnabled) return E_INVALIDARG;
    if (!tt_probe_write(isEnabled, sizeof *isEnabled)) return E_POINTER;
    int st = g_sideload_state.load(std::memory_order_acquire);
    BOOL res = TRUE; /* Enabled by default on Windows 10 2004+ / Windows 11 */
    if (st >= 0) {
        res = st ? TRUE : FALSE;
    } else {
        DWORD v = 1;
        if (read_hklm_dword((const WCHAR *)u"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock",
                            (const WCHAR *)u"AllowAllTrustedApps", &v))
            res = v ? TRUE : FALSE;
    }
    memcpy(isEnabled, &res, sizeof res);
    return S_OK;
}

static WINAPI HRESULT tt_IsSideloadingPolicyApplied(BOOL *isPolicyApplied)
{
    SaveLastError guard;
    if (!isPolicyApplied) return E_INVALIDARG;
    if (!tt_probe_write(isPolicyApplied, sizeof *isPolicyApplied)) return E_POINTER;
    BOOL res = FALSE;
    memcpy(isPolicyApplied, &res, sizeof res);
    return S_OK;
}

static WINAPI HRESULT tt_SetIsSideloadingEnabled(BOOL isEnabled)
{
    g_sideload_state.store(isEnabled ? 1 : 0, std::memory_order_release);
    return S_OK;
}

static WINAPI HRESULT tt_SharedLocalIsEnabled(BOOL *isEnabled)
{
    SaveLastError guard;
    if (!isEnabled) return E_INVALIDARG;
    if (!tt_probe_write(isEnabled, sizeof *isEnabled)) return E_POINTER;
    BOOL res = FALSE;
    memcpy(isEnabled, &res, sizeof res);
    return S_OK;
}

/* ============================================================================
 * 10. EDP / Group Policy / RSoP / Decrypted Remote Destination (6 exports)
 * ============================================================================ */

static pthread_mutex_t g_edp_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_edp_next_id = 0x45440001u;
static uint64_t g_edp_next_seq = 1u;
struct EdpSub_ { uint64_t seq; void *callback; void *context; };
static std::unordered_map<uintptr_t, EdpSub_> g_edp_subs;

static WINAPI BOOL tt_GetIsEdpEnabled(void)
{
    return FALSE; /* Enterprise Data Protection / WIP is disabled */
}

static WINAPI LONG tt_SubscribeEdpEnabledStateChange(void *callback, void *context, void **subscription)
{
    if (!callback || !subscription) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_read(callback, 1u) || !tt_probe_write(subscription, sizeof *subscription))
        return ERROR_NOACCESS;
    uintptr_t h = 0;
    uint64_t seq = 0;
    {
        tt::SysvScopedLock lk(g_edp_mu);
        if (!tt::try_hash_insert_probe(g_edp_subs)) return ERROR_NOT_ENOUGH_MEMORY;
        uintptr_t start = g_edp_next_id;
        do {
            uintptr_t cand = g_edp_next_id++;
            if (cand && g_edp_subs.find(cand) == g_edp_subs.end()) { h = cand; break; }
        } while (g_edp_next_id != start);
        if (!h) return ERROR_NOT_ENOUGH_MEMORY;
        seq = g_edp_next_seq++;
        g_edp_subs.emplace(h, EdpSub_{ seq, callback, context });
    }
    void *out = (void *)h;
    if (!tt_probe_poke_copy(subscription, &out, sizeof out)) {
        tt::SysvScopedLock lk(g_edp_mu);
        auto it = g_edp_subs.find(h);
        if (it != g_edp_subs.end() && it->second.seq == seq) g_edp_subs.erase(it);
        return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_UnsubscribeEdpEnabledStateChange(void *subscription)
{
    if (!subscription) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_edp_mu);
    auto it = g_edp_subs.find((uintptr_t)subscription);
    if (it == g_edp_subs.end()) return ERROR_INVALID_HANDLE;
    g_edp_subs.erase(it);
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_CheckGroupPolicyEnabled(const WCHAR *pszPolicyName, void *pReserved)
{
    (void)pszPolicyName; (void)pReserved;
    return FALSE;
}

static WINAPI BOOL tt_RsopLoggingEnabledInternal(void)
{
    return FALSE;
}

static WINAPI BOOL tt_CheckAllowDecryptedRemoteDestinationPolicy(void)
{
    return FALSE;
}

} // namespace

bool tt_kernelbase_developer_mode_enabled(void)
{
    return dev_mode_enabled_impl();
}

TT_NT_BRIDGE(Wow64SuspendThread)
TT_NT_BRIDGE(TerminateProcessOnMemoryExhaustion)

TT_EXPORTS("kernelbase", kernelbase_win10_sec,
    /* Enclave (5) */
    TT_X(CreateEnclave),
    TT_X(LoadEnclaveData),
    TT_X(InitializeEnclave),
    TT_X(LoadEnclaveImageA),
    TT_X(LoadEnclaveImageW),
    /* CFG / CET / LongJump / Signing (6) */
    TT_X(SetProcessValidCallTargets),
    TT_X(SetProcessValidCallTargetsForMappedView),
    TT_X(SetProcessDynamicEHContinuationTargets),
    TT_X(SetProcessDynamicEnforcedCetCompatibleRanges),
    TT_X(GuardCheckLongJumpTarget),
    TT_X(GetCachedSigningLevel),
    /* ACE / TokenCap / ELAM (4) */
    TT_X(AddResourceAttributeAce),
    TT_X(AddScopedPolicyIDAce),
    TT_X(CheckTokenCapability),
    TT_X(InstallELAMCertificateInfo),
    /* ProtectedPolicy / BadMemory (5) */
    TT_X(SetProtectedPolicy),
    TT_X(QueryProtectedPolicy),
    TT_X(GetMemoryErrorHandlingCapabilities),
    TT_X(RegisterBadMemoryNotification),
    TT_X(UnregisterBadMemoryNotification),
    /* DelayLoad / Loader (4) */
    TT_X(GetProcAddressForCaller),
    TT_X(QueryOptionalDelayLoadedAPI),
    TT_X(ResolveDelayLoadsFromDll),
    TT_X(DelayLoadFailureHookLookup),
    /* Process / Thread / Wow64 / FileIO / SysInfo (8) */
    TT_X(IsProcessCritical),
    TT_X(QueryProcessAffinityUpdateMode),
    TT_X(GetProcessorSystemCycleTime),
    TT_X(SetFileIoOverlappedRange),
    TT_XNT(Wow64SuspendThread),
    TT_X(Wow64SetThreadDefaultGuestMachine),
    TT_X(SetComputerNameEx2W),
    TT_XNT(TerminateProcessOnMemoryExhaustion),
    /* Remote Pointer Encoding (2) */
    /* OS Boot / Manufacturing / CEIP / WTS / Alignment (6) */
    TT_X(CeipIsOptedIn),
    TT_X(GetOsSafeBootMode),
    TT_X(GetOsManufacturingMode),
    TT_X(WTSGetServiceSessionId),
    TT_X(WTSIsServerContainer),
    TT_X(__misaligned_access),
    /* Developer Mode / Sideloading / SharedLocal (7) */
    TT_X(IsDeveloperModeEnabled),
    TT_X(IsDeveloperModePolicyApplied),
    TT_X(SetIsDeveloperModeEnabled),
    TT_X(IsSideloadingEnabled),
    TT_X(IsSideloadingPolicyApplied),
    TT_X(SetIsSideloadingEnabled),
    TT_X(SharedLocalIsEnabled),
    /* EDP / GroupPolicy / RSoP / DecryptedRemoteDest (6) */
    TT_X(GetIsEdpEnabled),
    TT_X(SubscribeEdpEnabledStateChange),
    TT_X(UnsubscribeEdpEnabledStateChange),
    TT_X(CheckGroupPolicyEnabled),
    TT_X(RsopLoggingEnabledInternal),
    TT_X(CheckAllowDecryptedRemoteDestinationPolicy)
)

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernelbase-only additions (11):
 *   - Enclave (3): CallEnclave, DeleteEnclave, TerminateEnclave
 *   - Memory / NUMA / Partition (6): AllocateUserPhysicalPages2,
 *       GetMemoryNumaClosestInitiatorNode, GetMemoryNumaPerformanceInformation,
 *       OpenDedicatedMemoryPartition, QueryPartitionInformation, VirtualUnlockEx
 *   - Security / Silo / Attestation (2): CreateAppSiloToken,
 *       GetRuntimeAttestationReport
 * ========================================================================== */
namespace {

static WINAPI BOOL tt_CallEnclave(void *lpRoutine, void *lpParameter, BOOL fWaitForThread, void **lpReturnValue)
{
    if (!lpRoutine || !lpReturnValue || !tt_mem_writable(lpReturnValue, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *lpReturnValue = nullptr;
    static void *s_;
    auto fn = (NTSTATUS (WINAPI *)(void *, void *, BOOLEAN, void **))tt_cached_builtin(&s_, "ntdll", "NtCallEnclave");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    NTSTATUS st = fn(lpRoutine, lpParameter, (BOOLEAN)(fWaitForThread != 0), lpReturnValue);
    if (st < 0) {
        tt_set_last_error(st == (NTSTATUS)0xC000000D ? ERROR_INVALID_PARAMETER : ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_TerminateEnclave(void *lpAddress, BOOL fWait)
{
    if (!lpAddress) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *s_;
    auto fn = (NTSTATUS (WINAPI *)(void *, BOOLEAN))tt_cached_builtin(&s_, "ntdll", "NtTerminateEnclave");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    NTSTATUS st = fn(lpAddress, (BOOLEAN)(fWait != 0));
    if (st < 0) {
        tt_set_last_error(st == (NTSTATUS)0xC000000D ? ERROR_INVALID_PARAMETER : ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DeleteEnclave(void *lpAddress)
{
    if (!lpAddress) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    static void *s_;
    auto vf = (BOOL (WINAPI *)(void *, SIZE_T, DWORD))tt_cached_builtin(&s_, "kernel32", "VirtualFree");
    if (!vf) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    return vf(lpAddress, 0, 0x8000 /* MEM_RELEASE */);
}

static WINAPI BOOL tt_AllocateUserPhysicalPages2(HANDLE hProcess, ULONG_PTR *NumberOfPages,
                                                 ULONG_PTR *PageArray, void *ExtendedParameters,
                                                 ULONG ExtendedParameterCount)
{
    if (ExtendedParameterCount && (!ExtendedParameters || !tt_mem_readable(ExtendedParameters, 16))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_;
    auto fn = (BOOL (WINAPI *)(HANDLE, ULONG_PTR *, ULONG_PTR *, DWORD))
        tt_cached_builtin(&s_, "kernel32", "AllocateUserPhysicalPagesNuma");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    return fn(hProcess, NumberOfPages, PageArray, 0xFFFFFFFFu /* NUMA_NO_PREFERRED_NODE */);
}

static WINAPI BOOL tt_VirtualUnlockEx(HANDLE hProcess, void *lpAddress, SIZE_T dwSize)
{
    if (!lpAddress || !dwSize) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (hProcess == (HANDLE)(LONG_PTR)-1 || !hProcess) {
        static void *s_;
        auto fn = (BOOL (WINAPI *)(void *, SIZE_T))tt_cached_builtin(&s_, "kernel32", "VirtualUnlock");
        return fn ? fn(lpAddress, dwSize) : TRUE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetMemoryNumaClosestInitiatorNode(USHORT targetNode, USHORT *initiatorNode)
{
    if (!initiatorNode || !tt_mem_writable(initiatorNode, sizeof(USHORT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (targetNode != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *initiatorNode = 0;
    return TRUE;
}

static WINAPI BOOL tt_GetMemoryNumaPerformanceInformation(ULONG node, void *perfInfo, ULONG *perfInfoSize)
{
    if (!perfInfoSize || !tt_mem_writable(perfInfoSize, sizeof(ULONG))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (node != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    constexpr ULONG kNeed = 32u;
    if (*perfInfoSize < kNeed || !perfInfo) {
        *perfInfoSize = kNeed;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(perfInfo, kNeed)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memset(perfInfo, 0, kNeed);
    *perfInfoSize = kNeed;
    return TRUE;
}

static WINAPI HANDLE tt_OpenDedicatedMemoryPartition(HANDLE hPartition, ULONG64 dedicatedMemoryTypeId,
                                                     DWORD desiredAccess, BOOL inheritHandle)
{
    (void)hPartition; (void)dedicatedMemoryTypeId; (void)desiredAccess; (void)inheritHandle;
    tt_set_last_error(ERROR_NOT_FOUND_KB1);
    return nullptr;
}

static WINAPI BOOL tt_QueryPartitionInformation(HANDLE hPartition, int infoClass, void *info, ULONG infoLen)
{
    ULONG nt_cls;
    if (infoClass == 0 /* MemoryPartitionInfo */) nt_cls = 0;
    else if (infoClass == 1 /* MemoryPartitionDedicatedMemoryInfo */) nt_cls = 10;
    else { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!hPartition) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!info || !infoLen) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef NTSTATUS (WINAPI *mp_t)(HANDLE, HANDLE, ULONG, void *, ULONG);
    static void *s_mp = nullptr;
    auto fn = (mp_t)tt_cached_builtin(&s_mp, "ntdll", "NtManagePartition");
    if (!fn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    NTSTATUS st = fn(hPartition, nullptr, nt_cls, info, infoLen);
    if (st < 0) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_CreateAppSiloToken(HANDLE hBaseToken, const void *appSiloSid, HANDLE *phNewToken)
{
    if (!phNewToken) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(phNewToken, sizeof(HANDLE))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    HANDLE zero_h = nullptr;
    if (!tt_poke_copy(phNewToken, &zero_h, sizeof(HANDLE))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(appSiloSid, sid_bytes, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    /* AppSilo SIDs must be S-1-15-2-* package/app-silo SIDs (excluding S-1-15-2-1/2 well-known built-in SIDs). */
    static const BYTE kAppAuth[6] = { 0, 0, 0, 0, 0, 15 };
    DWORD sub0 = 0, sub1 = 0;
    if (sid_bytes.size() >= 16) {
        memcpy(&sub0, sid_bytes.data() + 8, 4);
        memcpy(&sub1, sid_bytes.data() + 12, 4);
    }
    if (sid_bytes.size() < 16 || sid_bytes[0] != 1 || sid_bytes[1] < 2 ||
        memcmp(sid_bytes.data() + 2, kAppAuth, 6) != 0 || sub0 != 2u ||
        (sid_bytes[1] == 2 && (sub1 == 1u || sub1 == 2u))) {
        tt_set_last_error(ERROR_INVALID_SID_KB1);
        return FALSE;
    }
    if (!hBaseToken) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    HANDLE new_tok = nullptr;
    tt::Ref new_hold;
    std::vector<std::pair<std::vector<BYTE>, DWORD>> empty_caps;
    NTSTATUS st = tt_create_lowbox_token_ex(hBaseToken, true, sid_bytes.data(), sid_bytes.size(), empty_caps, &new_tok, &new_hold);
    if (st != 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    if (!tt_poke_copy(phNewToken, &new_tok, sizeof(HANDLE))) {
        if (new_hold) tt_handle_close_if(new_tok, new_hold.get());
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetRuntimeAttestationReport(const BYTE *nonce, USHORT packageVersion, ULONG64 reportTypesBitmap,
                                                 void *reportBuf, DWORD *reportBufSize)
{
    (void)nonce; (void)packageVersion; (void)reportTypesBitmap; (void)reportBuf;
    if (!reportBufSize || !tt_mem_writable(reportBufSize, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *reportBufSize = 0;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

} // namespace

TT_EXPORTS("kernelbase", kernelbase_win26100_sec,
    TT_X(AllocateUserPhysicalPages2),
    TT_X(CallEnclave),
    TT_X(CreateAppSiloToken),
    TT_X(DeleteEnclave),
    TT_X(GetMemoryNumaClosestInitiatorNode),
    TT_X(GetMemoryNumaPerformanceInformation),
    TT_X(GetRuntimeAttestationReport),
    TT_X(OpenDedicatedMemoryPartition),
    TT_X(QueryPartitionInformation),
    TT_X(TerminateEnclave),
    TT_X(VirtualUnlockEx)
)
