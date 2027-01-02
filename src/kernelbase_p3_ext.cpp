/*
 * P3-1 Core Kernel closure (Part 2A): kernelbase-only and shared kernelbase/kernel32 APIs.
 *
 * Covers:
 *   - AWE physical page pool (AllocateUserPhysicalPages[Numa], FreeUserPhysicalPages, MapUserPhysicalPages)
 *   - Memory / VM / Cache / Heap (VirtualAllocFromApp, VirtualProtectFromApp, OpenFileMappingFromApp,
 *     UnmapViewOfFile2, QueryVirtualMemoryInformation, GetSystemFileCacheSize, SetSystemFileCacheSize,
 *     HeapSummary)
 *   - Auxiliary counter & Time / Timezone (ConvertAuxiliaryCounterToPerformanceCounter,
 *     ConvertPerformanceCounterToAuxiliaryCounter, SetSystemTimeAdjustment, SetTimeZoneInformation,
 *     SystemTimeToTzSpecificLocalTimeEx, TzSpecificLocalTimeToSystemTimeEx, GetDaylightFlag)
 *   - Security / Capability / Signing / ComputerName / Enclave / Display / IoRing / Internal Registry
 *   - Resource enumeration Ex + PE .rsrc updater (EnumResourceTypesExA/W, EnumResourceNamesExA/W,
 *     BeginUpdateResourceA/W, UpdateResourceA/W, EndUpdateResourceA/W)
 *   - NLS / Locale / MUI / Calendar / Internal_Enum* helpers
 *   - Process / Thread / StdHandle / Timers / Strings / RtlIsEcCode / BaseThreadInitThunk
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/try_alloc.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/k32_alloc.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/pe_view.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include "nt_hook_call.h"
#include "codepage.h"
#include "fingerprint.h"
#include "module_lookup.h"
#include "nls.h"
#include "timezones.h"
#include "user.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <map>
#include <mutex>
#include <openssl/sha.h>
#include <pthread.h>
#include <set>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>

extern NTSTATUS tt_nt_awe_allocate(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array);
extern NTSTATUS tt_nt_awe_free(HANDLE process, ULONG_PTR *num_pages, const ULONG_PTR *pfn_array);
extern NTSTATUS tt_nt_awe_map(void *addr, ULONG_PTR num_pages, const ULONG_PTR *pfn_array);
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* VM hook in src/kernel32_vm.cpp: validates [addr, addr+size) is a live MEM_PRIVATE reservation. */
extern bool tt_vm_awe_validate_range(const void *addr, size_t size);
/* Exported to src/kernel32_vm.cpp: clears AWE VA tracking when VirtualFree(MEM_RELEASE) frees a range. */
void tt_awe_on_virtual_free(void *base, size_t size);
/* Exported to src/kernel32_sysinfo.cpp / src/kernel32.cpp: getter hooks for M1 state continuity. */
void tt_get_system_time_adjustment_state(DWORD *adj, BOOL *disabled);
bool tt_get_tz_override(void *tzi_out);
extern bool tt_tz_is_set;   /* kernel32.cpp: g_tz_has_override, read without the lock */
extern void tt_clear_dtz_override(void);
extern bool tt_systemtime_to_ticks(const WORD *f, int64_t *t);
extern bool tt_tz_utc_ticks_to_local_for_year(const void *tz_in, int64_t u, int year, WORD *local_out);

namespace {

typedef LONG HRESULT;
typedef HANDLE HKEY;

#ifndef ERROR_INVALID_ADDRESS
#define ERROR_INVALID_ADDRESS 487
#endif
#ifndef ERROR_WRITE_FAULT
#define ERROR_WRITE_FAULT 29
#endif
#ifndef ERROR_BAD_EXE_FORMAT
#define ERROR_BAD_EXE_FORMAT 193
#endif
#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif

template <class Fn>
static Fn k32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "kernel32", name);
}

/* Process handle validation (M5): verifies handle type, access rights, and (optionally) current PID. */
static bool check_process_handle(HANDLE h, DWORD want_access, bool require_current_pid, DWORD *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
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
    if (require_current_pid && o->u.process.pid != 0 && !tt_process_is_self(o.get())) {
        if (err_out) *err_out = ERROR_NOT_SUPPORTED;
        return false;
    }
    return true;
}

/* ============================================================================
 * 1. AWE Physical Pages (delegates to unified memfd-backed pool in ntdll_vm.cpp)
 * ============================================================================ */

static DWORD awe_nt_to_win32(NTSTATUS st)
{
    switch ((DWORD)st) {
    case 0xC0000005u: /* STATUS_ACCESS_VIOLATION */
    case 0x80000001u: /* STATUS_GUARD_PAGE_VIOLATION */ return ERROR_NOACCESS;
    case 0xC0000008u: /* STATUS_INVALID_HANDLE */
    case 0xC0000024u: /* STATUS_OBJECT_TYPE_MISMATCH */ return ERROR_INVALID_HANDLE;
    case 0xC0000022u: /* STATUS_ACCESS_DENIED */ return ERROR_ACCESS_DENIED;
    case 0xC0000017u: /* STATUS_NO_MEMORY */ return ERROR_NOT_ENOUGH_MEMORY;
    case 0xC00000BBu: /* STATUS_NOT_SUPPORTED */ return ERROR_NOT_SUPPORTED;
    case 0xC0000141u: /* STATUS_INVALID_ADDRESS */ return ERROR_INVALID_ADDRESS;
    default: return ERROR_INVALID_PARAMETER;
    }
}

static WINAPI BOOL tt_AllocateUserPhysicalPages(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    NTSTATUS st = tt_nt_awe_allocate(process, num_pages, pfn_array);
    if (st != 0) {
        tt_set_last_error(awe_nt_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AllocateUserPhysicalPagesNuma(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array, DWORD node)
{
    if (node != (DWORD)-1 && node > 63) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return tt_AllocateUserPhysicalPages(process, num_pages, pfn_array);
}

static WINAPI BOOL tt_FreeUserPhysicalPages(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    NTSTATUS st = tt_nt_awe_free(process, num_pages, pfn_array);
    if (st != 0) {
        tt_set_last_error(awe_nt_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_MapUserPhysicalPages(void *addr, ULONG_PTR num_pages, ULONG_PTR *pfn_array)
{
    NTSTATUS st = tt_nt_awe_map(addr, num_pages, pfn_array);
    if (st != 0) {
        tt_set_last_error(awe_nt_to_win32(st));
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 2. VM / File Mapping / System File Cache / HeapSummary
 * ============================================================================ */

static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static SIZE_T g_cache_min = 1024u * 1024u;
static SIZE_T g_cache_max = 64u * 1024u * 1024u;
static DWORD g_cache_flags = 0;

static WINAPI BOOL tt_GetSystemFileCacheSize(SIZE_T *min_size, SIZE_T *max_size, DWORD *flags)
{
    if (!min_size || !max_size || !flags ||
        !tt_probe_write(min_size, sizeof(*min_size)) ||
        !tt_probe_write(max_size, sizeof(*max_size)) ||
        !tt_probe_write(flags, sizeof(*flags))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SIZE_T min_v, max_v;
    DWORD flags_v;
    {
        tt::SysvScopedLock lk(g_cache_lock);
        min_v = g_cache_min;
        max_v = g_cache_max;
        flags_v = g_cache_flags;
    }
    if (!tt_poke_copy(min_size, &min_v, sizeof(min_v)) ||
        !tt_poke_copy(max_size, &max_v, sizeof(max_v)) ||
        !tt_poke_copy(flags, &flags_v, sizeof(flags_v))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetSystemFileCacheSize(SIZE_T min_size, SIZE_T max_size, DWORD flags)
{
    /* M4: allow FILE_CACHE_MAX_HARD_ENABLE(1)|DISABLE(2)|MIN_HARD_ENABLE(4)|DISABLE(8),
     * reject contradictory ENABLE|DISABLE pairs. */
    if ((flags & ~0xFu) || (flags & 0x3u) == 0x3u || (flags & 0xCu) == 0xCu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (min_size != (SIZE_T)-1 && max_size != (SIZE_T)-1 && min_size > max_size) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_cache_lock);
    if (min_size != (SIZE_T)-1) g_cache_min = min_size;
    if (max_size != (SIZE_T)-1) g_cache_max = max_size;
    g_cache_flags = flags;
    return TRUE;
}

struct HEAP_SUMMARY_ {
    DWORD cb;
    SIZE_T cbAllocated;
    SIZE_T cbCommitted;
    SIZE_T cbReserved;
    SIZE_T cbMaxReserve;
};

extern "C" BOOL tt_heap_summary_internal(HANDLE heap, SIZE_T *allocated, SIZE_T *committed, SIZE_T *reserved);

static WINAPI BOOL tt_HeapSummary(HANDLE heap, DWORD flags, HEAP_SUMMARY_ *summary)
{
    if (flags != 0 || !heap || !summary || !tt_probe_write(summary, sizeof(*summary))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (summary->cb != sizeof(*summary)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SIZE_T allocated = 0, committed = 0, reserved = 0;
    if (!tt_heap_summary_internal(heap, &allocated, &committed, &reserved)) {
        DWORD err = tt_get_last_error();
        tt_set_last_error(err ? err : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    summary->cbAllocated = allocated;
    summary->cbCommitted = committed;
    summary->cbReserved = reserved;
    summary->cbMaxReserve = reserved;
    return TRUE;
}

static WINAPI void *tt_VirtualAllocFromApp(void *addr, SIZE_T size, ULONG type, ULONG prot)
{
    DWORD base_prot = prot & 0xFFu;
    if (base_prot == 0x10u || base_prot == 0x20u || base_prot == 0x40u || base_prot == 0x80u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    static void *s_va;
    auto pVA = k32_fn<void *(WINAPI *)(void *, SIZE_T, DWORD, DWORD)>(&s_va, "VirtualAlloc");
    return pVA ? pVA(addr, size, type, prot) : nullptr;
}

static WINAPI BOOL tt_VirtualProtectFromApp(void *addr, SIZE_T size, ULONG new_prot, ULONG *old_prot)
{
    /* Win11 desktop delegates to NtProtectVirtualMemory (allowing PAGE_EXECUTE_* on non-AppContainer
     * and reporting PAGE_NOACCESS in *old_prot on STATUS_CONFLICTING_ADDRESSES / STATUS_NOT_COMMITTED). */
    static void *s_ntpv;
    auto pNtPV = (NTSTATUS (WINAPI *)(HANDLE, void **, SIZE_T *, ULONG, ULONG *))tt_cached_builtin(&s_ntpv, "ntdll", "NtProtectVirtualMemory");
    if (!pNtPV) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    struct ProtectArgs { void *base; SIZE_T sz; };
    tt::GuestScratch<ProtectArgs> a;
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    a->base = addr;
    a->sz = size;
    static void *s_hk;
    void *hk = tt_ntdll_hooked(&s_hk, "NtProtectVirtualMemory");   /* a program's hook on it */
    NTSTATUS st;
    if (hk) {
        tt::UnwindUndo a_undo(a.heap ? (void *)a.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        st = tt_hooked_nt(hk, (HANDLE)(LONG_PTR)-1, &a->base, &a->sz, new_prot, old_prot);
    } else {
        st = pNtPV((HANDLE)(LONG_PTR)-1, &a->base, &a->sz, new_prot, old_prot);
    }
    if (st < 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static WINAPI HANDLE tt_OpenFileMappingFromApp(ULONG desired_access, BOOL inherit, const WCHAR *name)
{
    std::u16string wname;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(name, wname, SIZE_MAX, &err)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    static void *s_ofm;
    auto pOFM = k32_fn<HANDLE (WINAPI *)(DWORD, BOOL, const WCHAR *)>(&s_ofm, "OpenFileMappingW");
    return pOFM ? pOFM(desired_access, inherit, reinterpret_cast<const WCHAR *>(wname.c_str())) : nullptr;
}

static WINAPI BOOL tt_UnmapViewOfFile2(HANDLE process, void *base, ULONG flags)
{
    DWORD perr = 0;
    if (!check_process_handle(process, 0x0008u /* PROCESS_VM_OPERATION */, true, &perr)) {
        if (perr == ERROR_NOT_SUPPORTED && !(flags & ~0x1u)) {   /* another process; its placeholders are not done */
            static void *s_hk;
            void *hk = tt_ntdll_hooked(&s_hk, "NtUnmapViewOfSection");
            NTSTATUS st = hk ? tt_hooked_nt(hk, process, base) : TT_BUILTIN_FN("ntdll", NtUnmapViewOfSection, NTSTATUS, HANDLE, void *)(process, base);
            if (st) tt_set_last_nt_error(st);
            return !st;
        }
        tt_set_last_error(perr);
        return FALSE;
    }
    if (flags & ~0x3u /* MEM_UNMAP_WITH_TRANSIENT_BOOST | MEM_PRESERVE_PLACEHOLDER */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_uv;
    auto pUV = k32_fn<BOOL (WINAPI *)(const void *, ULONG)>(&s_uv, "UnmapViewOfFileEx");
    return pUV ? pUV(base, flags) : FALSE;
}

struct MEMORY_BASIC_INFORMATION_K32 {
    void *BaseAddress;
    void *AllocationBase;
    DWORD AllocationProtect;
#ifdef __x86_64__
    WORD PartitionId;
    WORD Pad;
#endif
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
};

struct WIN32_MEMORY_REGION_INFORMATION_ {
    void *AllocationBase;
    ULONG AllocationProtect;
    ULONG Flags;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
};

static WINAPI BOOL tt_QueryVirtualMemoryInformation(HANDLE process, const void *addr, DWORD info_class,
                                                    void *info, SIZE_T size, SIZE_T *ret_size)
{
    if (info_class != 0 /* MemoryRegionInfo */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (size < sizeof(WIN32_MEMORY_REGION_INFORMATION_)) {
        if (ret_size && tt_probe_write(ret_size, sizeof(*ret_size))) *ret_size = sizeof(WIN32_MEMORY_REGION_INFORMATION_);
        tt_set_last_error(ERROR_BAD_LENGTH);
        return FALSE;
    }
    DWORD perr = 0;
    if (!check_process_handle(process, 0x0400u /* PROCESS_QUERY_INFORMATION */ | 0x1000u /* LIMITED */, false, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (ret_size && !tt_probe_write(ret_size, sizeof(*ret_size))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!info) {
        if (ret_size) *ret_size = sizeof(WIN32_MEMORY_REGION_INFORMATION_);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_write(info, sizeof(WIN32_MEMORY_REGION_INFORMATION_))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    static void *s_vq;
    auto pVQ = k32_fn<SIZE_T (WINAPI *)(HANDLE, const void *, MEMORY_BASIC_INFORMATION_K32 *, SIZE_T)>(&s_vq, "VirtualQueryEx");
    if (!pVQ) { tt_set_last_error(ERROR_INVALID_ADDRESS); return FALSE; }
    tt::GuestScratch<MEMORY_BASIC_INFORMATION_K32> mbi, sub;
    if (!mbi || !sub) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!pVQ(process, addr, mbi.get(), sizeof(*mbi.get()))) {
        /* Preserve VirtualQueryEx's real error (e.g. ERROR_ACCESS_DENIED, M5). */
        if (!tt_get_last_error()) tt_set_last_error(ERROR_INVALID_ADDRESS);
        return FALSE;
    }
    if (mbi->State == 0x10000u /* MEM_FREE */) {
        tt_set_last_error(ERROR_INVALID_ADDRESS);
        return FALSE;
    }

    SIZE_T total_size = 0, commit_size = 0;
    uintptr_t cur = (uintptr_t)mbi->AllocationBase;
    for (;;) {
        memset(sub.get(), 0, sizeof(*sub.get()));
        if (!pVQ(process, (const void *)cur, sub.get(), sizeof(*sub.get()))) break;
        if (sub->State == 0x10000u || sub->AllocationBase != mbi->AllocationBase || !sub->RegionSize) break;
        if (total_size > SIZE_MAX - sub->RegionSize) break;
        total_size += sub->RegionSize;
        if (sub->State == 0x1000u /* MEM_COMMIT */ && commit_size <= SIZE_MAX - sub->RegionSize)
            commit_size += sub->RegionSize;
        if (cur > UINTPTR_MAX - sub->RegionSize) break;
        cur += sub->RegionSize;
    }
    if (!total_size) {
        total_size = mbi->RegionSize;
        commit_size = (mbi->State == 0x1000u) ? mbi->RegionSize : 0;
    }

    WIN32_MEMORY_REGION_INFORMATION_ out{};
    out.AllocationBase = mbi->AllocationBase;
    out.AllocationProtect = mbi->AllocationProtect;
    out.Flags = (mbi->Type == 0x20000u /* MEM_PRIVATE */) ? 0x1u /* Private */
              : (mbi->Type == 0x40000u /* MEM_MAPPED */)  ? 0x2u /* MappedDataFile */
              : (mbi->Type == 0x1000000u /* MEM_IMAGE */) ? 0x4u /* MappedImage */ : 0u;
    out.RegionSize = total_size;
    out.CommitSize = commit_size;
    memcpy(info, &out, sizeof(out));
    if (ret_size) *ret_size = sizeof(out);
    return TRUE;
}

/* ============================================================================
 * 3. Auxiliary Counters & Time / Timezone
 * ============================================================================ */

static WINAPI HRESULT tt_ConvertAuxiliaryCounterToPerformanceCounter(ULONGLONG aux, ULONGLONG *perf, ULONGLONG *err)
{
    if (!perf || !tt_probe_write(perf, sizeof(*perf))) return (HRESULT)0x80004003; /* E_POINTER */
    if (err && !tt_probe_write(err, sizeof(*err))) return (HRESULT)0x80004003; /* E_POINTER */
    (void)aux;
    return (HRESULT)0x80004001; /* E_NOTIMPL: matches NtConvertBetweenAuxiliaryCounterAndPerformanceCounter */
}

static WINAPI HRESULT tt_ConvertPerformanceCounterToAuxiliaryCounter(ULONGLONG perf, ULONGLONG *aux, ULONGLONG *err)
{
    if (!aux || !tt_probe_write(aux, sizeof(*aux))) return (HRESULT)0x80004003; /* E_POINTER */
    if (err && !tt_probe_write(err, sizeof(*err))) return (HRESULT)0x80004003; /* E_POINTER */
    (void)perf;
    return (HRESULT)0x80004001; /* E_NOTIMPL: matches NtConvertBetweenAuxiliaryCounterAndPerformanceCounter */
}

static pthread_mutex_t g_time_adj_lock = PTHREAD_MUTEX_INITIALIZER;
static DWORD g_time_adj = 156250;
static BOOL g_time_adj_disabled = TRUE;
extern "C" { alignas(8) uint64_t tt_time_adj_packed = 156250ull | (1ull << 32); }
static_assert(alignof(tt_time_adj_packed) >= 8, "tt_time_adj_packed must be 8-byte aligned");

static WINAPI BOOL tt_SetSystemTimeAdjustment(DWORD adjustment, BOOL disable)
{
    if (!disable && adjustment == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_time_adj_lock);
    g_time_adj_disabled = disable ? TRUE : FALSE;
    if (!disable) g_time_adj = adjustment;
    __atomic_store_n(&tt_time_adj_packed, (uint64_t)g_time_adj | ((uint64_t)(uint32_t)g_time_adj_disabled << 32), __ATOMIC_RELEASE);
    return TRUE;
}

struct SYSTEMTIME_K32 { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct TIME_ZONE_INFORMATION_K32 {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME_K32 StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME_K32 DaylightDate;
    LONG DaylightBias;
};
struct DYNAMIC_TIME_ZONE_INFORMATION_K32 {
    TIME_ZONE_INFORMATION_K32 tz;
    WCHAR TimeZoneKeyName[128];
    BYTE DynamicDaylightTimeDisabled;
};

static pthread_mutex_t g_tz_override_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_tz_has_override = false;
static TIME_ZONE_INFORMATION_K32 g_tz_override{};

static WINAPI BOOL tt_SetTimeZoneInformation(const TIME_ZONE_INFORMATION_K32 *tzi)
{
    if (!tzi || !tt_probe_read(tzi, sizeof(*tzi))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TIME_ZONE_INFORMATION_K32 copy = *tzi;
    tt_zone_set(1, &copy);
    return TRUE;
}

static bool resolve_dtzi_for_year(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz, WORD year, TIME_ZONE_INFORMATION_K32 *out)
{
    static void *s_gtzi_y, *s_gtzi;
    auto pForYear = k32_fn<BOOL (WINAPI *)(USHORT, const DYNAMIC_TIME_ZONE_INFORMATION_K32 *, TIME_ZONE_INFORMATION_K32 *)>(&s_gtzi_y, "GetTimeZoneInformationForYear");
    auto pGtzi = k32_fn<DWORD (WINAPI *)(TIME_ZONE_INFORMATION_K32 *)>(&s_gtzi, "GetTimeZoneInformation");
    if (!dtz) {
        if (tt_get_tz_override(out)) return true;
        if (pForYear && pForYear(year, nullptr, out)) return true;
        return pGtzi && pGtzi(out) != (DWORD)-1;
    }
    /* M7: copy caller's dtz locally and NUL-terminate TimeZoneKeyName before passing to GetTimeZoneInformationForYear. */
    DYNAMIC_TIME_ZONE_INFORMATION_K32 local_dtz = *dtz;
    local_dtz.TimeZoneKeyName[127] = 0;
    if (!local_dtz.TimeZoneKeyName[0]) {
        /* Win11 26100: empty TimeZoneKeyName fails when dynamic DST is disabled or no StandardName is set. */
        if (local_dtz.DynamicDaylightTimeDisabled || !local_dtz.tz.StandardName[0]) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return false;
        }
        *out = local_dtz.tz;
        return true;
    }
    if (pForYear) {
        return pForYear(year, &local_dtz, out) != FALSE;
    }
    *out = local_dtz.tz;
    return true;
}

static bool utc_ticks_to_local_for_year(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz, int64_t ticks, WORD year, SYSTEMTIME_K32 *out)
{
    TIME_ZONE_INFORMATION_K32 tz{};
    if (!resolve_dtzi_for_year(dtz, year, &tz)) return false;
    if (!::tt_tz_utc_ticks_to_local_for_year(&tz, ticks, (int)year, &out->wYear)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    return true;
}

static WINAPI BOOL tt_SystemTimeToTzSpecificLocalTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz,
                                                        const SYSTEMTIME_K32 *utc, SYSTEMTIME_K32 *local)
{
    if (!utc || !local || !tt_probe_read(utc, sizeof(*utc)) || !tt_probe_write(local, sizeof(*local))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dtz && !tt_probe_read(dtz, sizeof(*dtz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SYSTEMTIME_K32 utc_snap = *utc;
    int64_t ticks = 0;
    if (!::tt_systemtime_to_ticks(&utc_snap.wYear, &ticks)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WORD year = utc_snap.wYear;
    if (utc_snap.wMonth == 1 && utc_snap.wDay == 1 && year > 1601) --year;
    SYSTEMTIME_K32 res{};
    if (!utc_ticks_to_local_for_year(dtz, ticks, year, &res)) {
        return FALSE;
    }
    if (res.wYear != year && !utc_ticks_to_local_for_year(dtz, ticks, (WORD)(year + 1), &res)) {
        return FALSE;
    }
    *local = res;
    return TRUE;
}

static WINAPI BOOL tt_TzSpecificLocalTimeToSystemTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz,
                                                        const SYSTEMTIME_K32 *local, SYSTEMTIME_K32 *utc)
{
    if (!local || !utc || !tt_probe_read(local, sizeof(*local)) || !tt_probe_write(utc, sizeof(*utc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dtz && !tt_probe_read(dtz, sizeof(*dtz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SYSTEMTIME_K32 local_snap = *local;
    TIME_ZONE_INFORMATION_K32 tz{};
    if (!resolve_dtzi_for_year(dtz, local_snap.wYear, &tz)) {
        return FALSE;
    }
    static void *s_conv;
    auto pConv = k32_fn<BOOL (WINAPI *)(const TIME_ZONE_INFORMATION_K32 *, const SYSTEMTIME_K32 *, SYSTEMTIME_K32 *)>(&s_conv, "TzSpecificLocalTimeToSystemTime");
    return pConv ? pConv(&tz, &local_snap, utc) : FALSE;
}

static WINAPI BOOL tt_GetDaylightFlag(void)
{
    static void *s_gtzi;
    auto pGtzi = k32_fn<DWORD (WINAPI *)(TIME_ZONE_INFORMATION_K32 *)>(&s_gtzi, "GetTimeZoneInformation");
    TIME_ZONE_INFORMATION_K32 tz{};
    if (!pGtzi) return FALSE;
    return pGtzi(&tz) == 2u /* TIME_ZONE_ID_DAYLIGHT */ ? TRUE : FALSE;
}

/* ============================================================================
 * 4. Security / Capability SIDs / Signing / Enclave / Display / IoRing / ComputerName / Registry
 * ============================================================================ */

struct SID_RAW {
    BYTE Revision;
    BYTE SubAuthorityCount;
    BYTE IdentifierAuthority[6];
    DWORD SubAuthority[12];
};

static size_t sid_byte_len(BYTE count) { return 8u + (size_t)count * 4u; }

static void *local_alloc_zero(SIZE_T n) { return tt_LocalAlloc(0x40u /* LMEM_FIXED | LMEM_ZEROINIT */, n); }

static void local_free_ptr(void *p) { if (p) tt_LocalFree(p); }

static WINAPI BOOL tt_DeriveCapabilitySidsFromName(const WCHAR *cap_name, void ***cap_group_sids,
                                                   DWORD *cap_group_sid_count, void ***cap_sids,
                                                   DWORD *cap_sid_count)
{
    if (!cap_group_sids || !cap_group_sid_count || !cap_sids || !cap_sid_count ||
        !tt_probe_write(cap_group_sids, sizeof(*cap_group_sids)) ||
        !tt_probe_write(cap_group_sid_count, sizeof(*cap_group_sid_count)) ||
        !tt_probe_write(cap_sids, sizeof(*cap_sids)) ||
        !tt_probe_write(cap_sid_count, sizeof(*cap_sid_count))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Win11 26100: NULL/empty CapName succeeds via RtlInitUnicodeString (0-byte SHA-256) preserving LastError. */
    std::u16string wcap;
    if (cap_name) {
        DWORD perr = 0;
        if (!tt_probe_copy_wstr_err(cap_name, wcap, SIZE_MAX, &perr)) {
            tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    /* Uppercase UTF-16LE for deterministic Windows capability SHA-256 derivation. */
    size_t upper_bytes = 0;
    std::vector<uint8_t> upper_le;
    if (__builtin_mul_overflow(wcap.size(), (size_t)2u, &upper_bytes) ||
        !tt::try_vec_grow(upper_le, upper_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    upper_le.resize(upper_bytes);
    std::string ascii_lower;
    bool all_ascii = wcap.size() <= 32u;
    for (size_t i = 0; i < wcap.size(); i++) {
        WCHAR ch = (WCHAR)wcap[i];
        WCHAR up = (ch >= 'a' && ch <= 'z') ? (WCHAR)(ch - 32) : ch;
        upper_le[i * 2] = (uint8_t)(up & 0xFFu);
        upper_le[i * 2 + 1] = (uint8_t)((up >> 8) & 0xFFu);
        if (all_ascii) {
            if (ch < 128) ascii_lower.push_back((char)tolower((unsigned char)ch));
            else all_ascii = false; /* M7: never match legacy ASCII names when non-ASCII chars present */
        }
    }

    uint8_t digest[SHA256_DIGEST_LENGTH];
    const uint8_t empty_byte = 0;
    SHA256(upper_le.empty() ? &empty_byte : upper_le.data(), upper_le.size(), digest);
    DWORD r[8];
    for (int i = 0; i < 8; i++) {
        r[i] = (DWORD)digest[i * 4] | ((DWORD)digest[i * 4 + 1] << 8) |
               ((DWORD)digest[i * 4 + 2] << 16) | ((DWORD)digest[i * 4 + 3] << 24);
    }

    static const struct { const char *name; DWORD rid; } legacy_caps[] = {
        { "internetclient", 1 }, { "internetclientserver", 2 }, { "privatenetworkclientserver", 3 },
        { "pictureslibrary", 4 }, { "videoslibrary", 5 }, { "musiclibrary", 6 },
        { "documentslibrary", 7 }, { "sharedusercertificates", 8 }, { "enterpriseauthentication", 9 },
        { "removablestorage", 10 }, { "appointments", 11 }, { "contacts", 12 },
    };
    DWORD legacy_rid = 0;
    if (all_ascii) {
        for (const auto &lc : legacy_caps) {
            if (ascii_lower == lc.name) { legacy_rid = lc.rid; break; }
        }
    }

    SID_RAW grp{};
    grp.Revision = 1;
    grp.SubAuthorityCount = 9;
    grp.IdentifierAuthority[5] = 5;
    grp.SubAuthority[0] = 32;
    for (int i = 0; i < 8; i++) grp.SubAuthority[i + 1] = r[i];

    SID_RAW cap{};
    cap.Revision = 1;
    cap.IdentifierAuthority[5] = 15;
    cap.SubAuthority[0] = 3;
    if (legacy_rid) {
        cap.SubAuthorityCount = 2;
        cap.SubAuthority[1] = legacy_rid;
    } else {
        cap.SubAuthorityCount = 10;
        cap.SubAuthority[1] = 1024;
        for (int i = 0; i < 8; i++) cap.SubAuthority[i + 2] = r[i];
    }

    size_t grp_sz = sid_byte_len(grp.SubAuthorityCount);
    size_t cap_sz = sid_byte_len(cap.SubAuthorityCount);

    void **grp_arr = (void **)local_alloc_zero(sizeof(void *));
    void **cap_arr = (void **)local_alloc_zero(sizeof(void *));
    void *grp_sid = local_alloc_zero(grp_sz);
    void *cap_sid = local_alloc_zero(cap_sz);
    if (!grp_arr || !cap_arr || !grp_sid || !cap_sid) {
        local_free_ptr(grp_sid);
        local_free_ptr(cap_sid);
        local_free_ptr(grp_arr);
        local_free_ptr(cap_arr);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    memcpy(grp_sid, &grp, grp_sz);
    memcpy(cap_sid, &cap, cap_sz);
    grp_arr[0] = grp_sid;
    cap_arr[0] = cap_sid;

    DWORD one = 1;
    if (!tt_poke_copy(cap_group_sids, &grp_arr, sizeof grp_arr) ||
        !tt_poke_copy(cap_group_sid_count, &one, sizeof one) ||
        !tt_poke_copy(cap_sids, &cap_arr, sizeof cap_arr) ||
        !tt_poke_copy(cap_sid_count, &one, sizeof one)) {
        local_free_ptr(grp_sid);
        local_free_ptr(cap_sid);
        local_free_ptr(grp_arr);
        local_free_ptr(cap_arr);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetCachedSigningLevel(HANDLE *source_files, ULONG source_count, ULONG flags, HANDLE target_file)
{
    if (flags & ~0x1Fu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (source_count) {
        if ((size_t)source_count > SIZE_MAX / sizeof(HANDLE) || !source_files ||
            !tt_probe_read(source_files, (size_t)source_count * sizeof(HANDLE))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (target_file && target_file != INVALID_HANDLE_VALUE) {
        tt::Ref o = tt::handle(target_file, TT_OBJ_FILE);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_IsEnclaveTypeSupported(DWORD enclave_type)
{
    if (enclave_type == 1u || enclave_type == 2u || enclave_type == 0x10u || enclave_type == 0x11u) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI HRESULT tt_GetIntegratedDisplaySize(double *size_in_inches)
{
    if (!size_in_inches || !tt_probe_write(size_in_inches, sizeof(*size_in_inches)))
        return (HRESULT)0x80070057; /* E_INVALIDARG */
    int n = tt_wl_monitor_count();
    for (int i = 0; i < n; i++) {
        tt_monitor *m = tt_wl_monitor(i);
        if (!m) continue;
        if (!strncasecmp(m->name, "eDP", 3) || !strncasecmp(m->name, "LVDS", 4) || !strncasecmp(m->name, "DSI", 3)) {
            double dpi = 96.0 * (m->scale > 0.1 ? m->scale : 1.0);
            double w = (double)(m->native_w > 0 ? m->native_w : 1920) / dpi;
            double h = (double)(m->native_h > 0 ? m->native_h : 1080) / dpi;
            *size_in_inches = std::sqrt(w * w + h * h);
            return S_OK;
        }
    }
    *size_in_inches = 0.0;
    return (HRESULT)0x80070490; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
}

struct IORING_CAPABILITIES_ {
    DWORD MaxVersion;
    DWORD MaxSubmissionQueueSize;
    DWORD MaxCompletionQueueSize;
    DWORD FeatureFlags;
};

static WINAPI HRESULT tt_QueryIoRingCapabilities(IORING_CAPABILITIES_ *caps)
{
    if (!caps || !tt_probe_write(caps, sizeof(*caps))) return (HRESULT)0x80070057; /* E_INVALIDARG */
    caps->MaxVersion = 3u;
    caps->MaxSubmissionQueueSize = 0x10000u;
    caps->MaxCompletionQueueSize = 0x20000u;
    caps->FeatureFlags = 0u;
    return S_OK;
}

static bool valid_computer_name_str(const std::u16string &s, size_t max_len)
{
    if (s.empty() || s.size() > max_len) return false;
    for (char16_t c : s) {
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|' || c == ' ')
            return false;
    }
    return true;
}

static BOOL set_computer_name_ex_impl(int type, const std::u16string &name)
{
    if (type < 4 || type > 6) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t max_len = (type == 4 /* PhysicalNetBIOS */) ? 15u : 63u;
    if (!valid_computer_name_str(name, max_len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_ropen, *s_rset, *s_rclose;
    auto pOpen = (LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *))tt_cached_builtin(&s_ropen, "advapi32", "RegOpenKeyExW");
    auto pSet = (LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))tt_cached_builtin(&s_rset, "advapi32", "RegSetValueExW");
    auto pClose = (LONG (WINAPI *)(HKEY))tt_cached_builtin(&s_rclose, "advapi32", "RegCloseKey");
    if (pOpen && pSet && pClose) {
        const WCHAR *sub = (type == 4)
            ? (const WCHAR *)u"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName"
            : (const WCHAR *)u"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
        const WCHAR *val = (type == 4) ? (const WCHAR *)u"ComputerName"
                         : (type == 5) ? (const WCHAR *)u"NV Hostname"
                                       : (const WCHAR *)u"NV Domain";
        HKEY hk = nullptr;
        if (pOpen((HKEY)(ULONG_PTR)0x80000002u /* HKLM */, sub, 0, 0x20006u /* KEY_WRITE */, &hk) == 0 && hk) {
            DWORD bytes = (DWORD)((name.size() + 1) * sizeof(WCHAR));
            pSet(hk, val, 0, 1u /* REG_SZ */, (const BYTE *)name.c_str(), bytes);
            pClose(hk);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetComputerNameExW(int type, const WCHAR *buf)
{
    if (type < 4 || type > 6) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t max_len = (type == 4 /* PhysicalNetBIOS */) ? 15u : 63u;
    std::u16string name;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(buf, name, max_len + 1, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    return set_computer_name_ex_impl(type, name);
}

static WINAPI BOOL tt_SetComputerNameExA(int type, const char *buf)
{
    if (type < 4 || type > 6) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string abuf;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(buf, abuf, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    tt::A16 w(abuf.c_str());
    std::u16string name = w.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(w.c_str())) : std::u16string();
    return set_computer_name_ex_impl(type, name);
}

static WINAPI BOOL tt_SetComputerNameW(const WCHAR *buf)
{
    return tt_SetComputerNameExW(4 /* ComputerNamePhysicalNetBIOS */, buf);
}

static WINAPI BOOL tt_SetComputerNameA(const char *buf)
{
    return tt_SetComputerNameExA(4 /* ComputerNamePhysicalNetBIOS */, buf);
}

static std::u16string dns_hostname_to_netbios(const std::u16string &whost, bool stop_at_dot)
{
    std::u16string out;
    for (char16_t c : whost) {
        if (stop_at_dot && c == '.') break;
        if (out.size() >= 15u) break;
        if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
        out.push_back(c);
    }
    return out;
}

static WINAPI BOOL tt_DnsHostnameToComputerNameExW(const WCHAR *hostname, WCHAR *computer_name, DWORD *size)
{
    if (!hostname || !size || !tt_probe_write(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string whost;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(hostname, whost, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    /* Win11 26100: ExW uppercases up to 15 chars without truncating at '.' and reports len (not len+1) on ERROR_MORE_DATA. */
    std::u16string out = dns_hostname_to_netbios(whost, /*stop_at_dot=*/false);
    DWORD len = (DWORD)out.size();
    if (!computer_name || *size < len + 1) {
        *size = len;
        tt_set_last_error(234 /* ERROR_MORE_DATA */);
        return FALSE;
    }
    if (!tt_probe_write(computer_name, (size_t)(len + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    for (DWORD i = 0; i < len; i++) computer_name[i] = (WCHAR)out[i];
    computer_name[len] = 0;
    *size = len;
    return TRUE;
}

static bool valid_dns_label_for_netbios(const std::u16string &s)
{
    if (s.empty()) return false;
    for (char16_t c : s) {
        if (c == '.') break;
        if (c < 0x21 || c > 0x7E || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|')
            return false;
    }
    return s[0] != '.';
}

static WINAPI BOOL tt_DnsHostnameToComputerNameW(const WCHAR *hostname, WCHAR *computer_name, DWORD *size)
{
    if (!hostname) { tt_set_last_error(1210 /* ERROR_INVALID_COMPUTERNAME */); return FALSE; }
    std::u16string whost;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(hostname, whost, SIZE_MAX, &perr)) { tt_set_last_error(perr); return FALSE; }
    if (!valid_dns_label_for_netbios(whost)) { tt_set_last_error(1210 /* ERROR_INVALID_COMPUTERNAME */); return FALSE; }
    DWORD cap = 0;
    if (!size || !tt_probe_write(size, sizeof(*size)) || !tt_peek_copy(&cap, size, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string out = dns_hostname_to_netbios(whost, /*stop_at_dot=*/true);
    DWORD len = (DWORD)out.size();
    if (!computer_name || cap < len + 1) {
        DWORD need = len + 1;
        if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(234 /* ERROR_MORE_DATA */);
        return FALSE;
    }
    if (!tt_probe_write(computer_name, (size_t)(len + 1) * sizeof(WCHAR)) ||
        !tt_poke_copy(computer_name, out.c_str(), (size_t)(len + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_poke_copy(size, &len, sizeof len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_DnsHostnameToComputerNameA(const char *hostname, char *computer_name, DWORD *size)
{
    if (!hostname) { tt_set_last_error(1210 /* ERROR_INVALID_COMPUTERNAME */); return FALSE; }
    std::string ahost;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(hostname, ahost, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    tt::A16 wh(ahost.c_str());
    std::u16string whost = wh.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(wh.c_str())) : std::u16string();
    if (!valid_dns_label_for_netbios(whost)) { tt_set_last_error(1210 /* ERROR_INVALID_COMPUTERNAME */); return FALSE; }
    DWORD cap = 0;
    if (!size || !tt_probe_write(size, sizeof(*size)) || !tt_peek_copy(&cap, size, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string out = dns_hostname_to_netbios(whost, /*stop_at_dot=*/true);
    /* L1: convert via tt_w2acp instead of lossy narrowing. */
    char *acp = tt_w2acp(reinterpret_cast<const WCHAR *>(out.c_str()), (int)out.size());
    if (!acp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD alen = (DWORD)strlen(acp);
    if (!computer_name || cap < alen + 1) {
        free(acp);
        DWORD need = alen + 1;
        if (!tt_poke_copy(size, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(234 /* ERROR_MORE_DATA */);
        return FALSE;
    }
    if (!tt_probe_write(computer_name, (size_t)alen + 1) ||
        !tt_poke_copy(computer_name, acp, (size_t)alen + 1)) {
        free(acp);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    free(acp);
    if (!tt_poke_copy(size, &alen, sizeof alen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

struct KERNELBASE_GLOBAL_DATA_ {
    DWORD version;
    DWORD flags;
    void *reserved[14];
};
static KERNELBASE_GLOBAL_DATA_ *g_kernelbase_global = nullptr;

static WINAPI void *tt_KernelBaseGetGlobalData(void)
{
    KERNELBASE_GLOBAL_DATA_ *g = __atomic_load_n(&g_kernelbase_global, __ATOMIC_ACQUIRE);
    if (g) return g;
    auto *p = static_cast<KERNELBASE_GLOBAL_DATA_ *>(tt_heap_alloc(sizeof(KERNELBASE_GLOBAL_DATA_), true));
    if (!p) return nullptr;
    p->version = 1;
    KERNELBASE_GLOBAL_DATA_ *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_kernelbase_global, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

static WINAPI BOOL tt_QuirkIsEnabled3(void *unk1, void *unk2)
{
    if (!unk1 && !unk2) return FALSE;
    return FALSE;
}

static pthread_mutex_t g_predef_lock = PTHREAD_MUTEX_INITIALIZER;
static HKEY g_predef_remap[8] = {};
static tt_object *g_predef_remap_obj[8] = {};
static bool g_predef_disabled[8] = {};

static int predef_key_index(HKEY hkey)
{
    uintptr_t raw = (uintptr_t)hkey;
#if UINTPTR_MAX > 0xFFFFFFFFu
    uint64_t hi = (uint64_t)raw >> 32;
    if (hi != 0 && hi != 0xFFFFFFFFull) return -1;
#endif
    ULONG v = (ULONG)(raw & 0xFFFFFFFFu);
    if (v >= 0x80000000u && v <= 0x80000007u) return (int)(v - 0x80000000u);
    return -1;
}

static WINAPI NTSTATUS tt_DisablePredefinedHandleTableInternal(HKEY hkey)
{
    int idx = predef_key_index(hkey);
    if (idx < 0) return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
    HKEY old_h = nullptr;
    tt_object *old_obj = nullptr;
    {
        tt::ScopedLock lk(g_predef_lock);
        g_predef_disabled[idx] = true;
        old_h = g_predef_remap[idx];
        old_obj = g_predef_remap_obj[idx];
        g_predef_remap[idx] = nullptr;
        g_predef_remap_obj[idx] = nullptr;
    }
    if (old_h && old_obj) tt_handle_close_if(old_h, old_obj);
    if (old_obj) tt_object_release(old_obj);
    return 0;
}

static WINAPI NTSTATUS tt_RemapPredefinedHandleInternal(HKEY hkey, HKEY override_key)
{
    int idx = predef_key_index(hkey);
    if (idx < 0) return (NTSTATUS)0xC0000008;
    HKEY dup = nullptr;
    tt_object *dup_obj = nullptr;
    if (override_key) {
        if (!tt_duplicate_handle_internal((HANDLE)(LONG_PTR)-1, override_key, (HANDLE)(LONG_PTR)-1, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */))
            return (NTSTATUS)0xC0000008;
        dup_obj = tt_handle_get(dup, 0);
        if (!dup_obj) return (NTSTATUS)0xC0000008;
    }
    HKEY old_h = nullptr;
    tt_object *old_obj = nullptr;
    {
        tt::SysvScopedLock lk(g_predef_lock);
        old_h = g_predef_remap[idx];
        old_obj = g_predef_remap_obj[idx];
        g_predef_remap[idx] = dup;
        g_predef_remap_obj[idx] = dup_obj;
    }
    if (old_h && old_obj) tt_handle_close_if(old_h, old_obj);
    if (old_obj) tt_object_release(old_obj);
    return 0;
}

static std::atomic<uint32_t> g_appcompat_flush_gen{0};
static WINAPI BOOL tt_BaseFlushAppcompatCache(void)
{
    g_appcompat_flush_gen.fetch_add(1, std::memory_order_relaxed);
    return TRUE;
}

static std::atomic<uint32_t> g_appinit_loaded{0};
static WINAPI void tt_LoadAppInitDlls(void)
{
    g_appinit_loaded.fetch_add(1, std::memory_order_relaxed);
}

/* ============================================================================
 * 5. Resource Enumeration Ex + PE Resource Updater (C2 + L3 + L5 hardened)
 * ============================================================================ */

typedef BOOL (WINAPI *ENUMRESTYPEPROCW_)(HMODULE, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESTYPEPROCA_)(HMODULE, LPSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESNAMEPROCW_)(HMODULE, LPCWSTR, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESNAMEPROCA_)(HMODULE, LPCSTR, LPSTR, LONG_PTR);

struct EnumNameLangCtxW {
    ENUMRESNAMEPROCW_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL check_lang_match_w(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR ctx)
{
    *(bool *)ctx = true;
    return FALSE;
}

static WINAPI BOOL enum_name_filter_w(HMODULE h, LPCWSTR type, LPWSTR name, LONG_PTR ctx_ptr)
{
    auto *c = (EnumNameLangCtxW *)ctx_ptr;
    if (c->lang) {
        static void *s_erl;
        auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExW");
        bool matched = false;
        if (pERL) pERL(h, type, name, check_lang_match_w, (LONG_PTR)&matched, 2u /* RESOURCE_ENUM_MUI */, c->lang);
        if (!matched) return TRUE;
    }
    return c->fn(h, type, name, c->lp);
}

struct EnumTypeLangCtxW {
    ENUMRESTYPEPROCW_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL type_has_lang_name_w(HMODULE h, LPCWSTR type, LPWSTR name, LONG_PTR ctx_ptr)
{
    struct Probe { WORD lang; bool found; } *pr = (Probe *)ctx_ptr;
    static void *s_erl;
    auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExW");
    bool matched = false;
    if (pERL) pERL(h, type, name, check_lang_match_w, (LONG_PTR)&matched, 2u /* RESOURCE_ENUM_MUI */, pr->lang);
    if (matched) { pr->found = true; return FALSE; }
    return TRUE;
}

static WINAPI BOOL enum_type_filter_w(HMODULE h, LPWSTR type, LONG_PTR ctx_ptr)
{
    auto *c = (EnumTypeLangCtxW *)ctx_ptr;
    if (c->lang) {
        static void *s_ern;
        auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW_, LONG_PTR)>(&s_ern, "EnumResourceNamesW");
        struct { WORD lang; bool found; } pr = { c->lang, false };
        if (pERN) pERN(h, type, type_has_lang_name_w, (LONG_PTR)&pr);
        if (!pr.found) return TRUE;
    }
    return c->fn(h, type, c->lp);
}

static BOOL map_enum_types_err(BOOL ok)
{
    if (!ok && tt_get_last_error() == 0x715 /* ERROR_RESOURCE_TYPE_NOT_FOUND */)
        tt_set_last_error(0x714 /* ERROR_RESOURCE_DATA_NOT_FOUND */);
    return ok;
}
static WINAPI BOOL enum_type_stop_w(HMODULE, LPWSTR, LONG_PTR) { return FALSE; }
static WINAPI BOOL enum_type_stop_a(HMODULE, LPSTR, LONG_PTR) { return FALSE; }
static WINAPI BOOL enum_name_stop_w(HMODULE, LPCWSTR, LPWSTR, LONG_PTR) { return FALSE; }
static WINAPI BOOL enum_name_stop_a(HMODULE, LPCSTR, LPSTR, LONG_PTR) { return FALSE; }

static bool is_builtin_mod(HMODULE h)
{
    if (!h || ((uintptr_t)h & 3u)) return false;
    return tt::with_module_by_addr(h, [](tt_module *m) { return m && m->builtin; });
}

static WINAPI BOOL tt_EnumResourceTypesExW(HMODULE h, ENUMRESTYPEPROCW_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu /* RESOURCE_ENUM_LN | MUI | VALIDATE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags && !(flags & 1u /* RESOURCE_ENUM_LN */) && !((flags & 2u /* RESOURCE_ENUM_MUI */) && is_builtin_mod(h))) return TRUE;
    static void *s_ert;
    auto pERT = k32_fn<BOOL (WINAPI *)(HMODULE, ENUMRESTYPEPROCW_, LONG_PTR)>(&s_ert, "EnumResourceTypesW");
    if (!pERT) return FALSE;
    if (!fn) {
        if (!pERT(h, enum_type_stop_w, 0) && tt_get_last_error() != 15106u /* ERROR_RESOURCE_ENUM_USER_STOP */) {
            if (is_builtin_mod(h)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return map_enum_types_err(FALSE);
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!lang || (flags & 1u) || !(flags & 2u)) return map_enum_types_err(pERT(h, fn, lp));
    EnumTypeLangCtxW ctx{ fn, lp, lang };
    return map_enum_types_err(pERT(h, enum_type_filter_w, (LONG_PTR)&ctx));
}

struct EnumNameLangCtxA {
    ENUMRESNAMEPROCA_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL check_lang_match_a(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR ctx)
{
    *(bool *)ctx = true;
    return FALSE;
}

static WINAPI BOOL enum_name_filter_a(HMODULE h, LPCSTR type, LPSTR name, LONG_PTR ctx_ptr)
{
    auto *c = (EnumNameLangCtxA *)ctx_ptr;
    if (c->lang) {
        static void *s_erl;
        auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExA");
        bool matched = false;
        if (pERL) pERL(h, type, name, check_lang_match_a, (LONG_PTR)&matched, 2u /* RESOURCE_ENUM_MUI */, c->lang);
        if (!matched) return TRUE;
    }
    return c->fn(h, type, name, c->lp);
}

struct EnumTypeLangCtxA {
    ENUMRESTYPEPROCA_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL type_has_lang_name_a(HMODULE h, LPCSTR type, LPSTR name, LONG_PTR ctx_ptr)
{
    struct Probe { WORD lang; bool found; } *pr = (Probe *)ctx_ptr;
    static void *s_erl;
    auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExA");
    bool matched = false;
    if (pERL) pERL(h, type, name, check_lang_match_a, (LONG_PTR)&matched, 2u /* RESOURCE_ENUM_MUI */, pr->lang);
    if (matched) { pr->found = true; return FALSE; }
    return TRUE;
}

static WINAPI BOOL enum_type_filter_a(HMODULE h, LPSTR type, LONG_PTR ctx_ptr)
{
    auto *c = (EnumTypeLangCtxA *)ctx_ptr;
    if (c->lang) {
        static void *s_ern;
        auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, ENUMRESNAMEPROCA_, LONG_PTR)>(&s_ern, "EnumResourceNamesA");
        struct { WORD lang; bool found; } pr = { c->lang, false };
        if (pERN) pERN(h, type, type_has_lang_name_a, (LONG_PTR)&pr);
        if (!pr.found) return TRUE;
    }
    return c->fn(h, type, c->lp);
}

static WINAPI BOOL tt_EnumResourceTypesExA(HMODULE h, ENUMRESTYPEPROCA_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u) && !((flags & 2u) && is_builtin_mod(h))) return TRUE;
    static void *s_ert;
    auto pERT = k32_fn<BOOL (WINAPI *)(HMODULE, ENUMRESTYPEPROCA_, LONG_PTR)>(&s_ert, "EnumResourceTypesA");
    if (!pERT) return FALSE;
    if (!fn) {
        if (!pERT(h, enum_type_stop_a, 0) && tt_get_last_error() != 15106u /* ERROR_RESOURCE_ENUM_USER_STOP */) {
            if (is_builtin_mod(h)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
            return map_enum_types_err(FALSE);
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!lang || (flags & 1u) || !(flags & 2u)) return map_enum_types_err(pERT(h, fn, lp));
    EnumTypeLangCtxA ctx{ fn, lp, lang };
    return map_enum_types_err(pERT(h, enum_type_filter_a, (LONG_PTR)&ctx));
}

static WINAPI BOOL tt_EnumResourceNamesExW(HMODULE h, LPCWSTR type, ENUMRESNAMEPROCW_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u) && !((flags & 2u) && is_builtin_mod(h))) return TRUE;
    static void *s_ern;
    auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW_, LONG_PTR)>(&s_ern, "EnumResourceNamesW");
    if (!pERN) return FALSE;
    if (!fn) {
        if (!pERN(h, type, enum_name_stop_w, 0) && tt_get_last_error() != 15106u /* ERROR_RESOURCE_ENUM_USER_STOP */) {
            if (is_builtin_mod(h) && (uintptr_t)type == 16u /* RT_VERSION */) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            return FALSE;
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!lang || (flags & 1u) || !(flags & 2u)) return pERN(h, type, fn, lp);
    EnumNameLangCtxW ctx{ fn, lp, lang };
    return pERN(h, type, enum_name_filter_w, (LONG_PTR)&ctx);
}

static WINAPI BOOL tt_EnumResourceNamesExA(HMODULE h, LPCSTR type, ENUMRESNAMEPROCA_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u) && !((flags & 2u) && is_builtin_mod(h))) return TRUE;
    static void *s_ern;
    auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, ENUMRESNAMEPROCA_, LONG_PTR)>(&s_ern, "EnumResourceNamesA");
    if (!pERN) return FALSE;
    if (!fn) {
        if (!pERN(h, type, enum_name_stop_a, 0) && tt_get_last_error() != 15106u /* ERROR_RESOURCE_ENUM_USER_STOP */) {
            if (is_builtin_mod(h) && (uintptr_t)type == 16u /* RT_VERSION */) {
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
            return FALSE;
        }
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!lang || (flags & 1u) || !(flags & 2u)) return pERN(h, type, fn, lp);
    EnumNameLangCtxA ctx{ fn, lp, lang };
    return pERN(h, type, enum_name_filter_a, (LONG_PTR)&ctx);
}

/* ---- PE .rsrc updater (BeginUpdateResource / UpdateResource / EndUpdateResource, C2 hardened) ---- */

struct ResIdKey {
    bool is_str = false;
    WORD id = 0;
    std::u16string str;
    bool operator<(const ResIdKey &o) const
    {
        if (is_str != o.is_str) return is_str > o.is_str;
        if (is_str) return str < o.str;
        return id < o.id;
    }
};

struct PeLayoutInfo {
    uint64_t pe_off;
    uint16_t nsec;
    uint16_t opt_sz;
    uint64_t opt_off;
    uint64_t sec_off;
    uint16_t magic;
    uint32_t sec_align;
    uint32_t file_align;
    uint32_t hdr_sz;
    uint64_t dd_off;
    uint32_t num_dd;
};

struct ResBytes {
    uint8_t *p = nullptr;
    size_t n = 0;
    ResBytes() = default;
    ~ResBytes() { free(p); }
    ResBytes(ResBytes &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    ResBytes &operator=(ResBytes &&o) noexcept {
        if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    ResBytes(const ResBytes &) = delete;
    ResBytes &operator=(const ResBytes &) = delete;
    void clear() { free(p); p = nullptr; n = 0; }
    bool alloc(size_t sz) {
        uint8_t *q = sz ? (uint8_t *)malloc(sz) : nullptr;
        if (sz && !q) return false;
        free(p); p = q; n = sz; return true;
    }
    bool alloc_zero(size_t sz) {
        uint8_t *q = sz ? (uint8_t *)calloc(1, sz) : nullptr;
        if (sz && !q) return false;
        free(p); p = q; n = sz; return true;
    }
    bool resize_zero(size_t sz) {
        if (!sz) { clear(); return true; }
        uint8_t *q = (uint8_t *)realloc(p, sz);
        if (!q) return false;
        if (sz > n) memset(q + n, 0, sz - n);
        p = q; n = sz; return true;
    }
    bool assign_copy(const void *src, size_t sz) {
        if (!alloc(sz)) return false;
        if (sz) memcpy(p, src, sz);
        return true;
    }
    uint8_t *data() { return p; }
    const uint8_t *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    uint8_t &operator[](size_t i) { return p[i]; }
    const uint8_t &operator[](size_t i) const { return p[i]; }
};

struct ResUpdateCtx {
    std::string unix_path;
    uint64_t orig_file_size = 0;
    PeLayoutInfo layout{};
    ResBytes nt_hdrs;   /* PE signature + COFF + Optional header + section table starting at layout.pe_off */
    std::map<ResIdKey, std::map<ResIdKey, std::map<WORD, ResBytes>>> tree;
    /* The update handle is, as on Windows, a moveable global block the program may lock: seven pointers, the
     * last a global block with the file name (bug: a host pointer, GlobalLock failed on it). */
    void *hglobal = nullptr, *hname = nullptr;
    /* The program can GlobalFree the handle or the name block itself, and their slots may be other blocks of its
     * own by now: only a handle block that still carries this context (slot 0) and the name block is freed. */
    ~ResUpdateCtx()
    {
        if (!hglobal) { if (hname) tt_global_free(hname); return; }
        size_t n = 0;
        void **slots = tt_global_size(hglobal, &n) && n >= 7 * sizeof(void *) ? (void **)tt_global_lock(hglobal) : nullptr;
        if (!slots) return;
        bool ours = slots[0] == this && slots[6] == hname;
        tt_global_unlock(hglobal);
        if (!ours) return;
        if (hname) tt_global_free(hname);
        tt_global_free(hglobal);
    }
};

static pthread_mutex_t g_resupd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HANDLE, ResUpdateCtx *> g_resupd_active;   /* by ResUpdateCtx::hglobal */

static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static inline void wr16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

static bool align_up64(uint64_t v, uint64_t a, uint64_t *out)
{
    if (!a) { *out = v; return true; }
    if (v > UINT64_MAX - (a - 1u)) return false;
    *out = ((v + a - 1u) / a) * a;
    return true;
}

/* Validate PE layout via targeted tt_pread_all (reads only DOS + COFF/Optional/Section headers). */
static bool validate_pe_layout_fd(int fd, uint64_t sz, PeLayoutInfo &L, ResBytes &nt_hdrs)
{
    if (sz < 0x40u) return false;
    uint8_t dos[0x40];
    if (!tt_pread_all(fd, dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') return false;
    uint64_t pe_off = rd32(dos + 0x3C);
    if (pe_off > sz || sz - pe_off < 24u) return false;
    uint8_t coff[24];
    if (!tt_pread_all(fd, coff, sizeof coff, pe_off) || memcmp(coff, "PE\0\0", 4) != 0) return false;

    uint16_t nsec = rd16(coff + 6);
    uint16_t opt_sz = rd16(coff + 20);
    uint64_t opt_off = pe_off + 24u;
    if (opt_sz < 96u || opt_off > sz || sz - opt_off < opt_sz) return false;

    uint64_t sec_off = opt_off + opt_sz;
    uint64_t sec_bytes = (uint64_t)nsec * 40u;
    if (sec_off > sz || sz - sec_off < sec_bytes) return false;

    uint64_t nt_sz = 24u + (uint64_t)opt_sz + sec_bytes;
    if (!nt_hdrs.alloc((size_t)nt_sz) || !tt_pread_all(fd, nt_hdrs.data(), nt_hdrs.size(), pe_off)) return false;

    uint16_t magic = rd16(&nt_hdrs[24]);
    if (magic != 0x10Bu && magic != 0x20Bu) return false;
    uint64_t min_opt = (magic == 0x20Bu) ? 112u : 96u;
    if (opt_sz < min_opt) return false;

    uint64_t dd_off = opt_off + min_opt;
    uint32_t num_dd = rd32(&nt_hdrs[(size_t)(dd_off - pe_off - 4u)]);
    if (num_dd < 3u || (uint64_t)opt_off + opt_sz < dd_off + 3u * 8u) return false;

    uint32_t sec_align = rd32(&nt_hdrs[24 + 32]);
    uint32_t file_align = rd32(&nt_hdrs[24 + 36]);
    uint32_t hdr_sz = rd32(&nt_hdrs[24 + 60]);
    if (!sec_align) sec_align = 0x1000;
    if (!file_align) file_align = 0x200;
    /* SizeOfHeaders may be smaller than the section table (Windows does not compare them) */
    if ((uint64_t)hdr_sz > sz) return false;

    L = { pe_off, nsec, opt_sz, opt_off, sec_off, magic, sec_align, file_align, hdr_sz, dd_off, num_dd };
    return true;
}

static bool parse_rsrc_id_fd(int fd, uint64_t rsrc_foff, uint64_t rsrc_sz, uint32_t name_field, ResIdKey &out)
{
    if (!(name_field & 0x80000000u)) {
        out.is_str = false;
        out.id = (WORD)(name_field & 0xFFFFu);
        return true;
    }
    uint64_t off = name_field & 0x7FFFFFFFu;
    if (off > rsrc_sz || rsrc_sz - off < 2u) return false;
    uint8_t lbuf[2];
    if (!tt_pread_all(fd, lbuf, 2, rsrc_foff + off)) return false;
    uint16_t len = rd16(lbuf);
    if ((uint64_t)len * 2u > rsrc_sz - off - 2u) return false;
    out.is_str = true;
    out.str.resize(len);
    uint8_t chunk[512];
    uint16_t done = 0;
    while (done < len) {
        uint16_t batch = std::min<uint16_t>((uint16_t)(len - done), (uint16_t)(sizeof(chunk) / 2u));
        if (!tt_pread_all(fd, chunk, (size_t)batch * 2u, rsrc_foff + off + 2u + (uint64_t)done * 2u)) return false;
        for (uint16_t i = 0; i < batch; i++) {
            WCHAR c = rd16(chunk + (size_t)i * 2u);
            /* L3: normalize ASCII case to match res_id_from_w so updates replace existing named entries. */
            if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 32);
            out.str[done + i] = (char16_t)c;
        }
        done = (uint16_t)(done + batch);
    }
    return true;
}

static bool read_rsrc_dir_fd(int fd, uint64_t rsrc_foff, uint64_t rsrc_sz, uint64_t off, ResBytes &entries, uint32_t &total)
{
    total = 0;
    entries.clear();
    if (off > rsrc_sz || rsrc_sz - off < 16u) return false;
    uint8_t hdr[16];
    if (!tt_pread_all(fd, hdr, sizeof hdr, rsrc_foff + off)) return false;
    uint32_t nn = rd16(hdr + 12);
    uint32_t ni = rd16(hdr + 14);
    total = nn + ni;
    if ((uint64_t)total * 8u > rsrc_sz - off - 16u) return false;
    if (!total) return true;
    if (!entries.alloc((size_t)total * 8u)) return false;
    return tt_pread_all(fd, entries.data(), entries.size(), rsrc_foff + off + 16u);
}

static bool parse_existing_rsrc_fd(int fd, uint64_t sz, const ResBytes &nt_hdrs, const PeLayoutInfo &L, ResUpdateCtx &ctx)
{
    size_t dd_rel = (size_t)(L.dd_off - L.pe_off);
    uint32_t rsrc_rva = rd32(&nt_hdrs[dd_rel + 2u * 8u]);
    uint64_t rsrc_sz = rd32(&nt_hdrs[dd_rel + 2u * 8u + 4u]);
    if (!rsrc_rva || !rsrc_sz) return true;
    const uint8_t *sec_raw = nt_hdrs.data() + (size_t)(L.sec_off - L.pe_off);
    uint64_t rsrc_foff = 0;
    if (!tt_pe_rva_to_off_raw_sections(sec_raw, L.nsec, sz, rsrc_rva, &rsrc_foff)) return true;
    if (rsrc_sz > sz - rsrc_foff) rsrc_sz = sz - rsrc_foff;

    ResBytes te;
    uint32_t nt = 0;
    if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, 0, te, nt)) return true;
    for (uint32_t i = 0; i < nt; i++) {
        uint32_t tname = rd32(te.data() + (size_t)i * 8u), toff = rd32(te.data() + (size_t)i * 8u + 4u);
        if (!(toff & 0x80000000u)) continue;
        ResIdKey tk;
        if (!parse_rsrc_id_fd(fd, rsrc_foff, rsrc_sz, tname, tk)) continue;
        ResBytes ne;
        uint32_t nn = 0;
        if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, toff & 0x7FFFFFFFu, ne, nn)) continue;
        for (uint32_t j = 0; j < nn; j++) {
            uint32_t nname = rd32(ne.data() + (size_t)j * 8u), noff = rd32(ne.data() + (size_t)j * 8u + 4u);
            if (!(noff & 0x80000000u)) continue;
            ResIdKey nk;
            if (!parse_rsrc_id_fd(fd, rsrc_foff, rsrc_sz, nname, nk)) continue;
            ResBytes le;
            uint32_t nl = 0;
            if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, noff & 0x7FFFFFFFu, le, nl)) continue;
            for (uint32_t k = 0; k < nl; k++) {
                uint32_t lname = rd32(le.data() + (size_t)k * 8u), loff = rd32(le.data() + (size_t)k * 8u + 4u);
                if (loff & 0x80000000u) continue;
                if ((uint64_t)loff > rsrc_sz || rsrc_sz - (uint64_t)loff < 16u) continue;
                uint8_t de[16];
                if (!tt_pread_all(fd, de, sizeof de, rsrc_foff + (uint64_t)loff)) continue;
                uint32_t data_rva = rd32(de);
                uint64_t data_sz = rd32(de + 4u);
                uint64_t data_foff = 0;
                if (!tt_pe_rva_to_off_raw_sections(sec_raw, L.nsec, sz, data_rva, &data_foff)) continue;
                if (data_sz > sz - data_foff || data_sz > SIZE_MAX) continue;
                ResBytes tmp;
                if (!tmp.alloc((size_t)data_sz)) return false;
                if (data_sz && !tt_pread_all(fd, tmp.data(), (size_t)data_sz, data_foff)) continue;
                ctx.tree[tk][nk][(WORD)(lname & 0xFFFFu)] = std::move(tmp);
            }
        }
    }
    return true;
}

/* Targeted fd-based reader for GetFileMUIInfo: walks only Type="MUI" -> Name=1 -> smallest valid Lang ID. */
static bool read_mui_resource_fd(int fd, uint64_t sz, ResBytes &mui_out, bool *found_out)
{
    *found_out = false;
    mui_out.clear();
    PeLayoutInfo L{};
    ResBytes nt_hdrs;
    if (!validate_pe_layout_fd(fd, sz, L, nt_hdrs)) return true;
    size_t dd_rel = (size_t)(L.dd_off - L.pe_off);
    uint32_t rsrc_rva = rd32(&nt_hdrs[dd_rel + 2u * 8u]);
    uint64_t rsrc_sz = rd32(&nt_hdrs[dd_rel + 2u * 8u + 4u]);
    if (!rsrc_rva || !rsrc_sz) return true;
    const uint8_t *sec_raw = nt_hdrs.data() + (size_t)(L.sec_off - L.pe_off);
    uint64_t rsrc_foff = 0;
    if (!tt_pe_rva_to_off_raw_sections(sec_raw, L.nsec, sz, rsrc_rva, &rsrc_foff)) return true;
    if (rsrc_sz > sz - rsrc_foff) rsrc_sz = sz - rsrc_foff;

    ResBytes te;
    uint32_t nt = 0;
    if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, 0, te, nt)) return true;
    bool have_best = false;
    WORD best_lang = 0;
    uint64_t best_foff = 0, best_sz = 0;
    for (uint32_t i = 0; i < nt; i++) {
        uint32_t tname = rd32(te.data() + (size_t)i * 8u), toff = rd32(te.data() + (size_t)i * 8u + 4u);
        if (!(tname & 0x80000000u) || !(toff & 0x80000000u)) continue;
        ResIdKey tk;
        if (!parse_rsrc_id_fd(fd, rsrc_foff, rsrc_sz, tname, tk) || !tk.is_str || tk.str != u"MUI") continue;
        ResBytes ne;
        uint32_t nn = 0;
        if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, toff & 0x7FFFFFFFu, ne, nn)) continue;
        for (uint32_t j = 0; j < nn; j++) {
            uint32_t nname = rd32(ne.data() + (size_t)j * 8u), noff = rd32(ne.data() + (size_t)j * 8u + 4u);
            if ((nname & 0x80000000u) || (WORD)(nname & 0xFFFFu) != 1u || !(noff & 0x80000000u)) continue;
            ResBytes le;
            uint32_t nl = 0;
            if (!read_rsrc_dir_fd(fd, rsrc_foff, rsrc_sz, noff & 0x7FFFFFFFu, le, nl)) continue;
            for (uint32_t k = 0; k < nl; k++) {
                uint32_t lname = rd32(le.data() + (size_t)k * 8u), loff = rd32(le.data() + (size_t)k * 8u + 4u);
                if (loff & 0x80000000u) continue;
                if ((uint64_t)loff > rsrc_sz || rsrc_sz - (uint64_t)loff < 16u) continue;
                uint8_t de[16];
                if (!tt_pread_all(fd, de, sizeof de, rsrc_foff + (uint64_t)loff)) continue;
                uint32_t data_rva = rd32(de);
                uint64_t data_sz = rd32(de + 4u);
                uint64_t data_foff = 0;
                if (!tt_pe_rva_to_off_raw_sections(sec_raw, L.nsec, sz, data_rva, &data_foff) || data_sz > sz - data_foff || data_sz > SIZE_MAX) continue;
                WORD lang = (WORD)(lname & 0xFFFFu);
                if (!have_best || lang <= best_lang) {
                    have_best = true;
                    best_lang = lang;
                    best_foff = data_foff;
                    best_sz = data_sz;
                }
            }
        }
    }
    if (!have_best) return true;
    if (!mui_out.alloc((size_t)best_sz)) return false;
    if (best_sz && !tt_pread_all(fd, mui_out.data(), (size_t)best_sz, best_foff)) {
        mui_out.clear();
        return true;
    }
    *found_out = true;
    return true;
}

static bool build_rsrc_section(const ResUpdateCtx &ctx, uint64_t base_rva, ResBytes &out)
{
    out.clear();
    if (ctx.tree.size() >= 65536u) return false;

    uint64_t dir_bytes = 16u + (uint64_t)ctx.tree.size() * 8u;
    uint64_t data_entry_count = 0;
    std::map<std::u16string, uint32_t> str_offs;

    for (const auto &[tk, names] : ctx.tree) {
        if (names.size() >= 65536u) return false;
        if (tk.is_str) str_offs.emplace(tk.str, 0u);
        dir_bytes += 16u + (uint64_t)names.size() * 8u;
        for (const auto &[nk, langs] : names) {
            if (langs.size() >= 65536u) return false;
            if (nk.is_str) str_offs.emplace(nk.str, 0u);
            dir_bytes += 16u + (uint64_t)langs.size() * 8u;
            data_entry_count += (uint64_t)langs.size();
        }
    }

    uint64_t data_entries_off = dir_bytes;
    if (data_entry_count > (0x7FFFFFFFu - data_entries_off) / 16u) return false;
    uint64_t str_table_off = data_entries_off + data_entry_count * 16u;
    uint64_t cur_str = str_table_off;
    for (auto &[s, off] : str_offs) {
        if (cur_str >= 0x80000000ull || s.size() > 65535u) return false;
        off = (uint32_t)cur_str;
        cur_str += 2u + (uint64_t)s.size() * 2u;
    }
    uint64_t payload_off = 0;
    if (!align_up64(cur_str, 4u, &payload_off)) return false;
    uint64_t total_sz = payload_off;
    for (const auto &[tk, names] : ctx.tree) {
        for (const auto &[nk, langs] : names) {
            for (const auto &[lang, bytes] : langs) {
                uint64_t al = 0;
                if (!align_up64((uint64_t)bytes.size(), 4u, &al) || total_sz > 0x7FFFFFFFull - al) return false;
                total_sz += al;
            }
        }
    }
    if (total_sz > SIZE_MAX || base_rva > 0xFFFFFFFFull - total_sz) return false;

    if (!out.alloc_zero((size_t)total_sz)) return false;

    for (const auto &[s, off] : str_offs) {
        wr16(&out[off], (uint16_t)s.size());
        for (size_t i = 0; i < s.size(); i++) wr16(&out[off + 2u + i * 2u], (uint16_t)s[i]);
    }

    size_t cur_dir = 0;
    size_t cur_de = (size_t)data_entries_off;
    size_t cur_pay = (size_t)payload_off;

    auto emit_dir_hdr = [&](size_t at, uint16_t n_named, uint16_t n_id) {
        wr16(&out[at + 8], 4);   /* MajorVersion = 4 */
        wr16(&out[at + 12], n_named);
        wr16(&out[at + 14], n_id);
    };

    size_t root_off = cur_dir;
    cur_dir += 16u + ctx.tree.size() * 8u;
    uint16_t root_named = 0, root_id = 0;
    for (const auto &[tk, _] : ctx.tree) (tk.is_str ? root_named : root_id)++;
    emit_dir_hdr(root_off, root_named, root_id);

    size_t ti = 0;
    for (const auto &[tk, names] : ctx.tree) {
        size_t name_dir = cur_dir;
        cur_dir += 16u + names.size() * 8u;
        uint32_t t_name = tk.is_str ? (0x80000000u | str_offs[tk.str]) : (uint32_t)tk.id;
        wr32(&out[root_off + 16u + ti * 8u], t_name);
        wr32(&out[root_off + 16u + ti * 8u + 4u], 0x80000000u | (uint32_t)name_dir);
        ti++;

        uint16_t n_named = 0, n_id = 0;
        for (const auto &[nk, _] : names) (nk.is_str ? n_named : n_id)++;
        emit_dir_hdr(name_dir, n_named, n_id);

        size_t ni = 0;
        for (const auto &[nk, langs] : names) {
            size_t lang_dir = cur_dir;
            cur_dir += 16u + langs.size() * 8u;
            uint32_t n_name = nk.is_str ? (0x80000000u | str_offs[nk.str]) : (uint32_t)nk.id;
            wr32(&out[name_dir + 16u + ni * 8u], n_name);
            wr32(&out[name_dir + 16u + ni * 8u + 4u], 0x80000000u | (uint32_t)lang_dir);
            ni++;

            emit_dir_hdr(lang_dir, 0, (uint16_t)langs.size());
            size_t li = 0;
            for (const auto &[lang, bytes] : langs) {
                wr32(&out[lang_dir + 16u + li * 8u], (uint32_t)lang);
                wr32(&out[lang_dir + 16u + li * 8u + 4u], (uint32_t)cur_de);
                li++;

                wr32(&out[cur_de], (uint32_t)(base_rva + cur_pay));
                wr32(&out[cur_de + 4u], (uint32_t)bytes.size());
                cur_de += 16u;

                if (!bytes.empty()) memcpy(&out[cur_pay], bytes.data(), bytes.size());
                cur_pay += (size_t)((bytes.size() + 3u) & ~(size_t)3u);
            }
        }
    }
    return true;
}

static bool res_id_from_w(LPCWSTR p, ResIdKey &out, DWORD *err)
{
    if (!p) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (((uintptr_t)p >> 16) == 0) {
        out.is_str = false;
        out.id = (WORD)(uintptr_t)p;
        return true;
    }
    std::u16string s;
    if (!tt_probe_copy_wstr_err(p, s, SIZE_MAX, err) || s.empty()) return false;
    for (char16_t &c : s) {
        if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
    }
    out.is_str = true;
    out.str = std::move(s);
    return true;
}

static bool res_path_invalid(const std::u16string &w)
{
    size_t i = 0;
    if (w.size() >= 4 && w[0] == '\\' && w[1] == '\\' && (w[2] == '?' || w[2] == '.') && w[3] == '\\') i = 4;
    if (i + 1 < w.size() && ((w[i] >= 'A' && w[i] <= 'Z') || (w[i] >= 'a' && w[i] <= 'z')) && w[i + 1] == ':') i += 2;
    for (; i < w.size(); i++) {
        char16_t c = w[i];
        if (c < 0x20 || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*' || c == ':') return true;
    }
    return false;
}

static HANDLE begin_update_resource_impl(const std::u16string &wpath, BOOL delete_existing)
{
    if (wpath.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (res_path_invalid(wpath)) { tt_set_last_error(123 /* ERROR_INVALID_NAME */); return nullptr; }
    tt::U8 u(reinterpret_cast<const WCHAR *>(wpath.c_str()));
    if (!u.c_str() || !*u.c_str()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    /* a folder, a read-only and a hidden file, before the share modes (win26100 sweep191 q1440.begin.BeginUpdateResource*.*) */
    static void *s_attr;
    DWORD at = k32_fn<DWORD (WINAPI *)(const WCHAR *)>(&s_attr, "GetFileAttributesW")((const WCHAR *)wpath.c_str());
    if (at == 0xFFFFFFFFu) return nullptr;
    if (at & 0x13 /* READONLY | HIDDEN | DIRECTORY */) { tt_set_last_error(19 /* ERROR_WRITE_PROTECT */); return nullptr; }
    char *unix_path = tt_win_to_unix(u.c_str());
    if (!unix_path) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    std::string path(unix_path);
    free(unix_path);

    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    struct stat st{};
    if (fstat(fd, &st) != 0) { DWORD e = tt_errno_to_win(errno); close(fd); tt_set_last_error(e); return nullptr; }
    if (!S_ISREG(st.st_mode) || st.st_size < 0x40) {
        close(fd);
        tt_set_last_error(st.st_size == 0 ? 1006 /* ERROR_FILE_INVALID: an empty file cannot be mapped */ : ERROR_BAD_EXE_FORMAT);
        return nullptr;
    }
    /* not beside someone who writes or shares no reading (the same rows) */
    DWORD busy = tt_share_check(st.st_dev, st.st_ino, 1 /* FILE_READ_DATA */, 5 /* FILE_SHARE_READ | FILE_SHARE_DELETE */);
    if (busy) { close(fd); tt_set_last_error(busy); return nullptr; }
    auto *ctx = new (std::nothrow) ResUpdateCtx();
    if (!ctx) { close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    ctx->unix_path = path;
    ctx->orig_file_size = (uint64_t)st.st_size;
    if (!validate_pe_layout_fd(fd, ctx->orig_file_size, ctx->layout, ctx->nt_hdrs)) {
        close(fd);
        delete ctx;
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return nullptr;
    }
    if (!delete_existing && !parse_existing_rsrc_fd(fd, ctx->orig_file_size, ctx->nt_hdrs, ctx->layout, *ctx)) {
        close(fd);
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    close(fd);

    size_t name_chars = 0, name_bytes = 0;
    if (!tt::checked_add(wpath.size(), (size_t)1u, &name_chars) ||
        !tt::checked_mul(name_chars, sizeof(char16_t), &name_bytes)) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    ctx->hglobal = tt_global_alloc(0x42 /* GHND */, 7 * sizeof(void *));
    ctx->hname = tt_global_alloc(0x42 /* GHND */, name_bytes);
    size_t hg_sz = 0, hn_sz = 0;
    void **slots = (ctx->hglobal && tt_global_size(ctx->hglobal, &hg_sz) && hg_sz >= 7 * sizeof(void *))
        ? (void **)tt_global_lock(ctx->hglobal) : nullptr;
    void *name = (ctx->hname && tt_global_size(ctx->hname, &hn_sz) && hn_sz >= name_bytes)
        ? tt_global_lock(ctx->hname) : nullptr;
    if (slots) { slots[0] = ctx; slots[6] = ctx->hname; }
    if (slots && name) memcpy(name, wpath.c_str(), name_bytes);
    if (name) tt_global_unlock(ctx->hname);
    if (slots) tt_global_unlock(ctx->hglobal);
    if (!slots || !name) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    {
        tt::SysvScopedLock lk(g_resupd_lock);
        if (g_resupd_active.find(ctx->hglobal) == g_resupd_active.end() &&
            !tt::try_hash_insert_probe(g_resupd_active)) {
            lk.unlock();
            delete ctx;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        g_resupd_active[ctx->hglobal] = ctx;
    }
    return (HANDLE)ctx->hglobal;
}

static WINAPI HANDLE tt_BeginUpdateResourceW(LPCWSTR file_name, BOOL delete_existing)
{
    std::u16string wpath;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(file_name, wpath, SIZE_MAX, &perr) || wpath.empty()) {
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return begin_update_resource_impl(wpath, delete_existing);
}

static WINAPI HANDLE tt_BeginUpdateResourceA(LPCSTR file_name, BOOL delete_existing)
{
    std::string apath;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(file_name, apath, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return nullptr;
    }
    tt::A16 w(apath.c_str());
    std::u16string wpath = w.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(w.c_str())) : std::u16string();
    return begin_update_resource_impl(wpath, delete_existing);
}

static BOOL update_resource_impl(HANDLE hupd, ResIdKey tk, ResIdKey nk, WORD lang, void *data, DWORD cb)
{
    if (cb && (!data || !tt_probe_read(data, cb))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ResBytes payload;
    if (data || cb != 0) {
        if (!payload.alloc(cb)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (cb && !tt_peek_copy(payload.data(), data, cb)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }

    tt::SysvScopedLock lk(g_resupd_lock);
    auto found = g_resupd_active.find(hupd);
    if (found == g_resupd_active.end()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    ResUpdateCtx *ctx = found->second;
    if (!data && cb == 0) {
        auto tit = ctx->tree.find(tk);
        if (tit != ctx->tree.end()) {
            auto nit = tit->second.find(nk);
            if (nit != tit->second.end()) {
                nit->second.erase(lang);
                if (nit->second.empty()) tit->second.erase(nit);
            }
            if (tit->second.empty()) ctx->tree.erase(tit);
        }
    } else {
        using LangMap = std::map<WORD, ResBytes>;
        using NameMap = std::map<ResIdKey, LangMap>;
        constexpr size_t kTypeNode = sizeof(decltype(ctx->tree)::value_type) + 64u;
        constexpr size_t kNameNode = sizeof(NameMap::value_type) + 64u;
        constexpr size_t kLangNode = sizeof(LangMap::value_type) + 64u;
        auto tit = ctx->tree.find(tk);
        if (tit == ctx->tree.end()) {
            if (!tt::try_alloc_probe(kTypeNode + kNameNode + kLangNode)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            tit = ctx->tree.emplace(std::move(tk), NameMap{}).first;
            auto nit = tit->second.emplace(std::move(nk), LangMap{}).first;
            nit->second.emplace(lang, std::move(payload));
        } else {
            auto nit = tit->second.find(nk);
            if (nit == tit->second.end()) {
                if (!tt::try_alloc_probe(kNameNode + kLangNode)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                nit = tit->second.emplace(std::move(nk), LangMap{}).first;
                nit->second.emplace(lang, std::move(payload));
            } else {
                auto lit = nit->second.find(lang);
                if (lit != nit->second.end()) {
                    lit->second = std::move(payload);
                } else {
                    if (!tt::try_alloc_probe(kLangNode)) {
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    nit->second.emplace(lang, std::move(payload));
                }
            }
        }
    }
    return TRUE;
}

static bool res_id_from_a(LPCSTR p, ResIdKey &out, DWORD *err)
{
    if (!p) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    if (((uintptr_t)p >> 16) == 0) {
        out.is_str = false;
        out.id = (WORD)(uintptr_t)p;
        return true;
    }
    std::string a;
    if (!tt_probe_copy_astr_err(p, a, SIZE_MAX, err) || a.empty()) return false;
    tt::A16 w(a.c_str());
    std::u16string s = w.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(w.c_str())) : std::u16string();
    if (s.empty()) { if (err) *err = ERROR_INVALID_PARAMETER; return false; }
    for (char16_t &c : s) {
        if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
    }
    out.is_str = true;
    out.str = std::move(s);
    return true;
}

static WINAPI BOOL tt_UpdateResourceW(HANDLE hupd, LPCWSTR type, LPCWSTR name, WORD lang, void *data, DWORD cb)
{
    ResIdKey tk, nk;
    DWORD perr = 0;
    if (!res_id_from_w(type, tk, &perr) || !res_id_from_w(name, nk, &perr)) {
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return update_resource_impl(hupd, std::move(tk), std::move(nk), lang, data, cb);
}

static WINAPI BOOL tt_UpdateResourceA(HANDLE hupd, LPCSTR type, LPCSTR name, WORD lang, void *data, DWORD cb)
{
    ResIdKey tk, nk;
    DWORD perr = 0;
    if (!res_id_from_a(type, tk, &perr) || !res_id_from_a(name, nk, &perr)) {
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return update_resource_impl(hupd, std::move(tk), std::move(nk), lang, data, cb);
}

static bool stream_skip_zeros_fd(int dst_fd, uint64_t len)
{
    if (!len) return true;
    if (len <= (uint64_t)std::numeric_limits<off_t>::max() &&
        lseek(dst_fd, (off_t)len, SEEK_CUR) >= 0)
        return true;
    static const uint8_t zeros[4096] = {};
    uint64_t rem = len;
    while (rem) {
        size_t chunk = (size_t)std::min<uint64_t>(rem, sizeof(zeros));
        if (!tt_write_all_fd(dst_fd, zeros, chunk)) return false;
        rem -= chunk;
    }
    return true;
}

static bool stream_copy_range_fd(int src_fd, uint64_t src_off, int dst_fd, uint64_t len, uint8_t *buf, size_t buf_sz)
{
    uint64_t pos = src_off;
    uint64_t end = src_off + len;
    bool use_hole = true;
    while (pos < end) {
        uint64_t run_end = end;
        if (use_hole) {
            off_t dpos = lseek(src_fd, (off_t)pos, SEEK_DATA);
            if (dpos < 0) {
                if (errno == ENXIO) return stream_skip_zeros_fd(dst_fd, end - pos);
                use_hole = false;
            } else {
                if ((uint64_t)dpos > pos) {
                    uint64_t hole = std::min<uint64_t>((uint64_t)dpos, end) - pos;
                    if (!stream_skip_zeros_fd(dst_fd, hole)) return false;
                    pos += hole;
                    continue;
                }
                off_t hpos = lseek(src_fd, (off_t)pos, SEEK_HOLE);
                if (hpos > dpos) run_end = std::min<uint64_t>((uint64_t)hpos, end);
            }
        }
        while (pos < run_end) {
            size_t chunk = (size_t)std::min<uint64_t>(run_end - pos, buf_sz);
            if (!tt_pread_all(src_fd, buf, chunk, pos) || !tt_write_all_fd(dst_fd, buf, chunk))
                return false;
            pos += chunk;
        }
    }
    return true;
}

static WINAPI BOOL tt_EndUpdateResourceW(HANDLE hupd, BOOL discard)
{
    tt::KeepErrno keep_errno;
    if (!hupd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ResUpdateCtx *ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_resupd_lock);
        auto it = g_resupd_active.find(hupd);
        if (it == g_resupd_active.end()) {
            if (discard) { tt_set_last_error(0); return TRUE; }
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        ctx = it->second;
        g_resupd_active.erase(it);
    }
    if (discard) {
        delete ctx;
        tt_set_last_error(0);
        return TRUE;
    }

    const PeLayoutInfo &L = ctx->layout;
    auto &hdrs = ctx->nt_hdrs;
    const uint64_t orig_sz = ctx->orig_file_size;
    const size_t opt_rel = 24u;
    const size_t dd_rel = (size_t)(L.dd_off - L.pe_off);
    const size_t sec_rel = (size_t)(L.sec_off - L.pe_off);

    /* Locate existing .rsrc section anywhere in the section table (not just the final section),
     * matching Windows: reuse it in place and shift any trailing sections' raw offset and RVA. */
    int found_rsrc = -1;
    uint32_t dd_rsrc_rva = rd32(&hdrs[dd_rel + 2u * 8u]);
    for (uint16_t i = 0; i < L.nsec; i++) {
        size_t o = sec_rel + (size_t)i * 40u;
        if (memcmp(&hdrs[o], ".rsrc\0\0\0", 8) == 0) { found_rsrc = (int)i; break; }
    }
    if (found_rsrc < 0 && dd_rsrc_rva) {
        for (uint16_t i = 0; i < L.nsec; i++) {
            size_t o = sec_rel + (size_t)i * 40u;
            uint64_t va = rd32(&hdrs[o + 12]), vsz = rd32(&hdrs[o + 8]), rsz = rd32(&hdrs[o + 16]);
            uint64_t span = std::max(vsz, rsz);
            if ((uint64_t)dd_rsrc_rva >= va && (uint64_t)dd_rsrc_rva < va + span) { found_rsrc = (int)i; break; }
        }
    }

    uint64_t max_va_end = 0;
    if (!align_up64(L.hdr_sz, L.sec_align, &max_va_end)) { delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE; }
    uint64_t max_other_raw_end = std::max<uint64_t>(L.hdr_sz, L.sec_off + (uint64_t)L.nsec * 40u);
    for (uint16_t i = 0; i < L.nsec; i++) {
        if ((int)i == found_rsrc) continue;
        size_t o = sec_rel + (size_t)i * 40u;
        uint64_t vsz = rd32(&hdrs[o + 8]);
        uint64_t va = rd32(&hdrs[o + 12]);
        uint64_t rsz = rd32(&hdrs[o + 16]);
        uint64_t rptr = rd32(&hdrs[o + 20]);
        uint64_t va_end = 0;
        if (!align_up64(va + std::max(vsz, rsz), L.sec_align, &va_end)) {
            delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE;
        }
        if (va_end > max_va_end) max_va_end = va_end;
        if (rptr + rsz > max_other_raw_end) max_other_raw_end = rptr + rsz;
    }

    uint64_t target_va = 0, target_raw = 0, old_rsz = 0, old_vsz = 0;
    uint32_t rsrc_idx = 0;
    bool is_middle = false;
    bool reuse_last_in_place = false;
    if (found_rsrc >= 0) {
        rsrc_idx = (uint32_t)found_rsrc;
        size_t lo = sec_rel + (size_t)rsrc_idx * 40u;
        old_vsz = rd32(&hdrs[lo + 8]);
        target_va = rd32(&hdrs[lo + 12]);
        old_rsz = rd32(&hdrs[lo + 16]);
        target_raw = rd32(&hdrs[lo + 20]);
        if (rsrc_idx + 1u < L.nsec) {
            is_middle = true;
        } else {
            reuse_last_in_place = (target_raw >= max_other_raw_end);
            if (!reuse_last_in_place) {
                if (!align_up64(orig_sz, L.file_align, &target_raw)) {
                    delete ctx; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
                }
            }
        }
    } else {
        if (L.nsec == 0xFFFFu || L.sec_off + (uint64_t)(L.nsec + 1) * 40u > L.hdr_sz) {
            delete ctx;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        rsrc_idx = L.nsec;
        target_va = max_va_end;
        if (!align_up64(orig_sz, L.file_align, &target_raw)) {
            delete ctx; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    }

    ResBytes rsrc_data;
    if (target_va > 0xFFFFFFFFull || !build_rsrc_section(*ctx, target_va, rsrc_data)) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    uint64_t padded_raw = 0, new_va_span = 0;
    if (!align_up64((uint64_t)rsrc_data.size(), L.file_align, &padded_raw) ||
        target_raw > 0xFFFFFFFFull - padded_raw ||
        padded_raw > 0xFFFFFFFFull ||
        !align_up64((uint64_t)rsrc_data.size(), L.sec_align, &new_va_span)) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }

    uint64_t new_file_sz = 0;
    uint64_t tail_off = 0, tail_len = 0;
    if (is_middle) {
        uint64_t headers_end = std::max<uint64_t>(L.hdr_sz, L.sec_off + (uint64_t)L.nsec * 40u);
        if (target_raw < headers_end || target_raw > orig_sz || old_rsz > orig_sz - target_raw) {
            delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE;
        }
        uint64_t old_va_span = 0;
        if (!align_up64(std::max(old_vsz, old_rsz), L.sec_align, &old_va_span)) {
            delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE;
        }
        int64_t raw_delta = (int64_t)padded_raw - (int64_t)old_rsz;
        int64_t va_delta = (int64_t)new_va_span - (int64_t)old_va_span;
        struct TrailRange { uint64_t start, end; };
        std::vector<TrailRange> trail_ranges;
        trail_ranges.reserve((size_t)(L.nsec - (rsrc_idx + 1u)));
        for (uint16_t i = (uint16_t)(rsrc_idx + 1u); i < L.nsec; i++) {
            size_t so = sec_rel + (size_t)i * 40u;
            uint64_t svsz = rd32(&hdrs[so + 8]), sva = rd32(&hdrs[so + 12]), srsz = rd32(&hdrs[so + 16]), srptr = rd32(&hdrs[so + 20]);
            int64_t nva = (int64_t)sva + va_delta;
            if (nva < 0 || nva > 0xFFFFFFFFll) { delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE; }
            if (srptr) {
                int64_t nraw = (int64_t)srptr + raw_delta;
                if (nraw < (int64_t)headers_end || nraw > 0xFFFFFFFFll || (uint64_t)nraw > 0xFFFFFFFFull - srsz) {
                    delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE;
                }
            }
            uint64_t span = std::max(svsz, srsz);
            if (span) trail_ranges.push_back({ sva, sva + span });
        }
        uint32_t dd_avail = (uint32_t)std::min<uint64_t>(16u, (L.opt_off + L.opt_sz - L.dd_off) / 8u);
        uint32_t dd_cnt = std::min<uint32_t>(L.num_dd, dd_avail);
        auto in_trail = [&](uint64_t rva) -> bool {
            for (const TrailRange &tr : trail_ranges)
                if (rva >= tr.start && rva < tr.end) return true;
            return false;
        };
        for (uint32_t d = 0; d < dd_cnt; d++) {
            if (d == 2u || d == 4u) continue;   /* skip RESOURCE (2) and SECURITY (4, raw file offset) */
            uint64_t dva = rd32(&hdrs[dd_rel + (size_t)d * 8u]);
            if (dva && in_trail(dva)) {
                int64_t ndva = (int64_t)dva + va_delta;
                if (ndva < 0 || ndva > 0xFFFFFFFFll) { delete ctx; tt_set_last_error(ERROR_BAD_EXE_FORMAT); return FALSE; }
            }
        }
        tail_off = target_raw + old_rsz;
        tail_len = orig_sz - tail_off;
        if (!tt::checked_add(target_raw + padded_raw, tail_len, &new_file_sz) ||
            new_file_sz > (uint64_t)INT64_MAX) {
            delete ctx; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
        for (uint16_t i = (uint16_t)(rsrc_idx + 1u); i < L.nsec; i++) {
            size_t so = sec_rel + (size_t)i * 40u;
            uint32_t sva = rd32(&hdrs[so + 12]), srptr = rd32(&hdrs[so + 20]);
            wr32(&hdrs[so + 12], (uint32_t)((int64_t)sva + va_delta));
            if (srptr) wr32(&hdrs[so + 20], (uint32_t)((int64_t)srptr + raw_delta));
        }
        for (uint32_t d = 0; d < dd_cnt; d++) {
            if (d == 2u || d == 4u) continue;
            size_t doff = dd_rel + (size_t)d * 8u;
            uint64_t dva = rd32(&hdrs[doff]);
            if (dva && in_trail(dva)) wr32(&hdrs[doff], (uint32_t)((int64_t)dva + va_delta));
        }
    } else {
        new_file_sz = target_raw + padded_raw;
        if (found_rsrc < 0) {
            if (!hdrs.resize_zero(hdrs.size() + 40u)) {
                delete ctx; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
            }
            wr16(&hdrs[6], (uint16_t)(L.nsec + 1));
        }
    }

    size_t o = sec_rel + (size_t)rsrc_idx * 40u;
    memset(&hdrs[o], 0, 40u);
    memcpy(&hdrs[o], ".rsrc", 5);
    wr32(&hdrs[o + 8], (uint32_t)rsrc_data.size());
    wr32(&hdrs[o + 12], (uint32_t)target_va);
    wr32(&hdrs[o + 16], (uint32_t)padded_raw);
    wr32(&hdrs[o + 20], (uint32_t)target_raw);
    wr32(&hdrs[o + 36], 0x40000040u);

    uint16_t total_sec = (found_rsrc < 0) ? (uint16_t)(L.nsec + 1) : L.nsec;
    uint64_t new_img_sz = 0;
    align_up64(L.hdr_sz, L.sec_align, &new_img_sz);
    for (uint16_t i = 0; i < total_sec; i++) {
        size_t so = sec_rel + (size_t)i * 40u;
        uint64_t sv = rd32(&hdrs[so + 12]), vs = rd32(&hdrs[so + 8]), rs = rd32(&hdrs[so + 16]), end = 0;
        if (align_up64(sv + std::max(vs, rs), L.sec_align, &end) && end > new_img_sz) new_img_sz = end;
    }
    wr32(&hdrs[dd_rel + 2u * 8u], (uint32_t)target_va);
    wr32(&hdrs[dd_rel + 2u * 8u + 4u], (uint32_t)rsrc_data.size());
    wr32(&hdrs[opt_rel + 56], (uint32_t)new_img_sz);

    uint64_t hdr_end = L.pe_off + (uint64_t)hdrs.size();
    if (target_raw < hdr_end) {
        delete ctx;
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }

    /* no other handle may have the file open, whatever it shares; a running image and a read-only file are left alone (win26100
     * sweep175 q1440.res.EndUpdateResourceW.*). shortcut: checked, not kept, use CreateFileW where the race matters */
    struct stat now{};
    DWORD e = stat(ctx->unix_path.c_str(), &now) || tt_share_check(now.st_dev, now.st_ino, 1 /* FILE_READ_DATA */, 0) ? 110u /* ERROR_OPEN_FAILED */
            : !(now.st_mode & S_IWUSR) || tt_share_check(now.st_dev, now.st_ino, 2 /* FILE_WRITE_DATA */, 7) ? (DWORD)ERROR_ACCESS_DENIED : 0;
    if (e) {
        delete ctx;
        tt_set_last_error(e);
        return FALSE;
    }

    int src_fd;
    do { src_fd = open(ctx->unix_path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (src_fd < 0 && errno == EINTR);
    struct stat src_st{};
    if (src_fd < 0 || fstat(src_fd, &src_st) != 0 || !S_ISREG(src_st.st_mode) ||
        src_st.st_dev != now.st_dev || src_st.st_ino != now.st_ino || (uint64_t)src_st.st_size != orig_sz) {
        if (src_fd >= 0) close(src_fd);
        delete ctx;
        tt_set_last_error(110u /* ERROR_OPEN_FAILED */);
        return FALSE;
    }

    /* Atomic stream-copy via temp sibling file + EINTR-retrying I/O + CRS-1 fsync + rename (C2). */
    std::string tmp_path = ctx->unix_path + ".rsrc_tmp." + std::to_string((unsigned long)getpid()) + "." +
                           std::to_string((uintptr_t)ctx);
    int fd;
    do { fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        close(src_fd);
        delete ctx;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    uint8_t stack_io[2048];
    ResBytes heap_io;
    uint8_t *io_buf = heap_io.alloc(65536u) ? heap_io.data() : stack_io;
    size_t io_sz = heap_io.size() ? heap_io.size() : sizeof(stack_io);

    uint64_t mid_copy = (orig_sz > hdr_end) ? (std::min(target_raw, orig_sz) - hdr_end) : 0u;
    uint64_t mid_pad = target_raw - (hdr_end + mid_copy);
    bool write_ok = stream_copy_range_fd(src_fd, 0, fd, L.pe_off, io_buf, io_sz) &&
                    tt_write_all_fd(fd, hdrs.data(), hdrs.size()) &&
                    stream_copy_range_fd(src_fd, hdr_end, fd, mid_copy, io_buf, io_sz) &&
                    stream_skip_zeros_fd(fd, mid_pad) &&
                    tt_write_all_fd(fd, rsrc_data.data(), rsrc_data.size()) &&
                    stream_skip_zeros_fd(fd, padded_raw - (uint64_t)rsrc_data.size()) &&
                    (!is_middle || stream_copy_range_fd(src_fd, tail_off, fd, tail_len, io_buf, io_sz));
    if (write_ok) {
        int tr;
        do { tr = ftruncate(fd, (off_t)new_file_sz); } while (tr < 0 && errno == EINTR);
        if (tr != 0) write_ok = false;
    }
    if (write_ok && tt_fd_sync(fd, false) != 0) write_ok = false;
    close(src_fd);
    if (close(fd) != 0) write_ok = false;
    struct stat dst_st{};
    if (!write_ok || lstat(ctx->unix_path.c_str(), &dst_st) != 0 || !S_ISREG(dst_st.st_mode) ||
        rename(tmp_path.c_str(), ctx->unix_path.c_str()) != 0) {
        unlink(tmp_path.c_str());
        delete ctx;
        tt_set_last_error(ERROR_WRITE_FAULT);
        return FALSE;
    }
    /* CRS-1: sync parent directory so rename() is crash-durable. */
    {
        size_t sl = ctx->unix_path.find_last_of('/');
        while (sl != std::string::npos && sl > 0 && ctx->unix_path[sl - 1] == '/') sl--;
        std::string dir = (sl == std::string::npos) ? std::string(".") : (sl == 0 ? std::string("/") : ctx->unix_path.substr(0, sl));
        int dfd = tt_open_eintr(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            (void)tt_fd_sync(dfd, false);
            close(dfd);
        }
    }
    delete ctx;
    return TRUE;
}

static WINAPI BOOL tt_EndUpdateResourceA(HANDLE hupd, BOOL discard)
{
    return tt_EndUpdateResourceW(hupd, discard);
}

/* ============================================================================
 * 6. NLS / Locale / CodePages / UI Languages / MUI / Internal_Enum*
 * ============================================================================ */

static std::atomic<DWORD> g_cp_global{1252};
static std::atomic<uint32_t> g_nls_cache_gen{0};

static WINAPI BOOL tt_InvalidateNLSCache(void)
{
    g_nls_cache_gen.fetch_add(1, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI BOOL tt_SetCPGlobal(DWORD cp)
{
    if (!cp) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    g_cp_global.store(cp, std::memory_order_relaxed);
    return TRUE;
}

struct NLS_LOCALE_DESC_ {
    DWORD magic;
    DWORD lcid;
};
static constexpr DWORD NLS_DESC_MAGIC = 0x4E4C5344u;
static pthread_mutex_t g_nls_desc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, NLS_LOCALE_DESC_ *> g_nls_descs;

static const NLS_LOCALE_DESC_ *get_nls_desc(DWORD lcid)
{
    {
        tt::SysvScopedLock lk(g_nls_desc_lock);
        auto it = g_nls_descs.find(lcid);
        if (it != g_nls_descs.end()) return it->second;
    }
    auto *d = (NLS_LOCALE_DESC_ *)tt_heap_alloc(sizeof(NLS_LOCALE_DESC_), false);
    if (!d) return nullptr;
    d->magic = NLS_DESC_MAGIC;
    d->lcid = lcid;
    NLS_LOCALE_DESC_ *res = nullptr;
    {
        tt::SysvScopedLock lk(g_nls_desc_lock);
        auto it = g_nls_descs.find(lcid);
        if (it != g_nls_descs.end()) res = it->second;
        else if (tt::try_hash_insert_probe(g_nls_descs)) { g_nls_descs[lcid] = d; res = d; }
    }
    if (res != d) tt_heap_free(d);
    return res;
}

static DWORD resolve_lcid_from_desc(const void *p)
{
    NTSTATUS pst = 0;
    NLS_LOCALE_DESC_ d{};
    if (!p || !tt_probe_read_val((const NLS_LOCALE_DESC_ *)p, &d, &pst)) return 0;
    /* L4: return 0 on wrong magic instead of permissive 0x0409 fallback. */
    return (d.magic == NLS_DESC_MAGIC) ? d.lcid : 0;
}

static WINAPI const void *tt_NlsValidateLocale(DWORD *lcid, ULONG flags)
{
    if (!lcid || !tt_probe_write(lcid, sizeof(*lcid))) return nullptr;
    DWORD v = *lcid;
    if (v == 0 || v == 0x0400u || v == 0x0800u || v == 0x0C00u || v == 0x1000u || v == 0x1400u) {
        static void *s_gdl;
        auto pGDL = k32_fn<DWORD (WINAPI *)(void)>(&s_gdl, "GetUserDefaultLCID");
        v = pGDL ? pGDL() : 0x0409u;
        *lcid = v;
    }
    static void *s_ivl, *s_cdl;
    auto pIVL = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_ivl, "IsValidLocale");
    if (pIVL && !pIVL(v, 2 /* LCID_SUPPORTED */)) return nullptr;
    DWORD desc_id = v;
    if (!(flags & 0x08000000u /* LOCALE_ALLOW_NEUTRAL_NAMES */)) {
        auto pCDL = k32_fn<DWORD (WINAPI *)(DWORD)>(&s_cdl, "ConvertDefaultLocale");
        if (pCDL) desc_id = pCDL(v);
    }
    return get_nls_desc(desc_id);
}

typedef BOOL (WINAPI *LANGGROUPLOCALE_ENUMPROCW_)(DWORD, DWORD, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *LANGGROUPLOCALE_ENUMPROCA_)(DWORD, DWORD, LPSTR, LONG_PTR);
typedef BOOL (WINAPI *CODEPAGE_ENUMPROCW_)(LPWSTR);
typedef BOOL (WINAPI *CODEPAGE_ENUMPROCA_)(LPSTR);
typedef BOOL (WINAPI *UILANGUAGE_ENUMPROCW_)(LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *UILANGUAGE_ENUMPROCA_)(LPSTR, LONG_PTR);

static WINAPI BOOL tt_Internal_EnumLanguageGroupLocales(void *proc, DWORD lgrpid, DWORD flags, LPARAM lp, BOOL unicode)
{
    if (!proc || !tt_code_callable(proc) || lgrpid < 1 || lgrpid > 17) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags != 0) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    static const struct { DWORD lgrp; DWORD lcid; } table[] = {
        { 1, 0x0409 }, { 1, 0x0809 }, { 1, 0x0407 }, { 1, 0x040C }, { 1, 0x0C0A }, { 1, 0x0410 }, { 1, 0x0416 }, { 1, 0x0413 },
        { 2, 0x0415 }, { 2, 0x0405 }, { 2, 0x040E }, { 2, 0x0418 },
        { 3, 0x0425 }, { 3, 0x0426 }, { 3, 0x0427 },
        { 4, 0x0408 }, { 5, 0x0419 }, { 5, 0x0422 }, { 6, 0x041F },
        { 7, 0x0411 }, { 8, 0x0412 }, { 9, 0x0404 }, { 10, 0x0804 },
        { 11, 0x041E }, { 12, 0x040D }, { 13, 0x0401 }, { 14, 0x042A },
        { 15, 0x0439 }, { 16, 0x0437 }, { 17, 0x042B },
    };
    for (const auto &e : table) {
        if (e.lgrp != lgrpid) continue;
        char abuf[16];
        snprintf(abuf, sizeof(abuf), "%08x", (unsigned)e.lcid);
        BOOL cont = FALSE;
        if (unicode) {
            WCHAR wbuf[16];
            for (int i = 0; i < 9; i++) wbuf[i] = (WCHAR)abuf[i];
            { tt::AppCall ac; cont = ((LANGGROUPLOCALE_ENUMPROCW_)proc)(lgrpid, e.lcid, wbuf, (LONG_PTR)lp); }
        } else {
            { tt::AppCall ac; cont = ((LANGGROUPLOCALE_ENUMPROCA_)proc)(lgrpid, e.lcid, abuf, (LONG_PTR)lp); }
        }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnumLanguageGroupLocalesW(LANGGROUPLOCALE_ENUMPROCW_ proc, DWORD lgrpid, DWORD flags, LONG_PTR lp)
{
    return tt_Internal_EnumLanguageGroupLocales((void *)proc, lgrpid, flags, (LPARAM)lp, TRUE);
}

static WINAPI BOOL tt_EnumLanguageGroupLocalesA(LANGGROUPLOCALE_ENUMPROCA_ proc, DWORD lgrpid, DWORD flags, LONG_PTR lp)
{
    return tt_Internal_EnumLanguageGroupLocales((void *)proc, lgrpid, flags, (LPARAM)lp, FALSE);
}

static WINAPI BOOL tt_Internal_EnumSystemCodePages(void *proc, DWORD flags, BOOL unicode)
{
    if (!proc || !tt_code_callable(proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags != 1u /* CP_INSTALLED */ && flags != 2u /* CP_SUPPORTED */) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    static const DWORD cps[] = {
        437, 720, 737, 775, 850, 852, 855, 857, 858, 860, 861, 862, 863, 865, 866, 869, 874,
        932, 936, 949, 950, 1200, 1201, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
        20127, 28591, 28592, 28595, 28597, 28598, 28599, 28605, 65000, 65001
    };
    for (DWORD cp : cps) {
        char abuf[16];
        snprintf(abuf, sizeof(abuf), "%u", (unsigned)cp);
        BOOL cont = FALSE;
        if (unicode) {
            WCHAR wbuf[16];
            size_t l = strlen(abuf);
            for (size_t i = 0; i <= l; i++) wbuf[i] = (WCHAR)abuf[i];
            { tt::AppCall ac; cont = ((CODEPAGE_ENUMPROCW_)proc)(wbuf); }
        } else {
            { tt::AppCall ac; cont = ((CODEPAGE_ENUMPROCA_)proc)(abuf); }
        }
        if (!cont) break;
    }
    return TRUE;
}

static WINAPI BOOL tt_EnumSystemCodePagesW(CODEPAGE_ENUMPROCW_ proc, DWORD flags)
{
    return tt_Internal_EnumSystemCodePages((void *)proc, flags, TRUE);
}

static WINAPI BOOL tt_EnumSystemCodePagesA(CODEPAGE_ENUMPROCA_ proc, DWORD flags)
{
    return tt_Internal_EnumSystemCodePages((void *)proc, flags, FALSE);
}

static WINAPI BOOL tt_Internal_EnumUILanguages(void *proc, DWORD flags, LPARAM lp, BOOL unicode)
{
    if (!proc || !tt_code_callable(proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ~0xCu) || (flags == 0xCu)) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    static void *s_uil, *s_l2n;
    auto pUIL = k32_fn<WORD (WINAPI *)(void)>(&s_uil, "GetUserDefaultUILanguage");
    auto pL2N = k32_fn<int (WINAPI *)(DWORD, WCHAR *, int, DWORD)>(&s_l2n, "LCIDToLocaleName");
    WORD lang = pUIL ? pUIL() : 0x0409u;
    bool by_name = (flags & 0x8u /* MUI_LANGUAGE_NAME */) != 0;

    WCHAR wbuf[64]{};
    if (by_name) {
        if (!pL2N || !pL2N(lang, wbuf, 64, 0)) {
            const char *fb = "en-US";
            for (int i = 0; i < 6; i++) wbuf[i] = (WCHAR)fb[i];
        }
    } else {
        char h[16]; snprintf(h, sizeof(h), "%04x", (unsigned)lang);
        for (int i = 0; i < 5; i++) wbuf[i] = (WCHAR)h[i];
    }

    if (unicode) {
        tt::AppCall ac;
        ((UILANGUAGE_ENUMPROCW_)proc)(wbuf, (LONG_PTR)lp);
    } else {
        /* L2: convert resolved locale name via tt_w2acp instead of hardcoding "en-US". */
        char *acp = tt_w2acp(wbuf, -1);
        char abuf[64]{};
        if (acp) { snprintf(abuf, sizeof(abuf), "%s", acp); free(acp); }
        else snprintf(abuf, sizeof(abuf), "%04x", (unsigned)lang);
        tt::AppCall ac;
        ((UILANGUAGE_ENUMPROCA_)proc)(abuf, (LONG_PTR)lp);
    }
    return TRUE;
}

static WINAPI BOOL tt_EnumUILanguagesW(UILANGUAGE_ENUMPROCW_ proc, DWORD flags, LONG_PTR lp)
{
    return tt_Internal_EnumUILanguages((void *)proc, flags, (LPARAM)lp, TRUE);
}

static WINAPI BOOL tt_EnumUILanguagesA(UILANGUAGE_ENUMPROCA_ proc, DWORD flags, LONG_PTR lp)
{
    return tt_Internal_EnumUILanguages((void *)proc, flags, (LPARAM)lp, FALSE);
}

static WINAPI BOOL tt_Internal_EnumSystemLanguageGroups(void *proc, DWORD flags, LPARAM lp, BOOL unicode)
{
    static void *s_w, *s_a;
    if (unicode) {
        auto p = k32_fn<BOOL (WINAPI *)(void *, DWORD, LONG_PTR)>(&s_w, "EnumSystemLanguageGroupsW");
        return p ? p(proc, flags, (LONG_PTR)lp) : FALSE;
    }
    auto p = k32_fn<BOOL (WINAPI *)(void *, DWORD, LONG_PTR)>(&s_a, "EnumSystemLanguageGroupsA");
    return p ? p(proc, flags, (LONG_PTR)lp) : FALSE;
}

static WINAPI BOOL tt_Internal_EnumCalendarInfo(void *proc, const void *locale, DWORD calid, DWORD type,
                                                BOOL unicode, BOOL ex, BOOL exex, LPARAM lp)
{
    DWORD lcid = resolve_lcid_from_desc(locale);
    if (!proc || !lcid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (exex) {
        WCHAR lname[64]{};
        static void *s_l2n, *s_exex;
        auto pL2N = k32_fn<int (WINAPI *)(DWORD, WCHAR *, int, DWORD)>(&s_l2n, "LCIDToLocaleName");
        auto pExEx = k32_fn<BOOL (WINAPI *)(void *, const WCHAR *, DWORD, const WCHAR *, DWORD, LPARAM)>(&s_exex, "EnumCalendarInfoExEx");
        if (!pL2N || !pExEx || !pL2N(lcid, lname, 64, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return pExEx(proc, lname, calid, nullptr, type, lp);
    }
    static void *s_w, *s_a, *s_exw, *s_exa;
    if (ex) {
        auto p = unicode ? k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD)>(&s_exw, "EnumCalendarInfoExW")
                         : k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD)>(&s_exa, "EnumCalendarInfoExA");
        return p ? p(proc, lcid, calid, type) : FALSE;
    }
    auto p = unicode ? k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD)>(&s_w, "EnumCalendarInfoW")
                     : k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD)>(&s_a, "EnumCalendarInfoA");
    return p ? p(proc, lcid, calid, type) : FALSE;
}

static WINAPI BOOL tt_Internal_EnumDateFormats(void *proc, const void *locale, DWORD flags,
                                               BOOL unicode, BOOL ex, BOOL exex, LPARAM lp)
{
    DWORD fmt_bits = flags & ~0x40000070u /* LOCALE_USE_CP_ACP | DATE_LTRREADING | DATE_RTLREADING | DATE_AUTOLAYOUT */;
    if (((flags & 0x70u) && !fmt_bits) ||
        (fmt_bits != 0 && fmt_bits != 1u && fmt_bits != 2u && fmt_bits != 8u && fmt_bits != 0x80u)) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    DWORD lcid = resolve_lcid_from_desc(locale);
    if (!proc || !lcid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (exex) {
        WCHAR lname[64]{};
        static void *s_l2n, *s_exex;
        auto pL2N = k32_fn<int (WINAPI *)(DWORD, WCHAR *, int, DWORD)>(&s_l2n, "LCIDToLocaleName");
        auto pExEx = k32_fn<BOOL (WINAPI *)(void *, const WCHAR *, DWORD, LPARAM)>(&s_exex, "EnumDateFormatsExEx");
        if (!pL2N || !pExEx || !pL2N(lcid, lname, 64, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return pExEx(proc, lname, flags, lp);
    }
    static void *s_w, *s_a, *s_exw, *s_exa;
    if (ex) {
        auto p = unicode ? k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_exw, "EnumDateFormatsExW")
                         : k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_exa, "EnumDateFormatsExA");
        return p ? p(proc, lcid, flags) : FALSE;
    }
    auto p = unicode ? k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_w, "EnumDateFormatsW")
                     : k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_a, "EnumDateFormatsA");
    return p ? p(proc, lcid, flags) : FALSE;
}

static WINAPI BOOL tt_Internal_EnumTimeFormats(void *proc, const void *locale, DWORD flags,
                                               BOOL unicode, BOOL ex, LPARAM lp)
{
    if (flags & ~(2u | 0x40000000u)) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    DWORD lcid = resolve_lcid_from_desc(locale);
    if (!proc || !lcid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ex) {
        WCHAR lname[64]{};
        static void *s_l2n, *s_ex;
        auto pL2N = k32_fn<int (WINAPI *)(DWORD, WCHAR *, int, DWORD)>(&s_l2n, "LCIDToLocaleName");
        auto pEx = k32_fn<BOOL (WINAPI *)(void *, const WCHAR *, DWORD, LPARAM)>(&s_ex, "EnumTimeFormatsEx");
        if (!pL2N || !pEx || !pL2N(lcid, lname, 64, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return pEx(proc, lname, flags, lp);
    }
    static void *s_w, *s_a;
    auto p = unicode ? k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_w, "EnumTimeFormatsW")
                     : k32_fn<BOOL (WINAPI *)(void *, DWORD, DWORD)>(&s_a, "EnumTimeFormatsA");
    return p ? p(proc, lcid, flags) : FALSE;
}

struct FILEMUIINFO_ {
    DWORD dwSize;
    DWORD dwVersion;
    DWORD dwFileType;
    BYTE pChecksum[16];
    BYTE pServiceChecksum[16];
    DWORD dwLanguageNameOffset;
    DWORD dwTypeIDMainSize;
    DWORD dwTypeIDMainOffset;
    DWORD dwTypeNameMainOffset;
    DWORD dwTypeIDMUISize;
    DWORD dwTypeIDMUIOffset;
    DWORD dwTypeNameMUIOffset;
    BYTE abBuffer[8];
};

static WINAPI BOOL tt_GetFileMUIInfo(DWORD flags, const WCHAR *path, FILEMUIINFO_ *info, DWORD *size)
{
    NTSTATUS pst = 0;
    DWORD in_size = 0;
    if (!path || !size || !tt_probe_write(size, sizeof(*size)) || !tt_probe_read_val(size, &in_size, &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string wpath;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(path, wpath, SIZE_MAX, &perr) || wpath.empty()) {
        *size = 0;
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (in_size && !info) {
        *size = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (info && in_size < sizeof(*info)) {
        *size = sizeof(*info);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    DWORD saved_size = 0, saved_ver = 0;
    if (info) {
        if (!tt_probe_write(info, in_size)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!tt_probe_read_val(&info->dwSize, &saved_size, &pst) ||
            !tt_probe_read_val(&info->dwVersion, &saved_ver, &pst) ||
            saved_size != in_size || saved_ver != 0x001u /* MUI_FILEINFO_VERSION */) {
            *size = 0;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    tt::U8 u(reinterpret_cast<const WCHAR *>(wpath.c_str()));
    char *upath = u.c_str() ? tt_win_to_unix(u.c_str()) : nullptr;
    int fd = -1;
    if (upath) {
        do { fd = open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    }
    free(upath);
    struct stat st{};
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (fd >= 0) close(fd);
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    /* Read PE headers + "MUI" resource (type="MUI", id=1) via targeted pread (no whole-file cap). */
    bool has_mui = false;
    ResBytes mui_bytes;
    if (st.st_size >= 0x40) {
        if (!read_mui_resource_fd(fd, (uint64_t)st.st_size, mui_bytes, &has_mui)) {
            close(fd);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    close(fd);

    if (!has_mui) {
        if (!info) {
            *size = sizeof(*info);
            return TRUE;
        }
        memset(info, 0, sizeof(*info));
        info->dwSize = saved_size;
        info->dwVersion = saved_ver;
        info->dwFileType = 1u /* MUI_FILETYPE_NOT_LANGUAGE_NEUTRAL */;
        *size = sizeof(*info);
        return TRUE;
    }

    /* Parse Windows MUI resource header (0xFECDFECD, version 0x10000, 124-byte header). */
    struct MuiResHdr_ {
        DWORD signature, size, version, path_type, file_type, system_attributes, fallback_location;
        BYTE service_checksum[16], checksum[16];
        DWORD unk1[2], mui_path_off, mui_path_size, unk2[2];
        DWORD ln_type_name_off, ln_type_name_size, ln_type_id_off, ln_type_id_size;
        DWORD mui_type_name_off, mui_type_name_size, mui_type_id_off, mui_type_id_size;
        DWORD lang_off, lang_size, fallback_lang_off, fallback_lang_size;
    };
    static_assert(sizeof(MuiResHdr_) == 132, "MuiResHdr_ size");
    if (mui_bytes.size() < sizeof(MuiResHdr_)) {
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }
    MuiResHdr_ mh{};
    memcpy(&mh, mui_bytes.data(), sizeof mh);
    if (mh.signature != 0xFECDFECDu || mh.size > mui_bytes.size() || mh.version != 0x10000u) {
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return FALSE;
    }
    auto slice_ok = [&](DWORD off, DWORD sz) -> bool {
        return sz > 0 && off <= mh.size && sz <= mh.size - off;
    };
    DWORD file_type = (mh.file_type == 1u) ? 2u /* MUI_FILETYPE_LANGUAGE_NEUTRAL_MAIN */
                    : (mh.file_type == 2u) ? 4u /* MUI_FILETYPE_LANGUAGE_NEUTRAL_MUI */
                    : 1u;

    /* Assemble variable-length tail starting at offsetof(FILEMUIINFO_, abBuffer) == 72. */
    constexpr DWORD HDR_BASE = offsetof(FILEMUIINFO_, abBuffer);
    std::vector<uint8_t> tail;
    auto append_slice = [&](DWORD off, DWORD sz) -> DWORD {
        if (!slice_ok(off, sz)) return 0;
        DWORD at = HDR_BASE + (DWORD)tail.size();
        tail.insert(tail.end(), mui_bytes.data() + off, mui_bytes.data() + off + sz);
        return at;
    };
    DWORD lang_off = 0, id_main_cnt = 0, id_main_off = 0, name_main_off = 0;
    DWORD id_mui_cnt = 0, id_mui_off = 0, name_mui_off = 0;
    if (flags & 4u /* MUI_QUERY_LANGUAGE_NAME */) {
        if (file_type == 2u) lang_off = append_slice(mh.fallback_lang_off, mh.fallback_lang_size);
        else if (file_type == 4u) lang_off = append_slice(mh.lang_off, mh.lang_size);
    }
    if (flags & 8u /* MUI_QUERY_RESOURCE_TYPES */) {
        if (file_type == 2u) {
            if (slice_ok(mh.ln_type_id_off, mh.ln_type_id_size) && (mh.ln_type_id_size % 4u) == 0) {
                id_main_off = append_slice(mh.ln_type_id_off, mh.ln_type_id_size);
                id_main_cnt = mh.ln_type_id_size / 4u;
            }
            name_main_off = append_slice(mh.ln_type_name_off, mh.ln_type_name_size);
            if (slice_ok(mh.mui_type_id_off, mh.mui_type_id_size) && (mh.mui_type_id_size % 4u) == 0) {
                id_mui_off = append_slice(mh.mui_type_id_off, mh.mui_type_id_size);
                id_mui_cnt = mh.mui_type_id_size / 4u;
            }
            name_mui_off = append_slice(mh.mui_type_name_off, mh.mui_type_name_size);
        } else if (file_type == 4u) {
            if (slice_ok(mh.ln_type_id_off, mh.ln_type_id_size) && (mh.ln_type_id_size % 4u) == 0) {
                id_mui_off = append_slice(mh.ln_type_id_off, mh.ln_type_id_size);
                id_mui_cnt = mh.ln_type_id_size / 4u;
            }
            name_mui_off = append_slice(mh.ln_type_name_off, mh.ln_type_name_size);
        }
    }

    DWORD need = std::max<DWORD>((DWORD)sizeof(FILEMUIINFO_), HDR_BASE + (DWORD)tail.size());
    if (!info || saved_size < need) {
        *size = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memset(info, 0, need);
    info->dwSize = saved_size;
    info->dwVersion = saved_ver;
    if (!flags || (flags & 1u /* MUI_QUERY_TYPE */)) info->dwFileType = file_type;
    if (flags & 2u /* MUI_QUERY_CHECKSUM */) {
        memcpy(info->pChecksum, mh.checksum, 16);
        memcpy(info->pServiceChecksum, mh.service_checksum, 16);
    }
    info->dwLanguageNameOffset = lang_off;
    info->dwTypeIDMainSize = id_main_cnt;
    info->dwTypeIDMainOffset = id_main_off;
    info->dwTypeNameMainOffset = name_main_off;
    info->dwTypeIDMUISize = id_mui_cnt;
    info->dwTypeIDMUIOffset = id_mui_off;
    info->dwTypeNameMUIOffset = name_mui_off;
    if (!tail.empty()) memcpy((BYTE *)info + HDR_BASE, tail.data(), tail.size());
    *size = need;
    return TRUE;
}

static WINAPI BOOL tt_GetFileMUIPath(DWORD flags, const WCHAR *path, WCHAR *lang, ULONG *lang_len,
                                     WCHAR *mui_path, ULONG *mui_path_len, ULONGLONG *enumerator)
{
    if (!path || !enumerator || !tt_probe_write(enumerator, sizeof(*enumerator))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~0xFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* H2: probe path, lang_len, and mui_path_len up front and fail with ERROR_NOACCESS if unwritable. */
    std::u16string p;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(path, p, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (lang_len && !tt_probe_write(lang_len, sizeof(*lang_len))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (mui_path_len && !tt_probe_write(mui_path_len, sizeof(*mui_path_len))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ULONGLONG enum_val = 0;
    if (!tt_peek_copy(&enum_val, enumerator, sizeof enum_val)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (enum_val != 0) {
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return FALSE;
    }

    size_t slash = p.find_last_of(u"\\/");
    std::u16string dir = (slash == std::u16string::npos) ? u"" : p.substr(0, slash + 1);
    std::u16string base = (slash == std::u16string::npos) ? p : p.substr(slash + 1);
    std::u16string lang_str = u"en-US";
    std::u16string candidate = dir + lang_str + u"\\" + base + u".mui";

    tt::U8 cu(reinterpret_cast<const WCHAR *>(candidate.c_str()));
    char *upath = cu.c_str() ? tt_win_to_unix(cu.c_str()) : nullptr;
    struct stat st{};
    bool exists = upath && stat(upath, &st) == 0 && S_ISREG(st.st_mode);
    free(upath);
    const ULONGLONG one = 1;
    if (!exists) {
        if (!tt_poke_copy(enumerator, &one, sizeof one)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return FALSE;
    }

    bool need_more = false;
    if (lang_len) {
        ULONG have = 0;
        if (!tt_peek_copy(&have, lang_len, sizeof have)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        ULONG need = (ULONG)(lang_str.size() + 1);
        if (!lang || have < need) {
            if (!tt_poke_copy(lang_len, &need, sizeof need)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            need_more = true;
        } else {
            if (!tt_probe_write(lang, (size_t)need * sizeof(WCHAR)) ||
                !tt_poke_copy(lang, lang_str.c_str(), (size_t)need * sizeof(WCHAR)) ||
                !tt_poke_copy(lang_len, &need, sizeof need)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
        }
    }
    if (mui_path_len) {
        ULONG have = 0;
        if (!tt_peek_copy(&have, mui_path_len, sizeof have)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        size_t need_sz = 0;
        if (!tt::checked_add(candidate.size(), (size_t)1u, &need_sz) || need_sz > UINT32_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        ULONG need = (ULONG)need_sz;
        if (!mui_path || have < need) {
            if (!tt_poke_copy(mui_path_len, &need, sizeof need)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            need_more = true;
        } else {
            if (!tt_probe_write(mui_path, (size_t)need * sizeof(WCHAR)) ||
                !tt_poke_copy(mui_path, candidate.c_str(), (size_t)need * sizeof(WCHAR)) ||
                !tt_poke_copy(mui_path_len, &need, sizeof need)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
        }
    }
    if (need_more) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(enumerator, &one, sizeof one)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

static pthread_mutex_t g_locale_ov_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint64_t, std::u16string> g_locale_overrides;
static int g_locale_ov_state;   /* 0 = registry not loaded yet, 1 = loaded (no overrides), 2 = has overrides */
static uint64_t g_override_lctype_mask;   /* bit i set iff kIntlRegMap[i].lctype has an override */
static std::unordered_map<uint64_t, std::u16string> g_calendar_overrides;

struct IntlRegEntry { DWORD lctype; const char16_t *name; };
static const IntlRegEntry kIntlRegMap[] = {
    { 0x000Cu, u"sList" },            { 0x000Du, u"iMeasure" },       { 0x000Eu, u"sDecimal" },
    { 0x000Fu, u"sThousand" },        { 0x0010u, u"sGrouping" },      { 0x0011u, u"iDigits" },
    { 0x0012u, u"iLZero" },           { 0x0013u, u"sNativeDigits" },  { 0x0014u, u"sCurrency" },
    { 0x0015u, u"sIntlSymbol" },      { 0x0016u, u"sMonDecimalSep" }, { 0x0017u, u"sMonThousandSep" },
    { 0x0018u, u"sMonGrouping" },     { 0x0019u, u"iCurrDigits" },    { 0x001Bu, u"iCurrency" },
    { 0x001Cu, u"iNegCurr" },         { 0x001Du, u"sDate" },          { 0x001Eu, u"sTime" },
    { 0x001Fu, u"sShortDate" },       { 0x0020u, u"sLongDate" },      { 0x0023u, u"iTime" },
    { 0x0028u, u"s1159" },            { 0x0029u, u"s2359" },          { 0x0050u, u"sPositiveSign" },
    { 0x0051u, u"sNegativeSign" },    { 0x0079u, u"sShortTime" },     { 0x1003u, u"sTimeFormat" },
    { 0x1006u, u"sYearMonth" },       { 0x1009u, u"iCalendarType" },  { 0x100Au, u"iPaperSize" },
    { 0x100Cu, u"iFirstDayOfWeek" },  { 0x100Du, u"iFirstWeekOfYear" },
    { 0x1010u, u"iNegNumber" },       { 0x1014u, u"NumShape" },
};

static_assert(sizeof(kIntlRegMap) / sizeof(kIntlRegMap[0]) <= 64, "kIntlRegMap must fit in 64-bit mask");

static int intl_reg_index(DWORD lctype)
{
    if (!((lctype >= 0x000Cu && lctype <= 0x0079u) || (lctype >= 0x1003u && lctype <= 0x1014u))) return -1;
    for (int i = 0; i < (int)(sizeof(kIntlRegMap) / sizeof(kIntlRegMap[0])); i++)
        if (kIntlRegMap[i].lctype == lctype) return i;
    return -1;
}

static const char16_t *intl_reg_name(DWORD lctype)
{
    int idx = intl_reg_index(lctype);
    return idx >= 0 ? kIntlRegMap[idx].name : nullptr;
}

static void load_intl_reg_overrides_once(void)
{
    static __thread bool in_load;
    if (in_load || !tt_main_module) return;
    in_load = true;
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *open_t)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *query_t)(HKEY, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HKEY);
    static void *s_open = nullptr, *s_query = nullptr, *s_close = nullptr;
    open_t pOpen = (open_t)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExW");
    query_t pQuery = (query_t)tt_cached_builtin(&s_query, "advapi32", "RegQueryValueExW");
    close_t pClose = (close_t)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    std::vector<std::pair<DWORD, std::u16string>> found;
    if (pOpen && pQuery && pClose) {
        HKEY hk = nullptr;
        if (pOpen((HKEY)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */,
                  (LPCWSTR)u"Control Panel\\International", 0, 0x20019u /* KEY_READ */, &hk) == 0 && hk) {
            const tt_nls_locale *user = tt_nls_user();
            for (const auto &e : kIntlRegMap) {
                WCHAR val[256];
                DWORD cb = sizeof val, type = 0;
                if (pQuery(hk, (LPCWSTR)e.name, nullptr, &type, (BYTE *)val, &cb) == 0 &&
                    type == 1 /* REG_SZ */ && cb >= 2) {
                    size_t n = cb / 2;
                    while (n > 0 && val[n - 1] == 0) n--;
                    const WCHAR *def = tt_nls_str(user, e.lctype);
                    size_t dn = def ? tt_wcslen(def) : 0;
                    if (n != dn || (n && memcmp(val, def, n * sizeof(WCHAR)) != 0))
                        found.emplace_back(e.lctype, std::u16string((const char16_t *)val, n));
                }
            }
            pClose(hk);
        }
    }
    {
        tt::SysvScopedLock lk(g_locale_ov_lock);
        uint64_t mask = 0;
        size_t missing = 0;
        for (const auto &kv : found) {
            uint64_t key = ((uint64_t)0x0400u << 32) | (uint64_t)(kv.first & 0xFFFFu);
            if (g_locale_overrides.find(key) == g_locale_overrides.end()) missing++;
        }
        bool probe_ok = true;
        if (missing > 0) {
            size_t per = 0, need = 0, next_all = 0;
            if (__builtin_add_overflow(sizeof(decltype(g_locale_overrides)::value_type), (size_t)64u, &per) ||
                __builtin_mul_overflow(missing, per, &need) ||
                __builtin_add_overflow(g_locale_overrides.size(), missing, &next_all)) {
                probe_ok = false;
            } else {
                size_t bc = g_locale_overrides.bucket_count();
                if (next_all >= bc) {
                    size_t rbc = bc < 16u ? 16u : bc;
                    if (next_all > rbc) rbc = next_all;
                    size_t rb = 0;
                    if (__builtin_mul_overflow(rbc, (size_t)(3u * sizeof(void *)), &rb) ||
                        __builtin_add_overflow(need, rb, &need))
                        probe_ok = false;
                }
                if (probe_ok && !tt::try_alloc_probe(need)) probe_ok = false;
            }
        }
        if (probe_ok) {
            for (auto &kv : found) {
                uint64_t key = ((uint64_t)0x0400u << 32) | (uint64_t)(kv.first & 0xFFFFu);
                g_locale_overrides.try_emplace(key, std::move(kv.second));
                int idx = intl_reg_index(kv.first & 0xFFFFu);
                if (idx >= 0) mask |= (1ULL << idx);
            }
        }
        if (mask) __atomic_fetch_or(&g_override_lctype_mask, mask, __ATOMIC_RELEASE);
        int next = g_locale_overrides.empty() ? 1 : 2;
        __atomic_store_n(&g_locale_ov_state, next, __ATOMIC_RELEASE);
    }
    tt_set_last_error(saved_err);
    in_load = false;
}

extern "C" int tt_nls_get_locale_override(DWORD lcid, DWORD user_lcid, DWORD lctype, WCHAR *buf, int cap)
{
    int idx = intl_reg_index(lctype & 0xFFFFu);
    if (idx < 0) return -1;
    int st = __atomic_load_n(&g_locale_ov_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st == 0, 0)) {
        load_intl_reg_overrides_once();
        st = __atomic_load_n(&g_locale_ov_state, __ATOMIC_ACQUIRE);
    }
    if (st < 2) return -1;
    if (!(__atomic_load_n(&g_override_lctype_mask, __ATOMIC_ACQUIRE) & (1ULL << idx))) return -1;
    tt::SysvScopedLock lk(g_locale_ov_lock);
    auto it = g_locale_overrides.find(((uint64_t)lcid << 32) | (uint64_t)(lctype & 0xFFFFu));
    if (it == g_locale_overrides.end() && lcid == user_lcid)
        it = g_locale_overrides.find(((uint64_t)0x0400u << 32) | (uint64_t)(lctype & 0xFFFFu));
    if (it == g_locale_overrides.end()) return -1;
    if (it->second.size() > (size_t)INT32_MAX) return -1;
    int n = (int)it->second.size();
    if (buf && cap > 0) {
        int copy = n < cap - 1 ? n : cap - 1;
        if (copy > 0) memcpy(buf, it->second.data(), (size_t)copy * sizeof(WCHAR));
        buf[copy] = 0;
    }
    return n;
}

static void write_intl_reg_override(DWORD lctype, const std::u16string &val)
{
    const char16_t *rname = intl_reg_name(lctype);
    if (!rname || !tt_main_module) return;
    DWORD saved_err = tt_get_last_error();
    typedef LONG (WINAPI *create_t)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HKEY *, DWORD *);
    typedef LONG (WINAPI *set_t)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HKEY);
    static void *s_create = nullptr, *s_set = nullptr, *s_close = nullptr;
    create_t pCreate = (create_t)tt_cached_builtin(&s_create, "advapi32", "RegCreateKeyExW");
    set_t pSet = (set_t)tt_cached_builtin(&s_set, "advapi32", "RegSetValueExW");
    close_t pClose = (close_t)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (pCreate && pSet && pClose) {
        HKEY hk = nullptr;
        if (pCreate((HKEY)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */,
                    (LPCWSTR)u"Control Panel\\International", 0, nullptr, 0,
                    0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            size_t chars = 0, bytes = 0;
            if (tt::checked_add(val.size(), (size_t)1u, &chars) &&
                tt::checked_mul(chars, sizeof(WCHAR), &bytes) && bytes <= UINT32_MAX) {
                pSet(hk, (LPCWSTR)rname, 0, 1 /* REG_SZ */,
                     (const BYTE *)val.c_str(), (DWORD)bytes);
            }
            pClose(hk);
        }
    }
    tt_set_last_error(saved_err);
}

static BOOL set_locale_info_impl(DWORD lcid, DWORD lctype, std::u16string wdata)
{
    static void *s_ivl;
    auto pIVL = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_ivl, "IsValidLocale");
    if (lcid && lcid != 0x0400u && lcid != 0x0800u && pIVL && !pIVL(lcid, 2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int idx = intl_reg_index(lctype);
    if (idx < 0) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    size_t wchars = 0, wbytes = 0;
    if (wdata.size() > (size_t)INT32_MAX ||
        !tt::checked_add(wdata.size(), (size_t)1u, &wchars) ||
        !tt::checked_mul(wchars, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    /* Ensure registry overrides are loaded before storing so we don't clobber or miss siblings */
    if (__atomic_load_n(&g_locale_ov_state, __ATOMIC_ACQUIRE) == 0)
        load_intl_reg_overrides_once();
    DWORD ulcid = tt_nls_lcid(tt_nls_user());
    bool is_user = (lcid == 0 || lcid == 0x0400u || lcid == ulcid);
    uint64_t keys[3];
    std::u16string vals[3];
    int nkeys = 0;
    keys[nkeys++] = ((uint64_t)lcid << 32) | (uint64_t)(lctype & 0xFFFFu);
    if (is_user && lcid != 0x0400u)
        keys[nkeys++] = ((uint64_t)0x0400u << 32) | (uint64_t)(lctype & 0xFFFFu);
    if (is_user && lcid != ulcid)
        keys[nkeys++] = ((uint64_t)ulcid << 32) | (uint64_t)(lctype & 0xFFFFu);
    for (int i = 0; i < nkeys; i++) {
        if (!tt::try_str_reserve(vals[i], wdata.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        vals[i] = wdata;
    }
    {
        tt::SysvScopedLock lk(g_locale_ov_lock);
        size_t missing = 0;
        for (int i = 0; i < nkeys; i++) {
            if (g_locale_overrides.find(keys[i]) == g_locale_overrides.end()) missing++;
        }
        if (missing > 0) {
            size_t extra_nodes = (missing - 1u) * (sizeof(decltype(g_locale_overrides)::value_type) + 64u);
            size_t bc = g_locale_overrides.bucket_count();
            size_t next_all = 0;
            if (__builtin_add_overflow(g_locale_overrides.size(), missing, &next_all)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (next_all >= bc && g_locale_overrides.size() + 1u < bc) {
                size_t rbc = bc < 16u ? 16u : bc;
                size_t rb = 0;
                if (__builtin_mul_overflow(rbc, (size_t)(3u * sizeof(void *)), &rb) ||
                    __builtin_add_overflow(extra_nodes, rb, &extra_nodes)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
            }
            if (!tt::try_hash_insert_probe(g_locale_overrides, extra_nodes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }
        for (int i = 0; i < nkeys; i++) {
            auto it = g_locale_overrides.find(keys[i]);
            if (it != g_locale_overrides.end()) it->second = std::move(vals[i]);
            else g_locale_overrides.emplace(keys[i], std::move(vals[i]));
        }
        __atomic_fetch_or(&g_override_lctype_mask, 1ULL << idx, __ATOMIC_RELEASE);
        __atomic_store_n(&g_locale_ov_state, 2, __ATOMIC_RELEASE);
    }
    if (is_user) write_intl_reg_override(lctype, wdata);
    return TRUE;
}

static WINAPI BOOL tt_SetLocaleInfoW(DWORD lcid, DWORD lctype, const WCHAR *data)
{
    std::u16string wdata;
    DWORD perr = 0;
    if (!tt_probe_copy_wstr_err(data, wdata, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    return set_locale_info_impl(lcid, lctype, std::move(wdata));
}

static WINAPI BOOL tt_SetLocaleInfoA(DWORD lcid, DWORD lctype, const char *data)
{
    std::string adata;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(data, adata, SIZE_MAX, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    tt::A16 w(adata.c_str());
    std::u16string wdata = w.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(w.c_str())) : std::u16string();
    return set_locale_info_impl(lcid, lctype, std::move(wdata));
}

static int set_calendar_info_impl(DWORD lcid, DWORD calid, DWORD caltype, std::u16string wdata)
{
    if (!calid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::SysvScopedLock lk(g_locale_ov_lock);
    uint64_t key = ((uint64_t)lcid << 32) | ((uint64_t)(calid & 0xFFu) << 24) | (uint64_t)(caltype & 0xFFFFu);
    auto it = g_calendar_overrides.find(key);
    if (it != g_calendar_overrides.end()) {
        it->second = std::move(wdata);
    } else {
        if (!tt::try_hash_insert_probe(g_calendar_overrides)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        g_calendar_overrides.emplace(key, std::move(wdata));
    }
    return 1;
}

static WINAPI int tt_SetCalendarInfoW(DWORD lcid, DWORD calid, DWORD caltype, const WCHAR *data)
{
    std::u16string wdata;
    DWORD perr = 0;
    if (!calid || !tt_probe_copy_wstr_err(data, wdata, SIZE_MAX, &perr)) {
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return 0;
    }
    return set_calendar_info_impl(lcid, calid, caltype, std::move(wdata));
}

static WINAPI int tt_SetCalendarInfoA(DWORD lcid, DWORD calid, DWORD caltype, const char *data)
{
    std::string adata;
    DWORD perr = 0;
    if (!calid || !tt_probe_copy_astr_err(data, adata, SIZE_MAX, &perr)) {
        tt_set_last_error(perr ? perr : ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt::A16 w(adata.c_str());
    std::u16string wdata = w.c_str() ? std::u16string(reinterpret_cast<const char16_t *>(w.c_str())) : std::u16string();
    return set_calendar_info_impl(lcid, calid, caltype, std::move(wdata));
}

/* ============================================================================
 * 7. Process / Thread / StdHandle / Timers / Strings / RtlIsEcCode / BaseThreadInitThunk
 * ============================================================================ */

static WINAPI BOOL tt_CreateProcessInternalW(HANDLE user_token, const WCHAR *app, WCHAR *cmdline,
                                             void *proc_attr, void *thread_attr, BOOL inherit,
                                             DWORD flags, void *env, const WCHAR *cur_dir,
                                             void *si, void *pi, HANDLE *new_token)
{
    if (new_token && tt_probe_write(new_token, sizeof(*new_token))) *new_token = nullptr;
    if (user_token)   /* bug: ignored, and the child had all rights of its creator */
        return TT_BUILTIN_FN("advapi32", CreateProcessAsUserW, BOOL, HANDLE, const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *)
            (user_token, app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi);
    static void *s_cpw;
    auto pCPW = k32_fn<BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *)>(&s_cpw, "CreateProcessW");
    return pCPW ? pCPW(app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi) : FALSE;
}

static WINAPI BOOL tt_CreateProcessInternalA(HANDLE user_token, const char *app, char *cmdline,
                                             void *proc_attr, void *thread_attr, BOOL inherit,
                                             DWORD flags, void *env, const char *cur_dir,
                                             void *si, void *pi, HANDLE *new_token)
{
    if (new_token && tt_probe_write(new_token, sizeof(*new_token))) *new_token = nullptr;
    if (user_token)
        return TT_BUILTIN_FN("advapi32", CreateProcessAsUserA, BOOL, HANDLE, const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, void *, void *)
            (user_token, app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi);
    static void *s_cpa;
    auto pCPA = k32_fn<BOOL (WINAPI *)(const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, void *, void *)>(&s_cpa, "CreateProcessA");
    return pCPA ? pCPA(app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi) : FALSE;
}

static WINAPI DWORD tt_GetProcessVersion(DWORD pid)
{
    if (pid == 0 || tt_linux_id(pid) == getpid()) {
        uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
        if (peb && tt_mem_readable(peb + PEB_OSMajorVersion + 0x14, 8)) {
            ULONG maj = *(const volatile ULONG *)(peb + PEB_OSMajorVersion + 0x14);
            ULONG min = *(const volatile ULONG *)(peb + PEB_OSMajorVersion + 0x18);
            return (maj << 16) | (min & 0xFFFFu);
        }
        return (6u << 16) | 0u;
    }
    static void *s_op, *s_ch;
    auto pOP = k32_fn<HANDLE (WINAPI *)(DWORD, BOOL, DWORD)>(&s_op, "OpenProcess");
    auto pCH = k32_fn<BOOL (WINAPI *)(HANDLE)>(&s_ch, "CloseHandle");
    HANDLE h = pOP ? pOP(0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid) : nullptr;
    if (!h) return 0;
    if (pCH) pCH(h);
    return (6u << 16) | 0u;
}

static WINAPI DWORD tt_GetProcessFlags(DWORD pid)
{
    if (pid == 0 || tt_linux_id(pid) == getpid()) return 0;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return 0;
}

static std::atomic<DWORD> g_affinity_update_mode{0};

static WINAPI BOOL tt_SetProcessAffinityUpdateMode(HANDLE process, DWORD flags)
{
    DWORD perr = 0;
    if (!check_process_handle(process, 0x0200u /* PROCESS_SET_INFORMATION */, false, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (flags & ~0x1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    g_affinity_update_mode.store(flags, std::memory_order_relaxed);
    return TRUE;
}

} // namespace

DWORD tt_get_process_affinity_update_mode(void)
{
    return g_affinity_update_mode.load(std::memory_order_relaxed);
}

namespace {

struct GROUP_AFFINITY_K32 {
    ULONG_PTR Mask;
    WORD Group;
    WORD Reserved[3];
};

static WINAPI BOOL tt_SetProcessGroupAffinity(HANDLE process, const GROUP_AFFINITY_K32 *new_aff, GROUP_AFFINITY_K32 *old_aff)
{
    if (!new_aff) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD perr = 0;
    if (!check_process_handle(process, 0x0200u /* PROCESS_SET_INFORMATION */, false, &perr)) {
        tt_set_last_error(perr);
        return FALSE;
    }
    if (!tt_probe_read(new_aff, sizeof(*new_aff)) || new_aff->Group != 0 || new_aff->Mask == 0 ||
        new_aff->Reserved[0] || new_aff->Reserved[1] || new_aff->Reserved[2]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (old_aff && !tt_probe_write(old_aff, sizeof(*old_aff))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    static void *s_gpa, *s_spa;
    auto pGPA = k32_fn<BOOL (WINAPI *)(HANDLE, ULONG_PTR *, ULONG_PTR *)>(&s_gpa, "GetProcessAffinityMask");
    auto pSPA = k32_fn<BOOL (WINAPI *)(HANDLE, ULONG_PTR)>(&s_spa, "SetProcessAffinityMask");
    ULONG_PTR cur_mask = 1, sys_mask = 1;
    if (pGPA) pGPA(process, &cur_mask, &sys_mask);
    /* M5: apply SetProcessAffinityMask BEFORE writing *old_aff so *old_aff stays untouched on failure. */
    if (pSPA && !pSPA(process, new_aff->Mask)) return FALSE;
    if (old_aff) {
        memset(old_aff, 0, sizeof(*old_aff));
        old_aff->Mask = cur_mask;
        old_aff->Group = 0;
    }
    return TRUE;
}

static WINAPI BOOL tt_SetStdHandleEx(DWORD std_id, HANDLE new_handle, HANDLE *prev_handle)
{
    if (prev_handle && !tt_probe_write(prev_handle, sizeof(*prev_handle))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    static void *s_gsh, *s_ssh;
    auto pGSH = k32_fn<HANDLE (WINAPI *)(DWORD)>(&s_gsh, "GetStdHandle");
    auto pSSH = k32_fn<BOOL (WINAPI *)(DWORD, HANDLE)>(&s_ssh, "SetStdHandle");
    if (!pGSH || !pSSH) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HANDLE old = pGSH(std_id);
    if (!pSSH(std_id, new_handle)) return FALSE;
    if (prev_handle) *prev_handle = old;
    return TRUE;
}

static WINAPI HANDLE tt_RegisterWaitForSingleObjectEx(HANDLE h, void *cb, void *ctx, ULONG ms, ULONG flags)
{
    HANDLE out = nullptr;
    static void *s_rw;
    auto pRW = k32_fn<BOOL (WINAPI *)(HANDLE *, HANDLE, void *, void *, ULONG, ULONG)>(&s_rw, "RegisterWaitForSingleObject");
    if (!pRW || !pRW(&out, h, cb, ctx, ms, flags)) return nullptr;
    return out;
}

static WINAPI BOOL tt_CancelTimerQueueTimer(HANDLE queue, HANDLE timer)
{
    static void *s_dt;
    auto pDT = k32_fn<BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE)>(&s_dt, "DeleteTimerQueueTimer");
    return pDT ? pDT(queue, timer, nullptr) : FALSE;
}

static WINAPI LPSTR tt_lstrcat(LPSTR dst, LPCSTR src)
{
    static void *s_fn;
    auto p = k32_fn<LPSTR (WINAPI *)(LPSTR, LPCSTR)>(&s_fn, "lstrcatA");
    return p ? p(dst, src) : nullptr;
}

static WINAPI int tt_lstrcmp(LPCSTR a, LPCSTR b)
{
    static void *s_fn;
    auto p = k32_fn<int (WINAPI *)(LPCSTR, LPCSTR)>(&s_fn, "lstrcmpA");
    return p ? p(a, b) : 0;
}

static WINAPI int tt_lstrcmpi(LPCSTR a, LPCSTR b)
{
    static void *s_fn;
    auto p = k32_fn<int (WINAPI *)(LPCSTR, LPCSTR)>(&s_fn, "lstrcmpiA");
    return p ? p(a, b) : 0;
}

static WINAPI LPSTR tt_lstrcpy(LPSTR dst, LPCSTR src)
{
    static void *s_fn;
    auto p = k32_fn<LPSTR (WINAPI *)(LPSTR, LPCSTR)>(&s_fn, "lstrcpyA");
    return p ? p(dst, src) : nullptr;
}

static WINAPI LPSTR tt_lstrcpyn(LPSTR dst, LPCSTR src, int max_len)
{
    static void *s_fn;
    auto p = k32_fn<LPSTR (WINAPI *)(LPSTR, LPCSTR, int)>(&s_fn, "lstrcpynA");
    return p ? p(dst, src, max_len) : nullptr;
}

static WINAPI int tt_lstrlen(LPCSTR s)
{
    static void *s_fn;
    auto p = k32_fn<int (WINAPI *)(LPCSTR)>(&s_fn, "lstrlenA");
    return p ? p(s) : 0;
}

typedef DWORD (WINAPI *THREAD_ENTRY_FN)(void *);
#ifdef __i386__
static void __attribute__((fastcall)) tt_BaseThreadInitThunk(DWORD unknown, THREAD_ENTRY_FN entry, void *arg)
#else
static WINAPI void tt_BaseThreadInitThunk(DWORD unknown, THREAD_ENTRY_FN entry, void *arg)
#endif
{
    DWORD code = ERROR_INVALID_PARAMETER;
    if (unknown == 0 && entry) code = entry(arg);
    static void *s_et;
    auto pET = k32_fn<void (WINAPI *)(DWORD)>(&s_et, "ExitThread");
    if (pET) pET(code);
}

static WINAPI BOOLEAN tt_RtlIsEcCode(ULONG_PTR addr)
{
    (void)addr;
    return FALSE;
}

} // namespace

void tt_get_system_time_adjustment_state(DWORD *adj, BOOL *disabled)
{
    tt::SysvScopedLock lk(g_time_adj_lock);
    if (adj) *adj = g_time_adj;
    if (disabled) *disabled = g_time_adj_disabled;
}

bool tt_get_tz_override(void *tzi_out)
{
    TIME_ZONE_INFORMATION_K32 copy{};
    {
        tt::SysvScopedLock lk(g_tz_override_lock);
        if (!g_tz_has_override) return false;
        copy = g_tz_override;
    }
    if (tzi_out) memcpy(tzi_out, &copy, sizeof(copy));
    return true;
}

void tt_set_tz_override(const void *tzi_in)
{
    if (!tzi_in) return;
    TIME_ZONE_INFORMATION_K32 copy{};
    memcpy(&copy, tzi_in, sizeof(copy));
    copy.StandardName[31] = 0;
    copy.DaylightName[31] = 0;
    tt::SysvScopedLock lk(g_tz_override_lock);
    g_tz_override = copy;
    g_tz_has_override = true;
    __atomic_store_n(&tt_tz_is_set, true, __ATOMIC_RELEASE);
}
void tt_clear_tz_override(void)
{
    tt::SysvScopedLock lk(g_tz_override_lock);
    g_tz_has_override = false;
    __atomic_store_n(&tt_tz_is_set, false, __ATOMIC_RELEASE);
}

TT_NT_BRIDGE(VirtualProtectFromApp)
TT_NT_BRIDGE(UnmapViewOfFile2)

/* kernelbase-only exports (listed in src/kernelbase_only.inc; CopyMemoryNonTemporal is owned by Topic 452) */
TT_EXPORTS("kernelbase", kernelbase_p3_ext,
    TT_X(ConvertAuxiliaryCounterToPerformanceCounter),
    TT_X(ConvertPerformanceCounterToAuxiliaryCounter),
    TT_X(DeriveCapabilitySidsFromName),
    TT_X(DisablePredefinedHandleTableInternal),
    TT_X(DnsHostnameToComputerNameExW),
    TT_X(GetIntegratedDisplaySize),
    TT_X(Internal_EnumCalendarInfo),
    TT_X(Internal_EnumDateFormats),
    TT_X(Internal_EnumLanguageGroupLocales),
    TT_X(Internal_EnumSystemCodePages),
    TT_X(Internal_EnumSystemLanguageGroups),
    TT_X(Internal_EnumTimeFormats),
    TT_X(Internal_EnumUILanguages),
    TT_X(KernelBaseGetGlobalData),
    TT_X(NlsValidateLocale),
    TT_X(OpenFileMappingFromApp),
    TT_X(QueryIoRingCapabilities),
    TT_X(QueryVirtualMemoryInformation),
    TT_X(QuirkIsEnabled3),
    TT_X(RemapPredefinedHandleInternal),
    TT_X(SetProcessGroupAffinity),
    TT_XNT(UnmapViewOfFile2),
    TT_X(VirtualAllocFromApp),
    TT_XNT(VirtualProtectFromApp))

/* Shared kernelbase + kernel32 exports */
TT_EXPORTS("kernel32", kernelbase_shared_p3_ext,
    TT_X(AllocateUserPhysicalPages),
    TT_X(AllocateUserPhysicalPagesNuma),
    TT_X(FreeUserPhysicalPages),
    TT_X(MapUserPhysicalPages),
    TT_X(GetSystemFileCacheSize),
    TT_X(SetSystemFileCacheSize),
    TT_X(HeapSummary),
    TT_X(SetSystemTimeAdjustment),
    TT_X(SetTimeZoneInformation),
    TT_X(SystemTimeToTzSpecificLocalTimeEx),
    TT_X(TzSpecificLocalTimeToSystemTimeEx),
    TT_X(GetDaylightFlag),
    TT_X(SetCachedSigningLevel),
    TT_X(IsEnclaveTypeSupported),
    TT_X(SetComputerNameA),
    TT_X(SetComputerNameW),
    TT_X(SetComputerNameExA),
    TT_X(SetComputerNameExW),
    TT_X(DnsHostnameToComputerNameA),
    TT_X(DnsHostnameToComputerNameW),
    TT_X(BaseFlushAppcompatCache),
    TT_X(LoadAppInitDlls),
    TT_X(EnumResourceTypesExA),
    TT_X(EnumResourceTypesExW),
    TT_X(EnumResourceNamesExA),
    TT_X(EnumResourceNamesExW),
    TT_X(BeginUpdateResourceA),
    TT_X(BeginUpdateResourceW),
    TT_X(UpdateResourceA),
    TT_X(UpdateResourceW),
    TT_X(EndUpdateResourceA),
    TT_X(EndUpdateResourceW),
    TT_X(InvalidateNLSCache),
    TT_X(SetCPGlobal),
    TT_X(EnumLanguageGroupLocalesA),
    TT_X(EnumLanguageGroupLocalesW),
    TT_X(EnumSystemCodePagesA),
    TT_X(EnumSystemCodePagesW),
    TT_X(EnumUILanguagesA),
    TT_X(EnumUILanguagesW),
    TT_X(GetFileMUIInfo),
    TT_X(GetFileMUIPath),
    TT_X(SetLocaleInfoA),
    TT_X(SetLocaleInfoW),
    TT_X(SetCalendarInfoA),
    TT_X(SetCalendarInfoW),
    TT_X(CreateProcessInternalA),
    TT_X(CreateProcessInternalW),
    TT_X(GetProcessVersion),
    TT_X(GetProcessFlags),
    TT_X(SetProcessAffinityUpdateMode),
    TT_X(SetStdHandleEx),
    TT_X(RegisterWaitForSingleObjectEx),
    TT_X(CancelTimerQueueTimer),
    TT_X(lstrcat),
    TT_X(lstrcmp),
    TT_X(lstrcmpi),
    TT_X(lstrcpy),
    TT_X(lstrcpyn),
    TT_X(lstrlen),
    TT_X(BaseThreadInitThunk),
    TT_X(RtlIsEcCode))
