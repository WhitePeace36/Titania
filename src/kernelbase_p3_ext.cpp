/*
 * P3-1 Core Kernel closure (Part 2A): kernelbase-only and shared kernelbase/kernel32 APIs.
 *
 * Covers:
 *   - AWE physical page pool (AllocateUserPhysicalPages[Numa], FreeUserPhysicalPages, MapUserPhysicalPages)
 *   - Memory / VM / Cache / Heap (VirtualAllocFromApp, VirtualProtectFromApp, OpenFileMappingFromApp,
 *     UnmapViewOfFile2, QueryVirtualMemoryInformation, GetSystemFileCacheSize, SetSystemFileCacheSize,
 *     HeapSummary, CopyMemoryNonTemporal)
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
#include "codepage.h"
#include "fingerprint.h"
#include "timezones.h"
#include "user.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <openssl/sha.h>
#include <pthread.h>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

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

static bool probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static bool probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

static bool is_valid_process_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return (bool)o;
}

/* ============================================================================
 * 1. AWE Physical Pages (memfd-backed real physical page pool)
 * ============================================================================ */

static pthread_mutex_t g_awe_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_awe_fd = -1;
static uint64_t g_awe_capacity_pages = 0;
static std::vector<uint64_t> g_awe_free_slots;
static std::unordered_map<ULONG_PTR, uint64_t> g_awe_pfn_to_slot;
static ULONG_PTR g_awe_next_pfn = 0x1000;

static bool awe_ensure_fd_locked(uint64_t need_slots)
{
    if (g_awe_fd < 0) {
        g_awe_fd = (int)syscall(SYS_memfd_create, "titania_awe", 1u /* MFD_CLOEXEC */);
        if (g_awe_fd < 0) return false;
    }
    if (need_slots > g_awe_capacity_pages) {
        uint64_t new_cap = std::max(need_slots, g_awe_capacity_pages ? g_awe_capacity_pages * 2 : (uint64_t)64);
        if (ftruncate(g_awe_fd, (off_t)(new_cap * 4096ull)) != 0) return false;
        for (uint64_t s = g_awe_capacity_pages; s < new_cap; s++)
            g_awe_free_slots.push_back(s);
        g_awe_capacity_pages = new_cap;
    }
    return true;
}

static WINAPI BOOL tt_AllocateUserPhysicalPages(HANDLE process, ULONG_PTR *num_pages, ULONG_PTR *pfn_array)
{
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!num_pages || !probe_write(num_pages, sizeof(*num_pages))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ULONG_PTR want = *num_pages;
    if (want == 0) return TRUE;
    if (!pfn_array || want > (ULONG_PTR)(64 * 1024) || !probe_write(pfn_array, (size_t)want * sizeof(ULONG_PTR))) {
        tt_set_last_error(want > (ULONG_PTR)(64 * 1024) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }

    tt::ScopedLock lk(g_awe_lock);
    uint64_t need = g_awe_pfn_to_slot.size() + (uint64_t)want;
    if (!awe_ensure_fd_locked(need)) {
        *num_pages = 0;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ULONG_PTR allocated = 0;
    for (ULONG_PTR i = 0; i < want && !g_awe_free_slots.empty(); i++) {
        uint64_t slot = g_awe_free_slots.back();
        g_awe_free_slots.pop_back();
        ULONG_PTR pfn = g_awe_next_pfn++;
        if (pfn == 0) pfn = g_awe_next_pfn++;
        g_awe_pfn_to_slot[pfn] = slot;
        pfn_array[allocated++] = pfn;
    }
    *num_pages = allocated;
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
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!num_pages || !probe_write(num_pages, sizeof(*num_pages))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ULONG_PTR count = *num_pages;
    if (count == 0) return TRUE;
    if (!pfn_array || !probe_read(pfn_array, (size_t)count * sizeof(ULONG_PTR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    tt::ScopedLock lk(g_awe_lock);
    ULONG_PTR freed = 0;
    for (ULONG_PTR i = 0; i < count; i++) {
        auto it = g_awe_pfn_to_slot.find(pfn_array[i]);
        if (it == g_awe_pfn_to_slot.end()) {
            *num_pages = freed;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        uint64_t slot = it->second;
        g_awe_pfn_to_slot.erase(it);
        /* Zero the backing page so a recycled PFN never leaks previous data. */
        if (g_awe_fd >= 0) {
            static const uint8_t zeros[4096] = {};
            (void)pwrite(g_awe_fd, zeros, sizeof(zeros), (off_t)(slot * 4096ull));
        }
        g_awe_free_slots.push_back(slot);
        freed++;
    }
    *num_pages = freed;
    return TRUE;
}

static WINAPI BOOL tt_MapUserPhysicalPages(void *addr, ULONG_PTR num_pages, ULONG_PTR *pfn_array)
{
    if (!addr || ((uintptr_t)addr & 0xFFFu) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (num_pages == 0) return TRUE;
    if (pfn_array && !probe_read(pfn_array, (size_t)num_pages * sizeof(ULONG_PTR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    uint8_t *base = (uint8_t *)addr;
    if (!pfn_array) {
        void *r = mmap(base, (size_t)num_pages * 4096u, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r == MAP_FAILED) {
            tt_set_last_error(ERROR_INVALID_ADDRESS);
            return FALSE;
        }
        return TRUE;
    }

    tt::ScopedLock lk(g_awe_lock);
    if (g_awe_fd < 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Validate all PFNs before modifying any page mappings. */
    std::vector<uint64_t> slots;
    slots.reserve((size_t)num_pages);
    for (ULONG_PTR i = 0; i < num_pages; i++) {
        auto it = g_awe_pfn_to_slot.find(pfn_array[i]);
        if (it == g_awe_pfn_to_slot.end()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        slots.push_back(it->second);
    }
    for (ULONG_PTR i = 0; i < num_pages; i++) {
        void *r = mmap(base + i * 4096u, 4096u, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_FIXED, g_awe_fd, (off_t)(slots[i] * 4096ull));
        if (r == MAP_FAILED) {
            tt_set_last_error(ERROR_INVALID_ADDRESS);
            return FALSE;
        }
    }
    return TRUE;
}

/* ============================================================================
 * 2. VM / File Mapping / System File Cache / HeapSummary / CopyMemoryNonTemporal
 * ============================================================================ */

static pthread_mutex_t g_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static SIZE_T g_cache_min = 1024u * 1024u;
static SIZE_T g_cache_max = 64u * 1024u * 1024u;
static DWORD g_cache_flags = 0;

static WINAPI BOOL tt_GetSystemFileCacheSize(SIZE_T *min_size, SIZE_T *max_size, DWORD *flags)
{
    if (!min_size || !max_size || !flags ||
        !probe_write(min_size, sizeof(*min_size)) ||
        !probe_write(max_size, sizeof(*max_size)) ||
        !probe_write(flags, sizeof(*flags))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_cache_lock);
    *min_size = g_cache_min;
    *max_size = g_cache_max;
    *flags = g_cache_flags;
    return TRUE;
}

static WINAPI BOOL tt_SetSystemFileCacheSize(SIZE_T min_size, SIZE_T max_size, DWORD flags)
{
    if (flags & ~0x3u /* FILE_CACHE_MAX_HARD_ENABLE|DISABLE */) {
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

struct PROCESS_HEAP_ENTRY_K32 {
    void *lpData;
    DWORD cbData;
    BYTE cbOverhead;
    BYTE iRegionIndex;
    WORD wFlags;
    union {
        struct { HANDLE hMem; DWORD dwReserved[3]; } Block;
        struct { DWORD dwCommittedSize, dwUnCommittedSize; void *lpFirstBlock, *lpLastBlock; } Region;
    };
};

struct HEAP_SUMMARY_ {
    DWORD cb;
    SIZE_T cbAllocated;
    SIZE_T cbCommitted;
    SIZE_T cbReserved;
    SIZE_T cbMaxReserve;
};

static WINAPI BOOL tt_HeapSummary(HANDLE heap, DWORD flags, HEAP_SUMMARY_ *summary)
{
    if (flags != 0 || !heap || !summary || !probe_write(summary, sizeof(*summary))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (summary->cb != sizeof(*summary)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    static void *s_walk, *s_lock, *s_unlock, *s_get_proc_heap;
    auto pWalk = k32_fn<BOOL (WINAPI *)(HANDLE, PROCESS_HEAP_ENTRY_K32 *)>(&s_walk, "HeapWalk");
    auto pLock = k32_fn<BOOL (WINAPI *)(HANDLE)>(&s_lock, "HeapLock");
    auto pUnlock = k32_fn<BOOL (WINAPI *)(HANDLE)>(&s_unlock, "HeapUnlock");
    auto pProcHeap = k32_fn<HANDLE (WINAPI *)(void)>(&s_get_proc_heap, "GetProcessHeap");

    if (!pWalk) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    SIZE_T allocated = 0, committed = 0, reserved = 0;
    BOOL locked = pLock ? pLock(heap) : FALSE;
    PROCESS_HEAP_ENTRY_K32 e{};
    bool walked_any = false;
    while (pWalk(heap, &e)) {
        walked_any = true;
        if (e.wFlags & 0x0001u /* PROCESS_HEAP_REGION */) {
            committed += e.Region.dwCommittedSize;
            reserved += (SIZE_T)e.Region.dwCommittedSize + (SIZE_T)e.Region.dwUnCommittedSize;
        } else if (e.wFlags & 0x0004u /* PROCESS_HEAP_ENTRY_BUSY */) {
            allocated += e.cbData;
        }
    }
    DWORD walk_err = tt_get_last_error();
    if (locked && pUnlock) pUnlock(heap);

    if (!walked_any && walk_err != ERROR_NO_MORE_ITEMS) {
        tt_set_last_error(walk_err ? walk_err : ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!walked_any && pProcHeap && heap == pProcHeap()) {
        /* Process heap uses glibc allocator directly; report live process arena stats. */
        struct tt_mem m{};
        tt_mem_snapshot(&m);
        SIZE_T bytes = (SIZE_T)(m.charge_kb * 1024ull);
        if (!bytes) bytes = 4u * 1024u * 1024u;
        allocated = bytes / 4u;
        committed = bytes;
        reserved = bytes;
    }
    summary->cbAllocated = allocated;
    summary->cbCommitted = committed;
    summary->cbReserved = reserved;
    summary->cbMaxReserve = reserved;
    return TRUE;
}

static WINAPI void *tt_VirtualAllocFromApp(void *addr, SIZE_T size, ULONG type, ULONG prot)
{
    /* FromApp disallows PAGE_EXECUTE* unless explicit codegen capability, but accepts normal protections;
     * Windows rejects PAGE_EXECUTE_READWRITE (0x40) and PAGE_EXECUTE_WRITECOPY (0x80). */
    DWORD base_prot = prot & 0xFFu;
    if (base_prot == 0x40u || base_prot == 0x80u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    static void *s_va;
    auto pVA = k32_fn<void *(WINAPI *)(void *, SIZE_T, DWORD, DWORD)>(&s_va, "VirtualAlloc");
    return pVA ? pVA(addr, size, type, prot) : nullptr;
}

static WINAPI BOOL tt_VirtualProtectFromApp(void *addr, SIZE_T size, ULONG new_prot, ULONG *old_prot)
{
    DWORD base_prot = new_prot & 0xFFu;
    if (base_prot == 0x40u || base_prot == 0x80u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_vp;
    auto pVP = k32_fn<BOOL (WINAPI *)(void *, SIZE_T, DWORD, DWORD *)>(&s_vp, "VirtualProtect");
    return pVP ? pVP(addr, size, new_prot, (DWORD *)old_prot) : FALSE;
}

static WINAPI HANDLE tt_OpenFileMappingFromApp(ULONG desired_access, BOOL inherit, const WCHAR *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    static void *s_ofm;
    auto pOFM = k32_fn<HANDLE (WINAPI *)(DWORD, BOOL, const WCHAR *)>(&s_ofm, "OpenFileMappingW");
    return pOFM ? pOFM(desired_access, inherit, name) : nullptr;
}

static WINAPI BOOL tt_UnmapViewOfFile2(HANDLE process, void *base, ULONG flags)
{
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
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
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (info_class != 0 /* MemoryRegionInfo */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ret_size && !probe_write(ret_size, sizeof(*ret_size))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (size < sizeof(WIN32_MEMORY_REGION_INFORMATION_) || !info) {
        if (ret_size) *ret_size = sizeof(WIN32_MEMORY_REGION_INFORMATION_);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!probe_write(info, sizeof(WIN32_MEMORY_REGION_INFORMATION_))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    static void *s_vq;
    auto pVQ = k32_fn<SIZE_T (WINAPI *)(HANDLE, const void *, MEMORY_BASIC_INFORMATION_K32 *, SIZE_T)>(&s_vq, "VirtualQueryEx");
    MEMORY_BASIC_INFORMATION_K32 mbi{};
    if (!pVQ || !pVQ(process, addr, &mbi, sizeof(mbi)) || mbi.State == 0x10000u /* MEM_FREE */) {
        tt_set_last_error(ERROR_INVALID_ADDRESS);
        return FALSE;
    }

    /* Walk contiguous sub-regions belonging to the same AllocationBase to compute total RegionSize and CommitSize. */
    SIZE_T total_size = 0, commit_size = 0;
    const uint8_t *cur = (const uint8_t *)mbi.AllocationBase;
    for (int guard = 0; guard < 4096; guard++) {
        MEMORY_BASIC_INFORMATION_K32 sub{};
        if (!pVQ(process, cur, &sub, sizeof(sub))) break;
        if (sub.State == 0x10000u || sub.AllocationBase != mbi.AllocationBase || !sub.RegionSize) break;
        total_size += sub.RegionSize;
        if (sub.State == 0x1000u /* MEM_COMMIT */) commit_size += sub.RegionSize;
        cur += sub.RegionSize;
    }
    if (!total_size) {
        total_size = mbi.RegionSize;
        commit_size = (mbi.State == 0x1000u) ? mbi.RegionSize : 0;
    }

    WIN32_MEMORY_REGION_INFORMATION_ out{};
    out.AllocationBase = mbi.AllocationBase;
    out.AllocationProtect = mbi.AllocationProtect;
    out.Flags = (mbi.Type == 0x20000u /* MEM_PRIVATE */) ? 0x1u /* Private */
              : (mbi.Type == 0x40000u /* MEM_MAPPED */)  ? 0x2u /* MappedDataFile */
              : (mbi.Type == 0x1000000u /* MEM_IMAGE */) ? 0x4u /* MappedImage */ : 0u;
    out.RegionSize = total_size;
    out.CommitSize = commit_size;
    memcpy(info, &out, sizeof(out));
    if (ret_size) *ret_size = sizeof(out);
    return TRUE;
}

static WINAPI void tt_CopyMemoryNonTemporal(void *dst, const void *src, SIZE_T len)
{
    if (!len || !dst || !src) return;
    memmove(dst, src, len);
    __sync_synchronize();
}

/* ============================================================================
 * 3. Auxiliary Counters & Time / Timezone
 * ============================================================================ */

static WINAPI HRESULT tt_ConvertAuxiliaryCounterToPerformanceCounter(ULONGLONG aux, ULONGLONG *perf, ULONGLONG *err)
{
    if (!perf || !probe_write(perf, sizeof(*perf))) return (HRESULT)0x80070057; /* E_INVALIDARG */
    if (err && !probe_write(err, sizeof(*err))) return (HRESULT)0x80070057;
    /* Titania maps auxiliary counter 1:1 with the monotonic QPC counter (10 MHz). */
    *perf = aux;
    if (err) *err = 0;
    return S_OK;
}

static WINAPI HRESULT tt_ConvertPerformanceCounterToAuxiliaryCounter(ULONGLONG perf, ULONGLONG *aux, ULONGLONG *err)
{
    if (!aux || !probe_write(aux, sizeof(*aux))) return (HRESULT)0x80070057;
    if (err && !probe_write(err, sizeof(*err))) return (HRESULT)0x80070057;
    *aux = perf;
    if (err) *err = 0;
    return S_OK;
}

static pthread_mutex_t g_time_adj_lock = PTHREAD_MUTEX_INITIALIZER;
static DWORD g_time_adj = 156250;
static BOOL g_time_adj_disabled = TRUE;

static WINAPI BOOL tt_SetSystemTimeAdjustment(DWORD adjustment, BOOL disable)
{
    if (!disable && adjustment == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_time_adj_lock);
    g_time_adj_disabled = disable ? TRUE : FALSE;
    if (!disable) g_time_adj = adjustment;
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
    if (!tzi || !probe_read(tzi, sizeof(*tzi))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_tz_override_lock);
    g_tz_override = *tzi;
    g_tz_has_override = true;
    return TRUE;
}

static bool resolve_dtzi_for_year(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz, WORD year, TIME_ZONE_INFORMATION_K32 *out)
{
    static void *s_gtzi_y, *s_gtzi;
    auto pForYear = k32_fn<BOOL (WINAPI *)(USHORT, const DYNAMIC_TIME_ZONE_INFORMATION_K32 *, TIME_ZONE_INFORMATION_K32 *)>(&s_gtzi_y, "GetTimeZoneInformationForYear");
    auto pGtzi = k32_fn<DWORD (WINAPI *)(TIME_ZONE_INFORMATION_K32 *)>(&s_gtzi, "GetTimeZoneInformation");
    if (!dtz) {
        {
            tt::ScopedLock lk(g_tz_override_lock);
            if (g_tz_has_override) { *out = g_tz_override; return true; }
        }
        return pGtzi && pGtzi(out) != (DWORD)-1;
    }
    if (!dtz->DynamicDaylightTimeDisabled && dtz->TimeZoneKeyName[0] && pForYear) {
        if (pForYear(year, dtz, out)) return true;
    }
    *out = dtz->tz;
    return true;
}

static WINAPI BOOL tt_SystemTimeToTzSpecificLocalTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz,
                                                        const SYSTEMTIME_K32 *utc, SYSTEMTIME_K32 *local)
{
    if (!utc || !local || !probe_read(utc, sizeof(*utc)) || !probe_write(local, sizeof(*local))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dtz && !probe_read(dtz, sizeof(*dtz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TIME_ZONE_INFORMATION_K32 tz{};
    if (!resolve_dtzi_for_year(dtz, utc->wYear, &tz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_conv;
    auto pConv = k32_fn<BOOL (WINAPI *)(const TIME_ZONE_INFORMATION_K32 *, const SYSTEMTIME_K32 *, SYSTEMTIME_K32 *)>(&s_conv, "SystemTimeToTzSpecificLocalTime");
    return pConv ? pConv(&tz, utc, local) : FALSE;
}

static WINAPI BOOL tt_TzSpecificLocalTimeToSystemTimeEx(const DYNAMIC_TIME_ZONE_INFORMATION_K32 *dtz,
                                                        const SYSTEMTIME_K32 *local, SYSTEMTIME_K32 *utc)
{
    if (!local || !utc || !probe_read(local, sizeof(*local)) || !probe_write(utc, sizeof(*utc))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dtz && !probe_read(dtz, sizeof(*dtz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TIME_ZONE_INFORMATION_K32 tz{};
    if (!resolve_dtzi_for_year(dtz, local->wYear, &tz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_conv;
    auto pConv = k32_fn<BOOL (WINAPI *)(const TIME_ZONE_INFORMATION_K32 *, const SYSTEMTIME_K32 *, SYSTEMTIME_K32 *)>(&s_conv, "TzSpecificLocalTimeToSystemTime");
    return pConv ? pConv(&tz, local, utc) : FALSE;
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

static void *local_alloc_zero(SIZE_T n)
{
    static void *s_la;
    auto pLA = k32_fn<void *(WINAPI *)(UINT, SIZE_T)>(&s_la, "LocalAlloc");
    return pLA ? pLA(0x40u /* LMEM_FIXED | LMEM_ZEROINIT */, n) : nullptr;
}

static void local_free_ptr(void *p)
{
    if (!p) return;
    static void *s_lf;
    auto pLF = k32_fn<void *(WINAPI *)(void *)>(&s_lf, "LocalFree");
    if (pLF) pLF(p);
}

static WINAPI BOOL tt_DeriveCapabilitySidsFromName(const WCHAR *cap_name, void ***cap_group_sids,
                                                   DWORD *cap_group_sid_count, void ***cap_sids,
                                                   DWORD *cap_sid_count)
{
    if (!cap_name || !cap_group_sids || !cap_group_sid_count || !cap_sids || !cap_sid_count ||
        !probe_write(cap_group_sids, sizeof(*cap_group_sids)) ||
        !probe_write(cap_group_sid_count, sizeof(*cap_group_sid_count)) ||
        !probe_write(cap_sids, sizeof(*cap_sids)) ||
        !probe_write(cap_sid_count, sizeof(*cap_sid_count))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    size_t len = 0;
    while (len < 1024 && probe_read(cap_name + len, sizeof(WCHAR)) && cap_name[len]) len++;
    if (len == 0 || len >= 1024) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Uppercase UTF-16LE for deterministic Windows capability SHA-256 derivation. */
    std::vector<uint8_t> upper_le(len * 2u);
    std::string ascii_lower;
    ascii_lower.reserve(len);
    for (size_t i = 0; i < len; i++) {
        WCHAR ch = cap_name[i];
        WCHAR up = (ch >= 'a' && ch <= 'z') ? (WCHAR)(ch - 32) : ch;
        upper_le[i * 2] = (uint8_t)(up & 0xFFu);
        upper_le[i * 2 + 1] = (uint8_t)((up >> 8) & 0xFFu);
        if (ch < 128) ascii_lower.push_back((char)tolower((unsigned char)ch));
    }

    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256(upper_le.data(), upper_le.size(), digest);
    DWORD r[8];
    for (int i = 0; i < 8; i++) {
        r[i] = (DWORD)digest[i * 4] | ((DWORD)digest[i * 4 + 1] << 8) |
               ((DWORD)digest[i * 4 + 2] << 16) | ((DWORD)digest[i * 4 + 3] << 24);
    }

    /* Check legacy Windows 8 well-known capabilities (S-1-15-3-1..12). */
    static const struct { const char *name; DWORD rid; } legacy_caps[] = {
        { "internetclient", 1 }, { "internetclientserver", 2 }, { "privatenetworkclientserver", 3 },
        { "pictureslibrary", 4 }, { "videoslibrary", 5 }, { "musiclibrary", 6 },
        { "documentslibrary", 7 }, { "sharedusercertificates", 8 }, { "enterpriseauthentication", 9 },
        { "removablestorage", 10 }, { "appointments", 11 }, { "contacts", 12 },
    };
    DWORD legacy_rid = 0;
    for (const auto &lc : legacy_caps) {
        if (ascii_lower == lc.name) { legacy_rid = lc.rid; break; }
    }

    /* Group SID: S-1-5-32-r0..r7 (NT Authority = 5, SubAuthCount = 9) */
    SID_RAW grp{};
    grp.Revision = 1;
    grp.SubAuthorityCount = 9;
    grp.IdentifierAuthority[5] = 5;
    grp.SubAuthority[0] = 32;
    for (int i = 0; i < 8; i++) grp.SubAuthority[i + 1] = r[i];

    /* Capability SID: S-1-15-3-<rid> (legacy) or S-1-15-3-1024-r0..r7 (named) */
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

    *cap_group_sids = grp_arr;
    *cap_group_sid_count = 1;
    *cap_sids = cap_arr;
    *cap_sid_count = 1;
    return TRUE;
}

static WINAPI BOOL tt_SetCachedSigningLevel(HANDLE *source_files, ULONG source_count, ULONG flags, HANDLE target_file)
{
    if ((source_count && (!source_files || !probe_read(source_files, source_count * sizeof(HANDLE)))) ||
        (flags & ~0x1Fu)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (target_file && target_file != INVALID_HANDLE_VALUE) {
        tt::Ref o = tt::handle(target_file, TT_OBJ_FILE);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_IsEnclaveTypeSupported(DWORD enclave_type)
{
    /* ENCLAVE_TYPE_SGX (1), ENCLAVE_TYPE_SGX2 (2), ENCLAVE_TYPE_VBS (0x10), ENCLAVE_TYPE_VBS_BASIC (0x11):
     * No hardware enclave / VBS is exposed in the user-mode compatibility runtime. */
    if (enclave_type == 1u || enclave_type == 2u || enclave_type == 0x10u || enclave_type == 0x11u) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI HRESULT tt_GetIntegratedDisplaySize(double *size_in_inches)
{
    if (!size_in_inches || !probe_write(size_in_inches, sizeof(*size_in_inches)))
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
    if (!caps || !probe_write(caps, sizeof(*caps))) return (HRESULT)0x80004003; /* E_POINTER */
    caps->MaxVersion = 3u; /* IORING_VERSION_3 */
    caps->MaxSubmissionQueueSize = 0x10000u;
    caps->MaxCompletionQueueSize = 0x20000u;
    caps->FeatureFlags = 0u;
    return S_OK;
}

/* ComputerName / DnsHostnameToComputerName */
static bool valid_computer_name_w(const WCHAR *name, size_t max_len)
{
    if (!name) return false;
    size_t len = 0;
    while (len <= max_len && probe_read(name + len, sizeof(WCHAR)) && name[len]) {
        WCHAR c = name[len];
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|' || c == ' ')
            return false;
        len++;
    }
    return len > 0 && len <= max_len;
}

static WINAPI BOOL tt_SetComputerNameExW(int type, const WCHAR *buf)
{
    if (!buf || !valid_computer_name_w(buf, (type == 4 /* PhysicalNetBIOS */) ? 15u : 63u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (type < 4 || type > 6) {
        /* Windows SetComputerNameEx only accepts PhysicalNetBIOS(4), PhysicalDnsHostname(5), PhysicalDnsDomain(6). */
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Persist to registry HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName (or Tcpip\Parameters). */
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
            DWORD bytes = (DWORD)((tt_wcslen(buf) + 1) * sizeof(WCHAR));
            pSet(hk, val, 0, 1u /* REG_SZ */, (const BYTE *)buf, bytes);
            pClose(hk);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_SetComputerNameExA(int type, const char *buf)
{
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(buf);
    return tt_SetComputerNameExW(type, w.c_str());
}

static WINAPI BOOL tt_SetComputerNameW(const WCHAR *buf)
{
    return tt_SetComputerNameExW(4 /* ComputerNamePhysicalNetBIOS */, buf);
}

static WINAPI BOOL tt_SetComputerNameA(const char *buf)
{
    return tt_SetComputerNameExA(4 /* ComputerNamePhysicalNetBIOS */, buf);
}

static WINAPI BOOL tt_DnsHostnameToComputerNameExW(const WCHAR *hostname, WCHAR *computer_name, DWORD *size)
{
    if (!hostname || !size || !probe_write(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string out;
    for (size_t i = 0; i < 256 && probe_read(hostname + i, sizeof(WCHAR)) && hostname[i]; i++) {
        WCHAR c = hostname[i];
        if (c == '.') break;
        if (out.size() >= 15u) break;
        if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 32);
        out.push_back((char16_t)c);
    }
    DWORD len = (DWORD)out.size();
    if (!computer_name || *size < len + 1) {
        *size = len + 1;
        tt_set_last_error(234 /* ERROR_MORE_DATA */);
        return FALSE;
    }
    if (!probe_write(computer_name, (size_t)(len + 1) * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    for (DWORD i = 0; i < len; i++) computer_name[i] = (WCHAR)out[i];
    computer_name[len] = 0;
    *size = len;
    return TRUE;
}

static WINAPI BOOL tt_DnsHostnameToComputerNameW(const WCHAR *hostname, WCHAR *computer_name, DWORD *size)
{
    BOOL ok = tt_DnsHostnameToComputerNameExW(hostname, computer_name, size);
    if (!ok && tt_get_last_error() == 234 /* ERROR_MORE_DATA */)
        tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
    return ok;
}

static WINAPI BOOL tt_DnsHostnameToComputerNameA(const char *hostname, char *computer_name, DWORD *size)
{
    if (!hostname || !size || !probe_write(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::A16 wh(hostname);
    WCHAR wout[32]{};
    DWORD wlen = 32;
    if (!tt_DnsHostnameToComputerNameW(wh.c_str(), wout, &wlen)) return FALSE;
    if (!computer_name || *size < wlen + 1) {
        *size = wlen + 1;
        tt_set_last_error(111 /* ERROR_BUFFER_OVERFLOW */);
        return FALSE;
    }
    if (!probe_write(computer_name, (size_t)(wlen + 1))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    for (DWORD i = 0; i <= wlen; i++) computer_name[i] = (char)(wout[i] & 0xFFu);
    *size = wlen;
    return TRUE;
}

/* KernelBase internal global data & quirks & predefined registry handle table */
struct KERNELBASE_GLOBAL_DATA_ {
    DWORD version;
    DWORD flags;
    void *reserved[14];
};
static KERNELBASE_GLOBAL_DATA_ g_kernelbase_global = { 1, 0, {} };

static WINAPI void *tt_KernelBaseGetGlobalData(void)
{
    return &g_kernelbase_global;
}

static WINAPI BOOL tt_QuirkIsEnabled3(void *unk1, void *unk2)
{
    /* Compatibility quirks: default disabled (modern Windows 10 behavior). */
    if (!unk1 && !unk2) return FALSE;
    return FALSE;
}

static pthread_mutex_t g_predef_lock = PTHREAD_MUTEX_INITIALIZER;
static HKEY g_predef_remap[8] = {};
static bool g_predef_disabled[8] = {};

static int predef_key_index(HKEY hkey)
{
    ULONG v = (ULONG)(uintptr_t)hkey;
    if (v >= 0x80000000u && v <= 0x80000007u) return (int)(v - 0x80000000u);
    return -1;
}

static WINAPI NTSTATUS tt_DisablePredefinedHandleTableInternal(HKEY hkey)
{
    int idx = predef_key_index(hkey);
    if (idx < 0) return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
    tt::ScopedLock lk(g_predef_lock);
    g_predef_disabled[idx] = true;
    if (g_predef_remap[idx]) {
        tt_handle_close(g_predef_remap[idx]);
        g_predef_remap[idx] = nullptr;
    }
    return 0;
}

static WINAPI NTSTATUS tt_RemapPredefinedHandleInternal(HKEY hkey, HKEY override_key)
{
    int idx = predef_key_index(hkey);
    if (idx < 0) return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
    HKEY dup = nullptr;
    if (override_key) {
        static void *s_dup;
        auto pDup = k32_fn<BOOL (WINAPI *)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD)>(&s_dup, "DuplicateHandle");
        if (!pDup || !pDup((HANDLE)(LONG_PTR)-1, override_key, (HANDLE)(LONG_PTR)-1, &dup, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */))
            return (NTSTATUS)0xC0000008;
    }
    tt::ScopedLock lk(g_predef_lock);
    if (g_predef_remap[idx]) tt_handle_close(g_predef_remap[idx]);
    g_predef_remap[idx] = dup;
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
 * 5. Resource Enumeration Ex + PE Resource Updater (Begin/Update/EndUpdateResource)
 * ============================================================================ */

typedef BOOL (WINAPI *ENUMRESTYPEPROCW_)(HMODULE, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESTYPEPROCA_)(HMODULE, LPSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESNAMEPROCW_)(HMODULE, LPCWSTR, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *ENUMRESNAMEPROCA_)(HMODULE, LPCSTR, LPSTR, LONG_PTR);

static WINAPI BOOL tt_EnumResourceTypesExW(HMODULE h, ENUMRESTYPEPROCW_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    (void)lang;
    if (flags & ~0xBu /* RESOURCE_ENUM_LN | MUI | VALIDATE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!fn) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u /* RESOURCE_ENUM_LN */)) return TRUE;
    static void *s_ert;
    auto pERT = k32_fn<BOOL (WINAPI *)(HMODULE, ENUMRESTYPEPROCW_, LONG_PTR)>(&s_ert, "EnumResourceTypesW");
    return pERT ? pERT(h, fn, lp) : FALSE;
}

static WINAPI BOOL tt_EnumResourceTypesExA(HMODULE h, ENUMRESTYPEPROCA_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    (void)lang;
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!fn) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u)) return TRUE;
    static void *s_ert;
    auto pERT = k32_fn<BOOL (WINAPI *)(HMODULE, ENUMRESTYPEPROCA_, LONG_PTR)>(&s_ert, "EnumResourceTypesA");
    return pERT ? pERT(h, fn, lp) : FALSE;
}

struct EnumNameLangCtxW {
    ENUMRESNAMEPROCW_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL check_lang_match_w(HMODULE, LPCWSTR, LPCWSTR, WORD l, LONG_PTR ctx)
{
    bool *found = (bool *)ctx;
    (void)l;
    *found = true;
    return FALSE;
}

static WINAPI BOOL enum_name_filter_w(HMODULE h, LPCWSTR type, LPWSTR name, LONG_PTR ctx_ptr)
{
    auto *c = (EnumNameLangCtxW *)ctx_ptr;
    if (c->lang) {
        static void *s_erl;
        auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, BOOL (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExW");
        bool matched = false;
        if (pERL) pERL(h, type, name, check_lang_match_w, (LONG_PTR)&matched, 1u, c->lang);
        if (!matched) return TRUE;
    }
    return c->fn(h, type, name, c->lp);
}

static WINAPI BOOL tt_EnumResourceNamesExW(HMODULE h, LPCWSTR type, ENUMRESNAMEPROCW_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!fn) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u)) return TRUE;
    static void *s_ern;
    auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCWSTR, ENUMRESNAMEPROCW_, LONG_PTR)>(&s_ern, "EnumResourceNamesW");
    if (!pERN) return FALSE;
    if (!lang) return pERN(h, type, fn, lp);
    EnumNameLangCtxW ctx{ fn, lp, lang };
    return pERN(h, type, enum_name_filter_w, (LONG_PTR)&ctx);
}

struct EnumNameLangCtxA {
    ENUMRESNAMEPROCA_ fn;
    LONG_PTR lp;
    WORD lang;
};

static WINAPI BOOL check_lang_match_a(HMODULE, LPCSTR, LPCSTR, WORD l, LONG_PTR ctx)
{
    bool *found = (bool *)ctx;
    (void)l;
    *found = true;
    return FALSE;
}

static WINAPI BOOL enum_name_filter_a(HMODULE h, LPCSTR type, LPSTR name, LONG_PTR ctx_ptr)
{
    auto *c = (EnumNameLangCtxA *)ctx_ptr;
    if (c->lang) {
        static void *s_erl;
        auto pERL = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, BOOL (WINAPI *)(HMODULE, LPCSTR, LPCSTR, WORD, LONG_PTR), LONG_PTR, DWORD, WORD)>(&s_erl, "EnumResourceLanguagesExA");
        bool matched = false;
        if (pERL) pERL(h, type, name, check_lang_match_a, (LONG_PTR)&matched, 1u, c->lang);
        if (!matched) return TRUE;
    }
    return c->fn(h, type, name, c->lp);
}

static WINAPI BOOL tt_EnumResourceNamesExA(HMODULE h, LPCSTR type, ENUMRESNAMEPROCA_ fn, LONG_PTR lp, DWORD flags, WORD lang)
{
    if (flags & ~0xBu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!fn) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (flags && !(flags & 1u)) return TRUE;
    static void *s_ern;
    auto pERN = k32_fn<BOOL (WINAPI *)(HMODULE, LPCSTR, ENUMRESNAMEPROCA_, LONG_PTR)>(&s_ern, "EnumResourceNamesA");
    if (!pERN) return FALSE;
    if (!lang) return pERN(h, type, fn, lp);
    EnumNameLangCtxA ctx{ fn, lp, lang };
    return pERN(h, type, enum_name_filter_a, (LONG_PTR)&ctx);
}

/* ---- PE .rsrc updater (BeginUpdateResource / UpdateResource / EndUpdateResource) ---- */

struct ResIdKey {
    bool is_str = false;
    WORD id = 0;
    std::u16string str;
    bool operator<(const ResIdKey &o) const
    {
        if (is_str != o.is_str) return is_str > o.is_str; /* PE .rsrc puts named entries before ID entries */
        if (is_str) return str < o.str;
        return id < o.id;
    }
};

struct ResUpdateCtx {
    std::string unix_path;
    std::vector<uint8_t> pe_bytes;
    /* type -> name -> lang -> payload */
    std::map<ResIdKey, std::map<ResIdKey, std::map<WORD, std::vector<uint8_t>>>> tree;
};

static pthread_mutex_t g_resupd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<ResUpdateCtx *> g_resupd_active;

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t align_up(uint32_t v, uint32_t a) { return a ? ((v + a - 1u) / a) * a : v; }

static bool pe_rva_to_file(const std::vector<uint8_t> &pe, uint32_t sec_off, uint16_t nsec, uint32_t rva, uint32_t *out_off)
{
    for (uint16_t i = 0; i < nsec; i++) {
        size_t o = sec_off + (size_t)i * 40u;
        if (o + 40u > pe.size()) return false;
        uint32_t va = rd32(&pe[o + 12]);
        uint32_t raw_sz = rd32(&pe[o + 16]);
        uint32_t raw_ptr = rd32(&pe[o + 20]);
        uint32_t vsz = rd32(&pe[o + 8]);
        uint32_t span = std::max(raw_sz, vsz);
        if (rva >= va && rva < va + span && (rva - va) < raw_sz) {
            *out_off = raw_ptr + (rva - va);
            return *out_off < pe.size();
        }
    }
    return false;
}

static bool parse_rsrc_id(const uint8_t *rsrc, size_t rsrc_sz, uint32_t name_field, ResIdKey &out)
{
    if (!(name_field & 0x80000000u)) {
        out.is_str = false;
        out.id = (WORD)(name_field & 0xFFFFu);
        return true;
    }
    uint32_t off = name_field & 0x7FFFFFFFu;
    if (off + 2u > rsrc_sz) return false;
    uint16_t len = rd16(rsrc + off);
    if (off + 2u + (size_t)len * 2u > rsrc_sz) return false;
    out.is_str = true;
    out.str.resize(len);
    for (uint16_t i = 0; i < len; i++) out.str[i] = rd16(rsrc + off + 2u + i * 2u);
    return true;
}

static void parse_existing_rsrc(ResUpdateCtx &ctx)
{
    const auto &pe = ctx.pe_bytes;
    if (pe.size() < 0x40 || pe[0] != 'M' || pe[1] != 'Z') return;
    uint32_t pe_off = rd32(&pe[0x3C]);
    if (pe_off + 24u > pe.size() || memcmp(&pe[pe_off], "PE\0\0", 4) != 0) return;
    uint16_t nsec = rd16(&pe[pe_off + 6]);
    uint16_t opt_sz = rd16(&pe[pe_off + 20]);
    uint32_t opt_off = pe_off + 24u;
    uint32_t sec_off = opt_off + opt_sz;
    if (sec_off > pe.size() || opt_sz < 96u) return;
    uint16_t magic = rd16(&pe[opt_off]);
    uint32_t dd_off = opt_off + (magic == 0x20Bu ? 112u : 96u);
    if (dd_off + 3u * 8u > opt_off + opt_sz) return;
    uint32_t rsrc_rva = rd32(&pe[dd_off + 2u * 8u]);
    uint32_t rsrc_sz = rd32(&pe[dd_off + 2u * 8u + 4u]);
    if (!rsrc_rva || !rsrc_sz) return;
    uint32_t rsrc_foff = 0;
    if (!pe_rva_to_file(pe, sec_off, nsec, rsrc_rva, &rsrc_foff)) return;
    if ((size_t)rsrc_foff + rsrc_sz > pe.size()) rsrc_sz = (uint32_t)(pe.size() - rsrc_foff);
    const uint8_t *rsrc = &pe[rsrc_foff];

    auto walk_dir = [&](uint32_t off, uint16_t &total) -> const uint8_t * {
        if ((size_t)off + 16u > rsrc_sz) return nullptr;
        uint16_t nn = rd16(rsrc + off + 12);
        uint16_t ni = rd16(rsrc + off + 14);
        total = (uint16_t)(nn + ni);
        if ((size_t)off + 16u + (size_t)total * 8u > rsrc_sz) return nullptr;
        return rsrc + off + 16u;
    };

    uint16_t nt = 0;
    const uint8_t *te = walk_dir(0, nt);
    if (!te) return;
    for (uint16_t i = 0; i < nt; i++) {
        uint32_t tname = rd32(te + i * 8u), toff = rd32(te + i * 8u + 4u);
        if (!(toff & 0x80000000u)) continue;
        ResIdKey tk;
        if (!parse_rsrc_id(rsrc, rsrc_sz, tname, tk)) continue;
        uint16_t nn = 0;
        const uint8_t *ne = walk_dir(toff & 0x7FFFFFFFu, nn);
        if (!ne) continue;
        for (uint16_t j = 0; j < nn; j++) {
            uint32_t nname = rd32(ne + j * 8u), noff = rd32(ne + j * 8u + 4u);
            if (!(noff & 0x80000000u)) continue;
            ResIdKey nk;
            if (!parse_rsrc_id(rsrc, rsrc_sz, nname, nk)) continue;
            uint16_t nl = 0;
            const uint8_t *le = walk_dir(noff & 0x7FFFFFFFu, nl);
            if (!le) continue;
            for (uint16_t k = 0; k < nl; k++) {
                uint32_t lname = rd32(le + k * 8u), loff = rd32(le + k * 8u + 4u);
                if (loff & 0x80000000u) continue;
                if ((size_t)loff + 16u > rsrc_sz) continue;
                uint32_t data_rva = rd32(rsrc + loff);
                uint32_t data_sz = rd32(rsrc + loff + 4u);
                uint32_t data_foff = 0;
                if (!pe_rva_to_file(pe, sec_off, nsec, data_rva, &data_foff)) continue;
                if ((size_t)data_foff + data_sz > pe.size()) continue;
                ctx.tree[tk][nk][(WORD)(lname & 0xFFFFu)].assign(pe.begin() + data_foff, pe.begin() + data_foff + data_sz);
            }
        }
    }
}

static bool build_rsrc_section(const ResUpdateCtx &ctx, uint32_t base_rva, std::vector<uint8_t> &out)
{
    out.clear();
    if (ctx.tree.empty()) return true;

    /* Pass 1: compute directory sizes, string table, data entries, and payloads. */
    size_t dir_bytes = 16u + ctx.tree.size() * 8u;
    size_t data_entry_count = 0;
    std::map<std::u16string, uint32_t> str_offs;

    for (const auto &[tk, names] : ctx.tree) {
        if (tk.is_str) str_offs.emplace(tk.str, 0u);
        dir_bytes += 16u + names.size() * 8u;
        for (const auto &[nk, langs] : names) {
            if (nk.is_str) str_offs.emplace(nk.str, 0u);
            dir_bytes += 16u + langs.size() * 8u;
            data_entry_count += langs.size();
        }
    }

    size_t data_entries_off = dir_bytes;
    size_t str_table_off = data_entries_off + data_entry_count * 16u;
    size_t cur_str = str_table_off;
    for (auto &[s, off] : str_offs) {
        off = (uint32_t)cur_str;
        cur_str += 2u + s.size() * 2u;
    }
    size_t payload_off = align_up((uint32_t)cur_str, 4u);
    size_t total_sz = payload_off;
    for (const auto &[tk, names] : ctx.tree)
        for (const auto &[nk, langs] : names)
            for (const auto &[lang, bytes] : langs)
                total_sz += align_up((uint32_t)bytes.size(), 4u);

    out.assign(total_sz, 0);

    /* Write string table. */
    for (const auto &[s, off] : str_offs) {
        wr16(&out[off], (uint16_t)s.size());
        for (size_t i = 0; i < s.size(); i++) wr16(&out[off + 2u + i * 2u], (uint16_t)s[i]);
    }

    /* Emit 3-level directories + data entries + payloads. */
    size_t cur_dir = 0;
    size_t cur_de = data_entries_off;
    size_t cur_pay = payload_off;

    auto emit_dir_hdr = [&](size_t at, uint16_t n_named, uint16_t n_id) {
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

                wr32(&out[cur_de], base_rva + (uint32_t)cur_pay);
                wr32(&out[cur_de + 4u], (uint32_t)bytes.size());
                cur_de += 16u;

                if (!bytes.empty()) memcpy(&out[cur_pay], bytes.data(), bytes.size());
                cur_pay += align_up((uint32_t)bytes.size(), 4u);
            }
        }
    }
    return true;
}

static bool res_id_from_w(LPCWSTR p, ResIdKey &out)
{
    if (!p) return false;
    if (((uintptr_t)p >> 16) == 0) {
        out.is_str = false;
        out.id = (WORD)(uintptr_t)p;
        return true;
    }
    std::u16string s;
    for (size_t i = 0; i < 256; i++) {
        if (!probe_read(p + i, sizeof(WCHAR))) return false;
        if (!p[i]) break;
        WCHAR c = p[i];
        if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 32);
        s.push_back((char16_t)c);
    }
    if (s.empty()) return false;
    out.is_str = true;
    out.str = std::move(s);
    return true;
}

static WINAPI HANDLE tt_BeginUpdateResourceW(LPCWSTR file_name, BOOL delete_existing)
{
    if (!file_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::U8 u(file_name);
    if (!u.c_str() || !*u.c_str()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    char *unix_path = tt_win_to_unix(u.c_str());
    if (!unix_path) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    std::string path(unix_path);
    free(unix_path);

    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return nullptr; }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0x40 || st.st_size > 256 * 1024 * 1024) {
        close(fd);
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return nullptr;
    }
    auto *ctx = new ResUpdateCtx();
    ctx->unix_path = path;
    ctx->pe_bytes.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < ctx->pe_bytes.size()) {
        ssize_t r = read(fd, ctx->pe_bytes.data() + got, ctx->pe_bytes.size() - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != ctx->pe_bytes.size() || ctx->pe_bytes[0] != 'M' || ctx->pe_bytes[1] != 'Z') {
        delete ctx;
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return nullptr;
    }
    uint32_t pe_off = rd32(&ctx->pe_bytes[0x3C]);
    if (pe_off + 24u > ctx->pe_bytes.size() || memcmp(&ctx->pe_bytes[pe_off], "PE\0\0", 4) != 0) {
        delete ctx;
        tt_set_last_error(ERROR_BAD_EXE_FORMAT);
        return nullptr;
    }
    if (!delete_existing) parse_existing_rsrc(*ctx);

    tt::ScopedLock lk(g_resupd_lock);
    g_resupd_active.insert(ctx);
    return (HANDLE)ctx;
}

static WINAPI HANDLE tt_BeginUpdateResourceA(LPCSTR file_name, BOOL delete_existing)
{
    if (!file_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::A16 w(file_name);
    return tt_BeginUpdateResourceW(w.c_str(), delete_existing);
}

static WINAPI BOOL tt_UpdateResourceW(HANDLE hupd, LPCWSTR type, LPCWSTR name, WORD lang, void *data, DWORD cb)
{
    ResIdKey tk, nk;
    if (!res_id_from_w(type, tk) || !res_id_from_w(name, nk)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cb && (!data || !probe_read(data, cb))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    tt::ScopedLock lk(g_resupd_lock);
    auto *ctx = (ResUpdateCtx *)hupd;
    if (!ctx || !g_resupd_active.count(ctx)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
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
        std::vector<uint8_t> payload((const uint8_t *)data, (const uint8_t *)data + cb);
        ctx->tree[tk][nk][lang] = std::move(payload);
    }
    return TRUE;
}

static WINAPI BOOL tt_UpdateResourceA(HANDLE hupd, LPCSTR type, LPCSTR name, WORD lang, void *data, DWORD cb)
{
    WCHAR *wt = ((uintptr_t)type >> 16) ? tt_acp2w(type, -1) : (WCHAR *)type;
    WCHAR *wn = ((uintptr_t)name >> 16) ? tt_acp2w(name, -1) : (WCHAR *)name;
    BOOL ok = tt_UpdateResourceW(hupd, wt, wn, lang, data, cb);
    if ((uintptr_t)type >> 16) free(wt);
    if ((uintptr_t)name >> 16) free(wn);
    return ok;
}

static WINAPI BOOL tt_EndUpdateResourceW(HANDLE hupd, BOOL discard)
{
    ResUpdateCtx *ctx = nullptr;
    {
        tt::ScopedLock lk(g_resupd_lock);
        auto it = g_resupd_active.find((ResUpdateCtx *)hupd);
        if (it == g_resupd_active.end()) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        ctx = *it;
        g_resupd_active.erase(it);
    }
    if (discard) {
        delete ctx;
        return TRUE;
    }

    auto &pe = ctx->pe_bytes;
    uint32_t pe_off = rd32(&pe[0x3C]);
    uint16_t nsec = rd16(&pe[pe_off + 6]);
    uint16_t opt_sz = rd16(&pe[pe_off + 20]);
    uint32_t opt_off = pe_off + 24u;
    uint32_t sec_off = opt_off + opt_sz;
    uint16_t magic = rd16(&pe[opt_off]);
    uint32_t sec_align = rd32(&pe[opt_off + 32]);
    uint32_t file_align = rd32(&pe[opt_off + 36]);
    uint32_t hdr_sz = rd32(&pe[opt_off + 60]);
    uint32_t dd_off = opt_off + (magic == 0x20Bu ? 112u : 96u);
    if (!sec_align) sec_align = 0x1000;
    if (!file_align) file_align = 0x200;

    /* Find highest virtual end and raw end, and check if last section is already .rsrc. */
    uint32_t rsrc_idx = (uint32_t)-1;
    uint32_t max_va_end = align_up(hdr_sz, sec_align);
    uint32_t max_raw_end = (uint32_t)pe.size();
    for (uint16_t i = 0; i < nsec; i++) {
        size_t o = sec_off + (size_t)i * 40u;
        uint32_t vsz = rd32(&pe[o + 8]);
        uint32_t va = rd32(&pe[o + 12]);
        uint32_t rsz = rd32(&pe[o + 16]);
        uint32_t rptr = rd32(&pe[o + 20]);
        if (i == nsec - 1 && memcmp(&pe[o], ".rsrc\0\0\0", 8) == 0) {
            rsrc_idx = i;
            break;
        }
        max_va_end = std::max(max_va_end, align_up(va + std::max(vsz, rsz), sec_align));
        max_raw_end = std::max(max_raw_end, rptr + rsz);
    }

    if (ctx->tree.empty()) {
        wr32(&pe[dd_off + 2u * 8u], 0);
        wr32(&pe[dd_off + 2u * 8u + 4u], 0);
    } else {
        uint32_t target_va = 0, target_raw = 0;
        if (rsrc_idx != (uint32_t)-1) {
            size_t o = sec_off + (size_t)rsrc_idx * 40u;
            target_va = rd32(&pe[o + 12]);
            target_raw = rd32(&pe[o + 20]);
        } else {
            if ((size_t)sec_off + (size_t)(nsec + 1) * 40u > hdr_sz) {
                delete ctx;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            rsrc_idx = nsec;
            wr16(&pe[pe_off + 6], (uint16_t)(nsec + 1));
            target_va = max_va_end;
            target_raw = align_up(max_raw_end, file_align);
        }

        std::vector<uint8_t> rsrc_data;
        build_rsrc_section(*ctx, target_va, rsrc_data);
        uint32_t padded_raw = align_up((uint32_t)rsrc_data.size(), file_align);
        pe.resize((size_t)target_raw + padded_raw, 0);
        memcpy(&pe[target_raw], rsrc_data.data(), rsrc_data.size());

        size_t o = sec_off + (size_t)rsrc_idx * 40u;
        memset(&pe[o], 0, 40u);
        memcpy(&pe[o], ".rsrc", 5);
        wr32(&pe[o + 8], (uint32_t)rsrc_data.size());
        wr32(&pe[o + 12], target_va);
        wr32(&pe[o + 16], padded_raw);
        wr32(&pe[o + 20], target_raw);
        wr32(&pe[o + 36], 0x40000040u /* IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ */);

        wr32(&pe[dd_off + 2u * 8u], target_va);
        wr32(&pe[dd_off + 2u * 8u + 4u], (uint32_t)rsrc_data.size());
        uint32_t new_img_sz = align_up(target_va + (uint32_t)rsrc_data.size(), sec_align);
        wr32(&pe[opt_off + 56], new_img_sz);
    }

    int fd = open(ctx->unix_path.c_str(), O_WRONLY | O_TRUNC);
    if (fd < 0) {
        delete ctx;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    size_t sent = 0;
    while (sent < pe.size()) {
        ssize_t w = write(fd, pe.data() + sent, pe.size() - sent);
        if (w <= 0) break;
        sent += (size_t)w;
    }
    close(fd);
    BOOL ok = (sent == pe.size()) ? TRUE : FALSE;
    if (!ok) tt_set_last_error(ERROR_WRITE_FAULT);
    delete ctx;
    return ok;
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

/* Opaque validated locale descriptor returned by NlsValidateLocale & consumed by Internal_Enum*. */
struct NLS_LOCALE_DESC_ {
    DWORD magic;
    DWORD lcid;
};
static constexpr DWORD NLS_DESC_MAGIC = 0x4E4C5344u;
static pthread_mutex_t g_nls_desc_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, NLS_LOCALE_DESC_ *> g_nls_descs;

static const NLS_LOCALE_DESC_ *get_nls_desc(DWORD lcid)
{
    tt::ScopedLock lk(g_nls_desc_lock);
    auto it = g_nls_descs.find(lcid);
    if (it != g_nls_descs.end()) return it->second;
    auto *d = new NLS_LOCALE_DESC_{ NLS_DESC_MAGIC, lcid };
    g_nls_descs[lcid] = d;
    return d;
}

static DWORD resolve_lcid_from_desc(const void *p)
{
    if (!p) return 0;
    if (!probe_read(p, sizeof(NLS_LOCALE_DESC_))) return 0;
    const auto *d = (const NLS_LOCALE_DESC_ *)p;
    return (d->magic == NLS_DESC_MAGIC) ? d->lcid : 0x0409u;
}

static WINAPI const void *tt_NlsValidateLocale(DWORD *lcid, ULONG flags)
{
    (void)flags;
    if (!lcid || !probe_write(lcid, sizeof(*lcid))) return nullptr;
    DWORD v = *lcid;
    if (v == 0 || v == 0x0400u || v == 0x0800u || v == 0x0C00u || v == 0x1000u || v == 0x1400u) {
        static void *s_gdl;
        auto pGDL = k32_fn<DWORD (WINAPI *)(void)>(&s_gdl, "GetUserDefaultLCID");
        v = pGDL ? pGDL() : 0x0409u;
        *lcid = v;
    }
    static void *s_ivl;
    auto pIVL = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_ivl, "IsValidLocale");
    if (pIVL && !pIVL(v, 2 /* LCID_SUPPORTED */)) return nullptr;
    return get_nls_desc(v);
}

typedef BOOL (WINAPI *LANGGROUPLOCALE_ENUMPROCW_)(DWORD, DWORD, LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *LANGGROUPLOCALE_ENUMPROCA_)(DWORD, DWORD, LPSTR, LONG_PTR);
typedef BOOL (WINAPI *CODEPAGE_ENUMPROCW_)(LPWSTR);
typedef BOOL (WINAPI *CODEPAGE_ENUMPROCA_)(LPSTR);
typedef BOOL (WINAPI *UILANGUAGE_ENUMPROCW_)(LPWSTR, LONG_PTR);
typedef BOOL (WINAPI *UILANGUAGE_ENUMPROCA_)(LPSTR, LONG_PTR);

static WINAPI BOOL tt_Internal_EnumLanguageGroupLocales(void *proc, DWORD lgrpid, DWORD flags, LPARAM lp, BOOL unicode)
{
    if (!proc || flags != 0) {
        tt_set_last_error(flags ? ERROR_INVALID_FLAGS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lgrpid < 1 || lgrpid > 17) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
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
        if (unicode) {
            WCHAR wbuf[16];
            for (int i = 0; i < 9; i++) wbuf[i] = (WCHAR)abuf[i];
            if (!((LANGGROUPLOCALE_ENUMPROCW_)proc)(lgrpid, e.lcid, wbuf, (LONG_PTR)lp)) break;
        } else {
            if (!((LANGGROUPLOCALE_ENUMPROCA_)proc)(lgrpid, e.lcid, abuf, (LONG_PTR)lp)) break;
        }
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
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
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
        if (unicode) {
            WCHAR wbuf[16];
            size_t l = strlen(abuf);
            for (size_t i = 0; i <= l; i++) wbuf[i] = (WCHAR)abuf[i];
            if (!((CODEPAGE_ENUMPROCW_)proc)(wbuf)) break;
        } else {
            if (!((CODEPAGE_ENUMPROCA_)proc)(abuf)) break;
        }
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
    if (!proc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((flags & ~0xCu /* MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME */) || (flags == 0xCu)) {
        tt_set_last_error(ERROR_INVALID_FLAGS);
        return FALSE;
    }
    static void *s_uil;
    auto pUIL = k32_fn<WORD (WINAPI *)(void)>(&s_uil, "GetUserDefaultUILanguage");
    WORD lang = pUIL ? pUIL() : 0x0409u;
    bool by_name = (flags & 0x8u /* MUI_LANGUAGE_NAME */) != 0;

    if (unicode) {
        WCHAR wbuf[64]{};
        if (by_name) {
            static void *s_l2n;
            auto pL2N = k32_fn<int (WINAPI *)(DWORD, WCHAR *, int, DWORD)>(&s_l2n, "LCIDToLocaleName");
            if (!pL2N || !pL2N(lang, wbuf, 64, 0)) {
                const char *fb = "en-US";
                for (int i = 0; i < 6; i++) wbuf[i] = (WCHAR)fb[i];
            }
        } else {
            char h[16]; snprintf(h, sizeof(h), "%04x", (unsigned)lang);
            for (int i = 0; i < 5; i++) wbuf[i] = (WCHAR)h[i];
        }
        ((UILANGUAGE_ENUMPROCW_)proc)(wbuf, (LONG_PTR)lp);
    } else {
        char abuf[64]{};
        if (by_name) {
            snprintf(abuf, sizeof(abuf), "en-US");
        } else {
            snprintf(abuf, sizeof(abuf), "%04x", (unsigned)lang);
        }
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

/* File MUI info & path */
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
    if (!path || !size || !probe_write(size, sizeof(*size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((*size && !info) || (info && (!probe_write(info, sizeof(*info)) || *size < sizeof(*info) ||
                                      info->dwSize != *size || info->dwVersion != 0x001u /* MUI_FILEINFO_VERSION */))) {
        *size = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    (void)flags;

    /* Verify file exists on disk. */
    tt::U8 u(path);
    char *upath = u.c_str() ? tt_win_to_unix(u.c_str()) : nullptr;
    struct stat st{};
    bool ok = upath && stat(upath, &st) == 0 && S_ISREG(st.st_mode);
    free(upath);
    if (!ok) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    if (!info) {
        *size = sizeof(*info);
        return TRUE;
    }
    DWORD saved_size = info->dwSize, saved_ver = info->dwVersion;
    memset(info, 0, sizeof(*info));
    info->dwSize = saved_size;
    info->dwVersion = saved_ver;
    info->dwFileType = 1u /* MUI_FILETYPE_NOT_LANGUAGE_NEUTRAL */;
    *size = sizeof(*info);
    return TRUE;
}

static WINAPI BOOL tt_GetFileMUIPath(DWORD flags, const WCHAR *path, WCHAR *lang, ULONG *lang_len,
                                     WCHAR *mui_path, ULONG *mui_path_len, ULONGLONG *enumerator)
{
    if (!path || !enumerator || !probe_write(enumerator, sizeof(*enumerator))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (flags & ~0x30u /* MUI_LANGUAGE_NAME | MUI_LANGUAGE_ID | MUI_USER_PREFERRED_UI_LANGUAGES ... */) {
        /* Allow standard MUI flags up to 0xFFF. */
        if (flags & ~0xFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    /* First call (enumerator == 0): check if a satellite <dir>\<lang>\<file>.mui exists, otherwise ERROR_NO_MORE_FILES. */
    if (*enumerator != 0) {
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return FALSE;
    }

    std::u16string p(reinterpret_cast<const char16_t *>(path));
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
    if (!exists) {
        *enumerator = 1;
        tt_set_last_error(ERROR_NO_MORE_FILES);
        return FALSE;
    }

    bool need_more = false;
    if (lang_len && probe_write(lang_len, sizeof(*lang_len))) {
        ULONG need = (ULONG)(lang_str.size() + 1);
        if (!lang || *lang_len < need) { *lang_len = need; need_more = true; }
        else { memcpy(lang, lang_str.c_str(), need * sizeof(WCHAR)); *lang_len = need; }
    }
    if (mui_path_len && probe_write(mui_path_len, sizeof(*mui_path_len))) {
        ULONG need = (ULONG)(candidate.size() + 1);
        if (!mui_path || *mui_path_len < need) { *mui_path_len = need; need_more = true; }
        else { memcpy(mui_path, candidate.c_str(), need * sizeof(WCHAR)); *mui_path_len = need; }
    }
    if (need_more) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    *enumerator = 1;
    return TRUE;
}

/* SetLocaleInfo / SetCalendarInfo: validate parameters and store per-user overrides in memory. */
static pthread_mutex_t g_locale_ov_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uint64_t, std::u16string> g_locale_overrides;
static std::unordered_map<uint64_t, std::u16string> g_calendar_overrides;

static WINAPI BOOL tt_SetLocaleInfoW(DWORD lcid, DWORD lctype, const WCHAR *data)
{
    if (!data || !probe_read(data, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    static void *s_ivl;
    auto pIVL = k32_fn<BOOL (WINAPI *)(DWORD, DWORD)>(&s_ivl, "IsValidLocale");
    if (lcid && lcid != 0x0400u && lcid != 0x0800u && pIVL && !pIVL(lcid, 2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_locale_ov_lock);
    uint64_t key = ((uint64_t)lcid << 32) | (uint64_t)(lctype & 0xFFFFu);
    g_locale_overrides[key] = reinterpret_cast<const char16_t *>(data);
    return TRUE;
}

static WINAPI BOOL tt_SetLocaleInfoA(DWORD lcid, DWORD lctype, const char *data)
{
    if (!data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::A16 w(data);
    return tt_SetLocaleInfoW(lcid, lctype, w.c_str());
}

static WINAPI int tt_SetCalendarInfoW(DWORD lcid, DWORD calid, DWORD caltype, const WCHAR *data)
{
    if (!data || !calid || !probe_read(data, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt::ScopedLock lk(g_locale_ov_lock);
    uint64_t key = ((uint64_t)lcid << 32) | ((uint64_t)(calid & 0xFFu) << 24) | (uint64_t)(caltype & 0xFFFFu);
    g_calendar_overrides[key] = reinterpret_cast<const char16_t *>(data);
    return 1;
}

static WINAPI int tt_SetCalendarInfoA(DWORD lcid, DWORD calid, DWORD caltype, const char *data)
{
    if (!data) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 w(data);
    return tt_SetCalendarInfoW(lcid, calid, caltype, w.c_str());
}

/* ============================================================================
 * 7. Process / Thread / StdHandle / Timers / Strings / RtlIsEcCode / BaseThreadInitThunk
 * ============================================================================ */

static WINAPI BOOL tt_CreateProcessInternalW(HANDLE user_token, const WCHAR *app, WCHAR *cmdline,
                                             void *proc_attr, void *thread_attr, BOOL inherit,
                                             DWORD flags, void *env, const WCHAR *cur_dir,
                                             void *si, void *pi, HANDLE *new_token)
{
    (void)user_token;
    if (new_token && probe_write(new_token, sizeof(*new_token))) *new_token = nullptr;
    static void *s_cpw;
    auto pCPW = k32_fn<BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *)>(&s_cpw, "CreateProcessW");
    return pCPW ? pCPW(app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi) : FALSE;
}

static WINAPI BOOL tt_CreateProcessInternalA(HANDLE user_token, const char *app, char *cmdline,
                                             void *proc_attr, void *thread_attr, BOOL inherit,
                                             DWORD flags, void *env, const char *cur_dir,
                                             void *si, void *pi, HANDLE *new_token)
{
    (void)user_token;
    if (new_token && probe_write(new_token, sizeof(*new_token))) *new_token = nullptr;
    static void *s_cpa;
    auto pCPA = k32_fn<BOOL (WINAPI *)(const char *, char *, void *, void *, BOOL, DWORD, void *, const char *, void *, void *)>(&s_cpa, "CreateProcessA");
    return pCPA ? pCPA(app, cmdline, proc_attr, thread_attr, inherit, flags, env, cur_dir, si, pi) : FALSE;
}

static WINAPI DWORD tt_GetProcessVersion(DWORD pid)
{
    if (pid == 0 || pid == (DWORD)getpid()) {
        /* Read MajorSubsystemVersion / MinorSubsystemVersion from the main EXE's PE OptionalHeader. */
        static void *s_gmh;
        auto pGMH = k32_fn<HMODULE (WINAPI *)(const WCHAR *)>(&s_gmh, "GetModuleHandleW");
        const uint8_t *base = pGMH ? (const uint8_t *)pGMH(nullptr) : nullptr;
        if (base && probe_read(base, 0x40) && base[0] == 'M' && base[1] == 'Z') {
            uint32_t pe_off = rd32(base + 0x3C);
            if (pe_off < 0x10000 && probe_read(base + pe_off, 96) && memcmp(base + pe_off, "PE\0\0", 4) == 0) {
                uint16_t maj = rd16(base + pe_off + 24 + 48);
                uint16_t min = rd16(base + pe_off + 24 + 50);
                return ((DWORD)maj << 16) | (DWORD)min;
            }
        }
        return (6u << 16) | 0u; /* Windows Vista+ subsystem default */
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
    if (pid == 0 || pid == (DWORD)getpid()) return 0;
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return 0;
}

static std::atomic<DWORD> g_affinity_update_mode{0};

static WINAPI BOOL tt_SetProcessAffinityUpdateMode(HANDLE process, DWORD flags)
{
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (flags & ~0x1u /* PROCESS_AFFINITY_ENABLE_AUTO_UPDATE */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    g_affinity_update_mode.store(flags, std::memory_order_relaxed);
    return TRUE;
}

struct GROUP_AFFINITY_K32 {
    ULONG_PTR Mask;
    WORD Group;
    WORD Reserved[3];
};

static WINAPI BOOL tt_SetProcessGroupAffinity(HANDLE process, const GROUP_AFFINITY_K32 *new_aff, GROUP_AFFINITY_K32 *old_aff)
{
    if (!is_valid_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!new_aff || !probe_read(new_aff, sizeof(*new_aff)) || new_aff->Group != 0 || new_aff->Mask == 0 ||
        new_aff->Reserved[0] || new_aff->Reserved[1] || new_aff->Reserved[2]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (old_aff && !probe_write(old_aff, sizeof(*old_aff))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    static void *s_gpa, *s_spa;
    auto pGPA = k32_fn<BOOL (WINAPI *)(HANDLE, ULONG_PTR *, ULONG_PTR *)>(&s_gpa, "GetProcessAffinityMask");
    auto pSPA = k32_fn<BOOL (WINAPI *)(HANDLE, ULONG_PTR)>(&s_spa, "SetProcessAffinityMask");
    ULONG_PTR cur_mask = 1, sys_mask = 1;
    if (pGPA) pGPA(process, &cur_mask, &sys_mask);
    if (old_aff) {
        memset(old_aff, 0, sizeof(*old_aff));
        old_aff->Mask = cur_mask;
        old_aff->Group = 0;
    }
    return pSPA ? pSPA(process, new_aff->Mask) : TRUE;
}

static WINAPI BOOL tt_SetStdHandleEx(DWORD std_id, HANDLE new_handle, HANDLE *prev_handle)
{
    if (prev_handle && !probe_write(prev_handle, sizeof(*prev_handle))) {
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

/* Classic lstr* ANSI aliases (kernel32/kernelbase export both lstr* and lstr*A) */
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

/* BaseThreadInitThunk: __fastcall on i386 (ecx=unknown, edx=entry, stack=arg -> ret $4), ms_abi on x86_64 */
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

/* RtlIsEcCode: ARM64EC check — on x86_64/i386 there is never ARM64EC code. */
static WINAPI BOOLEAN tt_RtlIsEcCode(ULONG_PTR addr)
{
    return (addr == 0) ? 0 : 0;
}

} // namespace

/* kernelbase-only exports (listed in src/kernelbase_only.inc) */
TT_EXPORTS("kernelbase", kernelbase_p3_ext,
    TT_X(ConvertAuxiliaryCounterToPerformanceCounter),
    TT_X(ConvertPerformanceCounterToAuxiliaryCounter),
    TT_X(CopyMemoryNonTemporal),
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
    TT_X(UnmapViewOfFile2),
    TT_X(VirtualAllocFromApp),
    TT_X(VirtualProtectFromApp))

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
