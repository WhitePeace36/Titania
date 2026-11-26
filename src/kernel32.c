/*
 * kernel32 / ntdll: memory, heap, time, system information, NLS, strings, console, misc.
 */
#include "hc.h"
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <cpuid.h>
#include <wctype.h>
#include <ctype.h>
#include <strings.h>
#include <malloc.h>

/* ------------------------------------------------------------------ last error */

static WINAPI DWORD hc_GetLastError(void) { return hc_get_last_error(); }
static WINAPI void hc_SetLastError(DWORD e) { hc_set_last_error(e); }
static WINAPI void hc_RestoreLastError(DWORD e) { hc_set_last_error(e); }
static WINAPI UINT hc_SetErrorMode(UINT m) { static UINT mode; UINT o = mode; mode = m; return o; }
static WINAPI UINT hc_GetErrorMode(void) { return 0; }
static WINAPI DWORD hc_RtlNtStatusToDosError(NTSTATUS s) { return s == 0 ? 0 : 317; }

/* ------------------------------------------------------------------ virtual memory */

typedef struct { uint8_t *base, *alloc_base; size_t size; DWORD prot, type, alloc_prot, state; } region;
static region *regions; static int nregions, capregions;
static pthread_mutex_t mem_lock = PTHREAD_MUTEX_INITIALIZER;

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000
#define MEM_DECOMMIT 0x4000
#define MEM_RELEASE 0x8000
#define MEM_FREE    0x10000
#define MEM_PRIVATE 0x20000
#define MEM_MAPPED  0x40000
#define MEM_RESET   0x80000
#define MEM_TOP_DOWN 0x100000
#define MEM_IMAGE   0x1000000
#define MEM_LARGE_PAGES 0x20000000

static int win_to_prot(DWORD p)
{
    switch (p & 0xFF) {
    case 0x01: return PROT_NONE;
    case 0x02: return PROT_READ;
    case 0x04: case 0x08: return PROT_READ | PROT_WRITE;
    case 0x10: return PROT_EXEC;
    case 0x20: return PROT_READ | PROT_EXEC;
    case 0x40: case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;
    default: return PROT_READ | PROT_WRITE;
    }
}

static void region_insert(region r)
{
    if (nregions == capregions) { capregions = capregions ? capregions * 2 : 256; regions = realloc(regions, sizeof(region) * capregions); }
    int i = nregions;
    while (i > 0 && regions[i - 1].base > r.base) { regions[i] = regions[i - 1]; i--; }
    regions[i] = r; nregions++;
}
static int region_find(const void *a)
{
    int lo = 0, hi = nregions - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if ((const uint8_t *)a < regions[mid].base) hi = mid - 1;
        else if ((const uint8_t *)a >= regions[mid].base + regions[mid].size) lo = mid + 1;
        else return mid;
    }
    return -1;
}
static void region_remove_range(uint8_t *base, size_t size)
{
    for (int i = 0; i < nregions; ) {
        if (regions[i].base >= base && regions[i].base + regions[i].size <= base + size) {
            memmove(&regions[i], &regions[i + 1], sizeof(region) * (nregions - i - 1)); nregions--;
        } else i++;
    }
}

void hc_memory_register(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base)
{
    pthread_mutex_lock(&mem_lock);
    region_remove_range(base, size);
    region_insert((region){ base, alloc_base, size, prot, type, prot, MEM_COMMIT });
    pthread_mutex_unlock(&mem_lock);
}
void hc_memory_unregister(void *base)
{
    pthread_mutex_lock(&mem_lock);
    uint8_t *ab = base;
    for (int i = 0; i < nregions; ) if (regions[i].alloc_base == ab) { memmove(&regions[i], &regions[i + 1], sizeof(region) * (nregions - i - 1)); nregions--; } else i++;
    pthread_mutex_unlock(&mem_lock);
}

static void *map_aligned(void *hint, size_t size, int prot, int flags_extra)
{
    if (hint) {
        void *p = mmap(hint, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE | flags_extra, -1, 0);
        if (p == hint) return p;
        if (p != MAP_FAILED) munmap(p, size);
        return NULL;
    }
    uint8_t *raw = mmap(NULL, size + 0x10000, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | flags_extra, -1, 0);
    if (raw == MAP_FAILED) return NULL;
    uint8_t *al = (uint8_t *)(((uintptr_t)raw + 0xFFFF) & ~0xFFFFul);
    if (al > raw) munmap(raw, al - raw);
    munmap(al + size, raw + size + 0x10000 - (al + size));
    return al;
}

static WINAPI void *hc_VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD prot)
{
    size = (size + 0xFFF) & ~0xFFFul;
    if (!size) { hc_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    pthread_mutex_lock(&mem_lock);
    void *res = NULL;
    if (addr && !(type & MEM_RESERVE)) {
        /* commit (part of) an existing reservation */
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        int i = region_find(a);
        if (i < 0) { pthread_mutex_unlock(&mem_lock); hc_set_last_error(487 /* ERROR_INVALID_ADDRESS */); return NULL; }
        if (type & MEM_RESET) { madvise(a, size, MADV_DONTNEED); res = a; }
        else if (mprotect(a, size, win_to_prot(prot)) == 0) {
            res = a;
            region r = regions[i];
            if (r.base == a && r.size == size) { regions[i].prot = prot; regions[i].state = MEM_COMMIT; }
            else {
                /* split */
                region_remove_range(r.base, r.size);
                if (a > r.base) region_insert((region){ r.base, r.alloc_base, (size_t)(a - r.base), r.prot, r.type, r.alloc_prot, r.state });
                region_insert((region){ a, r.alloc_base, size, prot, r.type, r.alloc_prot, MEM_COMMIT });
                if (a + size < r.base + r.size) region_insert((region){ a + size, r.alloc_base, (size_t)(r.base + r.size - a - size), r.prot, r.type, r.alloc_prot, r.state });
            }
        }
    } else {
        void *hint = addr ? (void *)((uintptr_t)addr & ~0xFFFFul) : NULL;
        int p = (type & MEM_COMMIT) ? win_to_prot(prot) : PROT_NONE;
        res = map_aligned(hint, size, p, (type & MEM_LARGE_PAGES) ? 0 : 0);
        if (res) {
            if (type & MEM_LARGE_PAGES) madvise(res, size, MADV_HUGEPAGE);
            region_insert((region){ res, res, size, (type & MEM_COMMIT) ? prot : 0, MEM_PRIVATE, prot, (type & MEM_COMMIT) ? MEM_COMMIT : MEM_RESERVE });
        }
    }
    pthread_mutex_unlock(&mem_lock);
    if (!res) hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return res;
}
static WINAPI void *hc_VirtualAllocEx(HANDLE p, void *a, SIZE_T s, DWORD t, DWORD pr) { (void)p; return hc_VirtualAlloc(a, s, t, pr); }
static WINAPI void *hc_VirtualAlloc2(HANDLE p, void *a, SIZE_T s, DWORD t, DWORD pr, void *ext, ULONG n) { (void)p; (void)ext; (void)n; return hc_VirtualAlloc(a, s, t, pr); }

static WINAPI BOOL hc_VirtualFree(void *addr, SIZE_T size, DWORD type)
{
    pthread_mutex_lock(&mem_lock);
    int i = region_find(addr);
    if (i < 0) { pthread_mutex_unlock(&mem_lock); hc_set_last_error(487); return FALSE; }
    if (type & MEM_RELEASE) {
        uint8_t *ab = regions[i].alloc_base;
        size_t total = 0;
        for (int k = 0; k < nregions; k++) if (regions[k].alloc_base == ab) { uint8_t *e = regions[k].base + regions[k].size; if ((size_t)(e - ab) > total) total = e - ab; }
        munmap(ab, total);
        for (int k = 0; k < nregions; ) if (regions[k].alloc_base == ab) { memmove(&regions[k], &regions[k + 1], sizeof(region) * (nregions - k - 1)); nregions--; } else k++;
    } else if (type & MEM_DECOMMIT) {
        size = size ? (size + 0xFFF) & ~0xFFFul : regions[i].size;
        mmap(addr, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        if (regions[i].base == addr && regions[i].size == size) regions[i].state = MEM_RESERVE;
    }
    pthread_mutex_unlock(&mem_lock);
    return TRUE;
}
static WINAPI BOOL hc_VirtualFreeEx(HANDLE p, void *a, SIZE_T s, DWORD t) { (void)p; return hc_VirtualFree(a, s, t); }

static WINAPI BOOL hc_VirtualProtect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
    size_t len = (((uintptr_t)addr + size + 0xFFF) & ~0xFFFul) - (uintptr_t)a;
    pthread_mutex_lock(&mem_lock);
    int i = region_find(a);
    if (old) *old = i >= 0 ? regions[i].prot : 0x04;
    pthread_mutex_unlock(&mem_lock);
    if (mprotect(a, len, win_to_prot(prot)) != 0) { hc_set_last_error(hc_errno_to_win(errno)); return FALSE; }
    pthread_mutex_lock(&mem_lock);
    if (i >= 0) {
        region r = regions[i];
        if (r.base == a && r.size == len) regions[i].prot = prot;
        else if (a >= r.base && a + len <= r.base + r.size) {
            region_remove_range(r.base, r.size);
            if (a > r.base) region_insert((region){ r.base, r.alloc_base, (size_t)(a - r.base), r.prot, r.type, r.alloc_prot, r.state });
            region_insert((region){ a, r.alloc_base, len, prot, r.type, r.alloc_prot, r.state });
            if (a + len < r.base + r.size) region_insert((region){ a + len, r.alloc_base, (size_t)(r.base + r.size - a - len), r.prot, r.type, r.alloc_prot, r.state });
        }
    }
    pthread_mutex_unlock(&mem_lock);
    return TRUE;
}
static WINAPI BOOL hc_VirtualProtectEx(HANDLE p, void *a, SIZE_T s, DWORD pr, DWORD *o) { (void)p; return hc_VirtualProtect(a, s, pr, o); }

typedef struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; WORD PartitionId; SIZE_T RegionSize; DWORD State, Protect, Type; } MEMORY_BASIC_INFORMATION;

/* fall back to /proc/self/maps for memory we did not allocate (host libraries, stacks) */
static bool query_maps(const void *a, MEMORY_BASIC_INFORMATION *mbi)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[512]; uintptr_t lo, hi, prev_hi = 0; char perms[8];
    bool found = false;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if ((uintptr_t)a < lo) { /* in a hole */
            mbi->BaseAddress = (void *)prev_hi; mbi->AllocationBase = NULL; mbi->RegionSize = lo - prev_hi;
            mbi->State = MEM_FREE; mbi->Protect = 0x01; mbi->Type = 0; mbi->AllocationProtect = 0;
            found = true; break;
        }
        if ((uintptr_t)a < hi) {
            int p = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) | (perms[2] == 'x' ? PROT_EXEC : 0);
            DWORD wp = (p & PROT_EXEC) ? ((p & PROT_WRITE) ? 0x40 : 0x20) : (p & PROT_WRITE) ? 0x04 : (p & PROT_READ) ? 0x02 : 0x01;
            mbi->BaseAddress = (void *)lo; mbi->AllocationBase = (void *)lo; mbi->RegionSize = hi - lo;
            mbi->State = MEM_COMMIT; mbi->Protect = wp; mbi->AllocationProtect = wp; mbi->Type = MEM_PRIVATE;
            found = true; break;
        }
        prev_hi = hi;
    }
    fclose(f);
    return found;
}

static WINAPI SIZE_T hc_VirtualQuery(const void *addr, MEMORY_BASIC_INFORMATION *mbi, SIZE_T len)
{
    if (len < sizeof *mbi) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memset(mbi, 0, sizeof *mbi);
    pthread_mutex_lock(&mem_lock);
    int i = region_find(addr);
    if (i >= 0) {
        region *r = &regions[i];
        mbi->BaseAddress = r->base; mbi->AllocationBase = r->alloc_base; mbi->AllocationProtect = r->alloc_prot;
        mbi->RegionSize = r->size; mbi->State = r->state; mbi->Protect = r->state == MEM_COMMIT ? r->prot : 0; mbi->Type = r->type;
        pthread_mutex_unlock(&mem_lock);
        return sizeof *mbi;
    }
    pthread_mutex_unlock(&mem_lock);
    if (!query_maps(addr, mbi)) { hc_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return sizeof *mbi;
}
static WINAPI SIZE_T hc_VirtualQueryEx(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l) { (void)p; return hc_VirtualQuery(a, m, l); }
static WINAPI BOOL hc_VirtualLock(void *a, SIZE_T s) { (void)a; (void)s; return TRUE; }
static WINAPI BOOL hc_VirtualUnlock(void *a, SIZE_T s) { (void)a; (void)s; return TRUE; }
static WINAPI BOOL hc_FlushInstructionCache(HANDLE p, const void *a, SIZE_T s) { (void)p; (void)a; (void)s; return TRUE; }
static WINAPI void hc_FlushProcessWriteBuffers(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); syscall(SYS_membarrier, 1 << 1 /* PRIVATE_EXPEDITED */, 0, 0); }
static WINAPI SIZE_T hc_GetLargePageMinimum(void) { return 2u << 20; }

/* ------------------------------------------------------------------ heap */
/* Heap blocks carry a 16-byte header with the requested size so HeapSize is exact. The
 * allocator underneath is glibc malloc (per-thread arenas); a game-tuned allocator
 * (mimalloc-style) is a drop-in replacement point. */
#define HEAP_ZERO_MEMORY 0x8
#define HEAP_REALLOC_IN_PLACE_ONLY 0x10
#define PROCESS_HEAP ((HANDLE)0x10000)

static inline void *heap_alloc(size_t n, bool zero)
{
    size_t *p = zero ? calloc(1, n + 16) : malloc(n + 16);
    if (!p) return NULL;
    p[0] = n; p[1] = 0x48434C4E;   /* "HCLN" magic */
    return p + 2;
}
static inline size_t *heap_hdr(void *p) { return (size_t *)p - 2; }

static WINAPI HANDLE hc_GetProcessHeap(void) { return PROCESS_HEAP; }
static WINAPI HANDLE hc_HeapCreate(DWORD f, SIZE_T i, SIZE_T m) { (void)f; (void)i; (void)m; static uintptr_t next = 0x20000; return (HANDLE)(next += 0x10000); }
static WINAPI BOOL hc_HeapDestroy(HANDLE h) { (void)h; return TRUE; }
static WINAPI void *hc_HeapAlloc(HANDLE h, DWORD flags, SIZE_T n) { (void)h; void *p = heap_alloc(n, flags & HEAP_ZERO_MEMORY); if (!p) hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return p; }
static WINAPI BOOL hc_HeapFree(HANDLE h, DWORD f, void *p) { (void)h; (void)f; if (p) free(heap_hdr(p)); return TRUE; }
static WINAPI SIZE_T hc_HeapSize(HANDLE h, DWORD f, const void *p) { (void)h; (void)f; return p ? heap_hdr((void *)p)[0] : (SIZE_T)-1; }
static WINAPI void *hc_HeapReAlloc(HANDLE h, DWORD flags, void *p, SIZE_T n)
{
    (void)h;
    if (!p) return hc_HeapAlloc(h, flags, n);
    size_t old = heap_hdr(p)[0];
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) { if (n <= old) { heap_hdr(p)[0] = n; return p; } return NULL; }
    size_t *q = realloc(heap_hdr(p), n + 16);
    if (!q) { hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    q[0] = n;
    if ((flags & HEAP_ZERO_MEMORY) && n > old) memset((uint8_t *)(q + 2) + old, 0, n - old);
    return q + 2;
}
static WINAPI BOOL hc_HeapValidate(HANDLE h, DWORD f, const void *p) { (void)h; (void)f; return !p || heap_hdr((void *)p)[1] == 0x48434C4E; }
static WINAPI BOOL hc_HeapSetInformation(HANDLE h, int c, void *i, SIZE_T l) { (void)h; (void)c; (void)i; (void)l; return TRUE; }
static WINAPI SIZE_T hc_HeapCompact(HANDLE h, DWORD f) { (void)h; (void)f; malloc_trim(0); return 1 << 20; }
static WINAPI DWORD hc_GetProcessHeaps(DWORD n, HANDLE *hs) { if (n) hs[0] = PROCESS_HEAP; return 1; }
static WINAPI BOOL hc_HeapLock(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL hc_HeapUnlock(HANDLE h) { (void)h; return TRUE; }
static WINAPI void *hc_RtlAllocateHeap(HANDLE h, ULONG f, SIZE_T n) { return hc_HeapAlloc(h, f, n); }
static WINAPI BOOLEAN hc_RtlFreeHeap(HANDLE h, ULONG f, void *p) { return (BOOLEAN)hc_HeapFree(h, f, p); }
static WINAPI void *hc_RtlReAllocateHeap(HANDLE h, ULONG f, void *p, SIZE_T n) { return hc_HeapReAlloc(h, f, p, n); }
static WINAPI SIZE_T hc_RtlSizeHeap(HANDLE h, ULONG f, const void *p) { return hc_HeapSize(h, f, p); }

static WINAPI void *hc_LocalAlloc(UINT f, SIZE_T n) { return heap_alloc(n, f & 0x40); }
static WINAPI void *hc_LocalFree(void *p) { if (p) free(heap_hdr(p)); return NULL; }
static WINAPI void *hc_LocalReAlloc(void *p, SIZE_T n, UINT f) { return hc_HeapReAlloc(PROCESS_HEAP, (f & 0x40) ? HEAP_ZERO_MEMORY : 0, p, n); }
static WINAPI SIZE_T hc_LocalSize(void *p) { return p ? heap_hdr(p)[0] : 0; }
static WINAPI void *hc_LocalLock(void *p) { return p; }
static WINAPI BOOL hc_LocalUnlock(void *p) { (void)p; return TRUE; }
static WINAPI void *hc_GlobalAlloc(UINT f, SIZE_T n) { return heap_alloc(n, f & 0x40); }
static WINAPI void *hc_GlobalFree(void *p) { if (p) free(heap_hdr(p)); return NULL; }
static WINAPI void *hc_GlobalReAlloc(void *p, SIZE_T n, UINT f) { return hc_LocalReAlloc(p, n, f); }
static WINAPI SIZE_T hc_GlobalSize(void *p) { return p ? heap_hdr(p)[0] : 0; }
static WINAPI void *hc_GlobalLock(void *p) { return p; }
static WINAPI BOOL hc_GlobalUnlock(void *p) { (void)p; return TRUE; }

typedef struct { DWORD dwLength, dwMemoryLoad; ULONGLONG ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual; } MEMORYSTATUSEX;
static WINAPI BOOL hc_GlobalMemoryStatusEx(MEMORYSTATUSEX *m)
{
    struct sysinfo si; sysinfo(&si);
    ULONGLONG tot = (ULONGLONG)si.totalram * si.mem_unit, avail = (ULONGLONG)(si.freeram + si.bufferram) * si.mem_unit;
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) { char l[128]; unsigned long kb; while (fgets(l, sizeof l, f)) if (sscanf(l, "MemAvailable: %lu kB", &kb) == 1) { avail = (ULONGLONG)kb * 1024; break; } fclose(f); }
    m->dwMemoryLoad = tot ? (DWORD)(100 - avail * 100 / tot) : 0;
    m->ullTotalPhys = tot; m->ullAvailPhys = avail;
    m->ullTotalPageFile = tot + (ULONGLONG)si.totalswap * si.mem_unit; m->ullAvailPageFile = avail + (ULONGLONG)si.freeswap * si.mem_unit;
    m->ullTotalVirtual = 0x7FFFFFFE0000ull; m->ullAvailVirtual = 0x7FFFFFFE0000ull - (1ull << 32); m->ullAvailExtendedVirtual = 0;
    return TRUE;
}

/* ------------------------------------------------------------------ time */

#define TICKS_1601_TO_1970 116444736000000000ULL
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;

static uint64_t now_filetime(void)
{
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100 + TICKS_1601_TO_1970;
}
static WINAPI BOOL hc_QueryPerformanceCounter(LONGLONG *c) { *c = (LONGLONG)hc_monotonic_100ns(); return TRUE; }
static WINAPI BOOL hc_QueryPerformanceFrequency(LONGLONG *f) { *f = 10000000; return TRUE; }
static WINAPI DWORD hc_GetTickCount(void) { return (DWORD)(hc_monotonic_100ns() / 10000); }
static WINAPI ULONGLONG hc_GetTickCount64(void) { return hc_monotonic_100ns() / 10000; }
static WINAPI DWORD hc_timeGetTime(void) { return hc_GetTickCount(); }
static WINAPI void hc_GetSystemTimeAsFileTime(FILETIME *ft) { uint64_t t = now_filetime(); ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32); }
static WINAPI void hc_GetSystemTimePreciseAsFileTime(FILETIME *ft) { hc_GetSystemTimeAsFileTime(ft); }
static WINAPI void hc_QueryInterruptTime(ULONGLONG *t) { *t = hc_monotonic_100ns(); }
static WINAPI BOOL hc_QueryUnbiasedInterruptTime(ULONGLONG *t) { *t = hc_monotonic_100ns(); return TRUE; }
static WINAPI NTSTATUS hc_NtQuerySystemTime(LONGLONG *t) { *t = (LONGLONG)now_filetime(); return 0; }
static WINAPI NTSTATUS hc_NtQueryPerformanceCounter(LONGLONG *c, LONGLONG *f) { *c = (LONGLONG)hc_monotonic_100ns(); if (f) *f = 10000000; return 0; }

static void tm_to_st(const struct tm *tm, int ms, SYSTEMTIME *st)
{
    st->wYear = (WORD)(tm->tm_year + 1900); st->wMonth = (WORD)(tm->tm_mon + 1); st->wDayOfWeek = (WORD)tm->tm_wday;
    st->wDay = (WORD)tm->tm_mday; st->wHour = (WORD)tm->tm_hour; st->wMinute = (WORD)tm->tm_min; st->wSecond = (WORD)tm->tm_sec; st->wMilliseconds = (WORD)ms;
}
static WINAPI void hc_GetSystemTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; gmtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
static WINAPI void hc_GetLocalTime(SYSTEMTIME *st) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); struct tm tm; localtime_r(&ts.tv_sec, &tm); tm_to_st(&tm, (int)(ts.tv_nsec / 1000000), st); }
static WINAPI BOOL hc_FileTimeToSystemTime(const FILETIME *ft, SYSTEMTIME *st)
{
    uint64_t t = ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
    time_t s = (time_t)((t - TICKS_1601_TO_1970) / 10000000ull);
    struct tm tm; gmtime_r(&s, &tm); tm_to_st(&tm, (int)((t / 10000) % 1000), st);
    return TRUE;
}
static WINAPI BOOL hc_SystemTimeToFileTime(const SYSTEMTIME *st, FILETIME *ft)
{
    struct tm tm = { .tm_year = st->wYear - 1900, .tm_mon = st->wMonth - 1, .tm_mday = st->wDay, .tm_hour = st->wHour, .tm_min = st->wMinute, .tm_sec = st->wSecond };
    uint64_t t = (uint64_t)timegm(&tm) * 10000000ull + TICKS_1601_TO_1970 + st->wMilliseconds * 10000ull;
    ft->dwLowDateTime = (DWORD)t; ft->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI BOOL hc_FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out)
{
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    uint64_t t = (((uint64_t)in->dwHighDateTime << 32) | in->dwLowDateTime) + (int64_t)tm.tm_gmtoff * 10000000;
    out->dwLowDateTime = (DWORD)t; out->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI LONG hc_CompareFileTime(const FILETIME *a, const FILETIME *b)
{
    uint64_t x = ((uint64_t)a->dwHighDateTime << 32) | a->dwLowDateTime, y = ((uint64_t)b->dwHighDateTime << 32) | b->dwLowDateTime;
    return x < y ? -1 : x > y;
}
typedef struct { LONG Bias; WCHAR StandardName[32]; SYSTEMTIME StandardDate; LONG StandardBias; WCHAR DaylightName[32]; SYSTEMTIME DaylightDate; LONG DaylightBias; } TIME_ZONE_INFORMATION;
static WINAPI DWORD hc_GetTimeZoneInformation(TIME_ZONE_INFORMATION *tz)
{
    memset(tz, 0, sizeof *tz);
    time_t now = time(NULL); struct tm tm; localtime_r(&now, &tm);
    tz->Bias = (LONG)(-tm.tm_gmtoff / 60) + (tm.tm_isdst > 0 ? 60 : 0);
    tz->DaylightBias = -60;
    WCHAR *n = hc_u2w(tzname[0], -1); memcpy(tz->StandardName, n, (hc_wcslen(n) < 31 ? hc_wcslen(n) : 31) * 2); free(n);
    n = hc_u2w(tzname[1], -1); memcpy(tz->DaylightName, n, (hc_wcslen(n) < 31 ? hc_wcslen(n) : 31) * 2); free(n);
    return tm.tm_isdst > 0 ? 2 : 1;
}
static WINAPI DWORD hc_GetDynamicTimeZoneInformation(void *dtz) { memset(dtz, 0, 432); return hc_GetTimeZoneInformation(dtz); }

/* ------------------------------------------------------------------ system information */

typedef struct {
    WORD wProcessorArchitecture, wReserved; DWORD dwPageSize; void *lpMinimumApplicationAddress, *lpMaximumApplicationAddress;
    DWORD_PTR dwActiveProcessorMask; DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity; WORD wProcessorLevel, wProcessorRevision;
} SYSTEM_INFO;
static WINAPI void hc_GetSystemInfo(SYSTEM_INFO *si)
{
    memset(si, 0, sizeof *si);
    si->wProcessorArchitecture = 9; /* AMD64 */
    si->dwPageSize = 4096;
    si->lpMinimumApplicationAddress = (void *)0x10000;
    si->lpMaximumApplicationAddress = (void *)0x7FFFFFFEFFFFull;
    int n = get_nprocs();
    si->dwActiveProcessorMask = n >= 64 ? ~0ull : (1ull << n) - 1;
    si->dwNumberOfProcessors = (DWORD)n;
    si->dwProcessorType = 8664;
    si->dwAllocationGranularity = 0x10000;
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    si->wProcessorLevel = (WORD)((a >> 8) & 0xF); si->wProcessorRevision = (WORD)(a & 0xFFFF);
}
static WINAPI void hc_GetNativeSystemInfo(SYSTEM_INFO *si) { hc_GetSystemInfo(si); }

static WINAPI BOOL hc_IsProcessorFeaturePresent(DWORD f)
{
    unsigned a, b, c, d; __cpuid(1, a, b, c, d);
    unsigned b7 = 0, c7 = 0, d7 = 0, a7 = 0; __cpuid_count(7, 0, a7, b7, c7, d7);
    switch (f) {
    case 2: return 1;                 /* PF_COMPARE_EXCHANGE_DOUBLE */
    case 3: return (d >> 23) & 1;     /* MMX */
    case 6: return (d >> 25) & 1;     /* XMMI (SSE) */
    case 7: return 0;                 /* 3DNOW */
    case 8: return 1;                 /* RDTSC */
    case 9: return 1;                 /* PAE */
    case 10: return (d >> 26) & 1;    /* SSE2 */
    case 12: return 1;                /* NX */
    case 13: return c & 1;            /* SSE3 */
    case 14: return (c >> 13) & 1;    /* CMPXCHG16B */
    case 17: return 1;                /* XSAVE enabled */
    case 23: return 1;                /* FASTFAIL */
    case 36: return (c >> 9) & 1;     /* SSSE3 */
    case 37: return (c >> 19) & 1;    /* SSE4_1 */
    case 38: return (c >> 20) & 1;    /* SSE4_2 */
    case 39: return (c >> 28) & 1;    /* AVX */
    case 40: return (b7 >> 5) & 1;    /* AVX2 */
    case 41: return (b7 >> 16) & 1;   /* AVX512F */
    default: return 0;
    }
}

typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; char szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXA;
typedef struct { DWORD dwOSVersionInfoSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformId; WCHAR szCSDVersion[128]; WORD wSP[2], wSuiteMask; BYTE wProductType, wReserved; } OSVERSIONINFOEXW;
static WINAPI BOOL hc_GetVersionExA(OSVERSIONINFOEXA *v)
{
    DWORD sz = v->dwOSVersionInfoSize; memset(v, 0, sz); v->dwOSVersionInfoSize = sz;
    v->dwMajorVersion = 10; v->dwMinorVersion = 0; v->dwBuildNumber = 19045; v->dwPlatformId = 2;
    if (sz >= sizeof *v) v->wProductType = 1;
    return TRUE;
}
static WINAPI BOOL hc_GetVersionExW(OSVERSIONINFOEXW *v)
{
    DWORD sz = v->dwOSVersionInfoSize; memset(v, 0, sz); v->dwOSVersionInfoSize = sz;
    v->dwMajorVersion = 10; v->dwMinorVersion = 0; v->dwBuildNumber = 19045; v->dwPlatformId = 2;
    if (sz >= sizeof *v) v->wProductType = 1;
    return TRUE;
}
static WINAPI NTSTATUS hc_RtlGetVersion(OSVERSIONINFOEXW *v) { hc_GetVersionExW(v); return 0; }
static WINAPI DWORD hc_GetVersion(void) { return (19045u << 16) | 10; }
static WINAPI BOOL hc_VerifyVersionInfoW(void *v, DWORD t, ULONGLONG c) { (void)v; (void)t; (void)c; return TRUE; }
static WINAPI ULONGLONG hc_VerSetConditionMask(ULONGLONG m, DWORD t, BYTE c) { (void)t; (void)c; return m; }
static WINAPI void hc_RtlGetNtVersionNumbers(DWORD *maj, DWORD *min, DWORD *build) { if (maj) *maj = 10; if (min) *min = 0; if (build) *build = 0xF0000000 | 19045; }

static WINAPI BOOL hc_GetComputerNameA(LPSTR b, DWORD *n) { const char *c = "HALCYON"; if (*n < 8) { *n = 8; hc_set_last_error(234); return FALSE; } strcpy(b, c); *n = 7; return TRUE; }
static WINAPI BOOL hc_GetComputerNameW(LPWSTR b, DWORD *n) { const char *c = "HALCYON"; if (*n < 8) { *n = 8; hc_set_last_error(234); return FALSE; } for (int i = 0; i < 8; i++) b[i] = (WCHAR)c[i]; *n = 7; return TRUE; }
static WINAPI BOOL hc_GetComputerNameExW(int t, LPWSTR b, DWORD *n) { (void)t; return hc_GetComputerNameW(b, n); }
static WINAPI BOOL hc_GetUserNameA(LPSTR b, DWORD *n)
{
    char *u = getenv("USER"); if (!u) u = "user";
    DWORD l = (DWORD)strlen(u) + 1;
    if (*n < l) { *n = l; hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(b, u, l); *n = l; return TRUE;
}
static WINAPI BOOL hc_GetUserNameW(LPWSTR b, DWORD *n)
{
    char *u = getenv("USER"); if (!u) u = "user";
    WCHAR *w = hc_u2w(u, -1); DWORD l = (DWORD)hc_wcslen(w) + 1;
    if (*n < l) { *n = l; free(w); hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(b, w, l * 2); *n = l; free(w); return TRUE;
}
static WINAPI BOOL hc_GetLogicalProcessorInformation(void *buf, DWORD *len)
{
    /* one entry per logical CPU core relation (minimal but valid) */
    int n = get_nprocs();
    DWORD need = (DWORD)(n * 32);
    if (*len < need) { *len = need; hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memset(buf, 0, need);
    for (int i = 0; i < n; i++) { uint8_t *e = (uint8_t *)buf + i * 32; *(ULONG_PTR *)e = 1ull << i; *(DWORD *)(e + 8) = 0; /* RelationProcessorCore */ }
    *len = need;
    return TRUE;
}
static WINAPI BOOL hc_GetLogicalProcessorInformationEx(int rel, void *buf, DWORD *len)
{
    (void)rel;
    int n = get_nprocs();
    DWORD esz = 48, need = esz * (DWORD)n;
    if (!buf || *len < need) { *len = need; hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memset(buf, 0, need);
    for (int i = 0; i < n; i++) {
        uint8_t *e = (uint8_t *)buf + i * esz;
        *(DWORD *)e = 0; /* RelationProcessorCore */ *(DWORD *)(e + 4) = esz;
        *(WORD *)(e + 30) = 1;              /* GroupCount */
        *(ULONG_PTR *)(e + 32) = 1ull << (i % 64);   /* GROUP_AFFINITY.Mask */
    }
    *len = need;
    return TRUE;
}
static WINAPI BOOL hc_GetSystemTimes(FILETIME *idle, FILETIME *kern, FILETIME *user)
{
    FILE *f = fopen("/proc/stat", "r"); unsigned long long u = 0, ni = 0, s = 0, id = 0;
    if (f) { if (fscanf(f, "cpu %llu %llu %llu %llu", &u, &ni, &s, &id) != 4) {} fclose(f); }
    long hz = sysconf(_SC_CLK_TCK);
    uint64_t I = id * 10000000ull / hz, K = (s + id) * 10000000ull / hz, U = (u + ni) * 10000000ull / hz;
    if (idle) { idle->dwLowDateTime = (DWORD)I; idle->dwHighDateTime = (DWORD)(I >> 32); }
    if (kern) { kern->dwLowDateTime = (DWORD)K; kern->dwHighDateTime = (DWORD)(K >> 32); }
    if (user) { user->dwLowDateTime = (DWORD)U; user->dwHighDateTime = (DWORD)(U >> 32); }
    return TRUE;
}
static WINAPI BOOL hc_GetProcessTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    (void)h; struct timespec ts; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    uint64_t t = (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100;
    memset(c, 0, sizeof *c); memset(e, 0, sizeof *e); memset(k, 0, sizeof *k);
    u->dwLowDateTime = (DWORD)t; u->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI BOOL hc_GetThreadTimes(HANDLE h, FILETIME *c, FILETIME *e, FILETIME *k, FILETIME *u)
{
    (void)h; struct timespec ts; clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    uint64_t t = (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100;
    memset(c, 0, sizeof *c); memset(e, 0, sizeof *e); memset(k, 0, sizeof *k);
    u->dwLowDateTime = (DWORD)t; u->dwHighDateTime = (DWORD)(t >> 32);
    return TRUE;
}
static WINAPI BOOL hc_SetThreadExecutionState(DWORD s) { extern void hc_wl_idle_inhibit(bool on); hc_wl_idle_inhibit((s & 0x3) != 0 && (s & 0x80000000)); return TRUE; }

/* ------------------------------------------------------------------ NLS / strings */
/* The ANSI code page is UTF-8 (as with Windows' "Beta: UTF-8" / activeCodePage manifest).
 * Legacy single-byte code pages are on the roadmap. */
#define CP_ACP 0
#define CP_UTF8 65001

static WINAPI UINT hc_GetACP(void) { return CP_UTF8; }
static WINAPI UINT hc_GetOEMCP(void) { return CP_UTF8; }
static WINAPI UINT hc_GetConsoleCP(void) { return CP_UTF8; }
static WINAPI UINT hc_GetConsoleOutputCP(void) { return CP_UTF8; }
static WINAPI BOOL hc_SetConsoleCP(UINT c) { (void)c; return TRUE; }
static WINAPI BOOL hc_SetConsoleOutputCP(UINT c) { (void)c; return TRUE; }
static WINAPI BOOL hc_IsValidCodePage(UINT c) { return c == CP_UTF8 || c == 1252 || c == 437 || c == 0; }
typedef struct { UINT MaxCharSize; BYTE DefaultChar[2]; BYTE LeadByte[12]; } CPINFO;
static WINAPI BOOL hc_GetCPInfo(UINT cp, CPINFO *ci) { memset(ci, 0, sizeof *ci); ci->MaxCharSize = (cp == CP_UTF8 || cp == 0) ? 4 : 1; ci->DefaultChar[0] = '?'; return TRUE; }
static WINAPI BOOL hc_IsDBCSLeadByte(BYTE b) { (void)b; return FALSE; }
static WINAPI BOOL hc_IsDBCSLeadByteEx(UINT cp, BYTE b) { (void)cp; (void)b; return FALSE; }

static WINAPI int hc_MultiByteToWideChar(UINT cp, DWORD flags, LPCSTR s, int slen, LPWSTR out, int outlen)
{
    (void)flags;
    if (!s) { hc_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (cp == 1252 || cp == 28591 || cp == 20127) {   /* Latin-1-ish fast path */
        int n = slen < 0 ? (int)strlen(s) + 1 : slen;
        if (!outlen) return n;
        if (n > outlen) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        for (int i = 0; i < n; i++) out[i] = (unsigned char)s[i];
        return n;
    }
    int n = hc_utf8_to_utf16(s, slen, outlen ? out : NULL, outlen);
    if (n < 0) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return n;
}
static WINAPI int hc_WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR w, int wlen, LPSTR out, int outlen, LPCSTR def, BOOL *used)
{
    (void)flags; (void)def;
    if (used) *used = FALSE;
    if (!w) { hc_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (cp == 1252 || cp == 28591 || cp == 20127) {
        int n = wlen < 0 ? (int)hc_wcslen(w) + 1 : wlen;
        if (!outlen) return n;
        if (n > outlen) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        for (int i = 0; i < n; i++) { out[i] = w[i] < 256 ? (char)w[i] : '?'; if (w[i] >= 256 && used) *used = TRUE; }
        return n;
    }
    int n = hc_utf16_to_utf8(w, wlen, outlen ? out : NULL, outlen);
    if (n < 0) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return n;
}

static WINAPI DWORD hc_GetUserDefaultLCID(void) { return 0x409; }
static WINAPI DWORD hc_GetSystemDefaultLCID(void) { return 0x409; }
static WINAPI DWORD hc_GetThreadLocale(void) { return 0x409; }
static WINAPI WORD hc_GetUserDefaultLangID(void) { return 0x409; }
static WINAPI WORD hc_GetSystemDefaultLangID(void) { return 0x409; }
static WINAPI WORD hc_GetUserDefaultUILanguage(void) { return 0x409; }
static WINAPI WORD hc_GetSystemDefaultUILanguage(void) { return 0x409; }
static WINAPI int hc_GetUserDefaultLocaleName(LPWSTR b, int n) { const char *s = "en-US"; if (n < 6) return 0; for (int i = 0; i < 6; i++) b[i] = (WCHAR)s[i]; return 6; }
static WINAPI int hc_GetSystemDefaultLocaleName(LPWSTR b, int n) { return hc_GetUserDefaultLocaleName(b, n); }
static WINAPI BOOL hc_IsValidLocale(DWORD l, DWORD f) { (void)l; (void)f; return TRUE; }
static WINAPI BOOL hc_GetUserPreferredUILanguages(DWORD f, ULONG *num, LPWSTR buf, ULONG *len)
{
    (void)f; const char *s = "en-US"; *num = 1;
    if (!buf || *len < 7) { *len = 7; if (buf) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; } return TRUE; }
    for (int i = 0; i < 6; i++) buf[i] = (WCHAR)s[i]; buf[6] = 0; *len = 7;
    return TRUE;
}
static int locale_value(DWORD type, char *out, size_t n)
{
    switch (type & 0x0FFFFFFF) {
    case 0x01: /* LOCALE_ILANGUAGE */ return snprintf(out, n, "0409");
    case 0x02: case 0x1001: /* LANGUAGE / ENGLANGUAGE */ return snprintf(out, n, "English");
    case 0x03: return snprintf(out, n, "ENU");
    case 0x06: case 0x1002: return snprintf(out, n, "United States");
    case 0x07: return snprintf(out, n, "USA");
    case 0x0E: return snprintf(out, n, ".");
    case 0x0F: return snprintf(out, n, ",");
    case 0x14: return snprintf(out, n, "$");
    case 0x59: return snprintf(out, n, "en");     /* LOCALE_SISO639LANGNAME */
    case 0x5A: return snprintf(out, n, "US");     /* LOCALE_SISO3166CTRYNAME */
    case 0x5C: return snprintf(out, n, "en-US");  /* LOCALE_SNAME */
    case 0x1004: return snprintf(out, n, "65001"); /* LOCALE_IDEFAULTANSICODEPAGE */
    case 0x0B: return snprintf(out, n, "65001");
    default: return snprintf(out, n, "0");
    }
}
static WINAPI int hc_GetLocaleInfoA(DWORD lcid, DWORD type, LPSTR b, int n)
{
    (void)lcid; char v[64]; int l = locale_value(type, v, sizeof v) + 1;
    if (!n) return l;
    if (n < l) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(b, v, l); return l;
}
static WINAPI int hc_GetLocaleInfoW(DWORD lcid, DWORD type, LPWSTR b, int n)
{
    (void)lcid; char v[64]; int l = locale_value(type, v, sizeof v) + 1;
    if (!n) return l;
    if (n < l) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (int i = 0; i < l; i++) b[i] = (WCHAR)v[i];
    return l;
}
static WINAPI int hc_GetLocaleInfoEx(LPCWSTR name, DWORD type, LPWSTR b, int n) { (void)name; return hc_GetLocaleInfoW(0x409, type, b, n); }
static WINAPI DWORD hc_LocaleNameToLCID(LPCWSTR n, DWORD f) { (void)n; (void)f; return 0x409; }
static WINAPI int hc_LCIDToLocaleName(DWORD l, LPWSTR b, int n, DWORD f) { (void)l; (void)f; return hc_GetUserDefaultLocaleName(b, n); }

static int wcsncmp_ci(const WCHAR *a, int la, const WCHAR *b, int lb, bool ci)
{
    int n = la < lb ? la : lb;
    for (int i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (ci) { x = (WCHAR)towlower(x); y = (WCHAR)towlower(y); }
        if (x != y) return x < y ? -1 : 1;
    }
    return la < lb ? -1 : la > lb;
}
static WINAPI int hc_CompareStringOrdinal(LPCWSTR a, int la, LPCWSTR b, int lb, BOOL ci)
{
    if (la < 0) la = (int)hc_wcslen(a);
    if (lb < 0) lb = (int)hc_wcslen(b);
    return wcsncmp_ci(a, la, b, lb, ci) + 2;
}
static WINAPI int hc_CompareStringW(DWORD lcid, DWORD flags, LPCWSTR a, int la, LPCWSTR b, int lb)
{ (void)lcid; return hc_CompareStringOrdinal(a, la, b, lb, (flags & 1) != 0); }
static WINAPI int hc_CompareStringEx(LPCWSTR loc, DWORD flags, LPCWSTR a, int la, LPCWSTR b, int lb, void *v, void *r, LPARAM p)
{ (void)loc; (void)v; (void)r; (void)p; return hc_CompareStringOrdinal(a, la, b, lb, (flags & 1) != 0); }
static WINAPI int hc_CompareStringA(DWORD lcid, DWORD flags, LPCSTR a, int la, LPCSTR b, int lb)
{
    (void)lcid;
    if (la < 0) la = (int)strlen(a);
    if (lb < 0) lb = (int)strlen(b);
    int n = la < lb ? la : lb;
    int c = (flags & 1) ? strncasecmp(a, b, n) : strncmp(a, b, n);
    if (!c) c = la - lb;
    return c < 0 ? 1 : c > 0 ? 3 : 2;
}
static WINAPI int hc_LCMapStringW(DWORD lcid, DWORD flags, LPCWSTR s, int sl, LPWSTR d, int dl)
{
    (void)lcid;
    if (sl < 0) sl = (int)hc_wcslen(s) + 1;
    if (!dl) return sl;
    if (dl < sl) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    for (int i = 0; i < sl; i++) d[i] = (flags & 0x100) ? (WCHAR)towlower(s[i]) : (flags & 0x200) ? (WCHAR)towupper(s[i]) : s[i];
    return sl;
}
static WINAPI int hc_LCMapStringEx(LPCWSTR loc, DWORD flags, LPCWSTR s, int sl, LPWSTR d, int dl, void *v, void *r, LPARAM p)
{ (void)loc; (void)v; (void)r; (void)p; return hc_LCMapStringW(0, flags, s, sl, d, dl); }
static WINAPI BOOL hc_GetStringTypeW(DWORD type, LPCWSTR s, int n, WORD *out)
{
    if (n < 0) n = (int)hc_wcslen(s) + 1;
    for (int i = 0; i < n; i++) {
        WCHAR c = s[i]; WORD t = 0;
        if (type == 1) {  /* CT_CTYPE1 */
            if (iswupper(c)) t |= 0x001; if (iswlower(c)) t |= 0x002; if (iswdigit(c)) t |= 0x004; if (iswspace(c)) t |= 0x008;
            if (iswpunct(c)) t |= 0x010; if (iswcntrl(c)) t |= 0x020; if (c == ' ' || c == '\t') t |= 0x040; if (iswxdigit(c)) t |= 0x080;
            if (iswalpha(c)) t |= 0x100;
        }
        out[i] = t;
    }
    return TRUE;
}
static WINAPI BOOL hc_GetStringTypeExW(DWORD l, DWORD type, LPCWSTR s, int n, WORD *out) { (void)l; return hc_GetStringTypeW(type, s, n, out); }
static WINAPI LPWSTR hc_CharUpperW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = (WCHAR)towupper(*p); return s; } return (LPWSTR)(uintptr_t)towupper((WCHAR)(uintptr_t)s); }
static WINAPI LPWSTR hc_CharLowerW(LPWSTR s) { if ((uintptr_t)s >> 16) { for (WCHAR *p = s; *p; p++) *p = (WCHAR)towlower(*p); return s; } return (LPWSTR)(uintptr_t)towlower((WCHAR)(uintptr_t)s); }
static WINAPI LPSTR hc_CharUpperA(LPSTR s) { if ((uintptr_t)s >> 16) { for (char *p = s; *p; p++) *p = (char)toupper((unsigned char)*p); return s; } return (LPSTR)(uintptr_t)toupper((int)(uintptr_t)s); }
static WINAPI LPSTR hc_CharLowerA(LPSTR s) { if ((uintptr_t)s >> 16) { for (char *p = s; *p; p++) *p = (char)tolower((unsigned char)*p); return s; } return (LPSTR)(uintptr_t)tolower((int)(uintptr_t)s); }

static WINAPI int hc_lstrlenA(LPCSTR s) { return s ? (int)strlen(s) : 0; }
static WINAPI int hc_lstrlenW(LPCWSTR s) { return (int)hc_wcslen(s); }
static WINAPI LPSTR hc_lstrcpyA(LPSTR d, LPCSTR s) { return strcpy(d, s); }
static WINAPI LPWSTR hc_lstrcpyW(LPWSTR d, LPCWSTR s) { memcpy(d, s, (hc_wcslen(s) + 1) * 2); return d; }
static WINAPI LPSTR hc_lstrcpynA(LPSTR d, LPCSTR s, int n) { if (n <= 0) return d; strncpy(d, s, n - 1); d[n - 1] = 0; return d; }
static WINAPI LPWSTR hc_lstrcpynW(LPWSTR d, LPCWSTR s, int n) { int i = 0; for (; i < n - 1 && s[i]; i++) d[i] = s[i]; if (n > 0) d[i] = 0; return d; }
static WINAPI LPSTR hc_lstrcatA(LPSTR d, LPCSTR s) { return strcat(d, s); }
static WINAPI LPWSTR hc_lstrcatW(LPWSTR d, LPCWSTR s) { hc_lstrcpyW(d + hc_wcslen(d), s); return d; }
static WINAPI int hc_lstrcmpA(LPCSTR a, LPCSTR b) { int c = strcmp(a, b); return c < 0 ? -1 : c > 0; }
static WINAPI int hc_lstrcmpiA(LPCSTR a, LPCSTR b) { int c = strcasecmp(a, b); return c < 0 ? -1 : c > 0; }
static WINAPI int hc_lstrcmpW(LPCWSTR a, LPCWSTR b) { return hc_CompareStringOrdinal(a, -1, b, -1, FALSE) - 2; }
static WINAPI int hc_lstrcmpiW(LPCWSTR a, LPCWSTR b) { return hc_CompareStringOrdinal(a, -1, b, -1, TRUE) - 2; }

/* ------------------------------------------------------------------ debugging / console */

static WINAPI void hc_OutputDebugStringA(LPCSTR s) { if (hc_debug) hc_log("OutputDebugString: %s%s", s, (s && *s && s[strlen(s) - 1] == '\n') ? "" : "\n"); }
static WINAPI void hc_OutputDebugStringW(LPCWSTR s) { if (hc_debug) { char *a = hc_w2u(s, -1); hc_OutputDebugStringA(a); free(a); } }
static WINAPI BOOL hc_IsDebuggerPresent(void) { return FALSE; }
static WINAPI BOOL hc_CheckRemoteDebuggerPresent(HANDLE h, BOOL *p) { (void)h; *p = FALSE; return TRUE; }
static WINAPI void hc_DebugBreak(void) { __asm__ volatile("int3"); }
static WINAPI BOOL hc_SetConsoleCtrlHandler(void *h, BOOL add) { (void)h; (void)add; return TRUE; }
static WINAPI BOOL hc_GetConsoleMode(HANDLE h, DWORD *m) { (void)h; *m = 3; return TRUE; }
static WINAPI BOOL hc_SetConsoleMode(HANDLE h, DWORD m) { (void)h; (void)m; return TRUE; }
static WINAPI BOOL hc_SetConsoleTitleW(LPCWSTR t) { (void)t; return TRUE; }
static WINAPI BOOL hc_SetConsoleTitleA(LPCSTR t) { (void)t; return TRUE; }
static WINAPI HWND hc_GetConsoleWindow(void) { return NULL; }
static WINAPI BOOL hc_AllocConsole(void) { return TRUE; }
static WINAPI BOOL hc_FreeConsole(void) { return TRUE; }
static WINAPI BOOL hc_AttachConsole(DWORD p) { (void)p; return FALSE; }
static WINAPI BOOL hc_FlushConsoleInputBuffer(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL hc_GetNumberOfConsoleInputEvents(HANDLE h, DWORD *n) { (void)h; *n = 0; return TRUE; }
static WINAPI BOOL hc_SetConsoleTextAttribute(HANDLE h, WORD a) { (void)h; (void)a; return TRUE; }
static WINAPI BOOL hc_GetConsoleScreenBufferInfo(HANDLE h, void *i) { (void)h; memset(i, 0, 22); ((WORD *)i)[0] = 80; ((WORD *)i)[1] = 25; ((WORD *)i)[9] = 79; ((WORD *)i)[10] = 24; return TRUE; }

static WINAPI DWORD hc_FormatMessageA(DWORD flags, LPCVOID src, DWORD id, DWORD lang, LPSTR buf, DWORD size, void *args)
{
    (void)src; (void)lang; (void)args;
    char msg[128]; snprintf(msg, sizeof msg, "Error %u.\r\n", id);
    size_t l = strlen(msg);
    if (flags & 0x100 /* ALLOCATE_BUFFER */) { char *p = hc_LocalAlloc(0, l + 1); memcpy(p, msg, l + 1); *(char **)buf = p; return (DWORD)l; }
    if (size <= l) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(buf, msg, l + 1);
    return (DWORD)l;
}
static WINAPI DWORD hc_FormatMessageW(DWORD flags, LPCVOID src, DWORD id, DWORD lang, LPWSTR buf, DWORD size, void *args)
{
    (void)src; (void)lang; (void)args;
    char msg[128]; snprintf(msg, sizeof msg, "Error %u.\r\n", id);
    WCHAR *w = hc_u2w(msg, -1); size_t l = hc_wcslen(w);
    if (flags & 0x100) { WCHAR *p = hc_LocalAlloc(0, (l + 1) * 2); memcpy(p, w, (l + 1) * 2); *(WCHAR **)buf = p; free(w); return (DWORD)l; }
    if (size <= l) { free(w); hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(buf, w, (l + 1) * 2); free(w);
    return (DWORD)l;
}

/* ------------------------------------------------------------------ misc */

static WINAPI void *hc_EncodePointer(void *p) { return p; }
static WINAPI void *hc_DecodePointer(void *p) { return p; }
static WINAPI void *hc_EncodeSystemPointer(void *p) { return p; }
static WINAPI void *hc_DecodeSystemPointer(void *p) { return p; }
static WINAPI void *hc_RtlEncodePointer(void *p) { return p; }
static WINAPI void *hc_RtlDecodePointer(void *p) { return p; }
static WINAPI USHORT hc_RtlCaptureStackBackTrace(ULONG skip, ULONG n, void **bt, ULONG *hash) { (void)skip; (void)n; (void)bt; if (hash) *hash = 0; return 0; }
static WINAPI void hc_RtlZeroMemory(void *d, SIZE_T n) { memset(d, 0, n); }
static WINAPI void hc_RtlFillMemory(void *d, SIZE_T n, BYTE v) { memset(d, v, n); }
static WINAPI void hc_RtlMoveMemory(void *d, const void *s, SIZE_T n) { memmove(d, s, n); }
static WINAPI void hc_RtlCopyMemory(void *d, const void *s, SIZE_T n) { memmove(d, s, n); }
static WINAPI SIZE_T hc_RtlCompareMemory(const void *a, const void *b, SIZE_T n) { SIZE_T i = 0; while (i < n && ((const BYTE *)a)[i] == ((const BYTE *)b)[i]) i++; return i; }
static WINAPI void hc_RtlInitUnicodeString(UNICODE_STRING *u, LPCWSTR s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(hc_wcslen(s) * 2); u->MaximumLength = s ? u->Length + 2 : 0; }
static WINAPI BOOL hc_QueryThreadCycleTime(HANDLE h, ULONG64 *c) { (void)h; *c = __builtin_ia32_rdtsc(); return TRUE; }
static WINAPI BOOL hc_QueryProcessCycleTime(HANDLE h, ULONG64 *c) { (void)h; *c = __builtin_ia32_rdtsc(); return TRUE; }
static WINAPI UINT hc_GetSystemFirmwareTable(DWORD p, DWORD id, void *b, DWORD s) { (void)p; (void)id; (void)b; (void)s; return 0; }
static WINAPI BOOL hc_GetPhysicallyInstalledSystemMemory(ULONGLONG *kb) { struct sysinfo si; sysinfo(&si); *kb = (ULONGLONG)si.totalram * si.mem_unit / 1024; return TRUE; }
static WINAPI LONG hc_GetCurrentPackageId(uint32_t *len, BYTE *b) { (void)len; (void)b; return 15700; /* APPMODEL_ERROR_NO_PACKAGE */ }
static WINAPI LONG hc_GetCurrentPackageFullName(uint32_t *len, WCHAR *b) { (void)len; (void)b; return 15700; }
static WINAPI BOOL hc_SetProcessDEPPolicy(DWORD f) { (void)f; return TRUE; }
static WINAPI BOOL hc_SetProcessWorkingSetSize(HANDLE h, SIZE_T a, SIZE_T b) { (void)h; (void)a; (void)b; return TRUE; }
static WINAPI BOOL hc_SetProcessPriorityBoost(HANDLE h, BOOL b) { (void)h; (void)b; return TRUE; }
static WINAPI HANDLE hc_RegisterEventSourceW(LPCWSTR a, LPCWSTR b) { (void)a; (void)b; return (HANDLE)0x1234; }
static WINAPI BOOL hc_DeregisterEventSource(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL hc_ReportEventW(HANDLE h, WORD t, WORD c, DWORD id, void *sid, WORD n, DWORD d, LPCWSTR *s, void *raw) { (void)h; (void)t; (void)c; (void)id; (void)sid; (void)n; (void)d; (void)s; (void)raw; return TRUE; }
static WINAPI LONG hc_EventRegister(const void *g, void *cb, void *ctx, ULONGLONG *h) { (void)g; (void)cb; (void)ctx; *h = 1; return 0; }
static WINAPI LONG hc_EventUnregister(ULONGLONG h) { (void)h; return 0; }
static WINAPI LONG hc_EventWriteTransfer(ULONGLONG h, const void *d, const void *a, const void *r, ULONG n, void *data) { (void)h; (void)d; (void)a; (void)r; (void)n; (void)data; return 0; }
static WINAPI LONG hc_EventSetInformation(ULONGLONG h, int c, void *i, ULONG l) { (void)h; (void)c; (void)i; (void)l; return 0; }
static WINAPI BOOL hc_EventEnabled(ULONGLONG h, const void *d) { (void)h; (void)d; return FALSE; }
static WINAPI BOOL hc_EventProviderEnabled(ULONGLONG h, BYTE l, ULONGLONG k) { (void)h; (void)l; (void)k; return FALSE; }

/* bcrypt / advapi32 RNG used by CRTs and DXVK's hashing seeds */
static WINAPI LONG hc_BCryptGenRandom(void *alg, BYTE *buf, ULONG n, ULONG flags) { (void)alg; (void)flags; return getentropy(buf, n > 256 ? 256 : n) == 0 && n <= 256 ? 0 : (syscall(SYS_getrandom, buf, n, 0) == (long)n ? 0 : (LONG)0xC0000001); }
static WINAPI BOOLEAN hc_SystemFunction036(void *buf, ULONG n) { return syscall(SYS_getrandom, buf, n, 0) == (long)n; }
static WINAPI BOOL hc_ProcessPrng(BYTE *buf, SIZE_T n) { return syscall(SYS_getrandom, buf, n, 0) == (long)n; }

/* advapi32 registry: an in-memory stub registry that reports "not found" for reads.
 * A persistent registry (prefix/system.reg-like files) is on the roadmap. */
static WINAPI LONG hc_RegOpenKeyExA(HANDLE k, LPCSTR s, DWORD o, DWORD a, HANDLE *r) { (void)k; (void)s; (void)o; (void)a; *r = NULL; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegOpenKeyExW(HANDLE k, LPCWSTR s, DWORD o, DWORD a, HANDLE *r) { (void)k; (void)s; (void)o; (void)a; *r = NULL; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegCreateKeyExW(HANDLE k, LPCWSTR s, DWORD r, LPWSTR c, DWORD o, DWORD a, void *sa, HANDLE *res, DWORD *d) { (void)k; (void)s; (void)r; (void)c; (void)o; (void)a; (void)sa; *res = (HANDLE)0x4000; if (d) *d = 1; return 0; }
static WINAPI LONG hc_RegCreateKeyExA(HANDLE k, LPCSTR s, DWORD r, LPSTR c, DWORD o, DWORD a, void *sa, HANDLE *res, DWORD *d) { (void)k; (void)s; (void)r; (void)c; (void)o; (void)a; (void)sa; *res = (HANDLE)0x4000; if (d) *d = 1; return 0; }
static WINAPI LONG hc_RegQueryValueExA(HANDLE k, LPCSTR n, DWORD *r, DWORD *t, BYTE *d, DWORD *l) { (void)k; (void)n; (void)r; (void)t; (void)d; (void)l; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegQueryValueExW(HANDLE k, LPCWSTR n, DWORD *r, DWORD *t, BYTE *d, DWORD *l) { (void)k; (void)n; (void)r; (void)t; (void)d; (void)l; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegGetValueW(HANDLE k, LPCWSTR s, LPCWSTR v, DWORD f, DWORD *t, void *d, DWORD *l) { (void)k; (void)s; (void)v; (void)f; (void)t; (void)d; (void)l; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegSetValueExW(HANDLE k, LPCWSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l) { (void)k; (void)n; (void)r; (void)t; (void)d; (void)l; return 0; }
static WINAPI LONG hc_RegSetValueExA(HANDLE k, LPCSTR n, DWORD r, DWORD t, const BYTE *d, DWORD l) { (void)k; (void)n; (void)r; (void)t; (void)d; (void)l; return 0; }
static WINAPI LONG hc_RegCloseKey(HANDLE k) { (void)k; return 0; }
static WINAPI LONG hc_RegEnumKeyExW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, LPWSTR c, DWORD *cl, void *ft) { (void)k; (void)i; (void)n; (void)nl; (void)r; (void)c; (void)cl; (void)ft; return ERROR_NO_MORE_ITEMS; }
static WINAPI LONG hc_RegEnumValueW(HANDLE k, DWORD i, LPWSTR n, DWORD *nl, DWORD *r, DWORD *t, BYTE *d, DWORD *dl) { (void)k; (void)i; (void)n; (void)nl; (void)r; (void)t; (void)d; (void)dl; return ERROR_NO_MORE_ITEMS; }
static WINAPI LONG hc_RegDeleteValueW(HANDLE k, LPCWSTR n) { (void)k; (void)n; return ERROR_FILE_NOT_FOUND; }
static WINAPI LONG hc_RegQueryInfoKeyW(HANDLE k, LPWSTR c, DWORD *cl, DWORD *r, DWORD *sk, DWORD *msk, DWORD *mc, DWORD *v, DWORD *mvn, DWORD *mvd, DWORD *sd, void *ft)
{ (void)k; (void)c; (void)cl; (void)r; (void)sd; (void)ft; if (sk) *sk = 0; if (msk) *msk = 0; if (mc) *mc = 0; if (v) *v = 0; if (mvn) *mvn = 0; if (mvd) *mvd = 0; return 0; }
static WINAPI BOOL hc_OpenProcessToken(HANDLE p, DWORD a, HANDLE *t) { (void)p; (void)a; *t = (HANDLE)0x5000; return TRUE; }
static WINAPI BOOL hc_GetTokenInformation(HANDLE t, int c, void *i, DWORD l, DWORD *rl) { (void)t; (void)c; (void)i; (void)l; if (rl) *rl = 0; hc_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

HC_EXPORTS("kernel32", k32misc,
    HC_X(GetLastError), HC_X(SetLastError), HC_X(RestoreLastError), HC_X(SetErrorMode), HC_X(GetErrorMode), HC_X(RtlNtStatusToDosError),
    HC_X(VirtualAlloc), HC_X(VirtualAllocEx), HC_X(VirtualAlloc2), HC_X(VirtualFree), HC_X(VirtualFreeEx),
    HC_X(VirtualProtect), HC_X(VirtualProtectEx), HC_X(VirtualQuery), HC_X(VirtualQueryEx), HC_X(VirtualLock), HC_X(VirtualUnlock),
    HC_X(FlushInstructionCache), HC_X(FlushProcessWriteBuffers), HC_X(GetLargePageMinimum),
    HC_X(GetProcessHeap), HC_X(HeapCreate), HC_X(HeapDestroy), HC_X(HeapAlloc), HC_X(HeapFree), HC_X(HeapSize), HC_X(HeapReAlloc),
    HC_X(HeapValidate), HC_X(HeapSetInformation), HC_X(HeapCompact), HC_X(GetProcessHeaps), HC_X(HeapLock), HC_X(HeapUnlock),
    HC_X(RtlAllocateHeap), HC_X(RtlFreeHeap), HC_X(RtlReAllocateHeap), HC_X(RtlSizeHeap),
    HC_X(LocalAlloc), HC_X(LocalFree), HC_X(LocalReAlloc), HC_X(LocalSize), HC_X(LocalLock), HC_X(LocalUnlock),
    HC_X(GlobalAlloc), HC_X(GlobalFree), HC_X(GlobalReAlloc), HC_X(GlobalSize), HC_X(GlobalLock), HC_X(GlobalUnlock),
    HC_X(GlobalMemoryStatusEx),
    HC_X(QueryPerformanceCounter), HC_X(QueryPerformanceFrequency), HC_X(GetTickCount), HC_X(GetTickCount64), HC_X(timeGetTime),
    HC_X(GetSystemTimeAsFileTime), HC_X(GetSystemTimePreciseAsFileTime), HC_X(QueryInterruptTime), HC_X(QueryUnbiasedInterruptTime),
    HC_X(NtQuerySystemTime), HC_X(NtQueryPerformanceCounter), HC_X(GetSystemTime), HC_X(GetLocalTime),
    HC_X(FileTimeToSystemTime), HC_X(SystemTimeToFileTime), HC_X(FileTimeToLocalFileTime), HC_X(CompareFileTime),
    HC_X(GetTimeZoneInformation), HC_X(GetDynamicTimeZoneInformation),
    HC_X(GetSystemInfo), HC_X(GetNativeSystemInfo), HC_X(IsProcessorFeaturePresent), HC_X(GetVersionExA), HC_X(GetVersionExW),
    HC_X(RtlGetVersion), HC_X(GetVersion), HC_X(VerifyVersionInfoW), HC_X(VerSetConditionMask), HC_X(RtlGetNtVersionNumbers),
    HC_X(GetComputerNameA), HC_X(GetComputerNameW), HC_X(GetComputerNameExW), HC_X(GetUserNameA), HC_X(GetUserNameW),
    HC_X(GetLogicalProcessorInformation), HC_X(GetLogicalProcessorInformationEx), HC_X(GetSystemTimes), HC_X(GetProcessTimes),
    HC_X(GetThreadTimes), HC_X(SetThreadExecutionState),
    HC_X(GetACP), HC_X(GetOEMCP), HC_X(GetConsoleCP), HC_X(GetConsoleOutputCP), HC_X(SetConsoleCP), HC_X(SetConsoleOutputCP),
    HC_X(IsValidCodePage), HC_X(GetCPInfo), HC_X(IsDBCSLeadByte), HC_X(IsDBCSLeadByteEx),
    HC_X(MultiByteToWideChar), HC_X(WideCharToMultiByte),
    HC_X(GetUserDefaultLCID), HC_X(GetSystemDefaultLCID), HC_X(GetThreadLocale), HC_X(GetUserDefaultLangID), HC_X(GetSystemDefaultLangID),
    HC_X(GetUserDefaultUILanguage), HC_X(GetSystemDefaultUILanguage), HC_X(GetUserDefaultLocaleName), HC_X(GetSystemDefaultLocaleName),
    HC_X(IsValidLocale), HC_X(GetUserPreferredUILanguages), HC_X(GetLocaleInfoA), HC_X(GetLocaleInfoW), HC_X(GetLocaleInfoEx),
    HC_X(LocaleNameToLCID), HC_X(LCIDToLocaleName),
    HC_X(CompareStringOrdinal), HC_X(CompareStringW), HC_X(CompareStringEx), HC_X(CompareStringA), HC_X(LCMapStringW), HC_X(LCMapStringEx),
    HC_X(GetStringTypeW), HC_X(GetStringTypeExW), HC_X(CharUpperW), HC_X(CharLowerW), HC_X(CharUpperA), HC_X(CharLowerA),
    HC_X(lstrlenA), HC_X(lstrlenW), HC_X(lstrcpyA), HC_X(lstrcpyW), HC_X(lstrcpynA), HC_X(lstrcpynW), HC_X(lstrcatA), HC_X(lstrcatW),
    HC_X(lstrcmpA), HC_X(lstrcmpiA), HC_X(lstrcmpW), HC_X(lstrcmpiW),
    HC_X(OutputDebugStringA), HC_X(OutputDebugStringW), HC_X(IsDebuggerPresent), HC_X(CheckRemoteDebuggerPresent), HC_X(DebugBreak),
    HC_X(SetConsoleCtrlHandler), HC_X(GetConsoleMode), HC_X(SetConsoleMode), HC_X(SetConsoleTitleW), HC_X(SetConsoleTitleA),
    HC_X(GetConsoleWindow), HC_X(AllocConsole), HC_X(FreeConsole), HC_X(AttachConsole), HC_X(FlushConsoleInputBuffer),
    HC_X(GetNumberOfConsoleInputEvents), HC_X(SetConsoleTextAttribute), HC_X(GetConsoleScreenBufferInfo),
    HC_X(FormatMessageA), HC_X(FormatMessageW),
    HC_X(EncodePointer), HC_X(DecodePointer), HC_X(EncodeSystemPointer), HC_X(DecodeSystemPointer), HC_X(RtlEncodePointer), HC_X(RtlDecodePointer),
    HC_X(RtlCaptureStackBackTrace), HC_X(RtlZeroMemory), HC_X(RtlFillMemory), HC_X(RtlMoveMemory), HC_X(RtlCopyMemory), HC_X(RtlCompareMemory),
    HC_X(RtlInitUnicodeString), HC_X(QueryThreadCycleTime), HC_X(QueryProcessCycleTime), HC_X(GetSystemFirmwareTable),
    HC_X(GetPhysicallyInstalledSystemMemory), HC_X(GetCurrentPackageId), HC_X(GetCurrentPackageFullName), HC_X(SetProcessDEPPolicy),
    HC_X(SetProcessWorkingSetSize), HC_X(SetProcessPriorityBoost),
    HC_X(RegisterEventSourceW), HC_X(DeregisterEventSource), HC_X(ReportEventW), HC_X(EventRegister), HC_X(EventUnregister),
    HC_X(EventWriteTransfer), HC_X(EventSetInformation), HC_X(EventEnabled), HC_X(EventProviderEnabled),
    HC_X(BCryptGenRandom), HC_X(SystemFunction036), HC_X(ProcessPrng),
    HC_X(RegOpenKeyExA), HC_X(RegOpenKeyExW), HC_X(RegCreateKeyExW), HC_X(RegCreateKeyExA), HC_X(RegQueryValueExA), HC_X(RegQueryValueExW),
    HC_X(RegGetValueW), HC_X(RegSetValueExW), HC_X(RegSetValueExA), HC_X(RegCloseKey), HC_X(RegEnumKeyExW), HC_X(RegEnumValueW),
    HC_X(RegDeleteValueW), HC_X(RegQueryInfoKeyW), HC_X(OpenProcessToken), HC_X(GetTokenInformation))

/* overridden by the Wayland driver when it is linked in */
__attribute__((weak)) void hc_wl_idle_inhibit(bool on) { (void)on; }
