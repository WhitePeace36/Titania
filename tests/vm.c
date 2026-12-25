/* Virtual memory as Windows lays it out and reports it.
 *
 *   vm.exe            layout (64-bit: bottom-up placement below 8 TB), guard pages, image regions, placeholders
 *   vm_lowva.exe      the same program linked without /HIGHENTROPYVA: allocations start below 4 GiB
 *   vm.exe bench      cost of VirtualAlloc + VirtualFree
 *   vm.exe overflow   child: runs a thread off the end of its stack, expects STATUS_STACK_OVERFLOW
 *   vm.exe overflow_api   the same with an API call at each level of the recursion
 *   vm.exe nearzone   child: a thread a few bytes above the end of its stack is suspended and resumed
 *   vm.exe compat     starts, allocates, runs a thread, says which layout it got (run under setarch -L)
 *   vm.exe remapfail  (TITANIA_VM_TEST=remapfail) released memory is never handed out with its old contents
 *
 * Bug (layout): every address a 64-bit program got lay above 8 TB (VirtualAlloc 0x7F12'34560000, the heap,
 * views, stacks), where Windows only places MEM_TOP_DOWN memory and relocated images. Programs that keep a
 * pointer in 43 or 44 bits crashed (Microsoft's 64-bit xaudio2_7.dll). */
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include <stddef.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_EQ(a, b) do { ULONG_PTR a_ = (ULONG_PTR)(a), b_ = (ULONG_PTR)(b); if (a_ != b_) { printf("FAIL line %d: %s = %#Ix, expected %#Ix\n", __LINE__, #a, a_, b_); fails++; } } while (0)
typedef LONG NTSTATUS;
static NTSTATUS (WINAPI *pNtAllocateVirtualMemory)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);

#ifdef _WIN64
#define TB ((ULONG_PTR)1 << 40)
#define LOW_LIMIT (8 * TB)   /* 43 bits: the user address space of Windows 7, and what packed pointers assume */
static int low_(int line, const char *what, const void *p)
{
    if (p && (ULONG_PTR)p < LOW_LIMIT) return 1;
    printf("FAIL line %d: %s = %p, not below 8 TB\n", line, what, p); fails++;
    return 0;
}
#define LOW(p) low_(__LINE__, #p, p)

struct thread_ptrs { void *stack, *teb, *heap, *big, *crt, *valloc; };
static DWORD WINAPI layout_thread(void *arg)
{
    struct thread_ptrs *t = arg;
    int local = 0;
    t->stack = &local; t->teb = NtCurrentTeb();
    t->heap = HeapAlloc(GetProcessHeap(), 0, 100);
    t->big = HeapAlloc(GetProcessHeap(), 0, 4 << 20);
    t->crt = malloc(3000);
    t->valloc = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    return 0;
}
static int high_entropy(void)
{
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    return (nt->OptionalHeader.DllCharacteristics & 0x20 /* IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA */) != 0;
}
static void test_layout(void)
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    /* bottom-up: low addresses, each new allocation above the last, a freed range is the next one used */
    BYTE *a = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *b = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_NOACCESS);
    BYTE *c = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    LOW(a); LOW(b); LOW(c);
    CHECK(a < b && b < c);
    CHECK(!((ULONG_PTR)a & 0xFFFF) && !((ULONG_PTR)b & 0xFFFF) && !((ULONG_PTR)c & 0xFFFF));
    a[0] = 1; a[0x1FFFF] = 2; c[0xFFF] = 3;
    if (high_entropy()) CHECK((ULONG_PTR)a >= TB && (ULONG_PTR)a < 4 * TB);   /* a random start with 24 bits of entropy, 64 KiB units */
    else CHECK((ULONG_PTR)a < 0x80000000u);                                   /* right above the first 64 KiB */
    CHECK(VirtualFree(b, 0, MEM_RELEASE));
    BYTE *b2 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(b2 == b);
    BYTE *b3 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(b3 == b + 0x10000);
    /* one page takes its whole 64 KiB unit: the rest is free to VirtualQuery, and not to be had */
    CHECK(VirtualQuery(c + 0x1000, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_FREE && mbi.BaseAddress == c + 0x1000 && mbi.AllocationBase == NULL && mbi.Protect == PAGE_NOACCESS && mbi.Type == 0);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(c + 0x1000, 0x1000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);
    /* a free range ends where the next allocation starts */
    CHECK(VirtualFree(b2, 0, MEM_RELEASE));
    CHECK(VirtualQuery(b2 + 0x3000, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.State == MEM_FREE && mbi.BaseAddress == b2 + 0x3000 && mbi.RegionSize == 0xD000);
    /* an address of the program's choice in the low range: granted when free, refused when taken */
    BYTE *want = c + 0x400000;
    BYTE *d = VirtualAlloc(want, 0x30000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(d == want);
    if (d) { d[0x2FFFF] = 1; CHECK(VirtualQuery(d, &mbi, sizeof mbi) && mbi.AllocationBase == d && mbi.RegionSize == 0x30000 && mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE); }
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(want + 0x10000, 0x10000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(want - 0x10000, 0x20000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);   /* overlaps the start */
    CHECK(VirtualFree(d, 0, MEM_RELEASE));
    CHECK(VirtualQuery(want, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    d = VirtualAlloc(want, 0x1000, MEM_RESERVE, PAGE_READWRITE);   /* and again after the release */
    CHECK(d == want);
    CHECK(VirtualFree(d, 0, MEM_RELEASE));
    /* MEM_TOP_DOWN: from the top of the address space */
    BYTE *t1 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
    BYTE *t2 = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE);
    CHECK(t1 && t2 && t2 < t1);
    CHECK((ULONG_PTR)t1 > 0x7F0000000000 && (ULONG_PTR)t1 + 0x10000 - 1 <= (ULONG_PTR)si.lpMaximumApplicationAddress);
    CHECK(VirtualFree(t1, 0, MEM_RELEASE)); CHECK(VirtualFree(t2, 0, MEM_RELEASE));
    /* a large reservation, still low */
    BYTE *huge = VirtualAlloc(NULL, (SIZE_T)64 << 30, MEM_RESERVE, PAGE_NOACCESS);
    LOW(huge); if (huge) CHECK((ULONG_PTR)huge + ((SIZE_T)64 << 30) <= LOW_LIMIT);
    CHECK(VirtualFree(huge, 0, MEM_RELEASE));
    /* more than the address space holds below the host's part: still granted (Windows: any free range) */
    huge = VirtualAlloc(NULL, (SIZE_T)16 << 40, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(huge != NULL);
    if (huge) CHECK(VirtualFree(huge, 0, MEM_RELEASE));
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, (SIZE_T)127 << 40, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, (SIZE_T)200 << 40, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);   /* more than user space */

    /* the heaps: small and large blocks, the CRT, a fresh heap, another thread (glibc: an arena per thread) */
    HANDLE heap = HeapCreate(0, 0, 0);
    for (int i = 0; i < 2000; i++) {
        void *p = HeapAlloc(GetProcessHeap(), i & 1 ? HEAP_ZERO_MEMORY : 0, 16 + (i * 37) % 3000), *q = malloc(1 + (i * 53) % 5000), *r = HeapAlloc(heap, 0, 64);
        if (!LOW(p) || !LOW(q) || !LOW(r)) break;
        if (i % 3 == 0) { p = HeapReAlloc(GetProcessHeap(), 0, p, 20000 + i); if (!LOW(p)) break; }
        if (i % 2) { HeapFree(GetProcessHeap(), 0, p); free(q); }
    }
    void *big = HeapAlloc(GetProcessHeap(), 0, 64 << 20); LOW(big); HeapFree(GetProcessHeap(), 0, big);
    void *l = LocalAlloc(LMEM_FIXED, 100), *g = GlobalAlloc(GMEM_FIXED, 100000); LOW(l); LOW(g);
    struct thread_ptrs t = { 0 };
    HANDLE th = CreateThread(NULL, 0, layout_thread, &t, 0, NULL);
    WaitForSingleObject(th, INFINITE); CloseHandle(th);
    LOW(t.stack); LOW(t.teb); LOW(t.heap); LOW(t.big); LOW(t.crt); LOW(t.valloc);
    int local; LOW(&local); LOW(NtCurrentTeb()); LOW(((void **)NtCurrentTeb())[12]);   /* the PEB */

    /* views: bottom-up like allocations; an address off the 64 KiB granularity is ERROR_MAPPED_ALIGNMENT */
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x30000, NULL);
    BYTE *v1 = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0), *v2 = MapViewOfFile(map, FILE_MAP_READ, 0, 0x10000, 0x1000);
    LOW(v1); LOW(v2); CHECK(v1 < v2);
    if (v1 && v2) { v1[0x10000] = 77; CHECK(v2[0] == 77); }
    CHECK(VirtualQuery(v1, &mbi, sizeof mbi) && mbi.Type == MEM_MAPPED && mbi.AllocationBase == v1 && mbi.RegionSize == 0x30000);
    BYTE *vwant = v2 + 0x100000;
    BYTE *v3 = MapViewOfFileEx(map, FILE_MAP_READ, 0, 0, 0, vwant);
    CHECK(v3 == vwant);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(map, FILE_MAP_READ, 0, 0, 0, vwant) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);          /* taken */
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(map, FILE_MAP_READ, 0, 0, 0, vwant + 0x40000 + 0x1000) == NULL && GetLastError() == ERROR_MAPPED_ALIGNMENT);
    CHECK(UnmapViewOfFile(v3));
    CHECK(VirtualQuery(vwant, &mbi, sizeof mbi) && mbi.State == MEM_FREE);
    v3 = MapViewOfFileEx(map, FILE_MAP_READ, 0, 0, 0, vwant);   /* the address is free again */
    CHECK(v3 == vwant);
    CHECK(UnmapViewOfFile(v3)); CHECK(UnmapViewOfFile(v1)); CHECK(UnmapViewOfFile(v2));
    SetLastError(0xdeadbeef);
    CHECK(!UnmapViewOfFile(v1) && GetLastError() == ERROR_INVALID_ADDRESS);
    CloseHandle(map);

    /* zero_bits and bottom-up placement agree: a 2 GiB-limited allocation after all of the above */
    void *zb = NULL; SIZE_T zs = 0x10000;
    CHECK(pNtAllocateVirtualMemory(GetCurrentProcess(), &zb, 1, &zs, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0);
    CHECK(zb && (ULONG_PTR)zb + zs <= 0x80000000u);
    if (zb) { *(int *)zb = 1; CHECK(VirtualFree(zb, 0, MEM_RELEASE)); }

    /* walking the address space with VirtualQuery ends, in few steps, and never stands still */
    {
        ULONG_PTR at = 0x10000; int steps = 0, stuck = 0; ULONGLONG free_bytes = 0;
        while (at < (ULONG_PTR)si.lpMaximumApplicationAddress && steps < 200000) {
            if (!VirtualQuery((void *)at, &mbi, sizeof mbi) || !mbi.RegionSize) { stuck = 1; break; }
            if (mbi.State == MEM_FREE) free_bytes += mbi.RegionSize;
            at = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize; steps++;
        }
        CHECK(!stuck); CHECK(steps < 200000);
        CHECK(free_bytes > (ULONGLONG)100 << 40);   /* nearly all of 128 TB (bug: the runtime's reservation showed as committed memory) */
    }
    {   /* an executable heap's blocks (HEAP_CREATE_ENABLE_EXECUTE: JIT code a program keeps pointers to) lie low too */
        HANDLE xh = HeapCreate(0x00040000 /* HEAP_CREATE_ENABLE_EXECUTE */, 0, 0);
        CHECK(xh != NULL);
        if (xh) {
            void *small = HeapAlloc(xh, 0, 64), *large = HeapAlloc(xh, 0, 0x100000);
            LOW(small); LOW(large);
            CHECK(HeapDestroy(xh));
        }
    }
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms));
    CHECK(ms.ullAvailVirtual > (ULONGLONG)100 << 40 && ms.ullAvailVirtual < ms.ullTotalVirtual);
    VirtualFree(a, 0, MEM_RELEASE); VirtualFree(b3, 0, MEM_RELEASE); VirtualFree(c, 0, MEM_RELEASE);
}
#else
static void test_layout(void) { }
#endif

/* ---- PAGE_GUARD ----
 * Bug: PAGE_GUARD was ignored: the pages were plain memory, no exception, VirtualQuery showed no guard. */
static volatile LONG veh_count, veh_code, veh_expect;
static volatile ULONG_PTR veh_info0, veh_info1;
static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != (DWORD)veh_expect) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&veh_count);
    veh_code = (LONG)ep->ExceptionRecord->ExceptionCode;
    if (ep->ExceptionRecord->NumberParameters >= 2) { veh_info0 = ep->ExceptionRecord->ExceptionInformation[0]; veh_info1 = ep->ExceptionRecord->ExceptionInformation[1]; }
    return EXCEPTION_CONTINUE_EXECUTION;   /* the guard is gone: the access is retried and succeeds */
}
static volatile LONG race_go;
static DWORD WINAPI race_thread(void *p) { while (!race_go) YieldProcessor(); return *(volatile BYTE *)p; }
static void test_guard(void)
{
    MEMORY_BASIC_INFORMATION mbi; DWORD old;
    void *veh = AddVectoredExceptionHandler(1, guard_veh);
    veh_expect = (LONG)STATUS_GUARD_PAGE_VIOLATION;
    volatile BYTE *g = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
    CHECK(g != NULL);
    CHECK(VirtualQuery((void *)g, &mbi, sizeof mbi) == sizeof mbi);
    CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD); CHECK_EQ(mbi.RegionSize, 0x3000); CHECK_EQ(mbi.AllocationProtect, PAGE_READWRITE | PAGE_GUARD);
    /* the first touch: one STATUS_GUARD_PAGE_VIOLATION (write, the address), then the page is plain memory */
    veh_count = 0;
    g[0x1004] = 7;
    CHECK_EQ(veh_count, 1); CHECK_EQ((DWORD)veh_code, STATUS_GUARD_PAGE_VIOLATION); CHECK_EQ(veh_info0, 1); CHECK_EQ(veh_info1, (ULONG_PTR)g + 0x1004);
    CHECK(g[0x1004] == 7); g[0x1FFF] = 1;
    CHECK_EQ(veh_count, 1);
    /* only that page lost its guard: three runs now */
    CHECK(VirtualQuery((void *)(g + 0x1800), &mbi, sizeof mbi));
    CHECK(mbi.BaseAddress == (void *)(g + 0x1000)); CHECK_EQ(mbi.Protect, PAGE_READWRITE); CHECK_EQ(mbi.RegionSize, 0x1000); CHECK(mbi.AllocationBase == (void *)g);
    CHECK(VirtualQuery((void *)g, &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD); CHECK_EQ(mbi.RegionSize, 0x1000);
    CHECK(VirtualQuery((void *)(g + 0x2000), &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD); CHECK_EQ(mbi.RegionSize, 0x1000);
    /* a read: ExceptionInformation[0] = 0 */
    veh_count = 0;
    CHECK(g[0x2010] == 0);
    CHECK_EQ(veh_count, 1); CHECK_EQ(veh_info0, 0); CHECK_EQ(veh_info1, (ULONG_PTR)g + 0x2010);
    /* VirtualProtect: sets a guard on plain memory (old: no guard), takes one off without a touch (old: with guard) */
    old = 0; CHECK(VirtualProtect((void *)(g + 0x1000), 0x1000, PAGE_READONLY | PAGE_GUARD, &old)); CHECK_EQ(old, PAGE_READWRITE);
    veh_count = 0;
    CHECK(g[0x1004] == 7);
    CHECK_EQ(veh_count, 1);
    CHECK(VirtualQuery((void *)(g + 0x1000), &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READONLY);
    old = 0; CHECK(VirtualProtect((void *)g, 0x1000, PAGE_READWRITE, &old)); CHECK_EQ(old, PAGE_READWRITE | PAGE_GUARD);
    veh_count = 0; g[0] = 1; CHECK_EQ(veh_count, 0);
    /* PAGE_GUARD needs an access to guard */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS | PAGE_GUARD) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect((void *)g, 0x1000, PAGE_NOACCESS | PAGE_GUARD, &old) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect((void *)g, 0x1000, PAGE_READWRITE | PAGE_GUARD, NULL) && GetLastError() == ERROR_NOACCESS);
    CHECK(VirtualQuery((void *)g, &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE);   /* nothing changed */
    /* IsBadReadPtr touches the page under a handler: "bad", and the guard is used up (Windows' well-known trap) */
    CHECK(VirtualProtect((void *)g, 0x3000, PAGE_READWRITE | PAGE_GUARD, &old));
    veh_expect = 0x12345;   /* IsBadReadPtr's own handler takes the exception: a first-chance handler may see it, the program not */
    CHECK(IsBadReadPtr((void *)(g + 0x1000), 16));
    veh_expect = (LONG)STATUS_GUARD_PAGE_VIOLATION;
    CHECK(VirtualQuery((void *)(g + 0x1000), &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE); CHECK_EQ(mbi.RegionSize, 0x1000);
    CHECK(!IsBadReadPtr((void *)(g + 0x1000), 16));
    veh_count = 0; g[0x1000] = 3; CHECK_EQ(veh_count, 0);
    CHECK(VirtualQuery((void *)g, &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD);   /* the neighbours keep theirs */
    /* a system DLL's code writes into a guard page (msvcrt's memset): the data arrives, the guard is gone.
     * (Windows raises the exception inside msvcrt; Titania's builtin code just goes on: no count checked.) */
    {
        void *(__cdecl *crt_memset)(void *, int, size_t) = (void *)GetProcAddress(LoadLibraryA("msvcrt.dll"), "memset");
        CHECK(crt_memset != NULL);
        CHECK(VirtualQuery((void *)(g + 0x2000), &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD);
        if (crt_memset) crt_memset((void *)(g + 0x2000), 0x5A, 64);
        veh_count = 0;
        CHECK(g[0x2000] == 0x5A && g[0x203F] == 0x5A);
        CHECK_EQ(veh_count, 0);
        CHECK(VirtualQuery((void *)(g + 0x2000), &mbi, sizeof mbi)); CHECK_EQ(mbi.Protect, PAGE_READWRITE);
    }
    /* several threads touch one guard page at once: exactly one exception */
    CHECK(VirtualProtect((void *)g, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    veh_count = 0; race_go = 0;
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, race_thread, (void *)g, 0, NULL);
    Sleep(20); race_go = 1;
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK_EQ(veh_count, 1);
    /* a range of many pieces (every other page of 64 has lost its guard): one VirtualProtect covers them all.
     * Bug: the table kept the old attributes from the 22nd piece on. */
    {
        volatile BYTE *m = VirtualAlloc(NULL, 0x40000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD);
        CHECK(m != NULL);
        veh_count = 0;
        for (int i = 0; m && i < 64; i += 2) m[i * 0x1000] = 1;
        CHECK_EQ(veh_count, 32);
        CHECK(m && VirtualProtect((void *)m, 0x40000, PAGE_READONLY, &old)); CHECK_EQ(old, PAGE_READWRITE);
        CHECK(VirtualQuery((void *)m, &mbi, sizeof mbi)); CHECK_EQ(mbi.RegionSize, 0x40000); CHECK_EQ(mbi.Protect, PAGE_READONLY);
        veh_count = 0;
        CHECK(m && m[0x3F000] == 0 && m[0x1000] == 0 && m[0] == 1);
        CHECK_EQ(veh_count, 0);
        if (m) VirtualFree((void *)m, 0, MEM_RELEASE);
    }
    /* decommitted and committed again: no guard left behind */
    CHECK(VirtualProtect((void *)g, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    CHECK(VirtualFree((void *)g, 0x1000, MEM_DECOMMIT));
    CHECK(VirtualAlloc((void *)g, 0x1000, MEM_COMMIT, PAGE_READWRITE) == (void *)g);
    veh_count = 0; g[0] = 1; CHECK_EQ(veh_count, 0);
    CHECK(VirtualFree((void *)g, 0, MEM_RELEASE));
    RemoveVectoredExceptionHandler(veh);
}

/* ---- ranges: VirtualQuery's runs, operations that may not leave their allocation ---- */
static void test_ranges(void)
{
    MEMORY_BASIC_INFORMATION mbi; DWORD old;
    BYTE *a = VirtualAlloc(NULL, 0x40000, MEM_RESERVE, PAGE_READWRITE);   /* room for two neighbours, with a free 64 KiB in front */
    CHECK(a != NULL && VirtualFree(a, 0, MEM_RELEASE));
    a = VirtualAlloc(a + 0x10000, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(a != NULL);
    BYTE *b = VirtualAlloc(a + 0x20000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* the neighbour */
    CHECK(b == a + 0x20000);
    if (!a || !b) return;
    memset(b, 0xB7, 0x10000);
    /* a commit takes the pages its range touches */
    CHECK(VirtualAlloc(a + 0x1FFF, 2, MEM_COMMIT, PAGE_READWRITE) == a + 0x1000);
    a[0x1000] = 1; a[0x2FFF] = 2;
    CHECK(VirtualAlloc(a + 0x1F800, 0x800, MEM_COMMIT, PAGE_READWRITE) == a + 0x1F000);   /* inside the last page: that page, not one more */
    CHECK(VirtualFree(a + 0x1F000, 0x1000, MEM_DECOMMIT));
    /* VirtualQuery: from the page asked about to the end of the run */
    CHECK(VirtualQuery(a + 0x2800, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.BaseAddress == a + 0x2000 && mbi.AllocationBase == a && mbi.RegionSize == 0x1000 && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE && mbi.Type == MEM_PRIVATE);
    CHECK(VirtualQuery(a + 0x800, &mbi, sizeof mbi) && mbi.BaseAddress == a && mbi.RegionSize == 0x1000 && mbi.State == MEM_RESERVE && mbi.Protect == 0);
    CHECK(VirtualQuery(a + 0x5000, &mbi, sizeof mbi) && mbi.BaseAddress == a + 0x5000 && mbi.RegionSize == 0x1B000 && mbi.State == MEM_RESERVE);   /* ends with the allocation */
    SetLastError(0xdeadbeef);
    CHECK(VirtualQuery(a, &mbi, sizeof mbi - 1) == 0 && GetLastError() == ERROR_BAD_LENGTH);
    /* a protection change splits a run, changing it back joins it */
    CHECK(VirtualAlloc(a, 0x8000, MEM_COMMIT, PAGE_READWRITE) == a);
    CHECK(a[0x1000] == 1 && a[0x2FFF] == 2);   /* committing committed pages keeps them */
    CHECK(VirtualProtect(a + 0x3000, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualQuery(a, &mbi, sizeof mbi) && mbi.RegionSize == 0x3000);
    CHECK(VirtualQuery(a + 0x3000, &mbi, sizeof mbi) && mbi.RegionSize == 0x1000 && mbi.Protect == PAGE_READONLY);
    CHECK(VirtualProtect(a + 0x3000, 0x1000, PAGE_READWRITE, &old) && old == PAGE_READONLY);
    CHECK(VirtualQuery(a + 0x1000, &mbi, sizeof mbi) && mbi.BaseAddress == a + 0x1000 && mbi.RegionSize == 0x7000);
    /* VirtualProtect: committed pages of one allocation only */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect(a + 0x7000, 0x2000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_ADDRESS);   /* runs into reserved pages */
    CHECK(VirtualQuery(a + 0x7000, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualAlloc(a + 0x1F000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + 0x1F000);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect(a + 0x1F000, 0x2000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_ADDRESS);  /* into the next allocation */
    CHECK(VirtualQuery(b, &mbi, sizeof mbi) && mbi.Protect == PAGE_READWRITE && mbi.AllocationBase == b);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect(a - 0x10000 + 0xF000, 0x2000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_ADDRESS);   /* starts in free memory */
    /* a commit may not leave the reservation */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(a + 0x1E000, 0x3000, MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);
    /* nor a decommit. Bug: it replaced the pages of whatever followed (here: the neighbour's data). */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualFree(a + 0x1F000, 0x2000, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(b[0] == 0xB7 && b[0xFFF] == 0xB7);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualFree(a + 0x1000, 0, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_ADDRESS);   /* size 0: only from the base */
    CHECK(a[0x1000] == 1);
    CHECK(VirtualFree(a, 0, MEM_DECOMMIT));                                                         /* ... and then all of it */
    CHECK(VirtualQuery(a, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE && mbi.RegionSize == 0x20000);
    CHECK(b[0] == 0xB7);
    CHECK(VirtualFree(a, 0, MEM_RELEASE)); CHECK(VirtualFree(b, 0, MEM_RELEASE));
}

/* ---- PAGE_GUARD on memory that is not VirtualAlloc's: a block of the heap ----
 * Bug (regression of the guard-page work): the page lost all access for good: the first touch was an access
 * violation, and so was every later one (and free/realloc of the neighbours died in the heap's own code). */
static void test_host_guard(void)
{
    DWORD old;
    void *veh = AddVectoredExceptionHandler(1, guard_veh);
    veh_expect = (LONG)STATUS_GUARD_PAGE_VIOLATION;
    BYTE *blk = HeapAlloc(GetProcessHeap(), 0, 0x4000);
    CHECK(blk != NULL);
    if (!blk) return;
    memset(blk, 0x33, 0x4000);
    volatile BYTE *pg = (volatile BYTE *)(((ULONG_PTR)blk + 0x1FFF) & ~(ULONG_PTR)0xFFF);   /* a whole page inside the block */
    /* the first touch: one STATUS_GUARD_PAGE_VIOLATION (write, the address); then plain memory, contents intact */
    old = 0; CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old)); CHECK_EQ(old, PAGE_READWRITE);
    {   /* VirtualQuery: that page, committed, guarded (bug: PAGE_NOACCESS); the page before it ends there */
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery((void *)pg, &mbi, sizeof mbi) == sizeof mbi);
        CHECK(mbi.BaseAddress == (void *)pg); CHECK_EQ(mbi.RegionSize, 0x1000); CHECK_EQ(mbi.State, MEM_COMMIT); CHECK_EQ(mbi.Protect, PAGE_READWRITE | PAGE_GUARD);
        CHECK(VirtualQuery((void *)(pg - 0x1000), &mbi, sizeof mbi) == sizeof mbi);
        CHECK(mbi.BaseAddress == (void *)(pg - 0x1000)); CHECK_EQ(mbi.RegionSize, 0x1000); CHECK_EQ(mbi.Protect, PAGE_READWRITE);
    }
    veh_count = 0; veh_code = 0;
    pg[4] = 7;
    CHECK_EQ(veh_count, 1); CHECK_EQ((DWORD)veh_code, STATUS_GUARD_PAGE_VIOLATION); CHECK_EQ(veh_info0, 1); CHECK_EQ(veh_info1, (ULONG_PTR)pg + 4);
    CHECK(pg[4] == 7 && pg[5] == 0x33 && pg[0xFFF] == 0x33);
    pg[0x800] = 9;
    CHECK_EQ(veh_count, 1);
    /* a read: ExceptionInformation[0] = 0; the old protection of a guarded page shows the guard */
    CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old)); CHECK_EQ(old, PAGE_READWRITE);
    old = 0; CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old)); CHECK_EQ(old, PAGE_READWRITE | PAGE_GUARD);
    veh_count = 0;
    CHECK(pg[0x800] == 9);
    CHECK_EQ(veh_count, 1); CHECK_EQ(veh_info0, 0); CHECK_EQ(veh_info1, (ULONG_PTR)pg + 0x800);
    /* taken off without a touch: no exception */
    CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    old = 0; CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE, &old)); CHECK_EQ(old, PAGE_READWRITE | PAGE_GUARD);
    veh_count = 0; pg[1] = 1; CHECK_EQ(veh_count, 0);
    /* two pages guarded, the first touched: the second keeps its guard (one page per touch) */
    {
        BYTE *big = HeapAlloc(GetProcessHeap(), 0, 0x6000);
        CHECK(big != NULL);
        if (big) {
            memset(big, 0x44, 0x6000);
            volatile BYTE *p2 = (volatile BYTE *)(((ULONG_PTR)big + 0x1FFF) & ~(ULONG_PTR)0xFFF);
            CHECK(VirtualProtect((void *)p2, 0x2000, PAGE_READWRITE | PAGE_GUARD, &old));
            veh_count = 0;
            CHECK(p2[0] == 0x44); CHECK_EQ(veh_count, 1);
            CHECK(p2[0x10] == 0x44); CHECK_EQ(veh_count, 1);
            CHECK(p2[0x1000] == 0x44); CHECK_EQ(veh_count, 2);
            CHECK(p2[0x1FFF] == 0x44); CHECK_EQ(veh_count, 2);
            /* a range that covers part of a guarded one takes only that part's guard away */
            CHECK(VirtualProtect((void *)p2, 0x3000, PAGE_READWRITE | PAGE_GUARD, &old));
            CHECK(VirtualProtect((void *)(p2 + 0x1000), 0x1000, PAGE_READWRITE, &old)); CHECK_EQ(old, PAGE_READWRITE | PAGE_GUARD);
            veh_count = 0;
            CHECK(p2[0x1800] == 0x44); CHECK_EQ(veh_count, 0);
            CHECK(p2[0x2800] == 0x44); CHECK_EQ(veh_count, 1);
            CHECK(p2[0x800] == 0x44); CHECK_EQ(veh_count, 2);
            CHECK(HeapFree(GetProcessHeap(), 0, big));
        }
    }
    /* PAGE_GUARD needs an access to guard; nothing changes */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualProtect((void *)pg, 0x1000, PAGE_NOACCESS | PAGE_GUARD, &old) && GetLastError() == ERROR_INVALID_PARAMETER);
    veh_count = 0; pg[2] = 2; CHECK_EQ(veh_count, 0);
    /* IsBadReadPtr uses the guard up and says "bad" once */
    CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    veh_expect = 0x12345;
    CHECK(IsBadReadPtr((void *)pg, 16));
    veh_expect = (LONG)STATUS_GUARD_PAGE_VIOLATION;
    CHECK(!IsBadReadPtr((void *)pg, 16));
    veh_count = 0; CHECK(pg[4] == 7); CHECK_EQ(veh_count, 0);
    /* the heap goes on working with the block and its neighbours (bug: the page stayed inaccessible) */
    CHECK(VirtualProtect((void *)pg, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old));
    veh_count = 0;
    blk = HeapReAlloc(GetProcessHeap(), 0, blk, 0x9000);   /* the copy runs in the heap's code: the guard is used up there */
    CHECK(blk != NULL);
    if (blk) { CHECK(blk[0] == 0x33 && blk[0x3FFF] == 0x33); CHECK(HeapFree(GetProcessHeap(), 0, blk)); }
    RemoveVectoredExceptionHandler(veh);
}

/* ---- a thread that ends leaves nothing without access on its stack ----
 * Bug: the zone at the end of the stack (below StackLimit, see the overflow test) stayed without access when the
 * thread ended; the host hands such a stack to its next thread, which then had 56 KiB less than it was told.
 * The same for a guard page the thread had put on its own stack. (Windows frees the stack: MEM_FREE.) */
static void *exit_stack_lo, *exit_stack_guarded;
static DWORD WINAPI exit_zone_thread(void *arg)
{
    (void)arg;
    DWORD old;
#ifdef _WIN64
    exit_stack_lo = *(void **)((BYTE *)NtCurrentTeb() + 0x1478);   /* DeallocationStack */
#else
    exit_stack_lo = *(void **)((BYTE *)NtCurrentTeb() + 0xE0C);
#endif
    {   /* the end of a live stack is reserved address space of the stack's allocation, not committed memory without
         * access (Windows: the part of a stack not yet committed) */
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof mbi);
        if (VirtualQuery((BYTE *)exit_stack_lo + 0x4000, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_RESERVE || mbi.AllocationBase != exit_stack_lo ||
            mbi.BaseAddress != (void *)((BYTE *)exit_stack_lo + 0x4000) || mbi.Protect != 0 || mbi.AllocationProtect != PAGE_READWRITE || mbi.Type != MEM_PRIVATE)
            { printf("FAIL: stack end: base %p alloc %p (stack %p) state %#lx protect %#lx/%#lx type %#lx\n", mbi.BaseAddress, mbi.AllocationBase, exit_stack_lo, mbi.State, mbi.Protect, mbi.AllocationProtect, mbi.Type); return 2; }
        /* and the stack above it is committed PAGE_READWRITE of the same allocation, up to the stack's base */
        if (!VirtualQuery(&mbi, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE || mbi.AllocationBase != exit_stack_lo ||
            (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize != ((ULONG_PTR *)NtCurrentTeb())[1])
            { printf("FAIL: stack: base %p size %#Ix alloc %p state %#lx protect %#lx\n", mbi.BaseAddress, mbi.RegionSize, mbi.AllocationBase, mbi.State, mbi.Protect); return 3; }
    }
    volatile char *room = alloca(0x6000);   /* committed stack below this frame */
    room[0] = 1; room[0x5FFF] = 1;
    exit_stack_guarded = (void *)(((ULONG_PTR)room + 0x1FFF) & ~(ULONG_PTR)0xFFF);
    return VirtualProtect(exit_stack_guarded, 0x1000, PAGE_READWRITE | PAGE_GUARD, &old) ? 1 : 0;
}
static void test_thread_exit_stack(void)
{
    MEMORY_BASIC_INFORMATION mbi;
    HANDLE th = CreateThread(NULL, 0, exit_zone_thread, NULL, 0, NULL);
    CHECK(th != NULL);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    DWORD code = 0; CHECK(GetExitCodeThread(th, &code)); CHECK_EQ(code, 1);
    CloseHandle(th);
    CHECK(exit_stack_lo != NULL);
    /* the last 64 KiB of the stack and the guarded page: free, or plain memory again */
    for (ULONG_PTR off = 0x2000; exit_stack_lo && off < 0x10000; off += 0x1000) {
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery((BYTE *)exit_stack_lo + off, &mbi, sizeof mbi));
        if (!(mbi.State == MEM_FREE || mbi.Protect == PAGE_READWRITE)) { printf("FAIL line %d: stack end +%#Ix after the thread ended: state %#lx protect %#lx\n", __LINE__, off, mbi.State, mbi.Protect); fails++; break; }
    }
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(exit_stack_guarded, &mbi, sizeof mbi));
    CHECK(mbi.State == MEM_FREE || mbi.Protect == PAGE_READWRITE);
}

/* ---- the end of a stack: STATUS_STACK_OVERFLOW, once, with room to handle it; _resetstkoflw re-arms ----
 * Bug: a thread that ran off its stack killed the process with the host's SIGSEGV (no exception at all). */
static volatile LONG overflows;
static volatile DWORD probe_av_code;
static CONTEXT recover_ctx;
static volatile ULONG_PTR deepest;
static void overflow_phase(void);
static void after_guard_read(void);
static LONG CALLBACK overflow_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && !probe_av_code) {
        probe_av_code = ep->ExceptionRecord->ExceptionCode;
#ifdef _WIN64
        ep->ContextRecord->Rsp = recover_ctx.Rsp; ep->ContextRecord->Rip = (ULONG_PTR)after_guard_read;
#else
        ep->ContextRecord->Esp = recover_ctx.Esp; ep->ContextRecord->Eip = (ULONG_PTR)after_guard_read;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ep->ExceptionRecord->ExceptionCode != STATUS_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&overflows);
    ULONG_PTR *tib = (ULONG_PTR *)NtCurrentTeb();
    /* the fault lies inside the stack's reservation, at or below StackLimit */
    ULONG_PTR addr = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    ULONG_PTR lo = *(ULONG_PTR *)((BYTE *)tib + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));   /* TEB DeallocationStack */
    if (!(addr < tib[1] && addr >= lo)) { printf("FAIL: overflow address %#Ix outside the stack (%#Ix-%#Ix)\n", addr, lo, tib[1]); ExitProcess(3); }
    /* back to the top of the thread's stack */
#ifdef _WIN64
    ep->ContextRecord->Rsp = recover_ctx.Rsp; ep->ContextRecord->Rip = (ULONG_PTR)overflow_phase;
#else
    ep->ContextRecord->Esp = recover_ctx.Esp; ep->ContextRecord->Eip = (ULONG_PTR)overflow_phase;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static __attribute__((noinline)) int recurse(volatile int n)
{
    volatile char pad[512];
    pad[0] = (char)n; deepest = (ULONG_PTR)&pad[0];
    return recurse(n + 1) + pad[0];
}
/* The same with an API call at each level, the way a recursive parser or a directory walk overflows: the
 * system's code is what reaches the end of the stack first (its frames are the deepest).
 * Bug: no exception at all then: the process died with the host's SIGSEGV. */
static __attribute__((noinline)) int recurse_api(volatile int n)
{
    SYSTEMTIME st; char buf[32];
    GetLocalTime(&st);
    wsprintfA(buf, "%d", n);
    deepest = (ULONG_PTR)&st;
    return recurse_api(n + 1) + buf[0];
}
static int (*recurse_fn)(volatile int) = recurse;
static void overflow_phase(void)
{
    if (overflows == 1) {
        if (_resetstkoflw() != 1) { printf("FAIL: _resetstkoflw\n"); ExitProcess(4); }
        recurse_fn(0);   /* again: the guard is back */
    }
    if (overflows == 2) { printf("OVERFLOW OK\n"); fflush(stdout); ExitProcess(42); }
    ExitProcess(5);
}
static void after_guard_read(void)
{
    if (probe_av_code != STATUS_ACCESS_VIOLATION || overflows != 0) {
        printf("FAIL: stack_guard data read got code=%#lx overflows=%ld\n", probe_av_code, overflows);
        ExitProcess(7);
    }
    recurse_fn(0);
    ExitProcess(8);
}
static DWORD WINAPI overflow_thread(void *arg)
{
    (void)arg;
    RtlCaptureContext(&recover_ctx);
#ifdef _WIN64
    recover_ctx.Rsp = (recover_ctx.Rsp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Rsp -= 8;
#else
    recover_ctx.Esp = (recover_ctx.Esp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Esp -= 4;
#endif
    /* Arbitrary data read of the stack's reserved part, below its guard pages, while SP is high must raise
     * STATUS_ACCESS_VIOLATION (not STATUS_STACK_OVERFLOW) and leave the stack overflow guard armed for recurse_fn below.
     * The guard: three pages on x64, two on x86 (Windows 11 26100: q1440.place.*.thread_CreateThread). */
    ULONG_PTR limit = ((ULONG_PTR *)NtCurrentTeb())[2];
    const SIZE_T guard = sizeof(void *) == 8 ? 0x3000 : 0x2000;
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    if (!VirtualQuery((void *)(limit - guard), &mbi, sizeof mbi) || (ULONG_PTR)mbi.BaseAddress != limit - guard || mbi.RegionSize != guard ||
        mbi.State != MEM_COMMIT || mbi.Protect != (PAGE_READWRITE | PAGE_GUARD)) {
        printf("FAIL: guard pages: base %p size %#lx state %#lx protect %#lx, StackLimit %#lx\n", mbi.BaseAddress, (ULONG)mbi.RegionSize, mbi.State, mbi.Protect, (ULONG)limit);
        ExitProcess(10);
    }
    volatile BYTE *probe = (volatile BYTE *)(limit - guard - 0x1000);
    (void)*probe;
    printf("FAIL: reading stack_guard at %p did not fault\n", (const void *)probe);
    ExitProcess(9);
    return 0;
}
static int overflow_child(int api)
{
    if (api) recurse_fn = recurse_api;
    AddVectoredExceptionHandler(1, overflow_veh);
    HANDLE th = CreateThread(NULL, 0, overflow_thread, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    return 6;
}
/* ---- a thread whose stack pointer is right above the end of its stack is suspended ----
 * Bug: the runtime stopped a thread by a signal whose frame went onto the thread's own stack; with less room
 * than that frame left above the end (the zone below StackLimit) the delivery itself faulted: the program got
 * an access violation it never caused and SuspendThread never returned. */
static volatile LONG near_ready, near_stop;
static volatile ULONG_PTR near_sp, near_limit;
static DWORD WINAPI near_thread(void *arg)
{
    (void)arg;
    ULONG_PTR limit = ((ULONG_PTR *)NtCurrentTeb())[2];   /* NT_TIB.StackLimit */
    volatile char here = 0;
    SIZE_T room = (ULONG_PTR)&here - limit;
    if (room < 0x2000) return 7;
    volatile char *p = alloca(room - 0x180);   /* the stack pointer ends up some 200 bytes above StackLimit */
    p[0] = here;
    near_limit = limit; near_sp = (ULONG_PTR)p;
    near_ready = 1;
    while (!near_stop) YieldProcessor();   /* no call: the stack pointer stays there */
    return 43;
}
static int nearzone_child(void)
{
    HANDLE th = CreateThread(NULL, 0x4000, near_thread, NULL, 0, NULL);
    for (int i = 0; i < 5000 && !near_ready; i++) Sleep(1);
    if (!near_ready || near_sp - near_limit > 0x200) { printf("FAIL: nearzone setup (sp %#Ix limit %#Ix)\n", (ULONG_PTR)near_sp, (ULONG_PTR)near_limit); return 8; }
    for (int i = 0; i < 20; i++) {
        CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_CONTROL;
        if (SuspendThread(th) == (DWORD)-1) { printf("FAIL: SuspendThread %lu\n", GetLastError()); return 9; }
        if (!GetThreadContext(th, &c)) { printf("FAIL: GetThreadContext %lu\n", GetLastError()); return 10; }
#ifdef _WIN64
        ULONG_PTR sp = c.Rsp;
#else
        ULONG_PTR sp = c.Esp;
#endif
        if (sp < near_limit || sp > near_limit + 0x200) { printf("FAIL: suspended at sp %#Ix, StackLimit %#Ix\n", sp, (ULONG_PTR)near_limit); return 11; }
        if (ResumeThread(th) != 1) { printf("FAIL: ResumeThread\n"); return 12; }
        Sleep(1);
    }
    near_stop = 1;
    if (WaitForSingleObject(th, 10000) != WAIT_OBJECT_0) return 13;
    DWORD code = 0; GetExitCodeThread(th, &code);
    return (int)code;
}
static void run_child(const char *self, const char *mode, DWORD expect, int line)
{
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, mode);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("FAIL line %d: CreateProcess %s\n", line, mode); fails++; return; }
    CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    if (code != expect) { printf("FAIL line %d: child \"%s\" ended with %#lx, expected %lu\n", line, mode, code, expect); fails++; }
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
/* ---- normal AV when SP is ~512 bytes above StackLimit so fault_frame straddles stack_guard_end ---- */
static void near_av_recovered(void)
{
    if (probe_av_code != STATUS_ACCESS_VIOLATION) { printf("FAIL: near_av code=%#lx\n", probe_av_code); ExitProcess(14); }
    ExitProcess(44);
}
static LONG CALLBACK near_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    probe_av_code = ep->ExceptionRecord->ExceptionCode;
#ifdef _WIN64
    ep->ContextRecord->Rsp = recover_ctx.Rsp; ep->ContextRecord->Rip = (ULONG_PTR)near_av_recovered;
#else
    ep->ContextRecord->Esp = recover_ctx.Esp; ep->ContextRecord->Eip = (ULONG_PTR)near_av_recovered;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI near_av_thread(void *arg)
{
    (void)arg;
    RtlCaptureContext(&recover_ctx);
#ifdef _WIN64
    recover_ctx.Rsp = (recover_ctx.Rsp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Rsp -= 8;
#else
    recover_ctx.Esp = (recover_ctx.Esp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Esp -= 4;
#endif
    ULONG_PTR limit = ((ULONG_PTR *)NtCurrentTeb())[2];
    volatile char here = 0;
    SIZE_T room = (ULONG_PTR)&here - limit;
    if (room < 0x2000) ExitProcess(15);
    volatile char *p = alloca(room - 0x200);
    p[0] = here;
    volatile BYTE *bad = (volatile BYTE *)(ULONG_PTR)0x10;
    (void)*bad;
    ExitProcess(16);
    return 0;
}
static int near_av_child(void)
{
    AddVectoredExceptionHandler(1, near_av_veh);
    HANDLE th = CreateThread(NULL, 0x4000, near_av_thread, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    return 17;
}
/* ---- a data read in the reserved part of a fiber's stack raises AV and leaves the guard pages armed for the real overflow ---- */
static volatile LONG fiber_reserved_read;   /* the read below the guard pages has begun */
static void fiber_after_overflow(void) { ExitProcess(overflows == 1 ? 45 : 18); }
static void fiber_after_read(void)
{
    if (probe_av_code != STATUS_ACCESS_VIOLATION || overflows != 0 || !fiber_reserved_read) {
        printf("FAIL: fiber %s read got code=%#lx overflows=%ld\n", fiber_reserved_read ? "reserved" : "guard page", probe_av_code, overflows);
        ExitProcess(19);
    }
    recurse(0);
    ExitProcess(20);
}
static LONG CALLBACK fiber_guard_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_ACCESS_VIOLATION && !probe_av_code) {
        probe_av_code = code;
#ifdef _WIN64
        ep->ContextRecord->Rsp = recover_ctx.Rsp; ep->ContextRecord->Rip = (ULONG_PTR)fiber_after_read;
#else
        ep->ContextRecord->Esp = recover_ctx.Esp; ep->ContextRecord->Eip = (ULONG_PTR)fiber_after_read;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_STACK_OVERFLOW) {
        InterlockedIncrement(&overflows);
#ifdef _WIN64
        ep->ContextRecord->Rsp = recover_ctx.Rsp; ep->ContextRecord->Rip = (ULONG_PTR)fiber_after_overflow;
#else
        ep->ContextRecord->Esp = recover_ctx.Esp; ep->ContextRecord->Eip = (ULONG_PTR)fiber_after_overflow;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void CALLBACK fiber_guard_proc(void *arg)
{
    (void)arg;
    RtlCaptureContext(&recover_ctx);
#ifdef _WIN64
    recover_ctx.Rsp = (recover_ctx.Rsp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Rsp -= 8;
#else
    recover_ctx.Esp = (recover_ctx.Esp - 0x1000) & ~(ULONG_PTR)15; recover_ctx.Esp -= 4;
#endif
    ULONG_PTR limit = ((ULONG_PTR *)NtCurrentTeb())[2];
    /* a guard page of the stack: it grows to there and nobody is asked (recorded: sweep441 x64 and x86 q1440.fiber.*.read_StackLimit-2000) */
    volatile BYTE *probe = (volatile BYTE *)(limit - 0x2000);
    (void)*probe;
    if (probe_av_code || overflows || ((ULONG_PTR *)NtCurrentTeb())[2] != limit - 0x2000) {
        printf("FAIL: a guard page of a fiber: code=%#lx overflows=%ld StackLimit=%p, not %p\n", probe_av_code, overflows, (void *)((ULONG_PTR *)NtCurrentTeb())[2], (const void *)probe);
        ExitProcess(25);
    }
    fiber_reserved_read = 1;
    probe = (volatile BYTE *)(limit - 0x8000);   /* below the guard pages: only reserved */
    (void)*probe;
    printf("FAIL: reading the reserved part of a fiber's stack at %p did not fault\n", (const void *)probe);
    ExitProcess(21);
}
static int fiber_guard_child(void)
{
    AddVectoredExceptionHandler(1, fiber_guard_veh);
    if (!ConvertThreadToFiber(NULL)) return 22;
    void *f = CreateFiber(0x100000, fiber_guard_proc, NULL);
    if (!f) return 23;
    SwitchToFiber(f);
    return 24;
}
static void test_stack_overflow(const char *self)
{
    run_child(self, "overflow", 42, __LINE__);
    run_child(self, "overflow_api", 42, __LINE__);
    run_child(self, "nearzone", 43, __LINE__);
    run_child(self, "near_av", 44, __LINE__);
    run_child(self, "fiber_guard", 45, __LINE__);
}

/* ---- vm.exe compat: the process starts and works whatever the kernel's mmap layout ----
 * Bug: under the kernel's bottom-up layout (setarch -L, vm.legacy_va_layout=1) the 64-bit runtime died at
 * startup with SIGSEGV: nothing the kernel placed itself fitted anywhere. It now runs in the legacy layout. */
static DWORD WINAPI compat_thread(void *arg) { volatile char big[0x8000]; big[0] = 1; big[sizeof big - 1] = 2; return (DWORD)(ULONG_PTR)arg + big[0] + big[sizeof big - 1]; }
static int compat_main(void)
{
    BYTE *a = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(a != NULL);
    if (a) { a[0] = 1; a[0x1FFFF] = 2; CHECK(a[0] + a[0x1FFFF] == 3); }
    void *h[64];
    for (int i = 0; i < 64; i++) { h[i] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x40000); CHECK(h[i] != NULL); if (h[i]) ((BYTE *)h[i])[0x3FFFF] = 1; }
    for (int i = 0; i < 64; i++) HeapFree(GetProcessHeap(), 0, h[i]);
    HANDLE th = CreateThread(NULL, 0, compat_thread, (void *)(ULONG_PTR)40, 0, NULL);
    CHECK(th != NULL);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    DWORD code = 0; GetExitCodeThread(th, &code); CHECK_EQ(code, 43);
    CloseHandle(th);
    CHECK(LoadLibraryA("user32.dll") != NULL);
    const char *layout = "32-bit";
#ifdef _WIN64
    layout = (ULONG_PTR)a < LOW_LIMIT ? "low" : "legacy";
#endif
    if (a) CHECK(VirtualFree(a, 0, MEM_RELEASE));
    if (fails) printf("VM COMPAT FAILED (%d)\n", fails); else printf("VM COMPAT OK %s\n", layout);
    return fails != 0;
}

/* ---- vm.exe remapfail, with TITANIA_VM_TEST=remapfail: the runtime cannot map a released range afresh (what
 * happens at the kernel's limit on the number of mappings, vm.max_map_count) ----
 * Bug: the failure was ignored and the range went back to the free address space as it was: the next VirtualAlloc
 * there returned the old contents instead of zeroes, and released memory stayed readable. */
static int remapfail_main(void)
{
    BYTE *a = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(a != NULL);
    if (!a) return 1;
    memset(a, 0xA5, 0x10000);
    CHECK(VirtualFree(a, 0, MEM_RELEASE));
    CHECK(IsBadReadPtr(a, 1));   /* released: no access */
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *r = VirtualAlloc(a, 0x10000, MEM_RESERVE, PAGE_READWRITE);   /* the same range again, reserved only: no access either */
    if (r) { CHECK(IsBadReadPtr(r, 1)); CHECK(VirtualQuery(r, &mbi, sizeof mbi) && mbi.State == MEM_RESERVE); CHECK(VirtualFree(r, 0, MEM_RELEASE)); }
    /* whatever address comes next: committed memory is zero */
    for (int round = 0; round < 200; round++) {
        BYTE *b = VirtualAlloc(round & 1 ? a : NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!b && (round & 1)) continue;   /* the range may be out of use for good: allowed */
        CHECK(b != NULL);
        if (!b) break;
        int dirty = 0;
        for (int i = 0; i < 0x10000; i += 0x400) dirty |= b[i];
        if (dirty) { printf("FAIL line %d: fresh memory at %p is not zero (round %d)\n", __LINE__, b, round); fails++; break; }
        memset(b, 0x5A, 0x10000);
        CHECK(VirtualFree(b, 0, MEM_RELEASE));
        CHECK(IsBadReadPtr(b, 1));
    }
    /* a view: its range is not anonymous memory, the runtime gives it up; views go on working */
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    CHECK(m != NULL);
    for (int round = 0; m && round < 8; round++) {
        BYTE *v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v != NULL);
        if (!v) break;
        CHECK(v[0] == (round ? 0x77 : 0));
        v[0] = 0x77;
        CHECK(UnmapViewOfFile(v));
        CHECK(IsBadReadPtr(v, 1));
    }
    if (m) CloseHandle(m);
    printf(fails ? "VM REMAPFAIL FAILED (%d)\n" : "VM REMAPFAIL OK\n", fails);
    return fails != 0;
}

/* ---- images: MEM_IMAGE regions, the file behind an address, NtQueryVirtualMemory's classes ---- */
static NTSTATUS (WINAPI *pNtQueryVirtualMemory)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
static int data_var = 5; static const int rdata_var = 7;
static int ends_with(const WCHAR *s, int len, const char *tail)
{
    int n = (int)strlen(tail);
    if (len < n) return 0;
    for (int i = 0; i < n; i++) { WCHAR c = s[len - n + i]; if (c >= 'A' && c <= 'Z') c += 32; if (c != (WCHAR)tail[i]) return 0; }
    return 1;
}
/* MemoryRegionInformation (3) of a view, in Windows 10 20H1's layout (0x30 on x64; PartitionId and NodePreference 0) and
 * 1607's (0x20): a paging-file section is MappedPageFile, a file's MappedDataFile (bug: MappedDataFile for both) */
static void mri_mapped(BYTE *view, ULONG type, SIZE_T size)
{
    struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } mri;
    SIZE_T ret = 0, old = offsetof(__typeof__(mri), PartitionId);
    memset(&mri, 0xCC, sizeof mri);
    CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), view, 3, &mri, sizeof mri, &ret), 0);
    CHECK_EQ(ret, sizeof mri); CHECK_EQ(sizeof mri, sizeof(void *) == 8 ? 0x30 : 0x1C);
    CHECK(mri.AllocationBase == view && mri.RegionType == 0 && mri.RegionSize == size && mri.CommitSize == 0);
    CHECK(!mri.PartitionId && !mri.NodePreference);
#ifdef _WIN64   /* x64 fills the whole fields that fit, from RegionSize on; WoW64 wants the whole structure (Win11 26100) */
    memset(&mri, 0xCC, sizeof mri); ret = 0;
    CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), view, 3, &mri, old, &ret), 0);
    CHECK_EQ(ret, old); CHECK(mri.RegionType == 0 && mri.PartitionId == (ULONG_PTR)0xCCCCCCCCCCCCCCCCull);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), view, 3, &mri, offsetof(__typeof__(mri), CommitSize) - 1, &ret), 0xC0000004);
#else
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), view, 3, &mri, old, &ret), 0xC0000004);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), view, 3, &mri, sizeof mri - 1, &ret), 0xC0000004);
#endif
    (void)type;
}
static void test_image(void)
{
    MEMORY_BASIC_INFORMATION mbi; SIZE_T ret;
    BYTE *exe = (BYTE *)GetModuleHandleW(NULL);
    /* the program's image: every section is MEM_IMAGE of one allocation, with its own protection */
    CHECK(VirtualQuery(exe, &mbi, sizeof mbi) == sizeof mbi);
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == exe && mbi.BaseAddress == exe && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY);
    CHECK_EQ(mbi.AllocationProtect, PAGE_EXECUTE_WRITECOPY);
    CHECK(VirtualQuery((void *)test_image, &mbi, sizeof mbi));
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == exe && mbi.Protect == PAGE_EXECUTE_READ && mbi.AllocationProtect == PAGE_EXECUTE_WRITECOPY);
    CHECK(mbi.BaseAddress == (void *)((ULONG_PTR)test_image & ~(ULONG_PTR)0xFFF));
    data_var++;
    CHECK(VirtualQuery(&data_var, &mbi, sizeof mbi));
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == exe && mbi.Protect == PAGE_READWRITE);
    CHECK(VirtualQuery(&rdata_var, &mbi, sizeof mbi));
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == exe && mbi.Protect == PAGE_READONLY);
    /* an image is not VirtualFree's to release */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualFree(exe, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a system DLL: its handle is the base of an image on a 64 KiB boundary; its code lies in an image */
    BYTE *k32 = (BYTE *)GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL && !((ULONG_PTR)k32 & 0xFFFF));
    CHECK(VirtualQuery(k32, &mbi, sizeof mbi));
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == k32 && mbi.State == MEM_COMMIT); CHECK_EQ(mbi.AllocationProtect, PAGE_EXECUTE_WRITECOPY);
    CHECK(k32[0] == 'M' && k32[1] == 'Z');
    void *fn = (void *)GetProcAddress((HMODULE)k32, "Sleep");
    CHECK(fn != NULL && VirtualQuery(fn, &mbi, sizeof mbi));
    CHECK(mbi.Type == MEM_IMAGE && mbi.State == MEM_COMMIT && mbi.AllocationBase != NULL && (mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_READWRITE));
    CHECK_EQ(mbi.AllocationProtect, PAGE_EXECUTE_WRITECOPY);

    /* MemoryMappedFilenameInformation (2): a UNICODE_STRING and the NT path */
    union { UNICODE_STRING us; BYTE raw[2048]; } name;
    memset(&name, 0xCC, sizeof name); ret = 0;
    CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), (void *)test_image, 2, &name, sizeof name, &ret), 0);
    CHECK(name.us.Buffer == (WCHAR *)(&name.us + 1) && name.us.Length && name.us.MaximumLength == name.us.Length + sizeof(WCHAR));
    CHECK(!memcmp(name.us.Buffer, L"\\Device\\", 16) && name.us.Buffer[name.us.Length / 2] == 0);
    CHECK(ends_with(name.us.Buffer, name.us.Length / 2, ".exe"));
    CHECK_EQ(ret, sizeof(UNICODE_STRING) + name.us.MaximumLength);
    SIZE_T need = ret; UNICODE_STRING tiny; memset(&tiny, 0xCC, sizeof tiny); ret = 0;
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), (void *)test_image, 2, &tiny, sizeof tiny, &ret), 0x80000005);   /* STATUS_BUFFER_OVERFLOW */
    CHECK_EQ(ret, need);
    ret = 0;
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), (void *)test_image, 2, &tiny, sizeof tiny - 1, &ret), 0xC0000004); /* STATUS_INFO_LENGTH_MISMATCH */
    CHECK_EQ(ret, need);
    ret = 0;
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), (void *)test_image, 2, NULL, 0, &ret), 0xC0000004);                /* two-call size probe: writes *ret */
    CHECK_EQ(ret, need);
    /* Builtin DLLs (ntdll, kernel32, kernelbase, user32) must resolve via MemoryMappedFilenameInformation & GetMappedFileNameW */
    {
        const char *builtins[] = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll" };
        LoadLibraryA("user32.dll");
        for (int bi = 0; bi < 4; bi++) {
            HMODULE bm = GetModuleHandleA(builtins[bi]);
            CHECK(bm != NULL);
            if (!bm) continue;
            memset(&name, 0xCC, sizeof name); ret = 0;
            CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), (void *)bm, 2, &name, sizeof name, &ret), 0);
            CHECK(!memcmp(name.us.Buffer, L"\\Device\\", 16) && ends_with(name.us.Buffer, name.us.Length / 2, builtins[bi]));
            WCHAR gm[1024]; DWORD gn = GetMappedFileNameW(GetCurrentProcess(), (void *)bm, gm, 1024);
            CHECK(gn == name.us.Length / 2u && !memcmp(gm, name.us.Buffer, gn * 2));
            SIZE_T bret = 0;
            CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), (void *)bm, 2, NULL, 0, &bret), 0xC0000004);
            CHECK_EQ(bret, ret);
        }
    }
    void *heap = HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), heap, 2, &name, sizeof name, &ret), 0xC0000141);                    /* private memory: STATUS_INVALID_ADDRESS */
    HeapFree(GetProcessHeap(), 0, heap);
    /* a view of a file, and one backed by the paging file */
    WCHAR tmp[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"vmt", 0, file);
    HANDLE fh = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD wr; char page[4096] = "view";
    CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, page, sizeof page, &wr, NULL));
    HANDLE map = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
    BYTE *view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    CHECK(view != NULL);
    if (view) {
        CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), view, 2, &name, sizeof name, &ret), 0);
        const WCHAR *base = wcsrchr(file, '\\');
        char tail[64]; int tn = 0; for (const WCHAR *c = base; c && *c && tn < 63; c++) tail[tn++] = (char)(*c >= 'A' && *c <= 'Z' ? *c + 32 : *c); tail[tn] = 0;
        CHECK(ends_with(name.us.Buffer, name.us.Length / 2, tail));
        WCHAR gm[1024]; DWORD gn = GetMappedFileNameW(GetCurrentProcess(), view, gm, 1024);
        CHECK(gn == name.us.Length / 2u && !memcmp(gm, name.us.Buffer, gn * 2));
        mri_mapped(view, 2 /* MappedDataFile */, 0x1000);
        UnmapViewOfFile(view);
    }
    CloseHandle(map); CloseHandle(fh);
    map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    view = MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(view != NULL);
    if (view) {
        CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), view, 2, &name, sizeof name, &ret), 0xC0000098);   /* STATUS_FILE_INVALID */
        WCHAR gm[64]; SetLastError(0xdeadbeef);
        CHECK(GetMappedFileNameW(GetCurrentProcess(), view, gm, 64) == 0 && GetLastError() == ERROR_FILE_INVALID);
        mri_mapped(view, 8 /* MappedPageFile */, 0x10000);
    }
    /* MemoryBasicInformation (0): lengths, classes */
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), exe, 0, &mbi, sizeof mbi - 1, &ret), 0xC0000004);
    ret = 0; CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), exe, 0, &mbi, sizeof mbi, &ret), 0); CHECK_EQ(ret, sizeof mbi);
    CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == exe);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), exe, 99, &mbi, sizeof mbi, &ret), 0xC0000003);     /* STATUS_INVALID_INFO_CLASS */
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), (void *)~(ULONG_PTR)0xFFFF, 0, &mbi, sizeof mbi, &ret), 0xC000000D);   /* beyond user space */
    /* MemoryRegionInformation (3): the allocation as a whole */
    struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } mri;
    BYTE *r = VirtualAlloc(NULL, 0x30000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(r && VirtualAlloc(r + 0x4000, 0x3000, MEM_COMMIT, PAGE_READWRITE));
    memset(&mri, 0xCC, sizeof mri); ret = 0;
    CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), r + 0x5000, 3, &mri, sizeof mri, &ret), 0);
    CHECK(mri.AllocationBase == r && mri.AllocationProtect == PAGE_READWRITE && mri.RegionType == 0);
    CHECK_EQ(mri.RegionSize, 0x30000); CHECK_EQ(mri.CommitSize, 0x3000); CHECK_EQ(ret, sizeof mri);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), r, 3, &mri, sizeof(void *) == 8 ? 0x17 : sizeof mri - 1, &ret), 0xC0000004);
    /* MemoryWorkingSetExInformation (4): a touched page is valid with its protection, a reserved one is not */
    struct { void *va; ULONG_PTR attrs; } ws[3] = { { r + 0x4000, 0 }, { r, 0 }, { view, 0 } };
    r[0x4000] = 1; if (view) view[0] = 1;
    CHECK_EQ(pNtQueryVirtualMemory(GetCurrentProcess(), NULL, 4, ws, sizeof ws, &ret), 0); CHECK_EQ(ret, sizeof ws);
    CHECK((ws[0].attrs & 1) && ((ws[0].attrs >> 4) & 0x7FF) == PAGE_READWRITE && !((ws[0].attrs >> 15) & 1));
    CHECK_EQ(ws[1].attrs, 0);
    if (view) CHECK((ws[2].attrs & 1) && ((ws[2].attrs >> 15) & 1) /* Shared */);
    CHECK_EQ((DWORD)pNtQueryVirtualMemory(GetCurrentProcess(), NULL, 4, ws, sizeof ws[0] - 1, &ret), 0xC0000004);
    VirtualFree(r, 0, MEM_RELEASE);
    if (view) UnmapViewOfFile(view);
    CloseHandle(map);
}

/* ---- VirtualQuery of host memory: what the runtime did not allocate (thread stacks, the heap's large blocks: glibc's
 * mmap, the runtime's own code), asked from the kernel. Bug: every such query parsed all of /proc/self/maps, milliseconds
 * each with the pools' thousands of mappings (a Unity game's collector walks its address space on every collection).
 * Run twice by run_tests.sh: PROCMAP_QUERY, and TITANIA_VM_TEST=mapsparse (the parse of older kernels). ---- */
static void *hq_stack_lo; static volatile LONG hq_ok;
static DWORD WINAPI hq_thread(void *arg)
{
    MEMORY_BASIC_INFORMATION mbi; volatile char local[64]; local[0] = 1;
    BYTE *top = (BYTE *)((NT_TIB *)NtCurrentTeb())->StackBase;
    BYTE *dealloc = *(BYTE **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));   /* TEB DeallocationStack */
    hq_stack_lo = dealloc;
    hq_ok = VirtualQuery((void *)local, &mbi, sizeof mbi) == sizeof mbi && mbi.BaseAddress == (void *)((ULONG_PTR)local & ~(ULONG_PTR)0xFFF) &&
            mbi.AllocationBase == dealloc && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE && mbi.Type == MEM_PRIVATE &&
            (BYTE *)mbi.BaseAddress + mbi.RegionSize == top;   /* to the end of the stack, never past it */
    /* exactly StackBase, the first byte past the stack: whatever lies there, never the stack's region */
    if (VirtualQuery(top, &mbi, sizeof mbi) == sizeof mbi && (mbi.BaseAddress != (void *)top || (mbi.State != MEM_FREE && mbi.AllocationBase == dealloc)))
        hq_ok = 0;
    /* VirtualProtect of a page of the running stack: the old protection is the stack's, read from the host */
    DWORD old = 0;
    BYTE *pg = (BYTE *)((ULONG_PTR)local & ~(ULONG_PTR)0xFFF);
    if (!VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old) || old != PAGE_READWRITE) hq_ok = 0;
    return 0;
}
/* ---- placed allocations (address requirements): the free gap is searched among the host's mappings. Bug: every
 * search read and parsed all of /proc/self/maps (32-bit, and views with limits). Run with PROCMAP_QUERY and with the
 * parse (run_tests.sh). ---- */
typedef struct { DWORD64 Type; union { DWORD64 ULong64; void *Pointer; SIZE_T Size; HANDLE Handle; DWORD ULong; }; } PG_EXTP;
typedef struct { void *Lowest, *Highest; SIZE_T Alignment; } PG_AREQ;
static void test_placed_gap(void)
{
    void *(WINAPI *pVA2)(HANDLE, void *, SIZE_T, ULONG, ULONG, PG_EXTP *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "VirtualAlloc2");
    CHECK(pVA2 != NULL);
    if (!pVA2) return;
    PG_AREQ r = { (void *)0x10000, (void *)0x3FFFFFFF, 0 }; PG_EXTP e; e.Type = 1; e.Pointer = &r;
    MEMORY_BASIC_INFORMATION mbi;
    /* low memory holds the program's image and the host's mappings: each block lands in a gap between them, inside
     * the limits, as an allocation of its own */
    enum { N = 48 }; BYTE *p[N];
    for (int i = 0; i < N; i++) {
        p[i] = pVA2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &e, 1);
        CHECK(p[i] && !((ULONG_PTR)p[i] & 0xFFFF) && (ULONG_PTR)p[i] + 0xFFFF <= 0x3FFFFFFF);
        if (p[i]) { CHECK(VirtualQuery(p[i], &mbi, sizeof mbi) && mbi.AllocationBase == p[i] && mbi.Type == MEM_PRIVATE && mbi.State == MEM_COMMIT); *(int *)p[i] = i; }
    }
    for (int i = 0; i < N; i += 2) if (p[i]) { CHECK(VirtualFree(p[i], 0, MEM_RELEASE)); p[i] = NULL; }
    /* 128 KiB do not fit the 64 KiB holes left between the blocks: placed past them, overlapping none */
    for (int i = 0; i < 8; i++) {
        BYTE *q = pVA2(GetCurrentProcess(), NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE, &e, 1);
        CHECK(q && (ULONG_PTR)q + 0x1FFFF <= 0x3FFFFFFF);
        for (int k = 1; q && k < N; k += 2) CHECK(!p[k] || p[k] + 0x10000 <= q || p[k] >= q + 0x20000);
        if (q) { CHECK(VirtualQuery(q + 0x10000, &mbi, sizeof mbi) && mbi.AllocationBase == q && mbi.State == MEM_RESERVE); CHECK(VirtualFree(q, 0, MEM_RELEASE)); }
    }
    /* the top of a window, MEM_TOP_DOWN: the highest place below it */
    r.Lowest = (void *)0x30000000; r.Highest = (void *)0x37FFFFFF;
    BYTE *t = pVA2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, &e, 1);
    CHECK(t && (ULONG_PTR)t >= 0x30000000 && (ULONG_PTR)t + 0xFFFF <= 0x37FFFFFF);
    /* a window of exactly one block: taken once, then no room (ERROR_NOT_ENOUGH_MEMORY, nothing mapped) */
    r.Lowest = (void *)0x38000000; r.Highest = (void *)0x3800FFFF;
    BYTE *one = pVA2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &e, 1);
    CHECK(one == (BYTE *)0x38000000);
    SetLastError(0xdeadbeef);
    CHECK(pVA2(GetCurrentProcess(), NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE, &e, 1) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    SetLastError(0xdeadbeef);   /* larger than the window */
    if (one) CHECK(VirtualFree(one, 0, MEM_RELEASE));
    CHECK(pVA2(GetCurrentProcess(), NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE, &e, 1) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    if (t) CHECK(VirtualFree(t, 0, MEM_RELEASE));
    for (int i = 1; i < N; i += 2) if (p[i]) CHECK(VirtualFree(p[i], 0, MEM_RELEASE));
}

static DWORD WINAPI live_wait_thread(void *p) { WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
static void test_host_query(void)
{
    MEMORY_BASIC_INFORMATION mbi, m2;
    SYSTEM_INFO si; GetSystemInfo(&si);
    /* another thread's stack, while it runs: from the page asked about to the stack's end, allocated at its low end */
    HANDLE th = CreateThread(NULL, 0x40000, hq_thread, NULL, 0, NULL);
    CHECK(th != NULL); WaitForSingleObject(th, INFINITE); CloseHandle(th);
    CHECK(hq_ok);
    /* full VirtualQuery walk with a live worker thread: every region's BaseAddress/AllocationBase/RegionSize must be
     * 4 KiB page-aligned (catches unaligned pthread stack_base TCB tails in host_private) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE wt = ev ? CreateThread(NULL, 0x40000, live_wait_thread, ev, 0, NULL) : NULL;
        CHECK(ev != NULL && wt != NULL);
        Sleep(10);
        ULONG_PTR p = 0;
        int unaligned = 0, steps = 0;
        while (steps++ < 100000 && VirtualQuery((void *)p, &mbi, sizeof mbi) == sizeof mbi) {
            if (((ULONG_PTR)mbi.BaseAddress & 0xFFFu) || ((ULONG_PTR)mbi.AllocationBase & 0xFFFu) ||
                !mbi.RegionSize || (mbi.RegionSize & 0xFFFu)) { unaligned++; break; }
            ULONG_PTR next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
            if (next <= p) break;
            p = next;
        }
        CHECK_EQ(unaligned, 0);
        if (ev) { SetEvent(ev); if (wt) { WaitForSingleObject(wt, INFINITE); CloseHandle(wt); } CloseHandle(ev); }
    }
    /* a large heap block: glibc maps it on its own, unknown to the region table */
    const SIZE_T BLK = 40 << 20;   /* above glibc's largest mmap threshold (32 MiB): always a mapping of its own */
    BYTE *blk = HeapAlloc(GetProcessHeap(), 0, BLK);
    CHECK(blk != NULL);
    if (!blk) return;
    memset(blk, 1, BLK);
    CHECK(VirtualQuery(blk + 123, &mbi, sizeof mbi) == sizeof mbi);   /* unaligned: the page holding it */
    CHECK(mbi.BaseAddress == (void *)((ULONG_PTR)(blk + 123) & ~(ULONG_PTR)0xFFF));
    CHECK_EQ(mbi.State, MEM_COMMIT); CHECK_EQ(mbi.Protect, PAGE_READWRITE); CHECK_EQ(mbi.Type, MEM_PRIVATE);
    CHECK(mbi.AllocationBase != NULL && (BYTE *)mbi.AllocationBase <= blk);
    BYTE *end = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
    CHECK(end >= blk + BLK);
    /* the last page of the run is still in it; the first one after it starts a new run */
    CHECK(VirtualQuery(end - 1, &m2, sizeof m2) == sizeof m2 && m2.BaseAddress == (void *)(end - 0x1000) && m2.RegionSize == 0x1000 && m2.State == MEM_COMMIT);
    if (VirtualQuery(end, &m2, sizeof m2) == sizeof m2) CHECK(m2.BaseAddress == (void *)end && (m2.State != MEM_COMMIT || m2.Protect != PAGE_READWRITE || m2.AllocationBase != mbi.AllocationBase || m2.Type != MEM_PRIVATE));
    /* VirtualProtect of host memory: the old protection comes from the host's mapping (PROCMAP_QUERY, or the parse) */
    {
        BYTE *pg = blk + 0x3000; DWORD old = 0;
        pg = (BYTE *)((ULONG_PTR)pg & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(pg, 0x1000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        CHECK(VirtualQuery(pg, &m2, sizeof m2) == sizeof m2 && m2.Protect == PAGE_READONLY && m2.RegionSize == 0x1000 && m2.State == MEM_COMMIT);
        /* execute-only host memory is PAGE_EXECUTE (was PAGE_EXECUTE_READ from the parse of VirtualQuery) */
        CHECK(VirtualProtect(pg, 0x1000, PAGE_EXECUTE, &old) && old == PAGE_READONLY);
        CHECK(VirtualQuery(pg, &m2, sizeof m2) == sizeof m2 && m2.Protect == PAGE_EXECUTE);
        /* back to read-write: process heap is VirtualAlloc-backed, so VirtualProtect restores exact PAGE_READWRITE */
        CHECK(VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old) && old == PAGE_EXECUTE);
        CHECK(VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old) && old == PAGE_READWRITE);
        /* failing calls: no place for the old protection, PAGE_GUARD with PAGE_NOACCESS */
        SetLastError(0xdeadbeef);
        CHECK(!VirtualProtect(pg, 0x1000, PAGE_READWRITE, NULL) && GetLastError() == ERROR_NOACCESS);
        /* an old-protection pointer that faults (read-only, unmapped): ERROR_NOACCESS and nothing changed, on host and
         * VirtualAlloc memory (bug: the region path wrote it under the VM lock, a fault there ended the process) */
        {
            DWORD *ro = (DWORD *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
            BYTE *va = (BYTE *)ro + 0x1000;
            CHECK(ro && VirtualProtect(va, 0x1000, PAGE_READWRITE, &old) && old == PAGE_READONLY);
            DWORD *bad_old[] = { ro, (DWORD *)(ULONG_PTR)0x10 };
            for (int i = 0; i < 2; i++) {
                SetLastError(0xdeadbeef);
                CHECK(!VirtualProtect(pg, 0x1000, PAGE_READONLY, bad_old[i]) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0xdeadbeef);
                CHECK(!VirtualProtect(va, 0x1000, PAGE_READONLY, bad_old[i]) && GetLastError() == ERROR_NOACCESS);
            }
            CHECK(VirtualQuery(pg, &m2, sizeof m2) == sizeof m2 && m2.Protect == PAGE_READWRITE);
            CHECK(VirtualQuery(va, &m2, sizeof m2) == sizeof m2 && m2.Protect == PAGE_READWRITE);
            va[0] = 1;   /* still writable */
            /* the old protection on the very page made read-only: probed writable first, so the call succeeds and the
             * late write is dropped, as Windows' try/except does (bug: ERROR_NOACCESS with the protection changed) */
            CHECK(VirtualProtect(va, 0x1000, PAGE_READONLY, (DWORD *)va));
            CHECK(VirtualProtect(va, 0x1000, PAGE_READWRITE, &old) && old == PAGE_READONLY);
            CHECK(VirtualProtect(pg, 0x1000, PAGE_READONLY, (DWORD *)pg));
            CHECK(VirtualProtect(pg, 0x1000, PAGE_READWRITE, &old) && old == PAGE_READONLY);
            CHECK(VirtualFree(ro, 0, MEM_RELEASE));
        }
        const DWORD want_old =
#ifdef _WIN64
            0xdeadbeef;
#else
            0;
#endif
        old = 0xdeadbeef; SetLastError(0xdeadbeef);
        CHECK(!VirtualProtect(pg, 0x1000, PAGE_NOACCESS | PAGE_GUARD, &old) && GetLastError() == ERROR_INVALID_PARAMETER && old == want_old);
        /* an invalid protection value (bug: taken on host memory, the page was changed) */
        static const DWORD bad[] = { 0, 0x12345678, 0xFFFFFFFF, PAGE_READONLY | PAGE_READWRITE, PAGE_READWRITE | PAGE_NOCACHE | PAGE_WRITECOMBINE };
        for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
            old = 0xdeadbeef; SetLastError(0xdeadbeef);
            CHECK(!VirtualProtect(pg, 0x1000, bad[i], &old) && GetLastError() == ERROR_INVALID_PARAMETER && old == want_old);
        }
        CHECK(VirtualQuery(pg, &m2, sizeof m2) == sizeof m2 && m2.Protect == PAGE_READWRITE);   /* unchanged */
    }
    /* host PROT_NONE and Linux 6.13+ MADV_GUARD_INSTALL mappings (pthread guard pages, glibc malloc arena reserves)
     * must report MEM_RESERVE, not MEM_COMMIT: a scanner walking MEM_COMMIT regions faults if they look committed (AION 2). */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        /* keep a live thread so its stack + glibc MADV_GUARD_INSTALL guard page are mapped during the scan */
        HANDLE live = CreateThread(NULL, 0, live_wait_thread, ev, 0, NULL);
        Sleep(20);
        ULONG_PTR p = 0;
        int bad_host_noaccess = 0, bad_read = 0;
        while (VirtualQuery((void *)p, &m2, sizeof m2) == sizeof m2 && m2.RegionSize) {
            if (m2.State == MEM_COMMIT && m2.Type == MEM_PRIVATE) {
                if (m2.Protect == PAGE_NOACCESS) bad_host_noaccess++;
                else if (!(m2.Protect & PAGE_GUARD) && (m2.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
                    if (IsBadReadPtr(m2.BaseAddress, 1) || IsBadReadPtr((BYTE *)m2.BaseAddress + m2.RegionSize - 1, 1)) bad_read++;
                }
            }
            ULONG_PTR next = (ULONG_PTR)m2.BaseAddress + m2.RegionSize;
            if (next <= p) break;
            p = next;
        }
        if (ev) SetEvent(ev);
        if (live) { WaitForSingleObject(live, INFINITE); CloseHandle(live); }
        if (ev) CloseHandle(ev);
        CHECK_EQ(bad_host_noaccess, 0);
        CHECK_EQ(bad_read, 0);
    }
    /* the heap gives the block back to the host (munmap behind the runtime's back): free at once, no stale answer */
    BYTE *page = (BYTE *)(((ULONG_PTR)blk + BLK / 2) & ~(ULONG_PTR)0xFFF);
    CHECK(HeapFree(GetProcessHeap(), 0, blk));
    CHECK(VirtualQuery(page + 7, &mbi, sizeof mbi) == sizeof mbi);
    CHECK_EQ(mbi.State, MEM_FREE); CHECK_EQ(mbi.Protect, PAGE_NOACCESS); CHECK_EQ(mbi.Type, 0); CHECK(mbi.AllocationBase == NULL);
    CHECK(mbi.BaseAddress == (void *)page && mbi.RegionSize >= BLK / 2 - 0x1000);
    /* and mapped again (a new block over the same addresses, mmap behind the runtime's back): committed again */
    BYTE *again = HeapAlloc(GetProcessHeap(), 0, BLK);
    CHECK(again != NULL);
    if (again) {
        CHECK(VirtualQuery(again + BLK / 2, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE);
        CHECK(HeapFree(GetProcessHeap(), 0, again));
    }
    /* a free range next to host memory: from the page asked about up to the next mapping */
    CHECK(VirtualQuery(NULL, &mbi, sizeof mbi) == sizeof mbi && mbi.BaseAddress == NULL && mbi.State == MEM_FREE && mbi.RegionSize >= 0x10000 && mbi.AllocationBase == NULL);
    CHECK(VirtualQuery((void *)0xFFF, &m2, sizeof m2) == sizeof m2 && m2.BaseAddress == NULL && m2.RegionSize == mbi.RegionSize);
    /* the highest user address: an answer, inside user space */
    CHECK(VirtualQuery(si.lpMaximumApplicationAddress, &mbi, sizeof mbi) == sizeof mbi);
    CHECK((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize - 1 == (ULONG_PTR)si.lpMaximumApplicationAddress);
    /* above it: ERROR_INVALID_PARAMETER, from the first page (Win11 26100, sweep111_win26100_x64.tsv
     * q1440.vm.laa.VirtualQuery.lim; bug: a reserved region of 64 KiB) to the top of the address space */
    SetLastError(0xdeadbeef);
    CHECK(VirtualQuery((BYTE *)si.lpMaximumApplicationAddress + 1, &mbi, sizeof mbi) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    if ((ULONG_PTR)si.lpMaximumApplicationAddress < 0x80000000u)   /* the rest of the 4 GiB (_x86.tsv q1440.vm.nolaa.VirtualQuery.80000000) */
        CHECK(VirtualQuery((void *)0x80000000u, &mbi, sizeof mbi) == sizeof mbi && mbi.BaseAddress == (void *)0x80000000u && mbi.AllocationBase == (void *)0x7FFF0000 &&
              mbi.RegionSize == 0x7FFF0000 && mbi.State == MEM_RESERVE && mbi.Protect == 0 && mbi.AllocationProtect == PAGE_READONLY && mbi.Type == MEM_PRIVATE);
    else CHECK(VirtualQuery((BYTE *)si.lpMaximumApplicationAddress + 1 + 0x10000, &mbi, sizeof mbi) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(VirtualQuery((void *)~(ULONG_PTR)0, &mbi, sizeof mbi) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the runtime's own code (a builtin export): an image, from the start of its file's mappings */
    void *fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    CHECK(fn && VirtualQuery(fn, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && mbi.State == MEM_COMMIT && (BYTE *)mbi.AllocationBase <= (BYTE *)fn);
    CHECK(VirtualQuery(mbi.AllocationBase, &m2, sizeof m2) == sizeof m2 && m2.Type == MEM_IMAGE && m2.AllocationBase == mbi.AllocationBase);
    /* too small a buffer: nothing, ERROR_BAD_LENGTH */
    SetLastError(0xdeadbeef);
    CHECK(VirtualQuery(&mbi, &m2, sizeof m2 - 1) == 0 && GetLastError() == ERROR_BAD_LENGTH);
    /* the cost does not grow with the number of mappings: 2000 allocations split into 8000 mappings, 200 queries of the
     * stack and 200 of the runtime's code take well under 100 ms (bug: ~10 ms each, the parse of all of them; with the parse, not measured) */
    char mode[32] = "";
    GetEnvironmentVariableA("TITANIA_VM_TEST", mode, sizeof mode);
    if (strcmp(mode, "mapsparse")) {
        enum { NA = 2000 }; static BYTE *p[NA]; DWORD old; LARGE_INTEGER f, t0, t1; int x = 0;
        for (int i = 0; i < NA; i++) {
            p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (p[i]) for (int k = 0; k < 4; k++) VirtualProtect(p[i] + 0x2000 * k, 0x1000, PAGE_READONLY, &old);
        }
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
        for (int i = 0; i < 200; i++) CHECK(VirtualQuery(&x, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT);
        /* the runtime's own code: a file mapping, an image (run_tests.sh runs this again with the runtime under a path of
         * over 300 bytes. Bug: the name did not fit the ioctl's buffer, ENAMETOOLONG, and every query parsed the file) */
        for (int i = 0; i < 200; i++) CHECK(VirtualQuery(fn, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE);
        QueryPerformanceCounter(&t1);
        double ms = (double)(t1.QuadPart - t0.QuadPart) * 1e3 / (double)f.QuadPart;
        if (ms >= 100) printf("400 queries of host memory: %.1f ms\n", ms);
        CHECK(ms < 100);
        for (int i = 0; i < NA; i++) VirtualFree(p[i], 0, MEM_RELEASE);
    }
}

static void bench(void)
{
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
    static const struct { SIZE_T size; DWORD type; int touch; const char *what; } cases[] = {
        { 0x10000, MEM_RESERVE | MEM_COMMIT, 0, "64K commit" }, { 0x100000, MEM_RESERVE | MEM_COMMIT, 0, "1M commit" },
        { 0x100000, MEM_RESERVE, 0, "1M reserve" }, { 0x10000, MEM_RESERVE | MEM_COMMIT, 1, "64K commit+touch" } };
    for (unsigned c = 0; c < sizeof cases / sizeof *cases; c++) {
        double best = 1e30;
        for (int round = 0; round < 7; round++) {
            enum { N = 20000 };
            QueryPerformanceCounter(&t0);
            for (int i = 0; i < N; i++) {
                volatile char *p = VirtualAlloc(NULL, cases[c].size, cases[c].type, PAGE_READWRITE);
                if (cases[c].touch) p[0] = 1;
                VirtualFree((void *)p, 0, MEM_RELEASE);
            }
            QueryPerformanceCounter(&t1);
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
            if (ns < best) best = ns;
        }
        printf("bench %-18s %8.0f ns per VirtualAlloc+VirtualFree\n", cases[c].what, best);
    }
    {   /* a working set of live allocations: allocate 2000, free every other one, allocate again */
        enum { N = 2000 }; static void *p[N]; double best = 1e30;
        for (int round = 0; round < 7; round++) {
            QueryPerformanceCounter(&t0);
            for (int i = 0; i < N; i++) p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            for (int i = 0; i < N; i += 2) VirtualFree(p[i], 0, MEM_RELEASE);
            for (int i = 0; i < N; i += 2) p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            for (int i = 0; i < N; i++) VirtualFree(p[i], 0, MEM_RELEASE);
            QueryPerformanceCounter(&t1);
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / (3 * N);
            if (ns < best) best = ns;
        }
        printf("bench %-18s %8.0f ns per call\n", "2000 live", best);
    }
    {   /* a garbage collector's heap growth (Unity's il2cpp/Boehm, .NET): reserve a large range, commit it in 64 KiB
         * steps, decommit it again; ns per commit or decommit */
        enum { RES = 256 << 20, STEP = 0x10000 }; double best = 1e30;
        for (int round = 0; round < 5; round++) {
            BYTE *r = VirtualAlloc(NULL, RES, MEM_RESERVE, PAGE_NOACCESS);
            if (!r) break;
            QueryPerformanceCounter(&t0);
            for (SIZE_T o = 0; o < RES; o += STEP) VirtualAlloc(r + o, STEP, MEM_COMMIT, PAGE_READWRITE);
            for (SIZE_T o = 0; o < RES; o += 2 * STEP) VirtualFree(r + o, STEP, MEM_DECOMMIT);
            QueryPerformanceCounter(&t1);
            VirtualFree(r, 0, MEM_RELEASE);
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / (RES / STEP + RES / STEP / 2);
            if (ns < best) best = ns;
        }
        printf("bench %-18s %8.0f ns per commit/decommit\n", "256M reserve+commit", best);
    }
    {   /* VirtualQuery over a fragmented address space: 3000 allocations with every other page read-only (some 12000
         * host mappings), host memory (the thread's stack, a large heap block: glibc's mmap) and a walk of the whole
         * address space, as a collector that looks for its roots does on every collection */
        enum { NA = 3000 }; static BYTE *p[NA]; DWORD old; MEMORY_BASIC_INFORMATION mbi; int x = 0;
        for (int i = 0; i < NA; i++) {
            p[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (p[i]) for (int k = 0; k < 4; k++) VirtualProtect(p[i] + 0x2000 * k, 0x1000, PAGE_READONLY, &old);
        }
        BYTE *blk = HeapAlloc(GetProcessHeap(), 0, 8 << 20);
        static const char *what[] = { "query stack", "query heap block", "query own memory" };
        const void *at[] = { &x, blk + 0x1000, p[NA / 2] + 0x1000 };
        for (int c = 0; c < 3; c++) {
            double best = 1e30;
            for (int round = 0; round < 5; round++) {
                enum { N = 2000 };
                QueryPerformanceCounter(&t0);
                for (int i = 0; i < N; i++) VirtualQuery(at[c], &mbi, sizeof mbi);
                QueryPerformanceCounter(&t1);
                double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
                if (ns < best) best = ns;
            }
            printf("bench %-18s %8.0f ns per VirtualQuery\n", what[c], best);
        }
        SYSTEM_INFO si; GetSystemInfo(&si);
        double best = 1e30; int steps = 0;
        for (int round = 0; round < 3; round++) {
            QueryPerformanceCounter(&t0);
            steps = 0;
            for (ULONG_PTR a = (ULONG_PTR)si.lpMinimumApplicationAddress; a < (ULONG_PTR)si.lpMaximumApplicationAddress && steps < 1000000; steps++) {
                if (!VirtualQuery((void *)a, &mbi, sizeof mbi) || !mbi.RegionSize) break;
                a = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
            }
            QueryPerformanceCounter(&t1);
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1e3 / (double)f.QuadPart;
            if (ms < best) best = ms;
        }
        printf("bench %-18s %8.2f ms per walk (%d regions)\n", "address-space walk", best, steps);
        HeapFree(GetProcessHeap(), 0, blk);
        for (int i = 0; i < NA; i++) VirtualFree(p[i], 0, MEM_RELEASE);
    }
    {   /* GetLogicalProcessorInformationEx(RelationAll): an engine's job system asks at start and per thread pool */
        DWORD len = 0; static BYTE buf[1 << 16]; double best = 1e30;
        for (int round = 0; round < 5; round++) {
            enum { N = 2000 };
            QueryPerformanceCounter(&t0);
            for (int i = 0; i < N; i++) { len = sizeof buf; GetLogicalProcessorInformationEx(RelationAll, (void *)buf, &len); }
            QueryPerformanceCounter(&t1);
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
            if (ns < best) best = ns;
        }
        printf("bench %-18s %8.0f ns per call (%lu bytes)\n", "GLPIEx(all)", best, (unsigned long)len);
    }
}

/* file mappings at the edges: a section and its views stay inside the file and on the allocation granularity, as on
 * Windows (bug: an empty file and a read-only section larger than its file were accepted, a view off the 64 KiB
 * granularity, past the end of the section or at an offset past it was mapped; touching such a view beyond the
 * file's last page was SIGBUS) */
static void test_mapping_edges(void)
{
    WCHAR tmp[MAX_PATH], file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"vme", 0, file);
    HANDLE fh = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    /* an empty file without a size: ERROR_FILE_INVALID */
    SetLastError(0xdeadbeef);
    CHECK(CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL) == NULL && GetLastError() == ERROR_FILE_INVALID);
    static char data[0x23456];
    for (int i = 0; i < (int)sizeof data; i++) data[i] = (char)(i * 7);
    DWORD wr; CHECK(WriteFile(fh, data, sizeof data, &wr, NULL) && wr == sizeof data);
    /* a read-only section larger than the file: ERROR_NOT_ENOUGH_MEMORY, the file unchanged */
    SetLastError(0xdeadbeef);
    CHECK(CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, sizeof data + 1, NULL) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    LARGE_INTEGER fs; CHECK(GetFileSizeEx(fh, &fs) && fs.QuadPart == (LONGLONG)sizeof data);
    HANDLE map = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(map != NULL);
    /* views: the whole file, one at a granular offset to the end, a sized one ending at the end */
    BYTE *v = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    CHECK(v && !memcmp(v, data, sizeof data)); if (v) UnmapViewOfFile(v);
    v = MapViewOfFile(map, FILE_MAP_READ, 0, 0x20000, 0);
    CHECK(v && !memcmp(v, data + 0x20000, sizeof data - 0x20000)); if (v) UnmapViewOfFile(v);
    v = MapViewOfFile(map, FILE_MAP_READ, 0, 0x10000, sizeof data - 0x10000);
    CHECK(v && v[0] == data[0x10000]); if (v) UnmapViewOfFile(v);
    /* an offset off the 64 KiB granularity (on a page): ERROR_MAPPED_ALIGNMENT */
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFile(map, FILE_MAP_READ, 0, 0x1000, 0x1000) == NULL && GetLastError() == ERROR_MAPPED_ALIGNMENT);
    /* past the end: a size beyond the section, an offset at or past its end, a 64-bit offset (ERROR_ACCESS_DENIED) */
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0x30000) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFile(map, FILE_MAP_READ, 0, 0x30000, 0) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFile(map, FILE_MAP_READ, 0, 0x20000, 0x10000) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFile(map, FILE_MAP_READ, 1, 0, 0) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(map);
    /* a writable section larger than the file grows it */
    map = CreateFileMappingW(fh, NULL, PAGE_READWRITE, 0, 0x40000, NULL);
    CHECK(map != NULL && GetFileSizeEx(fh, &fs) && fs.QuadPart == 0x40000);
    v = map ? MapViewOfFile(map, FILE_MAP_WRITE, 0, 0x30000, 0x10000) : NULL;
    CHECK(v != NULL); if (v) { v[0xFFFF] = 1; UnmapViewOfFile(v); }
    if (map) CloseHandle(map);
    CloseHandle(fh);
    /* a writable section larger than the file through a read-only handle: ERROR_ACCESS_DENIED, the file unchanged
     * (bug: the grow failed silently, the section kept its size and a view past the end was SIGBUS) */
    GetTempFileNameW(tmp, L"vmr", 0, file);
    fh = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE && WriteFile(fh, data, 0x1000, &wr, NULL));
    CloseHandle(fh);
    fh = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    SetLastError(0xdeadbeef);
    map = CreateFileMappingW(fh, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    CHECK(map == NULL && GetLastError() == ERROR_ACCESS_DENIED);
    if (map) CloseHandle(map);
    CHECK(GetFileSizeEx(fh, &fs) && fs.QuadPart == 0x1000);
    CloseHandle(fh);
    DeleteFileW(file);
}

/* VirtualProtect / NtProtectVirtualMemory / VirtualAlloc take exactly one access value plus PAGE_GUARD / PAGE_NOCACHE /
 * PAGE_WRITECOMBINE (not with PAGE_NOACCESS, not NOCACHE with WRITECOMBINE), PAGE_TARGETS_* on executable pages only.
 * Bug: VirtualProtect took any value (0x12345678: the pages changed to whatever win_to_prot made of it), VirtualAlloc too. */
static const DWORD bad_prots[] = {
    0, 0x12345678, 0xFFFFFFFF, 0x80000000, PAGE_READONLY | PAGE_READWRITE, PAGE_NOACCESS | PAGE_READONLY,
    PAGE_EXECUTE | PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE | PAGE_READWRITE, 0x03, 0x100 /* only PAGE_GUARD */,
    PAGE_NOACCESS | PAGE_NOCACHE, PAGE_NOACCESS | PAGE_WRITECOMBINE, PAGE_NOACCESS | PAGE_GUARD,
    PAGE_READWRITE | PAGE_NOCACHE | PAGE_WRITECOMBINE, PAGE_READWRITE | 0x800, PAGE_READWRITE | 0x1000,
    PAGE_READWRITE | 0x20000000 /* PAGE_ENCLAVE_THREAD_CONTROL */, PAGE_READWRITE | 0x40000000 /* PAGE_TARGETS_*: not executable */,
};
static void test_protect_values(void)
{
    typedef NTSTATUS (WINAPI *NtProtect_fn)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    NtProtect_fn ntp = (NtProtect_fn)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory");
    CHECK(ntp != NULL);
    BYTE *p = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL);
    if (!p || !ntp) return;
    MEMORY_BASIC_INFORMATION mbi;
    for (int i = 0; i < (int)(sizeof bad_prots / sizeof *bad_prots); i++) {
        DWORD prot = bad_prots[i], old = 0xdeadbeef;
        /* PAGE_GRAPHICS_* bits (0x0800..0x8000, winnt.h) -> ERROR_NOT_SUPPORTED on Win11 10.0.26100:
         * VirtualAlloc checks 0xF800 before base access; VirtualProtect checks valid single base access first. */
        DWORD bacc = prot & 0xFF;
        BOOL valid_base = bacc == 1 || bacc == 2 || bacc == 4 || bacc == 8 ||
                          bacc == 0x10 || bacc == 0x20 || bacc == 0x40 || bacc == 0x80;
        DWORD want_vp = (valid_base && (prot & 0xF800)) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER;
        DWORD want_va = (prot & 0xF800) ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER;
        const DWORD want_old =
#ifdef _WIN64
            0xdeadbeef;
#else
            0;
#endif
        SetLastError(0xdeadbeef);
        BOOL ok = VirtualProtect(p + 0x1000, 0x1000, prot, &old);
        if (ok || GetLastError() != want_vp || old != want_old)
            printf("VirtualProtect(%#lx): %d, error %lu, old %#lx\n", prot, ok, GetLastError(), old);
        CHECK(!ok && GetLastError() == want_vp && old == want_old);
        SetLastError(0xdeadbeef);
        CHECK(!VirtualProtectEx(GetCurrentProcess(), p + 0x1000, 0x1000, prot, &old) && GetLastError() == want_vp);
        void *base = p + 0x1000; SIZE_T size = 0x1000; ULONG nold = 0xdeadbeef;
        NTSTATUS st = ntp(GetCurrentProcess(), &base, &size, prot, &nold);
        if (st != (NTSTATUS)0xC0000045) printf("NtProtectVirtualMemory(%#lx): %#lx\n", prot, st);
        CHECK(st == (NTSTATUS)0xC0000045 /* STATUS_INVALID_PAGE_PROTECTION */ && nold == 0xdeadbeef && base == p + 0x1000 && size == 0x1000);
        SetLastError(0xdeadbeef);
        void *q = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, prot);
        if (q) printf("VirtualAlloc(%#lx) succeeded\n", prot);
        CHECK(!q && GetLastError() == want_va);
        if (q) VirtualFree(q, 0, MEM_RELEASE);
        SetLastError(0xdeadbeef);
        CHECK(!VirtualAllocEx(GetCurrentProcess(), NULL, 0x1000, MEM_RESERVE, prot) && GetLastError() == want_va);
    }
    /* the pages did not change */
    CHECK(VirtualQuery(p + 0x1000, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READWRITE && mbi.RegionSize == 0x2000);
    p[0x1000] = 1;
    /* VirtualAlloc: write-copy is for views only (private memory: ERROR_INVALID_PARAMETER) */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_WRITECOPY) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_WRITECOPY) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* every valid value, with the allowed modifiers; each old value is the previous one */
    static const DWORD good[] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
                                  PAGE_READWRITE | PAGE_NOCACHE, PAGE_READONLY | PAGE_WRITECOMBINE, PAGE_READWRITE | PAGE_GUARD,
                                  PAGE_EXECUTE_READ | 0x40000000 /* PAGE_TARGETS_NO_UPDATE */, PAGE_READWRITE };
    DWORD prev = PAGE_READWRITE;
    for (int i = 0; i < (int)(sizeof good / sizeof *good); i++) {
        DWORD old = 0xdeadbeef;
        BOOL ok = VirtualProtect(p + 0x1000, 0x1000, good[i], &old);
        if (!ok) printf("VirtualProtect(%#lx) failed: %lu\n", good[i], GetLastError());
        CHECK(ok);
        CHECK((old & 0xFF) == (prev & 0xFF));
        prev = good[i] & ~0x40000000u;
        /* VirtualAlloc takes them too (a reservation with PAGE_GUARD and the like, then released) */
        if (good[i] & 0x700 || good[i] == PAGE_NOACCESS) continue;   /* (modifiers: committed pages only, checked above) */
        void *q = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, good[i]);
        if (!q) printf("VirtualAlloc(%#lx) failed: %lu\n", good[i], GetLastError());
        CHECK(q != NULL);
        if (q) CHECK(VirtualFree(q, 0, MEM_RELEASE));
    }
    p[0x1000] = 2;   /* read-write again */
    /* MEM_RESET ignores the protection */
    CHECK(VirtualAlloc(p, 0x1000, MEM_RESET, PAGE_NOACCESS) == p);
    /* size == 0 and address wraparound must be rejected with ERROR_INVALID_PARAMETER (audit High #15) */
    {
        DWORD old = 0xdeadbeef;
        SetLastError(0xdeadbeef);
        CHECK(!VirtualProtect(p, 0, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!VirtualProtect(p, (SIZE_T)-0x1000, PAGE_READONLY, &old) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    CHECK(VirtualFree(p, 0, MEM_RELEASE));
}

/* the protections and SEC_ flags CreateFileMapping takes, a view's access within the section's protection, and
 * views of sections past 4 GiB (Wine's kernel32 tables, checked on Windows) */
#ifndef SEC_WRITECOMBINE
#define SEC_WRITECOMBINE 0x40000000
#endif
static DWORD sec_access_of(DWORD prot)   /* the section rights a protection holds / a view needs */
{
    switch (prot) {
    case PAGE_READWRITE: return 6;
    case PAGE_EXECUTE_READWRITE: return 0xE;
    case PAGE_READONLY: case PAGE_WRITECOPY: return 4;
    case PAGE_EXECUTE_READ: case PAGE_EXECUTE_WRITECOPY: return 0xC;
    default: return 0;
    }
}
static DWORD view_prot_of(DWORD access)
{
    BOOL x = (access & FILE_MAP_EXECUTE) != 0; access &= ~FILE_MAP_EXECUTE;
    if (access == FILE_MAP_COPY) return x ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY;
    if (access & FILE_MAP_WRITE) return x ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
    if (access & FILE_MAP_READ) return x ? PAGE_EXECUTE_READ : PAGE_READONLY;
    return PAGE_NOACCESS;
}
static void test_mapping_flags(void)
{
    WCHAR tmp[MAX_PATH], file[MAX_PATH], img[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"vmf", 0, file);
    HANDLE f[3];
    f[0] = INVALID_HANDLE_VALUE;
    f[1] = CreateFileW(file, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f[1] != INVALID_HANDLE_VALUE);
    SetFilePointer(f[1], 0x2000, NULL, FILE_BEGIN); SetEndOfFile(f[1]);
    GetModuleFileNameW(NULL, img, MAX_PATH);
    f[2] = CreateFileW(img, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f[2] != INVALID_HANDLE_VALUE);
    static const struct { int file; DWORD flags, error; } t[] = {
        { 0, SEC_RESERVE, 0 }, { 0, SEC_RESERVE | SEC_NOCACHE, 0 }, { 0, SEC_RESERVE | SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER },
        { 0, SEC_RESERVE | SEC_WRITECOMBINE, 0 }, { 0, SEC_COMMIT, 0 }, { 0, SEC_COMMIT | SEC_NOCACHE, 0 },
        { 0, SEC_RESERVE | SEC_COMMIT, ERROR_INVALID_PARAMETER }, { 0, SEC_IMAGE, ERROR_BAD_EXE_FORMAT },
        { 0, SEC_IMAGE | SEC_RESERVE, ERROR_INVALID_PARAMETER }, { 0, SEC_IMAGE | SEC_COMMIT, ERROR_INVALID_PARAMETER },
        { 0, SEC_NOCACHE, ERROR_INVALID_PARAMETER }, { 0, SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER },
        { 0, SEC_WRITECOMBINE, ERROR_INVALID_PARAMETER }, { 0, SEC_FILE, ERROR_INVALID_PARAMETER },
        { 0, SEC_FILE | SEC_COMMIT, ERROR_INVALID_PARAMETER }, { 0, 0, 0 },
        { 1, SEC_RESERVE, 0 }, { 1, SEC_RESERVE | SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER }, { 1, SEC_COMMIT, 0 },
        { 1, SEC_COMMIT | SEC_NOCACHE, 0 }, { 1, SEC_COMMIT | SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER },
        { 1, SEC_RESERVE | SEC_COMMIT, ERROR_INVALID_PARAMETER }, { 1, SEC_IMAGE, ERROR_BAD_EXE_FORMAT },
        { 1, SEC_IMAGE | SEC_COMMIT, ERROR_INVALID_PARAMETER }, { 1, SEC_NOCACHE, ERROR_INVALID_PARAMETER },
        { 1, SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER }, { 1, SEC_FILE, ERROR_INVALID_PARAMETER },
        { 1, SEC_FILE | SEC_RESERVE, ERROR_INVALID_PARAMETER }, { 1, 0, 0 },
        { 2, SEC_IMAGE, 0 }, { 2, SEC_IMAGE | SEC_FILE, ERROR_INVALID_PARAMETER }, { 2, SEC_IMAGE | SEC_NOCACHE, 0 },
        { 2, SEC_IMAGE | SEC_LARGE_PAGES, ERROR_INVALID_PARAMETER }, { 2, SEC_IMAGE | SEC_WRITECOMBINE, ERROR_INVALID_PARAMETER },
        { 2, SEC_IMAGE | SEC_RESERVE, ERROR_INVALID_PARAMETER }, { 2, SEC_IMAGE | SEC_COMMIT, ERROR_INVALID_PARAMETER },
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        SetLastError(0xdeadbeef);
        HANDLE h = CreateFileMappingW(f[t[i].file], NULL, t[i].flags | (t[i].file == 2 ? PAGE_READONLY : PAGE_READWRITE), 0, 0x1000, NULL);
        if (t[i].error ? (h || GetLastError() != t[i].error) : (!h || GetLastError() != 0)) { printf("FAIL sec flags %u: %p error %lu\n", i, h, GetLastError()); fails++; }
        if (h) CloseHandle(h);
    }
    /* protections: only the six a section takes (PAGE_NOACCESS, PAGE_EXECUTE, combinations, modifiers: invalid) */
    static const DWORD badprot[] = { 0, PAGE_NOACCESS, PAGE_EXECUTE, PAGE_READONLY | PAGE_READWRITE, PAGE_READWRITE | PAGE_WRITECOPY,
                                     PAGE_READWRITE | PAGE_GUARD, PAGE_READWRITE | PAGE_NOCACHE, 0xFFFF };
    for (unsigned i = 0; i < sizeof badprot / sizeof *badprot; i++) {
        SetLastError(0xdeadbeef);
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, badprot[i], 0, 0x1000, NULL);
        if (h || GetLastError() != ERROR_INVALID_PARAMETER) { printf("FAIL protection %#lx: %p error %lu\n", badprot[i], h, GetLastError()); fails++; }
        if (h) CloseHandle(h);
    }
    /* the protection needs the file handle's rights (bug: a read-only handle made writable sections) */
    HANDLE ro = CreateFileW(img, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE rx = CreateFileW(img, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    static const DWORD prots[] = { PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY };
    for (unsigned i = 0; i < 6; i++) {
        SetLastError(0xdeadbeef);
        HANDLE h = CreateFileMappingW(ro, NULL, prots[i], 0, 0, NULL);
        BOOL want = prots[i] == PAGE_READONLY || prots[i] == PAGE_WRITECOPY;
        if (want ? !h : (h || GetLastError() != ERROR_ACCESS_DENIED)) { printf("FAIL read-only file, protection %#lx: %p error %lu\n", prots[i], h, GetLastError()); fails++; }
        if (h) CloseHandle(h);
        h = CreateFileMappingW(rx, NULL, prots[i], 0, 0, NULL);
        want = prots[i] != PAGE_READWRITE && prots[i] != PAGE_EXECUTE_READWRITE;
        if (want ? !h : (h || GetLastError() != ERROR_ACCESS_DENIED)) { printf("FAIL read/execute file, protection %#lx: %p error %lu\n", prots[i], h, GetLastError()); fails++; }
        if (h) CloseHandle(h);
    }
    CloseHandle(ro); CloseHandle(rx);
    /* a view's access within the section's protection: ERROR_ACCESS_DENIED otherwise (bug: a PAGE_READONLY section
     * of a writable file gave writable shared views) */
    static const DWORD acc[] = { FILE_MAP_READ, FILE_MAP_WRITE, FILE_MAP_COPY, FILE_MAP_READ | FILE_MAP_WRITE, FILE_MAP_ALL_ACCESS,
                                 FILE_MAP_EXECUTE | FILE_MAP_READ, FILE_MAP_EXECUTE | FILE_MAP_WRITE, FILE_MAP_EXECUTE | FILE_MAP_COPY,
                                 FILE_MAP_EXECUTE, FILE_MAP_READ | FILE_MAP_COPY };
    for (int anon = 0; anon < 2; anon++)
        for (unsigned i = 0; i < 6; i++) {
            HANDLE h = CreateFileMappingW(anon ? INVALID_HANDLE_VALUE : f[1], NULL, prots[i], 0, anon ? 0x2000 : 0, NULL);
            if (!h) { printf("FAIL section %#lx (anonymous %d): error %lu\n", prots[i], anon, GetLastError()); fails++; continue; }
            for (unsigned j = 0; j < sizeof acc / sizeof *acc; j++) {
                DWORD need = sec_access_of(view_prot_of(acc[j])); if (!need) need = 4;
                BOOL ok = (need & sec_access_of(prots[i])) == need;
                SetLastError(0xdeadbeef);
                BYTE *v = MapViewOfFile(h, acc[j], 0, 0, 0);
                if (ok ? !v : (v || GetLastError() != ERROR_ACCESS_DENIED)) {
                    printf("FAIL view %#lx of section %#lx (anonymous %d): %p error %lu\n", acc[j], prots[i], anon, v, GetLastError()); fails++;
                }
                if (v && (acc[j] & (FILE_MAP_WRITE | FILE_MAP_COPY)) && view_prot_of(acc[j]) != PAGE_READONLY && view_prot_of(acc[j]) != PAGE_EXECUTE_READ) v[1] = 0x5A;   /* writable */
                if (v) UnmapViewOfFile(v);
            }
            /* a copy-on-write view of a read-only section: the writes stay private */
            if (prots[i] == PAGE_READONLY) {
                BYTE *c = MapViewOfFile(h, FILE_MAP_COPY, 0, 0, 0), *r = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0);
                CHECK(c && r);
                if (c && r) { BYTE old = r[100]; c[100] = (BYTE)(old + 1); CHECK(r[100] == old && c[100] == (BYTE)(old + 1)); }
                if (c) UnmapViewOfFile(c);
                if (r) UnmapViewOfFile(r);
            }
            CloseHandle(h);
        }
    CloseHandle(f[1]); CloseHandle(f[2]);
    /* a section past 4 GiB: views at offsets beyond 32 bits; the whole of it is more than a 32-bit address space
     * holds: ERROR_NOT_ENOUGH_MEMORY (bug: the size was cut to 32 bits and a 1 GiB view came back) */
    HANDLE big = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 1, 0x40000000, NULL);
    CHECK(big != NULL);
    if (big) {
        BYTE *hiv = MapViewOfFile(big, FILE_MAP_WRITE, 1, 0x10000, 0x10000);
        CHECK(hiv != NULL);
        if (hiv) {
            CHECK(VirtualAlloc(hiv, 0x10000, MEM_COMMIT, PAGE_READWRITE) == hiv);   /* SEC_RESERVE: committed by hand */
            hiv[0] = 1; hiv[0xFFFF] = 2;
            BYTE *again = MapViewOfFile(big, FILE_MAP_READ, 1, 0x10000, 0x1000);
            CHECK(again && again[0] == 1);
            if (again) UnmapViewOfFile(again);
            UnmapViewOfFile(hiv);
        }
        SetLastError(0xdeadbeef);
        void *all = MapViewOfFile(big, FILE_MAP_READ, 0, 0, 0);
        if (sizeof(void *) == 4) CHECK(all == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        else CHECK(all != NULL);
        if (all) UnmapViewOfFile(all);
        SetLastError(0xdeadbeef);   /* an offset past the end above 4 GiB */
        CHECK(MapViewOfFile(big, FILE_MAP_READ, 1, 0x40000000, 0) == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(big);
    }
}

/* a named section opened again keeps its creator's protection (review 240 M1: OpenFileMapping took PAGE_READWRITE, a
 * second CreateFileMapping its own protection, and views the section allows failed) */
static void test_named_prot(void)
{
    HANDLE x = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 0x1000, L"tt_vm_named_prot_x");
    CHECK(x != NULL);
    HANDLE o = OpenFileMappingW(FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, FALSE, L"tt_vm_named_prot_x");
    void *v = o ? MapViewOfFile(o, FILE_MAP_EXECUTE | FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(v != NULL);
    if (v) UnmapViewOfFile(v);
    CloseHandle(o); CloseHandle(x);
    HANDLE rw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, L"tt_vm_named_prot_rw");
    SetLastError(0xdeadbeef);
    HANDLE ro = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 0x1000, L"tt_vm_named_prot_rw");
    CHECK(rw && ro && GetLastError() == ERROR_ALREADY_EXISTS);
    char *w = ro ? (char *)MapViewOfFile(ro, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(w != NULL);
    if (w) { w[0] = 1; UnmapViewOfFile(w); }
    SetLastError(0xdeadbeef);   /* not an executable section, opened or created again */
    CHECK(ro && !MapViewOfFile(ro, FILE_MAP_EXECUTE | FILE_MAP_READ, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(ro); CloseHandle(rw);
    HANDLE r = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READONLY, 0, 0x1000, L"tt_vm_named_prot_r");
    HANDLE o2 = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"tt_vm_named_prot_r");
    SetLastError(0xdeadbeef);   /* a PAGE_READONLY section: no writable view through an all-access handle */
    CHECK(r && o2 && !MapViewOfFile(o2, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(o2); CloseHandle(r);
}

/* ---- SEC_RESERVE sections: views start reserved (review 240, topic 247) ----
 * Bug: every view of a SEC_RESERVE section came out committed and read-write: VirtualQuery said MEM_COMMIT, and a
 * touch of a page nobody committed went through instead of raising an access violation. Windows: the view's pages
 * are reserved until VirtualAlloc(MEM_COMMIT) commits them in the section; then every view sees them committed. */
static int reserve_query(const void *p, DWORD *state, DWORD *prot, SIZE_T *size, DWORD *aprot)
{
    MEMORY_BASIC_INFORMATION m;
    memset(&m, 0xCC, sizeof m);
    if (VirtualQuery(p, &m, sizeof m) != sizeof m) return 0;
    *state = m.State; *prot = m.Protect; *size = m.RegionSize; *aprot = m.AllocationProtect;
    return m.Type == MEM_MAPPED && m.AllocationBase != NULL;
}
static int reserve_child(const char *hs)   /* another process with the parent's section inherited: page 1 holds 0x5A */
{
    HANDLE h = (HANDLE)(ULONG_PTR)strtoull(hs, NULL, 16);
    BYTE *v = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0);
    if (!v) return 1;
    DWORD st, pr, ap; SIZE_T sz;
    /* its views: committed (the commit state is the creator's), the data the parent committed there */
    if (!reserve_query(v, &st, &pr, &sz, &ap) || st != MEM_COMMIT || pr != PAGE_READWRITE || sz != 0x4000) return 2;
    if (v[0x1000] != 0x5A || v[0] != 0) return 3;
    v[0x2000] = 0x77;   /* for the parent to see */
    UnmapViewOfFile(v);
    return 42;
}
static void test_sec_reserve(const char *self)
{
    DWORD st, pr, ap; SIZE_T sz;
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x30000, NULL);
    CHECK(s != NULL);
    if (!s) return;
    BYTE *a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0), *b = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
    BYTE *d = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0x10000, 0x10000);
    CHECK(a && b && d);
    if (!a || !b || !d) return;
    /* reserved: no protection, the view's own as allocation protection, the whole view one region */
    CHECK(reserve_query(a, &st, &pr, &sz, &ap));
    CHECK_EQ(st, MEM_RESERVE); CHECK_EQ(pr, 0); CHECK_EQ(sz, 0x30000); CHECK_EQ(ap, PAGE_READWRITE);
    CHECK(reserve_query(b + 0x2FFFF, &st, &pr, &sz, &ap) && st == MEM_RESERVE && ap == PAGE_READONLY);
    CHECK(IsBadReadPtr(a, 1) && IsBadReadPtr(a + 0x2FFFF, 1) && IsBadWritePtr(a + 0x10000, 1));
    SetLastError(0xdeadbeef);   /* reserved pages take no protection change: STATUS_NOT_COMMITTED */
    CHECK(!VirtualProtect(a, 0x1000, PAGE_READONLY, &pr) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdeadbeef);   /* a commit past the end of the view: not in this allocation */
    CHECK(!VirtualAlloc(a + 0x2F000, 0x2000, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(reserve_query(a + 0x2F000, &st, &pr, &sz, &ap) && st == MEM_RESERVE);
    /* one byte in the middle of a page commits that page, only it */
    CHECK(VirtualAlloc(a + 0x10800, 1, MEM_COMMIT, PAGE_READWRITE) == a + 0x10000);
    CHECK(reserve_query(a + 0x10000, &st, &pr, &sz, &ap));
    CHECK_EQ(st, MEM_COMMIT); CHECK_EQ(pr, PAGE_READWRITE); CHECK_EQ(sz, 0x1000);
    CHECK(reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x10000);
    CHECK(reserve_query(a + 0x11000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x1F000);
    CHECK(!IsBadWritePtr(a + 0x10000, 0x1000) && IsBadReadPtr(a + 0x11000, 1) && IsBadReadPtr(a + 0xFFFF, 1));
    a[0x10000] = 0x11; a[0x10FFF] = 0x22;
    /* committed in the section: views mapped before the commit report the page committed (b) and reach it (d, the
     * first touch: no access violation) */
    CHECK(reserve_query(b + 0x10000, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READONLY && sz == 0x1000);
    CHECK(b[0x10000] == 0x11 && b[0x10FFF] == 0x22);
    CHECK(IsBadReadPtr(b + 0x11000, 1));
    d[0xFFF] = 0x33;
    CHECK(a[0x10FFF] == 0x33);
    CHECK(reserve_query(d, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READWRITE && sz == 0x1000);
    CHECK(reserve_query(d + 0x1000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0xF000);
    CHECK(UnmapViewOfFile(d));
    a[0x10FFF] = 0x22;
    /* a view mapped after the commit: the page committed, the rest reserved */
    BYTE *c = MapViewOfFile(s, FILE_MAP_READ, 0, 0x10000, 0x20000);
    CHECK(c != NULL);
    if (c) {
        CHECK(reserve_query(c, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x1000 && c[0xFFF] == 0x22);
        CHECK(reserve_query(c + 0x1000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x1F000);
        CHECK(UnmapViewOfFile(c));
    }
    /* committing a committed page again keeps its data */
    CHECK(VirtualAlloc(a + 0x10000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + 0x10000 && a[0x10000] == 0x11);
    SetLastError(0xdeadbeef);   /* no decommit of a view */
    CHECK(!VirtualFree(a + 0x10000, 0x1000, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a view that outlives the section handle keeps working, commits too */
    CloseHandle(s);
    CHECK(VirtualAlloc(a + 0x20000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + 0x20000);
    a[0x20000] = 9;
    CHECK(b[0x20000] == 9);
    CHECK(UnmapViewOfFile(a) && UnmapViewOfFile(b));
    /* SEC_COMMIT: committed from the start (unchanged) */
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_COMMIT, 0, 0x2000, NULL);
    a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(a && reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x2000);
    if (a) { a[0x1FFF] = 1; UnmapViewOfFile(a); }
    CloseHandle(s);
    /* a file's section: SEC_RESERVE has no effect, its views are committed */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"rsv", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    s = f != INVALID_HANDLE_VALUE ? CreateFileMappingW(f, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x2000, NULL) : NULL;
    a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(a && reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READWRITE);
    if (a) { a[0] = 1; a[0x1FFF] = 2; UnmapViewOfFile(a); }
    CloseHandle(s); CloseHandle(f);
    /* a named section: views committed (its commit state would not reach the other processes) */
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x4000, L"tt_vm_reserve_named");
    a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(a && reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x4000);
    if (a) { a[0x3FFF] = 1; UnmapViewOfFile(a); }
    CloseHandle(s);
    /* a section handed to another process: its views there committed, and what it writes reaches this process's view
     * mapped before, as committed pages (no access violation) */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE | SEC_RESERVE, 0, 0x4000, NULL);
    a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(a != NULL);
    if (a) {
        CHECK(VirtualAlloc(a + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + 0x1000);
        a[0x1000] = 0x5A;
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof cmd, "\"%s\" reserve %Ix", self, (ULONG_PTR)s);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        DWORD code = 0;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        }
        CHECK_EQ(code, 42);
        CHECK(a[0x2000] == 0x77);
        CHECK(reserve_query(a + 0x3000, &st, &pr, &sz, &ap) && st == MEM_COMMIT);
        UnmapViewOfFile(a);
    }
    CloseHandle(s);
}

/* ---- SEC_RESERVE, review 247: executable views, commit kept without views, CommitSize, query cost, AV once ---- */
static const BYTE ret_1234[] = { 0xB8, 0x34, 0x12, 0x00, 0x00, 0xC3 };   /* mov eax, 0x1234; ret (x64 and i386) */
static int call_code(const void *p) { return ((int (*)(void))(ULONG_PTR)p)(); }
static volatile LONG rv_av_count; static volatile ULONG_PTR rv_av_info0, rv_av_info1; static BYTE *rv_av_page;
static LONG CALLBACK rv_av_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->NumberParameters < 2 || !rv_av_page ||
        r->ExceptionInformation[1] < (ULONG_PTR)rv_av_page || r->ExceptionInformation[1] >= (ULONG_PTR)rv_av_page + 0x1000) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&rv_av_count);
    rv_av_info0 = r->ExceptionInformation[0]; rv_av_info1 = r->ExceptionInformation[1];
    DWORD old;
    VirtualProtect(rv_av_page, 0x1000, PAGE_READWRITE, &old);   /* the access goes through when retried */
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_sec_reserve_exec(void)
{
    DWORD st, pr, ap; SIZE_T sz;
    /* Bug (review 247 H1): pages of a view mapped with FILE_MAP_EXECUTE were committed without execute access: the
     * .NET 7+ W^X double mapping (an RW view writes the code, an RX view of the same section runs it) faulted */
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_RESERVE, 0, 0x20000, NULL);
    CHECK(s != NULL);
    if (!s) return;
    BYTE *x = MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), *w = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(x && w);
    if (!x || !w) { CloseHandle(s); return; }
    CHECK(reserve_query(x, &st, &pr, &sz, &ap) && st == MEM_RESERVE && pr == 0 && sz == 0x20000);
    CHECK_EQ(ap, PAGE_EXECUTE_READ);
    CHECK(reserve_query(w, &st, &pr, &sz, &ap) && ap == PAGE_READWRITE);
    /* the commit protection within the view's (review 247 L1): no write in an RX view, no execute in an RW one */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(x, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(x, 0x1000, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(w, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READ) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(reserve_query(x, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x20000);   /* the failures left it reserved */
    /* write through the RW view, run through the RX view mapped before (the first touch picks the page up) */
    CHECK(VirtualAlloc(w, 0x1000, MEM_COMMIT, PAGE_READWRITE) == w);
    memcpy(w + 0xFFA, ret_1234, sizeof ret_1234);   /* the last bytes of the page */
    FlushInstructionCache(GetCurrentProcess(), x, 0x1000);
    CHECK_EQ(call_code(x + 0xFFA), 0x1234);
    CHECK(reserve_query(x, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x1000);
    CHECK_EQ(pr, PAGE_EXECUTE_READ);
    /* a commit through the RX view itself (execute-read: within it), then code written there through the RW view
     * (picked up by its query first) */
    CHECK(VirtualAlloc(x + 0x1000, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READ) == x + 0x1000);
    CHECK(reserve_query(w + 0x1000, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READWRITE);
    memcpy(w + 0x1000, ret_1234, sizeof ret_1234);
    CHECK_EQ(call_code(x + 0x1000), 0x1234);
    /* an executable view mapped after the commit: the pages picked up at the map are executable; one mapped with
     * write and execute: PAGE_EXECUTE_READWRITE, code written and run through it */
    BYTE *x2 = MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0x10000);
    BYTE *xw = MapViewOfFile(s, FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 0);
    CHECK(x2 && xw);
    if (x2) {
        CHECK(reserve_query(x2, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_EXECUTE_READ && sz == 0x2000);
        CHECK_EQ(call_code(x2 + 0xFFA), 0x1234);
        CHECK(reserve_query(x2 + 0x2000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0xE000);
        UnmapViewOfFile(x2);
    }
    if (xw) {
        CHECK(reserve_query(xw, &st, &pr, &sz, &ap) && st == MEM_COMMIT && ap == PAGE_EXECUTE_READWRITE);
        CHECK_EQ(pr, PAGE_EXECUTE_READWRITE);
        CHECK(VirtualAlloc(xw + 0x1F000, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE) == xw + 0x1F000);
        memcpy(xw + 0x1FFFA, ret_1234, sizeof ret_1234);   /* the last bytes of the section */
        FlushInstructionCache(GetCurrentProcess(), xw + 0x1F000, 0x1000);
        CHECK_EQ(call_code(xw + 0x1FFFA), 0x1234);
        CHECK_EQ(call_code(x + 0x1FFFA), 0x1234);
        UnmapViewOfFile(xw);
    }
    /* a page of the RX view another view committed, not touched here yet: VirtualProtect takes it (review 247 L2;
     * was ERROR_INVALID_ADDRESS) */
    CHECK(VirtualAlloc(w + 0x3000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == w + 0x3000);
    CHECK(VirtualProtect(x + 0x3000, 0x1000, PAGE_READONLY, &pr) && pr == PAGE_EXECUTE_READ);
    CHECK(reserve_query(x + 0x3000, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READONLY);
    /* a write to a committed read-only page of a reserve view: one access violation (write, the address), not a
     * page picked up again (review 247 M3) */
    void *veh = AddVectoredExceptionHandler(1, rv_av_veh);
    rv_av_page = w + 0x3000; rv_av_count = 0;
    CHECK(VirtualProtect(w + 0x3000, 0x1000, PAGE_READONLY, &pr) && pr == PAGE_READWRITE);
    ((volatile BYTE *)w)[0x3010] = 0x66;
    CHECK_EQ(rv_av_count, 1); CHECK_EQ(rv_av_info0, 1); CHECK_EQ(rv_av_info1, (ULONG_PTR)w + 0x3010);
    CHECK(x[0x3010] == 0x66);
    rv_av_page = NULL;
    RemoveVectoredExceptionHandler(veh);
    CHECK(UnmapViewOfFile(x) && UnmapViewOfFile(w));
    CloseHandle(s);
    /* a section without SEC_RESERVE (regression check): the executable view reports PAGE_EXECUTE_READ and runs code
     * the RW view wrote; FILE_MAP_COPY views are PAGE_WRITECOPY */
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 0x2000, NULL);
    x = s ? MapViewOfFile(s, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0) : NULL;
    w = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    BYTE *c = s ? MapViewOfFile(s, FILE_MAP_COPY, 0, 0, 0) : NULL;
    CHECK(x && w && c);
    if (x && w && c) {
        memcpy(w + 0x1FFA, ret_1234, sizeof ret_1234);
        FlushInstructionCache(GetCurrentProcess(), x, 0x2000);
        CHECK_EQ(call_code(x + 0x1FFA), 0x1234);
        CHECK(reserve_query(x, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x2000);
        CHECK_EQ(pr, PAGE_EXECUTE_READ); CHECK_EQ(ap, PAGE_EXECUTE_READ);
        CHECK(reserve_query(c, &st, &pr, &sz, &ap) && pr == PAGE_WRITECOPY && ap == PAGE_WRITECOPY);
        SetLastError(0xdeadbeef);   /* a commit over a plain read-only view: no write access through it (L1) */
        CHECK(!VirtualAlloc(x, 0x1000, MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(VirtualAlloc(x, 0x1000, MEM_COMMIT, PAGE_READONLY) == x);
    }
    if (x) UnmapViewOfFile(x);
    if (w) UnmapViewOfFile(w);
    if (c) UnmapViewOfFile(c);
    CloseHandle(s);
}
static void test_sec_reserve_lifetime(void)
{
    DWORD st, pr, ap; SIZE_T sz;
    /* Bug (review 247 M1): the commit state lived only while views existed; with all of them unmapped, pages that were
     * committed but never written came back reserved (a write: access violation). Windows: the section keeps them. */
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x40000, NULL);
    CHECK(s != NULL);
    if (!s) return;
    BYTE *a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(a != NULL);
    if (!a) { CloseHandle(s); return; }
    CHECK(VirtualAlloc(a, 0x2000, MEM_COMMIT, PAGE_READWRITE) == a);   /* page 0 written, page 1 not */
    CHECK(VirtualAlloc(a + 0x3F000, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + 0x3F000);   /* the last page, not written */
    a[0] = 0x42;
    CHECK(UnmapViewOfFile(a));
    a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(a != NULL);
    if (a) {
        CHECK(reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_COMMIT && pr == PAGE_READWRITE);
        CHECK_EQ(sz, 0x2000);
        CHECK(reserve_query(a + 0x2000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x3D000);
        CHECK(reserve_query(a + 0x3F000, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x1000);
        CHECK(a[0] == 0x42 && a[0x1000] == 0);
        CHECK(!IsBadWritePtr(a + 0x1000, 0x1000) && !IsBadWritePtr(a + 0x3FFFF, 1));
        if (!IsBadWritePtr(a + 0x1FFF, 1) && !IsBadWritePtr(a + 0x3FFFF, 1)) { a[0x1FFF] = 1; a[0x3FFFF] = 2; }
        CHECK(IsBadReadPtr(a + 0x2000, 1));
        CHECK(UnmapViewOfFile(a));
    }
    /* the section handle closed while a view lives: the view keeps the commit state, a view of a new section starts
     * reserved (no state taken over from the old one) */
    a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CloseHandle(s);
    CHECK(a && a[0] == 0x42 && a[0x3FFFF] == 2);
    if (a) UnmapViewOfFile(a);
    for (int round = 0; round < 3; round++) {
        s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x40000, NULL);
        a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        CHECK(a && reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x40000);
        if (a) { CHECK(VirtualAlloc(a, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a); a[0] = 1; UnmapViewOfFile(a); }
        CloseHandle(s);
    }
    /* a section with a size not a whole number of pages: its last, partial page commits like the rest */
    s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x1801, NULL);
    a = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(a != NULL);
    if (a) {
        CHECK(reserve_query(a, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == 0x2000);
        CHECK(VirtualAlloc(a + 0x1800, 1, MEM_COMMIT, PAGE_READWRITE) == a + 0x1000);
        a[0x1800] = 7;
        UnmapViewOfFile(a);
        a = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
        CHECK(a && reserve_query(a + 0x1000, &st, &pr, &sz, &ap) && st == MEM_COMMIT && a[0x1800] == 7);
        if (a) UnmapViewOfFile(a);
    }
    CloseHandle(s);
}
static void test_sec_reserve_ntmap(void)
{
    /* Bug (review 247 M2): NtMapViewOfSection's CommitSize was ignored: the first pages of a SEC_RESERVE section's view
     * stayed reserved. Windows: they come out committed with the view's protection. */
    NTSTATUS (WINAPI *map)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtMapViewOfSection");
    NTSTATUS (WINAPI *unmap)(HANDLE, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtUnmapViewOfSection");
    CHECK(map && unmap);
    if (!map || !unmap) return;
    DWORD st, pr, ap; SIZE_T sz;
    static const struct { SIZE_T commit, view; ULONG prot; SIZE_T committed; } cases[] = {
        { 0x1000, 0, PAGE_READWRITE, 0x1000 },   /* page 0 committed, page 1 reserved */
        { 1, 0, PAGE_READONLY, 0x1000 },          /* rounded up to the page */
        { 0x1001, 0x10000, PAGE_EXECUTE_READ, 0x2000 },
        { 0x10000, 0x10000, PAGE_READWRITE, 0x10000 },   /* the whole view */
        { 0, 0, PAGE_READWRITE, 0 },               /* none */
    };
    for (int k = 0; k < (int)(sizeof cases / sizeof cases[0]); k++) {
        /* a fresh section each time: commit stays in the section */
        HANDLE t = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE | SEC_RESERVE, 0, 0x20000, NULL);
        void *b = NULL; SIZE_T n = cases[k].view;
        CHECK_EQ(map(t, GetCurrentProcess(), &b, 0, cases[k].commit, NULL, &n, 1, 0, cases[k].prot), 0);
        if (!b) { CloseHandle(t); continue; }
        CHECK_EQ(n, cases[k].view ? cases[k].view : 0x20000);
        CHECK(reserve_query(b, &st, &pr, &sz, &ap));
        if (cases[k].committed) {
            CHECK_EQ(st, MEM_COMMIT); CHECK_EQ(sz, cases[k].committed); CHECK_EQ(pr, cases[k].prot);
            if (cases[k].committed < n)
                CHECK(reserve_query((BYTE *)b + cases[k].committed, &st, &pr, &sz, &ap) && st == MEM_RESERVE);
        } else CHECK_EQ(st, MEM_RESERVE);
        CHECK_EQ(unmap(GetCurrentProcess(), b), 0);
        CloseHandle(t);
    }
    /* a section without SEC_RESERVE: CommitSize changes nothing (all committed) */
    HANDLE c = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x4000, NULL);
    void *b = NULL; SIZE_T n = 0;
    CHECK_EQ(map(c, GetCurrentProcess(), &b, 0, 0x1000, NULL, &n, 1, 0, PAGE_READWRITE), 0);
    CHECK(b && reserve_query(b, &st, &pr, &sz, &ap) && st == MEM_COMMIT && sz == 0x4000);
    if (b) unmap(GetCurrentProcess(), b);
    CloseHandle(c);
}
#ifdef _WIN64
static void test_sec_reserve_query_cost(void)
{
    /* Bug (review 247 M3): every VirtualQuery on a reserved run of a SEC_RESERVE view rescanned the commit bitmap over
     * the whole run (64 GB: milliseconds per call). Now only after a commit. */
    DWORD st, pr, ap; SIZE_T sz;
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 16, 0, NULL);   /* 64 GB */
    CHECK(s != NULL);
    if (!s) return;
    BYTE *a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0), *b = MapViewOfFile(s, FILE_MAP_READ, 0, 0, 0);
    CHECK(a && b);
    if (a && b) {
        ULONG_PTR last = ((ULONG_PTR)16 << 32) - 0x1000;
        CHECK(VirtualAlloc(a + last, 0x1000, MEM_COMMIT, PAGE_READWRITE) == a + last);
        a[last + 0xFFF] = 5;
        CHECK(reserve_query(b + 0x1000, &st, &pr, &sz, &ap) && st == MEM_RESERVE && sz == last - 0x1000);   /* the pick-up */
        CHECK(reserve_query(b + last, &st, &pr, &sz, &ap) && st == MEM_COMMIT && b[last + 0xFFF] == 5);
        LARGE_INTEGER f, t0, t1;
        QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
        int ok = 1;
        for (int k = 0; k < 200; k++) ok &= reserve_query(b + 0x1000 + (ULONG_PTR)k * 0x10000, &st, &pr, &sz, &ap) && st == MEM_RESERVE;
        QueryPerformanceCounter(&t1);
        double us = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)f.QuadPart / 200;
        CHECK(ok);
        if (us >= 50) printf("FAIL: VirtualQuery on a 64 GB reserve view: %.1f us per call\n", us), fails++;
    }
    if (a) UnmapViewOfFile(a);
    if (b) UnmapViewOfFile(b);
    CloseHandle(s);
}
#endif

/* FlushInstructionCache: nothing to flush on x86, but Windows' checks: a process handle with PROCESS_VM_WRITE, a range
 * that does not wrap (bug: NtFlushInstructionCache answered STATUS_SUCCESS for any handle) */
static void test_flush_icache(void)
{
    typedef NTSTATUS (WINAPI *flush_fn)(HANDLE, const void *, SIZE_T);
    flush_fn nt = (flush_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtFlushInstructionCache");
    HANDLE self = GetCurrentProcess(), ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE ro = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    HANDLE rw = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
    static BYTE code[64];
    CHECK(FlushInstructionCache(self, code, sizeof code) && FlushInstructionCache(self, NULL, 0));
    CHECK(rw && FlushInstructionCache(rw, code, sizeof code));
    SetLastError(0); CHECK(!FlushInstructionCache(ev, code, sizeof code) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!FlushInstructionCache(NULL, code, sizeof code) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(ro && !FlushInstructionCache(ro, code, sizeof code) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0); CHECK(!FlushInstructionCache(self, code, (SIZE_T)-1) && GetLastError() == ERROR_NOACCESS);
    CHECK(nt != NULL);
    if (nt) {
        CHECK_EQ(nt(self, code, sizeof code), 0);
        CHECK_EQ(nt(self, NULL, 0), 0);
        CHECK_EQ(nt(rw, code, sizeof code), 0);
        CHECK_EQ((ULONG)nt(ev, code, 1), 0xC0000024);              /* STATUS_OBJECT_TYPE_MISMATCH */
        CHECK_EQ((ULONG)nt((HANDLE)(ULONG_PTR)0x7ff0, code, 1), 0xC0000008);   /* STATUS_INVALID_HANDLE */
        CHECK_EQ((ULONG)nt(ro, code, 1), 0xC0000022);              /* STATUS_ACCESS_DENIED */
        CHECK_EQ((ULONG)nt(self, code, (SIZE_T)-1), 0xC0000005);   /* STATUS_ACCESS_VIOLATION */
    }
    /* the Zw name runs the same checks (i386 has no Zw->Nt fallback, only explicit exports) */
    flush_fn zw = (flush_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "ZwFlushInstructionCache");
    CHECK(zw && (ULONG)zw((HANDLE)(ULONG_PTR)0x7ff0, code, 1) == 0xC0000008 && zw(self, code, sizeof code) == 0);
    CloseHandle(ev); CloseHandle(ro); CloseHandle(rw);
}

/* QueryWorkingSet / K32QueryWorkingSet / NtQueryVirtualMemory(MemoryWorkingSetInformation): every resident page with
 * its MM protection; a short buffer gets the count and ERROR_BAD_LENGTH (bug: missing, libcef.dll's import failed) */
_Static_assert(sizeof(PSAPI_WORKING_SET_BLOCK) == sizeof(void *), "one ULONG_PTR per block");
_Static_assert(offsetof(PSAPI_WORKING_SET_INFORMATION, WorkingSetInfo) == sizeof(void *), "the count, then the blocks");
static const PSAPI_WORKING_SET_BLOCK *ws_find(const PSAPI_WORKING_SET_INFORMATION *ws, const void *p)
{
    for (ULONG_PTR i = 0; i < ws->NumberOfEntries; i++)
        if (ws->WorkingSetInfo[i].VirtualPage == (ULONG_PTR)p >> 12) return &ws->WorkingSetInfo[i];
    return NULL;
}
#ifndef _WIN64
/* H1 regression: on i386 LAA (PROTON_FORCE_LARGE_ADDRESS_AWARE=1), [stack] and top-down allocations sit >= 0xFFC00000;
 * QueryWorkingSet must not wrap modulo 2^32 and hang. */
static int ws_laa_child(void)
{
    typedef BOOL (WINAPI *qws_fn)(HANDLE, void *, DWORD);
    qws_fn k32 = (qws_fn)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32QueryWorkingSet");
    if (!k32) return 1;
    SYSTEM_INFO si; GetSystemInfo(&si);
    if ((ULONG_PTR)si.lpMaximumApplicationAddress < 0xFFC00000u) {
        printf("FAIL: ws_laa max app addr %p\n", si.lpMaximumApplicationAddress);
        return 2;
    }
    /* Place a committed page at >= 0xFFC00000 where `a += 4 MiB` would wrap modulo 2^32. */
    BYTE *hi = NULL;
    for (ULONG_PTR a = 0xFFFD0000u; a >= 0xFFC00000u && !hi; a -= 0x10000u)
        hi = VirtualAlloc((void *)a, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!hi) { printf("FAIL: ws_laa VirtualAlloc >= 0xFFC00000 failed\n"); return 3; }
    hi[0] = 0x5A;
    DWORD size = 1 << 22;
    PSAPI_WORKING_SET_INFORMATION *ws = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ws) return 4;
    memset(ws, 0, size);
    if (!k32(GetCurrentProcess(), ws, size)) { printf("FAIL: ws_laa QueryWorkingSet err %lu\n", GetLastError()); return 5; }
    if (ws->NumberOfEntries <= 4) { printf("FAIL: ws_laa entries %Iu\n", ws->NumberOfEntries); return 6; }
    if (!ws_find(ws, hi) || !ws_find(ws, &si)) { printf("FAIL: ws_laa missing hi=%p or stack=%p\n", hi, &si); return 7; }
    VirtualFree(ws, 0, MEM_RELEASE);
    VirtualFree(hi, 0, MEM_RELEASE);
    return 44;
}
#endif
static void test_working_set(const char *self)
{
    (void)self;
    typedef BOOL (WINAPI *qws_fn)(HANDLE, void *, DWORD);
    qws_fn k32 = (qws_fn)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32QueryWorkingSet");
    qws_fn ps = (qws_fn)(void *)GetProcAddress(LoadLibraryA("psapi.dll"), "QueryWorkingSet");
    qws_fn kb = (qws_fn)(void *)GetProcAddress(LoadLibraryA("kernelbase.dll"), "QueryWorkingSet");
    CHECK(k32 && ps && kb);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryWorkingSet") == NULL);   /* kernelbase's name only */
    if (!k32 || !ps || !kb) return;
    HANDLE self_proc = GetCurrentProcess();
    BYTE *mem = VirtualAlloc(NULL, 16 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (!mem) return;
    mem[0] = 1; mem[5 * 4096] = 1; mem[15 * 4096 + 4095] = 1;
    DWORD old; CHECK(VirtualProtect(mem + 5 * 4096, 4096, PAGE_READONLY, &old));
    DWORD size = 1 << 22;
    PSAPI_WORKING_SET_INFORMATION *ws = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memset(ws, 0, size);   /* resident before the call */
    CHECK(k32(self_proc, ws, size));
    CHECK(ws->NumberOfEntries > 4 && ws->NumberOfEntries < (size - sizeof(ULONG_PTR)) / sizeof(ULONG_PTR));
    const PSAPI_WORKING_SET_BLOCK *b0 = ws_find(ws, mem), *b5 = ws_find(ws, mem + 5 * 4096), *b15 = ws_find(ws, mem + 15 * 4096);
    CHECK(b0 && b0->Protection == 4 /* MM_READWRITE */ && !b0->Shared);
    CHECK(b5 && b5->Protection == 1 /* MM_READONLY */);
    CHECK(b15 && b15->Protection == 4);
    CHECK(!ws_find(ws, mem + 4096) && !ws_find(ws, mem + 14 * 4096));   /* never touched: not resident */
    const PSAPI_WORKING_SET_BLOCK *code = ws_find(ws, (void *)test_working_set);   /* running: resident image code */
    CHECK(code && code->Shared && (code->Protection == 3 /* MM_EXECUTE_READ */ || code->Protection == 7 /* EXECUTE_WRITECOPY */));
    CHECK(ws_find(ws, ws) != NULL);   /* the buffer itself */
    /* the same answer through psapi, kernelbase and an opened handle with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ */
    CHECK(ps(self_proc, ws, size) && ws_find(ws, mem + 5 * 4096));
    CHECK(kb(self_proc, ws, size) && ws_find(ws, mem));
    HANDLE qr = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    CHECK(qr && k32(qr, ws, size) && ws_find(ws, mem));
    /* a buffer for two entries: FALSE, ERROR_BAD_LENGTH, NumberOfEntries is the count needed and partial entries are filled */
    ULONG_PTR small[3] = { 0, 0xAA, 0xBB };
    SetLastError(0); CHECK(!k32(self_proc, small, sizeof small) && GetLastError() == ERROR_BAD_LENGTH && small[0] > 4);
    CHECK(small[1] != 0xAA && small[2] != 0xBB && (small[1] >> 12) < (small[2] >> 12));
    small[0] = 0; SetLastError(0);
    CHECK(!k32(self_proc, small, sizeof(ULONG_PTR)) && GetLastError() == ERROR_BAD_LENGTH && small[0] > 4);
    small[0] = 0x77; SetLastError(0);   /* shorter than the count: nothing written */
    CHECK(!k32(self_proc, small, sizeof(ULONG_PTR) - 1) && GetLastError() == ERROR_BAD_LENGTH && small[0] == 0x77);
    SetLastError(0); CHECK(!k32(self_proc, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH);
    SetLastError(0); CHECK(!k32(self_proc, NULL, 64) && GetLastError() == ERROR_NOACCESS);
    /* H3: read-only, unmapped, partially-unwritable, and unaligned buf/ret pointers fail cleanly or succeed without faulting */
    SetLastError(0); CHECK(!k32(self_proc, mem + 5 * 4096, 64) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0); CHECK(!k32(self_proc, (void *)(ULONG_PTR)0x1234, 64) && GetLastError() == ERROR_NOACCESS);
    /* buffer straddling from writable page 4 into read-only page 5 */
    SetLastError(0); CHECK(!k32(self_proc, mem + 5 * 4096 - 16, 64) && GetLastError() == ERROR_NOACCESS);
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, NULL, 1, mem + 5 * 4096, 64, NULL), 0xC0000005);
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, NULL, 1, (void *)(ULONG_PTR)0x1234, 64, NULL), 0xC0000005);
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, NULL, 1, ws, size, (SIZE_T *)(mem + 5 * 4096)), 0xC0000005);
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, NULL, 1, ws, size, (SIZE_T *)(ULONG_PTR)0x1234), 0xC0000005);
    /* sibling NtQueryVirtualMemory classes: unwritable buf/ret must return STATUS_ACCESS_VIOLATION */
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, mem, 0, mem + 5 * 4096, sizeof(MEMORY_BASIC_INFORMATION), NULL), 0xC0000005);
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, mem, 0, ws, sizeof(MEMORY_BASIC_INFORMATION), (SIZE_T *)(mem + 5 * 4096)), 0xC0000005);
    /* unaligned buf and unaligned ret */
    char unaligned_ret[sizeof(SIZE_T) + 4];
    memset(unaligned_ret, 0, sizeof unaligned_ret);
    CHECK_EQ(pNtQueryVirtualMemory(self_proc, NULL, 1, (char *)ws + 1, size - 16, (SIZE_T *)(unaligned_ret + 1)), 0);
    ULONG_PTR u_cnt = 0; SIZE_T u_ret = 0;
    memcpy(&u_cnt, (char *)ws + 1, sizeof u_cnt);
    memcpy(&u_ret, unaligned_ret + 1, sizeof u_ret);
    CHECK(u_cnt > 4 && u_ret == sizeof(ULONG_PTR) * (u_cnt + 1));
    /* handles: not a process, NULL, without PROCESS_VM_READ */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    SetLastError(0); CHECK(!k32(ev, ws, size) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!k32(NULL, ws, size) && GetLastError() == ERROR_INVALID_HANDLE);
    HANDLE q = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    SetLastError(0); CHECK(q && !k32(q, ws, size) && GetLastError() == ERROR_ACCESS_DENIED);
    /* the native call: the status, NumberOfEntries and the length returned (including on STATUS_INFO_LENGTH_MISMATCH) */
    SIZE_T ret = 0;
    CHECK_EQ(pNtQueryVirtualMemory(self_proc, NULL, 1 /* MemoryWorkingSetInformation */, ws, size, &ret), 0);
    CHECK_EQ(ret, sizeof(ULONG_PTR) * (ws->NumberOfEntries + 1));
    ret = 0xDEADBEEFu;
    CHECK_EQ((ULONG)pNtQueryVirtualMemory(self_proc, NULL, 1, small, sizeof small, &ret), 0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    CHECK_EQ(ret, (SIZE_T)0xDEADBEEFu);   /* Win11 26100 leaves ReturnLength unchanged on STATUS_INFO_LENGTH_MISMATCH */
#ifndef _WIN64
    /* H1: copy vm.exe with IMAGE_FILE_LARGE_ADDRESS_AWARE set so top-down/stack pages lie >= 0xFFC00000 */
    {
        char tmpdir[MAX_PATH], laa_exe[MAX_PATH];
        DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
        CHECK(n > 0 && n < sizeof tmpdir - 32);
        snprintf(laa_exe, sizeof laa_exe, "%svm_laa_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
        CHECK(CopyFileA(self, laa_exe, FALSE));
        HANDLE fh = CreateFileA(laa_exe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE);
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD pe = 0, got = 0; WORD ch = 0;
            SetFilePointer(fh, 0x3C, NULL, FILE_BEGIN);
            CHECK(ReadFile(fh, &pe, sizeof pe, &got, NULL) && got == sizeof pe);
            SetFilePointer(fh, (LONG)(pe + 22), NULL, FILE_BEGIN);
            CHECK(ReadFile(fh, &ch, sizeof ch, &got, NULL) && got == sizeof ch);
            ch |= 0x0020;   /* IMAGE_FILE_LARGE_ADDRESS_AWARE */
            SetFilePointer(fh, (LONG)(pe + 22), NULL, FILE_BEGIN);
            CHECK(WriteFile(fh, &ch, sizeof ch, &got, NULL) && got == sizeof ch);
            CloseHandle(fh);
            run_child(laa_exe, "ws_laa", 44, __LINE__);
        }
        DeleteFileA(laa_exe);
    }
#endif
    CloseHandle(ev); CloseHandle(q); CloseHandle(qr);
    VirtualFree(ws, 0, MEM_RELEASE); VirtualFree(mem, 0, MEM_RELEASE);
}

/* Topic 367 (Batch 2): Windows-parity regression tests for VM, Sections & WriteWatch
 * (A4, A24, A25, B7, C3, C5, C14). */
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } P367_OA;
typedef struct { ULONGLONG Type; union { ULONGLONG ULong64; void *Pointer; SIZE_T Size; HANDLE Handle; ULONG ULong; }; } P367_EXTP;
typedef struct { void *Lowest, *Highest; SIZE_T Alignment; } P367_AREQ;
typedef struct { void *VirtualAddress; SIZE_T NumberOfBytes; } P367_RANGE;
typedef struct { ULONG_PTR Offset; ULONG_PTR Flags; } P367_CFG_INFO;
typedef struct {
    ULONG NumberOfEntries;
    ULONG Reserved;
    ULONG *NumberOfEntriesProcessed;
    P367_CFG_INFO *CallTargetInfo;
    void *Section;
    ULONGLONG FileOffset;
} P367_CFG_LIST;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} P367_OBJ_BASIC;

static void p367_arm_guard(void *gp)
{
    DWORD old = 0;
    CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &old));
}
static ACCESS_MASK p367_granted(HANDLE h)
{
    typedef NTSTATUS (WINAPI *qo_fn)(HANDLE, ULONG, void *, ULONG, ULONG *);
    static qo_fn pQo;
    if (!pQo) pQo = (qo_fn)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    P367_OBJ_BASIC bi;
    memset(&bi, 0xCC, sizeof bi);
    ULONG ret = 0;
    CHECK(pQo && pQo(h, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &ret) == 0);
    return bi.GrantedAccess;
}

static void test_parity_vm_sections_ww(void)
{
    const ULONG ST_AV = 0xC0000005u, ST_GUARD = 0x80000001u, ST_INV_H = 0xC0000008u,
                ST_DENIED = 0xC0000022u, ST_TYPE = 0xC0000024u;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    typedef NTSTATUS (WINAPI *alloc_ex_fn)(HANDLE, void **, SIZE_T *, ULONG, ULONG, const P367_EXTP *, ULONG);
    typedef NTSTATUS (WINAPI *csec_fn)(HANDLE *, ACCESS_MASK, const P367_OA *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *csec_ex_fn)(HANDLE *, ACCESS_MASK, const P367_OA *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE, const P367_EXTP *, ULONG);
    typedef NTSTATUS (WINAPI *osec_fn)(HANDLE *, ACCESS_MASK, const P367_OA *);
    typedef NTSTATUS (WINAPI *map_fn)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, const LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *map_ex_fn)(HANDLE, HANDLE, void **, const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, const P367_EXTP *, ULONG);
    typedef NTSTATUS (WINAPI *unmap_fn)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *unmap_ex_fn)(HANDLE, void *, ULONG);
    typedef NTSTATUS (WINAPI *lock_fn)(HANDLE, void **, SIZE_T *, ULONG);
    typedef NTSTATUS (WINAPI *flush_fn)(HANDLE, void **, SIZE_T *, void *);
    typedef NTSTATUS (WINAPI *setvm_fn)(HANDLE, ULONG, ULONG_PTR, void *, void *, ULONG);
    typedef NTSTATUS (WINAPI *gww_fn)(HANDLE, ULONG, void *, SIZE_T, void **, ULONG_PTR *, ULONG *);
    typedef NTSTATUS (WINAPI *rww_fn)(HANDLE, void *, SIZE_T);
    typedef HANDLE (WINAPI *cfm2_fn)(HANDLE, void *, ULONG, ULONG, ULONG, ULONG64, LPCWSTR, P367_EXTP *, ULONG);

    alloc_ex_fn pAllocEx = (alloc_ex_fn)(void *)GetProcAddress(nt, "NtAllocateVirtualMemoryEx");
    csec_fn pCreateSec = (csec_fn)(void *)GetProcAddress(nt, "NtCreateSection");
    csec_ex_fn pCreateSecEx = (csec_ex_fn)(void *)GetProcAddress(nt, "NtCreateSectionEx");
    osec_fn pOpenSec = (osec_fn)(void *)GetProcAddress(nt, "NtOpenSection");
    map_fn pMap = (map_fn)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    map_ex_fn pMapEx = (map_ex_fn)(void *)GetProcAddress(nt, "NtMapViewOfSectionEx");
    unmap_fn pUnmap = (unmap_fn)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    unmap_ex_fn pUnmapEx = (unmap_ex_fn)(void *)GetProcAddress(nt, "NtUnmapViewOfSectionEx");
    lock_fn pLock = (lock_fn)(void *)GetProcAddress(nt, "NtLockVirtualMemory");
    lock_fn pUnlock = (lock_fn)(void *)GetProcAddress(nt, "NtUnlockVirtualMemory");
    flush_fn pFlush = (flush_fn)(void *)GetProcAddress(nt, "NtFlushVirtualMemory");
    setvm_fn pSetVm = (setvm_fn)(void *)GetProcAddress(nt, "NtSetInformationVirtualMemory");
    gww_fn pGetWw = (gww_fn)(void *)GetProcAddress(nt, "NtGetWriteWatch");
    rww_fn pResetWw = (rww_fn)(void *)GetProcAddress(nt, "NtResetWriteWatch");
    cfm2_fn pCfm2 = kb ? (cfm2_fn)(void *)GetProcAddress(kb, "CreateFileMapping2") : NULL;
    CHECK(pAllocEx && pCreateSec && pCreateSecEx && pOpenSec && pMap && pMapEx &&
          pUnmap && pUnmapEx && pLock && pUnlock && pFlush && pSetVm && pGetWw && pResetWw && pCfm2);
    if (!(pAllocEx && pCreateSec && pCreateSecEx && pOpenSec && pMap && pMapEx &&
          pUnmap && pUnmapEx && pLock && pUnlock && pFlush && pSetVm && pGetWw && pResetWw && pCfm2))
        return;

    HANDLE self = GetCurrentProcess();
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE proc_q = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(ev && proc_q);

    BYTE *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *gp = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro && gp);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp));
#ifdef _WIN64
    void *kern_ptr = (void *)(ULONG_PTR)0x7FFFFFFF0000ULL;
    void *vsys_ptr = (void *)(ULONG_PTR)0xFFFFFFFFFF600000ULL;
#else
    void *kern_ptr = (void *)(ULONG_PTR)0xFFFFF000U;
    void *vsys_ptr = (void *)(ULONG_PTR)0xFFFFE000U;
#endif
    void *bad_ptr = (void *)(ULONG_PTR)0x100;

    /* ---- A4: NtAllocateVirtualMemory / Ex pointer probes ---- */
    {
        void *b = NULL; SIZE_T sz = 0x1000;
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, (void **)bad_ptr, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, &b, 0, (SIZE_T *)bad_ptr, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, (void **)ro, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, &b, 0, (SIZE_T *)ro, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, (void **)kern_ptr, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, &b, 0, (SIZE_T *)vsys_ptr, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, (void **)gp, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, &b, 0, (SIZE_T *)gp, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_GUARD);

        /* Self-overlapping MEM_COMMIT removing write access on *base/*size must not fault */
        BYTE *selfpg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(selfpg != NULL);
        if (selfpg) {
            void **pb = (void **)selfpg;
            SIZE_T *ps = (SIZE_T *)(selfpg + 16);
            *pb = selfpg; *ps = 4096;
            CHECK_EQ((ULONG)pNtAllocateVirtualMemory(self, pb, 0, ps, MEM_COMMIT, PAGE_READONLY), ST_AV);
            VirtualFree(selfpg, 0, MEM_RELEASE);
        }

        /* NtAllocateVirtualMemoryEx: bad base, size, params[], ADDR_REQ* */
        b = NULL; sz = 0x1000;
        CHECK_EQ((ULONG)pAllocEx(self, (void **)ro, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0), ST_AV);
        CHECK_EQ((ULONG)pAllocEx(self, &b, (SIZE_T *)kern_ptr, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0), ST_AV);
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, (const P367_EXTP *)bad_ptr, 1), ST_AV);
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, (const P367_EXTP *)kern_ptr, 1), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, (const P367_EXTP *)gp, 1), ST_GUARD);
        P367_EXTP ep; memset(&ep, 0, sizeof ep);
        ep.Type = 1; ep.Pointer = bad_ptr;
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1), ST_AV);
        ep.Pointer = kern_ptr;
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1), ST_AV);
        p367_arm_guard(gp);
        ep.Pointer = gp;
        CHECK_EQ((ULONG)pAllocEx(self, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &ep, 1), ST_GUARD);
    }

    /* ---- A4: NtCreateSection{,Ex} & NtOpenSection pointer probes ---- */
    {
        HANDLE h = NULL;
        LARGE_INTEGER maxsz; maxsz.QuadPart = 0x10000;
        CHECK_EQ((ULONG)pCreateSec((HANDLE *)bad_ptr, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        CHECK_EQ((ULONG)pCreateSec((HANDLE *)ro, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        CHECK_EQ((ULONG)pCreateSec((HANDLE *)kern_ptr, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pCreateSec((HANDLE *)gp, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, NULL, (const LARGE_INTEGER *)bad_ptr, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, NULL, (const LARGE_INTEGER *)kern_ptr, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, NULL, (const LARGE_INTEGER *)gp, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, (const P367_OA *)bad_ptr, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, (const P367_OA *)kern_ptr, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, (const P367_OA *)gp, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);

        P367_OA oa_bad_on = { sizeof(P367_OA), NULL, (UNICODE_STRING *)bad_ptr, 0, NULL, NULL };
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_bad_on, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        UNICODE_STRING u_bad_buf = { 16, 16, (PWSTR)bad_ptr };
        P367_OA oa_bad_buf = { sizeof(P367_OA), NULL, &u_bad_buf, 0, NULL, NULL };
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_bad_buf, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        P367_OA oa_bad_sd = { sizeof(P367_OA), NULL, NULL, 0, bad_ptr, NULL };
        CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_bad_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
        CHECK_EQ((ULONG)pCreateSecEx(&h, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL, (const P367_EXTP *)bad_ptr, 1), ST_AV);

        /* 367-review M1: nested pointers in absolute SD & offsets in self-relative SD must be probed */
        {
            SECURITY_DESCRIPTOR abs_sd;
            memset(&abs_sd, 0, sizeof abs_sd);
            abs_sd.Revision = 1;
            abs_sd.Owner = bad_ptr;
            P367_OA oa_sd = { sizeof oa_sd, NULL, NULL, 0, &abs_sd, NULL };
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
            abs_sd.Owner = kern_ptr;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
            p367_arm_guard(gp);
            abs_sd.Owner = gp;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);
            abs_sd.Owner = NULL; abs_sd.Group = bad_ptr;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
            abs_sd.Group = NULL; abs_sd.Control = SE_DACL_PRESENT; abs_sd.Dacl = (PACL)bad_ptr;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
            p367_arm_guard(gp);
            abs_sd.Dacl = (PACL)gp;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);
            abs_sd.Control = SE_SACL_PRESENT; abs_sd.Dacl = NULL; abs_sd.Sacl = (PACL)bad_ptr;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_sd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);

            /* Self-relative SD with offset into guard / noaccess / out-of-range page */
            BYTE *sd2 = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(sd2 != NULL);
            if (sd2) {
                SECURITY_DESCRIPTOR_RELATIVE *rsd = (SECURITY_DESCRIPTOR_RELATIVE *)sd2;
                memset(rsd, 0, sizeof *rsd);
                rsd->Revision = 1;
                rsd->Control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
                rsd->Owner = 0x1000;
                P367_OA oa_rsd = { sizeof oa_rsd, NULL, NULL, 0, rsd, NULL };
                p367_arm_guard(sd2 + 0x1000);
                CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_rsd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_GUARD);
                DWORD op = 0;
                CHECK(VirtualProtect(sd2 + 0x1000, 4096, PAGE_NOACCESS, &op));
                CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_rsd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
                rsd->Owner = 0; rsd->Dacl = 0x1000;
                CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_rsd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
                rsd->Dacl = 0x80000000u;   /* strictly above 2 GiB user limit on i386 non-LAA, unmapped on x64 */
                CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, &oa_rsd, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_AV);
                VirtualFree(sd2, 0, MEM_RELEASE);
            }
        }

        /* NtOpenSection: guard + kernel + non-KnownDll bad ObjectName/Buffer */
        const WCHAR nm[] = L"\\BaseNamedObjects\\tt_p367_probe_sec";
        UNICODE_STRING u_nm = { sizeof nm - 2, sizeof nm, (PWSTR)nm };
        P367_OA oa_nm = { sizeof oa_nm, NULL, &u_nm, 0, NULL, NULL };
        CHECK_EQ((ULONG)pOpenSec((HANDLE *)ro, SECTION_MAP_READ, &oa_nm), ST_AV);
        CHECK_EQ((ULONG)pOpenSec((HANDLE *)kern_ptr, SECTION_MAP_READ, &oa_nm), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pOpenSec((HANDLE *)gp, SECTION_MAP_READ, &oa_nm), ST_GUARD);
        CHECK_EQ((ULONG)pOpenSec(&h, SECTION_MAP_READ, (const P367_OA *)kern_ptr), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pOpenSec(&h, SECTION_MAP_READ, (const P367_OA *)gp), ST_GUARD);
        CHECK_EQ((ULONG)pOpenSec(&h, SECTION_MAP_READ, &oa_bad_on), ST_AV);
        CHECK_EQ((ULONG)pOpenSec(&h, SECTION_MAP_READ, &oa_bad_buf), ST_AV);

        /* 367-review L1: NtOpenSection ignores oa->SecurityDescriptor (matching ObOpenObjectByName) */
        {
            HANDLE sc = NULL, so = NULL;
            CHECK_EQ(pCreateSec(&sc, SECTION_ALL_ACCESS, &oa_nm, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), 0);
            if (sc) {
                P367_OA oa_ign_sd = { sizeof oa_ign_sd, NULL, &u_nm, 0, bad_ptr, NULL };
                CHECK_EQ(pOpenSec(&so, SECTION_MAP_READ, &oa_ign_sd), 0);
                if (so) CloseHandle(so);
                CloseHandle(sc);
            }
        }
    }

    /* ---- A4: NtMapViewOfSection{,Ex} pointer probes ---- */
    {
        HANDLE sec = NULL; LARGE_INTEGER maxsz; maxsz.QuadPart = 0x10000;
        CHECK_EQ(pCreateSec(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), 0);
        void *vb = NULL; SIZE_T vsz = 0; LARGE_INTEGER off; off.QuadPart = 0;
        CHECK_EQ((ULONG)pMap(sec, self, (void **)bad_ptr, 0, 0, &off, &vsz, 1, 0, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pMap(sec, self, (void **)ro, 0, 0, &off, &vsz, 1, 0, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pMap(sec, self, &vb, 0, 0, &off, (SIZE_T *)ro, 1, 0, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pMap(sec, self, &vb, 0, 0, (const LARGE_INTEGER *)bad_ptr, &vsz, 1, 0, PAGE_READWRITE), ST_AV);
        CHECK_EQ((ULONG)pMap(sec, self, &vb, 0, 0, (const LARGE_INTEGER *)kern_ptr, &vsz, 1, 0, PAGE_READWRITE), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pMap(sec, self, (void **)gp, 0, 0, &off, &vsz, 1, 0, PAGE_READWRITE), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pMap(sec, self, &vb, 0, 0, &off, (SIZE_T *)gp, 1, 0, PAGE_READWRITE), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pMap(sec, self, &vb, 0, 0, (const LARGE_INTEGER *)gp, &vsz, 1, 0, PAGE_READWRITE), ST_GUARD);

        CHECK_EQ((ULONG)pMapEx(sec, self, (void **)ro, &off, &vsz, 0, PAGE_READWRITE, NULL, 0), ST_AV);
        CHECK_EQ((ULONG)pMapEx(sec, self, &vb, (const LARGE_INTEGER *)kern_ptr, &vsz, 0, PAGE_READWRITE, NULL, 0), ST_AV);
        CHECK_EQ((ULONG)pMapEx(sec, self, &vb, &off, &vsz, 0, PAGE_READWRITE, (const P367_EXTP *)bad_ptr, 1), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pMapEx(sec, self, &vb, &off, &vsz, 0, PAGE_READWRITE, (const P367_EXTP *)gp, 1), ST_GUARD);
        CloseHandle(sec);
    }

    /* ---- A24 & A25: NtLock/Unlock/FlushVM, NtSetInformationVirtualMemory, WorkingSet, NtGetWriteWatch ---- */
    {
        void *b = NULL; SIZE_T sz = 0x1000; ULONG_PTR iosb[2] = { 0, 0 };
        CHECK_EQ((ULONG)pLock(self, (void **)kern_ptr, &sz, 1), ST_AV);
        CHECK_EQ((ULONG)pLock(self, (void **)vsys_ptr, &sz, 1), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pLock(self, (void **)gp, &sz, 1), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pUnlock(self, &b, (SIZE_T *)gp, 1), ST_GUARD);
        CHECK_EQ((ULONG)pUnlock(self, (void **)kern_ptr, &sz, 1), ST_AV);
        CHECK_EQ((ULONG)pFlush(self, (void **)kern_ptr, &sz, iosb), ST_AV);
        CHECK_EQ((ULONG)pFlush(self, &b, &sz, kern_ptr), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pFlush(self, &b, &sz, gp), ST_GUARD);

        /* NtQueryVirtualMemory(MemoryWorkingSetInformation): guard + kernel */
        SIZE_T ret = 0;
        CHECK_EQ((ULONG)pNtQueryVirtualMemory(self, NULL, 1, kern_ptr, 64, &ret), ST_AV);
        CHECK_EQ((ULONG)pNtQueryVirtualMemory(self, NULL, 1, vsys_ptr, 64, &ret), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pNtQueryVirtualMemory(self, NULL, 1, gp, 64, &ret), ST_GUARD);
        BYTE wsbuf[64];
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pNtQueryVirtualMemory(self, NULL, 1, wsbuf, sizeof wsbuf, (SIZE_T *)gp), ST_GUARD);

        /* NtSetInformationVirtualMemory (classes 0, 1, 2): guard + kernel */
        ULONG zero = 0;
        P367_RANGE rng = { ro, 4096 };
        CHECK_EQ((ULONG)pSetVm(self, 0, 1, &rng, kern_ptr, sizeof(ULONG)), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pSetVm(self, 0, 1, &rng, gp, sizeof(ULONG)), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pSetVm(self, 1, 1, gp, &zero, sizeof(ULONG)), ST_GUARD);
        CHECK_EQ((ULONG)pSetVm(self, 1, 1, kern_ptr, &zero, sizeof(ULONG)), ST_AV);
        P367_CFG_INFO ci = { 0, 1 };
        ULONG proc_cnt = 0;
        P367_CFG_LIST cl = { 1, 0, &proc_cnt, &ci, NULL, 0 };
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pSetVm(self, 2, 1, &rng, gp, sizeof cl), ST_GUARD);
        cl.NumberOfEntriesProcessed = (ULONG *)gp;
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pSetVm(self, 2, 1, &rng, &cl, sizeof cl), ST_GUARD);
        cl.NumberOfEntriesProcessed = &proc_cnt;
        cl.CallTargetInfo = (P367_CFG_INFO *)kern_ptr;
        CHECK_EQ((ULONG)pSetVm(self, 2, 1, &rng, &cl, sizeof cl), ST_AV);

        /* NtGetWriteWatch: guard + kernel + RO */
        void *ww_addrs[4]; ULONG_PTR ww_cnt = 4; ULONG ww_gran = 0;
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, ww_addrs, (ULONG_PTR *)kern_ptr, &ww_gran), ST_AV);
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, ww_addrs, &ww_cnt, (ULONG *)vsys_ptr), ST_AV);
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, (void **)ro, &ww_cnt, &ww_gran), ST_AV);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, ww_addrs, (ULONG_PTR *)gp, &ww_gran), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, ww_addrs, &ww_cnt, (ULONG *)gp), ST_GUARD);
        p367_arm_guard(gp);
        CHECK_EQ((ULONG)pGetWw(self, 0, ro, 4096, (void **)gp, &ww_cnt, &ww_gran), ST_GUARD);
    }

    /* ---- B7: Section handle access rights tracking & enforcement (0 != unrestricted) ---- */
    {
        LARGE_INTEGER maxsz; maxsz.QuadPart = 0x10000;
        const WCHAR snm[] = L"\\BaseNamedObjects\\tt_p367_sec_b7";
        UNICODE_STRING us_nm = { sizeof snm - 2, sizeof snm, (PWSTR)snm };
        P367_OA oa = { sizeof oa, NULL, &us_nm, 0, NULL, NULL };

        /* 1. NtCreateSection with desired_access == 0 -> tracked empty (GrantedAccess == 0) */
        HANDLE s0 = NULL;
        CHECK_EQ(pCreateSec(&s0, 0, &oa, &maxsz, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL), 0);
        CHECK(s0 != NULL);
        if (s0) {
            CHECK_EQ(p367_granted(s0), 0);
            void *v = NULL; SIZE_T vsz = 0;
            CHECK_EQ((ULONG)pMap(s0, self, &v, 0, 0, NULL, &vsz, 1, 0, PAGE_READONLY), ST_DENIED);
            CHECK_EQ((ULONG)pMap(s0, self, &v, 0, 0, NULL, &vsz, 1, 0, PAGE_WRITECOPY), ST_DENIED);
            CHECK_EQ((ULONG)pMap(s0, self, &v, 0, 0, NULL, &vsz, 1, 0, PAGE_READWRITE), ST_DENIED);
            SetLastError(0); CHECK(!MapViewOfFile(s0, FILE_MAP_READ, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!MapViewOfFile(s0, FILE_MAP_COPY, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!MapViewOfFile(s0, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            SetLastError(0); CHECK(!MapViewOfFile(s0, 0, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);

            /* 2. NtOpenSection with 0 (Win11 26100 rejects zero-access open) and SECTION_QUERY only */
            HANDLE o0 = (HANDLE)(ULONG_PTR)0xdead, oq = NULL;
            CHECK_EQ((ULONG)pOpenSec(&o0, 0, &oa), ST_DENIED);
            CHECK(o0 == NULL);
            CHECK_EQ(pOpenSec(&oq, SECTION_QUERY, &oa), 0);
            if (oq) {
                CHECK_EQ(p367_granted(oq), SECTION_QUERY);
                v = NULL; vsz = 0;
                CHECK_EQ((ULONG)pMap(oq, self, &v, 0, 0, NULL, &vsz, 1, 0, PAGE_READONLY), ST_DENIED);
                CHECK_EQ((ULONG)pMap(oq, self, &v, 0, 0, NULL, &vsz, 1, 0, PAGE_WRITECOPY), ST_DENIED);
                SetLastError(0); CHECK(!MapViewOfFile(oq, FILE_MAP_COPY, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(oq);
            }

            /* 3. OpenFileMappingW with 0 (Win11 26100 rejects zero-access open -> ERROR_ACCESS_DENIED),
             * FILE_MAP_COPY, and FILE_MAP_EXECUTE|FILE_MAP_READ */
            SetLastError(0);
            HANDLE m0 = OpenFileMappingW(0, FALSE, L"Global\\tt_p367_sec_b7");
            CHECK(m0 == NULL && GetLastError() == ERROR_ACCESS_DENIED);
            if (m0) CloseHandle(m0);
            HANDLE mc = OpenFileMappingW(FILE_MAP_COPY, FALSE, L"Global\\tt_p367_sec_b7");
            CHECK(mc != NULL);
            if (mc) {
                void *vc = MapViewOfFile(mc, FILE_MAP_COPY, 0, 0, 0);
                CHECK(vc != NULL);
                if (vc) UnmapViewOfFile(vc);
                SetLastError(0); CHECK(!MapViewOfFile(mc, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(mc);
            }
            HANDLE mx = OpenFileMappingW(FILE_MAP_EXECUTE | FILE_MAP_READ, FALSE, L"Global\\tt_p367_sec_b7");
            CHECK(mx != NULL);
            if (mx) {
                void *vx = MapViewOfFile(mx, FILE_MAP_EXECUTE | FILE_MAP_READ, 0, 0, 0);
                CHECK(vx != NULL);
                if (vx) UnmapViewOfFile(vx);
                SetLastError(0); CHECK(!MapViewOfFile(mx, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(mx);
            }
            CloseHandle(s0);
        }

        /* 4. CreateFileMapping2 with 0 vs FILE_MAP_READ */
        HANDLE c2_0 = pCfm2(INVALID_HANDLE_VALUE, NULL, 0, PAGE_READWRITE, SEC_COMMIT, 0x10000, NULL, NULL, 0);
        CHECK(c2_0 != NULL);
        if (c2_0) {
            CHECK_EQ(p367_granted(c2_0), 0);
            SetLastError(0); CHECK(!MapViewOfFile(c2_0, FILE_MAP_READ, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(c2_0);
        }
        HANDLE c2_r = pCfm2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_READ, PAGE_READWRITE, SEC_COMMIT, 0x10000, NULL, NULL, 0);
        CHECK(c2_r != NULL);
        if (c2_r) {
            void *vr = MapViewOfFile(c2_r, FILE_MAP_READ, 0, 0, 0);
            CHECK(vr != NULL);
            if (vr) UnmapViewOfFile(vr);
            SetLastError(0); CHECK(!MapViewOfFile(c2_r, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
            CloseHandle(c2_r);
        }
    }

    /* ---- C3, C5, C14: Pseudo-handles (-1/-2/-4/-5/-6) & wrong-type handles -> STATUS_OBJECT_TYPE_MISMATCH ---- */
    {
        const HANDLE all_pseudos[] = { (HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev };
        const HANDLE non_proc[] = { (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev };
        const HANDLE bad_h = (HANDLE)(ULONG_PTR)0xdead0;
        HANDLE sec = NULL; LARGE_INTEGER maxsz; maxsz.QuadPart = 0x10000;
        CHECK_EQ(pCreateSec(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL), 0);

        /* C3: NtCreateSection file + RootDirectory, NtMapViewOfSection{,Ex} sec */
        for (size_t i = 0; i < sizeof all_pseudos / sizeof all_pseudos[0]; i++) {
            HANDLE h = NULL;
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READONLY, SEC_COMMIT, all_pseudos[i]), ST_TYPE);
            CHECK_EQ((ULONG)pCreateSec(&h, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, all_pseudos[i]), ST_TYPE);
            UNICODE_STRING u_rel = { 6, 8, (PWSTR)L"foo" };
            P367_OA oa_r = { sizeof oa_r, all_pseudos[i], &u_rel, 0, NULL, NULL };
            CHECK_EQ((ULONG)pOpenSec(&h, SECTION_MAP_READ, &oa_r), ST_TYPE);
            void *vb = NULL; SIZE_T vsz = 0;
            CHECK_EQ((ULONG)pMap(all_pseudos[i], self, &vb, 0, 0, NULL, &vsz, 1, 0, PAGE_READONLY), ST_TYPE);
            CHECK_EQ((ULONG)pMapEx(all_pseudos[i], self, &vb, NULL, &vsz, 0, PAGE_READONLY, NULL, 0), ST_TYPE);
        }

        /* C5 & C14: process handle across all VM, section-map/unmap, and WriteWatch Nt* syscalls */
        for (size_t i = 0; i < sizeof non_proc / sizeof non_proc[0]; i++) {
            HANDLE hp = non_proc[i];
            void *b = NULL; SIZE_T sz = 0x1000; ULONG_PTR iosb[2] = { 0, 0 };
            CHECK_EQ((ULONG)pNtAllocateVirtualMemory(hp, &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_TYPE);
            CHECK_EQ((ULONG)pAllocEx(hp, &b, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0), ST_TYPE);
            CHECK_EQ((ULONG)pMap(sec, hp, &b, 0, 0, NULL, &sz, 1, 0, PAGE_READWRITE), ST_TYPE);
            CHECK_EQ((ULONG)pMapEx(sec, hp, &b, NULL, &sz, 0, PAGE_READWRITE, NULL, 0), ST_TYPE);
            CHECK_EQ((ULONG)pUnmap(hp, ro), ST_TYPE);
            CHECK_EQ((ULONG)pUnmapEx(hp, ro, 0), ST_TYPE);
            b = ro; sz = 4096;
            CHECK_EQ((ULONG)pLock(hp, &b, &sz, 1), ST_TYPE);
            CHECK_EQ((ULONG)pUnlock(hp, &b, &sz, 1), ST_TYPE);
            CHECK_EQ((ULONG)pFlush(hp, &b, &sz, iosb), ST_TYPE);
            ULONG zero = 0; P367_RANGE rng = { ro, 4096 };
            CHECK_EQ((ULONG)pSetVm(hp, 0, 1, &rng, &zero, sizeof zero), ST_TYPE);
            CHECK_EQ((ULONG)pSetVm(hp, 1, 1, &rng, &zero, sizeof zero), ST_TYPE);
            P367_CFG_LIST cl = { 0, 0, NULL, NULL, NULL, 0 };
            CHECK_EQ((ULONG)pSetVm(hp, 2, 1, &rng, &cl, sizeof cl), ST_TYPE);
            void *ww_addrs[2]; ULONG_PTR ww_cnt = 2; ULONG ww_gran = 0;
            CHECK_EQ((ULONG)pGetWw(hp, 0, ro, 4096, ww_addrs, &ww_cnt, &ww_gran), ST_TYPE);
            CHECK_EQ((ULONG)pResetWw(hp, ro, 4096), ST_TYPE);
        }

        /* Invalid handle -> STATUS_INVALID_HANDLE; process lacking PROCESS_VM_OPERATION -> STATUS_ACCESS_DENIED */
        {
            void *b = NULL; SIZE_T sz = 0x1000; ULONG_PTR iosb[2] = { 0, 0 };
            CHECK_EQ((ULONG)pNtAllocateVirtualMemory(bad_h, &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_INV_H);
            CHECK_EQ((ULONG)pNtAllocateVirtualMemory(proc_q, &b, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), ST_DENIED);
            CHECK_EQ((ULONG)pMap(sec, proc_q, &b, 0, 0, NULL, &sz, 1, 0, PAGE_READWRITE), ST_DENIED);
            CHECK_EQ((ULONG)pUnmap(proc_q, ro), ST_DENIED);
            b = ro; sz = 4096;
            CHECK_EQ((ULONG)pLock(proc_q, &b, &sz, 1), ST_DENIED);
            CHECK_EQ((ULONG)pFlush(proc_q, &b, &sz, iosb), ST_DENIED);
            void *ww_addrs[2]; ULONG_PTR ww_cnt = 2; ULONG ww_gran = 0;
            CHECK_EQ((ULONG)pGetWw(bad_h, 0, ro, 4096, ww_addrs, &ww_cnt, &ww_gran), ST_INV_H);
            CHECK_EQ((ULONG)pGetWw(proc_q, 0, ro, 4096, ww_addrs, &ww_cnt, &ww_gran), ST_DENIED);
            CHECK_EQ((ULONG)pResetWw(bad_h, ro, 4096), ST_INV_H);
            CHECK_EQ((ULONG)pResetWw(proc_q, ro, 4096), ST_DENIED);
        }
        CloseHandle(sec);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(gp, 0, MEM_RELEASE);
    CloseHandle(proc_q);
    CloseHandle(ev);
}

/* Topic 373: AION 2 Run 8 (non-PE host ELFs reported as MEM_MAPPED, never MEM_IMAGE)
 * + Hot-path H5 (tt_HeapSize single classification across process/private/invalid blocks). */
static void test_topic373_elf_mapped_and_heapsize(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    int saw_elf_mapped = 0, bad_elf_image = 0, bad_nonpe_image = 0, saw_pe_image = 0;
    int bad_rwx_anon = 0, bad_host_elf_name = 0;
    BYTE *cur = (BYTE *)si.lpMinimumApplicationAddress;
    BYTE *lim = (BYTE *)si.lpMaximumApplicationAddress;
    while (cur < lim && VirtualQuery(cur, &mbi, sizeof mbi) == sizeof mbi) {
        if (!mbi.RegionSize) break;
        if (mbi.State == MEM_COMMIT && mbi.BaseAddress == mbi.AllocationBase &&
            !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
            const BYTE *p = (const BYTE *)mbi.BaseAddress;
            if (mbi.RegionSize >= 4) {
                int is_elf = (p[0] == 0x7F && p[1] == 'E' && p[2] == 'L' && p[3] == 'F');
                int is_mz = (p[0] == 'M' && p[1] == 'Z');
                if (mbi.Type == MEM_IMAGE) {
                    if (is_elf) bad_elf_image++;
                    else if (!is_mz) bad_nonpe_image++;
                    else saw_pe_image++;
                } else if (is_elf) {
                    saw_elf_mapped++;
                }
            }
            if (mbi.Type == MEM_PRIVATE && (mbi.Protect & 0xFF) == PAGE_EXECUTE_READWRITE)
                bad_rwx_anon++;
            if (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE) {
                WCHAR mfn[512] = { 0 };
                if (GetMappedFileNameW(GetCurrentProcess(), mbi.BaseAddress, mfn, 512) > 0) {
                    const WCHAR *bn = wcsrchr(mfn, L'\\');
                    bn = bn ? bn + 1 : mfn;
                    if (wcsstr(bn, L"libc.so") || wcsstr(bn, L"ld-linux") || !_wcsicmp(bn, L"titania"))
                        bad_host_elf_name++;
                }
            }
        }
        ULONG_PTR next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (next <= (ULONG_PTR)cur) break;
        cur = (BYTE *)next;
    }
    CHECK(saw_pe_image >= 2);
    CHECK(saw_elf_mapped == 0);
    CHECK(bad_elf_image == 0);
    CHECK(bad_nonpe_image == 0);
    CHECK(bad_rwx_anon == 0);
    CHECK(bad_host_elf_name == 0);

    /* M1 (Topic 373 review): VirtualQuery on a PAGE_GUARD mapped file must NOT trip/consume PAGE_GUARD */
    {
        HANDLE hmap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, NULL);
        CHECK(hmap != NULL);
        if (hmap) {
            void *mv = MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0x1000);
            CHECK(mv != NULL);
            if (mv) {
                DWORD oldp = 0, oldp2 = 0;
                CHECK(VirtualProtect(mv, 0x1000, PAGE_READONLY | PAGE_GUARD, &oldp));
                MEMORY_BASIC_INFORMATION g1 = { 0 }, g2 = { 0 };
                CHECK(VirtualQuery(mv, &g1, sizeof g1) == sizeof g1);
                CHECK(g1.State == MEM_COMMIT && g1.Type == MEM_MAPPED && g1.Protect == (PAGE_READONLY | PAGE_GUARD));
                CHECK(VirtualQuery(mv, &g2, sizeof g2) == sizeof g2);
                CHECK(g2.State == MEM_COMMIT && g2.Type == MEM_MAPPED && g2.Protect == (PAGE_READONLY | PAGE_GUARD));
                CHECK(VirtualProtect(mv, 0x1000, oldp, &oldp2));
                UnmapViewOfFile(mv);
            }
            CloseHandle(hmap);
        }
    }

    /* Topic 438 (P1-3): NtProtectVirtualMemory exact NTSTATUS parity + upper-bound check */
    {
        typedef NTSTATUS (WINAPI *npvm_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
        npvm_t pNtProtectVirtualMemory = (npvm_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory");
        CHECK(pNtProtectVirtualMemory != NULL);
        if (pNtProtectVirtualMemory) {
            HANDLE self = GetCurrentProcess();
            /* 1. Unallocated address -> STATUS_CONFLICTING_ADDRESSES (0xC0000018), Win32 ERROR_INVALID_ADDRESS */
            void *r1 = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
            CHECK(r1 != NULL);
            if (r1) {
                VirtualFree(r1, 0, MEM_RELEASE);
                void *pb = r1; SIZE_T ps = 0x1000; ULONG oldp = 0;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), (NTSTATUS)0xC0000018);
                SetLastError(0);
                DWORD wold = 0;
                CHECK(!VirtualProtect(r1, 0x1000, PAGE_READONLY, &wold) && GetLastError() == ERROR_INVALID_ADDRESS);
            }
            /* 2. Uncommitted MEM_RESERVE pages -> STATUS_NOT_COMMITTED (0xC000002D), Win32 ERROR_INVALID_ADDRESS */
            void *res = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_READWRITE);
            CHECK(res != NULL);
            if (res) {
                void *pb = res; SIZE_T ps = 0x1000; ULONG oldp = 0;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), (NTSTATUS)0xC000002D);
                SetLastError(0);
                DWORD wold = 0;
                CHECK(!VirtualProtect(res, 0x1000, PAGE_READONLY, &wold) && GetLastError() == ERROR_INVALID_ADDRESS);
                /* Commit first page only: range spanning committed + reserved -> STATUS_NOT_COMMITTED */
                CHECK(VirtualAlloc(res, 0x1000, MEM_COMMIT, PAGE_READWRITE) == res);
                pb = res; ps = 0x2000;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), (NTSTATUS)0xC000002D);
                /* Range extending past allocation end -> STATUS_CONFLICTING_ADDRESSES */
                pb = res; ps = 0x20000;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), (NTSTATUS)0xC0000018);
                VirtualFree(res, 0, MEM_RELEASE);
            }
            /* 3. Invalid flNewProtect -> STATUS_INVALID_PAGE_PROTECTION (0xC0000045) */
            void *cm = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(cm != NULL);
            if (cm) {
                void *pb = cm; SIZE_T ps = 0x1000; ULONG oldp = 0;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_NOACCESS | PAGE_GUARD, &oldp), (NTSTATUS)0xC0000045);
                pb = cm; ps = 0x1000;
                CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, 0x12345678u, &oldp), (NTSTATUS)0xC0000045);
                VirtualFree(cm, 0, MEM_RELEASE);
            }
            /* 4. MEM_MAPPED view exceeding view's alloc_prot -> STATUS_SECTION_PROTECTION (0xC000004E) */
            HANDLE hm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, NULL);
            CHECK(hm != NULL);
            if (hm) {
                void *ro_v = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0x1000);
                CHECK(ro_v != NULL);
                if (ro_v) {
                    void *pb = ro_v; SIZE_T ps = 0x1000; ULONG oldp = 0;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READWRITE, &oldp), (NTSTATUS)0xC000004E);
                    pb = ro_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_EXECUTE_READ, &oldp), (NTSTATUS)0xC000004E);
                    SetLastError(0);
                    DWORD wold = 0;
                    CHECK(!VirtualProtect(ro_v, 0x1000, PAGE_READWRITE, &wold) && GetLastError() == ERROR_INVALID_PARAMETER);
                    UnmapViewOfFile(ro_v);
                }
                void *rw_v = MapViewOfFile(hm, FILE_MAP_WRITE, 0, 0, 0x1000);
                CHECK(rw_v != NULL);
                if (rw_v) {
                    void *pb = rw_v; SIZE_T ps = 0x1000; ULONG oldp = 0;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_EXECUTE_READWRITE, &oldp), (NTSTATUS)0xC000004E);
                    /* PAGE_WRITECOPY needs only read access: allowed on a FILE_MAP_WRITE view; PAGE_EXECUTE_WRITECOPY
                     * needs execute (Wine kernel32 virtual.c test_mapping(INVALID_HANDLE_VALUE, SEC_COMMIT),
                     * is_compatible_protection) */
                    pb = rw_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_WRITECOPY, &oldp), 0);
                    pb = rw_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_EXECUTE_WRITECOPY, &oldp), (NTSTATUS)0xC000004E);
                    /* Downgrading to PAGE_READONLY is allowed */
                    pb = rw_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), 0);
                    UnmapViewOfFile(rw_v);
                }
                /* M1: FILE_MAP_COPY view (PAGE_WRITECOPY) must reject PAGE_READWRITE / PAGE_EXECUTE_READWRITE
                 * while allowing PAGE_READONLY and PAGE_WRITECOPY */
                void *cow_v = MapViewOfFile(hm, FILE_MAP_COPY, 0, 0, 0x1000);
                CHECK(cow_v != NULL);
                if (cow_v) {
                    void *pb = cow_v; SIZE_T ps = 0x1000; ULONG oldp = 0;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READWRITE, &oldp), (NTSTATUS)0xC000004E);
                    pb = cow_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_EXECUTE_READWRITE, &oldp), (NTSTATUS)0xC000004E);
                    pb = cow_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_READONLY, &oldp), 0);
                    pb = cow_v; ps = 0x1000;
                    CHECK_EQ(pNtProtectVirtualMemory(self, &pb, &ps, PAGE_WRITECOPY, &oldp), 0);
                    UnmapViewOfFile(cow_v);
                }
                CloseHandle(hm);
            }
            /* H2: growing region_node slabs must never hide adjacent thread stacks or process heap allocations */
            {
                void *grow_arr[128];
                int grow_n = 0;
                for (int gi = 0; gi < 128; gi++) {
                    grow_arr[gi] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                    if (grow_arr[gi]) {
                        DWORD op = 0;
                        /* Split each into 8 alternating regions (~1024 region_nodes -> grows slabs) */
                        for (int pi = 0; pi < 8; pi++)
                            VirtualProtect((BYTE *)grow_arr[gi] + (SIZE_T)pi * 0x2000, 0x1000, PAGE_READONLY, &op);
                        grow_n = gi + 1;
                    }
                }
                MEMORY_BASIC_INFORMATION smbi = { 0 }, hmbi = { 0 };
                int stack_probe = 42;
                void *hp_blk = HeapAlloc(GetProcessHeap(), 0, 4096);
                CHECK(VirtualQuery(&stack_probe, &smbi, sizeof smbi) == sizeof smbi && smbi.State == MEM_COMMIT);
                CHECK(hp_blk && VirtualQuery(hp_blk, &hmbi, sizeof hmbi) == sizeof hmbi && hmbi.State == MEM_COMMIT);
                if (hp_blk) HeapFree(GetProcessHeap(), 0, hp_blk);
                for (int gi = 0; gi < grow_n; gi++) if (grow_arr[gi]) VirtualFree(grow_arr[gi], 0, MEM_RELEASE);
            }
            /* 5. Upper-bound check (> lpMaximumApplicationAddress) -> STATUS_INVALID_PARAMETER (0xC000000D); x86 (Win11 26100,
             * win-26100-q1440/own-tests/classified.tsv, vm.c:2896): this call with PAGE_READONLY = 0xc000002d, expected 0xc000000d */
            {
                void *hi = (void *)((ULONG_PTR)si.lpMaximumApplicationAddress + 0x10000);
                SIZE_T ps = 0x1000; ULONG oldp = 0;
                CHECK_EQ(pNtProtectVirtualMemory(self, &hi, &ps, PAGE_READONLY, &oldp), (NTSTATUS)(sizeof(void *) == 8 ? 0xC000000D : 0xC000002D));
            }
        }
    }

    /* Real PE images and builtin DLL exports must remain MEM_IMAGE */
    void *fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    CHECK(fn && VirtualQuery(fn, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE);
    void *ntfn = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
    CHECK(ntfn && VirtualQuery(ntfn, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE);

    /* H5: HeapSize fast path on process heap, private heap, and slow/error paths */
    HANDLE ph = GetProcessHeap();
    static const SIZE_T sizes[] = { 0, 1, 17, 64, 4096, 131072 };
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        void *b = HeapAlloc(ph, 0, sizes[i]);
        CHECK(b != NULL);
        if (b) {
            CHECK_EQ(HeapSize(ph, 0, b), sizes[i]);
            CHECK(HeapFree(ph, 0, b));
            SetLastError(0xdeadbeef);
            CHECK_EQ(HeapSize(ph, 0, b), (SIZE_T)-1);
            CHECK_EQ(GetLastError(), ERROR_INVALID_PARAMETER);
        }
    }
    HANDLE xh = HeapCreate(0, 0x10000, 0);
    CHECK(xh != NULL);
    if (xh) {
        void *b = HeapAlloc(xh, 0, 333);
        CHECK(b != NULL);
        if (b) {
            CHECK_EQ(HeapSize(xh, 0, b), 333);
            CHECK_EQ(HeapSize(ph, 0, b), 333);
            CHECK(HeapFree(xh, 0, b));
        }
        CHECK(HeapDestroy(xh));
    }
    CHECK_EQ(HeapSize(ph, 0, NULL), (SIZE_T)-1);
    int stk = 1234;
    SetLastError(0xdeadbeef);
    CHECK_EQ(HeapSize(ph, 0, &stk), (SIZE_T)-1);
    CHECK_EQ(GetLastError(), ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK_EQ(HeapSize(ph, 0, (const void *)(ULONG_PTR)0x1000), (SIZE_T)-1);
    CHECK_EQ(GetLastError(), ERROR_NOACCESS);
}

/* MEM_RESET / MEM_RESET_UNDO: the reset data may go (lazily), and UNDO succeeds only when every page kept its data.
 * Bug: MEM_RESET zeroed at once (MADV_DONTNEED) and UNDO always succeeded, the data gone. */
static int all_bytes(const BYTE *p, SIZE_T n, BYTE v) { for (SIZE_T i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }
static void test_reset_undo(void)
{
    const SIZE_T n = 16 * 4096;
    BYTE *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL);
    if (!p) return;
    memset(p, 0x55, n);
    CHECK(VirtualAlloc(p, n, MEM_RESET, PAGE_READWRITE) == p);
    CHECK(all_bytes(p, 4096, 0x55) || all_bytes(p, 4096, 0));   /* kept until the system needs the memory */
    SetLastError(0xdeadbeef);
    BYTE *u = VirtualAlloc(p, n, 0x01000000 /* MEM_RESET_UNDO */, PAGE_READWRITE);
    CHECK(u == p || (!u && GetLastError() == ERROR_BUSY));   /* data lost (Win11 26100) */
    if (u) CHECK(all_bytes(p, n, 0x55));   /* success: all of it intact */
    /* the data discarded for good: UNDO must not report it intact */
    BOOL (WINAPI *pDiscard)(void *, SIZE_T) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "DiscardVirtualMemory");
    if (pDiscard) {
        memset(p, 0x66, n);
        CHECK(VirtualAlloc(p, n, MEM_RESET, PAGE_READWRITE) == p);
        CHECK(pDiscard(p, n) == ERROR_SUCCESS);
        SetLastError(0xdeadbeef);
        u = VirtualAlloc(p, n, 0x01000000 /* MEM_RESET_UNDO */, PAGE_READWRITE);
        CHECK(!u ? GetLastError() == ERROR_BUSY : all_bytes(p, n, 0x66));
        memset(p, 0x77, n);   /* writable and committed as before */
        CHECK(all_bytes(p, n, 0x77));
    }
    /* the same through NtAllocateVirtualMemory */
    if (pNtAllocateVirtualMemory) {
        void *b = p; SIZE_T sz = n;
        CHECK(pNtAllocateVirtualMemory(GetCurrentProcess(), &b, 0, &sz, MEM_RESET, PAGE_READWRITE) == 0 && b == p);
        b = p; sz = n;
        NTSTATUS st = pNtAllocateVirtualMemory(GetCurrentProcess(), &b, 0, &sz, 0x01000000 /* MEM_RESET_UNDO */, PAGE_READWRITE);
        CHECK(st < 0 || all_bytes(p, n, 0x77));
    }
    /* misuse: no address, combined with other types, memory that is not allocated */
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(NULL, n, 0x01000000, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(p, n, 0x01000000 | MEM_COMMIT, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* a read-only page keeps its data through MEM_RESET (nothing could cancel a discard) */
    DWORD old;
    memset(p, 0x44, 4096);
    CHECK(VirtualProtect(p, 4096, PAGE_READONLY, &old));
    CHECK(VirtualAlloc(p, 4096, MEM_RESET, PAGE_READWRITE) == p);
    CHECK(all_bytes(p, 4096, 0x44) || all_bytes(p, 4096, 0));
    CHECK(VirtualFree(p, 0, MEM_RELEASE));
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(p, n, 0x01000000, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdeadbeef);
    CHECK(!VirtualAlloc(p, n, MEM_RESET, PAGE_READWRITE) && GetLastError() == ERROR_INVALID_ADDRESS);
}

int main(int argc, char **argv)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtAllocateVirtualMemory = (void *)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    pNtQueryVirtualMemory = (void *)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "overflow")) return overflow_child(0);
    if (argc > 1 && !strcmp(argv[1], "overflow_api")) return overflow_child(1);
    if (argc > 1 && !strcmp(argv[1], "nearzone")) return nearzone_child();
    if (argc > 1 && !strcmp(argv[1], "near_av")) return near_av_child();
    if (argc > 1 && !strcmp(argv[1], "fiber_guard")) return fiber_guard_child();
#ifndef _WIN64
    if (argc > 1 && !strcmp(argv[1], "ws_laa")) return ws_laa_child();
#endif
    if (argc > 1 && !strcmp(argv[1], "compat")) return compat_main();
    if (argc > 1 && !strcmp(argv[1], "remapfail")) return remapfail_main();
    if (argc > 2 && !strcmp(argv[1], "reserve")) return reserve_child(argv[2]);
    if (argc > 1 && !strcmp(argv[1], "hostquery")) { test_host_query(); printf(fails ? "VM FAILED (%d)\n" : "VM OK\n", fails); return fails != 0; }
    test_layout();
    test_guard();
    test_host_guard();
    test_host_query();
    test_placed_gap();
    test_thread_exit_stack();
    test_ranges();
    test_image();
    test_mapping_edges();
    test_protect_values();
    test_mapping_flags();
    test_named_prot();
    test_sec_reserve(argv[0]);
    test_sec_reserve_exec();
    test_sec_reserve_lifetime();
    test_sec_reserve_ntmap();
    test_flush_icache();
    test_reset_undo();
    test_working_set(argv[0]);
    test_parity_vm_sections_ww();
    test_topic373_elf_mapped_and_heapsize();
#ifdef _WIN64
    test_sec_reserve_query_cost();
#endif
    test_stack_overflow(argv[0]);
    printf(fails ? "VM FAILED (%d)\n" : "VM OK\n", fails);
    return fails != 0;
}
