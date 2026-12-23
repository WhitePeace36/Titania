/* The user address space of a process: nothing a program gets lies above lpMaximumApplicationAddress.
 *
 *   addrspace.exe             64-bit: 0x7FFFFFFEFFFF. 32-bit: not large-address-aware, 0x7FFEFFFF: 2 GiB
 *   addrspace_laa.exe         32-bit, linked --large-address-aware: 0xFFFEFFFF, memory above 2 GiB is used
 *   addrspace.exe forced      32-bit under PROTON_FORCE_LARGE_ADDRESS_AWARE=1: as the large-address-aware one
 *   addrspace.exe bench       time of placed allocations (NtAllocateVirtualMemory with zero_bits)
 *
 * Bug: a 32-bit program that is not large-address-aware was handed memory above 2 GiB by every allocator
 * (VirtualAlloc 0xE2E00000, the heap 0xF2E1AE98, stacks, TEBs, views, DLLs). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
typedef LONG NTSTATUS;
static NTSTATUS (WINAPI *pNtAllocateVirtualMemory)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static NTSTATUS (WINAPI *pNtFreeVirtualMemory)(HANDLE, void **, SIZE_T *, ULONG);
static NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);

static ULONG_PTR max_addr;
static int above;   /* pointers seen above 2 GiB (32-bit) */
static void in_space_(int line, const char *what, const void *p, SIZE_T size)
{
    if (!p) { printf("FAIL line %d: %s is NULL\n", line, what); fails++; return; }
    if ((ULONG_PTR)p > max_addr || size - 1 > max_addr - (ULONG_PTR)p) { printf("FAIL line %d: %s %p+%#Ix lies above %p\n", line, what, p, size, (void *)max_addr); fails++; }
    if ((ULONG_PTR)p + size - 1 >= 0x80000000u) above++;
}
#define IN_SPACE(p, size) in_space_(__LINE__, #p, p, size)

struct thread_ptrs { void *stack, *teb, *heap, *big, *crt, *tls; };
static __thread int tls_var = 5;
static DWORD WINAPI thread_main(void *arg)
{
    struct thread_ptrs *t = arg;
    int local = 0;
    t->stack = &local; t->teb = NtCurrentTeb();
    /* a second thread's allocations: glibc gives every thread its own arena, mapped separately */
    t->heap = HeapAlloc(GetProcessHeap(), 0, 100);
    t->big = HeapAlloc(GetProcessHeap(), 0, 3 << 20);
    t->crt = malloc(70000);
    t->tls = &tls_var;
    return 0;
}
static void *fiber_stack;
static void *main_fiber;
static void WINAPI fiber_main(void *arg) { int local = 0; (void)arg; fiber_stack = &local; SwitchToFiber(main_fiber); }

static void test_pointers(void)
{
    int local = 0;
    IN_SPACE(&local, sizeof local);                                   /* the main thread's stack */
    IN_SPACE(NtCurrentTeb(), 0x1000);
#ifdef _WIN64
    void *peb = *(void **)((char *)NtCurrentTeb() + 0x60);
#else
    void *peb = *(void **)((char *)NtCurrentTeb() + 0x30);
#endif
    IN_SPACE(peb, 0x1000);
    IN_SPACE(&tls_var, sizeof tls_var);
    IN_SPACE(GetCommandLineW(), 2); IN_SPACE(GetCommandLineA(), 1);
    WCHAR *env = GetEnvironmentStringsW(); IN_SPACE(env, 2); FreeEnvironmentStringsW(env);
    /* modules: this program, a builtin DLL's image and one of its functions, a native DLL */
    IN_SPACE(GetModuleHandleW(NULL), 0x1000);
    IN_SPACE(GetModuleHandleW(L"kernel32.dll"), 0x1000);
    IN_SPACE(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "VirtualAlloc"), 1);
    HMODULE dll = LoadLibraryA("fakedll.dll");
    IN_SPACE(dll, 0x1000);
    /* heaps: the process heap (small, large, huge blocks), a private heap, the CRT, Local/Global */
    HANDLE ph = GetProcessHeap();
    void *h[64]; int nh = 0;
    for (SIZE_T n = 16; n <= (32u << 20); n *= 4) { void *p = HeapAlloc(ph, 0, n); IN_SPACE(p, n); h[nh++] = p; }
    HANDLE heap = HeapCreate(0, 0x10000, 0);
    CHECK(heap != NULL);
    void *hp = HeapAlloc(heap, HEAP_ZERO_MEMORY, 5000); IN_SPACE(hp, 5000);
    void *m1 = malloc(10), *m2 = malloc(1 << 20), *m3 = calloc(1, 20 << 20);
    IN_SPACE(m1, 10); IN_SPACE(m2, 1 << 20); IN_SPACE(m3, 20 << 20);
    void *loc = LocalAlloc(LMEM_FIXED, 300); IN_SPACE(loc, 300);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 70000); void *gp = GlobalLock(g); IN_SPACE(gp, 70000);
    /* virtual memory: small, large, reserved only, top-down */
    void *v1 = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); IN_SPACE(v1, 0x1000);
    void *v2 = VirtualAlloc(NULL, 64 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); IN_SPACE(v2, 64 << 20);
    void *v3 = VirtualAlloc(NULL, 256 << 20, MEM_RESERVE, PAGE_NOACCESS); IN_SPACE(v3, 256 << 20);
    void *v4 = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE); IN_SPACE(v4, 0x20000);
    void *v5 = NULL; SIZE_T s5 = 0x30000;
    CHECK(pNtAllocateVirtualMemory(GetCurrentProcess(), &v5, 0, &s5, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0); IN_SPACE(v5, s5);
    /* views: pagefile-backed and of a file */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8 << 20, NULL);
    void *view = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0); IN_SPACE(view, 8 << 20);
    WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE fsec = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
    void *fview = MapViewOfFile(fsec, FILE_MAP_READ, 0, 0, 0); IN_SPACE(fview, 0x1000);
    void *nview = NULL; SIZE_T nsize = 0;
    CHECK(pNtMapViewOfSection(sec, GetCurrentProcess(), &nview, 0, 0, NULL, &nsize, 1, 0, PAGE_READWRITE) == 0); IN_SPACE(nview, nsize);
    /* threads: stack, TEB, TLS, their heap blocks; a fiber's stack */
    struct thread_ptrs tp[4]; HANDLE th[4];
    memset(tp, 0, sizeof tp);
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, i == 3 ? 32 << 20 : 0, thread_main, &tp[i], 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) {
        IN_SPACE(tp[i].stack, 4); IN_SPACE(tp[i].teb, 0x1000); IN_SPACE(tp[i].heap, 100); IN_SPACE(tp[i].big, 3 << 20);
        IN_SPACE(tp[i].crt, 70000); IN_SPACE(tp[i].tls, 4);
        HeapFree(ph, 0, tp[i].heap); HeapFree(ph, 0, tp[i].big); free(tp[i].crt); CloseHandle(th[i]);
    }
    main_fiber = ConvertThreadToFiber(NULL);
    void *fib = CreateFiber(0x100000, fiber_main, NULL);
    IN_SPACE(fib, 16);
    SwitchToFiber(fib);
    IN_SPACE(fiber_stack, 4);
    DeleteFiber(fib); ConvertFiberToThread();

    UnmapViewOfFile(view); UnmapViewOfFile(fview); UnmapViewOfFile(nview); CloseHandle(sec); CloseHandle(fsec); CloseHandle(f);
    VirtualFree(v1, 0, MEM_RELEASE); VirtualFree(v2, 0, MEM_RELEASE); VirtualFree(v3, 0, MEM_RELEASE); VirtualFree(v4, 0, MEM_RELEASE); VirtualFree(v5, 0, MEM_RELEASE);
    GlobalUnlock(g); GlobalFree(g); LocalFree(loc); free(m1); free(m2); free(m3); HeapFree(heap, 0, hp); HeapDestroy(heap);
    for (int i = 0; i < nh; i++) HeapFree(ph, 0, h[i]);
    FreeLibrary(dll);
}

/* the limit itself: explicit addresses beyond it, queries beyond it. The values are Win11 26100.34034's
 * (sweep111_win26100_{x64,x86}.tsv, q1440.vm.{laa,nolaa}.*; lim is lpMaximumApplicationAddress + 1) */
static void test_limit(void)
{
    HANDLE self = GetCurrentProcess();
    /* past the 64 KiB no-access zone that ends user space (a large-address-aware 32-bit program's ends at 4 GiB:
     * the zone itself then) */
    int top = max_addr == 0xFFFEFFFFu;
    char *beyond = (char *)(max_addr + 1) + (top ? 0 : 0x10000);
#ifdef _WIN64
    const DWORD past = ERROR_INVALID_PARAMETER;
#else
    /* WoW64: STATUS_CONFLICTING_ADDRESSES = ERROR_INVALID_ADDRESS, but a view based beyond the limit is
     * STATUS_INVALID_PARAMETER; the same for a large-address-aware program (top) */
    const DWORD past = ERROR_INVALID_ADDRESS;
    const NTSTATUS nt_past = (NTSTATUS)0xC0000018, nt_span = (NTSTATUS)0xC0000018, nt_view = (NTSTATUS)0xC000000D;
#endif
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc((void *)(max_addr + 1), 0x10000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == past);
#ifndef _WIN64
    if (max_addr < 0x80000000u) {   /* these addresses exist in a 32-bit process on Linux: they must not be given out */
        for (ULONG_PTR a = 0x80000000u; a < 0xF0000000u; a += 0x8000000u) {
            SetLastError(0xdeadbeef);
            CHECK(VirtualAlloc((void *)a, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == NULL && GetLastError() == past);
        }
    }
#endif
    /* a range that starts inside and ends beyond */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc((void *)(max_addr + 1 - 0x10000), 0x20000, MEM_RESERVE, PAGE_READWRITE) == NULL && GetLastError() == past);
    void *b = (void *)(max_addr + 1); SIZE_T n = 0x10000;
#ifdef _WIN64
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC000000D);   /* Win11 x64: STATUS_INVALID_PARAMETER */
    b = beyond; n = 0x1000;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC000000D && b == beyond);
    b = (void *)(max_addr + 1 - 0x10000); n = 0x20000;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == (NTSTATUS)0xC000000D);
#else
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == nt_past);
    b = beyond; n = 0x1000;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == nt_past && b == beyond);
    b = (void *)(max_addr + 1 - 0x10000); n = 0x20000;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_READWRITE) == nt_span);
#endif
    /* a size no address space holds */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, max_addr, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);   /* VirtualAlloc.null.max_app */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, max_addr + 1, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);   /* .null.lim */
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, max_addr + 1 - 0xFFFF, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, max_addr + 2, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    b = NULL; n = max_addr + 1;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_NOACCESS) == (NTSTATUS)0xC0000018 && !b);
    b = NULL; n = max_addr + 1 - 0xFFFF;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_NOACCESS) == (NTSTATUS)0xC0000017 && !b);
    b = NULL; n = max_addr + 2;
    CHECK(pNtAllocateVirtualMemory(self, &b, 0, &n, MEM_RESERVE, PAGE_NOACCESS) == (NTSTATUS)0xC000000D && !b);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, ~(SIZE_T)0, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(NULL, 0, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the last 64 KiB unit of user space can be had (when free), the one below the limit address too */
    void *last = VirtualAlloc((void *)(max_addr + 1 - 0x10000), 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (last) { CHECK(last == (void *)(max_addr + 1 - 0x10000)); ((char *)last)[0xFFFF] = 1; VirtualFree(last, 0, MEM_RELEASE); }
    else CHECK(GetLastError() == ERROR_INVALID_ADDRESS);   /* taken */
    /* a taken address: ERROR_INVALID_ADDRESS (bug: ERROR_NOT_ENOUGH_MEMORY) */
    void *v = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(VirtualAlloc(v, 0x10000, MEM_RESERVE, PAGE_NOACCESS) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);
    VirtualFree(v, 0, MEM_RELEASE);

    /* KUSER_SHARED_DATA is at its address whatever was mapped before it (bug while fixing the above: with every
     * mapping below 2 GiB the first heap arena took 0x7FFE0000, and readers of the page's tick count spun) */
    CHECK(!IsBadReadPtr((void *)0x7FFE0000, 0x1000) && *(volatile ULONG *)0x7FFE026C == 10 /* NtMajorVersion */);
    {
        volatile ULONG *tick = (volatile ULONG *)0x7FFE0320; ULONG t0 = tick[0];
        Sleep(50);
        CHECK(tick[0] != t0 && tick[1] == tick[2]);
    }

    /* views */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, 0, beyond) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, 0, (void *)(max_addr + 1 - 0x10000)) == NULL && GetLastError() == ERROR_INVALID_ADDRESS);   /* MapViewOfFileEx.lim-10000.0 */
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, 0x20000, (void *)(max_addr + 1 - 0x10000)) == NULL && GetLastError() == past);
    SetLastError(0xdeadbeef);
    CHECK(MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, 0, (void *)(max_addr + 1)) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    b = (void *)(max_addr + 1 - 0x10000); n = 0;
    CHECK(pNtMapViewOfSection(sec, self, &b, 0, 0, NULL, &n, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC0000018);
    n = 0x20000;
    CHECK(pNtMapViewOfSection(sec, self, &b, 0, 0, NULL, &n, 1, 0, PAGE_READWRITE) == (sizeof(void *) == 8 ? (NTSTATUS)0xC000000D : (NTSTATUS)0xC0000018));
    b = beyond; n = 0;
#ifdef _WIN64
    CHECK(pNtMapViewOfSection(sec, self, &b, 0, 0, NULL, &n, 1, 0, PAGE_READWRITE) == (NTSTATUS)0xC000000D && b == beyond);   /* Win11 x64: STATUS_INVALID_PARAMETER */
#else
    CHECK(pNtMapViewOfSection(sec, self, &b, 0, 0, NULL, &n, 1, 0, PAGE_READWRITE) == nt_view && b == beyond);
#endif
    CloseHandle(sec);

    /* VirtualQuery: beyond the limit there is no address to ask about (rows VirtualQuery.lim, .lim+8000, .lim+10000,
     * .FFFFF000), but for a 32-bit program below 2 GiB the rest of its 4 GiB is one reserved region, from the second page
     * on (x86 nolaa rows .7FFF0000 to .FFFFF000). Bugs: it answered from the host's mappings up there; then with a
     * reserved region of 64 KiB. */
    MEMORY_BASIC_INFORMATION mi;
    const int rest = max_addr < 0x80000000u;
    const ULONG_PTR ask[] = { max_addr + 1, max_addr + 0x8001, (ULONG_PTR)beyond, (ULONG_PTR)beyond + (top ? 0x8000 : 0x10000000), 0xFFFEF000u, 0xFFFF0000u, ~(ULONG_PTR)0xFFF };
    for (int i = 0; i < 7; i++) {
        if (ask[i] <= max_addr) continue;
        memset(&mi, 0x55, sizeof mi);
        SetLastError(0xdeadbeef);
        SIZE_T got = VirtualQuery((void *)ask[i], &mi, sizeof mi);
        if (rest && i && ask[i] < 0xFFFF0000u)
            CHECK(got == sizeof mi && (ULONG_PTR)mi.BaseAddress == ask[i] && mi.RegionSize == 0xFFFF0000u - ask[i] && mi.State == MEM_RESERVE && mi.Protect == 0 &&
                  mi.AllocationProtect == PAGE_READONLY && mi.Type == MEM_PRIVATE && (ULONG_PTR)mi.AllocationBase == max_addr + 1);
        else CHECK(got == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* walking the address space with VirtualQuery ends at the limit and covers it without holes */
    ULONG_PTR a = 0x10000; int regions = 0;
    while (a <= max_addr && VirtualQuery((void *)a, &mi, sizeof mi) == sizeof mi && mi.RegionSize && regions < 1000000) {
        if ((ULONG_PTR)mi.BaseAddress > a) break;
        a = (ULONG_PTR)mi.BaseAddress + mi.RegionSize; regions++;
        if (mi.State != MEM_FREE && (ULONG_PTR)mi.BaseAddress + mi.RegionSize - 1 > max_addr) { printf("FAIL: region %p+%#Ix above the limit\n", mi.BaseAddress, mi.RegionSize); fails++; }
    }
    CHECK(a == max_addr + 1);
}

/* fill the address space: every block lies inside it, and nearly all of it can be had */
static void test_fill(void)
{
    enum { BLOCK = 4 << 20, MAXB = 4096 };
    static void *blocks[MAXB]; int n = 0; ULONG_PTR highest = 0;
    MEMORYSTATUSEX before = { sizeof before }; GlobalMemoryStatusEx(&before);
    while (n < MAXB) {
        void *p = VirtualAlloc(NULL, BLOCK, MEM_RESERVE, PAGE_NOACCESS);
        if (!p) { CHECK(GetLastError() == ERROR_NOT_ENOUGH_MEMORY); break; }
        if ((ULONG_PTR)p + BLOCK - 1 > max_addr) { printf("FAIL: block %d at %p lies above %p\n", n, p, (void *)max_addr); fails++; VirtualFree(p, 0, MEM_RELEASE); break; }
        if ((ULONG_PTR)p > highest) highest = (ULONG_PTR)p;
        blocks[n++] = p;
#ifdef _WIN64
        if (n == 1024) break;   /* 4 GiB: enough to see nothing goes wrong */
#endif
    }
    ULONGLONG got = (ULONGLONG)n * BLOCK;
#ifndef _WIN64
    MEMORYSTATUSEX full = { sizeof full };
    GlobalMemoryStatusEx(&full);
    /* what the program was told is free could be had (4 MiB blocks: fragmentation leaves some unused), and when
     * the space is full it is reported so */
    CHECK(got + (400u << 20) > before.ullAvailVirtual);
    CHECK(full.ullAvailVirtual < (400u << 20));
    /* (vm.legacy_va_layout: the kernel maps bottom-up from a third of the address space; Titania cannot change a
     * system-wide setting, unlike ulimit -s unlimited, which it leaves by starting again) */
    char legacy = '0';
    FILE *lf = fopen("Z:\\proc\\sys\\vm\\legacy_va_layout", "r");
    if (lf) { if (fread(&legacy, 1, 1, lf) != 1) legacy = '0'; fclose(lf); }
    if (legacy != '0') printf("SKIP: vm.legacy_va_layout=%c, the amount of usable address space is not checked\n", legacy);
    else if (max_addr < 0x80000000u) CHECK(got > (1200u << 20) && highest < 0x80000000u);
    else CHECK(got > (2600u << 20) && highest >= 0x80000000u);   /* large-address-aware: the upper half is used */
    /* with the space full, small allocations still work or fail cleanly */
    void *small = HeapAlloc(GetProcessHeap(), 0, 64);
    if (small) { IN_SPACE(small, 64); HeapFree(GetProcessHeap(), 0, small); }
#endif
    printf("filled %llu MiB in %d blocks, highest %p\n", got >> 20, n, (void *)highest);
    for (int i = 0; i < n; i++) CHECK(VirtualFree(blocks[i], 0, MEM_RELEASE));
}

/* A thread created with stack size 0 gets the image's SizeOfStackReserve (addrspace_laa.exe is linked with
 * 8 MiB). Bug: the reservation in the header was never read; with 2 MiB a thread on 32-bit the 5 MiB used here
 * overflowed. */
static __attribute__((noinline)) DWORD deep(volatile char *prev, int left)
{
    volatile char block[64 * 1024];
    block[0] = prev ? prev[0] : 1; block[sizeof block - 1] = block[0];
    return left ? deep(block, left - 1) + block[sizeof block - 1] - 1 : 0x77;
}
static DWORD WINAPI deep_thread(void *p) { return deep(NULL, (int)(ULONG_PTR)p); }
/* VirtualQuery answers for the page asked about, and a thread's stack is a region of its own. Bug: BaseAddress was
 * the start of the run and RegionSize its whole size, and the stack was merged with private memory next to it. The
 * Boehm collector (Unity's Mono) takes "page of the stack pointer + RegionSize" for the stack's base: it scanned far
 * past the stack, faulted in the first unmapped page on every collection, and Unity games hung at start. */
static void check_stack_region(void)
{
    volatile char local = 0;
    BYTE *teb = (BYTE *)NtCurrentTeb();
    ULONG_PTR stack_base = *(ULONG_PTR *)(teb + sizeof(void *)), page = (ULONG_PTR)&local & ~(ULONG_PTR)0xFFF;
    ULONG_PTR dealloc = *(ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x1478 : 0xE0C));
    MEMORY_BASIC_INFORMATION mi;
    CHECK(VirtualQuery((void *)&local, &mi, sizeof mi) == sizeof mi && (ULONG_PTR)mi.BaseAddress == page);
    CHECK((ULONG_PTR)mi.BaseAddress + mi.RegionSize == stack_base && (ULONG_PTR)mi.AllocationBase == dealloc);
    CHECK(mi.State == MEM_COMMIT && mi.Protect == PAGE_READWRITE && mi.Type == MEM_PRIVATE);
}
static DWORD WINAPI stack_region_thread(void *p) { (void)p; check_stack_region(); return 0; }
static void test_query_page(void)
{
    MEMORY_BASIC_INFORMATION mi;
    BYTE *p = VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL);
    if (p) {
        CHECK(VirtualQuery(p + 5 * 4096 + 123, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == p + 5 * 4096 && mi.RegionSize == 11 * 4096 && mi.AllocationBase == p);
        CHECK(VirtualQuery(p, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == p && mi.RegionSize == 16 * 4096);
        CHECK(VirtualQuery(p + 16 * 4096 - 1, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == p + 15 * 4096 && mi.RegionSize == 4096);
        /* a run of other attributes ends the region; the query never reaches back before its page */
        DWORD old;
        CHECK(VirtualProtect(p + 8 * 4096, 2 * 4096, PAGE_READONLY, &old));
        CHECK(VirtualQuery(p + 6 * 4096, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == p + 6 * 4096 && mi.RegionSize == 2 * 4096 && mi.Protect == PAGE_READWRITE);
        CHECK(VirtualQuery(p + 9 * 4096 + 1, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == p + 9 * 4096 && mi.RegionSize == 4096 && mi.Protect == PAGE_READONLY && mi.AllocationBase == p);
        /* freed: the page asked about starts the free region */
        CHECK(VirtualFree(p, 0, MEM_RELEASE));
        CHECK(VirtualQuery(p + 3 * 4096 + 7, &mi, sizeof mi) == sizeof mi && mi.State == MEM_FREE && mi.BaseAddress == p + 3 * 4096 && mi.RegionSize >= 13 * 4096 && !mi.AllocationBase);
    }
    /* the stack of this thread, with private memory placed right at its base when the address is free (what the
     * host's map merges with the stack), and of a new thread */
    BYTE *teb = (BYTE *)NtCurrentTeb();
    void *above = VirtualAlloc(*(void **)(teb + sizeof(void *)), 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    check_stack_region();
    if (above) VirtualFree(above, 0, MEM_RELEASE);
    HANDLE t = CreateThread(NULL, 0, stack_region_thread, NULL, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 60000) == WAIT_OBJECT_0);
    CloseHandle(t);
    /* misuse: a too-small buffer, a NULL address (the first 64 KiB are never anyone's) */
    SetLastError(0xdeadbeef);
    CHECK(VirtualQuery(&mi, &mi, sizeof mi - 1) == 0 && GetLastError() == ERROR_BAD_LENGTH);
    CHECK(VirtualQuery(NULL, &mi, sizeof mi) == sizeof mi && mi.BaseAddress == NULL && mi.State != MEM_COMMIT);
}
static void test_stack(void)
{
    const BYTE *img = (const BYTE *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(img + *(const LONG *)(img + 0x3C));
    SIZE_T reserve = nt->OptionalHeader.SizeOfStackReserve;
    DWORD code = 0;
    HANDLE t = CreateThread(NULL, 0, deep_thread, (void *)(ULONG_PTR)(reserve >= (6u << 20) ? 80 : 8), 0, NULL);   /* 5 MiB, or 512 KiB of the default 1-2 MiB */
    CHECK(t && WaitForSingleObject(t, 60000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0x77);
    CloseHandle(t);
    /* an explicit reservation is taken as given (and still enough for what the thread uses) */
    t = CreateThread(NULL, 3u << 20, deep_thread, (void *)(ULONG_PTR)36, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t && WaitForSingleObject(t, 60000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 0x77);
    CloseHandle(t);
    printf("image stack reservation %lu KiB\n", (unsigned long)(reserve >> 10));
}

/* Host libraries the program brings in (the Vulkan loader, its drivers, LLVM) do not take a 2 GiB program's
 * address space: they are loaded before the upper half is reserved. Bug: 204 MiB of them landed below 2 GiB. */
static int hostlibs(void)
{
    HMODULE v = LoadLibraryA("vulkan-1.dll");
    typedef int (WINAPI *ci_t)(const void *, const void *, void **);
    typedef int (WINAPI *ep_t)(void *, unsigned *, void **);
    struct { int sType; const void *pNext; unsigned flags; const void *app; unsigned nl; const void *l; unsigned ne; const void *e; } ci;
    void *inst = NULL; int r = -1; unsigned nd = 0;
    memset(&ci, 0, sizeof ci); ci.sType = 1;
    if (v) { r = ((ci_t)GetProcAddress(v, "vkCreateInstance"))(&ci, NULL, &inst); if (!r) ((ep_t)GetProcAddress(v, "vkEnumeratePhysicalDevices"))(inst, &nd, NULL); }
    if (r) { printf("ADDRSPACE HOSTLIBS SKIP: no Vulkan instance (%d)\n", r); return 0; }
    FILE *f = fopen("Z:\\proc\\self\\maps", "r"); char line[600];
    unsigned long long low = 0, high = 0;
    while (f && fgets(line, sizeof line, f)) {
        unsigned long long a, b;
        if (sscanf(line, "%llx-%llx", &a, &b) != 2 || !strstr(line, ".so") || !strchr(line, '/')) continue;
        if (a < 0x7FFF0000ull) low += b - a; else high += b - a;
    }
    if (f) fclose(f);
    printf("host libraries below 2 GiB: %llu MiB, above: %llu MiB (%u devices)\n", low >> 20, high >> 20, nd);
    CHECK(f != NULL && high > 0);
    if (max_addr < 0x80000000u) CHECK(low < (32u << 20));
    printf(fails ? "ADDRSPACE HOSTLIBS FAIL\n" : "ADDRSPACE HOSTLIBS OK\n");
    return fails != 0;
}

/* placed allocations, as LuaJIT makes them: zero_bits = 1 (the low 2 GiB) for every block */
static void bench(void)
{
    enum { N = 2000 };
    static void *p[N]; SIZE_T sz;
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
    for (int zb = 0; zb < 2; zb++) {
        double best = 1e9;
        for (int round = 0; round < 5; round++) {
            QueryPerformanceCounter(&t0);
            for (int i = 0; i < N; i++) { p[i] = NULL; sz = 0x20000; pNtAllocateVirtualMemory(GetCurrentProcess(), &p[i], zb, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); }
            QueryPerformanceCounter(&t1);
            for (int i = 0; i < N; i++) if (p[i]) { if (zb && (ULONG_PTR)p[i] + 0x20000 > 0x80000000u) fails++; sz = 0; pNtFreeVirtualMemory(GetCurrentProcess(), &p[i], &sz, MEM_RELEASE); } else fails++;
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
            if (ns < best) best = ns;
        }
        printf("NtAllocateVirtualMemory zero_bits=%d: %.0f ns per 128 KiB allocation\n", zb, best);
    }
    /* alternating allocate/free of one block: the free address is the first gap again */
    double best = 1e9;
    for (int round = 0; round < 5; round++) {
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) { void *q = NULL; sz = 0x20000; pNtAllocateVirtualMemory(GetCurrentProcess(), &q, 1, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); sz = 0; pNtFreeVirtualMemory(GetCurrentProcess(), &q, &sz, MEM_RELEASE); }
        QueryPerformanceCounter(&t1);
        double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
        if (ns < best) best = ns;
    }
    printf("zero_bits=1 allocate+free: %.0f ns\n", best);
    double vbest = 1e9;
    for (int round = 0; round < 5; round++) {
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < N; i++) { void *q = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); VirtualFree(q, 0, MEM_RELEASE); }
        QueryPerformanceCounter(&t1);
        double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart / N;
        if (ns < vbest) vbest = ns;
    }
    printf("VirtualAlloc+VirtualFree: %.0f ns\n", vbest);
    {   /* a poll per frame: mean and worst call */
        MEMORYSTATUSEX ms = { sizeof ms }; double sum = 0, worst = 0;
        for (int i = 0; i < 240; i++) {
            QueryPerformanceCounter(&t0); GlobalMemoryStatusEx(&ms); QueryPerformanceCounter(&t1);
            double ns = (double)(t1.QuadPart - t0.QuadPart) * 1e9 / (double)f.QuadPart;
            sum += ns; if (ns > worst) worst = ns;
            Sleep(16);
        }
        printf("GlobalMemoryStatusEx once per frame: mean %.0f ns, worst %.0f ns\n", sum / 240, worst);
    }
}

/* AVL VM region tree stress: many reservations, page-level protect splits, guard-page consumption,
 * coalescing on restore, and out-of-order MEM_RELEASE. */
static volatile LONG vm_guard_hits;
static LONG WINAPI vm_guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        InterlockedIncrement(&vm_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void test_vm_tree_stress(void)
{
    enum { N = 256 };
    void *blks[N];
    for (int i = 0; i < N; i++) {
        blks[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(blks[i] != NULL);
    }
    /* Split middle pages with PAGE_READONLY, then verify VirtualQuery sees all 3 pieces */
    for (int i = 0; i < N; i += 2) {
        if (!blks[i]) continue;
        DWORD old = 0;
        CHECK(VirtualProtect((BYTE *)blks[i] + 0x4000, 0x4000, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(blks[i], &mbi, sizeof mbi) == sizeof mbi && mbi.RegionSize == 0x4000 && mbi.Protect == PAGE_READWRITE);
        CHECK(VirtualQuery((BYTE *)blks[i] + 0x4000, &mbi, sizeof mbi) == sizeof mbi && mbi.RegionSize == 0x4000 && mbi.Protect == PAGE_READONLY);
        CHECK(VirtualQuery((BYTE *)blks[i] + 0x8000, &mbi, sizeof mbi) == sizeof mbi && mbi.RegionSize == 0x8000 && mbi.Protect == PAGE_READWRITE);
    }
    /* Restore protection -> pieces must coalesce back to full 64 KiB region */
    for (int i = 0; i < N; i += 2) {
        if (!blks[i]) continue;
        DWORD old = 0;
        CHECK(VirtualProtect((BYTE *)blks[i] + 0x4000, 0x4000, PAGE_READWRITE, &old) && old == PAGE_READONLY);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(blks[i], &mbi, sizeof mbi) == sizeof mbi && mbi.RegionSize == 0x10000 && mbi.Protect == PAGE_READWRITE);
    }
    /* PAGE_GUARD faults inside split regions must lift guard one page at a time without crashing */
    vm_guard_hits = 0;
    PVOID vh = AddVectoredExceptionHandler(1, vm_guard_veh);
    for (int i = 0; i < 32; i++) {
        if (!blks[i]) continue;
        DWORD old = 0;
        volatile BYTE *gp = (volatile BYTE *)blks[i] + 0x2000;
        CHECK(VirtualProtect((void *)gp, 0x2000, PAGE_READWRITE | PAGE_GUARD, &old));
        *gp = (BYTE)i;
        CHECK(*gp == (BYTE)i);
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery((void *)gp, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_READWRITE);
        CHECK(VirtualQuery((void *)(gp + 0x1000), &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == (PAGE_READWRITE | PAGE_GUARD));
    }
    CHECK(vm_guard_hits == 32);
    if (vh) RemoveVectoredExceptionHandler(vh);
    /* Free in scrambled order (evens reverse, then odds forward) to stress AVL deletions */
    for (int i = N - 2; i >= 0; i -= 2) if (blks[i]) CHECK(VirtualFree(blks[i], 0, MEM_RELEASE));
    for (int i = 1; i < N; i += 2) if (blks[i]) CHECK(VirtualFree(blks[i], 0, MEM_RELEASE));
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtAllocateVirtualMemory = (void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    pNtFreeVirtualMemory = (void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    pNtMapViewOfSection = (void *)GetProcAddress(nt, "NtMapViewOfSection");
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(); printf(fails ? "ADDRSPACE BENCH FAIL\n" : "ADDRSPACE BENCH OK\n"); return fails != 0; }
    int forced = argc > 1 && !strcmp(argv[1], "forced");
    SYSTEM_INFO si; GetSystemInfo(&si);
    max_addr = (ULONG_PTR)si.lpMaximumApplicationAddress;
    if (argc > 1 && !strcmp(argv[1], "hostlibs")) return hostlibs();
    const BYTE *img = (const BYTE *)GetModuleHandleW(NULL);
    int laa = (*(const WORD *)(img + *(const LONG *)(img + 0x3C) + 4 + 18) & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0;
#ifdef _WIN64
    CHECK(max_addr == 0x7FFFFFFEFFFFull && laa);
#else
    CHECK(max_addr == (laa || forced ? 0xFFFEFFFFu : 0x7FFEFFFFu));
#endif
    CHECK(si.lpMinimumApplicationAddress == (void *)0x10000);
    test_pointers();
    test_query_page();
    test_vm_tree_stress();
    test_stack();
    test_limit();
    test_fill();
    test_pointers();   /* again in whatever the fill left */
    printf("max %p, %s, %d pointers above 2 GiB\n", (void *)max_addr, laa ? "large-address-aware" : forced ? "forced large-address-aware" : "not large-address-aware", above);
    printf(fails ? "ADDRSPACE FAIL (%d)\n" : "ADDRSPACE OK\n", fails);
    return fails != 0;
}
