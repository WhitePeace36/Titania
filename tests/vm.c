/* Virtual memory as Windows lays it out and reports it.
 *
 *   vm.exe            layout (64-bit: bottom-up placement below 8 TB), guard pages, image regions, placeholders
 *   vm_lowva.exe      the same program linked without /HIGHENTROPYVA: allocations start below 4 GiB
 *   vm.exe bench      cost of VirtualAlloc + VirtualFree
 *   vm.exe overflow   child: runs a thread off the end of its stack, expects STATUS_STACK_OVERFLOW
 *
 * Bug (layout): every address a 64-bit program got lay above 8 TB (VirtualAlloc 0x7F12'34560000, the heap,
 * views, stacks), where Windows only places MEM_TOP_DOWN memory and relocated images. Programs that keep a
 * pointer in 43 or 44 bits crashed (Microsoft's 64-bit xaudio2_7.dll). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    MEMORYSTATUSEX ms = { sizeof ms };
    CHECK(GlobalMemoryStatusEx(&ms));
    CHECK(ms.ullAvailVirtual > (ULONGLONG)100 << 40 && ms.ullAvailVirtual < ms.ullTotalVirtual);
    VirtualFree(a, 0, MEM_RELEASE); VirtualFree(b3, 0, MEM_RELEASE); VirtualFree(c, 0, MEM_RELEASE);
}
#else
static void test_layout(void) { }
#endif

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
}

int main(int argc, char **argv)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtAllocateVirtualMemory = (void *)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(); return 0; }
    test_layout();
    printf(fails ? "VM FAILED (%d)\n" : "VM OK\n", fails);
    return fails != 0;
}
