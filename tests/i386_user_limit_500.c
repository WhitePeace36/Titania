/*
 * Regression test for Topic 500: 32-bit non-LAA user_limit enforcement (0x7FFEFFFF).
 *
 * Reproduces the exact Battle.net i386 failure modes:
 *  1. Host libraries (Vulkan/PipeWire/glibc) unmapping a hole above 0x7FFEFFFF after startup,
 *     causing VirtualAlloc / MapViewOfFile / CreateDIBSection / CreateFiber / AtlThunk /
 *     NtGetNlsSectionPtr / GlobalAlloc(GMEM_MOVEABLE) / LoadLibraryEx(AS_DATAFILE) to land
 *     above 0x7FFEFFFF.
 *  2. glibc's internal stack_cache holding a freed host thread stack above 0x7FFEFFFF, causing
 *     CreateThread's worker thread stack to land > 0x7FFEFFFF so nested CreateThread /
 *     NtCreateThreadEx / NtWaitForSingleObject fail tt_probe_* with STATUS_ACCESS_VIOLATION
 *     (Battle.net vivoxsdk.dll+0x16a11b crash).
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct {
    ULONG_PTR Attribute;
    SIZE_T    Size;
    ULONG_PTR Value;
    PSIZE_T   ReturnLength;
} PS_ATTRIBUTE_;
typedef struct {
    SIZE_T        TotalLength;
    PS_ATTRIBUTE_ Attributes[1];
} PS_ATTRIBUTE_LIST_;

static NTSTATUS (WINAPI *pNtAllocateVirtualMemory)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static NTSTATUS (WINAPI *pNtFreeVirtualMemory)(HANDLE, void **, SIZE_T *, ULONG);
static NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, int, ULONG, ULONG);
static NTSTATUS (WINAPI *pNtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
static NTSTATUS (WINAPI *pNtCreateThreadEx)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
static NTSTATUS (WINAPI *pNtGetNlsSectionPtr)(ULONG, ULONG, void *, void **, SIZE_T *);

static ULONG_PTR max_addr;

static void check_ptr_(int line, const char *what, const void *p, SIZE_T sz)
{
    if (!p) {
        printf("FAIL line %d: %s is NULL (err=%lu)\n", line, what, (unsigned long)GetLastError());
        fails++;
        return;
    }
    ULONG_PTR a = (ULONG_PTR)p;
    if (a > max_addr || (sz > 0 && sz - 1 > max_addr - a)) {
        printf("FAIL line %d: %s %p+%#Ix exceeds max_addr %p\n", line, what, p, sz, (void *)max_addr);
        fails++;
    }
}
#define IN_USER(p, sz) check_ptr_(__LINE__, #p, (p), (sz))

struct grandchild_res {
    void *stack;
    void *teb;
    NTSTATUS wait_st;
    DWORD ok;
};

static DWORD WINAPI grandchild_proc(void *arg)
{
    volatile int local = 0x1234;
    struct grandchild_res *r = (struct grandchild_res *)arg;
    r->stack = (void *)&local;
    r->teb = NtCurrentTeb();
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    LARGE_INTEGER to;
    to.QuadPart = -100000LL; /* 10 ms relative timeout on grandchild stack */
    r->wait_st = (ev && pNtWaitForSingleObject) ? pNtWaitForSingleObject(ev, FALSE, &to) : -1;
    if (ev) CloseHandle(ev);
    r->ok = 1;
    return 42;
}

struct worker_res {
    void *stack;
    void *teb;
    NTSTATUS wait_st;
    DWORD child_exit;
    NTSTATUS nt_create_st;
    DWORD nt_child_exit;
    struct grandchild_res gc1;
    struct grandchild_res gc2;
};

static DWORD WINAPI worker_proc(void *arg)
{
    volatile int local = 0x5678;
    struct worker_res *r = (struct worker_res *)arg;
    r->stack = (void *)&local;
    r->teb = NtCurrentTeb();

    /* Stack-pointer probe test #1: NtWaitForSingleObject with stack LARGE_INTEGER */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    LARGE_INTEGER to;
    to.QuadPart = -100000LL;
    r->wait_st = (ev && pNtWaitForSingleObject) ? pNtWaitForSingleObject(ev, FALSE, &to) : -1;
    if (ev) CloseHandle(ev);

    /* Stack-pointer probe test #2 (exact vivoxsdk.dll+0x16b2b8 CreateStaApartmentThreadNamed pattern):
     * nested CreateThread passes stack-resident HANDLE & PS_ATTRIBUTE_LIST to NtCreateThreadEx. */
    DWORD tid = 0;
    HANDLE ch = CreateThread(NULL, 0, grandchild_proc, &r->gc1, 0, &tid);
    if (ch) {
        WaitForSingleObject(ch, 10000);
        GetExitCodeThread(ch, &r->child_exit);
        CloseHandle(ch);
    }

    /* Stack-pointer probe test #3: direct NtCreateThreadEx with stack-resident out handle & attr list */
    if (pNtCreateThreadEx) {
        HANDLE nth = NULL;
        DWORD client_id[4] = { 0, 0, 0, 0 };
        PS_ATTRIBUTE_LIST_ al;
        al.TotalLength = sizeof(al);
        al.Attributes[0].Attribute = 0x10003; /* PS_ATTRIBUTE_CLIENT_ID */
        al.Attributes[0].Size = 2 * sizeof(void *);
        al.Attributes[0].Value = (ULONG_PTR)client_id;
        al.Attributes[0].ReturnLength = NULL;
        r->nt_create_st = pNtCreateThreadEx(&nth, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                            (void *)grandchild_proc, &r->gc2, 0, 0, 0, 0, &al);
        if (r->nt_create_st == 0 && nth) {
            WaitForSingleObject(nth, 10000);
            GetExitCodeThread(nth, &r->nt_child_exit);
            CloseHandle(nth);
        }
    }
    return 77;
}

static void *g_main_fiber;
static void *g_fiber_sp;
static void WINAPI fiber_proc(void *arg)
{
    volatile int local = 0;
    (void)arg;
    g_fiber_sp = (void *)&local;
    SwitchToFiber(g_main_fiber);
}

static void check_allocations(LONGLONG (WINAPI *punch)(int, DWORD))
{
    /* Helper macro: on 32-bit non-LAA with TITANIA_TEST_HOOKS=1, punch a fresh 16 MiB high hole
     * above 0x7FFEFFFF immediately before each individual allocator so EVERY guest mmap path is
     * independently proven to reject/reseal a live high hole. */
#define PUNCH_HIGH_HOLE() do { if (punch) { LONGLONG _h = punch(47, 0); CHECK(_h > (LONGLONG)max_addr); } } while (0)

    /* 1. VirtualAlloc (exact Battle.net Helper 0x3f0000 size x 16) */
    PUNCH_HIGH_HOLE();
    void *va_ptrs[16];
    for (int i = 0; i < 16; i++) {
        va_ptrs[i] = VirtualAlloc(NULL, 0x3f0000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        IN_USER(va_ptrs[i], 0x3f0000);
    }
    for (int i = 0; i < 16; i++) {
        if (va_ptrs[i]) CHECK(VirtualFree(va_ptrs[i], 0, MEM_RELEASE));
    }

    /* 2. NtAllocateVirtualMemory */
    PUNCH_HIGH_HOLE();
    void *nt_base = NULL;
    SIZE_T nt_sz = 0x100000;
    CHECK(pNtAllocateVirtualMemory(GetCurrentProcess(), &nt_base, 0, &nt_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == 0);
    IN_USER(nt_base, nt_sz);
    if (nt_base) {
        SIZE_T fsz = 0;
        CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &nt_base, &fsz, MEM_RELEASE) == 0);
    }

    /* 3. MapViewOfFile & NtMapViewOfSection */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x200000, NULL);
    CHECK(sec != NULL);
    if (sec) {
        PUNCH_HIGH_HOLE();
        void *v1 = MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
        IN_USER(v1, 0x200000);
        PUNCH_HIGH_HOLE();
        void *v2 = NULL;
        SIZE_T v2_sz = 0;
        CHECK(pNtMapViewOfSection(sec, GetCurrentProcess(), &v2, 0, 0, NULL, &v2_sz, 1, 0, PAGE_READWRITE) == 0);
        IN_USER(v2, v2_sz);
        if (v1) CHECK(UnmapViewOfFile(v1));
        if (v2) CHECK(UnmapViewOfFile(v2));
        CloseHandle(sec);
    }

    /* 4. CreateDIBSection (gdi.cpp mmap) */
    PUNCH_HIGH_HOLE();
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 256;
    bmi.bmiHeader.biHeight = -256;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *dib_bits = NULL;
    HBITMAP hbm = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(hbm != NULL);
    IN_USER(dib_bits, 256 * 256 * 4);
    if (hbm) DeleteObject(hbm);

    /* 5. CreateFiber stack (fiber.cpp mmap) */
    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL);
    if (g_main_fiber) {
        PUNCH_HIGH_HOLE();
        void *fib = CreateFiber(0x100000, fiber_proc, NULL);
        CHECK(fib != NULL);
        if (fib) {
            g_fiber_sp = NULL;
            SwitchToFiber(fib);
            IN_USER(g_fiber_sp, 4);
            DeleteFiber(fib);
        }
        ConvertFiberToThread();
    }

    /* 6. AtlThunk_AllocateData (atlthunk.cpp mmap) */
    HMODULE atl = LoadLibraryA("atlthunk.dll");
    if (atl) {
        void *(WINAPI *pAlloc)(void) = (void *)GetProcAddress(atl, "AtlThunk_AllocateData");
        void (WINAPI *pFree)(void *) = (void *)GetProcAddress(atl, "AtlThunk_FreeData");
        if (pAlloc && pFree) {
            PUNCH_HIGH_HOLE();
            void *tk = pAlloc();
            IN_USER(tk, 32);
            if (tk) pFree(tk);
        }
        FreeLibrary(atl);
    }

    /* 7. NtGetNlsSectionPtr (ntdll_syscalls_ext.cpp mmap) */
    if (pNtGetNlsSectionPtr) {
        PUNCH_HIGH_HOLE();
        void *nls_ptr = NULL;
        SIZE_T nls_sz = 0;
        CHECK(pNtGetNlsSectionPtr(11, 1252, NULL, &nls_ptr, &nls_sz) == 0);
        IN_USER(nls_ptr, nls_sz ? nls_sz : 4096);
    }

    /* 8. GlobalAlloc(GMEM_MOVEABLE) handle table & locked pointer (kernel32_heap.cpp mmap) */
    PUNCH_HIGH_HOLE();
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4096);
    IN_USER(hg, sizeof(void *));
    if (hg) {
        void *gp = GlobalLock(hg);
        IN_USER(gp, 4096);
        GlobalUnlock(hg);
        GlobalFree(hg);
    }

    /* 9. LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE) (loader_api.cpp mmap) */
    WCHAR self[MAX_PATH];
    if (GetModuleFileNameW(NULL, self, MAX_PATH)) {
        PUNCH_HIGH_HOLE();
        HMODULE df = LoadLibraryExW(self, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(df != NULL);
        if (df) {
            void *df_base = (void *)((ULONG_PTR)df & ~(ULONG_PTR)3);
            IN_USER(df_base, 0x1000);
            FreeLibrary(df);
        }
    }
#undef PUNCH_HIGH_HOLE
}

int main(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    max_addr = (ULONG_PTR)si.lpMaximumApplicationAddress;

#ifndef _WIN64
    CHECK(max_addr <= (ULONG_PTR)0x7FFEFFFFu);
    CHECK(max_addr == (ULONG_PTR)0x7FFEFFFFu);
#else
    CHECK(max_addr == (ULONG_PTR)0x7FFFFFFEFFFFull);
#endif

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtAllocateVirtualMemory = (void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    pNtFreeVirtualMemory     = (void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    pNtMapViewOfSection      = (void *)GetProcAddress(nt, "NtMapViewOfSection");
    pNtWaitForSingleObject   = (void *)GetProcAddress(nt, "NtWaitForSingleObject");
    pNtCreateThreadEx        = (void *)GetProcAddress(nt, "NtCreateThreadEx");
    pNtGetNlsSectionPtr      = (void *)GetProcAddress(nt, "NtGetNlsSectionPtr");
    CHECK(pNtAllocateVirtualMemory && pNtFreeVirtualMemory && pNtMapViewOfSection);
    CHECK(pNtWaitForSingleObject && pNtCreateThreadEx);

    /* Main thread stack, TEB, PEB must be inside user space */
    volatile int main_local = 0;
    IN_USER((void *)&main_local, sizeof(main_local));
    IN_USER(NtCurrentTeb(), 0x1000);
#ifdef _WIN64
    void *peb = *(void **)((char *)NtCurrentTeb() + 0x60);
#else
    void *peb = *(void **)((char *)NtCurrentTeb() + 0x30);
#endif
    IN_USER(peb, 0x1000);

#ifndef _WIN64
    /* Explicit hint above user_limit must be rejected */
    CHECK(VirtualAlloc((void *)0x80000000u, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == NULL);
#endif

    /* Deterministic high-hole + glibc stack_cache poisoning on 32-bit non-LAA (when TITANIA_TEST_HOOKS=1) */
    LONGLONG (WINAPI *region_test)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "TitaniaRegionTest");
    CHECK(region_test || !test_hooks_on());
#ifndef _WIN64
    if (region_test) {
        /* Phase A: punch a 16 MiB high hole before EACH guest allocator and verify all stay <= 0x7FFEFFFF */
        check_allocations(region_test);

        /* Phase B: punch another 16 MiB high hole AND poison glibc's stack_cache with a 2 MiB host stack */
        LONGLONG poisoned_sp = region_test(47, 1);
        CHECK(poisoned_sp > (LONGLONG)max_addr);
    } else
#endif
    {
        check_allocations(NULL);
    }

    /* Spawn 16 worker threads (exact vivoxsdk.dll nested CreateThread + NtCreateThreadEx + stack probe) */
    enum { NWORK = 16 };
    struct worker_res wr[NWORK];
    HANDLE th[NWORK];
    memset(wr, 0, sizeof wr);
    for (int i = 0; i < NWORK; i++) {
        th[i] = CreateThread(NULL, 0, worker_proc, &wr[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    for (int i = 0; i < NWORK; i++) {
        if (!th[i]) continue;
        CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th[i], &ec) && ec == 77);
        CloseHandle(th[i]);

        IN_USER(wr[i].stack, sizeof(int));
        IN_USER(wr[i].teb, 0x1000);
        CHECK(wr[i].wait_st == 0);
        CHECK(wr[i].child_exit == 42);
        CHECK(wr[i].gc1.ok == 1);
        IN_USER(wr[i].gc1.stack, sizeof(int));
        IN_USER(wr[i].gc1.teb, 0x1000);
        CHECK(wr[i].gc1.wait_st == 0);

        CHECK(wr[i].nt_create_st == 0);
        CHECK(wr[i].nt_child_exit == 42);
        CHECK(wr[i].gc2.ok == 1);
        IN_USER(wr[i].gc2.stack, sizeof(int));
        IN_USER(wr[i].gc2.teb, 0x1000);
        CHECK(wr[i].gc2.wait_st == 0);
    }

    /* Re-verify allocations after thread waves */
    check_allocations(NULL);

    if (fails) {
        printf("I386_USER_LIMIT_500 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("I386_USER_LIMIT_500 OK\n");
    return 0;
}
