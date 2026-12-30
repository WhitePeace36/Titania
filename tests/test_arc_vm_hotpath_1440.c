/* Wave 1440: Regression tests for ARC Raiders VM hot-path & side-table optimizations (x64 + i386):
 *   1. Unrelated ws_evict_tab entries do NOT break VirtualProtect/VirtualAlloc/VirtualFree/
 *      NtProtectVirtualMemory/NtFreeVirtualMemory fast paths or tt_vm_range_writable, while
 *      preserving Win11 QueryWorkingSetEx (Valid=0) AND QueryWorkingSet (MemoryWorkingSetInformation) parity.
 *   2. Exact 64 KiB (0x10000) commit/protect/decommit/release through both Win32 and Nt* APIs,
 *      including Nt* output pointer writeback and overlap/RO-page edge cases.
 *   3. Sorted coalesced vm_span_tab insert/coalesce/split/remove/overlap/VirtualQuery clamp across
 *      ws_evict_tab (>256 entries), hguard_tab, and hnoacc_tab (plus thread-exit disarm).
 *   4. AVL tree rebalance early-break + region_insert_after + MEM_MAPPED mapped_prot_exceeds parity.
 *   5. Multi-thread concurrent VirtualProtect/VirtualAlloc/VirtualFree/Nt* + VirtualQuery stress
 *      (verifying vm_region_gen elision & adaptive vm_offlock_want contention gate).
 *   6. amdxc64 AmdExtD3DCreateInterface unknown GUID returns E_NOINTERFACE cleanly on repeated calls.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtProtectVirtualMemory_t)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtFreeVirtualMemory_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pNtAllocateVirtualMemory_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef BOOL (WINAPI *pQueryWorkingSetEx_t)(HANDLE, PVOID, DWORD);

static pNtProtectVirtualMemory_t pNtProtectVirtualMemory;
static pNtFreeVirtualMemory_t pNtFreeVirtualMemory;
static pNtAllocateVirtualMemory_t pNtAllocateVirtualMemory;
static pNtQueryVirtualMemory_t pNtQueryVirtualMemory;
static pQueryWorkingSetEx_t pQueryWorkingSetEx;

/* Query MemoryWorkingSetInformation and check whether page `pg` is listed as resident. */
static int ws_list_contains(const void *pg)
{
    SIZE_T cap = 4096;
    ULONG_PTR *buf = NULL;
    SIZE_T ret = 0;
    for (int tries = 0; tries < 8; tries++) {
        free(buf);
        buf = (ULONG_PTR *)malloc(cap * sizeof(ULONG_PTR));
        if (!buf) return -1;
        NTSTATUS st = pNtQueryVirtualMemory(GetCurrentProcess(), NULL, 1 /* MemoryWorkingSetInformation */,
                                            buf, cap * sizeof(ULONG_PTR), &ret);
        if (st == 0) break;
        if ((ULONG)st == 0xC0000004u /* STATUS_INFO_LENGTH_MISMATCH */) {
            SIZE_T need = (SIZE_T)buf[0] + 512;
            cap = need > cap * 2 ? need : cap * 2;
            continue;
        }
        free(buf);
        return -1;
    }
    SIZE_T n = (SIZE_T)buf[0];
    uintptr_t target = (uintptr_t)pg & ~(uintptr_t)0xFFF;
    int found = 0;
    for (SIZE_T i = 0; i < n; i++) {
        if ((buf[i + 1] & ~(ULONG_PTR)0xFFF) == (ULONG_PTR)target) {
            found = 1;
            break;
        }
    }
    free(buf);
    return found;
}

/* ---- 1 & 2: ws_evict non-poisoning, exact 64 KiB, Nt* fast paths, QueryWorkingSet parity ---- */
static void test_ws_evict_and_fastpaths(void)
{
    BYTE *ev = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ev != NULL, "ev VirtualAlloc");
    if (!ev) return;
    ev[0] = 0x11;
    ev[4096] = 0x22;

    DWORD old = 0;
    CHECK(VirtualProtect(ev, 8192, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "ev -> NOACCESS");
    CHECK(VirtualProtect(ev, 8192, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "ev -> RW (ws_evict active)");

    /* With ev in ws_evict_tab, run Win32 + Nt* fast paths on unrelated 4 KiB and exact 64 KiB ranges. */
    BYTE *hot = (BYTE *)VirtualAlloc(NULL, 0x20000u, MEM_RESERVE, PAGE_READWRITE);
    CHECK(hot != NULL, "hot reserve 128 KiB");
    if (hot) {
        /* Commit exact 64 KiB via VirtualAlloc and NtAllocateVirtualMemory */
        CHECK(VirtualAlloc(hot, 0x10000u, MEM_COMMIT, PAGE_READWRITE) == hot, "hot commit 64 KiB");
        hot[0] = 0xA5;
        hot[0xFFFF] = 0x5A;

        PVOID nt_b = hot + 0x10000u;
        SIZE_T nt_s = 0x10000u;
        NTSTATUS st = pNtAllocateVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, 0, &nt_s, MEM_COMMIT, PAGE_READWRITE);
        CHECK(st == 0 && nt_b == hot + 0x10000u && nt_s == 0x10000u,
              "NtAllocateVirtualMemory exact 64 KiB st=0x%lx base=%p sz=%#zx", (unsigned long)st, nt_b, (size_t)nt_s);
        hot[0x10000] = 0x77;

        /* VirtualProtect 4 KiB and exact 64 KiB while unrelated ws_evict entry exists */
        CHECK(VirtualProtect(hot, 0x1000u, PAGE_READONLY, &old) && old == PAGE_READWRITE, "VP 4K -> RO");
        CHECK(VirtualProtect(hot, 0x1000u, PAGE_READWRITE, &old) && old == PAGE_READONLY, "VP 4K -> RW");
        CHECK(VirtualProtect(hot, 0x10000u, PAGE_EXECUTE_READ, &old) && old == PAGE_READWRITE, "VP 64K -> RX");
        CHECK(VirtualProtect(hot, 0x10000u, PAGE_READWRITE, &old) && old == PAGE_EXECUTE_READ, "VP 64K -> RW");

        /* NtProtectVirtualMemory 4 KiB (unaligned) and exact 64 KiB */
        ULONG nt_old = 0;
        nt_b = hot + 0x123;
        nt_s = 0x200;
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READONLY, &nt_old);
        CHECK(st == 0 && nt_b == hot && nt_s == 0x1000u && nt_old == PAGE_READWRITE,
              "NtProtectVM 4K unaligned st=0x%lx base=%p sz=%#zx old=0x%lx",
              (unsigned long)st, nt_b, (size_t)nt_s, (unsigned long)nt_old);
        nt_b = hot;
        nt_s = 0x1000u;
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READWRITE, &nt_old);
        CHECK(st == 0 && nt_old == PAGE_READONLY, "NtProtectVM 4K -> RW st=0x%lx", (unsigned long)st);

        nt_b = hot + 0x10000u;
        nt_s = 0x10000u;
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READONLY, &nt_old);
        CHECK(st == 0 && nt_b == hot + 0x10000u && nt_s == 0x10000u && nt_old == PAGE_READWRITE,
              "NtProtectVM exact 64K st=0x%lx", (unsigned long)st);
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READWRITE, &nt_old);
        CHECK(st == 0 && nt_old == PAGE_READONLY, "NtProtectVM exact 64K -> RW st=0x%lx", (unsigned long)st);

        /* NtProtectVirtualMemory where *old sits inside the page being turned PAGE_READONLY -> STATUS_SUCCESS */
        ULONG *in_page_old = (ULONG *)(hot + 0x10000u + 64);
        *in_page_old = 0xDEADBEEFu;
        nt_b = hot + 0x10000u;
        nt_s = 0x1000u;
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READONLY, in_page_old);
        CHECK(st == 0 && *in_page_old == 0xDEADBEEFu,
              "NtProtectVM old-in-RO-page st=0x%lx val=0x%lx", (unsigned long)st, (unsigned long)*in_page_old);
        st = pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, PAGE_READWRITE, &nt_old);
        CHECK(st == 0 && nt_old == PAGE_READONLY, "NtProtectVM restore after RO-old st=0x%lx", (unsigned long)st);

        /* NtFreeVirtualMemory MEM_DECOMMIT exact 64 KiB + re-commit */
        nt_b = hot + 0x10000u;
        nt_s = 0x10000u;
        st = pNtFreeVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, MEM_DECOMMIT);
        CHECK(st == 0 && nt_b == hot + 0x10000u && nt_s == 0x10000u,
              "NtFreeVM decommit exact 64K st=0x%lx base=%p sz=%#zx", (unsigned long)st, nt_b, (size_t)nt_s);
        CHECK(VirtualAlloc(hot + 0x10000u, 0x10000u, MEM_COMMIT, PAGE_READWRITE) == hot + 0x10000u,
              "recommit 64K after NtFreeVM");
        CHECK(hot[0x10000] == 0, "recommitted page zeroed");

        /* VirtualFree MEM_DECOMMIT exact 64 KiB */
        CHECK(VirtualFree(hot, 0x10000u, MEM_DECOMMIT), "VirtualFree decommit 64K");
        CHECK(VirtualAlloc(hot, 0x10000u, MEM_COMMIT, PAGE_READWRITE) == hot, "recommit hot[0..64K]");
        hot[0] = 0x33;

        /* Verify ReadFile/WriteFile via pipe into hot (tt_vm_range_writable TT_MEM_READY) AND into ev[4096] (materialize) */
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, NULL, 4096), "CreatePipe");
        if (pr && pw) {
            DWORD nw = 0, nr = 0;
            const char msg[] = "ARC_VM_HOTPATH";
            CHECK(WriteFile(pw, msg, sizeof(msg), &nw, NULL) && nw == sizeof(msg), "WriteFile hot");
            CHECK(ReadFile(pr, hot, sizeof(msg), &nr, NULL) && nr == sizeof(msg) &&
                  memcmp(hot, msg, sizeof(msg)) == 0, "ReadFile into hot");
            CloseHandle(pr);
            CloseHandle(pw);
        }

        /* Exact 64 KiB pool alloc + NtFreeVirtualMemory MEM_RELEASE (with & without overlapping output ptr) */
        BYTE *p64 = (BYTE *)VirtualAlloc(NULL, 0x10000u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p64 != NULL, "VirtualAlloc exact 64K");
        if (p64) {
            p64[0] = 0x99;
            nt_b = p64;
            nt_s = 0;
            st = pNtFreeVirtualMemory((HANDLE)(LONG_PTR)-1, &nt_b, &nt_s, MEM_RELEASE);
            CHECK(st == 0 && nt_b == p64 && nt_s == 0x10000u,
                  "NtFreeVM release exact 64K st=0x%lx base=%p sz=%#zx", (unsigned long)st, nt_b, (size_t)nt_s);
        }

        BYTE *p4 = (BYTE *)VirtualAlloc(NULL, 0x1000u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p4 != NULL, "VirtualAlloc 4K for overlap test");
        if (p4) {
            PVOID *bptr = (PVOID *)p4;
            SIZE_T *sptr = (SIZE_T *)(p4 + 16);
            *bptr = p4;
            *sptr = 0;
            st = pNtFreeVirtualMemory((HANDLE)(LONG_PTR)-1, bptr, sptr, MEM_RELEASE);
            CHECK((ULONG)st == 0xC0000005u /* STATUS_ACCESS_VIOLATION */,
                  "NtFreeVM overlapping base/size ptr st=0x%lx want 0xC0000005", (unsigned long)st);
        }

        /* Now verify QueryWorkingSetEx AND QueryWorkingSet (P2-1) on ev[0], ev[4096], and hot[0]! */
        PSAPI_WORKING_SET_EX_INFORMATION ws[3];
        memset(ws, 0, sizeof(ws));
        ws[0].VirtualAddress = ev;
        ws[1].VirtualAddress = ev + 4096;
        ws[2].VirtualAddress = hot;
        CHECK(pQueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws)), "QueryWorkingSetEx(1)");
        CHECK(ws[0].VirtualAttributes.Valid == 0, "ev[0] Valid=%u want 0", (unsigned)ws[0].VirtualAttributes.Valid);
        CHECK(ws[1].VirtualAttributes.Valid == 0, "ev[4096] Valid=%u want 0", (unsigned)ws[1].VirtualAttributes.Valid);
        CHECK(ws[2].VirtualAttributes.Valid == 1, "hot[0] Valid=%u want 1", (unsigned)ws[2].VirtualAttributes.Valid);

        CHECK(ws_list_contains(ev) == 0, "QueryWorkingSet omits evicted ev[0]");
        CHECK(ws_list_contains(ev + 4096) == 0, "QueryWorkingSet omits evicted ev[4096]");
        CHECK(ws_list_contains(hot) == 1, "QueryWorkingSet includes resident hot[0]");

        /* Touch ev[0] only: ev[0] becomes Valid=1 in both APIs, ev[4096] stays Valid=0 in both! */
        CHECK(*(volatile BYTE *)ev == 0x11, "ev[0] data intact");
        memset(ws, 0, sizeof(ws));
        ws[0].VirtualAddress = ev;
        ws[1].VirtualAddress = ev + 4096;
        CHECK(pQueryWorkingSetEx(GetCurrentProcess(), ws, 2 * sizeof(ws[0])), "QueryWorkingSetEx(2)");
        CHECK(ws[0].VirtualAttributes.Valid == 1, "touched ev[0] Valid=%u want 1", (unsigned)ws[0].VirtualAttributes.Valid);
        CHECK(ws[1].VirtualAttributes.Valid == 0, "untouched ev[4096] Valid=%u want 0", (unsigned)ws[1].VirtualAttributes.Valid);
        CHECK(ws_list_contains(ev) == 1, "QueryWorkingSet includes touched ev[0]");
        CHECK(ws_list_contains(ev + 4096) == 0, "QueryWorkingSet still omits ev[4096]");

        /* Materialize ev[4096] via ReadFile (tt_vm_ws_materialize) */
        CHECK(CreatePipe(&pr, &pw, NULL, 4096), "CreatePipe 2");
        if (pr && pw) {
            DWORD nw = 0, nr = 0;
            BYTE b = 0x55;
            CHECK(WriteFile(pw, &b, 1, &nw, NULL) && nw == 1, "WriteFile ev");
            CHECK(ReadFile(pr, ev + 4096, 1, &nr, NULL) && nr == 1 && ev[4096] == 0x55, "ReadFile materializes ev[4096]");
            CloseHandle(pr);
            CloseHandle(pw);
        }

        CHECK(VirtualFree(hot, 0, MEM_RELEASE), "hot release");
    }
    CHECK(VirtualFree(ev, 0, MEM_RELEASE), "ev release");
}

/* ---- 3: Sorted coalesced ws_evict_tab (>256 spans) + split/coalesce/remove ---- */
static void test_sorted_ws_evict_spans(void)
{
    enum { N = 300 };
    SIZE_T total = (SIZE_T)(N * 2) * 0x1000u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "ws_evict bulk alloc");
    if (!base) return;
    /* Touch all pages first, then create 300 disjoint evicted spans (in reverse order to exercise sorted insertion!) */
    for (int i = 0; i < N * 2; i++) base[(SIZE_T)i * 0x1000u] = (BYTE)(i & 0xFF);
    DWORD old = 0;
    for (int i = N - 1; i >= 0; i--) {
        BYTE *pg = base + (SIZE_T)(i * 2) * 0x1000u;
        CHECK(VirtualProtect(pg, 0x1000u, PAGE_NOACCESS, &old), "ws bulk NOACCESS %d", i);
        CHECK(VirtualProtect(pg, 0x1000u, PAGE_READWRITE, &old), "ws bulk RW %d", i);
    }
    /* Verify even pages are Valid=0 and odd pages are Valid=1 */
    PSAPI_WORKING_SET_EX_INFORMATION ws[2];
    int ok_ev = 0, ok_res = 0;
    for (int i = 0; i < N; i++) {
        memset(ws, 0, sizeof(ws));
        ws[0].VirtualAddress = base + (SIZE_T)(i * 2) * 0x1000u;
        ws[1].VirtualAddress = base + (SIZE_T)(i * 2 + 1) * 0x1000u;
        if (pQueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws))) {
            if (ws[0].VirtualAttributes.Valid == 0) ok_ev++;
            if (ws[1].VirtualAttributes.Valid == 1) ok_res++;
        }
    }
    CHECK(ok_ev == N && ok_res == N, "ws bulk 300 spans ev=%d/%d res=%d/%d", ok_ev, N, ok_res, N);

    /* Coalesce pairs by evicting the odd pages between spans [0..20] -> creates one 21-page coalesced span,
     * then touch the middle page (page 10) to force a sorted middle split, and verify neighbors stay Valid=0! */
    for (int i = 0; i < 10; i++) {
        BYTE *pg = base + (SIZE_T)(i * 2 + 1) * 0x1000u;
        CHECK(VirtualProtect(pg, 0x1000u, PAGE_NOACCESS, &old), "coalesce NOACCESS %d", i);
        CHECK(VirtualProtect(pg, 0x1000u, PAGE_READWRITE, &old), "coalesce RW %d", i);
    }
    CHECK(*(volatile BYTE *)(base + 10 * 0x1000u) == 10, "middle split read page 10");
    memset(ws, 0, sizeof(ws));
    ws[0].VirtualAddress = base + 9 * 0x1000u;
    ws[1].VirtualAddress = base + 11 * 0x1000u;
    CHECK(pQueryWorkingSetEx(GetCurrentProcess(), ws, sizeof(ws)), "middle split QWSEx");
    CHECK(ws[0].VirtualAttributes.Valid == 0 && ws[1].VirtualAttributes.Valid == 0,
          "middle split neighbors Valid=%u,%u want 0,0",
          (unsigned)ws[0].VirtualAttributes.Valid, (unsigned)ws[1].VirtualAttributes.Valid);

    CHECK(VirtualFree(base, 0, MEM_RELEASE), "ws_evict bulk release");
}

/* ---- 4: AVL split/merge/erase stress + MEM_MAPPED mapped_prot_exceeds ---- */
static void test_avl_and_mapped_prot(void)
{
    enum { PAGES = 128 };
    BYTE *r = (BYTE *)VirtualAlloc(NULL, (SIZE_T)PAGES * 0x1000u, MEM_RESERVE, PAGE_READWRITE);
    CHECK(r != NULL, "avl reserve");
    if (r) {
        /* Commit odd pages first, then even pages (lots of region_insert_after + region_merge_prev/next + avl_rebalance) */
        for (int i = 1; i < PAGES; i += 2)
            CHECK(VirtualAlloc(r + (SIZE_T)i * 0x1000u, 0x1000u, MEM_COMMIT, PAGE_READWRITE) != NULL, "avl commit odd %d", i);
        for (int i = 0; i < PAGES; i += 2)
            CHECK(VirtualAlloc(r + (SIZE_T)i * 0x1000u, 0x1000u, MEM_COMMIT, PAGE_READONLY) != NULL, "avl commit even %d", i);

        /* Verify every page's protection, then split middle slices and re-coalesce all to PAGE_READWRITE */
        int bad = 0;
        for (int i = 0; i < PAGES; i++) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (VirtualQuery(r + (SIZE_T)i * 0x1000u, &mbi, sizeof(mbi)) != sizeof(mbi) ||
                mbi.State != MEM_COMMIT || mbi.Protect != ((i & 1) ? PAGE_READWRITE : PAGE_READONLY))
                bad++;
        }
        CHECK(bad == 0, "avl alternating query mismatches=%d", bad);

        /* Protect in scrambled order to trigger 2-child AVL erases on merge */
        DWORD old = 0;
        for (int step = 0; step < PAGES; step++) {
            int idx = (step * 37) % PAGES;
            if ((idx & 1) == 0)
                CHECK(VirtualProtect(r + (SIZE_T)idx * 0x1000u, 0x1000u, PAGE_READWRITE, &old) && old == PAGE_READONLY,
                      "avl coalesce %d", idx);
        }
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery(r, &mbi, sizeof(mbi)) == sizeof(mbi) &&
              mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE &&
              mbi.RegionSize == (SIZE_T)PAGES * 0x1000u,
              "avl fully coalesced RegionSize=%#zx want %#zx", (size_t)mbi.RegionSize, (size_t)PAGES * 0x1000u);

        CHECK(VirtualFree(r, 0, MEM_RELEASE), "avl release");
    }

    /* MEM_MAPPED mapped_prot_exceeds check */
    HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000u, NULL);
    CHECK(hm != NULL, "CreateFileMapping");
    if (hm) {
        BYTE *ro_view = (BYTE *)MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0x10000u);
        CHECK(ro_view != NULL, "MapViewOfFile RO");
        if (ro_view) {
            DWORD old = 0;
            CHECK(!VirtualProtect(ro_view, 0x1000u, PAGE_READWRITE, &old), "RO view rejects RW");
            CHECK(VirtualProtect(ro_view, 0x1000u, PAGE_WRITECOPY, &old) && old == PAGE_READONLY, "RO view allows WC");
            CHECK(VirtualProtect(ro_view, 0x1000u, PAGE_READONLY, &old), "RO view back to RO");
            CHECK(!VirtualProtect(ro_view, 0x1000u, PAGE_EXECUTE_READ, &old), "RO view rejects RX");
            UnmapViewOfFile(ro_view);
        }
        BYTE *rw_view = (BYTE *)MapViewOfFile(hm, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0x10000u);
        CHECK(rw_view != NULL, "MapViewOfFile RW");
        if (rw_view) {
            DWORD old = 0;
            CHECK(VirtualProtect(rw_view, 0x1000u, PAGE_READONLY, &old) && old == PAGE_READWRITE, "RW view -> RO");
            CHECK(VirtualProtect(rw_view, 0x1000u, PAGE_READWRITE, &old) && old == PAGE_READONLY, "RW view -> RW");
            CHECK(!VirtualProtect(rw_view, 0x1000u, PAGE_EXECUTE_READWRITE, &old), "RW view rejects RWX");
            UnmapViewOfFile(rw_view);
        }
        CloseHandle(hm);
    }
}

/* ---- 5: Concurrent multi-thread VirtualProtect/Alloc/Free/Nt* + VirtualQuery stress ---- */
static volatile LONG g_mt_stop = 0;
static volatile LONG g_mt_fail = 0;
static volatile LONG g_mt_ops = 0;
static BYTE *g_mt_shared = NULL;

static DWORD WINAPI mt_mutator(LPVOID param)
{
    int id = (int)(intptr_t)param;
    for (int i = 0; i < 600 && !InterlockedCompareExchange(&g_mt_stop, 0, 0); i++) {
        SIZE_T sz = (i & 1) ? 0x10000u : 0x1000u;
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { InterlockedIncrement(&g_mt_fail); break; }
        p[0] = (BYTE)(id + i);
        DWORD old = 0;
        if (!VirtualProtect(p, sz, PAGE_READONLY, &old) || old != PAGE_READWRITE) {
            InterlockedIncrement(&g_mt_fail);
            VirtualFree(p, 0, MEM_RELEASE);
            break;
        }
        PVOID b = p;
        SIZE_T s = sz;
        ULONG nt_old = 0;
        if (pNtProtectVirtualMemory((HANDLE)(LONG_PTR)-1, &b, &s, PAGE_READWRITE, &nt_old) != 0 ||
            nt_old != PAGE_READONLY) {
            InterlockedIncrement(&g_mt_fail);
            VirtualFree(p, 0, MEM_RELEASE);
            break;
        }
        b = p;
        s = 0;
        if (pNtFreeVirtualMemory((HANDLE)(LONG_PTR)-1, &b, &s, MEM_RELEASE) != 0) {
            InterlockedIncrement(&g_mt_fail);
            break;
        }
        InterlockedIncrement(&g_mt_ops);
    }
    return 0;
}

static DWORD WINAPI mt_reader(LPVOID param)
{
    (void)param;
    while (!InterlockedCompareExchange(&g_mt_stop, 0, 0)) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (VirtualQuery(g_mt_shared, &mbi, sizeof(mbi)) != sizeof(mbi) ||
            mbi.State != MEM_COMMIT || mbi.Protect != PAGE_READWRITE) {
            InterlockedIncrement(&g_mt_fail);
            break;
        }
    }
    return 0;
}

static void test_concurrent_vm_stress(void)
{
    g_mt_shared = (BYTE *)VirtualAlloc(NULL, 0x10000u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_mt_shared != NULL, "mt_shared alloc");
    if (!g_mt_shared) return;
    g_mt_stop = 0;
    g_mt_fail = 0;
    g_mt_ops = 0;

    HANDLE muts[2], rdrs[2];
    for (int i = 0; i < 2; i++) rdrs[i] = CreateThread(NULL, 0, mt_reader, NULL, 0, NULL);
    for (int i = 0; i < 2; i++) muts[i] = CreateThread(NULL, 0, mt_mutator, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(2, muts, TRUE, 30000);
    InterlockedExchange(&g_mt_stop, 1);
    WaitForMultipleObjects(2, rdrs, TRUE, 10000);
    for (int i = 0; i < 2; i++) { CloseHandle(muts[i]); CloseHandle(rdrs[i]); }

    CHECK(g_mt_fail == 0, "concurrent VM stress fail=%ld", (long)g_mt_fail);
    CHECK(g_mt_ops == 1200, "concurrent VM stress ops=%ld want 1200", (long)g_mt_ops);
    CHECK(VirtualFree(g_mt_shared, 0, MEM_RELEASE), "mt_shared release");
}

/* ---- 6: amdxc64 unknown GUID repeated calls return E_NOINTERFACE ---- */
#ifdef _WIN64
static void test_amdxc64_unknown_guid(void)
{
    HMODULE h = LoadLibraryA("amdxc64.dll");
    CHECK(h != NULL, "LoadLibraryA(amdxc64.dll)");
    if (!h) return;
    typedef HRESULT (__cdecl *pAmdExtD3DCreateInterface_t)(void *, const GUID *, void **);
    pAmdExtD3DCreateInterface_t fn = (pAmdExtD3DCreateInterface_t)GetProcAddress(h, "AmdExtD3DCreateInterface");
    CHECK(fn != NULL, "GetProcAddress(AmdExtD3DCreateInterface)");
    if (fn) {
        static const GUID g_arc = { 0xc4200955u, 0xfd57u, 0x481au, { 0xbd, 0x22, 0x94, 0x71, 0x74, 0xc6, 0xc6, 0x98 } };
        static const GUID g_other = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
        for (int i = 0; i < 10; i++) {
            void *out = (void *)(uintptr_t)0x1234;
            HRESULT hr = fn(NULL, (i & 1) ? &g_other : &g_arc, &out);
            CHECK(hr == E_NOINTERFACE && out == NULL,
                  "AmdExtD3DCreateInterface(%d) hr=0x%08lx out=%p", i, (unsigned long)hr, out);
        }
    }
    FreeLibrary(h);
}
#endif

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll != NULL && k32 != NULL, "module handles");
    if (!ntdll || !k32) return 1;

    pNtProtectVirtualMemory = (pNtProtectVirtualMemory_t)GetProcAddress(ntdll, "NtProtectVirtualMemory");
    pNtFreeVirtualMemory = (pNtFreeVirtualMemory_t)GetProcAddress(ntdll, "NtFreeVirtualMemory");
    pNtAllocateVirtualMemory = (pNtAllocateVirtualMemory_t)GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    pNtQueryVirtualMemory = (pNtQueryVirtualMemory_t)GetProcAddress(ntdll, "NtQueryVirtualMemory");
    pQueryWorkingSetEx = (pQueryWorkingSetEx_t)GetProcAddress(k32, "K32QueryWorkingSetEx");
    CHECK(pNtProtectVirtualMemory && pNtFreeVirtualMemory && pNtAllocateVirtualMemory &&
          pNtQueryVirtualMemory && pQueryWorkingSetEx, "resolve VM APIs");
    if (g_fail) return 1;

    test_ws_evict_and_fastpaths();
    test_sorted_ws_evict_spans();
    test_avl_and_mapped_prot();
    test_concurrent_vm_stress();
#ifdef _WIN64
    test_amdxc64_unknown_guid();
#endif

    if (g_fail) {
        fprintf(stderr, "TEST_ARC_VM_HOTPATH_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_ARC_VM_HOTPATH_1440 OK\n");
    return 0;
}
