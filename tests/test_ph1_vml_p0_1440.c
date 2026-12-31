/*
 * Regression test for PerfHunt 1 VM P0/P1 fixes (PH1-VML-01, PH1-VML-02, PH1-VML-03, PH1-VML-05, PH1-VML-10):
 *  1. PH1-VML-01: off-lock vm_away + unmap in UnmapViewOfFile, partial NtFreeVirtualMemory(MEM_RELEASE),
 *                 and concurrent VirtualQuery/VirtualAlloc/VirtualFree stress.
 *  2. PH1-VML-02: off-lock WriteWatch add/remove/partial-release/DiscardVirtualMemory/placeholder revert
 *                 under concurrent GetWriteWatch + VirtualQuery stress.
 *  3. PH1-VML-03: QueryWorkingSetEx exactness (MEM_IMAGE + MEM_PRIVATE), decaying vm_ws_exact_budget
 *                 (no permanent latch after one-shot QueryWorkingSetEx -> direct zero-fault mode),
 *                 and immediate re-arm on next QueryWorkingSetEx.
 *  4. PH1-VML-05: AWE contiguous mmap coalescing (1 VMA for 256 pages), > 64 ops & > 8 / > 64 regions
 *                 scatter map/unmap + NtFreeUserPhysicalPages(skip_invalid, > 64 pages) off-lock.
 *  5. PH1-VML-10: VirtualProtect (fast/single-region) + MapViewOfFile (pagefile + SEC_IMAGE) under
 *                 high vm_away reaper churn.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pNtFreeVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pNtAllocateUserPhysicalPages)(HANDLE, PULONG_PTR, PULONG_PTR);
typedef NTSTATUS (WINAPI *pNtFreeUserPhysicalPages)(HANDLE, PULONG_PTR, PULONG_PTR);
typedef NTSTATUS (WINAPI *pNtMapUserPhysicalPages)(PVOID, ULONG_PTR, PULONG_PTR);
typedef NTSTATUS (WINAPI *pNtMapUserPhysicalPagesScatter)(PVOID const *, ULONG_PTR, const ULONG_PTR *);
typedef DWORD (WINAPI *pDiscardVirtualMemory)(PVOID, SIZE_T);
typedef PVOID (WINAPI *pVirtualAlloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, PVOID, ULONG);
typedef BOOL (WINAPI *pQueryWorkingSetEx)(HANDLE, PVOID, DWORD);

static pNtFreeVirtualMemory fn_NtFreeVirtualMemory;
static pNtAllocateUserPhysicalPages fn_NtAllocateUserPhysicalPages;
static pNtFreeUserPhysicalPages fn_NtFreeUserPhysicalPages;
static pNtMapUserPhysicalPages fn_NtMapUserPhysicalPages;
static pNtMapUserPhysicalPagesScatter fn_NtMapUserPhysicalPagesScatter;
static pDiscardVirtualMemory fn_DiscardVirtualMemory;
static pVirtualAlloc2 fn_VirtualAlloc2;
static pQueryWorkingSetEx fn_QueryWorkingSetEx;

#ifndef MEM_RESERVE_PLACEHOLDER
#define MEM_RESERVE_PLACEHOLDER 0x00040000
#endif
#ifndef MEM_REPLACE_PLACEHOLDER
#define MEM_REPLACE_PLACEHOLDER 0x00004000
#endif
#ifndef MEM_PRESERVE_PLACEHOLDER
#define MEM_PRESERVE_PLACEHOLDER 0x00000002
#endif

static int count_vmas_in_range(const void *base, SIZE_T len, char *first_perm_out)
{
    unsigned long long target_lo = (unsigned long long)(ULONG_PTR)base;
    unsigned long long target_hi = target_lo + (unsigned long long)len;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    if (!f) return -1;
    char line[512];
    int cnt = 0;
    if (first_perm_out) strcpy(first_perm_out, "????");
    while (fgets(line, sizeof line, f)) {
        unsigned long long lo = 0, hi = 0;
        char perm[5] = {};
        if (sscanf(line, "%llx-%llx %4s", &lo, &hi, perm) != 3) continue;
        if (hi <= target_lo || lo >= target_hi) continue;
        if (cnt == 0 && first_perm_out) memcpy(first_perm_out, perm, 5);
        cnt++;
    }
    fclose(f);
    return cnt;
}

static BOOL page_ws_valid(void *p)
{
    PSAPI_WORKING_SET_EX_INFORMATION w;
    memset(&w, 0, sizeof w);
    w.VirtualAddress = p;
    CHECK(fn_QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w), "QueryWorkingSetEx");
    return w.VirtualAttributes.Valid ? TRUE : FALSE;
}

/* ---- 1. PH1-VML-01: off-lock vm_away in UnmapViewOfFile & partial MEM_RELEASE ---- */
static volatile LONG g_vml01_stop;
static volatile LONG g_vml01_err;
static void *volatile g_vml01_probe;

static DWORD WINAPI vml01_reader_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_vml01_stop, 0, 0)) {
        void *p = g_vml01_probe;
        if (p) {
            MEMORY_BASIC_INFORMATION mbi;
            VirtualQuery(p, &mbi, sizeof mbi);
        }
        BYTE *tmp = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
        if (!tmp) { InterlockedIncrement(&g_vml01_err); break; }
        tmp[0] = 1;
        if (!VirtualFree(tmp, 0, MEM_RELEASE)) { InterlockedIncrement(&g_vml01_err); break; }
    }
    return 0;
}

static void test_ph1_vml01(void)
{
    g_vml01_stop = 0;
    g_vml01_err = 0;
    g_vml01_probe = NULL;

    HANDLE th = CreateThread(NULL, 0, vml01_reader_thread, NULL, 0, NULL);
    CHECK(th != NULL, "vml01 reader thread");

    /* Large 8 MiB file-mapping view unmap (tt_memory_claim_view + vm_away off-lock) */
    const SIZE_T vsz = 8u << 20;
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)vsz, NULL);
    CHECK(sec != NULL, "CreateFileMappingW 8 MiB");
    if (sec) {
        for (int r = 0; r < 6; r++) {
            BYTE *v = (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
            CHECK(v != NULL, "MapViewOfFile round %d", r);
            if (!v) break;
            g_vml01_probe = v;
            for (SIZE_T o = 0; o < vsz; o += 4096) v[o] = (BYTE)(0x30 + r);
            CHECK(UnmapViewOfFile(v), "UnmapViewOfFile round %d", r);
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(v, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
                  "post-UnmapViewOfFile state=%lx", (unsigned long)mbi.State);
        }
        CloseHandle(sec);
    }

    /* Partial NtFreeVirtualMemory(MEM_RELEASE) splitting an 8 MiB committed allocation (middle, head, tail) */
    const SIZE_T asz = 8u << 20;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, asz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc 8 MiB for partial release");
    if (base) {
        g_vml01_probe = base;
        for (SIZE_T o = 0; o < asz; o += 4096) base[o] = (BYTE)((o >> 12) ^ 0x5A);

        /* Release middle 4 MiB [2 MiB, 6 MiB) -> triggers vm_away on >= 2 MiB committed span */
        PVOID mid = base + (2u << 20);
        SIZE_T mid_sz = 4u << 20;
        NTSTATUS st = fn_NtFreeVirtualMemory(GetCurrentProcess(), &mid, &mid_sz, MEM_RELEASE);
        CHECK(st == 0, "partial MEM_RELEASE middle 4 MiB st=%#lx", (unsigned long)st);

        MEMORY_BASIC_INFORMATION mbi;
        CHECK(VirtualQuery(base, &mbi, sizeof mbi) == sizeof mbi &&
              mbi.State == MEM_COMMIT && mbi.AllocationBase == base && mbi.RegionSize == (2u << 20),
              "head after middle split state=%lx ab=%p sz=%#Ix", (unsigned long)mbi.State, mbi.AllocationBase, mbi.RegionSize);
        CHECK(VirtualQuery(base + (2u << 20), &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_FREE,
              "middle after split state=%lx", (unsigned long)mbi.State);
        CHECK(VirtualQuery(base + (6u << 20), &mbi, sizeof mbi) == sizeof mbi &&
              mbi.State == MEM_COMMIT && mbi.AllocationBase == base + (6u << 20) && mbi.RegionSize == (2u << 20),
              "tail after middle split state=%lx ab=%p sz=%#Ix", (unsigned long)mbi.State, mbi.AllocationBase, mbi.RegionSize);
        CHECK(base[0] == (BYTE)(0 ^ 0x5A) && base[(6u << 20)] == (BYTE)(((6u << 20) >> 12) ^ 0x5A),
              "surviving head/tail bytes intact");

        /* Re-allocate the freed middle and verify clean zeroes */
        BYTE *re = (BYTE *)VirtualAlloc(base + (2u << 20), 4u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(re == base + (2u << 20), "re-alloc middle got %p", re);
        if (re) {
            CHECK(re[0] == 0 && re[(4u << 20) - 4096] == 0, "re-alloc middle clean zero");
            CHECK(VirtualFree(re, 0, MEM_RELEASE), "free re-alloc middle");
        }
        CHECK(VirtualFree(base, 0, MEM_RELEASE), "free head");
        CHECK(VirtualFree(base + (6u << 20), 0, MEM_RELEASE), "free tail");
    }

    g_vml01_probe = NULL;
    InterlockedExchange(&g_vml01_stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(g_vml01_err == 0, "vml01 reader errors=%ld", (long)g_vml01_err);
}

/* ---- 2. PH1-VML-02: off-lock WriteWatch across alloc/free/partial-release/DiscardVirtualMemory/placeholder ---- */
static volatile LONG g_vml02_stop;
static volatile LONG g_vml02_err;
static BYTE *g_vml02_shared;
static SIZE_T g_vml02_shared_sz;

static DWORD WINAPI vml02_gww_thread(void *arg)
{
    (void)arg;
    PVOID addrs[256];
    while (!InterlockedCompareExchange(&g_vml02_stop, 0, 0)) {
        ULONG_PTR cnt = 256;
        DWORD gran = 0;
        if (GetWriteWatch(0, g_vml02_shared, g_vml02_shared_sz, addrs, &cnt, &gran) != 0) {
            InterlockedIncrement(&g_vml02_err);
            break;
        }
    }
    return 0;
}

static void test_ph1_vml02(void)
{
    g_vml02_shared_sz = 4u << 20;
    g_vml02_shared = (BYTE *)VirtualAlloc(NULL, g_vml02_shared_sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!g_vml02_shared) {
        printf("SKIP PH1-VML-02: MEM_WRITE_WATCH unsupported on host kernel (gle=%lu)\n", (unsigned long)GetLastError());
        return;
    }
    g_vml02_shared[0] = 0x11;
    g_vml02_shared[4096 * 17] = 0x22;

    g_vml02_stop = 0;
    g_vml02_err = 0;
    HANDLE th = CreateThread(NULL, 0, vml02_gww_thread, NULL, 0, NULL);
    CHECK(th != NULL, "vml02 GetWriteWatch thread");

    /* (a) Concurrent alloc + write + GetWriteWatch + partial release split + free */
    BYTE *ww = (BYTE *)VirtualAlloc(NULL, 3u * 65536u, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(ww != NULL, "VirtualAlloc MEM_WRITE_WATCH 192 KiB");
    if (ww) {
        ww[0] = 0xA1;
        ww[65536u] = 0xB2;
        ww[2u * 65536u] = 0xC3;

        /* Latch dirty pages via VirtualProtect before partial release */
        DWORD oldp = 0;
        CHECK(VirtualProtect(ww, 3u * 65536u, PAGE_READONLY, &oldp), "VirtualProtect RO on ww");
        CHECK(VirtualProtect(ww, 3u * 65536u, PAGE_READWRITE, &oldp), "VirtualProtect RW on ww");

        /* Partial release middle 64 KiB -> splits watch into head [0, 64K) and tail [128K, 192K) */
        PVOID mid = ww + 65536u;
        SIZE_T mid_sz = 65536u;
        NTSTATUS st = fn_NtFreeVirtualMemory(GetCurrentProcess(), &mid, &mid_sz, MEM_RELEASE);
        CHECK(st == 0, "partial release of ww middle st=%#lx", (unsigned long)st);

        PVOID addrs[16];
        ULONG_PTR cnt = 16;
        DWORD gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, 65536u, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == ww,
              "ww head dirty after split cnt=%Iu", (size_t)cnt);
        cnt = 16;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww + 2u * 65536u, 65536u, addrs, &cnt, &gran) == 0 &&
              cnt == 1 && addrs[0] == ww + 2u * 65536u,
              "ww tail dirty after split cnt=%Iu", (size_t)cnt);

        /* Write to tail again and verify tracking still works after split */
        ww[2u * 65536u + 4096u] = 0xD4;
        cnt = 16;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww + 2u * 65536u, 65536u, addrs, &cnt, &gran) == 0 &&
              cnt == 1 && addrs[0] == ww + 2u * 65536u + 4096u,
              "ww tail new write after split cnt=%Iu", (size_t)cnt);

        CHECK(VirtualFree(ww, 0, MEM_RELEASE), "free ww head");
        CHECK(VirtualFree(ww + 2u * 65536u, 0, MEM_RELEASE), "free ww tail");
    }

    /* (b) DiscardVirtualMemory on watched region: preserves pre-discard dirty pages & re-arms post-discard */
    if (fn_DiscardVirtualMemory) {
        BYTE *dw = (BYTE *)VirtualAlloc(NULL, 128u << 10, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(dw != NULL, "VirtualAlloc MEM_WRITE_WATCH for DiscardVirtualMemory");
        if (dw) {
            dw[4096u] = 0x55;
            DWORD dr = fn_DiscardVirtualMemory(dw, 128u << 10);
            CHECK(dr == 0, "DiscardVirtualMemory on ww err=%lu", (unsigned long)dr);

            PVOID addrs[16];
            ULONG_PTR cnt = 16;
            DWORD gran = 0;
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, dw, 128u << 10, addrs, &cnt, &gran) == 0 &&
                  cnt == 1 && addrs[0] == dw + 4096u,
                  "DiscardVirtualMemory preserved pre-discard dirty page cnt=%Iu", (size_t)cnt);

            /* Post-discard write must still be caught (rearm ran off mem_lock) */
            dw[8192u] = 0x66;
            cnt = 16;
            CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, dw, 128u << 10, addrs, &cnt, &gran) == 0 &&
                  cnt == 1 && addrs[0] == dw + 8192u,
                  "DiscardVirtualMemory rearmed ww cnt=%Iu", (size_t)cnt);
            CHECK(VirtualFree(dw, 0, MEM_RELEASE), "free dw");
        }
    }

    /* (c) Placeholder replace with MEM_WRITE_WATCH -> MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER */
    if (fn_VirtualAlloc2) {
        BYTE *ph = (BYTE *)fn_VirtualAlloc2(GetCurrentProcess(), NULL, 65536u,
                                            MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
        CHECK(ph != NULL, "VirtualAlloc2 placeholder");
        if (ph) {
            BYTE *rep = (BYTE *)fn_VirtualAlloc2(GetCurrentProcess(), ph, 65536u,
                                                 MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER | MEM_WRITE_WATCH,
                                                 PAGE_READWRITE, NULL, 0);
            CHECK(rep == ph, "replace placeholder with MEM_WRITE_WATCH");
            if (rep) {
                rep[4096u] = 0x77;
                PVOID addrs[8];
                ULONG_PTR cnt = 8;
                DWORD gran = 0;
                CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, rep, 65536u, addrs, &cnt, &gran) == 0 && cnt == 1,
                      "placeholder ww dirty cnt=%Iu", (size_t)cnt);
                CHECK(VirtualFree(rep, 65536u, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER),
                      "revert ww placeholder");
                /* After revert, GetWriteWatch must fail (watch removed off-lock) */
                cnt = 8;
                CHECK(GetWriteWatch(0, ph, 65536u, addrs, &cnt, &gran) != 0,
                      "GetWriteWatch after placeholder revert should fail");
            }
            CHECK(VirtualFree(ph, 0, MEM_RELEASE), "free placeholder");
        }
    }

    InterlockedExchange(&g_vml02_stop, 1);
    if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
    CHECK(g_vml02_err == 0, "vml02 GetWriteWatch thread errors=%ld", (long)g_vml02_err);
    CHECK(VirtualFree(g_vml02_shared, 0, MEM_RELEASE), "free shared ww");
}

/* ---- 3. PH1-VML-03: QueryWorkingSetEx exactness + decaying budget -> zero-fault direct mode ---- */
static void test_ph1_vml03(void)
{
    if (!fn_QueryWorkingSetEx) {
        printf("SKIP PH1-VML-03: QueryWorkingSetEx missing\n");
        return;
    }

    /* (0) Before the first QueryWorkingSetEx in the process, protect >128 disjoint touched allocations
     * PAGE_NOACCESS -> PAGE_READWRITE: allocations past 128 must still report Valid=0 before touch! */
    {
        enum { N_PRE = 140 };
        BYTE *pre[N_PRE];
        memset(pre, 0, sizeof pre);
        int n_ok = 0;
        for (int i = 0; i < N_PRE; i++) {
            pre[i] = (BYTE *)VirtualAlloc(NULL, 128u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!pre[i]) break;
            pre[i][0] = (BYTE)(0x21 + i);
            DWORD op = 0;
            CHECK(VirtualProtect(pre[i], 4096u, PAGE_NOACCESS, &op), "pre[%d] -> NOACCESS", i);
            CHECK(VirtualProtect(pre[i], 4096u, PAGE_READWRITE, &op), "pre[%d] -> RW", i);
            n_ok++;
        }
        CHECK(n_ok == N_PRE, "allocated %d/%d pre-query buffers", n_ok, N_PRE);
        if (n_ok == N_PRE) {
            CHECK(!page_ws_valid(pre[0]), "pre[0] before touch must be Valid=0");
            CHECK(!page_ws_valid(pre[135]), "pre[135] (>128) before touch must be Valid=0");
            (void)*(volatile BYTE *)pre[135];
            CHECK(page_ws_valid(pre[135]), "pre[135] after touch must be Valid=1");
            CHECK(!page_ws_valid(pre[136]), "pre[136] untouched must remain Valid=0");
        }
        for (int i = 0; i < n_ok; i++) VirtualFree(pre[i], 0, MEM_RELEASE);
    }

    /* (a) MEM_IMAGE NOACCESS -> READONLY keeps Valid=0 until touched (0-mprotect stay_none path) */
    BYTE *exe = (BYTE *)GetModuleHandleA(NULL);
    CHECK(exe != NULL, "GetModuleHandleA(NULL)");
    if (exe) {
        (void)*(volatile BYTE *)exe;
        CHECK(page_ws_valid(exe), "exe page initially valid");
        DWORD oldp = 0;
        CHECK(VirtualProtect(exe, 4096u, PAGE_NOACCESS, &oldp), "exe -> NOACCESS");
        CHECK(!page_ws_valid(exe), "exe NOACCESS -> Valid=0");
        CHECK(VirtualProtect(exe, 4096u, oldp, &oldp), "exe -> original RO");
        CHECK(!page_ws_valid(exe), "exe reopened -> Valid=0 before touch");
        (void)*(volatile BYTE *)exe;
        CHECK(page_ws_valid(exe), "exe touched -> Valid=1");
    }

    /* (b) After calling QueryWorkingSetEx above, run enough VirtualProtect(NOACCESS -> RW) + touch
     * rounds with no QueryWorkingSetEx calls so vm_ws_exact_budget decays to 0 and direct mode engages. */
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 64 KiB for PH1-VML-03");
    if (!buf) return;
    memset(buf, 0x3C, 65536u);

    DWORD oldp = 0;
    for (int r = 0; r < 260; r++) {
        CHECK(VirtualProtect(buf, 65536u, PAGE_NOACCESS, &oldp), "vml03 round %d NOACCESS", r);
        CHECK(VirtualProtect(buf, 65536u, PAGE_READWRITE, &oldp), "vml03 round %d RW", r);
        for (SIZE_T o = 0; o < 65536u; o += 4096u) buf[o]++;
    }

    /* Now direct mode MUST be active (no permanent latch!): opening 64 KiB or 4 KiB from NOACCESS
     * must immediately set kernel VMA to rw-p (zero SIGSEGV on touch!). */
    CHECK(VirtualProtect(buf, 65536u, PAGE_NOACCESS, &oldp), "direct check 64K NOACCESS");
    CHECK(VirtualProtect(buf, 65536u, PAGE_READWRITE, &oldp), "direct check 64K RW");
    char perm[5] = {};
    int nvma = count_vmas_in_range(buf, 65536u, perm);
    CHECK(nvma >= 1 && perm[0] == 'r' && perm[1] == 'w',
          "direct mode 64K NOACCESS->RW expected rw, got '%s' (nvma=%d)", perm, nvma);

    CHECK(VirtualProtect(buf, 4096u, PAGE_NOACCESS, &oldp), "direct check 4K NOACCESS");
    CHECK(VirtualProtect(buf, 4096u, PAGE_READWRITE, &oldp), "direct check 4K RW");
    nvma = count_vmas_in_range(buf, 4096u, perm);
    CHECK(nvma >= 1 && perm[0] == 'r' && perm[1] == 'w',
          "direct mode 4K NOACCESS->RW expected rw, got '%s' (nvma=%d)", perm, nvma);
    CHECK(buf[0] == (BYTE)(0x3C + 260), "buf[0] preserved across 260 rounds");

    /* (c) Calling QueryWorkingSetEx again must immediately re-arm exact per-page tracking */
    CHECK(page_ws_valid(buf), "re-arm QueryWorkingSetEx on buf");
    CHECK(VirtualProtect(buf, 65536u, PAGE_NOACCESS, &oldp), "re-armed NOACCESS");
    CHECK(VirtualProtect(buf, 65536u, PAGE_READWRITE, &oldp), "re-armed RW");
    (void)*(volatile BYTE *)(buf + 3u * 4096u);
    for (int i = 0; i < 16; i++) {
        CHECK(page_ws_valid(buf + (SIZE_T)i * 4096u) == (i == 3 ? TRUE : FALSE),
              "re-armed exact page %d valid=%d", i, (int)page_ws_valid(buf + (SIZE_T)i * 4096u));
    }

    CHECK(VirtualFree(buf, 0, MEM_RELEASE), "free vml03 buf");
}

/* ---- 4. PH1-VML-05: AWE coalesced mmap + >64 ops + >8 and >64 regions off-lock ---- */
static void test_ph1_vml05(void)
{
    if (!fn_NtAllocateUserPhysicalPages || !fn_NtFreeUserPhysicalPages ||
        !fn_NtMapUserPhysicalPages || !fn_NtMapUserPhysicalPagesScatter) {
        printf("SKIP PH1-VML-05: AWE exports missing\n");
        return;
    }

    /* (a) Contiguous 256-page AWE map: must coalesce into 1 single VMA (not 256 split VMAs) */
    enum { N_CONTIG = 256 };
    ULONG_PTR pfns[N_CONTIG];
    ULONG_PTR np = N_CONTIG;
    NTSTATUS st = fn_NtAllocateUserPhysicalPages(GetCurrentProcess(), &np, pfns);
    CHECK(st == 0 && np == N_CONTIG, "NtAllocateUserPhysicalPages(256) st=%#lx np=%Iu", (unsigned long)st, (size_t)np);
    if (st != 0 || np != N_CONTIG) return;

    BYTE *awe = (BYTE *)VirtualAlloc(NULL, N_CONTIG * 4096u, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
    CHECK(awe != NULL, "VirtualAlloc MEM_PHYSICAL 1 MiB");
    if (awe) {
        st = fn_NtMapUserPhysicalPages(awe, N_CONTIG, pfns);
        CHECK(st == 0, "NtMapUserPhysicalPages(256) st=%#lx", (unsigned long)st);
        char perm[5] = {};
        int nvma = count_vmas_in_range(awe, N_CONTIG * 4096u, perm);
        CHECK(nvma == 1 && perm[0] == 'r' && perm[1] == 'w',
              "contiguous 256-page AWE expected 1 rw VMA, got nvma=%d perm='%s'", nvma, perm);
        for (int i = 0; i < N_CONTIG; i++) awe[i * 4096u] = (BYTE)(i ^ 0xA5);
        for (int i = 0; i < N_CONTIG; i++)
            CHECK(awe[i * 4096u] == (BYTE)(i ^ 0xA5), "contig page %d mismatch", i);

        /* Reverse-order scatter unmap (> 64 pages, unsorted VAs -> must still coalesce into 1 VMA) */
        void *rev_vas[N_CONTIG];
        for (int i = 0; i < N_CONTIG; i++) rev_vas[i] = awe + (SIZE_T)(N_CONTIG - 1 - i) * 4096u;
        st = fn_NtMapUserPhysicalPagesScatter(rev_vas, N_CONTIG, NULL);
        CHECK(st == 0, "scatter unmap 256 reversed st=%#lx", (unsigned long)st);
        nvma = count_vmas_in_range(awe, N_CONTIG * 4096u, perm);
        CHECK(nvma == 1 && perm[0] == '-',
              "scatter unmap 256 expected 1 PROT_NONE VMA, got nvma=%d perm='%s'", nvma, perm);

        /* Reverse-order scatter map of contiguous (va, pfn) pairs -> coalesces into 1 VMA */
        ULONG_PTR rev_pfns[N_CONTIG];
        for (int i = 0; i < N_CONTIG; i++) rev_pfns[i] = pfns[N_CONTIG - 1 - i];
        st = fn_NtMapUserPhysicalPagesScatter(rev_vas, N_CONTIG, rev_pfns);
        CHECK(st == 0, "scatter map 256 reversed st=%#lx", (unsigned long)st);
        nvma = count_vmas_in_range(awe, N_CONTIG * 4096u, perm);
        CHECK(nvma == 1 && perm[0] == 'r' && perm[1] == 'w',
              "scatter map 256 reversed expected 1 rw VMA, got nvma=%d perm='%s'", nvma, perm);
        for (int i = 0; i < N_CONTIG; i++)
            CHECK(awe[i * 4096u] == (BYTE)(i ^ 0xA5), "re-mapped page %d preserved", i);

        /* Unmap before multi-region test */
        st = fn_NtMapUserPhysicalPages(awe, N_CONTIG, NULL);
        CHECK(st == 0, "NtMapUserPhysicalPages unmap st=%#lx", (unsigned long)st);
        CHECK(VirtualFree(awe, 0, MEM_RELEASE), "free contig awe");
    }

    /* (b) Scatter map across 70 distinct AWE regions (> 8 old pins cap AND > 64 VM_BUSY_MAX)
     *     with 140 pages (> 64 old valid_mask cap), then NtFreeUserPhysicalPages while mapped! */
    enum { N_REGS = 70, PAGES_PER_REG = 2, N_SCAT = N_REGS * PAGES_PER_REG };
    BYTE *regs[N_REGS];
    memset(regs, 0, sizeof regs);
    int n_created = 0;
    for (int r = 0; r < N_REGS; r++) {
        regs[r] = (BYTE *)VirtualAlloc(NULL, 65536u, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        if (!regs[r]) break;
        n_created++;
    }
    CHECK(n_created == N_REGS, "created %d/%d AWE regions", n_created, N_REGS);
    if (n_created == N_REGS) {
        void *svas[N_SCAT];
        ULONG_PTR spfns[N_SCAT];
        for (int r = 0; r < N_REGS; r++) {
            for (int p = 0; p < PAGES_PER_REG; p++) {
                int idx = r * PAGES_PER_REG + p;
                svas[idx] = regs[r] + (SIZE_T)p * 4096u;
                spfns[idx] = pfns[idx];
            }
        }
        st = fn_NtMapUserPhysicalPagesScatter(svas, N_SCAT, spfns);
        CHECK(st == 0, "scatter map 70 regions / 140 pages st=%#lx", (unsigned long)st);
        for (int r = 0; r < N_REGS; r++) {
            regs[r][0] = (BYTE)(r + 1);
            regs[r][4096u] = (BYTE)(r + 101);
        }
        for (int r = 0; r < N_REGS; r++) {
            CHECK(regs[r][0] == (BYTE)(r + 1) && regs[r][4096u] == (BYTE)(r + 101),
                  "region %d scatter data mismatch", r);
        }

        /* Release half the regions first, then free all 140 mapped PFNs via NtFreeUserPhysicalPages
         * (exercises skip_invalid=true with count=140 > 64 and mixed valid/invalid VAs!) */
        for (int r = 0; r < N_REGS; r += 2) {
            CHECK(VirtualFree(regs[r], 0, MEM_RELEASE), "free even AWE region %d", r);
            regs[r] = NULL;
        }
        ULONG_PTR nf = N_SCAT;
        st = fn_NtFreeUserPhysicalPages(GetCurrentProcess(), &nf, spfns);
        CHECK(st == 0 && nf == N_SCAT, "NtFreeUserPhysicalPages(140 mapped across freed+live regs) st=%#lx nf=%Iu",
              (unsigned long)st, (size_t)nf);

        for (int r = 1; r < N_REGS; r += 2) {
            CHECK(VirtualFree(regs[r], 0, MEM_RELEASE), "free odd AWE region %d", r);
            regs[r] = NULL;
        }

        /* Free remaining 256 - 140 = 116 PFNs */
        ULONG_PTR rem = N_CONTIG - N_SCAT;
        st = fn_NtFreeUserPhysicalPages(GetCurrentProcess(), &rem, pfns + N_SCAT);
        CHECK(st == 0 && rem == (ULONG_PTR)(N_CONTIG - N_SCAT), "free remaining PFNs st=%#lx rem=%Iu",
              (unsigned long)st, (size_t)rem);
    } else {
        for (int r = 0; r < n_created; r++) VirtualFree(regs[r], 0, MEM_RELEASE);
        ULONG_PTR nf = N_CONTIG;
        fn_NtFreeUserPhysicalPages(GetCurrentProcess(), &nf, pfns);
    }
}

/* ---- 5. PH1-VML-10: VirtualProtect (fast/single-region) & MapViewOfFile under vm_away churn ---- */
static void test_ph1_vml10(void)
{
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536u, NULL);
    CHECK(sec != NULL, "CreateFileMappingW for PH1-VML-10");
    if (!sec) return;

    BYTE *vp_buf = (BYTE *)VirtualAlloc(NULL, 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(vp_buf != NULL, "VirtualAlloc 64 KiB for PH1-VML-10");
    if (vp_buf) {
        for (int i = 0; i < 32; i++) {
            /* Populate async vm_away reaper with 4 MiB committed frees */
            BYTE *big = (BYTE *)VirtualAlloc(NULL, 4u << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(big != NULL, "churn alloc %d", i);
            if (big) {
                big[0] = (BYTE)i;
                big[(2u << 20)] = (BYTE)(i + 1);
                CHECK(VirtualFree(big, 0, MEM_RELEASE), "churn free %d", i);
            }
            /* Interleave fast-path VirtualProtect + MapViewOfFile */
            DWORD oldp = 0;
            CHECK(VirtualProtect(vp_buf, 4096u, (i & 1) ? PAGE_READWRITE : PAGE_READONLY, &oldp),
                  "churn VirtualProtect %d", i);
            BYTE *v = (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 65536u);
            CHECK(v != NULL, "churn MapViewOfFile %d", i);
            if (v) {
                v[0] = (BYTE)(0x80 + i);
                CHECK(UnmapViewOfFile(v), "churn UnmapViewOfFile %d", i);
            }
        }
        CHECK(VirtualFree(vp_buf, 0, MEM_RELEASE), "free vp_buf");
    }
    CloseHandle(sec);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    fn_NtFreeVirtualMemory = (pNtFreeVirtualMemory)(void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    fn_NtAllocateUserPhysicalPages = (pNtAllocateUserPhysicalPages)(void *)GetProcAddress(nt, "NtAllocateUserPhysicalPages");
    fn_NtFreeUserPhysicalPages = (pNtFreeUserPhysicalPages)(void *)GetProcAddress(nt, "NtFreeUserPhysicalPages");
    fn_NtMapUserPhysicalPages = (pNtMapUserPhysicalPages)(void *)GetProcAddress(nt, "NtMapUserPhysicalPages");
    fn_NtMapUserPhysicalPagesScatter = (pNtMapUserPhysicalPagesScatter)(void *)GetProcAddress(nt, "NtMapUserPhysicalPagesScatter");
    fn_DiscardVirtualMemory = (pDiscardVirtualMemory)(void *)GetProcAddress(kb ? kb : k32, "DiscardVirtualMemory");
    fn_VirtualAlloc2 = (pVirtualAlloc2)(void *)GetProcAddress(kb ? kb : k32, "VirtualAlloc2");
    fn_QueryWorkingSetEx = (pQueryWorkingSetEx)(void *)GetProcAddress(k32, "K32QueryWorkingSetEx");

    test_ph1_vml01();
    test_ph1_vml02();
    test_ph1_vml03();
    test_ph1_vml05();
    test_ph1_vml10();

    if (g_fails) {
        printf("TEST_PH1_VML_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_PH1_VML_P0_1440 OK\n");
    return 0;
}
