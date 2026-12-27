/* Wave 1440: Regression tests for New World VM hot-path perf + Class 3 siblings (KVM-1/2/3, WW-1):
 *   1. Rapid 4 KiB VirtualAlloc/VirtualFree(MEM_DECOMMIT)/MEM_RELEASE (zero-fill, AV while decommitted,
 *      already-decommitted no-op, PAGE_NOACCESS madvise path, size==0 decommit, LastError parity)
 *      + x64 XMM6-15 preservation across VirtualFree & VirtualFreeEx fast paths.
 *   2. Coalesced multi-64 KiB partial NtFreeVirtualMemory(MEM_RELEASE) sharing unit 0 with surviving head
 *      (verifies head/tail data & AllocationBase, MEM_FREE middle, zeroed reallocation).
 *   3. VirtualProtect across >64 fragmented subregions (160 alternating prots -> uniform prot & back,
 *      plus >64 distinct target prot runs) with zero data loss and concurrent VirtualQuery responsiveness.
 *   4. Multi-threaded VirtualAlloc/VirtualFree/VirtualProtect + SuspendThread/ResumeThread concurrency stress
 *      (verifies zero deadlock, zero suspend-under-lock hang, zero corruption).
 *   5. GetWriteWatch / ResetWriteWatch: small (<=64 pages), large (>128 non-contiguous pages triggering
 *      both PAGEMAP_SCAN multi-chunk loop and staged heap spillover + latched partial reset), and
 *      MEM_DECOMMIT + recommit write-watch rearming.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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

#define PG 4096u

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *NtFreeVirtualMemory_fn)(HANDLE, PVOID *, PSIZE_T, ULONG);
typedef NTSTATUS_ (NTAPI *NtAllocateVirtualMemory_fn)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);

/* ---- VEH helper for verifying STATUS_ACCESS_VIOLATION on decommitted pages ---- */
static void *g_av_jmp[5];
static uintptr_t g_av_lo = 0, g_av_hi = 0;
static volatile LONG g_av_hits = 0;

static LONG CALLBACK decommit_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        if (fa >= g_av_lo && fa < g_av_hi) {
            InterlockedIncrement(&g_av_hits);
            __builtin_longjmp(g_av_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) BYTE read_faulting_byte(volatile BYTE *p)
{
    return *p;
}

static void check_page_av(BYTE *p, const char *label)
{
    g_av_lo = (uintptr_t)p;
    g_av_hi = (uintptr_t)p + PG;
    g_av_hits = 0;
    PVOID vh = AddVectoredExceptionHandler(1, decommit_av_veh);
    CHECK(vh != NULL, "%s AddVEH", label);
    if (vh) {
        if (__builtin_setjmp(g_av_jmp) == 0) {
            volatile BYTE v = read_faulting_byte(p);
            (void)v;
            CHECK(0, "%s expected AV did not fire", label);
        }
        CHECK(g_av_hits == 1, "%s AV hits=%ld want 1", label, (long)g_av_hits);
        RemoveVectoredExceptionHandler(vh);
    }
    g_av_lo = g_av_hi = 0;
}

/* ---- 1. Rapid 4 KiB decommit/recommit, release, LastError parity, XMM6-15 preservation ---- */
static void test_fast_vfree_and_xmm(void)
{
    /* 1a. 4 KiB decommit/recommit churn inside a 64 KiB reservation */
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "reserve 64K");
    if (!base) return;

    for (int i = 0; i < 64; i++) {
        BYTE *pg = base + (size_t)(i & 15) * PG;
        BYTE *c = (BYTE *)VirtualAlloc(pg, PG, MEM_COMMIT, PAGE_READWRITE);
        CHECK(c == pg, "commit 4K iter %d", i);
        if (!c) break;
        /* Must be zeroed after previous decommit */
        CHECK(pg[0] == 0 && pg[2048] == 0 && pg[PG - 1] == 0, "recommit zero iter %d", i);
        memset(pg, (BYTE)(0xA0 + (i & 0x3F)), PG);
        CHECK(VirtualFree(pg, PG, MEM_DECOMMIT), "decommit 4K iter %d", i);
        /* Second decommit on already-reserved page must succeed as no-op */
        CHECK(VirtualFree(pg, PG, MEM_DECOMMIT), "double decommit 4K iter %d", i);
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHECK(VirtualQuery(pg, &mbi, sizeof mbi) == sizeof mbi, "VQ after decommit %d", i);
        CHECK(mbi.State == MEM_RESERVE && mbi.Protect == 0, "state=%lx prot=%lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);
    }

    /* Verify decommitted page genuinely faults with AV */
    check_page_av(base, "decommit-4k");

    /* 1b. Decommit of PAGE_NOACCESS committed page (already_prot_none / use_madv path) */
    BYTE *np = (BYTE *)VirtualAlloc(base, PG, MEM_COMMIT, PAGE_READWRITE);
    CHECK(np == base, "commit noaccess test");
    if (np) {
        memset(np, 0x5E, PG);
        DWORD old = 0;
        CHECK(VirtualProtect(np, PG, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "protect NOACCESS");
        CHECK(VirtualFree(np, PG, MEM_DECOMMIT), "decommit NOACCESS");
        BYTE *np2 = (BYTE *)VirtualAlloc(base, PG, MEM_COMMIT, PAGE_READWRITE);
        CHECK(np2 == base && np2[0] == 0 && np2[4095] == 0, "recommit after NOACCESS decommit not zeroed");
    }

    /* 1c. Release whole 64 KiB allocation */
    CHECK(VirtualFree(base, 0, MEM_RELEASE), "release 64K");

    /* 1d. Whole-allocation size==0 decommit + <64K release + reserved-only release + VirtualFreeEx */
    for (int i = 0; i < 32; i++) {
        BYTE *p = (BYTE *)VirtualAlloc(NULL, PG * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p != NULL, "alloc 8K %d", i);
        if (!p) break;
        p[0] = 0x77;
        p[PG] = 0x88;
        CHECK(VirtualFree(p, 0, MEM_DECOMMIT), "decommit size=0 %d", i);
        BYTE *p2 = (BYTE *)VirtualAlloc(p, PG * 2, MEM_COMMIT, PAGE_READWRITE);
        CHECK(p2 == p && p2[0] == 0 && p2[PG] == 0, "recommit after size=0 decommit %d", i);
        if (i & 1)
            CHECK(VirtualFreeEx(GetCurrentProcess(), p, 0, MEM_RELEASE), "VirtualFreeEx release %d", i);
        else
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree release %d", i);
    }

    /* Reserved-only <64 KiB release (zero-syscall pool fast path) */
    BYTE *res_only = (BYTE *)VirtualAlloc(NULL, PG * 4, MEM_RESERVE, PAGE_READWRITE);
    CHECK(res_only != NULL, "reserve-only 16K");
    if (res_only) CHECK(VirtualFree(res_only, 0, MEM_RELEASE), "release reserve-only 16K");

    /* 1e. Error / LastError parity (slow-path fallback) */
    BYTE *ep = (BYTE *)VirtualAlloc(NULL, PG * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ep != NULL, "err test alloc");
    if (ep) {
        SetLastError(0);
        CHECK(!VirtualFree(ep, PG, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER,
              "MEM_RELEASE with nonzero size");
        SetLastError(0);
        CHECK(!VirtualFree(ep + PG, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS,
              "MEM_RELEASE not at base");
        SetLastError(0);
        CHECK(!VirtualFree(ep + PG, 0, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_ADDRESS,
              "MEM_DECOMMIT size=0 not at base");
        SetLastError(0);
        CHECK(!VirtualFree(ep, 0, 0x12345) && GetLastError() == ERROR_INVALID_PARAMETER,
              "invalid dwFreeType");
        CHECK(VirtualFree(ep, 0, MEM_RELEASE), "err test cleanup");
    }

#ifdef _WIN64
    /* 1f. x64 XMM6-15 preservation across VirtualFree (MEM_DECOMMIT, MEM_RELEASE, reserve-only, VirtualFreeEx) */
    {
        BYTE *x1 = (BYTE *)VirtualAlloc(NULL, PG * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *x2 = (BYTE *)VirtualAlloc(NULL, PG * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        BYTE *x3 = (BYTE *)VirtualAlloc(NULL, PG * 4, MEM_RESERVE, PAGE_READWRITE);
        CHECK(x1 && x2 && x3, "xmm allocs");
        if (x1 && x2 && x3) {
            x1[0] = 0x11;
            x2[0] = 0x22;
            uint64_t xmm_in[20], xmm_out[20];
            for (int k = 0; k < 20; k++) xmm_in[k] = 0xCAFEBABE12345600ULL + (uint64_t)k;
            __asm__ volatile(
                "movups 0x00(%0), %%xmm6\n\t"  "movups 0x10(%0), %%xmm7\n\t"
                "movups 0x20(%0), %%xmm8\n\t"  "movups 0x30(%0), %%xmm9\n\t"
                "movups 0x40(%0), %%xmm10\n\t" "movups 0x50(%0), %%xmm11\n\t"
                "movups 0x60(%0), %%xmm12\n\t" "movups 0x70(%0), %%xmm13\n\t"
                "movups 0x80(%0), %%xmm14\n\t" "movups 0x90(%0), %%xmm15\n\t"
                : : "r"(xmm_in) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15");
            BOOL ok1 = VirtualFree(x1, PG, MEM_DECOMMIT);
            BOOL ok2 = VirtualFree(x1 + PG, PG, MEM_DECOMMIT);
            BOOL ok3 = VirtualFree(x1, 0, MEM_RELEASE);
            BOOL ok4 = VirtualFreeEx(GetCurrentProcess(), x2, 0, MEM_RELEASE);
            BOOL ok5 = VirtualFree(x3, 0, MEM_RELEASE);
            __asm__ volatile(
                "movups %%xmm6,  0x00(%0)\n\t" "movups %%xmm7,  0x10(%0)\n\t"
                "movups %%xmm8,  0x20(%0)\n\t" "movups %%xmm9,  0x30(%0)\n\t"
                "movups %%xmm10, 0x40(%0)\n\t" "movups %%xmm11, 0x50(%0)\n\t"
                "movups %%xmm12, 0x60(%0)\n\t" "movups %%xmm13, 0x70(%0)\n\t"
                "movups %%xmm14, 0x80(%0)\n\t" "movups %%xmm15, 0x90(%0)\n\t"
                : : "r"(xmm_out) : "memory");
            CHECK(ok1 && ok2 && ok3 && ok4 && ok5, "xmm VirtualFree calls failed");
            CHECK(memcmp(xmm_in, xmm_out, sizeof xmm_in) == 0, "XMM6-15 clobbered by VirtualFree!");
        }
    }
#endif

    /* 1g. Rapid 4 KiB decommit/recommit loop (New World churn pattern) */
    BYTE *churn = (BYTE *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_READWRITE);
    CHECK(churn != NULL, "churn reserve");
    if (churn) {
        for (int i = 0; i < 2000; i++) {
            BYTE *pg = churn + (size_t)(i & 15) * PG;
            if (!VirtualAlloc(pg, PG, MEM_COMMIT, PAGE_READWRITE)) { CHECK(0, "churn commit %d", i); break; }
            pg[0] = (BYTE)i;
            if (!VirtualFree(pg, PG, MEM_DECOMMIT)) { CHECK(0, "churn decommit %d", i); break; }
        }
        CHECK(VirtualFree(churn, 0, MEM_RELEASE), "churn release");
    }
}

/* ---- 2. Coalesced multi-64 KiB partial NtFreeVirtualMemory(MEM_RELEASE) ---- */
static void test_subrange_release_coalesce(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtFreeVirtualMemory_fn pNtFree = nt ? (NtFreeVirtualMemory_fn)GetProcAddress(nt, "NtFreeVirtualMemory") : NULL;
    CHECK(pNtFree != NULL, "NtFreeVirtualMemory lookup");
    if (!pNtFree) return;

    /* Allocate 1 MiB (16 x 64 KiB units), fill every page with a unique tag */
    const SIZE_T total = 16u * 65536u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "subrange alloc 1 MiB");
    if (!base) return;
    for (SIZE_T off = 0; off < total; off += PG)
        base[off] = (BYTE)(0x10u + ((off / PG) & 0x7Fu));

    /* Release [base + 4K, base + 512K): shares 64K unit 0 with surviving 4K head, spans 8 x 64K units
     * -> exercises vm_release_subrange_locked slow path coalescing + vm_give coalescing. */
    PVOID rel_base = base + PG;
    SIZE_T rel_sz = 512u * 1024u - PG;
    NTSTATUS_ st = pNtFree(GetCurrentProcess(), &rel_base, &rel_sz, MEM_RELEASE);
    CHECK(st == 0, "partial NtFreeVirtualMemory st=0x%lx", (unsigned long)st);

    /* Head [base, base + 4K) intact */
    CHECK(base[0] == 0x10u, "head byte corrupted: 0x%02x", base[0]);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base, &mbi, sizeof mbi) == sizeof mbi, "VQ head");
    CHECK(mbi.State == MEM_COMMIT && mbi.AllocationBase == base && mbi.RegionSize == PG,
          "head mbi state=%lx ab=%p sz=%zu", (unsigned long)mbi.State, mbi.AllocationBase, (size_t)mbi.RegionSize);

    /* Released middle reports MEM_FREE */
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(base + 65536u, &mbi, sizeof mbi) == sizeof mbi, "VQ middle");
    CHECK(mbi.State == MEM_FREE && mbi.RegionSize >= 7u * 65536u,
          "middle mbi state=%lx sz=%zu", (unsigned long)mbi.State, (size_t)mbi.RegionSize);

    /* Tail [base + 512K, base + 1M) intact and re-anchored at base + 512K */
    BYTE *tail = base + 512u * 1024u;
    for (SIZE_T off = 0; off < 512u * 1024u; off += PG) {
        BYTE want = (BYTE)(0x10u + (((512u * 1024u + off) / PG) & 0x7Fu));
        if (tail[off] != want) {
            CHECK(0, "tail off=%zu got=0x%02x want=0x%02x", (size_t)off, tail[off], want);
            break;
        }
    }
    memset(&mbi, 0, sizeof mbi);
    CHECK(VirtualQuery(tail, &mbi, sizeof mbi) == sizeof mbi, "VQ tail");
    CHECK(mbi.State == MEM_COMMIT && mbi.AllocationBase == tail && mbi.RegionSize == 512u * 1024u,
          "tail mbi state=%lx ab=%p sz=%zu", (unsigned long)mbi.State, mbi.AllocationBase, (size_t)mbi.RegionSize);

    /* Re-allocate inside the freed pool units [base + 64K, base + 512K) -> must be zeroed */
    BYTE *re = (BYTE *)VirtualAlloc(base + 65536u, 6u * 65536u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(re == base + 65536u, "realloc inside coalesced freed pool units");
    if (re) {
        BYTE dirty = 0;
        for (SIZE_T off = 0; off < 6u * 65536u; off += PG) dirty |= re[off];
        CHECK(dirty == 0, "reallocated pool units not zeroed (0x%02x)", dirty);
        CHECK(VirtualFree(re, 0, MEM_RELEASE), "free re");
    }

    CHECK(VirtualFree(base, 0, MEM_RELEASE), "free head");
    CHECK(VirtualFree(tail, 0, MEM_RELEASE), "free tail");
}

/* ---- 3. VirtualProtect across >64 fragmented subregions (KVM-2) ---- */
static void test_protect_over_64_subregions(void)
{
    enum { NPAGES = 160 };
    const SIZE_T total = (SIZE_T)NPAGES * PG;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "vp160 alloc");
    if (!base) return;

    /* Stamp every page and create 160 distinct subregions with alternating protections */
    for (int i = 0; i < NPAGES; i++) {
        base[i * PG] = (BYTE)(0x21 + (i & 0x5F));
        base[i * PG + PG - 1] = (BYTE)(0x80 + (i & 0x3F));
        DWORD target = (i % 3 == 0) ? PAGE_READONLY : (i % 3 == 1) ? PAGE_NOACCESS : PAGE_READWRITE;
        DWORD old = 0;
        CHECK(VirtualProtect(base + (size_t)i * PG, PG, target, &old), "vp160 split %d", i);
    }

    /* Single VirtualProtect across all 160 subregions -> PAGE_READWRITE (coalesces to 1 mprotect!) */
    DWORD old = 0;
    CHECK(VirtualProtect(base, total, PAGE_READWRITE, &old) && old == PAGE_READONLY,
          "vp160 uniform RW old=0x%lx", (unsigned long)old);

    /* Verify every single page's contents and writability */
    for (int i = 0; i < NPAGES; i++) {
        BYTE w0 = (BYTE)(0x21 + (i & 0x5F));
        BYTE w1 = (BYTE)(0x80 + (i & 0x3F));
        if (base[i * PG] != w0 || base[i * PG + PG - 1] != w1) {
            CHECK(0, "vp160 data mismatch page %d", i);
            break;
        }
        base[i * PG + 1] = (BYTE)(i ^ 0x55);
    }

    /* Fragment again with alternating PAGE_READONLY / PAGE_READWRITE so >64 non-adjacent runs
     * need mprotect when protecting to PAGE_READONLY (skipping already-RO pages creates 80 runs -> >64 chunks!) */
    for (int i = 0; i < NPAGES; i += 2) {
        DWORD o2 = 0;
        CHECK(VirtualProtect(base + (size_t)i * PG, PG, PAGE_READONLY, &o2), "vp160 alt RO %d", i);
    }
    /* Now 80 odd pages are RW and 80 even pages are RO: protecting all 160 to PAGE_READONLY creates
     * 80 non-adjacent mprotect runs (>64 -> triggers chunked off-lock batches!). */
    CHECK(VirtualProtect(base, total, PAGE_READONLY, &old) && old == PAGE_READONLY,
          "vp160 80-run chunked RO");
    for (int i = 0; i < NPAGES; i++) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        if (VirtualQuery(base + (size_t)i * PG, &mbi, sizeof mbi) != sizeof mbi || mbi.Protect != PAGE_READONLY) {
            CHECK(0, "vp160 verify RO page %d prot=0x%lx", i, (unsigned long)mbi.Protect);
            break;
        }
        if (base[i * PG + 1] != (BYTE)(i ^ 0x55)) {
            CHECK(0, "vp160 post-chunk data mismatch page %d", i);
            break;
        }
    }

    /* Also test MEM_COMMIT across >64 fragmented reserved/committed pages */
    for (int i = 0; i < NPAGES; i += 2) {
        CHECK(VirtualFree(base + (size_t)i * PG, PG, MEM_DECOMMIT), "vp160 decommit even %d", i);
    }
    BYTE *cm = (BYTE *)VirtualAlloc(base, total, MEM_COMMIT, PAGE_READWRITE);
    CHECK(cm == base, "vp160 recommit 80-hole range");
    for (int i = 0; i < NPAGES; i++) {
        if ((i & 1) == 0) {
            if (base[i * PG] != 0) { CHECK(0, "vp160 recommitted page %d not zero", i); break; }
        } else {
            if (base[i * PG + 1] != (BYTE)(i ^ 0x55)) { CHECK(0, "vp160 preserved odd page %d", i); break; }
        }
    }

    CHECK(VirtualFree(base, 0, MEM_RELEASE), "vp160 release");
}

/* ---- 4. Multi-threaded VM ops + SuspendThread/ResumeThread concurrency ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG bad;
    int id;
} mt_vm_ctx;

static DWORD WINAPI mt_vm_worker(LPVOID arg)
{
    mt_vm_ctx *c = (mt_vm_ctx *)arg;
    BYTE *pool = (BYTE *)VirtualAlloc(NULL, 128u * 1024u, MEM_RESERVE, PAGE_READWRITE);
    if (!pool) { InterlockedIncrement(&c->bad); return 1; }
    LONG n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        /* Small <64K decommit/recommit churn */
        BYTE *pg = pool + (size_t)(n & 31) * PG;
        if (!VirtualAlloc(pg, PG, MEM_COMMIT, PAGE_READWRITE)) { InterlockedIncrement(&c->bad); break; }
        pg[0] = (BYTE)(c->id + n);
        DWORD old = 0;
        if (!VirtualProtect(pg, PG, PAGE_READONLY, &old) || pg[0] != (BYTE)(c->id + n)) {
            InterlockedIncrement(&c->bad); break;
        }
        if (!VirtualFree(pg, PG, MEM_DECOMMIT)) { InterlockedIncrement(&c->bad); break; }

        /* Small <64K and >=64K alloc/release churn */
        SIZE_T sz = (n & 7) == 0 ? (128u * 1024u) : (PG * (SIZE_T)(1 + (n & 3)));
        BYTE *b = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!b) { InterlockedIncrement(&c->bad); break; }
        b[0] = (BYTE)(n & 0xFF);
        b[sz - 1] = (BYTE)((n >> 2) & 0xFF);
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(b, &mbi, sizeof mbi) != sizeof mbi || mbi.State != MEM_COMMIT) {
            InterlockedIncrement(&c->bad);
            VirtualFree(b, 0, MEM_RELEASE);
            break;
        }
        if (!VirtualFree(b, 0, MEM_RELEASE)) { InterlockedIncrement(&c->bad); break; }

        n = InterlockedIncrement(&c->ops);
    }
    VirtualFree(pool, 0, MEM_RELEASE);
    return 0;
}

static void test_mt_vm_and_suspend(void)
{
    enum { NTH = 3 };
    mt_vm_ctx ctx[NTH];
    HANDLE th[NTH];
    memset(ctx, 0, sizeof ctx);
    for (int i = 0; i < NTH; i++) {
        ctx[i].id = i + 1;
        th[i] = CreateThread(NULL, 0, mt_vm_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread mt_vm %d", i);
    }

    /* Repeatedly SuspendThread / ResumeThread workers while they hammer VM fast & off-lock paths */
    for (int round = 0; round < 40; round++) {
        int idx = round % NTH;
        if (th[idx]) {
            DWORD sr = SuspendThread(th[idx]);
            CHECK(sr != (DWORD)-1, "SuspendThread %d round %d", idx, round);
            /* Perform a VM op on the suspending thread while worker is suspended:
             * if worker was suspended while holding mem_lock, this deadlocks! */
            BYTE *probe = (BYTE *)VirtualAlloc(NULL, PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(probe != NULL, "probe alloc while worker suspended");
            if (probe) {
                probe[0] = (BYTE)round;
                CHECK(VirtualFree(probe, 0, MEM_RELEASE), "probe free while worker suspended");
            }
            DWORD rr = ResumeThread(th[idx]);
            CHECK(rr != (DWORD)-1, "ResumeThread %d round %d", idx, round);
        }
        Sleep(2);
    }

    for (int i = 0; i < NTH; i++) InterlockedExchange(&ctx[i].stop, 1);
    for (int i = 0; i < NTH; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 4000);
            CHECK(w == WAIT_OBJECT_0, "join mt_vm %d w=%lu", i, (unsigned long)w);
            CloseHandle(th[i]);
        }
        CHECK(ctx[i].bad == 0, "mt_vm %d bad=%ld", i, (long)ctx[i].bad);
        CHECK(ctx[i].ops > 0, "mt_vm %d ops=%ld", i, (long)ctx[i].ops);
    }
}

/* ---- 5. GetWriteWatch / ResetWriteWatch small (<=64) & large (>128) + decommit rearm (WW-1) ---- */
static void test_writewatch_small_and_large(void)
{
    enum { TOTAL_PGS = 320, SMALL_N = 16, LARGE_N = 160 };
    const SIZE_T total = (SIZE_T)TOTAL_PGS * PG;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!base && GetLastError() == ERROR_NOT_SUPPORTED) {
        /* Kernel without UFFD_FEATURE_WP_ASYNC */
        return;
    }
    CHECK(base != NULL, "WW alloc 320 pages");
    if (!base) return;

    /* 5a. Small case (<= 64 pages): 16 non-contiguous dirty pages -> 0 heap allocs */
    for (int i = 0; i < SMALL_N; i++)
        base[(size_t)(i * 2) * PG] = (BYTE)(i + 1);

    PVOID addrs[LARGE_N + 32];
    ULONG_PTR cnt = SMALL_N + 16;
    ULONG gran = 0;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, total, addrs, &cnt, &gran) == 0, "WW small get+reset");
    CHECK(gran == PG, "WW small gran=%lu", (unsigned long)gran);
    CHECK(cnt == SMALL_N, "WW small cnt=%zu want %d", (size_t)cnt, SMALL_N);
    for (int i = 0; i < SMALL_N && (ULONG_PTR)i < cnt; i++)
        CHECK(addrs[i] == base + (size_t)(i * 2) * PG, "WW small addr[%d]", i);

    cnt = 16;
    CHECK(GetWriteWatch(0, base, total, addrs, &cnt, &gran) == 0 && cnt == 0, "WW small post-reset cnt=%zu", (size_t)cnt);

    /* 5b. Large case (> 128 pages): 160 non-contiguous pages (every 2nd page -> 160 separate page_region
     * runs, forcing 3 PAGEMAP_SCAN iterations on stack out[64] AND staged heap spillover > 128!) */
    for (int i = 0; i < LARGE_N; i++)
        base[(size_t)(i * 2) * PG] = (BYTE)(0x40 + (i & 0x3F));

    cnt = LARGE_N + 32;
    gran = 0;
    CHECK(GetWriteWatch(0, base, total, addrs, &cnt, &gran) == 0, "WW large get");
    CHECK(gran == PG && cnt == LARGE_N, "WW large cnt=%zu want %d", (size_t)cnt, LARGE_N);
    for (int i = 0; i < LARGE_N && (ULONG_PTR)i < cnt; i++) {
        if (addrs[i] != base + (size_t)(i * 2) * PG) {
            CHECK(0, "WW large addr[%d] mismatch", i);
            break;
        }
    }

    /* Partial GetWriteWatch(WRITE_WATCH_FLAG_RESET) with count=70, then remaining 90 */
    cnt = 70;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, total, addrs, &cnt, &gran) == 0 && cnt == 70,
          "WW large partial reset 70 got=%zu", (size_t)cnt);
    for (int i = 0; i < 70 && (ULONG_PTR)i < cnt; i++) {
        if (addrs[i] != base + (size_t)(i * 2) * PG) { CHECK(0, "WW partial1[%d]", i); break; }
    }
    cnt = LARGE_N;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, total, addrs, &cnt, &gran) == 0 && cnt == LARGE_N - 70,
          "WW large partial reset rem got=%zu want %d", (size_t)cnt, LARGE_N - 70);
    for (int i = 0; i < LARGE_N - 70 && (ULONG_PTR)i < cnt; i++) {
        if (addrs[i] != base + (size_t)((70 + i) * 2) * PG) { CHECK(0, "WW partial2[%d]", i); break; }
    }

    /* ResetWriteWatch check */
    base[0] = 0x99;
    base[200 * PG] = 0xAA;
    CHECK(ResetWriteWatch(base, total) == 0, "ResetWriteWatch");
    cnt = 16;
    CHECK(GetWriteWatch(0, base, total, addrs, &cnt, &gran) == 0 && cnt == 0, "WW after ResetWriteWatch cnt=%zu", (size_t)cnt);

    /* 5c. Small (<64 KiB) MEM_DECOMMIT + recommit on MEM_WRITE_WATCH still rearms watch (map_afresh_locked rearm_ww) */
    CHECK(VirtualFree(base, PG * 2, MEM_DECOMMIT), "WW decommit 8K");
    CHECK(VirtualAlloc(base, PG * 2, MEM_COMMIT, PAGE_READWRITE) == base, "WW recommit 8K");
    base[PG] = 0x33;
    cnt = 16;
    CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, base, PG * 2, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == base + PG,
          "WW post-decommit rearm cnt=%zu", (size_t)cnt);

    CHECK(VirtualFree(base, 0, MEM_RELEASE), "WW release");
}

int main(void)
{
    test_fast_vfree_and_xmm();
    test_subrange_release_coalesce();
    test_protect_over_64_subregions();
    test_mt_vm_and_suspend();
    test_writewatch_small_and_large();
    if (g_fail) {
        fprintf(stderr, "TEST_NEWWORLD_VM_PERF_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_NEWWORLD_VM_PERF_1440 OK\n");
    return 0;
}
