/* Regression test for New World / live-gaming P0 VM fixes (src/kernel32_vm.cpp):
 *   1. Repeated MEM_DECOMMIT on already-MEM_RESERVE pages skips redundant kernel syscalls,
 *      keeps MEM_RESERVE/PROT_NONE (AV on read), and zero-fills on re-commit.
 *   2. PAGE_NOACCESS / PAGE_GUARD / ws_evict -> MEM_DECOMMIT -> re-commit zero-fills via
 *      madvise(MADV_DONTNEED) without splitting VMAs or disturbing sibling pages;
 *      MEM_WRITE_WATCH and VirtualLock (tt_vm_any_locked) still zero-fill and keep watches.
 *   3. MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER and partial MEM_RELEASE on already-MEM_RESERVE
 *      ranges preserve Win11 VirtualQuery / AllocationBase / zero-fill parity.
 *   4. Concurrent <64 KiB MEM_DECOMMIT, VirtualProtect, VirtualQuery, and shared-unit partial
 *      MEM_RELEASE preserve 100% zero-fill and pool integrity.
 *   5. TITANIA_FRAME_TRACE=1 keeps fast paths working (zero XMM6-15 clobber, zero-fill, fast
 *      no-op MEM_DECOMMIT).
 *   6. Sub-mode "remapfail" (TITANIA_VM_TEST=remapfail) exercises mprotect-before-madvise
 *      fallback in vm_release_subrange_locked and vm_unmap_locked.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define PG 4096u

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (NTAPI *NtFreeVirtualMemory_fn)(HANDLE, PVOID *, SIZE_T *, ULONG);
typedef PVOID (WINAPI *VirtualAlloc2_fn)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, void *, ULONG);

static NtFreeVirtualMemory_fn pNtFreeVirtualMemory;
static VirtualAlloc2_fn pVirtualAlloc2;

/* VEH helper for verifying AV on decommitted / reserved pages */
static jmp_buf g_av_jmp;
static volatile LONG g_av_expect = 0;
static volatile ULONG_PTR g_av_addr = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_expect &&
        ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        ep->ExceptionRecord->ExceptionInformation[1] == g_av_addr) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        g_av_expect = 0;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int expect_read_av(const volatile BYTE *p)
{
    g_av_addr = (ULONG_PTR)p;
    g_av_code = 0;
    if (setjmp(g_av_jmp) == 0) {
        g_av_expect = 1;
        volatile BYTE v = *p;
        (void)v;
        g_av_expect = 0;
        return 0;
    }
    return g_av_code == STATUS_ACCESS_VIOLATION;
}

static int all_zero(const BYTE *p, SIZE_T len)
{
    for (SIZE_T i = 0; i < len; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static double qpc_us(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000000.0 / (double)freq.QuadPart;
}

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static void test_xmm_preserved(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL, "xmm VirtualAlloc reserve");
    if (!p) return;

    xmm128_t want[10], got[10];
    for (int i = 0; i < 10; i++) {
        want[i].lo = 0x1122334455667700ULL + (uint64_t)i;
        want[i].hi = 0x8899AABBCCDDEE00ULL + (uint64_t)i;
    }

    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(want) : "memory");

    void *c = VirtualAlloc(p, PG, MEM_COMMIT, PAGE_READWRITE);
    DWORD old = 0;
    BOOL vp = c ? VirtualProtect(p, PG, PAGE_READONLY, &old) : FALSE;

    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(got) : "memory");

    CHECK(c == p, "xmm commit fast path");
    CHECK(vp && old == PAGE_READWRITE, "xmm protect fast path (old=0x%lx)", (unsigned long)old);
    CHECK(memcmp(want, got, sizeof(want)) == 0, "XMM6-15 clobbered across VirtualAlloc/VirtualProtect");
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "xmm release");
}
#endif

/* 1. Repeated MEM_DECOMMIT on already-MEM_RESERVE pages: zero-fill + AV + fast no-syscall timing */
static void test_repeated_noop_decommit(void)
{
    const SIZE_T sz = 256u << 10;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(p != NULL, "noop VirtualAlloc reserve");
    if (!p) return;

    CHECK(VirtualAlloc(p, 64u << 10, MEM_COMMIT, PAGE_READWRITE) == p, "noop initial commit");
    memset(p, 0xA5, 64u << 10);
    CHECK(VirtualFree(p, sz, MEM_DECOMMIT), "noop initial decommit");

    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_RESERVE && mbi.Protect == 0,
          "noop state after decommit: state=0x%lx prot=0x%lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);
    CHECK(expect_read_av(p), "noop read after decommit did not raise AV");

    LARGE_INTEGER freq, t0, t1, t2, t3;
    QueryPerformanceFrequency(&freq);

    /* Warmup */
    for (int i = 0; i < 64; i++)
        CHECK(VirtualFree(p, sz, MEM_DECOMMIT), "noop warmup decommit");

    /* Time 10,000 repeated no-op MEM_DECOMMIT calls on already-MEM_RESERVE 256 KiB */
    const int N_NOOP = 10000;
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < N_NOOP; i++) {
        if (!VirtualFree(p, sz, MEM_DECOMMIT)) {
            CHECK(0, "noop decommit iter %d failed", i);
            break;
        }
    }
    QueryPerformanceCounter(&t1);

    /* Compare against 1,000 real commit+touch+decommit cycles on the same 256 KiB */
    const int N_REAL = 1000;
    QueryPerformanceCounter(&t2);
    for (int i = 0; i < N_REAL; i++) {
        if (!VirtualAlloc(p, PG, MEM_COMMIT, PAGE_READWRITE)) { CHECK(0, "real commit %d", i); break; }
        p[0] = 0x5A;
        if (!VirtualFree(p, PG, MEM_DECOMMIT)) { CHECK(0, "real decommit %d", i); break; }
    }
    QueryPerformanceCounter(&t3);

    double noop_us = qpc_us(t0, t1, freq) / (double)N_NOOP;
    double real_us = qpc_us(t2, t3, freq) / (double)N_REAL;
    printf("noop_decommit: %.3f us/call, real_commit_decommit: %.3f us/call (ratio %.2fx)\n",
           noop_us, real_us, real_us / (noop_us > 1e-6 ? noop_us : 1e-6));
    /* Without !had_commit skip, 256 KiB noop decommit calls mmap(MAP_FIXED) every time (~3-8 us/call, ratio ~3x).
     * With !had_commit skip, 0 kernel syscalls (~0.1-0.3 us/call, >30x faster than real commit+touch+decommit). */
    CHECK(noop_us * 8.0 < real_us,
          "noop MEM_DECOMMIT too slow (noop=%.3f us vs real=%.3f us — redundant kernel syscall?)",
          noop_us, real_us);

    /* Re-commit entire 256 KiB and verify 100% zero-filled */
    CHECK(VirtualAlloc(p, sz, MEM_COMMIT, PAGE_READWRITE) == p, "noop re-commit");
    CHECK(all_zero(p, sz), "noop re-commit not zero-filled");
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "noop release");
}

/* 2. PAGE_NOACCESS / PAGE_GUARD / ws_evict -> MEM_DECOMMIT -> re-commit zero-fill */
static void test_prot_none_decommit(void)
{
    const SIZE_T sz = 64u << 10;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "noacc alloc");
    if (!p) return;

    memset(p, 0x5A, sz);
    DWORD old = 0;
    CHECK(VirtualProtect(p, sz, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "noacc protect");

    /* Decommit middle 2 pages only (already PROT_NONE -> madvise(MADV_DONTNEED) fast path) */
    CHECK(VirtualFree(p + PG, 2 * PG, MEM_DECOMMIT), "noacc decommit middle");

    MEMORY_BASIC_INFORMATION mbi;
    CHECK(VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi) &&
          mbi.State == MEM_COMMIT && mbi.Protect == PAGE_NOACCESS && mbi.RegionSize == PG,
          "noacc page0 query: state=0x%lx prot=0x%lx sz=%zu",
          (unsigned long)mbi.State, (unsigned long)mbi.Protect, (size_t)mbi.RegionSize);
    CHECK(VirtualQuery(p + PG, &mbi, sizeof(mbi)) == sizeof(mbi) &&
          mbi.State == MEM_RESERVE && mbi.Protect == 0 && mbi.RegionSize == 2 * PG,
          "noacc page1..2 query: state=0x%lx prot=0x%lx sz=%zu",
          (unsigned long)mbi.State, (unsigned long)mbi.Protect, (size_t)mbi.RegionSize);
    CHECK(expect_read_av(p + PG), "noacc decommitted page1 did not AV");

    /* Re-commit pages 1..2 -> must be 100% zero-filled */
    CHECK(VirtualAlloc(p + PG, 2 * PG, MEM_COMMIT, PAGE_READWRITE) == p + PG, "noacc recommit 1..2");
    CHECK(all_zero(p + PG, 2 * PG), "noacc recommit 1..2 not zero-filled");

    /* Sibling pages 0 and 3 must retain original 0x5A data */
    CHECK(VirtualProtect(p, PG, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "noacc restore page0");
    CHECK(VirtualProtect(p + 3 * PG, PG, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "noacc restore page3");
    CHECK(p[0] == 0x5A && p[PG - 1] == 0x5A, "noacc page0 clobbered");
    CHECK(p[3 * PG] == 0x5A && p[4 * PG - 1] == 0x5A, "noacc page3 clobbered");

    /* PAGE_GUARD -> MEM_DECOMMIT -> re-commit zero-fill */
    memset(p + PG, 0x7B, PG);
    CHECK(VirtualProtect(p + PG, PG, PAGE_READWRITE | PAGE_GUARD, &old), "guard protect");
    CHECK(VirtualFree(p + PG, PG, MEM_DECOMMIT), "guard decommit");
    CHECK(VirtualAlloc(p + PG, PG, MEM_COMMIT, PAGE_READWRITE) == p + PG, "guard recommit");
    CHECK(all_zero(p + PG, PG), "guard recommit not zero-filled");

    /* ws_evict (PAGE_NOACCESS -> VirtualProtect(PAGE_READWRITE) untouched -> MEM_DECOMMIT) -> zero-fill */
    memset(p + 2 * PG, 0x3D, PG);
    CHECK(VirtualProtect(p + 2 * PG, PG, PAGE_NOACCESS, &old), "wsevict noacc");
    CHECK(VirtualProtect(p + 2 * PG, PG, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "wsevict rw");
    /* Do NOT touch p + 2*PG so it stays ws_evict PROT_NONE in kernel */
    CHECK(VirtualFree(p + 2 * PG, PG, MEM_DECOMMIT), "wsevict decommit");
    CHECK(VirtualAlloc(p + 2 * PG, PG, MEM_COMMIT, PAGE_READWRITE) == p + 2 * PG, "wsevict recommit");
    CHECK(all_zero(p + 2 * PG, PG), "wsevict recommit not zero-filled");

    /* MEM_RELEASE of an all-PAGE_NOACCESS pool allocation (release_whole_locked madvise path) */
    CHECK(VirtualProtect(p, sz, PAGE_NOACCESS, &old), "noacc protect whole");
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "noacc release whole");

    /* Allocate fresh 64 KiB and ensure zero-filled */
    BYTE *p2 = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p2 != NULL && all_zero(p2, sz), "post-noacc-release fresh alloc zero-filled");
    if (p2) CHECK(VirtualFree(p2, 0, MEM_RELEASE), "p2 release");

    /* MEM_WRITE_WATCH + PAGE_NOACCESS -> MEM_DECOMMIT -> re-commit zero-fill + watch intact */
    BYTE *ww = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (ww) {
        ww[0] = 0x99;
        CHECK(VirtualProtect(ww, PG, PAGE_NOACCESS, &old), "ww noacc");
        CHECK(VirtualFree(ww, PG, MEM_DECOMMIT), "ww decommit");
        CHECK(ResetWriteWatch(ww, sz) == 0, "ww reset");
        CHECK(VirtualAlloc(ww, PG, MEM_COMMIT, PAGE_READWRITE) == ww, "ww recommit");
        CHECK(all_zero(ww, PG), "ww recommit zero-filled");
        ww[0] = 0x11;
        void *addrs[16];
        ULONG_PTR cnt = 16;
        DWORD gran = 0;
        CHECK(GetWriteWatch(WRITE_WATCH_FLAG_RESET, ww, sz, addrs, &cnt, &gran) == 0 && cnt == 1 && addrs[0] == ww,
              "ww watch intact after PAGE_NOACCESS+MEM_DECOMMIT (cnt=%zu)", (size_t)cnt);
        CHECK(VirtualFree(ww, 0, MEM_RELEASE), "ww release");
    }
}

/* 3. PRESERVE_PLACEHOLDER & partial MEM_RELEASE on already-MEM_RESERVE slices */
static void test_placeholder_and_partial_release(void)
{
    if (pVirtualAlloc2) {
        const SIZE_T ph_sz = 128u << 10;
        BYTE *ph = (BYTE *)pVirtualAlloc2(GetCurrentProcess(), NULL, ph_sz,
                                          MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
        CHECK(ph != NULL, "ph reserve");
        if (ph) {
            /* Replace with uncommitted MEM_RESERVE, then revert (!had_commit skip!) */
            BYTE *r1 = (BYTE *)pVirtualAlloc2(GetCurrentProcess(), ph, ph_sz,
                                              MEM_RESERVE | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            CHECK(r1 == ph, "ph replace uncommitted");
            CHECK(VirtualFree(ph, ph_sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), "ph revert uncommitted");

            /* Replace with committed, dirty, revert (must zero-fill), replace+commit again */
            BYTE *r2 = (BYTE *)pVirtualAlloc2(GetCurrentProcess(), ph, ph_sz,
                                              MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            CHECK(r2 == ph, "ph replace committed");
            memset(ph, 0xCC, ph_sz);
            CHECK(VirtualFree(ph, ph_sz, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER), "ph revert committed");

            BYTE *r3 = (BYTE *)pVirtualAlloc2(GetCurrentProcess(), ph, ph_sz,
                                              MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            CHECK(r3 == ph && all_zero(ph, ph_sz), "ph recommit zero-filled");
            /* Replaced placeholder (flags & 8, non-MAP_NORESERVE) protected PAGE_NOACCESS -> MEM_DECOMMIT / release */
            memset(ph, 0xCD, ph_sz);
            DWORD ph_old = 0;
            CHECK(VirtualProtect(ph, ph_sz, PAGE_NOACCESS, &ph_old) && ph_old == PAGE_READWRITE, "ph noacc");
            CHECK(VirtualFree(ph, ph_sz, MEM_DECOMMIT), "ph noacc decommit");
            CHECK(VirtualAlloc(ph, ph_sz, MEM_COMMIT, PAGE_READWRITE) == ph && all_zero(ph, ph_sz), "ph noacc recommit zero");
            CHECK(VirtualFree(ph, 0, MEM_RELEASE), "ph final release");
        }
    }

    if (pNtFreeVirtualMemory) {
        /* Partial MEM_RELEASE on already-MEM_RESERVE range (whole 64 KiB + sub-64 KiB slice) */
        const SIZE_T sz = 256u << 10;
        BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(p != NULL, "partial reserve");
        if (p) {
            PVOID rel_b = p + (64u << 10);
            SIZE_T rel_s = 64u << 10;
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &rel_b, &rel_s, MEM_RELEASE) == 0,
                  "partial release middle 64K");
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.State == MEM_RESERVE && mbi.AllocationBase == p && mbi.RegionSize == (64u << 10),
                  "partial head query");
            CHECK(VirtualQuery(p + (64u << 10), &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_FREE,
                  "partial middle free query");
            CHECK(VirtualQuery(p + (128u << 10), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.State == MEM_RESERVE && mbi.AllocationBase == p + (128u << 10),
                  "partial tail re-anchored query");

            /* Sub-64 KiB partial release sharing a 64 KiB unit (head 16 KiB of tail) */
            PVOID sub_b = p + (128u << 10);
            SIZE_T sub_s = 16u << 10;
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &sub_b, &sub_s, MEM_RELEASE) == 0,
                  "partial release sub-64K");
            CHECK(VirtualQuery(p + (128u << 10), &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.State == MEM_FREE,
                  "partial sub-64K free");
            CHECK(VirtualQuery(p + (144u << 10), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                  mbi.State == MEM_RESERVE && mbi.AllocationBase == p + (144u << 10),
                  "partial sub-64K tail re-anchored");

            /* Commit remaining tail, dirty, release both halves */
            CHECK(VirtualAlloc(p + (144u << 10), 16u << 10, MEM_COMMIT, PAGE_READWRITE) == p + (144u << 10),
                  "partial tail commit");
            CHECK(all_zero(p + (144u << 10), 16u << 10), "partial tail zero-filled");
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "partial release head");
            CHECK(VirtualFree(p + (144u << 10), 0, MEM_RELEASE), "partial release tail");
        }
    }
}

/* 4. Concurrent <64 KiB MEM_DECOMMIT zero-fill + shared-unit partial release + VirtualQuery stress */
typedef struct {
    int id;
    HANDLE start_ev;
    volatile LONG errors;
} worker_ctx_t;

static DWORD WINAPI decommit_worker(void *arg)
{
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    WaitForSingleObject(ctx->start_ev, 10000);
    const SIZE_T sz = 64u << 10;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS);
    if (!p) { InterlockedIncrement(&ctx->errors); return 1; }

    for (int i = 0; i < 400; i++) {
        SIZE_T off = (SIZE_T)(i & 3) * (16u << 10);
        SIZE_T len = (i & 1) ? (16u << 10) : (4u << 10);
        if (VirtualAlloc(p + off, len, MEM_COMMIT, PAGE_READWRITE) != p + off) {
            InterlockedIncrement(&ctx->errors);
            break;
        }
        if (!all_zero(p + off, len)) {
            InterlockedIncrement(&ctx->errors);
            break;
        }
        memset(p + off, (BYTE)(0xE0 + ctx->id), len);
        if (i % 3 == 0) {
            DWORD old = 0;
            if (!VirtualProtect(p + off, len, PAGE_NOACCESS, &old)) {
                InterlockedIncrement(&ctx->errors);
                break;
            }
        }
        if (!VirtualFree(p + off, len, MEM_DECOMMIT)) {
            InterlockedIncrement(&ctx->errors);
            break;
        }
        /* Second decommit on already-MEM_RESERVE must succeed as no-op */
        if (!VirtualFree(p + off, len, MEM_DECOMMIT)) {
            InterlockedIncrement(&ctx->errors);
            break;
        }
    }
    VirtualFree(p, 0, MEM_RELEASE);
    return 0;
}

typedef struct {
    BYTE *base;
    SIZE_T sz;
    HANDLE go_ev;
    volatile LONG errors;
} split_rel_ctx_t;

static DWORD WINAPI split_release_worker(void *arg)
{
    split_rel_ctx_t *c = (split_rel_ctx_t *)arg;
    WaitForSingleObject(c->go_ev, 10000);
    if (!VirtualFree(c->base, 0, MEM_RELEASE))
        InterlockedIncrement(&c->errors);
    return 0;
}

typedef struct {
    BYTE *u1;
    volatile LONG go;
    volatile LONG rel_done;
    volatile LONG claimed;
    volatile LONG errors;
} multiunit_alloc_ctx_t;

static DWORD WINAPI multiunit_alloc_worker(void *arg)
{
    multiunit_alloc_ctx_t *c = (multiunit_alloc_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->go, 0, 0)) {}
    BYTE *got = NULL;
    for (int tries = 0; tries < 20000 && !got; tries++) {
        got = (BYTE *)VirtualAlloc(c->u1, 32u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!got && InterlockedCompareExchange(&c->rel_done, 0, 0)) {
            /* One final attempt after partial release finishes */
            got = (BYTE *)VirtualAlloc(c->u1, 32u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            break;
        }
    }
    if (got) {
        if (got != c->u1 || !all_zero(got, 32u << 10)) {
            InterlockedIncrement(&c->errors);
        } else {
            memset(got, 0x42, 32u << 10);
            /* Wait until main's partial release is completely finished; live alloc must survive un-clobbered */
            while (!InterlockedCompareExchange(&c->rel_done, 0, 0)) {}
            for (SIZE_T i = 0; i < (32u << 10); i += PG) {
                if (got[i] != 0x42 || got[i + PG - 1] != 0x42) {
                    InterlockedIncrement(&c->errors);
                    break;
                }
            }
        }
        InterlockedExchange(&c->claimed, 1);
        if (!VirtualFree(got, 0, MEM_RELEASE))
            InterlockedIncrement(&c->errors);
    }
    return 0;
}

typedef struct {
    BYTE *tail;
    volatile LONG go;
    volatile LONG rel_done;
    volatile LONG freed;
    volatile LONG errors;
} multiunit_tail_ctx_t;

static DWORD WINAPI multiunit_tail_worker(void *arg)
{
    multiunit_tail_ctx_t *c = (multiunit_tail_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->go, 0, 0)) {}
    BOOL ok = FALSE;
    for (int tries = 0; tries < 20000 && !ok; tries++) {
        ok = VirtualFree(c->tail, 0, MEM_RELEASE);
        if (!ok && InterlockedCompareExchange(&c->rel_done, 0, 0)) {
            ok = VirtualFree(c->tail, 0, MEM_RELEASE);
            break;
        }
    }
    if (ok) InterlockedExchange(&c->freed, 1);
    else InterlockedIncrement(&c->errors);
    return 0;
}

static void test_concurrent_decommit_and_split_release(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "concurrent CreateEvent");
    if (!ev) return;

    worker_ctx_t ctx[3];
    HANDLE th[3];
    for (int i = 0; i < 3; i++) {
        ctx[i].id = i;
        ctx[i].start_ev = ev;
        ctx[i].errors = 0;
        th[i] = CreateThread(NULL, 0, decommit_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "concurrent CreateThread %d", i);
    }
    SetEvent(ev);

    /* Concurrent VirtualQuery while workers churn <64 KiB MEM_DECOMMIT */
    BYTE *probe = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(probe != NULL, "concurrent probe alloc");
    if (probe) {
        for (int i = 0; i < 2000; i++) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery(probe, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.State != MEM_COMMIT) {
                CHECK(0, "concurrent VirtualQuery failed at %d", i);
                break;
            }
        }
        VirtualFree(probe, 0, MEM_RELEASE);
    }

    for (int i = 0; i < 3; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "worker %d join", i);
            CloseHandle(th[i]);
            CHECK(ctx[i].errors == 0, "worker %d errors=%ld", i, (long)ctx[i].errors);
        }
    }
    CloseHandle(ev);

    /* Concurrent release of two allocations sharing the same 64 KiB pool unit (tests vm_busy unit-give guard) */
    if (pNtFreeVirtualMemory) {
        for (int iter = 0; iter < 64; iter++) {
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(p != NULL, "split unit alloc %d", iter);
            if (!p) break;
            memset(p, 0xAB, 64u << 10);
            /* Split into two independent allocations [p, p+16K) and [p+32K, p+64K) inside one 64K unit */
            PVOID mb = p + (16u << 10);
            SIZE_T ms = 16u << 10;
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &mb, &ms, MEM_RELEASE) == 0, "split middle %d", iter);

            HANDLE go = CreateEventW(NULL, TRUE, FALSE, NULL);
            split_rel_ctx_t sc = { p + (32u << 10), 32u << 10, go, 0 };
            HANDLE wt = CreateThread(NULL, 0, split_release_worker, &sc, 0, NULL);
            SetEvent(go);
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "split head release %d", iter);
            if (wt) {
                WaitForSingleObject(wt, 10000);
                CloseHandle(wt);
            }
            CloseHandle(go);
            CHECK(sc.errors == 0, "split tail release error %d", iter);
        }

        /* R1 Finding 1: Multi-unit partial MEM_RELEASE [U0+16K, U1+32K) of a 128 KiB dirty allocation
         * racing with (a) VirtualAlloc(U1, 32K, MEM_RESERVE|MEM_COMMIT) and (b) VirtualFree(U1+32K, MEM_RELEASE). */
        for (int iter = 0; iter < 64; iter++) {
            /* (a) Race with VirtualAlloc(U1, 32K) — must never return dirty 0xD7 or get clobbered by U1 remap */
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 128u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(p != NULL, "multiunit (a) alloc %d", iter);
            if (!p) break;
            memset(p, 0xD7, 128u << 10);
            multiunit_alloc_ctx_t ac = { p + (64u << 10), 0, 0, 0, 0 };
            HANDLE wt = CreateThread(NULL, 0, multiunit_alloc_worker, &ac, 0, NULL);
            CHECK(wt != NULL, "multiunit (a) thread %d", iter);
            InterlockedExchange(&ac.go, 1);
            PVOID rb = p + (16u << 10);
            SIZE_T rs = (48u << 10) + (32u << 10);
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &rb, &rs, MEM_RELEASE) == 0,
                  "multiunit (a) partial release %d", iter);
            InterlockedExchange(&ac.rel_done, 1);
            if (wt) {
                WaitForSingleObject(wt, 10000);
                CloseHandle(wt);
            }
            CHECK(ac.errors == 0, "multiunit (a) race errors=%ld iter=%d", (long)ac.errors, iter);
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "multiunit (a) head release %d", iter);
            CHECK(VirtualFree(p + (96u << 10), 0, MEM_RELEASE), "multiunit (a) tail release %d", iter);

            /* (b) Race with VirtualFree(U1+32K, 0, MEM_RELEASE) on re-anchored tail — must never vm_give dirty U1 or double-give */
            BYTE *q = (BYTE *)VirtualAlloc(NULL, 128u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(q != NULL, "multiunit (b) alloc %d", iter);
            if (!q) break;
            memset(q, 0xD8, 128u << 10);
            multiunit_tail_ctx_t tc = { q + (96u << 10), 0, 0, 0, 0 };
            HANDLE wt2 = CreateThread(NULL, 0, multiunit_tail_worker, &tc, 0, NULL);
            CHECK(wt2 != NULL, "multiunit (b) thread %d", iter);
            InterlockedExchange(&tc.go, 1);
            PVOID qb = q + (16u << 10);
            SIZE_T qs = (48u << 10) + (32u << 10);
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &qb, &qs, MEM_RELEASE) == 0,
                  "multiunit (b) partial release %d", iter);
            InterlockedExchange(&tc.rel_done, 1);
            if (wt2) {
                WaitForSingleObject(wt2, 10000);
                CloseHandle(wt2);
            }
            CHECK(tc.errors == 0 && tc.freed == 1, "multiunit (b) tail errors=%ld freed=%ld iter=%d",
                  (long)tc.errors, (long)tc.freed, iter);
            CHECK(VirtualFree(q, 0, MEM_RELEASE), "multiunit (b) head release %d", iter);

            /* Fresh 64 KiB allocations after concurrent U1 release must be 100% zero-filled with zero pool errors */
            BYTE *f1 = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            BYTE *f2 = (BYTE *)VirtualAlloc(NULL, 64u << 10, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(f1 != NULL && all_zero(f1, 64u << 10), "multiunit (b) fresh f1 zero %d", iter);
            CHECK(f2 != NULL && all_zero(f2, 64u << 10), "multiunit (b) fresh f2 zero %d", iter);
            if (f1) CHECK(VirtualFree(f1, 0, MEM_RELEASE), "multiunit (b) f1 release %d", iter);
            if (f2) CHECK(VirtualFree(f2, 0, MEM_RELEASE), "multiunit (b) f2 release %d", iter);
        }
    }
}

/* 5. VirtualLock + PAGE_NOACCESS + MEM_DECOMMIT zero-fill (must run LAST: tt_vm_any_locked is sticky) */
static void test_locked_noaccess_decommit(void)
{
    const SIZE_T sz = 64u << 10;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "mlock alloc");
    if (!p) return;
    memset(p, 0x6E, sz);
    /* Lock page 0 (sets tt_vm_any_locked=true); ignore failure if RLIMIT_MEMLOCK is 0 */
    BOOL locked = VirtualLock(p, PG);
    DWORD old = 0;
    CHECK(VirtualProtect(p, 2 * PG, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "mlock noacc");
    CHECK(VirtualFree(p, 2 * PG, MEM_DECOMMIT), "mlock decommit");
    CHECK(VirtualAlloc(p, 2 * PG, MEM_COMMIT, PAGE_READWRITE) == p, "mlock recommit");
    CHECK(all_zero(p, 2 * PG), "mlock+noacc recommit not zero-filled (locked=%d)", (int)locked);
    CHECK(VirtualFree(p, 0, MEM_RELEASE), "mlock release");
}

/* 6. Sub-mode "remapfail" (TITANIA_VM_TEST=remapfail): tests mprotect-before-madvise fallback */
static void test_remapfail_fallback(void)
{
    const SIZE_T sz = 64u << 10;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "remapfail alloc");
    if (p) {
        memset(p, 0xF1, sz);
        if (pNtFreeVirtualMemory) {
            /* Partial release hits vm_release_subrange_locked slow loop fallback */
            PVOID pb = p + PG;
            SIZE_T ps = PG;
            CHECK(pNtFreeVirtualMemory(GetCurrentProcess(), &pb, &ps, MEM_RELEASE) == 0, "remapfail partial release");
            CHECK(expect_read_av(p + PG), "remapfail partial released page did not AV");
            CHECK(VirtualFree(p + 2 * PG, 0, MEM_RELEASE), "remapfail tail release");
        }
        CHECK(VirtualFree(p, 0, MEM_RELEASE), "remapfail head release");
    }

    /* Fresh allocation after remapfail release must be zero-filled */
    BYTE *p2 = (BYTE *)VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p2 != NULL && all_zero(p2, sz), "remapfail fresh alloc zero-filled");
    if (p2) CHECK(VirtualFree(p2, 0, MEM_RELEASE), "remapfail p2 release");

    /* Section view unmap exercises vm_unmap_locked fallback */
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)sz, NULL);
    CHECK(sec != NULL, "remapfail CreateFileMapping");
    if (sec) {
        BYTE *v = (BYTE *)MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v != NULL, "remapfail MapViewOfFile");
        if (v) {
            memset(v, 0xD2, sz);
            CHECK(UnmapViewOfFile(v), "remapfail UnmapViewOfFile");
        }
        CloseHandle(sec);
    }
}

int main(int argc, char **argv)
{
    pNtFreeVirtualMemory = (NtFreeVirtualMemory_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtFreeVirtualMemory");
    pVirtualAlloc2 = (VirtualAlloc2_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "VirtualAlloc2");
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    if (argc > 1 && strcmp(argv[1], "remapfail") == 0) {
        test_remapfail_fallback();
    } else {
#ifdef _WIN64
        test_xmm_preserved();
#endif
        test_repeated_noop_decommit();
        test_prot_none_decommit();
        test_placeholder_and_partial_release();
        test_concurrent_decommit_and_split_release();
        test_locked_noaccess_decommit();
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fails) {
        printf("TEST_NW_VM_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_NW_VM_1440 OK\n");
    return 0;
}
