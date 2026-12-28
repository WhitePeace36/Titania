/*
 * Regression test for BDO LFH HeapWalk performance cursor + fault-safe locked LFH header reads:
 *   1. Process heap LFH HeapWalk accuracy, monotonicity, and performance (locked & unlocked).
 *   2. LFH cursor invalidation on mid-walk HeapFree, slab retirement, and slab reuse across classes,
 *      plus concurrent alloc/free while walking a private LFH heap under HeapLock.
 *   3. Fault-safe locked guest header reads: PAGE_NOACCESS and PAGE_GUARD on busy/free LFH slots
 *      and slab page 0 under HeapWalk + HeapValidate (no crash, no host mutex deadlock; verified
 *      from both calling thread and a second thread), plus VEH-recovered PAGE_READONLY HeapFree
 *      under HeapLock.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); g_fails++; } } while (0)

typedef struct {
    void *ptr;
    SIZE_T size;
    int alive;
    int seen;
} blk_t;

static int cmp_blk_ptr(const void *a, const void *b)
{
    uintptr_t pa = (uintptr_t)((const blk_t *)a)->ptr;
    uintptr_t pb = (uintptr_t)((const blk_t *)b)->ptr;
    return pa < pb ? -1 : (pa > pb ? 1 : 0);
}

static blk_t *find_blk(blk_t *arr, int n, void *p)
{
    int lo = 0, hi = n - 1;
    uintptr_t key = (uintptr_t)p;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        uintptr_t cur = (uintptr_t)arr[mid].ptr;
        if (cur == key) return &arr[mid];
        if (cur < key) lo = mid + 1; else hi = mid - 1;
    }
    return NULL;
}

/* ---- 1: Process heap LFH HeapWalk accuracy + benchmark ---- */
static void test_process_lfh_walk(void)
{
    enum { NBLKS = 12000 };
    static const SIZE_T sizes[] = { 32, 64, 128, 256, 416 };
    HANDLE ph = GetProcessHeap();
    blk_t *blks = (blk_t *)VirtualAlloc(NULL, NBLKS * sizeof(blk_t), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(blks != NULL);
    if (!blks) return;

    for (int i = 0; i < NBLKS; i++) {
        SIZE_T sz = sizes[i % (sizeof(sizes) / sizeof(sizes[0]))];
        void *p = HeapAlloc(ph, 0, sz);
        CHECK(p != NULL);
        blks[i].ptr = p;
        blks[i].size = sz;
        blks[i].alive = (p != NULL);
        blks[i].seen = 0;
    }
    /* Free 25% scattered so slabs have mixed busy/free slots */
    int expected_alive = 0;
    for (int i = 0; i < NBLKS; i++) {
        if ((i & 3) == 1 && blks[i].alive) {
            CHECK(HeapFree(ph, 0, blks[i].ptr));
            blks[i].alive = 0;
        }
        if (blks[i].alive) expected_alive++;
    }
    qsort(blks, NBLKS, sizeof(blk_t), cmp_blk_ptr);

    /* Walk under HeapLock (exact XIGNCODE3 pattern) — verify every block & monotonicity first */
    int mono_errs = 0, dup_errs = 0, free_as_busy_errs = 0, size_errs = 0;
    CHECK(HeapLock(ph));
    {
        PROCESS_HEAP_ENTRY e;
        memset(&e, 0, sizeof e);
        uintptr_t cur_reg_lo = 0, cur_reg_hi = 0, prev_lp = 0;
        int in_lfh_reg = 0;
        while (HeapWalk(ph, &e)) {
            if (e.wFlags & PROCESS_HEAP_REGION) {
                cur_reg_lo = (uintptr_t)e.Region.lpFirstBlock;
                cur_reg_hi = (uintptr_t)e.Region.lpLastBlock;
                prev_lp = 0;
                in_lfh_reg = (e.Region.dwCommittedSize == 65536 && e.Region.dwUnCommittedSize == 0);
            } else if (!(e.wFlags & PROCESS_HEAP_UNCOMMITTED_RANGE)) {
                if (in_lfh_reg) {
                    uintptr_t lp = (uintptr_t)e.lpData;
                    if (lp < cur_reg_lo || lp >= cur_reg_hi || (prev_lp && lp <= prev_lp)) mono_errs++;
                    prev_lp = lp;
                }
                blk_t *b = find_blk(blks, NBLKS, e.lpData);
                if (b && (e.wFlags & PROCESS_HEAP_ENTRY_BUSY)) {
                    if (!b->alive) free_as_busy_errs++;
                    if (b->seen) dup_errs++;
                    if (e.cbData != (DWORD)b->size) size_errs++;
                    b->seen++;
                }
            }
        }
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
    }
    /* Pure locked HeapWalk throughput benchmark (5 full walks, no binary-search overhead) */
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    int total_entries = 0;
    for (int pass = 0; pass < 5; pass++) {
        PROCESS_HEAP_ENTRY e;
        memset(&e, 0, sizeof e);
        while (HeapWalk(ph, &e)) total_entries++;
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
    }
    QueryPerformanceCounter(&t1);
    CHECK(HeapUnlock(ph));

    double elapsed_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    printf("HEAPWALK_LOCKED_5X: entries=%d elapsed_ms=%.2f\n", total_entries, elapsed_ms);
    fflush(stdout);

    int found_alive = 0;
    for (int i = 0; i < NBLKS; i++) {
        if (blks[i].alive && blks[i].seen == 1) found_alive++;
        blks[i].seen = 0;
    }
    CHECK(found_alive == expected_alive);
    CHECK(mono_errs == 0);
    CHECK(dup_errs == 0);
    CHECK(free_as_busy_errs == 0);
    CHECK(size_errs == 0);

    /* Unlocked HeapWalk (taken == XH_LOCK cursor path) */
    {
        PROCESS_HEAP_ENTRY e;
        memset(&e, 0, sizeof e);
        int unlocked_found = 0;
        while (HeapWalk(ph, &e)) {
            if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                blk_t *b = find_blk(blks, NBLKS, e.lpData);
                if (b && b->alive && !b->seen) { b->seen = 1; unlocked_found++; }
            }
        }
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(unlocked_found == expected_alive);
    }

    for (int i = 0; i < NBLKS; i++) {
        if (blks[i].alive) CHECK(HeapFree(ph, 0, blks[i].ptr));
    }
    VirtualFree(blks, 0, MEM_RELEASE);
}

/* ---- 2: Cursor invalidation on mid-walk free, slab retirement/reuse, and concurrent private walk ---- */
static volatile LONG g_conc_stop;
static DWORD WINAPI conc_priv_worker(void *arg)
{
    HANDLE h = (HANDLE)arg;
    void *slots[64];
    memset(slots, 0, sizeof slots);
    unsigned seed = 0x12345678u;
    while (!InterlockedCompareExchange(&g_conc_stop, 0, 0)) {
        seed = seed * 1664525u + 1013904223u;
        int i = (int)((seed >> 16) & 63);
        if (!slots[i]) {
            slots[i] = HeapAlloc(h, 0, 32 + ((seed >> 8) & 255));
        } else {
            HeapFree(h, 0, slots[i]);
            slots[i] = NULL;
        }
    }
    for (int i = 0; i < 64; i++) if (slots[i]) HeapFree(h, 0, slots[i]);
    return 0;
}

static void test_cursor_invalidation_and_concurrency(void)
{
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL);
    if (!priv) return;

    /* Trigger LFH activation (18+ same-size allocs) */
    void *warm[24];
    for (int i = 0; i < 24; i++) warm[i] = HeapAlloc(priv, 0, 4096);
    ULONG compat = 0;
    CHECK(HeapQueryInformation(priv, HeapCompatibilityInformation, &compat, sizeof compat, NULL) && compat == 2);

    /* Allocate 2+ slabs of 4096-byte LFH blocks (15 slots per 64 KiB slab) */
    enum { NS = 32 };
    void *big[NS];
    for (int i = 0; i < NS; i++) {
        big[i] = HeapAlloc(priv, 0, 4096);
        CHECK(big[i] != NULL);
    }
    /* Find a slab containing multiple blocks from big[] */
    uintptr_t target_slab = (uintptr_t)big[NS - 1] & ~(uintptr_t)0xFFFFu;
    int in_target = 0;
    for (int i = 0; i < NS; i++) {
        if (((uintptr_t)big[i] & ~(uintptr_t)0xFFFFu) == target_slab) in_target++;
    }
    CHECK(in_target >= 2);

    /* 2a: Walk to a slot inside target_slab, free that slot while slab stays alive, continue walk */
    PROCESS_HEAP_ENTRY e, saved;
    memset(&e, 0, sizeof e);
    int hit_target = 0;
    while (HeapWalk(priv, &e)) {
        if ((e.wFlags & PROCESS_HEAP_ENTRY_BUSY) &&
            (((uintptr_t)e.lpData & ~(uintptr_t)0xFFFFu) == target_slab)) {
            saved = e;
            hit_target = 1;
            break;
        }
    }
    CHECK(hit_target == 1);
    if (hit_target) {
        /* Free the exact slot we stopped on (keep other slots in target_slab alive) */
        for (int i = 0; i < NS; i++) {
            if (big[i] == saved.lpData) {
                CHECK(HeapFree(priv, 0, big[i]));
                big[i] = NULL;
                break;
            }
        }
        /* Next HeapWalk step from saved MUST still succeed */
        PROCESS_HEAP_ENTRY nxt = saved;
        CHECK(HeapWalk(priv, &nxt));
        /* Save a fresh cursor inside target_slab before retiring target_slab */
        if (((uintptr_t)nxt.lpData & ~(uintptr_t)0xFFFFu) == target_slab && !(nxt.wFlags & PROCESS_HEAP_REGION))
            saved = nxt;

        /* 2b: Free ALL remaining blocks in target_slab and compact so target_slab retires */
        for (int i = 0; i < NS; i++) {
            if (big[i] && (((uintptr_t)big[i] & ~(uintptr_t)0xFFFFu) == target_slab)) {
                CHECK(HeapFree(priv, 0, big[i]));
                big[i] = NULL;
            }
        }
        for (int i = 0; i < 24; i++) {
            if (warm[i] && (((uintptr_t)warm[i] & ~(uintptr_t)0xFFFFu) == target_slab)) {
                CHECK(HeapFree(priv, 0, warm[i]));
                warm[i] = NULL;
            }
        }
        HeapCompact(priv, 0);

        /* Continuing from retired slab cursor MUST fail cleanly (no UAF/crash) */
        SetLastError(0);
        PROCESS_HEAP_ENTRY stale = saved;
        BOOL ok = HeapWalk(priv, &stale);
        if (!ok) {
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        }

        /* Allocate different size class (64 B) to potentially reuse retired slab from reserve */
        void *smalls[128];
        for (int i = 0; i < 128; i++) {
            smalls[i] = HeapAlloc(priv, 0, 64);
            CHECK(smalls[i] != NULL);
        }
        /* Re-try stale 4096-byte entry: must not crash/hang */
        stale = saved;
        (void)HeapWalk(priv, &stale);

        /* Fresh walk from NULL must succeed cleanly and find all 128 small blocks */
        memset(&e, 0, sizeof e);
        int found_small = 0;
        while (HeapWalk(priv, &e)) {
            if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
                for (int i = 0; i < 128; i++) if (smalls[i] == e.lpData) { found_small++; break; }
            }
        }
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS);
        CHECK(found_small == 128);
        for (int i = 0; i < 128; i++) if (smalls[i]) CHECK(HeapFree(priv, 0, smalls[i]));
    }

    for (int i = 0; i < NS; i++) if (big[i]) CHECK(HeapFree(priv, 0, big[i]));
    for (int i = 0; i < 24; i++) if (warm[i]) CHECK(HeapFree(priv, 0, warm[i]));

    /* 2c: Concurrent worker mutating private LFH heap while main thread walks under HeapLock */
    InterlockedExchange(&g_conc_stop, 0);
    HANDLE th = CreateThread(NULL, 0, conc_priv_worker, priv, 0, NULL);
    CHECK(th != NULL);
    for (int r = 0; r < 10; r++) {
        CHECK(HeapLock(priv));
        memset(&e, 0, sizeof e);
        int cnt = 0;
        while (HeapWalk(priv, &e)) cnt++;
        CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && cnt > 0);
        CHECK(HeapUnlock(priv));
    }
    InterlockedExchange(&g_conc_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

    CHECK(HeapDestroy(priv));
}

/* ---- 3: Safety — PAGE_NOACCESS / PAGE_GUARD on LFH headers under HeapWalk, HeapValidate, HeapFree ---- */
static DWORD WINAPI lock_health_thread(void *arg)
{
    HANDLE h = (HANDLE)arg;
    if (!HeapLock(h)) return 1;
    void *p = HeapAlloc(h, 0, 512);
    if (!p) { HeapUnlock(h); return 2; }
    memset(p, 0x5A, 512);
    BOOL ok = HeapFree(h, 0, p);
    HeapUnlock(h);
    return ok ? 0 : 3;
}

static void check_heap_locks_healthy(HANDLE h)
{
    void *p = HeapAlloc(h, 0, 512);
    CHECK(p != NULL);
    if (p) CHECK(HeapFree(h, 0, p));
    HANDLE th = CreateThread(NULL, 0, lock_health_thread, h, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        DWORD wr = WaitForSingleObject(th, 3000);
        CHECK(wr == WAIT_OBJECT_0);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0);
        CloseHandle(th);
    }
}

static volatile void *g_veh_page;
static volatile LONG g_veh_hits;
static LONG WINAPI readonly_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && g_veh_page) {
        uintptr_t fa = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t pg = (uintptr_t)g_veh_page;
        if (fa >= pg && fa < pg + 4096) {
            DWORD old = 0;
            if (VirtualProtect((void *)pg, 4096, PAGE_READWRITE, &old)) {
                InterlockedIncrement(&g_veh_hits);
                /* Verify host locks were released before raising guest fault: alloc+free inside VEH! */
                void *tmp = HeapAlloc(GetProcessHeap(), 0, 64);
                if (tmp) HeapFree(GetProcessHeap(), 0, tmp);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_protected_lfh_headers(void)
{
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL);
    if (!priv) return;

    /* Activate LFH and populate 4+ pages inside a single 64 KiB 256-byte slab */
    enum { N = 80 };
    void *ptrs[N];
    for (int i = 0; i < N; i++) {
        ptrs[i] = HeapAlloc(priv, 0, 256);
        CHECK(ptrs[i] != NULL);
    }

    /* Pick a busy block on page >= 2 and a free block on a distinct page >= 3 of the same LFH slab */
    uintptr_t slab = (uintptr_t)ptrs[N - 1] & ~(uintptr_t)0xFFFFu;
    void *p_busy = NULL;
    void *p_free = NULL;
    uintptr_t pg_busy = 0, pg_free = 0;
    for (int i = 0; i < N; i++) {
        uintptr_t a = (uintptr_t)ptrs[i];
        if ((a & ~(uintptr_t)0xFFFFu) != slab) continue;
        uintptr_t pg = (a - 16) & ~(uintptr_t)0xFFFu;
        if (pg >= slab + 8192 && !p_busy) {
            p_busy = ptrs[i];
            pg_busy = pg;
        } else if (p_busy && pg >= slab + 12288 && pg != pg_busy && !p_free) {
            p_free = ptrs[i];
            pg_free = pg;
            ptrs[i] = NULL;
        }
    }
    CHECK(p_busy != NULL && p_free != NULL);
    if (p_busy && p_free) {
        /* Free p_free and compact so it sits directly in s->free_map (tested by lfh_check!) */
        CHECK(HeapFree(priv, 0, p_free));
        HeapCompact(priv, 0);

        DWORD prots[2] = { PAGE_NOACCESS, PAGE_READWRITE | PAGE_GUARD };
        for (int pi = 0; pi < 2; pi++) {
            DWORD old = 0;
            /* (a) Protect busy slot header page (re-arm PAGE_GUARD before each sub-check since it is one-shot) */
            CHECK(VirtualProtect((void *)pg_busy, 4096, prots[pi], &old));
            CHECK(HeapLock(priv));
            PROCESS_HEAP_ENTRY e;
            memset(&e, 0, sizeof e);
            int cnt = 0;
            while (HeapWalk(priv, &e)) cnt++;
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && cnt > 0);
            CHECK(HeapUnlock(priv));

            CHECK(VirtualProtect((void *)pg_busy, 4096, prots[pi], &old));
            memset(&e, 0, sizeof e);
            cnt = 0;
            while (HeapWalk(priv, &e)) cnt++;
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && cnt > 0);

            CHECK(VirtualProtect((void *)pg_busy, 4096, prots[pi], &old));
            CHECK(!HeapValidate(priv, 0, p_busy));
            CHECK(VirtualProtect((void *)pg_busy, 4096, prots[pi], &old));
            (void)HeapValidate(priv, 0, NULL);

            CHECK(VirtualProtect((void *)pg_busy, 4096, PAGE_READWRITE, &old));
            check_heap_locks_healthy(priv);

            /* (b) Protect free slot header page (hits lfh_check free_map walk!) */
            CHECK(VirtualProtect((void *)pg_free, 4096, prots[pi], &old));
            CHECK(!HeapValidate(priv, 0, NULL));

            CHECK(VirtualProtect((void *)pg_free, 4096, prots[pi], &old));
            CHECK(HeapLock(priv));
            memset(&e, 0, sizeof e);
            cnt = 0;
            while (HeapWalk(priv, &e)) cnt++;
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && cnt > 0);
            CHECK(HeapUnlock(priv));

            CHECK(VirtualProtect((void *)pg_free, 4096, PAGE_READWRITE, &old));
            check_heap_locks_healthy(priv);
        }
    }
    for (int i = 0; i < N; i++) if (ptrs[i]) CHECK(HeapFree(priv, 0, ptrs[i]));
    CHECK(HeapDestroy(priv));

    /* (c) PAGE_NOACCESS and PAGE_READONLY on slab page 0 (lfh_slab header itself) with non-empty tc->fresh[ci]
     *     (25 allocs leaves unused slots in tc->fresh[ci], exercising lfh_return_run_locked under HeapWalk!) */
    HANDLE priv2 = HeapCreate(0, 0, 0);
    CHECK(priv2 != NULL);
    if (priv2) {
        void *q[25];
        for (int i = 0; i < 25; i++) q[i] = HeapAlloc(priv2, 0, 256);
        uintptr_t slab0 = (uintptr_t)q[24] & ~(uintptr_t)0xFFFFu;
        DWORD old = 0;
        CHECK(VirtualProtect((void *)slab0, 4096, PAGE_NOACCESS, &old));
        CHECK(!HeapValidate(priv2, 0, NULL));
        PROCESS_HEAP_ENTRY e;
        memset(&e, 0, sizeof e);
        int safety_cap = 0;
        while (HeapWalk(priv2, &e) && ++safety_cap < 10000) {}
        CHECK(safety_cap < 10000);
        CHECK(VirtualProtect((void *)slab0, 4096, PAGE_READWRITE, &old));
        /* Re-populate tc->fresh[ci] and test PAGE_READONLY on slab page 0 */
        void *q2[9];
        for (int i = 0; i < 9; i++) q2[i] = HeapAlloc(priv2, 0, 256);
        uintptr_t slab0_ro = (uintptr_t)q2[8] & ~(uintptr_t)0xFFFFu;
        CHECK(VirtualProtect((void *)slab0_ro, 4096, PAGE_READONLY, &old));
        memset(&e, 0, sizeof e);
        safety_cap = 0;
        while (HeapWalk(priv2, &e) && ++safety_cap < 10000) {}
        CHECK(safety_cap < 10000);
        CHECK(VirtualProtect((void *)slab0_ro, 4096, PAGE_READWRITE, &old));
        check_heap_locks_healthy(priv2);
        for (int i = 0; i < 9; i++) if (q2[i]) CHECK(HeapFree(priv2, 0, q2[i]));
        for (int i = 0; i < 25; i++) if (q[i]) CHECK(HeapFree(priv2, 0, q[i]));
        CHECK(HeapDestroy(priv2));
    }

    /* (d) HeapFree under HeapLock on a PAGE_READONLY process-heap LFH block: must unlock before VEH! */
    HANDLE ph = GetProcessHeap();
    enum { M = 32 };
    void *ro_blks[M];
    for (int i = 0; i < M; i++) ro_blks[i] = HeapAlloc(ph, 0, 256);
    void *ro_p = NULL;
    uintptr_t ro_pg = 0;
    uintptr_t ro_slab = (uintptr_t)ro_blks[M - 1] & ~(uintptr_t)0xFFFFu;
    for (int i = 0; i < M; i++) {
        uintptr_t a = (uintptr_t)ro_blks[i];
        uintptr_t pg = (a - 16) & ~(uintptr_t)0xFFFu;
        if ((a & ~(uintptr_t)0xFFFFu) == ro_slab && pg >= ro_slab + 4096) {
            ro_p = ro_blks[i];
            ro_pg = pg;
            ro_blks[i] = NULL;
            break;
        }
    }
    if (ro_p) {
        PVOID vh = AddVectoredExceptionHandler(1, readonly_veh);
        g_veh_hits = 0;
        g_veh_page = (void *)ro_pg;
        DWORD old = 0;
        CHECK(VirtualProtect((void *)ro_pg, 4096, PAGE_READONLY, &old));
        CHECK(HeapLock(ph));
        CHECK(HeapFree(ph, 0, ro_p));
        CHECK(HeapUnlock(ph));
        CHECK(g_veh_hits >= 1);
        g_veh_page = NULL;
        if (vh) RemoveVectoredExceptionHandler(vh);
        check_heap_locks_healthy(ph);
    }
    for (int i = 0; i < M; i++) if (ro_blks[i]) CHECK(HeapFree(ph, 0, ro_blks[i]));
}

int main(void)
{
    test_process_lfh_walk();
    test_cursor_invalidation_and_concurrency();
    test_protected_lfh_headers();
    if (g_fails) {
        printf("TEST_BDO_LFH_WALK_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_BDO_LFH_WALK_1440 OK\n");
    return 0;
}
