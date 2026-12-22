/*
 * Regression test for 4 KiB..16 KiB LFH per-thread cache & batch refill/flush:
 * - Batch alloc/free + HEAP_ZERO_MEMORY parity across 4 KiB / 8 KiB / 16 KiB
 * - Cross-thread producer-consumer 4..16 KiB free + thread-exit flush
 * - HeapReAlloc (in-place + cross-class move) & HeapSize
 * - HeapValidate, double-free rejection, HeapWalk & HeapCompact with cached 4 KiB slots
 * - HeapLock/HeapUnlock + HEAP_NO_SERIALIZE concurrency
 * - Private heap LFH activation + HeapDestroy isolation from process-heap tcache
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int is_all_zero(const BYTE *p, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++)
        if (p[i] != 0) return 0;
    return 1;
}

static void test_batch_and_zero(HANDLE ph)
{
    static const SIZE_T sizes[] = { 3000, 4096, 8192, 16384 };
    for (int s = 0; s < 4; s++) {
        SIZE_T sz = sizes[s];
        BYTE *ptrs[32];
        /* Pass 1: dirty all 32 blocks (forces batch refill on alloc and half-flush on free). */
        for (int i = 0; i < 32; i++) {
            ptrs[i] = (BYTE *)HeapAlloc(ph, 0, sz);
            CHECK(ptrs[i] != NULL, "alloc sz=%lu i=%d", (unsigned long)sz, i);
            if (!ptrs[i]) continue;
            CHECK(HeapSize(ph, 0, ptrs[i]) == sz, "HeapSize sz=%lu got=%lu",
                  (unsigned long)sz, (unsigned long)HeapSize(ph, 0, ptrs[i]));
            memset(ptrs[i], (BYTE)(0xA5 ^ i), sz);
        }
        for (int i = 0; i < 32; i++) {
            if (ptrs[i]) CHECK(HeapFree(ph, 0, ptrs[i]), "free sz=%lu i=%d", (unsigned long)sz, i);
        }
        /* Pass 2: HEAP_ZERO_MEMORY must zero recycled tcache & slab blocks completely. */
        for (int i = 0; i < 32; i++) {
            ptrs[i] = (BYTE *)HeapAlloc(ph, HEAP_ZERO_MEMORY, sz);
            CHECK(ptrs[i] != NULL, "zalloc sz=%lu i=%d", (unsigned long)sz, i);
            if (!ptrs[i]) continue;
            CHECK(is_all_zero(ptrs[i], sz), "zalloc not zero sz=%lu i=%d", (unsigned long)sz, i);
            ptrs[i][0] = 0x5A;
            ptrs[i][sz - 1] = 0x5A;
        }
        for (int i = 0; i < 32; i++) {
            if (ptrs[i]) CHECK(HeapFree(ph, 0, ptrs[i]), "zfree sz=%lu i=%d", (unsigned long)sz, i);
        }
    }
}

#define PC_PAIRS 4
#define PC_ITEMS 64
#define PC_ROUNDS 20

typedef struct {
    HANDLE ph;
    int id;
    void * volatile slots[PC_ITEMS];
    SIZE_T sizes[PC_ITEMS];
    HANDLE ready_ev;
    HANDLE done_ev;
    volatile LONG bad;
} pc_ctx_t;

static DWORD WINAPI pc_producer(LPVOID arg)
{
    pc_ctx_t *c = (pc_ctx_t *)arg;
    static const SIZE_T szs[3] = { 4096, 8192, 16384 };
    for (int r = 0; r < PC_ROUNDS; r++) {
        for (int i = 0; i < PC_ITEMS; i++) {
            SIZE_T sz = szs[(r + i + c->id) % 3];
            BYTE *p = (BYTE *)HeapAlloc(c->ph, 0, sz);
            if (!p || HeapSize(c->ph, 0, p) != sz) {
                InterlockedIncrement(&c->bad);
                c->slots[i] = NULL;
                continue;
            }
            BYTE tag = (BYTE)((c->id * 31 + r * 7 + i) & 0xFF);
            p[0] = tag;
            p[sz / 2] = (BYTE)(tag ^ 0x55);
            p[sz - 1] = (BYTE)(tag ^ 0xAA);
            c->sizes[i] = sz;
            c->slots[i] = p;
        }
        SetEvent(c->ready_ev);
        WaitForSingleObject(c->done_ev, INFINITE);
    }
    return 0;
}

static DWORD WINAPI pc_consumer(LPVOID arg)
{
    pc_ctx_t *c = (pc_ctx_t *)arg;
    for (int r = 0; r < PC_ROUNDS; r++) {
        WaitForSingleObject(c->ready_ev, INFINITE);
        for (int i = 0; i < PC_ITEMS; i++) {
            BYTE *p = (BYTE *)c->slots[i];
            if (!p) continue;
            SIZE_T sz = c->sizes[i];
            BYTE tag = (BYTE)((c->id * 31 + r * 7 + i) & 0xFF);
            if (p[0] != tag || p[sz / 2] != (BYTE)(tag ^ 0x55) || p[sz - 1] != (BYTE)(tag ^ 0xAA))
                InterlockedIncrement(&c->bad);
            if (!HeapFree(c->ph, 0, p))
                InterlockedIncrement(&c->bad);
            c->slots[i] = NULL;
        }
        SetEvent(c->done_ev);
    }
    /* Consumer exits with cached 4..16 KiB slots in lfh_tc_p -> exercises lfh_tc_thread_end flush. */
    return 0;
}

static void test_cross_thread_free(HANDLE ph)
{
    pc_ctx_t ctx[PC_PAIRS];
    HANDLE th[PC_PAIRS * 2];
    memset(ctx, 0, sizeof(ctx));
    for (int i = 0; i < PC_PAIRS; i++) {
        ctx[i].ph = ph;
        ctx[i].id = i;
        ctx[i].ready_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        ctx[i].done_ev  = CreateEventA(NULL, FALSE, FALSE, NULL);
        th[i * 2]     = CreateThread(NULL, 0, pc_producer, &ctx[i], 0, NULL);
        th[i * 2 + 1] = CreateThread(NULL, 0, pc_consumer, &ctx[i], 0, NULL);
    }
    WaitForMultipleObjects(PC_PAIRS * 2, th, TRUE, INFINITE);
    for (int i = 0; i < PC_PAIRS; i++) {
        CHECK(ctx[i].bad == 0, "pc pair %d bad=%ld", i, (long)ctx[i].bad);
        CloseHandle(th[i * 2]);
        CloseHandle(th[i * 2 + 1]);
        CloseHandle(ctx[i].ready_ev);
        CloseHandle(ctx[i].done_ev);
    }
    CHECK(HeapValidate(ph, 0, NULL), "HeapValidate after cross-thread free");
}

static void test_realloc_4k(HANDLE ph)
{
    BYTE *p = (BYTE *)HeapAlloc(ph, 0, 3900);
    CHECK(p != NULL, "realloc initial 3900");
    if (!p) return;
    for (int i = 0; i < 3900; i++) p[i] = (BYTE)(i & 0xFF);

    /* Same-class in-place grow 3900 -> 4096 (class cap 4096). */
    BYTE *q = (BYTE *)HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY | HEAP_ZERO_MEMORY, p, 4096);
    CHECK(q == p, "in-place 3900->4096");
    if (q) {
        p = q;
        CHECK(HeapSize(ph, 0, p) == 4096, "HeapSize after 3900->4096");
        CHECK(is_all_zero(p + 3900, 196), "tail zero 3900->4096");
    }

    /* Cross-class in-place grow must fail and keep p intact. */
    CHECK(HeapReAlloc(ph, HEAP_REALLOC_IN_PLACE_ONLY, p, 8192) == NULL, "in-place 4096->8192 should fail");
    CHECK(HeapSize(ph, 0, p) == 4096 && p[3899] == (BYTE)(3899 & 0xFF), "p intact after failed in-place");

    /* Moving realloc 4096 -> 8192 -> 16384 -> 32768 -> 4096 -> 512. */
    static const SIZE_T seq[] = { 8192, 16384, 32768, 4096, 512 };
    SIZE_T prev = 4096;
    for (int s = 0; s < 5; s++) {
        SIZE_T nxt = seq[s];
        q = (BYTE *)HeapReAlloc(ph, HEAP_ZERO_MEMORY, p, nxt);
        CHECK(q != NULL, "realloc %lu->%lu", (unsigned long)prev, (unsigned long)nxt);
        if (!q) break;
        p = q;
        CHECK(HeapSize(ph, 0, p) == nxt, "HeapSize %lu", (unsigned long)nxt);
        SIZE_T keep = prev < nxt ? prev : nxt;
        if (keep > 3900) keep = 3900;
        for (SIZE_T i = 0; i < keep; i++) {
            if (p[i] != (BYTE)(i & 0xFF)) { CHECK(0, "data corrupt at %lu", (unsigned long)i); break; }
        }
        if (nxt > prev) CHECK(is_all_zero(p + prev, nxt - prev), "realloc zero tail %lu->%lu",
                              (unsigned long)prev, (unsigned long)nxt);
        prev = nxt;
    }
    CHECK(HeapFree(ph, 0, p), "free realloc block");
}

static void test_validate_walk_compact(HANDLE ph)
{
    void *live = HeapAlloc(ph, 0, 4096);
    void *cached[16];
    CHECK(live != NULL, "live 4k alloc");
    for (int i = 0; i < 16; i++) {
        cached[i] = HeapAlloc(ph, 0, 4096);
        CHECK(cached[i] != NULL && HeapValidate(ph, 0, cached[i]), "cached[%d] valid", i);
    }
    for (int i = 0; i < 16; i++) {
        CHECK(HeapFree(ph, 0, cached[i]), "free cached[%d]", i);
        CHECK(!HeapValidate(ph, 0, cached[i]), "cached[%d] invalid after free", i);
        SetLastError(0);
        CHECK(!HeapFree(ph, 0, cached[i]) && GetLastError() == ERROR_INVALID_PARAMETER,
              "double-free cached[%d] rejected", i);
    }

    /* HeapWalk: live must appear BUSY; none of cached[] may appear BUSY. */
    CHECK(HeapLock(ph), "HeapLock for walk");
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    int saw_live = 0, saw_cached_busy = 0;
    while (HeapWalk(ph, &e)) {
        if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) {
            if (e.lpData == live && e.cbData == 4096) saw_live = 1;
            for (int i = 0; i < 16; i++)
                if (e.lpData == cached[i]) saw_cached_busy++;
        }
    }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk ended with NO_MORE_ITEMS (got %lu)",
          (unsigned long)GetLastError());
    CHECK(HeapUnlock(ph), "HeapUnlock after walk");
    CHECK(saw_live == 1, "HeapWalk saw live 4k block");
    CHECK(saw_cached_busy == 0, "HeapWalk cached blocks not busy (%d)", saw_cached_busy);
    CHECK(HeapValidate(ph, 0, NULL), "HeapValidate(NULL) with cached 4k blocks");

    /* HeapCompact flushes calling thread's LFH tcache + exited threads' given lists cleanly. */
    (void)HeapCompact(ph, 0);
    CHECK(HeapValidate(ph, 0, NULL), "HeapValidate(NULL) after HeapCompact");
    CHECK(HeapValidate(ph, 0, live), "live block still valid after HeapCompact");
    CHECK(HeapFree(ph, 0, live), "free live 4k block");
}

typedef struct {
    HANDLE ph;
    HANDLE ready_ev;
    HANDLE go_ev;
    volatile LONG got_block;
} lock_ctx_t;

static DWORD WINAPI lock_waiter(LPVOID arg)
{
    lock_ctx_t *c = (lock_ctx_t *)arg;
    /* Prime this thread's 4K tcache before HeapLock so we verify HeapLock blocks even cached pops. */
    void *warm = HeapAlloc(c->ph, 0, 4096);
    if (warm) HeapFree(c->ph, 0, warm);
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, INFINITE);
    void *p = HeapAlloc(c->ph, 0, 4096);
    if (p) {
        InterlockedExchange(&c->got_block, 1);
        HeapFree(c->ph, 0, p);
    }
    return 0;
}

static void test_heaplock_and_private_destroy(HANDLE ph)
{
    /* Prime main thread's 4K tcache, then hold HeapLock while worker tries 4K alloc from its tcache. */
    void *prime = HeapAlloc(ph, 0, 4096);
    if (prime) HeapFree(ph, 0, prime);

    lock_ctx_t lc = { ph, CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, lock_waiter, &lc, 0, NULL);
    WaitForSingleObject(lc.ready_ev, INFINITE);
    CHECK(HeapLock(ph), "HeapLock");
    SetEvent(lc.go_ev);
    Sleep(20);
    CHECK(InterlockedCompareExchange(&lc.got_block, 0, 0) == 0, "worker blocked during HeapLock");
    /* Holder can still HEAP_NO_SERIALIZE alloc/free 4KB without deadlock. */
    void *ns = HeapAlloc(ph, HEAP_NO_SERIALIZE, 4096);
    CHECK(ns != NULL && HeapFree(ph, HEAP_NO_SERIALIZE, ns), "HEAP_NO_SERIALIZE 4K under HeapLock");
    CHECK(HeapUnlock(ph), "HeapUnlock");
    WaitForSingleObject(th, INFINITE);
    CHECK(InterlockedCompareExchange(&lc.got_block, 0, 0) == 1, "worker completed after HeapUnlock");
    CloseHandle(th);
    CloseHandle(lc.ready_ev);
    CloseHandle(lc.go_ev);

    /* Private heap LFH activation + HeapDestroy must not disturb process heap 4KB tcache. */
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "HeapCreate private");
    if (priv) {
        void *ps[32];
        for (int i = 0; i < 32; i++) {
            ps[i] = HeapAlloc(priv, 0, 4096);
            CHECK(ps[i] != NULL, "priv 4k alloc %d", i);
            if (ps[i]) memset(ps[i], 0x33, 4096);
        }
        for (int i = 0; i < 16; i++)
            if (ps[i]) CHECK(HeapFree(priv, 0, ps[i]), "priv 4k free %d", i);
        CHECK(HeapDestroy(priv), "HeapDestroy private");
    }
    void *after = HeapAlloc(ph, 0, 4096);
    CHECK(after != NULL && HeapFree(ph, 0, after), "process heap 4K ok after private HeapDestroy");
    CHECK(HeapValidate(ph, 0, NULL), "HeapValidate(ph, NULL) after private HeapDestroy");
}

int main(void)
{
    HANDLE ph = GetProcessHeap();
    CHECK(ph != NULL, "GetProcessHeap");
    test_batch_and_zero(ph);
    test_cross_thread_free(ph);
    test_realloc_4k(ph);
    test_validate_walk_compact(ph);
    test_heaplock_and_private_destroy(ph);
    if (g_fail) {
        fprintf(stderr, "TEST_HEAP_4K_TCACHE_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_HEAP_4K_TCACHE_1440 OK\n");
    return 0;
}
