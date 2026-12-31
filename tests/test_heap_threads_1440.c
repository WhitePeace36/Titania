/*
 * The heap with many threads. Speed is pinned by what load cannot change: the number of times calls had to take a lock
 * (kernel32!TitaniaHeapTest, TITANIA_TEST_HOOKS=1) and who gets a freed block next, never by a clock.
 * 1. a HeapCreate heap keeps its per-thread cache once it has slabs (SCALE-2): no lock for an allocation and a free, and
 *    HeapDestroy, blocks freed on another thread, more heaps than caches and the end of a thread stay right
 * 2. threads with hundreds of live small blocks do not meet at one lock per size (SCALE-1); a block nobody has had is
 *    zero, a write to a freed block breaks nothing, what threads freed goes back to the system
 *    The caches cost no memory to speak of: blocks freed in any order, many threads with a block of each size
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static LONGLONG (WINAPI *p_test)(HANDLE, int);
static LONGLONG small_locks(HANDLE h) { return p_test ? p_test(h, 0) : -1; }
static LONGLONG evictions(void) { return p_test ? p_test(GetProcessHeap(), 1) : -1; }   /* caches of private heaps given up for another heap's */
static LONGLONG looks(void) { return p_test ? p_test(GetProcessHeap(), 2) : -1; }       /* times a thread looked whether the heaps of its caches are still there */

/* runs fn(arg) on a thread of its own and waits for its end */
static void on_thread(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(t != NULL, "CreateThread");
    if (t) { CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0, "the thread ends"); CloseHandle(t); }
}

#define N 64
struct blocks { HANDLE heap; SIZE_T size; int n; BYTE *p[4096]; };
static DWORD WINAPI alloc_n(void *a)
{
    struct blocks *b = a;
    for (int i = 0; i < b->n; i++) b->p[i] = HeapAlloc(b->heap, 0, b->size);
    return 0;
}
static DWORD WINAPI free_n(void *a)
{
    struct blocks *b = a;
    for (int i = 0; i < b->n; i++) CHECK(HeapFree(b->heap, 0, b->p[i]), "free %d", i);
    return 0;
}
static int common(const struct blocks *a, const struct blocks *b)
{
    int n = 0;
    for (int i = 0; i < a->n; i++) for (int k = 0; k < b->n; k++) n += a->p[i] == b->p[k];
    return n;
}
/* a heap whose small blocks come from slabs: 18 allocations of one size turn them on */
static HANDLE slab_heap(SIZE_T size)
{
    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate");
    void *p[20];
    for (int i = 0; i < 20; i++) p[i] = HeapAlloc(h, 0, size);
    for (int i = 0; i < 20; i++) CHECK(p[i] && HeapFree(h, 0, p[i]), "warm up %d", i);
    return h;
}

/* ---- 1. private heaps */
static HANDLE g_step[2];
struct stale { HANDLE heap[2]; struct blocks b; };
static DWORD WINAPI stale_cache(void *a)
{
    struct stale *s = a;
    s->b.heap = s->heap[0];
    alloc_n(&s->b); free_n(&s->b);                       /* this thread's cache holds blocks of the first heap */
    SetEvent(g_step[0]);
    WaitForSingleObject(g_step[1], INFINITE);            /* which is destroyed, and another one made */
    s->b.heap = s->heap[1];
    alloc_n(&s->b);
    for (int i = 0; i < s->b.n; i++) memset(s->b.p[i], 0x77, s->b.size);
    return 0;
}
static DWORD WINAPI alloc_free_16(void *a)
{
    struct blocks b = { a, 4096, 16 };
    alloc_n(&b); free_n(&b);
    return 0;
}
static int regions(HANDLE h)
{
    PROCESS_HEAP_ENTRY e = { 0 };
    int n = 0;
    while (HeapWalk(h, &e)) n += (e.wFlags & PROCESS_HEAP_REGION) != 0;
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk ended after %d regions with error %lu", n, GetLastError());
    return n;
}
static void test_private(void)
{
    static struct blocks a, b;
    HANDLE h = slab_heap(64);
    LONGLONG before = small_locks(h);
    for (int i = 0; i < 1000; i++) {
        void *p = HeapAlloc(h, 0, 64);
        CHECK(p && HeapFree(h, 0, p), "pair %d", i);
    }
    LONGLONG took = small_locks(h) - before;
    CHECK(before >= 0 && took == 0, "1000 pairs on a private heap took %lld locks", took);

    /* what a thread frees stays with it: another thread's next blocks are others */
    a.heap = b.heap = h; a.size = b.size = 64; a.n = b.n = 8;
    alloc_n(&a); free_n(&a);
    on_thread(alloc_n, &b);
    CHECK(!common(&a, &b), "%d blocks went from one thread's cache to another", common(&a, &b));
    /* freed on a thread that did not allocate them, twice; the second free fails */
    on_thread(free_n, &b);
    for (int i = 0; i < b.n; i++) {
        SetLastError(0);
        CHECK(!HeapFree(h, 0, b.p[i]) && GetLastError() == ERROR_INVALID_PARAMETER, "freed twice %d", i);
    }
    CHECK(HeapValidate(h, 0, NULL), "the heap");

    /* threads that end give their blocks back: 100 of them need no more slabs than two would */
    for (int i = 0; i < 100; i++) on_thread(alloc_free_16, h);
    CHECK(regions(h) <= 2 + 2 * 3 + 1, "%d regions after 100 threads", regions(h));
    CHECK(HeapValidate(h, 0, NULL), "the heap after 100 threads");
    CHECK(HeapDestroy(h), "HeapDestroy");

    /* a heap destroyed while another thread has blocks of it in its cache */
    static struct stale s;
    g_step[0] = CreateEventW(NULL, FALSE, FALSE, NULL); g_step[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    s.b.size = 64; s.b.n = 16;
    s.heap[0] = slab_heap(64);
    HANDLE t = CreateThread(NULL, 0, stale_cache, &s, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE);
    CHECK(HeapDestroy(s.heap[0]), "HeapDestroy with a filled cache");
    a.heap = s.heap[1] = slab_heap(64); a.n = N;
    alloc_n(&a);
    for (int i = 0; i < a.n; i++) memset(a.p[i], 0x11, 64);
    SetEvent(g_step[1]);
    CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0, "the thread with the old cache");
    CloseHandle(t);
    CHECK(!common(&a, &s.b), "a block handed out twice");
    for (int i = 0; i < s.b.n; i++) CHECK(HeapValidate(a.heap, 0, s.b.p[i]), "block %d of the new heap", i);
    CHECK(HeapValidate(a.heap, 0, NULL), "the new heap");
    CHECK(HeapDestroy(a.heap), "HeapDestroy, new heap");

    /* one thread goes round more heaps than it has caches; destroys one in between */
    HANDLE hs[7];
    BYTE *held[7][8];
    for (int i = 0; i < 7; i++) hs[i] = slab_heap(48);
    for (int r = 0; r < 200; r++) {
        for (int i = 0; i < 7; i++) {
            for (int k = 0; k < 8; k++) {
                held[i][k] = HeapAlloc(hs[i], HEAP_ZERO_MEMORY, 48);
                if (!held[i][k] || held[i][k][0] || held[i][k][47]) { CHECK(0, "heap %d round %d", i, r); return; }
                memset(held[i][k], i + 1, 48);
            }
            if (r % 50 == 49) { CHECK(HeapDestroy(hs[i]), "destroy %d", i); hs[i] = slab_heap(48); }
            else for (int k = 0; k < 8; k++) CHECK(held[i][k][47] == i + 1 && HeapFree(hs[i], 0, held[i][k]), "free %d", i);
        }
    }
    for (int i = 0; i < 7; i++) CHECK(HeapValidate(hs[i], 0, NULL) && HeapDestroy(hs[i]), "heap %d at the end", i);
}

static int is_all(const BYTE *p, SIZE_T from, SIZE_T to, BYTE v)
{
    for (SIZE_T i = from; i < to; i++) if (p[i] != v) return 0;
    return 1;
}

/* ---- 2. many live blocks */
#define THREADS 8
#define ROUNDS 20
#define LIVE 2000
static volatile LONG g_bad;
static DWORD WINAPI churn(void *a)
{
    HANDLE h = GetProcessHeap();
    static BYTE *all[THREADS][LIVE];
    int me = (int)(INT_PTR)a;
    BYTE **v = all[me];
    for (int r = 0; r < ROUNDS; r++) {
        for (int i = 0; i < LIVE; i++) {
            if (!(v[i] = HeapAlloc(h, 0, 48))) { InterlockedIncrement(&g_bad); return 0; }
            memset(v[i], me * 16 + r % 16, 48);
        }
        for (int i = 0; i < LIVE; i++) {
            for (int k = 0; k < 48; k += 47) if (v[i][k] != me * 16 + r % 16) InterlockedIncrement(&g_bad);
            if (!HeapFree(h, 0, v[i])) InterlockedIncrement(&g_bad);
        }
    }
    return 0;
}
static DWORD WINAPI rounds_then_256(void *a)   /* a: 256 blocks, freed at the end and still in this thread's cache */
{
    static struct blocks other;
    struct blocks *b = a;
    for (int r = 0; r < 10; r++) { alloc_n(b); free_n(b); }
    LONGLONG before = small_locks(b->heap);
    for (int r = 0; r < 100; r++) { alloc_n(b); free_n(b); }
    LONGLONG took = small_locks(b->heap) - before;
    CHECK(took <= 4 * 100, "100 rounds of 256 allocations and frees took %lld locks", took);
    other = *b;
    on_thread(alloc_n, &other);
    CHECK(!common(b, &other), "%d of 256 freed blocks went to another thread", common(b, &other));
    on_thread(free_n, &other);
    return 0;
}
static int busy(HANDLE h)
{
    PROCESS_HEAP_ENTRY e = { 0 };
    int n = 0;
    while (HeapWalk(h, &e)) n += (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) != 0;
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk ended after %d busy blocks with error %lu", n, GetLastError());
    return n;
}
static void test_many_live(void)
{
    static struct blocks b, big;
    HANDLE t[THREADS], ph = GetProcessHeap();
    b.heap = ph; b.size = 48; b.n = 256;
    on_thread(rounds_then_256, &b);

    LONGLONG before = small_locks(ph);
    for (int i = 0; i < THREADS; i++) t[i] = CreateThread(NULL, 0, churn, (void *)(INT_PTR)i, 0, NULL);
    CHECK(WaitForMultipleObjects(THREADS, t, TRUE, 30000) == WAIT_OBJECT_0, "the threads end");
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
    LONGLONG took = small_locks(ph) - before;
    CHECK(!g_bad, "%ld blocks lost or shared", g_bad);
    CHECK(took <= THREADS * ROUNDS * 20, "%d x %d x %d blocks took %lld locks", THREADS, ROUNDS, LIVE, took);
    CHECK(HeapValidate(ph, 0, NULL), "the process heap");

    /* the first blocks of a heap: few locks, and a block nobody has had is zero without HEAP_ZERO_MEMORY */
    HANDLE h = slab_heap(48);
    b.heap = h; b.size = 64; b.n = 4096;
    before = small_locks(h);
    alloc_n(&b);
    took = small_locks(h) - before;
    CHECK(took <= 256, "4096 first allocations took %lld locks", took);
    for (int i = 0; i < b.n; i++) {
        CHECK(b.p[i] != NULL, "block %d", i);
        for (int k = 0; b.p[i] && k < 64; k++) if (b.p[i][k]) { CHECK(0, "new block %d is not zero", i); break; }
    }
    /* what a thread kept back and did not use is still zero for the next one */
    struct blocks few = { h, 100, 3 }, rest = { h, 100, 200 };
    on_thread(alloc_n, &few);
    alloc_n(&rest);
    for (int i = 0; i < rest.n; i++) for (int k = 0; k < 100; k++) if (rest.p[i][k]) { CHECK(0, "a block the ended thread had reserved, %d, is not zero", i); break; }
    CHECK(busy(h) == b.n + few.n + rest.n, "HeapWalk finds %d blocks, not %d", busy(h), b.n + few.n + rest.n);
    free_n(&few); free_n(&rest);

    /* a program that writes to blocks it freed breaks neither the heap nor its next blocks */
    for (int i = 0; i < b.n; i++) { HeapFree(h, 0, b.p[i]); memset(b.p[i], 0x55, 16); }
    struct blocks c = b;
    alloc_n(&c);
    for (int i = 1; i < c.n; i++) if (!c.p[i] || c.p[i] == c.p[i - 1]) { CHECK(0, "block %d after writes to freed ones", i); break; }
    for (int i = 0; i < c.n; i++) for (int k = 0; k < 16; k++) ((int *)c.p[i])[k] = i;
    for (int i = 0; i < c.n; i++) for (int k = 0; k < 16; k++) if (((int *)c.p[i])[k] != i) { CHECK(0, "block %d is handed out twice", i); break; }
    CHECK(HeapValidate(h, 0, NULL), "the heap after writes to freed blocks");
    free_n(&c);

    /* freed on another thread, and gone: the slabs go back but what a cache and the magazines hold */
    big.heap = h; big.size = 4000; big.n = 4096;
    alloc_n(&big);
    int many = regions(h);
    on_thread(free_n, &big);
    CHECK(many > 250 && regions(h) < 60, "%d regions with 16 MB, %d without", many, regions(h));
    HeapCompact(h, 0);
    CHECK(regions(h) <= 1 + 6, "%d regions after HeapCompact", regions(h));
    CHECK(busy(h) == 0, "%d blocks left", busy(h));
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap at the end");
}

static DWORD WINAPI destroy_4(void *a)
{
    for (int i = 0; i < 4; i++) CHECK(HeapDestroy(((HANDLE *)a)[i]), "HeapDestroy on another thread");
    return 0;
}
/* the cache of a heap stays when another heap of the thread goes, and when it uses more heaps than it has caches for */
static void test_many_heaps(void)
{
    HANDLE a = slab_heap(64), b = slab_heap(64), c = slab_heap(64);
    LONGLONG before = small_locks(a) + small_locks(c);
    CHECK(HeapDestroy(b), "HeapDestroy");
    for (int i = 0; i < 10; i++) {
        HeapFree(a, 0, HeapAlloc(a, 0, 64));
        HeapFree(c, 0, HeapAlloc(c, 0, 64));
    }
    CHECK(small_locks(a) + small_locks(c) == before, "a heap destroyed, and the caches of two others took %lld locks", small_locks(a) + small_locks(c) - before);
    struct blocks x = { a, 16000, 9 };
    alloc_n(&x); free_n(&x);
    b = slab_heap(64);
    HeapFree(c, 0, HeapAlloc(c, 0, 64));
    HeapDestroy(b);
    HeapFree(a, 0, HeapAlloc(a, 0, 64));
    HeapCompact(a, 0);
    CHECK(regions(a) <= 3, "%d regions after HeapCompact: a cache nobody finds", regions(a));
    HeapDestroy(a); HeapDestroy(c);

    HANDLE h[100];
    for (int i = 0; i < 100; i++) h[i] = slab_heap(64);
    before = evictions();
    LONGLONG looked = looks();
    for (int r = 0; r < 50; r++) for (int i = 0; i < 100; i++) HeapFree(h[i], 0, HeapAlloc(h[i], 0, 64));
    CHECK(before >= 0 && evictions() - before <= 0, "5000 pairs on 100 heaps in turn: %lld caches given up", evictions() - before);
    CHECK(looked >= 0 && looks() - looked <= 10000 / 25, "5000 pairs on 100 heaps in turn: %lld looks for heaps that are gone", looks() - looked);

    /* one heap more than it has caches for: it gets one after 1024 calls, a pair is two */
    for (int i = 0; i < 4; i++) HeapFree(h[i], 0, HeapAlloc(h[i], 0, 64));
    for (int i = 0; i < 2000 && small_locks(h[3]) >= 0; i++) {   /* (until the four have theirs) */
        before = small_locks(h[0]) + small_locks(h[1]) + small_locks(h[2]) + small_locks(h[3]);
        for (int k = 0; k < 4; k++) HeapFree(h[k], 0, HeapAlloc(h[k], 0, 64));
        if (small_locks(h[0]) + small_locks(h[1]) + small_locks(h[2]) + small_locks(h[3]) == before) break;
        for (int k = 0; k < 4; k++) for (int n = 0; n < 600; n++) HeapFree(h[k], 0, HeapAlloc(h[k], 0, 64));
    }
    looked = looks();
    for (int r = 0; r < 1000; r++) {   /* (and not at each call of the fifth because two that have one take turns) */
        HeapFree(h[0], 0, HeapAlloc(h[0], 0, 64)); HeapFree(h[1], 0, HeapAlloc(h[1], 0, 64)); HeapFree(h[9], 0, HeapAlloc(h[9], 0, 64));
    }
    CHECK(looks() - looked <= 2000 / 25, "1000 pairs on a fifth heap between those of two others: %lld looks for heaps that are gone", looks() - looked);
    /* 5+ private heaps: per-thread dynamic overflow keeps all active heaps lock-free with 0 evictions */
    before = evictions();
    for (int i = 0; i < 600; i++) HeapFree(h[9], 0, HeapAlloc(h[9], 0, 64));
    CHECK(evictions() == before, "5th private heap evicted a cache (%lld evictions)", evictions() - before);
    LONGLONG locks5 = -(small_locks(h[0]) + small_locks(h[1]) + small_locks(h[2]) + small_locks(h[3]) + small_locks(h[9]));
    for (int r = 0; r < 64; r++) {
        HeapFree(h[0], 0, HeapAlloc(h[0], 0, 64));
        HeapFree(h[1], 0, HeapAlloc(h[1], 0, 64));
        HeapFree(h[2], 0, HeapAlloc(h[2], 0, 64));
        HeapFree(h[3], 0, HeapAlloc(h[3], 0, 64));
        HeapFree(h[9], 0, HeapAlloc(h[9], 0, 64));
    }
    locks5 += small_locks(h[0]) + small_locks(h[1]) + small_locks(h[2]) + small_locks(h[3]) + small_locks(h[9]);
    CHECK(locks5 == 0 && evictions() == before, "5 active private heaps took %lld locks, %lld evictions", locks5, evictions() - before);
    for (int i = 0; i < 100; i++) CHECK(HeapDestroy(h[i]), "HeapDestroy %d", i);

    /* the places of heaps that another thread destroyed are free */
    for (int i = 0; i < 4; i++) h[i] = slab_heap(64);
    for (int i = 0; i < 4; i++) HeapFree(h[i], 0, HeapAlloc(h[i], 0, 64));
    on_thread(destroy_4, h);
    before = evictions();
    for (int i = 0; i < 4; i++) h[i] = slab_heap(64);
    for (int k = 0; k < 4; k++) for (int n = 0; n < 100; n++) HeapFree(h[k], 0, HeapAlloc(h[k], 0, 64));
    LONGLONG locks = 0;
    for (int k = 0; k < 4; k++) locks -= small_locks(h[k]);
    for (int n = 0; n < 10; n++) for (int k = 0; k < 4; k++) HeapFree(h[k], 0, HeapAlloc(h[k], 0, 64));
    for (int k = 0; k < 4; k++) locks += small_locks(h[k]);
    CHECK(!locks && evictions() == before, "four heaps after four that another thread destroyed: %lld locks, %lld caches given up", locks, evictions() - before);
    for (int i = 0; i < 4; i++) CHECK(HeapDestroy(h[i]), "HeapDestroy %d", i);
}

static void shuffle(BYTE **p, int n)
{
    static unsigned r = 1;
    for (int i = n - 1; i > 0; i--) {
        r = r * 1664525 + 1013904223;
        int j = (int)(((ULONGLONG)r * (i + 1)) >> 32);
        BYTE *x = p[i]; p[i] = p[j]; p[j] = x;
    }
}
/* freed in random order: the slabs go back all the same */
static void test_free_in_disorder(void)
{
    static BYTE *p[400000];
    static const struct { int n; SIZE_T size; } t[] = { { 400000, 48 }, { 80000, 256 }, { 24000, 1000 }, { 6000, 4000 } };
    HANDLE h = slab_heap(48);
    int sum = 0;
    for (int k = 0; k < 4; k++) {
        int n = t[k].n;
        for (int i = 0; i < n; i++) p[i] = HeapAlloc(h, 0, t[k].size);
        shuffle(p, n);
        for (int i = 0; i < n; i++) HeapFree(h, 0, p[i]);
        int left = regions(h);
        CHECK(left - sum <= 40, "%d x %d bytes freed in random order: %d regions left", n, (int)t[k].size, left - sum);
        sum = left;
    }
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");

    /* 40 sizes, 30 slabs of each: the limit is one for all of them */
    h = slab_heap(48);
    for (int k = 1; k <= 40; k++) {
        int n = 30 * 65000 / (k * 100 + 16);
        for (int i = 0; i < n; i++) p[i] = HeapAlloc(h, 0, k * 100);
        shuffle(p, n);
        for (int i = 0; i < n; i++) HeapFree(h, 0, p[i]);
    }
    CHECK(regions(h) <= 60, "40 sizes one after the other: %d regions left", regions(h));
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}

/* threads that free a part of the blocks and then have nothing to do keep little back when the others are freed */
#define WORKERS 4
static BYTE *g_block[1200000];
static HANDLE g_idle, g_go_on;
static DWORD WINAPI free_a_part(void *a)
{
    int me = (int)(INT_PTR)a, n = sizeof g_block / sizeof *g_block;
    for (int i = me; i < n; i += 16) HeapFree(GetProcessHeap(), 0, g_block[i]);
    ReleaseSemaphore(g_idle, 1, NULL);
    WaitForSingleObject(g_go_on, INFINITE);
    return 0;
}
static void test_idle_threads(void)
{
    static const SIZE_T size[] = { 32, 48, 64, 96, 128, 200 };
    HANDLE h = GetProcessHeap(), t[WORKERS];
    int n = sizeof g_block / sizeof *g_block, before = regions(h);
    g_idle = CreateSemaphoreA(NULL, 0, WORKERS, NULL); g_go_on = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < n; i++) g_block[i] = HeapAlloc(h, 0, size[i % 6]);
    int all = regions(h) - before;
    shuffle(g_block, n);
    for (int i = 0; i < WORKERS; i++) t[i] = CreateThread(NULL, 0, free_a_part, (void *)(INT_PTR)i, 0, NULL);
    for (int i = 0; i < WORKERS; i++) CHECK(WaitForSingleObject(g_idle, 30000) == WAIT_OBJECT_0, "worker %d", i);
    for (int i = 0; i < n; i++) if (i % 16 >= WORKERS) HeapFree(h, 0, g_block[i]);
    int left = regions(h) - before;
    CHECK(all > 1500 && left <= 72 * WORKERS + 40, "%d regions, after %d idle threads freed a part and this one the rest %d", all, WORKERS, left);
    SetEvent(g_go_on);
    for (int i = 0; i < WORKERS; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    CHECK(HeapValidate(h, 0, NULL), "the process heap");
}
/* most blocks of a size are gone and the slabs of the others lie there half empty: a thread is as fast as before */
static void test_thinned_out(void)
{
    static struct blocks b;
    HANDLE h = slab_heap(48);
    int n = 80000;
    for (int i = 0; i < n; i++) g_block[i] = HeapAlloc(h, 0, 48);
    for (int i = 0; i < n; i++) if (i % 8) HeapFree(h, 0, g_block[i]);
    b.heap = h; b.size = 48; b.n = 256;
    on_thread(rounds_then_256, &b);
    for (int i = 0; i < n; i += 8) HeapFree(h, 0, g_block[i]);
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}

/* the program clears part of a slab's list of free blocks (a stray write): some are lost, none is made up. The list is found
 * by its contents after every second block was freed; another layout has nothing to clear */
static void test_stray_write(int set)   /* set: 1 it writes ones there, and live blocks look free; 2 it clears all of the list */
{
    static struct blocks b, more;
    static BYTE *live[4096];
    int n = 0, lost = 0;
    HANDLE h = slab_heap(48);
    b.heap = more.heap = h; b.size = more.size = 48; b.n = 4096; more.n = 700;
    alloc_n(&b);
    unsigned first = 0xFFFF, last = 0;   /* where in a slab its blocks start */
    for (int i = 0; i < b.n; i++) { unsigned at = LOWORD(b.p[i]); if (at < first) first = at; if (at > last) last = at; }
    if (set == 2) for (int i = 0; i < 2000 && LOWORD(HeapAlloc(h, 0, 48)) != last; i++) {}   /* no other slab has room */
    BYTE *slab = (BYTE *)((ULONG_PTR)b.p[2000] & ~(ULONG_PTR)0xFFFF);
    for (int i = 0; i < b.n; i++) {
        memset(b.p[i], 0xFF, 48);
        ULONG_PTR off = (ULONG_PTR)b.p[i] - (ULONG_PTR)slab;
        if (off < 65536 && !(off / 64 & 1)) HeapFree(h, 0, b.p[i]); else live[n++] = b.p[i];
    }
    HeapCompact(h, 0);
    for (int i = 0; i + 16 <= 384 && !lost; i += 4)
        if (is_all(slab + i, 0, 16, 0x55) || is_all(slab + i, 0, 16, 0xAA)) {
            if (set < 2) memset(slab + i + 4, set ? 0xFF : 0, 8);
            else memset(slab + i, 0, (last - first) / 64 / 8 + 1);
            lost = 1;
        }
    alloc_n(&more);
    int bad = 0;
    for (int i = 0; i < more.n; i++) {
        if (!more.p[i] || LOWORD(more.p[i]) < first || LOWORD(more.p[i]) > last) bad++;
        else memset(more.p[i], 0x22, 48);
    }
    CHECK(!bad, "%d new blocks are not in a slab after a stray write", bad);
    bad = 0;
    for (int i = 0; i < n; i++) bad += !is_all(live[i], 0, 48, 0xFF);
    CHECK(!bad, "%d live blocks overwritten by new ones after a stray write of %s", bad, set == 1 ? "ones" : "zeros");
    HeapDestroy(h);
}

/* threads that have one block of each size */
static HANDLE g_ready, g_end;
static DWORD WINAPI one_of_each(void *h)
{
    BYTE *p[40];
    for (int i = 0; i < 40; i++) p[i] = HeapAlloc(h, 0, (i + 1) * 100);
    ReleaseSemaphore(g_ready, 1, NULL);
    WaitForSingleObject(g_end, INFINITE);
    for (int i = 0; i < 40; i++) if (!p[i] || !HeapFree(h, 0, p[i])) InterlockedIncrement(&g_bad);
    return 0;
}
static void test_many_threads(void)
{
    enum { COUNT = 200 };
    static HANDLE t[COUNT];
    HANDLE h = slab_heap(48);
    g_ready = CreateSemaphoreA(NULL, 0, COUNT, NULL); g_end = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < COUNT; i++) t[i] = CreateThread(NULL, 64 * 1024, one_of_each, h, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    for (int i = 0; i < COUNT; i++) CHECK(t[i] && WaitForSingleObject(g_ready, 30000) == WAIT_OBJECT_0, "thread %d", i);
    int need = COUNT * 100 * 40 * 41 / 2 / 65536;
    CHECK(regions(h) <= 2 * need, "%d threads with a block of 40 sizes: %d regions, the blocks fill %d", COUNT, regions(h), need);
    SetEvent(g_end);
    for (int i = 0; i < COUNT; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    CHECK(!g_bad && HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}

/* HeapLock and HeapWalk while another thread's cache goes back, and while another thread frees */
struct walk { struct blocks b; int mode; };
static DWORD WINAPI beside_walk(void *a)
{
    struct walk *w = a;
    alloc_n(&w->b);
    if (w->mode == 0) free_n(&w->b);   /* (what the cache does not hold goes back now, the rest when the thread ends) */
    SetEvent(g_step[0]);
    WaitForSingleObject(g_step[1], INFINITE);
    if (w->mode == 1) free_n(&w->b);
    return 0;
}
static void test_walk_beside(int mode)
{
    static struct walk w;
    HANDLE h = slab_heap(48);
    PROCESS_HEAP_ENTRY e = { 0 };
    int entries = 0, done = 0, at = mode ? 100 : 0;   /* the walk stands in the slab of this block then */
    w.b.heap = h; w.b.size = 16000; w.b.n = mode ? 200 : 4; w.mode = mode;   /* (three to a slab) */
    HANDLE t = CreateThread(NULL, 0, beside_walk, &w, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE);
    CHECK(HeapLock(h), "HeapLock");
    while (HeapWalk(h, &e)) {
        entries++;
        if (!done && !(e.wFlags & PROCESS_HEAP_REGION) && ((ULONG_PTR)w.b.p[at] ^ (ULONG_PTR)e.lpData) < 65536) {
            done = entries;
            SetEvent(g_step[1]);
            CHECK(WaitForSingleObject(t, 30000) == WAIT_OBJECT_0, "the thread beside HeapLock, mode %d", mode);
        }
    }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && done, "HeapWalk ended with error %lu after %d entries; the other thread ended at %d, mode %d", GetLastError(), entries, done, mode);
    CHECK(HeapUnlock(h), "HeapUnlock");
    CloseHandle(t);
    CHECK(regions(h) <= 1 + 3 + 2, "%d regions after HeapUnlock, mode %d", regions(h), mode);   /* (what this thread's cache and the class keep) */
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}
static DWORD WINAPI cached_pair(void *a)
{
    struct blocks *b = a;
    alloc_n(b); free_n(b);
    SetEvent(g_step[0]);
    WaitForSingleObject(g_step[1], INFINITE);
    alloc_n(b); free_n(b);
    SetEvent(g_step[0]);
    Sleep(INFINITE);
    return 0;
}
static void test_locked_and_terminated(void)
{
    /* HeapLock on the process heap holds up a thread that has blocks of it in its cache */
    static struct blocks b;
    b.heap = GetProcessHeap(); b.size = 48; b.n = 256;
    HANDLE t = CreateThread(NULL, 0, cached_pair, &b, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE);
    CHECK(HeapLock(b.heap), "HeapLock");
    SetEvent(g_step[1]);
    CHECK(WaitForSingleObject(g_step[0], 50) == WAIT_TIMEOUT, "HeapLock did not hold up another thread's HeapAlloc");
    CHECK(HeapUnlock(b.heap), "HeapUnlock");
    CHECK(WaitForSingleObject(g_step[0], 30000) == WAIT_OBJECT_0, "the thread after HeapUnlock");
    TerminateThread(t, 0); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(HeapValidate(b.heap, 0, NULL), "the process heap after TerminateThread");

    /* TerminateThread on one with a full cache */
    HANDLE h = slab_heap(48);
    b.heap = h;
    SetEvent(g_step[1]);
    t = CreateThread(NULL, 0, cached_pair, &b, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE); WaitForSingleObject(g_step[0], INFINITE);
    TerminateThread(t, 0); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    alloc_n(&b);
    for (int i = 0; i < b.n; i++) CHECK(b.p[i] && HeapValidate(h, 0, b.p[i]), "block %d after TerminateThread", i);
    free_n(&b);
    CHECK(HeapValidate(h, 0, NULL), "the heap after TerminateThread");

    /* a thread that ends with a run of blocks nobody used, in a slab that was in use before */
    struct blocks many = { h, 1000, 2000 }, two = { h, 500, 3 }, zero = { h, 500, 0 };
    alloc_n(&many);
    for (int i = 0; i < many.n; i++) memset(many.p[i], 0x55, 1000);
    free_n(&many);
    on_thread(alloc_n, &two);
    CHECK(HeapValidate(h, 0, NULL), "a run given back to a slab used before");
    for (; zero.n < 200; zero.n++) {
        zero.p[zero.n] = HeapAlloc(h, HEAP_ZERO_MEMORY, 500);
        for (int k = 0; k < 500; k++) if (zero.p[zero.n][k]) { CHECK(0, "HEAP_ZERO_MEMORY block %d from a slab used before", zero.n); break; }
    }
    free_n(&zero); free_n(&two);
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}

/* the word before a block that the program overwrites while HeapFree waits for a HeapLock: the block is none any more */
static DWORD WINAPI free_waiting(void *p)
{
    SetEvent(g_step[0]);
    WaitForSingleObject(g_step[1], INFINITE);
    SetLastError(0);
    return HeapFree(GetProcessHeap(), 0, p) ? 0 : GetLastError();
}
static void test_overwritten_while_waiting(void)
{
    HANDLE h = GetProcessHeap();
    SIZE_T *p = HeapAlloc(h, 0, 48), word = p[-1];
    DWORD err = 1;
    HANDLE t = CreateThread(NULL, 0, free_waiting, p, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE);
    HeapLock(h);
    SetEvent(g_step[1]);
    CHECK(WaitForSingleObject(t, 50) == WAIT_TIMEOUT, "HeapFree does not wait for HeapLock");
    p[-1] = 0x5A5A;
    HeapUnlock(h);
    WaitForSingleObject(t, INFINITE); GetExitCodeThread(t, &err); CloseHandle(t);
    CHECK(err == ERROR_INVALID_PARAMETER && p[-1] == 0x5A5A, "HeapFree of an overwritten block: %lu, the word is %#llx now", err, (unsigned long long)p[-1]);
    p[-1] = word;
    CHECK(HeapFree(h, 0, p) == (err != 0), "HeapFree of the repaired block");
}

/* HeapUnlock does not touch the heap once another thread can have the lock: that one destroys it. Slabs that emptied
 * during the HeapLock gave it much to do afterwards */
static HANDLE g_doomed;
static volatile LONG g_waits;
static DWORD WINAPI lock_and_destroy(void *a)
{
    (void)a;
    InterlockedIncrement(&g_waits);
    HeapLock(g_doomed);
    HeapUnlock(g_doomed);
    HeapDestroy(g_doomed);
    return 0;
}
static void test_unlock_then_destroy(void)
{
    static struct blocks b;
    for (int i = 0; i < 20; i++) {
        g_doomed = slab_heap(48);
        b.heap = g_doomed; b.size = 16000; b.n = 1500;
        alloc_n(&b);
        g_waits = 0;
        HeapLock(g_doomed);
        on_thread(free_n, &b);
        HANDLE t = CreateThread(NULL, 0, lock_and_destroy, NULL, 0, NULL);
        while (!g_waits) Sleep(1);
        Sleep(2);
        HeapUnlock(g_doomed);
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
    }
}

/* a thread that ended has given back what it kept: who waited for it can walk the heap, without HeapLock */
static DWORD WINAPI two_slabs(void *h)
{
    struct blocks b = { h, 16000, 4 };   /* (three to a slab; it keeps all four when they are free) */
    alloc_n(&b); free_n(&b);
    return 0;
}
static void test_join_then_walk(void)
{
    HANDLE h = slab_heap(48);
    int failed = g_fail;
    for (int i = 0; i < 100 && g_fail == failed; i++) {
        HANDLE t = CreateThread(NULL, 0, two_slabs, h, 0, NULL);
        while (t && WaitForSingleObject(t, 0) != WAIT_OBJECT_0) {}   /* (sees it at once: what the thread still does comes later) */
        int n = regions(h), later;
        CloseHandle(t);
        Sleep(2);
        CHECK(n == (later = regions(h)), "round %d: %d regions when the last thread has ended, %d a little later", i, n, later);
    }
    CHECK(HeapDestroy(h), "HeapDestroy");
}
/* what a game allocates and frees every frame: a megabyte of it does not go back to the system each time. However much it was,
 * no call has much to give back, and next to nothing stays */
static SIZE_T committed_kb(void)
{
    MEMORY_BASIC_INFORMATION m;
    SIZE_T n = 0;
    for (BYTE *a = NULL; VirtualQuery(a, &m, sizeof m); a = (BYTE *)m.BaseAddress + m.RegionSize) {
        if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE) n += m.RegionSize;
        if ((BYTE *)m.BaseAddress + m.RegionSize < a) break;
    }
    return n >> 10;
}
static DWORD faults(void)
{
    PROCESS_MEMORY_COUNTERS c = { sizeof c };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c), "GetProcessMemoryInfo");
    return c.PageFaultCount;
}
static void frames(HANDLE h, int size, int count, int rounds)   /* size 0: 1 to 2 KB */
{
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < count; i++) { g_block[i] = HeapAlloc(h, 0, size ? size : 1024 + i * 37 % 1024); memset(g_block[i], 1, 1024); }
        for (int i = 0; i < count; i++) HeapFree(h, 0, g_block[i * 5003 % count]);
    }
}
static SIZE_T memory(void)   /* pages in use */
{
    PROCESS_MEMORY_COUNTERS c = { sizeof c };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c), "GetProcessMemoryInfo");
    return c.PagefileUsage;
}
/* (after each call) the most that went back to the system at once */
static SIZE_T g_had, g_most;
static void look_back(void) { SIZE_T n = memory(); if (n < g_had && g_had - n > g_most) g_most = g_had - n; g_had = n; }
static int free_kb(void) { MEMORYSTATUSEX m = { sizeof m }; GlobalMemoryStatusEx(&m); return (int)(m.ullAvailVirtual >> 10); }
static void test_every_frame(void)
{
    enum { COUNT = 8192 };
    HANDLE h = GetProcessHeap();   /* (the only heap: what is kept grows with their number) */
    SIZE_T before = committed_kb();
    int room = free_kb();
    frames(h, 0, 512, 4);
    DWORD f = faults();
    frames(h, 0, 512, 8);
    f = faults() - f;
    CHECK(f <= 8 * 512 / 50, "8 rounds with 512 blocks of 1 to 2 KB took %lu page faults", f);
    frames(h, 2048, COUNT, 3);
    int one = (int)(committed_kb() - before);
    frames(h, 0, COUNT, 11);
    int ten = (int)(committed_kb() - before);
    for (int i = 0; i < COUNT; i++) memset(g_block[i] = HeapAlloc(h, 0, 1024 + i * 37 % 1024), 1, 1024);
    g_had = memory();
    for (int i = 0; i < COUNT; i++) { HeapFree(h, 0, g_block[i * 5003 % COUNT]); if (i % 8 == 7 || i >= COUNT - 1024) look_back(); }   /* (each call where the slabs empty, eight before that) */
    for (int k = 0; k < 2; k++) {   /* and later, when it does something else (bug: one call gave back all that was not used for a second) */
        Sleep(1100);
        for (int i = 0; i < 64; i++) { g_block[i] = HeapAlloc(h, 0, 16000); look_back(); }
        for (int i = 0; i < 64; i++) { HeapFree(h, 0, g_block[i]); look_back(); }
    }
    int kept = (int)(committed_kb() - before);
    room -= free_kb();
    /* (2624 KB when each heap had a reserve of 2 MB and threads kept less) */
    CHECK(one <= 2624 + 2048, "%d KB of memory are kept when all blocks of one size are freed", one);
    CHECK(ten <= 2624 + 3072 && kept <= 2624 + 3072, "%d KB of memory are kept when all blocks of ten sizes are freed, and later %d", ten, kept);
    CHECK(room <= 6144, "%d KB of address space are kept", room);
    CHECK(g_most <= 1 << 20, "one call gave %d KB back to the system", (int)(g_most >> 10));
    CHECK(HeapValidate(h, 0, NULL), "the heap");
}
/* the slabs that empty are kept for each heap (up to four), and go when they are in the way or their heap does */
static void test_reserve(void)
{
    enum { COUNT = 8192, HEAPS = 4, EACH = 24 * 31 };   /* 31 blocks of 2000 bytes fill a slab */
    static BYTE *slab[HEAPS][EACH];
    HANDLE of[HEAPS];
    int gone = 0;
    SIZE_T before = committed_kb();
    for (int i = 0; i < HEAPS; i++) of[i] = slab_heap(48);
    for (int r = 0; r < 3; r++) {
        for (int k = 0; k < HEAPS; k++) for (int i = 0; i < EACH; i++) slab[k][i] = HeapAlloc(of[k], 0, 2000);
        for (int k = 0; k < HEAPS; k++) for (int i = 0; i < EACH; i++) CHECK(HeapFree(of[k], 0, slab[k][i * 5003 % EACH]), "HeapFree");
    }
    for (int k = 0; k < HEAPS; k++) for (int i = 0; i < EACH; i++) {
        MEMORY_BASIC_INFORMATION m;
        slab[k][i] = (BYTE *)((ULONG_PTR)slab[k][i] & ~(ULONG_PTR)0xFFFF);
        for (int j = 0; j < i; j++) if (slab[k][j] == slab[k][i]) goto seen;
        gone += VirtualQuery(slab[k][i], &m, sizeof m) && m.State == MEM_FREE;
        seen:;
    }
    CHECK(!gone, "%d of the slabs that four heaps use every frame go back to the system", gone);
    for (int i = 0; i < HEAPS; i++) CHECK(HeapDestroy(of[i]), "HeapDestroy");
    int left = (int)(committed_kb() - before);
    CHECK(left <= 2048 + 1024, "%d KB are kept when the four heaps are gone", left);
    HeapCompact(GetProcessHeap(), 0);

    HANDLE h = slab_heap(48);
    before = committed_kb();
    frames(h, 0, COUNT, 3);
    HeapCompact(h, 0);
    int after = (int)(committed_kb() - before);
    CHECK(after <= 3072, "%d KB kept after HeapCompact", after);
    CHECK(HeapValidate(h, 0, NULL), "the heap");
    frames(h, 2048, COUNT, 1);
    if (sizeof(void *) == 4) {   /* the address space is full: what is kept goes before an allocation fails */
        static void *hold[8192];
        int n = 0, got = 0;
        for (SIZE_T size = 512 << 20; size >= 65536; size /= 2)
            while (n < 8192 && (hold[n] = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS))) n++;
        while (got < 200 && (g_block[got] = HeapAlloc(h, 0, 60000))) got++;
        for (int i = 0; i < got; i++) HeapFree(h, 0, g_block[i]);
        while (n) VirtualFree(hold[--n], 0, MEM_RELEASE);
        CHECK(got >= 24, "%d blocks of 60000 bytes when 2 MB are kept and nothing else is free", got);
    }
    frames(h, 2048, COUNT, 1);
    /* what is kept of one heap's memory is no other one's before it is zero again: nobody has had a new heap's blocks */
    HANDLE other = slab_heap(48);
    for (int i = 0; i < 512; i++) {
        BYTE *p = HeapAlloc(other, 0, 2000);
        CHECK(p && is_all(p, 0, 2000, 0), "block %d of a new heap is not zero", i);
    }
    CHECK(HeapDestroy(other) && HeapDestroy(h), "HeapDestroy");
}

/* ---- run as "free" with TITANIA_VM_TEST=pause: VirtualFree waits 200 ms before it frees the pages of a large range, beside its
 * lock. The heap must not hold one of its own meanwhile */
static struct { HANDLE heap; void *p; int how; } g_large;
static volatile LONG g_running;
static volatile ULONGLONG g_since;
static DWORD WINAPI free_large(void *a)
{
    (void)a;
    ULONGLONG t = g_since = GetTickCount64();
    InterlockedExchange(&g_running, 1);
    if (g_large.how == 0) CHECK(HeapReAlloc(g_large.heap, HEAP_REALLOC_IN_PLACE_ONLY, g_large.p, 2 << 20) == g_large.p, "shrink in place");
    if (g_large.how == 1) CHECK(HeapFree(g_large.heap, 0, g_large.p), "HeapFree");
    if (g_large.how == 2) CHECK(HeapDestroy(g_large.heap), "HeapDestroy");
    InterlockedExchange(&g_running, 0);
    CHECK(GetTickCount64() - t >= 180, "case %d: the pages were freed without the pause: nothing is tested", g_large.how);
    return 0;
}
static void test_large_frees(void)
{
    static const char *const what[] = { "shrinks a block of 64 MB", "frees one", "destroys a heap that has one" };
    for (int how = 0; how < 3; how++) {
        g_large.how = how;
        g_large.heap = how == 2 ? HeapCreate(0, 0, 0) : GetProcessHeap();
        BYTE *p = g_large.p = HeapAlloc(g_large.heap, 0, 64 << 20);
        CHECK(p != NULL, "64 MB");
        if (!p) return;
        memset(p, 7, 64 << 20);
        int calls = 0;   /* begun when it is certain to be at the pages, and done before it is */
        HANDLE t = CreateThread(NULL, 0, free_large, NULL, CREATE_SUSPENDED, NULL);
        g_running = 2;
        ResumeThread(t);
        while (g_running) {
            ULONGLONG at = GetTickCount64();
            HANDLE h = how == 2 ? HeapCreate(0, 0, 0) : NULL;
            void *q = HeapAlloc(GetProcessHeap(), 0, 100000);
            CHECK(q && HeapFree(GetProcessHeap(), 0, q) && (how != 2 || (h && HeapDestroy(h))), "a call beside it");
            calls += g_running == 1 && at >= g_since + 50;
        }
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
        CHECK(calls > 0, "while a thread %s, no call of another one is served", what[how]);
        if (how == 0) {
            int ok = 1;
            for (int i = 0; i < 2 << 20; i += 4096) ok &= p[i] == 7;
            CHECK(ok && HeapSize(GetProcessHeap(), 0, p) == 2 << 20, "the block after it was made smaller");
            p = HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, p, 8 << 20);
            CHECK(p && is_all(p, 0, 2 << 20, 7) && is_all(p, 2 << 20, 8 << 20, 0), "the block made larger again");
            CHECK(HeapFree(GetProcessHeap(), 0, p), "HeapFree");
        }
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "the process heap");
}

/* a thread is stopped while it makes the block of a handle smaller: the others get at the handle (T-H) */
static HGLOBAL g_handle;
static DWORD WINAPI realloc_handle(void *a)
{
    (void)a;
    InterlockedExchange(&g_running, 1);
    CHECK(GlobalReAlloc(g_handle, 2 << 20, GMEM_MOVEABLE) == g_handle, "GlobalReAlloc");
    InterlockedExchange(&g_running, 0);
    return 0;
}
static DWORD WINAPI use_handle(void *a)
{
    (void)a;
    CHECK(GlobalLock(g_handle) != NULL && GlobalSize(g_handle) == 2 << 20, "GlobalLock");
    GlobalUnlock(g_handle);
    CHECK(GlobalFree(g_handle) == NULL, "GlobalFree");
    return 0;
}
static void test_stopped_realloc(void)
{
    g_handle = GlobalAlloc(GMEM_MOVEABLE, 64 << 20);
    CHECK(g_handle != NULL, "GlobalAlloc");
    BYTE *p = GlobalLock(g_handle);
    memset(p, 7, 64 << 20);
    GlobalUnlock(g_handle);
    g_running = 0;
    CHECK(!p_test(GetProcessHeap(), 5), "the hook");   /* the pages take 200 ms: this thread cannot miss it */
    HANDLE t = CreateThread(NULL, 0, realloc_handle, NULL, 0, NULL);
    while (HeapValidate(GetProcessHeap(), 0, p) && (g_running || WaitForSingleObject(t, 0) == WAIT_TIMEOUT)) SwitchToThread();   /* (no block while its pages are given back) */
    CHECK(g_running == 1, "GlobalReAlloc was over before the thread was stopped: nothing is tested");
    CHECK(SuspendThread(t) == 0, "SuspendThread");
    HANDLE u = CreateThread(NULL, 0, use_handle, NULL, 0, NULL);
    CHECK(WaitForSingleObject(u, 1500) == WAIT_OBJECT_0, "GlobalLock waits for a thread that is stopped");
    CHECK(ResumeThread(t) == 1, "ResumeThread");
    p_test(GetProcessHeap(), 6);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    WaitForSingleObject(u, INFINITE); CloseHandle(u);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* (a crash of the runtime keeps what was printed) */
    p_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaHeapTest");
    CHECK(p_test != NULL, "no TitaniaHeapTest (TITANIA_TEST_HOOKS=1 is not set?)");
    if (argc > 1 && !strcmp(argv[1], "free")) {
        test_large_frees();
        test_stopped_realloc();
        printf(g_fail ? "TEST_HEAP_THREADS_1440 FREE FAILED (%d)\n" : "TEST_HEAP_THREADS_1440 FREE OK\n", g_fail);
        return g_fail != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "reserve")) {
        test_reserve();
        printf(g_fail ? "TEST_HEAP_THREADS_1440 RESERVE FAILED (%d)\n" : "TEST_HEAP_THREADS_1440 RESERVE OK\n", g_fail);
        return g_fail != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "frames")) {
        test_every_frame();
        printf(g_fail ? "TEST_HEAP_THREADS_1440 FRAMES FAILED (%d)\n" : "TEST_HEAP_THREADS_1440 FRAMES OK\n", g_fail);
        return g_fail != 0;
    }
    test_private();
    test_many_live();
    test_many_heaps();
    test_free_in_disorder();
    test_stray_write(0);
    test_stray_write(1);
    test_stray_write(2);
    test_idle_threads();
    test_thinned_out();
    test_join_then_walk();
    test_many_threads();
    test_walk_beside(0);
    test_walk_beside(1);
    test_locked_and_terminated();
    test_overwritten_while_waiting();
    test_unlock_then_destroy();   /* (last: its failure is a crash) */
    if (g_fail) { printf("TEST_HEAP_THREADS_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_THREADS_1440 OK\n");
    return 0;
}
