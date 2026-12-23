/*
 * The heap with many threads. Speed is pinned by what load cannot change: the number of times calls had to take a lock
 * (kernel32!TitaniaHeapTest, TITANIA_TEST_HOOKS=1) and who gets a freed block next, never by a clock.
 * 1. a HeapCreate heap keeps its per-thread cache once it has slabs (SCALE-2): no lock for an allocation and a free, and
 *    HeapDestroy, blocks freed on another thread, more heaps than caches and the end of a thread stay right
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

static LONGLONG (WINAPI *p_test)(HANDLE, int);
static LONGLONG small_locks(HANDLE h) { return p_test ? p_test(h, 0) : -1; }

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

int main(void)
{
    p_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaHeapTest");
    CHECK(p_test != NULL, "no TitaniaHeapTest (TITANIA_TEST_HOOKS=1 is not set?)");
    test_private();
    if (g_fail) { printf("TEST_HEAP_THREADS_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_THREADS_1440 OK\n");
    return 0;
}
