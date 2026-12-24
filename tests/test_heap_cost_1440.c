/*
 * What the most frequent calls of the heap cost, counted by tests/step_count.py, so no result depends on the load of the PC.
 *   steps   SPD-1: HeapAlloc and HeapFree of a small block, and the kinds beside it (golden 16963085d: 200 instructions for a pair on
 *           x64, 209 on i386, with the export's thunk); DEAR-1: what a thread that used a few sizes does when it gives its cache
 *           back, as at its end (golden 11217 and 13732: it went through all 64 classes of the cache in full, twice). Beside it what
 *           the short way must still find: a double free, pointers that are no block, blocks with a forged word in front, zeros,
 *           sizes, the calls while a thread has the heap by HeapLock
 *   room    HEAP3-11 (i386): the address space is full and a private heap has only freed small blocks: they are merged and given back
 *           before HeapAlloc or VirtualAlloc fails; not while a thread has that heap by HeapLock
 *   threads SPEED-THREAD: what the heap costs a thread that has a few small blocks in its life, or none of its own (golden 185df4258: a cache
 *           for 64 sizes made for its first block and taken apart at its end, a magazine for the first it freed); NCE-1: blocks
 *           that such threads allocate and another one frees are used again, not memory that nobody had
 */
#include <windows.h>
#include <psapi.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
enum { X64 = sizeof(void *) == 8, CACHE_GOES_MAX = 8000,
    GROWS_48 = X64 ? 151 : 174, GROWS_2000 = X64 ? 263 : 305, MALLOC_100 = X64 ? 146 : 189, FREE_NULL = X64 ? 36 : 61,
    NOSER_FREE = X64 ? 150 : 168,   /* i386: main had 165; the pair counts (299, main 305), the free alone is 3 dearer since the fast path has no frame (HPS-4) */
    NOSER_PAIR = X64 ? 278 : 305,
    FEW_BLOCKS = X64 ? 1500 : 1750, CACHE_COMES = 3000, CACHE_GOES_FEW = X64 ? 4000 : 4600 };

static __attribute__((noinline)) void step(void) { __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory"); }
static __attribute__((noinline)) int done(void)
{
    int n, locked;
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}

/* instructions for a pair, after some rounds */
static int pair(HANDLE h, DWORD flags, SIZE_T n)
{
    for (int i = 0; i < 100; i++) HeapFree(h, 0, HeapAlloc(h, flags, n));
    step();
    for (int i = 0; i < 8; i++) HeapFree(h, 0, HeapAlloc(h, flags, n));
    return done() / 8;
}
/* HPS-1: a program that passes HEAP_NO_SERIALIZE with every call to a private heap made without it, no HeapLock held (limits: main b652f6b05) */
static void test_no_serialize(void)
{
    HANDLE h = HeapCreate(0, 0, 0);
    int both, frees;
    for (int i = 0; i < 100; i++) HeapFree(h, HEAP_NO_SERIALIZE, HeapAlloc(h, HEAP_NO_SERIALIZE, 64));
    step();
    for (int i = 0; i < 8; i++) HeapFree(h, HEAP_NO_SERIALIZE, HeapAlloc(h, HEAP_NO_SERIALIZE, 64));
    both = done() / 8;
    void *p[8];
    for (int i = 0; i < 8; i++) p[i] = HeapAlloc(h, HEAP_NO_SERIALIZE, 64);
    step();
    for (int i = 0; i < 8; i++) HeapFree(h, HEAP_NO_SERIALIZE, p[i]);
    frees = done() / 8;
    printf("with HEAP_NO_SERIALIZE in a private heap: HeapFree %d, with HeapAlloc %d\n", frees, both);
    CHECK(frees <= NOSER_FREE, "%d", frees);
    CHECK(both <= NOSER_PAIR, "%d", both);
    HeapDestroy(h);
}
/* HeapAlloc alone, in a heap that only grows: the thread's magazine is always empty */
static int grows(void *(__cdecl *crt_malloc)(size_t), SIZE_T n)
{
    static void *b[1000];
    HANDLE h = GetProcessHeap();
    for (int i = 0; i < 950; i++) b[i] = crt_malloc ? crt_malloc(n) : HeapAlloc(h, 0, n);
    step();
    if (crt_malloc) for (int i = 950; i < 1000; i++) b[i] = crt_malloc(n);
    else for (int i = 950; i < 1000; i++) b[i] = HeapAlloc(h, 0, n);
    int cost = done() / 50;
    for (int i = 0; i < 1000; i++) CHECK(b[i] && HeapFree(h, 0, b[i]), "block %d of %d bytes", i, (int)n);
    return cost;
}
static void test_rare(void)
{
    void (__cdecl *crt_free)(void *) = (void (__cdecl *)(void *))GetProcAddress(LoadLibraryA("ucrtbase"), "free");
    void *(__cdecl *crt_malloc)(size_t) = (void *(__cdecl *)(size_t))GetProcAddress(GetModuleHandleA("ucrtbase"), "malloc");
    int g48 = grows(NULL, 48), g2000 = grows(NULL, 2000), m100 = grows(crt_malloc, 100);
    for (int i = 0; i < 8; i++) crt_free(NULL);
    step();
    for (int i = 0; i < 8; i++) crt_free(NULL);
    int none = done() / 8;
    printf("a heap that grows: 48 bytes %d, 2000 bytes %d, malloc of 100 bytes %d; free(NULL) %d\n", g48, g2000, m100, none);
    CHECK(g48 <= GROWS_48, "%d", g48);
    CHECK(g2000 <= GROWS_2000, "%d", g2000);
    CHECK(m100 <= MALLOC_100, "%d", m100);
    CHECK(none <= FREE_NULL, "%d", none);
}
static void test_pairs(void)
{
    HANDLE h = GetProcessHeap(), p = HeapCreate(0, 0, 0);
    int n64 = pair(h, 0, 64), n1024 = pair(h, 0, 1024), zero = pair(h, HEAP_ZERO_MEMORY, 64), priv = pair(p, 0, 64);
    printf("HeapAlloc and HeapFree: %d instructions, 1024 bytes %d, with zeros %d, a private heap %d\n", n64, n1024, zero, priv);
    CHECK(n64 <= 170, "%d", n64);
    CHECK(n1024 <= 180, "%d", n1024);
    CHECK(zero <= 230, "%d", zero);
    CHECK(priv <= (X64 ? 250 : 268), "%d", priv);
    HeapDestroy(p);
}

/* A thread gives a cache back as it does when it ends, but where it can be counted (the end of a thread reads the clock, which does
 * not come to an end step by step): it uses a fifth heap, and after 1024 calls in a row that heap gets the place of another one */
static void test_cache_goes(void)
{
    HANDLE h[5];
    int most = 0;
    for (int i = 0; i < 5; i++) {
        h[i] = HeapCreate(0, 0, 0);
        for (int k = 0; k < 40; k++) HeapFree(h[i], 0, HeapAlloc(h[i], 0, 48));   /* (slabs from now on) */
        for (int n = 16; n <= 1024; n *= 4) HeapFree(h[i], 0, HeapAlloc(h[i], 0, n));
    }
    for (int i = 0; i < 440; i++) HeapFree(h[4], 0, HeapAlloc(h[4], 0, 48));
    for (int i = 0; i < 120; i++) {
        step();
        HeapFree(h[4], 0, HeapAlloc(h[4], 0, 48));
        int n = done();
        if (n > most) most = n;
    }
    printf("a cache goes back: %d instructions\n", most);
    CHECK(most > 1000, "%d: no cache went back, nothing is tested", most);
    CHECK(most <= CACHE_GOES_MAX, "%d", most);
    CHECK(most <= CACHE_GOES_FEW, "%d", most);   /* (golden 185df4258: 4790, i386 5660; the new one was filled in size by size, the old one looked through twice) */
    for (int i = 0; i < 5; i++) CHECK(HeapValidate(h[i], 0, NULL) && HeapDestroy(h[i]), "heap %d", i);
}

static BOOL refused(HANDLE h, void *p)
{
    SetLastError(1234);
    return !HeapFree(h, 0, p) && GetLastError() == ERROR_INVALID_PARAMETER;
}
static void test_answers(HANDLE h)
{
    /* the word in front of a block belongs to its address: a copy of it at another place, or the right one there, makes no block */
    BYTE *p = HeapAlloc(h, 0, 64), *q = HeapAlloc(h, 0, 200);
    ULONG_PTR key = ((ULONG_PTR *)q)[-1] ^ (ULONG_PTR)q;
    CHECK(key == (((ULONG_PTR *)p)[-1] ^ (ULONG_PTR)p), "the word");
    memset(q, 0, 200);
    for (int at = 8; at <= 128; at += 8) {
        ((ULONG_PTR *)(q + at))[-1] = key ^ (ULONG_PTR)(q + at);
        CHECK(refused(h, q + at), "%d bytes into a block", at);
        CHECK(HeapSize(h, 0, q) == 200, "the block itself");
    }
    CHECK(refused(h, q + 1), "q + 1");
    CHECK(HeapFree(h, 0, q), "%lu", GetLastError());
    CHECK(refused(h, q), "freed twice");
    CHECK(refused(h, q), "freed three times");
    CHECK(HeapFree(h, 0, p), "%lu", GetLastError());
    CHECK(HeapFree(h, 0, NULL), "NULL");
    SetLastError(1234);
    CHECK(!HeapFree(h, 0, (void *)0x10) && GetLastError() == ERROR_NOACCESS, "nowhere: %lu", GetLastError());

    for (int n = 0; n <= 600; n += n < 40 ? 1 : 13) {   /* a block somebody wrote to, zero again; all of the size is the program's */
        p = HeapAlloc(h, 0, n);
        memset(p, 0xA5, n);
        HeapFree(h, 0, p);
        p = HeapAlloc(h, HEAP_ZERO_MEMORY, n);
        int bad = 0;
        for (int i = 0; i < n; i++) bad += p[i] != 0;
        CHECK(!bad, "%d of %d bytes are not zero", bad, n);
        CHECK(HeapSize(h, 0, p) == (SIZE_T)n, "HeapSize of %d", n);
        HeapFree(h, 0, p);
    }
    static BYTE *b[512];
    for (int i = 0; i < 512; i++) memset(b[i] = HeapAlloc(h, 0, i * 32 + 1), i, i * 32 + 1);
    for (int i = 0; i < 512; i++) CHECK(b[i][0] == (BYTE)i && b[i][i * 32] == (BYTE)i, "block %d", i);
    CHECK(HeapValidate(h, 0, NULL), "the heap");
    for (int i = 0; i < 512; i++) CHECK(HeapFree(h, 0, b[i]), "block %d", i);
}

/* another thread has the heap: without HEAP_NO_SERIALIZE the calls wait for it, with it they do not */
static HANDLE g_locked, g_go, g_ready, g_free;
static DWORD WINAPI hold(void *a)
{
    (void)a;
    HeapLock(GetProcessHeap());
    SetEvent(g_locked);
    WaitForSingleObject(g_go, INFINITE);
    HeapUnlock(GetProcessHeap());
    return 0;
}
static volatile LONG g_state;
static DWORD WINAPI waits(void *a)
{
    SetEvent(g_ready);   /* (a thread that starts needs the heap, too) */
    WaitForSingleObject(g_free, INFINITE);
    InterlockedIncrement(&g_state);
    HeapFree(GetProcessHeap(), 0, a);
    InterlockedIncrement(&g_state);
    return 0;
}
static void test_locked(void)
{
    HANDLE h = GetProcessHeap();
    g_locked = CreateEventW(NULL, FALSE, FALSE, NULL); g_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_ready = CreateEventW(NULL, FALSE, FALSE, NULL); g_free = CreateEventW(NULL, FALSE, FALSE, NULL);
    void *p = HeapAlloc(h, 0, 64), *mine = HeapAlloc(h, 0, 64);
    HANDLE w = CreateThread(NULL, 0, waits, p, 0, NULL);
    WaitForSingleObject(g_ready, INFINITE);
    HANDLE t = CreateThread(NULL, 0, hold, NULL, 0, NULL);
    WaitForSingleObject(g_locked, INFINITE);
    CHECK(HeapFree(h, HEAP_NO_SERIALIZE, mine), "HEAP_NO_SERIALIZE beside a HeapLock");
    mine = HeapAlloc(h, HEAP_NO_SERIALIZE, 64);
    CHECK(mine != NULL, "HEAP_NO_SERIALIZE beside a HeapLock");
    SetEvent(g_free);
    while (!g_state) Sleep(1);
    CHECK(WaitForSingleObject(w, 50) == WAIT_TIMEOUT && g_state == 1, "HeapFree did not wait");
    SetEvent(g_go);
    WaitForSingleObject(w, INFINITE);
    CHECK(g_state == 2 && refused(h, p), "it freed the block");
    CHECK(HeapFree(h, 0, mine), "%lu", GetLastError());
    WaitForSingleObject(t, INFINITE);
    CloseHandle(w); CloseHandle(t); CloseHandle(g_locked); CloseHandle(g_go); CloseHandle(g_ready); CloseHandle(g_free);
}

/* ---- room */
enum { BLOCKS = 9000, WANT = 1 << 20 };
static void *g_block[BLOCKS], *g_hold[16384];
static int g_nhold;
static void fill_space(void)
{
    for (SIZE_T size = 512 << 20; size >= 65536; size /= 2)
        while (g_nhold < 16384 && (g_hold[g_nhold] = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS))) g_nhold++;
}
static void test_room(int by_heap)
{
    /* blocks of changing sizes: no slabs, the heap keeps what is freed in lists of each size, up to 4 MB */
    HANDLE h = HeapCreate(0, 0, 0);
    for (int i = 0; i < BLOCKS; i++) { g_block[i] = HeapAlloc(h, 0, 300 + i % 23 * 8); if (g_block[i]) memset(g_block[i], i, 300); }
    if (!X64) fill_space();   /* (a 64-bit program cannot) */
    CHECK(X64 || !VirtualAlloc(NULL, WANT, MEM_RESERVE, PAGE_NOACCESS), "the address space is not full");
    for (int i = 0; i < BLOCKS; i++) if (i != 100) CHECK(HeapFree(h, 0, g_block[i]), "block %d", i);
    void *p;
    if (!by_heap) {
        HeapLock(h);   /* somebody may be walking it */
        p = VirtualAlloc(NULL, WANT, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(X64 || !p, "the heap was merged under a HeapLock");
        if (p) VirtualFree(p, 0, MEM_RELEASE);
        HeapUnlock(h);
        p = VirtualAlloc(NULL, WANT, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(p != NULL, "VirtualAlloc of 1 MB with 3 MB of freed blocks in a heap: error %lu", GetLastError());
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    } else {
        p = HeapAlloc(h, 0, WANT);
        CHECK(p != NULL, "HeapAlloc of 1 MB with 3 MB of freed blocks in the same heap: error %lu", GetLastError());
        if (p) CHECK(HeapFree(h, 0, p), "%lu", GetLastError());
    }
    while (g_nhold) VirtualFree(g_hold[--g_nhold], 0, MEM_RELEASE);
    CHECK(((BYTE *)g_block[100])[0] == 100 && ((BYTE *)g_block[100])[299] == 100, "the block that is left");
    CHECK(HeapValidate(h, 0, NULL) && HeapFree(h, 0, g_block[100]) && HeapDestroy(h), "%lu", GetLastError());
}

/* An address that is in use: merging the private heaps cannot help, and a program that looks for a free one asks often */
static int refused_at(void *at)
{
    CHECK(!VirtualAlloc(at, 65536, MEM_RESERVE, PAGE_NOACCESS) && GetLastError() == ERROR_INVALID_ADDRESS, "%lu", GetLastError());
    step();
    VirtualAlloc(at, 65536, MEM_RESERVE, PAGE_NOACCESS);
    return done();
}
static void test_taken(void)
{
    HANDLE h[63];
    void *at = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    int one = refused_at(at);
    for (int i = 0; i < 63; i++) { h[i] = HeapCreate(0, 0, 0); HeapFree(h[i], 0, HeapAlloc(h[i], 0, 300)); }
    int many = refused_at(at);
    printf("VirtualAlloc at an address in use: %d instructions, with 63 heaps more %d\n", one, many);
    CHECK(many <= one + 200, "%d, %d", one, many);
    for (int i = 0; i < 63; i++) HeapDestroy(h[i]);
    VirtualFree(at, 0, MEM_RELEASE);
}

/* ---- threads */
static struct { int first, next, freed, most; } g_cost;
static DWORD WINAPI few_blocks(void *a)
{
    HANDLE h = GetProcessHeap();
    void *p[2];
    (void)a;
    for (int i = 0; i < 2; i++) {
        step();
        p[i] = HeapAlloc(h, 0, 700);
        int n = done();
        *(i ? &g_cost.next : &g_cost.first) = n;
    }
    step();
    HeapFree(h, 0, p[0]);
    g_cost.freed = done();
    HeapFree(h, 0, p[1]);
    for (int i = 0; i < 40; i++) {   /* it goes on: the call that makes its cache is among these */
        step();
        HeapFree(h, 0, HeapAlloc(h, 0, 700));
        int n = done();
        if (n > g_cost.most) g_cost.most = n;
    }
    return 0;
}
static void *volatile g_one;
static DWORD WINAPI one_block(void *a) { g_one = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)a); return 0; }
static void run_thread(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "a thread");
    CloseHandle(t);
}
static SIZE_T private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX m = { sizeof m };
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m), "%lu", GetLastError());
    return m.PrivateUsage;
}
static void test_threads(void)
{
    HeapFree(GetProcessHeap(), 0, HeapAlloc(GetProcessHeap(), 0, 700));   /* (there is a slab of the size) */
    run_thread(few_blocks, NULL);
    printf("a new thread: its first block %d instructions, the next %d, HeapFree %d, the dearest pair of 40 %d\n", g_cost.first, g_cost.next, g_cost.freed, g_cost.most);
    CHECK(g_cost.first + g_cost.next + g_cost.freed <= FEW_BLOCKS, "%d, %d, %d", g_cost.first, g_cost.next, g_cost.freed);
    CHECK(g_cost.most <= CACHE_COMES, "%d", g_cost.most);

    /* twice, the smaller counts: what a process maps once in its life (a huge page, an arena of the C library) is not growth */
    SIZE_T at = 0;
    long grew = LONG_MAX;
    for (int i = 0; i < 1500; i++) {
        if (i == 500) at = private_bytes();
        run_thread(one_block, (void *)1000);
        CHECK(g_one && HeapFree(GetProcessHeap(), 0, g_one), "thread %d", i);
        if (i == 999 || i == 1499) {
            SIZE_T now = private_bytes();
            long more = (long)((SSIZE_T)(now - at) / 1024);
            if (more < grew) grew = more;
            at = now;
        }
    }
    printf("500 threads with a block of 1000 bytes each that another one freed: %ld KB more\n", grew);
    CHECK(grew < 128, "%ld KB", grew);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "the heap");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "steps")) {
        HANDLE p = HeapCreate(0, 0, 0);
        test_pairs();
        test_no_serialize();
        test_rare();
        test_cache_goes();
        test_answers(GetProcessHeap());
        for (int i = 0; i < 40; i++) HeapFree(p, 0, HeapAlloc(p, 0, 48));   /* (it has slabs from now on) */
        test_answers(p);
        HeapDestroy(p);
        test_taken();
        test_locked();
    } else if (!strcmp(part, "room")) {
        test_room(0);
        test_room(1);
    } else if (!strcmp(part, "threads")) {
        test_threads();
    } else { printf("steps, room or threads\n"); return 2; }
    printf(fails ? "TEST_HEAP_COST_1440 %s: %d FAILED\n" : "TEST_HEAP_COST_1440 %s OK\n", part, fails);
    return fails != 0;
}
