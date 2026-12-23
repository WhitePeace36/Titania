/*
 * What HeapAlloc and HeapFree of a larger block cost does not grow with the heap (WM5-1, freezes of up to 455 ms in Where Winds
 * Meet: each free chunk of about the size was looked at, and the list of all segments was walked for each).
 * tests/step_count.py runs the program and counts the instructions, so no result depends on the load of the PC.
 *   cost    a block with 500 big ones alive and 1000 free chunks a little too small, against a fresh heap
 *           full: and with no room left in the heap's first segment, so that every chunk is one of the 500 other segments' (whether
 *           there is room depends on what the process has in its heap: once 465 instructions more, over the limit, once not)
 *   repeat  a private heap in which nothing fits: it looks through those chunks once, not at each growth
 *   order   segments that come and go in any order: HeapWalk has them in the order they were made, each block stays in its heap
 *   memory  the chunks that fit lie behind 40 that do not, round after round: they are used before the heap grows
 *   damage  freed blocks whose links the program wrote over: nothing outside the heap is written, the heap goes on
 *   mix N   not a check: N rounds of blocks of all sizes, prints what the heap has committed
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

enum { CHUNKS = 1000, SEGS = 500 };
static const SIZE_T BIG = sizeof(void *) == 8 ? 1100 * 1024 : 600 * 1024;   /* a segment of its own */
static HANDLE H;
static void *big[SEGS], *small[CHUNKS], *live[CHUNKS], *kept[64];
static int nkept;

/* the instructions of fn(), counted by tests/step_count.py; the first call is not counted */
static int steps(void (*fn)(void))
{
    int n = 0, locked = 0;
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static void *get(SIZE_T n) { void *p = HeapAlloc(H, 0, n); if (!p) { printf("FAIL: no memory\n"); exit(1); } return p; }
static void one(void) { void *p = get(24000); CHECK(HeapFree(H, 0, p), "gle %lu", GetLastError()); }
static void one_big(void) { void *p = get(BIG); CHECK(HeapFree(H, 0, p), "gle %lu", GetLastError()); }
static void keep(void) { kept[nkept++] = get(24000); }
static void neighbours(void)   /* both merge with what lies beside them */
{
    CHECK(HeapFree(H, 0, live[500]), "gle %lu", GetLastError());
    live[500] = get(17000);
}
static BOOL in_first(void *p) { MEMORY_BASIC_INFORMATION m; return VirtualQuery(p, &m, sizeof m) && m.AllocationBase == (void *)H; }
/* n free chunks too small for 24000 bytes, in the same class of sizes, between live blocks */
static void fill(int n)
{
    for (int i = 0; i < n; i++) { small[i] = get(20700); live[i] = get(17000); }
    for (int i = 0; i < n; i++) HeapFree(H, 0, small[i]);
}

static void cost(void)
{
    H = GetProcessHeap();
    int fresh = steps(one), fresh_big = steps(one_big);
    for (int i = 0; i < SEGS; i++) big[i] = get(BIG);
    int segs = steps(one), segs_big = steps(one_big);
    fill(CHUNKS);
    int both = steps(one), beside = steps(neighbours);
    printf("cost: HeapAlloc(24000) and HeapFree: %d instructions, %d with %d segments, %d with %d free chunks too; neighbours %d; big block %d, %d\n",
           fresh, segs, SEGS, both, CHUNKS, beside, fresh_big, segs_big);
    CHECK(segs < fresh + 600, "%d instead of %d", segs, fresh);
    CHECK(both < fresh + 2500, "%d instead of %d", both, fresh);
    CHECK(beside < fresh + 2500, "%d instead of %d", beside, fresh);
    /* (the sorted array of segments moves by one entry, twice: 4000 bytes on i386) */
    CHECK(segs_big < fresh_big + 4000, "%d instead of %d", segs_big, fresh_big);
    do keep(); while (nkept < 64 && in_first(kept[nkept - 1]));
    CHECK(!in_first(kept[nkept - 1]), "still room in the first segment");
    int full = steps(one);
    printf("full: %d instructions, %d blocks more\n", full, nkept);
    CHECK(full < fresh + 2000, "%d instead of %d", full, fresh);
    while (nkept) CHECK(HeapFree(H, 0, kept[--nkept]), "block %d", nkept);
    for (int i = 0; i < SEGS; i++) CHECK(HeapFree(H, 0, big[i]), "big %d", i);
    CHECK(HeapValidate(H, 0, NULL), "after it");
}

static void repeat(void)
{
    H = HeapCreate(0, 0, 0);
    nkept = 0;
    int fresh = steps(keep);
    HeapDestroy(H);
    H = HeapCreate(0, 0, 0);
    fill(CHUNKS);
    nkept = 0;
    /* use up what is bigger; one of these looks through all chunks, the next ones find nothing at all */
    for (int i = 0; i < 16; i++) keep();
    int n = 0;
    for (int i = 0; i < 4; i++) { int s = steps(keep); if (s > n) n = s; }
    printf("repeat: %d instructions, %d with %d free chunks too small\n", fresh, n, CHUNKS);
    CHECK(n < fresh + 6000, "%d instead of %d", n, fresh);
    CHECK(HeapValidate(H, 0, NULL), "after it");
    HeapDestroy(H);
}

static void order(void)
{
    H = HeapCreate(0, 0, 0);
    enum { N = 120 };
    static void *b[N]; static int born[N]; int clock = 0; unsigned r = 1;
    for (int i = 0; i < N; i++) { b[i] = get(BIG + i); born[i] = clock++; }
    for (int k = 0; k < 600; k++) {
        r = r * 1103515245u + 12345u;
        int i = (r >> 16) % N;
        CHECK(HeapSize(H, 0, b[i]) == BIG + i, "block %d: %Iu", i, HeapSize(H, 0, b[i]));
        CHECK(HeapFree(H, 0, b[i]), "block %d", i);
        b[i] = get(BIG + i); born[i] = clock++;
        if (k % 50 == 0) kept[k / 50] = get(24000);
    }
    PROCESS_HEAP_ENTRY e = { 0 };
    int seen = 0, last = -1;
    while (HeapWalk(H, &e))
        for (int i = 0; i < N; i++) if (e.lpData == b[i]) {
            CHECK(born[i] > last, "block %d, made as number %d, comes after number %d", i, born[i], last);
            last = born[i]; seen++;
        }
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && seen == N, "gle %lu, %d blocks", GetLastError(), seen);
    for (int i = 0; i < 12; i++) CHECK(HeapFree(H, 0, kept[i]), "block %d", i);
    for (int i = 0; i < N; i++) CHECK(HeapFree(H, 0, b[i]), "block %d", i);
    CHECK(HeapValidate(H, 0, NULL), "after it");
    CHECK(HeapDestroy(H), "gle %lu", GetLastError());
}

static SIZE_T committed(HANDLE h)
{
    PROCESS_HEAP_ENTRY e = { 0 };
    SIZE_T n = 0;
    while (HeapWalk(h, &e)) if (e.wFlags & PROCESS_HEAP_REGION) n += e.Region.dwCommittedSize;
    return n;
}
static void memory(void)
{
    H = HeapCreate(0, 0, 0);
    enum { FIT = 300, LOW = 40 };
    static void *fit[FIT], *low[LOW];
    for (int i = 0; i < FIT; i++) { fit[i] = get(24000); live[i] = get(17000); }
    for (int i = 0; i < LOW; i++) { low[i] = get(20700); live[FIT + i] = get(17000); }
    SIZE_T before = committed(H);
    for (int i = 0; i < FIT; i++) {
        HeapFree(H, 0, fit[i]);
        for (int k = 0; k < LOW; k++) HeapFree(H, 0, low[k]);
        fit[i] = get(24000);
        for (int k = 0; k < LOW; k++) low[k] = get(20700);
    }
    SIZE_T after = committed(H);
    printf("memory: %Iu KB, %Iu KB after %d rounds\n", before / 1024, after / 1024, FIT);
    CHECK(after <= before + 256 * 1024, "%Iu KB more", (after - before) / 1024);
    CHECK(HeapValidate(H, 0, NULL), "after it");
    HeapDestroy(H);
}

static void damage(void)
{
    BYTE *canary = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *gone = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    memset(canary, 0x5A, 0x10000);
    const UINT_PTR wild[] = { 0x4141414141414141ull & (UINT_PTR)-1, (UINT_PTR)canary + 0x108, (UINT_PTR)gone + 0x108, 8, (UINT_PTR)-8, (UINT_PTR)canary + 3 };
    for (int w = 0; w < 6; w++)
        for (int link = 0; link < 3; link++) {   /* the first, the second or both */
            H = HeapCreate(0, 0, 0);
            for (int i = 0; i < 3; i++) big[i] = get(BIG);
            fill(30);
            for (int i = 5; i < 30; i += 8) {
                UINT_PTR *u = small[i];   /* (freed) */
                if (link != 1) u[0] = wild[w];
                if (link != 0) u[1] = wild[w];
            }
            for (int i = 0; i < 40; i++) { kept[i] = get(i % 2 ? 24000 : 20700); memset(kept[i], i, 20700); }
            for (int i = 0; i < 40; i++) {
                CHECK(((BYTE *)kept[i])[0] == i && ((BYTE *)kept[i])[20699] == i, "block %d was given twice", i);
                CHECK(HeapFree(H, 0, kept[i]), "block %d", i);
            }
            for (int i = 0; i < 30; i++) CHECK(HeapFree(H, 0, live[i]), "block %d", i);
            for (int i = 0; i < 3; i++) CHECK(HeapFree(H, 0, big[i]), "block %d", i);
            CHECK(HeapDestroy(H), "gle %lu", GetLastError());
        }
    for (int i = 0; i < 0x10000; i++) if (canary[i] != 0x5A) { CHECK(0, "byte %d outside the heap is %02x", i, canary[i]); break; }
}

static void mix(int rounds)
{
    enum { N = 3000 };
    static void *a[N]; unsigned r = 12345;
    for (int kind = 0; kind < 3; kind++)
        for (int priv = 0; priv < 2; priv++) {
            H = priv ? HeapCreate(0, 0, 0) : GetProcessHeap();
            SIZE_T want = 0, start = committed(H);
            for (int i = 0; i < N + rounds; i++) {
                r = r * 1103515245u + 12345u;
                unsigned v = r >> 8, w = (v >> 12) % 100;
                SIZE_T n = kind == 0 ? 16500 + v % 240000 : kind == 1 ? 16500 + v % 12000 : w < 80 ? 16500 + v % 8000 : w < 95 ? 40000 + v % 60000 : 200000 + v % 300000;
                int k = i < N ? i : (int)((v ^ v >> 9) % N);
                if (i >= N) HeapFree(H, 0, a[k]);
                a[k] = get(n);
                if (i == N - 1 || i == N + rounds / 4 || i == N + rounds - 1) printf("mix %d %s round %d: %Iu KB\n", kind, priv ? "private" : "process", i, (committed(H) - start) / 1024);
            }
            for (int i = 0; i < N; i++) { want += HeapSize(H, 0, a[i]); HeapFree(H, 0, a[i]); }
            printf("mix %d %s: %Iu KB in blocks\n", kind, priv ? "private" : "process", want / 1024);
            if (priv) HeapDestroy(H);
        }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2) { mix(atoi(argv[2])); return 0; }
    cost(); repeat(); order(); memory(); damage();
    if (!fails) printf("TEST_HEAP_SEARCH_1440 OK\n");
    return fails != 0;
}
