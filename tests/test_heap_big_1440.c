/*
 * Blocks of the heap that have pages of their own. Speed is pinned by what load cannot change: how often a block moves and how
 * much memory was touched, never by a clock.
 * 1. a block that grows in small steps moves a few times, not at every page (PERF-1); its size, what is in it and what
 *    HEAP_REALLOC_IN_PLACE_ONLY, HeapWalk and HeapValidate say stay right, and what it gives up goes back to the system
 * 3. no other block comes to lie behind a big one: making that smaller took its memory away
 * 4. a program may write-protect the page on which its block starts (HF-1). (Last: its failure is a crash)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)
#define MB ((SIZE_T)1 << 20)

static DWORD state_of(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    return VirtualQuery(p, &mbi, sizeof mbi) ? mbi.State : 0;
}
static int is_all(const BYTE *p, SIZE_T from, SIZE_T to, BYTE v)
{
    for (; from < to && (from & 7); from++) if (p[from] != v) return 0;
    for (; from + 8 <= to; from += 8) if (*(const ULONGLONG *)(p + from) != v * 0x0101010101010101ull) return 0;
    for (; from < to; from++) if (p[from] != v) return 0;
    return 1;
}

/* ---- 1. */
enum how { PRIVATE_HEAP, PROCESS_HEAP, GLOBAL_HANDLE };
static const char *const how_name[] = { "a private heap", "the process heap", "GlobalReAlloc" };
static void test_grow(enum how how, SIZE_T from, SIZE_T to, SIZE_T step)
{
    HANDLE h = how == PRIVATE_HEAP ? HeapCreate(0, 0, 0) : GetProcessHeap();
    HGLOBAL g = NULL;
    DWORD *p = how == GLOBAL_HANDLE ? NULL : HeapAlloc(h, 0, from);
    if (how == GLOBAL_HANDLE && (g = GlobalAlloc(GMEM_MOVEABLE, from))) { p = GlobalLock(g); GlobalUnlock(g); }
    int moves = 0, sizes = 0, lost = 0;
    SIZE_T n = from;
    CHECK(p != NULL, "%s: %u bytes", how_name[how], (unsigned)from);
    if (!p) return;
    for (SIZE_T i = 0; i < n / 4; i += 256) p[i] = (DWORD)i;
    while (n < to) {
        SIZE_T old = n;
        n += step;
        DWORD *q;
        if (how == GLOBAL_HANDLE) {
            HGLOBAL g2 = GlobalReAlloc(g, n, GMEM_MOVEABLE);
            CHECK(g2 == g, "GlobalReAlloc keeps the handle");
            if (g2 != g) return;
            q = GlobalLock(g); GlobalUnlock(g);
            sizes += GlobalSize(g) != n;
        } else {
            q = HeapReAlloc(h, 0, p, n);
            sizes += q && HeapSize(h, 0, q) != n;
        }
        CHECK(q != NULL, "%s: grow to %u", how_name[how], (unsigned)n);
        if (!q) return;
        moves += q != p;
        p = q;
        for (SIZE_T i = (old / 4 + 255) & ~(SIZE_T)255; i < n / 4; i += 256) p[i] = (DWORD)i;
        ((BYTE *)p)[n - 1] = 0x55;   /* the last byte is there */
        if ((n - 1) / 4 % 256 == 0) p[(n - 1) / 4] = (DWORD)((n - 1) / 4);
    }
    for (SIZE_T i = 0; i < n / 4; i += 256) lost += p[i] != (DWORD)i;
    printf("%s, %u KB to %u KB: %d moves\n", how_name[how], (unsigned)(from >> 10), (unsigned)(to >> 10), moves);
    CHECK(moves < 20, "%s: a block that grew from %u KB to %u KB moved %d times", how_name[how], (unsigned)(from >> 10), (unsigned)(to >> 10), moves);
    CHECK(!sizes, "%s: %d wrong sizes", how_name[how], sizes);
    CHECK(!lost, "%s: %d words lost", how_name[how], lost);
    CHECK(HeapValidate(h, 0, NULL), "%s: HeapValidate", how_name[how]);
    if (how == GLOBAL_HANDLE) { CHECK(GlobalFree(g) == NULL, "GlobalFree"); return; }

    PROCESS_HEAP_ENTRY e = { 0 };
    int seen = 0;
    while (HeapWalk(h, &e)) seen += (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && e.lpData == p && e.cbData == n;
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS && seen == 1, "%s: HeapWalk saw the block %d times (%lu)", how_name[how], seen, GetLastError());
    if (to > 2 * MB) {
        SetLastError(0xdeadbeef);
        CHECK(!HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, n + MB / 2) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY && HeapSize(h, 0, p) == n,
              "%s: HEAP_REALLOC_IN_PLACE_ONLY does not take what is only reserved (%lu)", how_name[how], GetLastError());
        CHECK(HeapReAlloc(h, 0, p, MB) == p && HeapSize(h, 0, p) == MB, "%s: made smaller where it is", how_name[how]);
        CHECK(state_of((BYTE *)p + MB + 0x2000) == MEM_RESERVE, "%s: what the block gave up is still committed", how_name[how]);
        CHECK(p[0] == 0 && p[MB / 4 - 256] == MB / 4 - 256, "%s: the block after it was made smaller", how_name[how]);
    }
    CHECK(HeapFree(h, 0, p), "HeapFree");
    CHECK(HeapValidate(h, 0, NULL), "%s: HeapValidate at the end", how_name[how]);
    if (how == PRIVATE_HEAP) CHECK(HeapDestroy(h), "HeapDestroy");
}

/* ---- 3. */
static void test_nothing_behind(void)
{
    HANDLE h = HeapCreate(0, 0, 0);
    BYTE *big = HeapAlloc(h, 0, 0x101000), *p[40];   /* its segment: 0x110000 */
    int behind = 0, gone = 0;
    CHECK(big != NULL, "HeapAlloc");
    for (int i = 0; i < 40; i++) {
        p[i] = HeapAlloc(h, 0, 20000);
        CHECK(p[i] != NULL, "HeapAlloc %d", i);
        memset(p[i], i, 20000);
        behind += ((ULONG_PTR)p[i] & ~(ULONG_PTR)0xFFFF) - ((ULONG_PTR)big & ~(ULONG_PTR)0xFFFF) < 0x110000;
    }
    CHECK(!behind, "%d blocks lie in the segment of a big one", behind);
    CHECK(HeapReAlloc(h, 0, big, 0x80000) == big, "the big block made smaller");
    for (int i = 0; i < 40; i++) gone += state_of(p[i]) != MEM_COMMIT || state_of(p[i] + 19999) != MEM_COMMIT || !is_all(p[i], 0, 20000, (BYTE)i);
    CHECK(!gone, "%d blocks lost their memory when a big one was made smaller", gone);
    if (!gone) {
        for (int i = 0; i < 40; i++) CHECK(HeapFree(h, 0, p[i]), "HeapFree %d", i);
        CHECK(HeapFree(h, 0, big) && HeapValidate(h, 0, NULL), "the heap at the end");
    }
    CHECK(HeapDestroy(h), "HeapDestroy");
}

/* ---- 4. */
static void test_protected(DWORD protect)
{
    HANDLE h = HeapCreate(0, 0, 0);
    BYTE *a = HeapAlloc(h, 0, 0x70000);   /* too large for the heap's first segment: it starts the second */
    DWORD was = 0;
    CHECK(a && ((ULONG_PTR)a & 0xFFFF) < 0x1000, "%p is not at the start of a segment: nothing is tested", a);
    memset(a, 0x33, 0x70000);
    CHECK(VirtualProtect(a, 1, protect, &was), "VirtualProtect");
    BYTE *big = HeapAlloc(h, 0, 2 * MB), *p[6];   /* a new segment behind that one */
    CHECK(big && HeapFree(h, 0, big), "a block of 2 MB beside the protected page");
    for (int i = 0; i < 6; i++) CHECK((p[i] = HeapAlloc(h, 0, 0x70000)) != NULL, "HeapAlloc %d", i);
    for (int i = 0; i < 6; i++) CHECK(HeapFree(h, 0, p[i]), "HeapFree %d", i);
    CHECK(VirtualProtect(a, 1, was, &was) && was == protect, "the protection is still %lx: %lx", protect, was);
    CHECK(is_all(a, 0, 0x70000, 0x33) && HeapValidate(h, 0, NULL), "the block and the heap");
    CHECK(HeapFree(h, 0, a) && HeapDestroy(h), "the end");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* (a crash of the runtime keeps what was printed) */
    test_grow(PRIVATE_HEAP, MB, 4 * MB, 1000);
    test_grow(PROCESS_HEAP, MB, 4 * MB, 1000);
    test_grow(GLOBAL_HANDLE, MB, 4 * MB, 1000);
    test_grow(PRIVATE_HEAP, 100 << 10, MB, 1000);
    test_grow(PROCESS_HEAP, 100 << 10, MB, 1000);
    test_nothing_behind();
    test_protected(PAGE_READONLY);
    test_protected(PAGE_NOACCESS);
    if (g_fail) { printf("TEST_HEAP_BIG_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_BIG_1440 OK\n");
    return 0;
}
