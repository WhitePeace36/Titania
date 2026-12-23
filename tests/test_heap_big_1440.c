/*
 * Blocks of the heap that have pages of their own. Speed is pinned by what load cannot change: how often a block moves and how
 * much memory was touched, never by a clock.
 * 1. a block that grows in small steps moves a few times, not at every page (PERF-1); its size, what is in it and what
 *    HEAP_REALLOC_IN_PLACE_ONLY, HeapWalk and HeapValidate say stay right, and what it gives up goes back to the system
 * 2. HEAP_ZERO_MEMORY and GMEM_ZEROINIT do not touch pages that are zero already (R12), and all that is new is zero
 * 3. no other block comes to lie behind a big one: making that smaller took its memory away
 * 4. a program may write-protect the page on which its block starts (HF-1). (Last: its failure is a crash)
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
#define MB ((SIZE_T)1 << 20)

static DWORD state_of(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi = { 0 };
    return VirtualQuery(p, &mbi, sizeof mbi) ? mbi.State : 0;
}
static SIZE_T working_set(void)
{
    PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc };
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc), "GetProcessMemoryInfo");
    return pmc.WorkingSetSize;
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

/* blocks that grew in one large step leave the address space to the program (bug: half their size again was reserved for each) */
static void test_room_left(void)
{
    BYTE *p[40];
    int n = 0;
    for (; n < 40; n++) {
        BYTE *q = HeapAlloc(GetProcessHeap(), 0, MB);
        if (!q || !(p[n] = HeapReAlloc(GetProcessHeap(), 0, q, 32 * MB))) break;
    }
    CHECK(n == 40, "only %d blocks of 32 MB", n);
    void *v = VirtualAlloc(NULL, 256 * MB, MEM_RESERVE, PAGE_READWRITE);
    CHECK(v != NULL, "no room for 256 MB beside %d blocks of 32 MB (%lu)", n, GetLastError());
    if (v) VirtualFree(v, 0, MEM_RELEASE);
    while (n) CHECK(HeapFree(GetProcessHeap(), 0, p[--n]), "HeapFree");
}

/* ---- 2. */
static void test_zero_untouched(HANDLE h, SIZE_T from)
{
    BYTE *p = HeapAlloc(h, 0, from);
    CHECK(p != NULL, "HeapAlloc");
    memset(p, 0xAA, from);
    SIZE_T before = working_set();
    p = HeapReAlloc(h, HEAP_ZERO_MEMORY, p, 64 * MB);
    SIZE_T after = working_set();
    CHECK(p != NULL, "HeapReAlloc to 64 MB");
    if (!p) return;
    CHECK(after < before + 8 * MB, "HeapReAlloc(HEAP_ZERO_MEMORY) from %u KB to 64 MB touched %u MB", (unsigned)(from >> 10), (unsigned)((after - before) >> 20));
    CHECK(is_all(p, 0, from, 0xAA) && is_all(p, from, 64 * MB, 0), "what was there stays and the rest is zero");
    CHECK(HeapFree(h, 0, p), "HeapFree");
}
static void test_zero_global(void)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 2 * MB);
    BYTE *p = GlobalLock(g);
    CHECK(p != NULL, "GlobalAlloc");
    memset(p, 0xAA, 2 * MB);
    GlobalUnlock(g);
    SIZE_T before = working_set();
    HGLOBAL g2 = GlobalReAlloc(g, 64 * MB, GMEM_MOVEABLE | GMEM_ZEROINIT);
    SIZE_T after = working_set();
    CHECK(g2 == g, "GlobalReAlloc");
    CHECK(after < before + 8 * MB, "GlobalReAlloc(GMEM_ZEROINIT) from 2 to 64 MB touched %u MB", (unsigned)((after - before) >> 20));
    p = GlobalLock(g);
    CHECK(p && is_all(p, 0, 2 * MB, 0xAA) && is_all(p, 2 * MB, 64 * MB, 0), "what was there stays and the rest is zero");
    GlobalUnlock(g);
    CHECK(!GlobalFree(g), "GlobalFree");
}
/* made smaller to all places around the end of a page and larger again: nothing of what the program wrote there comes back */
static void test_zero_exact(HANDLE h)
{
    const SIZE_T full = 2 * MB;
    BYTE *p = HeapAlloc(h, 0, full);
    int dirty = 0;
    CHECK(p != NULL, "HeapAlloc");
    for (SIZE_T cut = 0; p && cut < 0x1400; cut += cut % 0x1000 < 0x140 ? 4 : 0x140) {
        const SIZE_T small = MB + 0x4000 - ((ULONG_PTR)p & 0xFFF) - cut;
        const SIZE_T fill = HeapSize(h, 0, p), next = cut & 4 ? full : small + 0x1800;   /* also inside the pages it has */
        memset(p, 0xAA, fill);
        if (!(p = HeapReAlloc(h, 0, p, small))) break;
        if (!(p = HeapReAlloc(h, HEAP_ZERO_MEMORY, p, next))) break;
        dirty += !is_all(p, small - 64, small, 0xAA) || !is_all(p, small, next, 0);
    }
    CHECK(p && !dirty, "%d blocks were not zero where they had grown", dirty);
    CHECK(HeapFree(h, 0, p), "HeapFree");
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
    test_room_left();
    HANDLE h = HeapCreate(0, 0, 0);
    test_zero_untouched(GetProcessHeap(), 2 * MB);
    test_zero_untouched(h, 2 * MB);
    test_zero_untouched(h, 100 << 10);
    test_zero_global();
    test_zero_exact(GetProcessHeap());
    test_zero_exact(h);
    CHECK(HeapDestroy(h), "HeapDestroy");
    test_nothing_behind();
    test_protected(PAGE_READONLY);
    test_protected(PAGE_NOACCESS);
    if (g_fail) { printf("TEST_HEAP_BIG_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_BIG_1440 OK\n");
    return 0;
}
