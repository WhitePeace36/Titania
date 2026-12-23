/*
 * Blocks of the heap that have pages of their own. Speed is pinned by what load cannot change: how often a block moves and how
 * much memory was touched, never by a clock.
 * 1. a block that grows in small steps moves a few times, not at every page (PERF-1); its size, what is in it and what
 *    HEAP_REALLOC_IN_PLACE_ONLY, HeapWalk and HeapValidate say stay right, and what it gives up goes back to the system
 * 2. HEAP_ZERO_MEMORY and GMEM_ZEROINIT do not touch pages that are zero already (R12), and all that is new is zero
 * 3. no other block comes to lie behind a big one: making that smaller took its memory away
 * 4. a program may write-protect the page on which its block starts (HF-1). (Last: its failure is a crash), and one that
 *    GlobalReAlloc(GMEM_ZEROINIT) fills at that moment, or one of a block that it frees then: that is an access violation of
 *    the program's
 * Run as "kept" (TITANIA_TEST_HOOKS=1), what the heap keeps of freed memory:
 * 5. a program that frees and allocates the same large blocks in turn has no page faults for them (HEAP-RET-2); what is kept is
 *    zero where it has to be, can be written, cannot be read while it is free, and goes before the address space is full
 * 6. once calls had to wait for the heap's lock, a thread that frees and allocates one of 16 KB to 1 MB takes it no more (SCALE-6),
 *    and the freed one is a free block for all calls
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

/* ---- 5. */
static DWORD faults(void)
{
    PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc };
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc), "GetProcessMemoryInfo");
    return pmc.PageFaultCount;
}
static SIZE_T committed(void)
{
    MEMORY_BASIC_INFORMATION m;
    SIZE_T n = 0;
    for (BYTE *a = NULL; VirtualQuery(a, &m, sizeof m); a = (BYTE *)m.BaseAddress + m.RegionSize) {
        if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE) n += m.RegionSize;
        if ((BYTE *)m.BaseAddress + m.RegionSize < a) break;
    }
    return n;
}
static void test_rounds(HANDLE h, const char *name, SIZE_T size, int count)
{
    BYTE *p[64];
    DWORD first = 0;
    for (int r = 0; r < 10; r++) {
        if (r == 2) first = faults();
        for (int i = 0; i < count; i++) {
            CHECK((p[i] = HeapAlloc(h, 0, size)) != NULL, "HeapAlloc");
            if (!p[i]) return;
            for (SIZE_T k = 0; k < size; k += 4096) p[i][k] = 1;
        }
        for (int i = 0; i < count; i++) CHECK(HeapFree(h, 0, p[i]), "HeapFree");
    }
    first = faults() - first;
    CHECK(first <= 8 * count * (size >> 12) / 8, "%s: 8 rounds with %d blocks of %u KB took %lu page faults", name, count, (unsigned)(size >> 10), first);
}
static void test_used_again(HANDLE h, const char *name)
{
    DWORD was;
    for (int k = 0; k < 4; k++) {
        const SIZE_T n = 2 * MB;
        BYTE *p = HeapAlloc(h, 0, n);
        CHECK(p != NULL, "HeapAlloc");
        memset(p, 0xAA, n);
        CHECK(state_of(p) == MEM_COMMIT, "a block of 2 MB");
        BYTE *page = (BYTE *)(((ULONG_PTR)p + MB) & ~(ULONG_PTR)0xFFF);
        CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &was), "VirtualProtect");
        CHECK(HeapFree(h, 0, p), "HeapFree");
        CHECK(IsBadReadPtr(p, 1) && IsBadReadPtr(page, 1) && state_of(p) == MEM_FREE, "%s: a freed block of 2 MB is still there", name);
        SetLastError(0);
        CHECK(!HeapFree(h, 0, p) && GetLastError() == ERROR_NOACCESS, "%s: freed twice (%lu)", name, GetLastError());
        BYTE *q = HeapAlloc(h, k == 0 ? HEAP_ZERO_MEMORY : 0, n - 0x8000);
        CHECK(q != NULL, "HeapAlloc");
        if (k == 0) CHECK(is_all(q, 0, n - 0x8000, 0), "%s: HEAP_ZERO_MEMORY", name);
        memset(q, 0xBB, n - 0x8000);
        SIZE_T from = n - 0x8000;
        if (k == 2) { from = MB + 100; CHECK(HeapReAlloc(h, 0, q, from) == q, "made smaller"); }
        q = HeapReAlloc(h, HEAP_ZERO_MEMORY, q, k == 3 ? 3 * MB : n);
        CHECK(q && is_all(q, 0, from, 0xBB) && is_all(q, from, k == 3 ? 3 * MB : n, 0), "%s: HeapReAlloc(HEAP_ZERO_MEMORY), case %d", name, k);
        CHECK(HeapFree(h, 0, q) && HeapValidate(h, 0, NULL), "%s: the heap, case %d", name, k);
    }
}
/* what other blocks were in is zero for HEAP_ZERO_MEMORY */
static void test_zero_again(HANDLE h, const char *name)
{
    BYTE *p[16];
    int dirty = 0;
    for (int r = 0; r < 3; r++) {
        for (int i = 0; i < 16; i++) { p[i] = HeapAlloc(h, HEAP_ZERO_MEMORY, 400 << 10); dirty += !p[i] || !is_all(p[i], 0, 400 << 10, 0); if (p[i]) memset(p[i], 0xAA, 400 << 10); }
        for (int i = 0; i < 16; i++) CHECK(HeapFree(h, 0, p[i]), "HeapFree");
    }
    CHECK(!dirty, "%s: %d blocks of 400 KB were not zero", name, dirty);
}
/* a 32-bit program that has used up its address space gets the room of blocks it freed */
static void test_no_room(HANDLE h, const char *name)
{
    static void *hold[8192];
    BYTE *p[8];
    void *v[8];
    int n = 0, got = 0;
    if (sizeof(void *) == 8) return;
    for (int i = 0; i < 8; i++) CHECK((p[i] = HeapAlloc(h, 0, 400 << 10)) != NULL, "HeapAlloc");
    for (SIZE_T size = 512 * MB; size >= 65536; size /= 2)
        while (n < 8192 && (hold[n] = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS))) n++;
    for (int i = 0; i < 8; i++) CHECK(HeapFree(h, 0, p[i]), "HeapFree");
    while (got < 8 && (v[got] = VirtualAlloc(NULL, MB, MEM_RESERVE, PAGE_NOACCESS))) got++;
    for (int i = 0; i < got; i++) VirtualFree(v[i], 0, MEM_RELEASE);
    while (n) VirtualFree(hold[--n], 0, MEM_RELEASE);
    CHECK(got >= 1, "%s: no room for 1 MB after 3 MB of blocks were freed", name);
}

/* ---- 6. */
static LONGLONG (WINAPI *p_test)(HANDLE, int);
static HANDLE g_step[4];
static BYTE *g_ours;
static DWORD WINAPI keeps_one(void *h)   /* has freed a block and waits */
{
    g_ours = HeapAlloc(h, 0, 40000);
    CHECK(g_ours && HeapFree(h, 0, g_ours), "HeapFree");
    SetEvent(g_step[0]);
    WaitForSingleObject(g_step[1], INFINITE);
    return 0;
}
static volatile LONG g_here;
static HANDLE g_start;
static DWORD WINAPI one_pair(void *h)
{
    InterlockedIncrement(&g_here);
    WaitForSingleObject(g_start, INFINITE);
    CHECK(HeapFree(h, 0, HeapAlloc(h, 0, 40000)), "HeapFree");
    return 0;
}
/* 64 threads that wait for the heap's lock, however busy the machine is */
static void contend(HANDLE h, const char *name)
{
    HANDLE t[64];
    g_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_here = 0;
    for (int i = 0; i < 64; i++) CHECK((t[i] = CreateThread(NULL, 64 * 1024, one_pair, h, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL)) != NULL, "CreateThread");
    while (g_here < 64) Sleep(1);   /* (the start of a thread needs the process heap, too) */
    CHECK(HeapLock(h), "HeapLock");
    SetEvent(g_start);
    for (int i = 0; i < 1000 && p_test(h, 4) < 64; i++) Sleep(1);
    CHECK(HeapUnlock(h), "HeapUnlock");
    for (int i = 0; i < 64; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    CloseHandle(g_start);
    CHECK(p_test(h, 4) == 64, "%s: 64 threads waited %lld times", name, p_test(h, 4));
}
static int busy_blocks(HANDLE h, const void *p)
{
    PROCESS_HEAP_ENTRY e = { 0 };
    int n = 0;
    while (HeapWalk(h, &e)) n += (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && e.lpData == p;
    CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "HeapWalk: %lu", GetLastError());
    return n;
}
static void test_pairs(HANDLE h, const char *name)
{
    static const SIZE_T sizes[] = { 17000, 40000, 300000, 1000000 / (sizeof(void *) == 8 ? 1 : 2) };
    for (int i = 0; i < 4; i++) {
        const SIZE_T n = sizes[i];
        int bad = 0, locked = 0;
        HeapCompact(h, 0);
        CHECK(HeapFree(h, 0, HeapAlloc(h, 0, n)) && p_test(h, 3) == 1, "%s: the thread keeps %lld blocks", name, p_test(h, 3));
        for (int k = 0; k < 1000; k++) {
            BYTE *p = HeapAlloc(h, k % 100 ? 0 : HEAP_ZERO_MEMORY, n);
            locked += p_test(h, 3) != 0;
            bad += !p || HeapSize(h, 0, p) != n || (k % 100 == 0 && !is_all(p, 0, n, 0));
            if (p) { p[0] = p[n / 2] = p[n - 1] = 0x33; bad += !HeapFree(h, 0, p); }
            locked += p_test(h, 3) != 1;
        }
        CHECK(!locked, "%s: 2000 calls for blocks of %u bytes took the lock %d times", name, (unsigned)n, locked);
        CHECK(!bad, "%s: %d bad blocks of %u bytes", name, bad, (unsigned)n);
    }
    /* freed: no block for any call, and room for the one before it */
    BYTE *a = HeapAlloc(h, 0, 40000), *b = HeapAlloc(h, 0, 40000), *held[64];
    int n = 0;
    for (; n < 64 && a && b && (b < a || b - a > 40100); n++) { held[n] = a; a = b; b = HeapAlloc(h, 0, 40000); }   /* (the first ones may lie anywhere) */
    CHECK(a && b > a && b - a < 40100, "%s: no neighbours", name);
    CHECK(HeapFree(h, 0, b), "HeapFree");
    SetLastError(0);
    CHECK(!HeapFree(h, 0, b) && GetLastError() == ERROR_INVALID_PARAMETER, "%s: freed twice (%lu)", name, GetLastError());
    CHECK(!HeapValidate(h, 0, b) && HeapValidate(h, 0, a) && HeapValidate(h, 0, NULL), "%s: HeapValidate", name);
    CHECK(HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, a, 70000) == a && HeapSize(h, 0, a) == 70000, "%s: does not grow into the freed block after it", name);
    CHECK(HeapFree(h, 0, a), "HeapFree");
    while (n) CHECK(HeapFree(h, 0, held[--n]), "HeapFree");
    CHECK(!busy_blocks(h, a) && HeapValidate(h, 0, NULL), "%s: HeapWalk", name);

    /* freed on another thread, which is still there */
    HANDLE t = CreateThread(NULL, 0, keeps_one, h, 0, NULL);
    WaitForSingleObject(g_step[0], INFINITE);
    CHECK(HeapValidate(h, 0, NULL) && !HeapValidate(h, 0, g_ours) && !busy_blocks(h, g_ours), "%s: a block that another thread freed", name);
    SetEvent(g_step[1]);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(HeapValidate(h, 0, NULL), "%s: after the end of that thread", name);
}
/* idle threads: only some of the process keep blocks, and others may when those have ended, however they did */
#define IDLE 80
static volatile LONG g_keep;
static DWORD WINAPI keeps_and_waits(void *h)
{
    CHECK(HeapFree(h, 0, HeapAlloc(h, 0, 40000)), "HeapFree");
    if (p_test(h, 3)) InterlockedIncrement(&g_keep);
    ReleaseSemaphore(g_step[2], 1, NULL);
    WaitForSingleObject(g_step[3], INFINITE);
    return 0;
}
static void test_idle(HANDLE h)
{
    const int most = sizeof(void *) == 8 ? 64 : 16;
    HANDLE t[IDLE];
    g_step[2] = CreateSemaphoreW(NULL, 0, IDLE, NULL); g_step[3] = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int r = 0; r < 4; r++) {
        g_keep = 0;
        ResetEvent(g_step[3]);
        for (int i = 0; i < IDLE; i++) CHECK((t[i] = CreateThread(NULL, 64 * 1024, keeps_and_waits, h, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL)) != NULL, "CreateThread");
        for (int i = 0; i < IDLE; i++) WaitForSingleObject(g_step[2], INFINITE);
        CHECK(g_keep <= most && g_keep >= most - 1, "round %d: %ld of %d idle threads keep blocks", r, g_keep, IDLE);   /* (this thread may be one) */
        if (r & 1) for (int i = 0; i < IDLE; i++) CHECK(TerminateThread(t[i], 0), "TerminateThread");
        else SetEvent(g_step[3]);
        for (int i = 0; i < IDLE; i++) { WaitForSingleObject(t[i], INFINITE); CloseHandle(t[i]); }
    }
    CHECK(HeapValidate(h, 0, NULL), "the heap");
}
/* a heap goes while blocks of it are kept, and another one is made in its place */
static void test_heap_gone(void)
{
    for (int i = 0; i < 20; i++) {
        HANDLE h = HeapCreate(0, 0, 0);
        BYTE *p[4];
        if (i < 3 && p_test) contend(h, "a new heap");
        for (int k = 0; k < 4; k++) { p[k] = HeapAlloc(h, 0, 40000); CHECK(p[k] != NULL, "HeapAlloc"); memset(p[k], 0x77, 40000); }
        for (int k = 0; k < 4; k++) CHECK(HeapReAlloc(h, 0, p[k], 40000 - k) && HeapSize(h, 0, p[k]) == 40000u - k, "a block of a new heap");
        CHECK(HeapValidate(h, 0, NULL), "the new heap");
        for (int k = 0; k < 4; k++) CHECK(HeapFree(h, 0, p[k]), "HeapFree");
        CHECK(HeapDestroy(h), "HeapDestroy");
    }
}

static int kept(void)
{
    HANDLE hs[2] = { GetProcessHeap(), HeapCreate(0, 0, 0) };
    static const char *const names[] = { "the process heap", "a private heap" };
    p_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaHeapTest");
    g_step[0] = CreateEventW(NULL, FALSE, FALSE, NULL); g_step[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(p_test != NULL, "no TitaniaHeapTest (TITANIA_TEST_HOOKS=1 is not set?)");
    for (int i = 0; i < 2; i++) {
        test_rounds(hs[i], names[i], 64 << 10, 64);
        test_rounds(hs[i], names[i], 400 << 10, 16);
        test_used_again(hs[i], names[i]);
        test_zero_again(hs[i], names[i]);
        test_no_room(hs[i], names[i]);
        if (p_test) { contend(hs[i], names[i]); test_pairs(hs[i], names[i]); }
    }
    if (p_test) test_idle(hs[1]);
    CHECK(HeapDestroy(hs[1]), "HeapDestroy");
    test_heap_gone();
    printf(g_fail ? "TEST_HEAP_BIG_1440 KEPT FAILED (%d)\n" : "TEST_HEAP_BIG_1440 KEPT OK\n", g_fail);
    return g_fail != 0;
}

/* one thread makes a block larger where it is, another one write-protects a page of what is new, on and off */
static BYTE *volatile g_page;
static volatile LONG g_stop, g_in_call, g_raised, g_wrong;
static LONG CALLBACK protected_page(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (r->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF) != (ULONG_PTR)g_page) return EXCEPTION_CONTINUE_SEARCH;
    if (g_in_call) { g_raised++; g_wrong += r->ExceptionInformation[0] != 1 || r->NumberParameters != 2; }
    return EXCEPTION_CONTINUE_EXECUTION;   /* (once more: the page is writable again soon) */
}
static DWORD WINAPI protects(void *a)
{
    DWORD was;
    while (!g_stop) { VirtualProtect(g_page, 1, PAGE_READONLY, &was); VirtualProtect(g_page, 1, PAGE_READWRITE, &was); }
    return a != NULL;
}
static void test_protected_growth(void)
{
    const SIZE_T small = 100000, large = 480000;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, large);
    BYTE *p = GlobalLock(g);
    int moved = 0, bad = 0;
    CHECK(p != NULL, "GlobalAlloc");
    memset(p, 0xAA, large);
    GlobalUnlock(g);
    g_page = (BYTE *)(((ULONG_PTR)p + 400000) & ~(ULONG_PTR)0xFFF);
    void *handler = AddVectoredExceptionHandler(1, protected_page);
    HANDLE t = CreateThread(NULL, 0, protects, NULL, 0, NULL);
    for (int i = 0; i < 1000; i++) {
        moved += GlobalReAlloc(g, small, GMEM_MOVEABLE) != g;
        g_in_call = 1;
        moved += GlobalReAlloc(g, large, GMEM_MOVEABLE | GMEM_ZEROINIT) != g || GlobalLock(g) != p;
        g_in_call = 0;
        GlobalUnlock(g);
        if (moved) break;
        bad += GlobalSize(g) != large || !is_all(p, small - 64, small, 0xAA) || !is_all(p, small, large, 0);
        memset(p + small, 0xAA, large - small);
    }
    g_stop = 1;
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    RemoveVectoredExceptionHandler(handler);
    printf("a page protected while a block grows: %ld access violations\n", g_raised);
    CHECK(!moved, "the block moved: nothing is tested");
    CHECK(g_raised > 0 && !g_wrong, "%ld access violations, %ld of them no write", g_raised, g_wrong);
    CHECK(!bad, "%d times the block was not right", bad);
    CHECK(!GlobalFree(g) && HeapValidate(GetProcessHeap(), 0, NULL), "the heap");
}

/* a program write-protects a page of a block and frees the block; GlobalReAlloc(GMEM_ZEROINIT) gives that memory to another handle.
 * The program's handler makes the page writable, and the call goes on (HEAP-REGION-1) */
static LONG CALLBACK make_writable(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    DWORD was;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (r->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF) != (ULONG_PTR)g_page) return EXCEPTION_CONTINUE_SEARCH;
    g_raised++;
    g_wrong += r->ExceptionInformation[0] != 1 || r->NumberParameters != 2;
    return VirtualProtect(g_page, 1, PAGE_READWRITE, &was) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static void test_protected_and_freed(int discarded)
{
    const char *const what = discarded ? "a discarded handle" : "a block that moves";
    const SIZE_T size = 100000, old = discarded ? 0 : 1000;
    HGLOBAL freed = GlobalAlloc(GMEM_MOVEABLE, size), g = GlobalAlloc(GMEM_MOVEABLE, 1000);
    BYTE *p = GlobalLock(freed), *q = GlobalLock(g);
    DWORD was;
    CHECK(p && q, "GlobalAlloc");
    memset(p, 0xAA, size);
    memset(q, 0x55, 1000);
    GlobalUnlock(freed); GlobalUnlock(g);
    if (discarded) CHECK(GlobalReAlloc(g, 0, GMEM_MOVEABLE) == g && (GlobalFlags(g) & GMEM_DISCARDED), "discard");
    g_page = (BYTE *)(((ULONG_PTR)p + size / 2) & ~(ULONG_PTR)0xFFF);
    g_raised = g_wrong = 0;
    CHECK(VirtualProtect(g_page, 1, PAGE_READONLY, &was) && !GlobalFree(freed), "protect and free");
    void *handler = AddVectoredExceptionHandler(1, make_writable);
    CHECK(GlobalReAlloc(g, size, GMEM_MOVEABLE | GMEM_ZEROINIT) == g, "%s: GlobalReAlloc", what);
    RemoveVectoredExceptionHandler(handler);
    q = GlobalLock(g);
    CHECK(q && q <= g_page && g_page < q + size, "%s: %p is not where the freed block was (%p): nothing is tested", what, q, p);
    CHECK(g_raised == 1 && !g_wrong, "%s: %ld access violations, %ld of them no write", what, g_raised, g_wrong);
    CHECK(q && GlobalSize(g) == size && is_all(q, 0, old, 0x55) && is_all(q, old, size, 0), "%s: what is in it", what);
    GlobalUnlock(g);
    CHECK(!GlobalFree(g) && HeapValidate(GetProcessHeap(), 0, NULL), "the heap");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* (a crash of the runtime keeps what was printed) */
    if (argc > 1 && !strcmp(argv[1], "kept")) return kept();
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
    test_protected_growth();
    test_protected_and_freed(0);
    test_protected_and_freed(1);
    if (g_fail) { printf("TEST_HEAP_BIG_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_BIG_1440 OK\n");
    return 0;
}
