/*
 * What a heap does when it grows and when there is no room. Numbers of locks, commits and instructions, so no result depends on the load of the PC.
 *   grow    HEAP3-1: a private heap that grows by blocks of 24000 bytes commits pages (a system call under the heap's lock) a few
 *           times, not with nearly every block; all of a block can be written, small heaps commit no more than before
 *           HDR-2: a thread whose caches have all the memory they may have takes several blocks at once from memory that other threads
 *           freed in larger portions, not one for each lock
 *           HEAP-RES-1 (i386): the address space is full: of the empty slabs kept for four heaps all but 2 MB are the program's to
 *           allocate with VirtualAlloc; the 2 MB are there for the next small blocks
 *           HPU-1 (i386): a view that is refused because its address is in use, or no address of a program, is no lack of room: the heaps
 *           keep their depots
 *   steps   WM5-7: a private heap that grows for blocks of two sizes in turn, with many free chunks that are a little too small for
 *           the smaller one: they are not all looked at with each block (instructions counted by tests/step_count.py)
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
enum { X64 = sizeof(void *) == 8 };
static LONGLONG (WINAPI *p_test)(HANDLE, int);

/* ---- HEAP3-1 */
static BYTE *end_of(void *p) { MEMORY_BASIC_INFORMATION m; return VirtualQuery(p, &m, sizeof m) ? (BYTE *)m.BaseAddress + m.RegionSize : NULL; }
static void test_commits(void)
{
    enum { BLOCKS = 1000 };
    static BYTE *b[BLOCKS];
    HANDLE h = HeapCreate(0, 0, 0);
    BYTE *end = end_of(h);
    HeapAlloc(h, 0, 5000);
    CHECK(end_of(h) - (BYTE *)h <= 0x20000, "%d KB are committed for a heap with one block", (int)((end_of(h) - (BYTE *)h) >> 10));
    int commits = 0;
    for (int i = 0; i < BLOCKS; i++) {
        b[i] = HeapAlloc(h, 0, 24000);
        if (!b[i]) { CHECK(0, "block %d", i); return; }
        memset(b[i], i, 24000);
        BYTE *now = end_of(b[i]);
        commits += now != end;
        end = now;
    }
    printf("%d blocks of 24000 bytes: pages were committed %d times\n", BLOCKS, commits);
    CHECK(commits <= 100, "%d", commits);   /* (79 measured, 977 when each block had its own) */
    for (int i = 0; i < BLOCKS; i++) CHECK(b[i][0] == (BYTE)i && b[i][23999] == (BYTE)i, "block %d", i);
    CHECK(HeapValidate(h, 0, NULL), "the heap");
    for (int i = 0; i < BLOCKS; i++) CHECK(HeapFree(h, 0, b[i]), "block %d", i);
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "%lu", GetLastError());
}

/* ---- HDR-2 */
enum { BYTES = 1000, MANY = 600, TAKE = 64, SIZES = 14 };
static struct { HANDLE heap; int big, small, locks; } g_part;
/* its caches grow: `big` sizes to the most (about 90 KB each of the 1 MB they may have together), 16 (and 32) bytes for finer steps */
static DWORD WINAPI taker(void *a)
{
    static void *b[SIZES + 2][900], *t[7 + TAKE];
    HANDLE h = g_part.heap;
    (void)a;
    for (int i = 0; i < 7; i++) t[i] = HeapAlloc(h, 0, BYTES);   /* (1, 2 and 4 at once: 8 are next, then 16) */
    for (int s = 0; s < g_part.big + g_part.small; s++) {
        SIZE_T n = s < g_part.big ? s < 8 ? 288 + s * 32 : 576 + (s - 8) * 64 : (SIZE_T)16 << (s - g_part.big);
        for (int i = 0; i < 900; i++) b[s][i] = HeapAlloc(h, 0, n);
    }
    LONGLONG before = p_test(h, 0);
    for (int i = 7; i < 7 + TAKE; i++) t[i] = HeapAlloc(h, 0, BYTES);
    g_part.locks = (int)(p_test(h, 0) - before);
    for (int i = 0; i < 7 + TAKE; i++) CHECK(t[i] && HeapFree(h, 0, t[i]), "block %d", i);
    return 0;
}
static void test_portions(void)
{
    static void *b[MANY];
    int most = 0;
    CHECK(p_test != NULL, "TitaniaHeapTest: not run with TITANIA_TEST_HOOKS=1");
    if (!p_test) return;
    for (g_part.big = 8; g_part.big <= 12; g_part.big++) for (g_part.small = 0; g_part.small < 3; g_part.small++) {
        HANDLE h = g_part.heap = HeapCreate(0, 0, 0);   /* (new: what it kept of earlier rounds would take part) */
        for (int r = 0; r < 3; r++) {   /* this thread leaves blocks in larger portions for others */
            for (int i = 0; i < MANY; i++) b[i] = HeapAlloc(h, 0, BYTES);
            for (int i = 0; i < MANY; i++) CHECK(HeapFree(h, 0, b[i]), "block %d", i);
        }
        HANDLE t = CreateThread(NULL, 0, taker, NULL, 0, NULL);
        CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the thread");
        CloseHandle(t);
        if (g_part.locks > most) most = g_part.locks;
        CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "%lu", GetLastError());
    }
    printf("%d blocks for a thread with full caches: %d locks at most\n", TAKE, most);
    CHECK(most <= 24, "%d", most);   /* (9 measured, 57 with a lock for each block) */
}

/* ---- HEAP-RES-1 */
static void *g_hold[32768];
static int g_nhold;
static void test_reserve(void)
{
    enum { SLABS = 120, EACH = SLABS * 31 };   /* 31 blocks of 2000 bytes fill a slab of 64 KB */
    static void *b[EACH];
    HANDLE more[3], h = GetProcessHeap();
    for (int i = 0; i < 3; i++) more[i] = HeapCreate(0, 0, 0);
    for (int i = 0; i < EACH; i++) CHECK((b[i] = HeapAlloc(h, 0, 2000)) != NULL, "block %d", i);
    for (SIZE_T size = 512 << 20; size >= 65536; size /= 2)
        while (g_nhold < 32768 && (g_hold[g_nhold] = VirtualAlloc(NULL, size, MEM_RESERVE, PAGE_NOACCESS))) g_nhold++;
    for (int i = 0; i < EACH; i++) CHECK(HeapFree(h, 0, b[i]), "block %d", i);
    int had = g_nhold, small = 0;
    while (g_nhold < 32768 && (g_hold[g_nhold] = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS))) g_nhold++;
    int got = g_nhold - had;
    while (small < 200 && (b[small] = HeapAlloc(h, 0, 2000))) small++;
    for (int i = 0; i < small; i++) HeapFree(h, 0, b[i]);
    while (g_nhold) VirtualFree(g_hold[--g_nhold], 0, MEM_RELEASE);
    printf("full address space, %d KB of small blocks freed: VirtualAlloc finds %d KB\n", SLABS * 64, got * 64);
    CHECK(got >= SLABS - 32 - 16, "%d of %d pieces of 64 KB", got, SLABS);   /* (32: the 2 MB that stay; 16: slack, the thread's cache and slabs with other blocks; 86 measured, 0 before) */
    CHECK(small == 200, "%d small blocks after that", small);
    for (int i = 0; i < 3; i++) CHECK(HeapDestroy(more[i]), "%lu", GetLastError());
    CHECK(HeapValidate(h, 0, NULL), "the heap");
}

/* ---- HPU-1 */
static void test_refused_view(void)
{
    static void *b[MANY];
    HANDLE h = GetProcessHeap(), map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, NULL);
    void *at = map ? MapViewOfFile(map, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    CHECK(at != NULL, "%lu", GetLastError());
    for (int beyond = 0; beyond <= !X64; beyond++) {   /* (a 64-bit program has 0x90000000) */
        for (int i = 0; i < MANY; i++) b[i] = HeapAlloc(h, 0, BYTES);
        for (int i = 0; i < MANY; i++) CHECK(HeapFree(h, 0, b[i]), "block %d", i);   /* (more than a thread keeps: the depot has them) */
        LONGLONG before = p_test ? p_test(h, 0) : 0;
        void *v = MapViewOfFileEx(map, FILE_MAP_WRITE, 0, 0, 0, beyond ? (void *)(ULONG_PTR)0x90000000 : at);
        DWORD e = GetLastError();
        int locks = (int)((p_test ? p_test(h, 0) : 0) - before);
        printf("a view refused, address %s: %d locks of the heap\n", beyond ? "no program's" : "in use", locks);
        CHECK(!v && (beyond || e == ERROR_INVALID_ADDRESS), "%p, error %lu", v, e);
        CHECK(p_test && !locks, "%d", locks);
    }
    CHECK(UnmapViewOfFile(at) && CloseHandle(map), "%lu", GetLastError());
}

/* ---- WM5-7 */
static int two_sizes(HANDLE h, int rounds)   /* instructions for each block, counted */
{
    int n = 0, locked = 0;
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    for (int i = 0; i < rounds; i++) if (!HeapAlloc(h, 0, i % 2 ? 28000 : 40000)) n = -1;
    int bad = n;
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    CHECK(!bad, "no memory");
    return n / rounds;
}
static void test_two_sizes(void)
{
    enum { CHUNKS = 600, ROUNDS = 40 };
    static void *small[CHUNKS];
    HANDLE h = HeapCreate(0, 0, 0);
    int with, without;
    for (int i = 0; i < CHUNKS; i++) { small[i] = HeapAlloc(h, 0, 24700); HeapAlloc(h, 0, 17000); }
    for (int i = 0; i < ROUNDS; i++) HeapAlloc(h, 0, i % 2 ? 28000 : 40000);
    without = two_sizes(h, ROUNDS);
    for (int i = 0; i < CHUNKS; i++) CHECK(HeapFree(h, 0, small[i]), "block %d", i);
    with = two_sizes(h, ROUNDS);
    printf("a block of 28000 or 40000 bytes in turn: %d instructions, %d with %d free chunks that are too small\n", without, with, CHUNKS);
    CHECK(with <= without + 5000, "%d, %d", without, with);   /* (322 more measured, 9000 when all were looked at each time) */
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "%lu", GetLastError());
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    p_test = (LONGLONG (WINAPI *)(HANDLE, int))(void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaHeapTest");
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "grow")) {
        test_commits();
        test_portions();
        test_refused_view();
        if (!X64) test_reserve();   /* (a 64-bit program cannot fill its address space) */
    } else if (!strcmp(part, "steps")) {
        test_two_sizes();
    } else { printf("grow or steps\n"); return 2; }
    printf(fails ? "TEST_HEAP_GROW_1440 %s: %d FAILED\n" : "TEST_HEAP_GROW_1440 %s OK\n", part, fails);
    return fails != 0;
}
