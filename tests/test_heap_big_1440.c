/*
 * Blocks of the heap that have pages of their own. Speed is pinned by what load cannot change: how often a block moves and how
 * much memory was touched, never by a clock.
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
    test_nothing_behind();
    test_protected(PAGE_READONLY);
    test_protected(PAGE_NOACCESS);
    if (g_fail) { printf("TEST_HEAP_BIG_1440 FAILED (%d)\n", g_fail); return 1; }
    printf("TEST_HEAP_BIG_1440 OK\n");
    return 0;
}
