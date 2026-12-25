/* Finding free addresses, sections and placeholders, by group (one run line each):
 *   answers  MAPLOW-1: a large-address-aware 32-bit program gets the lowest gap below 2 GiB that fits, also after 2 GiB were full; VMX-7:
 *            MEM_TOP_DOWN with limits the highest one; VMX-5: pages of a SEC_RESERVE section that were committed through one view
 *            come to another view together; VMX-9, CORE-8: placeholders as recorded (Windows 11 26100: own-tests core_ntdll_614.c:400
 *            and 402, RUN20 DN 4); HID-1: the runtime's own memory stays hidden, however many pieces it has
 *            and what is not used of its list takes no memory
 *   steps    MAPLOW-1, VMX-6, VMX-7: what the search and VirtualQuery cost, counted by tests/step_count.py */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)
enum { X64 = sizeof(void *) == 8, KB64 = 0x10000, MB = 1 << 20, BLOCKS = 3000 };
#define REPLACE_PLACEHOLDER 0x4000
#define RESERVE_PLACEHOLDER 0x40000
#define PRESERVE_PLACEHOLDER 2
typedef struct { DWORD64 type; union { DWORD64 number; void *pointer; }; } EXTENDED;
typedef struct { void *lowest, *highest; SIZE_T alignment; } LIMITS;
static NTSTATUS (WINAPI *alloc_ex)(HANDLE, void **, SIZE_T *, ULONG, ULONG, EXTENDED *, ULONG);
static NTSTATUS (WINAPI *nt_free)(HANDLE, void **, SIZE_T *, ULONG);
static NTSTATUS (WINAPI *map_section)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
#define SELF GetCurrentProcess()

static __attribute__((noinline)) void step(void) { __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory"); }
static __attribute__((noinline)) int done(void)
{
    int n, locked;
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static BYTE *reserve(SIZE_T n) { return VirtualAlloc(NULL, n, MEM_RESERVE, PAGE_READWRITE); }
static BYTE *top_down(SIZE_T n, ULONG_PTR lowest, ULONG_PTR highest)
{
    LIMITS l = { (void *)lowest, (void *)highest, MB };
    EXTENDED e = { 1, { .pointer = &l } };
    void *p = NULL;
    NTSTATUS st = alloc_ex(SELF, &p, &n, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, &e, 1);
    CHECK(!st && p, "%#lx", (long)st);
    return p;
}

/* blocks next to each other that the kernel does not join: every second one is read-only */
static BYTE *block[BLOCKS];
static void take_blocks(void)
{
    for (int i = 0; i < BLOCKS; i++) CHECK((block[i] = VirtualAlloc(NULL, KB64, MEM_RESERVE | MEM_COMMIT, i & 1 ? PAGE_READONLY : PAGE_READWRITE)) != NULL, "%d", i);
}
static void free_blocks(void) { for (int i = 0; i < BLOCKS; i++) if (block[i]) CHECK(VirtualFree(block[i], 0, MEM_RELEASE), "%d", i); }
static void lowest(void)
{
    take_blocks();
    static const int gone[] = { 100, 1500, 2900 };
    BYTE *was[3], *big, *p;
    for (int i = 0; i < 3; i++) { was[i] = block[gone[i]]; CHECK(VirtualFree(was[i], 0, MEM_RELEASE), "%d", i); }
    big = reserve(2 * KB64);   /* fits into none of them */
    for (int i = 0; i < 3; i++) CHECK(big && (big + 2 * KB64 <= was[i] || big >= was[i] + KB64), "%p", big);
    p = VirtualAlloc(was[1], KB64, MEM_RESERVE, PAGE_READWRITE);   /* taken by address */
    CHECK(p == was[1], "%p", p);
    CHECK((p = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) == was[0], "%p, free %p", p, was[0]);
    CHECK((block[gone[2]] = reserve(KB64)) == was[2], "%p, free %p", block[gone[2]], was[2]);
    CHECK(VirtualFree(was[1], 0, MEM_RELEASE) && (block[gone[1]] = reserve(0x3000)) == was[1], "%p, free %p", block[gone[1]], was[1]);
    CHECK(VirtualFree(was[0], 0, MEM_RELEASE) && VirtualFree(block[101], 0, MEM_RELEASE), "two side by side");
    CHECK((p = reserve(2 * KB64)) == was[0], "%p, free %p", p, was[0]);
    block[100] = p; block[101] = NULL;
    CHECK(VirtualFree(big, 0, MEM_RELEASE), "%p", big);
    free_blocks();
    if (X64) return;
    /* 2 GiB full: above them; as soon as there is room below again, there */
    static BYTE *full[64];
    int n = 0;
    while (n < 64 && (full[n] = reserve(64 * MB)) && (ULONG_PTR)full[n] < 0x80000000u) n++;
    CHECK(n > 8 && n < 64 && full[n], "%d", n);
    if (n <= 8 || n == 64) return;
    CHECK(VirtualFree(full[n], 0, MEM_RELEASE), "%d", n);
    for (int i = 0; i < 140; i++) {
        CHECK((p = reserve(64 * MB)) && (ULONG_PTR)p >= 0x80000000u, "%d: %p", i, p);
        if (p) VirtualFree(p, 0, MEM_RELEASE);
    }
    CHECK(VirtualFree(full[5], 0, MEM_RELEASE) && (p = reserve(64 * MB)) == full[5], "%p, free %p", p, full[5]);
    for (int i = 0; i < n; i++) CHECK(VirtualFree(full[i], 0, MEM_RELEASE), "%d", i);
}
static void highest(void)
{
    const ULONG_PTR end = X64 ? 0x4FFFFFFFFFF : 0xBFFFFFFF;   /* (x64: from 6 TB on the runtime has its own memory) */
    /* Win11 26100 (RUN21 sweep327): LowestStartingAddress must be a multiple of Alignment (0x10000 with 1 MiB -> 0xC000000D). */
    {
        LIMITS bad = { (void *)KB64, (void *)end, MB };
        EXTENDED eb = { 1, { .pointer = &bad } };
        void *bp = NULL;
        SIZE_T bn = MB;
        NTSTATUS bst = alloc_ex(SELF, &bp, &bn, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, &eb, 1);
        CHECK(bst == (NTSTATUS)0xC000000D && !bp, "misaligned lowest st=%#lx p=%p", (long)bst, bp);
        if (bp) VirtualFree(bp, 0, MEM_RELEASE);
    }
    BYTE *a = top_down(MB, MB, end), *b = top_down(MB, MB, end), *p;
    CHECK(b < a && !((ULONG_PTR)a & (MB - 1)), "%p %p", a, b);
    int higher = 0;
    if (a) for (p = a + MB; p && (ULONG_PTR)p < end && higher < 4096; p += MB, higher++) {
        void *q = VirtualAlloc(p, MB, MEM_RESERVE, PAGE_READWRITE);
        CHECK(!q, "%p was free above %p", q, a);
        if (q) { VirtualFree(q, 0, MEM_RELEASE); break; }
    }
    CHECK(VirtualFree(a, 0, MEM_RELEASE) && (p = top_down(MB, MB, end)) == a, "%p, free %p", p, a);
    VirtualFree(a, 0, MEM_RELEASE);
    VirtualFree(b, 0, MEM_RELEASE);
    /* the only free place lies at the lower end */
    BYTE *room = reserve(200 * MB);
    ULONG_PTR lo = ((ULONG_PTR)room + MB - 1) & ~(ULONG_PTR)(MB - 1);
    CHECK(room && VirtualFree(room, 0, MEM_RELEASE) && VirtualAlloc((void *)(lo + MB), 190 * MB, MEM_RESERVE, PAGE_READWRITE), "%p", room);
    CHECK((p = top_down(MB, lo, lo + 191 * MB - 1)) == (BYTE *)lo, "%p, free %#Ix", p, lo);
    VirtualFree((void *)(lo + MB), 0, MEM_RELEASE);
    VirtualFree(p, 0, MEM_RELEASE);
}

/* the host's mappings in [a, a + n) */
static int mappings(const BYTE *a, SIZE_T n)
{
    static char text[1 << 20];
    DWORD got = 0, all = 0;
    HANDLE f = CreateFileA("Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "maps");
    while (all < sizeof text - 1 && ReadFile(f, text + all, sizeof text - 1 - all, &got, NULL) && got) all += got;
    CloseHandle(f);
    int found = 0;
    for (char *l = strtok(text, "\n"); l; l = strtok(NULL, "\n")) {
        unsigned long long b = 0;
        if (sscanf(l, "%llx-", &b) == 1 && b >= (ULONG_PTR)a && b < (ULONG_PTR)a + n) found++;
    }
    return found;
}
static DWORD state_at(const void *p) { MEMORY_BASIC_INFORMATION m = { 0 }; VirtualQuery(p, &m, sizeof m); return m.State; }
static void two_views(void)
{
    enum { SIZE = 8 * MB };
    HANDLE s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, SIZE, NULL);
    BYTE *a = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0), *b = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0), *c = MapViewOfFile(s, FILE_MAP_READ, 0, 2 * MB, 2 * MB);
    CHECK(a && b && c, "%p %p %p", a, b, c);
    if (!a || !b || !c) return;
    DWORD old;
    CHECK(VirtualAlloc(a + MB + 0x3000, 4 * MB, MEM_COMMIT, PAGE_READWRITE) != NULL, "commit");
    for (int i = 0; i < 4 * MB; i += 0x1000) a[MB + 0x3000 + i] = (BYTE)(i >> 12 | 1);
    const int before = mappings(b, SIZE);
    int sum = 0;
    for (int i = 4 * MB - 0x2000; i >= 0; i -= 0x2000) sum += b[MB + 0x3000 + i] == (BYTE)(i >> 12 | 1);
    const int more = mappings(b, SIZE) - before;
    printf("mappings after every second of 1024 pages was read: %d more\n", more);
    CHECK(sum == 512, "%d", sum);
    CHECK(more < 16, "%d", more);
    sum = 0;   /* a view that begins and ends within the run */
    for (int i = 0; i < 2 * MB; i += 0x1000) sum += c[i] == a[2 * MB + i];
    CHECK(sum == 512, "%d", sum);
    CHECK(state_at(b + MB + 0x2000) == MEM_RESERVE && state_at(b + MB + 0x3000) == MEM_COMMIT, "the beginning of the run");
    CHECK(state_at(b + 5 * MB + 0x2000) == MEM_COMMIT && state_at(b + 5 * MB + 0x3000) == MEM_RESERVE, "its end");
    /* a page in the middle that b protected keeps its protection when b gets more */
    CHECK(VirtualProtect(b + 5 * MB, 0x1000, PAGE_NOACCESS, &old) && old == PAGE_READWRITE, "%#lx", old);
    CHECK(VirtualAlloc(a + 5 * MB + 0x3000, MB, MEM_COMMIT, PAGE_READWRITE) != NULL, "commit");
    a[5 * MB + 0x3000] = 77;
    b[6 * MB] = 78;
    CHECK(b[5 * MB + 0x3000] == 77 && a[6 * MB] == 78, "%d %d", b[5 * MB + 0x3000], a[6 * MB]);
    CHECK(VirtualProtect(b + 5 * MB, 0x1000, PAGE_READWRITE, &old) && old == PAGE_NOACCESS, "%#lx", old);
    CHECK(state_at(b + 6 * MB + 0x3000) == MEM_RESERVE, "%#lx", state_at(b + 6 * MB + 0x3000));
    UnmapViewOfFile(a); UnmapViewOfFile(b); UnmapViewOfFile(c);
    CloseHandle(s);
}
static void placeholders(void)
{
    void *p = NULL, *q;
    SIZE_T n = 2 * KB64, half = KB64, zero = 0;
    NTSTATUS st = alloc_ex(SELF, &p, &n, MEM_RESERVE | RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    CHECK(!st, "%#lx", (long)st);
    CHECK((st = nt_free(SELF, &p, &n, MEM_DECOMMIT)) == (NTSTATUS)0xC00000A0, "%#lx", (long)st);
    SetLastError(0);
    CHECK(!VirtualFree(p, n, MEM_DECOMMIT) && GetLastError() == ERROR_INVALID_ADDRESS, "VirtualFree");
    const ULONG physical = MEM_RESERVE | REPLACE_PLACEHOLDER | MEM_PHYSICAL;
    CHECK((st = alloc_ex(SELF, &p, &n, physical, PAGE_READONLY, NULL, 0)) == (NTSTATUS)0xC000009A, "%#lx", (long)st);
    CHECK((st = alloc_ex(SELF, &p, &half, physical, PAGE_READWRITE, NULL, 0)) == (NTSTATUS)0xC0000018, "%#lx", (long)st);
    MEMORY_BASIC_INFORMATION m = { 0 };
    ULONG_PTR pages = 1, pfn = 0;
    const BOOL have = AllocateUserPhysicalPages(SELF, &pages, &pfn) && pages == 1;   /* (needs a privilege) */
    for (int round = 0; round < 2; round++) {
        CHECK((st = alloc_ex(SELF, &p, &n, physical, PAGE_READWRITE, NULL, 0)) == 0, "%#lx", (long)st);
        CHECK(VirtualQuery(p, &m, sizeof m) && m.AllocationBase == p && m.AllocationProtect == PAGE_READWRITE && m.RegionSize == n, "%p %#lx %#Ix", m.AllocationBase, m.AllocationProtect, m.RegionSize);
        if (have && !st) {
            CHECK(MapUserPhysicalPages(p, 1, &pfn), "map");
            if (round) CHECK(*(int *)p == 1234, "%d", *(int *)p);
            *(int *)p = 1234;
        }
        q = p;
        if (!round) CHECK((st = nt_free(SELF, &q, &n, MEM_RELEASE | PRESERVE_PLACEHOLDER)) == 0, "%#lx", (long)st);
    }
    CHECK((st = nt_free(SELF, &q, &zero, MEM_RELEASE)) == 0, "%#lx", (long)st);
    if (have) FreeUserPhysicalPages(SELF, &pages, &pfn);
}
/* the bytes of private memory in use that VirtualQuery shows */
static ULONGLONG shown(void)
{
    ULONGLONG sum = 0;
    MEMORY_BASIC_INFORMATION m;
    for (BYTE *p = NULL; VirtualQuery(p, &m, sizeof m) == sizeof m && (BYTE *)m.BaseAddress + m.RegionSize > p; p = (BYTE *)m.BaseAddress + m.RegionSize)
        if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE) sum += m.RegionSize;
    return sum;
}
static void hidden(void)
{
    enum { WATCHES = 8400 };   /* each one with a page of the runtime behind it, once its written pages are protected */
    static BYTE *w[WATCHES];
    DWORD old;
    const ULONGLONG before = shown();
    for (int i = 0; i < WATCHES; i++) {
        w[i] = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        CHECK(w[i], "%d", i);
        if (!w[i]) return;
        w[i][0] = 1;
        CHECK(VirtualProtect(w[i], 0x1000, PAGE_READONLY, &old), "%d", i);
    }
    const LONGLONG more = (LONGLONG)(shown() - before) - WATCHES * 0x1000ll;
    printf("memory of the runtime that VirtualQuery shows: %lld KB more\n", more >> 10);
    CHECK(more < KB64, "%lld", more);
    for (int i = 0; i < WATCHES; i++) VirtualFree(w[i], 0, MEM_RELEASE);
}

/* The list of the runtime's memory (3 tables, 6 MB, i386 1.5 MB) is asked to be in small pages: with huge ones always on the first entry
 * took all of it. Asked of the kernel, which says so whatever its setting is */
static void list_memory(void)
{
    if (GetFileAttributesA("Z:\\sys\\kernel\\mm\\transparent_hugepage") == INVALID_FILE_ATTRIBUTES) return;   /* a kernel without them, or Windows */
    FILE *f = fopen("Z:\\proc\\self\\smaps", "rb");
    CHECK(f, "smaps");
    if (!f) return;
    char line[512];
    int size = 0, rss = 0, found = 0;
    while (fgets(line, sizeof line, f)) {
        sscanf(line, "Size: %d", &size);
        sscanf(line, "Rss: %d", &rss);
        if (!strncmp(line, "VmFlags:", 8) && strstr(line, " nh") && size == (X64 ? 6144 : 1536)) { found++; CHECK(rss <= size / 4, "%d of %d KB in use", rss, size); }
    }
    fclose(f);
    CHECK(found == 1, "%d", found);
}

/* VMX-6: the state of a page in a MEM_RESERVE view of a large file */
static void query_cost(void)
{
    char dir[MAX_PATH], name[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    GetTempFileNameA(dir, "vmp", 0, name);
    LARGE_INTEGER size = { .QuadPart = X64 ? 4ll << 30 : 512ll << 20 }, more = { .QuadPart = 0 };
    HANDLE f = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    DWORD got;
    CHECK(DeviceIoControl(f, 0x900C4 /* FSCTL_SET_SPARSE */, NULL, 0, NULL, 0, &got, NULL), "sparse");
    CHECK(SetFilePointerEx(f, size, NULL, FILE_BEGIN) && SetEndOfFile(f), "size");
    HANDLE s = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    void *v = NULL;
    SIZE_T n = (SIZE_T)size.QuadPart;
    NTSTATUS st = map_section(s, SELF, &v, 0, 0, &more, &n, 2, MEM_RESERVE, PAGE_READWRITE);
    CHECK(!st, "%#lx", (long)st);
    if (st) return;
    CHECK(state_at(v) == MEM_COMMIT, "%#lx", state_at(v));
    MEMORY_BASIC_INFORMATION m;
    step();
    VirtualQuery(v, &m, sizeof m);
    const int cost = done();
    printf("VirtualQuery in a view of a file of %d MB: %d instructions\n", (int)(size.QuadPart >> 20), cost);
    CHECK(cost < 3000, "%d", cost);
    UnmapViewOfFile(v);
    CloseHandle(s);
    CloseHandle(f);
}
static void search_cost(void)
{
    take_blocks();
    BYTE *p = NULL, *big[4];
    int cost = 0;
    for (int i = 0; i < 4; i++) {   /* the hole is too small, so the search goes past all blocks */
        const int k = 10 + 2 * i;
        if (i == 3) step();
        VirtualFree(block[k], 0, MEM_RELEASE);
        big[i] = VirtualAlloc(NULL, 2 * KB64, MEM_RESERVE, PAGE_READWRITE);
        if (i == 3) cost = done();
        CHECK(big[i], "%d", i);
        block[k] = NULL;
    }
    printf("VirtualFree and a VirtualAlloc that does not fit there, %d blocks: %d instructions\n", BLOCKS, cost);
    CHECK(cost < 6000, "%d", cost);
    const ULONG_PTR end = X64 ? 0x4FFFFFFFFFF : 0xFFFEFFFF;
    BYTE *first = NULL;
    LIMITS l = { (void *)KB64, (void *)end, 0 };
    EXTENDED e = { 1, { .pointer = &l } };
    SIZE_T n = MB;
    /* the same request twice: with an alignment for the first one, the second got a higher place when the stack was in the last MB */
    CHECK(!alloc_ex(SELF, (void **)&first, &n, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, &e, 1) && first, "%p", first);
    step();
    NTSTATUS st = alloc_ex(SELF, (void **)&p, &n, MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE, &e, 1);
    cost = done();
    CHECK(!st && p < first, "%#lx %p %p", (long)st, p, first);
    printf("MEM_TOP_DOWN with a limit, %d blocks: %d instructions\n", BLOCKS, cost);
    CHECK(cost < 30000, "%d", cost);
    VirtualFree(p, 0, MEM_RELEASE);
    VirtualFree(first, 0, MEM_RELEASE);
    for (int i = 0; i < 4; i++) VirtualFree(big[i], 0, MEM_RELEASE);
    free_blocks();
}

int main(int argc, char **argv)
{
    HMODULE nt = GetModuleHandleA("ntdll");
    alloc_ex = (void *)GetProcAddress(nt, "NtAllocateVirtualMemoryEx");
    nt_free = (void *)GetProcAddress(nt, "NtFreeVirtualMemory");
    map_section = (void *)GetProcAddress(nt, "NtMapViewOfSection");
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "steps")) { search_cost(); query_cost(); }
    else { lowest(); highest(); two_views(); placeholders(); list_memory(); hidden(); }
    if (!fails) printf("VM PLACES OK\n");
    return fails != 0;
}
