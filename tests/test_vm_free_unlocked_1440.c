/* Freeing a large range must not stop the other threads' VirtualAlloc and VirtualFree (bug: the process-wide memory lock was
 * held while the kernel freed the pages: 9 ms for 64 MB), and nothing about the range may be unfinished meanwhile.
 * With TITANIA_VM_TEST=pause the runtime waits 200 ms between "the range is free" and "the kernel has freed the pages".
 * Nobody may see the pages at the place they were moved to, and what the call does may not depend on the size of the address range.
 * With "refused" and TITANIA_VM_TEST=refuse the kernel does not move pages, as before Linux 5.7: they are freed the old way.
 * With "full" (i386) there is hardly any address space left; TITANIA_VM_TEST=late: an allocation that failed looks for the reason when it is gone.
 * A number runs one of the cases (enum below; then foreign_write, sparse). Run with "time", without that variable, it prints how long small and large frees take, and how long another thread waits for them (no verdict). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIZE ((SIZE_T)16 << 20)
#define DIE(...) do { printf("FAIL: %s: ", what); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)GetLastError()); exit(1); } while (0)
#define CHECK(c) do { if (!(c)) DIE("line %d: %s", __LINE__, #c); } while (0)

enum { RELEASE, MIXED, PARTIAL, DECOMMIT, DISCARD, UNMAP, MODES };
static const char *const names[MODES] = { "release", "release, several protections", "partial release", "decommit", "discard", "unmap" };
static const char *what = "";
static BYTE *range;
static int mode;
static volatile LONG ready, go, inside;   /* inside: 1: the call runs, 2: it is over */
static BOOL result;
static HANDLE leave;

static DWORD WINAPI worker(void *unused)
{
    (void)unused;
    DWORD (WINAPI *discard)(PVOID, SIZE_T) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "DiscardVirtualMemory");
    LONG (NTAPI *nt_free)(HANDLE, PVOID *, SIZE_T *, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtFreeVirtualMemory");
    PVOID base = range + SIZE / 4;
    SIZE_T size = SIZE / 2;
    InterlockedExchange(&ready, 1);
    while (!go) {}
    InterlockedExchange(&inside, 1);
    switch (mode) {
    case RELEASE: case MIXED: result = VirtualFree(range, 0, MEM_RELEASE); break;
    case PARTIAL: result = nt_free(GetCurrentProcess(), &base, &size, MEM_RELEASE) >= 0; break;
    case DECOMMIT: result = VirtualFree(base, size, MEM_DECOMMIT); break;
    case DISCARD: result = !discard(range, SIZE); break;
    case UNMAP: result = UnmapViewOfFile(range); break;
    }
    InterlockedExchange(&inside, 2);
    WaitForSingleObject(leave, 20000);   /* (SuspendThread needs a thread that has not ended) */
    return 0;
}
static DWORD state(void *p)
{
    MEMORY_BASIC_INFORMATION m;
    CHECK(VirtualQuery(p, &m, sizeof m) == sizeof m);
    return m.State;
}
/* how many bytes outside the range a walk through the whole address space finds in use */
static SIZE_T in_use(void)
{
    SIZE_T n = 0;
    MEMORY_BASIC_INFORMATION m;
    for (BYTE *p = NULL; VirtualQuery(p, &m, sizeof m) == sizeof m; p = (BYTE *)m.BaseAddress + m.RegionSize) {
        if (m.State != MEM_FREE && ((BYTE *)m.BaseAddress < range || (BYTE *)m.BaseAddress >= range + SIZE)) n += m.RegionSize;
        if ((ULONG_PTR)m.BaseAddress + m.RegionSize <= (ULONG_PTR)m.BaseAddress) break;
    }
    return n;
}
static void fill(BYTE *p, SIZE_T n) { for (SIZE_T i = 0; i < n; i += 0x1000) p[i] = 0xAA; }
static BOOL all(const BYTE *p, SIZE_T n, BYTE v) { for (SIZE_T i = 0; i < n; i += 0x1000) if (p[i] != v) return FALSE; return TRUE; }

static void run(int m, BOOL suspend)
{
    DWORD old;
    HANDLE section = NULL;
    mode = m; what = names[m]; result = FALSE; ready = go = inside = 0;
    if (m == UNMAP) {
        CHECK((section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)SIZE, NULL)) != NULL);
        CHECK((range = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0)) != NULL);
    } else CHECK((range = VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL);
    fill(range, SIZE);
    if (m == MIXED) CHECK(VirtualProtect(range + 0x500000, 0x1000, PAGE_READONLY, &old) && VirtualProtect(range + 0x900000, 0x3000, PAGE_NOACCESS, &old));
    BYTE *freed = m == PARTIAL || m == DECOMMIT ? range + SIZE / 4 : range;
    const SIZE_T size = m == PARTIAL || m == DECOMMIT ? SIZE / 2 : SIZE;
    const DWORD after = m == DECOMMIT ? MEM_RESERVE : m == DISCARD ? MEM_COMMIT : MEM_FREE;

    HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    CHECK(t);
    while (!ready) {}
    const SIZE_T others = in_use();
    go = 1;
    while (!inside) {}
    if (suspend) { CHECK(SuspendThread(t) == 0); for (int i = 0; i < 100; i++) { void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); CHECK(p && VirtualFree(p, 0, MEM_RELEASE)); } CHECK(ResumeThread(t) == 1); }
    int pairs = 0;
    BOOL during = FALSE;
    while (!suspend && inside == 1) {
        void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p && VirtualFree(p, 0, MEM_RELEASE));
        pairs += inside == 1;
        if (pairs < 1000 || state(freed) != after) continue;
        /* the call still runs, and for everybody else the range is free (reserved, empty) already */
        CHECK(state(freed + size - 1) == after);
        if (m == RELEASE || m == MIXED || m == PARTIAL) CHECK(!VirtualFree(freed, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
        if (m == UNMAP) CHECK(!UnmapViewOfFile(freed) && GetLastError() == ERROR_INVALID_ADDRESS);
        during = inside == 1;
        CHECK(in_use() < others + (4 << 20));   /* bug: the old pages were found somewhere else, readable, until they were freed */
        if (m == DISCARD) break;
        CHECK(VirtualAlloc(freed, size, m == DECOMMIT ? MEM_COMMIT : MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == freed);
        CHECK(all(freed, size, 0));
        fill(freed, size);
        break;
    }
    SetEvent(leave);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(result);
    if (!suspend) {
        printf("%s: %d VirtualAlloc/VirtualFree pairs of another thread during the call\n", what, pairs);
        CHECK(pairs >= 1000 && during);
        if (m != DISCARD) CHECK(all(freed, size, 0xAA));   /* what the other thread wrote is not dropped with the old pages */
    }
    if (m == DISCARD) { CHECK(state(range) == MEM_COMMIT); fill(range, SIZE); CHECK(all(range, SIZE, 0xAA)); }
    if (m == PARTIAL) {
        CHECK(range[0] == 0xAA && range[SIZE - 0x1000] == 0xAA);
        CHECK(VirtualFree(range, 0, MEM_RELEASE) && VirtualFree(range + SIZE / 4 * 3, 0, MEM_RELEASE));
    }
    if (section) {   /* the view's contents are the section's */
        BYTE *v = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
        CHECK(v && all(v, SIZE, 0xAA) && UnmapViewOfFile(v));
        CloseHandle(section);
    }
    if (m == DECOMMIT) CHECK(range[0] == 0xAA && range[SIZE - 0x1000] == 0xAA);
    if (m == DECOMMIT || m == DISCARD || (!suspend && (m == RELEASE || m == MIXED))) CHECK(VirtualFree(range, 0, MEM_RELEASE));
    if (!suspend && (m == PARTIAL || m == UNMAP)) CHECK(VirtualFree(freed, 0, MEM_RELEASE));
}

/* A large range with a write watch, and one that is partly locked */
static void special(void)
{
    void *hit[16]; ULONG_PTR n = 16; DWORD page;
    what = "write watch";
    BYTE *p = VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    CHECK(p);
    fill(p, SIZE);
    CHECK(VirtualFree(p, SIZE / 2, MEM_DECOMMIT) && VirtualAlloc(p, SIZE / 2, MEM_COMMIT, PAGE_READWRITE) == p);
    CHECK(ResetWriteWatch(p, SIZE) == 0 && all(p, SIZE / 2, 0) && all(p + SIZE / 2, SIZE / 2, 0xAA));
    p[0x3000] = 1; p[SIZE / 2 + 0x5000] = 1;
    CHECK(GetWriteWatch(0, p, SIZE, hit, &n, &page) == 0 && n == 2 && hit[0] == p + 0x3000 && hit[1] == p + SIZE / 2 + 0x5000);
    CHECK(VirtualFree(p, 0, MEM_RELEASE));
    what = "locked pages";
    CHECK((p = VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL);
    fill(p, SIZE);
    CHECK(VirtualLock(p + 0x400000, 0x10000));
    DWORD (WINAPI *discard)(PVOID, SIZE_T) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "DiscardVirtualMemory");
    CHECK(discard(p, SIZE) == 0);
    CHECK(VirtualUnlock(p + 0x400000, 0x10000));   /* (still locked: ERROR_NOT_LOCKED otherwise) */
    CHECK(VirtualLock(p + 0x400000, 0x10000) && VirtualFree(p, 0, MEM_RELEASE));
}

/* Another process writes with what it remembers of our writable ranges (WriteProcessMemory). Bug: it was told of the free only when the
 * old pages were gone, and until then wrote into the free range (x64; on i386 nothing is mapped there) */
static int poke(char **arg)
{
    HANDLE h = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_VM_OPERATION, FALSE, strtoul(arg[0], NULL, 16));
    void *at = (void *)(ULONG_PTR)strtoull(arg[1], NULL, 16);
    SIZE_T n;
    if (!h || !WriteProcessMemory(h, at, "a", 1, &n)) return 2;
    SetEvent((HANDLE)(ULONG_PTR)strtoull(arg[2], NULL, 16));
    WaitForSingleObject((HANDLE)(ULONG_PTR)strtoull(arg[3], NULL, 16), 20000);
    return WriteProcessMemory(h, at, "b", 1, &n) ? 1 : 0;
}
static void foreign_write(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE done = CreateEventW(&sa, FALSE, FALSE, NULL), again = CreateEventW(&sa, FALSE, FALSE, NULL);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    char exe[MAX_PATH], line[MAX_PATH + 100];
    DWORD code;
    what = "write of another process"; mode = RELEASE; result = FALSE; ready = go = inside = 0;
    CHECK((range = VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL);
    fill(range, SIZE);
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(line, sizeof line, "\"%s\" poke %lx %llx %llx %llx", exe, (unsigned long)GetCurrentProcessId(), (unsigned long long)(ULONG_PTR)(range + 0x3000),
             (unsigned long long)(ULONG_PTR)done, (unsigned long long)(ULONG_PTR)again);
    HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);   /* (before the first write: any change of our memory makes the writer ask again) */
    CHECK(t);
    while (!ready) {}
    CHECK(CreateProcessA(exe, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
    HANDLE either[2] = { done, pi.hProcess };
    CHECK(WaitForMultipleObjects(2, either, FALSE, 20000) == WAIT_OBJECT_0 && range[0x3000] == 'a');
    go = 1;
    while (state(range) != MEM_FREE) {}
    SetEvent(again);
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
    printf("%s: %lu\n", what, (unsigned long)code);
    CHECK(code == 0);
    SetEvent(leave);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && result);
    CloseHandle(t); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(done); CloseHandle(again);
}

/* how often the runtime tried to move pages (0), in how many steps it freed moved ones (1), and the most address space it took beyond a range (2) */
static DWORD count(int which)
{
    DWORD (WINAPI *hook)(void *, void *, DWORD) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "TitaniaSehGuardTest");
    CHECK(hook);
    DWORD n = hook(NULL, (void *)(ULONG_PTR)which, 0x7E570008);
    CHECK(n != 0xFFFFFFFF);
    return n;
}
/* A view with 16 pages in it. Bugs: the work was one step per 2 MB of address space; then 17 steps, however large (others may have to wait for a whole one) */
static void sparse_view(ULONGLONG mb, DWORD least, BOOL refused)
{
    const ULONGLONG size = mb << 20;
    what = refused ? "sparse view, not moved" : "sparse view";
    HANDLE s = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, (DWORD)(size >> 32), (DWORD)size, NULL);
    CHECK(s);
    BYTE *p = MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(p);
    for (int i = 0; i < 16; i++) p[(SIZE_T)(size / 16) * i] = 1;
    DWORD moves = count(0), steps = count(1);
    CHECK(UnmapViewOfFile(p));
    moves = count(0) - moves; steps = count(1) - steps;
    printf("%s, %u MB: %lu moves, %lu steps\n", what, (unsigned)mb, (unsigned long)moves, (unsigned long)steps);
    CHECK(moves == 1);   /* bug: on a kernel that never moves pages it was tried again for each half, down to 2 MB */
    CHECK(refused ? steps == 0 : steps >= least && steps <= least + 1);   /* (one more where it does not start at a step's border) */
    CloseHandle(s);
}
static void sparse(BOOL refused)
{
    if (sizeof(void *) == 8) { sparse_view(4096, 64, refused); sparse_view(1024, 64, refused); }
    else sparse_view(512, 32, refused);   /* (there has to be room for it a second time) */
    sparse_view(256, 16, refused);
}

/* i386 (large address aware): the whole address space is in use but for one hole. Bugs: with 24 MB the pages were moved into it, and until
 * they were freed another thread could not allocate 20 MB; with 300 MB there is room for them, but not for 290 MB beside them
 * (TWICE: nor after the wait, when the next range has been freed meanwhile) */
enum { PLAIN, VIEW, ALIGNED, TWICE };
static DWORD WINAPI free_another(void *p)
{
    while (!inside) {}
    Sleep(50);   /* (the allocation waits for the first range's pages, 200 ms) */
    return (DWORD)VirtualFree(p, 0, MEM_RELEASE);
}
static void full(SIZE_T hole_mb, SIZE_T want_mb, int how, DWORD moved)
{
    static const char *const whats[] = { "full address space", "full address space, view", "full address space, VirtualAlloc2", "full address space, two ranges freed" };
    const BOOL view = how == VIEW;
    MEM_ADDRESS_REQUIREMENTS req = { NULL, NULL, 0x10000 };
    MEM_EXTENDED_PARAMETER param = { { MemExtendedParameterAddressRequirements, 0 }, { 0 } };
    PVOID (WINAPI *alloc2)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "VirtualAlloc2");
    static void *chunk[1024];
    int chunks = 0;
    HANDLE section = view ? CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)(want_mb << 20), NULL) : NULL;
    param.Pointer = &req;
    what = whats[how]; mode = RELEASE; result = FALSE; ready = go = inside = 0;
    CHECK((range = VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)) != NULL);
    void *between = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS), *apart = NULL;
    BYTE *another = how == TWICE ? VirtualAlloc(NULL, SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
    if (another) apart = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
    void *hole = VirtualAlloc(NULL, hole_mb << 20, MEM_RESERVE, PAGE_NOACCESS);
    HANDLE t2 = NULL;
    CHECK(between && hole);
    fill(range, SIZE);
    if (how == TWICE) { CHECK(another && apart); fill(another, SIZE); CHECK((t2 = CreateThread(NULL, 0, free_another, another, 0, NULL)) != NULL); }
    HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    CHECK(t);
    while (!ready) {}
    for (SIZE_T n = 64 << 20; n >= 1 << 20; n /= 4) while (chunks < 1024 && (chunk[chunks] = VirtualAlloc(NULL, n, MEM_RESERVE, PAGE_NOACCESS))) chunks++;
    CHECK(chunks < 1024 && VirtualFree(hole, 0, MEM_RELEASE));
    const DWORD moves = count(0);
    go = 1;
    if (how == ALIGNED) { while (count(0) == moves && inside != 2) {} Sleep(20); }   /* (it looks without the memory lock: with "late" the free still has that) */
    else while (state(range) != MEM_FREE) {}
    void *p = view ? MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0) : how == ALIGNED ? alloc2(NULL, NULL, want_mb << 20, MEM_RESERVE, PAGE_NOACCESS, &param, 1)
            : VirtualAlloc(NULL, want_mb << 20, MEM_RESERVE, PAGE_NOACCESS);
    printf("%s, a hole of %u MB: %lu moves, %u MB %s\n", what, (unsigned)hole_mb, (unsigned long)(count(0) - moves), (unsigned)want_mb, p ? "allocated" : "refused");
    CHECK(p && count(0) - moves == moved);
    CHECK(count(2) <= 2 << 20);   /* bug: 256 MB more than needed were reserved for a moment, which another thread may want in it */
    SetEvent(leave);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0 && result);
    CloseHandle(t);
    if (t2) { DWORD freed; CHECK(WaitForSingleObject(t2, 20000) == WAIT_OBJECT_0 && GetExitCodeThread(t2, &freed) && freed); CloseHandle(t2); }
    if (view) { UnmapViewOfFile(p); CloseHandle(section); } else VirtualFree(p, 0, MEM_RELEASE);
    VirtualFree(between, 0, MEM_RELEASE);
    if (apart) VirtualFree(apart, 0, MEM_RELEASE);
    while (chunks) VirtualFree(chunk[--chunks], 0, MEM_RELEASE);
}

static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e6 / (double)f.QuadPart; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static volatile LONG measuring, pairs_done;
static double longest;
static DWORD WINAPI neighbour(void *unused)
{
    (void)unused;
    while (measuring != 2) {
        const LONG counts = measuring;
        double t = now();
        VirtualFree(VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), 0, MEM_RELEASE);
        t = now() - t;
        if (counts && t > longest) longest = t;
        pairs_done++;
    }
    return 0;
}
static void two_pairs(void) { for (LONG n = pairs_done; pairs_done - n < 2;) {} }   /* (so that the pair that the call kept waiting is counted) */
static void timing(void)
{
    static const char *const hows[] = { "release", "release, not touched", "decommit", "unmap" };
    for (int alone = 1; alone >= 0; alone--) for (int how = 0; how < 4; how++) {
        double call[15], wait[15];
        HANDLE s = how == 3 ? CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64 << 20, NULL) : NULL;
        measuring = 0;
        HANDLE t = alone ? NULL : CreateThread(NULL, 0, neighbour, NULL, 0, NULL);
        for (int i = 0; i < 15; i++) {
            BYTE *p = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : VirtualAlloc(NULL, 64 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (how != 1) fill(p, 64 << 20);
            longest = 0; measuring = 1;
            if (t) two_pairs();
            double a = now();
            if (s) UnmapViewOfFile(p); else VirtualFree(p, how == 2 ? 64 << 20 : 0, how == 2 ? MEM_DECOMMIT : MEM_RELEASE);
            call[i] = now() - a;
            if (t) two_pairs();
            measuring = 0; wait[i] = longest;
            if (how == 2) VirtualFree(p, 0, MEM_RELEASE);
        }
        measuring = 2;
        if (t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
        if (s) CloseHandle(s);
        qsort(call, 15, sizeof *call, cmp); qsort(wait, 15, sizeof *wait, cmp);
        printf("64 MB %-20s %s: best %6.0f us, median %6.0f us", hows[how], alone ? "alone         " : "with neighbour", call[0], call[7]);
        if (!alone) printf("; the neighbour's longest VirtualAlloc+VirtualFree: median %6.0f us, worst %6.0f us", wait[7], wait[14]);
        printf("\n");
    }
    static const SIZE_T kb[] = { 4, 64, 512, 1024, 2048, 4096, 16384, 65536 };
    for (int k = 0; k < 8; k++) for (int how = 0; how < 3; how++) {
        double t[101];
        int reps = kb[k] <= 512 ? 101 : kb[k] <= 4096 ? 41 : 9;
        SIZE_T n = kb[k] << 10;
        HANDLE s = how == 2 ? CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)n, NULL) : NULL;
        for (int i = 0; i < reps; i++) {
            BYTE *p = how == 2 ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            fill(p, n);
            double a = now();
            if (how == 2) UnmapViewOfFile(p); else VirtualFree(p, how ? n : 0, how ? MEM_DECOMMIT : MEM_RELEASE);
            t[i] = now() - a;
            if (how == 1) VirtualFree(p, 0, MEM_RELEASE);
        }
        if (s) CloseHandle(s);
        qsort(t, (size_t)reps, sizeof *t, cmp);
        printf("%5u KB %-8s best %8.2f us, median %8.2f us\n", (unsigned)kb[k], how == 2 ? "unmap" : how ? "decommit" : "release", t[0], t[reps / 2]);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "time")) { timing(); return 0; }
    leave = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (argc > 5 && !strcmp(argv[1], "poke")) return poke(argv + 2);
    if (argc > 1 && !strcmp(argv[1], "refused")) { sparse(TRUE); special(); printf("VM FREE REFUSED OK\n"); return 0; }
    if (argc > 1 && !strcmp(argv[1], "full")) {
        if (argc < 3 || atoi(argv[2]) == 0) full(24, 20, PLAIN, 0);
        if (argc < 3 || atoi(argv[2]) == 1) full(300, 290, PLAIN, 1);
        if (argc < 3 || atoi(argv[2]) == 2) full(300, 290, VIEW, 1);
        if (argc < 3 || atoi(argv[2]) == 3) full(300, 290, ALIGNED, 1);
        if (argc < 3 || atoi(argv[2]) == 4) full(300, 290, TWICE, 2);
        printf("VM FREE FULL OK\n");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "part1")) {
        for (int m = 0; m < UNMAP; m++) { run(m, FALSE); if (m == RELEASE) run(m, TRUE); }
        printf("VM FREE UNLOCKED OK\n");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "part2")) {
        run(UNMAP, FALSE);
        run(UNMAP, TRUE);
        special();
        foreign_write();
        sparse(FALSE);
        printf("VM FREE UNLOCKED OK\n");
        return 0;
    }
    if (argc > 1) {
        int m = atoi(argv[1]);
        if (m < MODES) run(m, FALSE); else if (m == MODES) foreign_write(); else sparse(FALSE);
        return 0;
    }
    for (int m = 0; m < MODES; m++) { run(m, FALSE); if (m == RELEASE || m == UNMAP) run(m, TRUE); }
    special();
    foreign_write();
    sparse(FALSE);
    printf("VM FREE UNLOCKED OK\n");
    return 0;
}
