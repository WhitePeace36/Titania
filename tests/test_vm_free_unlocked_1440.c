/* Freeing a large range must not stop the other threads' VirtualAlloc and VirtualFree (bug: the process-wide memory lock was
 * held while the kernel freed the pages: 9 ms for 64 MB), and nothing about the range may be unfinished meanwhile.
 * With TITANIA_VM_TEST=pause the runtime waits 200 ms between "the range is free" and "the kernel has freed the pages".
 * A number runs one of the cases (enum below). Run with "time", without that variable, it prints how long small and large frees take (no verdict). */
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
static volatile LONG inside;   /* 1: the call runs, 2: it is over */
static BOOL result;
static HANDLE leave;

static DWORD WINAPI worker(void *unused)
{
    (void)unused;
    DWORD (WINAPI *discard)(PVOID, SIZE_T) = (void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "DiscardVirtualMemory");
    LONG (NTAPI *nt_free)(HANDLE, PVOID *, SIZE_T *, ULONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtFreeVirtualMemory");
    PVOID base = range + SIZE / 4;
    SIZE_T size = SIZE / 2;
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
static void fill(BYTE *p, SIZE_T n) { for (SIZE_T i = 0; i < n; i += 0x1000) p[i] = 0xAA; }
static BOOL all(const BYTE *p, SIZE_T n, BYTE v) { for (SIZE_T i = 0; i < n; i += 0x1000) if (p[i] != v) return FALSE; return TRUE; }

static void run(int m, BOOL suspend)
{
    DWORD old;
    HANDLE section = NULL;
    mode = m; what = names[m]; result = FALSE; inside = 0;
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
    while (!inside) {}
    if (suspend) { CHECK(SuspendThread(t) == 0); for (int i = 0; i < 100; i++) { void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); CHECK(p && VirtualFree(p, 0, MEM_RELEASE)); } CHECK(ResumeThread(t) == 1); }
    int pairs = 0;
    while (!suspend && inside == 1) {
        void *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(p && VirtualFree(p, 0, MEM_RELEASE));
        pairs += inside == 1;
        if (pairs < 1000 || state(freed) != after) continue;
        /* the call still runs, and for everybody else the range is free (reserved, empty) already */
        CHECK(state(freed + size - 1) == after);
        if (m == RELEASE || m == MIXED || m == PARTIAL) CHECK(!VirtualFree(freed, 0, MEM_RELEASE) && GetLastError() == ERROR_INVALID_ADDRESS);
        if (m == UNMAP) CHECK(!UnmapViewOfFile(freed) && GetLastError() == ERROR_INVALID_ADDRESS);
        if (m == DISCARD) break;
        CHECK(VirtualAlloc(freed, size, m == DECOMMIT ? MEM_COMMIT : MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) == freed);
        CHECK(all(freed, size, 0));
        fill(freed, size);
        break;
    }
    const BOOL during = inside == 1;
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

static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return (double)c.QuadPart * 1e6 / (double)f.QuadPart; }
static int cmp(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static void timing(void)
{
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
    if (argc > 1) { run(atoi(argv[1]) % MODES, FALSE); return 0; }
    for (int m = 0; m < MODES; m++) { run(m, FALSE); if (m == RELEASE || m == UNMAP) run(m, TRUE); }
    special();
    printf("VM FREE UNLOCKED OK\n");
    return 0;
}
