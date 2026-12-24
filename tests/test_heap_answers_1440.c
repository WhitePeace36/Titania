/*
 * The heap gives memory back, holds no lock while the system maps memory, and answers as Windows 11 does.
 *   (no word)  back     a private heap of mixed small blocks (no slabs) gives its memory back when all of them are freed, in any
 *                       order (HEAP-FAST-1); one that frees and allocates them every frame keeps it
 *              in_place HEAP_REALLOC_IN_PLACE_ONLY of a big block ends with the block's last page (HEAP-BIG-1, recorded: sweep281)
 *              space    a big block made much smaller keeps little address space (HEAP-VA-1)
 *              handler  GlobalLock while GlobalReAlloc of the same handle waits in the program's fault handler (T-H)
 *   map        with TITANIA_TEST_HOOKS=1 (memory for a heap takes 200 ms to map): other threads' calls go on (HEAP-GROW-1)
 *   steps      under tests/step_count.py: what a private heap needs to grow does not depend on its big blocks (WM5-3)
 *   cost SIZE THREADS PAIRS p|h, pair SIZE COUNT p|h (SIZE 0: mixed; under step_count.py), wait: no checks, for measurements
 */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
enum { MB = 1 << 20, X64 = sizeof(void *) == 8 };

/* ---- back */
enum { BLOCKS = 200000 };
static void *block[BLOCKS];
static SIZE_T size_of(int i) { return 16 + (i * 37 % 61) * 16 / (X64 ? 1 : 2); }   /* no two in a row of one size; 16 to 976 bytes (i386: 496) */
static SIZE_T committed(void)
{
    PROCESS_MEMORY_COUNTERS c = { sizeof c };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c), "GetProcessMemoryInfo");
    return c.PagefileUsage;
}
static DWORD faults(void)
{
    PROCESS_MEMORY_COUNTERS c = { sizeof c };
    CHECK(K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c), "GetProcessMemoryInfo");
    return c.PageFaultCount;
}
static void take(HANDLE h, int n) { for (int i = 0; i < n; i++) if ((block[i] = HeapAlloc(h, 0, size_of(i)))) *(int *)block[i] = i; else { printf("FAIL: no memory\n"); exit(1); } }
static void give(HANDLE h, int n, int mixed)
{
    for (int i = 0; i < n; i++) { int k = mixed ? (int)(i * 77773ll % n) : i; if (*(int *)block[k] != k || !HeapFree(h, 0, block[k])) { CHECK(0, "block %d", k); return; } }
}
static void back(void)
{
    for (int mixed = 0; mixed < 2; mixed++) {
        HANDLE h = HeapCreate(0, 0, 0);
        SIZE_T before = committed();
        take(h, BLOCKS);
        int had = (int)((committed() - before) >> 10);
        give(h, BLOCKS, mixed);
        int left = (int)((committed() - before) >> 10);
        printf("back: %d KB in small blocks, %d KB left when they are freed in %s order\n", had, left, mixed ? "mixed" : "the same");
        /* (16 MB of segments that emptied are kept for all heaps, and one the heap was about to use) */
        CHECK(had > (X64 ? 90000 : 45000) && left < 26 * 1024, "%d of %d KB stay", left, had);
        CHECK(HeapValidate(h, 0, NULL), "the heap");
        take(h, 1000); give(h, 1000, 1);
        CHECK(HeapDestroy(h), "HeapDestroy");
    }
    /* 60,000 of them every frame: it learns that they come back */
    HANDLE h = HeapCreate(0, 0, 0);
    DWORD first = faults(), later;
    for (int r = 0; r < 4; r++) { take(h, 60000); give(h, 60000, 1); }
    later = faults(); first = later - first;
    for (int r = 0; r < 4; r++) { take(h, 60000); give(h, 60000, 1); }
    later = faults() - later;
    printf("frames: %lu page faults in the first four, %lu in the next four\n", first, later);
    CHECK(later < 400, "%lu page faults", later);
    CHECK(HeapValidate(h, 0, NULL) && HeapDestroy(h), "the heap");
}

/* ---- in_place: the recorded rows of sweep281 (kernel.HeapReAlloc_in_place.*), x64 and x86 */
static void in_place(void)
{
    static const struct { SIZE_T size, more; int grows64, grows32; } row[] = {
        { MB, 1, 1, 1 }, { MB, 0x10, 1, 1 }, { MB, 0x64, 1, 1 }, { MB, 0xF00, 1, 1 }, { MB, 0x1000, 0, 0 }, { MB, 0x2000, 0, 0 }, { MB, 0xF000, 0, 0 },
        { MB - 100, 1, 1, 1 }, { MB - 100, 0x10, 0, 1 }, { MB - 100, 0x64, 0, 0 }, { MB - 100, 0xF00, 0, 0 }, { MB - 100, 0x1000, 0, 0 },
    };
    for (int own = 0; own < 2; own++) {
        HANDLE h = own ? HeapCreate(0, 0, 0) : GetProcessHeap();
        for (int i = 0; i < (int)(sizeof row / sizeof *row); i++) {
            BYTE *p = HeapAlloc(h, 0, row[i].size);
            int want = X64 ? row[i].grows64 : row[i].grows32;
            SetLastError(0);
            BYTE *q = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, row[i].size + row[i].more);
            CHECK(want ? q == p : !q && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "%#Ix + %#Ix: %p, error %lu", row[i].size, row[i].more, q, GetLastError());
            CHECK(HeapSize(h, 0, p) == row[i].size + (q ? row[i].more : 0), "the size");
            CHECK(HeapFree(h, 0, p), "HeapFree");
        }
        /* a block that grew by 100000 before: it has room behind it that is not the block's */
        static const struct { SIZE_T more; int grows; } after[] = { { 1, 1 }, { 0x10, 1 }, { 0x64, 1 }, { 0xF00, 0 }, { 0x1000, 0 }, { 0x2000, 0 }, { 0x8000, 0 }, { 0xF000, 0 }, { 0x10000, 0 } };
        for (int i = 0; i < (int)(sizeof after / sizeof *after); i++) {
            const SIZE_T n = MB + 100000;
            BYTE *p = HeapReAlloc(h, 0, HeapAlloc(h, 0, MB), n);
            BYTE *q = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, n + after[i].more);
            CHECK(p && q == (after[i].grows ? p : NULL), "a block that grew + %#Ix: %p", after[i].more, q);
            CHECK(HeapFree(h, 0, p), "HeapFree");
        }
        if (own) CHECK(HeapDestroy(h), "HeapDestroy");
    }
}

/* ---- space */
static void space(void)
{
    HANDLE heaps[] = { GetProcessHeap(), HeapCreate(0, 0, 0) };
    for (int k = 0; k < 2; k++) {
        HANDLE h = heaps[k];
        BYTE *p = HeapAlloc(h, 0, 64 * MB), *q;
        MEMORY_BASIC_INFORMATION m;
        memset(p, 7, 64 * MB);
        CHECK(p && (q = HeapReAlloc(h, 0, p, 20000)) != NULL, "smaller");
        CHECK(q[0] == 7 && q[19999] == 7 && HeapSize(h, 0, q) == 20000, "the block");
        CHECK(VirtualQuery(p + 32 * MB, &m, sizeof m) && m.State != MEM_COMMIT, "its memory");
        if (!X64) CHECK(m.State == MEM_FREE, "64 MB made 20 KB keep their address space (%#lx)", m.State);
        CHECK(HeapValidate(h, 0, q) && HeapValidate(h, 0, NULL), "HeapValidate");
        q = HeapReAlloc(h, HEAP_ZERO_MEMORY, q, 3 * MB);
        int good = q && q[0] == 7 && q[19999] == 7;
        for (int i = 20000; good && i < 3 * MB; i++) good = !q[i];
        CHECK(good, "larger again");
        CHECK(HeapFree(h, 0, q) && HeapValidate(h, 0, NULL), "HeapFree");
    }
    CHECK(HeapDestroy(heaps[1]), "HeapDestroy");
}

/* ---- handler: a freed block has a page the program protected; GlobalReAlloc puts the handle's block there, and the program's
 * handler for the fault asks another thread to use the handle, as a thread that is stopped there would keep it waiting for ever */
static HGLOBAL handle;
static BYTE *page;
static LONG raised, served;
static HANDLE go, done;
static DWORD WINAPI user(void *a)
{
    (void)a;
    WaitForSingleObject(go, INFINITE);
    BYTE *p = GlobalLock(handle);
    CHECK(GlobalSize(handle) == 1000 && p && p[0] == 0x55 && p[999] == 0x55, "the block while it is being made larger");
    GlobalUnlock(handle);
    SetEvent(done);
    return 0;
}
static LONG WINAPI fault(EXCEPTION_POINTERS *e)
{
    DWORD was;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (e->ExceptionRecord->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF) != (ULONG_PTR)page) return EXCEPTION_CONTINUE_SEARCH;
    if (!raised++) { SetEvent(go); served = WaitForSingleObject(done, 1500) == WAIT_OBJECT_0; }
    VirtualProtect(page, 1, PAGE_READWRITE, &was);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void handler(void)
{
    const SIZE_T size = 100000;
    HGLOBAL freed = GlobalAlloc(GMEM_MOVEABLE, size);
    handle = GlobalAlloc(GMEM_MOVEABLE, 1000);
    go = CreateEventA(NULL, TRUE, FALSE, NULL); done = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE *p = GlobalLock(freed), *q = GlobalLock(handle);
    memset(p, 0xAA, size); memset(q, 0x55, 1000);
    GlobalUnlock(freed); GlobalUnlock(handle);
    page = (BYTE *)(((ULONG_PTR)p + size / 2) & ~(ULONG_PTR)0xFFF);
    DWORD was;
    HANDLE t = CreateThread(NULL, 0, user, NULL, 0, NULL);
    CHECK(VirtualProtect(page, 1, PAGE_READONLY, &was) && !GlobalFree(freed), "protect and free");
    void *v = AddVectoredExceptionHandler(1, fault);
    CHECK(GlobalReAlloc(handle, size, GMEM_MOVEABLE | GMEM_ZEROINIT) == handle, "GlobalReAlloc");
    RemoveVectoredExceptionHandler(v);
    CHECK(raised == 1, "%ld faults: nothing is tested", raised);
    CHECK(served, "GlobalLock waits for a GlobalReAlloc that is in the program's own handler");
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    q = GlobalLock(handle);
    int good = q && GlobalSize(handle) == size;
    for (int i = 0; good && i < (int)size; i++) good = q[i] == (i < 1000 ? 0x55 : 0);
    CHECK(good, "the block afterwards");
    GlobalUnlock(handle);
    CHECK(!GlobalFree(handle) && HeapValidate(GetProcessHeap(), 0, NULL), "the heap");
}

/* ---- map */
static LONGLONG (WINAPI *hook)(HANDLE, int);
static struct { HANDLE heap; SIZE_T size; void *p[32]; int n; volatile LONG state; volatile ULONGLONG since; ULONGLONG took; } job;
static DWORD WINAPI grow(void *a)
{
    (void)a;
    for (job.took = 0; job.n < 32 && job.took < 180; ) {   /* until one needed new memory */
        ULONGLONG at = GetTickCount64();
        job.since = at;
        InterlockedExchange(&job.state, 1);
        job.p[job.n] = HeapAlloc(job.heap, 0, job.size);
        InterlockedExchange(&job.state, 0);
        job.took = GetTickCount64() - at;
        if (!job.p[job.n++]) break;
    }
    InterlockedExchange(&job.state, 2);
    return 0;
}
static void map(void)
{
    static const char *const what[] = { "64 MB of the process heap", "64 MB of a private heap", "a new segment of the process heap", "a new segment of a private heap" };
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaHeapTest");
    CHECK(hook != NULL, "no TitaniaHeapTest (TITANIA_TEST_HOOKS=1 is not set?)");
    if (!hook) return;
    for (int k = 0; k < 4; k++) {
        HANDLE h = k & 1 ? HeapCreate(0, 0, 0) : GetProcessHeap();
        void *warm = HeapAlloc(h, 0, 20000);
        memset(&job, 0, sizeof job);
        job.heap = h; job.size = k < 2 ? 64 * MB : 300000;
        CHECK(warm && HeapFree(h, 0, warm), "a block");
        CHECK(!hook(h, 5), "the hook");
        HANDLE t = CreateThread(NULL, 0, grow, NULL, 0, NULL);
        int calls = 0;
        while (job.state != 2) {   /* begun when the other thread is certain to be at its mapping, and done before it is */
            ULONGLONG at = GetTickCount64(), since = job.since;
            void *q = HeapAlloc(h, 0, 20000);
            CHECK(q && HeapFree(h, 0, q), "a call beside it");
            calls += job.state == 1 && job.since == since && at >= since + 50;
        }
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
        hook(h, 6);
        CHECK(job.took >= 180, "%s: no call took the pause: nothing is tested", what[k]);
        CHECK(calls > 0, "%s: no other call is served meanwhile", what[k]);
        for (int i = 0; i < job.n; i++) CHECK(job.p[i] && HeapSize(h, 0, job.p[i]) == job.size && HeapFree(h, 0, job.p[i]), "%s: block %d", what[k], i);
        CHECK(HeapValidate(h, 0, NULL), "the heap");
        if (k & 1) CHECK(HeapDestroy(h), "HeapDestroy");
    }
}

/* ---- steps */
static HANDLE H;
static int nmore;
static void more(void) { CHECK((block[nmore++] = HeapAlloc(H, 0, 24000)) != NULL, "no memory"); }
static int steps(void (*fn)(void))
{
    int n = 0, locked = 0;
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static void growth(void)
{
    int n[2];
    for (int k = 0; k < 2; k++) {
        H = HeapCreate(0, 0, 0);
        for (int i = 0; k && i < 500; i++) CHECK(HeapAlloc(H, 0, 1100 * 1024) != NULL, "a big block");
        for (nmore = 0; nmore < 80; ) more();   /* the first segment is full, the next one comes after the big blocks */
        for (int i = n[k] = 0; i < 8; i++) { int s = steps(more); if (s > n[k]) n[k] = s; printf("%d ", s); }
        CHECK(HeapDestroy(H), "HeapDestroy");
    }
    printf("growth: %d instructions, %d with 500 big blocks\n", n[0], n[1]);
    CHECK(n[1] < n[0] + 1500, "%d instead of %d", n[1], n[0]);
}

/* ---- measurements */
static struct { HANDLE h; SIZE_T size; int pairs; } bench;
static DWORD WINAPI pairs(void *a)
{
    (void)a;
    void *p[4];
    for (int i = 0; i < bench.pairs; i += 4) {
        for (int k = 0; k < 4; k++) p[k] = HeapAlloc(bench.h, 0, bench.size);
        for (int k = 0; k < 4; k++) HeapFree(bench.h, 0, p[k]);
    }
    return 0;
}
static void some(void) { for (int i = 0; i < bench.pairs; i++) block[i] = HeapAlloc(bench.h, 0, bench.size ? bench.size : size_of(i)); for (int i = 0; i < bench.pairs; i++) HeapFree(bench.h, 0, block[i]); }
static volatile LONG over, slow, all;
static DWORD WINAPI waits(void *a)
{
    LARGE_INTEGER s, e, f;
    LONGLONG most = 0;
    (void)a;
    QueryPerformanceFrequency(&f);
    while (!over) {
        QueryPerformanceCounter(&s);
        void *p = HeapAlloc(GetProcessHeap(), 0, 50000);
        HeapFree(GetProcessHeap(), 0, p);
        QueryPerformanceCounter(&e);
        if (e.QuadPart - s.QuadPart > most) most = e.QuadPart - s.QuadPart;
        if ((e.QuadPart - s.QuadPart) * 20000 > f.QuadPart) InterlockedIncrement(&slow);
        InterlockedIncrement(&all);
        for (volatile int i = 0; i < 2000; i++) {}
    }
    return (DWORD)(most * 1000000 / f.QuadPart);
}
static int measure(int argc, char **argv)
{
    HANDLE t[8];
    LARGE_INTEGER s, e, f;
    QueryPerformanceFrequency(&f);
    if (!strcmp(argv[1], "cost") && argc == 6) {
        int n = atoi(argv[3]);
        bench.h = argv[5][0] == 'h' ? HeapCreate(0, 0, 0) : GetProcessHeap(); bench.size = atoi(argv[2]); bench.pairs = atoi(argv[4]);
        QueryPerformanceCounter(&s);
        for (int i = 0; i < n; i++) t[i] = CreateThread(NULL, 0, pairs, NULL, 0, NULL);
        WaitForMultipleObjects(n, t, TRUE, INFINITE);
        QueryPerformanceCounter(&e);
        printf("%.1f ns a pair\n", (e.QuadPart - s.QuadPart) * 1e9 / f.QuadPart / (bench.pairs ? bench.pairs : 1));
    } else if (!strcmp(argv[1], "pair") && argc == 5) {
        bench.h = argv[4][0] == 'h' ? HeapCreate(0, 0, 0) : GetProcessHeap(); bench.size = atoi(argv[2]); bench.pairs = atoi(argv[3]);
        for (int i = 0; i < 200; i++) some();
        printf("%.1f instructions a pair\n", (double)steps(some) / bench.pairs);
    } else {
        DWORD us, most = 0;
        for (int i = 0; i < 7; i++) t[i] = CreateThread(NULL, 0, waits, NULL, 0, NULL);
        for (ULONGLONG at = GetTickCount64(); GetTickCount64() < at + 1000; ) {
            void *p = HeapAlloc(GetProcessHeap(), 0, 64 * MB);
            HeapFree(GetProcessHeap(), 0, p);
        }
        over = 1;
        for (int i = 0; i < 7; i++) { WaitForSingleObject(t[i], INFINITE); GetExitCodeThread(t[i], &us); printf("%lu ", us); if (us > most) most = us; }
        printf("us: the longest wait of seven threads is %lu us, %ld of %ld longer than 50 us\n", most, slow, all);
    }
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "cost") || !strcmp(part, "pair") || !strcmp(part, "wait")) return measure(argc, argv);
    if (!strcmp(part, "map")) map();
    else if (!strcmp(part, "steps")) growth();
    else { back(); in_place(); space(); handler(); }
    if (!fails) printf("TEST_HEAP_ANSWERS_1440 %s%sOK\n", part, *part ? " " : "");
    return fails != 0;
}
