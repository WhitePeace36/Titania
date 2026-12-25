/* Wave 1440: what a thread costs, with many alive (THR-COST-1, THR-COST-2, HDR-3; sweep392 `room`).
 *
 * 32 bit: Windows 11 26100 uses 1280 KB of addresses for a thread with a reserve of 1 MB and starts 1576, then CreateThread gives
 * 0/8 (recorded, q1440.room.*). Titania's threads have the host's part in the same 4 GB: 1560 KB from the 33rd on, checked with less
 * than 1800. (Bug: 2328 KB, 784 threads.) That their host code still has room: 1.2 MB below a thread's first function, and 200 KB at
 * the end of its stack. Both arches: a start costs the same with 700 threads alive as with 100, in instructions of the starting thread
 * (bug: a table of all threads was copied for each; counted by the 32-bit program); the exit codes of ended threads that another process still has open. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); if (fails++ < 20) { printf("FAIL line %d: %s (err %lu): ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); } } } while (0)
enum { MANY = 700, CODES = 40 };
static HANDLE go, h[4000];
static LONGLONG (WINAPI *hook)(int, DWORD);
static DWORD (WINAPI *seh_hook)(void *, void *, DWORD);

/* userspace instruction count via TITANIA_TEST_HOOKS perf_event_open helper (SUD32 forbids raw guest int 0x80) */
static int counter = -1;
static void counter_open(void)
{
    seh_hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaSehGuardTest");
    if (seh_hook && seh_hook(NULL, (void *)3, 0x7E570008) == 1) counter = 1;
}
static ULONGLONG counted(void)
{
    ULONGLONG n = 0;
    CHECK(seh_hook && seh_hook(NULL, &n, 0x7E570008) == 1, "the counter");
    return n;
}

/* the addresses in use, in KiB, without regions of 32 MiB and more (the host's malloc) */
static ULONGLONG used_kib(void)
{
    MEMORY_BASIC_INFORMATION m;
    ULONGLONG n = 0;
    for (BYTE *a = NULL; VirtualQuery(a, &m, sizeof m); ) {
        if (m.State != MEM_FREE && m.RegionSize < 32 << 20) n += m.RegionSize;
        BYTE *next = (BYTE *)m.BaseAddress + m.RegionSize;
        if (next <= a) break;
        a = next;
    }
    return n >> 10;
}
static DWORD WINAPI waits(void *p) { (void)p; WaitForSingleObject(go, INFINITE); return 0; }
static __attribute__((noinline)) LONGLONG near_the_end(void)
{
    volatile char here[4096];
    ULONG_PTR lo, hi;
    here[0] = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    LONGLONG r = (ULONG_PTR)here > lo + 0x10000 ? near_the_end() : hook(55, 200 << 10);
    return here[0] ? 0 : r;
}
static DWORD WINAPI host_code(void *p)
{
    (void)p;
    CHECK(hook(55, 1200 << 10) == 1, "1.2 MB of the host's code below a thread's first function");
    CHECK(near_the_end() == 1, "200 KB of the host's code at the end of the stack");
    return 7;
}
static HANDLE start(LPTHREAD_START_ROUTINE fn, void *arg, DWORD flags) { return CreateThread(NULL, 1 << 20, fn, arg, STACK_SIZE_PARAM_IS_A_RESERVATION | flags, NULL); }
/* the threads up to n, all waiting; the instructions of one of the last 20 starts */
static ULONGLONG fill(int *have, int n)
{
    ULONGLONG c = 0;
    for (int i = *have; i < n; i++) {
        if (i == n - 20 && counter >= 0) c = counted();
        h[i] = start(waits, NULL, 0);
        CHECK(h[i], "thread %d", i);
    }
    *have = n;
    return counter >= 0 ? (counted() - c) / 20 : 0;
}
static void all_end(int n)
{
    SetEvent(go);
    for (int i = 0; i < n; i++) if (h[i]) { CHECK(WaitForSingleObject(h[i], 5000) == WAIT_OBJECT_0, "the end of thread %d", i); CloseHandle(h[i]); }
    ResetEvent(go);
}
static void many(void)
{
    int have = 0;
    const ULONGLONG at100 = fill(&have, 100), before = used_kib();
    fill(&have, 200);
    const ULONGLONG each = (used_kib() - before) / 100;
    HANDLE t = start(host_code, NULL, 0);
    DWORD code = 0;
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 7, "code %lu", code);
    CloseHandle(t);
    const ULONGLONG at700 = fill(&have, MANY);
    printf("%llu KB for a thread; a start: %llu instructions with 100 threads, %llu with %d%s\n", each, at100, at700, MANY, counter < 0 ? " (not counted)" : "");
    CHECK(sizeof(void *) == 8 || each < 1800, "%llu KB of addresses for each thread", each);
    CHECK(at700 < at100 + 10000, "the start of a thread with %d alive: %llu instructions, with 100: %llu", MANY, at700, at100);
    all_end(have);
}
static void until_it_fails(void)
{
    int n = 0;
    SetLastError(0);
    while (n < 4000 && (h[n] = start(waits, NULL, 0))) n++;
    const DWORD err = GetLastError();
    all_end(n);
    printf("%d threads, then %lu\n", n, err);
    CHECK(n >= 1000 && n < 4000 && err == ERROR_NOT_ENOUGH_MEMORY, "%d threads, then %lu", n, err);
    HANDLE t = NULL;
    for (int i = 0; i < 100 && !(t = start(waits, NULL, 0)); i++) Sleep(10);   /* (their memory goes back just after their handles are signalled) */
    CHECK(t, "a thread after the end of the others");
    h[0] = t;
    all_end(1);
}

#ifndef _WIN64
/* Regression test for review #1032: concurrent CreateThread burst crossing primary i386 TEB arena
 * boundary (223 slots) must grow by exactly one overflow arena with zero duplicate arenas or failures. */
enum { BURST_BASE = 210, BURST_CREATORS = 8, BURST_EACH = 4, BURST_TOTAL = BURST_CREATORS * BURST_EACH };
static HANDLE burst_go, burst_handles[BURST_TOTAL];
static void *volatile burst_tebs[BURST_TOTAL];
static volatile LONG burst_ready, burst_recorded;
static DWORD WINAPI record_teb(void *p)
{
    void *volatile *slot = (void *volatile *)p;
    *slot = (void *)NtCurrentTeb();
    InterlockedIncrement(&burst_recorded);
    WaitForSingleObject(go, INFINITE);
    return 0;
}
static DWORD WINAPI burst_creator(void *p)
{
    int id = (int)(ULONG_PTR)p;
    InterlockedIncrement(&burst_ready);
    WaitForSingleObject(burst_go, INFINITE);
    for (int j = 0; j < BURST_EACH; j++) {
        int idx = id * BURST_EACH + j;
        burst_handles[idx] = start(record_teb, (void *)&burst_tebs[idx], 0);
    }
    return 0;
}
static void teb_arena_burst(void)
{
    int have = 0;
    fill(&have, BURST_BASE);
    burst_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    burst_ready = 0; burst_recorded = 0;
    memset(burst_handles, 0, sizeof burst_handles);
    memset((void *)burst_tebs, 0, sizeof burst_tebs);
    HANDLE creators[BURST_CREATORS];
    for (int i = 0; i < BURST_CREATORS; i++) {
        creators[i] = start(burst_creator, (void *)(ULONG_PTR)i, 0);
        CHECK(creators[i], "burst creator %d", i);
    }
    for (int spin = 0; spin < 500 && burst_ready < BURST_CREATORS; spin++) Sleep(1);
    CHECK(burst_ready == BURST_CREATORS, "burst ready %ld", (long)burst_ready);
    SetEvent(burst_go);
    CHECK(WaitForMultipleObjects(BURST_CREATORS, creators, TRUE, 5000) == WAIT_OBJECT_0, "burst creators");
    for (int i = 0; i < BURST_CREATORS; i++) if (creators[i]) CloseHandle(creators[i]);
    CloseHandle(burst_go);
    for (int spin = 0; spin < 500 && burst_recorded < BURST_TOTAL; spin++) Sleep(1);
    CHECK(burst_recorded == BURST_TOTAL, "burst recorded %ld/%d", (long)burst_recorded, BURST_TOTAL);
    void *arenas[16];
    int n_arenas = 0;
    MEMORY_BASIC_INFORMATION m;
    if (VirtualQuery(NtCurrentTeb(), &m, sizeof m) == sizeof m) arenas[n_arenas++] = m.AllocationBase;
    for (int i = 0; i < BURST_TOTAL; i++) {
        CHECK(burst_handles[i] != NULL && burst_tebs[i] != NULL, "burst thread %d", i);
        if (!burst_tebs[i]) continue;
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery(burst_tebs[i], &m, sizeof m) == sizeof m && m.State == MEM_COMMIT &&
              (ULONG_PTR)m.AllocationBase < (ULONG_PTR)burst_tebs[i] - 0x10000u,
              "burst teb %d base=%p alloc=%p", i, burst_tebs[i], m.AllocationBase);
        int seen = 0;
        for (int a = 0; a < n_arenas; a++) if (arenas[a] == m.AllocationBase) seen = 1;
        if (!seen && n_arenas < 16) arenas[n_arenas++] = m.AllocationBase;
        memset(&m, 0, sizeof m);
        CHECK(VirtualQuery((BYTE *)burst_tebs[i] - 0x1000u, &m, sizeof m) == sizeof m && m.State == MEM_COMMIT,
              "burst teb64 %d", i);
    }
    CHECK(n_arenas == 2, "concurrent arena growth created %d arenas (expected 2)", n_arenas);
    for (int i = 0; i < BURST_TOTAL; i++) h[have++] = burst_handles[i];
    all_end(have);
}
#endif

/* ---- exit codes, asked by another process */
static DWORD WINAPI gives(void *p) { WaitForSingleObject(go, INFINITE); return (DWORD)(ULONG_PTR)p; }
static int child(void)
{
    char line[8];
    for (int i = 0; i < CODES; i++) { DWORD id = 0; h[i] = CreateThread(NULL, 0, gives, (void *)(ULONG_PTR)(100 + i), 0, &id); printf("%lu\n", id); }
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 1;
    all_end(CODES);
    for (int i = 0; i < 100; i++) { h[0] = CreateThread(NULL, 0, waits, NULL, 0, NULL); all_end(1); }
    puts("ended"); fflush(stdout);
    return !fgets(line, sizeof line, stdin);
}
static BOOL line_from(HANDLE r, char *b, int n)
{
    DWORD got;
    for (int i = 0; i < n - 1; i++) {
        if (!ReadFile(r, b + i, 1, &got, NULL) || !got) return FALSE;
        if (b[i] == '\n') { b[i] = 0; return TRUE; }
    }
    return FALSE;
}
static void codes_of_another_process(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE in_r, in_w, out_r, out_w, th[CODES];
    char me[MAX_PATH], cmd[MAX_PATH + 20], b[40];
    DWORD n;
    CreatePipe(&in_r, &in_w, &sa, 0); CreatePipe(&out_r, &out_w, &sa, 0);
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdInput = in_r, .hStdOutput = out_w, .hStdError = out_w };
    PROCESS_INFORMATION pi;
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" child", me);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess");
    CloseHandle(in_r); CloseHandle(out_w);
    if (!ok) return;
    for (int i = 0; i < CODES; i++) {
        BOOL got = line_from(out_r, b, sizeof b);
        th[i] = OpenThread(THREAD_QUERY_INFORMATION | SYNCHRONIZE, FALSE, got ? strtoul(b, NULL, 10) : 0);
        CHECK(got && th[i], "thread %d", i);
    }
    WriteFile(in_w, "x\n", 2, &n, NULL);
    CHECK(line_from(out_r, b, sizeof b) && !strncmp(b, "ended", 5), "the child's threads");
    for (int i = 0; i < CODES; i++) { DWORD code = 0; CHECK(GetExitCodeThread(th[i], &code) && code == 100u + i, "thread %d ended with %lu", i, code); CloseHandle(th[i]); }
    WriteFile(in_w, "x\n", 2, &n, NULL);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "the child's end");
    CloseHandle(in_w); CloseHandle(out_r); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
int main(int argc, char **argv)
{
    (void)argv;
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (argc > 1) return child();
    hook = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(hook && hook(55, 100) == 1, "run with TITANIA_TEST_HOOKS=1");
    if (!hook) return 1;
    counter_open();
    codes_of_another_process();
#ifndef _WIN64
    teb_arena_burst();
#endif
    many();
    if (sizeof(void *) == 4) until_it_fails();
    if (counter >= 0 && seh_hook) seh_hook(NULL, (void *)4, 0x7E570008);
    if (!fails) puts("TEST_THREAD_COST_1440 OK");
    return fails != 0;
}
