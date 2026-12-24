/* Wave 1440: what a thread leaves of the program's address space when it is gone (NTF-3, TE-2).
 *
 * Recorded on Windows 11 26100, both arches (q1440.terminate.2000_threads.*): the stack of a thread ended by TerminateThread is
 * free right after its handle is signalled, always, whether it slept or waited; 2000 threads that ended, that TerminateThread
 * ended or that never ran cost less than 32 MiB. (Bug: the stack stayed: 2.25 MB of addresses a thread, and CreateThread of a
 * 32-bit program failed with error 8 after some hundred.) Titania keeps the host's thread of one that was stopped (about 360 KB):
 * less than 512 KiB each is checked for those. */
#include <windows.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); if (fails++ < 20) { printf("FAIL line %d: %s (err %lu): ", __LINE__, #c, e_); printf(__VA_ARGS__); printf("\n"); } } } while (0)
enum { N = 300 };
static HANDLE never;
static void *volatile stack_at;   /* of the thread at work, once it runs */
static volatile LONG_PTR beat;

static DWORD WINAPI ends(void *p) { stack_at = &p; return 0; }
static DWORD WINAPI sleeps(void *p) { stack_at = &p; Sleep(INFINITE); return 0; }
static DWORD WINAPI waits(void *p) { stack_at = &p; WaitForSingleObject(never, INFINITE); return 0; }
static DWORD WINAPI computes(void *p) { stack_at = &p; for (;;) beat++; }

/* the addresses in use, in KiB. Without regions of 32 MiB and more: 64 bit, the host's malloc reserves 64 MiB for each of some
 * threads that run at the same time and keeps them for later ones; a thread's own parts are smaller */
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
static void one(DWORD (WINAPI *fn)(void *), BOOL terminate, DWORD flags)
{
    stack_at = NULL;
    HANDLE t = CreateThread(NULL, 0, fn, NULL, flags, NULL);
    CHECK(t != NULL, "CreateThread");
    if (!t) return;
    if (terminate && !flags) {
        while (!stack_at) Sleep(0);
        if (fn == computes) for (LONG_PTR b = beat; beat == b; ) Sleep(0);
        else Sleep(1);   /* (most of them sleep or wait by then) */
    }
    if (terminate) CHECK(TerminateThread(t, 7), "TerminateThread");
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the thread's end");
    if (terminate && !flags) {
        MEMORY_BASIC_INFORMATION m = { 0 };
        CHECK(VirtualQuery(stack_at, &m, sizeof m) && m.State == MEM_FREE, "the stack at %p: state %#lx, base %p", stack_at, m.State, m.AllocationBase);
    }
    CloseHandle(t);
}
static void run(const char *name, DWORD (WINAPI *fn)(void *), BOOL terminate, DWORD flags, ULONGLONG limit_kib)
{
    for (int i = 0; i < 4; i++) one(fn, terminate, flags);   /* what is kept for the next ones */
    ULONGLONG t0 = GetTickCount64(), before = used_kib(), lost;
    for (int i = 0; i < N; i++) one(fn, terminate, flags);
    /* (a thread that ended by itself gives its memory back just after its handle is signalled) */
    for (ULONGLONG until = GetTickCount64() + 1000; ; Sleep(1)) {
        ULONGLONG after = used_kib();
        lost = after > before ? after - before : 0;
        if (lost < limit_kib || GetTickCount64() > until) break;
    }
    printf("%s: %d threads cost %llu KiB of addresses, %llu ms\n", name, N, lost, GetTickCount64() - t0);
    fflush(stdout);
    CHECK(lost < limit_kib, "%s: %llu KiB lost", name, lost);
}
static HANDLE volatile resumed;
static volatile LONG resume_stop;
static DWORD WINAPI resumes(void *p) { while (!resume_stop) if (resumed) ResumeThread(resumed); return 0; }
/* ResumeThread on a thread that is not suspended, while TerminateThread ends it: the thread stays ended. (Bug: ResumeThread took
 * the stop of TerminateThread back, and the ended thread ran on, on a stack that was free: an access violation. THR32-1) */
static void surplus_resume(void)
{
    static HANDLE t[60];
    HANDLE r = CreateThread(NULL, 0, resumes, NULL, 0, NULL);
    ULONGLONG t0 = GetTickCount64();
    int i, ran = 0;
    CHECK(r != NULL, "CreateThread");
    for (i = 0; r && i < 60; i++) {
        LONG_PTR b = beat;
        t[i] = CreateThread(NULL, 0, computes, NULL, 0, NULL);
        CHECK(t[i] != NULL, "CreateThread");
        if (!t[i]) break;
        while (beat == b) Sleep(0);
        resumed = t[i];
        Sleep(i & 1);
        CHECK(TerminateThread(t[i], 7), "TerminateThread");
        CHECK(WaitForSingleObject(t[i], 5000) == WAIT_OBJECT_0, "the thread's end");
        b = beat;
        Sleep(2);
        ran += beat != b;
    }
    resume_stop = 1;
    if (r) CHECK(WaitForSingleObject(r, 5000) == WAIT_OBJECT_0, "the resuming thread's end");
    CHECK(!ran, "an ended thread ran on (seen in %d of %d rounds)", ran, i);
    while (i--) CloseHandle(t[i]);
    if (r) CloseHandle(r);
    printf("surplus ResumeThread: %llu ms\n", GetTickCount64() - t0);
}
int main(void)
{
    never = CreateEventA(NULL, TRUE, FALSE, NULL);
    run("ended", ends, FALSE, 0, 32 << 10);
    run("never ran", ends, TRUE, CREATE_SUSPENDED, 32 << 10);
    run("sleeping", sleeps, TRUE, 0, N * 512);
    run("waiting", waits, TRUE, 0, N * 512);
    run("computing", computes, TRUE, 0, N * 512);
    surplus_resume();
    if (!fails) puts("TEST_THREAD_MEMORY_1440 OK");
    return fails != 0;
}
