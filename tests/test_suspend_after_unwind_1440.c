/* A thread whose exception was walked through the runtime's own frames can still be suspended, and so can a thread it starts.
 *
 * The walk reads the stack of host code. It ran into a page of the thread's stack that was not committed yet, and the fault
 * handler jumped out to the walk's guard with its signal mask: the suspend signal stayed blocked, SuspendThread waited for
 * ever (test_hunt5_boundary hung in it). Each thread starts at another depth of its stack, so some always meet that page. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define CODE 0xE0001440u
static __thread jmp_buf jmp;
static LONG CALLBACK veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CODE) longjmp(jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL CALLBACK code_page(LPWSTR s) { (void)s; RaiseException(CODE, 0, 0, NULL); return FALSE; }
static VOID CALLBACK apc(ULONG_PTR p) { (void)p; RaiseException(CODE, 0, 0, NULL); }

/* the signals this thread blocks (Titania only; Windows has no such file: empty) */
static void blocked(char out[32])
{
    char buf[4096];
    DWORD n = 0;
    out[0] = 0;
    HANDLE f = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (ReadFile(f, buf, sizeof buf - 1, &n, NULL)) {
        buf[n] = 0;
        const char *p = strstr(buf, "SigBlk:");
        if (p) sscanf(p + 7, "%31s", out);
    }
    CloseHandle(f);
}

static const char *const ways[] = { "an exception the runtime raises", "an exception out of a callback", "an exception out of an APC" };
struct work { int way, depth; char before[32], after[32]; volatile LONG spinning, child_spinning, stop; HANDLE child; int caught; };

static DWORD WINAPI child(void *p)
{
    struct work *k = p;
    InterlockedExchange(&k->child_spinning, 1);
    while (!InterlockedCompareExchange(&k->stop, 0, 0)) YieldProcessor();
    return 0;
}
static __attribute__((noinline)) void go(struct work *k)
{
    volatile char *room = alloca(k->depth);   /* touched from the top down, as a stack grows */
    for (int i = k->depth - 1; i >= 0; i -= 512) room[i] = 1;
    if (setjmp(jmp)) { k->caught = 1; return; }
    if (k->way == 0) RpcRaiseException(CODE);
    if (k->way == 1) EnumSystemCodePagesW(code_page, CP_INSTALLED);
    if (k->way == 2) { QueueUserAPC(apc, GetCurrentThread(), 0); SleepEx(0, TRUE); }
}
static DWORD WINAPI worker(void *p)
{
    struct work *k = p;
    blocked(k->before);
    go(k);
    blocked(k->after);
    k->child = CreateThread(NULL, 0, child, k, 0, NULL);
    InterlockedExchange(&k->spinning, 1);
    while (!InterlockedCompareExchange(&k->stop, 0, 0)) YieldProcessor();
    return 0;
}

/* SuspendThread in a thread of its own: it may never return */
static HANDLE sus_go, sus_done, sus_target;
static DWORD sus_ret;
static DWORD WINAPI suspender(void *p)
{
    (void)p;
    while (WaitForSingleObject(sus_go, INFINITE) == WAIT_OBJECT_0) { sus_ret = SuspendThread(sus_target); SetEvent(sus_done); }
    return 0;
}
static void check_suspend(HANDLE th, const char *who, const struct work *k)
{
    sus_target = th;
    SetEvent(sus_go);
    if (WaitForSingleObject(sus_done, 10000) != WAIT_OBJECT_0) {
        printf("FAIL line %d: SuspendThread hangs on %s: %s, depth %d, blocked signals %s before, %s after\n", __LINE__, who, ways[k->way], k->depth, k->before, k->after);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    CHECK(sus_ret == 0, "SuspendThread on %s = %lu", who, sus_ret);
    CHECK(ResumeThread(th) == 1, "ResumeThread on %s", who);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    AddVectoredExceptionHandler(1, veh);
    sus_go = CreateEventA(NULL, FALSE, FALSE, NULL);
    sus_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    CloseHandle(CreateThread(NULL, 0, suspender, NULL, 0, NULL));
    for (int pass = 0; pass < 6; pass++) {   /* first the signals of all three ways: a hanging SuspendThread ends the test */
        int way = pass % 3, changed = 0;
        for (int i = 0; i < 32; i++) {
            struct work k = { .way = way, .depth = 512 + i * 2048 };
            HANDLE th = CreateThread(NULL, 0, worker, &k, 0, NULL);
            while (!InterlockedCompareExchange(&k.spinning, 0, 0) || !InterlockedCompareExchange(&k.child_spinning, 0, 0)) SwitchToThread();
            CHECK(k.caught, "%s, depth %d: not caught", ways[way], k.depth);
            if (strcmp(k.before, k.after)) {
                if (!changed++) printf("  %s, depth %d: blocked signals %s before, %s after\n", ways[way], k.depth, k.before, k.after);
            }
            if (pass >= 3) {
                check_suspend(th, "the thread", &k);
                check_suspend(k.child, "a thread it started", &k);
            }
            InterlockedExchange(&k.stop, 1);
            WaitForSingleObject(th, INFINITE);
            WaitForSingleObject(k.child, INFINITE);
            CloseHandle(th);
            CloseHandle(k.child);
        }
        CHECK(!changed, "%s: %d of 32 threads block other signals than before", ways[way], changed);
    }
    if (!fails) printf("SUSPEND AFTER UNWIND OK\n");
    return fails != 0;
}
