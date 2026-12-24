/*
 * How large the stacks are that a program gets, linked with a reserve of 8 MB (Makefile: --stack), and the floating point words
 * of a fiber.
 *   sizes   the size given to CreateFiber is what is committed at first; the reserve is the program's, as for a thread (EHR-1:
 *           CreateFiber(512 KB) had a stack of 544 KB and CreateFiber(0) 1 MB: C00000FD where Windows goes on)
 *   words   MXCSR and the x87 control word across SwitchToFiber: recorded on Windows 11 26100, sweep202, rows
 *           q1440.back.SwitchToFiber.* of both architectures (EHR-4)
 *   closed WHAT, zeroed WHAT   the program's PE header is PAGE_NOACCESS or all zero, as protections leave it (UNL-7): a thread,
 *           pool work, a timer and a fiber (WHAT: one of these words, or all) start as before, with the program's stack size
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

enum { MB = 1 << 20, LINKED = 8 * MB };
static void *home;
static SIZE_T size;
static HANDLE done;

static SIZE_T stack_size(void) { ULONG_PTR lo, hi; GetCurrentThreadStackLimits(&lo, &hi); return hi - lo; }
static __attribute__((noinline)) int use(int bytes)
{
    volatile char part[4096];
    part[0] = 1;
    return bytes > 0 ? use(bytes - 4096) + part[0] : part[0];
}
/* p: how much of the stack to use */
static void WINAPI fiber(void *p) { size = stack_size(); if (p) use((int)(INT_PTR)p); SwitchToFiber(home); }
static SIZE_T fiber_size(void *f)
{
    size = 0;
    CHECK(f, "gle %lu", GetLastError());
    if (f) { SwitchToFiber(f); DeleteFiber(f); }
    return size;
}
/* (Titania's own guard at a fiber's low end comes on top) */
#define IS(got, want) do { SIZE_T g_ = (got); CHECK(g_ >= (want) && g_ <= (want) + 0x10000, "%#llx, not %#llx", (unsigned long long)g_, (unsigned long long)(want)); } while (0)

static void test_sizes(void)
{
    IS(stack_size(), LINKED);
    IS(fiber_size(CreateFiber(0, fiber, NULL)), LINKED);
    IS(fiber_size(CreateFiber(0x40000, fiber, NULL)), LINKED);
    IS(fiber_size(CreateFiber(0x80000, fiber, NULL)), LINKED);
    IS(fiber_size(CreateFiberEx(0x1000, 0, 0, fiber, NULL)), LINKED);
    IS(fiber_size(CreateFiberEx(0x1000, 0, FIBER_FLAG_FLOAT_SWITCH, fiber, NULL)), LINKED);
    IS(fiber_size(CreateFiberEx(0x1000, 2 * MB, 0, fiber, NULL)), 2 * MB);        /* the program's own reserve */
    IS(fiber_size(CreateFiberEx(0x1000, 0x80000, 0, fiber, NULL)), 0x80000);
    IS(fiber_size(CreateFiber(LINKED + 0x1000, fiber, NULL)), LINKED + MB);       /* more than the reserve: up to the next MB */
    IS(fiber_size(CreateFiber(0x80000, fiber, (void *)(3 * MB))), LINKED);        /* 3 MB used: no C00000FD */
    SetLastError(0);
    CHECK(!CreateFiber((SIZE_T)-0x1000, fiber, NULL) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "gle %lu", GetLastError());
}

/* ------------------------------------------------------------------ header */

static DWORD WINAPI on_thread(void *p) { (void)p; size = stack_size(); SetEvent(done); return 0; }
static VOID CALLBACK on_timer(void *p, BOOLEAN fired) { (void)fired; on_thread(p); }
static VOID CALLBACK on_work(PTP_CALLBACK_INSTANCE i, void *p, PTP_WORK w) { (void)i; (void)w; on_thread(p); }
static void started(const char *what, BOOL ok)
{
    CHECK(ok, "%s: gle %lu", what, GetLastError());
    CHECK(!ok || WaitForSingleObject(done, 10000) == WAIT_OBJECT_0, "%s", what);
    CHECK(size >= LINKED && size <= LINKED + 0x10000, "%s: %#llx", what, (unsigned long long)size);
    size = 0;
}
static void test_header(const char *how, const char *what)
{
    BYTE *header = (BYTE *)GetModuleHandleA(NULL);
    const BOOL all = !strcmp(what, "all"), closed = !strcmp(how, "closed");
    DWORD old;
    CHECK(VirtualProtect(header, 0x1000, PAGE_READWRITE, &old), "gle %lu", GetLastError());
    if (!closed) memset(header, 0, 0x1000);
    CHECK(VirtualProtect(header, 0x1000, closed ? PAGE_NOACCESS : PAGE_READONLY, &old), "gle %lu", GetLastError());
    if (all || !strcmp(what, "thread")) {
        HANDLE t = CreateThread(NULL, 0, on_thread, NULL, 0, NULL);
        started("CreateThread", t != NULL);
        CloseHandle(t);
    }
    if (all || !strcmp(what, "work")) {
        started("QueueUserWorkItem", QueueUserWorkItem(on_thread, NULL, 0));
        PTP_POOL pool = CreateThreadpool(NULL);
        TP_CALLBACK_ENVIRON env;
        TP_POOL_STACK_INFORMATION info = { 0, 0 };
        CHECK(pool, "gle %lu", GetLastError());
        CHECK(pool && QueryThreadpoolStackInformation(pool, &info) && info.StackReserve == LINKED, "%#llx", (unsigned long long)info.StackReserve);
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        PTP_WORK w = CreateThreadpoolWork(on_work, NULL, &env);
        if (w) SubmitThreadpoolWork(w);
        started("SubmitThreadpoolWork", w != NULL);
    }
    if (all || !strcmp(what, "timer")) {
        HANDLE t = NULL;
        started("CreateTimerQueueTimer", CreateTimerQueueTimer(&t, NULL, on_timer, NULL, 1, 0, WT_EXECUTEONLYONCE));
    }
    if (all || !strcmp(what, "fiber")) {   /* (inferred: Windows was not asked) */
        fiber_size(CreateFiber(0x80000, fiber, NULL));
        SetEvent(done);
        started("CreateFiber", TRUE);
    }
}

/* ------------------------------------------------------------------ words */

struct words { DWORD mxcsr; WORD x87; };
static struct words get(void) { struct words w; __asm__ volatile("stmxcsr %0; fnstcw %1" : "=m"(w.mxcsr), "=m"(w.x87)); w.mxcsr &= ~0x3Fu; return w; }
static void set(DWORD mxcsr, WORD x87) { __asm__ volatile("ldmxcsr %0; fldcw %1" : : "m"(mxcsr), "m"(x87)); }
static struct words found;
static void WINAPI words_fiber(void *p) { (void)p; for (;;) { found = get(); set(0x3F80, 0x0F7F); SwitchToFiber(home); } }
static void test_words(void)
{
    static const struct { DWORD flag; DWORD mxcsr; WORD x87; } row[] = {   /* the caller's words; the flag of the called fiber and the caller */
        { 0, 0x1F80, 0x027F }, { 0, 0x9F80, 0x037F }, { FIBER_FLAG_FLOAT_SWITCH, 0x1F80, 0x027F }, { FIBER_FLAG_FLOAT_SWITCH, 0x9F80, 0x037F } };
    ConvertFiberToThread();
    for (int i = 0; i < 4; i++) {
        home = ConvertThreadToFiberEx(NULL, row[i].flag);
        void *f = CreateFiberEx(0, 0, row[i].flag, words_fiber, NULL);
        CHECK(home && f, "gle %lu", GetLastError());
        set(row[i].mxcsr, row[i].x87);
        SwitchToFiber(f);
        struct words back = get();
        set(0x1F80, 0x027F);
        /* x86 without the flag: the thread has one pair, no fiber its own. x64 and with the flag: each fiber its own */
        const BOOL shared = sizeof(void *) == 4 && !row[i].flag;
        const DWORD mxcsr = shared ? row[i].mxcsr : 0x1F80;
        const WORD x87 = shared ? row[i].x87 : 0x027F;
        CHECK(found.mxcsr == mxcsr && found.x87 == x87, "%d: the fiber finds %lX %X", i, found.mxcsr, found.x87);
        CHECK(back.mxcsr == (shared ? 0x3F80 : row[i].mxcsr) && back.x87 == (shared ? 0x0F7F : row[i].x87), "%d: afterwards %lX %X", i, back.mxcsr, back.x87);
        DeleteFiber(f);
        ConvertFiberToThread();
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    done = CreateEventA(NULL, FALSE, FALSE, NULL);
    home = ConvertThreadToFiber(NULL);
    CHECK(done && home && argc > 1, "gle %lu", GetLastError());
    if (argc > 1 && !strcmp(argv[1], "words")) test_words();
    else if (argc > 2) test_header(argv[1], argv[2]);
    else test_sizes();
    if (!fails) printf("TEST_FIBER_STACK_1440 OK\n");
    return fails != 0;
}
