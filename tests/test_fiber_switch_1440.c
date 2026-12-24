/*
 * SwitchToFiber: what it costs, what stays with a fiber, and the end of a thread that is a fiber.
 *   speed  the instructions of a switch, counted by tests/step_count.py (FSW-1: the thread's whole exception state was copied
 *          at each one), also between fibers of which one is inside a handler; then: what a handler in progress keeps belongs to
 *          its fiber, on whichever thread that goes on
 *   exit   a thread that is a fiber and calls ExitThread on a stack it switched to by hand ends for good (RRH-7: its Linux
 *          thread waited for ever for somebody to delete the fiber); one whose own fiber waits elsewhere keeps that one's stack
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "linux_id.h"

static LONG fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void *home, *other, *third;

/* ------------------------------------------------------------------ speed */

static void WINAPI bounce(void *p) { (void)p; for (;;) SwitchToFiber(home); }
/* the instructions of a switch to f and back, the first one not counted */
static __attribute__((noinline)) int there_and_back(void *f)
{
    int n = 0;
    SwitchToFiber(f);
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    SwitchToFiber(f);
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n) :: "memory", "edx");
    return n;
}
enum { MARK = 0xE1440001, INNER = 0xE1440002 };
static int busy_count, handled, inner_seen, order_bad;
static void (*in_handler)(void);
static LONG CALLBACK on_exception(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == INNER) { inner_seen++; return EXCEPTION_CONTINUE_EXECUTION; }
    if (ep->ExceptionRecord->ExceptionCode != MARK) return EXCEPTION_CONTINUE_SEARCH;
    volatile ULONG_PTR arg = ep->ExceptionRecord->ExceptionInformation[0];
    in_handler();
    if (ep->ExceptionRecord->ExceptionInformation[0] != arg || ep->ExceptionRecord->ExceptionCode != MARK) order_bad++;
    handled++;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void raise_mark(void (*fn)(void)) { ULONG_PTR a = (ULONG_PTR)fn; in_handler = fn; RaiseException(MARK, 0, 1, &a); }
static void count_busy(void) { busy_count = there_and_back(other); }
static void raise_inner(void) { int n = inner_seen; RaiseException(INNER, 0, 0, NULL); CHECK(inner_seen == n + 1, "%d", inner_seen - n); }

/* a fiber inside a handler, another one inside its own, one outside of any; each raises on, in every order */
static volatile int stage;
static void second_handler(void) { raise_inner(); stage = 2; SwitchToFiber(third); raise_inner(); CHECK(stage == 4, "%d", stage); stage = 5; SwitchToFiber(home); }
static void WINAPI second_fiber(void *p)
{
    int n = handled;
    (void)p;
    raise_inner();
    raise_mark(second_handler);
    CHECK(handled == n + 2, "%d", handled - n);   /* (home's is over, too) */
    stage = 7;
    for (;;) SwitchToFiber(home);
}
static void WINAPI third_fiber(void *p) { (void)p; CHECK(stage == 2, "%d", stage); raise_inner(); stage = 3; SwitchToFiber(home); raise_inner(); for (;;) SwitchToFiber(home); }
static void first_handler(void)
{
    raise_inner();
    stage = 1;
    SwitchToFiber(other);
    CHECK(stage == 3, "%d", stage);
    raise_inner();
    stage = 4;
    SwitchToFiber(other);
    CHECK(stage == 5, "%d", stage);
    raise_inner();
    SwitchToFiber(third);
}
/* a fiber inside a handler goes on on another thread, and the first thread has nothing of it left */
static void *mover, *mover_back;
static void move_handler(void) { raise_inner(); SwitchToFiber(mover_back); raise_inner(); }
static void WINAPI move_fiber(void *p) { (void)p; raise_mark(move_handler); raise_inner(); stage = 9; for (;;) SwitchToFiber(mover_back); }
static DWORD WINAPI move_thread(void *p)
{
    (void)p;
    mover_back = ConvertThreadToFiber(NULL);
    raise_inner();
    SwitchToFiber(mover);
    raise_inner();
    return !ConvertFiberToThread();
}
#ifdef __x86_64__
typedef void *(__cdecl *set_translator)(void *);
static set_translator translator;
static void *seen_translator;
static BOOL (__cdecl *hold)(EXCEPTION_POINTERS *, void **), (__cdecl *not_held)(const void *);
static void (__cdecl *let_go)(void **, BOOL);
/* as in a catch block that holds the object obj, until let_go */
static BOOL hold_object(const void *obj, void **token)
{
    static CONTEXT ctx;
    EXCEPTION_RECORD rec = { .ExceptionCode = MARK, .NumberParameters = 2, .ExceptionInformation = { 0, (ULONG_PTR)obj } };
    return hold(&(EXCEPTION_POINTERS){ &rec, &ctx }, token);
}
static int held_home, held_other;   /* thrown objects */
static void WINAPI cxx_fiber(void *p)
{
    void *token;
    (void)p;
    seen_translator = translator((void *)0x2222);
    CHECK(not_held(&held_home) && hold_object(&held_other, &token) && !not_held(&held_other), "the other fiber's catch block");
    SwitchToFiber(home);
    CHECK(not_held(&held_home) && !not_held(&held_other), "the other fiber's catch block");
    let_go(&token, TRUE);
    CHECK(not_held(&held_other), "let go");
    seen_translator = translator(NULL);
    SwitchToFiber(home);
}
#endif

static void test_speed(void)
{
    enum { LIMIT = sizeof(void *) == 8 ? 760 : 560, BUSY = 1000 };   /* a switch there and one back; x64 took 1966, x86 2567 */
    void *veh = AddVectoredExceptionHandler(1, on_exception);
    home = ConvertThreadToFiber(NULL);
    other = CreateFiber(0, bounce, NULL);
    CHECK(veh && home && other, "gle %lu", GetLastError());
    int n = there_and_back(other);
    printf("speed: %d instructions there and back\n", n);
    CHECK(n > 0 && n <= LIMIT, "%d instructions, limit %d", n, LIMIT);
    raise_mark(count_busy);
    printf("speed: %d inside a handler\n", busy_count);
    CHECK(busy_count > 0 && busy_count <= BUSY && handled == 1, "%d instructions, limit %d", busy_count, BUSY);
    n = there_and_back(other);
    printf("speed: %d after it\n", n);
    CHECK(n > 0 && n <= LIMIT, "%d instructions, limit %d", n, LIMIT);
    DeleteFiber(other);

    other = CreateFiber(0, second_fiber, NULL);
    third = CreateFiber(0, third_fiber, NULL);
    CHECK(other && third, "gle %lu", GetLastError());
    raise_mark(first_handler);
    CHECK(handled == 2, "%d", handled);
    SwitchToFiber(other);   /* out of its handler */
    CHECK(stage == 7 && handled == 3, "%d %d", stage, handled);
    raise_inner();
    n = there_and_back(other);
    printf("speed: %d after all of them\n", n);
    CHECK(n > 0 && n <= LIMIT, "%d instructions, limit %d", n, LIMIT);
    DeleteFiber(other); DeleteFiber(third);

    /* moved to another thread in its handler; deleted in its handler */
    mover = CreateFiber(0, move_fiber, NULL);
    mover_back = home;
    SwitchToFiber(mover);
    raise_inner();
    HANDLE t = CreateThread(NULL, 0, move_thread, NULL, 0, NULL);
    DWORD ec = 99;
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ec) && !ec && stage == 9 && handled == 4, "%lu %d %d", ec, stage, handled);
    CloseHandle(t);
    DeleteFiber(mover);
    mover = CreateFiber(0, move_fiber, NULL);
    mover_back = home;
    SwitchToFiber(mover);
    DeleteFiber(mover);
    raise_inner();
    raise_mark(raise_inner);
    CHECK(handled == 5 && !order_bad, "%d %d", handled, order_bad);

#ifdef __x86_64__   /* each fiber its own exception translator and catch blocks (x86, whose msvcrt lacks these helpers: tests/cxxeh64.cpp, stacks) */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    translator = (set_translator)(void *)GetProcAddress(crt, "?_set_se_translator@@YAP6AXIPEAU_EXCEPTION_POINTERS@@@ZP6AXI0@Z@Z");
    hold = (BOOL (__cdecl *)(EXCEPTION_POINTERS *, void **))(void *)GetProcAddress(crt, "__CxxRegisterExceptionObject");
    let_go = (void (__cdecl *)(void **, BOOL))(void *)GetProcAddress(crt, "__CxxUnregisterExceptionObject");
    not_held = (BOOL (__cdecl *)(const void *))(void *)GetProcAddress(crt, "_IsExceptionObjectToBeDestroyed");
    CHECK(translator && hold && let_go && not_held, "gle %lu", GetLastError());
    if (translator && hold && let_go && not_held) {
        void *f = CreateFiber(0, cxx_fiber, NULL), *token;
        translator((void *)0x1111);
        CHECK(hold_object(&held_home, &token) && !not_held(&held_home), "a catch block");
        SwitchToFiber(f);
        CHECK(!seen_translator && !not_held(&held_home) && not_held(&held_other), "%p", seen_translator);
        void *mine = translator((void *)0x3333);
        CHECK(mine == (void *)0x1111, "%p", mine);
        let_go(&token, TRUE);
        SwitchToFiber(f);
        CHECK(seen_translator == (void *)0x2222 && not_held(&held_home) && not_held(&held_other), "%p", seen_translator);
        mine = translator(NULL);
        CHECK(mine == (void *)0x3333, "%p", mine);
        DeleteFiber(f);
    }
#endif
    CHECK(ConvertFiberToThread(), "gle %lu", GetLastError());
    RemoveVectoredExceptionHandler(veh);
}

/* ------------------------------------------------------------------ exit */

static void on_stack(void (*fn)(void *), void *arg, void *top)
{
#ifdef __x86_64__
    __asm__ volatile("mov %%rsp, %%rbx; mov %2, %%rsp; sub $0x20, %%rsp; call *%1; mov %%rbx, %%rsp"
                     : "+c"(arg) : "r"(fn), "r"(top) : "rax", "rbx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc");
#else
    __asm__ volatile("mov %%esp, %%ebx; mov %2, %%esp; sub $12, %%esp; push %0; call *%1; mov %%ebx, %%esp"
                     : : "r"(arg), "r"(fn), "r"(top) : "eax", "ebx", "ecx", "edx", "memory", "cc");
#endif
}
static void leave(void *code) { ExitThread((DWORD)(ULONG_PTR)code); }
static BYTE *hand_stack;
static DWORD WINAPI exit_by_hand(void *p)
{
    void *own = ConvertThreadToFiber(NULL);
    if (p) {   /* it was on another fiber before */
        home = own;
        other = CreateFiber(0, bounce, NULL);
        SwitchToFiber(other);
        DeleteFiber(other);
    }
    if (own) on_stack(leave, (void *)0x47, hand_stack + 0x10000);
    return 1;
}
static BOOL linux_thread_gone(DWORD tid)   /* (Windows has no such file) */
{
    char path[64];
    snprintf(path, sizeof path, "Z:\\proc\\self\\task\\%lu", linux_id(tid));
    for (int i = 0; i < 200; i++, Sleep(5)) if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) return TRUE;
    return FALSE;
}

/* the thread's own fiber waits, and its other fiber ends the thread on a piece of that one's stack */
static void *waiting;
static volatile int waiting_went_on;
static void WINAPI end_on_piece(void *top) { on_stack(leave, (void *)0x48, top); }
static DWORD WINAPI exit_on_piece(void *p)
{
    __attribute__((aligned(16))) volatile BYTE local[4096], piece[0x8000];
    (void)p;
    waiting = ConvertThreadToFiber(NULL);
    void *f = CreateFiber(0, end_on_piece, (void *)(piece + sizeof piece));
    for (int i = 0; i < 4096; i++) local[i] = (BYTE)(i * 7);
    if (waiting && f) SwitchToFiber(f);
    int bad = 0;
    for (int i = 0; i < 4096; i++) bad += local[i] != (BYTE)(i * 7);
    waiting_went_on = bad ? -bad : 1;
    SwitchToFiber(home);
    return 1;
}
static void test_exit(void)
{
    hand_stack = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < 2; i++) {
        DWORD tid = 0, ec = 0;
        HANDLE t = CreateThread(NULL, 0, exit_by_hand, (void *)(ULONG_PTR)i, 0, &tid);
        CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ec) && ec == 0x47, "%d: %#lx", i, ec);
        CHECK(linux_thread_gone(tid), "%d: the Linux thread is still there", i);
        CloseHandle(t);
    }
    DWORD ec = 0, tid = 0;
    HANDLE t = CreateThread(NULL, 0, exit_on_piece, NULL, 0, &tid);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &ec) && ec == 0x48, "%#lx", ec);
    CloseHandle(t);
    home = ConvertThreadToFiber(NULL);
    if (home && waiting) SwitchToFiber(waiting);
    CHECK(waiting_went_on == 1, "%d", waiting_went_on);
    DeleteFiber(waiting);
    CHECK(linux_thread_gone(tid), "the Linux thread is still there");
    ConvertFiberToThread();
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "exit")) test_exit();
    else test_speed();
    if (!fails) printf("TEST_FIBER_SWITCH_1440 OK\n");
    return fails != 0;
}
