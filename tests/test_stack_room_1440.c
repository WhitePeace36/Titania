/*
 * A stack overflow inside a callback: endless recursion that goes through an API at each level. No call ever returns, and Windows raises
 * STATUS_STACK_OVERFLOW inside the API: the program's handlers get it (sweep181 rows q1440.deep.overflow_through_nested_callbacks.*).
 * One group per run; each group overflows several times, with another frame size and with other calls at each level:
 *   callback   EnumSystemCodePagesW, a vectored handler takes the overflow, _resetstkoflw (KR1R-1)
 *   frame      the same, taken by a frame's handler above the recursion
 *   apc        an APC that waits for the next one, in SleepEx or for an event; no wait is left behind at the event
 *   window     a window procedure that sends the next message
 *   rpc        an exception of RpcRaiseException, caught at each level
 *   handlers   callback, and at each level an exception that a handler of the program's frame there takes
 *   reset      callback, but the program sets the guard pages itself, as the _resetstkoflw of the static C runtime does (BKT-1, BKT-3)
 *   fiber      callback and apc on the stack of a fiber (BKR-1); and callback with a wait at each level
 *              below the end of the stack: the overflow comes inside the wait, nothing of that is left at the event
 *   sizes      callback with frames of 4 to 8 KB, on a thread and on a fiber: the program's own probe of a frame larger than a page is the
 *              first touch below the stack, with the stack pointer still above that (SKV-1)
 *   hook       callback, and below the end of the stack a window hook that the overflow leaves: later messages still call it (SKV-2)
 *   locked     VirtualAlloc with 0.2 to 5 KB left on a fiber: its first touch below the stack is made under the runtime's lock (SKV-3)
 *   raise      RaiseException with 60 to 24 KB of stack left, also in an APC, reaches a frame's handler with its code (KR1R-2):
 *              recorded down to 24 KB, rows q1440.deep.*
 *   noreset    callback, without a reset the second overflow is no STATUS_STACK_OVERFLOW (RUN18-ANSWERS BX 2)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <malloc.h>
#include <rpc.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define NI __attribute__((noinline))
#define STACK_LOW() (*(ULONG_PTR *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)))
enum { CALLBACKS, APCS, MESSAGES, RPC, HANDLERS, WAITS, HOOKS, ROUNDS = 6 };

static __thread jmp_buf over_jb, *level_jb;
static __thread int depth, round_, by_frame, over, kind, wide, sent, going_on;
static volatile LONG overflows;
static volatile DWORD last_code;
static int no_reset;
static HWND window;
static HANDLE event;

static LONG CALLBACK over_veh(EXCEPTION_POINTERS *ep)
{
    const DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0001440 && kind == HANDLERS) return EXCEPTION_CONTINUE_SEARCH;
    if (c == 0xE0001440 && level_jb) { jmp_buf *j = level_jb; level_jb = NULL; longjmp(*j, 1); }
    last_code = c;
    if (c != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    if (going_on) return EXCEPTION_CONTINUE_EXECUTION;
    if (InterlockedIncrement(&overflows) == 2 && no_reset) TerminateProcess(GetCurrentProcess(), 81);
    if (by_frame) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(over_jb, 1);
}
/* a function whose frame has a handler */
static int __cdecl __attribute__((used)) on_exception(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d)
{
    (void)f; (void)c; (void)d;
    if (r->ExceptionFlags & 6) return 1;   /* an unwind */
    if (r->ExceptionCode == 0xE0001440 && level_jb) { jmp_buf *j = level_jb; level_jb = NULL; longjmp(*j, 1); }
    last_code = r->ExceptionCode;
    longjmp(over_jb, 2);
}
#ifdef _WIN64
extern void guarded(void (*fn)(void));
__asm__(".text\n.globl guarded\n.def guarded; .scl 2; .type 32; .endef\n.seh_proc guarded\nguarded:\n\tsubq $40, %rsp\n\t.seh_stackalloc 40\n"
        "\t.seh_endprologue\n\t.seh_handler on_exception, @except\n\tcall *%rcx\n\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
#else
static NI void guarded(void (*fn)(void))
{
    void *volatile rec[2] = { (void *)__readfsdword(0), (void *)on_exception };
    __writefsdword(0, (DWORD)(ULONG_PTR)rec);
    fn();
    __writefsdword(0, (DWORD)(ULONG_PTR)rec[0]);
}
#endif

/* ---- the recursions; frames of another size in each round, and from round 3 on calls that take locks at each level */
static void level(volatile char *frame)
{
    frame[0] = 1; depth++;
    if (round_ % ROUNDS < 3) return;
    MEMORY_BASIC_INFORMATION mi;
    void *p = HeapAlloc(GetProcessHeap(), 0, 100), *v = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p || !v || !VirtualQuery(v, &mi, sizeof mi)) CHECK(0, "a call in the recursion");
    if (v) VirtualFree(v, 0, MEM_RELEASE);
    HeapFree(GetProcessHeap(), 0, p);
}
#define FRAME() volatile char *frame = alloca(16 + 112 * (round_ % ROUNDS) + wide); level(frame)
static BOOL CALLBACK deeper(LPWSTR name) { (void)name; FRAME(); EnumSystemCodePagesW(deeper, CP_INSTALLED); return frame[0] != 1; }
static void CALLBACK deeper_apc(ULONG_PTR p)
{
    if (over) return;
    FRAME();
    QueueUserAPC(deeper_apc, GetCurrentThread(), p);
    if (round_ & 1) WaitForSingleObjectEx(event, INFINITE, TRUE); else SleepEx(0, TRUE);
    frame[1] = 1;
}
static LRESULT CALLBACK deeper_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m != WM_APP) return DefWindowProcW(w, m, wp, lp);
    FRAME();
    return SendMessageW(w, m, wp, lp) + frame[0];
}
static BOOL CALLBACK deeper_wait(LPWSTR name)
{
    FRAME();
    (void)name;
    if ((ULONG_PTR)frame < STACK_LOW() + 0x1000) WaitForSingleObject(event, 1);
    EnumSystemCodePagesW(deeper_wait, CP_INSTALLED);
    return frame[0] != 1;
}
static NI void deeper_rpc(void)
{
    FRAME();
    jmp_buf jb;
    if (!setjmp(jb)) { level_jb = &jb; RpcRaiseException(0xE0001440); }
    deeper_rpc();
    frame[1] = 1;
}
static void raise_it(void) { RaiseException(0xE0001440, 0, 0, NULL); }
static BOOL CALLBACK deeper_handlers(LPWSTR name)
{
    FRAME();
    jmp_buf jb;
    (void)name;
    if (!setjmp(jb)) { level_jb = &jb; guarded(raise_it); }
    EnumSystemCodePagesW(deeper_handlers, CP_INSTALLED);
    return frame[0] != 1;
}
static volatile LONG hook_calls;
static LRESULT CALLBACK left_hook(int code, WPARAM w, LPARAM l)
{
    hook_calls++;
    if (kind == HOOKS) EnumSystemCodePagesW(deeper, CP_INSTALLED);
    return CallNextHookEx(NULL, code, w, l);
}
static BOOL CALLBACK deeper_hook(LPWSTR name)
{
    FRAME();
    (void)name;
    if ((ULONG_PTR)frame < STACK_LOW() && !sent++) SendMessageW(window, WM_NULL, 0, 0);
    EnumSystemCodePagesW(deeper_hook, CP_INSTALLED);
    return frame[0] != 1;
}
static void recurse(void)
{
    sent = 0;
    if (kind == CALLBACKS) deeper(NULL);
    else if (kind == APCS) deeper_apc(0);
    else if (kind == WAITS) deeper_wait(NULL);
    else if (kind == MESSAGES) SendMessageW(window, WM_APP, 0, 0);
    else if (kind == HANDLERS) deeper_handlers(NULL);
    else if (kind == HOOKS) deeper_hook(NULL);
    else deeper_rpc();
}

/* ---- the resets */
static int own_reset(void)
{
    MEMORY_BASIC_INFORMATION mi;
    DWORD old;
    BYTE *at = (BYTE *)STACK_LOW();
    for (;; at = (BYTE *)mi.BaseAddress + mi.RegionSize) {   /* the lowest committed page */
        if (!VirtualQuery(at, &mi, sizeof mi)) return 0;
        if (mi.State == MEM_COMMIT) break;
    }
    if (mi.Protect & PAGE_GUARD) return 1;
    const SIZE_T guard = sizeof(void *) == 8 ? 0x2000 : 0x1000;
    return VirtualAlloc(mi.BaseAddress, guard, MEM_COMMIT, PAGE_READWRITE) && VirtualProtect(mi.BaseAddress, guard, PAGE_READWRITE | PAGE_GUARD, &old);
}
static void overflow_rounds(const char *what, int kind_, int frame, int own)
{
    kind = kind_; by_frame = frame;
    for (round_ = 0; round_ < ROUNDS; round_++) {
        const LONG before = overflows;
        depth = 0; last_code = 0; level_jb = NULL;
        const int how = setjmp(over_jb);
        if (!how) {
            if (frame) guarded(recurse); else recurse();
            CHECK(0, "%s: the recursion ends", what);
        }
        CHECK(how == 1 + frame && overflows == before + 1 && last_code == EXCEPTION_STACK_OVERFLOW, "%s, round %d: %ld overflows, last code %lx, way %d", what, round_, overflows - before, last_code, how);
        CHECK(depth > 20, "%s, round %d: depth %d", what, round_, depth);
        over = 1;
        if (kind == APCS) SleepEx(0, TRUE);   /* (the last level's APC may still wait: the overflow can come before it runs) */
        over = 0;
        CHECK(SetEvent(event) && WaitForSingleObject(event, 0) == WAIT_OBJECT_0, "%s, round %d: a wait of the recursion took the event", what, round_);
        CHECK(own ? own_reset() : _resetstkoflw(), "%s, round %d: reset", what, round_);
    }
}

/* ---- groups */
static const char *group;
static void CALLBACK over_fiber(void *home)
{
    overflow_rounds("fiber, callback", CALLBACKS, 0, 0);
    overflow_rounds("fiber, frame", CALLBACKS, 1, 0);
    overflow_rounds("fiber, apc", APCS, 0, 0);
    overflow_rounds("fiber, wait", WAITS, 0, 0);
    SwitchToFiber(home);
}
static void sizes(void)
{
    for (wide = 0x1000; wide < 0x2000; wide += 48) overflow_rounds(group, CALLBACKS, 0, 0);
    wide = 0;
}
static void CALLBACK sizes_fiber(void *home) { sizes(); SwitchToFiber(home); }
static __thread int left_bytes, came_back;
static NI void call_at_end(void)
{
    going_on = 1;   /* (the program's own overflow, by the probe of this frame) */
    volatile char *p = alloca((ULONG_PTR)__builtin_frame_address(0) - STACK_LOW() - 0x1000 - left_bytes);
    p[0] = 1;
    going_on = 0;
    VirtualFree(VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), 0, MEM_RELEASE);
}
static void CALLBACK locked_fiber(void *home)
{
    if (!setjmp(over_jb)) call_at_end();
    going_on = 0; came_back++;
    SwitchToFiber(home);
}
static void locked(void)
{
    void *home = ConvertThreadToFiber(NULL);
    int n = 0;
    for (left_bytes = 208; left_bytes < 0x1400; left_bytes += 32, n++) {
        void *f = CreateFiber(0x40000, locked_fiber, home);
        CHECK(f != NULL, "CreateFiber: %lu", GetLastError());
        if (!f) return;
        SwitchToFiber(f);
        DeleteFiber(f);
    }
    CHECK(came_back == n, "%d of %d", came_back, n);
}
static void make_window(WNDPROC proc)
{
    WNDCLASSW wc = { .lpfnWndProc = proc, .lpszClassName = L"stack_room_1440" };
    RegisterClassW(&wc);
    window = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(window != NULL, "CreateWindowEx: %lu", GetLastError());
}
static void hook(void)
{
    make_window(DefWindowProcW);
    HHOOK h = SetWindowsHookExW(WH_CALLWNDPROC, left_hook, NULL, GetCurrentThreadId());
    CHECK(h != NULL, "SetWindowsHookEx: %lu", GetLastError());
    for (int i = 0; i < 5; i++) overflow_rounds(group, HOOKS, 0, 0);
    kind = CALLBACKS; hook_calls = 0;
    SendMessageW(window, WM_NULL, 0, 0);
    CHECK(hook_calls == 1, "%ld calls of the hook", hook_calls);
    CHECK(UnhookWindowsHookEx(h), "UnhookWindowsHookEx: %lu", GetLastError());
}
static DWORD WINAPI over_thread(void *p)
{
    (void)p;
    if (!strcmp(group, "callback")) overflow_rounds(group, CALLBACKS, 0, 0);
    else if (!strcmp(group, "frame")) overflow_rounds(group, CALLBACKS, 1, 0);
    else if (!strcmp(group, "apc")) overflow_rounds(group, APCS, 0, 0);
    else if (!strcmp(group, "rpc")) overflow_rounds(group, RPC, 0, 0);
    else if (!strcmp(group, "handlers")) overflow_rounds(group, HANDLERS, 0, 0);
    else if (!strcmp(group, "reset")) overflow_rounds(group, CALLBACKS, 0, 1);
    else if (!strcmp(group, "window")) {
        make_window(deeper_proc);
        if (window) overflow_rounds(group, MESSAGES, 0, 0);
    } else if (!strcmp(group, "noreset")) {
        setjmp(over_jb);
        recurse();
    } else if (!strcmp(group, "hook")) hook();
    else if (!strcmp(group, "locked")) locked();
    else {
        if (!strcmp(group, "sizes")) sizes();
        void *f = CreateFiber(0x40000, !strcmp(group, "sizes") ? sizes_fiber : over_fiber, ConvertThreadToFiber(NULL));
        CHECK(f != NULL, "CreateFiber: %lu", GetLastError());
        SwitchToFiber(f);
        DeleteFiber(f);
    }
    return 0;
}

/* ---- raise */
static int left;
static void raise_low(void)
{
    volatile char *p = alloca((ULONG_PTR)__builtin_frame_address(0) - STACK_LOW() - left * 1024);
    p[0] = 1;
    RaiseException(0xE0001441, 0, 0, NULL);
    CHECK(0, "RaiseException returns");
}
static void CALLBACK raise_apc(ULONG_PTR p) { (void)p; raise_low(); }
static void raise_in_apc(void) { QueueUserAPC(raise_apc, GetCurrentThread(), 0); SleepEx(0, TRUE); }
static DWORD WINAPI raise_thread(void *in_apc)
{
    for (left = 60; left >= 24; left -= 2) {
        last_code = 0;
        const int how = setjmp(over_jb);
        if (!how) guarded(in_apc ? raise_in_apc : raise_low);
        CHECK(how == 2 && last_code == 0xE0001441, "%s, %d KB left: way %d, code %lx", in_apc ? "in an APC" : "plain", left, how, last_code);
        CHECK(_resetstkoflw(), "%d KB left: reset", left);
    }
    return 0;
}
static void on_thread(LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t = CreateThread(NULL, 0x100000, fn, arg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0, "the thread does not end");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    group = argc > 1 ? argv[1] : "";
    if (!strcmp(group, "raise")) { on_thread(raise_thread, NULL); on_thread(raise_thread, (void *)1); }
    else if (!strcmp(group, "noreset") && argc == 2) {
        char me[MAX_PATH], cmd[2 * MAX_PATH];
        DWORD code = 99;
        GetModuleFileNameA(NULL, me, sizeof me);
        snprintf(cmd, sizeof cmd, "\"%s\" noreset child", me);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == EXCEPTION_ACCESS_VIOLATION, "the process ends with %lx", code);
        TerminateProcess(pi.hProcess, 99);
    } else if (strstr("callback frame apc window rpc handlers reset fiber sizes hook locked noreset", group) && *group) {
        no_reset = !strcmp(group, "noreset");
        AddVectoredExceptionHandler(1, over_veh);
        event = CreateEventW(NULL, FALSE, FALSE, NULL);
        on_thread(over_thread, NULL);
    } else { printf("callback, frame, apc, window, rpc, handlers, reset, fiber, sizes, hook, locked, raise or noreset\n"); return 2; }
    if (!fails) printf("TEST_STACK_ROOM_1440 %s OK\n", group);
    return fails != 0;
}
