/*
 * Breakpoints, single steps, bad handler records and stack overflows inside callbacks. One group per run:
 *   dr        a hardware breakpoint on code: the context has no resume flag and the place hits again until the handler sets it (EHR-5);
 *             several registers on one address: Dr6 names all of them (EHR-6). Recorded on Windows 11 26100, x64 and x86: sweep277 rows
 *             q1440.hit.execute.*, .two_on_the_same_variable, .one_armed_two_at_the_address; sweep365 rows q1440.step.Dr0_*
 *   step      the trap flag, set again at each step, goes on behind the call of an API (EHR-7): sweep365 rows q1440.step.*
 *   chain     x86: the first handler record is no good: no handler is called, nor the filter for unhandled exceptions, the process ends
 *             with the code of the exception (W19-18): sweep240 rows q1440.chain.*
 *   callback, apc, rpc   endless recursion through the callback of an API, an APC, and with an exception caught at each level, is
 *             STATUS_STACK_OVERFLOW in the program's handler, twice (KR1R-1)
 *   room      a callback below the told end of the stack: VirtualAlloc at any stack pointer does not hang (BKS-1), a jump to code on the
 *             stack is an access violation (BKS-3)
 *   noreset   after an overflow without _resetstkoflw the next one is C0000005 (BKS-2): sweep263, RUN18-ANSWERS BX 2
 *   raise     the handlers of an exception that is raised under the trap flag run without it, the trace goes on behind (BKS-4)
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
#ifdef _WIN64
#define PC(c) ((c)->Rip)
#else
#define PC(c) ((c)->Eip)
#endif
enum { TF = 0x100, RF = 0x10000, STOP_AT = 4 };

/* ---- dr */
static volatile LONG var, other;
static __attribute__((noinline)) int code_fn(int x) { __asm__ volatile(""); return x + 1; }
static int hits, sets_rf;
static DWORD dr6[STOP_AT], flags[STOP_AT];
static LONG CALLBACK dr_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    dr6[hits] = (DWORD)c->Dr6 | 0x10000; flags[hits] = c->EFlags;   /* (bit 16 is the processor's) */
    if (++hits == STOP_AT) c->Dr7 = 0;
    else if (sets_rf) c->EFlags |= RF;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void set_dr(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c2, DWORD dr7)
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = a; c.Dr1 = b; c.Dr2 = c2; c.Dr7 = dr7;
    CHECK(SetThreadContext(GetCurrentThread(), &c), "%lu", GetLastError());
    hits = 0;
}
static void hit(const char *what, int code, DWORD bits, int times)
{
    int (*volatile fn)(int) = code_fn;
    if (code) CHECK(fn(4) == 5, "%s", what);
    else var = 7;
    CHECK(hits == times, "%s: %d hits, want %d", what, hits, times);
    for (int i = 0; i < hits; i++) {
        CHECK(dr6[i] == (0xFFFF0FF0 | bits), "%s, hit %d: Dr6 %lx, want bits %lx", what, i, dr6[i], bits);
        CHECK(!(flags[i] & (RF | TF)), "%s, hit %d: EFlags %lx", what, i, flags[i]);
    }
    set_dr(0, 0, 0, 0);
}
static void test_dr(void)
{
    const ULONG_PTR f = (ULONG_PTR)code_fn, v = (ULONG_PTR)&var, o = (ULONG_PTR)&other;
    AddVectoredExceptionHandler(1, dr_veh);
    sets_rf = 1;
    set_dr(f, 0, 0, 1); hit("code, the handler sets RF", 1, 1, 1);
    sets_rf = 0;
    set_dr(f, 0, 0, 1); hit("code, the handler changes nothing", 1, 1, STOP_AT);
    set_dr(f, f, 0, 5); hit("code, two registers", 1, 3, STOP_AT);
    set_dr(f, f, f, 0x15); hit("code, three registers", 1, 7, STOP_AT);
    set_dr(f, f, 0, 4); hit("code, two registers, one armed", 1, 2, STOP_AT);
    set_dr(v, 0, 0, 0xD0001); hit("a write", 0, 1, 1);
    set_dr(v, v, 0, 0xDD0005); hit("a write, two registers", 0, 3, 1);
    set_dr(v, v, 0, 0xDD0004); hit("a write, two registers, one armed", 0, 2, 1);
    set_dr(v, o, v, 0xDDD0015); hit("a write, a register for another variable", 0, 5, 1);
    set_dr(v, f, 0, 0xD0005); hit("a write, a register for code", 0, 1, 1);
}

/* ---- step: nop nop call nop nop nop */
static BYTE *code;
static int first, last, step_n;
static int steps[16];
static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    const DWORD what = ep->ExceptionRecord->ExceptionCode;
    if (what == EXCEPTION_BREAKPOINT) { PC(c)++; c->EFlags |= TF; return EXCEPTION_CONTINUE_EXECUTION; }
    if (what != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    const int at = (int)((BYTE *)PC(c) - code);
    const BOOL own = at >= first && at <= last;
    if (own && step_n < 16) steps[step_n++] = at - first;
    if (own) CHECK(ep->ExceptionRecord->ExceptionAddress == (void *)PC(c) && !(c->EFlags & TF), "step at +%d: flags %lx", at - first, c->EFlags);
    if (at != last) c->EFlags |= TF;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void *target;
static ULONG_PTR step_over(const char *name, void *fn)
{
    static const int want[] = { 1, 2, 8, 9, 10 };
    BYTE *p = code;
    target = fn; step_n = 0;
#ifdef _WIN64
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xEC; *p++ = 0x28;     /* sub rsp, 28h */
#endif
    *p++ = 0xCC; first = (int)(p - code);
    *p++ = 0x90; *p++ = 0x90; *p++ = 0xFF; *p++ = 0x15;     /* call [target] */
#ifdef _WIN64
    { INT32 d = 0x100 - (INT32)(p + 4 - code); memcpy(p, &d, 4); memcpy(code + 0x100, &target, 8); }
#else
    { void *t = &target; memcpy(p, &t, 4); }
#endif
    p += 4;
    *p++ = 0x90; *p++ = 0x90; last = (int)(p - code); *p++ = 0x90;
#ifdef _WIN64
    *p++ = 0x48; *p++ = 0x83; *p++ = 0xC4; *p++ = 0x28;
#endif
    *p = 0xC3;
    const ULONG_PTR r = ((ULONG_PTR (*)(void))code)();
    CHECK(step_n == 5 && !memcmp(steps, want, sizeof want), "%s: %d steps at +%d +%d +%d +%d +%d, want +1 +2 +8 +9 +10", name, step_n, steps[0], steps[1], steps[2], steps[3], steps[4]);
    return r;
}
/* ---- raise */
static int in_handler, handler_steps, handler_tf, raises;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *ep)
{
    ULONG_PTR f;
    __asm__ volatile("pushf\n\tpop %0" : "=r"(f));
    const DWORD what = ep->ExceptionRecord->ExceptionCode;
    if (what == EXCEPTION_SINGLE_STEP && in_handler) { handler_steps++; ep->ContextRecord->EFlags &= ~TF; return EXCEPTION_CONTINUE_EXECUTION; }
    if (what != 0xE0001440) return EXCEPTION_CONTINUE_SEARCH;
    in_handler = 1;
    raises++;
    if (f & TF) handler_tf++;
    in_handler = 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static ULONG_PTR WINAPI by_raise(void) { RaiseException(0xE0001440, 0, 0, NULL); return 5; }
static ULONG_PTR WINAPI by_rtl_raise(void)
{
    EXCEPTION_RECORD r = { 0xE0001440 };
    ((void (WINAPI *)(EXCEPTION_RECORD *))(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRaiseException"))(&r);
    return 6;
}
static void test_raise(void)
{
    code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    AddVectoredExceptionHandler(1, step_veh);
    AddVectoredExceptionHandler(1, raise_veh);
    CHECK(step_over("RaiseException", by_raise) == 5, "result");
    CHECK(raises == 1 && !handler_tf && !handler_steps, "RaiseException: %d calls of the handler, %d with TF, %d steps in it", raises, handler_tf, handler_steps);
    CHECK(step_over("RtlRaiseException", by_rtl_raise) == 6, "result");
    CHECK(raises == 2 && !handler_tf && !handler_steps, "RtlRaiseException: %d calls of the handler, %d with TF, %d steps in it", raises, handler_tf, handler_steps);
}
static ULONG_PTR WINAPI unwinds_out(void);
static jmp_buf out_jb;
static BOOL CALLBACK leaves(LPSTR name) { (void)name; longjmp(out_jb, 1); }
static ULONG_PTR WINAPI unwinds_out(void)
{
    if (!setjmp(out_jb)) EnumSystemCodePagesA(leaves, CP_INSTALLED);
    return 3;
}
static void test_step(void)
{
    code = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    AddVectoredExceptionHandler(1, step_veh);
    const DWORD pid = GetCurrentProcessId();
    HMODULE k = GetModuleHandleA("kernel32.dll");
    step_over("GetTickCount", GetProcAddress(k, "GetTickCount"));
    CHECK((DWORD)step_over("GetCurrentProcessId", GetProcAddress(k, "GetCurrentProcessId")) == pid, "result");
    CHECK((DWORD)step_over("GetACP", GetProcAddress(k, "GetACP")) == GetACP(), "result");
#ifdef _WIN64   /* (x86: Windows ends the program there) */
    step_over("NtYieldExecution", GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtYieldExecution"));
#endif
    /* a function of the program that leaves an API by a longjmp out of its callback: the return that never comes changes nothing */
    CHECK(step_over("longjmp out of a callback", unwinds_out) == 3, "result");
    CHECK((DWORD)step_over("GetCurrentProcessId again", GetProcAddress(k, "GetCurrentProcessId")) == pid, "result");
}

/* ---- chain */
static DWORD run_limit = 10000;
static DWORD run_self(const char *args)
{
    char me[MAX_PATH], cmd[2 * MAX_PATH];
    DWORD code_ = 99;
    GetModuleFileNameA(NULL, me, sizeof me);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", me, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess: %lu", GetLastError());
    CHECK(WaitForSingleObject(pi.hProcess, run_limit) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code_), "%s does not end", args);
    TerminateProcess(pi.hProcess, 99);   /* (one that hangs) */
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code_;
}
#ifdef __i386__
enum { NEXT_CALLED = 71, FILTER_CALLED, GOES_ON, REPAIRED };
/* a function of the image in a page without access, which a vectored handler gives back (BKS-5; not recorded: main's answer) */
static int __cdecl __attribute__((section(".hidden"), aligned(4096))) hidden_handler(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)r; (void)f; (void)c; (void)d; TerminateProcess(GetCurrentProcess(), REPAIRED); return 1; }
static LONG CALLBACK opens_page(EXCEPTION_POINTERS *ep)
{
    DWORD old;
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->ExceptionInformation[1] != (ULONG_PTR)hidden_handler) return EXCEPTION_CONTINUE_SEARCH;
    return VirtualProtect((void *)hidden_handler, 1, PAGE_EXECUTE_READ, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
static int __cdecl next_handler(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (!(r->ExceptionFlags & 6)) TerminateProcess(GetCurrentProcess(), NEXT_CALLED); return 1; }
static LONG WINAPI top_filter(EXCEPTION_POINTERS *p) { (void)p; TerminateProcess(GetCurrentProcess(), FILTER_CALLED); return 1; }
static int chain_child(int handler, int event)
{
    /* (not in the image: the recorded program has a table of handlers, this one has none) */
    DWORD *data = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE), was;
    volatile DWORD good[2], room[8];
    DWORD on_stack[4] = { 0xCCCCCCCC }, old;
    volatile DWORD *rec = handler == 4 ? (volatile DWORD *)((volatile BYTE *)room + 2) : room;
    SetUnhandledExceptionFilter(top_filter);
    __asm__ volatile("movl %%fs:0, %0" : "=r"(old));
    good[0] = old; good[1] = (DWORD)next_handler;
    rec[0] = (DWORD)good;
    rec[1] = handler == 1 ? (DWORD)on_stack : handler == 2 ? 0x10000 : handler == 3 ? (DWORD)data : handler == 5 ? (DWORD)next_handler : handler == 6 ? (DWORD)hidden_handler : 0;
    if (handler == 6) { AddVectoredExceptionHandler(1, opens_page); VirtualProtect((void *)hidden_handler, 1, PAGE_NOACCESS, &was); }
    __asm__ volatile("movl %0, %%fs:0" :: "r"(rec) : "memory");
    if (event == 0) RaiseException(0xE0001440, 0, 0, NULL);
    else if (event == 1) *(volatile int *)4 = 1;
    else __asm__ volatile("int3");
    __asm__ volatile("movl %0, %%fs:0" :: "r"(old) : "memory");
    return GOES_ON;
}
#endif
static void test_chain(void)
{
#ifdef __i386__
    static const char *const names[] = { "handler 0", "handler on the stack", "handler in unmapped memory", "handler in a data page", "record not aligned", "a good record", "handler in a closed page of the image" };
    static const DWORD want[] = { 0xE0001440, 0xC0000005, 0x4000001F };
    for (int h = 0; h < 7; h++) for (int e = 0; e < 3; e++) {
        char a[32];
        snprintf(a, sizeof a, "chain_child %d %d", h, e);
        const DWORD got = run_self(a);
        CHECK(got == (h == 5 ? (DWORD)NEXT_CALLED : h == 6 ? (DWORD)REPAIRED : want[e]), "%s, event %d: the process ends with %lx", names[h], e, got);
    }
#endif
}

/* ---- the end of the stack */
static jmp_buf over_jb;
static volatile LONG depth, overflows;
static DWORD last_code;
static jmp_buf *volatile level_jb;
static LONG CALLBACK over_veh(EXCEPTION_POINTERS *ep)
{
    const DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == 0xE0001440 && level_jb) { jmp_buf *j = level_jb; level_jb = NULL; longjmp(*j, 1); }
    last_code = c;
    if (c != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    overflows++;
    longjmp(over_jb, 1);
}
static BOOL CALLBACK deeper(LPWSTR name)
{
    volatile char frame[600];
    (void)name;
    frame[0] = 1; depth++;
    EnumSystemCodePagesW(deeper, CP_INSTALLED);
    return frame[0] != 1;
}
static void CALLBACK deeper_apc(ULONG_PTR p)
{
    volatile char frame[600];
    frame[0] = 1; depth++;
    QueueUserAPC(deeper_apc, GetCurrentThread(), p);
    SleepEx(0, TRUE);
    frame[1] = 1;
}
static void WINAPI deeper_rpc(void)
{
    volatile char frame[600];
    jmp_buf jb;
    frame[0] = 1; depth++;
    if (!setjmp(jb)) { level_jb = &jb; RpcRaiseException(0xE0001440); }
    deeper_rpc();
    frame[1] = 1;
}
static int over_kind;
static DWORD WINAPI over_thread(void *p)
{
    (void)p;
    for (int round = 0; round < 2; round++) {
        depth = 0; last_code = 0; level_jb = NULL;
        if (!setjmp(over_jb)) {
            if (over_kind == 0) deeper(NULL);
            else if (over_kind == 1) deeper_apc(0);
            else deeper_rpc();
            CHECK(0, "the recursion ends");
        }
        CHECK(overflows == round + 1 && last_code == EXCEPTION_STACK_OVERFLOW, "round %d: %ld overflows, last code %lx", round, overflows, last_code);
        CHECK(depth > 20, "round %d: depth %ld", round, depth);
        CHECK(_resetstkoflw(), "round %d", round);
    }
    return 0;
}
static void test_over(int kind)
{
    over_kind = kind;
    AddVectoredExceptionHandler(1, over_veh);
    HANDLE t = CreateThread(NULL, 0x100000, over_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(t && WaitForSingleObject(t, 20000) == WAIT_OBJECT_0, "the thread does not end");
}

/* ---- room, noreset */
#ifdef _WIN64
#define STACK_LOW() (*(ULONG_PTR *)((BYTE *)NtCurrentTeb() + 0x1478))
#else
#define STACK_LOW() (*(ULONG_PTR *)((BYTE *)NtCurrentTeb() + 0xE0C))
#endif
static void (*volatile in_room)(void);
static BOOL CALLBACK to_room(LPWSTR name)
{
    volatile char frame[600];
    (void)name;
    frame[0] = 1;
    if ((ULONG_PTR)frame < STACK_LOW()) { in_room(); longjmp(over_jb, 2); }
    EnumSystemCodePagesW(to_room, CP_INSTALLED);
    return frame[0] != 1;
}
static volatile LONG allocs;
static __attribute__((noinline)) void alloc_deeper(int n)
{
    volatile char frame[48];
    frame[0] = 1;
    void *p = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p && VirtualFree(p, 0, MEM_RELEASE)) allocs++;
    if (n) alloc_deeper(n - 1);
    frame[1] = 1;
}
enum { ALLOCS = 1500 };
static void allocs_in_room(void) { alloc_deeper(ALLOCS - 1); }
static void jump_to_stack(void)
{
    volatile BYTE c[16] = { 0xC3 };
    last_code = 0;
    ((void (*)(void))(void *)c)();
}
static ULONG_PTR kind;
static LONG CALLBACK room_veh(EXCEPTION_POINTERS *ep)
{
    last_code = ep->ExceptionRecord->ExceptionCode;
    kind = ep->ExceptionRecord->ExceptionInformation[0];
    longjmp(over_jb, 1);
}
static DWORD WINAPI room_thread(void *p)
{
    in_room = (void (*)(void))p;
    const int r = setjmp(over_jb);
    if (!r) to_room(NULL);
    return r;
}
static int room_child(int part)
{
    AddVectoredExceptionHandler(1, room_veh);
    HANDLE t = CreateThread(NULL, 0x100000, room_thread, part ? (void *)jump_to_stack : (void *)allocs_in_room, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    DWORD r = 0;
    WaitForSingleObject(t, INFINITE);
    CHECK(GetExitCodeThread(t, &r) && r == (part ? 1 : 2), "part %d: %lu, code %lx", part, r, last_code);
    if (!part) CHECK(allocs == ALLOCS, "%ld", allocs);
    else CHECK(last_code == EXCEPTION_ACCESS_VIOLATION && kind == 8, "code %lx, kind %lu", last_code, (DWORD)kind);
    return fails;
}
static void test_room(void)
{
    run_limit = 2000;
    CHECK(run_self("room_child 0") == 0, "VirtualAlloc in a callback below the end of the stack");
    CHECK(run_self("room_child 1") == 0, "a jump to code on the stack there");
}
enum { SECOND_OVERFLOW = 81 };
static int call_in_handler;
static BOOL CALLBACK one_page(LPWSTR name) { (void)name; return FALSE; }
static LONG CALLBACK noreset_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    if (++overflows == 2) TerminateProcess(GetCurrentProcess(), SECOND_OVERFLOW);
    if (call_in_handler) EnumSystemCodePagesW(one_page, CP_INSTALLED);
    longjmp(over_jb, 1);
}
static __attribute__((noinline)) int plain(int n)
{
    volatile char frame[600];
    frame[n & 511] = 1;
    return plain(n + 1) + frame[0];
}
static DWORD WINAPI noreset_thread(void *p)
{
    (void)p;
    setjmp(over_jb);
    return plain(0);
}
static void test_noreset(void)
{
    for (int i = 0; i < 2; i++) {
        char a[32];
        snprintf(a, sizeof a, "noreset_child %d", i);
        const DWORD got = run_self(a);
        CHECK(got == 0xC0000005, "%s: the process ends with %lx", i ? "a call in the handler" : "no call", got);
    }
}

int main(int argc, char **argv)
{
    const char *g = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef __i386__
    if (!strcmp(g, "chain_child")) return chain_child(atoi(argv[2]), atoi(argv[3]));
#endif
    if (!strcmp(g, "noreset_child")) {
        call_in_handler = atoi(argv[2]);
        AddVectoredExceptionHandler(1, noreset_veh);
        WaitForSingleObject(CreateThread(NULL, 0x100000, noreset_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL), 5000);
        return 98;
    }
    if (!strcmp(g, "room_child")) return room_child(atoi(argv[2]));
    if (!strcmp(g, "dr")) test_dr();
    else if (!strcmp(g, "step")) test_step();
    else if (!strcmp(g, "chain")) test_chain();
    else if (!strcmp(g, "callback")) test_over(0);
    else if (!strcmp(g, "apc")) test_over(1);
    else if (!strcmp(g, "rpc")) test_over(2);
    else if (!strcmp(g, "room")) test_room();
    else if (!strcmp(g, "noreset")) test_noreset();
    else if (!strcmp(g, "raise")) test_raise();
    else { printf("dr, step, chain, callback, apc, rpc, room, noreset or raise\n"); return 2; }
    if (!fails) printf("TEST_BREAKPOINTS_1440 %s OK\n", g);
    return fails != 0;
}
