/* The Windows debugger API (src/debugapi.cpp): CreateProcess with DEBUG_ONLY_THIS_PROCESS, DebugActiveProcess(Stop),
 * WaitForDebugEvent(Ex)/ContinueDebugEvent, the events and their contents, first and second chance exceptions, the
 * initial breakpoint, Get/SetThreadContext of a stopped thread, single steps, hardware breakpoints, kill-on-exit,
 * IsDebuggerPresent and the debug port queries, MiniDumpWriteDump of the debuggee. Error codes follow Wine's
 * kernel32 debugger tests (Windows' answers).
 *   debugapi.exe               everything
 *   debugapi.exe child basic   the debuggee of the event sequence
 *   debugapi.exe child attach  waits to be attached to and detached from
 *   debugapi.exe child sleep   sleeps 1.5 s, exits 7
 *   debugapi.exe mid K         debugs "child sleep" and ends without detaching, kill-on-exit K; exits with its pid
 *   debugapi.exe child holdlock|hostile V F|lowattach P|breakfail|replylater   the debuggees of review 157's fixes
 *   debugapi.exe child freeze  the debuggee of a debugger's freeze (test_freeze) */
#include <stdio.h>
#include <wchar.h>
#include <stdlib.h>
#include <string.h>
#include "parts.h"
#include <windows.h>
#include <winternl.h>
#include <dbghelp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

#ifdef _WIN64
#define PC(c) (c).Rip
#define AX(c) (c).Rax
#else
#define PC(c) (c).Eip
#define AX(c) (c).Eax
#endif
#ifndef DBG_REPLY_LATER
#define DBG_REPLY_LATER 0x40010001
#endif

typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *nsit_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS (WINAPI *nqit_t)(HANDLE, int, void *, ULONG, ULONG *);
static nqip_t pNtQueryInformationProcess;
/* the runtime's test hook (src/debugapi.cpp): 0 our descriptor count; as a hostile debuggee: 1 NEWCHILD for a pid,
 * 2 LOAD_DLL whose image is a FIFO at a path, 3 the port unread for a ms, 4 an exception claiming 0xFFFFFFFF parameters;
 * 5 a hardware breakpoint set before an event's turn, 6 Dr7 = 0 set while the thread is resumed */
typedef LONG_PTR (WINAPI *dbgtest_t)(int, ULONG_PTR, const char *);
static dbgtest_t dbgtest;

static char self_path[MAX_PATH];
static HANDLE start_child(const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self_path, args);
    STARTUPINFOA si = { sizeof si };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi)) return NULL;
    return pi->hProcess;
}

/* ------------------------------------------------------------------ the debuggees */

static volatile LONG veh_seen;
static LONG CALLBACK child_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000001) { veh_seen++; return EXCEPTION_CONTINUE_EXECUTION; }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI exits_42(void *p) { (void)p; return 42; }
/* the int3 the debugger stops at: eax 0x1111 there, what it set afterwards (single step over the nop) */
static unsigned __attribute__((noinline)) reg_probe(void)
{
    unsigned v;
    __asm__ volatile("movl $0x1111, %%eax\n\tint3\n\tnop\n\tmovl %%eax, %0" : "=r"(v) : : "eax", "memory");
    return v;
}
typedef ULONG (__cdecl *dbgprint_t)(const char *, ...);
typedef ULONG (__cdecl *dbgprintex_t)(ULONG, ULONG, const char *, ...);
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ansi_string_t;
static void dbg_prints(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    dbgprint_t p = (dbgprint_t)GetProcAddress(nt, "DbgPrint");
    dbgprintex_t px = (dbgprintex_t)GetProcAddress(nt, "DbgPrintEx");
    if (!p || !px) { OutputDebugStringA("no DbgPrint"); return; }
    ansi_string_t a = { 3, 4, (char *)"abcdef" };
    WCHAR wb[] = L"uvwxyz";
    UNICODE_STRING u = { 4, 6, wb };
    px(77 /* DPFLTR_IHVDRIVER_ID */, 3 /* INFO: filtered */, "filtered %s", "x");
    p("D %s %ws %Z %wZ %I64d %d", "s1", L"w1", &a, &u, (long long)1 << 40, 7);
}
static int child_basic(void)
{
    OutputDebugStringA("hello A");
    OutputDebugStringW(L"hello W");
    OutputDebugStringW(L"hello W2");
    dbg_prints();                             /* DbgPrint: an ANSI OUTPUT_DEBUG_STRING_EVENT; the filtered one none */
    HANDLE t = CreateThread(NULL, 0, exits_42, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    unsigned v = reg_probe();
    AddVectoredExceptionHandler(1, child_veh);
    RaiseException(0xE0000001, 0, 0, NULL);   /* first chance: not handled by the debugger, the VEH continues */
    char r[64];
    snprintf(r, sizeof r, "R %d %x %ld", IsDebuggerPresent() ? 1 : 0, v, veh_seen);
    OutputDebugStringA(r);
    RaiseException(0xE0000002, 0, 0, NULL);   /* nobody handles it: second chance, the end */
    return 0;
}
static int child_attach(void)
{
    char name[64];
    snprintf(name, sizeof name, "dbgtest_ready_%lu", GetCurrentProcessId());
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, name);
    snprintf(name, sizeof name, "dbgtest_go_%lu", GetCurrentProcessId());
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, name);
    if (!ready || !go) return 100;
    SetEvent(ready);
    int seen = 0;
    while (WaitForSingleObject(go, 5) == WAIT_TIMEOUT) if (IsDebuggerPresent()) seen = 1;
    return seen | (IsDebuggerPresent() ? 0 : 2);
}
static volatile LONG reattach_up;
static DWORD WINAPI reattach_thread(void *p) { (void)p; InterlockedIncrement(&reattach_up); Sleep(INFINITE); return 0; }
static HANDLE reattach_event(const char *what, const char *id, BOOL make)
{
    char name[80];
    snprintf(name, sizeof name, "dbgtest_reattach_%s_%s", what, id);
    return make ? CreateEventA(NULL, TRUE, FALSE, name) : OpenEventA(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, name);
}
static int child_reattach(int threads, const char *id)
{
    HANDLE ready = reattach_event("ready", id, FALSE), go = reattach_event("go", id, FALSE);
    if (!ready || !go || dbgtest(9, 0, NULL) != 1) return 100;
    for (int i = 0; i < threads; i++) CloseHandle(CreateThread(NULL, 0, reattach_thread, NULL, 0, NULL));
    while (reattach_up < threads) Sleep(1);
    SetEvent(ready);
    return WaitForSingleObject(go, 10000) == WAIT_OBJECT_0 ? 7 : 101;
}
static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep) { return ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH; }
/* the program raises the code of a single step itself, 0: and handles it, else (RaiseException, RtlRaiseException, NtRaiseException with a CONTEXT
 * without the debug registers) it ends by the second chance */
static int child_raisestep(int how)
{
    EXCEPTION_RECORD rec = { .ExceptionCode = EXCEPTION_SINGLE_STEP, .ExceptionAddress = (void *)child_raisestep };
    if (how <= 1) {
        if (!how) AddVectoredExceptionHandler(1, step_veh);
        RaiseException(EXCEPTION_SINGLE_STEP, 0, 0, NULL);
    } else if (how == 2) {
        void (WINAPI *raise)(EXCEPTION_RECORD *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRaiseException");
        raise(&rec);
    } else {
        LONG (WINAPI *raise)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtRaiseException");
        CONTEXT c;
        RtlCaptureContext(&c);
        c.ContextFlags = CONTEXT_FULL;
        raise(&rec, &c, TRUE);
    }
    return 6;
}
static int child_sleep(void) { Sleep(1500); return 7; }
static int child_wideout(void)
{
    OutputDebugStringW(L"wide_318_msg");
    return 5;
}
/* a thread holds the loader lock (LdrLockLoaderLock, as a DllMain would) while the debugger attaches */
static HANDLE hold_ready;
static DWORD WINAPI hold_lock(void *p)
{
    (void)p;
    NTSTATUS (WINAPI *lock)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    NTSTATUS (WINAPI *unlock)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG_PTR cookie = 0;
    lock(0, NULL, &cookie);
    SetEvent(hold_ready);
    Sleep(1500);
    unlock(0, cookie);
    return 0;
}
static int child_holdlock(void)
{
    char name[64];
    snprintf(name, sizeof name, "dbgtest_ready_%lu", GetCurrentProcessId());
    hold_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, name);
    snprintf(name, sizeof name, "dbgtest_go_%lu", GetCurrentProcessId());
    HANDLE go = OpenEventA(SYNCHRONIZE, FALSE, name);
    if (!hold_ready || !go) return 100;
    CloseHandle(CreateThread(NULL, 0, hold_lock, NULL, 0, NULL));
    WaitForSingleObject(go, 20000);
    return 0;
}
/* what a hostile debuggee can send its debugger: a NEWCHILD for an unrelated process (victim), next to a real child; an
 * exception claiming 0xFFFFFFFF parameters; a LOAD_DLL whose image is a FIFO; then it stops reading its port */
static int child_hostile(DWORD victim, const char *fifo)
{
    if (!dbgtest) return 100;
    if (!dbgtest(1, victim, NULL)) return 101;
    OutputDebugStringA("forged");
    PROCESS_INFORMATION pi;
    if (!start_child("child sleep", 0, &pi)) return 102;   /* debugged with us (DEBUG_PROCESS) */
    WaitForSingleObject(pi.hProcess, 10000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    dbgtest(4, 0xE0000010, NULL);
    if (!dbgtest(2, 0x12340000, fifo)) return 103;
    dbgtest(3, 3000, NULL);
    OutputDebugStringA("stall");
    return 0;
}
static int child_lowattach(DWORD target)
{
    for (int i = 0; i < 40; i++) {
        SetLastError(0xdead);
        if (DebugActiveProcess(target) || GetLastError() != ERROR_ACCESS_DENIED) return 2;
    }
    return 79;
}
static int child_drqueue(void)
{
    if (dbgtest(5, (ULONG_PTR)self_path, NULL) != 1) return 1;
    if (dbgtest(7, (ULONG_PTR)self_path + 8, NULL) != 1) return 2;    /* the same for an exception (row WWF-2) */
    if (dbgtest(8, (ULONG_PTR)self_path + 16, NULL) != 1) return 3;   /* set from outside after the debugger let the thread go */
    if (dbgtest(8, (ULONG_PTR)self_path + 24, NULL) != 1) return 4;   /* the same, and the debugger answers DBG_REPLY_LATER first */
    return 6;
}
static int child_breakfail(void)
{
    LONG (WINAPI *region)(int, DWORD) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (!region || region(22, 1)) return 100;   /* the next thread start fails (TITANIA_TEST_HOOKS=1) */
    OutputDebugStringA("armed");
    Sleep(100);
    return 5;
}
static DWORD WINAPI raise_e20(void *p) { (void)p; RaiseException(0xE0000020, 0, 0, NULL); return 0; }
static int child_replylater(void)
{
    HANDLE t = CreateThread(NULL, 0, raise_e20, NULL, 0, NULL);
    WaitForSingleObject(t, 20000);
    CloseHandle(t);
    return 3;
}
/* a debugger's freeze is not the threads' suspend count (topic 183): a spinning thread and a hidden thread created
 * suspended; the debugger works on both during an OUTPUT_DEBUG_STRING event and sends them on (test_freeze) */
static volatile LONG frz_count, frz_redirected, frz_late_ran;
static DWORD WINAPI frz_spin(void *p) { (void)p; for (;;) InterlockedIncrement(&frz_count); }
static DWORD WINAPI frz_late(void *p) { (void)p; InterlockedExchange(&frz_late_ran, 1); return 0; }
static DWORD WINAPI frz_late2(void *p) { InterlockedExchange(&frz_late_ran, (LONG)(ULONG_PTR)p); return 0; }
__attribute__((noinline, used)) static void frz_redirect(void) { InterlockedExchange(&frz_redirected, 1); for (;;) Sleep(1000); }
static int child_freeze(void)
{
    NTSTATUS (WINAPI *nsit)(HANDLE, int, void *, ULONG) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationThread");
    DWORD spin_tid, late_tid, idle_tid;
    HANDLE spin = CreateThread(NULL, 0, frz_spin, NULL, 0, &spin_tid);
    HANDLE late = CreateThread(NULL, 0, frz_late, (void *)2, CREATE_SUSPENDED, &late_tid);
    HANDLE idle = CreateThread(NULL, 0, frz_late, NULL, CREATE_SUSPENDED, &idle_tid);   /* (never started: its initial context) */
    if (!spin || !late || !idle || !nsit || nsit(late, 0x11 /* ThreadHideFromDebugger */, NULL, 0)) return 100;   /* (no event of its own to wait in) */
    while (frz_count < 1000) Sleep(1);
    char msg[256];
    snprintf(msg, sizeof msg, "freeze %lu %lu %lu %p %p %p %p %p", spin_tid, late_tid, idle_tid, (void *)&frz_count, (void *)&frz_late_ran,
             (void *)&frz_redirected, (void *)frz_redirect, (void *)frz_late2);
    OutputDebugStringA(msg);
    for (int i = 0; i < 500 && !(frz_late_ran && frz_redirected); i++) Sleep(10);
    /* 1: the late thread never ran; 3: it ran, but not the start routine its changed initial context named */
    return frz_late_ran == 2 ? frz_redirected ? 0 : 2 : frz_late_ran ? 3 : 1;
}
/* waitstep: a thread waits inside a call into the runtime; the debugger sets the trap flag in its context (review 178) */
void dbg_wait_call(HANDLE h);
void dbg_wait_ret(void);
#ifdef _WIN64
__asm__(".text\n.globl dbg_wait_call\ndbg_wait_call:\n    subq $40, %rsp\n    movl $-1, %edx\n    call *__imp_WaitForSingleObject(%rip)\n"
        ".globl dbg_wait_ret\ndbg_wait_ret:\n    nop\n    addq $40, %rsp\n    ret\n");
#else
__asm__(".text\n.globl _dbg_wait_call\n_dbg_wait_call:\n    movl 4(%esp), %eax\n    pushl $-1\n    pushl %eax\n    call *__imp__WaitForSingleObject@8\n"
        ".globl _dbg_wait_ret\n_dbg_wait_ret:\n    nop\n    ret\n");
#endif
static volatile LONG dbg_in;
static DWORD WINAPI dbg_waiter(void *h) { dbg_in = 1; dbg_wait_call(h); return 61; }
static int child_waitstep(void)
{
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD tid = 0;
    HANDLE t = CreateThread(NULL, 0, dbg_waiter, ev, 0, &tid);
    while (!dbg_in) Sleep(1);
    Sleep(100);
    ULONG_PTR args[2] = { tid, (ULONG_PTR)dbg_wait_ret };
    RaiseException(0xE0000030, 0, 2, args);   /* the debugger sets the trap flag of the waiting thread */
    SetEvent(ev);
    DWORD code = 0;
    WaitForSingleObject(t, 5000); GetExitCodeThread(t, &code);
    return code == 61 ? 0 : 1;
}
/* a debugger that ends without detaching */
static int mid(int kill)
{
    PROCESS_INFORMATION pi;
    if (!start_child("child sleep", DEBUG_ONLY_THIS_PROCESS, &pi)) return 0;
    if (!kill && !DebugSetProcessKillOnExit(FALSE)) return 0;
    DEBUG_EVENT ev;
    while (WaitForDebugEvent(&ev, 5000)) {
        BOOL bp = ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) CloseHandle(ev.u.CreateProcessInfo.hFile);
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) CloseHandle(ev.u.LoadDll.hFile);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        if (bp) break;
    }
    return (int)pi.dwProcessId;
}

/* ------------------------------------------------------------------ helpers */

static BOOL read_mem(HANDLE p, const void *a, void *buf, SIZE_T n) { SIZE_T got = 0; return ReadProcessMemory(p, a, buf, n, &got) && got == n; }
/* lpImageName: a pointer in the debuggee to a pointer to the name */
static BOOL image_name(HANDLE p, void *ptr, WCHAR *out, int cap)
{
    void *s = NULL;
    if (!ptr || !read_mem(p, ptr, &s, sizeof s) || !s) return FALSE;
    for (int i = 0; i < cap; i++) { if (!read_mem(p, (WCHAR *)s + i, &out[i], 2)) return FALSE; if (!out[i]) return TRUE; }
    return FALSE;
}
static BOOL ends_with(const WCHAR *s, const WCHAR *tail)
{
    size_t a = wcslen(s), b = wcslen(tail);
    return a >= b && !_wcsicmp(s + a - b, tail);
}

/* ------------------------------------------------------------------ no debugger */

static char dbgp_text[600];
static ULONG_PTR dbgp_len;
static volatile LONG dbgp_seen;
static void *dbgp_nest;
static LONG CALLBACK dbgp_veh(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode != 0x40010006 /* DBG_PRINTEXCEPTION_C */) return EXCEPTION_CONTINUE_SEARCH;
    if (dbgp_seen++ == 0 && dbgp_nest) ((ULONG (__cdecl *)(const char *, ...))dbgp_nest)("nested");   /* prints nothing */
    if (r->NumberParameters == 2) { dbgp_len = r->ExceptionInformation[0]; lstrcpynA(dbgp_text, (const char *)r->ExceptionInformation[1], sizeof dbgp_text); }
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* DbgPrint(Ex) as ntdll does it: the component filter (only ERROR by default; DbgPrint never filtered), ntdll's
 * _vsnprintf (Windows varargs, %ws %Z %wZ %I64d), 512 bytes (a cut one ends in '\n'), bad pointers
 * STATUS_ACCESS_VIOLATION, DBG_PRINTEXCEPTION_C while PEB.BeingDebugged is set
 * (a VEH sees it when no debugger takes it; without one it is caught inside DbgPrint) */
static void test_dbgprint(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    dbgprint_t p = (dbgprint_t)GetProcAddress(nt, "DbgPrint");
    dbgprintex_t px = (dbgprintex_t)GetProcAddress(nt, "DbgPrintEx");
    ULONG (WINAPI *vpx)(ULONG, ULONG, const char *, va_list) = (void *)GetProcAddress(nt, "vDbgPrintEx");
    NTSTATUS (WINAPI *qf)(ULONG, ULONG) = (void *)GetProcAddress(nt, "NtQueryDebugFilterState");
    NTSTATUS (WINAPI *sf)(ULONG, ULONG, BOOLEAN) = (void *)GetProcAddress(nt, "NtSetDebugFilterState");
    CHECK(p && px && vpx && qf && sf);
    if (!p || !px || !vpx || !qf || !sf) return;
    CHECK(qf(77, 0) == 1 && qf(77, 1) == 0 && qf(77, 3) == 0 && qf(~0u, 0) == 1 && qf(~0u, 3) == 0);
    CHECK(qf(77, 0x80000001) == 1 && qf(77, 0x80000000) == 0 && qf(77, 6) == 0);   /* > 31: a mask */
    CHECK(qf(5000, 0) == (NTSTATUS)0xC00000EF /* STATUS_INVALID_PARAMETER_1 */);
    BYTE *peb = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
    /* no debugger: nothing raised */
    LPVOID h = AddVectoredExceptionHandler(1, dbgp_veh);
    CHECK(p("x %s", "y") == 0 && dbgp_seen == 0);
    peb[2] = 1;
    ansi_string_t a = { 3, 4, (char *)"abcdef" };
    WCHAR wb[] = L"uvwxyz";
    UNICODE_STRING u = { 4, 6, wb };
    dbgp_seen = 0;
    CHECK(p("D %s %ws %Z %wZ %I64d %d", "s1", L"w1", &a, &u, (long long)1 << 40, 7) == 0);
    CHECK(dbgp_seen == 1 && !strcmp(dbgp_text, "D s1 w1 abc uv 1099511627776 7") && dbgp_len == strlen(dbgp_text) + 1);
    if (strcmp(dbgp_text, "D s1 w1 abc uv 1099511627776 7")) printf("DbgPrint gave '%s'\n", dbgp_text);
    dbgp_seen = 0;
    CHECK(px(77, 3, "info %s", "z") == 0 && dbgp_seen == 0);              /* filtered: nothing */
    CHECK(px(77, 1, "warn") == 0 && dbgp_seen == 0);
    CHECK(px(5000, 0, "bad component") == 0 && dbgp_seen == 0);
    CHECK(px(77, 0, "err %d", 3) == 0 && dbgp_seen == 1 && !strcmp(dbgp_text, "err 3"));
    CHECK(sf(77, 3, TRUE) == 0 && qf(77, 3) == 1 && qf(78, 3) == 0);
    dbgp_seen = 0;
    CHECK(px(77, 3, "info %s", "z") == 0 && dbgp_seen == 1 && !strcmp(dbgp_text, "info z"));
    CHECK(sf(77, 3, FALSE) == 0 && qf(77, 3) == 0);
    /* vDbgPrintEx: a Windows va_list */
    {
        dbgp_seen = 0;
        ULONG_PTR args[2] = { (ULONG_PTR)"va", 5 };
        va_list ap = (va_list)args;
        CHECK(vpx(77, 0, "%s %d", ap) == 0 && dbgp_seen == 1 && !strcmp(dbgp_text, "va 5"));
    }
    /* 512 bytes at most */
    char big[700]; memset(big, 'q', sizeof big - 1); big[sizeof big - 1] = 0;
    dbgp_seen = 0;
    CHECK(p("%s", big) == 0 && dbgp_seen == 1 && strlen(dbgp_text) == 512 && dbgp_text[511] == '\n' && dbgp_len == 513);
    big[511] = 0; dbgp_seen = 0;   /* exactly 511: as it is */
    CHECK(p("%s", big) == 0 && dbgp_seen == 1 && strlen(dbgp_text) == 511 && dbgp_len == 512);
    big[511] = 'q';
    /* bad pointers: STATUS_ACCESS_VIOLATION from ntdll's __try, nothing printed, the process alive */
    {
        char *pg = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_READWRITE);
        VirtualAlloc(pg, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        memcpy(pg + 0x1000 - 2, "ab", 2);                              /* no terminator before the reserved page */
        ansi_string_t ba = { 3, 4, (char *)8 };
        UNICODE_STRING bu = { 4, 6, (WCHAR *)8 };
        const NTSTATUS AV = (NTSTATUS)0xC0000005;
        dbgp_seen = 0;
        CHECK(p("%s", (char *)8) == (ULONG)AV && p("%ws", (WCHAR *)8) == (ULONG)AV);
        CHECK(p("%Z", (void *)8) == (ULONG)AV && p("%wZ", (void *)8) == (ULONG)AV);
        CHECK(p("%Z", &ba) == (ULONG)AV && p("%wZ", &bu) == (ULONG)AV);
        CHECK(p("x %s", pg + 0x1000 - 2) == (ULONG)AV && p((const char *)8) == (ULONG)AV);
        CHECK(px(77, 0, "%s", (char *)8) == (ULONG)AV && dbgp_seen == 0);
        CHECK(px(77, 3, "%s", (char *)8) == 0 && dbgp_seen == 0);      /* filtered: never formatted */
        CHECK(p("%.2s", pg + 0x1000 - 2) == 0 && dbgp_seen == 1 && !strcmp(dbgp_text, "ab"));   /* the precision stops first */
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* a DbgPrint from the handler of its own exception: nothing (TEB.InDbgPrint) */
    dbgp_seen = 0; dbgp_nest = (void *)p;
    CHECK(p("outer") == 0 && dbgp_seen == 1 && !strcmp(dbgp_text, "outer"));
    dbgp_nest = NULL;
    RemoveVectoredExceptionHandler(h);
    /* nobody takes it: caught inside DbgPrint, as Windows' __except */
    CHECK(p("unseen %s", "s") == 0);
    peb[2] = 0;
}
static void test_not_debugged(void)
{
    CHECK(!IsDebuggerPresent());
    BOOL b = TRUE;
    CHECK(CheckRemoteDebuggerPresent(GetCurrentProcess(), &b) && !b);
    /* bad arguments (Wine's tests: ERROR_INVALID_PARAMETER, the output untouched) */
    b = TRUE; SetLastError(0xdeadbeef);
    CHECK(!CheckRemoteDebuggerPresent(NULL, &b) && GetLastError() == ERROR_INVALID_PARAMETER && b);
    SetLastError(0xdeadbeef);
    CHECK(!CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    ULONG_PTR port = 1; HANDLE obj = (HANDLE)1; ULONG flags = 0, ret = 0;
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 7 /* ProcessDebugPort */, &port, sizeof port, NULL) == 0 && port == 0);
#ifdef _WIN64
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 30 /* ProcessDebugObjectHandle */, &obj, sizeof obj, &ret) == (NTSTATUS)0xC0000353 && obj == NULL);
#else
    /* Win11 10.0.26100 WoW64 leaves obj untouched (mutated=0) on STATUS_PORT_NOT_SET. */
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 30 /* ProcessDebugObjectHandle */, &obj, sizeof obj, &ret) == (NTSTATUS)0xC0000353 && obj == (HANDLE)1);
#endif
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 30, &obj, 1, &ret) == (NTSTATUS)0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    CHECK(pNtQueryInformationProcess(GetCurrentProcess(), 31 /* ProcessDebugFlags */, &flags, sizeof flags, NULL) == 0 && flags == 1);
    /* the API without a debug object (a thread that never debugged) */
    DEBUG_EVENT ev;
    SetLastError(0xdeadbeef);
    CHECK(!DebugSetProcessKillOnExit(TRUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!WaitForDebugEvent(&ev, 0) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!ContinueDebugEvent(GetCurrentProcessId(), GetCurrentThreadId(), DBG_CONTINUE) && GetLastError() == ERROR_INVALID_HANDLE);   /* NtDebugContinue(NULL), oracle p13.dbgloop.continue_no_object */
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(GetCurrentProcessId()));   /* never oneself */
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(0x7FFFFFF0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcessStop(0x7FFFFFF0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DebugBreakProcess(GetCurrentProcess()));   /* not debugged: the break-in does nothing */
    Sleep(50);
    /* ThreadHideFromDebugger: no length; then it says so */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nsit_t set = (nsit_t)GetProcAddress(nt, "NtSetInformationThread");
    nqit_t q = (nqit_t)GetProcAddress(nt, "NtQueryInformationThread");
    BOOLEAN hidden = 0;
    CHECK(set(GetCurrentThread(), 17, &hidden, 1) == (NTSTATUS)0xC0000004);
    CHECK(q(GetCurrentThread(), 17, &hidden, 1, NULL) == 0 && !hidden);
}

/* ------------------------------------------------------------------ the event sequence of a created debuggee */

static void dump_check(HANDLE proc, DWORD pid, DWORD tid, HANDLE thread, const EXCEPTION_RECORD *er)
{
    char path[MAX_PATH];
    GetTempPathA(sizeof path, path);
    strcat(path, "dbgapi_test.dmp");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f == INVALID_HANDLE_VALUE) return;
    CONTEXT ctx = { 0 };
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(thread, &ctx));
    EXCEPTION_RECORD rec = *er;
    EXCEPTION_POINTERS ep = { &rec, &ctx };
    MINIDUMP_EXCEPTION_INFORMATION mei = { tid, &ep, FALSE };
    CHECK(MiniDumpWriteDump(proc, pid, f, MiniDumpNormal, &mei, NULL, NULL));
    DWORD size = GetFileSize(f, NULL);
    CHECK(size > 1024);
    HANDLE map = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    void *base = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(base != NULL);
    if (base) {
        MINIDUMP_DIRECTORY *dir; void *s; ULONG n;
        CHECK(MiniDumpReadDumpStream(base, ThreadListStream, &dir, &s, &n));
        BOOL found = FALSE;
        if (s) { MINIDUMP_THREAD_LIST *tl = s; for (ULONG i = 0; i < tl->NumberOfThreads; i++) if (tl->Threads[i].ThreadId == tid) found = tl->Threads[i].Stack.Memory.DataSize > 0; }
        CHECK(found);   /* the stopped thread, with its stack */
        s = NULL;
        CHECK(MiniDumpReadDumpStream(base, ModuleListStream, &dir, &s, &n));
        found = FALSE;
        if (s) {
            MINIDUMP_MODULE_LIST *ml = s;
            for (ULONG i = 0; i < ml->NumberOfModules; i++) {
                MINIDUMP_STRING *ms = (MINIDUMP_STRING *)((BYTE *)base + ml->Modules[i].ModuleNameRva);
                if (ends_with(ms->Buffer, L"debugapi.exe")) found = TRUE;
            }
            CHECK(ml->NumberOfModules >= 3);
        }
        CHECK(found);   /* the debuggee's modules, not ours (the same program: its name only tells that it is there) */
        s = NULL;
        CHECK(MiniDumpReadDumpStream(base, ExceptionStream, &dir, &s, &n));
        if (s) {
            MINIDUMP_EXCEPTION_STREAM *es = s;
            CHECK(es->ThreadId == tid && es->ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT);
            CHECK(es->ThreadContext.DataSize >= sizeof(CONTEXT) - 512);
        }
        s = NULL;
        CHECK(MiniDumpReadDumpStream(base, MemoryListStream, &dir, &s, &n));
        if (s) CHECK(((MINIDUMP_MEMORY_LIST *)s)->NumberOfMemoryRanges >= 1);
        s = NULL;
        CHECK(MiniDumpReadDumpStream(base, MiscInfoStream, &dir, &s, &n));
        if (s) CHECK(((MINIDUMP_MISC_INFO *)s)->ProcessId == pid);
        UnmapViewOfFile(base);
    }
    if (map) CloseHandle(map);
    CloseHandle(f);
    DeleteFileA(path);
    /* not its process: a process handle of another process with another id */
    SetLastError(0xdeadbeef);
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId(), f, MiniDumpNormal, NULL, NULL, NULL) && GetLastError() == HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER));   /* an HRESULT (documented) */
    CloseHandle(f);
    DeleteFileA(path);
}

static void test_created(void)
{
    PROCESS_INFORMATION pi;
    CHECK(start_child("child basic", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    BOOL b = FALSE;
    CHECK(CheckRemoteDebuggerPresent(pi.hProcess, &b) && b);
    ULONG_PTR port = 0; ULONG flags = 1;
    CHECK(pNtQueryInformationProcess(pi.hProcess, 7, &port, sizeof port, NULL) == 0 && port == (ULONG_PTR)-1);
    CHECK(pNtQueryInformationProcess(pi.hProcess, 31, &flags, sizeof flags, NULL) == 0 && flags == 0);   /* DEBUG_ONLY_THIS_PROCESS */
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(pi.dwProcessId) && GetLastError() == ERROR_INVALID_PARAMETER);   /* ours already */

    DEBUG_EVENT ev, de;
    int n = 0, dlls = 0, ods = 0, bps = 0, steps = 0, e1 = 0, e2_first = 0, e2_second = 0, replayed = 0;
    BOOL kernel32 = FALSE, created = FALSE, exited = FALSE, thread_ok = FALSE;
    void *child_ntdll = NULL;
    DWORD worker = 0;
    void *bp_addr = NULL;
    BOOL use_ex = TRUE;
    while (!exited && n++ < 400) {
        BOOL got = use_ex ? WaitForDebugEventEx(&ev, 10000) : WaitForDebugEvent(&ev, 10000);
        CHECK(got);
        if (!got) break;
        use_ex = TRUE;
        CHECK(ev.dwProcessId == pi.dwProcessId);
        DWORD status = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            CREATE_PROCESS_DEBUG_INFO *c = &ev.u.CreateProcessInfo;
            CHECK(n == 1);   /* the first one (bug: the DLLs loaded before the port came went out first, then again) */
            if (n != 1) printf("CREATE_PROCESS as event %d\n", n);
            created = TRUE;
            CHECK(ev.dwThreadId == pi.dwThreadId && GetThreadId(c->hThread) == pi.dwThreadId);
            CHECK(GetProcessId(c->hProcess) == pi.dwProcessId);
            WORD mz = 0;
            CHECK(read_mem(pi.hProcess, c->lpBaseOfImage, &mz, 2) && mz == 0x5A4D);
            CHECK(c->hFile && GetFileSize(c->hFile, NULL) > 1024);
            CHECK(c->lpStartAddress != NULL && c->lpThreadLocalBase != NULL);
            WCHAR name[MAX_PATH];
            CHECK(c->fUnicode && image_name(pi.hProcess, c->lpImageName, name, MAX_PATH) && ends_with(name, L"debugapi.exe"));
            CloseHandle(c->hFile);
            /* wrong thread, wrong status: refused, the event stays */
            SetLastError(0xdeadbeef);
            CHECK(!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId + 1, DBG_CONTINUE) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, 0x1234) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!ContinueDebugEvent(ev.dwProcessId + 1, ev.dwThreadId, DBG_CONTINUE) && GetLastError() == ERROR_INVALID_PARAMETER);
            /* the debuggee waits: no other event, it has not ended */
            DEBUG_EVENT none;
            SetLastError(0xdeadbeef);
            CHECK(!WaitForDebugEvent(&none, 100) && GetLastError() == ERROR_SEM_TIMEOUT);
            DWORD code = 0;
            CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE);
            break;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            LOAD_DLL_DEBUG_INFO *l = &ev.u.LoadDll;
            WCHAR name[MAX_PATH];
            CHECK(l->lpBaseOfDll != NULL);
            if (image_name(pi.hProcess, l->lpImageName, name, MAX_PATH)) {
                if (ends_with(name, L"kernel32.dll")) kernel32 = TRUE;
                if (ends_with(name, L"ntdll.dll")) child_ntdll = l->lpBaseOfDll;
            }
            if (l->hFile) CloseHandle(l->hFile);
            if (dlls++ == 0) {   /* DBG_REPLY_LATER: the same event again */
                de = ev;
                CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_REPLY_LATER));
                CHECK(WaitForDebugEvent(&ev, 5000));
                CHECK(ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.dwThreadId == de.dwThreadId && ev.u.LoadDll.lpBaseOfDll == de.u.LoadDll.lpBaseOfDll);
                if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                replayed = 1;
            }
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *r = &ev.u.Exception.ExceptionRecord;
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT && bps == 0) {   /* the initial breakpoint, after the static imports */
                bps++;
                CHECK(ev.u.Exception.dwFirstChance && ev.dwThreadId == pi.dwThreadId && dlls > 0 && kernel32);
#ifdef _WIN64
                /* M1: initial breakpoint ExceptionAddress matches ntdll!DbgUserBreakPoint inside the child's ntdll.dll */
                HMODULE pnt = GetModuleHandleA("ntdll.dll");
                ULONG_PTR bp_rva = (ULONG_PTR)GetProcAddress(pnt, "DbgUserBreakPoint") - (ULONG_PTR)pnt;
                BYTE op = 0;
                CHECK(child_ntdll != NULL && (ULONG_PTR)r->ExceptionAddress - (ULONG_PTR)child_ntdll == bp_rva);
                CHECK(read_mem(pi.hProcess, r->ExceptionAddress, &op, 1) && op == 0xCC);
#endif
            } else if (r->ExceptionCode == EXCEPTION_BREAKPOINT) {   /* reg_probe's int3 */
                bps++;
                bp_addr = r->ExceptionAddress;
                HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);   /* another process's thread */
                CHECK(th != NULL);
                CONTEXT c = { 0 };
                c.ContextFlags = CONTEXT_FULL;
                CHECK(GetThreadContext(th, &c));
                CHECK(PC(c) == (ULONG_PTR)r->ExceptionAddress + 1);   /* after the int3, as on Windows */
                CHECK((AX(c) & 0xFFFF) == 0x1111);
                BYTE op = 0;
                CHECK(read_mem(pi.hProcess, r->ExceptionAddress, &op, 1) && op == 0xCC);
                dump_check(pi.hProcess, pi.dwProcessId, ev.dwThreadId, th, r);
                AX(c) = 0x2222;
                c.EFlags |= 0x100;   /* a single step after the nop */
                CHECK(SetThreadContext(th, &c));
                CONTEXT c2 = { 0 }; c2.ContextFlags = CONTEXT_FULL;
                CHECK(GetThreadContext(th, &c2) && (AX(c2) & 0xFFFF) == 0x2222);
                CHECK(GetThreadId(th) == ev.dwThreadId);
                CloseHandle(th);
            } else if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) {
                steps++;
                CHECK(bp_addr && r->ExceptionAddress == (BYTE *)bp_addr + 2);   /* the nop ran, nothing more */
            } else if (r->ExceptionCode == 0xE0000001) {
                e1++;
                CHECK(ev.u.Exception.dwFirstChance);
                status = DBG_EXCEPTION_NOT_HANDLED;
            } else if (r->ExceptionCode == 0xE0000002) {
                if (ev.u.Exception.dwFirstChance) e2_first++; else e2_second++;
                status = DBG_EXCEPTION_NOT_HANDLED;
            } else { printf("unexpected exception %#lx\n", r->ExceptionCode); fails++; status = DBG_EXCEPTION_NOT_HANDLED; }
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT: {
            OUTPUT_DEBUG_STRING_INFO *o = &ev.u.DebugString;
            char buf[128] = { 0 };
            SIZE_T len = o->nDebugStringLength * (o->fUnicode ? 2 : 1);
            CHECK(len < sizeof buf && read_mem(pi.hProcess, o->lpDebugStringData, buf, len));
            ods++;
            if (ods == 1) CHECK(!o->fUnicode && o->nDebugStringLength == 8 && !strcmp(buf, "hello A"));
            if (ods == 2) { CHECK(o->fUnicode && o->nDebugStringLength == 8 && !wcscmp((WCHAR *)buf, L"hello W")); use_ex = FALSE; }
            if (ods == 3) CHECK(!o->fUnicode && !strcmp(buf, "hello W2"));   /* WaitForDebugEvent: the ANSI string */
            if (ods == 4) { CHECK(!o->fUnicode && !strcmp(buf, "D s1 w1 abc uv 1099511627776 7")); if (strcmp(buf, "D s1 w1 abc uv 1099511627776 7")) printf("DbgPrint gave '%s'\n", buf); }
            if (ods == 5) { CHECK(!strcmp(buf, "R 1 2222 1")); if (strcmp(buf, "R 1 2222 1")) printf("child says %s\n", buf); }
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            if (!worker) {
                worker = ev.dwThreadId;
                CHECK(ev.u.CreateThread.hThread && GetThreadId(ev.u.CreateThread.hThread) == worker);
                CHECK(ev.u.CreateThread.lpStartAddress != NULL && ev.u.CreateThread.lpThreadLocalBase != NULL);
            }
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            if (ev.dwThreadId == worker) thread_ok = ev.u.ExitThread.dwExitCode == 42;
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            exited = TRUE;
            CHECK(ev.u.ExitProcess.dwExitCode == 0xE0000002);
            break;
        case UNLOAD_DLL_DEBUG_EVENT: break;
        default: printf("unexpected event %lu\n", ev.dwDebugEventCode); fails++;
        }
        CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status));
    }
    CHECK(created && exited && replayed && thread_ok && worker);
    CHECK(bps == 2 && steps == 1 && ods == 5 && e1 == 1 && e2_first == 1 && e2_second == 1);
    if (!(bps == 2 && steps == 1 && ods == 5 && e1 == 1 && e2_first == 1 && e2_second == 1))
        printf("bps %d steps %d ods %d e1 %d e2 %d/%d\n", bps, steps, ods, e1, e2_first, e2_second);
    /* after EXIT_PROCESS: nothing more; its id is no longer ours */
    SetLastError(0xdeadbeef);
    CHECK(!WaitForDebugEvent(&ev, 100) && GetLastError() == ERROR_SEM_TIMEOUT);
    SetLastError(0xdeadbeef);
    CHECK(!ContinueDebugEvent(pi.dwProcessId, pi.dwThreadId, DBG_CONTINUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0xE0000002);   /* bug: the port's close after EXIT_PROCESS killed it first */
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ attach and detach */

static void test_attach(void)
{
    PROCESS_INFORMATION pi;
    CHECK(start_child("child attach", CREATE_SUSPENDED, &pi) != NULL);
    if (!pi.hProcess) return;
    char name[64];
    snprintf(name, sizeof name, "dbgtest_ready_%lu", pi.dwProcessId);
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
    snprintf(name, sizeof name, "dbgtest_go_%lu", pi.dwProcessId);
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
    ResumeThread(pi.hThread);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    BOOL b = TRUE;
    CHECK(CheckRemoteDebuggerPresent(pi.hProcess, &b) && !b);
    CHECK(DebugActiveProcess(pi.dwProcessId));
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(pi.dwProcessId) && GetLastError() == ERROR_INVALID_PARAMETER);
    b = FALSE;
    CHECK(CheckRemoteDebuggerPresent(pi.hProcess, &b) && b);
    DEBUG_EVENT ev;
    int n = 0, dlls = 0;
    BOOL cp = FALSE, bp = FALSE, done = FALSE;
    DWORD breakin = 0;
    void *att_ntdll = NULL, *breakin_start = NULL;
    while (!done && n++ < 400 && WaitForDebugEvent(&ev, 10000)) {
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            CHECK(n == 1 && ev.dwThreadId == pi.dwThreadId);
            CHECK(GetThreadId(ev.u.CreateProcessInfo.hThread) == pi.dwThreadId);
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            cp = TRUE;
            break;
        case LOAD_DLL_DEBUG_EVENT: {
            WCHAR lname[MAX_PATH];
            if (image_name(pi.hProcess, ev.u.LoadDll.lpImageName, lname, MAX_PATH) && ends_with(lname, L"ntdll.dll"))
                att_ntdll = ev.u.LoadDll.lpBaseOfDll;
            dlls++;
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            breakin = ev.dwThreadId;
            breakin_start = (void *)(ULONG_PTR)ev.u.CreateThread.lpStartAddress;
            break;   /* (the last one is the break-in thread) */
        case EXCEPTION_DEBUG_EVENT:
            CHECK(ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT && ev.dwThreadId == breakin);
#ifdef _WIN64
            /* M1: attach break-in thread starts at ntdll!DbgUiRemoteBreakin and breaks at ntdll!DbgBreakPoint */
            if (att_ntdll) {
                HMODULE pnt = GetModuleHandleA("ntdll.dll");
                ULONG_PTR rb_rva = (ULONG_PTR)GetProcAddress(pnt, "DbgUiRemoteBreakin") - (ULONG_PTR)pnt;
                ULONG_PTR bp_rva = (ULONG_PTR)GetProcAddress(pnt, "DbgBreakPoint") - (ULONG_PTR)pnt;
                CHECK((ULONG_PTR)breakin_start - (ULONG_PTR)att_ntdll == rb_rva);
                CHECK((ULONG_PTR)ev.u.Exception.ExceptionRecord.ExceptionAddress - (ULONG_PTR)att_ntdll == bp_rva);
            }
#endif
            bp = TRUE;
            break;
        case EXIT_THREAD_DEBUG_EVENT: if (bp && ev.dwThreadId == breakin) done = TRUE; break;
        }
        CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE));
    }
    CHECK(cp && bp && done && dlls > 0);
    Sleep(50);   /* (the child notices IsDebuggerPresent) */
    CHECK(DebugActiveProcessStop(pi.dwProcessId));
    SetLastError(0xdeadbeef);   /* a live process this debugger no longer debugs (Win11 26100) */
    CHECK(!DebugActiveProcessStop(pi.dwProcessId) && GetLastError() == ERROR_ACCESS_DENIED);
    b = TRUE;
    for (int i = 0; i < 100 && CheckRemoteDebuggerPresent(pi.hProcess, &b) && b; i++) Sleep(10);
    CHECK(!b);
    SetEvent(go);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 3);   /* it saw the debugger, and saw it go */
    if (code != 3) printf("attach child: %lu\n", code);
    CloseHandle(ready); CloseHandle(go); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ the other architecture's debugapi.exe */

static char other_path[MAX_PATH];   /* build32\tests\debugapi.exe beside build\tests\, or the other way round */
static BOOL find_other(void)
{
    const char *mine = sizeof(void *) == 8 ? "\\build\\tests\\" : "\\build32\\tests\\";
    const char *theirs = sizeof(void *) == 8 ? "\\build32\\tests\\" : "\\build\\tests\\";
    char *p = strstr(self_path, mine);
    if (!p) return FALSE;
    snprintf(other_path, sizeof other_path, "%.*s%s%s", (int)(p - self_path), self_path, theirs, p + strlen(mine));
    return GetFileAttributesA(other_path) != INVALID_FILE_ATTRIBUTES;
}
static HANDLE start_other(const char *args, DWORD flags, PROCESS_INFORMATION *pi)
{
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", other_path, args);
    STARTUPINFOA si = { sizeof si };
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, pi)) return NULL;
    return pi->hProcess;
}
#ifdef _WIN64
/* a 64-bit debugger, a 32-bit debuggee: the events with 32-bit addresses, Wow64Get/SetThreadContext */
static void test_cross(void)
{
    PROCESS_INFORMATION pi;
    CHECK(start_other("child basic", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    BOOL wow = FALSE;
    CHECK(IsWow64Process(pi.hProcess, &wow) && wow);
    DEBUG_EVENT ev;
    int n = 0, bps = 0, ods = 0, wx86_bps = 0, wx86_steps = 0;
    BOOL exited = FALSE, created = FALSE, k32 = FALSE;
    while (!exited && n++ < 400) {
        BOOL got = WaitForDebugEvent(&ev, 10000);
        CHECK(got);
        if (!got) break;
        DWORD status = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            CHECK(n == 1);
            created = TRUE;
            WCHAR name[MAX_PATH];
            CHECK((ULONG_PTR)ev.u.CreateProcessInfo.lpBaseOfImage < 0x100000000ull);
            WORD mz = 0;
            CHECK(read_mem(pi.hProcess, ev.u.CreateProcessInfo.lpBaseOfImage, &mz, 2) && mz == 0x5A4D);
            /* lpImageName points at a 32-bit pointer in a 32-bit debuggee */
            DWORD p32 = 0;
            CHECK(read_mem(pi.hProcess, ev.u.CreateProcessInfo.lpImageName, &p32, 4) && p32);
            for (int i = 0; p32 && i < MAX_PATH; i++) { if (!read_mem(pi.hProcess, (WCHAR *)(ULONG_PTR)p32 + i, &name[i], 2)) { name[0] = 0; break; } if (!name[i]) break; }
            CHECK(ends_with(name, L"debugapi.exe"));
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            break;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            DWORD p32 = 0; WCHAR name[MAX_PATH] = { 0 };
            if (read_mem(pi.hProcess, ev.u.LoadDll.lpImageName, &p32, 4) && p32)
                for (int i = 0; i < MAX_PATH; i++) { if (!read_mem(pi.hProcess, (WCHAR *)(ULONG_PTR)p32 + i, &name[i], 2)) break; if (!name[i]) break; }
            if (ends_with(name, L"kernel32.dll")) k32 = TRUE;
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        }
        case EXCEPTION_DEBUG_EVENT: {
            EXCEPTION_RECORD *r = &ev.u.Exception.ExceptionRecord;
            if (r->ExceptionCode == EXCEPTION_BREAKPOINT && bps++ == 1) {   /* reg_probe's int3 */
                HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
                WOW64_CONTEXT c = { 0 };
                c.ContextFlags = WOW64_CONTEXT_FULL;
                CHECK(th && Wow64GetThreadContext(th, &c));
                CHECK(c.Eip == (DWORD)(ULONG_PTR)r->ExceptionAddress + 1 && (c.Eax & 0xFFFF) == 0x1111);
                c.Eax = 0x2222;
                c.ContextFlags |= WOW64_CONTEXT_DEBUG_REGISTERS;
                c.Dr0 = (c.Esp - 4) & ~3u; c.Dr1 = c.Dr2 = c.Dr3 = c.Dr6 = 0; c.Dr7 = 0xD0001;   /* and a write watch where the next call puts its return address */
                CHECK(Wow64SetThreadContext(th, &c));
                if (th) CloseHandle(th);
            } else if (r->ExceptionCode == EXCEPTION_BREAKPOINT) {
                CHECK(k32);   /* the initial breakpoint: after the static imports */
                CHECK((ULONG_PTR)r->ExceptionAddress > 0xFFFFFFFFu);   /* in the 64-bit ntdll (p29_sweep282 q1440.wow.*) */
            } else if (r->ExceptionCode == 0x4000001Fu || r->ExceptionCode == 0x4000001Eu) {
                /* then the 32-bit ntdll's, where the trap flag is set: that step and the hit above are STATUS_WX86_SINGLE_STEP */
                HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
                WOW64_CONTEXT c = { 0 };
                c.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_DEBUG_REGISTERS;
                CHECK(th && Wow64GetThreadContext(th, &c));
                CHECK((ULONG_PTR)r->ExceptionAddress <= 0xFFFFFFFFu && r->NumberParameters == (r->ExceptionCode == 0x4000001Fu));
                CHECK(c.Eip == (DWORD)(ULONG_PTR)r->ExceptionAddress + (r->ExceptionCode == 0x4000001Fu));
                CHECK(c.Dr6 == (r->ExceptionCode == 0x4000001Eu && wx86_steps ? 0xFFFF0FF1u : 0));
                if (r->ExceptionCode == 0x4000001Fu) { wx86_bps++; c.ContextFlags = WOW64_CONTEXT_CONTROL; c.EFlags |= 0x100; }
                else { wx86_steps++; c.Dr7 = 0; }
                CHECK(Wow64SetThreadContext(th, &c));
                if (th) CloseHandle(th);
            } else status = DBG_EXCEPTION_NOT_HANDLED;
            break;
        }
        case OUTPUT_DEBUG_STRING_EVENT: {
            char buf[64] = { 0 };
            if (++ods >= 4) {   /* 4: the child's DbgPrint, 5: its result */
                const char *want = ods == 4 ? "D s1 w1 abc uv 1099511627776 7" : "R 1 2222 1";
                CHECK(ev.u.DebugString.nDebugStringLength < sizeof buf && read_mem(pi.hProcess, ev.u.DebugString.lpDebugStringData, buf, ev.u.DebugString.nDebugStringLength));
                CHECK(!strcmp(buf, want));
                if (strcmp(buf, want)) printf("other-architecture child says %s\n", buf);
            }
            break;
        }
        case EXIT_PROCESS_DEBUG_EVENT: exited = TRUE; CHECK(ev.u.ExitProcess.dwExitCode == 0xE0000002); break;
        }
        CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status));
    }
    CHECK(created && exited && bps == 2 && ods == 5);
    CHECK(wx86_bps == 1 && wx86_steps == 2);
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
#else
/* a 32-bit debugger can not debug a 64-bit process: ERROR_NOT_SUPPORTED, from CreateProcess and DebugActiveProcess */
static void test_cross(void)
{
    PROCESS_INFORMATION pi = { 0 };
    SetLastError(0xdeadbeef);
    CHECK(start_other("child sleep", DEBUG_ONLY_THIS_PROCESS, &pi) == NULL && GetLastError() == ERROR_NOT_SUPPORTED);
    CHECK(start_other("child sleep", 0, &pi) != NULL);
    if (!pi.hProcess) return;
    SetLastError(0xdeadbeef);
    CHECK(!DebugActiveProcess(pi.dwProcessId) && GetLastError() == ERROR_NOT_SUPPORTED);
    BOOL b = TRUE;
    CHECK(CheckRemoteDebuggerPresent(pi.hProcess, &b) && !b);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
#endif

/* ------------------------------------------------------------------ review 157 */

/* debugs pi to its EXIT_PROCESS; fn: an event's status (0: the default; 1: fn continued it). Its exit code. */
typedef DWORD (*ev_fn)(DEBUG_EVENT *ev, void *ctx);
static DWORD debug_loop(PROCESS_INFORMATION *pi, ev_fn fn, void *ctx)
{
    DEBUG_EVENT ev;
    DWORD code = 0xdead;
    for (int n = 0; n < 2000 && WaitForDebugEvent(&ev, 10000); n++) {
        DWORD st = fn ? fn(&ev, ctx) : 0;
        if (!st) st = ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        if (st != 1) CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, st));
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && ev.dwProcessId == pi->dwProcessId) { code = ev.u.ExitProcess.dwExitCode; break; }
    }
    return code;
}
#ifdef _WIN64
static DWORD raisestep_ev(DEBUG_EVENT *ev, void *p)
{
    int *seen = p;
    if (ev->dwDebugEventCode != EXCEPTION_DEBUG_EVENT) return 0;
    if (ev->u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP) seen[ev->u.Exception.dwFirstChance ? 0 : 2]++;
    if (ev->u.Exception.ExceptionRecord.ExceptionCode == 0x4000001Eu) seen[1]++;
    return ev->u.Exception.ExceptionRecord.ExceptionCode == 0x4000001Fu ? DBG_CONTINUE : 0;
}
/* 80000004 that a 32-bit program raises itself keeps its code for a 64-bit debugger; only the processor's becomes 4000001E (rows DCR-2, DCS-1,
 * not recorded). seen: 80000004 at the first chance, 4000001E, 80000004 at the second chance */
static void test_cross_raised_step(void)
{
    for (int how = 0; how < 4; how++) {
        PROCESS_INFORMATION pi;
        int seen[3] = { 0 };
        char child[32];
        snprintf(child, sizeof child, "child raisestep %d", how);
        CHECK(start_other(child, DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
        if (!pi.hProcess) return;
        const DWORD code = debug_loop(&pi, raisestep_ev, seen);
        CHECK(code == (how ? EXCEPTION_SINGLE_STEP : 6));
        CHECK(seen[0] == 1 && seen[1] == 0 && seen[2] == !!how);
        if (seen[0] != 1 || seen[1] || seen[2] != !!how) printf("raisestep %d: first chance %d, second %d, 4000001E %d, exit %lx\n", how, seen[0], seen[2], seen[1], code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
}
#endif
static BOOL is_ods(DEBUG_EVENT *ev, const char *want)
{
    char buf[64] = { 0 };
    if (ev->dwDebugEventCode != OUTPUT_DEBUG_STRING_EVENT || ev->u.DebugString.fUnicode) return FALSE;
    HANDLE p = OpenProcess(PROCESS_VM_READ, FALSE, ev->dwProcessId);
    SIZE_T got = 0;
    BOOL ok = p && ReadProcessMemory(p, ev->u.DebugString.lpDebugStringData, buf, sizeof buf - 1, &got);
    if (p) CloseHandle(p);
    return ok && !strcmp(buf, want);
}

/* H1: a thread of the debuggee holds the loader lock (in a DllMain, LdrLockLoaderLock) as the debugger attaches: the
 * attach waits for it and completes (bug: the thread was frozen first, holding it, and the attach hung) */
static void test_attach_loader_lock(void)
{
    PROCESS_INFORMATION pi;
    CHECK(start_child("child holdlock", CREATE_SUSPENDED, &pi) != NULL);
    if (!pi.hProcess) return;
    char name[64];
    snprintf(name, sizeof name, "dbgtest_ready_%lu", pi.dwProcessId);
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
    snprintf(name, sizeof name, "dbgtest_go_%lu", pi.dwProcessId);
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
    ResumeThread(pi.hThread);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(DebugActiveProcess(pi.dwProcessId));
    DEBUG_EVENT ev;
    BOOL cp = FALSE, bp = FALSE;
    for (int n = 0; n < 400 && !bp && WaitForDebugEvent(&ev, 10000); n++) {
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) { cp = TRUE; if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile); }
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) bp = TRUE;
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    CHECK(cp && bp);
    CHECK(DebugActiveProcessStop(pi.dwProcessId));
    SetEvent(go);
    if (WaitForSingleObject(pi.hProcess, 10000) != WAIT_OBJECT_0) { CHECK(!"holdlock child ended"); TerminateProcess(pi.hProcess, 1); }
    CloseHandle(ready); CloseHandle(go); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* M2, L1, M3, L2: a hostile debuggee */
struct hostile { DWORD victim, main; int children; BOOL forged, nparams, fifo, stall; DWORD fifo_ms; HANDLE fifo_file, watchdog; };
static DWORD WINAPI fifo_watchdog(void *p);
static DWORD hostile_ev(DEBUG_EVENT *ev, void *p)
{
    struct hostile *h = p;
    if (ev->dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev->dwProcessId != h->main) h->children++;
    if (is_ods(ev, "forged")) {   /* the victim was not taken as a debuggee (bug: it was) */
        h->forged = TRUE;
        SetLastError(0xdeadbeef);
        CHECK(!DebugActiveProcessStop(h->victim) && GetLastError() == ERROR_ACCESS_DENIED);
    }
    if (ev->dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev->u.Exception.ExceptionRecord.ExceptionCode == 0xE0000010) {
        h->nparams = TRUE;
        CHECK(ev->u.Exception.ExceptionRecord.NumberParameters <= EXCEPTION_MAXIMUM_PARAMETERS);
        h->fifo_ms = GetTickCount();   /* the FIFO's LOAD_DLL is next */
        h->watchdog = CreateThread(NULL, 0, fifo_watchdog, NULL, 0, NULL);
    }
    if (ev->dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev->u.LoadDll.lpBaseOfDll == (void *)0x12340000) {
        h->fifo = TRUE; h->fifo_file = ev->u.LoadDll.hFile;
        h->fifo_ms = GetTickCount() - h->fifo_ms;
    }
    if (is_ods(ev, "stall")) {   /* its port is not read for 3 s: our calls do not wait for it (bug: they blocked) */
        h->stall = TRUE;
        CHECK(ContinueDebugEvent(ev->dwProcessId, ev->dwThreadId, DBG_CONTINUE));
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 20000; i++) DebugSetProcessKillOnExit(TRUE);   /* (more than a socket buffer of 8 MiB holds) */
        DWORD ms = GetTickCount() - t0;
        CHECK(ms < 1500);
        if (ms >= 1500) printf("DebugSetProcessKillOnExit x20000 with the port unread: %lu ms\n", ms);
        return 1;
    }
    return 0;
}
static HANDLE fifo_done;
static const char *fifo_path;
static DWORD WINAPI fifo_watchdog(void *p)
{
    (void)p;   /* (a debugger that opens the FIFO waits for a writer: one comes after 3 s) */
    if (WaitForSingleObject(fifo_done, 3000) == WAIT_OBJECT_0) return 0;
    HANDLE f = CreateFileA(fifo_path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return 0;
}
static void test_hostile(void)
{
    if (!dbgtest) { CHECK(dbgtest != NULL); return; }
    PROCESS_INFORMATION victim, pi;
    CHECK(start_child("child sleep", 0, &victim) != NULL);
    char tmp[MAX_PATH], fifo[MAX_PATH + 32], args[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(fifo, sizeof fifo, "%sdbgfifo_%lu", tmp, GetCurrentProcessId());
    snprintf(args, sizeof args, "child hostile %lu \"%s\"", victim.dwProcessId, fifo);
    CHECK(start_child(args, DEBUG_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    struct hostile h = { victim.dwProcessId, pi.dwProcessId };
    fifo_path = fifo; fifo_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    debug_loop(&pi, hostile_ev, &h);
    SetEvent(fifo_done);
    if (h.watchdog) { WaitForSingleObject(h.watchdog, 5000); CloseHandle(h.watchdog); }
    CloseHandle(fifo_done);
    CHECK(h.forged && h.nparams && h.fifo && h.stall);
    CHECK(h.children == 1);   /* its real child, debugged with it */
    CHECK(h.fifo && !h.fifo_file);   /* not a regular file: no hFile (bug: the debugger opened the path, and waited) */
    if (h.fifo_file) CloseHandle(h.fifo_file);
    CHECK(h.fifo_ms < 2500);
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    WaitForSingleObject(victim.hProcess, 10000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(victim.hProcess); CloseHandle(victim.hThread);
}

/* M1: a process of a lower integrity level asks to debug us, again and again: refused, and none of the sockets it sent
 * stays with us (bug: each one did) */
static void test_low_attach(void)
{
    if (!dbgtest) return;
    LONG_PTR fds0 = dbgtest(0, 0, NULL);
    HANDLE pt, rt, lt; TOKEN_MANDATORY_LABEL l = { { NULL, SE_GROUP_INTEGRITY } };
    BYTE low[SECURITY_MAX_SID_SIZE]; DWORD ll = sizeof low;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &pt));
    CHECK(CreateRestrictedToken(pt, 0, 0, NULL, 0, NULL, 0, NULL, &rt));
    CHECK(CreateWellKnownSid(WinLowLabelSid, NULL, low, &ll));
    l.Label.Sid = low;
    CHECK(SetTokenInformation(rt, TokenIntegrityLevel, &l, sizeof l));
    CHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &lt));
    WCHAR cmd[MAX_PATH + 64]; swprintf(cmd, MAX_PATH + 64, L"\"%hs\" child lowattach %lu", self_path, GetCurrentProcessId());
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    DWORD code = 0;
    CHECK(CreateProcessAsUserW(lt, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 79);
    LONG_PTR fds1 = dbgtest(0, 0, NULL);
    CHECK(fds1 - fds0 < 10);
    if (code != 79 || fds1 - fds0 >= 10) printf("lowattach: %lu, descriptors %ld -> %ld\n", code, (long)fds0, (long)fds1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(lt); CloseHandle(rt); CloseHandle(pt);
}

/* Attach, detach before the first answer, attach again: the second attach goes on (row DCX-4: the port thread of the first one read the second one's
 * port and swallowed its answer; no event any more, the program frozen). Two threads that read a port take turns and only the last answer counts,
 * one for each thread of the program comes before it: with an even and an odd number of threads */
static void test_reattach_with(int threads)
{
    PROCESS_INFORMATION pi;
    /* names of its own for each child (TKB-1: one of another run was set already, the child ended before the second attach: error 5) */
    char id[32], child[64];
    snprintf(id, sizeof id, "%lu_%d", GetCurrentProcessId(), threads);
    snprintf(child, sizeof child, "child reattach %d %s", threads, id);
    HANDLE ready = reattach_event("ready", id, TRUE), go = reattach_event("go", id, TRUE);
    CHECK(start_child(child, 0, &pi) != NULL);
    if (!pi.hProcess) return;
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    CHECK(DebugActiveProcess(pi.dwProcessId) && DebugActiveProcessStop(pi.dwProcessId));
    CHECK(DebugActiveProcess(pi.dwProcessId));
    SetEvent(go);
    DEBUG_EVENT ev;
    DWORD code = 0;
    while (!code && WaitForDebugEvent(&ev, 2000)) {
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && ev.dwProcessId == pi.dwProcessId) code = ev.u.ExitProcess.dwExitCode;
        CHECK(ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE));
    }
    CHECK(code == 7);
    TerminateProcess(pi.hProcess, 1);   /* (when it hangs) */
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ready); CloseHandle(go);
}
static void test_reattach(void) { test_reattach_with(1); test_reattach_with(2); }

/* L5: DebugBreakProcess whose break-in thread cannot start (the debuggee's broker starts it, a thread without a TEB):
 * an error, the debuggee goes on (bug: the failure's last error went through the missing TEB: it crashed) */
static DWORD breakfail_ev(DEBUG_EVENT *ev, void *p)
{
    if (is_ods(ev, "armed")) {
        *(BOOL *)p = TRUE;
        SetLastError(0xdeadbeef);
        HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ev->dwProcessId);
        CHECK(!DebugBreakProcess(h) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        CloseHandle(h);
    }
    return 0;
}
static void test_breakin_fails(void)
{
    PROCESS_INFORMATION pi;
    BOOL armed = FALSE;
    CHECK(start_child("child breakfail", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    DWORD code = debug_loop(&pi, breakfail_ev, &armed);
    CHECK(armed && code == 5);
    if (code != 5) printf("breakfail child: %lx\n", code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* a hardware breakpoint set in all threads at one thread's event stays in a thread whose own event waits for its turn (bug: that
 * event wrote back the registers from before) */
static DWORD drqueue_ev(DEBUG_EVENT *ev, void *p)
{
    int *seen = p;
    if (ev->dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT && !ev->u.UnloadDll.lpBaseOfDll) ++*seen;
    if (!is_ods(ev, "late")) return 0;
    if (++*seen > 3) {   /* it comes again: not with what was set here before, but with what was set since */
        CONTEXT c = { .ContextFlags = CONTEXT_DEBUG_REGISTERS };
        HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, ev->dwThreadId);
        CHECK(GetThreadContext(t, &c) && (c.Dr0 & 0xFFF) != 0x123 && c.Dr0 && (c.Dr7 & 1));
        CloseHandle(t);
        return DBG_CONTINUE;
    }
    CONTEXT c = { .ContextFlags = CONTEXT_DEBUG_REGISTERS, .Dr0 = 0x10123, .Dr7 = 1 };
    HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, ev->dwThreadId);
    CHECK(SetThreadContext(t, &c));
    CloseHandle(t);
    return *seen == 3 ? DBG_REPLY_LATER : DBG_CONTINUE;
}
static void test_dr_set_before_event(void)
{
    PROCESS_INFORMATION pi;
    int seen = 0;
    CHECK(start_child("child drqueue", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    DWORD code = debug_loop(&pi, drqueue_ev, &seen);
    CHECK(seen == 4);   /* the DLL's, a string, a string twice */
    CHECK(code == 6);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* DBG_REPLY_LATER for a thread the debugger suspended first: the event comes again only after ResumeThread */
struct rl { DWORD tid; HANDLE th; int seen; };
static DWORD rl_ev(DEBUG_EVENT *ev, void *p)
{
    struct rl *r = p;
    if (ev->dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && !r->th) { r->tid = ev->dwThreadId; r->th = ev->u.CreateThread.hThread; }
    if (ev->dwDebugEventCode != EXCEPTION_DEBUG_EVENT || ev->u.Exception.ExceptionRecord.ExceptionCode != 0xE0000020) return 0;
    CHECK(ev->dwThreadId == r->tid);
    if (r->seen++) return DBG_CONTINUE;
    CHECK(SuspendThread(r->th) == 0);
    CHECK(ContinueDebugEvent(ev->dwProcessId, ev->dwThreadId, DBG_REPLY_LATER));
    DEBUG_EVENT none;
    SetLastError(0xdeadbeef);
    BOOL got = WaitForDebugEvent(&none, 300);
    CHECK(!got && GetLastError() == ERROR_SEM_TIMEOUT);   /* suspended: not again yet */
    if (got) printf("reply later, suspended: event %lu of thread %lu\n", none.dwDebugEventCode, none.dwThreadId);
    CHECK(ResumeThread(r->th) == 1);
    return 1;
}
static void test_reply_later_suspended(void)
{
    PROCESS_INFORMATION pi;
    struct rl r = { 0 };
    CHECK(start_child("child replylater", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    DWORD code = debug_loop(&pi, rl_ev, &r);
    CHECK(r.seen == 2 && code == 3);
    if (r.seen != 2 || code != 3) printf("reply later: seen %d, exit %lx\n", r.seen, code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* topic 183: during an event the debuggee is frozen apart from its threads' suspend counts, as on Windows: SuspendThread
 * returns 0 and ResumeThread the count without the freeze, and neither lets a thread run before ContinueDebugEvent; a
 * thread that starts meanwhile stays frozen; Get/SetThreadContext work on a frozen thread. Bug: the freeze was a
 * SuspendThread of each thread (SuspendThread returned 1, a ResumeThread let the thread run). */
struct frz { int seen; };
static DWORD frz_ev(DEBUG_EVENT *ev, void *p)
{
    struct frz *f = p;
    char buf[256] = { 0 };
    if (ev->dwDebugEventCode != OUTPUT_DEBUG_STRING_EVENT || ev->u.DebugString.fUnicode) return 0;
    HANDLE hp = OpenProcess(PROCESS_VM_READ, FALSE, ev->dwProcessId);
    SIZE_T got = 0;
    if (!hp || !ReadProcessMemory(hp, ev->u.DebugString.lpDebugStringData, buf, sizeof buf - 1, &got) || strncmp(buf, "freeze ", 7)) {
        if (hp) CloseHandle(hp);
        return 0;
    }
    f->seen++;
    unsigned long spin_tid = 0, late_tid = 0, idle_tid = 0;
    void *count = NULL, *late_ran = NULL, *redirected = NULL, *redirect = NULL, *late2 = NULL;
    CHECK(sscanf(buf, "freeze %lu %lu %lu %p %p %p %p %p", &spin_tid, &late_tid, &idle_tid, &count, &late_ran, &redirected, &redirect, &late2) == 8);
    HANDLE spin = OpenThread(THREAD_ALL_ACCESS, FALSE, spin_tid), late = OpenThread(THREAD_ALL_ACCESS, FALSE, late_tid);
    HANDLE idle = OpenThread(THREAD_ALL_ACCESS, FALSE, idle_tid);
    CHECK(spin != NULL && late != NULL && idle != NULL);
    LONG c1 = -1, c2 = -2, ran = -1;
    /* the spinning thread: the freeze is not in its suspend count */
    CHECK(SuspendThread(spin) == 0);
    CHECK(SuspendThread(spin) == 1);
    CHECK(ResumeThread(spin) == 2);
    CHECK(ResumeThread(spin) == 1);
    CHECK(ResumeThread(spin) == 0);   /* not suspended: no change, still frozen */
    CHECK(read_mem(hp, count, &c1, sizeof c1));
    Sleep(200);
    CHECK(read_mem(hp, count, &c2, sizeof c2));
    CHECK(c1 == c2);
    if (c1 != c2) printf("freeze: the thread ran after ResumeThread (%ld -> %ld)\n", c1, c2);
    /* its context, frozen and not suspended: where it goes on after the continue */
    CONTEXT c = { 0 };
    c.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(spin, &c));
    CHECK(PC(c) != 0);
#ifdef _WIN64
    c.Rsp = ((c.Rsp - 512) & ~(DWORD64)15) - 8;
#else
    c.Esp = ((c.Esp - 512) & ~(DWORD)15) - 4;
#endif
    PC(c) = (ULONG_PTR)redirect;
    CHECK(SetThreadContext(spin, &c));
    CONTEXT d = { 0 };
    d.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(spin, &d));
    CHECK(PC(d) == (ULONG_PTR)redirect);
    /* the hidden thread created suspended, released during the event: it does not start before the continue */
    CHECK(ResumeThread(late) == 1);
    CHECK(SuspendThread(late) == 0);
    CHECK(ResumeThread(late) == 1);
    Sleep(200);
    CHECK(read_mem(hp, late_ran, &ran, sizeof ran));
    CHECK(ran == 0);
    CHECK(read_mem(hp, count, &c1, sizeof c1));
    CHECK(c1 == c2);
    /* held before its start, it shows the initial context of a thread that has not started (as idle's), and a changed
     * one is what it starts with: another start routine (bug: Titania's start code showed, review 183 M1) */
    CONTEXT li = { 0 }, ii = { 0 };
    li.ContextFlags = ii.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(late, &li));
    CHECK(GetThreadContext(idle, &ii));
    CHECK(PC(li) == PC(ii) && PC(ii) != 0);
    if (PC(li) != PC(ii)) printf("freeze: held thread at %p, not started one at %p\n", (void *)(ULONG_PTR)PC(li), (void *)(ULONG_PTR)PC(ii));
#ifdef _WIN64
    li.Rcx = (DWORD64)(ULONG_PTR)late2;
#else
    li.Eax = (DWORD)(ULONG_PTR)late2;
#endif
    CHECK(SetThreadContext(late, &li));
    CloseHandle(spin); CloseHandle(late); CloseHandle(idle); CloseHandle(hp);
    return 0;
}
static void test_freeze(void)
{
    PROCESS_INFORMATION pi;
    struct frz f = { 0 };
    CHECK(start_child("child freeze", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    DWORD code = debug_loop(&pi, frz_ev, &f);
    CHECK(f.seen == 1 && code == 0);   /* 1, 3: the late thread never ran or not as its context said; 2: the redirected context was not used */
    if (f.seen != 1 || code) printf("freeze: seen %d, exit %lu\n", f.seen, code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* 178: a thread stopped inside a call into the runtime (a wait) shows the program's return point, and the trap flag
 * set there gives one single step after the first instruction behind the call (bug: it trapped in host code: "fatal
 * signal 5"; with 157, the step was lost) */
struct ws { DWORD tid; ULONG_PTR ret; int set, steps, other; };
static DWORD ws_ev(DEBUG_EVENT *ev, void *p)
{
    struct ws *w = p;
    if (ev->dwDebugEventCode != EXCEPTION_DEBUG_EVENT) return 0;
    EXCEPTION_RECORD *r = &ev->u.Exception.ExceptionRecord;
    if (r->ExceptionCode == 0xE0000030 && r->NumberParameters == 2) {
        w->tid = (DWORD)r->ExceptionInformation[0]; w->ret = r->ExceptionInformation[1];
        HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, w->tid);
        CHECK(th != NULL);
        if (!th) return DBG_CONTINUE;
        DWORD prev = SuspendThread(th);
        CHECK(prev != (DWORD)-1);
        CONTEXT c = { 0 };
        c.ContextFlags = CONTEXT_FULL;
        CHECK(GetThreadContext(th, &c));
        CHECK(PC(c) == w->ret);   /* where the wait returns to the program */
        if (PC(c) != w->ret) printf("waitstep: pc %p, want %p\n", (void *)PC(c), (void *)w->ret);
        c.EFlags |= 0x100;
        CHECK(SetThreadContext(th, &c));
        DWORD r = ResumeThread(th);
        CHECK(r == prev + 1);
        if (r != prev + 1) printf("waitstep: suspend %lu resume %lu\n", prev, r);
        CloseHandle(th);
        w->set++;
        return DBG_CONTINUE;
    }
    if (r->ExceptionCode == EXCEPTION_SINGLE_STEP) {
        if (ev->dwThreadId == w->tid && (ULONG_PTR)r->ExceptionAddress == w->ret + 1) w->steps++;   /* after the nop */
        else { w->other++; printf("waitstep: single step of thread %lu at %p\n", ev->dwThreadId, r->ExceptionAddress); }
        return DBG_CONTINUE;
    }
    return 0;
}
static void test_wait_single_step(void)
{
    PROCESS_INFORMATION pi;
    struct ws w = { 0 };
    CHECK(start_child("child waitstep", DEBUG_ONLY_THIS_PROCESS, &pi) != NULL);
    if (!pi.hProcess) return;
    DWORD code = debug_loop(&pi, ws_ev, &w);
    CHECK(w.set == 1 && w.steps == 1 && !w.other && code == 0);
    if (code != 0 || w.steps != 1) printf("waitstep: set %d, steps %d, exit %lx\n", w.set, w.steps, code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* L4: OpenThread of another process's thread gets the rights asked for (bug: every handle could do everything) */
static void test_open_thread_access(void)
{
    PROCESS_INFORMATION pi;
    CHECK(start_child("child attach", CREATE_SUSPENDED, &pi) != NULL);
    if (!pi.hProcess) return;
    char name[64];
    snprintf(name, sizeof name, "dbgtest_ready_%lu", pi.dwProcessId);
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
    snprintf(name, sizeof name, "dbgtest_go_%lu", pi.dwProcessId);
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
    ResumeThread(pi.hThread);
    CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
    HANDLE q = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(q != NULL);
    CONTEXT c = { 0 }; c.ContextFlags = CONTEXT_CONTROL;
    SetLastError(0xdeadbeef);
    CHECK(SuspendThread(q) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    CHECK(!GetThreadContext(q, &c) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0xdeadbeef);
    CHECK(!TerminateThread(q, 9) && GetLastError() == ERROR_ACCESS_DENIED);
    HANDLE s = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, pi.dwThreadId);
    CHECK(s != NULL);
    CHECK(SuspendThread(s) == 0);
    CHECK(GetThreadContext(s, &c));
    CHECK(ResumeThread(s) == 1);
    /* rev-821: opens of a live thread of another process share one object (bug: each its own pidfd and monitor
     * entry kept until the thread ended: a polling tool ran out of fds); every open still sees the thread end */
    NTSTATUS (WINAPI *cmp)(HANDLE, HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCompareObjects");
    /* ObjectBasicInformation: ULONG Attributes, GrantedAccess, HandleCount, PointerCount, ... (56 bytes); w1's
     * PointerCount grows only when w2 opens the same object (NtCompareObjects alone cannot tell a missing export) */
    NTSTATUS (WINAPI *qobj)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    ULONG ob1[14] = { 0 }, ob2[14] = { 0 };
    HANDLE w1 = OpenThread(SYNCHRONIZE, FALSE, pi.dwThreadId);
    CHECK(qobj && w1 && qobj(w1, 0, ob1, sizeof ob1, NULL) == 0);
    HANDLE w2 = OpenThread(SYNCHRONIZE, FALSE, pi.dwThreadId);
    CHECK(w1 && w2 && w1 != w2);
    CHECK(qobj && w1 && qobj(w1, 0, ob2, sizeof ob2, NULL) == 0 && ob2[3] > ob1[3]);
    if (cmp && w1 && w2) CHECK(cmp(w1, w2) == 0);
    for (int i = 0; i < 2000; i++) {
        HANDLE x = OpenThread(SYNCHRONIZE, FALSE, pi.dwThreadId);
        if (!x) { CHECK(x != NULL); printf("open_thread_access: open %d failed (%lu)\n", i, GetLastError()); break; }
        CloseHandle(x);
    }
    CHECK(WaitForSingleObject(w1, 0) == WAIT_TIMEOUT);
    SetEvent(go);
    DWORD code = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 2);
    CHECK(WaitForSingleObject(w1, 5000) == WAIT_OBJECT_0 && WaitForSingleObject(w2, 5000) == WAIT_OBJECT_0);
    CloseHandle(w1); CloseHandle(w2);
    CloseHandle(q); CloseHandle(s); CloseHandle(ready); CloseHandle(go); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ kill on exit */

static void test_kill_on_exit(int kill)
{
    PROCESS_INFORMATION pi;
    CHECK(start_child(kill ? "mid 1" : "mid 0", 0, &pi) != NULL);
    if (!pi.hProcess) return;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
    DWORD pid = 0;
    CHECK(GetExitCodeProcess(pi.hProcess, &pid) && pid != 0);
    HANDLE c = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (kill) CHECK(!c || WaitForSingleObject(c, 2000) == WAIT_OBJECT_0);   /* ended with its debugger */
    else {
        CHECK(c != NULL);
        if (c) {
            CHECK(WaitForSingleObject(c, 100) == WAIT_TIMEOUT);   /* detached, it runs on */
            CHECK(WaitForSingleObject(c, 5000) == WAIT_OBJECT_0);
        }
    }
    if (c) CloseHandle(c);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ------------------------------------------------------------------ hardware breakpoints and single steps, no debugger */

static volatile LONG hw_hits, data_hits, tf_hits;
static volatile DWORD watched;
static void *hw_target;
static LONG CALLBACK hw_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return EXCEPTION_CONTINUE_SEARCH;
    if ((c->Dr6 & 1) && (void *)PC(*c) == hw_target) { hw_hits++; c->EFlags |= 0x10000; return EXCEPTION_CONTINUE_EXECUTION; }   /* RF: run it once */
    if (c->Dr6 & 2) { data_hits++; return EXCEPTION_CONTINUE_EXECUTION; }
    /* the trap flag with no breakpoint armed: Windows reports the debug registers 0 (no BS; oracle p7.exc.tf_single_step). x86, once they were
     * set: FFFE4FF0 (this very line on 26100, own-tests run5; FFFF4FF0 in p28_sweep277 q1440.hit.*: bit 16 is the processor's) */
    if (!(c->Dr7 & 0xFF)) {
        tf_hits++;
        CHECK(!(c->EFlags & 0x100) && (sizeof(void *) == 8 ? c->Dr6 == 0 : (c->Dr6 | 0x10000) == 0xFFFF4FF0u && c->Dr7 == 0x100));
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int __attribute__((noinline)) hw_fn(int x) { __asm__ volatile(""); return x + 1; }
static DWORD WINAPI dr_sleeper(void *ready)
{
    if (!ready) return 0;
    CONTEXT c = { 0 };
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)hw_fn; c.Dr1 = (ULONG_PTR)&watched;
    c.Dr7 = 1 | 4 | (1 << 20) | (3 << 22);
    SetThreadContext(GetCurrentThread(), &c);
    SetEvent(ready);
    Sleep(INFINITE);
    return 0;
}
static void test_hw_breakpoints(void)
{
    PVOID h = AddVectoredExceptionHandler(1, hw_veh);
    int (*volatile fn)(int) = hw_fn;
    hw_target = (void *)hw_fn;
    CONTEXT c = { 0 };
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    c.Dr0 = (ULONG_PTR)hw_fn;
    c.Dr1 = (ULONG_PTR)&watched;
    c.Dr7 = 1 | 4 | (1 << 20) | (3 << 22);   /* L0 (execute), L1 (write, 4 bytes) */
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    CONTEXT g = { 0 };
    g.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    CHECK(GetThreadContext(GetCurrentThread(), &g) && g.Dr0 == (ULONG_PTR)hw_fn &&
          g.Dr7 == (c.Dr7 | (sizeof(void *) == 8 ? 0x400 : 0)));   /* x64: bit 10 (recorded: D00405, p28_sweep277 own.armed_execute_F_write_A) */
    CHECK(fn(1) == 2 && fn(2) == 3);
    CHECK(hw_hits == 2);   /* bug: a 32-bit process asked perf_event for a 4-byte execute breakpoint (EINVAL): never hit */
    watched = 5;
    CHECK(data_hits == 1 && watched == 5);
    c.Dr7 = 0;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    CHECK(fn(3) == 4 && hw_hits == 2);
    watched = 6;
    CHECK(data_hits == 1);
    /* an unaligned data breakpoint covers its aligned unit, as the CPU masks the address (bug: never hit) */
    c.Dr1 = (ULONG_PTR)&watched + 2;
    c.Dr7 = 4 | (1 << 20) | (3 << 22);
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    watched = 7;
    CHECK(data_hits == 2 && watched == 7);
    c.Dr7 = 0;
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    /* Dr7 = 0 set while the thread is resumed: nothing is armed, so nothing shows (bug: x64 Dr7 400h, Dr6 FFFF0FF0) */
    CHECK(dbgtest(6, 0, NULL) == 1);
    /* x86, once the registers were set: Dr7 100h, Dr6 FFFF0FF0 (p28_sweep277 q1440.own.set_by_itself.nothing_0) */
    CHECK(GetThreadContext(GetCurrentThread(), &g) && g.Dr6 == (sizeof(void *) == 8 ? 0 : 0xFFFF0FF0u) && g.Dr7 == (sizeof(void *) == 8 ? 0 : 0x100));
    CHECK(SetThreadContext(GetCurrentThread(), &c));
    /* the trap flag: EXCEPTION_SINGLE_STEP after the next instruction, TF cleared */
#ifdef _WIN64
    __asm__ volatile("pushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tnop\n\tnop" ::: "memory", "cc");
#else
    __asm__ volatile("pushfl\n\torl $0x100, (%%esp)\n\tpopfl\n\tnop\n\tnop" ::: "memory", "cc");
#endif
    CHECK(tf_hits == 1);
    RemoveVectoredExceptionHandler(h);
    if (hw_hits != 2 || data_hits != 2 || tf_hits != 1) printf("hw %ld data %ld tf %ld\n", hw_hits, data_hits, tf_hits);
    /* the breakpoints of a terminated thread go with it (bug: their descriptors stayed) */
    if (dbgtest) {
        LONG_PTR fds0 = dbgtest(0, 0, NULL);
        for (int i = 0; i < 16; i++) {
            HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE t = CreateThread(NULL, 0, dr_sleeper, ready, 0, NULL);
            CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
            CHECK(TerminateThread(t, 1));
            WaitForSingleObject(t, 5000);
            CloseHandle(t); CloseHandle(ready);
        }
        CloseHandle(CreateThread(NULL, 0, dr_sleeper, NULL, 0, NULL));   /* (a thread start frees the ended ones) */
        Sleep(50);
        LONG_PTR fds1 = dbgtest(0, 0, NULL);
        CHECK(fds1 - fds0 < 8);
        if (fds1 - fds0 >= 8) printf("terminated threads with breakpoints: descriptors %ld -> %ld\n", (long)fds0, (long)fds1);
    }
}

/* ------------------------------------------------------------------ DbgUi* layer (topic 318) */
typedef struct { EXCEPTION_RECORD ExceptionRecord; ULONG FirstChance; } T_DBGKM_EXCEPTION;
typedef struct { ULONG SubSystemKey; PVOID StartAddress; } T_DBGKM_CREATE_THREAD;
typedef struct { ULONG SubSystemKey; HANDLE FileHandle; PVOID BaseOfImage; ULONG DebugInfoFileOffset, DebugInfoSize; T_DBGKM_CREATE_THREAD InitialThread; } T_DBGKM_CREATE_PROCESS;
typedef struct { NTSTATUS ExitStatus; } T_DBGKM_EXIT_THREAD, T_DBGKM_EXIT_PROCESS;
typedef struct { HANDLE FileHandle; PVOID BaseOfDll; ULONG DebugInfoFileOffset, DebugInfoSize; PVOID NamePointer; } T_DBGKM_LOAD_DLL;
typedef struct { PVOID BaseAddress; } T_DBGKM_UNLOAD_DLL;
typedef struct { HANDLE HandleToThread; T_DBGKM_CREATE_THREAD NewThread; } T_DBGUI_CREATE_THREAD;
typedef struct { HANDLE HandleToProcess, HandleToThread; T_DBGKM_CREATE_PROCESS NewProcess; } T_DBGUI_CREATE_PROCESS;
typedef struct {
    ULONG NewState;
    CLIENT_ID AppClientId;
    union {
        T_DBGKM_EXCEPTION Exception;
        T_DBGUI_CREATE_THREAD CreateThread;
        T_DBGUI_CREATE_PROCESS CreateProcessInfo;
        T_DBGKM_EXIT_THREAD ExitThread;
        T_DBGKM_EXIT_PROCESS ExitProcess;
        T_DBGKM_LOAD_DLL LoadDll;
        T_DBGKM_UNLOAD_DLL UnloadDll;
    } StateInfo;
} T_DBGUI_WAIT_STATE_CHANGE;

static volatile LONG user_bp_seen;
static void *volatile user_bp_addr;
static volatile DWORD user_bp_nparams;
static LONG CALLBACK user_bp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {
        user_bp_seen++;
        user_bp_addr = ep->ExceptionRecord->ExceptionAddress;
        user_bp_nparams = ep->ExceptionRecord->NumberParameters;
#ifdef _WIN64
        ep->ContextRecord->Rip += 1;
#else
        ep->ContextRecord->Eip += 1;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    DWORD pid;
    BOOL kill_on_exit;
    HANDLE attached_ev;
} dbg_exit_thr_ctx;

static DWORD WINAPI dbg_thread_exit_worker(void *p)
{
    dbg_exit_thr_ctx *c = (dbg_exit_thr_ctx *)p;
    if (!DebugActiveProcess(c->pid)) return 1;
    if (!c->kill_on_exit) DebugSetProcessKillOnExit(FALSE);
    SetEvent(c->attached_ev);
    /* Exit WITHOUT DebugActiveProcessStop or closing DbgSsReserved[1]: thread teardown must close it! */
    return 0;
}

typedef struct {
    HANDLE dbg;
    BOOLEAN alertable;
    LARGE_INTEGER *timeout;
    NTSTATUS status;
    T_DBGUI_WAIT_STATE_CHANGE st;
    HANDLE started_ev;
} nt_wait_ctx;

static DWORD WINAPI nt_wait_worker(void *p)
{
    nt_wait_ctx *c = (nt_wait_ctx *)p;
    NTSTATUS (WINAPI *pNtWait)(HANDLE, BOOLEAN, LARGE_INTEGER *, T_DBGUI_WAIT_STATE_CHANGE *) =
        (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWaitForDebugEvent");
    SetEvent(c->started_ev);
    c->status = pNtWait(c->dbg, c->alertable, c->timeout, &c->st);
    return 0;
}

static volatile LONG dbg_apc_ran;
static void CALLBACK dbg_wait_apc(ULONG_PTR arg)
{
    if (arg == 0x318) InterlockedIncrement(&dbg_apc_ran);
}

static void test_dbgui(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pConnect)(void) = (void *)GetProcAddress(nt, "DbgUiConnectToDbg");
    HANDLE (WINAPI *pGet)(void) = (void *)GetProcAddress(nt, "DbgUiGetThreadDebugObject");
    void (WINAPI *pSet)(HANDLE) = (void *)GetProcAddress(nt, "DbgUiSetThreadDebugObject");
    NTSTATUS (WINAPI *pAttach)(HANDLE) = (void *)GetProcAddress(nt, "DbgUiDebugActiveProcess");
    NTSTATUS (WINAPI *pStop)(HANDLE) = (void *)GetProcAddress(nt, "DbgUiStopDebugging");
    NTSTATUS (WINAPI *pWait)(T_DBGUI_WAIT_STATE_CHANGE *, LARGE_INTEGER *) = (void *)GetProcAddress(nt, "DbgUiWaitStateChange");
    NTSTATUS (WINAPI *pCont)(CLIENT_ID *, NTSTATUS) = (void *)GetProcAddress(nt, "DbgUiContinue");
    NTSTATUS (WINAPI *pConv)(const T_DBGUI_WAIT_STATE_CHANGE *, DEBUG_EVENT *) = (void *)GetProcAddress(nt, "DbgUiConvertStateChangeStructure");
    NTSTATUS (WINAPI *pConvEx)(const T_DBGUI_WAIT_STATE_CHANGE *, DEBUG_EVENT *) = (void *)GetProcAddress(nt, "DbgUiConvertStateChangeStructureEx");
    NTSTATUS (WINAPI *pBreak)(HANDLE) = (void *)GetProcAddress(nt, "DbgUiIssueRemoteBreakin");
    void (WINAPI *pUserBp)(void) = (void *)GetProcAddress(nt, "DbgUserBreakPoint");
    void (WINAPI *pDbgBp)(void) = (void *)GetProcAddress(nt, "DbgBreakPoint");
    NTSTATUS (WINAPI *pNtCreate)(HANDLE *, DWORD, void *, ULONG) = (void *)GetProcAddress(nt, "NtCreateDebugObject");
    NTSTATUS (WINAPI *pNtAttach)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtDebugActiveProcess");
    NTSTATUS (WINAPI *pNtRemove)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtRemoveProcessDebug");
    NTSTATUS (WINAPI *pNtWait)(HANDLE, BOOLEAN, LARGE_INTEGER *, T_DBGUI_WAIT_STATE_CHANGE *) = (void *)GetProcAddress(nt, "NtWaitForDebugEvent");
    NTSTATUS (WINAPI *pNtCont)(HANDLE, CLIENT_ID *, NTSTATUS) = (void *)GetProcAddress(nt, "NtDebugContinue");
    NTSTATUS (WINAPI *pNtAlert)(HANDLE, ULONG *) = (void *)GetProcAddress(nt, "NtAlertResumeThread");
    CHECK(pConnect && pGet && pSet && pAttach && pStop && pWait && pCont && pConv && pConvEx && pBreak && pUserBp && pDbgBp && pNtCreate && pNtAttach && pNtRemove && pNtWait && pNtCont && pNtAlert);
    if (!pConnect || !pGet || !pSet || !pAttach || !pStop || !pWait || !pCont || !pConv || !pConvEx || !pBreak || !pUserBp || !pDbgBp || !pNtCreate || !pNtAttach || !pNtRemove || !pNtWait || !pNtCont || !pNtAlert) return;

    /* Save existing debug object (previous tests already connected this thread), verify swap & connect */
    HANDLE saved = pGet();
    CHECK(saved != NULL);
    pSet(NULL);
    CHECK(pGet() == NULL);
    CHECK(pConnect() == 0);
    HANDLE h1 = pGet();
    CHECK(h1 != NULL && h1 != saved);
    CHECK(pConnect() == 0 && pGet() == h1);   /* idempotent */

    /* Immediate timeout on empty debug object */
    T_DBGUI_WAIT_STATE_CHANGE st;
    LARGE_INTEGER zero = { 0 };
    CHECK(pWait(&st, &zero) == (NTSTATUS)0x00000102 /* STATUS_TIMEOUT */);
    CHECK(pNtWait(h1, FALSE, &zero, &st) == (NTSTATUS)0x00000102);
    CHECK(pNtWait(h1, FALSE, &zero, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pNtWait(NULL, FALSE, &zero, &st) == (NTSTATUS)0xC0000008);

    /* DbgUiConvertStateChangeStructure vs Ex (ANSI & wide debug string, RIP, invalid state) */
    DEBUG_EVENT ev;
    memset(&st, 0, sizeof st);
    st.NewState = 6; /* DbgExceptionStateChange */
    st.AppClientId.UniqueProcess = (HANDLE)(ULONG_PTR)123;
    st.AppClientId.UniqueThread = (HANDLE)(ULONG_PTR)456;
    st.StateInfo.Exception.ExceptionRecord.ExceptionCode = 0x40010006u; /* DBG_PRINTEXCEPTION_C */
    st.StateInfo.Exception.ExceptionRecord.NumberParameters = 2;
    st.StateInfo.Exception.ExceptionRecord.ExceptionInformation[0] = 5;
    st.StateInfo.Exception.ExceptionRecord.ExceptionInformation[1] = 0x12340;
    CHECK(pConv(&st, &ev) == 0 && ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT && ev.dwProcessId == 123 && ev.dwThreadId == 456 &&
          ev.u.DebugString.fUnicode == 0 && ev.u.DebugString.nDebugStringLength == 5);
    st.StateInfo.Exception.ExceptionRecord.ExceptionCode = 0x4001000Au; /* DBG_PRINTEXCEPTION_WIDE_C */
    CHECK(pConv(&st, &ev) == 0 && ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT);
    CHECK(pConvEx(&st, &ev) == 0 && ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT && ev.u.DebugString.fUnicode == 1 && ev.u.DebugString.nDebugStringLength == 5);
    st.StateInfo.Exception.ExceptionRecord.ExceptionCode = 0x40010007u; /* DBG_RIPEXCEPTION */
    CHECK(pConv(&st, &ev) == 0 && ev.dwDebugEventCode == RIP_EVENT && ev.u.RipInfo.dwError == 5 && ev.u.RipInfo.dwType == 0x12340);
    st.NewState = 99;
    CHECK(pConv(&st, &ev) == (NTSTATUS)0xC0000001);
    CHECK(pConv(NULL, &ev) == (NTSTATUS)0xC0000005 && pConv(&st, NULL) == (NTSTATUS)0xC0000005);

    /* DbgUiIssueRemoteBreakin error handling + Topic 371 C13/A24 pseudo-handles & zero-syscall probes */
    HANDLE dummy_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(pBreak(NULL) == (NTSTATUS)0xC0000008);
    CHECK(pBreak(dummy_ev) == (NTSTATUS)0xC0000024);
    {
        const LONG_PTR proc_bad_pseudos[] = { -2, -4, -5, -6 };
        for (size_t i = 0; i < sizeof proc_bad_pseudos / sizeof proc_bad_pseudos[0]; i++) {
            CHECK(pBreak((HANDLE)proc_bad_pseudos[i]) == (NTSTATUS)0xC0000024);
            CHECK(pNtAttach((HANDLE)proc_bad_pseudos[i], h1) == (NTSTATUS)0xC0000024);
            CHECK(pNtRemove((HANDLE)proc_bad_pseudos[i], h1) == (NTSTATUS)0xC0000024);
        }
        const LONG_PTR all_pseudos[] = { -1, -2, -4, -5, -6 };
        for (size_t i = 0; i < sizeof all_pseudos / sizeof all_pseudos[0]; i++) {
            CHECK(pNtWait((HANDLE)all_pseudos[i], FALSE, &zero, &st) == (NTSTATUS)0xC0000024);
            CHECK(pNtAttach(GetCurrentProcess(), (HANDLE)all_pseudos[i]) == (NTSTATUS)0xC0000024);
            CHECK(pNtRemove(GetCurrentProcess(), (HANDLE)all_pseudos[i]) == (NTSTATUS)0xC0000024);
        }
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        DWORD oldp = 0;
        CHECK(ro && guard);
        if (ro && guard) {
            CHECK(pNtCreate((HANDLE *)ro, 0x001F000Fu, NULL, 1) == (NTSTATUS)0xC0000005);
            CHECK(pNtCreate((HANDLE *)guard, 0x001F000Fu, NULL, 1) == (NTSTATUS)0x80000001);
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtWait(h1, FALSE, &zero, (T_DBGUI_WAIT_STATE_CHANGE *)ro) == (NTSTATUS)0xC0000005);
            CHECK(pNtWait(h1, FALSE, &zero, (T_DBGUI_WAIT_STATE_CHANGE *)guard) == (NTSTATUS)0x80000001);
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtWait(h1, FALSE, (LARGE_INTEGER *)guard, &st) == (NTSTATUS)0x80000001);
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            VirtualFree(ro, 0, MEM_RELEASE);
            VirtualFree(guard, 0, MEM_RELEASE);
        }
    }
    CloseHandle(dummy_ev);

    /* DbgUserBreakPoint & DbgBreakPoint execute real int3; ret with ExceptionAddress == fn and Rip/Eip += 1 resume */
    user_bp_seen = 0; user_bp_addr = NULL; user_bp_nparams = 0;
    PVOID vh = AddVectoredExceptionHandler(1, user_bp_veh);
    pUserBp();
    CHECK(user_bp_seen == 1 && user_bp_addr == (void *)pUserBp && user_bp_nparams == 1);
    user_bp_addr = NULL; user_bp_nparams = 0;
    pDbgBp();
    CHECK(user_bp_seen == 2 && user_bp_addr == (void *)pDbgBp && user_bp_nparams == 1);
    RemoveVectoredExceptionHandler(vh);

    /* H5: NtWaitForDebugEvent access rights, huge timeouts + close wakeup, alertable APC & Alert, dynamic attach */
    {
        HANDLE hno_read = NULL;
        CHECK(pNtCreate(&hno_read, 0x0002 /* DEBUG_PROCESS_ASSIGN only */, NULL, 1) == 0 && hno_read);
        if (hno_read) {
            CHECK(pNtWait(hno_read, FALSE, &zero, &st) == (NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
            CloseHandle(hno_read);
        }

        /* Huge relative timeout (INT64_MIN) must not wrap to immediate timeout or -1; closing wakes STATUS_DEBUGGER_INACTIVE */
        HANDLE hw = NULL;
        CHECK(pNtCreate(&hw, 0x001F000Fu, NULL, 1) == 0 && hw);
        if (hw) {
            LARGE_INTEGER huge_rel;
            huge_rel.QuadPart = (LONGLONG)0x8000000000000000ULL; /* INT64_MIN */
            nt_wait_ctx wc = { hw, FALSE, &huge_rel, -1, { 0 }, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, nt_wait_worker, &wc, 0, NULL);
            CHECK(WaitForSingleObject(wc.started_ev, 5000) == WAIT_OBJECT_0);
            Sleep(60);
            CHECK(WaitForSingleObject(th, 0) == WAIT_TIMEOUT); /* did not prematurely time out */
            CloseHandle(hw);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CHECK(wc.status == (NTSTATUS)0xC0000354 /* STATUS_DEBUGGER_INACTIVE */);
            CloseHandle(th); CloseHandle(wc.started_ev);
        }

        /* Huge positive absolute timeout (INT64_MAX) + alertable QueueUserAPC -> STATUS_USER_APC */
        hw = NULL;
        CHECK(pNtCreate(&hw, 0x001F000Fu, NULL, 1) == 0 && hw);
        if (hw) {
            LARGE_INTEGER huge_abs;
            huge_abs.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
            dbg_apc_ran = 0;
            nt_wait_ctx wc = { hw, TRUE, &huge_abs, -1, { 0 }, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, nt_wait_worker, &wc, 0, NULL);
            CHECK(WaitForSingleObject(wc.started_ev, 5000) == WAIT_OBJECT_0);
            Sleep(60);
            CHECK(WaitForSingleObject(th, 0) == WAIT_TIMEOUT);
            CHECK(QueueUserAPC(dbg_wait_apc, th, 0x318) != 0);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CHECK(wc.status == (NTSTATUS)0x000000C0 /* STATUS_USER_APC */ && dbg_apc_ran == 1);
            CloseHandle(th); CloseHandle(wc.started_ev);

            /* alertable NtAlertResumeThread -> STATUS_ALERTED */
            nt_wait_ctx wc2 = { hw, TRUE, NULL, -1, { 0 }, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th2 = CreateThread(NULL, 0, nt_wait_worker, &wc2, 0, NULL);
            CHECK(WaitForSingleObject(wc2.started_ev, 5000) == WAIT_OBJECT_0);
            Sleep(60);
            CHECK(pNtAlert(th2, NULL) == 0);
            CHECK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0);
            CHECK(wc2.status == (NTSTATUS)0x00000101 /* STATUS_ALERTED */);
            CloseHandle(th2); CloseHandle(wc2.started_ev);
            CloseHandle(hw);
        }

        /* Dynamic attach wakeup on initially-empty debug object */
        hw = NULL;
        CHECK(pNtCreate(&hw, 0x001F000Fu, NULL, 0) == 0 && hw);
        PROCESS_INFORMATION dpi = { 0 };
        CHECK(hw && start_child("child attach", CREATE_SUSPENDED, &dpi) != NULL);
        if (hw && dpi.hProcess) {
            char name[64];
            snprintf(name, sizeof name, "dbgtest_ready_%lu", dpi.dwProcessId);
            HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
            snprintf(name, sizeof name, "dbgtest_go_%lu", dpi.dwProcessId);
            HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
            ResumeThread(dpi.hThread);
            CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);

            nt_wait_ctx wc = { hw, FALSE, NULL, -1, { 0 }, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, nt_wait_worker, &wc, 0, NULL);
            CHECK(WaitForSingleObject(wc.started_ev, 5000) == WAIT_OBJECT_0);
            Sleep(60);
            CHECK(pNtAttach(dpi.hProcess, hw) == 0);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
            CHECK(wc.status == 0 && wc.st.NewState == 3 /* DbgCreateProcessStateChange */);
            if (wc.status == 0) {
                if (wc.st.StateInfo.CreateProcessInfo.NewProcess.FileHandle)
                    CloseHandle(wc.st.StateInfo.CreateProcessInfo.NewProcess.FileHandle);
                CHECK(pNtCont(hw, &wc.st.AppClientId, DBG_CONTINUE) == 0);
            }
            CloseHandle(th); CloseHandle(wc.started_ev);
            CHECK(pNtRemove(dpi.hProcess, hw) == 0);
            SetEvent(go);
            WaitForSingleObject(dpi.hProcess, 10000);
            CloseHandle(ready); CloseHandle(go); CloseHandle(dpi.hProcess); CloseHandle(dpi.hThread);
        }
        if (hw) CloseHandle(hw);
    }

    /* H1: Debugger thread exit closes TEB::DbgSsReserved[1], honoring DebugSetProcessKillOnExit(TRUE/FALSE) */
    for (int kill_mode = 1; kill_mode >= 0; kill_mode--) {
        PROCESS_INFORMATION kpi = { 0 };
        CHECK(start_child("child attach", CREATE_SUSPENDED, &kpi) != NULL);
        if (!kpi.hProcess) continue;
        char name[64];
        snprintf(name, sizeof name, "dbgtest_ready_%lu", kpi.dwProcessId);
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
        snprintf(name, sizeof name, "dbgtest_go_%lu", kpi.dwProcessId);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
        ResumeThread(kpi.hThread);
        CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);

        dbg_exit_thr_ctx dc = { kpi.dwProcessId, kill_mode != 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE dth = CreateThread(NULL, 0, dbg_thread_exit_worker, &dc, 0, NULL);
        CHECK(WaitForSingleObject(dc.attached_ev, 10000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(dth, 10000) == WAIT_OBJECT_0);
        CloseHandle(dth); CloseHandle(dc.attached_ev);

        if (kill_mode) {
            DWORD ec = 0;
            CHECK(WaitForSingleObject(kpi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(kpi.hProcess, &ec) && ec == 0xC0000354u);
        } else {
            Sleep(60);
            SetEvent(go);
            DWORD ec = 0;
            CHECK(WaitForSingleObject(kpi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(kpi.hProcess, &ec) && (ec == 2 || ec == 3));
        }
        CloseHandle(ready); CloseHandle(go); CloseHandle(kpi.hProcess); CloseHandle(kpi.hThread);
    }

    /* M2: Live OutputDebugStringW via DbgUiWaitStateChange -> DBG_PRINTEXCEPTION_WIDE_C (4 params) + Conv vs ConvEx */
    {
        PROCESS_INFORMATION wpi = { 0 };
        CHECK(start_child("child wideout", DEBUG_ONLY_THIS_PROCESS, &wpi) != NULL);
        if (wpi.hProcess) {
            BOOL saw_wide = FALSE, saw_exit = FALSE;
            LARGE_INTEGER rel;
            rel.QuadPart = -100000000LL;
            for (int n = 0; n < 400 && !saw_exit; n++) {
                NTSTATUS wst = pWait(&st, &rel);
                CHECK(wst == 0);
                if (wst != 0) break;
                if (st.NewState == 6 && st.StateInfo.Exception.ExceptionRecord.ExceptionCode == 0x4001000Au) {
                    saw_wide = TRUE;
                    CHECK(st.StateInfo.Exception.ExceptionRecord.NumberParameters == 4);
                    DEBUG_EVENT ev_ansi = { 0 }, ev_wide = { 0 };
                    CHECK(pConv(&st, &ev_ansi) == 0 && ev_ansi.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT && ev_ansi.u.DebugString.fUnicode == 0);
                    CHECK(pConvEx(&st, &ev_wide) == 0 && ev_wide.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT && ev_wide.u.DebugString.fUnicode == 1);
                    char abuf[64] = { 0 }; WCHAR wbuf[64] = { 0 }; SIZE_T got = 0;
                    if (ev_ansi.u.DebugString.nDebugStringLength < sizeof abuf)
                        ReadProcessMemory(wpi.hProcess, ev_ansi.u.DebugString.lpDebugStringData, abuf, ev_ansi.u.DebugString.nDebugStringLength, &got);
                    if (ev_wide.u.DebugString.nDebugStringLength * 2 < sizeof wbuf)
                        ReadProcessMemory(wpi.hProcess, ev_wide.u.DebugString.lpDebugStringData, wbuf, ev_wide.u.DebugString.nDebugStringLength * 2, &got);
                    CHECK(!strcmp(abuf, "wide_318_msg"));
                    CHECK(!wcscmp(wbuf, L"wide_318_msg"));
                } else {
                    CHECK(pConv(&st, &ev) == 0);
                    if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                    if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                    if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) saw_exit = TRUE;
                }
                CHECK(pCont(&st.AppClientId, DBG_CONTINUE) == 0);
            }
            CHECK(saw_wide && saw_exit);
            WaitForSingleObject(wpi.hProcess, 10000);
            CloseHandle(wpi.hProcess); CloseHandle(wpi.hThread);
        }
    }

    /* Live attach/wait/convert/continue/stop against a spawned child using DbgUi* */
    PROCESS_INFORMATION pi;
    CHECK(start_child("child attach", CREATE_SUSPENDED, &pi) != NULL);
    if (pi.hProcess) {
        char name[64];
        snprintf(name, sizeof name, "dbgtest_ready_%lu", pi.dwProcessId);
        HANDLE ready = CreateEventA(NULL, TRUE, FALSE, name);
        snprintf(name, sizeof name, "dbgtest_go_%lu", pi.dwProcessId);
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, name);
        ResumeThread(pi.hThread);
        CHECK(WaitForSingleObject(ready, 10000) == WAIT_OBJECT_0);
        HANDLE qonly = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
        CHECK(qonly && pBreak(qonly) == (NTSTATUS)0xC0000022);
        if (qonly) CloseHandle(qonly);

        CHECK(pAttach(pi.hProcess) == 0);
        BOOL cp = FALSE, dll = FALSE, bp = FALSE;
        LARGE_INTEGER rel;
        rel.QuadPart = -100000000LL; /* 10 s */
        for (int n = 0; n < 400 && !bp; n++) {
            NTSTATUS wst = pWait(&st, &rel);
            CHECK(wst == 0);
            if (wst != 0) break;
            CHECK(pConv(&st, &ev) == 0);
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
                cp = TRUE;
                CHECK(ev.dwProcessId == pi.dwProcessId);
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
                dll = TRUE;
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            } else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                bp = TRUE;
            }
            CHECK(pCont(&st.AppClientId, DBG_CONTINUE) == 0);
        }
        CHECK(cp && dll && bp);
        CHECK(pStop(pi.hProcess) == 0);
        CHECK(pStop(pi.hProcess) == (NTSTATUS)0xC0000353 /* STATUS_PORT_NOT_SET */);
        SetEvent(go);
        DWORD code = 0;
        /* child_attach returns seen | (!IsDebuggerPresent() ? 2 : 0); without a Sleep before pStop,
         * seen may be 0 or 1 depending on whether the 5ms poll fired before detach, while bit 1 must be set */
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && (code == 2 || code == 3));
        CloseHandle(ready); CloseHandle(go); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }

    CloseHandle(h1);
    pSet(saved);
}

static void kill_on_exit(void) { test_kill_on_exit(1); }
static void keep_on_exit(void) { test_kill_on_exit(0); }
int main(int argc, char **argv)
{
    GetModuleFileNameA(NULL, self_path, sizeof self_path);
    pNtQueryInformationProcess = (nqip_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    dbgtest = (dbgtest_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaDebugTest");
    if (argc >= 3 && !strcmp(argv[1], "child")) {
        if (!strcmp(argv[2], "basic")) return child_basic();
        if (!strcmp(argv[2], "attach")) return child_attach();
        if (!strcmp(argv[2], "sleep")) return child_sleep();
        if (!strcmp(argv[2], "raisestep")) return child_raisestep(argc >= 4 ? atoi(argv[3]) : 0);
        if (!strcmp(argv[2], "reattach") && argc >= 5) return child_reattach(atoi(argv[3]), argv[4]);
        if (!strcmp(argv[2], "wideout")) return child_wideout();
        if (!strcmp(argv[2], "holdlock")) return child_holdlock();
        if (!strcmp(argv[2], "hostile") && argc >= 5) return child_hostile((DWORD)atoi(argv[3]), argv[4]);
        if (!strcmp(argv[2], "lowattach") && argc >= 4) return child_lowattach((DWORD)atoi(argv[3]));
        if (!strcmp(argv[2], "drqueue")) return child_drqueue();
        if (!strcmp(argv[2], "breakfail")) return child_breakfail();
        if (!strcmp(argv[2], "replylater")) return child_replylater();
        if (!strcmp(argv[2], "freeze")) return child_freeze();
        if (!strcmp(argv[2], "waitstep")) return child_waitstep();
        return 99;
    }
    if (argc >= 3 && !strcmp(argv[1], "mid")) return mid(atoi(argv[2]));
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct part side[] = { PART(test_attach), PART(kill_on_exit), PART(keep_on_exit),
                                        PART(test_attach_loader_lock), PART(test_hostile), PART(test_low_attach),
                                        PART(test_breakin_fails), PART(test_reply_later_suspended), PART(test_freeze),
                                        PART(test_wait_single_step), PART(test_reattach) };
    if (!parts(side, 11, &fails)) { if (!fails) printf("DEBUGAPI OK\n"); return fails; }
    test_not_debugged();
    test_dbgprint();
    test_hw_breakpoints();
    test_created();
    test_dr_set_before_event();
    test_open_thread_access();
    test_dbgui();
    if (find_other()) {
        test_cross();
#ifdef _WIN64
        test_cross_raised_step();
#endif
    } else printf("(no %s debugapi.exe beside this one: cross-architecture skipped)\n", sizeof(void *) == 8 ? "32-bit" : "64-bit");
    CHECK(!IsDebuggerPresent());
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("DEBUGAPI OK\n");
    return 0;
}
