/* What a debugged program and its debugger see (Windows 11 10.0.26100; the lines name tests/conformance/wine/dlls/ntdll/tests/exception.c,
 * which pass there on i386, windows-26100-i386.tsv).
 *   self      GetThreadContext(CONTEXT_XSTATE) of the calling thread after vzeroupper: AVX not in use (11786);
 *             i386: XMM0-7 are as before over NtSuspendThread of the calling thread (10866)
 *   apc       i386: a user APC goes through ntdll!KiUserApcDispatcher: a hook there sees function, arguments, the alertable
 *             flag and the CONTEXT, and can take the flag away (2322-2404)
 *   debug     a debugger and its child: closing NULL and -3 raises nothing, a bad handle does (13154-13161, sweep335); DBG_RIPEXCEPTION is
 *             a RIP_EVENT (13136, 13138); a refused output string is raised twice (13128, 13134) and arrives twice (sweep308);
 *             the upper halves of YMM read and set from outside (10127-10134)
 *             a child that has not started: debug registers and AVX in one context, the debug registers are set (CAR-1)
 *   debug X   the same with X, this program of the other architecture, as the child: the upper halves of a 32-bit thread */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN64
#define ARCH 0x100000u
#define SP(c) (c)->Rsp
#else
#define ARCH 0x10000u
#define SP(c) (c)->Esp
#endif
#define XSTATE (ARCH | 0x40u)
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { unsigned long long v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#llx, want %#llx\n", __LINE__, #v, v_, w_); fails++; } } while (0)

static BOOL (WINAPI *pInit)(void *, DWORD, CONTEXT **, DWORD *);
static void *(WINAPI *pLocate)(CONTEXT *, DWORD, DWORD *);
static BOOL (WINAPI *pGetMask)(CONTEXT *, DWORD64 *);
static BOOL (WINAPI *pSetMask)(CONTEXT *, DWORD64);
static LONG (WINAPI *pNtClose)(HANDLE);
static LONG (WINAPI *pNtSetContextThread)(HANDLE, CONTEXT *);
static LONG (WINAPI *pNtQueueApcThread)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
static BOOL avx;
static void lookup(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll"), n = GetModuleHandleA("ntdll.dll");
    pInit = (void *)GetProcAddress(k, "InitializeContext"); pLocate = (void *)GetProcAddress(k, "LocateXStateFeature");
    pGetMask = (void *)GetProcAddress(k, "GetXStateFeaturesMask"); pSetMask = (void *)GetProcAddress(k, "SetXStateFeaturesMask");
    pNtClose = (void *)GetProcAddress(n, "NtClose"); pNtSetContextThread = (void *)GetProcAddress(n, "NtSetContextThread"); pNtQueueApcThread = (void *)GetProcAddress(n, "NtQueueApcThread");
    DWORD64 (WINAPI *enabled)(void) = (void *)GetProcAddress(k, "GetEnabledXStateFeatures");
    avx = enabled && (enabled() & 4);
}
static CONTEXT *context(void *buf, DWORD size, DWORD flags)
{
    CONTEXT *c = NULL;
    memset(buf, 0xCC, size);
    CHECK(pInit(buf, flags, &c, &size));
    pSetMask(c, 4);
    return c;
}

/* ---- self */
static __attribute__((noinline)) void dirty(void) { volatile BYTE b[16384]; for (unsigned i = 0; i < sizeof b; i++) b[i] = 0xA5; }
static void test_self(void)
{
    static BYTE buf[8192];
    CONTEXT *c = context(buf, sizeof buf, ARCH | 0x47u);
    DWORD64 mask = ~0ull;
    dirty();
    __asm__ volatile("vzeroupper" : : : "memory");
    CHECK(GetThreadContext(GetCurrentThread(), c));
    CHECK(pGetMask(c, &mask));
    CHECKX(mask & 4, 0);
}

#ifndef _WIN64
/* a thread's first suspension, by itself: its XMM registers are as before the call */
static BYTE xmm_in[128], xmm_out[128];
static DWORD WINAPI suspends_itself(void *fn)
{
    __asm__ volatile("movups (%0), %%xmm0\n movups 16(%0), %%xmm1\n movups 32(%0), %%xmm2\n movups 48(%0), %%xmm3\n"
                     "movups 64(%0), %%xmm4\n movups 80(%0), %%xmm5\n movups 96(%0), %%xmm6\n movups 112(%0), %%xmm7\n"
                     "pushl $0\n pushl $-2\n call *%2\n"
                     "movups %%xmm0, (%1)\n movups %%xmm1, 16(%1)\n movups %%xmm2, 32(%1)\n movups %%xmm3, 48(%1)\n"
                     "movups %%xmm4, 64(%1)\n movups %%xmm5, 80(%1)\n movups %%xmm6, 96(%1)\n movups %%xmm7, 112(%1)"
                     : : "S"(xmm_in), "D"(xmm_out), "b"(fn) : "eax", "ecx", "edx", "cc", "memory");
    return 0;
}
static void test_xmm(void)
{
    for (int i = 0; i < 128; i++) xmm_in[i] = (BYTE)(i + 1);
    HANDLE t = CreateThread(NULL, 0, suspends_itself, (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSuspendThread"), 0, NULL);
    for (int i = 0; i < 5000 && !ResumeThread(t); i++) Sleep(1);
    CHECKX(WaitForSingleObject(t, 5000), WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(!memcmp(xmm_in, xmm_out, sizeof xmm_in));
}

/* ---- apc */
static BYTE *kuad, saved[7], patch[7] = { 0xB8, 0, 0, 0, 0, 0xFF, 0xE0 };   /* mov eax, hook; jmp eax */
static int apcs, hooks, stop_at = -1, seen_flags_ok; static ULONG_PTR last_arg; static DWORD esp_above;
static void WINAPI apc_fn(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c) { CHECKX(b, 0x5678); CHECKX(c, 0xDEADBEEF); last_arg = a; apcs++; }
static void WINAPI apc_one(ULONG_PTR a) { last_arg = a; apcs++; }
static void *want_fn;
void *__cdecl hook_c(ULONG *at)
{
    CONTEXT *c = (CONTEXT *)(at + 5);
    LONG *ex = (LONG *)(c + 1);
    CHECKX(at[0], want_fn);
    if (want_fn == (void *)apc_fn) { CHECKX(at[2], 0x5678); CHECKX(at[3], 0xDEADBEEF); }
    CHECKX(at[4], 1);                                        /* alertable */
    CHECKX(ex[0], -(LONG)sizeof *c); CHECK((ULONG)ex[1] >= sizeof *c + 24);   /* CONTEXT_EX: All, Legacy */
    CHECKX(ex[2], -(LONG)sizeof *c); CHECKX(ex[3], sizeof *c);
    seen_flags_ok = (c->ContextFlags & (ARCH | 7)) == (ARCH | 7);
    esp_above = c->Esp > (DWORD)(ex + 6);
    if (hooks++ == stop_at) at[4] = 0;
    return kuad;
}
void hook(void);
/* the bytes go back, then the export goes on with the stack as it came */
void __cdecl unpatch(void) { memcpy(kuad, saved, sizeof saved); }
__asm__(".text\n.globl _hook\n_hook:\n movl %esp, %eax\n pushl %eax\n call _hook_c\n addl $4, %esp\n pushl %eax\n call _unpatch\n popl %eax\n jmp *%eax\n");
static void set_hook(void *fn) { want_fn = fn; memcpy(kuad, patch, sizeof patch); }
static void test_apc(void)
{
    DWORD old;
    void *h = (void *)hook;
    kuad = (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "KiUserApcDispatcher");
    CHECK(VirtualProtect(kuad, sizeof saved, PAGE_EXECUTE_READWRITE, &old));
    memcpy(saved, kuad, sizeof saved); memcpy(patch + 1, &h, sizeof h);
    /* unhooked: in order, all of them */
    for (int i = 1; i <= 3; i++) CHECK(QueueUserAPC(apc_one, GetCurrentThread(), i));
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(apcs, 3); CHECKX(last_arg, 3);
    /* hooked: three arguments, then one */
    apcs = 0; set_hook((void *)apc_fn);
    CHECKX(pNtQueueApcThread(GetCurrentThread(), (void *)apc_fn, 0x1234, 0x5678, 0xDEADBEEF), 0);
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(hooks, 1); CHECKX(apcs, 1); CHECKX(last_arg, 0x1234); CHECK(seen_flags_ok); CHECK(esp_above);
    memcpy(kuad, saved, sizeof saved);
    set_hook((void *)apc_one);
    CHECK(QueueUserAPC(apc_one, GetCurrentThread(), 0x77));
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(hooks, 2); CHECKX(apcs, 2); CHECKX(last_arg, 0x77);
    memcpy(kuad, saved, sizeof saved);
    /* the flag taken away: the next one waits for the next alertable wait */
    apcs = 0; stop_at = 2; set_hook((void *)apc_one);
    CHECK(QueueUserAPC(apc_one, GetCurrentThread(), 1) && QueueUserAPC(apc_one, GetCurrentThread(), 2));
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(hooks, 3); CHECKX(apcs, 1);
    CHECKX(SleepEx(0, TRUE), WAIT_IO_COMPLETION);
    CHECKX(apcs, 2); CHECKX(last_arg, 2);
    CHECKX(SleepEx(0, TRUE), 0);
    memcpy(kuad, saved, sizeof saved);
    VirtualProtect(kuad, sizeof saved, old, &old);
}
#endif

/* ---- the child */
static LONG n_ansi, n_wide, n_rip, n_close;
static LONG CALLBACK count(EXCEPTION_POINTERS *ep)
{
    EXCEPTION_RECORD *r = ep->ExceptionRecord;
    switch (r->ExceptionCode) {
    case 0x40010006: n_ansi++; CHECKX(r->NumberParameters, 2); if (r->NumberParameters < 2) return EXCEPTION_CONTINUE_EXECUTION; CHECKX(r->ExceptionInformation[0], 8); CHECK(!strcmp((char *)r->ExceptionInformation[1], "refused")); return EXCEPTION_CONTINUE_SEARCH;
    case 0x4001000A: n_wide++; return EXCEPTION_CONTINUE_SEARCH;
    case 0x40010007: n_rip++; CHECKX(r->NumberParameters, 2); CHECKX(r->ExceptionInformation[1], 0x55667788); return EXCEPTION_CONTINUE_EXECUTION;
    case 0xC0000008: n_close++; CHECKX(r->NumberParameters, 0); return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void closes(LONG_PTR h, int want)
{
    const BOOL ok = h == -3;   /* sweep335 close.* */
    n_close = 0; SetLastError(0); CHECKX(CloseHandle((HANDLE)h), ok); CHECKX(GetLastError(), ok ? 0 : ERROR_INVALID_HANDLE); CHECKX(n_close, want);
    n_close = 0; CHECKX((DWORD)pNtClose((HANDLE)h), ok ? 0 : 0xC0000008); CHECKX(n_close, want);
}
static __attribute__((noinline)) void ymm_stop(BYTE *data) { __asm__ volatile("vmovups (%0), %%ymm0\n int3\n vmovups %%ymm0, (%0)\n vzeroupper" : : "r"(data) : "memory"); }
static int child(void)
{
    AddVectoredExceptionHandler(1, count);
    closes(0, 0); closes(-3, 0); closes((LONG_PTR)(LONG)0xDEADBEEF, 1); closes(~(LONG_PTR)6, 1);
    ULONG_PTR rip[2] = { 0x11223344, 0x55667788 };
    RaiseException(0x40010007, 0, 2, rip); CHECKX(n_rip, 1);        /* refused */
    rip[0]++; RaiseException(0x40010007, 0, 2, rip); CHECKX(n_rip, 1);   /* taken */
    RaiseException(0x40010007, 0, 0, NULL); CHECKX(n_rip, 1);       /* too few parameters, taken (sweep335 ods.debugger_continues.*) */
    RaiseException(0x40010006, 0, 0, NULL); RaiseException(0x4001000A, 0, 0, NULL); RaiseException(0x4001000A, 0, 2, rip);
    CHECKX(n_ansi, 0); CHECKX(n_wide, 0);
    SetLastError(77);
    OutputDebugStringA("taken"); CHECKX(n_ansi, 0);
    OutputDebugStringA("refused"); CHECKX(n_ansi, 2); CHECKX(n_wide, 0);
    OutputDebugStringA("taken"); CHECKX(n_ansi, 2);
    n_ansi = 0; OutputDebugStringW(L"refused"); CHECKX(n_ansi, 2); CHECK(n_wide <= 1);
    CHECKX(GetLastError(), 77);
    if (avx) for (int round = 0; round < 2; round++) {   /* (the debugger uses its two handles in turn) */
        BYTE data[32];
        for (int i = 0; i < 32; i++) data[i] = (BYTE)(i + 1);
        ymm_stop(data);
        for (int i = 0; i < 32; i++) if (data[i] != (i < 16 ? 0x28 : 0x48)) { printf("FAIL line %d: round %d byte %d = %#x\n", __LINE__, round, i, data[i]); fails++; break; }
    }
    return 100 + fails;
}

/* ---- the debugger */
static void ymm_event(HANDLE t)
{
    static BYTE buf[8192];
    CONTEXT *c = context(buf, sizeof buf, ARCH | 0x4Fu | (sizeof(void *) == 4 ? 0x20u : 0));
    DWORD64 mask = 0; DWORD len = 0;
    BYTE want[16];
    CHECK(GetThreadContext(t, c));
    CHECK(pGetMask(c, &mask)); CHECKX(mask & 4, 4);
    BYTE *y = pLocate(c, 2, &len), *x = pLocate(c, 1, NULL);
    for (int i = 0; i < 16; i++) want[i] = (BYTE)(i + 17);
    CHECK(y && len >= 128 && !memcmp(y, want, 16));
    for (int i = 0; i < 16; i++) want[i] = (BYTE)(i + 1);
    CHECK(x && !memcmp(x, want, 16));
    if (!x || !y) return;
    memset(x, 0x28, 16); memset(y, 0x48, 16);
    pSetMask(c, 7);
    CHECK(SetThreadContext(t, c));
}
static void not_started(char *cmd)
{
    static BYTE buf[8192];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = {0};
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    for (int nt = 0; nt < 2; nt++) {
        CONTEXT *c = context(buf, sizeof buf, ARCH | 0x50u), got = { .ContextFlags = ARCH | 0x10u };
        const DWORD at = 0x410000 + 16 * nt;
        c->Dr0 = at; c->Dr1 = c->Dr2 = c->Dr3 = c->Dr6 = 0; c->Dr7 = 1;
        if (nt) CHECKX((DWORD)pNtSetContextThread(pi.hThread, c), 0); else CHECK(SetThreadContext(pi.hThread, c));
        CHECK(GetThreadContext(pi.hThread, &got)); CHECKX(got.Dr0, at); CHECKX(got.Dr7 & 0xFF, 1);
    }
    TerminateProcess(pi.hProcess, 0); CHECKX(WaitForSingleObject(pi.hProcess, 5000), WAIT_OBJECT_0);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}
static void debug(const char *exe)
{
    char cmd[MAX_PATH + 16];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = {0};
    int bps = 0, rips = 0, empties = 0, ansi = 0, takens = 0, ymms = 0; DWORD code = 0;
    const BOOL other = exe[0] != 0;
    if (!other) GetModuleFileNameA(NULL, cmd + 1, MAX_PATH); else lstrcpynA(cmd + 1, exe, MAX_PATH);
    cmd[0] = '"'; strcat(cmd, "\" child");
    if (avx) not_started(cmd);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi));
    if (!pi.hProcess) return;
    for (BOOL on = TRUE; on; ) {
        DEBUG_EVENT e; DWORD how = DBG_CONTINUE;
        if (!WaitForDebugEvent(&e, 20000)) { CHECK(!"an event"); TerminateProcess(pi.hProcess, 1); break; }
        const EXCEPTION_RECORD *r = &e.u.Exception.ExceptionRecord;
        if (e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            const DWORD x = r->ExceptionCode;
            how = DBG_EXCEPTION_NOT_HANDLED;
            CHECK(x != 0x40010007);
            if (x == 0x80000003 || x == 0x4000001F) {
                how = DBG_CONTINUE;
                if (bps++ > (sizeof(void *) == 8 && other)) {   /* (a 32-bit child of a 64-bit debugger has two at its start) */
                    HANDLE t = ymms++ ? OpenThread(THREAD_ALL_ACCESS, FALSE, e.dwThreadId) : pi.hThread;
                    ymm_event(t);
                    if (t != pi.hThread) CloseHandle(t);
                }
            }
        } else if (e.dwDebugEventCode == RIP_EVENT) {
            CHECKX(e.u.RipInfo.dwType, rips < 2 ? 0x55667788 : 0); CHECKX(e.u.RipInfo.dwError, rips < 2 ? 0x11223344 + rips : 0);
            how = rips++ ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
        } else if (e.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            char s[32] = "";
            if (!e.u.DebugString.nDebugStringLength) empties++;
            ReadProcessMemory(pi.hProcess, e.u.DebugString.lpDebugStringData, s, min(e.u.DebugString.nDebugStringLength, 31), NULL);
            if (!strcmp(s, "refused")) { how = DBG_EXCEPTION_NOT_HANDLED; ansi++; CHECKX(e.u.DebugString.nDebugStringLength, 8); }
            else if (!strcmp(s, "taken")) CHECKX(ansi, takens++ ? 2 : 0);   /* a refused one came twice (sweep308) */
        } else if (e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { code = e.u.ExitProcess.dwExitCode; on = FALSE; }
        else if (e.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && e.u.CreateProcessInfo.hFile) CloseHandle(e.u.CreateProcessInfo.hFile);
        else if (e.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, how);
    }
    CHECKX(rips, 3); CHECKX(empties, 3);
    CHECKX(takens, 2); CHECK(ansi >= 4);   /* (how often OutputDebugStringW arrives is not recorded) */
    if (avx) CHECKX(ymms, 2);
    CHECKX(code, 100);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    lookup();
    if (!strcmp(m, "child")) return child();
    if ((!*m || !strcmp(m, "self")) && avx) test_self();
#ifndef _WIN64
    if (!*m || !strcmp(m, "self")) test_xmm();
    if (!*m || !strcmp(m, "apc")) test_apc();
#endif
    if (!*m || !strcmp(m, "debug")) debug(argc > 2 ? argv[2] : "");
    printf(fails ? "DEBUG ANSWERS 1440: %d failed\n" : "DEBUG_ANSWERS_1440 OK\n", fails);
    return fails != 0;
}
