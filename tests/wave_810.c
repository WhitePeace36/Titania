/*
 * Wave 810 regression test:
 *   1. Cross-process DuplicateHandle of TT_OBJ_THREAD (OpenThread + pseudo -2 GetCurrentThread).
 *   2. Early-Bird APC delivery on NtCreateThreadEx(CREATE_SUSPENDED):
 *      - faulting decoy start + QueueUserAPC -> ExitThread(0x1234)
 *      - non-exiting APC -> returns to start normally
 *      - SKIP_LOADER_INIT (0x20) skips Early-Bird APC drain
 *   3. Nt{Query,Set}Information{Thread,Process,Key} & NtQueryObject class/length-before-handle.
 *   4. GetThreadContext(other suspended thread, CONTEXT_DEBUG_REGISTERS) preserves 0xA5 sentinels,
 *      ContextFlags==0 preserves LastError, SetThreadContext(CONTEXT_CONTROL) + GetThreadContext(CONTEXT_FULL)
 *      preserves integer/FP registers.
 *   5. Exception entry clears DF (0x400) before VEH/SEH dispatch while preserving DF in ContextRecord.
 *   6. WMI/Services parity: System32\drivers\*.sys exist on disk; Spooler is Stopped.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000L)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS_)0xC0000003L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008L)

static int fails;
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (%s)\n", __LINE__, msg, #c); fails++; } } while (0)

typedef NTSTATUS_ (WINAPI *NtQIT_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtSIT_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS_ (WINAPI *NtSIP_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS_ (WINAPI *NtSIK_t)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS_ (WINAPI *NtQO_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtCTE_t)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);

/* ---- 1: Cross-process TT_OBJ_THREAD duplication ---- */
static DWORD WINAPI dup_worker(LPVOID arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 10000);
    return 0x4242;
}

static int run_dup_child(const char *s_pid, const char *s_h1, const char *s_tid1, const char *s_h2, const char *s_tid2, const char *s_ev)
{
    DWORD parent_pid = (DWORD)strtoul(s_pid, NULL, 10);
    HANDLE h1 = (HANDLE)(uintptr_t)strtoull(s_h1, NULL, 16);
    DWORD tid1 = (DWORD)strtoul(s_tid1, NULL, 10);
    HANDLE h2 = (HANDLE)(uintptr_t)strtoull(s_h2, NULL, 16);
    DWORD tid2 = (DWORD)strtoul(s_tid2, NULL, 10);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, s_ev);
    DWORD code = 0;

    CHECK(h1 != NULL && h2 != NULL && ev != NULL, "child handles valid");
    CHECK(GetThreadId(h1) == tid1, "child GetThreadId(worker)");
    CHECK(GetProcessIdOfThread(h1) == parent_pid, "child GetProcessIdOfThread(worker)");
    CHECK(GetThreadId(h2) == tid2, "child GetThreadId(pseudo -2)");
    CHECK(GetProcessIdOfThread(h2) == parent_pid, "child GetProcessIdOfThread(pseudo -2)");
    CHECK(GetExitCodeThread(h1, &code) && code == STILL_ACTIVE, "child worker STILL_ACTIVE");
    CHECK(WaitForSingleObject(h1, 0) == WAIT_TIMEOUT, "child worker not signaled yet");
    SetLastError(0);
    CHECK(!SetThreadToken(&h1, NULL) && GetLastError() == ERROR_NOT_SUPPORTED, "SetThreadToken on duplicated remote thread -> ERROR_NOT_SUPPORTED (no crash)");

    if (ev) { SetEvent(ev); CloseHandle(ev); }
    CHECK(WaitForSingleObject(h1, 10000) == WAIT_OBJECT_0, "child wait on duplicated worker thread");
    code = 0;
    CHECK(GetExitCodeThread(h1, &code) && code == 0x4242, "child worker exit code 0x4242");

    /* Duplicate back into parent process (tests pid == getpid() import path) */
    HANDLE hp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, parent_pid);
    HANDLE back = NULL;
    if (hp) {
        CHECK(DuplicateHandle(GetCurrentProcess(), h2, hp, &back, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) && back != NULL,
              "child dup thread handle back to parent");
        if (back) DuplicateHandle(hp, back, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        CloseHandle(hp);
    }
    CloseHandle(h1);
    CloseHandle(h2);
    return fails ? 1 : 0;
}

static void test_xproc_thread_dup(void)
{
    char evname[64];
    snprintf(evname, sizeof evname, "Wave810DupEv_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
    CHECK(ev != NULL, "CreateEventA");

    DWORD wtid = 0;
    HANDLE wth = CreateThread(NULL, 0, dup_worker, ev, 0, &wtid);
    CHECK(wth != NULL && wtid != 0, "CreateThread dup_worker");
    HANDLE wopen = OpenThread(THREAD_ALL_ACCESS, FALSE, wtid);
    CHECK(wopen != NULL, "OpenThread(worker)");

    char exe[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" wait_child", exe);
    /* Start a suspended child, duplicate thread handles into it, then pass values via another child?
     * Easier: spawn child in paused state using an event + cmdline args via CreateProcess suspended,
     * OR pass handles into a pipe! Pipe is super simple and race-free. */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "CreatePipe");
    SetHandleInformation(pw, HANDLE_FLAG_INHERIT, 0);
    snprintf(cmd, sizeof cmd, "\"%s\" dup_child %lu %s %lu", exe, (unsigned long)GetCurrentProcessId(), evname, (unsigned long)(uintptr_t)pr);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcessA dup_child");
    CloseHandle(pr);
    if (pi.hProcess) {
        HANDLE dh1 = NULL, dh2 = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), wopen, pi.hProcess, &dh1, THREAD_ALL_ACCESS, FALSE, 0) && dh1 != NULL,
              "DuplicateHandle(OpenThread -> child)");
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), pi.hProcess, &dh2, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0) && dh2 != NULL,
              "DuplicateHandle(GetCurrentThread -2 -> child)");
        struct { uint64_t h1, h2; DWORD t1, t2; } msg = {
            (uint64_t)(uintptr_t)dh1, (uint64_t)(uintptr_t)dh2, wtid, GetCurrentThreadId()
        };
        DWORD wr = 0;
        CHECK(WriteFile(pw, &msg, sizeof msg, &wr, NULL) && wr == sizeof msg, "WriteFile handles to child");
        CloseHandle(pw);
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait dup_child");
        DWORD ccode = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ccode) && ccode == 0, "dup_child exit 0");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CloseHandle(pw);
    }
    SetEvent(ev);
    WaitForSingleObject(wth, 5000);
    CloseHandle(wopen);
    CloseHandle(wth);
    CloseHandle(ev);
}

/* ---- 2: Early-Bird APC delivery ---- */
static volatile LONG g_apc_ran;

static void CALLBACK apc_exit_cb(ULONG_PTR p)
{
    ExitThread((DWORD)p);
}

static void CALLBACK apc_mark_cb(ULONG_PTR p)
{
    InterlockedExchangeAdd((volatile LONG *)p, 1);
}

static DWORD WINAPI early_normal_start(LPVOID p)
{
    volatile LONG *seen = (volatile LONG *)p;
    return *seen ? 0x5678u : 0xBAD0u;
}

static DWORD WINAPI early_skip_start(LPVOID p)
{
    volatile LONG *seen = (volatile LONG *)p;
    return *seen ? 0xBAD1u : 0x7777u;
}

static void test_early_bird_apc(HMODULE nt)
{
    NtCTE_t pNtCTE = (NtCTE_t)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    CHECK(pNtCTE != NULL, "resolve NtCreateThreadEx");
    if (!pNtCTE) return;

    /* 2a: Faulting decoy start + QueueUserAPC calling ExitThread(0x1234) */
    {
        HANDLE th = NULL;
        NTSTATUS_ st = pNtCTE(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                              (void *)(uintptr_t)0x1000, NULL, 1 /* CREATE_SUSPENDED */, 0, 0, 0, NULL);
        CHECK(st == ST_SUCCESS && th != NULL, "NtCreateThreadEx(CREATE_SUSPENDED, decoy)");
        if (th) {
            CHECK(QueueUserAPC(apc_exit_cb, th, 0x1234) != 0, "QueueUserAPC(ExitThread)");
            CHECK(ResumeThread(th) == 1, "ResumeThread(decoy)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait decoy thread");
            DWORD code = 0;
            CHECK(GetExitCodeThread(th, &code) && code == 0x1234, "Early-Bird APC exited 0x1234 before decoy start");
            CloseHandle(th);
        }
    }

    /* 2b: Non-exiting APC runs before start, then start runs normally */
    {
        volatile LONG mark = 0;
        HANDLE th = NULL;
        NTSTATUS_ st = pNtCTE(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                              (void *)early_normal_start, (void *)&mark, 1 /* CREATE_SUSPENDED */, 0, 0, 0, NULL);
        CHECK(st == ST_SUCCESS && th != NULL, "NtCreateThreadEx(CREATE_SUSPENDED, normal)");
        if (th) {
            CHECK(QueueUserAPC(apc_mark_cb, th, (ULONG_PTR)&mark) != 0, "QueueUserAPC(mark)");
            CHECK(ResumeThread(th) == 1, "ResumeThread(normal)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait normal thread");
            DWORD code = 0;
            CHECK(GetExitCodeThread(th, &code) && code == 0x5678u && mark == 1, "Early-Bird APC ran before start");
            CloseHandle(th);
        }
    }

    /* 2c: SKIP_LOADER_INIT (0x20) skips Early-Bird APC drain */
    {
        volatile LONG mark = 0;
        HANDLE th = NULL;
        NTSTATUS_ st = pNtCTE(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                              (void *)early_skip_start, (void *)&mark, 1 | 0x20 /* CREATE_SUSPENDED | SKIP_LOADER_INIT */, 0, 0, 0, NULL);
        CHECK(st == ST_SUCCESS && th != NULL, "NtCreateThreadEx(SKIP_LOADER_INIT)");
        if (th) {
            CHECK(QueueUserAPC(apc_mark_cb, th, (ULONG_PTR)&mark) != 0, "QueueUserAPC(skip)");
            CHECK(ResumeThread(th) == 1, "ResumeThread(skip)");
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait skip thread");
            DWORD code = 0;
            CHECK(GetExitCodeThread(th, &code) && code == 0x7777u && mark == 0, "SKIP_LOADER_INIT skipped Early-Bird APC");
            CloseHandle(th);
        }
    }
}

/* ---- 3: Nt{Query,Set}Information* precedence ---- */
static void test_nt_precedence(HMODULE nt)
{
    NtQIT_t pQIT = (NtQIT_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    NtSIT_t pSIT = (NtSIT_t)(void *)GetProcAddress(nt, "NtSetInformationThread");
    NtSIP_t pSIP = (NtSIP_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    NtSIK_t pSIK = (NtSIK_t)(void *)GetProcAddress(nt, "NtSetInformationKey");
    NtQO_t  pQO  = (NtQO_t)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(pQIT && pSIT && pSIP && pSIK && pQO, "resolve Nt*Info* APIs");
    if (!pQIT || !pSIT || !pSIP || !pSIK || !pQO) return;

    HANDLE bogus = (HANDLE)(uintptr_t)0xDEADBEEF;
    BYTE buf[64] = { 0 };
    ULONG ret = 0;

    CHECK(pQIT(bogus, 17, buf, 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0, "QIT(bogus, 17, len=4) -> MISMATCH");
    CHECK(pQIT(bogus, 999, buf, 4, &ret) == ST_INVALID_INFO_CLASS, "QIT(bogus, 999) -> INVALID_INFO_CLASS");
    CHECK(pQIT(bogus, 17, buf, 1, &ret) == ST_INVALID_HANDLE, "QIT(bogus, 17, len=1) -> INVALID_HANDLE");

    CHECK(pSIT(bogus, 17, buf, 4) == ST_INFO_LENGTH_MISMATCH, "SIT(bogus, 17, len=4) -> MISMATCH");
    CHECK(pSIT(bogus, 999, buf, 4) == ST_INVALID_INFO_CLASS, "SIT(bogus, 999) -> INVALID_INFO_CLASS");
    CHECK(pSIT(bogus, 17, NULL, 0) == ST_INVALID_HANDLE, "SIT(bogus, 17, len=0) -> INVALID_HANDLE");

    CHECK(pSIP(bogus, 22, buf, 2) == ST_INFO_LENGTH_MISMATCH, "SIP(bogus, 22, len=2) -> MISMATCH");
    CHECK(pSIP(bogus, 999, buf, 4) == ST_INVALID_INFO_CLASS, "SIP(bogus, 999) -> INVALID_INFO_CLASS");
    CHECK(pSIP(bogus, 22, buf, 4) == ST_INVALID_HANDLE, "SIP(bogus, 22, len=4) -> INVALID_HANDLE");

    CHECK(pSIK(bogus, 0, buf, 4) == ST_INFO_LENGTH_MISMATCH, "SIK(bogus, 0, len=4) -> MISMATCH");
    CHECK(pSIK(bogus, 999, buf, 4) == ST_INVALID_INFO_CLASS, "SIK(bogus, 999) -> INVALID_INFO_CLASS");
    CHECK(pSIK(bogus, 0, buf, 8) == ST_INVALID_HANDLE, "SIK(bogus, 0, len=8) -> INVALID_HANDLE");

#ifdef _WIN64
    CHECK(pQO(bogus, 999, buf, 64, &ret) == ST_INVALID_HANDLE, "QO(bogus, 999) -> INVALID_HANDLE (Win26100 parity)");
#else
    CHECK(pQO(bogus, 999, buf, 64, &ret) == ST_INVALID_INFO_CLASS, "QO(bogus, 999) i386 -> INVALID_INFO_CLASS (WoW64 parity)");
#endif
    CHECK(pQO(GetCurrentProcess(), 999, buf, 64, &ret) == ST_INVALID_INFO_CLASS, "QO(self, 999) -> INVALID_INFO_CLASS");
    CHECK(pQO(bogus, 0, buf, 64, &ret) == ST_INVALID_HANDLE, "QO(bogus, 0, len=64) -> INVALID_HANDLE (Win26100 parity)");
}

/* ---- 4: GetThreadContext ContextFlags & SetThreadContext partial update ---- */
static volatile LONG g_ctx_ready, g_ctx_stop;

static DWORD WINAPI ctx_spinner(LPVOID unused)
{
    (void)unused;
    InterlockedExchange(&g_ctx_ready, 1);
    while (!InterlockedCompareExchange(&g_ctx_stop, 0, 0)) Sleep(1);
    return 0;
}

static void test_context_flags(void)
{
    g_ctx_ready = 0; g_ctx_stop = 0;
    HANDLE th = CreateThread(NULL, 0, ctx_spinner, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread ctx_spinner");
    if (!th) return;
    while (!InterlockedCompareExchange(&g_ctx_ready, 0, 0)) Sleep(1);
    Sleep(10);

    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread(spinner)");

    /* 4a: GetThreadContext(CONTEXT_DEBUG_REGISTERS) must preserve 0xA5 in unrequested fields */
    CONTEXT c;
    memset(&c, 0xA5, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    SetLastError(0x1357);
    CHECK(GetThreadContext(th, &c), "GetThreadContext(CONTEXT_DEBUG_REGISTERS)");
    CHECK(c.ContextFlags == CONTEXT_DEBUG_REGISTERS, "ContextFlags preserved");
    CHECK(GetLastError() == 0x1357, "LastError preserved on debug-only GetThreadContext");
#ifdef _WIN64
    CHECK(c.Rax == 0xA5A5A5A5A5A5A5A5ULL && c.Rbx == 0xA5A5A5A5A5A5A5A5ULL && c.Rip == 0xA5A5A5A5A5A5A5A5ULL,
          "unrequested x64 fields preserved as 0xA5");
#else
    CHECK(c.Eax == 0xA5A5A5A5UL && c.Ebx == 0xA5A5A5A5UL && c.Eip == 0xA5A5A5A5UL,
          "unrequested x86 fields preserved as 0xA5");
#endif

    /* 4b: ContextFlags == 0 must not clobber LastError */
    memset(&c, 0xA5, sizeof c);
    c.ContextFlags = 0;
    SetLastError(0x2468);
    CHECK(GetThreadContext(th, &c) && GetLastError() == 0x2468, "GetThreadContext(flags=0) preserves LastError");

    /* 4c: SetThreadContext(CONTEXT_INTEGER | 0x40 XSTATE) updates integer reg, then SetThreadContext(CONTEXT_CONTROL | 0x40) + GetThreadContext(CONTEXT_FULL) keeps integer regs */
    CONTEXT full1, ctrl, full2;
    memset(&full1, 0, sizeof full1);
    full1.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &full1), "GetThreadContext(CONTEXT_FULL) before");
    ctrl = full1;
    ctrl.ContextFlags = CONTEXT_INTEGER | 0x40u;
#ifdef _WIN64
    DWORD64 orig_r15 = full1.R15;
    ctrl.R15 = orig_r15 ^ 0x1122334455667788ULL;
#else
    DWORD orig_edi = full1.Edi;
    ctrl.Edi = orig_edi ^ 0x11223344UL;
#endif
    CHECK(SetThreadContext(th, &ctrl), "SetThreadContext(CONTEXT_INTEGER | XSTATE)");
    memset(&full2, 0x5A, sizeof full2);
    full2.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &full2), "GetThreadContext(CONTEXT_FULL) after int+xstate");
#ifdef _WIN64
    CHECK(full2.R15 == (orig_r15 ^ 0x1122334455667788ULL), "CONTEXT_INTEGER | XSTATE actually updated R15");
    ctrl = full1;
    ctrl.ContextFlags = CONTEXT_INTEGER;
    CHECK(SetThreadContext(th, &ctrl), "restore R15");
#else
    CHECK(full2.Edi == (orig_edi ^ 0x11223344UL), "CONTEXT_INTEGER | XSTATE actually updated Edi");
    ctrl = full1;
    ctrl.ContextFlags = CONTEXT_INTEGER;
    CHECK(SetThreadContext(th, &ctrl), "restore Edi");
#endif
    ctrl = full1;
    ctrl.ContextFlags = CONTEXT_CONTROL | 0x40u;
    CHECK(SetThreadContext(th, &ctrl), "SetThreadContext(CONTEXT_CONTROL | XSTATE)");
    memset(&full2, 0x5A, sizeof full2);
    full2.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &full2), "GetThreadContext(CONTEXT_FULL) after");
#ifdef _WIN64
    CHECK(full2.Rbx == full1.Rbx && full2.Rsi == full1.Rsi && full2.Rdi == full1.Rdi && full2.Rsp == full1.Rsp,
          "integer regs preserved after SetThreadContext(CONTEXT_CONTROL)");
#else
    CHECK(full2.Ebx == full1.Ebx && full2.Esi == full1.Esi && full2.Edi == full1.Edi && full2.Esp == full1.Esp,
          "integer regs preserved after SetThreadContext(CONTEXT_CONTROL)");
#endif

    CHECK(ResumeThread(th) == 1, "ResumeThread(spinner)");
    InterlockedExchange(&g_ctx_stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
}

/* ---- 5: Exception DF parity ---- */
static volatile int g_veh_hit, g_veh_df_clear, g_veh_ctx_df_set;

static LONG CALLBACK df_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT) {
        uintptr_t flags = 0;
#ifdef _WIN64
        __asm__ volatile("pushfq; popq %0" : "=r"(flags));
        ep->ContextRecord->Rip += 1;
#else
        __asm__ volatile("pushfl; popl %0" : "=r"(flags));
        ep->ContextRecord->Eip += 1;
#endif
        g_veh_hit = 1;
        g_veh_df_clear = (flags & 0x400) == 0;
        g_veh_ctx_df_set = (ep->ContextRecord->EFlags & 0x400) != 0;
        ep->ContextRecord->EFlags &= ~0x400u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_exception_df(void)
{
    PVOID h = AddVectoredExceptionHandler(1, df_veh);
    CHECK(h != NULL, "AddVectoredExceptionHandler");
    g_veh_hit = g_veh_df_clear = g_veh_ctx_df_set = 0;
    __asm__ volatile("std; int3; cld" ::: "memory");
    RemoveVectoredExceptionHandler(h);
    CHECK(g_veh_hit == 1, "DF VEH hit");
    CHECK(g_veh_df_clear == 1, "DF cleared on exception entry");
    CHECK(g_veh_ctx_df_set == 1, "DF preserved in ContextRecord->EFlags");
}

/* ---- 6: WMI driver files on disk + Spooler stopped ---- */
static void test_drivers_and_spooler(void)
{
    static const char *drivers[] = {
        "C:\\Windows\\System32\\drivers\\ACPI.sys",
        "C:\\Windows\\System32\\drivers\\pci.sys",
        "C:\\Windows\\System32\\drivers\\ntfs.sys",
        "C:\\Windows\\System32\\drivers\\tcpip.sys",
        "C:\\Windows\\System32\\drivers\\dxgkrnl.sys",
        "C:\\Windows\\System32\\drivers\\mouhid.sys",
        "C:\\Windows\\System32\\drivers\\kbdhid.sys",
    };
    for (size_t i = 0; i < sizeof(drivers) / sizeof(drivers[0]); i++) {
        HANDLE f = CreateFileA(drivers[i], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, drivers[i]);
        if (f != INVALID_HANDLE_VALUE) {
            BYTE mz[2] = { 0 }; DWORD rd = 0;
            CHECK(ReadFile(f, mz, 2, &rd, NULL) && rd == 2 && mz[0] == 'M' && mz[1] == 'Z', "driver MZ header");
            CloseHandle(f);
        }
    }
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(scm != NULL, "OpenSCManagerA");
    if (scm) {
        SC_HANDLE sp = OpenServiceA(scm, "Spooler", SERVICE_QUERY_STATUS);
        CHECK(sp != NULL, "OpenServiceA(Spooler)");
        if (sp) {
            SERVICE_STATUS st = { 0 };
            CHECK(QueryServiceStatus(sp, &st) && st.dwCurrentState == SERVICE_STOPPED, "Spooler is SERVICE_STOPPED");
            CloseServiceHandle(sp);
        }
        CloseServiceHandle(scm);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 5 && !strcmp(argv[1], "dup_child")) {
        HANDLE pr = (HANDLE)(uintptr_t)strtoull(argv[4], NULL, 10);
        struct { uint64_t h1, h2; DWORD t1, t2; } msg = { 0 };
        DWORD rd = 0;
        if (!ReadFile(pr, &msg, sizeof msg, &rd, NULL) || rd != sizeof msg) return 2;
        CloseHandle(pr);
        char s1[32], s2[32], t1[32], t2[32];
        snprintf(s1, sizeof s1, "%llx", (unsigned long long)msg.h1);
        snprintf(s2, sizeof s2, "%llx", (unsigned long long)msg.h2);
        snprintf(t1, sizeof t1, "%lu", (unsigned long)msg.t1);
        snprintf(t2, sizeof t2, "%lu", (unsigned long)msg.t2);
        return run_dup_child(argv[2], s1, t1, s2, t2, argv[3]);
    }
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    test_xproc_thread_dup();
    test_early_bird_apc(nt);
    test_nt_precedence(nt);
    test_context_flags();
    test_exception_df();
    test_drivers_and_spooler();
    printf("%s\n", fails ? "WAVE_810 FAIL" : "WAVE_810 OK");
    return fails ? 1 : 0;
}
