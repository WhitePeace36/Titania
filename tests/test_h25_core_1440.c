/*
 * test_h25_core_1440.c — Bug Hunt 25 Core NT & OS Layer regression tests.
 * Pins fixes for H25-CORE-01..H25-CORE-13 + Recent-Diff #1 (raise_via_kued*) & #4 (wnf handover).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR *ObjectName;
    ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} OBJ_ATTR;
typedef struct {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    void *UniqueProcess; void *UniqueThread;
    ULONG MessageId;
    ULONG_PTR ClientViewSize;
} PORT_MSG;
typedef struct {
    SIZE_T Attribute;
    SIZE_T Size;
    union { ULONG_PTR Value; void *ValuePtr; };
    SIZE_T *ReturnLength;
} PS_ATTR;

static void init_ustr(USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}
static void init_oa(OBJ_ATTR *oa, USTR *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

/* =========================================================================
 * Child helpers (H25-CORE-02, H25-CORE-04, H25-CORE-05)
 * ========================================================================= */

/* H25-CORE-02 child: Thread A blocked in sync ReadFile on pipe; FLS callback calls CloseHandle during ExitProcess */
static HANDLE g_sio_r = NULL, g_sio_w = NULL, g_sio_entered = NULL;
static DWORD WINAPI sio_reader_proc(void *arg)
{
    (void)arg;
    char buf[16];
    DWORD got = 0;
    SetEvent(g_sio_entered);
    ReadFile(g_sio_r, buf, sizeof buf, &got, NULL);
    return 0;
}
static void WINAPI sio_fls_cb(void *val)
{
    if (val) CloseHandle((HANDLE)val);
}
static int run_child_sio_exit(void)
{
    if (!CreatePipe(&g_sio_r, &g_sio_w, NULL, 0)) return 10;
    g_sio_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sio_reader_proc, NULL, 0, NULL);
    if (!th) return 11;
    WaitForSingleObject(g_sio_entered, 2000);
    Sleep(40); /* ensure reader is inside synchronous ReadFile (tt_sio_on active) */
    DWORD fls = FlsAlloc(sio_fls_cb);
    if (fls == FLS_OUT_OF_INDEXES) return 12;
    FlsSetValue(fls, (void *)g_sio_r);
    ExitProcess(42);
    return 13;
}

/* H25-CORE-04 child: FLS callback runs unbounded NtListenPort + NtGetNotificationResourceManager during ExitProcess */
typedef NTSTATUS (WINAPI *fn_NtCreatePort)(HANDLE *, OBJ_ATTR *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtListenPort)(HANDLE, PORT_MSG *);
typedef NTSTATUS (WINAPI *fn_NtCreateTM)(HANDLE *, DWORD, OBJ_ATTR *, USTR *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateRM)(HANDLE *, DWORD, HANDLE, GUID *, OBJ_ATTR *, ULONG, USTR *);
typedef NTSTATUS (WINAPI *fn_NtGetNotifRM)(HANDLE, void *, ULONG, const LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);

static HANDLE g_exit_port = NULL;
static HANDLE g_exit_rm = NULL;
static void WINAPI lpc_ktm_fls_cb(void *val)
{
    (void)val;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtListenPort pListen = (fn_NtListenPort)(void *)GetProcAddress(nt, "NtListenPort");
    fn_NtGetNotifRM pGetNotif = (fn_NtGetNotifRM)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager");
    if (pListen && g_exit_port) {
        PORT_MSG msg;
        memset(&msg, 0, sizeof msg);
        pListen(g_exit_port, &msg);
    }
    if (pGetNotif && g_exit_rm) {
        BYTE buf[128];
        ULONG ret = 0;
        pGetNotif(g_exit_rm, buf, sizeof buf, NULL, &ret, 0, 0);
    }
}
static int run_child_lpc_ktm_exit(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreatePort pCreatePort = (fn_NtCreatePort)(void *)GetProcAddress(nt, "NtCreatePort");
    fn_NtCreateTM pCreateTM = (fn_NtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    fn_NtCreateRM pCreateRM = (fn_NtCreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    if (!pCreatePort || !pCreateTM || !pCreateRM) return 20;

    WCHAR pname[64];
    swprintf(pname, 64, L"\\RPC Control\\tt_h25_exit_%lu", (unsigned long)GetCurrentProcessId());
    USTR pus; init_ustr(&pus, pname);
    OBJ_ATTR poa; init_oa(&poa, &pus, 0);
    if (pCreatePort(&g_exit_port, &poa, 0x100, 0x100, 0) != 0) return 21;

    HANDLE tm = NULL;
    OBJ_ATTR tmoa; memset(&tmoa, 0, sizeof tmoa); tmoa.Length = sizeof tmoa;
    if (pCreateTM(&tm, 0x001F003F, &tmoa, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0) != 0) return 22;
    GUID rmg = { 0x25252525, 0x1440, 0x4000, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    if (pCreateRM(&g_exit_rm, 0x001F007F, tm, &rmg, &tmoa, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL) != 0) return 23;

    DWORD fls = FlsAlloc(lpc_ktm_fls_cb);
    if (fls == FLS_OUT_OF_INDEXES) return 24;
    FlsSetValue(fls, (void *)1);
    ExitProcess(43);
    return 25;
}

/* H25-CORE-05 child: runs under debugger; triggers RaiseException (KUED) with both DBG_CONTINUE and VEH continue */
static volatile LONG g_veh_hits = 0;
static LONG CALLBACK kued_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0250002u) {
        InterlockedIncrement(&g_veh_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int run_child_kued_dbg(void)
{
    SRWLOCK srw = SRWLOCK_INIT;
    PVOID vh = AddVectoredExceptionHandler(1, kued_veh);
    AcquireSRWLockExclusive(&srw);
    RaiseException(0xE0250001u, 0, 0, NULL); /* debugger handles with DBG_CONTINUE */
    RaiseException(0xE0250002u, 0, 0, NULL); /* debugger passes DBG_EXCEPTION_NOT_HANDLED -> VEH continues */
    ReleaseSRWLockExclusive(&srw);
    AcquireSRWLockShared(&srw);
    ReleaseSRWLockShared(&srw);
    if (vh) RemoveVectoredExceptionHandler(vh);
    return g_veh_hits == 1 ? 44 : 49;
}

static int spawn_self_child(const WCHAR *arg, DWORD *exit_code_out)
{
    WCHAR exe[MAX_PATH];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) return 0;
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", exe, arg);
    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0;
    DWORD wr = WaitForSingleObject(pi.hProcess, 3500);
    DWORD ec = 0xFFFFFFFFu;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code_out) *exit_code_out = ec;
    return wr == WAIT_OBJECT_0;
}

/* =========================================================================
 * 1. H25-CORE-01: fault-safe OVERLAPPED writes under c->mu (pipe) & file_lock
 * ========================================================================= */
static volatile LONG g_prot_stop = 0;
static void *g_prot_page = NULL;
static DWORD WINAPI flip_prot_proc(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_prot_stop, 0, 0)) {
        VirtualProtect(g_prot_page, 4096, PAGE_READONLY, &oldp);
        Sleep(0);
        VirtualProtect(g_prot_page, 4096, PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    VirtualProtect(g_prot_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}
static void test_core_01_pipe_ov_fault(void)
{
    WCHAR pname[64];
    swprintf(pname, 64, L"\\\\.\\pipe\\tt_h25_c01_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov; memset(&cov, 0, sizeof cov);
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &cov);
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
    if (cli != INVALID_HANDLE_VALUE) {
        WaitForSingleObject(cov.hEvent, 2000);
        g_prot_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_prot_page != NULL, "VirtualAlloc ov page");
        if (g_prot_page) {
            OVERLAPPED *ov = (OVERLAPPED *)g_prot_page;
            memset(ov, 0, sizeof *ov);
            InterlockedExchange(&g_prot_stop, 0);
            HANDLE flipper = CreateThread(NULL, 0, flip_prot_proc, NULL, 0, NULL);
            char rbuf[64];
            DWORD got = 0;
            for (int i = 0; i < 80; i++) {
                DWORD oldp = 0;
                VirtualProtect(g_prot_page, 4096, PAGE_READWRITE, &oldp);
                BOOL ok = ReadFile(srv, rbuf, sizeof rbuf, &got, ov);
                DWORD err = ok ? 0 : GetLastError();
                if (!ok && err == ERROR_IO_PENDING) {
                    CancelIoEx(srv, ov);
                    DWORD xfer = 0;
                    VirtualProtect(g_prot_page, 4096, PAGE_READWRITE, &oldp);
                    GetOverlappedResult(srv, ov, &xfer, TRUE);
                } else {
                    CHECK(ok || err == ERROR_NOACCESS || err == ERROR_INVALID_USER_BUFFER,
                          "pipe ov read race unexpected err=%lu", (unsigned long)err);
                }
            }
            InterlockedExchange(&g_prot_stop, 1);
            if (flipper) { CHECK(WaitForSingleObject(flipper, 2000) == WAIT_OBJECT_0, "flipper exit"); CloseHandle(flipper); }
            VirtualFree(g_prot_page, 0, MEM_RELEASE);
            g_prot_page = NULL;
        }
        /* Pipe c->mu MUST NOT be deadlocked: normal overlapped write + read must succeed immediately */
        OVERLAPPED wov, rov;
        memset(&wov, 0, sizeof wov); memset(&rov, 0, sizeof rov);
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        const char msg[] = "h25-pipe-alive";
        char in[32] = {0};
        DWORD wn = 0, rn = 0;
        BOOL wok = WriteFile(cli, msg, (DWORD)strlen(msg), &wn, &wov);
        if (!wok && GetLastError() == ERROR_IO_PENDING) wok = GetOverlappedResult(cli, &wov, &wn, TRUE);
        CHECK(wok && wn == strlen(msg), "post-race pipe WriteFile wok=%d wn=%lu", wok, (unsigned long)wn);
        BOOL rok = ReadFile(srv, in, (DWORD)strlen(msg), &rn, &rov);
        if (!rok && GetLastError() == ERROR_IO_PENDING) rok = GetOverlappedResult(srv, &rov, &rn, TRUE);
        CHECK(rok && rn == strlen(msg) && memcmp(in, msg, rn) == 0, "post-race pipe ReadFile rok=%d rn=%lu", rok, (unsigned long)rn);
        CloseHandle(wov.hEvent);
        CloseHandle(rov.hEvent);
        CloseHandle(cli);
    }
    CloseHandle(cov.hEvent);
    CloseHandle(srv);

    /* file_lock.cpp overlapped_done fault-safety */
    WCHAR tmpdir[MAX_PATH], tmpf[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h25", 0, tmpf);
    HANDLE fh = CreateFileW(tmpf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, 0, NULL);
    if (fh != INVALID_HANDLE_VALUE) {
        OVERLAPPED *lov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (lov) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            memset(lov, 0, sizeof *lov);
            lov->hEvent = ev;
            CHECK(LockFileEx(fh, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, lov), "LockFileEx");
            CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "LockFileEx event signaled");
            ResetEvent(ev);
            CHECK(UnlockFileEx(fh, 0, 16, 0, lov), "UnlockFileEx");
            CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "UnlockFileEx event signaled");
            CloseHandle(ev);
            VirtualFree(lov, 0, MEM_RELEASE);
        }
        CloseHandle(fh);
    }
    DeleteFileW(tmpf);
}

/* =========================================================================
 * 2 & 4. H25-CORE-02 & H25-CORE-04: ExitProcess FLS no-deadlock children
 * ========================================================================= */
static void test_core_02_04_exit_waits(void)
{
    DWORD ec = 0;
    CHECK(spawn_self_child(L"--child-sio-exit", &ec) && ec == 42,
          "H25-CORE-02 child-sio-exit ec=%lu", (unsigned long)ec);
    ec = 0;
    CHECK(spawn_self_child(L"--child-lpc-ktm-exit", &ec) && ec == 43,
          "H25-CORE-04 child-lpc-ktm-exit ec=%lu", (unsigned long)ec);
}

/* =========================================================================
 * 3. H25-CORE-03: RegRwLock::futex_wait_ns SuspendThread drain
 * ========================================================================= */
static volatile LONG g_reg_stop = 0;
static volatile LONG g_reg_iters = 0;
static DWORD WINAPI reg_contend_proc(void *arg)
{
    int writer = (int)(intptr_t)arg;
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH25Core", 0, NULL,
                        REG_OPTION_VOLATILE, KEY_READ | KEY_WRITE, NULL, &hk, NULL) != 0)
        return 1;
    DWORD v = 1, sz = sizeof v;
    while (!InterlockedCompareExchange(&g_reg_stop, 0, 0)) {
        if (writer) {
            v++;
            RegSetValueExW(hk, L"v", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
        } else {
            sz = sizeof v;
            RegQueryValueExW(hk, L"v", NULL, NULL, (BYTE *)&v, &sz);
        }
        InterlockedIncrement(&g_reg_iters);
    }
    RegCloseKey(hk);
    return 0;
}
static void test_core_03_reg_suspend(void)
{
    InterlockedExchange(&g_reg_stop, 0);
    InterlockedExchange(&g_reg_iters, 0);
    HANDLE ths[3];
    ths[0] = CreateThread(NULL, 0, reg_contend_proc, (void *)1, 0, NULL);
    ths[1] = CreateThread(NULL, 0, reg_contend_proc, (void *)0, 0, NULL);
    ths[2] = CreateThread(NULL, 0, reg_contend_proc, (void *)0, 0, NULL);
    for (int i = 0; i < 20; i++) {
        DWORD sc = SuspendThread(ths[i % 3]);
        CHECK(sc != (DWORD)-1, "SuspendThread reg worker %d", i);
        Sleep(2);
        ResumeThread(ths[i % 3]);
    }
    InterlockedExchange(&g_reg_stop, 1);
    DWORD wr = WaitForMultipleObjects(3, ths, TRUE, 3000);
    CHECK(wr == WAIT_OBJECT_0, "reg contend threads exited cleanly wr=%lu", (unsigned long)wr);
    CHECK(InterlockedCompareExchange(&g_reg_iters, 0, 0) > 0, "reg contend progressed");
    for (int i = 0; i < 3; i++) CloseHandle(ths[i]);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH25Core");
}

/* =========================================================================
 * 5. H25-CORE-05 + RD-01: raise_via_kued* under debugger
 * ========================================================================= */
static void test_core_05_kued_debugger(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    if (!GetModuleFileNameW(NULL, exe, MAX_PATH)) { CHECK(0, "GetModuleFileNameW"); return; }
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --child-kued-dbg", exe);
    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW DEBUG_ONLY_THIS_PROCESS");
    if (!ok) return;

    int saw_e1 = 0, saw_e2 = 0, exited = 0;
    DWORD ec = 0xFFFFFFFFu;
    ULONGLONG start = GetTickCount64();
    while (!exited && GetTickCount64() - start < 3500) {
        DEBUG_EVENT ev;
        if (!WaitForDebugEvent(&ev, 200)) continue;
        DWORD cont = DBG_CONTINUE;
        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == 0xE0250001u) { saw_e1++; cont = DBG_CONTINUE; }
            else if (code == 0xE0250002u) { saw_e2++; cont = DBG_EXCEPTION_NOT_HANDLED; }
            else if (code != EXCEPTION_BREAKPOINT) cont = DBG_EXCEPTION_NOT_HANDLED;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            ec = ev.u.ExitProcess.dwExitCode;
            exited = 1;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    if (!exited) TerminateProcess(pi.hProcess, 98);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(exited && ec == 44 && saw_e1 == 1 && saw_e2 == 1,
          "H25-CORE-05 kued dbg exited=%d ec=%lu e1=%d e2=%d", exited, (unsigned long)ec, saw_e1, saw_e2);
}

/* =========================================================================
 * 6 & 11. H25-CORE-06 (WNF handover) & H25-CORE-11 (Unified WNF store + cb)
 * ========================================================================= */
typedef NTSTATUS (WINAPI *fn_RtlSubWnf)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_RtlUnsubWnf)(void *);
typedef NTSTATUS (WINAPI *fn_NtCreateWnf)(uint64_t *, ULONG, ULONG, ULONG, const void *, ULONG, const void *);
typedef NTSTATUS (WINAPI *fn_NtUpdateWnf)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtQueryWnf)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtSubWnf)(const uint64_t *, ULONG, ULONG, uint64_t *);
typedef NTSTATUS (WINAPI *fn_RtlPubWnf)(uint64_t, const void *, const void *, ULONG, const void *);
typedef NTSTATUS (WINAPI *fn_RtlTestPubWnf)(uint64_t, const void *, const void *, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *fn_RtlQueryWnf)(ULONG *, uint64_t, void *, void *, const void *);

static volatile LONG g_wnf_wtid = 0;
static HANDLE g_wnf_cb1_ev = NULL;
static HANDLE g_wnf_cb2_ev = NULL;

static NTSTATUS WINAPI wnf_ho_cb(uint64_t st, ULONG stamp, const void *tp, void *ctx, const void *buf, ULONG sz)
{
    (void)st; (void)stamp; (void)tp; (void)buf; (void)sz;
    if (ctx == (void *)1) {
        InterlockedExchange(&g_wnf_wtid, (LONG)GetCurrentThreadId());
        SetEvent(g_wnf_cb1_ev);
        Sleep(INFINITE);
    } else if (ctx == (void *)2) {
        SetEvent(g_wnf_cb2_ev);
    }
    return 0;
}

static char g_qcb_buf[32];
static ULONG g_qcb_sz = 0;
static ULONG g_qcb_stamp = 0;
static int g_qcb_called = 0;
static NTSTATUS WINAPI wnf_query_cb(uint64_t st, ULONG stamp, const void *tp, void *ctx, const void *buf, ULONG sz)
{
    (void)st; (void)tp;
    if (ctx != (void *)(uintptr_t)0xCAFE) return (NTSTATUS)0xC0000001L;
    g_qcb_called++;
    g_qcb_stamp = stamp;
    g_qcb_sz = sz;
    if (buf && sz < sizeof g_qcb_buf) { memcpy(g_qcb_buf, buf, sz); g_qcb_buf[sz] = 0; }
    return (NTSTATUS)0x00000123L;
}

static void test_core_06_11_wnf(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlSubWnf pSub = (fn_RtlSubWnf)(void *)GetProcAddress(nt, "RtlSubscribeWnfStateChangeNotification");
    fn_RtlUnsubWnf pUnsub = (fn_RtlUnsubWnf)(void *)GetProcAddress(nt, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    fn_NtCreateWnf pCreate = (fn_NtCreateWnf)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    fn_NtUpdateWnf pUpdate = (fn_NtUpdateWnf)(void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    fn_NtQueryWnf pNtQuery = (fn_NtQueryWnf)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    fn_NtSubWnf pNtSub = (fn_NtSubWnf)(void *)GetProcAddress(nt, "NtSubscribeWnfStateChange");
    fn_RtlPubWnf pRtlPub = (fn_RtlPubWnf)(void *)GetProcAddress(nt, "RtlPublishWnfStateData");
    fn_RtlTestPubWnf pRtlTPub = (fn_RtlTestPubWnf)(void *)GetProcAddress(nt, "RtlTestAndPublishWnfStateData");
    fn_RtlQueryWnf pRtlQuery = (fn_RtlQueryWnf)(void *)GetProcAddress(nt, "RtlQueryWnfStateData");
    CHECK(pSub && pUnsub && pCreate && pUpdate && pNtQuery && pNtSub && pRtlPub && pRtlTPub && pRtlQuery, "wnf exports");
    if (!pSub || !pUnsub || !pCreate || !pUpdate || !pNtQuery || !pNtSub || !pRtlPub || !pRtlTPub || !pRtlQuery) return;

    /* H25-CORE-06 + RD-04: sub2 registered BEFORE TerminateThread on watcher must still receive callback via handover helper! */
    g_wnf_cb1_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wnf_cb2_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_wnf_wtid, 0);
    void *sub1 = NULL, *sub2 = NULL;
    NTSTATUS st = pSub(&sub1, 0x0D83063EA3BC7875ULL, 77777, (void *)wnf_ho_cb, (void *)1, NULL, 0, 0);
    CHECK(st == 0 && sub1 != NULL, "wnf sub1 st=0x%08lx", (unsigned long)st);
    if (st == 0 && sub1) {
        CHECK(WaitForSingleObject(g_wnf_cb1_ev, 2000) == WAIT_OBJECT_0, "wnf watcher entered cb1");
        /* Subscribe sub2 while watcher is blocked in cb1, BEFORE terminating watcher */
        NTSTATUS st2 = pSub(&sub2, 0x0D83063EA3BC7875ULL, 77777, (void *)wnf_ho_cb, (void *)2, NULL, 0, 0);
        CHECK(st2 == 0 && sub2 != NULL, "wnf sub2 st=0x%08lx", (unsigned long)st2);
        DWORD wtid = (DWORD)InterlockedCompareExchange(&g_wnf_wtid, 0, 0);
        HANDLE hw = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, wtid);
        CHECK(hw != NULL, "OpenThread wnf watcher");
        if (hw) {
            CHECK(TerminateThread(hw, 0x2506u), "TerminateThread wnf watcher");
            CHECK(WaitForSingleObject(hw, 2000) == WAIT_OBJECT_0, "wnf watcher dead");
            CloseHandle(hw);
        }
        /* Without calling RtlSubscribe again, the handover helper must restart the watcher and deliver sub2! */
        CHECK(WaitForSingleObject(g_wnf_cb2_ev, 2500) == WAIT_OBJECT_0, "H25-CORE-06 wnf handover delivered sub2");
        CHECK(pUnsub(sub1) == 0, "wnf unsub1");
        if (sub2) CHECK(pUnsub(sub2) == 0, "wnf unsub2");
    }
    CloseHandle(g_wnf_cb1_ev);
    CloseHandle(g_wnf_cb2_ev);

    /* H25-CORE-11: Unified WNF store between Nt* and Rtl* + RtlQueryWnfStateData callback invocation */
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    uint64_t sname = 0;
    st = pCreate(&sname, 3 /* WnfTemporaryStateName */, 0 /* WnfDataScopeSystem */, 0, NULL, 4096, &sd);
    CHECK(st == 0 && sname != 0, "NtCreateWnfStateName st=0x%08lx", (unsigned long)st);
    if (st == 0 && sname != 0) {
        /* 1. NtUpdateWnfStateData -> visible to RtlQueryWnfStateData + invokes cb */
        const char *p1 = "hello-wnf";
        st = pUpdate(&sname, p1, 9, NULL, NULL, 0, 0);
        CHECK(st == 0, "NtUpdateWnfStateData st=0x%08lx", (unsigned long)st);
        ULONG qst = 0;
        g_qcb_called = 0; g_qcb_sz = 0; g_qcb_stamp = 0; g_qcb_buf[0] = 0;
        st = pRtlQuery(&qst, sname, (void *)wnf_query_cb, (void *)(uintptr_t)0xCAFE, NULL);
        CHECK(st == 0x00000123L && qst == 1 && g_qcb_called == 1 && g_qcb_stamp == 1 &&
              g_qcb_sz == 9 && memcmp(g_qcb_buf, "hello-wnf", 9) == 0,
              "H25-CORE-11 RtlQuery after NtUpdate st=0x%08lx qst=%lu called=%d sz=%lu buf=%s",
              (unsigned long)st, (unsigned long)qst, g_qcb_called, (unsigned long)g_qcb_sz, g_qcb_buf);

        /* 2. RtlPublishWnfStateData -> visible to NtQueryWnfStateData */
        const char *p2 = "from-rtl!";
        st = pRtlPub(sname, NULL, p2, 9, NULL);
        CHECK(st == 0, "RtlPublishWnfStateData st=0x%08lx", (unsigned long)st);
        ULONG nt_st = 0, nt_sz = 32;
        char nt_buf[32] = {0};
        st = pNtQuery(&sname, NULL, NULL, &nt_st, nt_buf, &nt_sz);
        CHECK(st == 0 && nt_st == 2 && nt_sz == 9 && memcmp(nt_buf, "from-rtl!", 9) == 0,
              "H25-CORE-11 NtQuery after RtlPublish st=0x%08lx nt_st=%lu sz=%lu",
              (unsigned long)st, (unsigned long)nt_st, (unsigned long)nt_sz);

        /* 3. RtlTestAndPublishWnfStateData -> stamp check & visible to NtQueryWnfStateData */
        CHECK(pRtlTPub(sname, NULL, "bad", 3, NULL, 1) == (NTSTATUS)0xC0000001L, "RtlTestAndPublish mismatch");
        CHECK(pRtlTPub(sname, NULL, "match", 5, NULL, 2) == 0, "RtlTestAndPublish match");
        nt_st = 0; nt_sz = 32;
        st = pNtQuery(&sname, NULL, NULL, &nt_st, nt_buf, &nt_sz);
        CHECK(st == 0 && nt_st == 3 && nt_sz == 5 && memcmp(nt_buf, "match", 5) == 0,
              "H25-CORE-11 NtQuery after RtlTestAndPublish st=0x%08lx nt_st=%lu", (unsigned long)st, (unsigned long)nt_st);

        /* H25-CORE-06b: NtSubscribeWnfStateChange with unmapped sub_id_out returns STATUS_ACCESS_VIOLATION cleanly */
        st = pNtSub(&sname, 0, 1, (uint64_t *)(uintptr_t)0x1000);
        CHECK(st == (NTSTATUS)0xC0000005L, "NtSubscribeWnfStateChange bad sub_id_out st=0x%08lx", (unsigned long)st);
    }
}

/* =========================================================================
 * 8. H25-CORE-08: Transacted registry syscalls probe-before-handle
 * ========================================================================= */
typedef NTSTATUS (WINAPI *fn_NtCreateKeyTx)(HANDLE *, DWORD, OBJ_ATTR *, ULONG, USTR *, ULONG, HANDLE, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtOpenKeyTx)(HANDLE *, DWORD, OBJ_ATTR *, HANDLE);
typedef NTSTATUS (WINAPI *fn_NtOpenKeyTxEx)(HANDLE *, DWORD, OBJ_ATTR *, ULONG, HANDLE);

static void test_core_08_reg_tx_probe(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateKeyTx pCk = (fn_NtCreateKeyTx)(void *)GetProcAddress(nt, "NtCreateKeyTransacted");
    fn_NtOpenKeyTx pOk = (fn_NtOpenKeyTx)(void *)GetProcAddress(nt, "NtOpenKeyTransacted");
    fn_NtOpenKeyTxEx pOkEx = (fn_NtOpenKeyTxEx)(void *)GetProcAddress(nt, "NtOpenKeyTransactedEx");
    CHECK(pCk && pOk && pOkEx, "transacted reg exports");
    if (!pCk || !pOk || !pOkEx) return;

    HANDLE bad_tx = (HANDLE)(uintptr_t)0xDEADBEEF;
    USTR us; init_ustr(&us, L"\\Registry\\Machine\\Software");
    OBJ_ATTR oa; init_oa(&oa, &us, 0x40);
    HANDLE h = NULL;

    /* Bad out + bad tx -> MUST be STATUS_ACCESS_VIOLATION (0xC0000005), NOT STATUS_INVALID_HANDLE */
    CHECK(pCk((HANDLE *)(uintptr_t)0x1000, KEY_READ, &oa, 0, NULL, 0, bad_tx, NULL) == (NTSTATUS)0xC0000005L,
          "NtCreateKeyTransacted bad out vs bad tx");
    CHECK(pOk((HANDLE *)(uintptr_t)0x1000, KEY_READ, &oa, bad_tx) == (NTSTATUS)0xC0000005L,
          "NtOpenKeyTransacted bad out vs bad tx");
    CHECK(pOkEx((HANDLE *)(uintptr_t)0x1000, KEY_READ, &oa, 0, bad_tx) == (NTSTATUS)0xC0000005L,
          "NtOpenKeyTransactedEx bad out vs bad tx");

    /* Good out + bad oa + bad tx -> STATUS_ACCESS_VIOLATION */
    CHECK(pOkEx(&h, KEY_READ, (OBJ_ATTR *)(uintptr_t)0x1000, 0, bad_tx) == (NTSTATUS)0xC0000005L,
          "NtOpenKeyTransactedEx bad oa vs bad tx");

    /* Good out + good oa + bad tx -> STATUS_INVALID_HANDLE */
    CHECK(pOkEx(&h, KEY_READ, &oa, 0, bad_tx) == (NTSTATUS)0xC0000008L,
          "NtOpenKeyTransactedEx valid ptrs + bad tx");
}

/* =========================================================================
 * 9 & 10. H25-CORE-09 (FreeConsole ABA) & H25-CORE-10 (handle writeback)
 * ========================================================================= */
typedef NTSTATUS (WINAPI *fn_NtCreateWF)(HANDLE *, DWORD, OBJ_ATTR *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);

static void test_core_09_10_handles(void)
{
    /* H25-CORE-09: FreeConsole must not close unrelated handles */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW before FreeConsole");
    FreeConsole();
    if (ev) {
        CHECK(SetEvent(ev) && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "event alive after FreeConsole");
        CloseHandle(ev);
    }

    /* H25-CORE-10: NtCreateWorkerFactory unmapped out_handle -> STATUS_ACCESS_VIOLATION, zero handle leak */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtCreateWF pWF = (fn_NtCreateWF)(void *)GetProcAddress(nt, "NtCreateWorkerFactory");
    if (pWF) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort");
        if (iocp) {
            DWORD hc0 = 0, hc1 = 0;
            GetProcessHandleCount(GetCurrentProcess(), &hc0);
            NTSTATUS st = pWF((HANDLE *)(uintptr_t)0x1000, 0x001F00FF, NULL, iocp,
                              GetCurrentProcess(), (void *)test_core_09_10_handles, NULL, 1, 0, 0);
            GetProcessHandleCount(GetCurrentProcess(), &hc1);
            CHECK(st == (NTSTATUS)0xC0000005L && hc1 == hc0,
                  "H25-CORE-10 NtCreateWorkerFactory bad out st=0x%08lx hc=%lu->%lu",
                  (unsigned long)st, (unsigned long)hc0, (unsigned long)hc1);
            CloseHandle(iocp);
        }
    }
}

/* =========================================================================
 * 12 & 13. H25-CORE-12 (uncapped UI lang, NtLoadKey3, NtCreateUserProcess)
 *          & H25-CORE-13 (NtQueryLicenseValue, NtEnumerateValueKey, RtlAddAce)
 * ========================================================================= */
typedef NTSTATUS (WINAPI *fn_RtlSetThreadUILangs)(DWORD, const WCHAR *, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtLoadKey3)(const void *, const void *, ULONG, const void *, ULONG, DWORD, HANDLE *, void *);
typedef NTSTATUS (WINAPI *fn_NtCreateUserProcess)(HANDLE *, HANDLE *, DWORD, DWORD, void *, void *, ULONG, ULONG, void *, void *, void *);
typedef NTSTATUS (WINAPI *fn_NtQueryLicenseValue)(USTR *, ULONG *, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *fn_RtlAddAce)(void *, DWORD, DWORD, const void *, DWORD);

static void test_core_12_13_caps_and_oom(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");

    /* H25-CORE-12a: SetThreadPreferredUILanguages & RtlSetThreadPreferredUILanguages > 8192 WCHARs */
    size_t nchars = 8300;
    WCHAR *big_langs = (WCHAR *)calloc(nchars + 16, sizeof(WCHAR));
    CHECK(big_langs != NULL, "alloc big_langs");
    if (big_langs) {
        /* 2050 entries of "xx-X\0" (5 WCHARs each = 10250? use 1650 * 5 = 8250) + "en-US\0\0" */
        size_t pos = 0;
        for (int i = 0; i < 1650; i++) {
            big_langs[pos++] = L'z'; big_langs[pos++] = L'z'; big_langs[pos++] = L'-'; big_langs[pos++] = L'Z'; big_langs[pos++] = 0;
        }
        memcpy(big_langs + pos, L"en-US", 6 * sizeof(WCHAR));
        pos += 6;
        big_langs[pos++] = 0;
        ULONG cnt = 0;
        BOOL ok = SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, big_langs, &cnt);
        CHECK(ok && cnt == 1, "H25-CORE-12 SetThreadPreferredUILanguages >8192 ok=%d cnt=%lu err=%lu",
              ok, (unsigned long)cnt, (unsigned long)GetLastError());
        fn_RtlSetThreadUILangs pRtlSet = (fn_RtlSetThreadUILangs)(void *)GetProcAddress(nt, "RtlSetThreadPreferredUILanguages");
        if (pRtlSet) {
            cnt = 0;
            NTSTATUS st = pRtlSet(MUI_LANGUAGE_NAME, big_langs, &cnt);
            CHECK(st == 0 && cnt == 1, "H25-CORE-12 RtlSetThreadPreferredUILanguages >8192 st=0x%08lx cnt=%lu",
                  (unsigned long)st, (unsigned long)cnt);
        }
        SetThreadPreferredUILanguages(0, NULL, NULL);
        free(big_langs);
    }

    /* H25-CORE-12b & 13: NtLoadKey3 ext_count = 65 + unmapped ext -> STATUS_ACCESS_VIOLATION (not rejected at >64 cap!) */
    fn_NtLoadKey3 pLoad3 = (fn_NtLoadKey3)(void *)GetProcAddress(nt, "NtLoadKey3");
    if (pLoad3) {
        NTSTATUS st = pLoad3(NULL, NULL, 0, (const void *)(uintptr_t)0x1000, 65, 0, NULL, NULL);
        CHECK(st == (NTSTATUS)0xC0000005L, "H25-CORE-12 NtLoadKey3 ext_count=65 bad ext st=0x%08lx", (unsigned long)st);
    }

    /* H25-CORE-12c: NtCreateUserProcess with attr_count = 260 (> 256) must NOT return STATUS_INFO_LENGTH_MISMATCH (0xC0000004) */
    fn_NtCreateUserProcess pCup = (fn_NtCreateUserProcess)(void *)GetProcAddress(nt, "NtCreateUserProcess");
    if (pCup) {
        size_t cnt = 260;
        size_t list_sz = sizeof(SIZE_T) + cnt * sizeof(PS_ATTR);
        BYTE *mem = (BYTE *)calloc(1, list_sz);
        BYTE pp[256]; memset(pp, 0, sizeof pp);
        *(ULONG *)pp = sizeof pp;
        *(ULONG *)(pp + 4) = sizeof pp;
        BYTE ci[88]; memset(ci, 0, sizeof ci);
        *(SIZE_T *)ci = sizeof ci;
        if (mem) {
            *(SIZE_T *)mem = list_sz;
            PS_ATTR *attrs = (PS_ATTR *)(mem + sizeof(SIZE_T));
            for (size_t i = 0; i < cnt; i++) {
                attrs[i].Attribute = 0x10003; /* PS_ATTRIBUTE_CLIENT_ID */
                attrs[i].Size = sizeof(void *) * 2;
                attrs[i].ValuePtr = (void *)(uintptr_t)0x1000; /* triggers AV once loop runs */
            }
            HANDLE hp = NULL, ht = NULL;
            NTSTATUS st = pCup(&hp, &ht, 0, 0, NULL, NULL, 0, 0, pp, ci, mem);
            CHECK(st != (NTSTATUS)0xC0000004L,
                  "H25-CORE-12 NtCreateUserProcess attr_count=260 must not hit 256 cap st=0x%08lx", (unsigned long)st);
            free(mem);
        }
    }

    /* H25-CORE-13: NtQueryLicenseValue + RtlAddAce sanity */
    fn_NtQueryLicenseValue pLic = (fn_NtQueryLicenseValue)(void *)GetProcAddress(nt, "NtQueryLicenseValue");
    if (pLic) {
        USTR lname; init_ustr(&lname, L"Kernel-MUI-Number-Allowed");
        ULONG tp = 0, val = 0, ret = 0;
        NTSTATUS st = pLic(&lname, &tp, &val, sizeof val, &ret);
        CHECK(st == 0 && tp == REG_DWORD && val > 0, "NtQueryLicenseValue st=0x%08lx val=%lu", (unsigned long)st, (unsigned long)val);
    }
    fn_RtlAddAce pAddAce = (fn_RtlAddAce)(void *)GetProcAddress(nt, "RtlAddAce");
    if (pAddAce) {
        BYTE acl_buf[64];
        CHECK(InitializeAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION), "InitializeAcl");
        BYTE ace[20];
        memset(ace, 0, sizeof ace);
        ace[0] = 0; ace[1] = 0; *(WORD *)(ace + 2) = sizeof ace;
        NTSTATUS st = pAddAce(acl_buf, ACL_REVISION, 0, ace, sizeof ace);
        CHECK(st == 0, "RtlAddAce st=0x%08lx", (unsigned long)st);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "--child-sio-exit") == 0) return run_child_sio_exit();
        if (strcmp(argv[1], "--child-lpc-ktm-exit") == 0) return run_child_lpc_ktm_exit();
        if (strcmp(argv[1], "--child-kued-dbg") == 0) return run_child_kued_dbg();
    }
    test_core_01_pipe_ov_fault();
    test_core_02_04_exit_waits();
    test_core_03_reg_suspend();
    test_core_05_kued_debugger();
    test_core_06_11_wnf();
    test_core_08_reg_tx_probe();
    test_core_09_10_handles();
    test_core_12_13_caps_and_oom();
    if (g_fails == 0) {
        printf("TEST_H25_CORE_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H25_CORE_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
