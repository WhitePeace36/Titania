/*
 * Regression test for Hunt-8 H8U-1:
 *  1) kernel32_ext.cpp tt_k32_enum_remote_modules (EnumerateLoadedModulesW64) requires BOTH
 *     PROCESS_QUERY_(LIMITED_)INFORMATION and PROCESS_VM_READ (not any_of).
 *  2) Single-lookup handle-rights enforcement across converted process/thread Win32 & NT APIs:
 *     denied handle -> ACCESS_DENIED, closed handle -> INVALID_HANDLE, wrong type ->
 *     INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH, pseudo-handles -1/-2 succeed.
 *  3) Concurrent close-during-operation ABA stress test: closing a SYNCHRONIZE-only process or
 *     thread handle while another thread calls a guarded API must NEVER succeed (only
 *     ACCESS_DENIED or INVALID_HANDLE).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800
#endif

typedef NTSTATUS (NTAPI *pNtSuspendThread)(HANDLE, PULONG);
typedef NTSTATUS (NTAPI *pNtResumeThread)(HANDLE, PULONG);
typedef NTSTATUS (NTAPI *pNtAlertResumeThread)(HANDLE, PULONG);
typedef NTSTATUS (NTAPI *pNtGetContextThread)(HANDLE, PCONTEXT);
typedef NTSTATUS (NTAPI *pNtSetContextThread)(HANDLE, PCONTEXT);
typedef NTSTATUS (NTAPI *pNtQueueApcThread)(HANDLE, PVOID, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *pNtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS (NTAPI *pNtTerminateProcess)(HANDLE, NTSTATUS);
typedef HRESULT (WINAPI *pGetThreadDescription)(HANDLE, PWSTR *);
typedef HRESULT (WINAPI *pSetThreadDescription)(HANDLE, PCWSTR);
typedef BOOL (WINAPI *pIsImmersiveProcess)(HANDLE);
typedef BOOL (WINAPI *pGetProcessInformation)(HANDLE, int, LPVOID, DWORD);
typedef BOOL (WINAPI *pGetProcessMitigationPolicy)(HANDLE, int, PVOID, SIZE_T);
typedef BOOL (WINAPI *pIsWow64Process2)(HANDLE, USHORT *, USHORT *);
typedef DWORD (WINAPI *pPssCaptureSnapshot)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssFreeSnapshot)(HANDLE, HANDLE);
typedef BOOL (CALLBACK *pEnumModW64)(PCWSTR, DWORD64, ULONG, PVOID);
typedef BOOL (WINAPI *pEnumerateLoadedModulesW64)(HANDLE, pEnumModW64, PVOID);

static BOOL CALLBACK count_mods_cb(PCWSTR name, DWORD64 base, ULONG sz, PVOID ctx)
{
    (void)name; (void)base; (void)sz;
    (*(int *)ctx)++;
    return TRUE;
}

static void CALLBACK dummy_apc(ULONG_PTR p) { (void)p; }

static HANDLE g_worker_stop;
static DWORD WINAPI idle_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_worker_stop, 10000);
    return 0;
}

/* ---- 1. kernel32_ext.cpp:1704 EnumerateLoadedModulesW64 QUERY vs VM_READ ---- */
static void test_enum_remote_modules_rights(void)
{
    HMODULE hDbg = LoadLibraryA("dbghelp.dll");
    pEnumerateLoadedModulesW64 pEnum = hDbg ? (pEnumerateLoadedModulesW64)GetProcAddress(hDbg, "EnumerateLoadedModulesW64") : NULL;
    CHECK(pEnum != NULL, "load dbghelp!EnumerateLoadedModulesW64");
    if (!pEnum) return;

    WCHAR self_exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");

    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"Local\\H8W3A_ChildReady");
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, L"Local\\H8W3A_ChildStop");
    CHECK(ready && stop, "CreateEventW");
    ResetEvent(ready);
    ResetEvent(stop);

    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", self_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW child failed (%lu)", GetLastError());
    if (!ok) { CloseHandle(ready); CloseHandle(stop); return; }

    DWORD wr = WaitForSingleObject(ready, 5000);
    CHECK(wr == WAIT_OBJECT_0, "child ready wait=%lu", wr);

    /* Case A: PROCESS_QUERY_INFORMATION ONLY (NO PROCESS_VM_READ) -> MUST fail with ERROR_ACCESS_DENIED! */
    HANDLE hQueryOnly = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(hQueryOnly != NULL, "OpenProcess(QUERY_INFORMATION) failed (%lu)", GetLastError());
    if (hQueryOnly) {
        int cnt = 0;
        SetLastError(0);
        BOOL r = pEnum(hQueryOnly, count_mods_cb, &cnt);
        DWORD err = GetLastError();
        CHECK(!r && err == ERROR_ACCESS_DENIED && cnt == 0,
              "EnumerateLoadedModulesW64(QUERY_ONLY): r=%d err=%lu cnt=%d (want 0, %u, 0)",
              r, err, cnt, (unsigned)ERROR_ACCESS_DENIED);
        CloseHandle(hQueryOnly);
    }

    /* Case B: PROCESS_QUERY_LIMITED_INFORMATION ONLY (NO PROCESS_VM_READ) -> MUST fail with ERROR_ACCESS_DENIED! */
    HANDLE hLimOnly = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.dwProcessId);
    CHECK(hLimOnly != NULL, "OpenProcess(QUERY_LIMITED) failed (%lu)", GetLastError());
    if (hLimOnly) {
        int cnt = 0;
        SetLastError(0);
        BOOL r = pEnum(hLimOnly, count_mods_cb, &cnt);
        DWORD err = GetLastError();
        CHECK(!r && err == ERROR_ACCESS_DENIED && cnt == 0,
              "EnumerateLoadedModulesW64(QUERY_LIMITED_ONLY): r=%d err=%lu cnt=%d (want 0, %u, 0)",
              r, err, cnt, (unsigned)ERROR_ACCESS_DENIED);
        CloseHandle(hLimOnly);
    }

    /* Case C: PROCESS_VM_READ ONLY (NO QUERY) -> MUST fail */
    HANDLE hVmOnly = OpenProcess(PROCESS_VM_READ, FALSE, pi.dwProcessId);
    CHECK(hVmOnly != NULL, "OpenProcess(VM_READ) failed (%lu)", GetLastError());
    if (hVmOnly) {
        int cnt = 0;
        SetLastError(0);
        BOOL r = pEnum(hVmOnly, count_mods_cb, &cnt);
        DWORD err = GetLastError();
        CHECK(!r && err != 0 && cnt == 0,
              "EnumerateLoadedModulesW64(VM_READ_ONLY): r=%d err=%lu cnt=%d", r, err, cnt);
        CloseHandle(hVmOnly);
    }

    /* Case D: PROCESS_QUERY_INFORMATION | PROCESS_VM_READ -> MUST succeed with >= 2 modules */
    HANDLE hBoth = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId);
    CHECK(hBoth != NULL, "OpenProcess(QUERY|VM_READ) failed (%lu)", GetLastError());
    if (hBoth) {
        int cnt = 0;
        BOOL r = pEnum(hBoth, count_mods_cb, &cnt);
        CHECK(r && cnt >= 2, "EnumerateLoadedModulesW64(QUERY|VM_READ): r=%d err=%lu cnt=%d", r, GetLastError(), cnt);
        CloseHandle(hBoth);
    }

    /* Case E: PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ -> MUST succeed with >= 2 modules */
    HANDLE hLimVm = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId);
    CHECK(hLimVm != NULL, "OpenProcess(QUERY_LIMITED|VM_READ) failed (%lu)", GetLastError());
    if (hLimVm) {
        int cnt = 0;
        BOOL r = pEnum(hLimVm, count_mods_cb, &cnt);
        CHECK(r && cnt >= 2, "EnumerateLoadedModulesW64(QUERY_LIMITED|VM_READ): r=%d err=%lu cnt=%d", r, GetLastError(), cnt);
        CloseHandle(hLimVm);
    }

    SetEvent(stop);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);
    CloseHandle(stop);
}

/* ---- 2. Process & thread rights, invalid handles, wrong types, pseudo-handles ---- */
static void test_process_and_thread_rights(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    HMODULE hU32 = LoadLibraryA("user32.dll");
    pNtSuspendThread NtSuspendThread_ = (pNtSuspendThread)GetProcAddress(hNt, "NtSuspendThread");
    pNtResumeThread NtResumeThread_ = (pNtResumeThread)GetProcAddress(hNt, "NtResumeThread");
    pNtAlertResumeThread NtAlertResumeThread_ = (pNtAlertResumeThread)GetProcAddress(hNt, "NtAlertResumeThread");
    pNtGetContextThread NtGetContextThread_ = (pNtGetContextThread)GetProcAddress(hNt, "NtGetContextThread");
    pNtSetContextThread NtSetContextThread_ = (pNtSetContextThread)GetProcAddress(hNt, "NtSetContextThread");
    pNtQueueApcThread NtQueueApcThread_ = (pNtQueueApcThread)GetProcAddress(hNt, "NtQueueApcThread");
    pNtGetNextThread NtGetNextThread_ = (pNtGetNextThread)GetProcAddress(hNt, "NtGetNextThread");
    pNtTerminateProcess NtTerminateProcess_ = (pNtTerminateProcess)GetProcAddress(hNt, "NtTerminateProcess");
    pGetThreadDescription GetThreadDescription_ = (pGetThreadDescription)GetProcAddress(hK32, "GetThreadDescription");
    pSetThreadDescription SetThreadDescription_ = (pSetThreadDescription)GetProcAddress(hK32, "SetThreadDescription");
    pIsImmersiveProcess IsImmersiveProcess_ = hU32 ? (pIsImmersiveProcess)GetProcAddress(hU32, "IsImmersiveProcess") : NULL;
    pGetProcessInformation GetProcessInformation_ = (pGetProcessInformation)GetProcAddress(hK32, "GetProcessInformation");
    pGetProcessMitigationPolicy GetProcessMitigationPolicy_ = (pGetProcessMitigationPolicy)GetProcAddress(hK32, "GetProcessMitigationPolicy");
    pIsWow64Process2 IsWow64Process2_ = (pIsWow64Process2)GetProcAddress(hK32, "IsWow64Process2");
    pPssCaptureSnapshot PssCaptureSnapshot_ = (pPssCaptureSnapshot)GetProcAddress(hK32, "PssCaptureSnapshot");
    pPssFreeSnapshot PssFreeSnapshot_ = (pPssFreeSnapshot)GetProcAddress(hK32, "PssFreeSnapshot");

    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hClosed = CreateEventW(NULL, TRUE, FALSE, NULL);
    CloseHandle(hClosed);

    HANDLE hProcSync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(hProcSync != NULL, "OpenProcess(SYNCHRONIZE)");

    DWORD code = 0, flags = 0, len = 0;
    SIZE_T wsmin = 0, wsmax = 0;
    BOOL bval = FALSE;
    DWORD_PTR pm = 0, sm = 0;
    HANDLE tok = NULL, dup = NULL, next_th = NULL;
    WCHAR path[MAX_PATH];

    /* Restricted process handle -> ERROR_ACCESS_DENIED / STATUS_ACCESS_DENIED */
    SetLastError(0); CHECK(GetProcessId(hProcSync) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessId denied");
    SetLastError(0); CHECK(!GetExitCodeProcess(hProcSync, &code) && GetLastError() == ERROR_ACCESS_DENIED, "GetExitCodeProcess denied");
    SetLastError(0); CHECK(!GetProcessWorkingSetSizeEx(hProcSync, &wsmin, &wsmax, &flags) && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessWorkingSetSizeEx denied");
    SetLastError(0); CHECK(!SetProcessWorkingSetSizeEx(hProcSync, 4096 * 64, 4096 * 256, 0) && GetLastError() == ERROR_ACCESS_DENIED, "SetProcessWorkingSetSizeEx denied");
    SetLastError(0); CHECK(!GetProcessPriorityBoost(hProcSync, &bval) && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessPriorityBoost denied");
    SetLastError(0); CHECK(!SetProcessPriorityBoost(hProcSync, FALSE) && GetLastError() == ERROR_ACCESS_DENIED, "SetProcessPriorityBoost denied");
    SetLastError(0); CHECK(!GetProcessAffinityMask(hProcSync, &pm, &sm) && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessAffinityMask denied");
    SetLastError(0); CHECK(!SetProcessAffinityMask(hProcSync, 1) && GetLastError() == ERROR_ACCESS_DENIED, "SetProcessAffinityMask denied");
    SetLastError(0); CHECK(GetPriorityClass(hProcSync) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "GetPriorityClass denied");
    SetLastError(0); CHECK(!SetPriorityClass(hProcSync, NORMAL_PRIORITY_CLASS) && GetLastError() == ERROR_ACCESS_DENIED, "SetPriorityClass denied");
    SetLastError(0); CHECK(!OpenProcessToken(hProcSync, TOKEN_QUERY, &tok) && GetLastError() == ERROR_ACCESS_DENIED, "OpenProcessToken denied");
    SetLastError(0); CHECK(!IsWow64Process(hProcSync, &bval) && GetLastError() == ERROR_ACCESS_DENIED, "IsWow64Process denied");
    /* Win11 26100 oracle (win26100_{x64,x86}.tsv p10.wow64.IsWow64Process.null_handle): NULL succeeds with LastError unchanged */
    bval = (BOOL)0x1234;
    SetLastError(12345);
    CHECK(IsWow64Process(NULL, &bval) && GetLastError() == 12345 && bval == (sizeof(void *) == 4 ? TRUE : FALSE),
          "IsWow64Process(NULL): bval=%d err=%lu", (int)bval, GetLastError());
    if (IsWow64Process2_) {
        USHORT pmach = 0xFFFF, nmach = 0xFFFF;
        SetLastError(0);
        CHECK(!IsWow64Process2_(hProcSync, &pmach, &nmach) && GetLastError() == ERROR_ACCESS_DENIED, "IsWow64Process2 denied");
        SetLastError(12345);
        CHECK(IsWow64Process2_(NULL, &pmach, &nmach) && GetLastError() == 12345 &&
              pmach == (sizeof(void *) == 4 ? 0x014C : 0) && nmach == 0x8664,
              "IsWow64Process2(NULL): pm=0x%x nm=0x%x err=%lu", pmach, nmach, GetLastError());
    }
    len = MAX_PATH;
    SetLastError(0); CHECK(!QueryFullProcessImageNameW(hProcSync, 0, path, &len) && GetLastError() == ERROR_ACCESS_DENIED, "QueryFullProcessImageNameW denied");
    SetLastError(0); CHECK(!DuplicateHandle(hProcSync, hEv, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED, "DuplicateHandle src denied");
    SetLastError(0); CHECK(!DuplicateHandle(GetCurrentProcess(), hEv, hProcSync, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && GetLastError() == ERROR_ACCESS_DENIED, "DuplicateHandle dst denied");
    SetLastError(0); CHECK(!InitializeProcessForWsWatch(hProcSync) && GetLastError() == ERROR_ACCESS_DENIED, "InitializeProcessForWsWatch denied");
    if (IsImmersiveProcess_) {
        SetLastError(0); CHECK(!IsImmersiveProcess_(hProcSync) && GetLastError() == ERROR_ACCESS_DENIED, "IsImmersiveProcess denied");
    }
    if (GetProcessInformation_) {
        DWORD prot = 0;
        SetLastError(0); CHECK(!GetProcessInformation_(hProcSync, 7 /* ProcessProtectionLevelInfo */, &prot, sizeof prot) && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessInformation denied");
    }
    if (GetProcessMitigationPolicy_) {
        BYTE dep[8];
        SetLastError(0); CHECK(!GetProcessMitigationPolicy_(hProcSync, 0 /* ProcessDEPPolicy */, dep, sizeof dep) && GetLastError() == ERROR_ACCESS_DENIED, "GetProcessMitigationPolicy denied");
    }
    if (PssCaptureSnapshot_) {
        HANDLE snap = NULL;
        CHECK(PssCaptureSnapshot_(hProcSync, 0, 0, &snap) == ERROR_ACCESS_DENIED, "PssCaptureSnapshot denied");
        HANDLE hQ = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
        if (hQ) {
            CHECK(PssCaptureSnapshot_(hQ, 0x00000001 /* PSS_CAPTURE_VA_CLONE */, 0, &snap) == ERROR_ACCESS_DENIED, "PssCaptureSnapshot VA_CLONE denied");
            CloseHandle(hQ);
        }
        if (PssCaptureSnapshot_(GetCurrentProcess(), 0, 0, &snap) == ERROR_SUCCESS && snap && PssFreeSnapshot_) {
            PssFreeSnapshot_(GetCurrentProcess(), snap);
        }
    }
    HANDLE hJob = CreateJobObjectW(NULL, NULL);
    if (hJob) {
        SetLastError(0); CHECK(!AssignProcessToJobObject(hJob, hProcSync) && GetLastError() == ERROR_ACCESS_DENIED, "AssignProcessToJobObject denied");
        SetLastError(0); CHECK(!IsProcessInJob(hProcSync, hJob, &bval) && GetLastError() == ERROR_ACCESS_DENIED, "IsProcessInJob denied");
        CloseHandle(hJob);
    }
    if (NtGetNextThread_) {
        CHECK(NtGetNextThread_(hProcSync, NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next_th) == STATUS_ACCESS_DENIED, "NtGetNextThread denied");
        CHECK(NtGetNextThread_(hEv, NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next_th) == STATUS_OBJECT_TYPE_MISMATCH, "NtGetNextThread wrong type");
        CHECK(NtGetNextThread_(GetCurrentThread(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next_th) == STATUS_OBJECT_TYPE_MISMATCH, "NtGetNextThread -2 type mismatch");
        CHECK(NtGetNextThread_(hClosed, NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next_th) == STATUS_INVALID_HANDLE, "NtGetNextThread closed");
        NTSTATUS st = NtGetNextThread_(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next_th);
        CHECK(st == STATUS_SUCCESS && next_th != NULL, "NtGetNextThread -1 st=0x%lx", (unsigned long)st);
        if (next_th) CloseHandle(next_th);
    }
    if (NtTerminateProcess_) {
        CHECK(NtTerminateProcess_(hProcSync, 0) == STATUS_ACCESS_DENIED, "NtTerminateProcess denied");
        CHECK(NtTerminateProcess_(hEv, 0) == STATUS_OBJECT_TYPE_MISMATCH, "NtTerminateProcess wrong type");
        CHECK(NtTerminateProcess_(GetCurrentThread(), 0) == STATUS_OBJECT_TYPE_MISMATCH, "NtTerminateProcess -2 type mismatch");
        CHECK(NtTerminateProcess_(hClosed, 0) == STATUS_INVALID_HANDLE, "NtTerminateProcess closed");
    }

    /* Wrong type & closed handle on Win32 process APIs */
    SetLastError(0); CHECK(GetProcessId(hEv) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetProcessId wrong type");
    SetLastError(0); CHECK(GetProcessId(hClosed) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "GetProcessId closed");
    SetLastError(0); CHECK(!GetExitCodeProcess(hEv, &code) && GetLastError() == ERROR_INVALID_HANDLE, "GetExitCodeProcess wrong type");
    SetLastError(0); CHECK(!OpenProcessToken(hEv, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE, "OpenProcessToken wrong type");

    /* Pseudo-handle -1 succeeds */
    CHECK(GetProcessId(GetCurrentProcess()) == GetCurrentProcessId(), "GetProcessId(-1)");
    CHECK(GetExitCodeProcess(GetCurrentProcess(), &code) && code == STILL_ACTIVE, "GetExitCodeProcess(-1)");
    CHECK(GetProcessWorkingSetSizeEx(GetCurrentProcess(), &wsmin, &wsmax, &flags), "GetProcessWorkingSetSizeEx(-1)");
    CHECK(GetProcessPriorityBoost(GetCurrentProcess(), &bval), "GetProcessPriorityBoost(-1)");
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm != 0 && sm != 0, "GetProcessAffinityMask(-1)");
    CHECK(GetPriorityClass(GetCurrentProcess()) != 0, "GetPriorityClass(-1)");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL, "OpenProcessToken(-1)");
    if (tok) CloseHandle(tok);

    /* Restricted thread handle */
    g_worker_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wtid = 0;
    HANDLE hWorker = CreateThread(NULL, 0, idle_worker, NULL, 0, &wtid);
    CHECK(hWorker != NULL && wtid != 0, "CreateThread worker");
    HANDLE hThrSync = OpenThread(SYNCHRONIZE, FALSE, wtid);
    CHECK(hThrSync != NULL, "OpenThread(SYNCHRONIZE)");

    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_CONTROL;
    ULONG prev = 0;

    SetLastError(0); CHECK(GetThreadId(hThrSync) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "GetThreadId denied");
    SetLastError(0); CHECK(!GetExitCodeThread(hThrSync, &code) && GetLastError() == ERROR_ACCESS_DENIED, "GetExitCodeThread denied");
    SetLastError(0); CHECK(GetThreadPriority(hThrSync) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_ACCESS_DENIED, "GetThreadPriority denied");
    SetLastError(0); CHECK(!SetThreadPriority(hThrSync, THREAD_PRIORITY_NORMAL) && GetLastError() == ERROR_ACCESS_DENIED, "SetThreadPriority denied");
    SetLastError(0); CHECK(!GetThreadPriorityBoost(hThrSync, &bval) && GetLastError() == ERROR_ACCESS_DENIED, "GetThreadPriorityBoost denied");
    SetLastError(0); CHECK(!SetThreadPriorityBoost(hThrSync, FALSE) && GetLastError() == ERROR_ACCESS_DENIED, "SetThreadPriorityBoost denied");
    SetLastError(0); CHECK(SetThreadAffinityMask(hThrSync, 1) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "SetThreadAffinityMask denied");
    SetLastError(0); CHECK(SuspendThread(hThrSync) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED, "SuspendThread denied");
    SetLastError(0); CHECK(ResumeThread(hThrSync) == (DWORD)-1 && GetLastError() == ERROR_ACCESS_DENIED, "ResumeThread denied");
    SetLastError(0); CHECK(!GetThreadContext(hThrSync, &ctx) && GetLastError() == ERROR_ACCESS_DENIED, "GetThreadContext denied");
    SetLastError(0); CHECK(!SetThreadContext(hThrSync, &ctx) && GetLastError() == ERROR_ACCESS_DENIED, "SetThreadContext denied");
    SetLastError(0); CHECK(QueueUserAPC(dummy_apc, hThrSync, 0) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "QueueUserAPC denied");
    SetLastError(0); CHECK(!OpenThreadToken(hThrSync, TOKEN_QUERY, TRUE, &tok) && GetLastError() == ERROR_ACCESS_DENIED, "OpenThreadToken denied");
    SetLastError(0); CHECK(!SetThreadToken(&hThrSync, NULL) && GetLastError() == ERROR_ACCESS_DENIED, "SetThreadToken denied");
    SetLastError(0); CHECK(!ImpersonateAnonymousToken(hThrSync) && GetLastError() == ERROR_ACCESS_DENIED, "ImpersonateAnonymousToken denied");
    SetLastError(0); CHECK(!CancelSynchronousIo(hThrSync) && GetLastError() == ERROR_ACCESS_DENIED, "CancelSynchronousIo denied");
    SetLastError(0); CHECK(!TerminateThread(hThrSync, 0) && GetLastError() == ERROR_ACCESS_DENIED, "TerminateThread denied");

    if (NtSuspendThread_) {
        CHECK(NtSuspendThread_(hThrSync, &prev) == STATUS_ACCESS_DENIED, "NtSuspendThread denied");
        CHECK(NtSuspendThread_(hEv, &prev) == STATUS_OBJECT_TYPE_MISMATCH, "NtSuspendThread wrong type");
        CHECK(NtSuspendThread_(GetCurrentProcess(), &prev) == STATUS_OBJECT_TYPE_MISMATCH, "NtSuspendThread -1 type mismatch");
        CHECK(NtSuspendThread_(hClosed, &prev) == STATUS_INVALID_HANDLE, "NtSuspendThread closed");
    }
    if (NtResumeThread_) {
        CHECK(NtResumeThread_(hThrSync, &prev) == STATUS_ACCESS_DENIED, "NtResumeThread denied");
        CHECK(NtResumeThread_(hEv, &prev) == STATUS_OBJECT_TYPE_MISMATCH, "NtResumeThread wrong type");
    }
    if (NtAlertResumeThread_) {
        CHECK(NtAlertResumeThread_(hThrSync, &prev) == STATUS_ACCESS_DENIED, "NtAlertResumeThread denied");
    }
    if (NtGetContextThread_) {
        CHECK(NtGetContextThread_(hThrSync, &ctx) == STATUS_ACCESS_DENIED, "NtGetContextThread denied");
        CHECK(NtGetContextThread_(hEv, &ctx) == STATUS_OBJECT_TYPE_MISMATCH, "NtGetContextThread wrong type");
        CHECK(NtGetContextThread_(GetCurrentProcess(), &ctx) == STATUS_OBJECT_TYPE_MISMATCH, "NtGetContextThread -1 type mismatch");
        CHECK(NtGetContextThread_(GetCurrentThread(), &ctx) == STATUS_SUCCESS, "NtGetContextThread -2");
    }
    if (NtSetContextThread_) {
        CHECK(NtSetContextThread_(hThrSync, &ctx) == STATUS_ACCESS_DENIED, "NtSetContextThread denied");
    }
    if (NtQueueApcThread_) {
        CHECK(NtQueueApcThread_(hThrSync, (PVOID)dummy_apc, NULL, NULL, NULL) == STATUS_ACCESS_DENIED, "NtQueueApcThread denied");
        CHECK(NtQueueApcThread_(hEv, (PVOID)dummy_apc, NULL, NULL, NULL) == STATUS_OBJECT_TYPE_MISMATCH, "NtQueueApcThread wrong type");
        CHECK(NtQueueApcThread_(GetCurrentThread(), NULL, NULL, NULL, NULL) == STATUS_SUCCESS, "NtQueueApcThread -2 NULL fn");
    }
    if (GetThreadDescription_ && SetThreadDescription_) {
        PWSTR desc = NULL;
        CHECK(GetThreadDescription_(hThrSync, &desc) == (HRESULT)0xD0000022L, "GetThreadDescription denied");
        CHECK(SetThreadDescription_(hThrSync, L"nope") == (HRESULT)0xD0000022L, "SetThreadDescription denied");
        CHECK(GetThreadDescription_(GetCurrentProcess(), &desc) == (HRESULT)0xD0000024L, "GetThreadDescription -1 mismatch");
        CHECK(SUCCEEDED(GetThreadDescription_(GetCurrentThread(), &desc)) && desc != NULL, "GetThreadDescription -2");
        if (desc) LocalFree(desc);
    }

    /* Pseudo-handle -2 succeeds */
    CHECK(GetThreadId(GetCurrentThread()) == GetCurrentThreadId(), "GetThreadId(-2)");
    CHECK(GetExitCodeThread(GetCurrentThread(), &code) && code == STILL_ACTIVE, "GetExitCodeThread(-2)");
    CHECK(GetThreadPriority(GetCurrentThread()) != THREAD_PRIORITY_ERROR_RETURN, "GetThreadPriority(-2)");
    CHECK(GetThreadPriorityBoost(GetCurrentThread(), &bval), "GetThreadPriorityBoost(-2)");

    SetEvent(g_worker_stop);
    WaitForSingleObject(hWorker, 5000);
    CloseHandle(hThrSync);
    CloseHandle(hWorker);
    CloseHandle(g_worker_stop);
    CloseHandle(hProcSync);
    CloseHandle(hEv);
}

/* ---- 3. Concurrent close-during-operation ABA stress test ---- */
static volatile LONG g_aba_done = 0;
static HANDLE volatile g_aba_handle = NULL;
static volatile LONG g_aba_seq = 0;

static DWORD WINAPI aba_closer_thread(LPVOID arg)
{
    (void)arg;
    LONG last_seq = 0;
    while (!InterlockedCompareExchange(&g_aba_done, 0, 0)) {
        LONG seq = InterlockedCompareExchange(&g_aba_seq, 0, 0);
        if (seq != last_seq) {
            HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_aba_handle, NULL);
            if (h) CloseHandle(h);
            last_seq = seq;
        } else {
            YieldProcessor();
        }
    }
    return 0;
}

static void test_aba_close_race(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    pNtGetContextThread NtGetContextThread_ = (pNtGetContextThread)GetProcAddress(hNt, "NtGetContextThread");
    pNtGetNextThread NtGetNextThread_ = (pNtGetNextThread)GetProcAddress(hNt, "NtGetNextThread");

    g_worker_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD wtid = 0;
    HANDLE hWorker = CreateThread(NULL, 0, idle_worker, NULL, 0, &wtid);
    CHECK(hWorker != NULL && wtid != 0, "ABA CreateThread worker");

    g_aba_done = 0;
    g_aba_handle = NULL;
    g_aba_seq = 0;
    HANDLE hCloser = CreateThread(NULL, 0, aba_closer_thread, NULL, 0, NULL);
    CHECK(hCloser != NULL, "ABA CreateThread closer");

    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    int proc_bypasses = 0, thr_bypasses = 0;
    const int ITERS = 3000;

    /* Process handle ABA race: SYNCHRONIZE-only handle closed while guarded process APIs run */
    for (int i = 0; i < ITERS; i++) {
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        if (!h) continue;
        InterlockedExchangePointer((PVOID volatile *)&g_aba_handle, h);
        InterlockedIncrement(&g_aba_seq);

        int which = i & 3;
        if (which == 0) {
            SetLastError(0);
            DWORD pid = GetProcessId(h);
            DWORD err = GetLastError();
            if (pid != 0 || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) proc_bypasses++;
        } else if (which == 1) {
            HANDLE tok = NULL;
            SetLastError(0);
            BOOL r = OpenProcessToken(h, TOKEN_QUERY, &tok);
            DWORD err = GetLastError();
            if (r || tok || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) {
                proc_bypasses++;
                if (tok) CloseHandle(tok);
            }
        } else if (which == 2) {
            HANDLE dup = NULL;
            SetLastError(0);
            BOOL r = DuplicateHandle(h, hEv, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
            DWORD err = GetLastError();
            if (r || dup || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) {
                proc_bypasses++;
                if (dup) CloseHandle(dup);
            }
        } else if (NtGetNextThread_) {
            HANDLE nth = NULL;
            NTSTATUS st = NtGetNextThread_(h, NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &nth);
            if (st == STATUS_SUCCESS || nth || (st != STATUS_ACCESS_DENIED && st != STATUS_INVALID_HANDLE)) {
                proc_bypasses++;
                if (nth) CloseHandle(nth);
            }
        }

        /* Ensure closer finished before next iteration so handles don't leak */
        HANDLE rem = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_aba_handle, NULL);
        if (rem) CloseHandle(rem);
    }

    /* Thread handle ABA race: SYNCHRONIZE-only handle closed while guarded thread APIs run */
    for (int i = 0; i < ITERS; i++) {
        HANDLE h = OpenThread(SYNCHRONIZE, FALSE, wtid);
        if (!h) continue;
        InterlockedExchangePointer((PVOID volatile *)&g_aba_handle, h);
        InterlockedIncrement(&g_aba_seq);

        int which = i & 3;
        if (which == 0) {
            SetLastError(0);
            DWORD tid = GetThreadId(h);
            DWORD err = GetLastError();
            if (tid != 0 || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) thr_bypasses++;
        } else if (which == 1) {
            SetLastError(0);
            DWORD r = QueueUserAPC(dummy_apc, h, 0);
            DWORD err = GetLastError();
            if (r != 0 || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) thr_bypasses++;
        } else if (which == 2) {
            DWORD code = 0;
            SetLastError(0);
            BOOL r = GetExitCodeThread(h, &code);
            DWORD err = GetLastError();
            if (r || (err != ERROR_ACCESS_DENIED && err != ERROR_INVALID_HANDLE)) thr_bypasses++;
        } else if (NtGetContextThread_) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_CONTROL;
            NTSTATUS st = NtGetContextThread_(h, &ctx);
            if (st == STATUS_SUCCESS || (st != STATUS_ACCESS_DENIED && st != STATUS_INVALID_HANDLE)) thr_bypasses++;
        }

        HANDLE rem = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_aba_handle, NULL);
        if (rem) CloseHandle(rem);
    }

    InterlockedExchange(&g_aba_done, 1);
    WaitForSingleObject(hCloser, 5000);
    CloseHandle(hCloser);
    SetEvent(g_worker_stop);
    WaitForSingleObject(hWorker, 5000);
    CloseHandle(hWorker);
    CloseHandle(g_worker_stop);
    CloseHandle(hEv);

    CHECK(proc_bypasses == 0, "ABA race bypassed process handle rights %d/%d times!", proc_bypasses, ITERS);
    CHECK(thr_bypasses == 0, "ABA race bypassed thread handle rights %d/%d times!", thr_bypasses, ITERS);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0) {
        HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\H8W3A_ChildReady");
        HANDLE stop = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\H8W3A_ChildStop");
        if (ready) { SetEvent(ready); CloseHandle(ready); }
        if (stop) { WaitForSingleObject(stop, 10000); CloseHandle(stop); }
        return 0;
    }

    test_enum_remote_modules_rights();
    test_process_and_thread_rights();
    test_aba_close_race();

    if (g_fail) {
        fprintf(stderr, "TEST_H8_W3A_HANDLE_ABA_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W3A_HANDLE_ABA_1440 OK\n");
    return 0;
}
