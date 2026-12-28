/*
 * test_h24_core_1440.c — Bug Hunt 24 Core NT & OS Layer regression tests.
 * Pins all 10 verified fixes (H24-CORE-01 .. H24-CORE-10):
 *   H24-CORE-01: suspend_handler clears cond_out.look on SetThreadContext PC/SP move out of tt_cond_wait_look
 *   H24-CORE-02: fls_wait_runs uses tt_cond_wait_look so ExitProcess doesn't hang on live FLS callback
 *   H24-CORE-03: tt_LocalReAlloc probes guest heap headers under MEM_BUSY (no deadlock on concurrent fault)
 *   H24-CORE-04: NtCompareObjects / CompareObjectHandles matches cross-process re-attached shared objects (o->sh->id)
 *   H24-CORE-05: EINTR-safe open() in Core NT /proc, job KILL_ON_JOB_CLOSE, CreateProcess, kuser paths
 *   H24-CORE-06: file_lock.cpp & file.cpp fault-safe ov->Internal stores + tt_ov_wake_if_needed wakes waiters
 *   H24-CORE-07: AcquireStateLock & EnterCriticalPolicySectionInternal dead-owner recovery via tt_cond_wait_look
 *   H24-CORE-08: RegisterPowerSettingNotification probes LPCGUID (ERROR_NOACCESS) & dynamic > 256 registrations
 *   H24-CORE-09: NlsConvertIntegerToString > 1024 padding + UINT_MAX wrap; LdrCreateOutOfProcessImage > 1 MiB headers
 *   H24-CORE-10: wnf.cpp start_watcher uses tt_handle_close_if (no handle-slot ABA)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_OK                ((NTSTATUS_)0x00000000L)
#define ST_PENDING           ((NTSTATUS_)0x00000103L)
#define ST_BUFFER_TOO_SMALL  ((NTSTATUS_)0xC0000023L)
#define ST_NOT_SAME_OBJECT   ((NTSTATUS_)0xC00001ACL)
#define ST_LOCK_NOT_GRANTED  ((NTSTATUS_)0xC0000054L)
#define ST_CANCELLED         ((NTSTATUS_)0xC0000120L)

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

typedef HANDLE (WINAPI *fn_OpenStateExplicit)(LPCWSTR, LPCWSTR);
typedef BOOL   (WINAPI *fn_CloseState)(HANDLE);
typedef HANDLE (WINAPI *fn_CreateStateLock)(HANDLE, LPCWSTR);
typedef BOOL   (WINAPI *fn_AcquireStateLock)(HANDLE, DWORD);
typedef BOOL   (WINAPI *fn_ReleaseStateLock)(HANDLE);
typedef BOOL   (WINAPI *fn_CloseStateLock)(HANDLE);
typedef HANDLE (WINAPI *fn_EnterCriticalPolicySectionInternal)(BOOL);
typedef BOOL   (WINAPI *fn_LeaveCriticalPolicySectionInternal)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtCompareObjects)(HANDLE, HANDLE);
typedef BOOL   (WINAPI *fn_CompareObjectHandles)(HANDLE, HANDLE);
typedef HANDLE (WINAPI *fn_RegisterPowerSettingNotification)(HANDLE, LPCGUID, DWORD);
typedef BOOL   (WINAPI *fn_UnregisterPowerSettingNotification)(HANDLE);
typedef HANDLE (WINAPI *fn_RegisterSuspendResumeNotification)(HANDLE, DWORD);
typedef BOOL   (WINAPI *fn_UnregisterSuspendResumeNotification)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NlsConvertIntegerToString)(ULONG, ULONG, ULONG, LPWSTR, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlSubscribeWnf)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlUnsubscribeWnf)(void *);

typedef struct {
    uint8_t *Buffer;
    uint8_t *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUFFER_T;

typedef struct {
    RTL_BUFFER_T HeadersBuffer;
    HANDLE ProcessHandle;
    uint64_t DllHandle;
    ULONG Flags;
} LDR_OUT_OF_PROCESS_IMAGE_T;

typedef NTSTATUS_ (WINAPI *fn_LdrCreateOutOfProcessImage)(ULONG, HANDLE, uint64_t, LDR_OUT_OF_PROCESS_IMAGE_T *);
typedef void      (WINAPI *fn_LdrDestroyOutOfProcessImage)(LDR_OUT_OF_PROCESS_IMAGE_T *);

/* ---- Child modes ---- */

static HANDLE g_child_ev_in_cb = NULL;
static HANDLE g_child_ev_freeing = NULL;
static DWORD  g_child_fls_slot = FLS_OUT_OF_INDEXES;

static void WINAPI child_fls_cb(void *val)
{
    (void)val;
    if (g_child_ev_in_cb) SetEvent(g_child_ev_in_cb);
    Sleep(60000);
}

static DWORD WINAPI child_fls_runner(void *arg)
{
    (void)arg;
    FlsSetValue(g_child_fls_slot, (void *)(uintptr_t)0x1234);
    return 0; /* exiting triggers child_fls_cb */
}

static DWORD WINAPI child_fls_freer(void *arg)
{
    (void)arg;
    WaitForSingleObject(g_child_ev_in_cb, 5000);
    SetEvent(g_child_ev_freeing);
    FlsFree(g_child_fls_slot);
    return 0;
}

static int run_child_fls_exit(void)
{
    g_child_ev_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_child_ev_freeing = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_child_fls_slot = FlsAlloc(child_fls_cb);
    if (g_child_fls_slot == FLS_OUT_OF_INDEXES) ExitProcess(99);
    HANDLE tA = CreateThread(NULL, 0, child_fls_runner, NULL, 0, NULL);
    HANDLE tB = CreateThread(NULL, 0, child_fls_freer, NULL, 0, NULL);
    if (!tA || !tB) ExitProcess(98);
    WaitForSingleObject(g_child_ev_freeing, 5000);
    Sleep(40); /* let tB park in fls_wait_runs -> tt_cond_wait_look */
    ExitProcess(42);
    return 42;
}

static int run_child_hold(void)
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    char b = 0;
    DWORD nr = 0;
    (void)ReadFile(hIn, &b, 1, &nr, NULL);
    return 0;
}

/* ---- H24-CORE-01: SetThreadContext PC/SP move out of tt_cond_wait_look ---- */

static HANDLE g_h01_landed = NULL;
static uint8_t __attribute__((aligned(16))) g_h01_stack[65536];

static void h01_landing(void)
{
    SetEvent(g_h01_landed);
    ExitThread(0x11);
}

static void test_h01_suspend_look_move(HMODULE kb)
{
    fn_EnterCriticalPolicySectionInternal pEnterGP =
        (fn_EnterCriticalPolicySectionInternal)(void *)GetProcAddress(kb, "EnterCriticalPolicySectionInternal");
    fn_LeaveCriticalPolicySectionInternal pLeaveGP =
        (fn_LeaveCriticalPolicySectionInternal)(void *)GetProcAddress(kb, "LeaveCriticalPolicySectionInternal");
    if (!pEnterGP || !pLeaveGP) {
        CHECK(0, "H24-CORE-01: missing EnterCriticalPolicySectionInternal");
        return;
    }

    /* Hold machine=TRUE GP section on main thread so child threads started directly at
     * pEnterGP (no PE caller frame -> !at_pe in suspend_handler) park in tt_cond_wait_look. */
    HANDLE sec = pEnterGP(TRUE);
    CHECK(sec != NULL, "H24-CORE-01: main entered GP section");

    g_h01_landed = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int iter = 0; iter < 2; iter++) {
        ResetEvent(g_h01_landed);
        HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(void *)pEnterGP, (void *)(uintptr_t)1, 0, NULL);
        CHECK(th != NULL, "H24-CORE-01[%d]: CreateThread", iter);
        Sleep(35); /* park thread in tt_cond_wait_look */

        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "H24-CORE-01[%d]: SuspendThread", iter);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(th, &ctx), "H24-CORE-01[%d]: GetThreadContext", iter);
#ifdef _WIN64
        ctx.Rip = (DWORD64)(uintptr_t)&h01_landing;
        ctx.Rsp = (((DWORD64)(uintptr_t)(g_h01_stack + sizeof(g_h01_stack) - 64)) & ~(DWORD64)15) - 8;
#else
        ctx.Eip = (DWORD)(uintptr_t)&h01_landing;
        ctx.Esp = (((DWORD)(uintptr_t)(g_h01_stack + sizeof(g_h01_stack) - 64)) & ~(DWORD)15) - 4;
#endif
        CHECK(SetThreadContext(th, &ctx), "H24-CORE-01[%d]: SetThreadContext", iter);
        CHECK(ResumeThread(th) != (DWORD)-1, "H24-CORE-01[%d]: ResumeThread", iter);

        DWORD w = WaitForSingleObject(th, 3000);
        DWORD ec = 0;
        GetExitCodeThread(th, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0x11 && WaitForSingleObject(g_h01_landed, 0) == WAIT_OBJECT_0,
              "H24-CORE-01[%d]: moved thread landed cleanly (w=%lu ec=0x%lx)", iter, (unsigned long)w, (unsigned long)ec);
        if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
        CloseHandle(th);
    }

    /* Release and verify normal wake on tt_cond_wait_look still works cleanly */
    CHECK(pLeaveGP(sec), "H24-CORE-01: main left GP section");
    HANDLE sec2 = pEnterGP(TRUE);
    CHECK(sec2 != NULL && pLeaveGP(sec2), "H24-CORE-01: re-enter/leave GP section after move");
    CloseHandle(g_h01_landed);
}

/* ---- H24-CORE-02: fls_wait_runs wakes on ExitProcess ---- */

static void test_h02_fls_exit_process(void)
{
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --child-fls-exit", exe);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    ULONGLONG t0 = GetTickCount64();
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "H24-CORE-02: spawn child-fls-exit");
    if (!ok) return;

    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    ULONGLONG dt = GetTickCount64() - t0;
    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(w == WAIT_OBJECT_0 && ec == 42 && dt < 2500,
          "H24-CORE-02: ExitProcess with live FLS callback + FlsFree exited cleanly (w=%lu ec=%lu dt=%llums)",
          (unsigned long)w, (unsigned long)ec, (unsigned long long)dt);
    if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- H24-CORE-03: LocalReAlloc fault under MEM_BUSY ---- */

static volatile LONG g_h03_active = 0;
static volatile LONG g_h03_faults = 0;
static volatile LONG g_h03_stop = 0;
static volatile DWORD g_h03_last_code = 0;
static volatile uintptr_t g_h03_last_addr = 0;
static void *g_h03_page = NULL;
static SIZE_T g_h03_page_sz = 4096;

static LONG CALLBACK h03_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (InterlockedCompareExchange(&g_h03_active, 1, 1) &&
        (code == EXCEPTION_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION) &&
        g_h03_page) {
        g_h03_last_code = code;
        g_h03_last_addr = ep->ExceptionRecord->NumberParameters >= 2
                        ? (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1] : 0;
        DWORD oldp = 0;
        VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&g_h03_faults);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI h03_toggler(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_h03_stop, 0, 0)) {
        DWORD oldp = 0;
        VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_NOACCESS, &oldp);
        Sleep(0);
        VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_h03_local_realloc_fault(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, h03_veh);
    CHECK(vh != NULL, "H24-CORE-03: AddVectoredExceptionHandler");

    /* Dedicated large HEAP_PRIVATE VBLK backing so PAGE_NOACCESS never affects other allocations */
    HLOCAL h = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 256 * 1024);
    CHECK(h != NULL, "H24-CORE-03: LocalAlloc 256 KiB");
    if (!h) { RemoveVectoredExceptionHandler(vh); return; }

    void *p = LocalLock(h);
    CHECK(p != NULL, "H24-CORE-03: LocalLock");
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    VirtualQuery(p, &mbi, sizeof(mbi));
    /* Header sits just before p inside mbi.AllocationBase */
    uintptr_t hdr_pg = ((uintptr_t)p - 64) & ~(uintptr_t)0xFFFu;
    g_h03_page = (void *)hdr_pg;
    g_h03_page_sz = 4096;
    LocalUnlock(h);

    /* Deterministic PAGE_NOACCESS fault on header page: verify code + ExceptionInformation[1] */
    InterlockedExchange(&g_h03_faults, 0);
    g_h03_last_code = 0;
    g_h03_last_addr = 0;
    InterlockedExchange(&g_h03_active, 1);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_NOACCESS, &oldp), "H24-CORE-03: VirtualProtect NOACCESS");
    HLOCAL h2 = LocalReAlloc(h, 192 * 1024, LMEM_MOVEABLE);
    CHECK(h2 == h && InterlockedCompareExchange(&g_h03_faults, 0, 0) > 0 &&
          g_h03_last_code == EXCEPTION_ACCESS_VIOLATION &&
          g_h03_last_addr >= hdr_pg && g_h03_last_addr < hdr_pg + 4096,
          "H24-CORE-03: NOACCESS fault recovered with exact addr (h2=%p faults=%ld code=0x%lx addr=%p pg=%p)",
          h2, (long)g_h03_faults, (unsigned long)g_h03_last_code, (void *)g_h03_last_addr, g_h03_page);

    /* Deterministic PAGE_GUARD fault on header page: verify STATUS_GUARD_PAGE_VIOLATION + addr */
    InterlockedExchange(&g_h03_faults, 0);
    g_h03_last_code = 0;
    g_h03_last_addr = 0;
    CHECK(VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_READWRITE | PAGE_GUARD, &oldp), "H24-CORE-03: VirtualProtect PAGE_GUARD");
    HLOCAL h3 = LocalReAlloc(h, 208 * 1024, LMEM_MOVEABLE);
    CHECK(h3 == h && InterlockedCompareExchange(&g_h03_faults, 0, 0) > 0 &&
          g_h03_last_code == STATUS_GUARD_PAGE_VIOLATION &&
          g_h03_last_addr >= hdr_pg && g_h03_last_addr < hdr_pg + 4096,
          "H24-CORE-03: PAGE_GUARD fault raised STATUS_GUARD_PAGE_VIOLATION with exact addr (h3=%p code=0x%lx addr=%p pg=%p)",
          h3, (unsigned long)g_h03_last_code, (void *)g_h03_last_addr, g_h03_page);

    /* Concurrent VirtualProtect race during repeated in-place/move LocalReAlloc */
    InterlockedExchange(&g_h03_stop, 0);
    HANDLE tog = CreateThread(NULL, 0, h03_toggler, NULL, 0, NULL);
    for (int i = 0; i < 150; i++) {
        SIZE_T nsz = (i & 1) ? (220 * 1024) : (180 * 1024);
        HLOCAL r = LocalReAlloc(h, nsz, LMEM_MOVEABLE);
        if (r != h) {
            CHECK(0, "H24-CORE-03: race iter %d LocalReAlloc failed gle=%lu", i, (unsigned long)GetLastError());
            break;
        }
    }
    InterlockedExchange(&g_h03_stop, 1);
    WaitForSingleObject(tog, 3000);
    CloseHandle(tog);
    VirtualProtect(g_h03_page, g_h03_page_sz, PAGE_READWRITE, &oldp);
    InterlockedExchange(&g_h03_active, 0);

    /* Verify handle is NOT stuck MEM_BUSY */
    SIZE_T sz = LocalSize(h);
    void *p2 = LocalLock(h);
    CHECK(sz >= 180 * 1024 && p2 != NULL, "H24-CORE-03: post-fault LocalSize/LocalLock healthy (sz=%lu)", (unsigned long)sz);
    if (p2) LocalUnlock(h);
    CHECK(LocalFree(h) == NULL, "H24-CORE-03: LocalFree succeeded");
    RemoveVectoredExceptionHandler(vh);
}

/* ---- H24-CORE-04: NtCompareObjects / CompareObjectHandles on cross-process shared objects ---- */

static void test_h04_compare_shared_objects(HMODULE ntdll, HMODULE kb)
{
    fn_NtCompareObjects pNtCompare = (fn_NtCompareObjects)(void *)GetProcAddress(ntdll, "NtCompareObjects");
    fn_CompareObjectHandles pCompare = (fn_CompareObjectHandles)(void *)GetProcAddress(kb, "CompareObjectHandles");
    CHECK(pNtCompare && pCompare, "H24-CORE-04: resolved NtCompareObjects + CompareObjectHandles");
    if (!pNtCompare || !pCompare) return;

    HANDLE hPipeR = NULL, hPipeW = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    CHECK(CreatePipe(&hPipeR, &hPipeW, &sa, 0), "H24-CORE-04: CreatePipe");
    SetHandleInformation(hPipeW, HANDLE_FLAG_INHERIT, 0);

    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --child-hold", exe);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hPipeR;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&pi, 0, sizeof(pi));

    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hPipeR);
    CHECK(ok, "H24-CORE-04: spawn child-hold");
    if (!ok) { CloseHandle(hPipeW); return; }

    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hEvOther = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hMx = CreateMutexW(NULL, FALSE, NULL);
    HANDLE hSem = CreateSemaphoreW(NULL, 1, 4, NULL);
    HANDLE hTm = CreateWaitableTimerW(NULL, TRUE, NULL);

    HANDLE objs[4] = { hEv, hMx, hSem, hTm };
    const char *names[4] = { "Event", "Mutex", "Semaphore", "Timer" };
    HANDLE backs[4] = { NULL, NULL, NULL, NULL };

    for (int i = 0; i < 4; i++) {
        HANDLE remote_h = NULL, back_h = NULL;
        BOOL d1 = DuplicateHandle(GetCurrentProcess(), objs[i], pi.hProcess, &remote_h, 0, FALSE, DUPLICATE_SAME_ACCESS);
        BOOL d2 = d1 && DuplicateHandle(pi.hProcess, remote_h, GetCurrentProcess(), &back_h, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CHECK(d1 && d2 && back_h != NULL && back_h != objs[i],
              "H24-CORE-04: round-trip dup %s (d1=%d d2=%d)", names[i], d1, d2);
        if (d2) {
            NTSTATUS_ st = pNtCompare(objs[i], back_h);
            BOOL cmp = pCompare(objs[i], back_h);
            CHECK(st == ST_OK && cmp == TRUE,
                  "H24-CORE-04: %s cross-process re-attached matches (st=0x%08lx cmp=%d)",
                  names[i], (unsigned long)st, cmp);
            backs[i] = back_h;
        }
    }

    /* Negative checks: distinct objects must NOT compare equal */
    CHECK(pNtCompare(hEv, hEvOther) == ST_NOT_SAME_OBJECT && !pCompare(hEv, hEvOther),
          "H24-CORE-04: distinct events do not match");
    if (backs[0] && backs[1]) {
        CHECK(pNtCompare(backs[0], backs[1]) == ST_NOT_SAME_OBJECT && !pCompare(backs[0], backs[1]),
              "H24-CORE-04: event vs mutex do not match");
    }

    /* Named shared event opened via OpenEventW */
    WCHAR nm[64];
    swprintf(nm, sizeof(nm) / sizeof(nm[0]), L"Local\\tt_h24_cmp_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hNamed1 = CreateEventW(NULL, TRUE, FALSE, nm);
    HANDLE hNamed2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, nm);
    CHECK(hNamed1 && hNamed2 && pNtCompare(hNamed1, hNamed2) == ST_OK && pCompare(hNamed1, hNamed2),
          "H24-CORE-04: named event CreateEventW vs OpenEventW matches");
    if (hNamed1) CloseHandle(hNamed1);
    if (hNamed2) CloseHandle(hNamed2);

    for (int i = 0; i < 4; i++) {
        if (backs[i]) CloseHandle(backs[i]);
        if (objs[i]) CloseHandle(objs[i]);
    }
    CloseHandle(hEvOther);

    CloseHandle(hPipeW); /* signals child-hold to exit */
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* ---- H24-CORE-05: EINTR-safe open() in /proc, job KILL_ON_JOB_CLOSE, kuser ---- */

static volatile LONG g_h05_stop = 0;
static volatile LONG g_h05_errs = 0;

static DWORD WINAPI h05_worker(void *arg)
{
    HANDLE hJob = (HANDLE)arg;
    FILETIME ct, et, kt, ut;
    BOOL wow = FALSE;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION jbai;
    while (!InterlockedCompareExchange(&g_h05_stop, 0, 0)) {
        if (!GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut))
            InterlockedIncrement(&g_h05_errs);
        if (!IsWow64Process(GetCurrentProcess(), &wow))
            InterlockedIncrement(&g_h05_errs);
        if (hJob && !QueryInformationJobObject(hJob, JobObjectBasicAccountingInformation, &jbai, sizeof(jbai), NULL))
            InterlockedIncrement(&g_h05_errs);
        (void)GetTickCount64();
    }
    return 0;
}

static void test_h05_eintr_open_paths(void)
{
    HANDLE hJob = CreateJobObjectW(NULL, NULL);
    CHECK(hJob != NULL, "H24-CORE-05: CreateJobObjectW");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)),
          "H24-CORE-05: set KILL_ON_JOB_CLOSE");

    HANDLE hPipeR = NULL, hPipeW = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    CreatePipe(&hPipeR, &hPipeW, &sa, 0);
    SetHandleInformation(hPipeW, HANDLE_FLAG_INHERIT, 0);

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --child-hold", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hPipeR;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hPipeR);
    CHECK(ok, "H24-CORE-05: spawn child for job");
    if (ok) {
        CHECK(AssignProcessToJobObject(hJob, pi.hProcess), "H24-CORE-05: AssignProcessToJobObject");
    }

    /* Signal storm (Suspend/Resume) while worker queries /proc/stat & job stats */
    InterlockedExchange(&g_h05_stop, 0);
    InterlockedExchange(&g_h05_errs, 0);
    HANDLE wt = CreateThread(NULL, 0, h05_worker, hJob, 0, NULL);
    for (int i = 0; i < 25; i++) {
        if (SuspendThread(wt) != (DWORD)-1) ResumeThread(wt);
        Sleep(1);
    }
    InterlockedExchange(&g_h05_stop, 1);
    WaitForSingleObject(wt, 3000);
    CloseHandle(wt);
    CHECK(InterlockedCompareExchange(&g_h05_errs, 0, 0) == 0,
          "H24-CORE-05: zero /proc/job query errors under signal storm (errs=%ld)", (long)g_h05_errs);

    /* Close job -> child must be killed by KILL_ON_JOB_CLOSE */
    CloseHandle(hJob);
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 3000);
        CHECK(w == WAIT_OBJECT_0, "H24-CORE-05: KILL_ON_JOB_CLOSE killed child promptly (w=%lu)", (unsigned long)w);
        if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hPipeW);
}

/* ---- H24-CORE-06: file.cpp read_refused & file_lock.cpp ov->Internal wake + fault safety ---- */

typedef struct {
    HANDLE hFile;
    OVERLAPPED *ov;
    BOOL ok;
    DWORD gle;
} h06_ctx;

static DWORD WINAPI h06_gor_waiter(void *arg)
{
    h06_ctx *c = (h06_ctx *)arg;
    DWORD got = 0;
    c->ok = GetOverlappedResult(c->hFile, c->ov, &got, TRUE);
    c->gle = GetLastError();
    return 0;
}

static DWORD WINAPI h06_lock_waiter(void *arg)
{
    h06_ctx *c = (h06_ctx *)arg;
    c->ok = LockFileEx(c->hFile, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, c->ov);
    c->gle = GetLastError();
    return 0;
}

static void test_h06_ov_wake_and_fault(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%lsh24_core06_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());

    HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "H24-CORE-06: temp file handles");
    if (h1 == INVALID_HANDLE_VALUE || h2 == INVALID_HANDLE_VALUE) return;

    DWORD nw = 0;
    char seed[32] = "0123456789abcdef0123456789abcde";
    WriteFile(h1, seed, 32, &nw, NULL);
    CHECK(LockFile(h1, 0, 0, 16, 0), "H24-CORE-06: LockFile on h1");

    /* Part A: file.cpp read_refused wakes GetOverlappedResult sleeping on ov->Internal */
    OVERLAPPED *ov = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ov != NULL, "H24-CORE-06: VirtualAlloc ov");
    memset(ov, 0, sizeof(*ov));
    ov->Internal = (ULONG_PTR)(DWORD)ST_PENDING;

    h06_ctx gctx = { h2, ov, FALSE, 0 };
    HANDLE tg = CreateThread(NULL, 0, h06_gor_waiter, &gctx, 0, NULL);
    Sleep(35); /* let GetOverlappedResult park in tt_ov_wait_sync */
    char rbuf[16];
    DWORD nr = 0;
    BOOL rok = ReadFile(h2, rbuf, 16, &nr, ov);
    DWORD rgle = GetLastError();
    CHECK(!rok && rgle == ERROR_LOCK_VIOLATION && (DWORD)ov->Internal == (DWORD)ST_LOCK_NOT_GRANTED,
          "H24-CORE-06A: ReadFile locked refused (ok=%d gle=%lu int=0x%lx)",
          rok, (unsigned long)rgle, (unsigned long)ov->Internal);
    DWORD wg = WaitForSingleObject(tg, 2000);
    CHECK(wg == WAIT_OBJECT_0, "H24-CORE-06A: GetOverlappedResult woke from read_refused (w=%lu)", (unsigned long)wg);
    if (wg != WAIT_OBJECT_0) TerminateThread(tg, 1);
    CloseHandle(tg);

    /* Part B: file_lock.cpp CancelSynchronousIo wakes GetOverlappedResult on non-overlapped handle */
    memset(ov, 0, sizeof(*ov));
    ov->Internal = (ULONG_PTR)(DWORD)ST_PENDING;
    h06_ctx wctx = { h2, ov, FALSE, 0 };
    h06_ctx gctx2 = { h2, ov, FALSE, 0 };
    HANDLE tw = CreateThread(NULL, 0, h06_lock_waiter, &wctx, 0, NULL);
    HANDLE tg2 = CreateThread(NULL, 0, h06_gor_waiter, &gctx2, 0, NULL);
    Sleep(40);
    CHECK(CancelSynchronousIo(tw), "H24-CORE-06B: CancelSynchronousIo");
    DWORD ww = WaitForSingleObject(tw, 2000);
    DWORD wg2 = WaitForSingleObject(tg2, 2000);
    CHECK(ww == WAIT_OBJECT_0 && !wctx.ok && wctx.gle == ERROR_OPERATION_ABORTED &&
          (DWORD)ov->Internal == (DWORD)ST_CANCELLED,
          "H24-CORE-06B: LockFileEx cancelled cleanly (w=%lu ok=%d gle=%lu int=0x%lx)",
          (unsigned long)ww, wctx.ok, (unsigned long)wctx.gle, (unsigned long)ov->Internal);
    CHECK(wg2 == WAIT_OBJECT_0, "H24-CORE-06B: GetOverlappedResult woke on LockFileEx cancel (w=%lu)", (unsigned long)wg2);
    if (ww != WAIT_OBJECT_0) TerminateThread(tw, 1);
    if (wg2 != WAIT_OBJECT_0) TerminateThread(tg2, 1);
    CloseHandle(tw);
    CloseHandle(tg2);

    /* Part C: file_lock.cpp PAGE_NOACCESS ov on CancelSynchronousIo must not crash */
    memset(ov, 0, sizeof(*ov));
    h06_ctx wctx3 = { h2, ov, FALSE, 0 };
    HANDLE tw3 = CreateThread(NULL, 0, h06_lock_waiter, &wctx3, 0, NULL);
    Sleep(40);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ov, 4096, PAGE_NOACCESS, &oldp), "H24-CORE-06C: VirtualProtect ov NOACCESS");
    CHECK(CancelSynchronousIo(tw3), "H24-CORE-06C: CancelSynchronousIo with NOACCESS ov");
    DWORD ww3 = WaitForSingleObject(tw3, 2000);
    CHECK(ww3 == WAIT_OBJECT_0 && !wctx3.ok && wctx3.gle == ERROR_OPERATION_ABORTED,
          "H24-CORE-06C: LockFileEx survived NOACCESS ov on cancel (w=%lu ok=%d gle=%lu)",
          (unsigned long)ww3, wctx3.ok, (unsigned long)wctx3.gle);
    if (ww3 != WAIT_OBJECT_0) TerminateThread(tw3, 1);
    CloseHandle(tw3);

    VirtualProtect(ov, 4096, PAGE_READWRITE, &oldp);
    VirtualFree(ov, 0, MEM_RELEASE);
    UnlockFile(h1, 0, 0, 16, 0);
    CloseHandle(h2);
    CloseHandle(h1);
    DeleteFileW(path);
}

/* ---- H24-CORE-07: AcquireStateLock & EnterCriticalPolicySectionInternal dead-owner recovery ---- */

typedef struct {
    fn_AcquireStateLock pAcq;
    fn_ReleaseStateLock pRel;
    HANDLE lock;
    HANDLE ev_held;
    DWORD timeout;
    BOOL ok;
} h07_sl_ctx;

static DWORD WINAPI h07_sl_holder(void *arg)
{
    h07_sl_ctx *c = (h07_sl_ctx *)arg;
    if (c->pAcq(c->lock, INFINITE)) {
        SetEvent(c->ev_held);
        Sleep(60000);
    }
    return 0;
}

static DWORD WINAPI h07_sl_waiter(void *arg)
{
    h07_sl_ctx *c = (h07_sl_ctx *)arg;
    c->ok = c->pAcq(c->lock, c->timeout);
    if (c->ok) c->pRel(c->lock);
    return 0;
}

typedef struct {
    fn_EnterCriticalPolicySectionInternal pEnter;
    fn_LeaveCriticalPolicySectionInternal pLeave;
    HANDLE ev_held;
    BOOL ok;
} h07_gp_ctx;

static DWORD WINAPI h07_gp_holder(void *arg)
{
    h07_gp_ctx *c = (h07_gp_ctx *)arg;
    if (c->pEnter(FALSE)) {
        SetEvent(c->ev_held);
        Sleep(60000);
    }
    return 0;
}

static DWORD WINAPI h07_gp_waiter(void *arg)
{
    h07_gp_ctx *c = (h07_gp_ctx *)arg;
    HANDLE sec = c->pEnter(FALSE);
    c->ok = (sec != NULL) && c->pLeave(sec);
    return 0;
}

static void test_h07_dead_owner_recovery(HMODULE kb)
{
    fn_OpenStateExplicit pOpen = (fn_OpenStateExplicit)(void *)GetProcAddress(kb, "OpenStateExplicit");
    fn_CloseState pClose = (fn_CloseState)(void *)GetProcAddress(kb, "CloseState");
    fn_CreateStateLock pCreateLock = (fn_CreateStateLock)(void *)GetProcAddress(kb, "CreateStateLock");
    fn_AcquireStateLock pAcq = (fn_AcquireStateLock)(void *)GetProcAddress(kb, "AcquireStateLock");
    fn_ReleaseStateLock pRel = (fn_ReleaseStateLock)(void *)GetProcAddress(kb, "ReleaseStateLock");
    fn_CloseStateLock pCloseLock = (fn_CloseStateLock)(void *)GetProcAddress(kb, "CloseStateLock");
    fn_EnterCriticalPolicySectionInternal pEnterGP =
        (fn_EnterCriticalPolicySectionInternal)(void *)GetProcAddress(kb, "EnterCriticalPolicySectionInternal");
    fn_LeaveCriticalPolicySectionInternal pLeaveGP =
        (fn_LeaveCriticalPolicySectionInternal)(void *)GetProcAddress(kb, "LeaveCriticalPolicySectionInternal");

    /* StateLock INFINITE and finite timeout recovery */
    HANDLE st = pOpen(NULL, L"Titania.H24Core07_1234567890abc");
    HANDLE lk = pCreateLock(st, L"dead_owner_lk");
    DWORD timeouts[2] = { INFINITE, 10000 };
    for (int i = 0; i < 2; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        h07_sl_ctx hc = { pAcq, pRel, lk, ev, INFINITE, FALSE };
        h07_sl_ctx wc = { pAcq, pRel, lk, NULL, timeouts[i], FALSE };
        HANDLE thH = CreateThread(NULL, 0, h07_sl_holder, &hc, 0, NULL);
        WaitForSingleObject(ev, 3000);
        HANDLE thW = CreateThread(NULL, 0, h07_sl_waiter, &wc, 0, NULL);
        Sleep(35);
        ULONGLONG t0 = GetTickCount64();
        TerminateThread(thH, 1);
        WaitForSingleObject(thH, 2000);
        DWORD ww = WaitForSingleObject(thW, 2000);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(ww == WAIT_OBJECT_0 && wc.ok && dt < 1500,
              "H24-CORE-07: StateLock dead-owner recovery [%d] (w=%lu ok=%d dt=%llums)",
              i, (unsigned long)ww, wc.ok, (unsigned long long)dt);
        if (ww != WAIT_OBJECT_0) TerminateThread(thW, 1);
        CloseHandle(thH);
        CloseHandle(thW);
        CloseHandle(ev);
    }
    pCloseLock(lk);
    pClose(st);

    /* CriticalPolicySectionInternal dead-owner recovery */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    h07_gp_ctx ghc = { pEnterGP, pLeaveGP, ev, FALSE };
    h07_gp_ctx gwc = { pEnterGP, pLeaveGP, NULL, FALSE };
    HANDLE thH = CreateThread(NULL, 0, h07_gp_holder, &ghc, 0, NULL);
    WaitForSingleObject(ev, 3000);
    HANDLE thW = CreateThread(NULL, 0, h07_gp_waiter, &gwc, 0, NULL);
    Sleep(35);
    ULONGLONG t0 = GetTickCount64();
    TerminateThread(thH, 1);
    WaitForSingleObject(thH, 2000);
    DWORD ww = WaitForSingleObject(thW, 2000);
    ULONGLONG dt = GetTickCount64() - t0;
    CHECK(ww == WAIT_OBJECT_0 && gwc.ok && dt < 1500,
          "H24-CORE-07: CriticalPolicySectionInternal dead-owner recovery (w=%lu ok=%d dt=%llums)",
          (unsigned long)ww, gwc.ok, (unsigned long long)dt);
    if (ww != WAIT_OBJECT_0) TerminateThread(thW, 1);
    CloseHandle(thH);
    CloseHandle(thW);
    CloseHandle(ev);
}

/* ---- H24-CORE-08: RegisterPowerSettingNotification probe + > 256 registrations ---- */

static void test_h08_power_notifications(void)
{
    HMODULE u32 = LoadLibraryW(L"user32.dll");
    fn_RegisterPowerSettingNotification pRegPwr =
        (fn_RegisterPowerSettingNotification)(void *)GetProcAddress(u32, "RegisterPowerSettingNotification");
    fn_UnregisterPowerSettingNotification pUnregPwr =
        (fn_UnregisterPowerSettingNotification)(void *)GetProcAddress(u32, "UnregisterPowerSettingNotification");
    fn_RegisterSuspendResumeNotification pRegSusp =
        (fn_RegisterSuspendResumeNotification)(void *)GetProcAddress(u32, "RegisterSuspendResumeNotification");
    fn_UnregisterSuspendResumeNotification pUnregSusp =
        (fn_UnregisterSuspendResumeNotification)(void *)GetProcAddress(u32, "UnregisterSuspendResumeNotification");
    CHECK(pRegPwr && pUnregPwr && pRegSusp && pUnregSusp, "H24-CORE-08: resolved power notification APIs");
    if (!pRegPwr || !pUnregPwr || !pRegSusp || !pUnregSusp) return;

    void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    SetLastError(0);
    HANDLE hBad = pRegPwr((HANDLE)(uintptr_t)0x1234, (LPCGUID)bad, DEVICE_NOTIFY_SERVICE_HANDLE);
    CHECK(hBad == NULL && GetLastError() == ERROR_NOACCESS,
          "H24-CORE-08: NOACCESS LPCGUID -> ERROR_NOACCESS (h=%p gle=%lu)", hBad, (unsigned long)GetLastError());
    SetLastError(0);
    HANDLE hNull = pRegPwr((HANDLE)(uintptr_t)0x1234, NULL, DEVICE_NOTIFY_SERVICE_HANDLE);
    CHECK(hNull == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "H24-CORE-08: NULL LPCGUID -> ERROR_INVALID_PARAMETER (h=%p gle=%lu)", hNull, (unsigned long)GetLastError());
    VirtualFree(bad, 0, MEM_RELEASE);

    /* Register > 256 power setting notifications (old cap was 256) */
    static const GUID kMonitorOn = { 0x02731015, 0x4510, 0x4526, { 0x99, 0xe6, 0xe5, 0xa1, 0x7e, 0xbd, 0x1a, 0xea } };
    enum { NREG = 300 };
    HANDLE hs[NREG];
    int ok_reg = 0;
    for (int i = 0; i < NREG; i++) {
        hs[i] = pRegPwr((HANDLE)(uintptr_t)0x1234, &kMonitorOn, DEVICE_NOTIFY_SERVICE_HANDLE);
        if (hs[i]) ok_reg++;
    }
    CHECK(ok_reg == NREG, "H24-CORE-08: registered %d/%d power setting notifications (> 256)", ok_reg, NREG);

    int ok_unreg = 0;
    for (int i = 0; i < NREG; i++) {
        if (hs[i] && pUnregPwr(hs[i])) ok_unreg++;
    }
    CHECK(ok_unreg == NREG, "H24-CORE-08: unregistered %d/%d power setting notifications", ok_unreg, NREG);
    SetLastError(0);
    CHECK(!pUnregPwr(hs[0]) && GetLastError() == ERROR_INVALID_HANDLE,
          "H24-CORE-08: double unregister -> ERROR_INVALID_HANDLE");

    /* Register > 256 suspend/resume notifications too */
    int ok_sreg = 0, ok_sunreg = 0;
    for (int i = 0; i < NREG; i++) {
        hs[i] = pRegSusp(NULL, DEVICE_NOTIFY_WINDOW_HANDLE);
        if (hs[i]) ok_sreg++;
    }
    for (int i = 0; i < NREG; i++) {
        if (hs[i] && pUnregSusp(hs[i])) ok_sunreg++;
    }
    CHECK(ok_sreg == NREG && ok_sunreg == NREG,
          "H24-CORE-08: suspend/resume > 256 reg=%d unreg=%d", ok_sreg, ok_sunreg);
}

/* ---- H24-CORE-09: NlsConvertIntegerToString & LdrCreateOutOfProcessImage artificial caps ---- */

static void test_h09_artificial_caps(HMODULE ntdll, HMODULE kb)
{
    fn_NlsConvertIntegerToString pNls =
        (fn_NlsConvertIntegerToString)(void *)GetProcAddress(kb, "NlsConvertIntegerToString");
    CHECK(pNls != NULL, "H24-CORE-09: resolved NlsConvertIntegerToString");
    if (pNls) {
        WCHAR *buf = (WCHAR *)calloc(2048, sizeof(WCHAR));
        NTSTATUS_ st = pNls(42, 10, 1500, buf, 1501);
        int zeros_ok = (st == ST_OK && wcslen(buf) == 1500 && buf[1498] == L'4' && buf[1499] == L'2');
        for (int i = 0; zeros_ok && i < 1498; i++) if (buf[i] != L'0') zeros_ok = 0;
        CHECK(zeros_ok, "H24-CORE-09: NlsConvertIntegerToString pad=1500 (> 1024) st=0x%08lx len=%lu",
              (unsigned long)st, (unsigned long)wcslen(buf));
        CHECK(pNls(42, 10, 1500, buf, 1500) == ST_BUFFER_TOO_SMALL,
              "H24-CORE-09: NlsConvertIntegerToString exact-no-nul -> BUFFER_TOO_SMALL");
        CHECK(pNls(42, 10, 0xFFFFFFFFu, buf, 0xFFFFFFFFu) == ST_BUFFER_TOO_SMALL,
              "H24-CORE-09: NlsConvertIntegerToString UINT_MAX no wrap -> BUFFER_TOO_SMALL");
        free(buf);
    }

    fn_LdrCreateOutOfProcessImage pCreateOOP =
        (fn_LdrCreateOutOfProcessImage)(void *)GetProcAddress(ntdll, "LdrCreateOutOfProcessImage");
    fn_LdrDestroyOutOfProcessImage pDestroyOOP =
        (fn_LdrDestroyOutOfProcessImage)(void *)GetProcAddress(ntdll, "LdrDestroyOutOfProcessImage");
    CHECK(pCreateOOP && pDestroyOOP, "H24-CORE-09: resolved Ldr*OutOfProcessImage");
    if (pCreateOOP && pDestroyOOP) {
        /* Build a minimal synthetic PE in memory with SizeOfHeaders = 1.5 MiB (> old 1 MiB clamp) */
        const SIZE_T hdr_sz = 1536 * 1024;
        const SIZE_T img_sz = 2 * 1024 * 1024;
        uint8_t *pe = (uint8_t *)VirtualAlloc(NULL, img_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pe != NULL, "H24-CORE-09: VirtualAlloc synthetic PE");
        if (pe) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
            dos->e_magic = IMAGE_DOS_SIGNATURE;
            dos->e_lfanew = 0x80;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
            nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
            nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
            nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
            nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
            nt->FileHeader.NumberOfSections = 1;
            nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
            nt->OptionalHeader.SectionAlignment = 0x1000;
            nt->OptionalHeader.FileAlignment = 0x200;
            nt->OptionalHeader.SizeOfImage = (DWORD)img_sz;
            nt->OptionalHeader.SizeOfHeaders = (DWORD)hdr_sz;
            IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
            memcpy(sec->Name, ".text\0\0\0", 8);
            sec->Misc.VirtualSize = 0x1000;
            sec->VirtualAddress = (DWORD)hdr_sz;
            sec->SizeOfRawData = 0x1000;
            sec->PointerToRawData = (DWORD)hdr_sz;
            pe[hdr_sz - 1] = 0x5A; /* sentinel byte beyond 1 MiB */

            LDR_OUT_OF_PROCESS_IMAGE_T oop;
            memset(&oop, 0, sizeof(oop));
            NTSTATUS_ st = pCreateOOP(0, GetCurrentProcess(), (uint64_t)(uintptr_t)pe, &oop);
            CHECK(st == ST_OK && oop.HeadersBuffer.Buffer != NULL &&
                  oop.HeadersBuffer.Size == hdr_sz && oop.HeadersBuffer.Buffer[hdr_sz - 1] == 0x5A,
                  "H24-CORE-09: LdrCreateOutOfProcessImage preserves 1.5 MiB headers (st=0x%08lx sz=%lu)",
                  (unsigned long)st, (unsigned long)oop.HeadersBuffer.Size);
            if (st == ST_OK) pDestroyOOP(&oop);
            VirtualFree(pe, 0, MEM_RELEASE);
        }
    }
}

/* ---- H24-CORE-10: wnf.cpp start_watcher handle-slot safety ---- */

static volatile LONG g_h10_stop = 0;
static volatile LONG g_h10_bad_close = 0;

static NTSTATUS_ WINAPI h10_wnf_cb(uint64_t state, uint32_t stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    return ST_OK;
}

static DWORD WINAPI h10_handle_churn(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_h10_stop, 0, 0)) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev && !CloseHandle(ev)) InterlockedIncrement(&g_h10_bad_close);
    }
    return 0;
}

static void test_h10_wnf_watcher_handle_safety(HMODULE ntdll)
{
    fn_RtlSubscribeWnf pSub = (fn_RtlSubscribeWnf)(void *)GetProcAddress(ntdll, "RtlSubscribeWnfStateChangeNotification");
    fn_RtlUnsubscribeWnf pUnsub = (fn_RtlUnsubscribeWnf)(void *)GetProcAddress(ntdll, "RtlUnsubscribeWnfStateChangeNotification");
    CHECK(pSub && pUnsub, "H24-CORE-10: resolved Rtl*WnfStateChangeNotification");
    if (!pSub || !pUnsub) return;

    InterlockedExchange(&g_h10_stop, 0);
    InterlockedExchange(&g_h10_bad_close, 0);
    HANDLE churn = CreateThread(NULL, 0, h10_handle_churn, NULL, 0, NULL);

    int ok_sub = 0;
    for (int i = 0; i < 16; i++) {
        void *sub = NULL;
        uint64_t st_name = 0x41C6046DA3BC0875ULL + (uint64_t)i;
        NTSTATUS_ st = pSub(&sub, st_name, 0, (void *)&h10_wnf_cb, NULL, NULL, 0, 0);
        if (st == ST_OK && sub) {
            ok_sub++;
            pUnsub(sub);
        }
    }
    InterlockedExchange(&g_h10_stop, 1);
    WaitForSingleObject(churn, 3000);
    CloseHandle(churn);
    CHECK(ok_sub == 16 && InterlockedCompareExchange(&g_h10_bad_close, 0, 0) == 0,
          "H24-CORE-10: WNF watcher start/sub/unsub under handle churn (ok=%d bad_close=%ld)",
          ok_sub, (long)g_h10_bad_close);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-fls-exit") == 0) return run_child_fls_exit();
    if (argc >= 2 && strcmp(argv[1], "--child-hold") == 0) return run_child_hold();

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE kb = LoadLibraryW(L"kernelbase.dll");
    CHECK(ntdll && kb, "loaded ntdll + kernelbase");

    test_h01_suspend_look_move(kb);
    test_h02_fls_exit_process();
    test_h03_local_realloc_fault();
    test_h04_compare_shared_objects(ntdll, kb);
    test_h05_eintr_open_paths();
    test_h06_ov_wake_and_fault();
    test_h07_dead_owner_recovery(kb);
    test_h08_power_notifications();
    test_h09_artificial_caps(ntdll, kb);
    test_h10_wnf_watcher_handle_safety(ntdll);

    printf("test_h24_core_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H24_CORE_1440 OK\n");
    fflush(stdout);
    return g_fail ? 1 : 0;
}
