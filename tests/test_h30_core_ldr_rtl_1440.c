/*
 * Bug Hunt 30 Core / Loader / RTL / PropSet / WorkerFactory / Profile / ActCtx regression test
 * Covers H30-CORE-01 .. H30-CORE-07.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED        ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_TYPE_MISMATCH
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024L)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND            ((NTSTATUS)0xC0000225L)
#endif

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct _KAFFINITY_EX_T {
    USHORT Count;
    USHORT Size;
    ULONG  Reserved;
    ULONG_PTR Bitmap[20];
} KAFFINITY_EX_T;

typedef struct _PROPSPEC_T {
    ULONG ulKind;
    union {
        ULONG propid;
        LPWSTR lpwstr;
    };
} PROPSPEC_T;

typedef struct _PROPVARIANT_T {
    USHORT vt, r1, r2, r3;
    union {
        ULONG ulVal;
        LPWSTR pwszVal;
        struct { ULONG cb; BYTE *p; } blob;
        ULONGLONG uhVal;
    };
} PROPVARIANT_T;

typedef struct _STATPROPSTG_T {
    LPWSTR lpwstrName;
    ULONG  propid;
    USHORT vt;
} STATPROPSTG_T;

typedef struct _VIRTUAL_BUFFER_T {
    void  *Base;
    ULONG  PageSize;
    void  *CommitLimit;
    void  *ReserveLimit;
} VIRTUAL_BUFFER_T;

typedef struct _WF_BASIC_INFO_T {
    int64_t Timeout;
    int64_t RetryTimeout;
    int64_t IdleTimeout;
    BOOLEAN Paused;
    BOOLEAN TimerSet;
    BOOLEAN QueuedToExWorker;
    BOOLEAN MayCreate;
    BOOLEAN CreateInProgress;
    BOOLEAN InsertedIntoQueue;
    BOOLEAN Shutdown;
    ULONG BindingCount;
    ULONG ThreadMinimum;
    ULONG ThreadMaximum;
    ULONG PendingWorkerCount;
    ULONG WaitingWorkerCount;
    ULONG TotalWorkerCount;
    ULONG ReleaseCount;
    int64_t InfiniteWaitGoal;
    void *StartRoutine;
    void *StartParameter;
    HANDLE ProcessId;
    SIZE_T StackReserve;
    SIZE_T StackCommit;
    NTSTATUS LastThreadCreationStatus;
} WF_BASIC_INFO_T;

typedef struct _WF_FIOCI_T {
    ULONG_PTR KeyContext;
    ULONG_PTR ApcContext;
    NTSTATUS  Status;
    ULONG_PTR Information;
} WF_FIOCI_T;

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

/* ---- H30-CORE-01: ntdll_ldr (RtlGetExePath / RtlGetSearchPath / LdrGetDllPath) ---- */
static void test_ldr_paths(HMODULE ntdll, void *ro)
{
    typedef NTSTATUS (WINAPI *RtlGetExePath_t)(LPCWSTR, LPWSTR *);
    typedef NTSTATUS (WINAPI *RtlGetSearchPath_t)(LPWSTR *);
    typedef NTSTATUS (WINAPI *LdrGetDllPath_t)(LPCWSTR, ULONG, LPWSTR *, LPWSTR *);
    typedef void     (WINAPI *RtlReleasePath_t)(LPWSTR);

    RtlGetExePath_t    pExePath    = (RtlGetExePath_t)GetProcAddress(ntdll, "RtlGetExePath");
    RtlGetSearchPath_t pSearchPath = (RtlGetSearchPath_t)GetProcAddress(ntdll, "RtlGetSearchPath");
    LdrGetDllPath_t    pDllPath    = (LdrGetDllPath_t)GetProcAddress(ntdll, "LdrGetDllPath");
    RtlReleasePath_t   pRelPath    = (RtlReleasePath_t)GetProcAddress(ntdll, "RtlReleasePath");
    CHECK(pExePath && pSearchPath && pDllPath && pRelPath, "ldr path exports missing");
    if (!pExePath || !pSearchPath || !pDllPath || !pRelPath) return;

    CHECK(pExePath(L"cmd.exe", (LPWSTR *)ro) == STATUS_ACCESS_VIOLATION, "RtlGetExePath ro out");
    CHECK(pSearchPath((LPWSTR *)ro) == STATUS_ACCESS_VIOLATION, "RtlGetSearchPath ro out");
    CHECK(pDllPath(NULL, 0, (LPWSTR *)ro, NULL) == STATUS_ACCESS_VIOLATION, "LdrGetDllPath ro path");
    LPWSTR p = NULL;
    CHECK(pDllPath(NULL, 0, &p, (LPWSTR *)ro) == STATUS_ACCESS_VIOLATION, "LdrGetDllPath ro unknown");

    /* Verify long PATH env var (>2048 chars) succeeds cleanly */
    WCHAR old_path[4096] = {0};
    DWORD old_n = GetEnvironmentVariableW(L"PATH", old_path, 4096);
    WCHAR long_path[2400];
    for (int i = 0; i < 2300; i++) long_path[i] = (i % 50 == 49) ? L';' : L'A';
    long_path[2300] = 0;
    SetEnvironmentVariableW(L"PATH", long_path);

    LPWSTR out1 = NULL, out2 = NULL, out3 = NULL;
    CHECK(pExePath(L"cmd.exe", &out1) == STATUS_SUCCESS && out1 != NULL, "RtlGetExePath valid");
    CHECK(pSearchPath(&out2) == STATUS_SUCCESS && out2 != NULL && wcslen(out2) > 2000, "RtlGetSearchPath long PATH");
    CHECK(pDllPath(NULL, 0, &out3, NULL) == STATUS_SUCCESS && out3 != NULL && wcslen(out3) > 2000, "LdrGetDllPath long PATH");
    if (out1) pRelPath(out1);
    if (out2) pRelPath(out2);
    if (out3) pRelPath(out3);

    if (old_n > 0 && old_n < 4096) SetEnvironmentVariableW(L"PATH", old_path);
}

/* ---- H30-CORE-02: WorkerFactory TerminateThread ref/waiting cleanup ---- */
typedef struct _WF_THR_ARG {
    HANDLE wf;
    NTSTATUS (WINAPI *pWait)(HANDLE, void *, ULONG, ULONG *, void *);
    volatile LONG started;
} WF_THR_ARG;

static DWORD WINAPI wf_waiter_thread(LPVOID param)
{
    WF_THR_ARG *a = (WF_THR_ARG *)param;
    WF_FIOCI_T pk[2];
    ULONG ret = 0;
    InterlockedExchange(&a->started, 1);
    a->pWait(a->wf, pk, 2, &ret, NULL);
    return 0;
}

static void test_workerfactory_terminate(HMODULE ntdll)
{
    typedef NTSTATUS (WINAPI *NtCreateWorkerFactory_t)(HANDLE *, DWORD, void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
    typedef NTSTATUS (WINAPI *NtQueryInfoWF_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtWaitWF_t)(HANDLE, void *, ULONG, ULONG *, void *);
    typedef NTSTATUS (WINAPI *NtShutdownWF_t)(HANDLE, LONG *);

    NtCreateWorkerFactory_t pCreate = (NtCreateWorkerFactory_t)GetProcAddress(ntdll, "NtCreateWorkerFactory");
    NtQueryInfoWF_t pQuery = (NtQueryInfoWF_t)GetProcAddress(ntdll, "NtQueryInformationWorkerFactory");
    NtWaitWF_t pWait = (NtWaitWF_t)GetProcAddress(ntdll, "NtWaitForWorkViaWorkerFactory");
    NtShutdownWF_t pShut = (NtShutdownWF_t)GetProcAddress(ntdll, "NtShutdownWorkerFactory");
    CHECK(pCreate && pQuery && pWait && pShut, "workerfactory exports missing");
    if (!pCreate || !pQuery || !pWait || !pShut) return;

    for (int iter = 0; iter < 4; iter++) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort failed");
        HANDLE wf = NULL;
        NTSTATUS st = pCreate(&wf, 0x000F003Fu, NULL, iocp, GetCurrentProcess(), (void *)wf_waiter_thread, NULL, 4, 0, 0);
        CHECK(st == STATUS_SUCCESS && wf != NULL, "NtCreateWorkerFactory failed: 0x%08lx", (unsigned long)st);
        if (st == STATUS_SUCCESS && wf) {
            WF_THR_ARG arg = { wf, pWait, 0 };
            HANDLE th = CreateThread(NULL, 0, wf_waiter_thread, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread failed");
            if (th) {
                /* Wait until worker enters NtWaitForWorkViaWorkerFactory */
                WF_BASIC_INFO_T bi;
                int waited = 0;
                for (int k = 0; k < 100; k++) {
                    memset(&bi, 0, sizeof(bi));
                    if (pQuery(wf, 7, &bi, sizeof(bi), NULL) == STATUS_SUCCESS && bi.WaitingWorkerCount >= 1) {
                        waited = 1;
                        break;
                    }
                    Sleep(5);
                }
                CHECK(waited, "worker did not enter WaitingWorkerCount");
                CHECK(TerminateThread(th, 0x1234), "TerminateThread on WF waiter failed");
                WaitForSingleObject(th, 2000);
                CloseHandle(th);

                memset(&bi, 0, sizeof(bi));
                st = pQuery(wf, 7, &bi, sizeof(bi), NULL);
                CHECK(st == STATUS_SUCCESS && bi.WaitingWorkerCount == 0,
                      "WaitingWorkerCount after TerminateThread=%lu", (unsigned long)bi.WaitingWorkerCount);
            }
            LONG pend = 0;
            pShut(wf, &pend);
            CloseHandle(wf);
        }
        if (iocp) CloseHandle(iocp);
    }
}

/* ---- H30-CORE-03 & H30-CORE-04: ntdll_proc_rtl, ntdll_rtl_range, ntdll_propset, ntdll_rtl_str_ext, seh, k32 ---- */
static void test_proc_rtl_and_cpus(HMODULE ntdll, void *ro)
{
    typedef NTSTATUS (WINAPI *RtlQueryProcessAvailableCpusCount_t)(HANDLE, ULONG *, ULONG64 *);
    typedef NTSTATUS (WINAPI *RtlQueryProcessAvailableCpus_t)(HANDLE, KAFFINITY_EX_T *, ULONG_PTR, ULONG64 *);
    typedef NTSTATUS (WINAPI *RtlRegisterAvailCpus_t)(HANDLE, void *, void *, void **);
    typedef NTSTATUS (WINAPI *RtlQueryFeatUsageSubs_t)(void *, SIZE_T *);
    typedef NTSTATUS (WINAPI *RtlGetFeatToggle_t)(const void *, void *, void *, void *);
    typedef NTSTATUS (WINAPI *RtlCreateUmsList_t)(void **);
    typedef NTSTATUS (WINAPI *RtlDeleteUmsList_t)(void *);
    typedef NTSTATUS (WINAPI *RtlDequeueUms_t)(void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *RtlCreateUmsCtx_t)(void **);
    typedef NTSTATUS (WINAPI *RtlDeleteUmsCtx_t)(void *);
    typedef NTSTATUS (WINAPI *RtlQueryUmsInfo_t)(void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *RtlCheckBsdInt_t)(HANDLE, BOOLEAN *);
    typedef NTSTATUS (WINAPI *RtlCheckSysBsdInt_t)(BOOLEAN *);
    typedef NTSTATUS (WINAPI *RtlGetSysBsd_t)(ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *RtlGetSysBsdEx_t)(ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *RtlSetSysBsd_t)(ULONG, const void *, ULONG, ULONG *);

    RtlQueryProcessAvailableCpusCount_t pCpusCount = (RtlQueryProcessAvailableCpusCount_t)GetProcAddress(ntdll, "RtlQueryProcessAvailableCpusCount");
    RtlQueryProcessAvailableCpus_t      pCpus      = (RtlQueryProcessAvailableCpus_t)GetProcAddress(ntdll, "RtlQueryProcessAvailableCpus");
    RtlRegisterAvailCpus_t              pRegCpus   = (RtlRegisterAvailCpus_t)GetProcAddress(ntdll, "RtlRegisterAvailableCpusChangeNotification");
    RtlQueryFeatUsageSubs_t             pFeatSubs  = (RtlQueryFeatUsageSubs_t)GetProcAddress(ntdll, "RtlQueryFeatureUsageNotificationSubscriptions");
    RtlGetFeatToggle_t                  pFeatTog   = (RtlGetFeatToggle_t)GetProcAddress(ntdll, "RtlGetFeatureToggleConfiguration");
    RtlCreateUmsList_t                  pUmsCrList = (RtlCreateUmsList_t)GetProcAddress(ntdll, "RtlCreateUmsCompletionList");
    RtlDeleteUmsList_t                  pUmsDelList= (RtlDeleteUmsList_t)GetProcAddress(ntdll, "RtlDeleteUmsCompletionList");
    RtlDequeueUms_t                     pUmsDeq    = (RtlDequeueUms_t)GetProcAddress(ntdll, "RtlDequeueUmsCompletionListItems");
    RtlCreateUmsCtx_t                   pUmsCrCtx  = (RtlCreateUmsCtx_t)GetProcAddress(ntdll, "RtlCreateUmsThreadContext");
    RtlDeleteUmsCtx_t                   pUmsDelCtx = (RtlDeleteUmsCtx_t)GetProcAddress(ntdll, "RtlDeleteUmsThreadContext");
    RtlQueryUmsInfo_t                   pUmsQry    = (RtlQueryUmsInfo_t)GetProcAddress(ntdll, "RtlQueryUmsThreadInformation");
    RtlCheckBsdInt_t                    pChkBsd    = (RtlCheckBsdInt_t)GetProcAddress(ntdll, "RtlCheckBootStatusIntegrity");
    RtlCheckSysBsdInt_t                 pChkSysBsd = (RtlCheckSysBsdInt_t)GetProcAddress(ntdll, "RtlCheckSystemBootStatusIntegrity");
    RtlGetSysBsd_t                      pGetSysBsd = (RtlGetSysBsd_t)GetProcAddress(ntdll, "RtlGetSystemBootStatus");
    RtlGetSysBsdEx_t                    pGetSysBsdEx=(RtlGetSysBsdEx_t)GetProcAddress(ntdll, "RtlGetSystemBootStatusEx");
    RtlSetSysBsd_t                      pSetSysBsd = (RtlSetSysBsd_t)GetProcAddress(ntdll, "RtlSetSystemBootStatus");

    CHECK(pCpusCount && pCpus && pRegCpus && pFeatSubs && pFeatTog, "proc_rtl exports missing");
    if (pCpusCount && pCpus) {
        ULONG cnt = 0;
        ULONG64 seq = 0;
        KAFFINITY_EX_T aff;
        memset(&aff, 0, sizeof(aff));

        /* Probe-before-handle & bad output pointers */
        CHECK(pCpusCount(GetCurrentProcess(), (ULONG *)ro, &seq) == STATUS_ACCESS_VIOLATION, "CpusCount ro count");
        CHECK(pCpusCount(GetCurrentProcess(), &cnt, (ULONG64 *)ro) == STATUS_ACCESS_VIOLATION, "CpusCount ro seq");
        CHECK(pCpusCount((HANDLE)(uintptr_t)0x123456, (ULONG *)ro, NULL) == STATUS_ACCESS_VIOLATION, "CpusCount probe-before-handle");
        CHECK(pCpus(GetCurrentProcess(), (KAFFINITY_EX_T *)ro, 0, &seq) == STATUS_ACCESS_VIOLATION, "Cpus ro aff");
        CHECK(pCpus(GetCurrentProcess(), &aff, 0, (ULONG64 *)ro) == STATUS_ACCESS_VIOLATION, "Cpus ro seq");

        /* Invalid handles & wrong types & access rights */
        CHECK(pCpusCount(NULL, &cnt, &seq) == STATUS_INVALID_HANDLE, "CpusCount NULL handle");
        CHECK(pCpusCount((HANDLE)(uintptr_t)0x123456, &cnt, &seq) == STATUS_INVALID_HANDLE, "CpusCount bogus handle");
        CHECK(pCpus(NULL, &aff, 0, &seq) == STATUS_INVALID_HANDLE, "Cpus NULL handle");
        CHECK(pCpus((HANDLE)(uintptr_t)0x123456, &aff, 0, &seq) == STATUS_INVALID_HANDLE, "Cpus bogus handle");

        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(pCpusCount(ev, &cnt, &seq) == STATUS_OBJECT_TYPE_MISMATCH, "CpusCount event handle");
        CHECK(pCpus(ev, &aff, 0, &seq) == STATUS_OBJECT_TYPE_MISMATCH, "Cpus event handle");
        CHECK(pCpusCount(GetCurrentThread(), &cnt, &seq) == STATUS_OBJECT_TYPE_MISMATCH, "CpusCount thread pseudo");
        CHECK(pCpus(GetCurrentThread(), &aff, 0, &seq) == STATUS_OBJECT_TYPE_MISMATCH, "Cpus thread pseudo");
        CloseHandle(ev);

        HANDLE hSync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        if (hSync) {
            CHECK(pCpusCount(hSync, &cnt, &seq) == STATUS_ACCESS_DENIED, "CpusCount SYNCHRONIZE-only");
            CHECK(pCpus(hSync, &aff, 0, &seq) == STATUS_ACCESS_DENIED, "Cpus SYNCHRONIZE-only");
            CloseHandle(hSync);
        }

        HANDLE hQli = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(hQli != NULL, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) failed");
        if (hQli) {
            cnt = 0; seq = 0;
            CHECK(pCpusCount(hQli, &cnt, &seq) == STATUS_SUCCESS && cnt >= 1 && seq == 1, "CpusCount hQli");
            memset(&aff, 0, sizeof(aff)); seq = 0;
            CHECK(pCpus(hQli, &aff, 0, &seq) == STATUS_SUCCESS && aff.Count == 1 && aff.Bitmap[0] != 0 && seq == 1, "Cpus hQli");
            CloseHandle(hQli);
        }
        cnt = 0; seq = 0;
        CHECK(pCpusCount(GetCurrentProcess(), &cnt, &seq) == STATUS_SUCCESS && cnt >= 1, "CpusCount -1");
        memset(&aff, 0, sizeof(aff)); seq = 0;
        CHECK(pCpus(GetCurrentProcess(), &aff, 0, &seq) == STATUS_SUCCESS && aff.Bitmap[0] != 0, "Cpus -1");
    }

    if (pRegCpus)   CHECK(pRegCpus(GetCurrentProcess(), NULL, NULL, (void **)ro) == STATUS_ACCESS_VIOLATION, "RegAvailCpus ro");
    if (pFeatSubs)  CHECK(pFeatSubs(NULL, (SIZE_T *)ro) == STATUS_ACCESS_VIOLATION, "FeatUsageSubs ro");
    if (pFeatTog)   CHECK(pFeatTog(NULL, ro, NULL, NULL) == STATUS_ACCESS_VIOLATION, "FeatToggle ro");
    if (pUmsCrList) {
        CHECK(pUmsCrList((void **)ro) == STATUS_ACCESS_VIOLATION, "CreateUmsList ro");
        void *lst = NULL;
        CHECK(pUmsCrList(&lst) == STATUS_SUCCESS && lst != NULL, "CreateUmsList ok");
        if (lst && pUmsDelList) CHECK(pUmsDelList(lst) == STATUS_SUCCESS, "DeleteUmsList ok");
    }
    if (pUmsDeq)    CHECK(pUmsDeq(NULL, 0, (void **)ro) == STATUS_ACCESS_VIOLATION, "DequeueUms ro");
    if (pUmsCrCtx) {
        CHECK(pUmsCrCtx((void **)ro) == STATUS_ACCESS_VIOLATION, "CreateUmsCtx ro");
        void *ctx = NULL;
        CHECK(pUmsCrCtx(&ctx) == STATUS_SUCCESS && ctx != NULL, "CreateUmsCtx ok");
        if (ctx && pUmsDelCtx) CHECK(pUmsDelCtx(ctx) == STATUS_SUCCESS, "DeleteUmsCtx ok");
    }
    if (pUmsQry)    CHECK(pUmsQry(NULL, 0, NULL, 0, (ULONG *)ro) == STATUS_ACCESS_VIOLATION, "QueryUmsInfo ro");
    if (pChkBsd)    CHECK(pChkBsd(NULL, (BOOLEAN *)ro) == STATUS_ACCESS_VIOLATION, "CheckBsdInt ro");
    if (pChkSysBsd) CHECK(pChkSysBsd((BOOLEAN *)ro) == STATUS_ACCESS_VIOLATION, "CheckSysBsdInt ro");
#ifdef _WIN64
    if (pGetSysBsd) {
        ULONG r = 0;
        CHECK(pGetSysBsd(0, ro, 4, &r) == STATUS_ACCESS_VIOLATION, "GetSysBsd ro buf");
        ULONG buf = 0;
        CHECK(pGetSysBsd(0, &buf, 4, (ULONG *)ro) == STATUS_ACCESS_VIOLATION, "GetSysBsd ro ret");
    }
#endif
    if (pGetSysBsdEx) CHECK(pGetSysBsdEx(0, ro, 4) == STATUS_ACCESS_VIOLATION, "GetSysBsdEx ro");
    if (pSetSysBsd)   CHECK(pSetSysBsd(0, NULL, 4, (ULONG *)ro) == STATUS_ACCESS_VIOLATION, "SetSysBsd ro");
}

static void test_bootstatus_range_propset_csr(HMODULE ntdll, void *ro)
{
    /* BootStatusData */
    typedef NTSTATUS (WINAPI *RtlLockBsd_t)(HANDLE *);
    typedef NTSTATUS (WINAPI *RtlGetSetBsd_t)(HANDLE, BOOLEAN, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *RtlUnlockBsd_t)(HANDLE);
    RtlLockBsd_t   pLockBsd = (RtlLockBsd_t)GetProcAddress(ntdll, "RtlLockBootStatusData");
    RtlGetSetBsd_t pGsBsd   = (RtlGetSetBsd_t)GetProcAddress(ntdll, "RtlGetSetBootStatusData");
    RtlUnlockBsd_t pUnlBsd  = (RtlUnlockBsd_t)GetProcAddress(ntdll, "RtlUnlockBootStatusData");
    if (pLockBsd && pGsBsd && pUnlBsd) {
        CHECK(pLockBsd((HANDLE *)ro) == STATUS_ACCESS_VIOLATION, "RtlLockBootStatusData ro");
        HANDLE hBsd = NULL;
        CHECK(pLockBsd(&hBsd) == STATUS_SUCCESS && hBsd != NULL, "RtlLockBootStatusData ok");
        if (hBsd) {
            ULONG val = 0, rlen = 0;
            CHECK(pGsBsd(hBsd, TRUE, 0, ro, sizeof(val), &rlen) == STATUS_ACCESS_VIOLATION, "RtlGetSetBsd ro buf");
            CHECK(pGsBsd(hBsd, TRUE, 0, &val, sizeof(val), (ULONG *)ro) == STATUS_ACCESS_VIOLATION, "RtlGetSetBsd ro ret");
            CHECK(pGsBsd(hBsd, TRUE, 0, &val, sizeof(val), &rlen) == STATUS_SUCCESS, "RtlGetSetBsd ok");
            CHECK(pUnlBsd(hBsd) == STATUS_SUCCESS, "RtlUnlockBootStatusData ok");
        }
    }

    /* MemoryBlockLookaside & MemoryZone */
    typedef NTSTATUS (WINAPI *CreateMla_t)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *AllocMla_t)(void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *DestroyMla_t)(void *);
    typedef NTSTATUS (WINAPI *CreateMz_t)(void **, SIZE_T, ULONG);
    typedef NTSTATUS (WINAPI *AllocMz_t)(void *, SIZE_T, void **);
    typedef NTSTATUS (WINAPI *DestroyMz_t)(void *);
    CreateMla_t  pCrMla = (CreateMla_t)GetProcAddress(ntdll, "RtlCreateMemoryBlockLookaside");
    AllocMla_t   pAlMla = (AllocMla_t)GetProcAddress(ntdll, "RtlAllocateMemoryBlockLookaside");
    DestroyMla_t pDsMla = (DestroyMla_t)GetProcAddress(ntdll, "RtlDestroyMemoryBlockLookaside");
    CreateMz_t   pCrMz  = (CreateMz_t)GetProcAddress(ntdll, "RtlCreateMemoryZone");
    AllocMz_t    pAlMz  = (AllocMz_t)GetProcAddress(ntdll, "RtlAllocateMemoryZone");
    DestroyMz_t  pDsMz  = (DestroyMz_t)GetProcAddress(ntdll, "RtlDestroyMemoryZone");
    if (pCrMla && pAlMla && pDsMla) {
        CHECK(pCrMla((void **)ro, 0, 64, 16, 64) == STATUS_ACCESS_VIOLATION, "CreateMla ro");
        void *mla = NULL, *blk = NULL;
        CHECK(pCrMla(&mla, 0, 64, 16, 64) == STATUS_SUCCESS && mla != NULL, "CreateMla ok");
        if (mla) {
            CHECK(pAlMla(mla, 32, (void **)ro) == STATUS_ACCESS_VIOLATION, "AllocMla ro");
            CHECK(pAlMla(mla, 32, &blk) == STATUS_SUCCESS && blk != NULL, "AllocMla ok");
            CHECK(pDsMla(mla) == STATUS_SUCCESS, "DestroyMla ok");
        }
    }
    if (pCrMz && pAlMz && pDsMz) {
        CHECK(pCrMz((void **)ro, 4096, 0) == STATUS_ACCESS_VIOLATION, "CreateMz ro");
        void *mz = NULL, *blk = NULL;
        CHECK(pCrMz(&mz, 4096, 0) == STATUS_SUCCESS && mz != NULL, "CreateMz ok");
        if (mz) {
            CHECK(pAlMz(mz, 64, (void **)ro) == STATUS_ACCESS_VIOLATION, "AllocMz ro");
            CHECK(pAlMz(mz, 64, &blk) == STATUS_SUCCESS && blk != NULL, "AllocMz ok");
            CHECK(pDsMz(mz) == STATUS_SUCCESS, "DestroyMz ok");
        }
    }

    /* PropertySet */
    typedef NTSTATUS (WINAPI *CreatePs_t)(void *, USHORT, const GUID *, const GUID *, void *, ULONG, ULONG, ULONG, void **);
    typedef NTSTATUS (WINAPI *ClosePs_t)(void *);
    typedef NTSTATUS (WINAPI *SetProps_t)(void *, ULONG, const PROPSPEC_T *, ULONG, ULONG *, const PROPVARIANT_T *);
    typedef NTSTATUS (WINAPI *QueryProps_t)(void *, ULONG, const PROPSPEC_T *, ULONG *, PROPVARIANT_T *, ULONG *);
    typedef NTSTATUS (WINAPI *EnumProps_t)(void *, ULONG, ULONG *, ULONG *, STATPROPSTG_T *);
    typedef NTSTATUS (WINAPI *SetNames_t)(void *, ULONG, const ULONG *, const LPWSTR *);
    typedef NTSTATUS (WINAPI *QueryNames_t)(void *, ULONG, const ULONG *, LPWSTR *);
    CreatePs_t   pCrPs = (CreatePs_t)GetProcAddress(ntdll, "RtlCreatePropertySet");
    ClosePs_t    pClPs = (ClosePs_t)GetProcAddress(ntdll, "RtlClosePropertySet");
    SetProps_t   pStPs = (SetProps_t)GetProcAddress(ntdll, "RtlSetProperties");
    QueryProps_t pQrPs = (QueryProps_t)GetProcAddress(ntdll, "RtlQueryProperties");
    EnumProps_t  pEnPs = (EnumProps_t)GetProcAddress(ntdll, "RtlEnumerateProperties");
    SetNames_t   pSnPs = (SetNames_t)GetProcAddress(ntdll, "RtlSetPropertyNames");
    QueryNames_t pQnPs = (QueryNames_t)GetProcAddress(ntdll, "RtlQueryPropertyNames");
    if (pCrPs && pClPs && pStPs && pQrPs && pEnPs && pSnPs && pQnPs) {
        CHECK(pCrPs(NULL, 0, NULL, NULL, NULL, 0, 1200, 0, (void **)ro) == STATUS_ACCESS_VIOLATION, "CreatePropertySet ro");
        void *ps = NULL;
        CHECK(pCrPs(NULL, 0, NULL, NULL, NULL, 0, 1200, 0, &ps) == STATUS_SUCCESS && ps != NULL, "CreatePropertySet ok");
        if (ps) {
            PROPSPEC_T sp;
            sp.ulKind = 0; /* PRSPEC_LPWSTR */
            sp.lpwstr = (LPWSTR)L"TestPropName";
            PROPVARIANT_T pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = 31; /* VT_LPWSTR */
            pv.pwszVal = (LPWSTR)L"HelloPropVal";
            ULONG pid = 0;
            CHECK(pStPs(ps, 1, &sp, 2, &pid, &pv) == STATUS_SUCCESS && pid >= 2, "RtlSetProperties ok");

            PROPVARIANT_T qv;
            memset(&qv, 0, sizeof(qv));
            ULONG found = 0;
            CHECK(pQrPs(ps, 1, &sp, NULL, (PROPVARIANT_T *)ro, &found) == STATUS_ACCESS_VIOLATION, "QueryProps ro var");
            CHECK(pQrPs(ps, 1, &sp, NULL, &qv, (ULONG *)ro) == STATUS_ACCESS_VIOLATION, "QueryProps ro found");
            CHECK(pQrPs(ps, 1, &sp, NULL, &qv, &found) == STATUS_SUCCESS && found == 1 && qv.vt == 31 && qv.pwszVal && wcscmp(qv.pwszVal, L"HelloPropVal") == 0, "QueryProps ok");
            if (qv.pwszVal) HeapFree(GetProcessHeap(), 0, qv.pwszVal);

            ULONG key = 0, cnt = 1;
            STATPROPSTG_T stg;
            memset(&stg, 0, sizeof(stg));
            CHECK(pEnPs(ps, 0, &key, &cnt, (STATPROPSTG_T *)ro) == STATUS_ACCESS_VIOLATION, "EnumProps ro stat");
            CHECK(pEnPs(ps, 0, &key, &cnt, &stg) == STATUS_SUCCESS && cnt == 1 && stg.lpwstrName && wcscmp(stg.lpwstrName, L"TestPropName") == 0, "EnumProps ok");
            if (stg.lpwstrName) HeapFree(GetProcessHeap(), 0, stg.lpwstrName);

            LPWSTR qname = NULL;
            CHECK(pQnPs(ps, 1, &pid, (LPWSTR *)ro) == STATUS_ACCESS_VIOLATION, "QueryPropNames ro");
            CHECK(pQnPs(ps, 1, &pid, &qname) == STATUS_SUCCESS && qname && wcscmp(qname, L"TestPropName") == 0, "QueryPropNames ok");
            if (qname) HeapFree(GetProcessHeap(), 0, qname);

            CHECK(pClPs(ps) == STATUS_SUCCESS, "ClosePropertySet ok");
        }
    }

    /* CsrCaptureMessageMultiUnicodeStringsInPlace sanity */
    typedef NTSTATUS (WINAPI *CsrCapMulti_t)(void **, ULONG, UNICODE_STRING_T *const *);
    typedef void     (WINAPI *CsrFreeCap_t)(void *);
    CsrCapMulti_t pCsrMulti = (CsrCapMulti_t)GetProcAddress(ntdll, "CsrCaptureMessageMultiUnicodeStringsInPlace");
    CsrFreeCap_t  pCsrFree  = (CsrFreeCap_t)GetProcAddress(ntdll, "CsrFreeCaptureBuffer");
    if (pCsrMulti && pCsrFree) {
        WCHAR s1[] = L"alpha";
        UNICODE_STRING_T u1 = { 10, 12, s1 };
        UNICODE_STRING_T *arr[1] = { &u1 };
        void *cbuf = NULL;
        CHECK(pCsrMulti(&cbuf, 1, arr) == STATUS_SUCCESS && cbuf != NULL, "CsrCaptureMulti ok");
        if (cbuf) pCsrFree(cbuf);
    }

#ifdef _WIN64
    /* RtlAddGrowableFunctionTable */
    typedef DWORD (WINAPI *RtlAddGrow_t)(void **, void *, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
    typedef void  (WINAPI *RtlDelGrow_t)(void *);
    RtlAddGrow_t pAddGrow = (RtlAddGrow_t)GetProcAddress(ntdll, "RtlAddGrowableFunctionTable");
    RtlDelGrow_t pDelGrow = (RtlDelGrow_t)GetProcAddress(ntdll, "RtlDeleteGrowableFunctionTable");
    if (pAddGrow && pDelGrow) {
        BYTE dummy_rf[12] = {0};
        CHECK(pAddGrow((void **)ro, dummy_rf, 0, 1, 0x10000000u, 0x10001000u) != 0, "RtlAddGrowable ro");
        void *gh = NULL;
        CHECK(pAddGrow(&gh, dummy_rf, 0, 1, 0x10000000u, 0x10001000u) == 0 && gh != NULL, "RtlAddGrowable ok");
        if (gh) pDelGrow(gh);
    }
#endif
}

/* ---- H30-CORE-03 & H30-CORE-06: kernel32_nls_cal_ext & kernel32_console_vdm_ext ---- */
static void test_k32_ext(HMODULE k32, void *ro)
{
    typedef BOOL     (WINAPI *CreateVB_t)(VIRTUAL_BUFFER_T *, SIZE_T, SIZE_T);
    typedef BOOL     (WINAPI *FreeVB_t)(VIRTUAL_BUFFER_T *);
    typedef NTSTATUS (WINAPI *TermsrvOpenUC_t)(DWORD, HANDLE *);
    typedef BOOL     (WINAPI *DosToSessW_t)(DWORD, LPCWSTR, LPWSTR *);
    typedef BOOL     (WINAPI *DosToSessA_t)(DWORD, LPCSTR, LPSTR *);
    typedef BOOL     (WINAPI *BasepAnsiToDyn_t)(UNICODE_STRING_T *, LPCSTR);
    typedef NTSTATUS (WINAPI *BasepAllocActBlk_t)(DWORD, void *, void *, void **);
    typedef void     (WINAPI *BasepFreeActBlk_t)(void *);
    typedef BOOL     (WINAPI *SetConNumCmdW_t)(DWORD, LPCWSTR);
    typedef BOOL     (WINAPI *SetConNumCmdA_t)(DWORD, LPCSTR);
    typedef HRESULT  (WINAPI *WerpNotifyStr_t)(HMODULE, LPCWSTR, HANDLE, DWORD, void *);
    typedef NTSTATUS (WINAPI *BaseQryModData_t)(LPCSTR, LPCSTR, void *, void *, ULONG *, void *, void *);

    CreateVB_t        pCrVB   = (CreateVB_t)GetProcAddress(k32, "CreateVirtualBuffer");
    FreeVB_t          pFrVB   = (FreeVB_t)GetProcAddress(k32, "FreeVirtualBuffer");
    TermsrvOpenUC_t   pTermUC = (TermsrvOpenUC_t)GetProcAddress(k32, "TermsrvOpenUserClasses");
    DosToSessW_t      pSessW  = (DosToSessW_t)GetProcAddress(k32, "DosPathToSessionPathW");
    DosToSessA_t      pSessA  = (DosToSessA_t)GetProcAddress(k32, "DosPathToSessionPathA");
    BasepAnsiToDyn_t  pAnsiU  = (BasepAnsiToDyn_t)GetProcAddress(k32, "BasepAnsiStringToDynamicUnicodeString");
    BasepAllocActBlk_t pAllocB= (BasepAllocActBlk_t)GetProcAddress(k32, "BasepAllocateActivationContextActivationBlock");
    BasepFreeActBlk_t  pFreeB = (BasepFreeActBlk_t)GetProcAddress(k32, "BasepFreeActivationContextActivationBlock");
    SetConNumCmdW_t   pCmdW   = (SetConNumCmdW_t)GetProcAddress(k32, "SetConsoleNumberOfCommandsW");
    SetConNumCmdA_t   pCmdA   = (SetConNumCmdA_t)GetProcAddress(k32, "SetConsoleNumberOfCommandsA");
    WerpNotifyStr_t   pWerStr = (WerpNotifyStr_t)GetProcAddress(k32, "WerpNotifyLoadStringResourceEx");
    BaseQryModData_t  pModDat = (BaseQryModData_t)GetProcAddress(k32, "BaseQueryModuleData");

    if (pCrVB && pFrVB) {
        SetLastError(0);
        CHECK(!pCrVB((VIRTUAL_BUFFER_T *)ro, 4096, 65536) && GetLastError() == ERROR_NOACCESS, "CreateVirtualBuffer ro");
        VIRTUAL_BUFFER_T vb;
        memset(&vb, 0, sizeof(vb));
        CHECK(pCrVB(&vb, 4096, 65536) && vb.Base != NULL, "CreateVirtualBuffer ok");
        if (vb.Base) pFrVB(&vb);
    }
    if (pTermUC) {
        CHECK(pTermUC(0, (HANDLE *)ro) == STATUS_ACCESS_VIOLATION, "TermsrvOpenUserClasses ro");
    }
    if (pSessW) {
        SetLastError(0);
        CHECK(!pSessW(1, L"C:\\test", (LPWSTR *)ro) && GetLastError() == ERROR_NOACCESS, "DosPathToSessionPathW ro");
        LPWSTR out = NULL;
        CHECK(pSessW(1, L"C:\\test", &out) && out != NULL, "DosPathToSessionPathW ok");
        if (out) LocalFree(out);
    }
    if (pSessA) {
        SetLastError(0);
        CHECK(!pSessA(1, "C:\\test", (LPSTR *)ro) && GetLastError() == ERROR_NOACCESS, "DosPathToSessionPathA ro");
        LPSTR out = NULL;
        CHECK(pSessA(1, "C:\\test", &out) && out != NULL, "DosPathToSessionPathA ok");
        if (out) LocalFree(out);
    }
    if (pAnsiU) {
        SetLastError(0);
        CHECK(!pAnsiU((UNICODE_STRING_T *)ro, "hello") && GetLastError() == ERROR_NOACCESS, "BasepAnsiStringToDynamicUnicodeString ro");
        UNICODE_STRING_T us = {0, 0, NULL};
        CHECK(pAnsiU(&us, "hello") && us.Buffer != NULL, "BasepAnsiStringToDynamicUnicodeString ok");
        if (us.Buffer) HeapFree(GetProcessHeap(), 0, us.Buffer);
    }
    if (pAllocB && pFreeB) {
        CHECK(pAllocB(0, NULL, NULL, (void **)ro) == STATUS_ACCESS_VIOLATION, "BasepAllocActCtxBlock ro");
        void *blk = NULL;
        CHECK(pAllocB(0, NULL, NULL, &blk) == STATUS_SUCCESS && blk != NULL, "BasepAllocActCtxBlock ok");
        if (blk) pFreeB(blk);
    }

    /* H30-CORE-06: removed 512 / 1024 / 4096 caps in kernel32_console_vdm_ext */
    if (pCmdW && pCmdA) {
        WCHAR long_w[700];
        char  long_a[700];
        for (int i = 0; i < 650; i++) { long_w[i] = L'x'; long_a[i] = 'x'; }
        long_w[650] = 0; long_a[650] = 0;
        CHECK(pCmdW(64, long_w), "SetConsoleNumberOfCommandsW >512 chars");
        CHECK(pCmdA(64, long_a), "SetConsoleNumberOfCommandsA >512 chars");
    }
    if (pWerStr) {
        WCHAR *big_w = (WCHAR *)malloc(4500 * sizeof(WCHAR));
        CHECK(big_w != NULL, "malloc big_w");
        if (big_w) {
            for (int i = 0; i < 4300; i++) big_w[i] = L'W';
            big_w[4300] = 0;
            HRESULT hr = pWerStr(GetModuleHandleW(NULL), big_w, GetCurrentProcess(), 0, NULL);
            CHECK(SUCCEEDED(hr), "WerpNotifyLoadStringResourceEx >4096 chars hr=0x%08lx", (unsigned long)hr);
            free(big_w);
        }
    }
    if (pModDat) {
        char *big_m = (char *)malloc(4500);
        char *big_v = (char *)malloc(1500);
        if (big_m && big_v) {
            memset(big_m, 'm', 4300); big_m[4300] = 0;
            memset(big_v, '1', 1300); big_v[1300] = 0;
            NTSTATUS st = pModDat(big_m, big_v, NULL, NULL, NULL, NULL, NULL);
            CHECK(st == STATUS_NOT_FOUND, "BaseQueryModuleData >4096/1024 st=0x%08lx", (unsigned long)st);
        }
        free(big_m);
        free(big_v);
    }
}

/* ---- H30-CORE-06: profile.cpp >512-char RegEnumValueW ---- */
static void test_profile_long_reg_value(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR ini_name[64];
    swprintf(ini_name, 64, L"tth30prof_%lu.ini", (unsigned long)pid);

    WCHAR map_key_path[160];
    swprintf(map_key_path, 160, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\%ls", ini_name);

    WCHAR usr_subkey[128];
    swprintf(usr_subkey, 128, L"Software\\TitaniaTestH30Prof_%lu\\SecA", (unsigned long)pid);

    WCHAR usr_parent[128];
    swprintf(usr_parent, 128, L"Software\\TitaniaTestH30Prof_%lu", (unsigned long)pid);

    WCHAR map_val[160];
    swprintf(map_val, 160, L"USR:%ls", usr_subkey);

    HKEY hkMap = NULL, hkUsr = NULL;
    LONG r1 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, map_key_path, 0, NULL, 0, KEY_WRITE | KEY_READ | KEY_WOW64_64KEY, NULL, &hkMap, NULL);
    LONG r2 = RegCreateKeyExW(HKEY_CURRENT_USER, usr_subkey, 0, NULL, 0, KEY_WRITE | KEY_READ, NULL, &hkUsr, NULL);
    if (r1 != 0 || r2 != 0) {
        if (hkMap) RegCloseKey(hkMap);
        if (hkUsr) RegCloseKey(hkUsr);
        /* Skip only if HKLM isn't writable in this environment */
        return;
    }

    RegSetValueExW(hkMap, L"SecA", 0, REG_SZ, (const BYTE *)map_val, (DWORD)((wcslen(map_val) + 1) * sizeof(WCHAR)));

    WCHAR long_name[620];
    for (int i = 0; i < 600; i++) long_name[i] = L'K';
    long_name[600] = 0;
    const WCHAR *v_long = L"LongVal";
    const WCHAR *v_short = L"ShortVal";
    RegSetValueExW(hkUsr, long_name, 0, REG_SZ, (const BYTE *)v_long, (DWORD)((wcslen(v_long) + 1) * sizeof(WCHAR)));
    RegSetValueExW(hkUsr, L"AfterLong", 0, REG_SZ, (const BYTE *)v_short, (DWORD)((wcslen(v_short) + 1) * sizeof(WCHAR)));
    RegCloseKey(hkMap);
    RegCloseKey(hkUsr);

    WCHAR buf[2048];
    memset(buf, 0, sizeof(buf));
    DWORD got = GetPrivateProfileSectionW(L"SecA", buf, 2048, ini_name);
    CHECK(got > 600, "GetPrivateProfileSectionW >512-char reg value got=%lu", (unsigned long)got);

    int found_long = 0, found_short = 0;
    for (const WCHAR *p = buf; *p; p += wcslen(p) + 1) {
        if (wcsncmp(p, long_name, 600) == 0 && wcscmp(p + 600, L"=LongVal") == 0) found_long = 1;
        if (wcscmp(p, L"AfterLong=ShortVal") == 0) found_short = 1;
    }
    CHECK(found_long, "GetPrivateProfileSectionW missed 600-char value");
    CHECK(found_short, "GetPrivateProfileSectionW dropped value after 600-char value");

    RegDeleteKeyExW(HKEY_LOCAL_MACHINE, map_key_path, KEY_WOW64_64KEY, 0);
    RegDeleteKeyW(HKEY_CURRENT_USER, usr_subkey);
    RegDeleteKeyW(HKEY_CURRENT_USER, usr_parent);
}

/* ---- H30-CORE-05: actctx build_sxs_sections sanity ---- */
static void test_actctx_sxs_sections(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0}, mf_path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(mf_path, MAX_PATH, L"%ls\\tth30_actctx_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());

    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"Titania.TestH30\" version=\"1.0.0.0\"/>\n"
        "  <file name=\"h30dummy.dll\">\n"
        "    <comClass clsid=\"{11223344-5566-7788-99AA-BBCCDDEEFF00}\" progid=\"Titania.H30.Obj\"/>\n"
        "    <windowClass>TitaniaH30WndClass</windowClass>\n"
        "  </file>\n"
        "</assembly>\n";
    HANDLE hf = CreateFileW(mf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp manifest");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(hf);

        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = mf_path;
        HANDLE hAct = CreateActCtxW(&ac);
        CHECK(hAct != INVALID_HANDLE_VALUE, "CreateActCtxW failed le=%lu", (unsigned long)GetLastError());
        if (hAct != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            if (ActivateActCtx(hAct, &cookie)) {
                ACTCTX_SECTION_KEYED_DATA kd;
                memset(&kd, 0, sizeof(kd));
                kd.cbSize = sizeof(kd);
                CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"h30dummy.dll", &kd),
                      "FindActCtxSectionStringW dll");
                DeactivateActCtx(0, cookie);
            }
            ReleaseActCtx(hAct);
        }
        DeleteFileW(mf_path);
    }
}

/* ---- H30-CORE-07: pss_win32_to_nt ERROR_NOACCESS -> STATUS_ACCESS_VIOLATION ---- */
static void test_pss_nt_status(HMODULE ntdll, void *ro)
{
    typedef NTSTATUS (WINAPI *PssNtCapture_t)(HANDLE *, HANDLE, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *PssNtQuery_t)(HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *PssNtFree_t)(HANDLE);
    PssNtCapture_t pCap = (PssNtCapture_t)GetProcAddress(ntdll, "PssNtCaptureSnapshot");
    PssNtQuery_t   pQry = (PssNtQuery_t)GetProcAddress(ntdll, "PssNtQuerySnapshot");
    PssNtFree_t    pFre = (PssNtFree_t)GetProcAddress(ntdll, "PssNtFreeSnapshot");
    if (!pCap || !pQry || !pFre) return;

    CHECK(pCap((HANDLE *)ro, GetCurrentProcess(), 0, 0) == STATUS_ACCESS_VIOLATION, "PssNtCapture ro");
    HANDLE snap = NULL;
    NTSTATUS st = pCap(&snap, GetCurrentProcess(), 0, 0);
    CHECK(st == STATUS_SUCCESS && snap != NULL, "PssNtCapture ok st=0x%08lx", (unsigned long)st);
    if (snap) {
        CHECK(pQry(snap, 0, ro, 16) == STATUS_ACCESS_VIOLATION, "PssNtQuery ro");
        CHECK(pFre(snap) == STATUS_SUCCESS, "PssNtFree ok");
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32   = GetModuleHandleW(L"kernel32.dll");
    void *ro = alloc_ro_page();
    CHECK(ntdll && k32 && ro, "init failed");
    if (!ntdll || !k32 || !ro) return 1;

    test_ldr_paths(ntdll, ro);
    test_workerfactory_terminate(ntdll);
    test_proc_rtl_and_cpus(ntdll, ro);
    test_bootstatus_range_propset_csr(ntdll, ro);
    test_k32_ext(k32, ro);
    test_profile_long_reg_value();
    test_actctx_sxs_sections();
    test_pss_nt_status(ntdll, ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    if (g_fails == 0) {
        printf("TEST_H30_CORE_LDR_RTL_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H30_CORE_LDR_RTL_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
