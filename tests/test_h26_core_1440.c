/*
 * test_h26_core_1440.c — Bug Hunt 26 Core NT / Sync / VM / SEH + TT_OBJ_CUSTOM audit regressions.
 * Pins H26-CORE-01..09 and whole-codebase custom-kind collision/table fixes.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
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
    USTR TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BYTE SecurityRequired;
    BYTE MaintainHandleCount;
    BYTE TypeIndex;
    BYTE ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} OTI;
typedef struct {
    SIZE_T Attribute;
    SIZE_T Size;
    union { ULONG_PTR Value; void *ValuePtr; };
    SIZE_T *ReturnLength;
} PS_ATTR;
typedef struct { void *UniqueProcess; void *UniqueThread; } CID;
typedef struct {
    PVOID LowestStartingAddress;
    PVOID HighestEndingAddress;
    SIZE_T Alignment;
} MEM_ADDR_REQ;
typedef struct {
    ULONG64 Type;
    union { ULONG64 ULong64; PVOID Pointer; SIZE_T Size; HANDLE Handle; ULONG ULong; };
} MEM_EXT_PARAM;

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

typedef NTSTATUS (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *fn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtAllocateReserveObject)(HANDLE *, const OBJ_ATTR *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateTransaction)(HANDLE *, DWORD, const OBJ_ATTR *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const USTR *);
typedef NTSTATUS (WINAPI *fn_NtCreateTransactionManager)(HANDLE *, DWORD, const OBJ_ATTR *, const USTR *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateResourceManager)(HANDLE *, DWORD, HANDLE, const GUID *, const OBJ_ATTR *, ULONG, const USTR *);
typedef NTSTATUS (WINAPI *fn_NtCreateEnlistment)(HANDLE *, DWORD, HANDLE, HANDLE, const OBJ_ATTR *, ULONG, ULONG, void *);
typedef NTSTATUS (WINAPI *fn_NtCreateRegistryTransaction)(HANDLE *, DWORD, const OBJ_ATTR *, ULONG);
#ifdef _WIN64
typedef NTSTATUS (WINAPI *fn_NtCreatePartition)(HANDLE, HANDLE *, DWORD, const OBJ_ATTR *, ULONG);
#define CALL_CREATE_PART(fn, parent, out, acc, oa, node) (fn)(parent, out, acc, oa, node)
#else
typedef NTSTATUS (WINAPI *fn_NtCreatePartition)(HANDLE, HANDLE *, DWORD, const OBJ_ATTR *);
#define CALL_CREATE_PART(fn, parent, out, acc, oa, node) (fn)(parent, out, acc, oa)
#endif
typedef NTSTATUS (WINAPI *fn_NtCreateWorkerFactory)(HANDLE *, DWORD, const OBJ_ATTR *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (WINAPI *fn_NtCreateProcessStateChange)(HANDLE *, DWORD, const OBJ_ATTR *, HANDLE, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateThreadStateChange)(HANDLE *, DWORD, const OBJ_ATTR *, HANDLE, ULONG);
typedef NTSTATUS (WINAPI *fn_NtCreateCpuPartition)(HANDLE *, DWORD, const OBJ_ATTR *, ULONG
#ifndef _WIN64
    , ULONG
#endif
);
typedef NTSTATUS (WINAPI *fn_NtCreateIoRing)(HANDLE *, ULONG, const void *, ULONG, void *);
typedef NTSTATUS (WINAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_NtCreateEvent)(HANDLE *, DWORD, const OBJ_ATTR *, ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *fn_NtCreateSection)(HANDLE *, DWORD, const OBJ_ATTR *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtMapViewOfSectionEx)(HANDLE, HANDLE, void **, const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, const MEM_EXT_PARAM *, ULONG);
typedef NTSTATUS (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, void *);
typedef NTSTATUS (WINAPI *fn_NtCreateThreadEx)(HANDLE *, DWORD, const OBJ_ATTR *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef NTSTATUS (WINAPI *fn_LdrSetDllDirectory)(const USTR *);
typedef NTSTATUS (WINAPI *fn_LdrGetDllDirectory)(USTR *);
typedef NTSTATUS (WINAPI *fn_NtSetCachedSigningLevel)(ULONG, BYTE, const HANDLE *, ULONG, HANDLE);
typedef uint64_t (WINAPI *fn_NumaVirtualQueryNode)(ULONG, const ULONG_PTR *, ULONG_PTR *, SIZE_T);
typedef PVOID    (WINAPI *fn_RtlCreateHeap)(ULONG, PVOID, SIZE_T, SIZE_T, PVOID, PVOID);

/* =========================================================================
 * Child helpers: H26-CORE-03 (HeapDestroy during ExitProcess) & H26-CORE-04 (KUED dbg)
 * ========================================================================= */

typedef struct {
    ULONG Length;
    SIZE_T SegmentReserve;
    SIZE_T SegmentCommit;
    SIZE_T DeCommitFreeBlockThreshold;
    SIZE_T DeCommitTotalFreeThreshold;
    SIZE_T MaximumAllocationSize;
    SIZE_T VirtualMemoryThreshold;
    SIZE_T InitialCommit;
    SIZE_T InitialReserve;
    NTSTATUS (WINAPI *CommitRoutine)(PVOID Base, PVOID *CommitAddress, PSIZE_T CommitSize);
    SIZE_T Reserved[2];
} RTL_HEAP_PARAMS;

static HANDLE g_commit_entered = NULL;
static HANDLE g_priv_heap = NULL;
static volatile LONG g_block_commit = 0;

static NTSTATUS WINAPI blocking_commit_routine(PVOID base, PVOID *addr, PSIZE_T sz)
{
    (void)base;
    if (InterlockedCompareExchange(&g_block_commit, 0, 0)) {
        SetEvent(g_commit_entered);
        Sleep(30000);
        return 0;
    }
    if (addr && sz && *addr && *sz) {
        if (!VirtualAlloc(*addr, *sz, MEM_COMMIT, PAGE_READWRITE)) return (NTSTATUS)0xC0000017u;
    }
    return 0;
}
static DWORD WINAPI commit_worker(void *arg)
{
    (void)arg;
    /* Allocate enough to force seg0 growth through CommitRoutine */
    void *p = HeapAlloc(g_priv_heap, 0, 16384);
    (void)p;
    return 0;
}
static void WINAPI heap_destroy_fls_cb(void *val)
{
    if (val) HeapDestroy((HANDLE)val);
}
static int run_child_heap_exit(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_RtlCreateHeap pRtlCreateHeap = (fn_RtlCreateHeap)GetProcAddress(nt, "RtlCreateHeap");
    if (!pRtlCreateHeap) return 10;
    g_commit_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_commit_entered) return 11;
    void *base = VirtualAlloc(NULL, 256 * 1024, MEM_RESERVE, PAGE_READWRITE);
    if (!base || !VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READWRITE)) return 17;
    RTL_HEAP_PARAMS hp;
    memset(&hp, 0, sizeof hp);
    hp.Length = sizeof hp;
    hp.CommitRoutine = blocking_commit_routine;
    g_priv_heap = pRtlCreateHeap(0x00000002 /* HEAP_GROWABLE */, base, 256 * 1024, 4096, NULL, &hp);
    if (!g_priv_heap) return 12;
    InterlockedExchange(&g_block_commit, 1);
    HANDLE th = CreateThread(NULL, 0, commit_worker, NULL, 0, NULL);
    if (!th) return 13;
    if (WaitForSingleObject(g_commit_entered, 2000) != WAIT_OBJECT_0) return 14;
    Sleep(30); /* ensure worker is blocked inside CommitRoutine with h->offlock == 1 */
    DWORD fls = FlsAlloc(heap_destroy_fls_cb);
    if (fls == FLS_OUT_OF_INDEXES) return 15;
    FlsSetValue(fls, g_priv_heap);
    ExitProcess(77);
    return 16;
}

/* H26-CORE-04 child: raises custom exception caught by VEH under debugger replying DBG_EXCEPTION_NOT_HANDLED */
static volatile LONG g_veh_hit = 0;
static LONG CALLBACK kued_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        InterlockedIncrement(&g_veh_hit);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static int run_child_dbg_kued(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, kued_veh);
    if (!vh) return 20;
    RaiseException(0xE0001440u, 0, 0, NULL);
    RemoveVectoredExceptionHandler(vh);
    return g_veh_hit == 1 ? 88 : 21;
}

static void check_obj_type(fn_NtQueryObject pQO, HANDLE h, const WCHAR *expect, const char *label)
{
    unsigned char buf[256];
    memset(buf, 0, sizeof buf);
    ULONG rlen = 0;
    NTSTATUS st = pQO(h, 2 /* ObjectTypeInformation */, buf, sizeof buf, &rlen);
    OTI *oti = (OTI *)buf;
    CHECK(st == 0, "%s: NtQueryObject st=0x%08lx", label, (unsigned long)st);
    if (st == 0) {
        CHECK(oti->TypeName.Buffer && wcscmp(oti->TypeName.Buffer, expect) == 0,
              "%s: got '%ls' want '%ls'", label, oti->TypeName.Buffer ? oti->TypeName.Buffer : L"(null)", expect);
        CHECK(oti->TypeIndex >= 2 && oti->ValidAccessMask != 0,
              "%s: TypeIndex=%u ValidAccessMask=0x%lx", label, (unsigned)oti->TypeIndex, (unsigned long)oti->ValidAccessMask);
    }
}

/* =========================================================================
 * H26-CORE-01 & 02 & custom-kind audit & H26-CORE-09
 * ========================================================================= */
static void test_custom_kinds_and_collisions(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtQueryObject pQO = (fn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    fn_NtDuplicateObject pDup = (fn_NtDuplicateObject)GetProcAddress(nt, "NtDuplicateObject");
    fn_NtAllocateReserveObject pRes = (fn_NtAllocateReserveObject)GetProcAddress(nt, "NtAllocateReserveObject");
    fn_NtCreateTransaction pTx = (fn_NtCreateTransaction)GetProcAddress(nt, "NtCreateTransaction");
    fn_NtCreateTransactionManager pTm = (fn_NtCreateTransactionManager)GetProcAddress(nt, "NtCreateTransactionManager");
    fn_NtCreateResourceManager pRm = (fn_NtCreateResourceManager)GetProcAddress(nt, "NtCreateResourceManager");
    fn_NtCreateEnlistment pEn = (fn_NtCreateEnlistment)GetProcAddress(nt, "NtCreateEnlistment");
    fn_NtCreateRegistryTransaction pRegTx = (fn_NtCreateRegistryTransaction)GetProcAddress(nt, "NtCreateRegistryTransaction");
    fn_NtCreatePartition pPart = (fn_NtCreatePartition)GetProcAddress(nt, "NtCreatePartition");
    fn_NtCreateWorkerFactory pWf = (fn_NtCreateWorkerFactory)GetProcAddress(nt, "NtCreateWorkerFactory");
    fn_NtCreateProcessStateChange pPsc = (fn_NtCreateProcessStateChange)GetProcAddress(nt, "NtCreateProcessStateChange");
    fn_NtCreateThreadStateChange pTsc = (fn_NtCreateThreadStateChange)GetProcAddress(nt, "NtCreateThreadStateChange");
    fn_NtCreateCpuPartition pCpu = (fn_NtCreateCpuPartition)GetProcAddress(nt, "NtCreateCpuPartition");
    fn_NtCreateIoRing pIor = (fn_NtCreateIoRing)GetProcAddress(nt, "NtCreateIoRing");
    fn_NtWaitForSingleObject pWait = (fn_NtWaitForSingleObject)GetProcAddress(nt, "NtWaitForSingleObject");

    /* H26-CORE-01: Toolhelp32 ('TH32') vs KTM Transaction ('T') */
    HANDLE hTx = NULL;
    NTSTATUS st = pTx(&hTx, 0x001F003Fu, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    CHECK(st == 0 && hTx != NULL, "NtCreateTransaction st=0x%08lx", (unsigned long)st);
    if (hTx) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        THREADENTRY32 te; te.dwSize = sizeof te;
        MODULEENTRY32W me; me.dwSize = sizeof me;
        HEAPLIST32 hl; hl.dwSize = sizeof hl;
        SetLastError(0);
        CHECK(!Process32FirstW(hTx, &pe) && GetLastError() == ERROR_INVALID_HANDLE, "Process32FirstW(hTx) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!Thread32First(hTx, &te) && GetLastError() == ERROR_INVALID_HANDLE, "Thread32First(hTx) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!Module32FirstW(hTx, &me) && GetLastError() == ERROR_INVALID_HANDLE, "Module32FirstW(hTx) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!Heap32ListFirst(hTx, &hl) && GetLastError() == ERROR_INVALID_HANDLE, "Heap32ListFirst(hTx) err=%lu", GetLastError());
        check_obj_type(pQO, hTx, L"TmTx", "TmTx");
    }
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(hSnap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot err=%lu", GetLastError());
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        CHECK(Process32FirstW(hSnap, &pe), "Process32FirstW(hSnap) err=%lu", GetLastError());
        unsigned char buf[256] = { 0 };
        if (pQO(hSnap, 2, buf, sizeof buf, NULL) == 0) {
            OTI *oti = (OTI *)buf;
            CHECK(oti->TypeName.Buffer && wcscmp(oti->TypeName.Buffer, L"TmTx") != 0,
                  "Toolhelp32 must not report TmTx, got '%ls'", oti->TypeName.Buffer ? oti->TypeName.Buffer : L"(null)");
        }
        CloseHandle(hSnap);
    }

    /* H26-CORE-02: SCM ('SCM1'/'SVC1') vs KTM TransactionManager ('M') */
    HANDLE hTm = NULL;
    st = pTm(&hTm, 0x000F003Fu, NULL, NULL, 1 /* TRANSACTIONMANAGER_VOLATILE */, 0);
    CHECK(st == 0 && hTm != NULL, "NtCreateTransactionManager st=0x%08lx", (unsigned long)st);
    if (hTm) {
        SetLastError(0);
        SC_HANDLE bad_svc = OpenServiceW((SC_HANDLE)hTm, L"EventLog", SERVICE_QUERY_STATUS);
        CHECK(bad_svc == NULL && GetLastError() == ERROR_INVALID_HANDLE, "OpenServiceW(hTm) err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!CloseServiceHandle((SC_HANDLE)hTm) && GetLastError() == ERROR_INVALID_HANDLE,
              "CloseServiceHandle(hTm) err=%lu", GetLastError());
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof sn);
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = (PFN_SC_NOTIFY_CALLBACK)(void *)test_custom_kinds_and_collisions;
        DWORD nrc = NotifyServiceStatusChangeW((SC_HANDLE)hTm, SERVICE_NOTIFY_CREATED, &sn);
        CHECK(nrc == ERROR_INVALID_HANDLE, "NotifyServiceStatusChangeW(hTm) rc=%lu", nrc);
        check_obj_type(pQO, hTm, L"TmTm", "TmTm");
    }
    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    CHECK(hScm != NULL, "OpenSCManagerW err=%lu", GetLastError());
    if (hScm) {
        unsigned char buf[256] = { 0 };
        if (pQO((HANDLE)hScm, 2, buf, sizeof buf, NULL) == 0) {
            OTI *oti = (OTI *)buf;
            CHECK(oti->TypeName.Buffer && wcscmp(oti->TypeName.Buffer, L"TmTm") != 0,
                  "SCM must not report TmTm, got '%ls'", oti->TypeName.Buffer ? oti->TypeName.Buffer : L"(null)");
        }
        CHECK(CloseServiceHandle(hScm), "CloseServiceHandle(hScm) err=%lu", GetLastError());
    }

    /* Additional KTM & NT custom object types in NtQueryObject(ObjectTypeInformation) */
    if (hTm && hTx) {
        HANDLE hRm = NULL;
        GUID rmg = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        st = pRm(&hRm, 0x001F007Fu, hTm, &rmg, NULL, 1 /* RESOURCEMANAGER_VOLATILE */, NULL);
        CHECK(st == 0 && hRm != NULL, "NtCreateResourceManager st=0x%08lx", (unsigned long)st);
        if (hRm) {
            check_obj_type(pQO, hRm, L"TmRm", "TmRm");
            HANDLE hEn = NULL;
            st = pEn(&hEn, 0x000F001Fu, hRm, hTx, NULL, 0, 0x0F, NULL);
            CHECK(st == 0 && hEn != NULL, "NtCreateEnlistment st=0x%08lx", (unsigned long)st);
            if (hEn) { check_obj_type(pQO, hEn, L"TmEn", "TmEn"); CloseHandle(hEn); }
            CloseHandle(hRm);
        }
    }
    if (hTx) CloseHandle(hTx);
    if (hTm) CloseHandle(hTm);

    if (pRegTx) {
        HANDLE hRtx = NULL;
        st = pRegTx(&hRtx, 0x001F003Fu, NULL, 0);
        if (st == 0 && hRtx) { check_obj_type(pQO, hRtx, L"RegistryTransaction", "RegistryTransaction"); CloseHandle(hRtx); }
    }
    if (pPart) {
        HANDLE hPart = NULL;
        st = CALL_CREATE_PART(pPart, NULL, &hPart, 0x001F0003u, NULL, (ULONG)-1);
        CHECK(st == 0 && hPart != NULL, "NtCreatePartition st=0x%08lx", (unsigned long)st);
        if (hPart) { check_obj_type(pQO, hPart, L"Partition", "Partition"); CloseHandle(hPart); }
    }
    if (pWf) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        HANDLE hWf = NULL;
        st = pWf(&hWf, 0x001F00FFu, NULL, iocp, GetCurrentProcess(), (void *)test_custom_kinds_and_collisions, NULL, 0, 0, 0);
        CHECK(st == 0 && hWf != NULL, "NtCreateWorkerFactory st=0x%08lx", (unsigned long)st);
        if (hWf) { check_obj_type(pQO, hWf, L"TpWorkerFactory", "TpWorkerFactory"); CloseHandle(hWf); }
        if (iocp) CloseHandle(iocp);
    }
    if (pPsc) {
        HANDLE hPsc = NULL;
        st = pPsc(&hPsc, 0x001F0003u, NULL, GetCurrentProcess(), 0);
        CHECK(st == 0 && hPsc != NULL, "NtCreateProcessStateChange st=0x%08lx", (unsigned long)st);
        if (hPsc) { check_obj_type(pQO, hPsc, L"ProcessStateChange", "ProcessStateChange"); CloseHandle(hPsc); }
    }
    if (pTsc) {
        HANDLE hTsc = NULL;
        st = pTsc(&hTsc, 0x001F0003u, NULL, GetCurrentThread(), 0);
        CHECK(st == 0 && hTsc != NULL, "NtCreateThreadStateChange st=0x%08lx", (unsigned long)st);
        if (hTsc) { check_obj_type(pQO, hTsc, L"ThreadStateChange", "ThreadStateChange"); CloseHandle(hTsc); }
    }
    if (pCpu) {
        HANDLE hCpu = NULL;
#ifdef _WIN64
        st = pCpu(&hCpu, 0x001F0003u, NULL, 0);
#else
        st = pCpu(&hCpu, 0x001F0003u, NULL, 0, 0);
#endif
        CHECK(st == 0 && hCpu != NULL, "NtCreateCpuPartition st=0x%08lx", (unsigned long)st);
        if (hCpu) { check_obj_type(pQO, hCpu, L"CpuPartition", "CpuPartition"); CloseHandle(hCpu); }
    }
    if (pIor) {
        HANDLE hIor = NULL;
        ULONG ver = 300;
        st = pIor(&hIor, sizeof ver, &ver, 0, NULL);
        CHECK(st == 0 && hIor != NULL, "NtCreateIoRing st=0x%08lx", (unsigned long)st);
        if (hIor) { check_obj_type(pQO, hIor, L"IoRing", "IoRing"); CloseHandle(hIor); }
    }
    {
        REASON_CONTEXT rc;
        memset(&rc, 0, sizeof rc);
        rc.Version = POWER_REQUEST_CONTEXT_VERSION;
        rc.Flags = POWER_REQUEST_CONTEXT_SIMPLE_STRING;
        rc.Reason.SimpleReasonString = (LPWSTR)L"h26";
        HANDLE hPwr = PowerCreateRequest(&rc);
        CHECK(hPwr != INVALID_HANDLE_VALUE, "PowerCreateRequest err=%lu", GetLastError());
        if (hPwr != INVALID_HANDLE_VALUE) {
            check_obj_type(pQO, hPwr, L"PowerRequest", "PowerRequest");
            CloseHandle(hPwr);
        }
    }

    /* H26-CORE-09: dup_access on RESERVE_KIND */
    if (pRes && pDup) {
        HANDLE hRes = NULL;
        st = pRes(&hRes, NULL, 0 /* UserApcReserve */);
        CHECK(st == 0 && hRes != NULL, "NtAllocateReserveObject st=0x%08lx", (unsigned long)st);
        if (hRes) {
            check_obj_type(pQO, hRes, L"UserApcReserve", "UserApcReserve");
            HANDLE hBad = NULL;
            NTSTATUS st_bad = pDup(GetCurrentProcess(), hRes, GetCurrentProcess(), &hBad, 0x0CE00000u, 0, 0);
            CHECK(st_bad == (NTSTATUS)0xC0000022u, "dup reserve reserved bits st=0x%08lx", (unsigned long)st_bad);
            HANDLE hRo = NULL;
            NTSTATUS st_ro = pDup(GetCurrentProcess(), hRes, GetCurrentProcess(), &hRo, 0x00020001u, 0, 0);
            CHECK(st_ro == 0 && hRo != NULL, "dup reserve narrow st=0x%08lx", (unsigned long)st_ro);
            if (hRo) {
                ULONG obi[14] = { 0 };
                NTSTATUS st_bi = pQO(hRo, 0 /* ObjectBasicInformation */, obi, sizeof obi, NULL);
                CHECK(st_bi == 0 && obi[1] == 0x00020001u,
                      "dup reserve tracked GrantedAccess st=0x%08lx got=0x%08lx", (unsigned long)st_bi, (unsigned long)obi[1]);
                CloseHandle(hRo);
            }
            CloseHandle(hRes);
        }
    }

    /* PrivateNamespace (PNS_KIND): Directory type name + STATUS_ACCESS_DENIED on wait */
    {
        HANDLE bd = CreateBoundaryDescriptorW(L"H26PnsBd", 0);
        BYTE sid_buf[SECURITY_MAX_SID_SIZE];
        DWORD sid_sz = sizeof sid_buf;
        if (bd && CreateWellKnownSid(WinWorldSid, NULL, sid_buf, &sid_sz) && AddSIDToBoundaryDescriptor(&bd, sid_buf)) {
            HANDLE pns = CreatePrivateNamespaceW(NULL, bd, L"H26PnsTest");
            CHECK(pns != NULL, "CreatePrivateNamespaceW err=%lu", GetLastError());
            if (pns) {
                check_obj_type(pQO, pns, L"Directory", "PrivateNamespace");
                LARGE_INTEGER zero = { 0 };
                NTSTATUS wst = pWait(pns, FALSE, &zero);
                CHECK(wst == (NTSTATUS)0xC0000022u, "NtWaitForSingleObject(PNS) st=0x%08lx", (unsigned long)wst);
                ClosePrivateNamespace(pns, PRIVATE_NAMESPACE_FLAG_DESTROY);
            }
            DeleteBoundaryDescriptor(bd);
        }
    }
}

/* =========================================================================
 * H26-CORE-03 & H26-CORE-04: subprocess tests
 * ========================================================================= */
static void test_heap_exit_and_kued_dbg(const WCHAR *exe)
{
    /* H26-CORE-03 */
    {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" heap_exit", exe);
        STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
        DWORD t0 = GetTickCount();
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess heap_exit err=%lu", GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
            DWORD dt = GetTickCount() - t0;
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 77 && dt < 3500,
                  "H26-CORE-03 heap_exit: wr=%lu ec=%lu dt=%lu ms", wr, ec, dt);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* H26-CORE-04 */
    {
        WCHAR cmd[MAX_PATH + 64];
        swprintf(cmd, MAX_PATH + 64, L"\"%ls\" dbg_kued", exe);
        STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess dbg_kued err=%lu", GetLastError());
        if (ok) {
            int saw_exc = 0, exited = 0;
            DWORD ec = 0;
            DEBUG_EVENT ev;
            while (WaitForDebugEvent(&ev, 3000)) {
                DWORD cont = DBG_CONTINUE;
                if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                    if (ev.u.Exception.ExceptionRecord.ExceptionCode == 0xE0001440u) {
                        saw_exc++;
                        cont = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
                    exited = 1;
                    ec = ev.u.ExitProcess.dwExitCode;
                }
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
                if (exited) break;
            }
            CHECK(saw_exc == 1 && exited && ec == 88,
                  "H26-CORE-04 dbg_kued: saw_exc=%d exited=%d ec=%lu", saw_exc, exited, ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* =========================================================================
 * H26-CORE-05 & H26-CORE-06: concurrent VirtualProtect race tests
 * ========================================================================= */
typedef struct { void *page; volatile LONG stop; volatile LONG pause; volatile LONG paused; } FlipCtx;
static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (InterlockedCompareExchange(&c->pause, 0, 0)) {
            InterlockedExchange(&c->paused, 1);
            SwitchToThread();
            continue;
        }
        InterlockedExchange(&c->paused, 0);
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_fault_safe_writebacks(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtCreateEvent pEv = (fn_NtCreateEvent)GetProcAddress(nt, "NtCreateEvent");
    fn_NtAllocateReserveObject pRes = (fn_NtAllocateReserveObject)GetProcAddress(nt, "NtAllocateReserveObject");
    fn_NtCreateSection pSec = (fn_NtCreateSection)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection pMap = (fn_NtMapViewOfSection)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    fn_NtCreatePartition pPart = (fn_NtCreatePartition)GetProcAddress(nt, "NtCreatePartition");
    fn_NtCreateIoRing pIor = (fn_NtCreateIoRing)GetProcAddress(nt, "NtCreateIoRing");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page");
    if (!page) return;

    FlipCtx fc = { page, 0, 0, 0 };
    HANDLE flipper = CreateThread(NULL, 0, flip_prot_thread, &fc, 0, NULL);

    /* H26-CORE-06: writebacks under concurrent PAGE_READONLY flips */
    int av_seen = 0, ok_seen = 0;
    HANDLE *out_h = (HANDLE *)page;
    for (int i = 0; i < 60; i++) {
        NTSTATUS st = pEv(out_h, EVENT_ALL_ACCESS, NULL, 1, FALSE);
        if (st == 0) { ok_seen++; HANDLE h = *out_h; if (h) CloseHandle(h); }
        else if (st == (NTSTATUS)0xC0000005u) av_seen++;
        else CHECK(0, "NtCreateEvent unexpected st=0x%08lx", (unsigned long)st);

        st = pRes(out_h, NULL, 1);
        if (st == 0) { ok_seen++; HANDLE h = *out_h; if (h) CloseHandle(h); }
        else if (st == (NTSTATUS)0xC0000005u) av_seen++;
        else CHECK(0, "NtAllocateReserveObject unexpected st=0x%08lx", (unsigned long)st);

        if (pPart) {
            st = CALL_CREATE_PART(pPart, NULL, out_h, 0x001F0003u, NULL, (ULONG)-1);
            if (st == 0) { ok_seen++; HANDLE h = *out_h; if (h) CloseHandle(h); }
            else if (st == (NTSTATUS)0xC0000005u) av_seen++;
            else CHECK(0, "NtCreatePartition unexpected st=0x%08lx", (unsigned long)st);
        }
        if (pIor) {
            ULONG ver = 300;
            st = pIor(out_h, sizeof ver, &ver, 0, NULL);
            if (st == 0) { ok_seen++; HANDLE h = *out_h; if (h) CloseHandle(h); }
            else if (st == (NTSTATUS)0xC0000005u) av_seen++;
            else CHECK(0, "NtCreateIoRing unexpected st=0x%08lx", (unsigned long)st);
        }
    }

    /* Section + MapViewOfSection writeback race */
    LARGE_INTEGER sz; sz.QuadPart = 4096;
    HANDLE sec = NULL;
    if (pSec(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL) == 0 && sec) {
        void **pbase = (void **)page;
        SIZE_T *psz = (SIZE_T *)((char *)page + 64);
        for (int i = 0; i < 40; i++) {
            DWORD old;
            InterlockedExchange(&fc.pause, 1);
            while (!InterlockedCompareExchange(&fc.paused, 0, 0)) SwitchToThread();
            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
            *pbase = NULL;
            *psz = 0;
            InterlockedExchange(&fc.pause, 0);
            NTSTATUS st = pMap(sec, GetCurrentProcess(), pbase, 0, 0, NULL, psz, 2, 0, PAGE_READWRITE);
            if (st == 0) {
                ok_seen++;
                InterlockedExchange(&fc.pause, 1);
                while (!InterlockedCompareExchange(&fc.paused, 0, 0)) SwitchToThread();
                void *b = *pbase;
                InterlockedExchange(&fc.pause, 0);
                if (b) pUnmap(GetCurrentProcess(), b);
            } else if (st == (NTSTATUS)0xC0000005u) av_seen++;
        }
        CloseHandle(sec);
    }

    /* H26-CORE-05: overlapped named-pipe ReadFile under concurrent OVERLAPPED VirtualProtect */
    WCHAR pname[64];
    swprintf(pname, 64, L"\\\\.\\pipe\\titania_h26_ov_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "named pipe create");
    if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
        OVERLAPPED *ov = (OVERLAPPED *)page;
        char rbuf[32];
        for (int i = 0; i < 60; i++) {
            DWORD old = 0, got = 0;
            InterlockedExchange(&fc.pause, 1);
            while (!InterlockedCompareExchange(&fc.paused, 0, 0)) SwitchToThread();
            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
            memset(ov, 0, sizeof *ov);
            InterlockedExchange(&fc.pause, 0);
            BOOL r = ReadFile(srv, rbuf, sizeof rbuf, &got, ov);
            DWORD err = GetLastError();
            if (!r && err == ERROR_IO_PENDING) {
                InterlockedExchange(&fc.pause, 1);
                while (!InterlockedCompareExchange(&fc.paused, 0, 0)) SwitchToThread();
                VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                CancelIoEx(srv, ov);
                GetOverlappedResult(srv, ov, &got, TRUE);
                InterlockedExchange(&fc.pause, 0);
            } else {
                CHECK(!r && err == ERROR_NOACCESS, "ReadFile unexpected r=%d err=%lu", r, err);
            }
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(flipper, 2000);
        CloseHandle(flipper);
        flipper = NULL;
        /* Verify pipe still works cleanly with zero leaked rd_pend */
        OVERLAPPED wov, rov;
        memset(&wov, 0, sizeof wov); memset(&rov, 0, sizeof rov);
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        rov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wn = 0, rn = 0;
        char msg[] = "ok26", in[8] = { 0 };
        CHECK(WriteFile(cli, msg, 4, &wn, &wov) || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(cli, &wov, &wn, TRUE)), "pipe write after race");
        CHECK(ReadFile(srv, in, 4, &rn, &rov) || (GetLastError() == ERROR_IO_PENDING && GetOverlappedResult(srv, &rov, &rn, TRUE)), "pipe read after race");
        CHECK(rn == 4 && memcmp(in, "ok26", 4) == 0, "pipe data after race");
        CloseHandle(wov.hEvent); CloseHandle(rov.hEvent);
        CloseHandle(cli); CloseHandle(srv);
    }
    if (flipper) {
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(flipper, 2000);
        CloseHandle(flipper);
    }
    CHECK(ok_seen > 0, "writeback race saw ok=%d av=%d", ok_seen, av_seen);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* =========================================================================
 * H26-CORE-07: NtMapViewOfSectionEx MEM_ADDRESS_REQUIREMENTS
 * ========================================================================= */
static void test_map_view_ex(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtCreateSection pSec = (fn_NtCreateSection)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSectionEx pMapEx = (fn_NtMapViewOfSectionEx)GetProcAddress(nt, "NtMapViewOfSectionEx");
    fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");

    LARGE_INTEGER sz; sz.QuadPart = 0x10000;
    HANDLE sec = NULL;
    NTSTATUS st = pSec(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == 0 && sec != NULL, "NtCreateSection st=0x%08lx", (unsigned long)st);
    if (!sec) return;

    /* Reserve & release a 1 MiB region to get a clean [lo, hi] window */
    void *win = VirtualAlloc(NULL, 0x100000, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(win != NULL, "VirtualAlloc window");
    if (win) {
        uintptr_t lo = (uintptr_t)win;
        uintptr_t hi = lo + 0x100000 - 1;
        VirtualFree(win, 0, MEM_RELEASE);

        MEM_ADDR_REQ req = { (PVOID)lo, (PVOID)hi, 0 };
        MEM_EXT_PARAM ep; memset(&ep, 0, sizeof ep);
        ep.Type = 1 /* MemExtendedParameterAddressRequirements */;
        ep.Pointer = &req;

        /* 1. MEM_TOP_DOWN vs bottom-up */
        void *b_bot = NULL, *b_top = NULL;
        SIZE_T s_bot = 0, s_top = 0;
        st = pMapEx(sec, GetCurrentProcess(), &b_bot, NULL, &s_bot, 0, PAGE_READWRITE, &ep, 1);
        CHECK(st == 0 && (uintptr_t)b_bot >= lo && (uintptr_t)b_bot + 0x10000 - 1 <= hi,
              "MapEx bottom-up st=0x%08lx base=%p", (unsigned long)st, b_bot);
        st = pMapEx(sec, GetCurrentProcess(), &b_top, NULL, &s_top, MEM_TOP_DOWN, PAGE_READWRITE, &ep, 1);
        CHECK(st == 0 && (uintptr_t)b_top >= lo && (uintptr_t)b_top + 0x10000 - 1 <= hi,
              "MapEx top-down st=0x%08lx base=%p", (unsigned long)st, b_top);
        if (b_bot && b_top)
            CHECK((uintptr_t)b_top > (uintptr_t)b_bot, "MEM_TOP_DOWN must map higher: top=%p bot=%p", b_top, b_bot);
        if (b_top) pUnmap(GetCurrentProcess(), b_top);
        if (b_bot) pUnmap(GetCurrentProcess(), b_bot);

        /* 2. Huge ViewSize near SIZE_MAX must not wrap page_up() to 0 */
        void *b_ovf = NULL;
        SIZE_T s_ovf = (SIZE_T)-16;
        st = pMapEx(sec, GetCurrentProcess(), &b_ovf, NULL, &s_ovf, 0, PAGE_READWRITE, &ep, 1);
        CHECK(st == (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */ || st == (NTSTATUS)0xC000001Fu,
              "MapEx huge ViewSize st=0x%08lx", (unsigned long)st);

        /* 3. ViewSize == 0 with SectionOffset >= section_size -> STATUS_INVALID_VIEW_SIZE */
        void *b_off = NULL;
        SIZE_T s_off = 0;
        LARGE_INTEGER off; off.QuadPart = 0x20000;
        st = pMapEx(sec, GetCurrentProcess(), &b_off, &off, &s_off, 0, PAGE_READWRITE, &ep, 1);
        CHECK(st == (NTSTATUS)0xC000001Fu /* STATUS_INVALID_VIEW_SIZE */,
              "MapEx off>=msz st=0x%08lx", (unsigned long)st);
    }
    CloseHandle(sec);
}

/* =========================================================================
 * H26-CORE-08: Removed artificial caps
 * ========================================================================= */
static DWORD WINAPI nop_thread(void *arg) { (void)arg; return 0; }

static void test_removed_caps(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    fn_LdrSetDllDirectory pSetDir = (fn_LdrSetDllDirectory)GetProcAddress(nt, "LdrSetDllDirectory");
    fn_LdrGetDllDirectory pGetDir = (fn_LdrGetDllDirectory)GetProcAddress(nt, "LdrGetDllDirectory");
    fn_NumaVirtualQueryNode pNuma = (fn_NumaVirtualQueryNode)GetProcAddress(k32, "NumaVirtualQueryNode");
    fn_NtCreateThreadEx pCreateTh = (fn_NtCreateThreadEx)GetProcAddress(nt, "NtCreateThreadEx");
    fn_NtSetCachedSigningLevel pSetSign = (fn_NtSetCachedSigningLevel)GetProcAddress(nt, "NtSetCachedSigningLevel");

    /* 1. LdrGetDllDirectory > 1024 WCHARs */
    if (pSetDir && pGetDir) {
        WCHAR long_dir[1300];
        wcscpy(long_dir, L"C:\\");
        for (int i = 3; i < 1200; i++) long_dir[i] = (i % 16 == 0) ? L'\\' : L'a';
        long_dir[1200] = 0;
        USTR set_u; init_ustr(&set_u, long_dir);
        NTSTATUS st = pSetDir(&set_u);
        CHECK(st == 0, "LdrSetDllDirectory(1200) st=0x%08lx", (unsigned long)st);
        WCHAR got_buf[1300] = { 0 };
        USTR got_u = { 0, sizeof got_buf, got_buf };
        st = pGetDir(&got_u);
        CHECK(st == 0 && got_u.Length == 1200 * sizeof(WCHAR) && wcscmp(got_buf, long_dir) == 0,
              "LdrGetDllDirectory(1200) st=0x%08lx len=%u", (unsigned long)st, (unsigned)got_u.Length);
        pSetDir(NULL);
    }

    /* 2. NumaVirtualQueryNode > 4096 ranges */
    if (pNuma) {
        const ULONG N = 5000;
        ULONG_PTR *in = (ULONG_PTR *)calloc(N, sizeof(ULONG_PTR));
        ULONG_PTR *out = (ULONG_PTR *)calloc(N, sizeof(ULONG_PTR));
        for (ULONG i = 0; i < N; i++) in[i] = (ULONG_PTR)0x10000 + (ULONG_PTR)i * 0x1000 + 0x123;
        uint64_t got = pNuma(N, in, out, (SIZE_T)N * sizeof(ULONG_PTR));
        CHECK(got == N && out[N - 1] == (in[N - 1] & ~(ULONG_PTR)0xFFFu),
              "NumaVirtualQueryNode(5000) got=%llu", (unsigned long long)got);
        free(in); free(out);
    }

    /* 3. g_ws_watch_ring > 4096 entries (lock/unlock 16 pages x 270 = 4320 entries, staying under RLIMIT_MEMLOCK) */
    {
        typedef BOOL (WINAPI *fn_InitWsWatch)(HANDLE);
        typedef BOOL (WINAPI *fn_GetWsChangesEx)(HANDLE, PSAPI_WS_WATCH_INFORMATION_EX *, DWORD *);
        fn_InitWsWatch pInitWs = (fn_InitWsWatch)GetProcAddress(k32, "K32InitializeProcessForWsWatch");
        fn_GetWsChangesEx pGetWsEx = (fn_GetWsChangesEx)GetProcAddress(k32, "K32GetWsChangesEx");
        CHECK(pInitWs && pGetWsEx && pInitWs(GetCurrentProcess()), "InitializeProcessForWsWatch");
        const size_t CHUNK = 16, ITERS = 270, WANT = CHUNK * ITERS;
        void *mem = VirtualAlloc(NULL, CHUNK * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc ws chunk");
        if (mem && pGetWsEx) {
            memset(mem, 1, CHUNK * 4096);
            size_t locked = 0;
            for (size_t i = 0; i < ITERS; i++) {
                if (VirtualLock(mem, CHUNK * 4096)) {
                    locked += CHUNK;
                    VirtualUnlock(mem, CHUNK * 4096);
                }
            }
            CHECK(locked >= WANT, "VirtualLock recorded %zu (want %zu)", locked, WANT);
            DWORD cap = (DWORD)((WANT + 64) * sizeof(PSAPI_WS_WATCH_INFORMATION_EX));
            PSAPI_WS_WATCH_INFORMATION_EX *arr = (PSAPI_WS_WATCH_INFORMATION_EX *)calloc(1, cap);
            size_t total = 0;
            for (int round = 0; round < 4; round++) {
                DWORD cb = cap;
                if (!pGetWsEx(GetCurrentProcess(), arr, &cb)) break;
                for (size_t i = 0; arr[i].BasicInfo.FaultingPc || arr[i].BasicInfo.FaultingVa; i++) total++;
            }
            CHECK(total >= WANT, "K32GetWsChangesEx drained %zu (want >= %zu)", total, WANT);
            free(arr);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* 4. NtCreateThreadEx > 8 output attributes */
    if (pCreateTh) {
        struct { SIZE_T TotalLength; PS_ATTR Attrs[10]; } al;
        CID cids[10];
        SIZE_T rets[10];
        memset(&al, 0, sizeof al);
        memset(cids, 0, sizeof cids);
        memset(rets, 0, sizeof rets);
        al.TotalLength = sizeof al;
        for (int i = 0; i < 10; i++) {
            al.Attrs[i].Attribute = 0x10003 /* PS_ATTRIBUTE_CLIENT_ID */;
            al.Attrs[i].Size = sizeof(CID);
            al.Attrs[i].ValuePtr = &cids[i];
            al.Attrs[i].ReturnLength = &rets[i];
        }
        HANDLE th = NULL;
        NTSTATUS st = pCreateTh(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)nop_thread, NULL, 0, 0, 0, 0, &al);
        CHECK(st == 0 && th != NULL, "NtCreateThreadEx(10 attrs) st=0x%08lx", (unsigned long)st);
        if (th) {
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CHECK(cids[9].UniqueThread != NULL && rets[9] == sizeof(CID),
                  "10th PS_ATTRIBUTE_CLIENT_ID tid=%p ret=%zu", cids[9].UniqueThread, (size_t)rets[9]);
        }
    }

    /* 5. CreateActCtxW > 4096-char path must not fail with ERROR_NOACCESS */
    {
        WCHAR long_p[4300];
        wcscpy(long_p, L"C:\\");
        for (int i = 3; i < 4200; i++) long_p[i] = (i % 64 == 0) ? L'\\' : L'x';
        wcscpy(long_p + 4200, L".manifest");
        ACTCTXW ac; memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.lpSource = long_p;
        SetLastError(0);
        HANDLE h = CreateActCtxW(&ac);
        DWORD err = GetLastError();
        CHECK(h == INVALID_HANDLE_VALUE && err != ERROR_NOACCESS,
              "CreateActCtxW(4209 chars) err=%lu (must not be ERROR_NOACCESS)", err);
    }

    /* 6. NtSetCachedSigningLevel count > 64 */
    if (pSetSign) {
        WCHAR tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        WCHAR fpath[MAX_PATH + 32];
        swprintf(fpath, MAX_PATH + 32, L"%lsh26_sign_%lu.tmp", tmp, GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sign tmp");
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE srcs[70];
            for (int i = 0; i < 70; i++) srcs[i] = hf;
            NTSTATUS st = pSetSign(0, 4, srcs, 70, hf);
            CHECK(st == (NTSTATUS)0xC00000BBu /* STATUS_NOT_SUPPORTED */,
                  "NtSetCachedSigningLevel(70) st=0x%08lx", (unsigned long)st);
            CloseHandle(hf);
            DeleteFileW(fpath);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "heap_exit") == 0) return run_child_heap_exit();
    if (argc >= 2 && strcmp(argv[1], "dbg_kued") == 0)  return run_child_dbg_kued();

    WCHAR exe[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exe, MAX_PATH);

    test_custom_kinds_and_collisions();
    test_heap_exit_and_kued_dbg(exe);
    test_fault_safe_writebacks();
    test_map_view_ex();
    test_removed_caps();

    if (g_fails == 0) {
        printf("TEST_H26_CORE_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H26_CORE_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
