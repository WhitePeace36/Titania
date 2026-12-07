/* Topic 513: Pure Windows 10 ntdll syscall parity — WaitCompletionPacket family
 * (NtCreateWaitCompletionPacket, NtAssociateWaitCompletionPacket, NtCancelWaitCompletionPacket),
 * Timer2/IRTimer family (NtCreateTimer2, NtCreateIRTimer, NtSetTimer2, NtCancelTimer2),
 * plus NtFlushWriteBuffer, NtGetCurrentProcessorNumberEx, and NtExtendSection.
 * Tested via both GetProcAddress(ntdll, Nt/Zw*) and raw x64 syscall / i386 Wow64Transition. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_TIMEOUT                ((NTSTATUS)0x00000102)
#define ST_PENDING                ((NTSTATUS)0x00000103)
#define ST_OBJECT_NAME_EXISTS     ((NTSTATUS)0x40000000)
#define ST_GUARD_PAGE_VIOLATION   ((NTSTATUS)0x80000001)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_COLLISION  ((NTSTATUS)0xC0000035)
#define ST_SECTION_NOT_EXTENDED   ((NTSTATUS)0xC0000087)
#define ST_CANCELLED              ((NTSTATUS)0xC0000120)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { ULONG Version; ULONG Reserved; LONGLONG NoWakeTolerance; } T2_SET_PARAMETERS_;
typedef struct { ULONG Version; ULONG Reserved; } T2_CANCEL_PARAMETERS_;
typedef struct { void *BaseAddress; ULONG AllocationAttributes; LONGLONG MaximumSize; } SBI_;
typedef struct {
    US_ TypeName;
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
    ULONG GenericRead, GenericWrite, GenericExecute, GenericAll;
    ULONG ValidAccessMask;
    BYTE SecurityRequired;
    BYTE MaintainHandleCount;
    BYTE TypeIndex;
    BYTE ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} OTI_;

/* Syscall numbers (Windows 10 2004-22H2 / 19045) */
enum {
    N_ASSOC_WCP     = 0x0090,
    N_CANCEL_TIMER2 = 0x0094,
    N_CANCEL_WCP    = 0x0095,
    N_CREATE_IRTMR  = 0x00ac,
    N_CREATE_TIMER2 = 0x00c4,
    N_CREATE_WCP    = 0x00ca,
    N_EXTEND_SEC    = 0x00e3,
    N_FLUSH_WB      = 0x00ed,
    N_GET_PROC_EX   = 0x00f5,
    N_SET_TIMER2    = 0x01b0,
};

typedef NTSTATUS (WINAPI *pNtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, void *, void *, NTSTATUS, ULONG_PTR, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtCreateTimer2)(HANDLE *, void *, OA_ *, ULONG, ACCESS_MASK);
typedef NTSTATUS (WINAPI *pNtCreateIRTimer)(HANDLE *, ACCESS_MASK);
typedef NTSTATUS (WINAPI *pNtSetTimer2)(HANDLE, const LARGE_INTEGER *, const LARGE_INTEGER *, const T2_SET_PARAMETERS_ *);
typedef NTSTATUS (WINAPI *pNtCancelTimer2)(HANDLE, const T2_CANCEL_PARAMETERS_ *);
typedef NTSTATUS (WINAPI *pNtFlushWriteBuffer)(void);
typedef NTSTATUS (WINAPI *pNtGetCurrentProcessorNumberEx)(PROCESSOR_NUMBER *);
typedef NTSTATUS (WINAPI *pNtExtendSection)(HANDLE, LARGE_INTEGER *);

typedef NTSTATUS (WINAPI *pNtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (WINAPI *pNtRemoveIoCompletion)(HANDLE, ULONG_PTR *, void **, IOSB_ *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtCreateTimer)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (WINAPI *pNtSetTimer)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtCancelTimer)(HANDLE, BOOLEAN *);
typedef NTSTATUS (WINAPI *pNtQueryTimer)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtCreateSection)(HANDLE *, ACCESS_MASK, OA_ *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
typedef NTSTATUS (WINAPI *pNtQuerySection)(HANDLE, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtDuplicateObject)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, ULONG, ULONG);

static pNtCreateWaitCompletionPacket fnCreateWcp, fnZwCreateWcp;
static pNtAssociateWaitCompletionPacket fnAssocWcp, fnZwAssocWcp;
static pNtCancelWaitCompletionPacket fnCancelWcp, fnZwCancelWcp;
static pNtCreateTimer2 fnCreateTimer2, fnZwCreateTimer2;
static pNtCreateIRTimer fnCreateIRTimer, fnZwCreateIRTimer;
static pNtSetTimer2 fnSetTimer2, fnZwSetTimer2;
static pNtCancelTimer2 fnCancelTimer2, fnZwCancelTimer2;
static pNtFlushWriteBuffer fnFlushWB, fnZwFlushWB;
static pNtGetCurrentProcessorNumberEx fnGetProcEx, fnZwGetProcEx;
static pNtExtendSection fnExtendSec, fnZwExtendSec;

static pNtCreateIoCompletion fnCreateIocp;
static pNtRemoveIoCompletion fnRemoveIocp;
static pNtQueryObject fnQueryObject;
static pNtCreateTimer fnCreateTimer;
static pNtSetTimer fnSetTimer;
static pNtCancelTimer fnCancelTimer;
static pNtQueryTimer fnQueryTimer;
static pNtWaitForSingleObject fnWaitSingle;
static pNtCreateSection fnCreateSection;
static pNtQuerySection fnQuerySection;
static pNtMapViewOfSection fnMapView;
static pNtUnmapViewOfSection fnUnmapView;
static pNtDuplicateObject fnDupObj;

static unsigned char *stub_mem;
static void *emit_raw(size_t slot, DWORD num, int nargs)
{
#ifdef _WIN64
    (void)nargs;
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &num, 4);
#else
    unsigned char b[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    memcpy(b + 1, &num, 4);
    b[13] = (unsigned char)(4 * nargs);
#endif
    memcpy(stub_mem + slot * 32, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), stub_mem + slot * 32, sizeof b);
    return stub_mem + slot * 32;
}

static void check_obj_type(HANDLE h, const WCHAR *want)
{
    BYTE buf[512];
    ULONG ret = 0;
    memset(buf, 0, sizeof buf);
    NTSTATUS st = fnQueryObject(h, 2 /* ObjectTypeInformation */, buf, sizeof buf, &ret);
    CHECKX(st, ST_SUCCESS);
    OTI_ *oti = (OTI_ *)buf;
    CHECK(oti->TypeName.Buffer != NULL);
    CHECKX(oti->TypeName.Length, wcslen(want) * 2);
    CHECK(oti->TypeName.Buffer && memcmp(oti->TypeName.Buffer, want, wcslen(want) * 2) == 0);
    CHECK(oti->TypeIndex >= 2);
}

typedef struct { HANDLE ev; DWORD delay_ms; } sig_arg;
static DWORD WINAPI signal_after(void *p)
{
    sig_arg *a = (sig_arg *)p;
    Sleep(a->delay_ms);
    SetEvent(a->ev);
    return 0;
}

static void test_exports_and_stubs(HMODULE nt)
{
    static const struct { const char *nt_name, *zw_name; DWORD num; } syscalls[] = {
        { "NtAssociateWaitCompletionPacket", "ZwAssociateWaitCompletionPacket", N_ASSOC_WCP },
        { "NtCancelTimer2",                  "ZwCancelTimer2",                  N_CANCEL_TIMER2 },
        { "NtCancelWaitCompletionPacket",    "ZwCancelWaitCompletionPacket",    N_CANCEL_WCP },
        { "NtCreateIRTimer",                 "ZwCreateIRTimer",                 N_CREATE_IRTMR },
        { "NtCreateTimer2",                  "ZwCreateTimer2",                  N_CREATE_TIMER2 },
        { "NtCreateWaitCompletionPacket",    "ZwCreateWaitCompletionPacket",    N_CREATE_WCP },
        { "NtExtendSection",                 "ZwExtendSection",                 N_EXTEND_SEC },
        { "NtFlushWriteBuffer",              "ZwFlushWriteBuffer",              N_FLUSH_WB },
        { "NtGetCurrentProcessorNumberEx",   "ZwGetCurrentProcessorNumberEx",   N_GET_PROC_EX },
        { "NtSetTimer2",                     "ZwSetTimer2",                     N_SET_TIMER2 },
    };
    for (size_t i = 0; i < sizeof syscalls / sizeof syscalls[0]; i++) {
        unsigned char *pn = (unsigned char *)GetProcAddress(nt, syscalls[i].nt_name);
        unsigned char *pz = (unsigned char *)GetProcAddress(nt, syscalls[i].zw_name);
        CHECK(pn != NULL);
        CHECK(pz != NULL);
#ifdef _WIN64
        if (pn && pz) {
            static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 };
            CHECK(memcmp(pn, head, 4) == 0);
            CHECK(memcmp(pz, head, 4) == 0);
            DWORD n1 = 0, n2 = 0;
            memcpy(&n1, pn + 4, 4);
            memcpy(&n2, pz + 4, 4);
            CHECKX(n1, syscalls[i].num);
            CHECKX(n2, syscalls[i].num);
        }
#endif
    }
}

static void test_wcp(void *ro_page, void *guard_page)
{
    /* Probe-before-handle / bad pointer checks */
    CHECKX(fnCreateWcp(NULL, MAXIMUM_ALLOWED, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnCreateWcp((HANDLE *)ro_page, MAXIMUM_ALLOWED, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnCreateWcp((HANDLE *)(ULONG_PTR)0xDEAD0000u, MAXIMUM_ALLOWED, NULL), ST_ACCESS_VIOLATION);

    OA_ bad_oa; memset(&bad_oa, 0, sizeof bad_oa); bad_oa.Length = 4;
    HANDLE hWcp = NULL;
    CHECKX(fnCreateWcp(&hWcp, MAXIMUM_ALLOWED, &bad_oa), ST_INVALID_PARAMETER);
    CHECKX(fnCreateWcp(&hWcp, MAXIMUM_ALLOWED, (OA_ *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);

    /* Guard page write probe */
    DWORD oldp = 0;
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECKX(fnCreateWcp((HANDLE *)guard_page, MAXIMUM_ALLOWED, NULL), ST_GUARD_PAGE_VIOLATION);

    /* Valid creation + ObjectTypeInformation */
    CHECKX(fnCreateWcp(&hWcp, MAXIMUM_ALLOWED, NULL), ST_SUCCESS);
    CHECK(hWcp != NULL);
    check_obj_type(hWcp, L"WaitCompletionPacket");

    /* DuplicateObject keeps WCP working */
    HANDLE hWcpDup = NULL;
    CHECKX(fnDupObj(GetCurrentProcess(), hWcp, GetCurrentProcess(), &hWcpDup, 0, 0, 2 /* DUPLICATE_SAME_ACCESS */), ST_SUCCESS);
    CHECK(hWcpDup != NULL);
    check_obj_type(hWcpDup, L"WaitCompletionPacket");
    CloseHandle(hWcpDup);

    /* Named WCP + collision + OBJ_OPENIF */
    WCHAR wcp_name_buf[64];
    swprintf(wcp_name_buf, 64, L"\\BaseNamedObjects\\tt_wcp_513_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(wcslen(wcp_name_buf) * 2), (USHORT)(wcslen(wcp_name_buf) * 2 + 2), wcp_name_buf };
    OA_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hNamed1 = NULL, hNamed2 = NULL;
    CHECKX(fnCreateWcp(&hNamed1, MAXIMUM_ALLOWED, &oa), ST_SUCCESS);
    CHECKX(fnCreateWcp(&hNamed2, MAXIMUM_ALLOWED, &oa), ST_OBJECT_NAME_COLLISION);
    oa.Attributes |= 0x80 /* OBJ_OPENIF */;
    CHECKX(fnCreateWcp(&hNamed2, MAXIMUM_ALLOWED, &oa), ST_OBJECT_NAME_EXISTS);
    CloseHandle(hNamed1);
    CloseHandle(hNamed2);

    /* Cancel on unassociated WCP -> STATUS_CANCELLED */
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_CANCELLED);
    CHECKX(fnCancelWcp(hWcp, TRUE), ST_CANCELLED);
    CHECKX(fnCancelWcp((HANDLE)(ULONG_PTR)0x7FFF0, FALSE), ST_INVALID_HANDLE);
    CHECKX(fnCancelWcp(GetCurrentProcess(), FALSE), ST_OBJECT_TYPE_MISMATCH);

    /* Create IOCP + Event + non-waitable handles */
    HANDLE hIocp = NULL;
    CHECKX(fnCreateIocp(&hIocp, MAXIMUM_ALLOWED, NULL, 1), ST_SUCCESS);
    HANDLE hEvAuto = CreateEventA(NULL, FALSE, TRUE, NULL);
    HANDLE hEvMan  = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hMut    = CreateMutexA(NULL, FALSE, NULL);
    HANDLE hSec = NULL;
    LARGE_INTEGER secSz; secSz.QuadPart = 4096;
    CHECKX(fnCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, &secSz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_SUCCESS);

    /* Probe-before-handle on AlreadySignaled */
    CHECKX(fnAssocWcp((HANDLE)(ULONG_PTR)0x7FFF0, (HANDLE)(ULONG_PTR)0x7FFF0, (HANDLE)(ULONG_PTR)0x7FFF0,
                      NULL, NULL, 0, 0, (BOOLEAN *)ro_page), ST_ACCESS_VIOLATION);
    CHECKX(fnAssocWcp((HANDLE)(ULONG_PTR)0x7FFF0, (HANDLE)(ULONG_PTR)0x7FFF0, (HANDLE)(ULONG_PTR)0x7FFF0,
                      NULL, NULL, 0, 0, (BOOLEAN *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);

    /* Type / handle / access validation */
    BOOLEAN already = 0xAA;
    CHECKX(fnAssocWcp(hEvAuto, hIocp, hEvAuto, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hEvAuto, hEvAuto, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hIocp, hSec, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hIocp, hMut, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hIocp, hWcp, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hIocp, (HANDLE)(LONG_PTR)-4, NULL, NULL, 0, 0, &already), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnAssocWcp(hWcp, hIocp, (HANDLE)(ULONG_PTR)0x7FFF0, NULL, NULL, 0, 0, &already), ST_INVALID_HANDLE);

    HANDLE hWcpNoAcc = NULL;
    CHECKX(fnCreateWcp(&hWcpNoAcc, 0, NULL), ST_SUCCESS);
    CHECKX(fnAssocWcp(hWcpNoAcc, hIocp, hEvAuto, NULL, NULL, 0, 0, &already), ST_ACCESS_DENIED);
    CHECKX(fnCancelWcp(hWcpNoAcc, FALSE), ST_ACCESS_DENIED);
    CloseHandle(hWcpNoAcc);

    /* Already-signaled auto-reset event: consumes event, queues packet with WCP tracked until dequeued/removed */
    already = FALSE;
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvAuto, (void *)(ULONG_PTR)0x1111, (void *)(ULONG_PTR)0x2222,
                      (NTSTATUS)0x00000123, (ULONG_PTR)0x3333, &already), ST_SUCCESS);
    CHECKX(already, TRUE);
    CHECKX(WaitForSingleObject(hEvAuto, 0), WAIT_TIMEOUT); /* auto-reset consumed */
    /* While already-signaled packet sits in IOCP ring: double-associate fails, Cancel(FALSE)->PENDING */
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvMan, NULL, NULL, 0, 0, NULL), ST_INVALID_PARAMETER);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_PENDING);
    ULONG_PTR key = 0; void *apc = NULL; IOSB_ iosb = { { 0 }, 0 };
    LARGE_INTEGER zto; zto.QuadPart = 0;
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS);
    CHECKX(key, 0x1111);
    CHECKX((ULONG_PTR)apc, 0x2222);
    CHECKX(iosb.Status, 0x00000123);
    CHECKX(iosb.Information, 0x3333);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_CANCELLED);        /* dequeued -> disassociated */

    /* Already-signaled packet removed via Cancel(TRUE) */
    SetEvent(hEvAuto);
    already = FALSE;
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvAuto, (void *)(ULONG_PTR)0x1234, NULL, 0, 56, &already), ST_SUCCESS);
    CHECKX(already, TRUE);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_PENDING);
    CHECKX(fnCancelWcp(hWcp, TRUE), ST_SUCCESS);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_CANCELLED);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_TIMEOUT);

    /* Semaphore already-signaled count consumption */
    HANDLE hSem = CreateSemaphoreA(NULL, 2, 2, NULL);
    CHECKX(fnAssocWcp(hWcp, hIocp, hSem, (void *)1, (void *)2, 0, 10, &already), ST_SUCCESS);
    CHECKX(already, TRUE);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS); CHECKX(key, 1);
    CHECKX(fnAssocWcp(hWcp, hIocp, hSem, (void *)3, (void *)4, 0, 20, &already), ST_SUCCESS);
    CHECKX(already, TRUE);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS); CHECKX(key, 3);
    CHECKX(fnAssocWcp(hWcp, hIocp, hSem, (void *)5, (void *)6, 0, 30, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_SUCCESS);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_TIMEOUT);
    CloseHandle(hSem);

    /* Pending association -> duplicate associate fails -> async thread signals -> dequeue -> re-associate works */
    already = TRUE;
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvAuto, (void *)(ULONG_PTR)0xAAAA, (void *)(ULONG_PTR)0xBBBB,
                      (NTSTATUS)0x00000042, (ULONG_PTR)0xCCCC, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvMan, NULL, NULL, 0, 0, NULL), ST_INVALID_PARAMETER);

    sig_arg sa = { hEvAuto, 20 };
    HANDLE th = CreateThread(NULL, 0, signal_after, &sa, 0, NULL);
    CHECK(th != NULL);
    LARGE_INTEGER to2s; to2s.QuadPart = -20000000LL; /* 2s */
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &to2s), ST_SUCCESS);
    CHECKX(key, 0xAAAA);
    CHECKX((ULONG_PTR)apc, 0xBBBB);
    CHECKX(iosb.Status, 0x00000042);
    CHECKX(iosb.Information, 0xCCCC);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    /* Signaled packet queued in IOCP: Cancel(FALSE) -> STATUS_PENDING, Cancel(TRUE) -> removes & STATUS_SUCCESS */
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvAuto, (void *)(ULONG_PTR)0x5555, (void *)(ULONG_PTR)0x6666, 0, 77, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    SetEvent(hEvAuto);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_PENDING);
    CHECKX(fnCancelWcp(hWcp, TRUE), ST_SUCCESS);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_CANCELLED);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_TIMEOUT); /* packet was removed */

    /* Cancel pending association before signal -> STATUS_SUCCESS, signal posts nothing */
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvAuto, (void *)9, (void *)9, 0, 9, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    CHECKX(fnCancelWcp(hWcp, FALSE), ST_SUCCESS);
    SetEvent(hEvAuto);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_TIMEOUT);
    ResetEvent(hEvAuto);

    /* Manual-reset event wakes TWO associated WCPs */
    HANDLE hWcp2 = NULL;
    CHECKX(fnZwCreateWcp(&hWcp2, MAXIMUM_ALLOWED, NULL), ST_SUCCESS);
    CHECKX(fnAssocWcp(hWcp, hIocp, hEvMan, (void *)0x101, NULL, 0, 1, &already), ST_SUCCESS); CHECKX(already, FALSE);
    CHECKX(fnZwAssocWcp(hWcp2, hIocp, hEvMan, (void *)0x202, NULL, 0, 2, &already), ST_SUCCESS); CHECKX(already, FALSE);
    SetEvent(hEvMan);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS); CHECKX(key, 0x101);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS); CHECKX(key, 0x202);
    ResetEvent(hEvMan);

    /* CloseHandle while pending association: clean teardown, no crash/leak */
    CHECKX(fnAssocWcp(hWcp2, hIocp, hEvMan, (void *)0x303, NULL, 0, 3, &already), ST_SUCCESS); CHECKX(already, FALSE);
    CloseHandle(hWcp2);
    SetEvent(hEvMan);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_TIMEOUT);
    ResetEvent(hEvMan);

    /* Raw syscall path for all 3 WCP syscalls (including 8-arg NtAssociateWaitCompletionPacket!) */
    pNtCreateWaitCompletionPacket rawCreateWcp = (pNtCreateWaitCompletionPacket)emit_raw(0, N_CREATE_WCP, 3);
    pNtAssociateWaitCompletionPacket rawAssocWcp = (pNtAssociateWaitCompletionPacket)emit_raw(1, N_ASSOC_WCP, 8);
    pNtCancelWaitCompletionPacket rawCancelWcp = (pNtCancelWaitCompletionPacket)emit_raw(2, N_CANCEL_WCP, 2);
    HANDLE hRawWcp = NULL;
    CHECKX(rawCreateWcp(&hRawWcp, MAXIMUM_ALLOWED, NULL), ST_SUCCESS);
    CHECK(hRawWcp != NULL);
    already = TRUE;
    CHECKX(rawAssocWcp(hRawWcp, hIocp, hEvAuto, (void *)(ULONG_PTR)0x7777, (void *)(ULONG_PTR)0x8888,
                       (NTSTATUS)0x00000099, (ULONG_PTR)0x9999, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    SetEvent(hEvAuto);
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &zto), ST_SUCCESS);
    CHECKX(key, 0x7777);
    CHECKX((ULONG_PTR)apc, 0x8888);
    CHECKX(iosb.Status, 0x00000099);
    CHECKX(iosb.Information, 0x9999);
    CHECKX(rawCancelWcp(hRawWcp, FALSE), ST_CANCELLED);
    CloseHandle(hRawWcp);

    CloseHandle(hSec);
    CloseHandle(hMut);
    CloseHandle(hEvMan);
    CloseHandle(hEvAuto);
    CloseHandle(hIocp);
    CloseHandle(hWcp);
}

static void test_timer2(void *ro_page, void *guard_page)
{
    /* Probe & parameter validation on NtCreateTimer2 / NtCreateIRTimer */
    CHECKX(fnCreateTimer2(NULL, NULL, NULL, 0, TIMER_ALL_ACCESS), ST_ACCESS_VIOLATION);
    CHECKX(fnCreateTimer2((HANDLE *)ro_page, NULL, NULL, 0, TIMER_ALL_ACCESS), ST_ACCESS_VIOLATION);
    CHECKX(fnCreateIRTimer(NULL, TIMER_ALL_ACCESS), ST_ACCESS_VIOLATION);
    CHECKX(fnCreateIRTimer((HANDLE *)ro_page, TIMER_ALL_ACCESS), ST_ACCESS_VIOLATION);

    DWORD oldp = 0;
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECKX(fnCreateTimer2((HANDLE *)guard_page, NULL, NULL, 0, TIMER_ALL_ACCESS), ST_GUARD_PAGE_VIOLATION);

    const ULONG EX_TIMER_HIGH_RES = 0x00000004u;
    const ULONG EX_TIMER_NO_WAKE  = 0x00000008u;
    const ULONG EX_TIMER_NOTIF    = 0x80000000u;

    HANDLE hT2 = NULL;
    CHECKX(fnCreateTimer2(&hT2, (void *)1, NULL, 0, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);     /* Reserved1 != NULL */
    CHECKX(fnCreateTimer2(&hT2, NULL, NULL, 0x1, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);       /* legacy bit 1 invalid */
    CHECKX(fnCreateTimer2(&hT2, NULL, NULL, 0x2, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);       /* unknown bit */
    CHECKX(fnCreateTimer2(&hT2, NULL, NULL, 0x10, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);      /* unknown bit */
    CHECKX(fnCreateTimer2(&hT2, NULL, NULL, EX_TIMER_HIGH_RES | EX_TIMER_NO_WAKE, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);
    CHECKX(fnCreateTimer2(&hT2, NULL, NULL, EX_TIMER_NOTIF | EX_TIMER_HIGH_RES | EX_TIMER_NO_WAKE, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);

    /* Valid EX_TIMER_* attribute combinations + ObjectTypeInformation == "IRTimer" */
    static const ULONG good_attrs[] = {
        0, 0x4, 0x8, 0x80000000u, 0x80000004u, 0x80000008u
    };
    for (size_t i = 0; i < sizeof good_attrs / sizeof good_attrs[0]; i++) {
        HANDLE h = NULL;
        CHECKX(fnCreateTimer2(&h, NULL, NULL, good_attrs[i], TIMER_ALL_ACCESS), ST_SUCCESS);
        CHECK(h != NULL);
        check_obj_type(h, L"IRTimer");
        CloseHandle(h);
    }

    /* Type isolation: IRTimer vs legacy Timer */
    HANDLE hIr = NULL, hNotif = NULL, hLeg = NULL;
    CHECKX(fnCreateIRTimer(&hIr, TIMER_ALL_ACCESS), ST_SUCCESS);
    CHECKX(fnZwCreateIRTimer(&hNotif, TIMER_ALL_ACCESS), ST_SUCCESS);
    CloseHandle(hNotif);
    CHECKX(fnCreateTimer2(&hNotif, NULL, NULL, EX_TIMER_NOTIF, TIMER_ALL_ACCESS), ST_SUCCESS);
    CHECKX(fnCreateTimer(&hLeg, TIMER_ALL_ACCESS, NULL, 0), ST_SUCCESS);
    check_obj_type(hIr, L"IRTimer");
    check_obj_type(hNotif, L"IRTimer");
    check_obj_type(hLeg, L"Timer");

    LARGE_INTEGER due; due.QuadPart = -100000LL; /* 10ms */
    CHECKX(fnSetTimer(hIr, &due, NULL, NULL, FALSE, 0, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnCancelTimer(hIr, NULL), ST_OBJECT_TYPE_MISMATCH);
    BYTE tbuf[16];
    CHECKX(fnQueryTimer(hIr, 0, tbuf, sizeof tbuf, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnSetTimer2(hLeg, &due, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(fnCancelTimer2(hLeg, NULL), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(hLeg);

    /* Probe-before-handle on NtSetTimer2 / NtCancelTimer2 */
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, NULL, NULL, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, (LARGE_INTEGER *)(ULONG_PTR)0xDEAD0000u, NULL, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &due, (LARGE_INTEGER *)(ULONG_PTR)0xDEAD0000u, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &due, NULL, (T2_SET_PARAMETERS_ *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);
    T2_SET_PARAMETERS_ bad_sp = { 1, 0, 0 };
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &due, NULL, &bad_sp), ST_INVALID_PARAMETER);
    bad_sp.Version = 0; bad_sp.Reserved = 1;
    CHECKX(fnSetTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &due, NULL, &bad_sp), ST_INVALID_PARAMETER);
    LARGE_INTEGER neg_per; neg_per.QuadPart = -1;
    CHECKX(fnSetTimer2(hIr, &due, &neg_per, NULL), ST_INVALID_PARAMETER);

    CHECKX(fnCancelTimer2((HANDLE)(ULONG_PTR)0x7FFF0, (T2_CANCEL_PARAMETERS_ *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);
    T2_CANCEL_PARAMETERS_ bad_cp = { 1, 0 };
    CHECKX(fnCancelTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &bad_cp), ST_INVALID_PARAMETER);
    bad_cp.Version = 0; bad_cp.Reserved = 2;
    CHECKX(fnCancelTimer2((HANDLE)(ULONG_PTR)0x7FFF0, &bad_cp), ST_INVALID_PARAMETER);
    CHECKX(fnCancelTimer2((HANDLE)(ULONG_PTR)0x7FFF0, NULL), ST_INVALID_HANDLE);

    /* Notification Timer2 (EX_TIMER_NOTIFICATION = 0x80000000): relative due time, stays signaled */
    T2_SET_PARAMETERS_ ok_sp = { 0, 0, 0 };
    T2_CANCEL_PARAMETERS_ ok_cp = { 0, 0 };
    LARGE_INTEGER zto; zto.QuadPart = 0;
    LARGE_INTEGER to2s; to2s.QuadPart = -20000000LL;
    due.QuadPart = -200000LL; /* 20ms */
    CHECKX(fnSetTimer2(hNotif, &due, NULL, &ok_sp), ST_SUCCESS);
    CHECKX(fnWaitSingle(hNotif, FALSE, &zto), ST_TIMEOUT);
    CHECKX(fnWaitSingle(hNotif, FALSE, &to2s), ST_SUCCESS);
    CHECKX(fnWaitSingle(hNotif, FALSE, &zto), ST_SUCCESS); /* Notification: stays signaled */

    /* Cancel disarms armed timer */
    due.QuadPart = -50000000LL; /* 5s */
    CHECKX(fnSetTimer2(hNotif, &due, NULL, NULL), ST_SUCCESS);
    CHECKX(fnCancelTimer2(hNotif, &ok_cp), ST_SUCCESS);
    CHECKX(fnWaitSingle(hNotif, FALSE, &zto), ST_TIMEOUT);

    /* Absolute positive FILETIME due time */
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER abs_due;
    abs_due.LowPart = ft.dwLowDateTime;
    abs_due.HighPart = (LONG)ft.dwHighDateTime;
    abs_due.QuadPart += 200000LL; /* +20ms */
    CHECKX(fnSetTimer2(hNotif, &abs_due, NULL, NULL), ST_SUCCESS);
    CHECKX(fnWaitSingle(hNotif, FALSE, &to2s), ST_SUCCESS);
    CloseHandle(hNotif);

    /* NtCreateIRTimer (default Synchronization / auto-reset): fires once, consumes on wait */
    due.QuadPart = -150000LL;
    CHECKX(fnSetTimer2(hIr, &due, NULL, NULL), ST_SUCCESS);
    CHECKX(fnWaitSingle(hIr, FALSE, &to2s), ST_SUCCESS);
    CHECKX(fnWaitSingle(hIr, FALSE, &zto), ST_TIMEOUT); /* auto-reset consumed */
    CloseHandle(hIr);

    /* Synchronization Timer2 (Attributes=EX_TIMER_HIGH_RES = 0x4, auto-reset) with repeating Period (15ms in 100ns) */
    HANDLE hSyncT2 = NULL;
    CHECKX(fnZwCreateTimer2(&hSyncT2, NULL, NULL, EX_TIMER_HIGH_RES, TIMER_ALL_ACCESS), ST_SUCCESS);
    LARGE_INTEGER per; per.QuadPart = 150000LL; /* 15ms */
    due.QuadPart = -150000LL;
    CHECKX(fnZwSetTimer2(hSyncT2, &due, &per, NULL), ST_SUCCESS);
    CHECKX(fnWaitSingle(hSyncT2, FALSE, &to2s), ST_SUCCESS);
    CHECKX(fnWaitSingle(hSyncT2, FALSE, &zto), ST_TIMEOUT); /* auto-reset consumed */
    CHECKX(fnWaitSingle(hSyncT2, FALSE, &to2s), ST_SUCCESS); /* 2nd periodic firing */
    CHECKX(fnZwCancelTimer2(hSyncT2, NULL), ST_SUCCESS);

    /* Async WCP + Timer2 integration! */
    HANDLE hIocp = NULL, hWcp = NULL;
    CHECKX(fnCreateIocp(&hIocp, MAXIMUM_ALLOWED, NULL, 1), ST_SUCCESS);
    CHECKX(fnCreateWcp(&hWcp, MAXIMUM_ALLOWED, NULL), ST_SUCCESS);
    due.QuadPart = -250000LL; /* 25ms */
    CHECKX(fnSetTimer2(hSyncT2, &due, NULL, NULL), ST_SUCCESS);
    BOOLEAN already = TRUE;
    CHECKX(fnAssocWcp(hWcp, hIocp, hSyncT2, (void *)(ULONG_PTR)0xBEEF, (void *)(ULONG_PTR)0xCAFE,
                      (NTSTATUS)0x00000077, (ULONG_PTR)0x513, &already), ST_SUCCESS);
    CHECKX(already, FALSE);
    ULONG_PTR key = 0; void *apc = NULL; IOSB_ iosb = { { 0 }, 0 };
    CHECKX(fnRemoveIocp(hIocp, &key, &apc, &iosb, &to2s), ST_SUCCESS);
    CHECKX(key, 0xBEEF);
    CHECKX((ULONG_PTR)apc, 0xCAFE);
    CHECKX(iosb.Status, 0x00000077);
    CHECKX(iosb.Information, 0x513);
    CloseHandle(hWcp);
    CloseHandle(hIocp);
    CloseHandle(hSyncT2);

    /* Raw syscalls for all 4 Timer2 / IRTimer syscalls (NtCreateIRTimer = 2 args!) */
    pNtCreateTimer2 rawCreateT2 = (pNtCreateTimer2)emit_raw(3, N_CREATE_TIMER2, 5);
    pNtCreateIRTimer rawCreateIR = (pNtCreateIRTimer)emit_raw(4, N_CREATE_IRTMR, 2);
    pNtSetTimer2 rawSetT2 = (pNtSetTimer2)emit_raw(5, N_SET_TIMER2, 4);
    pNtCancelTimer2 rawCancelT2 = (pNtCancelTimer2)emit_raw(6, N_CANCEL_TIMER2, 2);

    HANDLE hRaw1 = NULL, hRaw2 = NULL;
    CHECKX(rawCreateT2(&hRaw1, NULL, NULL, EX_TIMER_NOTIF | EX_TIMER_HIGH_RES, TIMER_ALL_ACCESS), ST_SUCCESS);
    CHECKX(rawCreateIR(&hRaw2, TIMER_ALL_ACCESS), ST_SUCCESS);
    due.QuadPart = -150000LL;
    CHECKX(rawSetT2(hRaw1, &due, NULL, &ok_sp), ST_SUCCESS);
    CHECKX(fnWaitSingle(hRaw1, FALSE, &to2s), ST_SUCCESS);
    CHECKX(fnWaitSingle(hRaw1, FALSE, &zto), ST_SUCCESS); /* Notification stayed signaled */
    due.QuadPart = -50000000LL;
    CHECKX(rawSetT2(hRaw2, &due, NULL, NULL), ST_SUCCESS);
    CHECKX(rawCancelT2(hRaw2, &ok_cp), ST_SUCCESS);
    CHECKX(fnWaitSingle(hRaw2, FALSE, &zto), ST_TIMEOUT);
    CloseHandle(hRaw1);
    CloseHandle(hRaw2);
}

static void test_utilities(void *ro_page, void *guard_page)
{
    /* NtFlushWriteBuffer */
    CHECKX(fnFlushWB(), ST_SUCCESS);
    CHECKX(fnZwFlushWB(), ST_SUCCESS);
    pNtFlushWriteBuffer rawFlushWB = (pNtFlushWriteBuffer)emit_raw(7, N_FLUSH_WB, 0);
    CHECKX(rawFlushWB(), ST_SUCCESS);

    /* NtGetCurrentProcessorNumberEx */
    CHECKX(fnGetProcEx(NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnGetProcEx((PROCESSOR_NUMBER *)ro_page), ST_ACCESS_VIOLATION);
    CHECKX(fnGetProcEx((PROCESSOR_NUMBER *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);
    DWORD oldp = 0;
    CHECK(VirtualProtect(guard_page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
    CHECKX(fnGetProcEx((PROCESSOR_NUMBER *)guard_page), ST_GUARD_PAGE_VIOLATION);

    PROCESSOR_NUMBER pn;
    memset(&pn, 0xCC, sizeof pn);
    CHECKX(fnGetProcEx(&pn), ST_SUCCESS);
    CHECK(pn.Number < 64);
    CHECKX(pn.Reserved, 0);

    memset(&pn, 0xCC, sizeof pn);
    CHECKX(fnZwGetProcEx(&pn), ST_SUCCESS);
    CHECK(pn.Number < 64);
    CHECKX(pn.Reserved, 0);

    pNtGetCurrentProcessorNumberEx rawGetProcEx = (pNtGetCurrentProcessorNumberEx)emit_raw(8, N_GET_PROC_EX, 1);
    memset(&pn, 0xCC, sizeof pn);
    CHECKX(rawGetProcEx(&pn), ST_SUCCESS);
    CHECK(pn.Number < 64);
    CHECKX(pn.Reserved, 0);

    /* NtExtendSection */
    CHECKX(fnExtendSec((HANDLE)(ULONG_PTR)0x7FFF0, NULL), ST_ACCESS_VIOLATION);
    CHECKX(fnExtendSec((HANDLE)(ULONG_PTR)0x7FFF0, (LARGE_INTEGER *)ro_page), ST_ACCESS_VIOLATION);
    CHECKX(fnExtendSec((HANDLE)(ULONG_PTR)0x7FFF0, (LARGE_INTEGER *)(ULONG_PTR)0xDEAD0000u), ST_ACCESS_VIOLATION);

    LARGE_INTEGER sz; sz.QuadPart = 8192;
    CHECKX(fnExtendSec((HANDLE)(ULONG_PTR)0x7FFF0, &sz), ST_INVALID_HANDLE);
    CHECKX(fnExtendSec(GetCurrentProcess(), &sz), ST_OBJECT_TYPE_MISMATCH);
    HANDLE hEv = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECKX(fnExtendSec(hEv, &sz), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(hEv);

    /* Missing SECTION_EXTEND_SIZE right -> STATUS_ACCESS_DENIED */
    HANDLE hSecNoExt = NULL;
    LARGE_INTEGER initSz; initSz.QuadPart = 4096;
    CHECKX(fnCreateSection(&hSecNoExt, SECTION_QUERY | SECTION_MAP_READ, NULL, &initSz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_SUCCESS);
    sz.QuadPart = 8192;
    CHECKX(fnExtendSec(hSecNoExt, &sz), ST_ACCESS_DENIED);
    CloseHandle(hSecNoExt);

    /* Read-only section -> STATUS_SECTION_NOT_EXTENDED */
    HANDLE hSecRo = NULL;
    CHECKX(fnCreateSection(&hSecRo, SECTION_ALL_ACCESS, NULL, &initSz, PAGE_READONLY, SEC_COMMIT, NULL), ST_SUCCESS);
    sz.QuadPart = 8192;
    CHECKX(fnExtendSec(hSecRo, &sz), ST_SECTION_NOT_EXTENDED);
    CloseHandle(hSecRo);

    /* SEC_IMAGE section -> STATUS_SECTION_NOT_EXTENDED */
    WCHAR exe_path[MAX_PATH];
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        HANDLE hExe = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (hExe != INVALID_HANDLE_VALUE) {
            HANDLE hImgSec = NULL;
            if (fnCreateSection(&hImgSec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE, hExe) == ST_SUCCESS) {
                sz.QuadPart = 0x1000000;
                CHECKX(fnExtendSec(hImgSec, &sz), ST_SECTION_NOT_EXTENDED);
                CloseHandle(hImgSec);
            }
            CloseHandle(hExe);
        }
    }

    /* Pagefile-backed PAGE_READWRITE section: extend, query, map/write/read extended range */
    HANDLE hSec = NULL;
    initSz.QuadPart = 4096;
    CHECKX(fnCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, &initSz, PAGE_READWRITE, SEC_COMMIT, NULL), ST_SUCCESS);
    sz.QuadPart = -1;
    CHECKX(fnExtendSec(hSec, &sz), ST_INVALID_PARAMETER);
    /* Smaller / equal size -> writes current size & STATUS_SUCCESS */
    sz.QuadPart = 1024;
    CHECKX(fnExtendSec(hSec, &sz), ST_SUCCESS);
    CHECKX(sz.QuadPart, 4096);
    /* Extend to 128 KiB */
    sz.QuadPart = 131072;
    CHECKX(fnExtendSec(hSec, &sz), ST_SUCCESS);
    CHECKX(sz.QuadPart, 131072);
    SBI_ sbi = {}; SIZE_T qret = 0;
    CHECKX(fnQuerySection(hSec, 0, &sbi, sizeof sbi, &qret), ST_SUCCESS);
    CHECKX(sbi.MaximumSize, 131072);

    /* Map view at 64 KiB offset (extended region), write, read back from a second view */
    void *v1 = NULL, *v2 = NULL;
    SIZE_T vsz1 = 65536, vsz2 = 65536;
    LARGE_INTEGER off; off.QuadPart = 65536;
    CHECKX(fnMapView(hSec, GetCurrentProcess(), &v1, 0, 0, &off, &vsz1, 2, 0, PAGE_READWRITE), ST_SUCCESS);
    CHECKX(fnMapView(hSec, GetCurrentProcess(), &v2, 0, 0, &off, &vsz2, 2, 0, PAGE_READONLY), ST_SUCCESS);
    if (v1 && v2) {
        memset(v1, 0xA5, 4096);
        ((DWORD *)v1)[1024] = 0x513C0DE1u;
        CHECKX(((const BYTE *)v2)[0], 0xA5);
        CHECKX(((const DWORD *)v2)[1024], 0x513C0DE1u);
        CHECKX(fnUnmapView(GetCurrentProcess(), v2), ST_SUCCESS);
        CHECKX(fnUnmapView(GetCurrentProcess(), v1), ST_SUCCESS);
    }

    /* Raw syscall + ZwExtendSection to 256 KiB */
    pNtExtendSection rawExtendSec = (pNtExtendSection)emit_raw(9, N_EXTEND_SEC, 2);
    sz.QuadPart = 196608;
    CHECKX(fnZwExtendSec(hSec, &sz), ST_SUCCESS);
    CHECKX(sz.QuadPart, 196608);
    sz.QuadPart = 262144;
    CHECKX(rawExtendSec(hSec, &sz), ST_SUCCESS);
    CHECKX(sz.QuadPart, 262144);
    CloseHandle(hSec);

    /* SEC_RESERVE section extension + commit in extended range */
    HANDLE hResSec = NULL;
    initSz.QuadPart = 65536;
    CHECKX(fnCreateSection(&hResSec, SECTION_ALL_ACCESS, NULL, &initSz, PAGE_READWRITE, SEC_RESERVE, NULL), ST_SUCCESS);
    sz.QuadPart = 131072;
    CHECKX(fnExtendSec(hResSec, &sz), ST_SUCCESS);
    CHECKX(sz.QuadPart, 131072);
    void *rv = NULL; SIZE_T rvsz = 65536; off.QuadPart = 65536;
    CHECKX(fnMapView(hResSec, GetCurrentProcess(), &rv, 0, 0, &off, &rvsz, 2, 0, PAGE_READWRITE), ST_SUCCESS);
    if (rv) {
        CHECK(VirtualAlloc(rv, 4096, MEM_COMMIT, PAGE_READWRITE) == rv);
        *(DWORD *)rv = 0x12345678u;
        CHECKX(*(DWORD *)rv, 0x12345678u);
        CHECKX(fnUnmapView(GetCurrentProcess(), rv), ST_SUCCESS);
    }
    CloseHandle(hResSec);

    /* File-backed section extension */
    char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    DWORD tlen = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(tlen > 0);
    snprintf(tmpfile, sizeof tmpfile, "%stt_extsec_513_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0; char seed[16] = "hello-extend513";
        CHECK(WriteFile(hf, seed, sizeof seed, &wr, NULL) && wr == sizeof seed);
        HANDLE hFsec = NULL;
        initSz.QuadPart = 4096;
        CHECKX(fnCreateSection(&hFsec, SECTION_ALL_ACCESS, NULL, &initSz, PAGE_READWRITE, SEC_COMMIT, hf), ST_SUCCESS);
        sz.QuadPart = 131072;
        CHECKX(fnExtendSec(hFsec, &sz), ST_SUCCESS);
        CHECKX(sz.QuadPart, 131072);
        void *fv = NULL; SIZE_T fvsz = 65536; off.QuadPart = 65536;
        CHECKX(fnMapView(hFsec, GetCurrentProcess(), &fv, 0, 0, &off, &fvsz, 2, 0, PAGE_READWRITE), ST_SUCCESS);
        if (fv) {
            *(DWORD *)fv = 0xCAFEBABEu;
            CHECKX(fnUnmapView(GetCurrentProcess(), fv), ST_SUCCESS);
        }
        LARGE_INTEGER fsz = {};
        CHECK(GetFileSizeEx(hf, &fsz) && fsz.QuadPart >= 131072);
        CloseHandle(hFsec);
        CloseHandle(hf);
        DeleteFileA(tmpfile);
    }

    /* Regression: extending a file-backed section whose MaximumSize < file_size must NOT truncate the backing file */
    snprintf(tmpfile, sizeof tmpfile, "%stt_extsec_notrunc_513_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER pos; pos.QuadPart = 32768;
        CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && SetEndOfFile(hf));
        pos.QuadPart = 28672;
        DWORD wr = 0, marker = 0x513FA571u, got_marker = 0;
        CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && WriteFile(hf, &marker, sizeof marker, &wr, NULL) && wr == sizeof marker);
        HANDLE hSubSec = NULL;
        initSz.QuadPart = 8192; /* smaller than 32 KiB backing file */
        CHECKX(fnCreateSection(&hSubSec, SECTION_ALL_ACCESS, NULL, &initSz, PAGE_READWRITE, SEC_COMMIT, hf), ST_SUCCESS);
        sz.QuadPart = 16384; /* 8192 < 16384 < 32768: must NOT shrink file! */
        CHECKX(fnExtendSec(hSubSec, &sz), ST_SUCCESS);
        CHECKX(sz.QuadPart, 16384);
        LARGE_INTEGER fsz = {};
        CHECK(GetFileSizeEx(hf, &fsz) && fsz.QuadPart == 32768);
        DWORD rd = 0;
        CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && ReadFile(hf, &got_marker, sizeof got_marker, &rd, NULL) && rd == sizeof got_marker);
        CHECKX(got_marker, marker);
        /* Now extend past 32 KiB -> grows backing file cleanly while preserving marker */
        sz.QuadPart = 65536;
        CHECKX(fnExtendSec(hSubSec, &sz), ST_SUCCESS);
        CHECKX(sz.QuadPart, 65536);
        CHECK(GetFileSizeEx(hf, &fsz) && fsz.QuadPart == 65536);
        got_marker = 0;
        CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && ReadFile(hf, &got_marker, sizeof got_marker, &rd, NULL) && rd == sizeof got_marker);
        CHECKX(got_marker, marker);
        CloseHandle(hSubSec);
        CloseHandle(hf);
        DeleteFileA(tmpfile);
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    fnCreateWcp    = (pNtCreateWaitCompletionPacket)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    fnZwCreateWcp  = (pNtCreateWaitCompletionPacket)GetProcAddress(nt, "ZwCreateWaitCompletionPacket");
    fnAssocWcp     = (pNtAssociateWaitCompletionPacket)GetProcAddress(nt, "NtAssociateWaitCompletionPacket");
    fnZwAssocWcp   = (pNtAssociateWaitCompletionPacket)GetProcAddress(nt, "ZwAssociateWaitCompletionPacket");
    fnCancelWcp    = (pNtCancelWaitCompletionPacket)GetProcAddress(nt, "NtCancelWaitCompletionPacket");
    fnZwCancelWcp  = (pNtCancelWaitCompletionPacket)GetProcAddress(nt, "ZwCancelWaitCompletionPacket");
    fnCreateTimer2 = (pNtCreateTimer2)GetProcAddress(nt, "NtCreateTimer2");
    fnZwCreateTimer2 = (pNtCreateTimer2)GetProcAddress(nt, "ZwCreateTimer2");
    fnCreateIRTimer = (pNtCreateIRTimer)GetProcAddress(nt, "NtCreateIRTimer");
    fnZwCreateIRTimer = (pNtCreateIRTimer)GetProcAddress(nt, "ZwCreateIRTimer");
    fnSetTimer2    = (pNtSetTimer2)GetProcAddress(nt, "NtSetTimer2");
    fnZwSetTimer2  = (pNtSetTimer2)GetProcAddress(nt, "ZwSetTimer2");
    fnCancelTimer2 = (pNtCancelTimer2)GetProcAddress(nt, "NtCancelTimer2");
    fnZwCancelTimer2 = (pNtCancelTimer2)GetProcAddress(nt, "ZwCancelTimer2");
    fnFlushWB      = (pNtFlushWriteBuffer)GetProcAddress(nt, "NtFlushWriteBuffer");
    fnZwFlushWB    = (pNtFlushWriteBuffer)GetProcAddress(nt, "ZwFlushWriteBuffer");
    fnGetProcEx    = (pNtGetCurrentProcessorNumberEx)GetProcAddress(nt, "NtGetCurrentProcessorNumberEx");
    fnZwGetProcEx  = (pNtGetCurrentProcessorNumberEx)GetProcAddress(nt, "ZwGetCurrentProcessorNumberEx");
    fnExtendSec    = (pNtExtendSection)GetProcAddress(nt, "NtExtendSection");
    fnZwExtendSec  = (pNtExtendSection)GetProcAddress(nt, "ZwExtendSection");

    fnCreateIocp   = (pNtCreateIoCompletion)GetProcAddress(nt, "NtCreateIoCompletion");
    fnRemoveIocp   = (pNtRemoveIoCompletion)GetProcAddress(nt, "NtRemoveIoCompletion");
    fnQueryObject  = (pNtQueryObject)GetProcAddress(nt, "NtQueryObject");
    fnCreateTimer  = (pNtCreateTimer)GetProcAddress(nt, "NtCreateTimer");
    fnSetTimer     = (pNtSetTimer)GetProcAddress(nt, "NtSetTimer");
    fnCancelTimer  = (pNtCancelTimer)GetProcAddress(nt, "NtCancelTimer");
    fnQueryTimer   = (pNtQueryTimer)GetProcAddress(nt, "NtQueryTimer");
    fnWaitSingle   = (pNtWaitForSingleObject)GetProcAddress(nt, "NtWaitForSingleObject");
    fnCreateSection = (pNtCreateSection)GetProcAddress(nt, "NtCreateSection");
    fnQuerySection = (pNtQuerySection)GetProcAddress(nt, "NtQuerySection");
    fnMapView      = (pNtMapViewOfSection)GetProcAddress(nt, "NtMapViewOfSection");
    fnUnmapView    = (pNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    fnDupObj       = (pNtDuplicateObject)GetProcAddress(nt, "NtDuplicateObject");

    stub_mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    void *guard_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(stub_mem && ro_page && guard_page);

    test_exports_and_stubs(nt);
    test_wcp(ro_page, guard_page);
    test_timer2(ro_page, guard_page);
    test_utilities(ro_page, guard_page);

    VirtualFree(guard_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(stub_mem, 0, MEM_RELEASE);

    if (fails) { printf("FAILED: %d\n", fails); return 1; }
    printf("NTDLL_WCP_TIMER2_513 OK\n");
    return 0;
}
