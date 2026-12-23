/* Topic 496 regression tests:
 *  - Exact 7-step ARC Raiders direct-syscall probe sequence (L4011-L4017)
 *  - Whole-codebase Group A probe-before-handle precedence (A1-A7, all 67 syscalls)
 *  - Group A2 probe-and-zero (*out = NULL) before handle lookup (Wine om.c parity)
 *  - Zero-length buffer non-faulting behavior (len == 0 with bad ptr falls through to handle check)
 *  - Group B preservation: NtQuery/SetInformationProcess & File I/O stay handle-before-probe
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, GetLastError()); fails++; } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { printf("FAIL %s:%d: %s == 0x%llx, want 0x%llx\n", __FILE__, __LINE__, #a, _a, _b); fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { LONG Status; ULONG_PTR Information; } IOSB_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes;
    void *SecurityDescriptor, *SecurityQualityOfService;
} OA_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_TIMEOUT              ((NTSTATUS)0x00000102)
#define ST_DATATYPE_MISALIGN    ((NTSTATUS)0x80000002)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)
#define ST_INVALID_PARAM_1      ((NTSTATUS)0xC00000EF)

#define GETNT(name) ((name##_t)(void *)GetProcAddress(nt, #name))

static void test_arc_raiders_7_steps(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtReleaseKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);

    NtWaitForSingleObject_t pWFSO = GETNT(NtWaitForSingleObject);
    NtWaitForKeyedEvent_t   pWKE  = GETNT(NtWaitForKeyedEvent);
    NtReleaseKeyedEvent_t   pRKE  = GETNT(NtReleaseKeyedEvent);
    CHECK(pWFSO && pWKE && pRKE);
    if (!pWFSO || !pWKE || !pRKE) return;

    LARGE_INTEGER zero; zero.QuadPart = 0;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    HANDLE bad_h = (HANDLE)(INT_PTR)-10000;

    /* Exact ARC Raiders / The Finals 7-call probe sequence (Topic 508: real Windows 10/11 precedence:
     * odd key -> ProbeForRead(Timeout) -> ObReferenceObjectByHandle) */
    CHECK_EQ(pWFSO(selfp, FALSE, &zero), ST_TIMEOUT);             /* Call #1 */
    CHECK_EQ(pWFSO(bad_h, FALSE, NULL),  ST_INVALID_HANDLE);      /* Call #2 */
    CHECK_EQ(pWFSO(selfp, FALSE, bad_to), ST_ACCESS_VIOLATION);   /* Call #3 */
    CHECK_EQ(pWKE(bad_h, NULL, FALSE, NULL), ST_INVALID_HANDLE);  /* Call #4 */
    CHECK_EQ(pWKE(selfp, NULL, FALSE, &zero), ST_OBJECT_TYPE_MISMATCH); /* Call #5 */
    CHECK_EQ(pWKE(selfp, (void *)1, FALSE, &zero), ST_INVALID_PARAM_1); /* Call #6 */
    CHECK_EQ(pWKE(selfp, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);    /* Call #7 */

    /* Odd key checked BEFORE timeout probe; timeout probe BEFORE handle validation */
    CHECK_EQ(pWKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pRKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pRKE(selfp, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(selfp, NULL, FALSE, &zero), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRKE(bad_h, NULL, FALSE, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pWKE(bad_h, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(bad_h, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWKE(NULL, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(NULL, NULL, FALSE, bad_to), ST_ACCESS_VIOLATION);
}

static void test_group_a1_a2(HMODULE nt)
{
    void *badp = (void *)(uintptr_t)0x100;
    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    HANDLE badh = (HANDLE)(uintptr_t)0xdead0;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    HANDLE selft = (HANDLE)(INT_PTR)-2;
    LARGE_INTEGER zero; zero.QuadPart = 0;

    /* A1: Remaining Timeout / DueTime syscalls */
    typedef NTSTATUS (WINAPI *NtWaitForMultipleObjects_t)(ULONG, const HANDLE *, ULONG, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtSignalAndWaitForSingleObject_t)(HANDLE, HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtSetTimer_t)(HANDLE, const LARGE_INTEGER *, void *, void *, BOOLEAN, LONG, BOOLEAN *);
    typedef NTSTATUS (WINAPI *NtRemoveIoCompletion_t)(HANDLE, ULONG_PTR *, void **, IOSB_ *, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtRemoveIoCompletionEx_t)(HANDLE, void *, ULONG, ULONG *, const LARGE_INTEGER *, BOOLEAN);
    typedef NTSTATUS (WINAPI *NtReplyWaitReceivePortEx_t)(HANDLE, ULONG_PTR *, void *, void *, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *NtAlpcSendWaitReceivePort_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, const LARGE_INTEGER *);

    NtWaitForMultipleObjects_t pWFMO = GETNT(NtWaitForMultipleObjects);
    NtSignalAndWaitForSingleObject_t pSAWSO = GETNT(NtSignalAndWaitForSingleObject);
    NtSetTimer_t pSetTimer = GETNT(NtSetTimer);
    NtRemoveIoCompletion_t pRmIocp = GETNT(NtRemoveIoCompletion);
    NtRemoveIoCompletionEx_t pRmIocpEx = GETNT(NtRemoveIoCompletionEx);
    NtReplyWaitReceivePortEx_t pRWRP = GETNT(NtReplyWaitReceivePortEx);
    NtAlpcSendWaitReceivePort_t pAlpc = GETNT(NtAlpcSendWaitReceivePort);
    CHECK(pWFMO && pSAWSO && pSetTimer && pRmIocp && pRmIocpEx && pRWRP && pAlpc);

    BYTE okbuf[128] = { 0 };
    ULONG_PTR key = 0; void *ctx = NULL; IOSB_ iosb = { 0, 0 }; ULONG wr = 0; SIZE_T rsz = sizeof okbuf;
    CHECK_EQ(pWFMO(1, &badh, 0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWFMO(1, &badh, 0, FALSE, &zero), ST_INVALID_HANDLE);
    CHECK_EQ(pSAWSO(badh, selfp, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSAWSO(badh, selfp, FALSE, &zero), ST_INVALID_HANDLE);
    CHECK_EQ(pSetTimer(badh, bad_to, NULL, NULL, FALSE, 0, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSetTimer(badh, &zero, NULL, NULL, FALSE, 0, (BOOLEAN *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSetTimer(badh, &zero, NULL, NULL, FALSE, 0, NULL), ST_INVALID_HANDLE);
    /* I/O Manager IOCP syscalls validate handle BEFORE probing output/timeout pointers (Topic 536) */
    CHECK_EQ(pRmIocp(badh, &key, &ctx, &iosb, bad_to), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(badh, (ULONG_PTR *)badp, &ctx, &iosb, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocp(selfp, NULL, &ctx, (IOSB_ *)(uintptr_t)0x9, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocp(badh, &key, &ctx, &iosb, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(badh, okbuf, 1, &wr, bad_to, FALSE), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(badh, badp, 1, &wr, NULL, FALSE), ST_INVALID_HANDLE);
    CHECK_EQ(pRmIocpEx(selfp, NULL, 1, &wr, bad_to, FALSE), ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRmIocpEx(badh, okbuf, 1, &wr, NULL, FALSE), ST_INVALID_HANDLE);
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(iocp != NULL);
        if (iocp) {
            CHECK_EQ(pRmIocp(iocp, &key, &ctx, &iosb, bad_to), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocp(iocp, (ULONG_PTR *)badp, &ctx, &iosb, NULL), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocp(iocp, &key, &ctx, (IOSB_ *)(uintptr_t)0x9, NULL), ST_DATATYPE_MISALIGN);
            CHECK_EQ(pRmIocpEx(iocp, okbuf, 1, &wr, bad_to, FALSE), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocpEx(iocp, badp, 1, &wr, NULL, FALSE), ST_ACCESS_VIOLATION);
            CHECK_EQ(pRmIocpEx(iocp, (void *)(uintptr_t)0x9, 1, &wr, NULL, FALSE), ST_DATATYPE_MISALIGN);
            CloseHandle(iocp);
        }
    }
    CHECK_EQ(pRWRP(badh, NULL, NULL, okbuf, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRWRP(badh, (ULONG_PTR *)badp, NULL, okbuf, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRWRP(badh, NULL, NULL, okbuf, &zero), ST_INVALID_HANDLE);
    CHECK_EQ(pAlpc(badh, 0, NULL, NULL, okbuf, &rsz, NULL, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAlpc(badh, 0, badp, NULL, NULL, NULL, NULL, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAlpc(badh, 0, NULL, NULL, okbuf, &rsz, NULL, &zero), ST_INVALID_HANDLE);
    /* ALPC zero-length & small *recv_sz must not over-probe recv_msg */
    SIZE_T zsz = 0;
    CHECK_EQ(pAlpc(badh, 0, NULL, NULL, badp, &zsz, NULL, &zero), ST_INVALID_HANDLE);
    BYTE *alpc_pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(alpc_pg != NULL);
    if (alpc_pg) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(alpc_pg + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
        SIZE_T small_sz = 8;
        CHECK_EQ(pAlpc(badh, 0, NULL, NULL, alpc_pg + 0x0FF8, &small_sz, NULL, &zero), ST_INVALID_HANDLE);
        SIZE_T over_sz = 16;
        CHECK_EQ(pAlpc(badh, 0, NULL, NULL, alpc_pg + 0x0FF8, &over_sz, NULL, &zero), ST_ACCESS_VIOLATION);
        VirtualFree(alpc_pg, 0, MEM_RELEASE);
    }

    /* A2: Token-Open & Duplicate write-probe (*out preserved on failure per Win11 26100 / wave_1217;
     * NtDuplicateObject still zeros *out on failure). */
    typedef NTSTATUS (WINAPI *NtOpenProcessToken_t)(HANDLE, DWORD, HANDLE *);
    typedef NTSTATUS (WINAPI *NtOpenProcessTokenEx_t)(HANDLE, DWORD, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *NtOpenThreadToken_t)(HANDLE, DWORD, BOOLEAN, HANDLE *);
    typedef NTSTATUS (WINAPI *NtOpenThreadTokenEx_t)(HANDLE, DWORD, BOOLEAN, ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *NtDuplicateToken_t)(HANDLE, DWORD, void *, BOOLEAN, int, HANDLE *);
    typedef NTSTATUS (WINAPI *NtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);

    NtOpenProcessToken_t pOPT = GETNT(NtOpenProcessToken);
    NtOpenProcessTokenEx_t pOPTEx = GETNT(NtOpenProcessTokenEx);
    NtOpenThreadToken_t pOTT = GETNT(NtOpenThreadToken);
    NtOpenThreadTokenEx_t pOTTEx = GETNT(NtOpenThreadTokenEx);
    NtDuplicateToken_t pDupTok = GETNT(NtDuplicateToken);
    NtDuplicateObject_t pDupObj = GETNT(NtDuplicateObject);
    CHECK(pOPT && pOPTEx && pOTT && pOTTEx && pDupTok && pDupObj);

    CHECK_EQ(pOPT(badh, TOKEN_QUERY, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pOPT(selft, TOKEN_QUERY, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    HANDLE out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pOPT(badh, TOKEN_QUERY, &out), ST_INVALID_HANDLE);
    /* a 32-bit program finds 0 (Windows 10.0.26100, sweep127 x86: q1440.run.wave_1217_wineism_ntdll_sec_k32.fail_17
     * NtOpenProcessToken, fail_18 NtOpenThreadToken: h=00000000), a 64-bit one what it had there */
    HANDLE const failed_out = (HANDLE)(uintptr_t)(sizeof(void *) == 8 ? 0xDEADBEEF : 0);
    CHECK(out == failed_out);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pOPTEx(selft, TOKEN_QUERY, 0, &out), ST_OBJECT_TYPE_MISMATCH);
    CHECK(out == failed_out);   /* (sweep192 q1440.token.NtOpenProcessTokenEx.own_thread, both) */

    CHECK_EQ(pOTT(badh, TOKEN_QUERY, TRUE, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pOTT(selfp, TOKEN_QUERY, TRUE, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pOTT(badh, TOKEN_QUERY, TRUE, &out), ST_INVALID_HANDLE);
    CHECK(out == failed_out);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pOTTEx(selfp, TOKEN_QUERY, TRUE, 0, &out), ST_OBJECT_TYPE_MISMATCH);
    CHECK(out == failed_out);   /* (sweep192 q1440.token.NtOpenThreadTokenEx.own_process, both) */

    /* the Win32 calls leave the same (sweep192 q1440.token.OpenProcessToken.* and .OpenThreadToken.*, both) */
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK(!OpenProcessToken(badh, TOKEN_QUERY, &out) && GetLastError() == ERROR_INVALID_HANDLE && out == failed_out);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK(!OpenProcessToken(selfp, 0x0FFFFFFF & ~MAXIMUM_ALLOWED, &out) && GetLastError() == ERROR_ACCESS_DENIED && out == failed_out);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK(!OpenThreadToken(badh, TOKEN_QUERY, TRUE, &out) && GetLastError() == ERROR_INVALID_HANDLE && out == failed_out);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK(!OpenThreadToken(selft, TOKEN_QUERY, TRUE, &out) && GetLastError() == ERROR_NO_TOKEN && out == failed_out);

    CHECK_EQ(pDupTok(badh, TOKEN_QUERY, NULL, FALSE, 1, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pDupTok(selfp, TOKEN_QUERY, badp, FALSE, 1, &out), ST_ACCESS_VIOLATION);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pDupTok(badh, TOKEN_QUERY, NULL, FALSE, 1, &out), ST_INVALID_HANDLE);
    CHECK(out == failed_out);   /* (own-tests of the same call in wave_1217, x86) */

    CHECK_EQ(pDupObj(badh, selfp, selfp, (HANDLE *)badp, 0, 0, 0), ST_ACCESS_VIOLATION);
    out = (HANDLE)(uintptr_t)0xDEADBEEF;
    CHECK_EQ(pDupObj(badh, selfp, selfp, &out, 0, 0, 0), ST_INVALID_HANDLE);
    CHECK(out == NULL);
    /* Optional NULL target handle skips dst probe and reaches handle validation */
    CHECK_EQ(pDupObj(badh, selfp, selfp, NULL, 0, 0, 0), ST_INVALID_HANDLE);
}

static void test_group_a3_to_a7(HMODULE nt)
{
    void *badp = (void *)(uintptr_t)0x100;
    HANDLE badh = (HANDLE)(uintptr_t)0xdead0;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    BYTE okbuf[128] = { 0 };
    ULONG rl = 0;

    /* A3: Object / Port / Sync */
    typedef NTSTATUS (WINAPI *NtQueryObject_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtListenPort_t)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *NtRequestWaitReplyPort_t)(HANDLE, void *, void *);
    typedef NTSTATUS (WINAPI *NtImpersonateClientOfPort_t)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *NtReadRequestData_t)(HANDLE, void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtWriteRequestData_t)(HANDLE, void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtSetInformationObject_t)(HANDLE, ULONG, void *, ULONG);

    NtQueryObject_t pQObj = GETNT(NtQueryObject);
    NtListenPort_t pListen = GETNT(NtListenPort);
    NtRequestWaitReplyPort_t pRWR = GETNT(NtRequestWaitReplyPort);
    NtImpersonateClientOfPort_t pImpPort = GETNT(NtImpersonateClientOfPort);
    NtReadRequestData_t pRRD = GETNT(NtReadRequestData);
    NtWriteRequestData_t pWRD = GETNT(NtWriteRequestData);
    NtSetInformationObject_t pSIO = GETNT(NtSetInformationObject);
    CHECK(pQObj && pListen && pRWR && pImpPort && pRRD && pWRD && pSIO);

#ifdef _WIN64
    CHECK_EQ(pQObj(badh, 0, badp, 56, NULL), ST_ACCESS_VIOLATION);
#else
    /* WoW64 Win11 26100: thunk uses an internal buffer for cls 0/1/2 so handle is checked before probing badp */
    CHECK_EQ(pQObj(badh, 0, badp, 56, NULL), ST_INVALID_HANDLE);
#endif
    CHECK_EQ(pQObj(badh, 0, badp, 0, NULL), ST_INVALID_HANDLE); /* len == 0 must not fault */
    CHECK_EQ(pQObj(badh, 0, okbuf, 56, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pListen(badh, badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pListen(badh, okbuf), ST_INVALID_HANDLE);
    CHECK_EQ(pRWR(badh, badp, okbuf), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRWR(badh, okbuf, badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pImpPort(badh, badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRRD(badh, badp, 0, okbuf, 4, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRRD(badh, okbuf, 0, badp, 4, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRRD(badh, okbuf, 0, badp, 0, &rl), ST_INVALID_HANDLE); /* len == 0 */
    CHECK_EQ(pWRD(badh, okbuf, 0, badp, 4, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSIO(badh, 4, badp, 2), ST_ACCESS_VIOLATION);
    /* Windows ObSetHandleAttributes returns STATUS_ACCESS_DENIED on invalid handles (verified Win11 26100). */
    CHECK_EQ(pSIO(badh, 4, okbuf, 2), (NTSTATUS)0xC0000022);

    /* A4: VM & Section */
    typedef NTSTATUS (WINAPI *NtFreeVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG);
    typedef NTSTATUS (WINAPI *NtProtectVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *NtWriteVirtualMemory_t)(HANDLE, void *, const void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *NtQuerySection_t)(HANDLE, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *NtSetInformationVirtualMemory_t)(HANDLE, ULONG, ULONG_PTR, void *, void *, ULONG);

    NtFreeVirtualMemory_t pFVM = GETNT(NtFreeVirtualMemory);
    NtProtectVirtualMemory_t pPVM = GETNT(NtProtectVirtualMemory);
    NtQueryVirtualMemory_t pQVM = GETNT(NtQueryVirtualMemory);
    NtWriteVirtualMemory_t pWVM = GETNT(NtWriteVirtualMemory);
    NtQuerySection_t pQSec = GETNT(NtQuerySection);
    NtSetInformationVirtualMemory_t pSIVM = GETNT(NtSetInformationVirtualMemory);
    CHECK(pFVM && pPVM && pQVM && pWVM && pQSec && pSIVM);

    void *vb = okbuf; SIZE_T vs = 0x1000; ULONG vp = 0; SIZE_T vret = 0;
    CHECK_EQ(pFVM(badh, (void **)badp, &vs, MEM_RELEASE), ST_ACCESS_VIOLATION);
    CHECK_EQ(pFVM(badh, &vb, &vs, MEM_RELEASE), ST_INVALID_HANDLE);
    CHECK_EQ(pPVM(badh, &vb, &vs, PAGE_READWRITE, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pPVM(badh, &vb, &vs, PAGE_READWRITE, &vp), ST_INVALID_HANDLE);
    CHECK_EQ(pQVM(badh, okbuf, 0, badp, sizeof(MEMORY_BASIC_INFORMATION), NULL), ST_ACCESS_VIOLATION);
    /* len == 0: Win11 26100 NtQueryVirtualMemory checks info-class length before ObReferenceObjectByHandle */
    CHECK_EQ(pQVM(badh, okbuf, 0, badp, 0, NULL), ST_INFO_LENGTH_MISMATCH); /* len == 0 */
    CHECK_EQ(pWVM(badh, okbuf, okbuf, 4, (SIZE_T *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWVM(badh, okbuf, okbuf, 4, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQSec(badh, 0, badp, 24, NULL), ST_ACCESS_VIOLATION);
    /* len == 0: the length check comes before the handle (Windows' NtQuerySection: class and length before
     * ObReferenceObjectByHandle; Titania since 8dcde694) */
    CHECK_EQ(pQSec(badh, 0, badp, 0, NULL), ST_INFO_LENGTH_MISMATCH);
    CHECK_EQ(pQSec(badh, 0, okbuf, 24, &vret), ST_INVALID_HANDLE);
    ULONG pf_flags = 0;
    CHECK_EQ(pSIVM(badh, 0, 1, badp, &pf_flags, sizeof pf_flags), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSIVM(badh, 0, 1, okbuf, badp, sizeof pf_flags), ST_ACCESS_VIOLATION);

    /* A5: Thread */
    typedef NTSTATUS (WINAPI *NtQueryInformationThread_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtSetInformationThread_t)(HANDLE, int, void *, ULONG);
    typedef NTSTATUS (WINAPI *NtSuspendThread_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *NtResumeThread_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *NtAlertResumeThread_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *NtGetContextThread_t)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *NtSetContextThread_t)(HANDLE, const void *);

    NtQueryInformationThread_t pQIT = GETNT(NtQueryInformationThread);
    NtSetInformationThread_t pSIT = GETNT(NtSetInformationThread);
    NtSuspendThread_t pSusp = GETNT(NtSuspendThread);
    NtResumeThread_t pRes = GETNT(NtResumeThread);
    NtAlertResumeThread_t pARes = GETNT(NtAlertResumeThread);
    NtGetContextThread_t pGCT = GETNT(NtGetContextThread);
    NtSetContextThread_t pSCT = GETNT(NtSetContextThread);
    CHECK(pQIT && pSIT && pSusp && pRes && pARes && pGCT && pSCT);

    CHECK_EQ(pQIT(badh, 0, badp, sizeof(void *) == 8 ? 48 : 28, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQIT(badh, 0, badp, 0, NULL), ST_INFO_LENGTH_MISMATCH);   /* golden p7.ntinfo.qit.c0.bogus_h_wlen */
    CHECK_EQ(pSIT(badh, 0, badp, 8), ST_INVALID_INFO_CLASS);           /* golden p7.ntinfo.sit.c0.bogus_h_wlen */
    CHECK_EQ(pSIT(badh, 17, NULL, 0), ST_INVALID_HANDLE);
    CHECK_EQ(pSusp(badh, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSusp(badh, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pRes(badh, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pARes(badh, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pGCT(badh, badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSCT(badh, badp), ST_ACCESS_VIOLATION);

    /* A6: Registry */
    typedef NTSTATUS (WINAPI *NtSetValueKey_t)(HANDLE, USTR_ *, ULONG, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *NtDeleteValueKey_t)(HANDLE, USTR_ *);
    typedef NTSTATUS (WINAPI *NtEnumerateValueKey_t)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtEnumerateKey_t)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtQueryKey_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtSetInformationKey_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *NtRenameKey_t)(HANDLE, USTR_ *);
    typedef NTSTATUS (WINAPI *NtNotifyChangeMultipleKeys_t)(HANDLE, ULONG, OA_ *, HANDLE, void *, void *, IOSB_ *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
    typedef NTSTATUS (WINAPI *NtQueryMultipleValueKey_t)(HANDLE, void *, ULONG, void *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *NtLoadKeyEx_t)(OA_ *, OA_ *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, IOSB_ *);

    NtSetValueKey_t pSVK = GETNT(NtSetValueKey);
    NtDeleteValueKey_t pDVK = GETNT(NtDeleteValueKey);
    NtEnumerateValueKey_t pEVK = GETNT(NtEnumerateValueKey);
    NtEnumerateKey_t pEK = GETNT(NtEnumerateKey);
    NtQueryKey_t pQK = GETNT(NtQueryKey);
    NtSetInformationKey_t pSIK = GETNT(NtSetInformationKey);
    NtRenameKey_t pRK = GETNT(NtRenameKey);
    NtNotifyChangeMultipleKeys_t pNCMK = GETNT(NtNotifyChangeMultipleKeys);
    NtQueryMultipleValueKey_t pQMVK = GETNT(NtQueryMultipleValueKey);
    NtLoadKeyEx_t pLKEx = GETNT(NtLoadKeyEx);
    CHECK(pSVK && pDVK && pEVK && pEK && pQK && pSIK && pRK && pNCMK && pQMVK && pLKEx);

    CHECK_EQ(pSVK(badh, (USTR_ *)badp, 0, REG_DWORD, okbuf, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSVK(badh, NULL, 0, REG_DWORD, badp, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSVK(badh, NULL, 0, REG_DWORD, badp, 0), ST_INVALID_HANDLE); /* size == 0 */
    CHECK_EQ(pDVK(badh, (USTR_ *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pEVK(badh, 0, 0, badp, 32, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pEK(badh, 0, 0, badp, 32, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQK(badh, 0, badp, 32, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQK(badh, 0, badp, 0, NULL), ST_ACCESS_VIOLATION);   /* NtQueryKey probes ResultLength first (not optional) */
    CHECK_EQ(pSIK(badh, 1, badp, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRK(badh, (USTR_ *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pNCMK(badh, 0, NULL, NULL, NULL, NULL, (IOSB_ *)badp, 1, FALSE, NULL, 0, FALSE), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQMVK(badh, okbuf, 0, okbuf, (ULONG *)badp, NULL), ST_ACCESS_VIOLATION);
    /* Win11 26100 (sweep110): flags==0 checks SeRestorePrivilege before *out; REG_APP_HIVE (0x10) probes *out -> AV. */
    CHECK_EQ(pLKEx(NULL, NULL, 0x10u, badh, NULL, 0, (HANDLE *)badp, NULL), ST_ACCESS_VIOLATION);

    /* A7: Security / Token */
    typedef NTSTATUS (WINAPI *NtCompareTokens_t)(HANDLE, HANDLE, BOOLEAN *);
    typedef NTSTATUS (WINAPI *NtFilterToken_t)(HANDLE, ULONG, const void *, const void *, const void *, HANDLE *);
    typedef NTSTATUS (WINAPI *NtAccessCheck_t)(void *, HANDLE, DWORD, const void *, void *, DWORD *, DWORD *, NTSTATUS *);
    typedef NTSTATUS (WINAPI *NtPrivilegeCheck_t)(HANDLE, void *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *NtAdjustPrivilegesToken_t)(HANDLE, BOOLEAN, const void *, DWORD, void *, DWORD *);
    typedef NTSTATUS (WINAPI *NtSetInformationToken_t)(HANDLE, int, void *, ULONG);
    typedef NTSTATUS (WINAPI *NtAdjustGroupsToken_t)(HANDLE, BOOLEAN, void *, ULONG, void *, ULONG *);
    typedef NTSTATUS (WINAPI *NtCreateLowBoxToken_t)(HANDLE *, HANDLE, DWORD, const void *, const void *, ULONG, const void *, ULONG, const HANDLE *);
    typedef NTSTATUS (WINAPI *NtSetSecurityObject_t)(HANDLE, DWORD, void *);
    typedef NTSTATUS (WINAPI *NtQuerySecurityObject_t)(HANDLE, DWORD, void *, ULONG, ULONG *);

    NtCompareTokens_t pCmpTok = GETNT(NtCompareTokens);
    NtFilterToken_t pFiltTok = GETNT(NtFilterToken);
    NtAccessCheck_t pAC = GETNT(NtAccessCheck);
    NtPrivilegeCheck_t pPC = GETNT(NtPrivilegeCheck);
    NtAdjustPrivilegesToken_t pAPT = GETNT(NtAdjustPrivilegesToken);
    NtSetInformationToken_t pSITok = GETNT(NtSetInformationToken);
    NtAdjustGroupsToken_t pAGT = GETNT(NtAdjustGroupsToken);
    NtCreateLowBoxToken_t pCLB = GETNT(NtCreateLowBoxToken);
    NtSetSecurityObject_t pSSO = GETNT(NtSetSecurityObject);
    NtQuerySecurityObject_t pQSO = GETNT(NtQuerySecurityObject);
    CHECK(pCmpTok && pFiltTok && pAC && pPC && pAPT && pSITok && pAGT && pCLB && pSSO && pQSO);

    GENERIC_MAPPING gm = { 1, 2, 4, 7 };
    DWORD plen = 64, granted = 0; NTSTATUS ast = 0; BOOLEAN res = FALSE;
    CHECK_EQ(pCmpTok(badh, selfp, (BOOLEAN *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pCmpTok(badh, selfp, &res), ST_INVALID_HANDLE);
    CHECK_EQ(pFiltTok(badh, 0, NULL, NULL, NULL, (HANDLE *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAC(NULL, badh, 1, &gm, okbuf, &plen, (DWORD *)badp, &ast), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAC(NULL, badh, 1, &gm, okbuf, (DWORD *)badp, &granted, &ast), ST_ACCESS_VIOLATION);
    CHECK_EQ(pPC(badh, badp, &res), ST_ACCESS_VIOLATION);
    CHECK_EQ(pPC(badh, okbuf, (BOOLEAN *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAPT(badh, TRUE, NULL, 0, NULL, (DWORD *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAPT(badh, FALSE, badp, 0, NULL, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSITok(badh, 1, badp, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pAGT(badh, TRUE, NULL, 0, NULL, (ULONG *)badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pCLB((HANDLE *)badp, badh, 0, NULL, okbuf, 0, NULL, 0, NULL), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSSO(badh, 1, badp), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQSO(badh, 1, badp, 16, &rl), ST_ACCESS_VIOLATION);
    CHECK_EQ(pQSO(badh, 1, badp, 0, &rl), ST_INVALID_HANDLE); /* len == 0 */
}

static void test_group_b_preserved(HMODULE nt)
{
    void *badp = (void *)(uintptr_t)0x100;
    HANDLE badh = (HANDLE)(uintptr_t)0xdead0;
    ULONG rl = 0;

    typedef NTSTATUS (WINAPI *NtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *NtSetInformationProcess_t)(HANDLE, int, void *, ULONG);
    typedef NTSTATUS (WINAPI *NtReadFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, const LARGE_INTEGER *, const ULONG *);
    typedef NTSTATUS (WINAPI *NtWriteFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const void *, ULONG, const LARGE_INTEGER *, const ULONG *);
    typedef NTSTATUS (WINAPI *NtQueryInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, int);
    typedef NTSTATUS (WINAPI *NtSetInformationFile_t)(HANDLE, IOSB_ *, void *, ULONG, int);
    typedef NTSTATUS (WINAPI *NtFlushBuffersFile_t)(HANDLE, IOSB_ *);
    typedef NTSTATUS (WINAPI *NtCancelIoFile_t)(HANDLE, IOSB_ *);
    typedef NTSTATUS (WINAPI *NtLockFile_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);

    NtQueryInformationProcess_t pQIP = GETNT(NtQueryInformationProcess);
    NtSetInformationProcess_t pSIP = GETNT(NtSetInformationProcess);
    NtReadFile_t pRF = GETNT(NtReadFile);
    NtWriteFile_t pWF = GETNT(NtWriteFile);
    NtQueryInformationFile_t pQIF = GETNT(NtQueryInformationFile);
    NtSetInformationFile_t pSIF = GETNT(NtSetInformationFile);
    NtFlushBuffersFile_t pFBF = GETNT(NtFlushBuffersFile);
    NtCancelIoFile_t pCIF = GETNT(NtCancelIoFile);
    NtLockFile_t pLF = GETNT(NtLockFile);
    CHECK(pQIP && pSIP && pRF && pWF && pQIF && pSIF && pFBF && pCIF && pLF);

    /* the process and file information calls probe before the handle (golden
     * ntdll.NtQueryInformationProcess.bad_buf_before_handle: 0xC0000005; p7.ntinfo.sip/qif/sif: the length, then the
     * probe; Titania since 8dcde694); the I/O calls below stay handle-before-probe. A null buffer is no bad one here:
     * the handle is looked at (sweep130 q1440.qip.class_30.null_handle.buffer_null.returned_good, both architectures) */
    CHECK_EQ(pQIP(NULL, 30, NULL, sizeof(HANDLE), &rl), ST_INVALID_HANDLE);
    /* that golden row: the size field of the 64-byte form is written before the handle is looked at */
    if (sizeof(void *) == 8) CHECK_EQ(pQIP(badh, 0, (void *)(uintptr_t)0x10, 64, NULL), ST_ACCESS_VIOLATION);
    /* the order for every buffer and return length that is good, null or bad (sweep130 q1440.qip.class_*, 252 rows on each
     * architecture): the return length, the handle, the buffer. Bug: a bad buffer came before the handle. 32-bit: classes
     * 26 and 31 look at the handle before the return length, 31 knows no handle but a process', 30 does not touch the
     * buffer without a debugger, and the return length can be written before the buffer is found bad. */
    {
        enum { W32 = sizeof(void *) == 4 };
        static const struct { int cls; ULONG len; } q[] = { { 0, 6 * sizeof(void *) }, { 7, sizeof(void *) }, { 30, sizeof(void *) },
            { 31, 4 }, { 26, sizeof(void *) }, { 29, 4 }, { 27, 2048 } };
        static ULONG_PTR qbuf[256];
        HANDLE const hs[4] = { NULL, (HANDLE)(ULONG_PTR)0xDEAD0, GetCurrentProcess(), CreateEventW(NULL, TRUE, FALSE, NULL) };
        for (int c = 0; c < 7; c++) for (int h = 0; h < 4; h++) for (int b = 0; b < 3; b++) for (int r = 0; r < 3; r++) {
            const int cls = q[c].cls;
            rl = 0x5555;
            NTSTATUS st = pQIP(hs[h], cls, b == 0 ? NULL : b == 1 ? badp : qbuf, q[c].len, r == 0 ? &rl : r == 1 ? NULL : (ULONG *)badp);
            NTSTATUS of_handle = W32 && cls == 31 && h != 2 ? ST_INVALID_INFO_CLASS : h == 2 ? ST_SUCCESS : h == 3 ? ST_OBJECT_TYPE_MISMATCH : ST_INVALID_HANDLE;
            NTSTATUS of_good = cls == 30 ? (NTSTATUS)0xC0000353 /* STATUS_PORT_NOT_SET: no debugger */ : ST_SUCCESS;
            NTSTATUS of_buffer = b == 2 || (W32 && cls == 30 && b == 1) ? of_good : W32 && cls == 27 && b == 0 ? (NTSTATUS)0xC000000D : ST_ACCESS_VIOLATION;
            NTSTATUS want = W32 && (cls == 26 || cls == 31) && of_handle ? of_handle : r == 2 ? ST_ACCESS_VIOLATION : of_handle ? of_handle : of_buffer;
            if (st != want) { CHECK_EQ(st, want); printf("  class %d handle %d buffer %d returned %d\n", cls, h, b, r); }
            if (!W32 && b != 2) CHECK(rl == 0x5555);
            if (W32 && r == 0 && h == 2 && b != 2 && (cls == 0 || cls == 27)) CHECK(cls ? rl != 0x5555 : rl == 24);
            if (W32 && r == 0 && h != 2 && cls == 27) CHECK(rl == 0x5555 - 8);
            if (W32 && r == 0 && h == 2 && b == 0 && (cls == 7 || cls == 30)) CHECK(rl == 0xFFFFFFFC);
        }
        CloseHandle(hs[3]);
    }
    /* x86: 48 is no PROCESS_BASIC_INFORMATION size, WoW64 says so first; x64: its size, the pointers are probed */
    CHECK_EQ(pQIP(badh, 0, badp, 48, (ULONG *)badp), sizeof(void *) == 8 ? ST_ACCESS_VIOLATION : ST_INFO_LENGTH_MISMATCH);
    CHECK_EQ(pSIP(badh, 31, badp, 4), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRF(badh, NULL, NULL, NULL, (IOSB_ *)badp, badp, 16, NULL, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pWF(badh, NULL, NULL, NULL, (IOSB_ *)badp, badp, 16, NULL, NULL), ST_INVALID_HANDLE);
    CHECK_EQ(pQIF(badh, (IOSB_ *)badp, badp, 32, 5), ST_ACCESS_VIOLATION);
    CHECK_EQ(pSIF(badh, (IOSB_ *)badp, badp, 8, 14), ST_ACCESS_VIOLATION);
    CHECK_EQ(pFBF(badh, (IOSB_ *)badp), ST_INVALID_HANDLE);
    CHECK_EQ(pCIF(badh, (IOSB_ *)badp), ST_INVALID_HANDLE);
    CHECK_EQ(pLF(badh, NULL, NULL, NULL, (IOSB_ *)badp, (const LARGE_INTEGER *)badp, (const LARGE_INTEGER *)badp, 0, FALSE, FALSE), ST_INVALID_HANDLE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    if (nt) {
        test_arc_raiders_7_steps(nt);
        test_group_a1_a2(nt);
        test_group_a3_to_a7(nt);
        test_group_b_preserved(nt);
    }
    if (!fails) {
        printf("REALGAME_ARC_PROBE_496 OK\n");
        return 0;
    }
    printf("REALGAME_ARC_PROBE_496 FAILED (%d failures)\n", fails);
    return 1;
}
