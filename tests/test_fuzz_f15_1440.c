/*
 * Wave F15 Win11 26100 Parity & P0 ABI Regression Test (Bugs #64-#68):
 *   #64 wdscore.dll: WdsLogCreate(NULL, 0, &hlog) -> S_OK & hlog==NULL,
 *       WdsLogDestroy -> void, WdsLogRegisterProvider/UnRegisterProvider -> BOOL.
 *   #65 ntdll ALPC CL & TP: AlpcMaxAllowedMessageLength == 65535,
 *       AlpcRegisterCompletionList validates buf/size before handle (0xC000000D),
 *       AlpcGetCompletionListLastMessageInformation returns monotonic ULONG counter,
 *       TpTimerOutstandingCallbackCount(NULL/bad) raises STATUS_INVALID_PARAMETER (0xC000000D).
 *   #66 ntdll ALPC: NtAlpcSetInformation(class 5) short len -> 0xC000000D,
 *       NtAlpcSendWaitReceivePort PORT_MESSAGE validation (0xC000000D, 0xC0000702, 0xC00002F0)
 *       plus end-to-end sync request/reply round-trip.
 *   #67 kernel32 PSS: PssQuerySnapshot(class 2) checks capture flags -> ERROR_NOT_FOUND (1168)
 *       after exact length validation -> ERROR_BAD_LENGTH (24).
 *   #68 ntdll WoW64 & powrprof: NtWow64QueryInformationProcess64 (i386) checks class before
 *       handle and returns STATUS_NOT_IMPLEMENTED (0xC0000002) for unimplemented classes while
 *       keeping 0/27/43/60 working; PowerGetAdaptiveStandbyDiagnostics ABI (@12, 87/50).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_OK                   ((NTSTATUS_)0x00000000L)
#define ST_NOT_IMPLEMENTED      ((NTSTATUS_)0xC0000002L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008L)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000DL)
#define ST_OBJECTID_NOT_FOUND   ((NTSTATUS_)0xC00002F0L)
#define ST_INVALID_MESSAGE      ((NTSTATUS_)0xC0000702L)

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_veh_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK f15_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != 0xC000000Du && c != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

#ifdef __i386__
static __attribute__((noinline)) DWORD call4_pop_i386(void *fn,
    ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, int *out_pop)
{
    DWORD ret = 0, esp_before = 0, esp_after = 0;
    __asm__ __volatile__ (
        "pushl %6\n\t"
        "pushl %5\n\t"
        "pushl %4\n\t"
        "pushl %3\n\t"
        "movl %%esp, %1\n\t"
        "call *%7\n\t"
        "movl %%esp, %2\n\t"
        "movl %1, %%esp\n\t"
        "addl $16, %%esp\n\t"
        : "=a"(ret), "=&r"(esp_before), "=&r"(esp_after)
        : "g"(a0), "g"(a1), "g"(a2), "g"(a3), "r"(fn)
        : "ecx", "edx", "memory", "cc"
    );
    if (out_pop) *out_pop = (int)(esp_after - esp_before);
    return ret;
}
#endif

/* =========================================================================
 * Bug #64: wdscore.dll ABI & return-type parity
 * ========================================================================= */
static void test_bug64_wdscore(void)
{
    HMODULE wds = LoadLibraryA("wdscore.dll");
    CHECK(wds != NULL, "LoadLibraryA(wdscore.dll)");
    if (!wds) return;

    typedef HRESULT (WINAPI *pCreate_t)(const WCHAR *, DWORD, void **);
    typedef void    (WINAPI *pDestroy_t)(void *);
    typedef BOOL    (WINAPI *pReg_t)(const GUID *, void *);
    typedef BOOL    (WINAPI *pUnreg_t)(const GUID *);

    pCreate_t  pCreate  = (pCreate_t)(void *)GetProcAddress(wds, "WdsLogCreate");
    pDestroy_t pDestroy = (pDestroy_t)(void *)GetProcAddress(wds, "WdsLogDestroy");
    pReg_t     pReg     = (pReg_t)(void *)GetProcAddress(wds, "WdsLogRegisterProvider");
    pUnreg_t   pUnreg   = (pUnreg_t)(void *)GetProcAddress(wds, "WdsLogUnRegisterProvider");
    CHECK(pCreate && pDestroy && pReg && pUnreg, "wdscore exports present");
    if (!pCreate || !pDestroy || !pReg || !pUnreg) { FreeLibrary(wds); return; }

    /* NULL path leaves *phLog == NULL and returns S_OK */
    CHECK(pCreate(NULL, 0, NULL) == S_OK, "WdsLogCreate(NULL, 0, NULL) == S_OK");
    void *hlog = (void *)(uintptr_t)0xDEADBEEFu;
    CHECK(pCreate(NULL, 0, &hlog) == S_OK && hlog == NULL,
          "WdsLogCreate(NULL, 0, &hlog) == S_OK && hlog == NULL (got %p)", hlog);

    /* Non-NULL path creates a log object; WdsLogDestroy is void and handles valid/double/NULL safely */
    CHECK(pCreate(L"C:\\f15_test.log", 1, &hlog) == S_OK && hlog != NULL,
          "WdsLogCreate(valid) allocates handle");
    pDestroy(hlog);
    pDestroy(hlog);
    pDestroy(NULL);

#ifdef __i386__
    int pop = -1;
    (void)call4_pop_i386((void *)pDestroy, 0, 0, 0, 0, &pop);
    CHECK(pop == 4, "i386 WdsLogDestroy pop=%d (want 4)", pop);
    pop = -1;
    DWORD r_reg = call4_pop_i386((void *)pReg, 0, 0, 0, 0, &pop);
    CHECK(r_reg == 0 && pop == 8, "i386 WdsLogRegisterProvider(NULL,NULL) r=%lu pop=%d", (unsigned long)r_reg, pop);
    pop = -1;
    DWORD r_unreg = call4_pop_i386((void *)pUnreg, 0, 0, 0, 0, &pop);
    CHECK(r_unreg == 1 && pop == 4, "i386 WdsLogUnRegisterProvider(NULL) r=%lu pop=%d", (unsigned long)r_unreg, pop);
#endif

    /* BOOL return parity for Register/UnRegisterProvider */
    CHECK(pReg(NULL, NULL) == FALSE, "WdsLogRegisterProvider(NULL, NULL) == FALSE (0)");
    CHECK(pUnreg(NULL) == TRUE, "WdsLogUnRegisterProvider(NULL) == TRUE (1)");

    GUID g = { 0xF1500001u, 0x1440u, 0x2610u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    CHECK(pReg(&g, (void *)(uintptr_t)0x2000) == TRUE, "WdsLogRegisterProvider(valid) == TRUE");
    CHECK(pUnreg(&g) == TRUE, "WdsLogUnRegisterProvider(valid) == TRUE");
    CHECK(pUnreg(&g) == FALSE, "WdsLogUnRegisterProvider(twice) == FALSE");

    FreeLibrary(wds);
}

/* =========================================================================
 * ALPC helper types & pair builder for Bugs #65 and #66
 * ========================================================================= */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } F15_US;
typedef struct {
    ULONG Length; HANDLE RootDirectory; F15_US *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} F15_OA;
typedef struct { HANDLE UniqueProcess, UniqueThread; } F15_CID;
typedef struct {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    F15_CID ClientId;
    ULONG   MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; } u3;
} F15_PORT_MSG;
typedef struct {
    ULONG Flags; SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T MaxMessageLength, MemoryBandwidth, MaxPoolUsage, MaxSectionSize, MaxViewSize, MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} F15_ALPC_PA;
typedef struct { void *Buffer; ULONG Size; } F15_ALPC_ZONE;

typedef NTSTATUS_ (WINAPI *pAlpcCreate_t)(HANDLE *, F15_OA *, F15_ALPC_PA *);
typedef NTSTATUS_ (WINAPI *pAlpcConnect_t)(HANDLE *, F15_US *, F15_OA *, F15_ALPC_PA *, DWORD, void *, F15_PORT_MSG *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pAlpcAccept_t)(HANDLE *, HANDLE, DWORD, F15_OA *, F15_ALPC_PA *, void *, F15_PORT_MSG *, void *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pAlpcSWR_t)(HANDLE, DWORD, F15_PORT_MSG *, void *, F15_PORT_MSG *, SIZE_T *, void *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pAlpcSetInfo_t)(HANDLE, ULONG, void *, ULONG);

typedef struct {
    pAlpcConnect_t pConnect;
    WCHAR          name[64];
    HANDLE         cli;
    NTSTATUS_      st;
} f15_cli_ctx;

static DWORD WINAPI f15_cli_thread(void *arg)
{
    f15_cli_ctx *c = (f15_cli_ctx *)arg;
    F15_US us = { (USHORT)(wcslen(c->name) * 2), (USHORT)((wcslen(c->name) + 1) * 2), c->name };
    F15_ALPC_PA pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    c->st = c->pConnect(&c->cli, &us, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
    return 0;
}

static int f15_make_alpc_pair(HMODULE nt, int tag, HANDLE *out_l, HANDLE *out_s, HANDLE *out_c)
{
    pAlpcCreate_t  pCreate  = (pAlpcCreate_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pAlpcConnect_t pConnect = (pAlpcConnect_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pAlpcAccept_t  pAccept  = (pAlpcAccept_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pAlpcSWR_t     pSWR     = (pAlpcSWR_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    if (!pCreate || !pConnect || !pAccept || !pSWR) return 0;

    WCHAR pname[64];
    _snwprintf(pname, 64, L"\\RPC Control\\tt_f15_%lu_%d", (unsigned long)GetCurrentProcessId(), tag);
    F15_US us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    F15_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    F15_ALPC_PA pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;

    HANDLE hl = NULL, hs = NULL;
    if (pCreate(&hl, &oa, &pa) != ST_OK || !hl) return 0;

    f15_cli_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.pConnect = pConnect;
    wcscpy(ctx.name, pname);
    HANDLE th = CreateThread(NULL, 0, f15_cli_thread, &ctx, 0, NULL);
    if (!th) { CloseHandle(hl); return 0; }

    struct { F15_PORT_MSG hdr; BYTE data[64]; } req;
    memset(&req, 0, sizeof(req));
    SIZE_T rsz = sizeof(req);
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    NTSTATUS_ st = pSWR(hl, 0, NULL, NULL, &req.hdr, &rsz, NULL, &to);
    if (st == ST_OK)
        st = pAccept(&hs, hl, 0, NULL, &pa, (void *)(uintptr_t)0xF15u, &req.hdr, NULL, TRUE);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    if (st != ST_OK || !hs || ctx.st != ST_OK || !ctx.cli) {
        if (ctx.cli) CloseHandle(ctx.cli);
        if (hs) CloseHandle(hs);
        CloseHandle(hl);
        return 0;
    }
    *out_l = hl;
    *out_s = hs;
    *out_c = ctx.cli;
    return 1;
}

typedef struct { HANDLE entered, release; } F15GateCtx;
static VOID CALLBACK f15_gate_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    F15GateCtx *g = (F15GateCtx *)ctx;
    SetEvent(g->entered);
    WaitForSingleObject(g->release, 4000);
}

/* =========================================================================
 * Bug #65: ALPC completion list & TpTimerOutstandingCallbackCount
 * ========================================================================= */
static void test_bug65_alpc_cl_and_tp(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef SIZE_T    (WINAPI *pMax_t)(void);
    typedef NTSTATUS_ (WINAPI *pRegCL_t)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pUnregCL_t)(HANDLE);
    typedef ULONG     (WINAPI *pOutCL_t)(void *);
    typedef void *    (WINAPI *pGetMsg_t)(void *, void **);
    typedef void *    (WINAPI *pGetAttrs_t)(void *, void *);
    typedef void      (WINAPI *pFreeMsg_t)(void *, void *);
    typedef ULONG     (WINAPI *pGetLast_t)(void *, ULONG *, ULONG *);
    typedef ULONG     (WINAPI *pTpOut_t)(void *);

    pMax_t      pMax      = (pMax_t)(void *)GetProcAddress(nt, "AlpcMaxAllowedMessageLength");
    pRegCL_t    pRegCL    = (pRegCL_t)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pUnregCL_t  pUnregCL  = (pUnregCL_t)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    pOutCL_t    pOutCL    = (pOutCL_t)(void *)GetProcAddress(nt, "AlpcGetOutstandingCompletionListMessageCount");
    pGetMsg_t   pGetMsg   = (pGetMsg_t)(void *)GetProcAddress(nt, "AlpcGetMessageFromCompletionList");
    pGetAttrs_t pGetAttrs = (pGetAttrs_t)(void *)GetProcAddress(nt, "AlpcGetCompletionListMessageAttributes");
    pFreeMsg_t  pFreeMsg  = (pFreeMsg_t)(void *)GetProcAddress(nt, "AlpcFreeCompletionListMessage");
    pGetLast_t  pGetLast  = (pGetLast_t)(void *)GetProcAddress(nt, "AlpcGetCompletionListLastMessageInformation");
    pAlpcSWR_t  pSWR      = (pAlpcSWR_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    pTpOut_t    pTpOut    = (pTpOut_t)(void *)GetProcAddress(nt, "TpTimerOutstandingCallbackCount");
    CHECK(pMax && pRegCL && pUnregCL && pOutCL && pGetMsg && pGetAttrs && pFreeMsg && pGetLast && pSWR && pTpOut,
          "Bug #65 ntdll exports present");
    if (!pMax || !pRegCL || !pUnregCL || !pOutCL || !pGetMsg || !pGetAttrs || !pFreeMsg || !pGetLast || !pSWR || !pTpOut)
        return;

    /* 1. AlpcMaxAllowedMessageLength(): 65535 (0xFFFF) on x64, 65519 (0xFFEF) on i386 WoW64 */
#ifdef _WIN64
    CHECK(pMax() == 65535u, "AlpcMaxAllowedMessageLength == %lu (want 65535)", (unsigned long)pMax());
#else
    CHECK(pMax() == 65519u, "AlpcMaxAllowedMessageLength == %lu (want 65519)", (unsigned long)pMax());
#endif

    /* 2. AlpcRegisterCompletionList param validation BEFORE handle validation */
    CHECK(pRegCL(NULL, NULL, 0, 0, 0) == ST_INVALID_PARAMETER,
          "AlpcRegisterCompletionList(NULL,NULL,0,0,0) == 0xC000000D");
    BYTE *cl_buf = (BYTE *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cl_buf != NULL, "VirtualAlloc cl_buf");
    if (cl_buf) {
        CHECK(pRegCL(NULL, cl_buf, 16, 1, 0) == ST_INVALID_PARAMETER,
              "AlpcRegisterCompletionList(NULL, buf, 16) == 0xC000000D");
        CHECK(pRegCL(NULL, cl_buf, 16384, 1, 0) == ST_INVALID_HANDLE,
              "AlpcRegisterCompletionList(NULL, buf, 16384) == 0xC0000008");

        /* 3. End-to-end completion list + monotonic ULONG counter from AlpcGetCompletionListLastMessageInformation */
        HANDLE hl = NULL, hs = NULL, hc = NULL;
        CHECK(f15_make_alpc_pair(nt, 65, &hl, &hs, &hc), "create ALPC pair for #65");
        if (hl) {
            CHECK(pRegCL(hl, cl_buf, 16, 1, 0) == ST_INVALID_PARAMETER,
                  "AlpcRegisterCompletionList(port, buf, 16) == 0xC000000D");
            CHECK(pRegCL(hl, cl_buf, 16384, 1, 0) == ST_OK, "AlpcRegisterCompletionList valid");

            struct { F15_PORT_MSG hdr; char body[16]; } m1, m2;
            memset(&m1, 0, sizeof(m1));
            m1.hdr.u1.s1.DataLength = 6;
            m1.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 6);
            memcpy(m1.body, "MSG_1", 6);
            memset(&m2, 0, sizeof(m2));
            m2.hdr.u1.s1.DataLength = 6;
            m2.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 6);
            memcpy(m2.body, "MSG_2", 6);

            CHECK(pSWR(hc, 0, &m1.hdr, NULL, NULL, NULL, NULL, NULL) == ST_OK, "send CL msg #1");
            CHECK(pSWR(hc, 0, &m2.hdr, NULL, NULL, NULL, NULL, NULL) == ST_OK, "send CL msg #2");
            CHECK(pOutCL(cl_buf) == 2, "CL outstanding == 2");

            void *a1 = NULL, *a2 = NULL;
            void *g1 = pGetMsg(cl_buf, &a1);
            CHECK(g1 != NULL && a1 != NULL && pGetAttrs(cl_buf, g1) == a1, "dequeue CL msg #1 + attrs");
            ULONG lm1 = 0, lc1 = 0;
            ULONG r1 = pGetLast(cl_buf, &lm1, &lc1);
            CHECK(r1 == lm1 && lm1 != 0 && lc1 == 1,
                  "AlpcGetCompletionListLastMessageInformation #1 r=%lu lm=%lu lc=%lu",
                  (unsigned long)r1, (unsigned long)lm1, (unsigned long)lc1);

            void *g2 = pGetMsg(cl_buf, &a2);
            CHECK(g2 != NULL && a2 != NULL && pGetAttrs(cl_buf, g2) == a2, "dequeue CL msg #2 + attrs");
            ULONG lm2 = 0, lc2 = 0;
            ULONG r2 = pGetLast(cl_buf, &lm2, &lc2);
            CHECK(r2 == lm2 && r2 > r1 && lc2 == 2,
                  "AlpcGetCompletionListLastMessageInformation #2 monotonic r2=%lu > r1=%lu lc2=%lu",
                  (unsigned long)r2, (unsigned long)r1, (unsigned long)lc2);

            if (g1) pFreeMsg(cl_buf, g1);
            if (g2) pFreeMsg(cl_buf, g2);
            CHECK(pOutCL(cl_buf) == 0, "CL outstanding == 0 after free");
            CHECK(pUnregCL(hl) == ST_OK, "AlpcUnregisterCompletionList");
            CloseHandle(hc);
            CloseHandle(hs);
            CloseHandle(hl);
        }
        VirtualFree(cl_buf, 0, MEM_RELEASE);
    }

    /* 4. TpTimerOutstandingCallbackCount(NULL / invalid) raises 0xC000000D + live lifecycle */
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, f15_veh);
    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        (void)pTpOut(NULL);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0xC000000Du,
          "TpTimerOutstandingCallbackCount(NULL) raised 0x%08lx (want 0xC000000D)", (unsigned long)g_veh_code);

    g_veh_code = 0;
    if (setjmp(g_veh_jb) == 0) {
        g_veh_armed = 1;
        (void)pTpOut((void *)(uintptr_t)0x1234u);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == 0xC000000Du,
          "TpTimerOutstandingCallbackCount(bogus) raised 0x%08lx (want 0xC000000D)", (unsigned long)g_veh_code);
    if (vh) RemoveVectoredExceptionHandler(vh);

    F15GateCtx gctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    PTP_TIMER t = CreateThreadpoolTimer(f15_gate_timer_cb, &gctx, NULL);
    CHECK(t && gctx.entered && gctx.release, "CreateThreadpoolTimer gate");
    if (t && gctx.entered && gctx.release) {
        CHECK(pTpOut(t) == 0, "unset timer == 0");
        LARGE_INTEGER due; due.QuadPart = -600000000LL;
        FILETIME ft = { (DWORD)due.LowPart, (DWORD)due.HighPart };
        SetThreadpoolTimer(t, &ft, 0, 0);
        CHECK(pTpOut(t) == 0, "future armed timer == 0");
        FILETIME now = { 0, 0 };
        SetThreadpoolTimer(t, &now, 0, 0);
        CHECK(WaitForSingleObject(gctx.entered, 2000) == WAIT_OBJECT_0, "timer fired");
        CHECK(pTpOut(t) >= 1, "active running callback >= 1");
        SetEvent(gctx.release);
        SetThreadpoolTimer(t, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(t, TRUE);
        CHECK(pTpOut(t) == 0, "drained timer == 0");
        CloseThreadpoolTimer(t);
    }
    if (gctx.entered) CloseHandle(gctx.entered);
    if (gctx.release) CloseHandle(gctx.release);
}

/* =========================================================================
 * Bug #66: NtAlpcSetInformation(class 5) + NtAlpcSendWaitReceivePort validation
 * ========================================================================= */
typedef struct {
    pAlpcSWR_t pSWR;
    HANDLE     hl;
    NTSTATUS_  recv_st;
    NTSTATUS_  reply_st;
    char       got_body[16];
} f15_srv_reply_ctx;

static DWORD WINAPI f15_srv_reply_thread(void *arg)
{
    f15_srv_reply_ctx *c = (f15_srv_reply_ctx *)arg;
    struct { F15_PORT_MSG hdr; char body[32]; } rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    SIZE_T rsz = sizeof(rmsg);
    LARGE_INTEGER to; to.QuadPart = -30000000LL;
    c->recv_st = c->pSWR(c->hl, 0, NULL, NULL, &rmsg.hdr, &rsz, NULL, &to);
    if (c->recv_st == ST_OK) {
        size_t n = rmsg.hdr.u1.s1.DataLength < sizeof(c->got_body) - 1 ? rmsg.hdr.u1.s1.DataLength : sizeof(c->got_body) - 1;
        memcpy(c->got_body, rmsg.body, n);
        c->got_body[n] = '\0';
        /* Reply using the received MessageId and ClientId */
        memcpy(rmsg.body, "PONG!", 6);
        rmsg.hdr.u1.s1.DataLength = 6;
        rmsg.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 6);
        rmsg.hdr.u2.s2.DataInfoOffset = 0;
        c->reply_st = c->pSWR(c->hl, 0, &rmsg.hdr, NULL, NULL, NULL, NULL, NULL);
    }
    return 0;
}

static void test_bug66_alpc_validation(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pAlpcSetInfo_t pSetInfo = (pAlpcSetInfo_t)(void *)GetProcAddress(nt, "NtAlpcSetInformation");
    pAlpcSWR_t     pSWR     = (pAlpcSWR_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    CHECK(pSetInfo && pSWR, "Bug #66 ntdll exports present");
    if (!pSetInfo || !pSWR) return;

    HANDLE hl = NULL, hs = NULL, hc = NULL;
    CHECK(f15_make_alpc_pair(nt, 66, &hl, &hs, &hc), "create ALPC pair for #66");
    if (!hl) return;

    /* 1. ALPC_PORT_MESSAGE_ZONE_INFO (5) short length: 0xC000000D (x64) vs 0xC0000004 (i386 WoW64) */
    BYTE zbuf[1024];
    memset(zbuf, 0, sizeof(zbuf));
    F15_ALPC_ZONE zi = { zbuf, sizeof(zbuf) };
    CHECK(pSetInfo(hl, 5, &zi, sizeof(zi)) == ST_OK, "NtAlpcSetInformation(5, exact) == 0");
#ifdef _WIN64
    CHECK(pSetInfo(hl, 5, &zi, 2) == ST_INVALID_PARAMETER,
          "NtAlpcSetInformation(5, short=2) == 0xC000000D");
#else
    CHECK(pSetInfo(hl, 5, &zi, 2) == (NTSTATUS_)0xC0000004L,
          "NtAlpcSetInformation(5, short=2) == 0xC0000004");
#endif

    /* 2. NtAlpcSendWaitReceivePort PORT_MESSAGE header validation */
    LARGE_INTEGER zto; zto.QuadPart = 0;
    struct { F15_PORT_MSG hdr; BYTE body[88]; } m;

    /* TotalLength != sizeof(PORT_MESSAGE) + DataLength: 0xC000000D on x64; WoW64 recomputes TotalLength64 = 40 + DataLength */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = 128;
#ifdef _WIN64
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_PARAMETER,
          "mut_alpc_msg oversized TotalLength -> 0xC000000D");
#else
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OK,
          "mut_alpc_msg i386 WoW64 ignores 32-bit TotalLength=128 -> 0");
    {
        SIZE_T dsz0 = sizeof(m);
        CHECK(pSWR(hl, 0, NULL, NULL, &m.hdr, &dsz0, NULL, &zto) == ST_OK, "drain WoW64 datagram #1");
    }
#endif

    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 0;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 8);
#ifdef _WIN64
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_PARAMETER,
          "mut_alpc_msg DataLength=0 TotalLength=hdr+8 -> 0xC000000D");
#else
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OK,
          "mut_alpc_msg i386 WoW64 ignores 32-bit TotalLength with DataLength=0 -> 0");
    {
        SIZE_T dsz0 = sizeof(m);
        CHECK(pSWR(hl, 0, NULL, NULL, &m.hdr, &dsz0, NULL, &zto) == ST_OK, "drain WoW64 datagram #2");
    }
#endif

    /* DataInfoOffset != 0 -> 0xC000000D (precedes ClientId check!) */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 8);
    m.hdr.u2.s2.DataInfoOffset = 0x0008;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_PARAMETER,
          "mut_alpc_msg DataInfoOffset=0x8 -> 0xC000000D");

    m.hdr.u2.s2.DataInfoOffset = 0x3000;
    m.hdr.ClientId.UniqueThread = (HANDLE)(uintptr_t)0x10000u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_PARAMETER,
          "mut_alpc_msg DataInfoOffset precedes ClientId -> 0xC000000D");

    /* Non-zero ClientId with MessageId == 0 -> STATUS_INVALID_MESSAGE (0xC0000702) */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 8);
    m.hdr.ClientId.UniqueProcess = (HANDLE)(uintptr_t)0xFFFFu;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_MESSAGE,
          "mut_alpc_msg non-zero UniqueProcess -> 0xC0000702");

    m.hdr.ClientId.UniqueProcess = NULL;
    m.hdr.ClientId.UniqueThread = (HANDLE)(uintptr_t)0x2u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_MESSAGE,
          "mut_alpc_msg non-zero UniqueThread -> 0xC0000702");

    /* Unknown MessageId (bit 31 clear -> 0xC0000702; bit 31 set -> 0xC00002F0) */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 8);
    m.hdr.MessageId = 0x00800000u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_MESSAGE,
          "mut_alpc_msg unknown mid bit31=0 -> 0xC0000702");

    m.hdr.MessageId = 0xFFFF0000u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OBJECTID_NOT_FOUND,
          "mut_alpc_msg unknown mid bit31=1 -> 0xC00002F0");

    m.hdr.ClientId.UniqueThread = (HANDLE)(uintptr_t)0x1234u;
    m.hdr.MessageId = 0xFF000000u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OBJECTID_NOT_FOUND,
          "mut_alpc_msg unknown mid bit31=1 with tid -> 0xC00002F0");

    /* Non-zero Type / ClientViewSize accepted when lengths/dio/cid/mid are valid */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 8);
    m.hdr.u2.s2.Type = 0xFFFEu;
    m.hdr.u3.ClientViewSize = 0x1234u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OK,
          "valid ALPC send with arbitrary Type/ClientViewSize -> 0");

    /* Drain that datagram on listen port before sync request/reply round-trip */
    SIZE_T dsz = sizeof(m);
    CHECK(pSWR(hl, 0, NULL, NULL, &m.hdr, &dsz, NULL, &zto) == ST_OK, "drain datagram on hl");

    /* 3. End-to-end synchronous ALPC request + reply round-trip */
    f15_srv_reply_ctx sctx;
    memset(&sctx, 0, sizeof(sctx));
    sctx.pSWR = pSWR;
    sctx.hl = hl;
    HANDLE sth = CreateThread(NULL, 0, f15_srv_reply_thread, &sctx, 0, NULL);
    CHECK(sth != NULL, "CreateThread ALPC server reply");
    if (sth) {
        struct { F15_PORT_MSG hdr; char body[32]; } req, rep;
        memset(&req, 0, sizeof(req));
        memset(&rep, 0, sizeof(rep));
        memcpy(req.body, "PING?", 6);
        req.hdr.u1.s1.DataLength = 6;
        req.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F15_PORT_MSG) + 6);
        SIZE_T rsz = sizeof(rep);
        LARGE_INTEGER to; to.QuadPart = -30000000LL;
        NTSTATUS_ st = pSWR(hc, 0x20000u /* ALPC_MSGFLG_SYNC_REQUEST */, &req.hdr, NULL, &rep.hdr, &rsz, NULL, &to);
        WaitForSingleObject(sth, 3000);
        CloseHandle(sth);
        CHECK(st == ST_OK && sctx.recv_st == ST_OK && sctx.reply_st == ST_OK,
              "ALPC sync roundtrip st=0x%lx srv_recv=0x%lx srv_reply=0x%lx",
              (unsigned long)st, (unsigned long)sctx.recv_st, (unsigned long)sctx.reply_st);
        CHECK(strcmp(sctx.got_body, "PING?") == 0 && memcmp(rep.body, "PONG!", 6) == 0,
              "ALPC sync payload PING? -> PONG!");
    }

    CloseHandle(hc);
    CloseHandle(hs);
    CloseHandle(hl);
}

/* =========================================================================
 * Bug #67: PssQuerySnapshot class 2 capture-flag check
 * ========================================================================= */
static void test_bug67_pss_query_aux(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *pCap_t)(HANDLE, DWORD, DWORD, HANDLE *);
    typedef DWORD (WINAPI *pQry_t)(HANDLE, DWORD, void *, DWORD);
    typedef DWORD (WINAPI *pFree_t)(HANDLE, HANDLE);

    pCap_t  pCap  = (pCap_t)(void *)GetProcAddress(k32, "PssCaptureSnapshot");
    pQry_t  pQry  = (pQry_t)(void *)GetProcAddress(k32, "PssQuerySnapshot");
    pFree_t pFree = (pFree_t)(void *)GetProcAddress(k32, "PssFreeSnapshot");
    CHECK(pCap && pQry && pFree, "PSS exports present");
    if (!pCap || !pQry || !pFree) return;

    HANDLE snap0 = NULL;
    CHECK(pCap(GetCurrentProcess(), 0 /* PSS_CAPTURE_NONE */, 0, &snap0) == ERROR_SUCCESS && snap0 != NULL,
          "PssCaptureSnapshot(PSS_CAPTURE_NONE)");
    if (snap0) {
        BYTE buf[64];
        memset(buf, 0, sizeof(buf));
        CHECK(pQry(snap0, 2, buf, 8) == ERROR_BAD_LENGTH,
              "PssQuerySnapshot(class 2, len=8) -> ERROR_BAD_LENGTH");
        CHECK(pQry(snap0, 2, buf, 4) == ERROR_NOT_FOUND,
              "PssQuerySnapshot(class 2, len=4, PSS_CAPTURE_NONE) -> ERROR_NOT_FOUND");
        CHECK(pQry(snap0, 3, buf, 4) == ERROR_NOT_FOUND,
              "PssQuerySnapshot(class 3, len=4, PSS_CAPTURE_NONE) -> ERROR_NOT_FOUND");
        CHECK(pQry(snap0, 4, buf, 4) == ERROR_NOT_FOUND,
              "PssQuerySnapshot(class 4, len=4, PSS_CAPTURE_NONE) -> ERROR_NOT_FOUND");
        CHECK(pFree(GetCurrentProcess(), snap0) == ERROR_SUCCESS, "PssFreeSnapshot(snap0)");
    }

    /* Captured snapshot: VA_SPACE/HANDLES/THREADS succeed, AUXILIARY_PAGES still ERROR_NOT_FOUND */
    HANDLE snap1 = NULL;
    DWORD flags = 0x00000004u /* HANDLES */ | 0x00000080u /* THREADS */ | 0x00000800u /* VA_SPACE */;
    CHECK(pCap(GetCurrentProcess(), flags, 0, &snap1) == ERROR_SUCCESS && snap1 != NULL,
          "PssCaptureSnapshot(HANDLES|THREADS|VA_SPACE)");
    if (snap1) {
        DWORD v4 = 0;
        DWORD v8[2] = { 0, 0 };
        CHECK(pQry(snap1, 2, &v4, 4) == ERROR_NOT_FOUND, "snap1 class 2 -> ERROR_NOT_FOUND");
        CHECK(pQry(snap1, 3, &v4, 4) == ERROR_SUCCESS && v4 > 0, "snap1 class 3 VA_SPACE succeeds");
        CHECK(pQry(snap1, 4, &v4, 4) == ERROR_SUCCESS && v4 > 0, "snap1 class 4 HANDLES succeeds");
        CHECK(pQry(snap1, 5, v8, 8) == ERROR_SUCCESS && v8[0] >= 1, "snap1 class 5 THREADS succeeds");
        CHECK(pFree(GetCurrentProcess(), snap1) == ERROR_SUCCESS, "PssFreeSnapshot(snap1)");
    }
}

/* =========================================================================
 * Bug #68: NtWow64QueryInformationProcess64 (i386) + PowerGetAdaptiveStandbyDiagnostics
 * ========================================================================= */
static void test_bug68_wow64_and_powrprof(void)
{
#ifndef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pQip64_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    pQip64_t pQip64 = (pQip64_t)(void *)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    CHECK(pQip64 != NULL, "i386 NtWow64QueryInformationProcess64 present");
    if (pQip64) {
        static const ULONG kUnimpl[11] = { 3, 4, 7, 20, 24, 26, 29, 31, 52, 75, 0xFFu };
        static const ULONG kLen[11]    = { 88, 32, 8, 4, 4, 8, 4, 4, 8, 4, 4 };
        BYTE qbuf[96];
        for (int i = 0; i < 11; i++) {
            ULONG rl = 0;
            CHECK(pQip64(GetCurrentProcess(), kUnimpl[i], qbuf, kLen[i], &rl) == ST_NOT_IMPLEMENTED && rl == 0,
                  "QIP64 unimpl cls=%lu -> 0xC0000002", (unsigned long)kUnimpl[i]);
            CHECK(pQip64(GetCurrentProcess(), kUnimpl[i], qbuf, 1, &rl) == ST_NOT_IMPLEMENTED,
                  "QIP64 short unimpl cls=%lu -> 0xC0000002", (unsigned long)kUnimpl[i]);
        }
        /* Class checked BEFORE handle */
        ULONG rl = 0;
        CHECK(pQip64(NULL, 29, qbuf, 4, &rl) == ST_NOT_IMPLEMENTED,
              "QIP64(NULL, 29) -> 0xC0000002 (class before handle)");

        /* Supported classes: 0, 27, 43, 60 still work end-to-end */
        BYTE pbi64[48];
        memset(pbi64, 0, sizeof(pbi64));
        CHECK(pQip64(GetCurrentProcess(), 0, pbi64, sizeof(pbi64), &rl) == ST_OK && rl == 48,
              "QIP64 cls=0 ProcessBasicInformation succeeds");
        CHECK(pQip64(GetCurrentProcess(), 0, pbi64, 4, &rl) == ST_INFO_LENGTH_MISMATCH,
              "QIP64 cls=0 short -> 0xC0000004");
        CHECK(pQip64(NULL, 0, pbi64, sizeof(pbi64), &rl) == ST_INVALID_HANDLE,
              "QIP64(NULL, 0) -> 0xC0000008");

        static const ULONG kStrCls[3] = { 27, 43, 60 };
        for (int i = 0; i < 3; i++) {
            ULONG need = 0;
            NTSTATUS_ st = pQip64(GetCurrentProcess(), kStrCls[i], NULL, 0, &need);
            CHECK(st == ST_INFO_LENGTH_MISMATCH && need >= 16,
                  "QIP64 cls=%lu size query st=0x%lx need=%lu",
                  (unsigned long)kStrCls[i], (unsigned long)st, (unsigned long)need);
            BYTE *sbuf = (BYTE *)calloc(1, need + 32);
            if (sbuf) {
                ULONG got = 0;
                st = pQip64(GetCurrentProcess(), kStrCls[i], sbuf, need + 32, &got);
                struct { USHORT Length, MaxLen; ULONG Pad; uint64_t Buffer; } us64;
                memcpy(&us64, sbuf, sizeof(us64));
                CHECK(st == ST_OK && us64.Length > 0 && us64.Buffer == (uint64_t)(uintptr_t)(sbuf + 16),
                      "QIP64 cls=%lu string query succeeds", (unsigned long)kStrCls[i]);
                free(sbuf);
            }
        }
    }
#endif

    HMODULE pwr = LoadLibraryA("powrprof.dll");
    CHECK(pwr != NULL, "LoadLibraryA(powrprof.dll)");
    if (pwr) {
        typedef DWORD (WINAPI *pStandby_t)(DWORD, void *, DWORD *);
        pStandby_t pStandby = (pStandby_t)(void *)GetProcAddress(pwr, "PowerGetAdaptiveStandbyDiagnostics");
        CHECK(pStandby != NULL, "PowerGetAdaptiveStandbyDiagnostics export");
        if (pStandby) {
#ifdef __i386__
            int pop = -1;
            DWORD r = call4_pop_i386((void *)pStandby, 0, 0, 0, 0, &pop);
            CHECK(r == ERROR_INVALID_PARAMETER && pop == 12,
                  "i386 PowerGetAdaptiveStandbyDiagnostics r=%lu pop=%d (want 87/@12)", (unsigned long)r, pop);
#endif
            CHECK(pStandby(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "StandbyDiag(NULL) -> 87");
            DWORD sz = 0;
            CHECK(pStandby(0, NULL, &sz) == ERROR_NOT_SUPPORTED && sz != 0, "StandbyDiag(NULL, &sz) -> 50");
            BYTE diag[32];
            memset(diag, 0, sizeof(diag));
            sz = sizeof(diag);
            CHECK(pStandby(0, diag, &sz) == ERROR_NOT_SUPPORTED && diag[0] == 0,
                  "StandbyDiag(diag, &sz) -> 50 without mutating diag");
        }
        FreeLibrary(pwr);
    }
}

int main(void)
{
    test_bug64_wdscore();
    test_bug65_alpc_cl_and_tp();
    test_bug66_alpc_validation();
    test_bug67_pss_query_aux();
    test_bug68_wow64_and_powrprof();

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F15_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F15_1440 OK (%d checks)\n", g_pass);
    return 0;
}
