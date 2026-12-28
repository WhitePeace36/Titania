/*
 * Regression tests for P2 Unimplemented Stubs Wave 3 (S12 P2 #36-#37, #39, #42-#43, #46-#47):
 *   1. ntdll_alpc_ext + ntdll_trace_ext (#37): ALPC completion list ring buffer, message zone info,
 *      AlpcGetOutstandingCompletionListMessageCount / AlpcGetMessageFromCompletionList /
 *      AlpcGetCompletionListMessageAttributes / AlpcFreeCompletionListMessage,
 *      TpCallbackSendAlpcMessageOnCompletion, TpTimerOutstandingCallbackCount
 *   2. rpcrt4_ext (#39): NdrpVarVtOfTypeDesc, NdrpGetProcFormatString, NdrMesProcEncodeDecode3,
 *      I_RpcGetDefaultSD, I_RpcSetSystemHandle / I_RpcGetSystemHandle / Free
 *   3. dcomp (#42): CreateEffectDescription, CompileEffectDescription, SerializeEffectDescription,
 *      DeserializeEffectDescription
 *   4. d3drm (#43): Texture::InitFromResource2, MeshBuilder::GenerateNormals*, Frame::LookAt,
 *      Viewport::Transform/InverseTransform, ID3DRM::Tick, Viewport::Pick, Viewport::Clear/Render
 *   5. gdi_ddi_local_ext (#46): EngCopyBits, EngBitBlt, EngStretchBlt, EngAlphaBlend,
 *      EngTransparentBlt, EngGradientFill, EngLineTo
 *   6. dwmapi_ext (#47): DwmpDxGetWindowSharedSurface, DwmpDxUpdateWindowRedirectionBltSurface
 *   7. ntdll_syscalls_ext (#36): NtGetNlsSectionPtr types 12 & 14 real normalization headers/tables
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oaidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <math.h>
#include <setjmp.h>

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_veh_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK p2w3_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != 0xC000000Du) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define NEARF(a, b, eps) (fabsf((a) - (b)) <= (eps))

typedef LONG NTSTATUS_;
#define ST_OK 0

/* ============================================================================
 * 1. ALPC Completion List, Message Zone, TpCallbackSendAlpc, TpTimerOutstanding (#37)
 * ============================================================================ */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} US_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CID_;

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    CID_ ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} PORT_MSG_;

typedef struct {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PORT_ATTR_;

typedef struct {
    void *Buffer;
    ULONG Size;
    ULONG ConcurrencyCount;
    ULONG AttributeFlags;
} ALPC_CL_INFO_;

typedef struct {
    void *Buffer;
    ULONG Size;
} ALPC_ZONE_INFO_;

typedef struct {
    ULONG AllocatedAttributes;
    ULONG ValidAttributes;
} ALPC_MSG_ATTR_;

typedef struct {
    ULONG64 StartMagic;
    ULONG TotalSize;
    ULONG ListOffset;
    ULONG ListSize;
    ULONG BitmapOffset;
    ULONG BitmapSize;
    ULONG DataOffset;
    ULONG DataSize;
    ULONG AttributeFlags;
    ULONG AttributeSize;
} ALPC_CL_HDR_;

typedef NTSTATUS_ (WINAPI *pNtAlpcCreatePort_t)(HANDLE *, OA_ *, ALPC_PORT_ATTR_ *);
typedef NTSTATUS_ (WINAPI *pNtAlpcConnectPort_t)(HANDLE *, US_ *, OA_ *, ALPC_PORT_ATTR_ *, DWORD, void *, PORT_MSG_ *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtAlpcAcceptConnectPort_t)(HANDLE *, HANDLE, DWORD, OA_ *, ALPC_PORT_ATTR_ *, void *, PORT_MSG_ *, void *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pNtAlpcSendWaitReceivePort_t)(HANDLE, DWORD, PORT_MSG_ *, void *, PORT_MSG_ *, SIZE_T *, void *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtAlpcSetInformation_t)(HANDLE, ULONG, void *, ULONG);
typedef ULONG     (WINAPI *pAlpcGetOutstanding_t)(void *);
typedef void *    (WINAPI *pAlpcGetMsg_t)(void *, void **);
typedef void *    (WINAPI *pAlpcGetMsgAttrs_t)(void *, void *);
typedef void      (WINAPI *pAlpcFreeMsg_t)(void *, void *);
typedef ULONG     (WINAPI *pAlpcGetLast_t)(void *, ULONG *, ULONG *);
typedef NTSTATUS_ (WINAPI *pTpSendAlpc_t)(void *, HANDLE, ULONG, void *);
typedef ULONG     (WINAPI *pTpTimerOut_t)(void *);

typedef struct {
    pNtAlpcConnectPort_t pConnect;
    WCHAR name[64];
    HANDLE cli_port;
    NTSTATUS_ st;
} alpc_cli_ctx;

static DWORD WINAPI alpc_client_thread(void *arg)
{
    alpc_cli_ctx *c = (alpc_cli_ctx *)arg;
    US_ us = { (USHORT)(wcslen(c->name) * 2), (USHORT)((wcslen(c->name) + 1) * 2), c->name };
    ALPC_PORT_ATTR_ pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    c->st = c->pConnect(&c->cli_port, &us, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
    return 0;
}

static VOID CALLBACK dummy_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
}

static void test_alpc_and_tp(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtAlpcCreatePort_t pCreate = (pNtAlpcCreatePort_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcConnectPort_t pConnect = (pNtAlpcConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pNtAlpcAcceptConnectPort_t pAccept = (pNtAlpcAcceptConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pNtAlpcSendWaitReceivePort_t pSWR = (pNtAlpcSendWaitReceivePort_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    pNtAlpcSetInformation_t pSetInfo = (pNtAlpcSetInformation_t)(void *)GetProcAddress(nt, "NtAlpcSetInformation");
    pAlpcGetOutstanding_t pGetOut = (pAlpcGetOutstanding_t)(void *)GetProcAddress(nt, "AlpcGetOutstandingCompletionListMessageCount");
    pAlpcGetMsg_t pGetMsg = (pAlpcGetMsg_t)(void *)GetProcAddress(nt, "AlpcGetMessageFromCompletionList");
    pAlpcGetMsgAttrs_t pGetAttrs = (pAlpcGetMsgAttrs_t)(void *)GetProcAddress(nt, "AlpcGetCompletionListMessageAttributes");
    pAlpcFreeMsg_t pFreeMsg = (pAlpcFreeMsg_t)(void *)GetProcAddress(nt, "AlpcFreeCompletionListMessage");
    pAlpcGetLast_t pGetLast = (pAlpcGetLast_t)(void *)GetProcAddress(nt, "AlpcGetCompletionListLastMessageInformation");
    pTpSendAlpc_t pTpSend = (pTpSendAlpc_t)(void *)GetProcAddress(nt, "TpCallbackSendAlpcMessageOnCompletion");
    pTpTimerOut_t pTpTimerOut = (pTpTimerOut_t)(void *)GetProcAddress(nt, "TpTimerOutstandingCallbackCount");

    CHECK(pCreate && pConnect && pAccept && pSWR && pSetInfo && pGetOut && pGetMsg && pGetAttrs && pFreeMsg && pGetLast && pTpSend && pTpTimerOut,
          "resolve ALPC/TP exports");
    if (!pCreate || !pConnect || !pAccept || !pSWR || !pSetInfo || !pGetOut || !pGetMsg || !pGetAttrs || !pFreeMsg || !pTpSend || !pTpTimerOut)
        return;

    WCHAR pname[64];
    swprintf(pname, 64, L"\\RPC Control\\tt_p2w3_%lu", (unsigned long)GetCurrentProcessId());
    US_ us = { (USHORT)(wcslen(pname) * 2), (USHORT)((wcslen(pname) + 1) * 2), pname };
    OA_ oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    ALPC_PORT_ATTR_ pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = 512;

    HANDLE listen_port = NULL;
    CHECK(pCreate(&listen_port, &oa, &pa) == ST_OK && listen_port != NULL, "NtAlpcCreatePort");
    if (!listen_port) return;

    /* ALPC_PORT_MESSAGE_ZONE_INFO (class 5) */
    BYTE zone_buf[1024];
    memset(zone_buf, 0, sizeof(zone_buf));
    ALPC_ZONE_INFO_ zi = { zone_buf, sizeof(zone_buf) };
    CHECK(pSetInfo(listen_port, 5, &zi, sizeof(zi)) == ST_OK, "ALPC_PORT_MESSAGE_ZONE_INFO valid");
    CHECK(pSetInfo(listen_port, 5, &zi, 2) != ST_OK, "ALPC_PORT_MESSAGE_ZONE_INFO bad len rejected");

    /* Connect a client so messages flow to listen_port */
    alpc_cli_ctx cctx;
    memset(&cctx, 0, sizeof(cctx));
    cctx.pConnect = pConnect;
    wcscpy(cctx.name, pname);
    HANDLE hthr = CreateThread(NULL, 0, alpc_client_thread, &cctx, 0, NULL);
    CHECK(hthr != NULL, "CreateThread alpc client");

    struct { PORT_MSG_ hdr; BYTE data[128]; } req;
    memset(&req, 0, sizeof(req));
    SIZE_T rsz = sizeof(req);
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    NTSTATUS_ st = pSWR(listen_port, 0, NULL, NULL, &req.hdr, &rsz, NULL, &to);
    CHECK(st == ST_OK, "receive connection request st=0x%lx", (unsigned long)st);

    HANDLE srv_comm = NULL;
    st = pAccept(&srv_comm, listen_port, 0, NULL, &pa, (void *)(ULONG_PTR)0x42, &req.hdr, NULL, TRUE);
    CHECK(st == ST_OK && srv_comm != NULL, "NtAlpcAcceptConnectPort st=0x%lx", (unsigned long)st);
    if (hthr) { WaitForSingleObject(hthr, 3000); CloseHandle(hthr); }
    CHECK(cctx.st == ST_OK && cctx.cli_port != NULL, "client connected st=0x%lx", (unsigned long)cctx.st);

    /* Register completion list on listen_port via NtAlpcSetInformation(class 6) */
    BYTE cl_buf[4096];
    memset(cl_buf, 0, sizeof(cl_buf));
    ALPC_CL_INFO_ cli = { cl_buf, sizeof(cl_buf), 2, 0x10000000u };
    st = pSetInfo(listen_port, 6, &cli, sizeof(cli));
    CHECK(st == ST_OK, "ALPC_PORT_REGISTER_COMPLETION_LIST st=0x%lx", (unsigned long)st);
    CHECK(pSetInfo(listen_port, 6, &cli, sizeof(cli)) != ST_OK, "duplicate ALPC_PORT_REGISTER_COMPLETION_LIST fails");

    ALPC_CL_HDR_ *hdr = (ALPC_CL_HDR_ *)cl_buf;
    CHECK(hdr->TotalSize == sizeof(cl_buf) && hdr->DataOffset >= 64 && hdr->DataSize > 0,
          "ALPC_COMPLETION_LIST_HEADER populated (TotalSize=%lu DataOff=%lu DataSz=%lu)",
          (unsigned long)hdr->TotalSize, (unsigned long)hdr->DataOffset, (unsigned long)hdr->DataSize);
    CHECK(pGetOut(cl_buf) == 0, "outstanding count initially 0");

    /* Send message #1 via NtAlpcSendWaitReceivePort */
    struct { PORT_MSG_ hdr; char payload[32]; } m1, m2;
    memset(&m1, 0, sizeof(m1));
    strcpy(m1.payload, "HELLO_CL_1");
    m1.hdr.u1.s1.DataLength = 11;
    m1.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 11);
    st = pSWR(cctx.cli_port, 0, &m1.hdr, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == ST_OK, "send msg #1 st=0x%lx", (unsigned long)st);

    /* Send message #2 via TpCallbackSendAlpcMessageOnCompletion */
    memset(&m2, 0, sizeof(m2));
    strcpy(m2.payload, "HELLO_TP_2");
    m2.hdr.u1.s1.DataLength = 11;
    m2.hdr.u1.s1.TotalLength = (USHORT)(sizeof(PORT_MSG_) + 11);
    st = pTpSend(NULL, cctx.cli_port, 0, &m2.hdr);
    CHECK(st == ST_OK, "TpCallbackSendAlpcMessageOnCompletion valid st=0x%lx", (unsigned long)st);
    CHECK(pTpSend(NULL, NULL, 0, &m2.hdr) != ST_OK, "TpCallbackSendAlpcMessageOnCompletion NULL port fails");
    CHECK(pTpSend(NULL, cctx.cli_port, 0, NULL) != ST_OK, "TpCallbackSendAlpcMessageOnCompletion NULL msg fails");

    /* Verify completion list received both messages */
    ULONG out_cnt = pGetOut(cl_buf);
    CHECK(out_cnt == 2, "AlpcGetOutstandingCompletionListMessageCount=%lu (want 2)", (unsigned long)out_cnt);

    void *attrs1 = NULL, *attrs2 = NULL;
    PORT_MSG_ *gm1 = (PORT_MSG_ *)pGetMsg(cl_buf, &attrs1);
    CHECK(gm1 != NULL && (BYTE *)gm1 >= cl_buf && (BYTE *)gm1 < cl_buf + sizeof(cl_buf), "get msg #1 in cl_buf");
    if (gm1) {
        CHECK(gm1->u1.s1.DataLength == 11 && memcmp((BYTE *)gm1 + sizeof(PORT_MSG_), "HELLO_CL_1", 11) == 0,
              "msg #1 payload matches");
        CHECK(attrs1 != NULL && pGetAttrs(cl_buf, gm1) == attrs1, "msg #1 attributes pointer matches");
    }
    ULONG lm = 0, lc = 0;
    ULONG gl = pGetLast(cl_buf, &lm, &lc);
    CHECK(gl == lm && lm != 0 && lc >= 1,
          "AlpcGetCompletionListLastMessageInformation gl=%lu lm=%lu lc=%lu",
          (unsigned long)gl, (unsigned long)lm, (unsigned long)lc);

    PORT_MSG_ *gm2 = (PORT_MSG_ *)pGetMsg(cl_buf, &attrs2);
    CHECK(gm2 != NULL && gm2 != gm1, "get msg #2 distinct from msg #1");
    if (gm2) {
        CHECK(gm2->u1.s1.DataLength == 11 && memcmp((BYTE *)gm2 + sizeof(PORT_MSG_), "HELLO_TP_2", 11) == 0,
              "msg #2 payload matches");
        CHECK(attrs2 != NULL && pGetAttrs(cl_buf, gm2) == attrs2, "msg #2 attributes pointer matches");
    }
    CHECK(pGetMsg(cl_buf, NULL) == NULL, "empty completion list returns NULL");

    if (gm1) pFreeMsg(cl_buf, gm1);
    CHECK(pGetOut(cl_buf) == 1, "outstanding count after freeing msg #1 = %lu (want 1)", (unsigned long)pGetOut(cl_buf));
    if (gm2) pFreeMsg(cl_buf, gm2);
    CHECK(pGetOut(cl_buf) == 0, "outstanding count after freeing msg #2 = %lu (want 0)", (unsigned long)pGetOut(cl_buf));

    CHECK(pSetInfo(listen_port, 7, NULL, 0) == ST_OK, "ALPC_PORT_UNREGISTER_COMPLETION_LIST");
    CHECK(pGetOut(cl_buf) == 0, "unregistered cl_buf outstanding count 0");

    /* Review regression (#4): AlpcRegisterCompletionList + AlpcUnregisterCompletionList on real port */
    typedef NTSTATUS_ (WINAPI *pAlpcRegCL_t)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pAlpcUnregCL_t)(HANDLE);
    pAlpcRegCL_t pRegCL = (pAlpcRegCL_t)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pAlpcUnregCL_t pUnregCL = (pAlpcUnregCL_t)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    if (pRegCL && pUnregCL) {
        memset(cl_buf, 0, sizeof(cl_buf));
        CHECK(pRegCL(listen_port, cl_buf, sizeof(cl_buf), 1, 0) == ST_OK, "AlpcRegisterCompletionList real port");
        CHECK(pSWR(cctx.cli_port, 0, &m1.hdr, NULL, NULL, NULL, NULL, NULL) == ST_OK, "send via AlpcRegisterCompletionList");
        CHECK(pGetOut(cl_buf) == 1, "AlpcRegisterCompletionList real port received msg");
        void *gm3 = pGetMsg(cl_buf, NULL);
        CHECK(gm3 != NULL, "AlpcGetMessageFromCompletionList real port");
        if (gm3) pFreeMsg(cl_buf, gm3);
        CHECK(pUnregCL(listen_port) == ST_OK, "AlpcUnregisterCompletionList real port");
        CHECK(pGetOut(cl_buf) == 0, "AlpcUnregisterCompletionList real port count 0");
    }

    if (cctx.cli_port) CloseHandle(cctx.cli_port);
    if (srv_comm) CloseHandle(srv_comm);
    CloseHandle(listen_port);

    /* TpTimerOutstandingCallbackCount(NULL) raises STATUS_INVALID_PARAMETER (0xC000000D) on Win11 26100 */
    {
        g_veh_tid = GetCurrentThreadId();
        g_veh_code = 0;
        PVOID vh = AddVectoredExceptionHandler(1, p2w3_veh);
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            (void)pTpTimerOut(NULL);
            g_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        CHECK(g_veh_code == 0xC000000Du,
              "TpTimerOutstandingCallbackCount(NULL) raises 0xC000000D (got 0x%08lx)", (unsigned long)g_veh_code);
    }
    PTP_TIMER tmr = CreateThreadpoolTimer(dummy_timer_cb, NULL, NULL);
    CHECK(tmr != NULL, "CreateThreadpoolTimer");
    if (tmr) {
        CHECK(pTpTimerOut(tmr) == 0, "unset timer outstanding == 0");
        FILETIME ft;
        LARGE_INTEGER due;
        due.QuadPart = -600000000LL; /* 60s in future */
        ft.dwLowDateTime = due.LowPart;
        ft.dwHighDateTime = (DWORD)due.HighPart;
        SetThreadpoolTimer(tmr, &ft, 0, 0);
        CHECK(pTpTimerOut(tmr) == 0, "armed future timer outstanding == 0 (Win11 S149-OPEN-2, got %lu)", (unsigned long)pTpTimerOut(tmr));
        SetThreadpoolTimer(tmr, NULL, 0, 0);
        WaitForThreadpoolTimerCallbacks(tmr, TRUE);
        CHECK(pTpTimerOut(tmr) == 0, "disarmed timer outstanding == 0 (got %lu)", (unsigned long)pTpTimerOut(tmr));
        CloseThreadpoolTimer(tmr);
    }
}

/* ============================================================================
 * 2. rpcrt4_ext (#39)
 * ============================================================================ */
typedef HRESULT (WINAPI *pNdrpVarVt_t)(void *, void *, WORD *);
typedef HRESULT (WINAPI *pNdrpGetCookie_t)(void **);
typedef HRESULT (WINAPI *pNdrpRelCookie_t)(void *);
typedef HRESULT (WINAPI *pNdrpGetProcFmt_t)(void *, void *, void *, USHORT, void *, USHORT *);
typedef HRESULT (WINAPI *pNdrpGetTypeFmt_t)(void *, void **, USHORT *);
typedef HRESULT (WINAPI *pNdrpRelTypeFmt_t)(void *);
typedef LONG    (WINAPI *pI_RpcGetDefaultSD_t)(void **);
typedef void    (WINAPI *pI_RpcFree_t)(void *);
typedef LONG    (WINAPI *pI_RpcSetSysH_t)(void *, BYTE, ULONG, void *, ULONG *);
typedef LONG    (WINAPI *pI_RpcGetSysH_t)(BYTE *, BYTE, ULONG, ULONG, void *);
typedef void    (WINAPI *pI_RpcFreeSysH_t)(BYTE, void *);
typedef LONG    (WINAPI *pI_RpcFreeSysHCol_t)(void *, ULONG);
typedef LONG    (WINAPI *pMesEncDyn_t)(char **, ULONG *, void **);
typedef LONG    (WINAPI *pMesDecBuf_t)(char *, ULONG, void **);
typedef LONG    (WINAPI *pMesHandleFree_t)(void *);
typedef LONG_PTR (__cdecl *pNdrMesProc3_cdecl_t)(void *, const void *, ULONG, ...);
typedef LONG_PTR (WINAPI  *pNdrMesProc3_x64_t)(void *, const void *, ULONG, ...);

typedef struct {
    void *RpcInterfaceInformation;
    void *pfnAllocate;
    void *pfnFree;
    void *IMPLICIT_HANDLE_INFO;
    void *apfnNdrRundownRoutines;
    void *aGenericBindingRoutinePairs;
    void *apfnExprEval;
    void *aXmitQuintuple;
    const unsigned char *pFormatTypes;
    int fCheckBounds;
    ULONG Version;
    void *pMallocFreeStruct;
    LONG MIDLVersion;
    void *CommFaultOffsets;
    void *aUserMarshalQuadruple;
    void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    void *CsRoutineTables;
    void *ProxyServerInfo;
    void *pExprInfo;
} TEST_STUB_DESC_;

typedef struct {
    GUID SyntaxGUID;
    struct { USHORT MajorVersion; USHORT MinorVersion; } SyntaxVersion;
} TEST_SYNTAX_ID_;

typedef struct {
    const TEST_STUB_DESC_ *pStubDesc;
    const unsigned char *ProcFormatString;
    const unsigned short *FormatStringOffset;
    const TEST_SYNTAX_ID_ *pTransferSyntax;
    ULONG_PTR nCount;
    const void *pSyntaxInfo;
} TEST_PROXY_INFO_;

#ifdef _WIN64
static jmp_buf g_w3_jb;
static volatile int g_w3_jb_active = 0;
static volatile DWORD g_w3_exc = 0;
static LONG CALLBACK w3_mes3_veh(EXCEPTION_POINTERS *ep)
{
    if (g_w3_jb_active && ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == 0x6C2u) {
        g_w3_exc = ep->ExceptionRecord->ExceptionCode;
        g_w3_jb_active = 0;
        longjmp(g_w3_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void *WINAPI test_rpc_alloc(size_t sz) { return HeapAlloc(GetProcessHeap(), 0, sz); }
static void  WINAPI test_rpc_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

static void test_rpcrt4_ext(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    pNdrpVarVt_t pVarVt = (pNdrpVarVt_t)(void *)GetProcAddress(rpc, "NdrpVarVtOfTypeDesc");
    pNdrpGetCookie_t pGetCookie = (pNdrpGetCookie_t)(void *)GetProcAddress(rpc, "NdrpGetTypeGenCookie");
    pNdrpRelCookie_t pRelCookie = (pNdrpRelCookie_t)(void *)GetProcAddress(rpc, "NdrpReleaseTypeGenCookie");
    pNdrpGetProcFmt_t pGetProcFmt = (pNdrpGetProcFmt_t)(void *)GetProcAddress(rpc, "NdrpGetProcFormatString");
    pNdrpGetTypeFmt_t pGetTypeFmt = (pNdrpGetTypeFmt_t)(void *)GetProcAddress(rpc, "NdrpGetTypeFormatString");
    pNdrpRelTypeFmt_t pRelTypeFmt = (pNdrpRelTypeFmt_t)(void *)GetProcAddress(rpc, "NdrpReleaseTypeFormatString");
    pI_RpcGetDefaultSD_t pGetDefSD = (pI_RpcGetDefaultSD_t)(void *)GetProcAddress(rpc, "I_RpcGetDefaultSD");
    pI_RpcFree_t pRpcFree = (pI_RpcFree_t)(void *)GetProcAddress(rpc, "I_RpcFree");
    pI_RpcSetSysH_t pSetSH = (pI_RpcSetSysH_t)(void *)GetProcAddress(rpc, "I_RpcSetSystemHandle");
    pI_RpcGetSysH_t pGetSH = (pI_RpcGetSysH_t)(void *)GetProcAddress(rpc, "I_RpcGetSystemHandle");
    pI_RpcFreeSysH_t pFreeSH = (pI_RpcFreeSysH_t)(void *)GetProcAddress(rpc, "I_RpcFreeSystemHandle");
    pI_RpcFreeSysHCol_t pFreeSHC = (pI_RpcFreeSysHCol_t)(void *)GetProcAddress(rpc, "I_RpcFreeSystemHandleCollection");
    pMesEncDyn_t pMesEnc = (pMesEncDyn_t)(void *)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    pMesDecBuf_t pMesDec = (pMesDecBuf_t)(void *)GetProcAddress(rpc, "MesDecodeBufferHandleCreate");
    pMesHandleFree_t pMesFree = (pMesHandleFree_t)(void *)GetProcAddress(rpc, "MesHandleFree");
    void *pProc3Raw = (void *)GetProcAddress(rpc, "NdrMesProcEncodeDecode3");

#ifdef _WIN64
    CHECK(pVarVt && pGetCookie && pRelCookie && pGetProcFmt && pGetDefSD && pRpcFree && pSetSH && pGetSH && pProc3Raw,
          "resolve rpcrt4 exports");
    if (!pVarVt || !pGetCookie || !pRelCookie || !pGetProcFmt || !pGetDefSD || !pRpcFree || !pSetSH || !pGetSH || !pProc3Raw)
        return;
#else
    /* Win11 26100 SysWOW64 (Wave F13 #56): NdrMesProcEncodeDecode3 is x64-only */
    CHECK(pVarVt && pGetCookie && pRelCookie && pGetProcFmt && pGetDefSD && pRpcFree && pSetSH && pGetSH && pProc3Raw == NULL,
          "resolve rpcrt4 exports (i386: NdrMesProcEncodeDecode3 must be NULL)");
    if (!pVarVt || !pGetCookie || !pRelCookie || !pGetProcFmt || !pGetDefSD || !pRpcFree || !pSetSH || !pGetSH)
        return;
#endif

    /* 2a. NdrpVarVtOfTypeDesc */
    WORD vt = 0;
    TYPEDESC td_i4; memset(&td_i4, 0, sizeof(td_i4)); td_i4.vt = VT_I4;
    CHECK(pVarVt(NULL, &td_i4, &vt) == S_OK && vt == VT_I4, "NdrpVarVtOfTypeDesc VT_I4 -> %u", vt);

    TYPEDESC td_ptr; memset(&td_ptr, 0, sizeof(td_ptr)); td_ptr.vt = VT_PTR; td_ptr.lptdesc = &td_i4;
    CHECK(pVarVt(NULL, &td_ptr, &vt) == S_OK && vt == (VT_BYREF | VT_I4), "NdrpVarVtOfTypeDesc VT_PTR->VT_I4 -> 0x%x", vt);

    TYPEDESC td_bstr; memset(&td_bstr, 0, sizeof(td_bstr)); td_bstr.vt = VT_BSTR;
    TYPEDESC td_sa; memset(&td_sa, 0, sizeof(td_sa)); td_sa.vt = VT_SAFEARRAY; td_sa.lptdesc = &td_bstr;
    CHECK(pVarVt(NULL, &td_sa, &vt) == S_OK && vt == (VT_ARRAY | VT_BSTR), "NdrpVarVtOfTypeDesc VT_SAFEARRAY->VT_BSTR -> 0x%x", vt);

    ARRAYDESC ad; memset(&ad, 0, sizeof(ad)); ad.tdescElem.vt = VT_UI2; ad.cDims = 1; ad.rgbounds[0].cElements = 4;
    TYPEDESC td_ca; memset(&td_ca, 0, sizeof(td_ca)); td_ca.vt = VT_CARRAY; td_ca.lpadesc = &ad;
    CHECK(pVarVt(NULL, &td_ca, &vt) == S_OK && vt == (VT_ARRAY | VT_UI2), "NdrpVarVtOfTypeDesc VT_CARRAY->VT_UI2 -> 0x%x", vt);
    CHECK(FAILED(pVarVt(NULL, NULL, &vt)), "NdrpVarVtOfTypeDesc NULL td fails");
    CHECK(FAILED(pVarVt(NULL, &td_i4, NULL)), "NdrpVarVtOfTypeDesc NULL vt fails");

    /* 2b. NdrpGetProcFormatString */
    void *cookie = NULL;
    CHECK(pGetCookie(&cookie) == S_OK && cookie != NULL, "NdrpGetTypeGenCookie");
    if (cookie) {
        ELEMDESC params[2];
        memset(params, 0, sizeof(params));
        params[0].tdesc.vt = VT_I4;
        params[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        params[1].tdesc.vt = VT_R8;
        params[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.lprgelemdescParam = params;
        fd.cParams = 2;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        BYTE pfmt[128];
        memset(pfmt, 0, sizeof(pfmt));
        USHORT plen = 0;
        HRESULT hr = pGetProcFmt(cookie, NULL, &fd, 3, pfmt, &plen);
        CHECK(hr == S_OK && plen >= 20, "NdrpGetProcFormatString hr=0x%lx len=%u", (unsigned long)hr, plen);
        CHECK(FAILED(pGetProcFmt(NULL, NULL, &fd, 3, pfmt, &plen)), "NdrpGetProcFormatString NULL cookie fails");
        if (pGetTypeFmt && pRelTypeFmt) {
            void *tfmt = NULL; USHORT tlen = 0;
            CHECK(pGetTypeFmt(cookie, &tfmt, &tlen) == S_OK && tfmt != NULL, "NdrpGetTypeFormatString");
            pRelTypeFmt(tfmt);
        }
        pRelCookie(cookie);
    }

    /* 2c. NdrMesProcEncodeDecode3 (x64-only on Win11 26100) */
#ifdef _WIN64
    if (pMesEnc && pMesDec && pMesFree && pProc3Raw) {
        /* Raw type format byte FC_LONG (0x08), FC_END (0x5B) in proc format table */
        static const unsigned char type_fmt[] = { 0x08 /* FC_LONG */, 0x5B /* FC_END */ };
        static const unsigned short proc_offs[] = { 0 };
        static const TEST_SYNTAX_ID_ ndr20 = {
            { 0x8a885d04u, 0x1cebu, 0x11c9u, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } },
            { 2, 0 }
        };
        TEST_STUB_DESC_ sdesc;
        memset(&sdesc, 0, sizeof(sdesc));
        sdesc.pfnAllocate = (void *)test_rpc_alloc;
        sdesc.pfnFree = (void *)test_rpc_free;
        sdesc.pFormatTypes = type_fmt;
        sdesc.Version = 0x50002;
        TEST_PROXY_INFO_ pinfo = { &sdesc, type_fmt, proc_offs, &ndr20, 0, NULL };
        TEST_PROXY_INFO_ pinfo_nosyn = { &sdesc, type_fmt, proc_offs, NULL, 0, NULL };

        char *enc_buf = NULL;
        ULONG enc_len = 0;
        void *hEnc = NULL;
        CHECK(pMesEnc(&enc_buf, &enc_len, &hEnc) == 0 && hEnc != NULL, "MesEncodeDynBufferHandleCreate");
        if (hEnc) {
            DWORD val_in = 0x12345678u;
            /* Win11 26100 (Wave F13 #56): NULL pTransferSyntax raises RPC_S_UNSUPPORTED_TRANS_SYN (0x6C2) */
            PVOID veh = AddVectoredExceptionHandler(1, w3_mes3_veh);
            g_w3_exc = 0;
            g_w3_jb_active = 1;
            if (setjmp(g_w3_jb) == 0) {
                ((pNdrMesProc3_x64_t)pProc3Raw)(hEnc, &pinfo_nosyn, 0, NULL, &val_in);
                g_w3_jb_active = 0;
            }
            if (veh) RemoveVectoredExceptionHandler(veh);
            CHECK(g_w3_exc == 0x6C2u, "NdrMesProcEncodeDecode3 NULL pTransferSyntax raised 0x%lx", (unsigned long)g_w3_exc);

            ((pNdrMesProc3_x64_t)pProc3Raw)(hEnc, &pinfo, 0, NULL, &val_in);
            CHECK(enc_buf != NULL && enc_len >= 4, "NdrMesProcEncodeDecode3 encoded %lu bytes", (unsigned long)enc_len);
            pMesFree(hEnc);
            if (enc_buf && enc_len >= 4) {
                void *hDec = NULL;
                CHECK(pMesDec(enc_buf, enc_len, &hDec) == 0 && hDec != NULL, "MesDecodeBufferHandleCreate");
                if (hDec) {
                    DWORD val_out = 0;
                    ((pNdrMesProc3_x64_t)pProc3Raw)(hDec, &pinfo, 0, NULL, &val_out);
                    CHECK(val_out == 0x12345678u, "NdrMesProcEncodeDecode3 decoded 0x%lx (want 0x12345678)", (unsigned long)val_out);
                    /* Review regression (#5): proc_num = 0xFFFFFFFFu must not wrap and crash */
                    CHECK(((pNdrMesProc3_x64_t)pProc3Raw)(hDec, &pinfo, 0xFFFFFFFFu, NULL, &val_out) == 0, "NdrMesProcEncodeDecode3 proc_num=0xFFFFFFFF safe");
                    pMesFree(hDec);
                }
                test_rpc_free(enc_buf);
            }
        }
    }
#endif

    /* 2d. I_RpcGetDefaultSD */
    void *sd = NULL;
    CHECK(pGetDefSD(NULL) != 0, "I_RpcGetDefaultSD(NULL) fails");
    CHECK(pGetDefSD(&sd) == 0 && sd != NULL, "I_RpcGetDefaultSD succeeds");
    if (sd) {
        CHECK(IsValidSecurityDescriptor(sd) == TRUE, "I_RpcGetDefaultSD valid SD");
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        CHECK(GetSecurityDescriptorControl(sd, &ctrl, &rev) && (ctrl & SE_SELF_RELATIVE), "I_RpcGetDefaultSD self-relative");
        BOOL dacl_present = FALSE, dacl_def = FALSE;
        PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_def) && dacl_present && dacl != NULL,
              "I_RpcGetDefaultSD has DACL");
        PSID owner = NULL; BOOL owner_def = FALSE;
        CHECK(GetSecurityDescriptorOwner(sd, &owner, &owner_def) && owner != NULL, "I_RpcGetDefaultSD has owner");
        pRpcFree(sd);
    }

    /* 2e. I_RpcSetSystemHandle / I_RpcGetSystemHandle */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA");
    if (ev) {
        void *call_obj = (void *)(ULONG_PTR)0xCAFE1440u;
        ULONG idx = 0;
        CHECK(pSetSH(NULL, 5, 0, call_obj, &idx) != 0, "I_RpcSetSystemHandle NULL handle fails");
        CHECK(pSetSH(ev, 5, 0, call_obj, &idx) == 0 && idx != 0, "I_RpcSetSystemHandle succeeds idx=%lu", (unsigned long)idx);
        HANDLE ev_out = NULL;
        CHECK(pGetSH((BYTE *)&ev_out, 9, 0, idx, call_obj) != 0, "I_RpcGetSystemHandle wrong type fails");
        CHECK(pGetSH((BYTE *)&ev_out, 5, 0, idx, call_obj) == 0 && ev_out != NULL && ev_out != ev,
              "I_RpcGetSystemHandle returns duplicated handle");
        if (ev_out) {
            SetEvent(ev);
            CHECK(WaitForSingleObject(ev_out, 0) == WAIT_OBJECT_0, "duplicated system handle refers to same event");
            if (pFreeSH) pFreeSH(5, ev_out); else CloseHandle(ev_out);
        }
        if (pFreeSHC) {
            CHECK(pFreeSHC(call_obj, 0) == 0, "I_RpcFreeSystemHandleCollection");
            ev_out = NULL;
            CHECK(pGetSH((BYTE *)&ev_out, 5, 0, idx, call_obj) != 0, "lookup after FreeCollection fails");
        }
        CloseHandle(ev);
    }
}

/* ============================================================================
 * 3. dcomp EffectDescription (#42)
 * ============================================================================ */
typedef struct ID3DBlob_v_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *  (WINAPI *GetBufferPointer)(void *);
    SIZE_T  (WINAPI *GetBufferSize)(void *);
} ID3DBlob_v_;
typedef struct { ID3DBlob_v_ *lpVtbl; } ID3DBlob_;

typedef HRESULT (WINAPI *pEffectFn_t)(void *, void **);

static void test_dcomp_effect(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibraryA(dcomp.dll)");
    if (!dc) return;

    pEffectFn_t pCreate = (pEffectFn_t)(void *)GetProcAddress(dc, "CreateEffectDescription");
    pEffectFn_t pCompile = (pEffectFn_t)(void *)GetProcAddress(dc, "CompileEffectDescription");
    pEffectFn_t pSer = (pEffectFn_t)(void *)GetProcAddress(dc, "SerializeEffectDescription");
    pEffectFn_t pDeser = (pEffectFn_t)(void *)GetProcAddress(dc, "DeserializeEffectDescription");
    CHECK(pCreate && pCompile && pSer && pDeser, "resolve dcomp *EffectDescription");
    if (!pCreate || !pCompile || !pSer || !pDeser) return;

    CHECK(pCreate(NULL, NULL) == E_POINTER, "CreateEffectDescription NULL ppOut -> E_POINTER");

    const char *hlsl = "float4 main(float4 pos : SV_POSITION) : SV_TARGET { return float4(1, 0, 0, 1); }";
    ID3DBlob_ *eff = NULL;
    HRESULT hr = pCreate((void *)hlsl, (void **)&eff);
    CHECK(hr == S_OK && eff != NULL, "CreateEffectDescription hr=0x%lx", (unsigned long)hr);
    if (!eff) return;

    ID3DBlob_ *compiled = NULL;
    hr = pCompile(eff, (void **)&compiled);
    CHECK(hr == S_OK && compiled != NULL, "CompileEffectDescription hr=0x%lx", (unsigned long)hr);
    if (compiled) {
        SIZE_T csz = compiled->lpVtbl->GetBufferSize(compiled);
        const char *cp = (const char *)compiled->lpVtbl->GetBufferPointer(compiled);
        CHECK(csz >= 32 && cp != NULL && memcmp(cp, "DXBC", 4) == 0,
              "compiled DXBC blob size=%Iu magic=%.4s", csz, cp ? cp : "");

        ID3DBlob_ *ser = NULL;
        hr = pSer(compiled, (void **)&ser);
        CHECK(hr == S_OK && ser != NULL, "SerializeEffectDescription hr=0x%lx", (unsigned long)hr);
        if (ser) {
            SIZE_T ssz = ser->lpVtbl->GetBufferSize(ser);
            const BYTE *sp = (const BYTE *)ser->lpVtbl->GetBufferPointer(ser);
            CHECK(ssz >= 24 + csz && sp != NULL, "serialized size=%Iu", ssz);

            ID3DBlob_ *restored = NULL;
            hr = pDeser(ser, (void **)&restored);
            CHECK(hr == S_OK && restored != NULL, "DeserializeEffectDescription hr=0x%lx", (unsigned long)hr);
            if (restored) {
                SIZE_T rsz = restored->lpVtbl->GetBufferSize(restored);
                const void *rp = restored->lpVtbl->GetBufferPointer(restored);
                CHECK(rsz == csz && rp != NULL && memcmp(rp, cp, csz) == 0,
                      "deserialized DXBC matches original (%Iu vs %Iu)", rsz, csz);
                restored->lpVtbl->Release(restored);
            }
            ser->lpVtbl->Release(ser);
        }
        compiled->lpVtbl->Release(compiled);
    }

    /* Invalid HLSL fails CompileEffectDescription */
    ID3DBlob_ *bad_eff = NULL;
    CHECK(pCreate((void *)"not valid hlsl {{{ !!!", (void **)&bad_eff) == S_OK && bad_eff != NULL, "create invalid-hlsl effect");
    if (bad_eff) {
        void *bad_out = NULL;
        CHECK(FAILED(pCompile(bad_eff, &bad_out)) && bad_out == NULL, "CompileEffectDescription invalid HLSL fails");
        bad_eff->lpVtbl->Release(bad_eff);
    }
    void *dummy = NULL;
    CHECK(FAILED(pDeser(NULL, &dummy)), "DeserializeEffectDescription(NULL) fails");

    eff->lpVtbl->Release(eff);

    /* 3b. S144-OPEN-2: DCompositionCreateDevice2/3(NULL, IID_IUnknown) -> E_NOINTERFACE */
    typedef HRESULT (WINAPI *pDCompCreate2_t)(void *, const GUID *, void **);
    pDCompCreate2_t pCD2 = (pDCompCreate2_t)(void *)GetProcAddress(dc, "DCompositionCreateDevice2");
    pDCompCreate2_t pCD3 = (pDCompCreate2_t)(void *)GetProcAddress(dc, "DCompositionCreateDevice3");
    CHECK(pCD2 != NULL && pCD3 != NULL, "resolve DCompositionCreateDevice2/3");
    if (pCD2 && pCD3) {
        static const GUID kIUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        static const GUID kDesktop = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
        static const GUID kDev1 = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3 } };
        void *p = (void *)(ULONG_PTR)1;
        CHECK(pCD2(NULL, &kIUnknown, &p) == E_NOINTERFACE && p == NULL,
              "DCompositionCreateDevice2(NULL, IID_IUnknown) -> E_NOINTERFACE");
        p = (void *)(ULONG_PTR)1;
        CHECK(pCD3(NULL, &kIUnknown, &p) == E_NOINTERFACE && p == NULL,
              "DCompositionCreateDevice3(NULL, IID_IUnknown) -> E_NOINTERFACE");
        ID3DBlob_ *desk = NULL;
        CHECK(pCD2(NULL, &kDesktop, (void **)&desk) == S_OK && desk != NULL,
              "DCompositionCreateDevice2(NULL, Desktop) -> S_OK");
        if (desk) desk->lpVtbl->Release(desk);
        ID3DBlob_ *d1 = NULL;
        CHECK(pCD2(NULL, &kDev1, (void **)&d1) == S_OK && d1 != NULL,
              "DCompositionCreateDevice2(NULL, Device) -> S_OK");
        if (d1) d1->lpVtbl->Release(d1);
    }
}

/* ============================================================================
 * 4. d3drm (#43)
 * ============================================================================ */
typedef float D3DVALUE_;
typedef DWORD D3DCOLOR_;
typedef struct { D3DVALUE_ x, y, z; } D3DVEC_;
typedef struct { D3DVALUE_ x, y, z, w; } D3DVEC4_;
typedef struct {
    int width, height, aspectx, aspecty, depth, rgb, bytes_per_line;
    void *buffer1, *buffer2;
    DWORD red_mask, green_mask, blue_mask, alpha_mask;
    int palette_size;
    void *palette;
} D3DRMIMG_;

#define VT_CALL(obj, idx, ret, ...) (((ret (WINAPI *)(__VA_ARGS__))((*(void ***)(obj))[idx]))(obj))

static void test_d3drm_math_and_render(void)
{
    HMODULE drm = LoadLibraryA("d3drm.dll");
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(drm != NULL && dd != NULL, "LoadLibrary d3drm & ddraw");
    if (!drm || !dd) return;

    typedef HRESULT (WINAPI *pD3DRMCreate_t)(void **);
    typedef HRESULT (WINAPI *pDDCreate_t)(GUID *, void **, void *);
    pD3DRMCreate_t pCreate = (pD3DRMCreate_t)(void *)GetProcAddress(drm, "Direct3DRMCreate");
    pDDCreate_t pDDCreate = (pDDCreate_t)(void *)GetProcAddress(dd, "DirectDrawCreate");
    CHECK(pCreate && pDDCreate, "resolve Direct3DRMCreate & DirectDrawCreate");
    if (!pCreate || !pDDCreate) return;

    void *rm = NULL;
    CHECK(pCreate(&rm) == 0 && rm != NULL, "Direct3DRMCreate");
    if (!rm) return;
    void **rmvt = *(void ***)rm;

    /* Create scene frame, camera frame, target frame, moving frame */
    typedef HRESULT (WINAPI *pCreateFrame_t)(void *, void *, void **);
    pCreateFrame_t fnCreateFrame = (pCreateFrame_t)rmvt[4];
    void *scene = NULL, *cam = NULL, *target = NULL, *mover = NULL;
    CHECK(fnCreateFrame(rm, NULL, &scene) == 0 && scene != NULL, "CreateFrame scene");
    CHECK(fnCreateFrame(rm, scene, &cam) == 0 && cam != NULL, "CreateFrame cam");
    CHECK(fnCreateFrame(rm, scene, &target) == 0 && target != NULL, "CreateFrame target");
    CHECK(fnCreateFrame(rm, scene, &mover) == 0 && mover != NULL, "CreateFrame mover");
    if (!scene || !cam || !target || !mover) return;

    void **fvt = *(void ***)cam;
    typedef HRESULT (WINAPI *pSetPos_t)(void *, void *, D3DVALUE_, D3DVALUE_, D3DVALUE_);
    typedef HRESULT (WINAPI *pGetPos_t)(void *, void *, D3DVEC_ *);
    typedef HRESULT (WINAPI *pGetOri_t)(void *, void *, D3DVEC_ *, D3DVEC_ *);
    typedef HRESULT (WINAPI *pLookAt_t)(void *, void *, void *, DWORD);
    typedef HRESULT (WINAPI *pSetVel_t)(void *, void *, D3DVALUE_, D3DVALUE_, D3DVALUE_, BOOL);
    typedef HRESULT (WINAPI *pSetRot_t)(void *, void *, D3DVALUE_, D3DVALUE_, D3DVALUE_, D3DVALUE_);
    typedef HRESULT (WINAPI *pAddVis_t)(void *, void *);
    typedef HRESULT (WINAPI *pSetBg_t)(void *, D3DCOLOR_);

    pSetPos_t fnSetPos = (pSetPos_t)fvt[61];
    pGetPos_t fnGetPos = (pGetPos_t)fvt[24];
    pGetOri_t fnGetOri = (pGetOri_t)fvt[31];
    pLookAt_t fnLookAt = (pLookAt_t)fvt[36];
    pSetVel_t fnSetVel = (pSetVel_t)fvt[66];
    pSetRot_t fnSetRot = (pSetRot_t)fvt[62];
    pAddVis_t fnAddVis = (pAddVis_t)fvt[18];
    pSetBg_t  fnSetBg  = (pSetBg_t)fvt[48]; /* SetSceneBackground */

    /* 4a. Frame::LookAt */
    fnSetPos(mover, scene, 0.0f, 0.0f, 0.0f);
    fnSetPos(target, scene, 10.0f, 0.0f, 0.0f);
    CHECK(fnLookAt(mover, target, scene, 0) == 0, "Frame::LookAt");
    D3DVEC_ dir = {0}, up = {0};
    fnGetOri(mover, scene, &dir, &up);
    CHECK(NEARF(dir.x, 1.0f, 1e-3f) && NEARF(dir.y, 0.0f, 1e-3f) && NEARF(dir.z, 0.0f, 1e-3f),
          "Frame::LookAt dir=(%.3f,%.3f,%.3f) want (1,0,0)", dir.x, dir.y, dir.z);

    /* 4b. ID3DRM::Tick velocity + rotation integration */
    fnSetPos(mover, scene, 0.0f, 0.0f, 0.0f);
    fnSetVel(mover, scene, 3.0f, -2.0f, 0.0f, FALSE);
    fnSetRot(mover, scene, 0.0f, 0.0f, 1.0f, 1.5707963f); /* +90 deg around Z */
    typedef HRESULT (WINAPI *pTick_t)(void *, D3DVALUE_);
    CHECK(((pTick_t)rmvt[34])(rm, 1.0f) == 0, "IDirect3DRM::Tick(1.0)");
    D3DVEC_ pos = {0};
    fnGetPos(mover, scene, &pos);
    fnGetOri(mover, scene, &dir, &up);
    CHECK(NEARF(pos.x, 3.0f, 1e-2f) && NEARF(pos.y, -2.0f, 1e-2f),
          "Tick integrated velocity pos=(%.2f,%.2f,%.2f)", pos.x, pos.y, pos.z);
    /* Rotating (1,0,0) by 90 deg around Z gives (0,1,0) or (0,-1,0) */
    CHECK(fabsf(dir.x) < 0.05f && fabsf(fabsf(dir.y) - 1.0f) < 0.05f,
          "Tick integrated rotation dir=(%.3f,%.3f,%.3f)", dir.x, dir.y, dir.z);

    /* 4c. MeshBuilder::GenerateNormals */
    typedef HRESULT (WINAPI *pCreateMB_t)(void *, void **);
    void *mb = NULL;
    CHECK(((pCreateMB_t)rmvt[6])(rm, &mb) == 0 && mb != NULL, "CreateMeshBuilder");
    if (mb) {
        void **mbvt = *(void ***)mb;
        /* IDirect3DRMMeshBuilder2: 17 GenerateNormals, 23 AddFaces, 26 SetColor, 38 GetVertices */
        D3DVEC_ verts[3] = { { -2.0f, -2.0f, 0.0f }, { 0.0f, 2.0f, 0.0f }, { 2.0f, -2.0f, 0.0f } };
        DWORD fdata[5] = { 3, 0, 1, 2, 0 };
        typedef HRESULT (WINAPI *pAddFaces_t)(void *, DWORD, D3DVEC_ *, DWORD, D3DVEC_ *, DWORD *, void **);
        typedef HRESULT (WINAPI *pGenNorm_t)(void *);
        typedef HRESULT (WINAPI *pGetVerts_t)(void *, DWORD *, D3DVEC_ *, DWORD *, D3DVEC_ *, DWORD *, DWORD *);
        typedef HRESULT (WINAPI *pSetColor_t)(void *, D3DCOLOR_);
        CHECK(((pAddFaces_t)mbvt[23])(mb, 3, verts, 0, NULL, fdata, NULL) == 0, "AddFaces");
        CHECK(((pSetColor_t)mbvt[26])(mb, 0xFFFF0000u) == 0, "SetColor red");
        CHECK(((pGenNorm_t)mbvt[17])(mb) == 0, "GenerateNormals");
        DWORD vc = 0, nc = 0, fdsz = 0;
        CHECK(((pGetVerts_t)mbvt[38])(mb, &vc, NULL, &nc, NULL, &fdsz, NULL) == 0 && nc >= 1,
              "GenerateNormals produced %lu normals", (unsigned long)nc);
        if (nc >= 1) {
            D3DVEC_ nbuf[4]; memset(nbuf, 0, sizeof(nbuf));
            DWORD nc2 = nc > 4 ? 4 : nc;
            ((pGetVerts_t)mbvt[38])(mb, &vc, NULL, &nc2, nbuf, &fdsz, NULL);
            CHECK(NEARF(nbuf[0].x, 0.0f, 1e-3f) && NEARF(nbuf[0].y, 0.0f, 1e-3f) && NEARF(fabsf(nbuf[0].z), 1.0f, 1e-3f),
                  "generated normal=(%.3f,%.3f,%.3f) want (0,0,+/-1)", nbuf[0].x, nbuf[0].y, nbuf[0].z);
        }
        /* Attach triangle mesh at origin to scene */
        fnAddVis(scene, mb);
    }

    /* 4d. DirectDraw surface + D3DRMDevice + Viewport Transform/InverseTransform/Pick/Clear/Render */
    void *pdd = NULL;
    CHECK(pDDCreate(NULL, &pdd, NULL) == 0 && pdd != NULL, "DirectDrawCreate");
    if (pdd) {
        void **ddvt = *(void ***)pdd;
        typedef HRESULT (WINAPI *pSetCoop_t)(void *, HWND, DWORD);
        ((pSetCoop_t)ddvt[20])(pdd, NULL, 8 /* DDSCL_NORMAL */);

        /* DDSURFACEDESC (108B on i386, 120B on x64) */
        struct {
            DWORD dwSize, dwFlags, dwHeight, dwWidth;
            LONG  lPitch;
            DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
            void *lpSurface;
            DWORD ck[8];
            DWORD pfSize, pfFlags, pfFourCC, pfBpp, pfR, pfG, pfB, pfA;
            DWORD caps;
        } sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.dwFlags = 1u | 2u | 4u | 0x1000u; /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
        sd.dwWidth = 64;
        sd.dwHeight = 64;
        sd.pfSize = 32;
        sd.pfFlags = 0x40u; /* DDPF_RGB */
        sd.pfBpp = 32;
        sd.pfR = 0x00FF0000u; sd.pfG = 0x0000FF00u; sd.pfB = 0x000000FFu;
        sd.caps = 0x00000040u | 0x00002000u; /* OFFSCREENPLAIN | 3DDEVICE */

        void *surf = NULL;
        typedef HRESULT (WINAPI *pCreateSurf_t)(void *, void *, void **, void *);
        CHECK(((pCreateSurf_t)ddvt[6])(pdd, &sd, &surf, NULL) == 0 && surf != NULL, "CreateSurface 64x64 32bpp");
        if (surf) {
            void *dev = NULL;
            typedef HRESULT (WINAPI *pCreateDevSurf_t)(void *, GUID *, void *, void *, void **);
            CHECK(((pCreateDevSurf_t)rmvt[15])(rm, NULL, pdd, surf, &dev) == 0 && dev != NULL, "CreateDeviceFromSurface");
            if (dev) {
                /* Camera at (0, 0, -10) looking along +Z */
                fnSetPos(cam, scene, 0.0f, 0.0f, -10.0f);
                fnSetBg(scene, 0xFF0000FFu); /* Blue background */

                void *vp = NULL;
                typedef HRESULT (WINAPI *pCreateVp_t)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
                CHECK(((pCreateVp_t)rmvt[20])(rm, dev, cam, 0, 0, 64, 64, &vp) == 0 && vp != NULL, "CreateViewport");
                if (vp) {
                    void **vpvt = *(void ***)vp;
                    /* IDirect3DRMViewport: 12 Clear, 13 Render, 14 SetFront, 15 SetBack, 16 SetField,
                     * 20 Transform, 21 InverseTransform, 28 Pick */
                    typedef HRESULT (WINAPI *pClear_t)(void *);
                    typedef HRESULT (WINAPI *pRender_t)(void *, void *);
                    typedef HRESULT (WINAPI *pSetF_t)(void *, D3DVALUE_);
                    typedef HRESULT (WINAPI *pXform_t)(void *, D3DVEC4_ *, D3DVEC_ *);
                    typedef HRESULT (WINAPI *pInvXform_t)(void *, D3DVEC_ *, D3DVEC4_ *);
                    typedef HRESULT (WINAPI *pPick_t)(void *, LONG, LONG, void **);

                    ((pSetF_t)vpvt[14])(vp, 1.0f);
                    ((pSetF_t)vpvt[15])(vp, 100.0f);
                    ((pSetF_t)vpvt[16])(vp, 0.5f);

                    /* Transform & InverseTransform */
                    D3DVEC_ p0 = { 0.0f, 0.0f, 0.0f }, p1 = { 2.0f, 1.0f, 0.0f }, p_back = {0};
                    D3DVEC4_ s0 = {0}, s1 = {0};
                    CHECK(((pXform_t)vpvt[20])(vp, &s0, &p0) == 0 && s0.w > 0.0f, "Viewport::Transform center");
                    CHECK(NEARF(s0.x / s0.w, 32.0f, 1e-2f) && NEARF(s0.y / s0.w, 32.0f, 1e-2f),
                          "Transform(0,0,0) -> (%.2f, %.2f) want (32, 32)", s0.x / s0.w, s0.y / s0.w);
                    CHECK(((pXform_t)vpvt[20])(vp, &s1, &p1) == 0 && s1.w > 0.0f &&
                          (s1.x / s1.w) > 32.0f && (s1.y / s1.w) < 32.0f,
                          "Transform(2,1,0) -> (%.2f, %.2f) right+up of center", s1.x / s1.w, s1.y / s1.w);
                    CHECK(((pInvXform_t)vpvt[21])(vp, &p_back, &s1) == 0 &&
                          NEARF(p_back.x, 2.0f, 1e-2f) && NEARF(p_back.y, 1.0f, 1e-2f) && NEARF(p_back.z, 0.0f, 1e-2f),
                          "InverseTransform recovered (%.3f, %.3f, %.3f)", p_back.x, p_back.y, p_back.z);

                    /* Pick: hit center triangle, miss corner */
                    void *picked_hit = NULL, *picked_miss = NULL;
                    CHECK(((pPick_t)vpvt[28])(vp, 32, 32, &picked_hit) == 0 && picked_hit != NULL, "Viewport::Pick center");
                    if (picked_hit) {
                        DWORD cnt = ((DWORD (WINAPI *)(void *))((*(void ***)picked_hit)[3]))(picked_hit);
                        CHECK(cnt >= 1, "Pick(32,32) hit count=%lu (want >=1)", (unsigned long)cnt);
                        ((ULONG (WINAPI *)(void *))((*(void ***)picked_hit)[2]))(picked_hit);
                    }
                    CHECK(((pPick_t)vpvt[28])(vp, 1, 1, &picked_miss) == 0 && picked_miss != NULL, "Viewport::Pick corner");
                    if (picked_miss) {
                        DWORD cnt = ((DWORD (WINAPI *)(void *))((*(void ***)picked_miss)[3]))(picked_miss);
                        CHECK(cnt == 0, "Pick(1,1) miss count=%lu (want 0)", (unsigned long)cnt);
                        ((ULONG (WINAPI *)(void *))((*(void ***)picked_miss)[2]))(picked_miss);
                    }

                    /* Clear + Render into target DirectDraw surface */
                    CHECK(((pClear_t)vpvt[12])(vp) == 0, "Viewport::Clear");
                    CHECK(((pRender_t)vpvt[13])(vp, scene) == 0, "Viewport::Render");
                    DWORD tris = ((DWORD (WINAPI *)(void *))((*(void ***)dev)[28]))(dev); /* GetTrianglesDrawn */
                    CHECK(tris >= 1, "GetTrianglesDrawn=%lu (want >=1)", (unsigned long)tris);

                    /* Lock DirectDraw surface and verify corner=blue, center=red */
                    void **svt = *(void ***)surf;
                    memset(&sd, 0, sizeof(sd));
                    sd.dwSize = sizeof(sd);
                    typedef HRESULT (WINAPI *pLock_t)(void *, RECT *, void *, DWORD, HANDLE);
                    typedef HRESULT (WINAPI *pUnlock_t)(void *, void *);
                    if (((pLock_t)svt[25])(surf, NULL, &sd, 1 /* DDLOCK_WAIT */, NULL) == 0 && sd.lpSurface) {
                        DWORD *px0 = (DWORD *)((BYTE *)sd.lpSurface + 1 * sd.lPitch) + 1;
                        DWORD *pxc = (DWORD *)((BYTE *)sd.lpSurface + 32 * sd.lPitch) + 32;
                        CHECK((*px0 & 0x00FFFFFFu) == 0x000000FFu, "Clear corner pixel=0x%08lx want blue", (unsigned long)*px0);
                        CHECK(((*pxc >> 16) & 0xFFu) >= 0xC0u && (*pxc & 0xFFu) < 0x20u,
                              "Render center pixel=0x%08lx want red", (unsigned long)*pxc);
                        ((pUnlock_t)svt[32])(surf, NULL);
                    } else {
                        CHECK(0, "IDirectDrawSurface::Lock failed");
                    }
                    /* Review regression (#2): Viewport2::Clear(D3DRMCLEAR_ZBUFFER=2) preserves color target */
                    static const GUID IID_VP2_ = { 0x4a1b1be6, 0xbfed, 0x11d1, { 0x83, 0x9a, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0 } };
                    void *vp2 = NULL;
                    if (((HRESULT (WINAPI *)(void *, REFIID, void **))vpvt[0])(vp, &IID_VP2_, &vp2) == 0 && vp2) {
                        void **vp2vt = *(void ***)vp2;
                        typedef HRESULT (WINAPI *pClear2_t)(void *, DWORD);
                        CHECK(((pClear2_t)vp2vt[12])(vp2, 2 /* D3DRMCLEAR_ZBUFFER */) == 0, "Viewport2::Clear(ZBUFFER)");
                        memset(&sd, 0, sizeof(sd)); sd.dwSize = sizeof(sd);
                        if (((pLock_t)svt[25])(surf, NULL, &sd, 1, NULL) == 0 && sd.lpSurface) {
                            DWORD *pxc = (DWORD *)((BYTE *)sd.lpSurface + 32 * sd.lPitch) + 32;
                            CHECK(((*pxc >> 16) & 0xFFu) >= 0xC0u && (*pxc & 0xFFu) < 0x20u,
                                  "Clear(ZBUFFER) preserved red center pixel=0x%08lx", (unsigned long)*pxc);
                            ((pUnlock_t)svt[32])(surf, NULL);
                        }
                        ((ULONG (WINAPI *)(void *))vp2vt[2])(vp2);
                    }
                    ((ULONG (WINAPI *)(void *))vpvt[2])(vp);
                }
                ((ULONG (WINAPI *)(void *))((*(void ***)dev)[2]))(dev);
            }
            ((ULONG (WINAPI *)(void *))((*(void ***)surf)[2]))(surf);
        }
        ((ULONG (WINAPI *)(void *))ddvt[2])(pdd);
    }

    /* 4e. Texture::InitFromResource2 via UpdateResourceA on temp copy of self exe */
    char self_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_exe[MAX_PATH];
    if (GetModuleFileNameA(NULL, self_path, MAX_PATH) && GetTempPathA(MAX_PATH, tmp_dir)) {
        snprintf(tmp_exe, sizeof(tmp_exe), "%stt_d3drm_res_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        if (CopyFileA(self_path, tmp_exe, FALSE)) {
            /* Minimal 4x4 24bpp BMP (14 + 40 + 4*12 = 102 bytes) */
            BYTE bmp[102];
            memset(bmp, 0, sizeof(bmp));
            bmp[0] = 'B'; bmp[1] = 'M';
            *(DWORD *)(bmp + 2) = sizeof(bmp);
            *(DWORD *)(bmp + 10) = 54;
            *(DWORD *)(bmp + 14) = 40;
            *(LONG *)(bmp + 18) = 4;
            *(LONG *)(bmp + 22) = 4;
            *(WORD *)(bmp + 26) = 1;
            *(WORD *)(bmp + 28) = 24;
            for (int i = 54; i < 102; i += 3) { bmp[i] = 0x10; bmp[i+1] = 0x80; bmp[i+2] = 0xF0; }

            HANDLE hupd = BeginUpdateResourceA(tmp_exe, FALSE);
            BOOL upd_ok = hupd && UpdateResourceA(hupd, RT_RCDATA, "D3DRMTEX1", 0, bmp, sizeof(bmp)) && EndUpdateResourceA(hupd, FALSE);
            if (upd_ok) {
                HMODULE hmod = LoadLibraryExA(tmp_exe, NULL, LOAD_LIBRARY_AS_DATAFILE);
                CHECK(hmod != NULL, "LoadLibraryExA temp resource module");
                if (hmod) {
                    static const GUID IID_ID3DRM2_ = { 0x4516ecc8, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
                    static const GUID CLSID_Tex_   = { 0x4516ec78, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
                    static const GUID IID_Tex2_    = { 0x120f30c0, 0x1629, 0x11d0, { 0x94, 0x1c, 0x00, 0x80, 0xc8, 0x0c, 0xfa, 0x7b } };
                    void *rm2 = NULL;
                    if (((HRESULT (WINAPI *)(void *, REFIID, void **))rmvt[0])(rm, &IID_ID3DRM2_, &rm2) == 0 && rm2) {
                        void **rm2vt = *(void ***)rm2;
                        void *tex = NULL;
                        typedef HRESULT (WINAPI *pCreateObj_t)(void *, REFIID, void *, REFIID, void **);
                        if (((pCreateObj_t)rm2vt[3])(rm2, &CLSID_Tex_, NULL, &IID_Tex2_, &tex) == 0 && tex) {
                            void **tvt = *(void ***)tex;
                            /* IDirect3DRMTexture2: 24 GetImage, 31 InitFromResource2 */
                            typedef HRESULT (WINAPI *pInitRes2_t)(void *, HANDLE, const char *, const char *);
                            typedef D3DRMIMG_ *(WINAPI *pGetImg_t)(void *);
                            CHECK(((pInitRes2_t)tvt[31])(tex, (HANDLE)hmod, "MISSING_RES", RT_RCDATA) != 0,
                                  "InitFromResource2 missing resource fails");
                            HRESULT rhr = ((pInitRes2_t)tvt[31])(tex, (HANDLE)hmod, "D3DRMTEX1", RT_RCDATA);
                            D3DRMIMG_ *img = ((pGetImg_t)tvt[24])(tex);
                            CHECK(rhr == 0 && img != NULL && img->width == 4 && img->height == 4,
                                  "InitFromResource2 loaded 4x4 BMP hr=0x%lx img=%p", (unsigned long)rhr, (void *)img);
                            ((ULONG (WINAPI *)(void *))tvt[2])(tex);
                        }
                        ((ULONG (WINAPI *)(void *))rm2vt[2])(rm2);
                    }
                    FreeLibrary(hmod);
                }
            }
            DeleteFileA(tmp_exe);
        }
    }

    if (mb) ((ULONG (WINAPI *)(void *))((*(void ***)mb)[2]))(mb);
    ((ULONG (WINAPI *)(void *))fvt[2])(mover);
    ((ULONG (WINAPI *)(void *))fvt[2])(target);
    ((ULONG (WINAPI *)(void *))fvt[2])(cam);
    ((ULONG (WINAPI *)(void *))fvt[2])(scene);
    ((ULONG (WINAPI *)(void *))rmvt[2])(rm);
}

/* ============================================================================
 * 5. gdi_ddi_local_ext (#46)
 * ============================================================================ */
typedef struct {
    void *dhsurf; HANDLE hsurf; void *dhpdev; void *hdev;
    LONG cx, cy; ULONG cjBits; void *pvBits; void *pvScan0;
    LONG lDelta; ULONG iUniq; ULONG iBitmapFormat; USHORT iType; USHORT fjBitmap;
} SURFOBJ_;

typedef struct {
    ULONG iUniq; RECT rclBounds; BYTE iDComplexity, iFComplexity, iMode, fjOptions;
} CLIPOBJ_;

typedef struct { ULONG iSolidColor; void *pvRbrush; ULONG flColorType; } BRUSHOBJ_;

static void test_gdi_ddi(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    typedef HANDLE (WINAPI *pCreateBmp_t)(SIZE, LONG, ULONG, DWORD, void *);
    typedef void * (WINAPI *pLockSurf_t)(HANDLE);
    typedef void   (WINAPI *pUnlockSurf_t)(void *);
    typedef BOOL   (WINAPI *pDelSurf_t)(HANDLE);
    typedef BOOL   (WINAPI *pCopyBits_t)(void *, void *, void *, void *, const RECT *, const POINT *);
    typedef BOOL   (WINAPI *pBitBlt_t)(void *, void *, void *, void *, void *, const RECT *, const POINT *, const POINT *, void *, const POINT *, DWORD);
    typedef BOOL   (WINAPI *pStretch_t)(void *, void *, void *, void *, void *, void *, const POINT *, const RECT *, const RECT *, const POINT *, ULONG);
    typedef BOOL   (WINAPI *pAlpha_t)(void *, void *, void *, void *, const RECT *, const RECT *, void *);
    typedef BOOL   (WINAPI *pTrans_t)(void *, void *, void *, void *, const RECT *, const RECT *, ULONG, ULONG);
    typedef BOOL   (WINAPI *pGrad_t)(void *, void *, void *, void *, ULONG, void *, ULONG, const RECT *, const POINT *, ULONG);
    typedef BOOL   (WINAPI *pLineTo_t)(void *, void *, void *, LONG, LONG, LONG, LONG, const RECT *, DWORD);

    pCreateBmp_t pCreateBmp = (pCreateBmp_t)(void *)GetProcAddress(gdi, "EngCreateBitmap");
    pLockSurf_t  pLockSurf  = (pLockSurf_t)(void *)GetProcAddress(gdi, "EngLockSurface");
    pUnlockSurf_t pUnlock   = (pUnlockSurf_t)(void *)GetProcAddress(gdi, "EngUnlockSurface");
    pDelSurf_t   pDelSurf   = (pDelSurf_t)(void *)GetProcAddress(gdi, "EngDeleteSurface");
    pCopyBits_t  pCopyBits  = (pCopyBits_t)(void *)GetProcAddress(gdi, "EngCopyBits");
    pBitBlt_t    pBitBlt    = (pBitBlt_t)(void *)GetProcAddress(gdi, "EngBitBlt");
    pStretch_t   pStretch   = (pStretch_t)(void *)GetProcAddress(gdi, "EngStretchBlt");
    pAlpha_t     pAlpha     = (pAlpha_t)(void *)GetProcAddress(gdi, "EngAlphaBlend");
    pTrans_t     pTrans     = (pTrans_t)(void *)GetProcAddress(gdi, "EngTransparentBlt");
    pGrad_t      pGrad      = (pGrad_t)(void *)GetProcAddress(gdi, "EngGradientFill");
    pLineTo_t    pLineTo    = (pLineTo_t)(void *)GetProcAddress(gdi, "EngLineTo");

    CHECK(pCreateBmp && pLockSurf && pCopyBits && pBitBlt && pStretch && pAlpha && pTrans && pGrad && pLineTo,
          "resolve Eng* DDI exports");
    if (!pCreateBmp || !pLockSurf || !pCopyBits || !pBitBlt || !pStretch || !pAlpha || !pTrans || !pGrad || !pLineTo)
        return;

    SIZE sz = { 16, 16 };
    HANDLE hs = pCreateBmp(sz, 0, 6 /* BMF_32BPP */, 1 /* BMF_TOPDOWN */, NULL);
    HANDLE hd = pCreateBmp(sz, 0, 6 /* BMF_32BPP */, 1 /* BMF_TOPDOWN */, NULL);
    SURFOBJ_ *ss = (SURFOBJ_ *)pLockSurf(hs);
    SURFOBJ_ *sd = (SURFOBJ_ *)pLockSurf(hd);
    CHECK(ss && sd && ss->pvScan0 && sd->pvScan0, "EngCreateBitmap + EngLockSurface");
    if (!ss || !sd) return;

    DWORD *spx = (DWORD *)ss->pvScan0;
    DWORD *dpx = (DWORD *)sd->pvScan0;

    /* EngCopyBits with CLIPOBJ */
    for (int i = 0; i < 16 * 16; i++) spx[i] = 0x11223344u;
    memset(dpx, 0, 16 * 16 * 4);
    RECT rd = { 2, 2, 10, 10 };
    POINT ps = { 0, 0 };
    CLIPOBJ_ clip = { 1, { 4, 4, 8, 8 }, 1 /* DC_RECT */, 0, 0, 0 };
    CHECK(pCopyBits(sd, ss, &clip, NULL, &rd, &ps) == TRUE, "EngCopyBits");
    CHECK(dpx[5 * 16 + 5] == 0x11223344u && dpx[2 * 16 + 2] == 0u,
          "EngCopyBits clipped pixels inside=0x%lx outside=0x%lx", (unsigned long)dpx[5*16+5], (unsigned long)dpx[2*16+2]);

    /* EngBitBlt PATCOPY + SRCINVERT */
    BRUSHOBJ_ bo = { 0x00FF8040u, NULL, 0 };
    RECT rfull = { 0, 0, 16, 16 };
    CHECK(pBitBlt(sd, NULL, NULL, NULL, NULL, &rfull, NULL, NULL, &bo, NULL, 0xF0F0u) == TRUE, "EngBitBlt PATCOPY");
    CHECK(dpx[0] == 0x00FF8040u && dpx[15 * 16 + 15] == 0x00FF8040u, "EngBitBlt PATCOPY filled 0x%lx", (unsigned long)dpx[0]);
    CHECK(pBitBlt(sd, ss, NULL, NULL, NULL, &rfull, &ps, NULL, NULL, NULL, 0x6666u) == TRUE, "EngBitBlt SRCINVERT");
    CHECK(dpx[0] == (0x00FF8040u ^ 0x11223344u), "EngBitBlt SRCINVERT XOR=0x%lx", (unsigned long)dpx[0]);

    /* EngStretchBlt 2x2 -> 4x4 */
    spx[0] = 0x00FF0000u; spx[1] = 0x0000FF00u;
    spx[16] = 0x000000FFu; spx[17] = 0x00FFFFFFu;
    memset(dpx, 0, 16 * 16 * 4);
    RECT rsrc2 = { 0, 0, 2, 2 }, rdst4 = { 0, 0, 4, 4 };
    CHECK(pStretch(sd, ss, NULL, NULL, NULL, NULL, NULL, &rdst4, &rsrc2, NULL, 3) == TRUE, "EngStretchBlt");
    CHECK(dpx[0] == 0x00FF0000u && dpx[3] == 0x0000FF00u && dpx[3 * 16 + 3] == 0x00FFFFFFu,
          "EngStretchBlt corners 0x%lx 0x%lx 0x%lx", (unsigned long)dpx[0], (unsigned long)dpx[3], (unsigned long)dpx[3*16+3]);

    /* EngAlphaBlend 50% red over blue */
    for (int i = 0; i < 16 * 16; i++) { spx[i] = 0x00FF0000u; dpx[i] = 0x000000FFu; }
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 128, 0 };
    CHECK(pAlpha(sd, ss, NULL, NULL, &rsrc2, &rsrc2, &bf) == TRUE, "EngAlphaBlend");
    BYTE rr = (BYTE)((dpx[0] >> 16) & 0xFFu), bb = (BYTE)(dpx[0] & 0xFFu);
    CHECK(rr >= 120 && rr <= 136 && bb >= 120 && bb <= 136, "EngAlphaBlend R=%u B=%u (want ~128)", rr, bb);

    /* EngTransparentBlt */
    spx[0] = 0x00FF00FFu; spx[1] = 0x0000AA00u;
    dpx[0] = 0x00123456u; dpx[1] = 0x00123456u;
    RECT r2x1 = { 0, 0, 2, 1 };
    CHECK(pTrans(sd, ss, NULL, NULL, &r2x1, &r2x1, 0x00FF00FFu, 0) == TRUE, "EngTransparentBlt");
    CHECK(dpx[0] == 0x00123456u && dpx[1] == 0x0000AA00u,
          "EngTransparentBlt kept=0x%lx copied=0x%lx", (unsigned long)dpx[0], (unsigned long)dpx[1]);

    /* EngGradientFill horizontal red -> blue */
    memset(dpx, 0, 16 * 16 * 4);
    TRIVERTEX tv[2] = { { 0, 0, 0xFF00, 0, 0, 0 }, { 16, 4, 0, 0, 0xFF00, 0 } };
    GRADIENT_RECT gr = { 0, 1 };
    RECT rext = { 0, 0, 16, 4 };
    CHECK(pGrad(sd, NULL, NULL, tv, 2, &gr, 1, &rext, NULL, GRADIENT_FILL_RECT_H) == TRUE, "EngGradientFill");
    CHECK(((dpx[0] >> 16) & 0xFFu) >= 0xF0u && (dpx[15] & 0xFFu) >= 0xE0u &&
          ((dpx[8] >> 16) & 0xFFu) >= 0x60u && (dpx[8] & 0xFFu) >= 0x60u,
          "EngGradientFill L=0x%08lx M=0x%08lx R=0x%08lx", (unsigned long)dpx[0], (unsigned long)dpx[8], (unsigned long)dpx[15]);

    /* EngLineTo */
    memset(dpx, 0, 16 * 16 * 4);
    bo.iSolidColor = 0x00ABCDEFu;
    CHECK(pLineTo(sd, NULL, &bo, 0, 0, 8, 8, &rfull, 0x0D0Du /* R2_COPYPEN */) == TRUE, "EngLineTo");
    CHECK(dpx[0] == 0x00ABCDEFu && dpx[4 * 16 + 4] == 0x00ABCDEFu && dpx[8 * 16 + 8] == 0u,
          "EngLineTo pixels (0,0)=0x%lx (4,4)=0x%lx (8,8)=0x%lx",
          (unsigned long)dpx[0], (unsigned long)dpx[4*16+4], (unsigned long)dpx[8*16+8]);

    CHECK(pCopyBits(NULL, ss, NULL, NULL, &rd, &ps) == FALSE, "EngCopyBits NULL dst fails");

    /* Review regressions (#7): flipped EngStretchBlt, EngLineTo huge coords, XLATEOBJ cross-bpp, invalid psoSrc */
    spx[0] = 0x00110000u; spx[1] = 0x00220000u;
    spx[16] = 0x00330000u; spx[17] = 0x00440000u;
    memset(dpx, 0, 16 * 16 * 4);
    RECT rflip = { 4, 4, 0, 0 }; /* flipped both X and Y */
    CHECK(pStretch(sd, ss, NULL, NULL, NULL, NULL, NULL, &rflip, &rsrc2, NULL, 3) == TRUE, "EngStretchBlt flipped");
    CHECK(dpx[0] == 0x00440000u && dpx[3] == 0x00330000u && dpx[3 * 16 + 0] == 0x00220000u && dpx[3 * 16 + 3] == 0x00110000u,
          "EngStretchBlt flipped corners 0x%lx 0x%lx 0x%lx 0x%lx",
          (unsigned long)dpx[0], (unsigned long)dpx[3], (unsigned long)dpx[3*16+0], (unsigned long)dpx[3*16+3]);

    memset(dpx, 0, 16 * 16 * 4);
    bo.iSolidColor = 0x0055AAFFu;
    CHECK(pLineTo(sd, NULL, &bo, INT_MIN, 2, INT_MAX, 2, &rfull, 0x0D0Du) == TRUE, "EngLineTo huge coords clipped fast");
    CHECK(dpx[2 * 16 + 0] == 0x0055AAFFu && dpx[2 * 16 + 15] == 0x0055AAFFu, "EngLineTo huge coords drew clipped span");

    /* XLATEOBJ 8bpp -> 32bpp must preserve translated 32bpp color without re-converting */
    HANDLE hs8 = pCreateBmp(sz, 0, 3 /* BMF_8BPP */, 1 /* BMF_TOPDOWN */, NULL);
    SURFOBJ_ *ss8 = (SURFOBJ_ *)pLockSurf(hs8);
    if (ss8 && ss8->pvScan0) {
        ((BYTE *)ss8->pvScan0)[0] = 1;
        ULONG pal[4] = { 0, 0x00CAFE42u, 0, 0 };
        struct { ULONG iUniq, flXlate; USHORT iSrcType, iDstType; ULONG cEntries; ULONG *pulXlate; } xlo = { 1, 0, 0, 0, 4, pal };
        RECT r1 = { 0, 0, 1, 1 };
        dpx[0] = 0;
        CHECK(pCopyBits(sd, ss8, NULL, &xlo, &r1, &ps) == TRUE && dpx[0] == 0x00CAFE42u,
              "EngCopyBits 8bpp->32bpp XLATEOBJ=0x%08lx want 0x00CAFE42", (unsigned long)dpx[0]);
        pUnlock(ss8);
    }
    if (hs8) pDelSurf(hs8);

    /* Non-null invalid psoSrc in EngBitBlt must return FALSE */
    SURFOBJ_ bad_src;
    memset(&bad_src, 0, sizeof(bad_src));
    CHECK(pBitBlt(sd, &bad_src, NULL, NULL, NULL, &rfull, &ps, NULL, NULL, NULL, 0xCCCCu) == FALSE,
          "EngBitBlt invalid non-null psoSrc returns FALSE");

    pUnlock(ss); pUnlock(sd);
    pDelSurf(hs); pDelSurf(hd);
}

/* ============================================================================
 * 6. dwmapi_ext (#47)
 * ============================================================================ */
static void test_dwmapi_shared_surface(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "LoadLibraryA(dwmapi.dll)");
    if (!dwm) return;

    typedef LONG (WINAPI *pGetShared_t)(HWND, LUID, HANDLE, DWORD, DWORD *, HANDLE *, ULONGLONG *);
    typedef LONG (WINAPI *pUpdRedir_t)(HWND, void *, void *, void *, void *, void *, void *, void *, void *);
    pGetShared_t pGetShared = (pGetShared_t)(void *)GetProcAddress(dwm, "DwmpDxGetWindowSharedSurface");
    pUpdRedir_t  pUpdRedir  = (pUpdRedir_t)(void *)GetProcAddress(dwm, "DwmpDxUpdateWindowRedirectionBltSurface");
    CHECK(pGetShared && pUpdRedir, "resolve DwmpDx* exports");
    if (!pGetShared || !pUpdRedir) return;

    LUID luid = { 0, 0 };
    DWORD fmt = 0;
    HANDLE hsurf = NULL;
    ULONGLONG upd1 = 0, upd2 = 0;

    /* Invalid HWND & NULL out param rejected cleanly */
    CHECK(pGetShared(NULL, luid, NULL, 0, &fmt, &hsurf, &upd1) == (LONG)E_INVALIDARG, "GetWindowSharedSurface NULL hwnd");
    CHECK(pGetShared((HWND)(ULONG_PTR)0xDEAD1440u, luid, NULL, 0, &fmt, &hsurf, &upd1) == (LONG)E_INVALIDARG, "GetWindowSharedSurface bad hwnd");
    CHECK(pUpdRedir(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == (LONG)E_INVALIDARG, "UpdateWindowRedirectionBltSurface NULL hwnd");

    HWND hw = CreateWindowExA(0, "STATIC", "dwm_p2w3", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExA for DWM");
    if (hw) {
        CHECK(pGetShared(hw, luid, NULL, 0, &fmt, NULL, &upd1) == (LONG)E_INVALIDARG, "GetWindowSharedSurface NULL phSurface");
        LONG hr = pGetShared(hw, luid, NULL, 0, &fmt, &hsurf, &upd1);
        int is_kmt = (((ULONG_PTR)hsurf & 0x80000000u) != 0);
        int is_bmp = (hsurf != NULL && GetObjectType(hsurf) == OBJ_BITMAP);
        CHECK(hr == S_OK && fmt == 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */ && hsurf != NULL && (is_kmt || is_bmp),
              "DwmpDxGetWindowSharedSurface hr=0x%lx fmt=%lu hsurf=%p kmt=%d bmp=%d",
              (unsigned long)hr, (unsigned long)fmt, hsurf, is_kmt, is_bmp);

        hr = pUpdRedir(hw, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(hr == S_OK, "DwmpDxUpdateWindowRedirectionBltSurface hr=0x%lx", (unsigned long)hr);

        HANDLE hsurf2 = NULL;
        hr = pGetShared(hw, luid, NULL, 0, &fmt, &hsurf2, &upd2);
        CHECK(hr == S_OK && hsurf2 != NULL && upd2 > upd1,
              "UpdateWindowRedirectionBltSurface bumped updateId (%llu -> %llu)",
              (unsigned long long)upd1, (unsigned long long)upd2);
        DestroyWindow(hw);
    }
}

/* ============================================================================
 * 7. ntdll_syscalls_ext NtGetNlsSectionPtr types 12 & 14 (#36)
 * ============================================================================ */
static void test_nls_norm_sections(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *pNls_t)(ULONG, ULONG, void *, void **, SIZE_T *);
    pNls_t pNls = (pNls_t)(void *)GetProcAddress(nt, "NtGetNlsSectionPtr");
    CHECK(pNls != NULL, "resolve NtGetNlsSectionPtr");
    if (!pNls) return;

    static const struct { ULONG type, id; SIZE_T sz; } cases[] = {
        { 12, 1, 0xE000 }, { 12, 2, 0xD000 }, { 12, 5, 0x14000 }, { 12, 6, 0x12000 }, { 12, 13, 0x14000 }, { 14, 0, 0x3000 }
    };
    uint16_t flags_nfc = 0, flags_nfd = 0;
    for (int i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        void *p = NULL; SIZE_T sz = 0;
        NTSTATUS_ st = pNls(cases[i].type, cases[i].id, NULL, &p, &sz);
        CHECK(st == ST_OK && p != NULL && sz == cases[i].sz,
              "NtGetNlsSectionPtr(%lu,%lu) st=0x%lx sz=0x%Ix", cases[i].type, cases[i].id, (unsigned long)st, sz);
        if (!p) continue;
        const uint16_t *w = (const uint16_t *)p;
        /* Must NOT be the old dummy CP-1252 header (hdr[0]==13 && hdr[1]==1252) */
        CHECK(!(w[0] == 13 && w[1] == 1252), "type=%lu id=%lu must not have dummy CP-1252 header", cases[i].type, cases[i].id);
        if (cases[i].type == 12) {
            /* Verify valid non-zero header version, form flags, and real combining class table entry for U+0301 (ccc=230) */
            uint16_t ver_major = w[0];
            uint16_t form_flags = w[17]; /* offset 0x22 */
            uint16_t ccc_off = w[19];    /* offset 0x26: byte offset to BMP combining-class table */
            CHECK(ver_major >= 1 && ccc_off >= 0x40 && (size_t)ccc_off + 0x400 <= sz,
                  "type=12 id=%lu valid norm header ver=%u flags=0x%x ccc_off=0x%x",
                  cases[i].id, ver_major, form_flags, ccc_off);
            if (ccc_off >= 0x40 && (size_t)ccc_off + 0x400 <= sz) {
                const uint8_t *ccc = (const uint8_t *)p + ccc_off;
                CHECK(ccc[0x0301] == 230, "type=12 id=%lu ccc[U+0301]=%u (want 230)", cases[i].id, ccc[0x0301]);
                CHECK(ccc['A'] == 0, "type=12 id=%lu ccc['A']=%u (want 0)", cases[i].id, ccc['A']);
            }
            if (cases[i].id == 1) flags_nfc = form_flags;
            if (cases[i].id == 2) flags_nfd = form_flags;
        }
        UnmapViewOfFile(p);
    }
    CHECK(flags_nfc == flags_nfd, "NFC w[17] (0x%x) == NFD w[17] (0x%x) (Win11 S149-OPEN-10)", flags_nfc, flags_nfd);
}

int main(void)
{
    test_alpc_and_tp();
    test_rpcrt4_ext();
    test_dcomp_effect();
    test_d3drm_math_and_render();
    test_gdi_ddi();
    test_dwmapi_shared_surface();
    test_nls_norm_sections();
    printf("test_stubs_p2_w3_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_STUBS_P2_W3_1440 OK\n");
    return g_fail ? 1 : 0;
}
