/*
 * Regression tests for Hunt-13 Wave 10C-2:
 *   H13R-7:  ndr_ext guest callbacks & COM vtable calls AppCall + tt_code_callable + UnwindUndo.
 *   H13R-8:  ndr_ext NdrFullPointerQueryPointer/QueryRefId off-lock guest writes.
 *   H13R-9:  p2_inst_ext read_all_unix & WIMCreateFile O_NONBLOCK (no FIFO hang).
 *   H13R-10: snmp_net_ext SnmpDecodeMsg/SnmpOidToStr/SnmpOidCopy/SnmpOidCompare/SnmpExtensionQuery TOCTOU snapshots.
 *   H13R-11: wpcap pcap_dispatch/pcap_loop tt_code_callable + AppCall.
 *   H13R-14: snmp_net_ext ndf_alloc_incident/ComDBOpen/TcRegisterClient off-lock output handle writes.
 *   H13R-15: nsi NsiRegisterChangeNotificationEx/notify_nsi_callbacks tt_code_callable + AppCall.
 *   H13R-16: wpcap pcap_dump h->caplen TOCTOU snapshot.
 *   H13R-17: tapi32 lineGetCountry/lineGetTranslateCaps/lineTranslateAddress/lineGetProviderList dwTotalSize TOCTOU.
 *   H13R-18: p2_inst_ext GetFilePatchSignatureByBuffer/AssemblyNameImpl::SetProperty caps & GetProperty *pcb TOCTOU.
 *   H13R-19: advpack do_ocx_reg/RegisterOCX UnwindUndo for tt_ole_scope & LoadLibraryExW handle.
 *   H13R-21: wevtapi EvtClearLog / taskschd_engine / wldap32 CLDAP EINTR resilience under suspend pulses.
 */
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static char g_tmp_dir_a[512];
static WCHAR g_tmp_dir_w[512];

static void *alloc_nonexec_code_buf(void)
{
    /* PAGE_READWRITE (not executable) with a RET instruction so accidental execution without NX checks would return */
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p) p[0] = 0xC3;
    return p;
}

/* ================================================================== H13R-7 & H13R-8: ndr_ext */

typedef struct {
    void *Handle;
    ULONG DataRepresentation;
    void *Buffer;
    unsigned BufferLength, ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation, *ReservedForRuntime, *ManagerEpv, *ImportContext;
    ULONG RpcFlags;
} RPC_MESSAGE_T;

typedef struct {
    const void *RpcInterfaceInformation;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    void *implicit_handle;
    const void *apfnNdrRundownRoutines;
    const void *aGenericBindingRoutinePairs;
    const void *apfnExprEval;
    const void *aXmitQuintuple;
    const uint8_t *pFormatTypes;
    int fCheckBounds;
    ULONG Version;
    void *pMallocFreeStruct;
    LONG MIDLVersion;
    const void *CommFaultOffsets;
    const void *aUserMarshalQuadruple;
    const void *NotifyRoutineTable;
    ULONG_PTR mFlags;
    const void *CsRoutineTables, *ProxyServerInfo, *pExprInfo;
} MIDL_STUB_DESC_T;

typedef struct {
    RPC_MESSAGE_T *RpcMsg;
    uint8_t *Buffer, *BufferStart, *BufferEnd, *BufferMark;
    ULONG BufferLength, MemorySize;
    uint8_t *Memory;
    uint8_t IsClient, Pad;
    uint16_t uFlags2;
    int ReuseBuffer;
    void *pAllocAllNodesContext, *pPointerQueueState;
    int IgnoreEmbeddedPointers;
    uint8_t *PointerBufferMark;
    uint8_t CorrDespIncrement, uFlags;
    uint16_t UniquePtrCount;
    ULONG_PTR MaxCount;
    ULONG Offset, ActualCount;
    void *(WINAPI *pfnAllocate)(size_t);
    void (WINAPI *pfnFree)(void *);
    uint8_t *StackTop, *pPresentedType, *pTransmitType;
    void *SavedHandle;
    const MIDL_STUB_DESC_T *StubDesc;
    void *FullPtrXlatTables;
    ULONG FullPtrRefId, PointerLength;
    unsigned bits;
    ULONG dwDestContext;
    void *pvDestContext;
    void *SavedContextHandles;
    LONG ParamNumber;
    void *pRpcChannelBuffer;
    void *pArrayInfo;
    ULONG *SizePtrCountArray, *SizePtrOffsetArray, *SizePtrLengthArray;
    void *pArgQueue;
    ULONG dwStubPhase;
    void *LowStackMark, *pAsyncMsg, *pCorrInfo;
    uint8_t *pCorrMemory;
    void *pMemoryList, *pCSInfo;
    uint8_t *ConformanceMark, *VarianceMark;
    INT_PTR Unused;
    void *pContext, *ContextHandleHash, *pUserMarshalList;
    uint8_t *pFullPtrFormat;
    INT_PTR Reserved51_4, Reserved51_5;
} MIDL_STUB_MESSAGE_T;

typedef struct {
    void (WINAPI *pfnTranslateToXmit)(MIDL_STUB_MESSAGE_T *);
    void (WINAPI *pfnTranslateFromXmit)(MIDL_STUB_MESSAGE_T *);
    void (WINAPI *pfnFreeXmit)(MIDL_STUB_MESSAGE_T *);
    void (WINAPI *pfnFreeInst)(MIDL_STUB_MESSAGE_T *);
} XMIT_ROUTINE_QUINTUPLE_T;

static volatile LONG g_ndr_alloc_cnt = 0;
static volatile LONG g_ndr_free_cnt = 0;
static volatile LONG g_ndr_free_xmit_cnt = 0;

static void *WINAPI test_ndr_alloc(size_t sz)
{
    InterlockedIncrement(&g_ndr_alloc_cnt);
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz ? sz : 1);
}
static void WINAPI test_ndr_free(void *p)
{
    if (p) {
        InterlockedIncrement(&g_ndr_free_cnt);
        HeapFree(GetProcessHeap(), 0, p);
    }
}
static void WINAPI test_xmit_from_raise(MIDL_STUB_MESSAGE_T *m)
{
    (void)m;
    RaiseException(0xE0001007u, 0, 0, NULL);
}
static void WINAPI test_xmit_free(MIDL_STUB_MESSAGE_T *m)
{
    InterlockedIncrement(&g_ndr_free_xmit_cnt);
    if (m && m->pTransmitType) {
        test_ndr_free(m->pTransmitType);
        m->pTransmitType = NULL;
    }
}

struct xmit_call_arg {
    unsigned char *(WINAPI *fn)(MIDL_STUB_MESSAGE_T *, unsigned char **, const uint8_t *, unsigned char);
    MIDL_STUB_MESSAGE_T *sm;
    unsigned char **pp;
    const uint8_t *fmt;
};
static void call_xmit_unmarshal(void *a)
{
    struct xmit_call_arg *x = (struct xmit_call_arg *)a;
    x->fn(x->sm, x->pp, x->fmt, 1);
}

/* Mock IRpcChannelBuffer whose FreeBuffer raises SEH */
static volatile LONG g_chan_released = 0;
struct mock_chan_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, RPC_MESSAGE_T *, const GUID *);
    HRESULT (WINAPI *SendReceive)(void *, RPC_MESSAGE_T *, ULONG *);
    HRESULT (WINAPI *FreeBuffer)(void *, RPC_MESSAGE_T *);
    HRESULT (WINAPI *GetDestCtx)(void *, DWORD *, void **);
    HRESULT (WINAPI *IsConnected)(void *);
};
struct mock_chan {
    const struct mock_chan_vtbl *vtbl;
};
static HRESULT WINAPI mc_qi(void *t, const GUID *i, void **o) { (void)t; (void)i; *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mc_addref(void *t) { (void)t; return 2; }
static ULONG   WINAPI mc_release(void *t) { (void)t; InterlockedIncrement(&g_chan_released); return 0; }
static HRESULT WINAPI mc_getbuf(void *t, RPC_MESSAGE_T *m, const GUID *i) { (void)t; (void)m; (void)i; return E_FAIL; }
static HRESULT WINAPI mc_sr(void *t, RPC_MESSAGE_T *m, ULONG *s) { (void)t; (void)m; (void)s; return E_FAIL; }
static HRESULT WINAPI mc_freebuf(void *t, RPC_MESSAGE_T *m) { (void)t; (void)m; RaiseException(0xE0001008u, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI mc_destctx(void *t, DWORD *c, void **p) { (void)t; if (c) *c = 0; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI mc_conn(void *t) { (void)t; return S_OK; }
static const struct mock_chan_vtbl g_mc_vtbl = {
    mc_qi, mc_addref, mc_release, mc_getbuf, mc_sr, mc_freebuf, mc_destctx, mc_conn
};

struct pfb_arg {
    void (WINAPI *fn)(void *, MIDL_STUB_MESSAGE_T *);
    MIDL_STUB_MESSAGE_T *sm;
};
static void call_proxy_freebuf(void *a)
{
    struct pfb_arg *x = (struct pfb_arg *)a;
    x->fn(NULL, x->sm);
}

struct ndr_alloc_arg {
    void *(WINAPI *fn)(MIDL_STUB_MESSAGE_T *, size_t);
    MIDL_STUB_MESSAGE_T *sm;
};
static void call_ndr_alloc(void *a)
{
    struct ndr_alloc_arg *x = (struct ndr_alloc_arg *)a;
    x->fn(x->sm, 16);
}

static void test_h13r7_ndr_ext(void)
{
    HMODULE h = LoadLibraryW(L"rpcrt4.dll");
    CHECK(h != NULL, "LoadLibrary rpcrt4");
    if (!h) return;

    unsigned char *(WINAPI *pXmitUnm)(MIDL_STUB_MESSAGE_T *, unsigned char **, const uint8_t *, unsigned char) =
        (void *)GetProcAddress(h, "NdrXmitOrRepAsUnmarshall");
    void (WINAPI *pProxyFreeBuf)(void *, MIDL_STUB_MESSAGE_T *) =
        (void *)GetProcAddress(h, "NdrProxyFreeBuffer");
    void *(WINAPI *pNdrAlloc)(MIDL_STUB_MESSAGE_T *, size_t) =
        (void *)GetProcAddress(h, "NdrAllocate");
    HRESULT (WINAPI *pCreateProxyTI)(void *, void *, const GUID *, void **, void **) =
        (void *)GetProcAddress(h, "CreateProxyFromTypeInfo");
    HRESULT (WINAPI *pCreateStubTI)(void *, const GUID *, void *, void **) =
        (void *)GetProcAddress(h, "CreateStubFromTypeInfo");
    CHECK(pXmitUnm && pProxyFreeBuf && pNdrAlloc && pCreateProxyTI && pCreateStubTI, "rpcrt4 exports");
    if (!pXmitUnm || !pProxyFreeBuf || !pNdrAlloc || !pCreateProxyTI || !pCreateStubTI) return;

    /* 7a: NdrXmitOrRepAsUnmarshall SEH unwind cleans up xmit + allocated */
    g_ndr_alloc_cnt = 0;
    g_ndr_free_cnt = 0;
    g_ndr_free_xmit_cnt = 0;
    XMIT_ROUTINE_QUINTUPLE_T q = { NULL, test_xmit_from_raise, test_xmit_free, NULL };
    MIDL_STUB_DESC_T desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = test_ndr_alloc;
    desc.pfnFree = test_ndr_free;
    desc.aXmitQuintuple = &q;
    uint8_t wire[8] = { 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0 };
    uint8_t fmt[12] = { 0x2d /* FC_TRANSMIT_AS */, 0, 0, 0, 4, 0, 4, 0, 2, 0, 0x08 /* FC_LONG */, 0 };
    MIDL_STUB_MESSAGE_T sm;
    memset(&sm, 0, sizeof(sm));
    sm.Buffer = sm.BufferStart = wire;
    sm.BufferEnd = wire + sizeof(wire);
    sm.BufferLength = sizeof(wire);
    sm.pfnAllocate = test_ndr_alloc;
    sm.pfnFree = test_ndr_free;
    sm.StubDesc = &desc;
    unsigned char *pout = NULL;
    struct xmit_call_arg xa = { pXmitUnm, &sm, &pout, fmt };
    struct seh_ctx ctx = { 0 };
    int caught = seh_call(call_xmit_unmarshal, &xa, &ctx);
    CHECK(caught == 1 && ctx.code == 0xE0001007u, "xmit unmarshal SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    CHECK(g_ndr_free_xmit_cnt == 1, "xmit free called on unwind: %ld", (long)g_ndr_free_xmit_cnt);
    CHECK(g_ndr_free_cnt == g_ndr_alloc_cnt && g_ndr_alloc_cnt == 2,
          "alloc/free balanced: alloc=%ld free=%ld", (long)g_ndr_alloc_cnt, (long)g_ndr_free_cnt);
    CHECK(pout == NULL && sm.pTransmitType == NULL, "pout=%p pTransmitType=%p", pout, sm.pTransmitType);

    /* 7b: NdrProxyFreeBuffer clears pRpcChannelBuffer and Releases channel even when FreeBuffer raises */
    g_chan_released = 0;
    struct mock_chan mc = { &g_mc_vtbl };
    RPC_MESSAGE_T rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.Buffer = wire;
    memset(&sm, 0, sizeof(sm));
    sm.RpcMsg = &rmsg;
    sm.pRpcChannelBuffer = &mc;
    struct pfb_arg pa = { pProxyFreeBuf, &sm };
    ctx.code = 0;
    caught = seh_call(call_proxy_freebuf, &pa, &ctx);
    CHECK(caught == 1 && ctx.code == 0xE0001008u, "NdrProxyFreeBuffer SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    CHECK(sm.pRpcChannelBuffer == NULL, "pRpcChannelBuffer cleared before FreeBuffer");
    CHECK(g_chan_released == 1, "channel Released on FreeBuffer unwind: %ld", (long)g_chan_released);

    /* 7c: NdrAllocate rejects non-executable pfnAllocate with RPC_S_INVALID_ARG (87) */
    void *nx = alloc_nonexec_code_buf();
    CHECK(nx != NULL, "alloc_nonexec_code_buf");
    if (nx) {
        memset(&sm, 0, sizeof(sm));
        sm.pfnAllocate = (void *(WINAPI *)(size_t))nx;
        struct ndr_alloc_arg na = { pNdrAlloc, &sm };
        ctx.code = 0;
        caught = seh_call(call_ndr_alloc, &na, &ctx);
        CHECK(caught == 1 && ctx.code == 87u /* RPC_S_INVALID_ARG */,
              "NdrAllocate NX callback caught=%d code=%lu", caught, (unsigned long)ctx.code);
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* 7d: CreateProxyFromTypeInfo / CreateStubFromTypeInfo reject invalid ITypeInfo vtable cleanly */
    void *bad_vtbl = NULL;
    void *fake_ti = &bad_vtbl;
    GUID iid = { 0x11111111, 0x2222, 0x3333, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    void *px = NULL, *pv = NULL;
    HRESULT hr1 = pCreateProxyTI(&fake_ti, NULL, &iid, &px, &pv);
    HRESULT hr2 = pCreateStubTI(&fake_ti, &iid, NULL, &px);
    CHECK(FAILED(hr1) && FAILED(hr2), "CreateProxy/StubFromTypeInfo bad vtable hr1=0x%lx hr2=0x%lx",
          (unsigned long)hr1, (unsigned long)hr2);
}

/* ---- H13R-8: NdrFullPointerQueryPointer / QueryRefId off-lock write ---- */
struct prot_race {
    void *page;
    volatile LONG stop;
};
static DWORD WINAPI prot_toggler(void *arg)
{
    struct prot_race *r = (struct prot_race *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        VirtualProtect(r->page, 4096, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(r->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(r->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

struct fp_arg {
    int (WINAPI *qp)(void *, void *, unsigned char, ULONG *);
    int (WINAPI *qr)(void *, ULONG, unsigned char, void **);
    void *tbl;
    ULONG *ref_p;
    void **pp_p;
    int step;
};
static void call_fp_query(void *a)
{
    struct fp_arg *x = (struct fp_arg *)a;
    if (x->step & 1) x->qp(x->tbl, (void *)(uintptr_t)(0x10000 + x->step * 8), 1, x->ref_p);
    else x->qr(x->tbl, (ULONG)(x->step + 1), 1, x->pp_p);
}

static void test_h13r8_fullptr_race(void)
{
    HMODULE h = LoadLibraryW(L"rpcrt4.dll");
    if (!h) return;
    void *(WINAPI *pInit)(ULONG, ULONG) = (void *)GetProcAddress(h, "NdrFullPointerXlatInit");
    void (WINAPI *pFree)(void *) = (void *)GetProcAddress(h, "NdrFullPointerXlatFree");
    int (WINAPI *pQP)(void *, void *, unsigned char, ULONG *) = (void *)GetProcAddress(h, "NdrFullPointerQueryPointer");
    int (WINAPI *pQR)(void *, ULONG, unsigned char, void **) = (void *)GetProcAddress(h, "NdrFullPointerQueryRefId");
    CHECK(pInit && pFree && pQP && pQR, "NdrFullPointer exports");
    if (!pInit || !pFree || !pQP || !pQR) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc page");
    if (!page) return;
    void *tbl = pInit(64, 0);
    CHECK(tbl != NULL, "NdrFullPointerXlatInit");
    if (tbl) {
        struct prot_race pr = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
        struct fp_arg fa = { pQP, pQR, tbl, (ULONG *)page, (void **)((char *)page + 64), 0 };
        struct seh_ctx ctx = { 0 };
        for (int i = 0; i < 400; i++) {
            fa.step = i;
            seh_call(call_fp_query, &fa, &ctx);
        }
        InterlockedExchange(&pr.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        /* Must not have deadlocked g_ndr_handles_lock */
        pFree(tbl);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== H13R-9 & H13R-18: p2_inst_ext */

static volatile LONG g_fifo_done = 0;
static DWORD WINAPI fifo_watchdog(void *arg)
{
    (void)arg;
    for (int i = 0; i < 150; i++) {
        if (InterlockedCompareExchange(&g_fifo_done, 0, 0)) return 0;
        Sleep(10);
    }
    printf("FAIL: H13R-9 FIFO open hung > 1.5s\n");
    fflush(stdout);
    ExitProcess(1);
    return 0;
}

static void test_h13r9_fifo_no_hang(void)
{
    HMODULE hmsp = LoadLibraryW(L"mspatcha.dll");
    HMODULE hwim = LoadLibraryW(L"wimgapi.dll");
    CHECK(hmsp && hwim, "LoadLibrary mspatcha/wimgapi");
    if (!hmsp || !hwim) return;

    BOOL (WINAPI *pSigW)(const WCHAR *, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, char *) =
        (void *)GetProcAddress(hmsp, "GetFilePatchSignatureW");
    BOOL (WINAPI *pTestW)(const WCHAR *, const WCHAR *, ULONG) =
        (void *)GetProcAddress(hmsp, "TestApplyPatchToFileW");
    HANDLE (WINAPI *pWimCreate)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *) =
        (void *)GetProcAddress(hwim, "WIMCreateFile");
    CHECK(pSigW && pTestW && pWimCreate, "mspatcha/wimgapi exports");
    if (!pSigW || !pTestW || !pWimCreate) return;

    WCHAR fifo_w[600];
    swprintf(fifo_w, 600, L"%ls\\fifo", g_tmp_dir_w);

    g_fifo_done = 0;
    HANDLE wd = CreateThread(NULL, 0, fifo_watchdog, NULL, 0, NULL);
    DWORD t0 = GetTickCount();

    char sig[64] = { 0 };
    BOOL r1 = pSigW(fifo_w, 0, NULL, 0, NULL, 0, NULL, sizeof(sig), sig);
    BOOL r2 = pTestW(fifo_w, NULL, 0);
    DWORD res = 0;
    HANDLE hw = pWimCreate(fifo_w, 0x80000000u /* WIM_GENERIC_READ */, 3 /* WIM_OPEN_EXISTING */, 0, 0, &res);

    DWORD dt = GetTickCount() - t0;
    InterlockedExchange(&g_fifo_done, 1);
    WaitForSingleObject(wd, 2000);
    CloseHandle(wd);

    CHECK(!r1, "GetFilePatchSignatureW(fifo) must fail");
    CHECK(!r2, "TestApplyPatchToFileW(fifo) must fail");
    CHECK(hw == NULL, "WIMCreateFile(fifo) must fail");
    CHECK(dt < 1000, "FIFO opens completed quickly (%lu ms)", (unsigned long)dt);
}

/* IAssemblyName minimal vtable layout matching src/p2_inst_ext.cpp */
struct asm_name_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProperty)(void *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetProperty)(void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Finalize)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, WCHAR *, DWORD *, DWORD);
};
struct asm_name_obj {
    const struct asm_name_vtbl *vtbl;
};

struct cb_flip_ctx {
    volatile DWORD *pcb;
    DWORD small_v;
    DWORD big_v;
    volatile LONG stop;
};
static DWORD WINAPI cb_flipper(void *arg)
{
    struct cb_flip_ctx *c = (struct cb_flip_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->pcb = c->big_v;
        *c->pcb = c->small_v;
    }
    return 0;
}

static void test_h13r18_p2_inst_caps_toctou(void)
{
    HMODULE hmsp = LoadLibraryW(L"mspatcha.dll");
    HMODULE hsxs = LoadLibraryW(L"sxs.dll");
    CHECK(hmsp && hsxs, "LoadLibrary mspatcha/sxs");
    if (!hmsp || !hsxs) return;

    BOOL (WINAPI *pSigBuf)(BYTE *, ULONG, ULONG, void *, ULONG, void *, ULONG, void *, ULONG, char *) =
        (void *)GetProcAddress(hmsp, "GetFilePatchSignatureByBuffer");
    HRESULT (WINAPI *pCreateAsm)(void **, const WCHAR *, DWORD, void *) =
        (void *)GetProcAddress(hsxs, "CreateAssemblyNameObject");
    CHECK(pSigBuf && pCreateAsm, "p2_inst_ext exports");
    if (!pSigBuf || !pCreateAsm) return;

    /* 18a: GetFilePatchSignatureByBuffer streams fsize > 256 MiB without artificial cap or OOM/abort (SIB-FCAP-11) */
    ULONG big_sz = 260u * 1024u * 1024u;
    BYTE *big_buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big_buf != NULL, "VirtualAlloc 260 MiB");
    if (big_buf) {
        char out[64] = { 0 };
        SetLastError(0);
        BOOL ok = pSigBuf(big_buf, big_sz, 0, NULL, 0, NULL, 0, NULL, sizeof(out), out);
        DWORD le = GetLastError();
        CHECK(ok && le == 0 && strlen(out) == 32, "GetFilePatchSignatureByBuffer 260MiB ok=%d le=%lu sig=%s", ok, (unsigned long)le, out);
        VirtualFree(big_buf, 0, MEM_RELEASE);
    }

    /* 18b: AssemblyNameImpl::SetProperty caps huge cb (128 KiB -> E_OUTOFMEMORY) */
    struct asm_name_obj *an = NULL;
    HRESULT hr = pCreateAsm((void **)&an, L"TestAsm,version=\"1.0.0.0\"", 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
    CHECK(hr == S_OK && an != NULL, "CreateAssemblyNameObject hr=0x%lx", (unsigned long)hr);
    if (an) {
        DWORD huge_cb = 128u * 1024u;
        BYTE *sbuf = (BYTE *)VirtualAlloc(NULL, huge_cb, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(sbuf != NULL, "VirtualAlloc 128 KiB");
        if (sbuf) {
            memset(sbuf, 'A', huge_cb);
            hr = an->vtbl->SetProperty(an, 3 /* ASM_NAME_NAME */, sbuf, huge_cb);
            CHECK(hr == E_OUTOFMEMORY, "SetProperty 128KiB hr=0x%lx (want E_OUTOFMEMORY)", (unsigned long)hr);
            VirtualFree(sbuf, 0, MEM_RELEASE);
        }

        /* 18c: AssemblyNameImpl::GetProperty *pcb TOCTOU near guard page */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR long_name[64];
            for (int i = 0; i < 63; i++) long_name[i] = L'X';
            long_name[63] = 0;
            CHECK(an->vtbl->SetProperty(an, 3 /* ASM_NAME_NAME */, long_name, sizeof(long_name)) == S_OK, "SetProperty normal");
            volatile DWORD cb = 4;
            struct cb_flip_ctx fc = { &cb, 4, 4096, 0 };
            HANDLE th = CreateThread(NULL, 0, cb_flipper, &fc, 0, NULL);
            BYTE *tail = pages + 4096 - 4;
            for (int i = 0; i < 4000; i++) {
                cb = 4;
                hr = an->vtbl->GetProperty(an, 3 /* ASM_NAME_NAME */, tail, (DWORD *)&cb);
                (void)hr;
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
        an->vtbl->Release(an);
    }
}

/* ================================================================== H13R-10 & H13R-14: snmp_net_ext */

typedef struct { uint32_t len; BYTE *ptr; } smiOCTETS_T;
typedef struct { uint32_t len; uint32_t *ptr; } smiOID_T;
typedef struct { UINT idLength; UINT *ids; } AsnOid_T;
typedef struct { BYTE asnType; union { int32_t number; struct { BYTE *stream; UINT length; BOOL dynamic; } string; AsnOid_T object; } asnValue; } AsnAny_T;
typedef struct { AsnOid_T name; AsnAny_T value; } SnmpVarBind_T;
typedef struct { SnmpVarBind_T *list; UINT len; } SnmpVarBindList_T;

static void test_h13r10_snmp_toctou(void)
{
    HMODULE hws = LoadLibraryW(L"wsnmp32.dll");
    HMODULE hmb = LoadLibraryW(L"inetmib1.dll");
    CHECK(hws && hmb, "LoadLibrary wsnmp32/inetmib1");
    if (!hws || !hmb) return;

    DWORD (WINAPI *pStartup)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *) = (void *)GetProcAddress(hws, "SnmpStartup");
    DWORD (WINAPI *pCleanup)(void) = (void *)GetProcAddress(hws, "SnmpCleanup");
    DWORD (WINAPI *pOidToStr)(const smiOID_T *, DWORD, char *) = (void *)GetProcAddress(hws, "SnmpOidToStr");
    DWORD (WINAPI *pOidCopy)(const smiOID_T *, smiOID_T *) = (void *)GetProcAddress(hws, "SnmpOidCopy");
    DWORD (WINAPI *pOidCmp)(const smiOID_T *, const smiOID_T *, DWORD, int32_t *) = (void *)GetProcAddress(hws, "SnmpOidCompare");
    DWORD (WINAPI *pFreeDesc)(DWORD, void *) = (void *)GetProcAddress(hws, "SnmpFreeDescriptor");
    DWORD (WINAPI *pDecode)(HANDLE, HANDLE *, HANDLE *, HANDLE *, HANDLE *, const smiOCTETS_T *) =
        (void *)GetProcAddress(hws, "SnmpDecodeMsg");
    BOOL (WINAPI *pExtQuery)(BYTE, SnmpVarBindList_T *, int32_t *, int32_t *) =
        (void *)GetProcAddress(hmb, "SnmpExtensionQuery");
    CHECK(pStartup && pCleanup && pOidToStr && pOidCopy && pOidCmp && pFreeDesc && pDecode && pExtQuery, "snmp exports");
    if (!pStartup || !pCleanup || !pOidToStr || !pOidCopy || !pOidCmp || !pFreeDesc || !pDecode || !pExtQuery) return;

    DWORD mj = 0, mn = 0, lv = 0, tm = 0, rm = 0;
    pStartup(&mj, &mn, &lv, &tm, &rm);

    /* Functional sanity */
    uint32_t oid_arr[4] = { 1, 3, 6, 1 };
    smiOID_T so = { 4, oid_arr }, so_dst = { 0, NULL };
    char ostr[64] = { 0 };
    CHECK(pOidToStr(&so, sizeof(ostr), ostr) == 8 && strcmp(ostr, "1.3.6.1") == 0, "SnmpOidToStr normal: %s", ostr);
    CHECK(pOidCopy(&so, &so_dst) == 4 && so_dst.ptr != NULL, "SnmpOidCopy normal");
    int32_t cmp_res = 99;
    CHECK(pOidCmp(&so, &so_dst, 0, &cmp_res) == 1 && cmp_res == 0, "SnmpOidCompare normal");
    pFreeDesc(0x06, &so_dst);

    /* TOCTOU race on SnmpDecodeMsg: flipping buf->len between 16 and 0x7FFFFFFF must not std::terminate */
    BYTE raw[16] = { 0x30, 0x0e, 0x02, 0x01, 0x00, 0x04, 0x02, 'o', 'k', 0xa0, 0x05, 0x02, 0x01, 0x01, 0x00, 0x00 };
    volatile smiOCTETS_T oct = { 16, raw };
    struct cb_flip_ctx fc = { (volatile DWORD *)&oct.len, 16, 0x7FFFFFFFu, 0 };
    HANDLE th = CreateThread(NULL, 0, cb_flipper, &fc, 0, NULL);
    for (int i = 0; i < 3000; i++) {
        oct.len = 16;
        pDecode(NULL, NULL, NULL, NULL, NULL, (const smiOCTETS_T *)&oct);
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    /* TOCTOU race on SnmpOidToStr / SnmpOidCopy / SnmpOidCompare */
    volatile smiOID_T ro = { 4, oid_arr };
    struct cb_flip_ctx fc2 = { (volatile DWORD *)&ro.len, 4, 0x7FFFFFFFu, 0 };
    th = CreateThread(NULL, 0, cb_flipper, &fc2, 0, NULL);
    for (int i = 0; i < 3000; i++) {
        ro.len = 4;
        pOidToStr((const smiOID_T *)&ro, sizeof(ostr), ostr);
        smiOID_T cp = { 0, NULL };
        if (pOidCopy((const smiOID_T *)&ro, &cp) != 0 && cp.ptr) pFreeDesc(0x06, &cp);
        pOidCmp((const smiOID_T *)&ro, &so, 0, &cmp_res);
    }
    InterlockedExchange(&fc2.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    /* TOCTOU race on SnmpExtensionQuery vbl->len */
    UINT q_ids[6] = { 1, 3, 6, 1, 2, 1 };
    SnmpVarBind_T vb;
    memset(&vb, 0, sizeof(vb));
    vb.name.idLength = 6;
    vb.name.ids = q_ids;
    volatile SnmpVarBindList_T vbl = { &vb, 1 };
    struct cb_flip_ctx fc3 = { (volatile DWORD *)&vbl.len, 1, 0x7FFFFFFFu, 0 };
    th = CreateThread(NULL, 0, cb_flipper, &fc3, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        vbl.len = 1;
        int32_t es = 0, ei = 0;
        pExtQuery(0xA0 /* GET */, (SnmpVarBindList_T *)&vbl, &es, &ei);
    }
    InterlockedExchange(&fc3.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    /* TOCTOU race on SnmpUtilOidNCmp / SnmpUtilOctetsNCmp (R1-3) */
    HMODULE hsapi = LoadLibraryW(L"snmpapi.dll");
    CHECK(hsapi != NULL, "LoadLibrary snmpapi");
    if (hsapi) {
        typedef struct { BYTE *stream; UINT length; BOOL dynamic; } AsnOctet_T;
        INT (WINAPI *pUtilOidNCmp)(const AsnOid_T *, const AsnOid_T *, UINT) = (void *)GetProcAddress(hsapi, "SnmpUtilOidNCmp");
        INT (WINAPI *pUtilOctNCmp)(const AsnOctet_T *, const AsnOctet_T *, UINT) = (void *)GetProcAddress(hsapi, "SnmpUtilOctetsNCmp");
        CHECK(pUtilOidNCmp && pUtilOctNCmp, "snmpapi exports");
        if (pUtilOidNCmp && pUtilOctNCmp) {
            UINT u1[4] = { 1, 3, 6, 1 };
            volatile AsnOid_T ao1 = { 4, u1 };
            AsnOid_T ao2 = { 4, u1 };
            struct cb_flip_ctx fco = { (volatile DWORD *)&ao1.idLength, 4, 0x7FFFFFFFu, 0 };
            th = CreateThread(NULL, 0, cb_flipper, &fco, 0, NULL);
            for (int i = 0; i < 3000; i++) {
                ao1.idLength = 4;
                pUtilOidNCmp((const AsnOid_T *)&ao1, &ao2, 4);
            }
            InterlockedExchange(&fco.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);

            BYTE b1[4] = { 'a', 'b', 'c', 'd' };
            volatile AsnOctet_T oc1 = { b1, 4, FALSE };
            AsnOctet_T oc2 = { b1, 4, FALSE };
            struct cb_flip_ctx fcs = { (volatile DWORD *)&oc1.length, 4, 0x7FFFFFFFu, 0 };
            th = CreateThread(NULL, 0, cb_flipper, &fcs, 0, NULL);
            for (int i = 0; i < 3000; i++) {
                oc1.length = 4;
                pUtilOctNCmp((const AsnOctet_T *)&oc1, &oc2, 4);
            }
            InterlockedExchange(&fcs.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
    }

    pCleanup();
}

struct h14_arg {
    LONG    (WINAPI *pComOpen)(HANDLE *);
    LONG    (WINAPI *pComClose)(HANDLE);
    ULONG   (WINAPI *pTcReg)(ULONG, HANDLE, void *, HANDLE *);
    ULONG   (WINAPI *pTcDereg)(HANDLE);
    HRESULT (WINAPI *pNdfCreate)(HANDLE *);
    HRESULT (WINAPI *pNdfClose)(HANDLE);
    HANDLE *out_p;
    int which;
};
static void call_h14_op(void *a)
{
    struct h14_arg *x = (struct h14_arg *)a;
    void *dummy_handlers[4] = { (void *)1, (void *)1, (void *)1, (void *)1 };
    if (x->which == 0) {
        if (x->pComOpen(x->out_p) == ERROR_SUCCESS && *x->out_p) x->pComClose(*x->out_p);
    } else if (x->which == 1) {
        if (x->pTcReg(2, NULL, dummy_handlers, x->out_p) == ERROR_SUCCESS && *x->out_p) x->pTcDereg(*x->out_p);
    } else {
        if (x->pNdfCreate(x->out_p) == S_OK && *x->out_p) x->pNdfClose(*x->out_p);
    }
}

static void test_h13r14_snmp_offlock_handles(void)
{
    HMODULE hcom = LoadLibraryW(L"msports.dll");
    HMODULE htc  = LoadLibraryW(L"traffic.dll");
    HMODULE hndf = LoadLibraryW(L"ndfapi.dll");
    CHECK(hcom && htc && hndf, "LoadLibrary msports/traffic/ndfapi");
    if (!hcom || !htc || !hndf) return;

    struct h14_arg ha;
    ha.pComOpen   = (void *)GetProcAddress(hcom, "ComDBOpen");
    ha.pComClose  = (void *)GetProcAddress(hcom, "ComDBClose");
    ha.pTcReg     = (void *)GetProcAddress(htc,  "TcRegisterClient");
    ha.pTcDereg   = (void *)GetProcAddress(htc,  "TcDeregisterClient");
    ha.pNdfCreate = (void *)GetProcAddress(hndf, "NdfCreateConnectivityIncident");
    ha.pNdfClose  = (void *)GetProcAddress(hndf, "NdfCloseIncident");
    CHECK(ha.pComOpen && ha.pComClose && ha.pTcReg && ha.pTcDereg && ha.pNdfCreate && ha.pNdfClose, "h14 exports");
    if (!ha.pComOpen || !ha.pComClose || !ha.pTcReg || !ha.pTcDereg || !ha.pNdfCreate || !ha.pNdfClose) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc h14 page");
    if (!page) return;
    ha.out_p = (HANDLE *)page;

    struct prot_race pr = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, prot_toggler, &pr, 0, NULL);
    struct seh_ctx ctx = { 0 };
    for (int i = 0; i < 300; i++) {
        ha.which = i % 3;
        seh_call(call_h14_op, &ha, &ctx);
    }
    InterlockedExchange(&pr.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);

    /* Prove none of the 3 global locks were leaked/deadlocked */
    HANDLE hc = NULL, ht = NULL, hn = NULL;
    void *dh[4] = { (void *)1, (void *)1, (void *)1, (void *)1 };
    CHECK(ha.pComOpen(&hc) == ERROR_SUCCESS && ha.pComClose(hc) == ERROR_SUCCESS, "ComDB alive after race");
    CHECK(ha.pTcReg(2, NULL, dh, &ht) == ERROR_SUCCESS && ha.pTcDereg(ht) == ERROR_SUCCESS, "Tc alive after race");
    CHECK(ha.pNdfCreate(&hn) == S_OK && ha.pNdfClose(hn) == S_OK, "Ndf alive after race");
}

/* ================================================================== H13R-11 & H13R-16: wpcap */

typedef struct {
    struct { int32_t tv_sec; int32_t tv_usec; } ts;
    uint32_t caplen;
    uint32_t len;
} pcap_pkthdr_T;
typedef void (__cdecl *pcap_handler_T)(uint8_t *, const pcap_pkthdr_T *, const uint8_t *);

static void (__cdecl *g_pcap_breakloop_fn)(void *) = NULL;
static volatile LONG g_pcap_seen = 0;
static void __cdecl pcap_cb_break(uint8_t *user, const pcap_pkthdr_T *h, const uint8_t *pkt)
{
    (void)h; (void)pkt;
    InterlockedIncrement(&g_pcap_seen);
    if (g_pcap_breakloop_fn) g_pcap_breakloop_fn(user);
}
static void __cdecl pcap_cb_count(uint8_t *user, const pcap_pkthdr_T *h, const uint8_t *pkt)
{
    (void)user; (void)h; (void)pkt;
    InterlockedIncrement(&g_pcap_seen);
}

static void __cdecl pcap_cb_raise(uint8_t *user, const pcap_pkthdr_T *h, const uint8_t *pkt)
{
    (void)user; (void)h; (void)pkt;
    RaiseException(0xE0001011u, 0, 0, NULL);
}

struct pcap_call_arg {
    int (__cdecl *fn)(void *, int, pcap_handler_T, uint8_t *);
    void *p;
    pcap_handler_T cb;
};
static void call_pcap_fn(void *a)
{
    struct pcap_call_arg *x = (struct pcap_call_arg *)a;
    x->fn(x->p, 1, x->cb, NULL);
}

static void test_h13r11_16_wpcap(void)
{
    HMODULE h = LoadLibraryW(L"wpcap.dll");
    CHECK(h != NULL, "LoadLibrary wpcap");
    if (!h) return;

    void *(__cdecl *pOpenDead)(int, int) = (void *)GetProcAddress(h, "pcap_open_dead");
    void *(__cdecl *pDumpOpen)(void *, const char *) = (void *)GetProcAddress(h, "pcap_dump_open");
    void  (__cdecl *pDump)(uint8_t *, const pcap_pkthdr_T *, const uint8_t *) = (void *)GetProcAddress(h, "pcap_dump");
    void  (__cdecl *pDumpClose)(void *) = (void *)GetProcAddress(h, "pcap_dump_close");
    void *(__cdecl *pOpenOff)(const char *, char *) = (void *)GetProcAddress(h, "pcap_open_offline");
    int   (__cdecl *pLoop)(void *, int, pcap_handler_T, uint8_t *) = (void *)GetProcAddress(h, "pcap_loop");
    int   (__cdecl *pDisp)(void *, int, pcap_handler_T, uint8_t *) = (void *)GetProcAddress(h, "pcap_dispatch");
    void  (__cdecl *pBreak)(void *) = (void *)GetProcAddress(h, "pcap_breakloop");
    void  (__cdecl *pClose)(void *) = (void *)GetProcAddress(h, "pcap_close");
    CHECK(pOpenDead && pDumpOpen && pDump && pDumpClose && pOpenOff && pLoop && pDisp && pBreak && pClose, "wpcap exports");
    if (!pOpenDead || !pDumpOpen || !pDump || !pDumpClose || !pOpenOff || !pLoop || !pDisp || !pBreak || !pClose) return;
    g_pcap_breakloop_fn = pBreak;

    char pcap_path[600];
    snprintf(pcap_path, sizeof(pcap_path), "%s\\test.pcap", g_tmp_dir_a);
    void *dead = pOpenDead(1 /* DLT_EN10MB */, 65535);
    CHECK(dead != NULL, "pcap_open_dead");
    if (!dead) return;
    void *dmp = pDumpOpen(dead, pcap_path);
    CHECK(dmp != NULL, "pcap_dump_open");
    if (dmp) {
        pcap_pkthdr_T hdr = { { 100, 200 }, 16, 16 };
        uint8_t pkt[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        pDump((uint8_t *)dmp, &hdr, pkt);
        pDump((uint8_t *)dmp, &hdr, pkt);
        pDump((uint8_t *)dmp, &hdr, pkt);
        pDump((uint8_t *)dmp, &hdr, pkt);
        pDump((uint8_t *)dmp, &hdr, pkt);
        pDumpClose(dmp);
    }

    /* H13R-11a: non-executable callback must return PCAP_ERROR (-1), not crash */
    char errbuf[256] = { 0 };
    void *off = pOpenOff(pcap_path, errbuf);
    CHECK(off != NULL, "pcap_open_offline: %s", errbuf);
    if (off) {
        void *nx = alloc_nonexec_code_buf();
        CHECK(nx != NULL, "alloc_nonexec_code_buf wpcap");
        if (nx) {
            CHECK(pLoop(off, 1, (pcap_handler_T)nx, NULL) == -1, "pcap_loop NX returns PCAP_ERROR");
            CHECK(pDisp(off, 1, (pcap_handler_T)nx, NULL) == -1, "pcap_dispatch NX returns PCAP_ERROR");
            VirtualFree(nx, 0, MEM_RELEASE);
        }

        /* H13R-11b: SEH inside pcap_loop & pcap_dispatch unwinds cleanly */
        struct seh_ctx ctx = { 0 };
        struct pcap_call_arg pa = { pLoop, off, pcap_cb_raise };
        int caught = seh_call(call_pcap_fn, &pa, &ctx);
        CHECK(caught == 1 && ctx.code == 0xE0001011u, "pcap_loop SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
        pa.fn = pDisp;
        ctx.code = 0;
        caught = seh_call(call_pcap_fn, &pa, &ctx);
        CHECK(caught == 1 && ctx.code == 0xE0001011u, "pcap_dispatch SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);

        /* H13R-11c (R1-2): pcap_breakloop inside callback returns n (>0) for dispatch, PCAP_ERROR_BREAK for loop, and does not poison next call */
        g_pcap_seen = 0;
        int dr = pDisp(off, 0, pcap_cb_break, (uint8_t *)off);
        CHECK(dr == 1 && g_pcap_seen == 1, "pcap_dispatch breakloop dr=%d seen=%ld", dr, (long)g_pcap_seen);
        g_pcap_seen = 0;
        int lr = pLoop(off, 0, pcap_cb_break, (uint8_t *)off);
        CHECK(lr == -2 && g_pcap_seen == 1, "pcap_loop breakloop lr=%d seen=%ld", lr, (long)g_pcap_seen);
        g_pcap_seen = 0;
        int nr = pDisp(off, 0, pcap_cb_count, NULL);
        CHECK(nr == 1 && g_pcap_seen == 1, "pcap_dispatch after breakloop nr=%d seen=%ld", nr, (long)g_pcap_seen);
        pClose(off);
    }

    /* H13R-16: pcap_dump TOCTOU on h->caplen near guard page */
    char pcap_race[600];
    snprintf(pcap_race, sizeof(pcap_race), "%s\\race.pcap", g_tmp_dir_a);
    void *dmp2 = pDumpOpen(dead, pcap_race);
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(dmp2 && pages, "pcap_dump race setup");
    if (dmp2 && pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        uint8_t *sp = pages + 4096 - 16;
        memset(sp, 0xAB, 16);
        volatile pcap_pkthdr_T rh = { { 1, 2 }, 16, 16 };
        struct cb_flip_ctx fc = { (volatile DWORD *)&rh.caplen, 16, 0x7FFFFFFFu, 0 };
        HANDLE th = CreateThread(NULL, 0, cb_flipper, &fc, 0, NULL);
        for (int i = 0; i < 1000; i++) {
            rh.caplen = 16;
            pDump((uint8_t *)dmp2, (const pcap_pkthdr_T *)&rh, sp);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        pDumpClose(dmp2);
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    pClose(dead);
}

/* ================================================================== H13R-15: nsi */

typedef struct {
    USHORT Length;
    ULONG Type;
    GUID Guid;
} NPI_MODULEID_T;

static const NPI_MODULEID_T kNpiIpv4 = {
    24, 1, { 0xeb004a00u, 0x9b1au, 0x11d4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
};

static void WINAPI nsi_cb_raise(void *ctx, void *key, void *param, DWORD type)
{
    (void)ctx; (void)key; (void)param; (void)type;
    RaiseException(0xE0001015u, 0, 0, NULL);
}

struct nsi_arg {
    DWORD (WINAPI *fn)(const NPI_MODULEID_T *, DWORD, void *, void *, BOOLEAN, HANDLE *);
    HANDLE *out_h;
};
static void call_nsi_reg(void *a)
{
    struct nsi_arg *x = (struct nsi_arg *)a;
    x->fn(&kNpiIpv4, 16 /* NSI_IP_ROUTE_TABLE */, (void *)nsi_cb_raise, NULL, TRUE, x->out_h);
}

static void test_h13r15_nsi(void)
{
    HMODULE h = LoadLibraryW(L"nsi.dll");
    CHECK(h != NULL, "LoadLibrary nsi");
    if (!h) return;

    DWORD (WINAPI *pReg)(const NPI_MODULEID_T *, DWORD, void *, void *, BOOLEAN, HANDLE *) =
        (void *)GetProcAddress(h, "NsiRegisterChangeNotification");
    DWORD (WINAPI *pDereg)(const NPI_MODULEID_T *, DWORD, HANDLE) =
        (void *)GetProcAddress(h, "NsiDeregisterChangeNotification");
    CHECK(pReg && pDereg, "nsi exports");
    if (!pReg || !pDereg) return;

    /* 15a: non-executable callback rejected with ERROR_INVALID_PARAMETER (87) */
    void *nx = alloc_nonexec_code_buf();
    CHECK(nx != NULL, "alloc_nonexec_code_buf nsi");
    if (nx) {
        HANDLE nh = NULL;
        DWORD r = pReg(&kNpiIpv4, 16, nx, NULL, TRUE, &nh);
        CHECK(r == ERROR_INVALID_PARAMETER, "NsiRegisterChangeNotification NX r=%lu", (unsigned long)r);
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* 15b: SEH in initial notification unwinds cleanly and handle can be deregistered */
    HANDLE nh = NULL;
    struct nsi_arg na = { pReg, &nh };
    struct seh_ctx ctx = { 0 };
    int caught = seh_call(call_nsi_reg, &na, &ctx);
    CHECK(caught == 1 && ctx.code == 0xE0001015u, "NSI initial cb SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    if (nh) CHECK(pDereg(&kNpiIpv4, 16, nh) == ERROR_SUCCESS, "NsiDeregisterChangeNotification after SEH");
}

/* ================================================================== H13R-17: tapi32 */

typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumProviders, dwProviderListSize, dwProviderListOffset;
} LINEPROVIDERLIST_T;

typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumLocations, dwLocationListSize, dwLocationListOffset, dwCurrentLocationID;
    DWORD dwNumCards, dwCardListSize, dwCardListOffset, dwCurrentPreferredCardID;
} LINETRANSLATECAPS_T;

typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumCountries, dwCountryListSize, dwCountryListOffset;
} LINECOUNTRYLIST_T;

static void test_h13r17_tapi32_toctou(void)
{
    HMODULE h = LoadLibraryW(L"tapi32.dll");
    CHECK(h != NULL, "LoadLibrary tapi32");
    if (!h) return;

    LONG (WINAPI *pProvW)(DWORD, LINEPROVIDERLIST_T *) = (void *)GetProcAddress(h, "lineGetProviderListW");
    LONG (WINAPI *pCapsW)(HANDLE, DWORD, LINETRANSLATECAPS_T *) = (void *)GetProcAddress(h, "lineGetTranslateCapsW");
    LONG (WINAPI *pCtryW)(DWORD, DWORD, LINECOUNTRYLIST_T *) = (void *)GetProcAddress(h, "lineGetCountryW");
    CHECK(pProvW && pCapsW && pCtryW, "tapi32 exports");
    if (!pProvW || !pCapsW || !pCtryW) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc tapi32 pages");
    if (!pages) return;
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* Place each header flush against PAGE_NOACCESS and flip dwTotalSize between sizeof(hdr) and 4096 */
    LINEPROVIDERLIST_T *pl = (LINEPROVIDERLIST_T *)(pages + 4096 - sizeof(LINEPROVIDERLIST_T));
    pl->dwTotalSize = sizeof(*pl);
    struct cb_flip_ctx fc = { (volatile DWORD *)&pl->dwTotalSize, sizeof(*pl), 4096, 0 };
    HANDLE th = CreateThread(NULL, 0, cb_flipper, &fc, 0, NULL);
    for (int i = 0; i < 3000; i++) {
        pl->dwTotalSize = sizeof(*pl);
        pProvW(0x00020000u, pl);
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    LINETRANSLATECAPS_T *tc = (LINETRANSLATECAPS_T *)(pages + 4096 - sizeof(LINETRANSLATECAPS_T));
    tc->dwTotalSize = sizeof(*tc);
    struct cb_flip_ctx fc2 = { (volatile DWORD *)&tc->dwTotalSize, sizeof(*tc), 4096, 0 };
    th = CreateThread(NULL, 0, cb_flipper, &fc2, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        tc->dwTotalSize = sizeof(*tc);
        pCapsW(NULL, 0x00020000u, tc);
    }
    InterlockedExchange(&fc2.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    LINECOUNTRYLIST_T *cl = (LINECOUNTRYLIST_T *)(pages + 4096 - sizeof(LINECOUNTRYLIST_T));
    cl->dwTotalSize = sizeof(*cl);
    struct cb_flip_ctx fc3 = { (volatile DWORD *)&cl->dwTotalSize, sizeof(*cl), 4096, 0 };
    th = CreateThread(NULL, 0, cb_flipper, &fc3, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        cl->dwTotalSize = sizeof(*cl);
        pCtryW(1, 0x00020000u, cl);
    }
    InterlockedExchange(&fc3.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H13R-19: advpack RegisterOCX SEH unwind */

static BOOL write_tiny_ocx_dll(const WCHAR *path, uint32_t sec_chars, const char *export_name)
{
    /* Minimal valid PE32/PE32+ DLL (1024 bytes: 0x200 headers + 0x200 .text section at RVA 0x1000)
     * exporting `export_name` at RVA 0x1000: xor eax, eax; mov eax, [eax] (AV -> SEH!). */
    uint8_t img[0x400];
    memset(img, 0, sizeof(img));

    /* DOS header */
    img[0] = 'M'; img[1] = 'Z';
    uint32_t pe_off = 0x80;
    memcpy(img + 0x3c, &pe_off, 4);

    /* PE signature + COFF header */
    uint8_t *pe = img + pe_off;
    pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
#ifdef __x86_64__
    uint16_t machine = 0x8664;
    uint16_t opt_sz = 0xF0;
    uint16_t magic = 0x020B; /* PE32+ */
    uint16_t chars = 0x2022; /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
#else
    uint16_t machine = 0x014C;
    uint16_t opt_sz = 0xE0;
    uint16_t magic = 0x010B; /* PE32 */
    uint16_t chars = 0x2102; /* EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL */
#endif
    uint16_t nsec = 1;
    memcpy(pe + 4, &machine, 2);
    memcpy(pe + 6, &nsec, 2);
    memcpy(pe + 20, &opt_sz, 2);
    memcpy(pe + 22, &chars, 2);

    /* Optional header */
    uint8_t *opt = pe + 24;
    memcpy(opt + 0, &magic, 2);
    uint32_t sec_align = 0x1000, file_align = 0x200, img_sz = 0x2000, hdr_sz = 0x200;
    uint16_t subsys = 3, os_maj = 6;
    uint32_t num_dirs = 16;
#ifdef __x86_64__
    uint64_t img_base = 0x180000000ULL;
    memcpy(opt + 24, &img_base, 8);
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 40, &os_maj, 2);
    memcpy(opt + 48, &os_maj, 2);
    memcpy(opt + 56, &img_sz, 4);
    memcpy(opt + 60, &hdr_sz, 4);
    memcpy(opt + 68, &subsys, 2);
    memcpy(opt + 108, &num_dirs, 4);
    /* Export directory: RVA 0x1020, size 0x80 */
    uint32_t exp_rva = 0x1020, exp_sz = 0x80;
    memcpy(opt + 112, &exp_rva, 4);
    memcpy(opt + 116, &exp_sz, 4);
#else
    uint32_t img_base = 0x10000000u;
    memcpy(opt + 28, &img_base, 4);
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 40, &os_maj, 2);
    memcpy(opt + 48, &os_maj, 2);
    memcpy(opt + 56, &img_sz, 4);
    memcpy(opt + 60, &hdr_sz, 4);
    memcpy(opt + 68, &subsys, 2);
    memcpy(opt + 92, &num_dirs, 4);
    uint32_t exp_rva = 0x1020, exp_sz = 0x80;
    memcpy(opt + 96, &exp_rva, 4);
    memcpy(opt + 100, &exp_sz, 4);
#endif

    /* Section header: .text at RVA 0x1000, raw 0x200 */
    uint8_t *sh = opt + opt_sz;
    memcpy(sh, ".text\0\0\0", 8);
    uint32_t v_sz = 0x200, v_addr = 0x1000, r_sz = 0x200, r_ptr = 0x200;
    memcpy(sh + 8, &v_sz, 4);
    memcpy(sh + 12, &v_addr, 4);
    memcpy(sh + 16, &r_sz, 4);
    memcpy(sh + 20, &r_ptr, 4);
    memcpy(sh + 36, &sec_chars, 4);

    /* .text body at file offset 0x200 (RVA 0x1000) */
    uint8_t *sec = img + 0x200;
    /* RVA 0x1000: DllRegisterServer -> trigger STATUS_ACCESS_VIOLATION (0xC0000005) */
#ifdef __x86_64__
    /* 48 31 c0 (xor rax,rax); 8b 00 (mov eax,[rax]); c3 (ret) */
    sec[0] = 0x48; sec[1] = 0x31; sec[2] = 0xC0; sec[3] = 0x8B; sec[4] = 0x00; sec[5] = 0xC3;
#else
    /* 31 c0 (xor eax,eax); 8b 00 (mov eax,[eax]); c3 (ret) */
    sec[0] = 0x31; sec[1] = 0xC0; sec[2] = 0x8B; sec[3] = 0x00; sec[4] = 0xC3;
#endif
    /* Export directory at RVA 0x1020 (sec + 0x20) */
    uint8_t *ed = sec + 0x20;
    uint32_t name_rva = 0x1060, ord_base = 1, n_funcs = 1, n_names = 1;
    uint32_t eat_rva = 0x1048, ent_rva = 0x104C, eot_rva = 0x1050;
    memcpy(ed + 12, &name_rva, 4);
    memcpy(ed + 16, &ord_base, 4);
    memcpy(ed + 20, &n_funcs, 4);
    memcpy(ed + 24, &n_names, 4);
    memcpy(ed + 28, &eat_rva, 4);
    memcpy(ed + 32, &ent_rva, 4);
    memcpy(ed + 36, &eot_rva, 4);
    uint32_t fn_rva = 0x1000, sym_rva = 0x1070;
    uint16_t ord0 = 0;
    memcpy(sec + 0x48, &fn_rva, 4);
    memcpy(sec + 0x4C, &sym_rva, 4);
    memcpy(sec + 0x50, &ord0, 2);
    memcpy(sec + 0x60, "ocx_seh.dll", 12);
    size_t elen = strlen(export_name);
    if (elen > 30) elen = 30;
    memcpy(sec + 0x70, export_name, elen + 1);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, sizeof(img), &wr, NULL) && wr == sizeof(img);
    CloseHandle(hf);
    return ok;
}

struct ocx_arg {
    LONG (WINAPI *pRegOcx)(HANDLE, HANDLE, const char *, INT);
    const char *path_a;
    const WCHAR *path_w;
};
static void call_reg_ocx(void *a)
{
    struct ocx_arg *x = (struct ocx_arg *)a;
    x->pRegOcx(NULL, NULL, x->path_a, 0);
}
static DWORD WINAPI ocx_thread_fn(void *a)
{
    struct ocx_arg *x = (struct ocx_arg *)a;
    struct seh_ctx ctx = { 0 };
    int caught = seh_call(call_reg_ocx, x, &ctx);
    CHECK(caught == 1 && ctx.code == STATUS_ACCESS_VIOLATION,
          "RegisterOCX SEH caught=%d code=0x%lx", caught, (unsigned long)ctx.code);
    /* DLL must have been freed by UnwindUndo */
    CHECK(GetModuleHandleW(x->path_w) == NULL, "RegisterOCX unloaded DLL on SEH unwind");
    /* tt_ole_scope STA init must have been unwound so COINIT_MULTITHREADED succeeds with S_OK */
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK, "CoInitializeEx(MTA) after RegisterOCX unwind hr=0x%lx (want S_OK)", (unsigned long)hr);
    if (SUCCEEDED(hr)) CoUninitialize();
    return 0;
}

static void test_h13r19_advpack_ocx_unwind(void)
{
    HMODULE h = LoadLibraryW(L"advpack.dll");
    CHECK(h != NULL, "LoadLibrary advpack");
    if (!h) return;
    LONG (WINAPI *pRegOcx)(HANDLE, HANDLE, const char *, INT) = (void *)GetProcAddress(h, "RegisterOCX");
    CHECK(pRegOcx != NULL, "advpack RegisterOCX export");
    if (!pRegOcx) return;

    WCHAR dll_w[600], nx_dll_w[600], miss_dll_w[600];
    char dll_a[600], nx_dll_a[600], miss_dll_a[600];
    swprintf(dll_w, 600, L"%ls\\ocx_seh.dll", g_tmp_dir_w);
    snprintf(dll_a, sizeof(dll_a), "%s\\ocx_seh.dll", g_tmp_dir_a);
    swprintf(nx_dll_w, 600, L"%ls\\ocx_nx.dll", g_tmp_dir_w);
    snprintf(nx_dll_a, sizeof(nx_dll_a), "%s\\ocx_nx.dll", g_tmp_dir_a);
    swprintf(miss_dll_w, 600, L"%ls\\ocx_miss.dll", g_tmp_dir_w);
    snprintf(miss_dll_a, sizeof(miss_dll_a), "%s\\ocx_miss.dll", g_tmp_dir_a);
    CHECK(write_tiny_ocx_dll(dll_w, 0x60000020u /* CODE|EXEC|READ */, "DllRegisterServer"), "write tiny OCX DLL");
    CHECK(write_tiny_ocx_dll(nx_dll_w, 0x40000040u /* DATA|READ (non-exec) */, "DllRegisterServer"), "write NX OCX DLL");
    CHECK(write_tiny_ocx_dll(miss_dll_w, 0x60000020u, "NotDllRegister"), "write missing-export OCX DLL");

    /* R1-1: non-executable DllRegisterServer export & missing export return E_FAIL cleanly without crashing or leaking DLL/OLE */
    CHECK(pRegOcx(NULL, NULL, nx_dll_a, 0) == E_FAIL, "RegisterOCX NX export returns E_FAIL");
    CHECK(GetModuleHandleW(nx_dll_w) == NULL, "RegisterOCX unloaded NX DLL");
    CHECK(pRegOcx(NULL, NULL, miss_dll_a, 0) == E_FAIL, "RegisterOCX missing export returns E_FAIL");
    CHECK(GetModuleHandleW(miss_dll_w) == NULL, "RegisterOCX unloaded missing-export DLL");

    struct ocx_arg oa = { pRegOcx, dll_a, dll_w };
    HANDLE th = CreateThread(NULL, 0, ocx_thread_fn, &oa, 0, NULL);
    CHECK(th != NULL, "CreateThread ocx_thread");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
}

/* ================================================================== H13R-21: EINTR resilience */

struct susp_ctx {
    HANDLE target;
    volatile LONG stop;
};
static DWORD WINAPI suspend_pulser(void *arg)
{
    struct susp_ctx *s = (struct susp_ctx *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        if (SuspendThread(s->target) != (DWORD)-1) {
            ResumeThread(s->target);
        }
        Sleep(1);
    }
    return 0;
}

static void test_h13r21_eintr_resilience(void)
{
    HMODULE hwevt = LoadLibraryW(L"wevtapi.dll");
    HMODULE hldap = LoadLibraryW(L"wldap32.dll");
    CHECK(hwevt && hldap, "LoadLibrary wevtapi/wldap32");
    if (!hwevt || !hldap) return;

    BOOL (WINAPI *pEvtClear)(HANDLE, const WCHAR *, const WCHAR *, DWORD) =
        (void *)GetProcAddress(hwevt, "EvtClearLog");
    void *(__cdecl *pCldapOpen)(char *, ULONG) = (void *)GetProcAddress(hldap, "cldap_openA");
    ULONG (__cdecl *pLdapAbandon)(void *, ULONG) = (void *)GetProcAddress(hldap, "ldap_abandon");
    ULONG (__cdecl *pLdapUnbind)(void *) = (void *)GetProcAddress(hldap, "ldap_unbind");
    CHECK(pEvtClear && pCldapOpen && pLdapAbandon && pLdapUnbind, "wevtapi/wldap32 exports");
    if (!pEvtClear || !pCldapOpen || !pLdapAbandon || !pLdapUnbind) return;

    HANDLE self = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    struct susp_ctx sc = { self, 0 };
    HANDLE pulser = self ? CreateThread(NULL, 0, suspend_pulser, &sc, 0, NULL) : NULL;

    /* Rapid EvtClearLog on Application channel under SIGUSR1 suspend pulses */
    for (int i = 0; i < 40; i++) {
        CHECK(pEvtClear(NULL, L"Application", NULL, 0), "EvtClearLog iter %d failed le=%lu", i, (unsigned long)GetLastError());
    }

    /* Rapid CLDAP session + abandon under SIGUSR1 suspend pulses */
    void *ld = pCldapOpen("127.0.0.1", 389);
    if (ld) {
        for (int i = 0; i < 20; i++) pLdapAbandon(ld, (ULONG)(i + 1));
        pLdapUnbind(ld);
    }

    if (pulser) {
        InterlockedExchange(&sc.stop, 1);
        WaitForSingleObject(pulser, 2000);
        CloseHandle(pulser);
    }
    if (self) CloseHandle(self);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("FAIL: missing temp dir arg\n");
        return 1;
    }
    snprintf(g_tmp_dir_a, sizeof(g_tmp_dir_a), "%s", argv[1]);
    MultiByteToWideChar(CP_ACP, 0, g_tmp_dir_a, -1, g_tmp_dir_w, 512);

    test_h13r7_ndr_ext();
    test_h13r8_fullptr_race();
    test_h13r9_fifo_no_hang();
    test_h13r18_p2_inst_caps_toctou();
    test_h13r10_snmp_toctou();
    test_h13r14_snmp_offlock_handles();
    test_h13r11_16_wpcap();
    test_h13r15_nsi();
    test_h13r17_tapi32_toctou();
    test_h13r19_advpack_ocx_unwind();
    test_h13r21_eintr_resilience();

    if (g_fails) {
        printf("TEST_H13_W10C2_NDR_SNMP_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H13_W10C2_NDR_SNMP_1440 OK\n");
    return 0;
}
