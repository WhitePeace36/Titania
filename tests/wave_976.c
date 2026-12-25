/*
 * Wave 976: Deep Audit #9 Workstream A (RPC Runtime & COM/OLE32).
 *   1. RPC binding & client context handles: bogus/unmapped aligned pointers & freed handles rejected
 *      without SIGSEGV/UAF; concurrent RpcBindingFree stress frees exactly once.
 *   2. I_RpcFreePipeBuffer / I_RpcReallocPipeBuffer tracked in g_rpc_bufs (no double-free with
 *      I_RpcFreeBuffer, no freeing non-RPC guest buffers).
 *   3. COM FTM: 28-byte wire format with process secret + live entry tracking (no double-Release on
 *      repeated Unmarshal/ReleaseMarshalData, no SIGSEGV on corrupt stream -> CO_E_OBJNOTCONNECTED).
 *   4. IsAccelerator / OleTranslateAccelerator: huge cAccelEntries clamped to actual table size
 *      (no -fno-exceptions abort) and guest pointers probed.
 *   5. InternalIrotRegister / InternalIrotRevoke: guest pointer probes (header, abData, ft, out params)
 *      plus valid round-trip.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <rpc.h>
#include <ole2.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { g_checks++; if (!(cond)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void *g_noaccess, *g_readonly, *g_page_before_noaccess;

static volatile DWORD g_raised;
static volatile int g_expecting;
static LONG WINAPI veh_handler(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#define EXPECT_RAISE(code, stmt) do { g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; CHECK(g_raised == (DWORD)(code), "expected raise %#lx got %#lx", (unsigned long)(code), (unsigned long)g_raised); } while (0)

/* ================================================================== 1. RPC binding & context handles */
typedef struct {
    RPC_BINDING_HANDLE h;
    HANDLE start_ev;
    volatile LONG *ok_count;
    volatile LONG *inv_count;
} FreeRaceArg;

static DWORD WINAPI free_race_proc(void *p)
{
    FreeRaceArg *a = (FreeRaceArg *)p;
    RPC_BINDING_HANDLE local = a->h;
    WaitForSingleObject(a->start_ev, INFINITE);
    RPC_STATUS st = RpcBindingFree(&local);
    if (st == RPC_S_OK) InterlockedIncrement(a->ok_count);
    else if (st == RPC_S_INVALID_BINDING) InterlockedIncrement(a->inv_count);
    return 0;
}

typedef struct {
    RPC_BINDING_HANDLE h;
    volatile LONG stop;
} QueryRaceArg;

static DWORD WINAPI query_race_proc(void *p)
{
    QueryRaceArg *a = (QueryRaceArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        RPC_WSTR sb = NULL;
        if (RpcBindingToStringBindingW(a->h, &sb) == RPC_S_OK && sb)
            RpcStringFreeW(&sb);
    }
    return 0;
}

static void test_rpc_handles(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "load rpcrt4");
    if (!rpc) return;

    /* Aligned unmapped / NOACCESS bogus binding handles must never SIGSEGV */
    RPC_BINDING_HANDLE bogus_list[2] = { g_noaccess, (RPC_BINDING_HANDLE)(ULONG_PTR)0x12340000u };
    for (int i = 0; i < 2; i++) {
        RPC_BINDING_HANDLE b = bogus_list[i];
        RPC_WSTR sb = (RPC_WSTR)(ULONG_PTR)0x1;
        RPC_BINDING_HANDLE copy = NULL;
        GUID g = { 1, 2, 3, { 4,5,6,7,8,9,10,11 } };
        CHECK(RpcBindingToStringBindingW(b, &sb) == RPC_S_INVALID_BINDING, "ToString bogus[%d]", i);
        CHECK(RpcBindingCopy(b, &copy) == RPC_S_INVALID_BINDING && copy == NULL, "Copy bogus[%d]", i);
        CHECK(RpcBindingReset(b) == RPC_S_INVALID_BINDING, "Reset bogus[%d]", i);
        CHECK(RpcBindingSetObject(b, &g) == RPC_S_INVALID_BINDING, "SetObject bogus[%d]", i);
        CHECK(RpcBindingFree(&b) == RPC_S_INVALID_BINDING, "Free bogus[%d]", i);
    }

    /* Freed binding handle rejected on reuse and double-free */
    RPC_BINDING_HANDLE h = NULL;
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:[w976_ep]", &h) == RPC_S_OK && h != NULL, "FromString");
    RPC_BINDING_HANDLE saved = h;
    RPC_WSTR sb = NULL;
    CHECK(RpcBindingToStringBindingW(h, &sb) == RPC_S_OK && sb != NULL, "ToString valid");
    if (sb) RpcStringFreeW(&sb);
    /* Bad caller pointers probed before binding_acquire / b->lock */
    CHECK(RpcBindingCopy(h, (RPC_BINDING_HANDLE *)g_readonly) == RPC_S_INVALID_ARG, "Copy readonly dst");
    CHECK(RpcBindingSetObject(h, (UUID *)g_noaccess) == RPC_S_INVALID_ARG, "SetObject bad obj");
    CHECK(RpcBindingInqObject(h, (UUID *)g_readonly) == RPC_S_INVALID_ARG, "InqObject readonly obj");
    {
        typedef LONG (WINAPI *pfn_InqLocalPid)(void *, ULONG *);
        pfn_InqLocalPid pPid = (pfn_InqLocalPid)(void *)GetProcAddress(rpc, "I_RpcBindingInqLocalClientPID");
        CHECK(pPid && pPid(h, (ULONG *)g_readonly) == RPC_S_INVALID_ARG, "InqLocalClientPID readonly pid");
    }
    CHECK(RpcBindingFree(&h) == RPC_S_OK && h == NULL, "Free valid");
    CHECK(RpcBindingToStringBindingW(saved, &sb) == RPC_S_INVALID_BINDING, "ToString freed");
    CHECK(RpcBindingFree(&saved) == RPC_S_INVALID_BINDING, "double Free");

    /* Concurrent RpcBindingFree stress: exactly 1 of 4 threads succeeds per handle */
    for (int iter = 0; iter < 40; iter++) {
        RPC_BINDING_HANDLE bh = NULL;
        CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:[w976_race]", &bh) == RPC_S_OK && bh, "race FromString");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        volatile LONG ok_cnt = 0, inv_cnt = 0;
        FreeRaceArg arg = { bh, ev, &ok_cnt, &inv_cnt };
        QueryRaceArg qarg = { bh, 0 };
        HANDLE qt = CreateThread(NULL, 0, query_race_proc, &qarg, 0, NULL);
        HANDLE th[4];
        for (int t = 0; t < 4; t++) th[t] = CreateThread(NULL, 0, free_race_proc, &arg, 0, NULL);
        SetEvent(ev);
        WaitForMultipleObjects(4, th, TRUE, INFINITE);
        InterlockedExchange(&qarg.stop, 1);
        WaitForSingleObject(qt, INFINITE);
        CloseHandle(qt);
        for (int t = 0; t < 4; t++) CloseHandle(th[t]);
        CloseHandle(ev);
        CHECK(ok_cnt == 1 && inv_cnt == 3, "iter %d: ok=%ld inv=%ld", iter, (long)ok_cnt, (long)inv_cnt);
    }

    /* Bogus client context handles must never SIGSEGV */
    typedef void (WINAPI *pfn_RpcSsDestroyClientContext)(void **);
    typedef LONG (WINAPI *pfn_RpcSmDestroyClientContext)(void **);
    typedef void *(WINAPI *pfn_NDRCContextBinding)(void *);
    pfn_RpcSsDestroyClientContext pSsDestroy = (pfn_RpcSsDestroyClientContext)(void *)GetProcAddress(rpc, "RpcSsDestroyClientContext");
    pfn_RpcSmDestroyClientContext pSmDestroy = (pfn_RpcSmDestroyClientContext)(void *)GetProcAddress(rpc, "RpcSmDestroyClientContext");
    pfn_NDRCContextBinding pCctxBind = (pfn_NDRCContextBinding)(void *)GetProcAddress(rpc, "NDRCContextBinding");
    CHECK(pSsDestroy && pSmDestroy && pCctxBind, "resolve cctx apis");
    if (pSsDestroy && pSmDestroy && pCctxBind) {
        void *c1 = g_noaccess;
        pSsDestroy(&c1);
        CHECK(c1 == NULL, "RpcSsDestroyClientContext cleared bogus ptr");
        void *c2 = g_noaccess;
        CHECK(pSmDestroy(&c2) == RPC_X_SS_CONTEXT_MISMATCH, "RpcSmDestroyClientContext bogus NOACCESS");
        void *c3 = (void *)(ULONG_PTR)0x12340000u;
        CHECK(pSmDestroy(&c3) == RPC_X_SS_CONTEXT_MISMATCH, "RpcSmDestroyClientContext bogus aligned");
        EXPECT_RAISE(RPC_X_SS_CONTEXT_MISMATCH, (void)pCctxBind(g_noaccess));
        EXPECT_RAISE(RPC_X_SS_CONTEXT_MISMATCH, (void)pCctxBind((void *)(ULONG_PTR)0x12340000u));
    }
}

/* ================================================================== 2. I_RpcFreePipeBuffer / Realloc */
static void test_rpc_pipe_buffers(void)
{
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryW(rpcrt4.dll) gle=%lu", (unsigned long)GetLastError());
    if (!rpc) return;
    typedef RPC_STATUS (WINAPI *pfn_GetBuf)(PRPC_MESSAGE);
    typedef RPC_STATUS (WINAPI *pfn_FreeBuf)(PRPC_MESSAGE);
    typedef void (WINAPI *pfn_FreePipe)(PRPC_MESSAGE);
    typedef RPC_STATUS (WINAPI *pfn_ReallocPipe)(PRPC_MESSAGE, unsigned int);
    pfn_GetBuf pGet = (pfn_GetBuf)(void *)GetProcAddress(rpc, "I_RpcGetBuffer");
    pfn_FreeBuf pFree = (pfn_FreeBuf)(void *)GetProcAddress(rpc, "I_RpcFreeBuffer");
    pfn_FreePipe pFreePipe = (pfn_FreePipe)(void *)GetProcAddress(rpc, "I_RpcFreePipeBuffer");
    pfn_ReallocPipe pRealloc = (pfn_ReallocPipe)(void *)GetProcAddress(rpc, "I_RpcReallocPipeBuffer");
    CHECK(pGet && pFree && pFreePipe && pRealloc, "resolve pipe buf apis");
    if (!pGet || !pFree || !pFreePipe || !pRealloc) return;

    RPC_BINDING_HANDLE h = NULL;
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:[w976_pipe]", &h) == RPC_S_OK && h, "pipe binding");
    RPC_MESSAGE msg;
    memset(&msg, 0, sizeof msg);
    msg.Handle = h;
    msg.BufferLength = 32;
    CHECK(pGet(&msg) == RPC_S_OK && msg.Buffer != NULL, "I_RpcGetBuffer");
    memset(msg.Buffer, 0x5A, 32);

    /* Realloc via pipe buffer API preserves data and updates tracking */
    CHECK(pRealloc(&msg, 96) == RPC_S_OK && msg.Buffer != NULL && msg.BufferLength == 96, "I_RpcReallocPipeBuffer");
    CHECK(((unsigned char *)msg.Buffer)[0] == 0x5A && ((unsigned char *)msg.Buffer)[31] == 0x5A, "realloc kept bytes");

    /* Free via pipe API, then pass stale pointer to I_RpcFreeBuffer -> must NOT double-free */
    void *stale = msg.Buffer;
    pFreePipe(&msg);
    CHECK(msg.Buffer == NULL && msg.BufferLength == 0, "I_RpcFreePipeBuffer cleared");
    msg.Buffer = stale;
    msg.BufferLength = 96;
    CHECK(pFree(&msg) == RPC_S_OK, "I_RpcFreeBuffer after I_RpcFreePipeBuffer safe");

    /* Non-RPC guest stack buffer passed to I_RpcFreePipeBuffer must NOT be passed to heap free */
    unsigned char stack_buf[32];
    memset(stack_buf, 0xCC, sizeof stack_buf);
    msg.Buffer = stack_buf;
    msg.BufferLength = sizeof stack_buf;
    pFreePipe(&msg);
    CHECK(msg.Buffer == NULL && stack_buf[0] == 0xCC, "I_RpcFreePipeBuffer ignored non-RPC buffer");

    RpcBindingFree(&h);
}

/* ================================================================== 3. COM FTM safety */
typedef struct FtmObj FtmObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FtmObj *, REFIID, void **);
    ULONG (WINAPI *AddRef)(FtmObj *);
    ULONG (WINAPI *Release)(FtmObj *);
} FtmObjVtbl;
struct FtmObj { const FtmObjVtbl *lpVtbl; LONG refs; IUnknown *ftm; };

static HRESULT WINAPI ftm_qi(FtmObj *o, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = o; InterlockedIncrement(&o->refs); return S_OK; }
    if (o->ftm && IsEqualIID(iid, &IID_IMarshal)) return IUnknown_QueryInterface(o->ftm, iid, out);
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ftm_addref(FtmObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI ftm_release(FtmObj *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static const FtmObjVtbl g_ftm_vtbl = { ftm_qi, ftm_addref, ftm_release };

static void rewind_st(IStream *s)
{
    LARGE_INTEGER z;
    z.QuadPart = 0;
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
}

static void test_com_ftm(void)
{
    FtmObj obj = { &g_ftm_vtbl, 1, NULL };
    IUnknown *ftm = NULL;
    CHECK(CoCreateFreeThreadedMarshaler((IUnknown *)&obj, &ftm) == S_OK && ftm, "CoCreateFreeThreadedMarshaler");
    obj.ftm = ftm;

    IMarshal *im = NULL;
    CHECK(IUnknown_QueryInterface(ftm, &IID_IMarshal, (void **)&im) == S_OK && im, "QI IMarshal");
    DWORD sz = 0;
    CHECK(IMarshal_GetMarshalSizeMax(im, &IID_IUnknown, &obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz) == S_OK && sz == 28,
          "FTM GetMarshalSizeMax=%lu want 28", (unsigned long)sz);
    IMarshal_Release(im);
    CHECK(obj.refs == 1, "refs after IMarshal release=%ld", (long)obj.refs);

    /* Normal marshal: unmarshal once succeeds, second unmarshal & release both fail with CO_E_OBJNOTCONNECTED and no extra Release */
    IStream *st = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK && st, "CreateStreamOnHGlobal");
    CHECK(CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && obj.refs == 2,
          "FTM CoMarshalInterface NORMAL refs=%ld", (long)obj.refs);

    /* Verify OBJREF payload layout: *(void**)(data + 48 + 4) == &obj */
    HGLOBAL hg = NULL;
    CHECK(GetHGlobalFromStream(st, &hg) == S_OK && hg, "GetHGlobalFromStream");
    unsigned char *raw = (unsigned char *)GlobalLock(hg);
    void *wire_ptr = NULL;
    memcpy(&wire_ptr, raw + 48 + 4, sizeof wire_ptr);
    CHECK(wire_ptr == &obj, "FTM wire ptr matches");
    GlobalUnlock(hg);

    rewind_st(st);
    void *out = NULL;
    CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &out) == S_OK && out == &obj && obj.refs == 2,
          "FTM 1st Unmarshal refs=%ld", (long)obj.refs);
    IUnknown_Release((IUnknown *)out);
    CHECK(obj.refs == 1, "refs after caller release=%ld", (long)obj.refs);

    /* Second Unmarshal on already-consumed NORMAL stream -> Win11 26100 FTM parity (ole32:marshal ok 1184,
     * commit 014b7360d): QI + Release returns S_OK with out == &obj and leaves refs unchanged */
    rewind_st(st);
    out = (void *)(ULONG_PTR)1;
    CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &out) == S_OK && out == &obj && obj.refs == 1,
          "FTM 2nd Unmarshal refs=%ld", (long)obj.refs);

    /* ReleaseMarshalData on already-consumed NORMAL stream -> CO_E_OBJNOTCONNECTED, refs unchanged */
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == CO_E_OBJNOTCONNECTED && obj.refs == 1,
          "FTM ReleaseMarshalData after consume refs=%ld", (long)obj.refs);

    /* Marshal again + double ReleaseMarshalData -> first S_OK, second CO_E_OBJNOTCONNECTED, no double-Release */
    rewind_st(st);
    CHECK(CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && obj.refs == 2,
          "FTM 2nd Marshal refs=%ld", (long)obj.refs);
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1, "FTM 1st ReleaseMarshalData refs=%ld", (long)obj.refs);
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == CO_E_OBJNOTCONNECTED && obj.refs == 1, "FTM 2nd ReleaseMarshalData refs=%ld", (long)obj.refs);

    /* Corrupt FTM stream (bogus object pointer & bad secret) -> CO_E_OBJNOTCONNECTED, no SIGSEGV */
    rewind_st(st);
    CHECK(CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK && obj.refs == 2,
          "FTM marshal for corrupt test");
    unsigned char saved_blob[76];
    raw = (unsigned char *)GlobalLock(hg);
    memcpy(saved_blob, raw, sizeof saved_blob);
    /* Corrupt object pointer to NOACCESS address while keeping valid process secret */
    unsigned long long bad_ptr = (unsigned long long)(ULONG_PTR)g_noaccess;
    memcpy(raw + 48 + 4, &bad_ptr, sizeof bad_ptr);
    GlobalUnlock(hg);

    rewind_st(st);
    out = NULL;
    CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &out) == CO_E_OBJNOTCONNECTED && out == NULL, "FTM corrupt ptr unmarshal");
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == CO_E_OBJNOTCONNECTED, "FTM corrupt ptr release");

    /* Corrupt secret while keeping valid object pointer */
    raw = (unsigned char *)GlobalLock(hg);
    memcpy(raw, saved_blob, sizeof saved_blob);
    raw[48 + 12] ^= 0xFF;
    GlobalUnlock(hg);
    rewind_st(st);
    CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &out) == CO_E_OBJNOTCONNECTED && out == NULL, "FTM bad secret unmarshal");
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == CO_E_OBJNOTCONNECTED, "FTM bad secret release");

    /* Restore valid blob and cleanly release it */
    raw = (unsigned char *)GlobalLock(hg);
    memcpy(raw, saved_blob, sizeof saved_blob);
    GlobalUnlock(hg);
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1, "FTM restore & release refs=%ld", (long)obj.refs);

    /* TABLESTRONG: multiple unmarshals succeed, ReleaseMarshalData consumes once */
    rewind_st(st);
    CHECK(CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG) == S_OK && obj.refs == 2,
          "FTM TABLESTRONG marshal");
    for (int k = 0; k < 2; k++) {
        rewind_st(st);
        out = NULL;
        CHECK(CoUnmarshalInterface(st, &IID_IUnknown, &out) == S_OK && out == &obj && obj.refs == 3, "FTM TABLESTRONG unmarshal %d", k);
        IUnknown_Release((IUnknown *)out);
    }
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == S_OK && obj.refs == 1, "FTM TABLESTRONG release");
    rewind_st(st);
    CHECK(CoReleaseMarshalData(st) == CO_E_OBJNOTCONNECTED && obj.refs == 1, "FTM TABLESTRONG 2nd release");

    IStream_Release(st);
    obj.ftm = NULL;
    CHECK(IUnknown_Release(ftm) == 0, "release FTM");
}

/* ================================================================== 4. IsAccelerator / OleTranslateAccelerator */
static void test_accelerator_bounds(void)
{
    ACCEL ac = { FVIRTKEY, VK_F5, 1001 };
    HACCEL ha = CreateAcceleratorTableW(&ac, 1);
    CHECK(ha != NULL, "CreateAcceleratorTableW");
    if (!ha) return;

    MSG msg;
    memset(&msg, 0, sizeof msg);
    msg.message = WM_KEYDOWN;
    msg.wParam = VK_F5;
    WORD cmd = 0;

    /* Huge count must clamp to actual table size instead of OOM-aborting std::vector */
    CHECK(IsAccelerator(ha, 0x7fffffff, &msg, &cmd) == TRUE && cmd == 1001, "IsAccelerator(0x7fffffff) cmd=%u", (unsigned)cmd);
    CHECK(IsAccelerator(ha, 0x7fffffff, (LPMSG)g_noaccess, &cmd) == FALSE, "IsAccelerator bad msg");
    CHECK(IsAccelerator(ha, 1, &msg, (WORD *)g_readonly) == FALSE, "IsAccelerator readonly cmd");

    /* OleTranslateAccelerator probes info/msg and clamps huge cAccelEntries */
    MSG nomatch = msg;
    nomatch.wParam = VK_F6;
    OLEINPLACEFRAMEINFO info;
    memset(&info, 0, sizeof info);
    info.cb = sizeof info;
    info.haccel = ha;
    info.cAccelEntries = 0x80000000u;
    CHECK(OleTranslateAccelerator((IOleInPlaceFrame *)(ULONG_PTR)0x1000, (LPOLEINPLACEFRAMEINFO)g_noaccess, &nomatch) == E_INVALIDARG,
          "OleTranslateAccelerator bad info");
    CHECK(OleTranslateAccelerator((IOleInPlaceFrame *)(ULONG_PTR)0x1000, &info, (LPMSG)g_noaccess) == E_INVALIDARG,
          "OleTranslateAccelerator bad msg");
    CHECK(OleTranslateAccelerator((IOleInPlaceFrame *)(ULONG_PTR)0x1000, &info, &nomatch) == S_FALSE,
          "OleTranslateAccelerator huge cAccelEntries no abort");

    DestroyAcceleratorTable(ha);
}

/* ================================================================== 5. InternalIrotRegister / Revoke */
typedef struct { ULONG ulCntData; BYTE abData[16]; } TestIrotBlob;
typedef HRESULT (WINAPI *pfn_InternalIrotRegister)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
typedef HRESULT (WINAPI *pfn_InternalIrotRevoke)(DWORD, void **, void **, void **);

static void test_internal_irot(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "load combase");
    if (!cb) return;
    pfn_InternalIrotRegister pReg = (pfn_InternalIrotRegister)(void *)GetProcAddress(cb, "InternalIrotRegister");
    pfn_InternalIrotRevoke pRev = (pfn_InternalIrotRevoke)(void *)GetProcAddress(cb, "InternalIrotRevoke");
    CHECK(pReg && pRev, "resolve InternalIrotRegister/Revoke");
    if (!pReg || !pRev) return;

    TestIrotBlob key = { 4, { 'k','9','7','6' } };
    TestIrotBlob obj = { 4, { 'o','b','j','1' } };
    TestIrotBlob mk  = { 4, { 'm','k','r','1' } };
    FILETIME ft = { 100, 200 };
    DWORD cookie = 0;
    void *ctxt = NULL;

    /* Bad guest pointers in InternalIrotRegister */
    CHECK(pReg(g_noaccess, &obj, &mk, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg bad mk_data");
    CHECK(pReg(&key, g_noaccess, &mk, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg bad obj");
    CHECK(pReg(&key, &obj, g_noaccess, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg bad mk");
    CHECK(pReg(&key, &obj, &mk, (const FILETIME *)g_noaccess, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg bad ft");
    CHECK(pReg(&key, &obj, &mk, &ft, 0, (DWORD *)g_readonly, &ctxt) == E_INVALIDARG, "IrotReg readonly cookie");
    CHECK(pReg(&key, &obj, &mk, &ft, 0, &cookie, (void **)g_readonly) == E_INVALIDARG, "IrotReg readonly ctxt");

    /* Valid header abutting NOACCESS page with ulCntData spilling into NOACCESS page */
    ULONG *edge = (ULONG *)((unsigned char *)g_page_before_noaccess + 4096 - sizeof(ULONG));
    *edge = 64;
    CHECK(pReg(edge, &obj, &mk, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg mk_data abData OOB");
    CHECK(pReg(&key, edge, &mk, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg obj abData OOB");
    CHECK(pReg(&key, &obj, edge, &ft, 0, &cookie, &ctxt) == E_INVALIDARG, "IrotReg mk abData OOB");

    /* Bad guest pointers in InternalIrotRevoke */
    void *out_obj = NULL, *out_mk = NULL;
    CHECK(pRev(1, (void **)g_readonly, &out_obj, &out_mk) == E_INVALIDARG, "IrotRev readonly ctxt");
    CHECK(pRev(1, &ctxt, (void **)g_readonly, &out_mk) == E_INVALIDARG, "IrotRev readonly obj");
    CHECK(pRev(1, &ctxt, &out_obj, (void **)g_readonly) == E_INVALIDARG, "IrotRev readonly mk");

    /* Valid round-trip */
    CHECK(pReg(&key, &obj, &mk, &ft, 0, &cookie, &ctxt) == S_OK && cookie != 0 && ctxt != NULL, "IrotReg valid");
    CHECK(pRev(cookie, &ctxt, &out_obj, &out_mk) == S_OK && ctxt == NULL && out_obj != NULL && out_mk != NULL, "IrotRev valid");
    if (out_obj) CoTaskMemFree(out_obj);
    if (out_mk) CoTaskMemFree(out_mk);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    /* Two adjacent pages: first RW (g_page_before_noaccess), second NOACCESS (g_noaccess) */
    unsigned char *pair = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old_p = 0;
    VirtualProtect(pair + 4096, 4096, PAGE_NOACCESS, &old_p);
    g_page_before_noaccess = pair;
    g_noaccess = pair + 4096;
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_rpc_handles();
    test_rpc_pipe_buffers();
    test_com_ftm();
    test_accelerator_bounds();
    test_internal_irot();
    CoUninitialize();

    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(pair, 0, MEM_RELEASE);
    VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fails) {
        printf("WAVE_976 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("WAVE_976 OK (%d checks)\n", g_checks);
    return 0;
}
