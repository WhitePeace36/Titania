/*
 * Pass-1 Wave F13 Win11 26100 parity regression tests (#6467):
 *   1. Bug #53 (src/comsvcs.cpp): IObjectContext/IContextState operate on the
 *      ServiceDomain captured at context creation (not live TLS top).
 *   2. Bug #54 (src/combase_ext.cpp): RoReportUnhandledError validates
 *      IRestrictedErrorInfo without installing/overwriting thread TLS.
 *   3. Bug #56 (src/rpcrt4_ext.cpp): NdrMesProcEncodeDecode3 is x64-only on
 *      Win11 26100 and validates transfer syntax (raises 0x6C2 when missing/bad).
 *   4. mut_emf x20 (src/metafile.cpp, src/gdiplus_metafile.cpp): SetEnhMetaFileBits
 *      validates nBytes (88 <= nBytes <= n, 4-byte aligned, trimming trailing bytes)
 *      without requiring n % 4 == 0; GDI+ rejects nRecords == 0 or non-positive
 *      szlDevice / szlMillimeters while accepting valid padded EMFs.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}
static void wr16_le(BYTE *p, uint16_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
}

/* ================================================================== 1. comsvcs (#53) */

static const GUID kCLSID_CServiceConfig =
    { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a } };
static const GUID kIID_ISvcTxConfig =
    { 0x59f4c2a3, 0xd3d7, 0x4a31, { 0xb6, 0xe4, 0x6a, 0xb3, 0x17, 0x7c, 0x50, 0xb9 } };
static const GUID kIID_IContextState =
    { 0x3c05e54b, 0xa42a, 0x11d2, { 0xaf, 0xc4, 0x00, 0xc0, 0x4f, 0x8e, 0xe1, 0xc4 } };
static const GUID kIID_ITransactionStatus =
    { 0x594be71a, 0x4bc4, 0x438b, { 0x91, 0x97, 0xcf, 0xd1, 0x76, 0x24, 0x8b, 0x09 } };

typedef struct F13SvcTxCfg F13SvcTxCfg;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(F13SvcTxCfg *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F13SvcTxCfg *);
    ULONG   (WINAPI *Release)(F13SvcTxCfg *);
    HRESULT (WINAPI *ConfigureTransaction)(F13SvcTxCfg *, int);
    HRESULT (WINAPI *IsolationLevel)(F13SvcTxCfg *, int);
    HRESULT (WINAPI *TransactionTimeout)(F13SvcTxCfg *, ULONG);
    HRESULT (WINAPI *BringYourOwnTransaction)(F13SvcTxCfg *, LPCWSTR);
    HRESULT (WINAPI *NewTransactionDescription)(F13SvcTxCfg *, LPCWSTR);
    HRESULT (WINAPI *ConfigureBYOT)(F13SvcTxCfg *, IUnknown *);
} F13SvcTxCfgVtbl;
struct F13SvcTxCfg { F13SvcTxCfgVtbl *lpVtbl; };

typedef struct F13ObjCtx F13ObjCtx;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(F13ObjCtx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F13ObjCtx *);
    ULONG   (WINAPI *Release)(F13ObjCtx *);
    HRESULT (WINAPI *CreateInstance)(F13ObjCtx *, REFCLSID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(F13ObjCtx *);
    HRESULT (WINAPI *SetAbort)(F13ObjCtx *);
    HRESULT (WINAPI *EnableCommit)(F13ObjCtx *);
    HRESULT (WINAPI *DisableCommit)(F13ObjCtx *);
    BOOL    (WINAPI *IsInTransaction)(F13ObjCtx *);
    BOOL    (WINAPI *IsSecurityEnabled)(F13ObjCtx *);
    HRESULT (WINAPI *IsCallerInRole)(F13ObjCtx *, BSTR, BOOL *);
} F13ObjCtxVtbl;
struct F13ObjCtx { F13ObjCtxVtbl *lpVtbl; };

typedef struct F13CtxState F13CtxState;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(F13CtxState *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F13CtxState *);
    ULONG   (WINAPI *Release)(F13CtxState *);
    HRESULT (WINAPI *SetDeactivateOnReturn)(F13CtxState *, VARIANT_BOOL);
    HRESULT (WINAPI *GetDeactivateOnReturn)(F13CtxState *, VARIANT_BOOL *);
    HRESULT (WINAPI *SetMyTransactionVote)(F13CtxState *, int);
    HRESULT (WINAPI *GetMyTransactionVote)(F13CtxState *, int *);
} F13CtxStateVtbl;
struct F13CtxState { F13CtxStateVtbl *lpVtbl; };

typedef struct F13TxStatus F13TxStatus;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(F13TxStatus *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(F13TxStatus *);
    ULONG   (WINAPI *Release)(F13TxStatus *);
    HRESULT (WINAPI *SetTransactionStatus)(F13TxStatus *, HRESULT);
    HRESULT (WINAPI *GetTransactionStatus)(F13TxStatus *, HRESULT *);
} F13TxStatusVtbl;
struct F13TxStatus {
    F13TxStatusVtbl *lpVtbl;
    LONG refs;
    HRESULT last_hr;
    int calls;
};

static HRESULT WINAPI txst_qi(F13TxStatus *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_ITransactionStatus)) {
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI txst_addref(F13TxStatus *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI txst_release(F13TxStatus *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI txst_set(F13TxStatus *s, HRESULT hr) { s->last_hr = hr; s->calls++; return S_OK; }
static HRESULT WINAPI txst_get(F13TxStatus *s, HRESULT *hr) { if (!hr) return E_POINTER; *hr = s->last_hr; return S_OK; }
static F13TxStatusVtbl g_txst_vtbl = { txst_qi, txst_addref, txst_release, txst_set, txst_get };

static void test_comsvcs_captured_domain(void)
{
    HMODULE h = LoadLibraryW(L"comsvcs.dll");
    CHECK(h != NULL, "LoadLibraryW(comsvcs.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *enter_t)(IUnknown *);
    typedef void    (WINAPI *leave_t)(IUnknown *);
    typedef HRESULT (WINAPI *getctx_t)(void **);
    enter_t  pEnter  = (enter_t)(void *)GetProcAddress(h, "CoEnterServiceDomain");
    leave_t  pLeave  = (leave_t)(void *)GetProcAddress(h, "CoLeaveServiceDomain");
    getctx_t pGetCtx = (getctx_t)(void *)GetProcAddress(h, "GetObjectContext");
    CHECK(pEnter && pLeave && pGetCtx, "comsvcs exports");
    if (!pEnter || !pLeave || !pGetCtx) { FreeLibrary(h); return; }

    F13SvcTxCfg *cfg_none = NULL, *cfg_tx = NULL, *cfg_inherit = NULL;
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_ISvcTxConfig, (void **)&cfg_none) == S_OK && cfg_none, "cfg_none");
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_ISvcTxConfig, (void **)&cfg_tx) == S_OK && cfg_tx, "cfg_tx");
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_ISvcTxConfig, (void **)&cfg_inherit) == S_OK && cfg_inherit, "cfg_inherit");
    if (cfg_none && cfg_tx && cfg_inherit) {
        CHECK(cfg_none->lpVtbl->ConfigureTransaction(cfg_none, 0) == S_OK, "cfg_none tx=0");
        CHECK(cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 3) == S_OK, "cfg_tx tx=3");
        CHECK(cfg_inherit->lpVtbl->ConfigureTransaction(cfg_inherit, 1) == S_OK, "cfg_inherit tx=1");

        /* Enter outer non-transactional domain */
        CHECK(pEnter((IUnknown *)cfg_none) == S_OK, "enter outer");
        F13ObjCtx *oc_outer = NULL;
        CHECK(pGetCtx((void **)&oc_outer) == S_OK && oc_outer, "GetObjectContext outer");
        F13CtxState *cs_outer = NULL;
        if (oc_outer) {
            CHECK(oc_outer->lpVtbl->QueryInterface(oc_outer, &kIID_IContextState, (void **)&cs_outer) == S_OK && cs_outer, "QI IContextState outer");
            CHECK(oc_outer->lpVtbl->IsInTransaction(oc_outer) == FALSE, "outer tx=FALSE");
            CHECK(oc_outer->lpVtbl->IsSecurityEnabled(oc_outer) == FALSE, "outer sec=FALSE");
            BOOL inr = FALSE;
            BSTR b = SysAllocString(L"Users");
            CHECK(oc_outer->lpVtbl->IsCallerInRole(oc_outer, b, &inr) == S_OK && inr == TRUE, "outer IsCallerInRole");
            CHECK(oc_outer->lpVtbl->IsCallerInRole(oc_outer, b, NULL) == E_INVALIDARG, "IsCallerInRole NULL");
            SysFreeString(b);

            /* Enter nested transactional domain */
            CHECK(pEnter((IUnknown *)cfg_tx) == S_OK, "enter nested tx");
            /* Bug #53: outer IObjectContext keeps captured non-tx domain */
            CHECK(oc_outer->lpVtbl->IsInTransaction(oc_outer) == FALSE, "outer oc stays FALSE inside nested tx");

            F13ObjCtx *oc_inner = NULL, *oc_inner2 = NULL;
            CHECK(pGetCtx((void **)&oc_inner) == S_OK && oc_inner, "GetObjectContext inner");
            CHECK(pGetCtx((void **)&oc_inner2) == S_OK && oc_inner2, "GetObjectContext inner2");
            if (oc_inner && oc_inner2) {
                CHECK(oc_inner->lpVtbl->IsInTransaction(oc_inner) == TRUE, "inner oc IsInTransaction == TRUE");

                /* Nested inherit-tx domain inherits TRUE from tx parent */
                CHECK(pEnter((IUnknown *)cfg_inherit) == S_OK, "enter inherit inside tx");
                F13ObjCtx *oc_inh = NULL;
                CHECK(pGetCtx((void **)&oc_inh) == S_OK && oc_inh, "GetObjectContext inherit");
                if (oc_inh) {
                    CHECK(oc_inh->lpVtbl->IsInTransaction(oc_inh) == TRUE, "inherit inside tx == TRUE");
                    oc_inh->lpVtbl->Release(oc_inh);
                }
                pLeave(NULL);

                /* Sibling check: mutating inner context does NOT clobber outer context,
                   and IS visible to another context handle in the same inner domain */
                CHECK(oc_inner->lpVtbl->SetAbort(oc_inner) == S_OK, "inner SetAbort");
                F13CtxState *cs_inner2 = NULL;
                CHECK(oc_inner2->lpVtbl->QueryInterface(oc_inner2, &kIID_IContextState, (void **)&cs_inner2) == S_OK && cs_inner2, "QI cs_inner2");
                if (cs_inner2) {
                    int v_in = 0; VARIANT_BOOL d_in = 0;
                    CHECK(cs_inner2->lpVtbl->GetMyTransactionVote(cs_inner2, &v_in) == S_OK && v_in == 1, "inner2 sees vote=1 (got %d)", v_in);
                    CHECK(cs_inner2->lpVtbl->GetDeactivateOnReturn(cs_inner2, &d_in) == S_OK && d_in == -1, "inner2 sees deact=-1 (got %d)", (int)d_in);
                    cs_inner2->lpVtbl->Release(cs_inner2);
                }
                if (cs_outer) {
                    int v_out = -1; VARIANT_BOOL d_out = -1;
                    CHECK(cs_outer->lpVtbl->GetMyTransactionVote(cs_outer, &v_out) == S_OK && v_out == 0, "outer vote stays 0 (got %d)", v_out);
                    CHECK(cs_outer->lpVtbl->GetDeactivateOnReturn(cs_outer, &d_out) == S_OK && d_out == 0, "outer deact stays 0 (got %d)", (int)d_out);
                }
            }

            /* Leave inner tx domain -> receives CONTEXT_E_ABORTED */
            F13TxStatus st_in = { &g_txst_vtbl, 1, S_OK, 0 };
            pLeave((IUnknown *)&st_in);
            CHECK(st_in.calls == 1 && st_in.last_hr == (HRESULT)0x8004E002u,
                  "inner leave status=0x%08lx calls=%d", (unsigned long)st_in.last_hr, st_in.calls);

            /* Contexts outliving CoLeaveServiceDomain remain safe & keep their captured state */
            if (oc_inner) {
                CHECK(oc_inner->lpVtbl->IsInTransaction(oc_inner) == TRUE, "inner oc after leave still TRUE");
                oc_inner->lpVtbl->Release(oc_inner);
            }
            if (oc_inner2) oc_inner2->lpVtbl->Release(oc_inner2);
            if (cs_outer) cs_outer->lpVtbl->Release(cs_outer);

            /* Leave outer non-tx domain -> receives S_OK (not aborted by inner!) */
            F13TxStatus st_out = { &g_txst_vtbl, 1, E_FAIL, 0 };
            pLeave((IUnknown *)&st_out);
            CHECK(st_out.calls == 1 && st_out.last_hr == S_OK,
                  "outer leave status=0x%08lx calls=%d", (unsigned long)st_out.last_hr, st_out.calls);
            CHECK(oc_outer->lpVtbl->IsInTransaction(oc_outer) == FALSE, "outer oc after leave still FALSE");
            oc_outer->lpVtbl->Release(oc_outer);
        } else {
            pLeave(NULL);
        }
    }
    if (cfg_inherit) cfg_inherit->lpVtbl->Release(cfg_inherit);
    if (cfg_tx) cfg_tx->lpVtbl->Release(cfg_tx);
    if (cfg_none) cfg_none->lpVtbl->Release(cfg_none);
    FreeLibrary(h);
}

/* ================================================================== 2. combase_ext (#54) */

typedef struct {
    IUnknown iface;
    LONG refs;
} F13DummyUnk;

static HRESULT WINAPI dunk_qi(IUnknown *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = i; IUnknown_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dunk_addref(IUnknown *i) { return (ULONG)InterlockedIncrement(&((F13DummyUnk *)i)->refs); }
static ULONG WINAPI dunk_release(IUnknown *i) { return (ULONG)InterlockedDecrement(&((F13DummyUnk *)i)->refs); }
static IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

static void test_ro_report_unhandled_error(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    CHECK(cb != NULL, "LoadLibraryW(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef HRESULT (WINAPI *orig_t)(HRESULT, void *);
    typedef HRESULT (WINAPI *grei_t)(IUnknown **);
    typedef HRESULT (WINAPI *srei_t)(IUnknown *);
    typedef HRESULT (WINAPI *rep_t)(IUnknown *);
    wcs_t  pWcs  = (wcs_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    wds_t  pWds  = (wds_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    orig_t pOrig = (orig_t)(void *)GetProcAddress(cb, "RoOriginateError");
    grei_t pGrei = (grei_t)(void *)GetProcAddress(cb, "GetRestrictedErrorInfo");
    srei_t pSrei = (srei_t)(void *)GetProcAddress(cb, "SetRestrictedErrorInfo");
    rep_t  pRep  = (rep_t)(void *)GetProcAddress(cb, "RoReportUnhandledError");
    CHECK(pWcs && pWds && pOrig && pGrei && pSrei && pRep, "combase exports");
    if (!pWcs || !pWds || !pOrig || !pGrei || !pSrei || !pRep) { FreeLibrary(cb); return; }

    /* Safe NULL & non-IRestrictedErrorInfo validation */
    CHECK(pRep(NULL) == E_INVALIDARG, "RoReportUnhandledError(NULL) == E_INVALIDARG");
    F13DummyUnk non_rei = { { &g_dunk_vtbl }, 1 };
    CHECK(pRep(&non_rei.iface) == E_NOINTERFACE && non_rei.refs == 1, "RoReportUnhandledError(non-REI) == E_NOINTERFACE");

    /* Create two distinct IRestrictedErrorInfo objects */
    void *h1 = NULL, *h2 = NULL;
    pWcs(L"f13_err1", 8, &h1);
    pOrig(E_ACCESSDENIED, h1);
    pWds(h1);
    IUnknown *rei1 = NULL;
    CHECK(pGrei(&rei1) == S_OK && rei1 != NULL, "GetRestrictedErrorInfo rei1");

    pWcs(L"f13_err2", 8, &h2);
    pOrig(E_FAIL, h2);
    pWds(h2);
    IUnknown *rei2 = NULL;
    CHECK(pGrei(&rei2) == S_OK && rei2 != NULL, "GetRestrictedErrorInfo rei2");

    if (rei1 && rei2) {
        /* Bug #54: with empty TLS, RoReportUnhandledError(rei1) succeeds and leaves TLS empty (S_FALSE) */
        CHECK(pSrei(NULL) == S_OK, "clear TLS REI");
        CHECK(pRep(rei1) == S_OK, "RoReportUnhandledError(rei1) == S_OK");
        IUnknown *got = (IUnknown *)(uintptr_t)0x1;
        CHECK(pGrei(&got) == S_FALSE && got == NULL, "GetRestrictedErrorInfo after report == S_FALSE (got=%p)", (void *)got);

        /* General contract: when TLS already holds rei2, RoReportUnhandledError(rei1) does NOT clobber it */
        CHECK(pSrei(rei2) == S_OK, "SetRestrictedErrorInfo(rei2)");
        CHECK(pRep(rei1) == S_OK, "RoReportUnhandledError(rei1) with existing TLS");
        IUnknown *after = NULL;
        CHECK(pGrei(&after) == S_OK && after == rei2, "TLS still holds rei2 (got=%p want=%p)", (void *)after, (void *)rei2);
        if (after) IUnknown_Release(after);
    }
    pSrei(NULL);
    if (rei1) IUnknown_Release(rei1);
    if (rei2) IUnknown_Release(rei2);
    FreeLibrary(cb);
}

/* ================================================================== 3. rpcrt4 (#56) */

static void *WINAPI f13_rpc_alloc(size_t sz) { return HeapAlloc(GetProcessHeap(), 0, sz); }
static void  WINAPI f13_rpc_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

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
} F13StubDesc;

typedef struct {
    GUID SyntaxGUID;
    struct { USHORT MajorVersion; USHORT MinorVersion; } SyntaxVersion;
} F13SyntaxId;

typedef struct {
    F13SyntaxId TransferSyntax;
    void *DispatchTable;
    const unsigned char *ProcString;
    const unsigned short *FmtStringOffset;
    const unsigned char *TypeString;
    const void *aUserMarshalQuadruple;
    const void *pMethodProperties;
    ULONG_PTR pReserved2;
} F13SyntaxInfo;

typedef struct {
    const F13StubDesc *pStubDesc;
    const unsigned char *ProcFormatString;
    const unsigned short *FormatStringOffset;
    const F13SyntaxId *pTransferSyntax;
    ULONG_PTR nCount;
    const F13SyntaxInfo *pSyntaxInfo;
} F13ProxyInfo;

#ifdef _WIN64
/* Simple setjmp/longjmp VEH catcher for MinGW x64 */
#include <setjmp.h>
static jmp_buf g_jb;
static volatile int g_jb_active = 0;
static volatile DWORD g_caught_exc = 0;
static LONG CALLBACK f13_catch_veh(EXCEPTION_POINTERS *ep)
{
    if (g_jb_active && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == 0x6C2u || c == 0xC0000005u) {
            g_caught_exc = c;
            g_jb_active = 0;
            longjmp(g_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void test_rpcrt4_mes3(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    typedef LONG (WINAPI *mes_enc_t)(char **, ULONG *, void **);
    typedef LONG (WINAPI *mes_dec_t)(char *, ULONG, void **);
    typedef LONG (WINAPI *mes_free_t)(void *);
    mes_enc_t  pEnc  = (mes_enc_t)(void *)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    mes_dec_t  pDec  = (mes_dec_t)(void *)GetProcAddress(rpc, "MesDecodeBufferHandleCreate");
    mes_free_t pFree = (mes_free_t)(void *)GetProcAddress(rpc, "MesHandleFree");
    void *pMes3Raw   = (void *)GetProcAddress(rpc, "NdrMesProcEncodeDecode3");
    void *pMes2Raw   = (void *)GetProcAddress(rpc, "NdrMesProcEncodeDecode2");
    CHECK(pEnc && pDec && pFree && pMes2Raw, "rpcrt4 Mes* / NdrMesProcEncodeDecode2 exports");

    static const unsigned char tfmt[] = { 0x08 /* FC_LONG */, 0x5B /* FC_END */ };
    static const unsigned short poffs[] = { 0 };
    F13StubDesc sd;
    memset(&sd, 0, sizeof sd);
    sd.pfnAllocate = (void *)f13_rpc_alloc;
    sd.pfnFree = (void *)f13_rpc_free;
    sd.pFormatTypes = tfmt;
    sd.Version = 0x50002;

#ifndef _WIN64
    /* Bug #56 i386: Win11 26100 SysWOW64 does NOT export NdrMesProcEncodeDecode3 */
    CHECK(pMes3Raw == NULL, "i386 must NOT export NdrMesProcEncodeDecode3 (got %p)", pMes3Raw);

    /* General contract on i386: NdrMesProcEncodeDecode2 roundtrip works */
    if (pEnc && pDec && pFree && pMes2Raw) {
        typedef LONG_PTR (__cdecl *mes2_t)(void *, const void *, const void *, ...);
        char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
        CHECK(pEnc(&ebuf, &elen, &hE) == 0 && hE, "i386 MesEncodeDynBufferHandleCreate");
        if (hE) {
            DWORD vin = 0x13572468u, vout = 0;
            ((mes2_t)pMes2Raw)(hE, &sd, tfmt, &vin);
            CHECK(ebuf && elen >= 4, "i386 Mes2 encoded %lu bytes", (unsigned long)elen);
            pFree(hE);
            if (ebuf && elen >= 4) {
                void *hD = NULL;
                CHECK(pDec(ebuf, elen, &hD) == 0 && hD, "i386 MesDecodeBufferHandleCreate");
                if (hD) {
                    ((mes2_t)pMes2Raw)(hD, &sd, tfmt, &vout);
                    CHECK(vout == vin, "i386 Mes2 decoded 0x%lx want 0x%lx", (unsigned long)vout, (unsigned long)vin);
                    pFree(hD);
                }
                f13_rpc_free(ebuf);
            }
        }
    }
#else
    /* Bug #56 x64: NdrMesProcEncodeDecode3 exported, validates transfer syntax */
    CHECK(pMes3Raw != NULL, "x64 exports NdrMesProcEncodeDecode3");
    if (pEnc && pDec && pFree && pMes3Raw) {
        typedef LONG_PTR (WINAPI *mes3_t)(void *, const void *, ULONG, ...);
        mes3_t pMes3 = (mes3_t)pMes3Raw;
        PVOID veh = AddVectoredExceptionHandler(1, f13_catch_veh);

        /* 3a. NULL pTransferSyntax (and nCount == 0) raises RPC_S_UNSUPPORTED_TRANS_SYN (0x6C2) */
        {
            F13ProxyInfo pi;
            memset(&pi, 0, sizeof pi);
            pi.pStubDesc = &sd; pi.ProcFormatString = tfmt; pi.FormatStringOffset = poffs;
            char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
            CHECK(pEnc(&ebuf, &elen, &hE) == 0 && hE, "x64 enc handle for NULL syntax");
            if (hE) {
                DWORD vin = 0x11223344u;
                g_caught_exc = 0;
                g_jb_active = 1;
                if (setjmp(g_jb) == 0) {
                    pMes3(hE, &pi, 0, NULL, &vin);
                    g_jb_active = 0;
                }
                CHECK(g_caught_exc == 0x6C2u, "NULL pTransferSyntax raised 0x%lx (want 0x6C2)", (unsigned long)g_caught_exc);
                pFree(hE);
                if (ebuf) f13_rpc_free(ebuf);
            }
        }

        /* 3b. Bogus pTransferSyntax GUID raises RPC_S_UNSUPPORTED_TRANS_SYN (0x6C2) */
        {
            F13SyntaxId bad_syn = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, { 2, 0 } };
            F13ProxyInfo pi;
            memset(&pi, 0, sizeof pi);
            pi.pStubDesc = &sd; pi.ProcFormatString = tfmt; pi.FormatStringOffset = poffs;
            pi.pTransferSyntax = &bad_syn;
            char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
            if (pEnc(&ebuf, &elen, &hE) == 0 && hE) {
                DWORD vin = 0x11223344u;
                g_caught_exc = 0;
                g_jb_active = 1;
                if (setjmp(g_jb) == 0) {
                    pMes3(hE, &pi, 0, NULL, &vin);
                    g_jb_active = 0;
                }
                CHECK(g_caught_exc == 0x6C2u, "bad pTransferSyntax raised 0x%lx (want 0x6C2)", (unsigned long)g_caught_exc);
                pFree(hE);
                if (ebuf) f13_rpc_free(ebuf);
            }
        }

        /* 3c. Valid NDR20 pTransferSyntax roundtrip + proc_num overflow safety */
        {
            F13SyntaxId ndr20 = { { 0x8a885d04u, 0x1cebu, 0x11c9u, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } };
            F13ProxyInfo pi;
            memset(&pi, 0, sizeof pi);
            pi.pStubDesc = &sd; pi.ProcFormatString = tfmt; pi.FormatStringOffset = poffs;
            pi.pTransferSyntax = &ndr20;
            char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
            CHECK(pEnc(&ebuf, &elen, &hE) == 0 && hE, "x64 enc handle NDR20");
            if (hE) {
                DWORD vin = 0x12345678u, vout = 0;
                pMes3(hE, &pi, 0, NULL, &vin);
                CHECK(ebuf && elen >= 4, "x64 NDR20 encoded %lu bytes", (unsigned long)elen);
                pFree(hE);
                if (ebuf && elen >= 4) {
                    void *hD = NULL;
                    CHECK(pDec(ebuf, elen, &hD) == 0 && hD, "x64 dec handle NDR20");
                    if (hD) {
                        pMes3(hD, &pi, 0, NULL, &vout);
                        CHECK(vout == vin, "x64 NDR20 decoded 0x%lx want 0x%lx", (unsigned long)vout, (unsigned long)vin);
                        CHECK(pMes3(hD, &pi, 0xFFFFFFFFu, NULL, &vout) == 0, "x64 proc_num=0xFFFFFFFF safe");
                        pFree(hD);
                    }
                    f13_rpc_free(ebuf);
                }
            }
        }

        /* 3d. Valid pSyntaxInfo (nCount=1, NDR20) roundtrip */
        {
            F13SyntaxInfo sinfo;
            memset(&sinfo, 0, sizeof sinfo);
            sinfo.TransferSyntax.SyntaxGUID = (GUID){ 0x8a885d04u, 0x1cebu, 0x11c9u, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } };
            sinfo.TransferSyntax.SyntaxVersion.MajorVersion = 2;
            sinfo.ProcString = tfmt;
            sinfo.FmtStringOffset = poffs;
            sinfo.TypeString = tfmt;
            F13ProxyInfo pi;
            memset(&pi, 0, sizeof pi);
            pi.pStubDesc = &sd;
            pi.nCount = 1;
            pi.pSyntaxInfo = &sinfo;
            char *ebuf = NULL; ULONG elen = 0; void *hE = NULL;
            if (pEnc(&ebuf, &elen, &hE) == 0 && hE) {
                DWORD vin = 0xCAFEBABEu, vout = 0;
                pMes3(hE, &pi, 0, NULL, &vin);
                pFree(hE);
                if (ebuf && elen >= 4) {
                    void *hD = NULL;
                    if (pDec(ebuf, elen, &hD) == 0 && hD) {
                        pMes3(hD, &pi, 0, NULL, &vout);
                        CHECK(vout == vin, "x64 pSyntaxInfo decoded 0x%lx want 0x%lx", (unsigned long)vout, (unsigned long)vin);
                        pFree(hD);
                    }
                    f13_rpc_free(ebuf);
                }
            }
        }

        if (veh) RemoveVectoredExceptionHandler(veh);
    }
#endif
    FreeLibrary(rpc);
}

/* ================================================================== 4. EMF / GDI+ (mut_emf) */

static void build_valid_emf(BYTE *buf)
{
    memset(buf, 0, 120);
    wr32_le(buf + 0, 1);            /* EMR_HEADER */
    wr32_le(buf + 4, 100);          /* nSize */
    wr32_le(buf + 16, 80); wr32_le(buf + 20, 60);
    wr32_le(buf + 32, 2540); wr32_le(buf + 36, 1270);
    wr32_le(buf + 40, 0x464D4520u); /* " EMF" */
    wr32_le(buf + 44, 0x10000u);
    wr32_le(buf + 48, 120);         /* nBytes */
    wr32_le(buf + 52, 2);           /* nRecords */
    wr16_le(buf + 56, 1);           /* sHandles */
    wr32_le(buf + 72, 1920); wr32_le(buf + 76, 1080);
    wr32_le(buf + 80, 508);  wr32_le(buf + 84, 286);
    wr32_le(buf + 100, 14);         /* EMR_EOF */
    wr32_le(buf + 104, 20);
    wr32_le(buf + 112, 16);
    wr32_le(buf + 116, 20);
}

static int gp_load_emf_bytes(int (WINAPI *pCreateFromStream)(IStream *, void **),
                             int (WINAPI *pDispose)(void *),
                             const BYTE *buf, UINT len)
{
    IStream *s = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &s) != S_OK || !s) return -1;
    ULONG wr = 0;
    LARGE_INTEGER z = { { 0 } };
    IStream_Write(s, buf, len, &wr);
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    void *img = NULL;
    int st = pCreateFromStream(s, &img);
    if (img) pDispose(img);
    IStream_Release(s);
    return st;
}

static void test_emf_validation(void)
{
    HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibraryW(gdiplus.dll)");
    if (!hgp) return;

    typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpIn;
    typedef int  (WINAPI *fn_su)(ULONG_PTR *, const GpIn *, void *);
    typedef void (WINAPI *fn_sd)(ULONG_PTR);
    typedef int  (WINAPI *fn_mf)(IStream *, void **);
    typedef int  (WINAPI *fn_disp)(void *);
    typedef int  (WINAPI *fn_dim)(void *, UINT *);
    fn_su   pSu   = (fn_su)(void *)GetProcAddress(hgp, "GdiplusStartup");
    fn_sd   pSd   = (fn_sd)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    fn_mf   pMf   = (fn_mf)(void *)GetProcAddress(hgp, "GdipCreateMetafileFromStream");
    fn_disp pDisp = (fn_disp)(void *)GetProcAddress(hgp, "GdipDisposeImage");
    fn_dim  pW    = (fn_dim)(void *)GetProcAddress(hgp, "GdipGetImageWidth");
    fn_dim  pH    = (fn_dim)(void *)GetProcAddress(hgp, "GdipGetImageHeight");
    CHECK(pSu && pSd && pMf && pDisp && pW && pH, "gdiplus exports");
    if (!pSu || !pSd || !pMf || !pDisp || !pW || !pH) { FreeLibrary(hgp); return; }

    ULONG_PTR tok = 0;
    GpIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pSu(&tok, &in, NULL) == 0, "GdiplusStartup");

    BYTE buf[160];

    /* 4a. Trailing unaligned bytes past nBytes (len=145, nBytes=120): BOTH GDI and GDI+ accept */
    build_valid_emf(buf);
    memset(buf + 120, 0xAB, 25);
    HENHMETAFILE h_pad = SetEnhMetaFileBits(145, buf);
    CHECK(h_pad != NULL, "SetEnhMetaFileBits(len=145, nBytes=120) accepted");
    if (h_pad) {
        CHECK(GetEnhMetaFileBits(h_pad, 0, NULL) == 120, "SetEnhMetaFileBits trims to nBytes=120 (got %u)", GetEnhMetaFileBits(h_pad, 0, NULL));
        DeleteEnhMetaFile(h_pad);
    }
    CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 145) == 0, "GDI+ accepts len=145, nBytes=120");

    /* 4b. nBytes < 88 (e.g. 16): BOTH GDI and GDI+ reject */
    build_valid_emf(buf);
    wr32_le(buf + 48, 16);
    CHECK(SetEnhMetaFileBits(120, buf) == NULL, "SetEnhMetaFileBits(nBytes=16) rejected");
    CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 120) == 1, "GDI+(nBytes=16) -> GenericError");

    /* 4c. nBytes > len (e.g. nBytes=128, len=120): BOTH GDI and GDI+ reject */
    build_valid_emf(buf);
    wr32_le(buf + 48, 128);
    CHECK(SetEnhMetaFileBits(120, buf) == NULL, "SetEnhMetaFileBits(nBytes=128 > len=120) rejected");
    CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 120) == 1, "GDI+(nBytes=128 > len=120) -> GenericError");

    /* 4d. nBytes unaligned (e.g. 119): BOTH reject */
    build_valid_emf(buf);
    wr32_le(buf + 48, 119);
    CHECK(SetEnhMetaFileBits(120, buf) == NULL, "SetEnhMetaFileBits(nBytes=119) rejected");
    CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 120) == 1, "GDI+(nBytes=119) -> GenericError");

    /* 4e. nRecords == 0: GDI accepts, GDI+ rejects with GenericError */
    build_valid_emf(buf);
    wr32_le(buf + 52, 0);
    HENHMETAFILE h_nr0 = SetEnhMetaFileBits(120, buf);
    CHECK(h_nr0 != NULL, "SetEnhMetaFileBits(nRecords=0) accepted");
    if (h_nr0) DeleteEnhMetaFile(h_nr0);
    CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 120) == 1, "GDI+(nRecords=0) -> GenericError");

    /* 4f. Negative / zero szlMillimeters or szlDevice: GDI accepts, GDI+ rejects with GenericError */
    static const struct { UINT off; uint32_t val; const char *lbl; } bad_dims[] = {
        { 80, (uint32_t)-508, "mm.cx<0" },
        { 84, (uint32_t)-286, "mm.cy<0" },
        { 80, 0u,             "mm.cx=0" },
        { 72, (uint32_t)-10,  "dev.cx<0" },
        { 76, 0u,             "dev.cy=0" },
    };
    for (size_t i = 0; i < sizeof(bad_dims) / sizeof(bad_dims[0]); i++) {
        build_valid_emf(buf);
        wr32_le(buf + bad_dims[i].off, bad_dims[i].val);
        HENHMETAFILE hd = SetEnhMetaFileBits(120, buf);
        CHECK(hd != NULL, "SetEnhMetaFileBits(%s) accepted", bad_dims[i].lbl);
        if (hd) DeleteEnhMetaFile(hd);
        CHECK(gp_load_emf_bytes(pMf, pDisp, buf, 120) == 1, "GDI+(%s) -> GenericError", bad_dims[i].lbl);
    }

    /* 4g. End-to-end GDI record -> GetEnhMetaFileBits + unaligned pad -> GDI+ load & query dims */
    RECT frame = { 0, 0, 2540, 1270 };
    HDC rec = CreateEnhMetaFileW(NULL, NULL, &frame, NULL);
    CHECK(rec != NULL, "CreateEnhMetaFileW");
    if (rec) {
        Rectangle(rec, 2, 2, 30, 20);
        HENHMETAFILE em = CloseEnhMetaFile(rec);
        CHECK(em != NULL, "CloseEnhMetaFile");
        if (em) {
            UINT n = GetEnhMetaFileBits(em, 0, NULL);
            BYTE *b = (BYTE *)malloc(n + 5);
            CHECK(b && GetEnhMetaFileBits(em, n, b) == n, "GetEnhMetaFileBits");
            if (b) {
                memcpy(b + n, "PAD!!", 5);
                IStream *s = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK && s) {
                    ULONG wr = 0; LARGE_INTEGER z = { { 0 } };
                    IStream_Write(s, b, n + 5, &wr);
                    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
                    void *img = NULL;
                    CHECK(pMf(s, &img) == 0 && img != NULL, "GDI+ load padded recorded EMF");
                    if (img) {
                        UINT w = 0, ht = 0;
                        CHECK(pW(img, &w) == 0 && w > 0, "padded EMF width=%u", w);
                        CHECK(pH(img, &ht) == 0 && ht > 0, "padded EMF height=%u", ht);
                        pDisp(img);
                    }
                    IStream_Release(s);
                }
                free(b);
            }
            DeleteEnhMetaFile(em);
        }
    }

    pSd(tok);
    FreeLibrary(hgp);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_comsvcs_captured_domain();
    test_ro_report_unhandled_error();
    test_rpcrt4_mes3();
    test_emf_validation();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F13_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F13_1440 OK\n");
    return 0;
}
