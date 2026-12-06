/*
 * Topic 450 test suite: rpcrt4 (14 replaced stubs + 220 REAL-Wine), ole32 (84 REAL-Wine),
 * and combase (60 REAL-Wine). Runs on both x86_64 and i386 under TITANIA_STRICT=1.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

typedef void *HSTRING_;
typedef void *HSTRING_BUFFER_;

/* Minimal dummy COM object for IsValidInterface / CoSetState / CoSwitchCallContext / ObjrefMoniker */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI du_qi(IUnknown *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = This;
        This->lpVtbl->AddRef(This);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *This) { return InterlockedIncrement(&((DummyUnk *)This)->refs); }
static ULONG WINAPI du_release(IUnknown *This) { return InterlockedDecrement(&((DummyUnk *)This)->refs); }
static const IUnknownVtbl du_vtbl = { du_qi, du_addref, du_release };

/* Memory OLESTREAM for OleConvertIStorageToOLESTREAM / OleConvertOLESTREAMToIStorage */
typedef struct {
    DWORD (WINAPI *Get)(void *, void *, DWORD);
    DWORD (WINAPI *Put)(void *, const void *, DWORD);
} MemOleStreamVtbl;

typedef struct {
    MemOleStreamVtbl *lpstbl;
    unsigned char buf[4096];
    DWORD len;
    DWORD pos;
} MemOleStream;

static DWORD WINAPI mos_get(void *self, void *pb, DWORD cb)
{
    MemOleStream *m = (MemOleStream *)self;
    DWORD avail = m->len - m->pos;
    if (cb > avail) cb = avail;
    memcpy(pb, m->buf + m->pos, cb);
    m->pos += cb;
    return cb;
}
static DWORD WINAPI mos_put(void *self, const void *pb, DWORD cb)
{
    MemOleStream *m = (MemOleStream *)self;
    if (m->len + cb > sizeof(m->buf)) return 0;
    memcpy(m->buf + m->len, pb, cb);
    m->len += cb;
    return cb;
}
static MemOleStreamVtbl mos_vtbl = { mos_get, mos_put };

/* ---- Test 1: rpcrt4 replaced stubs + core RPC runtime ---- */
static void test_rpcrt4(HMODULE rpc)
{
    /* 1. RpcMgmtSetServerStackSize */
    typedef RPC_STATUS (WINAPI *set_stack_t)(ULONG);
    set_stack_t pSetStack = (set_stack_t)GetProcAddress(rpc, "RpcMgmtSetServerStackSize");
    CHECK(pSetStack != NULL, "RpcMgmtSetServerStackSize missing");
    if (pSetStack) {
        CHECK(pSetStack(0) == RPC_S_INVALID_ARG, "SetServerStackSize(0) expected INVALID_ARG");
        CHECK(pSetStack(256 * 1024) == RPC_S_OK, "SetServerStackSize(256K) failed");
        CHECK(pSetStack(512 * 1024) == RPC_S_OK, "SetServerStackSize(512K) failed");
    }

    /* 2. DceErrorInqTextA / W */
    typedef RPC_STATUS (WINAPI *dce_a_t)(ULONG, unsigned char *);
    typedef RPC_STATUS (WINAPI *dce_w_t)(ULONG, WCHAR *);
    dce_a_t pDceA = (dce_a_t)GetProcAddress(rpc, "DceErrorInqTextA");
    dce_w_t pDceW = (dce_w_t)GetProcAddress(rpc, "DceErrorInqTextW");
    CHECK(pDceA && pDceW, "DceErrorInqTextA/W missing");
    if (pDceA && pDceW) {
        unsigned char txtA[256] = {0};
        WCHAR txtW[256] = {0};
        CHECK(pDceA(RPC_S_INVALID_BINDING, txtA) == RPC_S_OK && txtA[0] != 0, "DceErrorInqTextA failed");
        CHECK(pDceW(RPC_S_SERVER_UNAVAILABLE, txtW) == RPC_S_OK && txtW[0] != 0, "DceErrorInqTextW failed");
        CHECK(pDceA(RPC_S_OK, NULL) == RPC_S_INVALID_ARG, "DceErrorInqTextA(NULL) expected INVALID_ARG");
    }

    /* 3. RpcNetworkIsProtseqValidA/W & RpcNetworkInqProtseqsA/W */
    typedef RPC_STATUS (WINAPI *is_ps_a_t)(unsigned char *);
    typedef RPC_STATUS (WINAPI *is_ps_w_t)(WCHAR *);
    typedef RPC_STATUS (WINAPI *inq_ps_a_t)(RPC_PROTSEQ_VECTORA **);
    typedef RPC_STATUS (WINAPI *free_ps_a_t)(RPC_PROTSEQ_VECTORA **);
    typedef RPC_STATUS (WINAPI *inq_ps_w_t)(RPC_PROTSEQ_VECTORW **);
    typedef RPC_STATUS (WINAPI *free_ps_w_t)(RPC_PROTSEQ_VECTORW **);
    is_ps_a_t pIsPsA = (is_ps_a_t)GetProcAddress(rpc, "RpcNetworkIsProtseqValidA");
    is_ps_w_t pIsPsW = (is_ps_w_t)GetProcAddress(rpc, "RpcNetworkIsProtseqValidW");
    inq_ps_a_t pInqPsA = (inq_ps_a_t)GetProcAddress(rpc, "RpcNetworkInqProtseqsA");
    free_ps_a_t pFreePsA = (free_ps_a_t)GetProcAddress(rpc, "RpcProtseqVectorFreeA");
    inq_ps_w_t pInqPsW = (inq_ps_w_t)GetProcAddress(rpc, "RpcNetworkInqProtseqsW");
    free_ps_w_t pFreePsW = (free_ps_w_t)GetProcAddress(rpc, "RpcProtseqVectorFreeW");
    CHECK(pIsPsA && pIsPsW && pInqPsA && pFreePsA && pInqPsW && pFreePsW, "Protseq exports missing");
    if (pIsPsA && pIsPsW && pInqPsA && pFreePsA && pInqPsW && pFreePsW) {
        CHECK(pIsPsA((unsigned char *)"ncalrpc") == RPC_S_OK, "ncalrpc should be valid");
        CHECK(pIsPsW(L"ncacn_np") == RPC_S_OK, "ncacn_np should be valid");
        CHECK(pIsPsA((unsigned char *)"bogus_seq") == RPC_S_INVALID_RPC_PROTSEQ, "bogus_seq invalid");
        RPC_PROTSEQ_VECTORA *va = NULL;
        CHECK(pInqPsA(&va) == RPC_S_OK && va && va->Count >= 2, "RpcNetworkInqProtseqsA failed");
        CHECK(pFreePsA(&va) == RPC_S_OK && va == NULL, "RpcProtseqVectorFreeA failed");
        RPC_PROTSEQ_VECTORW *vw = NULL;
        CHECK(pInqPsW(&vw) == RPC_S_OK && vw && vw->Count >= 2, "RpcNetworkInqProtseqsW failed");
        CHECK(pFreePsW(&vw) == RPC_S_OK && vw == NULL, "RpcProtseqVectorFreeW failed");
    }

    /* 4. Binding auth set & inquire + transport type + server-from-client */
    {
        RPC_BINDING_HANDLE b = NULL;
        CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[test_ep_450]", &b) == RPC_S_OK && b != NULL, "RpcBindingFromStringBindingA failed");
        if (b) {
            typedef RPC_STATUS (WINAPI *inq_auth_w_t)(RPC_BINDING_HANDLE, WCHAR **, ULONG *, ULONG *, void **, ULONG *);
            typedef RPC_STATUS (WINAPI *inq_auth_a_t)(RPC_BINDING_HANDLE, char **, ULONG *, ULONG *, void **, ULONG *);
            typedef RPC_STATUS (WINAPI *inq_auth_exw_t)(RPC_BINDING_HANDLE, WCHAR **, ULONG *, ULONG *, void **, ULONG *, ULONG, RPC_SECURITY_QOS *);
            typedef RPC_STATUS (WINAPI *inq_trans_t)(RPC_BINDING_HANDLE, unsigned int *);
            typedef RPC_STATUS (WINAPI *srv_from_cli_t)(RPC_BINDING_HANDLE, RPC_BINDING_HANDLE *);
            inq_auth_w_t pInqW = (inq_auth_w_t)GetProcAddress(rpc, "RpcBindingInqAuthInfoW");
            inq_auth_a_t pInqA = (inq_auth_a_t)GetProcAddress(rpc, "RpcBindingInqAuthInfoA");
            inq_auth_exw_t pInqExW = (inq_auth_exw_t)GetProcAddress(rpc, "RpcBindingInqAuthInfoExW");
            inq_trans_t pTrans = (inq_trans_t)GetProcAddress(rpc, "I_RpcBindingInqTransportType");
            srv_from_cli_t pSrvCli = (srv_from_cli_t)GetProcAddress(rpc, "RpcBindingServerFromClient");
            CHECK(pInqW && pInqA && pInqExW && pTrans && pSrvCli, "Binding auth/transport exports missing");
            if (pInqW && pInqA && pInqExW && pTrans && pSrvCli) {
                CHECK(pInqW(b, NULL, NULL, NULL, NULL, NULL) == RPC_S_BINDING_HAS_NO_AUTH, "Expected HAS_NO_AUTH before SetAuthInfo");
                CHECK(RpcBindingSetAuthInfoW(b, (RPC_WSTR)L"my_princ", RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_WINNT, NULL, 0) == RPC_S_OK, "SetAuthInfoW failed");
                WCHAR *princW = NULL; char *princA = NULL;
                ULONG lvl = 0, svc = 0, az = 99;
                RPC_SECURITY_QOS qos = {0};
                CHECK(pInqExW(b, &princW, &lvl, &svc, NULL, &az, 1, &qos) == RPC_S_OK, "InqAuthInfoExW failed");
                CHECK(princW && wcscmp(princW, L"my_princ") == 0 && lvl == RPC_C_AUTHN_LEVEL_PKT_PRIVACY && svc == RPC_C_AUTHN_WINNT && az == 0,
                      "InqAuthInfoExW mismatch");
                if (princW) RpcStringFreeW((RPC_WSTR *)&princW);
                CHECK(pInqA(b, &princA, &lvl, &svc, NULL, &az) == RPC_S_OK && princA && strcmp(princA, "my_princ") == 0, "InqAuthInfoA failed");
                if (princA) RpcStringFreeA((RPC_CSTR *)&princA);
                unsigned int ttype = 0;
                CHECK(pTrans(b, &ttype) == RPC_S_OK && ttype == 4, "I_RpcBindingInqTransportType expected 4 (LPC), got %u", ttype);
                RPC_BINDING_HANDLE sb = NULL;
                CHECK(pSrvCli(b, &sb) == RPC_S_OK && sb != NULL, "RpcBindingServerFromClient failed");
                if (sb) RpcBindingFree(&sb);
            }
            RpcBindingFree(&b);
        }
    }

    /* 5. TowerConstruct & TowerExplode round-trip */
    {
        typedef struct { ULONG len; unsigned char data[1]; } TWR;
        typedef RPC_STATUS (WINAPI *tcon_t)(const RPC_SYNTAX_IDENTIFIER *, const RPC_SYNTAX_IDENTIFIER *, const char *, const char *, const char *, TWR **);
        typedef RPC_STATUS (WINAPI *texp_t)(const TWR *, RPC_SYNTAX_IDENTIFIER *, RPC_SYNTAX_IDENTIFIER *, char **, char **, char **);
        typedef void (WINAPI *ifree_t)(void *);
        tcon_t pCon = (tcon_t)GetProcAddress(rpc, "TowerConstruct");
        texp_t pExp = (texp_t)GetProcAddress(rpc, "TowerExplode");
        ifree_t pFree = (ifree_t)GetProcAddress(rpc, "I_RpcFree");
        CHECK(pCon && pExp && pFree, "TowerConstruct/Explode/I_RpcFree missing");
        if (pCon && pExp && pFree) {
            RPC_SYNTAX_IDENTIFIER obj = { { 0x12345678, 0x1111, 0x2222, {1,2,3,4,5,6,7,8} }, { 1, 2 } };
            RPC_SYNTAX_IDENTIFIER syn = { { 0x8A885D04, 0x1CEB, 0x11C9, {0x9F,0xE8,0x08,0x00,0x2B,0x10,0x48,0x60} }, { 2, 0 } };
            TWR *twr = NULL;
            CHECK(pCon(&obj, &syn, "ncacn_np", "\\pipe\\myep", "127.0.0.1", &twr) == RPC_S_OK && twr, "TowerConstruct ncacn_np failed");
            if (twr) {
                RPC_SYNTAX_IDENTIFIER o2 = {0}, s2 = {0};
                char *ps = NULL, *ep = NULL, *ad = NULL;
                CHECK(pExp(twr, &o2, &s2, &ps, &ep, &ad) == RPC_S_OK, "TowerExplode ncacn_np failed");
                CHECK(memcmp(&o2, &obj, sizeof obj) == 0 && memcmp(&s2, &syn, sizeof syn) == 0, "Tower UUID mismatch");
                CHECK(ps && strcmp(ps, "ncacn_np") == 0 && ep && strcmp(ep, "\\pipe\\myep") == 0 && ad && strcmp(ad, "127.0.0.1") == 0,
                      "TowerExplode strings mismatch: %s %s %s", ps ? ps : "(null)", ep ? ep : "(null)", ad ? ad : "(null)");
                pFree(ps); pFree(ep); pFree(ad); pFree(twr);
            }
            twr = NULL;
            CHECK(pCon(&obj, &syn, "ncalrpc", "my_lrpc_ep", NULL, &twr) == RPC_S_OK && twr, "TowerConstruct ncalrpc failed");
            if (twr) {
                char *ps = NULL, *ep = NULL;
                CHECK(pExp(twr, NULL, NULL, &ps, &ep, NULL) == RPC_S_OK, "TowerExplode ncalrpc failed");
                CHECK(ps && strcmp(ps, "ncalrpc") == 0 && ep && strcmp(ep, "my_lrpc_ep") == 0, "Tower ncalrpc mismatch");
                pFree(ps); pFree(ep); pFree(twr);
            }
        }
    }

    /* 6. NDR Pickling (MesEncodeFixedBufferHandleCreate + NdrMesTypeEncode2 + MesDecodeBufferHandleCreate + NdrMesTypeDecode2) */
    {
        typedef RPC_STATUS (WINAPI *mes_fix_t)(char *, ULONG, ULONG *, void **);
        typedef RPC_STATUS (WINAPI *mes_dec_t)(char *, ULONG, void **);
        typedef RPC_STATUS (WINAPI *mes_free_t)(void *);
        typedef void (WINAPI *mes_enc2_t)(void *, const void *, const MIDL_STUB_DESC *, const unsigned char *, const void *);
        typedef void (WINAPI *mes_dec2_t)(void *, const void *, const MIDL_STUB_DESC *, const unsigned char *, void *);
        mes_fix_t pFix = (mes_fix_t)GetProcAddress(rpc, "MesEncodeFixedBufferHandleCreate");
        mes_dec_t pDec = (mes_dec_t)GetProcAddress(rpc, "MesDecodeBufferHandleCreate");
        mes_free_t pFree = (mes_free_t)GetProcAddress(rpc, "MesHandleFree");
        mes_enc2_t pEnc2 = (mes_enc2_t)GetProcAddress(rpc, "NdrMesTypeEncode2");
        mes_dec2_t pDec2 = (mes_dec2_t)GetProcAddress(rpc, "NdrMesTypeDecode2");
        CHECK(pFix && pDec && pFree && pEnc2 && pDec2, "Mes* exports missing");
        if (pFix && pDec && pFree && pEnc2 && pDec2) {
            /* 8-byte aligned buffer */
            uint64_t raw_buf[32] = {0};
            ULONG enc_sz = 0;
            void *h = NULL;
            /* Simple FC_STRUCT: { 0x15 (FC_STRUCT), 0x03 (align 4), 0x08, 0x00 (size 8), 0x08 (FC_LONG), 0x08 (FC_LONG), 0x5c, 0x5b (FC_END) } */
            static const unsigned char fmt_struct[] = { 0x15, 0x03, 0x08, 0x00, 0x08, 0x08, 0x5c, 0x5b };
            MIDL_STUB_DESC desc = {0};
            desc.pFormatTypes = fmt_struct;
            struct { uint32_t a, b; } src = { 0xCAFEBABEu, 0x12345678u }, dst = { 0, 0 };
            CHECK(pFix((char *)raw_buf, sizeof(raw_buf), &enc_sz, &h) == RPC_S_OK && h, "MesEncodeFixedBufferHandleCreate failed");
            pEnc2(h, NULL, &desc, fmt_struct, &src);
            CHECK(enc_sz >= 24, "NdrMesTypeEncode2 expected >=24 bytes, got %lu", (unsigned long)enc_sz);
            CHECK(pFree(h) == RPC_S_OK, "MesHandleFree failed");
            void *dh = NULL;
            CHECK(pDec((char *)raw_buf, enc_sz, &dh) == RPC_S_OK && dh, "MesDecodeBufferHandleCreate failed");
            pDec2(dh, NULL, &desc, fmt_struct, &dst);
            CHECK(dst.a == 0xCAFEBABEu && dst.b == 0x12345678u, "NdrMesTypeDecode2 mismatch: 0x%x 0x%x", dst.a, dst.b);
            CHECK(pFree(dh) == RPC_S_OK, "MesHandleFree decode failed");
        }
    }

    /* 7. FullPointer Xlat + Async RPC handle lifecycle + Mgmt/Stats/IfIds */
    {
        typedef void *(WINAPI *fpi_t)(ULONG, ULONG);
        typedef void (WINAPI *fpf_t)(void *);
        typedef int (WINAPI *fpqp_t)(void *, void *, unsigned char, ULONG *);
        typedef int (WINAPI *fpqr_t)(void *, ULONG, unsigned char, void **);
        typedef void (WINAPI *fpin_t)(void *, ULONG, void *);
        fpi_t pInit = (fpi_t)GetProcAddress(rpc, "NdrFullPointerXlatInit");
        fpf_t pXFree = (fpf_t)GetProcAddress(rpc, "NdrFullPointerXlatFree");
        fpqp_t pQP = (fpqp_t)GetProcAddress(rpc, "NdrFullPointerQueryPointer");
        fpqr_t pQR = (fpqr_t)GetProcAddress(rpc, "NdrFullPointerQueryRefId");
        fpin_t pIns = (fpin_t)GetProcAddress(rpc, "NdrFullPointerInsertRefId");
        CHECK(pInit && pXFree && pQP && pQR && pIns, "NdrFullPointer* missing");
        if (pInit && pXFree && pQP && pQR && pIns) {
            void *xt = pInit(16, 0);
            int dummy = 42;
            ULONG id = 0;
            CHECK(xt != NULL, "NdrFullPointerXlatInit failed");
            CHECK(pQP(xt, &dummy, 1, &id) == 0 && id == 1, "First QueryPointer should return 0, id=1");
            CHECK(pQP(xt, &dummy, 1, &id) == 1 && id == 1, "Second QueryPointer should return 1, id=1");
            void *got = NULL;
            CHECK(pQR(xt, 1, 1, &got) == 1 && got == &dummy, "QueryRefId failed");
            pIns(xt, 99, &dummy);
            got = NULL;
            CHECK(pQR(xt, 99, 2, &got) == 0 && got == &dummy, "InsertRefId/QueryRefId failed");
            pXFree(xt);
        }

        typedef RPC_STATUS (WINAPI *ainit_t)(void *, unsigned int);
        typedef RPC_STATUS (WINAPI *astat_t)(void *);
        typedef RPC_STATUS (WINAPI *aabrt_t)(void *, ULONG);
        typedef RPC_STATUS (WINAPI *acmp_t)(void *, void *);
        ainit_t pAInit = (ainit_t)GetProcAddress(rpc, "RpcAsyncInitializeHandle");
        astat_t pAStat = (astat_t)GetProcAddress(rpc, "RpcAsyncGetCallStatus");
        aabrt_t pAAbrt = (aabrt_t)GetProcAddress(rpc, "RpcAsyncAbortCall");
        acmp_t pACmp = (acmp_t)GetProcAddress(rpc, "RpcAsyncCompleteCall");
        CHECK(pAInit && pAStat && pAAbrt && pACmp, "RpcAsync* missing");
        if (pAInit && pAStat && pAAbrt && pACmp) {
            unsigned char async_buf[256];
            CHECK(pAInit(async_buf, sizeof(async_buf)) == RPC_S_OK, "RpcAsyncInitializeHandle failed");
            CHECK(pAStat(async_buf) == RPC_S_ASYNC_CALL_PENDING, "Expected ASYNC_CALL_PENDING");
            CHECK(pAAbrt(async_buf, RPC_S_CALL_FAILED) == RPC_S_OK, "RpcAsyncAbortCall failed");
            CHECK(pAStat(async_buf) == RPC_S_CALL_FAILED, "Expected RPC_S_CALL_FAILED after abort");
            ULONG_PTR rep = 0;
            CHECK(pACmp(async_buf, &rep) == RPC_S_CALL_FAILED, "RpcAsyncCompleteCall mismatch");
        }

        typedef RPC_STATUS (WINAPI *mstats_t)(RPC_BINDING_HANDLE, RPC_STATS_VECTOR **);
        typedef RPC_STATUS (WINAPI *mfstats_t)(RPC_STATS_VECTOR **);
        typedef RPC_STATUS (WINAPI *mif_t)(RPC_BINDING_HANDLE, RPC_IF_ID_VECTOR **);
        mstats_t pStats = (mstats_t)GetProcAddress(rpc, "RpcMgmtInqStats");
        mfstats_t pFStats = (mfstats_t)GetProcAddress(rpc, "RpcMgmtStatsVectorFree");
        mif_t pIfs = (mif_t)GetProcAddress(rpc, "RpcMgmtInqIfIds");
        if (pStats && pFStats && pIfs) {
            RPC_STATS_VECTOR *sv = NULL;
            CHECK(pStats(NULL, &sv) == RPC_S_OK && sv && sv->Count >= 4, "RpcMgmtInqStats failed");
            CHECK(pFStats(&sv) == RPC_S_OK && sv == NULL, "RpcMgmtStatsVectorFree failed");
            RPC_IF_ID_VECTOR *iv = NULL;
            CHECK(pIfs(NULL, &iv) == RPC_S_OK && iv != NULL, "RpcMgmtInqIfIds failed");
            if (iv) HeapFree(GetProcessHeap(), 0, iv);
        }
    }
}

/* ---- Test 2: ole32 REAL-Wine APIs ---- */
static void test_ole32(HMODULE ole)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx failed");

    typedef DWORD (WINAPI *ver_t)(void);
    ver_t pCoVer = (ver_t)GetProcAddress(ole, "CoBuildVersion");
    ver_t pOleVer = (ver_t)GetProcAddress(ole, "OleBuildVersion");
    CHECK(pCoVer && pOleVer && pCoVer() == pOleVer() && (pCoVer() >> 16) == 23, "Co/OleBuildVersion failed");

    /* CoFileTimeNow, CoGetCurrentProcess, CoGetCurrentLogicalThreadId, CallCancellation, CoSwitchCallContext, CoGet/SetState */
    typedef HRESULT (WINAPI *ftnow_t)(FILETIME *);
    typedef DWORD (WINAPI *cproc_t)(void);
    typedef HRESULT (WINAPI *ltid_t)(GUID *);
    typedef HRESULT (WINAPI *cc_t)(void *);
    typedef HRESULT (WINAPI *swctx_t)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *setst_t)(IUnknown *);
    typedef HRESULT (WINAPI *getst_t)(IUnknown **);
    typedef BOOL (WINAPI *valid_t)(IUnknown *);
    ftnow_t pFt = (ftnow_t)GetProcAddress(ole, "CoFileTimeNow");
    cproc_t pProc = (cproc_t)GetProcAddress(ole, "CoGetCurrentProcess");
    ltid_t pLtid = (ltid_t)GetProcAddress(ole, "CoGetCurrentLogicalThreadId");
    cc_t pEnCC = (cc_t)GetProcAddress(ole, "CoEnableCallCancellation");
    cc_t pDisCC = (cc_t)GetProcAddress(ole, "CoDisableCallCancellation");
    swctx_t pSw = (swctx_t)GetProcAddress(ole, "CoSwitchCallContext");
    setst_t pSetSt = (setst_t)GetProcAddress(ole, "CoSetState");
    getst_t pGetSt = (getst_t)GetProcAddress(ole, "CoGetState");
    valid_t pValid = (valid_t)GetProcAddress(ole, "IsValidInterface");
    CHECK(pFt && pProc && pLtid && pEnCC && pDisCC && pSw && pSetSt && pGetSt && pValid, "Basic ole32 exports missing");
    if (pFt && pProc && pLtid && pEnCC && pDisCC && pSw && pSetSt && pGetSt && pValid) {
        FILETIME ft = {0, 0};
        CHECK(pFt(&ft) == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime), "CoFileTimeNow failed");
        CHECK(pProc() != 0, "CoGetCurrentProcess returned 0");
        GUID g1 = {0}, g2 = {0};
        CHECK(pLtid(&g1) == S_OK && pLtid(&g2) == S_OK && IsEqualGUID(&g1, &g2) && !IsEqualGUID(&g1, &GUID_NULL), "LogicalThreadId failed");
        CHECK(pEnCC(NULL) == S_OK && pDisCC(NULL) == S_OK && pDisCC(NULL) == CO_E_NOTINITIALIZED, "CallCancellation failed");
        DummyUnk du = { &du_vtbl, 1 };
        IUnknown *old = NULL;
        CHECK(pSw((IUnknown *)&du, &old) == S_OK && old == NULL, "CoSwitchCallContext 1 failed");
        CHECK(pSw(NULL, &old) == S_OK && old == (IUnknown *)&du, "CoSwitchCallContext 2 failed");
        CHECK(pSetSt((IUnknown *)&du) == S_OK, "CoSetState failed");
        IUnknown *st = NULL;
        CHECK(pGetSt(&st) == S_OK && st == (IUnknown *)&du, "CoGetState failed");
        if (st) st->lpVtbl->Release(st);
        CHECK(pSetSt(NULL) == S_OK, "CoSetState(NULL) failed");
        CHECK(pValid((IUnknown *)&du) == TRUE, "IsValidInterface(valid) failed");
        CHECK(pValid(NULL) == FALSE, "IsValidInterface(NULL) failed");
        CHECK(pValid((IUnknown *)(uintptr_t)0x1234) == FALSE, "IsValidInterface(badptr) failed");
    }

    /* CoMarshalHresult / CoUnmarshalHresult */
    {
        typedef HRESULT (WINAPI *mh_t)(IStream *, HRESULT);
        typedef HRESULT (WINAPI *uh_t)(IStream *, HRESULT *);
        mh_t pMH = (mh_t)GetProcAddress(ole, "CoMarshalHresult");
        uh_t pUH = (uh_t)GetProcAddress(ole, "CoUnmarshalHresult");
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal failed");
        if (pMH && pUH && stm) {
            LARGE_INTEGER z = {{0, 0}};
            HRESULT hr_in = (HRESULT)0x80040123, hr_out = 0;
            CHECK(pMH(stm, hr_in) == S_OK, "CoMarshalHresult failed");
            stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
            CHECK(pUH(stm, &hr_out) == S_OK && hr_out == hr_in, "CoUnmarshalHresult mismatch: 0x%lx", (unsigned long)hr_out);
            stm->lpVtbl->Release(stm);
        }
    }

    /* CreateClassMoniker + MonikerCommonPrefixWith + CreateObjrefMoniker */
    {
        typedef HRESULT (WINAPI *ccm_t)(REFCLSID, IMoniker **);
        typedef HRESULT (WINAPI *com_t)(IUnknown *, IMoniker **);
        typedef HRESULT (WINAPI *mcp_t)(IMoniker *, IMoniker *, IMoniker **);
        ccm_t pCCM = (ccm_t)GetProcAddress(ole, "CreateClassMoniker");
        com_t pCOM = (com_t)GetProcAddress(ole, "CreateObjrefMoniker");
        mcp_t pMCP = (mcp_t)GetProcAddress(ole, "MonikerCommonPrefixWith");
        CHECK(pCCM && pCOM && pMCP, "Moniker exports missing");
        if (pCCM && pCOM && pMCP) {
            static const GUID test_cls = { 0xAABBCCDD, 0x1122, 0x3344, {0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC} };
            IMoniker *m1 = NULL, *m2 = NULL, *mc = NULL;
            CHECK(pCCM(&test_cls, &m1) == S_OK && m1, "CreateClassMoniker 1 failed");
            CHECK(pCCM(&test_cls, &m2) == S_OK && m2, "CreateClassMoniker 2 failed");
            DWORD sys = 0;
            CHECK(m1->lpVtbl->IsSystemMoniker(m1, &sys) == S_OK && sys == 7, "ClassMoniker sys != 7");
            CHECK(m1->lpVtbl->IsEqual(m1, m2) == S_OK, "ClassMoniker IsEqual failed");
            CHECK(pMCP(m1, m2, &mc) == MK_S_US && mc != NULL, "MonikerCommonPrefixWith failed");
            LPOLESTR disp = NULL;
            IBindCtx *bc = NULL;
            CreateBindCtx(0, &bc);
            CHECK(m1->lpVtbl->GetDisplayName(m1, bc, NULL, &disp) == S_OK && disp && wcsncmp(disp, L"clsid:AABBCCDD-", 15) == 0,
                  "ClassMoniker GetDisplayName failed");
            if (disp) CoTaskMemFree(disp);
            if (mc) mc->lpVtbl->Release(mc);
            m1->lpVtbl->Release(m1); m2->lpVtbl->Release(m2);
            DummyUnk du = { &du_vtbl, 1 };
            IMoniker *om = NULL;
            CHECK(pCOM((IUnknown *)&du, &om) == S_OK && om, "CreateObjrefMoniker failed");
            if (om) {
                CHECK(om->lpVtbl->IsSystemMoniker(om, &sys) == S_OK && sys == 8, "ObjrefMoniker sys != 8");
                IUnknown *bound = NULL;
                CHECK(om->lpVtbl->BindToObject(om, bc, NULL, &IID_IUnknown, (void **)&bound) == S_OK && bound == (IUnknown *)&du, "ObjrefMoniker BindToObject failed");
                if (bound) bound->lpVtbl->Release(bound);
                om->lpVtbl->Release(om);
            }
            if (bc) bc->lpVtbl->Release(bc);
        }
    }

    /* CreateDataCache + OleCreateDefaultHandler */
    {
        typedef HRESULT (WINAPI *cdc_t)(IUnknown *, REFCLSID, REFIID, void **);
        typedef HRESULT (WINAPI *odh_t)(REFCLSID, IUnknown *, REFIID, void **);
        cdc_t pCDC = (cdc_t)GetProcAddress(ole, "CreateDataCache");
        odh_t pODH = (odh_t)GetProcAddress(ole, "OleCreateDefaultHandler");
        CHECK(pCDC && pODH, "DataCache / DefaultHandler exports missing");
        if (pCDC && pODH) {
            IOleCache *cache = NULL;
            CHECK(pCDC(NULL, &GUID_NULL, &IID_IOleCache, (void **)&cache) == S_OK && cache, "CreateDataCache failed");
            if (cache) {
                FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                DWORD conn = 0;
                CHECK(cache->lpVtbl->Cache(cache, &fe, 0, &conn) == S_OK && conn != 0, "DataCache::Cache failed");
                HGLOBAL hg = GlobalAlloc(GHND, 16);
                strcpy((char *)GlobalLock(hg), "hello_cache");
                GlobalUnlock(hg);
                STGMEDIUM med = {0};
                med.tymed = TYMED_HGLOBAL;
                med.hGlobal = hg;
                CHECK(cache->lpVtbl->SetData(cache, &fe, &med, TRUE) == S_OK, "DataCache::SetData failed");
                IDataObject *dobj = NULL;
                CHECK(cache->lpVtbl->QueryInterface(cache, &IID_IDataObject, (void **)&dobj) == S_OK && dobj, "DataCache QI IDataObject failed");
                if (dobj) {
                    STGMEDIUM outm = {0};
                    CHECK(dobj->lpVtbl->GetData(dobj, &fe, &outm) == S_OK && outm.tymed == TYMED_HGLOBAL && outm.hGlobal, "DataCache::GetData failed");
                    if (outm.hGlobal) {
                        char *s = (char *)GlobalLock(outm.hGlobal);
                        CHECK(s && strcmp(s, "hello_cache") == 0, "DataCache payload mismatch");
                        GlobalUnlock(outm.hGlobal);
                        ReleaseStgMedium(&outm);
                    }
                    dobj->lpVtbl->Release(dobj);
                }
                CHECK(cache->lpVtbl->Uncache(cache, conn) == S_OK, "DataCache::Uncache failed");
                cache->lpVtbl->Release(cache);
            }
            IOleObject *oo = NULL;
            CHECK(pODH(&GUID_NULL, NULL, &IID_IOleObject, (void **)&oo) == S_OK && oo, "OleCreateDefaultHandler failed");
            if (oo) {
                SIZEL s1 = { 1234, 5678 }, s2 = { 0, 0 };
                CHECK(oo->lpVtbl->SetExtent(oo, DVASPECT_CONTENT, &s1) == S_OK, "DefaultHandler::SetExtent failed");
                CHECK(oo->lpVtbl->GetExtent(oo, DVASPECT_CONTENT, &s2) == S_OK && s2.cx == 1234 && s2.cy == 5678, "DefaultHandler::GetExtent mismatch");
                oo->lpVtbl->Release(oo);
            }
        }
    }

    /* OleConvertIStorageToOLESTREAM / OleConvertOLESTREAMToIStorage round-trip */
    {
        typedef HRESULT (WINAPI *s2o_t)(IStorage *, void *);
        typedef HRESULT (WINAPI *o2s_t)(void *, IStorage *, const void *);
        s2o_t pS2O = (s2o_t)GetProcAddress(ole, "OleConvertIStorageToOLESTREAM");
        o2s_t pO2S = (o2s_t)GetProcAddress(ole, "OleConvertOLESTREAMToIStorage");
        if (pS2O && pO2S) {
            ILockBytes *lb1 = NULL, *lb2 = NULL;
            IStorage *s1 = NULL, *s2 = NULL;
            CreateILockBytesOnHGlobal(NULL, TRUE, &lb1);
            CreateILockBytesOnHGlobal(NULL, TRUE, &lb2);
            StgCreateDocfileOnILockBytes(lb1, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1);
            StgCreateDocfileOnILockBytes(lb2, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s2);
            static const GUID cls_orig = { 0x11223344, 0x5566, 0x7788, {1,2,3,4,5,6,7,8} };
            WriteClassStg(s1, &cls_orig);
            MemOleStream mos = { &mos_vtbl, {0}, 0, 0 };
            CHECK(pS2O(s1, &mos) == S_OK && mos.len > 16, "OleConvertIStorageToOLESTREAM failed");
            CHECK(pO2S(&mos, s2, NULL) == S_OK, "OleConvertOLESTREAMToIStorage failed");
            GUID cls_back = {0};
            CHECK(ReadClassStg(s2, &cls_back) == S_OK && IsEqualGUID(&cls_orig, &cls_back), "OLESTREAM round-trip CLSID mismatch");
            s1->lpVtbl->Release(s1); s2->lpVtbl->Release(s2);
            lb1->lpVtbl->Release(lb1); lb2->lpVtbl->Release(lb2);
        }
    }

    /* StgConvertVariantToProperty / StgConvertPropertyToVariant round-trip */
    {
        typedef void *(WINAPI *v2p_t)(const PROPVARIANT *, USHORT, void *, ULONG *, PROPID, BOOLEAN, ULONG *);
        typedef BOOLEAN (WINAPI *p2v_t)(const void *, USHORT, PROPVARIANT *, void *);
        v2p_t pV2P = (v2p_t)GetProcAddress(ole, "StgConvertVariantToProperty");
        p2v_t pP2V = (p2v_t)GetProcAddress(ole, "StgConvertPropertyToVariant");
        CHECK(pV2P && pP2V, "StgConvert*Property* exports missing");
        if (pV2P && pP2V) {
            PROPVARIANT in = {0}, out = {0};
            in.vt = VT_LPWSTR;
            in.pwszVal = L"TitaniaProp450";
            unsigned char buf[256] = {0};
            ULONG cb = sizeof(buf);
            CHECK(pV2P(&in, 1200, buf, &cb, 2, FALSE, NULL) != NULL && cb > 8, "StgConvertVariantToProperty failed");
            CHECK(pP2V(buf, 1200, &out, NULL) == TRUE && out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"TitaniaProp450") == 0,
                  "StgConvertPropertyToVariant mismatch");
            if (out.pwszVal) CoTaskMemFree(out.pwszVal);
        }
    }

    /* SNB & STGMEDIUM UserMarshal round-trip */
    {
        typedef ULONG (WINAPI *snb_sz_t)(ULONG *, ULONG, WCHAR ***);
        typedef unsigned char *(WINAPI *snb_m_t)(ULONG *, unsigned char *, WCHAR ***);
        typedef unsigned char *(WINAPI *snb_u_t)(ULONG *, unsigned char *, WCHAR ***);
        typedef void (WINAPI *snb_f_t)(ULONG *, WCHAR ***);
        snb_sz_t pSz = (snb_sz_t)GetProcAddress(ole, "SNB_UserSize");
        snb_m_t pM = (snb_m_t)GetProcAddress(ole, "SNB_UserMarshal");
        snb_u_t pU = (snb_u_t)GetProcAddress(ole, "SNB_UserUnmarshal");
        snb_f_t pF = (snb_f_t)GetProcAddress(ole, "SNB_UserFree");
        CHECK(pSz && pM && pU && pF, "SNB_User* missing");
        if (pSz && pM && pU && pF) {
            WCHAR *names[] = { L"alpha", L"beta", NULL };
            WCHAR **snb_in = names, **snb_out = NULL;
            ULONG flags = 0;
            ULONG sz = pSz(&flags, 0, &snb_in);
            unsigned char *wire = (unsigned char *)calloc(1, sz + 16);
            pM(&flags, wire, &snb_in);
            pU(&flags, wire, &snb_out);
            CHECK(snb_out && snb_out[0] && wcscmp(snb_out[0], L"alpha") == 0 && snb_out[1] && wcscmp(snb_out[1], L"beta") == 0 && snb_out[2] == NULL,
                  "SNB round-trip mismatch");
            pF(&flags, &snb_out);
            CHECK(snb_out == NULL, "SNB_UserFree did not null out");
            free(wire);
        }

        typedef ULONG (WINAPI *sm_sz_t)(ULONG *, ULONG, STGMEDIUM *);
        typedef unsigned char *(WINAPI *sm_m_t)(ULONG *, unsigned char *, STGMEDIUM *);
        typedef unsigned char *(WINAPI *sm_u_t)(ULONG *, unsigned char *, STGMEDIUM *);
        typedef void (WINAPI *sm_f_t)(ULONG *, STGMEDIUM *);
        sm_sz_t pSSz = (sm_sz_t)GetProcAddress(ole, "STGMEDIUM_UserSize");
        sm_m_t pSM = (sm_m_t)GetProcAddress(ole, "STGMEDIUM_UserMarshal");
        sm_u_t pSU = (sm_u_t)GetProcAddress(ole, "STGMEDIUM_UserUnmarshal");
        sm_f_t pSF = (sm_f_t)GetProcAddress(ole, "STGMEDIUM_UserFree");
        CHECK(pSSz && pSM && pSU && pSF, "STGMEDIUM_User* missing");
        if (pSSz && pSM && pSU && pSF) {
            STGMEDIUM sm_in = {0}, sm_out = {0};
            sm_in.tymed = TYMED_FILE;
            sm_in.lpszFileName = L"C:\\test\\doc.bin";
            ULONG flags = 0;
            ULONG sz = pSSz(&flags, 0, &sm_in);
            unsigned char *wire = (unsigned char *)calloc(1, sz + 32);
            pSM(&flags, wire, &sm_in);
            pSU(&flags, wire, &sm_out);
            CHECK(sm_out.tymed == TYMED_FILE && sm_out.lpszFileName && wcscmp(sm_out.lpszFileName, L"C:\\test\\doc.bin") == 0,
                  "STGMEDIUM FILE round-trip mismatch");
            pSF(&flags, &sm_out);
            free(wire);
        }
    }

    CoUninitialize();
}

/* ---- Test 3: combase REAL-Wine APIs ---- */
static void test_combase(HMODULE cb)
{
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, uint32_t, HSTRING_ *);
    typedef const WCHAR *(WINAPI *wraw_t)(HSTRING_, uint32_t *);
    typedef HRESULT (WINAPI *wdel_t)(HSTRING_);
    typedef HRESULT (WINAPI *wpre_t)(uint32_t, WCHAR **, HSTRING_BUFFER_ *);
    typedef HRESULT (WINAPI *wpro_t)(HSTRING_BUFFER_, HSTRING_ *);
    typedef HRESULT (WINAPI *wdbuf_t)(HSTRING_BUFFER_);
    typedef HRESULT (WINAPI *wsub_t)(HSTRING_, uint32_t, HSTRING_ *);
    typedef HRESULT (WINAPI *wsubl_t)(HSTRING_, uint32_t, uint32_t, HSTRING_ *);
    typedef HRESULT (WINAPI *wtrim_t)(HSTRING_, HSTRING_, HSTRING_ *);
    wcs_t pWCS = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wraw_t pRaw = (wraw_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    wdel_t pDel = (wdel_t)GetProcAddress(cb, "WindowsDeleteString");
    wpre_t pPre = (wpre_t)GetProcAddress(cb, "WindowsPreallocateStringBuffer");
    wpro_t pPro = (wpro_t)GetProcAddress(cb, "WindowsPromoteStringBuffer");
    wdbuf_t pDBuf = (wdbuf_t)GetProcAddress(cb, "WindowsDeleteStringBuffer");
    wsub_t pSub = (wsub_t)GetProcAddress(cb, "WindowsSubstring");
    wsubl_t pSubL = (wsubl_t)GetProcAddress(cb, "WindowsSubstringWithSpecifiedLength");
    wtrim_t pTrimS = (wtrim_t)GetProcAddress(cb, "WindowsTrimStringStart");
    wtrim_t pTrimE = (wtrim_t)GetProcAddress(cb, "WindowsTrimStringEnd");
    CHECK(pWCS && pRaw && pDel && pPre && pPro && pDBuf && pSub && pSubL && pTrimS && pTrimE, "WinRT string exports missing");

    if (pWCS && pRaw && pDel && pPre && pPro && pDBuf && pSub && pSubL && pTrimS && pTrimE) {
        /* Preallocate -> Promote -> pointer identity */
        WCHAR *bufp = NULL;
        HSTRING_BUFFER_ bh = NULL;
        HSTRING_ hs = NULL;
        CHECK(pPre(6, &bufp, &bh) == S_OK && bufp && bh, "WindowsPreallocateStringBuffer failed");
        memcpy(bufp, L"xxabxx", 6 * sizeof(WCHAR));
        CHECK(pPro(bh, &hs) == S_OK && hs, "WindowsPromoteStringBuffer failed");
        uint32_t len = 0;
        const WCHAR *raw = pRaw(hs, &len);
        CHECK(raw == bufp && len == 6 && wcscmp(raw, L"xxabxx") == 0, "Promoted HSTRING mismatch");

        /* Unpromoted delete */
        WCHAR *bufp2 = NULL; HSTRING_BUFFER_ bh2 = NULL;
        CHECK(pPre(4, &bufp2, &bh2) == S_OK && pDBuf(bh2) == S_OK, "WindowsDeleteStringBuffer failed");

        /* Substring / SubstringWithSpecifiedLength / TrimStart / TrimEnd */
        HSTRING_ s1 = NULL, s2 = NULL, trim = NULL, t1 = NULL, t2 = NULL;
        CHECK(pSub(hs, 2, &s1) == S_OK && wcscmp(pRaw(s1, &len), L"abxx") == 0, "WindowsSubstring mismatch");
        CHECK(pSubL(hs, 2, 2, &s2) == S_OK && wcscmp(pRaw(s2, &len), L"ab") == 0, "WindowsSubstringWithSpecifiedLength mismatch");
        CHECK(pSub(hs, 99, &t1) == (HRESULT)0x8000000B, "Expected E_BOUNDS");
        pWCS(L"xx", 2, &trim);
        CHECK(pTrimS(hs, trim, &t1) == S_OK && wcscmp(pRaw(t1, &len), L"abxx") == 0, "WindowsTrimStringStart mismatch");
        CHECK(pTrimE(hs, trim, &t2) == S_OK && wcscmp(pRaw(t2, &len), L"xxab") == 0, "WindowsTrimStringEnd mismatch");

        /* HSTRING UserMarshal round-trip */
        typedef ULONG (WINAPI *hsz_t)(ULONG *, ULONG, HSTRING_ *);
        typedef unsigned char *(WINAPI *hm_t)(ULONG *, unsigned char *, HSTRING_ *);
        typedef unsigned char *(WINAPI *hu_t)(ULONG *, unsigned char *, HSTRING_ *);
        typedef void (WINAPI *hf_t)(ULONG *, HSTRING_ *);
        hsz_t pHSz = (hsz_t)GetProcAddress(cb, "HSTRING_UserSize");
        hm_t pHM = (hm_t)GetProcAddress(cb, "HSTRING_UserMarshal");
        hu_t pHU = (hu_t)GetProcAddress(cb, "HSTRING_UserUnmarshal");
        hf_t pHF = (hf_t)GetProcAddress(cb, "HSTRING_UserFree");
        CHECK(pHSz && pHM && pHU && pHF, "HSTRING_User* missing");
        if (pHSz && pHM && pHU && pHF) {
            ULONG flags = 0; /* remote */
            ULONG sz = pHSz(&flags, 0, &hs);
            unsigned char *wire = (unsigned char *)calloc(1, sz + 16);
            pHM(&flags, wire, &hs);
            HSTRING_ hout = NULL;
            pHU(&flags, wire, &hout);
            CHECK(hout && wcscmp(pRaw(hout, &len), L"xxabxx") == 0 && len == 6, "HSTRING_UserUnmarshal mismatch");
            pHF(&flags, &hout);
            CHECK(hout == NULL, "HSTRING_UserFree failed");
            free(wire);
        }
        pDel(hs); pDel(s1); pDel(s2); pDel(trim); pDel(t1); pDel(t2);
    }

    /* RoGet/SetErrorReportingFlags, InternalIsProcessInitialized, CoCreate/Get/SetErrorInfo */
    {
        typedef HRESULT (WINAPI *rgf_t)(uint32_t *);
        typedef HRESULT (WINAPI *rsf_t)(uint32_t);
        typedef BOOL (WINAPI *ipi_t)(void);
        rgf_t pRGF = (rgf_t)GetProcAddress(cb, "RoGetErrorReportingFlags");
        rsf_t pRSF = (rsf_t)GetProcAddress(cb, "RoSetErrorReportingFlags");
        ipi_t pIPI = (ipi_t)GetProcAddress(cb, "InternalIsProcessInitialized");
        CHECK(pRGF && pRSF && pIPI, "Ro*ErrorReportingFlags / InternalIsProcessInitialized missing");
        if (pRGF && pRSF && pIPI) {
            uint32_t fl = 0;
            CHECK(pRGF(&fl) == S_OK && fl == 4, "Default RoErrorReportingFlags expected 4");
            CHECK(pRSF(0x5) == S_OK && pRGF(&fl) == S_OK && fl == 5, "RoSetErrorReportingFlags failed");
            CHECK(pRSF(0x100) == E_INVALIDARG, "RoSetErrorReportingFlags(0x100) expected E_INVALIDARG");
            pRSF(4);
            CHECK(pIPI() == FALSE, "Expected FALSE before CoInitialize");
            CoInitializeEx(NULL, COINIT_MULTITHREADED);
            CHECK(pIPI() == TRUE, "Expected TRUE after CoInitializeEx");
            CoUninitialize();
        }
    }

    /* InternalIrot* full lifecycle */
    {
        typedef struct { ULONG ulCntData; BYTE abData[32]; } MKD;
        typedef struct { ULONG ulCntData; BYTE abData[32]; } IFD;
        typedef struct { ULONG size; IFD *interfaces[1]; } IFL;
        typedef HRESULT (WINAPI *ireg_t)(const void *, const void *, const void *, const FILETIME *, DWORD, DWORD *, void **);
        typedef HRESULT (WINAPI *irev_t)(DWORD, void **, void **, void **);
        typedef HRESULT (WINAPI *irun_t)(const void *);
        typedef HRESULT (WINAPI *iget_t)(const void *, void **, DWORD *);
        typedef HRESULT (WINAPI *inote_t)(DWORD, const FILETIME *);
        typedef HRESULT (WINAPI *itime_t)(const void *, FILETIME *);
        typedef HRESULT (WINAPI *ienum_t)(void **);
        ireg_t pReg = (ireg_t)GetProcAddress(cb, "InternalIrotRegister");
        irev_t pRev = (irev_t)GetProcAddress(cb, "InternalIrotRevoke");
        irun_t pRun = (irun_t)GetProcAddress(cb, "InternalIrotIsRunning");
        iget_t pGet = (iget_t)GetProcAddress(cb, "InternalIrotGetObject");
        inote_t pNote = (inote_t)GetProcAddress(cb, "InternalIrotNoteChangeTime");
        itime_t pTime = (itime_t)GetProcAddress(cb, "InternalIrotGetTimeOfLastChange");
        ienum_t pEnum = (ienum_t)GetProcAddress(cb, "InternalIrotEnumRunning");
        CHECK(pReg && pRev && pRun && pGet && pNote && pTime && pEnum, "InternalIrot* missing");
        if (pReg && pRev && pRun && pGet && pNote && pTime && pEnum) {
            MKD key = { 8, "key_450!" };
            IFD obj = { 6, "objdat" };
            IFD mk = { 5, "mkdat" };
            FILETIME ft1 = { 100, 200 }, ft2 = { 300, 400 }, ft_out = { 0, 0 };
            DWORD cookie = 0; void *ctx = NULL;
            CHECK(pRun(&key) == S_FALSE, "IrotIsRunning expected S_FALSE before register");
            CHECK(pReg(&key, &obj, &mk, &ft1, 0, &cookie, &ctx) == S_OK && cookie != 0, "InternalIrotRegister failed");
            CHECK(pRun(&key) == S_OK, "IrotIsRunning expected S_OK after register");
            IFD *got_obj = NULL; DWORD got_ck = 0;
            CHECK(pGet(&key, (void **)&got_obj, &got_ck) == S_OK && got_obj && got_obj->ulCntData == 6 && memcmp(got_obj->abData, "objdat", 6) == 0,
                  "InternalIrotGetObject mismatch");
            if (got_obj) CoTaskMemFree(got_obj);
            CHECK(pNote(cookie, &ft2) == S_OK, "InternalIrotNoteChangeTime failed");
            CHECK(pTime(&key, &ft_out) == S_OK && ft_out.dwLowDateTime == 300 && ft_out.dwHighDateTime == 400, "InternalIrotGetTimeOfLastChange mismatch");
            IFL *lst = NULL;
            CHECK(pEnum((void **)&lst) == S_OK && lst && lst->size >= 1, "InternalIrotEnumRunning failed");
            if (lst) {
                for (ULONG i = 0; i < lst->size; i++) CoTaskMemFree(lst->interfaces[i]);
                CoTaskMemFree(lst);
            }
            IFD *ro = NULL, *rm = NULL;
            CHECK(pRev(cookie, &ctx, (void **)&ro, (void **)&rm) == S_OK, "InternalIrotRevoke failed");
            if (ro) CoTaskMemFree(ro);
            if (rm) CoTaskMemFree(rm);
            CHECK(pRun(&key) == S_FALSE, "IrotIsRunning expected S_FALSE after revoke");
        }
    }
}

int main(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(rpc && ole && cb, "Failed to load rpcrt4/ole32/combase");
    if (rpc) test_rpcrt4(rpc);
    if (ole) test_ole32(ole);
    if (cb) test_combase(cb);
    if (failures) {
        fprintf(stderr, "P3_COM_450 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("P3_COM_450 OK\n");
    return 0;
}
