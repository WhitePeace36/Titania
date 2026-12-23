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

static volatile DWORD g_veh_exc = 0;
static LONG CALLBACK rpc_exc_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == (DWORD)RPC_X_BAD_STUB_DATA || code == (DWORD)RPC_S_INVALID_TAG || code == (DWORD)RPC_S_INVALID_BOUND) {
        g_veh_exc = code;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* once the process has a server endpoint no stack size is taken any more, with or without RpcServerListen (Windows 11,
 * sweep165 RpcMgmtSetServerStackSize.server_listens.* and after_RpcServerRegisterIf_and_UseProtseq_no_listen.0x20000);
 * test_rpcrt4 has the values before. Runs last: the endpoint stays */
static void test_stack_size_with_endpoint(HMODULE rpc)
{
    RPC_STATUS (WINAPI *pSetStack)(ULONG) = (RPC_STATUS (WINAPI *)(ULONG))GetProcAddress(rpc, "RpcMgmtSetServerStackSize");
    RPC_STATUS (WINAPI *pUsePs)(const WCHAR *, unsigned, void *) = (RPC_STATUS (WINAPI *)(const WCHAR *, unsigned, void *))GetProcAddress(rpc, "RpcServerUseProtseqW");
    static const ULONG v[] = { 0, 0x10000, 0x20000, 0x80000 };
    CHECK(pSetStack && pUsePs, "stack size exports");
    if (!pSetStack || !pUsePs) return;
    for (int i = 0; i < 4; i++) CHECK(pSetStack(v[i]) == RPC_S_OK, "stack size %#lx before an endpoint", v[i]);
    CHECK(pUsePs(L"ncalrpc", 10, NULL) == RPC_S_OK, "RpcServerUseProtseqW(ncalrpc)");
    for (int i = 0; i < 4; i++) CHECK(pSetStack(v[i]) == RPC_S_CANNOT_SUPPORT, "stack size %#lx with an endpoint", v[i]);
}

/* ---- Test 1: rpcrt4 replaced stubs + core RPC runtime ---- */
static void test_rpcrt4(HMODULE rpc)
{
    /* 1. RpcMgmtSetServerStackSize */
    typedef RPC_STATUS (WINAPI *set_stack_t)(ULONG);
    set_stack_t pSetStack = (set_stack_t)GetProcAddress(rpc, "RpcMgmtSetServerStackSize");
    CHECK(pSetStack != NULL, "RpcMgmtSetServerStackSize missing");
    if (pSetStack) {
        /* Windows 11, p3_com_450:100-102 and sweep165 RpcMgmtSetServerStackSize.first_rpc_call_of_the_process.* */
        CHECK(pSetStack(0) == RPC_S_OK, "SetServerStackSize(0) expected RPC_S_OK");
        CHECK(pSetStack(256 * 1024) == RPC_S_OK, "SetServerStackSize(256K) expected RPC_S_OK");
        CHECK(pSetStack(512 * 1024) == RPC_S_OK, "SetServerStackSize(512K) expected RPC_S_OK");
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
                /* M7: qos_ver 2..5 accepted, 0/6 rejected */
                CHECK(pInqExW(b, NULL, &lvl, &svc, NULL, &az, 2, &qos) == RPC_S_OK, "InqAuthInfoExW qos_ver=2 failed");
                CHECK(pInqExW(b, NULL, &lvl, &svc, NULL, &az, 5, &qos) == RPC_S_OK, "InqAuthInfoExW qos_ver=5 failed");
                CHECK(pInqExW(b, NULL, &lvl, &svc, NULL, &az, 0, &qos) == RPC_S_INVALID_ARG, "InqAuthInfoExW qos_ver=0 should fail");
                CHECK(pInqExW(b, NULL, &lvl, &svc, NULL, &az, 6, &qos) == RPC_S_INVALID_ARG, "InqAuthInfoExW qos_ver=6 should fail");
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
            /* H10: oversized tower_length rejected safely without OOB read */
            TWR bad_twr;
            bad_twr.len = 0x200000u;
            bad_twr.data[0] = 0;
            CHECK(pExp(&bad_twr, NULL, NULL, NULL, NULL, NULL) != RPC_S_OK, "TowerExplode huge length should fail");
        }
        /* H10: RpcErrorLoadErrorInfo oversized blob rejected safely */
        typedef RPC_STATUS (WINAPI *eeload_t)(void *, size_t, void *);
        eeload_t pEELoad = (eeload_t)GetProcAddress(rpc, "RpcErrorLoadErrorInfo");
        CHECK(pEELoad != NULL, "RpcErrorLoadErrorInfo missing");
        if (pEELoad) {
            unsigned char dummy_eh[64] = {0};
            unsigned char small_blob[8] = {0};
            CHECK(pEELoad(small_blob, 32u * 1024u * 1024u, dummy_eh) != RPC_S_OK, "RpcErrorLoadErrorInfo huge blob should fail");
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
            unsigned char async_buf[sizeof(void *) == 8 ? 112 : 68];   /* sizeof(RPC_ASYNC_STATE) */
            CHECK(pAInit(async_buf, sizeof(async_buf) + 1) == ERROR_INVALID_PARAMETER, "a wrong size is refused");
            CHECK(pAInit(async_buf, sizeof(async_buf)) == RPC_S_OK, "RpcAsyncInitializeHandle failed");
            /* H9: I_RpcAsyncSetHandle must preserve msg.Handle and store async in ReservedForRuntime */
            typedef RPC_STATUS (WINAPI *iset_t)(PRPC_MESSAGE, void *);
            iset_t pISet = (iset_t)GetProcAddress(rpc, "I_RpcAsyncSetHandle");
            CHECK(pISet != NULL, "I_RpcAsyncSetHandle missing");
            if (pISet) {
                RPC_MESSAGE msg;
                memset(&msg, 0, sizeof(msg));
                RPC_BINDING_HANDLE ah = NULL;
                CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[test_async_450]", &ah) == RPC_S_OK && ah != NULL,
                      "RpcBindingFromStringBindingA for I_RpcAsyncSetHandle");
                msg.Handle = ah;
                CHECK(pISet(&msg, async_buf) == RPC_S_OK, "I_RpcAsyncSetHandle failed");
                CHECK(msg.Handle == ah &&
                      msg.ReservedForRuntime == async_buf && (msg.RpcFlags & 0x8000u),
                      "I_RpcAsyncSetHandle clobbered Handle or missed ReservedForRuntime/RPC_BUFFER_ASYNC");
                if (ah) RpcBindingFree(&ah);
            }
            CHECK(pAStat(async_buf) == RPC_S_INVALID_BINDING, "no call runs on the handle yet");
            CHECK(pAAbrt(async_buf, RPC_S_CALL_FAILED) == RPC_S_OK, "RpcAsyncAbortCall failed");
            CHECK(pAStat(async_buf) == RPC_S_CALL_FAILED, "Expected RPC_S_CALL_FAILED after abort");
            /* H9: 4-byte reply does not overflow into adjacent canary */
            struct { DWORD rep; DWORD canary; } rbox = { 0, 0xA5A55A5Au };
            CHECK(pACmp(async_buf, &rbox.rep) == RPC_S_CALL_FAILED && rbox.canary == 0xA5A55A5Au,
                  "RpcAsyncCompleteCall mismatch or stack overflow");
        }

        /* H8: NdrpClientCall2 exported on BOTH x64 and i386 */
        CHECK(GetProcAddress(rpc, "NdrpClientCall2") != NULL, "NdrpClientCall2 missing");

        /* C5: NdrContextHandleInitialize + NDRSContextMarshall standalone round-trip (no allocator mismatch) */
        {
            typedef void *(WINAPI *chi_t)(PMIDL_STUB_MESSAGE, const unsigned char *);
            typedef void (WINAPI *scm_t)(void *, void *, void *);
            chi_t pCHI = (chi_t)GetProcAddress(rpc, "NdrContextHandleInitialize");
            scm_t pSCM = (scm_t)GetProcAddress(rpc, "NDRSContextMarshall");
            CHECK(pCHI && pSCM, "NdrContextHandleInitialize / NDRSContextMarshall missing");
            if (pCHI && pSCM) {
                MIDL_STUB_MESSAGE sm;
                memset(&sm, 0, sizeof(sm));
                void *sctx = pCHI(&sm, NULL);
                CHECK(sctx != NULL, "NdrContextHandleInitialize failed");
                if (sctx) {
                    unsigned char wire20[20];
                    memset(wire20, 0xCC, sizeof(wire20));
                    pSCM(sctx, wire20, NULL);
                    CHECK(wire20[0] == 0 && wire20[19] == 0, "NDRSContextMarshall null context should zero 20 bytes");
                }
            }
        }

        /* H2: NdrGetUserMarshalInfo with real 'USRC' USER_MARSHAL_CB + plain ULONG safety */
        {
            typedef RPC_STATUS (WINAPI *gumi_t)(ULONG *, ULONG, void *);
            gumi_t pGUMI = (gumi_t)GetProcAddress(rpc, "NdrGetUserMarshalInfo");
            CHECK(pGUMI != NULL, "NdrGetUserMarshalInfo missing");
            if (pGUMI) {
                struct {
                    ULONG InformationLevel;
                    void *Buffer;
                    ULONG BufferSize;
                    void *pfnAllocate;
                    void *pfnFree;
                    void *pRpcChannelBuffer;
                    ULONG_PTR Reserved[5];
                } info;
                unsigned char wire_mem[64] = {0};
                MIDL_STUB_MESSAGE sm;
                memset(&sm, 0, sizeof(sm));
                sm.Buffer = wire_mem + 8;
                sm.BufferStart = wire_mem;
                sm.BufferEnd = wire_mem + sizeof(wire_mem);
                struct {
                    ULONG Flags;
                    PMIDL_STUB_MESSAGE pStubMsg;
                    const unsigned char *pReserve;
                    ULONG Signature;
                    int CBType; /* USER_MARSHAL_CB layout; Buffer is only reported for MARSHALL/UNMARSHALL */
                    const unsigned char *pFormat, *pTypeFormat;
                } cb;
                memset(&cb, 0, sizeof(cb));
                cb.pStubMsg = &sm;
                cb.Signature = 0x55535243u; /* 'USRC' */
                cb.CBType = 1;              /* USER_MARSHAL_CB_MARSHALL (Wine ndr_marshall.c test_NdrGetUserMarshalInfo) */
                memset(&info, 0, sizeof(info));
                CHECK(pGUMI(&cb.Flags, 1, &info) == RPC_S_OK && info.Buffer == sm.Buffer && info.BufferSize == 56,
                      "NdrGetUserMarshalInfo 'USRC' failed: buf=%p sz=%lu", info.Buffer, (unsigned long)info.BufferSize);
                /* Plain stack ULONG (no 'USRC' signature) must not fault: RPC_S_INVALID_ARG
                   (Wine ndr_marshall.c test_NdrGetUserMarshalInfo Signature=0 row; 9cde800f) */
                ULONG plain_fl = 0;
                memset(&info, 0, sizeof(info));
                CHECK(pGUMI(&plain_fl, 1, &info) == RPC_S_INVALID_ARG && info.Buffer == NULL, "NdrGetUserMarshalInfo plain ULONG failed");
            }
        }

        /* M3: NdrClearOutParameters zeroes referent for [out] LONG * */
        {
            typedef void (WINAPI *cop_t)(PMIDL_STUB_MESSAGE, const unsigned char *, void *);
            cop_t pCOP = (cop_t)GetProcAddress(rpc, "NdrClearOutParameters");
            CHECK(pCOP != NULL, "NdrClearOutParameters missing");
            if (pCOP) {
                /* FC_RP (0x11), FC_SIMPLE_POINTER (0x08), FC_LONG (0x08), FC_PAD (0x5c) */
                static const unsigned char fmt_rp_long[] = { 0x11, 0x08, 0x08, 0x5c };
                MIDL_STUB_DESC sd;
                MIDL_STUB_MESSAGE sm;
                memset(&sd, 0, sizeof(sd));
                memset(&sm, 0, sizeof(sm));
                sd.pFormatTypes = fmt_rp_long;
                sm.StubDesc = &sd;
                LONG out_val = 0x12345678;
                pCOP(&sm, fmt_rp_long, &out_val);
                CHECK(out_val == 0, "NdrClearOutParameters did not zero LONG* referent (got 0x%lx)", (unsigned long)out_val);
            }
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
            /* C3: Register a real RPC interface and verify RpcMgmtInqIfIds preserves IfId[0]->Uuid without x64 padding overlap */
            RPC_SERVER_INTERFACE sif;
            memset(&sif, 0, sizeof(sif));
            sif.Length = sizeof(sif);
            sif.InterfaceId.SyntaxGUID.Data1 = 0x45012345u;
            sif.InterfaceId.SyntaxGUID.Data2 = 0xABCDu;
            sif.InterfaceId.SyntaxGUID.Data3 = 0x4321u;
            sif.InterfaceId.SyntaxVersion.MajorVersion = 1;
            sif.InterfaceId.SyntaxVersion.MinorVersion = 2;
            sif.TransferSyntax.SyntaxGUID.Data1 = 0x8A885D04u;
            sif.TransferSyntax.SyntaxVersion.MajorVersion = 2;
            CHECK(RpcServerRegisterIf(&sif, NULL, NULL) == RPC_S_OK, "RpcServerRegisterIf failed");
            RPC_IF_ID_VECTOR *iv = NULL;
            CHECK(pIfs(NULL, &iv) == RPC_S_OK && iv != NULL && iv->Count >= 1, "RpcMgmtInqIfIds with registered if failed");
            if (iv) {
                int found_if = 0;
                for (ULONG i = 0; i < iv->Count; i++) {
                    if (iv->IfId[i] && iv->IfId[i]->Uuid.Data1 == 0x45012345u &&
                        iv->IfId[i]->Uuid.Data2 == 0xABCDu && iv->IfId[i]->VersMajor == 1 && iv->IfId[i]->VersMinor == 2)
                        found_if = 1;
                }
                CHECK(found_if, "RpcMgmtInqIfIds did not preserve registered interface UUID (C3)");
                HeapFree(GetProcessHeap(), 0, iv);
            }
            RpcServerUnregisterIf(&sif, NULL, FALSE);
        }
    }
}

/* Mock IDataObject for H4 DataCache OnRun/Load/OnStop DAdvise/DUnadvise accounting */
typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    int advise_cnt;
    int unadvise_cnt;
    DWORD next_conn;
} MockAdviseDataObj;
static HRESULT WINAPI mado_qi(IDataObject *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        iface->lpVtbl->AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mado_addref(IDataObject *iface) { return (ULONG)InterlockedIncrement(&((MockAdviseDataObj *)iface)->refs); }
static ULONG WINAPI mado_release(IDataObject *iface) { return (ULONG)InterlockedDecrement(&((MockAdviseDataObj *)iface)->refs); }
static HRESULT WINAPI mado_getdata(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mado_getdatahere(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mado_querygetdata(IDataObject *i, FORMATETC *f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mado_canon(IDataObject *i, FORMATETC *f, FORMATETC *o) { (void)i; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI mado_setdata(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI mado_enumfmt(IDataObject *i, DWORD d, IEnumFORMATETC **e) { (void)i; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI mado_dadvise(IDataObject *iface, FORMATETC *f, DWORD advf, IAdviseSink *sink, DWORD *conn)
{
    MockAdviseDataObj *m = (MockAdviseDataObj *)iface;
    (void)f; (void)advf; (void)sink;
    m->advise_cnt++;
    if (conn) *conn = ++m->next_conn;
    return S_OK;
}
static HRESULT WINAPI mado_dunadvise(IDataObject *iface, DWORD conn)
{
    MockAdviseDataObj *m = (MockAdviseDataObj *)iface;
    if (conn) m->unadvise_cnt++;
    return S_OK;
}
static HRESULT WINAPI mado_enumadv(IDataObject *i, IEnumSTATDATA **e) { (void)i; (void)e; return E_NOTIMPL; }
static const IDataObjectVtbl g_mado_vtbl = {
    mado_qi, mado_addref, mado_release,
    mado_getdata, mado_getdatahere, mado_querygetdata, mado_canon, mado_setdata, mado_enumfmt,
    mado_dadvise, mado_dunadvise, mado_enumadv
};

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
    CHECK(pGetSt == NULL, "CoGetState exported (Windows 11 has none)");
    valid_t pValid = (valid_t)GetProcAddress(ole, "IsValidInterface");
    CHECK(pFt && pProc && pLtid && pEnCC && pDisCC && pSw && pSetSt && pValid, "Basic ole32 exports missing");
    if (pFt && pProc && pLtid && pEnCC && pDisCC && pSw && pSetSt && pValid) {
        FILETIME ft = {0, 0};
        CHECK(pFt(&ft) == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime), "CoFileTimeNow failed");
        CHECK(pProc() != 0, "CoGetCurrentProcess returned 0");
        GUID g1 = {0}, g2 = {0};
        CHECK(pLtid(&g1) == S_OK && pLtid(&g2) == S_OK && IsEqualGUID(&g1, &g2) && !IsEqualGUID(&g1, &GUID_NULL), "LogicalThreadId failed");
        CHECK(pEnCC(NULL) == S_OK && pDisCC(NULL) == S_OK && pDisCC(NULL) == (HRESULT)0x80010140 /* CO_E_CANCEL_DISABLED */, "CallCancellation failed");
        DummyUnk du = { &du_vtbl, 1 };
        IUnknown *old = NULL, *got_ctx = NULL;
        CHECK(pSw((IUnknown *)&du, &old) == S_OK && old == NULL, "CoSwitchCallContext 1 failed");
        /* M1: CoGetCallContext sees switched context */
        CHECK(CoGetCallContext(&IID_IUnknown, (void **)&got_ctx) == S_OK && got_ctx == (IUnknown *)&du,
              "CoGetCallContext did not return CoSwitchCallContext object (M1)");
        if (got_ctx) got_ctx->lpVtbl->Release(got_ctx);
        CHECK(pSw(NULL, &old) == S_OK && old == (IUnknown *)&du, "CoSwitchCallContext 2 failed");
        /* H7: CoIsHandlerConnected must probe bogus pointer safely */
        typedef BOOL (WINAPI *ihc_t)(IUnknown *);
        ihc_t pIHC = (ihc_t)GetProcAddress(ole, "CoIsHandlerConnected");
        CHECK(pIHC && pIHC((IUnknown *)(uintptr_t)0x1234) == FALSE, "CoIsHandlerConnected(badptr) failed");
        CHECK(pSetSt((IUnknown *)&du) == S_OK && du.refs == 1, "CoSetState no-op failed");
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
            CHECK(pMCP(m1, m2, &mc) == MK_E_NOPREFIX && mc == NULL, "MonikerCommonPrefixWith on atomic monikers");
            LPOLESTR disp = NULL;
            IBindCtx *bc = NULL;
            CreateBindCtx(0, &bc);
            CHECK(m1->lpVtbl->GetDisplayName(m1, bc, NULL, &disp) == S_OK && disp && wcsncmp(disp, L"clsid:AABBCCDD-", 15) == 0,
                  "ClassMoniker GetDisplayName failed");
            if (disp) CoTaskMemFree(disp);
            if (mc) mc->lpVtbl->Release(mc);
            m1->lpVtbl->Release(m1); m2->lpVtbl->Release(m2);
            static DummyUnk om_du = { &du_vtbl, 1 };
            IMoniker *om = NULL, *om2 = NULL;
            CHECK(pCOM((IUnknown *)&om_du, &om) == S_OK && om, "CreateObjrefMoniker failed");
            CHECK(pCOM((IUnknown *)&om_du, &om2) == S_OK && om2, "CreateObjrefMoniker 2 failed");
            if (om && om2) {
                CHECK(om->lpVtbl->IsSystemMoniker(om, &sys) == S_OK && sys == 8, "ObjrefMoniker sys != 8");
                IUnknown *bound = NULL;
                CHECK(om->lpVtbl->BindToObject(om, bc, NULL, &IID_IUnknown, (void **)&bound) == S_OK && bound == (IUnknown *)&om_du, "ObjrefMoniker BindToObject failed");
                if (bound) bound->lpVtbl->Release(bound);
                /* M8: Distinct ObjrefMoniker instances wrapping same object compare equal */
                CHECK(om->lpVtbl->IsEqual(om, om2) == S_OK, "ObjrefMoniker IsEqual failed for distinct instances (M8)");
                LPOLESTR odisp = NULL;
                CHECK(om->lpVtbl->GetDisplayName(om, bc, NULL, &odisp) == S_OK && odisp && wcsncmp(odisp, L"objref:", 7) == 0,
                      "ObjrefMoniker GetDisplayName failed");
                if (odisp) CoTaskMemFree(odisp);
                om->lpVtbl->Release(om);
                om2->lpVtbl->Release(om2);
            }
            CoDisconnectObject((IUnknown *)&om_du, 0);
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
                /* Windows Cache() format/tymed rules: CF_TEXT+HGLOBAL -> CACHE_S_FORMATETC_NOTSUPPORTED (still cached);
                 * unsupported tymed -> DV_E_TYMED; CF_DIB+HGLOBAL -> S_OK; duplicate -> CACHE_S_SAMECACHE */
                FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                FORMATETC fe_bad = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
                DWORD conn = 0, conn2 = 0;
                CHECK(cache->lpVtbl->Cache(cache, &fe_bad, 0, &conn2) == DV_E_TYMED, "DataCache::Cache bad tymed -> DV_E_TYMED");
                CHECK(cache->lpVtbl->Cache(cache, &fe, 0, &conn) == CACHE_S_FORMATETC_NOTSUPPORTED && conn != 0, "DataCache::Cache CF_TEXT -> CACHE_S_FORMATETC_NOTSUPPORTED");
                CHECK(cache->lpVtbl->Cache(cache, &fe, 0, &conn2) == CACHE_S_SAMECACHE && conn2 == conn, "DataCache::Cache duplicate -> CACHE_S_SAMECACHE");
                HGLOBAL hg = GlobalAlloc(GHND, 16);
                strcpy((char *)GlobalLock(hg), "hello_cache");
                GlobalUnlock(hg);
                STGMEDIUM med = {0};
                med.tymed = TYMED_HGLOBAL;
                med.hGlobal = hg;
                CHECK(cache->lpVtbl->SetData(cache, &fe, &med, TRUE) == S_OK, "DataCache::SetData failed");
                /* Uncached aspect -> OLE_E_BLANK */
                FORMATETC fe_icon = { CF_TEXT, NULL, DVASPECT_ICON, -1, TYMED_HGLOBAL };
                CHECK(cache->lpVtbl->SetData(cache, &fe_icon, &med, FALSE) == OLE_E_BLANK, "DataCache::SetData uncached aspect -> OLE_E_BLANK");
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
                /* IPersistStorage Save/Load round-trip (\002OlePres000) + DiscardCache reload + HandsOffStorage */
                IStorage *pstg = NULL;
                IPersistStorage *ps = NULL;
                if (StgCreateDocfile(NULL, STGM_READWRITE | STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &pstg) == S_OK &&
                    cache->lpVtbl->QueryInterface(cache, &IID_IPersistStorage, (void **)&ps) == S_OK) {
                    CHECK(ps->lpVtbl->Save(ps, pstg, TRUE) == S_OK, "DataCache::Save failed");
                    CHECK(ps->lpVtbl->SaveCompleted(ps, NULL) == S_OK, "DataCache::SaveCompleted failed");
                    ps->lpVtbl->Release(ps);
                    /* Load into a fresh DataCache and test DiscardCache reload vs HandsOffStorage */
                    IOleCache2 *c2 = NULL;
                    IPersistStorage *ps2 = NULL;
                    IDataObject *d2 = NULL;
                    if (pCDC(NULL, &GUID_NULL, &IID_IOleCache2, (void **)&c2) == S_OK && c2) {
                        c2->lpVtbl->QueryInterface(c2, &IID_IPersistStorage, (void **)&ps2);
                        c2->lpVtbl->QueryInterface(c2, &IID_IDataObject, (void **)&d2);
                        CHECK(ps2 && ps2->lpVtbl->Load(ps2, pstg) == S_OK, "DataCache::Load failed");
                        CHECK(c2->lpVtbl->DiscardCache(c2, DISCARDCACHE_NOSAVE) == S_OK, "DataCache::DiscardCache failed");
                        STGMEDIUM rm = {0};
                        CHECK(d2 && d2->lpVtbl->GetData(d2, &fe, &rm) == S_OK && rm.tymed == TYMED_HGLOBAL, "DataCache reload after DiscardCache failed");
                        if (rm.hGlobal) ReleaseStgMedium(&rm);
                        CHECK(ps2->lpVtbl->HandsOffStorage(ps2) == S_OK, "DataCache::HandsOffStorage failed");
                        CHECK(c2->lpVtbl->DiscardCache(c2, DISCARDCACHE_NOSAVE) == S_OK, "DataCache::DiscardCache 2 failed");
                        CHECK(d2->lpVtbl->GetData(d2, &fe, &rm) == OLE_E_BLANK, "DataCache GetData after HandsOff+Discard -> OLE_E_BLANK");
                        if (d2) d2->lpVtbl->Release(d2);
                        if (ps2) ps2->lpVtbl->Release(ps2);
                        c2->lpVtbl->Release(c2);
                    }
                    pstg->lpVtbl->Release(pstg);
                }
                CHECK(cache->lpVtbl->Uncache(cache, conn) == S_OK, "DataCache::Uncache failed");
                cache->lpVtbl->Release(cache);
            }
            /* Aggregation + CONTENTS DIB stream loading + GetExtent */
            {
                DummyUnk agg_outer = { &du_vtbl, 1 };
                IUnknown *bad_out = NULL;
                CHECK(pCDC((IUnknown *)&agg_outer, &GUID_NULL, &IID_IOleCache2, (void **)&bad_out) == E_INVALIDARG,
                      "CreateDataCache agg non-IUnknown -> E_INVALIDARG");
                IUnknown *inner = NULL;
                IOleCache *oc = NULL;
                CHECK(pCDC((IUnknown *)&agg_outer, &GUID_NULL, &IID_IUnknown, (void **)&inner) == S_OK && inner != NULL,
                      "CreateDataCache agg IUnknown");
                if (inner) {
                    CHECK(inner->lpVtbl->QueryInterface(inner, &IID_IOleCache, (void **)&oc) == S_OK && oc != NULL && (IUnknown *)oc != inner,
                          "CreateDataCache agg QI distinct pointer");
                    CHECK(agg_outer.refs == 2, "CreateDataCache agg QI AddRefs outer");
                    if (oc) oc->lpVtbl->Release(oc);
                    CHECK(agg_outer.refs == 1, "CreateDataCache agg Release balances outer");
                    inner->lpVtbl->Release(inner);
                }
                /* CONTENTS DIB stream load */
                static const GUID clsid_dib = { 0x00000316, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
                IStorage *dstg = NULL;
                if (StgCreateDocfile(NULL, STGM_READWRITE | STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &dstg) == S_OK) {
                    dstg->lpVtbl->SetClass(dstg, &clsid_dib);
                    IStream *cstm = NULL;
                    if (dstg->lpVtbl->CreateStream(dstg, L"CONTENTS", STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_CREATE, 0, 0, &cstm) == S_OK) {
                        BYTE bmp[58];
                        memset(bmp, 0, sizeof bmp);
                        bmp[0] = 'B'; bmp[1] = 'M';
                        *(DWORD *)(bmp + 14) = 40;   /* biSize */
                        *(LONG *)(bmp + 18) = 2;     /* biWidth */
                        *(LONG *)(bmp + 22) = 1;     /* biHeight */
                        *(WORD *)(bmp + 26) = 1;     /* biPlanes */
                        *(WORD *)(bmp + 28) = 24;    /* biBitCount */
                        *(LONG *)(bmp + 38) = 200;   /* biXPelsPerMeter -> 2*100000/200 = 1000 */
                        *(LONG *)(bmp + 42) = 400;   /* biYPelsPerMeter -> 1*100000/400 = 250 */
                        ULONG wr = 0;
                        cstm->lpVtbl->Write(cstm, bmp, sizeof bmp, &wr);
                        cstm->lpVtbl->Release(cstm);
                    }
                    IPersistStorage *dps = NULL;
                    IViewObject2 *dvo = NULL;
                    IDataObject *ddo = NULL;
                    if (pCDC(NULL, &GUID_NULL, &IID_IPersistStorage, (void **)&dps) == S_OK && dps) {
                        CHECK(dps->lpVtbl->Load(dps, dstg) == S_OK, "DataCache::Load CONTENTS DIB failed");
                        GUID got_cls = {0};
                        CHECK(dps->lpVtbl->GetClassID(dps, &got_cls) == S_OK && IsEqualGUID(&got_cls, &clsid_dib), "DataCache::Load CLSID mismatch");
                        if (dps->lpVtbl->QueryInterface(dps, &IID_IViewObject2, (void **)&dvo) == S_OK && dvo) {
                            SIZEL ext = {0, 0};
                            CHECK(dvo->lpVtbl->GetExtent(dvo, DVASPECT_CONTENT, -1, NULL, &ext) == S_OK && ext.cx == 1000 && ext.cy == 250,
                                  "DataCache CONTENTS DIB GetExtent = %ldx%ld", (long)ext.cx, (long)ext.cy);
                            dvo->lpVtbl->Release(dvo);
                        }
                        if (dps->lpVtbl->QueryInterface(dps, &IID_IDataObject, (void **)&ddo) == S_OK && ddo) {
                            FORMATETC df = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                            STGMEDIUM dm = {0};
                            CHECK(ddo->lpVtbl->GetData(ddo, &df, &dm) == S_OK && dm.tymed == TYMED_HGLOBAL && GlobalSize(dm.hGlobal) == sizeof(BYTE) * 44,
                                  "DataCache CONTENTS DIB GetData failed");
                            if (dm.hGlobal) ReleaseStgMedium(&dm);
                            ddo->lpVtbl->Release(ddo);
                        }
                        dps->lpVtbl->Release(dps);
                    }
                    dstg->lpVtbl->Release(dstg);
                }
            }
            /* H4 + M4: DataCache::Load DUnadvise + re-advise, undersized TYMED_MFPICT safety, and Save(fSameAsLoad=FALSE) */
            {
                IOleCache2 *dc = NULL;
                if (pCDC(NULL, &GUID_NULL, &IID_IOleCache2, (void **)&dc) == S_OK && dc) {
                    IOleCacheControl *occ = NULL;
                    IPersistStorage *ps = NULL;
                    IDataObject *dobj = NULL;
                    dc->lpVtbl->QueryInterface(dc, &IID_IOleCacheControl, (void **)&occ);
                    dc->lpVtbl->QueryInterface(dc, &IID_IPersistStorage, (void **)&ps);
                    dc->lpVtbl->QueryInterface(dc, &IID_IDataObject, (void **)&dobj);
                    CHECK(occ && ps && dobj, "DataCache QI OCC/PS/DO failed");
                    if (occ && ps && dobj) {
                        FORMATETC fe_txt = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
                        DWORD c1 = 0;
                        CHECK(dc->lpVtbl->Cache(dc, &fe_txt, 0, &c1) >= 0, "DataCache H4 Cache failed");
                        HGLOBAL h1 = GlobalAlloc(GHND, 16);
                        strcpy((char *)GlobalLock(h1), "orig_data");
                        GlobalUnlock(h1);
                        STGMEDIUM m1 = {0}; m1.tymed = TYMED_HGLOBAL; m1.hGlobal = h1;
                        CHECK(dc->lpVtbl->SetData(dc, &fe_txt, &m1, TRUE) == S_OK, "DataCache H4 SetData failed");

                        /* Save(stgA, TRUE) -> clean; Save(stgB, FALSE) -> does not break stgA reload; stays dirty after SetData */
                        IStorage *stgA = NULL, *stgB = NULL;
                        if (StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stgA) == S_OK &&
                            StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stgB) == S_OK) {
                            CHECK(ps->lpVtbl->Save(ps, stgA, TRUE) == S_OK, "DataCache Save(stgA, TRUE) failed");
                            CHECK(ps->lpVtbl->IsDirty(ps) == S_FALSE, "DataCache IsDirty after Save(TRUE) expected S_FALSE");
                            CHECK(ps->lpVtbl->SaveCompleted(ps, stgA) == S_OK, "DataCache SaveCompleted(stgA) failed");

                            /* Modify cache (now dirty), Save(stgB, FALSE) must keep IsDirty == S_OK (M4) */
                            HGLOBAL h2 = GlobalAlloc(GHND, 16);
                            strcpy((char *)GlobalLock(h2), "dirty_data");
                            GlobalUnlock(h2);
                            STGMEDIUM m2 = {0}; m2.tymed = TYMED_HGLOBAL; m2.hGlobal = h2;
                            CHECK(dc->lpVtbl->SetData(dc, &fe_txt, &m2, TRUE) == S_OK, "DataCache M4 SetData 2 failed");
                            CHECK(ps->lpVtbl->Save(ps, stgB, FALSE) == S_OK, "DataCache Save(stgB, FALSE) failed");
                            CHECK(ps->lpVtbl->IsDirty(ps) == S_OK, "DataCache IsDirty after Save(FALSE) expected S_OK (M4)");

                            /* H4.1: OnRun -> Load(stgA) must DUnadvise old connection and re-advise loaded slot; OnStop cleans up all */
                            MockAdviseDataObj mock = { &g_mado_vtbl, 1, 0, 0, 0 };
                            CHECK(occ->lpVtbl->OnRun(occ, (IDataObject *)&mock) == S_OK, "DataCache OnRun failed");
                            CHECK(mock.advise_cnt == 1 && mock.unadvise_cnt == 0, "DataCache OnRun advise mismatch (%d/%d)", mock.advise_cnt, mock.unadvise_cnt);
                            CHECK(ps->lpVtbl->Load(ps, stgA) == S_OK, "DataCache Load(stgA) while running failed");
                            CHECK(mock.unadvise_cnt == 1 && mock.advise_cnt == 2, "DataCache Load must DUnadvise old & re-advise (%d/%d)", mock.advise_cnt, mock.unadvise_cnt);
                            CHECK(occ->lpVtbl->OnStop(occ) == S_OK, "DataCache OnStop failed");
                            CHECK(mock.unadvise_cnt == 2 && mock.refs == 1, "DataCache OnStop balance (%d/%ld)", mock.unadvise_cnt, (long)mock.refs);

                            /* H4.4: Undersized TYMED_MFPICT HGLOBAL (< sizeof(METAFILEPICT)) must not OOB read */
                            FORMATETC fe_mf = { CF_METAFILEPICT, NULL, DVASPECT_ICON, -1, TYMED_MFPICT };
                            DWORD cmf = 0;
                            CHECK(dc->lpVtbl->Cache(dc, &fe_mf, 0, &cmf) >= 0, "DataCache Cache MFPICT failed");
                            HGLOBAL tiny = GlobalAlloc(GHND, 4);
                            STGMEDIUM mmf = {0}; mmf.tymed = TYMED_MFPICT; mmf.hMetaFilePict = tiny;
                            CHECK(dc->lpVtbl->SetData(dc, &fe_mf, &mmf, TRUE) == S_OK, "DataCache SetData tiny MFPICT failed");
                            CHECK(ps->lpVtbl->Save(ps, stgB, FALSE) == S_OK, "DataCache Save tiny MFPICT failed");
                            CHECK(dc->lpVtbl->Uncache(dc, cmf) == S_OK, "DataCache Uncache tiny MFPICT failed");
                        }
                        if (stgA) stgA->lpVtbl->Release(stgA);
                        if (stgB) stgB->lpVtbl->Release(stgB);
                    }
                    if (dobj) dobj->lpVtbl->Release(dobj);
                    if (ps) ps->lpVtbl->Release(ps);
                    if (occ) occ->lpVtbl->Release(occ);
                    dc->lpVtbl->Release(dc);
                }
            }
            IOleObject *oo = NULL;
            CHECK(pODH(&GUID_NULL, NULL, &IID_IOleObject, (void **)&oo) == S_OK && oo, "OleCreateDefaultHandler failed");
            if (oo) {
                SIZEL s1 = { 1234, 5678 }, s2 = { 0, 0 };
                CHECK(oo->lpVtbl->SetExtent(oo, DVASPECT_CONTENT, &s1) == OLE_E_NOTRUNNING, "DefaultHandler::SetExtent expected OLE_E_NOTRUNNING");
                CHECK(oo->lpVtbl->GetExtent(oo, DVASPECT_CONTENT, &s2) == OLE_E_BLANK, "DefaultHandler::GetExtent expected OLE_E_BLANK");
                /* H3: DefaultHandler::SetClientSite self-assignment + IViewObject2::GetExtent(NULL) */
                DummyUnk site_du = { &du_vtbl, 1 };
                CHECK(oo->lpVtbl->SetClientSite(oo, (IOleClientSite *)&site_du) == S_OK && site_du.refs == 2, "SetClientSite 1 failed");
                CHECK(oo->lpVtbl->SetClientSite(oo, (IOleClientSite *)&site_du) == S_OK && site_du.refs == 2, "SetClientSite self-assign UAF (H3)");
                CHECK(oo->lpVtbl->SetClientSite(oo, NULL) == S_OK && site_du.refs == 1, "SetClientSite(NULL) failed");
                IViewObject2 *vo2 = NULL;
                CHECK(oo->lpVtbl->QueryInterface(oo, &IID_IViewObject2, (void **)&vo2) == S_OK && vo2, "DefaultHandler QI IViewObject2 failed");
                if (vo2) {
                    CHECK(vo2->lpVtbl->GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, NULL) == E_POINTER, "IViewObject2::GetExtent(NULL) expected E_POINTER (H3)");
                    SIZEL vs = {0, 0};
                    CHECK(vo2->lpVtbl->GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, &vs) == OLE_E_BLANK, "IViewObject2::GetExtent expected OLE_E_BLANK");
                    vo2->lpVtbl->Release(vo2);
                }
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
            CHECK(pV2P(&in, 1200, buf, &cb, 2, FALSE, NULL) == (void *)buf && cb > 8, "StgConvertVariantToProperty failed");
            CHECK(pP2V(buf, 1200, &out, NULL) == FALSE && out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"TitaniaProp450") == 0,
                  "StgConvertPropertyToVariant mismatch");
            if (out.pwszVal) CoTaskMemFree(out.pwszVal);

            /* M2: VT_BSTR round-trip under both UTF-16LE (1200) and ANSI (1252) + bad-pointer probe */
            BSTR b_in = SysAllocString(L"BstrProp450");
            if (b_in) {
                PROPVARIANT bin = {0}, bout = {0};
                bin.vt = VT_BSTR;
                bin.bstrVal = b_in;
                cb = sizeof(buf);
                memset(buf, 0, sizeof(buf));
                CHECK(pV2P(&bin, 1200, buf, &cb, 3, FALSE, NULL) != NULL, "StgConvertVariantToProperty VT_BSTR(1200) failed");
                CHECK(pP2V(buf, 1200, &bout, NULL) == FALSE && bout.vt == VT_BSTR && bout.bstrVal && wcscmp(bout.bstrVal, L"BstrProp450") == 0,
                      "StgConvertPropertyToVariant VT_BSTR(1200) mismatch (M2)");
                if (bout.bstrVal) SysFreeString(bout.bstrVal);

                memset(&bout, 0, sizeof(bout));
                cb = sizeof(buf);
                memset(buf, 0, sizeof(buf));
                CHECK(pV2P(&bin, 1252, buf, &cb, 4, FALSE, NULL) != NULL, "StgConvertVariantToProperty VT_BSTR(1252) failed");
                CHECK(pP2V(buf, 1252, &bout, NULL) == FALSE && bout.vt == VT_BSTR && bout.bstrVal && wcscmp(bout.bstrVal, L"BstrProp450") == 0,
                      "StgConvertPropertyToVariant VT_BSTR(1252) mismatch (M2)");
                if (bout.bstrVal) SysFreeString(bout.bstrVal);
                SysFreeString(b_in);
            }
            CHECK(pP2V((const void *)(uintptr_t)0x1234, 1200, &out, NULL) == FALSE, "StgConvertPropertyToVariant(badptr) should return FALSE");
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

            /* H4: Unterminated SNB wire buffer must raise RPC_X_BAD_STUB_DATA cleanly */
            PVOID vh = AddVectoredExceptionHandler(1, rpc_exc_veh);
            DWORD bad_snb[5] = { 1u, 2u, 1u, 2u, 0x00620061u /* L"ab" with no NUL */ };
            WCHAR **bad_out = NULL;
            g_veh_exc = 0;
            pU(&flags, (unsigned char *)bad_snb, &bad_out);
            CHECK(g_veh_exc == (DWORD)RPC_X_BAD_STUB_DATA && bad_out == NULL, "SNB unterminated string did not raise BAD_STUB_DATA (H4)");
            /* H4: Truncated wire buffer enforced via USER_MARSHAL_CB 'USRC' BufferEnd */
            MIDL_STUB_MESSAGE um_sm;
            memset(&um_sm, 0, sizeof(um_sm));
            um_sm.BufferStart = (unsigned char *)bad_snb;
            um_sm.BufferEnd = (unsigned char *)bad_snb + 8; /* truncated */
            struct { ULONG Flags; PMIDL_STUB_MESSAGE pStubMsg; const unsigned char *pReserve; ULONG Signature; } um_cb = {
                0, &um_sm, NULL, 0x55535243u
            };
            g_veh_exc = 0;
            pU(&um_cb.Flags, (unsigned char *)bad_snb, &bad_out);
            CHECK(g_veh_exc == (DWORD)RPC_X_BAD_STUB_DATA, "SNB truncated BufferEnd did not raise BAD_STUB_DATA (H4)");
            if (vh) RemoveVectoredExceptionHandler(vh);
        }

        /* C6: HMETAFILEPICT_UserMarshal/Unmarshal in-proc preserves full 64-bit HGLOBAL handle */
        {
            typedef ULONG (WINAPI *hm_sz_t)(ULONG *, ULONG, HGLOBAL *);
            typedef unsigned char *(WINAPI *hm_m_t)(ULONG *, unsigned char *, HGLOBAL *);
            typedef unsigned char *(WINAPI *hm_u_t)(ULONG *, unsigned char *, HGLOBAL *);
            hm_sz_t pMSz = (hm_sz_t)GetProcAddress(ole, "HMETAFILEPICT_UserSize");
            hm_m_t pMM = (hm_m_t)GetProcAddress(ole, "HMETAFILEPICT_UserMarshal");
            hm_u_t pMU = (hm_u_t)GetProcAddress(ole, "HMETAFILEPICT_UserUnmarshal");
            CHECK(pMSz && pMM && pMU, "HMETAFILEPICT_User* missing");
            if (pMSz && pMM && pMU) {
                HGLOBAL h_in = GlobalAlloc(GHND, 32), h_out = NULL;
                ULONG inproc_fl = 3 /* MSHCTX_INPROC */;
                ULONG msz = pMSz(&inproc_fl, 0, &h_in);
                unsigned char *mwire = (unsigned char *)calloc(1, msz + 16);
                pMM(&inproc_fl, mwire, &h_in);
                pMU(&inproc_fl, mwire, &h_out);
                CHECK(h_out == h_in && GlobalLock(h_out) != NULL, "HMETAFILEPICT in-proc 64-bit handle truncated (C6): in=%p out=%p", h_in, h_out);
                if (h_out == h_in) GlobalUnlock(h_out);
                GlobalFree(h_in);
                free(mwire);
            }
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

            /* C2: STGMEDIUM TYMED_ISTREAM exercises 5/5/4-arg WdtpInterfacePointer_User* (x64 + i386 stdcall stack check) */
            IStream *mst = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &mst) == S_OK && mst) {
                const char payload[] = "STGMED_STREAM_450";
                ULONG wr = 0;
                mst->lpVtbl->Write(mst, payload, (ULONG)sizeof(payload), &wr);
                LARGE_INTEGER z = {{0, 0}};
                mst->lpVtbl->Seek(mst, z, STREAM_SEEK_SET, NULL);
                STGMEDIUM ms_in = {0}, ms_out = {0};
                ms_in.tymed = TYMED_ISTREAM;
                ms_in.pstm = mst;
                ULONG sflags = 3 /* MSHCTX_INPROC */;
                ULONG ssz = pSSz(&sflags, 0, &ms_in);
                unsigned char *swire = (unsigned char *)calloc(1, ssz + 64);
                pSM(&sflags, swire, &ms_in);
                pSU(&sflags, swire, &ms_out);
                CHECK(ms_out.tymed == TYMED_ISTREAM && ms_out.pstm != NULL, "STGMEDIUM TYMED_ISTREAM unmarshal failed (C2)");
                if (ms_out.pstm) {
                    char back[32] = {0};
                    ULONG rd = 0;
                    ms_out.pstm->lpVtbl->Read(ms_out.pstm, back, (ULONG)sizeof(payload), &rd);
                    CHECK(rd == sizeof(payload) && strcmp(back, payload) == 0, "STGMEDIUM TYMED_ISTREAM payload mismatch (C2)");
                }
                pSF(&sflags, &ms_out);
                free(swire);
                mst->lpVtbl->Release(mst);
            }

            /* L3: TYMED_NULL with dirty union must not emit non-zero union ref */
            STGMEDIUM mn_in, mn_out = {0};
            memset(&mn_in, 0xDD, sizeof(mn_in));
            mn_in.tymed = TYMED_NULL;
            mn_in.pUnkForRelease = NULL;
            ULONG nsz = pSSz(&flags, 0, &mn_in);
            unsigned char *nwire = (unsigned char *)calloc(1, nsz + 16);
            pSM(&flags, nwire, &mn_in);
            DWORD *ndw = (DWORD *)nwire;
            CHECK(ndw[0] == 0 && ndw[1] == 0 && ndw[2] == 0, "STGMEDIUM TYMED_NULL leaked dirty union (L3)");
            pSU(&flags, nwire, &mn_out);
            CHECK(mn_out.tymed == TYMED_NULL, "STGMEDIUM TYMED_NULL unmarshal mismatch");
            free(nwire);
        }
    }

    CoUninitialize();
}

/* ---- topic 580: what Wine's combase conformance tests showed (values as Windows answers them) ---- */
static LONG obj580_refs = 1; static int obj580_no_marshal;
static const GUID IID_INoMarshal_580 = { 0xecc8691b, 0xc1db, 0x4dc0, { 0x85, 0x5e, 0x65, 0xf6, 0xc5, 0x51, 0xaf, 0x49 } };
static const GUID IID_IAgileObject_580 = { 0x94ea2b94, 0xe9cc, 0x49e0, { 0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90 } };
static const GUID IID_IAgileReference_580 = { 0xc03f6a43, 0x65a4, 0x9818, { 0x98, 0x7e, 0xe0, 0xb8, 0x10, 0xd2, 0xa6, 0xf2 } };
static HRESULT WINAPI obj580_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || (obj580_no_marshal && IsEqualGUID(iid, &IID_INoMarshal_580))) { InterlockedIncrement(&obj580_refs); *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI obj580_addref(IUnknown *u) { (void)u; return InterlockedIncrement(&obj580_refs); }
static ULONG WINAPI obj580_release(IUnknown *u) { (void)u; return InterlockedDecrement(&obj580_refs); }
static IUnknownVtbl obj580_vtbl = { obj580_qi, obj580_addref, obj580_release };
static void test_combase_580(HMODULE cb)
{
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, uint32_t, HSTRING_ *);
    typedef HRESULT (WINAPI *wdel_t)(HSTRING_);
    typedef HRESULT (WINAPI *w3_t)(HSTRING_, HSTRING_, HSTRING_ *);
    typedef HRESULT (WINAPI *wpre_t)(uint32_t, WCHAR **, void **);
    typedef HRESULT (WINAPI *wpro_t)(void *, HSTRING_ *);
    typedef HRESULT (WINAPI *wdbuf_t)(void *);
    typedef ULONG (WINAPI *hsz_t)(ULONG *, ULONG, HSTRING_ *);
    typedef unsigned char *(WINAPI *hm_t)(ULONG *, unsigned char *, HSTRING_ *);
    typedef void (WINAPI *hf_t)(ULONG *, HSTRING_ *);
    typedef HRESULT (WINAPI *agile_t)(int, REFIID, IUnknown *, IUnknown **);
    wcs_t pWCS = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wdel_t pDel = (wdel_t)GetProcAddress(cb, "WindowsDeleteString");
    w3_t pTrimS = (w3_t)GetProcAddress(cb, "WindowsTrimStringStart"), pTrimE = (w3_t)GetProcAddress(cb, "WindowsTrimStringEnd");
    w3_t pCat = (w3_t)GetProcAddress(cb, "WindowsConcatString");
    wpre_t pPre = (wpre_t)GetProcAddress(cb, "WindowsPreallocateStringBuffer");
    wpro_t pPro = (wpro_t)GetProcAddress(cb, "WindowsPromoteStringBuffer");
    wdbuf_t pDBuf = (wdbuf_t)GetProcAddress(cb, "WindowsDeleteStringBuffer");
    hsz_t pSz = (hsz_t)GetProcAddress(cb, "HSTRING_UserSize");
    hm_t pMa = (hm_t)GetProcAddress(cb, "HSTRING_UserMarshal"), pUn = (hm_t)GetProcAddress(cb, "HSTRING_UserUnmarshal");
    hf_t pFr = (hf_t)GetProcAddress(cb, "HSTRING_UserFree");
    agile_t pAgile = (agile_t)GetProcAddress(cb, "RoGetAgileReference");
    CHECK(pWCS && pDel && pTrimS && pTrimE && pCat && pPre && pPro && pDBuf && pSz && pMa && pUn && pFr && pAgile, "580: combase exports missing");
    if (!(pWCS && pDel && pTrimS && pTrimE && pCat && pPre && pPro && pDBuf && pSz && pMa && pUn && pFr && pAgile)) return;

    HSTRING_ s = NULL, set = NULL, r = NULL;
    pWCS(L"abcdef", 6, &s); pWCS(L"xyz", 3, &set);
    /* nothing to trim or to append: the same string with one more reference, not a copy */
    CHECK(pTrimS(s, set, &r) == S_OK && r == s, "580: WindowsTrimStringStart(nothing trimmed) is the same string"); pDel(r);
    CHECK(pTrimE(s, set, &r) == S_OK && r == s, "580: WindowsTrimStringEnd(nothing trimmed) is the same string"); pDel(r);
    CHECK(pCat(s, NULL, &r) == S_OK && r == s, "580: WindowsConcatString(s, NULL) is s"); pDel(r);
    CHECK(pCat(NULL, s, &r) == S_OK && r == s, "580: WindowsConcatString(NULL, s) is s"); pDel(r);
    r = (HSTRING_)(uintptr_t)1;
    CHECK(pCat(NULL, NULL, &r) == S_OK && r == NULL, "580: WindowsConcatString(NULL, NULL) is the empty string");
    CHECK(pCat(s, set, NULL) == E_INVALIDARG, "580: WindowsConcatString(out NULL)");
    /* a buffer whose terminator the program overwrote is not promoted and stays a buffer */
    WCHAR *chars = NULL; void *buf = NULL;
    CHECK(pPre(3, &chars, &buf) == S_OK && chars && chars[3] == 0, "580: WindowsPreallocateStringBuffer");
    if (chars) {
        chars[3] = 'a';
        CHECK(pPro(buf, &r) == E_INVALIDARG, "580: WindowsPromoteStringBuffer(no terminator)");
        CHECK(pDBuf(buf) == S_OK, "580: the buffer is still the caller's after a failed promotion");
    }

    /* HSTRING user marshalling, the wire form: 8-aligned, ULONG WDT_INPROC64_CALL / WDT_INPROC_CALL in every context */
    const ULONG tag = sizeof(void *) == 8 ? 0x50746457u : 0x48746457u;
    struct { ULONG context; HSTRING_ str; } inproc;
    ULONG local = 0 /* MSHCTX_LOCAL */, in = 3 /* MSHCTX_INPROC */, v;
    unsigned char *w = (unsigned char *)calloc(1, 96), *end;
    HSTRING_ none = NULL, out = NULL;
    CHECK(pSz(&local, 0, &s) == 8 + 12 && pSz(&local, 1, &s) == 8 + 8 + 12 && pSz(&local, 0, &none) == 8, "580: HSTRING_UserSize(local)");
    CHECK(pSz(&in, 0, &s) == sizeof inproc && pSz(&in, 1, &s) == 8 + sizeof inproc && pSz(&in, 0, &none) == sizeof inproc, "580: HSTRING_UserSize(inproc)");
    end = pMa(&local, w + 1, &s);   /* aligned up to w + 8 */
    memcpy(&v, w + 8, 4); CHECK(end == w + 28 && v == tag, "580: HSTRING_UserMarshal(local) tag %#lx, %d bytes", (unsigned long)v, (int)(end - w));
    memcpy(&v, w + 12, 4); CHECK(v == 12 && !memcmp(w + 16, L"abcdef", 12), "580: HSTRING_UserMarshal(local): byte count, then the characters");
    v = 0xdeadbeef; memcpy(w + 8, &v, 4);   /* the tag is not validated (Titania raised RPC_S_INVALID_TAG) */
    CHECK(pUn(&local, w + 1, &out) == w + 28 && out && out != s, "580: HSTRING_UserUnmarshal(local) makes a new string");
    if (out) { r = NULL; CHECK(pTrimS(out, set, &r) == S_OK && r == out, "580: unmarshalled string is usable"); pDel(r); }
    pFr(&local, &out);
    memset(w, 0xee, 96);
    end = pMa(&local, w, &none); memcpy(&v, w + 4, 4);
    out = (HSTRING_)(uintptr_t)0; CHECK(end == w + 8 && v == 0 && pUn(&local, w, &out) == w + 8 && out == NULL, "580: the empty string is a zero byte count");
    memset(w, 0, 96);
    end = pMa(&in, w, &s); memcpy(&inproc, w, sizeof inproc);
    CHECK(end == w + sizeof inproc && inproc.context == tag && inproc.str == s, "580: HSTRING_UserMarshal(inproc) is the string itself");
    out = NULL; CHECK(pUn(&in, w, &out) == w + sizeof inproc && out == s, "580: HSTRING_UserUnmarshal(inproc)");
    pFr(&in, &out);
    end = pMa(&in, w, &none); memcpy(&inproc, w, sizeof inproc);
    CHECK(end == w + sizeof inproc && inproc.str == NULL, "580: HSTRING_UserMarshal(inproc, NULL)");
    free(w);
    pDel(s); pDel(set);

    /* RoGetAgileReference (called before this thread or any other initialised COM) */
    IUnknown obj = { &obj580_vtbl }, *ref = (IUnknown *)(uintptr_t)1, *got = NULL, *agile = NULL;
    CHECK(pAgile(0, &IID_IUnknown, &obj, &ref) == CO_E_NOTINITIALIZED, "580: RoGetAgileReference without an apartment");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(pAgile(2, &IID_IUnknown, &obj, &ref) == E_INVALIDARG, "580: RoGetAgileReference(unknown option)");
    CHECK(pAgile(0, &IID_IAgileReference_580, &obj, &ref) == E_NOINTERFACE && obj580_refs == 1, "580: RoGetAgileReference(interface the object lacks)");
    obj580_no_marshal = 1;
    CHECK(pAgile(0, &IID_IUnknown, &obj, &ref) == CO_E_NOT_SUPPORTED && obj580_refs == 1, "580: RoGetAgileReference(INoMarshal object), refs %ld", obj580_refs);
    obj580_no_marshal = 0;
    ref = NULL;
    CHECK(pAgile(1, &IID_IUnknown, &obj, &ref) == S_OK && ref && obj580_refs == 2, "580: RoGetAgileReference holds one reference, refs %ld", obj580_refs);
    if (ref) {
        CHECK(ref->lpVtbl->QueryInterface(ref, &IID_IAgileObject_580, (void **)&agile) == S_OK && agile, "580: an agile reference is an agile object");
        if (agile) agile->lpVtbl->Release(agile);
        typedef HRESULT (WINAPI *resolve_t)(IUnknown *, REFIID, void **);
        resolve_t resolve = (resolve_t)((void **)ref->lpVtbl)[3];
        CHECK(resolve(ref, &IID_IUnknown, (void **)&got) == S_OK && got == &obj && obj580_refs == 3, "580: IAgileReference::Resolve");
        if (got) got->lpVtbl->Release(got);
        CHECK(ref->lpVtbl->Release(ref) == 0 && obj580_refs == 1, "580: the agile reference lets go of the object, refs %ld", obj580_refs);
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

        /* H1: Character-set trim semantics (not repeated-substring trim) */
        {
            HSTRING_ src_s = NULL, src_e = NULL, set_abc = NULL, res_s = NULL, res_e = NULL;
            pWCS(L"abacabXYZ", 9, &src_s);
            pWCS(L"XYZcbabac", 9, &src_e);
            pWCS(L"abc", 3, &set_abc);
            CHECK(pTrimS(src_s, set_abc, &res_s) == S_OK && res_s && wcscmp(pRaw(res_s, &len), L"XYZ") == 0,
                  "WindowsTrimStringStart charset mismatch (H1)");
            CHECK(pTrimE(src_e, set_abc, &res_e) == S_OK && res_e && wcscmp(pRaw(res_e, &len), L"XYZ") == 0,
                  "WindowsTrimStringEnd charset mismatch (H1)");
            pDel(src_s); pDel(src_e); pDel(set_abc); pDel(res_s); pDel(res_e);
        }

        /* L2: Invalid string buffer handles rejected safely */
        CHECK(pPro((HSTRING_BUFFER_)(uintptr_t)0x1234, &t1) == E_INVALIDARG, "WindowsPromoteStringBuffer(badptr) should fail (L2)");
        CHECK(pDBuf((HSTRING_BUFFER_)(uintptr_t)0x1234) == E_INVALIDARG, "WindowsDeleteStringBuffer(badptr) should fail (L2)");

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

    /* C7 & H7: InternalTlsAllocData / CleanupTlsOleState bogus ptr safety + CoDecodeProxy bad address safety */
    {
        typedef HRESULT (WINAPI *tls_alloc_t)(void **);
        typedef void (WINAPI *tls_clean_t)(void *);
        typedef HRESULT (WINAPI *dec_proxy_t)(DWORD, uint64_t, void *);
        tls_alloc_t pTlsA = (tls_alloc_t)GetProcAddress(cb, "InternalTlsAllocData");
        tls_clean_t pTlsC = (tls_clean_t)GetProcAddress(cb, "CleanupTlsOleState");
        dec_proxy_t pDecP = (dec_proxy_t)GetProcAddress(cb, "CoDecodeProxy");
        CHECK(pTlsA && pTlsC && pDecP, "TLS / CoDecodeProxy exports missing");
        if (pTlsA && pTlsC && pDecP) {
            void *td = NULL;
            CHECK(pTlsA(&td) == S_OK && td != NULL, "InternalTlsAllocData failed");
            /* C7: bogus pointer must NOT be freed or crash */
            pTlsC((void *)(uintptr_t)0xDEADu);
            /* H7: invalid proxy_addr must return E_INVALIDARG without crashing */
            unsigned char si[16] = {0};
            CHECK(pDecP(0, 0x1234ull, si) == E_INVALIDARG, "CoDecodeProxy(0x1234) should return E_INVALIDARG (H7)");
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
        typedef HRESULT (WINAPI *iget_t)(const void *, void **, DWORD *, DWORD, DWORD);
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
            CoInitializeEx(NULL, COINIT_MULTITHREADED);
            MKD key = { 8, "key_450!" };
            MKD key2 = { 8, "key_451!" };
            IFD obj = { 6, "objdat" };
            IFD mk = { 5, "mkdat" };
            IFD mk2 = { 5, "mkda2" };
            FILETIME ft1 = { 100, 200 }, ft2 = { 300, 400 }, ft_out = { 0, 0 };
            DWORD cookie = 0, cookie2 = 0; void *ctx = NULL, *ctx2 = NULL;
            CHECK(pRun(&key) == S_FALSE, "IrotIsRunning expected S_FALSE before register");
            CHECK(pReg(&key, &obj, &mk, &ft1, 0, &cookie, &ctx) == S_OK && cookie != 0, "InternalIrotRegister failed");
            CHECK(pReg(&key2, &obj, &mk2, &ft1, 0, &cookie2, &ctx2) == S_OK && cookie2 != 0, "InternalIrotRegister 2 failed");
            CHECK(pRun(&key) == S_OK, "IrotIsRunning expected S_OK after register");
            IFD *got_obj = NULL; DWORD got_ck = 0;
            CHECK(pGet(&key, (void **)&got_obj, &got_ck, 0, 0) == S_OK && got_obj && got_obj->ulCntData == 6 && memcmp(got_obj->abData, "objdat", 6) == 0,
                  "InternalIrotGetObject mismatch");
            if (got_obj) CoTaskMemFree(got_obj);
            CHECK(pNote(cookie, &ft2) == S_OK, "InternalIrotNoteChangeTime failed");
            CHECK(pTime(&key, &ft_out) == S_OK && ft_out.dwLowDateTime == 300 && ft_out.dwHighDateTime == 400, "InternalIrotGetTimeOfLastChange mismatch");
            IFL *lst = NULL;
            /* C3: EnumRunning with >= 2 entries must preserve all pointers without x64 padding overflow */
            CHECK(pEnum((void **)&lst) == S_OK && lst && lst->size >= 2, "InternalIrotEnumRunning failed");
            if (lst) {
                int saw1 = 0, saw2 = 0;
                for (ULONG i = 0; i < lst->size; i++) {
                    if (lst->interfaces[i] && lst->interfaces[i]->ulCntData == 5) {
                        if (memcmp(lst->interfaces[i]->abData, "mkdat", 5) == 0) saw1 = 1;
                        if (memcmp(lst->interfaces[i]->abData, "mkda2", 5) == 0) saw2 = 1;
                    }
                    CoTaskMemFree(lst->interfaces[i]);
                }
                CHECK(saw1 && saw2, "InternalIrotEnumRunning lost entries (C3)");
                CoTaskMemFree(lst);
            }
            IFD *ro = NULL, *rm = NULL;
            CHECK(pRev(cookie, &ctx, (void **)&ro, (void **)&rm) == S_OK, "InternalIrotRevoke failed");
            if (ro) CoTaskMemFree(ro);
            if (rm) CoTaskMemFree(rm);
            CHECK(pRev(cookie2, &ctx2, NULL, NULL) == S_OK, "InternalIrotRevoke 2 failed");
            CHECK(pRun(&key) == S_FALSE, "IrotIsRunning expected S_FALSE after revoke");
            CoUninitialize();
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
    if (cb) test_combase_580(cb);
    if (cb) test_combase(cb);
    if (rpc) test_stack_size_with_endpoint(rpc);
    if (failures) {
        fprintf(stderr, "P3_COM_450 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("P3_COM_450 OK\n");
    return 0;
}
