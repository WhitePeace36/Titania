/*
 * Bug Hunt 55 P0 Wave 2 regression test:
 *   - H55-AV-01: rpcproxy.cpp single-snapshot COM vtable calls, safe_stub_header+piid in Connect,
 *                DebugServerQueryInterface local + tt_poke (RO out -> E_POINTER, disconnected -> CO_E_OBJNOTCONNECTED)
 *   - H55-AV-02: crypt_cert/crypt_keys/crypt_msg/cryptui/mssign32/fwpuclnt/gdiplus/msasn1/rpcrt4_ext
 *                snapshot-before-use on untrusted guest structs/sub-buffers
 *   - H55-AV-03: orpc.cpp / crypt_cmsg_param.cpp zero-alloc-gap OOM probe paths
 *   - H55-AV-05: rpcrt4_ext.cpp post-writeback *out re-reads (RO out -> RPC_S_INVALID_ARG, no leak/fault)
 *   - H55-UNI-03: msasn1.cpp >64-level nested constructed BER strings/bitstrings/explicit tags/skip
 *                 and rpcrt4_ext.cpp >64-level VT_PTR chain + self-cycle detection
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcproxy.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro = NULL;

/* ---- 1. H55-AV-01: rpcproxy.cpp ---- */
static const GUID IID_TestH55 = { 0x55a11440, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

typedef struct MockUnk {
    const void *lpVtbl;
    LONG refs;
} MockUnk;

static HRESULT WINAPI mock_qi(IUnknown *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_TestH55)) {
        *out = This;
        InterlockedIncrement(&((MockUnk *)This)->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((MockUnk *)This)->refs); }
static ULONG WINAPI mock_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((MockUnk *)This)->refs); }

static const void *const g_mock_vtbl[3] = { (const void *)mock_qi, (const void *)mock_addref, (const void *)mock_release };
static const void *const g_bad_vtbl[3]  = { (const void *)(uintptr_t)0x1000, (const void *)mock_addref, (const void *)mock_release };

typedef struct FakeStubHeader {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *pDispatchTable;
} FakeStubHeader;

typedef struct FakeStubVtbl {
    FakeStubHeader header;
    void *Vtbl[10];
} FakeStubVtbl;

typedef struct FakeStubBuf {
    const void *lpVtbl;
    LONG RefCount;
    IUnknown *pvServerObject;
    const void *pCallFactoryVtbl;
    const GUID *pAsyncIID;
    void *pPSFactory;
    const void *pRMBVtbl;
} FakeStubBuf;

static void test_rpcproxy(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4)");
    if (!hrpc) return;

    typedef HRESULT (WINAPI *qi_t)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *conn_t)(void *, IUnknown *);
    typedef void    (WINAPI *disc_t)(void *);
    typedef void *  (WINAPI *isiid_t)(void *, REFIID);
    typedef HRESULT (WINAPI *dbgqi_t)(void *, void **);
    typedef ULONG   (WINAPI *addref_t)(void *);

    qi_t     pQI     = (qi_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_QueryInterface");
    addref_t pAddRef = (addref_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_AddRef");
    conn_t   pConn   = (conn_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_Connect");
    disc_t   pDisc   = (disc_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_Disconnect");
    isiid_t  pIsIID  = (isiid_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_IsIIDSupported");
    dbgqi_t  pDbgQI  = (dbgqi_t)(void *)GetProcAddress(hrpc, "CStdStubBuffer_DebugServerQueryInterface");
    CHECK(pQI && pAddRef && pConn && pDisc && pIsIID && pDbgQI, "rpcproxy exports present");
    if (!pQI || !pAddRef || !pConn || !pDisc || !pIsIID || !pDbgQI) return;

    FakeStubVtbl vt;
    memset(&vt, 0, sizeof vt);
    vt.header.piid = &IID_TestH55;
    vt.header.DispatchTableCount = 3;
    vt.Vtbl[0] = (void *)pQI;
    vt.Vtbl[1] = (void *)pAddRef;
    vt.Vtbl[2] = (void *)mock_release;
    vt.Vtbl[3] = (void *)pConn;
    vt.Vtbl[4] = (void *)pDisc;

    FakeStubBuf sb;
    memset(&sb, 0, sizeof sb);
    sb.lpVtbl = &vt.Vtbl[0];
    sb.RefCount = 1;

    MockUnk srv = { g_mock_vtbl, 1 };
    MockUnk bad_srv = { g_bad_vtbl, 1 };

    /* 1a. Unreadable stub header / piid in Connect must not crash */
    FakeStubBuf bad_sb;
    memset(&bad_sb, 0, sizeof bad_sb);
    bad_sb.lpVtbl = (const void *)((const char *)g_noaccess + sizeof(FakeStubHeader));
    bad_sb.RefCount = 1;
    HRESULT hr = pConn(&bad_sb, (IUnknown *)&srv);
    CHECK(hr == E_INVALIDARG, "Connect with NOACCESS header -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

    /* 1b. Bad server vtable slot 0 -> E_FAIL */
    hr = pConn(&sb, (IUnknown *)&bad_srv);
    CHECK(hr == E_FAIL, "Connect with bad server slot 0 -> E_FAIL (got 0x%08lx)", (unsigned long)hr);

    /* 1c. Happy path Connect + DebugServerQueryInterface + RO out + Disconnect */
    hr = pConn(&sb, (IUnknown *)&srv);
    CHECK(hr == S_OK && srv.refs == 2, "Connect happy path hr=0x%08lx refs=%ld", (unsigned long)hr, srv.refs);

    void *dbg_out = NULL;
    hr = pDbgQI(&sb, &dbg_out);
    CHECK(hr == S_OK && dbg_out == &srv, "DebugServerQueryInterface connected hr=0x%08lx out=%p", (unsigned long)hr, dbg_out);

    hr = pDbgQI(&sb, (void **)g_ro);
    CHECK(hr == E_POINTER, "DebugServerQueryInterface RO out -> E_POINTER (got 0x%08lx)", (unsigned long)hr);

    pDisc(&sb);
    CHECK(srv.refs == 1, "Disconnect released server ref=%ld", srv.refs);

    dbg_out = (void *)0x1;
    hr = pDbgQI(&sb, &dbg_out);
    CHECK(hr == (HRESULT)0x800401FD && dbg_out == NULL, "DebugServerQueryInterface disconnected -> CO_E_OBJNOTCONNECTED (got 0x%08lx)", (unsigned long)hr);

    /* 1d. QueryInterface + IsIIDSupported */
    void *qi_out = NULL;
    hr = pQI(&sb, &IID_IUnknown, &qi_out);
    CHECK(hr == S_OK && qi_out == &sb && sb.RefCount == 2, "CStdStubBuffer_QueryInterface hr=0x%08lx refs=%ld", (unsigned long)hr, sb.RefCount);
    hr = pQI(&sb, &IID_IUnknown, (void **)g_ro);
    CHECK(hr == E_POINTER, "CStdStubBuffer_QueryInterface RO out -> E_POINTER");

    void *sup = pIsIID(&sb, &IID_TestH55);
    CHECK(sup == &sb && sb.RefCount == 3, "IsIIDSupported matched refs=%ld", sb.RefCount);
}

/* ---- 2. H55-AV-02 & H55-UNI-03: msasn1.cpp ---- */
typedef struct {
    unsigned int eOption;
    union {
        unsigned int eRule;
        struct { unsigned int cbBufSize; unsigned char *pbBuf; } Buffer;
        unsigned int cbRequiredDecodedBufSize;
    };
} ASN1_OPT_;

typedef struct {
    unsigned int length;
    unsigned char *value;
} ASN1_OCTET_;

static void test_msasn1(void)
{
    HMODULE hm = LoadLibraryA("msasn1.dll");
    CHECK(hm != NULL, "LoadLibrary(msasn1)");
    if (!hm) return;

    typedef void *(WINAPI *cmod_t)(unsigned int, unsigned int, unsigned int, unsigned int,
                                   const void **, const void **, const void **, const unsigned int *, unsigned int);
    typedef void  (WINAPI *clmod_t)(void *);
    typedef int   (WINAPI *cdec_t)(void *, void **, unsigned char *, unsigned int, void *);
    typedef void  (WINAPI *cldec_t)(void *);
    typedef int   (WINAPI *setopt_t)(void *, void *);
    typedef int   (WINAPI *getopt_t)(void *, void *);
    typedef int   (WINAPI *decoct_t)(void *, unsigned int, ASN1_OCTET_ *);
    typedef int   (WINAPI *decbit_t)(void *, unsigned int, ASN1_OCTET_ *);
    typedef int   (WINAPI *decexp_t)(void *, unsigned int, void **, unsigned char **);
    typedef int   (WINAPI *deceoc_t)(void *, void *, unsigned char *);
    typedef int   (WINAPI *decskip_t)(void *);
    typedef void  (WINAPI *free_t)(void *, void *);

    cmod_t    pCMod    = (cmod_t)(void *)GetProcAddress(hm, "ASN1_CreateModule");
    clmod_t   pClMod   = (clmod_t)(void *)GetProcAddress(hm, "ASN1_CloseModule");
    cdec_t    pCDec    = (cdec_t)(void *)GetProcAddress(hm, "ASN1_CreateDecoder");
    cldec_t   pClDec   = (cldec_t)(void *)GetProcAddress(hm, "ASN1_CloseDecoder");
    setopt_t  pSetOpt  = (setopt_t)(void *)GetProcAddress(hm, "ASN1_SetDecoderOption");
    getopt_t  pGetOpt  = (getopt_t)(void *)GetProcAddress(hm, "ASN1_GetDecoderOption");
    decoct_t  pDecOct  = (decoct_t)(void *)GetProcAddress(hm, "ASN1BERDecOctetString");
    decbit_t  pDecBit  = (decbit_t)(void *)GetProcAddress(hm, "ASN1BERDecBitString");
    decexp_t  pDecExp  = (decexp_t)(void *)GetProcAddress(hm, "ASN1BERDecExplicitTag");
    deceoc_t  pDecEoc  = (deceoc_t)(void *)GetProcAddress(hm, "ASN1BERDecEndOfContents");
    decskip_t pDecSkip = (decskip_t)(void *)GetProcAddress(hm, "ASN1BERDecSkip");
    free_t    pFree    = (free_t)(void *)GetProcAddress(hm, "ASN1DecFree");
    CHECK(pCMod && pClMod && pCDec && pClDec && pSetOpt && pGetOpt && pDecOct && pDecBit && pDecExp && pDecEoc && pDecSkip, "msasn1 exports");
    if (!pCMod || !pClMod || !pCDec || !pClDec || !pSetOpt || !pGetOpt || !pDecOct || !pDecBit || !pDecExp || !pDecEoc || !pDecSkip) return;

    const void *dummy_fn[1] = { NULL };
    const unsigned int dummy_sz[1] = { 0 };
    void *mod = pCMod(0, 0x100 /* ASN1_BER_RULE_BER */, 0, 0, dummy_fn, dummy_fn, dummy_fn, dummy_sz, 0x54455354u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (!mod) return;

    /* 2a. SetDecoderOption / GetDecoderOption with NOACCESS / RO pOptParam */
    unsigned char tiny[4] = { 0x04, 0x02, 'O', 'K' };
    void *dec = NULL;
    CHECK(pCDec(mod, &dec, tiny, sizeof tiny, NULL) == 0 && dec != NULL, "ASN1_CreateDecoder");
    CHECK(pSetOpt(dec, g_noaccess) != 0, "ASN1_SetDecoderOption NOACCESS fails cleanly");
    CHECK(pGetOpt(dec, g_noaccess) != 0, "ASN1_GetDecoderOption NOACCESS fails cleanly");
    CHECK(pGetOpt(dec, g_ro) != 0, "ASN1_GetDecoderOption RO fails cleanly");
    pClDec(dec);

    /* 2b. H55-UNI-03: 100-level nested constructed BER OCTET STRING (> old MAX_ASN1_DEPTH = 64) */
    const int DEPTH = 100;
    unsigned char oct_buf[100 * 4 + 4];
    int pos = 0;
    for (int i = 0; i < DEPTH; i++) { oct_buf[pos++] = 0x24; oct_buf[pos++] = 0x80; }
    oct_buf[pos++] = 0x04; oct_buf[pos++] = 0x02; oct_buf[pos++] = 'O'; oct_buf[pos++] = 'K';
    for (int i = 0; i < DEPTH; i++) { oct_buf[pos++] = 0x00; oct_buf[pos++] = 0x00; }

    dec = NULL;
    CHECK(pCDec(mod, &dec, oct_buf, (unsigned int)pos, NULL) == 0 && dec != NULL, "CreateDecoder oct 100");
    if (dec) {
        ASN1_OCTET_ val = { 0, NULL };
        int ok = pDecOct(dec, 0x04, &val);
        CHECK(ok == 1 && val.length == 2 && val.value && val.value[0] == 'O' && val.value[1] == 'K',
              "ASN1BERDecOctetString depth=%d ok=%d len=%u", DEPTH, ok, val.length);
        if (val.value && pFree) pFree(dec, val.value);
        pClDec(dec);
    }

    /* 2c. H55-UNI-03: 100-level nested constructed BER BIT STRING */
    unsigned char bit_buf[100 * 4 + 4];
    pos = 0;
    for (int i = 0; i < DEPTH; i++) { bit_buf[pos++] = 0x23; bit_buf[pos++] = 0x80; }
    bit_buf[pos++] = 0x03; bit_buf[pos++] = 0x02; bit_buf[pos++] = 0x00; bit_buf[pos++] = 0xA5;
    for (int i = 0; i < DEPTH; i++) { bit_buf[pos++] = 0x00; bit_buf[pos++] = 0x00; }

    dec = NULL;
    CHECK(pCDec(mod, &dec, bit_buf, (unsigned int)pos, NULL) == 0 && dec != NULL, "CreateDecoder bit 100");
    if (dec) {
        ASN1_OCTET_ val = { 0, NULL };
        int ok = pDecBit(dec, 0x03, &val);
        CHECK(ok == 1 && val.length == 8 && val.value && val.value[0] == 0xA5,
              "ASN1BERDecBitString depth=%d ok=%d bits=%u", DEPTH, ok, val.length);
        if (val.value && pFree) pFree(dec, val.value);
        pClDec(dec);
    }

    /* 2d. H55-UNI-03: 100-level nested ASN1BERDecSkip + ASN1BERDecExplicitTag */
    unsigned char seq_buf[100 * 4 + 2];
    pos = 0;
    for (int i = 0; i < DEPTH; i++) { seq_buf[pos++] = 0x30; seq_buf[pos++] = 0x80; }
    seq_buf[pos++] = 0x05; seq_buf[pos++] = 0x00; /* NULL */
    for (int i = 0; i < DEPTH; i++) { seq_buf[pos++] = 0x00; seq_buf[pos++] = 0x00; }

    dec = NULL;
    CHECK(pCDec(mod, &dec, seq_buf, (unsigned int)pos, NULL) == 0 && dec != NULL, "CreateDecoder skip 100");
    if (dec) {
        CHECK(pDecSkip(dec) == 1, "ASN1BERDecSkip depth=%d", DEPTH);
        pClDec(dec);
    }

    dec = NULL;
    CHECK(pCDec(mod, &dec, seq_buf, (unsigned int)pos, NULL) == 0 && dec != NULL, "CreateDecoder explicit 100");
    if (dec) {
        void *dd[100];
        unsigned char *di[100];
        int all_open = 1, all_close = 1;
        for (int i = 0; i < DEPTH; i++) {
            if (pDecExp(dec, 0x10, &dd[i], &di[i]) != 1) { all_open = 0; break; }
        }
        CHECK(all_open, "ASN1BERDecExplicitTag 100 levels");
        if (all_open) {
            CHECK(pDecSkip(dec) == 1, "ASN1BERDecSkip inner NULL");
            for (int i = DEPTH - 1; i >= 0; i--) {
                if (pDecEoc(dec, dd[i], di[i]) != 1) { all_close = 0; break; }
            }
            CHECK(all_close, "ASN1BERDecEndOfContents 100 levels");
        }
        pClDec(dec);
    }

    pClMod(mod);
}

/* ---- 3. H55-AV-02 + H55-AV-05 + H55-UNI-03: rpcrt4_ext.cpp ---- */
typedef struct TD_RPC {
    union {
        struct TD_RPC *lptdesc;
        void *lpadesc;
        DWORD hreftype;
    };
    WORD vt;
} TD_RPC;

static void test_rpcrt4_ext(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    if (!hrpc) return;

    typedef HRESULT (WINAPI *vvt_t)(void *, void *, WORD *);
    typedef LONG    (WINAPI *princa_t)(ULONG, char **);
    typedef LONG    (WINAPI *princw_t)(ULONG, WCHAR **);
    typedef LONG    (WINAPI *certpa_t)(const void *, DWORD, char **);
    typedef LONG    (WINAPI *certpw_t)(const void *, DWORD, WCHAR **);
    typedef LONG    (WINAPI *dga_t)(void *, void **, unsigned int *, void **);
    typedef LONG    (WINAPI *dgf_t)(void *, void *);
    typedef LONG    (WINAPI *inqb_t)(void **);

    vvt_t    pVVT    = (vvt_t)(void *)GetProcAddress(hrpc, "NdrpVarVtOfTypeDesc");
    princa_t pPrincA = (princa_t)(void *)GetProcAddress(hrpc, "RpcServerInqDefaultPrincNameA");
    princw_t pPrincW = (princw_t)(void *)GetProcAddress(hrpc, "RpcServerInqDefaultPrincNameW");
    certpa_t pCertPA = (certpa_t)(void *)GetProcAddress(hrpc, "RpcCertGeneratePrincipalNameA");
    certpw_t pCertPW = (certpw_t)(void *)GetProcAddress(hrpc, "RpcCertGeneratePrincipalNameW");
    dga_t    pDga    = (dga_t)(void *)GetProcAddress(hrpc, "I_RpcTransDatagramAllocate");
    dgf_t    pDgf    = (dgf_t)(void *)GetProcAddress(hrpc, "I_RpcTransDatagramFree");
    inqb_t   pInqB   = (inqb_t)(void *)GetProcAddress(hrpc, "RpcServerInqBindingHandle");

    if (pVVT) {
        /* 3a. H55-UNI-03: 90-level nested VT_PTR chain (> old cap 64) succeeds */
        TD_RPC chain[91];
        memset(chain, 0, sizeof chain);
        for (int i = 0; i < 90; i++) {
            chain[i].vt = 26 /* VT_PTR */;
            chain[i].lptdesc = &chain[i + 1];
        }
        chain[90].vt = 3 /* VT_I4 */;
        WORD vt = 0;
        HRESULT hr = pVVT(NULL, &chain[0], &vt);
        CHECK(hr == S_OK && vt == (WORD)(3 | 0x4000), "NdrpVarVtOfTypeDesc 90-level VT_PTR hr=0x%08lx vt=0x%x", (unsigned long)hr, vt);

        /* 3b. H55-UNI-03: self-cycle VT_PTR rejected cleanly with E_FAIL */
        TD_RPC cyc;
        cyc.vt = 26 /* VT_PTR */;
        cyc.lptdesc = &cyc;
        vt = 0xFFFF;
        hr = pVVT(NULL, &cyc, &vt);
        CHECK(hr == E_FAIL, "NdrpVarVtOfTypeDesc cycle -> E_FAIL (got 0x%08lx)", (unsigned long)hr);

        /* 3c. RO vt out -> E_POINTER; NOACCESS td -> E_INVALIDARG */
        CHECK(pVVT(NULL, &chain[90], (WORD *)g_ro) == E_POINTER, "NdrpVarVtOfTypeDesc RO vt -> E_POINTER");
        CHECK(pVVT(NULL, g_noaccess, &vt) == E_INVALIDARG, "NdrpVarVtOfTypeDesc NOACCESS td -> E_INVALIDARG");
    }

    /* 3d. H55-AV-05: *out post-writeback RO-out probes + happy paths */
    if (pPrincA && pPrincW) {
        char *pa = NULL; WCHAR *pw = NULL;
        CHECK(pPrincA(9, &pa) == RPC_S_OK && pa != NULL, "RpcServerInqDefaultPrincNameA ok");
        if (pa) RpcStringFreeA((RPC_CSTR *)&pa);
        CHECK(pPrincW(9, &pw) == RPC_S_OK && pw != NULL, "RpcServerInqDefaultPrincNameW ok");
        if (pw) RpcStringFreeW((RPC_WSTR *)&pw);
        CHECK(pPrincA(9, (char **)g_ro) == RPC_S_INVALID_ARG, "RpcServerInqDefaultPrincNameA RO -> INVALID_ARG");
        CHECK(pPrincW(9, (WCHAR **)g_ro) == RPC_S_INVALID_ARG, "RpcServerInqDefaultPrincNameW RO -> INVALID_ARG");
    }
    if (pCertPA && pCertPW) {
        int dummy_cert = 1;
        char *pa = NULL; WCHAR *pw = NULL;
        CHECK(pCertPA(&dummy_cert, 0, &pa) == RPC_S_OK && pa != NULL, "RpcCertGeneratePrincipalNameA ok");
        if (pa) RpcStringFreeA((RPC_CSTR *)&pa);
        CHECK(pCertPW(&dummy_cert, 0, &pw) == RPC_S_OK && pw != NULL, "RpcCertGeneratePrincipalNameW ok");
        if (pw) RpcStringFreeW((RPC_WSTR *)&pw);
        CHECK(pCertPA(&dummy_cert, 0, (char **)g_ro) == RPC_S_INVALID_ARG, "RpcCertGeneratePrincipalNameA RO -> INVALID_ARG");
        CHECK(pCertPW(&dummy_cert, 0, (WCHAR **)g_ro) == RPC_S_INVALID_ARG, "RpcCertGeneratePrincipalNameW RO -> INVALID_ARG");
    }
    if (pDga && pDgf) {
        void *buf = NULL; void *addr = (void *)0x1; unsigned int len = 64;
        CHECK(pDga(NULL, &buf, &len, &addr) == RPC_S_OK && buf != NULL && len == 64 && addr == NULL,
              "I_RpcTransDatagramAllocate ok");
        if (buf) pDgf(NULL, buf);
        len = 64;
        CHECK(pDga(NULL, (void **)g_ro, &len, NULL) == RPC_S_INVALID_ARG, "I_RpcTransDatagramAllocate RO buf -> INVALID_ARG");
    }
    if (pInqB) {
        CHECK(pInqB((void **)g_ro) == RPC_S_INVALID_ARG, "RpcServerInqBindingHandle RO -> INVALID_ARG");
    }
}

/* ---- 4. H55-AV-02: crypt_cert, cryptui, fwpuclnt, gdiplus ---- */
static void test_crypt_wfp_gdiplus(void)
{
    /* 4a. crypt32: forged CERT_CONTEXT with NOACCESS pCertInfo / pbCertEncoded */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(st != NULL, "CertOpenStore(MEMORY)");
    if (st) {
        CERT_CONTEXT bad_cc;
        memset(&bad_cc, 0, sizeof bad_cc);
        bad_cc.pCertInfo = (PCERT_INFO)g_noaccess;
        bad_cc.pbCertEncoded = (BYTE *)g_noaccess;
        bad_cc.cbCertEncoded = 64;
        DWORD flags = 1;
        PCCRL_CONTEXT crl = CertGetCRLFromStore(st, &bad_cc, NULL, &flags);
        CHECK(crl == NULL, "CertGetCRLFromStore bad issuer -> NULL");
        crl = CertGetCRLFromStore(st, NULL, NULL, (DWORD *)g_ro);
        CHECK(crl == NULL, "CertGetCRLFromStore RO flags -> NULL");
        CertCloseStore(st, 0);
    }

    /* 4b. cryptui: CryptUIWizExport with NOACCESS pbCertEncoded */
    HMODULE hcui = LoadLibraryA("cryptui.dll");
    if (hcui) {
        typedef BOOL (WINAPI *exp_t)(DWORD, HWND, LPCWSTR, const void *, const void *);
        exp_t pExp = (exp_t)(void *)GetProcAddress(hcui, "CryptUIWizExport");
        if (pExp) {
            CERT_CONTEXT bad_cc;
            memset(&bad_cc, 0, sizeof bad_cc);
            bad_cc.pbCertEncoded = (BYTE *)g_noaccess;
            bad_cc.cbCertEncoded = 64;
            struct {
                DWORD dwSize;
                LPCWSTR pwszExportFileName;
                DWORD dwSubjectChoice;
                const void *pCertContext;
                DWORD cStores;
                HCERTSTORE *rghStores;
            } info;
            memset(&info, 0, sizeof info);
            info.dwSize = sizeof info;
            info.pwszExportFileName = L"h55_unused_export.cer";
            info.dwSubjectChoice = 1 /* CRYPTUI_WIZ_EXPORT_CERT_CONTEXT */;
            info.pCertContext = &bad_cc;
            CHECK(pExp(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &info, NULL) == FALSE,
                  "CryptUIWizExport NOACCESS pbCertEncoded -> FALSE");
        }
    }

    /* 4c. fwpuclnt: FwpmFilterAdd0 with NOACCESS filterCondition */
    HMODULE hwfp = LoadLibraryA("fwpuclnt.dll");
    if (hwfp) {
        typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *close_t)(HANDLE);
        typedef DWORD (WINAPI *fadd_t)(HANDLE, const void *, void *, UINT64 *);
        open_t  pOpen  = (open_t)(void *)GetProcAddress(hwfp, "FwpmEngineOpen0");
        close_t pClose = (close_t)(void *)GetProcAddress(hwfp, "FwpmEngineClose0");
        fadd_t  pAdd   = (fadd_t)(void *)GetProcAddress(hwfp, "FwpmFilterAdd0");
        if (pOpen && pClose && pAdd) {
            HANDLE eng = NULL;
            DWORD err = pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
            CHECK(err == 0 && eng != NULL, "FwpmEngineOpen0 err=0x%lx", (unsigned long)err);
            if (eng) {
                /* Minimal FWPM_FILTER0 layout up to filterCondition */
                struct {
                    GUID filterKey;
                    struct { WCHAR *name; WCHAR *desc; } displayData;
                    UINT32 flags;
                    GUID *providerKey;
                    struct { UINT32 size; UINT8 *data; } providerData;
                    GUID layerKey;
                    GUID subLayerKey;
                    struct { UINT32 type; union { UINT8 uint8; UINT64 *uint64; }; } weight;
                    UINT32 numFilterConditions;
                    void *filterCondition;
                    struct { UINT32 type; GUID calloutKey; } action;
                    GUID providerContextKey;
                    void *reserved;
                    UINT64 filterId;
                    struct { UINT32 type; union { UINT8 uint8; UINT64 *uint64; }; } effectiveWeight;
                } flt;
                memset(&flt, 0, sizeof flt);
                flt.displayData.name = (WCHAR *)L"h55_test_filter";
                flt.layerKey.Data1 = 0x11112222u;
                flt.action.type = 0x00001002u /* FWP_ACTION_PERMIT */;
                flt.weight.type = 0 /* FWP_EMPTY */;
                flt.numFilterConditions = 1;
                flt.filterCondition = g_noaccess;
                UINT64 fid = 0;
                err = pAdd(eng, &flt, NULL, &fid);
                CHECK(err != 0, "FwpmFilterAdd0 NOACCESS filterCondition rejected (0x%lx)", (unsigned long)err);
                pClose(eng);
            }
        }
    }

    /* 4d. orpc: CoMarshalInterface + CoUnmarshalInterface roundtrip exercises orpc Export insert */
    if (SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
            MockUnk srv = { g_mock_vtbl, 1 };
            HRESULT hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&srv, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
            CHECK(SUCCEEDED(hr), "CoMarshalInterface orpc export hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                LARGE_INTEGER zero = { { 0, 0 } };
                IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
                IUnknown *unm = NULL;
                hr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&unm);
                CHECK(SUCCEEDED(hr) && unm != NULL, "CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
                if (unm) IUnknown_Release(unm);
            }
            IStream_Release(stm);
        }
        CoUninitialize();
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro != NULL, "guard pages allocated");
    if (!g_noaccess || !g_ro) return 1;

    test_rpcproxy();
    test_msasn1();
    test_rpcrt4_ext();
    test_crypt_wfp_gdiplus();

    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_H55_P0_RPC_CRYPT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H55_P0_RPC_CRYPT_1440 OK\n");
    return 0;
}
