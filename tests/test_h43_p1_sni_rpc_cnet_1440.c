/*
 * Regression tests for Bug Hunt 43 P1 + Bug Hunt 40 P1:
 *   1. H43-SNI-07 (src/cryptnet.cpp):
 *      - Guest DER snapshot before OpenSSL d2i_* (CDP, AIA, CRL ext, AKI/SKI, OCSP X509)
 *        + ERR_clear_error() on malformed DER + fault-safe rgExtension walks
 *      - Zero RW->RO partial clobbers in CryptGetObjectUrl / CertDllVerifyRevocation /
 *        I_CryptNetGetHostNameFromUrl / I_CryptConvertIriToAsciiOrUnicodeWithFlags
 *   2. H43-SNI-10 (src/rpcproxy.cpp):
 *      - psf_create_proxy OOM-probed live_stdproxies insertion (64 concurrent proxies crossing rehash)
 *      - Pre-probe writability of proxy & itf + zero RW->RO dangling freed StdProxy*
 *        when aggregated outer->AddRef() flips *itf or *proxy to PAGE_READONLY mid-call
 *   3. H43-SNI-11 (src/security_aclapi.cpp):
 *      - Fault-safe tt_peek_copy/tt_poke/tt_poke_copy across GetSecurityDescriptor*,
 *        SetSecurityDescriptorControl, MakeSelfRelativeSD, MakeAbsoluteSD, GetAclInformation,
 *        ConvertSecurityDescriptorToStringSecurityDescriptorW/A, GetExplicitEntriesFromAclW,
 *        SetEntriesInAclW/A, BuildSecurityDescriptorW/A, GetEffectiveRightsFromAclW/A,
 *        GetWindowsAccountDomainSid (zero RW->RO clobbers & zero freed-pointer leaks)
 *      - Conditional ACE decompile guarded against huge/malformed UTF-16 operand lengths
 *   4. H40-SEC-06 (src/ntdll_sec_syscalls.cpp):
 *      - g_bd_mu / g_ppol_mu ScopedLock + OOM-probed map/vector growth under multi-threaded
 *        stress across RtlCreateBoundaryDescriptor / RtlAddSIDToBoundaryDescriptor /
 *        RtlAddIntegrityLabelToBoundaryDescriptor / RtlDeleteBoundaryDescriptor /
 *        RtlSetProtectedPolicy / RtlQueryProtectedPolicy (crossing bucket rehashes + RO/unmapped probes)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;
static DWORD g_av_tid = 0;
static jmp_buf g_av_jb;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || GetCurrentThreadId() != g_av_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}

static DWORD call_catching_av(void (*fn)(void *), void *ctx)
{
    g_av_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    g_av_code = 0;
    if (setjmp(g_av_jb) == 0) {
        g_av_armed = 1;
        fn(ctx);
        g_av_armed = 0;
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    return g_av_code;
}

/* ============================================================================
 * 1. H43-SNI-07: cryptnet.cpp
 * ============================================================================ */

typedef BOOL (WINAPI *pCryptGetObjectUrl_t)(LPCSTR, LPVOID, DWORD, PCRYPT_URL_ARRAY, DWORD *, PCRYPT_URL_INFO, DWORD *, LPVOID);
typedef BOOL (WINAPI *pCertDllVerifyRevocation_t)(DWORD, DWORD, DWORD, PVOID *, DWORD, PCERT_REVOCATION_PARA, PCERT_REVOCATION_STATUS);
typedef BOOL (WINAPI *pI_CryptNetGetHostNameFromUrl_t)(LPCWSTR, DWORD, LPWSTR);
typedef BOOL (WINAPI *pI_CryptConvertIriWithFlags_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);

struct rev_av_ctx {
    pCertDllVerifyRevocation_t fn;
    void *ro_page;
};
static void call_rev_ro_status(void *arg)
{
    struct rev_av_ctx *c = (struct rev_av_ctx *)arg;
    void *ctxs[1] = { NULL };
    c->fn(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctxs, 0, NULL,
          (PCERT_REVOCATION_STATUS)c->ro_page);
}

struct iri_av_ctx {
    pI_CryptConvertIriWithFlags_t fn;
    DWORD cch;
    void *ro_page;
};
static void call_iri_ro_out(void *arg)
{
    struct iri_av_ctx *c = (struct iri_av_ctx *)arg;
    c->fn(0, L"https://example.com/", &c->cch, (LPWSTR)c->ro_page);
}

static void test_h43_sni_07_cryptnet(void *ro_page, void *unmapped_page)
{
    HMODULE hCnet = LoadLibraryW(L"cryptnet.dll");
    CHECK(hCnet != NULL, "LoadLibraryW(cryptnet.dll)");
    if (!hCnet) return;

    pCryptGetObjectUrl_t pGetUrl = (pCryptGetObjectUrl_t)(void *)GetProcAddress(hCnet, "CryptGetObjectUrl");
    pCertDllVerifyRevocation_t pRev = (pCertDllVerifyRevocation_t)(void *)GetProcAddress(hCnet, "CertDllVerifyRevocation");
    pI_CryptNetGetHostNameFromUrl_t pHost = (pI_CryptNetGetHostNameFromUrl_t)(void *)GetProcAddress(hCnet, "I_CryptNetGetHostNameFromUrl");
    pI_CryptConvertIriWithFlags_t pIri = (pI_CryptConvertIriWithFlags_t)(void *)GetProcAddress(hCnet, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    CHECK(pGetUrl && pRev && pHost && pIri, "cryptnet exports present");
    if (!pGetUrl || !pRev || !pHost || !pIri) return;

    /* Valid DER CRLDistributionPoints containing http://example.invalid/a.crl:
     * SEQUENCE { SEQUENCE { [0] { [0] { [6] "http://example.invalid/a.crl" } } } } */
    static const BYTE cdp_der[] = {
        0x30, 0x26,
          0x30, 0x24,
            0xA0, 0x22,
              0xA0, 0x20,
                0x86, 0x1E,
                  'h','t','t','p',':','/','/','e','x','a','m','p','l','e','.','i','n','v','a','l','i','d','/','a','.','c','r','l', 0, 0
    };
    /* Exact 28-byte URI "http://example.invalid/a.crl" */
    static const BYTE cdp_valid[] = {
        0x30, 0x24, 0x30, 0x22, 0xA0, 0x20, 0xA0, 0x1E, 0x86, 0x1C,
        'h','t','t','p',':','/','/','e','x','a','m','p','l','e','.','i','n','v','a','l','i','d','/','a','.','c','r','l'
    };
    /* Valid AIA OCSP extension: SEQUENCE { SEQUENCE { OID 1.3.6.1.5.5.7.48.1, [6] "http://127.0.0.1:1/ocsp" } } */
    static const BYTE aia_ocsp_valid[] = {
        0x30, 0x25, 0x30, 0x23,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
        0x86, 0x17, 'h','t','t','p',':','/','/','1','2','7','.','0','.','0','.','1',':','1','/','o','c','s','p'
    };
    static const BYTE garbage_der[] = { 0xFF, 0xFE, 0x01, 0x02, 0x03, 0x04 };
    (void)cdp_der;

    CERT_EXTENSION exts[3];
    memset(exts, 0, sizeof exts);
    exts[0].pszObjId = (LPSTR)"2.5.29.31";
    exts[0].Value.cbData = sizeof(garbage_der);
    exts[0].Value.pbData = (BYTE *)garbage_der;
    exts[1].pszObjId = (LPSTR)"2.5.29.31";
    exts[1].Value.cbData = sizeof(cdp_valid);
    exts[1].Value.pbData = (BYTE *)cdp_valid;
    exts[2].pszObjId = (LPSTR)"1.3.6.1.5.5.7.1.1";
    exts[2].Value.cbData = sizeof(aia_ocsp_valid);
    exts[2].Value.pbData = (BYTE *)aia_ocsp_valid;

    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cExtension = 3;
    ci.rgExtension = exts;

    CERT_CONTEXT cc;
    memset(&cc, 0, sizeof cc);
    cc.dwCertEncodingType = X509_ASN_ENCODING;
    cc.pbCertEncoded = (BYTE *)garbage_der;
    cc.cbCertEncoded = sizeof(garbage_der);
    cc.pCertInfo = &ci;

    /* 1a. CryptGetObjectUrl extracts CDP after skipping malformed DER (ERR_clear_error + snapshot) */
    DWORD cbArr = 0x12345678u;
    BOOL ok = pGetUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, &cc, CRYPT_GET_URL_FROM_EXTENSION,
                      NULL, &cbArr, NULL, (DWORD *)ro_page, NULL);
    CHECK(!ok && cbArr == 0x12345678u,
          "CryptGetObjectUrl with RO pcbUrlInfo must fail without clobbering *pcbUrlArray (ok=%d cb=%#lx)",
          ok, (unsigned long)cbArr);

    cbArr = 0;
    ok = pGetUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, &cc, CRYPT_GET_URL_FROM_EXTENSION,
                 NULL, &cbArr, NULL, NULL, NULL);
    CHECK(ok && cbArr > sizeof(CRYPT_URL_ARRAY), "CryptGetObjectUrl CDP size query ok=%d cb=%lu", ok, (unsigned long)cbArr);

    BYTE url_buf[1024];
    DWORD cbOut = sizeof(url_buf);
    ok = pGetUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, &cc, CRYPT_GET_URL_FROM_EXTENSION,
                 (PCRYPT_URL_ARRAY)url_buf, &cbOut, NULL, NULL, NULL);
    CHECK(ok && ((PCRYPT_URL_ARRAY)url_buf)->cUrl == 1, "CryptGetObjectUrl CDP fetch cUrl=%lu",
          (unsigned long)((PCRYPT_URL_ARRAY)url_buf)->cUrl);

    /* 1b. CRL extensions with malformed + valid DER + unmapped pszObjId */
    CERT_EXTENSION crl_exts[3];
    memset(crl_exts, 0, sizeof crl_exts);
    crl_exts[0].pszObjId = (LPSTR)unmapped_page; /* fault-safe ext_oid_eq */
    crl_exts[0].Value.cbData = sizeof(cdp_valid);
    crl_exts[0].Value.pbData = (BYTE *)cdp_valid;
    crl_exts[1].pszObjId = (LPSTR)"2.5.29.31";
    crl_exts[1].Value.cbData = sizeof(garbage_der);
    crl_exts[1].Value.pbData = (BYTE *)garbage_der;
    crl_exts[2].pszObjId = (LPSTR)"2.5.29.46";
    crl_exts[2].Value.cbData = sizeof(cdp_valid);
    crl_exts[2].Value.pbData = (BYTE *)cdp_valid;

    CRL_INFO crli;
    memset(&crli, 0, sizeof crli);
    crli.cExtension = 3;
    crli.rgExtension = crl_exts;

    CRL_CONTEXT crlc;
    memset(&crlc, 0, sizeof crlc);
    crlc.dwCertEncodingType = X509_ASN_ENCODING;
    crlc.pCrlInfo = &crli;

    cbArr = 0;
    ok = pGetUrl(URL_OID_CRL_FRESHEST_CRL, &crlc, CRYPT_GET_URL_FROM_EXTENSION,
                 NULL, &cbArr, NULL, NULL, NULL);
    CHECK(ok && cbArr > sizeof(CRYPT_URL_ARRAY), "CryptGetObjectUrl CRL freshest ok=%d cb=%lu", ok, (unsigned long)cbArr);

    /* 1c. CertDllVerifyRevocation with RO status -> AV (no host SIGSEGV); with OCSP AIA + garbage DER -> clean offline/no-check */
    struct rev_av_ctx rctx = { pRev, ro_page };
    DWORD av = call_catching_av(call_rev_ro_status, &rctx);
    CHECK(av == EXCEPTION_ACCESS_VIOLATION, "CertDllVerifyRevocation RO status raises AV (got %#lx)", (unsigned long)av);

    CERT_REVOCATION_STATUS st;
    memset(&st, 0, sizeof st);
    st.cbSize = sizeof st;
    CERT_REVOCATION_PARA para;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    para.pIssuerCert = &cc;
    para.cCertStore = 1;
    para.rgCertStore = (HCERTSTORE *)unmapped_page; /* must be skipped safely without crash */
    void *rlist[1] = { &cc };
    ok = pRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, rlist,
              CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, &para, &st);
    CHECK(!ok && st.dwError != 0, "CertDllVerifyRevocation garbage DER OCSP/CDP fails cleanly (ok=%d err=%#lx)",
          ok, (unsigned long)st.dwError);

    /* 1d. I_CryptNetGetHostNameFromUrl & I_CryptConvertIriToAsciiOrUnicodeWithFlags with RO output */
    ok = pHost(L"https://example.com/path", 32, (LPWSTR)ro_page);
    CHECK(!ok, "I_CryptNetGetHostNameFromUrl RO output fails");
    WCHAR host_out[32];
    ok = pHost(L"https://example.com:443/path", 32, host_out);
    CHECK(ok && wcscmp(host_out, L"example.com") == 0, "I_CryptNetGetHostNameFromUrl valid");

    struct iri_av_ctx ictx = { pIri, 64, ro_page };
    av = call_catching_av(call_iri_ro_out, &ictx);
    CHECK(av == EXCEPTION_ACCESS_VIOLATION, "I_CryptConvertIri RO output raises AV (got %#lx)", (unsigned long)av);
    DWORD iri_cch = 64;
    WCHAR iri_out[64];
    iri_cch = 64;
    ok = pIri(0, L"https://example.com/", &iri_cch, iri_out);
    CHECK(ok && wcscmp(iri_out, L"https://example.com/") == 0, "I_CryptConvertIri valid");
}

/* ============================================================================
 * 2. H43-SNI-10: rpcproxy.cpp psf_create_proxy OOM probe & RW->RO rollback
 * ============================================================================ */

static const GUID IID_H43Proxy =
    { 0x43430001, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x01 } };
static const GUID CLSID_H43PS =
    { 0x43430002, 0x1234, 0x4567, { 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x02 } };
static const GUID IID_IPSFactoryBuffer_L =
    { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

typedef struct {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *const *pDispatchTable;
} H43StubHeader;
typedef struct {
    H43StubHeader header;
    void *Vtbl[10];
} H43StubVtbl;
typedef struct {
    void *const *pProxyVtblList;
    H43StubVtbl *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} H43ProxyFileInfo;
typedef struct {
    const void *lpVtbl;
    LONG RefCount;
    const H43ProxyFileInfo **pProxyFileList;
    LONG Filler1;
} H43PSFactoryBuf;

static void *g_h43_proxy_vtbl[5] = {
    (void *)&IID_H43Proxy,
    (void *)(LONG_PTR)-1, /* QI */
    (void *)(LONG_PTR)-1, /* AddRef */
    (void *)(LONG_PTR)-1, /* Release */
    NULL
};
static void *const g_h43_proxy_list[2] = { g_h43_proxy_vtbl, NULL };
static H43StubVtbl g_h43_stub_vtbl = {
    { &IID_H43Proxy, NULL, 3, NULL },
    { NULL }
};
static H43StubVtbl *const g_h43_stub_list[2] = { &g_h43_stub_vtbl, NULL };
static const char *const g_h43_names[2] = { "IH43Proxy", NULL };
static const H43ProxyFileInfo g_h43_pfi = {
    g_h43_proxy_list, g_h43_stub_list, g_h43_names, NULL, NULL, 1, 1, NULL, 0, 0, 0
};
static const H43ProxyFileInfo *g_h43_pfi_list[2] = { &g_h43_pfi, NULL };
static H43PSFactoryBuf g_h43_pfac = { NULL, 0, NULL, 0 };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *flip_page;
} FlipOuterUnk;

static HRESULT WINAPI flip_qi(IUnknown *This, REFIID riid, void **out)
{
    (void)This; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI flip_addref(IUnknown *This)
{
    FlipOuterUnk *u = (FlipOuterUnk *)This;
    if (u->flip_page) {
        DWORD oldp = 0;
        VirtualProtect(u->flip_page, 4096, PAGE_READONLY, &oldp);
    }
    return (ULONG)InterlockedIncrement(&u->refs);
}
static ULONG WINAPI flip_release(IUnknown *This)
{
    FlipOuterUnk *u = (FlipOuterUnk *)This;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static IUnknownVtbl g_flip_vtbl = { flip_qi, flip_addref, flip_release };

typedef HRESULT (WINAPI *pNdrDllGetClassObject_t)(const CLSID *, REFIID, void **, const void **, const CLSID *, void *);

static void test_h43_sni_10_rpcproxy(void *ro_page)
{
    HMODULE hRpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(hRpc != NULL, "LoadLibraryW(rpcrt4.dll)");
    if (!hRpc) return;
    pNdrDllGetClassObject_t pNdrGet = (pNdrDllGetClassObject_t)(void *)GetProcAddress(hRpc, "NdrDllGetClassObject");
    CHECK(pNdrGet != NULL, "NdrDllGetClassObject");
    if (!pNdrGet) return;

    IPSFactoryBuffer *psf = NULL;
    HRESULT hr = pNdrGet(&CLSID_H43PS, &IID_IPSFactoryBuffer_L, (void **)&psf,
                         (const void **)g_h43_pfi_list, &CLSID_H43PS, &g_h43_pfac);
    CHECK(hr == S_OK && psf != NULL, "NdrDllGetClassObject hr=%#lx", (unsigned long)hr);
    if (!psf) return;

    /* 2a. RW proxy + RO itf: must fail E_POINTER without clobbering *proxy */
    void *sentinel = (void *)(uintptr_t)0xCAFEBABEu;
    IRpcProxyBuffer *pbuf = (IRpcProxyBuffer *)sentinel;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_H43Proxy, &pbuf, (void **)ro_page);
    CHECK(hr == E_POINTER && pbuf == (IRpcProxyBuffer *)sentinel,
          "CreateProxy RW proxy + RO itf hr=%#lx pbuf=%p", (unsigned long)hr, (void *)pbuf);

    /* 2b. RO proxy + RW itf: must fail E_POINTER without clobbering *itf */
    void *itf = sentinel;
    hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_H43Proxy, (IRpcProxyBuffer **)ro_page, &itf);
    CHECK(hr == E_POINTER && itf == sentinel,
          "CreateProxy RO proxy + RW itf hr=%#lx itf=%p", (unsigned long)hr, itf);

    /* 2c. Mid-call RW->RO flip on *itf during aggregated outer->AddRef():
     *     must fail E_POINTER, leave *proxy == NULL (zero dangling freed StdProxy*), and balance outer->refs! */
    void *flip_itf_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *flip_proxy_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(flip_itf_page && flip_proxy_page, "VirtualAlloc flip pages");
    if (flip_itf_page && flip_proxy_page) {
        FlipOuterUnk outer = { &g_flip_vtbl, 1, flip_itf_page };
        IRpcProxyBuffer **p_slot = (IRpcProxyBuffer **)flip_proxy_page;
        void **i_slot = (void **)flip_itf_page;
        *p_slot = (IRpcProxyBuffer *)sentinel;
        *i_slot = sentinel;

        hr = IPSFactoryBuffer_CreateProxy(psf, (IUnknown *)&outer, &IID_H43Proxy, p_slot, i_slot);
        CHECK(hr == E_POINTER && *p_slot == NULL && outer.refs == 1,
              "CreateProxy mid-call itf RW->RO hr=%#lx *p_slot=%p refs=%ld",
              (unsigned long)hr, (void *)*p_slot, (long)outer.refs);

        DWORD oldp = 0;
        VirtualProtect(flip_itf_page, 4096, PAGE_READWRITE, &oldp);
        outer.flip_page = flip_proxy_page;
        *p_slot = (IRpcProxyBuffer *)sentinel;
        *i_slot = sentinel;
        hr = IPSFactoryBuffer_CreateProxy(psf, (IUnknown *)&outer, &IID_H43Proxy, p_slot, i_slot);
        CHECK(hr == E_POINTER && *i_slot == NULL && outer.refs == 1,
              "CreateProxy mid-call proxy RW->RO hr=%#lx *i_slot=%p refs=%ld",
              (unsigned long)hr, *i_slot, (long)outer.refs);

        VirtualProtect(flip_proxy_page, 4096, PAGE_READWRITE, &oldp);
        VirtualFree(flip_itf_page, 0, MEM_RELEASE);
        VirtualFree(flip_proxy_page, 0, MEM_RELEASE);
    }

    /* 2d. 64 concurrent proxies crossing multiple live_stdproxies bucket rehashes */
    IRpcProxyBuffer *pbufs[64];
    void *itfs[64];
    memset(pbufs, 0, sizeof pbufs);
    memset(itfs, 0, sizeof itfs);
    int created = 0;
    for (int i = 0; i < 64; i++) {
        hr = IPSFactoryBuffer_CreateProxy(psf, NULL, &IID_H43Proxy, &pbufs[i], &itfs[i]);
        if (hr == S_OK && pbufs[i] && itfs[i]) created++;
    }
    CHECK(created == 64, "CreateProxy 64 concurrent proxies created=%d", created);
    for (int i = 0; i < 64; i++) {
        if (itfs[i]) IUnknown_Release((IUnknown *)itfs[i]);
        if (pbufs[i]) IRpcProxyBuffer_Release(pbufs[i]);
    }

    IPSFactoryBuffer_Release(psf);
}

/* ============================================================================
 * 3. H43-SNI-11: security_aclapi.cpp
 * ============================================================================ */

static void test_h43_sni_11_security_aclapi(void *ro_page)
{
    /* Build a valid SD with owner, group, and DACL via SDDL */
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    BOOL ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:BAD:(A;;FA;;;WD)(XA;;FR;;;WD;(@User.Role == \"Admin\"))",
        SDDL_REVISION_1, &sd, &sd_len);
    CHECK(ok && sd != NULL, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    if (!ok || !sd) return;

    /* 3a. GetSecurityDescriptor* RW->RO zero partial clobber */
    BOOL pres = 0x55AA55AA;
    void *dacl = NULL;
    SetLastError(0);
    ok = GetSecurityDescriptorDacl(sd, &pres, (PACL *)&dacl, (LPBOOL)ro_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && pres == 0x55AA55AA,
          "GetSecurityDescriptorDacl RW pres + RO defaulted ok=%d le=%lu pres=%#x",
          ok, (unsigned long)GetLastError(), (unsigned)pres);

    pres = 0x55AA55AA;
    BOOL def = 0x55AA55AA;
    ok = GetSecurityDescriptorDacl(sd, &pres, (PACL *)ro_page, &def);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && pres == 0x55AA55AA && def == 0x55AA55AA,
          "GetSecurityDescriptorDacl RO dacl ok=%d le=%lu", ok, (unsigned long)GetLastError());

    ok = GetSecurityDescriptorDacl(sd, &pres, (PACL *)&dacl, &def);
    CHECK(ok && pres && dacl != NULL, "GetSecurityDescriptorDacl valid");

    PSID owner = (PSID)(uintptr_t)0x1234;
    ok = GetSecurityDescriptorOwner(sd, &owner, (LPBOOL)ro_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && owner == (PSID)(uintptr_t)0x1234,
          "GetSecurityDescriptorOwner RO defaulted");

    WORD ctrl = 0xBEEF;
    ok = GetSecurityDescriptorControl(sd, &ctrl, (LPDWORD)ro_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && ctrl == 0xBEEF,
          "GetSecurityDescriptorControl RO rev");

    ok = SetSecurityDescriptorControl((PSECURITY_DESCRIPTOR)ro_page, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SetSecurityDescriptorControl RO sd");

    /* 3b. MakeAbsoluteSD + MakeSelfRelativeSD round-trip and RO buffer checks */
    DWORD abs_sz = 0, dacl_sz = 0, sacl_sz = 0, own_sz = 0, grp_sz = 0;
    ok = MakeAbsoluteSD(sd, NULL, &abs_sz, NULL, &dacl_sz, NULL, &sacl_sz, NULL, &own_sz, NULL, &grp_sz);
    CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && abs_sz >= sizeof(SECURITY_DESCRIPTOR),
          "MakeAbsoluteSD size query le=%lu abs=%lu", (unsigned long)GetLastError(), (unsigned long)abs_sz);

    BYTE abs_buf[128], dacl_buf[512], own_buf[128], grp_buf[128];
    memset(abs_buf, 0xA5, sizeof abs_buf);
    DWORD a_sz = sizeof(abs_buf), d_sz = sizeof(dacl_buf), s_sz = 0, o_sz = sizeof(own_buf), g_sz = sizeof(grp_buf);
    ok = MakeAbsoluteSD(sd, (PSECURITY_DESCRIPTOR)abs_buf, &a_sz, (PACL)ro_page, &d_sz,
                        NULL, &s_sz, (PSID)own_buf, &o_sz, (PSID)grp_buf, &g_sz);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && abs_buf[0] == 0xA5,
          "MakeAbsoluteSD RO dacl must fail without clobbering abs (ok=%d le=%lu b0=%#x)",
          ok, (unsigned long)GetLastError(), abs_buf[0]);

    ok = MakeAbsoluteSD(sd, (PSECURITY_DESCRIPTOR)abs_buf, &a_sz, (PACL)dacl_buf, &d_sz,
                        NULL, &s_sz, (PSID)own_buf, &o_sz, (PSID)grp_buf, &g_sz);
    CHECK(ok, "MakeAbsoluteSD valid le=%lu", (unsigned long)GetLastError());

    DWORD rel_sz = 512;
    ok = MakeSelfRelativeSD((PSECURITY_DESCRIPTOR)abs_buf, ro_page, &rel_sz);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "MakeSelfRelativeSD RO rel");

    BYTE rel_buf[512];
    rel_sz = sizeof(rel_buf);
    ok = MakeSelfRelativeSD((PSECURITY_DESCRIPTOR)abs_buf, rel_buf, &rel_sz);
    CHECK(ok, "MakeSelfRelativeSD valid le=%lu", (unsigned long)GetLastError());

    /* 3c. GetAclInformation valid + RO info */
    ACL_SIZE_INFORMATION asi;
    ok = GetAclInformation((PACL)dacl_buf, ro_page, sizeof(asi), AclSizeInformation);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetAclInformation(2) RO info");
    ok = GetAclInformation((PACL)dacl_buf, &asi, sizeof(asi), AclSizeInformation);
    CHECK(ok && asi.AceCount == 2, "GetAclInformation(2) valid AceCount=%lu", (unsigned long)asi.AceCount);

    /* 3d. ConvertSecurityDescriptorToStringSecurityDescriptorW/A:
     *     RW out + RO len must NOT clobber *out; valid conditional ACE round-trip;
     *     malformed huge conditional ACE length fails cleanly without abort! */
    LPWSTR sddl_w = (LPWSTR)(uintptr_t)0x1111;
    ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(rel_buf, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sddl_w, (PULONG)ro_page);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS && sddl_w == (LPWSTR)(uintptr_t)0x1111,
          "ConvertSDToStringSDW RO len must not clobber *out");

    ULONG sddl_len = 0;
    sddl_w = NULL;
    ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(rel_buf, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &sddl_w, &sddl_len);
    CHECK(ok && sddl_w && wcsstr(sddl_w, L"Admin") != NULL, "ConvertSDToStringSDW cond ACE round-trip");
    if (sddl_w) LocalFree(sddl_w);

    /* Craft a callback ACE with "artx" + token 0x10 + huge length 0xFFFFFFFE (must fail cleanly, not abort) */
    {
        BYTE bad_acl_buf[128];
        memset(bad_acl_buf, 0, sizeof bad_acl_buf);
        ACL *a = (ACL *)bad_acl_buf;
        a->AclRevision = ACL_REVISION_DS;
        a->AclSize = 40;
        a->AceCount = 1;
        BYTE *ace = bad_acl_buf + sizeof(ACL);
        ace[0] = 0x09; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
        ace[1] = 0;
        *(WORD *)(ace + 2) = 32;
        *(DWORD *)(ace + 4) = FILE_GENERIC_READ;
        /* Everyone SID S-1-1-0 (12 bytes) at ace+8..ace+20 */
        ace[8] = 1; ace[9] = 1; ace[15] = 1;
        /* Conditional expression at ace+20..ace+32 (12 bytes): "artx", 0x10, 0xFFFFFFFE */
        memcpy(ace + 20, "artx", 4);
        ace[24] = 0x10;
        *(DWORD *)(ace + 25) = 0xFFFFFFFEu;
        SECURITY_DESCRIPTOR bad_sd;
        InitializeSecurityDescriptor(&bad_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&bad_sd, TRUE, a, FALSE);
        LPWSTR out_bad = NULL;
        ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(&bad_sd, SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION, &out_bad, NULL);
        CHECK(!ok && out_bad == NULL, "Malformed huge cond ACE length fails cleanly");
    }

    /* 3e. GetExplicitEntriesFromAclW / SetEntriesInAclA / BuildSecurityDescriptorA / GetEffectiveRightsFromAclW */
    ULONG cnt = 0x7777;
    DWORD err = GetExplicitEntriesFromAclW((PACL)dacl_buf, &cnt, (PEXPLICIT_ACCESS_W *)ro_page);
    CHECK(err == ERROR_INVALID_PARAMETER && cnt == 0x7777,
          "GetExplicitEntriesFromAclW RO out must not clobber *count (err=%lu cnt=%#lx)",
          (unsigned long)err, (unsigned long)cnt);

    PEXPLICIT_ACCESS_W ea_out = NULL;
    err = GetExplicitEntriesFromAclW((PACL)dacl_buf, &cnt, &ea_out);
    CHECK(err == ERROR_SUCCESS && cnt >= 1 && ea_out != NULL,
          "GetExplicitEntriesFromAclW valid err=%lu cnt=%lu", (unsigned long)err, (unsigned long)cnt);
    if (ea_out) LocalFree(ea_out);

    EXPLICIT_ACCESS_A ea_a;
    memset(&ea_a, 0, sizeof ea_a);
    BuildExplicitAccessWithNameA(&ea_a, (LPSTR)"Everyone", GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
    PACL new_acl = NULL;
    err = SetEntriesInAclA(1, &ea_a, NULL, &new_acl);
    CHECK(err == ERROR_SUCCESS && new_acl != NULL, "SetEntriesInAclA valid err=%lu", (unsigned long)err);
    if (new_acl) {
        ACCESS_MASK mask = 0;
        TRUSTEE_A tr;
        BuildTrusteeWithNameA(&tr, (LPSTR)"Everyone");
        err = GetEffectiveRightsFromAclA(new_acl, &tr, (PACCESS_MASK)ro_page);
        CHECK(err == ERROR_INVALID_PARAMETER, "GetEffectiveRightsFromAclA RO mask");
        err = GetEffectiveRightsFromAclA(new_acl, &tr, &mask);
        CHECK(err == ERROR_SUCCESS && (mask & GENERIC_READ) != 0,
              "GetEffectiveRightsFromAclA valid err=%lu mask=%#lx", (unsigned long)err, (unsigned long)mask);
        LocalFree(new_acl);
    }

    TRUSTEE_A towner;
    BuildTrusteeWithNameA(&towner, (LPSTR)"Everyone");
    ULONG bsz = 0x9999;
    err = BuildSecurityDescriptorA(&towner, NULL, 1, &ea_a, 0, NULL, NULL, &bsz, (PSECURITY_DESCRIPTOR *)ro_page);
    CHECK(err == ERROR_INVALID_PARAMETER && bsz == 0x9999, "BuildSecurityDescriptorA RO out");

    PSECURITY_DESCRIPTOR bsd = NULL;
    bsz = 0;
    err = BuildSecurityDescriptorA(&towner, NULL, 1, &ea_a, 0, NULL, NULL, &bsz, &bsd);
    CHECK(err == ERROR_SUCCESS && bsd != NULL && bsz >= 20, "BuildSecurityDescriptorA valid err=%lu", (unsigned long)err);
    if (bsd) LocalFree(bsd);

    LocalFree(sd);
}

/* ============================================================================
 * 4. H40-SEC-06: ntdll_sec_syscalls.cpp g_bd_mu & g_ppol_mu ScopedLock + OOM
 * ============================================================================ */

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_L;
typedef PVOID (WINAPI *pRtlCreateBoundaryDescriptor_t)(const US_L *, ULONG);
typedef LONG  (WINAPI *pRtlAddSIDToBoundaryDescriptor_t)(PVOID *, PSID);
typedef LONG  (WINAPI *pRtlAddIntegrityLabelToBoundaryDescriptor_t)(PVOID *, PSID);
typedef VOID  (WINAPI *pRtlDeleteBoundaryDescriptor_t)(PVOID);
typedef LONG  (WINAPI *pRtlQueryProtectedPolicy_t)(const GUID *, ULONG_PTR *);
typedef LONG  (WINAPI *pRtlSetProtectedPolicy_t)(const GUID *, ULONG_PTR, ULONG_PTR *);

struct h40_mt_ctx {
    pRtlCreateBoundaryDescriptor_t pCreateBD;
    pRtlAddSIDToBoundaryDescriptor_t pAddSid;
    pRtlAddIntegrityLabelToBoundaryDescriptor_t pAddIL;
    pRtlDeleteBoundaryDescriptor_t pDelBD;
    pRtlQueryProtectedPolicy_t pQPol;
    pRtlSetProtectedPolicy_t pSPol;
    int tid;
    volatile LONG bad;
};

static DWORD WINAPI h40_bd_ppol_worker(void *arg)
{
    struct h40_mt_ctx *c = (struct h40_mt_ctx *)arg;
    BYTE sid_wd[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 */
    BYTE sid_il[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0 }; /* S-1-16-8192 */
    WCHAR name[32];
    swprintf(name, 32, L"H40BD_%d", c->tid);
    US_L us = { (USHORT)(wcslen(name) * 2), (USHORT)((wcslen(name) + 1) * 2), name };

    for (int i = 0; i < 40; i++) {
        PVOID bd = c->pCreateBD(&us, 0);
        if (!bd) { InterlockedIncrement(&c->bad); continue; }
        for (int s = 0; s < 8; s++) {
            if (c->pAddSid(&bd, sid_wd) != 0) InterlockedIncrement(&c->bad);
        }
        if (c->pAddIL(&bd, sid_il) != 0) InterlockedIncrement(&c->bad);
        c->pDelBD(bd);

        GUID g = { 0x40060000u + (DWORD)(c->tid * 100 + i), 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
        ULONG_PTR oldv = 0xDEAD, curv = 0;
        ULONG_PTR want = (ULONG_PTR)(0x1000u + c->tid * 100u + i);
        if (c->pSPol(&g, want, &oldv) != 0 || oldv != 0) InterlockedIncrement(&c->bad);
        if (c->pQPol(&g, &curv) != 0 || curv != want) InterlockedIncrement(&c->bad);
        if (c->pSPol(&g, want + 1, &oldv) != 0 || oldv != want) InterlockedIncrement(&c->bad);
    }
    return 0;
}

static void test_h40_sec_06_ntdll_sec(void *ro_page, void *unmapped_page)
{
    HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandleW(ntdll.dll)");
    if (!hNt) return;

    pRtlCreateBoundaryDescriptor_t pCreateBD = (pRtlCreateBoundaryDescriptor_t)(void *)GetProcAddress(hNt, "RtlCreateBoundaryDescriptor");
    pRtlAddSIDToBoundaryDescriptor_t pAddSid = (pRtlAddSIDToBoundaryDescriptor_t)(void *)GetProcAddress(hNt, "RtlAddSIDToBoundaryDescriptor");
    pRtlAddIntegrityLabelToBoundaryDescriptor_t pAddIL = (pRtlAddIntegrityLabelToBoundaryDescriptor_t)(void *)GetProcAddress(hNt, "RtlAddIntegrityLabelToBoundaryDescriptor");
    pRtlDeleteBoundaryDescriptor_t pDelBD = (pRtlDeleteBoundaryDescriptor_t)(void *)GetProcAddress(hNt, "RtlDeleteBoundaryDescriptor");
    pRtlQueryProtectedPolicy_t pQPol = (pRtlQueryProtectedPolicy_t)(void *)GetProcAddress(hNt, "RtlQueryProtectedPolicy");
    pRtlSetProtectedPolicy_t pSPol = (pRtlSetProtectedPolicy_t)(void *)GetProcAddress(hNt, "RtlSetProtectedPolicy");
    CHECK(pCreateBD && pAddSid && pAddIL && pDelBD && pQPol && pSPol, "ntdll boundary/ppol exports present");
    if (!pCreateBD || !pAddSid || !pAddIL || !pDelBD || !pQPol || !pSPol) return;

    /* 4a. Hold 40 live boundary descriptors concurrently (crossing g_bd_map prime rehashes) + 20 SIDs each */
    BYTE sid_wd[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    PVOID bds[40];
    memset(bds, 0, sizeof bds);
    for (int i = 0; i < 40; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"H40Live_%d", i);
        US_L us = { (USHORT)(wcslen(nm) * 2), (USHORT)((wcslen(nm) + 1) * 2), nm };
        bds[i] = pCreateBD(&us, 0);
        CHECK(bds[i] != NULL, "RtlCreateBoundaryDescriptor[%d]", i);
        for (int s = 0; s < 20 && bds[i]; s++) {
            LONG st = pAddSid(&bds[i], sid_wd);
            if (st != 0) CHECK(0, "RtlAddSIDToBoundaryDescriptor[%d][%d] st=%#lx", i, s, (unsigned long)st);
        }
    }
    for (int i = 0; i < 40; i++) {
        if (bds[i]) pDelBD(bds[i]);
    }

    /* 4b. ProtectedPolicy RO/unmapped probes (zero clobber on invalid guid) */
    GUID g0 = { 0x4006ABCDu, 1, 2, { 9,8,7,6,5,4,3,2 } };
    ULONG_PTR val = 0x55555555u;
    LONG st = pQPol((const GUID *)unmapped_page, &val);
    CHECK(st == (LONG)0xC0000005 && val == 0x55555555u,
          "RtlQueryProtectedPolicy unmapped guid st=%#lx val=%#lx", (unsigned long)st, (unsigned long)val);
    st = pQPol(&g0, (ULONG_PTR *)ro_page);
    CHECK(st == (LONG)0xC0000005, "RtlQueryProtectedPolicy RO val st=%#lx", (unsigned long)st);
    st = pSPol(&g0, 0x1234, (ULONG_PTR *)ro_page);
    CHECK(st == (LONG)0xC0000005, "RtlSetProtectedPolicy RO old_val st=%#lx", (unsigned long)st);

    /* 4c. 4-thread concurrent stress on g_bd_mu + g_ppol_mu */
    struct h40_mt_ctx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].pCreateBD = pCreateBD;
        ctx[i].pAddSid = pAddSid;
        ctx[i].pAddIL = pAddIL;
        ctx[i].pDelBD = pDelBD;
        ctx[i].pQPol = pQPol;
        ctx[i].pSPol = pSPol;
        ctx[i].tid = i;
        ctx[i].bad = 0;
        th[i] = CreateThread(NULL, 0, h40_bd_ppol_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread[%d]", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            WaitForSingleObject(th[i], 15000);
            CloseHandle(th[i]);
        }
        CHECK(ctx[i].bad == 0, "worker[%d] bad=%ld", i, (long)ctx[i].bad);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *unmapped_page = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && unmapped_page != NULL, "VirtualAlloc helper pages");
    if (!ro_page || !unmapped_page) return 1;
    memset(ro_page, 0xAA, 4096);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_h43_sni_07_cryptnet(ro_page, unmapped_page);
    test_h43_sni_10_rpcproxy(ro_page);
    test_h43_sni_11_security_aclapi(ro_page);
    test_h40_sec_06_ntdll_sec(ro_page, unmapped_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(unmapped_page, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_H43_P1_SNI_RPC_CNET_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H43_P1_SNI_RPC_CNET_1440 OK\n");
    return 0;
}
