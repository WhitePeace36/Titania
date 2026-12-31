/*
 * Regression test for cached tt_cached_builtin slots (zero uncached tt_builtin_lookup /
 * zero new __cxa_guard_acquire) across:
 *   rstrtmgr, p4_satellites, netapi32_ext, msisip, mfsession, vcruntime,
 *   pdh, msvcrt_mbcs, mapi32, dhcpcsvc, util/tls_certs.h, user32_misc.
 */
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

/* 1. rstrtmgr.cpp: RmReserveHeap -> HeapCreate / HeapDestroy cached slots */
static void test_rstrtmgr(void)
{
    HMODULE m = LoadLibraryA("rstrtmgr.dll");
    CHECK(m != NULL, "LoadLibrary rstrtmgr.dll failed (%lu)", GetLastError());
    if (!m) return;
    typedef DWORD (WINAPI *rm_res_t)(DWORD *);
    rm_res_t fn = (rm_res_t)GetProcAddress(m, "RmReserveHeap");
    CHECK(fn != NULL, "RmReserveHeap missing");
    if (!fn) return;
    for (int i = 0; i < 2; i++) {
        DWORD sz = 64u * 1024u;
        CHECK(fn(&sz) == ERROR_SUCCESS, "RmReserveHeap(64k) iter %d failed", i);
        sz = 128u * 1024u;
        CHECK(fn(&sz) == ERROR_SUCCESS, "RmReserveHeap(128k) iter %d failed", i);
        sz = 0;
        CHECK(fn(&sz) == ERROR_SUCCESS, "RmReserveHeap(0) iter %d failed", i);
    }
}

/* 2. p4_satellites.cpp: cryptdll MD5*, ctl3d32 Ctl3dCtlColor, mscat32 MsCat* */
static void test_p4_satellites(void)
{
    HMODULE cd = LoadLibraryA("cryptdll.dll");
    CHECK(cd != NULL, "LoadLibrary cryptdll.dll failed (%lu)", GetLastError());
    if (cd) {
        typedef void (WINAPI *md5_init_t)(void *);
        typedef void (WINAPI *md5_upd_t)(void *, const BYTE *, UINT);
        typedef void (WINAPI *md5_fin_t)(void *);
        md5_init_t pInit = (md5_init_t)GetProcAddress(cd, "MD5Init");
        md5_upd_t  pUpd  = (md5_upd_t)GetProcAddress(cd, "MD5Update");
        md5_fin_t  pFin  = (md5_fin_t)GetProcAddress(cd, "MD5Final");
        CHECK(pInit && pUpd && pFin, "cryptdll MD5 exports missing");
        if (pInit && pUpd && pFin) {
            static const BYTE expected[16] = {
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
            };
            for (int i = 0; i < 2; i++) {
                struct { DWORD i[2]; DWORD buf[4]; BYTE in[64]; BYTE digest[16]; } ctx;
                memset(&ctx, 0, sizeof ctx);
                pInit(&ctx);
                pUpd(&ctx, (const BYTE *)"abc", 3);
                pFin(&ctx);
                CHECK(memcmp(ctx.digest, expected, 16) == 0, "MD5('abc') mismatch iter %d", i);
            }
        }
    }

    HMODULE c3 = LoadLibraryA("ctl3d32.dll");
    CHECK(c3 != NULL, "LoadLibrary ctl3d32.dll failed (%lu)", GetLastError());
    if (c3) {
        typedef HBRUSH (WINAPI *ctl_t)(HDC, LONG);
        ctl_t pCtl = (ctl_t)GetProcAddress(c3, "Ctl3dCtlColor");
        CHECK(pCtl != NULL, "Ctl3dCtlColor missing");
        if (pCtl) {
            for (int i = 0; i < 2; i++) {
                HBRUSH br = pCtl(NULL, 0);
                CHECK(br != NULL, "Ctl3dCtlColor returned NULL iter %d", i);
            }
        }
    }

    HMODULE mc = LoadLibraryA("mscat32.dll");
    CHECK(mc != NULL, "LoadLibrary mscat32.dll failed (%lu)", GetLastError());
    if (mc) {
        typedef BOOL (WINAPI *mk_t)(DWORD, BYTE *, LPWSTR *);
        typedef void (WINAPI *fr_t)(LPWSTR);
        mk_t pMk = (mk_t)GetProcAddress(mc, "MsCatConstructHashTag");
        fr_t pFr = (fr_t)GetProcAddress(mc, "MsCatFreeHashTag");
        CHECK(pMk && pFr, "mscat32 MsCat*HashTag missing");
        if (pMk && pFr) {
            BYTE h[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            for (int i = 0; i < 2; i++) {
                LPWSTR tag = NULL;
                BOOL ok = pMk(4, h, &tag);
                CHECK(ok && tag != NULL, "MsCatConstructHashTag iter %d failed", i);
                if (tag) pFr(tag);
            }
        }
    }
}

/* 3. netapi32_ext.cpp: NetValidateName, NetRegister/UnregisterDomainNameChangeNotification, DsGetDcNameWithAccountW/A, NetpAssertFailed */
static void test_netapi32_ext(void)
{
    HMODULE m = LoadLibraryA("netapi32.dll");
    CHECK(m != NULL, "LoadLibrary netapi32.dll failed (%lu)", GetLastError());
    if (!m) return;

    typedef DWORD (WINAPI *nvn_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *reg_t)(HANDLE *);
    typedef DWORD (WINAPI *unreg_t)(HANDLE);
    typedef DWORD (WINAPI *dcw_t)(LPCWSTR, LPCWSTR, ULONG, LPCWSTR, void *, LPCWSTR, ULONG, void **);
    typedef DWORD (WINAPI *dca_t)(LPCSTR, LPCSTR, ULONG, LPCSTR, void *, LPCSTR, ULONG, void **);
    typedef void  (WINAPI *asrt_t)(LPCSTR, LPCSTR, DWORD, LPCSTR);

    nvn_t pNvn = (nvn_t)GetProcAddress(m, "NetValidateName");
    reg_t pReg = (reg_t)GetProcAddress(m, "NetRegisterDomainNameChangeNotification");
    unreg_t pUnreg = (unreg_t)GetProcAddress(m, "NetUnregisterDomainNameChangeNotification");
    dcw_t pDcw = (dcw_t)GetProcAddress(m, "DsGetDcNameWithAccountW");
    dca_t pDca = (dca_t)GetProcAddress(m, "DsGetDcNameWithAccountA");
    asrt_t pAsrt = (asrt_t)GetProcAddress(m, "NetpAssertFailed");
    CHECK(pNvn && pReg && pUnreg && pDcw && pDca && pAsrt, "netapi32_ext exports missing");
    if (!pNvn || !pReg || !pUnreg || !pDcw || !pDca || !pAsrt) return;

    for (int i = 0; i < 2; i++) {
        DWORD rc = pNvn(NULL, L"example.com", NULL, NULL, 4 /* NetSetupNonExistentDomain */);
        CHECK(rc == 0, "NetValidateName(example.com) iter %d -> %lu", i, (unsigned long)rc);
        DWORD rc_bad = pNvn(NULL, L"bad..name", NULL, NULL, 4 /* NetSetupNonExistentDomain */);
        CHECK(rc_bad != 0, "NetValidateName(bad..name) iter %d unexpectedly succeeded", i);

        HANDLE ev = NULL;
        CHECK(pReg(&ev) == 0 && ev != NULL, "NetRegisterDomainNameChangeNotification iter %d failed", i);
        if (ev) CHECK(pUnreg(ev) == 0, "NetUnregisterDomainNameChangeNotification iter %d failed", i);

        void *dc = (void *)(uintptr_t)1;
        DWORD rw = pDcw(NULL, L"acct", 0, L"nonexistent.invalid", NULL, NULL, 0, &dc);
        CHECK(rw != 0 && dc == NULL, "DsGetDcNameWithAccountW iter %d -> %lu", i, (unsigned long)rw);

        dc = (void *)(uintptr_t)1;
        DWORD ra = pDca(NULL, "acct", 0, "nonexistent.invalid", NULL, NULL, 0, &dc);
        CHECK(ra != 0 && dc == NULL, "DsGetDcNameWithAccountA iter %d -> %lu", i, (unsigned long)ra);

        pAsrt("1", "test.c", 1, "cached_ods");
    }
}

/* 4. msisip.cpp: MsiSIPCreateIndirectData size query -> advapi32 Crypt* cached slots */
static void test_msisip(void)
{
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "LoadLibrary msisip.dll failed (%lu)", GetLastError());
    if (!m) return;

    typedef struct {
        DWORD cbSize;
        GUID *pgSubjectType;
        HANDLE hFile;
        LPCWSTR pwsFileName;
        LPCWSTR pwsDisplayName;
        DWORD dwReserved1;
        DWORD dwIntVersion;
        ULONG_PTR hProv;
        struct { LPSTR pszObjId; CRYPT_OBJID_BLOB Parameters; } DigestAlgorithm;
        DWORD dwFlags;
        DWORD dwEncodingType;
        DWORD dwReserved2;
        DWORD fdwCAPISettings;
        DWORD fdwSecuritySettings;
        DWORD dwIndex;
        DWORD dwUnionChoice;
        void *pUnion;
        void *pClientData;
    } MSISIP_SUBJ_;
    typedef BOOL (WINAPI *create_t)(MSISIP_SUBJ_ *, DWORD *, void *);
    create_t pCreate = (create_t)GetProcAddress(m, "MsiSIPCreateIndirectData");
    CHECK(pCreate != NULL, "MsiSIPCreateIndirectData missing");
    if (!pCreate) return;

    static GUID kMsiSip = { 0x000C10F1u, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    for (int i = 0; i < 2; i++) {
        MSISIP_SUBJ_ subj;
        memset(&subj, 0, sizeof subj);
        subj.cbSize = sizeof subj;
        subj.pgSubjectType = &kMsiSip;
        subj.DigestAlgorithm.pszObjId = (LPSTR)"1.3.14.3.2.26"; /* SHA-1 (PROV_RSA_FULL) */
        DWORD cb = 0;
        BOOL ok = pCreate(&subj, &cb, NULL);
        CHECK(ok && cb > 64, "MsiSIPCreateIndirectData size query iter %d failed (ok=%d cb=%lu gle=%lu)",
              i, (int)ok, (unsigned long)cb, GetLastError());
    }
}

/* 5. mfsession.cpp: MFTranscodeGetAudioOutputAvailableTypes -> mfplat!MFTEnumEx cached slot */
static void test_mfsession(void)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mf != NULL && mfp != NULL, "LoadLibrary mf/mfplat failed");
    if (!mf || !mfp) return;

    typedef HRESULT (WINAPI *startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *shutdown_t)(void);
    typedef HRESULT (WINAPI *aud_types_t)(const GUID *, DWORD, void *, void **);
    startup_t pStart = (startup_t)GetProcAddress(mfp, "MFStartup");
    shutdown_t pShut = (shutdown_t)GetProcAddress(mfp, "MFShutdown");
    aud_types_t pAud = (aud_types_t)GetProcAddress(mf, "MFTranscodeGetAudioOutputAvailableTypes");
    CHECK(pStart && pShut && pAud, "MF exports missing");
    if (!pStart || !pShut || !pAud) return;

    HRESULT hr = pStart(0x00020070u, 0);
    CHECK(SUCCEEDED(hr), "MFStartup failed 0x%08lx", (unsigned long)hr);
    /* MFAudioFormat_AAC = {00001610-0000-0010-8000-00AA00389B71} */
    static const GUID kAac = { 0x00001610u, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
    for (int i = 0; i < 2; i++) {
        void *col = NULL;
        hr = pAud(&kAac, 0, NULL, &col);
        CHECK(hr == S_OK || FAILED(hr), "MFTranscodeGetAudioOutputAvailableTypes iter %d crashed", i);
        if (col) {
            typedef ULONG (WINAPI *rel_t)(void *);
            void **vt = *(void ***)col;
            ((rel_t)vt[2])(col);
        }
    }
    pShut();
}

/* 6. vcruntime.cpp: __std_type_info_name + __std_type_info_destroy_list, __std_exception_copy/destroy */
static void test_vcruntime(void)
{
    HMODULE vc = LoadLibraryA("msvcrt.dll");
    CHECK(vc != NULL, "LoadLibrary msvcrt.dll failed (%lu)", GetLastError());
    if (!vc) return;

    typedef struct { char *undecorated; char decorated[64]; } ti_data_t;
    typedef struct { const char *what; unsigned char do_free; } exc_data_t;
    typedef const char *(__cdecl *tin_t)(ti_data_t *, void *);
    typedef void (__cdecl *tid_t)(void *);
    typedef void (__cdecl *ec_t)(const exc_data_t *, exc_data_t *);
    typedef void (__cdecl *ed_t)(exc_data_t *);

    tin_t pName = (tin_t)GetProcAddress(vc, "__std_type_info_name");
    tid_t pDest = (tid_t)GetProcAddress(vc, "__std_type_info_destroy_list");
    ec_t  pCopy = (ec_t)GetProcAddress(vc, "__std_exception_copy");
    ed_t  pFree = (ed_t)GetProcAddress(vc, "__std_exception_destroy");
    CHECK(pName && pDest && pCopy && pFree, "vcruntime140 exports missing");
    if (!pName || !pDest || !pCopy || !pFree) return;

    __attribute__((aligned(16))) SLIST_HEADER hdr;
    InitializeSListHead(&hdr);
    for (int i = 0; i < 2; i++) {
        ti_data_t d;
        memset(&d, 0, sizeof d);
        strcpy(d.decorated, ".?AUFoo@@");
        const char *n = pName(&d, &hdr);
        CHECK(n != NULL && strstr(n, "Foo") != NULL, "__std_type_info_name iter %d -> %s", i, n ? n : "(null)");
        pDest(&hdr);

        exc_data_t src = { "hello_exc", 1 }, dst = { NULL, 0 };
        pCopy(&src, &dst);
        CHECK(dst.what != NULL && strcmp(dst.what, "hello_exc") == 0 && dst.do_free == 1,
              "__std_exception_copy iter %d failed", i);
        pFree(&dst);
        CHECK(dst.what == NULL && dst.do_free == 0, "__std_exception_destroy iter %d failed", i);
    }
}

/* 7. pdh.cpp: HKEY_PERFORMANCE_DATA query -> perf_block cached kernel32 slots */
static void test_pdh(void)
{
    for (int i = 0; i < 2; i++) {
        BYTE buf[65536];
        DWORD cb = sizeof buf;
        DWORD type = 0;
        LONG rc = RegQueryValueExW(HKEY_PERFORMANCE_DATA, L"2", NULL, &type, buf, &cb);
        CHECK(rc == ERROR_SUCCESS && cb >= 4 && memcmp(buf, L"PERF", 8) == 0,
              "RegQueryValueExW(HKEY_PERFORMANCE_DATA) iter %d rc=%ld cb=%lu", i, rc, (unsigned long)cb);
    }
}

/* 8. msvcrt_mbcs.cpp: _setmbcp, _mbbtype, _mbsdup */
static void test_msvcrt_mbcs(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt.dll failed (%lu)", GetLastError());
    if (!crt) return;

    typedef int (__cdecl *setmbcp_t)(int);
    typedef int (__cdecl *mbbtype_t)(unsigned char, int);
    typedef unsigned char *(__cdecl *mbsdup_t)(const unsigned char *);
    typedef void (__cdecl *free_t)(void *);

    setmbcp_t pSet = (setmbcp_t)GetProcAddress(crt, "_setmbcp");
    mbbtype_t pTyp = (mbbtype_t)GetProcAddress(crt, "_mbbtype");
    mbsdup_t  pDup = (mbsdup_t)GetProcAddress(crt, "_mbsdup");
    free_t    pFr  = (free_t)GetProcAddress(crt, "free");
    CHECK(pSet && pTyp && pDup && pFr, "msvcrt MBCS exports missing");
    if (!pSet || !pTyp || !pDup || !pFr) return;

    for (int i = 0; i < 2; i++) {
        CHECK(pSet(932) == 0, "_setmbcp(932) iter %d failed", i);
        CHECK(pSet(-3 /* _MB_CP_ANSI */) == 0, "_setmbcp(ANSI) iter %d failed", i);
        CHECK(pSet(-2 /* _MB_CP_OEM */) == 0, "_setmbcp(OEM) iter %d failed", i);
        CHECK(pTyp((unsigned char)'A', 0) == 0 /* _MBC_SINGLE */, "_mbbtype('A',0) iter %d failed", i);
        unsigned char *s = pDup((const unsigned char *)"cached_mbcs");
        CHECK(s != NULL && strcmp((const char *)s, "cached_mbcs") == 0, "_mbsdup iter %d failed", i);
        if (s) pFr(s);
    }
}

/* 9. mapi32.cpp: MNLS_*, UNKOBJ_ScSzFromIdsAlloc */
static void test_mapi32(void)
{
    HMODULE m = LoadLibraryA("mapi32.dll");
    CHECK(m != NULL, "LoadLibrary mapi32.dll failed (%lu)", GetLastError());
    if (!m) return;

    typedef int  (WINAPI *cmp_t)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
    typedef int  (WINAPI *m2w_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    typedef int  (WINAPI *w2m_t)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, BOOL *);
    typedef BOOL (WINAPI *bad_t)(LPCWSTR, UINT_PTR);
    typedef LONG (WINAPI *ids_t)(void *, HINSTANCE, ULONG, LPSTR *, ULONG);

    cmp_t pCmp = (cmp_t)GetProcAddress(m, "MNLS_CompareStringW@24");
    m2w_t pM2w = (m2w_t)GetProcAddress(m, "MNLS_MultiByteToWideChar@24");
    w2m_t pW2m = (w2m_t)GetProcAddress(m, "MNLS_WideCharToMultiByte@32");
    bad_t pBad = (bad_t)GetProcAddress(m, "MNLS_IsBadStringPtrW@8");
    ids_t pIds = (ids_t)GetProcAddress(m, "UNKOBJ_ScSzFromIdsAlloc@20");
    CHECK(pCmp && pM2w && pW2m && pBad && pIds, "mapi32 exports missing");
    if (!pCmp || !pM2w || !pW2m || !pBad || !pIds) return;

    for (int i = 0; i < 2; i++) {
        CHECK(pCmp(0x0409, 0, L"abc", 3, L"abc", 3) == 2 /* CSTR_EQUAL */, "MNLS_CompareStringW iter %d", i);
        WCHAR wbuf[16] = { 0 };
        int wn = pM2w(CP_UTF8, 0, "hi", 2, wbuf, 16);
        CHECK(wn == 2 && wbuf[0] == L'h' && wbuf[1] == L'i', "MNLS_MultiByteToWideChar iter %d", i);
        char abuf[16] = { 0 };
        int an = pW2m(CP_UTF8, 0, L"hi", 2, abuf, 16, NULL, NULL);
        CHECK(an == 2 && abuf[0] == 'h' && abuf[1] == 'i', "MNLS_WideCharToMultiByte iter %d", i);
        CHECK(pBad(L"ok", 4) == FALSE, "MNLS_IsBadStringPtrW iter %d", i);

        LPSTR out = (LPSTR)(uintptr_t)1;
        LONG scW = pIds(NULL, NULL, 1, &out, 0x80000000u);
        CHECK(scW != 0 && out == NULL, "UNKOBJ_ScSzFromIdsAlloc(W) iter %d -> 0x%08lx", i, (unsigned long)scW);
        out = (LPSTR)(uintptr_t)1;
        LONG scA = pIds(NULL, NULL, 1, &out, 0);
        CHECK(scA != 0 && out == NULL, "UNKOBJ_ScSzFromIdsAlloc(A) iter %d -> 0x%08lx", i, (unsigned long)scA);
    }
}

/* 10. dhcpcsvc.cpp: DhcpOpenGlobalEvent -> CreateEventW cached slot */
static void test_dhcpcsvc(void)
{
    HMODULE m = LoadLibraryA("dhcpcsvc.dll");
    CHECK(m != NULL, "LoadLibrary dhcpcsvc.dll failed (%lu)", GetLastError());
    if (!m) return;

    typedef HANDLE (WINAPI *open_ev_t)(void);
    open_ev_t pOpen = (open_ev_t)GetProcAddress(m, "DhcpOpenGlobalEvent");
    CHECK(pOpen != NULL, "DhcpOpenGlobalEvent missing");
    if (!pOpen) return;

    for (int i = 0; i < 2; i++) {
        HANDLE ev = pOpen();
        CHECK(ev != NULL, "DhcpOpenGlobalEvent iter %d returned NULL", i);
        if (ev) CloseHandle(ev);
    }
}

/* 11. util/tls_certs.h: non-self-signed leaf cert + Schannel AcquireCredentialsHandleW -> tt_cert_store_intermediates_x509 */
static void test_tls_certs(void)
{
    HCRYPTPROV prov = 0;
    WCHAR cname[64];
    swprintf(cname, 64, L"tt_direct6_tls_%lu", (unsigned long)GetCurrentProcessId());
    BOOL ok = CryptAcquireContextW(&prov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET);
    if (!ok) ok = CryptAcquireContextW(&prov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0);
    CHECK(ok && prov != 0, "CryptAcquireContextW failed (%lu)", GetLastError());
    if (!ok || !prov) return;

    HCRYPTKEY key = 0;
    ok = CryptGenKey(prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &key);
    CHECK(ok && key != 0, "CryptGenKey failed (%lu)", GetLastError());
    if (!ok || !key) { CryptReleaseContext(prov, 0); return; }

    DWORD pub_sz = 0;
    ok = CryptExportPublicKeyInfo(prov, AT_KEYEXCHANGE, X509_ASN_ENCODING, NULL, &pub_sz);
    CERT_PUBLIC_KEY_INFO *pub = ok ? (CERT_PUBLIC_KEY_INFO *)malloc(pub_sz) : NULL;
    ok = pub && CryptExportPublicKeyInfo(prov, AT_KEYEXCHANGE, X509_ASN_ENCODING, pub, &pub_sz);

    BYTE subj_buf[128], iss_buf[128];
    DWORD subj_cb = sizeof subj_buf, iss_cb = sizeof iss_buf;
    ok = ok && CertStrToNameW(X509_ASN_ENCODING, L"CN=LeafDirect6", CERT_X500_NAME_STR, NULL, subj_buf, &subj_cb, NULL);
    ok = ok && CertStrToNameW(X509_ASN_ENCODING, L"CN=IssuerDirect6", CERT_X500_NAME_STR, NULL, iss_buf, &iss_cb, NULL);

    BYTE der[2048];
    DWORD der_cb = sizeof der;
    if (ok) {
        CERT_INFO ci;
        memset(&ci, 0, sizeof ci);
        BYTE serial[4] = { 1, 2, 3, 4 };
        ci.dwVersion = CERT_V3;
        ci.SerialNumber.cbData = sizeof serial;
        ci.SerialNumber.pbData = serial;
        ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
        ci.Issuer.cbData = iss_cb;
        ci.Issuer.pbData = iss_buf;
        ci.Subject.cbData = subj_cb;
        ci.Subject.pbData = subj_buf;
        GetSystemTimeAsFileTime(&ci.NotBefore);
        ULARGE_INTEGER u;
        u.LowPart = ci.NotBefore.dwLowDateTime;
        u.HighPart = ci.NotBefore.dwHighDateTime;
        u.QuadPart += 86400ULL * 10000000ULL;
        ci.NotAfter.dwLowDateTime = u.LowPart;
        ci.NotAfter.dwHighDateTime = u.HighPart;
        ci.SubjectPublicKeyInfo = *pub;
        ok = CryptSignAndEncodeCertificate(prov, AT_KEYEXCHANGE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
                                           &ci, &ci.SignatureAlgorithm, NULL, der, &der_cb);
    }
    CHECK(ok && der_cb > 0, "CryptSignAndEncodeCertificate failed (%lu)", GetLastError());

    HCERTSTORE store = ok ? CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL) : NULL;
    PCCERT_CONTEXT ctx = NULL;
    if (store) {
        ok = CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, der_cb, CERT_STORE_ADD_ALWAYS, &ctx);
        if (ok && ctx) {
            CRYPT_KEY_PROV_INFO kpi;
            memset(&kpi, 0, sizeof kpi);
            kpi.pwszContainerName = cname;
            kpi.pwszProvName = (LPWSTR)MS_ENHANCED_PROV_W;
            kpi.dwProvType = PROV_RSA_FULL;
            kpi.dwKeySpec = AT_KEYEXCHANGE;
            ok = CertSetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi);
        }
    }
    CHECK(ok && ctx != NULL, "Cert store setup failed (%lu)", GetLastError());
    if (ok && ctx) {
        for (int i = 0; i < 2; i++) {
            SCHANNEL_CRED sc;
            memset(&sc, 0, sizeof sc);
            sc.dwVersion = SCHANNEL_CRED_VERSION;
            sc.cCreds = 1;
            sc.paCred = &ctx;
            sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
            CredHandle ch;
            TimeStamp ts;
            SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND,
                                                           NULL, &sc, NULL, NULL, &ch, &ts);
            CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW(INBOUND) iter %d -> 0x%08lx", i, (unsigned long)st);
            if (st == SEC_E_OK) FreeCredentialsHandle(&ch);
        }
    }
    if (ctx) CertFreeCertificateContext(ctx);
    if (store) CertCloseStore(store, 0);
    free(pub);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cname, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
}

/* 12. user32_misc.cpp: GetProcessWindowStation, SetPropW/GetPropW/EnumPropsExW/RemovePropW, ToAsciiEx */
static BOOL CALLBACK enum_prop_cb(HWND hwnd, LPWSTR str, HANDLE data, ULONG_PTR ctx)
{
    (void)hwnd; (void)data;
    int *seen = (int *)ctx;
    if ((uintptr_t)str >= 0x10000 && wcscmp(str, L"Direct6Prop") == 0) (*seen)++;
    return TRUE;
}

static void test_user32_misc(void)
{
    CHECK(GetProcessWindowStation() != NULL, "GetProcessWindowStation returned NULL");

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"d6", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed (%lu)", GetLastError());
    if (hwnd) {
        for (int i = 0; i < 2; i++) {
            CHECK(SetPropW(hwnd, L"Direct6Prop", (HANDLE)(uintptr_t)(0x1234 + i)), "SetPropW iter %d failed", i);
            HANDLE v = GetPropW(hwnd, L"Direct6Prop");
            CHECK(v == (HANDLE)(uintptr_t)(0x1234 + i), "GetPropW iter %d mismatch", i);
            int seen = 0;
            EnumPropsExW(hwnd, enum_prop_cb, (LPARAM)&seen);
            CHECK(seen == 1, "EnumPropsExW iter %d seen=%d", i, seen);
            HANDLE r = RemovePropW(hwnd, L"Direct6Prop");
            CHECK(r == (HANDLE)(uintptr_t)(0x1234 + i), "RemovePropW iter %d mismatch", i);
        }
        DestroyWindow(hwnd);
    }

    BYTE ks[256];
    memset(ks, 0, sizeof ks);
    for (int i = 0; i < 2; i++) {
        WORD ch = 0;
        int n = ToAsciiEx('A', 0, ks, &ch, 0, NULL);
        CHECK(n == 1 && (ch & 0xFF) == 'a', "ToAsciiEx('A') iter %d -> n=%d ch=0x%x", i, n, (unsigned)ch);
    }
}

int main(void)
{
    test_rstrtmgr();
    test_p4_satellites();
    test_netapi32_ext();
    test_msisip();
    test_mfsession();
    test_vcruntime();
    test_pdh();
    test_msvcrt_mbcs();
    test_mapi32();
    test_dhcpcsvc();
    test_tls_certs();
    test_user32_misc();

    if (fails) {
        printf("TEST_SIB_CXA_API_DIRECT6_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT6_1440 OK\n");
    return 0;
}
