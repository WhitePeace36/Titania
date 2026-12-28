/* Regression test for SIB-H16CB2-21 (10 files): H16S-HOST-RODATA-TO-GUEST
 * Verifies all guest-callback-exposed strings, buffers, and structs are staged in
 * committed guest-addressable VM (< 2 GiB on i386, VirtualQuery MEM_COMMIT on both arches)
 * rather than host glibc heap / STL / .rodata / .data:
 *  1. src/crypt32.cpp: CertEnumSystemStore (pvSystemStore, pStoreInfo)
 *  2. src/crypt_message.cpp: CryptVerifyMessageSignature pfnGetSignerCertificate (CERT_INFO + blobs)
 *  3. src/cryptxml.cpp: CryptXmlDigestReference (buf, pcbRead), CryptXmlEncode (out_buf),
 *     CryptXmlEnumAlgorithmInfo / FindAlgorithmInfo / GetAlgorithmInfo / GetTransforms
 *  4. src/wintrust_cat.cpp: CryptCATCDFOpen PFN_CDF_PARSE_ERROR_CALLBACK (pwszLine)
 *  5. src/advapi32_ext.cpp: TreeSetNamedSecurityInfoW progress (pObjectName, pInvokeSetting)
 *  6. src/advapi32_sec_audit_ext.cpp: TreeSetNamedSecurityInfoA progress (short & >512B path)
 *  7. src/setupapi_inf.cpp: RegisterDlls (SP_REGISTER_CONTROL_STATUSW/A + DllInstall args),
 *     DriverStoreEnumDriverPackageW/A, StringTableEnum
 *  8. src/advpack.cpp: RegisterOCX DllInstall (pszCmdLine)
 *  9. src/powrprof.cpp: EnumPwrSchemes (sName, sDesc, pp)
 * 10. src/nsi.cpp: NsiRegisterChangeNotification + NsiSetParameter/Delete (key_struct)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "crypt32_fixtures.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void check_guest_vm(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
}

static void check_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
    CHECK(hv != 0, "%s: ptr=%p not a valid guest process heap block", what, p);
}

static void check_in_heap_block(const void *base, const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!base || !p) return;
    SIZE_T sz = HeapSize(GetProcessHeap(), 0, base);
    CHECK(sz != (SIZE_T)-1 && (uintptr_t)p >= (uintptr_t)base && (uintptr_t)p < (uintptr_t)base + sz,
          "%s: ptr=%p not inside guest heap block base=%p sz=%lu",
          what, p, base, (unsigned long)sz);
}

/* =========================================================================
 * Exported DllInstall for SetupAPI RegisterDlls (#7) and Advpack RegisterOCX (#8)
 * ========================================================================= */
static int g_dllinstall_calls = 0;
static BOOL g_dllinstall_last_install = FALSE;
static WCHAR g_dllinstall_last_arg[256];
static const char *g_dllinstall_tag = "DllInstall";

#if !defined(_WIN64)
__asm__(".section .drectve\n.ascii \" -export:DllInstall=DllInstall@8\"\n.text\n");
#endif
__declspec(dllexport) HRESULT WINAPI DllInstall(BOOL bInstall, LPCWSTR pszCmdLine)
{
    g_dllinstall_calls++;
    g_dllinstall_last_install = bInstall;
    g_dllinstall_last_arg[0] = 0;
    if (pszCmdLine) {
        check_guest_heap(pszCmdLine, g_dllinstall_tag);
        wcsncpy(g_dllinstall_last_arg, pszCmdLine, 255);
        g_dllinstall_last_arg[255] = 0;
    }
    return S_OK;
}

/* =========================================================================
 * 1. src/crypt32.cpp: CertEnumSystemStore
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_ENUM_SYS_STORE_CB)(const void *, DWORD, void *, void *, void *);
typedef BOOL (WINAPI *pCertEnumSystemStore_t)(DWORD, void *, void *, PFN_ENUM_SYS_STORE_CB);

static BOOL WINAPI enum_sys_store_cb(const void *pvSystemStore, DWORD dwFlags,
                                     void *pStoreInfo, void *pvReserved, void *pvArg)
{
    (void)dwFlags; (void)pvReserved;
    int *cnt = (int *)pvArg;
    (*cnt)++;
    check_guest_heap(pStoreInfo, "CertEnumSystemStore pStoreInfo");
    check_in_heap_block(pStoreInfo, pvSystemStore, "CertEnumSystemStore pvSystemStore");
    if (pvSystemStore) {
        CHECK(wcslen((const WCHAR *)pvSystemStore) > 0, "CertEnumSystemStore empty store name");
    }
    return TRUE;
}

static void test_crypt32_enum_system_store(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    CHECK(h != NULL, "LoadLibraryA(crypt32.dll)");
    if (!h) return;
    pCertEnumSystemStore_t pEnum = (pCertEnumSystemStore_t)(void *)GetProcAddress(h, "CertEnumSystemStore");
    CHECK(pEnum != NULL, "GetProcAddress(CertEnumSystemStore)");
    if (!pEnum) return;
    int cnt = 0;
    BOOL ok = pEnum(0x00010000u /* CERT_SYSTEM_STORE_CURRENT_USER */, NULL, &cnt, enum_sys_store_cb);
    CHECK(ok && cnt >= 3, "CertEnumSystemStore ok=%d cnt=%d", ok, cnt);
}

/* =========================================================================
 * 2. src/crypt_message.cpp: CryptVerifyMessageSignature pfnGetSignerCertificate
 * ========================================================================= */
typedef struct { DWORD cbData; BYTE *pbData; } T_CRYPTOAPI_BLOB;
typedef struct { LPSTR pszObjId; T_CRYPTOAPI_BLOB Parameters; } T_CRYPT_ALG_ID;
typedef struct { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; } T_CRYPT_BIT_BLOB;
typedef struct { T_CRYPT_ALG_ID Algorithm; T_CRYPT_BIT_BLOB PublicKey; } T_CERT_PUBKEY_INFO;
typedef struct {
    DWORD dwVersion;
    T_CRYPTOAPI_BLOB SerialNumber;
    T_CRYPT_ALG_ID SignatureAlgorithm;
    T_CRYPTOAPI_BLOB Issuer;
    FILETIME NotBefore;
    FILETIME NotAfter;
    T_CRYPTOAPI_BLOB Subject;
    T_CERT_PUBKEY_INFO SubjectPublicKeyInfo;
    T_CRYPT_BIT_BLOB IssuerUniqueId;
    T_CRYPT_BIT_BLOB SubjectUniqueId;
    DWORD cExtension;
    void *rgExtension;
} T_CERT_INFO;
typedef struct {
    DWORD dwCertEncodingType;
    BYTE *pbCertEncoded;
    DWORD cbCertEncoded;
    T_CERT_INFO *pCertInfo;
    void *hCertStore;
} T_CERT_CONTEXT;
typedef struct {
    DWORD cbSize;
    DWORD dwMsgEncodingType;
    const T_CERT_CONTEXT *pSigningCert;
    T_CRYPT_ALG_ID HashAlgorithm;
    void *pvHashAuxInfo;
    DWORD cMsgCert;
    const T_CERT_CONTEXT **rgpMsgCert;
    DWORD cMsgCrl;
    const void **rgpMsgCrl;
    DWORD cAuthAttr;
    void *rgAuthAttr;
    DWORD cUnauthAttr;
    void *rgUnauthAttr;
    DWORD dwFlags;
    DWORD dwInnerContentType;
} T_CRYPT_SIGN_MESSAGE_PARA;
typedef const T_CERT_CONTEXT *(WINAPI *T_PFN_GET_SIGNER)(void *, DWORD, T_CERT_INFO *, void *);
typedef struct {
    DWORD cbSize;
    DWORD dwMsgAndCertEncodingType;
    ULONG_PTR hCryptProv;
    T_PFN_GET_SIGNER pfnGetSignerCertificate;
    void *pvGetArg;
} T_CRYPT_VERIFY_MESSAGE_PARA;

typedef void *(WINAPI *pPFXImportCertStore_t)(T_CRYPTOAPI_BLOB *, LPCWSTR, DWORD);
typedef const T_CERT_CONTEXT *(WINAPI *pCertFindCertificateInStore_t)(void *, DWORD, DWORD, DWORD, const void *, const T_CERT_CONTEXT *);
typedef const T_CERT_CONTEXT *(WINAPI *pCertGetSubjectCertificateFromStore_t)(void *, DWORD, T_CERT_INFO *);
typedef BOOL (WINAPI *pCertFreeCertificateContext_t)(const T_CERT_CONTEXT *);
typedef BOOL (WINAPI *pCertCloseStore_t)(void *, DWORD);
typedef BOOL (WINAPI *pCryptSignMessage_t)(T_CRYPT_SIGN_MESSAGE_PARA *, BOOL, DWORD, const BYTE **, DWORD *, BYTE *, DWORD *);
typedef BOOL (WINAPI *pCryptVerifyMessageSignature_t)(T_CRYPT_VERIFY_MESSAGE_PARA *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, const T_CERT_CONTEXT **);

static pCertGetSubjectCertificateFromStore_t g_pGetSubjCert;
static int g_signer_cb_calls = 0;

static const T_CERT_CONTEXT *WINAPI my_get_signer_cb(void *pvGetArg, DWORD dwCertEncodingType,
                                                     T_CERT_INFO *pSignerId, void *hMsgCertStore)
{
    (void)pvGetArg;
    g_signer_cb_calls++;
    check_guest_heap(pSignerId, "verify_signer CERT_INFO");
    if (pSignerId) {
        if (pSignerId->Issuer.cbData)
            check_in_heap_block(pSignerId, pSignerId->Issuer.pbData, "verify_signer Issuer.pbData");
        if (pSignerId->SerialNumber.cbData)
            check_in_heap_block(pSignerId, pSignerId->SerialNumber.pbData, "verify_signer SerialNumber.pbData");
    }
    return g_pGetSubjCert(hMsgCertStore, dwCertEncodingType, pSignerId);
}

static void test_crypt_message_verify_cb(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    if (!h) return;
    pPFXImportCertStore_t pPfx = (pPFXImportCertStore_t)(void *)GetProcAddress(h, "PFXImportCertStore");
    pCertFindCertificateInStore_t pFind = (pCertFindCertificateInStore_t)(void *)GetProcAddress(h, "CertFindCertificateInStore");
    g_pGetSubjCert = (pCertGetSubjectCertificateFromStore_t)(void *)GetProcAddress(h, "CertGetSubjectCertificateFromStore");
    pCertFreeCertificateContext_t pFreeCert = (pCertFreeCertificateContext_t)(void *)GetProcAddress(h, "CertFreeCertificateContext");
    pCertCloseStore_t pCloseStore = (pCertCloseStore_t)(void *)GetProcAddress(h, "CertCloseStore");
    pCryptSignMessage_t pSign = (pCryptSignMessage_t)(void *)GetProcAddress(h, "CryptSignMessage");
    pCryptVerifyMessageSignature_t pVerify = (pCryptVerifyMessageSignature_t)(void *)GetProcAddress(h, "CryptVerifyMessageSignature");
    CHECK(pPfx && pFind && g_pGetSubjCert && pFreeCert && pCloseStore && pSign && pVerify, "crypt32 msg exports");
    if (!pPfx || !pFind || !g_pGetSubjCert || !pFreeCert || !pCloseStore || !pSign || !pVerify) return;

    T_CRYPTOAPI_BLOB pfx = { sizeof(fx_leaf_pfx), (BYTE *)fx_leaf_pfx };
    void *store = pPfx(&pfx, L"titania", 0);
    CHECK(store != NULL, "PFXImportCertStore");
    if (!store) return;
    const T_CERT_CONTEXT *leaf = pFind(store, 1 /* X509_ASN_ENCODING */, 0, 0x00150000u /* CERT_FIND_HAS_PRIVATE_KEY */, NULL, NULL);
    CHECK(leaf != NULL, "CertFindCertificateInStore(HAS_PRIVATE_KEY)");
    if (!leaf) { pCloseStore(store, 0); return; }

    T_CRYPT_SIGN_MESSAGE_PARA sp;
    memset(&sp, 0, sizeof(sp));
    sp.cbSize = sizeof(sp);
    sp.dwMsgEncodingType = 0x00010001u; /* X509 | PKCS7 */
    sp.pSigningCert = leaf;
    sp.HashAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1"; /* SHA256 */
    sp.cMsgCert = 1;
    sp.rgpMsgCert = &leaf;
    const BYTE *items[1] = { (const BYTE *)"hello" };
    DWORD sizes[1] = { 5 };
    BYTE msg[8192];
    DWORD ml = sizeof(msg);
    BOOL ok = pSign(&sp, FALSE, 1, items, sizes, msg, &ml);
    CHECK(ok && ml > 5, "CryptSignMessage ok=%d ml=%lu", ok, (unsigned long)ml);
    if (ok) {
        T_CRYPT_VERIFY_MESSAGE_PARA vp;
        memset(&vp, 0, sizeof(vp));
        vp.cbSize = sizeof(vp);
        vp.dwMsgAndCertEncodingType = 0x00010001u;
        vp.pfnGetSignerCertificate = my_get_signer_cb;
        BYTE out[64];
        DWORD ol = sizeof(out);
        g_signer_cb_calls = 0;
        BOOL vok = pVerify(&vp, 0, msg, ml, out, &ol, NULL);
        CHECK(vok && ol == 5 && memcmp(out, "hello", 5) == 0 && g_signer_cb_calls == 1,
              "CryptVerifyMessageSignature vok=%d ol=%lu cb=%d", vok, (unsigned long)ol, g_signer_cb_calls);
    }
    pFreeCert(leaf);
    pCloseStore(store, 0);
}

/* =========================================================================
 * 3. src/cryptxml.cpp: DigestReference, Encode, EnumAlgorithmInfo, Find/Get/Transforms
 * ========================================================================= */
typedef void *T_HCRYPTXML;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } T_CXML_BLOB;
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; T_CXML_BLOB Encoded; } T_CXML_ALG;
typedef HRESULT (WINAPI *T_CXML_READ)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *T_CXML_CLOSE)(void *);
typedef HRESULT (WINAPI *T_CXML_WRITE)(void *, const BYTE *, ULONG);
typedef struct { void *pvCallbackState; ULONG cbBufferSize; T_CXML_READ pfnRead; T_CXML_CLOSE pfnClose; } T_CXML_DP;
typedef struct {
    DWORD cbSize;
    const WCHAR *wszAlgorithmURI;
    const WCHAR *wszName;
    DWORD dwGroupId;
    const WCHAR *wszCNGAlgid;
    const WCHAR *wszCNGExtraAlgid;
    DWORD dwSignFlags;
    DWORD dwVerifyFlags;
    void *pvPaddingInfo;
    void *pvExtraInfo;
} T_CXML_ALG_INFO;
typedef struct {
    ULONG cbSize;
    const WCHAR *wszAlgorithmUri;
    ULONG cbBufferSize;
    DWORD dwFlags;
    void *pfnCreateTransform;
} T_CXML_XFORM_INFO;
typedef struct {
    ULONG cbSize;
    ULONG cTransformInfo;
    T_CXML_XFORM_INFO **rgpTransformInfo;
} T_CXML_XFORM_CHAIN;
typedef BOOL (WINAPI *T_CXML_ENUM_ALG)(const T_CXML_ALG_INFO *, void *);

typedef HRESULT (WINAPI *pCryptXmlOpenToEncode_t)(const void *, DWORD, const WCHAR *, const void *, ULONG, const T_CXML_BLOB *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlOpenToDecode_t)(const void *, DWORD, const void *, ULONG, const T_CXML_BLOB *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlCreateReference_t)(T_HCRYPTXML, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const T_CXML_ALG *, ULONG, const T_CXML_ALG *, T_HCRYPTXML *);
typedef HRESULT (WINAPI *pCryptXmlDigestReference_t)(T_HCRYPTXML, DWORD, const T_CXML_DP *);
typedef HRESULT (WINAPI *pCryptXmlEncode_t)(T_HCRYPTXML, DWORD, const void *, ULONG, void *, T_CXML_WRITE);
typedef HRESULT (WINAPI *pCryptXmlClose_t)(T_HCRYPTXML);
typedef HRESULT (WINAPI *pCryptXmlEnumAlgorithmInfo_t)(DWORD, DWORD, void *, T_CXML_ENUM_ALG);
typedef const T_CXML_ALG_INFO *(WINAPI *pCryptXmlFindAlgorithmInfo_t)(DWORD, const void *, DWORD, DWORD);
typedef HRESULT (WINAPI *pCryptXmlGetAlgorithmInfo_t)(const T_CXML_ALG *, DWORD, T_CXML_ALG_INFO **);
typedef HRESULT (WINAPI *pCryptXmlGetTransforms_t)(const T_CXML_XFORM_CHAIN **);

static HRESULT WINAPI xml_read_cb(void *st, BYTE *buf, ULONG cb, ULONG *pcbRead)
{
    int *calls = (int *)st;
    check_guest_heap(buf, "CryptXmlDigestReference buf");
    check_in_heap_block(buf, pcbRead, "CryptXmlDigestReference pcbRead");
    if ((*calls)++ == 0 && cb >= 5) {
        memcpy(buf, "hello", 5);
        *pcbRead = 5;
        return S_OK;
    }
    *pcbRead = 0;
    return S_FALSE;
}

static HRESULT WINAPI xml_write_cb(void *st, const BYTE *buf, ULONG cb)
{
    int *calls = (int *)st;
    (*calls)++;
    check_guest_heap(buf, "CryptXmlEncode out_buf");
    CHECK(cb > 0, "CryptXmlEncode cb=%lu", (unsigned long)cb);
    return S_OK;
}

static BOOL WINAPI xml_enum_alg_cb(const T_CXML_ALG_INFO *info, void *arg)
{
    int *cnt = (int *)arg;
    (*cnt)++;
    check_guest_vm(info, "CryptXmlEnumAlgorithmInfo info");
    if (info) {
        check_guest_vm(info->wszAlgorithmURI, "CryptXmlEnumAlgorithmInfo wszAlgorithmURI");
        check_guest_vm(info->wszName, "CryptXmlEnumAlgorithmInfo wszName");
        if (info->wszCNGAlgid)
            check_guest_vm(info->wszCNGAlgid, "CryptXmlEnumAlgorithmInfo wszCNGAlgid");
        if (info->wszCNGExtraAlgid)
            check_guest_vm(info->wszCNGExtraAlgid, "CryptXmlEnumAlgorithmInfo wszCNGExtraAlgid");
    }
    return *cnt < 4;
}

static void test_cryptxml(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL, "LoadLibraryA(cryptxml.dll)");
    if (!m) return;
    pCryptXmlOpenToEncode_t pOpen = (pCryptXmlOpenToEncode_t)(void *)GetProcAddress(m, "CryptXmlOpenToEncode");
    pCryptXmlOpenToDecode_t pOpenD = (pCryptXmlOpenToDecode_t)(void *)GetProcAddress(m, "CryptXmlOpenToDecode");
    pCryptXmlCreateReference_t pCreate = (pCryptXmlCreateReference_t)(void *)GetProcAddress(m, "CryptXmlCreateReference");
    pCryptXmlDigestReference_t pDigest = (pCryptXmlDigestReference_t)(void *)GetProcAddress(m, "CryptXmlDigestReference");
    pCryptXmlEncode_t pEncode = (pCryptXmlEncode_t)(void *)GetProcAddress(m, "CryptXmlEncode");
    pCryptXmlClose_t pClose = (pCryptXmlClose_t)(void *)GetProcAddress(m, "CryptXmlClose");
    pCryptXmlEnumAlgorithmInfo_t pEnumAlg = (pCryptXmlEnumAlgorithmInfo_t)(void *)GetProcAddress(m, "CryptXmlEnumAlgorithmInfo");
    pCryptXmlFindAlgorithmInfo_t pFindAlg = (pCryptXmlFindAlgorithmInfo_t)(void *)GetProcAddress(m, "CryptXmlFindAlgorithmInfo");
    pCryptXmlGetAlgorithmInfo_t pGetAlg = (pCryptXmlGetAlgorithmInfo_t)(void *)GetProcAddress(m, "CryptXmlGetAlgorithmInfo");
    pCryptXmlGetTransforms_t pGetXform = (pCryptXmlGetTransforms_t)(void *)GetProcAddress(m, "CryptXmlGetTransforms");
    CHECK(pOpen && pOpenD && pCreate && pDigest && pEncode && pClose && pEnumAlg && pFindAlg && pGetAlg && pGetXform, "cryptxml exports");
    if (!pOpen || !pOpenD || !pCreate || !pDigest || !pEncode || !pClose || !pEnumAlg || !pFindAlg || !pGetAlg || !pGetXform) return;

    T_HCRYPTXML hsig = NULL, href = NULL;
    HRESULT hr = pOpen(NULL, 0, L"sig1", NULL, 0, NULL, &hsig);
    CHECK(hr == S_OK && hsig != NULL, "CryptXmlOpenToEncode hr=0x%08lx", (unsigned long)hr);
    if (hsig) {
        T_CXML_ALG alg;
        memset(&alg, 0, sizeof(alg));
        alg.cbSize = sizeof(alg);
        alg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
        hr = pCreate(hsig, 0, L"ref1", L"urn:h16rodsec", NULL, &alg, 0, NULL, &href);
        CHECK(hr == S_OK && href != NULL, "CryptXmlCreateReference hr=0x%08lx", (unsigned long)hr);
        if (href) {
            int rcalls = 0;
            T_CXML_DP dp = { &rcalls, 4096, xml_read_cb, NULL };
            hr = pDigest(href, 0, &dp);
            CHECK(hr == S_OK && rcalls >= 1, "CryptXmlDigestReference hr=0x%08lx rcalls=%d", (unsigned long)hr, rcalls);
        }
        pClose(hsig);
    }

    const char *sample_xml = "<root>hello</root>";
    T_CXML_BLOB xb = { 0, (ULONG)strlen(sample_xml), (BYTE *)sample_xml };
    T_HCRYPTXML hdoc = NULL;
    hr = pOpenD(NULL, 0, NULL, 0, &xb, &hdoc);
    CHECK(hr == S_OK && hdoc != NULL, "CryptXmlOpenToDecode hr=0x%08lx", (unsigned long)hr);
    if (hdoc) {
        int wcalls = 0;
        hr = pEncode(hdoc, 0, NULL, 0, &wcalls, xml_write_cb);
        CHECK(hr == S_OK && wcalls == 1, "CryptXmlEncode hr=0x%08lx wcalls=%d", (unsigned long)hr, wcalls);
        pClose(hdoc);
    }

    int acnt = 0;
    hr = pEnumAlg(0, 0, &acnt, xml_enum_alg_cb);
    CHECK(hr == S_OK && acnt == 4, "CryptXmlEnumAlgorithmInfo hr=0x%08lx acnt=%d", (unsigned long)hr, acnt);

    const T_CXML_ALG_INFO *found = pFindAlg(1 /* URI */, L"http://www.w3.org/2001/04/xmlenc#sha256", 0, 0);
    CHECK(found != NULL, "CryptXmlFindAlgorithmInfo");
    if (found) {
        check_guest_vm(found, "CryptXmlFindAlgorithmInfo ptr");
        check_guest_vm(found->wszAlgorithmURI, "CryptXmlFindAlgorithmInfo URI");
    }

    T_CXML_ALG qalg;
    memset(&qalg, 0, sizeof(qalg));
    qalg.cbSize = sizeof(qalg);
    qalg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
    T_CXML_ALG_INFO *ginfo = NULL;
    hr = pGetAlg(&qalg, 0, &ginfo);
    CHECK(hr == S_OK && ginfo != NULL, "CryptXmlGetAlgorithmInfo hr=0x%08lx", (unsigned long)hr);
    if (ginfo) {
        check_guest_vm(ginfo, "CryptXmlGetAlgorithmInfo struct");
        check_guest_vm(ginfo->wszAlgorithmURI, "CryptXmlGetAlgorithmInfo URI");
        LocalFree(ginfo);
    }

    const T_CXML_XFORM_CHAIN *xc = NULL;
    hr = pGetXform(&xc);
    CHECK(hr == S_OK && xc != NULL && xc->cTransformInfo > 0, "CryptXmlGetTransforms hr=0x%08lx", (unsigned long)hr);
    if (xc) {
        check_guest_vm(xc, "CryptXmlGetTransforms config");
        check_guest_vm(xc->rgpTransformInfo, "CryptXmlGetTransforms rgpTransformInfo");
        if (xc->rgpTransformInfo && xc->cTransformInfo > 0) {
            check_guest_vm(xc->rgpTransformInfo[0], "CryptXmlGetTransforms info[0]");
            check_guest_vm(xc->rgpTransformInfo[0]->wszAlgorithmUri, "CryptXmlGetTransforms info[0] URI");
        }
    }
}

/* =========================================================================
 * 4. src/wintrust_cat.cpp: CryptCATCDFOpen PFN_CDF_PARSE_ERROR_CALLBACK
 * ========================================================================= */
typedef void (WINAPI *T_PFN_CDF_ERR)(DWORD, DWORD, WCHAR *);
typedef void *(WINAPI *pCryptCATCDFOpen_t)(WCHAR *, T_PFN_CDF_ERR);
typedef BOOL (WINAPI *pCryptCATCDFClose_t)(void *);

static int g_cdf_err_calls = 0;
static void WINAPI cdf_err_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code;
    g_cdf_err_calls++;
    check_guest_heap(line, "CryptCATCDFOpen PFN_CDF_PARSE_ERROR_CALLBACK wbuf");
}

static void test_wintrust_cat_cdf(void)
{
    HMODULE h = LoadLibraryA("wintrust.dll");
    CHECK(h != NULL, "LoadLibraryA(wintrust.dll)");
    if (!h) return;
    pCryptCATCDFOpen_t pOpen = (pCryptCATCDFOpen_t)(void *)GetProcAddress(h, "CryptCATCDFOpen");
    pCryptCATCDFClose_t pClose = (pCryptCATCDFClose_t)(void *)GetProcAddress(h, "CryptCATCDFClose");
    CHECK(pOpen && pClose, "wintrust CDF exports");
    if (!pOpen || !pClose) return;

    WCHAR tmpdir[MAX_PATH], cdfpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h16", 0, cdfpath);
    HANDLE hf = CreateFileW(cdfpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW cdf");
    if (hf != INVALID_HANDLE_VALUE) {
        const char *bad_cdf = "[CatalogHeader]\r\nBadLineWithoutEquals\r\n";
        DWORD nw = 0;
        WriteFile(hf, bad_cdf, (DWORD)strlen(bad_cdf), &nw, NULL);
        CloseHandle(hf);
    }
    g_cdf_err_calls = 0;
    void *cdf = pOpen(cdfpath, cdf_err_cb);
    if (cdf) pClose(cdf);
    DeleteFileW(cdfpath);
    CHECK(g_cdf_err_calls >= 1, "CryptCATCDFOpen error callback calls=%d", g_cdf_err_calls);
}

/* =========================================================================
 * 5 & 6. src/advapi32_ext.cpp (W) & src/advapi32_sec_audit_ext.cpp (A)
 * ========================================================================= */
typedef void (WINAPI *T_FN_PROG_W)(WCHAR *, DWORD, int *, void *, BOOL);
typedef void (WINAPI *T_FN_PROG_A)(char *, DWORD, int *, void *, BOOL);
typedef DWORD (WINAPI *pTreeSetW_t)(WCHAR *, int, DWORD, void *, void *, void *, void *, DWORD, T_FN_PROG_W, int, void *);
typedef DWORD (WINAPI *pTreeSetA_t)(char *, int, DWORD, void *, void *, void *, void *, DWORD, T_FN_PROG_A, int, void *);

static void WINAPI tree_prog_w(WCHAR *obj_name, DWORD status, int *invoke_setting, void *args, BOOL sec_set)
{
    (void)status; (void)sec_set;
    int *cnt = (int *)args;
    (*cnt)++;
    check_guest_heap(obj_name, "TreeSetNamedSecurityInfoW obj_name");
    check_in_heap_block(obj_name, invoke_setting, "TreeSetNamedSecurityInfoW invoke_setting");
}

static void WINAPI tree_prog_a(char *obj_name, DWORD status, int *invoke_setting, void *args, BOOL sec_set)
{
    (void)status; (void)sec_set;
    int *cnt = (int *)args;
    (*cnt)++;
    check_guest_heap(obj_name, "TreeSetNamedSecurityInfoA obj_name");
    check_guest_vm(invoke_setting, "TreeSetNamedSecurityInfoA invoke_setting");
}

static void test_advapi32_tree_sec(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibraryA(advapi32.dll)");
    if (!h) return;
    pTreeSetW_t pSetW = (pTreeSetW_t)(void *)GetProcAddress(h, "TreeSetNamedSecurityInfoW");
    pTreeSetA_t pSetA = (pTreeSetA_t)(void *)GetProcAddress(h, "TreeSetNamedSecurityInfoA");
    CHECK(pSetW && pSetA, "TreeSetNamedSecurityInfoW/A exports");
    if (!pSetW || !pSetA) return;

    /* 5. W version */
    WCHAR tmpw[MAX_PATH], dirw[MAX_PATH], filew[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpw);
    swprintf(dirw, MAX_PATH, L"%sh16_tree_w_%lu", tmpw, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dirw, NULL);
    swprintf(filew, MAX_PATH, L"%s\\child.txt", dirw);
    HANDLE hf = CreateFileW(filew, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    int wcnt = 0;
    DWORD err = pSetW(dirw, 1 /* SE_FILE_OBJECT */, 4 /* DACL_SECURITY_INFORMATION */,
                      NULL, NULL, NULL, NULL, 1 /* TREE_SEC_INFO_SET */,
                      tree_prog_w, 2 /* ProgressInvokeEveryObject */, &wcnt);
    CHECK(err == ERROR_SUCCESS && wcnt >= 2, "TreeSetNamedSecurityInfoW err=%lu cnt=%d", (unsigned long)err, wcnt);
    DeleteFileW(filew);
    RemoveDirectoryW(dirw);

    /* 6. A version: short path AND >520-char path (hits heap_buf branch in tree_ansi_progress_thunk) */
    char tmpa[MAX_PATH], basea[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpa);
    snprintf(basea, sizeof(basea), "%sh16_tree_a_%lu", tmpa, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(basea, NULL);

    int acnt_short = 0;
    err = pSetA(basea, 1, 4, NULL, NULL, NULL, NULL, 1, tree_prog_a, 2, &acnt_short);
    CHECK(err == ERROR_SUCCESS && acnt_short >= 1, "TreeSetNamedSecurityInfoA short err=%lu cnt=%d", (unsigned long)err, acnt_short);

    /* Create nested directories so full path > 530 chars (triggers need >= 512 in tree_ansi_progress_thunk) */
    char seg[112];
    memset(seg, 'a', 110);
    seg[110] = 0;
    char levels[6][1024];
    snprintf(levels[0], sizeof(levels[0]), "%s", basea);
    int depth = 0;
    for (int i = 1; i <= 5; i++) {
        snprintf(levels[i], sizeof(levels[i]), "%s\\%s%d", levels[i - 1], seg, i);
        if (!CreateDirectoryA(levels[i], NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
        depth = i;
    }
    CHECK(depth == 5 && strlen(levels[5]) >= 530, "created deep dir depth=%d len=%lu",
          depth, (unsigned long)strlen(levels[depth]));
    if (depth > 0) {
        int acnt_long = 0;
        err = pSetA(levels[depth], 1, 4, NULL, NULL, NULL, NULL, 1, tree_prog_a, 2, &acnt_long);
        CHECK(err == ERROR_SUCCESS && acnt_long >= 1,
              "TreeSetNamedSecurityInfoA long(%lu) err=%lu cnt=%d",
              (unsigned long)strlen(levels[depth]), (unsigned long)err, acnt_long);
    }
    for (int i = depth; i >= 0; i--) RemoveDirectoryA(levels[i]);
}

/* =========================================================================
 * 7. src/setupapi_inf.cpp: RegisterDlls, DriverStoreEnumDriverPackageW/A, StringTableEnum
 * ========================================================================= */
typedef void *(WINAPI *pStInit_t)(void);
typedef void (WINAPI *pStDestroy_t)(void *);
typedef DWORD (WINAPI *pStAdd_t)(void *, const WCHAR *, DWORD);
typedef BOOL (WINAPI *T_ST_ENUM_CB)(void *, DWORD, const WCHAR *, void *, DWORD, LPARAM);
typedef BOOL (WINAPI *pStEnum_t)(void *, void *, DWORD, T_ST_ENUM_CB, LPARAM);
typedef LONG (WINAPI *pDrvEnumW_t)(BOOL (WINAPI *)(const WCHAR *, void *), void *);
typedef LONG (WINAPI *pDrvEnumA_t)(BOOL (WINAPI *)(const char *, void *), void *);
typedef HANDLE (WINAPI *pSetupOpenInfW_t)(const WCHAR *, const WCHAR *, DWORD, UINT *);
typedef void (WINAPI *pSetupCloseInf_t)(HANDLE);
typedef UINT (WINAPI *T_FILE_CB)(void *, UINT, UINT_PTR, UINT_PTR);
typedef BOOL (WINAPI *pSetupInstallW_t)(HWND, HANDLE, const WCHAR *, UINT, HKEY, const WCHAR *, UINT, T_FILE_CB, void *, void *, void *);
typedef BOOL (WINAPI *pSetupInstallA_t)(HWND, HANDLE, const char *, UINT, HKEY, const char *, UINT, T_FILE_CB, void *, void *, void *);

typedef struct { DWORD cbSize; const WCHAR *FileName; DWORD Win32Error; DWORD FailureCode; } T_SP_REG_W;
typedef struct { DWORD cbSize; const char *FileName; DWORD Win32Error; DWORD FailureCode; } T_SP_REG_A;
typedef struct { const char *Target; const char *Source; UINT Win32Error; DWORD Flags; } T_FILEPATHS_A;
typedef struct { const char *Reserved; const char *Tagfile; const char *Description; const char *SourcePath; const char *SourceFile; DWORD Flags; } T_SOURCE_MEDIA_A;
typedef void *(WINAPI *pSetupOpenFileQueue_t)(void);
typedef BOOL (WINAPI *pSetupCloseFileQueue_t)(void *);
typedef BOOL (WINAPI *pSetupQueueCopyA_t)(void *, const char *, const char *, const char *, const char *, const char *, const char *, const char *, DWORD);
typedef BOOL (WINAPI *pSetupScanFileQueueA_t)(void *, DWORD, HWND, T_FILE_CB, void *, DWORD *);
typedef BOOL (WINAPI *pSetupCommitFileQueueA_t)(HWND, void *, T_FILE_CB, void *);

struct wtoa_q_ctx { int scan; int scan_ex; int needmedia; int startcopy; int endcopy; int copyerr; };

static UINT WINAPI wtoa_queue_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    struct wtoa_q_ctx *c = (struct wtoa_q_ctx *)ctx;
    if (n == 0x0f /* SPFILENOTIFY_QUEUESCAN */) {
        c->scan++;
        check_guest_heap((const char *)p1, "wtoa_cb SPFILENOTIFY_QUEUESCAN path");
        return 0; /* NO_ERROR */
    }
    if (n == 0x18 /* SPFILENOTIFY_QUEUESCAN_EX */) {
        c->scan_ex++;
        const T_FILEPATHS_A *fp = (const T_FILEPATHS_A *)p1;
        check_guest_heap(fp, "wtoa_cb SPFILENOTIFY_QUEUESCAN_EX FILEPATHS_A");
        if (fp) {
            if (fp->Target) check_in_heap_block(fp, fp->Target, "wtoa_cb QUEUESCAN_EX Target");
            if (fp->Source) check_in_heap_block(fp, fp->Source, "wtoa_cb QUEUESCAN_EX Source");
        }
        return 0;
    }
    if (n == 0x0e /* SPFILENOTIFY_NEEDMEDIA */) {
        c->needmedia++;
        const T_SOURCE_MEDIA_A *sm = (const T_SOURCE_MEDIA_A *)p1;
        check_guest_heap(sm, "wtoa_cb SPFILENOTIFY_NEEDMEDIA SOURCE_MEDIA_A");
        if (sm) {
            if (sm->SourcePath) check_in_heap_block(sm, sm->SourcePath, "wtoa_cb NEEDMEDIA SourcePath");
            if (sm->SourceFile) check_in_heap_block(sm, sm->SourceFile, "wtoa_cb NEEDMEDIA SourceFile");
            if (sm->Tagfile) check_in_heap_block(sm, sm->Tagfile, "wtoa_cb NEEDMEDIA Tagfile");
            if (sm->Description) check_in_heap_block(sm, sm->Description, "wtoa_cb NEEDMEDIA Description");
        }
        if (p2) check_in_heap_block(sm, (const void *)p2, "wtoa_cb NEEDMEDIA newpath");
        return 1; /* FILEOP_DOIT */
    }
    if (n == 0x0b /* SPFILENOTIFY_STARTCOPY */ || n == 0x0c /* SPFILENOTIFY_ENDCOPY */) {
        if (n == 0x0b) c->startcopy++; else c->endcopy++;
        const T_FILEPATHS_A *fp = (const T_FILEPATHS_A *)p1;
        check_guest_heap(fp, "wtoa_cb START/ENDCOPY FILEPATHS_A");
        if (fp) {
            if (fp->Target) check_in_heap_block(fp, fp->Target, "wtoa_cb COPY Target");
            if (fp->Source) check_in_heap_block(fp, fp->Source, "wtoa_cb COPY Source");
        }
        return 1;
    }
    if (n == 0x0d /* SPFILENOTIFY_COPYERROR */) {
        c->copyerr++;
        const T_FILEPATHS_A *fp = (const T_FILEPATHS_A *)p1;
        check_guest_heap(fp, "wtoa_cb COPYERROR FILEPATHS_A");
        if (fp && p2) check_in_heap_block(fp, (const void *)p2, "wtoa_cb COPYERROR newpath");
        return 2; /* FILEOP_SKIP */
    }
    return 1;
}

static BOOL WINAPI st_enum_cb(void *h, DWORD id, const WCHAR *str, void *extra, DWORD extra_sz, LPARAM lp)
{
    (void)h; (void)id; (void)extra; (void)extra_sz;
    int *cnt = (int *)(intptr_t)lp;
    (*cnt)++;
    check_guest_heap(str, "StringTableEnum str");
    if (str) CHECK(wcscmp(str, L"h16_st_entry") == 0, "StringTableEnum unexpected str");
    return TRUE;
}

static BOOL WINAPI drv_enum_w_cb(const WCHAR *path, void *ctx)
{
    int *cnt = (int *)ctx;
    (*cnt)++;
    check_guest_heap(path, "DriverStoreEnumDriverPackageW path");
    return TRUE;
}

static BOOL WINAPI drv_enum_a_cb(const char *path, void *ctx)
{
    int *cnt = (int *)ctx;
    (*cnt)++;
    check_guest_heap(path, "DriverStoreEnumDriverPackageA path");
    return TRUE;
}

static UINT WINAPI reg_notify_w_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    int *cnt = (int *)ctx;
    if (n == 0x19 /* SPFILENOTIFY_STARTREGISTRATION */ || n == 0x20 /* SPFILENOTIFY_ENDREGISTRATION */) {
        (*cnt)++;
        const T_SP_REG_W *st = (const T_SP_REG_W *)p1;
        check_guest_heap(st, "RegisterDlls W SP_REGISTER_CONTROL_STATUSW");
        if (st) check_in_heap_block(st, st->FileName, "RegisterDlls W st->FileName");
    }
    return 1; /* FILEOP_DOIT */
}

static UINT WINAPI reg_notify_a_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    int *cnt = (int *)ctx;
    if (n == 0x19 || n == 0x20) {
        (*cnt)++;
        const T_SP_REG_A *st = (const T_SP_REG_A *)p1;
        check_guest_heap(st, "RegisterDlls A SP_REGISTER_CONTROL_STATUSA");
        if (st) check_in_heap_block(st, st->FileName, "RegisterDlls A st->FileName");
    }
    return 1;
}

static void test_setupapi_inf(void)
{
    HMODULE h = LoadLibraryA("setupapi.dll");
    CHECK(h != NULL, "LoadLibraryA(setupapi.dll)");
    if (!h) return;

    /* 7a. StringTableEnum */
    pStInit_t pStInit = (pStInit_t)(void *)GetProcAddress(h, "StringTableInitialize");
    pStDestroy_t pStDestroy = (pStDestroy_t)(void *)GetProcAddress(h, "StringTableDestroy");
    pStAdd_t pStAdd = (pStAdd_t)(void *)GetProcAddress(h, "StringTableAddString");
    pStEnum_t pStEnum = (pStEnum_t)(void *)GetProcAddress(h, "StringTableEnum");
    CHECK(pStInit && pStDestroy && pStAdd && pStEnum, "StringTable exports");
    if (pStInit && pStDestroy && pStAdd && pStEnum) {
        void *st = pStInit();
        CHECK(st != NULL, "StringTableInitialize");
        if (st) {
            DWORD id = pStAdd(st, L"h16_st_entry", 0);
            CHECK(id != (DWORD)-1, "StringTableAddString");
            int cnt = 0;
            BOOL ok = pStEnum(st, NULL, 0, st_enum_cb, (LPARAM)(intptr_t)&cnt);
            CHECK(ok && cnt == 1, "StringTableEnum ok=%d cnt=%d", ok, cnt);
            pStDestroy(st);
        }
    }

    /* 7b. DriverStoreEnumDriverPackageW & A */
    pDrvEnumW_t pDrvW = (pDrvEnumW_t)(void *)GetProcAddress(h, "DriverStoreEnumDriverPackageW");
    pDrvEnumA_t pDrvA = (pDrvEnumA_t)(void *)GetProcAddress(h, "DriverStoreEnumDriverPackageA");
    CHECK(pDrvW && pDrvA, "DriverStoreEnumDriverPackageW/A exports");
    if (pDrvW && pDrvA) {
        WCHAR sysdir[MAX_PATH], repo[MAX_PATH], pkgdir[MAX_PATH], inffile[MAX_PATH];
        GetSystemDirectoryW(sysdir, MAX_PATH);
        swprintf(repo, MAX_PATH, L"%s\\DriverStore", sysdir);
        CreateDirectoryW(repo, NULL);
        swprintf(repo, MAX_PATH, L"%s\\DriverStore\\FileRepository", sysdir);
        CreateDirectoryW(repo, NULL);
        swprintf(pkgdir, MAX_PATH, L"%s\\h16_rodsec_%lu", repo, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(pkgdir, NULL);
        swprintf(inffile, MAX_PATH, L"%s\\h16_test.inf", pkgdir);
        HANDLE hf = CreateFileW(inffile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *s = "[Version]\r\nSignature=\"$Windows NT$\"\r\n";
            DWORD nw = 0;
            WriteFile(hf, s, (DWORD)strlen(s), &nw, NULL);
            CloseHandle(hf);
        }
        int wcnt = 0, acnt = 0;
        CHECK(pDrvW(drv_enum_w_cb, &wcnt) == 0 && wcnt >= 1, "DriverStoreEnumDriverPackageW wcnt=%d", wcnt);
        CHECK(pDrvA(drv_enum_a_cb, &acnt) == 0 && acnt >= 1, "DriverStoreEnumDriverPackageA acnt=%d", acnt);
        DeleteFileW(inffile);
        RemoveDirectoryW(pkgdir);
    }

    /* 7c. RegisterDlls (DllInstall + START/ENDREGISTRATION W & A) */
    pSetupOpenInfW_t pOpenInf = (pSetupOpenInfW_t)(void *)GetProcAddress(h, "SetupOpenInfFileW");
    pSetupCloseInf_t pCloseInf = (pSetupCloseInf_t)(void *)GetProcAddress(h, "SetupCloseInfFile");
    pSetupInstallW_t pInstW = (pSetupInstallW_t)(void *)GetProcAddress(h, "SetupInstallFromInfSectionW");
    pSetupInstallA_t pInstA = (pSetupInstallA_t)(void *)GetProcAddress(h, "SetupInstallFromInfSectionA");
    CHECK(pOpenInf && pCloseInf && pInstW && pInstA, "SetupAPI INF exports");
    if (pOpenInf && pCloseInf && pInstW && pInstA) {
        char exepath[MAX_PATH];
        DWORD elen = GetModuleFileNameA(NULL, exepath, MAX_PATH);
        CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameA");
        char *slash = strrchr(exepath, '\\');
        if (slash) {
            *slash = 0;
            const char *exename = slash + 1;
            WCHAR tmpw[MAX_PATH], infw[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpw);
            GetTempFileNameW(tmpw, L"inf", 0, infw);
            char infbody[1024];
            snprintf(infbody, sizeof(infbody),
                     "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
                     "[H16Inst]\r\nRegisterDlls=H16Dlls\r\n"
                     "[H16Dlls]\r\n-1,\"%s\",\"%s\",2,,\"h16_setupapi_arg\"\r\n",
                     exepath, exename);
            HANDLE hf = CreateFileW(infw, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD nw = 0;
                WriteFile(hf, infbody, (DWORD)strlen(infbody), &nw, NULL);
                CloseHandle(hf);
            }
            HANDLE hinf = pOpenInf(infw, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
            CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW");
            if (hinf != INVALID_HANDLE_VALUE) {
                int rcnt_w = 0;
                g_dllinstall_calls = 0;
                g_dllinstall_tag = "SetupAPI RegisterDlls DllInstall args";
                BOOL ok = pInstW(NULL, hinf, L"H16Inst", 0x00080040u /* SPINST_REGSVR | SPINST_REGISTERCALLBACKAWARE */,
                                 NULL, NULL, 0, reg_notify_w_cb, &rcnt_w, NULL, NULL);
                CHECK(ok && rcnt_w == 2 && g_dllinstall_calls == 1 &&
                      g_dllinstall_last_install == TRUE &&
                      wcscmp(g_dllinstall_last_arg, L"h16_setupapi_arg") == 0,
                      "SetupInstallFromInfSectionW ok=%d rcnt=%d calls=%d arg=%ls",
                      ok, rcnt_w, g_dllinstall_calls, g_dllinstall_last_arg);

                int rcnt_a = 0;
                g_dllinstall_calls = 0;
                ok = pInstA(NULL, hinf, "H16Inst", 0x00080040u,
                            NULL, NULL, 0, reg_notify_a_cb, &rcnt_a, NULL, NULL);
                CHECK(ok && rcnt_a == 2 && g_dllinstall_calls == 1,
                      "SetupInstallFromInfSectionA ok=%d rcnt=%d calls=%d",
                      ok, rcnt_a, g_dllinstall_calls);
                pCloseInf(hinf);
            }
            DeleteFileW(infw);
        }
    }

    /* 7d. R1 sibling: wtoa_cb SPFILENOTIFY_QUEUESCAN / QUEUESCAN_EX / NEEDMEDIA / STARTCOPY / ENDCOPY / COPYERROR */
    pSetupOpenFileQueue_t pOpenQ = (pSetupOpenFileQueue_t)(void *)GetProcAddress(h, "SetupOpenFileQueue");
    pSetupCloseFileQueue_t pCloseQ = (pSetupCloseFileQueue_t)(void *)GetProcAddress(h, "SetupCloseFileQueue");
    pSetupQueueCopyA_t pQCopyA = (pSetupQueueCopyA_t)(void *)GetProcAddress(h, "SetupQueueCopyA");
    pSetupScanFileQueueA_t pScanQA = (pSetupScanFileQueueA_t)(void *)GetProcAddress(h, "SetupScanFileQueueA");
    pSetupCommitFileQueueA_t pCommitQA = (pSetupCommitFileQueueA_t)(void *)GetProcAddress(h, "SetupCommitFileQueueA");
    CHECK(pOpenQ && pCloseQ && pQCopyA && pScanQA && pCommitQA, "SetupAPI queue A exports");
    if (pOpenQ && pCloseQ && pQCopyA && pScanQA && pCommitQA) {
        char tmpa[MAX_PATH], srcdir[MAX_PATH], dstdir[MAX_PATH], srcf[MAX_PATH], dstf[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpa);
        snprintf(srcdir, sizeof(srcdir), "%sh16_qsrc_%lu", tmpa, (unsigned long)GetCurrentProcessId());
        snprintf(dstdir, sizeof(dstdir), "%sh16_qdst_%lu", tmpa, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(srcdir, NULL);
        CreateDirectoryA(dstdir, NULL);
        snprintf(srcf, sizeof(srcf), "%s\\h16_payload_src_file.txt", srcdir);
        snprintf(dstf, sizeof(dstf), "%s\\h16_payload_dst_file.txt", dstdir);
        HANDLE hf = CreateFileA(srcf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hf, "abc", 3, &nw, NULL);
            CloseHandle(hf);
        }
        void *q = pOpenQ();
        CHECK(q != INVALID_HANDLE_VALUE && q != NULL, "SetupOpenFileQueue");
        if (q && q != INVALID_HANDLE_VALUE) {
            BOOL qok = pQCopyA(q, srcdir, NULL, "h16_payload_src_file.txt", "H16DiskDesc", "h16.tag",
                               dstdir, "h16_payload_dst_file.txt", 0);
            BOOL qok2 = pQCopyA(q, srcdir, NULL, "h16_missing_source_file.txt", "H16DiskDesc", "h16.tag",
                                dstdir, "h16_missing_dst_file.txt", 0);
            CHECK(qok && qok2, "SetupQueueCopyA qok=%d qok2=%d", qok, qok2);

            struct wtoa_q_ctx qc;
            memset(&qc, 0, sizeof(qc));
            DWORD scan_res = 0;
            CHECK(pScanQA(q, 0x04 /* SPQ_SCAN_USE_CALLBACK */, NULL, wtoa_queue_cb, &qc, &scan_res),
                  "SetupScanFileQueueA USE_CALLBACK");
            CHECK(pScanQA(q, 0x08 /* SPQ_SCAN_USE_CALLBACKEX */, NULL, wtoa_queue_cb, &qc, &scan_res),
                  "SetupScanFileQueueA USE_CALLBACKEX");
            CHECK(pCommitQA(NULL, q, wtoa_queue_cb, &qc), "SetupCommitFileQueueA");
            CHECK(qc.scan >= 2 && qc.scan_ex >= 2 && qc.startcopy >= 2 && qc.endcopy >= 1 && qc.copyerr >= 1,
                  "wtoa_cb counts scan=%d ex=%d media=%d sc=%d ec=%d ce=%d",
                  qc.scan, qc.scan_ex, qc.needmedia, qc.startcopy, qc.endcopy, qc.copyerr);
            pCloseQ(q);
        }
        DeleteFileA(dstf);
        DeleteFileA(srcf);
        RemoveDirectoryA(dstdir);
        RemoveDirectoryA(srcdir);
    }
}

/* =========================================================================
 * 8. src/advpack.cpp: RegisterOCX -> do_ocx_reg -> DllInstall(param)
 * ========================================================================= */
typedef HRESULT (WINAPI *pRegisterOCX_t)(HWND, HINSTANCE, LPCSTR, INT);

static void test_advpack_register_ocx(void)
{
    HMODULE h = LoadLibraryA("advpack.dll");
    CHECK(h != NULL, "LoadLibraryA(advpack.dll)");
    if (!h) return;
    pRegisterOCX_t pReg = (pRegisterOCX_t)(void *)GetProcAddress(h, "RegisterOCX");
    CHECK(pReg != NULL, "GetProcAddress(RegisterOCX)");
    if (!pReg) return;

    char exepath[MAX_PATH], cmd[512];
    DWORD elen = GetModuleFileNameA(NULL, exepath, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameA");
    snprintf(cmd, sizeof(cmd), "%s,NI,h16_advpack_param", exepath);

    g_dllinstall_calls = 0;
    g_dllinstall_tag = "advpack RegisterOCX DllInstall param";
    HRESULT hr = pReg(NULL, NULL, cmd, 0);
    CHECK(hr == S_OK && g_dllinstall_calls == 1 &&
          g_dllinstall_last_install == TRUE &&
          wcscmp(g_dllinstall_last_arg, L"h16_advpack_param") == 0,
          "RegisterOCX hr=0x%08lx calls=%d arg=%ls",
          (unsigned long)hr, g_dllinstall_calls, g_dllinstall_last_arg);
}

/* =========================================================================
 * 9. src/powrprof.cpp: EnumPwrSchemes
 * ========================================================================= */
typedef BOOLEAN (WINAPI *T_PWR_CB)(UINT, DWORD, LPWSTR, DWORD, LPWSTR, void *, LPARAM);
typedef BOOLEAN (WINAPI *pEnumPwrSchemes_t)(T_PWR_CB, LPARAM);

static BOOLEAN WINAPI pwr_enum_cb(UINT idx, DWORD name_sz, LPWSTR name,
                                  DWORD desc_sz, LPWSTR desc, void *pp, LPARAM lp)
{
    (void)idx; (void)name_sz; (void)desc_sz;
    int *cnt = (int *)(intptr_t)lp;
    (*cnt)++;
    check_guest_heap(pp, "EnumPwrSchemes pp");
    check_in_heap_block(pp, name, "EnumPwrSchemes sName");
    check_in_heap_block(pp, desc, "EnumPwrSchemes sDesc");
    return TRUE;
}

static void test_powrprof_enum_schemes(void)
{
    HMODULE h = LoadLibraryA("powrprof.dll");
    CHECK(h != NULL, "LoadLibraryA(powrprof.dll)");
    if (!h) return;
    pEnumPwrSchemes_t pEnum = (pEnumPwrSchemes_t)(void *)GetProcAddress(h, "EnumPwrSchemes");
    CHECK(pEnum != NULL, "GetProcAddress(EnumPwrSchemes)");
    if (!pEnum) return;
    int cnt = 0;
    BOOLEAN ok = pEnum(pwr_enum_cb, (LPARAM)(intptr_t)&cnt);
    CHECK(ok && cnt >= 3, "EnumPwrSchemes ok=%d cnt=%d", (int)ok, cnt);
}

/* =========================================================================
 * 10. src/nsi.cpp: notify_nsi_callbacks (key_bytes)
 * ========================================================================= */
typedef struct { USHORT Length; ULONG Type; union { GUID Guid; LUID IfLuid; }; } T_NPI_MODULEID;
static const T_NPI_MODULEID MOD_IPV4 = {
    sizeof(T_NPI_MODULEID), 1,
    { { 0xeb004a00, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } }
};
typedef void (WINAPI *T_NSI_CB)(void *, void *, void *, DWORD);
typedef DWORD (WINAPI *pNsiReg_t)(const T_NPI_MODULEID *, DWORD, void *, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *pNsiDereg_t)(const T_NPI_MODULEID *, DWORD, HANDLE);
typedef DWORD (WINAPI *pNsiSetParam_t)(DWORD, DWORD, const T_NPI_MODULEID *, DWORD, const void *, DWORD, ULONG_PTR, const void *, DWORD, DWORD);

static void WINAPI nsi_change_cb(void *ctx, void *key_struct, void *param_struct, DWORD notif_type)
{
    (void)param_struct;
    int *cnt = (int *)ctx;
    (*cnt)++;
    if (notif_type == 1 || notif_type == 2) {
        check_guest_heap(key_struct, "NSI notify_nsi_callbacks key_struct");
        if (key_struct) {
            CHECK(*(const UINT *)key_struct == 1, "NSI key_struct value=%u", *(const UINT *)key_struct);
        }
    }
}

static void test_nsi_notify_cb(void)
{
    HMODULE h = LoadLibraryA("nsi.dll");
    CHECK(h != NULL, "LoadLibraryA(nsi.dll)");
    if (!h) return;
    pNsiReg_t pReg = (pNsiReg_t)(void *)GetProcAddress(h, "NsiRegisterChangeNotification");
    pNsiDereg_t pDereg = (pNsiDereg_t)(void *)GetProcAddress(h, "NsiDeregisterChangeNotification");
    pNsiSetParam_t pSet = (pNsiSetParam_t)(void *)GetProcAddress(h, "NsiSetParameter");
    CHECK(pReg && pDereg && pSet, "nsi exports");
    if (!pReg || !pDereg || !pSet) return;

    HANDLE nh = NULL;
    int cnt = 0;
    DWORD r = pReg(&MOD_IPV4, 2, (void *)nsi_change_cb, &cnt, FALSE, &nh);
    CHECK(r == NO_ERROR && nh != NULL, "NsiRegisterChangeNotification r=%lu", (unsigned long)r);
    if (r == NO_ERROR && nh) {
        UINT cmpt = 1;
        UINT new_ttl = 77;
        /* offset 8 = default_ttl in IP compartment RW struct */
        r = pSet(1 /* Active */, 2 /* CreateOrSet */, &MOD_IPV4, 2, &cmpt, sizeof(cmpt), 0, &new_ttl, sizeof(new_ttl), 8);
        CHECK(r == NO_ERROR && cnt == 1, "NsiSetParameter r=%lu cnt=%d", (unsigned long)r, cnt);
        r = pSet(1 /* Active */, 3 /* Delete */, &MOD_IPV4, 2, &cmpt, sizeof(cmpt), 0, NULL, 0, 0);
        CHECK(r == NO_ERROR && cnt == 2, "NsiSetParameter(Delete) r=%lu cnt=%d", (unsigned long)r, cnt);
        pDereg(&MOD_IPV4, 2, nh);
    }
}

int main(void)
{
    test_crypt32_enum_system_store();
    test_crypt_message_verify_cb();
    test_cryptxml();
    test_wintrust_cat_cdf();
    test_advapi32_tree_sec();
    test_setupapi_inf();
    test_advpack_register_ocx();
    test_powrprof_enum_schemes();
    test_nsi_notify_cb();

    if (g_fails == 0) {
        printf("TEST_H16_RODSEC_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H16_RODSEC_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
