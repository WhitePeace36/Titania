/*
 * Regression tests for topic 316:
 *  - wintrust.dll: CryptCATOpen/Put/Enumerate/Get/PersistStore/Close, IsCatalogFile,
 *    CryptCATAdminAddCatalog/RemoveCatalog/ResolveCatalogPath/EnumCatalogFromHash/
 *    CatalogInfoFromContext (including path-traversal rejection), WintrustGetRegPolicyFlags/Set,
 *    WintrustAddActionID/RemoveActionID/AddDefaultForUsage/LoadFunctionPointers,
 *    WTHelperCertCheckValidSignature, WTHelperGetProvPrivateDataFromChain, WTHelperCertIsSelfSigned
 *  - SIP dispatch (crypt32.dll & wintrust.dll): CryptSIPRetrieveSubjectGuid(ForCatalogFile),
 *    CryptSIPLoad, CryptSIPGet/Put/RemoveSignedDataMsg, CryptSIPCreate/VerifyIndirectData,
 *    CryptSIPGetCaps, CryptSIPAdd/RemoveProvider
 *  - cryptnet.dll: CryptGetObjectUrl (CDP, OCSP, CA Issuers), CryptRetrieveObjectByUrlW/A
 *    (file:// and loopback 127.0.0.1 HTTP with cache/no-cache/cache-only), CryptInstall/UninstallCancelRetrieval,
 *    CryptCancelAsyncRetrieval, CryptGetTimeValidObject/CryptFlushTimeValidObject, CertDllVerifyRevocation
 *  - softpub.dll & cryptdlg.dll: policy entry points, GetFriendlyNameOfCertW/A, CertViewPropertiesW/A,
 *    CertTrust*, FormatVerisignExtension, System32 stub image presence
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <mssip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static volatile LONG g_wt_av_armed = 0;
static volatile DWORD g_wt_av_code = 0;
static DWORD g_wt_tid = 0;
static jmp_buf g_wt_jb;

static LONG CALLBACK wt_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_wt_av_armed || GetCurrentThreadId() != g_wt_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_wt_av_armed = 0;
    g_wt_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_wt_jb, 1);
}

#define WT_EXPECT_AV(expr, label) do { \
    g_wt_tid = GetCurrentThreadId(); \
    PVOID veh_ = AddVectoredExceptionHandler(1, wt_av_veh); \
    g_wt_av_code = 0; \
    if (setjmp(g_wt_jb) == 0) { g_wt_av_armed = 1; (void)(expr); g_wt_av_armed = 0; } \
    if (veh_) RemoveVectoredExceptionHandler(veh_); \
    CHECK(g_wt_av_code == EXCEPTION_ACCESS_VIOLATION, label); \
} while (0)
#include "crypt32_fixtures.h"

static int fails;
static int checks;
#define CHECK(c, ...) do { \
    checks++; \
    if (!(c)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%#lx)\n", GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct _SIP_CAP_SET_V3_T {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
} SIP_CAP_SET_V3_T;

typedef struct _SIP_ADD_NEWPROVIDER_V2_T {
    DWORD cbStruct;
    GUID *pgSubject;
    WCHAR *pwszDLLFileName;
    WCHAR *pwszMagicNumber;
    WCHAR *pwszIsFunctionName;
    WCHAR *pwszGetFuncName;
    WCHAR *pwszPutFuncName;
    WCHAR *pwszCreateFuncName;
    WCHAR *pwszVerifyFuncName;
    WCHAR *pwszRemoveFuncName;
    WCHAR *pwszIsFunctionNameFmt2;
    WCHAR *pwszGetCapFuncName;
} SIP_ADD_NEWPROVIDER_V2_T;

typedef struct _CERT_VIEWPROPERTIES_STRUCT_A_T {
    DWORD dwSize; HWND hwndParent; HINSTANCE hInstance; DWORD dwFlags;
    LPCSTR szTitle; PCCERT_CONTEXT pCertContext; LPSTR *arrayPurposes; DWORD cArrayPurposes;
    DWORD cRootStores; HCERTSTORE *rghstoreRoots; DWORD cStores; HCERTSTORE *rghstoreCAs;
    DWORD cTrustStores; HCERTSTORE *rghstoreTrust; HCRYPTPROV hprov;
    LPARAM lCustData; DWORD dwPad; LPCSTR szHelpFileName; DWORD dwHelpId;
    DWORD nStartPage; DWORD cArrayPropSheetPages; void *arrayPropSheetPages;
} CERT_VIEWPROPERTIES_STRUCT_A_T;

typedef struct _CERT_VIEWPROPERTIES_STRUCT_W_T {
    DWORD dwSize; HWND hwndParent; HINSTANCE hInstance; DWORD dwFlags;
    LPCWSTR szTitle; PCCERT_CONTEXT pCertContext; LPSTR *arrayPurposes; DWORD cArrayPurposes;
    DWORD cRootStores; HCERTSTORE *rghstoreRoots; DWORD cStores; HCERTSTORE *rghstoreCAs;
    DWORD cTrustStores; HCERTSTORE *rghstoreTrust; HCRYPTPROV hprov;
    LPARAM lCustData; DWORD dwPad; LPCWSTR szHelpFileName; DWORD dwHelpId;
    DWORD nStartPage; DWORD cArrayPropSheetPages; void *arrayPropSheetPages;
} CERT_VIEWPROPERTIES_STRUCT_W_T;

static const GUID GUID_SIP_PE   = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID GUID_SIP_CAB  = { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID GUID_SIP_CAT  = { 0xDE351A43, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID GUID_SIP_FLAT = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static BOOL write_all(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data, len, &wrote, NULL) && wrote == len;
    CloseHandle(h);
    return ok;
}

/* ---- Local loopback HTTP server for cryptnet tests ---- */
typedef struct {
    SOCKET listen_sock;
    WORD port;
    volatile LONG stop;
    volatile LONG hits_cert;
    volatile LONG hits_nocache;
    volatile LONG hits_crl;
    volatile LONG hits_raw;
} LoopbackHttp;

static const BYTE g_raw_payload[] = "TITANIA-CRYPTNET-RAW-BLOB-316";

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    LoopbackHttp *s = (LoopbackHttp *)arg;
    while (!s->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[1024] = { 0 };
        int got = recv(c, req, sizeof req - 1, 0);
        if (got > 0) {
            const BYTE *body = NULL;
            DWORD blen = 0;
            if (strstr(req, "GET /cert.cer ")) {
                InterlockedIncrement(&s->hits_cert);
                body = fx_root_der; blen = sizeof fx_root_der;
            } else if (strstr(req, "GET /nocache.cer ")) {
                InterlockedIncrement(&s->hits_nocache);
                body = fx_root_der; blen = sizeof fx_root_der;
            } else if (strstr(req, "GET /test.crl ")) {
                InterlockedIncrement(&s->hits_crl);
                body = fx_inter_crl; blen = sizeof fx_inter_crl;
            } else if (strstr(req, "GET /raw.bin ")) {
                InterlockedIncrement(&s->hits_raw);
                body = g_raw_payload; blen = (DWORD)(sizeof g_raw_payload - 1);
            }
            char hdr[256];
            if (body) {
                int hl = snprintf(hdr, sizeof hdr,
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                                  (unsigned long)blen);
                send(c, hdr, hl, 0);
                send(c, (const char *)body, (int)blen, 0);
            } else {
                int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                send(c, hdr, hl, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static BOOL start_http_server(LoopbackHttp *s, HANDLE *th)
{
    memset(s, 0, sizeof *s);
    s->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s->listen_sock == INVALID_SOCKET) return FALSE;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s->listen_sock, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        listen(s->listen_sock, 8) != 0) {
        closesocket(s->listen_sock);
        return FALSE;
    }
    int alen = sizeof addr;
    getsockname(s->listen_sock, (struct sockaddr *)&addr, &alen);
    s->port = ntohs(addr.sin_port);
    *th = CreateThread(NULL, 0, http_server_thread, s, 0, NULL);
    return *th != NULL;
}

static void stop_http_server(LoopbackHttp *s, HANDLE th)
{
    InterlockedExchange(&s->stop, 1);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    closesocket(s->listen_sock);
}

/* Sign an encoded CTL (PKCS_CTL DER) into a real signed PKCS#7 catalog using fx_leaf_pfx */
static BOOL sign_ctl_der_with_pfx(const BYTE *ctl_der, DWORD ctl_len, BYTE **out_p7, DWORD *out_len)
{
    CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx };
    HCERTSTORE st = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY);
    if (!st) return FALSE;
    PCCERT_CONTEXT signer = NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hkey = 0;
    DWORD keyspec = 0;
    BOOL must_free = FALSE;
    while ((signer = CertEnumCertificatesInStore(st, signer)) != NULL) {
        if (CryptAcquireCertificatePrivateKey(signer, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hkey, &keyspec, &must_free))
            break;
    }
    if (!signer) { CertCloseStore(st, 0); return FALSE; }

    /* Include signingTime auth attr so CryptMsgOpenToEncode emits Authenticode authenticatedAttributes
     * (contentType + messageDigest + signingTime), matching signtool / Windows catalogs. */
    FILETIME ft_now; GetSystemTimeAsFileTime(&ft_now);
    BYTE st_der[64]; DWORD st_len = sizeof st_der;
    CRYPT_ATTR_BLOB st_blob = { 0, st_der };
    CRYPT_ATTRIBUTE auth_attr;
    memset(&auth_attr, 0, sizeof auth_attr);
    if (CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_RSA_signingTime, &ft_now, 0, NULL, st_der, &st_len)) {
        st_blob.cbData = st_len;
        auth_attr.pszObjId = (LPSTR)szOID_RSA_signingTime;
        auth_attr.cValue = 1;
        auth_attr.rgValue = &st_blob;
    }

    CMSG_SIGNER_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.pCertInfo = signer->pCertInfo;
    sei.hCryptProv = hkey;
    sei.dwKeySpec = keyspec;
    sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    if (auth_attr.cValue) {
        sei.cAuthAttr = 1;
        sei.rgAuthAttr = &auth_attr;
    }

    CERT_BLOB certs[1] = { { signer->cbCertEncoded, signer->pbCertEncoded } };
    CMSG_SIGNED_ENCODE_INFO smi;
    memset(&smi, 0, sizeof smi);
    smi.cbSize = sizeof smi;
    smi.cSigners = 1;
    smi.rgSigners = &sei;
    smi.cCertEncoded = 1;
    smi.rgCertEncoded = certs;

    HCRYPTMSG msg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &smi, (LPSTR)szOID_CTL, NULL);
    BOOL ok = FALSE;
    if (msg && CryptMsgUpdate(msg, ctl_der, ctl_len, TRUE)) {
        DWORD need = 0;
        if (CryptMsgGetParam(msg, CMSG_CONTENT_PARAM, 0, NULL, &need) && need) {
            BYTE *buf = (BYTE *)malloc(need);
            if (buf && CryptMsgGetParam(msg, CMSG_CONTENT_PARAM, 0, buf, &need)) {
                *out_p7 = buf;
                *out_len = need;
                ok = TRUE;
            } else {
                free(buf);
            }
        }
    }
    if (msg) CryptMsgClose(msg);
    if (must_free && hkey) {
        if (keyspec != CERT_NCRYPT_KEY_SPEC) CryptReleaseContext(hkey, 0);
    }
    CertFreeCertificateContext(signer);
    CertCloseStore(st, 0);
    return ok;
}

/* ---- Test 1 & 2: Catalog parsing, creation, persistence & CryptCATAdmin* ---- */
static void test_catalogs(const WCHAR *tmp_dir, const WCHAR *self_exe)
{
    WCHAR cat1[MAX_PATH], cat2[MAX_PATH], plain[MAX_PATH];
    swprintf(cat1, MAX_PATH, L"%ls\\test_cat1.cat", tmp_dir);
    swprintf(cat2, MAX_PATH, L"%ls\\test_cat2.cat", tmp_dir);
    swprintf(plain, MAX_PATH, L"%ls\\plain.txt", tmp_dir);
    CHECK(write_all(plain, "not a catalog", 13), "write plain.txt");

    /* Compute SHA-1 and SHA-256 Authenticode hashes of self_exe */
    HCATADMIN admin1 = NULL, admin2 = NULL;
    CHECK(CryptCATAdminAcquireContext(&admin1, NULL, 0) && admin1 != NULL, "AcquireContext default");
    CHECK(CryptCATAdminAcquireContext2(&admin2, NULL, L"SHA256", NULL, 0) && admin2 != NULL, "AcquireContext2 SHA256");
    HCATADMIN bad_adm = NULL;
    CHECK(!CryptCATAdminAcquireContext2(&bad_adm, NULL, L"BOGUSALG", NULL, 0) && GetLastError() == (DWORD)NTE_BAD_ALGID, "bad alg");
    CHECK(!CryptCATAdminAcquireContext(&bad_adm, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "bad flags");

    HANDLE hf = CreateFileW(self_exe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self_exe");
    BYTE sha1[20], sha256[32];
    DWORD l1 = 0, l2 = 0;
    CHECK(CryptCATAdminCalcHashFromFileHandle(hf, &l1, NULL, 0) && l1 == 20, "sha1 size");
    l1 = 4;
    CHECK(!CryptCATAdminCalcHashFromFileHandle(hf, &l1, sha1, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && l1 == 20, "sha1 small buf");
    CHECK(CryptCATAdminCalcHashFromFileHandle(hf, &l1, sha1, 0) && l1 == 20, "calc sha1");
    CHECK(CryptCATAdminCalcHashFromFileHandle2(admin2, hf, &l2, NULL, 0) && l2 == 32, "sha256 size");
    l2 = 4;
    CHECK(!CryptCATAdminCalcHashFromFileHandle2(admin2, hf, &l2, sha256, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && l2 == 32, "sha256 small buf");
    CHECK(CryptCATAdminCalcHashFromFileHandle2(admin2, hf, &l2, sha256, 0) && l2 == 32, "calc sha256");

    /* Create SIP_INDIRECT_DATA for self_exe (SHA-256) */
    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = (GUID *)&GUID_SIP_PE;
    si.hFile = hf;
    si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    DWORD cb_ind = 0;
    CHECK(CryptSIPCreateIndirectData(&si, &cb_ind, NULL) && cb_ind >= sizeof(SIP_INDIRECT_DATA), "SIP create indirect size");
    SIP_INDIRECT_DATA *ind = (SIP_INDIRECT_DATA *)calloc(1, cb_ind);
    CHECK(CryptSIPCreateIndirectData(&si, &cb_ind, ind), "SIP create indirect fill");
    CHECK(ind->Digest.cbData == 32 && memcmp(ind->Digest.pbData, sha256, 32) == 0, "SIP digest matches CATAdmin SHA256");
    CloseHandle(hf);

    /* Non-existent open with CRYPTCAT_OPEN_EXISTING must fail */
    DeleteFileW(cat1);
    SetLastError(0);
    HANDLE bad_cat = CryptCATOpen(cat1, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
    CHECK(bad_cat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "open missing existing");

    /* Create catalog 1 with member + member attr + catalog attr */
    HANDLE hcat = CryptCATOpen(cat1, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hcat != INVALID_HANDLE_VALUE, "CryptCATOpen CREATENEW");
    WCHAR tag_sha1[41];
    for (int i = 0; i < 20; i++) swprintf(tag_sha1 + i * 2, 3, L"%02X", sha1[i]);
    CRYPTCATMEMBER *m1 = CryptCATPutMemberInfo(hcat, (WCHAR *)self_exe, tag_sha1, (GUID *)&GUID_SIP_PE, 0x200, cb_ind, (BYTE *)ind);
    CHECK(m1 != NULL && m1->cbStruct == sizeof(CRYPTCATMEMBER), "CryptCATPutMemberInfo");
    const WCHAR *file_attr_val = L"wintrust_cryptnet.exe";
    CRYPTCATATTRIBUTE *ma1 = CryptCATPutAttrInfo(hcat, m1, (WCHAR *)L"File", CRYPTCAT_ATTR_NAMEASCII | CRYPTCAT_ATTR_DATAASCII | CRYPTCAT_ATTR_AUTHENTICATED,
                                                 (DWORD)((wcslen(file_attr_val) + 1) * sizeof(WCHAR)), (BYTE *)file_attr_val);
    CHECK(ma1 != NULL && ma1->cbStruct == sizeof(CRYPTCATATTRIBUTE), "CryptCATPutAttrInfo");
    const WCHAR *cat_attr_val = L"Win10";
    CRYPTCATATTRIBUTE *ca1 = CryptCATPutCatAttrInfo(hcat, (WCHAR *)L"OS", CRYPTCAT_ATTR_NAMEASCII | CRYPTCAT_ATTR_DATAASCII | CRYPTCAT_ATTR_AUTHENTICATED,
                                                    (DWORD)((wcslen(cat_attr_val) + 1) * sizeof(WCHAR)), (BYTE *)cat_attr_val);
    CHECK(ca1 != NULL && ca1->cbStruct == sizeof(CRYPTCATATTRIBUTE), "CryptCATPutCatAttrInfo");
    CHECK(CryptCATPersistStore(hcat), "CryptCATPersistStore");
    CHECK(CryptCATClose(hcat), "CryptCATClose");
    CHECK(!CryptCATClose(NULL) && !CryptCATClose(INVALID_HANDLE_VALUE), "CryptCATClose invalid");

    /* Create catalog 2 with same hash so EnumCatalogFromHash iterates 2 results */
    HANDLE hcat2 = CryptCATOpen(cat2, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_2, 0);
    CHECK(hcat2 != INVALID_HANDLE_VALUE, "CryptCATOpen cat2");
    CHECK(CryptCATPutMemberInfo(hcat2, NULL, (WCHAR *)L"member2", (GUID *)&GUID_SIP_PE, 0x200, cb_ind, (BYTE *)ind) != NULL, "PutMemberInfo cat2");
    CHECK(CryptCATPersistStore(hcat2), "PersistStore cat2");
    CHECK(CryptCATClose(hcat2), "Close cat2");
    free(ind);

    /* IsCatalogFile (path & handle) */
    HMODULE wt = GetModuleHandleA("wintrust.dll");
    BOOL (WINAPI *pIsCatalogFile)(HANDLE, WCHAR *) = (void *)GetProcAddress(wt, "IsCatalogFile");
    CHECK(pIsCatalogFile != NULL, "IsCatalogFile export");
    CHECK(pIsCatalogFile(NULL, cat1), "IsCatalogFile(cat1 path)");
    HANDLE hc1 = CreateFileW(cat1, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc1 != INVALID_HANDLE_VALUE && pIsCatalogFile(hc1, NULL), "IsCatalogFile(cat1 handle)");
    if (hc1 != INVALID_HANDLE_VALUE) CloseHandle(hc1);
    CHECK(!pIsCatalogFile(NULL, plain), "IsCatalogFile(plain) false");
    CHECK(!pIsCatalogFile(NULL, (WCHAR *)self_exe), "IsCatalogFile(exe) false");
    CHECK(!pIsCatalogFile(NULL, NULL), "IsCatalogFile(NULL, NULL) false");

    /* Reopen catalog 1 and verify members, member attrs, catalog attrs */
    HANDLE hre = CryptCATOpen(cat1, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
    CHECK(hre != INVALID_HANDLE_VALUE, "reopen cat1");
    CRYPTCATMEMBER *em = CryptCATEnumerateMember(hre, NULL);
    CHECK(em != NULL && em->pwszReferenceTag && !_wcsicmp(em->pwszReferenceTag, tag_sha1), "EnumerateMember 1");
    CHECK(em && em->pIndirectData && em->pIndirectData->Digest.cbData == 32 &&
          memcmp(em->pIndirectData->Digest.pbData, sha256, 32) == 0, "reopened member indirect digest");
    CHECK(CryptCATEnumerateMember(hre, em) == NULL, "EnumerateMember end");
    CHECK(CryptCATGetMemberInfo(hre, tag_sha1) == em, "GetMemberInfo match");
    CHECK(CryptCATGetMemberInfo(hre, (WCHAR *)L"NO_SUCH_TAG") == NULL && GetLastError() == ERROR_NOT_FOUND, "GetMemberInfo missing");

    CRYPTCATATTRIBUTE *ea = CryptCATEnumerateAttr(hre, em, NULL);
    CHECK(ea != NULL && ea->pwszReferenceTag && !wcscmp(ea->pwszReferenceTag, L"File"), "EnumerateAttr 1");
    CHECK(ea && ea->pbValue && !wcscmp((const WCHAR *)ea->pbValue, file_attr_val), "EnumerateAttr value");
    CHECK(CryptCATEnumerateAttr(hre, em, ea) == NULL, "EnumerateAttr end");
    CHECK(CryptCATGetAttrInfo(hre, em, (WCHAR *)L"file") == ea, "GetAttrInfo ci match");

    CRYPTCATATTRIBUTE *eca = CryptCATEnumerateCatAttr(hre, NULL);
    CHECK(eca != NULL && eca->pwszReferenceTag && !wcscmp(eca->pwszReferenceTag, L"OS"), "EnumerateCatAttr 1");
    CHECK(eca && eca->pbValue && !wcscmp((const WCHAR *)eca->pbValue, cat_attr_val), "EnumerateCatAttr value");
    CHECK(CryptCATEnumerateCatAttr(hre, eca) == NULL, "EnumerateCatAttr end");
    CHECK(CryptCATClose(hre), "close reopened cat1");

    /* CryptCATOpen(CRYPTCAT_OPEN_EXISTING) on a non-catalog file fails with ERROR_INVALID_DATA (13) on Win11 26100 */
    SetLastError(0);
    HANDLE bad_plain_cat = CryptCATOpen(plain, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
    CHECK(bad_plain_cat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
          "open non-catalog plain.txt fails with ERROR_INVALID_DATA (gle=%lu)", (unsigned long)GetLastError());
    if (bad_plain_cat != INVALID_HANDLE_VALUE) CryptCATClose(bad_plain_cat);

    /* Path traversal & dotfile rejection in Add/Remove/Resolve (N4) */
    static const WCHAR *bad_names[] = { L"../evil.cat", L"..\\evil.cat", L"sub\\a.cat", L"sub/a.cat", L"C:evil.cat", L"..", L".", L".hidden.cat" };
    CATALOG_INFO ci;
    for (unsigned i = 0; i < sizeof bad_names / sizeof bad_names[0]; i++) {
        SetLastError(0);
        CHECK(CryptCATAdminAddCatalog(admin1, cat1, (WCHAR *)bad_names[i], 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "AddCatalog reject traversal '%ls'", bad_names[i]);
        SetLastError(0);
        CHECK(!CryptCATAdminRemoveCatalog(admin1, bad_names[i], 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "RemoveCatalog reject traversal '%ls'", bad_names[i]);
        memset(&ci, 0, sizeof ci); ci.cbStruct = sizeof ci;
        SetLastError(0);
        CHECK(!CryptCATAdminResolveCatalogPath(admin1, (WCHAR *)bad_names[i], &ci, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "ResolveCatalogPath reject traversal '%ls'", bad_names[i]);
    }

    /* Install both catalogs into CatRoot\{F750E6C3-...} */
    HCATINFO hci1 = CryptCATAdminAddCatalog(admin1, cat1, (WCHAR *)L"tt316_a.cat", 0);
    HCATINFO hci2 = CryptCATAdminAddCatalog(admin1, cat2, (WCHAR *)L"tt316_b.cat", 0);
    CHECK(hci1 != NULL && hci2 != NULL, "AddCatalog tt316_a/b");

    memset(&ci, 0, sizeof ci); ci.cbStruct = sizeof ci;
    CHECK(CryptCATCatalogInfoFromContext(hci1, &ci, 0) && wcsstr(ci.wszCatalogFile, L"tt316_a.cat") != NULL &&
          wcsstr(ci.wszCatalogFile, L"{F750E6C3-38EE-11D1-85E5-00C04FC295EE}") != NULL, "CatalogInfoFromContext '%ls'", ci.wszCatalogFile);
    /* H1: The Win32 CatRoot path returned by CatalogInfoFromContext must open directly via CreateFileW and CryptCATOpen */
    HANDLE hcat_direct = CreateFileW(ci.wszCatalogFile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hcat_direct != INVALID_HANDLE_VALUE, "H1: CreateFileW opens CatRoot path '%ls'", ci.wszCatalogFile);
    if (hcat_direct != INVALID_HANDLE_VALUE) CloseHandle(hcat_direct);
    HANDLE hcat_open_cr = CryptCATOpen(ci.wszCatalogFile, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
    CHECK(hcat_open_cr != INVALID_HANDLE_VALUE && CryptCATEnumerateMember(hcat_open_cr, NULL) != NULL,
          "H1: CryptCATOpen opens CatRoot path '%ls'", ci.wszCatalogFile);
    if (hcat_open_cr != INVALID_HANDLE_VALUE) CryptCATClose(hcat_open_cr);

    /* Bad cbStruct must fail */
    ci.cbStruct = 4;
    CHECK(!CryptCATCatalogInfoFromContext(hci1, &ci, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CatalogInfo bad cbStruct");

    /* ResolveCatalogPath + H1: must open directly via CreateFileW */
    memset(&ci, 0, sizeof ci); ci.cbStruct = sizeof ci;
    CHECK(CryptCATAdminResolveCatalogPath(admin1, (WCHAR *)L"tt316_a.cat", &ci, 0) &&
          wcsstr(ci.wszCatalogFile, L"CatRoot\\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\\tt316_a.cat") != NULL,
          "ResolveCatalogPath '%ls'", ci.wszCatalogFile);
    hcat_direct = CreateFileW(ci.wszCatalogFile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hcat_direct != INVALID_HANDLE_VALUE, "H1: CreateFileW opens ResolveCatalogPath '%ls'", ci.wszCatalogFile);
    if (hcat_direct != INVALID_HANDLE_VALUE) CloseHandle(hcat_direct);

    /* H1: Case-insensitive overwrite on ext4 (TT316_A.CAT replaces tt316_a.cat without creating duplicate) */
    HCATINFO hci_ci = CryptCATAdminAddCatalog(admin1, cat1, (WCHAR *)L"TT316_A.CAT", 0);
    CHECK(hci_ci != NULL, "H1: case-insensitive AddCatalog overwrite");
    if (hci_ci) CHECK(CryptCATAdminReleaseCatalogContext(admin1, hci_ci, 0), "release ci overwrite ctx");

    CHECK(CryptCATAdminReleaseCatalogContext(admin1, hci1, 0), "ReleaseCatalogContext 1");
    CHECK(CryptCATAdminReleaseCatalogContext(admin1, hci2, 0), "ReleaseCatalogContext 2");
    CHECK(!CryptCATAdminReleaseCatalogContext(admin1, hci1, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "double release rejected");

    /* EnumCatalogFromHash iterative enumeration: both tt316_a.cat and tt316_b.cat contain sha256 */
    HCATINFO prev = NULL;
    int found_count = 0;
    BOOL saw_a = FALSE, saw_b = FALSE;
    for (;;) {
        HCATINFO cur = CryptCATAdminEnumCatalogFromHash(admin2, sha256, 32, 0, &prev);
        if (!cur) {
            CHECK(GetLastError() == ERROR_NOT_FOUND && prev == NULL, "Enum end ERROR_NOT_FOUND");
            break;
        }
        memset(&ci, 0, sizeof ci); ci.cbStruct = sizeof ci;
        CHECK(CryptCATCatalogInfoFromContext(cur, &ci, 0), "CatalogInfo in enum");
        if (wcsstr(ci.wszCatalogFile, L"tt316_a.cat")) saw_a = TRUE;
        if (wcsstr(ci.wszCatalogFile, L"tt316_b.cat")) saw_b = TRUE;
        found_count++;
        if (found_count > 10) break;
    }
    CHECK(found_count == 2 && saw_a && saw_b, "EnumCatalogFromHash found 2 catalogs (count=%d, a=%d, b=%d)", found_count, saw_a, saw_b);

    /* Unknown hash -> NULL + ERROR_NOT_FOUND */
    BYTE bogus_hash[20];
    memset(bogus_hash, 0xA5, sizeof bogus_hash);
    SetLastError(0);
    CHECK(CryptCATAdminEnumCatalogFromHash(admin1, bogus_hash, sizeof bogus_hash, 0, NULL) == NULL &&
          GetLastError() == ERROR_NOT_FOUND, "unknown hash ERROR_NOT_FOUND");

    /* Auto-generated name AddCatalog(selectBaseName=NULL) + cleanup */
    HCATINFO hci_auto = CryptCATAdminAddCatalog(admin1, cat1, NULL, 0);
    CHECK(hci_auto != NULL, "AddCatalog auto name");
    if (hci_auto) {
        memset(&ci, 0, sizeof ci); ci.cbStruct = sizeof ci;
        CHECK(CryptCATCatalogInfoFromContext(hci_auto, &ci, 0), "auto catalog info");
        const WCHAR *slash = wcsrchr(ci.wszCatalogFile, L'\\');
        CHECK(slash && CryptCATAdminRemoveCatalog(admin1, slash + 1, 0), "remove auto catalog");
        CHECK(CryptCATAdminReleaseCatalogContext(admin1, hci_auto, 0), "release auto catalog");
    }

    /* Remove installed catalogs (including case-insensitive removal on ext4) & verify gone */
    CHECK(CryptCATAdminRemoveCatalog(admin1, L"TT316_A.CAT", 0), "H1: case-insensitive RemoveCatalog a");
    CHECK(CryptCATAdminRemoveCatalog(admin1, L"tt316_b.cat", 0), "RemoveCatalog b");
    CHECK(!CryptCATAdminRemoveCatalog(admin1, L"tt316_a.cat", 0) && GetLastError() == ERROR_FILE_NOT_FOUND, "RemoveCatalog already gone");
    CHECK(CryptCATAdminEnumCatalogFromHash(admin2, sha256, 32, 0, NULL) == NULL && GetLastError() == ERROR_NOT_FOUND, "hash gone after remove");

    /* H2 & H6: WinVerifyTrust(WTD_CHOICE_CATALOG) with real signed SHA-256 v2 catalog + hWVTStateData + wt_add_* */
    WCHAR signed_cat[MAX_PATH];
    swprintf(signed_cat, MAX_PATH, L"%ls\\signed_v2.cat", tmp_dir);
    /* Extract inner CTL from cat2 (SHA-256 v2 catalog with member "member2") and sign it */
    HANDLE hcat2_f = CreateFileW(cat2, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    BYTE cat2_raw[8192]; DWORD cat2_sz = 0;
    BOOL read_ok = hcat2_f != INVALID_HANDLE_VALUE && ReadFile(hcat2_f, cat2_raw, sizeof cat2_raw, &cat2_sz, NULL);
    if (hcat2_f != INVALID_HANDLE_VALUE) CloseHandle(hcat2_f);
    CHECK(read_ok && cat2_sz > 16, "read cat2 bytes");
    PCCTL_CONTEXT cat2_ctl = read_ok ? CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, cat2_raw, cat2_sz) : NULL;
    CHECK(cat2_ctl != NULL && cat2_ctl->pbCtlContent && cat2_ctl->cbCtlContent > 0, "decode cat2 CTL");
    BYTE *signed_p7 = NULL; DWORD signed_p7_len = 0;
    CHECK(cat2_ctl && sign_ctl_der_with_pfx(cat2_ctl->pbCtlContent, cat2_ctl->cbCtlContent, &signed_p7, &signed_p7_len),
          "sign v2 catalog with PFX");
    if (cat2_ctl) CertFreeCTLContext(cat2_ctl);
    if (signed_p7) {
        CHECK(write_all(signed_cat, signed_p7, signed_p7_len), "write signed_v2.cat");
        GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_CATALOG_INFO wci;
        WINTRUST_DATA wtd;

        /* H2.1: Invalid cbStruct must fail */
        memset(&wci, 0, sizeof wci); memset(&wtd, 0, sizeof wtd);
        wci.cbStruct = 4;
        wci.pcwszCatalogFilePath = signed_cat;
        wtd.cbStruct = sizeof wtd; wtd.dwUIChoice = WTD_UI_NONE; wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = &wci; wtd.dwStateAction = WTD_STATEACTION_IGNORE;
        CHECK(WinVerifyTrust(NULL, &act, &wtd) == E_INVALIDARG, "H2: WinVerifyTrust catalog bad cbStruct");

        /* H2.2: Missing/unreadable member file & no hash MUST NOT return ERROR_SUCCESS */
        memset(&wci, 0, sizeof wci); memset(&wtd, 0, sizeof wtd);
        wci.cbStruct = sizeof wci;
        wci.pcwszCatalogFilePath = signed_cat;
        wci.pcwszMemberFilePath = L"C:\\no_such_member_file_316.exe";
        wtd.cbStruct = sizeof wtd; wtd.dwUIChoice = WTD_UI_NONE; wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = &wci; wtd.dwStateAction = WTD_STATEACTION_IGNORE;
        LONG r_missing = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(r_missing == (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN, "H2: missing member file rejected (%#lx)", r_missing);

        /* H2.3: Empty member spec (no file, no handle, no hash) MUST fail */
        wci.pcwszMemberFilePath = NULL;
        LONG r_none = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(r_none == (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN, "H2: unspecified member rejected (%#lx)", r_none);

        /* H2.4: Wrong member file (plain.txt) -> TRUST_E_BAD_DIGEST */
        wci.pcwszMemberFilePath = plain;
        LONG r_wrong = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(r_wrong == (LONG)TRUST_E_BAD_DIGEST, "H2: wrong member file rejected (%#lx)", r_wrong);

        /* H2.5: Wrong pcwszMemberTag -> TRUST_E_BAD_DIGEST even with matching file */
        wci.pcwszMemberFilePath = self_exe;
        wci.pcwszMemberTag = L"WRONG_TAG";
        LONG r_badtag = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(r_badtag == (LONG)TRUST_E_BAD_DIGEST, "H2: wrong member tag rejected (%#lx)", r_badtag);

        /* H2.6: Matching SHA-256 v2 catalog + matching pcwszMemberTag + WTD_STATEACTION_VERIFY */
        wci.pcwszMemberTag = L"member2";
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        LONG r_ok = WinVerifyTrust(NULL, &act, &wtd);
        /* Digest + signature verify cleanly; test PFX cert is untrusted root / leaf usage -> NOT BAD_DIGEST and NOT NOSIGNATURE */
        CHECK(r_ok != (LONG)TRUST_E_BAD_DIGEST && r_ok != (LONG)TRUST_E_NOSIGNATURE && r_ok != (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "H2: SHA-256 v2 catalog member+sig verified (chain verdict=%#lx)", r_ok);
        CHECK(wtd.hWVTStateData != NULL, "H2: WTD_STATEACTION_VERIFY populated hWVTStateData");

        /* H6: Call WintrustLoadFunctionPointers chain callbacks on REAL wvt_state PROV_DATA (no realloc crash!) */
        CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(wtd.hWVTStateData);
        CHECK(pd != NULL && pd->dwSubjectChoice == 2 && pd->csSigners == 1 && pd->chStores >= 1,
              "H2/H6: WTHelperProvDataFromStateData populated for catalog");
        if (pd) {
            CRYPT_PROVIDER_FUNCTIONS pf;
            memset(&pf, 0, sizeof pf); pf.cbStruct = sizeof pf;
            CHECK(WintrustLoadFunctionPointers(&act, &pf) && pf.pfnAddStore2Chain && pf.pfnAddSgnr2Chain &&
                  pf.pfnAddCert2Chain && pf.pfnAddPrivData2Chain, "H6: load chain callbacks");
            /* mingw-w64's wintrust.h omits WINAPI on PFN_CPD_* / PFN_PROVIDER_* typedefs, whereas
             * Windows SDK (and Titania) use WINAPI (__stdcall on i386). Cast explicitly to Windows ABI. */
            typedef BOOL (WINAPI *pfn_add_store_t)(CRYPT_PROVIDER_DATA *, HCERTSTORE);
            typedef BOOL (WINAPI *pfn_add_sgnr_t)(CRYPT_PROVIDER_DATA *, BOOL, DWORD, CRYPT_PROVIDER_SGNR *);
            typedef BOOL (WINAPI *pfn_add_cert_t)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD, PCCERT_CONTEXT);
            typedef BOOL (WINAPI *pfn_add_priv_t)(CRYPT_PROVIDER_DATA *, CRYPT_PROVIDER_PRIVDATA *);
            typedef BOOL (WINAPI *pfn_cert_chk_t)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD);
            pfn_add_store_t fnAddStore = (pfn_add_store_t)(void *)pf.pfnAddStore2Chain;
            pfn_add_sgnr_t  fnAddSgnr  = (pfn_add_sgnr_t)(void *)pf.pfnAddSgnr2Chain;
            pfn_add_cert_t  fnAddCert  = (pfn_add_cert_t)(void *)pf.pfnAddCert2Chain;
            pfn_add_priv_t  fnAddPriv  = (pfn_add_priv_t)(void *)pf.pfnAddPrivData2Chain;
            pfn_cert_chk_t  fnCertChk  = (pfn_cert_chk_t)(void *)pf.pfnCertCheckPolicy;

            HCERTSTORE extra_st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            PCCERT_CONTEXT extra_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der);
            /* Invalid store handle rejected */
            CHECK(!fnAddStore(pd, (HCERTSTORE)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H6: AddStore2Chain rejects bogus store");
            DWORD old_stores = pd->chStores;
            CHECK(fnAddStore(pd, extra_st) && pd->chStores == old_stores + 1, "H6: AddStore2Chain on wvt_state");
            CRYPT_PROVIDER_SGNR new_sg;
            memset(&new_sg, 0, sizeof new_sg); new_sg.cbStruct = sizeof new_sg;
            CHECK(fnAddSgnr(pd, FALSE, 0, &new_sg) && pd->csSigners == 2, "H6: AddSgnr2Chain on wvt_state");
            CHECK(fnAddSgnr(pd, TRUE, 0, &new_sg) && pd->pasSigners[0].csCounterSigners == 1, "H6: AddSgnr2Chain countersigner");
            DWORD old_certs = pd->pasSigners[0].csCertChain;
            CHECK(fnAddCert(pd, 0, FALSE, 0, extra_c) && pd->pasSigners[0].csCertChain == old_certs + 1,
                  "H6: AddCert2Chain on wvt_state");
            CHECK(fnAddCert(pd, 0, TRUE, 0, extra_c) && pd->pasSigners[0].pasCounterSigners[0].csCertChain == 1,
                  "H6: AddCert2Chain on countersigner");
            CRYPT_PROVIDER_PRIVDATA priv;
            memset(&priv, 0, sizeof priv); priv.cbStruct = sizeof priv; priv.gProviderID = act;
            CHECK(fnAddPriv(pd, &priv) && pd->csProvPrivData == 1, "H6: AddPrivData2Chain on wvt_state");
            /* L4: SoftpubCheckCert honors fCounterSignerChain */
            pd->pasSigners[0].pasCounterSigners[0].dwError = TRUST_E_BAD_DIGEST;
            CHECK(!fnCertChk(pd, 0, TRUE, 0), "L4: SoftpubCheckCert checks countersigner dwError");
            pd->pasSigners[0].pasCounterSigners[0].dwError = 0;
            CHECK(fnCertChk(pd, 0, TRUE, 0), "L4: SoftpubCheckCert countersigner OK");
            CertFreeCertificateContext(extra_c);
            CertCloseStore(extra_st, 0);
        }
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        CHECK(WinVerifyTrust(NULL, &act, &wtd) == 0 && wtd.hWVTStateData == NULL, "H6: WTD_STATEACTION_CLOSE frees grown wvt_state");

        /* H2.7: pcCatalogContext (without pcwszCatalogFilePath) */
        PCCTL_CONTEXT signed_ctl = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, signed_p7, signed_p7_len);
        CHECK(signed_ctl != NULL, "CertCreateCTLContext for signed_v2.cat");
        if (signed_ctl) {
            memset(&wci, 0, sizeof wci); memset(&wtd, 0, sizeof wtd);
            wci.cbStruct = sizeof wci;
            wci.pcCatalogContext = signed_ctl;
            wci.pcwszMemberFilePath = self_exe;
            wci.pcwszMemberTag = L"member2";
            wtd.cbStruct = sizeof wtd; wtd.dwUIChoice = WTD_UI_NONE; wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wtd.pCatalog = &wci; wtd.dwStateAction = WTD_STATEACTION_IGNORE; wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
            LONG r_ctx = WinVerifyTrust(NULL, &act, &wtd);
            CHECK(r_ctx != (LONG)TRUST_E_BAD_DIGEST && r_ctx != (LONG)TRUST_E_NOSIGNATURE && r_ctx != (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN,
                  "H2: WinVerifyTrust via pcCatalogContext (%#lx)", r_ctx);
            CertFreeCTLContext(signed_ctl);
        }
        free(signed_p7);
        DeleteFileW(signed_cat);
    }

    CHECK(CryptCATAdminReleaseContext(admin1, 0), "ReleaseContext 1");
    CHECK(CryptCATAdminReleaseContext(admin2, 0), "ReleaseContext 2");
    DeleteFileW(cat1); DeleteFileW(cat2); DeleteFileW(plain);
}

/* ---- Test 3: SIP Dispatch (crypt32.dll & wintrust.dll) ---- */
static void test_sip(const WCHAR *tmp_dir, const WCHAR *self_exe)
{
    WCHAR pe_copy[MAX_PATH], cab_f[MAX_PATH], cat_f[MAX_PATH], txt_f[MAX_PATH];
    swprintf(pe_copy, MAX_PATH, L"%ls\\sip_test.exe", tmp_dir);
    swprintf(cab_f, MAX_PATH, L"%ls\\sip_test.cab", tmp_dir);
    swprintf(cat_f, MAX_PATH, L"%ls\\sip_test.cat", tmp_dir);
    swprintf(txt_f, MAX_PATH, L"%ls\\sip_test.txt", tmp_dir);

    CHECK(CopyFileW(self_exe, pe_copy, FALSE), "copy PE");
    BYTE cab_hdr[64] = { 'M', 'S', 'C', 'F' };
    CHECK(write_all(cab_f, cab_hdr, sizeof cab_hdr), "write cab");
    CHECK(write_all(txt_f, "hello flat sip", 14), "write txt");
    HANDLE hcat = CryptCATOpen(cat_f, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_1, 0);
    CHECK(hcat != INVALID_HANDLE_VALUE && CryptCATPersistStore(hcat) && CryptCATClose(hcat), "write cat for SIP");

    GUID g;
    CHECK(CryptSIPRetrieveSubjectGuid(pe_copy, NULL, &g) && !memcmp(&g, &GUID_SIP_PE, sizeof g), "SIP GUID PE");
    CHECK(CryptSIPRetrieveSubjectGuid(cab_f, NULL, &g) && !memcmp(&g, &GUID_SIP_CAB, sizeof g), "SIP GUID CAB");
    CHECK(CryptSIPRetrieveSubjectGuid(cat_f, NULL, &g) && !memcmp(&g, &GUID_SIP_CAT, sizeof g), "SIP GUID CAT");
    SetLastError(0);
    CHECK(!CryptSIPRetrieveSubjectGuid(txt_f, NULL, &g) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN, "SIP GUID txt unknown");
    CHECK(CryptSIPRetrieveSubjectGuidForCatalogFile(txt_f, NULL, &g) && !memcmp(&g, &GUID_SIP_FLAT, sizeof g), "SIP GUID for catalog FLAT");

    /* CryptSIPLoad */
    SIP_DISPATCH_INFO disp;
    memset(&disp, 0, sizeof disp); disp.cbSize = sizeof disp;
    CHECK(CryptSIPLoad(&GUID_SIP_PE, 0, &disp) && disp.pfGet && disp.pfPut && disp.pfCreate && disp.pfVerify && disp.pfRemove, "CryptSIPLoad PE");
    GUID bogus = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    memset(&disp, 0, sizeof disp); disp.cbSize = sizeof disp;
    CHECK(!CryptSIPLoad(&bogus, 0, &disp) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN, "CryptSIPLoad unknown");
    disp.cbSize = 4;
    CHECK(!CryptSIPLoad(&GUID_SIP_PE, 0, &disp) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPLoad bad cbSize");

    /* CreateIndirectData + VerifyIndirectData + Put/Get/RemoveSignedDataMsg */
    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = (GUID *)&GUID_SIP_PE;
    si.pwsFileName = pe_copy;
    si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    DWORD cb_ind = 0;
    CHECK(CryptSIPCreateIndirectData(&si, &cb_ind, NULL) && cb_ind > sizeof(SIP_INDIRECT_DATA), "SIP create indirect size");
    SIP_INDIRECT_DATA *ind = (SIP_INDIRECT_DATA *)calloc(1, cb_ind);
    CHECK(CryptSIPCreateIndirectData(&si, &cb_ind, ind), "SIP create indirect");
    CHECK(CryptSIPVerifyIndirectData(&si, ind), "SIP verify indirect matches");

    /* Put, Get, Remove signed data msg on PE copy */
    BYTE fake_sig[32];
    for (int i = 0; i < 32; i++) fake_sig[i] = (BYTE)(0x30 + i);
    DWORD idx = 99;
    CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof fake_sig, fake_sig) && idx == 0, "SIP PutSignedDataMsg");
    /* VerifyIndirectData must STILL pass after attaching signature because Authenticode excludes security dir */
    CHECK(CryptSIPVerifyIndirectData(&si, ind), "SIP verify indirect still valid after PutSignedDataMsg");
    DWORD enc = 0, sig_len = 0;
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &sig_len, NULL) && sig_len == 8 + sizeof fake_sig && enc == 0, "SIP GetSignedDataMsg size");
    BYTE got_sig[64] = { 0 };
    CHECK(CryptSIPGetSignedDataMsg(&si, &enc, 0, &sig_len, got_sig) && enc == (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING) && sig_len == sizeof fake_sig && !memcmp(got_sig, fake_sig, sizeof fake_sig), "SIP GetSignedDataMsg data");
    CHECK(CryptSIPRemoveSignedDataMsg(&si, 0), "SIP RemoveSignedDataMsg");
    sig_len = 0;
    CHECK(!CryptSIPGetSignedDataMsg(&si, &enc, 0, &sig_len, NULL) && GetLastError() == (DWORD)TRUST_E_NOSIGNATURE, "SIP Get after Remove fails");

    /* Tamper digest -> VerifyIndirectData must fail */
    ind->Digest.pbData[0] ^= 0xFF;
    CHECK(!CryptSIPVerifyIndirectData(&si, ind) && GetLastError() == (DWORD)TRUST_E_BAD_DIGEST, "SIP verify tampered fails");
    free(ind);

    /* CryptSIPGetCaps */
    HMODULE wt = GetModuleHandleA("wintrust.dll");
    HMODULE c32 = GetModuleHandleA("crypt32.dll");
    BOOL (WINAPI *pGetCapsWt)(SIP_SUBJECTINFO *, SIP_CAP_SET_V3_T *) = (void *)GetProcAddress(wt, "CryptSIPGetCaps");
    BOOL (WINAPI *pGetCapsC32)(SIP_SUBJECTINFO *, SIP_CAP_SET_V3_T *) = (void *)GetProcAddress(c32, "CryptSIPGetCaps");
    CHECK(pGetCapsWt && pGetCapsC32, "CryptSIPGetCaps exported in wintrust & crypt32");
    SIP_CAP_SET_V3_T caps;
    memset(&caps, 0, sizeof caps); caps.cbSize = sizeof caps;
    CHECK(pGetCapsWt && pGetCapsWt(&si, &caps) && caps.dwVersion == 2 && caps.isMultiSign, "CryptSIPGetCaps ok");
    caps.cbSize = 4;
    CHECK(pGetCapsWt && !pGetCapsWt(&si, &caps) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPGetCaps bad cbSize");

    /* L6: Unsigned PE with size % 8 != 0 exercises 8-byte zero-padding in pe_image_hash_any */
    HANDLE h_unalign = CreateFileW(pe_copy, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_unalign != INVALID_HANDLE_VALUE, "open pe_copy for unaligned append");
    if (h_unalign != INVALID_HANDLE_VALUE) {
        BYTE tail3[3] = { 0x11, 0x22, 0x33 }; DWORD w3 = 0;
        CHECK(WriteFile(h_unalign, tail3, 3, &w3, NULL) && w3 == 3, "append 3 bytes for size%8!=0");
        CloseHandle(h_unalign);
    }
    DWORD cb_uind = 0;
    CHECK(CryptSIPCreateIndirectData(&si, &cb_uind, NULL) && cb_uind > sizeof(SIP_INDIRECT_DATA), "unaligned PE create indirect size");
    SIP_INDIRECT_DATA *uind = (SIP_INDIRECT_DATA *)calloc(1, cb_uind);
    CHECK(CryptSIPCreateIndirectData(&si, &cb_uind, uind), "unaligned PE create indirect");
    CHECK(CryptSIPPutSignedDataMsg(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof fake_sig, fake_sig), "unaligned PE PutSignedDataMsg");
    CHECK(CryptSIPVerifyIndirectData(&si, uind), "L6: unaligned PE VerifyIndirectData matches after PutSignedDataMsg");
    free(uind);

    /* M2: Overflowing e_lfanew (0xFFFFFFA0) & NumberOfRvaAndSizes < 5 must fail cleanly without crash/OOB */
    WCHAR bad_pe[MAX_PATH], small_rva_pe[MAX_PATH];
    swprintf(bad_pe, MAX_PATH, L"%ls\\bad_lfanew.exe", tmp_dir);
    swprintf(small_rva_pe, MAX_PATH, L"%ls\\small_rva.exe", tmp_dir);
    BYTE bad_buf[256];
    memset(bad_buf, 0, sizeof bad_buf);
    bad_buf[0] = 'M'; bad_buf[1] = 'Z';
    *(DWORD *)(bad_buf + 0x3C) = 0xFFFFFFA0u;
    CHECK(write_all(bad_pe, bad_buf, sizeof bad_buf), "write bad_lfanew.exe");
    CHECK(!CryptSIPRetrieveSubjectGuid(bad_pe, NULL, &g), "M2: overflowing e_lfanew rejected cleanly");

    /* Minimal PE32 with NumberOfRvaAndSizes = 4 (no security directory!) */
    BYTE rva_buf[512];
    memset(rva_buf, 0, sizeof rva_buf);
    rva_buf[0] = 'M'; rva_buf[1] = 'Z';
    *(DWORD *)(rva_buf + 0x3C) = 0x40;
    memcpy(rva_buf + 0x40, "PE\0\0", 4);
    *(WORD *)(rva_buf + 0x40 + 24) = 0x10B; /* PE32 */
    *(DWORD *)(rva_buf + 0x40 + 24 + 92) = 4; /* NumberOfRvaAndSizes = 4 < 5 */
    CHECK(write_all(small_rva_pe, rva_buf, sizeof rva_buf), "write small_rva.exe");
    SIP_SUBJECTINFO si_rva;
    memset(&si_rva, 0, sizeof si_rva);
    si_rva.cbSize = sizeof si_rva;
    si_rva.pgSubjectType = (GUID *)&GUID_SIP_PE;
    si_rva.pwsFileName = small_rva_pe;
    CHECK(!CryptSIPPutSignedDataMsg(&si_rva, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof fake_sig, fake_sig) &&
          GetLastError() == ERROR_INVALID_DATA, "M2: NumberOfRvaAndSizes < 5 rejected in PutSignedDataMsg");
    DeleteFileW(bad_pe); DeleteFileW(small_rva_pe);

    /* CryptSIPAddProvider (V1 size L3 + M4 recursion guard in CryptSIPGetCaps) / CryptSIPRemoveProvider */
    GUID custom_sip = { 0x99887766, 0x5544, 0x3322, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    SIP_ADD_NEWPROVIDER_V2_T prov;
    memset(&prov, 0, sizeof prov);
    prov.cbStruct = offsetof(SIP_ADD_NEWPROVIDER_V2_T, pwszIsFunctionNameFmt2); /* L3: exact V1 struct size */
    prov.pgSubject = &custom_sip;
    prov.pwszDLLFileName = (WCHAR *)L"wintrust.dll";
    prov.pwszGetFuncName = (WCHAR *)L"CryptSIPGetSignedDataMsg";
    prov.pwszPutFuncName = (WCHAR *)L"CryptSIPPutSignedDataMsg";
    prov.pwszCreateFuncName = (WCHAR *)L"CryptSIPCreateIndirectData";
    prov.pwszVerifyFuncName = (WCHAR *)L"CryptSIPVerifyIndirectData";
    prov.pwszRemoveFuncName = (WCHAR *)L"CryptSIPRemoveSignedDataMsg";
    CHECK(CryptSIPAddProvider((SIP_ADD_NEWPROVIDER *)&prov), "L3: CryptSIPAddProvider V1 struct size");
    /* Full struct with self-referential GetCaps -> M4 uncached lookup + recursion guard must not stack-overflow */
    prov.cbStruct = sizeof prov;
    prov.pwszIsFunctionName = (WCHAR *)L"CryptSIPVerifyIndirectData";
    prov.pwszIsFunctionNameFmt2 = (WCHAR *)L"CryptSIPVerifyIndirectData";
    prov.pwszGetCapFuncName = (WCHAR *)L"CryptSIPGetCaps";
    CHECK(CryptSIPAddProvider((SIP_ADD_NEWPROVIDER *)&prov), "M4: CryptSIPAddProvider with GetCaps");
    SIP_SUBJECTINFO si_cap;
    memset(&si_cap, 0, sizeof si_cap); si_cap.cbSize = sizeof si_cap; si_cap.pgSubjectType = &custom_sip;
    memset(&caps, 0, sizeof caps); caps.cbSize = sizeof caps;
    CHECK(pGetCapsWt && pGetCapsWt(&si_cap, &caps) && caps.dwVersion == 2, "M4: CryptSIPGetCaps uncached + recursion guard");
    /* Topic 368: self-referential SIP functions (resolved through builtin .text thunks and
     * TITANIA_RELAY=1 trampolines) must unwrap to host ELF and never recurse */
    {
        DWORD enc = 0, cb_msg = 0, cb_ind = 0, idx2 = 0;
        BYTE dummy_sig[4] = { 1, 2, 3, 4 };
        SIP_INDIRECT_DATA dummy_ind;
        memset(&dummy_ind, 0, sizeof dummy_ind);
        dummy_ind.DigestAlgorithm.pszObjId = (LPSTR)"1.3.14.3.2.26";
        dummy_ind.Digest.pbData = dummy_sig;
        dummy_ind.Digest.cbData = sizeof dummy_sig;
        SetLastError(0);
        CHECK(!CryptSIPGetSignedDataMsg(&si_cap, &enc, 0, &cb_msg, NULL) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "Topic 368: CryptSIPGetSignedDataMsg thunk self-check");
        SetLastError(0);
        CHECK(!CryptSIPPutSignedDataMsg(&si_cap, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx2, sizeof dummy_sig, dummy_sig) &&
              GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "Topic 368: CryptSIPPutSignedDataMsg thunk self-check");
        SetLastError(0);
        CHECK(!CryptSIPRemoveSignedDataMsg(&si_cap, 0) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "Topic 368: CryptSIPRemoveSignedDataMsg thunk self-check");
        SetLastError(0);
        CHECK(!CryptSIPCreateIndirectData(&si_cap, &cb_ind, NULL) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "Topic 368: CryptSIPCreateIndirectData thunk self-check");
        SetLastError(0);
        CHECK(!CryptSIPVerifyIndirectData(&si_cap, &dummy_ind) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "Topic 368: CryptSIPVerifyIndirectData thunk self-check");
    }
    memset(&disp, 0, sizeof disp); disp.cbSize = sizeof disp;
    CHECK(CryptSIPLoad(&custom_sip, 0, &disp) && disp.pfGet && disp.pfCreate, "CryptSIPLoad custom provider");
    CHECK(CryptSIPRemoveProvider(&custom_sip), "CryptSIPRemoveProvider");
    memset(&disp, 0, sizeof disp); disp.cbSize = sizeof disp;
    CHECK(!CryptSIPLoad(&custom_sip, 0, &disp) && GetLastError() == (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN, "CryptSIPLoad after remove fails");

    DeleteFileW(pe_copy); DeleteFileW(cab_f); DeleteFileW(cat_f); DeleteFileW(txt_f);
}

/* ---- Test 4: Wintrust policy/helpers & softpub.dll ---- */
static void test_wintrust_policy_and_softpub(void)
{
    /* RegPolicyFlags: clear existing value first to test default 0x00023C00 */
    RegDeleteKeyValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\WinTrust\\Trust Providers\\Software Publishing", L"State");
    DWORD flags = 0;
    WintrustGetRegPolicyFlags(&flags);
    CHECK(flags == 0x00023C00, "default reg policy flags %#lx", flags);
    CHECK(WintrustSetRegPolicyFlags(0x00023C20), "SetRegPolicyFlags");
    flags = 0;
    WintrustGetRegPolicyFlags(&flags);
    CHECK(flags == 0x00023C20, "updated reg policy flags %#lx", flags);
    CHECK(WintrustSetRegPolicyFlags(0x00023C00), "restore reg policy flags");

    /* WintrustLoadFunctionPointers for standard GUIDs */
    static const GUID actions[] = {
        WINTRUST_ACTION_GENERIC_VERIFY_V2,
        HTTPSPROV_ACTION,
        WINTRUST_ACTION_GENERIC_CHAIN_VERIFY,
        DRIVER_ACTION_VERIFY,
    };
    for (unsigned i = 0; i < sizeof actions / sizeof actions[0]; i++) {
        GUID a = actions[i];
        CRYPT_PROVIDER_FUNCTIONS pf;
        memset(&pf, 0, sizeof pf); pf.cbStruct = sizeof pf;
        CHECK(WintrustLoadFunctionPointers(&a, &pf) && pf.pfnAlloc && pf.pfnFree &&
              pf.pfnInitialize && pf.pfnFinalPolicy && pf.pfnCleanupPolicy && pf.pfnCertificateTrust,
              "WintrustLoadFunctionPointers standard[%u]", i);
    }
    CRYPT_PROVIDER_FUNCTIONS pf_bad;
    memset(&pf_bad, 0, sizeof pf_bad);
    CHECK(!WintrustLoadFunctionPointers(NULL, &pf_bad) && GetLastError() == ERROR_INVALID_PARAMETER, "LoadFnPtrs NULL guid");
    GUID a0 = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    CHECK(!WintrustLoadFunctionPointers(&a0, &pf_bad), "LoadFnPtrs cbStruct=0");
    /* Topic 363 L1: versioned cbStruct (V1 without pfnCleanupPolicy, oversized future struct, and undersized reject) */
    {
        DWORD v1_cb = (DWORD)offsetof(CRYPT_PROVIDER_FUNCTIONS, pfnCleanupPolicy);
        CRYPT_PROVIDER_FUNCTIONS pf_v1;
        memset(&pf_v1, 0xCC, sizeof pf_v1);
        pf_v1.cbStruct = v1_cb;
        CHECK(WintrustLoadFunctionPointers(&a0, &pf_v1) && pf_v1.cbStruct == v1_cb &&
              pf_v1.pfnAlloc && pf_v1.pfnInitialize && pf_v1.pfnFinalPolicy &&
              pf_v1.pfnCleanupPolicy == (PFN_PROVIDER_CLEANUP_CALL)(uintptr_t)((sizeof(void *) == 8) ? 0xCCCCCCCCCCCCCCCCULL : 0xCCCCCCCCUL),
              "LoadFnPtrs V1 cbStruct=%lu bounded copy", (unsigned long)v1_cb);

        struct { CRYPT_PROVIDER_FUNCTIONS pf; unsigned char tail[32]; } pf_big;
        memset(&pf_big, 0xA5, sizeof pf_big);
        pf_big.pf.cbStruct = sizeof pf_big;
        int tail_ok = 1;
        CHECK(WintrustLoadFunctionPointers(&a0, &pf_big.pf) && pf_big.pf.cbStruct == sizeof pf_big &&
              pf_big.pf.pfnAlloc && pf_big.pf.pfnCleanupPolicy,
              "LoadFnPtrs oversized cbStruct=%u", (unsigned)sizeof pf_big);
        for (int i = 0; i < 32; i++) if (pf_big.tail[i] != 0xA5) tail_ok = 0;
        CHECK(tail_ok, "LoadFnPtrs oversized tail untouched");

        CRYPT_PROVIDER_FUNCTIONS pf_small;
        memset(&pf_small, 0, sizeof pf_small);
        pf_small.cbStruct = v1_cb - 4;
        CHECK(!WintrustLoadFunctionPointers(&a0, &pf_small), "LoadFnPtrs undersized cbStruct rejected");
    }

    /* WintrustAddActionID / RemoveActionID / AddDefaultForUsage */
    GUID custom_act = { 0xAABBCCDD, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC } };
    CRYPT_REGISTER_ACTIONID reg;
    memset(&reg, 0, sizeof reg);
    reg.cbStruct = sizeof reg;
    reg.sInitProvider.cbStruct = sizeof reg.sInitProvider;
    reg.sInitProvider.pwszDLLName = (WCHAR *)L"softpub.dll";
    reg.sInitProvider.pwszFunctionName = (WCHAR *)L"SoftpubInitialize";
    reg.sFinalPolicyProvider.cbStruct = sizeof reg.sFinalPolicyProvider;
    reg.sFinalPolicyProvider.pwszDLLName = (WCHAR *)L"softpub.dll";
    reg.sFinalPolicyProvider.pwszFunctionName = (WCHAR *)L"SoftpubAuthenticode";
    CHECK(WintrustAddActionID(&custom_act, 0, &reg), "WintrustAddActionID");
    CRYPT_PROVIDER_FUNCTIONS pf_c;
    memset(&pf_c, 0, sizeof pf_c); pf_c.cbStruct = sizeof pf_c;
    CHECK(WintrustLoadFunctionPointers(&custom_act, &pf_c) && pf_c.pfnInitialize && pf_c.pfnFinalPolicy, "LoadFnPtrs custom");
    CHECK(WintrustRemoveActionID(&custom_act), "WintrustRemoveActionID");

    CRYPT_PROVIDER_REGDEFUSAGE du;
    memset(&du, 0, sizeof du);
    du.cbStruct = sizeof du;
    du.pgActionID = &a0;
    du.pwszDllName = (WCHAR *)L"wintrust.dll";
    CHECK(WintrustAddDefaultForUsage("1.3.6.1.5.5.7.3.3", &du), "WintrustAddDefaultForUsage");

    /* WTHelperCertIsSelfSigned */
    PCCERT_CONTEXT root_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der);
    PCCERT_CONTEXT leaf_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der);
    CHECK(root_c && leaf_c, "create root & leaf certs");
    CHECK(WTHelperCertIsSelfSigned(X509_ASN_ENCODING, root_c->pCertInfo), "root is self-signed");
    CHECK(!WTHelperCertIsSelfSigned(X509_ASN_ENCODING, leaf_c->pCertInfo), "leaf is not self-signed");
    CHECK(!WTHelperCertIsSelfSigned(X509_ASN_ENCODING, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "self-signed NULL");
    CertFreeCertificateContext(root_c);
    CertFreeCertificateContext(leaf_c);

    /* WTHelperCertCheckValidSignature & WTHelperGetProvPrivateDataFromChain */
    CRYPT_PROVIDER_DATA pd;
    CRYPT_PROVIDER_SGNR sgnr;
    CRYPT_PROVIDER_PRIVDATA priv;
    memset(&pd, 0, sizeof pd); memset(&sgnr, 0, sizeof sgnr); memset(&priv, 0, sizeof priv);
    pd.cbStruct = sizeof pd; sgnr.cbStruct = sizeof sgnr;
    priv.cbStruct = sizeof priv; priv.gProviderID = custom_act; priv.cbProvData = 4; priv.pvProvData = &flags;
    pd.csSigners = 1; pd.pasSigners = &sgnr;
    pd.csProvPrivData = 1; pd.pasProvPrivData = &priv;
    CHECK(WTHelperCertCheckValidSignature(&pd) == S_OK, "WTHelperCertCheckValidSignature ok");
    CHECK(WTHelperGetProvPrivateDataFromChain(&pd, &custom_act) == &priv, "GetProvPrivateDataFromChain found");
    CHECK(WTHelperGetProvPrivateDataFromChain(&pd, &a0) == NULL, "GetProvPrivateDataFromChain missing");
    pd.csSigners = 0; pd.pasSigners = NULL;
    CHECK(WTHelperCertCheckValidSignature(&pd) == (HRESULT)TRUST_E_NOSIGNATURE, "CheckValidSignature no signer");
    CHECK(WTHelperCertCheckValidSignature(NULL) == E_INVALIDARG, "CheckValidSignature NULL");

    /* softpub.dll exports & System32 image presence */
    HMODULE sp = LoadLibraryA("softpub.dll");
    CHECK(sp != NULL, "LoadLibrary(softpub.dll)");
    static const char *const sp_exports[] = {
        "SoftpubInitialize", "SoftpubLoadMessage", "SoftpubLoadSignature", "SoftpubCheckCert",
        "SoftpubDefCertInit", "SoftpubCleanup", "SoftpubAuthenticode", "SoftpubDumpStructure",
        "HTTPSCertificateTrust", "HTTPSFinalProv", "GenericChainCertificateTrust", "GenericChainFinalProv",
        "DriverInitializePolicy", "DriverFinalPolicy", "DriverCleanupPolicy", "OpenPersonalTrustDBDialog",
    };
    for (unsigned i = 0; i < sizeof sp_exports / sizeof sp_exports[0]; i++)
        CHECK(sp && GetProcAddress(sp, sp_exports[i]) != NULL, "softpub export %s", sp_exports[i]);
    if (sp) {
        HRESULT (WINAPI *pInit)(CRYPT_PROVIDER_DATA *) = (void *)GetProcAddress(sp, "SoftpubInitialize");
        HRESULT (WINAPI *pClean)(CRYPT_PROVIDER_DATA *) = (void *)GetProcAddress(sp, "SoftpubCleanup");
        CHECK(pInit(&pd) == S_FALSE, "SoftpubInitialize");
        WT_EXPECT_AV(pInit(NULL), "SoftpubInitialize(NULL) -> AV");
        CHECK(pClean(&pd) == S_OK, "SoftpubCleanup");
        WT_EXPECT_AV(pClean(NULL), "SoftpubCleanup(NULL) -> AV");
        FreeLibrary(sp);
    }
}

/* ---- Test 5: cryptnet.dll ---- */
static BOOL g_cancel_flag = FALSE;
static BOOL WINAPI test_cancel_cb(DWORD flags, void *arg)
{
    (void)flags;
    return *(BOOL *)arg;
}

static PCCERT_CONTEXT make_cert_with_urls(WORD port)
{
    BYTE subj_buf[256]; DWORD subj_len = sizeof subj_buf;
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=Cryptnet Test Cert", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_buf };

    WCHAR cdp_url[128], ocsp_url[128], ca_url[128];
    swprintf(cdp_url, 128, L"http://127.0.0.1:%u/test.crl", (unsigned)port);
    swprintf(ocsp_url, 128, L"http://127.0.0.1:%u/ocsp", (unsigned)port);
    swprintf(ca_url, 128, L"http://127.0.0.1:%u/cert.cer", (unsigned)port);

    CERT_ALT_NAME_ENTRY cdp_entry;
    memset(&cdp_entry, 0, sizeof cdp_entry);
    cdp_entry.dwAltNameChoice = CERT_ALT_NAME_URL;
    cdp_entry.pwszURL = cdp_url;
    CRL_DIST_POINT dp;
    memset(&dp, 0, sizeof dp);
    dp.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
    dp.DistPointName.FullName.cAltEntry = 1;
    dp.DistPointName.FullName.rgAltEntry = &cdp_entry;
    CRL_DIST_POINTS_INFO dpi = { 1, &dp };
    BYTE cdp_der[512]; DWORD cdp_len = sizeof cdp_der;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dpi, 0, NULL, cdp_der, &cdp_len))
        return NULL;

    CERT_ACCESS_DESCRIPTION aia_descs[2];
    memset(aia_descs, 0, sizeof aia_descs);
    aia_descs[0].pszAccessMethod = (LPSTR)szOID_PKIX_OCSP;
    aia_descs[0].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
    aia_descs[0].AccessLocation.pwszURL = ocsp_url;
    aia_descs[1].pszAccessMethod = (LPSTR)szOID_PKIX_CA_ISSUERS;
    aia_descs[1].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
    aia_descs[1].AccessLocation.pwszURL = ca_url;
    CERT_AUTHORITY_INFO_ACCESS aia = { 2, aia_descs };
    BYTE aia_der[512]; DWORD aia_len = sizeof aia_der;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, 0, NULL, aia_der, &aia_len))
        return NULL;

    CERT_EXTENSION ext_arr[2] = {
        { (LPSTR)szOID_CRL_DIST_POINTS, FALSE, { cdp_len, cdp_der } },
        { (LPSTR)szOID_AUTHORITY_INFO_ACCESS, FALSE, { aia_len, aia_der } },
    };
    CERT_EXTENSIONS exts = { 2, ext_arr };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, &exts);
}

static void test_cryptnet(const WCHAR *tmp_dir)
{
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "LoadLibrary(cryptnet.dll)");
    if (!cn) return;

    BOOL (WINAPI *pGetObjectUrl)(LPCSTR, LPVOID, DWORD, PCRYPT_URL_ARRAY, DWORD *, PCRYPT_URL_INFO, DWORD *, LPVOID) = (void *)GetProcAddress(cn, "CryptGetObjectUrl");
    BOOL (WINAPI *pRetrW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, PCRYPT_CREDENTIALS, LPVOID, PCRYPT_RETRIEVE_AUX_INFO) = (void *)GetProcAddress(cn, "CryptRetrieveObjectByUrlW");
    BOOL (WINAPI *pRetrA)(LPCSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, PCRYPT_CREDENTIALS, LPVOID, PCRYPT_RETRIEVE_AUX_INFO) = (void *)GetProcAddress(cn, "CryptRetrieveObjectByUrlA");
    BOOL (WINAPI *pInstCancel)(PFN_CRYPT_CANCEL_RETRIEVAL, const void *, DWORD, void *) = (void *)GetProcAddress(cn, "CryptInstallCancelRetrieval");
    BOOL (WINAPI *pUninstCancel)(DWORD, void *) = (void *)GetProcAddress(cn, "CryptUninstallCancelRetrieval");
    BOOL (WINAPI *pCancelAsync)(HCRYPTASYNC) = (void *)GetProcAddress(cn, "CryptCancelAsyncRetrieval");
    BOOL (WINAPI *pGetTimeValid)(LPCSTR, LPVOID, PCCERT_CONTEXT, LPFILETIME, DWORD, DWORD, LPVOID *, PCRYPT_CREDENTIALS, PCRYPT_GET_TIME_VALID_OBJECT_EXTRA_INFO) = (void *)GetProcAddress(cn, "CryptGetTimeValidObject");
    BOOL (WINAPI *pFlushTimeValid)(LPCSTR, LPVOID, PCCERT_CONTEXT, DWORD, LPVOID) = (void *)GetProcAddress(cn, "CryptFlushTimeValidObject");
    BOOL (WINAPI *pVerifyRev)(DWORD, DWORD, DWORD, void **, DWORD, PCERT_REVOCATION_PARA, PCERT_REVOCATION_STATUS) = (void *)GetProcAddress(cn, "CertDllVerifyRevocation");
    CHECK(pGetObjectUrl && pRetrW && pRetrA && pInstCancel && pUninstCancel && pCancelAsync && pGetTimeValid && pFlushTimeValid && pVerifyRev, "all cryptnet exports");

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    LoopbackHttp srv;
    HANDLE srv_th = NULL;
    CHECK(start_http_server(&srv, &srv_th), "start loopback HTTP server");

    /* 1. CryptGetObjectUrl on cert with CDP + AIA (OCSP + CA Issuers) */
    PCCERT_CONTEXT url_cert = make_cert_with_urls(srv.port);
    CHECK(url_cert != NULL, "make_cert_with_urls");
    if (url_cert) {
        DWORD cb_arr = 0, cb_info = 0;
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, (void *)url_cert, CRYPT_GET_URL_FROM_EXTENSION,
                            NULL, &cb_arr, NULL, &cb_info, NULL) && cb_arr > sizeof(CRYPT_URL_ARRAY) && cb_info >= sizeof(CRYPT_URL_INFO),
              "CryptGetObjectUrl CDP size");
        /* Too-small buffer -> ERROR_MORE_DATA */
        BYTE small_b[8]; DWORD sm = 4;
        CHECK(!pGetObjectUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, (void *)url_cert, CRYPT_GET_URL_FROM_EXTENSION,
                             (PCRYPT_URL_ARRAY)small_b, &sm, NULL, NULL, NULL) && GetLastError() == ERROR_MORE_DATA && sm == cb_arr,
              "CryptGetObjectUrl ERROR_MORE_DATA");
        CRYPT_URL_ARRAY *arr = (CRYPT_URL_ARRAY *)calloc(1, cb_arr);
        CRYPT_URL_INFO *uinfo = (CRYPT_URL_INFO *)calloc(1, cb_info);
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, (void *)url_cert, CRYPT_GET_URL_FROM_EXTENSION,
                            arr, &cb_arr, uinfo, &cb_info, NULL) && arr->cUrl == 1 && wcsstr(arr->rgwszUrl[0], L"/test.crl") != NULL &&
              uinfo->cGroup == 1 && uinfo->rgcGroupEntry[0] == 1, "CryptGetObjectUrl CDP fill");
        free(arr); free(uinfo);

        /* OCSP */
        cb_arr = 0;
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_OCSP, (void *)url_cert, 0, NULL, &cb_arr, NULL, NULL, NULL) && cb_arr > 0, "OCSP size");
        arr = (CRYPT_URL_ARRAY *)calloc(1, cb_arr);
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_OCSP, (void *)url_cert, 0, arr, &cb_arr, NULL, NULL, NULL) &&
              arr->cUrl == 1 && wcsstr(arr->rgwszUrl[0], L"/ocsp") != NULL, "OCSP URL");
        free(arr);

        /* CA Issuers */
        cb_arr = 0;
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_ISSUER, (void *)url_cert, 0, NULL, &cb_arr, NULL, NULL, NULL) && cb_arr > 0, "Issuer size");
        arr = (CRYPT_URL_ARRAY *)calloc(1, cb_arr);
        CHECK(pGetObjectUrl(URL_OID_CERTIFICATE_ISSUER, (void *)url_cert, 0, arr, &cb_arr, NULL, NULL, NULL) &&
              arr->cUrl == 1 && wcsstr(arr->rgwszUrl[0], L"/cert.cer") != NULL, "Issuer URL");
        free(arr);
    }

    /* 1b. H3: CryptGetObjectUrl(URL_OID_CTL_ISSUER) on a real CTL with AIA extension + crafted FILETIME AIA */
    {
        WCHAR ctl_aia_url[128];
        swprintf(ctl_aia_url, 128, L"http://127.0.0.1:%u/ctl_issuer.cer", (unsigned)srv.port);
        CERT_ACCESS_DESCRIPTION cad;
        memset(&cad, 0, sizeof cad);
        cad.pszAccessMethod = (LPSTR)"1.3.6.1.5.5.7.48.2"; /* szOID_PKIX_CA_ISSUERS */
        cad.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
        cad.AccessLocation.pwszURL = ctl_aia_url;
        CERT_AUTHORITY_INFO_ACCESS aia_s = { 1, &cad };
        BYTE aia_der[256]; DWORD aia_len = sizeof aia_der;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia_s, 0, NULL, aia_der, &aia_len),
              "H3: encode CTL AIA");

        char *usage_oid = (char *)"1.3.6.1.4.1.311.12.1.1";
        CERT_EXTENSION ext;
        memset(&ext, 0, sizeof ext);
        ext.pszObjId = (LPSTR)"1.3.6.1.5.5.7.1.1"; /* szOID_AUTHORITY_INFO_ACCESS */
        ext.Value.cbData = aia_len;
        ext.Value.pbData = aia_der;
        CTL_INFO ci_ctl;
        memset(&ci_ctl, 0, sizeof ci_ctl);
        ci_ctl.dwVersion = CTL_V1;
        ci_ctl.SubjectUsage.cUsageIdentifier = 1;
        ci_ctl.SubjectUsage.rgpszUsageIdentifier = &usage_oid;
        ci_ctl.SubjectAlgorithm.pszObjId = (LPSTR)"1.3.6.1.4.1.311.12.1.2";
        GetSystemTimeAsFileTime(&ci_ctl.ThisUpdate);
        ci_ctl.cExtension = 1;
        ci_ctl.rgExtension = &ext;
        BYTE ctl_der[1024]; DWORD ctl_len = sizeof ctl_der;
        CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, &ci_ctl, 0, NULL, ctl_der, &ctl_len), "H3: encode CTL_INFO");
        BYTE *p7_ctl = NULL; DWORD p7_ctl_len = 0;
        CHECK(sign_ctl_der_with_pfx(ctl_der, ctl_len, &p7_ctl, &p7_ctl_len), "H3: sign CTL");
        if (p7_ctl) {
            PCCTL_CONTEXT ctl_ctx = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, p7_ctl, p7_ctl_len);
            CHECK(ctl_ctx != NULL, "H3: CertCreateCTLContext");
            if (ctl_ctx) {
                DWORD cb_u = 0;
                CHECK(pGetObjectUrl(URL_OID_CTL_ISSUER, (void *)ctl_ctx, CRYPT_GET_URL_FROM_EXTENSION,
                                    NULL, &cb_u, NULL, NULL, NULL) && cb_u > sizeof(CRYPT_URL_ARRAY),
                      "H3: URL_OID_CTL_ISSUER size");
                CRYPT_URL_ARRAY *uarr = (CRYPT_URL_ARRAY *)calloc(1, cb_u);
                CHECK(pGetObjectUrl(URL_OID_CTL_ISSUER, (void *)ctl_ctx, CRYPT_GET_URL_FROM_EXTENSION,
                                    uarr, &cb_u, NULL, NULL, NULL) && uarr->cUrl == 1 &&
                      !wcscmp(uarr->rgwszUrl[0], ctl_aia_url), "H3: URL_OID_CTL_ISSUER URL match");
                free(uarr);
                CertFreeCTLContext(ctl_ctx);
            }
            free(p7_ctl);
        }

        /* H3 negative: crafted CTL placing UTCTime inside AIA extension must NOT crash/OOB */
        FILETIME ft_craft; GetSystemTimeAsFileTime(&ft_craft);
        BYTE time_der[64]; DWORD time_len = sizeof time_der;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CHOICE_OF_TIME, &ft_craft, 0, NULL, time_der, &time_len)) {
            ext.Value.cbData = time_len; ext.Value.pbData = time_der;
            ctl_len = sizeof ctl_der;
            if (CryptEncodeObjectEx(X509_ASN_ENCODING, PKCS_CTL, &ci_ctl, 0, NULL, ctl_der, &ctl_len) &&
                sign_ctl_der_with_pfx(ctl_der, ctl_len, &p7_ctl, &p7_ctl_len)) {
                PCCTL_CONTEXT bad_ctl = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, p7_ctl, p7_ctl_len);
                if (bad_ctl) {
                    DWORD cb_u = 0;
                    CHECK(!pGetObjectUrl(URL_OID_CTL_ISSUER, (void *)bad_ctl, CRYPT_GET_URL_FROM_EXTENSION,
                                         NULL, &cb_u, NULL, NULL, NULL) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
                          "H3: crafted UTCTime in AIA rejected cleanly");
                    CertFreeCTLContext(bad_ctl);
                }
                free(p7_ctl);
            }
        }
    }

    /* Cert without CDP -> CRYPT_E_NOT_FOUND */
    PCCERT_CONTEXT plain_cert = CertCreateCertificateContext(X509_ASN_ENCODING, fx_root_der, sizeof fx_root_der);
    DWORD cb0 = 0;
    CHECK(!pGetObjectUrl(URL_OID_CERTIFICATE_CRL_DIST_POINT, (void *)plain_cert, 0, NULL, &cb0, NULL, NULL, NULL) &&
          GetLastError() == (DWORD)CRYPT_E_NOT_FOUND, "no CDP -> CRYPT_E_NOT_FOUND");
    CertFreeCertificateContext(plain_cert);

    /* 2. CryptRetrieveObjectByUrlW/A over file:// */
    WCHAR cer_file[MAX_PATH], crl_file[MAX_PATH], file_url_w[MAX_PATH + 32];
    swprintf(cer_file, MAX_PATH, L"%ls\\cn_root.cer", tmp_dir);
    swprintf(crl_file, MAX_PATH, L"%ls\\cn_inter.crl", tmp_dir);
    CHECK(write_all(cer_file, fx_root_der, sizeof fx_root_der), "write cn_root.cer");
    CHECK(write_all(crl_file, fx_inter_crl, sizeof fx_inter_crl), "write cn_inter.crl");

    /* Build file:///C:/... URL */
    swprintf(file_url_w, MAX_PATH + 32, L"file:///%ls", cer_file);
    for (WCHAR *p = file_url_w; *p; p++) if (*p == L'\\') *p = L'/';
    PCCERT_CONTEXT fetched_cert = NULL;
    CHECK(pRetrW(file_url_w, CONTEXT_OID_CERTIFICATE, 0, 5000, (void **)&fetched_cert, NULL, NULL, NULL, NULL) && fetched_cert != NULL &&
          fetched_cert->cbCertEncoded == sizeof fx_root_der, "file:// cert retrieval");
    if (fetched_cert) CertFreeCertificateContext(fetched_cert);

    /* file:// raw blob */
    CRYPT_BLOB_ARRAY *ba = NULL;
    CHECK(pRetrW(file_url_w, NULL, 0, 5000, (void **)&ba, NULL, NULL, NULL, NULL) && ba != NULL &&
          ba->cBlob == 1 && ba->rgBlob[0].cbData == sizeof fx_root_der && !memcmp(ba->rgBlob[0].pbData, fx_root_der, sizeof fx_root_der),
          "file:// raw blob array");
    if (ba) CryptMemFree(ba);

    /* file:// CRL via A-variant */
    char file_url_a[MAX_PATH + 32];
    swprintf(file_url_w, MAX_PATH + 32, L"file:///%ls", crl_file);
    for (WCHAR *p = file_url_w; *p; p++) if (*p == L'\\') *p = L'/';
    WideCharToMultiByte(CP_ACP, 0, file_url_w, -1, file_url_a, sizeof file_url_a, NULL, NULL);
    PCCRL_CONTEXT fetched_crl = NULL;
    CHECK(pRetrA(file_url_a, CONTEXT_OID_CRL, 0, 5000, (void **)&fetched_crl, NULL, NULL, NULL, NULL) && fetched_crl != NULL &&
          fetched_crl->cbCrlEncoded == sizeof fx_inter_crl, "file:// CRL retrieval (A)");
    if (fetched_crl) CertFreeCRLContext(fetched_crl);

    /* H4: file:// security rejections (bare Unix paths, %00 NUL byte, N3 NULL zeroing) */
    {
        void *out_bad = (void *)(ULONG_PTR)0xDEADBEEF;
        CHECK(!pRetrW(L"file:///etc/passwd", NULL, 0, 5000, &out_bad, NULL, NULL, NULL, NULL) && out_bad == NULL,
              "H4: reject bare Unix file:///etc/passwd");
        out_bad = (void *)(ULONG_PTR)0xDEADBEEF;
        CHECK(!pRetrW(L"file://localhost/etc/passwd", NULL, 0, 5000, &out_bad, NULL, NULL, NULL, NULL) && out_bad == NULL,
              "H4: reject file://localhost/etc/passwd");
        out_bad = (void *)(ULONG_PTR)0xDEADBEEF;
        CHECK(!pRetrW(L"file:///C:/foo%00bar", NULL, 0, 5000, &out_bad, NULL, NULL, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER && out_bad == NULL, "H4: reject %00 in file:// URL");
        out_bad = (void *)(ULONG_PTR)0xDEADBEEF;
        CHECK(!pRetrA(NULL, NULL, 0, 5000, &out_bad, NULL, NULL, NULL, NULL) && out_bad == NULL,
              "N3: CryptRetrieveObjectByUrlA(NULL) zeroes *ppvObject");
    }

    /* 3. Loopback HTTP retrieval + caching + CRYPT_DONT_CACHE_RESULT + CRYPT_CACHE_ONLY_RETRIEVAL */
    WCHAR http_cert[128], http_nocache[128], http_raw[128], http_404[128];
    char http_crl_a[128];
    swprintf(http_cert, 128, L"http://127.0.0.1:%u/cert.cer", (unsigned)srv.port);
    swprintf(http_nocache, 128, L"http://127.0.0.1:%u/nocache.cer", (unsigned)srv.port);
    swprintf(http_raw, 128, L"http://127.0.0.1:%u/raw.bin", (unsigned)srv.port);
    swprintf(http_404, 128, L"http://127.0.0.1:%u/no_such_404", (unsigned)srv.port);
    snprintf(http_crl_a, sizeof http_crl_a, "http://127.0.0.1:%u/test.crl", (unsigned)srv.port);

    /* Fetch cert without polluting persistent cache (L6), and test caching on /test.crl which step 4 flushes cleanly */
    CRYPT_RETRIEVE_AUX_INFO aux;
    memset(&aux, 0, sizeof aux); aux.cbSize = sizeof aux;
    fetched_cert = NULL;
    CHECK(pRetrW(http_cert, CONTEXT_OID_CERTIFICATE, CRYPT_WIRE_ONLY_RETRIEVAL | CRYPT_DONT_CACHE_RESULT, 5000,
                 (void **)&fetched_cert, NULL, NULL, NULL, &aux) &&
          fetched_cert != NULL && aux.dwHttpStatusCode == 200 && srv.hits_cert == 1, "HTTP cert wire fetch");
    if (fetched_cert) CertFreeCertificateContext(fetched_cert);

    /* L6: HTTP 404 reports dwHttpStatusCode == 404 */
    memset(&aux, 0, sizeof aux); aux.cbSize = sizeof aux;
    fetched_cert = NULL;
    CHECK(!pRetrW(http_404, CONTEXT_OID_CERTIFICATE, CRYPT_WIRE_ONLY_RETRIEVAL | CRYPT_DONT_CACHE_RESULT, 5000,
                  (void **)&fetched_cert, NULL, NULL, NULL, &aux) && aux.dwHttpStatusCode == 404, "L6: HTTP 404 status code");

    /* M3: dwMaxUrlRetrievalByteCount smaller than payload fails */
    memset(&aux, 0, sizeof aux); aux.cbSize = sizeof aux; aux.dwMaxUrlRetrievalByteCount = 4;
    ba = NULL;
    CHECK(!pRetrW(http_raw, NULL, CRYPT_DONT_CACHE_RESULT, 5000, (void **)&ba, NULL, NULL, NULL, &aux) && ba == NULL,
          "M3: dwMaxUrlRetrievalByteCount enforced");

    /* Fetch with CRYPT_DONT_CACHE_RESULT, then CRYPT_CACHE_ONLY_RETRIEVAL must fail */
    fetched_cert = NULL;
    CHECK(pRetrW(http_nocache, CONTEXT_OID_CERTIFICATE, CRYPT_DONT_CACHE_RESULT | CRYPT_WIRE_ONLY_RETRIEVAL, 5000,
                 (void **)&fetched_cert, NULL, NULL, NULL, NULL) && fetched_cert != NULL && srv.hits_nocache == 1, "HTTP nocache fetch");
    if (fetched_cert) CertFreeCertificateContext(fetched_cert);
    fetched_cert = NULL;
    CHECK(!pRetrW(http_nocache, CONTEXT_OID_CERTIFICATE, CRYPT_CACHE_ONLY_RETRIEVAL, 5000,
                  (void **)&fetched_cert, NULL, NULL, NULL, NULL) && fetched_cert == NULL, "nocache url not in cache");

    /* Raw blob over HTTP */
    ba = NULL;
    CHECK(pRetrW(http_raw, NULL, CRYPT_DONT_CACHE_RESULT, 5000, (void **)&ba, NULL, NULL, NULL, NULL) && ba != NULL &&
          ba->cBlob == 1 && ba->rgBlob[0].cbData == sizeof g_raw_payload - 1 &&
          !memcmp(ba->rgBlob[0].pbData, g_raw_payload, sizeof g_raw_payload - 1), "HTTP raw blob");
    if (ba) CryptMemFree(ba);

    /* CRL over HTTP (A): wire fetch populates cache, then CRYPT_CACHE_ONLY_RETRIEVAL hits without server hit */
    fetched_crl = NULL;
    CHECK(pRetrA(http_crl_a, CONTEXT_OID_CRL, CRYPT_WIRE_ONLY_RETRIEVAL, 5000, (void **)&fetched_crl, NULL, NULL, NULL, NULL) &&
          fetched_crl != NULL && srv.hits_crl == 1, "HTTP CRL wire fetch (A)");
    if (fetched_crl) CertFreeCRLContext(fetched_crl);
    fetched_crl = NULL;
    CHECK(pRetrA(http_crl_a, CONTEXT_OID_CRL, CRYPT_CACHE_ONLY_RETRIEVAL, 5000, (void **)&fetched_crl, NULL, NULL, NULL, NULL) &&
          fetched_crl != NULL && srv.hits_crl == 1, "HTTP CRL cache-only hit (hits=%ld)", srv.hits_crl);
    if (fetched_crl) CertFreeCRLContext(fetched_crl);

    /* 4. CryptGetTimeValidObject (including M3 CRYPT_RETRIEVE_MULTIPLE_OBJECTS safety) & CryptFlushTimeValidObject */
    if (url_cert) {
        PCCRL_CONTEXT tv_crl = NULL;
        CHECK(pGetTimeValid(TIME_VALID_OID_GET_CRL_FROM_CERT, (void *)url_cert, NULL, NULL,
                            CRYPT_DONT_CHECK_TIME_VALIDITY | CRYPT_RETRIEVE_MULTIPLE_OBJECTS, 5000,
                            (void **)&tv_crl, NULL, NULL) && tv_crl != NULL &&
              tv_crl->cbCrlEncoded == sizeof fx_inter_crl, "M3: CryptGetTimeValidObject CRL (strips multi-obj flag)");
        if (tv_crl) CertFreeCRLContext(tv_crl);
        CHECK(pFlushTimeValid(TIME_VALID_OID_FLUSH_CRL_FROM_CERT, (void *)url_cert, NULL, 0, NULL), "CryptFlushTimeValidObject");
        /* After flush, cache-only retrieval of /test.crl must miss */
        fetched_crl = NULL;
        CHECK(!pRetrA(http_crl_a, CONTEXT_OID_CRL, CRYPT_CACHE_ONLY_RETRIEVAL, 5000, (void **)&fetched_crl, NULL, NULL, NULL, NULL),
              "after flush cache-only misses");
    }

    /* 5. Cancel retrieval APIs */
    g_cancel_flag = TRUE;
    CHECK(pInstCancel(test_cancel_cb, &g_cancel_flag, 0, NULL), "CryptInstallCancelRetrieval");
    CHECK(!pInstCancel(test_cancel_cb, &g_cancel_flag, 0, NULL) && GetLastError() == ERROR_ALREADY_EXISTS, "double install rejected");
    fetched_cert = NULL;
    CHECK(!pRetrW(http_cert, CONTEXT_OID_CERTIFICATE, 0, 5000, (void **)&fetched_cert, NULL, NULL, NULL, NULL) &&
          GetLastError() == ERROR_CANCELLED, "retrieval cancelled by callback");
    CHECK(pUninstCancel(0, NULL), "CryptUninstallCancelRetrieval");
    CHECK(pCancelAsync((HCRYPTASYNC)(ULONG_PTR)1), "CryptCancelAsyncRetrieval");
    CHECK(!pCancelAsync(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptCancelAsyncRetrieval NULL");

    /* 6. CertDllVerifyRevocation (M1 cache-only 0x2, L1 chain flag, rgCertStore, unverified CRL rejection) */
    HCERTSTORE crl_st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(crl_st && CertAddEncodedCRLToStore(crl_st, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "add CRL to store");
    PCCERT_CONTEXT good_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der);
    PCCERT_CONTEXT rev_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_rev_der, sizeof fx_rev_der);
    PCCERT_CONTEXT iss_c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_inter_der, sizeof fx_inter_der);
    CERT_REVOCATION_PARA rp;
    memset(&rp, 0, sizeof rp);
    rp.cbSize = sizeof rp;
    rp.pIssuerCert = iss_c;
    rp.hCrlStore = crl_st;
    /* Use CRL's own ThisUpdate so validity check passes regardless of wall clock */
    PCCRL_CONTEXT crl_ctx = CertEnumCRLsInStore(crl_st, NULL);
    FILETIME ft_use = crl_ctx->pCrlInfo->ThisUpdate;
    rp.pftTimeToUse = &ft_use;
    CERT_REVOCATION_STATUS rs;
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    void *ctx1[1] = { (void *)good_c };
    CHECK(pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx1, 0, &rp, &rs) && rs.dwError == 0,
          "CertDllVerifyRevocation non-revoked cert (err=%#lx)", rs.dwError);
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    void *ctx2[1] = { (void *)rev_c };
    CHECK(!pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx2, 0, &rp, &rs) && rs.dwError == (DWORD)CRYPT_E_REVOKED,
          "CertDllVerifyRevocation revoked cert (err=%#lx)", rs.dwError);

    /* L1: pIssuerCert=NULL with no issuer anywhere must NOT accept unverified CRL */
    rp.pIssuerCert = NULL;
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    CHECK(!pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx1, 0, &rp, &rs) &&
          rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE, "L1: unverified CRL without issuer -> offline");

    /* L1: CERT_VERIFY_REV_CHAIN_FLAG (0x1) resolves issuer from rgpvContext[i + 1] */
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    void *chain_rev[2] = { (void *)rev_c, (void *)iss_c };
    CHECK(!pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 2, chain_rev, CERT_VERIFY_REV_CHAIN_FLAG, &rp, &rs) &&
          rs.dwIndex == 0 && rs.dwError == (DWORD)CRYPT_E_REVOKED, "L1: CERT_VERIFY_REV_CHAIN_FLAG detects revoked leaf");

    /* L1: rgCertStore supplies both issuer cert and CRL */
    HCERTSTORE combo_st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(combo_st && CertAddCertificateContextToStore(combo_st, iss_c, CERT_STORE_ADD_REPLACE_EXISTING, NULL) &&
          CertAddEncodedCRLToStore(combo_st, X509_ASN_ENCODING, fx_inter_crl, sizeof fx_inter_crl, CERT_STORE_ADD_REPLACE_EXISTING, NULL),
          "L1: populate rgCertStore");
    CERT_REVOCATION_PARA rp_rg;
    memset(&rp_rg, 0, sizeof rp_rg);
    rp_rg.cbSize = sizeof rp_rg;
    rp_rg.cCertStore = 1;
    rp_rg.rgCertStore = &combo_st;
    rp_rg.pftTimeToUse = &ft_use;
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    CHECK(pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx1, 0, &rp_rg, &rs) && rs.dwError == 0,
          "L1: rgCertStore issuer+CRL check succeeds");
    CertCloseStore(combo_st, 0);

    /* M1: CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION (0x2) must NOT hit HTTP server after cache flush */
    if (url_cert) {
        LONG hits_before = srv.hits_crl;
        CERT_REVOCATION_PARA rp_co;
        memset(&rp_co, 0, sizeof rp_co);
        rp_co.cbSize = sizeof rp_co;
        rp_co.pIssuerCert = iss_c;
        rp_co.pftTimeToUse = &ft_use;
        memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
        void *ctx_u[1] = { (void *)url_cert };
        CHECK(!pVerifyRev(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx_u, CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, &rp_co, &rs) &&
              rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE && srv.hits_crl == hits_before,
              "M1: CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION (0x2) makes no wire request (hits %ld -> %ld)", hits_before, srv.hits_crl);
        CertFreeCertificateContext(url_cert);
    }

    if (crl_ctx) CertFreeCRLContext(crl_ctx);
    CertFreeCertificateContext(good_c);
    CertFreeCertificateContext(rev_c);
    CertFreeCertificateContext(iss_c);
    CertCloseStore(crl_st, 0);

    stop_http_server(&srv, srv_th);
    WSACleanup();
    DeleteFileW(cer_file); DeleteFileW(crl_file);
    FreeLibrary(cn);
}

/* ---- Test 6: cryptdlg.dll & System32 stub images ---- */
static void test_cryptdlg_and_stubs(void)
{
    HMODULE cd = LoadLibraryA("cryptdlg.dll");
    CHECK(cd != NULL, "LoadLibrary(cryptdlg.dll)");
    if (!cd) return;

    DWORD (WINAPI *pFriendlyW)(PCCERT_CONTEXT, LPWSTR, DWORD) = (void *)GetProcAddress(cd, "GetFriendlyNameOfCertW");
    DWORD (WINAPI *pFriendlyA)(PCCERT_CONTEXT, LPSTR, DWORD) = (void *)GetProcAddress(cd, "GetFriendlyNameOfCertA");
    BOOL (WINAPI *pViewW)(CERT_VIEWPROPERTIES_STRUCT_W_T *) = (void *)GetProcAddress(cd, "CertViewPropertiesW");
    BOOL (WINAPI *pViewA)(CERT_VIEWPROPERTIES_STRUCT_A_T *) = (void *)GetProcAddress(cd, "CertViewPropertiesA");
    HRESULT (WINAPI *pTrustInit)(CRYPT_PROVIDER_DATA *) = (void *)GetProcAddress(cd, "CertTrustInit");
    BOOL (WINAPI *pTrustPolicy)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD) = (void *)GetProcAddress(cd, "CertTrustCertPolicy");
    HRESULT (WINAPI *pTrustFinal)(CRYPT_PROVIDER_DATA *) = (void *)GetProcAddress(cd, "CertTrustFinalPolicy");
    HRESULT (WINAPI *pTrustClean)(CRYPT_PROVIDER_DATA *) = (void *)GetProcAddress(cd, "CertTrustCleanup");
    BOOL (WINAPI *pFmtVerisign)(DWORD, DWORD, DWORD, void *, LPCSTR, const BYTE *, DWORD, void *, DWORD *) = (void *)GetProcAddress(cd, "FormatVerisignExtension");
    CHECK(pFriendlyW && pFriendlyA && pViewW && pViewA && pTrustInit && pTrustPolicy && pTrustFinal && pTrustClean && pFmtVerisign, "all cryptdlg exports");

    PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der);
    CHECK(c != NULL, "create leaf cert for cryptdlg");
    if (c) {
        /* Fallback to CN */
        DWORD need = pFriendlyW(c, NULL, 0);
        WCHAR wbuf[256] = { 0 };
        CHECK(need > 1 && pFriendlyW(c, wbuf, 256) == need && wcslen(wbuf) + 1 == need, "GetFriendlyNameOfCertW CN '%ls'", wbuf);
        char abuf[256] = { 0 };
        DWORD needA = pFriendlyA(c, NULL, 0);
        CHECK(needA > 1 && pFriendlyA(c, abuf, 256) == needA && strlen(abuf) + 1 == needA, "GetFriendlyNameOfCertA CN '%s'", abuf);

        /* With CERT_FRIENDLY_NAME_PROP_ID set */
        const WCHAR *fname = L"My Custom Friendly Cert";
        CRYPT_DATA_BLOB fb = { (DWORD)((wcslen(fname) + 1) * sizeof(WCHAR)), (BYTE *)fname };
        CHECK(CertSetCertificateContextProperty(c, CERT_FRIENDLY_NAME_PROP_ID, 0, &fb), "set friendly name prop");
        CHECK(pFriendlyW(c, wbuf, 256) == wcslen(fname) + 1 && !wcscmp(wbuf, fname), "GetFriendlyNameOfCertW prop '%ls'", wbuf);
        CHECK(pFriendlyA(c, abuf, 256) == wcslen(fname) + 1 && !strcmp(abuf, "My Custom Friendly Cert"), "GetFriendlyNameOfCertA prop '%s'", abuf);

        /* NULL cert */
        CHECK(pFriendlyW(NULL, wbuf, 256) == 1 && wbuf[0] == 0, "GetFriendlyNameOfCertW NULL");
        CHECK(pFriendlyA(NULL, abuf, 256) == 1 && abuf[0] == 0, "GetFriendlyNameOfCertA NULL");

        /* H5: CertViewPropertiesW / A exact Windows SDK ABI size (x64: 160, i386: 88) */
        CHECK(sizeof(CERT_VIEWPROPERTIES_STRUCT_W_T) == (sizeof(void *) == 8 ? 160 : 88),
              "H5: CERT_VIEWPROPERTIES_STRUCT_W ABI size=%zu", sizeof(CERT_VIEWPROPERTIES_STRUCT_W_T));
        CERT_VIEWPROPERTIES_STRUCT_W_T vw;
        memset(&vw, 0, sizeof vw);
        CHECK(!pViewW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CertViewPropertiesW NULL");
        CHECK(!pViewW(&vw) && GetLastError() == ERROR_INVALID_PARAMETER, "CertViewPropertiesW dwSize=0");
        if (sizeof(void *) == 8) {
            vw.dwSize = 152; vw.pCertContext = c;
            CHECK(!pViewW(&vw) && GetLastError() == ERROR_INVALID_PARAMETER, "H5: old Wine 152-byte size rejected on x64");
        }
        vw.dwSize = sizeof vw; vw.pCertContext = c;
        CHECK(!pViewW(&vw) && GetLastError() == ERROR_CANCELLED, "CertViewPropertiesW valid non-interactive");

        CERT_VIEWPROPERTIES_STRUCT_A_T va;
        memset(&va, 0, sizeof va); va.dwSize = sizeof va; va.pCertContext = c;
        CHECK(!pViewA(&va) && GetLastError() == ERROR_CANCELLED, "CertViewPropertiesA valid non-interactive");
        CertFreeCertificateContext(c);
    }

    /* CertTrust* (including N2 step 30 and L4 countersigner) */
    CRYPT_PROVIDER_DATA pd;
    CRYPT_PROVIDER_SGNR sg, csg;
    DWORD steps[38];
    memset(&pd, 0, sizeof pd); memset(&sg, 0, sizeof sg); memset(&csg, 0, sizeof csg); memset(steps, 0, sizeof steps);
    pd.cbStruct = sizeof pd; sg.cbStruct = sizeof sg; csg.cbStruct = sizeof csg;
    sg.csCounterSigners = 1; sg.pasCounterSigners = &csg;
    pd.csSigners = 1; pd.pasSigners = &sg;
    pd.cdwTrustStepErrors = 38; pd.padwTrustStepErrors = steps;
    steps[0] = 1;
    CHECK(pTrustInit(&pd) == S_OK && pTrustInit(NULL) == E_INVALIDARG, "N2: CertTrustInit ignores step 0");
    steps[30] = 1;
    CHECK(pTrustInit(&pd) == S_FALSE, "N2: CertTrustInit checks step 30 (FINAL_WVTINIT)");
    steps[30] = 0;
    CHECK(pTrustPolicy(&pd, 0, FALSE, 0) && !pTrustPolicy(&pd, 5, FALSE, 0), "CertTrustCertPolicy");
    csg.dwError = TRUST_E_BAD_DIGEST;
    CHECK(!pTrustPolicy(&pd, 0, TRUE, 0), "L4: CertTrustCertPolicy checks countersigner");
    csg.dwError = 0;
    CHECK(pTrustPolicy(&pd, 0, TRUE, 0), "L4: CertTrustCertPolicy countersigner OK");
    CHECK(pTrustFinal(&pd) == S_OK && pTrustClean(&pd) == S_OK, "CertTrustFinalPolicy/Cleanup");

    /* FormatVerisignExtension */
    CERT_POLICY_INFO pi;
    memset(&pi, 0, sizeof pi);
    pi.pszPolicyIdentifier = (LPSTR)"1.2.3.4.5";
    CERT_POLICIES_INFO pis = { 1, &pi };
    BYTE pder[256]; DWORD pder_len = sizeof pder;
    CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_CERT_POLICIES, &pis, 0, NULL, pder, &pder_len), "encode CERT_POLICIES");
    DWORD flen = 0;
    CHECK(pFmtVerisign(X509_ASN_ENCODING, 0, 0, NULL, NULL, pder, pder_len, NULL, &flen) && flen > 4, "FormatVerisignExtension size");
    WCHAR *fbuf = (WCHAR *)calloc(1, flen);
    CHECK(pFmtVerisign(X509_ASN_ENCODING, 0, 0, NULL, NULL, pder, pder_len, fbuf, &flen) && wcsstr(fbuf, L"1.2.3.4.5") != NULL,
          "FormatVerisignExtension text '%ls'", fbuf);
    free(fbuf);
    FreeLibrary(cd);

    /* System32 stub image presence for cryptnet.dll, softpub.dll, cryptdlg.dll */
    WCHAR sysdir[MAX_PATH], dllpath[MAX_PATH];
    CHECK(GetSystemDirectoryW(sysdir, MAX_PATH) > 0, "GetSystemDirectoryW");
    static const WCHAR *const stubs[] = { L"cryptnet.dll", L"softpub.dll", L"cryptdlg.dll" };
    for (unsigned i = 0; i < 3; i++) {
        swprintf(dllpath, MAX_PATH, L"%ls\\%ls", sysdir, stubs[i]);
        DWORD attr = GetFileAttributesW(dllpath);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY), "System32 stub exists: %ls", dllpath);
    }
}

/* ---- Test 7: cryptsp / advapi32 CryptoAPI (Topic 391) ---- */
static void test_cryptsp_capi(void)
{
    HMODULE hsp = LoadLibraryA("cryptsp.dll");
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hsp != NULL && hadv != NULL, "LoadLibrary cryptsp & advapi32");
    if (!hsp || !hadv) { if (hsp) FreeLibrary(hsp); if (hadv) FreeLibrary(hadv); return; }

    typedef BOOL (WINAPI *enum_types_a_t)(DWORD, DWORD *, DWORD, DWORD *, LPSTR, DWORD *);
    typedef BOOL (WINAPI *enum_types_w_t)(DWORD, DWORD *, DWORD, DWORD *, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *hash_skey_t)(HCRYPTHASH, HCRYPTKEY, DWORD);
    typedef BOOL (WINAPI *set_prov_a_t)(LPCSTR, DWORD);
    typedef BOOL (WINAPI *set_prov_w_t)(LPCWSTR, DWORD);
    typedef BOOL (WINAPI *set_prov_ex_a_t)(LPCSTR, DWORD, DWORD *, DWORD);
    typedef BOOL (WINAPI *set_prov_ex_w_t)(LPCWSTR, DWORD, DWORD *, DWORD);

    static const char *const exp_names[] = {
        "CryptEnumProviderTypesA", "CryptEnumProviderTypesW", "CryptHashSessionKey",
        "CryptSetProviderA", "CryptSetProviderW", "CryptSetProviderExA", "CryptSetProviderExW"
    };
    for (unsigned i = 0; i < sizeof(exp_names) / sizeof(exp_names[0]); i++) {
        CHECK(GetProcAddress(hsp, exp_names[i]) != NULL, "cryptsp exports %s", exp_names[i]);
        CHECK(GetProcAddress(hadv, exp_names[i]) != NULL, "advapi32 exports %s", exp_names[i]);
    }

    enum_types_a_t pEnumA = (enum_types_a_t)GetProcAddress(hsp, "CryptEnumProviderTypesA");
    enum_types_w_t pEnumW = (enum_types_w_t)GetProcAddress(hsp, "CryptEnumProviderTypesW");
    hash_skey_t    pHashKey = (hash_skey_t)GetProcAddress(hsp, "CryptHashSessionKey");
    set_prov_a_t   pSetA = (set_prov_a_t)GetProcAddress(hsp, "CryptSetProviderA");
    set_prov_w_t   pSetW = (set_prov_w_t)GetProcAddress(hsp, "CryptSetProviderW");
    set_prov_ex_a_t pSetExA = (set_prov_ex_a_t)GetProcAddress(hsp, "CryptSetProviderExA");
    set_prov_ex_w_t pSetExW = (set_prov_ex_w_t)GetProcAddress(hsp, "CryptSetProviderExW");
    if (!pEnumA || !pEnumW || !pHashKey || !pSetA || !pSetW || !pSetExA || !pSetExW) {
        FreeLibrary(hsp); FreeLibrary(hadv);
        return;
    }

    /* 1. CryptEnumProviderTypesA & W */
    DWORD seen_mask = 0;
    for (DWORD idx = 0; idx < 32; idx++) {
        DWORD ptype = 0, needA = 0, needW = 0;
        SetLastError(0);
        if (!pEnumA(idx, NULL, 0, &ptype, NULL, &needA)) {
            CHECK(GetLastError() == ERROR_NO_MORE_ITEMS, "EnumProviderTypesA end err=%#lx", GetLastError());
            CHECK(idx == 7, "EnumProviderTypesA count=%lu (expected 7)", (unsigned long)idx);
            break;
        }
        CHECK(needA > 1, "EnumProviderTypesA needA=%lu", (unsigned long)needA);
        char abuf[256] = { 0 };
        DWORD tiny = needA - 1;
        SetLastError(0);
        CHECK(!pEnumA(idx, NULL, 0, &ptype, abuf, &tiny) && GetLastError() == ERROR_MORE_DATA && tiny == needA,
              "EnumProviderTypesA ERROR_MORE_DATA");
        DWORD cap = needA;
        CHECK(pEnumA(idx, NULL, 0, &ptype, abuf, &cap) && cap == needA && strlen(abuf) + 1 == needA,
              "EnumProviderTypesA fill idx=%lu type=%lu '%s'", (unsigned long)idx, (unsigned long)ptype, abuf);

        DWORD ptypeW = 0;
        CHECK(pEnumW(idx, NULL, 0, &ptypeW, NULL, &needW) && ptypeW == ptype && needW == needA * 2,
              "EnumProviderTypesW size idx=%lu", (unsigned long)idx);
        WCHAR wbuf[256] = { 0 };
        tiny = needW - 1;
        SetLastError(0);
        CHECK(!pEnumW(idx, NULL, 0, &ptypeW, wbuf, &tiny) && GetLastError() == ERROR_MORE_DATA && tiny == needW,
              "EnumProviderTypesW ERROR_MORE_DATA");
        cap = needW;
        CHECK(pEnumW(idx, NULL, 0, &ptypeW, wbuf, &cap) && cap == needW && (wcslen(wbuf) + 1) * 2 == needW,
              "EnumProviderTypesW fill idx=%lu", (unsigned long)idx);
        if (ptype < 32) seen_mask |= (1u << ptype);
    }
    DWORD want_mask = (1u << PROV_RSA_FULL) | (1u << PROV_RSA_SIG) | (1u << PROV_DSS) |
                      (1u << PROV_RSA_SCHANNEL) | (1u << PROV_DSS_DH) | (1u << PROV_DH_SCHANNEL) | (1u << PROV_RSA_AES);
    CHECK((seen_mask & want_mask) == want_mask, "all 7 CAPI provider types enumerated (mask=%#lx)", (unsigned long)seen_mask);

    /* EnumProviderTypes error cases */
    {
        DWORD ptype = 0, len = 64, dummy = 0;
        SetLastError(0);
        CHECK(!pEnumW(0, &dummy, 0, &ptype, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER, "EnumProviderTypesW reserved");
        SetLastError(0);
        CHECK(!pEnumW(0, NULL, 1, &ptype, NULL, &len) && GetLastError() == (DWORD)NTE_BAD_FLAGS, "EnumProviderTypesW flags");
        SetLastError(0);
        CHECK(!pEnumW(0, NULL, 0, NULL, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER, "EnumProviderTypesW NULL type");
        SetLastError(0);
        CHECK(!pEnumA(0, NULL, 0, &ptype, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "EnumProviderTypesA NULL len");
    }

    /* 2. CryptHashSessionKey (little-endian vs big-endian default, handle & flag validation) */
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "acquire PROV_RSA_AES");
    if (prov) {
        struct { BLOBHEADER hdr; DWORD key_len; BYTE key[16]; } blob;
        blob.hdr.bType = PLAINTEXTKEYBLOB;
        blob.hdr.bVersion = CUR_BLOB_VERSION;
        blob.hdr.reserved = 0;
        blob.hdr.aiKeyAlg = CALG_AES_128;
        blob.key_len = 16;
        for (int i = 0; i < 16; i++) blob.key[i] = (BYTE)(0x10 + i);
        BYTE rev_key[16];
        for (int i = 0; i < 16; i++) rev_key[i] = blob.key[15 - i];

        HCRYPTKEY skey = 0;
        CHECK(CryptImportKey(prov, (const BYTE *)&blob, sizeof blob, 0, 0, &skey) && skey != 0, "import AES-128 key");

        HCRYPTHASH h_le = 0, h_be = 0, h_ref_le = 0, h_ref_be = 0;
        BYTE d_le[32] = { 0 }, d_be[32] = { 0 }, r_le[32] = { 0 }, r_be[32] = { 0 };
        DWORD dl = 32;
        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h_le) && pHashKey(h_le, skey, CRYPT_LITTLE_ENDIAN),
              "CryptHashSessionKey CRYPT_LITTLE_ENDIAN");
        dl = 32; CHECK(CryptGetHashParam(h_le, HP_HASHVAL, d_le, &dl, 0) && dl == 32, "hashval LE");

        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h_ref_le) && CryptHashData(h_ref_le, blob.key, 16, 0), "ref LE");
        dl = 32; CHECK(CryptGetHashParam(h_ref_le, HP_HASHVAL, r_le, &dl, 0) && dl == 32, "ref hashval LE");
        CHECK(memcmp(d_le, r_le, 32) == 0, "CryptHashSessionKey LE matches direct key bytes");

        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h_be) && pHashKey(h_be, skey, 0),
              "CryptHashSessionKey big-endian default");
        dl = 32; CHECK(CryptGetHashParam(h_be, HP_HASHVAL, d_be, &dl, 0) && dl == 32, "hashval BE");

        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h_ref_be) && CryptHashData(h_ref_be, rev_key, 16, 0), "ref BE");
        dl = 32; CHECK(CryptGetHashParam(h_ref_be, HP_HASHVAL, r_be, &dl, 0) && dl == 32, "ref hashval BE");
        CHECK(memcmp(d_be, r_be, 32) == 0 && memcmp(d_be, d_le, 32) != 0,
              "CryptHashSessionKey BE matches reversed key bytes and differs from LE");

        /* Error cases: finalized hash, bad flags, NULL/bogus handles, asymmetric RSA key */
        SetLastError(0);
        CHECK(!pHashKey(h_le, skey, 0) && GetLastError() == (DWORD)NTE_BAD_HASH_STATE, "finalized hash rejected");

        HCRYPTHASH h_err = 0;
        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h_err), "create hash for error checks");
        SetLastError(0);
        CHECK(!pHashKey(0, skey, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL hHash");
        SetLastError(0);
        CHECK(!pHashKey(h_err, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL hKey");
        SetLastError(0);
        CHECK(!pHashKey((HCRYPTHASH)(ULONG_PTR)0x1234, skey, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "bogus hHash");
        SetLastError(0);
        CHECK(!pHashKey(h_err, (HCRYPTKEY)(ULONG_PTR)0x1234, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "bogus hKey");
        SetLastError(0);
        CHECK(!pHashKey(h_err, skey, 2) && GetLastError() == (DWORD)NTE_BAD_FLAGS, "bad flags");

        HCRYPTKEY rsa_k = 0;
        if (CryptGenKey(prov, AT_SIGNATURE, 1024 << 16, &rsa_k) && rsa_k) {
            SetLastError(0);
            CHECK(!pHashKey(h_err, rsa_k, 0) && GetLastError() == (DWORD)NTE_BAD_KEY, "asymmetric RSA key rejected");
            CryptDestroyKey(rsa_k);
        }

        /* M5: non-DATA_ENCRYPT key (e.g. CALG_HMAC) rejected with NTE_BAD_KEY */
        {
            struct { BLOBHEADER hdr; DWORD key_len; BYTE key[16]; } hblob;
            memcpy(&hblob, &blob, sizeof hblob);
            hblob.hdr.aiKeyAlg = CALG_HMAC;
            HCRYPTKEY hmackey = 0;
            if (CryptImportKey(prov, (const BYTE *)&hblob, sizeof hblob, 0, CRYPT_IPSEC_HMAC_KEY, &hmackey) && hmackey) {
                SetLastError(0);
                CHECK(!pHashKey(h_err, hmackey, 0) && GetLastError() == (DWORD)NTE_BAD_KEY,
                      "M5: CALG_HMAC non-encrypt key rejected");
                CryptDestroyKey(hmackey);
            }
        }

        CryptDestroyHash(h_err);
        CryptDestroyHash(h_le); CryptDestroyHash(h_be);
        CryptDestroyHash(h_ref_le); CryptDestroyHash(h_ref_be);
        CryptDestroyKey(skey);
        CryptReleaseContext(prov, 0);
    }

    /* 3. CryptSetProvider{A,W,ExA,ExW} & CryptGetDefaultProvider roundtrip */
    {
        char na[256] = { 0 };
        WCHAR nw[256] = { 0 };
        DWORD len = 0, dummy = 0;

        /* Clean any prior user/machine override (ignore if already absent) */
        pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT);
        pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT);

        /* Win11 26100 (sweep120_win26100_{x64,x86}.tsv S120-NSC-45):
         * absent CRYPT_DELETE_DEFAULT fails ERROR_FILE_NOT_FOUND (2), and
         * CRYPT_USER_DEFAULT set fails ERROR_CALL_NOT_IMPLEMENTED (120). */
        SetLastError(0);
        CHECK(!pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT | CRYPT_DELETE_DEFAULT) &&
              GetLastError() == ERROR_FILE_NOT_FOUND, "absent user delete -> ERROR_FILE_NOT_FOUND");
        SetLastError(0);
        CHECK(!pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT) &&
              GetLastError() == ERROR_FILE_NOT_FOUND, "absent machine delete -> ERROR_FILE_NOT_FOUND");

        SetLastError(0);
        CHECK(!pSetA("Microsoft Base Cryptographic Provider v1.0", PROV_RSA_FULL) &&
              GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "CryptSetProviderA user default -> 120");
        len = sizeof na;
        CHECK(CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, na, &len) &&
              !strcmp(na, "Microsoft Strong Cryptographic Provider"),
              "GetDefaultProviderA remains Strong after failed user set '%s'", na);

        SetLastError(0);
        CHECK(!pSetW(L"Microsoft Enhanced Cryptographic Provider v1.0", PROV_RSA_FULL) &&
              GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "CryptSetProviderW user default -> 120");
        len = sizeof nw;
        CHECK(CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, nw, &len) &&
              !wcscmp(nw, L"Microsoft Strong Cryptographic Provider"),
              "GetDefaultProviderW remains Strong after failed user set");

        /* Machine default roundtrip (HKLM\...\Defaults\Provider Types\Type 001) */
        CHECK(pSetExA("Microsoft Base Cryptographic Provider v1.0", PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT),
              "CryptSetProviderExA machine default");
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                            L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider Types\\Type 001",
                            0, KEY_READ, &hk) == ERROR_SUCCESS && hk != NULL, "H1: HKLM Type 001 key exists");
        if (hk) {
            DWORD rtype = 0, cb = sizeof nw;
            CHECK(RegQueryValueExW(hk, L"Name", NULL, &rtype, (BYTE *)nw, &cb) == ERROR_SUCCESS &&
                  rtype == REG_SZ && !wcscmp(nw, L"Microsoft Base Cryptographic Provider v1.0"),
                  "H1: HKLM Type 001 Name matches");
            RegCloseKey(hk);
        }
        len = sizeof na;
        CHECK(CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, na, &len) &&
              !strcmp(na, "Microsoft Base Cryptographic Provider v1.0"),
              "GetDefaultProviderA machine sees override '%s'", na);
        /* Win11 26100 (S120-NSC-45): CryptAcquireContextW honors HKLM CRYPT_MACHINE_DEFAULT override */
        {
            HCRYPTPROV hp_m = 0;
            char aname[256] = { 0 };
            DWORD alen = sizeof aname;
            CHECK(CryptAcquireContextW(&hp_m, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW honors HKLM override");
            if (hp_m) {
                CHECK(CryptGetProvParam(hp_m, PP_NAME, (BYTE *)aname, &alen, 0) &&
                      !strcmp(aname, "Microsoft Base Cryptographic Provider v1.0"),
                      "CryptAcquireContextW got Base provider '%s'", aname);
                CryptReleaseContext(hp_m, 0);
            }
        }
        /* M4: CryptSetProviderExA ignores unreadable prov_name under CRYPT_DELETE_DEFAULT */
        CHECK(pSetExA((LPCSTR)(ULONG_PTR)0x1, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT),
              "M4: CryptSetProviderExA ignores prov_name under CRYPT_DELETE_DEFAULT");
        SetLastError(0);
        CHECK(!pSetExA(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT | CRYPT_DELETE_DEFAULT) &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
              "second delete machine default -> ERROR_FILE_NOT_FOUND");
        len = sizeof na;
        CHECK(CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, na, &len) &&
              !strcmp(na, "Microsoft Strong Cryptographic Provider"),
              "after machine delete reverts to Strong provider");
        {
            HCRYPTPROV hp_r = 0;
            char aname[256] = { 0 };
            DWORD alen = sizeof aname;
            CHECK(CryptAcquireContextW(&hp_r, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) &&
                  CryptGetProvParam(hp_r, PP_NAME, (BYTE *)aname, &alen, 0) &&
                  !strcmp(aname, "Microsoft Strong Cryptographic Provider"),
                  "CryptAcquireContextW reverts to Strong '%s'", aname);
            if (hp_r) CryptReleaseContext(hp_r, 0);
        }

        /* H2: Registry subkey traversal & missing-Type provider key rejected */
        {
            HKEY h_notype = NULL, h_child = NULL;
            DWORD one = 1;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                                L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\TestNoType391",
                                0, NULL, 0, KEY_WRITE, NULL, &h_notype, NULL) == ERROR_SUCCESS) {
                RegCloseKey(h_notype);
                SetLastError(0);
                CHECK(!pSetExW(L"TestNoType391", PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT) &&
                      GetLastError() == (DWORD)NTE_BAD_PROVIDER, "H2: provider key missing Type rejected");
                RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\TestNoType391");
            }
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                                L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\TestParent391\\Child391",
                                0, NULL, 0, KEY_WRITE, NULL, &h_child, NULL) == ERROR_SUCCESS) {
                RegSetValueExW(h_child, L"Type", 0, REG_DWORD, (const BYTE *)&one, sizeof one);
                RegCloseKey(h_child);
                SetLastError(0);
                CHECK(!pSetExW(L"TestParent391\\Child391", PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT) &&
                      GetLastError() == (DWORD)NTE_BAD_PROVIDER, "H2: backslash traversal in prov_name rejected");
                RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\TestParent391\\Child391");
                RegDeleteKeyW(HKEY_LOCAL_MACHINE,
                              L"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\TestParent391");
            }
        }

        /* M4: CryptGetDefaultProvider type 0 / >999 -> NTE_BAD_PROV_TYPE, flags 0 -> NTE_BAD_FLAGS */
        len = sizeof nw;
        SetLastError(0);
        CHECK(!CryptGetDefaultProviderW(0, NULL, CRYPT_MACHINE_DEFAULT, nw, &len) &&
              GetLastError() == (DWORD)NTE_BAD_PROV_TYPE, "M4: GetDefaultProvider type 0 -> NTE_BAD_PROV_TYPE");
        len = sizeof nw;
        SetLastError(0);
        CHECK(!CryptGetDefaultProviderW(1000, NULL, CRYPT_MACHINE_DEFAULT, nw, &len) &&
              GetLastError() == (DWORD)NTE_BAD_PROV_TYPE, "M4: GetDefaultProvider type 1000 -> NTE_BAD_PROV_TYPE");
        len = sizeof nw;
        SetLastError(0);
        CHECK(!CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, 0, nw, &len) &&
              GetLastError() == (DWORD)NTE_BAD_FLAGS, "M4: GetDefaultProvider flags 0 -> NTE_BAD_FLAGS");

        /* Validation errors */
        SetLastError(0);
        CHECK(!pSetExW(L"No Such CSP", PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == (DWORD)NTE_BAD_PROVIDER, "unknown provider -> NTE_BAD_PROVIDER");
        SetLastError(0);
        CHECK(!pSetExW(MS_ENH_RSA_AES_PROV_W, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == (DWORD)NTE_PROV_TYPE_NO_MATCH, "type mismatch -> NTE_PROV_TYPE_NO_MATCH");
        SetLastError(0);
        CHECK(!pSetExW(L"Microsoft Strong Cryptographic Provider", 0, NULL, CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == (DWORD)NTE_BAD_PROV_TYPE, "type 0 -> NTE_BAD_PROV_TYPE");
        SetLastError(0);
        CHECK(!pSetExW(L"Microsoft Strong Cryptographic Provider", PROV_RSA_FULL, &dummy, CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "non-NULL reserved");
        SetLastError(0);
        CHECK(!pSetExW(L"Microsoft Strong Cryptographic Provider", PROV_RSA_FULL, NULL, 0) &&
              GetLastError() == (DWORD)NTE_BAD_FLAGS, "flags 0 -> NTE_BAD_FLAGS");
        SetLastError(0);
        CHECK(!pSetExW(L"Microsoft Strong Cryptographic Provider", PROV_RSA_FULL, NULL,
                       CRYPT_USER_DEFAULT | CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == (DWORD)NTE_BAD_FLAGS, "both user & machine -> NTE_BAD_FLAGS");
        SetLastError(0);
        CHECK(!pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_DELETE_DEFAULT) &&
              GetLastError() == (DWORD)NTE_BAD_FLAGS, "DELETE_DEFAULT without scope -> NTE_BAD_FLAGS");
        SetLastError(0);
        CHECK(!pSetExW(NULL, PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "NULL name without DELETE_DEFAULT");
        SetLastError(0);
        CHECK(!pSetExW(L"Microsoft Strong Cryptographic Provider", PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT) &&
              GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "CRYPT_USER_DEFAULT -> ERROR_CALL_NOT_IMPLEMENTED");
    }

    FreeLibrary(hsp);
    FreeLibrary(hadv);
}

/* ---- Test 8: wintrust CryptCATCDF* APIs (Topic 391) ---- */
static int g_cdf_err_count;
static DWORD g_cdf_err_areas[16];
static DWORD g_cdf_err_codes[16];
static void WINAPI test_cdf_error_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)line;
    if (g_cdf_err_count < 16) {
        g_cdf_err_areas[g_cdf_err_count] = area;
        g_cdf_err_codes[g_cdf_err_count] = code;
    }
    g_cdf_err_count++;
}

typedef CRYPTCATCDF *(WINAPI *cdf_open_fn_t)(LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK);
typedef BOOL (WINAPI *cdf_close_fn_t)(CRYPTCATCDF *);
static CRYPTCATCDF *g_reent_cdf;
static CRYPTCATCDF *g_reent_new_cdf;
static WCHAR g_reent_new_path[MAX_PATH];
static cdf_open_fn_t g_reent_open;
static cdf_close_fn_t g_reent_close;
static void WINAPI test_cdf_reentrant_close_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code; (void)line;
    if (g_reent_cdf && g_reent_close) {
        g_reent_close(g_reent_cdf);
        g_reent_cdf = NULL;
        if (g_reent_open && g_reent_new_path[0])
            g_reent_new_cdf = g_reent_open(g_reent_new_path, NULL);
    }
}

static void test_cdf(const WCHAR *tmp_dir)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary(wintrust.dll) for CDF");
    if (!wt) return;

    typedef CRYPTCATCDF *(WINAPI *cdf_open_t)(LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK);
    typedef BOOL (WINAPI *cdf_close_t)(CRYPTCATCDF *);
    typedef CRYPTCATATTRIBUTE *(WINAPI *cdf_enum_attr_t)(CRYPTCATCDF *, CRYPTCATATTRIBUTE *, PFN_CDF_PARSE_ERROR_CALLBACK);

    cdf_open_t pOpen = (cdf_open_t)GetProcAddress(wt, "CryptCATCDFOpen");
    cdf_close_t pClose = (cdf_close_t)GetProcAddress(wt, "CryptCATCDFClose");
    cdf_enum_attr_t pEnumAttr = (cdf_enum_attr_t)GetProcAddress(wt, "CryptCATCDFEnumCatAttributes");
    CHECK(pOpen && pClose && pEnumAttr, "CryptCATCDF* exports present");
    if (!pOpen || !pClose || !pEnumAttr) { FreeLibrary(wt); return; }

    /* ABI struct size check (x64: 48, i386: 28) */
    CHECK(sizeof(CRYPTCATCDF) == (sizeof(void *) == 8 ? 48 : 28),
          "CRYPTCATCDF ABI size=%zu", sizeof(CRYPTCATCDF));

    WCHAR cdf_path[MAX_PATH], cat_out[MAX_PATH], bad_cdf[MAX_PATH];
    swprintf(cdf_path, MAX_PATH, L"%ls\\test391.cdf", tmp_dir);
    swprintf(cat_out, MAX_PATH, L"%ls\\cdf_out.cat", tmp_dir);
    swprintf(bad_cdf, MAX_PATH, L"%ls\\bad391.cdf", tmp_dir);

    char tmp_dir_a[MAX_PATH];
    WideCharToMultiByte(CP_UTF8, 0, tmp_dir, -1, tmp_dir_a, MAX_PATH, NULL, NULL);

    char cdf_txt[2048];
    snprintf(cdf_txt, sizeof cdf_txt,
             "; comment line\r\n"
             "[CatalogHeader]\r\n"
             "Name=cdf_out.cat\r\n"
             "ResultDir=%s\r\n"
             "CatalogVersion=2\r\n"
             "HashAlgorithms=SHA256\r\n"
             "CATATTR1=0x10010001:OSAttr:2:6.0\r\n"
             "CATATTR2=MALFORMED_NO_COLONS\r\n"
             "CATATTR3=0x30010001:BadCombo:val\r\n"
             "CATATTR4=0x00000001:MissingGroups:val\r\n"
             "CATATTR5=0xDEADBEEF:UnknownBits:val\r\n"
             "CATATTR6=0x10020001:OidAttr:1.2.3.4\r\n"
             "[CatalogFiles]\r\n"
             "<hash>File1=sample.bin\r\n"
             "MalformedFileEntryWithoutEquals\r\n",
             tmp_dir_a);
    HANDLE hf = CreateFileW(cdf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp .cdf");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, cdf_txt, (DWORD)strlen(cdf_txt), &wr, NULL);
        CloseHandle(hf);
    }

    g_cdf_err_count = 0;
    CRYPTCATCDF *cdf = pOpen(cdf_path, test_cdf_error_cb);
    CHECK(cdf != NULL, "CryptCATCDFOpen valid .cdf");
    if (cdf) {
        CHECK(cdf->cbStruct == sizeof(CRYPTCATCDF), "cdf->cbStruct=%lu", (unsigned long)cdf->cbStruct);
        CHECK(cdf->hFile != NULL && cdf->hFile != INVALID_HANDLE_VALUE, "cdf->hFile valid");
        CHECK(cdf->hCATStore != NULL && cdf->hCATStore != INVALID_HANDLE_VALUE, "cdf->hCATStore valid");
        CHECK(cdf->pwszResultDir != NULL && !wcscmp(cdf->pwszResultDir, tmp_dir), "cdf->pwszResultDir matches");
        CHECK(g_cdf_err_count == 1 && g_cdf_err_areas[0] == CRYPTCAT_E_AREA_MEMBER &&
              g_cdf_err_codes[0] == CRYPTCAT_E_CDF_MEMBER_FILE_PATH,
              "malformed [CatalogFiles] invoked error callback (count=%d)", g_cdf_err_count);

        g_cdf_err_count = 0;
        CRYPTCATATTRIBUTE *a1 = pEnumAttr(cdf, NULL, test_cdf_error_cb);
        CHECK(a1 != NULL && a1->pwszReferenceTag && !wcscmp(a1->pwszReferenceTag, L"OSAttr") &&
              a1->dwAttrTypeAndAction == 0x10010001u &&
              a1->cbValue == sizeof(L"2:6.0") && a1->pbValue && !wcscmp((const WCHAR *)a1->pbValue, L"2:6.0"),
              "EnumCatAttributes #1 OSAttr");

        CRYPTCATATTRIBUTE *a2 = pEnumAttr(cdf, a1, test_cdf_error_cb);
        CHECK(a2 != NULL && a2->pwszReferenceTag && !wcscmp(a2->pwszReferenceTag, L"OidAttr") &&
              a2->dwAttrTypeAndAction == 0x10020001u &&
              a2->cbValue == sizeof("1.2.3.4") && a2->pbValue && !strcmp((const char *)a2->pbValue, "1.2.3.4"),
              "EnumCatAttributes #2 OidAttr (skipped malformed attrs)");
        CHECK(g_cdf_err_count == 4 &&
              g_cdf_err_areas[0] == CRYPTCAT_E_AREA_ATTRIBUTE && g_cdf_err_codes[0] == CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES &&
              g_cdf_err_areas[1] == CRYPTCAT_E_AREA_ATTRIBUTE && g_cdf_err_codes[1] == CRYPTCAT_E_CDF_ATTR_TYPECOMBO &&
              g_cdf_err_areas[2] == CRYPTCAT_E_AREA_ATTRIBUTE && g_cdf_err_codes[2] == CRYPTCAT_E_CDF_ATTR_TYPECOMBO &&
              g_cdf_err_areas[3] == CRYPTCAT_E_AREA_ATTRIBUTE && g_cdf_err_codes[3] == CRYPTCAT_E_CDF_ATTR_TYPECOMBO,
              "M3: malformed & bad-combo CATATTR entries invoked error callback (count=%d)", g_cdf_err_count);

        CHECK(pEnumAttr(cdf, a2, test_cdf_error_cb) == NULL, "EnumCatAttributes end returns NULL");

        /* Restarting enumeration returns existing attributes without duplication */
        CRYPTCATATTRIBUTE *a1_again = pEnumAttr(cdf, NULL, NULL);
        CHECK(a1_again == a1, "EnumCatAttributes restart idempotent");

        /* Persist catalog store and verify attributes survived */
        CHECK(CryptCATPersistStore(cdf->hCATStore), "CryptCATPersistStore on CDF store");
        /* M2: Tampering with caller-visible handles must not leak or crash CryptCATCDFClose */
        cdf->hCATStore = (HANDLE)(ULONG_PTR)0xBAD1;
        cdf->hFile = (HANDLE)(ULONG_PTR)0xBAD2;
        CHECK(pClose(cdf) == TRUE, "M2: CryptCATCDFClose closes owned handles despite tampered pub fields");
        SetLastError(0);
        CHECK(pClose(cdf) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "double CryptCATCDFClose rejected");

        HANDLE hcat = CryptCATOpen(cat_out, CRYPTCAT_OPEN_EXISTING, 0, 0, 0);
        CHECK(hcat != INVALID_HANDLE_VALUE, "reopen persisted CDF .cat");
        if (hcat != INVALID_HANDLE_VALUE) {
            CRYPTCATATTRIBUTE *persisted = CryptCATGetCatAttrInfo(hcat, (LPWSTR)L"OSAttr");
            CHECK(persisted != NULL && persisted->cbValue == sizeof(L"2:6.0") &&
                  !wcscmp((const WCHAR *)persisted->pbValue, L"2:6.0"),
                  "persisted .cat contains OSAttr from CDF");
            CryptCATClose(hcat);
        }
    }

    /* Missing Name= in [CatalogHeader] */
    hf = CreateFileW(bad_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char *no_name = "[CatalogHeader]\r\nCatalogVersion=2\r\n";
        DWORD wr = 0;
        WriteFile(hf, no_name, (DWORD)strlen(no_name), &wr, NULL);
        CloseHandle(hf);
    }
    g_cdf_err_count = 0;
    CHECK(pOpen(bad_cdf, test_cdf_error_cb) == NULL &&
          GetLastError() == ERROR_SHARING_VIOLATION && g_cdf_err_count == 0,
          "CDF missing Name= fails with ERROR_SHARING_VIOLATION and no callback");

    /* Invalid args */
    WCHAR missing_cdf[MAX_PATH];
    swprintf(missing_cdf, MAX_PATH, L"%ls\\does_not_exist_391.cdf", tmp_dir);
    SetLastError(0);
    CHECK(pOpen(missing_cdf, NULL) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND, "CDF nonexistent -> FILE_NOT_FOUND");
    SetLastError(0);
    CHECK(pOpen(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CryptCATCDFOpen NULL");
    SetLastError(0);
    CHECK(!pClose(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptCATCDFClose NULL");
    SetLastError(0);
    CHECK(pEnumAttr(NULL, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CryptCATCDFEnumCatAttributes NULL");

    /* M1: 0-byte .cdf file fails cleanly with TAGNOTFOUND */
    {
        WCHAR empty_cdf[MAX_PATH];
        swprintf(empty_cdf, MAX_PATH, L"%ls\\empty391.cdf", tmp_dir);
        hf = CreateFileW(empty_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        g_cdf_err_count = 0;
        CHECK(pOpen(empty_cdf, test_cdf_error_cb) == NULL &&
              g_cdf_err_count == 1 && g_cdf_err_areas[0] == CRYPTCAT_E_AREA_HEADER &&
              g_cdf_err_codes[0] == CRYPTCAT_E_CDF_TAGNOTFOUND, "M1: 0-byte .cdf fails cleanly");
        DeleteFileW(empty_cdf);
    }

    /* L4 + L7: UTF-8 BOM, UTF-16LE BOM, and PublicVersion=0 validation */
    {
        WCHAR u8_cdf[MAX_PATH], u16_cdf[MAX_PATH], u8_cat[MAX_PATH], u16_cat[MAX_PATH];
        swprintf(u8_cdf, MAX_PATH, L"%ls\\bom8_391.cdf", tmp_dir);
        swprintf(u16_cdf, MAX_PATH, L"%ls\\bom16_391.cdf", tmp_dir);
        swprintf(u8_cat, MAX_PATH, L"%ls\\bom8_391.cat", tmp_dir);
        swprintf(u16_cat, MAX_PATH, L"%ls\\bom16_391.cat", tmp_dir);

        const char *u8_body = "[CatalogHeader]\r\nName=bom8_391.cat\r\nPublicVersion=0\r\n"
                              "CATATTR1=0x10010001:Bom8Tag:ok8\r\n[CatalogFiles]\r\nF1=a.bin\r\n";
        hf = CreateFileW(u8_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE bom[3] = { 0xEF, 0xBB, 0xBF };
            DWORD wr = 0;
            WriteFile(hf, bom, 3, &wr, NULL);
            WriteFile(hf, u8_body, (DWORD)strlen(u8_body), &wr, NULL);
            CloseHandle(hf);
        }
        g_cdf_err_count = 0;
        CRYPTCATCDF *c8 = pOpen(u8_cdf, test_cdf_error_cb);
        CHECK(c8 != NULL, "L7: UTF-8 BOM .cdf opens");
        if (c8) {
            CHECK(g_cdf_err_count == 1 && g_cdf_err_areas[0] == CRYPTCAT_E_AREA_HEADER &&
                  g_cdf_err_codes[0] == CRYPTCAT_E_CDF_UNSUPPORTED, "L4: PublicVersion=0 fires UNSUPPORTED");
            CHECK(c8->dwLastMemberOffset > 3 && c8->dwLastMemberOffset < c8->dwCurFilePos,
                  "L4: UTF-8 BOM raw byte offsets consistent (%lu < %lu)",
                  (unsigned long)c8->dwLastMemberOffset, (unsigned long)c8->dwCurFilePos);
            CRYPTCATATTRIBUTE *a = pEnumAttr(c8, NULL, NULL);
            CHECK(a && !wcscmp(a->pwszReferenceTag, L"Bom8Tag") && !wcscmp((const WCHAR *)a->pbValue, L"ok8"),
                  "L7: UTF-8 BOM attr parsed");
            pClose(c8);
        }

        const WCHAR *u16_body = L"[CatalogHeader]\r\nName=bom16_391.cat\r\n"
                                L"CATATTR1=0x10010001:Bom16Tag:ok16\r\n[CatalogFiles]\r\nF1=b.bin\r\n";
        hf = CreateFileW(u16_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE bom[2] = { 0xFF, 0xFE };
            DWORD wr = 0;
            WriteFile(hf, bom, 2, &wr, NULL);
            WriteFile(hf, u16_body, (DWORD)(wcslen(u16_body) * sizeof(WCHAR)), &wr, NULL);
            CloseHandle(hf);
        }
        CRYPTCATCDF *c16 = pOpen(u16_cdf, NULL);
        CHECK(c16 != NULL, "L7: UTF-16LE BOM .cdf opens");
        if (c16) {
            CHECK(c16->dwLastMemberOffset >= 2 && (c16->dwLastMemberOffset % 2) == 0 &&
                  c16->dwLastMemberOffset < c16->dwCurFilePos,
                  "L4: UTF-16LE BOM raw byte offsets consistent (%lu < %lu)",
                  (unsigned long)c16->dwLastMemberOffset, (unsigned long)c16->dwCurFilePos);
            CRYPTCATATTRIBUTE *a = pEnumAttr(c16, NULL, NULL);
            CHECK(a && !wcscmp(a->pwszReferenceTag, L"Bom16Tag") && !wcscmp((const WCHAR *)a->pbValue, L"ok16"),
                  "L7: UTF-16LE BOM attr parsed");
            pClose(c16);
        }
        DeleteFileW(u8_cdf); DeleteFileW(u16_cdf);
        DeleteFileW(u8_cat); DeleteFileW(u16_cat);
    }

    /* H3 + L7: Re-entrant callback closes pCDF & opens another CDF during CryptCATCDFEnumCatAttributes */
    {
        WCHAR r1_cdf[MAX_PATH], r2_cdf[MAX_PATH], r1_cat[MAX_PATH], r2_cat[MAX_PATH];
        swprintf(r1_cdf, MAX_PATH, L"%ls\\reent1_391.cdf", tmp_dir);
        swprintf(r2_cdf, MAX_PATH, L"%ls\\reent2_391.cdf", tmp_dir);
        swprintf(r1_cat, MAX_PATH, L"%ls\\reent1_391.cat", tmp_dir);
        swprintf(r2_cat, MAX_PATH, L"%ls\\reent2_391.cat", tmp_dir);
        const char *r1_txt = "[CatalogHeader]\r\nName=reent1_391.cat\r\n"
                             "CATATTR1=BAD_TRIGGER\r\nCATATTR2=0x10010001:AfterClose:v1\r\n";
        const char *r2_txt = "[CatalogHeader]\r\nName=reent2_391.cat\r\n"
                             "CATATTR1=0x10010001:FreshAttr:v2\r\n";
        hf = CreateFileW(r1_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, r1_txt, (DWORD)strlen(r1_txt), &wr, NULL); CloseHandle(hf); }
        hf = CreateFileW(r2_cdf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, r2_txt, (DWORD)strlen(r2_txt), &wr, NULL); CloseHandle(hf); }

        g_reent_open = pOpen;
        g_reent_close = pClose;
        wcscpy(g_reent_new_path, r2_cdf);
        g_reent_new_cdf = NULL;
        g_reent_cdf = pOpen(r1_cdf, NULL);
        CHECK(g_reent_cdf != NULL, "H3: open reentrant CDF");
        if (g_reent_cdf) {
            CRYPTCATCDF *orig = g_reent_cdf;
            SetLastError(0);
            CRYPTCATATTRIBUTE *res = pEnumAttr(orig, NULL, test_cdf_reentrant_close_cb);
            CHECK(res == NULL && g_reent_cdf == NULL && g_reent_new_cdf != NULL,
                  "H3: reentrant close+reopen stops enumeration cleanly (res=%p new=%p)", res, g_reent_new_cdf);
            if (g_reent_new_cdf) {
                CRYPTCATATTRIBUTE *fresh = pEnumAttr(g_reent_new_cdf, NULL, NULL);
                CHECK(fresh != NULL && !wcscmp(fresh->pwszReferenceTag, L"FreshAttr") &&
                      !wcscmp((const WCHAR *)fresh->pbValue, L"v2"),
                      "H3: newly opened CDF uncontaminated");
                pClose(g_reent_new_cdf);
                g_reent_new_cdf = NULL;
            }
        }
        DeleteFileW(r1_cdf); DeleteFileW(r2_cdf);
        DeleteFileW(r1_cat); DeleteFileW(r2_cat);
    }

    DeleteFileW(cdf_path);
    DeleteFileW(cat_out);
    DeleteFileW(bad_cdf);
    FreeLibrary(wt);
}

/* ---- Topic 398: cryptxml.dll XMLDSig verification & synthetic PE EAT walk ---- */

typedef HANDLE HCRYPTXML_T;

typedef struct _CRYPT_XML_BLOB_T {
    DWORD  dwCharset;
    ULONG  cbData;
    BYTE  *pbData;
} CRYPT_XML_BLOB_T;

typedef struct _CRYPT_XML_DATA_BLOB_T {
    ULONG  cbData;
    BYTE  *pbData;
} CRYPT_XML_DATA_BLOB_T;

typedef struct _CRYPT_XML_ALGORITHM_T {
    ULONG            cbSize;
    LPCWSTR          wszAlgorithm;
    CRYPT_XML_BLOB_T Encoded;
} CRYPT_XML_ALGORITHM_T;

typedef struct _CRYPT_XML_KEY_RSA_KEY_VALUE_T {
    CRYPT_XML_DATA_BLOB_T Modulus;
    CRYPT_XML_DATA_BLOB_T Exponent;
} CRYPT_XML_KEY_RSA_KEY_VALUE_T;

typedef struct _CRYPT_XML_KEY_DSA_KEY_VALUE_T {
    CRYPT_XML_DATA_BLOB_T P, Q, G, Y, J, Seed, Counter;
} CRYPT_XML_KEY_DSA_KEY_VALUE_T;

typedef struct _CRYPT_XML_KEY_ECDSA_KEY_VALUE_T {
    LPCWSTR               wszNamedCurve;
    CRYPT_XML_DATA_BLOB_T X, Y;
    CRYPT_XML_BLOB_T      ExplicitPara;
} CRYPT_XML_KEY_ECDSA_KEY_VALUE_T;

typedef struct _CRYPT_XML_KEY_VALUE_T {
    DWORD dwType;
    union {
        CRYPT_XML_KEY_DSA_KEY_VALUE_T   DSAKeyValue;
        CRYPT_XML_KEY_RSA_KEY_VALUE_T   RSAKeyValue;
        CRYPT_XML_KEY_ECDSA_KEY_VALUE_T ECDSAKeyValue;
        CRYPT_XML_BLOB_T                Custom;
    };
} CRYPT_XML_KEY_VALUE_T;

typedef struct _CRYPT_XML_ISSUER_SERIAL_T {
    LPCWSTR wszIssuer;
    LPCWSTR wszSerial;
} CRYPT_XML_ISSUER_SERIAL_T;

typedef struct _CRYPT_XML_X509DATA_ITEM_T {
    DWORD dwType;
    union {
        CRYPT_XML_ISSUER_SERIAL_T IssuerSerial;
        CRYPT_XML_DATA_BLOB_T     SKI;
        LPCWSTR                   wszSubjectName;
        CRYPT_XML_DATA_BLOB_T     Certificate;
        CRYPT_XML_DATA_BLOB_T     CRL;
        CRYPT_XML_BLOB_T          Custom;
    };
} CRYPT_XML_X509DATA_ITEM_T;

typedef struct _CRYPT_XML_X509DATA_T {
    UINT                       cX509Data;
    CRYPT_XML_X509DATA_ITEM_T *rgX509Data;
} CRYPT_XML_X509DATA_T;

typedef struct _CRYPT_XML_KEY_INFO_ITEM_T {
    DWORD dwType;
    union {
        LPCWSTR               wszKeyName;
        CRYPT_XML_KEY_VALUE_T KeyValue;
        CRYPT_XML_BLOB_T      RetrievalMethod;
        CRYPT_XML_X509DATA_T  X509Data;
        CRYPT_XML_BLOB_T      Custom;
    };
} CRYPT_XML_KEY_INFO_ITEM_T;

typedef struct _CRYPT_XML_KEY_INFO_T {
    ULONG                      cbSize;
    LPCWSTR                    wszId;
    UINT                       cKeyInfo;
    CRYPT_XML_KEY_INFO_ITEM_T *rgKeyInfo;
    BCRYPT_KEY_HANDLE          hVerifyKey;
} CRYPT_XML_KEY_INFO_T;

typedef struct _CRYPT_XML_REFERENCE_T {
    ULONG                  cbSize;
    HCRYPTXML_T            hReference;
    LPCWSTR                wszId;
    LPCWSTR                wszUri;
    LPCWSTR                wszType;
    CRYPT_XML_ALGORITHM_T  DigestMethod;
    CRYPT_XML_DATA_BLOB_T  DigestValue;
    ULONG                  cTransform;
    CRYPT_XML_ALGORITHM_T *rgTransform;
} CRYPT_XML_REFERENCE_T;

typedef struct _CRYPT_XML_REFERENCES_T {
    ULONG                   cReference;
    CRYPT_XML_REFERENCE_T **rgpReference;
} CRYPT_XML_REFERENCES_T;

typedef struct _CRYPT_XML_OBJECT_T {
    ULONG                  cbSize;
    HCRYPTXML_T            hObject;
    LPCWSTR                wszId;
    LPCWSTR                wszMimeType;
    LPCWSTR                wszEncoding;
    CRYPT_XML_REFERENCES_T Manifest;
    CRYPT_XML_BLOB_T       Encoded;
} CRYPT_XML_OBJECT_T;

typedef struct _CRYPT_XML_SIGNED_INFO_T {
    ULONG                   cbSize;
    LPCWSTR                 wszId;
    CRYPT_XML_ALGORITHM_T   Canonicalization;
    CRYPT_XML_ALGORITHM_T   SignatureMethod;
    ULONG                   cReference;
    CRYPT_XML_REFERENCE_T **rgpReference;
    CRYPT_XML_BLOB_T        Encoded;
} CRYPT_XML_SIGNED_INFO_T;

typedef struct _CRYPT_XML_SIGNATURE_T {
    ULONG                   cbSize;
    HCRYPTXML_T             hSignature;
    LPCWSTR                 wszId;
    CRYPT_XML_SIGNED_INFO_T SignedInfo;
    CRYPT_XML_DATA_BLOB_T   SignatureValue;
    CRYPT_XML_KEY_INFO_T   *pKeyInfo;
    ULONG                   cObject;
    CRYPT_XML_OBJECT_T    **rgpObject;
} CRYPT_XML_SIGNATURE_T;

typedef struct _CRYPT_XML_DOC_CTXT_T {
    ULONG                   cbSize;
    HCRYPTXML_T             hDocCtxt;
    void                   *pTransformsConfig;
    ULONG                   cSignature;
    CRYPT_XML_SIGNATURE_T **rgpSignature;
} CRYPT_XML_DOC_CTXT_T;

typedef struct _CRYPT_XML_STATUS_T {
    ULONG cbSize;
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} CRYPT_XML_STATUS_T;

static BOOL b64_encode_raw(const BYTE *in, DWORD in_len, char *out, DWORD out_cap)
{
    DWORD len = out_cap;
    if (!CryptBinaryToStringA(in, in_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out, &len))
        return FALSE;
    return TRUE;
}

static BOOL sha1_bytes(const void *data, DWORD len, BYTE out[20])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    BOOL ok = FALSE;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) == 0) {
            if (BCryptHashData(h, (PUCHAR)data, len, 0) == 0 &&
                BCryptFinishHash(h, out, 20, 0) == 0)
                ok = TRUE;
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return ok;
}

static BOOL sha256_bytes(const void *data, DWORD len, BYTE out[32])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE h = NULL;
    BOOL ok = FALSE;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) == 0) {
            if (BCryptHashData(h, (PUCHAR)data, len, 0) == 0 &&
                BCryptFinishHash(h, out, 32, 0) == 0)
                ok = TRUE;
            BCryptDestroyHash(h);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return ok;
}

typedef struct { char buf[8192]; ULONG len; } CXML431_BUF_T;
static HRESULT WINAPI cxml431_write_cb(void *state, const BYTE *data, ULONG cb)
{
    CXML431_BUF_T *b = (CXML431_BUF_T *)state;
    if (!b || b->len + cb >= sizeof(b->buf)) return E_OUTOFMEMORY;
    memcpy(b->buf + b->len, data, cb);
    b->len += cb;
    b->buf[b->len] = 0;
    return S_OK;
}
static BOOL WINAPI cxml431_enum_cb(const void *info, void *arg)
{
    (void)info;
    DWORD *cnt = (DWORD *)arg;
    (*cnt)++;
    return TRUE;
}
typedef struct { const BYTE *data; ULONG len; ULONG pos; int closed; } CXML431_DP_STATE_T;
static HRESULT WINAPI cxml431_dp_read(void *state, BYTE *out, ULONG cb, ULONG *pcbRead)
{
    CXML431_DP_STATE_T *s = (CXML431_DP_STATE_T *)state;
    ULONG rem = s->len - s->pos;
    if (rem == 0) { *pcbRead = 0; return S_FALSE; }
    ULONG take = rem < cb ? rem : cb;
    memcpy(out, s->data + s->pos, take);
    s->pos += take;
    *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI cxml431_dp_close(void *state)
{
    ((CXML431_DP_STATE_T *)state)->closed = 1;
    return S_OK;
}

static void test_cryptxml(void)
{
    HMODULE cxml = LoadLibraryW(L"cryptxml.dll");
    CHECK(cxml != NULL, "LoadLibraryW(cryptxml.dll)");
    if (!cxml) return;

    /* 1. Verify synthetic PE EAT walk exposes all 19 cryptxml.spec exports */
    static const char *const want_exports[19] = {
        "CryptXmlAddObject",
        "CryptXmlClose",
        "CryptXmlCreateReference",
        "CryptXmlDigestReference",
        "CryptXmlEncode",
        "CryptXmlEnumAlgorithmInfo",
        "CryptXmlFindAlgorithmInfo",
        "CryptXmlGetAlgorithmInfo",
        "CryptXmlGetDocContext",
        "CryptXmlGetReference",
        "CryptXmlGetSignature",
        "CryptXmlGetStatus",
        "CryptXmlGetTransforms",
        "CryptXmlImportPublicKey",
        "CryptXmlOpenToDecode",
        "CryptXmlOpenToEncode",
        "CryptXmlSetHMACSecret",
        "CryptXmlSign",
        "CryptXmlVerifySignature",
    };
    const BYTE *base = (const BYTE *)cxml;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "cryptxml PE DOS magic");
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "cryptxml PE NT signature");
    const IMAGE_DATA_DIRECTORY *exp_dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(exp_dd->VirtualAddress != 0 && exp_dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY),
          "cryptxml PE export directory present");
    if (exp_dd->VirtualAddress) {
        const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_dd->VirtualAddress);
        const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
        const WORD  *ords  = (const WORD  *)(base + ed->AddressOfNameOrdinals);
        const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
        CHECK(ed->NumberOfNames == 19, "cryptxml EAT has 19 named exports (got %lu)", (unsigned long)ed->NumberOfNames);
        for (int wi = 0; wi < 19; wi++) {
            int found = 0;
            FARPROC eat_fn = NULL;
            for (DWORD j = 0; j < ed->NumberOfNames; j++) {
                const char *nm = (const char *)(base + names[j]);
                if (strcmp(nm, want_exports[wi]) == 0) {
                    found = 1;
                    eat_fn = (FARPROC)(base + funcs[ords[j]]);
                    break;
                }
            }
            FARPROC gpa_fn = GetProcAddress(cxml, want_exports[wi]);
            CHECK(found && gpa_fn != NULL && eat_fn == gpa_fn,
                  "cryptxml EAT & GetProcAddress match for %s", want_exports[wi]);
        }
    }

    typedef HRESULT (WINAPI *pOpen_t)(const void *, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_T *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *pGetDoc_t)(HCRYPTXML_T, const CRYPT_XML_DOC_CTXT_T **);
    typedef HRESULT (WINAPI *pGetSig_t)(HCRYPTXML_T, const CRYPT_XML_SIGNATURE_T **);
    typedef HRESULT (WINAPI *pGetSt_t)(HCRYPTXML_T, CRYPT_XML_STATUS_T *);
    typedef HRESULT (WINAPI *pVerify_t)(HCRYPTXML_T, BCRYPT_KEY_HANDLE, DWORD);
    typedef HRESULT (WINAPI *pClose_t)(HCRYPTXML_T);

    pOpen_t   pOpen   = (pOpen_t)GetProcAddress(cxml, "CryptXmlOpenToDecode");
    pGetDoc_t pGetDoc = (pGetDoc_t)GetProcAddress(cxml, "CryptXmlGetDocContext");
    pGetSig_t pGetSig = (pGetSig_t)GetProcAddress(cxml, "CryptXmlGetSignature");
    pGetSt_t  pGetSt  = (pGetSt_t)GetProcAddress(cxml, "CryptXmlGetStatus");
    pVerify_t pVerify = (pVerify_t)GetProcAddress(cxml, "CryptXmlVerifySignature");
    pClose_t  pClose  = (pClose_t)GetProcAddress(cxml, "CryptXmlClose");
    CHECK(pOpen && pGetDoc && pGetSig && pGetSt && pVerify && pClose, "cryptxml.dll exports");
    if (!pOpen || !pGetDoc || !pGetSig || !pGetSt || !pVerify || !pClose) { FreeLibrary(cxml); return; }

    /* 2. Generate a real RSA-2048 key pair via BCrypt and sign a real enveloped XMLDSig document */
    BCRYPT_ALG_HANDLE rsa_alg = NULL;
    BCRYPT_KEY_HANDLE rsa_key = NULL, rsa_key2 = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0, "BCryptOpen RSA");
    CHECK(BCryptGenerateKeyPair(rsa_alg, &rsa_key, 2048, 0) == 0 && BCryptFinalizeKeyPair(rsa_key, 0) == 0, "BCryptGenKey RSA-2048 #1");
    CHECK(BCryptGenerateKeyPair(rsa_alg, &rsa_key2, 2048, 0) == 0 && BCryptFinalizeKeyPair(rsa_key2, 0) == 0, "BCryptGenKey RSA-2048 #2");

    BYTE pub_blob[1024];
    ULONG pub_len = 0;
    CHECK(BCryptExportKey(rsa_key, NULL, BCRYPT_RSAPUBLIC_BLOB, pub_blob, sizeof pub_blob, &pub_len, 0) == 0, "BCryptExport RSAPUBLICBLOB");
    BCRYPT_RSAKEY_BLOB *rhdr = (BCRYPT_RSAKEY_BLOB *)pub_blob;
    const BYTE *exp_bytes = pub_blob + sizeof(BCRYPT_RSAKEY_BLOB);
    const BYTE *mod_bytes = exp_bytes + rhdr->cbPublicExp;
    char mod_b64[1024], exp_b64[64];
    CHECK(b64_encode_raw(mod_bytes, rhdr->cbModulus, mod_b64, sizeof mod_b64), "b64 modulus");
    CHECK(b64_encode_raw(exp_bytes, rhdr->cbPublicExp, exp_b64, sizeof exp_b64), "b64 exponent");

    /* Compute SHA-256 of canonicalized enveloped document (without <ds:Signature>) */
    const char *c14n_env = "<Envelope xmlns=\"urn:titania-test\"><Data>AuthenticPayload398</Data></Envelope>";
    BYTE env_digest[32];
    char env_digest_b64[128];
    CHECK(sha256_bytes(c14n_env, (DWORD)strlen(c14n_env), env_digest), "sha256 envelope");
    CHECK(b64_encode_raw(env_digest, 32, env_digest_b64, sizeof env_digest_b64), "b64 envelope digest");

    /* Canonicalized <ds:SignedInfo> (inherits xmlns="urn:titania-test" and xmlns:ds="..." under C14N 1.0!) */
    char c14n_si[2048];
    snprintf(c14n_si, sizeof c14n_si,
        "<ds:SignedInfo xmlns=\"urn:titania-test\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
        "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
        "<ds:Reference URI=\"\">"
        "<ds:Transforms>"
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>"
        "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:Transform>"
        "</ds:Transforms>"
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
        "<ds:DigestValue>%s</ds:DigestValue>"
        "</ds:Reference>"
        "</ds:SignedInfo>", env_digest_b64);

    BYTE si_hash[32], sig_raw[512];
    ULONG sig_len = 0;
    CHECK(sha256_bytes(c14n_si, (DWORD)strlen(c14n_si), si_hash), "sha256 SignedInfo");
    BCRYPT_PKCS1_PADDING_INFO pad = { BCRYPT_SHA256_ALGORITHM };
    CHECK(BCryptSignHash(rsa_key, &pad, si_hash, 32, sig_raw, sizeof sig_raw, &sig_len, BCRYPT_PAD_PKCS1) == 0 && sig_len == 256,
          "BCryptSignHash RSA-SHA256 (len=%lu)", (unsigned long)sig_len);
    char sig_b64[1024];
    CHECK(b64_encode_raw(sig_raw, sig_len, sig_b64, sizeof sig_b64), "b64 signature");

    char xml_valid[8192];
    snprintf(xml_valid, sizeof xml_valid,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<Envelope xmlns=\"urn:titania-test\"><Data>AuthenticPayload398</Data>"
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
        "<ds:SignedInfo>"
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
        "<ds:Reference URI=\"\">"
        "<ds:Transforms>"
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>"
        "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "</ds:Transforms>"
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "<ds:DigestValue>%s</ds:DigestValue>"
        "</ds:Reference>"
        "</ds:SignedInfo>"
        "<ds:SignatureValue>%s</ds:SignatureValue>"
        "<ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue>"
        "<ds:Modulus>%s</ds:Modulus><ds:Exponent>%s</ds:Exponent>"
        "</ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>"
        "</ds:Signature></Envelope>",
        env_digest_b64, sig_b64, mod_b64, exp_b64);

    /* 3. Valid signature verification (hVerifyKey, caller-supplied BCRYPT_KEY_HANDLE, and NULL KeyInfo fallback) */
    CRYPT_XML_BLOB_T blob = { 1 /* UTF8 */, (ULONG)strlen(xml_valid), (BYTE *)xml_valid };
    HCRYPTXML_T hDoc = NULL;
    CHECK(pOpen(NULL, 0, NULL, 0, &blob, &hDoc) == S_OK && hDoc != NULL, "CryptXmlOpenToDecode valid XML");

    const CRYPT_XML_DOC_CTXT_T *doc_ctx = NULL;
    CHECK(pGetDoc(hDoc, &doc_ctx) == S_OK && doc_ctx != NULL && doc_ctx->cSignature == 1 && doc_ctx->rgpSignature != NULL,
          "CryptXmlGetDocContext valid");

    const CRYPT_XML_SIGNATURE_T *sig_ctx = (const CRYPT_XML_SIGNATURE_T *)(ULONG_PTR)0xdeadbeef;
    CHECK(pGetSig(hDoc, &sig_ctx) == (HRESULT)0x80092106 && sig_ctx == NULL, "CryptXmlGetSignature(doc) -> CRYPT_XML_E_HANDLE");

    HCRYPTXML_T hSig = doc_ctx->rgpSignature[0]->hSignature;
    CHECK(pGetSig(hSig, &sig_ctx) == S_OK && sig_ctx != NULL && sig_ctx->cbSize == sizeof(CRYPT_XML_SIGNATURE_T),
          "CryptXmlGetSignature valid");
    CHECK(sig_ctx->pKeyInfo != NULL && sig_ctx->pKeyInfo->hVerifyKey != NULL && sig_ctx->pKeyInfo->cKeyInfo == 1,
          "CryptXml parsed KeyInfo with hVerifyKey");

    CRYPT_XML_STATUS_T st = { 0xdeadbeef, 0xdeadbeef, 0xdeadbeef };
    CHECK(pGetSt(hDoc, &st) == S_OK && st.cbSize == sizeof(st) && st.dwErrorStatus == 0x1 && st.dwInfoStatus == 0,
          "Initial CryptXmlGetStatus NOT_RESOLVED");

    /* Wrong handle type to CryptXmlVerifySignature / CryptXmlGetDocContext */
    CHECK(pVerify(hDoc, NULL, 0) == (HRESULT)0x80092106, "CryptXmlVerifySignature(doc) -> CRYPT_XML_E_HANDLE");
    const CRYPT_XML_DOC_CTXT_T *bad_doc = (const CRYPT_XML_DOC_CTXT_T *)(ULONG_PTR)0xdeadbeef;
    CHECK(pGetDoc(hSig, &bad_doc) == (HRESULT)0x80092106 && bad_doc == NULL, "CryptXmlGetDocContext(sig) -> CRYPT_XML_E_HANDLE");

    /* Verify using pKeyInfo->hVerifyKey */
    CHECK(pVerify(hSig, sig_ctx->pKeyInfo->hVerifyKey, 0) == S_OK, "CryptXmlVerifySignature(hVerifyKey) PASSES");
    CHECK(pGetSt(hSig, &st) == S_OK && st.dwErrorStatus == 0 && (st.dwInfoStatus & 0x00010008u) == 0x00010008u,
          "Post-verify status SIGNATURE_VALID | DIGEST_VALID (err=%#lx info=%#lx)",
          (unsigned long)st.dwErrorStatus, (unsigned long)st.dwInfoStatus);

    /* Verify using caller-supplied BCRYPT_KEY_HANDLE & NULL fallback */
    CHECK(pVerify(hSig, rsa_key, 0) == S_OK, "CryptXmlVerifySignature(caller BCRYPT_KEY_HANDLE) PASSES");
    CHECK(pVerify(hSig, NULL, 0) == S_OK, "CryptXmlVerifySignature(NULL -> embedded KeyInfo) PASSES");

    /* Verify with mismatched key FAILS honestly */
    CHECK(pVerify(hSig, rsa_key2, 0) == (HRESULT)0x80090006 /* NTE_BAD_SIGNATURE */,
          "CryptXmlVerifySignature(mismatched key) FAILS with NTE_BAD_SIGNATURE");
    CHECK(pGetSt(hSig, &st) == S_OK && (st.dwErrorStatus & 0x00010000u) != 0,
          "Mismatched key sets STATUS_ERROR_SIGNATURE_INVALID");

    /* Verify with bogus unmapped BCRYPT_KEY_HANDLE fails cleanly without crashing */
    CHECK(pVerify(hSig, (BCRYPT_KEY_HANDLE)(ULONG_PTR)0xdeadbeef, 0) == (HRESULT)0x80090003 /* NTE_BAD_KEY */,
          "CryptXmlVerifySignature(bogus hKey) FAILS with NTE_BAD_KEY");

    /* Child close returns S_FALSE; doc close returns S_OK; double close / post-close returns CRYPT_XML_E_HANDLE */
    CHECK(pClose(hSig) == S_FALSE, "CryptXmlClose(hSig) -> S_FALSE");
    CHECK(pClose(hDoc) == S_OK, "CryptXmlClose(hDoc) -> S_OK");
    CHECK(pClose(hDoc) == (HRESULT)0x80092106, "Double CryptXmlClose(hDoc) -> CRYPT_XML_E_HANDLE");
    CHECK(pGetSt(hDoc, &st) == (HRESULT)0x80092106, "CryptXmlGetStatus after close -> CRYPT_XML_E_HANDLE");
    CHECK(pClose(NULL) == E_INVALIDARG, "CryptXmlClose(NULL) -> E_INVALIDARG");

    /* 4. UTF-16LE encoded valid XML (with BOM + AUTO charset) */
    {
        int wlen = MultiByteToWideChar(CP_UTF8, 0, xml_valid, -1, NULL, 0);
        WCHAR *wbuf = (WCHAR *)malloc((size_t)(wlen + 1) * sizeof(WCHAR));
        if (wbuf) {
            wbuf[0] = 0xFEFF; /* UTF-16LE BOM */
            MultiByteToWideChar(CP_UTF8, 0, xml_valid, -1, wbuf + 1, wlen);
            CRYPT_XML_BLOB_T b16 = { 0 /* AUTO */, (ULONG)(wlen) * sizeof(WCHAR), (BYTE *)wbuf };
            HCRYPTXML_T h16 = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &b16, &h16) == S_OK && h16 != NULL, "CryptXmlOpenToDecode UTF-16LE BOM");
            if (h16) {
                const CRYPT_XML_DOC_CTXT_T *dc16 = NULL;
                CHECK(pGetDoc(h16, &dc16) == S_OK && dc16->cSignature == 1, "UTF-16LE doc context");
                CHECK(pVerify(dc16->rgpSignature[0]->hSignature, NULL, 0) == S_OK, "UTF-16LE verify PASSES");
                pClose(h16);
            }
            free(wbuf);
        }
    }

    /* 5. Exclusive C14N + #id reference + embedded <X509Certificate> */
    {
        HCRYPTPROV prov = 0;
        HCRYPTKEY ckey = 0;
        WCHAR cont[64];
        swprintf(cont, 64, L"tt_cxml_398_%lu", (unsigned long)GetCurrentProcessId());
        CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        BOOL ok = CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET);
        CHECK(ok && CryptGenKey(prov, AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &ckey),
              "CAPI keygen for X509Certificate XMLDSig");
        if (ok && ckey) {
            BYTE subj_der[128]; DWORD subj_len = sizeof subj_der;
            CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaCryptXml398", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL),
                  "CertStrToNameA");
            CERT_NAME_BLOB subj = { subj_len, subj_der };
            CRYPT_KEY_PROV_INFO kpi;
            memset(&kpi, 0, sizeof kpi);
            kpi.pwszContainerName = cont;
            kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
            kpi.dwProvType = PROV_RSA_AES;
            kpi.dwKeySpec = AT_SIGNATURE;
            PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
            CHECK(cert != NULL, "CertCreateSelfSignCertificate");
            if (cert) {
                char cert_b64[4096];
                CHECK(b64_encode_raw(cert->pbCertEncoded, cert->cbCertEncoded, cert_b64, sizeof cert_b64), "b64 X509 cert");
                const char *c14n_target = "<Payload Id=\"p398\">ExclusiveC14nBody</Payload>";
                BYTE pdig[32]; char pdig_b64[128];
                CHECK(sha256_bytes(c14n_target, (DWORD)strlen(c14n_target), pdig), "sha256 #p398");
                CHECK(b64_encode_raw(pdig, 32, pdig_b64, sizeof pdig_b64), "b64 #p398 digest");

                /* Exclusive C14N of <ds:SignedInfo> does NOT emit unused ancestor namespaces! */
                char exc_si[2048];
                snprintf(exc_si, sizeof exc_si,
                    "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>"
                    "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
                    "<ds:Reference URI=\"#p398\">"
                    "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>"
                    "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
                    "<ds:DigestValue>%s</ds:DigestValue>"
                    "</ds:Reference>"
                    "</ds:SignedInfo>", pdig_b64);

                HCRYPTHASH ch = 0;
                BYTE csig_le[512], csig_be[512]; DWORD csig_len = sizeof csig_le;
                CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &ch) &&
                      CryptHashData(ch, (const BYTE *)exc_si, (DWORD)strlen(exc_si), 0) &&
                      CryptSignHashW(ch, AT_SIGNATURE, NULL, 0, csig_le, &csig_len),
                      "CAPI CryptSignHash SHA-256");
                if (ch) CryptDestroyHash(ch);
                for (DWORD i = 0; i < csig_len; i++) csig_be[i] = csig_le[csig_len - 1 - i];
                char csig_b64[1024];
                CHECK(b64_encode_raw(csig_be, csig_len, csig_b64, sizeof csig_b64), "b64 X509 sig");

                char xml_x509[8192];
                snprintf(xml_x509, sizeof xml_x509,
                    "<Doc xmlns:unused=\"urn:ignored\">"
                    "<Payload Id=\"p398\">ExclusiveC14nBody</Payload>"
                    "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<ds:SignedInfo>"
                    "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>"
                    "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
                    "<ds:Reference URI=\"#p398\">"
                    "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms>"
                    "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
                    "<ds:DigestValue>%s</ds:DigestValue>"
                    "</ds:Reference>"
                    "</ds:SignedInfo>"
                    "<ds:SignatureValue>%s</ds:SignatureValue>"
                    "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
                    "</ds:Signature></Doc>", pdig_b64, csig_b64, cert_b64);

                CRYPT_XML_BLOB_T bx = { 1, (ULONG)strlen(xml_x509), (BYTE *)xml_x509 };
                HCRYPTXML_T hx = NULL;
                CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == S_OK && hx != NULL, "Open X509 Exc-C14N XML");
                if (hx) {
                    const CRYPT_XML_DOC_CTXT_T *dcx = NULL;
                    CHECK(pGetDoc(hx, &dcx) == S_OK && dcx->cSignature == 1, "X509 doc ctx");
                    const CRYPT_XML_SIGNATURE_T *sx = NULL;
                    CHECK(pGetSig(dcx->rgpSignature[0]->hSignature, &sx) == S_OK &&
                          sx->pKeyInfo && sx->pKeyInfo->hVerifyKey != NULL &&
                          sx->pKeyInfo->cKeyInfo == 1 && sx->pKeyInfo->rgKeyInfo[0].dwType == 4 /* X509DATA */,
                          "X509 KeyInfo extracted");
                    CHECK(pVerify(sx->hSignature, sx->pKeyInfo->hVerifyKey, 0) == S_OK,
                          "Exclusive C14N + #id + X509Certificate verification PASSES");
                    pClose(hx);
                }
                CertFreeCertificateContext(cert);
            }
            CryptDestroyKey(ckey);
            CryptReleaseContext(prov, 0);
            CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
        }
    }

    /* 6. Tamper & security regressions */
    /* 6a. Tampered <SignedInfo> -> NTE_BAD_SIGNATURE */
    {
        char tampered[8192];
        strcpy(tampered, xml_valid);
        char *p = strstr(tampered, "URI=\"\"");
        CHECK(p != NULL, "locate URI in SignedInfo");
        if (p) {
            /* Alter whitespace inside SignedInfo so XML stays valid but canonical bytes differ */
            char *q = strstr(tampered, "<ds:Reference");
            memmove(q + 1, q, strlen(q) + 1);
            *q = ' ';
            CRYPT_XML_BLOB_T bt = { 1, (ULONG)strlen(tampered), (BYTE *)tampered };
            HCRYPTXML_T ht = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bt, &ht) == S_OK && ht != NULL, "open tampered SignedInfo");
            if (ht) {
                const CRYPT_XML_DOC_CTXT_T *dct = NULL;
                pGetDoc(ht, &dct);
                CHECK(pVerify(dct->rgpSignature[0]->hSignature, NULL, 0) == (HRESULT)0x80090006,
                      "tampered <SignedInfo> FAILS with NTE_BAD_SIGNATURE");
                pClose(ht);
            }
        }
    }
    /* 6b. Tampered <SignatureValue> -> NTE_BAD_SIGNATURE */
    {
        char tampered[8192];
        strcpy(tampered, xml_valid);
        char *p = strstr(tampered, "<ds:SignatureValue>");
        CHECK(p != NULL, "locate SignatureValue");
        if (p) {
            p += strlen("<ds:SignatureValue>");
            p[4] = (p[4] == 'A') ? 'B' : 'A';
            CRYPT_XML_BLOB_T bt = { 1, (ULONG)strlen(tampered), (BYTE *)tampered };
            HCRYPTXML_T ht = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bt, &ht) == S_OK && ht != NULL, "open tampered SignatureValue");
            if (ht) {
                const CRYPT_XML_DOC_CTXT_T *dct = NULL;
                pGetDoc(ht, &dct);
                CHECK(pVerify(dct->rgpSignature[0]->hSignature, NULL, 0) == (HRESULT)0x80090006,
                      "tampered <SignatureValue> FAILS with NTE_BAD_SIGNATURE");
                pClose(ht);
            }
        }
    }
    /* 6c. Tampered referenced element (SignedInfo & SignatureValue untouched!) -> CRYPT_XML_E_INVALID_DIGEST */
    {
        char tampered[8192];
        strcpy(tampered, xml_valid);
        char *p = strstr(tampered, "AuthenticPayload398");
        CHECK(p != NULL, "locate referenced payload");
        if (p) {
            p[0] = 'X';
            CRYPT_XML_BLOB_T bt = { 1, (ULONG)strlen(tampered), (BYTE *)tampered };
            HCRYPTXML_T ht = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bt, &ht) == S_OK && ht != NULL, "open tampered payload");
            if (ht) {
                const CRYPT_XML_DOC_CTXT_T *dct = NULL;
                pGetDoc(ht, &dct);
                HCRYPTXML_T hst = dct->rgpSignature[0]->hSignature;
                CHECK(pVerify(hst, NULL, 0) == S_OK,
                      "tampered referenced element returns S_OK with DIGEST_INVALID status (Windows parity)");
                CHECK(pGetSt(hst, &st) == S_OK && (st.dwErrorStatus & 0x2u) != 0 && (st.dwInfoStatus & 0x00010000u) != 0,
                      "tampered element sets DIGEST_INVALID + SIGNATURE_VALID");
                pClose(ht);
            }
        }
    }
    /* 6d. Malformed / truncated XML and XXE DTD rejection */
    {
        CRYPT_XML_BLOB_T bm = { 1, (ULONG)strlen(xml_valid) - 1, (BYTE *)xml_valid };
        HCRYPTXML_T hm = (HCRYPTXML_T)(ULONG_PTR)0xdeadbeef;
        CHECK(pOpen(NULL, 0, NULL, 0, &bm, &hm) == (HRESULT)0x803D0000 /* WS_E_INVALID_FORMAT */ && hm == NULL,
              "truncated XML rejected with WS_E_INVALID_FORMAT and NULL handle");

        const char *xxe =
            "<?xml version=\"1.0\"?>"
            "<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]>"
            "<Envelope>&xxe;</Envelope>";
        CRYPT_XML_BLOB_T bx = { 1, (ULONG)strlen(xxe), (BYTE *)xxe };
        HCRYPTXML_T hx = (HCRYPTXML_T)(ULONG_PTR)0xdeadbeef;
        CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == (HRESULT)0x803D0000 && hx == NULL,
              "XXE DOCTYPE/ENTITY XML rejected with WS_E_INVALID_FORMAT");
    }

    /* 7. Review regressions: H1 (XSW duplicate singletons & unexpected children) */
    {
        char xsw[8192];
        HCRYPTXML_T hx = NULL;
        CRYPT_XML_BLOB_T bx;

        /* 7a. Duplicate <SignedInfo> */
        strcpy(xsw, xml_valid);
        char *si_end = strstr(xsw, "</ds:SignedInfo>");
        if (si_end) {
            si_end += strlen("</ds:SignedInfo>");
            const char *dup = "<ds:SignedInfo/>";
            memmove(si_end + strlen(dup), si_end, strlen(si_end) + 1);
            memcpy(si_end, dup, strlen(dup));
            bx.dwCharset = 1; bx.cbData = (ULONG)strlen(xsw); bx.pbData = (BYTE *)xsw;
            CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == (HRESULT)0x80092110 && hx == NULL,
                  "H1: duplicate <SignedInfo> rejected with CRYPT_XML_E_UNEXPECTED_XML");
        }
        /* 7b. Duplicate <SignatureValue> */
        strcpy(xsw, xml_valid);
        char *sv_end = strstr(xsw, "</ds:SignatureValue>");
        if (sv_end) {
            sv_end += strlen("</ds:SignatureValue>");
            const char *dup = "<ds:SignatureValue>AAAA</ds:SignatureValue>";
            memmove(sv_end + strlen(dup), sv_end, strlen(sv_end) + 1);
            memcpy(sv_end, dup, strlen(dup));
            bx.dwCharset = 1; bx.cbData = (ULONG)strlen(xsw); bx.pbData = (BYTE *)xsw;
            CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == (HRESULT)0x80092110 && hx == NULL,
                  "H1: duplicate <SignatureValue> rejected with CRYPT_XML_E_UNEXPECTED_XML");
        }
        /* 7c. Duplicate <Transforms> inside <Reference> */
        strcpy(xsw, xml_valid);
        char *tf_end = strstr(xsw, "</ds:Transforms>");
        if (tf_end) {
            tf_end += strlen("</ds:Transforms>");
            const char *dup = "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></ds:Transforms>";
            memmove(tf_end + strlen(dup), tf_end, strlen(tf_end) + 1);
            memcpy(tf_end, dup, strlen(dup));
            bx.dwCharset = 1; bx.cbData = (ULONG)strlen(xsw); bx.pbData = (BYTE *)xsw;
            CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == (HRESULT)0x80092110 && hx == NULL,
                  "H1: duplicate <Transforms> rejected with CRYPT_XML_E_UNEXPECTED_XML");
        }
        /* 7d. Unexpected child element inside <Transforms> */
        strcpy(xsw, xml_valid);
        tf_end = strstr(xsw, "</ds:Transforms>");
        if (tf_end) {
            const char *bogus = "<ds:Bogus/>";
            memmove(tf_end + strlen(bogus), tf_end, strlen(tf_end) + 1);
            memcpy(tf_end, bogus, strlen(bogus));
            bx.dwCharset = 1; bx.cbData = (ULONG)strlen(xsw); bx.pbData = (BYTE *)xsw;
            CHECK(pOpen(NULL, 0, NULL, 0, &bx, &hx) == (HRESULT)0x80092110 && hx == NULL,
                  "H1: unexpected child in <Transforms> rejected with CRYPT_XML_E_UNEXPECTED_XML");
        }
    }

    /* 8. Review regressions: M1 (Transform pipeline ordering & binary-safe base64) */
    {
        /* Helper to build RSA-signed doc with custom transforms/payload */
        /* 8a. [C14N, enveloped-signature] -> CRYPT_XML_E_TRANSFORM */
        char si_badord[2048];
        snprintf(si_badord, sizeof si_badord,
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
            "<ds:Reference URI=\"\">"
            "<ds:Transforms>"
            "<ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:Transform>"
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>"
            "</ds:Transforms>"
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo>", env_digest_b64);
        BYTE h1[32], s1[512]; ULONG sl1 = 0; char sb1[1024];
        sha256_bytes(si_badord, (DWORD)strlen(si_badord), h1);
        BCryptSignHash(rsa_key, &pad, h1, 32, s1, sizeof s1, &sl1, BCRYPT_PAD_PKCS1);
        b64_encode_raw(s1, sl1, sb1, sizeof sb1);
        char xml_badord[4096];
        snprintf(xml_badord, sizeof xml_badord,
            "<Root><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Root>", si_badord, sb1);
        CRYPT_XML_BLOB_T b1 = { 1, (ULONG)strlen(xml_badord), (BYTE *)xml_badord };
        HCRYPTXML_T hd1 = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &b1, &hd1) == S_OK && hd1 != NULL, "M1: open [C14N, enveloped-signature]");
        if (hd1) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hd1, &dc);
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == (HRESULT)0x80092105 /* CRYPT_XML_E_TRANSFORM */,
                  "M1: [C14N, enveloped-signature] rejected with CRYPT_XML_E_TRANSFORM");
            pClose(hd1);
        }

        /* 8b. [enveloped-signature, base64] excludes <Signature> text nodes */
        const char *raw_txt = "Hello398EnvelopedBase64";
        char b64_txt[128], dig_b64[128];
        BYTE dig_raw[32];
        b64_encode_raw((const BYTE *)raw_txt, (DWORD)strlen(raw_txt), b64_txt, sizeof b64_txt);
        sha256_bytes(raw_txt, (DWORD)strlen(raw_txt), dig_raw);
        b64_encode_raw(dig_raw, 32, dig_b64, sizeof dig_b64);
        char si_eb[2048];
        snprintf(si_eb, sizeof si_eb,
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
            "<ds:Reference URI=\"\">"
            "<ds:Transforms>"
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>"
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"></ds:Transform>"
            "</ds:Transforms>"
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo>", dig_b64);
        sha256_bytes(si_eb, (DWORD)strlen(si_eb), h1);
        sl1 = 0;
        BCryptSignHash(rsa_key, &pad, h1, 32, s1, sizeof s1, &sl1, BCRYPT_PAD_PKCS1);
        b64_encode_raw(s1, sl1, sb1, sizeof sb1);
        char xml_eb[4096];
        snprintf(xml_eb, sizeof xml_eb,
            "<Root>%s<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Root>", b64_txt, si_eb, sb1);
        CRYPT_XML_BLOB_T beb = { 1, (ULONG)strlen(xml_eb), (BYTE *)xml_eb };
        HCRYPTXML_T heb = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &beb, &heb) == S_OK && heb != NULL, "M1: open [enveloped-signature, base64]");
        if (heb) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(heb, &dc);
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == S_OK,
                  "M1: [enveloped-signature, base64] skips <Signature> text and PASSES");
            pClose(heb);
        }

        /* 8c. [base64, base64] where first decode yields embedded NUL ("AAAA\0junk") must FAIL */
        const BYTE nul_inner[9] = { 'A', 'A', 'A', 'A', 0, '!', '!', '!', '!' };
        char outer_b64[64];
        b64_encode_raw(nul_inner, sizeof nul_inner, outer_b64, sizeof outer_b64);
        char si_bb[2048];
        snprintf(si_bb, sizeof si_bb,
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
            "<ds:Reference URI=\"#b64n\">"
            "<ds:Transforms>"
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"></ds:Transform>"
            "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#base64\"></ds:Transform>"
            "</ds:Transforms>"
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo>", dig_b64);
        sha256_bytes(si_bb, (DWORD)strlen(si_bb), h1);
        sl1 = 0;
        BCryptSignHash(rsa_key, &pad, h1, 32, s1, sizeof s1, &sl1, BCRYPT_PAD_PKCS1);
        b64_encode_raw(s1, sl1, sb1, sizeof sb1);
        char xml_bb[4096];
        snprintf(xml_bb, sizeof xml_bb,
            "<Root><B Id=\"b64n\">%s</B><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Root>", outer_b64, si_bb, sb1);
        CRYPT_XML_BLOB_T bbb = { 1, (ULONG)strlen(xml_bb), (BYTE *)xml_bb };
        HCRYPTXML_T hbb = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &bbb, &hbb) == S_OK && hbb != NULL, "M1: open [base64, base64] NUL test");
        if (hbb) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hbb, &dc);
            CRYPT_XML_STATUS_T bbst = { 0, 0, 0 };
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == S_OK &&
                  pGetSt(dc->rgpSignature[0]->hSignature, &bbst) == S_OK && (bbst.dwErrorStatus & 0x2u) != 0,
                  "M1: [base64, base64] rejects embedded NUL with DIGEST_INVALID");
            pClose(hbb);
        }
    }

    /* 9. Review regressions: M2 + L2 (ECDSA P-256 & DSA-1024 raw r||s, exact length, hVerifyKey, STATUS_KEY_AVAILABLE) */
    {
        /* 9a. ECDSA P-256 */
        BCRYPT_ALG_HANDLE ec_alg = NULL;
        BCRYPT_KEY_HANDLE ec_key = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&ec_alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == 0 &&
              BCryptGenerateKeyPair(ec_alg, &ec_key, 256, 0) == 0 &&
              BCryptFinalizeKeyPair(ec_key, 0) == 0, "M2: BCryptGenKey ECDSA_P256");
        if (ec_key) {
            BYTE ec_pub[128]; ULONG ec_plen = 0;
            CHECK(BCryptExportKey(ec_key, NULL, BCRYPT_ECCPUBLIC_BLOB, ec_pub, sizeof ec_pub, &ec_plen, 0) == 0 && ec_plen == 72,
                  "M2: export ECDSA P-256 pubkey");
            BYTE uncomp[65]; uncomp[0] = 0x04;
            memcpy(uncomp + 1, ec_pub + 8, 64);
            char ec_pk_b64[256];
            b64_encode_raw(uncomp, 65, ec_pk_b64, sizeof ec_pk_b64);

            const char *c14n_p = "<Item Id=\"ec398\">EcdsaBody</Item>";
            BYTE pd[32]; char pd_b64[128];
            sha256_bytes(c14n_p, (DWORD)strlen(c14n_p), pd);
            b64_encode_raw(pd, 32, pd_b64, sizeof pd_b64);

            char si_ec[2048];
            snprintf(si_ec, sizeof si_ec,
                "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\"></ds:CanonicalizationMethod>"
                "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>"
                "<ds:Reference URI=\"#ec398\">"
                "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\"></ds:Transform></ds:Transforms>"
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
                "<ds:DigestValue>%s</ds:DigestValue>"
                "</ds:Reference></ds:SignedInfo>", pd_b64);
            BYTE sih[32], ecsig[64]; ULONG ecslen = 0;
            sha256_bytes(si_ec, (DWORD)strlen(si_ec), sih);
            CHECK(BCryptSignHash(ec_key, NULL, sih, 32, ecsig, sizeof ecsig, &ecslen, 0) == 0 && ecslen == 64,
                  "M2: BCryptSignHash ECDSA P-256 (len=%lu)", (unsigned long)ecslen);
            char ecsig_b64[256];
            b64_encode_raw(ecsig, 64, ecsig_b64, sizeof ecsig_b64);

            char xml_ec[4096];
            snprintf(xml_ec, sizeof xml_ec,
                "<Doc><Item Id=\"ec398\">EcdsaBody</Item>"
                "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
                "<ds:SignatureValue>%s</ds:SignatureValue>"
                "<ds:KeyInfo><ds:KeyValue>"
                "<dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">"
                "<dsig11:NamedCurve URI=\"urn:oid:1.2.840.10045.3.1.7\"/>"
                "<dsig11:PublicKey>%s</dsig11:PublicKey>"
                "</dsig11:ECKeyValue></ds:KeyValue></ds:KeyInfo>"
                "</ds:Signature></Doc>", si_ec, ecsig_b64, ec_pk_b64);
            CRYPT_XML_BLOB_T bec = { 1, (ULONG)strlen(xml_ec), (BYTE *)xml_ec };
            HCRYPTXML_T hec = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bec, &hec) == S_OK && hec != NULL, "M2: open ECDSA C14N 1.1 XML");
            if (hec) {
                const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hec, &dc);
                const CRYPT_XML_SIGNATURE_T *sg = NULL; pGetSig(dc->rgpSignature[0]->hSignature, &sg);
                CHECK(sg->pKeyInfo && sg->pKeyInfo->hVerifyKey != NULL, "L2: ECDSA KeyInfo hVerifyKey non-NULL");
                CRYPT_XML_STATUS_T est = { 0, 0, 0 };
                CHECK(pGetSt(sg->hSignature, &est) == S_OK && (est.dwInfoStatus & 0x2u) == 0,
                      "L2: STATUS_KEY_AVAILABLE omitted before verify (Windows parity)");
                CHECK(pVerify(sg->hSignature, sg->pKeyInfo->hVerifyKey, 0) == S_OK,
                      "M2/L4: ECDSA P-256 + C14N 1.1 verification PASSES");
                CHECK(pGetSt(sg->hSignature, &est) == S_OK && (est.dwInfoStatus & 0x00010008u) == 0x00010008u && (est.dwInfoStatus & 0x2u) == 0,
                      "L2: valid info status after verify (info=%#lx)", (unsigned long)est.dwInfoStatus);
                pClose(hec);
            }

            /* Zero-padded 66-byte malleable ECDSA signature (0x00 || r || 0x00 || s) MUST FAIL */
            BYTE mal_sig[66];
            mal_sig[0] = 0; memcpy(mal_sig + 1, ecsig, 32);
            mal_sig[33] = 0; memcpy(mal_sig + 34, ecsig + 32, 32);
            char mal_b64[256];
            b64_encode_raw(mal_sig, 66, mal_b64, sizeof mal_b64);
            snprintf(xml_ec, sizeof xml_ec,
                "<Doc><Item Id=\"ec398\">EcdsaBody</Item>"
                "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
                "<ds:SignatureValue>%s</ds:SignatureValue>"
                "<ds:KeyInfo><ds:KeyValue>"
                "<dsig11:ECKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">"
                "<dsig11:NamedCurve URI=\"urn:oid:1.2.840.10045.3.1.7\"/>"
                "<dsig11:PublicKey>%s</dsig11:PublicKey>"
                "</dsig11:ECKeyValue></ds:KeyValue></ds:KeyInfo>"
                "</ds:Signature></Doc>", si_ec, mal_b64, ec_pk_b64);
            bec.cbData = (ULONG)strlen(xml_ec); bec.pbData = (BYTE *)xml_ec;
            hec = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bec, &hec) == S_OK && hec != NULL, "M2: open padded ECDSA XML");
            if (hec) {
                const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hec, &dc);
                CHECK(pVerify(dc->rgpSignature[0]->hSignature, ec_key, 0) == (HRESULT)0x80090006,
                      "M2: zero-padded 66-byte malleable ECDSA r||s REJECTED with NTE_BAD_SIGNATURE");
                pClose(hec);
            }
            BCryptDestroyKey(ec_key);
        }
        if (ec_alg) BCryptCloseAlgorithmProvider(ec_alg, 0);

        /* 9b. DSA-1024 + <DSAKeyValue> hVerifyKey (L2) + malleable length rejection (M2) */
        BCRYPT_ALG_HANDLE dsa_alg = NULL;
        BCRYPT_KEY_HANDLE dsa_key = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&dsa_alg, BCRYPT_DSA_ALGORITHM, NULL, 0) == 0 &&
              BCryptGenerateKeyPair(dsa_alg, &dsa_key, 1024, 0) == 0 &&
              BCryptFinalizeKeyPair(dsa_key, 0) == 0, "M2/L2: BCryptGenKey DSA-1024");
        if (dsa_key) {
            BYTE dpub[1024]; ULONG dplen = 0;
            CHECK(BCryptExportKey(dsa_key, NULL, BCRYPT_DSA_PUBLIC_BLOB, dpub, sizeof dpub, &dplen, 0) == 0 && dplen == 52 + 3 * 128,
                  "L2: export DSAPUBLICBLOB (len=%lu)", (unsigned long)dplen);
            char pb64[256], qb64[64], gb64[256], yb64[256];
            b64_encode_raw(dpub + 32, 20, qb64, sizeof qb64);
            b64_encode_raw(dpub + 52, 128, pb64, sizeof pb64);
            b64_encode_raw(dpub + 52 + 128, 128, gb64, sizeof gb64);
            b64_encode_raw(dpub + 52 + 256, 128, yb64, sizeof yb64);

            const char *c14n_d = "<Item Id=\"dsa398\">DsaBody</Item>";
            BYTE pd[32]; char pd_b64[128];
            sha256_bytes(c14n_d, (DWORD)strlen(c14n_d), pd);
            b64_encode_raw(pd, 32, pd_b64, sizeof pd_b64);

            char si_dsa[2048];
            snprintf(si_dsa, sizeof si_dsa,
                "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
                "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#dsa-sha1\"></ds:SignatureMethod>"
                "<ds:Reference URI=\"#dsa398\">"
                "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
                "<ds:DigestValue>%s</ds:DigestValue>"
                "</ds:Reference></ds:SignedInfo>", pd_b64);
            BYTE sh1[20], dsig[40]; ULONG dslen = 0;
            sha1_bytes(si_dsa, (DWORD)strlen(si_dsa), sh1);
            CHECK(BCryptSignHash(dsa_key, NULL, sh1, 20, dsig, sizeof dsig, &dslen, 0) == 0 && dslen == 40,
                  "M2/L2: BCryptSignHash DSA-SHA1 (len=%lu)", (unsigned long)dslen);
            char dsig_b64[128];
            b64_encode_raw(dsig, 40, dsig_b64, sizeof dsig_b64);

            char xml_dsa[4096];
            snprintf(xml_dsa, sizeof xml_dsa,
                "<Doc><Item Id=\"dsa398\">DsaBody</Item>"
                "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
                "<ds:SignatureValue>%s</ds:SignatureValue>"
                "<ds:KeyInfo><ds:KeyValue><ds:DSAKeyValue>"
                "<ds:P>%s</ds:P><ds:Q>%s</ds:Q><ds:G>%s</ds:G><ds:Y>%s</ds:Y>"
                "</ds:DSAKeyValue></ds:KeyValue></ds:KeyInfo>"
                "</ds:Signature></Doc>", si_dsa, dsig_b64, pb64, qb64, gb64, yb64);
            CRYPT_XML_BLOB_T bdsa = { 1, (ULONG)strlen(xml_dsa), (BYTE *)xml_dsa };
            HCRYPTXML_T hdsa = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bdsa, &hdsa) == S_OK && hdsa != NULL, "L2: open DSA XML");
            if (hdsa) {
                const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hdsa, &dc);
                const CRYPT_XML_SIGNATURE_T *sg = NULL; pGetSig(dc->rgpSignature[0]->hSignature, &sg);
                CHECK(sg->pKeyInfo && sg->pKeyInfo->hVerifyKey != NULL, "L2: DSA KeyInfo hVerifyKey non-NULL");
                CHECK(pVerify(sg->hSignature, sg->pKeyInfo->hVerifyKey, 0) == S_OK, "M2/L2: DSA-SHA1 verification PASSES");
                pClose(hdsa);
            }

            /* Zero-padded 42-byte malleable DSA signature MUST FAIL */
            BYTE dmal[42];
            dmal[0] = 0; memcpy(dmal + 1, dsig, 20);
            dmal[21] = 0; memcpy(dmal + 22, dsig + 20, 20);
            char dmal_b64[128];
            b64_encode_raw(dmal, 42, dmal_b64, sizeof dmal_b64);
            snprintf(xml_dsa, sizeof xml_dsa,
                "<Doc><Item Id=\"dsa398\">DsaBody</Item>"
                "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
                "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Doc>", si_dsa, dmal_b64);
            bdsa.cbData = (ULONG)strlen(xml_dsa); bdsa.pbData = (BYTE *)xml_dsa;
            hdsa = NULL;
            CHECK(pOpen(NULL, 0, NULL, 0, &bdsa, &hdsa) == S_OK && hdsa != NULL, "M2: open padded DSA XML");
            if (hdsa) {
                const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hdsa, &dc);
                CHECK(pVerify(dc->rgpSignature[0]->hSignature, dsa_key, 0) == (HRESULT)0x80090006,
                      "M2: zero-padded 42-byte malleable DSA r||s REJECTED with NTE_BAD_SIGNATURE");
                pClose(hdsa);
            }
            BCryptDestroyKey(dsa_key);
        }
        if (dsa_alg) BCryptCloseAlgorithmProvider(dsa_alg, 0);
    }

    /* 10. Review regressions: M3 (ISO-8859-1 with CHARSET_AUTO), L4 (Duplicate ID & Exc-C14N InclusiveNamespaces) */
    {
        /* 10a. ISO-8859-1 with Latin-1 byte 0xE9 ('é') -> canonicalizes to UTF-8 0xC3 0xA9 */
        const BYTE c14n_lat[] = "<Doc><Txt Id=\"l1\">Caf\xC3\xA9</Txt></Doc>";
        BYTE ld[32]; char ld_b64[128];
        sha256_bytes("<Txt Id=\"l1\">Caf\xC3\xA9</Txt>", (DWORD)strlen("<Txt Id=\"l1\">Caf\xC3\xA9</Txt>"), ld);
        b64_encode_raw(ld, 32, ld_b64, sizeof ld_b64);
        (void)c14n_lat;
        char si_lat[2048];
        snprintf(si_lat, sizeof si_lat,
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"></ds:CanonicalizationMethod>"
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
            "<ds:Reference URI=\"#l1\">"
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo>", ld_b64);
        BYTE lh[32], ls[512]; ULONG lsl = 0; char lsb64[1024];
        sha256_bytes(si_lat, (DWORD)strlen(si_lat), lh);
        BCryptSignHash(rsa_key, &pad, lh, 32, ls, sizeof ls, &lsl, BCRYPT_PAD_PKCS1);
        b64_encode_raw(ls, lsl, lsb64, sizeof lsb64);
        char xml_lat[4096];
        snprintf(xml_lat, sizeof xml_lat,
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>"
            "<Doc><Txt Id=\"l1\">Caf\xE9</Txt>"
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Doc>", si_lat, lsb64);
        CRYPT_XML_BLOB_T blat = { 0 /* AUTO */, (ULONG)strlen(xml_lat), (BYTE *)xml_lat };
        HCRYPTXML_T hlat = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &blat, &hlat) == S_OK && hlat != NULL, "M3: ISO-8859-1 opens with CHARSET_AUTO");
        if (hlat) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hlat, &dc);
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == S_OK, "M3: ISO-8859-1 XML verifies S_OK");
            pClose(hlat);
        }

        /* 10b. Duplicate Id="l1" -> CRYPT_XML_E_NON_UNIQUE_ID (0x80092112) */
        snprintf(xml_lat, sizeof xml_lat,
            "<Doc><Txt Id=\"l1\">One</Txt><Txt Id=\"l1\">Two</Txt>"
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Doc>", si_lat, lsb64);
        blat.dwCharset = 1; blat.cbData = (ULONG)strlen(xml_lat); blat.pbData = (BYTE *)xml_lat;
        hlat = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &blat, &hlat) == S_OK && hlat != NULL, "L4: open duplicate-ID XML");
        if (hlat) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hlat, &dc);
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == (HRESULT)0x80092112 /* CRYPT_XML_E_NON_UNIQUE_ID */,
                  "L4: duplicate ID rejected with CRYPT_XML_E_NON_UNIQUE_ID");
            pClose(hlat);
        }

        /* 10c. Exclusive C14N with <ec:InclusiveNamespaces PrefixList="#default ns1"/> */
        const char *c14n_inc = "<Pay xmlns=\"urn:def\" xmlns:ns1=\"urn:one\" Id=\"inc1\">Body</Pay>";
        BYTE idg[32]; char idg_b64[128];
        sha256_bytes(c14n_inc, (DWORD)strlen(c14n_inc), idg);
        b64_encode_raw(idg, 32, idg_b64, sizeof idg_b64);
        char si_inc[2048];
        snprintf(si_inc, sizeof si_inc,
            "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>"
            "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>"
            "<ds:Reference URI=\"#inc1\">"
            "<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">"
            "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"#default ns1\"></ec:InclusiveNamespaces>"
            "</ds:Transform></ds:Transforms>"
            "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>"
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo>", idg_b64);
        sha256_bytes(si_inc, (DWORD)strlen(si_inc), lh);
        lsl = 0;
        BCryptSignHash(rsa_key, &pad, lh, 32, ls, sizeof ls, &lsl, BCRYPT_PAD_PKCS1);
        b64_encode_raw(ls, lsl, lsb64, sizeof lsb64);
        char xml_inc[4096];
        snprintf(xml_inc, sizeof xml_inc,
            "<Doc xmlns=\"urn:def\" xmlns:ns1=\"urn:one\" xmlns:drop=\"urn:drop\">"
            "<Pay Id=\"inc1\">Body</Pay>"
            "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">%s"
            "<ds:SignatureValue>%s</ds:SignatureValue></ds:Signature></Doc>", si_inc, lsb64);
        CRYPT_XML_BLOB_T binc = { 1, (ULONG)strlen(xml_inc), (BYTE *)xml_inc };
        HCRYPTXML_T hinc = NULL;
        CHECK(pOpen(NULL, 0, NULL, 0, &binc, &hinc) == S_OK && hinc != NULL, "L4: open Exc-C14N InclusiveNamespaces XML");
        if (hinc) {
            const CRYPT_XML_DOC_CTXT_T *dc = NULL; pGetDoc(hinc, &dc);
            CHECK(pVerify(dc->rgpSignature[0]->hSignature, rsa_key, 0) == S_OK,
                  "L4: Exc-C14N InclusiveNamespaces PrefixList=\"#default ns1\" PASSES");
            pClose(hinc);
        }
    }

    BCryptDestroyKey(rsa_key);
    BCryptDestroyKey(rsa_key2);
    BCryptCloseAlgorithmProvider(rsa_alg, 0);
    /* 10. Topic 431: Encode/Sign/Encode-callback/Decode/Verify + AlgInfo/Transforms/ImportPublicKey */
    {
        typedef struct {
            DWORD cbSize; const WCHAR *wszAlgorithmURI; const WCHAR *wszName; DWORD dwGroupId;
            const WCHAR *wszCNGAlgid; const WCHAR *wszCNGExtraAlgid; DWORD dwSignFlags; DWORD dwVerifyFlags;
            void *pvPaddingInfo; void *pvExtraInfo;
        } CRYPT_XML_ALG_INFO_T;
        typedef struct { ULONG cbSize; ULONG cTransformInfo; void **rgpTransformInfo; } CRYPT_XML_TF_CFG_T;
        typedef struct { ULONG cbData; BYTE *pbData; } CRYPT_XML_DBLOB_T;
        typedef struct {
            DWORD dwType;
            union {
                struct { CRYPT_XML_DBLOB_T Modulus; CRYPT_XML_DBLOB_T Exponent; } RSAKeyValue;
                BYTE pad[120];
            } u;
        } CRYPT_XML_KV_T;
        typedef struct {
            void *pvCallbackState; ULONG cbBufferSize;
            HRESULT (WINAPI *pfnRead)(void *, BYTE *, ULONG, ULONG *);
            HRESULT (WINAPI *pfnClose)(void *);
        } CRYPT_XML_DP_T;
        typedef HRESULT (WINAPI *pWriteCb_t)(void *, const BYTE *, ULONG);
        typedef BOOL    (WINAPI *pEnumCb_t)(const CRYPT_XML_ALG_INFO_T *, void *);

        HRESULT (WINAPI *pOpenEnc)(const void *, DWORD, LPCWSTR, const void *, ULONG, const void *, HCRYPTXML_T *) =
            (void *)GetProcAddress(cxml, "CryptXmlOpenToEncode");
        HRESULT (WINAPI *pAddObj)(HCRYPTXML_T, DWORD, const void *, ULONG, const CRYPT_XML_BLOB_T *, const void **) =
            (void *)GetProcAddress(cxml, "CryptXmlAddObject");
        HRESULT (WINAPI *pCreateRef)(HCRYPTXML_T, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const CRYPT_XML_ALGORITHM_T *, ULONG, const CRYPT_XML_ALGORITHM_T *, HCRYPTXML_T *) =
            (void *)GetProcAddress(cxml, "CryptXmlCreateReference");
        HRESULT (WINAPI *pDigestRef)(HCRYPTXML_T, DWORD, CRYPT_XML_DP_T *) =
            (void *)GetProcAddress(cxml, "CryptXmlDigestReference");
        HRESULT (WINAPI *pSetHmac)(HCRYPTXML_T, const BYTE *, ULONG) =
            (void *)GetProcAddress(cxml, "CryptXmlSetHMACSecret");
        HRESULT (WINAPI *pSign)(HCRYPTXML_T, ULONG_PTR, DWORD, DWORD, DWORD, const void *, const CRYPT_XML_ALGORITHM_T *, const CRYPT_XML_ALGORITHM_T *) =
            (void *)GetProcAddress(cxml, "CryptXmlSign");
        HRESULT (WINAPI *pEncode)(HCRYPTXML_T, DWORD, const void *, ULONG, void *, pWriteCb_t) =
            (void *)GetProcAddress(cxml, "CryptXmlEncode");
        HRESULT (WINAPI *pGetRef)(HCRYPTXML_T, const void **) =
            (void *)GetProcAddress(cxml, "CryptXmlGetReference");
        HRESULT (WINAPI *pGetTfs)(const CRYPT_XML_TF_CFG_T **) =
            (void *)GetProcAddress(cxml, "CryptXmlGetTransforms");
        HRESULT (WINAPI *pEnumAlg)(DWORD, DWORD, void *, pEnumCb_t) =
            (void *)GetProcAddress(cxml, "CryptXmlEnumAlgorithmInfo");
        const CRYPT_XML_ALG_INFO_T *(WINAPI *pFindAlg)(DWORD, const void *, DWORD, DWORD) =
            (void *)GetProcAddress(cxml, "CryptXmlFindAlgorithmInfo");
        HRESULT (WINAPI *pGetAlg)(const CRYPT_XML_ALGORITHM_T *, DWORD, CRYPT_XML_ALG_INFO_T **) =
            (void *)GetProcAddress(cxml, "CryptXmlGetAlgorithmInfo");
        HRESULT (WINAPI *pImpPub)(DWORD, const CRYPT_XML_KV_T *, BCRYPT_KEY_HANDLE *) =
            (void *)GetProcAddress(cxml, "CryptXmlImportPublicKey");

        CHECK(pOpenEnc && pAddObj && pCreateRef && pDigestRef && pSetHmac && pSign && pEncode &&
              pGetRef && pGetTfs && pEnumAlg && pFindAlg && pGetAlg && pImpPub,
              "Topic 431: all 13 new cryptxml exports resolved");

        if (pGetTfs && pFindAlg && pGetAlg && pImpPub && pOpenEnc && pAddObj && pCreateRef && pSetHmac && pSign && pEncode && pGetRef) {
            const CRYPT_XML_TF_CFG_T *tcfg = NULL;
            CHECK(pGetTfs(&tcfg) == S_OK && tcfg != NULL && tcfg->cTransformInfo >= 6, "CryptXmlGetTransforms");

            const CRYPT_XML_ALG_INFO_T *ai = pFindAlg(1 /* URI */, L"http://www.w3.org/2001/04/xmlenc#sha256", 1 /* HASH */, 0);
            CHECK(ai != NULL && wcscmp(ai->wszName, L"SHA256") == 0, "CryptXmlFindAlgorithmInfo SHA256");

            CRYPT_XML_ALGORITHM_T qa;
            memset(&qa, 0, sizeof(qa));
            qa.cbSize = sizeof(qa);
            qa.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
            CRYPT_XML_ALG_INFO_T *ai_copy = NULL;
            CHECK(pGetAlg(&qa, 0, &ai_copy) == S_OK && ai_copy != NULL && wcscmp(ai_copy->wszName, L"RSA-SHA256") == 0,
                  "CryptXmlGetAlgorithmInfo RSA-SHA256");
            if (ai_copy) LocalFree(ai_copy);

            /* CryptXmlImportPublicKey for RSA */
            CRYPT_XML_KV_T kv;
            memset(&kv, 0, sizeof(kv));
            kv.dwType = 2 /* RSA */;
            kv.u.RSAKeyValue.Modulus.cbData = rhdr->cbModulus;
            kv.u.RSAKeyValue.Modulus.pbData = (BYTE *)mod_bytes;
            kv.u.RSAKeyValue.Exponent.cbData = rhdr->cbPublicExp;
            kv.u.RSAKeyValue.Exponent.pbData = (BYTE *)exp_bytes;
            BCRYPT_KEY_HANDLE imp_key = NULL;
            CHECK(pImpPub(0, &kv, &imp_key) == S_OK && imp_key != NULL, "CryptXmlImportPublicKey RSA");
            if (imp_key) BCryptDestroyKey(imp_key);

            /* L1: Oversized RSA/ECDSA cbData rejected BEFORE probing memory */
            {
                void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                CRYPT_XML_KV_T bad_kv;
                memset(&bad_kv, 0, sizeof(bad_kv));
                bad_kv.dwType = 2 /* RSA */;
                bad_kv.u.RSAKeyValue.Modulus.cbData = 0x100000u;
                bad_kv.u.RSAKeyValue.Modulus.pbData = (BYTE *)noacc;
                bad_kv.u.RSAKeyValue.Exponent.cbData = 3;
                bad_kv.u.RSAKeyValue.Exponent.pbData = (BYTE *)exp_bytes;
                BCRYPT_KEY_HANDLE bad_k = NULL;
                CHECK(pImpPub(0, &bad_kv, &bad_k) == (HRESULT)0x8009210F && bad_k == NULL,
                      "L1: CryptXmlImportPublicKey rejects oversized RSA modulus before probing");
                if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
            }

            /* M5: CryptXmlSign applies reference <Transforms> (Exclusive C14N) when auto-digesting #id <Object> */
            {
                HCRYPTXML_T htenc = NULL;
                CHECK(pOpenEnc(NULL, 0, L"SigExc431", NULL, 0, NULL, &htenc) == S_OK && htenc != NULL,
                      "M5: CryptXmlOpenToEncode Exc-C14N");
                if (htenc) {
                    const char *obj_ns = "<Object Id=\"ObjExc431\" xmlns:unused=\"urn:unused:ns\"><Item>ExcPayload431</Item></Object>";
                    CRYPT_XML_BLOB_T oblob_ns = { 1, (ULONG)strlen(obj_ns), (BYTE *)obj_ns };
                    CHECK(pAddObj(htenc, 0, NULL, 0, &oblob_ns, NULL) == S_OK, "M5: CryptXmlAddObject with unused ns");
                    CRYPT_XML_ALGORITHM_T dm_t, sm_t, cm_t, tf_exc;
                    memset(&dm_t, 0, sizeof(dm_t)); dm_t.cbSize = sizeof(dm_t); dm_t.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
                    memset(&sm_t, 0, sizeof(sm_t)); sm_t.cbSize = sizeof(sm_t); sm_t.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
                    memset(&cm_t, 0, sizeof(cm_t)); cm_t.cbSize = sizeof(cm_t); cm_t.wszAlgorithm = L"http://www.w3.org/2001/10/xml-exc-c14n#";
                    memset(&tf_exc, 0, sizeof(tf_exc)); tf_exc.cbSize = sizeof(tf_exc); tf_exc.wszAlgorithm = L"http://www.w3.org/2001/10/xml-exc-c14n#";
                    HCRYPTXML_T href_t = NULL;
                    CHECK(pCreateRef(htenc, 0, L"RefExc", L"#ObjExc431", NULL, &dm_t, 1, &tf_exc, &href_t) == S_OK && href_t != NULL,
                          "M5: CryptXmlCreateReference with Exc-C14N transform");
                    const BYTE hk_t[] = "ExcTransformSecret431";
                    CHECK(pSetHmac(htenc, hk_t, (ULONG)sizeof(hk_t) - 1) == S_OK, "M5: SetHMACSecret");
                    CHECK(pSign(htenc, 0, 0, 0, 0, NULL, &sm_t, &cm_t) == S_OK, "M5: CryptXmlSign with Exc-C14N transform");
                    CXML431_BUF_T enc_t;
                    enc_t.len = 0; enc_t.buf[0] = 0;
                    CHECK(pEncode(htenc, 1, NULL, 0, &enc_t, cxml431_write_cb) == S_OK && enc_t.len > 100, "M5: CryptXmlEncode");
                    pClose(htenc);

                    CRYPT_XML_BLOB_T dec_t = { 1, enc_t.len, (BYTE *)enc_t.buf };
                    HCRYPTXML_T hdec_t = NULL;
                    CHECK(pOpen(NULL, 0, NULL, 0, &dec_t, &hdec_t) == S_OK && hdec_t != NULL, "M5: Decode Exc-C14N XML");
                    if (hdec_t) {
                        const CRYPT_XML_DOC_CTXT_T *dc_t = NULL;
                        CHECK(pGetDoc(hdec_t, &dc_t) == S_OK && dc_t && dc_t->cSignature == 1, "M5: GetDocContext");
                        HCRYPTXML_T hs_t = dc_t->rgpSignature[0]->hSignature;
                        CHECK(pSetHmac(hs_t, hk_t, (ULONG)sizeof(hk_t) - 1) == S_OK, "M5: SetHMACSecret decode");
                        CHECK(pVerify(hs_t, NULL, 0) == S_OK, "M5: CryptXmlVerifySignature PASSES with Exc-C14N transform on #Object!");
                        pClose(hdec_t);
                    }
                }
            }

            /* Full HMAC-SHA256 OpenToEncode -> AddObject -> CreateReference -> SetHMACSecret -> Sign -> Encode -> OpenToDecode -> Verify */
            HCRYPTXML_T henc = NULL;
            CHECK(pOpenEnc(NULL, 0, L"Sig431", NULL, 0, NULL, &henc) == S_OK && henc != NULL, "CryptXmlOpenToEncode");
            if (henc) {
                const char *obj_xml = "<Object Id=\"Obj431\">SignedPayload431</Object>";
                CRYPT_XML_BLOB_T oblob = { 1, (ULONG)strlen(obj_xml), (BYTE *)obj_xml };
                const void *pobj = NULL;
                CHECK(pAddObj(henc, 0, NULL, 0, &oblob, &pobj) == S_OK && pobj != NULL, "CryptXmlAddObject");

                CRYPT_XML_ALGORITHM_T dm, sm, cm;
                memset(&dm, 0, sizeof(dm)); dm.cbSize = sizeof(dm); dm.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
                memset(&sm, 0, sizeof(sm)); sm.cbSize = sizeof(sm); sm.wszAlgorithm = L"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
                memset(&cm, 0, sizeof(cm)); cm.cbSize = sizeof(cm); cm.wszAlgorithm = L"http://www.w3.org/TR/2001/REC-xml-c14n-20010315";

                HCRYPTXML_T href = NULL;
                CHECK(pCreateRef(henc, 0, L"Ref431", L"#Obj431", NULL, &dm, 0, NULL, &href) == S_OK && href != NULL,
                      "CryptXmlCreateReference");
                const void *ref_ptr = NULL;
                CHECK(pGetRef(href, &ref_ptr) == S_OK && ref_ptr != NULL, "CryptXmlGetReference");

                const BYTE hmac_key[] = "TitaniaSuperSecretKey431!";
                CHECK(pSetHmac(henc, hmac_key, (ULONG)sizeof(hmac_key) - 1) == S_OK, "CryptXmlSetHMACSecret");
                CHECK(pSign(henc, 0, 0, 0, 0, NULL, &sm, &cm) == S_OK, "CryptXmlSign HMAC-SHA256");

                /* Enum algorithm info callback */
                DWORD alg_cnt = 0;
                CHECK(pEnumAlg(0, 0, &alg_cnt, (pEnumCb_t)cxml431_enum_cb) == S_OK && alg_cnt >= 14,
                      "CryptXmlEnumAlgorithmInfo count=%lu", (unsigned long)alg_cnt);

                /* Digest reference via guest data provider callback */
                HCRYPTXML_T href_ext = NULL;
                CHECK(pCreateRef(henc, 0, L"RefExt", L"urn:ext:431", NULL, &dm, 0, NULL, &href_ext) == S_OK && href_ext != NULL,
                      "CryptXmlCreateReference external");
                CXML431_DP_STATE_T dps = { (const BYTE *)"ExternalStream431", 17, 0, 0 };
                CRYPT_XML_DP_T dp = { &dps, 8, cxml431_dp_read, cxml431_dp_close };
                CHECK(pDigestRef(href_ext, 0, &dp) == S_OK && dps.closed == 1, "CryptXmlDigestReference callback");

                /* Re-sign with both references, encode via callback, then decode & verify HMAC! */
                CHECK(pSign(henc, 0, 0, 0, 0, NULL, &sm, &cm) == S_OK, "CryptXmlSign HMAC-SHA256 (2 refs)");

                CXML431_BUF_T enc_out;
                enc_out.len = 0;
                enc_out.buf[0] = 0;
                CHECK(pEncode(henc, 1 /* UTF8 */, NULL, 0, &enc_out, cxml431_write_cb) == S_OK && enc_out.len > 100,
                      "CryptXmlEncode UTF-8 callback len=%lu", (unsigned long)enc_out.len);
                CHECK(pClose(henc) == S_OK, "CryptXmlClose(encode root) -> S_OK");

                /* Decode the encoded XML and verify HMAC signature + Object reference digest! */
                CRYPT_XML_BLOB_T dec_blob = { 1, enc_out.len, (BYTE *)enc_out.buf };
                HCRYPTXML_T hdec = NULL;
                CHECK(pOpen(NULL, 0, NULL, 0, &dec_blob, &hdec) == S_OK && hdec != NULL, "Decode round-tripped HMAC XML");
                if (hdec) {
                    const CRYPT_XML_DOC_CTXT_T *dc2 = NULL;
                    CHECK(pGetDoc(hdec, &dc2) == S_OK && dc2 && dc2->cSignature == 1, "GetDocContext round-trip");
                    HCRYPTXML_T hs2 = dc2->rgpSignature[0]->hSignature;
                    /* Wrong HMAC key fails with NTE_BAD_SIGNATURE */
                    const BYTE wrong_key[] = "WrongKey431!";
                    CHECK(pSetHmac(hs2, wrong_key, (ULONG)sizeof(wrong_key) - 1) == S_OK, "Set wrong HMAC secret");
                    CHECK(pVerify(hs2, NULL, 0) == (HRESULT)0x80090006, "Wrong HMAC secret fails NTE_BAD_SIGNATURE");
                    /* Right HMAC key validates signature (RefExt is external unresolved, so check SIGNATURE_VALID bit) */
                    CHECK(pSetHmac(hs2, hmac_key, (ULONG)sizeof(hmac_key) - 1) == S_OK, "Set right HMAC secret");
                    pVerify(hs2, NULL, 0);
                    CRYPT_XML_STATUS_T st2;
                    memset(&st2, 0, sizeof(st2));
                    CHECK(pGetSt(hs2, &st2) == S_OK && (st2.dwInfoStatus & 0x00010000u) != 0,
                          "Right HMAC secret sets SIGNATURE_VALID");
                    /* Verify RefExt digest via CryptXmlDigestReference in decode mode! */
                    HCRYPTXML_T href2 = dc2->rgpSignature[0]->SignedInfo.rgpReference[1]->hReference;
                    CXML431_DP_STATE_T dps2 = { (const BYTE *)"ExternalStream431", 17, 0, 0 };
                    CRYPT_XML_DP_T dp2 = { &dps2, 8, cxml431_dp_read, cxml431_dp_close };
                    CHECK(pDigestRef(href2, 0, &dp2) == S_OK, "Decode-mode CryptXmlDigestReference PASSES");
                    CXML431_DP_STATE_T dps_bad = { (const BYTE *)"TamperedStream431", 17, 0, 0 };
                    CRYPT_XML_DP_T dp_bad = { &dps_bad, 8, cxml431_dp_read, cxml431_dp_close };
                    CHECK(pDigestRef(href2, 0, &dp_bad) == (HRESULT)0x80092109,
                          "Decode-mode CryptXmlDigestReference tampered FAILS");
                    CHECK(pClose(hdec) == S_OK, "Close decoded round-trip doc");
                }
            }
        }
    }

    FreeLibrary(cxml);
}

/* ================================================================== Topic 405: rsaenh.dll / rsabase.dll CSP & gamingtcui.dll */

typedef struct _VTABLE_PROV_STRUC_A_T {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
} VTABLE_PROV_STRUC_A_T;

typedef struct _VTABLE_PROV_STRUC_W_T {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const WCHAR *pszProvName;
} VTABLE_PROV_STRUC_W_T;

static void check_eat_exact(HMODULE mod, const char *dll_label, const char *const *want, int nwant, int min_total)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE, "%s PE DOS magic", dll_label);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE, "%s PE NT signature", dll_label);
    const IMAGE_DATA_DIRECTORY *exp_dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(exp_dd->VirtualAddress != 0 && exp_dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY),
          "%s PE export directory present", dll_label);
    if (!exp_dd->VirtualAddress) return;

    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + exp_dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD  *ords  = (const WORD  *)(base + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);
    if (min_total > 0) {
        CHECK((int)ed->NumberOfNames >= min_total, "%s EAT has >= %d named exports (got %lu)",
              dll_label, min_total, (unsigned long)ed->NumberOfNames);
    } else {
        CHECK((int)ed->NumberOfNames == nwant, "%s EAT has %d named exports (got %lu)",
              dll_label, nwant, (unsigned long)ed->NumberOfNames);
    }
    for (int i = 0; i < nwant; i++) {
        int found = 0;
        FARPROC eat_fn = NULL;
        for (DWORD j = 0; j < ed->NumberOfNames; j++) {
            const char *nm = (const char *)(base + names[j]);
            if (strcmp(nm, want[i]) == 0) {
                found = 1;
                eat_fn = (FARPROC)(base + funcs[ords[j]]);
                break;
            }
        }
        FARPROC gpa_fn = GetProcAddress(mod, want[i]);
        CHECK(found && gpa_fn != NULL && eat_fn == gpa_fn,
              "%s EAT & GetProcAddress match for %s", dll_label, want[i]);
    }
    CHECK(GetProcAddress(mod, "CreateFileW") == NULL, "%s isolated from kernel32 group", dll_label);
}

static void test_csp_dll(const char *dll_name, DWORD default_prov_type)
{
    static const char *const want_csp[] = {
        "CPAcquireContext", "CPAcquireContextW", "CPCreateHash", "CPDecrypt", "CPDeriveKey",
        "CPDestroyHash", "CPDestroyKey", "CPDuplicateHash", "CPDuplicateKey", "CPEncrypt",
        "CPExportKey", "CPGenKey", "CPGenRandom", "CPGetHashParam", "CPGetKeyParam",
        "CPGetProvParam", "CPGetUserKey", "CPHashData", "CPHashSessionKey", "CPImportKey",
        "CPReleaseContext", "CPSetHashParam", "CPSetKeyParam", "CPSetProvParam",
        "CPSignHash", "CPVerifySignature", "DllRegisterServer", "DllUnregisterServer",
    };
    HMODULE mod = LoadLibraryA(dll_name);
    CHECK(mod != NULL, "%s LoadLibraryA", dll_name);
    if (!mod) return;

    check_eat_exact(mod, dll_name, want_csp, (int)(sizeof want_csp / sizeof want_csp[0]), 0);

    typedef BOOL (WINAPI *pCPAcquireContext_t)(HCRYPTPROV *, const char *, DWORD, const VTABLE_PROV_STRUC_A_T *);
    typedef BOOL (WINAPI *pCPAcquireContextW_t)(HCRYPTPROV *, const WCHAR *, DWORD, const VTABLE_PROV_STRUC_W_T *);
    typedef BOOL (WINAPI *pCPReleaseContext_t)(HCRYPTPROV, DWORD);
    typedef BOOL (WINAPI *pCPGetProvParam_t)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPSetProvParam_t)(HCRYPTPROV, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pCPGenRandom_t)(HCRYPTPROV, DWORD, BYTE *);
    typedef BOOL (WINAPI *pCPGenKey_t)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPDeriveKey_t)(HCRYPTPROV, ALG_ID, HCRYPTHASH, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPDestroyKey_t)(HCRYPTPROV, HCRYPTKEY);
    typedef BOOL (WINAPI *pCPDuplicateKey_t)(HCRYPTPROV, HCRYPTKEY, DWORD *, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPExportKey_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCPImportKey_t)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPGetUserKey_t)(HCRYPTPROV, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPGetKeyParam_t)(HCRYPTPROV, HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPSetKeyParam_t)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pCPEncrypt_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPDecrypt_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCPCreateHash_t)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
    typedef BOOL (WINAPI *pCPDestroyHash_t)(HCRYPTPROV, HCRYPTHASH);
    typedef BOOL (WINAPI *pCPDuplicateHash_t)(HCRYPTPROV, HCRYPTHASH, DWORD *, DWORD, HCRYPTHASH *);
    typedef BOOL (WINAPI *pCPHashData_t)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *pCPHashSessionKey_t)(HCRYPTPROV, HCRYPTHASH, HCRYPTKEY, DWORD);
    typedef BOOL (WINAPI *pCPGetHashParam_t)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPSetHashParam_t)(HCRYPTPROV, HCRYPTHASH, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pCPSignHash_t)(HCRYPTPROV, HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCPVerifySignature_t)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, HCRYPTKEY, LPCWSTR, DWORD);
    typedef HRESULT (WINAPI *pDllReg_t)(void);

    pCPAcquireContext_t pAcquire = (pCPAcquireContext_t)GetProcAddress(mod, "CPAcquireContext");
    pCPAcquireContextW_t pAcquireW = (pCPAcquireContextW_t)GetProcAddress(mod, "CPAcquireContextW");
    pCPReleaseContext_t pRelease = (pCPReleaseContext_t)GetProcAddress(mod, "CPReleaseContext");
    pCPGetProvParam_t pGetProvParam = (pCPGetProvParam_t)GetProcAddress(mod, "CPGetProvParam");
    pCPSetProvParam_t pSetProvParam = (pCPSetProvParam_t)GetProcAddress(mod, "CPSetProvParam");
    pCPGenRandom_t pGenRandom = (pCPGenRandom_t)GetProcAddress(mod, "CPGenRandom");
    pCPGenKey_t pGenKey = (pCPGenKey_t)GetProcAddress(mod, "CPGenKey");
    pCPDeriveKey_t pDeriveKey = (pCPDeriveKey_t)GetProcAddress(mod, "CPDeriveKey");
    pCPDestroyKey_t pDestroyKey = (pCPDestroyKey_t)GetProcAddress(mod, "CPDestroyKey");
    pCPDuplicateKey_t pDupKey = (pCPDuplicateKey_t)GetProcAddress(mod, "CPDuplicateKey");
    pCPExportKey_t pExportKey = (pCPExportKey_t)GetProcAddress(mod, "CPExportKey");
    pCPImportKey_t pImportKey = (pCPImportKey_t)GetProcAddress(mod, "CPImportKey");
    pCPGetUserKey_t pGetUserKey = (pCPGetUserKey_t)GetProcAddress(mod, "CPGetUserKey");
    pCPGetKeyParam_t pGetKeyParam = (pCPGetKeyParam_t)GetProcAddress(mod, "CPGetKeyParam");
    pCPSetKeyParam_t pSetKeyParam = (pCPSetKeyParam_t)GetProcAddress(mod, "CPSetKeyParam");
    pCPEncrypt_t pEncrypt = (pCPEncrypt_t)GetProcAddress(mod, "CPEncrypt");
    pCPDecrypt_t pDecrypt = (pCPDecrypt_t)GetProcAddress(mod, "CPDecrypt");
    pCPCreateHash_t pCreateHash = (pCPCreateHash_t)GetProcAddress(mod, "CPCreateHash");
    pCPDestroyHash_t pDestroyHash = (pCPDestroyHash_t)GetProcAddress(mod, "CPDestroyHash");
    pCPDuplicateHash_t pDupHash = (pCPDuplicateHash_t)GetProcAddress(mod, "CPDuplicateHash");
    pCPHashData_t pHashData = (pCPHashData_t)GetProcAddress(mod, "CPHashData");
    pCPHashSessionKey_t pHashSessionKey = (pCPHashSessionKey_t)GetProcAddress(mod, "CPHashSessionKey");
    pCPGetHashParam_t pGetHashParam = (pCPGetHashParam_t)GetProcAddress(mod, "CPGetHashParam");
    pCPSetHashParam_t pSetHashParam = (pCPSetHashParam_t)GetProcAddress(mod, "CPSetHashParam");
    pCPSignHash_t pSignHash = (pCPSignHash_t)GetProcAddress(mod, "CPSignHash");
    pCPVerifySignature_t pVerifySig = (pCPVerifySignature_t)GetProcAddress(mod, "CPVerifySignature");
    pDllReg_t pReg = (pDllReg_t)GetProcAddress(mod, "DllRegisterServer");
    pDllReg_t pUnreg = (pDllReg_t)GetProcAddress(mod, "DllUnregisterServer");

    CHECK(pReg && pReg() == S_OK && pUnreg && pUnreg() == S_OK, "%s DllRegisterServer/DllUnregisterServer", dll_name);

    /* 1. CPAcquireContext default & VTableProvStruc handling (NULL, v1 truncated, v3, W) */
    HCRYPTPROV hProv = 0, hProv2 = 0, hProvW = 0, hProvV1 = 0;
    CHECK(!pAcquire(NULL, NULL, CRYPT_VERIFYCONTEXT, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "%s CPAcquireContext(NULL phProv) rejected", dll_name);
    CHECK(!pAcquire(&hProv, "nonempty", CRYPT_VERIFYCONTEXT, NULL) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
          "%s CPAcquireContext(VERIFYCONTEXT + container) rejected", dll_name);

    CHECK(pAcquire(&hProv, NULL, CRYPT_VERIFYCONTEXT, NULL) && hProv != 0, "%s CPAcquireContext(NULL vtable)", dll_name);
    DWORD pt = 0, ptl = sizeof pt;
    CHECK(pGetProvParam(hProv, PP_PROVTYPE, (BYTE *)&pt, &ptl, 0) && pt == default_prov_type,
          "%s default PP_PROVTYPE=%lu (got %lu)", dll_name, (unsigned long)default_prov_type, (unsigned long)pt);

    DWORD v1_only = 1;
    CHECK(pAcquire(&hProvV1, NULL, CRYPT_VERIFYCONTEXT, (const VTABLE_PROV_STRUC_A_T *)&v1_only) && hProvV1 != 0,
          "%s CPAcquireContext(v1 4-byte vtable) safe", dll_name);
    if (hProvV1) CHECK(pRelease(hProvV1, 0), "%s CPReleaseContext(v1)", dll_name);

    VTABLE_PROV_STRUC_A_T vt3;
    memset(&vt3, 0, sizeof vt3);
    vt3.Version = 3;
    vt3.dwProvType = PROV_RSA_AES;
    vt3.pszProvName = MS_ENH_RSA_AES_PROV_A;
    CHECK(pAcquire(&hProv2, NULL, CRYPT_VERIFYCONTEXT, &vt3) && hProv2 != 0, "%s CPAcquireContext(v3 AES)", dll_name);
    pt = 0; ptl = sizeof pt;
    CHECK(pGetProvParam(hProv2, PP_PROVTYPE, (BYTE *)&pt, &ptl, 0) && pt == PROV_RSA_AES,
          "%s v3 PP_PROVTYPE==PROV_RSA_AES", dll_name);

    VTABLE_PROV_STRUC_W_T vt3w;
    memset(&vt3w, 0, sizeof vt3w);
    vt3w.Version = 3;
    vt3w.dwProvType = PROV_RSA_FULL;
    vt3w.pszProvName = MS_STRONG_PROV_W;
    CHECK(pAcquireW(&hProvW, NULL, CRYPT_VERIFYCONTEXT, &vt3w) && hProvW != 0, "%s CPAcquireContextW(v3 Strong)", dll_name);
    if (hProvW) {
        pt = 0; ptl = sizeof pt;
        CHECK(pGetProvParam(hProvW, PP_PROVTYPE, (BYTE *)&pt, &ptl, 0) && pt == PROV_RSA_FULL,
              "%s CPAcquireContextW PP_PROVTYPE==PROV_RSA_FULL", dll_name);
        CHECK(pRelease(hProvW, 0), "%s CPReleaseContext(W)", dll_name);
    }

    /* 2. CPSetProvParam & CPGenRandom */
    HWND dummy_hwnd = NULL;
    CHECK(pSetProvParam(hProv, PP_CLIENT_HWND, (const BYTE *)&dummy_hwnd, 0), "%s CPSetProvParam(PP_CLIENT_HWND)", dll_name);
    BYTE rnd[32] = { 0 }, zeros[32] = { 0 };
    CHECK(pGenRandom(hProv, sizeof rnd, rnd) && memcmp(rnd, zeros, sizeof rnd) != 0, "%s CPGenRandom", dll_name);
    CHECK(!pGenRandom(0, sizeof rnd, rnd) && GetLastError() == (DWORD)NTE_BAD_UID, "%s CPGenRandom bad hProv", dll_name);

    /* 3. CPGenKey(AT_SIGNATURE) + CPGetUserKey + CPExportKey + CPImportKey + CPCreateHash + CPHashData + CPSignHash + CPVerifySignature */
    HCRYPTKEY hSigKey = 0, hUserKey = 0, hPubKey = 0, hPubKey2 = 0;
    CHECK(pGenKey(hProv, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hSigKey) && hSigKey != 0,
          "%s CPGenKey(AT_SIGNATURE 1024)", dll_name);
    CHECK(pGetUserKey(hProv, AT_SIGNATURE, &hUserKey) && hUserKey != 0, "%s CPGetUserKey(AT_SIGNATURE)", dll_name);
    BYTE pub_blob[512]; DWORD pub_len = sizeof pub_blob;
    CHECK(pExportKey(hProv, hSigKey, 0, PUBLICKEYBLOB, 0, pub_blob, &pub_len) && pub_len > 20,
          "%s CPExportKey(PUBLICKEYBLOB)", dll_name);
    CHECK(pImportKey(hProv, pub_blob, pub_len, 0, 0, &hPubKey) && hPubKey != 0,
          "%s CPImportKey(PUBLICKEYBLOB)", dll_name);
    CHECK(pImportKey(hProv2, pub_blob, pub_len, 0, 0, &hPubKey2) && hPubKey2 != 0,
          "%s CPImportKey(PUBLICKEYBLOB on hProv2)", dll_name);

    HCRYPTHASH hHash = 0, hHashDup = 0, hManual = 0;
    const BYTE msg[] = "Titania CSP Topic 405 message";
    /* SHA-1 in rsabase: the PROV_RSA_FULL providers have no SHA-256 (Wine rsaenh.c test_hmac_info; Titania since eb94eac9) */
    const ALG_ID halg = default_prov_type == PROV_RSA_AES ? CALG_SHA_256 : CALG_SHA1;
    const DWORD hlen = default_prov_type == PROV_RSA_AES ? 32 : 20;
    CHECK(pCreateHash(hProv, halg, 0, 0, &hHash) && hHash != 0, "%s CPCreateHash", dll_name);
    CHECK(pHashData(hProv, hHash, msg, (DWORD)(sizeof msg - 1), 0), "%s CPHashData", dll_name);
    CHECK(pDupHash(hProv, hHash, NULL, 0, &hHashDup) && hHashDup != 0, "%s CPDuplicateHash", dll_name);
    BYTE digest[32] = { 0 }; DWORD dlen = sizeof digest;
    CHECK(pGetHashParam(hProv, hHashDup, HP_HASHVAL, digest, &dlen, 0) && dlen == hlen, "%s CPGetHashParam(HP_HASHVAL)", dll_name);
    CHECK(pCreateHash(hProv, halg, 0, 0, &hManual) && pSetHashParam(hProv, hManual, HP_HASHVAL, digest, 0),
          "%s CPSetHashParam(HP_HASHVAL)", dll_name);

    BYTE sig[256] = { 0 }; DWORD sig_len = sizeof sig;
    CHECK(pSignHash(hProv, hHash, AT_SIGNATURE, L"wide-desc", 0, sig, &sig_len) && sig_len == 128,
          "%s CPSignHash(1024-bit)", dll_name);
    CHECK(pVerifySig(hProv, hHash, sig, sig_len, hPubKey, L"wide-desc", 0),
          "%s CPVerifySignature valid", dll_name);
    CHECK(pVerifySig(hProv, hManual, sig, sig_len, hPubKey, NULL, 0),
          "%s CPVerifySignature via HP_HASHVAL", dll_name);
    sig[0] ^= 0x01;
    CHECK(!pVerifySig(hProv, hHash, sig, sig_len, hPubKey, L"wide-desc", 0) && GetLastError() == (DWORD)NTE_BAD_SIGNATURE,
          "%s CPVerifySignature rejects tampered sig", dll_name);
    sig[0] ^= 0x01;

    /* 4. CPDeriveKey + CPDuplicateKey + CPGetKeyParam/CPSetKeyParam + CPEncrypt + CPDecrypt + CPHashSessionKey */
    HCRYPTKEY hAes = 0, hAesDup = 0, hAes2 = 0;
    CHECK(pDeriveKey(hProv, CALG_AES_128, hHashDup, CRYPT_EXPORTABLE, &hAes) && hAes != 0,
          "%s CPDeriveKey(CALG_AES_128)", dll_name);
    CHECK(pDupKey(hProv, hAes, NULL, 0, &hAesDup) && hAesDup != 0, "%s CPDuplicateKey", dll_name);
    DWORD kalg = 0, kalgl = sizeof kalg;
    CHECK(pGetKeyParam(hProv, hAes, KP_ALGID, (BYTE *)&kalg, &kalgl, 0) && kalg == CALG_AES_128,
          "%s CPGetKeyParam(KP_ALGID)", dll_name);
    BYTE iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    CHECK(pSetKeyParam(hProv, hAes, KP_IV, iv, 0) && pSetKeyParam(hProv, hAesDup, KP_IV, iv, 0),
          "%s CPSetKeyParam(KP_IV)", dll_name);
    BYTE pt_buf[64] = "Hello CSP AES-128-CBC roundtrip!";
    const DWORD pt_len = (DWORD)strlen((const char *)pt_buf);
    BYTE io_buf[64];
    memcpy(io_buf, pt_buf, pt_len);
    DWORD io_len = pt_len;
    CHECK(pEncrypt(hProv, hAes, 0, TRUE, 0, io_buf, &io_len, sizeof io_buf) && io_len > pt_len &&
          memcmp(io_buf, pt_buf, pt_len) != 0, "%s CPEncrypt", dll_name);
    CHECK(pDecrypt(hProv, hAesDup, 0, TRUE, 0, io_buf, &io_len) && io_len == pt_len &&
          memcmp(io_buf, pt_buf, pt_len) == 0, "%s CPDecrypt roundtrip", dll_name);

    HCRYPTHASH hSkHash = 0;
    BYTE sk_dig[32] = { 0 }; DWORD sk_dlen = sizeof sk_dig;
    CHECK(pCreateHash(hProv, halg, 0, 0, &hSkHash) && pHashSessionKey(hProv, hSkHash, hAes, 0) &&
          pGetHashParam(hProv, hSkHash, HP_HASHVAL, sk_dig, &sk_dlen, 0) && sk_dlen == hlen,
          "%s CPHashSessionKey", dll_name);

    /* 5. Provider/handle mismatch rejection across all CP* calls */
    CHECK(pGenKey(hProv2, CALG_AES_128, 0, &hAes2) && hAes2 != 0, "%s CPGenKey(AES on hProv2)", dll_name);
    CHECK(!pDestroyKey(hProv2, hAes) && GetLastError() == (DWORD)NTE_BAD_KEY, "%s CPDestroyKey mismatch rejected", dll_name);
    CHECK(!pDestroyHash(hProv2, hHash) && GetLastError() == (DWORD)NTE_BAD_HASH, "%s CPDestroyHash mismatch rejected", dll_name);
    CHECK(!pGetKeyParam(hProv2, hAes, KP_ALGID, (BYTE *)&kalg, &kalgl, 0) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPGetKeyParam mismatch rejected", dll_name);
    CHECK(!pSetKeyParam(hProv2, hAes, KP_IV, iv, 0) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPSetKeyParam mismatch rejected", dll_name);
    DWORD hsz = 0, hszl = sizeof hsz;
    CHECK(!pGetHashParam(hProv2, hHash, HP_HASHSIZE, (BYTE *)&hsz, &hszl, 0) && GetLastError() == (DWORD)NTE_BAD_HASH,
          "%s CPGetHashParam mismatch rejected", dll_name);
    CHECK(!pHashData(hProv2, hHash, msg, 4, 0) && GetLastError() == (DWORD)NTE_BAD_HASH,
          "%s CPHashData mismatch rejected", dll_name);
    CHECK(!pHashSessionKey(hProv, hSkHash, hAes2, 0) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPHashSessionKey key mismatch rejected", dll_name);
    DWORD tmp_len = pt_len;
    CHECK(!pEncrypt(hProv2, hAes, 0, TRUE, 0, io_buf, &tmp_len, sizeof io_buf) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPEncrypt mismatch rejected", dll_name);
    CHECK(!pDecrypt(hProv2, hAes, 0, TRUE, 0, io_buf, &tmp_len) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPDecrypt mismatch rejected", dll_name);
    CHECK(!pVerifySig(hProv2, hHash, sig, sig_len, hPubKey, NULL, 0) && GetLastError() == (DWORD)NTE_BAD_HASH,
          "%s CPVerifySignature hash mismatch rejected", dll_name);
    CHECK(!pVerifySig(hProv, hHash, sig, sig_len, hPubKey2, NULL, 0) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPVerifySignature key mismatch rejected", dll_name);
    HCRYPTKEY hTmp = 0; HCRYPTHASH hTmpH = 0;
    CHECK(!pDupKey(hProv2, hAes, NULL, 0, &hTmp) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPDuplicateKey mismatch rejected", dll_name);
    CHECK(!pDupHash(hProv2, hHash, NULL, 0, &hTmpH) && GetLastError() == (DWORD)NTE_BAD_HASH,
          "%s CPDuplicateHash mismatch rejected", dll_name);
    DWORD elen = sizeof pub_blob;
    CHECK(!pExportKey(hProv2, hAes, 0, PLAINTEXTKEYBLOB, 0, pub_blob, &elen) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "%s CPExportKey mismatch rejected", dll_name);
    CHECK(!pDeriveKey(hProv2, CALG_AES_128, hHashDup, 0, &hTmp) && GetLastError() == (DWORD)NTE_BAD_HASH,
          "%s CPDeriveKey mismatch rejected", dll_name);

    /* 6. Cleanup on owning providers (confirming rejected mismatch calls left handles intact) */
    CHECK(pDestroyHash(hProv, hSkHash), "%s CPDestroyHash(hSkHash)", dll_name);
    CHECK(pDestroyHash(hProv, hManual), "%s CPDestroyHash(hManual)", dll_name);
    CHECK(pDestroyHash(hProv, hHashDup), "%s CPDestroyHash(hHashDup)", dll_name);
    CHECK(pDestroyHash(hProv, hHash), "%s CPDestroyHash(hHash)", dll_name);
    CHECK(pDestroyKey(hProv, hAesDup), "%s CPDestroyKey(hAesDup)", dll_name);
    CHECK(pDestroyKey(hProv, hAes), "%s CPDestroyKey(hAes)", dll_name);
    CHECK(pDestroyKey(hProv, hPubKey), "%s CPDestroyKey(hPubKey)", dll_name);
    CHECK(pDestroyKey(hProv, hUserKey), "%s CPDestroyKey(hUserKey)", dll_name);
    CHECK(pDestroyKey(hProv, hSigKey), "%s CPDestroyKey(hSigKey)", dll_name);
    CHECK(pDestroyKey(hProv2, hAes2), "%s CPDestroyKey(hAes2)", dll_name);
    CHECK(pDestroyKey(hProv2, hPubKey2), "%s CPDestroyKey(hPubKey2)", dll_name);
    CHECK(pRelease(hProv, 0) && pRelease(hProv2, 0), "%s CPReleaseContext", dll_name);
    CHECK(!pRelease(hProv, 0) && GetLastError() == (DWORD)NTE_BAD_UID, "%s double CPReleaseContext rejected", dll_name);

    FreeLibrary(mod);
}

typedef struct {
    BOOL (WINAPI *pDestroyKey)(HCRYPTPROV, HCRYPTKEY);
    BOOL (WINAPI *pGetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
    BOOL (WINAPI *pDestroyHash)(HCRYPTPROV, HCRYPTHASH);
    BOOL (WINAPI *pGetHashParam)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
    HCRYPTPROV hProv;
    volatile HCRYPTKEY cur_key;
    volatile HCRYPTHASH cur_hash;
    volatile LONG phase;
    volatile LONG stop;
    volatile LONG key_destroys;
    volatile LONG hash_destroys;
} CspRaceCtx;

static DWORD WINAPI csp_race_worker(LPVOID arg)
{
    CspRaceCtx *rc = (CspRaceCtx *)arg;
    LONG seen = 0;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        LONG p = InterlockedCompareExchange(&rc->phase, 0, 0);
        if (p == seen) { SwitchToThread(); continue; }
        seen = p;
        HCRYPTKEY k = (HCRYPTKEY)rc->cur_key;
        HCRYPTHASH h = (HCRYPTHASH)rc->cur_hash;
        DWORD dw = 0, dl = sizeof dw;
        if (k) {
            rc->pGetKeyParam(rc->hProv, k, KP_ALGID, (BYTE *)&dw, &dl, 0);
            if (rc->pDestroyKey(rc->hProv, k)) InterlockedIncrement(&rc->key_destroys);
        }
        if (h) {
            dl = sizeof dw;
            rc->pGetHashParam(rc->hProv, h, HP_HASHSIZE, (BYTE *)&dw, &dl, 0);
            if (rc->pDestroyHash(rc->hProv, h)) InterlockedIncrement(&rc->hash_destroys);
        }
    }
    return 0;
}

static void test_csp_review_regressions(void)
{
    typedef BOOL (WINAPI *pCPAcquireContext_t)(HCRYPTPROV *, const char *, DWORD, const VTABLE_PROV_STRUC_A_T *);
    typedef BOOL (WINAPI *pCPAcquireContextW_t)(HCRYPTPROV *, const WCHAR *, DWORD, const VTABLE_PROV_STRUC_W_T *);
    typedef BOOL (WINAPI *pCPReleaseContext_t)(HCRYPTPROV, DWORD);
    typedef BOOL (WINAPI *pCPGetProvParam_t)(HCRYPTPROV, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPGenKey_t)(HCRYPTPROV, ALG_ID, DWORD, HCRYPTKEY *);
    typedef BOOL (WINAPI *pCPDestroyKey_t)(HCRYPTPROV, HCRYPTKEY);
    typedef BOOL (WINAPI *pCPExportKey_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCPGetKeyParam_t)(HCRYPTPROV, HCRYPTKEY, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPSetKeyParam_t)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD);
    typedef BOOL (WINAPI *pCPEncrypt_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPDecrypt_t)(HCRYPTPROV, HCRYPTKEY, HCRYPTHASH, BOOL, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *pCPCreateHash_t)(HCRYPTPROV, ALG_ID, HCRYPTKEY, DWORD, HCRYPTHASH *);
    typedef BOOL (WINAPI *pCPDestroyHash_t)(HCRYPTPROV, HCRYPTHASH);
    typedef BOOL (WINAPI *pCPHashData_t)(HCRYPTPROV, HCRYPTHASH, const BYTE *, DWORD, DWORD);
    typedef BOOL (WINAPI *pCPGetHashParam_t)(HCRYPTPROV, HCRYPTHASH, DWORD, BYTE *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pCPSignHash_t)(HCRYPTPROV, HCRYPTHASH, DWORD, LPCWSTR, DWORD, BYTE *, DWORD *);

    HMODULE rsaenh = LoadLibraryA("rsaenh.dll");
    HMODULE rsabase = LoadLibraryA("rsabase.dll");
    CHECK(rsaenh && rsabase, "405-rev: LoadLibrary rsaenh/rsabase");
    if (!rsaenh || !rsabase) { if (rsaenh) FreeLibrary(rsaenh); if (rsabase) FreeLibrary(rsabase); return; }

    pCPAcquireContext_t pAcquire = (pCPAcquireContext_t)GetProcAddress(rsaenh, "CPAcquireContext");
    pCPAcquireContextW_t pAcquireW = (pCPAcquireContextW_t)GetProcAddress(rsaenh, "CPAcquireContextW");
    pCPReleaseContext_t pRelease = (pCPReleaseContext_t)GetProcAddress(rsaenh, "CPReleaseContext");
    pCPGetProvParam_t pGetProvParam = (pCPGetProvParam_t)GetProcAddress(rsaenh, "CPGetProvParam");
    pCPGenKey_t pGenKey = (pCPGenKey_t)GetProcAddress(rsaenh, "CPGenKey");
    pCPDestroyKey_t pDestroyKey = (pCPDestroyKey_t)GetProcAddress(rsaenh, "CPDestroyKey");
    pCPExportKey_t pExportKey = (pCPExportKey_t)GetProcAddress(rsaenh, "CPExportKey");
    pCPGetKeyParam_t pGetKeyParam = (pCPGetKeyParam_t)GetProcAddress(rsaenh, "CPGetKeyParam");
    pCPSetKeyParam_t pSetKeyParam = (pCPSetKeyParam_t)GetProcAddress(rsaenh, "CPSetKeyParam");
    pCPEncrypt_t pEncrypt = (pCPEncrypt_t)GetProcAddress(rsaenh, "CPEncrypt");
    pCPDecrypt_t pDecrypt = (pCPDecrypt_t)GetProcAddress(rsaenh, "CPDecrypt");
    pCPCreateHash_t pCreateHash = (pCPCreateHash_t)GetProcAddress(rsaenh, "CPCreateHash");
    pCPDestroyHash_t pDestroyHash = (pCPDestroyHash_t)GetProcAddress(rsaenh, "CPDestroyHash");
    pCPHashData_t pHashData = (pCPHashData_t)GetProcAddress(rsaenh, "CPHashData");
    pCPGetHashParam_t pGetHashParam = (pCPGetHashParam_t)GetProcAddress(rsaenh, "CPGetHashParam");
    pCPSignHash_t pSignHash = (pCPSignHash_t)GetProcAddress(rsaenh, "CPSignHash");

    /* C1a: Single-threaded double CPReleaseContext while hash is alive + CryptContextAddRef */
    {
        HCRYPTPROV hp = 0; HCRYPTKEY hk = 0; HCRYPTHASH hh = 0;
        CHECK(pAcquire(&hp, NULL, CRYPT_VERIFYCONTEXT, NULL) && hp, "C1a: acquire");
        CHECK(pGenKey(hp, AT_SIGNATURE, 1024u << 16, &hk) && hk, "C1a: gen RSA sig key");
        CHECK(pCreateHash(hp, CALG_SHA_256, 0, 0, &hh) && hh, "C1a: create hash");
        CHECK(pHashData(hp, hh, (const BYTE *)"c1-test", 7, 0), "C1a: hash data");
        BYTE sig[256]; DWORD sl = sizeof sig;
        CHECK(CryptSignHashW(hh, AT_SIGNATURE, NULL, 0, sig, &sl) && sl == 128, "C1a: CryptSignHashW while context alive");
        CHECK(CryptDestroyKey(hk), "C1a: CryptDestroyKey");
        CHECK(CryptContextAddRef(hp, NULL, 0), "C1a: CryptContextAddRef");
        CHECK(pRelease(hp, 0), "C1a: 1st CPReleaseContext (handles 2->1)");
        CHECK(pRelease(hp, 0), "C1a: 2nd CPReleaseContext (handles 1->0, erased from live set)");
        CHECK(!pRelease(hp, 0) && GetLastError() == (DWORD)NTE_BAD_UID,
              "C1a: 3rd CPReleaseContext rejected (no UAF)");
        /* the last release destroys the context's hashes; later use fails cleanly (Windows: Wine advapi32
         * crypt.c test_incorrect_api_usage, ERROR_INVALID_PARAMETER; Titania since eb94eac9) */
        sl = sizeof sig;
        CHECK(!CryptSignHashW(hh, AT_SIGNATURE, NULL, 0, sig, &sl) && GetLastError() == ERROR_INVALID_PARAMETER,
              "C1a: CryptSignHashW on a hash destroyed with its context");
        CHECK(!CryptDestroyHash(hh) && GetLastError() == ERROR_INVALID_PARAMETER,
              "C1a: CryptDestroyHash on a hash destroyed with its context");
    }

    /* C1b: Multi-threaded concurrent CPDestroyKey / CPDestroyHash / CPGet*Param stress */
    {
        HCRYPTPROV hp = 0;
        CHECK(pAcquire(&hp, NULL, CRYPT_VERIFYCONTEXT, NULL) && hp, "C1b: acquire");
        CspRaceCtx rc;
        memset(&rc, 0, sizeof rc);
        rc.pDestroyKey = pDestroyKey;
        rc.pGetKeyParam = pGetKeyParam;
        rc.pDestroyHash = pDestroyHash;
        rc.pGetHashParam = pGetHashParam;
        rc.hProv = hp;
        HANDLE th[2];
        th[0] = CreateThread(NULL, 0, csp_race_worker, &rc, 0, NULL);
        th[1] = CreateThread(NULL, 0, csp_race_worker, &rc, 0, NULL);
        const int iters = 64;
        for (int i = 1; i <= iters; i++) {
            HCRYPTKEY k = 0; HCRYPTHASH h = 0;
            pGenKey(hp, CALG_AES_128, 0, &k);
            pCreateHash(hp, CALG_SHA_256, 0, 0, &h);
            rc.cur_key = k;
            rc.cur_hash = h;
            InterlockedExchange(&rc.phase, i);
            DWORD dw = 0, dl = sizeof dw;
            pGetKeyParam(hp, k, KP_ALGID, (BYTE *)&dw, &dl, 0);
            if (pDestroyKey(hp, k)) InterlockedIncrement(&rc.key_destroys);
            dl = sizeof dw;
            pGetHashParam(hp, h, HP_HASHSIZE, (BYTE *)&dw, &dl, 0);
            if (pDestroyHash(hp, h)) InterlockedIncrement(&rc.hash_destroys);
        }
        InterlockedExchange(&rc.stop, 1);
        WaitForMultipleObjects(2, th, TRUE, 5000);
        CloseHandle(th[0]); CloseHandle(th[1]);
        CHECK(rc.key_destroys == iters && rc.hash_destroys == iters,
              "C1b: concurrent destroy exact-once (keys=%ld/%d hashes=%ld/%d)",
              rc.key_destroys, iters, rc.hash_destroys, iters);
        CHECK(pRelease(hp, 0), "C1b: release");
    }

    /* H1: Bad/unmapped output/in-out buffer probes on all 7 CP* functions */
    {
        BYTE *bad = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad != NULL, "H1: VirtualAlloc PAGE_NOACCESS");
        HCRYPTPROV hp = 0; HCRYPTKEY hSig = 0, hAes = 0; HCRYPTHASH hh = 0;
        CHECK(pAcquire(&hp, NULL, CRYPT_VERIFYCONTEXT, NULL) && hp, "H1: acquire");
        CHECK(pGenKey(hp, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hSig), "H1: gen RSA");
        CHECK(pGenKey(hp, CALG_AES_128, CRYPT_EXPORTABLE, &hAes), "H1: gen AES");
        CHECK(pCreateHash(hp, CALG_SHA_256, 0, 0, &hh) && pHashData(hp, hh, (const BYTE *)"h1", 2, 0), "H1: hash");
        if (bad) {
            DWORD len = 256;
            CHECK(!pGetProvParam(hp, PP_NAME, bad, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPGetProvParam bad pbData rejected");
            len = 512;
            CHECK(!pExportKey(hp, hSig, 0, PUBLICKEYBLOB, 0, bad, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPExportKey(PUBLICKEYBLOB) bad pbData rejected");
            len = 64;
            CHECK(!pExportKey(hp, hAes, 0, PLAINTEXTKEYBLOB, 0, bad, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPExportKey(PLAINTEXTKEYBLOB) bad pbData rejected");
            len = 16;
            CHECK(!pGetKeyParam(hp, hAes, KP_ALGID, bad, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPGetKeyParam bad pbData rejected");
            len = 16;
            CHECK(!pGetHashParam(hp, hh, HP_HASHSIZE, bad, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPGetHashParam(HP_HASHSIZE) bad pbData rejected");
            len = 64;
            CHECK(!pGetHashParam(hp, hh, HP_HASHVAL, bad, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPGetHashParam(HP_HASHVAL) bad pbData rejected");
            len = 256;
            CHECK(!pSignHash(hp, hh, AT_SIGNATURE, NULL, 0, bad, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPSignHash bad pbSignature rejected");
            len = 16;
            CHECK(!pEncrypt(hp, hAes, 0, TRUE, 0, bad, &len, 64) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPEncrypt bad pbData rejected");
            len = 16;
            CHECK(!pDecrypt(hp, hAes, 0, TRUE, 0, bad, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "H1: CPDecrypt bad pbData rejected");
            /* Hash still valid after rejected HP_HASHVAL probe */
            BYTE dig[32]; len = sizeof dig;
            CHECK(pGetHashParam(hp, hh, HP_HASHVAL, dig, &len, 0) && len == 32,
                  "H1: hash still intact after rejected probe");
            VirtualFree(bad, 0, MEM_RELEASE);
        }
        /* L2: CPSetKeyParam rejects KP_IV and KP_MODE on RSA keys */
        BYTE iv[16] = { 1 }; DWORD mode = CRYPT_MODE_CBC;
        CHECK(!pSetKeyParam(hp, hSig, KP_IV, iv, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE,
              "L2: CPSetKeyParam(RSA, KP_IV) -> NTE_BAD_TYPE");
        CHECK(!pSetKeyParam(hp, hSig, KP_MODE, (const BYTE *)&mode, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE,
              "L2: CPSetKeyParam(RSA, KP_MODE) -> NTE_BAD_TYPE");
        pDestroyHash(hp, hh); pDestroyKey(hp, hAes); pDestroyKey(hp, hSig); pRelease(hp, 0);
    }

    /* M1: Partial CRYPT_VERIFYCONTEXT bits & CRYPT_NEWKEYSET|CRYPT_DELETEKEYSET rejected */
    {
        HCRYPTPROV hp = 0;
        CHECK(!pAcquire(&hp, NULL, 0x10000000u, NULL) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "M1: partial CRYPT_VERIFYCONTEXT 0x10000000 -> NTE_BAD_FLAGS");
        CHECK(!pAcquire(&hp, NULL, 0x80000000u, NULL) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "M1: partial CRYPT_VERIFYCONTEXT 0x80000000 -> NTE_BAD_FLAGS");
        CHECK(!pAcquire(&hp, "tt_m1_cont", CRYPT_NEWKEYSET | CRYPT_DELETEKEYSET, NULL) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
              "M1: CRYPT_NEWKEYSET|CRYPT_DELETEKEYSET -> NTE_BAD_FLAGS");
    }

    /* L1: rsabase v3 VTableProvStruc with dwProvType=PROV_RSA_FULL, pszProvName=NULL keeps Base Provider */
    {
        pCPAcquireContext_t pBaseAcq = (pCPAcquireContext_t)GetProcAddress(rsabase, "CPAcquireContext");
        pCPGetProvParam_t pBaseGet = (pCPGetProvParam_t)GetProcAddress(rsabase, "CPGetProvParam");
        pCPReleaseContext_t pBaseRel = (pCPReleaseContext_t)GetProcAddress(rsabase, "CPReleaseContext");
        VTABLE_PROV_STRUC_A_T vt;
        memset(&vt, 0, sizeof vt);
        vt.Version = 3;
        vt.dwProvType = PROV_RSA_FULL;
        vt.pszProvName = NULL;
        HCRYPTPROV hp = 0;
        CHECK(pBaseAcq(&hp, NULL, CRYPT_VERIFYCONTEXT, &vt) && hp, "L1: rsabase v3 dwProvType=1");
        char pname[128] = { 0 }; DWORD plen = sizeof pname;
        CHECK(pBaseGet(hp, PP_NAME, (BYTE *)pname, &plen, 0) &&
              strcmp(pname, "Microsoft Base Cryptographic Provider v1.0") == 0,
              "L1: rsabase v3 keeps Base Provider default (got '%s')", pname);
        pBaseRel(hp, 0);
    }

    /* L4: ANSI vs Wide container interoperability in CPAcquireContext / CPAcquireContextW */
    {
        char cname_a[64]; WCHAR cname_w[64];
        snprintf(cname_a, sizeof cname_a, "tt_csp_l4_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(cname_w, 64, L"tt_csp_l4_%lu", (unsigned long)GetCurrentProcessId());
        pAcquireW(NULL, cname_w, CRYPT_DELETEKEYSET, NULL);
        HCRYPTPROV hpA = 0, hpW = 0;
        CHECK(pAcquire(&hpA, cname_a, CRYPT_NEWKEYSET, NULL) && hpA, "L4: create container via ANSI CPAcquireContext");
        CHECK(pAcquireW(&hpW, cname_w, 0, NULL) && hpW, "L4: reopen container via Wide CPAcquireContextW");
        if (hpA) pRelease(hpA, 0);
        if (hpW) pRelease(hpW, 0);
        CHECK(pAcquireW(NULL, cname_w, CRYPT_DELETEKEYSET, NULL), "L4: delete container via Wide CPAcquireContextW(NULL phProv)");
    }

    FreeLibrary(rsabase);
    FreeLibrary(rsaenh);
}

typedef struct HSTRING__ *HSTRING_T;
typedef void (WINAPI *GameUICompletionRoutine_T)(HRESULT returnCode, void *context);
typedef void (WINAPI *PlayerPickerUICompletionRoutine_T)(HRESULT returnCode, void *context,
                                                         const HSTRING_T *selectedXuids, size_t selectedXuidsCount);

typedef struct {
    int picker_calls;
    HRESULT picker_hr;
    size_t picker_count;
    const HSTRING_T *picker_xuids;
    int profile_calls;
    HRESULT profile_hr;
    HRESULT (WINAPI *show_profile)(HSTRING_T, GameUICompletionRoutine_T, void *);
    HRESULT (WINAPI *process_ui)(BOOL);
    int chain_remaining;
    char order[16];
    int order_len;
} GamingUiTestCtx;

static void WINAPI test_picker_cb(HRESULT hr, void *ctx, const HSTRING_T *xuids, size_t count)
{
    GamingUiTestCtx *c = (GamingUiTestCtx *)ctx;
    c->picker_calls++;
    c->picker_hr = hr;
    c->picker_xuids = xuids;
    c->picker_count = count;
}

static void WINAPI test_profile_cb(HRESULT hr, void *ctx)
{
    GamingUiTestCtx *c = (GamingUiTestCtx *)ctx;
    c->profile_calls++;
    c->profile_hr = hr;
    if (c->chain_remaining > 0 && c->show_profile) {
        c->chain_remaining--;
        c->show_profile(NULL, test_profile_cb, c);
    }
}

static void WINAPI test_nested_a_cb(HRESULT hr, void *ctx)
{
    (void)hr;
    GamingUiTestCtx *c = (GamingUiTestCtx *)ctx;
    if (c->order_len < 15) c->order[c->order_len++] = 'A';
    if (c->process_ui) c->process_ui(TRUE);
    if (c->order_len < 15) c->order[c->order_len++] = 'a';
}

static void WINAPI test_nested_b_cb(HRESULT hr, void *ctx)
{
    (void)hr;
    GamingUiTestCtx *c = (GamingUiTestCtx *)ctx;
    if (c->order_len < 15) c->order[c->order_len++] = 'B';
}

/* Topic 428: cryptsp/advapi32 SystemFunction006-035 and CheckSignatureInFile (vectors from Wine's
 * advapi32 tests and davenport's NTLM description) */
typedef struct { DWORD Length; DWORD MaximumLength; unsigned char *Buffer; } SF_USTRING_T;
typedef LONG (WINAPI *sf_lm_t)(const char *, unsigned char *);
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } SF_UNICODE_T;
typedef LONG (WINAPI *sf_nt_t)(const SF_UNICODE_T *, unsigned char *);
typedef LONG (WINAPI *sf_3p_t)(const unsigned char *, const unsigned char *, unsigned char *);
typedef LONG (WINAPI *sf_md4_t)(void *, const unsigned char *, unsigned char *);
typedef BOOL (WINAPI *sf_cmp_t)(const void *, const void *);
typedef LONG (WINAPI *sf_rc4_t)(SF_USTRING_T *, const SF_USTRING_T *);
typedef BOOL (WINAPI *sf_sig_t)(const char *);

static void test_cryptsp_sysfn_428(void)
{
    HMODULE sp = LoadLibraryA("cryptsp.dll"), adv = GetModuleHandleA("advapi32.dll");
    CHECK(sp != NULL, "LoadLibrary(cryptsp)");
    if (!adv) adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "advapi32 loaded");
    if (!sp || !adv) return;

    /* the cryptsp set (and advapi32 forwards), with 017/019 being advapi32-only aliases */
    static const int sp_nums[] = { 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31, 32, 33, 35 };
    char name[32];
    for (size_t i = 0; i < sizeof sp_nums / sizeof sp_nums[0]; i++) {
        sprintf(name, "SystemFunction%03d", sp_nums[i]);
        CHECK(GetProcAddress(sp, name) != NULL, "cryptsp!%s", name);
        CHECK(GetProcAddress(adv, name) != NULL, "advapi32!%s", name);
    }
    CHECK(GetProcAddress(adv, "SystemFunction017") != NULL, "advapi32!SystemFunction017");
    CHECK(GetProcAddress(adv, "SystemFunction019") != NULL, "advapi32!SystemFunction019");
    /* (builtin GetProcAddress resolves group-wide, so cryptsp's export-directory filter for 017/019 is
     * covered by export_parity, not here) */
    CHECK(GetProcAddress(sp, "CheckSignatureInFile") != NULL, "cryptsp!CheckSignatureInFile");

    sf_lm_t f006 = (sf_lm_t)GetProcAddress(sp, "SystemFunction006");
    sf_nt_t f007 = (sf_nt_t)GetProcAddress(sp, "SystemFunction007");
    sf_3p_t f008 = (sf_3p_t)GetProcAddress(sp, "SystemFunction008");
    sf_3p_t f009 = (sf_3p_t)GetProcAddress(adv, "SystemFunction009");
    sf_md4_t f010 = (sf_md4_t)GetProcAddress(sp, "SystemFunction010");
    sf_md4_t f011 = (sf_md4_t)GetProcAddress(adv, "SystemFunction011");
    sf_cmp_t f030 = (sf_cmp_t)GetProcAddress(sp, "SystemFunction030");
    sf_cmp_t f031 = (sf_cmp_t)GetProcAddress(adv, "SystemFunction031");
    sf_rc4_t f032 = (sf_rc4_t)GetProcAddress(sp, "SystemFunction032");
    sf_rc4_t f033 = (sf_rc4_t)GetProcAddress(adv, "SystemFunction033");
    sf_sig_t f035 = (sf_sig_t)GetProcAddress(adv, "SystemFunction035");
    sf_sig_t csig = (sf_sig_t)GetProcAddress(sp, "CheckSignatureInFile");
    if (!f006 || !f007 || !f008 || !f009 || !f010 || !f011 || !f030 || !f031 || !f032 || !f033 || !f035 || !csig) return;

    /* LM OWF */
    {
        char pw[] = "secret";
        static const unsigned char exp[16] = { 0x85, 0xf5, 0x28, 0x9f, 0x09, 0xdc, 0xa7, 0xeb,
                                               0xaa, 0xd3, 0xb4, 0x35, 0xb5, 0x14, 0x04, 0xee };
        unsigned char h[17];
        memset(h, 0xcc, sizeof h);
        CHECK(f006(pw, h) == 0, "SystemFunction006 status");
        CHECK(!memcmp(h, exp, 16) && h[16] == 0xcc, "SystemFunction006 LM hash");
        /* more than 14 characters: only the first 14 count */
        unsigned char h1[16], h2[16];
        CHECK(f006("ABCDEFGHIJKLMNOPQRS", h1) == 0 && f006("ABCDEFGHIJKLMN", h2) == 0 && !memcmp(h1, h2, 16), "006 truncates to 14");
        CHECK(f006(NULL, h) != 0, "006 NULL password fails");
        CHECK(f006(pw, NULL) != 0, "006 NULL hash fails");
    }
    /* NT OWF: MD4(UTF-16LE("password")) */
    {
        WCHAR pw[] = L"password";
        SF_UNICODE_T us = { 16, 18, pw };
        static const unsigned char exp[16] = { 0x88, 0x46, 0xf7, 0xea, 0xee, 0x8f, 0xb1, 0x17,
                                               0xad, 0x06, 0xbd, 0xd8, 0x30, 0xb7, 0x58, 0x6c };
        unsigned char h[16] = { 0 };
        CHECK(f007(&us, h) == 0 && !memcmp(h, exp, 16), "SystemFunction007 NT hash");
        SF_UNICODE_T empty = { 0, 0, NULL };
        static const unsigned char md4_empty[16] = { 0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31,
                                                     0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0 };
        CHECK(f007(&empty, h) == 0 && !memcmp(h, md4_empty, 16), "SystemFunction007 empty string");
        SF_UNICODE_T bad = { 16, 16, (WCHAR *)(ULONG_PTR)0x10 };
        CHECK(f007(&bad, h) != 0, "007 unreadable buffer fails");
        CHECK(f007(NULL, h) != 0, "007 NULL string fails");
    }
    /* challenge response */
    {
        static const unsigned char hash[16] = { 0xff, 0x37, 0x50, 0xbc, 0xc2, 0xb2, 0x24, 0x12,
                                                0xc2, 0x26, 0x5b, 0x23, 0x73, 0x4e, 0x0d, 0xac };
        static const unsigned char chal[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
        static const unsigned char exp[24] = { 0xc3, 0x37, 0xcd, 0x5c, 0xbd, 0x44, 0xfc, 0x97, 0x82, 0xa6, 0x67, 0xaf,
                                               0x6d, 0x42, 0x7c, 0x6d, 0xe6, 0x7c, 0x20, 0xc2, 0xd3, 0xe7, 0x7c, 0x56 };
        unsigned char out[24];
        memset(out, 0, sizeof out);
        CHECK(f008(chal, hash, out) == 0 && !memcmp(out, exp, 24), "SystemFunction008 response");
        memset(out, 0, sizeof out);
        CHECK(f009(chal, hash, out) == 0 && !memcmp(out, exp, 24), "SystemFunction009 response");
        CHECK(f008(NULL, hash, out) == (LONG)0xC0000001, "008 NULL challenge -> STATUS_UNSUCCESSFUL");
        CHECK(f008(chal, hash, NULL) == (LONG)0xC0000001, "008 NULL response -> STATUS_UNSUCCESSFUL");
    }
    /* MD4 of 16 bytes, cross-checked against bcrypt */
    {
        unsigned char data[16], h1[16], h2[16], ref[16];
        for (int i = 0; i < 16; i++) data[i] = (unsigned char)(i * 7 + 3);
        CHECK(f010(NULL, data, h1) == 0 && f011((void *)1, data, h2) == 0 && !memcmp(h1, h2, 16), "010/011 agree");
        BCRYPT_ALG_HANDLE alg = NULL;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD4_ALGORITHM, NULL, 0) == 0) {
            CHECK(BCryptHash(alg, NULL, 0, data, 16, ref, 16) == 0 && !memcmp(ref, h1, 16), "010 == BCrypt MD4");
            BCryptCloseAlgorithmProvider(alg, 0);
        }
        CHECK(f010(NULL, NULL, h1) != 0, "010 NULL data fails");
    }
    /* two-block DES with a 14-byte key: every encrypt/decrypt alias */
    {
        static const unsigned char key[14] = { 0xff, 0x37, 0x50, 0xbc, 0xc2, 0xb2, 0x24, 0xff, 0x37, 0x50, 0xbc, 0xc2, 0xb2, 0x24 };
        static const unsigned char pt[16] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
        static const unsigned char ct[16] = { 0xc3, 0x37, 0xcd, 0x5c, 0xbd, 0x44, 0xfc, 0x97, 0xc3, 0x37, 0xcd, 0x5c, 0xbd, 0x44, 0xfc, 0x97 };
        static const int enc[] = { 12, 14, 16, 18, 20, 22 }, dec[] = { 13, 15, 17, 19, 21, 23 };
        unsigned char out[17];
        for (int i = 0; i < 6; i++) {
            sprintf(name, "SystemFunction%03d", enc[i]);
            sf_3p_t fe = (sf_3p_t)GetProcAddress(adv, name);
            sprintf(name, "SystemFunction%03d", dec[i]);
            sf_3p_t fd = (sf_3p_t)GetProcAddress(adv, name);
            if (!fe || !fd) { CHECK(0, "DES alias %d missing", enc[i]); continue; }
            memset(out, 0xcc, sizeof out);
            CHECK(fe(pt, key, out) == 0 && !memcmp(out, ct, 16) && out[16] == 0xcc, "SystemFunction%03d encrypt", enc[i]);
            memset(out, 0xcc, sizeof out);
            CHECK(fd(ct, key, out) == 0 && !memcmp(out, pt, 16) && out[16] == 0xcc, "SystemFunction%03d decrypt", dec[i]);
        }
        sf_3p_t f012 = (sf_3p_t)GetProcAddress(sp, "SystemFunction012");
        /* in place */
        memcpy(out, pt, 16);
        CHECK(f012 && f012(out, key, out) == 0 && !memcmp(out, ct, 16), "SystemFunction012 in place");
        CHECK(f012 && f012(NULL, key, out) == (LONG)0xC0000001, "012 NULL in -> STATUS_UNSUCCESSFUL");
        CHECK(f012 && f012(pt, key, NULL) == (LONG)0xC0000001, "012 NULL out -> STATUS_UNSUCCESSFUL");
    }
    /* two-block DES with a 32-bit key */
    {
        static const unsigned char pt[16] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
        static const unsigned char ct[16] = { 0x69, 0x51, 0x35, 0x69, 0x0d, 0x29, 0x24, 0xad, 0x23, 0x6d, 0xfd, 0x43, 0x0d, 0xd3, 0x25, 0x81 };
        unsigned char key[4], out[16];
        memcpy(key, "foo", 4);
        static const int enc[] = { 24, 26 }, dec[] = { 25, 27 };
        for (int i = 0; i < 2; i++) {
            sprintf(name, "SystemFunction%03d", enc[i]);
            sf_3p_t fe = (sf_3p_t)GetProcAddress(sp, name);
            sprintf(name, "SystemFunction%03d", dec[i]);
            sf_3p_t fd = (sf_3p_t)GetProcAddress(sp, name);
            if (!fe || !fd) { CHECK(0, "DES32 alias %d missing", enc[i]); continue; }
            memset(out, 0, sizeof out);
            CHECK(fe(pt, key, out) == 0 && !memcmp(out, ct, 16), "SystemFunction%03d encrypt", enc[i]);
            memset(out, 0, sizeof out);
            CHECK(fd(ct, key, out) == 0 && !memcmp(out, pt, 16), "SystemFunction%03d decrypt", dec[i]);
        }
    }
    /* 16-byte comparison */
    {
        unsigned char a[16], b[16];
        memset(a, 0x5a, 16);
        memcpy(b, a, 16);
        CHECK(f030(a, b) == TRUE && f031(a, b) == TRUE, "030/031 equal blocks");
        b[15] ^= 1;
        CHECK(f030(a, b) == FALSE && f031(a, b) == FALSE, "030/031 last byte differs");
        b[15] ^= 1; b[0] ^= 0x80;
        CHECK(f030(a, b) == FALSE, "030 first byte differs");
        CHECK(f030(NULL, b) == FALSE, "030 NULL is FALSE");
    }
    /* RC4 */
    {
        unsigned char k[] = { 'f', 'o', 'o', 0 }, d[8] = { 'b', 'a', 'r', 0, 0x11, 0x22, 0x33, 0x44 };
        static const unsigned char exp[4] = { 0x28, 0xb9, 0xf8, 0xe1 };
        SF_USTRING_T key = { 4, 4, k }, data = { 4, 8, d };
        CHECK(f032(&data, &key) == 0 && !memcmp(d, exp, 4) && d[4] == 0x11, "SystemFunction032 RC4 vector");
        CHECK(f033(&data, &key) == 0 && !memcmp(d, "bar", 4), "SystemFunction033 decrypts back");
        SF_USTRING_T empty = { 0, 0, NULL };
        CHECK(f032(&empty, &key) == 0, "032 empty data is a no-op");
        SF_USTRING_T nokey = { 0, 0, k };
        CHECK(f032(&data, &nokey) != 0, "032 zero-length key fails");
        CHECK(f032(NULL, &key) != 0 && f032(&data, NULL) != 0, "032 NULL args fail");
    }
    /* CheckSignatureInFile / SystemFunction035: validates path/file existence and PE/catalog header */
    CHECK(csig("C:\\windows\\system32\\rsaenh.dll") == TRUE, "CheckSignatureInFile");
    SetLastError(0);
    CHECK(f035("C:\\nonexistent.dll") == FALSE && GetLastError() == ERROR_FILE_NOT_FOUND, "SystemFunction035 nonexistent");
    FreeLibrary(sp);
}

static void test_gamingtcui(void)
{
    static const char *const want_gtui[] = {
        "CheckGamingPrivilegeSilently",
        "ProcessPendingGameUI",
        "ShowPlayerPickerUI",
        "ShowProfileCardUI",
    };
    HMODULE mod = LoadLibraryA("gamingtcui.dll");
    CHECK(mod != NULL, "gamingtcui.dll LoadLibraryA");
    if (!mod) return;

    check_eat_exact(mod, "gamingtcui.dll", want_gtui, 4, 26);

    typedef HRESULT (WINAPI *pProcessPendingGameUI_t)(BOOL);
    typedef HRESULT (WINAPI *pShowPlayerPickerUI_t)(HSTRING_T, const HSTRING_T *, size_t, const HSTRING_T *, size_t,
                                                    size_t, size_t, PlayerPickerUICompletionRoutine_T, void *);
    typedef HRESULT (WINAPI *pShowProfileCardUI_t)(HSTRING_T, GameUICompletionRoutine_T, void *);
    typedef HRESULT (WINAPI *pCheckGamingPrivilegeSilently_t)(UINT32, HSTRING_T, HSTRING_T, BOOL *);
    typedef HRESULT (WINAPI *pWinCreateStr_t)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *pWinDelStr_t)(HSTRING_T);

    pProcessPendingGameUI_t pProcess = (pProcessPendingGameUI_t)GetProcAddress(mod, "ProcessPendingGameUI");
    pShowPlayerPickerUI_t pPicker = (pShowPlayerPickerUI_t)GetProcAddress(mod, "ShowPlayerPickerUI");
    pShowProfileCardUI_t pProfile = (pShowProfileCardUI_t)GetProcAddress(mod, "ShowProfileCardUI");
    pCheckGamingPrivilegeSilently_t pCheckPriv = (pCheckGamingPrivilegeSilently_t)GetProcAddress(mod, "CheckGamingPrivilegeSilently");

    HMODULE combase = LoadLibraryA("combase.dll");
    pWinCreateStr_t pCreateStr = combase ? (pWinCreateStr_t)GetProcAddress(combase, "WindowsCreateString") : NULL;
    pWinDelStr_t pDelStr = combase ? (pWinDelStr_t)GetProcAddress(combase, "WindowsDeleteString") : NULL;
    CHECK(pCreateStr && pDelStr, "combase WindowsCreateString/WindowsDeleteString");

    HSTRING_T hPrompt = NULL, hXuid1 = NULL, hXuid2 = NULL, hScope = NULL, hPolicy = NULL;
    if (pCreateStr) {
        pCreateStr(L"Pick players", 12, &hPrompt);
        pCreateStr(L"2533274790395904", 16, &hXuid1);
        pCreateStr(L"2533274790395905", 16, &hXuid2);
        pCreateStr(L"Multiplayer", 11, &hScope);
        pCreateStr(L"Default", 7, &hPolicy);
    }

    CHECK(pProcess(FALSE) == S_OK && pProcess(TRUE) == S_OK, "ProcessPendingGameUI empty queue S_OK");

    /* ShowPlayerPickerUI invalid argument checks */
    HSTRING_T xuids[2] = { hXuid1, hXuid2 };
    GamingUiTestCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    CHECK(pPicker(hPrompt, xuids, 2, NULL, 0, 3, 2, test_picker_cb, &ctx) == E_INVALIDARG,
          "ShowPlayerPickerUI min>max rejected");
    CHECK(pPicker(hPrompt, NULL, 2, NULL, 0, 0, 2, test_picker_cb, &ctx) == E_INVALIDARG,
          "ShowPlayerPickerUI NULL xuids with count>0 rejected");
    CHECK(pPicker(hPrompt, xuids, 2, NULL, 1, 0, 2, test_picker_cb, &ctx) == E_INVALIDARG,
          "ShowPlayerPickerUI NULL preselectedXuids with count>0 rejected");
    CHECK(pPicker(hPrompt, xuids, 1, NULL, 0, 2, 2, test_picker_cb, &ctx) == E_INVALIDARG,
          "ShowPlayerPickerUI min>xuidCount rejected");
    CHECK(ctx.picker_calls == 0, "invalid ShowPlayerPickerUI queued no callback");

    /* Valid ShowPlayerPickerUI (NULL callback and real callback + ProcessPendingGameUI) */
    CHECK(pPicker(hPrompt, xuids, 2, &hXuid1, 1, 0, 2, NULL, NULL) == S_OK,
          "ShowPlayerPickerUI NULL completionRoutine S_OK");
    CHECK(pPicker(hPrompt, xuids, 2, &hXuid1, 1, 0, 2, test_picker_cb, &ctx) == S_OK,
          "ShowPlayerPickerUI valid S_OK");
    CHECK(pProcess(TRUE) == S_OK, "ProcessPendingGameUI(TRUE) after picker S_OK");
    CHECK(ctx.picker_calls == 1 && ctx.picker_hr == S_OK && ctx.picker_count == 0 && ctx.picker_xuids == NULL,
          "ShowPlayerPickerUI callback invoked cleanly (calls=%d hr=%#lx count=%zu)",
          ctx.picker_calls, (unsigned long)ctx.picker_hr, ctx.picker_count);

    /* ShowProfileCardUI + re-entrant chaining inside ProcessPendingGameUI(TRUE) */
    ctx.show_profile = pProfile;
    ctx.chain_remaining = 1;
    CHECK(pProfile(hXuid1, test_profile_cb, &ctx) == S_OK, "ShowProfileCardUI valid S_OK");
    CHECK(pProcess(TRUE) == S_OK, "ProcessPendingGameUI(TRUE) after profile S_OK");
    CHECK(ctx.profile_calls == 2 && ctx.profile_hr == S_OK,
          "ShowProfileCardUI + re-entrant completion ran unlocked (calls=%d)", ctx.profile_calls);

    /* L5: Nested ProcessPendingGameUI(TRUE) drains queued B before A returns */
    ctx.process_ui = pProcess;
    ctx.order_len = 0;
    memset(ctx.order, 0, sizeof ctx.order);
    CHECK(pProfile(hXuid1, test_nested_a_cb, &ctx) == S_OK && pProfile(hXuid2, test_nested_b_cb, &ctx) == S_OK,
          "L5: enqueue [A, B]");
    CHECK(pProcess(TRUE) == S_OK && strcmp(ctx.order, "ABa") == 0,
          "L5: nested ProcessPendingGameUI(TRUE) drained B inside A (order='%s')", ctx.order);

    /* CheckGamingPrivilegeSilently */
    CHECK(pCheckPriv(254, hScope, hPolicy, NULL) == E_POINTER,
          "CheckGamingPrivilegeSilently NULL hasPrivilege -> E_POINTER");
    BOOL granted = TRUE;
    CHECK(pCheckPriv(254, hScope, hPolicy, &granted) == S_OK && granted == FALSE,
          "CheckGamingPrivilegeSilently returns S_OK and FALSE (no Xbox Live session)");

    if (pDelStr) {
        pDelStr(hPrompt); pDelStr(hXuid1); pDelStr(hXuid2); pDelStr(hScope); pDelStr(hPolicy);
    }
    if (combase) FreeLibrary(combase);
    FreeLibrary(mod);
}

/* ---- Topic 428: fwpuclnt.dll expanded API tests ---- */
typedef struct { UINT32 size; UINT8 *data; } T428_BYTE_BLOB;
typedef struct { UINT32 addr; UINT32 mask; } T428_V4_ADDR_MASK;
typedef struct {
    UINT32 type;
    union {
        UINT8 uint8;
        UINT16 uint16;
        UINT32 uint32;
        UINT64 *uint64;
        void *ptr;
        T428_BYTE_BLOB *byteBlob;
        WCHAR *unicodeString;
        T428_V4_ADDR_MASK *v4AddrMask;
    };
} T428_VALUE0;
typedef struct { WCHAR *name; WCHAR *description; } T428_DISPLAY_DATA0;
typedef struct { GUID fieldKey; UINT32 matchType; T428_VALUE0 conditionValue; } T428_FILTER_COND0;
typedef struct { UINT32 type; GUID calloutKey; } T428_ACTION0;
typedef struct {
    GUID sessionKey;
    T428_DISPLAY_DATA0 displayData;
    UINT32 flags;
    UINT32 txnWaitTimeoutInMSec;
    DWORD processId;
    void *sid;
    WCHAR *username;
    BOOL kernelMode;
} T428_SESSION0;
typedef struct {
    GUID providerKey;
    T428_DISPLAY_DATA0 displayData;
    UINT32 flags;
    T428_BYTE_BLOB providerData;
    WCHAR *serviceName;
} T428_PROVIDER0;
typedef struct {
    GUID subLayerKey;
    T428_DISPLAY_DATA0 displayData;
    UINT16 flags;
    GUID *providerKey;
    T428_BYTE_BLOB providerData;
    UINT16 weight;
} T428_SUBLAYER0;
typedef struct {
    GUID calloutKey;
    T428_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    T428_BYTE_BLOB providerData;
    GUID applicableLayer;
    UINT32 calloutId;
} T428_CALLOUT0;
typedef struct {
    GUID filterKey;
    T428_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    T428_BYTE_BLOB providerData;
    GUID layerKey;
    GUID subLayerKey;
    T428_VALUE0 weight;
    UINT32 numFilterConditions;
    T428_FILTER_COND0 *filterCondition;
    T428_ACTION0 action;
    union { UINT64 rawContext; GUID providerContextKey; };
    GUID *reserved;
    UINT64 filterId;
    T428_VALUE0 effectiveWeight;
} T428_FILTER0;
typedef struct { UINT32 numKeyMods; GUID *keyModKeys; } T428_KEYING_POLICY0;
typedef struct { UINT32 type; T428_VALUE0 value; } T428_CLASSIFY_OPTION0;
typedef struct { UINT32 numOptions; T428_CLASSIFY_OPTION0 *options; } T428_CLASSIFY_OPTIONS0;
typedef struct { UINT32 lifetimeSeconds, lifetimeKilobytes, lifetimePackets; } T428_SA_LIFETIME0;
typedef struct { UINT32 idleTimeoutSeconds, idleTimeoutSecondsFailOver; } T428_SA_IDLE_TIMEOUT0;
typedef struct { UINT32 authType, authConfig; } T428_AUTH_TRANSFORM_ID0;
typedef struct { UINT32 cipherType, cipherConfig; } T428_CIPHER_TRANSFORM_ID0;
typedef struct { T428_AUTH_TRANSFORM_ID0 authTransformId; GUID *cryptoModuleId; } T428_AUTH_TRANSFORM0;
typedef struct { T428_CIPHER_TRANSFORM_ID0 cipherTransformId; GUID *cryptoModuleId; } T428_CIPHER_TRANSFORM0;
typedef struct { T428_AUTH_TRANSFORM0 authTransform; T428_CIPHER_TRANSFORM0 cipherTransform; } T428_AUTH_AND_CIPHER_TRANSFORM0;
typedef struct {
    UINT32 ipsecTransformType;
    union {
        T428_AUTH_TRANSFORM0 *ahTransform;
        T428_CIPHER_TRANSFORM0 *espCipherTransform;
        T428_AUTH_AND_CIPHER_TRANSFORM0 *espAuthAndCipherTransform;
    };
} T428_SA_TRANSFORM0;
typedef struct {
    T428_SA_LIFETIME0 lifetime;
    UINT32 numSaTransforms;
    T428_SA_TRANSFORM0 *saTransforms;
    UINT32 pfsGroup;
} T428_IPSEC_PROPOSAL0;
typedef struct {
    UINT32 ipVersion;
    union { UINT32 localV4Address; UINT8 localV6Address[16]; };
    union { UINT32 remoteV4Address; UINT8 remoteV6Address[16]; };
} T428_TUNNEL_ENDPOINTS0;
typedef struct {
    UINT32 flags;
    UINT32 numIpsecProposals;
    T428_IPSEC_PROPOSAL0 *ipsecProposals;
    T428_TUNNEL_ENDPOINTS0 tunnelEndpoints;
    T428_SA_IDLE_TIMEOUT0 saIdleTimeout;
    void *emPolicy;
} T428_TUNNEL_POLICY0;
typedef struct {
    UINT32 cipherAlgo, cipherKeyLen, cipherRounds;
    UINT32 integrityAlgo;
    UINT32 maxLifetimeSeconds;
    UINT32 dhGroup;
    UINT32 quickModeLimit;
} T428_IKE_PROPOSAL0;
typedef struct {
    UINT32 softExpirationTime;
    UINT32 numAuthenticationMethods;
    void *authenticationMethods;
    UINT32 initiatorImpersonationType;
    UINT32 numIkeProposals;
    T428_IKE_PROPOSAL0 *ikeProposals;
    UINT32 flags;
    UINT32 maxDynamicFilters;
} T428_IKE_POLICY0;
typedef struct {
    GUID providerContextKey;
    T428_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    T428_BYTE_BLOB providerData;
    UINT32 type;
    union {
        T428_KEYING_POLICY0 *keyingPolicy;
        T428_TUNNEL_POLICY0 *ikeQmTunnelPolicy;
        T428_IKE_POLICY0 *ikeMmPolicy;
        T428_BYTE_BLOB *dataBuffer;
        T428_CLASSIFY_OPTIONS0 *classifyOptions;
    };
    UINT64 providerContextId;
} T428_PROVIDER_CONTEXT0;
typedef struct { GUID *providerKey; UINT32 providerContextType; } T428_PC_ENUM_TEMPLATE0;
typedef struct { GUID *providerKey; GUID layerKey; } T428_CALLOUT_ENUM_TEMPLATE0;
typedef struct { GUID *providerKey; } T428_SUBLAYER_ENUM_TEMPLATE0;
typedef struct { UINT64 reserved; } T428_PROVIDER_ENUM_TEMPLATE0;
typedef struct {
    GUID *providerKey;
    GUID layerKey;
    UINT32 enumType;
    UINT32 flags;
    void *providerContextTemplate;
    UINT32 numFilterConditions;
    T428_FILTER_COND0 *filterCondition;
    UINT32 actionMask;
    GUID *calloutKey;
} T428_FILTER_ENUM_TEMPLATE0;
typedef struct { void *enumTemplate; UINT32 flags; GUID sessionKey; } T428_SUBSCRIPTION0;
typedef struct { UINT32 changeType; GUID calloutKey; UINT32 calloutId; } T428_CALLOUT_CHANGE0;
typedef struct { UINT32 changeType; GUID filterKey; UINT64 filterId; } T428_FILTER_CHANGE0;
typedef struct { UINT32 changeType; GUID providerKey; } T428_PROVIDER_CHANGE0;
typedef struct { UINT32 changeType; GUID providerContextKey; UINT64 providerContextId; } T428_PC_CHANGE0;
typedef struct { UINT32 changeType; GUID subLayerKey; } T428_SUBLAYER_CHANGE0;
typedef struct {
    FILETIME startTime;
    FILETIME endTime;
    UINT32 numFilterConditions;
    T428_FILTER_COND0 *filterCondition;
} T428_NET_EVENT_ENUM_TEMPLATE0;
typedef struct {
    UINT32 activeSas, pendingSaNegotiations, totalSasAdded, totalSasDeleted, successfulRekeys, activeTunnels, offloadedSas;
    UINT32 espDrops[5];
    UINT32 ahDrops[4];
    UINT32 aggDrops[9];
    UINT64 inboundTraffic[6];
    UINT64 outboundTraffic[6];
} T428_IPSEC_STATS0;
typedef struct {
    UINT32 ipVersion;
    union { UINT32 localV4Address; UINT8 localV6Address[16]; };
    union { UINT32 remoteV4Address; UINT8 remoteV6Address[16]; };
    UINT32 trafficType;
    union { UINT64 ipsecFilterId; UINT64 tunnelPolicyId; };
    UINT16 remotePort;
} T428_IPSEC_TRAFFIC0;
typedef struct { T428_AUTH_TRANSFORM0 authTransform; T428_BYTE_BLOB authKey; } T428_SA_AUTH_INFO0;
typedef struct { T428_CIPHER_TRANSFORM0 cipherTransform; T428_BYTE_BLOB cipherKey; } T428_SA_CIPHER_INFO0;
typedef struct { T428_SA_CIPHER_INFO0 saCipherInformation; T428_SA_AUTH_INFO0 saAuthInformation; } T428_SA_AUTH_AND_CIPHER_INFO0;
typedef struct {
    UINT32 spi;
    UINT32 saTransformType;
    union {
        T428_SA_AUTH_INFO0 *ahInformation;
        T428_SA_CIPHER_INFO0 *espCipherInformation;
        T428_SA_AUTH_AND_CIPHER_INFO0 *espAuthAndCipherInformation;
    };
} T428_IPSEC_SA0;
typedef struct { UINT32 type, principal, mode; UINT64 token; } T428_IPSEC_TOKEN0;
typedef struct {
    WCHAR *mmTargetName;
    WCHAR *emTargetName;
    UINT32 numTokens;
    T428_IPSEC_TOKEN0 *tokens;
    UINT64 explicitCredentials;
    UINT64 logonId;
} T428_IPSEC_ID0;
typedef struct { GUID keyModuleKey; T428_BYTE_BLOB stateBlob; } T428_KEYMODULE_STATE0;
typedef struct {
    UINT32 flags;
    T428_SA_LIFETIME0 lifetime;
    UINT32 idleTimeoutSeconds;
    UINT32 ndAllowClearTimeoutSeconds;
    T428_IPSEC_ID0 *ipsecId;
    UINT32 napContext;
    UINT32 qmSaId;
    UINT32 numSAs;
    T428_IPSEC_SA0 *saList;
    T428_KEYMODULE_STATE0 *keyModuleState;
    UINT32 ipVersion;
    UINT32 peerV4PrivateAddress;
    UINT64 mmSaId;
    UINT32 pfsGroup;
} T428_IPSEC_SA_BUNDLE0;
typedef struct {
    UINT32 ipVersion;
    UINT32 saDirection;
    T428_IPSEC_TRAFFIC0 traffic;
    T428_IPSEC_SA_BUNDLE0 saBundle;
    void *udpEncapsulation;
    void *transportFilter;
} T428_IPSEC_SA_DETAILS0;
typedef struct {
    UINT64 saContextId;
    T428_IPSEC_SA_DETAILS0 *inboundSa;
    T428_IPSEC_SA_DETAILS0 *outboundSa;
} T428_IPSEC_SA_CONTEXT0;
typedef struct { T428_VALUE0 localSubNet; T428_VALUE0 remoteSubNet; } T428_SA_CTX_ENUM_TEMPLATE0;

typedef struct {
    int adds;
    int deletes;
    GUID last_key;
    UINT64 last_id;
    /* For re-entrant callback verification */
    HANDLE eng;
    HANDLE self_sub;
    DWORD (WINAPI *pUnsub)(HANDLE, HANDLE);
    DWORD (WINAPI *pGetById)(HANDLE, UINT64, T428_FILTER0 **);
    void  (WINAPI *pFree)(void **);
    int reentrant_ok;
} T428_SubCtx;

static void CALLBACK t428_provider_cb(void *ctx, const T428_PROVIDER_CHANGE0 *ch)
{
    T428_SubCtx *c = (T428_SubCtx *)ctx;
    if (ch->changeType == 1) c->adds++;
    else if (ch->changeType == 2) c->deletes++;
    c->last_key = ch->providerKey;
}
static void CALLBACK t428_sublayer_cb(void *ctx, const T428_SUBLAYER_CHANGE0 *ch)
{
    T428_SubCtx *c = (T428_SubCtx *)ctx;
    if (ch->changeType == 1) c->adds++;
    else if (ch->changeType == 2) c->deletes++;
    c->last_key = ch->subLayerKey;
}
static void CALLBACK t428_callout_cb(void *ctx, const T428_CALLOUT_CHANGE0 *ch)
{
    T428_SubCtx *c = (T428_SubCtx *)ctx;
    if (ch->changeType == 1) c->adds++;
    else if (ch->changeType == 2) c->deletes++;
    c->last_key = ch->calloutKey;
    c->last_id = ch->calloutId;
}
static void CALLBACK t428_pc_cb(void *ctx, const T428_PC_CHANGE0 *ch)
{
    T428_SubCtx *c = (T428_SubCtx *)ctx;
    if (ch->changeType == 1) c->adds++;
    else if (ch->changeType == 2) c->deletes++;
    c->last_key = ch->providerContextKey;
    c->last_id = ch->providerContextId;
}
static void CALLBACK t428_filter_cb(void *ctx, const T428_FILTER_CHANGE0 *ch)
{
    T428_SubCtx *c = (T428_SubCtx *)ctx;
    if (ch->changeType == 1) c->adds++;
    else if (ch->changeType == 2) c->deletes++;
    c->last_key = ch->filterKey;
    c->last_id = ch->filterId;
    /* Re-entrantly query engine and self-unsubscribe outside lock if requested */
    if (c->pGetById && ch->changeType == 1) {
        T428_FILTER0 *f = NULL;
        if (c->pGetById(c->eng, ch->filterId, &f) == 0 && f) {
            c->reentrant_ok++;
            c->pFree((void **)&f);
        }
    }
    if (c->pUnsub && c->self_sub) {
        HANDLE h = c->self_sub;
        c->self_sub = NULL;
        if (c->pUnsub(c->eng, h) == 0) c->reentrant_ok += 10;
    }
}

static void test_fwpuclnt_428(void)
{
    HMODULE mod = LoadLibraryA("fwpuclnt.dll");
    CHECK(mod != NULL, "LoadLibraryA(fwpuclnt.dll)");
    if (!mod) return;

#define F428_LOAD_TYPED(name, t) t p_##name = (t)GetProcAddress(mod, #name); CHECK(p_##name != NULL, "GetProcAddress(" #name ")")
#define F428_LOAD(name, ret, args) typedef ret (WINAPI *t428_##name##_t) args; t428_##name##_t p_##name = (t428_##name##_t)GetProcAddress(mod, #name); CHECK(p_##name != NULL, "GetProcAddress(" #name ")")
    F428_LOAD(FwpmEngineOpen0, DWORD, (const WCHAR *, UINT32, void *, const T428_SESSION0 *, HANDLE *));
    F428_LOAD(FwpmEngineClose0, DWORD, (HANDLE));
    F428_LOAD(FwpmFreeMemory0, void, (void **));
    F428_LOAD(FwpmTransactionBegin0, DWORD, (HANDLE, UINT32));
    F428_LOAD(FwpmTransactionCommit0, DWORD, (HANDLE));
    F428_LOAD(FwpmTransactionAbort0, DWORD, (HANDLE));
    F428_LOAD(FwpmProviderAdd0, DWORD, (HANDLE, const T428_PROVIDER0 *, void *));
    F428_LOAD(FwpmProviderDeleteByKey0, DWORD, (HANDLE, const GUID *));
    F428_LOAD(FwpmSubLayerAdd0, DWORD, (HANDLE, const T428_SUBLAYER0 *, void *));
    F428_LOAD(FwpmSubLayerDeleteByKey0, DWORD, (HANDLE, const GUID *));
    F428_LOAD(FwpmCalloutAdd0, DWORD, (HANDLE, const T428_CALLOUT0 *, void *, UINT32 *));
    F428_LOAD(FwpmCalloutDeleteByKey0, DWORD, (HANDLE, const GUID *));
    F428_LOAD(FwpmFilterAdd0, DWORD, (HANDLE, const T428_FILTER0 *, void *, UINT64 *));
    F428_LOAD(FwpmFilterGetById0, DWORD, (HANDLE, UINT64, T428_FILTER0 **));
    F428_LOAD(FwpmFilterDeleteById0, DWORD, (HANDLE, UINT64));
    F428_LOAD(FwpmFilterDeleteByKey0, DWORD, (HANDLE, const GUID *));

    F428_LOAD(FwpmEngineGetOption0, DWORD, (HANDLE, UINT32, T428_VALUE0 **));
    F428_LOAD(FwpmEngineSetOption0, DWORD, (HANDLE, UINT32, const T428_VALUE0 *));

    typedef DWORD (WINAPI *get_sec_t)(HANDLE, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *set_sec_t)(HANDLE, SECURITY_INFORMATION, const SID *, const SID *, const ACL *, const ACL *);
    typedef DWORD (WINAPI *get_sec_key_t)(HANDLE, const GUID *, SECURITY_INFORMATION, PSID *, PSID *, PACL *, PACL *, PSECURITY_DESCRIPTOR *);
    typedef DWORD (WINAPI *set_sec_key_t)(HANDLE, const GUID *, SECURITY_INFORMATION, const SID *, const SID *, const ACL *, const ACL *);
    F428_LOAD_TYPED(FwpmEngineGetSecurityInfo0, get_sec_t);
    F428_LOAD_TYPED(FwpmEngineSetSecurityInfo0, set_sec_t);
    F428_LOAD_TYPED(FwpmNetEventsGetSecurityInfo0, get_sec_t);
    F428_LOAD_TYPED(FwpmNetEventsSetSecurityInfo0, set_sec_t);
    F428_LOAD_TYPED(FwpmCalloutGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmCalloutSetSecurityInfoByKey0, set_sec_key_t);
    F428_LOAD_TYPED(FwpmFilterGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmFilterSetSecurityInfoByKey0, set_sec_key_t);
    F428_LOAD_TYPED(FwpmLayerGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmLayerSetSecurityInfoByKey0, set_sec_key_t);
    F428_LOAD_TYPED(FwpmProviderGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmProviderSetSecurityInfoByKey0, set_sec_key_t);
    F428_LOAD_TYPED(FwpmProviderContextGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmProviderContextSetSecurityInfoByKey0, set_sec_key_t);
    F428_LOAD_TYPED(FwpmSubLayerGetSecurityInfoByKey0, get_sec_key_t);
    F428_LOAD_TYPED(FwpmSubLayerSetSecurityInfoByKey0, set_sec_key_t);

    typedef DWORD (WINAPI *sub_t)(HANDLE, const T428_SUBSCRIPTION0 *, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *unsub_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *subget_t)(HANDLE, T428_SUBSCRIPTION0 ***, UINT32 *);
    F428_LOAD_TYPED(FwpmCalloutSubscribeChanges0, sub_t);
    F428_LOAD_TYPED(FwpmCalloutUnsubscribeChanges0, unsub_t);
    F428_LOAD_TYPED(FwpmCalloutSubscriptionsGet0, subget_t);
    F428_LOAD_TYPED(FwpmFilterSubscribeChanges0, sub_t);
    F428_LOAD_TYPED(FwpmFilterUnsubscribeChanges0, unsub_t);
    F428_LOAD_TYPED(FwpmFilterSubscriptionsGet0, subget_t);
    F428_LOAD_TYPED(FwpmProviderSubscribeChanges0, sub_t);
    F428_LOAD_TYPED(FwpmProviderUnsubscribeChanges0, unsub_t);
    F428_LOAD_TYPED(FwpmProviderSubscriptionsGet0, subget_t);
    F428_LOAD_TYPED(FwpmProviderContextSubscribeChanges0, sub_t);
    F428_LOAD_TYPED(FwpmProviderContextUnsubscribeChanges0, unsub_t);
    F428_LOAD_TYPED(FwpmProviderContextSubscriptionsGet0, subget_t);
    F428_LOAD_TYPED(FwpmSubLayerSubscribeChanges0, sub_t);
    F428_LOAD_TYPED(FwpmSubLayerUnsubscribeChanges0, unsub_t);
    F428_LOAD_TYPED(FwpmSubLayerSubscriptionsGet0, subget_t);

    F428_LOAD(FwpmProviderContextAdd0, DWORD, (HANDLE, const T428_PROVIDER_CONTEXT0 *, void *, UINT64 *));
    F428_LOAD(FwpmProviderContextDeleteById0, DWORD, (HANDLE, UINT64));
    F428_LOAD(FwpmProviderContextDeleteByKey0, DWORD, (HANDLE, const GUID *));
    F428_LOAD(FwpmProviderContextGetById0, DWORD, (HANDLE, UINT64, T428_PROVIDER_CONTEXT0 **));
    F428_LOAD(FwpmProviderContextGetByKey0, DWORD, (HANDLE, const GUID *, T428_PROVIDER_CONTEXT0 **));
    F428_LOAD(FwpmProviderContextCreateEnumHandle0, DWORD, (HANDLE, const T428_PC_ENUM_TEMPLATE0 *, HANDLE *));
    F428_LOAD(FwpmProviderContextEnum0, DWORD, (HANDLE, HANDLE, UINT32, T428_PROVIDER_CONTEXT0 ***, UINT32 *));
    F428_LOAD(FwpmProviderContextDestroyEnumHandle0, DWORD, (HANDLE, HANDLE));

    F428_LOAD(FwpmNetEventCreateEnumHandle0, DWORD, (HANDLE, const T428_NET_EVENT_ENUM_TEMPLATE0 *, HANDLE *));
    F428_LOAD(FwpmNetEventEnum0, DWORD, (HANDLE, HANDLE, UINT32, void ***, UINT32 *));
    F428_LOAD(FwpmNetEventDestroyEnumHandle0, DWORD, (HANDLE, HANDLE));

    F428_LOAD(FwpmIPsecTunnelAdd0, DWORD, (HANDLE, UINT32, const T428_PROVIDER_CONTEXT0 *, const T428_PROVIDER_CONTEXT0 *, UINT32, const T428_FILTER_COND0 *, void *));
    F428_LOAD(FwpmIPsecTunnelDeleteByKey0, DWORD, (HANDLE, const GUID *));
    F428_LOAD(FwpsOpenToken0, DWORD, (HANDLE, LUID, DWORD, HANDLE *));
    F428_LOAD(IPsecGetStatistics0, DWORD, (HANDLE, T428_IPSEC_STATS0 *));
    F428_LOAD(IPsecSaContextCreate0, DWORD, (HANDLE, const T428_IPSEC_TRAFFIC0 *, UINT64 *, UINT64 *));
    F428_LOAD(IPsecSaContextAddInbound0, DWORD, (HANDLE, UINT64, const T428_IPSEC_SA_BUNDLE0 *));
    F428_LOAD(IPsecSaContextAddOutbound0, DWORD, (HANDLE, UINT64, const T428_IPSEC_SA_BUNDLE0 *));
    F428_LOAD(IPsecSaContextDeleteById0, DWORD, (HANDLE, UINT64));
    F428_LOAD(IPsecSaContextCreateEnumHandle0, DWORD, (HANDLE, const T428_SA_CTX_ENUM_TEMPLATE0 *, HANDLE *));
    F428_LOAD(IPsecSaContextEnum0, DWORD, (HANDLE, HANDLE, UINT32, T428_IPSEC_SA_CONTEXT0 ***, UINT32 *));
    F428_LOAD(IPsecSaContextDestroyEnumHandle0, DWORD, (HANDLE, HANDLE));
#undef F428_LOAD
#undef F428_LOAD_TYPED

    HANDLE eng = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, 10, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");
    if (!eng) { FreeLibrary(mod); return; }

    /* ---- 1. Engine Options ---- */
    T428_VALUE0 *optVal = NULL;
    CHECK(p_FwpmEngineGetOption0(eng, 0, NULL) == 0x8032001Cu, "GetOption NULL -> FWP_E_NULL_POINTER");
    CHECK(p_FwpmEngineGetOption0(eng, 99, &optVal) == 0x80320035u, "GetOption invalid -> FWP_E_INVALID_PARAMETER");
    CHECK(p_FwpmEngineGetOption0(eng, 0, &optVal) == 0 && optVal && optVal->type == 3 && optVal->uint32 == 0,
          "GetOption default COLLECT_NET_EVENTS == 0");
    p_FwpmFreeMemory0((void **)&optVal);
    CHECK(optVal == NULL, "FwpmFreeMemory0 cleared optVal");

    T428_VALUE0 setV;
    memset(&setV, 0, sizeof setV);
    setV.type = 1; /* FWP_UINT8 -> mismatch */
    setV.uint8 = 1;
    CHECK(p_FwpmEngineSetOption0(eng, 0, NULL) == 0x8032001Cu, "SetOption NULL -> FWP_E_NULL_POINTER");
    CHECK(p_FwpmEngineSetOption0(eng, 0, &setV) == 0x80320027u, "SetOption wrong type -> FWP_E_TYPE_MISMATCH");
    setV.type = 3; setV.uint32 = 2;
    CHECK(p_FwpmEngineSetOption0(eng, 0, &setV) == 0x80320035u, "SetOption COLLECT_NET_EVENTS=2 -> INVALID_PARAMETER");
    setV.uint32 = 1;
    CHECK(p_FwpmEngineSetOption0(eng, 0, &setV) == 0, "SetOption COLLECT_NET_EVENTS=1");
    setV.uint32 = 3;
    CHECK(p_FwpmEngineSetOption0(eng, 1, &setV) == 0, "SetOption NET_EVENT_MATCH_ANY_KEYWORDS=3");
    setV.uint32 = 5000;
    CHECK(p_FwpmEngineSetOption0(eng, 5, &setV) == 0, "SetOption TXN_WATCHDOG_TIMEOUT=5000");

    CHECK(p_FwpmEngineGetOption0(eng, 0, &optVal) == 0 && optVal && optVal->type == 3 && optVal->uint32 == 1, "GetOption 0 == 1");
    p_FwpmFreeMemory0((void **)&optVal);
    CHECK(p_FwpmEngineGetOption0(eng, 1, &optVal) == 0 && optVal && optVal->uint32 == 3, "GetOption 1 == 3");
    p_FwpmFreeMemory0((void **)&optVal);
    CHECK(p_FwpmEngineGetOption0(eng, 5, &optVal) == 0 && optVal && optVal->uint32 == 5000, "GetOption 5 == 5000");
    p_FwpmFreeMemory0((void **)&optVal);

    /* Inside txn SetOption must fail with FWP_E_TXN_IN_PROGRESS */
    CHECK(p_FwpmTransactionBegin0(eng, 0) == 0, "TxnBegin for SetOption check");
    setV.uint32 = 0;
    CHECK(p_FwpmEngineSetOption0(eng, 0, &setV) == 0x8032000Eu, "SetOption in txn -> FWP_E_TXN_IN_PROGRESS");
    CHECK(p_FwpmTransactionAbort0(eng) == 0, "TxnAbort");

    /* ---- 2. Security Descriptors (Engine, NetEvents, Layer, Provider, SubLayer, Callout, Filter, ProviderContext) ---- */
    PSID sidO = NULL, sidG = NULL;
    PACL dacl = NULL, sacl = NULL;
    PSECURITY_DESCRIPTOR pSD = NULL;
    CHECK(p_FwpmEngineGetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, NULL) == 0x8032001Cu,
          "EngineGetSecurityInfo NULL ppSD -> FWP_E_NULL_POINTER");
    CHECK(p_FwpmEngineGetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          &sidO, &sidG, &dacl, &sacl, &pSD) == 0 && pSD != NULL, "EngineGetSecurityInfo default");
    if (pSD) {
        DWORD sdLen = GetSecurityDescriptorLength(pSD);
        const BYTE *base = (const BYTE *)pSD;
        CHECK(IsValidSecurityDescriptor(pSD), "Engine SD is valid");
        CHECK(sidO != NULL && IsValidSid(sidO) && (const BYTE *)sidO >= base && (const BYTE *)sidO < base + sdLen,
              "Engine sidOwner inside single SD block");
        CHECK(sidG != NULL && IsValidSid(sidG) && (const BYTE *)sidG >= base && (const BYTE *)sidG < base + sdLen,
              "Engine sidGroup inside single SD block");
        CHECK(dacl != NULL && IsValidAcl(dacl) && (const BYTE *)dacl >= base && (const BYTE *)dacl < base + sdLen,
              "Engine dacl inside single SD block");
        CHECK(sacl == NULL, "Engine unrequested sacl is NULL");
        p_FwpmFreeMemory0(&pSD);
        CHECK(pSD == NULL, "FwpmFreeMemory0 freed Engine SD");
    }

    /* Build custom Everyone SID (S-1-1-0) and custom 1-ACE DACL */
    BYTE everyoneSid[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 };
    BYTE customDacl[28] = {
        2, 0, 28, 0, 1, 0, 0, 0,
        0, 0, 20, 0, 0xFF, 0x0F, 0x1F, 0x00,
        1, 1, 0,0,0,0,0,1, 0,0,0,0
    };
    CHECK(p_FwpmEngineSetSecurityInfo0(eng, 0, NULL, NULL, NULL, NULL) == 0x80320035u, "EngineSetSecurityInfo 0 -> INVALID_PARAM");
    CHECK(p_FwpmEngineSetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "EngineSetSecurityInfo Owner=Everyone");
    CHECK(p_FwpmEngineSetSecurityInfo0(eng, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
          NULL, NULL, (const ACL *)customDacl, NULL) == 0, "EngineSetSecurityInfo Protected DACL");
    CHECK(p_FwpmEngineGetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
          &sidO, NULL, &dacl, NULL, &pSD) == 0 && pSD != NULL, "EngineGetSecurityInfo after Set");
    if (pSD) {
        WORD ctrl = 0; DWORD rev = 0;
        CHECK(sidO && EqualSid(sidO, everyoneSid), "Engine owner updated to Everyone");
        CHECK(GetSecurityDescriptorControl(pSD, &ctrl, &rev) && (ctrl & SE_DACL_PROTECTED), "Engine DACL protected flag preserved");
        p_FwpmFreeMemory0(&pSD);
    }

    /* NetEvents security info */
    CHECK(p_FwpmNetEventsSetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "NetEventsSetSecurityInfo");
    CHECK(p_FwpmNetEventsGetSecurityInfo0(eng, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "NetEventsGetSecurityInfo round-trip");
    p_FwpmFreeMemory0(&pSD);

    /* Layer security info */
    const GUID kLayerOutV4 = { 0x1e5c9fae, 0x8a84, 0x4135, { 0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd } };
    const GUID kBogusGuid  = { 0xdeadbeef, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44 } };
    CHECK(p_FwpmLayerGetSecurityInfoByKey0(eng, &kBogusGuid, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0x80320004u,
          "LayerGetSecurityInfo missing -> FWP_E_LAYER_NOT_FOUND");
    CHECK(p_FwpmLayerSetSecurityInfoByKey0(eng, &kLayerOutV4, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "LayerSetSecurityInfoByKey0");
    CHECK(p_FwpmLayerGetSecurityInfoByKey0(eng, &kLayerOutV4, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "LayerGetSecurityInfoByKey0 round-trip");
    p_FwpmFreeMemory0(&pSD);

    /* ---- 3. Subscriptions + Provider/SubLayer/Callout/ProviderContext/Filter CRUD + SDs ---- */
    const GUID kProvKey    = { 0x42800001, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x01 } };
    const GUID kSubKey     = { 0x42800002, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x02 } };
    const GUID kCalloutKey = { 0x42800003, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x03 } };
    const GUID kPcKey1     = { 0x42800004, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x04 } };
    const GUID kPcKey2     = { 0x42800005, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x05 } };
    const GUID kPcKey3     = { 0x42800006, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x06 } };
    const GUID kFilterKey  = { 0x42800007, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x07 } };

    T428_SubCtx provCb = {0}, slCb = {0}, coCb = {0}, pcCb = {0}, filtCb = {0}, filtReentCb = {0};
    HANDLE hSubProv = NULL, hSubSl = NULL, hSubCo = NULL, hSubPc = NULL, hSubFilt = NULL, hSubReent = NULL;
    T428_SUBSCRIPTION0 subDesc;
    memset(&subDesc, 0, sizeof subDesc);
    subDesc.flags = 3; /* NOTIFY_ON_ADD | NOTIFY_ON_DELETE */

    CHECK(p_FwpmProviderSubscribeChanges0(eng, NULL, (void *)t428_provider_cb, &provCb, &hSubProv) == 0x8032001Cu,
          "Subscribe NULL sub -> FWP_E_NULL_POINTER");
    CHECK(p_FwpmProviderSubscribeChanges0(eng, &subDesc, NULL, &provCb, &hSubProv) == 0x8032001Cu,
          "Subscribe NULL cb -> FWP_E_NULL_POINTER");
    subDesc.flags = 0x80;
    CHECK(p_FwpmProviderSubscribeChanges0(eng, &subDesc, (void *)t428_provider_cb, &provCb, &hSubProv) == 0x8032001Eu,
          "Subscribe bad flags -> FWP_E_INVALID_FLAGS");
    subDesc.flags = 3;

    CHECK(p_FwpmProviderSubscribeChanges0(eng, &subDesc, (void *)t428_provider_cb, &provCb, &hSubProv) == 0 && hSubProv,
          "ProviderSubscribeChanges0");

    T428_SUBLAYER_ENUM_TEMPLATE0 slTmpl = { (GUID *)&kProvKey };
    subDesc.enumTemplate = &slTmpl;
    CHECK(p_FwpmSubLayerSubscribeChanges0(eng, &subDesc, (void *)t428_sublayer_cb, &slCb, &hSubSl) == 0 && hSubSl,
          "SubLayerSubscribeChanges0 (filtered by providerKey)");

    T428_CALLOUT_ENUM_TEMPLATE0 coTmpl = { (GUID *)&kProvKey, kLayerOutV4 };
    subDesc.enumTemplate = &coTmpl;
    CHECK(p_FwpmCalloutSubscribeChanges0(eng, &subDesc, (void *)t428_callout_cb, &coCb, &hSubCo) == 0 && hSubCo,
          "CalloutSubscribeChanges0 (filtered by provider+layer)");

    T428_PC_ENUM_TEMPLATE0 pcTmpl = { (GUID *)&kProvKey, 8 /* FWPM_GENERAL_CONTEXT */ };
    subDesc.enumTemplate = &pcTmpl;
    CHECK(p_FwpmProviderContextSubscribeChanges0(eng, &subDesc, (void *)t428_pc_cb, &pcCb, &hSubPc) == 0 && hSubPc,
          "ProviderContextSubscribeChanges0 (filtered by provider+GENERAL)");

    T428_FILTER_ENUM_TEMPLATE0 filtTmpl;
    memset(&filtTmpl, 0, sizeof filtTmpl);
    filtTmpl.providerKey = (GUID *)&kProvKey;
    filtTmpl.layerKey = kLayerOutV4;
    subDesc.enumTemplate = &filtTmpl;
    CHECK(p_FwpmFilterSubscribeChanges0(eng, &subDesc, (void *)t428_filter_cb, &filtCb, &hSubFilt) == 0 && hSubFilt,
          "FilterSubscribeChanges0");

    /* Re-entrant self-unsubscribing filter subscription */
    subDesc.enumTemplate = NULL;
    subDesc.flags = 1; /* NOTIFY_ON_ADD only */
    filtReentCb.eng = eng;
    filtReentCb.pUnsub = p_FwpmFilterUnsubscribeChanges0;
    filtReentCb.pGetById = p_FwpmFilterGetById0;
    filtReentCb.pFree = p_FwpmFreeMemory0;
    CHECK(p_FwpmFilterSubscribeChanges0(eng, &subDesc, (void *)t428_filter_cb, &filtReentCb, &hSubReent) == 0 && hSubReent,
          "FilterSubscribeChanges0 re-entrant");
    filtReentCb.self_sub = hSubReent;

    /* SubscriptionsGet0 checks */
    T428_SUBSCRIPTION0 **subs = NULL;
    UINT32 nsubs = 0;
    CHECK(p_FwpmProviderSubscriptionsGet0(eng, &subs, &nsubs) == 0 && nsubs == 1 && subs != NULL, "ProviderSubscriptionsGet0 == 1");
    p_FwpmFreeMemory0((void **)&subs);
    CHECK(p_FwpmSubLayerSubscriptionsGet0(eng, &subs, &nsubs) == 0 && nsubs == 1 && subs && subs[0]->enumTemplate != NULL, "SubLayerSubscriptionsGet0 == 1");
    p_FwpmFreeMemory0((void **)&subs);
    CHECK(p_FwpmCalloutSubscriptionsGet0(eng, &subs, &nsubs) == 0 && nsubs == 1, "CalloutSubscriptionsGet0 == 1");
    p_FwpmFreeMemory0((void **)&subs);
    CHECK(p_FwpmProviderContextSubscriptionsGet0(eng, &subs, &nsubs) == 0 && nsubs == 1, "ProviderContextSubscriptionsGet0 == 1");
    p_FwpmFreeMemory0((void **)&subs);
    CHECK(p_FwpmFilterSubscriptionsGet0(eng, &subs, &nsubs) == 0 && nsubs == 2, "FilterSubscriptionsGet0 == 2");
    p_FwpmFreeMemory0((void **)&subs);

    /* Add Provider, SubLayer, Callout -> callbacks must fire */
    T428_PROVIDER0 prov;
    memset(&prov, 0, sizeof prov);
    prov.providerKey = kProvKey;
    prov.displayData.name = (WCHAR *)L"Prov428";
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == 0, "ProviderAdd0");
    CHECK(provCb.adds == 1 && memcmp(&provCb.last_key, &kProvKey, sizeof(GUID)) == 0, "Provider ADD callback fired");
    CHECK(p_FwpmProviderSetSecurityInfoByKey0(eng, &kProvKey, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "ProviderSetSecurityInfoByKey0");
    CHECK(p_FwpmProviderGetSecurityInfoByKey0(eng, &kProvKey, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "ProviderGetSecurityInfoByKey0");
    p_FwpmFreeMemory0(&pSD);

    T428_SUBLAYER0 sl;
    memset(&sl, 0, sizeof sl);
    sl.subLayerKey = kSubKey;
    sl.displayData.name = (WCHAR *)L"Sub428";
    sl.providerKey = (GUID *)&kProvKey;
    CHECK(p_FwpmSubLayerAdd0(eng, &sl, NULL) == 0, "SubLayerAdd0");
    CHECK(slCb.adds == 1 && memcmp(&slCb.last_key, &kSubKey, sizeof(GUID)) == 0, "SubLayer ADD callback fired");
    CHECK(p_FwpmSubLayerSetSecurityInfoByKey0(eng, &kSubKey, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "SubLayerSetSecurityInfoByKey0");
    CHECK(p_FwpmSubLayerGetSecurityInfoByKey0(eng, &kSubKey, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "SubLayerGetSecurityInfoByKey0");
    p_FwpmFreeMemory0(&pSD);

    T428_CALLOUT0 co;
    memset(&co, 0, sizeof co);
    co.calloutKey = kCalloutKey;
    co.displayData.name = (WCHAR *)L"Callout428";
    co.providerKey = (GUID *)&kProvKey;
    co.applicableLayer = kLayerOutV4;
    UINT32 coId = 0;
    CHECK(p_FwpmCalloutAdd0(eng, &co, NULL, &coId) == 0 && coId > 0, "CalloutAdd0");
    CHECK(coCb.adds == 1 && coCb.last_id == coId, "Callout ADD callback fired");
    CHECK(p_FwpmCalloutSetSecurityInfoByKey0(eng, &kCalloutKey, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "CalloutSetSecurityInfoByKey0");
    CHECK(p_FwpmCalloutGetSecurityInfoByKey0(eng, &kCalloutKey, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "CalloutGetSecurityInfoByKey0");
    p_FwpmFreeMemory0(&pSD);

    /* ---- 4. Provider Contexts CRUD + Enum + SD + Subscriptions ---- */
    T428_PROVIDER_CONTEXT0 pc;
    memset(&pc, 0, sizeof pc);
    pc.providerContextKey = kPcKey1;
    pc.displayData.name = (WCHAR *)L"PC-General";
    pc.displayData.description = (WCHAR *)L"General payload";
    pc.providerKey = (GUID *)&kProvKey;
    pc.type = 11; /* FWPM_DOSP_CONTEXT unsupported */
    UINT64 pcId1 = 0, pcId2 = 0, pcId3 = 0;
    CHECK(p_FwpmProviderContextAdd0(eng, NULL, NULL, &pcId1) == 0x8032001Cu, "PCAdd NULL -> FWP_E_NULL_POINTER");
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, &pcId1) == 0x80320035u, "PCAdd unsupported DOSP -> INVALID_PARAM");

    BYTE pcBytes[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    T428_BYTE_BLOB pcBlob = { 4, pcBytes };
    pc.type = 8; /* FWPM_GENERAL_CONTEXT */
    pc.dataBuffer = &pcBlob;
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, &pcId1) == 0 && pcId1 > 0, "PCAdd GENERAL");
    CHECK(pcCb.adds == 1 && pcCb.last_id == pcId1, "PC ADD callback fired for GENERAL");
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, &pcId1) == 0x80320009u, "PCAdd duplicate -> ALREADY_EXISTS");

    /* Add KEYING context (does NOT match GENERAL-filtered pcCb!) */
    GUID modGuid = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
    T428_KEYING_POLICY0 kp = { 1, &modGuid };
    memset(&pc, 0, sizeof pc);
    pc.providerContextKey = kPcKey2;
    pc.displayData.name = (WCHAR *)L"PC-Keying";
    pc.providerKey = (GUID *)&kProvKey;
    pc.type = 0; /* FWPM_IPSEC_KEYING_CONTEXT */
    pc.keyingPolicy = &kp;
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, &pcId2) == 0 && pcId2 > pcId1, "PCAdd KEYING");
    CHECK(pcCb.adds == 1, "PC KEYING did NOT trigger GENERAL-filtered subscription");

    /* Add CLASSIFY_OPTIONS context */
    T428_CLASSIFY_OPTION0 copt;
    memset(&copt, 0, sizeof copt);
    copt.type = 2; copt.value.type = 3; copt.value.uint32 = 42;
    T428_CLASSIFY_OPTIONS0 copts = { 1, &copt };
    memset(&pc, 0, sizeof pc);
    pc.providerContextKey = kPcKey3;
    pc.displayData.name = (WCHAR *)L"PC-ClassifyOpts";
    pc.type = 7; /* FWPM_CLASSIFY_OPTIONS_CONTEXT */
    pc.classifyOptions = &copts;
    CHECK(p_FwpmProviderContextAdd0(eng, &pc, NULL, &pcId3) == 0 && pcId3 > pcId2, "PCAdd CLASSIFY_OPTIONS");

    /* GetById & GetByKey round-trip */
    T428_PROVIDER_CONTEXT0 *pcOut = NULL;
    CHECK(p_FwpmProviderContextGetById0(eng, pcId1, &pcOut) == 0 && pcOut != NULL, "PCGetById0");
    if (pcOut) {
        CHECK(pcOut->type == 8 && pcOut->dataBuffer && pcOut->dataBuffer->size == 4 &&
              memcmp(pcOut->dataBuffer->data, pcBytes, 4) == 0, "PC GENERAL dataBuffer round-trip");
        p_FwpmFreeMemory0((void **)&pcOut);
    }
    CHECK(p_FwpmProviderContextGetByKey0(eng, &kPcKey2, &pcOut) == 0 && pcOut != NULL, "PCGetByKey0 KEYING");
    if (pcOut) {
        CHECK(pcOut->type == 0 && pcOut->keyingPolicy && pcOut->keyingPolicy->numKeyMods == 1 &&
              memcmp(&pcOut->keyingPolicy->keyModKeys[0], &modGuid, sizeof(GUID)) == 0, "PC KEYING round-trip");
        p_FwpmFreeMemory0((void **)&pcOut);
    }
    CHECK(p_FwpmProviderContextGetByKey0(eng, &kPcKey3, &pcOut) == 0 && pcOut != NULL, "PCGetByKey0 CLASSIFY_OPTIONS");
    if (pcOut) {
        CHECK(pcOut->type == 7 && pcOut->classifyOptions && pcOut->classifyOptions->numOptions == 1 &&
              pcOut->classifyOptions->options[0].value.uint32 == 42, "PC CLASSIFY_OPTIONS round-trip");
        p_FwpmFreeMemory0((void **)&pcOut);
    }

    /* ProviderContext SecurityInfo + Txn rollback */
    CHECK(p_FwpmTransactionBegin0(eng, 0) == 0, "TxnBegin for PC SD rollback");
    CHECK(p_FwpmProviderContextSetSecurityInfoByKey0(eng, &kPcKey1, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "PCSetSecurityInfoByKey0 in txn");
    CHECK(p_FwpmTransactionAbort0(eng) == 0, "TxnAbort PC SD");
    CHECK(p_FwpmProviderContextGetSecurityInfoByKey0(eng, &kPcKey1, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && !EqualSid(sidO, everyoneSid), "PC SD rolled back on TxnAbort");
    p_FwpmFreeMemory0(&pSD);
    CHECK(p_FwpmProviderContextSetSecurityInfoByKey0(eng, &kPcKey1, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "PCSetSecurityInfoByKey0 committed");
    CHECK(p_FwpmProviderContextGetSecurityInfoByKey0(eng, &kPcKey1, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "PCGetSecurityInfoByKey0 after set");
    p_FwpmFreeMemory0(&pSD);

    /* ProviderContext Enum paging (1 at a time) + filtered enum */
    HANDLE hPcEnum = NULL;
    CHECK(p_FwpmProviderContextCreateEnumHandle0(eng, NULL, &hPcEnum) == 0 && hPcEnum, "PCCreateEnumHandle0 NULL");
    if (hPcEnum) {
        UINT32 total = 0, got = 0;
        T428_PROVIDER_CONTEXT0 **batch = NULL;
        while (p_FwpmProviderContextEnum0(eng, hPcEnum, 1, &batch, &got) == 0 && got > 0) {
            total += got;
            p_FwpmFreeMemory0((void **)&batch);
        }
        CHECK(total == 3, "PCEnum paged 1-by-1 got 3 (got=%u)", total);
        CHECK(p_FwpmProviderContextDestroyEnumHandle0(eng, hPcEnum) == 0, "PCDestroyEnumHandle0");
        CHECK(p_FwpmProviderContextDestroyEnumHandle0(eng, hPcEnum) == 0x8032001Du, "PCDestroyEnumHandle0 double -> INVALID_ENUMERATOR");
    }
    T428_PC_ENUM_TEMPLATE0 pcEnumT = { (GUID *)&kProvKey, 8 };
    CHECK(p_FwpmProviderContextCreateEnumHandle0(eng, &pcEnumT, &hPcEnum) == 0 && hPcEnum, "PCCreateEnumHandle0 filtered");
    if (hPcEnum) {
        T428_PROVIDER_CONTEXT0 **batch = NULL; UINT32 got = 0;
        CHECK(p_FwpmProviderContextEnum0(eng, hPcEnum, 10, &batch, &got) == 0 && got == 1 && batch &&
              memcmp(&batch[0]->providerContextKey, &kPcKey1, sizeof(GUID)) == 0, "PCEnum filtered got only kPcKey1");
        p_FwpmFreeMemory0((void **)&batch);
        p_FwpmProviderContextDestroyEnumHandle0(eng, hPcEnum);
    }

    /* Filter referencing kPcKey1 + re-entrant filter callback + Filter SecurityInfo */
    T428_FILTER0 flt;
    memset(&flt, 0, sizeof flt);
    flt.filterKey = kFilterKey;
    flt.displayData.name = (WCHAR *)L"Filter428";
    flt.flags = 0x04; /* FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT (Win11 SDK fwpmtypes.h, commit 678e33ac4 CONST-2) */
    flt.providerKey = (GUID *)&kProvKey;
    flt.layerKey = kLayerOutV4;
    flt.subLayerKey = kSubKey;
    flt.action.type = 0x1002; /* FWP_ACTION_PERMIT */
    flt.providerContextKey = kPcKey1;
    UINT64 fltId = 0;
    CHECK(p_FwpmFilterAdd0(eng, &flt, NULL, &fltId) == 0 && fltId > 0, "FilterAdd0 referencing kPcKey1");
    CHECK(filtCb.adds == 1 && filtCb.last_id == fltId, "Filter ADD callback fired");
    CHECK(filtReentCb.adds == 1 && filtReentCb.reentrant_ok == 11,
          "Re-entrant FilterGetById + self-Unsubscribe inside callback succeeded without deadlock (ok=%d)", filtReentCb.reentrant_ok);
    CHECK(p_FwpmFilterUnsubscribeChanges0(eng, hSubReent) == 0x80320008u, "Self-unsubscribed handle now FWP_E_NOT_FOUND");
    CHECK(p_FwpmFilterSetSecurityInfoByKey0(eng, &kFilterKey, OWNER_SECURITY_INFORMATION, (const SID *)everyoneSid, NULL, NULL, NULL) == 0,
          "FilterSetSecurityInfoByKey0");
    CHECK(p_FwpmFilterGetSecurityInfoByKey0(eng, &kFilterKey, OWNER_SECURITY_INFORMATION, &sidO, NULL, NULL, NULL, &pSD) == 0 &&
          pSD && sidO && EqualSid(sidO, everyoneSid), "FilterGetSecurityInfoByKey0");
    p_FwpmFreeMemory0(&pSD);

    /* IN_USE checks */
    CHECK(p_FwpmProviderContextDeleteByKey0(eng, &kPcKey1) == 0x8032000Au, "PCDeleteByKey0 while filter references -> IN_USE");
    CHECK(p_FwpmProviderContextDeleteById0(eng, pcId1) == 0x8032000Au, "PCDeleteById0 while filter references -> IN_USE");
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == 0x8032000Au, "ProviderDeleteByKey0 while PC references -> IN_USE");

    /* Delete Filter, PCs, Callout, SubLayer, Provider and verify DELETE callbacks */
    CHECK(p_FwpmFilterDeleteById0(eng, fltId) == 0, "FilterDeleteById0");
    CHECK(filtCb.deletes == 1, "Filter DELETE callback fired");
    CHECK(p_FwpmProviderContextDeleteById0(eng, pcId1) == 0, "PCDeleteById0(pcId1)");
    CHECK(pcCb.deletes == 1, "PC DELETE callback fired");
    CHECK(p_FwpmProviderContextDeleteByKey0(eng, &kPcKey2) == 0, "PCDeleteByKey0(kPcKey2)");
    CHECK(p_FwpmProviderContextDeleteByKey0(eng, &kPcKey3) == 0, "PCDeleteByKey0(kPcKey3)");
    CHECK(p_FwpmCalloutDeleteByKey0(eng, &kCalloutKey) == 0 && coCb.deletes == 1, "CalloutDeleteByKey0 + callback");
    CHECK(p_FwpmSubLayerDeleteByKey0(eng, &kSubKey) == 0 && slCb.deletes == 1, "SubLayerDeleteByKey0 + callback");
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == 0 && provCb.deletes == 1, "ProviderDeleteByKey0 + callback");

    /* Transaction commit vs abort notifications */
    CHECK(p_FwpmTransactionBegin0(eng, 0) == 0, "TxnBegin abort-notif test");
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == 0 && provCb.adds == 1, "No callback before commit");
    CHECK(p_FwpmTransactionAbort0(eng) == 0 && provCb.adds == 1, "No callback after abort");
    CHECK(p_FwpmTransactionBegin0(eng, 0) == 0, "TxnBegin commit-notif test");
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == 0 && provCb.adds == 1, "Still no callback before commit");
    CHECK(p_FwpmTransactionCommit0(eng) == 0 && provCb.adds == 2, "Callback fired upon TxnCommit");
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == 0 && provCb.deletes == 2, "Cleanup committed provider");

    /* Unsubscribe all */
    CHECK(p_FwpmProviderUnsubscribeChanges0(eng, hSubProv) == 0, "ProviderUnsubscribeChanges0");
    CHECK(p_FwpmProviderUnsubscribeChanges0(eng, hSubProv) == 0x80320008u, "Double unsubscribe -> FWP_E_NOT_FOUND");
    CHECK(p_FwpmSubLayerUnsubscribeChanges0(eng, hSubSl) == 0, "SubLayerUnsubscribeChanges0");
    CHECK(p_FwpmCalloutUnsubscribeChanges0(eng, hSubCo) == 0, "CalloutUnsubscribeChanges0");
    CHECK(p_FwpmProviderContextUnsubscribeChanges0(eng, hSubPc) == 0, "PCUnsubscribeChanges0");
    CHECK(p_FwpmFilterUnsubscribeChanges0(eng, hSubFilt) == 0, "FilterUnsubscribeChanges0");

    /* Engine close drops subscriptions owned by that engine */
    HANDLE eng2 = NULL;
    T428_SESSION0 dynSess;
    memset(&dynSess, 0, sizeof dynSess);
    dynSess.flags = 1; /* FWPM_SESSION_FLAG_DYNAMIC */
    CHECK(p_FwpmEngineOpen0(NULL, 10, NULL, &dynSess, &eng2) == 0 && eng2, "Open dynamic session eng2");
    T428_SubCtx eng2Cb = {0};
    HANDLE hSub2 = NULL;
    memset(&subDesc, 0, sizeof subDesc);
    CHECK(p_FwpmProviderSubscribeChanges0(eng2, &subDesc, (void *)t428_provider_cb, &eng2Cb, &hSub2) == 0 && hSub2, "Subscribe on eng2");
    CHECK(p_FwpmEngineClose0(eng2) == 0, "Close eng2 drops its subscriptions");
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == 0 && eng2Cb.adds == 0, "Closed eng2 sub did not fire");
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == 0, "Cleanup provider");

    /* ---- 5. NetEvent Enum ---- */
    HANDLE hNe = NULL;
    T428_NET_EVENT_ENUM_TEMPLATE0 neTmpl;
    memset(&neTmpl, 0, sizeof neTmpl);
    neTmpl.numFilterConditions = 1;
    CHECK(p_FwpmNetEventCreateEnumHandle0(eng, &neTmpl, &hNe) == 0x8032001Cu, "NetEventCreateEnum bad conds -> NULL_POINTER");
    neTmpl.numFilterConditions = 0;
    CHECK(p_FwpmNetEventCreateEnumHandle0(eng, &neTmpl, &hNe) == 0 && hNe, "NetEventCreateEnumHandle0");
    if (hNe) {
        void **neEntries = (void **)(uintptr_t)1;
        UINT32 neGot = 99;
        CHECK(p_FwpmNetEventEnum0(eng, hNe, 10, &neEntries, &neGot) == 0 && neEntries == NULL && neGot == 0, "NetEventEnum0 empty");
        CHECK(p_FwpmNetEventDestroyEnumHandle0(eng, hNe) == 0, "NetEventDestroyEnumHandle0");
        CHECK(p_FwpmNetEventDestroyEnumHandle0(eng, hNe) == 0x8032001Du, "NetEventDestroyEnumHandle0 double -> INVALID_ENUMERATOR");
    }

    /* ---- 6. IPsec Tunnel Add / Delete + Statistics ---- */
    const GUID kTunKey = { 0x42800010, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x10 } };
    const GUID kMmKey  = { 0x42800011, 0x1111, 0x4222, { 0x83, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x11 } };
    T428_TUNNEL_POLICY0 tunPol;
    memset(&tunPol, 0, sizeof tunPol);
    tunPol.tunnelEndpoints.ipVersion = 0; /* V4 */
    tunPol.tunnelEndpoints.localV4Address = 0x0A000001u;
    tunPol.tunnelEndpoints.remoteV4Address = 0x0A000002u;
    T428_PROVIDER_CONTEXT0 tunPc;
    memset(&tunPc, 0, sizeof tunPc);
    tunPc.providerContextKey = kTunKey;
    tunPc.displayData.name = (WCHAR *)L"Tunnel428";
    tunPc.type = 2; /* FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT */
    tunPc.ikeQmTunnelPolicy = &tunPol;

    T428_IKE_POLICY0 mmPol;
    memset(&mmPol, 0, sizeof mmPol);
    mmPol.softExpirationTime = 3600;
    T428_PROVIDER_CONTEXT0 mmPc;
    memset(&mmPc, 0, sizeof mmPc);
    mmPc.providerContextKey = kMmKey;
    mmPc.displayData.name = (WCHAR *)L"MM428";
    mmPc.type = 5; /* FWPM_IPSEC_IKE_MM_CONTEXT */
    mmPc.ikeMmPolicy = &mmPol;

    CHECK(p_FwpmIPsecTunnelAdd0(eng, 0x80, &mmPc, &tunPc, 0, NULL, NULL) == 0x8032001Eu, "TunnelAdd bad flags -> INVALID_FLAGS");
    /* Titania does not encrypt, so it refuses (docs/UNSUPPORTED.md): the user's decision, not a recording. Windows answers 0. */
    CHECK(p_FwpmIPsecTunnelAdd0(eng, 1, &mmPc, &tunPc, 0, NULL, NULL) == ERROR_NOT_SUPPORTED, "FwpmIPsecTunnelAdd0 refuses");
    CHECK(p_FwpmProviderContextGetByKey0(eng, &kTunKey, &pcOut) == 0x80320006u && !pcOut, "no tunnel policy is stored");
    CHECK(p_FwpmProviderContextGetByKey0(eng, &kMmKey, &pcOut) == 0x80320006u && !pcOut, "no main mode policy is stored");
    p_FwpmFreeMemory0((void **)&pcOut);

    T428_IPSEC_STATS0 stats;
    memset(&stats, 0xCC, sizeof stats);
    CHECK(p_IPsecGetStatistics0(eng, NULL) == 0x8032001Cu, "IPsecGetStatistics0 NULL -> NULL_POINTER");
    CHECK(p_IPsecGetStatistics0(eng, &stats) == 0 && stats.activeTunnels == 0, "IPsecGetStatistics0 activeTunnels == 0");
    CHECK(p_FwpmIPsecTunnelDeleteByKey0(eng, &kTunKey) == 0x80320008u /* recorded: sweep246 */, "FwpmIPsecTunnelDeleteByKey0 finds no tunnel");
    CHECK(p_FwpmIPsecTunnelDeleteByKey0(eng, &kTunKey) == 0x80320008u, "TunnelDelete double -> NOT_FOUND");
    CHECK(p_IPsecGetStatistics0(eng, &stats) == 0 && stats.activeTunnels == 0, "IPsecGetStatistics0 activeTunnels == 0 after delete");

    /* ---- 7. FwpsOpenToken0 ---- */
    LUID zeroLuid = { 0, 0 };
    LUID badLuid = { 0xCAFEBABEu, 0x1234 };
    HANDLE hTok = NULL;
    CHECK(p_FwpsOpenToken0(eng, zeroLuid, TOKEN_QUERY, NULL) == 0x8032001Cu, "FwpsOpenToken0 NULL out -> NULL_POINTER");
    CHECK(p_FwpsOpenToken0(eng, zeroLuid, TOKEN_QUERY, &hTok) == 0x80320008u, "FwpsOpenToken0 zero LUID -> NOT_FOUND");
    CHECK(p_FwpsOpenToken0(eng, badLuid, TOKEN_QUERY, &hTok) == 0x80320008u, "FwpsOpenToken0 unknown LUID -> NOT_FOUND");
    HANDLE ptok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ptok)) {
        TOKEN_STATISTICS ts;
        DWORD tsLen = 0;
        memset(&ts, 0, sizeof ts);
        if (GetTokenInformation(ptok, TokenStatistics, &ts, sizeof ts, &tsLen)) {
            CHECK(p_FwpsOpenToken0(eng, ts.ModifiedId, TOKEN_QUERY, &hTok) == 0 && hTok != NULL,
                  "FwpsOpenToken0 opens current process token by ModifiedId");
            if (hTok) {
                TOKEN_STATISTICS ts2;
                DWORD ts2Len = 0;
                CHECK(GetTokenInformation(hTok, TokenStatistics, &ts2, sizeof ts2, &ts2Len) &&
                      ts2.ModifiedId.LowPart == ts.ModifiedId.LowPart &&
                      ts2.ModifiedId.HighPart == ts.ModifiedId.HighPart,
                      "FwpsOpenToken0 returned token matches ModifiedId");
                CloseHandle(hTok);
            }
        }
        CloseHandle(ptok);
    }

    /* ---- 8. IPsec SA Contexts CRUD + Enum + Statistics ----
     * Titania does not encrypt, so it refuses (docs/UNSUPPORTED.md): the user's decision, not a recording. Windows answers 0
     * and knows the associations after that. */
    T428_IPSEC_TRAFFIC0 tr1, tr2;
    memset(&tr1, 0, sizeof tr1);
    tr1.ipVersion = 0; /* V4 */
    tr1.localV4Address = 0xC0A80101u;
    tr1.remoteV4Address = 0xC0A80102u;
    tr1.trafficType = 0; /* TRANSPORT */
    tr1.remotePort = 4500;
    tr2 = tr1;
    tr2.remoteV4Address = 0xC0A80202u;

    UINT64 saId1 = 0, saId2 = 0, inFid1 = 0;
    CHECK(p_IPsecSaContextCreate0(eng, NULL, &inFid1, &saId1) == 0x8032001Cu, "SaContextCreate NULL traffic -> NULL_POINTER");
    CHECK(p_IPsecSaContextCreate0(eng, &tr1, &inFid1, NULL) == 0x8032001Cu, "SaContextCreate NULL id -> NULL_POINTER");
    CHECK(p_IPsecSaContextCreate0(eng, &tr1, &inFid1, &saId1) == ERROR_NOT_SUPPORTED && !saId1 && !inFid1, "IPsecSaContextCreate0 #1 refuses");
    CHECK(p_IPsecSaContextCreate0(eng, &tr2, NULL, &saId2) == ERROR_NOT_SUPPORTED && !saId2, "IPsecSaContextCreate0 #2 refuses");

    /* Dynamic session cannot create SA context */
    HANDLE engDyn = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, 10, NULL, &dynSess, &engDyn) == 0 && engDyn, "Open dyn session for SA test");
    UINT64 tmpSa = 0;
    CHECK(p_IPsecSaContextCreate0(engDyn, &tr1, NULL, &tmpSa) == 0x8032000Bu, "SaContextCreate in dyn session -> DYNAMIC_SESSION_IN_PROGRESS");
    p_FwpmEngineClose0(engDyn);

    BYTE keyData[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    T428_SA_AUTH_AND_CIPHER_INFO0 aci;
    memset(&aci, 0, sizeof aci);
    aci.saCipherInformation.cipherTransform.cipherTransformId.cipherType = 3; /* AES_128 */
    aci.saCipherInformation.cipherKey.size = 16;
    aci.saCipherInformation.cipherKey.data = keyData;
    aci.saAuthInformation.authTransform.authTransformId.authType = 2; /* SHA_256 */
    aci.saAuthInformation.authKey.size = 16;
    aci.saAuthInformation.authKey.data = keyData;

    T428_IPSEC_SA0 saIn, saOut;
    memset(&saIn, 0, sizeof saIn);
    saIn.spi = 0x11223344u;
    saIn.saTransformType = 4; /* IPSEC_TRANSFORM_ESP_AUTH_AND_CIPHER */
    saIn.espAuthAndCipherInformation = &aci;
    saOut = saIn;
    saOut.spi = 0x55667788u;

    T428_IPSEC_ID0 ipId;
    memset(&ipId, 0, sizeof ipId);
    ipId.mmTargetName = (WCHAR *)L"peer.local";

    T428_IPSEC_SA_BUNDLE0 bun;
    memset(&bun, 0, sizeof bun);
    bun.lifetime.lifetimeSeconds = 3600;
    bun.ipsecId = &ipId;
    bun.numSAs = 1;
    bun.saList = &saIn;
    bun.ipVersion = 0; /* V4 */

    CHECK(p_IPsecSaContextAddInbound0(eng, saId1, NULL) == 0x8032001Cu, "AddInbound NULL -> NULL_POINTER");
    CHECK(p_IPsecSaContextAddInbound0(eng, 999999ULL, &bun) == 0x80320008u, "AddInbound missing id -> NOT_FOUND");
    bun.ipVersion = 1; /* V6 mismatch */
    CHECK(p_IPsecSaContextAddInbound0(eng, saId1, &bun) == 0x80320008u, "AddInbound V6 on V4 -> NOT_FOUND");
    bun.ipVersion = 0;
    CHECK(p_IPsecSaContextAddInbound0(eng, saId1, &bun) == 0x80320008u, "IPsecSaContextAddInbound0 -> NOT_FOUND");
    CHECK(p_IPsecSaContextAddInbound0(eng, saId1, &bun) == 0x80320008u, "AddInbound again -> NOT_FOUND");
    bun.saList = &saOut;
    CHECK(p_IPsecSaContextAddOutbound0(eng, saId1, &bun) == 0x80320008u, "IPsecSaContextAddOutbound0 -> NOT_FOUND");

    CHECK(p_IPsecGetStatistics0(eng, &stats) == 0 && stats.activeSas == 0 && stats.totalSasAdded == 0,
          "IPsecGetStatistics0 activeSas==0 totalSasAdded==0 (active=%u added=%u)", stats.activeSas, stats.totalSasAdded);

    /* Enumerate SA contexts (paged 1-by-1 and filtered by remoteSubNet) */
    HANDLE hSaEnum = NULL;
    CHECK(p_IPsecSaContextCreateEnumHandle0(eng, NULL, &hSaEnum) == 0 && hSaEnum, "IPsecSaContextCreateEnumHandle0 NULL");
    if (hSaEnum) {
        for (int page = 1; page <= 2; page++) {
            UINT32 got = 77;
            T428_IPSEC_SA_CONTEXT0 **batch = (T428_IPSEC_SA_CONTEXT0 **)&got;
            CHECK(p_IPsecSaContextEnum0(eng, hSaEnum, 1, &batch, &got) == 0 && got == 0 && !batch, "IPsecSaContextEnum0 page %d is empty (got=%u)", page, got);
        }
        CHECK(p_IPsecSaContextDestroyEnumHandle0(eng, hSaEnum) == 0, "IPsecSaContextDestroyEnumHandle0");
    }

    T428_V4_ADDR_MASK remMask = { 0xC0A80100u, 0xFFFFFF00u };
    T428_SA_CTX_ENUM_TEMPLATE0 saTmpl;
    memset(&saTmpl, 0, sizeof saTmpl);
    saTmpl.remoteSubNet.type = 0x100; /* FWP_V4_ADDR_MASK */
    saTmpl.remoteSubNet.v4AddrMask = &remMask;
    CHECK(p_IPsecSaContextCreateEnumHandle0(eng, &saTmpl, &hSaEnum) == 0 && hSaEnum, "IPsecSaContextCreateEnumHandle0 subnet");
    if (hSaEnum) {
        T428_IPSEC_SA_CONTEXT0 **batch = NULL; UINT32 got = 0;
        CHECK(p_IPsecSaContextEnum0(eng, hSaEnum, 10, &batch, &got) == 0 && got == 0 && !batch, "IPsecSaContextEnum0 subnet filter matched nothing");
        p_FwpmFreeMemory0((void **)&batch);
        p_IPsecSaContextDestroyEnumHandle0(eng, hSaEnum);
    }

    CHECK(p_IPsecSaContextDeleteById0(eng, saId1) == 0x80320008u, "IPsecSaContextDeleteById0 #1 -> NOT_FOUND");
    CHECK(p_IPsecSaContextDeleteById0(eng, saId1) == 0x80320008u, "IPsecSaContextDeleteById0 double -> NOT_FOUND");
    CHECK(p_IPsecSaContextDeleteById0(eng, saId2) == 0x80320008u, "IPsecSaContextDeleteById0 #2 -> NOT_FOUND");
    CHECK(p_IPsecGetStatistics0(eng, &stats) == 0 && stats.activeSas == 0 && stats.totalSasDeleted == 0,
          "IPsecGetStatistics0 activeSas==0 totalSasDeleted==0");

    /* Review regressions: dynamic session SetOption rejected, keyword 0x20 accepted, LayerSetSecurityInfo in txn rejected */
    {
        T428_VALUE0 vkw;
        memset(&vkw, 0, sizeof vkw);
        vkw.type = 3; /* FWP_UINT32 */
        vkw.uint32 = 0x20u; /* FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP */
        CHECK(p_FwpmEngineSetOption0(eng, 1 /* FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS */, &vkw) == 0,
              "FwpmEngineSetOption0 accepts keyword 0x20");

        T428_SESSION0 ds;
        memset(&ds, 0, sizeof ds);
        ds.flags = 1; /* FWPM_SESSION_FLAG_DYNAMIC */
        HANDLE dynEng = NULL;
        CHECK(p_FwpmEngineOpen0(NULL, 10, NULL, &ds, &dynEng) == 0 && dynEng, "FwpmEngineOpen0 dynamic for opt check");
        if (dynEng) {
            CHECK(p_FwpmEngineSetOption0(dynEng, 1, &vkw) == 0x8032000Bu,
                  "FwpmEngineSetOption0 on dynamic session -> FWP_E_DYNAMIC_SESSION_IN_PROGRESS");
            p_FwpmEngineClose0(dynEng);
        }

        CHECK(p_FwpmTransactionBegin0(eng, 0) == 0, "FwpmTransactionBegin0 for LayerSetSecurityInfo");
        const GUID layKey = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
        CHECK(p_FwpmLayerSetSecurityInfoByKey0(eng, &layKey, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == 0x8032000Eu,
              "FwpmLayerSetSecurityInfoByKey0 inside txn -> FWP_E_TXN_IN_PROGRESS");
        CHECK(p_FwpmTransactionAbort0(eng) == 0, "FwpmTransactionAbort0 for LayerSetSecurityInfo");
    }

    CHECK(p_FwpmEngineClose0(eng) == 0, "FwpmEngineClose0");
    FreeLibrary(mod);
}

static int g_cdf428_errs;
static DWORD g_cdf428_areas[16];
static DWORD g_cdf428_codes[16];
static void WINAPI test_cdf428_err_cb(DWORD area, DWORD code, WCHAR *line)
{
    (void)line;
    if (g_cdf428_errs < 16) {
        g_cdf428_areas[g_cdf428_errs] = area;
        g_cdf428_codes[g_cdf428_errs] = code;
    }
    g_cdf428_errs++;
}

static void test_wintrust_428(const WCHAR *tmp_dir)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    HMODULE sp = LoadLibraryA("softpub.dll");
    CHECK(wt != NULL && sp != NULL, "428: LoadLibrary wintrust & softpub");
    if (!wt || !sp) { if (wt) FreeLibrary(wt); if (sp) FreeLibrary(sp); return; }

    typedef BOOL (WINAPI *asn_enc_t)(DWORD, LPCSTR, const void *, BYTE *, DWORD *);
    typedef BOOL (WINAPI *asn_dec_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, DWORD *);

    asn_enc_t pFcEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1SpcFinancialCriteriaInfoEncode");
    asn_dec_t pFcDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1SpcFinancialCriteriaInfoDecode");
    asn_enc_t pLnkEnc = (asn_enc_t)GetProcAddress(wt, "WVTAsn1SpcLinkEncode");
    asn_dec_t pLnkDec = (asn_dec_t)GetProcAddress(wt, "WVTAsn1SpcLinkDecode");
    asn_enc_t pPeEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1SpcPeImageDataEncode");
    asn_dec_t pPeDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1SpcPeImageDataDecode");
    asn_enc_t pIdEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1SpcIndirectDataContentEncode");
    asn_dec_t pIdDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1SpcIndirectDataContentDecode");
    asn_enc_t pOpEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1SpcSpOpusInfoEncode");
    asn_dec_t pOpDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1SpcSpOpusInfoDecode");
    asn_enc_t pCmEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1CatMemberInfoEncode");
    asn_dec_t pCmDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1CatMemberInfoDecode");
    asn_enc_t pCvEnc  = (asn_enc_t)GetProcAddress(wt, "WVTAsn1CatNameValueEncode");
    asn_dec_t pCvDec  = (asn_dec_t)GetProcAddress(wt, "WVTAsn1CatNameValueDecode");
    CHECK(pFcEnc && pFcDec && pLnkEnc && pLnkDec && pPeEnc && pPeDec && pIdEnc && pIdDec &&
          pOpEnc && pOpDec && pCmEnc && pCmDec && pCvEnc && pCvDec, "428: all 14 WVTAsn1* exports");

    /* 1. WVTAsn1SpcFinancialCriteriaInfo Encode/Decode (Wine byte vectors) */
    if (pFcEnc && pFcDec) {
        static const BYTE falseCriteria[] = { 0x30,0x06,0x01,0x01,0x00,0x01,0x01,0x00 };
        static const BYTE trueCriteria[]  = { 0x30,0x06,0x01,0x01,0xff,0x01,0x01,0xff };
        SPC_FINANCIAL_CRITERIA fc = { FALSE, FALSE }, fc_out = { TRUE, TRUE };
        BYTE buf[64];
        DWORD sz = 0;

        CHECK(pFcEnc(X509_ASN_ENCODING, NULL, &fc, NULL, &sz) && sz == sizeof(falseCriteria),
              "428: FcEnc false size=%lu", (unsigned long)sz);
        sz = 2;
        CHECK(!pFcEnc(X509_ASN_ENCODING, NULL, &fc, buf, &sz) && GetLastError() == ERROR_MORE_DATA && sz == sizeof(falseCriteria),
              "428: FcEnc ERROR_MORE_DATA");
        CHECK(pFcEnc(X509_ASN_ENCODING, NULL, &fc, buf, &sz) && sz == sizeof(falseCriteria) &&
              memcmp(buf, falseCriteria, sizeof(falseCriteria)) == 0, "428: FcEnc false bytes");

        fc.fFinancialInfoAvailable = TRUE; fc.fMeetsCriteria = TRUE;
        sz = sizeof(buf);
        CHECK(pFcEnc(X509_ASN_ENCODING, NULL, &fc, buf, &sz) && sz == sizeof(trueCriteria) &&
              memcmp(buf, trueCriteria, sizeof(trueCriteria)) == 0, "428: FcEnc true bytes");

        /* Invalid encoding & NULL args */
        CHECK(!pFcEnc(0, NULL, &fc, buf, &sz) && GetLastError() == ERROR_FILE_NOT_FOUND, "428: FcEnc bad enc");
        CHECK(!pFcEnc(X509_ASN_ENCODING, NULL, &fc, buf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "428: FcEnc NULL pcb");
        CHECK(!pFcEnc(X509_ASN_ENCODING, NULL, NULL, buf, &sz), "428: FcEnc NULL struct");

        sz = 0;
        CHECK(pFcDec(X509_ASN_ENCODING, NULL, falseCriteria, sizeof(falseCriteria), 0, NULL, &sz) &&
              sz == sizeof(SPC_FINANCIAL_CRITERIA), "428: FcDec size query");
        sz = 2;
        CHECK(!pFcDec(X509_ASN_ENCODING, NULL, falseCriteria, sizeof(falseCriteria), 0, &fc_out, &sz) &&
              GetLastError() == ERROR_MORE_DATA && sz == sizeof(SPC_FINANCIAL_CRITERIA), "428: FcDec ERROR_MORE_DATA");
        CHECK(pFcDec(X509_ASN_ENCODING, NULL, falseCriteria, sizeof(falseCriteria), 0, &fc_out, &sz) &&
              !fc_out.fFinancialInfoAvailable && !fc_out.fMeetsCriteria, "428: FcDec false");
        sz = sizeof(fc_out);
        CHECK(pFcDec(X509_ASN_ENCODING, NULL, trueCriteria, sizeof(trueCriteria), 0, &fc_out, &sz) &&
              fc_out.fFinancialInfoAvailable && fc_out.fMeetsCriteria, "428: FcDec true");

        /* Malformed DER errors */
        static const BYTE badTag[] = { 0x31,0x06,0x01,0x01,0x00,0x01,0x01,0x00 };
        static const BYTE badBoolLen[] = { 0x30,0x07,0x01,0x02,0x00,0x00,0x01,0x01,0x00 };
        sz = sizeof(fc_out);
        CHECK(!pFcDec(X509_ASN_ENCODING, NULL, badTag, sizeof(badTag), 0, &fc_out, &sz) &&
              GetLastError() == CRYPT_E_ASN1_BADTAG, "428: FcDec bad tag");
        CHECK(!pFcDec(X509_ASN_ENCODING, NULL, falseCriteria, 4, 0, &fc_out, &sz) &&
              GetLastError() == CRYPT_E_ASN1_EOD, "428: FcDec truncated");
        CHECK(!pFcDec(X509_ASN_ENCODING, NULL, badBoolLen, sizeof(badBoolLen), 0, &fc_out, &sz) &&
              GetLastError() == CRYPT_E_ASN1_CORRUPT, "428: FcDec bad bool len");
        CHECK(!pFcDec(X509_ASN_ENCODING, NULL, falseCriteria, 0, 0, &fc_out, &sz) &&
              GetLastError() == CRYPT_E_ASN1_EOD, "428: FcDec 0 len");
    }

    /* 2. WVTAsn1SpcLink Encode/Decode (Wine byte vectors) */
    if (pLnkEnc && pLnkDec) {
        static WCHAR url[] = L"http://winehq.org";
        static const WCHAR nihongo[] = { 'h','t','t','p',':','/','/',0x226f,0x575b,0 };
        static const BYTE emptyUrl[] = { 0x80,0x00 };
        static const BYTE urlDer[] = { 0x80,0x11,'h','t','t','p',':','/','/','w','i','n','e','h','q','.','o','r','g' };
        static const BYTE fileDer[] = { 0xa2,0x14,0x80,0x12,0x00,0x68,0x00,0x74,0x00,0x74,0x00,0x70,0x00,0x3a,0x00,0x2f,0x00,0x2f,0x22,0x6f,0x57,0x5b };
        static const BYTE emptyMon[] = { 0xa1,0x14,0x04,0x10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x04,0x00 };
        static BYTE monData[] = { 0xba,0xad,0xf0,0x0d };
        static const BYTE monDer[] = { 0xa1,0x18,0x04,0x10,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0x04,0x04,0xba,0xad,0xf0,0x0d };
        static const BYTE badMonDer[] = { 0xa1,0x19,0x04,0x11,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0xea,0x04,0x04,0xba,0xad,0xf0,0x0d };
        static const BYTE asciiFileDer[] = { 0xa2,0x05,0x81,0x03,'a','b','c' };

        SPC_LINK lnk;
        BYTE buf[256], decbuf[256];
        DWORD sz;

        memset(&lnk, 0, sizeof lnk);
        sz = sizeof buf;
        CHECK(!pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && GetLastError() == (DWORD)E_INVALIDARG, "428: LinkEnc invalid choice");

        lnk.dwLinkChoice = SPC_URL_LINK_CHOICE;
        sz = sizeof buf;
        CHECK(pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && sz == sizeof emptyUrl && !memcmp(buf, emptyUrl, sz), "428: LinkEnc emptyUrl");

        lnk.pwszUrl = (LPWSTR)nihongo;
        sz = 99;
        CHECK(!pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && GetLastError() == CRYPT_E_INVALID_IA5_STRING && sz == 0, "428: LinkEnc bad IA5");

        lnk.pwszUrl = url;
        sz = sizeof buf;
        CHECK(pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && sz == sizeof urlDer && !memcmp(buf, urlDer, sz), "428: LinkEnc url");

        lnk.dwLinkChoice = SPC_FILE_LINK_CHOICE;
        lnk.pwszFile = (LPWSTR)nihongo;
        sz = sizeof buf;
        CHECK(pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && sz == sizeof fileDer && !memcmp(buf, fileDer, sz), "428: LinkEnc file");

        lnk.dwLinkChoice = SPC_MONIKER_LINK_CHOICE;
        memset(&lnk.Moniker, 0, sizeof lnk.Moniker);
        sz = sizeof buf;
        CHECK(pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && sz == sizeof emptyMon && !memcmp(buf, emptyMon, sz), "428: LinkEnc emptyMon");

        memset(lnk.Moniker.ClassId, 0xea, sizeof lnk.Moniker.ClassId);
        lnk.Moniker.SerializedData.pbData = monData;
        lnk.Moniker.SerializedData.cbData = sizeof monData;
        sz = sizeof buf;
        CHECK(pLnkEnc(X509_ASN_ENCODING, NULL, &lnk, buf, &sz) && sz == sizeof monDer && !memcmp(buf, monDer, sz), "428: LinkEnc mon");

        /* Decode all vectors */
        sz = sizeof decbuf;
        CHECK(pLnkDec(X509_ASN_ENCODING, NULL, emptyUrl, sizeof emptyUrl, 0, decbuf, &sz) &&
              ((SPC_LINK *)decbuf)->dwLinkChoice == SPC_URL_LINK_CHOICE && ((SPC_LINK *)decbuf)->pwszUrl[0] == 0, "428: LinkDec emptyUrl");
        sz = sizeof decbuf;
        CHECK(pLnkDec(X509_ASN_ENCODING, NULL, urlDer, sizeof urlDer, 0, decbuf, &sz) &&
              ((SPC_LINK *)decbuf)->dwLinkChoice == SPC_URL_LINK_CHOICE && !wcscmp(((SPC_LINK *)decbuf)->pwszUrl, url), "428: LinkDec url");
        sz = sizeof decbuf;
        CHECK(pLnkDec(X509_ASN_ENCODING, NULL, fileDer, sizeof fileDer, 0, decbuf, &sz) &&
              ((SPC_LINK *)decbuf)->dwLinkChoice == SPC_FILE_LINK_CHOICE && !wcscmp(((SPC_LINK *)decbuf)->pwszFile, nihongo), "428: LinkDec file");
        sz = sizeof decbuf;
        CHECK(pLnkDec(X509_ASN_ENCODING, NULL, asciiFileDer, sizeof asciiFileDer, 0, decbuf, &sz) &&
              ((SPC_LINK *)decbuf)->dwLinkChoice == SPC_FILE_LINK_CHOICE && !wcscmp(((SPC_LINK *)decbuf)->pwszFile, L"abc"), "428: LinkDec ascii file");
        sz = sizeof decbuf;
        CHECK(pLnkDec(X509_ASN_ENCODING, NULL, monDer, sizeof monDer, 0, decbuf, &sz) &&
              ((SPC_LINK *)decbuf)->dwLinkChoice == SPC_MONIKER_LINK_CHOICE &&
              ((SPC_LINK *)decbuf)->Moniker.ClassId[0] == 0xea &&
              ((SPC_LINK *)decbuf)->Moniker.SerializedData.cbData == sizeof monData &&
              !memcmp(((SPC_LINK *)decbuf)->Moniker.SerializedData.pbData, monData, sizeof monData), "428: LinkDec mon");
        sz = sizeof decbuf;
        CHECK(!pLnkDec(X509_ASN_ENCODING, NULL, badMonDer, sizeof badMonDer, 0, decbuf, &sz) &&
              GetLastError() == CRYPT_E_BAD_ENCODE, "428: LinkDec badMon");
    }

    /* 3. WVTAsn1SpcPeImageData Encode/Decode (Wine byte vectors) */
    if (pPeEnc && pPeDec) {
        static const BYTE emptySeq[] = { 0x30,0x00 };
        static BYTE flagB[] = { 1 };
        static const BYTE onlyFlags[] = { 0x30,0x04,0x03,0x02,0x00,0x01 };
        static const BYTE onlyEmptyFile[] = { 0x30,0x06,0xa0,0x04,0xa2,0x02,0x80,0x00 };
        static const BYTE flagsEmptyFile[] = { 0x30,0x0a,0x03,0x02,0x00,0x01,0xa0,0x04,0xa2,0x02,0x80,0x00 };
        static const WCHAR nihongo[] = { 'h','t','t','p',':','/','/',0x226f,0x575b,0 };
        static const BYTE flagsFile[] = {
            0x30,0x1c,0x03,0x02,0x00,0x01,0xa0,0x16,0xa2,0x14,0x80,0x12,0x00,0x68,0x00,
            0x74,0x00,0x74,0x00,0x70,0x00,0x3a,0x00,0x2f,0x00,0x2f,0x22,0x6f,0x57,0x5b
        };
        SPC_PE_IMAGE_DATA img;
        SPC_LINK lnk;
        BYTE buf[256], decbuf[256];
        DWORD sz;

        memset(&img, 0, sizeof img);
        memset(&lnk, 0, sizeof lnk);
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof emptySeq && !memcmp(buf, emptySeq, sz), "428: PeEnc empty");
        img.Flags.cUnusedBits = 1;
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof emptySeq && !memcmp(buf, emptySeq, sz), "428: PeEnc unused-only");
        img.pFile = &lnk;
        sz = sizeof buf;
        CHECK(!pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && GetLastError() == (DWORD)E_INVALIDARG, "428: PeEnc invalid link");
        img.pFile = NULL;
        img.Flags.cUnusedBits = 0; img.Flags.pbData = flagB; img.Flags.cbData = sizeof flagB;
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof onlyFlags && !memcmp(buf, onlyFlags, sz), "428: PeEnc onlyFlags");
        img.Flags.cbData = 0; lnk.dwLinkChoice = SPC_FILE_LINK_CHOICE; img.pFile = &lnk;
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof onlyEmptyFile && !memcmp(buf, onlyEmptyFile, sz), "428: PeEnc onlyEmptyFile");
        img.Flags.cbData = sizeof flagB;
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof flagsEmptyFile && !memcmp(buf, flagsEmptyFile, sz), "428: PeEnc flagsEmptyFile");
        lnk.pwszFile = (LPWSTR)nihongo;
        sz = sizeof buf;
        CHECK(pPeEnc(X509_ASN_ENCODING, NULL, &img, buf, &sz) && sz == sizeof flagsFile && !memcmp(buf, flagsFile, sz), "428: PeEnc flagsFile");

        sz = sizeof decbuf;
        CHECK(pPeDec(X509_ASN_ENCODING, NULL, flagsFile, sizeof flagsFile, 0, decbuf, &sz) &&
              ((SPC_PE_IMAGE_DATA *)decbuf)->Flags.cbData == 1 &&
              ((SPC_PE_IMAGE_DATA *)decbuf)->Flags.pbData[0] == 1 &&
              ((SPC_PE_IMAGE_DATA *)decbuf)->pFile != NULL &&
              ((SPC_PE_IMAGE_DATA *)decbuf)->pFile->dwLinkChoice == SPC_FILE_LINK_CHOICE &&
              !wcscmp(((SPC_PE_IMAGE_DATA *)decbuf)->pFile->pwszFile, nihongo), "428: PeDec flagsFile");
        sz = 4;
        CHECK(!pPeDec(X509_ASN_ENCODING, NULL, flagsFile, sizeof flagsFile, 0, decbuf, &sz) &&
              GetLastError() == ERROR_MORE_DATA && sz > sizeof(SPC_PE_IMAGE_DATA), "428: PeDec ERROR_MORE_DATA");
    }

    /* 4. WVTAsn1SpcIndirectDataContent Encode/Decode (Wine byte vectors) */
    if (pIdEnc && pIdDec) {
        static const BYTE emptyId[] = { 0x30,0x0c,0x30,0x02,0x06,0x00,0x30,0x06,0x30,0x02,0x06,0x00,0x04,0x00 };
        static const BYTE withDigAlg[] = {
            0x30,0x27,0x30,0x02,0x06,0x00,0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,
            0x1a,0x05,0x00,0x04,0x14,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,
            0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14
        };
        static const BYTE withAllBadParam[] = {
            0x30,0x35,0x30,0x0e,0x06,0x0a,0x2b,0x06,0x01,0x04,0x01,0x82,0x37,0x02,0x01,0x0f,
            0x30,0x00,0x30,0x23,0x30,0x0b,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x74,0x65,0x73,
            0x74,0x04,0x14,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,
            0x0e,0x0f,0x10,0x11,0x12,0x13,0x14
        };
        static BYTE fakeDig[] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20 };
        static BYTE badParam[] = { 't','e','s','t' };
        static BYTE emptySeq[] = { 0x30,0x00 };
        SPC_INDIRECT_DATA_CONTENT id;
        BYTE buf[256], decbuf[512];
        DWORD sz;

        memset(&id, 0, sizeof id);
        sz = sizeof buf;
        CHECK(pIdEnc(X509_ASN_ENCODING, NULL, &id, buf, &sz) && sz == sizeof emptyId && !memcmp(buf, emptyId, sz), "428: IdEnc empty");
        id.Digest.cbData = sizeof fakeDig; id.Digest.pbData = fakeDig;
        id.DigestAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
        sz = sizeof buf;
        CHECK(pIdEnc(X509_ASN_ENCODING, NULL, &id, buf, &sz) && sz == sizeof withDigAlg && !memcmp(buf, withDigAlg, sz), "428: IdEnc dig+alg");
        id.Data.pszObjId = (LPSTR)"1.3.6.1.4.1.311.2.1.15";
        id.Data.Value.cbData = sizeof emptySeq; id.Data.Value.pbData = emptySeq;
        id.DigestAlgorithm.Parameters.cbData = sizeof badParam; id.DigestAlgorithm.Parameters.pbData = badParam;
        sz = sizeof buf;
        CHECK(pIdEnc(X509_ASN_ENCODING, NULL, &id, buf, &sz) && sz == sizeof withAllBadParam && !memcmp(buf, withAllBadParam, sz), "428: IdEnc all");

        sz = sizeof decbuf;
        CHECK(pIdDec(X509_ASN_ENCODING, NULL, emptyId, sizeof emptyId, 0, decbuf, &sz) &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->Data.pszObjId &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->Data.pszObjId[0] == 0 &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->DigestAlgorithm.pszObjId &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->DigestAlgorithm.pszObjId[0] == 0, "428: IdDec empty");
        sz = sizeof decbuf;
        CHECK(pIdDec(X509_ASN_ENCODING, NULL, withDigAlg, sizeof withDigAlg, 0, decbuf, &sz) &&
              !strcmp(((SPC_INDIRECT_DATA_CONTENT *)decbuf)->DigestAlgorithm.pszObjId, szOID_OIWSEC_sha1) &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->DigestAlgorithm.Parameters.cbData == 2 &&
              ((SPC_INDIRECT_DATA_CONTENT *)decbuf)->Digest.cbData == sizeof fakeDig &&
              !memcmp(((SPC_INDIRECT_DATA_CONTENT *)decbuf)->Digest.pbData, fakeDig, sizeof fakeDig), "428: IdDec dig+alg");
        sz = sizeof decbuf;
        CHECK(!pIdDec(X509_ASN_ENCODING, NULL, withAllBadParam, sizeof withAllBadParam, 0, decbuf, &sz) &&
              GetLastError() == CRYPT_E_ASN1_EOD, "428: IdDec malformed param -> CRYPT_E_ASN1_EOD");
    }

    /* 5. WVTAsn1SpcSpOpusInfo Encode/Decode (Wine byte vectors) */
    if (pOpEnc && pOpDec) {
        static const WCHAR progName[] = L"A program";
        static WCHAR winehq[] = L"http://winehq.org/";
        static const BYTE emptySeq[] = { 0x30,0x00 };
        static const BYTE opusProg[] = { 0x30,0x16,0xa0,0x14,0x80,0x12,0,0x41,0,0x20,0,0x70,0,0x72,0,0x6f,0,0x67,0,0x72,0,0x61,0,0x6d };
        static const BYTE opusMore[] = { 0x30,0x16,0xa1,0x14,0x80,0x12,'h','t','t','p',':','/','/','w','i','n','e','h','q','.','o','r','g','/' };
        static const BYTE opusPub[]  = { 0x30,0x16,0xa2,0x14,0x80,0x12,'h','t','t','p',':','/','/','w','i','n','e','h','q','.','o','r','g','/' };
        SPC_SP_OPUS_INFO op;
        SPC_LINK lnk;
        BYTE buf[256], decbuf[512];
        DWORD sz;

        memset(&op, 0, sizeof op); memset(&lnk, 0, sizeof lnk);
        sz = sizeof buf;
        CHECK(pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz) && sz == sizeof emptySeq && !memcmp(buf, emptySeq, sz), "428: OpusEnc empty");
        op.pwszProgramName = progName;
        sz = sizeof buf;
        CHECK(pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz) && sz == sizeof opusProg && !memcmp(buf, opusProg, sz), "428: OpusEnc prog");
        op.pwszProgramName = NULL; op.pMoreInfo = &lnk;
        sz = sizeof buf;
        CHECK(!pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz) && GetLastError() == (DWORD)E_INVALIDARG, "428: OpusEnc invalid moreInfo");
        lnk.dwLinkChoice = SPC_URL_LINK_CHOICE; lnk.pwszUrl = winehq;
        sz = sizeof buf;
        CHECK(pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz) && sz == sizeof opusMore && !memcmp(buf, opusMore, sz), "428: OpusEnc more");
        op.pMoreInfo = NULL; op.pPublisherInfo = &lnk;
        sz = sizeof buf;
        CHECK(pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz) && sz == sizeof opusPub && !memcmp(buf, opusPub, sz), "428: OpusEnc pub");

        /* Full round-trip with all 3 fields */
        op.pwszProgramName = progName; op.pMoreInfo = &lnk; op.pPublisherInfo = &lnk;
        sz = sizeof buf;
        CHECK(pOpEnc(X509_ASN_ENCODING, NULL, &op, buf, &sz), "428: OpusEnc all3");
        DWORD dsz = sizeof decbuf;
        CHECK(pOpDec(X509_ASN_ENCODING, NULL, buf, sz, 0, decbuf, &dsz) &&
              !wcscmp(((SPC_SP_OPUS_INFO *)decbuf)->pwszProgramName, progName) &&
              ((SPC_SP_OPUS_INFO *)decbuf)->pMoreInfo && !wcscmp(((SPC_SP_OPUS_INFO *)decbuf)->pMoreInfo->pwszUrl, winehq) &&
              ((SPC_SP_OPUS_INFO *)decbuf)->pPublisherInfo && !wcscmp(((SPC_SP_OPUS_INFO *)decbuf)->pPublisherInfo->pwszUrl, winehq),
              "428: OpusDec all3 round-trip");
    }

    /* 6. WVTAsn1CatMemberInfo & WVTAsn1CatNameValue Encode/Decode (Wine byte vectors) */
    if (pCmEnc && pCmDec && pCvEnc && pCvDec) {
        static WCHAR foo[] = L"foo";
        static const BYTE emptyCm[] = { 0x30,0x05,0x1e,0x00,0x02,0x01,0x00 };
        static const BYTE fooCm[]   = { 0x30,0x0b,0x1e,0x06,0,0x66,0,0x6f,0,0x6f,0x02,0x01,0x00 };
        static const BYTE emptyCv[] = { 0x30,0x07,0x1e,0x00,0x02,0x01,0x00,0x04,0x00 };
        static const BYTE flagsCv[] = { 0x30,0x0a,0x1e,0x00,0x02,0x04,0xf0,0x0d,0xd0,0x0d,0x04,0x00 };
        static BYTE aVal[] = { 1,2,3,4 };
        static const BYTE valCv[]   = { 0x30,0x0b,0x1e,0x00,0x02,0x01,0x00,0x04,0x04,1,2,3,4 };
        static const BYTE oddBmp[]  = { 0x30,0x06,0x1e,0x01,0x41,0x02,0x01,0x00 };
        static const BYTE bigInt[]  = { 0x30,0x09,0x1e,0x00,0x02,0x05,0x01,0x02,0x03,0x04,0x05 };

        CAT_MEMBERINFO cm;
        CAT_NAMEVALUE cv;
        BYTE buf[128], decbuf[256];
        DWORD sz;

        memset(&cm, 0, sizeof cm);
        sz = sizeof buf;
        CHECK(pCmEnc(X509_ASN_ENCODING, NULL, &cm, buf, &sz) && sz == sizeof emptyCm && !memcmp(buf, emptyCm, sz), "428: CmEnc empty");
        cm.pwszSubjGuid = foo;
        sz = sizeof buf;
        CHECK(pCmEnc(X509_ASN_ENCODING, NULL, &cm, buf, &sz) && sz == sizeof fooCm && !memcmp(buf, fooCm, sz), "428: CmEnc foo");
        sz = sizeof decbuf;
        CHECK(pCmDec(X509_ASN_ENCODING, NULL, fooCm, sizeof fooCm, 0, decbuf, &sz) &&
              !wcscmp(((CAT_MEMBERINFO *)decbuf)->pwszSubjGuid, foo) && ((CAT_MEMBERINFO *)decbuf)->dwCertVersion == 0, "428: CmDec foo");
        sz = sizeof decbuf;
        CHECK(!pCmDec(X509_ASN_ENCODING, NULL, oddBmp, sizeof oddBmp, 0, decbuf, &sz) && GetLastError() == CRYPT_E_ASN1_CORRUPT, "428: CmDec odd BMP");
        CHECK(!pCmDec(X509_ASN_ENCODING, NULL, bigInt, sizeof bigInt, 0, decbuf, &sz) && GetLastError() == CRYPT_E_ASN1_LARGE, "428: CmDec large int");

        memset(&cv, 0, sizeof cv);
        sz = sizeof buf;
        CHECK(pCvEnc(X509_ASN_ENCODING, NULL, &cv, buf, &sz) && sz == sizeof emptyCv && !memcmp(buf, emptyCv, sz), "428: CvEnc empty");
        cv.fdwFlags = 0xf00dd00d;
        sz = sizeof buf;
        CHECK(pCvEnc(X509_ASN_ENCODING, NULL, &cv, buf, &sz) && sz == sizeof flagsCv && !memcmp(buf, flagsCv, sz), "428: CvEnc flags 0xf00dd00d");
        cv.fdwFlags = 0; cv.Value.cbData = sizeof aVal; cv.Value.pbData = aVal;
        sz = sizeof buf;
        CHECK(pCvEnc(X509_ASN_ENCODING, NULL, &cv, buf, &sz) && sz == sizeof valCv && !memcmp(buf, valCv, sz), "428: CvEnc value");
        sz = sizeof decbuf;
        CHECK(pCvDec(X509_ASN_ENCODING, NULL, flagsCv, sizeof flagsCv, 0, decbuf, &sz) &&
              ((CAT_NAMEVALUE *)decbuf)->fdwFlags == 0xf00dd00d, "428: CvDec flags 0xf00dd00d");
        sz = sizeof decbuf;
        CHECK(pCvDec(X509_ASN_ENCODING, NULL, valCv, sizeof valCv, CRYPT_DECODE_NOCOPY_FLAG, decbuf, &sz) &&
              ((CAT_NAMEVALUE *)decbuf)->Value.cbData == sizeof aVal &&
              ((CAT_NAMEVALUE *)decbuf)->Value.pbData == valCv + 9, "428: CvDec NOCOPY");
    }

    /* 7. WTHelperGetKnownUsages */
    {
        typedef BOOL (WINAPI *known_usages_t)(DWORD, PCCRYPT_OID_INFO **);
        known_usages_t pKU = (known_usages_t)GetProcAddress(wt, "WTHelperGetKnownUsages");
        CHECK(pKU != NULL, "428: WTHelperGetKnownUsages export");
        if (pKU) {
            PCCRYPT_OID_INFO *list = NULL;
            CHECK(!pKU(1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "428: KU NULL");
            CHECK(!pKU(0, &list) && GetLastError() == ERROR_INVALID_PARAMETER, "428: KU bad action");
            CHECK(pKU(1, &list) && list != NULL && list[0] != NULL, "428: KU action=1");
            if (list) {
                int cnt = 0;
                for (PCCRYPT_OID_INFO *p = list; *p; p++) {
                    CHECK((*p)->dwGroupId == CRYPT_ENHKEY_USAGE_OID_GROUP_ID, "428: KU group=%lu", (unsigned long)(*p)->dwGroupId);
                    cnt++;
                }
                CHECK(cnt >= 5, "428: KU count=%d", cnt);
                CHECK(pKU(2, &list) && list == NULL, "428: KU action=2 free");
                CHECK(pKU(2, &list), "428: KU action=2 on NULL");
            }
        }
    }

    /* 8. FindCertsByIssuer (wintrust AND softpub) */
    {
        typedef HRESULT (WINAPI *find_certs_t)(PCERT_CHAIN, DWORD *, DWORD *, BYTE *, DWORD, LPCWSTR, DWORD);
        find_certs_t pFwt = (find_certs_t)GetProcAddress(wt, "FindCertsByIssuer");
        find_certs_t pFsp = (find_certs_t)GetProcAddress(sp, "FindCertsByIssuer");
        CHECK(pFwt != NULL && pFsp != NULL, "428: FindCertsByIssuer in wintrust & softpub");
        if (pFwt && pFsp) {
            DWORD cb = 0, cc = 0;
            CHECK(pFwt(NULL, NULL, &cc, NULL, 0, NULL, 0) == E_INVALIDARG, "428: FindCerts NULL pcb");
            CHECK(pFwt(NULL, &cb, NULL, NULL, 0, NULL, 0) == E_INVALIDARG, "428: FindCerts NULL pc");
            CHECK(pFwt(NULL, &cb, &cc, NULL, 4, NULL, 0) == E_INVALIDARG, "428: FindCerts NULL pb with cb>0");
            BYTE bogus_iss[] = { 0x30, 0x03, 0x31, 0x01, 0xFF };
            CHECK(pFsp(NULL, &cb, &cc, bogus_iss, sizeof bogus_iss, NULL, 0) == CRYPT_E_NOT_FOUND && cc == 0 && cb == 0,
                  "428: FindCerts bogus issuer -> CRYPT_E_NOT_FOUND");

            HCERTSTORE my = CertOpenSystemStoreA(0, "MY");
            PCCERT_CONTEXT added = NULL;
            if (my && CertAddEncodedCertificateToStore(my, X509_ASN_ENCODING, fx_leaf_der, sizeof fx_leaf_der,
                                                       CERT_STORE_ADD_REPLACE_EXISTING, &added) && added) {
                cb = 0; cc = 0;
                HRESULT hr = pFwt(NULL, &cb, &cc, added->pCertInfo->Issuer.pbData, added->pCertInfo->Issuer.cbData, NULL, 0);
                CHECK(hr == S_OK && cc >= 1 && cb >= sizeof(CERT_CHAIN), "428: FindCerts size query hr=%#lx cc=%lu cb=%lu",
                      (unsigned long)hr, (unsigned long)cc, (unsigned long)cb);
                DWORD small_cb = 4;
                BYTE tiny[4];
                CHECK(pFsp((PCERT_CHAIN)tiny, &small_cb, &cc, added->pCertInfo->Issuer.pbData, added->pCertInfo->Issuer.cbData, NULL, 0)
                      == HRESULT_FROM_WIN32(ERROR_MORE_DATA), "428: FindCerts ERROR_MORE_DATA");
                BYTE *outb = (BYTE *)malloc(cb);
                if (outb) {
                    DWORD out_cb = cb, out_cc = 0;
                    hr = pFsp((PCERT_CHAIN)outb, &out_cb, &out_cc, added->pCertInfo->Issuer.pbData, added->pCertInfo->Issuer.cbData, NULL, 0);
                    PCERT_CHAIN ch = (PCERT_CHAIN)outb;
                    CHECK(hr == S_OK && out_cc >= 1 && ch->cCerts == 1 && ch->certs &&
                          ch->certs[0].cbData == sizeof fx_leaf_der &&
                          !memcmp(ch->certs[0].pbData, fx_leaf_der, sizeof fx_leaf_der), "428: FindCerts fill match");
                    free(outb);
                }
                CertDeleteCertificateFromStore(added);
            }
            if (my) CertCloseStore(my, 0);
        }
    }

    /* 9. CryptCATStoreFromHandle / HandleFromStore / SortedMemberInfo / VerifyMember / PauseService / IncludePEPageHashes */
    {
        typedef struct _CRYPTCATSTORE_428 {
            DWORD cbStruct, dwPublicVersion;
            LPWSTR pwszP7File;
            HCRYPTPROV hProv;
            DWORD dwEncodingType, fdwStoreFlags;
            HANDLE hReserved, hAttrs;
            HCRYPTMSG hCryptMsg;
            HANDLE hSorted;
        } CRYPTCATSTORE_428;
        typedef CRYPTCATSTORE_428 *(WINAPI *store_from_h_t)(HANDLE);
        typedef HANDLE (WINAPI *h_from_store_t)(CRYPTCATSTORE_428 *);
        typedef CRYPTCATMEMBER *(WINAPI *alloc_sorted_t)(HANDLE, LPWSTR);
        typedef void (WINAPI *free_sorted_t)(HANDLE, CRYPTCATMEMBER *);
        typedef BOOL (WINAPI *verify_member_t)(HANDLE, CRYPTCATMEMBER *, LPVOID);
        typedef BOOL (WINAPI *pause_svc_t)(DWORD, BOOL);
        typedef void (WINAPI *set_pe_page_t)(BOOL);

        store_from_h_t pStoreFromH = (store_from_h_t)GetProcAddress(wt, "CryptCATStoreFromHandle");
        h_from_store_t pHFromStore = (h_from_store_t)GetProcAddress(wt, "CryptCATHandleFromStore");
        alloc_sorted_t pAllocSorted = (alloc_sorted_t)GetProcAddress(wt, "CryptCATAllocSortedMemberInfo");
        free_sorted_t  pFreeSorted  = (free_sorted_t)GetProcAddress(wt, "CryptCATFreeSortedMemberInfo");
        verify_member_t pVerifyMem  = (verify_member_t)GetProcAddress(wt, "CryptCATVerifyMember");
        pause_svc_t    pPauseSvc    = (pause_svc_t)GetProcAddress(wt, "CryptCATAdminPauseServiceForBackup");
        set_pe_page_t  pSetPage     = (set_pe_page_t)GetProcAddress(wt, "WintrustSetDefaultIncludePEPageHashes");
        CHECK(pStoreFromH && pHFromStore && pAllocSorted && pFreeSorted && pVerifyMem && pPauseSvc && pSetPage,
              "428: catalog store/sorted/verify/pause/pagehash exports");

        if (pPauseSvc) {
            CHECK(pPauseSvc(0, FALSE) && pPauseSvc(0, TRUE), "428: PauseService pause+resume");
            CHECK(!pPauseSvc(1, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER, "428: PauseService bad flags");
        }
        if (pStoreFromH && pHFromStore && pAllocSorted && pFreeSorted && pVerifyMem && pSetPage) {
            CHECK(pStoreFromH(NULL) == NULL && pHFromStore(NULL) == NULL, "428: Store/Handle NULL");
            pSetPage(TRUE);
            WCHAR cat_p[MAX_PATH];
            swprintf(cat_p, MAX_PATH, L"%ls\\store428.cat", tmp_dir);
            HANDLE hc = CryptCATOpen(cat_p, CRYPTCAT_OPEN_CREATENEW, 0, CRYPTCAT_VERSION_2, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING);
            pSetPage(FALSE);
            CHECK(hc != INVALID_HANDLE_VALUE, "428: CryptCATOpen store428");
            if (hc != INVALID_HANDLE_VALUE) {
                CRYPTCATSTORE_428 *st = pStoreFromH(hc);
                CHECK(st != NULL && st->cbStruct == sizeof(CRYPTCATSTORE_428) &&
                      st->dwPublicVersion == CRYPTCAT_VERSION_2 &&
                      (st->fdwStoreFlags & CRYPTCAT_OPEN_INCLUDE_PAGE_HASHES) != 0 &&
                      pHFromStore(st) == hc, "428: StoreFromHandle/HandleFromStore + PageHashes flag");

                BYTE dig[32];
                for (int i = 0; i < 32; i++) dig[i] = (BYTE)(i + 1);
                SIP_INDIRECT_DATA sid;
                memset(&sid, 0, sizeof sid);
                sid.Data.pszObjId = (LPSTR)"1.3.6.1.4.1.311.2.1.18";
                sid.DigestAlgorithm.pszObjId = (LPSTR)"2.16.840.1.101.3.4.2.1";
                sid.Digest.cbData = sizeof dig; sid.Digest.pbData = dig;
                CRYPTCATMEMBER *m = CryptCATPutMemberInfo(hc, NULL, (LPWSTR)L"TAG428", NULL, 0x200, sizeof sid, (BYTE *)&sid);
                CHECK(m != NULL, "428: PutMemberInfo TAG428");
                if (m) {
                    CRYPTCATMEMBER *sm = pAllocSorted(hc, (LPWSTR)L"TAG428");
                    CHECK(sm != NULL && sm != m && sm->pwszReferenceTag && !wcscmp(sm->pwszReferenceTag, L"TAG428"),
                          "428: AllocSortedMemberInfo deep copy");
                    pFreeSorted(hc, sm);
                    pFreeSorted(hc, NULL);
                    CHECK(pAllocSorted(hc, (LPWSTR)L"NO_SUCH_TAG") == NULL && GetLastError() == ERROR_NOT_FOUND,
                          "428: AllocSortedMemberInfo missing -> ERROR_NOT_FOUND");
                    CHECK(pVerifyMem(hc, m, NULL), "428: VerifyMember structural OK");
                }
                CHECK(!pVerifyMem(hc, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "428: VerifyMember NULL");
                CryptCATClose(hc);
            }
            DeleteFileW(cat_p);
        }
    }

    /* 10. CDF member & member-attribute enumeration + VerifyMember on real files */
    {
        typedef CRYPTCATMEMBER *(WINAPI *cdf_enum_m_t)(CRYPTCATCDF *, CRYPTCATMEMBER *, PFN_CDF_PARSE_ERROR_CALLBACK);
        typedef LPWSTR (WINAPI *cdf_enum_mtag_t)(CRYPTCATCDF *, LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK, CRYPTCATMEMBER **);
        typedef LPWSTR (WINAPI *cdf_enum_mtagex_t)(CRYPTCATCDF *, LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK, CRYPTCATMEMBER **, BOOL, LPVOID);
        typedef CRYPTCATATTRIBUTE *(WINAPI *cdf_enum_a_t)(CRYPTCATCDF *, CRYPTCATMEMBER *, CRYPTCATATTRIBUTE *, PFN_CDF_PARSE_ERROR_CALLBACK);
        typedef CRYPTCATATTRIBUTE *(WINAPI *cdf_enum_atag_t)(CRYPTCATCDF *, LPWSTR, CRYPTCATMEMBER *, CRYPTCATATTRIBUTE *, PFN_CDF_PARSE_ERROR_CALLBACK);
        typedef BOOL (WINAPI *verify_member_t)(HANDLE, CRYPTCATMEMBER *, LPVOID);

        cdf_enum_m_t      pEnumM     = (cdf_enum_m_t)GetProcAddress(wt, "CryptCATCDFEnumMembers");
        cdf_enum_mtag_t   pEnumMTag  = (cdf_enum_mtag_t)GetProcAddress(wt, "CryptCATCDFEnumMembersByCDFTag");
        cdf_enum_mtagex_t pEnumMEx   = (cdf_enum_mtagex_t)GetProcAddress(wt, "CryptCATCDFEnumMembersByCDFTagEx");
        cdf_enum_a_t      pEnumA     = (cdf_enum_a_t)GetProcAddress(wt, "CryptCATCDFEnumAttributes");
        cdf_enum_atag_t   pEnumATag  = (cdf_enum_atag_t)GetProcAddress(wt, "CryptCATCDFEnumAttributesWithCDFTag");
        verify_member_t   pVerifyMem = (verify_member_t)GetProcAddress(wt, "CryptCATVerifyMember");
        CHECK(pEnumM && pEnumMTag && pEnumMEx && pEnumA && pEnumATag, "428: all 5 CDF enum exports");

        WCHAR f1[MAX_PATH], f2[MAX_PATH], cdf_p[MAX_PATH], cat_p[MAX_PATH];
        swprintf(f1, MAX_PATH, L"%ls\\m1_428.bin", tmp_dir);
        swprintf(f2, MAX_PATH, L"%ls\\m2_428.bin", tmp_dir);
        swprintf(cdf_p, MAX_PATH, L"%ls\\enum428.cdf", tmp_dir);
        swprintf(cat_p, MAX_PATH, L"%ls\\enum428.cat", tmp_dir);

        HANDLE h1 = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h1, "payload-one-428", 15, &wr, NULL); CloseHandle(h1); }
        HANDLE h2 = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(h2, "payload-two-428", 15, &wr, NULL); CloseHandle(h2); }

        const char *cdf_txt =
            "[CatalogHeader]\r\n"
            "Name=enum428.cat\r\n"
            "CatalogVersion=2\r\n"
            "HashAlgorithms=SHA256\r\n"
            "[CatalogFiles]\r\n"
            "<hash>TagOne=m1_428.bin\r\n"
            "<hash>TagOneATTR1=0x10010001:Comment:hello-428\r\n"
            "<hash>TagOneATTR2=MALFORMED_ATTR\r\n"
            "MissingTag=does_not_exist_428.bin\r\n"
            "TagTwo=m2_428.bin\r\n"
            "TagTwoATTR1=0x10020001:OidTag:1.2.3.4\r\n";
        HANDLE hc = CreateFileW(cdf_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hc != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hc, cdf_txt, (DWORD)strlen(cdf_txt), &wr, NULL); CloseHandle(hc); }

        g_cdf428_errs = 0;
        CRYPTCATCDF *cdf = CryptCATCDFOpen(cdf_p, test_cdf428_err_cb);
        CHECK(cdf != NULL && g_cdf428_errs == 0, "428: CryptCATCDFOpen enum428.cdf");
        if (cdf && pEnumM && pEnumMTag && pEnumMEx && pEnumA && pEnumATag) {
            CRYPTCATMEMBER *m1 = NULL, *m2 = NULL;
            LPWSTR t1 = pEnumMEx(cdf, NULL, test_cdf428_err_cb, &m1, TRUE, NULL);
            CHECK(t1 && !wcscmp(t1, L"<hash>TagOne") && m1 && m1->pwszReferenceTag && wcslen(m1->pwszReferenceTag) == 64,
                  "428: EnumMembersByCDFTagEx #1 <hash>TagOne (SHA256 hex tag)");

            g_cdf428_errs = 0;
            LPWSTR t2 = pEnumMEx(cdf, t1, test_cdf428_err_cb, &m2, TRUE, NULL);
            CHECK(t2 && !wcscmp(t2, L"TagTwo") && m2 && m2->pwszReferenceTag && !wcscmp(m2->pwszReferenceTag, L"TagTwo") &&
                  g_cdf428_errs == 1 && g_cdf428_areas[0] == CRYPTCAT_E_AREA_MEMBER &&
                  g_cdf428_codes[0] == CRYPTCAT_E_CDF_MEMBER_FILENOTFOUND,
                  "428: EnumMembersByCDFTagEx skipped missing file & returned TagTwo");
            CRYPTCATMEMBER *m_end = NULL;
            CHECK(pEnumMEx(cdf, t2, test_cdf428_err_cb, &m_end, TRUE, NULL) == NULL && m_end == NULL,
                  "428: EnumMembersByCDFTagEx end");

            /* Idempotent EnumMembers & EnumMembersByCDFTag */
            CRYPTCATMEMBER *m1_again = pEnumM(cdf, NULL, NULL);
            CHECK(m1_again == m1, "428: EnumMembers restart returns m1");
            CRYPTCATMEMBER *m_tag = NULL;
            LPWSTR t1_again = pEnumMTag(cdf, NULL, NULL, &m_tag);
            CHECK(t1_again == t1 && m_tag == m1, "428: EnumMembersByCDFTag restart returns t1/m1");

            /* Member attribute enumeration */
            g_cdf428_errs = 0;
            CRYPTCATATTRIBUTE *a1 = pEnumATag(cdf, t1, m1, NULL, test_cdf428_err_cb);
            CHECK(a1 && a1->pwszReferenceTag && !wcscmp(a1->pwszReferenceTag, L"Comment") &&
                  a1->pbValue && !wcscmp((const WCHAR *)a1->pbValue, L"hello-428"),
                  "428: EnumAttributesWithCDFTag #1 Comment");
            CHECK(pEnumATag(cdf, t1, m1, a1, test_cdf428_err_cb) == NULL &&
                  g_cdf428_errs == 1 && g_cdf428_areas[0] == CRYPTCAT_E_AREA_ATTRIBUTE &&
                  g_cdf428_codes[0] == CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES,
                  "428: EnumAttributesWithCDFTag malformed attr callback + end");

            CRYPTCATATTRIBUTE *a2 = pEnumA(cdf, m2, NULL, test_cdf428_err_cb);
            CHECK(a2 && a2->pwszReferenceTag && !wcscmp(a2->pwszReferenceTag, L"OidTag") &&
                  a2->pbValue && !strcmp((const char *)a2->pbValue, "1.2.3.4"),
                  "428: EnumAttributes m2 OidTag");
            CHECK(pEnumA(cdf, m2, a2, NULL) == NULL, "428: EnumAttributes m2 end");

            /* VerifyMember on real file + tampered file */
            if (pVerifyMem && m1) {
                CHECK(pVerifyMem(cdf->hCATStore, m1, NULL), "428: VerifyMember on CDF member matches file");
                HANDLE ht = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (ht != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(ht, "TAMPERED-428", 12, &wr, NULL); CloseHandle(ht); }
                CHECK(!pVerifyMem(cdf->hCATStore, m1, NULL) && GetLastError() == (DWORD)TRUST_E_BAD_DIGEST,
                      "428: VerifyMember detects tampered file");
            }

            /* NULL / invalid arg checks */
            CHECK(pEnumM(NULL, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "428: EnumMembers NULL");
            CHECK(pEnumA(cdf, NULL, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "428: EnumAttributes NULL member");
            CHECK(pEnumATag(cdf, NULL, m1, NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "428: EnumAttributesWithCDFTag NULL tag");

            CryptCATCDFClose(cdf);
        }
        DeleteFileW(f1); DeleteFileW(f2); DeleteFileW(cdf_p); DeleteFileW(cat_p);
    }

    /* 11. Default usage, Office policy, PersonalTrustDB, and *DllRegisterServer/*UnregisterServer */
    {
        typedef BOOL (WINAPI *get_def_t)(DWORD, const char *, CRYPT_PROVIDER_DEFUSAGE *);
        typedef BOOL (WINAPI *def_cb_t)(const char *, CRYPT_PROVIDER_DEFUSAGE *);
        typedef HRESULT (WINAPI *policy_t)(CRYPT_PROVIDER_DATA *);
        typedef BOOL (WINAPI *open_db_t)(HWND);
        typedef BOOL (WINAPI *open_db_ex_t)(HWND, DWORD, PVOID *);
        typedef BOOL (WINAPI *add_pages_t)(LPVOID, DWORD, LPVOID);
        typedef HRESULT (WINAPI *reg_srv_t)(void);

        get_def_t pGetDef = (get_def_t)GetProcAddress(wt, "WintrustGetDefaultForUsage");
        def_cb_t  pLoadWT = (def_cb_t)GetProcAddress(wt, "SoftpubLoadDefUsageCallData");
        def_cb_t  pFreeWT = (def_cb_t)GetProcAddress(wt, "SoftpubFreeDefUsageCallData");
        def_cb_t  pLoadSP = (def_cb_t)GetProcAddress(sp, "SoftpubLoadDefUsageCallData");
        def_cb_t  pFreeSP = (def_cb_t)GetProcAddress(sp, "SoftpubFreeDefUsageCallData");
        policy_t  pOffInitWT = (policy_t)GetProcAddress(wt, "OfficeInitializePolicy");
        policy_t  pOffClnWT  = (policy_t)GetProcAddress(wt, "OfficeCleanupPolicy");
        policy_t  pOffInitSP = (policy_t)GetProcAddress(sp, "OfficeInitializePolicy");
        policy_t  pOffClnSP  = (policy_t)GetProcAddress(sp, "OfficeCleanupPolicy");
        open_db_t    pOpenDB   = (open_db_t)GetProcAddress(wt, "OpenPersonalTrustDBDialog");
        open_db_ex_t pOpenDBEx = (open_db_ex_t)GetProcAddress(wt, "OpenPersonalTrustDBDialogEx");
        add_pages_t  pAddPgWT  = (add_pages_t)GetProcAddress(wt, "AddPersonalTrustDBPages");
        add_pages_t  pAddPgSP  = (add_pages_t)GetProcAddress(sp, "AddPersonalTrustDBPages");
        reg_srv_t pSpReg   = (reg_srv_t)GetProcAddress(wt, "SoftpubDllRegisterServer");
        reg_srv_t pSpUnreg = (reg_srv_t)GetProcAddress(wt, "SoftpubDllUnregisterServer");
        reg_srv_t pSpDllReg   = (reg_srv_t)GetProcAddress(sp, "DllRegisterServer");
        reg_srv_t pSpDllUnreg = (reg_srv_t)GetProcAddress(sp, "DllUnregisterServer");
        reg_srv_t pCatReg   = (reg_srv_t)GetProcAddress(wt, "mscat32DllRegisterServer");
        reg_srv_t pCatUnreg = (reg_srv_t)GetProcAddress(wt, "mscat32DllUnregisterServer");
        reg_srv_t pSipReg   = (reg_srv_t)GetProcAddress(wt, "mssip32DllRegisterServer");
        reg_srv_t pSipUnreg = (reg_srv_t)GetProcAddress(wt, "mssip32DllUnregisterServer");

        CHECK(pGetDef && pLoadWT && pFreeWT && pLoadSP && pFreeSP &&
              pOffInitWT && pOffClnWT && pOffInitSP && pOffClnSP &&
              pOpenDB && pOpenDBEx && pAddPgWT && pAddPgSP &&
              pSpReg && pSpUnreg && pSpDllReg && pSpDllUnreg &&
              pCatReg && pCatUnreg && pSipReg && pSipUnreg, "428: all policy/reg/ui exports in wintrust & softpub");

        if (pSpReg && pSpUnreg && pCatReg && pCatUnreg && pSipReg && pSipUnreg) {
            CHECK(pSpReg() == S_OK, "428: SoftpubDllRegisterServer");
            CHECK(pCatReg() == S_OK && pCatUnreg() == S_OK, "428: mscat32 register/unregister");
            CHECK(pSipReg() == S_OK && pSipUnreg() == S_OK, "428: mssip32 register/unregister");
        }
        if (pGetDef && pLoadWT && pFreeWT && pLoadSP && pFreeSP) {
            GUID custom_g = { 0x42842801, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
            CRYPT_PROVIDER_REGDEFUSAGE rdu;
            memset(&rdu, 0, sizeof rdu);
            rdu.cbStruct = sizeof rdu;
            rdu.pgActionID = &custom_g;
            rdu.pwszDllName = (WCHAR *)L"WINTRUST.DLL";
            rdu.pwszLoadCallbackDataFunctionName = (char *)"SoftpubLoadDefUsageCallData";
            rdu.pwszFreeCallbackDataFunctionName = (char *)"SoftpubFreeDefUsageCallData";
            CHECK(WintrustAddDefaultForUsage("1.3.6.1.4.1.99999.428", &rdu), "428: AddDefaultForUsage custom");

            CRYPT_PROVIDER_DEFUSAGE du;
            memset(&du, 0, sizeof du);
            du.cbStruct = sizeof du;
            CHECK(pGetDef(DWACTION_ALLOCANDFILL, "1.3.6.1.4.1.99999.428", &du) &&
                  memcmp(&du.gActionID, &custom_g, sizeof custom_g) == 0, "428: GetDefaultForUsage custom");
            CHECK(pGetDef(DWACTION_FREE, "1.3.6.1.4.1.99999.428", &du), "428: GetDefaultForUsage FREE");

            /* Built-in fallback usage */
            memset(&du, 0, sizeof du); du.cbStruct = sizeof du;
            CHECK(pGetDef(DWACTION_ALLOCANDFILL, "1.3.6.1.5.5.7.3.1", &du), "428: GetDefaultForUsage ServerAuth");
            CHECK(!pGetDef(DWACTION_ALLOCANDFILL, "1.3.6.1.4.1.99999.99999", &du) && GetLastError() == ERROR_FILE_NOT_FOUND,
                  "428: GetDefaultForUsage unknown OID -> ERROR_FILE_NOT_FOUND");
            CHECK(!pGetDef(99, "1.3.6.1.5.5.7.3.1", &du) && GetLastError() == ERROR_INVALID_PARAMETER, "428: GetDefault bad action");
            CHECK(!pLoadSP(NULL, &du) && GetLastError() == ERROR_INVALID_PARAMETER, "428: SoftpubLoadDefUsage NULL OID");
            CHECK(pLoadWT("1.3.6.1.5.5.7.3.3", &du) && pFreeSP("1.3.6.1.5.5.7.3.3", &du), "428: SoftpubLoad/FreeDefUsage");
        }
        if (pOffInitWT && pOffClnWT && pOffInitSP && pOffClnSP) {
            CRYPT_PROVIDER_DATA pd;
            memset(&pd, 0, sizeof pd); pd.cbStruct = sizeof pd;
            CHECK(pOffInitWT(&pd) == S_FALSE && pOffClnWT(&pd) == S_OK &&
                  pOffInitSP(&pd) == S_FALSE && pOffClnSP(&pd) == S_OK, "428: OfficeInitialize/Cleanup valid");
            WT_EXPECT_AV(pOffInitWT(NULL), "428: OfficeInitialize(NULL) -> AV");
            WT_EXPECT_AV(pOffClnSP(NULL), "428: OfficeCleanup(NULL) -> AV");
            GUID office_g = { 0x5555c2cd, 0x17fb, 0x11d1, { 0x85, 0xc4, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
            CRYPT_PROVIDER_FUNCTIONS pf;
            memset(&pf, 0, sizeof pf); pf.cbStruct = sizeof pf;
            CHECK(WintrustLoadFunctionPointers(&office_g, &pf) && pf.pfnInitialize && pf.pfnCleanupPolicy,
                  "428: LoadFunctionPointers OFFICESIGN_ACTION_VERIFY");
        }
        if (pOpenDB && pOpenDBEx && pAddPgWT && pAddPgSP) {
            CHECK(pOpenDBEx(NULL, 0x00000001 /* WT_TRUSTDBDIALOG_NO_UI_FLAG */, NULL), "428: OpenPersonalTrustDBDialogEx NO_UI -> TRUE");
            CHECK(!pOpenDBEx(NULL, 0x80000000, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "428: OpenPersonalTrustDBDialogEx bad flags");
            void *nonnull = (void *)0x1234;
            CHECK(!pOpenDBEx(NULL, 0x00000001, &nonnull) && GetLastError() == ERROR_INVALID_PARAMETER, "428: OpenPersonalTrustDBDialogEx non-NULL reserved");
            CHECK(!pOpenDB((HWND)(ULONG_PTR)0xDEAD) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
                  "428: OpenPersonalTrustDBDialog invalid HWND -> ERROR_INVALID_WINDOW_HANDLE");
            CHECK(!pOpenDB(NULL) && GetLastError() == ERROR_CANCELLED, "428: OpenPersonalTrustDBDialog NULL -> ERROR_CANCELLED");
            CHECK(!pAddPgWT(NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "428: AddPersonalTrustDBPages NULL -> ERROR_INVALID_PARAMETER");
            DWORD dummy = 1;
            CHECK(!pAddPgSP(&dummy, 0, NULL) && GetLastError() == ERROR_NOT_SUPPORTED, "428: AddPersonalTrustDBPages headless -> ERROR_NOT_SUPPORTED");
        }
        if (pSpUnreg && pSpDllReg) {
            CHECK(pSpUnreg() == S_OK && pSpDllReg() == S_OK, "428: SoftpubUnregister + softpub!DllRegisterServer");
        }
    }

    /* Review regressions for WVTAsn1 strict DER, IA5 offset, overlap decode, and duplicate <hash> CDF tags */
    {
        /* Indefinite-length BER rejected with CRYPT_E_ASN1_CORRUPT (0x80093103) */
        const BYTE indefFc[] = { 0x30, 0x80, 0x01, 0x01, 0xFF, 0x01, 0x01, 0x00, 0x00, 0x00 };
        DWORD dsz = 0;
        if (pFcDec) {
            CHECK(!pFcDec(X509_ASN_ENCODING, NULL, indefFc, sizeof indefFc, 0, NULL, &dsz) &&
                  GetLastError() == 0x80093103u, "428: FcDec rejects BER indefinite length");
        }
        /* Empty EXPLICIT wrapper rejected with CRYPT_E_ASN1_EOD (0x80093102) */
        const BYTE emptyFileLink[] = { 0xA2, 0x00 };
        if (pLnkDec) {
            CHECK(!pLnkDec(X509_ASN_ENCODING, NULL, emptyFileLink, sizeof emptyFileLink, 0, NULL, &dsz) &&
                  GetLastError() == 0x80093102u, "428: LinkDec rejects empty A2 00 wrapper");
        }
        const BYTE emptyOpusProg[] = { 0x30, 0x02, 0xA0, 0x00 };
        if (pOpDec) {
            CHECK(!pOpDec(X509_ASN_ENCODING, NULL, emptyOpusProg, sizeof emptyOpusProg, 0, NULL, &dsz) &&
                  GetLastError() == 0x80093102u, "428: OpusDec rejects empty A0 00 wrapper");
        }
        /* Windows WVTAsn1SpcLinkEncode sets *pcbEncoded == 0 on IA5 error (unlike crypt32 string encoders) */
        if (pLnkEnc) {
            static const WCHAR badAt7[] = { 'h','t','t','p',':','/','/', 0x00E9, 0 };
            SPC_LINK lnk7;
            memset(&lnk7, 0, sizeof lnk7);
            lnk7.dwLinkChoice = SPC_URL_LINK_CHOICE;
            lnk7.pwszUrl = (LPWSTR)badAt7;
            BYTE eb[64];
            DWORD esz = sizeof eb;
            CHECK(!pLnkEnc(X509_ASN_ENCODING, NULL, &lnk7, eb, &esz) &&
                  GetLastError() == CRYPT_E_INVALID_IA5_STRING && esz == 0,
                  "428: LinkEnc bad IA5 sets *pcbEncoded==0 (got %lu)", (unsigned long)esz);
        }
        /* Non-minimal OID subidentifier (0x80) rejected with CRYPT_E_ASN1_CORRUPT */
        if (pIdDec) {
            const BYTE badOidInd[] = {
                0x30, 0x13,
                  0x30, 0x05, 0x06, 0x03, 0x2A, 0x80, 0x01,
                  0x30, 0x0A, 0x30, 0x04, 0x06, 0x02, 0x2A, 0x01, 0x04, 0x02, 0xAA, 0xBB
            };
            CHECK(!pIdDec(X509_ASN_ENCODING, NULL, badOidInd, sizeof badOidInd, 0, NULL, &dsz) &&
                  GetLastError() == 0x80093103u, "428: IndDec rejects non-minimal OID subid");
        }
        /* Overlapping pbEncoded/pvStructInfo decodes cleanly when NOCOPY is not set */
        if (pCvEnc && pCvDec) {
            BYTE payload[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            CAT_NAMEVALUE nvIn;
            nvIn.pwszTag = (LPWSTR)L"OVL";
            nvIn.fdwFlags = 0x10010001u;
            nvIn.Value.cbData = sizeof payload;
            nvIn.Value.pbData = payload;
            BYTE overlapBuf[512];
            DWORD encSz = sizeof overlapBuf;
            if (pCvEnc(X509_ASN_ENCODING, NULL, &nvIn, overlapBuf, &encSz)) {
                DWORD decSz = sizeof overlapBuf;
                CHECK(pCvDec(X509_ASN_ENCODING, NULL, overlapBuf, encSz, 0, overlapBuf, &decSz),
                      "428: NvDec handles overlapping pbEncoded/pvStructInfo");
                const CAT_NAMEVALUE *nvOut = (const CAT_NAMEVALUE *)overlapBuf;
                CHECK(nvOut->pwszTag && wcscmp(nvOut->pwszTag, L"OVL") == 0 &&
                      nvOut->Value.cbData == 4 && nvOut->Value.pbData &&
                      memcmp(nvOut->Value.pbData, payload, 4) == 0,
                      "428: NvDec overlapping decode preserved tag and value");
            }
        }
        /* Duplicate <hash>=fileN CDF entries advance cleanly to EOF without looping */
        typedef CRYPTCATCDF *(WINAPI *cdf_open_t)(LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK);
        typedef BOOL (WINAPI *cdf_close_t)(CRYPTCATCDF *);
        typedef LPWSTR (WINAPI *cdf_enum_tag_ex_t)(CRYPTCATCDF *, LPWSTR, PFN_CDF_PARSE_ERROR_CALLBACK, CRYPTCATMEMBER **, BOOL, LPVOID);
        cdf_open_t pCdfOpen = (cdf_open_t)GetProcAddress(wt, "CryptCATCDFOpen");
        cdf_close_t pCdfClose = (cdf_close_t)GetProcAddress(wt, "CryptCATCDFClose");
        cdf_enum_tag_ex_t pCdfTagEx = (cdf_enum_tag_ex_t)GetProcAddress(wt, "CryptCATCDFEnumMembersByCDFTagEx");
        if (pCdfOpen && pCdfClose && pCdfTagEx) {
            WCHAR f1[MAX_PATH], f2[MAX_PATH], cdfPath[MAX_PATH], catPath[MAX_PATH];
            swprintf(f1, MAX_PATH, L"%ls\\dup_h1.bin", tmp_dir);
            swprintf(f2, MAX_PATH, L"%ls\\dup_h2.bin", tmp_dir);
            swprintf(cdfPath, MAX_PATH, L"%ls\\dup_hash.cdf", tmp_dir);
            swprintf(catPath, MAX_PATH, L"%ls\\dup_hash.cat", tmp_dir);
            HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "ONE-428", 7, &nw, NULL); CloseHandle(hf); }
            hf = CreateFileW(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, "TWO-428", 7, &nw, NULL); CloseHandle(hf); }
            char cdfTxt[1024];
            snprintf(cdfTxt, sizeof cdfTxt,
                     "[CatalogHeader]\r\nName=dup_hash.cat\r\nResultDir=%ls\r\nPublicVersion=0x1\r\n"
                     "[CatalogFiles]\r\n<hash>=dup_h1.bin\r\n<hash>=dup_h2.bin\r\n", tmp_dir);
            hf = CreateFileW(cdfPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD nw = 0; WriteFile(hf, cdfTxt, (DWORD)strlen(cdfTxt), &nw, NULL); CloseHandle(hf); }
            CRYPTCATCDF *cdf = pCdfOpen(cdfPath, NULL);
            CHECK(cdf != NULL, "428: dup <hash> CDF open");
            if (cdf) {
                LPWSTR tag = NULL;
                CRYPTCATMEMBER *mem = NULL;
                int count = 0;
                while (count < 5 && (tag = pCdfTagEx(cdf, tag, NULL, &mem, FALSE, NULL)) != NULL) {
                    count++;
                }
                CHECK(count == 1, "428: dup <hash> CDF deduplicates identical tags (got %d)", count);
                pCdfClose(cdf);
            }
            DeleteFileW(f1); DeleteFileW(f2); DeleteFileW(cdfPath); DeleteFileW(catPath);
        }
    }

    FreeLibrary(sp);
    FreeLibrary(wt);
}

int main(void)
{
    WCHAR tmp_base[MAX_PATH], tmp_dir[MAX_PATH], self_exe[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(tmp_dir, MAX_PATH, L"%lstt_wt_cn_%lu", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameW");

    test_catalogs(tmp_dir, self_exe);
    test_sip(tmp_dir, self_exe);
    test_wintrust_policy_and_softpub();
    test_cryptnet(tmp_dir);
    test_cryptdlg_and_stubs();
    test_cryptsp_capi();
    test_cdf(tmp_dir);
    test_cryptxml();
    test_csp_dll("rsaenh.dll", PROV_RSA_AES);
    test_csp_dll("rsabase.dll", PROV_RSA_FULL);
    test_csp_review_regressions();
    test_cryptsp_sysfn_428();
    test_gamingtcui();
    test_fwpuclnt_428();
    test_wintrust_428(tmp_dir);

    /* Topic 454 M4 / M6 / L1 / L4 regressions */
    {
        /* M6: CryptCATAdminCalcHashFromFileHandle(pbHash == NULL) validates handle */
        HMODULE wt = LoadLibraryA("wintrust.dll");
        if (wt) {
            BOOL (WINAPI *pCalc1)(HANDLE, DWORD *, BYTE *, DWORD) = (void *)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle");
            if (pCalc1) {
                DWORD hsz = 0;
                SetLastError(0);
                CHECK(!pCalc1((HANDLE)(ULONG_PTR)0x1234, &hsz, NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE,
                      "454-M6: CalcHash NULL size-query rejects bogus handle err=%lu", (unsigned long)GetLastError());
                WCHAR tf[MAX_PATH]; swprintf(tf, MAX_PATH, L"%ls\\closed454.bin", tmp_dir);
                HANDLE hf = CreateFileW(tf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "454-M6: create temp file");
                if (hf != INVALID_HANDLE_VALUE) {
                    hsz = 0;
                    CHECK(pCalc1(hf, &hsz, NULL, 0) && hsz == 20, "454-M6: CalcHash NULL size-query valid handle len=%lu", (unsigned long)hsz);
                    CloseHandle(hf);
                    SetLastError(0);
                    CHECK(!pCalc1(hf, &hsz, NULL, 0) && GetLastError() == ERROR_INVALID_HANDLE,
                          "454-M6: CalcHash NULL size-query rejects closed handle err=%lu", (unsigned long)GetLastError());
                    DeleteFileW(tf);
                }
            }
            FreeLibrary(wt);
        }
        /* M4: CryptEncodeObjectEx(CRYPT_ENCODE_ALLOC_FLAG) with pcbEncoded == NULL does not crash */
        {
            CRYPT_INTEGER_BLOB ib = { 1, (BYTE *)"\x05" };
            BYTE *enc_out = NULL;
            CHECK(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &ib, CRYPT_ENCODE_ALLOC_FLAG, NULL, &enc_out, NULL) && enc_out != NULL,
                  "454-M4: CryptEncodeObjectEx ALLOC_FLAG with NULL pcbEncoded");
            if (enc_out) LocalFree(enc_out);
        }
        /* L1: CryptHashCertificate with NULL input & non-zero len fails safely */
        {
            BYTE hb[32]; DWORD hl = sizeof hb;
            CHECK(!CryptHashCertificate(0, CALG_SHA1, 0, NULL, 16, hb, &hl),
                  "454-L1: CryptHashCertificate(NULL, 16) fails without crash");
        }
    }

    RemoveDirectoryW(tmp_dir);
    printf(fails ? "WINTRUST_CRYPTNET FAILED (%d/%d)\n" : "WINTRUST_CRYPTNET OK (%d checks)\n", fails ? fails : checks, checks);
    return fails != 0;
}
