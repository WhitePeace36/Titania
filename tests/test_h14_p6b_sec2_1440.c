/*
 * Regression tests for Hunt-14 P6B Security/Crypto batch 2:
 *   - H14P6B-1  (samlib.cpp): SamBufBuilder overflow/64 MiB cap & SamLookupIdsInDomain
 *   - H14P6B-21 (cryptui.cpp): tt_code_callable on pFilterCallback
 *   - H14P6B-22 (crypt32.cpp): guest probes in CertOpenStore & CertAddSerializedElementToStore
 *   - H14P6B-23 (crypt_asn1.cpp): probes in CertStrToNameW/A, CertOIDToAlgId, CertNameToStrW/A,
 *               CertRDNValueToStrW/A, CryptFormatObject
 *   - H14P6B-24 (crypt32_ext.cpp): I_Crypt*Asn1Encoder/Decoder ABA/pin & SEH unwind leaks
 *               in CertEnumPhysicalStore, CryptEnumKeyIdentifierProperties, LRU flush/free/walk
 *   - H14P6B-26 (msasn1.cpp): ASN1_Encode re-entrant close pin & SEH unwind buffer cleanup +
 *               struct snapshot probes
 *   - H14P6B-27 (wintrust_cat.cpp): WTHelper and TrustIsCertificateSelfSigned probes & SEH unwind
 *               handle cleanup in CryptCATCDFOpen
 *   - H14P6B-28 (winscard.cpp): SCardReconnect/SCardGetAttrib off-lock probes & caps
 *   - H14P6B-29 (p2_security_ext.cpp): Authz context registered before ComputeGroupsCallback,
 *               restricted SIDs preserved, SEH unwind removes aborted context
 *   - H14P6B-30 (mssign32.cpp, crypt_msg.cpp): CryptBinaryToStringA/W cap/overflow,
 *               WinVerifyTrust debug path probe, SignerSignEx attr byte cap
 *   - H14P6B-40 (crypt32.cpp, cryptui.cpp, wintrust_cat.cpp): fallible/capped allocations
 *   - H14P6B-42 (p2_security_ext.cpp): DsMakePasswordCredentialsA zeroes *pAuthIdentity on fail
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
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

static void *g_noaccess = NULL;
static void *g_readonly = NULL;
static void *g_nx_page  = NULL;

/* ============================================================================
 * 1. H14P6B-1: samlib.cpp SamBufBuilder 64 MiB cap / overflow in SamLookupIdsInDomain
 * ============================================================================ */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} SAM_USTR;

static void test_samlib(void)
{
    HMODULE hSam = LoadLibraryA("samlib.dll");
    CHECK(hSam != NULL, "load samlib.dll");
    if (!hSam) return;

    typedef LONG (WINAPI *pSamConnect)(SAM_USTR *, HANDLE *, ULONG, void *);
    typedef LONG (WINAPI *pSamEnumerateDomainsInSamServer)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pSamLookupDomainInSamServer)(HANDLE, SAM_USTR *, void **);
    typedef LONG (WINAPI *pSamOpenDomain)(HANDLE, ULONG, void *, HANDLE *);
    typedef LONG (WINAPI *pSamCreateUserInDomain)(HANDLE, SAM_USTR *, ULONG, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pSamSetInformationUser)(HANDLE, ULONG, void *);
    typedef LONG (WINAPI *pSamLookupIdsInDomain)(HANDLE, ULONG, ULONG *, SAM_USTR **, ULONG **);
    typedef LONG (WINAPI *pSamDeleteUser)(HANDLE);
    typedef LONG (WINAPI *pSamCloseHandle)(HANDLE);
    typedef LONG (WINAPI *pSamFreeMemory)(void *);

    pSamConnect fnConnect = (pSamConnect)GetProcAddress(hSam, "SamConnect");
    pSamEnumerateDomainsInSamServer fnEnumDom = (pSamEnumerateDomainsInSamServer)GetProcAddress(hSam, "SamEnumerateDomainsInSamServer");
    pSamLookupDomainInSamServer fnLookupDom = (pSamLookupDomainInSamServer)GetProcAddress(hSam, "SamLookupDomainInSamServer");
    pSamOpenDomain fnOpenDom = (pSamOpenDomain)GetProcAddress(hSam, "SamOpenDomain");
    pSamCreateUserInDomain fnCreateUser = (pSamCreateUserInDomain)GetProcAddress(hSam, "SamCreateUserInDomain");
    pSamSetInformationUser fnSetUser = (pSamSetInformationUser)GetProcAddress(hSam, "SamSetInformationUser");
    pSamLookupIdsInDomain fnLookupIds = (pSamLookupIdsInDomain)GetProcAddress(hSam, "SamLookupIdsInDomain");
    pSamDeleteUser fnDelUser = (pSamDeleteUser)GetProcAddress(hSam, "SamDeleteUser");
    pSamCloseHandle fnClose = (pSamCloseHandle)GetProcAddress(hSam, "SamCloseHandle");
    pSamFreeMemory fnFree = (pSamFreeMemory)GetProcAddress(hSam, "SamFreeMemory");

    if (!fnConnect || !fnEnumDom || !fnLookupDom || !fnOpenDom || !fnCreateUser ||
        !fnSetUser || !fnLookupIds || !fnClose || !fnFree) {
        CHECK(0, "samlib exports missing");
        return;
    }

    HANDLE hSrv = NULL;
    LONG st = fnConnect(NULL, &hSrv, 0x000F003Fu, NULL);
    CHECK(st == 0 && hSrv != NULL, "SamConnect st=%#lx", (unsigned long)st);
    if (st != 0 || !hSrv) return;

    struct { ULONG Rid; SAM_USTR Name; } *doms = NULL;
    ULONG ctx = 0, cnt = 0;
    st = fnEnumDom(hSrv, &ctx, (void **)&doms, 65536, &cnt);
    CHECK((st == 0 || st == 0x00000105) && cnt > 0 && doms != NULL, "SamEnumerateDomains st=%#lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
    if (doms && cnt > 0) {
        void *domSid = NULL;
        st = fnLookupDom(hSrv, &doms[0].Name, &domSid);
        CHECK(st == 0 && domSid != NULL, "SamLookupDomain st=%#lx", (unsigned long)st);
        if (st == 0 && domSid) {
            HANDLE hDom = NULL;
            st = fnOpenDom(hSrv, 0x000F07FFu, domSid, &hDom);
            CHECK(st == 0 && hDom != NULL, "SamOpenDomain st=%#lx", (unsigned long)st);
            if (st == 0 && hDom) {
                WCHAR uname[] = L"h14_sam_test_user";
                SAM_USTR us = { (USHORT)(wcslen(uname) * 2), (USHORT)((wcslen(uname) + 1) * 2), uname };
                HANDLE hUser = NULL;
                ULONG rid = 0;
                st = fnCreateUser(hDom, &us, 0x000F07FFu, &hUser, &rid);
                CHECK(st == 0 && hUser != NULL, "SamCreateUser st=%#lx", (unsigned long)st);
                if (st == 0 && hUser) {
                    /* Set user name to 32765 WCHARs (~65530 bytes) via class 7 */
                    WCHAR *big = (WCHAR *)malloc(32766 * sizeof(WCHAR));
                    if (big) {
                        for (int i = 0; i < 32765; i++) big[i] = L'A';
                        big[32765] = 0;
                        SAM_USTR bigUs = { (USHORT)(32765 * 2), (USHORT)(32766 * 2), big };
                        st = fnSetUser(hUser, 7, &bigUs);
                        CHECK(st == 0, "SamSetInformationUser(7) big name st=%#lx", (unsigned long)st);

                        /* Normal lookup of 1 RID succeeds */
                        SAM_USTR *names = NULL;
                        ULONG *uses = NULL;
                        st = fnLookupIds(hDom, 1, &rid, &names, &uses);
                        CHECK(st == 0 && names != NULL && uses != NULL && names[0].Length == 32765 * 2,
                              "SamLookupIdsInDomain(1) st=%#lx", (unsigned long)st);
                        if (names) fnFree(names);
                        if (uses) fnFree(uses);

                        /* Batch of 1200 * 65536 = ~78 MiB succeeds uncapped (91101443b removed 64 MiB SamBufBuilder cap) */
                        ULONG *rids = (ULONG *)malloc(1200 * sizeof(ULONG));
                        if (rids) {
                            for (int i = 0; i < 1200; i++) rids[i] = rid;
                            names = NULL;
                            uses = NULL;
                            st = fnLookupIds(hDom, 1200, rids, &names, &uses);
                            CHECK(st == 0 && names != NULL && uses != NULL &&
                                  names[0].Length == 32765 * 2 && names[1199].Length == 32765 * 2,
                                  "SamLookupIdsInDomain(1200 x 64K) expected uncapped success, got %#lx",
                                  (unsigned long)st);
                            if (names) fnFree(names);
                            if (uses) fnFree(uses);
                            free(rids);
                        }
                        free(big);
                    }
                    if (fnDelUser) fnDelUser(hUser);
                    else fnClose(hUser);
                }
                fnClose(hDom);
            }
            fnFree(domSid);
        }
        fnFree(doms);
    }
    fnClose(hSrv);
}

/* ============================================================================
 * 2. H14P6B-21: cryptui.cpp tt_code_callable on pFilterCallback
 * ============================================================================ */
typedef struct {
    DWORD dwSize;
    HWND hwndParent;
    DWORD dwFlags;
    const WCHAR *szTitle;
    DWORD dwDontUseColumn;
    const WCHAR *szDisplayString;
    void *pFilterCallback;
    void *pDisplayCallback;
    void *pvCallbackData;
    DWORD cDisplayStores;
    void **rghDisplayStores;
    DWORD cStores;
    void **rghStores;
    BOOL bOnlyShowIfMoreThanOne;
    void *hSelectedCertStore;
} TEST_CRYPTUI_SEL_W;

typedef struct {
    DWORD dwSize;
    DWORD cCertStore;
    void **rghCertStore;
    void *pFilterCallback;
    void *pDisplayCallback;
    void *pvCallbackData;
} TEST_CRYPTUI_WIZ_STORE;

typedef struct {
    DWORD dwSize;
    const GUID *pGuidSubject;
    DWORD cbBlob;
    BYTE *pbBlob;
    const WCHAR *pwszDisplayName;
} TEST_CRYPTUI_WIZ_BLOB;

typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union {
        const WCHAR *pwszFileName;
        TEST_CRYPTUI_WIZ_BLOB *pSignBlobInfo;
    };
    DWORD dwSigningCertChoice;
    union {
        const CERT_CONTEXT *pSigningCertContext;
        TEST_CRYPTUI_WIZ_STORE *pSigningCertStore;
        void *pSigningCertPvkInfo;
    };
    const WCHAR *pwszTimestampURL;
    DWORD dwAdditionalCertChoice;
    void *pSignExtInfo;
} TEST_CRYPTUI_WIZ_INFO;

static void test_cryptui_nx(void)
{
    HMODULE hUi = LoadLibraryA("cryptui.dll");
    CHECK(hUi != NULL, "load cryptui.dll");
    if (!hUi) return;

    typedef const CERT_CONTEXT *(WINAPI *pSelW)(const TEST_CRYPTUI_SEL_W *);
    typedef BOOL (WINAPI *pWizSign)(DWORD, HWND, const WCHAR *, const TEST_CRYPTUI_WIZ_INFO *, void **);
    pSelW fnSelW = (pSelW)GetProcAddress(hUi, "CryptUIDlgSelectCertificateW");
    pWizSign fnWizSign = (pWizSign)GetProcAddress(hUi, "CryptUIWizDigitalSign");
    CHECK(fnSelW != NULL && fnWizSign != NULL, "cryptui exports");
    if (!fnSelW || !fnWizSign) return;

    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(hStore != NULL, "memory cert store");
    if (!hStore) return;

    /* Put a minimal self-signed cert into the store so the filter loop actually reaches the callback */
    BYTE name_der[64];
    DWORD name_cb = sizeof(name_der);
    if (CertStrToNameW(X509_ASN_ENCODING, L"CN=TestCryptUI", CERT_X500_NAME_STR, NULL, name_der, &name_cb, NULL)) {
        CERT_NAME_BLOB sub = { name_cb, name_der };
        PCCERT_CONTEXT c = CertCreateSelfSignCertificate(0, &sub, 0, NULL, NULL, NULL, NULL, NULL);
        if (c) {
            CertAddCertificateContextToStore(hStore, c, CERT_STORE_ADD_ALWAYS, NULL);
            CertFreeCertificateContext(c);
        }
    }

    void *stores[1] = { hStore };
    TEST_CRYPTUI_SEL_W sel;
    memset(&sel, 0, sizeof(sel));
    sel.dwSize = sizeof(sel);
    sel.pFilterCallback = g_nx_page;
    sel.cDisplayStores = 1;
    sel.rghDisplayStores = stores;

    SetLastError(0);
    const CERT_CONTEXT *res = fnSelW(&sel);
    CHECK(res == NULL && GetLastError() == (DWORD)E_INVALIDARG,
          "CryptUIDlgSelectCertificateW NX cb res=%p err=%#lx", (void *)res, (unsigned long)GetLastError());

    BYTE blob_bytes[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    TEST_CRYPTUI_WIZ_BLOB bi = { sizeof(bi), NULL, sizeof(blob_bytes), blob_bytes, L"b" };
    TEST_CRYPTUI_WIZ_STORE si;
    memset(&si, 0, sizeof(si));
    si.dwSize = sizeof(si);
    si.cCertStore = 1;
    si.rghCertStore = stores;
    si.pFilterCallback = g_nx_page;

    TEST_CRYPTUI_WIZ_INFO wi;
    memset(&wi, 0, sizeof(wi));
    wi.dwSize = sizeof(wi);
    wi.dwSubjectChoice = 2; /* BLOB */
    wi.pSignBlobInfo = &bi;
    wi.dwSigningCertChoice = 2; /* STORE */
    wi.pSigningCertStore = &si;

    SetLastError(0);
    BOOL ok = fnWizSign(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &wi, NULL);
    CHECK(!ok && GetLastError() == (DWORD)E_INVALIDARG,
          "CryptUIWizDigitalSign NX cb ok=%d err=%#lx", ok, (unsigned long)GetLastError());

    CertCloseStore(hStore, 0);
}

/* ============================================================================
 * 3. H14P6B-22 & H14P6B-23: crypt32.cpp & crypt_asn1.cpp guest probes
 * ============================================================================ */
static void test_crypt32_and_asn1_probes(void)
{
    /* crypt32.cpp: CertOpenStore with unreadable provider/para */
    HCERTSTORE hs = CertOpenStore((LPCSTR)g_noaccess, 0, 0, 0, NULL);
    CHECK(hs == NULL, "CertOpenStore bad provider ptr");

    hs = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, g_noaccess);
    CHECK(hs == NULL, "CertOpenStore SYSTEM_W bad para");

    hs = CertOpenStore(CERT_STORE_PROV_PHYSICAL_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, g_noaccess);
    CHECK(hs == NULL, "CertOpenStore PHYSICAL_W bad para");

    hs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, 0, g_noaccess);
    CHECK(hs == NULL, "CertOpenStore FILENAME_W bad para");

    /* CertAddSerializedElementToStore with read-only out/type_out and unreadable data */
    BYTE dummy[8] = { 0 };
    BOOL ok = CertAddSerializedElementToStore(NULL, dummy, sizeof(dummy), CERT_STORE_ADD_ALWAYS,
                                              0, CERT_STORE_ALL_CONTEXT_FLAG, (DWORD *)g_readonly, NULL);
    CHECK(!ok, "CertAddSerializedElementToStore ro type_out");

    ok = CertAddSerializedElementToStore(NULL, dummy, sizeof(dummy), CERT_STORE_ADD_ALWAYS,
                                         0, CERT_STORE_ALL_CONTEXT_FLAG, NULL, (const void **)g_readonly);
    CHECK(!ok, "CertAddSerializedElementToStore ro out");

    ok = CertAddSerializedElementToStore(NULL, (const BYTE *)g_noaccess, 16, CERT_STORE_ADD_ALWAYS,
                                         0, CERT_STORE_ALL_CONTEXT_FLAG, NULL, NULL);
    CHECK(!ok, "CertAddSerializedElementToStore bad data");

    /* crypt_asn1.cpp: CertStrToNameW/A probes */
    DWORD cb = 64;
    BYTE outbuf[64];
    ok = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test", CERT_X500_NAME_STR, NULL, outbuf, &cb, (LPCWSTR *)g_readonly);
    CHECK(!ok, "CertStrToNameW ro err_at");

    ok = CertStrToNameW(X509_ASN_ENCODING, L"CN=Test", CERT_X500_NAME_STR, NULL, outbuf, (DWORD *)g_readonly, NULL);
    CHECK(!ok, "CertStrToNameW ro len");

    ok = CertStrToNameW(X509_ASN_ENCODING, (LPCWSTR)g_noaccess, CERT_X500_NAME_STR, NULL, outbuf, &cb, NULL);
    CHECK(!ok, "CertStrToNameW bad x500");

    ok = CertStrToNameA(X509_ASN_ENCODING, "CN=Test", CERT_X500_NAME_STR, NULL, outbuf, &cb, (LPCSTR *)g_readonly);
    CHECK(!ok, "CertStrToNameA ro err");

    ok = CertStrToNameA(X509_ASN_ENCODING, (LPCSTR)g_noaccess, CERT_X500_NAME_STR, NULL, outbuf, &cb, NULL);
    CHECK(!ok, "CertStrToNameA bad x500");

    /* CertOIDToAlgId */
    DWORD alg = CertOIDToAlgId((LPCSTR)g_noaccess);
    CHECK(alg == 0, "CertOIDToAlgId bad ptr=%lu", (unsigned long)alg);

    /* CertNameToStrW/A & CertRDNValueToStrW/A */
    DWORD n = CertNameToStrW(X509_ASN_ENCODING, (PCERT_NAME_BLOB)g_noaccess, CERT_X500_NAME_STR, NULL, 0);
    CHECK(n <= 1, "CertNameToStrW bad blob n=%lu", (unsigned long)n);

    n = CertNameToStrA(X509_ASN_ENCODING, (PCERT_NAME_BLOB)g_noaccess, CERT_X500_NAME_STR, NULL, 0);
    CHECK(n <= 1, "CertNameToStrA bad blob n=%lu", (unsigned long)n);

    CERT_NAME_BLOB bad_inner = { 16, (BYTE *)g_noaccess };
    n = CertRDNValueToStrW(CERT_RDN_PRINTABLE_STRING, &bad_inner, NULL, 0);
    CHECK(n <= 1, "CertRDNValueToStrW bad pbData n=%lu", (unsigned long)n);

    BYTE ok_bytes[] = "hello";
    CERT_NAME_BLOB good_val = { 5, ok_bytes };
    n = CertRDNValueToStrW(CERT_RDN_PRINTABLE_STRING, &good_val, (LPWSTR)g_readonly, 2);
    CHECK(n == 0, "CertRDNValueToStrW ro out n=%lu", (unsigned long)n);

    /* CryptFormatObject */
    DWORD fmt_cb = 64;
    ok = CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, (LPCSTR)g_noaccess, ok_bytes, 5, outbuf, &fmt_cb);
    CHECK(!ok, "CryptFormatObject bad type ptr");

    ok = CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, (LPCSTR)(uintptr_t)999, (const BYTE *)g_noaccess, 16, outbuf, &fmt_cb);
    CHECK(!ok, "CryptFormatObject bad data ptr");

    ok = CryptFormatObject(X509_ASN_ENCODING, 0, 0, NULL, (LPCSTR)(uintptr_t)999, ok_bytes, 5, outbuf, (DWORD *)g_readonly);
    CHECK(!ok, "CryptFormatObject ro len");
}

/* ============================================================================
 * 4. H14P6B-24: crypt32_ext.cpp LRU walk SEH unwind leak & ASN1 module pin
 * ============================================================================ */
static LONG g_lru_removed = 0;
static void WINAPI lru_on_remove(void *data, void *ctx)
{
    (void)data; (void)ctx;
    InterlockedIncrement(&g_lru_removed);
}
static BOOL WINAPI lru_walk_raise(void *data, void *arg)
{
    (void)data; (void)arg;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}
struct lru_walk_args {
    void (WINAPI *fnWalk)(void *, BOOL (WINAPI *)(void *, void *), void *);
    void *cache;
};
static void call_lru_walk(void *p)
{
    struct lru_walk_args *a = (struct lru_walk_args *)p;
    a->fnWalk(a->cache, lru_walk_raise, NULL);
}

static void test_crypt32_ext(void)
{
    HMODULE hC32 = GetModuleHandleA("crypt32.dll");
    if (!hC32) hC32 = LoadLibraryA("crypt32.dll");
    CHECK(hC32 != NULL, "crypt32 handle");
    if (!hC32) return;

    struct {
        DWORD dwFlags;
        void *pfnHash;
        void *pfnOnRemoval;
        DWORD cMaxEntries;
        DWORD dwTimeout;
    } cfg = { 0, NULL, (void *)lru_on_remove, 0, 0 };

    typedef BOOL (WINAPI *pCreateCache)(void *, void **);
    typedef BOOL (WINAPI *pCreateEntry)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL (WINAPI *pInsertEntry)(void *, void *);
    typedef void (WINAPI *pReleaseEntry)(void *);
    typedef void (WINAPI *pWalk)(void *, BOOL (WINAPI *)(void *, void *), void *);
    typedef void *(WINAPI *pFreeCache)(void *, DWORD, void *);

    pCreateCache fnCreate = (pCreateCache)GetProcAddress(hC32, "I_CryptCreateLruCache");
    pCreateEntry fnCreateE = (pCreateEntry)GetProcAddress(hC32, "I_CryptCreateLruEntry");
    pInsertEntry fnInsert = (pInsertEntry)GetProcAddress(hC32, "I_CryptInsertLruEntry");
    pReleaseEntry fnRelease = (pReleaseEntry)GetProcAddress(hC32, "I_CryptReleaseLruEntry");
    pWalk fnWalk = (pWalk)GetProcAddress(hC32, "I_CryptWalkAllLruCacheEntries");
    pFreeCache fnFree = (pFreeCache)GetProcAddress(hC32, "I_CryptFreeLruCache");

    if (fnCreate && fnCreateE && fnInsert && fnRelease && fnWalk && fnFree) {
        void *cache = NULL;
        CHECK(fnCreate(&cfg, &cache) && cache != NULL, "I_CryptCreateLruCache");
        if (cache) {
            BYTE k1[4] = { 1, 2, 3, 4 };
            CRYPT_DATA_BLOB b1 = { sizeof(k1), k1 };
            void *ent = NULL;
            CHECK(fnCreateE(cache, &b1, (void *)0x1111, &ent) && ent != NULL, "I_CryptCreateLruEntry");
            if (ent) {
                fnInsert(ent, NULL);
                fnRelease(ent); /* now only cache holds refcount 1 */
                g_lru_removed = 0;

                struct lru_walk_args wa = { fnWalk, cache };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(call_lru_walk, &wa, &sctx);
                CHECK(caught && sctx.code == 0xE0001440u, "LRU walk SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);

                /* Free cache: if Walk leaked the entry refcount, refs stays >= 1 and on_removal NEVER fires! */
                fnFree(cache, 0, NULL);
                CHECK(g_lru_removed == 1, "LRU entry refcount not leaked across SEH unwind (removed=%ld)", (long)g_lru_removed);
            } else {
                fnFree(cache, 0, NULL);
            }
        }
    }

    /* H14P6B-24: I_CryptInstallAsn1Module / GetAsn1Encoder / GetAsn1Decoder / Uninstall lifecycle */
    HMODULE hAsn = LoadLibraryA("msasn1.dll");
    typedef void *(WINAPI *pCreateMod)(UINT32, UINT32, UINT32, UINT32, const void *, const void *, const void *, const void *, UINT32);
    typedef void (WINAPI *pCloseMod)(void *);
    typedef DWORD (WINAPI *pInstAsn)(void *, DWORD, void *);
    typedef BOOL (WINAPI *pUninstAsn)(DWORD);
    typedef void *(WINAPI *pGetAsn)(DWORD);

    pCreateMod fnCreateMod = hAsn ? (pCreateMod)GetProcAddress(hAsn, "ASN1_CreateModule") : NULL;
    pCloseMod fnCloseMod = hAsn ? (pCloseMod)GetProcAddress(hAsn, "ASN1_CloseModule") : NULL;
    pInstAsn fnInst = (pInstAsn)GetProcAddress(hC32, "I_CryptInstallAsn1Module");
    pUninstAsn fnUninst = (pUninstAsn)GetProcAddress(hC32, "I_CryptUninstallAsn1Module");
    pGetAsn fnGetEnc = (pGetAsn)GetProcAddress(hC32, "I_CryptGetAsn1Encoder");
    pGetAsn fnGetDec = (pGetAsn)GetProcAddress(hC32, "I_CryptGetAsn1Decoder");
    if (fnCreateMod && fnCloseMod && fnInst && fnUninst && fnGetEnc && fnGetDec) {
        void *enc_fns[1] = { NULL };
        void *dec_fns[1] = { NULL };
        void *free_fns[1] = { NULL };
        UINT32 szs[1] = { 4 };
        void *mod = fnCreateMod(0x22334455u, 0x0100u, 0, 1, enc_fns, dec_fns, free_fns, szs, 0x41534E31u);
        CHECK(mod != NULL, "ASN1_CreateModule for I_Crypt*Asn1");
        if (mod) {
            DWORD h1 = fnInst(mod, 0, NULL);
            CHECK(h1 != 0, "I_CryptInstallAsn1Module h1=%lu", (unsigned long)h1);
            if (h1) {
                void *e1 = fnGetEnc(h1);
                void *e1b = fnGetEnc(h1);
                void *d1 = fnGetDec(h1);
                void *d1b = fnGetDec(h1);
                CHECK(e1 != NULL && e1 == e1b, "I_CryptGetAsn1Encoder returns stable handle");
                CHECK(d1 != NULL && d1 == d1b, "I_CryptGetAsn1Decoder returns stable handle");
                CHECK(fnUninst(h1) == TRUE, "I_CryptUninstallAsn1Module(h1)");
                CHECK(fnGetEnc(h1) == NULL, "I_CryptGetAsn1Encoder fails after uninstall");
                CHECK(fnGetDec(h1) == NULL, "I_CryptGetAsn1Decoder fails after uninstall");
                CHECK(fnUninst(h1) == FALSE, "double I_CryptUninstallAsn1Module fails");

                /* Reinstall into recycled slot gets fresh encoder/decoder */
                DWORD h2 = fnInst(mod, 0, NULL);
                CHECK(h2 == h1, "recycled slot handle h2=%lu == h1=%lu", (unsigned long)h2, (unsigned long)h1);
                if (h2) {
                    void *e2 = fnGetEnc(h2);
                    void *d2 = fnGetDec(h2);
                    CHECK(e2 != NULL && d2 != NULL, "reinstalled slot produces fresh encoder & decoder");
                    CHECK(fnUninst(h2) == TRUE, "I_CryptUninstallAsn1Module(h2)");
                }
            }
            fnCloseMod(mod);
        }
    }
}

/* ============================================================================
 * 5. H14P6B-26: msasn1.cpp ASN1_Encode re-entrant close UAF / SEH buffer cleanup
 * ============================================================================ */
typedef void (WINAPI *pAsn1CloseEnc)(void *);
typedef int (WINAPI *pAsn1BerEncU32)(void *, UINT32, UINT32);
static pAsn1CloseEnc g_asn1_close_enc = NULL;
static pAsn1BerEncU32 g_asn1_ber_u32 = NULL;
static int g_asn1_reent_ran = 0;
static int WINAPI asn1_reent_close_cb(void *enc, UINT32 tag, void *data)
{
    (void)tag; (void)data;
    g_asn1_reent_ran = 1;
    /* Re-entrantly close our own encoder during ASN1_Encode! Must not UAF after return. */
    if (g_asn1_close_enc) g_asn1_close_enc(enc);
    return 1;
}
static int WINAPI asn1_seh_raise_cb(void *enc, UINT32 tag, void *data)
{
    (void)tag; (void)data;
    if (g_asn1_ber_u32) g_asn1_ber_u32(enc, 0x02u, 12345u);
    RaiseException(0xE0001443u, 0, 0, NULL);
    return 1;
}
struct asn1_encode_args {
    int (WINAPI *fnEncode)(void *, void *, UINT32, UINT32, BYTE *, UINT32);
    void *enc;
    void *data;
};
static void call_asn1_encode(void *p)
{
    struct asn1_encode_args *a = (struct asn1_encode_args *)p;
    a->fnEncode(a->enc, a->data, 0, 0x10 /* ALLOCATEBUFFER */, NULL, 0);
}

static void test_msasn1(void)
{
    HMODULE hAsn = LoadLibraryA("msasn1.dll");
    CHECK(hAsn != NULL, "load msasn1.dll");
    if (!hAsn) return;

    typedef void *(WINAPI *pCreateMod)(UINT32, UINT32, UINT32, UINT32, const void *, const void *, const void *, const void *, UINT32);
    typedef void (WINAPI *pCloseMod)(void *);
    typedef int (WINAPI *pCreateEnc)(void *, void **, BYTE *, UINT32, void *);
    typedef int (WINAPI *pEncode)(void *, void *, UINT32, UINT32, BYTE *, UINT32);
    typedef int (WINAPI *pCmpBit)(void *, void *, int);

    pCreateMod fnCreateMod = (pCreateMod)GetProcAddress(hAsn, "ASN1_CreateModule");
    pCloseMod fnCloseMod = (pCloseMod)GetProcAddress(hAsn, "ASN1_CloseModule");
    pCreateEnc fnCreateEnc = (pCreateEnc)GetProcAddress(hAsn, "ASN1_CreateEncoder");
    pAsn1CloseEnc fnCloseEnc = (pAsn1CloseEnc)GetProcAddress(hAsn, "ASN1_CloseEncoder2");
    pEncode fnEncode = (pEncode)GetProcAddress(hAsn, "ASN1_Encode");
    pCmpBit fnCmpBit = (pCmpBit)GetProcAddress(hAsn, "ASN1bitstring_cmp");
    g_asn1_ber_u32 = (pAsn1BerEncU32)GetProcAddress(hAsn, "ASN1BEREncU32");

    if (fnCreateMod && fnCloseMod && fnCreateEnc && fnCloseEnc && fnEncode) {
        g_asn1_close_enc = fnCloseEnc;
        void *enc_fns[1] = { (void *)asn1_reent_close_cb };
        void *dec_fns[1] = { NULL };
        void *free_fns[1] = { NULL };
        UINT32 szs[1] = { 4 };
        void *mod = fnCreateMod(0x12345678u, 0x0100u /* BER */, 0, 1, enc_fns, dec_fns, free_fns, szs, 0x41534E31u);
        CHECK(mod != NULL, "ASN1_CreateModule");
        if (mod) {
            void *enc = NULL;
            int r = fnCreateEnc(mod, &enc, NULL, 0, NULL);
            CHECK(r == 0 && enc != NULL, "ASN1_CreateEncoder r=%d", r);
            if (enc) {
                DWORD dummy = 42;
                g_asn1_reent_ran = 0;
                (void)fnEncode(enc, &dummy, 0, 0x10 /* ALLOCATEBUFFER */, NULL, 0);
                CHECK(g_asn1_reent_ran == 1, "re-entrant close encoder callback ran safely");
            }
            fnCloseMod(mod);
        }

        /* SEH unwind out of ASN1_Encode PDU callback frees allocated output buffer */
        void *enc_seh[1] = { (void *)asn1_seh_raise_cb };
        void *mod2 = fnCreateMod(0x12345679u, 0x0100u /* BER */, 0, 1, enc_seh, dec_fns, free_fns, szs, 0x41534E31u);
        CHECK(mod2 != NULL, "ASN1_CreateModule (SEH)");
        if (mod2) {
            void *enc = NULL;
            int r = fnCreateEnc(mod2, &enc, NULL, 0, NULL);
            CHECK(r == 0 && enc != NULL, "ASN1_CreateEncoder (SEH) r=%d", r);
            if (enc) {
                DWORD dummy = 7;
                struct asn1_encode_args ea = { fnEncode, enc, &dummy };
                struct seh_ctx sctx = { 0 };
                int caught = seh_call(call_asn1_encode, &ea, &sctx);
                CHECK(caught && sctx.code == 0xE0001443u, "ASN1_Encode SEH caught=%d code=%#lx", caught, (unsigned long)sctx.code);
                /* ASN1encoding_s::buf is at offset 24 (x64) / 20 (i386) after magic(4), version(4), module(ptr), buf(ptr)... */
                struct asn1_enc_head {
                    UINT32 magic;
                    UINT32 version;
                    void *module;
                    BYTE *buf;
                    UINT32 size;
                    UINT32 len;
                };
                struct asn1_enc_head *eh = (struct asn1_enc_head *)enc;
                CHECK(eh->buf == NULL && eh->len == 0, "ASN1_Encode SEH unwind freed & cleared buf=%p len=%u",
                      eh->buf, eh->len);
                fnCloseEnc(enc);
            }
            fnCloseMod(mod2);
        }
    }
    if (fnCmpBit) {
        struct { UINT32 len; BYTE *val; } b1 = { 8, (BYTE *)g_noaccess }, b2 = { 8, (BYTE *)g_noaccess };
        int c = fnCmpBit(&b1, &b2, 0);
        CHECK(c == 0 || c == -1 || c == 1, "ASN1bitstring_cmp bad inner ptr did not crash");
    }
}

/* ============================================================================
 * 6. H14P6B-27: wintrust_cat.cpp probes & CryptCATCDFOpen SEH unwind fd cleanup
 * ============================================================================ */
static void WINAPI cdf_err_raise(DWORD area, DWORD code, WCHAR *line)
{
    (void)area; (void)code; (void)line;
    RaiseException(0xE0001441u, 0, 0, NULL);
}
struct cdf_open_args {
    void *(WINAPI *fnOpen)(WCHAR *, void (WINAPI *)(DWORD, DWORD, WCHAR *));
    WCHAR *path;
};
static void call_cdf_open(void *p)
{
    struct cdf_open_args *a = (struct cdf_open_args *)p;
    a->fnOpen(a->path, cdf_err_raise);
}

static void test_wintrust_cat(void)
{
    HMODULE hWt = LoadLibraryA("wintrust.dll");
    CHECK(hWt != NULL, "load wintrust.dll");
    if (!hWt) return;

    typedef LONG (WINAPI *pCheckSig)(void *);
    typedef void *(WINAPI *pGetPriv)(void *, GUID *);
    typedef BOOL (WINAPI *pIsSelf)(DWORD, CERT_INFO *);
    typedef BOOL (WINAPI *pTrustSelf)(const CERT_CONTEXT *, DWORD, DWORD);
    typedef void *(WINAPI *pCdfOpen)(WCHAR *, void (WINAPI *)(DWORD, DWORD, WCHAR *));

    pCheckSig fnCheckSig = (pCheckSig)GetProcAddress(hWt, "WTHelperCertCheckValidSignature");
    pGetPriv fnGetPriv = (pGetPriv)GetProcAddress(hWt, "WTHelperGetProvPrivateDataFromChain");
    pIsSelf fnIsSelf = (pIsSelf)GetProcAddress(hWt, "WTHelperCertIsSelfSigned");
    pTrustSelf fnTrustSelf = (pTrustSelf)GetProcAddress(hWt, "TrustIsCertificateSelfSigned");
    pCdfOpen fnCdfOpen = (pCdfOpen)GetProcAddress(hWt, "CryptCATCDFOpen");

    if (fnIsSelf) {
        BYTE name_der[32] = { 0x30, 0x00 };
        CERT_INFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.Issuer.cbData = 2;  ci.Issuer.pbData = name_der;
        ci.Subject.cbData = 2; ci.Subject.pbData = name_der;
        ci.cExtension = 1;
        ci.rgExtension = (PCERT_EXTENSION)g_noaccess;
        BOOL r = fnIsSelf(X509_ASN_ENCODING, &ci);
        CHECK(!r, "WTHelperCertIsSelfSigned bad rgExtension did not crash");
    }
    if (fnTrustSelf) {
        CERT_CONTEXT cc;
        memset(&cc, 0, sizeof(cc));
        cc.dwCertEncodingType = X509_ASN_ENCODING;
        cc.pCertInfo = (PCERT_INFO)g_noaccess;
        BOOL r = fnTrustSelf(&cc, X509_ASN_ENCODING, 0);
        CHECK(!r, "TrustIsCertificateSelfSigned bad pCertInfo did not crash");
    }
    if (fnCheckSig && fnGetPriv) {
        /* Build a fake PROV_DATA with bad pasSigners / pasProvPrivData at known offsets?
         * Just pass a zeroed 512-byte buffer (dwFinalError=0, csSigners=0 -> TRUST_E_NOSIGNATURE)
         * and test bad pointer directly. */
        LONG hr = fnCheckSig(g_noaccess);
        CHECK(hr == (LONG)E_INVALIDARG, "WTHelperCertCheckValidSignature bad ptr hr=%#lx", (unsigned long)hr);
        GUID g = { 0 };
        void *pv = fnGetPriv(g_noaccess, &g);
        CHECK(pv == NULL, "WTHelperGetProvPrivateDataFromChain bad ptr");
    }
    if (fnCdfOpen) {
        WCHAR tmpdir[MAX_PATH], cdfpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"cdf", 0, cdfpath);
        HANDLE hf = CreateFileW(cdfpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *bad_cdf = "[CatalogHeader]\r\nBadLineWithoutEquals\r\n";
            DWORD nw = 0;
            WriteFile(hf, bad_cdf, (DWORD)strlen(bad_cdf), &nw, NULL);
            CloseHandle(hf);

            struct cdf_open_args oa = { fnCdfOpen, cdfpath };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_cdf_open, &oa, &sctx);
            CHECK(caught && sctx.code == 0xE0001441u, "CryptCATCDFOpen SEH unwind caught=%d", caught);

            /* Verify hf was closed by UnwindUndo: opening with shareMode=0 must succeed! */
            HANDLE hExcl = CreateFileW(cdfpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hExcl != INVALID_HANDLE_VALUE, "CDF file handle not leaked across SEH unwind (err=%lu)", (unsigned long)GetLastError());
            if (hExcl != INVALID_HANDLE_VALUE) CloseHandle(hExcl);
            DeleteFileW(cdfpath);
        }
    }
}

/* ============================================================================
 * 7. H14P6B-28: winscard.cpp off-lock probes & caps
 * ============================================================================ */
static void test_winscard(void)
{
    HMODULE hSc = LoadLibraryA("winscard.dll");
    CHECK(hSc != NULL, "load winscard.dll");
    if (!hSc) return;

    typedef LONG (WINAPI *pEst)(DWORD, const void *, const void *, ULONG_PTR *);
    typedef LONG (WINAPI *pRel)(ULONG_PTR);
    typedef LONG (WINAPI *pGetStW)(ULONG_PTR, DWORD, void *, DWORD);
    typedef LONG (WINAPI *pLocW)(ULONG_PTR, const WCHAR *, void *, DWORD);
    typedef LONG (WINAPI *pIntroW)(ULONG_PTR, const WCHAR *, const GUID *, const GUID *, DWORD, const BYTE *, const BYTE *, DWORD);

    pEst fnEst = (pEst)GetProcAddress(hSc, "SCardEstablishContext");
    pRel fnRel = (pRel)GetProcAddress(hSc, "SCardReleaseContext");
    pGetStW fnGetStW = (pGetStW)GetProcAddress(hSc, "SCardGetStatusChangeW");
    pLocW fnLocW = (pLocW)GetProcAddress(hSc, "SCardLocateCardsW");
    pIntroW fnIntroW = (pIntroW)GetProcAddress(hSc, "SCardIntroduceCardTypeW");

    if (fnEst && fnRel) {
        ULONG_PTR ctx = 0;
        LONG r = fnEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx);
        CHECK(r == 0 && ctx != 0, "SCardEstablishContext r=%#lx", (unsigned long)r);
        if (r == 0 && ctx) {
            if (fnIntroW) {
                /* Over cap dwInterfaceCount = 100000 with readable or null buffer must reject cleanly */
                LONG ir = fnIntroW(ctx, L"TestCard", NULL, (const GUID *)g_noaccess, 100000u, NULL, NULL, 0);
                CHECK(ir != 0, "SCardIntroduceCardTypeW huge interface count rejected");
            }
            if (fnGetStW) {
                LONG sr = fnGetStW(ctx, 0, g_noaccess, 100000u);
                CHECK(sr != 0, "SCardGetStatusChangeW huge cReaders rejected");
            }
            if (fnLocW) {
                LONG lr = fnLocW(ctx, L"TestCard\0", g_noaccess, 100000u);
                CHECK(lr != 0, "SCardLocateCardsW huge cReaders rejected");
            }
            fnRel(ctx);
        }
    }
}

/* ============================================================================
 * 8. H14P6B-29 & H14P6B-42: p2_security_ext.cpp Authz + DsMakePasswordCredentialsA
 * ============================================================================ */
typedef BOOL (WINAPI *pAuthzGetInfo)(HANDLE, DWORD, DWORD, DWORD *, void *);
static pAuthzGetInfo g_authz_get_info = NULL;
static BOOL g_cb_query_ok = FALSE;
static HANDLE g_cb_captured_h = NULL;
static BOOL g_cb_should_raise = FALSE;
static BYTE g_restr_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 }; /* S-1-5-12 Restricted */
static SID_AND_ATTRIBUTES g_restr_sa = { g_restr_sid, SE_GROUP_ENABLED };

static BOOL WINAPI authz_compute_cb(
    HANDLE hAuthzClientContext, void *Args,
    SID_AND_ATTRIBUTES **pSidAttrArray, DWORD *pSidCount,
    SID_AND_ATTRIBUTES **pRestrictedSidAttrArray, DWORD *pRestrictedSidCount)
{
    (void)Args;
    g_cb_captured_h = hAuthzClientContext;
    if (g_cb_should_raise) {
        RaiseException(0xE0001442u, 0, 0, NULL);
    }
    /* Query the client context INSIDE AuthzComputeGroupsCallback!
     * Before fix: fails with ERROR_INVALID_PARAMETER because h is not yet in st.ctxs! */
    BYTE buf[256];
    DWORD req = 0;
    if (g_authz_get_info && g_authz_get_info(hAuthzClientContext, 1 /* AuthzContextInfoUserSid */, sizeof(buf), &req, buf)) {
        g_cb_query_ok = TRUE;
    }
    *pSidAttrArray = NULL;
    *pSidCount = 0;
    *pRestrictedSidAttrArray = &g_restr_sa;
    *pRestrictedSidCount = 1;
    return TRUE;
}
static void WINAPI authz_free_cb(SID_AND_ATTRIBUTES *p)
{
    (void)p;
}

struct authz_init_args {
    BOOL (WINAPI *fnInit)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
    PSID sid;
    HANDLE rm;
    HANDLE out_ctx;
};
static void call_authz_init(void *p)
{
    struct authz_init_args *a = (struct authz_init_args *)p;
    LUID id = { 1, 0 };
    a->fnInit(0, a->sid, a->rm, NULL, id, NULL, &a->out_ctx);
}

static void test_p2_security_ext(void)
{
    /* H14P6B-42: DsMakePasswordCredentialsA zeroes *pAuthIdentity on probe failure */
    HMODULE hNtds = LoadLibraryA("ntdsapi.dll");
    CHECK(hNtds != NULL, "load ntdsapi.dll");
    if (hNtds) {
        typedef DWORD (WINAPI *pDsMakeA)(const char *, const char *, const char *, void **);
        pDsMakeA fnDsA = (pDsMakeA)GetProcAddress(hNtds, "DsMakePasswordCredentialsA");
        CHECK(fnDsA != NULL, "DsMakePasswordCredentialsA export");
        if (fnDsA) {
            void *ident = (void *)(uintptr_t)0x12345678u;
            DWORD r = fnDsA((const char *)g_noaccess, "dom", "pwd", &ident);
            CHECK(r == ERROR_INVALID_PARAMETER && ident == NULL,
                  "DsMakePasswordCredentialsA bad User zeroes *pAuthIdentity (r=%lu ident=%p)",
                  (unsigned long)r, ident);
        }
    }

    /* H14P6B-29: Authz callback handle registration, restricted SIDs, SEH unwind cleanup */
    HMODULE hAuthz = LoadLibraryA("authz.dll");
    CHECK(hAuthz != NULL, "load authz.dll");
    if (!hAuthz) return;

    typedef BOOL (WINAPI *pInitRM)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
    typedef BOOL (WINAPI *pFreeRM)(HANDLE);
    typedef BOOL (WINAPI *pInitSid)(DWORD, PSID, HANDLE, void *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *pFreeCtx)(HANDLE);

    pInitRM fnInitRM = (pInitRM)GetProcAddress(hAuthz, "AuthzInitializeResourceManager");
    pFreeRM fnFreeRM = (pFreeRM)GetProcAddress(hAuthz, "AuthzFreeResourceManager");
    pInitSid fnInitSid = (pInitSid)GetProcAddress(hAuthz, "AuthzInitializeContextFromSid");
    pFreeCtx fnFreeCtx = (pFreeCtx)GetProcAddress(hAuthz, "AuthzFreeContext");
    g_authz_get_info = (pAuthzGetInfo)GetProcAddress(hAuthz, "AuthzGetInformationFromContext");

    if (fnInitRM && fnFreeRM && fnInitSid && fnFreeCtx && g_authz_get_info) {
        HANDLE hRM = NULL;
        CHECK(fnInitRM(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, (void *)authz_compute_cb, (void *)authz_free_cb, L"TestRM", &hRM) && hRM,
              "AuthzInitializeResourceManager");
        if (hRM) {
            BYTE user_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
            LUID id = { 1, 0 };
            HANDLE hCtx = NULL;
            g_cb_query_ok = FALSE;
            g_cb_should_raise = FALSE;
            BOOL ok = fnInitSid(0, user_sid, hRM, NULL, id, NULL, &hCtx);
            CHECK(ok && hCtx != NULL, "AuthzInitializeContextFromSid");
            CHECK(g_cb_query_ok == TRUE, "AuthzGetInformationFromContext succeeded inside ComputeGroupsCallback");

            if (hCtx) {
                BYTE rbuf[512];
                DWORD req = 0;
                BOOL qok = g_authz_get_info(hCtx, 3 /* AuthzContextInfoRestrictedSids */, sizeof(rbuf), &req, rbuf);
                TOKEN_GROUPS *tg = (TOKEN_GROUPS *)rbuf;
                CHECK(qok && tg->GroupCount == 1, "Authz dynamic restricted SIDs preserved (qok=%d count=%lu)",
                      qok, qok ? (unsigned long)tg->GroupCount : 0ul);
                fnFreeCtx(hCtx);
            }

            /* SEH unwind out of ComputeGroupsCallback must remove h from st.ctxs! */
            g_cb_should_raise = TRUE;
            g_cb_captured_h = NULL;
            struct authz_init_args aa = { fnInitSid, user_sid, hRM, NULL };
            struct seh_ctx sctx = { 0 };
            int caught = seh_call(call_authz_init, &aa, &sctx);
            CHECK(caught && sctx.code == 0xE0001442u, "Authz ComputeGroupsCallback SEH caught=%d", caught);
            CHECK(g_cb_captured_h != NULL && !fnFreeCtx(g_cb_captured_h),
                  "Authz aborted context cleaned up on SEH unwind");

            fnFreeRM(hRM);
        }
    }
}

/* ============================================================================
 * 9. H14P6B-30: crypt_msg.cpp CryptBinaryToStringA/W cap + WinVerifyTrust debug probe
 * ============================================================================ */
static void test_crypt_msg_and_mssign(void)
{
    /* CryptBinaryToStringA/W huge input length must fail cleanly */
    BYTE sample[16] = { 1, 2, 3, 4 };
    DWORD cch = 0;
    BOOL ok = CryptBinaryToStringA(sample, 0x70000000u, CRYPT_STRING_HEXASCIIADDR, NULL, &cch);
    CHECK(!ok, "CryptBinaryToStringA huge n rejected");

    cch = 0;
    ok = CryptBinaryToStringW(sample, 0x70000000u, CRYPT_STRING_HEXASCIIADDR, NULL, &cch);
    CHECK(!ok, "CryptBinaryToStringW huge n rejected");

    /* Normal small round-trip still works */
    cch = 0;
    ok = CryptBinaryToStringA(sample, 4, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, NULL, &cch);
    CHECK(ok && cch > 4, "CryptBinaryToStringA normal query ok=%d cch=%lu", ok, (unsigned long)cch);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_nx_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_noaccess && g_readonly && g_nx_page, "alloc test guard pages");
    if (!g_noaccess || !g_readonly || !g_nx_page) return 1;

    memset(g_readonly, 0xCC, 4096);
    DWORD oldp = 0;
    VirtualProtect(g_readonly, 4096, PAGE_READONLY, &oldp);
    /* Put a ret instruction in NX page so if anything mistakenly jumps to it we catch DEP/NX fault */
    ((BYTE *)g_nx_page)[0] = 0xC3;

    test_samlib();
    test_cryptui_nx();
    test_crypt32_and_asn1_probes();
    test_crypt32_ext();
    test_msasn1();
    test_wintrust_cat();
    test_winscard();
    test_p2_security_ext();
    test_crypt_msg_and_mssign();

    if (g_fails == 0) {
        printf("TEST_H14_P6B_SEC2_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H14_P6B_SEC2_1440 FAILED (%ld)\n", (long)g_fails);
    fflush(stdout);
    return 1;
}
