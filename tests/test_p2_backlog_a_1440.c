/*
 * P2 Backlog Wave A regression test (test_p2_backlog_a_1440), dual-arch (x64 + i386):
 *  1. W11IMP-CM-7 (src/gdiplus.cpp): GdiplusShutdown validates active startup token (ignores 0, invalid, duplicate).
 *  2. W11IMP-CU-8 (src/misc.cpp + gen/skeleton.txt): SHGetKnownFolderPath does NOT create missing folders unless
 *     KF_FLAG_CREATE is set, while default profile dirs (GameTasks, LocalService LocalLow) exist from prefix setup.
 *  3. SIB-PACKER-OVF-CALLERS (src/crypt_asn1.cpp, src/cryptnet.cpp): CryptDecodeObjectEx, CryptGetObjectUrl,
 *     and CryptRetrieveObjectByUrlW (alloc_blob_array) size/fill paths succeed cleanly with packer overflow checks.
 *  4. H13Z-67 & H13Z-66 (src/p3_adsldpc.cpp): >65536 WCHAR DNWithString/DNWithBinary, >65536 AdsType<->LdapType
 *     element arrays, >65536 OIDs + >512 WCHAR OIDs, >65536 modv_strvals free, and >256 WCHAR attribute names in
 *     LdapGetValues / LdapGetValuesLen / LdapReadAttributeFast.
 *  5. H20-S5-34-DISCONNECT, H20-S5-37-P4, Hunt 23 caps & SEH (src/cfgmgr32_ext.cpp, src/devenum.cpp):
 *     - CM_Set_DevNode_PropertyW -> CM_Get_DevNode_PropertyW & CM_Get_DevNode_Property_Keys round-trip + delete
 *     - CM_Set_HW_Prof_FlagsW > 4096 entries without LRU eviction + > 4096 WCHAR device ID string
 *     - DevGetObjectsEx / DevGetObjectPropertiesEx / DevCreateObjectQueryEx with > 64 DEV_QUERY_PARAMETER entries
 *     - RegisterDeviceNotificationW with > 64 KiB dbch_size
 *     - SEH unwind across SetupDiCallClassInstaller & SetupDiDestroyDeviceInfoList co-installer AppCall
 */
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <setupapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fails++; } \
} while (0)

#define EXC_CODE 0xE0001440u

/* ---- Dual-arch SEH helper ---- */
struct seh_node { volatile LONG asked; volatile DWORD code; };
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static int unwinds(void (*fn)(void *), void *arg)
{
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(fn, arg, &sn);
    return caught == 1 && sn.code == EXC_CODE;
}

/* ================================================================== 1. GdiplusShutdown token tracking */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GP_STARTUP_IN;

static void test_gdiplus_tokens(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    typedef int (WINAPI *pfn_startup)(ULONG_PTR *, const GP_STARTUP_IN *, void *);
    typedef void (WINAPI *pfn_shutdown)(ULONG_PTR);
    typedef void *(WINAPI *pfn_alloc)(SIZE_T);
    typedef void (WINAPI *pfn_free)(void *);
    typedef int (WINAPI *pfn_scan0)(int, int, int, int, BYTE *, void **);

    pfn_startup fn_start = (pfn_startup)(void *)GetProcAddress(gp, "GdiplusStartup");
    pfn_shutdown fn_shut = (pfn_shutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    pfn_alloc fn_alloc = (pfn_alloc)(void *)GetProcAddress(gp, "GdipAlloc");
    pfn_free fn_free = (pfn_free)(void *)GetProcAddress(gp, "GdipFree");
    pfn_scan0 fn_scan0 = (pfn_scan0)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    CHECK(fn_start && fn_shut && fn_alloc && fn_free && fn_scan0, "gdiplus exports");
    if (!fn_start || !fn_shut || !fn_alloc || !fn_free || !fn_scan0) return;

    GP_STARTUP_IN in = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok1 = 0, tok2 = 0;
    CHECK(fn_start(&tok1, &in, NULL) == 0 && tok1 != 0, "GdiplusStartup #1 tok=%lu", (unsigned long)tok1);
    CHECK(fn_start(&tok2, &in, NULL) == 0 && tok2 != 0 && tok2 != tok1, "GdiplusStartup #2 tok=%lu", (unsigned long)tok2);

    /* Invalid / zero tokens must not tear down GDI+ */
    fn_shut(0);
    fn_shut((ULONG_PTR)0xDEADBEEFu);
    void *p = fn_alloc(32);
    CHECK(p != NULL, "GdipAlloc after invalid GdiplusShutdown");
    if (p) fn_free(p);

    /* Duplicate shutdown of tok1 must only decrement once, leaving tok2 active */
    fn_shut(tok1);
    fn_shut(tok1);
    fn_shut(tok1);
    p = fn_alloc(32);
    CHECK(p != NULL, "GdipAlloc after duplicate GdiplusShutdown(tok1) while tok2 live");
    if (p) fn_free(p);

    /* Shutting down tok2 actually uninitializes GDI+ */
    fn_shut(tok2);
    p = fn_alloc(32);
    CHECK(p == NULL, "GdipAlloc after all valid tokens shut down must be NULL");
    void *bmp = NULL;
    CHECK(fn_scan0(4, 4, 0, 0x26200A, NULL, &bmp) == 18 /* GdiplusNotInitialized */,
          "GdipCreateBitmapFromScan0 after shutdown must return GdiplusNotInitialized");

    /* Re-startup works cleanly */
    ULONG_PTR tok3 = 0;
    CHECK(fn_start(&tok3, &in, NULL) == 0 && tok3 != 0, "GdiplusStartup #3");
    p = fn_alloc(16);
    CHECK(p != NULL, "GdipAlloc after re-startup");
    if (p) fn_free(p);
    fn_shut(tok3);
}

/* ================================================================== 2. SHGetKnownFolderPath create flags */
static const GUID KF_GameTasks = { 0x054FAE61, 0x4DD8, 0x4787, { 0x80, 0xB6, 0x09, 0x02, 0x20, 0xC4, 0xB7, 0x00 } };
static const GUID KF_SavedGames = { 0x4C5C32FF, 0xBB9D, 0x43B0, { 0xB5, 0xB4, 0x2D, 0x72, 0xE5, 0x4E, 0xAA, 0xA4 } };
static const GUID KF_LocalAppDataLow = { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } };

static void test_known_folder_no_auto_create(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *pfn_kf)(const GUID *, DWORD, HANDLE, PWSTR *);
    pfn_kf fn = sh ? (pfn_kf)(void *)GetProcAddress(sh, "SHGetKnownFolderPath") : NULL;
    CHECK(fn != NULL, "SHGetKnownFolderPath export");
    if (!fn) return;

    const GUID *ids[2] = { &KF_GameTasks, &KF_SavedGames };
    const char *names[2] = { "GameTasks", "SavedGames" };
    for (int i = 0; i < 2; i++) {
        PWSTR p = NULL;
        HRESULT hr = fn(ids[i], 0, NULL, &p);
        CHECK(hr == S_OK && p != NULL, "%s initial flags=0 hr=0x%08lx", names[i], (unsigned long)hr);
        if (!p) continue;

        /* Remove the empty skeleton dir and verify flags=0 and DONT_VERIFY do NOT recreate it */
        if (RemoveDirectoryW(p)) {
            CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "%s removed", names[i]);

            PWSTR p0 = (PWSTR)(uintptr_t)0x1234;
            hr = fn(ids[i], 0, NULL, &p0);
            CHECK(hr == (HRESULT)0x80070002L && p0 == NULL,
                  "%s missing flags=0 expected 0x80070002/NULL, got 0x%08lx/%p", names[i], (unsigned long)hr, (void *)p0);
            CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "%s flags=0 must not create dir", names[i]);

            PWSTR pdv = NULL;
            hr = fn(ids[i], 0x4000u /* KF_FLAG_DONT_VERIFY */, NULL, &pdv);
            CHECK(hr == S_OK && pdv != NULL, "%s missing DONT_VERIFY hr=0x%08lx", names[i], (unsigned long)hr);
            CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "%s DONT_VERIFY must not create dir", names[i]);
            if (pdv) CoTaskMemFree(pdv);

            PWSTR pcr = NULL;
            hr = fn(ids[i], 0x8000u /* KF_FLAG_CREATE */, NULL, &pcr);
            CHECK(hr == S_OK && pcr != NULL, "%s KF_FLAG_CREATE hr=0x%08lx", names[i], (unsigned long)hr);
            DWORD attr = GetFileAttributesW(p);
            CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
                  "%s KF_FLAG_CREATE must create dir", names[i]);
            if (pcr) CoTaskMemFree(pcr);
        } else {
            CHECK(0, "RemoveDirectoryW(%s: %ls) failed err=%lu", names[i], p, (unsigned long)GetLastError());
        }
        CoTaskMemFree(p);
    }

    /* LocalService AppData\LocalLow exists from prefix skeleton without always_create */
    HANDLE stok = NULL;
    if (LogonUserA("LocalService", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok) {
        PWSTR sp = NULL;
        HRESULT hr = fn(&KF_LocalAppDataLow, 0, stok, &sp);
        CHECK(hr == S_OK && sp != NULL, "LocalService LocalAppDataLow flags=0 hr=0x%08lx", (unsigned long)hr);
        if (sp) CoTaskMemFree(sp);
        CloseHandle(stok);
    } else {
        CHECK(0, "LogonUserA(LocalService) failed err=%lu", (unsigned long)GetLastError());
    }
}

/* ================================================================== 3. Crypto packer callers */
static void test_crypto_packers(void)
{
    /* 3a. crypt_asn1 run_decoder via CryptDecodeObjectEx (X509_INTEGER / X509_OBJECT_IDENTIFIER) */
    const BYTE der_int[] = { 0x02, 0x01, 0x2A }; /* INTEGER 42 */
    DWORD cb = 0;
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der_int, sizeof(der_int), 0, NULL, NULL, &cb) &&
          cb >= sizeof(int),
          "CryptDecodeObjectEx size query err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb);
    BYTE small_buf[1] = {};
    DWORD small_cb = 1;
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der_int, sizeof(der_int), 0, NULL, small_buf, &small_cb) &&
          GetLastError() == ERROR_MORE_DATA,
          "CryptDecodeObjectEx ERROR_MORE_DATA err=%lu", (unsigned long)GetLastError());
    int val = 0;
    cb = sizeof(val);
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der_int, sizeof(der_int), 0, NULL, &val, &cb) && val == 42,
          "CryptDecodeObjectEx decode val=%d err=%lu", val, (unsigned long)GetLastError());

    /* 3b. cryptnet alloc_blob_array via CryptRetrieveObjectByUrlW(file://, pszObjectOid=NULL) */
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "LoadLibrary(cryptnet.dll)");
    if (!cn) return;
    typedef BOOL (WINAPI *pfn_ret_url_w)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, void *, void *);
    typedef BOOL (WINAPI *pfn_get_url)(LPCSTR, LPVOID, DWORD, PCRYPT_URL_ARRAY, DWORD *, PCRYPT_URL_INFO, DWORD *, LPVOID);
    pfn_ret_url_w fn_ret = (pfn_ret_url_w)(void *)GetProcAddress(cn, "CryptRetrieveObjectByUrlW");
    pfn_get_url fn_get = (pfn_get_url)(void *)GetProcAddress(cn, "CryptGetObjectUrl");
    CHECK(fn_ret && fn_get, "cryptnet exports");

    if (fn_ret) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"p2c", 0, tfile);
        HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        const BYTE payload[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) {
            WriteFile(hf, payload, sizeof(payload), &wr, NULL);
            CloseHandle(hf);
        }
        WCHAR url[MAX_PATH + 16];
        wcscpy(url, L"file:///");
        for (WCHAR *s = tfile, *d = url + 8; ; s++, d++) {
            *d = (*s == L'\\') ? L'/' : *s;
            if (!*s) break;
        }
        CRYPT_BLOB_ARRAY *ba = NULL;
        BOOL ok = fn_ret(url, NULL, CRYPT_RETRIEVE_MULTIPLE_OBJECTS, 5000, (LPVOID *)&ba, NULL, NULL, NULL, NULL);
        CHECK(ok && ba && ba->cBlob == 1 && ba->rgBlob && ba->rgBlob[0].cbData == sizeof(payload) &&
              memcmp(ba->rgBlob[0].pbData, payload, sizeof(payload)) == 0,
              "CryptRetrieveObjectByUrlW alloc_blob_array ok=%d err=%lu", ok, (unsigned long)GetLastError());
        if (ba) CryptMemFree(ba);
        DeleteFileW(tfile);
    }

    /* 3c. cryptnet CryptGetObjectUrl (size, ERROR_MORE_DATA, fill) on a self-signed cert with CDP extension */
    if (fn_get) {
        /* DER-encoded CRLDistributionPoints with one 31-byte URI: http://example.invalid/test.crl */
        const BYTE cdp_der[] = {
            0x30, 0x27, 0x30, 0x25, 0xA0, 0x23, 0xA0, 0x21, 0x86, 0x1F,
            'h','t','t','p',':','/','/','e','x','a','m','p','l','e','.','i','n','v','a','l','i','d','/','t','e','s','t','.','c','r','l'
        };
        BYTE subj_der[128];
        DWORD subj_len = sizeof(subj_der);
        CERT_NAME_BLOB subj = { 0, subj_der };
        PCCERT_CONTEXT pcert = NULL;
        if (CertStrToNameA(X509_ASN_ENCODING, "CN=P2BacklogTest", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL)) {
            subj.cbData = subj_len;
            CERT_EXTENSION ext = { (LPSTR)szOID_CRL_DIST_POINTS, FALSE, { sizeof(cdp_der), (BYTE *)cdp_der } };
            CERT_EXTENSIONS exts = { 1, &ext };
            pcert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, &exts);
        }
        CHECK(pcert != NULL, "CertCreateSelfSignCertificate err=%lu", (unsigned long)GetLastError());
        if (pcert) {
            DWORD arr_cb = 0, info_cb = 0;
            BOOL ok = fn_get(URL_OID_CERTIFICATE_CRL_DIST_POINT, (LPVOID)pcert, 0, NULL, &arr_cb, NULL, &info_cb, NULL);
            CHECK(ok && arr_cb > sizeof(CRYPT_URL_ARRAY) && info_cb >= sizeof(CRYPT_URL_INFO),
                  "CryptGetObjectUrl size ok=%d arr_cb=%lu info_cb=%lu err=%lu",
                  ok, (unsigned long)arr_cb, (unsigned long)info_cb, (unsigned long)GetLastError());
            if (ok && arr_cb && info_cb) {
                BYTE *abuf = (BYTE *)calloc(1, arr_cb);
                BYTE *ibuf = (BYTE *)calloc(1, info_cb);
                DWORD tiny = 1;
                CHECK(!fn_get(URL_OID_CERTIFICATE_CRL_DIST_POINT, (LPVOID)pcert, 0, (PCRYPT_URL_ARRAY)abuf, &tiny, (PCRYPT_URL_INFO)ibuf, &info_cb, NULL) &&
                      GetLastError() == ERROR_MORE_DATA,
                      "CryptGetObjectUrl ERROR_MORE_DATA err=%lu", (unsigned long)GetLastError());
                DWORD acb2 = arr_cb, icb2 = info_cb;
                ok = fn_get(URL_OID_CERTIFICATE_CRL_DIST_POINT, (LPVOID)pcert, 0, (PCRYPT_URL_ARRAY)abuf, &acb2, (PCRYPT_URL_INFO)ibuf, &icb2, NULL);
                PCRYPT_URL_ARRAY ua = (PCRYPT_URL_ARRAY)abuf;
                PCRYPT_URL_INFO ui = (PCRYPT_URL_INFO)ibuf;
                CHECK(ok && ua->cUrl == 1 && ua->rgwszUrl && wcscmp(ua->rgwszUrl[0], L"http://example.invalid/test.crl") == 0 &&
                      ui->cGroup == 1,
                      "CryptGetObjectUrl fill ok=%d cUrl=%lu err=%lu", ok, (unsigned long)ua->cUrl, (unsigned long)GetLastError());
                free(abuf);
                free(ibuf);
            }
            CertFreeCertificateContext(pcert);
        }
    }
}

/* ================================================================== 4. p3_adsldpc H13Z-67 & H13Z-66 */
typedef struct {
    ULONG bv_len;
    char *bv_val;
} TEST_BERVAL;

typedef struct {
    union {
        WCHAR *strVal;
        TEST_BERVAL bvVal;
    };
} TEST_LDAPOBJECT;

typedef struct {
    BOOL fIsString;
    DWORD dwCount;
    TEST_LDAPOBJECT *pLdapObjects;
} TEST_LDAPOBJECTARRAY;

typedef struct {
    ULONG mod_op;
    WCHAR *mod_type;
    union {
        WCHAR **modv_strvals;
        TEST_BERVAL **modv_bvals;
    } mod_vals;
} TEST_LDAPMODW;

typedef struct {
    DWORD dwLength;
    BYTE *lpBinaryValue;
    WCHAR *pszDNString;
} TEST_DN_BIN;

typedef struct {
    WCHAR *pszStringValue;
    WCHAR *pszDNString;
} TEST_DN_STR;

typedef struct __attribute__((aligned(8))) {
    DWORD dwType;
    union __attribute__((aligned(8))) {
        WCHAR *DNString;
        DWORD Boolean;
        LONG Integer;
        TEST_DN_BIN *pDNWithBinary;
        TEST_DN_STR *pDNWithString;
        uint64_t pad[2];
    };
} TEST_ADSVALUE;
_Static_assert(sizeof(TEST_ADSVALUE) == 24, "TEST_ADSVALUE size");

static void test_adsldpc(void)
{
    HMODULE m = LoadLibraryA("adsldpc.dll");
    CHECK(m != NULL, "LoadLibrary(adsldpc.dll)");
    if (!m) return;

    typedef void *(WINAPI *pfn_alloc)(DWORD);
    typedef BOOL (WINAPI *pfn_free)(void *);
    typedef WCHAR *(WINAPI *pfn_alloc_str)(const WCHAR *);
    typedef HRESULT (WINAPI *pfn_dn_str)(const TEST_LDAPOBJECT *, TEST_ADSVALUE *);
    typedef HRESULT (WINAPI *pfn_dn_bin)(const TEST_LDAPOBJECT *, TEST_ADSVALUE *);
    typedef HRESULT (WINAPI *pfn_ads2ldap)(const TEST_ADSVALUE *, DWORD, TEST_LDAPOBJECTARRAY *, DWORD *, BOOL);
    typedef HRESULT (WINAPI *pfn_ldap_copy)(const TEST_LDAPOBJECTARRAY *, DWORD, TEST_LDAPOBJECTARRAY *, DWORD *);
    typedef HRESULT (WINAPI *pfn_ldap2ads)(const TEST_LDAPOBJECTARRAY *, DWORD, TEST_ADSVALUE **, DWORD *, DWORD *, const WCHAR *, DWORD);
    typedef void (WINAPI *pfn_free_ldap)(TEST_LDAPOBJECTARRAY *);
    typedef void (WINAPI *pfn_free_ads)(TEST_ADSVALUE *, DWORD);
    typedef void (WINAPI *pfn_free_mod)(TEST_LDAPMODW *);
    typedef HRESULT (WINAPI *pfn_sort_oids)(WCHAR **, DWORD *);
    typedef HRESULT (WINAPI *pfn_open)(const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void (WINAPI *pfn_close)(void *);
    typedef HRESULT (WINAPI *pfn_add)(void *, const WCHAR *, TEST_LDAPMODW **, void **, void **);
    typedef HRESULT (WINAPI *pfn_search)(void *, const WCHAR *, int, const WCHAR *, WCHAR **, int, void **);
    typedef HRESULT (WINAPI *pfn_first)(void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_getv)(void *, void *, const WCHAR *, WCHAR ***, int *);
    typedef HRESULT (WINAPI *pfn_getvl)(void *, void *, const WCHAR *, TEST_BERVAL ***, int *);
    typedef HRESULT (WINAPI *pfn_readfast)(void *, const WCHAR *, const WCHAR *, WCHAR ***, int *);
    typedef void (WINAPI *pfn_vfree)(WCHAR **);
    typedef void (WINAPI *pfn_vlfree)(TEST_BERVAL **);
    typedef void (WINAPI *pfn_mfree)(void *);

    pfn_alloc fn_alloc = (pfn_alloc)(void *)GetProcAddress(m, "AllocADsMem");
    pfn_alloc_str fn_alloc_str = (pfn_alloc_str)(void *)GetProcAddress(m, "AllocADsStr");
    pfn_dn_str fn_dn_str = (pfn_dn_str)(void *)GetProcAddress(m, "LdapTypeToAdsTypeDNWithString");
    pfn_dn_bin fn_dn_bin = (pfn_dn_bin)(void *)GetProcAddress(m, "LdapTypeToAdsTypeDNWithBinary");
    pfn_ads2ldap fn_ads2ldap = (pfn_ads2ldap)(void *)GetProcAddress(m, "AdsTypeToLdapTypeCopyConstruct");
    pfn_ldap_copy fn_ldap_copy = (pfn_ldap_copy)(void *)GetProcAddress(m, "LdapTypeCopyConstruct");
    pfn_ldap2ads fn_ldap2ads = (pfn_ldap2ads)(void *)GetProcAddress(m, "LdapTypeToAdsTypeCopyConstruct");
    pfn_free_ldap fn_free_ldap = (pfn_free_ldap)(void *)GetProcAddress(m, "LdapTypeFreeLdapObjects");
    pfn_free_ads fn_free_ads = (pfn_free_ads)(void *)GetProcAddress(m, "AdsTypeFreeAdsObjects");
    pfn_free_mod fn_free_mod = (pfn_free_mod)(void *)GetProcAddress(m, "LdapTypeFreeLdapModObject");
    pfn_sort_oids fn_sort = (pfn_sort_oids)(void *)GetProcAddress(m, "SortAndRemoveDuplicateOIDs");
    pfn_open fn_open = (pfn_open)(void *)GetProcAddress(m, "LdapOpenObject");
    pfn_close fn_close = (pfn_close)(void *)GetProcAddress(m, "LdapCloseObject");
    pfn_add fn_add = (pfn_add)(void *)GetProcAddress(m, "LdapAddExtS");
    pfn_search fn_search = (pfn_search)(void *)GetProcAddress(m, "LdapSearchS");
    pfn_first fn_first = (pfn_first)(void *)GetProcAddress(m, "LdapFirstEntry");
    pfn_getv fn_getv = (pfn_getv)(void *)GetProcAddress(m, "LdapGetValues");
    pfn_getvl fn_getvl = (pfn_getvl)(void *)GetProcAddress(m, "LdapGetValuesLen");
    pfn_readfast fn_readfast = (pfn_readfast)(void *)GetProcAddress(m, "LdapReadAttributeFast");
    pfn_vfree fn_vfree = (pfn_vfree)(void *)GetProcAddress(m, "LdapValueFree");
    pfn_vlfree fn_vlfree = (pfn_vlfree)(void *)GetProcAddress(m, "LdapValueFreeLen");
    pfn_mfree fn_mfree = (pfn_mfree)(void *)GetProcAddress(m, "LdapMsgFree");

    CHECK(fn_alloc && fn_alloc_str && fn_dn_str && fn_dn_bin && fn_ads2ldap && fn_ldap_copy && fn_ldap2ads &&
          fn_free_ldap && fn_free_ads && fn_free_mod && fn_sort && fn_open && fn_close && fn_add &&
          fn_search && fn_first && fn_getv && fn_getvl && fn_readfast && fn_vfree && fn_vlfree && fn_mfree,
          "adsldpc exports");
    if (!fn_dn_str || !fn_dn_bin || !fn_ads2ldap || !fn_ldap_copy || !fn_ldap2ads) return;

    /* 4a. DNWithString & DNWithBinary > 65536 WCHARs */
    {
        const size_t body = 66000;
        WCHAR *sbuf = (WCHAR *)malloc((body + 64) * sizeof(WCHAR));
        WCHAR *bbuf = (WCHAR *)malloc((body + 64) * sizeof(WCHAR));
        int sp = swprintf(sbuf, 32, L"S:%u:", (unsigned)body);
        for (size_t i = 0; i < body; i++) sbuf[sp + i] = L'A';
        wcscpy(sbuf + sp + body, L":CN=long");

        int bp = swprintf(bbuf, 32, L"B:%u:", (unsigned)body);
        for (size_t i = 0; i < body; i += 2) { bbuf[bp + i] = L'4'; bbuf[bp + i + 1] = L'1'; }
        wcscpy(bbuf + bp + body, L":CN=long");

        TEST_LDAPOBJECT lo = {};
        TEST_ADSVALUE av = {};
        lo.strVal = sbuf;
        HRESULT hr = fn_dn_str(&lo, &av);
        CHECK(hr == S_OK && av.dwType == 28 && av.pDNWithString && wcslen(av.pDNWithString->pszStringValue) == body &&
              wcscmp(av.pDNWithString->pszDNString, L"CN=long") == 0,
              "LdapTypeToAdsTypeDNWithString >65536 hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) fn_free_ads(&av, 1);

        memset(&av, 0, sizeof(av));
        lo.strVal = bbuf;
        hr = fn_dn_bin(&lo, &av);
        CHECK(hr == S_OK && av.dwType == 27 && av.pDNWithBinary && av.pDNWithBinary->dwLength == body / 2 &&
              av.pDNWithBinary->lpBinaryValue[0] == 0x41 && av.pDNWithBinary->lpBinaryValue[body / 2 - 1] == 0x41,
              "LdapTypeToAdsTypeDNWithBinary >65536 hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) fn_free_ads(&av, 1);
        free(sbuf);
        free(bbuf);
    }

    /* 4b. > 65536 elements in AdsTypeToLdapTypeCopyConstruct -> LdapTypeCopyConstruct -> LdapTypeToAdsTypeCopyConstruct */
    {
        const DWORD N = 66000;
        TEST_ADSVALUE *src = (TEST_ADSVALUE *)calloc(N, sizeof(TEST_ADSVALUE));
        for (DWORD i = 0; i < N; i++) { src[i].dwType = 6 /* ADSTYPE_BOOLEAN */; src[i].Boolean = (i & 1); }
        TEST_LDAPOBJECTARRAY loa = {}, loa2 = {};
        DWORD syn = 0, st = 0;
        HRESULT hr = fn_ads2ldap(src, N, &loa, &syn, FALSE);
        CHECK(hr == S_OK && loa.dwCount == N && loa.pLdapObjects != NULL,
              "AdsTypeToLdapTypeCopyConstruct N=66000 hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            hr = fn_ldap_copy(&loa, syn, &loa2, &st);
            CHECK(hr == S_OK && loa2.dwCount == N && st == N,
                  "LdapTypeCopyConstruct N=66000 hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK) {
                TEST_ADSVALUE *out_ads = NULL;
                DWORD out_n = 0, out_t = 0;
                hr = fn_ldap2ads(&loa2, syn, &out_ads, &out_n, &out_t, NULL, 0);
                CHECK(hr == S_OK && out_n == N && out_ads && out_ads[N - 1].Boolean == ((N - 1) & 1),
                      "LdapTypeToAdsTypeCopyConstruct N=66000 hr=0x%08lx", (unsigned long)hr);
                if (out_ads) fn_free_ads(out_ads, out_n);
                fn_free_ldap(&loa2);
            }
            fn_free_ldap(&loa);
        }
        free(src);
    }

    /* 4c. SortAndRemoveDuplicateOIDs with 66000 items and a >512 WCHAR OID */
    {
        const DWORD N = 66000;
        WCHAR long_oid[620];
        for (int i = 0; i < 600; i++) long_oid[i] = (WCHAR)(L'0' + (i % 10));
        long_oid[600] = 0;
        WCHAR s_oid[] = L"1.2.840.113556.1.4.803";
        WCHAR **arr = (WCHAR **)malloc(N * sizeof(WCHAR *));
        for (DWORD i = 0; i < N; i++) arr[i] = (i == N - 1) ? long_oid : s_oid;
        DWORD cnt = N;
        HRESULT hr = fn_sort(arr, &cnt);
        CHECK(hr == S_OK && cnt == 2, "SortAndRemoveDuplicateOIDs N=66000 hr=0x%08lx cnt=%lu",
              (unsigned long)hr, (unsigned long)cnt);
        free(arr);
    }

    /* 4d. LdapTypeFreeLdapModObject with > 65536 modv_strvals */
    if (fn_alloc && fn_alloc_str && fn_free_mod) {
        const DWORD N = 66000;
        TEST_LDAPMODW *mod = (TEST_LDAPMODW *)fn_alloc(sizeof(TEST_LDAPMODW));
        WCHAR **vals = (WCHAR **)fn_alloc((N + 1) * sizeof(WCHAR *));
        if (mod && vals) {
            mod->mod_op = 0;
            mod->mod_type = fn_alloc_str(L"attr");
            for (DWORD i = 0; i < N; i++) vals[i] = fn_alloc_str(L"v");
            vals[N] = NULL;
            mod->mod_vals.modv_strvals = vals;
            fn_free_mod(mod);
        }
    }

    /* 4e. H13Z-66: > 256 WCHAR attribute name in LdapGetValues, LdapGetValuesLen, LdapReadAttributeFast */
    if (fn_open && fn_close && fn_add && fn_search && fn_first && fn_getv && fn_getvl && fn_readfast) {
        void *h = NULL;
        HRESULT hr = fn_open(NULL, L"localhost", &h, NULL, 389);
        CHECK(hr == S_OK && h != NULL, "LdapOpenObject hr=0x%08lx", (unsigned long)hr);
        if (h) {
            WCHAR attr300[320];
            for (int i = 0; i < 300; i++) attr300[i] = L'a';
            attr300[300] = 0;
            WCHAR val_str[] = L"hello_long_attr";
            WCHAR *strvals[2] = { val_str, NULL };
            TEST_LDAPMODW mod = {};
            mod.mod_op = 0;
            mod.mod_type = attr300;
            mod.mod_vals.modv_strvals = strvals;
            TEST_LDAPMODW *mods[2] = { &mod, NULL };
            const WCHAR *dn = L"CN=p2test,DC=local";

            hr = fn_add(h, dn, mods, NULL, NULL);
            CHECK(hr == S_OK, "LdapAdd >256-char attr hr=0x%08lx", (unsigned long)hr);

            void *res = NULL, *ent = NULL;
            hr = fn_search(h, dn, 0, L"(objectClass=*)", NULL, 0, &res);
            CHECK(hr == S_OK && res != NULL, "LdapSearchS hr=0x%08lx", (unsigned long)hr);
            if (res) {
                hr = fn_first(h, res, &ent);
                CHECK(hr == S_OK && ent != NULL, "LdapFirstEntry hr=0x%08lx", (unsigned long)hr);
                if (ent) {
                    WCHAR **vs = NULL;
                    int cnt = 0;
                    hr = fn_getv(h, ent, attr300, &vs, &cnt);
                    CHECK(hr == S_OK && cnt == 1 && vs && vs[0] && wcscmp(vs[0], val_str) == 0,
                          "LdapGetValues >256 attr hr=0x%08lx cnt=%d", (unsigned long)hr, cnt);
                    if (vs) fn_vfree(vs);

                    TEST_BERVAL **bvs = NULL;
                    cnt = 0;
                    hr = fn_getvl(h, ent, attr300, &bvs, &cnt);
                    CHECK(hr == S_OK && cnt == 1 && bvs && bvs[0] && bvs[0]->bv_len == 15 &&
                          memcmp(bvs[0]->bv_val, "hello_long_attr", 15) == 0,
                          "LdapGetValuesLen >256 attr hr=0x%08lx cnt=%d", (unsigned long)hr, cnt);
                    if (bvs) fn_vlfree(bvs);
                }
                fn_mfree(res);
            }

            WCHAR **fvs = NULL;
            int fcnt = 0;
            hr = fn_readfast(h, dn, attr300, &fvs, &fcnt);
            CHECK(hr == S_OK && fcnt == 1 && fvs && fvs[0] && wcscmp(fvs[0], val_str) == 0,
                  "LdapReadAttributeFast >256 attr hr=0x%08lx cnt=%d", (unsigned long)hr, fcnt);
            if (fvs) fn_vfree(fvs);

            fn_close(h);
        }
    }
}

/* ================================================================== 5. cfgmgr32_ext + devenum */
typedef struct { GUID fmtid; ULONG pid; } TEST_DEVPROPKEY;
typedef struct {
    TEST_DEVPROPKEY Key;
    ULONG Type;
    ULONG BufferSize;
    void *Buffer;
} TEST_DQ_PARAM;

static void WINAPI dummy_dq_cb(HANDLE h, void *ctx, const void *action)
{
    (void)h; (void)ctx; (void)action;
}

static volatile LONG g_coinst_hits = 0;
__declspec(dllexport) DWORD WINAPI TestRaisingCoInstall(DWORD dif, HDEVINFO h, PSP_DEVINFO_DATA d, void *ctx)
{
    (void)dif; (void)h; (void)d; (void)ctx;
    InterlockedIncrement(&g_coinst_hits);
    RaiseException(EXC_CODE, 0, 0, NULL);
    return 0;
}

static void call_class_installer_seh(void *arg)
{
    SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, (HDEVINFO)arg, NULL);
}

static void call_destroy_devinfo_seh(void *arg)
{
    SetupDiDestroyDeviceInfoList((HDEVINFO)arg);
}

static void test_cfgmgr_and_devenum(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    CHECK(cm != NULL, "LoadLibrary(cfgmgr32.dll)");
    if (!cm) return;

    typedef DWORD (WINAPI *pfn_loc)(DWORD *, WCHAR *, ULONG);
    typedef DWORD (WINAPI *pfn_setp)(DWORD, const TEST_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
    typedef DWORD (WINAPI *pfn_getp)(DWORD, const TEST_DEVPROPKEY *, DWORD *, BYTE *, ULONG *, ULONG);
    typedef DWORD (WINAPI *pfn_keys)(DWORD, TEST_DEVPROPKEY *, ULONG *, ULONG);
    typedef DWORD (WINAPI *pfn_set_hwp)(WCHAR *, ULONG, ULONG, ULONG);
    typedef DWORD (WINAPI *pfn_get_hwp)(WCHAR *, ULONG, ULONG *, ULONG);
    typedef HRESULT (WINAPI *pfn_dev_objs_ex)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, ULONG, const TEST_DQ_PARAM *, ULONG *, const void **);
    typedef void (WINAPI *pfn_dev_free_objs)(ULONG, const void *);
    typedef HRESULT (WINAPI *pfn_dev_props_ex)(DWORD, const WCHAR *, ULONG, ULONG, const void *, ULONG, const TEST_DQ_PARAM *, ULONG *, const void **);
    typedef void (WINAPI *pfn_dev_free_props)(ULONG, const void *);
    typedef HRESULT (WINAPI *pfn_dev_query_ex)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, ULONG, const TEST_DQ_PARAM *, void *, void *, HANDLE *);
    typedef void (WINAPI *pfn_dev_close)(HANDLE);

    pfn_loc fn_loc = (pfn_loc)(void *)GetProcAddress(cm, "CM_Locate_DevNodeW");
    pfn_setp fn_setp = (pfn_setp)(void *)GetProcAddress(cm, "CM_Set_DevNode_PropertyW");
    pfn_getp fn_getp = (pfn_getp)(void *)GetProcAddress(cm, "CM_Get_DevNode_PropertyW");
    pfn_keys fn_keys = (pfn_keys)(void *)GetProcAddress(cm, "CM_Get_DevNode_Property_Keys");
    pfn_set_hwp fn_set_hwp = (pfn_set_hwp)(void *)GetProcAddress(cm, "CM_Set_HW_Prof_FlagsW");
    pfn_get_hwp fn_get_hwp = (pfn_get_hwp)(void *)GetProcAddress(cm, "CM_Get_HW_Prof_FlagsW");
    pfn_dev_objs_ex fn_objs_ex = (pfn_dev_objs_ex)(void *)GetProcAddress(cm, "DevGetObjectsEx");
    pfn_dev_free_objs fn_free_objs = (pfn_dev_free_objs)(void *)GetProcAddress(cm, "DevFreeObjects");
    pfn_dev_props_ex fn_props_ex = (pfn_dev_props_ex)(void *)GetProcAddress(cm, "DevGetObjectPropertiesEx");
    pfn_dev_free_props fn_free_props = (pfn_dev_free_props)(void *)GetProcAddress(cm, "DevFreeObjectProperties");
    pfn_dev_query_ex fn_query_ex = (pfn_dev_query_ex)(void *)GetProcAddress(cm, "DevCreateObjectQueryEx");
    pfn_dev_close fn_close = (pfn_dev_close)(void *)GetProcAddress(cm, "DevCloseObjectQuery");

    CHECK(fn_loc && fn_setp && fn_getp && fn_keys && fn_set_hwp && fn_get_hwp &&
          fn_objs_ex && fn_free_objs && fn_props_ex && fn_free_props && fn_query_ex && fn_close,
          "cfgmgr32 exports");

    /* 5a. H20-S5-34-DISCONNECT: CM_Set_DevNode_PropertyW -> CM_Get_DevNode_PropertyW + Keys */
    if (fn_loc && fn_setp && fn_getp && fn_keys) {
        DWORD dn = 0;
        CHECK(fn_loc(&dn, NULL, 0) == 0 && dn != 0, "CM_Locate_DevNodeW root");
        TEST_DEVPROPKEY k = { { 0x87654321, 0x1440, 0x4222, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } }, 42 };
        DWORD pt = 0, outv = 0;
        ULONG sz = sizeof(outv);
        CHECK(fn_getp(dn, &k, &pt, (BYTE *)&outv, &sz, 0) == 0x25 /* CR_NO_SUCH_VALUE */,
              "initial CM_Get_DevNode_PropertyW expected CR_NO_SUCH_VALUE");

        DWORD inv = 0xCAFEBABEu;
        CHECK(fn_setp(dn, &k, 7 /* DEVPROP_TYPE_UINT32 */, (const BYTE *)&inv, sizeof(inv), 0) == 0,
              "CM_Set_DevNode_PropertyW");

        sz = sizeof(outv);
        DWORD cr = fn_getp(dn, &k, &pt, (BYTE *)&outv, &sz, 0);
        CHECK(cr == 0 && pt == 7 && sz == 4 && outv == 0xCAFEBABEu,
              "CM_Get_DevNode_PropertyW round-trip cr=0x%lx pt=%lu sz=%lu val=0x%lx",
              (unsigned long)cr, (unsigned long)pt, (unsigned long)sz, (unsigned long)outv);

        ULONG kcnt = 0;
        cr = fn_keys(dn, NULL, &kcnt, 0);
        CHECK(cr == 0x1A /* CR_BUFFER_SMALL */ && kcnt > 0, "CM_Get_DevNode_Property_Keys size cr=0x%lx kcnt=%lu",
              (unsigned long)cr, (unsigned long)kcnt);
        if (kcnt > 0) {
            TEST_DEVPROPKEY *ks = (TEST_DEVPROPKEY *)calloc(kcnt, sizeof(TEST_DEVPROPKEY));
            ULONG kcnt2 = kcnt;
            cr = fn_keys(dn, ks, &kcnt2, 0);
            int hits = 0;
            for (ULONG i = 0; i < kcnt2; i++) {
                if (ks[i].pid == k.pid && memcmp(&ks[i].fmtid, &k.fmtid, sizeof(GUID)) == 0) hits++;
            }
            CHECK(cr == 0 && hits == 1, "CM_Get_DevNode_Property_Keys hits=%d (want 1)", hits);
            free(ks);
        }

        /* Delete via DEVPROP_TYPE_EMPTY (0) */
        CHECK(fn_setp(dn, &k, 0, NULL, 0, 0) == 0, "CM_Set_DevNode_PropertyW delete");
        sz = sizeof(outv);
        CHECK(fn_getp(dn, &k, &pt, (BYTE *)&outv, &sz, 0) == 0x25 /* CR_NO_SUCH_VALUE */,
              "CM_Get_DevNode_PropertyW after delete expected CR_NO_SUCH_VALUE");

        /* Cross-API overwrite & delete between CM_Set_DevNode_PropertyW and SetupDiSetDevicePropertyW */
        HMODULE sa = LoadLibraryA("setupapi.dll");
        typedef BOOL (WINAPI *pfn_sdi_set)(HDEVINFO, PSP_DEVINFO_DATA, const TEST_DEVPROPKEY *, DWORD, const BYTE *, DWORD, DWORD);
        typedef BOOL (WINAPI *pfn_sdi_get)(HDEVINFO, PSP_DEVINFO_DATA, const TEST_DEVPROPKEY *, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
        pfn_sdi_set fn_sdi_set = sa ? (pfn_sdi_set)(void *)GetProcAddress(sa, "SetupDiSetDevicePropertyW") : NULL;
        pfn_sdi_get fn_sdi_get = sa ? (pfn_sdi_get)(void *)GetProcAddress(sa, "SetupDiGetDevicePropertyW") : NULL;
        if (fn_sdi_set && fn_sdi_get) {
            HDEVINFO hset = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
            SP_DEVINFO_DATA did = { sizeof(SP_DEVINFO_DATA) };
            if (hset != INVALID_HANDLE_VALUE && SetupDiEnumDeviceInfo(hset, 0, &did)) {
                DWORD dn2 = did.DevInst;
                /* (a) CM_Set -> SetupDiSet overwrite -> CM_Get sees SetupDi value -> SetupDiSet delete -> CR_NO_SUCH_VALUE */
                DWORD v1 = 0x11111111u, v2 = 0x22222222u, v3 = 0x33333333u;
                CHECK(fn_setp(dn2, &k, 7, (const BYTE *)&v1, 4, 0) == 0, "cross CM_Set v1");
                CHECK(fn_sdi_set(hset, &did, &k, 7, (const BYTE *)&v2, 4, 0),
                      "cross SetupDiSet overwrite err=%lu", (unsigned long)GetLastError());
                outv = 0; sz = 4;
                CHECK(fn_getp(dn2, &k, &pt, (BYTE *)&outv, &sz, 0) == 0 && outv == v2,
                      "cross CM_Get after SetupDiSet got 0x%lx want 0x%lx", (unsigned long)outv, (unsigned long)v2);
                CHECK(fn_sdi_set(hset, &did, &k, 0 /* DEVPROP_TYPE_EMPTY */, NULL, 0, 0),
                      "cross SetupDiSet delete err=%lu", (unsigned long)GetLastError());
                sz = 4;
                CHECK(fn_getp(dn2, &k, &pt, (BYTE *)&outv, &sz, 0) == 0x25,
                      "cross CM_Get after SetupDiSet delete expected CR_NO_SUCH_VALUE");

                /* (a2) CM_Set -> SetupDiSet delete directly (without intermediate SetupDiSet overwrite) */
                CHECK(fn_setp(dn2, &k, 7, (const BYTE *)&v1, 4, 0) == 0, "cross CM_Set v1 for direct delete");
                CHECK(fn_sdi_set(hset, &did, &k, 0, NULL, 0, 0),
                      "cross SetupDiSet direct delete of CM prop err=%lu", (unsigned long)GetLastError());
                sz = 4;
                CHECK(fn_getp(dn2, &k, &pt, (BYTE *)&outv, &sz, 0) == 0x25,
                      "cross CM_Get after SetupDiSet direct delete expected CR_NO_SUCH_VALUE");

                /* (b) SetupDiSet -> CM_Set delete -> SetupDiGet & CM_Get see not found */
                CHECK(fn_sdi_set(hset, &did, &k, 7, (const BYTE *)&v3, 4, 0),
                      "cross SetupDiSet v3 err=%lu", (unsigned long)GetLastError());
                CHECK(fn_setp(dn2, &k, 0, NULL, 0, 0) == 0, "cross CM_Set delete of SetupDi prop");
                sz = 4;
                CHECK(fn_getp(dn2, &k, &pt, (BYTE *)&outv, &sz, 0) == 0x25,
                      "cross CM_Get after CM delete of SetupDi prop expected CR_NO_SUCH_VALUE");
                DWORD req = 0;
                CHECK(!fn_sdi_get(hset, &did, &k, &pt, (BYTE *)&outv, 4, &req, 0) && GetLastError() == ERROR_NOT_FOUND,
                      "cross SetupDiGet after CM delete expected ERROR_NOT_FOUND, err=%lu", (unsigned long)GetLastError());
            } else {
                CHECK(0, "SetupDiEnumDeviceInfo(0) failed err=%lu", (unsigned long)GetLastError());
            }
            if (hset != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(hset);
        }

        /* CM_Register_Device_InterfaceA with >1024-char pszReference (dynamic wide buffer) */
        typedef DWORD (WINAPI *pfn_reg_ifa)(DWORD, const GUID *, const char *, char *, ULONG *, ULONG);
        typedef DWORD (WINAPI *pfn_unreg_ifa)(const char *, ULONG);
        pfn_reg_ifa fn_reg_ifa = (pfn_reg_ifa)(void *)GetProcAddress(cm, "CM_Register_Device_InterfaceA");
        pfn_unreg_ifa fn_unreg_ifa = (pfn_unreg_ifa)(void *)GetProcAddress(cm, "CM_Unregister_Device_InterfaceA");
        if (fn_reg_ifa && fn_unreg_ifa) {
            static const GUID test_if_guid = { 0x1440AAAA, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00 } };
            char long_ref[1400];
            memset(long_ref, 'r', 1300);
            long_ref[1300] = 0;
            ULONG alen = 0;
            DWORD rcr = fn_reg_ifa(dn, &test_if_guid, long_ref, NULL, &alen, 0);
            CHECK(rcr == 0x1A /* CR_BUFFER_SMALL */ && alen > 1300,
                  "CM_Register_Device_InterfaceA long ref size cr=0x%lx alen=%lu", (unsigned long)rcr, (unsigned long)alen);
            if (alen > 1300) {
                char *abuf = (char *)calloc(1, alen + 4);
                ULONG alen2 = alen;
                rcr = fn_reg_ifa(dn, &test_if_guid, long_ref, abuf, &alen2, 0);
                CHECK(rcr == 0 && strstr(abuf, long_ref) != NULL,
                      "CM_Register_Device_InterfaceA long ref fill cr=0x%lx", (unsigned long)rcr);
                if (rcr == 0) CHECK(fn_unreg_ifa(abuf, 0) == 0, "CM_Unregister_Device_InterfaceA long ref");
                free(abuf);
            }
        }
    }

    /* 5b. H20-S5-37-P4: > 4096 HW_Prof_Flags entries without eviction + > 4096-WCHAR device ID */
    if (fn_set_hwp && fn_get_hwp) {
        WCHAR idbuf[64];
        for (int i = 0; i < 4200; i++) {
            swprintf(idbuf, 64, L"ROOT\\P2TEST_HWP_%d", i);
            DWORD cr = fn_set_hwp(idbuf, 1, 1 /* CSCONFIGFLAG_DISABLED */, 0);
            if (cr != 0) { CHECK(0, "CM_Set_HW_Prof_FlagsW i=%d cr=0x%lx", i, (unsigned long)cr); break; }
        }
        ULONG v0 = 0, vlast = 0;
        CHECK(fn_get_hwp(L"ROOT\\P2TEST_HWP_0", 1, &v0, 0) == 0 && v0 == 1,
              "HW_Prof_Flags entry 0 must not be evicted after 4200 inserts (got %lu)", (unsigned long)v0);
        CHECK(fn_get_hwp(L"ROOT\\P2TEST_HWP_4199", 1, &vlast, 0) == 0 && vlast == 1,
              "HW_Prof_Flags entry 4199 got %lu", (unsigned long)vlast);

        /* > 4096-WCHAR device ID (previously rejected by MAX_CM_STR_LEN=4096) */
        WCHAR *long_id = (WCHAR *)malloc(5020 * sizeof(WCHAR));
        wcscpy(long_id, L"ROOT\\");
        for (int i = 5; i < 5000; i++) long_id[i] = L'X';
        long_id[5000] = 0;
        ULONG vlong = 0;
        CHECK(fn_set_hwp(long_id, 1, 2, 0) == 0, "CM_Set_HW_Prof_FlagsW 5000-WCHAR ID");
        CHECK(fn_get_hwp(long_id, 1, &vlong, 0) == 0 && vlong == 2,
              "CM_Get_HW_Prof_FlagsW 5000-WCHAR ID got %lu", (unsigned long)vlong);
        free(long_id);
    }

    /* 5c. Hunt 23 cfgmgr32_ext.cpp params_len > 64 cap removed */
    if (fn_objs_ex && fn_free_objs && fn_props_ex && fn_free_props && fn_query_ex && fn_close) {
        TEST_DQ_PARAM params[80];
        memset(params, 0, sizeof(params));
        ULONG n = 0;
        const void *objs = NULL, *props = NULL;
        HRESULT hr = fn_objs_ex(3 /* DevObjectTypeDevice */, 0, 0, NULL, 0, NULL, 80, params, &n, &objs);
        CHECK(hr == S_OK, "DevGetObjectsEx params_len=80 hr=0x%08lx", (unsigned long)hr);
        if (objs) fn_free_objs(n, objs);

        n = 0;
        hr = fn_props_ex(3, L"HTREE\\ROOT\\0", 0, 0, NULL, 80, params, &n, &props);
        CHECK(hr == S_OK, "DevGetObjectPropertiesEx params_len=80 hr=0x%08lx", (unsigned long)hr);
        if (props) fn_free_props(n, props);

        HANDLE hq = NULL;
        hr = fn_query_ex(3, 0, 0, NULL, 0, NULL, 80, params, (void *)dummy_dq_cb, NULL, &hq);
        CHECK(hr == S_OK && hq != NULL, "DevCreateObjectQueryEx params_len=80 hr=0x%08lx", (unsigned long)hr);
        if (hq) fn_close(hq);
    }

    /* 5d. devenum.cpp RegisterDeviceNotificationW with dbch_size > 64 KiB */
    {
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"p2_dn", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
        CHECK(hwnd != NULL, "CreateWindowExW(HWND_MESSAGE) err=%lu", (unsigned long)GetLastError());
        if (hwnd) {
            const DWORD big_sz = 70000;
            BYTE *buf = (BYTE *)calloc(1, big_sz);
            DWORD *hdr = (DWORD *)buf;
            hdr[0] = big_sz; /* dbcc_size */
            hdr[1] = 5;      /* DBT_DEVTYP_DEVICEINTERFACE */
            HDEVNOTIFY hn = RegisterDeviceNotificationW(hwnd, buf, DEVICE_NOTIFY_WINDOW_HANDLE);
            CHECK(hn != NULL, "RegisterDeviceNotificationW dbch_size=70000 err=%lu", (unsigned long)GetLastError());
            if (hn) CHECK(UnregisterDeviceNotification(hn), "UnregisterDeviceNotification");
            free(buf);
            DestroyWindow(hwnd);
        }
    }

    /* 5e. devenum.cpp SEH unwind across co-installer AppCall in SetupDiCallClassInstaller & SetupDiDestroyDeviceInfoList */
    {
        HMODULE self = GetModuleHandleA(NULL);
        const char *entry = GetProcAddress(self, "TestRaisingCoInstall") ? "TestRaisingCoInstall"
                          : GetProcAddress(self, "TestRaisingCoInstall@16") ? "TestRaisingCoInstall@16" : NULL;
        CHECK(entry != NULL, "self TestRaisingCoInstall export");
        if (entry) {
            char exe_path[MAX_PATH] = {};
            GetModuleFileNameA(NULL, exe_path, MAX_PATH);
            char spec[MAX_PATH + 64];
            snprintf(spec, sizeof(spec), "%s,%s", exe_path, entry);

            static const GUID test_cls = { 0x1440BEEF, 0xCAFE, 0x4123, { 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 } };
            const char *cls_str = "{1440BEEF-CAFE-4123-8877-665544332211}";
            HKEY hk = NULL;
            LONG rr = RegCreateKeyExA(HKEY_LOCAL_MACHINE,
                                      "SYSTEM\\CurrentControlSet\\Control\\CoDeviceInstallers",
                                      0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL);
            CHECK(rr == 0 && hk != NULL, "RegCreateKeyExA CoDeviceInstallers rr=%ld", rr);
            if (rr == 0 && hk) {
                /* REG_MULTI_SZ: "spec\0\0" */
                char msz[MAX_PATH + 68];
                size_t sl = strlen(spec);
                memcpy(msz, spec, sl);
                msz[sl] = 0;
                msz[sl + 1] = 0;
                RegSetValueExA(hk, cls_str, 0, REG_MULTI_SZ, (const BYTE *)msz, (DWORD)(sl + 2));

                HDEVINFO hdi = SetupDiCreateDeviceInfoList(&test_cls, NULL);
                CHECK(hdi != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
                if (hdi != INVALID_HANDLE_VALUE) {
                    LONG before = g_coinst_hits;
                    CHECK(unwinds(call_class_installer_seh, hdi), "SetupDiCallClassInstaller SEH unwind");
                    CHECK(g_coinst_hits == before + 1, "coinstaller invoked in SetupDiCallClassInstaller");

                    before = g_coinst_hits;
                    CHECK(unwinds(call_destroy_devinfo_seh, hdi), "SetupDiDestroyDeviceInfoList SEH unwind");
                    CHECK(g_coinst_hits == before + 1, "coinstaller invoked in invoke_destroy_private_data");
                }
                RegDeleteValueA(hk, cls_str);
                RegCloseKey(hk);
            }
        }
    }
}

int main(void)
{
    test_gdiplus_tokens();
    test_known_folder_no_auto_create();
    test_crypto_packers();
    test_adsldpc();
    test_cfgmgr_and_devenum();
    if (g_fails) {
        fprintf(stderr, "TEST_P2_BACKLOG_A_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P2_BACKLOG_A_1440 OK\n");
    return 0;
}
