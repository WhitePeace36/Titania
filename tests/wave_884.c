/*
 * tests/wave_884.c: Wave 884 Audit #5 memory-safety & parser hardening regressions
 *   1. RpcMgmtEpEltInqBegin / NextW / NextA / Done: 300 sequential create/free cycles,
 *      stale-handle rejection, and 256-handle cap without evicting live handles.
 *   2. InternetCrackUrlW/A & WinHttpCrackUrl with ICU_DECODE on non-ASCII UTF-16/signed-char
 *      URLs (guards against OOB __ctype_b_loc() reads).
 *   3. CryptImportKey PUBLICKEYBLOB bitlen wraparound + CryptEncrypt OAEP unsigned underflow
 *      on small RSA key (< 42-byte modulus) and oversized plaintext len.
 *   4. CryptQueryObject CERT_QUERY_OBJECT_BLOB with NULL/unreadable pbData and cbData > 0.
 *   5. PFXExportCertStoreEx with non-NUL-terminated CERT_FRIENDLY_NAME_PROP_ID (adjacent to
 *      a PAGE_NOACCESS guard page to catch any unbounded over-read).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=0x%lx)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. RpcMgmtEpEltInq lifecycle & cap ---- */
typedef LONG (WINAPI *pRpcMgmtEpEltInqBegin)(void *, ULONG, void *, ULONG, void *, void **);
typedef LONG (WINAPI *pRpcMgmtEpEltInqDone)(void **);
typedef LONG (WINAPI *pRpcMgmtEpEltInqNextW)(void *, void *, void **, void *, WCHAR **);
typedef LONG (WINAPI *pRpcMgmtEpEltInqNextA)(void *, void *, void **, void *, char **);

static void test_rpc_ep_inq(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!rpc) return;
    pRpcMgmtEpEltInqBegin fnBegin = (pRpcMgmtEpEltInqBegin)GetProcAddress(rpc, "RpcMgmtEpEltInqBegin");
    pRpcMgmtEpEltInqDone fnDone = (pRpcMgmtEpEltInqDone)GetProcAddress(rpc, "RpcMgmtEpEltInqDone");
    pRpcMgmtEpEltInqNextW fnNextW = (pRpcMgmtEpEltInqNextW)GetProcAddress(rpc, "RpcMgmtEpEltInqNextW");
    pRpcMgmtEpEltInqNextA fnNextA = (pRpcMgmtEpEltInqNextA)GetProcAddress(rpc, "RpcMgmtEpEltInqNextA");
    CHECK(fnBegin && fnDone && fnNextW && fnNextA, "RpcMgmtEpEltInq* exports");
    if (!fnBegin || !fnDone || !fnNextW || !fnNextA) return;

    /* 300 sequential create -> next -> done iterations (previously corrupted heap + double-freed at 256) */
    for (int i = 0; i < 300; i++) {
        void *ctx = NULL;
        LONG st = fnBegin(NULL, 0 /* RPC_C_EP_ALL_ELTS */, NULL, 0, NULL, &ctx);
        if (st != 0 || !ctx) {
            CHECK(0, "iter %d Begin failed st=%ld ctx=%p", i, (long)st, ctx);
            break;
        }
        void *b = (void *)(uintptr_t)0x1;
        WCHAR *aw = (WCHAR *)(uintptr_t)0x1;
        st = fnNextW(ctx, NULL, &b, NULL, &aw);
        if (st != 1772 /* RPC_S_NO_MORE_ENTRIES */ || b != NULL || aw != NULL) {
            CHECK(0, "iter %d NextW st=%ld", i, (long)st);
            break;
        }
        void *saved = ctx;
        st = fnDone(&ctx);
        if (st != 0 || ctx != NULL) {
            CHECK(0, "iter %d Done st=%ld ctx=%p", i, (long)st, ctx);
            break;
        }
        if (i == 0) {
            /* Stale handle must be rejected cleanly without UAF/double-free */
            LONG st_next = fnNextA(saved, NULL, NULL, NULL, NULL);
            CHECK(st_next == 87 /* RPC_S_INVALID_ARG */, "stale NextA expected 87 got %ld", (long)st_next);
            void *stale = saved;
            LONG st_done = fnDone(&stale);
            CHECK(st_done == 87 /* RPC_S_INVALID_ARG */, "stale Done expected 87 got %ld", (long)st_done);
        }
    }

    /* Cap behavior: open 256 simultaneously, 257th must return RPC_S_OUT_OF_MEMORY (14) without evicting [0] */
    void *ctxs[256];
    memset(ctxs, 0, sizeof ctxs);
    int opened = 0;
    for (int i = 0; i < 256; i++) {
        LONG st = fnBegin(NULL, 0, NULL, 0, NULL, &ctxs[i]);
        if (st != 0 || !ctxs[i]) {
            CHECK(0, "cap open %d failed st=%ld", i, (long)st);
            break;
        }
        opened++;
    }
    CHECK(opened == 256, "opened 256 ep inq handles (got %d)", opened);

    void *extra = (void *)(uintptr_t)0xdeadbeef;
    LONG st_cap = fnBegin(NULL, 0, NULL, 0, NULL, &extra);
    CHECK(st_cap == 14 /* RPC_S_OUT_OF_MEMORY */ && extra == NULL,
          "257th Begin expected OOM(14) & NULL, got st=%ld ctx=%p", (long)st_cap, extra);

    /* Handle 0 must still be live (not evicted/deleted!) */
    if (opened > 0) {
        LONG st0 = fnNextW(ctxs[0], NULL, NULL, NULL, NULL);
        CHECK(st0 == 1772, "handle 0 still valid at cap, NextW st=%ld", (long)st0);
    }

    for (int i = 0; i < opened; i++) {
        LONG st = fnDone(&ctxs[i]);
        if (st != 0 || ctxs[i] != NULL) {
            CHECK(0, "cap close %d failed st=%ld", i, (long)st);
            break;
        }
    }

    /* After freeing, opening again must succeed */
    void *after = NULL;
    LONG st_after = fnBegin(NULL, 0, NULL, 0, NULL, &after);
    CHECK(st_after == 0 && after != NULL, "post-cap Begin failed st=%ld", (long)st_after);
    if (after) CHECK(fnDone(&after) == 0 && after == NULL, "post-cap Done failed");
}

/* ---- 2. URL parsers non-ASCII ctype safety ---- */
typedef struct {
    DWORD dwStructSize;
    WCHAR *lpszScheme; DWORD dwSchemeLength;
    int nScheme;
    WCHAR *lpszHostName; DWORD dwHostNameLength;
    WORD nPort;
    WCHAR *lpszUserName; DWORD dwUserNameLength;
    WCHAR *lpszPassword; DWORD dwPasswordLength;
    WCHAR *lpszUrlPath; DWORD dwUrlPathLength;
    WCHAR *lpszExtraInfo; DWORD dwExtraInfoLength;
} URL_COMP_W;

typedef struct {
    DWORD dwStructSize;
    char *lpszScheme; DWORD dwSchemeLength;
    int nScheme;
    char *lpszHostName; DWORD dwHostNameLength;
    WORD nPort;
    char *lpszUserName; DWORD dwUserNameLength;
    char *lpszPassword; DWORD dwPasswordLength;
    char *lpszUrlPath; DWORD dwUrlPathLength;
    char *lpszExtraInfo; DWORD dwExtraInfoLength;
} URL_COMP_A;

typedef BOOL (WINAPI *pCrackUrlW)(const WCHAR *, DWORD, DWORD, URL_COMP_W *);
typedef BOOL (WINAPI *pCrackUrlA)(const char *, DWORD, DWORD, URL_COMP_A *);

static void test_url_crack_nonascii(void)
{
    HMODULE inet = LoadLibraryA("wininet.dll");
    HMODULE whttp = LoadLibraryA("winhttp.dll");
    CHECK(inet != NULL && whttp != NULL, "LoadLibrary wininet & winhttp");
    if (!inet || !whttp) return;

    pCrackUrlW fnInetW = (pCrackUrlW)GetProcAddress(inet, "InternetCrackUrlW");
    pCrackUrlA fnInetA = (pCrackUrlA)GetProcAddress(inet, "InternetCrackUrlA");
    pCrackUrlW fnHttpW = (pCrackUrlW)GetProcAddress(whttp, "WinHttpCrackUrl");
    CHECK(fnInetW && fnInetA && fnHttpW, "CrackUrl exports");
    if (!fnInetW || !fnInetA || !fnHttpW) return;

    /* UTF-16 URL with non-ASCII percent sequence: L"http://host/%\xFFFF\xFFFF" */
    static const WCHAR url_pct[] = { 'h','t','t','p',':','/','/','h','o','s','t','/','%', 0xFFFF, 0xFFFF, 0 };
    static const WCHAR url_bad_scheme[] = { 0xFFFF, ':', '/', '/', 'h','o','s','t', 0 };
    WCHAR host[64], path[64];
    URL_COMP_W uc;

    /* InternetCrackUrlW with ICU_DECODE */
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
    CHECK(fnInetW(url_pct, 0, 0x10000000u /* ICU_DECODE */, &uc), "InternetCrackUrlW non-ASCII pct");
    CHECK(uc.dwUrlPathLength == 4 && path[0] == '/' && path[1] == '%' && path[2] == 0xFFFF && path[3] == 0xFFFF,
          "InternetCrackUrlW preserved non-ASCII pct (len=%lu)", (unsigned long)uc.dwUrlPathLength);

    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    SetLastError(0);
    CHECK(fnInetW(url_bad_scheme, 0, 0, &uc) && uc.nScheme == -1 && !wcscmp(host, L"host"),
          "InternetCrackUrlW non-ASCII scheme -> UNKNOWN (Win11 26100, wave_884:179)");

    /* WinHttpCrackUrl with ICU_DECODE */
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 64;
    CHECK(fnHttpW(url_pct, 0, 0x10000000u /* ICU_DECODE */, &uc), "WinHttpCrackUrl non-ASCII pct");
    CHECK(uc.dwUrlPathLength == 4 && path[0] == '/' && path[1] == '%' && path[2] == 0xFFFF && path[3] == 0xFFFF,
          "WinHttpCrackUrl preserved non-ASCII pct (len=%lu)", (unsigned long)uc.dwUrlPathLength);

    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 64;
    SetLastError(0);
    CHECK(!fnHttpW(url_bad_scheme, 0, 0, &uc), "WinHttpCrackUrl non-ASCII scheme fails cleanly");

    /* InternetCrackUrlA with negative signed char bytes */
    char hostA[64], pathA[64];
    URL_COMP_A uca;
    memset(&uca, 0, sizeof uca);
    uca.dwStructSize = sizeof uca;
    uca.lpszHostName = hostA; uca.dwHostNameLength = 64;
    uca.lpszUrlPath = pathA; uca.dwUrlPathLength = 64;
    CHECK(fnInetA("http://host/%\xFF\xFF", 0, 0x10000000u, &uca), "InternetCrackUrlA negative char pct");
    CHECK(uca.dwUrlPathLength == 4 && (unsigned char)pathA[2] == 0xFF && (unsigned char)pathA[3] == 0xFF,
          "InternetCrackUrlA preserved negative char pct");

    memset(&uca, 0, sizeof uca);
    uca.dwStructSize = sizeof uca;
    uca.lpszHostName = hostA; uca.dwHostNameLength = 64;
    CHECK(fnInetA("\xFF://host", 0, 0, &uca) && uca.nScheme == -1 && !strcmp(hostA, "host"),
          "InternetCrackUrlA non-ASCII scheme -> UNKNOWN (Win11 26100, wave_884:210)");
}

/* ---- 3. CryptEncrypt OAEP underflow & rsa_from_pubkeyblob bitlen wrap ---- */
typedef BOOL (WINAPI *pCryptAcquireContextW)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
typedef BOOL (WINAPI *pCryptReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *pCryptGenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pCryptImportKey)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pCryptDestroyKey)(ULONG_PTR);
typedef BOOL (WINAPI *pCryptEncrypt)(ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);

static void test_capi_rsa_bounds(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32.dll)");
    if (!adv) return;
    pCryptAcquireContextW fnAcq = (pCryptAcquireContextW)GetProcAddress(adv, "CryptAcquireContextW");
    pCryptReleaseContext fnRel = (pCryptReleaseContext)GetProcAddress(adv, "CryptReleaseContext");
    pCryptGenKey fnGen = (pCryptGenKey)GetProcAddress(adv, "CryptGenKey");
    pCryptImportKey fnImp = (pCryptImportKey)GetProcAddress(adv, "CryptImportKey");
    pCryptDestroyKey fnDes = (pCryptDestroyKey)GetProcAddress(adv, "CryptDestroyKey");
    pCryptEncrypt fnEnc = (pCryptEncrypt)GetProcAddress(adv, "CryptEncrypt");
    CHECK(fnAcq && fnRel && fnGen && fnImp && fnDes && fnEnc, "CryptoAPI exports");
    if (!fnAcq || !fnRel || !fnGen || !fnImp || !fnDes || !fnEnc) return;

    ULONG_PTR prov = 0;
    CHECK(fnAcq(&prov, NULL, NULL, 1 /* PROV_RSA_FULL */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */),
          "CryptAcquireContextW verify");
    if (!prov) return;

    /* 3a. Crafted PUBLICKEYBLOB with bitlen = 0xFFFFFFF9 (wraps (bits+7)/8 to 0) */
    BYTE bad_blob[24];
    memset(bad_blob, 0, sizeof bad_blob);
    bad_blob[0] = 6; /* PUBLICKEYBLOB */
    bad_blob[1] = 2; /* CUR_BLOB_VERSION */
    DWORD alg = 0xA400u /* CALG_RSA_KEYX */, magic = 0x31415352u /* RSA1 */, bits = 0xFFFFFFF9u, exp = 65537u;
    memcpy(bad_blob + 4, &alg, 4);
    memcpy(bad_blob + 8, &magic, 4);
    memcpy(bad_blob + 12, &bits, 4);
    memcpy(bad_blob + 16, &exp, 4);
    ULONG_PTR bad_k = 0;
    SetLastError(0);
    CHECK(!fnImp(prov, bad_blob, sizeof bad_blob, 0, 0, &bad_k) && GetLastError() == 0x80090005u /* NTE_BAD_DATA */,
          "CryptImportKey wrapped bitlen rejected (gle=0x%lx)", (unsigned long)GetLastError());

    /* 3b. Small 256-bit (32-byte < 42) RSA public key + CRYPT_OAEP -> NTE_BAD_LEN (not unsigned underflow!) */
    BYTE small_blob[20 + 32];
    memset(small_blob, 0, sizeof small_blob);
    small_blob[0] = 6; small_blob[1] = 2;
    bits = 256u;
    memcpy(small_blob + 4, &alg, 4);
    memcpy(small_blob + 8, &magic, 4);
    memcpy(small_blob + 12, &bits, 4);
    memcpy(small_blob + 16, &exp, 4);
    small_blob[20] = 0x01;       /* odd LSB (little-endian) */
    small_blob[20 + 31] = 0xC1;  /* high bit set -> 256-bit modulus */
    ULONG_PTR small_k = 0;
    if (fnImp(prov, small_blob, sizeof small_blob, 0, 0, &small_k) && small_k) {
        BYTE buf[64];
        memset(buf, 0x41, sizeof buf);
        DWORD len = 1;
        SetLastError(0);
        CHECK(!fnEnc(small_k, 0, TRUE, 0x40u /* CRYPT_OAEP */, buf, &len, sizeof buf) &&
              GetLastError() == 0x80090004u /* NTE_BAD_LEN */,
              "CryptEncrypt OAEP on 256-bit key rejected with NTE_BAD_LEN (gle=0x%lx)", (unsigned long)GetLastError());
        len = 100;
        SetLastError(0);
        CHECK(!fnEnc(small_k, 0, TRUE, 0x40u, buf, &len, sizeof buf) &&
              GetLastError() == 0x80090004u,
              "CryptEncrypt OAEP len=100 on 256-bit key rejected with NTE_BAD_LEN");
        fnDes(small_k);
    }

    /* 3c. 512-bit RSA key (ml = 64): OAEP max is 22 bytes; len=23 must fail with NTE_BAD_LEN */
    ULONG_PTR k512 = 0;
    CHECK(fnGen(prov, 1 /* AT_KEYEXCHANGE */, (512u << 16), &k512) && k512, "CryptGenKey 512-bit");
    if (k512) {
        BYTE buf[64];
        memset(buf, 0x42, sizeof buf);
        DWORD len = 23;
        SetLastError(0);
        CHECK(!fnEnc(k512, 0, TRUE, 0x40u /* CRYPT_OAEP */, buf, &len, sizeof buf) &&
              GetLastError() == 0x80090004u /* NTE_BAD_LEN */,
              "CryptEncrypt OAEP oversized len=23 on 512-bit key -> NTE_BAD_LEN");
        len = 22;
        CHECK(fnEnc(k512, 0, TRUE, 0x40u /* CRYPT_OAEP */, buf, &len, sizeof buf) && len == 64,
              "CryptEncrypt OAEP len=22 on 512-bit key succeeds (len=%lu)", (unsigned long)len);
        fnDes(k512);
    }

    fnRel(prov, 0);
}

/* ---- 4. CryptQueryObject bad BLOB + 5. PFXExportCertStoreEx unterminated friendly name ---- */
typedef struct { DWORD cbData; BYTE *pbData; } CRYPT_BLOB_;
typedef struct {
    WCHAR *pwszContainerName;
    WCHAR *pwszProvName;
    DWORD dwProvType;
    DWORD dwFlags;
    DWORD cProvParam;
    void *rgProvParam;
    DWORD dwKeySpec;
} KEY_PROV_INFO_;

typedef BOOL (WINAPI *pCryptQueryObject)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
typedef BOOL (WINAPI *pCertStrToNameW)(DWORD, const WCHAR *, DWORD, void *, BYTE *, DWORD *, const WCHAR **);
typedef const void *(WINAPI *pCertCreateSelfSignCertificate)(ULONG_PTR, const CRYPT_BLOB_ *, DWORD, const KEY_PROV_INFO_ *, void *, void *, void *, void *);
typedef BOOL (WINAPI *pCertFreeCertificateContext)(const void *);
typedef BOOL (WINAPI *pCertSetCertificateContextProperty)(const void *, DWORD, DWORD, const void *);
typedef void *(WINAPI *pCertOpenStore)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
typedef BOOL (WINAPI *pCertAddCertificateContextToStore)(void *, const void *, DWORD, const void **);
typedef BOOL (WINAPI *pCertCloseStore)(void *, DWORD);
typedef BOOL (WINAPI *pPFXExportCertStoreEx)(void *, CRYPT_BLOB_ *, const WCHAR *, void *, DWORD);
typedef BOOL (WINAPI *pPFXIsPFXBlob)(CRYPT_BLOB_ *);

static void test_crypt32_safety(void)
{
    HMODULE cr = LoadLibraryA("crypt32.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(cr != NULL && adv != NULL, "LoadLibrary crypt32 & advapi32");
    if (!cr || !adv) return;

    pCryptQueryObject fnQuery = (pCryptQueryObject)GetProcAddress(cr, "CryptQueryObject");
    pCertStrToNameW fnStrToName = (pCertStrToNameW)GetProcAddress(cr, "CertStrToNameW");
    pCertCreateSelfSignCertificate fnSelf = (pCertCreateSelfSignCertificate)GetProcAddress(cr, "CertCreateSelfSignCertificate");
    pCertFreeCertificateContext fnFreeCert = (pCertFreeCertificateContext)GetProcAddress(cr, "CertFreeCertificateContext");
    pCertSetCertificateContextProperty fnSetProp = (pCertSetCertificateContextProperty)GetProcAddress(cr, "CertSetCertificateContextProperty");
    pCertOpenStore fnOpenStore = (pCertOpenStore)GetProcAddress(cr, "CertOpenStore");
    pCertAddCertificateContextToStore fnAddCert = (pCertAddCertificateContextToStore)GetProcAddress(cr, "CertAddCertificateContextToStore");
    pCertCloseStore fnCloseStore = (pCertCloseStore)GetProcAddress(cr, "CertCloseStore");
    pPFXExportCertStoreEx fnPfxExport = (pPFXExportCertStoreEx)GetProcAddress(cr, "PFXExportCertStoreEx");
    pPFXIsPFXBlob fnPfxIs = (pPFXIsPFXBlob)GetProcAddress(cr, "PFXIsPFXBlob");
    pCryptAcquireContextW fnAcq = (pCryptAcquireContextW)GetProcAddress(adv, "CryptAcquireContextW");
    pCryptReleaseContext fnRel = (pCryptReleaseContext)GetProcAddress(adv, "CryptReleaseContext");
    pCryptGenKey fnGen = (pCryptGenKey)GetProcAddress(adv, "CryptGenKey");
    pCryptDestroyKey fnDes = (pCryptDestroyKey)GetProcAddress(adv, "CryptDestroyKey");
    CHECK(fnQuery && fnStrToName && fnSelf && fnFreeCert && fnSetProp && fnOpenStore &&
          fnAddCert && fnCloseStore && fnPfxExport && fnPfxIs && fnAcq && fnRel && fnGen && fnDes,
          "crypt32/advapi32 exports");
    if (!fnQuery || !fnStrToName || !fnSelf || !fnFreeCert || !fnSetProp || !fnOpenStore ||
        !fnAddCert || !fnCloseStore || !fnPfxExport || !fnPfxIs || !fnAcq || !fnRel || !fnGen || !fnDes)
        return;

    /* 4. CryptQueryObject CERT_QUERY_OBJECT_BLOB with NULL / unreadable pbData */
    CRYPT_BLOB_ null_blob = { 64, NULL };
    SetLastError(0);
    CHECK(!fnQuery(2 /* CERT_QUERY_OBJECT_BLOB */, &null_blob, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == 0x80070057u /* E_INVALIDARG */,
          "CryptQueryObject NULL pbData cbData=64 -> E_INVALIDARG (gle=0x%lx)", (unsigned long)GetLastError());

    CRYPT_BLOB_ bad_ptr_blob = { 64, (BYTE *)(uintptr_t)0x1234 };
    SetLastError(0);
    CHECK(!fnQuery(2, &bad_ptr_blob, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == 0x80070057u,
          "CryptQueryObject bad pbData cbData=64 -> E_INVALIDARG");

    SetLastError(0);
    CHECK(!fnQuery(2, (const void *)(uintptr_t)0x1234, 0x3FFEu, 0xEu, 0, NULL, NULL, NULL, NULL, NULL, NULL) &&
          GetLastError() == 0x80070057u,
          "CryptQueryObject bad BLOB ptr -> E_INVALIDARG");

    /* 5. PFXExportCertStoreEx with non-NUL-terminated CERT_FRIENDLY_NAME_PROP_ID right before a guard page */
    WCHAR cont[] = L"TitaniaWave884PfxTest";
    WCHAR pname[] = L"Microsoft Enhanced Cryptographic Provider v1.0";
    fnAcq(NULL, cont, pname, 1, 0x10u /* CRYPT_DELETEKEYSET */);
    ULONG_PTR prov = 0;
    CHECK(fnAcq(&prov, cont, pname, 1, 8u /* CRYPT_NEWKEYSET */) && prov, "CryptAcquireContextW NEWKEYSET");
    if (!prov) return;

    ULONG_PTR key = 0;
    CHECK(fnGen(prov, 1 /* AT_KEYEXCHANGE */, (1024u << 16) | 1u /* CRYPT_EXPORTABLE */, &key) && key,
          "CryptGenKey 1024 exportable");
    if (key) fnDes(key);

    BYTE subj_buf[256];
    DWORD subj_len = sizeof subj_buf;
    CHECK(fnStrToName(1 /* X509_ASN_ENCODING */, L"CN=Wave884", 3 /* CERT_X500_NAME_STR */, NULL, subj_buf, &subj_len, NULL),
          "CertStrToNameW");
    CRYPT_BLOB_ subj = { subj_len, subj_buf };
    KEY_PROV_INFO_ kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = pname;
    kpi.dwProvType = 1;
    kpi.dwKeySpec = 1;

    const void *cert = fnSelf(0, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (cert) {
        /* Place 4 non-NUL-terminated WCHARs right at end of a readable page before PAGE_NOACCESS */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "guard PAGE_NOACCESS");
            WCHAR *unterm = (WCHAR *)(pages + 0x1000 - 4 * sizeof(WCHAR));
            unterm[0] = 'W'; unterm[1] = '8'; unterm[2] = '8'; unterm[3] = '4';
            CRYPT_BLOB_ fn_blob = { 4 * sizeof(WCHAR), (BYTE *)unterm };
            CHECK(fnSetProp(cert, 11 /* CERT_FRIENDLY_NAME_PROP_ID */, 0, &fn_blob),
                  "CertSetCertificateContextProperty friendly name");

            void *store = fnOpenStore((const char *)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(store != NULL, "CertOpenStore MEMORY");
            if (store) {
                CHECK(fnAddCert(store, cert, 3 /* CERT_STORE_ADD_ALWAYS */, NULL), "CertAddCertificateContextToStore");
                CRYPT_BLOB_ pfx = { 0, NULL };
                CHECK(fnPfxExport(store, &pfx, L"pw123", NULL, 4 /* EXPORT_PRIVATE_KEYS */) && pfx.cbData > 0,
                      "PFXExportCertStoreEx size query (cb=%lu)", (unsigned long)pfx.cbData);
                if (pfx.cbData > 0) {
                    pfx.pbData = (BYTE *)malloc(pfx.cbData);
                    CHECK(pfx.pbData && fnPfxExport(store, &pfx, L"pw123", NULL, 4) && fnPfxIs(&pfx),
                          "PFXExportCertStoreEx fill + PFXIsPFXBlob");
                    free(pfx.pbData);
                }
                fnCloseStore(store, 0);
            }
            VirtualFree(pages, 0, MEM_RELEASE);
        }
        fnFreeCert(cert);
    }
    fnRel(prov, 0);
    fnAcq(NULL, cont, pname, 1, 0x10u /* CRYPT_DELETEKEYSET */);
}

int main(void)
{
    test_rpc_ep_inq();
    test_url_crack_nonascii();
    test_capi_rsa_bounds();
    test_crypt32_safety();
    if (g_fail) {
        fprintf(stderr, "WAVE_884 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_884 OK\n");
    return 0;
}
