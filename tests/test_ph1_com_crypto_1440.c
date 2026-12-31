/*
 * Dual-arch regression test for PerfHunt 1 COM / Crypto / Schannel / WMI / MSXML / RPC / WinRT / Security
 * P1/P2 fixes (PH1-COM-01..06, PH1-COM-08..17):
 *   1. PH1-COM-01: CNG BCryptHash / BCryptHashData / reusable HMAC / AES-CMAC vectors & MT stress
 *   2. PH1-COM-02/03: CAPI cached EVP_CIPHER_CTX (AES/DES/3DES/3DES_112/RC2 ECB/CBC/CFB8) +
 *                     CryptReleaseContext per-provider orphan hash cleanup & MT stress
 *   3. PH1-COM-04/14: Crypt32 cert_idx / subj_idx / atomic archived flag / CertFindCertificateInStore /
 *                     CertGetCertificateChain (negative physical_shared cache & authroot hash index)
 *   4. PH1-COM-05: WinTrust CryptCATAdminEnumCatalogFromHash cached index
 *   5. PH1-COM-06: WMI cached DMI/SMBIOS/PCI + Win32_Process / Win32_OperatingSystem SELECT/WHERE pushdown
 *   6. PH1-COM-08: Schannel/NTLM cached EVP_MAC_CTX & EVP_CIPHER_CTX across 50 packet roundtrips
 *   7. PH1-COM-09/10: MSXML sharded wrappers (4 threads) + O(N) removeNext/removeAll + cached matches()
 *   8. PH1-COM-11/16: WinRT O(1) RoGetActivationFactory + per-doc XML lock & O(N) GetXml/InnerText + MT
 *   9. PH1-COM-12: RPC sharded g_rpc_bufs + off-lock RpcServerUseProtseqEpW
 *  10. PH1-COM-13: JScript sharded g_live_sd_shards across concurrent threads
 *  11. PH1-COM-15: Security self_thr_sds atomic fast-path + per-object tt_obj_lock SD reads/writes
 */
#define COBJMACROS
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <sspi.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <msxml2.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ---- 1. PH1-COM-01: CNG BCryptHash / BCryptHashData / reusable HMAC / AES-CMAC ---- */

typedef NTSTATUS (WINAPI *pBCryptOpenAlgorithmProvider)(void **, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *pBCryptCloseAlgorithmProvider)(void *, ULONG);
typedef NTSTATUS (WINAPI *pBCryptCreateHash)(void *, void **, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pBCryptHashData)(void *, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pBCryptFinishHash)(void *, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pBCryptDestroyHash)(void *);
typedef NTSTATUS (WINAPI *pBCryptHash)(void *, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);

static pBCryptHash fn_BCryptHash;
static pBCryptOpenAlgorithmProvider fn_BCryptOpenAlg;
static pBCryptCloseAlgorithmProvider fn_BCryptCloseAlg;
static pBCryptCreateHash fn_BCryptCreateHash;
static pBCryptHashData fn_BCryptHashData;
static pBCryptFinishHash fn_BCryptFinishHash;
static pBCryptDestroyHash fn_BCryptDestroyHash;

static DWORD WINAPI cng_mt_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    /* RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?" */
    static const BYTE key[] = "Jefe";
    static const BYTE msg[] = "what do ya want for nothing?";
    static const BYTE exp_hmac[32] = {
        0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
        0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43
    };
    /* NIST SHA-256("abc") */
    static const BYTE exp_sha[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    for (int i = 0; i < 64; i++) {
        BYTE out[32];
        NTSTATUS st = fn_BCryptHash((void *)(uintptr_t)0xb1 /* HMAC-SHA256 */, (PUCHAR)key, 4, (PUCHAR)msg, 28, out, 32);
        CHECK(st == 0 && memcmp(out, exp_hmac, 32) == 0, "MT BCryptHash HMAC-SHA256 thr=%d i=%d st=0x%lx", id, i, (unsigned long)st);
        st = fn_BCryptHash((void *)(uintptr_t)0x41 /* SHA256 */, NULL, 0, (PUCHAR)"abc", 3, out, 32);
        CHECK(st == 0 && memcmp(out, exp_sha, 32) == 0, "MT BCryptHash SHA256 thr=%d i=%d st=0x%lx", id, i, (unsigned long)st);
    }
    return 0;
}

static void test_ph1_com_01_cng(void)
{
    HMODULE m = LoadLibraryA("bcrypt.dll");
    CHECK(m != NULL, "LoadLibrary bcrypt.dll");
    if (!m) return;
    fn_BCryptOpenAlg = (pBCryptOpenAlgorithmProvider)GetProcAddress(m, "BCryptOpenAlgorithmProvider");
    fn_BCryptCloseAlg = (pBCryptCloseAlgorithmProvider)GetProcAddress(m, "BCryptCloseAlgorithmProvider");
    fn_BCryptCreateHash = (pBCryptCreateHash)GetProcAddress(m, "BCryptCreateHash");
    fn_BCryptHashData = (pBCryptHashData)GetProcAddress(m, "BCryptHashData");
    fn_BCryptFinishHash = (pBCryptFinishHash)GetProcAddress(m, "BCryptFinishHash");
    fn_BCryptDestroyHash = (pBCryptDestroyHash)GetProcAddress(m, "BCryptDestroyHash");
    fn_BCryptHash = (pBCryptHash)GetProcAddress(m, "BCryptHash");
    CHECK(fn_BCryptHash && fn_BCryptCreateHash && fn_BCryptHashData && fn_BCryptFinishHash, "bcrypt exports");
    if (!fn_BCryptHash) return;

    /* RFC 4231 Test Case 6: 131-byte key (0xaa) > 64B block size -> tests long-key path */
    BYTE long_key[131];
    memset(long_key, 0xaa, sizeof long_key);
    static const BYTE tc6_msg[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    static const BYTE tc6_exp[32] = {
        0x60,0xe4,0x31,0x59,0x1e,0xe0,0xb6,0x7f,0x0d,0x8a,0x26,0xaa,0xcb,0xf5,0xb7,0x7f,
        0x8e,0x0b,0xc6,0x21,0x37,0x28,0xc5,0x14,0x05,0x46,0x04,0x0f,0x0e,0xe3,0x7f,0x54
    };
    BYTE out[64];
    NTSTATUS st = fn_BCryptHash((void *)(uintptr_t)0xb1, long_key, sizeof long_key,
                                (PUCHAR)tc6_msg, sizeof(tc6_msg) - 1, out, 32);
    CHECK(st == 0 && memcmp(out, tc6_exp, 32) == 0, "BCryptHash RFC4231 TC6 st=0x%lx", (unsigned long)st);

    /* Multi-chunk (>4096 bytes) plain hash & reusable HMAC */
    BYTE big[5000];
    for (int i = 0; i < (int)sizeof big; i++) big[i] = (BYTE)(i * 31 + 7);
    BYTE h_oneshot[32], h_stream[32];
    st = fn_BCryptHash((void *)(uintptr_t)0x41, NULL, 0, big, sizeof big, h_oneshot, 32);
    CHECK(st == 0, "BCryptHash 5000B st=0x%lx", (unsigned long)st);
    void *hh = NULL;
    st = fn_BCryptCreateHash((void *)(uintptr_t)0x41, &hh, NULL, 0, NULL, 0, 0);
    CHECK(st == 0 && hh != NULL, "BCryptCreateHash SHA256");
    if (hh) {
        CHECK(fn_BCryptHashData(hh, big, 17, 0) == 0, "BCryptHashData 17B");
        CHECK(fn_BCryptHashData(hh, big + 17, sizeof(big) - 17, 0) == 0, "BCryptHashData rest");
        CHECK(fn_BCryptFinishHash(hh, h_stream, 32, 0) == 0, "BCryptFinishHash");
        CHECK(memcmp(h_oneshot, h_stream, 32) == 0, "5000B one-shot vs streaming SHA256");
        fn_BCryptDestroyHash(hh);
    }

    /* Reusable HMAC handle (BCRYPT_HASH_REUSABLE_FLAG = 0x20) */
    void *alg = NULL;
    st = fn_BCryptOpenAlg(&alg, L"SHA256", NULL, 0x08 | 0x20);
    CHECK(st == 0 && alg != NULL, "BCryptOpenAlg reusable HMAC");
    if (alg) {
        void *rh = NULL;
        st = fn_BCryptCreateHash(alg, &rh, NULL, 0, long_key, sizeof long_key, 0x20);
        CHECK(st == 0 && rh != NULL, "BCryptCreateHash reusable HMAC");
        if (rh) {
            for (int r = 0; r < 50; r++) {
                CHECK(fn_BCryptHashData(rh, (PUCHAR)tc6_msg, sizeof(tc6_msg) - 1, 0) == 0, "reusable HashData r=%d", r);
                CHECK(fn_BCryptFinishHash(rh, out, 32, 0) == 0, "reusable FinishHash r=%d", r);
                CHECK(memcmp(out, tc6_exp, 32) == 0, "reusable HMAC digest r=%d", r);
            }
            fn_BCryptDestroyHash(rh);
        }
        fn_BCryptCloseAlg(alg, 0);
    }

    /* AES-CMAC (RFC 4493 Example 1: 16B key, empty msg -> bb1d6929e95937287fa37d129b756746) */
    static const BYTE cmac_key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const BYTE cmac_exp[16] = {
        0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46
    };
    for (int i = 0; i < 4; i++) {
        st = fn_BCryptHash((void *)(uintptr_t)0x101 /* AES-CMAC */, (PUCHAR)cmac_key, 16, NULL, 0, out, 16);
        CHECK(st == 0 && memcmp(out, cmac_exp, 16) == 0, "AES-CMAC i=%d st=0x%lx", i, (unsigned long)st);
    }

    /* Multi-threaded TLS cache stress */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, cng_mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ---- 2. PH1-COM-02 & PH1-COM-03: CAPI cached EVP_CIPHER_CTX + CFB8 + CryptReleaseContext ---- */

struct PlainBlob {
    BLOBHEADER hdr;
    DWORD cbKey;
    BYTE key[32];
};

static HCRYPTKEY import_plain_key(HCRYPTPROV prov, ALG_ID alg, const BYTE *k, DWORD klen)
{
    struct PlainBlob b;
    memset(&b, 0, sizeof b);
    b.hdr.bType = PLAINTEXTKEYBLOB;
    b.hdr.bVersion = CUR_BLOB_VERSION;
    b.hdr.aiKeyAlg = alg;
    b.cbKey = klen;
    memcpy(b.key, k, klen);
    HCRYPTKEY hk = 0;
    CHECK(CryptImportKey(prov, (const BYTE *)&b, (DWORD)(sizeof(BLOBHEADER) + sizeof(DWORD) + klen), 0, 0, &hk),
          "CryptImportKey alg=0x%x err=%lu", (unsigned)alg, (unsigned long)GetLastError());
    return hk;
}

static DWORD WINAPI capi_mt_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) {
        HCRYPTPROV p = 0;
        if (!CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            CHECK(0, "MT CryptAcquireContextW failed");
            return 1;
        }
        HCRYPTHASH h1 = 0, h2 = 0;
        CHECK(CryptCreateHash(p, CALG_SHA_256, 0, 0, &h1), "MT CryptCreateHash 1");
        CHECK(CryptCreateHash(p, CALG_SHA_256, 0, 0, &h2), "MT CryptCreateHash 2");
        CHECK(CryptHashData(h1, (const BYTE *)"hello", 5, 0), "MT CryptHashData");
        CHECK(CryptDestroyHash(h1), "MT CryptDestroyHash 1");
        /* Intentionally leave h2 orphaned on half the iterations */
        if (i & 1) CHECK(CryptDestroyHash(h2), "MT CryptDestroyHash 2");
        CHECK(CryptReleaseContext(p, 0), "MT CryptReleaseContext");
        if (!(i & 1)) {
            CHECK(!CryptHashData(h2, (const BYTE *)"x", 1, 0), "orphaned hash should be invalid after CryptReleaseContext");
        }
    }
    return 0;
}

static void test_ph1_com_02_03_capi(void)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT), "CryptAcquireContextW");
    if (!prov) return;

    static const BYTE key32[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const BYTE iv16[16] = {
        0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf
    };
    const struct { ALG_ID alg; DWORD klen; } cases[] = {
        { CALG_AES_128, 16 }, { CALG_AES_192, 24 }, { CALG_AES_256, 32 },
        { CALG_DES, 8 }, { CALG_3DES_112, 16 }, { CALG_3DES, 24 }, { CALG_RC2, 16 },
    };
    const DWORD modes[] = { CRYPT_MODE_CBC, CRYPT_MODE_ECB, CRYPT_MODE_CFB };
    BYTE pt[64];
    for (int i = 0; i < (int)sizeof pt; i++) pt[i] = (BYTE)(i ^ 0x5a);

    for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        HCRYPTKEY hk = import_plain_key(prov, cases[ci].alg, key32, cases[ci].klen);
        if (!hk) continue;
        for (size_t mi = 0; mi < sizeof(modes) / sizeof(modes[0]); mi++) {
            DWORD mode = modes[mi];
            CHECK(CryptSetKeyParam(hk, KP_MODE, (const BYTE *)&mode, 0), "SetKeyParam KP_MODE alg=0x%x mode=%lu", (unsigned)cases[ci].alg, (unsigned long)mode);
            CHECK(CryptSetKeyParam(hk, KP_IV, iv16, 0), "SetKeyParam KP_IV");
            /* Run multiple calls to exercise cached EVP_CIPHER_CTX reuse + chaining + final reset */
            for (int iter = 0; iter < 3; iter++) {
                BYTE buf[128];
                memcpy(buf, pt, 48);
                DWORD len1 = 16, len2 = 32;
                CHECK(CryptEncrypt(hk, 0, FALSE, 0, buf, &len1, sizeof buf), "CryptEncrypt part1 alg=0x%x mode=%lu", (unsigned)cases[ci].alg, (unsigned long)mode);
                CHECK(CryptEncrypt(hk, 0, TRUE, 0, buf + len1, &len2, sizeof(buf) - len1), "CryptEncrypt part2 alg=0x%x mode=%lu", (unsigned)cases[ci].alg, (unsigned long)mode);
                DWORD tot = len1 + len2;
                DWORD dlen = tot;
                CHECK(CryptDecrypt(hk, 0, TRUE, 0, buf, &dlen), "CryptDecrypt alg=0x%x mode=%lu err=%lu", (unsigned)cases[ci].alg, (unsigned long)mode, (unsigned long)GetLastError());
                CHECK(dlen == 48 && memcmp(buf, pt, 48) == 0, "CAPI roundtrip mismatch alg=0x%x mode=%lu", (unsigned)cases[ci].alg, (unsigned long)mode);
            }
            /* Verify cached ctx stays clean after a bad-padding decrypt error */
            if (cases[ci].alg == CALG_AES_128 && (mode == CRYPT_MODE_ECB || mode == CRYPT_MODE_CBC)) {
                BYTE bad[32], okbuf[64];
                memset(bad, 0xff, sizeof bad);
                DWORD blen = 32;
                CHECK(!CryptDecrypt(hk, 0, TRUE, 0, bad, &blen), "bad padding CryptDecrypt must fail mode=%lu", (unsigned long)mode);
                memcpy(okbuf, pt, 32);
                DWORD elen = 32;
                CHECK(CryptEncrypt(hk, 0, TRUE, 0, okbuf, &elen, sizeof okbuf), "post-error CryptEncrypt mode=%lu", (unsigned long)mode);
                DWORD dlen2 = elen;
                CHECK(CryptDecrypt(hk, 0, TRUE, 0, okbuf, &dlen2) && dlen2 == 32 && memcmp(okbuf, pt, 32) == 0,
                      "post-error CryptDecrypt recovery mode=%lu", (unsigned long)mode);
            }
        }
        /* For RC2, verify KP_EFFECTIVE_KEYLEN invalidates cached ctx */
        if (cases[ci].alg == CALG_RC2) {
            DWORD mode = CRYPT_MODE_CBC;
            DWORD eb1 = 64, eb2 = 128;
            BYTE c1[64], c2[64];
            DWORD l1 = 16, l2 = 16;
            memcpy(c1, pt, 16); memcpy(c2, pt, 16);
            CHECK(CryptSetKeyParam(hk, KP_MODE, (const BYTE *)&mode, 0), "RC2 mode");
            CHECK(CryptSetKeyParam(hk, KP_IV, iv16, 0), "RC2 iv");
            CHECK(CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (const BYTE *)&eb1, 0), "RC2 eff 64");
            CHECK(CryptEncrypt(hk, 0, TRUE, 0, c1, &l1, sizeof c1), "RC2 enc 64");
            CHECK(CryptSetKeyParam(hk, KP_EFFECTIVE_KEYLEN, (const BYTE *)&eb2, 0), "RC2 eff 128");
            CHECK(CryptEncrypt(hk, 0, TRUE, 0, c2, &l2, sizeof c2), "RC2 enc 128");
            CHECK(memcmp(c1, c2, l1) != 0, "RC2 KP_EFFECTIVE_KEYLEN must invalidate cached EVP_CIPHER_CTX");
        }
        CryptDestroyKey(hk);
    }

    /* Orphan hash reap on CryptReleaseContext + MT stress */
    HCRYPTHASH orphan = 0;
    CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &orphan), "CreateHash orphan");
    CHECK(CryptReleaseContext(prov, 0), "ReleaseContext with orphan");
    CHECK(!CryptHashData(orphan, (const BYTE *)"abc", 3, 0), "orphan hash must fail after CryptReleaseContext");

    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, capi_mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ---- 3. PH1-COM-04 & PH1-COM-14: Crypt32 cert_idx / subj_idx / archived / chain ---- */

static PCCERT_CONTEXT make_self_cert(LPCWSTR x500)
{
    BYTE name_der[256];
    DWORD name_cb = sizeof name_der;
    if (!CertStrToNameW(X509_ASN_ENCODING, x500, CERT_X500_NAME_STR, NULL, name_der, &name_cb, NULL)) return NULL;
    CERT_NAME_BLOB subj = { name_cb, name_der };
    return CertCreateSelfSignCertificate(0, &subj, CERT_CREATE_SELFSIGN_NO_SIGN, NULL, NULL, NULL, NULL, NULL);
}

static void test_ph1_com_04_14_crypt32(void)
{
    HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE m1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE m2 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(coll && m1 && m2, "open stores");
    if (!coll || !m1 || !m2) return;
    CHECK(CertAddStoreToCollection(coll, m1, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 10), "add m1");
    CHECK(CertAddStoreToCollection(coll, m2, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 5), "add m2");

    PCCERT_CONTEXT c1 = make_self_cert(L"CN=PH1-Alpha");
    PCCERT_CONTEXT c2 = make_self_cert(L"CN=PH1-Beta");
    PCCERT_CONTEXT c3 = make_self_cert(L"CN=PH1-Alpha"); /* duplicate subject in sibling m2 */
    CHECK(c1 && c2 && c3, "create self-signed test certs");
    if (c1 && c2 && c3) {
        PCCERT_CONTEXT s1 = NULL, s2 = NULL, s3 = NULL;
        CHECK(CertAddCertificateContextToStore(m1, c1, CERT_STORE_ADD_ALWAYS, &s1), "add c1");
        CHECK(CertAddCertificateContextToStore(m1, c2, CERT_STORE_ADD_ALWAYS, &s2), "add c2");
        CHECK(CertAddCertificateContextToStore(m2, c3, CERT_STORE_ADD_ALWAYS, &s3), "add c3");

        /* CERT_FIND_SHA1_HASH via cert_idx on SK_COLLECTION */
        BYTE sha[20]; DWORD shalen = 20;
        CHECK(CertGetCertificateContextProperty(c2, CERT_SHA1_HASH_PROP_ID, sha, &shalen), "get sha1");
        CRYPT_HASH_BLOB hb = { 20, sha };
        PCCERT_CONTEXT f = CertFindCertificateInStore(coll, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(f != NULL && f->cbCertEncoded == c2->cbCertEncoded && !memcmp(f->pbCertEncoded, c2->pbCertEncoded, c2->cbCertEncoded),
              "CERT_FIND_SHA1_HASH in collection");
        if (f) CertFreeCertificateContext(f);

        /* CERT_FIND_EXISTING via cert_idx on SK_COLLECTION */
        f = CertFindCertificateInStore(coll, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c3, NULL);
        CHECK(f != NULL && f->cbCertEncoded == c3->cbCertEncoded, "CERT_FIND_EXISTING in collection");
        if (f) CertFreeCertificateContext(f);

        /* CERT_FIND_SUBJECT_NAME pagination across 2 siblings via subj_idx */
        int cnt = 0;
        f = NULL;
        while ((f = CertFindCertificateInStore(coll, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_NAME, &c1->pCertInfo->Subject, f)) != NULL)
            cnt++;
        CHECK(cnt == 2, "CERT_FIND_SUBJECT_NAME across collection expected 2 got %d", cnt);

        /* CERT_ARCHIVED_PROP_ID (19) atomic cache test */
        CRYPT_DATA_BLOB empty = { 0, NULL };
        CHECK(CertSetCertificateContextProperty(s2, CERT_ARCHIVED_PROP_ID, 0, &empty), "archive s2");
        f = CertFindCertificateInStore(coll, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(f == NULL, "archived cert should be hidden by default");
        if (f) CertFreeCertificateContext(f);
        CHECK(CertSetCertificateContextProperty(s2, CERT_ARCHIVED_PROP_ID, 0, NULL), "unarchive s2");
        f = CertFindCertificateInStore(coll, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(f != NULL, "unarchived cert should be visible again");
        if (f) CertFreeCertificateContext(f);

        /* CertGetCertificateChain repeated builds (exercises physical_shared negative cache + authroot hash index) */
        CERT_CHAIN_PARA cp;
        memset(&cp, 0, sizeof cp);
        cp.cbSize = sizeof cp;
        for (int i = 0; i < 4; i++) {
            PCCERT_CHAIN_CONTEXT chain = NULL;
            CHECK(CertGetCertificateChain(NULL, c1, NULL, coll, &cp, CERT_CHAIN_CACHE_END_CERT, NULL, &chain) && chain != NULL,
                  "CertGetCertificateChain i=%d", i);
            if (chain) CertFreeCertificateChain(chain);
        }

        if (s1) CertFreeCertificateContext(s1);
        if (s2) CertFreeCertificateContext(s2);
        if (s3) CertFreeCertificateContext(s3);
    }
    if (c1) CertFreeCertificateContext(c1);
    if (c2) CertFreeCertificateContext(c2);
    if (c3) CertFreeCertificateContext(c3);
    CertCloseStore(coll, 0);
    CertCloseStore(m1, 0);
    CertCloseStore(m2, 0);
}

/* ---- 4. PH1-COM-05: WinTrust CryptCATAdminEnumCatalogFromHash cached index ---- */

static void test_ph1_com_05_wintrust_cat(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary wintrust.dll");
    if (!wt) return;
    typedef BOOL (WINAPI *acq_t)(void **, const GUID *, DWORD);
    typedef BOOL (WINAPI *rel_t)(void *, DWORD);
    typedef void *(WINAPI *enum_t)(void *, BYTE *, DWORD, DWORD, void **);
    acq_t pAcq = (acq_t)GetProcAddress(wt, "CryptCATAdminAcquireContext");
    rel_t pRel = (rel_t)GetProcAddress(wt, "CryptCATAdminReleaseContext");
    enum_t pEnum = (enum_t)GetProcAddress(wt, "CryptCATAdminEnumCatalogFromHash");
    CHECK(pAcq && pRel && pEnum, "wintrust cat exports");
    if (!pAcq || !pRel || !pEnum) return;
    void *ctx = NULL;
    CHECK(pAcq(&ctx, NULL, 0) && ctx != NULL, "CryptCATAdminAcquireContext");
    if (ctx) {
        BYTE dummy[20] = { 0xde,0xad,0xbe,0xef,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        for (int i = 0; i < 8; i++) {
            SetLastError(0);
            void *ci = pEnum(ctx, dummy, 20, 0, NULL);
            CHECK(ci == NULL && GetLastError() == ERROR_NOT_FOUND, "EnumCatalogFromHash miss i=%d err=%lu", i, (unsigned long)GetLastError());
        }
        CHECK(pRel(ctx, 0), "CryptCATAdminReleaseContext");
    }
}

/* ---- 5. PH1-COM-06: WMI cached DMI/SMBIOS/PCI + pushdown ---- */

static const CLSID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };
static const IID IID_IWbemLocator_t = { 0xdc12a687, 0x737f, 0x11cf, { 0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24 } };

static void test_ph1_com_06_wmi(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        BSTR wql = SysAllocString(L"WQL");

        /* Cached DMI/SMBIOS/PCI classes across 2 queries */
        const wchar_t *static_qs[] = {
            L"SELECT Manufacturer, SMBIOSBIOSVersion FROM Win32_BIOS",
            L"SELECT Manufacturer, Product FROM Win32_BaseBoard",
            L"SELECT TotalPhysicalMemory FROM Win32_ComputerSystem",
            L"SELECT Capacity FROM Win32_PhysicalMemory",
            L"SELECT MemoryDevices FROM Win32_PhysicalMemoryArray",
            L"SELECT DeviceID FROM Win32_Bus"
        };
        for (size_t qi = 0; qi < sizeof(static_qs) / sizeof(static_qs[0]); qi++) {
            BSTR qs = SysAllocString(static_qs[qi]);
            for (int r = 0; r < 2; r++) {
                IEnumWbemClassObject *en = NULL;
                hr = IWbemServices_ExecQuery(svc, wql, qs, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
                CHECK(hr == S_OK && en != NULL, "WMI q[%u] r=%d hr=0x%08lx", (unsigned)qi, r, (unsigned long)hr);
                if (en) {
                    IWbemClassObject *row = NULL; ULONG got = 0;
                    hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                    CHECK(hr == S_OK && got == 1 && row != NULL, "WMI q[%u] Next", (unsigned)qi);
                    if (row) IWbemClassObject_Release(row);
                    IEnumWbemClassObject_Release(en);
                }
            }
            SysFreeString(qs);
        }

        /* Win32_Process WHERE ProcessId pushdown + SELECT projection */
        wchar_t pq1[128], pq2[160];
        DWORD mypid = GetCurrentProcessId();
        swprintf(pq1, 128, L"SELECT Name, ProcessId FROM Win32_Process WHERE ProcessId = %lu", (unsigned long)mypid);
        swprintf(pq2, 160, L"SELECT Name, ProcessId, ThreadCount, CreationDate FROM Win32_Process WHERE ProcessId = %lu", (unsigned long)mypid);
        BSTR b1 = SysAllocString(pq1), b2 = SysAllocString(pq2);
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, b1, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "WMI Process pushdown 1");
        if (en) {
            IWbemClassObject *row = NULL; ULONG got = 0;
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got) == S_OK && got == 1 && row != NULL, "Process row 1");
            if (row) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(row, L"ProcessId", 0, &v, NULL, NULL) == S_OK && (DWORD)v.lVal == mypid, "ProcessId match");
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(row, L"ThreadCount", 0, &v, NULL, NULL) == S_OK && v.vt == VT_NULL, "unselected ThreadCount is VT_NULL");
                VariantClear(&v);
                IWbemClassObject_Release(row);
            }
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got) == WBEM_S_FALSE && got == 0, "Process pushdown exactly 1 row");
            IEnumWbemClassObject_Release(en);
        }
        en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, b2, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "WMI Process pushdown 2");
        if (en) {
            IWbemClassObject *row = NULL; ULONG got = 0;
            CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got) == S_OK && got == 1 && row != NULL, "Process row 2");
            if (row) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(row, L"ThreadCount", 0, &v, NULL, NULL) == S_OK && v.vt == VT_I4 && v.lVal >= 1, "selected ThreadCount >= 1");
                VariantClear(&v);
                CHECK(IWbemClassObject_Get(row, L"CreationDate", 0, &v, NULL, NULL) == S_OK && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0], "selected CreationDate non-empty");
                VariantClear(&v);
                IWbemClassObject_Release(row);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(b1); SysFreeString(b2);

        /* Win32_OperatingSystem SELECT projection */
        BSTR osq = SysAllocString(L"SELECT Caption, NumberOfProcesses, TotalVisibleMemorySize FROM Win32_OperatingSystem");
        en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, osq, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        CHECK(hr == S_OK && en != NULL, "WMI OS query");
        if (en) {
            IWbemClassObject *row = NULL; ULONG got = 0;
            if (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got) == S_OK && row) {
                VARIANT v; VariantInit(&v);
                CHECK(IWbemClassObject_Get(row, L"NumberOfProcesses", 0, &v, NULL, NULL) == S_OK && v.vt == VT_I4 && v.lVal >= 1, "OS NumberOfProcesses >= 1");
                VariantClear(&v);
                IWbemClassObject_Release(row);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(osq);
        SysFreeString(wql);
        IWbemServices_Release(svc);
    }
    IWbemLocator_Release(loc);
}

/* ---- 6. PH1-COM-08: Schannel / NTLM cached EVP_MAC_CTX & EVP_CIPHER_CTX ---- */

static void test_ph1_com_08_ntlm(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibrary secur32.dll");
    if (!sec) return;
    typedef SECURITY_STATUS (WINAPI *acq_t)(SEC_WCHAR *, SEC_WCHAR *, ULONG, void *, void *, SEC_GET_KEY_FN, void *, PCredHandle, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *init_t)(PCredHandle, PCtxtHandle, SEC_WCHAR *, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *acc_t)(PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
    typedef SECURITY_STATUS (WINAPI *enc_t)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
    typedef SECURITY_STATUS (WINAPI *dec_t)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);
    typedef SECURITY_STATUS (WINAPI *msig_t)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
    typedef SECURITY_STATUS (WINAPI *vsig_t)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);
    typedef SECURITY_STATUS (WINAPI *fcred_t)(PCredHandle);
    typedef SECURITY_STATUS (WINAPI *dctx_t)(PCtxtHandle);
    acq_t pAcq = (acq_t)GetProcAddress(sec, "AcquireCredentialsHandleW");
    init_t pInit = (init_t)GetProcAddress(sec, "InitializeSecurityContextW");
    acc_t pAcc = (acc_t)GetProcAddress(sec, "AcceptSecurityContext");
    enc_t pEnc = (enc_t)GetProcAddress(sec, "EncryptMessage");
    dec_t pDec = (dec_t)GetProcAddress(sec, "DecryptMessage");
    msig_t pMsig = (msig_t)GetProcAddress(sec, "MakeSignature");
    vsig_t pVsig = (vsig_t)GetProcAddress(sec, "VerifySignature");
    fcred_t pFcred = (fcred_t)GetProcAddress(sec, "FreeCredentialsHandle");
    dctx_t pDctx = (dctx_t)GetProcAddress(sec, "DeleteSecurityContext");
    CHECK(pAcq && pInit && pAcc && pEnc && pDec && pMsig && pVsig, "secur32 exports");
    if (!pAcq || !pInit || !pAcc || !pEnc || !pDec || !pMsig || !pVsig) return;

    CredHandle ccred, scred; TimeStamp exp;
    CHECK(pAcq(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ccred, &exp) == SEC_E_OK, "NTLM client cred");
    CHECK(pAcq(NULL, (SEC_WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &scred, &exp) == SEC_E_OK, "NTLM server cred");

    CtxtHandle cctx = {0,0}, sctx = {0,0};
    BYTE t1[4096], t2[4096], t3[4096];
    SecBuffer sb1 = { sizeof t1, SECBUFFER_TOKEN, t1 }; SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &sb1 };
    SecBuffer sb2 = { sizeof t2, SECBUFFER_TOKEN, t2 }; SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &sb2 };
    SecBuffer sb3 = { sizeof t3, SECBUFFER_TOKEN, t3 }; SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &sb3 };
    ULONG cattr = 0, sattr = 0;
    SECURITY_STATUS st;
    st = pInit(&ccred, NULL, NULL, ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &d1, &cattr, &exp);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "NTLM Type 1 st=0x%08lx", (unsigned long)st);
    st = pAcc(&scred, NULL, &d1, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &sctx, &d2, &sattr, &exp);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "NTLM Type 2 st=0x%08lx", (unsigned long)st);
    st = pInit(&ccred, &cctx, NULL, ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, &d2, 0, &cctx, &d3, &cattr, &exp);
    CHECK(st == SEC_E_OK, "NTLM Type 3 st=0x%08lx", (unsigned long)st);
    st = pAcc(&scred, &sctx, &d3, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &sctx, NULL, &sattr, &exp);
    CHECK(st == SEC_E_OK, "NTLM Accept final st=0x%08lx", (unsigned long)st);

    if (st == SEC_E_OK) {
        for (ULONG seq = 0; seq < 50; seq++) {
            BYTE payload[64], orig[64], tok[32];
            for (int j = 0; j < 64; j++) payload[j] = orig[j] = (BYTE)(seq * 7 + j);
            SecBuffer bufs[2] = {
                { 16, SECBUFFER_TOKEN, tok },
                { 64, SECBUFFER_DATA, payload }
            };
            SecBufferDesc desc = { SECBUFFER_VERSION, 2, bufs };
            CHECK(pEnc(&cctx, 0, &desc, seq) == SEC_E_OK, "NTLM EncryptMessage seq=%lu", (unsigned long)seq);
            CHECK(memcmp(payload, orig, 64) != 0, "NTLM EncryptMessage must modify payload");
            ULONG qop = 0;
            CHECK(pDec(&sctx, &desc, seq, &qop) == SEC_E_OK, "NTLM DecryptMessage seq=%lu", (unsigned long)seq);
            CHECK(memcmp(payload, orig, 64) == 0, "NTLM roundtrip seq=%lu", (unsigned long)seq);

            /* MakeSignature / VerifySignature */
            bufs[0].cbBuffer = 16;
            CHECK(pMsig(&cctx, 0, &desc, seq) == SEC_E_OK, "NTLM MakeSignature seq=%lu", (unsigned long)seq);
            CHECK(pVsig(&sctx, &desc, seq, &qop) == SEC_E_OK, "NTLM VerifySignature seq=%lu", (unsigned long)seq);
            payload[0] ^= 1;
            CHECK(pVsig(&sctx, &desc, seq, &qop) == SEC_E_MESSAGE_ALTERED, "NTLM tamper detection seq=%lu", (unsigned long)seq);
        }
    }
    if (pDctx) { pDctx(&cctx); pDctx(&sctx); }
    if (pFcred) { pFcred(&ccred); pFcred(&scred); }
}

/* ---- 7. PH1-COM-09 & PH1-COM-10: MSXML sharded wrappers + removeAll/removeNext + cached matches ---- */

static const CLSID CLSID_DOMDocument60_t = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const IID IID_IXMLDOMDocument2_t  = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
static const IID IID_IXMLDOMSelection_t  = { 0xaa634fc7, 0x5888, 0x44a7, { 0xa2,0x57,0x3a,0x47,0x15,0x0d,0x3a,0x0e } };

static DWORD WINAPI msxml_mt_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "MT MSXML doc thr=%d", id);
    if (doc) {
        BSTR xml = SysAllocString(L"<root><a id='1'>x</a><a id='2'>y</a><a id='3'>z</a></root>");
        VARIANT_BOOL ok = 0;
        CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "MT MSXML loadXML");
        SysFreeString(xml);
        BSTR xp = SysAllocString(L"//a");
        for (int it = 0; it < 40; it++) {
            IXMLDOMNodeList *nl = NULL;
            if (IXMLDOMDocument2_selectNodes(doc, xp, &nl) == S_OK && nl) {
                long len = 0;
                IXMLDOMNodeList_get_length(nl, &len);
                CHECK(len == 3, "MT MSXML selectNodes len=%ld", len);
                IXMLDOMNode *n = NULL;
                while (IXMLDOMNodeList_nextNode(nl, &n) == S_OK && n) IXMLDOMNode_Release(n);
                IXMLDOMNodeList_Release(nl);
            }
        }
        SysFreeString(xp);
        IXMLDOMDocument2_Release(doc);
    }
    CoUninitialize();
    return 0;
}

static void test_ph1_com_09_10_msxml(void)
{
    /* Multi-threaded independent documents stressing sharded wrappers */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, msxml_mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);

    /* NodeList::matches cache + invalidation on DOM mutation + removeNext + removeAll */
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "MSXML doc");
    if (!doc) return;
    wchar_t buf[8192];
    int p = swprintf(buf, 8192, L"<root>");
    for (int i = 0; i < 150; i++) p += swprintf(buf + p, 8192 - p, L"<item k='%d'/>", i);
    swprintf(buf + p, 8192 - p, L"<other/></root>");
    BSTR xml = SysAllocString(buf);
    VARIANT_BOOL ok = 0;
    CHECK(IXMLDOMDocument2_loadXML(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "MSXML load 150 items");
    SysFreeString(xml);

    BSTR xp = SysAllocString(L"//item");
    IXMLDOMNodeList *nl = NULL;
    CHECK(IXMLDOMDocument2_selectNodes(doc, xp, &nl) == S_OK && nl != NULL, "selectNodes //item");
    SysFreeString(xp);
    if (nl) {
        IXMLDOMSelection *sel = NULL;
        CHECK(IXMLDOMNodeList_QueryInterface(nl, &IID_IXMLDOMSelection_t, (void **)&sel) == S_OK && sel != NULL, "QI IXMLDOMSelection");
        if (sel) {
            IXMLDOMNode *n0 = NULL, *other = NULL;
            BSTR oxp = SysAllocString(L"//other");
            IXMLDOMNodeList_get_item(nl, 0, &n0);
            IXMLDOMDocument2_selectSingleNode(doc, oxp, &other);
            SysFreeString(oxp);
            CHECK(n0 && other, "get n0 and other");
            if (n0 && other) {
                /* Repeated matches() calls hit dom_gen cache */
                for (int r = 0; r < 10; r++) {
                    IXMLDOMNode *m = NULL;
                    CHECK(IXMLDOMSelection_matches(sel, n0, &m) == S_OK && m != NULL, "matches(n0) r=%d", r);
                    if (m) IXMLDOMNode_Release(m);
                    m = NULL;
                    CHECK(IXMLDOMSelection_matches(sel, other, &m) == S_FALSE && m == NULL, "matches(other) r=%d", r);
                }
                /* Reset cursor back to 0 (get_item(0) sets selection pos=1 per MSXML) before removeNext/removeAll */
                CHECK(IXMLDOMNodeList_reset(nl) == S_OK, "selection reset");
                /* Remove first 10 via removeNext (deque pop_front), then remaining 140 via removeAll (single erase) */
                for (int i = 0; i < 10; i++) {
                    IXMLDOMNode *rn = NULL;
                    CHECK(IXMLDOMSelection_removeNext(sel, &rn) == S_OK && rn != NULL, "removeNext i=%d", i);
                    if (rn) IXMLDOMNode_Release(rn);
                }
                /* After n0 was detached (dom_gen bumped!), matches(n0) MUST invalidate cache and return S_FALSE */
                IXMLDOMNode *m = NULL;
                CHECK(IXMLDOMSelection_matches(sel, n0, &m) == S_FALSE && m == NULL, "matches(detached n0) after dom_gen bump");
                if (m) IXMLDOMNode_Release(m);

                CHECK(IXMLDOMSelection_removeAll(sel) == S_OK, "removeAll remaining 140");
                long rem_len = -1;
                IXMLDOMNodeList_get_length(nl, &rem_len);
                CHECK(rem_len == 0, "selection length after removeAll=%ld", rem_len);
                IXMLDOMNode_Release(n0);
                IXMLDOMNode_Release(other);
            }
            IXMLDOMSelection_Release(sel);
        }
        IXMLDOMNodeList_Release(nl);
    }

    /* Verify in-place CharData::put_data, CharData::replaceData (set16), and PI::put_data invalidate NodeList::matches cache */
    {
        BSTR xml2 = SysAllocString(L"<root><?pi old?><item>hello</item></root>");
        VARIANT_BOOL ok2 = 0;
        CHECK(IXMLDOMDocument2_loadXML(doc, xml2, &ok2) == S_OK && ok2 == VARIANT_TRUE, "MSXML load text/PI doc");
        SysFreeString(xml2);

        BSTR xp_it = SysAllocString(L"//item[.='hello']");
        IXMLDOMNodeList *nl2 = NULL;
        CHECK(IXMLDOMDocument2_selectNodes(doc, xp_it, &nl2) == S_OK && nl2 != NULL, "selectNodes item=hello");
        SysFreeString(xp_it);
        if (nl2) {
            IXMLDOMSelection *sel2 = NULL;
            IXMLDOMNode *item = NULL;
            IXMLDOMNodeList_QueryInterface(nl2, &IID_IXMLDOMSelection_t, (void **)&sel2);
            IXMLDOMNodeList_get_item(nl2, 0, &item);
            if (sel2 && item) {
                IXMLDOMNode *m = NULL;
                CHECK(IXMLDOMSelection_matches(sel2, item, &m) == S_OK && m != NULL, "matches(item) initial hello");
                if (m) { IXMLDOMNode_Release(m); m = NULL; }
                IXMLDOMNode *txt_node = NULL;
                CHECK(IXMLDOMNode_get_firstChild(item, &txt_node) == S_OK && txt_node != NULL, "item firstChild text");
                if (txt_node) {
                    IXMLDOMCharacterData *cd = NULL;
                    static const IID IID_IXMLDOMCharacterData_t = { 0x2933bf84, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
                    CHECK(IXMLDOMNode_QueryInterface(txt_node, &IID_IXMLDOMCharacterData_t, (void **)&cd) == S_OK && cd != NULL, "QI IXMLDOMCharacterData");
                    if (cd) {
                        BSTR w = SysAllocString(L"world");
                        CHECK(IXMLDOMCharacterData_put_data(cd, w) == S_OK, "CharData::put_data world");
                        SysFreeString(w);
                        CHECK(IXMLDOMSelection_matches(sel2, item, &m) == S_FALSE && m == NULL, "matches(item) after put_data=world");
                        if (m) { IXMLDOMNode_Release(m); m = NULL; }

                        BSTR h = SysAllocString(L"hello");
                        CHECK(IXMLDOMCharacterData_replaceData(cd, 0, 5, h) == S_OK, "CharData::replaceData hello");
                        SysFreeString(h);
                        CHECK(IXMLDOMSelection_matches(sel2, item, &m) == S_OK && m != NULL, "matches(item) after replaceData=hello");
                        if (m) { IXMLDOMNode_Release(m); m = NULL; }
                        IXMLDOMCharacterData_Release(cd);
                    }
                    IXMLDOMNode_Release(txt_node);
                }
            }
            if (item) IXMLDOMNode_Release(item);
            if (sel2) IXMLDOMSelection_Release(sel2);
            IXMLDOMNodeList_Release(nl2);
        }

        BSTR xp_pi = SysAllocString(L"//processing-instruction('pi')[.='old']");
        IXMLDOMNodeList *nl3 = NULL;
        CHECK(IXMLDOMDocument2_selectNodes(doc, xp_pi, &nl3) == S_OK && nl3 != NULL, "selectNodes pi=old");
        SysFreeString(xp_pi);
        if (nl3) {
            IXMLDOMSelection *sel3 = NULL;
            IXMLDOMNode *pin = NULL;
            IXMLDOMNodeList_QueryInterface(nl3, &IID_IXMLDOMSelection_t, (void **)&sel3);
            IXMLDOMNodeList_get_item(nl3, 0, &pin);
            if (sel3 && pin) {
                IXMLDOMNode *m = NULL;
                CHECK(IXMLDOMSelection_matches(sel3, pin, &m) == S_OK && m != NULL, "matches(pi) initial old");
                if (m) { IXMLDOMNode_Release(m); m = NULL; }
                IXMLDOMProcessingInstruction *pi = NULL;
                static const IID IID_IXMLDOMPI_t = { 0x2933bf89, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
                CHECK(IXMLDOMNode_QueryInterface(pin, &IID_IXMLDOMPI_t, (void **)&pi) == S_OK && pi != NULL, "QI IXMLDOMProcessingInstruction");
                if (pi) {
                    BSTR nv = SysAllocString(L"new");
                    CHECK(IXMLDOMProcessingInstruction_put_data(pi, nv) == S_OK, "PI::put_data new");
                    SysFreeString(nv);
                    CHECK(IXMLDOMSelection_matches(sel3, pin, &m) == S_FALSE && m == NULL, "matches(pi) after put_data=new");
                    if (m) { IXMLDOMNode_Release(m); m = NULL; }
                    IXMLDOMProcessingInstruction_Release(pi);
                }
            }
            if (pin) IXMLDOMNode_Release(pin);
            if (sel3) IXMLDOMSelection_Release(sel3);
            IXMLDOMNodeList_Release(nl3);
        }
    }
    IXMLDOMDocument2_Release(doc);
}

/* ---- 8. PH1-COM-11 & PH1-COM-16: WinRT O(1) RoActivateInstance + per-doc XML lock & O(N) serialize ---- */

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pWindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);
typedef LPCWSTR (WINAPI *pWindowsGetStringRawBuffer)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *pRoActivateInstance)(HSTRING_, IUnknown **);
typedef HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, REFIID, void **);

struct IXmlDocument_min {
    struct IXmlDocument_vtbl {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *get_Doctype)(void *, void **);
        HRESULT (WINAPI *get_Implementation)(void *, void **);
        HRESULT (WINAPI *get_DocumentElement)(void *, void **);
        HRESULT (WINAPI *CreateElement)(void *, HSTRING_, void **);
    } *lpVtbl;
};
struct IXmlDocumentIO_min {
    struct IXmlDocumentIO_vtbl {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *LoadXml)(void *, HSTRING_);
    } *lpVtbl;
};
struct IXmlNodeSerializer_min {
    struct IXmlNodeSerializer_vtbl {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
        HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetTrustLevel)(void *, int *);
        HRESULT (WINAPI *GetXml)(void *, HSTRING_ *);
        HRESULT (WINAPI *get_InnerText)(void *, HSTRING_ *);
    } *lpVtbl;
};

static const IID IID_IXmlDocumentIO_t     = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
static const IID IID_IXmlNodeSerializer_t = { 0x5cc5b382, 0xe6dd, 0x4991, { 0xab,0xef,0x06,0xd8,0xd2,0xe7,0xbd,0x0c } };
static const IID IID_IActivationFactory_t = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static pWindowsCreateString fn_Wcs;
static pWindowsDeleteString fn_Wds;
static pWindowsGetStringRawBuffer fn_Wgsb;
static pRoActivateInstance fn_RoAct;

static DWORD WINAPI winrt_xml_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HSTRING_ cls = NULL;
    fn_Wcs(L"Windows.Data.Xml.Dom.XmlDocument", 32, &cls);
    IUnknown *u = NULL;
    HRESULT hr = fn_RoAct(cls, &u);
    fn_Wds(cls);
    CHECK(hr == S_OK && u != NULL, "MT RoActivateInstance XmlDocument thr=%d", id);
    if (!u) return 1;
    struct IXmlDocumentIO_min *io = NULL;
    struct IXmlNodeSerializer_min *ser = NULL;
    IUnknown_QueryInterface(u, &IID_IXmlDocumentIO_t, (void **)&io);
    IUnknown_QueryInterface(u, &IID_IXmlNodeSerializer_t, (void **)&ser);
    CHECK(io && ser, "MT XmlDocument QI");
    if (io && ser) {
        /* 40-deep nested XML tree */
        wchar_t xbuf[4096];
        int p = 0;
        for (int d = 0; d < 40; d++) p += swprintf(xbuf + p, 4096 - p, L"<n%d>", d);
        p += swprintf(xbuf + p, 4096 - p, L"leaf%d", id);
        for (int d = 39; d >= 0; d--) p += swprintf(xbuf + p, 4096 - p, L"</n%d>", d);
        HSTRING_ xs = NULL;
        fn_Wcs(xbuf, (UINT32)p, &xs);
        CHECK(io->lpVtbl->LoadXml(io, xs) == S_OK, "MT LoadXml thr=%d", id);
        fn_Wds(xs);
        for (int it = 0; it < 20; it++) {
            HSTRING_ out_xml = NULL, out_txt = NULL;
            CHECK(ser->lpVtbl->GetXml(ser, &out_xml) == S_OK && out_xml != NULL, "MT GetXml");
            CHECK(ser->lpVtbl->get_InnerText(ser, &out_txt) == S_OK && out_txt != NULL, "MT get_InnerText");
            UINT32 xl = 0, tl = 0;
            LPCWSTR xw = fn_Wgsb(out_xml, &xl);
            LPCWSTR tw = fn_Wgsb(out_txt, &tl);
            wchar_t want_txt[16];
            swprintf(want_txt, 16, L"leaf%d", id);
            CHECK(xl == (UINT32)p && wcsncmp(xw, xbuf, xl) == 0, "MT GetXml exact match");
            CHECK(tl == wcslen(want_txt) && wcscmp(tw, want_txt) == 0, "MT InnerText exact match");
            fn_Wds(out_xml);
            fn_Wds(out_txt);
        }
    }
    if (ser) ser->lpVtbl->Release(ser);
    if (io) io->lpVtbl->Release(io);
    IUnknown_Release(u);
    return 0;
}

static void test_ph1_com_11_16_winrt(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return;
    fn_Wcs = (pWindowsCreateString)GetProcAddress(cb, "WindowsCreateString");
    fn_Wds = (pWindowsDeleteString)GetProcAddress(cb, "WindowsDeleteString");
    fn_Wgsb = (pWindowsGetStringRawBuffer)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    fn_RoAct = (pRoActivateInstance)GetProcAddress(cb, "RoActivateInstance");
    pRoGetActivationFactory pRoGet = (pRoGetActivationFactory)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(fn_Wcs && fn_Wds && fn_Wgsb && fn_RoAct && pRoGet, "combase WinRT exports");
    if (!fn_Wcs || !fn_RoAct || !pRoGet) return;

    /* PH1-COM-16: O(1) hash table lookup for known + unknown WinRT classes */
    const wchar_t *known[] = {
        L"Windows.Data.Xml.Dom.XmlDocument",
        L"Windows.Foundation.Uri",
        L"Windows.Security.Cryptography.CryptographicBuffer"
    };
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        HSTRING_ hs = NULL;
        fn_Wcs(known[i], (UINT32)wcslen(known[i]), &hs);
        IUnknown *af = NULL;
        HRESULT hr = pRoGet(hs, &IID_IActivationFactory_t, (void **)&af);
        fn_Wds(hs);
        CHECK(hr == S_OK && af != NULL, "RoGetActivationFactory known[%u] hr=0x%08lx", (unsigned)i, (unsigned long)hr);
        if (af) IUnknown_Release(af);
    }
    HSTRING_ bad = NULL;
    fn_Wcs(L"Windows.NoSuch.Class.PH1", 24, &bad);
    IUnknown *af = NULL;
    CHECK(pRoGet(bad, &IID_IActivationFactory_t, (void **)&af) == REGDB_E_CLASSNOTREG && af == NULL, "RoGetActivationFactory missing class");
    fn_Wds(bad);

    /* PH1-COM-11: 4 concurrent threads serializing independent XmlDocuments */
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, winrt_xml_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ---- 9. PH1-COM-12: RPC sharded g_rpc_bufs + off-lock RpcServerUseProtseqEpW ---- */

static DWORD WINAPI rpc_buf_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HMODULE r = GetModuleHandleA("rpcrt4.dll");
    typedef RPC_STATUS (WINAPI *getb_t)(PRPC_MESSAGE);
    typedef RPC_STATUS (WINAPI *freeb_t)(PRPC_MESSAGE);
    getb_t pGet = (getb_t)GetProcAddress(r, "I_RpcGetBuffer");
    freeb_t pFree = (freeb_t)GetProcAddress(r, "I_RpcFreeBuffer");
    if (!pGet || !pFree) return 1;
    wchar_t ep[64];
    swprintf(ep, 64, L"ph1_rpc_ep_%lu_%d", (unsigned long)GetCurrentProcessId(), id);
    RPC_WSTR sb = NULL;
    CHECK(RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)ep, NULL, &sb) == RPC_S_OK && sb, "RpcStringBindingComposeW");
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcBindingFromStringBindingW(sb, &bh) == RPC_S_OK && bh, "RpcBindingFromStringBindingW");
    RpcStringFreeW(&sb);
    for (int i = 0; i < 64; i++) {
        RPC_MESSAGE msg;
        memset(&msg, 0, sizeof msg);
        msg.Handle = bh;
        msg.BufferLength = 128 + (unsigned)(i * 16);
        CHECK(pGet(&msg) == RPC_S_OK && msg.Buffer != NULL, "MT I_RpcGetBuffer thr=%d i=%d", id, i);
        if (msg.Buffer) {
            memset(msg.Buffer, (BYTE)id, msg.BufferLength);
            CHECK(pFree(&msg) == RPC_S_OK, "MT I_RpcFreeBuffer thr=%d i=%d", id, i);
        }
    }
    RpcBindingFree(&bh);
    return 0;
}

static void test_ph1_com_12_rpc(void)
{
    HMODULE r = LoadLibraryA("rpcrt4.dll");
    CHECK(r != NULL, "LoadLibrary rpcrt4.dll");
    if (!r) return;
    wchar_t ep[64];
    swprintf(ep, 64, L"ph1_srv_ep_%lu", (unsigned long)GetCurrentProcessId());
    RPC_STATUS st = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 10, (RPC_WSTR)ep, NULL);
    CHECK(st == RPC_S_OK, "RpcServerUseProtseqEpW st=%ld", (long)st);
    /* Duplicate endpoint on same process returns RPC_S_OK (idempotent) */
    CHECK(RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", 10, (RPC_WSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpW repeat");

    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, rpc_buf_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
}

/* ---- 10. PH1-COM-13: JScript sharded g_live_sd_shards ---- */

static const CLSID CLSID_JScript_t = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const IID IID_IActiveScript_t = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const IID IID_IActiveScriptParse_t = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const IID IID_IActiveScriptParse_t = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

typedef struct IActiveScript_t IActiveScript_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_t *);
    ULONG   (WINAPI *Release)(IActiveScript_t *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_t *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_t *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_t *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_t *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_t *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_t *, LPCOLESTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_t *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_t *, LPCOLESTR, IDispatch **);
} IActiveScriptVtbl_t;
struct IActiveScript_t { const IActiveScriptVtbl_t *lpVtbl; };

typedef struct IActiveScriptParse_t IActiveScriptParse_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_t *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_t *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_t *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_t *, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, LPCOLESTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_t *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_t;
struct IActiveScriptParse_t { const IActiveScriptParseVtbl_t *lpVtbl; };

static DWORD WINAPI script_mt_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IActiveScript_t *as = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "MT JScript thr=%d hr=0x%08lx", id, (unsigned long)hr);
    if (as) {
        IActiveScriptParse_t *asp = NULL;
        hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_t, (void **)&asp);
        CHECK(hr == S_OK && asp != NULL, "MT JScript QI Parse thr=%d hr=0x%08lx", id, (unsigned long)hr);
        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "MT JScript InitNew thr=%d", id);
            VARIANT vres; VariantInit(&vres);
            /* Allocate and collect hundreds of JS objects/arrays/closures concurrently */
            hr = asp->lpVtbl->ParseScriptText(asp,
                L"(function(){ var s=0; for(var i=0;i<200;i++){ var o={a:i,b:[i,i+1]}; s+=o.a+o.b[1]; } return s; })()",
                NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &vres, NULL);
            long got = (vres.vt == VT_I4) ? vres.lVal : (vres.vt == VT_R8 ? (long)vres.dblVal : -1);
            CHECK(hr == S_OK && got == 40000, "MT JScript eval thr=%d hr=0x%08lx vt=%u val=%ld",
                  id, (unsigned long)hr, (unsigned)vres.vt, got);
            VariantClear(&vres);
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Close(as);
        as->lpVtbl->Release(as);
    }
    CoUninitialize();
    return 0;
}

static void test_ph1_com_13_script(void)
{
    HANDLE ths[2];
    for (int i = 0; i < 2; i++) ths[i] = CreateThread(NULL, 0, script_mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects(2, ths, TRUE, 15000);
    for (int i = 0; i < 2; i++) CloseHandle(ths[i]);
}

/* ---- 11. PH1-COM-15: Security self_thr_sds atomic fast-path + per-object tt_obj_lock SD ---- */

static DWORD WINAPI noop_thread(LPVOID arg) { (void)arg; return 0; }
static DWORD WINAPI wait_event_thread(LPVOID arg) { WaitForSingleObject((HANDLE)arg, 5000); return 0; }

static void test_ph1_com_15_security_sd(void)
{
    /* Fast path: 32 thread exits with no custom thread SD (self_thr_sds_count == 0) */
    for (int i = 0; i < 32; i++) {
        HANDLE t = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
        CHECK(t != NULL, "CreateThread noop i=%d", i);
        if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
    }

    /* Per-object tt_obj_lock SD read/write on Event + custom SD on Thread + clean erase on exit */
    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "SetDacl NULL");

    wchar_t ev_name[64];
    swprintf(ev_name, 64, L"Local\\ph1_sd_test_ev_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        CHECK(SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, &sd), "SetKernelObjectSecurity event");
        BYTE sdbuf[512]; DWORD need = 0;
        CHECK(GetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, &need) && need >= 20,
              "GetKernelObjectSecurity event need=%lu", (unsigned long)need);

        HANDLE th = CreateThread(NULL, 0, wait_event_thread, ev, 0, NULL);
        CHECK(th != NULL, "CreateThread for SD test");
        if (th) {
            CHECK(SetKernelObjectSecurity(th, DACL_SECURITY_INFORMATION, &sd), "SetKernelObjectSecurity thread");
            need = 0;
            CHECK(GetKernelObjectSecurity(th, DACL_SECURITY_INFORMATION, sdbuf, sizeof sdbuf, &need) && need >= 20,
                  "GetKernelObjectSecurity thread need=%lu", (unsigned long)need);
            SetEvent(ev);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CloseHandle(ev);
    }

    /* Post-cleanup thread exit (self_thr_sds_count back to 0) */
    HANDLE t2 = CreateThread(NULL, 0, noop_thread, NULL, 0, NULL);
    CHECK(t2 != NULL, "CreateThread post-cleanup");
    if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_ph1_com_01_cng();
    test_ph1_com_02_03_capi();
    test_ph1_com_04_14_crypt32();
    test_ph1_com_05_wintrust_cat();
    test_ph1_com_06_wmi();
    test_ph1_com_08_ntlm();
    test_ph1_com_09_10_msxml();
    test_ph1_com_11_16_winrt();
    test_ph1_com_12_rpc();
    test_ph1_com_13_script();
    test_ph1_com_15_security_sd();
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_PH1_COM_CRYPTO_1440 OK\n");
        return 0;
    }
    printf("TEST_PH1_COM_CRYPTO_1440 FAILED (%ld)\n", (long)g_fails);
    return 1;
}
