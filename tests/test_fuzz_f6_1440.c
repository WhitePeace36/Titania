/*
 * Regression & end-to-end contract test for Pass-1 Win11 26100 Differential Fuzzer Wave F6:
 *   1. ML-KEM finalize without ParameterSetName (STATUS_INVALID_HANDLE), exact-size
 *      BCryptEncapsulate/BCryptDecapsulate (STATUS_INVALID_BUFFER_SIZE on oversized buffers),
 *      NCryptEnumAlgorithms(0x80) count==2 (ML-KEM + Composite-ML-KEM), and MLKEMPRIVATESEEDBLOB
 *      import accepting trailing bytes + full ML-KEM-512/768/1024 end-to-end roundtrips.
 *   2. Explicit ECC (BCRYPT_ECCFULLPRIVATE_BLOB / BCRYPT_ECCFULLPUBLIC_BLOB): unknown magic ->
 *      STATUS_NOT_SUPPORTED, short/oversized-header -> STATUS_BUFFER_TOO_SMALL, trailing bytes ->
 *      STATUS_SUCCESS, non-exact order N accepted on import, BCRYPT_NO_KEY_VALIDATION keeping
 *      supplied non-zero Q vs recomputing zeroed Q, and full ECDSA + ECDH end-to-end roundtrips.
 *   3. Curve25519 CryptExportPublicKeyInfoFromBCryptKeyHandle (ret=TRUE, GLE=0, OID 1.3.101.110,
 *      absent params, 32-byte RFC 7748 key) + GLE=0 clearing on RSA/ECDSA success.
 *   4. AES-KW / KEK wrapping rejection on asymmetric RSAPRIVATEBLOB / ECCPRIVATEBLOB for both
 *      BCryptExportKey/ImportKeyPair (STATUS_NOT_SUPPORTED) and NCryptExportKey/ImportKey
 *      (NTE_NOT_SUPPORTED), while symmetric BCRYPT_AES_WRAP_KEY_BLOB continues to roundtrip.
 *   5. MSCryptConvertRsaPrivateBlobToFullRsaBlob: framing errors (NULL/short/bad-magic) ->
 *      NTE_BAD_DATA (0x80090005), field/math errors -> STATUS_INVALID_PARAMETER (0xC000000D),
 *      trailing bytes + valid RSA2 -> RSA3 conversion + BCryptImportKeyPair sign/verify roundtrip.
 *   6. NCryptImportKey(PKCS8_PRIVATE_KEY_BLOB): CRYPT_E_BAD_ENCODE (outer DER), NTE_BAD_ALGID
 *      (unknown OID), CRYPT_E_ASN1_BADTAG / CRYPT_E_ASN1_EOD / CRYPT_E_ASN1_CORRUPT (inner RSA DER),
 *      plain + password-encrypted PKCS#8 export/import + sign/verify roundtrip, and NCryptFinalizeKey
 *      clearing LastError to 0 on success.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef BCRYPT_ECDSA_ALGORITHM
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#endif
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_INVALID_BUFFER_SIZE
#define STATUS_INVALID_BUFFER_SIZE ((NTSTATUS)0xC0000206L)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    ULONG dwMagic;
    ULONG cbParameterSet;
    ULONG cbKey;
} F6_MLKEM_HDR;

typedef struct {
    ULONG dwMagic;
    ULONG dwVersion;
    ULONG dwCurveType;
    ULONG dwCurveGenerationAlgId;
    ULONG cbFieldLength;
    ULONG cbSubgroupOrder;
    ULONG cbCofactor;
    ULONG cbSeed;
} F6_ECCFULL_HDR;

typedef struct {
    LPWSTR pszName;
    DWORD  dwClass;
    DWORD  dwAlgOperations;
    DWORD  dwFlags;
} F6_NC_ALG_NAME;

static void hex_dec(const char *s, BYTE *out)
{
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(s + i * 2, "%2x", &v);
        out[i] = (BYTE)v;
    }
}

/* Deterministic 1024-bit RSA2 private blob (e=65537, N=P*Q, 283 bytes) */
static const BYTE kRsa1024Priv[283] = {
    0x52, 0x53, 0x41, 0x32, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xd3, 0x44, 0xd0, 0xf5, 0x25,
    0x53, 0x11, 0x35, 0x6c, 0x67, 0x78, 0xf6, 0xbf, 0xb9, 0x2f, 0xa8, 0x3a, 0x35, 0x29, 0x5c, 0x78,
    0xf0, 0x43, 0x9e, 0xed, 0x8b, 0xfa, 0xfa, 0x52, 0x93, 0x7f, 0x9a, 0x29, 0x35, 0x52, 0x26, 0xfe,
    0x19, 0x21, 0x7e, 0x0d, 0x4a, 0xad, 0x5c, 0x3e, 0x68, 0x09, 0x1e, 0x72, 0xc1, 0xba, 0x2e, 0xc0,
    0x38, 0x03, 0x4d, 0xea, 0x96, 0x69, 0x51, 0x00, 0x11, 0x9f, 0xd8, 0xd1, 0xd3, 0xb8, 0xa8, 0xe2,
    0x33, 0x75, 0x46, 0x21, 0x3d, 0x9d, 0xb5, 0xbe, 0xf9, 0x3d, 0x1e, 0xe9, 0xec, 0xea, 0xf3, 0x12,
    0x52, 0x0f, 0x08, 0x15, 0xe9, 0xb9, 0x76, 0x5f, 0xc2, 0x48, 0x59, 0x4d, 0x8d, 0x1c, 0x49, 0xcb,
    0x0b, 0xda, 0xfc, 0x45, 0x2c, 0xad, 0x70, 0x31, 0x83, 0x78, 0x4b, 0xdd, 0x77, 0x47, 0xc0, 0x97,
    0xdb, 0x41, 0xa4, 0x48, 0x5c, 0x09, 0x4d, 0xe9, 0x5e, 0x3b, 0x61, 0xe8, 0xa0, 0x06, 0xe5, 0x61,
    0xfa, 0x43, 0xc7, 0x17, 0x8e, 0x92, 0x8f, 0x60, 0x37, 0xd6, 0x80, 0xf0, 0x85, 0xb0, 0x03, 0x1b,
    0xea, 0x86, 0xc9, 0xe7, 0x0c, 0x58, 0x38, 0xee, 0x68, 0x36, 0xd1, 0xcd, 0xaa, 0x9c, 0xab, 0x41,
    0x44, 0xde, 0xd7, 0x04, 0x09, 0x7b, 0x91, 0x33, 0x2c, 0xe2, 0xc7, 0xd6, 0x60, 0x07, 0x2b, 0xd8,
    0xf7, 0xf1, 0x94, 0x8b, 0x58, 0x87, 0xe2, 0xb3, 0xf4, 0xe0, 0x97, 0xe8, 0x7f, 0x6d, 0x4c, 0xb7,
    0x00, 0x9b, 0x0a, 0xda, 0xa1, 0x11, 0xa4, 0x73, 0xee, 0xb5, 0x57, 0xc0, 0x32, 0x53, 0xf7, 0x0b,
    0xcf, 0x41, 0x9a, 0xb0, 0x18, 0x57, 0x3b, 0xa1, 0x1e, 0x55, 0x76, 0x2d, 0xee, 0xf1, 0x35, 0x9c,
    0xfc, 0x12, 0xf3, 0xd9, 0x03, 0x0e, 0xeb, 0x57, 0xba, 0x9e, 0xba, 0x6b, 0x0b, 0x2d, 0x61, 0xe8,
    0xb6, 0xae, 0xc9, 0x09, 0xc3, 0x63, 0x64, 0x36, 0xa8, 0x4a, 0xc7,
};

static ULONG build_explicit_ecc(BYTE *blob, ULONG magic, const char *qx_hex, const char *qy_hex, BYTE d_val)
{
    static const char p256_p[] = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    static const char p256_a[] = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc";
    static const char p256_b[] = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
    static const char p256_n[] = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    static const char g2x[]    = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978";
    static const char g2y[]    = "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";

    memset(blob, 0, sizeof(F6_ECCFULL_HDR) + 289);
    F6_ECCFULL_HDR *h = (F6_ECCFULL_HDR *)blob;
    h->dwMagic         = magic;
    h->dwVersion       = 1;
    h->dwCurveType     = 1;
    h->cbFieldLength   = 32;
    h->cbSubgroupOrder = 32;
    h->cbCofactor      = 1;
    h->cbSeed          = 0;
    BYTE *p = blob + sizeof(*h);
    hex_dec(p256_p, p);
    hex_dec(p256_a, p + 32);
    hex_dec(p256_b, p + 64);
    hex_dec(g2x,    p + 96);
    hex_dec(g2y,    p + 128);
    hex_dec(p256_n, p + 160);
    p[192] = 1;
    if (qx_hex && qy_hex) {
        hex_dec(qx_hex, p + 193);
        hex_dec(qy_hex, p + 225);
    }
    p[257 + 31] = d_val;
    return (ULONG)(sizeof(*h) + 289);
}

/* 1. ML-KEM parity & end-to-end contract */
static void test_mlkem_parity(void)
{
    HMODULE hb = LoadLibraryA("bcrypt.dll");
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    CHECK(hb && hn, "1: load bcrypt/ncrypt");
    if (!hb || !hn) return;

    typedef NTSTATUS (WINAPI *bc_enc_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PULONG, PUCHAR, ULONG, PULONG, ULONG);
    typedef NTSTATUS (WINAPI *bc_dec_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
    typedef SECURITY_STATUS (WINAPI *nc_open_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_free_t)(NCRYPT_HANDLE);
    typedef SECURITY_STATUS (WINAPI *nc_fbuf_t)(PVOID);
    typedef SECURITY_STATUS (WINAPI *nc_enum_t)(NCRYPT_PROV_HANDLE, DWORD, DWORD *, F6_NC_ALG_NAME **, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_create_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_setp_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_fin_t)(NCRYPT_KEY_HANDLE, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_enc_t)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PDWORD, PBYTE, DWORD, PDWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_dec_t)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PBYTE, DWORD, PDWORD, DWORD);

    bc_enc_t pBcEnc = (bc_enc_t)(void *)GetProcAddress(hb, "BCryptEncapsulate");
    bc_dec_t pBcDec = (bc_dec_t)(void *)GetProcAddress(hb, "BCryptDecapsulate");
    nc_open_t pNcOpen = (nc_open_t)(void *)GetProcAddress(hn, "NCryptOpenStorageProvider");
    nc_free_t pNcFree = (nc_free_t)(void *)GetProcAddress(hn, "NCryptFreeObject");
    nc_fbuf_t pNcFBuf = (nc_fbuf_t)(void *)GetProcAddress(hn, "NCryptFreeBuffer");
    nc_enum_t pNcEnum = (nc_enum_t)(void *)GetProcAddress(hn, "NCryptEnumAlgorithms");
    nc_create_t pNcCreate = (nc_create_t)(void *)GetProcAddress(hn, "NCryptCreatePersistedKey");
    nc_setp_t pNcSetP = (nc_setp_t)(void *)GetProcAddress(hn, "NCryptSetProperty");
    nc_fin_t pNcFin = (nc_fin_t)(void *)GetProcAddress(hn, "NCryptFinalizeKey");
    nc_enc_t pNcEnc = (nc_enc_t)(void *)GetProcAddress(hn, "NCryptEncapsulate");
    nc_dec_t pNcDec = (nc_dec_t)(void *)GetProcAddress(hn, "NCryptDecapsulate");
    CHECK(pBcEnc && pBcDec && pNcOpen && pNcFree && pNcFBuf && pNcEnum && pNcCreate && pNcSetP && pNcFin && pNcEnc && pNcDec,
          "1: ML-KEM exports present");
    if (!pBcEnc || !pBcDec) return;

    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", NULL, 0) == STATUS_SUCCESS && alg, "1: open ML-KEM");
    if (!alg) return;

    static const struct { const WCHAR *ps; ULONG ct; } sets[3] = {
        { L"512", 768 }, { L"768", 1088 }, { L"1024", 1568 }
    };
    for (int i = 0; i < 3; i++) {
        BCRYPT_KEY_HANDLE k = NULL, kpub = NULL, kseed = NULL;
        ULONG pslen = (ULONG)((wcslen(sets[i].ps) + 1) * sizeof(WCHAR));
        CHECK(BCryptGenerateKeyPair(alg, &k, 0, 0) == STATUS_SUCCESS && k, "1: gen ML-KEM[%d]", i);
        if (!k) continue;

        /* Bug #19: Finalize without ParameterSetName -> STATUS_INVALID_HANDLE */
        CHECK(BCryptFinalizeKeyPair(k, 0) == STATUS_INVALID_HANDLE, "1: fin w/o ps -> STATUS_INVALID_HANDLE[%d]", i);

        CHECK(BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 0) == STATUS_SUCCESS, "1: set ps[%d]", i);
        CHECK(BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS, "1: fin[%d]", i);

        BYTE pub_b[2048], seed_b[200];
        ULONG cb_pub = 0, cb_seed = 0;
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPUBLICBLOB", pub_b, sizeof pub_b, &cb_pub, 0) == STATUS_SUCCESS, "1: exp pub[%d]", i);
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPUBLICBLOB", &kpub, pub_b, cb_pub, 0) == STATUS_SUCCESS && kpub, "1: imp pub[%d]", i);
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPRIVATESEEDBLOB", seed_b, sizeof seed_b, &cb_seed, 0) == STATUS_SUCCESS, "1: exp seed[%d]", i);

        /* Bug #27: MLKEMPRIVATESEEDBLOB accepts trailing bytes */
        memset(seed_b + cb_seed, 0xA5, 37);
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPRIVATESEEDBLOB", &kseed, seed_b, cb_seed + 37, 0) == STATUS_SUCCESS && kseed,
              "1: imp seed with trailing bytes[%d]", i);
        /* Truncated seed rejected */
        BCRYPT_KEY_HANDLE kbad = NULL;
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPRIVATESEEDBLOB", &kbad, seed_b, cb_seed - 1, 0) == STATUS_INVALID_PARAMETER,
              "1: imp short seed rejected[%d]", i);

        BYTE ss1[64], ss2[64], ss3[64], ss_bad[32], ct[2048];
        ULONG cbs = 0, cbc = 0;

        /* Size query */
        CHECK(pBcEnc(kpub, NULL, 0, &cbs, NULL, 0, &cbc, 0) == STATUS_SUCCESS && cbs == 32 && cbc == sets[i].ct,
              "1: encap size query[%d]", i);
        /* Undersized -> STATUS_BUFFER_TOO_SMALL */
        CHECK(pBcEnc(kpub, ss1, 16, &cbs, ct, sets[i].ct, &cbc, 0) == STATUS_BUFFER_TOO_SMALL && cbs == 32 && cbc == sets[i].ct,
              "1: encap small ss[%d]", i);
        CHECK(pBcEnc(kpub, ss1, 32, &cbs, ct, sets[i].ct - 1, &cbc, 0) == STATUS_BUFFER_TOO_SMALL && cbs == 32 && cbc == sets[i].ct,
              "1: encap small ct[%d]", i);
        /* Bug #20: Oversized -> STATUS_INVALID_BUFFER_SIZE with *pcbCipherText == 0 */
        cbs = 99; cbc = 99;
        CHECK(pBcEnc(kpub, ss1, 32, &cbs, ct, sizeof ct, &cbc, 0) == STATUS_INVALID_BUFFER_SIZE && cbc == 0 && cbs == 0,
              "1: encap oversized ct -> INVALID_BUFFER_SIZE[%d]", i);
        cbs = 99; cbc = 99;
        CHECK(pBcEnc(kpub, ss1, sizeof ss1, &cbs, ct, sets[i].ct, &cbc, 0) == STATUS_INVALID_BUFFER_SIZE && cbc == 0 && cbs == 0,
              "1: encap oversized ss -> INVALID_BUFFER_SIZE[%d]", i);

        /* Exact-size encapsulate & decapsulate roundtrip (original key + trailing-bytes seed key) */
        CHECK(pBcEnc(kpub, ss1, 32, &cbs, ct, sets[i].ct, &cbc, 0) == STATUS_SUCCESS && cbs == 32 && cbc == sets[i].ct,
              "1: encap exact[%d]", i);
        CHECK(pBcDec(k, ct, cbc, ss2, sizeof ss2, &cbs, 0) == STATUS_INVALID_BUFFER_SIZE && cbs == 0,
              "1: decap oversized ss -> INVALID_BUFFER_SIZE[%d]", i);
        CHECK(pBcDec(k, ct, cbc, ss2, 16, &cbs, 0) == STATUS_BUFFER_TOO_SMALL && cbs == 32,
              "1: decap small ss -> BUFFER_TOO_SMALL[%d]", i);
        CHECK(pBcDec(k, ct, cbc, ss2, 32, &cbs, 0) == STATUS_SUCCESS && cbs == 32 && memcmp(ss1, ss2, 32) == 0,
              "1: decap matches[%d]", i);
        CHECK(kseed && pBcDec(kseed, ct, cbc, ss3, 32, &cbs, 0) == STATUS_SUCCESS && cbs == 32 && memcmp(ss1, ss3, 32) == 0,
              "1: seed-imported decap matches[%d]", i);
        /* Implicit rejection on tampered ct */
        ct[0] ^= 0xFF;
        CHECK(pBcDec(k, ct, cbc, ss_bad, 32, &cbs, 0) == STATUS_SUCCESS && cbs == 32 && memcmp(ss1, ss_bad, 32) != 0,
              "1: implicit rejection[%d]", i);

        if (kpub) BCryptDestroyKey(kpub);
        if (kseed) BCryptDestroyKey(kseed);
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);

    /* Bug #21: NCryptEnumAlgorithms(0x80) returns 2 KEM algorithms + NCrypt ML-KEM roundtrip */
    NCRYPT_PROV_HANDLE ksp = 0;
    if (pNcOpen && pNcOpen(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp) {
        DWORD cnt = 0;
        F6_NC_ALG_NAME *algs = NULL;
        CHECK(pNcEnum(ksp, 0x80u, &cnt, &algs, 0) == ERROR_SUCCESS && cnt == 2 && algs != NULL,
              "1: NCryptEnumAlgorithms(0x80) count==2 (got %lu)", (unsigned long)cnt);
        if (algs) {
            int has_mlkem = 0, has_comp = 0;
            for (DWORD i = 0; i < cnt; i++) {
                if (algs[i].pszName && wcscmp(algs[i].pszName, L"ML-KEM") == 0) has_mlkem = 1;
                if (algs[i].pszName && wcscmp(algs[i].pszName, L"Composite-ML-KEM") == 0) has_comp = 1;
            }
            CHECK(has_mlkem && has_comp, "1: KEM enum has ML-KEM & Composite-ML-KEM");
            pNcFBuf(algs);
        }
        /* NCryptCreatePersistedKey on Composite-ML-KEM must fail safely (no crash) */
        NCRYPT_KEY_HANDLE ck = 0;
        CHECK(pNcCreate(ksp, &ck, L"Composite-ML-KEM", NULL, 0, 0) == NTE_NOT_SUPPORTED && ck == 0,
              "1: NCryptCreatePersistedKey(Composite-ML-KEM) safe NTE_NOT_SUPPORTED");
        /* NCrypt ML-KEM-768 end-to-end + FinalizeKey GLE=0 */
        NCRYPT_KEY_HANDLE nk = 0;
        SetLastError(0x55AA1234u);
        CHECK(pNcCreate(ksp, &nk, L"ML-KEM", NULL, 0, 0) == ERROR_SUCCESS && nk, "1: NCrypt create ML-KEM");
        if (nk) {
            CHECK(pNcSetP(nk, L"ParameterSetName", (BYTE *)L"768", sizeof L"768", 0) == ERROR_SUCCESS &&
                  pNcFin(nk, 0) == ERROR_SUCCESS && GetLastError() == 0,
                  "1: NCrypt ML-KEM finalize clears GLE (got %lu)", GetLastError());
            BYTE ss1[32], ss2[32], ct[1088];
            DWORD cbs = 0, cbc = 0;
            CHECK(pNcEnc(nk, ss1, sizeof ss1, &cbs, ct, sizeof ct, &cbc, 0) == ERROR_SUCCESS &&
                  cbs == 32 && cbc == 1088 &&
                  pNcDec(nk, ct, cbc, ss2, sizeof ss2, &cbs, 0) == ERROR_SUCCESS &&
                  cbs == 32 && memcmp(ss1, ss2, 32) == 0, "1: NCrypt ML-KEM-768 roundtrip");
            pNcFree(nk);
        }
        pNcFree(ksp);
    }
}

/* 2. Explicit ECC parity & end-to-end ECDSA/ECDH */
static void test_explicit_ecc_parity(void)
{
    static const char q5x[] = "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f";
    static const char q5y[] = "878662a229aaae906e123cdd9d3b4c10590ded29fe751eeeca34bbaa44af0773";
    static const char q7x[] = "54e77a001c3862b97a76647f4336df3cf126acbe7a069c5e5709277324d2920b";
    static const char q7y[] = "f599f1bb29f4317542121f8c05a2e7c37171ea77735090081ba7c82f60d0b375";

    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS && alg, "2: open ECDSA");
    if (alg) {
        BYTE zero64[64];
        memset(zero64, 0, sizeof zero64);
        BCRYPT_KEY_HANDLE k = NULL;
        /* Bug #22a: zeroed blob & unknown magic -> STATUS_NOT_SUPPORTED */
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, zero64, sizeof zero64, 0) == STATUS_NOT_SUPPORTED,
              "2: zeroed ECCFULLPRIVATE -> STATUS_NOT_SUPPORTED");

        BYTE b[512];
        ULONG cb = build_explicit_ecc(b, BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC, q5x, q5y, 5);
        /* Unknown magic with valid version/curve_type -> STATUS_NOT_SUPPORTED */
        BYTE badm[512];
        memcpy(badm, b, cb);
        ((F6_ECCFULL_HDR *)badm)->dwMagic = 0xFF444345u;
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, badm, cb, 0) == STATUS_NOT_SUPPORTED,
              "2: unknown magic ECCFULLPRIVATE -> STATUS_NOT_SUPPORTED");

        /* Bug #22b: short buffer & oversized header length -> STATUS_BUFFER_TOO_SMALL */
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, b, 178, 0) == STATUS_BUFFER_TOO_SMALL,
              "2: short ECCFULLPRIVATE -> STATUS_BUFFER_TOO_SMALL");
        BYTE bigh[512];
        memcpy(bigh, b, cb);
        ((F6_ECCFULL_HDR *)bigh)->cbSubgroupOrder = 0x80020u;
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, bigh, 88, 0) == STATUS_BUFFER_TOO_SMALL,
              "2: huge cborder short buf -> STATUS_BUFFER_TOO_SMALL");

        /* Bug #22c: trailing extra bytes accepted */
        memset(b + cb, 0xCC, 50);
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, b, cb + 50, 0) == STATUS_SUCCESS && k,
              "2: trailing bytes ECCFULLPRIVATE -> STATUS_SUCCESS");
        if (k) {
            BYTE h32[32], sig[128];
            ULONG sl = 0;
            memset(h32, 0x42, sizeof h32);
            CHECK(BCryptSignHash(k, NULL, h32, sizeof h32, sig, sizeof sig, &sl, 0) == STATUS_SUCCESS &&
                  BCryptVerifySignature(k, NULL, h32, sizeof h32, sig, sl, 0) == STATUS_SUCCESS,
                  "2: explicit ECDSA trailing-bytes sign/verify");
            BCryptDestroyKey(k); k = NULL;
        }

        /* Bug #22d: mutated subgroup order N (seed 16) still imports when Q == d*G */
        BYTE bn[512];
        memcpy(bn, b, cb);
        bn[220] = 0xFF; bn[221] = 0xFF; bn[222] = 0xFF; bn[223] = 0x7F;
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, bn, cb, 0) == STATUS_SUCCESS && k,
              "2: non-exact order N with valid Q==d*G -> STATUS_SUCCESS");
        if (k) { BCryptDestroyKey(k); k = NULL; }

        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* Bug #22e: Explicit ECDH — matched Q agrees, NO_KEY_VALIDATION preserves mismatched Q, zeroed Q recomputes */
    BCRYPT_ALG_HANDLE dh = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&dh, BCRYPT_ECDH_ALGORITHM, NULL, 0) == STATUS_SUCCESS && dh, "2: open ECDH");
    if (dh) {
        BYTE b1[512], b2[512], bmis[512], bzero[512];
        ULONG c1 = build_explicit_ecc(b1, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, q5x, q5y, 5);
        ULONG c2 = build_explicit_ecc(b2, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, q7x, q7y, 7);
        ULONG cm = build_explicit_ecc(bmis, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, q5x, q5y, 7);
        ULONG cz = build_explicit_ecc(bzero, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, NULL, NULL, 7);
        BCRYPT_KEY_HANDLE k1 = NULL, k2 = NULL, km = NULL, kz = NULL;
        CHECK(BCryptImportKeyPair(dh, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k1, b1, c1, 0) == STATUS_SUCCESS &&
              BCryptImportKeyPair(dh, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, b2, c2, 0) == STATUS_SUCCESS &&
              BCryptImportKeyPair(dh, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &km, bmis, cm, BCRYPT_NO_KEY_VALIDATION) == STATUS_SUCCESS &&
              BCryptImportKeyPair(dh, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &kz, bzero, cz, BCRYPT_NO_KEY_VALIDATION) == STATUS_SUCCESS,
              "2: import explicit ECDH keys");
        if (k1 && k2 && km && kz) {
            BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL;
            BYTE z1[32], z2[32], z3[32]; ULONG l1 = 0, l2 = 0, l3 = 0;
            /* Matching Q2 = 7*(2G) agrees */
            CHECK(BCryptSecretAgreement(k1, k2, &s1, 0) == STATUS_SUCCESS &&
                  BCryptSecretAgreement(k2, k1, &s2, 0) == STATUS_SUCCESS &&
                  BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, 32, &l1, 0) == STATUS_SUCCESS &&
                  BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, 32, &l2, 0) == STATUS_SUCCESS &&
                  l1 == 32 && l2 == 32 && memcmp(z1, z2, 32) == 0,
                  "2: explicit ECDH matching Q agrees");
            if (s1) BCryptDestroySecret(s1);
            if (s2) BCryptDestroySecret(s2);
            s1 = s2 = NULL;
            /* Zeroed Q with NO_KEY_VALIDATION recomputes 7*(2G) and agrees identically */
            CHECK(BCryptSecretAgreement(k1, kz, &s1, 0) == STATUS_SUCCESS &&
                  BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z3, 32, &l3, 0) == STATUS_SUCCESS &&
                  l3 == 32 && memcmp(z1, z3, 32) == 0,
                  "2: explicit ECDH zeroed Q with NO_KEY_VALIDATION recomputes d*G");
            if (s1) BCryptDestroySecret(s1);
            s1 = NULL;
            /* Mismatched non-zero Q preserved under NO_KEY_VALIDATION -> 5*Q2 != 7*Q1 */
            CHECK(BCryptSecretAgreement(k1, km, &s1, 0) == STATUS_SUCCESS &&
                  BCryptSecretAgreement(km, k1, &s2, 0) == STATUS_SUCCESS &&
                  BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z2, 32, &l2, 0) == STATUS_SUCCESS &&
                  BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z3, 32, &l3, 0) == STATUS_SUCCESS &&
                  memcmp(z2, z3, 32) != 0,
                  "2: explicit ECDH NO_KEY_VALIDATION preserves non-zero Q");
            if (s1) BCryptDestroySecret(s1);
            if (s2) BCryptDestroySecret(s2);
        }
        if (k1) BCryptDestroyKey(k1);
        if (k2) BCryptDestroyKey(k2);
        if (km) BCryptDestroyKey(km);
        if (kz) BCryptDestroyKey(kz);
        BCryptCloseAlgorithmProvider(dh, 0);
    }
}

/* 3. Curve25519 SPKI export + GLE=0 parity */
static void test_spki_curve25519_parity(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "3: load crypt32");
    if (!hc) return;
    typedef BOOL (WINAPI *exp_spki_t)(BCRYPT_KEY_HANDLE, DWORD, LPCSTR, DWORD, void *, PCERT_PUBLIC_KEY_INFO, DWORD *);
    exp_spki_t pExp = (exp_spki_t)(void *)GetProcAddress(hc, "CryptExportPublicKeyInfoFromBCryptKeyHandle");
    CHECK(pExp != NULL, "3: GetProcAddress CryptExportPublicKeyInfoFromBCryptKeyHandle");
    if (!pExp) return;

    /* Curve25519 */
    BCRYPT_ALG_HANDLE c255 = NULL;
    BCRYPT_KEY_HANDLE ck = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&c255, L"ECDH", NULL, 0) == STATUS_SUCCESS &&
          BCryptSetProperty(c255, L"ECCCurveName", (PUCHAR)L"curve25519", sizeof L"curve25519", 0) == STATUS_SUCCESS &&
          BCryptGenerateKeyPair(c255, &ck, 255, 0) == STATUS_SUCCESS &&
          BCryptFinalizeKeyPair(ck, 0) == STATUS_SUCCESS, "3: generate curve25519 key");
    if (ck) {
        DWORD cb = 0;
        SetLastError(0x55AA1234u);
        BOOL ok1 = pExp(ck, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
        DWORD gle1 = GetLastError();
        CHECK(ok1 && gle1 == 0 && cb > sizeof(CERT_PUBLIC_KEY_INFO),
              "3: curve25519 SPKI size ok=%d gle=%lu cb=%lu", ok1, gle1, cb);
        PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
        CHECK(info != NULL, "3: alloc spki");
        if (info) {
            SetLastError(0x55AA1234u);
            BOOL ok2 = pExp(ck, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb);
            DWORD gle2 = GetLastError();
            CHECK(ok2 && gle2 == 0, "3: curve25519 SPKI fill ok=%d gle=%lu", ok2, gle2);
            CHECK(info->Algorithm.pszObjId && strcmp(info->Algorithm.pszObjId, "1.3.101.110") == 0,
                  "3: curve25519 OID=%s", info->Algorithm.pszObjId ? info->Algorithm.pszObjId : "(null)");
            CHECK(info->Algorithm.Parameters.cbData == 0, "3: curve25519 absent params");
            CHECK(info->PublicKey.cbData == 32 && info->PublicKey.cUnusedBits == 0 && info->PublicKey.pbData != NULL,
                  "3: curve25519 32-byte raw pubkey (got %lu)", info->PublicKey.cbData);
            /* Verify bytes match reversed big-endian X from BCRYPT_ECCPUBLIC_BLOB */
            BYTE eblob[128]; ULONG ecb = 0;
            if (BCryptExportKey(ck, NULL, BCRYPT_ECCPUBLIC_BLOB, eblob, sizeof eblob, &ecb, 0) == STATUS_SUCCESS && ecb == 72) {
                int rev_ok = 1;
                for (int i = 0; i < 32; i++) if (info->PublicKey.pbData[i] != eblob[8 + 31 - i]) rev_ok = 0;
                CHECK(rev_ok, "3: curve25519 SPKI pubkey matches RFC 7748 LE order");
            }
            free(info);
        }
        BCryptDestroyKey(ck);
    }
    if (c255) BCryptCloseAlgorithmProvider(c255, 0);

    /* RSA clears GLE to 0 on success */
    BCRYPT_ALG_HANDLE ralg = NULL; BCRYPT_KEY_HANDLE rk = NULL;
    if (BCryptOpenAlgorithmProvider(&ralg, BCRYPT_RSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS &&
        BCryptImportKeyPair(ralg, NULL, BCRYPT_RSAPRIVATE_BLOB, &rk, (PUCHAR)kRsa1024Priv, sizeof kRsa1024Priv, 0) == STATUS_SUCCESS) {
        DWORD cb = 0;
        SetLastError(0x55AA1234u);
        BOOL ok = pExp(rk, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
        CHECK(ok && GetLastError() == 0 && cb > sizeof(CERT_PUBLIC_KEY_INFO),
              "3: RSA SPKI size clears GLE (gle=%lu)", GetLastError());
        BCryptDestroyKey(rk);
    }
    if (ralg) BCryptCloseAlgorithmProvider(ralg, 0);
}

/* 4. AES-KW / KEK wrap rejection on RSA/ECC blobs + symmetric AES-KW roundtrip */
static void test_wrap_rejection_and_aeskw(void)
{
    BCRYPT_KEY_HANDLE kek = NULL, sym = NULL, sym2 = NULL, rsa = NULL, ecc = NULL, imp = NULL;
    BYTE kbytes[32], sbytes[16], buf[2048];
    for (int i = 0; i < 32; i++) kbytes[i] = (BYTE)(0x11 + i);
    for (int i = 0; i < 16; i++) sbytes[i] = (BYTE)(0x80 + i);
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &kek, NULL, 0, kbytes, 32, 0) == STATUS_SUCCESS &&
          BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &sym, NULL, 0, sbytes, 16, 0) == STATUS_SUCCESS &&
          BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAPRIVATE_BLOB, &rsa, (PUCHAR)kRsa1024Priv, sizeof kRsa1024Priv, 0) == STATUS_SUCCESS &&
          BCryptGenerateKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, &ecc, 256, 0) == STATUS_SUCCESS &&
          BCryptFinalizeKeyPair(ecc, 0) == STATUS_SUCCESS, "4: setup keys");
    if (kek && sym && rsa && ecc) {
        ULONG cb = 0;
        /* Asymmetric blobs with KEK -> STATUS_NOT_SUPPORTED */
        CHECK(BCryptExportKey(rsa, kek, BCRYPT_RSAPRIVATE_BLOB, buf, sizeof buf, &cb, 0) == STATUS_NOT_SUPPORTED,
              "4: BCryptExportKey(RSA, kek) -> STATUS_NOT_SUPPORTED");
        CHECK(BCryptExportKey(ecc, kek, BCRYPT_ECCPRIVATE_BLOB, buf, sizeof buf, &cb, 0) == STATUS_NOT_SUPPORTED,
              "4: BCryptExportKey(ECC, kek) -> STATUS_NOT_SUPPORTED");
        CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, kek, BCRYPT_RSAPRIVATE_BLOB, &imp, (PUCHAR)kRsa1024Priv, sizeof kRsa1024Priv, 0) == STATUS_NOT_SUPPORTED,
              "4: BCryptImportKeyPair(RSA, kek) -> STATUS_NOT_SUPPORTED");

        /* Symmetric BCRYPT_AES_WRAP_KEY_BLOB still works end-to-end */
        CHECK(BCryptExportKey(sym, kek, BCRYPT_AES_WRAP_KEY_BLOB, buf, sizeof buf, &cb, 0) == STATUS_SUCCESS && cb == 24,
              "4: symmetric AES-KW wrap");
        CHECK(BCryptImportKey(BCRYPT_AES_ECB_ALG_HANDLE, kek, BCRYPT_AES_WRAP_KEY_BLOB, &sym2, NULL, 0, buf, cb, 0) == STATUS_SUCCESS && sym2,
              "4: symmetric AES-KW unwrap");
        if (sym2) {
            BYTE pt[16] = { 1, 2, 3, 4 }, c1[16], c2[16]; ULONG l1 = 0, l2 = 0;
            CHECK(BCryptEncrypt(sym, pt, 16, NULL, NULL, 0, c1, 16, &l1, 0) == STATUS_SUCCESS &&
                  BCryptEncrypt(sym2, pt, 16, NULL, NULL, 0, c2, 16, &l2, 0) == STATUS_SUCCESS &&
                  memcmp(c1, c2, 16) == 0, "4: AES-KW unwrapped key encrypts identically");
            BCryptDestroyKey(sym2);
        }
    }
    if (kek) BCryptDestroyKey(kek);
    if (sym) BCryptDestroyKey(sym);
    if (rsa) BCryptDestroyKey(rsa);
    if (ecc) BCryptDestroyKey(ecc);

    /* NCrypt wrapping rejection on RSAPRIVATEBLOB / ECCPRIVATEBLOB */
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    if (hn) {
        typedef SECURITY_STATUS (WINAPI *nc_open_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
        typedef SECURITY_STATUS (WINAPI *nc_free_t)(NCRYPT_HANDLE);
        typedef SECURITY_STATUS (WINAPI *nc_create_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
        typedef SECURITY_STATUS (WINAPI *nc_setp_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
        typedef SECURITY_STATUS (WINAPI *nc_fin_t)(NCRYPT_KEY_HANDLE, DWORD);
        typedef SECURITY_STATUS (WINAPI *nc_exp_t)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, PBYTE, DWORD, DWORD *, DWORD);
        typedef SECURITY_STATUS (WINAPI *nc_imp_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
        nc_open_t pOpen = (nc_open_t)(void *)GetProcAddress(hn, "NCryptOpenStorageProvider");
        nc_free_t pFree = (nc_free_t)(void *)GetProcAddress(hn, "NCryptFreeObject");
        nc_create_t pCreate = (nc_create_t)(void *)GetProcAddress(hn, "NCryptCreatePersistedKey");
        nc_setp_t pSetP = (nc_setp_t)(void *)GetProcAddress(hn, "NCryptSetProperty");
        nc_fin_t pFin = (nc_fin_t)(void *)GetProcAddress(hn, "NCryptFinalizeKey");
        nc_exp_t pExp = (nc_exp_t)(void *)GetProcAddress(hn, "NCryptExportKey");
        nc_imp_t pImp = (nc_imp_t)(void *)GetProcAddress(hn, "NCryptImportKey");
        NCRYPT_PROV_HANDLE ksp = 0;
        if (pOpen && pOpen(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp) {
            NCRYPT_KEY_HANDLE wk = 0, tgt = 0, impk = 0;
            DWORD pol = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
            CHECK(pCreate(ksp, &wk, BCRYPT_RSA_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS && pFin(wk, 0) == ERROR_SUCCESS &&
                  pCreate(ksp, &tgt, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS &&
                  pSetP(tgt, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, sizeof pol, 0) == ERROR_SUCCESS &&
                  pFin(tgt, 0) == ERROR_SUCCESS, "4: setup NCrypt keys");
            if (wk && tgt) {
                DWORD cb = 0;
                CHECK(pExp(tgt, wk, BCRYPT_ECCPRIVATE_BLOB, NULL, buf, sizeof buf, &cb, 0) == NTE_NOT_SUPPORTED,
                      "4: NCryptExportKey(ECC, wrap) -> NTE_NOT_SUPPORTED");
                CHECK(pImp(ksp, wk, BCRYPT_ECCPRIVATE_BLOB, NULL, &impk, (PBYTE)kRsa1024Priv, sizeof kRsa1024Priv, 0) == NTE_NOT_SUPPORTED,
                      "4: NCryptImportKey(ECC, wrap) -> NTE_NOT_SUPPORTED");
            }
            if (wk) pFree(wk);
            if (tgt) pFree(tgt);
            pFree(ksp);
        }
    }
}

/* 5. MSCryptConvertRsaPrivateBlobToFullRsaBlob parity & roundtrip */
static void test_rsa2_to_full_parity(void)
{
    HMODULE hm = LoadLibraryA("bcryptprimitives.dll");
    CHECK(hm != NULL, "5: load bcryptprimitives");
    if (!hm) return;
    typedef NTSTATUS (WINAPI *conv_t)(const void *, ULONG, void *, ULONG, ULONG *);
    conv_t pConv = (conv_t)(void *)GetProcAddress(hm, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    CHECK(pConv != NULL, "5: GetProcAddress MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    if (!pConv) return;

    BYTE bad[32], mod[320], full[1024];
    ULONG out_cb = 0;
    memset(bad, 0x41, sizeof bad);

    /* Framing errors -> NTE_BAD_DATA (0x80090005) */
    CHECK(pConv(NULL, 0, NULL, 0, &out_cb) == (NTSTATUS)0x80090005u, "5: NULL -> NTE_BAD_DATA");
    CHECK(pConv(bad, 23, full, sizeof full, &out_cb) == (NTSTATUS)0x80090005u, "5: <24B -> NTE_BAD_DATA");
    CHECK(pConv(bad, sizeof bad, full, sizeof full, &out_cb) == (NTSTATUS)0x80090005u, "5: bad magic -> NTE_BAD_DATA");
    CHECK(pConv(kRsa1024Priv, 148, full, sizeof full, &out_cb) == (NTSTATUS)0x80090005u, "5: truncated < in_need -> NTE_BAD_DATA");
    memcpy(mod, kRsa1024Priv, sizeof kRsa1024Priv);
    *(ULONG *)(mod + 20) = 0xFF000040u; /* cbq makes in_need > in_len */
    CHECK(pConv(mod, sizeof kRsa1024Priv, full, sizeof full, &out_cb) == (NTSTATUS)0x80090005u, "5: huge cbq -> NTE_BAD_DATA");

    /* Parameter / math errors -> STATUS_INVALID_PARAMETER (0xC000000D) */
    memcpy(mod, kRsa1024Priv, sizeof kRsa1024Priv);
    mod[270] = 0x01; /* corrupted prime Q (mut_rsa2 seed 5) */
    CHECK(pConv(mod, sizeof kRsa1024Priv, full, sizeof full, &out_cb) == STATUS_INVALID_PARAMETER,
          "5: corrupted prime Q -> STATUS_INVALID_PARAMETER");
    memcpy(mod, kRsa1024Priv, sizeof kRsa1024Priv);
    *(ULONG *)(mod + 16) = 0; /* cbp == 0, in_len >= in_need (mut_rsa2 seed 11) */
    CHECK(pConv(mod, sizeof kRsa1024Priv, full, sizeof full, &out_cb) == STATUS_INVALID_PARAMETER,
          "5: cbp==0 -> STATUS_INVALID_PARAMETER");
    memcpy(mod, kRsa1024Priv, sizeof kRsa1024Priv);
    memset(mod + sizeof kRsa1024Priv, 0xEE, 24);
    mod[147] = 0xFF; /* trailing bytes + corrupted N (mut_rsa2 seed 2) */
    CHECK(pConv(mod, sizeof kRsa1024Priv + 24, full, sizeof full, &out_cb) == STATUS_INVALID_PARAMETER,
          "5: trailing + corrupted N -> STATUS_INVALID_PARAMETER");

    /* Valid conversion (including with trailing bytes) -> RSA3 + BCrypt sign/verify */
    memcpy(mod, kRsa1024Priv, sizeof kRsa1024Priv);
    memset(mod + sizeof kRsa1024Priv, 0xAA, 16);
    CHECK(pConv(mod, sizeof kRsa1024Priv + 16, NULL, 0, &out_cb) == STATUS_SUCCESS && out_cb == 603,
          "5: valid size query == 603 (got %lu)", out_cb);
    CHECK(pConv(mod, sizeof kRsa1024Priv + 16, full, out_cb - 1, &out_cb) == STATUS_BUFFER_TOO_SMALL && out_cb == 603,
          "5: short output -> STATUS_BUFFER_TOO_SMALL");
    CHECK(pConv(mod, sizeof kRsa1024Priv + 16, full, sizeof full, &out_cb) == STATUS_SUCCESS &&
          out_cb == 603 && *(const ULONG *)full == BCRYPT_RSAFULLPRIVATE_MAGIC, "5: RSA2->RSA3 convert");

    BCRYPT_KEY_HANDLE rk = NULL;
    CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, &rk, full, out_cb, 0) == STATUS_SUCCESS && rk,
          "5: import converted RSA3");
    if (rk) {
        BYTE h32[32], sig[256]; ULONG sl = 0;
        memset(h32, 0x5A, sizeof h32);
        BCRYPT_PKCS1_PADDING_INFO pi = { BCRYPT_SHA256_ALGORITHM };
        CHECK(BCryptSignHash(rk, &pi, h32, 32, sig, sizeof sig, &sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS &&
              BCryptVerifySignature(rk, &pi, h32, 32, sig, sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS,
              "5: converted RSA3 sign/verify");
        BCryptDestroyKey(rk);
    }
}

/* 6. PKCS#8 ASN.1 error parity & roundtrip */
static void test_pkcs8_asn1_parity(void)
{
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    CHECK(hn != NULL, "6: load ncrypt");
    if (!hn) return;
    typedef SECURITY_STATUS (WINAPI *nc_open_t)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_free_t)(NCRYPT_HANDLE);
    typedef SECURITY_STATUS (WINAPI *nc_create_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_setp_t)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_fin_t)(NCRYPT_KEY_HANDLE, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_exp_t)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_imp_t)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_sign_t)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
    typedef SECURITY_STATUS (WINAPI *nc_ver_t)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
    nc_open_t pOpen = (nc_open_t)(void *)GetProcAddress(hn, "NCryptOpenStorageProvider");
    nc_free_t pFree = (nc_free_t)(void *)GetProcAddress(hn, "NCryptFreeObject");
    nc_create_t pCreate = (nc_create_t)(void *)GetProcAddress(hn, "NCryptCreatePersistedKey");
    nc_setp_t pSetP = (nc_setp_t)(void *)GetProcAddress(hn, "NCryptSetProperty");
    nc_fin_t pFin = (nc_fin_t)(void *)GetProcAddress(hn, "NCryptFinalizeKey");
    nc_exp_t pExp = (nc_exp_t)(void *)GetProcAddress(hn, "NCryptExportKey");
    nc_imp_t pImp = (nc_imp_t)(void *)GetProcAddress(hn, "NCryptImportKey");
    nc_sign_t pSign = (nc_sign_t)(void *)GetProcAddress(hn, "NCryptSignHash");
    nc_ver_t pVer = (nc_ver_t)(void *)GetProcAddress(hn, "NCryptVerifySignature");

    NCRYPT_PROV_HANDLE ksp = 0;
    CHECK(pOpen && pOpen(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp, "6: open KSP");
    if (!ksp) return;

    /* Valid outer PrivateKeyInfo with 5-integer truncated inner RSAPrivateKey */
    static const BYTE base_p8[] = {
        0x30, 0x24, 0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48,
        0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x10,
        0x30, 0x0E, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03, 0x02, 0x01, 0x02
    };
    BYTE buf[64];
    NCRYPT_KEY_HANDLE nk = 0;

    /* Inner RSAPrivateKey EOD -> CRYPT_E_ASN1_EOD (0x80093102) */
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, (PBYTE)base_p8, sizeof base_p8, 0) == (SECURITY_STATUS)0x80093102,
          "6: inner RSA EOD -> CRYPT_E_ASN1_EOD");

    /* Inner RSAPrivateKey BADTAG (0x01 instead of 0x30) -> CRYPT_E_ASN1_BADTAG (0x8009310B) */
    memcpy(buf, base_p8, sizeof base_p8);
    buf[22] = 0x01;
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x8009310B,
          "6: inner RSA bad outer tag -> CRYPT_E_ASN1_BADTAG");
    memcpy(buf, base_p8, sizeof base_p8);
    buf[30] = 0x03; /* 3rd field BIT STRING instead of INTEGER */
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x8009310B,
          "6: inner RSA bad field tag -> CRYPT_E_ASN1_BADTAG");

    /* Inner RSAPrivateKey CORRUPT (length 0xFF and zero-length INTEGER) -> CRYPT_E_ASN1_CORRUPT (0x80093103) */
    memcpy(buf, base_p8, sizeof base_p8);
    buf[25] = 0xFF;
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x80093103,
          "6: inner RSA 0xFF length -> CRYPT_E_ASN1_CORRUPT");
    memcpy(buf, base_p8, sizeof base_p8);
    buf[31] = 0x00; /* 02 00 zero-length INTEGER */
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x80093103,
          "6: inner RSA zero-len INTEGER -> CRYPT_E_ASN1_CORRUPT");

    /* Unknown OID (1.2.840.113549.1.0.1) -> NTE_BAD_ALGID (0x80090008) */
    memcpy(buf, base_p8, sizeof base_p8);
    buf[16] = 0x00;
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x80090008,
          "6: unknown OID -> NTE_BAD_ALGID");

    /* Outer DER errors (truncated, bad version tag, invalid OID sub-ID) -> CRYPT_E_BAD_ENCODE (0x80092002) */
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, (PBYTE)base_p8, 25, 0) == (SECURITY_STATUS)0x80092002,
          "6: truncated outer -> CRYPT_E_BAD_ENCODE");
    memcpy(buf, base_p8, sizeof base_p8);
    buf[2] = 0x80;
    CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, sizeof base_p8, 0) == (SECURITY_STATUS)0x80092002,
          "6: bad outer version tag -> CRYPT_E_BAD_ENCODE");

    /* Full end-to-end plain + password-encrypted PKCS#8 export/import + sign/verify */
    NCRYPT_KEY_HANDLE k = 0, k2 = 0, k3 = 0;
    DWORD pol = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
    CHECK(pCreate(ksp, &k, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS &&
          pSetP(k, NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, sizeof pol, 0) == ERROR_SUCCESS &&
          pFin(k, 0) == ERROR_SUCCESS, "6: create ECDSA key for PKCS#8 roundtrip");
    if (k) {
        BYTE der[2048], enc[2048];
        DWORD cb_der = 0, cb_enc = 0;
        CHECK(pExp(k, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, der, sizeof der, &cb_der, 0) == ERROR_SUCCESS && cb_der > 32,
              "6: plain PKCS#8 export");
        CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, der, cb_der, 0) == ERROR_SUCCESS && k2,
              "6: plain PKCS#8 import");
        static WCHAR pw[] = L"f6_pass!";
        NCryptBuffer pb = { sizeof pw, NCRYPTBUFFER_PKCS_SECRET, pw };
        NCryptBufferDesc pd = { NCRYPTBUFFER_VERSION, 1, &pb };
        CHECK(pExp(k, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &pd, enc, sizeof enc, &cb_enc, 0) == ERROR_SUCCESS && cb_enc > 32,
              "6: encrypted PKCS#8 export");
        CHECK(pImp(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &pd, &k3, enc, cb_enc, 0) == ERROR_SUCCESS && k3,
              "6: encrypted PKCS#8 import");
        if (k2 && k3) {
            BYTE h32[32], sig[128]; DWORD sl = 0;
            memset(h32, 0x33, sizeof h32);
            CHECK(pSign(k2, NULL, h32, 32, sig, sizeof sig, &sl, 0) == ERROR_SUCCESS &&
                  pVer(k3, NULL, h32, 32, sig, sl, 0) == ERROR_SUCCESS,
                  "6: PKCS#8 plain & encrypted keys cross-verify");
        }
        if (k2) pFree(k2);
        if (k3) pFree(k3);
        pFree(k);
    }
    pFree(ksp);
}

int main(void)
{
    test_mlkem_parity();
    test_explicit_ecc_parity();
    test_spki_curve25519_parity();
    test_wrap_rejection_and_aeskw();
    test_rsa2_to_full_parity();
    test_pkcs8_asn1_parity();
    if (g_fails) {
        printf("TEST_FUZZ_F6_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F6_1440 OK\n");
    return 0;
}
