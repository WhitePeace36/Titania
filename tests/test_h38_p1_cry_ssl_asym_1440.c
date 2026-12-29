/* Regression test for Hunt 37+38 P1 Crypto/CNG/SSL/Cert batch:
 *   H37-CS-10 (crypto_cng_asym.inc): RSA-OAEP BCRYPT_OAEP_PADDING_INFO TOCTOU, cbLabel > INT_MAX, OOM
 *   H38-SEC-04 (crypto_cng_asym.inc): sig_ctx PSS/PKCS1 TOCTOU & PSS cbSalt 0xFFFFFFFE bypass
 *   H38-SEC-08 (crypto_cng_sym.inc): CCM chained TryBuf & BCryptDuplicateKey + overlap run()
 *   H38-SEC-09 (crypto_ssl.inc, crypt_cert.cpp, crypt_keys.cpp): SslEnumCipherSuites,
 *              CertComparePublicKeyInfo, CertFindRDNAttr, PFXExportCertStoreEx guest TOCTOU
 *   H38-SEC-10 (crypto_ssl.inc): SslGenerateMasterKey / SslImportMasterKey TLS RSA key exchange
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#endif
#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002L)
#endif

/* ---- 1 & 2. H37-CS-10 (OAEP) + H38-SEC-04 (PSS / PKCS1) ---- */
typedef struct {
    volatile LONG stop;
    BCRYPT_OAEP_PADDING_INFO *oi;
    BYTE *good_lbl;
    ULONG good_len;
} OaepRaceCtx;

static DWORD WINAPI oaep_mutator(void *arg)
{
    OaepRaceCtx *c = (OaepRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if ((n & 3u) == 0) {
            c->oi->pszAlgId = L"SHA256";
            c->oi->pbLabel = c->good_lbl;
            c->oi->cbLabel = c->good_len;
        } else if ((n & 3u) == 1) {
            c->oi->cbLabel = 0x80000001u;
        } else if ((n & 3u) == 2) {
            c->oi->pbLabel = (PUCHAR)(uintptr_t)0xDEAD0000u;
            c->oi->cbLabel = 64;
        } else {
            c->oi->pszAlgId = (LPCWSTR)(uintptr_t)0xDEAD0000u;
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    BCRYPT_PSS_PADDING_INFO *pss;
    BCRYPT_PKCS1_PADDING_INFO *pkcs1;
} SigRaceCtx;

static DWORD WINAPI pss_mutator(void *arg)
{
    SigRaceCtx *c = (SigRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if (n & 1u) {
            c->pss->pszAlgId = L"SHA256";
            c->pss->cbSalt = 16; /* wrong salt for a cbSalt=32 signature */
        } else if ((n & 3u) == 2) {
            c->pss->pszAlgId = L"SHA256";
            c->pss->cbSalt = 0xFFFFFFFEu; /* RSA_PSS_SALTLEN_AUTO (-2) */
        } else {
            c->pss->pszAlgId = (LPCWSTR)(uintptr_t)0xDEAD0000u;
            c->pss->cbSalt = 0xFFFFFFFEu;
        }
    }
    return 0;
}

static DWORD WINAPI pkcs1_mutator(void *arg)
{
    SigRaceCtx *c = (SigRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if ((n & 3u) == 0) c->pkcs1->pszAlgId = L"SHA256";
        else if ((n & 3u) == 1) c->pkcs1->pszAlgId = NULL;
        else c->pkcs1->pszAlgId = (LPCWSTR)(uintptr_t)0xDEAD0000u;
    }
    return 0;
}

static void test_oaep_and_sig_ctx(void)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RSA_ALGORITHM, NULL, 0);
    CHK(st == STATUS_SUCCESS && hAlg, "BCryptOpenAlgorithmProvider(RSA) st=0x%lx", (unsigned long)st);
    if (st != STATUS_SUCCESS) return;

    st = BCryptGenerateKeyPair(hAlg, &hKey, 2048, 0);
    CHK(st == STATUS_SUCCESS && hKey, "BCryptGenerateKeyPair(2048) st=0x%lx", (unsigned long)st);
    if (st == STATUS_SUCCESS) st = BCryptFinalizeKeyPair(hKey, 0);
    CHK(st == STATUS_SUCCESS, "BCryptFinalizeKeyPair st=0x%lx", (unsigned long)st);
    if (st != STATUS_SUCCESS) { BCryptCloseAlgorithmProvider(hAlg, 0); return; }

    /* H37-CS-10: RSA-OAEP with valid label, >INT_MAX cbLabel, and TOCTOU race */
    BYTE pt[32] = "OAEP-H37-CS-10-plaintext-check!";
    BYTE lbl[16] = "oaep-label-test";
    BYTE ct[256] = {0}, dec[256] = {0};
    ULONG cbCt = 0, cbDec = 0;
    BCRYPT_OAEP_PADDING_INFO oi = { L"SHA256", lbl, sizeof(lbl) };
    st = BCryptEncrypt(hKey, pt, sizeof(pt), &oi, NULL, 0, ct, sizeof(ct), &cbCt, BCRYPT_PAD_OAEP);
    CHK(st == STATUS_SUCCESS && cbCt == 256, "OAEP encrypt st=0x%lx cb=%lu", (unsigned long)st, (unsigned long)cbCt);
    st = BCryptDecrypt(hKey, ct, cbCt, &oi, NULL, 0, dec, sizeof(dec), &cbDec, BCRYPT_PAD_OAEP);
    CHK(st == STATUS_SUCCESS && cbDec == sizeof(pt) && memcmp(dec, pt, sizeof(pt)) == 0,
        "OAEP decrypt st=0x%lx cb=%lu", (unsigned long)st, (unsigned long)cbDec);

    /* cbLabel > INT_MAX must fail with STATUS_INVALID_PARAMETER (not wrap negative) */
    BCRYPT_OAEP_PADDING_INFO bad_oi = { L"SHA256", lbl, 0x80000001u };
    st = BCryptEncrypt(hKey, pt, sizeof(pt), &bad_oi, NULL, 0, ct, sizeof(ct), &cbCt, BCRYPT_PAD_OAEP);
    CHK(st == STATUS_INVALID_PARAMETER, "OAEP cbLabel>INT_MAX encrypt st=0x%lx", (unsigned long)st);
    st = BCryptDecrypt(hKey, ct, 256, &bad_oi, NULL, 0, dec, sizeof(dec), &cbDec, BCRYPT_PAD_OAEP);
    CHK(st == STATUS_INVALID_PARAMETER, "OAEP cbLabel>INT_MAX decrypt st=0x%lx", (unsigned long)st);

    /* OAEP TOCTOU stress */
    {
        BCRYPT_OAEP_PADDING_INFO race_oi = { L"SHA256", lbl, sizeof(lbl) };
        OaepRaceCtx rc = { 0, &race_oi, lbl, sizeof(lbl) };
        HANDLE th = CreateThread(NULL, 0, oaep_mutator, &rc, 0, NULL);
        for (int i = 0; i < 400; i++) {
            ULONG n = 0;
            BCryptEncrypt(hKey, pt, sizeof(pt), &race_oi, NULL, 0, ct, sizeof(ct), &n, BCRYPT_PAD_OAEP);
            BCryptDecrypt(hKey, ct, 256, &race_oi, NULL, 0, dec, sizeof(dec), &n, BCRYPT_PAD_OAEP);
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(1, "OAEP TOCTOU survived");
    }

    /* H38-SEC-04: PSS salt enforcement + 0xFFFFFFFE rejection + TOCTOU bypass test */
    BYTE hash[32];
    for (int i = 0; i < 32; i++) hash[i] = (BYTE)(0xA0 + i);
    BYTE sig[256] = {0};
    ULONG cbSig = 0;
    BCRYPT_PSS_PADDING_INFO pss32 = { L"SHA256", 32 };
    st = BCryptSignHash(hKey, &pss32, hash, sizeof(hash), sig, sizeof(sig), &cbSig, BCRYPT_PAD_PSS);
    CHK(st == STATUS_SUCCESS && cbSig == 256, "PSS sign(salt=32) st=0x%lx", (unsigned long)st);
    st = BCryptVerifySignature(hKey, &pss32, hash, sizeof(hash), sig, cbSig, BCRYPT_PAD_PSS);
    CHK(st == STATUS_SUCCESS, "PSS verify(salt=32) st=0x%lx", (unsigned long)st);

    BCRYPT_PSS_PADDING_INFO pss16 = { L"SHA256", 16 };
    st = BCryptVerifySignature(hKey, &pss16, hash, sizeof(hash), sig, cbSig, BCRYPT_PAD_PSS);
    CHK(st == STATUS_INVALID_SIGNATURE, "PSS verify(salt=16 on 32) st=0x%lx", (unsigned long)st);

    BCRYPT_PSS_PADDING_INFO pss_auto = { L"SHA256", 0xFFFFFFFEu };
    st = BCryptVerifySignature(hKey, &pss_auto, hash, sizeof(hash), sig, cbSig, BCRYPT_PAD_PSS);
    CHK(st == STATUS_INVALID_PARAMETER, "PSS verify(salt=0xFFFFFFFE) st=0x%lx", (unsigned long)st);

    {
        BCRYPT_PSS_PADDING_INFO race_pss = { L"SHA256", 16 };
        SigRaceCtx rc = { 0, &race_pss, NULL };
        HANDLE th = CreateThread(NULL, 0, pss_mutator, &rc, 0, NULL);
        int bypassed = 0;
        for (int i = 0; i < 1500; i++) {
            NTSTATUS vst = BCryptVerifySignature(hKey, &race_pss, hash, sizeof(hash), sig, cbSig, BCRYPT_PAD_PSS);
            if (vst == STATUS_SUCCESS) bypassed++;
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(bypassed == 0, "PSS TOCTOU salt bypass count=%d (must be 0)", bypassed);
    }

    /* PKCS1 TOCTOU stress */
    {
        BCRYPT_PKCS1_PADDING_INFO pk = { L"SHA256" };
        BYTE pk_sig[256] = {0};
        ULONG cbPkSig = 0;
        st = BCryptSignHash(hKey, &pk, hash, sizeof(hash), pk_sig, sizeof(pk_sig), &cbPkSig, BCRYPT_PAD_PKCS1);
        CHK(st == STATUS_SUCCESS && cbPkSig == 256, "PKCS1 sign st=0x%lx", (unsigned long)st);
        BCRYPT_PKCS1_PADDING_INFO race_pk = { L"SHA256" };
        SigRaceCtx rc = { 0, NULL, &race_pk };
        HANDLE th = CreateThread(NULL, 0, pkcs1_mutator, &rc, 0, NULL);
        for (int i = 0; i < 800; i++) {
            BCryptVerifySignature(hKey, &race_pk, hash, sizeof(hash), pk_sig, cbPkSig, BCRYPT_PAD_PKCS1);
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(1, "PKCS1 TOCTOU survived");
    }

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
}

/* ---- 3. H38-SEC-08 (CCM chained TryBuf + BCryptDuplicateKey + overlapping run) ---- */
static void test_ccm_chained_and_dup(void)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL, hDup = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    CHK(st == STATUS_SUCCESS, "AES open st=0x%lx", (unsigned long)st);
    if (st != STATUS_SUCCESS) return;

    st = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CCM,
                           sizeof(BCRYPT_CHAIN_MODE_CCM), 0);
    CHK(st == STATUS_SUCCESS, "AES set CCM st=0x%lx", (unsigned long)st);

    BYTE key_mat[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    st = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key_mat, sizeof(key_mat), 0);
    CHK(st == STATUS_SUCCESS && hKey, "AES gen key st=0x%lx", (unsigned long)st);
    if (st != STATUS_SUCCESS) { BCryptCloseAlgorithmProvider(hAlg, 0); return; }

    BYTE nonce[12] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B };
    BYTE aad1[13] = "header-part1-";
    BYTE aad2[11] = "header-p2!!";
    BYTE pt1[37], pt2[45];
    for (int i = 0; i < (int)sizeof(pt1); i++) pt1[i] = (BYTE)(i * 3 + 7);
    for (int i = 0; i < (int)sizeof(pt2); i++) pt2[i] = (BYTE)(0xF0 - i);

    BYTE iv[16] = {0}, mac1[16] = {0}, mac2[16] = {0};
    BYTE tag1[16] = {0}, tag2[16] = {0};
    BYTE ct1a[64] = {0}, ct1b[64] = {0}, ct2b[64] = {0};
    ULONG cb = 0;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = aad1; ai.cbAuthData = sizeof(aad1);
    ai.pbTag = tag1; ai.cbTag = sizeof(tag1);
    ai.pbMacContext = mac1; ai.cbMacContext = sizeof(mac1);
    ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

    /* Chunk 1: AAD1 only */
    st = BCryptEncrypt(hKey, NULL, 0, &ai, iv, sizeof(iv), NULL, 0, &cb, 0);
    CHK(st == STATUS_SUCCESS, "CCM chain AAD1 st=0x%lx", (unsigned long)st);

    /* Chunk 2: AAD2 + pt1 */
    ai.pbAuthData = aad2; ai.cbAuthData = sizeof(aad2);
    st = BCryptEncrypt(hKey, pt1, sizeof(pt1), &ai, iv, sizeof(iv), ct1a, sizeof(ct1a), &cb, 0);
    CHK(st == STATUS_SUCCESS && cb == sizeof(pt1), "CCM chain AAD2+pt1 st=0x%lx cb=%lu", (unsigned long)st, (unsigned long)cb);

    /* Duplicate key mid-chain (exercises chain_clone with TryBuf data/aad + fixed nonce) */
    st = BCryptDuplicateKey(hKey, &hDup, NULL, 0, 0);
    CHK(st == STATUS_SUCCESS && hDup, "BCryptDuplicateKey CCM st=0x%lx", (unsigned long)st);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai2 = ai;
    memcpy(mac2, mac1, sizeof(mac1));
    ai2.pbMacContext = mac2;
    ai2.pbTag = tag2;
    ai.pbAuthData = NULL; ai.cbAuthData = 0;
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    st = BCryptEncrypt(hKey, pt2, sizeof(pt2), &ai, iv, sizeof(iv), ct1b, sizeof(ct1b), &cb, 0);
    CHK(st == STATUS_SUCCESS && cb == sizeof(pt2), "CCM chain final orig st=0x%lx", (unsigned long)st);

    if (hDup) {
        BYTE iv2[16] = {0};
        ai2.pbAuthData = NULL; ai2.cbAuthData = 0;
        ai2.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        st = BCryptEncrypt(hDup, pt2, sizeof(pt2), &ai2, iv2, sizeof(iv2), ct2b, sizeof(ct2b), &cb, 0);
        CHK(st == STATUS_SUCCESS && cb == sizeof(pt2), "CCM chain final dup st=0x%lx", (unsigned long)st);
        CHK(memcmp(ct1b, ct2b, sizeof(pt2)) == 0 && memcmp(tag1, tag2, sizeof(tag1)) == 0,
            "CCM duplicated chain ciphertext/tag mismatch");
        BCryptDestroyKey(hDup);
    }

    /* Chained decrypt round-trip */
    BYTE dec1[64] = {0}, dec2[64] = {0}, dmac[16] = {0}, div[16] = {0};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO dai;
    BCRYPT_INIT_AUTH_MODE_INFO(dai);
    dai.pbNonce = nonce; dai.cbNonce = sizeof(nonce);
    dai.pbAuthData = aad1; dai.cbAuthData = sizeof(aad1);
    dai.pbTag = tag1; dai.cbTag = sizeof(tag1);
    dai.pbMacContext = dmac; dai.cbMacContext = sizeof(dmac);
    dai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    st = BCryptDecrypt(hKey, NULL, 0, &dai, div, sizeof(div), NULL, 0, &cb, 0);
    CHK(st == STATUS_SUCCESS, "CCM dec AAD1 st=0x%lx", (unsigned long)st);
    dai.pbAuthData = aad2; dai.cbAuthData = sizeof(aad2);
    st = BCryptDecrypt(hKey, ct1a, sizeof(pt1), &dai, div, sizeof(div), dec1, sizeof(dec1), &cb, 0);
    CHK(st == STATUS_SUCCESS && cb == sizeof(pt1), "CCM dec pt1 st=0x%lx", (unsigned long)st);
    dai.pbAuthData = NULL; dai.cbAuthData = 0;
    dai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    st = BCryptDecrypt(hKey, ct1b, sizeof(pt2), &dai, div, sizeof(div), dec2, sizeof(dec2), &cb, 0);
    CHK(st == STATUS_SUCCESS && cb == sizeof(pt2) &&
        memcmp(dec1, pt1, sizeof(pt1)) == 0 && memcmp(dec2, pt2, sizeof(pt2)) == 0,
        "CCM chained decrypt round-trip st=0x%lx", (unsigned long)st);

    /* Tampered tag must fail */
    tag1[0] ^= 0xFF;
    BCRYPT_INIT_AUTH_MODE_INFO(dai);
    dai.pbNonce = nonce; dai.cbNonce = sizeof(nonce);
    dai.pbAuthData = aad1; dai.cbAuthData = sizeof(aad1);
    dai.pbTag = tag1; dai.cbTag = sizeof(tag1);
    dai.pbMacContext = dmac; dai.cbMacContext = sizeof(dmac);
    dai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    BCryptDecrypt(hKey, NULL, 0, &dai, div, sizeof(div), NULL, 0, &cb, 0);
    dai.pbAuthData = aad2; dai.cbAuthData = sizeof(aad2);
    BCryptDecrypt(hKey, ct1a, sizeof(pt1), &dai, div, sizeof(div), dec1, sizeof(dec1), &cb, 0);
    dai.pbAuthData = NULL; dai.cbAuthData = 0;
    dai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    st = BCryptDecrypt(hKey, ct1b, sizeof(pt2), &dai, div, sizeof(div), dec2, sizeof(dec2), &cb, 0);
    CHK(st == STATUS_AUTH_TAG_MISMATCH, "CCM tampered tag st=0x%lx", (unsigned long)st);

    BCryptDestroyKey(hKey);

    /* Overlapping input/output in CBC mode (exercises run() TryBuf tmp) */
    st = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                           sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    CHK(st == STATUS_SUCCESS, "AES set CBC st=0x%lx", (unsigned long)st);
    st = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, key_mat, sizeof(key_mat), 0);
    if (st == STATUS_SUCCESS) {
        BYTE buf[96], orig[64], cbc_iv[16];
        for (int i = 0; i < 64; i++) orig[i] = (BYTE)(i + 1);
        memcpy(buf, orig, 64);
        memset(cbc_iv, 0x42, 16);
        st = BCryptEncrypt(hKey, buf, 64, NULL, cbc_iv, 16, buf + 16, 64, &cb, 0);
        CHK(st == STATUS_SUCCESS && cb == 64, "CBC overlap enc st=0x%lx", (unsigned long)st);
        memset(cbc_iv, 0x42, 16);
        st = BCryptDecrypt(hKey, buf + 16, 64, NULL, cbc_iv, 16, buf, 64, &cb, 0);
        CHK(st == STATUS_SUCCESS && cb == 64 && memcmp(buf, orig, 64) == 0,
            "CBC overlap dec st=0x%lx", (unsigned long)st);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
}

/* ---- 4 & 5. H38-SEC-09 (SslEnumCipherSuites TOCTOU) + H38-SEC-10 (SSL RSA master key) ---- */
typedef struct { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; } T_NC_BUF;
typedef struct { ULONG ulVersion; ULONG cBuffers; T_NC_BUF *pBuffers; } T_NC_BUFDESC;

typedef LONG (WINAPI *fn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *fn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *fn_SslFreeBuffer)(void *);
typedef LONG (WINAPI *fn_SslEnumCipherSuites)(ULONG_PTR, ULONG_PTR, void **, void **, DWORD);
typedef LONG (WINAPI *fn_SslCreateEphemeralKey)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD, DWORD, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslExportKey)(ULONG_PTR, ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *fn_SslImportKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslGenerateMasterKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, T_NC_BUFDESC *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *fn_SslImportMasterKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, T_NC_BUFDESC *, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslCreateHandshakeHash)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslHashHandshake)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslComputeFinishedHash)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslExportKeyingMaterial)(ULONG_PTR, ULONG_PTR, char *, BYTE *, DWORD, BYTE *, WORD, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslGenerateSessionKeys)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, T_NC_BUFDESC *, DWORD);
typedef LONG (WINAPI *fn_SslEncryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD, DWORD);
typedef LONG (WINAPI *fn_SslDecryptPacket)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD);

typedef LONG (WINAPI *fn_NCryptOpenStorageProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *fn_NCryptCreatePersistedKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef LONG (WINAPI *fn_NCryptFinalizeKey)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *fn_NCryptFreeObject)(ULONG_PTR);

typedef struct {
    volatile LONG stop;
    void **pp_state;
    void *good_state;
} SslEnumRaceCtx;

static DWORD WINAPI ssl_enum_mutator(void *arg)
{
    SslEnumRaceCtx *c = (SslEnumRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        *(size_t *)c->good_state = 0;
        if (n & 1u) *c->pp_state = c->good_state;
        else *c->pp_state = (void *)(uintptr_t)0xDEAD0000u;
    }
    return 0;
}

static void test_ssl_rsa_and_enum(void)
{
    HMODULE nc = LoadLibraryW(L"ncrypt.dll");
    CHK(nc != NULL, "LoadLibraryW(ncrypt.dll)");
    if (!nc) return;

    fn_SslOpenProvider pOpen = (fn_SslOpenProvider)(void *)GetProcAddress(nc, "SslOpenProvider");
    fn_SslFreeObject pFreeObj = (fn_SslFreeObject)(void *)GetProcAddress(nc, "SslFreeObject");
    fn_SslFreeBuffer pFreeBuf = (fn_SslFreeBuffer)(void *)GetProcAddress(nc, "SslFreeBuffer");
    fn_SslEnumCipherSuites pEnumSuites = (fn_SslEnumCipherSuites)(void *)GetProcAddress(nc, "SslEnumCipherSuites");
    fn_SslCreateEphemeralKey pCreateEph = (fn_SslCreateEphemeralKey)(void *)GetProcAddress(nc, "SslCreateEphemeralKey");
    fn_SslExportKey pExportKey = (fn_SslExportKey)(void *)GetProcAddress(nc, "SslExportKey");
    fn_SslImportKey pImportKey = (fn_SslImportKey)(void *)GetProcAddress(nc, "SslImportKey");
    fn_SslGenerateMasterKey pGenMaster = (fn_SslGenerateMasterKey)(void *)GetProcAddress(nc, "SslGenerateMasterKey");
    fn_SslImportMasterKey pImpMaster = (fn_SslImportMasterKey)(void *)GetProcAddress(nc, "SslImportMasterKey");
    fn_SslCreateHandshakeHash pCreateHash = (fn_SslCreateHandshakeHash)(void *)GetProcAddress(nc, "SslCreateHandshakeHash");
    fn_SslHashHandshake pHashHs = (fn_SslHashHandshake)(void *)GetProcAddress(nc, "SslHashHandshake");
    fn_SslComputeFinishedHash pCompFin = (fn_SslComputeFinishedHash)(void *)GetProcAddress(nc, "SslComputeFinishedHash");
    fn_SslExportKeyingMaterial pEkm = (fn_SslExportKeyingMaterial)(void *)GetProcAddress(nc, "SslExportKeyingMaterial");
    fn_SslGenerateSessionKeys pGenSess = (fn_SslGenerateSessionKeys)(void *)GetProcAddress(nc, "SslGenerateSessionKeys");
    fn_SslEncryptPacket pEncPkt = (fn_SslEncryptPacket)(void *)GetProcAddress(nc, "SslEncryptPacket");
    fn_SslDecryptPacket pDecPkt = (fn_SslDecryptPacket)(void *)GetProcAddress(nc, "SslDecryptPacket");

    fn_NCryptOpenStorageProvider pNcOpen = (fn_NCryptOpenStorageProvider)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    fn_NCryptCreatePersistedKey pNcCreate = (fn_NCryptCreatePersistedKey)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    fn_NCryptFinalizeKey pNcFin = (fn_NCryptFinalizeKey)(void *)GetProcAddress(nc, "NCryptFinalizeKey");
    fn_NCryptFreeObject pNcFree = (fn_NCryptFreeObject)(void *)GetProcAddress(nc, "NCryptFreeObject");

    CHK(pOpen && pFreeObj && pFreeBuf && pEnumSuites && pCreateEph && pExportKey && pImportKey &&
        pGenMaster && pImpMaster && pCreateHash && pHashHs && pCompFin && pEkm && pGenSess && pEncPkt && pDecPkt,
        "Resolved Ssl* exports");
    if (!pOpen || !pGenMaster || !pImpMaster) return;

    ULONG_PTR hProv = 0;
    LONG rc = pOpen(&hProv, L"Microsoft SSL Protocol Provider", 0);
    CHK(rc == 0 && hProv, "SslOpenProvider rc=0x%lx", (unsigned long)rc);
    if (rc != 0) return;

    /* H38-SEC-09: SslEnumCipherSuites TOCTOU on *pp_enum_state */
    {
        void *suite = NULL;
        size_t good_state_val = 0;
        void *enum_state = &good_state_val;
        SslEnumRaceCtx rc_enum = { 0, &enum_state, &good_state_val };
        HANDLE th = CreateThread(NULL, 0, ssl_enum_mutator, &rc_enum, 0, NULL);
        for (int i = 0; i < 600; i++) {
            suite = NULL;
            if (pEnumSuites(hProv, 0, &suite, &enum_state, 0) == 0 && suite)
                pFreeBuf(suite);
        }
        InterlockedExchange(&rc_enum.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(1, "SslEnumCipherSuites TOCTOU survived");
    }

    /* H38-SEC-10: TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009C) RSA key exchange round-trip */
    ULONG_PTR hSrvRsa = 0, hCliPub = 0, hMasterC = 0, hMasterS = 0, hHash = 0;
    rc = pCreateEph(hProv, &hSrvRsa, 0x0303, 0x009C, 0, 2048, NULL, 0, 0);
    CHK(rc == 0 && hSrvRsa, "SslCreateEphemeralKey(RSA-2048) rc=0x%lx", (unsigned long)rc);

    BYTE pubBlob[1024] = {0};
    DWORD cbPub = 0;
    rc = pExportKey(hProv, hSrvRsa, L"PUBLICBLOB", pubBlob, sizeof(pubBlob), &cbPub, 0);
    CHK(rc == 0 && cbPub > 0, "SslExportKey(RSA pub) rc=0x%lx cb=%lu", (unsigned long)rc, (unsigned long)cbPub);
    rc = pImportKey(hProv, &hCliPub, L"PUBLICBLOB", pubBlob, cbPub, 0);
    CHK(rc == 0 && hCliPub, "SslImportKey(RSA pub) rc=0x%lx", (unsigned long)rc);

    BYTE crnd[32], srnd[32];
    for (int i = 0; i < 32; i++) { crnd[i] = (BYTE)(0x10 + i); srnd[i] = (BYTE)(0x90 + i); }
    T_NC_BUF bufs[2] = { { 32, 20, crnd }, { 32, 21, srnd } };
    T_NC_BUFDESC bdesc = { 0, 2, bufs };

    /* Size query (pbOutput == NULL) */
    DWORD cbEnc = 0;
    rc = pGenMaster(hProv, 0, hCliPub, &hMasterC, 0x0303, 0x009C, &bdesc, NULL, 0, &cbEnc, 1);
    CHK(rc == 0 && cbEnc == 256 && hMasterC == 0,
        "SslGenerateMasterKey(RSA size query) rc=0x%lx cb=%lu mk=%p", (unsigned long)rc, (unsigned long)cbEnc, (void *)hMasterC);

    /* Short buffer query */
    BYTE encPms[512] = {0};
    DWORD cbShort = 0;
    rc = pGenMaster(hProv, 0, hCliPub, &hMasterC, 0x0303, 0x009C, &bdesc, encPms, 64, &cbShort, 1);
    CHK(rc == (LONG)0x80090028u && cbShort == 256 && hMasterC == 0,
        "SslGenerateMasterKey(RSA short buf) rc=0x%lx cb=%lu", (unsigned long)rc, (unsigned long)cbShort);

    /* Real client encrypt + derive master */
    cbEnc = 0;
    rc = pGenMaster(hProv, 0, hCliPub, &hMasterC, 0x0303, 0x009C, &bdesc, encPms, sizeof(encPms), &cbEnc, 1);
    CHK(rc == 0 && cbEnc == 256 && hMasterC != 0,
        "SslGenerateMasterKey(RSA) rc=0x%lx cb=%lu mk=%p", (unsigned long)rc, (unsigned long)cbEnc, (void *)hMasterC);

    /* Real server RSA decrypt + derive master */
    rc = pImpMaster(hProv, hSrvRsa, &hMasterS, 0x0303, 0x009C, &bdesc, encPms, cbEnc, 2);
    CHK(rc == 0 && hMasterS != 0, "SslImportMasterKey(RSA) rc=0x%lx mk=%p", (unsigned long)rc, (void *)hMasterS);

    /* Verify identical Finished hash + EKM + AES-GCM packet round-trip */
    rc = pCreateHash(hProv, &hHash, 0x0303, 0x009C, 0);
    CHK(rc == 0 && hHash, "SslCreateHandshakeHash rc=0x%lx", (unsigned long)rc);
    BYTE hs[] = "TLS-RSA-H38-SEC-10-handshake";
    pHashHs(hProv, hHash, hs, sizeof(hs), 0);
    BYTE finC[12] = {0}, finS[12] = {0};
    CHK(pCompFin(hProv, hMasterC, hHash, finC, 12, 1) == 0, "SslComputeFinishedHash C");
    CHK(pCompFin(hProv, hMasterS, hHash, finS, 12, 1) == 0, "SslComputeFinishedHash S");
    CHK(memcmp(finC, finS, 12) == 0, "RSA client/server Finished hash mismatch!");

    BYTE ekmC[32] = {0}, ekmS[32] = {0};
    CHK(pEkm(hProv, hMasterC, (char *)"EXPORTER-rsa", crnd, 32, srnd, 16, ekmC, 32, 0) == 0, "EKM C");
    CHK(pEkm(hProv, hMasterS, (char *)"EXPORTER-rsa", crnd, 32, srnd, 16, ekmS, 32, 0) == 0, "EKM S");
    CHK(memcmp(ekmC, ekmS, 32) == 0, "RSA client/server EKM mismatch!");

    ULONG_PTR cRd = 0, cWr = 0, sRd = 0, sWr = 0;
    CHK(pGenSess(hProv, hMasterC, &cRd, &cWr, &bdesc, 1) == 0, "GenSess C");
    CHK(pGenSess(hProv, hMasterS, &sRd, &sWr, &bdesc, 2) == 0, "GenSess S");
    BYTE app[] = "Hello RSA-key-exchange TLS 1.2!";
    BYTE pkt[128] = {0}, out[128] = {0};
    DWORD cbPkt = 0, cbOut = 0;
    CHK(pEncPkt(hProv, cWr, app, sizeof(app), pkt, sizeof(pkt), &cbPkt, 1ULL, 23, 0) == 0, "SslEncryptPacket");
    CHK(pDecPkt(hProv, sRd, pkt, cbPkt, out, sizeof(out), &cbOut, 1ULL, 23) == 0 &&
        cbOut == sizeof(app) && memcmp(out, app, sizeof(app)) == 0, "SslDecryptPacket round-trip");

    /* Tampered RSA ciphertext fails with NTE_BAD_DATA */
    encPms[0] ^= 0xFF;
    ULONG_PTR badM = 0;
    rc = pImpMaster(hProv, hSrvRsa, &badM, 0x0303, 0x009C, &bdesc, encPms, cbEnc, 2);
    CHK(rc == (LONG)0x80090005u && badM == 0, "SslImportMasterKey tampered ct rc=0x%lx", (unsigned long)rc);

    /* Invalid non-zero h_priv / h_pub rejected with NTE_INVALID_HANDLE */
    rc = pImpMaster(hProv, (ULONG_PTR)0xDEAD1234u, &badM, 0x0303, 0x009C, &bdesc, encPms, cbEnc, 2);
    CHK(rc == (LONG)0x80090026u && badM == 0, "SslImportMasterKey invalid h_priv rc=0x%lx", (unsigned long)rc);
    rc = pGenMaster(hProv, 0, (ULONG_PTR)0xDEAD1234u, &badM, 0x0303, 0x009C, &bdesc, encPms, sizeof(encPms), &cbEnc, 1);
    CHK(rc == (LONG)0x80090026u && badM == 0, "SslGenerateMasterKey invalid h_pub rc=0x%lx", (unsigned long)rc);

    /* NCrypt RSA key handle works with both SslGenerateMasterKey and SslImportMasterKey */
    if (pNcOpen && pNcCreate && pNcFin && pNcFree) {
        ULONG_PTR hKsp = 0, hNcRsa = 0;
        if (pNcOpen(&hKsp, NULL, 0) == 0 &&
            pNcCreate(hKsp, &hNcRsa, L"RSA", NULL, 0, 0) == 0 &&
            pNcFin(hNcRsa, 0) == 0) {
            ULONG_PTR mkNcC = 0, mkNcS = 0;
            DWORD cbNcQuery = 0, cbNcEnc = 0;
            BYTE ncEnc[512] = {0};
            rc = pGenMaster(hProv, 0, hNcRsa, &mkNcC, 0x0303, 0x009C, &bdesc, NULL, 0, &cbNcQuery, 1);
            CHK(rc == 0 && cbNcQuery >= 128 && cbNcQuery <= sizeof(ncEnc) && mkNcC == 0,
                "SslGenerateMasterKey(NCrypt RSA size query) rc=0x%lx cb=%lu", (unsigned long)rc, (unsigned long)cbNcQuery);
            rc = pGenMaster(hProv, 0, hNcRsa, &mkNcC, 0x0303, 0x009C, &bdesc, ncEnc, sizeof(ncEnc), &cbNcEnc, 1);
            CHK(rc == 0 && cbNcEnc == cbNcQuery && mkNcC != 0,
                "SslGenerateMasterKey(NCrypt RSA) rc=0x%lx cb=%lu q=%lu", (unsigned long)rc, (unsigned long)cbNcEnc, (unsigned long)cbNcQuery);
            rc = pImpMaster(hProv, hNcRsa, &mkNcS, 0x0303, 0x009C, &bdesc, ncEnc, cbNcEnc, 2);
            CHK(rc == 0 && mkNcS != 0, "SslImportMasterKey(NCrypt RSA) rc=0x%lx", (unsigned long)rc);
            BYTE f1[12] = {0}, f2[12] = {0};
            if (mkNcC && mkNcS) {
                CHK(pCompFin(hProv, mkNcC, hHash, f1, 12, 1) == 0 &&
                    pCompFin(hProv, mkNcS, hHash, f2, 12, 1) == 0 &&
                    memcmp(f1, f2, 12) == 0, "NCrypt RSA master key Finished mismatch");
            }
            if (mkNcC) pFreeObj(mkNcC, 0);
            if (mkNcS) pFreeObj(mkNcS, 0);
        }
        if (hNcRsa) pNcFree(hNcRsa);
        if (hKsp) pNcFree(hKsp);
    }

    if (cRd) pFreeObj(cRd, 0);
    if (cWr) pFreeObj(cWr, 0);
    if (sRd) pFreeObj(sRd, 0);
    if (sWr) pFreeObj(sWr, 0);
    if (hHash) pFreeObj(hHash, 0);
    if (hMasterC) pFreeObj(hMasterC, 0);
    if (hMasterS) pFreeObj(hMasterS, 0);
    if (hCliPub) pFreeObj(hCliPub, 0);
    if (hSrvRsa) pFreeObj(hSrvRsa, 0);
    pFreeObj(hProv, 0);
}

/* ---- 6. H38-SEC-09 (CertComparePublicKeyInfo, CertFindRDNAttr, PFXExportCertStoreEx) ---- */
typedef struct {
    volatile LONG stop;
    CERT_PUBLIC_KEY_INFO *spki;
    BYTE *good_pub;
    DWORD good_len;
} SpkiRaceCtx;

static DWORD WINAPI spki_mutator(void *arg)
{
    SpkiRaceCtx *c = (SpkiRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if ((n & 3u) == 0) {
            c->spki->Algorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.1";
            c->spki->PublicKey.pbData = c->good_pub;
            c->spki->PublicKey.cbData = c->good_len;
        } else if ((n & 3u) == 1) {
            c->spki->PublicKey.pbData = (BYTE *)(uintptr_t)0xDEAD0000u;
            c->spki->PublicKey.cbData = 4096;
        } else if ((n & 3u) == 2) {
            c->spki->Algorithm.pszObjId = (LPSTR)(uintptr_t)0xDEAD0000u;
        } else {
            c->spki->Algorithm.pszObjId = (LPSTR)"1.2.840.10045.2.1";
            c->spki->PublicKey.pbData = c->good_pub;
            c->spki->PublicKey.cbData = c->good_len;
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    CERT_NAME_INFO *ni;
    CERT_RDN *rdn;
    CERT_RDN_ATTR *attr;
} RdnRaceCtx;

static DWORD WINAPI rdn_mutator(void *arg)
{
    RdnRaceCtx *c = (RdnRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if ((n & 3u) == 0) {
            c->ni->cRDN = 1;
            c->ni->rgRDN = c->rdn;
            c->rdn->cRDNAttr = 1;
            c->rdn->rgRDNAttr = c->attr;
            c->attr->pszObjId = (LPSTR)"2.5.4.3";
        } else if ((n & 3u) == 1) {
            c->ni->cRDN = 100000;
            c->ni->rgRDN = (CERT_RDN *)(uintptr_t)0xDEAD0000u;
        } else if ((n & 3u) == 2) {
            c->rdn->cRDNAttr = 100000;
            c->rdn->rgRDNAttr = (CERT_RDN_ATTR *)(uintptr_t)0xDEAD0000u;
        } else {
            c->attr->pszObjId = (LPSTR)(uintptr_t)0xDEAD0000u;
        }
    }
    return 0;
}

typedef struct {
    volatile LONG stop;
    CRYPT_DATA_BLOB *blob;
    BYTE *good_buf;
    DWORD good_sz;
} PfxRaceCtx;

static DWORD WINAPI pfx_mutator(void *arg)
{
    PfxRaceCtx *c = (PfxRaceCtx *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        n++;
        if (n & 1u) {
            c->blob->pbData = c->good_buf;
            c->blob->cbData = c->good_sz;
        } else {
            c->blob->pbData = (BYTE *)(uintptr_t)0xDEAD0000u;
            c->blob->cbData = 65536;
        }
    }
    return 0;
}

static void test_cert_and_pfx_toctou(void)
{
    /* CertComparePublicKeyInfo */
    BYTE pub1[32], pub2[32];
    for (int i = 0; i < 32; i++) { pub1[i] = (BYTE)(i + 1); pub2[i] = (BYTE)(i + 1); }
    CERT_PUBLIC_KEY_INFO sp1 = { { (LPSTR)"1.2.840.10045.2.1", {0, NULL} }, { 32, pub1, 0 } };
    CERT_PUBLIC_KEY_INFO sp2 = { { (LPSTR)"1.2.840.10045.2.1", {0, NULL} }, { 32, pub2, 0 } };
    CHK(CertComparePublicKeyInfo(X509_ASN_ENCODING, &sp1, &sp2) == TRUE, "CertComparePublicKeyInfo equal");
    pub2[15] ^= 1;
    CHK(CertComparePublicKeyInfo(X509_ASN_ENCODING, &sp1, &sp2) == FALSE, "CertComparePublicKeyInfo unequal");
    pub2[15] ^= 1;
    {
        SpkiRaceCtx rc = { 0, &sp1, pub1, 32 };
        HANDLE th = CreateThread(NULL, 0, spki_mutator, &rc, 0, NULL);
        for (int i = 0; i < 800; i++)
            CertComparePublicKeyInfo(X509_ASN_ENCODING, &sp1, &sp2);
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(1, "CertComparePublicKeyInfo TOCTOU survived");
    }

    /* CertFindRDNAttr */
    BYTE val[] = "TestCN";
    CERT_RDN_ATTR attr = { (LPSTR)"2.5.4.3", CERT_RDN_PRINTABLE_STRING, { sizeof(val) - 1, val } };
    CERT_RDN rdn = { 1, &attr };
    CERT_NAME_INFO ni = { 1, &rdn };
    PCERT_RDN_ATTR found = CertFindRDNAttr("2.5.4.3", &ni);
    CHK(found == &attr, "CertFindRDNAttr match");
    CHK(CertFindRDNAttr("2.5.4.6", &ni) == NULL, "CertFindRDNAttr miss");
    {
        RdnRaceCtx rc = { 0, &ni, &rdn, &attr };
        HANDLE th = CreateThread(NULL, 0, rdn_mutator, &rc, 0, NULL);
        for (int i = 0; i < 800; i++)
            CertFindRDNAttr("2.5.4.3", &ni);
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHK(1, "CertFindRDNAttr TOCTOU survived");
    }

    /* PFXExportCertStoreEx */
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHK(st != NULL, "CertOpenStore(MEMORY)");
    if (st) {
        CRYPT_DATA_BLOB pfx = { 0, NULL };
        CHK(PFXExportCertStoreEx(st, &pfx, L"pw123", NULL, 0) == TRUE && pfx.cbData > 0,
            "PFXExportCertStoreEx size query cb=%lu", (unsigned long)pfx.cbData);
        DWORD need = pfx.cbData;
        BYTE *buf = (BYTE *)calloc(1, need + 256);
        if (buf) {
            /* Short buffer */
            pfx.pbData = buf;
            pfx.cbData = 1;
            CHK(PFXExportCertStoreEx(st, &pfx, L"pw123", NULL, 0) == FALSE && pfx.cbData == need,
                "PFXExportCertStoreEx short buf cb=%lu need=%lu", (unsigned long)pfx.cbData, (unsigned long)need);
            /* Full export */
            pfx.cbData = need + 256;
            CHK(PFXExportCertStoreEx(st, &pfx, L"pw123", NULL, 0) == TRUE && pfx.cbData == need,
                "PFXExportCertStoreEx full export");
            /* TOCTOU race on pfx.pbData / pfx.cbData */
            PfxRaceCtx rc = { 0, &pfx, buf, need + 256 };
            HANDLE th = CreateThread(NULL, 0, pfx_mutator, &rc, 0, NULL);
            for (int i = 0; i < 300; i++)
                PFXExportCertStoreEx(st, &pfx, L"pw123", NULL, 0);
            InterlockedExchange(&rc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHK(1, "PFXExportCertStoreEx TOCTOU survived");
            free(buf);
        }
        CertCloseStore(st, 0);
    }
}

int main(void)
{
    test_oaep_and_sig_ctx();
    test_ccm_chained_and_dup();
    test_ssl_rsa_and_enum();
    test_cert_and_pfx_toctou();
    if (g_fail) {
        fprintf(stderr, "TEST_H38_P1_CRY_SSL_ASYM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H38_P1_CRY_SSL_ASYM_1440 OK\n");
    return 0;
}
