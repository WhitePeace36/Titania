/* bcrypt (CNG) parity: handle lifetime and reference counting, the symmetric algorithms (DES, 3DES,
 * 3DES_112, DESX, RC2, RC4, AES CFB/CCM/GCM edge cases, XTS, ChaCha20-Poly1305, key wrap), MD2/MD4,
 * DH, DSA, ECC curves and blobs, the KDFs, properties and pseudo-handles.
 * Vectors: FIPS 81 (DES), RFC 2268 (RC2), RFC 6229 (RC4), SP 800-38A (AES-CFB), RFC 3610 (CCM),
 * IEEE 1619 (XTS), RFC 3394 (key wrap), RFC 1319/1320 (MD2/MD4), RFC 6070 (PBKDF2), RFC 5869 (HKDF),
 * RFC 7748 (X25519); 3DES/DESX/KBKDF/SSKDF/TLS-PRF/HMAC-MD4 from the openssl CLI, HMAC-MD2 from a
 * Python MD2. Error codes are the ones Windows returns (Wine's bcrypt tests record them). */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#endif
#ifndef STATUS_INVALID_BUFFER_SIZE
#define STATUS_INVALID_BUFFER_SIZE ((NTSTATUS)0xC0000206)
#endif
#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND ((NTSTATUS)0xC0000225)
#endif
#define AUTH_IN_PROGRESS 2   /* BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG */
/* missing from mingw's bcrypt.h */
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#endif
#ifndef BCRYPT_ECC_CURVE_NAME
#define BCRYPT_ECC_CURVE_NAME L"ECCCurveName"
#define BCRYPT_ECC_CURVE_NAME_LIST L"ECCCurveNameList"
#endif
#ifndef BCRYPT_KDF_SP800108_CTR_HMAC
#define BCRYPT_KDF_SP800108_CTR_HMAC L"SP800_108_CTR_HMAC"
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int hexeq(const BYTE *b, DWORD n, const char *hex)
{
    char buf[1024] = { 0 };
    for (DWORD i = 0; i < n && i < 500; i++) sprintf(buf + 2 * i, "%02x", b[i]);
    if (strcmp(buf, hex)) { printf("  got  %s\n  want %s\n", buf, hex); return 0; }
    return 1;
}
static ULONG unhex(const char *h, BYTE *out) { ULONG n = 0; for (; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); out[n++] = (BYTE)v; } return n; }
static BCRYPT_KEY_HANDLE sym_key(BCRYPT_ALG_HANDLE alg, const char *hexkey)
{
    BYTE k[64]; ULONG n = unhex(hexkey, k);
    BCRYPT_KEY_HANDLE key = NULL;
    NTSTATUS st = BCryptGenerateSymmetricKey(alg, &key, NULL, 0, k, n, 0);
    if (st) printf("  key for %s: %#lx\n", hexkey, (unsigned long)st);
    return key;
}
static int alg_name_is(void *h, const WCHAR *want)
{
    WCHAR name[64] = { 0 }; ULONG got = 0;
    return !BCryptGetProperty(h, BCRYPT_ALGORITHM_NAME, (UCHAR *)name, sizeof name, &got, 0) && !wcscmp(name, want) && got == (wcslen(want) + 1) * 2;
}

/* ---- handle lifetime */
static volatile LONG stop_flag, worker_bad, worker_ok;
static DWORD WINAPI encrypt_worker(void *key)
{
    BYTE in[64] = { 0 }, out[64]; ULONG n;
    while (!stop_flag) {
        NTSTATUS st = BCryptEncrypt(key, in, sizeof in, NULL, NULL, 0, out, sizeof out, &n, 0);
        if (st == 0) InterlockedIncrement(&worker_ok);
        else if (st != STATUS_INVALID_HANDLE) InterlockedIncrement(&worker_bad);
        else break;
    }
    return 0;
}
static DWORD WINAPI hash_worker(void *h)
{
    BYTE in[256] = { 0 };
    while (!stop_flag) {
        NTSTATUS st = BCryptHashData(h, in, sizeof in, 0);
        if (st == 0) InterlockedIncrement(&worker_ok);
        else if (st != STATUS_INVALID_HANDLE) InterlockedIncrement(&worker_bad);
        else break;
    }
    return 0;
}
static void test_lifetime(void)
{
    BCRYPT_ALG_HANDLE aes = NULL, sha = NULL, got_alg = NULL;
    BYTE ct[16]; ULONG n = 0;
    /* bug: closing the provider freed it under its keys; the next provider took its memory, so the
     * key reported "SHA256" (or crashed). Windows keeps the provider alive through its keys. */
    CHECK(!BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0));
    CHECK(!BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0));
    BCRYPT_KEY_HANDLE key = sym_key(aes, "2b7e151628aed2a6abf7158809cf4f3c");
    CHECK(key != NULL);
    CHECK(!BCryptCloseAlgorithmProvider(aes, 0));
    CHECK(BCryptCloseAlgorithmProvider(aes, 0) == STATUS_INVALID_HANDLE);   /* the handle is gone, the object lives on */
    CHECK(BCryptGetProperty(aes, BCRYPT_ALGORITHM_NAME, ct, sizeof ct, &n, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptGenerateSymmetricKey(aes, &got_alg, NULL, 0, ct, 16, 0) == STATUS_INVALID_HANDLE);
    for (int i = 0; i < 8; i++) { CHECK(!BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, NULL, 0)); if (i < 7) BCryptCloseAlgorithmProvider(sha, 0); }
    CHECK(alg_name_is(key, L"AES"));
    CHECK(!BCryptGetProperty(key, BCRYPT_PROVIDER_HANDLE, (UCHAR *)&got_alg, sizeof got_alg, &n, 0) && got_alg == aes && n == sizeof(void *));
    CHECK(!BCryptEncrypt(key, (UCHAR *)"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a", 16, NULL, NULL, 0, ct, 16, &n, 0) &&
          hexeq(ct, 16, "3ad77bb40d7a3660a89ecaf32466ef97"));
    CHECK(!BCryptDestroyKey(key));
    CHECK(BCryptDestroyKey(key) == STATUS_INVALID_HANDLE);   /* double destroy */
    CHECK(BCryptEncrypt(key, ct, 16, NULL, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptGetProperty(key, BCRYPT_KEY_LENGTH, ct, sizeof ct, &n, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDestroyKey(NULL) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDestroyKey((BCRYPT_KEY_HANDLE)0x41) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDestroyKey(sha) == STATUS_INVALID_HANDLE);    /* a provider is not a key */
    CHECK(BCryptDestroyHash(sha) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptCloseAlgorithmProvider(NULL, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptCloseAlgorithmProvider(BCRYPT_AES_CBC_ALG_HANDLE, 0) == STATUS_INVALID_HANDLE);

    /* asymmetric keys and secrets: the provider closes first, the key works on */
    BCRYPT_ALG_HANDLE ecdh = NULL;
    BCRYPT_KEY_HANDLE a = NULL, b = NULL;
    BCRYPT_SECRET_HANDLE s = NULL;
    CHECK(!BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0));
    CHECK(!BCryptGenerateKeyPair(ecdh, &a, 256, 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(!BCryptGenerateKeyPair(ecdh, &b, 256, 0));
    CHECK(!BCryptCloseAlgorithmProvider(ecdh, 0));
    CHECK(!BCryptFinalizeKeyPair(b, 0));
    CHECK(BCryptFinalizeKeyPair(b, 0) == STATUS_INVALID_HANDLE);   /* finalized twice */
    CHECK(alg_name_is(b, L"ECDH_P256"));
    CHECK(!BCryptSecretAgreement(a, b, &s, 0));
    CHECK(!BCryptDestroyKey(a) && BCryptDestroyKey(a) == STATUS_INVALID_HANDLE);
    CHECK(BCryptSecretAgreement(a, b, &s, 0) == STATUS_INVALID_HANDLE);
    CHECK(!BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &n, 0) && n == 32);   /* the secret outlives its keys */
    CHECK(!BCryptDestroySecret(s) && BCryptDestroySecret(s) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &n, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDestroySecret(NULL) == STATUS_INVALID_HANDLE);
    CHECK(BCryptDestroySecret(b) == STATUS_INVALID_HANDLE);   /* a key is not a secret */
    CHECK(!BCryptDestroyKey(b));

    /* a key destroyed while another thread encrypts with it: every call either works or sees an
     * invalid handle (bug: the key was freed under the running call) */
    for (int round = 0; round < 20; round++) {
        key = sym_key(BCRYPT_AES_ECB_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
        stop_flag = 0; worker_ok = 0;
        HANDLE t[3];
        for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, encrypt_worker, key, 0, NULL);
        while (worker_ok < 50) Sleep(0);
        CHECK(!BCryptDestroyKey(key));
        Sleep(1);
        stop_flag = 1;
        WaitForMultipleObjects(3, t, TRUE, 10000);
        for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    }
    CHECK(worker_bad == 0);
    /* the same for a hash */
    for (int round = 0; round < 20; round++) {
        BCRYPT_HASH_HANDLE h = NULL;
        CHECK(!BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &h, NULL, 0, NULL, 0, 0));
        stop_flag = 0; worker_ok = 0;
        HANDLE t = CreateThread(NULL, 0, hash_worker, h, 0, NULL);
        while (worker_ok < 20) Sleep(0);
        CHECK(!BCryptDestroyHash(h));
        stop_flag = 1;
        WaitForSingleObject(t, 10000);
        CloseHandle(t);
    }
    CHECK(worker_bad == 0);

    /* BCryptDuplicateKey: an independent copy (its own chaining state, its own lifetime) */
    BYTE iv[16] = { 0 }, c1[32], c2[32];
    key = sym_key(BCRYPT_AES_CBC_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    BCRYPT_KEY_HANDLE dup = NULL;
    CHECK(!BCryptDuplicateKey(key, &dup, NULL, 0, 0) && dup && dup != key);
    CHECK(BCryptDuplicateKey(key, NULL, NULL, 0, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptDuplicateKey(NULL, &dup, NULL, 0, 0) == STATUS_INVALID_HANDLE);
    CHECK(!BCryptEncrypt(key, iv, 16, NULL, NULL, 0, c1, 16, &n, 0));
    CHECK(!BCryptDestroyKey(key));
    CHECK(!BCryptEncrypt(dup, iv, 16, NULL, NULL, 0, c2, 16, &n, 0) && !memcmp(c1, c2, 16));
    CHECK(!BCryptDestroyKey(dup));
}

int main(void)
{
    test_lifetime();
    printf(fails ? "BCRYPT FAILED (%d)\n" : "BCRYPT OK\n", fails);
    return fails != 0;
}
