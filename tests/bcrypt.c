/* bcrypt (CNG) parity: handle lifetime and reference counting, the symmetric algorithms (DES, 3DES,
 * 3DES_112, DESX, RC2, RC4, AES CFB/CCM/GCM edge cases, XTS, ChaCha20-Poly1305, key wrap), MD2/MD4,
 * DH, DSA, ECC curves and blobs, the KDFs, properties and pseudo-handles.
 * Vectors: FIPS 81 (DES), RFC 2268 (RC2), RFC 6229 (RC4), SP 800-38A (AES-CFB), RFC 3610 (CCM),
 * IEEE 1619 (XTS), RFC 3394 (key wrap), RFC 1319/1320 (MD2/MD4), RFC 6070 (PBKDF2), RFC 5869 (HKDF),
 * RFC 7748 (X25519); 3DES/DESX/KBKDF/SSKDF/TLS-PRF/HMAC-MD4 from the openssl CLI, HMAC-MD2 from a
 * Python MD2. Error codes are the ones Windows returns (Wine's bcrypt tests record them). */
#include <stdio.h>
#include <stdlib.h>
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

/* ---- block ciphers */
static void crypt_check(BCRYPT_KEY_HANDLE key, const char *pt, const char *iv, const char *want, ULONG flags)
{
    BYTE in[256], out[272], ivb[16], dec[272]; ULONG n = 0, l = unhex(pt, in), il = iv ? unhex(iv, ivb) : 0;
    NTSTATUS st = BCryptEncrypt(key, in, l, NULL, iv ? ivb : NULL, il, out, sizeof out, &n, flags);
    if (st) printf("  encrypt %#lx\n", (unsigned long)st);
    CHECK(!st && hexeq(out, n, want));
    if (iv) unhex(iv, ivb);
    ULONG m = 0;
    st = BCryptDecrypt(key, out, n, NULL, iv ? ivb : NULL, il, dec, sizeof dec, &m, flags);
    CHECK(!st && m == l && !memcmp(dec, in, l));
}
static void test_des_family(void)
{
    BCRYPT_ALG_HANDLE alg;
    BCRYPT_KEY_HANDLE key;
    BYTE buf[64]; ULONG n;
    BCRYPT_KEY_LENGTHS_STRUCT kl;
    /* bug: DES, 3DES, 3DES_112, DESX and RC2 providers did not exist (STATUS_NOT_FOUND) */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_DES_ALGORITHM, NULL, 0));
    CHECK(!BCryptGetProperty(alg, BCRYPT_KEY_LENGTHS, (UCHAR *)&kl, sizeof kl, &n, 0) && kl.dwMinLength == 64 && kl.dwMaxLength == 64 && !kl.dwIncrement);
    CHECK(!BCryptGetProperty(alg, BCRYPT_BLOCK_LENGTH, buf, 4, &n, 0) && *(DWORD *)buf == 8);
    CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, 0) == STATUS_NOT_SUPPORTED);
    CHECK(!BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0));
    key = sym_key(alg, "0123456789abcdef");
    crypt_check(key, "4e6f772069732074", NULL, "3fa40e8a984d4815", 0);   /* FIPS 81: "Now is t" */
    CHECK(BCryptEncrypt(key, buf, 7, NULL, NULL, 0, buf, 64, &n, 0) == STATUS_INVALID_BUFFER_SIZE);
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, buf, 7, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, buf, 16, 0) == STATUS_INVALID_PARAMETER);
    BCryptCloseAlgorithmProvider(alg, 0);
    /* 3DES CBC through the pseudo-handle; the IV buffer receives the chaining state */
    key = sym_key(BCRYPT_3DES_CBC_ALG_HANDLE, "0123456789abcdef23456789abcdef01456789abcdef0123");
    crypt_check(key, "000102030405060708090a0b0c0d0e0f", "0001020304050607", "4eba739c998bcb602012c4745ee86610", 0);
    BYTE iv[8]; unhex("0001020304050607", iv);
    CHECK(!BCryptEncrypt(key, (UCHAR *)"\x00\x01\x02\x03\x04\x05\x06\x07", 8, NULL, iv, 8, buf, 8, &n, 0) && hexeq(iv, 8, "4eba739c998bcb60"));
    CHECK(!BCryptEncrypt(key, (UCHAR *)"\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 8, NULL, iv, 8, buf, 8, &n, 0) && hexeq(buf, 8, "2012c4745ee86610"));
    CHECK(BCryptEncrypt(key, buf, 8, NULL, iv, 16, buf, 8, &n, 0) == STATUS_INVALID_BUFFER_SIZE);   /* the IV is one block (Win11 26100) */
    CHECK(alg_name_is(key, L"3DES"));
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_3DES_CBC_ALG_HANDLE, &key, NULL, 0, buf, 16, 0) == STATUS_INVALID_PARAMETER);
    /* 3DES_112: two keys, K1 K2 K1 */
    key = sym_key(BCRYPT_3DES_112_CBC_ALG_HANDLE, "0123456789abcdef23456789abcdef01");
    crypt_check(key, "000102030405060708090a0b0c0d0e0f", "0001020304050607", "86e965bd1ec44461dee81691ecc11016", 0);
    CHECK(!BCryptGetProperty(key, BCRYPT_KEY_LENGTH, buf, 4, &n, 0) && *(DWORD *)buf == 128);
    BCryptDestroyKey(key);
    /* DESX: DES with input and output whitening (key || pre || post) */
    key = sym_key(BCRYPT_DESX_CBC_ALG_HANDLE, "0123456789abcdef23456789abcdef01456789abcdef0123");
    crypt_check(key, "000102030405060708090a0b0c0d0e0f", "0000000000000000", "28afc8cfc3d216bd1814bdbb4d33b89b", 0);
    BCryptDestroyKey(key);
    key = sym_key(BCRYPT_DESX_ECB_ALG_HANDLE, "0123456789abcdef23456789abcdef01456789abcdef0123");
    crypt_check(key, "08090a0b0c0d0e0f", NULL, "e7f1243257927c76", 0);
    BCryptDestroyKey(key);
}
static void test_rc2_rc4(void)
{
    BCRYPT_ALG_HANDLE alg;
    BCRYPT_KEY_HANDLE key;
    BYTE buf[64], z[32] = { 0 }; ULONG n; DWORD v;
    /* RC2 (RFC 2268): the effective key length is its own property */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_RC2_ALGORITHM, NULL, 0));
    CHECK(!BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0));
    key = sym_key(alg, "88bca90e90875a7f0f79c384627bafb2");
    crypt_check(key, "0000000000000000", NULL, "2269552ab0f85ca6", 0);   /* 128 effective bits: the key length */
    CHECK(!BCryptGetProperty(key, BCRYPT_EFFECTIVE_KEY_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 128);
    BCryptDestroyKey(key);
    key = sym_key(alg, "0000000000000000");
    v = 63;
    CHECK(!BCryptSetProperty(key, BCRYPT_EFFECTIVE_KEY_LENGTH, (UCHAR *)&v, 4, 0));
    crypt_check(key, "0000000000000000", NULL, "ebb773f993278eff", 0);
    CHECK(BCryptSetProperty(key, BCRYPT_EFFECTIVE_KEY_LENGTH, (UCHAR *)&v, 2, 0) == STATUS_INVALID_PARAMETER);
    v = 0; CHECK(BCryptSetProperty(key, BCRYPT_EFFECTIVE_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(key);
    v = 64;
    CHECK(!BCryptSetProperty(alg, BCRYPT_EFFECTIVE_KEY_LENGTH, (UCHAR *)&v, 4, 0));   /* new keys inherit it */
    key = sym_key(alg, "3000000000000000");
    crypt_check(key, "1000000000000001", NULL, "30649edf9be7d2c2", 0);
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, buf, 1, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, buf, 17, 0) == STATUS_INVALID_PARAMETER);
    BCryptCloseAlgorithmProvider(alg, 0);
    /* RC2-CBC with padding, the default effective length (openssl rc2-cbc) */
    key = sym_key(BCRYPT_RC2_CBC_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    crypt_check(key, "6162636465666768696a6b6c6d6e6f7071", "0001020304050607", "f829ee9fe486366555eaf48c50f2c61d3dba8d931af80f58", BCRYPT_BLOCK_PADDING);
    CHECK(BCryptEncrypt(key, buf, 3, NULL, NULL, 0, buf, 64, &n, 0) == STATUS_INVALID_BUFFER_SIZE);
    BCryptDestroyKey(key);
    /* RC4 (RFC 6229, 40-bit key): a stream across calls */
    key = sym_key(BCRYPT_RC4_ALG_HANDLE, "0102030405");
    CHECK(!BCryptEncrypt(key, z, 16, NULL, NULL, 0, buf, 16, &n, 0) && n == 16 && hexeq(buf, 16, "b2396305f03dc027ccc3524a0a1118a8"));
    CHECK(!BCryptEncrypt(key, z, 16, NULL, NULL, 0, buf, 16, &n, 0) && hexeq(buf, 16, "6982944f18fc82d589c403a47a0d0919"));
    CHECK(!BCryptEncrypt(key, z, 3, NULL, NULL, 0, buf, 3, &n, 0) && n == 3);   /* any length */
    CHECK(BCryptEncrypt(key, z, 3, NULL, NULL, 0, buf, 3, &n, BCRYPT_BLOCK_PADDING) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptGetProperty(key, BCRYPT_BLOCK_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 1);
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_RC4_ALG_HANDLE, &key, NULL, 0, buf, 0, 0) == STATUS_INVALID_PARAMETER);
}
static void test_aes_modes(void)
{
    BCRYPT_KEY_HANDLE key;
    BYTE buf[128], iv[16], out[128]; ULONG n; DWORD v;
    /* CFB: CFB8 by default (BCRYPT_MESSAGE_BLOCK_LENGTH 1), CFB128 when set to the block length;
     * SP 800-38A F.3.7 and F.3.13 (bug: ChainingModeCFB was refused) */
    key = sym_key(BCRYPT_AES_CFB_ALG_HANDLE, "2b7e151628aed2a6abf7158809cf4f3c");
    CHECK(!BCryptGetProperty(key, BCRYPT_MESSAGE_BLOCK_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 1);
    crypt_check(key, "6bc1bee22e409f96e93d7e117393172aae2d", "000102030405060708090a0b0c0d0e0f", "3b79424c9c0dd436bace9e0ed4586a4f32b9", 0);
    /* split over two calls: the IV buffer carries the shift register */
    unhex("000102030405060708090a0b0c0d0e0f", iv);
    CHECK(!BCryptEncrypt(key, (UCHAR *)"\x6b\xc1\xbe", 3, NULL, iv, 16, out, 3, &n, 0));
    CHECK(!BCryptEncrypt(key, (UCHAR *)"\xe2\x2e\x40\x9f\x96", 5, NULL, iv, 16, out + 3, 5, &n, 0) && hexeq(out, 8, "3b79424c9c0dd436"));
    v = 16;
    CHECK(!BCryptSetProperty(key, BCRYPT_MESSAGE_BLOCK_LENGTH, (UCHAR *)&v, 4, 0));
    crypt_check(key, "6bc1bee22e409f96e93d7e117393172a", "000102030405060708090a0b0c0d0e0f", "3b3fd92eb72dad20333449f8e83cfb4a", 0);
    CHECK(BCryptEncrypt(key, buf, 17, NULL, NULL, 0, buf, 64, &n, 0) == STATUS_INVALID_BUFFER_SIZE);   /* CFB128: whole blocks */
    v = 8; CHECK(BCryptSetProperty(key, BCRYPT_MESSAGE_BLOCK_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptSetProperty(key, BCRYPT_MESSAGE_BLOCK_LENGTH, (UCHAR *)&v, 0, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(key);
    /* CBC without an IV argument continues from the previous call (the key's vector), BCRYPT_INITIALIZATION_VECTOR sets it */
    key = sym_key(BCRYPT_AES_CBC_ALG_HANDLE, "2b7e151628aed2a6abf7158809cf4f3c");
    unhex("000102030405060708090a0b0c0d0e0f", iv);
    CHECK(!BCryptSetProperty(key, BCRYPT_INITIALIZATION_VECTOR, iv, 16, 0));
    CHECK(BCryptSetProperty(key, BCRYPT_INITIALIZATION_VECTOR, iv, 8, 0) == STATUS_INVALID_PARAMETER);
    unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", buf);
    CHECK(!BCryptEncrypt(key, buf, 16, NULL, NULL, 0, out, 16, &n, 0));
    CHECK(!BCryptEncrypt(key, buf + 16, 16, NULL, NULL, 0, out + 16, 16, &n, 0));
    CHECK(hexeq(out, 32, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"));   /* SP 800-38A F.2.1 */
    /* padding: a bad last block fails and leaves the output alone */
    BYTE bad[16];
    CHECK(!BCryptEncrypt(key, buf, 16, NULL, iv, 16, bad, 16, &n, 0));   /* no PKCS#7 padding in it */
    memset(out, 0xcc, sizeof out);
    unhex("000102030405060708090a0b0c0d0e0f", iv);
    CHECK(BCryptDecrypt(key, bad, 16, NULL, iv, 16, out, 16, &n, BCRYPT_BLOCK_PADDING) != 0 && out[0] == 0xcc);
    CHECK(BCryptDecrypt(key, bad, 15, NULL, NULL, 0, out, 16, &n, BCRYPT_BLOCK_PADDING) == STATUS_INVALID_BUFFER_SIZE);
    BCryptDestroyKey(key);
    /* AES keys longer than 256 bits are cut to 256 bits; other lengths fail */
    memset(buf, 7, 40);
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &key, NULL, 0, buf, 40, 0));
    CHECK(!BCryptGetProperty(key, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 256);
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &key, NULL, 0, buf, 17, 0) == STATUS_INVALID_PARAMETER);
    /* a caller's key object buffer smaller than BCRYPT_OBJECT_LENGTH */
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &key, buf, 8, buf, 16, 0) == STATUS_BUFFER_TOO_SMALL);
    /* XTS-AES (IEEE 1619 vector 2): the IV is the 64-bit data unit number, MessageBlockLength the unit size */
    key = sym_key(BCRYPT_XTS_AES_ALG_HANDLE, "11111111111111111111111111111111" "22222222222222222222222222222222");
    v = 32;
    CHECK(!BCryptSetProperty(key, BCRYPT_MESSAGE_BLOCK_LENGTH, (UCHAR *)&v, 4, 0));
    ULONGLONG unit = 0x3333333333ULL;
    memset(buf, 0x44, 64);
    CHECK(!BCryptEncrypt(key, buf, 32, NULL, (UCHAR *)&unit, 8, out, 32, &n, 0) && n == 32 &&
          hexeq(out, 32, "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0"));
    CHECK(!BCryptDecrypt(key, out, 32, NULL, (UCHAR *)&unit, 8, buf, 32, &n, 0) && buf[0] == 0x44 && buf[31] == 0x44);
    CHECK(BCryptEncrypt(key, buf, 48, NULL, (UCHAR *)&unit, 8, out, 64, &n, 0) == STATUS_INVALID_BUFFER_SIZE);   /* whole units */
    CHECK(BCryptEncrypt(key, buf, 32, NULL, NULL, 0, out, 64, &n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(key);
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_XTS_AES_ALG_HANDLE, &key, NULL, 0, buf, 16, 0) == STATUS_INVALID_PARAMETER);
}
static void auth_init(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO *ai, BYTE *nonce, ULONG cn, BYTE *aad, ULONG ca, BYTE *tag, ULONG ct)
{
    BCRYPT_INIT_AUTH_MODE_INFO(*ai);
    ai->pbNonce = nonce; ai->cbNonce = cn; ai->pbAuthData = aad; ai->cbAuthData = ca; ai->pbTag = tag; ai->cbTag = ct;
}
static void test_aead(void)
{
    BCRYPT_KEY_HANDLE key;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BYTE nonce[16], aad[16], tag[16], pt[64], ct[64], out[64], mac[16]; ULONG n, cn, ca, cp;
    /* CCM (RFC 3610 packet vector #1; bug: ChainingModeCCM was refused) */
    key = sym_key(BCRYPT_AES_CCM_ALG_HANDLE, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    cn = unhex("00000003020100a0a1a2a3a4a5", nonce); ca = unhex("0001020304050607", aad);
    cp = unhex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e", pt);
    auth_init(&ai, nonce, cn, aad, ca, tag, 8);
    CHECK(!BCryptEncrypt(key, pt, cp, &ai, NULL, 0, ct, sizeof ct, &n, 0) && n == cp &&
          hexeq(ct, n, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384") && hexeq(tag, 8, "17e8d12cfdf926e0"));
    CHECK(!BCryptDecrypt(key, ct, cp, &ai, NULL, 0, out, sizeof out, &n, 0) && n == cp && !memcmp(out, pt, cp));
    tag[0] ^= 1;
    memset(out, 0xcc, sizeof out);
    CHECK(BCryptDecrypt(key, ct, cp, &ai, NULL, 0, out, sizeof out, &n, 0) == STATUS_AUTH_TAG_MISMATCH && out[0] != pt[0]);
    tag[0] ^= 1;
    auth_init(&ai, nonce, cn, aad, ca, tag, 7);   /* CCM tags: 4..16, even */
    CHECK(BCryptEncrypt(key, pt, cp, &ai, NULL, 0, ct, sizeof ct, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 6, aad, ca, tag, 8);    /* nonces: 7..13 bytes */
    CHECK(BCryptEncrypt(key, pt, cp, &ai, NULL, 0, ct, sizeof ct, &n, 0) == STATUS_INVALID_PARAMETER);
    /* CCM split over chained calls gives the one-call result (Win11 26100 requires a 16-byte pbIV working buffer) */
    BYTE aead_iv[16] = { 0 };
    auth_init(&ai, nonce, cn, aad, ca, tag, 8);
    ai.pbMacContext = mac; ai.cbMacContext = sizeof mac; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    memset(tag, 0, 16);
    CHECK(!BCryptEncrypt(key, pt, 16, &ai, aead_iv, sizeof aead_iv, ct, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt + 16, cp - 16, &ai, aead_iv, sizeof aead_iv, ct + 16, cp - 16, &n, 0) && !(ai.dwFlags & AUTH_IN_PROGRESS));
    CHECK(hexeq(ct, cp, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384") && hexeq(tag, 8, "17e8d12cfdf926e0"));
    BCryptDestroyKey(key);
    /* GCM: tag lengths 12..16, chained calls, the IN_PROGRESS flag (bug: BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG
     * was ignored; on 32-bit dwFlags was read from the wrong offset) */
    key = sym_key(BCRYPT_AES_GCM_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    memset(nonce, 0x10, 12); memset(pt, 0x41, 64); memset(aad, 0x60, 12);
    BYTE one[64], onetag[16];
    auth_init(&ai, nonce, 12, aad, 12, onetag, 16);
    CHECK(!BCryptEncrypt(key, pt, 40, &ai, NULL, 0, one, sizeof one, &n, 0) && n == 40);
    auth_init(&ai, nonce, 12, aad, 12, tag, 16);
    ai.pbMacContext = mac; ai.cbMacContext = sizeof mac; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    memset(aead_iv, 0, sizeof aead_iv);
    CHECK(!BCryptEncrypt(key, pt, 16, &ai, aead_iv, sizeof aead_iv, ct, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    CHECK(!BCryptEncrypt(key, pt + 16, 16, &ai, aead_iv, sizeof aead_iv, ct + 16, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt + 32, 8, &ai, aead_iv, sizeof aead_iv, ct + 32, 8, &n, 0) && !(ai.dwFlags & AUTH_IN_PROGRESS));
    CHECK(!memcmp(ct, one, 40) && !memcmp(tag, onetag, 16));
    /* chained decryption verifies at the last call */
    auth_init(&ai, nonce, 12, aad, 12, onetag, 16);
    ai.pbMacContext = mac; ai.cbMacContext = sizeof mac; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    memset(aead_iv, 0, sizeof aead_iv);
    CHECK(!BCryptDecrypt(key, one, 32, &ai, aead_iv, sizeof aead_iv, out, 32, &n, 0));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptDecrypt(key, one + 32, 8, &ai, aead_iv, sizeof aead_iv, out + 32, 8, &n, 0) && !memcmp(out, pt, 40));
    /* chaining needs a MAC context buffer; continuing without a chain fails */
    auth_init(&ai, nonce, 12, aad, 12, tag, 16);
    ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, aad, 12, tag, 16);
    ai.dwFlags = AUTH_IN_PROGRESS;
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, aad, 12, tag, 11);
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, aad, 12, tag, 17);
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, aad, 12, tag, 12);
    CHECK(!BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0));
    auth_init(&ai, NULL, 12, aad, 12, tag, 16);
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, NULL, 12, tag, 16);
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&ai, nonce, 12, aad, 12, tag, 16);
    ai.dwInfoVersion = 2;
    CHECK(BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptEncrypt(key, pt, 16, NULL, NULL, 0, ct, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    /* tag mismatch wipes the output */
    auth_init(&ai, nonce, 12, aad, 12, onetag, 16);
    onetag[3] ^= 0x80;
    memset(out, 0xcc, sizeof out);
    CHECK(BCryptDecrypt(key, one, 40, &ai, NULL, 0, out, 40, &n, 0) == STATUS_AUTH_TAG_MISMATCH && out[0] == 0);
    BCryptDestroyKey(key);
    /* ChaCha20-Poly1305: 12-byte nonce, 16-byte tag */
    key = sym_key(BCRYPT_CHACHA20_POLY1305_ALG_HANDLE, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    CHECK(key != NULL);
    if (key) {
        BYTE chn[12] = { 7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
        BYTE chaad[12] = { 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
        const char *msg = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        BYTE big[128], dec[128];
        auth_init(&ai, chn, 12, chaad, 12, tag, 16);
        CHECK(!BCryptEncrypt(key, (UCHAR *)msg, 114, &ai, NULL, 0, big, sizeof big, &n, 0) && n == 114 &&
              hexeq(tag, 16, "1ae10b594f09e26a7e902ecbd0600691") && hexeq(big, 8, "d31a8d34648e60db"));   /* RFC 8439 2.8.2 */
        CHECK(!BCryptDecrypt(key, big, 114, &ai, NULL, 0, dec, sizeof dec, &n, 0) && !memcmp(dec, msg, 114));
        auth_init(&ai, chn, 8, chaad, 12, tag, 16);
        CHECK(BCryptEncrypt(key, (UCHAR *)msg, 16, &ai, NULL, 0, big, sizeof big, &n, 0) == STATUS_INVALID_PARAMETER);
        BCryptDestroyKey(key);
    }
}
static void test_key_blobs(void)
{
    BCRYPT_KEY_HANDLE kek, key, key2;
    BYTE blob[64], k[32], buf[64]; ULONG n;
    /* AES key wrap (RFC 3394 4.1); bug: BCRYPT_AES_WRAP_KEY_BLOB was not supported */
    kek = sym_key(BCRYPT_AES_ECB_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    key = sym_key(BCRYPT_AES_ECB_ALG_HANDLE, "00112233445566778899aabbccddeeff");
    CHECK(!BCryptExportKey(key, kek, BCRYPT_AES_WRAP_KEY_BLOB, NULL, 0, &n, 0) && n == 24);
    CHECK(!BCryptExportKey(key, kek, BCRYPT_AES_WRAP_KEY_BLOB, blob, sizeof blob, &n, 0) && hexeq(blob, n, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"));
    CHECK(BCryptExportKey(key, kek, BCRYPT_AES_WRAP_KEY_BLOB, blob, 23, &n, 0) == STATUS_BUFFER_TOO_SMALL && n == 24);
    CHECK(BCryptExportKey(key, NULL, BCRYPT_AES_WRAP_KEY_BLOB, blob, sizeof blob, &n, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptImportKey(BCRYPT_AES_ECB_ALG_HANDLE, kek, BCRYPT_AES_WRAP_KEY_BLOB, &key2, NULL, 0, blob, 24, 0));
    CHECK(!BCryptExportKey(key2, NULL, BCRYPT_KEY_DATA_BLOB, buf, sizeof buf, &n, 0) && n == 28 && hexeq(buf + 12, 16, "00112233445566778899aabbccddeeff"));
    BCryptDestroyKey(key2);
    blob[5] ^= 1;   /* the integrity check fails */
    CHECK(BCryptImportKey(BCRYPT_AES_ECB_ALG_HANDLE, kek, BCRYPT_AES_WRAP_KEY_BLOB, &key2, NULL, 0, blob, 24, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptImportKey(BCRYPT_AES_ECB_ALG_HANDLE, (BCRYPT_KEY_HANDLE)0x41, BCRYPT_AES_WRAP_KEY_BLOB, &key2, NULL, 0, blob, 24, 0) == STATUS_INVALID_HANDLE);
    /* opaque blobs round-trip with the chaining mode */
    CHECK(!BCryptSetProperty(key, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_CBC, sizeof BCRYPT_CHAIN_MODE_CBC, 0));
    CHECK(!BCryptExportKey(key, NULL, BCRYPT_OPAQUE_KEY_BLOB, blob, sizeof blob, &n, 0));
    CHECK(!BCryptImportKey(BCRYPT_AES_ECB_ALG_HANDLE, NULL, BCRYPT_OPAQUE_KEY_BLOB, &key2, NULL, 0, blob, n, 0));
    WCHAR mode[32]; ULONG ml;
    CHECK(!BCryptGetProperty(key2, BCRYPT_CHAINING_MODE, (UCHAR *)mode, sizeof mode, &ml, 0) && !wcscmp(mode, BCRYPT_CHAIN_MODE_CBC));
    BCryptDestroyKey(key2);
    CHECK(BCryptImportKey(BCRYPT_DES_ECB_ALG_HANDLE, NULL, BCRYPT_OPAQUE_KEY_BLOB, &key2, NULL, 0, blob, n, 0) == STATUS_INVALID_PARAMETER);   /* another algorithm's */
    BCryptDestroyKey(key); BCryptDestroyKey(kek);
    /* 3DES key data blobs */
    unhex("0123456789abcdef23456789abcdef01456789abcdef0123", k);
    struct { BCRYPT_KEY_DATA_BLOB_HEADER h; BYTE k[24]; } kb = { { BCRYPT_KEY_DATA_BLOB_MAGIC, BCRYPT_KEY_DATA_BLOB_VERSION1, 24 } };
    memcpy(kb.k, k, 24);
    CHECK(!BCryptImportKey(BCRYPT_3DES_ECB_ALG_HANDLE, NULL, BCRYPT_KEY_DATA_BLOB, &key, NULL, 0, (UCHAR *)&kb, sizeof kb, 0));
    BCryptDestroyKey(key);
    CHECK(BCryptImportKey(BCRYPT_SHA256_ALG_HANDLE, NULL, BCRYPT_KEY_DATA_BLOB, &key, NULL, 0, (UCHAR *)&kb, sizeof kb, 0) == STATUS_NOT_SUPPORTED);   /* Win11 26100: a hash provider has no keys */
}

/* ---- MD2, MD4 */
static void test_md2_md4(void)
{
    BYTE h[16]; BCRYPT_HASH_HANDLE hh, h2;
    /* bug: MD2/MD4 providers and their pseudo-handles did not exist */
    CHECK(!BCryptHash(BCRYPT_MD2_ALG_HANDLE, NULL, 0, (UCHAR *)"abc", 3, h, 16) && hexeq(h, 16, "da853b0d3f88d99b30283a69e6ded6bb"));
    CHECK(!BCryptHash(BCRYPT_MD2_ALG_HANDLE, NULL, 0, NULL, 0, h, 16) && hexeq(h, 16, "8350e5a3e24c153df2275c9f80692773"));
    CHECK(!BCryptHash(BCRYPT_MD4_ALG_HANDLE, NULL, 0, (UCHAR *)"abc", 3, h, 16) && hexeq(h, 16, "a448017aaf21d8525fc10ae87aa6729d"));
    CHECK(!BCryptHash(BCRYPT_HMAC_MD4_ALG_HANDLE, (UCHAR *)"Jefe", 4, (UCHAR *)"what do ya want for nothing?", 28, h, 16) && hexeq(h, 16, "be192c588a8e914d8a59b474a828128f"));
    CHECK(!BCryptHash(BCRYPT_HMAC_MD2_ALG_HANDLE, (UCHAR *)"Jefe", 4, (UCHAR *)"what do ya want for nothing?", 28, h, 16) && hexeq(h, 16, "292f9d34f9e311846de86c495d7adfa2"));
    CHECK(BCryptHash(BCRYPT_MD2_ALG_HANDLE, (UCHAR *)"k", 1, (UCHAR *)"abc", 3, h, 16) == STATUS_INVALID_PARAMETER);   /* a key for a plain hash */
    /* MD2 across calls and duplicated midway */
    CHECK(!BCryptCreateHash(BCRYPT_MD2_ALG_HANDLE, &hh, NULL, 0, NULL, 0, 0));
    CHECK(!BCryptHashData(hh, (UCHAR *)"a", 1, 0) && !BCryptDuplicateHash(hh, &h2, NULL, 0, 0));
    CHECK(!BCryptHashData(hh, (UCHAR *)"bc", 2, 0) && !BCryptFinishHash(hh, h, 16, 0) && hexeq(h, 16, "da853b0d3f88d99b30283a69e6ded6bb"));
    CHECK(!BCryptHashData(h2, (UCHAR *)"bc", 2, 0) && !BCryptFinishHash(h2, h, 16, 0) && hexeq(h, 16, "da853b0d3f88d99b30283a69e6ded6bb"));
    CHECK(BCryptFinishHash(h2, h, 15, 0) == STATUS_INVALID_HANDLE);   /* Win11 26100: finished single-use hash checked before cbOutput */
    BCryptDestroyHash(hh); BCryptDestroyHash(h2);
    ULONG v, n;
    CHECK(!BCryptGetProperty(BCRYPT_MD2_ALG_HANDLE, BCRYPT_HASH_BLOCK_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 16);
    CHECK(!BCryptGetProperty(BCRYPT_MD4_ALG_HANDLE, BCRYPT_HASH_BLOCK_LENGTH, (UCHAR *)&v, 4, &n, 0) && v == 64);
    /* AES-CMAC (RFC 4493 example 2) */
    BYTE key[16];
    unhex("2b7e151628aed2a6abf7158809cf4f3c", key);
    CHECK(!BCryptHash(BCRYPT_AES_CMAC_ALG_HANDLE, key, 16, (UCHAR *)"\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a", 16, h, 16) &&
          hexeq(h, 16, "070a16b46b4d4144f79bdd9dd04a287c"));
    CHECK(BCryptHash(BCRYPT_AES_CMAC_ALG_HANDLE, key, 15, (UCHAR *)"x", 1, h, 16) == STATUS_INVALID_PARAMETER);
}

/* ---- DH */
static void test_dh(void)
{
    BCRYPT_KEY_HANDLE a = NULL, b = NULL, c = NULL;
    BCRYPT_SECRET_HANDLE sa = NULL, sb = NULL;
    BYTE params[1024], za[256], zb[256], blob[2048]; ULONG n, pl, la, lb;
    /* bug: the DH provider did not exist */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &a, 512, 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &b, 511, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &b, 448, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptGetProperty(a, BCRYPT_DH_PARAMETERS, NULL, 0, &pl, 0) && pl == sizeof(BCRYPT_DH_PARAMETER_HEADER) + 128);
    CHECK(BCryptGetProperty(a, BCRYPT_DH_PARAMETERS, params, pl - 1, &n, 0) == STATUS_BUFFER_TOO_SMALL);
    CHECK(!BCryptGetProperty(a, BCRYPT_DH_PARAMETERS, params, sizeof params, &pl, 0));
    BCRYPT_DH_PARAMETER_HEADER *ph = (BCRYPT_DH_PARAMETER_HEADER *)params;
    CHECK(ph->dwMagic == BCRYPT_DH_PARAMETERS_MAGIC && ph->cbKeyLength == 64 && ph->cbLength == pl);
    /* a second key on the same group: both sides agree */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &b, 512, 0));
    CHECK(!BCryptSetProperty(b, BCRYPT_DH_PARAMETERS, params, pl, 0));
    CHECK(BCryptSetProperty(b, BCRYPT_DH_PARAMETERS, params, pl - 1, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptFinalizeKeyPair(b, 0));
    CHECK(BCryptSetProperty(b, BCRYPT_DH_PARAMETERS, params, pl, 0) == STATUS_INVALID_HANDLE);   /* finalized */
    CHECK(!BCryptSecretAgreement(a, b, &sa, 0) && !BCryptSecretAgreement(b, a, &sb, 0));
    CHECK(!BCryptDeriveKey(sa, BCRYPT_KDF_RAW_SECRET, NULL, za, sizeof za, &la, 0) && la == 64);
    CHECK(!BCryptDeriveKey(sb, BCRYPT_KDF_RAW_SECRET, NULL, zb, sizeof zb, &lb, 0) && lb == 64 && !memcmp(za, zb, 64));
    BCryptDestroySecret(sa); BCryptDestroySecret(sb);
    /* blobs: public = header + p + g + y, private + x */
    CHECK(!BCryptExportKey(a, NULL, BCRYPT_DH_PRIVATE_BLOB, blob, sizeof blob, &n, 0) && n == sizeof(BCRYPT_DH_KEY_BLOB) + 4 * 64);
    CHECK(((BCRYPT_DH_KEY_BLOB *)blob)->dwMagic == BCRYPT_DH_PRIVATE_MAGIC);
    CHECK(!BCryptImportKeyPair(BCRYPT_DH_ALG_HANDLE, NULL, BCRYPT_DH_PRIVATE_BLOB, &c, blob, n, 0));
    CHECK(BCryptImportKeyPair(BCRYPT_DH_ALG_HANDLE, NULL, BCRYPT_DH_PRIVATE_BLOB, &c, blob, n - 1, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptImportKeyPair(BCRYPT_DH_ALG_HANDLE, NULL, BCRYPT_DH_PUBLIC_BLOB, &c, blob, n, 0) == STATUS_INVALID_PARAMETER);   /* wrong magic */
    CHECK(!BCryptSecretAgreement(c, b, &sa, 0) && !BCryptDeriveKey(sa, BCRYPT_KDF_RAW_SECRET, NULL, zb, sizeof zb, &lb, 0) && !memcmp(za, zb, 64));
    BCryptDestroySecret(sa);
    CHECK(BCryptSignHash(a, NULL, za, 20, NULL, 0, &n, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptEncrypt(a, NULL, 0, NULL, NULL, 0, NULL, 0, &n, 0) == STATUS_NOT_SUPPORTED);
    BCryptDestroyKey(a); BCryptDestroyKey(b); BCryptDestroyKey(c);
    /* the default 2048-bit group is RFC 7919's ffdhe2048 (no parameter generation) */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &a, 2048, 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(!BCryptGetProperty(a, BCRYPT_DH_PARAMETERS, params, sizeof params, &pl, 0) && pl == 12 + 512 && hexeq(params + 12, 16, "ffffffffffffffffadf85458a2bb4a9a"));
    BCryptDestroyKey(a);
}

/* ---- DSA */
static void test_dsa(void)
{
    BCRYPT_KEY_HANDLE k = NULL, k2 = NULL;
    BYTE hash[32], sig[64], blob[2048], blob2[2048]; ULONG n, n2, sl;
    memset(hash, 0x5a, sizeof hash);
    /* bug: the DSA provider did not exist */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DSA_ALG_HANDLE, &k, 1024, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(!BCryptSignHash(k, NULL, hash, 20, NULL, 0, &sl, 0) && sl == 40);
    CHECK(!BCryptSignHash(k, NULL, hash, 20, sig, sizeof sig, &sl, 0) && sl == 40);
    CHECK(!BCryptVerifySignature(k, NULL, hash, 20, sig, 40, 0));
    sig[3] ^= 1;
    CHECK(BCryptVerifySignature(k, NULL, hash, 20, sig, 40, 0) == STATUS_INVALID_SIGNATURE);
    CHECK(BCryptVerifySignature(k, NULL, hash, 20, sig, 39, 0) == STATUS_INVALID_SIGNATURE);
    CHECK(BCryptSignHash(k, NULL, hash, 32, sig, sizeof sig, &sl, 0) == STATUS_INVALID_PARAMETER);   /* FIPS 186-2 keys sign SHA-1 hashes */
    CHECK(BCryptSignHash(k, NULL, hash, 20, sig, 39, &sl, 0) == STATUS_BUFFER_TOO_SMALL);
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_DSA_PRIVATE_BLOB, blob, sizeof blob, &n, 0) && n == sizeof(BCRYPT_DSA_KEY_BLOB) + 3 * 128 + 20);
    CHECK(((BCRYPT_DSA_KEY_BLOB *)blob)->dwMagic == BCRYPT_DSA_PRIVATE_MAGIC && ((BCRYPT_DSA_KEY_BLOB *)blob)->cbKey == 128);
    CHECK(!BCryptImportKeyPair(BCRYPT_DSA_ALG_HANDLE, NULL, BCRYPT_DSA_PRIVATE_BLOB, &k2, blob, n, 0));
    CHECK(!BCryptExportKey(k2, NULL, BCRYPT_DSA_PRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == n && !memcmp(blob, blob2, n));
    CHECK(!BCryptSignHash(k2, NULL, hash, 20, sig, sizeof sig, &sl, 0) && !BCryptVerifySignature(k, NULL, hash, 20, sig, 40, 0));
    BCryptDestroyKey(k2);
    /* CAPI's DSS blobs */
    CHECK(!BCryptExportKey(k, NULL, LEGACY_DSA_V2_PRIVATE_BLOB, blob, sizeof blob, &n, 0) && n == 8 + 8 + 128 + 20 + 128 + 20 + 24 && blob[0] == 7);
    CHECK(!BCryptImportKeyPair(BCRYPT_DSA_ALG_HANDLE, NULL, LEGACY_DSA_V2_PRIVATE_BLOB, &k2, blob, n, 0));
    CHECK(!BCryptExportKey(k2, NULL, LEGACY_DSA_V2_PRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == n && !memcmp(blob, blob2, n));
    BCryptDestroyKey(k2);
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_DSA_PUBLIC_BLOB, blob, sizeof blob, &n, 0));
    CHECK(!BCryptImportKeyPair(BCRYPT_DSA_ALG_HANDLE, NULL, BCRYPT_PUBLIC_KEY_BLOB, &k2, blob, n, 0));
    CHECK(BCryptExportKey(k2, NULL, BCRYPT_DSA_PRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) == STATUS_INVALID_PARAMETER);   /* no private part */
    CHECK(BCryptSignHash(k2, NULL, hash, 20, sig, sizeof sig, &sl, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k2);
    /* domain parameters move to another key */
    BYTE params[1024]; ULONG pl;
    CHECK(!BCryptGetProperty(k, BCRYPT_DSA_PARAMETERS, params, sizeof params, &pl, 0) && ((BCRYPT_DSA_PARAMETER_HEADER *)params)->dwMagic == BCRYPT_DSA_PARAMETERS_MAGIC);
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DSA_ALG_HANDLE, &k2, 1024, 0) && !BCryptSetProperty(k2, BCRYPT_DSA_PARAMETERS, params, pl, 0) && !BCryptFinalizeKeyPair(k2, 0));
    BCryptDestroyKey(k2);
    BCryptDestroyKey(k);
    /* FIPS 186-3: 2048 bits, 256-bit q, BCRYPT_DSA_KEY_BLOB_V2 */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DSA_ALG_HANDLE, &k, 2048, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_DSA_PRIVATE_BLOB, blob, sizeof blob, &n, 0));
    BCRYPT_DSA_KEY_BLOB_V2 *v2 = (BCRYPT_DSA_KEY_BLOB_V2 *)blob;
    CHECK(v2->dwMagic == BCRYPT_DSA_PRIVATE_MAGIC_V2 && v2->cbKey == 256 && v2->cbGroupSize == 32 && v2->hashAlgorithm == DSA_HASH_ALGORITHM_SHA256 &&
          v2->standardVersion == DSA_FIPS186_3 && n == sizeof *v2 + v2->cbSeedLength + 32 + 3 * 256 + 32);
    CHECK(!BCryptSignHash(k, NULL, hash, 32, sig, sizeof sig, &sl, 0) && sl == 64);
    CHECK(!BCryptImportKeyPair(BCRYPT_DSA_ALG_HANDLE, NULL, BCRYPT_DSA_PRIVATE_BLOB, &k2, blob, n, 0) && !BCryptVerifySignature(k2, NULL, hash, 32, sig, 64, 0));
    CHECK(BCryptImportKeyPair(BCRYPT_DSA_ALG_HANDLE, NULL, BCRYPT_DSA_PRIVATE_BLOB, &k2, blob, n - 1, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k2);
    CHECK(BCryptExportKey(k, NULL, LEGACY_DSA_V2_PRIVATE_BLOB, blob, sizeof blob, &n, 0) == STATUS_NOT_SUPPORTED);   /* CAPI's DSS stops at 1024 bits */
    BCryptDestroyKey(k);
    CHECK(BCryptGenerateKeyPair(BCRYPT_DSA_ALG_HANDLE, &k, 1536, 0) == STATUS_INVALID_PARAMETER);   /* FIPS 186-3 sizes above 1024: 2048, 3072 */
    CHECK(BCryptGenerateKeyPair(BCRYPT_DSA_ALG_HANDLE, &k, 448, 0) == STATUS_INVALID_PARAMETER);
}

/* ---- ECC curves, curve25519, blobs */
static void test_ecc(void)
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE a = NULL, b = NULL, c = NULL;
    BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL;
    BYTE blob[512], z1[128], z2[128], hash[32]; ULONG n, l1, l2; DWORD v;
    WCHAR name[64];
    /* bug: only the NIST P curves existed */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_ALGORITHM, NULL, 0));
    CHECK(!BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"brainpoolP256r1", sizeof L"brainpoolP256r1", 0));
    CHECK(!BCryptGetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)name, sizeof name, &n, 0) && !wcscmp(name, L"brainpoolP256r1"));
    CHECK(!BCryptGenerateKeyPair(alg, &a, 0, 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(!BCryptGenerateKeyPair(alg, &b, 256, 0) && !BCryptFinalizeKeyPair(b, 0));
    CHECK(BCryptGenerateKeyPair(alg, &c, 384, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptSecretAgreement(a, b, &s1, 0) && !BCryptSecretAgreement(b, a, &s2, 0));
    CHECK(!BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0) && !BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, sizeof z2, &l2, 0));
    CHECK(l1 == 32 && l2 == 32 && !memcmp(z1, z2, 32));
    BCryptDestroySecret(s1); BCryptDestroySecret(s2);
    CHECK(!BCryptExportKey(a, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &n, 0) && n == 8 + 64);
    CHECK(((BCRYPT_ECCKEY_BLOB *)blob)->dwMagic == BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC && ((BCRYPT_ECCKEY_BLOB *)blob)->cbKey == 32);
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &c, blob, n, 0));
    CHECK(!BCryptGetProperty(c, BCRYPT_ECC_CURVE_NAME, (UCHAR *)name, sizeof name, &n, 0) && !wcscmp(name, L"brainpoolP256r1"));
    blob[20] ^= 1;   /* off the curve */
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &b, blob, 72, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(a); BCryptDestroyKey(c);
    CHECK(BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"nonsense", sizeof L"nonsense", 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptSetProperty(BCRYPT_ECDH_P256_ALG_HANDLE, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"secP256r1", sizeof L"secP256r1", 0) == STATUS_ACCESS_DENIED);
    /* the curve list: BCRYPT_ECC_CURVE_NAMES with the strings in the same buffer */
    BYTE list[4096];
    CHECK(!BCryptGetProperty(alg, BCRYPT_ECC_CURVE_NAME_LIST, list, sizeof list, &n, 0));
    BCRYPT_ECC_CURVE_NAMES *cl = (BCRYPT_ECC_CURVE_NAMES *)list;
    int has25519 = 0;
    for (ULONG i = 0; i < cl->dwEccCurveNames; i++) has25519 |= !wcscmp(cl->pEccCurveNames[i], L"curve25519");
    CHECK(cl->dwEccCurveNames >= 30 && has25519);
    CHECK(BCryptGetProperty(alg, BCRYPT_ECC_CURVE_NAME_LIST, list, 8, &l1, 0) == STATUS_BUFFER_TOO_SMALL && l1 == n);
    /* curve25519 (RFC 7748 6.1; blobs carry X big-endian, Y zero, d big-endian) */
    CHECK(!BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"curve25519", sizeof L"curve25519", 0));
    CHECK(BCryptGenerateKeyPair(alg, &a, 253, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptGenerateKeyPair(alg, &a, 255, 0));
    CHECK(!BCryptGetProperty(a, BCRYPT_KEY_STRENGTH, (UCHAR *)&v, 4, &n, 0) && v == 253);
    BCryptDestroyKey(a);
    static const char alice_d[] = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                      bob_x[] = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    BYTE d[32], x[32];
    unhex(alice_d, d); unhex(bob_x, x);
    BCRYPT_ECCKEY_BLOB *eb = (BCRYPT_ECCKEY_BLOB *)blob;
    eb->dwMagic = BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC; eb->cbKey = 32;
    memset(blob + 8, 0, 64);
    for (int i = 0; i < 32; i++) blob[8 + 64 + i] = d[31 - i];
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &a, blob, 8 + 96, BCRYPT_NO_KEY_VALIDATION));
    eb->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    for (int i = 0; i < 32; i++) blob[8 + i] = x[31 - i];
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, &b, blob, 8 + 64, 0));
    CHECK(!BCryptSecretAgreement(a, b, &s1, 0) && !BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0) && l1 == 32 &&
          hexeq(z1, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    BCryptDestroySecret(s1);
    /* Alice's public key from her private one (RFC 7748: 8520f009...) */
    CHECK(!BCryptExportKey(a, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &n, 0) && n == 8 + 64);
    for (int i = 0; i < 32; i++) z2[i] = blob[8 + 31 - i];
    CHECK(hexeq(z2, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    BCryptDestroyKey(a); BCryptDestroyKey(b);
    BCryptCloseAlgorithmProvider(alg, 0);
    /* curve25519 has no ECDSA */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0));
    CHECK(BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"curve25519", sizeof L"curve25519", 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptGenerateKeyPair(alg, &a, 0, 0) == 0 && BCryptFinalizeKeyPair(a, 0) == STATUS_INVALID_PARAMETER);   /* no curve yet */
    CHECK(!BCryptSetProperty(a, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"secP256k1", sizeof L"secP256k1", 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(BCryptSetProperty(a, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"secP256k1", sizeof L"secP256k1", 0) == STATUS_NOT_SUPPORTED);   /* finalized */
    memset(hash, 3, sizeof hash);
    CHECK(!BCryptSignHash(a, NULL, hash, 32, z1, sizeof z1, &l1, 0) && l1 == 64 && !BCryptVerifySignature(a, NULL, hash, 32, z1, 64, 0));
    BCryptDestroyKey(a);
    BCryptCloseAlgorithmProvider(alg, 0);
    /* key strength: the curve size (bug: reported half of it) */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_ECDSA_P384_ALG_HANDLE, &a, 384, 0) && !BCryptGetProperty(a, BCRYPT_KEY_STRENGTH, (UCHAR *)&v, 4, &n, 0) && v == 384);
    BCryptDestroyKey(a);
}

/* ---- BCRYPT_ECCFULLPUBLIC_BLOB / ECCFULLPRIVATE_BLOB: explicit curve parameters (bug: both were
 * STATUS_NOT_SUPPORTED). Layout: header, P A B Gx Gy [field], order, cofactor, seed, Qx Qy [field], d [order] */
static const char p256_p[] = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                  p256_a[] = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                  p256_b[] = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                  p256_gx[] = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                  p256_gy[] = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                  p256_n[] = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
/* a curve no name matches: P-256 with 2G as its generator; the key d = 5, Q = 5 * 2G (computed in Python) */
static ULONG make_full_blob(BYTE *b, ULONG magic, const char *gx, const char *gy, const char *qx, const char *qy, int d)
{
    BCRYPT_ECCFULLKEY_BLOB *h = (BCRYPT_ECCFULLKEY_BLOB *)b;
    memset(h, 0, sizeof *h);
    h->dwMagic = magic; h->dwVersion = BCRYPT_ECC_FULLKEY_BLOB_V1; h->dwCurveType = BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE;
    h->cbFieldLength = 32; h->cbSubgroupOrder = 32; h->cbCofactor = 1; h->cbSeed = 0;
    BYTE *p = b + sizeof *h;
    unhex(p256_p, p); unhex(p256_a, p + 32); unhex(p256_b, p + 64); unhex(gx, p + 96); unhex(gy, p + 128); unhex(p256_n, p + 160);
    p[192] = 1;
    unhex(qx, p + 193); unhex(qy, p + 225);
    ULONG n = sizeof *h + 257;
    if (d) { memset(p + 257, 0, 32); p[257 + 31] = (BYTE)d; n += 32; }
    return n;
}
static void test_ecc_full(void)
{
    static const char g2x[] = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
                      g2y[] = "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
                      qx[] = "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f",
                      qy[] = "878662a229aaae906e123cdd9d3b4c10590ded29fe751eeeca34bbaa44af0773";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE k = NULL, k2 = NULL, k3 = NULL;
    BYTE blob[1024], blob2[1024], hash[32], sig[128]; ULONG n, n2, sl;
    WCHAR name[64];
    memset(hash, 7, sizeof hash);
    /* a named-curve key exports its explicit parameters */
    CHECK(!BCryptGenerateKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, &k, 256, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, NULL, 0, &n, 0));
    BCRYPT_ECCFULLKEY_BLOB *h = (BCRYPT_ECCFULLKEY_BLOB *)blob;
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, blob, sizeof blob, &n2, 0) && n2 == n);
    CHECK(h->dwMagic == BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC && h->dwVersion == 1 && h->dwCurveType == BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE);
    CHECK(h->cbFieldLength == 32 && h->cbSubgroupOrder == 32 && h->cbCofactor == 1);
    CHECK(n == sizeof *h + 7 * 32 + 32 + 1 + h->cbSeed);
    BYTE *p = blob + sizeof *h;
    CHECK(hexeq(p, 32, p256_p) && hexeq(p + 64, 32, p256_b) && hexeq(p + 96, 32, p256_gx) && hexeq(p + 160, 32, p256_n) && p[192] == 1);
    CHECK(BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, blob2, n - 1, &n2, 0) == STATUS_BUFFER_TOO_SMALL);
    /* imported into the generic provider it is the named curve again, and verifies the key's signatures */
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0));
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob, n, 0));
    CHECK(!BCryptGetProperty(k2, BCRYPT_ECC_CURVE_NAME, (UCHAR *)name, sizeof name, &n2, 0) && !wcscmp(name, L"nistP256"));
    CHECK(!BCryptSignHash(k, NULL, hash, 32, sig, sizeof sig, &sl, 0) && sl == 64 && !BCryptVerifySignature(k2, NULL, hash, 32, sig, sl, 0));
    CHECK(BCryptExportKey(k2, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) == STATUS_INVALID_PARAMETER);   /* public only */
    BCryptDestroyKey(k2);
    /* and into the named provider of that curve, not of another one */
    CHECK(!BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob, n, 0)); BCryptDestroyKey(k2);
    CHECK(BCryptImportKeyPair(BCRYPT_ECDSA_P384_ALG_HANDLE, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob, n, 0) == STATUS_INVALID_PARAMETER);
    /* the ECDH magic is not an ECDSA blob */
    h->dwMagic = BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob, n, 0) == STATUS_INVALID_PARAMETER);
    h->dwMagic = BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC;
    /* private round trip */
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == n + 32);
    CHECK(((BCRYPT_ECCFULLKEY_BLOB *)blob2)->dwMagic == BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC);
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, n2, 0));
    CHECK(!BCryptSignHash(k2, NULL, hash, 32, sig, sizeof sig, &sl, 0) && !BCryptVerifySignature(k, NULL, hash, 32, sig, sl, 0));
    BCryptDestroyKey(k2);
    /* a private blob imports as a public key; a public blob is no private one */
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob2, n2, 0));
    CHECK(BCryptExportKey(k2, NULL, BCRYPT_ECCPRIVATE_BLOB, blob, sizeof blob, &n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k2);
    /* sizes: short -> STATUS_BUFFER_TOO_SMALL, trailing -> STATUS_SUCCESS, truncated header -> STATUS_INVALID_PARAMETER, huge header lengths -> STATUS_BUFFER_TOO_SMALL (Win11 26100 p8s2 L441/L451/L471/L496) */
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, n2 - 32, 0) == STATUS_BUFFER_TOO_SMALL);
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, n2 - 1, 0) == STATUS_BUFFER_TOO_SMALL);
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, n2 + 1, 0)); BCryptDestroyKey(k2);
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob2, 16, 0) == STATUS_INVALID_PARAMETER);
    memcpy(blob, blob2, n2);
    h->cbFieldLength = 0x24924925;   /* 7 * this wraps in 32 bits, 64-bit need > n2 -> BUFFER_TOO_SMALL */
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_BUFFER_TOO_SMALL);
    memcpy(blob, blob2, n2); h->cbSeed = 0xFFFFFFF0;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_BUFFER_TOO_SMALL);
    memcpy(blob, blob2, n2); h->cbSubgroupOrder = 0;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_INVALID_PARAMETER);
    memcpy(blob, blob2, n2); h->dwVersion = 2;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_INVALID_PARAMETER);
    memcpy(blob, blob2, n2); h->dwCurveType = BCRYPT_ECC_PRIME_MONTGOMERY_CURVE;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_NOT_SUPPORTED);
    memcpy(blob, blob2, n2); blob[sizeof *h + 64] ^= 1;   /* B changed: the generator is off the curve */
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_INVALID_PARAMETER);
    memcpy(blob, blob2, n2); blob[n2 - 1] ^= 1;   /* d does not match Q */
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, 0) == STATUS_INVALID_PARAMETER);
    /* Win11 26100 (p8s2 L40): BCRYPT_NO_KEY_VALIDATION accepts a mismatched non-zero Q as-is; zeroed Q recomputes d*G */
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, BCRYPT_NO_KEY_VALIDATION));
    {
        BYTE pb1[128], pb2[128]; ULONG l1 = 0, l2 = 0;
        CHECK(!BCryptExportKey(k2, NULL, BCRYPT_ECCPUBLIC_BLOB, pb1, sizeof pb1, &l1, 0) && !BCryptExportKey(k, NULL, BCRYPT_ECCPUBLIC_BLOB, pb2, sizeof pb2, &l2, 0));
        CHECK(l1 == 72 && l2 == 72 && !memcmp(pb1 + 8, pb2 + 8, 64));   /* non-zero Q preserved under NO_KEY_VALIDATION */
    }
    BCryptDestroyKey(k2);
    memset(blob + n2 - 96, 0, 64);   /* zeroed Q with NO_KEY_VALIDATION recomputes d*G */
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n2, BCRYPT_NO_KEY_VALIDATION));
    CHECK(!BCryptSignHash(k2, NULL, hash, 32, sig, sizeof sig, &sl, 0) && !BCryptVerifySignature(k2, NULL, hash, 32, sig, sl, 0));
    {
        BYTE pb1[128], pb2[128]; ULONG l1 = 0, l2 = 0;
        CHECK(!BCryptExportKey(k2, NULL, BCRYPT_ECCPUBLIC_BLOB, pb1, sizeof pb1, &l1, 0) && !BCryptExportKey(k, NULL, BCRYPT_ECCPUBLIC_BLOB, pb2, sizeof pb2, &l2, 0));
        CHECK(l1 == 72 && l2 == 72 && memcmp(pb1 + 8, pb2 + 8, 64));   /* zeroed Q recomputed from mutated d */
        BCRYPT_KEY_HANDLE k4 = NULL;   /* the exported private blob is consistent and validates */
        CHECK(!BCryptExportKey(k2, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, blob, sizeof blob, &n, 0) && n == n2);
        CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k4, blob, n, 0));
        BCryptDestroyKey(k4);
    }
    BCryptDestroyKey(k2);
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, NULL, n2, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k);
    /* a curve of no name: sign, verify, export again */
    n = make_full_blob(blob, BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC, g2x, g2y, qx, qy, 5);
    NTSTATUS st = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, blob, n, 0);
    if (st == STATUS_NOT_SUPPORTED) {
        /* OpenSSL 4 has no custom curves (Windows does): valid parameters are NOT_SUPPORTED, broken ones
         * stay INVALID_PARAMETER */
        printf("note: unnamed explicit curves not supported by this OpenSSL\n");
        blob[sizeof(BCRYPT_ECCFULLKEY_BLOB) + 100] ^= 1;   /* the generator off the curve */
        CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, blob, n, 0) == STATUS_INVALID_PARAMETER);
        BCryptCloseAlgorithmProvider(alg, 0);
        goto ecdh;
    }
    CHECK(!st);
    CHECK(BCryptGetProperty(k, BCRYPT_ECC_CURVE_NAME, (UCHAR *)name, sizeof name, &n2, 0) == STATUS_NOT_SUPPORTED);
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == n && !memcmp(blob, blob2, n));
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCPUBLIC_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == 8 + 64);
    CHECK(((BCRYPT_ECCKEY_BLOB *)blob2)->dwMagic == BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC && ((BCRYPT_ECCKEY_BLOB *)blob2)->cbKey == 32);
    n2 = make_full_blob(blob2, BCRYPT_ECDSA_PUBLIC_GENERIC_MAGIC, g2x, g2y, qx, qy, 0);
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k2, blob2, n2, 0));
    CHECK(!BCryptSignHash(k, NULL, hash, 32, sig, sizeof sig, &sl, 0) && sl == 64 && !BCryptVerifySignature(k2, NULL, hash, 32, sig, sl, 0));
    sig[3] ^= 1;
    CHECK(BCryptVerifySignature(k2, NULL, hash, 32, sig, sl, 0) == STATUS_INVALID_SIGNATURE);
    /* the named provider takes no unnamed curve */
    CHECK(BCryptImportKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k3, blob2, n2, 0) == STATUS_INVALID_PARAMETER);
    /* a point off the curve */
    blob2[n2 - 1] ^= 1;
    CHECK(BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &k3, blob2, n2, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k); BCryptDestroyKey(k2);
    BCryptCloseAlgorithmProvider(alg, 0);
ecdh:;
    /* ECDH: agreement between a named key and its explicit-parameter twin */
    BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL; BYTE z1[64], z2[64]; ULONG l1 = 0, l2 = 0;
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_ALGORITHM, NULL, 0));
    CHECK(!BCryptGenerateKeyPair(BCRYPT_ECDH_P384_ALG_HANDLE, &k, 384, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, blob, sizeof blob, &n, 0) && ((BCRYPT_ECCFULLKEY_BLOB *)blob)->dwMagic == BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC);
    CHECK(((BCRYPT_ECCFULLKEY_BLOB *)blob)->cbFieldLength == 48);
    CHECK(!BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, blob, n, 0));
    CHECK(!BCryptSecretAgreement(k, k2, &s1, 0) && !BCryptSecretAgreement(k2, k, &s2, 0));
    CHECK(!BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof z1, &l1, 0) && !BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, sizeof z2, &l2, 0));
    CHECK(l1 == 48 && l2 == 48 && !memcmp(z1, z2, 48));
    BCryptDestroySecret(s1); BCryptDestroySecret(s2); BCryptDestroyKey(k); BCryptDestroyKey(k2);
    /* curve25519 has no short-Weierstrass parameters */
    CHECK(!BCryptSetProperty(alg, BCRYPT_ECC_CURVE_NAME, (UCHAR *)L"curve25519", sizeof L"curve25519", 0));
    CHECK(!BCryptGenerateKeyPair(alg, &k, 255, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, blob, sizeof blob, &n, 0) == STATUS_NOT_SUPPORTED);
    BCryptDestroyKey(k);
    BCryptCloseAlgorithmProvider(alg, 0);
}

/* ---- RSA details */
static void test_rsa(void)
{
    BCRYPT_KEY_HANDLE k = NULL, k2 = NULL;
    BYTE in[16] = "attack at dawn!", ct[256], pt[256], blob[2048], blob2[2048], hash[20]; ULONG n, n2; DWORD v;
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA1_ALGORITHM, NULL, 0 };
    BCRYPT_PKCS1_PADDING_INFO p1 = { BCRYPT_SHA1_ALGORITHM };
    CHECK(!BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE, &k, 1024, 0) && !BCryptFinalizeKeyPair(k, 0));
    CHECK(!BCryptGetProperty(k, BCRYPT_KEY_STRENGTH, (UCHAR *)&v, 4, &n, 0) && v == 1024);   /* bug: reported 80 */
    /* OAEP without padding information: size query succeeds, actual encrypt requires padding info (Win10+) */
    CHECK(!BCryptEncrypt(k, in, 16, NULL, NULL, 0, NULL, 0, &n, BCRYPT_PAD_OAEP) && n == 128);
    CHECK(BCryptEncrypt(k, in, 16, NULL, NULL, 0, ct, sizeof ct, &n, BCRYPT_PAD_OAEP) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptEncrypt(k, in, 16, &oaep, NULL, 0, ct, sizeof ct, &n, BCRYPT_PAD_OAEP) && n == 128);
    CHECK(!BCryptDecrypt(k, ct, n, &oaep, NULL, 0, pt, sizeof pt, &n2, BCRYPT_PAD_OAEP) && n2 == 16 && !memcmp(pt, in, 16));
    CHECK(BCryptDecrypt(k, ct, n, NULL, NULL, 0, pt, sizeof pt, &n2, BCRYPT_PAD_OAEP) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptDecrypt(k, ct, n, &oaep, NULL, 0, NULL, 0, &n2, BCRYPT_PAD_OAEP) && n2 == 16);   /* the size */
    CHECK(BCryptDecrypt(k, ct, n, &oaep, NULL, 0, pt, 15, &n2, BCRYPT_PAD_OAEP) == STATUS_BUFFER_TOO_SMALL && n2 == 16);
    CHECK(BCryptDecrypt(k, ct, n - 1, &oaep, NULL, 0, pt, sizeof pt, &n2, BCRYPT_PAD_OAEP) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptEncrypt(k, in, 16, NULL, NULL, 0, ct, 127, &n, BCRYPT_PAD_PKCS1) == STATUS_BUFFER_TOO_SMALL && n == 128);
    CHECK(BCryptEncrypt(k, in, 16, NULL, NULL, 0, ct, sizeof ct, &n, BCRYPT_PAD_PKCS1 | BCRYPT_PAD_OAEP) == STATUS_INVALID_PARAMETER);
    /* PKCS#1 signatures need the padding information */
    memset(hash, 9, 20);
    CHECK(!BCryptSignHash(k, &p1, hash, 20, ct, sizeof ct, &n, BCRYPT_PAD_PKCS1) && n == 128);
    CHECK(!BCryptVerifySignature(k, &p1, hash, 20, ct, n, BCRYPT_PAD_PKCS1));
    CHECK(BCryptVerifySignature(k, NULL, hash, 20, ct, n, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptSignHash(k, &p1, hash, 19, ct, sizeof ct, &n, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER);
    /* CAPI blobs */
    CHECK(!BCryptExportKey(k, NULL, LEGACY_RSAPRIVATE_BLOB, blob, sizeof blob, &n, 0) && blob[0] == PRIVATEKEYBLOB);
    CHECK(!BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, LEGACY_RSAPRIVATE_BLOB, &k2, blob, n, 0));
    CHECK(!BCryptExportKey(k2, NULL, LEGACY_RSAPRIVATE_BLOB, blob2, sizeof blob2, &n2, 0) && n2 == n && !memcmp(blob, blob2, n));
    CHECK(!BCryptVerifySignature(k2, &p1, hash, 20, ct, 128, BCRYPT_PAD_PKCS1));
    BCryptDestroyKey(k2);
    CHECK(!BCryptExportKey(k, NULL, LEGACY_RSAPUBLIC_BLOB, blob, sizeof blob, &n, 0) && blob[0] == PUBLICKEYBLOB);
    CHECK(!BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, LEGACY_RSAPUBLIC_BLOB, &k2, blob, n, 0));
    CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, LEGACY_RSAPRIVATE_BLOB, &k2, blob, n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k2);
    /* an RSA public blob with a 9-byte exponent: NTE_BAD_DATA (Wine's tests record it) */
    CHECK(!BCryptExportKey(k, NULL, BCRYPT_RSAPUBLIC_BLOB, blob, sizeof blob, &n, 0));
    ((BCRYPT_RSAKEY_BLOB *)blob)->cbPublicExp = 9;
    CHECK(BCryptImportKeyPair(BCRYPT_RSA_ALG_HANDLE, NULL, BCRYPT_RSAPUBLIC_BLOB, &k2, blob, n, 0) == (NTSTATUS)NTE_BAD_DATA);
    BCryptDestroyKey(k);
}

/* ---- key derivation */
static BCryptBuffer kbuf(ULONG type, const void *p, ULONG n) { BCryptBuffer b = { n, type, (void *)p }; return b; }
static void test_kdf(void)
{
    BCRYPT_KEY_HANDLE k = NULL;
    BYTE out[64]; ULONG n;
    ULONGLONG iter = 1;
    /* PBKDF2 (RFC 6070 #1); bug: BCryptKeyDerivation did not exist */
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_PBKDF2_ALG_HANDLE, &k, NULL, 0, (UCHAR *)"password", 8, 0));
    BCryptBuffer pb[3] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA1_ALGORITHM, sizeof BCRYPT_SHA1_ALGORITHM), kbuf(KDF_SALT, "salt", 4), kbuf(KDF_ITERATION_COUNT, &iter, 8) };
    BCryptBufferDesc pd = { BCRYPTBUFFER_VERSION, 3, pb };
    CHECK(!BCryptKeyDerivation(k, &pd, out, 20, &n, 0) && n == 20 && hexeq(out, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    CHECK(BCryptKeyDerivation(k, &pd, NULL, 0, &n, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, NULL, 0) == STATUS_INVALID_PARAMETER);
    pd.cBuffers = 2;   /* no iteration count */
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, &n, 0) == STATUS_INVALID_PARAMETER);
    pb[0] = kbuf(KDF_HASH_ALGORITHM, L"NOPE", 10); pd.cBuffers = 3;
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, &n, 0) == STATUS_NOT_SUPPORTED);
    BCryptDestroyKey(k);
    CHECK(BCryptKeyDerivation(NULL, &pd, out, 20, &n, 0) == STATUS_INVALID_HANDLE);
    k = sym_key(BCRYPT_AES_ECB_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, &n, 0) == STATUS_INVALID_HANDLE);   /* not a KDF key */
    BCryptDestroyKey(k);
    /* SP 800-108 counter mode HMAC */
    k = sym_key(BCRYPT_SP800108_CTR_HMAC_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    BCryptBuffer sb[3] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA256_ALGORITHM, sizeof BCRYPT_SHA256_ALGORITHM), kbuf(KDF_LABEL, "label", 5), kbuf(KDF_CONTEXT, "context", 7) };
    BCryptBufferDesc sd = { BCRYPTBUFFER_VERSION, 3, sb };
    CHECK(!BCryptKeyDerivation(k, &sd, out, 32, &n, 0) && hexeq(out, 32, "f8bd45f9279c1bf8c75b06cf7ae23bf1756306dc1e3e7db1e7dc2f89f4974977"));
    BCryptDestroyKey(k);
    /* SP 800-56A concatenation: OtherInfo = AlgorithmID || PartyUInfo || PartyVInfo */
    k = sym_key(BCRYPT_SP80056A_CONCAT_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    BCryptBuffer cb[4] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA256_ALGORITHM, sizeof BCRYPT_SHA256_ALGORITHM), kbuf(KDF_ALGORITHMID, "\x01\x02\x03\x04", 4),
                           kbuf(KDF_PARTYUINFO, "\x05\x06", 2), kbuf(KDF_PARTYVINFO, "\x07\x08", 2) };
    BCryptBufferDesc cd = { BCRYPTBUFFER_VERSION, 4, cb };
    CHECK(!BCryptKeyDerivation(k, &cd, out, 40, &n, 0) && hexeq(out, 40, "af53c729e39da95f33862a9c971c326538781b18ed1ce61eafefc42834cd076400c68199c03b20c2"));
    cd.cBuffers = 3;   /* PartyVInfo is required */
    CHECK(BCryptKeyDerivation(k, &cd, out, 40, &n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k);
    /* HKDF (RFC 5869 A.1) */
    BYTE ikm[22]; memset(ikm, 0x0b, 22);
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_HKDF_ALG_HANDLE, &k, NULL, 0, ikm, 22, 0));
    BYTE salt[13]; unhex("000102030405060708090a0b0c", salt);
    BYTE info[10]; unhex("f0f1f2f3f4f5f6f7f8f9", info);
    BCryptBuffer hb[1] = { kbuf(KDF_HKDF_INFO, info, 10) };
    BCryptBufferDesc hd = { BCRYPTBUFFER_VERSION, 1, hb };
    CHECK(BCryptKeyDerivation(k, &hd, out, 42, &n, 0) == STATUS_INVALID_PARAMETER);   /* not finalized */
    CHECK(BCryptSetProperty(k, BCRYPT_HKDF_SALT_AND_FINALIZE, salt, 13, 0) == STATUS_INVALID_PARAMETER);   /* no hash yet */
    CHECK(BCryptSetProperty(k, BCRYPT_HKDF_HASH_ALGORITHM, (UCHAR *)L"NOPE", 10, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptSetProperty(k, BCRYPT_HKDF_HASH_ALGORITHM, (UCHAR *)BCRYPT_SHA256_ALGORITHM, sizeof BCRYPT_SHA256_ALGORITHM, 0));
    CHECK(!BCryptSetProperty(k, BCRYPT_HKDF_SALT_AND_FINALIZE, salt, 13, 0));
    CHECK(BCryptSetProperty(k, BCRYPT_HKDF_SALT_AND_FINALIZE, salt, 13, 0) == STATUS_INVALID_PARAMETER);   /* twice */
    CHECK(!BCryptKeyDerivation(k, &hd, out, 42, &n, 0) && n == 42 &&
          hexeq(out, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
    CHECK(BCryptKeyDerivation(k, &hd, out, 255 * 32 + 1 > 64 ? 64 : 64, &n, 0) == 0);
    BCryptDestroyKey(k);
    /* TLS 1.2 PRF (SHA-384) and TLS 1.0/1.1 (MD5 + SHA-1); the label is optional */
    BCryptBuffer tb[3] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA384_ALGORITHM, sizeof BCRYPT_SHA384_ALGORITHM), kbuf(KDF_TLS_PRF_LABEL, "label", 5),
                           kbuf(KDF_TLS_PRF_SEED, "seedseedseed", 12) };
    BCryptBufferDesc td = { BCRYPTBUFFER_VERSION, 3, tb };
    k = sym_key(BCRYPT_TLS1_2_KDF_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    CHECK(!BCryptKeyDerivation(k, &td, out, 48, &n, 0) && hexeq(out, 48, "6c64c9bbe29cd79b2b3018f84b4d8d95f701fc6470d8286a743d4c8f8b5db49943cba10bbff80a984cf23577f2ad5a51"));
    BCryptDestroyKey(k);
    k = sym_key(BCRYPT_TLS1_1_KDF_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    td.pBuffers = tb + 1; td.cBuffers = 2;
    CHECK(!BCryptKeyDerivation(k, &td, out, 36, &n, 0) && hexeq(out, 36, "8419035df29e5942490af9a0acbd771fca4de1a6cf0baf2c058a9f29bc5d90956e586057"));
    BCryptDestroyKey(k);
    /* CAPI_KDF: up to the hash size the hash of the key */
    k = sym_key(BCRYPT_CAPI_KDF_ALG_HANDLE, "74657374");
    BCryptBuffer ab[1] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA1_ALGORITHM, sizeof BCRYPT_SHA1_ALGORITHM) };
    BCryptBufferDesc ad = { BCRYPTBUFFER_VERSION, 1, ab };
    CHECK(!BCryptKeyDerivation(k, &ad, out, 20, &n, 0) && hexeq(out, 20, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"));
    CHECK(BCryptKeyDerivation(k, &ad, out, 41, &n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(k);
    /* BCryptDeriveKeyPBKDF2 with HMAC-MD4 (bug: only the OpenSSL default digests worked) */
    CHECK(!BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_MD4_ALG_HANDLE, (UCHAR *)"password", 8, (UCHAR *)"salt", 4, 2, out, 16, 0) && hexeq(out, 16, "772c04936c276847314479e43a575a38"));
    CHECK(BCryptDeriveKeyPBKDF2(BCRYPT_MD4_ALG_HANDLE, (UCHAR *)"password", 8, (UCHAR *)"salt", 4, 2, out, 16, 0) == STATUS_INVALID_HANDLE);   /* not HMAC */
    CHECK(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA1_ALG_HANDLE, (UCHAR *)"password", 8, (UCHAR *)"salt", 4, 0, out, 16, 0) == STATUS_INVALID_PARAMETER);
    /* no output and non-zero (reserved) flags are invalid parameters (Windows 10.0.26100) */
    CHECK(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA1_ALG_HANDLE, (UCHAR *)"password", 8, (UCHAR *)"salt", 4, 1, out, 0, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA1_ALG_HANDLE, (UCHAR *)"password", 8, (UCHAR *)"salt", 4, 1, out, 16, 1) == STATUS_INVALID_PARAMETER);
    /* BCryptDeriveKey's SP800_108_CTR_HMAC and HKDF match the KDF keys on the raw secret */
    BCRYPT_KEY_HANDLE a = NULL, b = NULL; BCRYPT_SECRET_HANDLE s = NULL;
    BYTE z[32], zb[32], o2[32];
    CHECK(!BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &a, 256, 0) && !BCryptFinalizeKeyPair(a, 0));
    CHECK(!BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALG_HANDLE, &b, 256, 0) && !BCryptFinalizeKeyPair(b, 0));
    CHECK(!BCryptSecretAgreement(a, b, &s, 0));
    CHECK(!BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, NULL, z, 32, &n, 0));
    for (int i = 0; i < 32; i++) zb[i] = z[31 - i];   /* raw is little-endian; the KDFs take Z big-endian */
    CHECK(!BCryptDeriveKey(s, BCRYPT_KDF_SP800108_CTR_HMAC, &sd, out, 32, &n, 0) && n == 32);
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_SP800108_CTR_HMAC_ALG_HANDLE, &k, NULL, 0, zb, 32, 0) && !BCryptKeyDerivation(k, &sd, o2, 32, &n, 0) && !memcmp(out, o2, 32));
    BCryptDestroyKey(k);
    BCryptBuffer hb2[3] = { kbuf(KDF_HASH_ALGORITHM, BCRYPT_SHA256_ALGORITHM, sizeof BCRYPT_SHA256_ALGORITHM), kbuf(KDF_HKDF_SALT, salt, 13), kbuf(KDF_HKDF_INFO, info, 10) };
    BCryptBufferDesc hd2 = { BCRYPTBUFFER_VERSION, 3, hb2 };
    CHECK(!BCryptDeriveKey(s, BCRYPT_KDF_HKDF, &hd2, out, 32, &n, 0) && n == 32);
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_HKDF_ALG_HANDLE, &k, NULL, 0, zb, 32, 0) &&
          !BCryptSetProperty(k, BCRYPT_HKDF_HASH_ALGORITHM, (UCHAR *)BCRYPT_SHA256_ALGORITHM, sizeof BCRYPT_SHA256_ALGORITHM, 0) &&
          !BCryptSetProperty(k, BCRYPT_HKDF_SALT_AND_FINALIZE, salt, 13, 0) && !BCryptKeyDerivation(k, &hd, o2, 32, &n, 0) && !memcmp(out, o2, 32));
    BCryptDestroyKey(k);
    CHECK(BCryptDeriveKey(s, L"NOPE", NULL, out, 32, &n, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptDeriveKey(s, BCRYPT_KDF_HASH, NULL, out, 32, NULL, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroySecret(s); BCryptDestroyKey(a); BCryptDestroyKey(b);
    /* BCryptDeriveKeyCapi spends the hash: afterwards only BCryptDestroyHash works (Windows) */
    BCRYPT_HASH_HANDLE h = NULL;
    CHECK(!BCryptCreateHash(BCRYPT_SHA1_ALG_HANDLE, &h, NULL, 0, NULL, 0, 0));
    CHECK(!BCryptDeriveKeyCapi(h, NULL, out, 20, 0) && hexeq(out, 20, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    CHECK(BCryptDeriveKeyCapi(h, NULL, out, 20, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptHashData(h, (UCHAR *)"x", 1, 0) == STATUS_INVALID_HANDLE);
    CHECK(!BCryptDestroyHash(h));
    CHECK(!BCryptCreateHash(BCRYPT_SHA1_ALG_HANDLE, &h, NULL, 0, NULL, 0, 0));
    CHECK(BCryptDeriveKeyCapi(h, NULL, out, 41, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptDeriveKeyCapi(h, BCRYPT_SHA1_ALG_HANDLE, out, 20, 0) == STATUS_INVALID_HANDLE);   /* the target is a cipher */
    CHECK(!BCryptDeriveKeyCapi(h, BCRYPT_DES_ECB_ALG_HANDLE, out, 8, 0));
    for (int i = 0; i < 8; i++) CHECK(__builtin_popcount(out[i]) & 1);   /* DES targets get odd parity */
    BCryptDestroyHash(h);
}

/* ---- properties, pseudo-handles, providers */
static void test_properties(void)
{
    static const struct { BCRYPT_ALG_HANDLE h; const WCHAR *name; } ph[] = {
        { BCRYPT_MD2_ALG_HANDLE, L"MD2" }, { BCRYPT_MD4_ALG_HANDLE, L"MD4" }, { BCRYPT_AES_CMAC_ALG_HANDLE, L"AES-CMAC" }, { BCRYPT_AES_GMAC_ALG_HANDLE, L"AES-GMAC" },
        { BCRYPT_HMAC_MD2_ALG_HANDLE, L"MD2" }, { BCRYPT_HMAC_MD4_ALG_HANDLE, L"MD4" }, { BCRYPT_3DES_CBC_ALG_HANDLE, L"3DES" }, { BCRYPT_3DES_112_CFB_ALG_HANDLE, L"3DES_112" },
        { BCRYPT_DES_CFB_ALG_HANDLE, L"DES" }, { BCRYPT_DESX_ECB_ALG_HANDLE, L"DESX" }, { BCRYPT_RC2_CFB_ALG_HANDLE, L"RC2" }, { BCRYPT_RC4_ALG_HANDLE, L"RC4" },
        { BCRYPT_DH_ALG_HANDLE, L"DH" }, { BCRYPT_DSA_ALG_HANDLE, L"DSA" }, { BCRYPT_CAPI_KDF_ALG_HANDLE, L"CAPI_KDF" }, { BCRYPT_PBKDF2_ALG_HANDLE, L"PBKDF2" },
        { BCRYPT_SP800108_CTR_HMAC_ALG_HANDLE, L"SP800_108_CTR_HMAC" }, { BCRYPT_SP80056A_CONCAT_ALG_HANDLE, L"SP800_56A_CONCAT" },
        { BCRYPT_TLS1_1_KDF_ALG_HANDLE, L"TLS1_1_KDF" }, { BCRYPT_TLS1_2_KDF_ALG_HANDLE, L"TLS1_2_KDF" }, { BCRYPT_XTS_AES_ALG_HANDLE, L"XTS-AES" },
        { BCRYPT_HKDF_ALG_HANDLE, L"HKDF" }, { BCRYPT_CHACHA20_POLY1305_ALG_HANDLE, L"CHACHA20_POLY1305" } };
    for (size_t i = 0; i < sizeof ph / sizeof ph[0]; i++) {
        if (!alg_name_is(ph[i].h, ph[i].name)) { printf("  pseudo-handle %p\n", ph[i].h); fails++; }
    }
    BYTE buf[256]; ULONG n; DWORD v; WCHAR mode[40];
    /* the pseudo-handles are shared and fixed: Windows answers STATUS_ACCESS_DENIED */
    CHECK(BCryptSetProperty(BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0) == STATUS_ACCESS_DENIED);
    CHECK(BCryptSetProperty((BCRYPT_ALG_HANDLE)0x5551, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0) == STATUS_INVALID_HANDLE);
    CHECK(!BCryptGetProperty(BCRYPT_3DES_CFB_ALG_HANDLE, BCRYPT_CHAINING_MODE, (UCHAR *)mode, sizeof mode, &n, 0) && !wcscmp(mode, BCRYPT_CHAIN_MODE_CFB) && n == 32);
    CHECK(BCryptGetProperty(BCRYPT_3DES_CFB_ALG_HANDLE, BCRYPT_CHAINING_MODE, (UCHAR *)mode, 31, &n, 0) == STATUS_BUFFER_TOO_SMALL && n == 32);
    /* the size protocol */
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH, buf, 4, NULL, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, NULL, buf, 4, &n, 0) == STATUS_INVALID_PARAMETER);
    CHECK(!BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH, NULL, 0, &n, 0) && n == 4);
    memset(buf, 0xcc, 4);
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH, buf, 3, &n, 0) == STATUS_BUFFER_TOO_SMALL && n == 4 && buf[0] == 0xcc);
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, L"NoSuchProperty", buf, 4, &n, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptGetProperty(NULL, BCRYPT_HASH_LENGTH, buf, 4, &n, 0) == STATUS_INVALID_HANDLE);
    /* hashes: OIDs, keyed, reusable */
    CHECK(!BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_OID_LIST, buf, sizeof buf, &n, 0));
    BCRYPT_OID_LIST *ol = (BCRYPT_OID_LIST *)buf;
    CHECK(ol->dwOIDCount == 1 && ol->pOIDs[0].cbOID == 11 && hexeq(ol->pOIDs[0].pbOID, 11, "0609608648016503040201"));
    CHECK(!BCryptGetProperty(BCRYPT_SHA1_ALG_HANDLE, BCRYPT_HASH_OID_LIST, buf, sizeof buf, &n, 0) && ((BCRYPT_OID_LIST *)buf)->dwOIDCount == 2);
    CHECK(!BCryptGetProperty(BCRYPT_HMAC_SHA256_ALG_HANDLE, BCRYPT_IS_KEYED_HASH, (UCHAR *)&v, 4, &n, 0) && v == 1);
    CHECK(!BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_IS_KEYED_HASH, (UCHAR *)&v, 4, &n, 0) && v == 0);
    CHECK(!BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_IS_REUSABLE_HASH, (UCHAR *)&v, 4, &n, 0) && v == 1);
    CHECK(!BCryptGetProperty(BCRYPT_SHA512_ALG_HANDLE, BCRYPT_OBJECT_LENGTH, (UCHAR *)&v, 4, &n, 0) && v);
    /* ciphers */
    BCRYPT_KEY_LENGTHS_STRUCT kl; BCRYPT_AUTH_TAG_LENGTHS_STRUCT tl;
    CHECK(!BCryptGetProperty(BCRYPT_AES_CCM_ALG_HANDLE, BCRYPT_AUTH_TAG_LENGTH, (UCHAR *)&tl, sizeof tl, &n, 0) && tl.dwMinLength == 4 && tl.dwMaxLength == 16 && tl.dwIncrement == 2);
    CHECK(!BCryptGetProperty(BCRYPT_AES_GCM_ALG_HANDLE, BCRYPT_AUTH_TAG_LENGTH, (UCHAR *)&tl, sizeof tl, &n, 0) && tl.dwMinLength == 12 && tl.dwMaxLength == 16);
    CHECK(BCryptGetProperty(BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_AUTH_TAG_LENGTH, (UCHAR *)&tl, sizeof tl, &n, 0) == STATUS_NOT_SUPPORTED);
    CHECK(!BCryptGetProperty(BCRYPT_RC2_CBC_ALG_HANDLE, BCRYPT_KEY_LENGTHS, (UCHAR *)&kl, sizeof kl, &n, 0) && kl.dwMinLength == 16 && kl.dwMaxLength == 128 && kl.dwIncrement == 8);
    CHECK(!BCryptGetProperty(BCRYPT_3DES_112_CBC_ALG_HANDLE, BCRYPT_KEY_LENGTHS, (UCHAR *)&kl, sizeof kl, &n, 0) && kl.dwMinLength == 128 && kl.dwMaxLength == 128);
    CHECK(!BCryptGetProperty(BCRYPT_AES_ECB_ALG_HANDLE, BCRYPT_BLOCK_SIZE_LIST, (UCHAR *)&v, 4, &n, 0) && v == 16 && n == 4);
    CHECK(!BCryptGetProperty(BCRYPT_DES_CBC_ALG_HANDLE, BCRYPT_KEY_OBJECT_LENGTH, (UCHAR *)&v, 4, &n, 0) && v);
    CHECK(!BCryptGetProperty(BCRYPT_HKDF_ALG_HANDLE, BCRYPT_KEY_LENGTHS, (UCHAR *)&kl, sizeof kl, &n, 0) && kl.dwMaxLength == 16384);
    CHECK(BCryptGetProperty(BCRYPT_HKDF_ALG_HANDLE, BCRYPT_BLOCK_LENGTH, (UCHAR *)&v, 4, &n, 0) == STATUS_NOT_SUPPORTED);
    BCRYPT_KEY_HANDLE key = sym_key(BCRYPT_AES_GCM_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f");
    CHECK(BCryptGetProperty(key, BCRYPT_AUTH_TAG_LENGTH, (UCHAR *)&tl, sizeof tl, &n, 0) == STATUS_NOT_SUPPORTED);   /* only on the provider */
    CHECK(!BCryptSetProperty(key, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_CCM, sizeof BCRYPT_CHAIN_MODE_CCM, 0));
    CHECK(BCryptSetProperty(key, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_NA, sizeof BCRYPT_CHAIN_MODE_NA, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptSetProperty(key, NULL, NULL, 0, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(key);
    /* asymmetric providers */
    CHECK(!BCryptGetProperty(BCRYPT_RSA_ALG_HANDLE, BCRYPT_PADDING_SCHEMES, (UCHAR *)&v, 4, &n, 0) && (v & BCRYPT_SUPPORTED_PAD_OAEP) && (v & BCRYPT_SUPPORTED_PAD_PSS));
    CHECK(BCryptGetProperty(BCRYPT_DSA_ALG_HANDLE, BCRYPT_PADDING_SCHEMES, (UCHAR *)&v, 4, &n, 0) == STATUS_NOT_SUPPORTED);
    CHECK(!BCryptGetProperty(BCRYPT_DH_ALG_HANDLE, BCRYPT_KEY_LENGTHS, (UCHAR *)&kl, sizeof kl, &n, 0) && kl.dwMinLength == 512 && kl.dwMaxLength == 4096 && kl.dwIncrement == 64);
    /* opening providers */
    BCRYPT_ALG_HANDLE alg;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, L"Some Other Provider", 0) == STATUS_NOT_FOUND);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0);   /* Windows 26100 takes it */
    BCRYPT_HASH_HANDLE nohash = NULL;
    CHECK(BCryptCreateHash(alg, &nohash, NULL, 0, NULL, 0, 0) != 0 && !nohash);
    CHECK(BCryptCloseAlgorithmProvider(alg, 0) == 0);
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"", NULL, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptOpenAlgorithmProvider(NULL, BCRYPT_SHA1_ALGORITHM, NULL, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptOpenAlgorithmProvider(&alg, NULL, NULL, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"NOPE", NULL, 0) == STATUS_NOT_FOUND);
    CHECK(!BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, MS_PRIMITIVE_PROVIDER, BCRYPT_HASH_REUSABLE_FLAG));
    BCRYPT_HASH_HANDLE h; BYTE d1[20];
    CHECK(!BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) && !BCryptFinishHash(h, d1, 20, 0) && !BCryptHashData(h, (UCHAR *)"x", 1, 0));   /* reusable from the provider */
    CHECK(BCryptCreateHash(alg, &h, buf, 8, NULL, 0, 0) == STATUS_BUFFER_TOO_SMALL);   /* the caller's object buffer is too small */
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    /* BCryptEnumAlgorithms */
    ULONG count = 0; BCRYPT_ALGORITHM_IDENTIFIER *list = NULL; int rc2 = 0, sha = 0;
    CHECK(!BCryptEnumAlgorithms(BCRYPT_CIPHER_OPERATION, &count, &list, 0) && count >= 8);
    for (ULONG i = 0; i < count; i++) { rc2 |= !wcscmp(list[i].pszName, L"RC2"); sha |= !wcscmp(list[i].pszName, L"SHA256"); CHECK(list[i].dwClass == BCRYPT_CIPHER_INTERFACE); }
    CHECK(rc2 && !sha);
    BCryptFreeBuffer(list);
    CHECK(BCryptEnumAlgorithms(0x80, &count, &list, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptEnumAlgorithms(0, NULL, &list, 0) == STATUS_INVALID_PARAMETER);
    /* BCryptGenRandom flags */
    CHECK(!BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, buf, 16, BCRYPT_RNG_USE_ENTROPY_IN_BUFFER));
}

/* ---- regressions from the review of the CNG rewrite */
/* an empty AEAD message with real input/output pointers makes and checks the tag */
static void empty_aead(BCRYPT_ALG_HANDLE alg, const char *hexkey, ULONG cn, ULONG ct)
{
    BCRYPT_KEY_HANDLE key = sym_key(alg, hexkey);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BYTE nonce[16] = { 1, 2, 3 }, aad[4] = { 1, 2, 3, 4 }, ref[16], tag[16], dummy[16], out[16]; ULONG n = 77;
    auth_init(&ai, nonce, cn, aad, 4, ref, ct);
    CHECK(!BCryptEncrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0) && n == 0);   /* GMAC-style: no input */
    /* bug: any non-NULL input with cbInput 0 returned STATUS_SUCCESS without a tag */
    auth_init(&ai, nonce, cn, aad, 4, tag, ct);
    memset(tag, 0xee, 16);
    CHECK(!BCryptEncrypt(key, dummy, 0, &ai, NULL, 0, out, sizeof out, &n, 0) && n == 0 && !memcmp(tag, ref, ct));
    memset(tag, 0xee, 16);   /* input but no output: a size query, the tag stays */
    CHECK(!BCryptEncrypt(key, dummy, 0, &ai, NULL, 0, NULL, 0, &n, 0) && n == 0 && tag[0] == 0xee && tag[ct - 1] == 0xee);
    memcpy(tag, ref, ct);
    CHECK(!BCryptDecrypt(key, dummy, 0, &ai, NULL, 0, out, sizeof out, &n, 0) && n == 0);
    tag[0] ^= 1;   /* bug: a forged tag was accepted */
    CHECK(BCryptDecrypt(key, dummy, 0, &ai, NULL, 0, out, sizeof out, &n, 0) == STATUS_AUTH_TAG_MISMATCH);
    CHECK(BCryptDecrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0) == STATUS_AUTH_TAG_MISMATCH);
    BCryptDestroyKey(key);
}
static void test_review_aead(void)
{
    empty_aead(BCRYPT_AES_GCM_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f", 12, 16);
    empty_aead(BCRYPT_AES_CCM_ALG_HANDLE, "000102030405060708090a0b0c0d0e0f", 13, 8);
    empty_aead(BCRYPT_CHACHA20_POLY1305_ALG_HANDLE, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", 12, 16);

    /* two chained GCM messages on one key at once, plus a one-call message in between
     * (bug: the chain state lived in the key; the second message silently took over the first) */
    BCRYPT_KEY_HANDLE key = sym_key(BCRYPT_AES_GCM_ALG_HANDLE, "0102030405060708090a0b0c0d0e0f10"), dup = NULL;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO a1, a2, r, x;
    BYTE n1[12] = { 1 }, n2[12] = { 2 }, t1[16], t2[16], m1[16] = { 0 }, m2[16] = { 0 }, pt[32], c1[32], c2[32], ref1[32], ref2[32], rt1[16], rt2[16], xt[16], xc[32];
    ULONG n;
    memset(pt, 0x55, 32);
    auth_init(&r, n1, 12, NULL, 0, rt1, 16); CHECK(!BCryptEncrypt(key, pt, 32, &r, NULL, 0, ref1, 32, &n, 0));
    auth_init(&r, n2, 12, NULL, 0, rt2, 16); CHECK(!BCryptEncrypt(key, pt, 32, &r, NULL, 0, ref2, 32, &n, 0));
    BYTE civ[16] = { 0 };
    auth_init(&a1, n1, 12, NULL, 0, t1, 16); a1.pbMacContext = m1; a1.cbMacContext = 16; a1.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    auth_init(&a2, n2, 12, NULL, 0, t2, 16); a2.pbMacContext = m2; a2.cbMacContext = 16; a2.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt, 16, &a1, civ, 16, c1, 16, &n, 0));
    CHECK(!BCryptEncrypt(key, pt, 16, &a2, civ, 16, c2, 16, &n, 0));
    auth_init(&x, n2, 12, NULL, 0, xt, 16); CHECK(!BCryptEncrypt(key, pt, 32, &x, NULL, 0, xc, 32, &n, 0) && !memcmp(xc, ref2, 32));
    a1.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt + 16, 16, &a1, civ, 16, c1 + 16, 16, &n, 0) && !memcmp(c1, ref1, 32) && !memcmp(t1, rt1, 16));
    /* a duplicate key continues the messages in progress */
    CHECK(!BCryptDuplicateKey(key, &dup, NULL, 0, 0) && dup);
    a2.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(dup, pt + 16, 16, &a2, civ, 16, c2 + 16, 16, &n, 0) && !memcmp(c2, ref2, 32) && !memcmp(t2, rt2, 16));
    /* the original's copy of message 2 is still there and finishes the same way */
    memset(t2, 0, 16); a2.dwFlags |= AUTH_IN_PROGRESS;
    CHECK(!BCryptEncrypt(key, pt + 16, 16, &a2, civ, 16, c2 + 16, 16, &n, 0) && !memcmp(t2, rt2, 16));
    /* a finished message cannot be continued; an unknown MAC context and the wrong direction fail */
    a1.dwFlags |= AUTH_IN_PROGRESS;
    CHECK(BCryptEncrypt(key, pt, 16, &a1, civ, 16, c1, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&a1, n1, 12, NULL, 0, t1, 16); a1.pbMacContext = m1; a1.cbMacContext = 16; a1.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt, 16, &a1, civ, 16, c1, 16, &n, 0) && (a1.dwFlags & AUTH_IN_PROGRESS));
    CHECK(BCryptDecrypt(key, c1, 16, &a1, civ, 16, xc, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    BYTE junk[16]; memset(junk, 0x5a, 16); a1.pbMacContext = junk;
    CHECK(BCryptEncrypt(key, pt, 16, &a1, civ, 16, c1, 16, &n, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(dup);
    /* at most 64 abandoned chains per key, the least recently used goes first: a long-running message
     * that keeps being continued survives 64 abandoned ones */
    {
        static BYTE ctxs[65][16]; BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ab[65]; BYTE tb[65][16], cb[16];
        BYTE lc[32], lt[16]; BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO la;
        BYTE lm[16] = { 0 };
        auth_init(&la, n1, 12, NULL, 0, lt, 16); la.pbMacContext = lm; la.cbMacContext = 16; la.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(!BCryptEncrypt(key, pt, 8, &la, civ, 16, lc, 8, &n, 0));
        for (int i = 0; i < 65; i++) {
            memset(ctxs[i], 0, 16);
            auth_init(&ab[i], n2, 12, NULL, 0, tb[i], 16); ab[i].pbMacContext = ctxs[i]; ab[i].cbMacContext = 16; ab[i].dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            CHECK(!BCryptEncrypt(key, pt, 16, &ab[i], civ, 16, cb, 16, &n, 0));
            if (i == 31) CHECK(!BCryptEncrypt(key, pt + 8, 8, &la, civ, 16, lc + 8, 8, &n, 0));   /* the long message goes on */
        }
        /* 66 chains were started: the two least recently used abandoned ones (0 and 1) are gone */
        ab[0].dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(BCryptEncrypt(key, pt, 16, &ab[0], civ, 16, cb, 16, &n, 0) == STATUS_INVALID_PARAMETER);
        ab[2].dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(!BCryptEncrypt(key, pt + 16, 16, &ab[2], civ, 16, cb, 16, &n, 0) && !memcmp(cb, ref2 + 16, 16) && !memcmp(tb[2], rt2, 16));
        /* bug: eviction went by creation order and dropped the long-running message */
        la.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(!BCryptEncrypt(key, pt + 16, 16, &la, civ, 16, lc + 16, 16, &n, 0) && !memcmp(lc, ref1, 32) && !memcmp(lt, rt1, 16));
    }
    /* the cached GCM context: another nonce length and a failed decryption do not leak into the next call */
    auth_init(&r, n1, 12, NULL, 0, rt1, 16); memcpy(rt1, t1, 16); rt1[0] ^= 1;
    CHECK(BCryptDecrypt(key, ref1, 32, &r, NULL, 0, xc, 32, &n, 0) == STATUS_AUTH_TAG_MISMATCH);
    BYTE n16[16] = { 9, 8, 7 };
    auth_init(&r, n16, 16, NULL, 0, rt1, 16); CHECK(!BCryptEncrypt(key, pt, 32, &r, NULL, 0, c1, 32, &n, 0));
    BCRYPT_KEY_HANDLE fresh = sym_key(BCRYPT_AES_GCM_ALG_HANDLE, "0102030405060708090a0b0c0d0e0f10");
    auth_init(&r, n16, 16, NULL, 0, xt, 16); CHECK(!BCryptEncrypt(fresh, pt, 32, &r, NULL, 0, xc, 32, &n, 0) && !memcmp(xc, c1, 32) && !memcmp(xt, rt1, 16));
    auth_init(&r, n1, 12, NULL, 0, xt, 16); CHECK(!BCryptEncrypt(key, pt, 32, &r, NULL, 0, xc, 32, &n, 0) && !memcmp(xc, ref1, 32));
    BCryptDestroyKey(fresh);
    BCryptDestroyKey(key);

    /* CCM chained calls that end inside a block (bug: each call burned a whole counter block) */
    BYTE nonce[16], aad[16], tag[16], cpt[64], ct[64], mac[16]; ULONG cn, ca, cp;
    key = sym_key(BCRYPT_AES_CCM_ALG_HANDLE, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf");
    cn = unhex("00000003020100a0a1a2a3a4a5", nonce); ca = unhex("0001020304050607", aad);
    cp = unhex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e", cpt);
    auth_init(&r, nonce, cn, aad, ca, tag, 8); r.pbMacContext = mac; r.cbMacContext = 16; r.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, cpt, 5, &r, civ, 16, ct, 5, &n, 0));
    CHECK(!BCryptEncrypt(key, cpt + 5, 13, &r, civ, 16, ct + 5, 13, &n, 0));
    r.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, cpt + 18, cp - 18, &r, civ, 16, ct + 18, cp - 18, &n, 0));
    CHECK(hexeq(ct, cp, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384") && hexeq(tag, 8, "17e8d12cfdf926e0"));
    /* the length field of a 13-byte nonce holds 65535 bytes at most (bug: longer messages wrapped) */
    BYTE *big = calloc(1, 65536), *bigo = malloc(65536);
    auth_init(&r, nonce, 13, NULL, 0, tag, 8);
    CHECK(!BCryptEncrypt(key, big, 65535, &r, NULL, 0, bigo, 65536, &n, 0));
    CHECK(BCryptEncrypt(key, big, 65536, &r, NULL, 0, bigo, 65536, &n, 0) == STATUS_INVALID_PARAMETER);
    auth_init(&r, nonce, 12, NULL, 0, tag, 8);   /* 3 bytes of length: fine */
    CHECK(!BCryptEncrypt(key, big, 65536, &r, NULL, 0, bigo, 65536, &n, 0));
    auth_init(&r, nonce, 13, NULL, 0, tag, 8); r.pbMacContext = mac; r.cbMacContext = 16; r.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, big, 65520, &r, civ, 16, bigo, 65520, &n, 0));
    CHECK(BCryptEncrypt(key, big, 32, &r, civ, 16, bigo, 32, &n, 0) == STATUS_INVALID_PARAMETER && !(r.dwFlags & AUTH_IN_PROGRESS));
    free(big); free(bigo);
    BCryptDestroyKey(key);
}
static void test_review_padding(void)
{
    BCRYPT_KEY_HANDLE key = sym_key(BCRYPT_AES_CBC_ALG_HANDLE, "09090900000000000000000000000000");
    BYTE iv0[16] = { 7, 7, 7, 7 }, iv[16], pt[40], ct[48], out[48], bad[48]; ULONG n = 0, m = 0;
    for (int i = 0; i < 40; i++) pt[i] = (BYTE)i;
    memcpy(iv, iv0, 16);
    CHECK(!BCryptEncrypt(key, pt, 40, NULL, iv, 16, ct, 48, &n, BCRYPT_BLOCK_PADDING) && n == 48);
    /* bug: a too-small buffer (>= ciphertext - one block) decrypted everything and advanced the IV, so
     * the retry with the same IV buffer gave a wrong first block */
    memcpy(iv, iv0, 16);
    CHECK(BCryptDecrypt(key, ct, 48, NULL, iv, 16, out, 36, &m, BCRYPT_BLOCK_PADDING) == STATUS_BUFFER_TOO_SMALL && m == 40 && !memcmp(iv, iv0, 16));
    CHECK(!BCryptDecrypt(key, ct, 48, NULL, iv, 16, out, 48, &m, BCRYPT_BLOCK_PADDING) && m == 40 && !memcmp(out, pt, 40) && !memcmp(iv, ct + 32, 16));
    /* the same without an IV argument: the key's vector stays */
    CHECK(!BCryptSetProperty(key, BCRYPT_INITIALIZATION_VECTOR, iv0, 16, 0));
    CHECK(BCryptDecrypt(key, ct, 48, NULL, NULL, 0, out, 36, &m, BCRYPT_BLOCK_PADDING) == STATUS_BUFFER_TOO_SMALL);
    CHECK(!BCryptDecrypt(key, ct, 48, NULL, NULL, 0, out, 48, &m, BCRYPT_BLOCK_PADDING) && m == 40 && !memcmp(out, pt, 40));
    /* bad padding: STATUS_DATA_ERROR, the IV unchanged */
    memcpy(bad, ct, 48); bad[47] ^= 0x80;
    memcpy(iv, iv0, 16);
    CHECK(BCryptDecrypt(key, bad, 48, NULL, iv, 16, out, 48, &m, BCRYPT_BLOCK_PADDING) == (NTSTATUS)0xC000003E && !memcmp(iv, iv0, 16));
    /* in place, one block */
    memcpy(iv, iv0, 16); memcpy(out, ct, 48);
    CHECK(!BCryptEncrypt(key, pt, 5, NULL, iv, 16, out, 16, &n, BCRYPT_BLOCK_PADDING) && n == 16);
    memcpy(iv, iv0, 16);
    CHECK(!BCryptDecrypt(key, out, 16, NULL, iv, 16, out, 16, &m, BCRYPT_BLOCK_PADDING) && m == 5 && !memcmp(out, pt, 5));
    /* the padded size does not fit a ULONG (bug: it wrapped to 0 and ~4 GiB were written) */
    BYTE small[16] = { 0 };
    memcpy(iv, iv0, 16);
    CHECK(BCryptEncrypt(key, small, 0xFFFFFFF8, NULL, iv, 16, NULL, 0, &n, BCRYPT_BLOCK_PADDING) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptEncrypt(key, small, 0xFFFFFFF8, NULL, iv, 16, out, 16, &n, BCRYPT_BLOCK_PADDING) == STATUS_INVALID_PARAMETER && !memcmp(iv, iv0, 16));
    BCryptDestroyKey(key);
}
static void test_review_asym(void)
{
    /* truncated CAPI DSS blobs (bug: a NULL P/G was dereferenced and the process died) */
    BCRYPT_ALG_HANDLE dsa; BCRYPT_KEY_HANDLE k = NULL;
    BYTE blob[16 + 128]; DWORD algid = 0x2200, magic = 0x31535344, bits = 1024;
    CHECK(!BCryptOpenAlgorithmProvider(&dsa, BCRYPT_DSA_ALGORITHM, NULL, 0));
    memset(blob, 0x11, sizeof blob);
    blob[0] = 6; blob[1] = 2; blob[2] = blob[3] = 0;
    memcpy(blob + 4, &algid, 4); memcpy(blob + 8, &magic, 4); memcpy(blob + 12, &bits, 4);
    CHECK(BCryptImportKeyPair(dsa, NULL, L"CAPIDSAPUBLICBLOB", &k, blob, 60, 0) == STATUS_INVALID_PARAMETER && !k);
    CHECK(BCryptImportKeyPair(dsa, NULL, L"V2CAPIDSAPUBLICBLOB", &k, blob, 60, 0) == STATUS_INVALID_PARAMETER && !k);
    blob[0] = 7; magic = 0x32535344; bits = 576; memcpy(blob + 8, &magic, 4); memcpy(blob + 12, &bits, 4);
    CHECK(BCryptImportKeyPair(dsa, NULL, L"CAPIDSAPRIVATEBLOB", &k, blob, 16 + 64, 0) == STATUS_INVALID_PARAMETER && !k);
    /* BCRYPT_KEY_LENGTH on an unfinished DSA/DH key takes the sizes BCryptGenerateKeyPair takes (bug: any value) */
    DWORD v;
    CHECK(!BCryptGenerateKeyPair(dsa, &k, 512, 0));
    v = 7; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 1536; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 0x80000000; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 1024; CHECK(!BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0));
    CHECK(!BCryptGetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, &bits, 0) && v == 1024);
    BCryptDestroyKey(k);
    BCryptCloseAlgorithmProvider(dsa, 0);
    CHECK(!BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &k, 512, 0));
    v = 0; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 4160; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 520; CHECK(BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0) == STATUS_INVALID_PARAMETER);
    v = 768; CHECK(!BCryptSetProperty(k, BCRYPT_KEY_LENGTH, (UCHAR *)&v, 4, 0));
    BCryptDestroyKey(k);
    /* KDF_HASH_ALGORITHM is read within cbBuffer (bug: up to a NUL past it) */
    ULONGLONG iter = 1; BYTE out[20]; ULONG n;
    CHECK(!BCryptGenerateSymmetricKey(BCRYPT_PBKDF2_ALG_HANDLE, &k, NULL, 0, (UCHAR *)"password", 8, 0));
    BCryptBuffer pb[3] = { kbuf(KDF_HASH_ALGORITHM, L"SHA1XYZ", 8), kbuf(KDF_SALT, "salt", 4), kbuf(KDF_ITERATION_COUNT, &iter, 8) };
    BCryptBufferDesc pd = { BCRYPTBUFFER_VERSION, 3, pb };
    CHECK(!BCryptKeyDerivation(k, &pd, out, 20, &n, 0) && n == 20 && hexeq(out, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    /* cbBuffer 0: the NUL-terminated name, as main and Wine took it (sloppy callers) */
    pb[0] = kbuf(KDF_HASH_ALGORITHM, L"SHA1", 0);
    CHECK(!BCryptKeyDerivation(k, &pd, out, 20, &n, 0) && n == 20 && hexeq(out, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    pb[0] = kbuf(KDF_HASH_ALGORITHM, L"SHA1", 1);   /* too short for one character */
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, &n, 0) == STATUS_INVALID_PARAMETER);
    pb[0] = kbuf(KDF_HASH_ALGORITHM, L"SHA1", 4);   /* "SH" */
    CHECK(BCryptKeyDerivation(k, &pd, out, 20, &n, 0) == STATUS_NOT_SUPPORTED);
    BCryptDestroyKey(k);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);   /* a crash keeps the lines before it */
    test_lifetime();
    test_des_family();
    test_rc2_rc4();
    test_aes_modes();
    test_aead();
    test_key_blobs();
    test_md2_md4();
    test_dh();
    test_dsa();
    test_ecc();
    test_ecc_full();
    test_rsa();
    test_kdf();
    test_properties();
    test_review_aead();
    test_review_padding();
    test_review_asym();
    printf(fails ? "BCRYPT FAILED (%d)\n" : "BCRYPT OK\n", fails);
    return fails != 0;
}
