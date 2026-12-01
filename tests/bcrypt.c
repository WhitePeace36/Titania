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
    CHECK(BCryptEncrypt(key, buf, 8, NULL, iv, 16, buf, 8, &n, 0) == STATUS_INVALID_PARAMETER);   /* the IV is one block */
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
    /* CCM split over chained calls gives the one-call result */
    auth_init(&ai, nonce, cn, aad, ca, tag, 8);
    ai.pbMacContext = mac; ai.cbMacContext = sizeof mac; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    memset(tag, 0, 16);
    CHECK(!BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt + 16, cp - 16, &ai, NULL, 0, ct + 16, cp - 16, &n, 0) && !(ai.dwFlags & AUTH_IN_PROGRESS));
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
    CHECK(!BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ct, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    CHECK(!BCryptEncrypt(key, pt + 16, 16, &ai, NULL, 0, ct + 16, 16, &n, 0) && (ai.dwFlags & AUTH_IN_PROGRESS));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptEncrypt(key, pt + 32, 8, &ai, NULL, 0, ct + 32, 8, &n, 0) && !(ai.dwFlags & AUTH_IN_PROGRESS));
    CHECK(!memcmp(ct, one, 40) && !memcmp(tag, onetag, 16));
    /* chained decryption verifies at the last call */
    auth_init(&ai, nonce, 12, aad, 12, onetag, 16);
    ai.pbMacContext = mac; ai.cbMacContext = sizeof mac; ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptDecrypt(key, one, 32, &ai, NULL, 0, out, 32, &n, 0));
    ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
    CHECK(!BCryptDecrypt(key, one + 32, 8, &ai, NULL, 0, out + 32, 8, &n, 0) && !memcmp(out, pt, 40));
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
    CHECK(BCryptImportKey(BCRYPT_SHA256_ALG_HANDLE, NULL, BCRYPT_KEY_DATA_BLOB, &key, NULL, 0, (UCHAR *)&kb, sizeof kb, 0) == STATUS_INVALID_HANDLE);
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
    CHECK(BCryptFinishHash(h2, h, 15, 0) == STATUS_INVALID_PARAMETER);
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

int main(void)
{
    test_lifetime();
    test_des_family();
    test_rc2_rc4();
    test_aes_modes();
    test_aead();
    test_key_blobs();
    test_md2_md4();
    printf(fails ? "BCRYPT FAILED (%d)\n" : "BCRYPT OK\n", fails);
    return fails != 0;
}
