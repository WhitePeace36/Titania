/* advapi32 security + crypto: token information, SIDs, privileges, CryptoAPI and CNG against
 * published test vectors, crypt32 stores/chains on the host CA bundle, base64, DPAPI. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <ntsecapi.h>
#include <wchar.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <shlobj.h>
#include <iads.h>
#include <evntrace.h>
#include <evntcons.h>
#include <winternl.h>
#include <imagehlp.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int hexeq(const BYTE *b, DWORD n, const char *hex) { char buf[256] = { 0 }; for (DWORD i = 0; i < n && i < 120; i++) sprintf(buf + 2 * i, "%02x", b[i]); if (strcmp(buf, hex)) { printf("  got %s\n  want %s\n", buf, hex); return 0; } return 1; }

/* ---- CNG asymmetric keys. Vectors: two P-256 keys and an RSA-1024 key made with the openssl CLI;
 * Z from `openssl pkeyutl -derive`, the KDF results from Python's hashlib/hmac, signatures from
 * `openssl dgst -sha256 -sign`. Bug: 4Classic's TClient imports BCryptGenerateKeyPair,
 * FinalizeKeyPair, ExportKey, ImportKeyPair, SecretAgreement, DeriveKey, DestroySecret and
 * VerifySignature (strings: ECDH_P256, ECDSA_P256, ECCPUBLICBLOB, HASH, SHA256); none existed. */
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)
#endif
static int unhex(const char *h, BYTE *out) { int n = 0; for (; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); out[n++] = (BYTE)v; } return n; }
static const char vA_d[] = "56a03a1f2b7d2c48754830793a33f9de0f0b4fb683721e09beb3f36cf0a29415",
    vA_x[] = "25fa6f37cbc0f7fbecdc4025733b068a6f1634c8de8d32bf1875738e5f2cf07a", vA_y[] = "4349aa44546beb0d74c91c3f459be53650bb00ef8e991e32cb4a070006485846",
    vB_x[] = "b954b1c12e69a5efd80475ee55adfa6faaf701c8fe2f23e986f5e12c9a95cd95", vB_y[] = "f3762d70c25ea195588054ad4e445c44fb54da9a3c290a39e9612dc8defe6eb7",
    vB_d[] = "5d20f90b25c14f79232c8ea275ebf426f96d977e37d62c52708fd4d8e83842dc",
    vZ[] = "74b8aca0199385e08c91d840bdc89b0243a0f7f758388b7cccceaff6a37ae96b";
/* BCRYPT_ECCKEY_BLOB + X + Y (+ d) */
static ULONG ecc_blob(BYTE *b, ULONG magic, const char *x, const char *y, const char *d)
{
    BCRYPT_ECCKEY_BLOB *h = (BCRYPT_ECCKEY_BLOB *)b;
    h->dwMagic = magic; h->cbKey = 32;
    unhex(x, b + 8); unhex(y, b + 40);
    if (d) unhex(d, b + 72);
    return d ? 104 : 72;
}
static void test_bcrypt_asym(void)
{
    BCRYPT_ALG_HANDLE ecdh, ecdsa, rsa;
    BCRYPT_KEY_HANDLE ka, kb, kg, kg2, kpub;
    BCRYPT_SECRET_HANDLE sec, sec2;
    BYTE blob[1024], blob2[1024], out[256], want[256];
    ULONG res, n;

    CHECK(BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptOpenAlgorithmProvider(&ecdsa, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptOpenAlgorithmProvider(&rsa, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptOpenAlgorithmProvider(&kg, L"ECDH_P192", NULL, 0) == (NTSTATUS)0xC0000225);   /* STATUS_NOT_FOUND */

    /* BCryptImportKeyPair / BCryptExportKey: the exact blob comes back */
    n = ecc_blob(blob, BCRYPT_ECDH_PRIVATE_P256_MAGIC, vA_x, vA_y, vA_d);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPRIVATE_BLOB, &ka, blob, n, 0) == 0);
    res = 0;
    CHECK(BCryptExportKey(ka, NULL, BCRYPT_ECCPRIVATE_BLOB, NULL, 0, &res, 0) == 0 && res == 104);
    CHECK(BCryptExportKey(ka, NULL, BCRYPT_ECCPRIVATE_BLOB, blob2, 50, &res, 0) == (NTSTATUS)0xC0000023 && res == 104);   /* STATUS_BUFFER_TOO_SMALL */
    CHECK(BCryptExportKey(ka, NULL, BCRYPT_ECCPRIVATE_BLOB, blob2, sizeof blob2, &res, 0) == 0 && res == 104 && !memcmp(blob, blob2, 104));
    CHECK(BCryptExportKey(ka, NULL, BCRYPT_ECCPUBLIC_BLOB, blob2, sizeof blob2, &res, 0) == 0 && res == 72 &&
          ((BCRYPT_ECCKEY_BLOB *)blob2)->dwMagic == BCRYPT_ECDH_PUBLIC_P256_MAGIC && ((BCRYPT_ECCKEY_BLOB *)blob2)->cbKey == 32 && !memcmp(blob + 8, blob2 + 8, 64));
    n = ecc_blob(blob, BCRYPT_ECDH_PUBLIC_P256_MAGIC, vB_x, vB_y, NULL);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kb, blob, n, 0) == 0);
    CHECK(BCryptExportKey(kb, NULL, BCRYPT_ECCPRIVATE_BLOB, blob2, sizeof blob2, &res, 0) == STATUS_INVALID_PARAMETER);   /* no private part */
    /* failing imports: an ECDSA magic for ECDH, a short blob, a point off the curve, a key blob for another curve */
    n = ecc_blob(blob, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, vB_x, vB_y, NULL);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, n, 0) == STATUS_INVALID_PARAMETER);
    n = ecc_blob(blob, BCRYPT_ECDH_PUBLIC_P256_MAGIC, vB_x, vB_y, NULL);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, n - 1, 0) == STATUS_INVALID_PARAMETER);
    blob[71] ^= 1;
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, n, 0) == STATUS_INVALID_PARAMETER);
    ((BCRYPT_ECCKEY_BLOB *)blob)->cbKey = 48;
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, sizeof blob, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptImportKeyPair(NULL, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, n, 0) == STATUS_INVALID_HANDLE);
    /* a private blob whose public point does not belong to d */
    n = ecc_blob(blob, BCRYPT_ECDH_PRIVATE_P256_MAGIC, vB_x, vB_y, vA_d);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPRIVATE_BLOB, &kpub, blob, n, 0) == STATUS_INVALID_PARAMETER);

    /* BCryptGetProperty on keys */
    DWORD dw = 0; WCHAR name[32];
    CHECK(BCryptGetProperty(ka, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 4, &res, 0) == 0 && dw == 256 && res == 4);
    CHECK(BCryptGetProperty(ka, BCRYPT_ALGORITHM_NAME, (PUCHAR)name, sizeof name, &res, 0) == 0 && !wcscmp(name, L"ECDH_P256"));
    CHECK(BCryptGetProperty(ka, L"ECCCurveName", (PUCHAR)name, sizeof name, &res, 0) == 0 && !wcscmp(name, L"nistP256"));
    CHECK(BCryptGetProperty(ka, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 2, &res, 0) == (NTSTATUS)0xC0000023);

    /* BCryptSecretAgreement + BCryptDeriveKey */
    CHECK(BCryptSecretAgreement(ka, kb, &sec, 0) == 0);
    CHECK(BCryptSecretAgreement(kb, ka, &sec2, 0) == STATUS_INVALID_PARAMETER);   /* kb has no private key */
    CHECK(BCryptSecretAgreement(NULL, kb, &sec2, 0) == STATUS_INVALID_HANDLE);
    unhex(vZ, want);
    res = 0;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &res, 0) == 0 && res == 32);
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, out, sizeof out, &res, 0) == 0 && res == 32);
    { int rev = 1; for (int i = 0; i < 32; i++) if (out[i] != want[31 - i]) rev = 0; CHECK(rev); }   /* little-endian Z, as Windows */
    BCryptBuffer bb[4]; BCryptBufferDesc bd = { BCRYPTBUFFER_VERSION, 1, bb };
    bb[0].BufferType = KDF_HASH_ALGORITHM; bb[0].pvBuffer = (PVOID)BCRYPT_SHA256_ALGORITHM; bb[0].cbBuffer = sizeof BCRYPT_SHA256_ALGORITHM;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &bd, NULL, 0, &res, 0) == 0 && res == 32);
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &bd, out, 32, &res, 0) == 0 && res == 32 && hexeq(out, 32, "eaf6ef8a3b9d01d86d3383bc4769ef46bfcc2e9d5f917a8fc9f33f4c8f66c6fd"));
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HASH, NULL, out, sizeof out, &res, 0) == 0 && res == 20 && hexeq(out, 20, "cbedb41efe647a9f4200696f373d3e2c444ab8a3"));   /* SHA1 by default */
    bb[1].BufferType = KDF_SECRET_PREPEND; bb[1].pvBuffer = "pre"; bb[1].cbBuffer = 3;
    bb[2].BufferType = KDF_SECRET_APPEND; bb[2].pvBuffer = "app"; bb[2].cbBuffer = 3;
    bd.cBuffers = 3;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &bd, out, 32, &res, 0) == 0 && hexeq(out, 32, "91c6ba87011a32305f1456d9b5fec674fc7214e73492dd02c622a657351fd397"));
    bb[1].BufferType = KDF_HMAC_KEY; bb[1].pvBuffer = "hmackey"; bb[1].cbBuffer = 7; bd.cBuffers = 2;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HMAC, &bd, out, 32, &res, 0) == 0 && res == 32 && hexeq(out, 32, "e531a6131d92a4ed424020cd273cb3a59e76550a19b69d12215f833d5b9eec8e"));
    bd.cBuffers = 1;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HMAC, &bd, out, 32, &res, KDF_USE_SECRET_AS_HMAC_KEY_FLAG) == 0 && hexeq(out, 32, "a750fae51c941e73abdde63a88ab447279fdcd9396c70543043b957cd109a5e4"));
    bb[1].BufferType = KDF_ALGORITHMID; bb[1].pvBuffer = "alg"; bb[1].cbBuffer = 3;
    bb[2].BufferType = KDF_PARTYUINFO; bb[2].pvBuffer = "U"; bb[2].cbBuffer = 1;
    bb[3].BufferType = KDF_PARTYVINFO; bb[3].pvBuffer = "V"; bb[3].cbBuffer = 1;
    bd.cBuffers = 4;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_SP80056A_CONCAT, &bd, out, 40, &res, 0) == 0 && res == 40 &&
          hexeq(out, 40, "b6d368eb90f84ba4ab2b2a56f0bf729d1d036492174b9e3f4719ecb76186a3c197504c06cfbde905"));
    BYTE seed[64]; for (int i = 0; i < 64; i++) seed[i] = (BYTE)i;
    ULONG proto = 0x0303;   /* TLS1_2_PROTOCOL_VERSION */
    bb[1].BufferType = KDF_TLS_PRF_LABEL; bb[1].pvBuffer = "master secret"; bb[1].cbBuffer = 13;
    bb[2].BufferType = KDF_TLS_PRF_SEED; bb[2].pvBuffer = seed; bb[2].cbBuffer = 64;
    bb[3].BufferType = KDF_TLS_PRF_PROTOCOL; bb[3].pvBuffer = &proto; bb[3].cbBuffer = 4;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_TLS_PRF, &bd, out, 48, &res, 0) == 0 && res == 48 &&
          hexeq(out, 48, "2f3a72539f9e082df68671aa4fadd03db3d8d26cc17c4d27e8e9588605ad5f1a6b83b834216d053bfb6426c9a1b744a3"));
    bb[2].cbBuffer = 32;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_TLS_PRF, &bd, out, 48, &res, 0) == STATUS_INVALID_PARAMETER);   /* the seed must be 64 bytes */
    CHECK(BCryptDeriveKey(sec, L"NOSUCHKDF", NULL, out, 32, &res, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptDeriveKey(NULL, BCRYPT_KDF_HASH, NULL, out, 32, &res, 0) == STATUS_INVALID_HANDLE);
    bb[0].pvBuffer = (PVOID)L"NOHASH"; bb[0].cbBuffer = 14; bd.cBuffers = 1;
    CHECK(BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &bd, out, 32, &res, 0) == STATUS_NOT_SUPPORTED);
    CHECK(BCryptDestroySecret(sec) == 0);
    CHECK(BCryptDestroySecret(NULL) == STATUS_INVALID_HANDLE);

    /* BCryptGenerateKeyPair + BCryptFinalizeKeyPair: two fresh keys agree on the same secret */
    CHECK(BCryptGenerateKeyPair(ecdh, &kg, 384, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGenerateKeyPair(ecdh, &kg, 256, 0) == 0);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &res, 0) == STATUS_INVALID_HANDLE);   /* not finalized yet */
    CHECK(BCryptFinalizeKeyPair(kg, 0) == 0);
    CHECK(BCryptFinalizeKeyPair(kg, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &res, 0) == 0 && res == 72 && ((BCRYPT_ECCKEY_BLOB *)blob)->dwMagic == BCRYPT_ECDH_PUBLIC_P256_MAGIC);
    CHECK(BCryptImportKeyPair(ecdh, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, res, 0) == 0);
    CHECK(BCryptSecretAgreement(ka, kpub, &sec, 0) == 0 && BCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, out, 32, &res, 0) == 0);
    BCryptDestroySecret(sec);
    CHECK(BCryptSecretAgreement(kg, ka, &sec, 0) == 0 && BCryptDeriveKey(sec, BCRYPT_KDF_RAW_SECRET, NULL, want, 32, &res, 0) == 0 && !memcmp(out, want, 32));
    BCryptDestroySecret(sec); BCryptDestroyKey(kpub); BCryptDestroyKey(kg);
    /* the generic ECDH provider takes its curve from BCRYPT_ECC_CURVE_NAME */
    CHECK(BCryptOpenAlgorithmProvider(&kg2, L"ECDH", NULL, 0) == 0);
    CHECK(BCryptSetProperty(kg2, L"ECCCurveName", (PUCHAR)L"nistX", 12, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptSetProperty(kg2, L"ECCCurveName", (PUCHAR)L"nistP384", 18, 0) == 0);
    CHECK(BCryptGenerateKeyPair(kg2, &kg, 0, 0) == 0 && BCryptFinalizeKeyPair(kg, 0) == 0);
    CHECK(BCryptGetProperty(kg, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 4, &res, 0) == 0 && dw == 384);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_ECCPUBLIC_BLOB, NULL, 0, &res, 0) == 0 && res == 8 + 2 * 48);
    BCryptDestroyKey(kg); BCryptCloseAlgorithmProvider(kg2, 0);

    /* ECDSA: an openssl signature of SHA256("abc") verifies (raw r || s); one changed bit does not */
    BYTE hash[32]; unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash);
    BYTE sig[64]; unhex("7ca9ebde8e719016e1ec08b7f0ad976c922b393be42472c566f1079f2d29e1f5a7fe84138be66931028b4bd78a9009bdfa25c1436ae4c42d0023056f98687591", sig);
    n = ecc_blob(blob, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, vA_x, vA_y, NULL);
    CHECK(BCryptImportKeyPair(ecdsa, NULL, BCRYPT_ECCPUBLIC_BLOB, &kpub, blob, n, 0) == 0);
    CHECK(BCryptVerifySignature(kpub, NULL, hash, 32, sig, 64, 0) == 0);
    sig[10] ^= 4;
    CHECK(BCryptVerifySignature(kpub, NULL, hash, 32, sig, 64, 0) == (NTSTATUS)0xC000A000);   /* STATUS_INVALID_SIGNATURE */
    CHECK(BCryptVerifySignature(NULL, NULL, hash, 32, sig, 64, 0) == STATUS_INVALID_HANDLE);
    n = ecc_blob(blob, BCRYPT_ECDSA_PRIVATE_P256_MAGIC, vB_x, vB_y, vB_d);
    CHECK(BCryptImportKeyPair(ecdsa, NULL, BCRYPT_ECCPRIVATE_BLOB, &kg, blob, n, 0) == 0);
    CHECK(BCryptSignHash(kg, NULL, hash, 32, NULL, 0, &res, 0) == 0 && res == 64);
    CHECK(BCryptSignHash(kg, NULL, hash, 32, sig, 63, &res, 0) == (NTSTATUS)0xC0000023);
    CHECK(BCryptSignHash(kg, NULL, hash, 32, sig, 64, &res, 0) == 0 && res == 64);
    CHECK(BCryptVerifySignature(kg, NULL, hash, 32, sig, 64, 0) == 0);
    CHECK(BCryptSignHash(kpub, NULL, hash, 32, sig, 64, &res, 0) == STATUS_INVALID_PARAMETER);   /* public key only */
    CHECK(BCryptGetProperty(kg, BCRYPT_ALGORITHM_NAME, (PUCHAR)name, sizeof name, &res, 0) == 0 && !wcscmp(name, L"ECDSA_P256"));
    BCryptDestroyKey(kg); BCryptDestroyKey(kpub);
    CHECK(BCryptDestroyKey(ka) == 0 && BCryptDestroyKey(kb) == 0);

    /* RSA: RSAPRIVATEBLOB import (n, e, p, q), PKCS#1 v1.5 SHA-256 signature equal to openssl's,
     * the full private blob's CRT values, PKCS#1 and OAEP round trips */
    static const char rn[] = "cc7a34efb37b824bbe3f1431a4a679a5d068d02f173c77a6256195b9e98aafdb327f808d983e632dfac4d9ecc3d8824bae930b44007cb1f71d52b6975df6062a1d2ff21419cb23c0072a2150a91b5eb4de8dda8f932bcacbb687b07ac492383d119f41adb7a9443fcbe4a4f2d39fa80d927692994309c2d98d7bd1152b5216bb",
        rp[] = "f7c8a06698d6bf237b24c44377a44fb29903202d7963cae67d2b876220aacbad417065a831cd18bb85ffa646e06898f4dd6d4b59d7486abdefb68e56a2c02811",
        rq[] = "d341f6b57223811bb919fae843ea29ff9292e8f462229c1ab8dd2f174e876b9885072d5c95ed8c04c4960cc5f043621784fe335bb947be2fde7480861bd87e0b",
        rdp[] = "ddc39b03982102dadf98ed6b30c6476a22163113620495912a4fee103e0a7ed626ae50dd730d0be8b1aa3808514a6c332386711d0c57cce907854ce96f2a29f1",
        rdq[] = "a4e83b030c63f6a683696a58e09aebc9dacadf19d5791ace293c4f442c42bd94c35304efdf011d69a36355f93542045243b882b2b900edcf4421412a6e96225d",
        rqi[] = "b3fc80d74f4898d2d91cf49c12ca6c1c723577624e44f93f280195f47b6a292ed68c8d56f7d30da43ac92635bb45e146a1f8d59402f592749f3d4cf524837f0c",
        rsig[] = "ca70cb40185284574fa278d4d86f207869c12b41110592e56cc8fcff098249a0adf51fe9d6b6c85454a29a9caa227918c40be9a6348247d21dcf8a4506c0a14840b33467c9d7d8c1625ff902342d394838cfbde4ea1b3ab04aed2d632004b186eb0c6c66f7fa9401d38433b5572391247dbac86fa7348098b618b9c640559c9b";
    BCRYPT_RSAKEY_BLOB *rb = (BCRYPT_RSAKEY_BLOB *)blob;
    rb->Magic = BCRYPT_RSAPRIVATE_MAGIC; rb->BitLength = 1024; rb->cbPublicExp = 3; rb->cbModulus = 128; rb->cbPrime1 = rb->cbPrime2 = 64;
    BYTE *p = blob + sizeof *rb; p[0] = 1; p[1] = 0; p[2] = 1; p += 3;
    p += unhex(rn, p); p += unhex(rp, p); p += unhex(rq, p);
    n = (ULONG)(p - blob);
    CHECK(BCryptImportKeyPair(rsa, NULL, BCRYPT_RSAPUBLIC_BLOB, &kg, blob, n, 0) == STATUS_INVALID_PARAMETER);   /* magic RSA2 in a public blob */
    CHECK(BCryptImportKeyPair(rsa, NULL, BCRYPT_RSAPRIVATE_BLOB, &kg, blob, n - 1, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptImportKeyPair(rsa, NULL, BCRYPT_RSAPRIVATE_BLOB, &kg, blob, n, 0) == 0);
    CHECK(BCryptGetProperty(kg, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 4, &res, 0) == 0 && dw == 1024);
    BCRYPT_PKCS1_PADDING_INFO pk1 = { BCRYPT_SHA256_ALGORITHM };
    CHECK(BCryptSignHash(kg, &pk1, hash, 32, NULL, 0, &res, BCRYPT_PAD_PKCS1) == 0 && res == 128);
    CHECK(BCryptSignHash(kg, &pk1, hash, 32, out, sizeof out, &res, BCRYPT_PAD_PKCS1) == 0 && res == 128);
    unhex(rsig, want);
    CHECK(!memcmp(out, want, 128));
    CHECK(BCryptSignHash(kg, &pk1, hash, 20, out, sizeof out, &res, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER);   /* not a SHA-256 hash */
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_RSAPUBLIC_BLOB, blob2, sizeof blob2, &res, 0) == 0 && res == sizeof *rb + 3 + 128);
    CHECK(((BCRYPT_RSAKEY_BLOB *)blob2)->Magic == BCRYPT_RSAPUBLIC_MAGIC && ((BCRYPT_RSAKEY_BLOB *)blob2)->cbPrime1 == 0 && !memcmp(blob2 + sizeof *rb, blob + sizeof *rb, 3 + 128));
    CHECK(BCryptImportKeyPair(rsa, NULL, BCRYPT_RSAPUBLIC_BLOB, &kpub, blob2, res, 0) == 0);
    CHECK(BCryptVerifySignature(kpub, &pk1, hash, 32, want, 128, BCRYPT_PAD_PKCS1) == 0);
    want[127] ^= 1;
    CHECK(BCryptVerifySignature(kpub, &pk1, hash, 32, want, 128, BCRYPT_PAD_PKCS1) == (NTSTATUS)0xC000A000);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, blob2, sizeof blob2, &res, 0) == 0 && res == sizeof *rb + 3 + 128 + 64 * 5 + 128);
    p = blob2 + sizeof *rb + 3 + 128 + 128;
    CHECK(((BCRYPT_RSAKEY_BLOB *)blob2)->Magic == BCRYPT_RSAFULLPRIVATE_MAGIC && !memcmp(blob2 + sizeof *rb, blob + sizeof *rb, 3 + 128 + 128));
    unhex(rdp, want); CHECK(!memcmp(p, want, 64));
    unhex(rdq, want); CHECK(!memcmp(p + 64, want, 64));
    unhex(rqi, want); CHECK(!memcmp(p + 128, want, 64));
    /* PSS signs and verifies; PKCS#1 and OAEP encryption round trips */
    BCRYPT_PSS_PADDING_INFO pss = { BCRYPT_SHA256_ALGORITHM, 32 };
    CHECK(BCryptSignHash(kg, &pss, hash, 32, out, sizeof out, &res, BCRYPT_PAD_PSS) == 0 && res == 128);
    CHECK(BCryptVerifySignature(kpub, &pss, hash, 32, out, 128, BCRYPT_PAD_PSS) == 0);
    CHECK(BCryptVerifySignature(kpub, &pk1, hash, 32, out, 128, BCRYPT_PAD_PKCS1) == (NTSTATUS)0xC000A000);
    CHECK(BCryptEncrypt(kpub, (PUCHAR)"hello", 5, NULL, NULL, 0, NULL, 0, &res, BCRYPT_PAD_PKCS1) == 0 && res == 128);
    CHECK(BCryptEncrypt(kpub, (PUCHAR)"hello", 5, NULL, NULL, 0, out, sizeof out, &res, BCRYPT_PAD_PKCS1) == 0 && res == 128);
    CHECK(BCryptDecrypt(kg, out, 128, NULL, NULL, 0, want, sizeof want, &res, BCRYPT_PAD_PKCS1) == 0 && res == 5 && !memcmp(want, "hello", 5));
    CHECK(BCryptDecrypt(kpub, out, 128, NULL, NULL, 0, want, sizeof want, &res, BCRYPT_PAD_PKCS1) == STATUS_INVALID_PARAMETER);   /* no private key */
    BCRYPT_OAEP_PADDING_INFO oaep = { BCRYPT_SHA1_ALGORITHM, (PUCHAR)"lbl", 3 };
    CHECK(BCryptEncrypt(kpub, (PUCHAR)"oaep!", 5, &oaep, NULL, 0, out, sizeof out, &res, BCRYPT_PAD_OAEP) == 0 && res == 128);
    CHECK(BCryptDecrypt(kg, out, 128, &oaep, NULL, 0, want, sizeof want, &res, BCRYPT_PAD_OAEP) == 0 && res == 5 && !memcmp(want, "oaep!", 5));
    oaep.cbLabel = 2;
    CHECK(BCryptDecrypt(kg, out, 128, &oaep, NULL, 0, want, sizeof want, &res, BCRYPT_PAD_OAEP) == STATUS_INVALID_PARAMETER);   /* another label */
    BCryptDestroyKey(kpub); BCryptDestroyKey(kg);
    CHECK(BCryptGenerateKeyPair(rsa, &kg, 1000, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptGenerateKeyPair(rsa, &kg, 1024, 0) == 0 && BCryptFinalizeKeyPair(kg, 0) == 0);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_RSAPUBLIC_BLOB, blob2, sizeof blob2, &res, 0) == 0 && ((BCRYPT_RSAKEY_BLOB *)blob2)->BitLength == 1024 && ((BCRYPT_RSAKEY_BLOB *)blob2)->cbPublicExp == 3);
    BCryptDestroyKey(kg);
    BCryptCloseAlgorithmProvider(rsa, 0); BCryptCloseAlgorithmProvider(ecdsa, 0); BCryptCloseAlgorithmProvider(ecdh, 0);

    /* symmetric keys: KeyLength, KeyDataBlob export and import */
    BCRYPT_ALG_HANDLE aes; BYTE key16[16]; for (int i = 0; i < 16; i++) key16[i] = (BYTE)i;
    CHECK(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptGenerateSymmetricKey(aes, &kg, NULL, 0, key16, 16, 0) == 0);
    CHECK(BCryptGetProperty(kg, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 4, &res, 0) == 0 && dw == 128);
    CHECK(BCryptExportKey(kg, NULL, BCRYPT_KEY_DATA_BLOB, blob, sizeof blob, &res, 0) == 0 && res == 12 + 16);
    BCRYPT_KEY_DATA_BLOB_HEADER *kh = (BCRYPT_KEY_DATA_BLOB_HEADER *)blob;
    CHECK(kh->dwMagic == BCRYPT_KEY_DATA_BLOB_MAGIC && kh->dwVersion == 1 && kh->cbKeyData == 16 && !memcmp(blob + 12, key16, 16));
    CHECK(BCryptImportKey(aes, NULL, BCRYPT_KEY_DATA_BLOB, &kg2, NULL, 0, blob, res, 0) == 0);
    CHECK(BCryptGetProperty(kg2, BCRYPT_KEY_LENGTH, (PUCHAR)&dw, 4, &res, 0) == 0 && dw == 128);
    kh->dwMagic = 0;
    CHECK(BCryptImportKey(aes, NULL, BCRYPT_KEY_DATA_BLOB, &kpub, NULL, 0, blob, 28, 0) == STATUS_INVALID_PARAMETER);
    BCryptDestroyKey(kg2); BCryptDestroyKey(kg); BCryptCloseAlgorithmProvider(aes, 0);
}

/* ---- CryptoAPI session keys. Bug: CryptDeriveKey/CryptEncrypt/CryptDecrypt failed with
 * NTE_NOT_SUPPORTED; 4Classic's TClient derives an RC4 key from an MD5 hash
 * (PROV_RSA_FULL, CALG_RC4, CRYPT_EXPORTABLE) to encrypt its packets, logged
 * "[Crypt] CryptDeriveKey: (null)" and the server dropped the connection ("network error").
 * Expected values: Python's hashlib + a reference RC4, `openssl enc` for DES/AES. */
static const BYTE capi_msg[] = "hello, 4classic server!";   /* 23 bytes */
static HCRYPTKEY derive(HCRYPTPROV p, ALG_ID hash, ALG_ID alg, DWORD flags)
{
    HCRYPTHASH h; HCRYPTKEY k = 0;
    if (!CryptCreateHash(p, hash, 0, 0, &h)) return 0;
    if (CryptHashData(h, (const BYTE *)"4Story secret", 13, 0)) { if (!CryptDeriveKey(p, alg, h, flags, &k)) k = 0; }
    CryptDestroyHash(h);
    return k;
}
static void test_capi_sym(void)
{
    HCRYPTPROV full, base, aesp; HCRYPTKEY k, k2; BYTE buf[128]; DWORD len, dw;
    /* CryptGetDefaultProvider (clr.dll of the .NET Framework 4 imports it; it was missing) */
    {
        WCHAR nm[128]; char na[128]; DWORD n = 0;
        CHECK(CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, NULL, &n) && n == sizeof(L"Microsoft Strong Cryptographic Provider"));
        n = sizeof nm;
        CHECK(CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, nm, &n) && !wcscmp(nm, L"Microsoft Strong Cryptographic Provider"));
        n = sizeof na;
        CHECK(CryptGetDefaultProviderA(PROV_RSA_AES, NULL, CRYPT_USER_DEFAULT, na, &n) && !strcmp(na, MS_ENH_RSA_AES_PROV_A));
        n = 4; SetLastError(0xdeadbeef);
        CHECK(!CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, nm, &n) && GetLastError() == ERROR_MORE_DATA && n == sizeof(L"Microsoft Strong Cryptographic Provider"));
        n = sizeof nm; SetLastError(0xdeadbeef);
        CHECK(!CryptGetDefaultProviderW(999, NULL, CRYPT_MACHINE_DEFAULT, nm, &n) && GetLastError() == (DWORD)NTE_PROV_TYPE_NOT_DEF);
        n = sizeof nm; SetLastError(0xdeadbeef);
        CHECK(!CryptGetDefaultProviderW(PROV_RSA_FULL, NULL, 4, nm, &n) && GetLastError() == (DWORD)NTE_BAD_FLAGS);
    }
    CHECK(CryptAcquireContextA(&full, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CHECK(CryptAcquireContextA(&base, NULL, MS_DEF_PROV_A, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT));
    CHECK(CryptAcquireContextA(&aesp, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));

    /* RC4 from MD5, exactly TClient's sequence: 128-bit key = the hash */
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, CRYPT_EXPORTABLE)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 23 && hexeq(buf, 23, "7f7f55276887b266b6f147e67b0a4fbd8f7d8534f32791"));
    CHECK(CryptDecrypt(k, 0, TRUE, 0, buf, &len) && len == 23 && !memcmp(buf, capi_msg, 23));   /* Final reset the key stream */
    dw = 0; len = 4;
    CHECK(CryptGetKeyParam(k, KP_KEYLEN, (BYTE *)&dw, &len, 0) && dw == 128);
    CHECK(CryptGetKeyParam(k, KP_ALGID, (BYTE *)&dw, &len, 0) && dw == CALG_RC4);
    len = sizeof buf;
    CHECK(CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && len == 12 + 16 && buf[0] == PLAINTEXTKEYBLOB &&
          *(DWORD *)(buf + 4) == CALG_RC4 && *(DWORD *)(buf + 8) == 16 && hexeq(buf + 12, 16, "02c313ee4a9518a3175c863d39609dfc"));
    /* a non-final call continues the key stream */
    memcpy(buf, capi_msg, 23); len = 10;
    CHECK(CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && len == 10);
    len = 13;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf + 10, &len, sizeof buf - 10) && hexeq(buf, 23, "7f7f55276887b266b6f147e67b0a4fbd8f7d8534f32791"));
    CryptDestroyKey(k);
    /* not exportable without CRYPT_EXPORTABLE */
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, 0)) != 0);
    len = sizeof buf;
    CHECK(!CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && GetLastError() == (DWORD)NTE_BAD_KEY_STATE);
    CryptDestroyKey(k);
    /* 40-bit RC4: 11 bytes of zero salt (the base provider's default), none with CRYPT_NO_SALT */
    CHECK((k = derive(base, CALG_MD5, CALG_RC4, 0)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 23, "7eb85772b170fd102c897f672a4fcba90597c156abc2f7"));
    CryptDestroyKey(k);
    CHECK((k = derive(full, CALG_MD5, CALG_RC4, (40 << 16) | CRYPT_NO_SALT)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 23, "3bf227bdec9bdffa87c6c373f4e745ad961551927942c7"));
    CryptDestroyKey(k);

    /* 3DES from MD5 (16 < 24 bytes: the 0x36/0x5C extension), CBC with a zero IV and PKCS#5 padding */
    CHECK((k = derive(full, CALG_MD5, CALG_3DES, 0)) != 0);
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(!CryptEncrypt(k, 0, TRUE, 0, buf, &len, 23) && GetLastError() == ERROR_MORE_DATA && len == 24);
    len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, NULL, &len, 0) && len == 24);
    len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 24 && hexeq(buf, 24, "7191aaf237f749af7439785984326df0c6f29aa894d1f708"));
    CHECK(CryptDecrypt(k, 0, TRUE, 0, buf, &len) && len == 23 && !memcmp(buf, capi_msg, 23));
    len = 7;
    CHECK(!CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && GetLastError() == (DWORD)NTE_BAD_DATA);   /* non-final: whole blocks */
    CryptDestroyKey(k);
    /* AES-256 from SHA-1 (extension), exported key and CBC result; CBC chained over two calls */
    CHECK((k = derive(aesp, CALG_SHA1, CALG_AES_256, CRYPT_EXPORTABLE)) != 0);
    len = sizeof buf;
    CHECK(CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, buf, &len) && len == 44 && hexeq(buf + 12, 32, "ab851940a839a8652b78619a0dcb47dfffbda3f9191408894fac97a8ba7c242d"));
    memcpy(buf, capi_msg, 23); len = 16;
    CHECK(CryptEncrypt(k, 0, FALSE, 0, buf, &len, sizeof buf) && len == 16);
    len = 7;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf + 16, &len, sizeof buf - 16) && len == 16 &&
          hexeq(buf, 32, "944deccb4b4389b5f462bacd5f6aaa7758505da3fad40d52b4c8914682efaa6f"));
    buf[31] ^= 0x55; len = 32;
    CHECK(!CryptDecrypt(k, 0, TRUE, 0, buf, &len) && GetLastError() == (DWORD)NTE_BAD_DATA);   /* broken padding */
    /* Audit High #10: CryptEncrypt 32-bit DWORD wrap on final padding + constant-time padding rejection */
    {
        DWORD huge = 0xFFFFFFF0u;
        SetLastError(0);
        CHECK(!CryptEncrypt(k, 0, TRUE, 0, NULL, &huge, 0) && GetLastError() == (DWORD)NTE_BAD_LEN);
        huge = 0xFFFFFFFFu;
        SetLastError(0);
        CHECK(!CryptEncrypt(k, 0, TRUE, 0, NULL, &huge, 0) && GetLastError() == (DWORD)NTE_BAD_LEN);
        BYTE zero_blk[16] = { 0 };
        len = 16;
        CHECK(!CryptDecrypt(k, 0, TRUE, 0, zero_blk, &len) && GetLastError() == (DWORD)NTE_BAD_DATA);
    }
    CryptDestroyKey(k);
    /* AES-128 from SHA-1: the extension although the hash is long enough (as Windows; bug: the
     * first 16 hash bytes were used), ECB mode via KP_MODE */
    CHECK((k = derive(aesp, CALG_SHA1, CALG_AES_128, 0)) != 0);
    dw = CRYPT_MODE_ECB;
    CHECK(CryptSetKeyParam(k, KP_MODE, (BYTE *)&dw, 0));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && len == 32 && hexeq(buf, 32, "37a65a5f390ba0d1b3ff62040f42daf4e3170acf1ee6c69b57dfb1e77740b931"));
    len = 4;
    CHECK(CryptGetKeyParam(k, KP_BLOCKLEN, (BYTE *)&dw, &len, 0) && dw == 128);
    CryptDestroyKey(k);
    /* imported plaintext key and a generated one round-trip */
    struct { BLOBHEADER hdr; DWORD len; BYTE key[16]; } kb = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_AES_128 }, 16, { 0 } };
    memcpy(kb.key, "\x4e\x63\xc2\xfe\xc0\xe7\x20\x36\x47\x1a\xfb\x56\x6c\x7a\x22\x71", 16);
    CHECK(CryptImportKey(aesp, (BYTE *)&kb, sizeof kb, 0, 0, &k));
    dw = CRYPT_MODE_ECB; CHECK(CryptSetKeyParam(k, KP_MODE, (BYTE *)&dw, 0));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k, 0, TRUE, 0, buf, &len, sizeof buf) && hexeq(buf, 32, "4a8b75d1ce27187485ee7816ecfcba7ad9b75bea0d06934cc4e43b112c57903e"));
    CryptDestroyKey(k);
    kb.len = 15;
    CHECK(!CryptImportKey(aesp, (BYTE *)&kb, sizeof kb - 1, 0, 0, &k) && GetLastError() == (DWORD)NTE_BAD_DATA);
    CHECK(CryptGenKey(full, CALG_RC4, CRYPT_EXPORTABLE, &k2));
    memcpy(buf, capi_msg, 23); len = 23;
    CHECK(CryptEncrypt(k2, 0, TRUE, 0, buf, &len, sizeof buf) && memcmp(buf, capi_msg, 23) && CryptDecrypt(k2, 0, TRUE, 0, buf, &len) && !memcmp(buf, capi_msg, 23));
    CryptDestroyKey(k2);
    /* Windows-observed CryptDeriveKey results (the table of Wine's rsaenh test_key_derivation, run
     * against Windows): hash 512 bytes (j + index), derive with the defaults, encrypt 4 bytes */
    static const struct { int idx; ALG_ID alg, hash; DWORD blocklen, mode; const char *enc; } kd[] = {
    { 24, CALG_DES, CALG_MD5, 8, CRYPT_MODE_CBC, "\xF3\x75\xCC\x7C\x6C\x0B\xCF\x93" },
    { 25, CALG_3DES_112, CALG_MD5, 8, CRYPT_MODE_CBC, "\x51\x70\xE0\xB7\x00\x0D\x3E\x21" },
    { 26, CALG_3DES, CALG_MD5, 8, CRYPT_MODE_CBC, "\x58\x23\x75\x25\x3F\x88\x25\xEB" },
    { 28, CALG_RC4, CALG_MD5, 4, 0, "\xC4\x4C\xD2\xF1" },
    { 33, CALG_AES_128, CALG_MD5, 16, CRYPT_MODE_CBC, "\x97\x66\x92\x02\x6D\xEC\x33\xF8\x4E\x82\x11\x20\xC7\xE2\xE6\xE8" },
    { 34, CALG_AES_192, CALG_MD5, 16, CRYPT_MODE_CBC, "\x9B\xDA\x73\xF4\xF3\x06\x93\x07\xC9\x32\xF1\xD8\xD4\x96\xD1\x7D" },
    { 35, CALG_AES_256, CALG_MD5, 16, CRYPT_MODE_CBC, "\x2A\x0F\xE9\xA9\x6F\x53\x7C\x9E\x07\xE6\xC3\xC9\x15\x99\x7C\xA8" },
    { 36, CALG_DES, CALG_SHA1, 8, CRYPT_MODE_CBC, "\xD4\xD8\xAA\x44\xAC\x5E\x0B\x8D" },
    { 37, CALG_3DES_112, CALG_SHA1, 8, CRYPT_MODE_CBC, "\xD8\x1C\xBC\x6C\x92\xD3\x09\xBF" },
    { 38, CALG_3DES, CALG_SHA1, 8, CRYPT_MODE_CBC, "\xBD\x58\x5A\x88\x98\xF8\x69\x9A" },
    { 40, CALG_RC4, CALG_SHA1, 4, 0, "\x7A\x34\x3D\x3C" },
    { 45, CALG_AES_128, CALG_SHA1, 16, CRYPT_MODE_CBC, "\x39\xCB\xAF\xD7\x8B\x75\x4A\x3B\xD2\x0E\x0D\xB1\x64\x57\x88\x58" },
    { 46, CALG_AES_192, CALG_SHA1, 16, CRYPT_MODE_CBC, "\xA9\x13\x83\xCA\x21\xA2\xF0\xBE\x13\xBC\x55\x04\x38\x08\xA9\xC4" },
    { 47, CALG_AES_256, CALG_SHA1, 16, CRYPT_MODE_CBC, "\xE1\x6C\xA8\x54\x0E\x24\x67\x6D\xCA\xA2\xFE\x84\xF0\x9B\x78\x66" },
    { 48, CALG_DES, CALG_SHA_256, 8, CRYPT_MODE_CBC, "\x86\x0d\x8c\xf4\xc0\x22\x4a\xdd" },
    { 49, CALG_3DES_112, CALG_SHA_256, 8, CRYPT_MODE_CBC, "\x2d\xe7\x63\xf6\x58\x4d\x9a\xa6" },
    { 50, CALG_3DES, CALG_SHA_256, 8, CRYPT_MODE_CBC, "\x20\xaa\x66\xd0\xac\x83\x9d\x99" },
    { 52, CALG_RC4, CALG_SHA_256, 4, 0, "\xfa\x54\x13\x9c" },
    { 57, CALG_AES_128, CALG_SHA_256, 16, CRYPT_MODE_CBC, "\xf8\x75\xc6\x71\x8b\xb6\x54\xd3\xdc\xff\x0e\x84\x8a\x3f\x19\x46" },
    { 58, CALG_AES_192, CALG_SHA_256, 16, CRYPT_MODE_CBC, "\x35\xf2\x20\xc7\x6c\xb2\x8e\x51\x3e\xc7\x6b\x3e\x64\xa5\x05\xdf" },
    { 59, CALG_AES_256, CALG_SHA_256, 16, CRYPT_MODE_CBC, "\x8c\xeb\x1f\xd3\x78\x77\xf5\xbf\x7a\xde\x8d\x2c\xa5\x16\xcc\xe9" },
    };
    for (unsigned i = 0; i < sizeof kd / sizeof kd[0]; i++) {
        BYTE dv[512]; HCRYPTHASH h;
        for (int j = 0; j < 512; j++) dv[j] = (BYTE)(j + kd[i].idx);
        k = 0;
        CHECK(CryptCreateHash(aesp, kd[i].hash, 0, 0, &h) && CryptHashData(h, dv, 512, 0) && CryptDeriveKey(aesp, kd[i].alg, h, 0, &k));
        len = 4; dw = 0xdeadbeef;
        CHECK(CryptGetKeyParam(k, KP_MODE, (BYTE *)&dw, &len, 0) && dw == kd[i].mode);   /* bug: RC4 failed instead of 0 */
        len = 4;
        if (!(CryptEncrypt(k, 0, TRUE, 0, dv, &len, sizeof dv) && len == kd[i].blocklen && !memcmp(dv, kd[i].enc, len))) { printf("FAIL derive table %d\n", kd[i].idx); fails++; }
        CryptDestroyKey(k); CryptDestroyHash(h);
    }
    /* failures: a hash algorithm as cipher, a bad key length */
    CHECK(derive(full, CALG_MD5, CALG_MD5, 0) == 0 && GetLastError() == (DWORD)NTE_BAD_ALGID);
    CHECK(derive(full, CALG_MD5, CALG_RC4, (1024 << 16)) == 0 && GetLastError() == (DWORD)NTE_BAD_FLAGS);
    /* handles are looked up, not dereferenced: memory that merely starts with an object's magic is no
     * handle, nor is a destroyed one (bug: any pointer was read, and one starting with the magic was
     * taken for a provider, key or hash) */
    static DWORD fake[64] = { 0x50524f56, 1 };   /* a provider's magic and reference count */
    len = 4; dw = 0;
    CHECK(!CryptGetProvParam((HCRYPTPROV)fake, PP_PROVTYPE, (BYTE *)&dw, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CryptContextAddRef((HCRYPTPROV)fake, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    fake[0] = 0x4b455943;   /* a key's */
    len = 4;
    CHECK(!CryptGetKeyParam((HCRYPTKEY)fake, KP_ALGID, (BYTE *)&dw, &len, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CryptDestroyKey((HCRYPTKEY)fake) && GetLastError() == ERROR_INVALID_PARAMETER);
    fake[0] = 0x48534843;   /* a hash's */
    CHECK(!CryptHashData((HCRYPTHASH)fake, buf, 4, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CryptDestroyHash((HCRYPTHASH)fake) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!CryptDestroyKey((HCRYPTKEY)0x12340000) && GetLastError() == ERROR_INVALID_PARAMETER);   /* unmapped */
    HCRYPTHASH dh = 0;
    CHECK(CryptCreateHash(aesp, CALG_SHA_256, 0, 0, &dh) && CryptDestroyHash(dh));
    CHECK(!CryptDestroyHash(dh) && GetLastError() == ERROR_INVALID_PARAMETER);   /* destroyed */
    CryptReleaseContext(aesp, 0); CryptReleaseContext(base, 0); CryptReleaseContext(full, 0);
    CHECK(!CryptReleaseContext(full, 0) && GetLastError() == ERROR_INVALID_PARAMETER);   /* released */
}


/* ---- CNG pseudo-handles (BCRYPT_*_ALG_HANDLE, used by .NET and newer code), BCryptGenRandom, hash
 * objects (reusable, destroyed twice). Hashes of "test" (5 bytes with the NUL) from Wine's tests. */
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#endif
static void test_bcrypt_pseudo(void)
{
    BYTE h[64], rnd[600];
    static const char sha1_test[] = "961fa64958818f767707072755d7018dcd278e94", sha1_tset[] = "9314f62ff64197143c91fc86de37e9ae776a3fb8",
                      hmac_sha256_test[] = "34c1aa473a4468a91d06e7cdbc75bc4f93b830ccfc2a47ffd74e8e6ed29e4c72";
    /* bug: every function dereferenced the pseudo-handle and crashed */
    CHECK(BCryptHash(BCRYPT_SHA1_ALG_HANDLE, NULL, 0, (UCHAR *)"test", 5, h, 20) == 0 && hexeq(h, 20, sha1_test));
    CHECK(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, (UCHAR *)"key", 4, (UCHAR *)"test", 5, h, 32) == 0 && hexeq(h, 32, hmac_sha256_test));
    CHECK(BCryptHash(BCRYPT_SHA1_ALG_HANDLE, NULL, 0, (UCHAR *)"test", 5, h, 21) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptHash(BCRYPT_SHA1_ALG_HANDLE, NULL, 0, (UCHAR *)"test", 5, NULL, 20) == STATUS_INVALID_PARAMETER);   /* bug: crashed */
    CHECK(BCryptHash((BCRYPT_ALG_HANDLE)0x51F1, NULL, 0, (UCHAR *)"test", 5, h, 20) == STATUS_INVALID_HANDLE);      /* no such pseudo-handle */
    CHECK(BCryptHash((BCRYPT_ALG_HANDLE)0x42, NULL, 0, (UCHAR *)"test", 5, h, 20) == STATUS_INVALID_HANDLE);        /* not one at all */
    ULONG len = 0, got = 0; WCHAR name[32];
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH, (UCHAR *)&len, sizeof len, &got, 0) == 0 && len == 32 && got == 4);
    CHECK(BCryptGetProperty(BCRYPT_AES_GCM_ALG_HANDLE, BCRYPT_CHAINING_MODE, (UCHAR *)name, sizeof name, &got, 0) == 0 && !wcscmp(name, BCRYPT_CHAIN_MODE_GCM));
    CHECK(BCryptSetProperty(BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_CHAINING_MODE, (UCHAR *)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0) == (NTSTATUS)0xC0000022);   /* shared, fixed: STATUS_ACCESS_DENIED (Windows) */
    CHECK(BCryptCloseAlgorithmProvider(BCRYPT_SHA1_ALG_HANDLE, 0) == STATUS_INVALID_HANDLE);
    BCRYPT_KEY_HANDLE key = NULL;
    BYTE k16[16] = { 1 }, ct[32]; ULONG ctl = 0;
    CHECK(BCryptGenerateSymmetricKey(BCRYPT_AES_ECB_ALG_HANDLE, &key, NULL, 0, k16, 16, 0) == 0 && key);
    CHECK(BCryptEncrypt(key, (UCHAR *)"0123456789abcdef", 16, NULL, NULL, 0, ct, sizeof ct, &ctl, 0) == 0 && ctl == 16);
    BCryptDestroyKey(key);
    /* hash objects: BCRYPT_HASH_REUSABLE_FLAG starts over after BCryptFinishHash */
    BCRYPT_HASH_HANDLE hh = NULL;
    CHECK(BCryptCreateHash(BCRYPT_SHA1_ALG_HANDLE, &hh, NULL, 0, NULL, 0, BCRYPT_HASH_REUSABLE_FLAG) == 0 && hh);
    CHECK(BCryptGetProperty(hh, BCRYPT_ALGORITHM_NAME, (UCHAR *)name, sizeof name, &got, 0) == 0 && !wcscmp(name, L"SHA1") && got == 10);
    CHECK(BCryptHashData(hh, (UCHAR *)"test", 5, 0) == 0 && BCryptFinishHash(hh, h, 20, 0) == 0 && hexeq(h, 20, sha1_test));
    CHECK(BCryptHashData(hh, (UCHAR *)"tset", 5, 0) == 0 && BCryptFinishHash(hh, h, 20, 0) == 0 && hexeq(h, 20, sha1_tset));
    CHECK(BCryptFinishHash(hh, NULL, 20, 0) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptDestroyHash(hh) == 0);
    CHECK(BCryptDestroyHash(hh) == STATUS_INVALID_PARAMETER);   /* bug: read freed memory; Windows: STATUS_INVALID_PARAMETER */
    CHECK(BCryptDestroyHash(NULL) == STATUS_INVALID_PARAMETER);
    CHECK(BCryptHashData(hh, (UCHAR *)"x", 1, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptCreateHash(BCRYPT_SHA1_ALG_HANDLE, &hh, NULL, 0, NULL, 0, 0x1) == STATUS_INVALID_PARAMETER);   /* unknown flag */
    CHECK(BCryptCreateHash(BCRYPT_HMAC_SHA1_ALG_HANDLE, &hh, NULL, 0, NULL, 4, 0) == STATUS_INVALID_PARAMETER);   /* a key length without the key */
    /* single-use hash: finished is finished */
    CHECK(BCryptCreateHash(BCRYPT_SHA1_ALG_HANDLE, &hh, NULL, 0, NULL, 0, 0) == 0);
    CHECK(BCryptHashData(hh, (UCHAR *)"test", 5, 0) == 0 && BCryptFinishHash(hh, h, 20, 0) == 0);
    CHECK(BCryptHashData(hh, (UCHAR *)"test", 5, 0) == STATUS_INVALID_HANDLE);   /* Win11 26100 */
    BCryptDestroyHash(hh);
    /* BCryptGenRandom: an RNG provider, its pseudo-handle, or BCRYPT_USE_SYSTEM_PREFERRED_RNG */
    CHECK(BCryptGenRandom(NULL, rnd, sizeof rnd, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptGenRandom(NULL, NULL, 0, 0) == STATUS_INVALID_HANDLE);
    CHECK(BCryptGenRandom(NULL, rnd, sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0);   /* bug: more than 256 bytes failed when getentropy refused */
    CHECK(BCryptGenRandom(NULL, NULL, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_INVALID_PARAMETER);
    memset(rnd, 0, 16);
    CHECK(BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, rnd, 16, 0) == 0 && memcmp(rnd, rnd + 8, 8));
    BCRYPT_ALG_HANDLE rng = NULL, sha = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&rng, BCRYPT_RNG_ALGORITHM, NULL, 0) == 0 && BCryptGenRandom(rng, rnd, 32, 0) == 0);
    CHECK(BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && BCryptGenRandom(sha, rnd, 32, 0) == STATUS_INVALID_HANDLE);   /* not an RNG */
    BCryptCloseAlgorithmProvider(rng, 0); BCryptCloseAlgorithmProvider(sha, 0);
}
/* ---- SDDL: ConvertStringSidToSid, ConvertStringSecurityDescriptorToSecurityDescriptor and back.
 * Expectations from Windows (Wine's advapi32/tests/security.c records them) and the SDDL docs.
 * Bug: ConvertStringSecurityDescriptorToSecurityDescriptor ignored the string and always returned
 * "owner = user, NULL DACL"; the reverse direction did not exist. */
static PSECURITY_DESCRIPTOR sddl_sd(const char *s)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(s, SDDL_REVISION_1, &sd, NULL)) { printf("  sddl '%s' failed: %lu\n", s, GetLastError()); return NULL; }
    return sd;
}
/* the descriptor -> string -> the same string (canonical strings round-trip exactly) */
static int sddl_roundtrip(const char *s)
{
    PSECURITY_DESCRIPTOR sd = sddl_sd(s);
    char *out = NULL; ULONG len = 0;
    int ok = sd && ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                                                        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, &out, &len);
    if (ok && (strcmp(out, s) || len != strlen(s) + 1)) { printf("  round trip '%s' -> '%s' (len %lu)\n", s, out, len); ok = 0; }
    LocalFree(out); LocalFree(sd);
    return ok;
}
static char *sid_str(PSID sid) { static char b[256]; char *s = NULL; b[0] = 0; if (ConvertSidToStringSidA(sid, &s)) { strcpy(b, s); LocalFree(s); } return b; }
static void test_sddl(void)
{
    PSID sid = NULL; PSECURITY_DESCRIPTOR sd; ULONG len; BOOL present, def; PACL acl; ACCESS_ALLOWED_ACE *ace;
    SECURITY_INFORMATION all = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION;
    char *str; WCHAR *wstr;

    /* ConvertStringSidToSid: bad arguments (bug: NULL gave ERROR_INVALID_SID) */
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSidToSidA(NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSidToSidA("S-1-1-0", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSidToSidA(NULL, &sid) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSidToSidW(L"S-1-1-0", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* malformed strings (bug: "S-1-5" without sub-authority was accepted); "S-2-5-18" and >15 sub-authorities are no
     * longer here: Win11 26100 converts both into a SID that IsValidSid/ConvertSidToStringSid then reject */
    static const char *const bad[] = { "S-1-5", "WDandmorecharacters", "WD)", "", "S-1-5-18-", "S-1-5--18", "S-1", "XX", "W",
                                       " S-1-1-0x", "S-1-+5-18", "S-1-5-18 " };
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        SetLastError(0xdeadbeef);
        BOOL r = ConvertStringSidToSidA(bad[i], &sid);
        if (r || GetLastError() != ERROR_INVALID_SID) printf("  bad sid '%s': %d %lu\n", bad[i], r, GetLastError());
        CHECK(!r && GetLastError() == ERROR_INVALID_SID);
    }
    sid = NULL;
    CHECK(ConvertStringSidToSidA("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", &sid) && sid &&
          !IsValidSid(sid) && GetLengthSid(sid) == 8 + 4 * 16);
    LocalFree(sid);
    /* aliases in any case, hex numbers (bug: "S-0x1-0XC-0x1a" was rejected), 15 sub-authorities */
    static const struct { const char *in, *out; } good[] = {
        { "WD", "S-1-1-0" }, { "wD", "S-1-1-0" }, { "OW", "S-1-3-4" }, { "NU", "S-1-5-2" }, { "SU", "S-1-5-6" }, { "AN", "S-1-5-7" },
        { "PS", "S-1-5-10" }, { "RC", "S-1-5-12" }, { "SY", "S-1-5-18" }, { "BO", "S-1-5-32-551" }, { "RU", "S-1-5-32-554" },
        { "NO", "S-1-5-32-556" }, { "ER", "S-1-5-32-573" }, { "RM", "S-1-5-32-580" }, { "AC", "S-1-15-2-1" }, { "MP", "S-1-16-8448" },
        { "SS", "S-1-18-2" }, { "s-1-12-1", "S-1-12-1" }, { "S-0x1-0XC-0x1a", "S-1-12-26" }, { "S-1-5-21-93476-23408-4576", "S-1-5-21-93476-23408-4576" },
        { "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15", "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15" }, { "S-1-010-1", "S-1-10-1" }, { "S-1-5-021-07", "S-1-5-21-7" },   /* SID parts with a leading 0 are decimal */
    };
    for (int i = 0; i < (int)(sizeof good / sizeof *good); i++) {
        sid = NULL;
        BOOL r = ConvertStringSidToSidA(good[i].in, &sid);
        if (!r || strcmp(sid_str(sid), good[i].out)) printf("  sid '%s' -> %d '%s'\n", good[i].in, r, r ? sid_str(sid) : "");
        CHECK(r && !strcmp(sid_str(sid), good[i].out));
        LocalFree(sid);
    }
    /* LA/LG and the domain aliases are relative to the computer's account domain: the user's SID minus its RID */
    {
        HANDLE tok; BYTE buf[256]; DWORD l;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, buf, sizeof buf, &l));
        CloseHandle(tok);
        char dom[128]; strcpy(dom, sid_str(((TOKEN_USER *)buf)->User.Sid)); *strrchr(dom, '-') = 0;
        char want[160]; sprintf(want, "%s-500", dom);
        CHECK(ConvertStringSidToSidW(L"LA", &sid) && !strcmp(sid_str(sid), want));
        /* CreateWellKnownSid of an account SID takes the domain (bug: it failed for every account type) */
        BYTE wk[SECURITY_MAX_SID_SIZE]; DWORD wl = sizeof wk;
        PSID domsid = NULL; CHECK(ConvertStringSidToSidA(dom, &domsid));
        CHECK(CreateWellKnownSid(WinAccountAdministratorSid, domsid, wk, &wl) && EqualSid(wk, sid) && wl == GetLengthSid(sid));
        wl = sizeof wk; SetLastError(0xdeadbeef);
        CHECK(!CreateWellKnownSid(WinAccountAdministratorSid, NULL, wk, &wl) && GetLastError() == ERROR_INVALID_PARAMETER);
        wl = 4; SetLastError(0xdeadbeef);
        CHECK(!CreateWellKnownSid(WinAccountDomainUsersSid, domsid, wk, &wl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wl == GetLengthSid(domsid) + 4);
        LocalFree(sid); LocalFree(domsid);
    }
    {
        /* bug: WinCapabilityInternetClientSid (85) had no entry and 86 gave S-1-15-3-1 */
        BYTE wk[SECURITY_MAX_SID_SIZE]; DWORD wl = sizeof wk;
        CHECK(CreateWellKnownSid(WinCapabilityInternetClientSid, NULL, wk, &wl) && !strcmp(sid_str(wk), "S-1-15-3-1"));
        wl = sizeof wk; CHECK(CreateWellKnownSid(WinCapabilityInternetClientServerSid, NULL, wk, &wl) && !strcmp(sid_str(wk), "S-1-15-3-2"));
        wl = sizeof wk; CHECK(CreateWellKnownSid(WinNetworkSid, NULL, wk, &wl) && !strcmp(sid_str(wk), "S-1-5-2") && IsWellKnownSid(wk, WinNetworkSid));
        WCHAR name[64], domn[64]; DWORD nl = 64, dl = 64; SID_NAME_USE use;
        CHECK(LookupAccountSidW(NULL, wk, name, &nl, domn, &dl, &use) && !wcscmp(name, L"NETWORK") && !wcscmp(domn, L"NT AUTHORITY") && use == SidTypeWellKnownGroup);
        wl = sizeof wk; SetLastError(0xdeadbeef); CHECK(!CreateWellKnownSid((WELL_KNOWN_SID_TYPE)1000, NULL, wk, &wl) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* ConvertSidToStringSid: NULL output is a parameter error, a bad SID ERROR_INVALID_SID */
    {
        BYTE badsid[12] = { 2, 1, 0, 0, 0, 0, 0, 5 };
        SetLastError(0xdeadbeef); CHECK(!ConvertSidToStringSidA(badsid, &str) && GetLastError() == ERROR_INVALID_SID);
        SetLastError(0xdeadbeef); CHECK(!ConvertSidToStringSidW(badsid, &wstr) && GetLastError() == ERROR_INVALID_SID);
        BYTE ok[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18 };
        SetLastError(0xdeadbeef); CHECK(!ConvertSidToStringSidA(ok, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* ---- string -> descriptor: Windows' accept/reject table */
    static const struct { const char *s; DWORD rev; BOOL ret; DWORD err; DWORD mask; } cssd[] = {
        { "D:(A;;GA;;;WD)", 0xdeadbeef, FALSE, ERROR_UNKNOWN_REVISION },
        { "D:(A;;GA;;;WD)", 1, TRUE }, { "D:(D;;GA;;;WD)", 1, TRUE },
        { "ERROR:(D;;GA;;;WD)", 1, FALSE, ERROR_INVALID_PARAMETER },
        { " D:(D;;GA;;;WD)", 1, TRUE }, { "D: (D;;GA;;;WD)", 1, TRUE }, { "D:( D;;GA;;;WD)", 1, TRUE },
        { "D:(D ;;GA;;;WD)", 1, FALSE, ERROR_INVALID_ACL }, { "D:(D; ;GA;;;WD)", 1, TRUE }, { "D:(D;; GA;;;WD)", 1, TRUE },
        { "D:(D;;GA ;;;WD)", 1, FALSE, ERROR_INVALID_ACL }, { "D:(D;;GA; ;;WD)", 1, TRUE }, { "D:(D;;GA;; ;WD)", 1, TRUE },
        { "D:(D;;GA;;; WD)", 1, TRUE }, { "D:(D;;GA;;;WD )", 1, TRUE },
        { "D:(A;;GA;;;WD)", 1, TRUE, 0, GENERIC_ALL }, { "D:(A;;1;;;WD)", 1, TRUE, 0, 1 },
        { "D:(A;;020000000000;;;WD)", 1, TRUE, 0, GENERIC_READ }, { "D:(A;;0X40000000;;;WD)", 1, TRUE, 0, GENERIC_WRITE },
        { "D:(A;;GRGWGX;;;WD)", 1, TRUE, 0, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE },
        { "D:(A;;RCSDWDWO;;;WD)", 1, TRUE, 0, READ_CONTROL | DELETE | WRITE_DAC | WRITE_OWNER },
        { "D:(A;;RPWPCCDCLCSWLODTCR;;;WD)", 1, TRUE, 0, 0x1FF }, { "D:(A;;FAFRFWFX;;;WD)", 1, TRUE, 0, FILE_ALL_ACCESS },
        { "D:(A;;KAKRKWKX;;;WD)", 1, TRUE, 0, KEY_ALL_ACCESS }, { "D:(A;;0xFFFFFFFF;;;WD)", 1, TRUE, 0, 0xFFFFFFFF },
        { "S:(AU;;0xDeAdBeEf;;;WD)", 1, TRUE }, { "S:(AU;;GR0xFFFFFFFF;;;WD)", 1, TRUE }, { "S:(AU;;0xFFFFFGR;;;WD)", 1, TRUE },
        { "D:(A;;ROB;;;WD)", 1, FALSE, ERROR_INVALID_ACL }, { "", 1, TRUE },
        { "D:(D;;GA;;;S-1-0-0)", 1, TRUE }, { "D:(D;;GA;;;WDANDSUCH)", 1, FALSE, ERROR_INVALID_ACL },
        { "D:(D;;GA;;;Nonexistent account)", 1, FALSE, ERROR_INVALID_ACL },
        /* more misuse */
        { "D:(A;XX;GA;;;WD)", 1, FALSE, ERROR_INVALID_ACL }, { "D:(Q;;GA;;;WD)", 1, FALSE, ERROR_INVALID_DATATYPE },
        { "D:(A;;GA;;;WD", 1, FALSE, ERROR_INVALID_ACL }, { "D:(A;;GA;;WD)", 1, FALSE, ERROR_INVALID_PARAMETER },
        { "D:(A;;GA;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)", 1, FALSE, ERROR_INVALID_ACL },
        { "D:(OA;;CR;ab721a53-1e2f-11d0-9819-00aa0040529;;WD)", 1, FALSE, ERROR_INVALID_ACL },
        { "D:(A;;GA;;;WD)junk", 1, TRUE }, { "D:NO_ACCESS_CONTROL(A;;GA;;;WD)", 1, FALSE, ERROR_INVALID_ACL },
        { "D:Q(A;;GA;;;WD)", 1, FALSE, ERROR_INVALID_ACL },
        { "O:SYO:BA", 1, FALSE, ERROR_INVALID_PARAMETER }, { "O:XX", 1, FALSE, ERROR_INVALID_SID }, { "O:WDX", 1, FALSE, ERROR_INVALID_SID },
        { "O:", 1, FALSE, ERROR_NONE_MAPPED }, { "X", 1, FALSE, ERROR_INVALID_PARAMETER }, { "o:SY", 1, FALSE, ERROR_INVALID_PARAMETER },
        { "O:SY G:BA", 1, TRUE },
    };
    for (int i = 0; i < (int)(sizeof cssd / sizeof *cssd); i++) {
        sd = NULL;
        SetLastError(0xdeadbeef);
        BOOL r = ConvertStringSecurityDescriptorToSecurityDescriptorA(cssd[i].s, cssd[i].rev, &sd, NULL);
        DWORD e = GetLastError();
        if (r != cssd[i].ret || (!r && e != cssd[i].err)) printf("  sddl %d '%s': %d %lu\n", i, cssd[i].s, r, e);
        CHECK(r == cssd[i].ret && (r || e == cssd[i].err));
        if (r && cssd[i].mask) {
            acl = (PACL)((BYTE *)sd + sizeof(SECURITY_DESCRIPTOR_RELATIVE));
            ace = (ACCESS_ALLOWED_ACE *)(acl + 1);
            CHECK(acl->AclRevision == ACL_REVISION && acl->AceCount == 1 && ace->Mask == cssd[i].mask);
        }
        if (r) LocalFree(sd);
    }
    /* NULL arguments */
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA(NULL, 1, &sd, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(NULL, 0xdeadbeef, &sd, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;ROB;;;WD)", 1, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the empty string: just the header */
    len = 0; CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"", 1, &sd, &len) && len == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    {
        SECURITY_DESCRIPTOR_RELATIVE *r = sd; CHECK(r->Revision == 1 && r->Control == SE_SELF_RELATIVE && !r->Owner && !r->Group && !r->Sacl && !r->Dacl);
        LocalFree(sd);
    }
    /* empty DACL and SACL */
    len = 0; CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:", 1, &sd, &len) && len == sizeof(SECURITY_DESCRIPTOR_RELATIVE) + sizeof(ACL));
    acl = (PACL)((BYTE *)sd + sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    CHECK(acl->AclRevision == ACL_REVISION && !acl->Sbz1 && acl->AclSize == sizeof(ACL) && !acl->AceCount && !acl->Sbz2);
    CHECK(GetSecurityDescriptorDacl(sd, &present, &acl, &def) && present && acl && !acl->AceCount);
    LocalFree(sd);
    len = 0; CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:", 1, &sd, &len) && len == sizeof(SECURITY_DESCRIPTOR_RELATIVE) + sizeof(ACL));
    CHECK(GetSecurityDescriptorSacl(sd, &present, &acl, &def) && present && acl && !acl->AceCount);
    LocalFree(sd);
    /* NO_ACCESS_CONTROL: present, but a NULL DACL (everyone may do anything) */
    CHECK((sd = sddl_sd("D:NO_ACCESS_CONTROL")) && GetSecurityDescriptorDacl(sd, &present, &acl, &def) && present && !acl);
    LocalFree(sd);
    /* a real descriptor: the deny ACE is there (bug: the fake returned a NULL DACL that grants everything) */
    CHECK((sd = sddl_sd("O:BAG:SYD:PAI(D;OICI;GA;;;WD)(A;;0x1200a9;;;BU)S:AI(AU;SA;KA;;;WD)")) != NULL);
    if (sd) {
        PSID owner, group; SECURITY_DESCRIPTOR_CONTROL ctl; DWORD rev;
        CHECK(GetSecurityDescriptorOwner(sd, &owner, &def) && !strcmp(sid_str(owner), "S-1-5-32-544"));
        CHECK(GetSecurityDescriptorGroup(sd, &group, &def) && !strcmp(sid_str(group), "S-1-5-18"));
        CHECK(GetSecurityDescriptorControl(sd, &ctl, &rev) && rev == 1);
        /* the S: flags go to the SACL bits (Wine sets the DACL bits for them) */
        CHECK(ctl == (SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT | SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_SACL_AUTO_INHERITED));
        CHECK(GetSecurityDescriptorDacl(sd, &present, &acl, &def) && present && acl && acl->AceCount == 2);
        CHECK(GetAce(acl, 0, (void **)&ace) && ace->Header.AceType == ACCESS_DENIED_ACE_TYPE && ace->Header.AceFlags == (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) &&
              ace->Mask == GENERIC_ALL && !strcmp(sid_str(&ace->SidStart), "S-1-1-0") && ace->Header.AceSize == 8 + 12);
        CHECK(GetAce(acl, 1, (void **)&ace) && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == 0x1200a9 && !strcmp(sid_str(&ace->SidStart), "S-1-5-32-545"));
        CHECK(GetSecurityDescriptorSacl(sd, &present, &acl, &def) && present && acl && acl->AceCount == 1);
        CHECK(GetAce(acl, 0, (void **)&ace) && ace->Header.AceType == SYSTEM_AUDIT_ACE_TYPE && ace->Header.AceFlags == SUCCESSFUL_ACCESS_ACE_FLAG && ace->Mask == KEY_ALL_ACCESS);
        CHECK(IsValidSecurityDescriptor(sd) && GetSecurityDescriptorLength(sd) == 20 + 16 + 12 + 8 + 20 + 24 + 8 + 20);
        LocalFree(sd);
    }
    /* object ACEs carry their GUIDs and need ACL_REVISION_DS */
    CHECK((sd = sddl_sd("D:(OA;CI;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)")) != NULL);
    if (sd) {
        CHECK(GetSecurityDescriptorDacl(sd, &present, &acl, &def) && acl && acl->AclRevision == ACL_REVISION_DS && acl->AceCount == 1);
        ACCESS_ALLOWED_OBJECT_ACE *oa = NULL;
        static const GUID want = { 0xab721a53, 0x1e2f, 0x11d0, { 0x98, 0x19, 0x00, 0xaa, 0x00, 0x40, 0x52, 0x9b } };
        CHECK(GetAce(acl, 0, (void **)&oa) && oa->Header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE && oa->Flags == ACE_OBJECT_TYPE_PRESENT &&
              !memcmp(&oa->ObjectType, &want, 16) && oa->Mask == ADS_RIGHT_DS_CONTROL_ACCESS && oa->Header.AceSize == 8 + 4 + 16 + 12);
        CHECK(!strcmp(sid_str((BYTE *)oa + 28), "S-1-1-0"));
        LocalFree(sd);
    }
    /* mandatory label */
    CHECK((sd = sddl_sd("S:(ML;;NW;;;LW)")) && GetSecurityDescriptorSacl(sd, &present, &acl, &def) && acl &&
          GetAce(acl, 0, (void **)&ace) && ace->Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE && ace->Mask == SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    LocalFree(sd);

    /* ---- descriptor -> string: canonical strings come back unchanged */
    static const char *const canon[] = {
        "O:BAG:SYD:PAI(D;OICI;GA;;;WD)(A;;0x1200a9;;;BU)S:AI(AU;SA;KA;;;WD)", "D:", "S:", "D:NO_ACCESS_CONTROL", "D:PNO_ACCESS_CONTROL",
        "O:S-1-5-21-93476-23408-4576G:S-1-5-21-93476-23408-513", "D:(A;;FA;;;SY)(A;;FR;;;BU)(A;;FX;;;BG)(A;;FW;;;IU)(A;;KR;;;AU)(A;;KW;;;OW)",
        "D:(A;NP;GAGXGWGR;;;SU)(A;IOID;CCDC;;;SU)(D;OICI;0xffffffff;;;S-1-5-21-93476-23408-4576)",
        "S:(AU;OICINPIOIDSAFA;CCDCLCSWRPRC;;;SU)(AU;NPSA;0x12019f;;;SU)", "S:P(AU;FA;GA;;;WD)", "S:ARAI", "D:AR",
        "D:(OA;CI;CR;ab721a53-1e2f-11d0-9819-00aa0040529b;;WD)(OD;;RPWP;;bf967aba-0de6-11d0-a285-00aa003049e2;PS)",
        "D:(OU;SA;WP;ab721a53-1e2f-11d0-9819-00aa0040529b;bf967aba-0de6-11d0-a285-00aa003049e2;AN)", "S:(ML;;NW;;;LW)", "S:(ML;;NRNWNX;;;HI)",
        "D:(A;;0x100000;;;S-1-0x123456789ABC-1)", "D:(A;;;;;WD)",
    };
    for (int i = 0; i < (int)(sizeof canon / sizeof *canon); i++) CHECK(sddl_roundtrip(canon[i]));
    /* from an absolute descriptor (Windows' own sequence) */
    {
        SECURITY_DESCRIPTOR desc; BYTE sb[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sb; BYTE aclbuf[512]; PSID psid, psid2;
        CHECK(InitializeSecurityDescriptor(&desc, SECURITY_DESCRIPTOR_REVISION));
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) && !strcmp(str, "") && len == 1); LocalFree(str);
        CHECK(CreateWellKnownSid(WinLocalSid, NULL, sb, &sl)); SetSecurityDescriptorOwner(&desc, sb, FALSE);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) && !strcmp(str, "O:S-1-2-0")); LocalFree(str);
        sl = sizeof sb; CHECK(CreateWellKnownSid(WinLocalSystemSid, NULL, sb, &sl)); SetSecurityDescriptorOwner(&desc, sb, TRUE);
        CHECK(ConvertStringSidToSidA("S-1-5-21-93476-23408-4576", &psid)); SetSecurityDescriptorGroup(&desc, psid, TRUE);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) && !strcmp(str, "O:SYG:S-1-5-21-93476-23408-4576")); LocalFree(str);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, GROUP_SECURITY_INFORMATION, &str, &len) && !strcmp(str, "G:S-1-5-21-93476-23408-4576")); LocalFree(str);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, 0, &str, &len) && !strcmp(str, "") && len == 1); LocalFree(str);
        acl = (PACL)aclbuf; CHECK(InitializeAcl(acl, sizeof aclbuf, ACL_REVISION)); SetSecurityDescriptorDacl(&desc, TRUE, acl, TRUE);
        CHECK(ConvertStringSidToSidA("S-1-5-6", &psid2));
        CHECK(AddAccessAllowedAceEx(acl, ACL_REVISION, NO_PROPAGATE_INHERIT_ACE, 0xf0000000, psid2));
        CHECK(AddAccessDeniedAceEx(acl, ACL_REVISION, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, 0xffffffff, psid));
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) &&
              !strcmp(str, "O:SYG:S-1-5-21-93476-23408-4576D:(A;NP;GAGXGWGR;;;SU)(D;OICI;0xffffffff;;;S-1-5-21-93476-23408-4576)") && len == strlen(str) + 1);
        LocalFree(str);
        /* W: Windows' size estimate in WCHARs, no terminator for an ACE-less string (Win11 26100) */
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(&desc, 1, OWNER_SECURITY_INFORMATION, &wstr, &len) && !wcscmp(wstr, L"O:SY") && len == 4); LocalFree(wstr);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(&desc, 1, OWNER_SECURITY_INFORMATION, &wstr, NULL) && !wcscmp(wstr, L"O:SY")); LocalFree(wstr);
        /* a present NULL DACL */
        SetSecurityDescriptorDacl(&desc, TRUE, NULL, FALSE);
        BYTE sacl[256]; PACL sa = (PACL)sacl; CHECK(InitializeAcl(sa, sizeof sacl, ACL_REVISION)); SetSecurityDescriptorSacl(&desc, TRUE, sa, FALSE);
        CHECK(AddAuditAccessAceEx(sa, ACL_REVISION, VALID_INHERIT_FLAGS, KEY_READ | KEY_WRITE, psid2, TRUE, TRUE));
        CHECK(AddAuditAccessAce(sa, ACL_REVISION, FILE_GENERIC_READ | FILE_GENERIC_WRITE, psid2, TRUE, FALSE));
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) &&
              !strcmp(str, "O:SYG:S-1-5-21-93476-23408-4576D:NO_ACCESS_CONTROLS:(AU;OICINPIOIDSAFA;CCDCLCSWRPRC;;;SU)(AU;SA;0x12019f;;;SU)"));
        LocalFree(str);
        /* misuse: bad revisions, NULL pointers, a corrupt ACL */
        SetLastError(0xdeadbeef); CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 2, all, &str, &len) && GetLastError() == ERROR_UNKNOWN_REVISION);
        SetLastError(0xdeadbeef); CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(NULL, 1, all, &str, &len) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorW(&desc, 1, all, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER);
        sa->AceCount = 3;   /* claims an ACE more than it has */
        str = (char *)0x1234; SetLastError(0xdeadbeef);
        CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) && GetLastError() == ERROR_INVALID_ACL && str == (char *)0x1234);
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, OWNER_SECURITY_INFORMATION, &str, &len) && !strcmp(str, "O:SY")); LocalFree(str);
        desc.Revision = 0; SetLastError(0xdeadbeef);
        CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(&desc, 1, all, &str, &len) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        LocalFree(psid); LocalFree(psid2);
    }
    /* the ACE helpers: a full ACL refuses another ACE */
    {
        BYTE small[8 + 8 + 12]; PACL a = (PACL)small; PSID wd; CHECK(ConvertStringSidToSidA("WD", &wd));
        CHECK(InitializeAcl(a, sizeof small, ACL_REVISION) && AddAuditAccessAce(a, ACL_REVISION, GENERIC_READ, wd, FALSE, TRUE));
        CHECK(GetAce(a, 0, (void **)&ace) && ace->Header.AceType == SYSTEM_AUDIT_ACE_TYPE && ace->Header.AceFlags == FAILED_ACCESS_ACE_FLAG);
        SetLastError(0xdeadbeef); CHECK(!AddAccessDeniedAceEx(a, ACL_REVISION, 0, GENERIC_READ, wd) && GetLastError() == ERROR_ALLOTTED_SPACE_EXCEEDED);
        SetLastError(0xdeadbeef); CHECK(!AddAuditAccessAceEx(a, ACL_REVISION, 0, GENERIC_READ, wd, TRUE, FALSE) && GetLastError() == ERROR_ALLOTTED_SPACE_EXCEEDED);
        CHECK(a->AceCount == 1);
        LocalFree(wd);
    }
}

/* ---- ETW controllers and consumers: Titania has no trace sessions. Bug: StartTrace, ControlTrace,
 * OpenTrace, ProcessTrace, ... (imported by CEF's libcef.dll and Chrome's elevated tracing service)
 * were unresolved imports that returned 0 = ERROR_SUCCESS without filling the session handle. */
static void test_etw(void)
{
    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } props;
    EVENT_TRACE_PROPERTIES *pp = &props.p, *arr[2] = { &props.p, &props.p };
    TRACEHANDLE h = 0x1234;
    ULONG n = 77;
    static const GUID prov = { 0x12345678, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    CHECK(sizeof(EVENT_TRACE_PROPERTIES) == 120);
    memset(&props, 0, sizeof props);
    props.p.Wnode.BufferSize = sizeof props; props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; props.p.LoggerNameOffset = sizeof props.p;
    /* StartTrace: argument checks, then real in-process session start/stop */
    CHECK(StartTraceW(NULL, L"TitaniaTest", pp) == ERROR_INVALID_PARAMETER);
    CHECK(StartTraceW(&h, NULL, pp) == ERROR_INVALID_PARAMETER && h == 0x1234);
    CHECK(StartTraceW(&h, L"", pp) == ERROR_INVALID_PARAMETER);
    CHECK(StartTraceW(&h, L"TitaniaTest", NULL) == ERROR_INVALID_PARAMETER);
    props.p.Wnode.BufferSize = sizeof props.p - 1;
    CHECK(StartTraceW(&h, L"TitaniaTest", pp) == ERROR_BAD_LENGTH && h == 0x1234);
    props.p.Wnode.BufferSize = sizeof props;
    CHECK(StartTraceW(&h, L"TitaniaTest", pp) == ERROR_SUCCESS && h != 0);
    CHECK(StopTraceW(h, NULL, pp) == ERROR_SUCCESS);
    h = 5;
    memset(&props, 0, sizeof props);
    props.p.Wnode.BufferSize = sizeof props; props.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; props.p.LoggerNameOffset = sizeof props.p;
    CHECK(StartTraceA(&h, "TitaniaTest", pp) == ERROR_SUCCESS && h != 0);
    CHECK(StopTraceA(h, NULL, pp) == ERROR_SUCCESS);
    h = 0;
    /* controlling a session: none exists under any name or handle */
    CHECK(ControlTraceW(0, L"NT Kernel Logger", pp, EVENT_TRACE_CONTROL_QUERY) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(ControlTraceA(0, "TitaniaTest", pp, EVENT_TRACE_CONTROL_STOP) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(ControlTraceW(42, NULL, pp, EVENT_TRACE_CONTROL_FLUSH) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(ControlTraceW(0, NULL, pp, EVENT_TRACE_CONTROL_QUERY) == ERROR_INVALID_PARAMETER);
    CHECK(ControlTraceW(0, L"TitaniaTest", pp, 99) == ERROR_INVALID_PARAMETER);
    CHECK(ControlTraceW(0, L"TitaniaTest", NULL, EVENT_TRACE_CONTROL_QUERY) == ERROR_INVALID_PARAMETER);
    props.p.Wnode.BufferSize = 16;
    CHECK(ControlTraceW(0, L"TitaniaTest", pp, EVENT_TRACE_CONTROL_QUERY) == ERROR_BAD_LENGTH);
    props.p.Wnode.BufferSize = sizeof props;
    CHECK(QueryTraceW(0, L"TitaniaTest", pp) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(StopTraceW(0, L"TitaniaTest", pp) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(StopTraceA(0, "TitaniaTest", pp) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(FlushTraceW(0, L"TitaniaTest", pp) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(UpdateTraceW(0, L"TitaniaTest", pp) == ERROR_WMI_INSTANCE_NOT_FOUND);
    /* QueryAllTraces lists the seeded system session (EventLog-System) */
    CHECK(QueryAllTracesW(arr, 2, &n) == ERROR_SUCCESS && n == 1);
    n = 77; CHECK(QueryAllTracesA(arr, 1, &n) == ERROR_SUCCESS && n == 1);
    CHECK(QueryAllTracesW(arr, 0, &n) == ERROR_MORE_DATA && n == 1);
    CHECK(QueryAllTracesW(NULL, 2, &n) == ERROR_INVALID_PARAMETER);
    CHECK(QueryAllTracesW(arr, 2, NULL) == ERROR_INVALID_PARAMETER);
    arr[1] = NULL; CHECK(QueryAllTracesW(arr, 2, &n) == ERROR_INVALID_PARAMETER);
    /* enabling a provider into a session that cannot exist */
    CHECK(EnableTraceEx2(1, &prov, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(EnableTraceEx2(0, &prov, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EnableTraceEx2(1, NULL, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EnableTraceEx2(1, &prov, 9, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EnableTrace(TRUE, 0, TRACE_LEVEL_VERBOSE, &prov, 1) == ERROR_INVALID_HANDLE);
    CHECK(EnableTrace(5, 0, TRACE_LEVEL_VERBOSE, &prov, 1) == ERROR_INVALID_PARAMETER);
    CHECK(EnableTraceEx(&prov, NULL, 1, 1, TRACE_LEVEL_VERBOSE, 0, 0, 0, NULL) == ERROR_INVALID_HANDLE);
    /* consumers: a real-time session that does not exist, a log file that does not exist */
    /* Win11 26100 (S147-RP-08): MSVC <evntrace.h> INVALID_PROCESSTRACE_HANDLE is (TRACEHANDLE)(ULONG_PTR)-1
     * (0x00000000FFFFFFFF on i386, ~0ULL on x64); MinGW GCC sign-extends (void*)-1 to ~0ULL on i386. */
    const TRACEHANDLE inv_pt = (TRACEHANDLE)(ULONG_PTR)-1;
    EVENT_TRACE_LOGFILEW lf; memset(&lf, 0, sizeof lf);
    lf.LoggerName = (WCHAR *)L"TitaniaTest"; lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    SetLastError(0xdeadbeef);
    CHECK(OpenTraceW(&lf) == inv_pt && GetLastError() == ERROR_WMI_INSTANCE_NOT_FOUND);
    memset(&lf, 0, sizeof lf); lf.LogFileName = (WCHAR *)L"C:\\no\\such\\trace.etl";
    SetLastError(0xdeadbeef);
    CHECK(OpenTraceW(&lf) == inv_pt && GetLastError() == ERROR_FILE_NOT_FOUND);
    memset(&lf, 0, sizeof lf);
    SetLastError(0xdeadbeef); CHECK(OpenTraceW(&lf) == inv_pt && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(OpenTraceW(NULL) == inv_pt && GetLastError() == ERROR_INVALID_PARAMETER);
    EVENT_TRACE_LOGFILEA lfa; memset(&lfa, 0, sizeof lfa); lfa.LogFileName = (char *)"C:\\no\\such\\trace.etl";
    SetLastError(0xdeadbeef); CHECK(OpenTraceA(&lfa) == inv_pt && GetLastError() == ERROR_FILE_NOT_FOUND);
    h = 1;
    CHECK(ProcessTrace(&h, 1, NULL, NULL) == ERROR_INVALID_HANDLE);
    CHECK(ProcessTrace(NULL, 1, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(ProcessTrace(&h, 0, NULL, NULL) == ERROR_BAD_LENGTH);   /* HandleCount: documented, before the array */
    CHECK(ProcessTrace(NULL, 0, NULL, NULL) == ERROR_BAD_LENGTH);
    CHECK(ProcessTrace(&h, 65, NULL, NULL) == ERROR_BAD_LENGTH);
    CHECK(CloseTrace(1) == ERROR_INVALID_HANDLE);
    CHECK(CloseTrace(INVALID_PROCESSTRACE_HANDLE) == ERROR_INVALID_HANDLE);
    ULONG v = 0;
    CHECK(TraceSetInformation(1, TraceGuidQueryList, &v, sizeof v) == ERROR_INVALID_HANDLE);
    CHECK(TraceSetInformation(1, TraceGuidQueryList, NULL, 4) == ERROR_INVALID_PARAMETER);
    CHECK(TraceQueryInformation(1, TraceGuidQueryList, &v, sizeof v, &n) == ERROR_NOT_SUPPORTED);
    /* WPP: no logger handle is ever enabled */
    CHECK(TraceMessage(1, TRACE_MESSAGE_SEQUENCE, &prov, 1, NULL) == ERROR_INVALID_HANDLE);
    CHECK(GetTraceLoggerHandle(NULL) == (TRACEHANDLE)(LONG_PTR)INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
}

/* ---- file and kernel-object security, effective rights, account domains, hardware profile, shutdown */
static BOOL set_priv(const WCHAR *name, BOOL on)
{
    HANDLE tok; TOKEN_PRIVILEGES tp = { 1 };
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return FALSE;
    LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid);
    tp.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0;
    BOOL r = AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return r;
}
/* the SDDL of a self-relative descriptor's parts */
static const char *sd_str(PSECURITY_DESCRIPTOR sd, SECURITY_INFORMATION what)
{
    static char b[512]; char *s = NULL; b[0] = 0;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, what, &s, NULL)) { snprintf(b, sizeof b, "%s", s); LocalFree(s); }
    else snprintf(b, sizeof b, "<error %lu>", GetLastError());
    return b;
}
static const char *file_sd_str(const char *path, SECURITY_INFORMATION what)
{
    static char b[512]; BYTE buf[1024]; DWORD need = 0;
    if (!GetFileSecurityA(path, what, buf, sizeof buf, &need)) { snprintf(b, sizeof b, "<error %lu>", GetLastError()); return b; }
    snprintf(b, sizeof b, "%s", sd_str(buf, what));
    return b;
}
static void test_object_security(void)
{
    char dir[MAX_PATH], path[MAX_PATH], me[128], want[256];
    PSECURITY_DESCRIPTOR sd; BYTE buf[1024]; DWORD need;
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
    {
        HANDLE tok; BYTE tu[256]; DWORD l;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, tu, sizeof tu, &l));
        CloseHandle(tok);
        strcpy(me, sid_str(((TOKEN_USER *)tu)->User.Sid));
    }
    GetTempPathA(MAX_PATH, dir);
    sprintf(path, "%stitania_sd_%lu.txt", dir, GetCurrentProcessId());
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CloseHandle(f);

    /* defaults: the user owns it, the DACL a user profile passes on (round 2; was a NULL DACL); only
     * the parts asked for (bug: the owner and the DACL came back whatever was asked) */
    sprintf(want, "O:%sD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;%s)", me, me);
    CHECK(!strcmp(file_sd_str(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), want));
    CHECK(!strcmp(file_sd_str(path, 0), ""));
    CHECK(GetFileSecurityA(path, 0, buf, sizeof buf, &need) && need == sizeof(SECURITY_DESCRIPTOR_RELATIVE));
    sprintf(want, "%s", me); *strrchr(want, '-') = 0; strcat(want, "-513");
    CHECK(!strncmp(file_sd_str(path, GROUP_SECURITY_INFORMATION), "G:", 2) && !strcmp(file_sd_str(path, GROUP_SECURITY_INFORMATION) + 2, want));
    /* SetFileSecurity keeps the DACL (bug: it was accepted and dropped) */
    CHECK((sd = sddl_sd("O:BAD:P(A;OICI;FA;;;SY)(D;;FW;;;WD)")) != NULL);
    CHECK(SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd));
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:P(A;OICI;FA;;;SY)(D;;FW;;;WD)"));
    sprintf(want, "O:%sD:P(A;OICI;FA;;;SY)(D;;FW;;;WD)", me);   /* the owner was not part of the call */
    CHECK(!strcmp(file_sd_str(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), want));
    /* Administrators as owner: what an elevated administrator may give; UAC's filtered token may not.
     * Win11 DACL enforcement requires WRITE_OWNER (not implicit to owner), so temporarily clear the
     * SY-only DACL via owner's implicit WRITE_DAC before testing OWNER_SECURITY_INFORMATION, then restore it. */
    CHECK(SetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    if (uac) { SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, OWNER_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_INVALID_OWNER); }
    else CHECK(SetFileSecurityA(path, OWNER_SECURITY_INFORMATION, sd));
    CHECK(SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd));
    sprintf(want, "O:%sD:P(A;OICI;FA;;;SY)(D;;FW;;;WD)", uac ? me : "BA");
    CHECK(!strcmp(file_sd_str(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), want));
    LocalFree(sd);
    /* GetNamedSecurityInfo, and a handle's GetSecurityInfo/GetKernelObjectSecurity, see the same descriptor */
    {
        PSID owner = NULL; PACL dacl = NULL; PSECURITY_DESCRIPTOR nsd = NULL;
        CHECK(GetNamedSecurityInfoA(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &dacl, NULL, &nsd) == ERROR_SUCCESS);
        CHECK(owner && !strcmp(sid_str(owner), uac ? me : "S-1-5-32-544") && dacl && dacl->AceCount == 2);
        LocalFree(nsd);
        /* DACL only grants SYSTEM; Win11 denies GENERIC_READ but grants owner implicit READ_CONTROL|WRITE_DAC.
         * Also verify INVALID_HANDLE_VALUE ((HANDLE)-1) is rejected for SE_FILE_OBJECT (never aliases GetCurrentProcess). */
        SetLastError(0xdeadbeef);
        CHECK(CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(GetSecurityInfo(INVALID_HANDLE_VALUE, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &nsd) == ERROR_INVALID_HANDLE);
        CHECK(SetSecurityInfo(INVALID_HANDLE_VALUE, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_INVALID_HANDLE);
        f = CreateFileA(path, READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        nsd = NULL; dacl = NULL;
        CHECK(GetSecurityInfo(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &nsd) == ERROR_SUCCESS && dacl && dacl->AceCount == 2);
        LocalFree(nsd);
        CHECK(GetKernelObjectSecurity(f, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && !strcmp(sd_str(buf, DACL_SECURITY_INFORMATION), "D:P(A;OICI;FA;;;SY)(D;;FW;;;WD)"));
        /* SetSecurityInfo on the handle: clear to NULL DACL first (so WRITE_OWNER can be opened under Win11 DACL enforcement), then group & protected/unprotected DACLs */
        CHECK(SetSecurityInfo(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:NO_ACCESS_CONTROL"));
        CloseHandle(f);
        f = CreateFileA(path, GENERIC_READ | WRITE_DAC | WRITE_OWNER | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        PSID ba = NULL; CHECK(ConvertStringSidToSidA("BA", &ba));
        CHECK(SetSecurityInfo(f, SE_FILE_OBJECT, GROUP_SECURITY_INFORMATION, NULL, ba, NULL, NULL) == ERROR_SUCCESS);
        CHECK(!strcmp(file_sd_str(path, GROUP_SECURITY_INFORMATION), "G:BA"));
        CHECK((sd = sddl_sd("D:(A;;FR;;;WD)")) != NULL);
        PACL d2 = NULL; BOOL pr, df; GetSecurityDescriptorDacl(sd, &pr, &d2, &df);
        CHECK(SetSecurityInfo(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, d2, NULL) == ERROR_SUCCESS);
        CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:PAI(A;;FR;;;WD)"));
        /* SetKernelObjectSecurity on the file handle */
        LocalFree(sd); CHECK((sd = sddl_sd("D:(A;;FA;;;BU)")) != NULL);
        CHECK(SetKernelObjectSecurity(f, DACL_SECURITY_INFORMATION, sd));
        CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:(A;;FA;;;BU)"));
        LocalFree(sd); LocalFree(ba);
        CloseHandle(f);
    }
    /* misuse */
    CHECK((sd = sddl_sd("D:(A;;FA;;;WD)")) != NULL);
    char missing[MAX_PATH]; sprintf(missing, "%sno_such_titania_file", dir);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(missing, DACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_FILE_NOT_FOUND);
    sprintf(missing, "%sno_such_titania_dir\\file", dir);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(missing, DACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!GetFileSecurityA(missing, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityW(L"C:\\no\\such\\file", DACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_PATH_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, DACL_SECURITY_INFORMATION, NULL) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, OWNER_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, GROUP_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
    {
        SECURITY_DESCRIPTOR bad; InitializeSecurityDescriptor(&bad, 1); bad.Revision = 7;
        SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, DACL_SECURITY_INFORMATION, &bad) && GetLastError() == ERROR_UNKNOWN_REVISION);
        BYTE aclb[64]; PACL a = (PACL)aclb; InitializeAcl(a, sizeof aclb, ACL_REVISION); a->AceCount = 1;   /* an ACE that is not there */
        InitializeSecurityDescriptor(&bad, 1); SetSecurityDescriptorDacl(&bad, TRUE, a, FALSE);
        SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, DACL_SECURITY_INFORMATION, &bad) && GetLastError() == ERROR_INVALID_ACL);   /* a bad ACL: ERROR_INVALID_ACL (review of round 2) */
    }
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:(A;;FA;;;BU)"));   /* the failures changed nothing */
    /* the SACL needs SeSecurityPrivilege enabled (held only when elevated) */
    LocalFree(sd); CHECK((sd = sddl_sd("S:(AU;FA;FW;;;WD)")) != NULL);
    set_priv(L"SeSecurityPrivilege", FALSE);
    SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(path, SACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    SetLastError(0xdeadbeef); CHECK(!GetFileSecurityA(path, SACL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    CHECK(GetNamedSecurityInfoA(path, SE_FILE_OBJECT, SACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_PRIVILEGE_NOT_HELD || uac == 2);
    if (!uac) {
        CHECK(set_priv(L"SeSecurityPrivilege", TRUE));
        PSECURITY_DESCRIPTOR s2 = sddl_sd("S:(AU;FA;FW;;;WD)");
        CHECK(SetFileSecurityA(path, SACL_SECURITY_INFORMATION, s2));
        CHECK(!strcmp(file_sd_str(path, SACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "D:(A;;FA;;;BU)S:(AU;FA;FW;;;WD)"));
        LocalFree(s2);
        set_priv(L"SeSecurityPrivilege", FALSE);
    }
    else CHECK(!set_priv(L"SeSecurityPrivilege", TRUE));
    LocalFree(sd);
    /* buffer sizes */
    need = 0; SetLastError(0xdeadbeef);
    CHECK(!GetFileSecurityA(path, DACL_SECURITY_INFORMATION, buf, 10, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 20 + 8 + 8 + 16);
    CHECK(GetFileSecurityA(path, DACL_SECURITY_INFORMATION, buf, need, &need) && need == 52);
    /* GetNamedSecurityInfo looks at the name (bug: a missing file gave the defaults) */
    sprintf(missing, "%sno_such_titania_file", dir);
    CHECK(GetNamedSecurityInfoA(missing, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_FILE_NOT_FOUND);
    CHECK(GetNamedSecurityInfoW(NULL, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_INVALID_PARAMETER);
    CHECK(SetNamedSecurityInfoA(missing, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND);
    CHECK(SetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:NO_ACCESS_CONTROL"));
    CHECK(DeleteFileA(path));

    /* kernel objects: the defaults; invalid handles fail (bug: SetKernelObjectSecurity said TRUE for anything) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_sec_kobj_ev1");
        CHECK(GetKernelObjectSecurity(ev, OWNER_SECURITY_INFORMATION, buf, sizeof buf, &need));
        sprintf(want, "O:%s", uac ? me : "BA"); CHECK(!strcmp(sd_str(buf, OWNER_SECURITY_INFORMATION), want));
        need = 0; SetLastError(0xdeadbeef);
        CHECK(!GetKernelObjectSecurity(ev, OWNER_SECURITY_INFORMATION, buf, 8, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 20 + (uac ? 28u : 16u));
        SetLastError(0xdeadbeef); CHECK(!GetKernelObjectSecurity((HANDLE)0xdead0, OWNER_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(GetKernelObjectSecurity(GetCurrentProcess(), OWNER_SECURITY_INFORMATION, buf, sizeof buf, &need));
        sd = sddl_sd("D:(A;;GA;;;WD)");
        CHECK(SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, sd));
        SetLastError(0xdeadbeef); CHECK(!SetKernelObjectSecurity((HANDLE)0xdead0, DACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, NULL) && GetLastError() == ERROR_NOACCESS /* recorded: sweep166 */);
        CloseHandle(ev);
        SetLastError(0xdeadbeef); CHECK(!SetKernelObjectSecurity(ev, DACL_SECURITY_INFORMATION, sd) && GetLastError() == ERROR_INVALID_HANDLE);   /* closed */
        LocalFree(sd);
        CHECK(GetSecurityInfo(NULL, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_INVALID_HANDLE);
        /* window stations and desktops are user32 handles; Chromium's sandbox asks for their security */
        CHECK(GetKernelObjectSecurity(GetThreadDesktop(GetCurrentThreadId()), DACL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        sd = NULL; CHECK(GetSecurityInfo(GetProcessWindowStation(), SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd) == ERROR_SUCCESS && sd);
        LocalFree(sd);
    }

    /* SetEntriesInAclA: names converted */
    {
        EXPLICIT_ACCESS_A ea; PACL out = NULL;
        BuildExplicitAccessWithNameA(&ea, (char *)"CURRENT_USER", GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
        CHECK(SetEntriesInAclA(1, &ea, NULL, &out) == ERROR_SUCCESS && out && out->AceCount == 1);
        ACCESS_ALLOWED_ACE *ace = NULL;
        CHECK(GetAce(out, 0, (void **)&ace) && ace->Mask == GENERIC_READ && !strcmp(sid_str(&ace->SidStart), me));
        LocalFree(out); out = NULL;
        BuildExplicitAccessWithNameA(&ea, (char *)"Administrators", GENERIC_ALL, DENY_ACCESS, NO_INHERITANCE);
        CHECK(SetEntriesInAclA(1, &ea, NULL, &out) == ERROR_SUCCESS && out && GetAce(out, 0, (void **)&ace) && ace->Header.AceType == ACCESS_DENIED_ACE_TYPE &&
              !strcmp(sid_str(&ace->SidStart), "S-1-5-32-544"));
        LocalFree(out); out = NULL;
        BuildExplicitAccessWithNameA(&ea, (char *)"NoSuchTitaniaAccount", GENERIC_ALL, GRANT_ACCESS, NO_INHERITANCE);
        CHECK(SetEntriesInAclA(1, &ea, NULL, &out) == ERROR_NONE_MAPPED && !out);
        CHECK(SetEntriesInAclA(1, NULL, NULL, &out) == ERROR_INVALID_PARAMETER);
        CHECK(SetEntriesInAclA(0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    }
    /* GetEffectiveRightsFromAcl */
    {
        TRUSTEE_W cu; BuildTrusteeWithNameW(&cu, (WCHAR *)L"CURRENT_USER");
        ACCESS_MASK m = 0xdeadbeef; BOOL pr, df; PACL a;
        sd = sddl_sd("D:(D;;FW;;;WD)(A;;FA;;;WD)"); GetSecurityDescriptorDacl(sd, &pr, &a, &df);
        CHECK(GetEffectiveRightsFromAclW(a, &cu, &m) == ERROR_SUCCESS && m == (FILE_ALL_ACCESS & ~FILE_GENERIC_WRITE));
        LocalFree(sd);
        /* allowed before denied stays allowed; inherit-only ACEs do not count; groups of the token count */
        sd = sddl_sd("D:(A;;FR;;;BU)(D;;FA;;;BU)(A;IO;FA;;;WD)"); GetSecurityDescriptorDacl(sd, &pr, &a, &df);
        CHECK(GetEffectiveRightsFromAclW(a, &cu, &m) == ERROR_SUCCESS && m == FILE_GENERIC_READ);
        /* another SID: only its own ACEs and Everyone's */
        PSID other = NULL; CHECK(ConvertStringSidToSidA("S-1-5-21-1-2-3-1234", &other));
        TRUSTEE_W ot; BuildTrusteeWithSidW(&ot, other);
        CHECK(GetEffectiveRightsFromAclW(a, &ot, &m) == ERROR_SUCCESS && m == 0);
        LocalFree(sd);
        sd = sddl_sd("D:(A;;FX;;;WD)(A;;0x10;;;S-1-5-21-1-2-3-1234)"); GetSecurityDescriptorDacl(sd, &pr, &a, &df);
        CHECK(GetEffectiveRightsFromAclW(a, &ot, &m) == ERROR_SUCCESS && m == (FILE_GENERIC_EXECUTE | 0x10));
        /* the A form */
        TRUSTEE_A cua; BuildTrusteeWithNameA(&cua, (char *)"CURRENT_USER");
        CHECK(GetEffectiveRightsFromAclA(a, &cua, &m) == ERROR_SUCCESS && m == FILE_GENERIC_EXECUTE);
        /* a NULL DACL grants everything; misuse */
        CHECK(GetEffectiveRightsFromAclW(NULL, &cu, &m) == ERROR_SUCCESS && (m & FILE_ALL_ACCESS) == FILE_ALL_ACCESS);
        CHECK(GetEffectiveRightsFromAclW(a, &cu, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(GetEffectiveRightsFromAclW(a, NULL, &m) == ERROR_INVALID_PARAMETER);
        TRUSTEE_W nm; BuildTrusteeWithNameW(&nm, (WCHAR *)L"NoSuchTitaniaAccount");
        CHECK(GetEffectiveRightsFromAclW(a, &nm, &m) == ERROR_NONE_MAPPED);
        BYTE badacl[16]; PACL ba = (PACL)badacl; InitializeAcl(ba, sizeof badacl, ACL_REVISION); ba->AceCount = 2;
        CHECK(GetEffectiveRightsFromAclW(ba, &cu, &m) == ERROR_INVALID_ACL);
        LocalFree(sd); LocalFree(other);
    }
    /* GetWindowsAccountDomainSid */
    {
        PSID u = NULL, sy = NULL; BYTE d[SECURITY_MAX_SID_SIZE]; DWORD dl = 0;
        CHECK(ConvertStringSidToSidA(me, &u) && ConvertStringSidToSidA("SY", &sy));
        SetLastError(0xdeadbeef);
        CHECK(!GetWindowsAccountDomainSid(u, NULL, &dl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && dl == 24);
        sprintf(want, "%s", me); *strrchr(want, '-') = 0;
        CHECK(GetWindowsAccountDomainSid(u, d, &dl) && dl == 24 && !strcmp(sid_str(d), want));
        dl = sizeof d; SetLastError(0xdeadbeef); CHECK(!GetWindowsAccountDomainSid(sy, d, &dl) && GetLastError() == ERROR_NON_ACCOUNT_SID);
        SetLastError(0xdeadbeef); CHECK(!GetWindowsAccountDomainSid(u, d, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE bad[12] = { 3, 1 }; dl = sizeof d;
        SetLastError(0xdeadbeef); CHECK(!GetWindowsAccountDomainSid(bad, d, &dl) && GetLastError() == ERROR_INVALID_SID);
        LocalFree(u); LocalFree(sy);
    }
    /* GetCurrentHwProfile: a stable GUID and a name */
    {
        HW_PROFILE_INFOW w, w2; HW_PROFILE_INFOA a;
        CHECK(GetCurrentHwProfileW(&w) && GetCurrentHwProfileW(&w2) && !memcmp(&w, &w2, sizeof w));
        CHECK(wcslen(w.szHwProfileGuid) == 38 && w.szHwProfileGuid[0] == '{' && w.szHwProfileGuid[37] == '}' && w.szHwProfileGuid[9] == '-' &&
              w.szHwProfileGuid[14] == '-' && w.szHwProfileGuid[19] == '-' && w.szHwProfileGuid[24] == '-' && w.szHwProfileName[0]);
        CHECK(w.dwDockInfo == DOCKINFO_DOCKED);
        CHECK(GetCurrentHwProfileA(&a) && a.dwDockInfo == w.dwDockInfo && strlen(a.szHwProfileGuid) == 38);
        for (int i = 0; i < 38; i++) CHECK(a.szHwProfileGuid[i] == (char)w.szHwProfileGuid[i]);
        SetLastError(0xdeadbeef); CHECK(!GetCurrentHwProfileW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!GetCurrentHwProfileA(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* shutdown: refused without the privilege, not supported with it */
    {
        CHECK(set_priv(L"SeShutdownPrivilege", FALSE));
        SetLastError(0xdeadbeef); CHECK(!InitiateSystemShutdownExW(NULL, NULL, 0, FALSE, TRUE, SHTDN_REASON_MAJOR_APPLICATION) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
        CHECK(InitiateShutdownW(NULL, NULL, 0, SHUTDOWN_RESTART, 0) == ERROR_PRIVILEGE_NOT_HELD);
        CHECK(set_priv(L"SeShutdownPrivilege", TRUE));
        SetLastError(0xdeadbeef); CHECK(!InitiateSystemShutdownExW(NULL, NULL, 0, FALSE, TRUE, 0) && GetLastError() == ERROR_NOT_SUPPORTED);
        SetLastError(0xdeadbeef); CHECK(!InitiateSystemShutdownA(NULL, NULL, 30, TRUE, FALSE) && GetLastError() == ERROR_NOT_SUPPORTED);
        SetLastError(0xdeadbeef); CHECK(!InitiateSystemShutdownExW((WCHAR *)L"\\\\otherpc", NULL, 0, FALSE, TRUE, 0) && GetLastError() == ERROR_BAD_NETPATH);
        SetLastError(0xdeadbeef); CHECK(!AbortSystemShutdownW(NULL) && GetLastError() == ERROR_NO_SHUTDOWN_IN_PROGRESS);
    }
}

/* ---- impersonation: a thread's own token. Bug: ImpersonateSelf, SetThreadToken, ImpersonateLoggedOnUser,
 * ImpersonateAnonymousToken and ImpersonateNamedPipeClient said TRUE and changed nothing, so the common
 * "ImpersonateSelf, OpenThreadToken, AdjustTokenPrivileges, RevertToSelf" got ERROR_NO_TOKEN. */
static DWORD tok_dword(HANDLE t, TOKEN_INFORMATION_CLASS c) { DWORD v = 0xdeadbeef, l; if (!GetTokenInformation(t, c, &v, sizeof v, &l)) return 0xffffffff; return v; }
static HANDLE imp_ready, imp_go;
static volatile LONG imp_thread_result;
static DWORD WINAPI imp_thread(void *arg)
{
    (void)arg;
    HANDLE t = NULL;
    LONG r = 0;
    /* the other thread's impersonation does not show here */
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN) r |= 1;
    if (ImpersonateSelf(SecurityIdentification) && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) { r |= 2; if (tok_dword(t, TokenImpersonationLevel) == SecurityIdentification) r |= 4; CloseHandle(t); }
    RevertToSelf();
    SetEvent(imp_ready);
    WaitForSingleObject(imp_go, 5000);
    /* the main thread gave this one a token with SetThreadToken */
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) { r |= 8; if (tok_dword(t, TokenImpersonationLevel) == SecurityDelegation) r |= 16; CloseHandle(t); }
    imp_thread_result = r;
    return 0;
}
static void test_impersonation(void)
{
    HANDLE const failed_out = (HANDLE)(ULONG_PTR)(sizeof(void *) == 8 ? 0x1234 : 0);   /* (sweep192 q1440.token.OpenThreadToken.own_thread) */
    HANDLE t = (HANDLE)0x1234, proc, imp, imp2, prim;
    char me[128];
    BYTE buf[256]; DWORD l;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    CHECK(GetTokenInformation(proc, TokenUser, buf, sizeof buf, &l)); strcpy(me, sid_str(((TOKEN_USER *)buf)->User.Sid));
    CHECK(tok_dword(proc, TokenType) == TokenPrimary);
    SetLastError(0xdeadbeef); CHECK(!GetTokenInformation(proc, TokenImpersonationLevel, buf, sizeof buf, &l) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* not impersonating */
    SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN && t == failed_out);
    SetLastError(0xdeadbeef); CHECK(!GetTokenInformation((HANDLE)(LONG_PTR)-5 /* GetCurrentThreadToken */, TokenType, buf, sizeof buf, &l) && GetLastError() == ERROR_NO_TOKEN);
    CHECK(tok_dword((HANDLE)(LONG_PTR)-6 /* GetCurrentThreadEffectiveToken */, TokenType) == TokenPrimary);
    /* ImpersonateSelf: the thread gets an impersonation token of the user */
    CHECK(ImpersonateSelf(SecurityImpersonation));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, TRUE, &t) && t);
    CHECK(tok_dword(t, TokenType) == TokenImpersonation && tok_dword(t, TokenImpersonationLevel) == SecurityImpersonation);
    CHECK(GetTokenInformation(t, TokenUser, buf, sizeof buf, &l) && !strcmp(sid_str(((TOKEN_USER *)buf)->User.Sid), me));
    {
        TOKEN_STATISTICS st; CHECK(GetTokenInformation(t, TokenStatistics, &st, sizeof st, &l) && st.TokenType == TokenImpersonation && st.ImpersonationLevel == SecurityImpersonation);
        TOKEN_PRIVILEGES tp = { 1 }; LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid); tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
        PSID bu = NULL; BOOL member = FALSE; CHECK(ConvertStringSidToSidA("BU", &bu));
        CHECK(CheckTokenMembership(t, bu, &member) && member);
        CHECK(CheckTokenMembership(NULL, bu, &member) && member);
        /* a primary token is no impersonation token */
        SetLastError(0xdeadbeef); CHECK(!CheckTokenMembership(proc, bu, &member) && GetLastError() == ERROR_NO_IMPERSONATION_TOKEN);
        SetLastError(0xdeadbeef); CHECK(!CheckTokenMembership((HANDLE)0xdead0, bu, &member) && GetLastError() == ERROR_INVALID_HANDLE);
        /* CheckTokenMembershipEx (kernelbase and kernel32: recorded, q1440_exports_x64/x86.tsv). Bug: it was missing, and on i386 the import stub returned without
         * popping its 16 argument bytes (GameInputRedist.dll crashed); the esp check pins the stdcall cleanup */
        BOOL (WINAPI *ctm_ex)(HANDLE, PSID, DWORD, BOOL *) = (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "CheckTokenMembershipEx");
        CHECK(ctm_ex && GetProcAddress(GetModuleHandleA("kernel32.dll"), "CheckTokenMembershipEx"));
        /* nor advapi32 (review 146 L6; bug: its table listed it); the API set has it */
        CHECK(!GetProcAddress(LoadLibraryA("advapi32.dll"), "CheckTokenMembershipEx"));
        HMODULE secbase = LoadLibraryA("api-ms-win-security-base-l1-2-0.dll");
        CHECK(secbase && GetProcAddress(secbase, "CheckTokenMembershipEx") == (FARPROC)ctm_ex);
        if (ctm_ex) {
            member = FALSE; CHECK(ctm_ex(t, bu, 0, &member) && member);
            member = FALSE; CHECK(ctm_ex(NULL, bu, 1 /* CTMF_INCLUDE_APPCONTAINER */, &member) && member);
            member = FALSE; CHECK(ctm_ex(t, bu, 3 /* | CTMF_INCLUDE_LPAC */, &member) && member);
            PSID sys = NULL; CHECK(ConvertStringSidToSidA("SY", &sys));
            member = TRUE; CHECK(ctm_ex(t, sys, 0, &member) && !member);
            LocalFree(sys);
            member = TRUE; SetLastError(0xdeadbeef); CHECK(!ctm_ex(t, bu, 4, &member) && GetLastError() == ERROR_INVALID_PARAMETER && !member);
            SetLastError(0xdeadbeef); CHECK(!ctm_ex(proc, bu, 0, &member) && GetLastError() == ERROR_NO_IMPERSONATION_TOKEN);
            SetLastError(0xdeadbeef); CHECK(!ctm_ex((HANDLE)0xdead0, bu, 0, &member) && GetLastError() == ERROR_INVALID_HANDLE);
            SetLastError(0xdeadbeef); CHECK(!ctm_ex(t, bu, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifndef _WIN64
            void *esp0, *esp1;
            __asm__ volatile("movl %%esp, %0" : "=r"(esp0));
            for (int i = 0; i < 4; i++) ctm_ex(t, bu, 0, &member);
            __asm__ volatile("movl %%esp, %0" : "=r"(esp1));
            CHECK(esp0 == esp1);
#endif
        }
        LocalFree(bu);
    }
    CHECK(tok_dword((HANDLE)(LONG_PTR)-5, TokenType) == TokenImpersonation && tok_dword((HANDLE)(LONG_PTR)-6, TokenType) == TokenImpersonation);
    CloseHandle(t);
    CHECK(RevertToSelf());
    SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &t) && GetLastError() == ERROR_NO_TOKEN);
    CHECK(RevertToSelf());   /* twice is fine */
    /* levels */
    SetLastError(0xdeadbeef); CHECK(!ImpersonateSelf((SECURITY_IMPERSONATION_LEVEL)7) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
    CHECK(ImpersonateSelf(SecurityAnonymous));
    SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_CANT_OPEN_ANONYMOUS);
    CHECK(RevertToSelf());
    /* DuplicateToken(Ex) */
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &imp));
    CHECK(tok_dword(imp, TokenType) == TokenImpersonation && tok_dword(imp, TokenImpersonationLevel) == SecurityIdentification);
    SetLastError(0xdeadbeef); CHECK(!DuplicateTokenEx(imp, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &prim) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
    SetLastError(0xdeadbeef); CHECK(!DuplicateTokenEx(imp, TOKEN_ALL_ACCESS, NULL, SecurityDelegation, TokenImpersonation, &imp2) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
    SetLastError(0xdeadbeef); CHECK(!DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, (TOKEN_TYPE)5, &imp2) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, (SECURITY_IMPERSONATION_LEVEL)9, TokenImpersonation, &imp2) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &prim) && tok_dword(prim, TokenType) == TokenPrimary);
    CHECK(DuplicateToken(proc, SecurityDelegation, &imp2) && tok_dword(imp2, TokenImpersonationLevel) == SecurityDelegation);
    /* AccessCheck needs an impersonation token too */
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)");
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = FALSE;
        SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, proc, FILE_READ_DATA, &map, &ps, &pslen, &granted, &ok) && GetLastError() == ERROR_NO_IMPERSONATION_TOKEN);
        CHECK(AccessCheck(sd, imp2, FILE_READ_DATA, &map, &ps, &pslen, &granted, &ok) && ok && granted == FILE_READ_DATA);
        LocalFree(sd);
        /* bug: a descriptor without a group was evaluated; Windows wants owner and group */
        sd = sddl_sd("O:BAD:(A;;FA;;;WD)");
        SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, imp2, FILE_READ_DATA, &map, &ps, &pslen, &granted, &ok) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        LocalFree(sd);
    }
    /* SetThreadToken: impersonation tokens only, on this or another thread */
    SetLastError(0xdeadbeef); CHECK(!SetThreadToken(NULL, prim) && GetLastError() == ERROR_BAD_TOKEN_TYPE);
    SetLastError(0xdeadbeef); CHECK(!SetThreadToken(NULL, (HANDLE)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SetThreadToken(NULL, imp));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityIdentification);
    CloseHandle(t);
    CHECK(SetThreadToken(NULL, NULL));
    SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN);
    {
        imp_ready = CreateEventW(NULL, FALSE, FALSE, NULL); imp_go = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(ImpersonateSelf(SecurityImpersonation));   /* this thread's token is not the other's */
        HANDLE th = CreateThread(NULL, 0, imp_thread, NULL, 0, NULL);
        CHECK(WaitForSingleObject(imp_ready, 5000) == WAIT_OBJECT_0);
        SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(th, TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN);
        CHECK(SetThreadToken(&th, imp2));
        CHECK(OpenThreadToken(th, TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityDelegation); CloseHandle(t);
        SetEvent(imp_go);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CHECK(imp_thread_result == 31);
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityImpersonation); CloseHandle(t);
        CHECK(RevertToSelf());
        HANDLE bogus = (HANDLE)0xdead0;
        SetLastError(0xdeadbeef); CHECK(!SetThreadToken(&bogus, imp) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(bogus, TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(th); CloseHandle(imp_ready); CloseHandle(imp_go);
    }
    /* ImpersonateLoggedOnUser: a primary token is impersonated at SecurityImpersonation */
    CHECK(ImpersonateLoggedOnUser(proc));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityImpersonation); CloseHandle(t);
    CHECK(ImpersonateLoggedOnUser(imp));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityIdentification); CloseHandle(t);
    CHECK(RevertToSelf());
    SetLastError(0xdeadbeef); CHECK(!ImpersonateLoggedOnUser((HANDLE)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ImpersonateAnonymousToken: ANONYMOUS LOGON */
    CHECK(ImpersonateAnonymousToken(GetCurrentThread()));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t));
    CHECK(GetTokenInformation(t, TokenUser, buf, sizeof buf, &l) && !strcmp(sid_str(((TOKEN_USER *)buf)->User.Sid), "S-1-5-7"));
    {
        PSID bu = NULL, an = NULL; BOOL member = TRUE; ConvertStringSidToSidA("BU", &bu); ConvertStringSidToSidA("AN", &an);
        CHECK(CheckTokenMembership(NULL, bu, &member) && !member);
        CHECK(CheckTokenMembership(NULL, an, &member) && member);
        LocalFree(bu); LocalFree(an);
    }
    CloseHandle(t);
    CHECK(RevertToSelf());
    SetLastError(0xdeadbeef); CHECK(!ImpersonateAnonymousToken((HANDLE)0xdead0) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ImpersonateNamedPipeClient: the server end of a pipe whose client wrote */
    {
        HANDLE srv = CreateNamedPipeW(L"\\\\.\\pipe\\titania_imp_test", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE);
        HANDLE cli = CreateFileW(L"\\\\.\\pipe\\titania_imp_test", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE);
        DWORD n; char c = 'x';
        CHECK(WriteFile(cli, &c, 1, &n, NULL) && ReadFile(srv, &c, 1, &n, NULL) && n == 1);
        CHECK(ImpersonateNamedPipeClient(srv));
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenType) == TokenImpersonation); CloseHandle(t);
        CHECK(RevertToSelf());
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetLastError(0xdeadbeef); CHECK(!ImpersonateNamedPipeClient(ev) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN);
        CloseHandle(ev); CloseHandle(cli); CloseHandle(srv);
    }
    CloseHandle(imp); CloseHandle(imp2); CloseHandle(prim); CloseHandle(proc);
}

/* ---- review fixes: Wine's xattr layout (security.exe --sdxattr DIR, driven by tests/sd_xattr.py),
 * xattr write failures, CreateRestrictedToken, labels, the ntdll token calls, argument corner cases */
static void test_sdxattr(const char *dir)
{
    char path[MAX_PATH], me[128], def[512];
    HANDLE tok; BYTE tu[256]; DWORD l;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, tu, sizeof tu, &l));
    CloseHandle(tok);
    strcpy(me, sid_str(((TOKEN_USER *)tu)->User.Sid));
    /* a descriptor Wine stored */
    sprintf(path, "%s\\good.txt", dir);
    CHECK(!strcmp(file_sd_str(path, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "O:BAG:SYD:(A;;FA;;;SY)(D;;FW;;;WD)"));
    /* malformed attributes are ignored (bug class: offsets that wrap in 32 bits, SIDs past their ACE) */
    static const char *const bad[] = { "bad_wrap.txt", "bad_len.txt", "short.txt", "bad_version.txt", "bad_sid.txt", "bad_ace.txt", "bad_aclsize.txt", "bad_acecount.txt",
                                       "bad_cb.txt", "bad_ace4.txt", "bad_obj.txt", "bad_cbdir\\child.txt" };   /* the last four: review of round 2 (heap corruption) */
    sprintf(def, "O:%sD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;%s)", me, me);   /* the inherited default (round 2) */
    for (int i = 0; i < (int)(sizeof bad / sizeof *bad); i++) {
        sprintf(path, "%s\\%s", dir, bad[i]);
        const char *got = file_sd_str(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
        if (strcmp(got, def)) printf("  %s: %s\n", bad[i], got);
        CHECK(!strcmp(got, def));
    }
    /* what Titania writes: sd_xattr.py check reads it in Wine's layout */
    sprintf(path, "%s\\written.txt", dir);
    PSECURITY_DESCRIPTOR sd = sddl_sd("O:BAD:P(A;;FA;;;BU)");
    CHECK(SetFileSecurityA(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sd));
    CHECK(!strcmp(file_sd_str(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "O:BAD:P(A;;FA;;;BU)"));
    LocalFree(sd);
}
static void test_review_fixes(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    PSECURITY_DESCRIPTOR sd; HANDLE f, proc, t;
    GetTempPathA(MAX_PATH, dir);
    /* a read-only file still takes a DACL (bug: ERROR_ACCESS_DENIED; READONLY does not stop WRITE_DAC) */
    sprintf(path, "%stitania_ro_%lu.txt", dir, GetCurrentProcessId());
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
    CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_READONLY));
    sd = sddl_sd("D:(A;;FR;;;WD)");
    CHECK(SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd));
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:(A;;FR;;;WD)"));
    CHECK(SetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:NO_ACCESS_CONTROL"));
    LocalFree(sd);
    /* ... and stays read-only */
    CHECK(GetFileAttributesA(path) & FILE_ATTRIBUTE_READONLY);
    SetLastError(0xdeadbeef);
    CHECK(CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    /* the same through a handle opened for reading only */
    f = CreateFileA(path, GENERIC_READ | WRITE_DAC, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE);
    sd = sddl_sd("D:(A;;FX;;;WD)");
    CHECK(SetKernelObjectSecurity(f, DACL_SECURITY_INFORMATION, sd));
    CloseHandle(f); LocalFree(sd);
    CHECK(!strcmp(file_sd_str(path, DACL_SECURITY_INFORMATION), "D:(A;;FX;;;WD)"));
    CHECK(GetFileAttributesA(path) & FILE_ATTRIBUTE_READONLY);
    CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL) && DeleteFileA(path));
    /* a legal 30 KB DACL: more than the file system's xattr limit; the call succeeds (bug: ERROR_DISK_FULL)
     * and an older descriptor is not reported as current */
    sprintf(path, "%stitania_big_%lu.txt", dir, GetCurrentProcessId());
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
    sd = sddl_sd("D:(A;;FR;;;WD)"); CHECK(SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd)); LocalFree(sd);
    {
        DWORD n = 830, size = sizeof(ACL) + n * (8 + 28);
        PACL big = malloc(size); CHECK(InitializeAcl(big, size, ACL_REVISION));
        for (DWORD i = 0; i < n; i++) {
            char s[64]; PSID ps; sprintf(s, "S-1-5-21-1-2-3-%lu", 1000 + i);
            ConvertStringSidToSidA(s, &ps); CHECK(AddAccessAllowedAce(big, ACL_REVISION, FILE_GENERIC_READ, ps)); LocalFree(ps);
        }
        SECURITY_DESCRIPTOR abs; InitializeSecurityDescriptor(&abs, 1); SetSecurityDescriptorDacl(&abs, TRUE, big, FALSE);
        CHECK(SetFileSecurityA(path, DACL_SECURITY_INFORMATION, &abs));
        BYTE *buf = malloc(65536); DWORD need = 0;
        CHECK(GetFileSecurityA(path, DACL_SECURITY_INFORMATION, buf, 65536, &need));
        PACL got = NULL; BOOL pr, df; GetSecurityDescriptorDacl(buf, &pr, &got, &df);
        CHECK(pr && got && (got->AceCount == n || got->AceCount == 3));   /* kept whole, or not at all (the inherited default): never the old one ACE */
        free(buf); free(big);
    }
    CHECK(DeleteFileA(path));

    /* CreateRestrictedToken keeps the source's type and level (bug: always primary; identification failed) */
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    {
        HANDLE src, r;
        CHECK(CreateRestrictedToken(proc, 0, 0, NULL, 0, NULL, 0, NULL, &r) && tok_dword(r, TokenType) == TokenPrimary); CloseHandle(r);
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &src));
        CHECK(CreateRestrictedToken(src, 0, 0, NULL, 0, NULL, 0, NULL, &r) && tok_dword(r, TokenType) == TokenImpersonation &&
              tok_dword(r, TokenImpersonationLevel) == SecurityImpersonation); CloseHandle(r); CloseHandle(src);
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityIdentification, TokenImpersonation, &src));
        CHECK(CreateRestrictedToken(src, 0, 0, NULL, 0, NULL, 0, NULL, &r) && tok_dword(r, TokenType) == TokenImpersonation &&
              tok_dword(r, TokenImpersonationLevel) == SecurityIdentification); CloseHandle(r); CloseHandle(src);
        SetLastError(0xdeadbeef); CHECK(!CreateRestrictedToken((HANDLE)0xdead0, 0, 0, NULL, 0, NULL, 0, NULL, &r) && GetLastError() == ERROR_INVALID_HANDLE);
    }
    /* LABEL_SECURITY_INFORMATION: a token's label is its integrity level; a file without one has none */
    {
        BYTE buf[256]; DWORD need = 0;
        char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
        SetLastError(0xdeadbeef);
        CHECK(!GetKernelObjectSecurity(proc, LABEL_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need);
        CHECK(GetKernelObjectSecurity(proc, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        /* SE_SACL_AUTO_INHERITED as on Windows (Wine's test_token_label) */
        CHECK(!strcmp(sd_str(buf, LABEL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION), uac ? "S:AI(ML;;NW;;;ME)" : "S:AI(ML;;NW;;;HI)"));
        SECURITY_DESCRIPTOR_CONTROL ctl; DWORD rev; PSID o = (PSID)1; BOOL df;
        CHECK(GetSecurityDescriptorControl(buf, &ctl, &rev) && ctl == (SE_SELF_RELATIVE | SE_SACL_AUTO_INHERITED | SE_SACL_PRESENT));
        CHECK(GetSecurityDescriptorOwner(buf, &o, &df) && !o);
        sprintf(path, "%stitania_lbl_%lu.txt", dir, GetCurrentProcessId());
        f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
        PACL sacl = (PACL)0xdeadbeef; PSECURITY_DESCRIPTOR psd = NULL;
        CHECK(GetNamedSecurityInfoA(path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl, &psd) == ERROR_SUCCESS && sacl == NULL);   /* bug: left unwritten */
        LocalFree(psd);
        if (!uac) {   /* a stored SACL with a label and an audit ACE: LABEL returns only the label */
            CHECK(set_priv(L"SeSecurityPrivilege", TRUE));
            sd = sddl_sd("S:(AU;FA;FW;;;WD)(ML;;NW;;;LW)");
            CHECK(SetFileSecurityA(path, SACL_SECURITY_INFORMATION, sd)); LocalFree(sd);
            set_priv(L"SeSecurityPrivilege", FALSE);
            CHECK(!strcmp(file_sd_str(path, LABEL_SECURITY_INFORMATION), "S:(ML;;NW;;;LW)"));
        }
        CHECK(DeleteFileA(path));
    }
    /* the ntdll token calls (bug: unresolved, so 0 = success with nothing done) */
    {
        typedef LONG (WINAPI *setinfo_t)(HANDLE, int, void *, ULONG);
        typedef LONG (WINAPI *dup_t)(HANDLE, ACCESS_MASK, void *, BOOLEAN, TOKEN_TYPE, HANDLE *);
        typedef LONG (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
        typedef LONG (WINAPI *adjtok_t)(HANDLE, BOOLEAN, TOKEN_PRIVILEGES *, ULONG, TOKEN_PRIVILEGES *, ULONG *);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        setinfo_t setinfo = (setinfo_t)GetProcAddress(nt, "NtSetInformationThread");
        dup_t dup = (dup_t)GetProcAddress(nt, "NtDuplicateToken");
        adj_t adj = (adj_t)GetProcAddress(nt, "RtlAdjustPrivilege");
        adjtok_t adjtok = (adjtok_t)GetProcAddress(nt, "NtAdjustPrivilegesToken");
        CHECK(setinfo && dup && adj && adjtok);
        if (setinfo && dup && adj && adjtok) {
        SECURITY_QUALITY_OF_SERVICE qos = { sizeof qos, SecurityDelegation, 0, FALSE };
        OBJECT_ATTRIBUTES oa = { sizeof oa }; oa.SecurityQualityOfService = &qos;
        HANDLE imp = NULL;
        CHECK(dup(proc, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &imp) == 0 && tok_dword(imp, TokenImpersonationLevel) == SecurityDelegation);
        CHECK(dup((HANDLE)0xdead0, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &t) == (LONG)0xC0000008);
        qos.ImpersonationLevel = 9; CHECK(dup(proc, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &t) == (LONG)0xC00000A5);
        HANDLE prim = NULL; CHECK(dup(proc, TOKEN_ALL_ACCESS, NULL, FALSE, TokenPrimary, &prim) == 0 && tok_dword(prim, TokenType) == TokenPrimary);
        /* ThreadImpersonationToken sets the thread's token (bug: accepted and dropped) */
        CHECK(setinfo(GetCurrentThread(), 5 /* ThreadImpersonationToken */, &imp, sizeof imp) == 0);
        CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && tok_dword(t, TokenImpersonationLevel) == SecurityDelegation); CloseHandle(t);
        CHECK(setinfo(GetCurrentThread(), 5, &prim, sizeof prim) == (LONG)0xC00000A8);   /* STATUS_BAD_TOKEN_TYPE */
        CHECK(setinfo(GetCurrentThread(), 5, &imp, 2) == (LONG)0xC0000004);
        HANDLE none = NULL; CHECK(setinfo(GetCurrentThread(), 5, &none, sizeof none) == 0);
        SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN);
        /* RtlAdjustPrivilege: 19 = SeShutdownPrivilege (held by everyone), 3 = SeAssignPrimaryToken (by no one here) */
        BOOLEAN was = 2;
        CHECK(adj(19, FALSE, FALSE, &was) == 0);
        CHECK(adj(19, TRUE, FALSE, &was) == 0 && was == FALSE);
        CHECK(adj(19, TRUE, FALSE, &was) == 0 && was == TRUE);
        CHECK(adj(3, TRUE, FALSE, &was) == (LONG)0xC0000061);
        CHECK(adj(19, TRUE, TRUE, &was) == (LONG)0xC000007C);   /* the thread has no token */
        TOKEN_PRIVILEGES tp = { 1 }; tp.Privileges[0].Luid.LowPart = 3; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(adjtok(proc, FALSE, &tp, 0, NULL, NULL) == 0x106);   /* STATUS_NOT_ALL_ASSIGNED */
        tp.Privileges[0].Luid.LowPart = 19;
        CHECK(adjtok(proc, FALSE, &tp, 0, NULL, NULL) == 0);
        CHECK(adjtok((HANDLE)0xdead0, FALSE, &tp, 0, NULL, NULL) == (LONG)0xC0000008);
        CloseHandle(imp); CloseHandle(prim);
        }
    }
    /* argument corner cases */
    {
        PSID bu = NULL; BOOL member = TRUE; ConvertStringSidToSidA("BU", &bu);
        SetLastError(0xdeadbeef); CHECK(!CheckTokenMembership(proc, bu, &member) && GetLastError() == ERROR_NO_IMPERSONATION_TOKEN && !member);
        LocalFree(bu);
        BYTE d[SECURITY_MAX_SID_SIZE]; DWORD dl = sizeof d; PSID u = NULL; HANDLE tk; BYTE tu[256]; DWORD l;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tk); GetTokenInformation(tk, TokenUser, tu, sizeof tu, &l); CloseHandle(tk);
        u = ((TOKEN_USER *)tu)->User.Sid;
        SetLastError(0xdeadbeef); CHECK(!GetWindowsAccountDomainSid(u, NULL, &dl) && GetLastError() == ERROR_INVALID_PARAMETER && dl == 24);
        dl = sizeof d; SetLastError(0xdeadbeef);
        CHECK(!CreateWellKnownSid(WinInteractiveSid, NULL, NULL, &dl) && GetLastError() == ERROR_INVALID_PARAMETER);
        (void)d;
        /* SetEntriesInAcl: nothing gives a NULL ACL; bad trustee forms */
        PACL out = (PACL)0xdeadbeef;
        CHECK(SetEntriesInAclW(0, NULL, NULL, &out) == ERROR_SUCCESS && out == NULL);
        out = (PACL)0xdeadbeef; CHECK(SetEntriesInAclA(0, NULL, NULL, &out) == ERROR_SUCCESS && out == NULL);
        EXPLICIT_ACCESS_W ea; memset(&ea, 0, sizeof ea);
        ea.grfAccessPermissions = KEY_WRITE; ea.grfAccessMode = SET_ACCESS; ea.grfInheritance = NO_INHERITANCE;
        PSID wd = NULL; ConvertStringSidToSidA("WD", &wd);
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.ptstrName = wd;
        ea.Trustee.MultipleTrusteeOperation = 0xDEADBEEF; ea.Trustee.pMultipleTrustee = (PVOID)0xDEADBEEF;   /* ignored for a SID */
        CHECK(SetEntriesInAclW(1, &ea, NULL, &out) == ERROR_SUCCESS && out && out->AceCount == 1); LocalFree(out);
        ea.Trustee.pMultipleTrustee = NULL; ea.Trustee.MultipleTrusteeOperation = NO_MULTIPLE_TRUSTEE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_NAME; ea.Trustee.ptstrName = (WCHAR *)L"Everyone";
        CHECK(SetEntriesInAclW(1, &ea, NULL, &out) == ERROR_SUCCESS && out && out->AceCount == 1); LocalFree(out);
        out = (PACL)0xdeadbeef; ea.Trustee.TrusteeForm = TRUSTEE_BAD_FORM;
        CHECK(SetEntriesInAclW(1, &ea, NULL, &out) == ERROR_INVALID_PARAMETER && out == NULL);
        out = (PACL)0xdeadbeef; ea.Trustee.TrusteeForm = TRUSTEE_IS_NAME; ea.Trustee.MultipleTrusteeOperation = TRUSTEE_IS_IMPERSONATE;
        CHECK(SetEntriesInAclW(1, &ea, NULL, &out) == ERROR_INVALID_PARAMETER && out == NULL);
        LocalFree(wd);
    }
    CloseHandle(proc);
}

/* ---- per-token state (round 2). Bugs: every token shared one privilege table (a duplicate's
 * AdjustTokenPrivileges changed the process token), PreviousState listed every privilege, a too
 * small PreviousState still changed the token, SE_PRIVILEGE_REMOVED was a no-op, CreateRestrictedToken
 * ignored its lists, a too small GetTokenInformation buffer was written to, thread tokens were not
 * shared objects, linked tokens had the same elevation, the logon SID was not WinLogonIdsSid. */
static DWORD priv_attrs(HANDLE t, DWORD luid)   /* 0xffffffff: not held */
{
    BYTE b[1024]; DWORD l; TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)b;
    if (!GetTokenInformation(t, TokenPrivileges, b, sizeof b, &l)) return 0xfffffffe;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++) if (tp->Privileges[i].Luid.LowPart == luid && !tp->Privileges[i].Luid.HighPart) return tp->Privileges[i].Attributes;
    return 0xffffffff;
}
static DWORD priv_count(HANDLE t) { BYTE b[1024]; DWORD l; return GetTokenInformation(t, TokenPrivileges, b, sizeof b, &l) ? ((TOKEN_PRIVILEGES *)b)->PrivilegeCount : 0xffffffff; }
static BOOL tok_set_priv(HANDLE t, DWORD luid, DWORD attrs) { TOKEN_PRIVILEGES tp = { 1 }; tp.Privileges[0].Luid.LowPart = luid; tp.Privileges[0].Attributes = attrs; return AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL); }
static void test_tokens_r2(void)
{
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
    HANDLE proc, dup, t1, t2; DWORD l;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    /* a duplicate is independent: SeShutdownPrivilege (19) enabled on it only */
    CHECK(tok_set_priv(proc, 19, 0));   /* main() enabled it */
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup));
    CHECK(priv_attrs(proc, 19) == 0 && priv_attrs(dup, 19) == 0);
    CHECK(tok_set_priv(dup, 19, SE_PRIVILEGE_ENABLED) && GetLastError() == ERROR_SUCCESS);
    CHECK(priv_attrs(dup, 19) == SE_PRIVILEGE_ENABLED && priv_attrs(proc, 19) == 0);
    /* every handle of the process token names the one token */
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t1));
    CHECK(tok_set_priv(t1, 19, SE_PRIVILEGE_ENABLED) && priv_attrs(proc, 19) == SE_PRIVILEGE_ENABLED);
    CHECK(tok_set_priv(t1, 19, 0) && priv_attrs(proc, 19) == 0);
    CloseHandle(t1);
    /* PreviousState: only what changed; a buffer that is too small fails before anything changes */
    {
        BYTE pb[256]; TOKEN_PRIVILEGES *prev = (TOKEN_PRIVILEGES *)pb, tp = { 1 }; DWORD need = 0;
        tp.Privileges[0].Luid.LowPart = 19; tp.Privileges[0].Attributes = 0;   /* dup has it enabled */
        SetLastError(0xdeadbeef);
        CHECK(!AdjustTokenPrivileges(dup, FALSE, &tp, 4, prev, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 16);
        CHECK(priv_attrs(dup, 19) == SE_PRIVILEGE_ENABLED);
        memset(pb, 0xcc, sizeof pb);
        CHECK(AdjustTokenPrivileges(dup, FALSE, &tp, sizeof pb, prev, &need) && GetLastError() == ERROR_SUCCESS && need == 16);
        CHECK(prev->PrivilegeCount == 1 && prev->Privileges[0].Luid.LowPart == 19 && prev->Privileges[0].Attributes == SE_PRIVILEGE_ENABLED);
        CHECK(AdjustTokenPrivileges(dup, FALSE, &tp, sizeof pb, prev, &need) && prev->PrivilegeCount == 0 && need == 4);   /* no change */
        SetLastError(0xdeadbeef); CHECK(!AdjustTokenPrivileges(dup, FALSE, &tp, sizeof pb, prev, NULL) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0xdeadbeef); CHECK(!AdjustTokenPrivileges(dup, FALSE, NULL, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* DisableAllPrivileges: PreviousState lists the enabled ones (SeChangeNotifyPrivilege at least) */
        CHECK(AdjustTokenPrivileges(dup, TRUE, NULL, sizeof pb, prev, &need) && prev->PrivilegeCount >= 1 && priv_attrs(dup, 23) == SE_PRIVILEGE_ENABLED_BY_DEFAULT);
        CHECK(priv_attrs(proc, 23) == (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT));
        /* a privilege the token does not hold: success with ERROR_NOT_ALL_ASSIGNED, nothing in PreviousState */
        tp.Privileges[0].Luid.LowPart = 7 /* SeTcbPrivilege */; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        CHECK(AdjustTokenPrivileges(dup, FALSE, &tp, sizeof pb, prev, &need) && GetLastError() == ERROR_NOT_ALL_ASSIGNED && prev->PrivilegeCount == 0);
    }
    /* SE_PRIVILEGE_REMOVED takes it out of that token for good */
    DWORD n0 = priv_count(dup);
    CHECK(tok_set_priv(dup, 19, SE_PRIVILEGE_REMOVED) && GetLastError() == ERROR_SUCCESS && priv_attrs(dup, 19) == 0xffffffff && priv_count(dup) == n0 - 1);
    CHECK(tok_set_priv(dup, 19, SE_PRIVILEGE_ENABLED) && GetLastError() == ERROR_NOT_ALL_ASSIGNED);
    CHECK(priv_attrs(proc, 19) == 0);
    /* PrivilegeCheck: primary tokens too; an anonymous-level token is refused */
    {
        PRIVILEGE_SET ps = { 1, PRIVILEGE_SET_ALL_NECESSARY }; BOOL r = 5; HANDLE anon;
        ps.Privilege[0].Luid.LowPart = 23;
        CHECK(PrivilegeCheck(proc, &ps, &r) && r == TRUE && ps.Privilege[0].Attributes == SE_PRIVILEGE_USED_FOR_ACCESS);
        ps.Privilege[0].Luid.LowPart = 19; ps.Privilege[0].Attributes = 0;
        CHECK(PrivilegeCheck(dup, &ps, &r) && r == FALSE && ps.Privilege[0].Attributes == 0);   /* removed from dup */
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenImpersonation, &anon));
        SetLastError(0xdeadbeef); CHECK(!PrivilegeCheck(anon, &ps, &r) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
        CloseHandle(anon);
    }
    CloseHandle(dup);
    /* the thread's token is one object: what one handle changes the others see */
    CHECK(ImpersonateSelf(SecurityImpersonation));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_ALL_ACCESS, TRUE, &t1) && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, TRUE, &t2));
    CHECK(tok_set_priv(t1, 19, SE_PRIVILEGE_ENABLED) && priv_attrs(t2, 19) == SE_PRIVILEGE_ENABLED && priv_attrs(proc, 19) == 0);
    /* RtlAdjustPrivilege(thread) changes the thread's token, not the process's */
    {
        NTSTATUS (WINAPI *adj)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAdjustPrivilege");
        BOOLEAN was = 9;
        CHECK(adj && adj(19, FALSE, TRUE, &was) == 0 && was == TRUE && priv_attrs(t2, 19) == 0);
        CHECK(adj(19, TRUE, TRUE, &was) == 0 && was == FALSE && priv_attrs(t1, 19) == SE_PRIVILEGE_ENABLED && priv_attrs(proc, 19) == 0);
        CHECK(adj(7, TRUE, TRUE, &was) == (NTSTATUS)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */);
    }
    /* SetThreadToken hands the token object itself to the thread */
    CHECK(RevertToSelf());
    CHECK(SetThreadToken(NULL, t2) && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &dup) && priv_attrs(dup, 19) == SE_PRIVILEGE_ENABLED);
    CloseHandle(dup); CHECK(RevertToSelf());
    CloseHandle(t1); CloseHandle(t2);
    /* a token handle has the rights it was opened with */
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t1));
    { BYTE b[64]; SetLastError(0xdeadbeef); CHECK(!GetTokenInformation(t1, TokenType, b, sizeof b, &l) && GetLastError() == ERROR_ACCESS_DENIED); }
    SetLastError(0xdeadbeef); CHECK(!DuplicateTokenEx(t1, 0, NULL, SecurityImpersonation, TokenImpersonation, &t2) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(t1);
    /* a buffer that is too small stays untouched */
    {
        BYTE b[512]; DWORD need = 0;
        CHECK(!GetTokenInformation(proc, TokenGroups, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 16);
        memset(b, 0xcc, sizeof b);
        CHECK(!GetTokenInformation(proc, TokenGroups, b, need - 1, &l) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && l == need && b[0] == 0xcc && b[need - 2] == 0xcc);
        /* the logon SID is S-1-5-5-X-Y */
        CHECK(GetTokenInformation(proc, TokenLogonSid, b, sizeof b, &l) && ((TOKEN_GROUPS *)b)->GroupCount == 1);
        CHECK(IsWellKnownSid(((TOKEN_GROUPS *)b)->Groups[0].Sid, WinLogonIdsSid));
        CHECK(!IsWellKnownSid(((TOKEN_GROUPS *)b)->Groups[0].Sid, WinWorldSid));
    }
    /* SetTokenInformation */
    {
        BYTE b[512]; TOKEN_DEFAULT_DACL *dd = (TOKEN_DEFAULT_DACL *)b; DWORD sz;
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup));
        CHECK(GetTokenInformation(dup, TokenDefaultDacl, b, sizeof b, &sz) && dd->DefaultDacl && dd->DefaultDacl->AceCount == 3);
        SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(dup, TokenDefaultDacl, NULL, 0) && GetLastError() == ERROR_BAD_LENGTH);
        SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(dup, TokenDefaultDacl, NULL, sz) && GetLastError() == ERROR_NOACCESS);
        PACL keep = dd->DefaultDacl; dd->DefaultDacl = NULL;
        CHECK(SetTokenInformation(dup, TokenDefaultDacl, dd, sz));
        dd->DefaultDacl = (PACL)1;
        CHECK(GetTokenInformation(dup, TokenDefaultDacl, b, sizeof b, &l) && !dd->DefaultDacl && l == sizeof(TOKEN_DEFAULT_DACL));
        (void)keep;
        TOKEN_ELEVATION_TYPE et = TokenElevationTypeLimited;
        SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(dup, TokenElevationType, &et, sizeof et) && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE sys[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sys; TOKEN_OWNER to = { sys };
        CHECK(CreateWellKnownSid(WinLocalSystemSid, NULL, sys, &sl));
        SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(dup, TokenOwner, &to, sizeof to) && GetLastError() == ERROR_INVALID_OWNER);
        TOKEN_PRIMARY_GROUP pg = { sys };
        SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(dup, TokenPrimaryGroup, &pg, sizeof pg) && GetLastError() == ERROR_INVALID_PRIMARY_GROUP);
        sl = sizeof sys; CHECK(CreateWellKnownSid(WinBuiltinUsersSid, NULL, sys, &sl));
        CHECK(SetTokenInformation(dup, TokenPrimaryGroup, &pg, sizeof pg));
        CHECK(GetTokenInformation(dup, TokenPrimaryGroup, b, sizeof b, &l) && EqualSid(((TOKEN_PRIMARY_GROUP *)b)->PrimaryGroup, sys));
        CHECK(GetTokenInformation(proc, TokenPrimaryGroup, b, sizeof b, &l) && !EqualSid(((TOKEN_PRIMARY_GROUP *)b)->PrimaryGroup, sys));
        CloseHandle(dup);
    }
    /* the linked token is the other half: other elevation, its own privileges */
    {
        TOKEN_LINKED_TOKEN lt = { 0 }; TOKEN_ELEVATION el;
        CHECK(GetTokenInformation(proc, TokenLinkedToken, &lt, sizeof lt, &l) && lt.LinkedToken);
        CHECK(GetTokenInformation(lt.LinkedToken, TokenElevation, &el, sizeof el, &l) && el.TokenIsElevated == (DWORD)uac);
        CHECK(tok_dword(lt.LinkedToken, TokenElevationType) == (DWORD)(uac ? TokenElevationTypeFull : TokenElevationTypeLimited));
        CHECK(priv_count(lt.LinkedToken) == (uac ? 24u : 5u));
        CloseHandle(lt.LinkedToken);
    }
    /* CreateRestrictedToken: deleted privileges are gone, disabled SIDs deny-only, restricting SIDs recorded */
    {
        BYTE wd[SECURITY_MAX_SID_SIZE], bu[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd; HANDLE r; BOOL m = TRUE;
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl)); sl = sizeof bu; CHECK(CreateWellKnownSid(WinBuiltinUsersSid, NULL, bu, &sl));
        CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup));
        LUID_AND_ATTRIBUTES del = { { 19, 0 }, 0 }; SID_AND_ATTRIBUTES dis = { wd, 0 }, res = { bu, 0 };
        CHECK(CreateRestrictedToken(dup, 0, 1, &dis, 1, &del, 1, &res, &r));
        CHECK(priv_attrs(r, 19) == 0xffffffff && priv_attrs(dup, 19) == 0);
        CHECK(CheckTokenMembership(r, wd, &m) && !m && CheckTokenMembership(dup, wd, &m) && m);
        BYTE b[1024]; TOKEN_GROUPS *g = (TOKEN_GROUPS *)b; DWORD found = 0;
        CHECK(GetTokenInformation(r, TokenGroups, b, sizeof b, &l));
        for (DWORD i = 0; i < g->GroupCount; i++) if (EqualSid(g->Groups[i].Sid, wd)) found = g->Groups[i].Attributes;
        CHECK(found == SE_GROUP_USE_FOR_DENY_ONLY);
        CHECK(GetTokenInformation(r, TokenRestrictedSids, b, sizeof b, &l) && g->GroupCount == 1 && EqualSid(g->Groups[0].Sid, bu));
        { BYTE hr1 = 0, hr2 = 1; DWORD hrl1 = 0, hrl2 = 0;
          CHECK(GetTokenInformation(r, TokenHasRestrictions, &hr1, sizeof hr1, &hrl1) && hrl1 == 1 && hr1 == 1);
          CHECK(GetTokenInformation(dup, TokenHasRestrictions, &hr2, sizeof hr2, &hrl2) && hrl2 == 1 && hr2 == 0); }
        CHECK(tok_dword(r, TokenType) == TokenImpersonation && tok_dword(r, TokenImpersonationLevel) == SecurityImpersonation);
        CloseHandle(r);
        CHECK(CreateRestrictedToken(dup, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &r));
        CHECK(priv_count(r) == 1 && priv_attrs(r, 23) != 0xffffffff);
        CloseHandle(r);
        SetLastError(0xdeadbeef); CHECK(!CreateRestrictedToken(dup, 0, 1, NULL, 0, NULL, 0, NULL, &r) && GetLastError() == ERROR_INVALID_PARAMETER);
        CloseHandle(dup);
    }
    /* NtDuplicateToken(EffectiveOnly): the disabled privileges are left out */
    {
        NTSTATUS (WINAPI *ntdup)(HANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES *, BOOLEAN, TOKEN_TYPE, HANDLE *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDuplicateToken");
        OBJECT_ATTRIBUTES oa = { sizeof oa }; SECURITY_QUALITY_OF_SERVICE qos = { sizeof qos, SecurityImpersonation, SECURITY_STATIC_TRACKING, FALSE };
        oa.SecurityQualityOfService = &qos;
        CHECK(ntdup && ntdup(proc, TOKEN_ALL_ACCESS, &oa, TRUE, TokenImpersonation, &dup) == 0);
        CHECK(priv_attrs(dup, 19) == 0xffffffff && priv_attrs(dup, 23) != 0xffffffff);
        CloseHandle(dup);
        CHECK(ntdup(proc, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &dup) == 0 && priv_attrs(dup, 19) == 0);
        CloseHandle(dup);
    }
    /* the SECURITY_DESCRIPTOR setters take absolute descriptors only (bug: a self-relative one had a
     * pointer written over its offsets) */
    {
        PSECURITY_DESCRIPTOR rel = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)"); BYTE acl[64];
        CHECK(InitializeAcl((PACL)acl, sizeof acl, ACL_REVISION));
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorSacl(rel, TRUE, (PACL)acl, FALSE) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorDacl(rel, TRUE, (PACL)acl, FALSE) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorOwner(rel, NULL, FALSE) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorGroup(rel, NULL, FALSE) && GetLastError() == ERROR_INVALID_SECURITY_DESCR);
        char *str = NULL;
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(rel, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &str, NULL) &&
              !strcmp(str, "O:BAG:BAD:(A;;FA;;;WD)"));
        LocalFree(str); LocalFree(rel);
    }
    CloseHandle(proc);
}

/* ---- AccessCheck parity (round 2). Bugs: GENERIC_* in the desired mask was mapped instead of
 * failing with ERROR_GENERIC_NOT_MAPPED; NULL PRIVILEGE_SET/length gave ERROR_INVALID_PARAMETER or
 * nothing; the PRIVILEGE_SET was never filled; ACCESS_SYSTEM_SECURITY was denied even with
 * SeSecurityPrivilege; anonymous-level tokens were accepted; the descriptor's group was not
 * required; OWNER RIGHTS, deny-only groups, restricting SIDs, mandatory labels and object ACEs were
 * ignored; AccessCheckByType(ResultList) did not exist. */
static void test_accesscheck_r2(void)
{
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
    GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    HANDLE proc, imp, anon;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp));
    char me[128]; { BYTE b[256]; DWORD l; CHECK(GetTokenInformation(proc, TokenUser, b, sizeof b, &l)); strcpy(me, sid_str(((TOKEN_USER *)b)->User.Sid)); }
    char s[512];
    BYTE psb[64]; PRIVILEGE_SET *ps = (PRIVILEGE_SET *)psb; DWORD len, granted; BOOL ok;
#define AC(sd, tok, want) (len = sizeof(PRIVILEGE_SET), granted = 0x1abe11ed, ok = 0x1abe11ed, AccessCheck(sd, tok, want, &map, ps, &len, &granted, &ok))
    PSECURITY_DESCRIPTOR sd = sddl_sd("O:SYG:BAD:(A;;FR;;;WD)");
    /* argument checks, in Windows' order; outputs untouched */
    SetLastError(0xdeadbeef); len = 64; granted = ok = 0x1abe11ed;
    CHECK(!AccessCheck(sd, imp, GENERIC_READ, &map, ps, &len, &granted, &ok) && GetLastError() == ERROR_GENERIC_NOT_MAPPED && granted == 0x1abe11ed && ok == 0x1abe11ed);
    SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, imp, GENERIC_READ, &map, NULL, &len, &granted, &ok) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, imp, FILE_READ_DATA, &map, ps, NULL, &granted, &ok) && GetLastError() == ERROR_NOACCESS);
    len = 0; SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, imp, FILE_READ_DATA, &map, NULL, &len, &granted, &ok) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(PRIVILEGE_SET));
    len = 1; SetLastError(0xdeadbeef); CHECK(!AccessCheck(sd, imp, FILE_READ_DATA, &map, NULL, &len, &granted, &ok) && GetLastError() == ERROR_NOACCESS && len == 1);
    len = 1; ps->PrivilegeCount = 0xdeadbeef; SetLastError(0xdeadbeef);
    CHECK(!AccessCheck(sd, imp, FILE_READ_DATA, &map, ps, &len, &granted, &ok) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(PRIVILEGE_SET) && ps->PrivilegeCount == 0xdeadbeef);
    CHECK(DuplicateToken(proc, SecurityAnonymous, &anon));
    SetLastError(0xdeadbeef); CHECK(!AC(sd, anon, MAXIMUM_ALLOWED) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
    CloseHandle(anon);
    /* granted: the last error is left alone, PrivilegeCount 0, the length as it was */
    memset(psb, 0xcc, sizeof psb); SetLastError(0xdeadbeef); len = sizeof(PRIVILEGE_SET) + 1; granted = 0;
    CHECK(AccessCheck(sd, imp, FILE_READ_DATA, &map, ps, &len, &granted, &ok) && ok && granted == FILE_READ_DATA && GetLastError() == 0xdeadbeef);
    CHECK(ps->PrivilegeCount == 0 && len == sizeof(PRIVILEGE_SET) + 1);
    /* nothing asked: denied */
    SetLastError(0xdeadbeef); CHECK(AC(sd, imp, 0) && !ok && granted == 0 && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(AC(sd, imp, MAXIMUM_ALLOWED) && ok && granted == FILE_GENERIC_READ);
    LocalFree(sd);
    /* no DACL / NULL DACL: everything (MAXIMUM_ALLOWED: GenericAll) */
    sd = sddl_sd("O:BAG:BAD:NO_ACCESS_CONTROL");
    CHECK(AC(sd, imp, MAXIMUM_ALLOWED) && ok && granted == FILE_ALL_ACCESS);
    LocalFree(sd);
    /* the owner: READ_CONTROL | WRITE_DAC from an empty DACL; an OWNER RIGHTS ACE replaces that */
    sprintf(s, "O:%sG:BAD:", me); sd = sddl_sd(s);
    CHECK(AC(sd, imp, MAXIMUM_ALLOWED) && ok && granted == (READ_CONTROL | WRITE_DAC));
    SetLastError(0xdeadbeef); CHECK(AC(sd, imp, FILE_READ_DATA) && !ok && granted == 0 && GetLastError() == ERROR_ACCESS_DENIED);
    LocalFree(sd);
    sprintf(s, "O:%sG:BAD:(A;;0x1;;;OW)", me); sd = sddl_sd(s);
    CHECK(AC(sd, imp, MAXIMUM_ALLOWED) && ok && granted == FILE_READ_DATA);
    LocalFree(sd);
    /* ACE order: the first ACE for a right decides */
    sd = sddl_sd("O:BAG:BAD:(A;;FR;;;WD)(D;;FR;;;WD)");
    CHECK(AC(sd, imp, FILE_READ_DATA) && ok && granted == FILE_READ_DATA);
    LocalFree(sd);
    sd = sddl_sd("O:SYG:BAD:(D;;0x1;;;WD)(A;;FR;;;WD)");
    SetLastError(0xdeadbeef); CHECK(AC(sd, imp, FILE_READ_DATA) && !ok && granted == 0 && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(AC(sd, imp, MAXIMUM_ALLOWED) && ok && granted == (FILE_GENERIC_READ & ~FILE_READ_DATA));
    CHECK(AC(sd, imp, FILE_READ_ATTRIBUTES) && ok && granted == FILE_READ_ATTRIBUTES);
    LocalFree(sd);
    /* inherit-only ACEs do not apply */
    sd = sddl_sd("O:BAG:BAD:(A;OIIO;FA;;;WD)");
    CHECK(AC(sd, imp, FILE_READ_DATA) && !ok);
    LocalFree(sd);
    /* ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege, enabled; it is reported as used */
    sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)");
    SetLastError(0xdeadbeef); CHECK(AC(sd, imp, ACCESS_SYSTEM_SECURITY) && !ok && granted == 0 && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    if (!uac) {
        TOKEN_PRIVILEGES tp = { 1 }; tp.Privileges[0].Luid.LowPart = 8; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        HANDLE imp2; CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp2));
        CHECK(AdjustTokenPrivileges(imp2, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
        memset(psb, 0xcc, sizeof psb); SetLastError(0xdeadbeef);
        CHECK(AC(sd, imp2, ACCESS_SYSTEM_SECURITY | FILE_READ_DATA) && ok && granted == (ACCESS_SYSTEM_SECURITY | FILE_READ_DATA) && GetLastError() == 0xdeadbeef);
        CHECK(ps->PrivilegeCount == 1 && ps->Privilege[0].Luid.LowPart == 8 && ps->Privilege[0].Attributes == SE_PRIVILEGE_USED_FOR_ACCESS);
        CHECK(AC(sd, imp, ACCESS_SYSTEM_SECURITY) && !ok);   /* the other token is not changed */
        CloseHandle(imp2);
    }
    LocalFree(sd);
    /* deny ACEs match deny-only groups; allow ACEs do not */
    {
        BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd; HANDLE r;
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl));
        SID_AND_ATTRIBUTES dis = { wd, 0 };
        CHECK(CreateRestrictedToken(imp, 0, 1, &dis, 0, NULL, 0, NULL, &r));
        sd = sddl_sd("O:BAG:BAD:(A;;FR;;;WD)");
        CHECK(AC(sd, r, FILE_READ_DATA) && !ok && granted == 0);
        LocalFree(sd);
        sprintf(s, "O:BAG:BAD:(D;;0x1;;;WD)(A;;FR;;;%s)", me); sd = sddl_sd(s);
        CHECK(AC(sd, r, FILE_READ_DATA) && !ok);
        CHECK(AC(sd, imp, FILE_READ_ATTRIBUTES) && ok);
        LocalFree(sd);
        CloseHandle(r);
        /* restricting SIDs: a second pass, only what both grant */
        BYTE bu[SECURITY_MAX_SID_SIZE]; sl = sizeof bu; CHECK(CreateWellKnownSid(WinBuiltinUsersSid, NULL, bu, &sl));
        SID_AND_ATTRIBUTES res = { bu, 0 };
        CHECK(CreateRestrictedToken(imp, 0, 0, NULL, 0, NULL, 1, &res, &r));
        sprintf(s, "O:BAG:BAD:(A;;FA;;;%s)(A;;0x1;;;BU)", me); sd = sddl_sd(s);
        CHECK(AC(sd, r, MAXIMUM_ALLOWED) && ok && granted == FILE_READ_DATA);
        CHECK(AC(sd, r, FILE_WRITE_DATA) && !ok);
        CHECK(AC(sd, imp, FILE_WRITE_DATA) && ok);
        LocalFree(sd);
        CloseHandle(r);
    }
    /* a mandatory label above the token's level: no write-up */
    sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)S:(ML;;NW;;;SI)");
    CHECK(AC(sd, imp, FILE_WRITE_DATA) && !ok);
    CHECK(AC(sd, imp, FILE_READ_DATA) && ok);
    LocalFree(sd);
    sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)S:(ML;;NW;;;LW)");
    CHECK(AC(sd, imp, FILE_WRITE_DATA) && ok);
    LocalFree(sd);
    /* object ACEs: only for their object type (AccessCheckByType) */
    {
        GUID g1 = { 0x11111111, 0x2222, 0x3333, { 4, 4, 5, 5, 6, 6, 7, 7 } }, g2 = { 0x99999999, 0x2222, 0x3333, { 4, 4, 5, 5, 6, 6, 7, 7 } };
        sd = sddl_sd("O:BAG:BAD:(OA;;CC;11111111-2222-3333-0404-050506060707;;WD)(OA;;DC;99999999-2222-3333-0404-050506060707;;WD)");
        CHECK(AC(sd, imp, ADS_RIGHT_DS_CREATE_CHILD) && !ok);   /* no object type: object ACEs with a type do not apply */
        OBJECT_TYPE_LIST list[2] = { { ACCESS_OBJECT_GUID, 0, &g1 }, { ACCESS_PROPERTY_SET_GUID, 0, &g2 } };
        len = sizeof(PRIVILEGE_SET);
        CHECK(AccessCheckByType(sd, NULL, imp, ADS_RIGHT_DS_CREATE_CHILD, list, 2, &map, ps, &len, &granted, &ok) && ok && granted == ADS_RIGHT_DS_CREATE_CHILD);
        len = sizeof(PRIVILEGE_SET);
        CHECK(AccessCheckByType(sd, NULL, imp, ADS_RIGHT_DS_DELETE_CHILD, list, 2, &map, ps, &len, &granted, &ok) && !ok);
        DWORD gl[2], sl2[2]; len = sizeof(PRIVILEGE_SET);
        CHECK(AccessCheckByTypeResultList(sd, NULL, imp, ADS_RIGHT_DS_DELETE_CHILD, list, 2, &map, ps, &len, gl, sl2));
        CHECK(gl[0] == 0 && sl2[0] == ERROR_ACCESS_DENIED && gl[1] == ADS_RIGHT_DS_DELETE_CHILD && sl2[1] == 0);
        list[0].Level = 1; len = sizeof(PRIVILEGE_SET); SetLastError(0xdeadbeef);
        CHECK(!AccessCheckByType(sd, NULL, imp, ADS_RIGHT_DS_CREATE_CHILD, list, 2, &map, ps, &len, &granted, &ok) && GetLastError() == ERROR_INVALID_PARAMETER);
        LocalFree(sd);
    }
    /* NtAccessCheck: NTSTATUS, the last error untouched */
    {
        NTSTATUS (WINAPI *nac)(PSECURITY_DESCRIPTOR, HANDLE, ACCESS_MASK, PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, PACCESS_MASK, PNTSTATUS) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAccessCheck");
        NTSTATUS st = 0x1abe11ed; ULONG nl = sizeof(PRIVILEGE_SET);
        sd = sddl_sd("O:BAG:BAD:(A;;FR;;;WD)");
        SetLastError(0xdeadbeef);
        CHECK(nac && nac(sd, imp, FILE_READ_DATA, &map, NULL, &nl, &granted, &st) == (NTSTATUS)0xC0000005 && GetLastError() == 0xdeadbeef && st == 0x1abe11ed);
        nl = 0; CHECK(nac(sd, imp, GENERIC_READ, &map, ps, &nl, &granted, &st) == (NTSTATUS)0xC00000E6 && nl == 0);
        nl = 0; CHECK(nac(sd, imp, FILE_READ_DATA, &map, ps, &nl, &granted, &st) == (NTSTATUS)0xC0000023 && nl == sizeof(PRIVILEGE_SET));
        nl = sizeof(PRIVILEGE_SET); CHECK(nac(sd, imp, FILE_WRITE_DATA, &map, ps, &nl, &granted, &st) == 0 && st == (NTSTATUS)0xC0000022 && granted == 0);
        CHECK(nac(sd, imp, FILE_READ_DATA, &map, ps, &nl, &granted, &st) == 0 && st == 0 && granted == FILE_READ_DATA);
        LocalFree(sd);
    }
#undef AC
    CloseHandle(imp); CloseHandle(proc);
}

/* ---- creation-time descriptors and inheritance (round 2). Bugs: CreateFile, CreateDirectory,
 * NtCreateFile, RegCreateKeyEx, CreateEvent & co ignored lpSecurityAttributes' descriptor; nothing
 * was inherited from a parent; a file without a stored descriptor reported a NULL DACL (Windows:
 * what the user profile passes on); SetSecurityInfo/SetNamedSecurityInfo stored GENERIC_* rights
 * unmapped and merged nothing inherited; SetKernelObjectSecurity kept nothing; any owner was taken;
 * CreatePrivateObjectSecurity, GetPrivateObjectSecurity, NtQuerySecurityObject did not exist. */
static int sddl_is(const char *got, const char *want, int line)
{
    if (!strcmp(got, want)) return 1;
    printf("  line %d: got  %s\n  line %d: want %s\n", line, got, line, want);
    return 0;
}
#define SDDL_IS(got, want) sddl_is(got, want, __LINE__)
static const char *expand_me(const char *t, const char *me)   /* "U" in the template: the user's SID */
{
    static char b[1024]; char *o = b;
    for (const char *p = t; *p; p++) {
        if (p[0] == ';' && p[1] == 'U' && p[2] == ')') { o += sprintf(o, ";%s)", me); p += 2; }
        else if (!strncmp(p, "O:U", 3) && (p[3] == 'G' || p[3] == 'D' || !p[3])) { o += sprintf(o, "O:%s", me); p += 2; }
        else *o++ = *p;
    }
    *o = 0;
    return b;
}
static const char *handle_sd_str(HANDLE h, SE_OBJECT_TYPE type, SECURITY_INFORMATION what)
{
    static char b[1024]; PSECURITY_DESCRIPTOR sd = NULL;
    DWORD e = GetSecurityInfo(h, type, what, NULL, NULL, NULL, NULL, &sd);
    if (e) { snprintf(b, sizeof b, "<error %lu>", e); return b; }
    snprintf(b, sizeof b, "%s", sd_str(sd, what));
    LocalFree(sd);
    return b;
}
static void test_creation_sd_r2(void)
{
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
    char me[128], dir[MAX_PATH], sub[MAX_PATH], f[MAX_PATH], g[MAX_PATH];
    { HANDLE t; BYTE b[256]; DWORD l; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t) && GetTokenInformation(t, TokenUser, b, sizeof b, &l)); strcpy(me, sid_str(((TOKEN_USER *)b)->User.Sid)); CloseHandle(t); }
#define ME(t) expand_me(t, me)
    char tmp[MAX_PATH]; GetTempPathA(MAX_PATH, tmp);
    /* a directory and a file made without a descriptor: what the profile passes on */
    sprintf(dir, "%stt_inh_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));
    CHECK(SDDL_IS(file_sd_str(dir, DACL_SECURITY_INFORMATION), ME("D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;U)")));
    sprintf(f, "%s\\plain.txt", dir);
    HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(SDDL_IS(handle_sd_str(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION), ME("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;U)")));
    CHECK(SDDL_IS(file_sd_str(f, OWNER_SECURITY_INFORMATION), ME("O:U")));
    CloseHandle(h); DeleteFileA(f);
    /* a directory with a descriptor: generic rights mapped in place, no AI; children inherit as Windows computes it */
    sprintf(sub, "%s\\withsd", dir);
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:(A;OICIIO;GA;;;CO)(A;CI;FR;;;BU)(A;OI;FR;;;WD)(A;OICINP;FW;;;AU)(A;OICIIO;FX;;;IU)(A;;GA;;;SY)");
        SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
        CHECK(CreateDirectoryA(sub, &sa));
        LocalFree(sd);
    }
    CHECK(SDDL_IS(file_sd_str(sub, DACL_SECURITY_INFORMATION), "D:(A;OICIIO;GA;;;CO)(A;CI;FR;;;BU)(A;OI;FR;;;WD)(A;OICINP;FW;;;AU)(A;OICIIO;FX;;;IU)(A;;FA;;;SY)"));
    sprintf(f, "%s\\child.txt", sub);
    h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
    CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), ME("D:AI(A;ID;FA;;;U)(A;ID;FR;;;WD)(A;ID;FW;;;AU)(A;ID;FX;;;IU)")));
    sprintf(g, "%s\\childdir", sub);
    CHECK(CreateDirectoryA(g, NULL));
    CHECK(SDDL_IS(file_sd_str(g, DACL_SECURITY_INFORMATION), ME("D:AI(A;ID;FA;;;U)(A;OICIIOID;GA;;;CO)(A;CIID;FR;;;BU)(A;OIIOID;FR;;;WD)(A;ID;FW;;;AU)(A;OICIID;FX;;;IU)")));
    /* a grandchild: NO_PROPAGATE stopped one level down, OI-only reaches the file through the inherit-only ACE */
    char gg[MAX_PATH]; sprintf(gg, "%s\\g.txt", g);
    h = CreateFileA(gg, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
    CHECK(SDDL_IS(file_sd_str(gg, DACL_SECURITY_INFORMATION), ME("D:AI(A;ID;FA;;;U)(A;ID;FR;;;WD)(A;ID;FX;;;IU)")));
    DeleteFileA(gg); RemoveDirectoryA(g);
    /* CreateFile with an empty DACL: kept as given (no inheritance); by handle and by name */
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:"); SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
        DeleteFileA(f);
        h = CreateFileA(f, GENERIC_WRITE, 0, &sa, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE);
        CHECK(SDDL_IS(handle_sd_str(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION), "D:"));
        CloseHandle(h);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:"));
        /* empty DACL denies GENERIC_WRITE on reopen; an existing file ignores the descriptor on OPEN_ALWAYS / CREATE_ALWAYS */
        LocalFree(sd); sd = sddl_sd("D:(A;;GA;;;WD)"); sa.lpSecurityDescriptor = sd;
        SetLastError(0xdeadbeef);
        CHECK(CreateFileA(f, GENERIC_WRITE, 0, &sa, CREATE_ALWAYS, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
        h = CreateFileA(f, READ_CONTROL, 0, &sa, OPEN_ALWAYS, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS); CloseHandle(h);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:"));
        LocalFree(sd);
        /* an owner the token may not give: ERROR_INVALID_OWNER, nothing made; an invalid descriptor too */
        sd = sddl_sd("O:SYD:(A;;GA;;;WD)"); sa.lpSecurityDescriptor = sd;
        char f2[MAX_PATH]; sprintf(f2, "%s\\owner.txt", sub);
        SetLastError(0xdeadbeef); h = CreateFileA(f2, GENERIC_WRITE, 0, &sa, CREATE_NEW, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_OWNER && GetFileAttributesA(f2) == INVALID_FILE_ATTRIBUTES);
        LocalFree(sd);
        SECURITY_DESCRIPTOR bad; InitializeSecurityDescriptor(&bad, SECURITY_DESCRIPTOR_REVISION); bad.Revision = 7; sa.lpSecurityDescriptor = &bad;
        SetLastError(0xdeadbeef); h = CreateFileA(f2, GENERIC_WRITE, 0, &sa, CREATE_NEW, 0, NULL);
        CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_UNKNOWN_REVISION && GetFileAttributesA(f2) == INVALID_FILE_ATTRIBUTES);
        SetLastError(0xdeadbeef); CHECK(!CreateDirectoryA(f2, &sa) && GetLastError() == ERROR_UNKNOWN_REVISION);
        if (!uac) {   /* Administrators may own what an elevated administrator makes */
            sd = sddl_sd("O:BAD:(A;;FA;;;WD)"); sa.lpSecurityDescriptor = sd;
            h = CreateFileA(f2, GENERIC_WRITE, 0, &sa, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
            CHECK(SDDL_IS(file_sd_str(f2, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), "O:BAD:(A;;FA;;;WD)"));
            DeleteFileA(f2); LocalFree(sd);
        }
    }
    /* W19-98: empty DACL on f with no FILE_DELETE_CHILD on sub denies DeleteFileA; owner grants DELETE via WRITE_DAC to clean up */
    SetLastError(0xdeadbeef);
    CHECK(!DeleteFileA(f) && GetLastError() == ERROR_ACCESS_DENIED);
    {
        PSECURITY_DESCRIPTOR dsd = sddl_sd("D:(A;;SD;;;WD)");
        CHECK(SetFileSecurityA(f, DACL_SECURITY_INFORMATION, dsd));
        LocalFree(dsd);
    }
    CHECK(DeleteFileA(f));
    /* SetNamedSecurityInfo: explicit ACEs (mapped) plus what the parent passes on, AI; SetFileSecurity: as given;
     * PROTECTED_DACL_SECURITY_INFORMATION: as given, P */
    h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:(A;;GA;;;BG)(A;ID;FA;;;LS)"); BOOL p, d; PACL acl = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &p, &acl, &d));
        CHECK(SetNamedSecurityInfoA(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL) == ERROR_SUCCESS);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), ME("D:AI(A;;FA;;;BG)(A;ID;FA;;;U)(A;ID;FR;;;WD)(A;ID;FW;;;AU)(A;ID;FX;;;IU)")));
        CHECK(SetNamedSecurityInfoA(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL) == ERROR_SUCCESS);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:PAI(A;;FA;;;BG)(A;;FA;;;LS)"));
        CHECK(SetFileSecurityA(f, DACL_SECURITY_INFORMATION, sd));
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:(A;;FA;;;BG)(A;ID;FA;;;LS)"));
        /* a NULL DACL stays NULL */
        CHECK(SetNamedSecurityInfoA(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:NO_ACCESS_CONTROL"));
        /* the owner: the user, else ERROR_INVALID_OWNER (SetFileSecurity and SetNamedSecurityInfo; tested while WRITE_OWNER is granted) */
        BYTE sys[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sys; CHECK(CreateWellKnownSid(WinLocalSystemSid, NULL, sys, &sl));
        CHECK(SetNamedSecurityInfoA(f, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sys, NULL, NULL, NULL) == ERROR_INVALID_OWNER);
        CHECK(SetNamedSecurityInfoA(f, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL) == ERROR_SUCCESS);
        /* a change of the directory reaches the file's live inherited part */
        PSECURITY_DESCRIPTOR dsd = sddl_sd("D:(A;OI;FR;;;RD)"); PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(dsd, &p, &dacl, &d));
        CHECK(SetNamedSecurityInfoA(sub, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS);
        CHECK(SDDL_IS(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:AI(A;;FA;;;BG)(A;ID;FR;;;RD)"));
        LocalFree(dsd); LocalFree(sd);
    }
    /* W19-98: after sub is restricted to RD-only, f lacks DELETE and sub lacks FILE_DELETE_CHILD -> ERROR_ACCESS_DENIED */
    SetLastError(0xdeadbeef);
    CHECK(!DeleteFileA(f) && GetLastError() == ERROR_ACCESS_DENIED);
    {
        PSECURITY_DESCRIPTOR dsd = sddl_sd("D:(A;;SD;;;WD)");
        CHECK(SetFileSecurityA(f, DACL_SECURITY_INFORMATION, dsd));
        LocalFree(dsd);
    }
    CHECK(DeleteFileA(f));
    /* NtCreateFile: ObjectAttributes' descriptor */
    {
        NTSTATUS (WINAPI *ntcf)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateFile");
        WCHAR wp[MAX_PATH + 8] = L"\\??\\"; MultiByteToWideChar(CP_ACP, 0, f, -1, wp + 4, MAX_PATH);
        UNICODE_STRING us = { (USHORT)(wcslen(wp) * 2), (USHORT)(wcslen(wp) * 2 + 2), wp };
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:(A;;GR;;;WD)");
        OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io;
        memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &us; oa.Attributes = OBJ_CASE_INSENSITIVE; oa.SecurityDescriptor = sd;
        CHECK(ntcf && ntcf(&h, GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0, 0, 2 /* FILE_CREATE */, 0x20 /* SYNCHRONOUS_IO_NONALERT */, NULL, 0) == 0);
        CHECK(SDDL_IS(handle_sd_str(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;FR;;;WD)"));
        CloseHandle(h); LocalFree(sd);
        PSECURITY_DESCRIPTOR dsd = sddl_sd("D:(A;;FA;;;WD)");
        SetFileSecurityA(f, DACL_SECURITY_INFORMATION, dsd);
        DeleteFileA(f);
        SetFileSecurityA(sub, DACL_SECURITY_INFORMATION, dsd);
        LocalFree(dsd);
    }
    RemoveDirectoryA(sub);
    RemoveDirectoryA(dir);
    /* kernel objects: the creator's descriptor (mapped to the object's rights), else the token's defaults */
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:(A;;GA;;;WD)(A;;GR;;;BU)"); SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
        HANDLE e = CreateEventA(&sa, TRUE, FALSE, NULL); CHECK(e != NULL);
        CHECK(SDDL_IS(handle_sd_str(e, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;0x1f0003;;;WD)(A;;CCRC;;;BU)"));
        CHECK(SDDL_IS(handle_sd_str(e, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION), uac ? ME("O:U") : "O:BA"));
        HANDLE m = CreateMutexA(&sa, FALSE, NULL); CHECK(SDDL_IS(handle_sd_str(m, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;0x1f0001;;;WD)(A;;CCRC;;;BU)"));
        HANDLE s = CreateSemaphoreA(&sa, 0, 1, NULL); CHECK(SDDL_IS(handle_sd_str(s, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;0x1f0003;;;WD)(A;;CCRC;;;BU)"));
        HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL); CHECK(SDDL_IS(handle_sd_str(fm, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;CCDCLCSWRPSDRCWDWO;;;WD)(A;;CCLCRC;;;BU)"));
        HANDLE nt = CreateEventA(&sa, TRUE, FALSE, "tt_sd_named_event"); CHECK(SDDL_IS(handle_sd_str(nt, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;0x1f0003;;;WD)(A;;CCRC;;;BU)"));
        CloseHandle(m); CloseHandle(s); CloseHandle(fm); CloseHandle(nt);
        /* SetKernelObjectSecurity keeps it */
        LocalFree(sd); sd = sddl_sd("D:(A;;0x1;;;AU)");
        CHECK(SetKernelObjectSecurity(e, DACL_SECURITY_INFORMATION, sd));
        CHECK(SDDL_IS(handle_sd_str(e, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;;CC;;;AU)"));
        CloseHandle(e);
        /* no descriptor: owner and group of the token, its default DACL with the object's rights */
        e = CreateEventA(NULL, TRUE, FALSE, NULL);
        { const char *got = handle_sd_str(e, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);   /* + the logon SID's read/execute */
          const char *want = uac ? ME("O:UD:(A;;0x1f0003;;;U)(A;;0x1f0003;;;SY)(A;;0x120001;;;S-1-5-5-")
                                 : "O:BAD:(A;;0x1f0003;;;BA)(A;;0x1f0003;;;SY)(A;;0x120001;;;S-1-5-5-";
          CHECK(!strncmp(got, want, strlen(want))); }
        { PSECURITY_DESCRIPTOR x = NULL; PACL d = NULL; CHECK(GetSecurityInfo(e, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &d, NULL, &x) == 0 && d && d->AceCount == 3); LocalFree(x); }
        CloseHandle(e);
        /* DuplicateTokenEx keeps the descriptor on the new token (bug: ignored) */
        { HANDLE pt, dt; PSECURITY_DESCRIPTOR tsd = sddl_sd("D:(A;NP;GA;;;SU)"); SECURITY_ATTRIBUTES tsa = { sizeof tsa, tsd, FALSE };
          CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &pt) && DuplicateTokenEx(pt, MAXIMUM_ALLOWED, &tsa, SecurityImpersonation, TokenImpersonation, &dt));
          CHECK(SDDL_IS(handle_sd_str(dt, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION), "D:(A;NP;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SU)"));
          CloseHandle(dt); CloseHandle(pt); LocalFree(tsd); }
        /* invalid descriptors fail the creation */
        SECURITY_DESCRIPTOR bad; InitializeSecurityDescriptor(&bad, SECURITY_DESCRIPTOR_REVISION); bad.Revision = 7; sa.lpSecurityDescriptor = &bad;
        SetLastError(0xdeadbeef); CHECK(!CreateEventA(&sa, TRUE, FALSE, NULL) && GetLastError() == ERROR_UNKNOWN_REVISION);
        SetLastError(0xdeadbeef); CHECK(!CreateMutexA(&sa, FALSE, "tt_sd_bad_mutex") && GetLastError() == ERROR_UNKNOWN_REVISION);
        SetLastError(0xdeadbeef); CHECK(!CreateWaitableTimerA(&sa, TRUE, NULL) && GetLastError() == ERROR_UNKNOWN_REVISION);
        LocalFree(sd);
    }
    /* registry keys: RegCreateKeyEx's descriptor, inherited by subkeys; RegSetKeySecurity; GetSecurityInfo/GetNamedSecurityInfo */
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("D:(A;CI;GA;;;WD)(A;;GR;;;BU)"); SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
        HKEY k, c; DWORD disp; BYTE buf[512]; DWORD len;
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSdTest");
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSdTest", 0, NULL, 0, KEY_ALL_ACCESS, &sa, &k, &disp) == 0 && disp == REG_CREATED_NEW_KEY);
        len = sizeof buf; CHECK(RegGetKeySecurity(k, DACL_SECURITY_INFORMATION, buf, &len) == 0 && SDDL_IS(sd_str(buf, DACL_SECURITY_INFORMATION), "D:(A;CI;KA;;;WD)(A;;KR;;;BU)"));
        CHECK(RegCreateKeyExA(k, "child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, &disp) == 0);
        CHECK(SDDL_IS(handle_sd_str(c, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION), "D:AI(A;CIID;KA;;;WD)"));
        /* owned by Administrators for an elevated caller, by the user for the filtered token (Windows: the token's owner) */
        { const char *o = handle_sd_str(c, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION);
          CHECK(uac ? !strncmp(o, "O:S-1-5-21-", 11) : SDDL_IS(o, "O:BA")); }
        { PSECURITY_DESCRIPTOR x = NULL; PACL d = NULL;
          CHECK(GetNamedSecurityInfoA("CURRENT_USER\\Software\\TitaniaSdTest\\child", SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &d, NULL, &x) == 0);
          CHECK(SDDL_IS(sd_str(x, DACL_SECURITY_INFORMATION), "D:AI(A;CIID;KA;;;WD)")); LocalFree(x);
          CHECK(GetNamedSecurityInfoA("CURRENT_USER\\Software\\TitaniaSdTest\\nope", SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, &d, NULL, &x) == ERROR_FILE_NOT_FOUND); }
        /* an existing key ignores the descriptor */
        HKEY k2; CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSdTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, &disp) == 0 && disp == REG_OPENED_EXISTING_KEY);
        len = sizeof buf; CHECK(RegGetKeySecurity(k2, DACL_SECURITY_INFORMATION, buf, &len) == 0 && SDDL_IS(sd_str(buf, DACL_SECURITY_INFORMATION), "D:(A;CI;KA;;;WD)(A;;KR;;;BU)"));
        RegCloseKey(k2);
        LocalFree(sd); sd = sddl_sd("D:(A;;KR;;;AU)");
        CHECK(RegSetKeySecurity(c, DACL_SECURITY_INFORMATION, sd) == 0);
        CHECK(SDDL_IS(handle_sd_str(c, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION), "D:(A;;KR;;;AU)"));
        /* a key handle only (Windows: ERROR_INVALID_HANDLE for other objects) */
        HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL); PSECURITY_DESCRIPTOR x = NULL;
        CHECK(GetSecurityInfo(e, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &x) == ERROR_INVALID_HANDLE);
        CloseHandle(e);
        /* SetSecurityInfo on a key: explicit plus inherited */
        { BOOL p, d; PACL acl = NULL; LocalFree(sd); sd = sddl_sd("D:(A;;GR;;;IU)"); CHECK(GetSecurityDescriptorDacl(sd, &p, &acl, &d));
          CHECK(SetSecurityInfo(c, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL) == 0);
          CHECK(SDDL_IS(handle_sd_str(c, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION), "D:AI(A;;KR;;;IU)(A;CIID;KA;;;WD)")); }
        RegCloseKey(c); RegCloseKey(k);
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSdTest");
        LocalFree(sd);
    }
    /* CreatePrivateObjectSecurity & co */
    {
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PSECURITY_DESCRIPTOR parent = sddl_sd("O:BAG:SYD:(A;OICI;GA;;;WD)(A;CI;GR;;;BU)"), creator = sddl_sd("D:(A;;GW;;;AU)"), out = NULL;
        HANDLE tok; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
        CHECK(CreatePrivateObjectSecurity(parent, NULL, &out, FALSE, tok, &map));
        CHECK(SDDL_IS(sd_str(out, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), uac ? ME("O:UD:(A;ID;FA;;;WD)") : "O:BAD:(A;ID;FA;;;WD)"));
        CHECK(DestroyPrivateObjectSecurity(&out));
        CHECK(CreatePrivateObjectSecurity(parent, NULL, &out, TRUE, tok, &map));
        CHECK(SDDL_IS(sd_str(out, DACL_SECURITY_INFORMATION), "D:(A;ID;FA;;;WD)(A;OICIIOID;GA;;;WD)(A;ID;FR;;;BU)(A;CIIOID;GR;;;BU)"));
        DestroyPrivateObjectSecurity(&out);
        CHECK(CreatePrivateObjectSecurity(parent, creator, &out, FALSE, tok, &map));
        CHECK(SDDL_IS(sd_str(out, DACL_SECURITY_INFORMATION), "D:(A;;FW;;;AU)"));
        DestroyPrivateObjectSecurity(&out);
        CHECK(CreatePrivateObjectSecurityEx(parent, creator, &out, NULL, FALSE, SEF_DACL_AUTO_INHERIT, tok, &map));
        CHECK(SDDL_IS(sd_str(out, DACL_SECURITY_INFORMATION), "D:AI(A;;FW;;;AU)(A;ID;FA;;;WD)"));
        BYTE buf[512]; DWORD need = 0;
        CHECK(GetPrivateObjectSecurity(out, GROUP_SECURITY_INFORMATION, buf, sizeof buf, &need) && SDDL_IS(sd_str(buf, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION), sd_str(out, GROUP_SECURITY_INFORMATION)));
        SetLastError(0xdeadbeef); CHECK(!GetPrivateObjectSecurity(out, DACL_SECURITY_INFORMATION, buf, 5, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 5);
        PSECURITY_DESCRIPTOR mod = sddl_sd("D:(A;;GA;;;LS)");
        CHECK(SetPrivateObjectSecurity(DACL_SECURITY_INFORMATION, mod, &out, &map, tok));
        CHECK(SDDL_IS(sd_str(out, DACL_SECURITY_INFORMATION), "D:(A;;FA;;;LS)"));
        DestroyPrivateObjectSecurity(&out);
        PSECURITY_DESCRIPTOR sys = sddl_sd("O:SYD:");
        SetLastError(0xdeadbeef); CHECK(!CreatePrivateObjectSecurity(NULL, sys, &out, FALSE, tok, &map) && GetLastError() == ERROR_INVALID_OWNER);
        CHECK(CreatePrivateObjectSecurityEx(NULL, sys, &out, NULL, FALSE, SEF_AVOID_OWNER_CHECK, tok, &map) && SDDL_IS(sd_str(out, OWNER_SECURITY_INFORMATION), "O:SY"));
        DestroyPrivateObjectSecurity(&out);
        LocalFree(sys); LocalFree(mod); LocalFree(parent); LocalFree(creator); CloseHandle(tok);
    }
    /* SetSecurityDescriptorControl changes only the inheritance bits (bug: SE_DACL_PRESENT etc. could be set) */
    {
        SECURITY_DESCRIPTOR a; SECURITY_DESCRIPTOR_CONTROL c; DWORD rev;
        InitializeSecurityDescriptor(&a, SECURITY_DESCRIPTOR_REVISION);
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorControl(&a, SE_DACL_PRESENT, SE_DACL_PRESENT) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!SetSecurityDescriptorControl(&a, SE_DACL_PROTECTED, SE_DACL_PROTECTED | SE_OWNER_DEFAULTED) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(GetSecurityDescriptorControl(&a, &c, &rev) && c == 0);
        SetLastError(0xdeadbeef); CHECK(SetSecurityDescriptorControl(&a, SE_DACL_PROTECTED | SE_SACL_AUTO_INHERITED, SE_DACL_PROTECTED) && GetLastError() == 0xdeadbeef);
        CHECK(GetSecurityDescriptorControl(&a, &c, &rev) && c == SE_DACL_PROTECTED);
    }
    /* GetSecurityInfo/SetSecurityInfo: a NULL handle first, then the object type */
    {
        PSECURITY_DESCRIPTOR x = NULL; HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(GetSecurityInfo(NULL, SE_DS_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &x) == ERROR_INVALID_HANDLE);
        CHECK(GetSecurityInfo(e, SE_DS_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &x) == ERROR_INVALID_PARAMETER);
        CHECK(GetSecurityInfo(e, SE_REGISTRY_WOW64_32KEY, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &x) == ERROR_INVALID_PARAMETER);
        CHECK(SetSecurityInfo(e, (SE_OBJECT_TYPE)0, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CHECK(GetSecurityInfo(e, SE_WMIGUID_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &x) == 0); LocalFree(x);
        /* NtQuerySecurityObject: the same descriptor, NTSTATUS sizes */
        NTSTATUS (WINAPI *nq)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySecurityObject");
        BYTE b[512]; ULONG need = 0;
        CHECK(nq && nq(e, DACL_SECURITY_INFORMATION, b, 4, &need) == (NTSTATUS)0xC0000023 && need > 20);
        CHECK(nq(e, DACL_SECURITY_INFORMATION, b, sizeof b, &need) == 0 && !strncmp(sd_str(b, DACL_SECURITY_INFORMATION), "D:(A;;0x1f0003;;;", 17));
        CloseHandle(e);
    }
#undef ME
}

/* ---- SDDL round 2. Bugs: XA/XD/XU/ZA (conditional ACEs) were refused both ways, AddConditionalAce
 * was ERROR_NOT_SUPPORTED, "UD" was unknown, the computer's administrator/guest printed as SIDs,
 * a ':' inside a condition split the string, LABEL_SECURITY_INFORMATION on files kept nothing. */
static void test_sddl_r2(void)
{
    static const char *const rt[] = {
        "D:(XA;;FA;;;WD;(Member_of {SID(BA)}))",
        "D:(XD;OICI;FW;;;AU;(@User.Title == \"PM\"))",
        "D:(XA;;FR;;;WD;((@User.Project Any_of {\"a:b\", \"c\"}) && (!(@Device.Managed == 1))))",
        "D:(XA;;FA;;;BU;((Exists @Resource.Dept) || (@User.Level >= 0x10)))",
        "D:(XA;;FA;;;WD;(Not_Member_of {SID(S-1-5-21-1-2-3-1000), SID(AU)}))",
        "D:(ZA;;CR;11111111-2222-3333-0404-050506060707;;WD;(@User.clearance <= -3))",
        "S:(XU;SA;FA;;;WD;(Device_Member_of {SID(BA)}))",
        "O:LAG:UDD:(A;;FA;;;LG)",
    };
    for (int i = 0; i < (int)(sizeof rt / sizeof *rt); i++) CHECK(sddl_roundtrip(rt[i]));
    /* the binary form of a condition */
    PSECURITY_DESCRIPTOR sd = sddl_sd("D:(XA;;FA;;;WD;(Member_of {SID(BA)}))"); BOOL p, d; PACL acl = NULL; ACE_HEADER *h = NULL;
    CHECK(sd && GetSecurityDescriptorDacl(sd, &p, &acl, &d) && acl && GetAce(acl, 0, (void **)&h) && h->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE);
    if (h) {
        BYTE *sidp = (BYTE *)h + 8, *c = sidp + GetLengthSid(sidp);
        static const BYTE want[] = { 'a', 'r', 't', 'x', 0x50, 21, 0, 0, 0, 0x51, 16, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0, 0x89, 0 };
        CHECK(h->AceSize == 8 + 12 + sizeof want && !memcmp(c, want, sizeof want));
    }
    LocalFree(sd);
    /* malformed conditions */
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(XA;;FA;;;WD;(@User.x ==))", 1, &sd, NULL) && GetLastError() == ERROR_INVALID_ACL);
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(XA;;FA;;;WD;(Member_of {SID(BA)}", 1, &sd, NULL));
    SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;FA;;;WD;(Member_of {SID(BA)}))", 1, &sd, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* the aliases */
    PSID s = NULL;
    CHECK(ConvertStringSidToSidA("UD", &s) && !strcmp(sid_str(s), "S-1-5-84-0-0-0-0-0")); LocalFree(s);
    /* AddConditionalAce */
    {
        BYTE buf[256]; PACL a = (PACL)buf; BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd, need = 0;
        CHECK(InitializeAcl(a, sizeof buf, ACL_REVISION) && CreateWellKnownSid(WinWorldSid, NULL, wd, &sl));
        CHECK(AddConditionalAce(a, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", &need));
        SECURITY_DESCRIPTOR abs; InitializeSecurityDescriptor(&abs, 1); SetSecurityDescriptorDacl(&abs, TRUE, a, FALSE);
        CHECK(!strcmp(sd_str(&abs, DACL_SECURITY_INFORMATION), "D:(XA;;FA;;;WD;(Member_of {SID(BA)}))"));
        SetLastError(0xdeadbeef); CHECK(!AddConditionalAce(a, ACL_REVISION, 0, ACCESS_ALLOWED_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", &need) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef); CHECK(!AddConditionalAce(a, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of", &need) && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE small[16]; PACL b = (PACL)small; CHECK(InitializeAcl(b, sizeof small, ACL_REVISION));
        SetLastError(0xdeadbeef); CHECK(!AddConditionalAce(b, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", &need) &&
                                        GetLastError() == ERROR_ALLOTTED_SPACE_EXCEEDED && need > sizeof small);
    }
    /* LABEL_SECURITY_INFORMATION on a file: stored without SeSecurityPrivilege, read back */
    {
        char path[MAX_PATH]; GetTempPathA(MAX_PATH, path); sprintf(path + strlen(path), "tt_label_%lu.txt", GetCurrentProcessId());
        HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CHECK(f != INVALID_HANDLE_VALUE); CloseHandle(f);
        sd = sddl_sd("S:(ML;;NW;;;LW)");
        CHECK(SetFileSecurityA(path, LABEL_SECURITY_INFORMATION, sd));
        CHECK(!strcmp(file_sd_str(path, LABEL_SECURITY_INFORMATION), "S:(ML;;NW;;;LW)"));
        LocalFree(sd); sd = sddl_sd("S:(ML;;NWNR;;;HI)"); PACL sacl = NULL;
        CHECK(GetSecurityDescriptorSacl(sd, &p, &sacl, &d));
        CHECK(SetNamedSecurityInfoA(path, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, sacl) == ERROR_SUCCESS);
        CHECK(!strcmp(file_sd_str(path, LABEL_SECURITY_INFORMATION), "S:(ML;;NRNW;;;HI)"));
        LocalFree(sd);
        DeleteFileA(path);
    }
    /* kernel objects: LABEL_SECURITY_INFORMATION replaces the label; none set: no SACL at all (the
     * getters leave their outputs alone for an absent part) */
    {
        BYTE lw[SECURITY_MAX_SID_SIZE], buf[256], abuf[64]; DWORD sl = sizeof lw, need; PACL a = (PACL)abuf, got = (PACL)1; BOOL pr = 5, df = 5;
        HANDLE e = CreateEventA(NULL, TRUE, FALSE, "Local\\tt_sec_label_ev1");
        CHECK(GetKernelObjectSecurity(e, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need));
        /* Win11 26100: when absent, GetSecurityDescriptor{D,S}acl leaves *pAcl untouched and clears *lpbDefaulted to FALSE */
        CHECK(GetSecurityDescriptorSacl(buf, &pr, &got, &df) && !pr && got == (PACL)1 && !df);
        CHECK(CreateWellKnownSid(WinLowLabelSid, NULL, lw, &sl) && InitializeAcl(a, sizeof abuf, ACL_REVISION));
        SetLastError(0xdeadbeef); CHECK(!AddMandatoryAce(a, ACL_REVISION, 0, 0x1234, lw) && GetLastError() == ERROR_INVALID_PARAMETER && a->AceCount == 0);
        CHECK(AddMandatoryAce(a, ACL_REVISION3, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, lw) && a->AclRevision == ACL_REVISION3);   /* the ACL takes the higher revision */
        SECURITY_DESCRIPTOR abs; InitializeSecurityDescriptor(&abs, 1); SetSecurityDescriptorSacl(&abs, TRUE, a, FALSE);
        CHECK(SetKernelObjectSecurity(e, LABEL_SECURITY_INFORMATION, &abs));
        CHECK(GetKernelObjectSecurity(e, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need) && !strcmp(sd_str(buf, LABEL_SECURITY_INFORMATION), "S:(ML;;NW;;;LW)"));
        CHECK(GetSecurityDescriptorSacl(buf, &pr, &got, &df) && pr && got->AclRevision == ACL_REVISION3);
        SetSecurityDescriptorSacl(&abs, FALSE, NULL, FALSE);
        CHECK(SetKernelObjectSecurity(e, LABEL_SECURITY_INFORMATION, &abs));
        CHECK(GetKernelObjectSecurity(e, LABEL_SECURITY_INFORMATION, buf, sizeof buf, &need) && GetSecurityDescriptorSacl(buf, &pr, &got, &df) && pr && got && got->AceCount == 0);
        CloseHandle(e);
    }
}

/* ---- review of round 2 (each check names its finding) */
static DWORD WINAPI quick_thread(void *p) { (void)p; return 0; }
static void test_review_r2(void)
{
    HANDLE proc, imp; DWORD l;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp));
    /* H1: any number of restricting SIDs (Chromium's sandbox passes the user and every group) */
    {
        BYTE b[2048], u[256]; TOKEN_GROUPS *g = (TOKEN_GROUPS *)b; SID_AND_ATTRIBUTES res[40]; DWORD n = 0; HANDLE r;
        CHECK(GetTokenInformation(proc, TokenUser, u, sizeof u, &l)); res[n].Sid = ((TOKEN_USER *)u)->User.Sid; res[n++].Attributes = 0;
        CHECK(GetTokenInformation(proc, TokenGroups, b, sizeof b, &l));
        for (DWORD i = 0; i < g->GroupCount && n < 40; i++) if (!(g->Groups[i].Attributes & SE_GROUP_INTEGRITY)) { res[n].Sid = g->Groups[i].Sid; res[n++].Attributes = 0; }
        for (DWORD i = 0; i < g->GroupCount && n < 40; i++) if (!(g->Groups[i].Attributes & SE_GROUP_INTEGRITY)) { res[n].Sid = g->Groups[i].Sid; res[n++].Attributes = 0; }   /* twice: 19 */
        CHECK(n > 16);
        CHECK(CreateRestrictedToken(imp, 0, 0, NULL, 0, NULL, n, res, &r));
        BYTE rb[4096]; DWORD need = 0;
        CHECK(!GetTokenInformation(r, TokenRestrictedSids, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need <= sizeof rb);
        CHECK(GetTokenInformation(r, TokenRestrictedSids, rb, sizeof rb, &l) && ((TOKEN_GROUPS *)rb)->GroupCount == n && EqualSid(((TOKEN_GROUPS *)rb)->Groups[n - 1].Sid, res[n - 1].Sid));
        CloseHandle(r);
    }
    /* H2: ACLs with ACE types the inheritance code reads are validated (bug: heap corruption) */
    {
        BYTE acl[64]; PACL a = (PACL)acl; BYTE sy[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof sy;
        CHECK(CreateWellKnownSid(WinLocalSystemSid, NULL, sy, &sl));
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        struct { BYTE ace[16]; DWORD acesize; } cases[3];
        /* a callback ACE whose SID claims 15 sub-authorities */
        BYTE *c = cases[0].ace; c[0] = ACCESS_ALLOWED_CALLBACK_ACE_TYPE; c[1] = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE; *(WORD *)(c + 2) = 16; *(DWORD *)(c + 4) = GENERIC_ALL;
        memcpy(c + 8, sy, 8); c[9] = 15; cases[0].acesize = 16;
        /* a 4-byte ACE of an unknown type */
        c = cases[1].ace; memset(c, 0, 16); c[0] = 0x20; *(WORD *)(c + 2) = 4; cases[1].acesize = 4;
        /* an object ACE shorter than 12 bytes */
        c = cases[2].ace; memset(c, 0, 16); c[0] = ACCESS_ALLOWED_OBJECT_ACE_TYPE; *(WORD *)(c + 2) = 8; *(DWORD *)(c + 4) = 0x100; cases[2].acesize = 8;
        char dir[MAX_PATH]; GetTempPathA(MAX_PATH, dir); sprintf(dir + strlen(dir), "tt_badacl_%lu", GetCurrentProcessId());
        CHECK(CreateDirectoryA(dir, NULL));
        for (int k = 0; k < 3; k++) {
            CHECK(InitializeAcl(a, sizeof acl, ACL_REVISION));
            memcpy(a + 1, cases[k].ace, cases[k].acesize); a->AceCount = 1; a->AclSize = (WORD)(sizeof(ACL) + cases[k].acesize);
            SECURITY_DESCRIPTOR sd; InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE);
            SetSecurityDescriptorOwner(&sd, sy, FALSE); SetSecurityDescriptorGroup(&sd, sy, FALSE);
            SetLastError(0xdeadbeef); CHECK(!SetFileSecurityA(dir, DACL_SECURITY_INFORMATION, &sd) && GetLastError() == ERROR_INVALID_ACL);
            void *out = NULL; HANDLE tok; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
            SetLastError(0xdeadbeef); CHECK(!CreatePrivateObjectSecurity(&sd, NULL, &out, TRUE, tok, &map) && GetLastError() == ERROR_INVALID_ACL);
            CloseHandle(tok);
            TOKEN_DEFAULT_DACL dd = { a };
            SetLastError(0xdeadbeef); CHECK(!SetTokenInformation(imp, TokenDefaultDacl, &dd, sizeof dd) && GetLastError() == ERROR_INVALID_ACL);
            NTSTATUS (WINAPI *nss)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetSecurityObject");
            HANDLE e = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(nss && nss(e, DACL_SECURITY_INFORMATION, &sd) == (NTSTATUS)0xC0000077 /* STATUS_INVALID_ACL */);
            CloseHandle(e);
        }
        char f[MAX_PATH]; sprintf(f, "%s\\c.txt", dir);
        HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); CHECK(h != INVALID_HANDLE_VALUE); CloseHandle(h);
        CHECK(strncmp(file_sd_str(f, DACL_SECURITY_INFORMATION), "D:AI(", 5) == 0);
        DeleteFileA(f); RemoveDirectoryA(dir);
    }
    /* M1: an inherited ACL that would pass 64 KB fails (bug: AclSize wrapped) */
    {
        DWORD n = 2000, size = sizeof(ACL) + n * 20;
        PACL big = malloc(size); BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd;
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl) && InitializeAcl(big, size, ACL_REVISION));
        BYTE co[SECURITY_MAX_SID_SIZE]; sl = sizeof co; CHECK(CreateWellKnownSid(WinCreatorOwnerSid, NULL, co, &sl));
        for (DWORD i = 0; i < n; i++) CHECK(AddAccessAllowedAceEx(big, ACL_REVISION, CONTAINER_INHERIT_ACE, GENERIC_ALL, co));   /* CREATOR OWNER: split in two for a container */
        SECURITY_DESCRIPTOR sd; InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, big, FALSE);
        SetSecurityDescriptorOwner(&sd, wd, FALSE); SetSecurityDescriptorGroup(&sd, wd, FALSE);
        GENERIC_MAPPING map = { KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS };
        void *out = NULL;
        SetLastError(0xdeadbeef); CHECK(!CreatePrivateObjectSecurity(&sd, NULL, &out, TRUE, imp, &map) && GetLastError() == ERROR_INVALID_ACL);
        CHECK(CreatePrivateObjectSecurity(&sd, NULL, &out, FALSE, imp, &map)); DestroyPrivateObjectSecurity(&out);   /* a non-container takes none of them */
        SECURITY_DESCRIPTOR ksd; InitializeSecurityDescriptor(&ksd, 1); SetSecurityDescriptorDacl(&ksd, TRUE, big, FALSE);   /* no owner: WD may not own a key */
        SECURITY_ATTRIBUTES sa = { sizeof sa, &ksd, FALSE }; HKEY k, ch; DWORD disp; BYTE buf[256]; DWORD len = sizeof buf;
        { PSECURITY_DESCRIPTOR all = sddl_sd("D:(A;CI;KA;;;WD)");   /* left by an interrupted run */
          if (!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSdBig", 0, WRITE_DAC, &k)) { RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, all); RegCloseKey(k); }
          LocalFree(all); }
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSdBig");
        CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSdBig", 0, NULL, 0, KEY_ALL_ACCESS, &sa, &k, &disp) == 0);
        CHECK(RegCreateKeyExA(k, "child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ch, &disp) == 0);
        CHECK(RegGetKeySecurity(ch, DACL_SECURITY_INFORMATION, buf, &len) == ERROR_INVALID_ACL);
        /* its DACL (CREATOR OWNER only, not substituted in an explicit one) grants nothing on the key itself: the
         * owner's implicit WRITE_DAC lets it be deleted (Windows: RegDeleteTree is denied before) */
        RegCloseKey(ch); RegCloseKey(k);
        { PSECURITY_DESCRIPTOR all = sddl_sd("D:(A;CI;KA;;;WD)");
          CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaSdBig", 0, WRITE_DAC, &k) == 0 && RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, all) == 0);
          RegCloseKey(k); LocalFree(all); }
        CHECK(RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaSdBig") == 0);
        free(big);
    }
    /* M2: a condition token whose length would wrap a 32-bit bounds check */
    {
        BYTE acl[64]; PACL a = (PACL)acl; BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd;
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl) && InitializeAcl(a, sizeof acl, ACL_REVISION));
        BYTE *c = (BYTE *)(a + 1); c[0] = ACCESS_ALLOWED_CALLBACK_ACE_TYPE; c[1] = 0; *(WORD *)(c + 2) = 8 + 12 + 12; *(DWORD *)(c + 4) = FILE_ALL_ACCESS;
        memcpy(c + 8, wd, 12); memcpy(c + 20, "artx", 4); c[24] = 0x10; *(DWORD *)(c + 25) = 0xFFFFFFFE; c[29] = c[30] = c[31] = 0;
        a->AceCount = 1; a->AclSize = sizeof(ACL) + 32;
        SECURITY_DESCRIPTOR sd; InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE);
        char *str = NULL;
        SetLastError(0xdeadbeef); CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(&sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL) && GetLastError() == ERROR_INVALID_ACL);
        c[24] = 0x18;   /* an octet string with the same length */
        SetLastError(0xdeadbeef); CHECK(!ConvertSecurityDescriptorToStringSecurityDescriptorA(&sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL) && GetLastError() == ERROR_INVALID_ACL);
    }
    /* L2, L3: condition integers beyond 64 bits and unbounded nesting are refused */
    {
        PSECURITY_DESCRIPTOR sd = NULL;
        SetLastError(0xdeadbeef); CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(XA;;FA;;;WD;(@User.x == 0x9999999999999999999999910))", 1, &sd, NULL) && GetLastError() == ERROR_INVALID_ACL);
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(XA;;FA;;;WD;(@User.x == -9223372036854775808))", 1, &sd, NULL)); LocalFree(sd);
        static char deep[4096]; char *p = deep; p += sprintf(p, "D:(XA;;FA;;;WD;");
        for (int i = 0; i < 400; i++) *p++ = '(';
        p += sprintf(p, "@User.x");
        for (int i = 0; i < 400; i++) *p++ = ')';
        strcpy(p, ")");
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(deep, 1, &sd, NULL) && sd);
        if (sd) { LocalFree(sd); sd = NULL; }
        /* stack-exhausting nesting is still refused safely via tt_stack_ends without overflowing */
        size_t huge_n = 30000;
        char *huge = (char *)malloc(huge_n * 2 + 64);
        CHECK(huge != NULL);
        if (huge) {
            char *q = huge; q += sprintf(q, "D:(XA;;FA;;;WD;");
            for (size_t i = 0; i < huge_n; i++) *q++ = '(';
            q += sprintf(q, "@User.x");
            for (size_t i = 0; i < huge_n; i++) *q++ = ')';
            strcpy(q, ")");
            SetLastError(0xdeadbeef);
            CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA(huge, 1, &sd, NULL) && GetLastError() == ERROR_INVALID_ACL);
            free(huge);
        }
    }
    /* L1: a thread that has ended keeps no token */
    {
        HANDLE th = CreateThread(NULL, 0, quick_thread, NULL, 0, NULL), t = NULL;
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        SetThreadToken(&th, imp);
        SetLastError(0xdeadbeef); CHECK(!OpenThreadToken(th, TOKEN_QUERY, TRUE, &t) && GetLastError() == ERROR_NO_TOKEN);
        CloseHandle(th);
    }
    /* L7: ImpersonateLoggedOnUser wants TOKEN_QUERY and TOKEN_DUPLICATE/IMPERSONATE */
    {
        HANDLE q; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &q));
        SetLastError(0xdeadbeef); CHECK(!ImpersonateLoggedOnUser(q) && GetLastError() == ERROR_ACCESS_DENIED);
        CloseHandle(q);
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &q) && ImpersonateLoggedOnUser(q) && RevertToSelf());
        CloseHandle(q);
    }
    /* M3: the walk stops at the drive root: a descriptor on the prefix directory (above C:) is not inherited */
    {
        char pfx[MAX_PATH] = "", zp[MAX_PATH + 4];
        if (GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx)) {
            sprintf(zp, "Z:%s", pfx); for (char *q = zp; *q; q++) if (*q == '/') *q = '\\';
            PSECURITY_DESCRIPTOR sd = sddl_sd("D:P(A;OICI;FA;;;AN)");
            if (SetFileSecurityA(zp, DACL_SECURITY_INFORMATION, sd) && strstr(file_sd_str(zp, DACL_SECURITY_INFORMATION), "AN")) {
                char f[MAX_PATH]; GetTempPathA(MAX_PATH, f); sprintf(f + strlen(f), "tt_root_%lu.txt", GetCurrentProcessId());
                HANDLE h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); CloseHandle(h);
                CHECK(!strstr(file_sd_str(f, DACL_SECURITY_INFORMATION), "AN") && !strstr(file_sd_str("C:\\", DACL_SECURITY_INFORMATION), "AN"));
                DeleteFileA(f);
                LocalFree(sd); sd = sddl_sd("D:");   /* leave the prefix with a live, empty explicit part */
                BOOL pr, df; PACL d = NULL; GetSecurityDescriptorDacl(sd, &pr, &d, &df);
                SetNamedSecurityInfoA(zp, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, d, NULL);
            }
            LocalFree(sd);
        }
    }
    CloseHandle(imp); CloseHandle(proc);
}

/* GetExplicitEntriesFromAclA/W: the explicit ACEs as EXPLICIT_ACCESS with SID trustees (A was unresolved) */
static void test_explicit_entries(void)
{
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = NULL;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
    EXPLICIT_ACCESS_W ea = { 0 };
    ea.grfAccessPermissions = GENERIC_READ; ea.grfAccessMode = DENY_ACCESS; ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.ptstrName = (LPWSTR)everyone;
    PACL acl = NULL;
    CHECK(SetEntriesInAclW(1, &ea, NULL, &acl) == ERROR_SUCCESS && acl);
    ULONG n = 99; EXPLICIT_ACCESS_A *ea_a = NULL;
    CHECK(GetExplicitEntriesFromAclA(acl, &n, &ea_a) == ERROR_SUCCESS && n == 1 && ea_a);
    if (ea_a && n == 1) {
        CHECK(ea_a[0].grfAccessMode == DENY_ACCESS && ea_a[0].grfInheritance == SUB_CONTAINERS_AND_OBJECTS_INHERIT);
        CHECK(ea_a[0].Trustee.TrusteeForm == TRUSTEE_IS_SID && EqualSid((PSID)ea_a[0].Trustee.ptstrName, everyone));
        CHECK(ea_a[0].grfAccessPermissions != 0);
    }
    LocalFree(ea_a);
    EXPLICIT_ACCESS_W *ea_w = NULL;
    CHECK(GetExplicitEntriesFromAclW(acl, &n, &ea_w) == ERROR_SUCCESS && n == 1 && ea_w && EqualSid((PSID)ea_w[0].Trustee.ptstrName, everyone));
    LocalFree(ea_w);
    ea_a = (void *)1;
    CHECK(GetExplicitEntriesFromAclA(NULL, &n, &ea_a) == ERROR_SUCCESS && n == 0 && ea_a == NULL);   /* a NULL DACL: none */
    CHECK(GetExplicitEntriesFromAclA(acl, NULL, &ea_a) == ERROR_INVALID_PARAMETER);
    CHECK(GetExplicitEntriesFromAclA(acl, &n, NULL) == ERROR_INVALID_PARAMETER);
    LocalFree(acl);
    FreeSid(everyone);
}


/* UAC run levels (TITANIA_UAC=1; by default every program is elevated and its children inherit that):
 * requireAdministrator / highestAvailable manifests, a "runas" child and (32-bit) an installer's name
 * without a run level start elevated, auto-approved; __COMPAT_LAYER=RunAsInvoker keeps the manifest's
 * level from elevating. Bug: Titania ran every program elevated and ignored requestedExecutionLevel. */
static DWORD run_child(const char *exe, const char *layer)
{
    char path[MAX_PATH], cmd[MAX_PATH + 4];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    char *s = strrchr(path, '\\'); strcpy(s + 1, exe);
    snprintf(cmd, sizeof cmd, "\"%s\"", path);
    if (layer) SetEnvironmentVariableA("__COMPAT_LAYER", layer);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    BOOL ok = CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (layer) SetEnvironmentVariableA("__COMPAT_LAYER", NULL);
    if (!ok) { printf("CreateProcess %s: %lu\n", exe, GetLastError()); return 98; }
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
/* the compatibility tab's per-program switch: HKCU\...\AppCompatFlags\Layers, the value named after the program's path */
static void set_layer(const char *exe, const char *layers)
{
    char p[MAX_PATH]; HKEY k;
    GetModuleFileNameA(NULL, p, MAX_PATH); strcpy(strrchr(p, '\\') + 1, exe);
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0);
    if (layers) CHECK(RegSetValueExA(k, p, 0, REG_SZ, (const BYTE *)layers, (DWORD)strlen(layers) + 1) == 0);
    else RegDeleteValueA(k, p);
    RegCloseKey(k);
}
static void test_uac_run_levels(BOOL uac)
{
    DWORD on = 2, off = uac ? 1 : 2, r;   /* off: the parent's token (elevated in the default mode) */
#define CHECK_RUN(exe, layer, want) do { r = run_child(exe, layer); if (r != (want)) { printf("FAIL line %d: %s (%s) = %lu, want %lu\n", __LINE__, exe, layer ? layer : "-", r, (DWORD)(want)); fails++; } } while (0)
    CHECK_RUN("uacchild.exe", NULL, off);                       /* inherits the filtered token */
    CHECK_RUN("uacchild_admin.exe", NULL, on);                  /* requireAdministrator */
    CHECK_RUN("uacchild_high.exe", NULL, on);                   /* highestAvailable (a member of Administrators) */
    CHECK_RUN("uacchild_admin.exe", "RunAsInvoker", off);       /* the compatibility layer wins */
    CHECK_RUN("uacchild.exe", "RunAsAdmin", on);
    CHECK_RUN("uacchild_setup.exe", NULL, (sizeof(void *) == 4 ? on : off));   /* installer detection: 32-bit only */
    /* bug (review 103 F5): only __COMPAT_LAYER counted, not the per-program layers in the registry */
    set_layer("uacchild.exe", "~ RUNASADMIN");
    CHECK_RUN("uacchild.exe", NULL, on);
    set_layer("uacchild_admin.exe", "~ RunAsInvoker");
    CHECK_RUN("uacchild_admin.exe", NULL, off);
    set_layer("uacchild.exe", "~ WIN7RTM");              /* other layers: no change */
    CHECK_RUN("uacchild.exe", NULL, off);
    set_layer("uacchild.exe", NULL); set_layer("uacchild_admin.exe", NULL);
    CHECK_RUN("uacchild_admin.exe", NULL, on);
    /* ShellExecute "runas": elevated */
    char path[MAX_PATH]; GetModuleFileNameA(NULL, path, MAX_PATH); strcpy(strrchr(path, '\\') + 1, "uacchild.exe");
    SHELLEXECUTEINFOA se = { sizeof se }; se.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI; se.lpVerb = "runas"; se.lpFile = path; se.nShow = SW_HIDE;
    DWORD code = 0;
    CHECK(ShellExecuteExA(&se) && se.hProcess);
    if (se.hProcess) { WaitForSingleObject(se.hProcess, 20000); GetExitCodeProcess(se.hProcess, &code); CloseHandle(se.hProcess); }
    CHECK(code == on);
}

/* ---- Chromium's sandbox (WebView2, Chrome, Electron launchers) makes its renderer's and GPU process's tokens:
 * CreateRestrictedToken, a duplicate through DuplicateHandle(TOKEN_QUERY | TOKEN_ALL_ACCESS), the default DACL,
 * TokenIntegrityLevel lowered to Low/Untrusted, CreateProcessAsUser(CREATE_SUSPENDED) with the restricted primary
 * token, SetThreadToken on the child's primary thread with its initial impersonation token, then OpenThreadToken
 * on that thread to check the level (sandbox::CreateSandboxProcess). */
static DWORD tok_il(HANDLE t)
{
    BYTE b[256]; DWORD len;
    if (!GetTokenInformation(t, TokenIntegrityLevel, b, sizeof b, &len)) return 0xFFFFFFFF;
    PSID s = ((TOKEN_MANDATORY_LABEL *)b)->Label.Sid;
    return *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1);
}
static BOOL set_il(HANDLE t, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY; PSID sid; BOOL r;
    if (!AllocateAndInitializeSid(&ml, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL l = { { sid, SE_GROUP_INTEGRITY } };
    r = SetTokenInformation(t, TokenIntegrityLevel, &l, sizeof l);
    DWORD e = GetLastError(); FreeSid(sid); SetLastError(e);
    return r;
}
/* the child: exit code = its process token's integrity RID | 0x100000 restricted | 0x200000 its primary thread
 * started with an impersonation token | 0x400000 that token's level was SecurityImpersonation, at Low */
static int sandbox_child(void)
{
    HANDLE p, t; DWORD r = 0, len, v = 0;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) {
        SECURITY_IMPERSONATION_LEVEL lv = SecurityAnonymous;
        r |= 0x200000;
        if (GetTokenInformation(t, TokenImpersonationLevel, &lv, sizeof lv, &len) && lv == SecurityImpersonation && tok_il(t) == SECURITY_MANDATORY_LOW_RID) r |= 0x400000;
        CloseHandle(t);
        RevertToSelf();   /* what the sandbox's target does once it is set up (LowerToken) */
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t)) { CloseHandle(t); return 0x7FFFFFF; }
    }
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &p)) return 0x7FFFFFE;
    if (GetTokenInformation(p, TokenHasRestrictions, &v, sizeof v, &len) && v) r |= 0x100000;
    r |= tok_il(p) & 0xFFFFF;
    CloseHandle(p);
    return (int)r;
}
/* --elevchild: exit code = IsUserAnAdmin | its token's TokenElevation << 1 | a child's IsUserAnAdmin << 2 (CreateProcess:
 * the elevation goes on to its children) */
static int elev_child(void)
{
    char self[MAX_PATH]; GetModuleFileNameA(NULL, self, MAX_PATH);
    HANDLE p; DWORD e = 0, len, r = 0;
    if (IsUserAnAdmin()) r |= 1;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &p)) {
        if (GetTokenInformation(p, TokenElevation, &e, sizeof e, &len) && e) r |= 2;
        CloseHandle(p);
    }
    char cmd[MAX_PATH + 32]; snprintf(cmd, sizeof cmd, "\"%s\" --admincheck", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 9;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0x100;
    WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)(r | (code == 1 ? 4 : code == 0 ? 0 : 0x200));
}
/* CreateProcessAsUser decides the child's elevation (review 145 F2: the child's token said "not elevated" while
 * IsUserAnAdmin, CreateService and its own children went by the creator's elevation) */
static void test_token_elevation_spawn(void)
{
    HANDLE proc, nt, lt; DWORD e = 0, len, code = 0;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    CHECK(GetTokenInformation(proc, TokenElevation, &e, sizeof e, &len));
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --elevchild", self);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    /* our own token: the child is what we are */
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &nt));
    CHECK(CreateProcessAsUserW(nt, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
    CHECK(code == (e ? 7u : 0u));
    if (code != (e ? 7u : 0u)) printf("  own token child: %#lx\n", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(nt);
    if (e) {   /* elevated: the linked (filtered) token, as an elevated service's WTSQueryUserToken gives */
        TOKEN_TYPE ty = 0;
        CHECK(GetTokenInformation(proc, TokenLinkedToken, &lt, sizeof lt, &len));
        CHECK(GetTokenInformation(lt, TokenType, &ty, sizeof ty, &len) && ty == TokenImpersonation);   /* identification only */
        SetLastError(0xdeadbeef);
        CHECK(!DuplicateTokenEx(lt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &nt) && GetLastError() == ERROR_BAD_IMPERSONATION_LEVEL);
        CloseHandle(lt);
        /* (a service's: a primary token, and the child it starts is not elevated: tests/gameinput_os.c, child_wts) */
    }
    CloseHandle(proc);
}
static void test_sandbox_tokens(void)
{
    HANDLE proc, dup, q, rt, nt, imp;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc));
    DWORD own_il = tok_il(proc);
    /* Bug: a token duplicated through DuplicateHandle with an explicit mask got the keyed-event rights (TOKEN_QUERY
     * dropped), so base::win::AccessToken::FromToken's handle could not be queried (SBOX_ERROR_CANNOT_CREATE_RESTRICTED_TOKEN) */
    CHECK(DuplicateHandle(GetCurrentProcess(), proc, GetCurrentProcess(), &dup, TOKEN_QUERY | TOKEN_ALL_ACCESS, FALSE, 0));
    BYTE b[1024]; DWORD len;
    CHECK(GetTokenInformation(dup, TokenGroups, b, sizeof b, &len) && ((TOKEN_GROUPS *)b)->GroupCount >= 5);
    CHECK(DuplicateHandle(GetCurrentProcess(), proc, GetCurrentProcess(), &q, TOKEN_DUPLICATE, FALSE, 0));
    SetLastError(0xdeadbeef);
    CHECK(!GetTokenInformation(q, TokenGroups, b, sizeof b, &len) && GetLastError() == ERROR_ACCESS_DENIED);   /* only what was asked for */
    HANDLE q2;
    CHECK(DuplicateHandle(GetCurrentProcess(), q, GetCurrentProcess(), &q2, 0, FALSE, DUPLICATE_SAME_ACCESS));
    SetLastError(0xdeadbeef);
    CHECK(!GetTokenInformation(q2, TokenUser, b, sizeof b, &len) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(q2); CloseHandle(q);
    CHECK(DuplicateHandle(GetCurrentProcess(), proc, GetCurrentProcess(), &q, GENERIC_READ, FALSE, 0));   /* TOKEN_READ: query */
    CHECK(GetTokenInformation(q, TokenUser, b, sizeof b, &len));
    CloseHandle(q);

    /* TokenIntegrityLevel: lowered on a restricted copy, which TokenGroups' label follows; never raised (bug: every
     * SetTokenInformation(TokenIntegrityLevel) succeeded and changed nothing) */
    CHECK(CreateRestrictedToken(dup, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rt));
    CHECK(set_il(rt, SECURITY_MANDATORY_LOW_RID) && tok_il(rt) == SECURITY_MANDATORY_LOW_RID);
    CHECK(tok_il(proc) == own_il);   /* the source keeps its level */
    {
        TOKEN_GROUPS *g = (TOKEN_GROUPS *)b; BOOL seen = FALSE;
        CHECK(GetTokenInformation(rt, TokenGroups, b, sizeof b, &len));
        for (DWORD i = 0; i < g->GroupCount; i++)
            if (g->Groups[i].Attributes & SE_GROUP_INTEGRITY) seen = *GetSidSubAuthority(g->Groups[i].Sid, 0) == SECURITY_MANDATORY_LOW_RID;
        CHECK(seen);
    }
    SetLastError(0xdeadbeef);
    CHECK(!set_il(rt, SECURITY_MANDATORY_MEDIUM_RID) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD && tok_il(rt) == SECURITY_MANDATORY_LOW_RID);
    CHECK(set_il(rt, SECURITY_MANDATORY_LOW_RID));   /* the same level again */
    {
        TOKEN_MANDATORY_LABEL l = { { NULL, SE_GROUP_INTEGRITY } };
        BYTE w[SECURITY_MAX_SID_SIZE]; DWORD wl = sizeof w;
        CHECK(CreateWellKnownSid(WinWorldSid, NULL, w, &wl));
        l.Label.Sid = w;   /* not a mandatory label */
        SetLastError(0xdeadbeef);
        CHECK(!SetTokenInformation(rt, TokenIntegrityLevel, &l, sizeof l) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!SetTokenInformation(rt, TokenIntegrityLevel, &l, sizeof(void *)) && GetLastError() == ERROR_BAD_LENGTH);
        HANDLE ro;   /* TOKEN_ADJUST_DEFAULT is needed */
        CHECK(DuplicateHandle(GetCurrentProcess(), rt, GetCurrentProcess(), &ro, TOKEN_QUERY, FALSE, 0));
        SetLastError(0xdeadbeef);
        CHECK(!set_il(ro, SECURITY_MANDATORY_UNTRUSTED_RID) && GetLastError() == ERROR_ACCESS_DENIED && tok_il(rt) == SECURITY_MANDATORY_LOW_RID);
        CloseHandle(ro);
    }
    /* a duplicate keeps the level */
    CHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp) && tok_il(imp) == SECURITY_MANDATORY_LOW_RID);

    /* the child: CreateProcessAsUser with the restricted Low token, suspended; its primary thread gets the
     * impersonation token before it starts (bug: CreateProcessAsUser ignored the token, and SetThreadToken on a
     * child's thread handle was ERROR_INVALID_HANDLE: SBOX_ERROR_SET_THREAD_TOKEN) */
    CHECK(DuplicateTokenEx(rt, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &nt));
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --sandboxchild", self);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    SetLastError(0xdeadbeef);   /* an impersonation token cannot be a process's */
    CHECK(!CreateProcessAsUserW(imp, self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi) && GetLastError() == ERROR_BAD_TOKEN_TYPE);
    CHECK(CreateProcessAsUserW(nt, self, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    HANDLE th = pi.hThread, got = NULL;
    SetLastError(0xdeadbeef);
    CHECK(!OpenThreadToken(pi.hThread, TOKEN_QUERY, FALSE, &got) && GetLastError() == ERROR_NO_TOKEN);
    SetLastError(0xdeadbeef);   /* a primary token cannot be a thread's */
    CHECK(!SetThreadToken(&th, nt) && GetLastError() == ERROR_BAD_TOKEN_TYPE);
    CHECK(SetThreadToken(&th, imp));
    CHECK(OpenThreadToken(pi.hThread, TOKEN_QUERY, FALSE, &got));
    {
        SECURITY_IMPERSONATION_LEVEL lv = SecurityAnonymous;
        CHECK(GetTokenInformation(got, TokenImpersonationLevel, &lv, sizeof lv, &len) && lv == SecurityImpersonation && tok_il(got) == SECURITY_MANDATORY_LOW_RID);
        CloseHandle(got);
    }
    CHECK(ResumeThread(pi.hThread) == 1);
    DWORD code = 0;
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
    CHECK(code == (0x100000 | 0x200000 | 0x400000 | SECURITY_MANDATORY_LOW_RID));
    if (code != (0x100000 | 0x200000 | 0x400000 | SECURITY_MANDATORY_LOW_RID)) printf("  sandbox child: %#lx\n", code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    /* CreateProcessAsUser(NULL) is CreateProcess: the caller's own (unrestricted) token */
    CHECK(CreateProcessAsUserW(NULL, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == own_il);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    {   /* the A variant: the same, with the strings converted (bug: an unresolved stub) */
        char selfa[MAX_PATH], cmda[MAX_PATH + 32];
        GetModuleFileNameA(NULL, selfa, MAX_PATH);
        snprintf(cmda, sizeof cmda, "\"%s\" --sandboxchild", selfa);
        STARTUPINFOA sia = { sizeof sia };
        SetLastError(0xdeadbeef);
        CHECK(!CreateProcessAsUserA(imp, selfa, cmda, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi) && GetLastError() == ERROR_BAD_TOKEN_TYPE);
        CHECK(CreateProcessAsUserA(nt, NULL, cmda, NULL, NULL, FALSE, 0, NULL, NULL, &sia, &pi));   /* no thread token: restricted, Low */
        CHECK(WaitForSingleObject(pi.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code));
        CHECK(code == (0x100000 | SECURITY_MANDATORY_LOW_RID));
        if (code != (0x100000 | SECURITY_MANDATORY_LOW_RID)) printf("  A sandbox child: %#lx\n", code);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    CloseHandle(nt); CloseHandle(imp); CloseHandle(rt); CloseHandle(dup); CloseHandle(proc);
}
/* audit M17: AceSize==0 / OOB DACL rejected by IsValidAcl & AccessCheck, conditional DENY ACEs (0xA/0xC)
 * fail closed, and InitializeAcl > 0xFFFF rejected */
struct m17_race_ctx {
    HANDLE imp;
    SECURITY_DESCRIPTOR *sd;
    GENERIC_MAPPING map;
    volatile LONG stop;
    volatile LONG bad;
};

static DWORD WINAPI m17_priv_mutator(void *arg)
{
    struct m17_race_ctx *ctx = (struct m17_race_ctx *)arg;
    LUID luid = { 23, 0 }; /* SeChangeNotifyPrivilege */
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    for (int i = 0; !InterlockedCompareExchange(&ctx->stop, 0, 0) && i < 2000; i++) {
        tp.Privileges[0].Attributes = (i & 1) ? SE_PRIVILEGE_ENABLED : 0;
        AdjustTokenPrivileges(ctx->imp, FALSE, &tp, 0, NULL, NULL);
    }
    return 0;
}

static void test_audit_acl_fixes(void)
{
    HANDLE tok = NULL, imp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok));
    CHECK(DuplicateToken(tok, SecurityImpersonation, &imp));
    CloseHandle(tok);

    BYTE wd[SECURITY_MAX_SID_SIZE]; DWORD sl = sizeof wd;
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl));
    DWORD wlen = GetLengthSid(wd);
    GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    PRIVILEGE_SET ps = { 0 }; DWORD pslen = sizeof ps, granted = 0; BOOL status = FALSE;

    /* 1. InitializeAcl > 0xFFFF must be rejected (no WORD truncation) */
    {
        BYTE *big = (BYTE *)malloc(0x10010);
        CHECK(big != NULL);
        if (big) {
            SetLastError(0xdeadbeef);
            CHECK(!InitializeAcl((PACL)big, 0x10000, ACL_REVISION) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!InitializeAcl((PACL)big, 0x10004, ACL_REVISION) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(InitializeAcl((PACL)big, 0xFFFF, ACL_REVISION) && ((PACL)big)->AclSize == 0xFFFC);
            free(big);
        }
    }

    /* 2. Malformed DACL (AceSize == 0 and AceSize past AclSize) rejected by IsValidAcl & AccessCheck */
    {
        BYTE bad[64] = { 0 };
        PACL a = (PACL)bad;
        a->AclRevision = ACL_REVISION; a->AclSize = sizeof bad; a->AceCount = 1;
        /* ACE header at bad+8 has AceSize == 0 -> would infinite loop without acl_ok() */
        CHECK(!IsValidAcl(a));
        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));
        pslen = sizeof ps; granted = 0xdead; status = TRUE;
        SetLastError(0xdeadbeef);
        CHECK(!AccessCheck(&sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &status) &&
              GetLastError() == ERROR_INVALID_ACL);   /* recorded: sweep164, q1440.check.AccessCheck.impersonating.DACL_AceSize_0 */
        /* OOB AceSize */
        *(WORD *)(bad + 8 + 2) = 128;
        CHECK(!IsValidAcl(a));
        pslen = sizeof ps;
        SetLastError(0xdeadbeef);
        CHECK(!AccessCheck(&sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &status) &&
              GetLastError() == ERROR_INVALID_ACL);   /* recorded: sweep182, q1440.ace.AccessCheck.AceSize_128_past_the_end.AclSize_64 */
        /* 2b. N2: GetAce and GetAclInformation take a malformed AceSize==0 / OOB ACL as it is, AddAccessAllowedAce rejects it, all safely */
        void *acep = NULL;
        ACL_SIZE_INFORMATION asi;
        *(WORD *)(bad + 8 + 2) = 0;
        SetLastError(0xdeadbeef);
        CHECK(GetAce(a, 0, &acep) && acep == bad + 8 && GetLastError() == 0xdeadbeef);   /* recorded: sweep182, q1440.ace.GetAce.AceSize_0 */
        SetLastError(0xdeadbeef);
        CHECK(GetAclInformation(a, &asi, sizeof asi, AclSizeInformation) && GetLastError() == 0xdeadbeef &&
              asi.AceCount == 1 && asi.AclBytesInUse == 8 && asi.AclBytesFree == sizeof bad - 8);   /* q1440.ace.GetAclInformation.AceSize_0 */
        SetLastError(0xdeadbeef);
        CHECK(!AddAccessAllowedAce(a, ACL_REVISION, FILE_READ_DATA, wd) && GetLastError() == ERROR_INVALID_ACL);   /* q1440.ace.AddAccessAllowedAce.AceSize_0 */
    }

    /* 3. Conditional DENY ACE (0xA ACCESS_DENIED_CALLBACK_ACE) and object form (0xC) fail closed */
    {
        BYTE ab[256] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION_DS));
        BYTE *p = ab + sizeof(ACL);
        /* ACE 0: type 0xA (ACCESS_DENIED_CALLBACK_ACE) denying FILE_WRITE_DATA to Everyone, with 4-byte dummy condition */
        WORD sz0 = (WORD)(8 + wlen + 4);
        p[0] = 0xA; p[1] = 0; memcpy(p + 2, &sz0, 2);
        DWORD m0 = FILE_WRITE_DATA; memcpy(p + 4, &m0, 4);
        memcpy(p + 8, wd, wlen);
        p += sz0;
        /* ACE 1: type 0xC (ACCESS_DENIED_CALLBACK_OBJECT_ACE, Flags=0) denying FILE_APPEND_DATA to Everyone */
        WORD sz1 = (WORD)(12 + wlen + 4);
        p[0] = 0xC; p[1] = 0; memcpy(p + 2, &sz1, 2);
        DWORD m1 = FILE_APPEND_DATA, f1 = 0; memcpy(p + 4, &m1, 4); memcpy(p + 8, &f1, 4);
        memcpy(p + 12, wd, wlen);
        p += sz1;
        a->AceCount = 2;
        /* ACE 2: ACCESS_ALLOWED_ACE granting FILE_ALL_ACCESS to Everyone */
        CHECK(AddAccessAllowedAce(a, ACL_REVISION_DS, FILE_ALL_ACCESS, wd));
        CHECK(IsValidAcl(a));

        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));

        pslen = sizeof ps; granted = 0; status = TRUE;
        SetLastError(0);
        CHECK(AccessCheck(&sd, imp, FILE_WRITE_DATA, &map, &ps, &pslen, &granted, &status) &&
              !status && GetLastError() == ERROR_ACCESS_DENIED);
        pslen = sizeof ps; granted = 0; status = TRUE;
        SetLastError(0);
        CHECK(AccessCheck(&sd, imp, FILE_APPEND_DATA, &map, &ps, &pslen, &granted, &status) &&
              !status && GetLastError() == ERROR_ACCESS_DENIED);
        pslen = sizeof ps; granted = 0; status = FALSE;
        CHECK(AccessCheck(&sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &status) &&
              status && granted == FILE_READ_DATA);
        pslen = sizeof ps; granted = 0; status = FALSE;
        CHECK(AccessCheck(&sd, imp, MAXIMUM_ALLOWED, &map, &ps, &pslen, &granted, &status) &&
              status && (granted & FILE_READ_DATA) && !(granted & (FILE_WRITE_DATA | FILE_APPEND_DATA)));
    }

    /* 4. L3: Conditional object DENY ACE (0xC) targeting OWNER RIGHTS (S-1-3-4) suppresses implicit owner READ_CONTROL|WRITE_DAC */
    {
        PSID ownr = NULL;
        SID_IDENTIFIER_AUTHORITY creator = SECURITY_CREATOR_SID_AUTHORITY;
        CHECK(AllocateAndInitializeSid(&creator, 1, 4 /* SECURITY_CREATOR_OWNER_RIGHTS_RID */, 0, 0, 0, 0, 0, 0, 0, &ownr));
        DWORD olen = GetLengthSid(ownr);
        BYTE ab[128] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION_DS));
        BYTE *p = ab + sizeof(ACL);
        WORD sz = (WORD)(12 + olen + 4);
        p[0] = 0xC; p[1] = 0; memcpy(p + 2, &sz, 2);
        DWORD m = FILE_WRITE_DATA, fl = 0; memcpy(p + 4, &m, 4); memcpy(p + 8, &fl, 4);
        memcpy(p + 12, ownr, olen);
        a->AceCount = 1;
        CHECK(IsValidAcl(a));

        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));
        pslen = sizeof ps; granted = 0; status = TRUE;
        SetLastError(0);
        CHECK(AccessCheck(&sd, imp, READ_CONTROL, &map, &ps, &pslen, &granted, &status) &&
              !status && GetLastError() == ERROR_ACCESS_DENIED);
        FreeSid(ownr);
    }

    /* 5. M3: AddAce with oversized list_len fails with ERROR_INSUFFICIENT_BUFFER without OOB scan or i386 pointer wrap */
    {
        BYTE ab[64] = { 0 }, ace[32] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION));
        ace[0] = ACCESS_ALLOWED_ACE_TYPE; *(WORD *)(ace + 2) = 20;
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, ace, 0x10000000u) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && a->AceCount == 0);
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, ace, 0xFFFF0000u) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && a->AceCount == 0);
    }

    /* 6. Fuzz regressions: DeleteAce rejects AclSize < sizeof(ACL), INT64_MIN conditional ACE round-trips,
     * and non-callback ACE inheritance succeeds under _GLIBCXX_ASSERTIONS */
    {
        BYTE bad[16] = { 0 };
        PACL a = (PACL)bad;
        a->AclRevision = ACL_REVISION; a->AclSize = 4; a->AceCount = 1;
        SetLastError(0xdeadbeef);
        CHECK(!DeleteAce(a, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Conditional ACE with INT64_MIN literal */
        PSECURITY_DESCRIPTOR csd = NULL;
        ULONG csd_len = 0;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(XA;;GR;;;WD;(@User.Val == -9223372036854775808))", SDDL_REVISION_1, &csd, &csd_len) && csd);
        if (csd) {
            LPWSTR back = NULL;
            ULONG back_len = 0;
            CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorW(csd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &back, &back_len) && back);
            if (back) {
                CHECK(wcsstr(back, L"-9223372036854775808") != NULL);
                LocalFree(back);
            }
            LocalFree(csd);
        }

        /* Inheritable non-callback ACE (tail == 0 in ace_put) applied to a new child key */
        PSECURITY_DESCRIPTOR psd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;CI;GA;;;CO)(A;CI;KR;;;WD)", SDDL_REVISION_1, &psd, NULL) && psd);
        if (psd) {
            SECURITY_ATTRIBUTES sa = { sizeof sa, psd, FALSE };
            HKEY parent = NULL, child = NULL;
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaInheritTest");
            if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaInheritTest", 0, NULL, 0, KEY_ALL_ACCESS, &sa, &parent, NULL) == 0) {
                CHECK(RegCreateKeyExW(parent, L"Child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &child, NULL) == 0 && child);
                if (child) RegCloseKey(child);
                RegCloseKey(parent);
            }
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaInheritTest");
            LocalFree(psd);
        }
    }

    /* 7. IsValidSecurityDescriptor validates DACL/SACL and self-relative offsets; AccessCheck rejects offset < 20 */
    {
        BYTE bad[64] = { 0 };
        PACL a = (PACL)bad;
        a->AclRevision = ACL_REVISION; a->AclSize = sizeof bad; a->AceCount = 1;
        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));
        CHECK(!IsValidSecurityDescriptor(&sd));

        BYTE rel_bad[64] = { 0 };
        rel_bad[0] = 1;
        *(WORD *)(rel_bad + 2) = SE_SELF_RELATIVE | SE_DACL_PRESENT;
        *(DWORD *)(rel_bad + 4) = 8; /* offset < 20 aliases header */
        CHECK(!IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)rel_bad));
        pslen = sizeof ps; granted = 0; status = TRUE;
        SetLastError(0xdeadbeef);
        CHECK(!AccessCheck((PSECURITY_DESCRIPTOR)rel_bad, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &status) &&
              GetLastError() == ERROR_INVALID_SECURITY_DESCR);

        *(DWORD *)(rel_bad + 4) = 21; /* unaligned self-relative offset */
        CHECK(!IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)rel_bad));
    }

    /* 8. AddAce rejects rev < 2, unaligned AceSize, and object callback ACE (0xC) with rev < 4; accepts 0xC with ACL_REVISION_DS */
    {
        BYTE ab[128] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION));

        BYTE unaligned[24] = { 0 };
        unaligned[0] = ACCESS_ALLOWED_ACE_TYPE;
        *(WORD *)(unaligned + 2) = 10; /* not a multiple of 4 */
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, unaligned, 10) && GetLastError() == ERROR_INVALID_PARAMETER);

        BYTE obj_cb[64] = { 0 };
        WORD obj_sz = (WORD)(12 + wlen + 4);
        obj_cb[0] = 0xC; /* ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE */
        memcpy(obj_cb + 2, &obj_sz, 2);
        DWORD m = FILE_WRITE_DATA; memcpy(obj_cb + 4, &m, 4);
        memcpy(obj_cb + 12, wd, wlen);
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, 1, 0, obj_cb, obj_sz) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, obj_cb, obj_sz) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(AddAce(a, ACL_REVISION_DS, 0, obj_cb, obj_sz) && a->AceCount == 1 && a->AclRevision == ACL_REVISION_DS);
        CHECK(IsValidAcl(a));
    }

    /* 9. Conditional object DENY ACE (0xC) with ACE_OBJECT_TYPE_PRESENT denies matching GUID only */
    {
        static GUID g_root = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static GUID g_deny = { 0xaaaaaaaa, 0xbbbb, 0xcccc, { 9, 8, 7, 6, 5, 4, 3, 2 } };
        static GUID g_allow = { 0x55555555, 0x6666, 0x7777, { 0, 1, 2, 3, 4, 5, 6, 7 } };
        BYTE ab[256] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION_DS));
        BYTE *p = ab + sizeof(ACL);
        WORD sz = (WORD)(12 + 16 + wlen + 4);
        p[0] = 0xC; p[1] = 0; memcpy(p + 2, &sz, 2);
        DWORD m = FILE_WRITE_DATA, fl = ACE_OBJECT_TYPE_PRESENT;
        memcpy(p + 4, &m, 4); memcpy(p + 8, &fl, 4);
        memcpy(p + 12, &g_deny, 16);
        memcpy(p + 28, wd, wlen);
        a->AceCount = 1;
        CHECK(AddAccessAllowedAce(a, ACL_REVISION_DS, FILE_ALL_ACCESS, wd));
        CHECK(IsValidAcl(a));

        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));

        OBJECT_TYPE_LIST otl[3] = {
            { ACCESS_OBJECT_GUID, 0, &g_root },
            { ACCESS_PROPERTY_SET_GUID, 0, &g_deny },
            { ACCESS_PROPERTY_SET_GUID, 0, &g_allow },
        };
        DWORD gl[3] = { 0 }, sl2[3] = { 0 };
        pslen = sizeof ps;
        CHECK(AccessCheckByTypeResultList(&sd, NULL, imp, FILE_WRITE_DATA, otl, 3, &map, &ps, &pslen, gl, sl2));
        CHECK(sl2[0] == ERROR_SUCCESS && gl[0] == FILE_WRITE_DATA);
        CHECK(sl2[1] == ERROR_ACCESS_DENIED && gl[1] == 0);
        CHECK(sl2[2] == ERROR_SUCCESS && gl[2] == FILE_WRITE_DATA);
    }

    /* 10. Concurrent AccessCheck + AdjustTokenPrivileges stress test on shared impersonation token */
    {
        HANDLE imp_rw = NULL, tok2 = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &tok2));
        CHECK(DuplicateTokenEx(tok2, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, NULL, SecurityImpersonation, TokenImpersonation, &imp_rw));
        CloseHandle(tok2);

        BYTE ab[128] = { 0 };
        PACL a = (PACL)ab;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION));
        CHECK(AddAccessAllowedAce(a, ACL_REVISION, FILE_READ_DATA, wd));
        SECURITY_DESCRIPTOR sd;
        CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
        CHECK(SetSecurityDescriptorOwner(&sd, wd, FALSE) && SetSecurityDescriptorGroup(&sd, wd, FALSE));
        CHECK(SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE));

        struct m17_race_ctx ctx;
        ctx.imp = imp_rw; ctx.sd = &sd; ctx.map = map; ctx.stop = 0; ctx.bad = 0;
        HANDLE th = CreateThread(NULL, 0, m17_priv_mutator, &ctx, 0, NULL);
        CHECK(th != NULL);
        for (int i = 0; i < 1000; i++) {
            DWORD pl = sizeof ps, gr = 0; BOOL st = FALSE;
            if (!AccessCheck(&sd, imp_rw, FILE_READ_DATA, &map, &ps, &pl, &gr, &st) || !st || gr != FILE_READ_DATA)
                ctx.bad++;
        }
        InterlockedExchange(&ctx.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(ctx.bad == 0);
        CloseHandle(imp_rw);
    }

    CloseHandle(imp);
}

/* ---- Topic 366: Windows-parity security token rights, pseudo-handles, and NT pointer probes
 * (B1, B11, A17, A18, C8) */
static void test_parity_tokens_and_probes(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pNtOpenProcessToken)(HANDLE, ACCESS_MASK, HANDLE *) =
        (void *)GetProcAddress(nt, "NtOpenProcessToken");
    NTSTATUS (WINAPI *pNtOpenProcessTokenEx)(HANDLE, ACCESS_MASK, ULONG, HANDLE *) =
        (void *)GetProcAddress(nt, "NtOpenProcessTokenEx");
    NTSTATUS (WINAPI *pNtOpenThreadToken)(HANDLE, ACCESS_MASK, BOOLEAN, HANDLE *) =
        (void *)GetProcAddress(nt, "NtOpenThreadToken");
    NTSTATUS (WINAPI *pNtOpenThreadTokenEx)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, HANDLE *) =
        (void *)GetProcAddress(nt, "NtOpenThreadTokenEx");
    NTSTATUS (WINAPI *pNtQueryInformationToken)(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG, PULONG) =
        (void *)GetProcAddress(nt, "NtQueryInformationToken");
    NTSTATUS (WINAPI *pNtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG) =
        (void *)GetProcAddress(nt, "NtSetInformationThread");
    NTSTATUS (WINAPI *pNtDuplicateToken)(HANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES *, BOOLEAN, TOKEN_TYPE, HANDLE *) =
        (void *)GetProcAddress(nt, "NtDuplicateToken");
    NTSTATUS (WINAPI *pNtAdjustPrivilegesToken)(HANDLE, BOOLEAN, PTOKEN_PRIVILEGES, ULONG, PTOKEN_PRIVILEGES, PULONG) =
        (void *)GetProcAddress(nt, "NtAdjustPrivilegesToken");
    NTSTATUS (WINAPI *pNtAccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, ACCESS_MASK, PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, PACCESS_MASK, PNTSTATUS) =
        (void *)GetProcAddress(nt, "NtAccessCheck");
    NTSTATUS (WINAPI *pNtAccessCheckByType)(PSECURITY_DESCRIPTOR, PSID, HANDLE, ACCESS_MASK, POBJECT_TYPE_LIST, ULONG, PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, PACCESS_MASK, PNTSTATUS) =
        (void *)GetProcAddress(nt, "NtAccessCheckByType");
    NTSTATUS (WINAPI *pNtPrivilegeCheck)(HANDLE, PPRIVILEGE_SET, PBOOLEAN) =
        (void *)GetProcAddress(nt, "NtPrivilegeCheck");
    NTSTATUS (WINAPI *pNtQuerySecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG) =
        (void *)GetProcAddress(nt, "NtQuerySecurityObject");
    NTSTATUS (WINAPI *pNtSetSecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR) =
        (void *)GetProcAddress(nt, "NtSetSecurityObject");

    CHECK(pNtOpenProcessToken && pNtOpenProcessTokenEx && pNtOpenThreadToken && pNtOpenThreadTokenEx &&
          pNtQueryInformationToken && pNtSetInformationThread && pNtDuplicateToken && pNtAdjustPrivilegesToken &&
          pNtAccessCheck && pNtAccessCheckByType && pNtPrivilegeCheck && pNtQuerySecurityObject && pNtSetSecurityObject);
    if (!pNtOpenProcessToken || !pNtOpenProcessTokenEx || !pNtOpenThreadToken || !pNtOpenThreadTokenEx ||
        !pNtQueryInformationToken || !pNtSetInformationThread || !pNtDuplicateToken || !pNtAdjustPrivilegesToken ||
        !pNtAccessCheck || !pNtAccessCheckByType || !pNtPrivilegeCheck || !pNtQuerySecurityObject || !pNtSetSecurityObject)
        return;

    const NTSTATUS ST_AV = (NTSTATUS)0xC0000005;
    const NTSTATUS ST_BAD_HANDLE = (NTSTATUS)0xC0000008;
    const NTSTATUS ST_DENIED = (NTSTATUS)0xC0000022;
    const NTSTATUS ST_SMALL = (NTSTATUS)0xC0000023;
    const NTSTATUS ST_TYPE_MISMATCH = (NTSTATUS)0xC0000024;
    const NTSTATUS ST_BAD_SD = (NTSTATUS)0xC0000079;
    const NTSTATUS ST_NO_TOK = (NTSTATUS)0xC000007C;
    const NTSTATUS ST_CANT_ANON = (NTSTATUS)0xC00000A6;
    const NTSTATUS ST_BAD_TOK_TYPE = (NTSTATUS)0xC00000A8;
    const NTSTATUS ST_GUARD = (NTSTATUS)0x80000001;

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "Local\\tt_sec_a18_ev1");
    HANDLE proc_tok = NULL, imp = NULL;
    CHECK(ev != NULL);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok) && proc_tok);
    CHECK(DuplicateTokenEx(proc_tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp) && imp);

    /* ---- B1: OpenProcessToken / NtOpenProcessToken handle & access validation ---- */
    {
        HANDLE tok = (HANDLE)(uintptr_t)0xdeadbeef;
        SetLastError(0);
        CHECK(!OpenProcessToken(NULL, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken((HANDLE)(uintptr_t)0xdead0, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken(GetCurrentThread(), TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken((HANDLE)(LONG_PTR)-4, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken((HANDLE)(LONG_PTR)-5, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken((HANDLE)(LONG_PTR)-6, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken(ev, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0);
        CHECK(!OpenProcessToken(proc_tok, TOKEN_QUERY, &tok) && GetLastError() == ERROR_INVALID_HANDLE);

        HANDLE p_no = OpenProcess(PROCESS_VM_READ, FALSE, GetCurrentProcessId());
        HANDLE p_ql = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        HANDLE p_q = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(p_no && p_ql && p_q);
        SetLastError(0);
        CHECK(!OpenProcessToken(p_no, TOKEN_QUERY, &tok) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pNtOpenProcessToken(p_no, TOKEN_QUERY, &tok) == ST_DENIED);
        CHECK(OpenProcessToken(p_ql, TOKEN_QUERY, &tok) && tok); CloseHandle(tok); tok = NULL;
        CHECK(pNtOpenProcessToken(p_ql, TOKEN_QUERY, &tok) == 0 && tok); CloseHandle(tok); tok = NULL;
        CHECK(OpenProcessToken(p_q, TOKEN_QUERY, &tok) && tok); CloseHandle(tok); tok = NULL;
        CHECK(pNtOpenProcessToken(p_q, TOKEN_QUERY, &tok) == 0 && tok); CloseHandle(tok); tok = NULL;
        CloseHandle(p_no); CloseHandle(p_ql); CloseHandle(p_q);
    }

    /* ---- B11: OpenThreadToken / SetThreadToken / ImpersonateAnonymousToken access rights ---- */
    {
        HANDLE th_no = OpenThread(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
        HANDLE th_ql = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        HANDLE th_q = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
        HANDLE th_set = OpenThread(THREAD_SET_THREAD_TOKEN, FALSE, GetCurrentThreadId());
        HANDLE th_imp = OpenThread(THREAD_IMPERSONATE, FALSE, GetCurrentThreadId());
        CHECK(th_no && th_ql && th_q && th_set && th_imp);
        HANDLE tok = NULL;

        /* Even without impersonation, missing THREAD_QUERY_(LIMITED_)INFORMATION -> ERROR_ACCESS_DENIED */
        SetLastError(0);
        CHECK(!OpenThreadToken(th_no, TOKEN_QUERY, TRUE, &tok) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pNtOpenThreadToken(th_no, TOKEN_QUERY, TRUE, &tok) == ST_DENIED);
        SetLastError(0);
        CHECK(!SetThreadToken(&th_no, imp) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        CHECK(!SetThreadToken(&th_ql, imp) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        CHECK(!ImpersonateAnonymousToken(th_no) && GetLastError() == ERROR_ACCESS_DENIED);

        CHECK(SetThreadToken(&th_set, imp));
        SetLastError(0);
        CHECK(!OpenThreadToken(th_no, TOKEN_QUERY, TRUE, &tok) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0);
        CHECK(!OpenThreadToken(th_set, TOKEN_QUERY, TRUE, &tok) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(OpenThreadToken(th_ql, TOKEN_QUERY, TRUE, &tok) && tok); CloseHandle(tok); tok = NULL;
        CHECK(pNtOpenThreadToken(th_ql, TOKEN_QUERY, TRUE, &tok) == 0 && tok); CloseHandle(tok); tok = NULL;
        CHECK(OpenThreadToken(th_q, TOKEN_QUERY, TRUE, &tok) && tok); CloseHandle(tok); tok = NULL;
        CHECK(SetThreadToken(&th_set, NULL));
        SetLastError(0);
        CHECK(!OpenThreadToken(th_ql, TOKEN_QUERY, TRUE, &tok) && GetLastError() == ERROR_NO_TOKEN);

        CHECK(ImpersonateAnonymousToken(th_imp));
        CHECK(RevertToSelf());

        CloseHandle(th_no); CloseHandle(th_ql); CloseHandle(th_q); CloseHandle(th_set); CloseHandle(th_imp);
    }

    /* ---- C8: STATUS_OBJECT_TYPE_MISMATCH vs STATUS_INVALID_HANDLE vs STATUS_NO_TOKEN ---- */
    {
        PSECURITY_DESCRIPTOR sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)");
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PRIVILEGE_SET ps; ULONG pslen = sizeof ps; ACCESS_MASK gr = 0; NTSTATUS ac_st = 0;
        TOKEN_PRIVILEGES tp; memset(&tp, 0, sizeof tp);
        BOOLEAN priv_res = FALSE;
        HANDLE dup = NULL;
        HANDLE wrong[] = { GetCurrentProcess(), GetCurrentThread(), ev };
        for (int i = 0; i < 3; i++) {
            HANDLE h = wrong[i];
            CHECK(pNtDuplicateToken(h, TOKEN_QUERY, NULL, FALSE, TokenPrimary, &dup) == ST_TYPE_MISMATCH);
            CHECK(pNtAdjustPrivilegesToken(h, FALSE, &tp, 0, NULL, NULL) == ST_TYPE_MISMATCH);
            pslen = sizeof ps;
            CHECK(pNtAccessCheck(sd, h, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_TYPE_MISMATCH);
            pslen = sizeof ps;
            CHECK(pNtAccessCheckByType(sd, NULL, h, FILE_READ_DATA, NULL, 0, &map, &ps, &pslen, &gr, &ac_st) == ST_TYPE_MISMATCH);
            memset(&ps, 0, sizeof ps);
            CHECK(pNtPrivilegeCheck(h, &ps, &priv_res) == ST_TYPE_MISMATCH);
            /* Win32 AccessCheck maps STATUS_OBJECT_TYPE_MISMATCH -> ERROR_INVALID_HANDLE */
            BOOL wok = FALSE; DWORD dlen = sizeof ps;
            SetLastError(0);
            CHECK(!AccessCheck(sd, h, FILE_READ_DATA, &map, &ps, &dlen, &gr, &wok) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        /* -5 without impersonation -> STATUS_NO_TOKEN (and Win32 ERROR_NO_TOKEN) */
        HANDLE h_m5 = (HANDLE)(LONG_PTR)-5;
        CHECK(pNtDuplicateToken(h_m5, TOKEN_QUERY, NULL, FALSE, TokenPrimary, &dup) == ST_NO_TOK);
        CHECK(pNtAdjustPrivilegesToken(h_m5, FALSE, &tp, 0, NULL, NULL) == ST_NO_TOK);
        pslen = sizeof ps;
        CHECK(pNtAccessCheck(sd, h_m5, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_NO_TOK);
        memset(&ps, 0, sizeof ps);
        CHECK(pNtPrivilegeCheck(h_m5, &ps, &priv_res) == ST_NO_TOK);
        {
            BOOL wok = FALSE; DWORD dlen = sizeof ps;
            SetLastError(0);
            CHECK(!AccessCheck(sd, h_m5, FILE_READ_DATA, &map, &ps, &dlen, &gr, &wok) && GetLastError() == ERROR_NO_TOKEN);
        }
        /* NULL and bogus handle -> STATUS_INVALID_HANDLE */
        HANDLE bads[] = { NULL, (HANDLE)(uintptr_t)0xdead0 };
        for (int i = 0; i < 2; i++) {
            HANDLE h = bads[i];
            CHECK(pNtDuplicateToken(h, TOKEN_QUERY, NULL, FALSE, TokenPrimary, &dup) == ST_BAD_HANDLE);
            CHECK(pNtAdjustPrivilegesToken(h, FALSE, &tp, 0, NULL, NULL) == ST_BAD_HANDLE);
            pslen = sizeof ps;
            CHECK(pNtAccessCheck(sd, h, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_BAD_HANDLE);
            memset(&ps, 0, sizeof ps);
            CHECK(pNtPrivilegeCheck(h, &ps, &priv_res) == ST_BAD_HANDLE);
        }
        LocalFree(sd);
    }

    /* ---- A17 & A18: zero-SIGSEGV pointer probing in token & security-object syscalls ---- */
    {
        BYTE *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        BYTE *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        BYTE *kern = (BYTE *)(uintptr_t)-4096;
        BYTE *two = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(ro && unmapped && two && VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE) == two);

        /* NtDuplicateToken */
        HANDLE dup = NULL;
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, NULL, FALSE, TokenPrimary, (HANDLE *)ro) == ST_AV);
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, NULL, FALSE, TokenPrimary, (HANDLE *)unmapped) == ST_AV);
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, NULL, FALSE, TokenPrimary, (HANDLE *)kern) == ST_AV);
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, (OBJECT_ATTRIBUTES *)unmapped, FALSE, TokenPrimary, &dup) == ST_AV);
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, (OBJECT_ATTRIBUTES *)kern, FALSE, TokenPrimary, &dup) == ST_AV);
        OBJECT_ATTRIBUTES bad_oa; memset(&bad_oa, 0, sizeof bad_oa); bad_oa.Length = sizeof bad_oa;
        bad_oa.SecurityQualityOfService = unmapped;
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, &bad_oa, FALSE, TokenImpersonation, &dup) == ST_AV);
        bad_oa.SecurityQualityOfService = NULL; bad_oa.SecurityDescriptor = unmapped;
        CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, &bad_oa, FALSE, TokenPrimary, &dup) == ST_AV);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtDuplicateToken(proc_tok, TOKEN_QUERY, NULL, FALSE, TokenPrimary, (HANDLE *)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }

        /* NtAdjustPrivilegesToken */
        TOKEN_PRIVILEGES tp; memset(&tp, 0, sizeof tp);
        tp.PrivilegeCount = 1; tp.Privileges[0].Luid.LowPart = 19; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ULONG rl = 0;
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, (PTOKEN_PRIVILEGES)unmapped, 0, NULL, NULL) == ST_AV);
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, (PTOKEN_PRIVILEGES)kern, 0, NULL, NULL) == ST_AV);
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, &tp, 64, (PTOKEN_PRIVILEGES)ro, &rl) == ST_AV);
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, &tp, 64, (PTOKEN_PRIVILEGES)unmapped, &rl) == ST_AV);
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, &tp, 64, (PTOKEN_PRIVILEGES)two, (PULONG)ro) == ST_AV);
        CHECK(pNtAdjustPrivilegesToken(imp, FALSE, &tp, 64, (PTOKEN_PRIVILEGES)two, (PULONG)unmapped) == ST_AV);
        {
            DWORD huge_tp[4] = { 0x40000000u, 19, 0, 2 };
            CHECK(pNtAdjustPrivilegesToken(imp, FALSE, (PTOKEN_PRIVILEGES)huge_tp, 0, NULL, NULL) == ST_AV);
        }
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtAdjustPrivilegesToken(imp, FALSE, &tp, 64, (PTOKEN_PRIVILEGES)g, &rl) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }

        /* NtAccessCheck & NtAccessCheckByType */
        PSECURITY_DESCRIPTOR sd = sddl_sd("O:BAG:BAD:(A;;FA;;;WD)");
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PRIVILEGE_SET ps; ULONG pslen = sizeof ps; ACCESS_MASK gr = 0; NTSTATUS ac_st = 0;
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, (PULONG)ro, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, (PULONG)unmapped, &gr, &ac_st) == ST_AV);
        pslen = sizeof ps;
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, (PPRIVILEGE_SET)ro, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, (PPRIVILEGE_SET)unmapped, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, (PGENERIC_MAPPING)unmapped, &ps, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, (PGENERIC_MAPPING)kern, &ps, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck((PSECURITY_DESCRIPTOR)unmapped, imp, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck((PSECURITY_DESCRIPTOR)kern, imp, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(NULL, imp, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_BAD_SD);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, &pslen, (PACCESS_MASK)ro, &ac_st) == ST_AV);
        CHECK(pNtAccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &gr, (PNTSTATUS)ro) == ST_AV);
        {
            SECURITY_DESCRIPTOR bad_abs; InitializeSecurityDescriptor(&bad_abs, 1);
            bad_abs.Owner = unmapped;
            CHECK(pNtAccessCheck(&bad_abs, imp, FILE_READ_DATA, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
            OBJECT_TYPE_LIST bad_otl = { 0, 0, (GUID *)unmapped };
            CHECK(pNtAccessCheckByType(sd, unmapped, imp, FILE_READ_DATA, NULL, 0, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
            CHECK(pNtAccessCheckByType(sd, NULL, imp, FILE_READ_DATA, (POBJECT_TYPE_LIST)unmapped, 1, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
            CHECK(pNtAccessCheckByType(sd, NULL, imp, FILE_READ_DATA, &bad_otl, 1, &map, &ps, &pslen, &gr, &ac_st) == ST_AV);
        }
        LocalFree(sd);

        /* NtPrivilegeCheck */
        BOOLEAN pres = FALSE;
        memset(&ps, 0, sizeof ps);
        ps.PrivilegeCount = 1; ps.Privilege[0].Luid.LowPart = 23; /* SeChangeNotifyPrivilege */
        CHECK(pNtPrivilegeCheck(proc_tok, &ps, NULL) == ST_AV);
        CHECK(pNtPrivilegeCheck(proc_tok, &ps, (PBOOLEAN)ro) == ST_AV);
        CHECK(pNtPrivilegeCheck(proc_tok, &ps, (PBOOLEAN)unmapped) == ST_AV);
        CHECK(pNtPrivilegeCheck(proc_tok, NULL, &pres) == ST_AV);
        CHECK(pNtPrivilegeCheck(proc_tok, (PPRIVILEGE_SET)ro, &pres) == ST_AV);
        CHECK(pNtPrivilegeCheck(proc_tok, (PPRIVILEGE_SET)unmapped, &pres) == ST_AV);
        {
            DWORD huge_ps[5] = { 0x40000000u, 0, 23, 0, 0 };
            CHECK(pNtPrivilegeCheck(proc_tok, (PPRIVILEGE_SET)huge_ps, &pres) == ST_AV);
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtPrivilegeCheck(proc_tok, &ps, (PBOOLEAN)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }
        CHECK(pNtPrivilegeCheck(proc_tok, &ps, &pres) == 0 && pres && (ps.Privilege[0].Attributes & SE_PRIVILEGE_USED_FOR_ACCESS));

        /* A18: NtQuerySecurityObject & NtSetSecurityObject */
        ULONG need = 0; BYTE buf[256];
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, buf, sizeof buf, NULL) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, buf, sizeof buf, (PULONG)ro) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, buf, sizeof buf, (PULONG)unmapped) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, buf, sizeof buf, (PULONG)kern) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)ro, 64, &need) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)unmapped, 64, &need) == ST_AV);
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, NULL, 64, &need) == ST_AV);
        need = 0;
        CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, NULL, 0, &need) == ST_SMALL && need > 0);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, g, 64, &need) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
            g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtQuerySecurityObject(ev, DACL_SECURITY_INFORMATION, buf, sizeof buf, (PULONG)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }

        CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, NULL) == ST_AV);
        CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)unmapped) == ST_AV);
        CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)kern) == ST_AV);
        {
            SECURITY_DESCRIPTOR bad_abs; InitializeSecurityDescriptor(&bad_abs, 1);
            bad_abs.Control |= SE_DACL_PRESENT;
            bad_abs.Dacl = (PACL)unmapped;
            CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, &bad_abs) == ST_AV);
            /* Self-relative SD with huge OOB offset */
            BYTE bad_rel[20]; memset(bad_rel, 0, sizeof bad_rel);
            bad_rel[0] = 1; *(WORD *)(bad_rel + 2) = SE_SELF_RELATIVE | SE_DACL_PRESENT;
            *(DWORD *)(bad_rel + 16) = 0x10000000u;
            CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)bad_rel) == ST_AV);
            /* Valid 20-byte self-relative SD right at the end of a page (next page unmapped): must NOT over-read 40 bytes on x64 */
            BYTE *edge_sd = two + 4096 - 20;
            memset(edge_sd, 0, 20);
            edge_sd[0] = 1; *(WORD *)(edge_sd + 2) = SE_SELF_RELATIVE | SE_DACL_PRESENT;
            CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)edge_sd) == 0);
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtSetSecurityObject(ev, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }

        VirtualFree(two, 0, MEM_RELEASE);
        VirtualFree(unmapped, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* ---- Topic 366 review fixes (M1-M3): NtOpenProcessToken{,Ex}, NtOpenThreadToken{,Ex},
     * NtSetInformationThread(ThreadImpersonationToken), NtQueryInformationToken ---- */
    {
        BYTE *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        BYTE *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        BYTE *kern = (BYTE *)(uintptr_t)-4096;
        CHECK(ro && unmapped);

        /* M1: NtOpenProcessToken{,Ex} wrong-type & write-probe */
        HANDLE tok = NULL;
        HANDLE wrong_proc[] = { GetCurrentThread(), (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev, proc_tok };
        for (int i = 0; i < 6; i++) {
            CHECK(pNtOpenProcessToken(wrong_proc[i], TOKEN_QUERY, &tok) == ST_TYPE_MISMATCH);
            CHECK(pNtOpenProcessTokenEx(wrong_proc[i], TOKEN_QUERY, 0, &tok) == ST_TYPE_MISMATCH);
        }
        CHECK(pNtOpenProcessToken(NULL, TOKEN_QUERY, &tok) == ST_BAD_HANDLE);
        CHECK(pNtOpenProcessToken((HANDLE)(uintptr_t)0xdead0, TOKEN_QUERY, &tok) == ST_BAD_HANDLE);
        CHECK(pNtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, (HANDLE *)ro) == ST_AV);
        CHECK(pNtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, (HANDLE *)unmapped) == ST_AV);
        CHECK(pNtOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, (HANDLE *)kern) == ST_AV);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtOpenProcessTokenEx(GetCurrentProcess(), TOKEN_QUERY, 0, (HANDLE *)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }

        /* M1: NtOpenThreadToken{,Ex} wrong-type, write-probe, and STATUS_CANT_OPEN_ANONYMOUS */
        HANDLE wrong_thr[] = { GetCurrentProcess(), (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6, ev, proc_tok };
        for (int i = 0; i < 6; i++) {
            CHECK(pNtOpenThreadToken(wrong_thr[i], TOKEN_QUERY, TRUE, &tok) == ST_TYPE_MISMATCH);
            CHECK(pNtOpenThreadTokenEx(wrong_thr[i], TOKEN_QUERY, TRUE, 0, &tok) == ST_TYPE_MISMATCH);
        }
        CHECK(pNtOpenThreadToken(NULL, TOKEN_QUERY, TRUE, &tok) == ST_BAD_HANDLE);
        CHECK(pNtOpenThreadToken((HANDLE)(uintptr_t)0xdead0, TOKEN_QUERY, TRUE, &tok) == ST_BAD_HANDLE);
        CHECK(pNtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, (HANDLE *)ro) == ST_AV);
        CHECK(pNtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, (HANDLE *)unmapped) == ST_AV);
        CHECK(pNtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, (HANDLE *)kern) == ST_AV);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtOpenThreadTokenEx(GetCurrentThread(), TOKEN_QUERY, TRUE, 0, (HANDLE *)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }
        CHECK(ImpersonateSelf(SecurityAnonymous));
        CHECK(pNtOpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok) == ST_CANT_ANON);
        CHECK(RevertToSelf());

        /* M2: NtSetInformationThread(ThreadImpersonationToken) B11/C8 error mapping & read-probe */
        HANDLE th_no = OpenThread(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
        HANDLE imp_q = NULL;
        CHECK(th_no && DuplicateTokenEx(proc_tok, TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &imp_q) && imp_q);
        SetLastError(0x13572468);
        CHECK(pNtSetInformationThread(th_no, 5, &imp, sizeof imp) == ST_DENIED && GetLastError() == 0x13572468);
        CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &imp_q, sizeof imp_q) == ST_DENIED && GetLastError() == 0x13572468);
        CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &proc_tok, sizeof proc_tok) == ST_BAD_TOK_TYPE);
        {
            HANDLE h_m5 = (HANDLE)(LONG_PTR)-5, h_m1 = GetCurrentProcess(), h_m2 = GetCurrentThread(), h_bad = (HANDLE)(uintptr_t)0xdead0;
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &h_m5, sizeof h_m5) == ST_NO_TOK);
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &h_m1, sizeof h_m1) == ST_TYPE_MISMATCH);
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &h_m2, sizeof h_m2) == ST_TYPE_MISMATCH);
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &ev, sizeof ev) == ST_TYPE_MISMATCH);
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, &h_bad, sizeof h_bad) == ST_BAD_HANDLE);
        }
        CHECK(pNtSetInformationThread(GetCurrentThread(), 5, NULL, sizeof(HANDLE)) == ST_AV);
        CHECK(pNtSetInformationThread(GetCurrentThread(), 5, unmapped, sizeof(HANDLE)) == ST_AV);
        CHECK(pNtSetInformationThread(GetCurrentThread(), 5, kern, sizeof(HANDLE)) == ST_AV);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtSetInformationThread(GetCurrentThread(), 5, g, sizeof(HANDLE)) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }
        CloseHandle(imp_q);
        CloseHandle(th_no);

        /* M3: NtQueryInformationToken C8 type/no-token mapping, write-probes, and LastError preservation */
        BYTE qbuf[256]; ULONG qret = 0;
        HANDLE tok_noq = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &tok_noq) && tok_noq);
        SetLastError(0x24681357);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, &qret) == 0 && GetLastError() == 0x24681357);
        CHECK(pNtQueryInformationToken(GetCurrentProcess(), TokenType, qbuf, sizeof qbuf, &qret) == ST_TYPE_MISMATCH && GetLastError() == 0x24681357);
        CHECK(pNtQueryInformationToken(GetCurrentThread(), TokenType, qbuf, sizeof qbuf, &qret) == ST_TYPE_MISMATCH);
        CHECK(pNtQueryInformationToken(ev, TokenType, qbuf, sizeof qbuf, &qret) == ST_TYPE_MISMATCH);
        CHECK(pNtQueryInformationToken((HANDLE)(LONG_PTR)-5, TokenType, qbuf, sizeof qbuf, &qret) == ST_NO_TOK && GetLastError() == 0x24681357);
        CHECK(pNtQueryInformationToken(NULL, TokenType, qbuf, sizeof qbuf, &qret) == ST_BAD_HANDLE);
        CHECK(pNtQueryInformationToken((HANDLE)(uintptr_t)0xdead0, TokenType, qbuf, sizeof qbuf, &qret) == ST_BAD_HANDLE);
        CHECK(pNtQueryInformationToken(tok_noq, TokenType, qbuf, sizeof qbuf, &qret) == ST_DENIED && GetLastError() == 0x24681357);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, NULL) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, (PULONG)ro) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, (PULONG)unmapped) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, (PULONG)kern) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, (PVOID)ro, 64, &qret) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, (PVOID)unmapped, 64, &qret) == ST_AV);
        CHECK(pNtQueryInformationToken(proc_tok, TokenType, NULL, 64, &qret) == ST_AV);
        qret = 0;
        CHECK(pNtQueryInformationToken(proc_tok, TokenUser, NULL, 0, &qret) == ST_SMALL && qret > 0 && GetLastError() == 0x24681357);
        {
            BYTE *g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtQueryInformationToken(proc_tok, TokenType, g, 64, &qret) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
            g = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(g != NULL);
            CHECK(pNtQueryInformationToken(proc_tok, TokenType, qbuf, sizeof qbuf, (PULONG)g) == ST_GUARD);
            VirtualFree(g, 0, MEM_RELEASE);
        }
        CloseHandle(tok_noq);

        VirtualFree(unmapped, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    CloseHandle(imp);
    CloseHandle(proc_tok);
    CloseHandle(ev);
}

/* ---- Topic 410: imagehlp.dll PE Integrity, Certificates, Digest Stream, MapAndLoad/ImageLoad ---- */
typedef struct {
    BCRYPT_HASH_HANDLE hash;
    DWORD calls;
    DWORD bytes;
    int fail_after;
} ih_digest_ctx_t;

static BOOL WINAPI ih_digest_cb(DIGEST_HANDLE refdata, PBYTE pData, DWORD dwLength)
{
    ih_digest_ctx_t *ctx = (ih_digest_ctx_t *)refdata;
    if (!ctx || !pData || !dwLength) return FALSE;
    ctx->calls++;
    if (ctx->fail_after > 0 && (int)ctx->calls >= ctx->fail_after) return FALSE;
    ctx->bytes += dwLength;
    return BCryptHashData(ctx->hash, pData, dwLength, 0) == 0;
}

typedef struct {
    int saw_module;
    int saw_proc;
    char mod_name[64];
    char proc_name[64];
} ih_bind_ctx_t;

static ih_bind_ctx_t g_ih_bind_ctx;

static BOOL WINAPI ih_bind_cb(IMAGEHLP_STATUS_REASON reason, PCSTR img, PCSTR dll, ULONG_PTR va, ULONG_PTR param)
{
    (void)img;
    (void)va;
    if (reason == BindImportModule && dll) {
        g_ih_bind_ctx.saw_module++;
        snprintf(g_ih_bind_ctx.mod_name, sizeof g_ih_bind_ctx.mod_name, "%s", dll);
    } else if (reason == BindImportProcedure && param) {
        g_ih_bind_ctx.saw_proc++;
        snprintf(g_ih_bind_ctx.proc_name, sizeof g_ih_bind_ctx.proc_name, "%s", (const char *)param);
    }
    return TRUE;
}

static int ih_hash_pe(BOOL (WINAPI *fnDigest)(HANDLE, DWORD, DIGEST_FUNCTION, DIGEST_HANDLE),
                      BCRYPT_ALG_HANDLE alg, HANDLE hf, DWORD level, BYTE out32[32], DWORD *out_bytes)
{
    BCRYPT_HASH_HANDLE h = NULL;
    if (BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) != 0) return 0;
    ih_digest_ctx_t ctx = { h, 0, 0, 0 };
    BOOL ok = fnDigest(hf, level, ih_digest_cb, &ctx);
    if (ok) ok = (BCryptFinishHash(h, out32, 32, 0) == 0);
    BCryptDestroyHash(h);
    if (out_bytes) *out_bytes = ctx.bytes;
    return ok && ctx.calls > 0 && ctx.bytes > 0;
}

static int ih_write_file(const char *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok != FALSE;
}

/* Build a minimal valid native-arch PE with .text, .rdata (load config + import + debug), .rsrc, .reloc */
static DWORD ih_build_synthetic_pe(BYTE *img, DWORD cap)
{
    const DWORD total = 0xC00;
    if (cap < total) return 0;
    memset(img, 0, total);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x0000000140000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000UL;
#endif
    nt->FileHeader.NumberOfSections = 4;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x5000;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    /* Data directories:
     *   .text  raw 0x400 size 0x200 rva 0x1000
     *   .rdata raw 0x600 size 0x200 rva 0x2000 (0x00: LoadConfig, 0x150: Import, 0x1B0: Debug)
     *   .rsrc  raw 0x800 size 0x200 rva 0x3000
     *   .reloc raw 0xA00 size 0x200 rva 0x4000
     */
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".text", 5);
    sec[0].Misc.VirtualSize = 0x100; sec[0].VirtualAddress = 0x1000;
    sec[0].SizeOfRawData = 0x200;    sec[0].PointerToRawData = 0x400;
    sec[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".rdata", 6);
    sec[1].Misc.VirtualSize = 0x200; sec[1].VirtualAddress = 0x2000;
    sec[1].SizeOfRawData = 0x200;    sec[1].PointerToRawData = 0x600;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(sec[2].Name, ".rsrc", 5);
    sec[2].Misc.VirtualSize = 0x100; sec[2].VirtualAddress = 0x3000;
    sec[2].SizeOfRawData = 0x200;    sec[2].PointerToRawData = 0x800;
    sec[2].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(sec[3].Name, ".reloc", 6);
    sec[3].Misc.VirtualSize = 0x20;  sec[3].VirtualAddress = 0x4000;
    sec[3].SizeOfRawData = 0x200;    sec[3].PointerToRawData = 0xA00;
    sec[3].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_DISCARDABLE | IMAGE_SCN_MEM_READ;

    /* .text: place an absolute pointer at RVA 0x1010 for relocation test */
    img[0x400] = 0xC3;
#ifdef _WIN64
    *(ULONGLONG *)(img + 0x410) = 0x0000000140001000ULL;
#else
    *(DWORD *)(img + 0x410) = 0x10001000UL;
#endif

    /* .rdata + 0x00: IMAGE_LOAD_CONFIG_DIRECTORY */
    IMAGE_LOAD_CONFIG_DIRECTORY *lc = (IMAGE_LOAD_CONFIG_DIRECTORY *)(img + 0x600);
    lc->Size = sizeof(*lc);
    lc->TimeDateStamp = 0x55AA1234u;
    lc->CriticalSectionDefaultTimeout = 4242u;
    lc->SecurityCookie = (ULONG_PTR)(nt->OptionalHeader.ImageBase + 0x2000);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size = sizeof(*lc);

    /* .rdata + 0x150 (RVA 0x2150): Import table (1 descriptor -> kernel32.dll!GetLastError) */
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(img + 0x750);
    imp[0].OriginalFirstThunk = 0x2178;
    imp[0].TimeDateStamp = 0x11223344u;
    imp[0].ForwarderChain = 0x55667788u;
    imp[0].Name = 0x21A0;
    imp[0].FirstThunk = 0x2188;
#ifdef _WIN64
    *(ULONGLONG *)(img + 0x778) = 0x21B0; /* INT[0] */
    *(ULONGLONG *)(img + 0x788) = 0x21B0; /* IAT[0] */
#else
    *(DWORD *)(img + 0x778) = 0x21B0;
    *(DWORD *)(img + 0x788) = 0x21B0;
#endif
    strcpy((char *)(img + 0x7A0), "kernel32.dll");
    *(WORD *)(img + 0x7B0) = 0;
    strcpy((char *)(img + 0x7B2), "GetLastError");
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x2150;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 0x78;

    /* .rdata + 0x1D0 (RVA 0x21D0): Debug directory pointing to 16 bytes at raw 0x7F0 */
    IMAGE_DEBUG_DIRECTORY *dbg = (IMAGE_DEBUG_DIRECTORY *)(img + 0x7D0);
    dbg->Type = IMAGE_DEBUG_TYPE_MISC;
    dbg->SizeOfData = 16;
    dbg->AddressOfRawData = 0x21F0;
    dbg->PointerToRawData = 0x7F0;
    memcpy(img + 0x7F0, "DEBUG_INFO_BYTES", 16);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x21D0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(*dbg);

    /* .rsrc: non-zero bytes */
    memset(img + 0x800, 0x5A, 0x100);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x3000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x100;

    /* .reloc: 1 block relocating RVA 0x1010 */
    IMAGE_BASE_RELOCATION *rel = (IMAGE_BASE_RELOCATION *)(img + 0xA00);
    rel->VirtualAddress = 0x1000;
    rel->SizeOfBlock = 12;
#ifdef _WIN64
    *(WORD *)(img + 0xA08) = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | 0x010);
#else
    *(WORD *)(img + 0xA08) = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | 0x010);
#endif
    *(WORD *)(img + 0xA0A) = 0; /* IMAGE_REL_BASED_ABSOLUTE padding */
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = 0x4000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;

    return total;
}

static void test_imagehlp_integrity(void)
{
    typedef BOOL (WINAPI *pfn_ImageEnumerateCertificates)(HANDLE, WORD, PDWORD, PDWORD, DWORD);
    typedef BOOL (WINAPI *pfn_ImageGetCertificateHeader)(HANDLE, DWORD, LPWIN_CERTIFICATE);
    typedef BOOL (WINAPI *pfn_ImageGetCertificateData)(HANDLE, DWORD, LPWIN_CERTIFICATE, PDWORD);
    typedef BOOL (WINAPI *pfn_ImageGetDigestStream)(HANDLE, DWORD, DIGEST_FUNCTION, DIGEST_HANDLE);
    typedef BOOL (WINAPI *pfn_ImageAddCertificate)(HANDLE, LPWIN_CERTIFICATE, PDWORD);
    typedef BOOL (WINAPI *pfn_ImageRemoveCertificate)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pfn_MapAndLoad)(PCSTR, PCSTR, PLOADED_IMAGE, BOOL, BOOL);
    typedef BOOL (WINAPI *pfn_UnMapAndLoad)(PLOADED_IMAGE);
    typedef PLOADED_IMAGE (WINAPI *pfn_ImageLoad)(PCSTR, PCSTR);
    typedef BOOL (WINAPI *pfn_ImageUnload)(PLOADED_IMAGE);
    typedef BOOL (WINAPI *pfn_GetImageConfigInformation)(PLOADED_IMAGE, PIMAGE_LOAD_CONFIG_DIRECTORY);
    typedef BOOL (WINAPI *pfn_SetImageConfigInformation)(PLOADED_IMAGE, PIMAGE_LOAD_CONFIG_DIRECTORY);
    typedef DWORD (WINAPI *pfn_GetImageUnusedHeaderBytes)(PLOADED_IMAGE, LPDWORD);
    typedef BOOL (WINAPI *pfn_TouchFileTimes)(HANDLE, LPSYSTEMTIME);
    typedef BOOL (WINAPI *pfn_BindImage)(PCSTR, PCSTR, PCSTR);
    typedef BOOL (WINAPI *pfn_BindImageEx)(DWORD, PCSTR, PCSTR, PCSTR, PIMAGEHLP_STATUS_ROUTINE);
    typedef BOOL (WINAPI *pfn_ReBaseImage)(PCSTR, PCSTR, BOOL, BOOL, BOOL, ULONG, ULONG *, ULONG_PTR *, ULONG *, ULONG_PTR *, ULONG);
    typedef BOOL (WINAPI *pfn_ReBaseImage64)(PCSTR, PCSTR, BOOL, BOOL, BOOL, ULONG, ULONG *, ULONG64 *, ULONG *, ULONG64 *, ULONG);
    typedef DWORD (WINAPI *pfn_MapFileAndCheckSumA)(PCSTR, PDWORD, PDWORD);

    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL);
    if (!ih) return;

    /* 1. Synthetic PE IMAGE_EXPORT_DIRECTORY walk on imagehlp.dll pinning all exports + GetProcAddress */
    static const char *const ih_local_exports[] = {
        "ImageEnumerateCertificates",
        "ImageGetCertificateHeader",
        "ImageGetCertificateData",
        "ImageGetDigestStream",
        "ImageAddCertificate",
        "ImageRemoveCertificate",
        "MapAndLoad",
        "UnMapAndLoad",
        "ImageLoad",
        "ImageUnload",
        "GetImageConfigInformation",
        "SetImageConfigInformation",
        "GetImageUnusedHeaderBytes",
        "TouchFileTimes",
        "BindImage",
        "BindImageEx",
        "ReBaseImage",
        "ReBaseImage64",
        "CheckSumMappedFile",
        "MapFileAndCheckSumA",
        "MapFileAndCheckSumW",
    };
    BYTE *ih_base = (BYTE *)ih;
    IMAGE_DOS_HEADER *ih_dos = (IMAGE_DOS_HEADER *)ih_base;
    IMAGE_NT_HEADERS *ih_nt = (IMAGE_NT_HEADERS *)(ih_base + ih_dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *ih_exp_dd = &ih_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(ih_exp_dd->VirtualAddress != 0 && ih_exp_dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY));
    IMAGE_EXPORT_DIRECTORY *ih_ed = (IMAGE_EXPORT_DIRECTORY *)(ih_base + ih_exp_dd->VirtualAddress);
    DWORD *ih_names = (DWORD *)(ih_base + ih_ed->AddressOfNames);
    WORD *ih_ords = (WORD *)(ih_base + ih_ed->AddressOfNameOrdinals);
    DWORD *ih_funcs = (DWORD *)(ih_base + ih_ed->AddressOfFunctions);

    for (size_t i = 0; i < sizeof(ih_local_exports) / sizeof(*ih_local_exports); i++) {
        const char *want = ih_local_exports[i];
        int found_eat = 0, is_fwd = 0;
        for (DWORD j = 0; j < ih_ed->NumberOfNames; j++) {
            const char *nm = (const char *)(ih_base + ih_names[j]);
            if (!strcmp(nm, want)) {
                DWORD rva = ih_funcs[ih_ords[j]];
                found_eat = 1;
                is_fwd = (rva >= ih_exp_dd->VirtualAddress &&
                          rva < ih_exp_dd->VirtualAddress + ih_exp_dd->Size);
                break;
            }
        }
        FARPROC gp = GetProcAddress(ih, want);
        CHECK(found_eat && !is_fwd && gp != NULL);
    }
    /* Verify dbghelp-forwarded exports remain forwarded to DBGHELP.* */
    {
        int found_sym = 0, is_fwd = 0;
        for (DWORD j = 0; j < ih_ed->NumberOfNames; j++) {
            const char *nm = (const char *)(ih_base + ih_names[j]);
            if (!strcmp(nm, "SymInitialize")) {
                DWORD rva = ih_funcs[ih_ords[j]];
                found_sym = 1;
                is_fwd = (rva >= ih_exp_dd->VirtualAddress &&
                          rva < ih_exp_dd->VirtualAddress + ih_exp_dd->Size &&
                          !strcmp((const char *)(ih_base + rva), "DBGHELP.SymInitialize"));
                break;
            }
        }
        HMODULE dh = LoadLibraryA("dbghelp.dll");
        CHECK(found_sym && is_fwd && dh &&
              GetProcAddress(ih, "SymInitialize") == GetProcAddress(dh, "SymInitialize"));
        if (dh) FreeLibrary(dh);
    }

    pfn_ImageEnumerateCertificates fnEnum = (pfn_ImageEnumerateCertificates)GetProcAddress(ih, "ImageEnumerateCertificates");
    pfn_ImageGetCertificateHeader fnGetHdr = (pfn_ImageGetCertificateHeader)GetProcAddress(ih, "ImageGetCertificateHeader");
    pfn_ImageGetCertificateData fnGetData = (pfn_ImageGetCertificateData)GetProcAddress(ih, "ImageGetCertificateData");
    pfn_ImageGetDigestStream fnDigest = (pfn_ImageGetDigestStream)GetProcAddress(ih, "ImageGetDigestStream");
    pfn_ImageAddCertificate fnAdd = (pfn_ImageAddCertificate)GetProcAddress(ih, "ImageAddCertificate");
    pfn_ImageRemoveCertificate fnRemove = (pfn_ImageRemoveCertificate)GetProcAddress(ih, "ImageRemoveCertificate");
    pfn_MapAndLoad fnMapAndLoad = (pfn_MapAndLoad)GetProcAddress(ih, "MapAndLoad");
    pfn_UnMapAndLoad fnUnMapAndLoad = (pfn_UnMapAndLoad)GetProcAddress(ih, "UnMapAndLoad");
    pfn_ImageLoad fnImageLoad = (pfn_ImageLoad)GetProcAddress(ih, "ImageLoad");
    pfn_ImageUnload fnImageUnload = (pfn_ImageUnload)GetProcAddress(ih, "ImageUnload");
    pfn_GetImageConfigInformation fnGetCfg = (pfn_GetImageConfigInformation)GetProcAddress(ih, "GetImageConfigInformation");
    pfn_SetImageConfigInformation fnSetCfg = (pfn_SetImageConfigInformation)GetProcAddress(ih, "SetImageConfigInformation");
    pfn_GetImageUnusedHeaderBytes fnUnused = (pfn_GetImageUnusedHeaderBytes)GetProcAddress(ih, "GetImageUnusedHeaderBytes");
    pfn_TouchFileTimes fnTouch = (pfn_TouchFileTimes)GetProcAddress(ih, "TouchFileTimes");
    pfn_BindImage fnBind = (pfn_BindImage)GetProcAddress(ih, "BindImage");
    pfn_BindImageEx fnBindEx = (pfn_BindImageEx)GetProcAddress(ih, "BindImageEx");
    pfn_ReBaseImage fnReBase = (pfn_ReBaseImage)GetProcAddress(ih, "ReBaseImage");
    pfn_ReBaseImage64 fnReBase64 = (pfn_ReBaseImage64)GetProcAddress(ih, "ReBaseImage64");
    pfn_MapFileAndCheckSumA fnMapSum = (pfn_MapFileAndCheckSumA)GetProcAddress(ih, "MapFileAndCheckSumA");

    if (!fnEnum || !fnGetHdr || !fnGetData || !fnDigest || !fnAdd || !fnRemove ||
        !fnMapAndLoad || !fnUnMapAndLoad || !fnImageLoad || !fnImageUnload ||
        !fnGetCfg || !fnSetCfg || !fnUnused || !fnTouch || !fnBind || !fnBindEx ||
        !fnReBase || !fnReBase64 || !fnMapSum) {
        FreeLibrary(ih);
        return;
    }

    BCRYPT_ALG_HANDLE sha_alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&sha_alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0);

    char self_path[MAX_PATH], tmp_dir[MAX_PATH], pe_copy[MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, self_path, MAX_PATH) > 0);
    CHECK(GetTempPathA(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameA(tmp_dir, "ihp", 0, pe_copy) != 0);
    CHECK(CopyFileA(self_path, pe_copy, FALSE));

    /* 2. End-to-end PE certificate roundtrip on temp copy of security.exe */
    HANDLE hf = CreateFileA(pe_copy, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE && sha_alg) {
        DWORD orig_size = GetFileSize(hf, NULL);
        CHECK(orig_size > 0x200);

        DWORD cnt = 99;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 0);

        /* Baseline digests (level=0 and full flags) */
        BYTE base_h0[32], base_hall[32], cur_h0[32], cur_hall[32];
        DWORD bytes0 = 0, bytes_all = 0;
        const DWORD all_flags = CERT_PE_IMAGE_DIGEST_DEBUG_INFO | CERT_PE_IMAGE_DIGEST_RESOURCES |
                                CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO | CERT_PE_IMAGE_DIGEST_NON_PE_INFO;
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, 0, base_h0, &bytes0));
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, all_flags, base_hall, &bytes_all));
        CHECK(bytes0 > 0x200 && bytes_all >= bytes0);

        /* Add cert 0 (PKCS_SIGNED_DATA, non-8-byte-aligned dwLength = 8 + 29 = 37) */
        BYTE cert0_raw[64];
        memset(cert0_raw, 0, sizeof cert0_raw);
        WIN_CERTIFICATE *c0 = (WIN_CERTIFICATE *)cert0_raw;
        c0->dwLength = 8 + 29;
        c0->wRevision = WIN_CERT_REVISION_2_0;
        c0->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
        for (int i = 0; i < 29; i++) c0->bCertificate[i] = (BYTE)(0x30 + i);
        DWORD idx0 = 99;
        CHECK(fnAdd(hf, c0, &idx0) && idx0 == 0);

        /* Add cert 1 (X509, dwLength = 8 + 19 = 27) */
        BYTE cert1_raw[64];
        memset(cert1_raw, 0, sizeof cert1_raw);
        WIN_CERTIFICATE *c1 = (WIN_CERTIFICATE *)cert1_raw;
        c1->dwLength = 8 + 19;
        c1->wRevision = WIN_CERT_REVISION_2_0;
        c1->wCertificateType = WIN_CERT_TYPE_X509;
        for (int i = 0; i < 19; i++) c1->bCertificate[i] = (BYTE)(0xA0 + i);
        DWORD idx1 = 99;
        CHECK(fnAdd(hf, c1, &idx1) && idx1 == 1);

        /* Verify PE checksum was updated on disk */
        {
            DWORD hs = 0, cs = 0;
            CHECK(fnMapSum(pe_copy, &hs, &cs) == 0 && hs == cs && cs != 0);
        }

        /* Enumerate with CERT_SECTION_TYPE_ANY, partial IndexCount (M6), and type filters */
        DWORD indices[4] = { 99, 99, 99, 99 };
        cnt = 0;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 2);
        /* M6: MSDN ignores IndexCount when Indices == NULL */
        cnt = 0;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 99) && cnt == 2);
        /* M6: when Indices != NULL and IndexCount < match count, fills IndexCount entries and returns TRUE */
        cnt = 0;
        indices[0] = 99; indices[1] = 88;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, indices, 1) &&
              cnt == 2 && indices[0] == 0 && indices[1] == 88);
        cnt = 0;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, indices, 4) &&
              cnt == 2 && indices[0] == 0 && indices[1] == 1);
        cnt = 0;
        CHECK(fnEnum(hf, WIN_CERT_TYPE_PKCS_SIGNED_DATA, &cnt, indices, 4) &&
              cnt == 1 && indices[0] == 0);
        cnt = 0;
        CHECK(fnEnum(hf, WIN_CERT_TYPE_X509, &cnt, indices, 4) &&
              cnt == 1 && indices[0] == 1);
        cnt = 99;
        CHECK(fnEnum(hf, WIN_CERT_TYPE_TS_STACK_SIGNED, &cnt, indices, 4) && cnt == 0);

        /* ImageGetCertificateHeader */
        WIN_CERTIFICATE hdr;
        memset(&hdr, 0xCC, sizeof hdr);
        CHECK(fnGetHdr(hf, 0, &hdr) &&
              hdr.dwLength == 37 && hdr.wRevision == WIN_CERT_REVISION_2_0 &&
              hdr.wCertificateType == WIN_CERT_TYPE_PKCS_SIGNED_DATA);
        CHECK(fnGetHdr(hf, 1, &hdr) &&
              hdr.dwLength == 27 && hdr.wRevision == WIN_CERT_REVISION_2_0 &&
              hdr.wCertificateType == WIN_CERT_TYPE_X509);
        SetLastError(0);
        CHECK(!fnGetHdr(hf, 2, &hdr) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* ImageGetCertificateData: NULL query, undersized buffer, and full read */
        DWORD req = 0;
        SetLastError(0);
        CHECK(!fnGetData(hf, 0, NULL, &req) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 37);
        BYTE out_buf[128];
        req = 16;
        SetLastError(0);
        CHECK(!fnGetData(hf, 0, (LPWIN_CERTIFICATE)out_buf, &req) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 37);
        req = sizeof out_buf;
        CHECK(fnGetData(hf, 0, (LPWIN_CERTIFICATE)out_buf, &req) &&
              req == 37 && !memcmp(out_buf, cert0_raw, 37));
        req = sizeof out_buf;
        CHECK(fnGetData(hf, 1, (LPWIN_CERTIFICATE)out_buf, &req) &&
              req == 27 && !memcmp(out_buf, cert1_raw, 27));

        /* Authenticode invariant: digest matches across adding 2 certs! */
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, 0, cur_h0, NULL) && !memcmp(cur_h0, base_h0, 32));
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, all_flags, cur_hall, NULL) && !memcmp(cur_hall, base_hall, 32));

        /* Callback returning FALSE aborts ImageGetDigestStream */
        {
            BCRYPT_HASH_HANDLE bh = NULL;
            CHECK(BCryptCreateHash(sha_alg, &bh, NULL, 0, NULL, 0, 0) == 0);
            ih_digest_ctx_t abort_ctx = { bh, 0, 0, 2 };
            CHECK(!fnDigest(hf, 0, ih_digest_cb, &abort_ctx) && abort_ctx.calls == 2);
            BCryptDestroyHash(bh);
        }

        /* H4: read-only handle (both CreateFileA GENERIC_READ and DuplicateHandle read-only) rejected on Add/Remove */
        {
            HANDLE h_ro = CreateFileA(pe_copy, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(h_ro != INVALID_HANDLE_VALUE);
            if (h_ro != INVALID_HANDLE_VALUE) {
                DWORD tmp_idx = 0;
                SetLastError(0);
                CHECK(!fnAdd(h_ro, c0, &tmp_idx) && GetLastError() == ERROR_ACCESS_DENIED);
                SetLastError(0);
                CHECK(!fnRemove(h_ro, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                CloseHandle(h_ro);
            }
            HANDLE h_dup_ro = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), hf, GetCurrentProcess(), &h_dup_ro,
                                  FILE_READ_DATA, FALSE, 0) && h_dup_ro != NULL);
            if (h_dup_ro) {
                DWORD tmp_idx = 0;
                SetLastError(0);
                CHECK(!fnAdd(h_dup_ro, c0, &tmp_idx) && GetLastError() == ERROR_ACCESS_DENIED);
                SetLastError(0);
                CHECK(!fnRemove(h_dup_ro, 0) && GetLastError() == ERROR_ACCESS_DENIED);
                /* Reading via duplicated read-only handle still succeeds */
                cnt = 99;
                CHECK(fnEnum(h_dup_ro, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 2);
                CloseHandle(h_dup_ro);
            }
        }

        /* Remove cert 0: cert 1 shifts to index 0 intact, checksum valid, digest unchanged */
        CHECK(fnRemove(hf, 0));
        cnt = 99;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 1);
        req = sizeof out_buf;
        CHECK(fnGetData(hf, 0, (LPWIN_CERTIFICATE)out_buf, &req) &&
              req == 27 && !memcmp(out_buf, cert1_raw, 27));
        {
            DWORD hs = 0, cs = 0;
            CHECK(fnMapSum(pe_copy, &hs, &cs) == 0 && hs == cs);
        }
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, 0, cur_h0, NULL) && !memcmp(cur_h0, base_h0, 32));
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, all_flags, cur_hall, NULL) && !memcmp(cur_hall, base_hall, 32));

        /* Remove last cert: file truncated to 8-byte-aligned pre-cert offset, 0 certs, checksum & digests unchanged */
        CHECK(fnRemove(hf, 0));
        cnt = 99;
        CHECK(fnEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 0);
        CHECK(GetFileSize(hf, NULL) == ((orig_size + 7u) & ~7u));
        {
            DWORD hs = 0, cs = 0;
            CHECK(fnMapSum(pe_copy, &hs, &cs) == 0 && hs == cs);
        }
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, 0, cur_h0, NULL) && !memcmp(cur_h0, base_h0, 32));
        CHECK(ih_hash_pe(fnDigest, sha_alg, hf, all_flags, cur_hall, NULL) && !memcmp(cur_hall, base_hall, 32));
        SetLastError(0);
        CHECK(!fnRemove(hf, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* TouchFileTimes: explicit SYSTEMTIME + NULL (current time) */
        SYSTEMTIME st_set = { 2024, 6, 6, 15, 12, 34, 56, 0 };
        CHECK(fnTouch(hf, &st_set));
        FILETIME ft_wr = { 0, 0 };
        SYSTEMTIME st_got = { 0 };
        CHECK(GetFileTime(hf, NULL, NULL, &ft_wr) && FileTimeToSystemTime(&ft_wr, &st_got));
        CHECK(st_got.wYear == 2024 && st_got.wMonth == 6 && st_got.wDay == 15 &&
              st_got.wHour == 12 && st_got.wMinute == 34 && st_got.wSecond == 56);
        CHECK(fnTouch(hf, NULL));
        FILETIME ft_now = { 0, 0 };
        CHECK(GetFileTime(hf, NULL, NULL, &ft_now));
        CHECK(CompareFileTime(&ft_now, &ft_wr) > 0);

        CloseHandle(hf);
    }

    /* 3. MapAndLoad / UnMapAndLoad / ImageLoad / ImageUnload on pe_copy */
    {
        LOADED_IMAGE li;
        memset(&li, 0xAA, sizeof li);
        CHECK(fnMapAndLoad(pe_copy, NULL, &li, FALSE, TRUE));
        CHECK(li.MappedAddress != NULL && li.FileHeader != NULL && li.Sections != NULL);
        CHECK(li.NumberOfSections > 0 && li.SizeOfImage > 0x200);
        CHECK(li.fReadOnly == TRUE && li.fDOSImage == FALSE && li.Version == 1);
        CHECK(li.ModuleName != NULL && strstr(li.ModuleName, "ihp") != NULL);
        DWORD unused_sz = 0xdeadbeef;
        DWORD unused_off = fnUnused(&li, &unused_sz);
        CHECK(unused_off > 0 && unused_off + unused_sz <= li.FileHeader->OptionalHeader.SizeOfHeaders);
        CHECK(fnUnMapAndLoad(&li));
        CHECK(li.MappedAddress == NULL);

        /* ImageLoad refcounting cache */
        PLOADED_IMAGE p1 = fnImageLoad(pe_copy, NULL);
        PLOADED_IMAGE p2 = fnImageLoad(pe_copy, NULL);
        CHECK(p1 != NULL && p2 == p1 && p1->MappedAddress != NULL && p1->fReadOnly == TRUE);
        CHECK(fnImageUnload(p1));
        CHECK(p1->MappedAddress != NULL && p1->MappedAddress[0] == 'M' && p1->MappedAddress[1] == 'Z');
        CHECK(fnImageUnload(p2));
        SetLastError(0);
        CHECK(!fnImageUnload(p1) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    DeleteFileA(pe_copy);

    /* 4. Synthetic PE: Get/SetImageConfigInformation, checksum update on UnMapAndLoad,
     *    DigestLevel flag sensitivity, BindImageEx, ReBaseImage/ReBaseImage64 */
    {
        char syn_path[MAX_PATH];
        CHECK(GetTempFileNameA(tmp_dir, "syn", 0, syn_path) != 0);
        BYTE syn_buf[0xC00];
        DWORD syn_len = ih_build_synthetic_pe(syn_buf, sizeof syn_buf);
        CHECK(syn_len == sizeof syn_buf && ih_write_file(syn_path, syn_buf, syn_len));

        /* DigestLevel flag sensitivity (imports, resources, debug) + C1 Authenticode parity */
        if (sha_alg) {
            HANDLE hs = CreateFileA(syn_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hs != INVALID_HANDLE_VALUE);
            if (hs != INVALID_HANDLE_VALUE) {
                BYTE h_none[32], h_imp[32], h_rsrc[32], h_dbg[32], h_full[32], h_ref[32];
                DWORD b_none = 0, b_imp = 0, b_rsrc = 0, b_dbg = 0, b_full = 0;
                const DWORD full_lvl = CERT_PE_IMAGE_DIGEST_DEBUG_INFO | CERT_PE_IMAGE_DIGEST_RESOURCES |
                                       CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO | CERT_PE_IMAGE_DIGEST_NON_PE_INFO;
                CHECK(ih_hash_pe(fnDigest, sha_alg, hs, 0, h_none, &b_none));
                CHECK(ih_hash_pe(fnDigest, sha_alg, hs, CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO, h_imp, &b_imp));
                CHECK(ih_hash_pe(fnDigest, sha_alg, hs, CERT_PE_IMAGE_DIGEST_RESOURCES, h_rsrc, &b_rsrc));
                CHECK(ih_hash_pe(fnDigest, sha_alg, hs, CERT_PE_IMAGE_DIGEST_DEBUG_INFO, h_dbg, &b_dbg));
                CHECK(ih_hash_pe(fnDigest, sha_alg, hs, full_lvl, h_full, &b_full));
                CHECK(b_imp > b_none && memcmp(h_imp, h_none, 32) != 0);
                CHECK(b_rsrc > b_none && memcmp(h_rsrc, h_none, 32) != 0);
                CHECK(b_dbg > b_none && memcmp(h_dbg, h_none, 32) != 0);

                /* C1: Independent Authenticode PE SHA-256 (omit 4B CheckSum and 8B SecurityDirectory,
                 * keep SizeOfInitializedData/SizeOfImage, include full header padding up to SizeOfHeaders) */
                {
                    IMAGE_NT_HEADERS *snt = (IMAGE_NT_HEADERS *)(syn_buf + 0x80);
                    DWORD cks_off = (DWORD)((BYTE *)&snt->OptionalHeader.CheckSum - syn_buf);
                    DWORD sec_off = (DWORD)((BYTE *)&snt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY] - syn_buf);
                    BCRYPT_HASH_HANDLE rh = NULL;
                    CHECK(BCryptCreateHash(sha_alg, &rh, NULL, 0, NULL, 0, 0) == 0);
                    CHECK(BCryptHashData(rh, syn_buf, cks_off, 0) == 0);
                    CHECK(BCryptHashData(rh, syn_buf + cks_off + 4, sec_off - (cks_off + 4), 0) == 0);
                    CHECK(BCryptHashData(rh, syn_buf + sec_off + 8, syn_len - (sec_off + 8), 0) == 0);
                    CHECK(BCryptFinishHash(rh, h_ref, 32, 0) == 0);
                    BCryptDestroyHash(rh);
                    CHECK(b_full == syn_len - 12 && !memcmp(h_full, h_ref, 32));
                }
                CloseHandle(hs);
            }

            /* C1: Tampering SizeOfImage MUST change the digest; non-8B-aligned PE unsigned == signed digest */
            {
                char c1_path[MAX_PATH];
                CHECK(GetTempFileNameA(tmp_dir, "c1t", 0, c1_path) != 0);
                BYTE mod_buf[0xC05];
                memcpy(mod_buf, syn_buf, 0xC00);
                /* Modify SizeOfImage */
                ((IMAGE_NT_HEADERS *)(mod_buf + 0x80))->OptionalHeader.SizeOfImage = 0x9000;
                CHECK(ih_write_file(c1_path, mod_buf, 0xC00));
                HANDLE hc = CreateFileA(c1_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                BYTE h_orig[32], h_tamper[32];
                const DWORD full_lvl = CERT_PE_IMAGE_DIGEST_DEBUG_INFO | CERT_PE_IMAGE_DIGEST_RESOURCES |
                                       CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO | CERT_PE_IMAGE_DIGEST_NON_PE_INFO;
                CHECK(hc != INVALID_HANDLE_VALUE);
                if (hc != INVALID_HANDLE_VALUE) {
                    HANDLE ho = CreateFileA(syn_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    CHECK(ho != INVALID_HANDLE_VALUE);
                    if (ho != INVALID_HANDLE_VALUE) {
                        CHECK(ih_hash_pe(fnDigest, sha_alg, ho, full_lvl, h_orig, NULL));
                        CHECK(ih_hash_pe(fnDigest, sha_alg, hc, full_lvl, h_tamper, NULL));
                        CHECK(memcmp(h_orig, h_tamper, 32) != 0);
                        CloseHandle(ho);
                    }
                    CloseHandle(hc);
                }

                /* Non-8-byte-aligned PE (0xC05 bytes: 5 trailing overlay bytes): unsigned digest == signed digest */
                memcpy(mod_buf, syn_buf, 0xC00);
                memcpy(mod_buf + 0xC00, "OVLY5", 5);
                CHECK(ih_write_file(c1_path, mod_buf, sizeof mod_buf));
                hc = CreateFileA(c1_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hc != INVALID_HANDLE_VALUE);
                if (hc != INVALID_HANDLE_VALUE) {
                    BYTE h_unsig[32], h_sig[32];
                    CHECK(ih_hash_pe(fnDigest, sha_alg, hc, full_lvl, h_unsig, NULL));
                    BYTE cw[24];
                    memset(cw, 0, sizeof cw);
                    WIN_CERTIFICATE *wcp = (WIN_CERTIFICATE *)cw;
                    wcp->dwLength = 17;
                    wcp->wRevision = WIN_CERT_REVISION_2_0;
                    wcp->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
                    memcpy(wcp->bCertificate, "123456789", 9);
                    DWORD widx = 99;
                    CHECK(fnAdd(hc, wcp, &widx) && widx == 0);
                    CHECK(ih_hash_pe(fnDigest, sha_alg, hc, full_lvl, h_sig, NULL));
                    CHECK(!memcmp(h_unsig, h_sig, 32));
                    CloseHandle(hc);
                }
                DeleteFileA(c1_path);
            }
        }

        /* GetImageConfigInformation + H1 small-struct guard + M3 slot bound + SetImageConfigInformation */
        LOADED_IMAGE li = { 0 };
        CHECK(fnMapAndLoad(syn_path, NULL, &li, FALSE, TRUE));
        /* H1: Legacy caller with smaller Size=72 struct must NOT overwrite guard bytes past offset 72 */
        {
            struct {
                BYTE cfg_bytes[72];
                DWORD guard[16];
            } small_buf;
            memset(small_buf.cfg_bytes, 0, sizeof small_buf.cfg_bytes);
            for (int g = 0; g < 16; g++) small_buf.guard[g] = 0xDEADBEEFu;
            *(DWORD *)small_buf.cfg_bytes = 72u;
            CHECK(fnGetCfg(&li, (PIMAGE_LOAD_CONFIG_DIRECTORY)small_buf.cfg_bytes));
            CHECK(*(DWORD *)small_buf.cfg_bytes == 72u);
            CHECK(*(DWORD *)(small_buf.cfg_bytes + 4) == 0x55AA1234u);
            int guard_intact = 1;
            for (int g = 0; g < 16; g++) if (small_buf.guard[g] != 0xDEADBEEFu) guard_intact = 0;
            CHECK(guard_intact);
        }
        IMAGE_LOAD_CONFIG_DIRECTORY cfg;
        memset(&cfg, 0, sizeof cfg);
        CHECK(fnGetCfg(&li, &cfg));
        CHECK(cfg.Size == sizeof(cfg) && cfg.TimeDateStamp == 0x55AA1234u &&
              cfg.CriticalSectionDefaultTimeout == 4242u);
        /* ReadOnly mapping must reject SetImageConfigInformation */
        SetLastError(0);
        CHECK(!fnSetCfg(&li, &cfg) && GetLastError() == ERROR_ACCESS_DENIED);
        DWORD u_sz = 0;
        DWORD u_off = fnUnused(&li, &u_sz);
        CHECK(u_off == 0x80 + sizeof(IMAGE_NT_HEADERS) + 4 * sizeof(IMAGE_SECTION_HEADER));
        CHECK(u_off + u_sz == 0x400);
        CHECK(fnUnMapAndLoad(&li));

        CHECK(fnMapAndLoad(syn_path, NULL, &li, FALSE, FALSE));
        cfg.TimeDateStamp = 0xCAFEBABEu;
        cfg.CriticalSectionDefaultTimeout = 9001u;
        CHECK(fnSetCfg(&li, &cfg));
        memset(&cfg, 0, sizeof cfg);
        CHECK(fnGetCfg(&li, &cfg) && cfg.TimeDateStamp == 0xCAFEBABEu &&
              cfg.CriticalSectionDefaultTimeout == 9001u);
        CHECK(fnUnMapAndLoad(&li));
        /* Verify persisted config & recomputed checksum */
        {
            DWORD hs = 0, cs = 0;
            CHECK(fnMapSum(syn_path, &hs, &cs) == 0 && hs == cs && cs != 0);
        }
        CHECK(fnMapAndLoad(syn_path, NULL, &li, FALSE, TRUE));
        memset(&cfg, 0, sizeof cfg);
        CHECK(fnGetCfg(&li, &cfg) && cfg.TimeDateStamp == 0xCAFEBABEu &&
              cfg.CriticalSectionDefaultTimeout == 9001u);
        CHECK(fnUnMapAndLoad(&li));

        /* BindImage / BindImageEx */
        SetLastError(0);
        CHECK(!fnBindEx(BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE, "Z:\\no\\such\\missing_imagehlp.dll", NULL, NULL, ih_bind_cb) &&
              GetLastError() == ERROR_FILE_NOT_FOUND);
        memset(&g_ih_bind_ctx, 0, sizeof g_ih_bind_ctx);
        CHECK(fnBindEx(BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE, syn_path, NULL, NULL, ih_bind_cb));
        CHECK(g_ih_bind_ctx.saw_module == 1 && !strcmp(g_ih_bind_ctx.mod_name, "kernel32.dll"));
        CHECK(g_ih_bind_ctx.saw_proc == 1 && !strcmp(g_ih_bind_ctx.proc_name, "GetLastError"));
        CHECK(fnBind(syn_path, NULL, NULL));

        /* ReBaseImage / ReBaseImage64 (query + actual relocation) */
        ULONG old_sz = 0, new_sz = 0;
        ULONG64 old_b64 = 0, new_b64 = 0;
        CHECK(fnReBase64(syn_path, NULL, FALSE, FALSE, FALSE, 0, &old_sz, &old_b64, &new_sz, &new_b64, 0));
        CHECK(old_sz == 0x5000 && new_sz == 0x5000 && new_b64 == old_b64);

        ULONG_PTR old_bp = 0;
#ifdef _WIN64
        ULONG_PTR new_bp = (ULONG_PTR)0x0000000150000000ULL;
#else
        ULONG_PTR new_bp = (ULONG_PTR)0x20000000UL;
#endif
        CHECK(fnReBase(syn_path, NULL, TRUE, FALSE, FALSE, 0, &old_sz, &old_bp, &new_sz, &new_bp, 0x12345678u));
        CHECK(old_bp != new_bp);
        /* Verify relocation updated absolute pointer in .text + 0x10 and checksum stayed valid */
        {
            DWORD hs = 0, cs = 0;
            CHECK(fnMapSum(syn_path, &hs, &cs) == 0 && hs == cs);
            CHECK(fnMapAndLoad(syn_path, NULL, &li, FALSE, TRUE));
#ifdef _WIN64
            CHECK(li.FileHeader->OptionalHeader.ImageBase == 0x0000000150000000ULL);
            CHECK(*(ULONGLONG *)(li.MappedAddress + 0x410) == 0x0000000150001000ULL);
#else
            CHECK(li.FileHeader->OptionalHeader.ImageBase == 0x20000000UL);
            CHECK(*(DWORD *)(li.MappedAddress + 0x410) == 0x20001000UL);
#endif
            CHECK(li.FileHeader->FileHeader.TimeDateStamp == 0x12345678u);
            CHECK(fnUnMapAndLoad(&li));
        }

        /* M1: 64-bit alignment wraparound in ReBaseImage64 rejected */
        {
            ULONG os = 0, ns = 0;
            ULONG64 ob = 0, nb = 0xFFFFFFFFFFFFF000ULL;
            SetLastError(0);
            CHECK(!fnReBase64(syn_path, NULL, TRUE, FALSE, FALSE, 0, &os, &ob, &ns, &nb, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER);
        }

        /* M3: SetImageConfigInformation rejects write larger than existing load-config slot */
        {
            char m3_path[MAX_PATH];
            CHECK(GetTempFileNameA(tmp_dir, "m3c", 0, m3_path) != 0);
            BYTE m3_buf[0xC00];
            ih_build_synthetic_pe(m3_buf, sizeof m3_buf);
            IMAGE_NT_HEADERS *m3_nt = (IMAGE_NT_HEADERS *)(m3_buf + 0x80);
            m3_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size = 72u;
            *(DWORD *)(m3_buf + 0x600) = 72u;
            memset(m3_buf + 0x600 + 72, 0xA5, 32); /* adjacent .rdata sentinel */
            CHECK(ih_write_file(m3_path, m3_buf, sizeof m3_buf));
            CHECK(fnMapAndLoad(m3_path, NULL, &li, FALSE, FALSE));
            IMAGE_LOAD_CONFIG_DIRECTORY big_cfg;
            memset(&big_cfg, 0x33, sizeof big_cfg);
            big_cfg.Size = sizeof(big_cfg);
            SetLastError(0);
            CHECK(!fnSetCfg(&li, &big_cfg) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
            /* Adjacent .rdata bytes untouched */
            int rdata_ok = 1;
            for (int k = 0; k < 32; k++) if (li.MappedAddress[0x600 + 72 + k] != 0xA5) rdata_ok = 0;
            CHECK(rdata_ok);
            CHECK(fnUnMapAndLoad(&li));
            DeleteFileA(m3_path);
        }

        /* H2: Corrupt relocation block (SizeOfBlock < 8, and mid-table OOB) leaves PE completely untouched */
        {
            char h2_path[MAX_PATH];
            CHECK(GetTempFileNameA(tmp_dir, "h2r", 0, h2_path) != 0);
            BYTE h2_buf[0xC00];
            ih_build_synthetic_pe(h2_buf, sizeof h2_buf);
            /* Block 0 valid (relocates RVA 0x1010), Block 1 OOB RVA 0x99990000 */
            IMAGE_NT_HEADERS *h2_nt = (IMAGE_NT_HEADERS *)(h2_buf + 0x80);
            IMAGE_BASE_RELOCATION *r0 = (IMAGE_BASE_RELOCATION *)(h2_buf + 0xA00);
            r0->VirtualAddress = 0x1000; r0->SizeOfBlock = 12;
#ifdef _WIN64
            *(WORD *)(h2_buf + 0xA08) = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | 0x010);
#else
            *(WORD *)(h2_buf + 0xA08) = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | 0x010);
#endif
            *(WORD *)(h2_buf + 0xA0A) = 0;
            IMAGE_BASE_RELOCATION *r1 = (IMAGE_BASE_RELOCATION *)(h2_buf + 0xA0C);
            r1->VirtualAddress = 0x99990000u; r1->SizeOfBlock = 12;
            *(WORD *)(h2_buf + 0xA14) = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | 0x010);
            *(WORD *)(h2_buf + 0xA16) = 0;
            h2_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 24;
            CHECK(ih_write_file(h2_path, h2_buf, sizeof h2_buf));

            ULONG os = 0, ns = 0;
            ULONG64 ob = 0;
#ifdef _WIN64
            ULONG64 nb = 0x0000000160000000ULL;
            ULONGLONG orig_ptr = *(ULONGLONG *)(h2_buf + 0x410);
#else
            ULONG64 nb = 0x30000000ULL;
            DWORD orig_ptr = *(DWORD *)(h2_buf + 0x410);
#endif
            SetLastError(0);
            CHECK(!fnReBase64(h2_path, NULL, TRUE, FALSE, FALSE, 0, &os, &ob, &ns, &nb, 0x99887766u) &&
                  GetLastError() == ERROR_INVALID_DATA);
            /* File on disk must be byte-for-byte untouched (block 0 was NOT applied!) */
            CHECK(fnMapAndLoad(h2_path, NULL, &li, FALSE, TRUE));
#ifdef _WIN64
            CHECK(*(ULONGLONG *)(li.MappedAddress + 0x410) == orig_ptr);
#else
            CHECK(*(DWORD *)(li.MappedAddress + 0x410) == orig_ptr);
#endif
            CHECK(!memcmp(li.MappedAddress, h2_buf, sizeof h2_buf));
            CHECK(fnUnMapAndLoad(&li));

            /* Also SizeOfBlock = 4 (< 8) rejected cleanly without infinite loop */
            r0->SizeOfBlock = 4;
            h2_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;
            CHECK(ih_write_file(h2_path, h2_buf, sizeof h2_buf));
            SetLastError(0);
            CHECK(!fnReBase64(h2_path, NULL, TRUE, FALSE, FALSE, 0, &os, &ob, &ns, &nb, 0) &&
                  GetLastError() == ERROR_INVALID_DATA);
            DeleteFileA(h2_path);
        }
        DeleteFileA(syn_path);
    }

    /* 5. Malformed / truncated PE & OOB dwLength / bad handle rejection */
    {
        char bad_path[MAX_PATH];
        CHECK(GetTempFileNameA(tmp_dir, "bad", 0, bad_path) != 0);
        DWORD cnt = 0, req = 0;
        WIN_CERTIFICATE hdr = { 0 };

        /* NULL / INVALID_HANDLE_VALUE */
        SetLastError(0);
        CHECK(!fnEnum(NULL, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!fnEnum(INVALID_HANDLE_VALUE, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!fnDigest(NULL, 0, ih_digest_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!fnTouch(NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);

        /* Empty file */
        CHECK(ih_write_file(bad_path, "", 0));
        HANDLE hb = CreateFileA(bad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hb != INVALID_HANDLE_VALUE);
        if (hb != INVALID_HANDLE_VALUE) {
            CHECK(!fnEnum(hb, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0));
            CHECK(!fnDigest(hb, 0, ih_digest_cb, NULL));
            CloseHandle(hb);
        }

        /* Truncated garbage file */
        BYTE junk[32] = "MZ\x90\x00not a real PE file";
        CHECK(ih_write_file(bad_path, junk, sizeof junk));
        hb = CreateFileA(bad_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            CHECK(!fnEnum(hb, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0));
            CloseHandle(hb);
        }

        /* Corrupt WIN_CERTIFICATE entries: dwLength == 0, dwLength == 4 (< 8), dwLength OOB, sec_dir overlapping headers, 32-bit wrap */
        BYTE bad_pe[0xC40];
        static const struct { DWORD sec_va, sec_sz, cert_len; } cases[] = {
            { 0xC00, 0x20, 0 },          /* dwLength == 0 (infinite-loop trap) */
            { 0xC00, 0x20, 4 },          /* dwLength < 8 */
            { 0xC00, 0x20, 0x10000 },    /* dwLength OOB past security dir & EOF */
            { 0x10,  0x20, 16 },         /* security dir overlapping DOS/PE header */
            { 0xFFFFFFF0u, 0x100, 16 },  /* 32-bit offset + size wraparound */
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
            memset(bad_pe, 0, sizeof bad_pe);
            DWORD base_len = ih_build_synthetic_pe(bad_pe, 0xC00);
            CHECK(base_len == 0xC00);
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(bad_pe + 0x80);
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = cases[i].sec_va;
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = cases[i].sec_sz;
            WIN_CERTIFICATE *wc = (WIN_CERTIFICATE *)(bad_pe + 0xC00);
            wc->dwLength = cases[i].cert_len;
            wc->wRevision = WIN_CERT_REVISION_2_0;
            wc->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
            CHECK(ih_write_file(bad_path, bad_pe, sizeof bad_pe));
            hb = CreateFileA(bad_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hb != INVALID_HANDLE_VALUE);
            if (hb != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                CHECK(!fnEnum(hb, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && GetLastError() == ERROR_INVALID_DATA);
                SetLastError(0);
                CHECK(!fnGetHdr(hb, 0, &hdr) && GetLastError() == ERROR_INVALID_DATA);
                req = 0;
                SetLastError(0);
                CHECK(!fnGetData(hb, 0, NULL, &req) && GetLastError() == ERROR_INVALID_DATA);
                CloseHandle(hb);
            }
        }

        /* L5: Stripped signature (sec_dir Size == 0 with stale non-zero VirtualAddress) -> 0 certs */
        {
            memset(bad_pe, 0, sizeof bad_pe);
            ih_build_synthetic_pe(bad_pe, 0xC00);
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(bad_pe + 0x80);
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0xC00;
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;
            CHECK(ih_write_file(bad_path, bad_pe, 0xC00));
            hb = CreateFileA(bad_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hb != INVALID_HANDLE_VALUE);
            if (hb != INVALID_HANDLE_VALUE) {
                cnt = 99;
                CHECK(fnEnum(hb, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 0);
                CloseHandle(hb);
            }
        }

        /* M7: Security directory placed before a section must be rejected by ImageRemoveCertificate */
        {
            memset(bad_pe, 0, sizeof bad_pe);
            ih_build_synthetic_pe(bad_pe, 0xC00);
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(bad_pe + 0x80);
            /* Put fake cert table inside header slack at 0x380 (before .text at 0x400) */
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0x380;
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 16;
            WIN_CERTIFICATE *wc = (WIN_CERTIFICATE *)(bad_pe + 0x380);
            wc->dwLength = 16;
            wc->wRevision = WIN_CERT_REVISION_2_0;
            wc->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
            CHECK(ih_write_file(bad_path, bad_pe, 0xC00));
            hb = CreateFileA(bad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hb != INVALID_HANDLE_VALUE);
            if (hb != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                CHECK(!fnRemove(hb, 0) && GetLastError() == ERROR_INVALID_DATA);
                CloseHandle(hb);
            }
        }
        DeleteFileA(bad_path);
    }

    if (sha_alg) BCryptCloseAlgorithmProvider(sha_alg, 0);
    FreeLibrary(ih);
}

/* Topic 414: secur32 / sspicli / security / schannel LSA + SSPI + TranslateName tests */
static void test_secur32_lsa_sspi(void)
{
    HMODULE hSec = LoadLibraryA("secur32.dll");
    HMODULE hSspi = LoadLibraryA("sspicli.dll");
    HMODULE hSecur = LoadLibraryA("security.dll");
    HMODULE hSch = LoadLibraryA("schannel.dll");
    CHECK(hSec && hSspi && hSecur && hSch);
    if (!hSec || !hSspi || !hSecur || !hSch) return;

    /* 1. Export consistency across secur32, sspicli, security, schannel */
    static const char *const common_sspi[] = {
        "CompleteAuthToken", "MakeSignature", "VerifySignature", "SealMessage", "UnsealMessage",
        "ImpersonateSecurityContext", "RevertSecurityContext", "QuerySecurityContextToken",
        "ExportSecurityContext", "ImportSecurityContextA", "ImportSecurityContextW",
        "AddSecurityPackageA", "AddSecurityPackageW", "DeleteSecurityPackageA", "DeleteSecurityPackageW",
    };
    for (size_t i = 0; i < sizeof common_sspi / sizeof common_sspi[0]; i++) {
        CHECK(GetProcAddress(hSec, common_sspi[i]) != NULL);
        CHECK(GetProcAddress(hSspi, common_sspi[i]) != NULL);
        CHECK(GetProcAddress(hSecur, common_sspi[i]) != NULL);
    }
    CHECK(GetProcAddress(hSch, "MakeSignature") != NULL);
    CHECK(GetProcAddress(hSch, "VerifySignature") != NULL);
    CHECK(GetProcAddress(hSch, "SealMessage") != NULL);
    CHECK(GetProcAddress(hSch, "UnsealMessage") != NULL);
    CHECK(GetProcAddress(hSch, "SslEmptyCacheW") != NULL);
    CHECK(GetProcAddress(hSch, "SslEmptyCacheA") != NULL);
    CHECK(GetProcAddress(hSec, "AddCredentialsA") != NULL && GetProcAddress(hSspi, "AddCredentialsW") != NULL);
    CHECK(GetProcAddress(hSec, "SetContextAttributesA") != NULL && GetProcAddress(hSspi, "SetContextAttributesA") != NULL);

    /* 2. LSA Connect / Register / Deregister / LookupAuthenticationPackage / CallAuthenticationPackage */
    typedef NTSTATUS (WINAPI *lsa_conn_t)(PHANDLE);
    typedef NTSTATUS (WINAPI *lsa_reg_t)(PLSA_STRING, PHANDLE, PULONG);
    typedef NTSTATUS (WINAPI *lsa_dereg_t)(HANDLE);
    typedef NTSTATUS (WINAPI *lsa_lookup_t)(HANDLE, PLSA_STRING, PULONG);
    typedef NTSTATUS (WINAPI *lsa_call_t)(HANDLE, ULONG, PVOID, ULONG, PVOID *, PULONG, PNTSTATUS);
    typedef NTSTATUS (WINAPI *lsa_free_t)(PVOID);
    typedef NTSTATUS (WINAPI *lsa_enum_t)(PULONG, PLUID *);
    typedef NTSTATUS (WINAPI *lsa_data_t)(PLUID, PSECURITY_LOGON_SESSION_DATA *);
    typedef NTSTATUS (WINAPI *lsa_pnotif_t)(POLICY_NOTIFICATION_INFORMATION_CLASS, HANDLE);

    lsa_conn_t   pLsaConn   = (lsa_conn_t)(void *)GetProcAddress(hSec, "LsaConnectUntrusted");
    lsa_reg_t    pLsaReg    = (lsa_reg_t)(void *)GetProcAddress(hSec, "LsaRegisterLogonProcess");
    lsa_dereg_t  pLsaDereg  = (lsa_dereg_t)(void *)GetProcAddress(hSec, "LsaDeregisterLogonProcess");
    lsa_lookup_t pLsaLookup = (lsa_lookup_t)(void *)GetProcAddress(hSec, "LsaLookupAuthenticationPackage");
    lsa_call_t   pLsaCall   = (lsa_call_t)(void *)GetProcAddress(hSec, "LsaCallAuthenticationPackage");
    lsa_free_t   pLsaFree   = (lsa_free_t)(void *)GetProcAddress(hSec, "LsaFreeReturnBuffer");
    lsa_enum_t   pLsaEnum   = (lsa_enum_t)(void *)GetProcAddress(hSec, "LsaEnumerateLogonSessions");
    lsa_data_t   pLsaData   = (lsa_data_t)(void *)GetProcAddress(hSec, "LsaGetLogonSessionData");
    lsa_pnotif_t pLsaRegN   = (lsa_pnotif_t)(void *)GetProcAddress(hSec, "LsaRegisterPolicyChangeNotification");
    lsa_pnotif_t pLsaUnregN = (lsa_pnotif_t)(void *)GetProcAddress(hSec, "LsaUnregisterPolicyChangeNotification");
    CHECK(pLsaConn && pLsaReg && pLsaDereg && pLsaLookup && pLsaCall && pLsaFree && pLsaEnum && pLsaData && pLsaRegN && pLsaUnregN);

    HANDLE hLsa = NULL, hLsa2 = NULL;
    ULONG secMode = 0xdeadbeef;
    CHECK(pLsaConn(NULL) == (NTSTATUS)0xC000000D);
    CHECK(pLsaConn(&hLsa) == 0 && hLsa != NULL);
    static char procNameBuf[] = "TitaniaTestLogon";
    LSA_STRING procName = { (USHORT)strlen(procNameBuf), (USHORT)(strlen(procNameBuf) + 1), procNameBuf };
    CHECK(pLsaReg(&procName, &hLsa2, &secMode) == 0 && hLsa2 != NULL && secMode == 0 && hLsa2 != hLsa);

    static const char *const pkgs[] = {
        "Negotiate", "NTLM", "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", "Kerberos", "Schannel", "WDigest", "CloudAP"
    };
    ULONG pkgIds[7] = { 0 };
    for (int i = 0; i < 7; i++) {
        LSA_STRING ps = { (USHORT)strlen(pkgs[i]), (USHORT)(strlen(pkgs[i]) + 1), (PCHAR)pkgs[i] };
        CHECK(pLsaLookup(hLsa, &ps, &pkgIds[i]) == 0 && (i == 0 ? pkgIds[i] == 0 : pkgIds[i] != 0));
    }
    CHECK(pkgIds[1] == pkgIds[2]);   /* NTLM == MICROSOFT_AUTHENTICATION_PACKAGE_V1_0 */
    {
        static char badPkg[] = "NoSuchPackage414";
        LSA_STRING ps = { (USHORT)strlen(badPkg), (USHORT)(strlen(badPkg) + 1), badPkg };
        ULONG badId = 0;
        CHECK(pLsaLookup(hLsa, &ps, &badId) == (NTSTATUS)0xC00000FE /* STATUS_NO_SUCH_PACKAGE */);

        /* L2: embedded NUL must NOT match prefix; >127 bytes -> STATUS_NAME_TOO_LONG */
        static char nulPkg[15] = "Negotiate\0junk";
        LSA_STRING nulPs = { 14, 15, nulPkg };
        CHECK(pLsaLookup(hLsa, &nulPs, &badId) == (NTSTATUS)0xC00000FE);
        char longPkg[129];
        memset(longPkg, 'A', 128);
        longPkg[128] = 0;
        LSA_STRING longPs = { 128, 129, longPkg };
        CHECK(pLsaLookup(hLsa, &longPs, &badId) == (NTSTATUS)0xC0000106 /* STATUS_NAME_TOO_LONG */);
    }

    /* LsaCallAuthenticationPackage: Negotiate prefixes & caller name, MSV1_0 challenge, Kerberos empty cache + KDC unsupported */
    {
        /* M2: NegEnumPackagePrefixes returns exact 16-byte NEGOTIATE_PACKAGE_PREFIXES */
        ULONG msg = 0; /* NegEnumPackagePrefixes */
        void *rb = NULL; ULONG rl = 0; NTSTATUS pst = -1;
        CHECK(pLsaCall(hLsa, pkgIds[0], &msg, sizeof msg, &rb, &rl, &pst) == 0 && pst == 0 && rb != NULL && rl == 16);
        if (rb) {
            ULONG *u = (ULONG *)rb;
            CHECK(u[0] == 0 && u[1] == 0 && u[2] == 0 && u[3] == 0);
            CHECK(pLsaFree(rb) == 0);
            /* H2: double-free and foreign pointer safety in LsaFreeReturnBuffer */
            CHECK(pLsaFree(rb) == (NTSTATUS)0xC000000D);
        }
        int foreignStack = 42;
        CHECK(pLsaFree(NULL) == 0);
        CHECK(pLsaFree(&foreignStack) == (NTSTATUS)0xC000000D);

        msg = 1; /* NegGetCallerName */
        rb = NULL; rl = 0; pst = -1;
        CHECK(pLsaCall(hLsa, pkgIds[0], &msg, sizeof msg, &rb, &rl, &pst) == 0 && pst == 0 && rb != NULL && rl >= sizeof(ULONG) + sizeof(void *));
        if (rb) {
            struct { ULONG MessageType; WCHAR *CallerName; } *r = rb;
            CHECK(r->MessageType == 1 && r->CallerName && wcschr(r->CallerName, L'\\') != NULL);
            CHECK(pLsaFree(rb) == 0);
        }
        msg = 0; /* MsV1_0Lm20ChallengeRequest */
        rb = NULL; rl = 0; pst = -1;
        CHECK(pLsaCall(hLsa, pkgIds[1], &msg, sizeof msg, &rb, &rl, &pst) == 0 && pst == 0 && rb != NULL && rl == 12);
        if (rb) CHECK(pLsaFree(rb) == 0);

        msg = 1; /* KerbQueryTicketCacheMessage */
        rb = NULL; rl = 0; pst = -1;
        CHECK(pLsaCall(hLsa, pkgIds[3], &msg, sizeof msg, &rb, &rl, &pst) == 0 && pst == 0 && rb != NULL && rl >= 8);
        if (rb) {
            ULONG *u = (ULONG *)rb;
            CHECK(u[0] == 1 && u[1] == 0);
            CHECK(pLsaFree(rb) == 0);
        }
        msg = 4; /* KerbRetrieveTicketMessage -> STATUS_NOT_SUPPORTED */
        rb = NULL; rl = 0; pst = 0;
        CHECK(pLsaCall(hLsa, pkgIds[3], &msg, sizeof msg, &rb, &rl, &pst) == (NTSTATUS)0xC00000BB && pst == (NTSTATUS)0xC00000BB && rb == NULL);
    }

    /* LsaEnumerateLogonSessions + LsaGetLogonSessionData */
    {
        ULONG nSess = 0; PLUID luids = NULL;
        CHECK(pLsaEnum(&nSess, &luids) == 0 && nSess >= 1 && luids != NULL);
        if (luids && nSess >= 1) {
            /* Cross-check LUID with current process TokenStatistics.AuthenticationId */
            HANDLE hTok = NULL;
            TOKEN_STATISTICS stats = { 0 }; DWORD stLen = 0;
            BYTE tokUserBuf[256] = { 0 }; DWORD tuLen = 0;
            PSID mySid = NULL;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
                CHECK(GetTokenInformation(hTok, TokenStatistics, &stats, sizeof stats, &stLen));
                if (GetTokenInformation(hTok, TokenUser, tokUserBuf, sizeof tokUserBuf, &tuLen))
                    mySid = ((TOKEN_USER *)tokUserBuf)->User.Sid;
                CloseHandle(hTok);
            }
            CHECK(luids[0].LowPart == stats.AuthenticationId.LowPart && luids[0].HighPart == stats.AuthenticationId.HighPart);

            PSECURITY_LOGON_SESSION_DATA sdata = NULL;
            CHECK(pLsaData(&luids[0], &sdata) == 0 && sdata != NULL);
            if (sdata) {
                CHECK(sdata->Size == sizeof(SECURITY_LOGON_SESSION_DATA));
                CHECK(sdata->LogonId.LowPart == luids[0].LowPart && sdata->LogonId.HighPart == luids[0].HighPart);
                CHECK(sdata->UserName.Length > 0 && sdata->UserName.Buffer != NULL);
                CHECK(sdata->LogonDomain.Length > 0 && sdata->LogonDomain.Buffer != NULL);
                CHECK(sdata->AuthenticationPackage.Length > 0 && !wcscmp(sdata->AuthenticationPackage.Buffer, L"NTLM"));
                CHECK(sdata->LogonType == Interactive);
                CHECK(sdata->Session == 1);
                CHECK(sdata->Sid != NULL && IsValidSid(sdata->Sid));
                if (mySid) CHECK(EqualSid(sdata->Sid, mySid));
                CHECK(sdata->LogonTime.QuadPart > 116444736000000000LL);
                CHECK(pLsaFree(sdata) == 0);
            }
            LUID badLuid = { 0xdeadbeef, 0x1234 };
            sdata = (PSECURITY_LOGON_SESSION_DATA)(ULONG_PTR)1;
            CHECK(pLsaData(&badLuid, &sdata) == (NTSTATUS)0xC000005F && sdata == NULL);
            CHECK(pLsaFree(luids) == 0);
        }
    }

    /* LsaRegisterPolicyChangeNotification / LsaUnregisterPolicyChangeNotification */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE mx = CreateMutexW(NULL, FALSE, NULL);
        CHECK(ev && mx);
        CHECK(pLsaRegN(PolicyNotifyAuditEventsInformation, ev) == 0);
        CHECK(pLsaUnregN(PolicyNotifyAuditEventsInformation, ev) == 0);
        CHECK(pLsaUnregN(PolicyNotifyAuditEventsInformation, ev) == (NTSTATUS)0xC000000D);
        CHECK(pLsaRegN((POLICY_NOTIFICATION_INFORMATION_CLASS)0, ev) == (NTSTATUS)0xC000000D);
        CHECK(pLsaRegN(PolicyNotifyAuditEventsInformation, NULL) == (NTSTATUS)0xC0000008);
        CHECK(pLsaRegN(PolicyNotifyAuditEventsInformation, mx) == (NTSTATUS)0xC0000024);
        CloseHandle(ev);
        CloseHandle(mx);
    }

    CHECK(pLsaDereg(hLsa) == 0);
    CHECK(pLsaDereg(hLsa) == (NTSTATUS)0xC0000008);   /* double close rejected */
    CHECK(pLsaDereg(hLsa2) == 0);

    /* 3. SSPI Auth Identity encode / decode / marshal / unmarshal / CredWrite / zero / free */
    {
        typedef LONG (WINAPI *enc_str_t)(LPCWSTR, LPCWSTR, LPCWSTR, void **);
        typedef LONG (WINAPI *enc_id_t)(void *, LPCWSTR *, LPCWSTR *, LPCWSTR *);
        typedef void (WINAPI *void_p_t)(void *);
        typedef LONG (WINAPI *marshal_t)(void *, ULONG *, char **);
        typedef LONG (WINAPI *unmarshal_t)(ULONG, char *, void **);
        typedef LONG (WINAPI *prep_cw_t)(void *, LPCWSTR, ULONG *, LPCWSTR *, LPCWSTR *, BYTE **, ULONG *);

        enc_str_t   pEncStr   = (enc_str_t)(void *)GetProcAddress(hSspi, "SspiEncodeStringsAsAuthIdentity");
        enc_id_t    pEncId    = (enc_id_t)(void *)GetProcAddress(hSspi, "SspiEncodeAuthIdentityAsStrings");
        void_p_t    pZeroId   = (void_p_t)(void *)GetProcAddress(hSspi, "SspiZeroAuthIdentity");
        void_p_t    pFreeId   = (void_p_t)(void *)GetProcAddress(hSspi, "SspiFreeAuthIdentity");
        void_p_t    pLocalFr  = (void_p_t)(void *)GetProcAddress(hSspi, "SspiLocalFree");
        marshal_t   pMarshal  = (marshal_t)(void *)GetProcAddress(hSspi, "SspiMarshalAuthIdentity");
        unmarshal_t pUnmarshal = (unmarshal_t)(void *)GetProcAddress(hSspi, "SspiUnmarshalAuthIdentity");
        prep_cw_t   pPrepCW   = (prep_cw_t)(void *)GetProcAddress(hSspi, "SspiPrepareForCredWrite");
        CHECK(pEncStr && pEncId && pZeroId && pFreeId && pLocalFr && pMarshal && pUnmarshal && pPrepCW);
        if (pEncStr && pEncId && pZeroId && pFreeId && pLocalFr && pMarshal && pUnmarshal && pPrepCW) {
            void *id = NULL;
            CHECK(pEncStr(NULL, NULL, NULL, &id) != 0 && id == NULL);
            CHECK(pEncStr(L"alice", L"CORP", L"S3cr3t!", &id) == 0 && id != NULL);

            LPCWSTR u = NULL, d = NULL, p = NULL;
            CHECK(pEncId(id, &u, &d, &p) == 0 && u && d && p);
            CHECK(!wcscmp(u, L"alice") && !wcscmp(d, L"CORP") && !wcscmp(p, L"S3cr3t!"));
            pLocalFr((void *)u); pLocalFr((void *)d); pLocalFr((void *)p);

            /* Marshal -> Unmarshal round-trip */
            ULONG mlen = 0; char *mbytes = NULL;
            CHECK(pMarshal(id, &mlen, &mbytes) == 0 && mlen >= 44 && mbytes != NULL);
            void *id2 = NULL;
            CHECK(pUnmarshal(mlen, mbytes, &id2) == 0 && id2 != NULL);
            u = d = p = NULL;
            CHECK(pEncId(id2, &u, &d, &p) == 0 && !wcscmp(u, L"alice") && !wcscmp(d, L"CORP") && !wcscmp(p, L"S3cr3t!"));
            pLocalFr((void *)u); pLocalFr((void *)d); pLocalFr((void *)p);

            /* Unmarshal rejects truncated / corrupted EX1 & odd-Unicode-length EX2 buffers (M3 / rev-605 H3) */
            void *badId = (void *)(ULONG_PTR)1;
            CHECK(pUnmarshal(16, mbytes, &badId) != 0 && badId == NULL);
            {
                struct {
                    ULONG Version; ULONG Length;
                    ULONG UserOffset; ULONG UserLength;
                    ULONG DomainOffset; ULONG DomainLength;
                    ULONG PasswordOffset; ULONG PasswordLength;
                    ULONG Flags;
                    ULONG PackageListOffset; ULONG PackageListLength;
                } ex1hdr;
                memcpy(&ex1hdr, mbytes, sizeof ex1hdr);
                ULONG origUOff = ex1hdr.UserOffset;
                ex1hdr.UserOffset = mlen + 16; /* out-of-bounds offset in marshaled EX1 */
                memcpy(mbytes, &ex1hdr, sizeof ex1hdr);
                badId = (void *)(ULONG_PTR)1;
                CHECK(pUnmarshal(mlen, mbytes, &badId) == (LONG)0x80090301 || pUnmarshal(mlen, mbytes, &badId) == (LONG)0x8009035D);
                CHECK(badId == NULL);
                ex1hdr.UserOffset = origUOff;
                memcpy(mbytes, &ex1hdr, sizeof ex1hdr);
            }
            {
                struct {
                    ULONG Version; USHORT cbHeaderLength; ULONG cbStructureLength;
                    ULONG UserOffset; USHORT UserLength; ULONG DomainOffset; USHORT DomainLength;
                    ULONG PackedOffset; USHORT PackedLength; ULONG Flags; ULONG PkgOffset; USHORT PkgLength;
                } ex2hdr;
                BYTE ex2buf[80];
                memset(ex2buf, 0, sizeof ex2buf);
                memset(&ex2hdr, 0, sizeof ex2hdr);
                ex2hdr.Version = 0x201;
                ex2hdr.cbHeaderLength = sizeof ex2hdr;
                ex2hdr.cbStructureLength = sizeof ex2hdr + 10;
                ex2hdr.UserOffset = sizeof ex2hdr;
                ex2hdr.UserLength = 9; /* odd byte length in Unicode EX2 */
                ex2hdr.Flags = 2; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
                memcpy(ex2buf, &ex2hdr, sizeof ex2hdr);
                badId = (void *)(ULONG_PTR)1;
                CHECK(pUnmarshal(sizeof ex2buf, (char *)ex2buf, &badId) == (LONG)0x80090301 ||
                      pUnmarshal(sizeof ex2buf, (char *)ex2buf, &badId) == (LONG)0x8009035D);
                CHECK(badId == NULL);
            }
            mbytes[0] ^= 0xFF; /* corrupt Version */
            CHECK(pUnmarshal(mlen, mbytes, &badId) != 0 && badId == NULL);
            pLocalFr(mbytes);

            /* SspiPrepareForCredWrite (explicit target & NULL target -> defaults to full_user) */
            ULONG ctype = 0, bsz = 0;
            LPCWSTR ctgt = NULL, cusr = NULL; BYTE *cblob = NULL;
            CHECK(pPrepCW(id2, L"server.corp", &ctype, &ctgt, &cusr, &cblob, &bsz) == 0);
            CHECK(ctype == 2 && ctgt && !wcscmp(ctgt, L"server.corp") && cusr && !wcscmp(cusr, L"CORP\\alice"));
            CHECK(cblob && bsz == 7 * sizeof(WCHAR) && !memcmp(cblob, L"S3cr3t!", bsz));
            pLocalFr((void *)ctgt); pLocalFr((void *)cusr); pLocalFr(cblob);

            ctgt = NULL; cusr = NULL; cblob = NULL; bsz = 0; ctype = 0;
            CHECK(pPrepCW(id2, NULL, &ctype, &ctgt, &cusr, &cblob, &bsz) == 0);
            CHECK(ctype == 2 && ctgt && !wcscmp(ctgt, L"CORP\\alice") && cusr && !wcscmp(cusr, L"CORP\\alice"));
            pLocalFr((void *)ctgt); pLocalFr((void *)cusr); pLocalFr(cblob);

            /* SspiZeroAuthIdentity wipes credentials/password length while leaving User/Domain intact (Windows) */
            pZeroId(id);
            u = d = p = (LPCWSTR)(ULONG_PTR)1;
            CHECK(pEncId(id, &u, &d, &p) == 0 && u != NULL && d != NULL && (!p || p[0] == 0));
            if (u) pLocalFr((void *)u);
            if (d) pLocalFr((void *)d);
            if (p) pLocalFr((void *)p);
            pFreeId(id);
            pFreeId(id2);
        }
    }

    /* 4. CompleteAuthToken, MakeSignature/VerifySignature, Export/ImportSecurityContext, Token/Impersonate, Seal/Unseal */
    {
        typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } SB;
        typedef struct { ULONG ulVersion, cBuffers; SB *pBuffers; } SBD;
        typedef struct { ULONG_PTR dwLower, dwUpper; } SH;
        typedef LONG (WINAPI *acq_a_t)(const char *, const char *, ULONG, void *, void *, void *, void *, SH *, LARGE_INTEGER *);
        typedef LONG (WINAPI *isc_a_t)(SH *, SH *, const char *, ULONG, ULONG, ULONG, SBD *, ULONG, SH *, SBD *, ULONG *, LARGE_INTEGER *);
        typedef LONG (WINAPI *del_t)(SH *);
        typedef LONG (WINAPI *free_buf_t)(void *);
        typedef LONG (WINAPI *cat_t)(SH *, SBD *);
        typedef LONG (WINAPI *msig_t)(SH *, ULONG, SBD *, ULONG);
        typedef LONG (WINAPI *vsig_t)(SH *, SBD *, ULONG, ULONG *);
        typedef LONG (WINAPI *exp_t)(SH *, ULONG, SB *, void **);
        typedef LONG (WINAPI *imp_a_t)(const char *, SB *, void *, SH *);
        typedef LONG (WINAPI *imp_w_t)(const WCHAR *, SB *, void *, SH *);
        typedef LONG (WINAPI *qtok_t)(SH *, HANDLE *);
        typedef LONG (WINAPI *ctx1_t)(SH *);
        typedef LONG (WINAPI *addc_a_t)(SH *, const char *, const char *, ULONG, void *, void *, void *, LARGE_INTEGER *);
        typedef LONG (WINAPI *sca_a_t)(SH *, ULONG, void *, ULONG);
        typedef BOOL (WINAPI *empty_w_t)(const WCHAR *, DWORD);

        acq_a_t   pAcq   = (acq_a_t)(void *)GetProcAddress(hSec, "AcquireCredentialsHandleA");
        isc_a_t   pIsc   = (isc_a_t)(void *)GetProcAddress(hSec, "InitializeSecurityContextA");
        del_t     pDelC  = (del_t)(void *)GetProcAddress(hSec, "DeleteSecurityContext");
        del_t     pFreeC = (del_t)(void *)GetProcAddress(hSec, "FreeCredentialsHandle");
        free_buf_t pFreeB = (free_buf_t)(void *)GetProcAddress(hSec, "FreeContextBuffer");
        cat_t     pCat   = (cat_t)(void *)GetProcAddress(hSec, "CompleteAuthToken");
        msig_t    pMSig  = (msig_t)(void *)GetProcAddress(hSec, "MakeSignature");
        vsig_t    pVSig  = (vsig_t)(void *)GetProcAddress(hSec, "VerifySignature");
        msig_t    pSeal  = (msig_t)(void *)GetProcAddress(hSec, "SealMessage");
        vsig_t    pUnseal = (vsig_t)(void *)GetProcAddress(hSec, "UnsealMessage");
        exp_t     pExp   = (exp_t)(void *)GetProcAddress(hSec, "ExportSecurityContext");
        imp_a_t   pImpA  = (imp_a_t)(void *)GetProcAddress(hSec, "ImportSecurityContextA");
        imp_w_t   pImpW  = (imp_w_t)(void *)GetProcAddress(hSec, "ImportSecurityContextW");
        qtok_t    pQTok  = (qtok_t)(void *)GetProcAddress(hSec, "QuerySecurityContextToken");
        ctx1_t    pImpCtx = (ctx1_t)(void *)GetProcAddress(hSec, "ImpersonateSecurityContext");
        ctx1_t    pRevCtx = (ctx1_t)(void *)GetProcAddress(hSec, "RevertSecurityContext");
        addc_a_t  pAddCA = (addc_a_t)(void *)GetProcAddress(hSec, "AddCredentialsA");
        sca_a_t   pSetA  = (sca_a_t)(void *)GetProcAddress(hSec, "SetContextAttributesA");
        empty_w_t pEmptyW = (empty_w_t)(void *)GetProcAddress(hSch, "SslEmptyCacheW");

        SH cred = { 0, 0 }, ctx = { 0, 0 }, bad = { 0, 0 };
        CHECK(pAcq(NULL, "Schannel", 2 /* OUTBOUND */, NULL, NULL, NULL, NULL, &cred, NULL) == 0);
        CHECK(pAddCA(&cred, NULL, "Schannel", 2, NULL, NULL, NULL, NULL) == 0);
        CHECK(pAddCA(&cred, NULL, "NoSuchPkg", 2, NULL, NULL, NULL, NULL) == (LONG)0x80090305);

        SB ob = { 0, 2 /* TOKEN */, NULL };
        SBD od = { 0, 1, &ob };
        ULONG attr = 0;
        CHECK(pIsc(&cred, NULL, "example.com", 0x100 /* ALLOCATE_MEMORY */, 0, 0, NULL, 0, &ctx, &od, &attr, NULL) == 0x00090312);
        if (ob.pvBuffer) {
            CHECK(pFreeB(ob.pvBuffer) == 0);
            /* H2: FreeContextBuffer rejects double-free and foreign pointers */
            CHECK(pFreeB(ob.pvBuffer) == (LONG)0x80090301);
        }
        {
            int foreignCtxBuf = 99;
            CHECK(pFreeB(&foreignCtxBuf) == (LONG)0x80090301);
        }

        /* C1: InitSecurityInterfaceW/A arity-matched SetCredentialsAttributes (4) & ChangeAccountPassword (8) */
        {
            typedef struct {
                ULONG dwVersion;
                void *fn[29];
            } SftLayout;
            typedef SftLayout *(WINAPI *isi_t)(void);
            typedef LONG (WINAPI *sca4_t)(SH *, ULONG, void *, ULONG);
            typedef LONG (WINAPI *cap8_t)(const void *, const void *, const void *, const void *, const void *, BOOLEAN, ULONG, SBD *);
            isi_t pIsiW = (isi_t)(void *)GetProcAddress(hSec, "InitSecurityInterfaceW");
            isi_t pIsiA = (isi_t)(void *)GetProcAddress(hSec, "InitSecurityInterfaceA");
            CHECK(pIsiW && pIsiA);
            if (pIsiW && pIsiA) {
                SftLayout *tw = pIsiW();
                SftLayout *ta = pIsiA();
                CHECK(tw && ta && tw->dwVersion == 1 && ta->dwVersion == 1);
                /* slot 27 = SetCredentialsAttributes, slot 28 = ChangeAccountPassword */
                sca4_t pScaW = (sca4_t)tw->fn[27], pScaA = (sca4_t)ta->fn[27];
                cap8_t pCapW = (cap8_t)tw->fn[28], pCapA = (cap8_t)ta->fn[28];
                CHECK(pScaW && pScaA && pCapW && pCapA);
                CHECK(pScaW(&cred, 0, NULL, 0) == (LONG)0x80090302);
                CHECK(pScaA(&cred, 0, NULL, 0) == (LONG)0x80090302);
                CHECK(pCapW(NULL, NULL, NULL, NULL, NULL, FALSE, 0, NULL) == (LONG)0x80090302);
                CHECK(pCapA(NULL, NULL, NULL, NULL, NULL, FALSE, 0, NULL) == (LONG)0x80090302);
            }
        }

        /* CompleteAuthToken validates handle and descriptor */
        CHECK(pCat(&bad, &od) == (LONG)0x80090301);
        CHECK(pCat(&ctx, NULL) == (LONG)0x80090308);
        SB cb = { 0, 2, NULL }; SBD cd = { 0, 1, &cb };
        CHECK(pCat(&ctx, &cd) == 0);
        CHECK(pSetA(&ctx, 0, NULL, 0) == 0);
        CHECK(pSetA(&bad, 0, NULL, 0) == (LONG)0x80090301);
        /* CLR-21: "done" only for hints (USE_NCRYPT, UI_INFO, EARLY_START), not for what is not done, such as CLIENT_CERT_POLICY,
         * KEYING_MATERIAL_INFO or a number nobody knows; the error is INFERRED */
        sca_a_t   pSetW  = (sca_a_t)(void *)GetProcAddress(hSec, "SetContextAttributesW");
        ULONG setting[8] = { sizeof setting };
        static const struct { ULONG attr; LONG st; } sets[] = { { 0x62, 0 }, { 0x68, 0 }, { 0x69, 0 }, { 0x22, (LONG)0x80090302 },
            { 0x5e, (LONG)0x80090302 }, { 0x60, (LONG)0x80090302 }, { 0x65, (LONG)0x80090302 }, { 0x6a, (LONG)0x80090302 }, { 0x1234, (LONG)0x80090302 } };
        for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
            CHECK(pSetA(&ctx, sets[i].attr, setting, sizeof setting) == sets[i].st);
            CHECK(pSetW && pSetW(&ctx, sets[i].attr, setting, sizeof setting) == sets[i].st);
            CHECK(pSetA(&ctx, sets[i].attr, NULL, 4) != 0);
            CHECK(pSetA(&bad, sets[i].attr, setting, sizeof setting) == (LONG)0x80090301);
        }

        /* MakeSignature / VerifySignature */
        char msg[] = "Hello signed SSPI payload";
        BYTE sig[64] = { 0 };
        SB sb[2] = { { (ULONG)strlen(msg), 1 /* DATA */, msg }, { sizeof sig, 2 /* TOKEN */, sig } };
        SBD sd = { 0, 2, sb };
        CHECK(pMSig(&ctx, 7, &sd, 42) == 0 && sb[1].cbBuffer == 36);
        ULONG gotQop = 0;
        CHECK(pVSig(&ctx, &sd, 42, &gotQop) == 0 && gotQop == 7);
        /* Wrong seq -> SEC_E_MESSAGE_ALTERED */
        CHECK(pVSig(&ctx, &sd, 43, &gotQop) == (LONG)0x8009030F);
        /* Tampered data -> SEC_E_MESSAGE_ALTERED */
        msg[0] ^= 1;
        CHECK(pVSig(&ctx, &sd, 42, &gotQop) == (LONG)0x8009030F);
        msg[0] ^= 1;
        CHECK(pVSig(&ctx, &sd, 42, &gotQop) == 0);
        /* Buffer too small */
        sb[1].cbBuffer = 16;
        CHECK(pMSig(&ctx, 0, &sd, 1) == (LONG)0x80090321);

        /* M1: multi-buffer streaming + READONLY token/data & PAGE_READONLY SecBuffer array */
        {
            char p1[] = "Hello ", p2[] = "signed SSPI payload", skipped[] = "NOT_SIGNED";
            BYTE sig2[64];
            memset(sig2, 0xCC, sizeof sig2);
            SB mb[4] = {
                { (ULONG)strlen(p1), 1 /* DATA */, p1 },
                { (ULONG)strlen(skipped), 1u | 0x80000000u /* DATA | READONLY */, skipped },
                { (ULONG)strlen(p2), 1 /* DATA */, p2 },
                { sizeof sig2, 2 /* TOKEN */, sig2 },
            };
            SBD md = { 0, 4, mb };
            CHECK(pMSig(&ctx, 7, &md, 42) == 0 && mb[3].cbBuffer == 36);
            /* Buffer boundaries are length-prefixed so split buffers have a distinct MAC */
            CHECK(memcmp(sig, sig2, 36) != 0);
            skipped[0] ^= 0xFF; /* READONLY data buffer is excluded from MAC */
            gotQop = 0;
            CHECK(pVSig(&ctx, &md, 42, &gotQop) == 0 && gotQop == 7);
            p2[0] ^= 1; /* second DATA buffer is authenticated */
            CHECK(pVSig(&ctx, &md, 42, &gotQop) == (LONG)0x8009030F);
            p2[0] ^= 1;
            CHECK(pVSig(&ctx, &md, 42, &gotQop) == 0);

            /* SECBUFFER_TOKEN | SECBUFFER_READONLY must be rejected without modifying sig2 */
            BYTE roTok[64];
            memset(roTok, 0x5A, sizeof roTok);
            SB rob[2] = { { (ULONG)strlen(msg), 1, msg }, { sizeof roTok, 2u | 0x80000000u, roTok } };
            SBD rod = { 0, 2, rob };
            CHECK(pMSig(&ctx, 0, &rod, 1) == (LONG)0x80090308);
            CHECK(roTok[0] == 0x5A && rob[1].cbBuffer == sizeof roTok);

            /* Read-only SecBuffer descriptor array (PAGE_READONLY) must fail cleanly without fault */
            SB *roPage = (SB *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(roPage != NULL);
            if (roPage) {
                roPage[0].cbBuffer = (ULONG)strlen(msg); roPage[0].BufferType = 1; roPage[0].pvBuffer = msg;
                roPage[1].cbBuffer = sizeof sig2;        roPage[1].BufferType = 2; roPage[1].pvBuffer = sig2;
                DWORD oldProt = 0;
                CHECK(VirtualProtect(roPage, 4096, PAGE_READONLY, &oldProt));
                SBD roDesc = { 0, 2, roPage };
                CHECK(pMSig(&ctx, 0, &roDesc, 9) == (LONG)0x80090308);
                VirtualFree(roPage, 0, MEM_RELEASE);
            }
        }
        /* SealMessage / UnsealMessage reject invalid handles */
        CHECK(pSeal(&bad, 0, &sd, 0) == (LONG)0x80090301);
        CHECK(pUnseal(&bad, &sd, 0, NULL) == (LONG)0x80090301);

        /* ExportSecurityContext -> ImportSecurityContext preserves signing key */
        SB packed = { 0, 0, NULL };
        CHECK(pExp(&ctx, 0, &packed, NULL) == 0 && packed.pvBuffer != NULL && packed.cbBuffer > 32);
        SH ctx2 = { 0, 0 };
        CHECK(pImpA("Schannel", &packed, NULL, &ctx2) == 0);
        sb[1].cbBuffer = 36;
        gotQop = 0;
        CHECK(pVSig(&ctx2, &sd, 42, &gotQop) == 0 && gotQop == 7);
        SH ctx3 = { 0, 0 };
        CHECK(pImpW(L"Schannel", &packed, NULL, &ctx3) == 0);
        CHECK(pDelC(&ctx3) == 0);
        CHECK(pDelC(&ctx2) == 0);

        /* H3: ImportSecurityContext rejects invalid TLS versions, inverted range, and corrupt session DER */
        {
            struct {
                BYTE magic[4]; ULONG version; int min_ver, max_ver;
                ULONG flags, target_len, sess_len; BYTE sign_key[32];
            } ehdr;
            BYTE badBlob[256];
            CHECK(packed.cbBuffer + 8 <= sizeof badBlob);
            memcpy(badBlob, packed.pvBuffer, packed.cbBuffer);
            memcpy(&ehdr, badBlob, sizeof ehdr);

            /* 1) Invalid min_ver */
            ehdr.min_ver = 0x1234;
            memcpy(badBlob, &ehdr, sizeof ehdr);
            SB tb = { packed.cbBuffer, 0, badBlob };
            SH badCtx = { 0, 0 };
            CHECK(pImpA("Schannel", &tb, NULL, &badCtx) == (LONG)0x80090308);

            /* 2) min_ver > max_ver */
            ehdr.min_ver = 0x0304; /* TLS 1.3 */
            ehdr.max_ver = 0x0301; /* TLS 1.0 */
            memcpy(badBlob, &ehdr, sizeof ehdr);
            CHECK(pImpA("Schannel", &tb, NULL, &badCtx) == (LONG)0x80090308);

            /* 3) Corrupt DER session payload */
            memcpy(&ehdr, packed.pvBuffer, sizeof ehdr);
            ehdr.sess_len = 8;
            memcpy(badBlob, &ehdr, sizeof ehdr);
            memset(badBlob + sizeof ehdr + ehdr.target_len, 0xFE, 8);
            tb.cbBuffer = (ULONG)(sizeof ehdr + ehdr.target_len + 8);
            CHECK(pImpA("Schannel", &tb, NULL, &badCtx) == (LONG)0x80090308);
        }
        CHECK(pFreeB(packed.pvBuffer) == 0);

        /* QuerySecurityContextToken, ImpersonateSecurityContext, RevertSecurityContext */
        HANDLE ctok = NULL;
        CHECK(pQTok(&ctx, &ctok) == 0 && ctok != NULL);
        if (ctok) CloseHandle(ctok);
        CHECK(pImpCtx(&ctx) == 0);
        CHECK(pRevCtx(&ctx) == 0);
        CHECK(pEmptyW(L"example.com", 0) && pEmptyW(NULL, 0));

        CHECK(pDelC(&ctx) == 0);
        CHECK(pFreeC(&cred) == 0);
    }

    /* 5. GetComputerObjectNameA/W & TranslateNameA/W */
    {
        typedef BOOLEAN (WINAPI *gcon_w_t)(int, LPWSTR, PULONG);
        typedef BOOLEAN (WINAPI *gcon_a_t)(int, LPSTR, PULONG);
        typedef BOOLEAN (WINAPI *tn_w_t)(LPCWSTR, int, int, LPWSTR, PULONG);
        typedef BOOLEAN (WINAPI *tn_a_t)(LPCSTR, int, int, LPSTR, PULONG);
        gcon_w_t pGconW = (gcon_w_t)(void *)GetProcAddress(hSec, "GetComputerObjectNameW");
        gcon_a_t pGconA = (gcon_a_t)(void *)GetProcAddress(hSec, "GetComputerObjectNameA");
        tn_w_t   pTnW   = (tn_w_t)(void *)GetProcAddress(hSec, "TranslateNameW");
        tn_a_t   pTnA   = (tn_a_t)(void *)GetProcAddress(hSec, "TranslateNameA");
        CHECK(pGconW && pGconA && pTnW && pTnA);
        if (pGconW && pGconA && pTnW && pTnA) {
            WCHAR wb[128] = { 0 }; ULONG sz = 0;
            CHECK(!pGconW(2 /* NameSamCompatible */, NULL, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 3);
            sz = 128;
            CHECK(pGconW(2, wb, &sz) && wcschr(wb, L'\\') != NULL && wb[wcslen(wb) - 1] == L'$');
            char ab[128] = { 0 }; sz = 128;
            CHECK(pGconA(3 /* NameDisplay */, ab, &sz) && ab[0] != 0);
            CHECK(!pGconW(0 /* NameUnknown */, wb, &sz) && GetLastError() == ERROR_INVALID_PARAMETER);

            sz = 128;
            CHECK(pTnW(L"CORP\\alice", 2 /* Sam */, 8 /* UPN */, wb, &sz) && !wcscmp(wb, L"alice@CORP"));
            sz = 128;
            CHECK(pTnA("alice@CORP", 8 /* UPN */, 2 /* Sam */, ab, &sz) && !strcmp(ab, "CORP\\alice"));
            sz = 128;
            CHECK(pTnW(L"CORP\\alice", 2, 1 /* DN */, wb, &sz) && !wcscmp(wb, L"CN=alice,CN=Users,DC=CORP"));
            sz = 2;
            CHECK(!pTnA("CORP\\alice", 2, 8, ab, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 11);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--sandboxchild")) return sandbox_child();
    if (argc > 1 && !strcmp(argv[1], "--elevchild")) return elev_child();
    if (argc > 1 && !strcmp(argv[1], "--admincheck")) return IsUserAnAdmin() ? 1 : 0;
    if (argc > 2 && !strcmp(argv[1], "--sdxattr")) {   /* tests/sd_xattr.py prepared argv[2] */
        test_sdxattr(argv[2]);
        printf(fails ? "SDXATTR FAILED (%d)\n" : "SDXATTR OK\n", fails);
        return fails != 0;
    }
    /* ---- token ---- */
    HANDLE tok; DWORD len;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok));
    BYTE buf[4096];
    CHECK(GetTokenInformation(tok, TokenUser, buf, sizeof buf, &len));
    PSID user = ((TOKEN_USER *)buf)->User.Sid;
    CHECK(IsValidSid(user) && *GetSidSubAuthorityCount(user) == 5 && *GetSidSubAuthority(user, 0) == 21 && *GetSidSubAuthority(user, 4) == 1000);
    LPWSTR ss = NULL; PSID back = NULL;
    CHECK(ConvertSidToStringSidW(user, &ss) && !wcsncmp(ss, L"S-1-5-21-", 9));
    CHECK(ConvertStringSidToSidW(ss, &back) && EqualSid(back, user));
    LocalFree(ss); LocalFree(back);
    CHECK(!GetTokenInformation(tok, TokenUser, buf, 8, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 8);
    CHECK(GetTokenInformation(tok, TokenGroups, buf, sizeof buf, &len) && ((TOKEN_GROUPS *)buf)->GroupCount >= 5);
    /* elevated by default (like Proton); TITANIA_UAC=1: UAC's filtered administrator token, as on Windows */
    char uacv[8] = ""; BOOL uac = GetEnvironmentVariableA("TITANIA_UAC", uacv, sizeof uacv) && uacv[0] && strcmp(uacv, "0");
    TOKEN_ELEVATION el; CHECK(GetTokenInformation(tok, TokenElevation, &el, sizeof el, &len) && el.TokenIsElevated == !uac);
    TOKEN_ELEVATION_TYPE et; CHECK(GetTokenInformation(tok, TokenElevationType, &et, sizeof et, &len) && et == (uac ? TokenElevationTypeLimited : TokenElevationTypeFull));
    CHECK(GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof buf, &len));
    PSID il = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    CHECK(*GetSidSubAuthority(il, 0) == (uac ? SECURITY_MANDATORY_MEDIUM_RID : SECURITY_MANDATORY_HIGH_RID));
    CHECK(IsUserAnAdmin() == !uac);
    test_uac_run_levels(uac);
    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY; PSID everyone; BOOL member = FALSE;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
    CHECK(CheckTokenMembership(NULL, everyone, &member) && member);
    CHECK(IsWellKnownSid(everyone, WinWorldSid));
    FreeSid(everyone);
    BYTE adm[SECURITY_MAX_SID_SIZE]; DWORD admlen = sizeof adm;
    CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, adm, &admlen) && CheckTokenMembership(NULL, adm, &member) && member == !uac);
    WCHAR name[64], dom[64]; DWORD nl = 64, dl = 64; SID_NAME_USE use;
    CHECK(LookupAccountSidW(NULL, adm, name, &nl, dom, &dl, &use) && !wcscmp(name, L"Administrators") && !wcscmp(dom, L"BUILTIN"));
    /* privileges: a standard user can toggle SeShutdownPrivilege; SeDebugPrivilege needs elevation */
    TOKEN_PRIVILEGES tp = { 1 };
    CHECK(LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid) && tp.Privileges[0].Luid.LowPart == 19);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    /* bug: a TOKEN_QUERY handle could adjust privileges; Windows wants TOKEN_ADJUST_PRIVILEGES */
    SetLastError(0xdeadbeef); CHECK(!AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(tok);
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &tok));
    CHECK(AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
    CHECK(LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid));
    CHECK(AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == (uac ? ERROR_NOT_ALL_ASSIGNED : ERROR_SUCCESS));
    CloseHandle(tok);
    HANDLE tt = NULL; CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && GetLastError() == ERROR_NO_TOKEN);

    /* ---- CryptoAPI hashes and HMAC ---- */
    HCRYPTPROV prov; HCRYPTHASH h; BYTE out[64]; DWORD ol;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT));
    struct { ALG_ID id; const char *hex; } v[] = { { CALG_MD5, "900150983cd24fb0d6963f7d28e17f72" }, { CALG_SHA1, "a9993e364706816aba3e25717850c26c9cd0d89d" },
                                                  { CALG_SHA_256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" } };
    for (int i = 0; i < 3; i++) {
        ol = sizeof out;
        CHECK(CryptCreateHash(prov, v[i].id, 0, 0, &h) && CryptHashData(h, (const BYTE *)"abc", 3, 0) && CryptGetHashParam(h, HP_HASHVAL, out, &ol, 0) && hexeq(out, ol, v[i].hex));
        CryptDestroyHash(h);
    }
    struct { BLOBHEADER hdr; DWORD len; BYTE key[4]; } kb = { { PLAINTEXTKEYBLOB, CUR_BLOB_VERSION, 0, CALG_RC2 }, 4, { 'J', 'e', 'f', 'e' } };
    HCRYPTKEY key; HMAC_INFO hi = { CALG_SHA_256 };
    CHECK(CryptImportKey(prov, (BYTE *)&kb, sizeof kb, 0, CRYPT_IPSEC_HMAC_KEY, &key));
    ol = sizeof out;
    CHECK(CryptCreateHash(prov, CALG_HMAC, key, 0, &h) && CryptSetHashParam(h, HP_HMAC_INFO, (BYTE *)&hi, 0) &&
          CryptHashData(h, (const BYTE *)"what do ya want for nothing?", 28, 0) && CryptGetHashParam(h, HP_HASHVAL, out, &ol, 0) &&
          hexeq(out, ol, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    CryptDestroyHash(h); CryptDestroyKey(key);
    /* Audit High #10: destroying the HMAC HCRYPTKEY before CryptHashData (and after CryptDuplicateHash) must not UAF */
    {
        HCRYPTKEY hk2 = 0; HCRYPTHASH hh = 0, hdup = 0;
        CHECK(CryptImportKey(prov, (BYTE *)&kb, sizeof kb, 0, CRYPT_IPSEC_HMAC_KEY, &hk2));
        CHECK(CryptCreateHash(prov, CALG_HMAC, hk2, 0, &hh));
        CHECK(CryptSetHashParam(hh, HP_HMAC_INFO, (BYTE *)&hi, 0));
        CHECK(CryptDuplicateHash(hh, NULL, 0, &hdup));
        CHECK(CryptDestroyKey(hk2));   /* key freed BEFORE CryptHashData triggers capi_start */
        ol = sizeof out;
        CHECK(CryptHashData(hh, (const BYTE *)"what do ya want for nothing?", 28, 0) &&
              CryptGetHashParam(hh, HP_HASHVAL, out, &ol, 0) &&
              hexeq(out, ol, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        ol = sizeof out;
        CHECK(CryptHashData(hdup, (const BYTE *)"what do ya want for nothing?", 28, 0) &&
              CryptGetHashParam(hdup, HP_HASHVAL, out, &ol, 0) &&
              hexeq(out, ol, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        CryptDestroyHash(hdup); CryptDestroyHash(hh);
    }
    CHECK(CryptGenRandom(prov, 16, out));
    CryptReleaseContext(prov, 0);

    /* ---- CNG ---- */
    BCRYPT_ALG_HANDLE alg; BCRYPT_HASH_HANDLE bh; DWORD dlen, res;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&dlen, 4, &res, 0) == 0 && dlen == 32);
    CHECK(BCryptCreateHash(alg, &bh, NULL, 0, NULL, 0, 0) == 0 && BCryptHashData(bh, (PUCHAR)"abc", 3, 0) == 0 &&
          BCryptFinishHash(bh, out, 32, 0) == 0 && hexeq(out, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    BCryptDestroyHash(bh); BCryptCloseAlgorithmProvider(alg, 0);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0);
    CHECK(BCryptHash(alg, (PUCHAR)"Jefe", 4, (PUCHAR)"what do ya want for nothing?", 28, out, 32) == 0 &&
          hexeq(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    BCryptCloseAlgorithmProvider(alg, 0);
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0);
    CHECK(BCryptDeriveKeyPBKDF2(alg, (PUCHAR)"password", 8, (PUCHAR)"salt", 4, 1, out, 20, 0) == 0 && hexeq(out, 20, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
    BCryptCloseAlgorithmProvider(alg, 0);
    /* AES: FIPS-197 vector in ECB, then a GCM round trip with tamper detection */
    BCRYPT_KEY_HANDLE k;
    BYTE aeskey[16], pt[16], ct[48], back2[48];
    for (int i = 0; i < 16; i++) { aeskey[i] = (BYTE)i; pt[i] = (BYTE)(i * 0x11); }
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0);
    CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof BCRYPT_CHAIN_MODE_ECB, 0) == 0);
    CHECK(BCryptGenerateSymmetricKey(alg, &k, NULL, 0, aeskey, 16, 0) == 0);
    CHECK(BCryptEncrypt(k, pt, 16, NULL, NULL, 0, ct, 16, &res, 0) == 0 && res == 16 && hexeq(ct, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));
    BCryptDestroyKey(k);
    CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, 0) == 0);
    CHECK(BCryptGenerateSymmetricKey(alg, &k, NULL, 0, aeskey, 16, 0) == 0);
    BYTE nonce[12] = { 1, 2, 3 }, tag[16];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = tag; ai.cbTag = 16; ai.pbAuthData = (PUCHAR)"hdr"; ai.cbAuthData = 3;
    CHECK(BCryptEncrypt(k, (PUCHAR)"secret message!!", 16, &ai, NULL, 0, ct, sizeof ct, &res, 0) == 0 && res == 16);
    CHECK(BCryptDecrypt(k, ct, 16, &ai, NULL, 0, back2, sizeof back2, &res, 0) == 0 && res == 16 && !memcmp(back2, "secret message!!", 16));
    ct[0] ^= 1;
    CHECK(BCryptDecrypt(k, ct, 16, &ai, NULL, 0, back2, sizeof back2, &res, 0) == (NTSTATUS)0xC000A002);   /* STATUS_AUTH_TAG_MISMATCH */
    BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(alg, 0);
    test_bcrypt_asym();
    test_bcrypt_pseudo();
    test_capi_sym();
    test_sddl();
    test_etw();
    test_object_security();
    test_impersonation();
    test_review_fixes();
    test_tokens_r2();
    test_accesscheck_r2();
    test_creation_sd_r2();
    test_sddl_r2();
    test_review_r2();

    /* ---- crypt32: system ROOT store, properties, names, chains ---- */
    HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT");
    CHECK(root != NULL);
    int count = 0, chain_ok = 0; PCCERT_CONTEXT c = NULL, first = NULL;
    /* the first root still in its validity period: Root also holds expired legacy roots (Microsoft Root Authority,
     * 2020; Root Certificate Authority, 2021), as on Windows 11 26100, and the enumeration order is no contract */
    while ((c = CertEnumCertificatesInStore(root, c))) {
        if (!first && CertVerifyTimeValidity(NULL, c->pCertInfo) == 0) first = CertDuplicateCertificateContext(c);
        count++;
    }
    printf("ROOT store: %d certificates\n", count);
    CHECK(count > 0 && first);
    /* the same store twice in a collection: every certificate once (bug: CertEnum cycled forever) */
    {
        HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
        HCERTSTORE root2 = CertOpenSystemStoreW(0, L"ROOT");
        CHECK(coll && CertAddStoreToCollection(coll, root, 0, 0) && CertAddStoreToCollection(coll, root, 0, 0));
        int n2 = 0; PCCERT_CONTEXT e = NULL;
        while ((e = CertEnumCertificatesInStore(coll, e)) && n2 <= count) n2++;
        if (e) CertFreeCertificateContext(e);
        CHECK(n2 == count);
        /* two opens of ROOT are two stores: each certificate twice, and the enumeration still ends */
        CHECK(CertAddStoreToCollection(coll, root2, 0, 0));
        n2 = 0; e = NULL;
        while ((e = CertEnumCertificatesInStore(coll, e)) && n2 <= 2 * count) n2++;
        if (e) CertFreeCertificateContext(e);
        CHECK(n2 == 2 * count);
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(CertControlStore(root, 0, CERT_STORE_CTRL_NOTIFY_CHANGE, &ev) && CertControlStore(root, 0, CERT_STORE_CTRL_RESYNC, &ev));
        CHECK(!CertControlStore(root, 0, 99, NULL));
        CloseHandle(ev); CertCloseStore(root2, 0); CertCloseStore(coll, 0);
    }
    if (first) {
        BYTE sha1[20]; DWORD sl = sizeof sha1;
        CHECK(CertGetCertificateContextProperty(first, CERT_SHA1_HASH_PROP_ID, sha1, &sl) && sl == 20);
        CRYPT_HASH_BLOB hb = { 20, sha1 };
        PCCERT_CONTEXT f = CertFindCertificateInStore(root, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
        CHECK(f && f->cbCertEncoded == first->cbCertEncoded); CertFreeCertificateContext(f);
        WCHAR cn[256]; CHECK(CertGetNameStringW(first, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cn, 256) > 1);
        CHECK(first->pCertInfo->dwVersion == CERT_V3 && first->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId && first->pCertInfo->cExtension > 0);
        CHECK(CertVerifyTimeValidity(NULL, first->pCertInfo) == 0);
        CERT_CHAIN_PARA cp = { sizeof cp }; PCCERT_CHAIN_CONTEXT chain = NULL;
        CHECK(CertGetCertificateChain(NULL, first, NULL, NULL, &cp, 0, NULL, &chain) && chain);
        if (chain) {
            CERT_CHAIN_POLICY_PARA pp = { sizeof pp }; CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
            chain_ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, &pp, &ps) && ps.dwError == 0;
            CertFreeCertificateChain(chain);
        }
        CHECK(chain_ok);
        /* a memory store and base64 of the DER */
        HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, first->pbCertEncoded, first->cbCertEncoded, CERT_STORE_ADD_NEW, NULL));
        CHECK(!CertAddEncodedCertificateToStore(mem, X509_ASN_ENCODING, first->pbCertEncoded, first->cbCertEncoded, CERT_STORE_ADD_NEW, NULL));
        DWORD b64len = 0; CHECK(CryptBinaryToStringA(first->pbCertEncoded, first->cbCertEncoded, CRYPT_STRING_BASE64HEADER, NULL, &b64len));
        char *pem = malloc(b64len); BYTE *der = malloc(first->cbCertEncoded); DWORD derlen = first->cbCertEncoded;
        CHECK(CryptBinaryToStringA(first->pbCertEncoded, first->cbCertEncoded, CRYPT_STRING_BASE64HEADER, pem, &b64len) && !strncmp(pem, "-----BEGIN CERTIFICATE-----", 27));
        CHECK(CryptStringToBinaryA(pem, 0, CRYPT_STRING_BASE64HEADER, der, &derlen, NULL, NULL) && derlen == first->cbCertEncoded && !memcmp(der, first->pbCertEncoded, derlen));
        free(pem); free(der);
        CertCloseStore(mem, 0);
        CertFreeCertificateContext(first);
    }
    CertCloseStore(root, 0);
    DWORD sl2 = 64; char s64[64];
    CHECK(CryptBinaryToStringA((const BYTE *)"hello", 5, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, s64, &sl2) && !strcmp(s64, "aGVsbG8="));

    /* ---- DPAPI ---- */
    DATA_BLOB in = { 6, (BYTE *)"cookie" }, ent = { 4, (BYTE *)"salt" }, enc, dec; LPWSTR desc = NULL;
    CHECK(CryptProtectData(&in, L"Titania test", &ent, NULL, NULL, 0, &enc));
    CHECK(CryptUnprotectData(&enc, &desc, &ent, NULL, NULL, 0, &dec) && dec.cbData == 6 && !memcmp(dec.pbData, "cookie", 6) && !wcscmp(desc, L"Titania test"));
    LocalFree(dec.pbData); LocalFree(desc);
    DATA_BLOB wrong = { 4, (BYTE *)"SALT" };
    CHECK(!CryptUnprotectData(&enc, NULL, &wrong, NULL, NULL, 0, &dec));
    LocalFree(enc.pbData);

    /* ---- aclapi: explicit access entries, merged ACLs, built descriptors, AccessCheck ---- */
    {
        HANDLE tok; CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok));
        BYTE ub[256]; DWORD ul; CHECK(GetTokenInformation(tok, TokenUser, ub, sizeof ub, &ul));
        PSID me = ((TOKEN_USER *)ub)->User.Sid;
        BYTE eb[SECURITY_MAX_SID_SIZE]; DWORD el = sizeof eb; CHECK(CreateWellKnownSid(WinWorldSid, NULL, eb, &el));
        PSID everyone = (PSID)eb;

        EXPLICIT_ACCESS_W ea[2];
        BuildExplicitAccessWithNameW(&ea[0], (LPWSTR)L"CURRENT_USER", FILE_ALL_ACCESS, SET_ACCESS, SUB_CONTAINERS_AND_OBJECTS_INHERIT);
        CHECK(ea[0].Trustee.TrusteeForm == TRUSTEE_IS_NAME && ea[0].grfInheritance == 3);
        ea[1] = ea[0]; ea[1].grfAccessMode = DENY_ACCESS; ea[1].grfAccessPermissions = FILE_WRITE_DATA;
        BuildTrusteeWithSidW(&ea[1].Trustee, everyone);
        PACL acl = NULL;
        CHECK(SetEntriesInAclW(2, ea, NULL, &acl) == ERROR_SUCCESS && acl && acl->AceCount == 2);
        ACE_HEADER *h0 = NULL, *h1 = NULL;
        CHECK(GetAce(acl, 0, (void **)&h0) && h0->AceType == ACCESS_DENIED_ACE_TYPE);        /* denies come first */
        CHECK(GetAce(acl, 1, (void **)&h1) && h1->AceType == ACCESS_ALLOWED_ACE_TYPE && h1->AceFlags == 3 &&
              EqualSid((PSID)&((ACCESS_ALLOWED_ACE *)h1)->SidStart, me));
        /* SET for the user replaces its existing grant; REVOKE only drops ACCESS_ALLOWED ACEs (Windows preserves DENY) */
        EXPLICIT_ACCESS_W upd[2];
        BuildExplicitAccessWithNameW(&upd[0], (LPWSTR)L"CURRENT_USER", FILE_GENERIC_READ, SET_ACCESS, NO_INHERITANCE);
        upd[1] = upd[0]; upd[1].grfAccessMode = REVOKE_ACCESS; BuildTrusteeWithSidW(&upd[1].Trustee, everyone);
        PACL acl2 = NULL;
        CHECK(SetEntriesInAclW(2, upd, acl, &acl2) == ERROR_SUCCESS && acl2 && acl2->AceCount == 2);
        CHECK(GetAce(acl2, 0, (void **)&h0) && h0->AceType == ACCESS_DENIED_ACE_TYPE);
        CHECK(GetAce(acl2, 1, (void **)&h1) && h1->AceType == ACCESS_ALLOWED_ACE_TYPE && ((ACCESS_ALLOWED_ACE *)h1)->Mask == FILE_GENERIC_READ);
        BuildExplicitAccessWithNameW(&upd[0], (LPWSTR)L"NoSuchAccount\\nobody", GENERIC_READ, GRANT_ACCESS, 0);
        PACL bad = NULL;
        CHECK(SetEntriesInAclW(1, upd, NULL, &bad) == ERROR_NONE_MAPPED && !bad);

        /* a self-relative descriptor: DACL and owner read back through the getters */
        TRUSTEE_W owner, group; BuildTrusteeWithSidW(&owner, me); BuildTrusteeWithSidW(&group, me);
        PSECURITY_DESCRIPTOR sd = NULL; ULONG sdlen = 0;
        CHECK(BuildSecurityDescriptorW(&owner, &group, 2, ea, 0, NULL, NULL, &sdlen, &sd) == ERROR_SUCCESS && sd && sdlen > 20);
        SECURITY_DESCRIPTOR_CONTROL ctl; DWORD rev;
        CHECK(GetSecurityDescriptorControl(sd, &ctl, &rev) && (ctl & SE_SELF_RELATIVE) && (ctl & SE_DACL_PRESENT) && rev == 1);
        CHECK(GetSecurityDescriptorLength(sd) == sdlen);
        BOOL present, defaulted; PACL d = NULL; PSID o = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &present, &d, &defaulted) && present && d && d->AceCount == 2);
        CHECK(GetSecurityDescriptorOwner(sd, &o, &defaulted) && o && EqualSid(o, me));

        /* AccessCheck: the user is granted FILE_ALL_ACCESS, Everyone (which includes the user) denied FILE_WRITE_DATA */
        HANDLE imp; CHECK(DuplicateToken(tok, SecurityImpersonation, &imp));
        GENERIC_MAPPING map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
        PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = FALSE;
        CHECK(AccessCheck(sd, imp, FILE_READ_DATA, &map, &ps, &pslen, &granted, &ok) && ok && granted == FILE_READ_DATA);
        CHECK(AccessCheck(sd, imp, FILE_WRITE_DATA, &map, &ps, &pslen, &granted, &ok) && !ok && granted == 0);
        CHECK(AccessCheck(sd, imp, MAXIMUM_ALLOWED, &map, &ps, &pslen, &granted, &ok) && ok && !(granted & FILE_WRITE_DATA) && (granted & FILE_READ_DATA));
        DWORD mask = GENERIC_READ; MapGenericMask(&mask, &map);
        CHECK(mask == FILE_GENERIC_READ);
        CloseHandle(imp);
        LocalFree(sd); LocalFree(acl); LocalFree(acl2);

        HANDLE rt = NULL;
        CHECK(CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rt) && rt);
        CloseHandle(rt); CloseHandle(tok);

        /* the standard services programs look for: present and readable, nothing installable */
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);   /* enumerating needs the right (round 2) */
        CHECK(scm != NULL);
        CHECK(OpenServiceW(scm, L"TitaniaNoSuchService", SERVICE_QUERY_STATUS) == NULL && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST);
        SC_HANDLE svc = OpenServiceW(scm, L"SecLogon", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        CHECK(svc != NULL);
        /* running in its own svchost (the split since Windows 10 1703): OWN | SHARE (Windows 26100, oracle p13.scm.evlog_status) */
        SERVICE_STATUS ss; CHECK(QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_RUNNING &&
                                 ss.dwServiceType == (SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS));
        SERVICE_STATUS_PROCESS sp; DWORD spn = 0;
        CHECK(QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &spn) && sp.dwProcessId != 0);
        DWORD cneed = 0;
        CHECK(!QueryServiceConfigW(svc, NULL, 0, &cneed) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cneed > sizeof(QUERY_SERVICE_CONFIGW));
        QUERY_SERVICE_CONFIGW *qc = (QUERY_SERVICE_CONFIGW *)malloc(cneed);
        CHECK(QueryServiceConfigW(svc, qc, cneed, &cneed) && qc->dwStartType == SERVICE_DEMAND_START && !wcscmp(qc->lpDisplayName, L"Secondary Logon") && wcsstr(qc->lpBinaryPathName, L"svchost.exe"));
        free(qc);
        SetLastError(0xdeadbeef); CHECK(!StartServiceW(svc, 0, NULL) && GetLastError() == ERROR_ACCESS_DENIED);   /* the handle has no SERVICE_START (review 162) */
        CHECK(CloseServiceHandle(svc));
        WCHAR dn[64]; DWORD dnl = 64;
        CHECK(GetServiceDisplayNameW(scm, L"winmgmt", dn, &dnl) && !wcscmp(dn, L"Windows Management Instrumentation"));
        DWORD en = 0, ec = 0;
        CHECK(!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &en, &ec, NULL, NULL) && GetLastError() == ERROR_MORE_DATA && en > 0);
        BYTE *enb = (BYTE *)malloc(en);
        CHECK(EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, enb, en, &en, &ec, NULL, NULL) && ec >= 10);
        free(enb);
        /* installing a service needs an elevated administrator */
        SC_HANDLE old = OpenServiceW(scm, L"TitaniaSecurityTestSvc", DELETE);
        if (old) { DeleteService(old); CloseServiceHandle(old); }
        SetLastError(0xdeadbeef);
        SC_HANDLE cs = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);   /* (review 162: CreateService needs the right) */
        if (uac) CHECK(cs == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        SC_HANDLE ns = CreateServiceW(cs ? cs : scm, L"TitaniaSecurityTestSvc", L"x", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, 0,
                                      L"C:\\x.exe", NULL, NULL, NULL, NULL, NULL);
        if (uac) CHECK(ns == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        else { CHECK(ns != NULL); if (ns) { CHECK(DeleteService(ns)); CloseServiceHandle(ns); } }
        if (cs) CloseServiceHandle(cs);
        CHECK(CloseServiceHandle(scm));
        CHECK(LsaNtStatusToWinError((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED);

        /* window stations and desktops, as sandboxes create them */
        HWINSTA ws = GetProcessWindowStation(); WCHAR nm[64]; DWORD need = 0;
        CHECK(ws && GetUserObjectInformationW(ws, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"WinSta0") && need == 16);
        CHECK(GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_TYPE, nm, sizeof nm, &need) && !wcscmp(nm, L"Desktop"));
        CHECK(!GetUserObjectInformationW(ws, UOI_NAME, nm, 4, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need == 16);
        HWINSTA alt = CreateWindowStationW(L"Service-0x0-1234$", 0, WINSTA_ALL_ACCESS, NULL);
        HWINSTA alt2 = OpenWindowStationW(L"service-0x0-1234$", FALSE, WINSTA_ALL_ACCESS);
        CHECK(alt && alt != ws && alt2 && alt2 != ws && alt2 != alt);
        CHECK(GetUserObjectInformationW(alt2, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"Service-0x0-1234$"));
        CHECK(CloseWindowStation(alt2));
        CHECK(SetProcessWindowStation(alt) && GetProcessWindowStation() == alt);
        HDESK dk = CreateDesktopW(L"sbox_alternate_desktop", NULL, NULL, 0, GENERIC_ALL, NULL);
        CHECK(dk && GetUserObjectInformationW(dk, UOI_NAME, nm, sizeof nm, &need) && !wcscmp(nm, L"sbox_alternate_desktop"));
        CHECK(SetProcessWindowStation(ws) && CloseDesktop(dk) && CloseWindowStation(alt));
        CHECK(OpenDesktopW(L"NoSuchDesktop", 0, FALSE, GENERIC_ALL) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    }

    /* GetFileSecurity: size query, then an owner the process user holds */
    {
        WCHAR self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
        DWORD need = 0;
        CHECK(!GetFileSecurityW(self, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 20);
        PSECURITY_DESCRIPTOR fsd = malloc(need);
        CHECK(GetFileSecurityW(self, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, fsd, need, &need));
        PSID fowner = NULL; BOOL fdef = FALSE;
        CHECK(GetSecurityDescriptorOwner(fsd, &fowner, &fdef) && fowner && IsValidSid(fowner));
        free(fsd);
        /* a missing directory on the way is ERROR_PATH_NOT_FOUND on Windows (it said ERROR_FILE_NOT_FOUND) */
        CHECK(!GetFileSecurityW(L"C:\\no\\such\\file", OWNER_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_PATH_NOT_FOUND);
    }
    /* DecryptFile / FileEncryptionStatus: nothing is EFS-encrypted. Bug: DecryptFileW was an unimplemented
     * stub, which WiX Burn (the VC++ redistributable) calls on every file it caches */
    {
        WCHAR self[MAX_PATH]; char selfa[MAX_PATH], dira[MAX_PATH];
        GetModuleFileNameW(NULL, self, MAX_PATH); GetModuleFileNameA(NULL, selfa, MAX_PATH);
        strcpy(dira, selfa); *strrchr(dira, '\\') = 0;
        SetLastError(0xdead);
        CHECK(DecryptFileW(self, 0) && GetLastError() == 0xdead);
        CHECK(DecryptFileA(selfa, 0) && DecryptFileA(dira, 0));   /* directories too */
        CHECK(!DecryptFileW(L"C:\\no\\such\\file.dll", 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!DecryptFileA("C:\\windows\\nosuchdir\\x", 0) && (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND));
        CHECK(!DecryptFileW(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
        DWORD es = 0xdead;
        CHECK(FileEncryptionStatusW(self, &es) && es == FILE_ENCRYPTABLE);
        es = 0xdead;
        CHECK(FileEncryptionStatusA(dira, &es) && es == FILE_ENCRYPTABLE);
        CHECK(!FileEncryptionStatusW(L"C:\\no\\such\\file.dll", &es) && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(!FileEncryptionStatusW(self, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* AddAce: MicrosoftEdgeUpdate.exe (WebView2 bootstrapper) delay-loads it and died with 0xC06D007F
     * while it was missing */
    {
        BYTE ab[256], src[256]; ACL *a = (ACL *)ab, *s = (ACL *)src;
        PSID everyone = NULL, system = NULL;
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY, nt = SECURITY_NT_AUTHORITY;
        CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
        CHECK(AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system));
        /* two ACEs built in a scratch ACL, then copied as a list */
        CHECK(InitializeAcl(s, sizeof src, ACL_REVISION));
        CHECK(AddAccessAllowedAce(s, ACL_REVISION, GENERIC_READ, everyone));
        CHECK(AddAccessDeniedAce(s, ACL_REVISION, GENERIC_WRITE, system));
        void *first = NULL, *second = NULL;
        CHECK(GetAce(s, 0, &first) && GetAce(s, 1, &second));
        DWORD list_len = ((ACE_HEADER *)first)->AceSize + ((ACE_HEADER *)second)->AceSize;
        CHECK(InitializeAcl(a, sizeof ab, ACL_REVISION));
        CHECK(AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, system));
        CHECK(AddAce(a, ACL_REVISION, 0, first, list_len) && a->AceCount == 3);   /* inserted before the existing one */
        ACCESS_ALLOWED_ACE *e = NULL;
        CHECK(GetAce(a, 0, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == GENERIC_READ && EqualSid(&e->SidStart, everyone));
        CHECK(GetAce(a, 1, (void **)&e) && e->Header.AceType == ACCESS_DENIED_ACE_TYPE && e->Mask == GENERIC_WRITE);
        CHECK(GetAce(a, 2, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == GENERIC_ALL && EqualSid(&e->SidStart, system));
        CHECK(AddAce(a, ACL_REVISION, MAXDWORD, first, ((ACE_HEADER *)first)->AceSize) && a->AceCount == 4);   /* MAXDWORD: appended */
        CHECK(GetAce(a, 3, (void **)&e) && e->Mask == GENERIC_READ);
        CHECK(AddAce(a, ACL_REVISION_DS, MAXDWORD, NULL, 0) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(AddAce(a, ACL_REVISION_DS, MAXDWORD, first, 0) && a->AceCount == 4 && a->AclRevision == ACL_REVISION_DS);   /* revision raised */
        /* DeleteAce (clr.dll of the .NET Framework 4 calls it at every start; it was missing): the rest moves up,
         * the freed bytes are zero */
        {
            BYTE db[256]; ACL *d = (ACL *)db;
            memcpy(db, ab, sizeof db);
            ACCESS_ALLOWED_ACE *x = NULL;
            CHECK(DeleteAce(d, 1) && d->AceCount == 3);
            CHECK(GetAce(d, 0, (void **)&x) && x->Mask == GENERIC_READ);
            CHECK(GetAce(d, 1, (void **)&x) && x->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && x->Mask == GENERIC_ALL && EqualSid(&x->SidStart, system));
            CHECK(GetAce(d, 2, (void **)&x) && x->Mask == GENERIC_READ);
            BYTE *endp = (BYTE *)x + x->Header.AceSize, zero = 0;
            for (int k = 0; k < 8; k++) zero |= endp[k];
            CHECK(zero == 0);
            SetLastError(0xdeadbeef);
            CHECK(!DeleteAce(d, 3) && GetLastError() == ERROR_INVALID_PARAMETER && d->AceCount == 3);
            CHECK(DeleteAce(d, 2) && DeleteAce(d, 0) && DeleteAce(d, 0) && d->AceCount == 0);
        }
        /* no room */
        BYTE small[sizeof(ACL) + 8]; ACL *sm = (ACL *)small;
        CHECK(InitializeAcl(sm, sizeof small, ACL_REVISION));
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(sm, ACL_REVISION, 0, first, list_len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sm->AceCount == 0);
        /* a list whose sizes do not add up */
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(a, ACL_REVISION, 0, first, list_len - 1) && GetLastError() == ERROR_INVALID_PARAMETER && a->AceCount == 4);
        /* an object ACE (type 5) needs ACL_REVISION_DS */
        BYTE obj[sizeof(ACCESS_ALLOWED_OBJECT_ACE) + 16] = { 0 };
        ((ACE_HEADER *)obj)->AceType = ACCESS_ALLOWED_OBJECT_ACE_TYPE; ((ACE_HEADER *)obj)->AceSize = sizeof obj;
        BYTE obuf[256]; ACL *oa = (ACL *)obuf;
        CHECK(InitializeAcl(oa, sizeof obuf, ACL_REVISION));
        SetLastError(0xdeadbeef);
        CHECK(!AddAce(oa, ACL_REVISION, 0, obj, sizeof obj) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* GetAclInformation (delay-loaded by MicrosoftEdgeUpdate.exe, too) */
        ACL_SIZE_INFORMATION si; ACL_REVISION_INFORMATION ri;
        CHECK(GetAclInformation(s, &si, sizeof si, AclSizeInformation) && si.AceCount == 2 &&
              si.AclBytesInUse == sizeof(ACL) + list_len && si.AclBytesFree == sizeof src - si.AclBytesInUse);
        CHECK(GetAclInformation(a, &ri, sizeof ri, AclRevisionInformation) && ri.AclRevision == ACL_REVISION_DS);
        SetLastError(0xdeadbeef);
        CHECK(!GetAclInformation(s, &si, 8, AclSizeInformation) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(!GetAclInformation(s, &si, sizeof si, (ACL_INFORMATION_CLASS)7) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* MakeAbsoluteSD: size query, then the split parts of a self-relative descriptor */
        SECURITY_DESCRIPTOR asd; BYTE rel[512]; DWORD rl = sizeof rel;
        CHECK(InitializeSecurityDescriptor(&asd, SECURITY_DESCRIPTOR_REVISION) && SetSecurityDescriptorOwner(&asd, system, FALSE) &&
              SetSecurityDescriptorDacl(&asd, TRUE, s, FALSE) && MakeSelfRelativeSD(&asd, rel, &rl));
        SECURITY_DESCRIPTOR out; BYTE od[256], os[64], og[64], osa[64];
        DWORD ol = 0, odl = 0, osl = 0, ogl = 0, osal = 0;
        SetLastError(0xdeadbeef);
        CHECK(!MakeAbsoluteSD(rel, NULL, &ol, NULL, &odl, NULL, &osal, NULL, &osl, NULL, &ogl) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
              ol == sizeof(SECURITY_DESCRIPTOR) && odl == ((ACL *)s)->AclSize && osl == GetLengthSid(system) && ogl == 0 && osal == 0);
        CHECK(MakeAbsoluteSD(rel, &out, &ol, (PACL)od, &odl, (PACL)osa, &osal, os, &osl, og, &ogl));
        PSID o2 = NULL; BOOL d2, p2; PACL dl2 = NULL;
        CHECK(GetSecurityDescriptorOwner(&out, &o2, &d2) && o2 == (PSID)os && EqualSid(o2, system));
        CHECK(GetSecurityDescriptorDacl(&out, &p2, &dl2, &d2) && p2 && dl2 == (PACL)od && dl2->AceCount == 2);
        CHECK(!(out.Control & SE_SELF_RELATIVE));
        SetLastError(0xdeadbeef);   /* an absolute descriptor as input */
        CHECK(!MakeAbsoluteSD(&asd, &out, &ol, (PACL)od, &odl, (PACL)osa, &osal, os, &osl, og, &ogl) && GetLastError() == ERROR_BAD_DESCRIPTOR_FORMAT);
        FreeSid(everyone); FreeSid(system);
    }
    /* GetNamedSecurityInfo on a registry key: Administrators own it, a DACL with SYSTEM/Administrators
     * full control and Users read (MicrosoftEdgeUpdate.exe rolled back on the user owner + NULL DACL) */
    {
        PSID owner = NULL, group = NULL; PACL dacl = NULL; PSECURITY_DESCRIPTOR ksd = NULL;
        CHECK(GetNamedSecurityInfoW(L"MACHINE\\SOFTWARE", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    &owner, &group, &dacl, NULL, &ksd) == ERROR_SUCCESS && ksd);
        CHECK(owner && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) && group && IsWellKnownSid(group, WinLocalSystemSid));
        CHECK(dacl && IsValidAcl(dacl) && dacl->AceCount == 3);
        ACCESS_ALLOWED_ACE *e = NULL;
        CHECK(GetAce(dacl, 0, (void **)&e) && e->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && e->Mask == KEY_ALL_ACCESS && IsWellKnownSid(&e->SidStart, WinLocalSystemSid));
        CHECK(GetAce(dacl, 2, (void **)&e) && e->Mask == KEY_READ && IsWellKnownSid(&e->SidStart, WinBuiltinUsersSid));
        CHECK(IsValidSecurityDescriptor(ksd) && GetSecurityDescriptorLength(ksd) > 20);
        LocalFree(ksd);
    }
    /* Bug: without ppSecurityDescriptor the registry branch freed the descriptor its returned owner and
     * DACL point into (native keeps it: the caller gets valid SIDs and ACLs and the memory leaks) */
    {
        PSID owner = NULL; PACL dacl = NULL; void *reuse[16];
        CHECK(GetNamedSecurityInfoW(L"MACHINE\\SOFTWARE", SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    &owner, NULL, &dacl, NULL, NULL) == ERROR_SUCCESS);
        for (int i = 0; i < 16; i++) { reuse[i] = LocalAlloc(LMEM_FIXED, 120); memset(reuse[i], 0xcc, 120); }   /* would take the freed block */
        CHECK(owner && IsValidSid(owner) && IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
        CHECK(dacl && IsValidAcl(dacl) && dacl->AceCount == 3);
        for (int i = 0; i < 16; i++) LocalFree(reuse[i]);
    }
    test_explicit_entries();
    test_sandbox_tokens();
    test_token_elevation_spawn();
    test_audit_acl_fixes();
    test_parity_tokens_and_probes();
    /* Topic 382: NtCompareTokens, NtAllocateLocallyUniqueId, NtAllocateUuids, NtFilterToken (+ Zw*) */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        NTSTATUS (WINAPI *pNtCompareTokens)(HANDLE, HANDLE, BOOLEAN *) = (void *)GetProcAddress(nt, "NtCompareTokens");
        NTSTATUS (WINAPI *pZwCompareTokens)(HANDLE, HANDLE, BOOLEAN *) = (void *)GetProcAddress(nt, "ZwCompareTokens");
        NTSTATUS (WINAPI *pNtAllocLuid)(LUID *) = (void *)GetProcAddress(nt, "NtAllocateLocallyUniqueId");
        NTSTATUS (WINAPI *pZwAllocLuid)(LUID *) = (void *)GetProcAddress(nt, "ZwAllocateLocallyUniqueId");
        NTSTATUS (WINAPI *pNtAllocUuids)(ULARGE_INTEGER *, ULONG *, ULONG *, UCHAR *) = (void *)GetProcAddress(nt, "NtAllocateUuids");
        NTSTATUS (WINAPI *pZwAllocUuids)(ULARGE_INTEGER *, ULONG *, ULONG *, UCHAR *) = (void *)GetProcAddress(nt, "ZwAllocateUuids");
        NTSTATUS (WINAPI *pNtFilterToken)(HANDLE, ULONG, PTOKEN_GROUPS, PTOKEN_PRIVILEGES, PTOKEN_GROUPS, PHANDLE) =
            (void *)GetProcAddress(nt, "NtFilterToken");
        NTSTATUS (WINAPI *pZwFilterToken)(HANDLE, ULONG, PTOKEN_GROUPS, PTOKEN_PRIVILEGES, PTOKEN_GROUPS, PHANDLE) =
            (void *)GetProcAddress(nt, "ZwFilterToken");
        CHECK(pNtCompareTokens && pZwCompareTokens && pNtAllocLuid && pZwAllocLuid &&
              pNtAllocUuids && pZwAllocUuids && pNtFilterToken && pZwFilterToken);
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        /* 1. NtAllocateLocallyUniqueId / ZwAllocateLocallyUniqueId */
        if (pNtAllocLuid && pZwAllocLuid) {
            LUID l1 = { 0, 0 }, l2 = { 0, 0 }, l3 = { 0, 0 };
            CHECK(pNtAllocLuid(&l1) == 0 && (l1.LowPart || l1.HighPart));
            CHECK(pZwAllocLuid(&l2) == 0 && (l2.LowPart || l2.HighPart));
            CHECK(pNtAllocLuid(&l3) == 0);
            ULONGLONG v1 = ((ULONGLONG)(DWORD)l1.HighPart << 32) | l1.LowPart;
            ULONGLONG v2 = ((ULONGLONG)(DWORD)l2.HighPart << 32) | l2.LowPart;
            ULONGLONG v3 = ((ULONGLONG)(DWORD)l3.HighPart << 32) | l3.LowPart;
            CHECK(v1 < v2 && v2 < v3);
            CHECK(pNtAllocLuid(NULL) == (NTSTATUS)0xC0000005);
            if (ro) CHECK(pNtAllocLuid((LUID *)ro) == (NTSTATUS)0xC0000005);
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                CHECK(pNtAllocLuid((LUID *)guard) == (NTSTATUS)0x80000001);
            }
        }
        /* 2. NtAllocateUuids / ZwAllocateUuids */
        if (pNtAllocUuids && pZwAllocUuids) {
            ULARGE_INTEGER t1 = { 0 }, t2 = { 0 };
            ULONG r1 = 0, r2 = 0, s1 = 0xFFFF, s2 = 0xFFFF;
            UCHAR seed1[6] = { 0 }, seed2[6] = { 0 };
            CHECK(pNtAllocUuids(&t1, &r1, &s1, seed1) == 0);
            CHECK(pZwAllocUuids(&t2, &r2, &s2, seed2) == 0);
            CHECK(t1.QuadPart > 0 && r1 > 0 && r2 > 0);
            CHECK(t2.QuadPart >= t1.QuadPart + r1);
            CHECK(s1 <= 0x3FFF && s2 <= 0x3FFF);
            CHECK((seed1[0] & 1) != 0 && memcmp(seed1, seed2, 6) == 0);
            CHECK(pNtAllocUuids(NULL, &r1, &s1, seed1) == (NTSTATUS)0xC0000005);
            CHECK(pNtAllocUuids(&t1, NULL, &s1, seed1) == (NTSTATUS)0xC0000005);
            CHECK(pNtAllocUuids(&t1, &r1, NULL, seed1) == (NTSTATUS)0xC0000005);
            CHECK(pNtAllocUuids(&t1, &r1, &s1, NULL) == (NTSTATUS)0xC0000005);
            if (ro) {
                CHECK(pNtAllocUuids((ULARGE_INTEGER *)ro, &r1, &s1, seed1) == (NTSTATUS)0xC0000005);
                CHECK(pNtAllocUuids(&t1, (ULONG *)ro, &s1, seed1) == (NTSTATUS)0xC0000005);
                CHECK(pNtAllocUuids(&t1, &r1, (ULONG *)ro, seed1) == (NTSTATUS)0xC0000005);
                CHECK(pNtAllocUuids(&t1, &r1, &s1, (UCHAR *)ro) == (NTSTATUS)0xC0000005);
            }
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                CHECK(pNtAllocUuids(&t1, &r1, &s1, (UCHAR *)guard) == (NTSTATUS)0x80000001);
            }
        }
        /* 3. NtCompareTokens & NtFilterToken (+ Zw*) */
        if (pNtCompareTokens && pZwCompareTokens && pNtFilterToken && pZwFilterToken) {
            HANDLE ptok = NULL, ptok_noq = NULL, ptok_nodup = NULL, dup = NULL, filt = NULL, lua_tok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) && ptok);
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &ptok_noq) && ptok_noq);
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ptok_nodup) && ptok_nodup);
            CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup) && dup);
            BOOLEAN eq = 0;
            CHECK(pNtCompareTokens((HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-4, &eq) == 0 && eq == TRUE);
            eq = 0;
            CHECK(pZwCompareTokens((HANDLE)(INT_PTR)-4, ptok, &eq) == 0 && eq == TRUE);
            eq = 0;
            CHECK(pNtCompareTokens(ptok, dup, &eq) == 0 && eq == TRUE);
            /* Pseudo-token -5 without impersonation -> STATUS_NO_TOKEN, with impersonation -> equal */
            CHECK(pNtCompareTokens((HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, &eq) == (NTSTATUS)0xC000007C);
            CHECK(ImpersonateSelf(SecurityImpersonation));
            eq = 0;
            CHECK(pNtCompareTokens((HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, &eq) == 0 && eq == TRUE);
            CHECK(pNtCompareTokens((HANDLE)(INT_PTR)-6, ptok, &eq) == 0 && eq == TRUE);
            RevertToSelf();
            /* Rights, bad handle, pseudo-handle mismatch, pointer probes */
            CHECK(pNtCompareTokens(ptok_noq, ptok, &eq) == (NTSTATUS)0xC0000022);
            CHECK(pNtCompareTokens(ptok, ptok_noq, &eq) == (NTSTATUS)0xC0000022);
            CHECK(pNtCompareTokens((HANDLE)(INT_PTR)-1, ptok, &eq) == (NTSTATUS)0xC0000024);
            CHECK(pNtCompareTokens(ptok, (HANDLE)(INT_PTR)-2, &eq) == (NTSTATUS)0xC0000024);
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            if (ev) { CHECK(pNtCompareTokens(ev, ptok, &eq) == (NTSTATUS)0xC0000024); }
            CHECK(pNtCompareTokens((HANDLE)(ULONG_PTR)0xDEAD0, ptok, &eq) == (NTSTATUS)0xC0000008);
            CHECK(pNtCompareTokens(ptok, ptok, NULL) == (NTSTATUS)0xC0000005);
            if (ro) CHECK(pNtCompareTokens(ptok, ptok, (BOOLEAN *)ro) == (NTSTATUS)0xC0000005);
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                CHECK(pNtCompareTokens(ptok, ptok, (BOOLEAN *)guard) == (NTSTATUS)0x80000001);
            }
            /* NtFilterToken with DISABLE_MAX_PRIVILEGE + RestrictedSids + SidsToDisable */
            BYTE ev_sid[64]; DWORD ev_len = sizeof ev_sid;
            CHECK(CreateWellKnownSid(WinWorldSid, NULL, ev_sid, &ev_len));
            struct { DWORD count; SID_AND_ATTRIBUTES g[1]; } rgrp;
            rgrp.count = 1; rgrp.g[0].Sid = ev_sid; rgrp.g[0].Attributes = 0;
            CHECK(pNtFilterToken((HANDLE)(INT_PTR)-4, 1 /* DISABLE_MAX_PRIVILEGE */, NULL, NULL, (PTOKEN_GROUPS)&rgrp, &filt) == 0 && filt);
            if (filt) {
                DWORD has_res = 0, rl = 0;
                CHECK(GetTokenInformation(filt, TokenHasRestrictions, &has_res, sizeof has_res, &rl) && has_res == 1);
                eq = 1;
                CHECK(pNtCompareTokens(ptok, filt, &eq) == 0 && eq == FALSE);
                BYTE rbuf[256]; DWORD rbl = 0;
                CHECK(GetTokenInformation(filt, TokenRestrictedSids, rbuf, sizeof rbuf, &rbl));
                TOKEN_GROUPS *tg = (TOKEN_GROUPS *)rbuf;
                CHECK(tg->GroupCount == 1 && EqualSid(tg->Groups[0].Sid, ev_sid));
                CloseHandle(filt);
            }
            /* ZwFilterToken with LUA_TOKEN (4) */
            CHECK(pZwFilterToken(ptok, 4 /* LUA_TOKEN */, NULL, NULL, NULL, &lua_tok) == 0 && lua_tok);
            if (lua_tok) {
                TOKEN_ELEVATION el = { 1 }; DWORD ell = 0;
                CHECK(GetTokenInformation(lua_tok, TokenElevation, &el, sizeof el, &ell) && el.TokenIsElevated == 0);
                CloseHandle(lua_tok);
            }
            /* L3 regression: NtFilterToken inherits ExistingTokenHandle's granted access mask */
            {
                HANDLE fdup_only = NULL;
                CHECK(pNtFilterToken(ptok_noq, 0, NULL, NULL, NULL, &fdup_only) == 0 && fdup_only);
                if (fdup_only) {
                    CHECK(pNtCompareTokens(fdup_only, ptok, &eq) == (NTSTATUS)0xC0000022);
                    CloseHandle(fdup_only);
                }
            }
            /* NtFilterToken errors: rights, pseudo-handles, invalid flags, invalid SID, bad/guard ptrs */
            HANDLE fbad = NULL;
            CHECK(pNtFilterToken(ptok_nodup, 0, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC0000022);
            CHECK(pNtFilterToken((HANDLE)(INT_PTR)-1, 0, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC0000024);
            CHECK(pNtFilterToken((HANDLE)(INT_PTR)-2, 0, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC0000024);
            CHECK(pNtFilterToken((HANDLE)(INT_PTR)-5, 0, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC000007C);
            if (ev) { CHECK(pNtFilterToken(ev, 0, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC0000024); CloseHandle(ev); }
            CHECK(pNtFilterToken(ptok, 0x100, NULL, NULL, NULL, &fbad) == (NTSTATUS)0xC000000D);
            CHECK(pNtFilterToken(ptok, 0, NULL, NULL, NULL, NULL) == (NTSTATUS)0xC0000005);
            if (ro) CHECK(pNtFilterToken(ptok, 0, NULL, NULL, NULL, (HANDLE *)ro) == (NTSTATUS)0xC0000005);
            if (noacc) {
                CHECK(pNtFilterToken(ptok, 0, (PTOKEN_GROUPS)noacc, NULL, NULL, &fbad) == (NTSTATUS)0xC0000005);
                CHECK(pNtFilterToken(ptok, 0, NULL, (PTOKEN_PRIVILEGES)noacc, NULL, &fbad) == (NTSTATUS)0xC0000005);
                CHECK(pNtFilterToken(ptok, 0, NULL, NULL, (PTOKEN_GROUPS)noacc, &fbad) == (NTSTATUS)0xC0000005);
                struct { DWORD count; SID_AND_ATTRIBUTES g[1]; } bad_inner;
                bad_inner.count = 1; bad_inner.g[0].Sid = noacc; bad_inner.g[0].Attributes = 0;
                CHECK(pNtFilterToken(ptok, 0, (PTOKEN_GROUPS)&bad_inner, NULL, NULL, &fbad) == (NTSTATUS)0xC0000005);
            }
            if (guard) {
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                CHECK(pNtFilterToken(ptok, 0, (PTOKEN_GROUPS)guard, NULL, NULL, &fbad) == (NTSTATUS)0x80000001);
            }
            BYTE bad_sid[12] = { 99, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
            struct { DWORD count; SID_AND_ATTRIBUTES g[1]; } bsid_grp;
            bsid_grp.count = 1; bsid_grp.g[0].Sid = bad_sid; bsid_grp.g[0].Attributes = 0;
            CHECK(pNtFilterToken(ptok, 0, NULL, NULL, (PTOKEN_GROUPS)&bsid_grp, &fbad) == (NTSTATUS)0xC0000078);
            CloseHandle(dup); CloseHandle(ptok_nodup); CloseHandle(ptok_noq); CloseHandle(ptok);
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
        if (guard) VirtualFree(guard, 0, MEM_RELEASE);
#ifdef _WIN64
        /* Direct x64 `syscall` dispatch for all 10 new Topic 382 syscalls (only when SUD is active; M4:
         * probe syscall 0x27 = Linux SYS_getpid (>0, read-only) vs Windows NtSetInformationFile(NULL...) (<0)) */
        {
            unsigned char *sm = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            CHECK(sm != NULL);
            if (sm) {
                unsigned char tpl[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
                #define MK_S382(i_, n_) ({ DWORD nn_ = (n_); unsigned char *pp_ = sm + (i_) * 32; \
                    memcpy(pp_, tpl, sizeof tpl); memcpy(pp_ + 4, &nn_, 4); \
                    FlushInstructionCache(GetCurrentProcess(), pp_, sizeof tpl); (void *)pp_; })
                NTSTATUS (WINAPI *s_probe)(HANDLE, void *, void *, ULONG, ULONG) = MK_S382(10, 0x0027);
                if (s_probe(NULL, NULL, NULL, 0, 0) < 0) {
                NTSTATUS (WINAPI *pTA)(void) = (void *)GetProcAddress(nt, "NtTestAlert");
                NTSTATUS (WINAPI *s_alert)(HANDLE) = MK_S382(0, 0x0070);
                CHECK(s_alert((HANDLE)(INT_PTR)-2) == 0 && pTA && pTA() == (NTSTATUS)0x00000101);
                NTSTATUS (WINAPI *s_luid)(LUID *) = MK_S382(1, 0x0073);
                LUID dl = { 0, 0 }; CHECK(s_luid(&dl) == 0 && (dl.LowPart || dl.HighPart));
                NTSTATUS (WINAPI *s_uuid)(ULARGE_INTEGER *, ULONG *, ULONG *, UCHAR *) = MK_S382(2, 0x0077);
                ULARGE_INTEGER ut = { 0 }; ULONG ur = 0, usq = 0; UCHAR usd[6] = { 0 };
                CHECK(s_uuid(&ut, &ur, &usq, usd) == 0 && ut.QuadPart > 0 && ur > 0);
                NTSTATUS (WINAPI *s_cmpobj)(HANDLE, HANDLE) = MK_S382(3, 0x009f);
                CHECK(s_cmpobj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-1) == 0);
                CHECK(s_cmpobj((HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2) == (NTSTATUS)0xC00001AC);
                NTSTATUS (WINAPI *s_cmptok)(HANDLE, HANDLE, BOOLEAN *) = MK_S382(4, 0x00a1);
                BOOLEAN eq = 0; CHECK(s_cmptok((HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-4, &eq) == 0 && eq == TRUE);
                NTSTATUS (WINAPI *s_contex)(CONTEXT *, void *) = MK_S382(5, 0x00a5);
                CHECK(s_contex(NULL, NULL) == (NTSTATUS)0xC0000005);
                NTSTATUS (WINAPI *s_del)(void *) = MK_S382(6, 0x00db);
                CHECK(s_del(NULL) == (NTSTATUS)0xC0000005);
                NTSTATUS (WINAPI *s_filt)(HANDLE, ULONG, void *, void *, void *, HANDLE *) = MK_S382(7, 0x00ed);
                HANDLE fh = NULL; CHECK(s_filt((HANDLE)(INT_PTR)-4, 1, NULL, NULL, NULL, &fh) == 0 && fh != NULL);
                if (fh) CloseHandle(fh);
                NTSTATUS (WINAPI *s_flushex)(HANDLE, ULONG, void *, ULONG, void *) = MK_S382(8, 0x00ef);
                struct { LONG st; ULONG_PTR info; } fio = { 0, 0 };
                CHECK(s_flushex((HANDLE)(INT_PTR)-1, 0, NULL, 0, &fio) == (NTSTATUS)0xC0000024);
                NTSTATUS (WINAPI *s_setkey)(HANDLE, ULONG, const void *, ULONG) = MK_S382(9, 0x01aa);
                ULONG dummy = 0; CHECK(s_setkey((HANDLE)(INT_PTR)-1, 1, &dummy, 4) == (NTSTATUS)0xC0000024);
                }
                #undef MK_S382
                VirtualFree(sm, 0, MEM_RELEASE);
            }
        }
#endif
    }
    /* Topic 388: RtlAddProcessTrustLabelAce */
    {
        typedef NTSTATUS (WINAPI *add_trust_t)(PACL, DWORD, DWORD, PSID, DWORD, DWORD);
        add_trust_t pAddTrust = (add_trust_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAddProcessTrustLabelAce");
        CHECK(pAddTrust != NULL);
        if (pAddTrust) {
            SID_IDENTIFIER_AUTHORITY trust_auth = { { 0, 0, 0, 0, 0, 19 } }; /* SECURITY_PROCESS_TRUST_AUTHORITY */
            PSID trust_sid = NULL;
            CHECK(AllocateAndInitializeSid(&trust_auth, 2, 512, 4096, 0, 0, 0, 0, 0, 0, &trust_sid));
            BYTE acl_buf[128];
            PACL acl = (PACL)acl_buf;
            CHECK(InitializeAcl(acl, sizeof acl_buf, ACL_REVISION));

            /* Invalid type / mask / sid / acl / revision */
            CHECK(pAddTrust(acl, ACL_REVISION, 0, trust_sid, 0x11, 0x1) == (NTSTATUS)0xC000000D);
            CHECK(pAddTrust(acl, ACL_REVISION, 0, trust_sid, 0x14, 0x01000000) == (NTSTATUS)0xC000000D);
            CHECK(pAddTrust(acl, ACL_REVISION, 0, NULL, 0x14, 0x1) == (NTSTATUS)0xC0000078);
            CHECK(pAddTrust(NULL, ACL_REVISION, 0, trust_sid, 0x14, 0x1) == (NTSTATUS)0xC0000077);
            CHECK(pAddTrust(acl, 1, 0, trust_sid, 0x14, 0x1) == (NTSTATUS)0xC0000059);
            CHECK(pAddTrust(acl, 5, 0, trust_sid, 0x14, 0x1) == (NTSTATUS)0xC0000059);
            CHECK(acl->AceCount == 0);

            /* Valid append */
            CHECK(pAddTrust(acl, ACL_REVISION, 0x03, trust_sid, 0x14, 0x00100001) == 0);
            CHECK(acl->AceCount == 1 && acl->AclRevision == ACL_REVISION);
            void *ace_ptr = NULL;
            CHECK(GetAce(acl, 0, &ace_ptr) && ace_ptr != NULL);
            if (ace_ptr) {
                BYTE *a = (BYTE *)ace_ptr;
                WORD sz = 0; DWORD mask = 0;
                memcpy(&sz, a + 2, 2); memcpy(&mask, a + 4, 4);
                CHECK(a[0] == 0x14 && a[1] == 0x03 && sz == 8 + GetLengthSid(trust_sid) && mask == 0x00100001);
                CHECK(EqualSid(a + 8, trust_sid));
            }
            /* Higher revision raises ACL revision */
            CHECK(pAddTrust(acl, ACL_REVISION_DS, 0, trust_sid, 0x14, 0x00000001) == 0);
            CHECK(acl->AceCount == 2 && acl->AclRevision == ACL_REVISION_DS);

            /* Insufficient ACL capacity -> STATUS_ALLOTTED_SPACE_EXCEEDED */
            BYTE small_buf[16];
            PACL small_acl = (PACL)small_buf;
            CHECK(InitializeAcl(small_acl, sizeof small_buf, ACL_REVISION));
            CHECK(pAddTrust(small_acl, ACL_REVISION, 0, trust_sid, 0x14, 0x1) == (NTSTATUS)0xC0000099);

            FreeSid(trust_sid);
        }
    }
    /* Topic 398: advapi32 LsaAddAccountRights / LsaRemoveAccountRights / LsaEnumerateAccountRights */
    if (uac) {
        /* H43-SNI-02: unelevated UAC caller is denied admin LSA policy rights; read/lookup succeeds (Win11) */
        LSA_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        LSA_HANDLE pol = (LSA_HANDLE)(ULONG_PTR)0xdeadbeef;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &pol) == (NTSTATUS)0xC0000022 && pol == NULL);
        CHECK(LsaOpenPolicy(NULL, &oa, GENERIC_ALL, &pol) == (NTSTATUS)0xC0000022 && pol == NULL);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_CREATE_ACCOUNT, &pol) == (NTSTATUS)0xC0000022 && pol == NULL);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &pol) == 0 && pol != NULL);
        if (pol) CHECK(LsaClose(pol) == 0);
        pol = NULL;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES, &pol) == 0 && pol != NULL);
        if (pol) {
            SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
            PSID test_sid = NULL;
            CHECK(AllocateAndInitializeSid(&nt_auth, 5, 21, 398000001, 398000002, 398000003, 1099, 0, 0, 0, &test_sid));
            static WCHAR r1[] = L"SeServiceLogonRight";
            LSA_UNICODE_STRING add1 = { (USHORT)(wcslen(r1) * sizeof(WCHAR)), (USHORT)((wcslen(r1) + 1) * sizeof(WCHAR)), r1 };
            CHECK(LsaAddAccountRights(pol, test_sid, &add1, 1) == (NTSTATUS)0xC0000022);
            CHECK(LsaRemoveAccountRights(pol, test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000022);
            FreeSid(test_sid);
            CHECK(LsaClose(pol) == 0);
        }
    } else {
        LSA_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        LSA_HANDLE pol = NULL;
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_ALL_ACCESS, &pol) == 0 && pol != NULL);

        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID test_sid = NULL;
        CHECK(AllocateAndInitializeSid(&nt_auth, 5, 21, 398000001, 398000002, 398000003, 1099, 0, 0, 0, &test_sid));

        /* Clean slate in case a prior run left state */
        LsaRemoveAccountRights(pol, test_sid, TRUE, NULL, 0);

        /* Fresh SID has no rights -> STATUS_OBJECT_NAME_NOT_FOUND, outputs zeroed */
        PLSA_UNICODE_STRING out_rights = (PLSA_UNICODE_STRING)(ULONG_PTR)0xdeadbeef;
        ULONG out_count = 0xcafecafe;
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == (NTSTATUS)0xC0000034);
        CHECK(out_rights == NULL && out_count == 0);

        /* Add 2 rights */
        LSA_UNICODE_STRING add2[2];
        static WCHAR r1[] = L"SeServiceLogonRight";
        static WCHAR r2[] = L"SeBatchLogonRight";
        static WCHAR r1_dup[] = L"seservicelogonright";
        static WCHAR r3[] = L"SeDenyInteractiveLogonRight";
        add2[0].Buffer = r1; add2[0].Length = (USHORT)(wcslen(r1) * sizeof(WCHAR)); add2[0].MaximumLength = add2[0].Length + sizeof(WCHAR);
        add2[1].Buffer = r2; add2[1].Length = (USHORT)(wcslen(r2) * sizeof(WCHAR)); add2[1].MaximumLength = add2[1].Length + sizeof(WCHAR);
        CHECK(LsaAddAccountRights(pol, test_sid, add2, 2) == 0);

        /* Enumerate & verify both rights, then LsaFreeMemory */
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == 0 && out_rights != NULL && out_count == 2);
        if (out_rights && out_count == 2) {
            CHECK(out_rights[0].Length == add2[0].Length && !_wcsnicmp(out_rights[0].Buffer, r1, wcslen(r1)));
            CHECK(out_rights[1].Length == add2[1].Length && !_wcsnicmp(out_rights[1].Buffer, r2, wcslen(r2)));
            CHECK(LsaFreeMemory(out_rights) == 0);
        }

        /* Case-insensitive duplicate add is idempotent; new right is appended */
        LSA_UNICODE_STRING add_dup[2];
        add_dup[0].Buffer = r1_dup; add_dup[0].Length = (USHORT)(wcslen(r1_dup) * sizeof(WCHAR)); add_dup[0].MaximumLength = add_dup[0].Length + sizeof(WCHAR);
        add_dup[1].Buffer = r3;     add_dup[1].Length = (USHORT)(wcslen(r3) * sizeof(WCHAR));     add_dup[1].MaximumLength = add_dup[1].Length + sizeof(WCHAR);
        CHECK(LsaAddAccountRights(pol, test_sid, add_dup, 2) == 0);
        out_rights = NULL; out_count = 0;
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == 0 && out_count == 3);
        if (out_rights) CHECK(LsaFreeMemory(out_rights) == 0);

        /* Remove single right (case-insensitive) */
        static WCHAR r2_up[] = L"SEBATCHLOGONRIGHT";
        LSA_UNICODE_STRING rm1 = { (USHORT)(wcslen(r2_up) * sizeof(WCHAR)), (USHORT)((wcslen(r2_up) + 1) * sizeof(WCHAR)), r2_up };
        CHECK(LsaRemoveAccountRights(pol, test_sid, FALSE, &rm1, 1) == 0);
        out_rights = NULL; out_count = 0;
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == 0 && out_count == 2);
        if (out_rights) {
            int found_r2 = 0;
            for (ULONG i = 0; i < out_count; i++)
                if (out_rights[i].Length == rm1.Length && !_wcsnicmp(out_rights[i].Buffer, r2, wcslen(r2))) found_r2 = 1;
            CHECK(!found_r2);
            CHECK(LsaFreeMemory(out_rights) == 0);
        }

        /* Remove all rights (AllRights = TRUE, NULL UserRights, 0 count) */
        CHECK(LsaRemoveAccountRights(pol, test_sid, TRUE, NULL, 0) == 0);
        out_rights = (PLSA_UNICODE_STRING)(ULONG_PTR)0xdeadbeef; out_count = 99;
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == (NTSTATUS)0xC0000034);
        CHECK(out_rights == NULL && out_count == 0);
        CHECK(LsaRemoveAccountRights(pol, test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000034);

        /* Error paths: invalid SID, invalid UserRights, invalid handle */
        BYTE bad_sid[12] = { 99, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0 };
        CHECK(LsaAddAccountRights(pol, NULL, add2, 1) == (NTSTATUS)0xC000000D);
        CHECK(LsaAddAccountRights(pol, bad_sid, add2, 1) == (NTSTATUS)0xC000000D);
        CHECK(LsaAddAccountRights(pol, test_sid, NULL, 1) == (NTSTATUS)0xC000000D);
        CHECK(LsaAddAccountRights(pol, test_sid, add2, 0) == (NTSTATUS)0xC000000D);
        LSA_UNICODE_STRING bad_str = { 3, 4, r1 }; /* odd Length */
        CHECK(LsaAddAccountRights(pol, test_sid, &bad_str, 1) == (NTSTATUS)0xC000000D);
        LSA_UNICODE_STRING bad_maxlen = { 8, 6, r1 }; /* Length > MaximumLength */
        CHECK(LsaAddAccountRights(pol, test_sid, &bad_maxlen, 1) == (NTSTATUS)0xC000000D);
        static WCHAR r_emb_nul[] = L"SeFoo\0Bar";
        LSA_UNICODE_STRING bad_nul = { 9 * sizeof(WCHAR), 10 * sizeof(WCHAR), r_emb_nul };
        CHECK(LsaAddAccountRights(pol, test_sid, &bad_nul, 1) == (NTSTATUS)0xC000000D);
        CHECK(LsaRemoveAccountRights(pol, test_sid, FALSE, NULL, 0) == (NTSTATUS)0xC000000D);
        CHECK(LsaEnumerateAccountRights(pol, bad_sid, &out_rights, &out_count) == (NTSTATUS)0xC000000D);
        CHECK(LsaEnumerateAccountRights(pol, test_sid, NULL, &out_count) == (NTSTATUS)0xC000000D);
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, NULL) == (NTSTATUS)0xC000000D);

        /* Review H2 + L3: LsaOpenPolicy ObjectAttributes validation & DesiredAccess enforcement */
        LSA_HANDLE pol_ro = NULL, pol_lookup = NULL, pol_gen = NULL;
        CHECK(LsaOpenPolicy(NULL, NULL, POLICY_ALL_ACCESS, &pol_ro) == (NTSTATUS)0xC000000D);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &pol_ro) == 0 && pol_ro != NULL);
        CHECK(LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES, &pol_lookup) == 0 && pol_lookup != NULL);
        CHECK(LsaOpenPolicy(NULL, &oa, GENERIC_ALL, &pol_gen) == 0 && pol_gen != NULL);

        /* Read-only / 0-right policy handle denied on Enumerate, Add, and Remove */
        CHECK(LsaEnumerateAccountRights(pol_ro, test_sid, &out_rights, &out_count) == (NTSTATUS)0xC0000022);
        CHECK(LsaAddAccountRights(pol_ro, test_sid, add2, 1) == (NTSTATUS)0xC0000022);
        CHECK(LsaRemoveAccountRights(pol_ro, test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000022);

        /* POLICY_LOOKUP_NAMES without POLICY_CREATE_ACCOUNT: denied when creating a new account,
         * allowed once account exists (enumerate, append, remove) */
        CHECK(LsaAddAccountRights(pol_lookup, test_sid, add2, 1) == (NTSTATUS)0xC0000022);
        CHECK(LsaAddAccountRights(pol_gen, test_sid, add2, 1) == 0);
        CHECK(LsaEnumerateAccountRights(pol_lookup, test_sid, &out_rights, &out_count) == 0 && out_count == 1);
        if (out_rights) CHECK(LsaFreeMemory(out_rights) == 0);
        CHECK(LsaAddAccountRights(pol_lookup, test_sid, &add2[1], 1) == 0);
        CHECK(LsaRemoveAccountRights(pol_lookup, test_sid, TRUE, NULL, 0) == 0);

        CHECK(LsaClose(pol_ro) == 0);
        CHECK(LsaClose(pol_lookup) == 0);
        CHECK(LsaClose(pol_gen) == 0);

        /* Invalid & closed policy handles */
        CHECK(LsaAddAccountRights(NULL, test_sid, add2, 1) == (NTSTATUS)0xC0000008);
        CHECK(LsaRemoveAccountRights(GetCurrentProcess(), test_sid, TRUE, NULL, 0) == (NTSTATUS)0xC0000008);
        CHECK(LsaEnumerateAccountRights((LSA_HANDLE)(ULONG_PTR)0xdeadbeef, test_sid, &out_rights, &out_count) == (NTSTATUS)0xC0000008);
        CHECK(LsaClose(pol) == 0);
        CHECK(LsaClose(pol) == (NTSTATUS)0xC0000008);
        CHECK(LsaAddAccountRights(pol, test_sid, add2, 1) == (NTSTATUS)0xC0000008);
        CHECK(LsaEnumerateAccountRights(pol, test_sid, &out_rights, &out_count) == (NTSTATUS)0xC0000008);

        FreeSid(test_sid);
    }
    test_imagehlp_integrity();
    test_secur32_lsa_sspi();
    if (!fails) printf("SECURITY OK\n");
    return fails;
}
