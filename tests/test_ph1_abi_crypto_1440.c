/* Regression test for PH1-ABI-10 (crypto) & SIB-PH1-ALC-04:
 *  - BCrypt multi-hash atomic table init (including pre-init invalid handle & concurrent first-use)
 *  - BCryptCreateHash / BCryptEncrypt / BCryptDecrypt / BCryptSetProperty (TT_NOSP + WINAPI inner helpers)
 *  - SystemFunction040/041 / CryptProtectMemory/UnprotectMemory cached scope subkeys (0/1/2/4),
 *    lazy 3DES init, high-water cleanse (8 B, 16 B, >2048 B), and TLS EVP_CIPHER_CTX reuse
 *  - SslProtectSessionTicket / SslUnprotectSessionTicket TLS EVP_CIPHER_CTX reuse across AES-CBC,
 *    3DES-CBC, AES-GCM enc/dec, bad-tag/wrong-key drop+ERR_clear_error recovery, and thread-exit dtor
 *  - CryptProtectData / CryptUnprotectData dpapi_gcm_feed_guest high-water cleanse (0 B, 16 B, >8 KiB)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG (WINAPI *pfn_SysFunc040)(void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_SysFunc041)(void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_BCryptCreateMultiHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, ULONG, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef LONG (WINAPI *pfn_BCryptProcessMultiOps)(BCRYPT_HASH_HANDLE, ULONG, void *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_SslOpenProvider)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_SslFreeObject)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_SslDeriveTicketKey)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_SslProtectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_SslUnprotectTicket)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

typedef struct {
    ULONG iHash;
    ULONG hashOperation;
    BYTE *pbBuffer;
    ULONG cbBuffer;
} MULTI_HASH_OP;

#define BCRYPT_OPERATION_TYPE_HASH_ 1u
#define BCRYPT_HASH_OP_DATA_        1u
#define BCRYPT_HASH_OP_FINISH_      2u

static pfn_BCryptCreateMultiHash g_fnCreateMulti;
static pfn_BCryptProcessMultiOps g_fnProcMulti;
static pfn_SysFunc040 g_sf040;
static pfn_SysFunc041 g_sf041;
static pfn_SslOpenProvider g_sslOpen;
static pfn_SslFreeObject g_sslFree;
static pfn_SslDeriveTicketKey g_sslDerive;
static pfn_SslProtectTicket g_sslProt;
static pfn_SslUnprotectTicket g_sslUnprot;

static HANDLE g_start_evt;
static volatile LONG g_mh_thread_fail = 0;

static void compute_ref_sha256(const BYTE *data, ULONG len, BYTE out[32])
{
    BCRYPT_HASH_HANDLE h = NULL;
    NTSTATUS st = BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &h, NULL, 0, NULL, 0, 0);
    CHECK(st == 0 && h != NULL, "ref BCryptCreateHash st=0x%lx", (unsigned long)st);
    if (st == 0 && h) {
        st = BCryptHashData(h, (PUCHAR)data, len, 0);
        CHECK(st == 0, "ref BCryptHashData st=0x%lx", (unsigned long)st);
        st = BCryptFinishHash(h, out, 32, 0);
        CHECK(st == 0, "ref BCryptFinishHash st=0x%lx", (unsigned long)st);
        BCryptDestroyHash(h);
    }
}

static DWORD WINAPI multihash_race_worker(LPVOID arg)
{
    DWORD idx = (DWORD)(uintptr_t)arg;
    WaitForSingleObject(g_start_evt, 5000);

    BYTE msg0[64];
    BYTE msg1[3000];
    for (size_t i = 0; i < sizeof(msg0); i++) msg0[i] = (BYTE)(idx * 17 + i);
    for (size_t i = 0; i < sizeof(msg1); i++) msg1[i] = (BYTE)(idx * 31 + i * 3);

    BYTE ref0[32], ref1[32];
    compute_ref_sha256(msg0, sizeof(msg0), ref0);
    compute_ref_sha256(msg1, sizeof(msg1), ref1);

    for (int iter = 0; iter < 8; iter++) {
        BCRYPT_HASH_HANDLE mh = NULL;
        LONG st = g_fnCreateMulti(BCRYPT_SHA256_ALG_HANDLE, &mh, 2, NULL, 0, NULL, 0, 0);
        if (st != 0 || !mh) {
            InterlockedIncrement(&g_mh_thread_fail);
            return 1;
        }
        BYTE dig0[32] = {0}, dig1[32] = {0};
        MULTI_HASH_OP ops[4] = {
            { 0, BCRYPT_HASH_OP_DATA_,   msg0, (ULONG)sizeof(msg0) },
            { 1, BCRYPT_HASH_OP_DATA_,   msg1, (ULONG)sizeof(msg1) },
            { 0, BCRYPT_HASH_OP_FINISH_, dig0, 32 },
            { 1, BCRYPT_HASH_OP_FINISH_, dig1, 32 },
        };
        st = g_fnProcMulti(mh, BCRYPT_OPERATION_TYPE_HASH_, ops, (ULONG)sizeof(ops), 0);
        if (st != 0 || memcmp(dig0, ref0, 32) != 0 || memcmp(dig1, ref1, 32) != 0)
            InterlockedIncrement(&g_mh_thread_fail);

        NTSTATUS dst = BCryptDestroyHash(mh);
        if (dst != 0) InterlockedIncrement(&g_mh_thread_fail);
        /* Double destroy must return STATUS_INVALID_HANDLE */
        if (BCryptDestroyHash(mh) != (NTSTATUS)0xC0000008L)
            InterlockedIncrement(&g_mh_thread_fail);
    }
    return 0;
}

static void test_multihash_atomic_init(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary(bcrypt.dll)");
    if (!bc) return;
    g_fnCreateMulti = (pfn_BCryptCreateMultiHash)(void *)GetProcAddress(bc, "BCryptCreateMultiHash");
    g_fnProcMulti   = (pfn_BCryptProcessMultiOps)(void *)GetProcAddress(bc, "BCryptProcessMultiOperations");
    CHECK(g_fnCreateMulti && g_fnProcMulti, "BCrypt multi-hash exports");
    if (!g_fnCreateMulti || !g_fnProcMulti) return;

    /* Before any multi-hash is ever created, mh_table_ptr is NULL:
     * invalid multi-hash handle (low bits == 2) must cleanly return STATUS_INVALID_HANDLE. */
    void *bogus_mh = (void *)(uintptr_t)0x12346u;
    CHECK(BCryptDestroyHash(bogus_mh) == (NTSTATUS)0xC0000008L,
          "pre-init BCryptDestroyHash(bogus_mh)");
    MULTI_HASH_OP dummy_op = { 0, BCRYPT_HASH_OP_DATA_, NULL, 0 };
    CHECK(g_fnProcMulti(bogus_mh, BCRYPT_OPERATION_TYPE_HASH_, &dummy_op, sizeof(dummy_op), 0) == (LONG)0xC0000008L,
          "pre-init BCryptProcessMultiOperations(bogus_mh)");

    /* Race 6 threads on first mh_table_init_cold() */
    g_start_evt = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[6];
    for (int i = 0; i < 6; i++)
        th[i] = CreateThread(NULL, 0, multihash_race_worker, (LPVOID)(uintptr_t)(i + 1), 0, NULL);
    SetEvent(g_start_evt);
    WaitForMultipleObjects(6, th, TRUE, 15000);
    for (int i = 0; i < 6; i++) CloseHandle(th[i]);
    CloseHandle(g_start_evt);
    CHECK(g_mh_thread_fail == 0, "multihash concurrent init failures=%ld", (long)g_mh_thread_fail);
}

static void test_bcrypt_abi_paths(void)
{
    /* Invalid handle & error paths (0-spill fast paths) */
    BCRYPT_HASH_HANDLE hh = (BCRYPT_HASH_HANDLE)(uintptr_t)0xdead;
    CHECK(BCryptCreateHash((BCRYPT_ALG_HANDLE)(uintptr_t)0x1234, &hh, NULL, 0, NULL, 0, 0) == (NTSTATUS)0xC0000008L && hh == NULL,
          "BCryptCreateHash invalid alg clears out");
    CHECK(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, NULL, NULL, 0, NULL, 0, 0) == (NTSTATUS)0xC000000DL,
          "BCryptCreateHash NULL out");

    /* BCryptSetProperty: pseudo-handle must return STATUS_ACCESS_DENIED, bad flags STATUS_INVALID_PARAMETER */
    WCHAR cbc[] = L"ChainingModeCBC";
    CHECK(BCryptSetProperty(BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_CHAINING_MODE, (PUCHAR)cbc, sizeof(cbc), 0) == (NTSTATUS)0xC0000022L,
          "BCryptSetProperty pseudo-handle ACCESS_DENIED");
    CHECK(BCryptSetProperty(BCRYPT_AES_CBC_ALG_HANDLE, BCRYPT_CHAINING_MODE, (PUCHAR)cbc, sizeof(cbc), 1) == (NTSTATUS)0xC000000DL,
          "BCryptSetProperty bad flags");

    /* Opened AES algorithm -> BCryptSetProperty -> BCryptGenerateSymmetricKey -> BCryptEncrypt/Decrypt */
    BCRYPT_ALG_HANDLE aes_alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&aes_alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 && aes_alg != NULL,
          "BCryptOpenAlgorithmProvider(AES)");
    if (aes_alg) {
        CHECK(BCryptSetProperty(aes_alg, BCRYPT_CHAINING_MODE, (PUCHAR)cbc, sizeof(cbc), 0) == 0,
              "BCryptSetProperty(CBC)");
        BYTE key_bytes[32];
        for (int i = 0; i < 32; i++) key_bytes[i] = (BYTE)(0xA0 + i);
        BCRYPT_KEY_HANDLE kh = NULL;
        CHECK(BCryptGenerateSymmetricKey(aes_alg, &kh, NULL, 0, key_bytes, sizeof(key_bytes), 0) == 0 && kh != NULL,
              "BCryptGenerateSymmetricKey");
        if (kh) {
            BYTE pt[48], ct[64], dec[64], iv_enc[16], iv_dec[16];
            for (int i = 0; i < 48; i++) pt[i] = (BYTE)(i ^ 0x5A);
            for (int i = 0; i < 16; i++) iv_enc[i] = iv_dec[i] = (BYTE)(0x10 + i);
            ULONG cb = 0;
            CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, iv_enc, sizeof(iv_enc), ct, sizeof(ct), &cb, 0) == 0 && cb == sizeof(pt),
                  "BCryptEncrypt AES-CBC cb=%lu", (unsigned long)cb);
            CHECK(memcmp(ct, pt, sizeof(pt)) != 0, "BCryptEncrypt altered data");
            ULONG dcb = 0;
            CHECK(BCryptDecrypt(kh, ct, cb, NULL, iv_dec, sizeof(iv_dec), dec, sizeof(dec), &dcb, 0) == 0 && dcb == sizeof(pt),
                  "BCryptDecrypt AES-CBC dcb=%lu", (unsigned long)dcb);
            CHECK(memcmp(dec, pt, sizeof(pt)) == 0, "BCryptDecrypt AES-CBC roundtrip");

            /* Bad handle / NULL pcbResult */
            CHECK(BCryptEncrypt((BCRYPT_KEY_HANDLE)(uintptr_t)0x1234, pt, 16, NULL, NULL, 0, ct, 16, &cb, 0) == (NTSTATUS)0xC0000008L,
                  "BCryptEncrypt invalid handle");
            CHECK(BCryptDecrypt(kh, ct, 16, NULL, NULL, 0, dec, 16, NULL, 0) == (NTSTATUS)0xC000000DL,
                  "BCryptDecrypt NULL res");
            BCryptDestroyKey(kh);
        }
        BCryptCloseAlgorithmProvider(aes_alg, 0);
    }

    /* Asymmetric RSA path through bcrypt_crypt_ms -> rsa_crypt_ms */
    BCRYPT_ALG_HANDLE rsa_alg = NULL;
    if (BCryptOpenAlgorithmProvider(&rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 && rsa_alg) {
        BCRYPT_KEY_HANDLE rk = NULL;
        if (BCryptGenerateKeyPair(rsa_alg, &rk, 1024, 0) == 0 && rk) {
            CHECK(BCryptFinalizeKeyPair(rk, 0) == 0, "BCryptFinalizeKeyPair(RSA-1024)");
            BYTE msg[16] = "rsa-abi-test-01";
            BYTE enc[256], dec[256];
            ULONG ecb = 0, dcb = 0;
            CHECK(BCryptEncrypt(rk, msg, sizeof(msg), NULL, NULL, 0, enc, sizeof(enc), &ecb, BCRYPT_PAD_PKCS1) == 0 && ecb == 128,
                  "BCryptEncrypt RSA ecb=%lu", (unsigned long)ecb);
            CHECK(BCryptDecrypt(rk, enc, ecb, NULL, NULL, 0, dec, sizeof(dec), &dcb, BCRYPT_PAD_PKCS1) == 0 &&
                  dcb == sizeof(msg) && memcmp(dec, msg, sizeof(msg)) == 0,
                  "BCryptDecrypt RSA roundtrip dcb=%lu", (unsigned long)dcb);
            BCryptDestroyKey(rk);
        }
        BCryptCloseAlgorithmProvider(rsa_alg, 0);
    }
}

static volatile LONG g_tls_thread_fail = 0;

static DWORD WINAPI tls_ctx_mix_worker(LPVOID arg)
{
    DWORD tid_idx = (DWORD)(uintptr_t)arg;
    ULONG_PTR prov = 0, k1 = 0, k2 = 0;
    BYTE seed1[16], seed2[16];
    for (int i = 0; i < 16; i++) { seed1[i] = (BYTE)(tid_idx + i); seed2[i] = (BYTE)(tid_idx + 0x80 + i); }

    if (g_sslOpen(&prov, NULL, 0) != 0 || !prov) { InterlockedIncrement(&g_tls_thread_fail); return 1; }
    if (g_sslDerive(prov, &k1, seed1, sizeof(seed1), 0) != 0 || !k1 ||
        g_sslDerive(prov, &k2, seed2, sizeof(seed2), 0) != 0 || !k2) {
        InterlockedIncrement(&g_tls_thread_fail);
        if (k1) g_sslFree(k1, 0);
        if (k2) g_sslFree(k2, 0);
        g_sslFree(prov, 0);
        return 1;
    }

    static const ULONG scopes[4] = { 0, 1, 2, 4 };
    for (int iter = 0; iter < 6; iter++) {
        /* 1. AES-256-CBC (16 B) */
        BYTE b16[16], b16_orig[16];
        for (int i = 0; i < 16; i++) b16[i] = b16_orig[i] = (BYTE)(tid_idx * 7 + iter + i);
        ULONG sc = scopes[iter & 3];
        if (g_sf040(b16, 16, sc) != 0 || memcmp(b16, b16_orig, 16) == 0) InterlockedIncrement(&g_tls_thread_fail);

        /* 2. Switch TLS EVP_CIPHER_CTX to AES-256-GCM encrypt (SslProtectSessionTicket) */
        BYTE ticket[40], prot[128], plain[128];
        for (int i = 0; i < 40; i++) ticket[i] = (BYTE)(0x30 + iter + i);
        DWORD pcb = 0, ucb = 0;
        if (g_sslProt(prov, k1, ticket, sizeof(ticket), prot, sizeof(prot), &pcb, 0) != 0 || pcb != sizeof(ticket) + 28)
            InterlockedIncrement(&g_tls_thread_fail);

        /* 3. Switch TLS EVP_CIPHER_CTX to 3DES-CBC (8 B) */
        BYTE b8[8], b8_orig[8];
        for (int i = 0; i < 8; i++) b8[i] = b8_orig[i] = (BYTE)(0xC0 + iter + i);
        if (g_sf040(b8, 8, sc) != 0 || memcmp(b8, b8_orig, 8) == 0) InterlockedIncrement(&g_tls_thread_fail);

        /* 4. Force OpenSSL GCM tag error (bad tag -> tls_cipher_ctx_drop + ERR_clear_error) */
        BYTE bad[128];
        memcpy(bad, prot, pcb);
        bad[pcb - 1] ^= 0x55;
        if (g_sslUnprot(prov, k1, bad, pcb, plain, sizeof(plain), &ucb, 0) != (LONG)0x80090005L)
            InterlockedIncrement(&g_tls_thread_fail);

        /* 5. Immediately recover on fresh TLS EVP_CIPHER_CTX: wrong key error, then valid decrypt */
        if (g_sslUnprot(prov, k2, prot, pcb, plain, sizeof(plain), &ucb, 0) != (LONG)0x80090005L)
            InterlockedIncrement(&g_tls_thread_fail);

        memset(plain, 0, sizeof(plain));
        if (g_sslUnprot(prov, k1, prot, pcb, plain, sizeof(plain), &ucb, 0) != 0 ||
            ucb != sizeof(ticket) || memcmp(plain, ticket, sizeof(ticket)) != 0)
            InterlockedIncrement(&g_tls_thread_fail);

        /* 6. Decrypt 3DES (8 B) and AES (16 B) back */
        if (g_sf041(b8, 8, sc) != 0 || memcmp(b8, b8_orig, 8) != 0) InterlockedIncrement(&g_tls_thread_fail);
        if (g_sf041(b16, 16, sc) != 0 || memcmp(b16, b16_orig, 16) != 0) InterlockedIncrement(&g_tls_thread_fail);
    }

    /* Leave TLS ctx populated on even threads and dropped (NULL) on odd threads before thread exit */
    if (tid_idx & 1) {
        BYTE dummy_ct[32] = {0}, dummy_pt[32];
        DWORD ucb = 0;
        g_sslUnprot(prov, k1, dummy_ct, sizeof(dummy_ct), dummy_pt, sizeof(dummy_pt), &ucb, 0);
    }

    g_sslFree(k1, 0);
    g_sslFree(k2, 0);
    g_sslFree(prov, 0);
    return 0;
}

static void test_mem_crypt_and_ssl_tls_ctx(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE nc  = LoadLibraryA("ncrypt.dll");
    CHECK(adv != NULL && nc != NULL, "LoadLibrary(advapi32, ncrypt)");
    if (!adv || !nc) return;

    g_sf040     = (pfn_SysFunc040)(void *)GetProcAddress(adv, "SystemFunction040");
    g_sf041     = (pfn_SysFunc041)(void *)GetProcAddress(adv, "SystemFunction041");
    g_sslOpen   = (pfn_SslOpenProvider)(void *)GetProcAddress(nc, "SslOpenProvider");
    g_sslFree   = (pfn_SslFreeObject)(void *)GetProcAddress(nc, "SslFreeObject");
    g_sslDerive = (pfn_SslDeriveTicketKey)(void *)GetProcAddress(nc, "SslDeriveSessionTicketKey");
    g_sslProt   = (pfn_SslProtectTicket)(void *)GetProcAddress(nc, "SslProtectSessionTicket");
    g_sslUnprot = (pfn_SslUnprotectTicket)(void *)GetProcAddress(nc, "SslUnprotectSessionTicket");
    CHECK(g_sf040 && g_sf041 && g_sslOpen && g_sslFree && g_sslDerive && g_sslProt && g_sslUnprot,
          "SystemFunction040/041 & Ssl* exports");
    if (!g_sf040 || !g_sf041 || !g_sslOpen || !g_sslFree || !g_sslDerive || !g_sslProt || !g_sslUnprot) return;

    /* 1. All 4 scopes cached subkeys: distinct ciphertexts, deterministic repeat, multi-size (8, 16, 2048, 2056, 4112) */
    static const ULONG scopes[4] = { 0, 1, 2, 4 };
    static const ULONG sizes[5] = { 8, 16, 2048, 2056, 4112 };
    BYTE scope_ct16[4][16];
    BYTE base16[16];
    for (int i = 0; i < 16; i++) base16[i] = (BYTE)(0x41 + i);

    for (int s = 0; s < 4; s++) {
        for (int z = 0; z < 5; z++) {
            ULONG n = sizes[z];
            BYTE *buf = (BYTE *)malloc(n);
            BYTE *orig = (BYTE *)malloc(n);
            BYTE *ct_first = (BYTE *)malloc(n);
            CHECK(buf && orig && ct_first, "malloc %lu", (unsigned long)n);
            for (ULONG i = 0; i < n; i++) orig[i] = (BYTE)((i * 37 + s * 13 + z) & 0xFF);
            memcpy(buf, orig, n);

            CHECK(g_sf040(buf, n, scopes[s]) == 0, "sf040 scope=%lu len=%lu", (unsigned long)scopes[s], (unsigned long)n);
            CHECK(memcmp(buf, orig, n) != 0, "sf040 changed data scope=%lu len=%lu", (unsigned long)scopes[s], (unsigned long)n);
            memcpy(ct_first, buf, n);
            CHECK(g_sf041(buf, n, scopes[s]) == 0 && memcmp(buf, orig, n) == 0,
                  "sf041 roundtrip scope=%lu len=%lu", (unsigned long)scopes[s], (unsigned long)n);

            /* Second call uses cached scope key & TLS ctx and must produce identical ciphertext */
            CHECK(g_sf040(buf, n, scopes[s]) == 0 && memcmp(buf, ct_first, n) == 0,
                  "sf040 cached deterministic scope=%lu len=%lu", (unsigned long)scopes[s], (unsigned long)n);
            CHECK(g_sf041(buf, n, scopes[s]) == 0 && memcmp(buf, orig, n) == 0,
                  "sf041 cached roundtrip scope=%lu len=%lu", (unsigned long)scopes[s], (unsigned long)n);

            free(buf); free(orig); free(ct_first);
        }
        memcpy(scope_ct16[s], base16, 16);
        CHECK(g_sf040(scope_ct16[s], 16, scopes[s]) == 0, "scope_ct16 sf040 s=%d", s);
    }
    for (int a = 0; a < 4; a++) {
        for (int b = a + 1; b < 4; b++) {
            CHECK(memcmp(scope_ct16[a], scope_ct16[b], 16) != 0,
                  "distinct cached subkeys for scopes %lu vs %lu", (unsigned long)scopes[a], (unsigned long)scopes[b]);
        }
    }

    /* CryptProtectMemory / CryptUnprotectMemory roundtrip for all scopes */
    for (int s = 0; s < 4; s++) {
        BYTE mem[32], orig[32];
        for (int i = 0; i < 32; i++) mem[i] = orig[i] = (BYTE)(0x90 + s + i);
        CHECK(CryptProtectMemory(mem, sizeof(mem), scopes[s]), "CryptProtectMemory scope=%lu", (unsigned long)scopes[s]);
        CHECK(memcmp(mem, orig, sizeof(mem)) != 0, "CryptProtectMemory mutated");
        CHECK(CryptUnprotectMemory(mem, sizeof(mem), scopes[s]) && memcmp(mem, orig, sizeof(mem)) == 0,
              "CryptUnprotectMemory scope=%lu", (unsigned long)scopes[s]);
    }

    /* Error cases must not corrupt TLS ctx */
    BYTE tmp16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    CHECK(g_sf040(tmp16, 16, 3) == (LONG)0xC000000DL, "sf040 bad flag");
    CHECK(g_sf040(tmp16, 7, 0) == (LONG)0xC000000DL, "sf040 bad len");
    CHECK(g_sf040(tmp16, 0, 0) == (LONG)0xC000000DL, "sf040 zero len");
    CHECK(g_sf040(NULL, 16, 0) == (LONG)0xC0000005L, "sf040 NULL ptr");

    /* 2. Large (>512 B heap-staged) + 0-byte + overlapping SslProtect/UnprotectSessionTicket */
    ULONG_PTR prov = 0, key = 0;
    BYTE seed[16] = "ph1-abi-ticket!";
    CHECK(g_sslOpen(&prov, NULL, 0) == 0 && prov, "SslOpenProvider");
    CHECK(g_sslDerive(prov, &key, seed, sizeof(seed), 0) == 0 && key, "SslDeriveSessionTicketKey");
    if (prov && key) {
        /* 0-byte ticket */
        BYTE zprot[64], zplain[16];
        DWORD zcb = 0, zucb = 99;
        CHECK(g_sslProt(prov, key, zplain, 0, zprot, sizeof(zprot), &zcb, 0) == 0 && zcb == 28,
              "SslProtectSessionTicket 0-byte zcb=%lu", (unsigned long)zcb);
        CHECK(g_sslUnprot(prov, key, zprot, zcb, zplain, sizeof(zplain), &zucb, 0) == 0 && zucb == 0,
              "SslUnprotectSessionTicket 0-byte zucb=%lu", (unsigned long)zucb);

        /* 1024-byte heap-staged ticket (non-overlapping & overlapping) */
        BYTE big_pt[1024], big_ct[1024 + 28], big_dec[1024];
        for (size_t i = 0; i < sizeof(big_pt); i++) big_pt[i] = (BYTE)((i * 29 + 7) & 0xFF);
        DWORD bcb = 0, bdcb = 0;
        CHECK(g_sslProt(prov, key, big_pt, sizeof(big_pt), big_ct, sizeof(big_ct), &bcb, 0) == 0 && bcb == sizeof(big_ct),
              "SslProtectSessionTicket 1024 B");
        CHECK(g_sslUnprot(prov, key, big_ct, bcb, big_dec, sizeof(big_dec), &bdcb, 0) == 0 &&
              bdcb == sizeof(big_pt) && memcmp(big_dec, big_pt, sizeof(big_pt)) == 0,
              "SslUnprotectSessionTicket 1024 B");

        BYTE ov[1024 + 28];
        memcpy(ov, big_pt, sizeof(big_pt));
        bcb = 0;
        CHECK(g_sslProt(prov, key, ov, sizeof(big_pt), ov, sizeof(ov), &bcb, 0) == 0 && bcb == sizeof(ov),
              "SslProtectSessionTicket 1024 B overlap");
        memset(big_dec, 0, sizeof(big_dec));
        CHECK(g_sslUnprot(prov, key, ov, bcb, big_dec, sizeof(big_dec), &bdcb, 0) == 0 &&
              bdcb == sizeof(big_pt) && memcmp(big_dec, big_pt, sizeof(big_pt)) == 0,
              "SslUnprotectSessionTicket 1024 B overlap");

        g_sslFree(key, 0);
        g_sslFree(prov, 0);
    }

    /* 3. Multi-threaded mixed TLS EVP_CIPHER_CTX reuse + drop + thread-exit dtor */
    HANDLE th[6];
    for (int i = 0; i < 6; i++)
        th[i] = CreateThread(NULL, 0, tls_ctx_mix_worker, (LPVOID)(uintptr_t)(i + 1), 0, NULL);
    WaitForMultipleObjects(6, th, TRUE, 15000);
    for (int i = 0; i < 6; i++) CloseHandle(th[i]);
    CHECK(g_tls_thread_fail == 0, "tls_ctx_mix_worker failures=%ld", (long)g_tls_thread_fail);
}

static void test_dpapi_high_water_cleanse(void)
{
    static const DWORD data_lens[] = { 0, 1, 16, 4096, 8192, 20000 };
    static const DWORD ent_lens[]  = { 0, 12, 10000 };

    for (size_t di = 0; di < sizeof(data_lens) / sizeof(data_lens[0]); di++) {
        for (size_t ei = 0; ei < sizeof(ent_lens) / sizeof(ent_lens[0]); ei++) {
            DWORD dlen = data_lens[di];
            DWORD elen = ent_lens[ei];
            BYTE *plain = (BYTE *)malloc(dlen ? dlen : 1);
            BYTE *ent   = elen ? (BYTE *)malloc(elen) : NULL;
            for (DWORD i = 0; i < dlen; i++) plain[i] = (BYTE)((i * 19 + di * 7 + ei) & 0xFF);
            for (DWORD i = 0; i < elen; i++) ent[i]   = (BYTE)((i * 23 + 0x55) & 0xFF);

            DATA_BLOB in_blob = { dlen, plain };
            DATA_BLOB ent_blob = { elen, ent };
            DATA_BLOB enc_blob = { 0, NULL };
            DATA_BLOB dec_blob = { 0, NULL };
            DWORD flags = ((di + ei) & 1) ? CRYPTPROTECT_LOCAL_MACHINE : 0;
            LPWSTR desc_out = NULL;

            BOOL ok = CryptProtectData(&in_blob, L"ph1-dpapi", elen ? &ent_blob : NULL, NULL, NULL, flags, &enc_blob);
            CHECK(ok && enc_blob.pbData && enc_blob.cbData >= dlen + 28,
                  "CryptProtectData dlen=%lu elen=%lu gle=%lu", (unsigned long)dlen, (unsigned long)elen, (unsigned long)GetLastError());
            if (ok) {
                /* Wrong entropy must fail */
                if (elen) {
                    ent[0] ^= 0xFF;
                    DATA_BLOB bad_dec = { 0, NULL };
                    CHECK(!CryptUnprotectData(&enc_blob, NULL, &ent_blob, NULL, NULL, 0, &bad_dec),
                          "CryptUnprotectData wrong entropy must fail dlen=%lu elen=%lu", (unsigned long)dlen, (unsigned long)elen);
                    ent[0] ^= 0xFF;
                }
                /* Valid decrypt */
                ok = CryptUnprotectData(&enc_blob, &desc_out, elen ? &ent_blob : NULL, NULL, NULL, 0, &dec_blob);
                CHECK(ok && dec_blob.cbData == dlen && (!dlen || memcmp(dec_blob.pbData, plain, dlen) == 0),
                      "CryptUnprotectData roundtrip dlen=%lu elen=%lu gle=%lu", (unsigned long)dlen, (unsigned long)elen, (unsigned long)GetLastError());
                CHECK(desc_out && wcscmp(desc_out, L"ph1-dpapi") == 0, "CryptUnprotectData desc");
                if (desc_out) LocalFree(desc_out);
                if (dec_blob.pbData) LocalFree(dec_blob.pbData);

                /* Tampered ciphertext must fail */
                enc_blob.pbData[enc_blob.cbData - 1] ^= 0x01;
                DATA_BLOB bad2 = { 0, NULL };
                CHECK(!CryptUnprotectData(&enc_blob, NULL, elen ? &ent_blob : NULL, NULL, NULL, 0, &bad2),
                      "CryptUnprotectData tampered blob must fail");
                LocalFree(enc_blob.pbData);
            }
            free(plain);
            free(ent);
        }
    }
}

int main(void)
{
    test_multihash_atomic_init();
    test_bcrypt_abi_paths();
    test_mem_crypt_and_ssl_tls_ctx();
    test_dpapi_high_water_cleanse();
    if (g_fail) {
        fprintf(stderr, "TEST_PH1_ABI_CRYPTO_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_ABI_CRYPTO_1440 OK\n");
    return 0;
}
