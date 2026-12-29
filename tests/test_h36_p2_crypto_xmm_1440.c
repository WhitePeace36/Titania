/* Bug Hunt 36 P2 (H36-PERF-13 / H36-PERF-17) regression test:
 * - x64 XMM6-15 callee-saved preservation across CAPI, rsaenh CP*, BCrypt wrappers,
 *   NCrypt ML-KEM, and SystemFunction040/041/032 (both fast-error and success paths).
 * - Zero partial-write regressions on RW->RO and RW->NOACCESS page-straddling out-params.
 * - PAGE_GUARD non-consumption when handle is invalid before out-param probe.
 * - Full CAPI hash/AES/RSA-sign/verify, rsaenh CP*, BCrypt OpenAlgorithmProvider (SHA256/ML-KEM)
 *   + MultiHash, and SystemFunction040/041/032 functional round-trips. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { DWORD Length; DWORD MaximumLength; BYTE *Buffer; } SF_USTRING;
typedef struct { ULONG iHash; ULONG hashOperation; BYTE *pbBuffer; ULONG cbBuffer; } BCRYPT_MULTI_HASH_OP_;

typedef NTSTATUS_ (WINAPI *pfn_BCryptOpenAlgorithmProvider)(void **, const WCHAR *, const WCHAR *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptCloseAlgorithmProvider)(void *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptCreateHash)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptHashData)(void *, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptFinishHash)(void *, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptDestroyHash)(void *);
typedef NTSTATUS_ (WINAPI *pfn_BCryptCreateMultiHash)(void *, void **, ULONG, BYTE *, ULONG, BYTE *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptProcessMultiOperations)(void *, ULONG, void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptEncapsulate)(void *, BYTE *, ULONG, ULONG *, BYTE *, ULONG, ULONG *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_BCryptDecapsulate)(void *, BYTE *, ULONG, BYTE *, ULONG, ULONG *, ULONG);
typedef LONG (WINAPI *pfn_NCryptEncapsulate)(ULONG_PTR, BYTE *, DWORD, DWORD *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_NCryptDecapsulate)(ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef NTSTATUS_ (WINAPI *pfn_SystemFunction040)(void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_SystemFunction041)(void *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_SystemFunction032)(SF_USTRING *, const SF_USTRING *);

typedef BOOL (WINAPI *pfn_CPAcquireContext)(ULONG_PTR *, const char *, DWORD, const void *);
typedef BOOL (WINAPI *pfn_CPReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *pfn_CPGenRandom)(ULONG_PTR, DWORD, BYTE *);
typedef BOOL (WINAPI *pfn_CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pfn_CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_CPGetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDestroyHash)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pfn_CPGenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *pfn_CPEncrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *pfn_CPDecrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *pfn_CPDestroyKey)(ULONG_PTR, ULONG_PTR);

#ifdef __x86_64__
typedef struct __attribute__((aligned(16))) { uint64_t lo, hi; } xmm128_t;
static xmm128_t g_xmm_in[10], g_xmm_out[10];

static void __attribute__((noinline)) xmm_load_sentinels(uint64_t tag)
{
    for (int i = 0; i < 10; i++) {
        g_xmm_in[i].lo = 0x1122334455667700ULL ^ (tag * 0x9E3779B97F4A7C15ULL) ^ (uint64_t)i;
        g_xmm_in[i].hi = 0xAABBCCDDEEFF0011ULL ^ (tag * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)i << 8);
    }
    __asm__ volatile(
        "movdqa 0x00(%0), %%xmm6\n\t"
        "movdqa 0x10(%0), %%xmm7\n\t"
        "movdqa 0x20(%0), %%xmm8\n\t"
        "movdqa 0x30(%0), %%xmm9\n\t"
        "movdqa 0x40(%0), %%xmm10\n\t"
        "movdqa 0x50(%0), %%xmm11\n\t"
        "movdqa 0x60(%0), %%xmm12\n\t"
        "movdqa 0x70(%0), %%xmm13\n\t"
        "movdqa 0x80(%0), %%xmm14\n\t"
        "movdqa 0x90(%0), %%xmm15\n\t"
        : : "r"(g_xmm_in) : "memory");
}

static void __attribute__((noinline)) xmm_check_sentinels(const char *what)
{
    __asm__ volatile(
        "movdqa %%xmm6,  0x00(%0)\n\t"
        "movdqa %%xmm7,  0x10(%0)\n\t"
        "movdqa %%xmm8,  0x20(%0)\n\t"
        "movdqa %%xmm9,  0x30(%0)\n\t"
        "movdqa %%xmm10, 0x40(%0)\n\t"
        "movdqa %%xmm11, 0x50(%0)\n\t"
        "movdqa %%xmm12, 0x60(%0)\n\t"
        "movdqa %%xmm13, 0x70(%0)\n\t"
        "movdqa %%xmm14, 0x80(%0)\n\t"
        "movdqa %%xmm15, 0x90(%0)\n\t"
        : : "r"(g_xmm_out) : "memory");
    for (int i = 0; i < 10; i++) {
        if (g_xmm_out[i].lo != g_xmm_in[i].lo || g_xmm_out[i].hi != g_xmm_in[i].hi) {
            CHECK(0, "XMM%d clobbered across %s", 6 + i, what);
            return;
        }
    }
}
#define XMM_BEGIN(tag) xmm_load_sentinels(tag)
#define XMM_END(what)  xmm_check_sentinels(what)
#else
#define XMM_BEGIN(tag) ((void)0)
#define XMM_END(what)  ((void)0)
#endif

static int check_sentinel_bytes(const BYTE *p, size_t n, BYTE val)
{
    for (size_t i = 0; i < n; i++) {
        if (p[i] != val) return 0;
    }
    return 1;
}

static void test_straddle_case(DWORD second_prot, const char *label,
                               HCRYPTPROV hProv, HCRYPTHASH hHash, HCRYPTKEY hKey,
                               pfn_BCryptOpenAlgorithmProvider pOpenAlg,
                               pfn_BCryptCreateMultiHash pCreateMulti,
                               pfn_BCryptEncapsulate pBEncap,
                               pfn_NCryptEncapsulate pNEncap,
                               pfn_CPCreateHash pCPCreateHash,
                               pfn_CPGetHashParam pCPGetHashParam,
                               pfn_CPEncrypt pCPEncrypt)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 8192 (%s)", label);
    if (!pages) return;

    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, second_prot, &oldp), "VirtualProtect (%s)", label);

    BYTE *tail = pages + 4096 - 16;
    DWORD *dw_straddle = (DWORD *)(pages + 4096 - 2);
    ULONG_PTR *ptr_straddle = (ULONG_PTR *)(pages + 4096 - (sizeof(ULONG_PTR) / 2));
    BYTE msg[32] = "hello straddle test";

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, (HCRYPTHASH *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptCreateHash straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptCreateHash partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptDeriveKey(hProv, CALG_AES_128, hHash, 0, (HCRYPTKEY *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptDeriveKey straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptDeriveKey partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptImportKey(hProv, msg, sizeof msg, 0, 0, (HCRYPTKEY *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptImportKey straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptImportKey partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptGetUserKey(hProv, AT_SIGNATURE, (HCRYPTKEY *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptGetUserKey straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptGetUserKey partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptDuplicateHash(hHash, NULL, 0, (HCRYPTHASH *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptDuplicateHash straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptDuplicateHash partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptDuplicateKey(hKey, NULL, 0, (HCRYPTKEY *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptDuplicateKey straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptDuplicateKey partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptGenKey(hProv, CALG_AES_128, 0, (HCRYPTKEY *)ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptGenKey straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptGenKey partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptGetHashParam(hHash, HP_HASHSIZE, NULL, dw_straddle, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptGetHashParam straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptGetHashParam partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptEncrypt(hKey, 0, TRUE, 0, msg, dw_straddle, sizeof msg) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptEncrypt straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptEncrypt partial write (%s)", label);

    memset(tail, 0xA5, 16);
    SetLastError(0);
    CHECK(!CryptSignHashW(hHash, AT_SIGNATURE, NULL, 0, NULL, dw_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
          "CryptSignHashW straddle (%s)", label);
    CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CryptSignHashW partial write (%s)", label);

    if (pCPCreateHash && pCPGetHashParam && pCPEncrypt) {
        memset(tail, 0xA5, 16);
        SetLastError(0);
        CHECK(!pCPCreateHash(hProv, CALG_SHA_256, 0, 0, ptr_straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CPCreateHash straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CPCreateHash partial write (%s)", label);

        memset(tail, 0xA5, 16);
        SetLastError(0);
        CHECK(!pCPGetHashParam(hProv, hHash, HP_HASHSIZE, NULL, dw_straddle, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CPGetHashParam straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CPGetHashParam partial write (%s)", label);

        memset(tail, 0xA5, 16);
        SetLastError(0);
        CHECK(!pCPEncrypt(hProv, hKey, 0, TRUE, 0, msg, dw_straddle, sizeof msg) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CPEncrypt straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "CPEncrypt partial write (%s)", label);
    }

    if (pOpenAlg) {
        memset(tail, 0xA5, 16);
        CHECK(pOpenAlg((void **)ptr_straddle, L"ML-KEM", NULL, 0) == (NTSTATUS_)0xC000000D,
              "BCryptOpenAlgorithmProvider(ML-KEM) straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "BCryptOpenAlgorithmProvider(ML-KEM) partial write (%s)", label);

        memset(tail, 0xA5, 16);
        CHECK(pOpenAlg((void **)ptr_straddle, L"SHA256", NULL, 0) == (NTSTATUS_)0xC000000D,
              "BCryptOpenAlgorithmProvider(SHA256) straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "BCryptOpenAlgorithmProvider(SHA256) partial write (%s)", label);
    }
    if (pCreateMulti) {
        memset(tail, 0xA5, 16);
        CHECK(pCreateMulti(NULL, (void **)ptr_straddle, 2, NULL, 0, NULL, 0, 0) == (NTSTATUS_)0xC000000D,
              "BCryptCreateMultiHash straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "BCryptCreateMultiHash partial write (%s)", label);
    }
    if (pBEncap) {
        memset(tail, 0xA5, 16);
        CHECK(pBEncap(NULL, NULL, 0, (ULONG *)dw_straddle, NULL, 0, (ULONG *)dw_straddle, 0) == (NTSTATUS_)0xC0000008,
              "BCryptEncapsulate straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "BCryptEncapsulate partial write (%s)", label);
    }
    if (pNEncap) {
        memset(tail, 0xA5, 16);
        CHECK(pNEncap(0, NULL, 0, dw_straddle, NULL, 0, dw_straddle, 0) == (LONG)0x80090026,
              "NCryptEncapsulate straddle (%s)", label);
        CHECK(check_sentinel_bytes(tail, 16, 0xA5), "NCryptEncapsulate partial write (%s)", label);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE hBcrypt = LoadLibraryA("bcrypt.dll");
    HMODULE hNcrypt = LoadLibraryA("ncrypt.dll");
    HMODULE hRsaenh = LoadLibraryA("rsaenh.dll");
    HMODULE hCryptbase = LoadLibraryA("cryptbase.dll");
    HMODULE hAdvapi = LoadLibraryA("advapi32.dll");
    CHECK(hBcrypt && hNcrypt && hRsaenh && hCryptbase && hAdvapi, "LoadLibrary crypto DLLs");

    pfn_BCryptOpenAlgorithmProvider pOpenAlg = (pfn_BCryptOpenAlgorithmProvider)GetProcAddress(hBcrypt, "BCryptOpenAlgorithmProvider");
    pfn_BCryptCloseAlgorithmProvider pCloseAlg = (pfn_BCryptCloseAlgorithmProvider)GetProcAddress(hBcrypt, "BCryptCloseAlgorithmProvider");
    pfn_BCryptCreateHash pCreateHash = (pfn_BCryptCreateHash)GetProcAddress(hBcrypt, "BCryptCreateHash");
    pfn_BCryptHashData pHashData = (pfn_BCryptHashData)GetProcAddress(hBcrypt, "BCryptHashData");
    pfn_BCryptFinishHash pFinishHash = (pfn_BCryptFinishHash)GetProcAddress(hBcrypt, "BCryptFinishHash");
    pfn_BCryptDestroyHash pDestroyHash = (pfn_BCryptDestroyHash)GetProcAddress(hBcrypt, "BCryptDestroyHash");
    pfn_BCryptCreateMultiHash pCreateMulti = (pfn_BCryptCreateMultiHash)GetProcAddress(hBcrypt, "BCryptCreateMultiHash");
    pfn_BCryptProcessMultiOperations pProcMulti = (pfn_BCryptProcessMultiOperations)GetProcAddress(hBcrypt, "BCryptProcessMultiOperations");
    pfn_BCryptEncapsulate pBEncap = (pfn_BCryptEncapsulate)GetProcAddress(hBcrypt, "BCryptEncapsulate");
    pfn_BCryptDecapsulate pBDecap = (pfn_BCryptDecapsulate)GetProcAddress(hBcrypt, "BCryptDecapsulate");
    pfn_NCryptEncapsulate pNEncap = (pfn_NCryptEncapsulate)GetProcAddress(hNcrypt, "NCryptEncapsulate");
    pfn_NCryptDecapsulate pNDecap = (pfn_NCryptDecapsulate)GetProcAddress(hNcrypt, "NCryptDecapsulate");
    pfn_SystemFunction040 pSF040 = (pfn_SystemFunction040)GetProcAddress(hCryptbase, "SystemFunction040");
    pfn_SystemFunction041 pSF041 = (pfn_SystemFunction041)GetProcAddress(hCryptbase, "SystemFunction041");
    pfn_SystemFunction032 pSF032 = (pfn_SystemFunction032)GetProcAddress(hAdvapi, "SystemFunction032");

    pfn_CPAcquireContext pCPAcquire = (pfn_CPAcquireContext)GetProcAddress(hRsaenh, "CPAcquireContext");
    pfn_CPReleaseContext pCPRelease = (pfn_CPReleaseContext)GetProcAddress(hRsaenh, "CPReleaseContext");
    pfn_CPGenRandom pCPGenRandom = (pfn_CPGenRandom)GetProcAddress(hRsaenh, "CPGenRandom");
    pfn_CPCreateHash pCPCreateHash = (pfn_CPCreateHash)GetProcAddress(hRsaenh, "CPCreateHash");
    pfn_CPHashData pCPHashData = (pfn_CPHashData)GetProcAddress(hRsaenh, "CPHashData");
    pfn_CPGetHashParam pCPGetHashParam = (pfn_CPGetHashParam)GetProcAddress(hRsaenh, "CPGetHashParam");
    pfn_CPDestroyHash pCPDestroyHash = (pfn_CPDestroyHash)GetProcAddress(hRsaenh, "CPDestroyHash");
    pfn_CPGenKey pCPGenKey = (pfn_CPGenKey)GetProcAddress(hRsaenh, "CPGenKey");
    pfn_CPEncrypt pCPEncrypt = (pfn_CPEncrypt)GetProcAddress(hRsaenh, "CPEncrypt");
    pfn_CPDecrypt pCPDecrypt = (pfn_CPDecrypt)GetProcAddress(hRsaenh, "CPDecrypt");
    pfn_CPDestroyKey pCPDestroyKey = (pfn_CPDestroyKey)GetProcAddress(hRsaenh, "CPDestroyKey");

    /* 1. CAPI Acquire + AddRef + Release + XMM preservation */
    HCRYPTPROV hProv = 0;
    XMM_BEGIN(1);
    BOOL ok = CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    XMM_END("CryptAcquireContextW");
    CHECK(ok && hProv != 0, "CryptAcquireContextW failed (%lu)", GetLastError());

    XMM_BEGIN(2);
    ok = CryptContextAddRef(hProv, NULL, 0);
    XMM_END("CryptContextAddRef");
    CHECK(ok, "CryptContextAddRef failed");

    XMM_BEGIN(3);
    ok = CryptSetProvParam(0, PP_CLIENT_HWND, NULL, 0);
    XMM_END("CryptSetProvParam(PP_CLIENT_HWND)");
    CHECK(ok, "CryptSetProvParam(PP_CLIENT_HWND) failed");

    /* Fast-error XMM checks */
    BYTE rnd[32] = {0};
    XMM_BEGIN(4);
    ok = CryptGenRandom(0, 32, rnd);
    XMM_END("CryptGenRandom(invalid)");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "CryptGenRandom(0)");

    XMM_BEGIN(5);
    ok = CryptGenRandom(hProv, 32, rnd);
    XMM_END("CryptGenRandom(valid)");
    CHECK(ok, "CryptGenRandom(valid)");

    /* 2. CAPI Hash + Duplicate + DeriveKey + AES Encrypt/Decrypt + XMM preservation */
    HCRYPTHASH hHash = 0, hHash2 = 0;
    XMM_BEGIN(6);
    ok = CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash);
    XMM_END("CryptCreateHash");
    CHECK(ok && hHash != 0, "CryptCreateHash");

    const char *abc = "abc";
    XMM_BEGIN(7);
    ok = CryptHashData(hHash, (const BYTE *)abc, 3, 0);
    XMM_END("CryptHashData");
    CHECK(ok, "CryptHashData");

    XMM_BEGIN(8);
    ok = CryptDuplicateHash(hHash, NULL, 0, &hHash2);
    XMM_END("CryptDuplicateHash");
    CHECK(ok && hHash2 != 0, "CryptDuplicateHash");

    BYTE sha256[32] = {0};
    DWORD shaLen = sizeof sha256;
    XMM_BEGIN(9);
    ok = CryptGetHashParam(hHash2, HP_HASHVAL, sha256, &shaLen, 0);
    XMM_END("CryptGetHashParam");
    static const BYTE exp_abc[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    CHECK(ok && shaLen == 32 && memcmp(sha256, exp_abc, 32) == 0, "SHA-256('abc') mismatch");

    HCRYPTKEY hAes = 0;
    XMM_BEGIN(10);
    ok = CryptDeriveKey(hProv, CALG_AES_128, hHash, CRYPT_EXPORTABLE, &hAes);
    XMM_END("CryptDeriveKey");
    CHECK(ok && hAes != 0, "CryptDeriveKey");

    BYTE buf[64];
    memcpy(buf, "Titania H36 crypto test payload!", 32);
    DWORD dlen = 32;
    XMM_BEGIN(11);
    ok = CryptEncrypt(hAes, 0, TRUE, 0, buf, &dlen, sizeof buf);
    XMM_END("CryptEncrypt(AES)");
    CHECK(ok && dlen == 48, "CryptEncrypt(AES) dlen=%lu", dlen);

    XMM_BEGIN(12);
    ok = CryptDecrypt(hAes, 0, TRUE, 0, buf, &dlen);
    XMM_END("CryptDecrypt(AES)");
    CHECK(ok && dlen == 32 && memcmp(buf, "Titania H36 crypto test payload!", 32) == 0, "CryptDecrypt(AES) mismatch");

    /* 3. CAPI RSA SignHashW/A + VerifySignatureW/A + XMM preservation */
    HCRYPTKEY hRsa = 0;
    XMM_BEGIN(13);
    ok = CryptGenKey(hProv, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hRsa);
    XMM_END("CryptGenKey(RSA)");
    CHECK(ok && hRsa != 0, "CryptGenKey(RSA)");

    BYTE sig[256];
    DWORD sigLen = sizeof sig;
    XMM_BEGIN(14);
    ok = CryptSignHashW(hHash2, AT_SIGNATURE, NULL, 0, sig, &sigLen);
    XMM_END("CryptSignHashW");
    CHECK(ok && sigLen == 128, "CryptSignHashW sigLen=%lu", sigLen);

    XMM_BEGIN(15);
    ok = CryptVerifySignatureW(hHash2, sig, sigLen, hRsa, NULL, 0);
    XMM_END("CryptVerifySignatureW");
    CHECK(ok, "CryptVerifySignatureW");

    XMM_BEGIN(16);
    ok = CryptVerifySignatureA(hHash2, sig, sigLen, hRsa, NULL, 0);
    XMM_END("CryptVerifySignatureA");
    CHECK(ok, "CryptVerifySignatureA");

    /* 4. Page-straddling out-param zero partial-write tests (RW->RO and RW->NOACCESS) */
    test_straddle_case(PAGE_READONLY, "RW->RO", hProv, hHash, hAes,
                       pOpenAlg, pCreateMulti, pBEncap, pNEncap,
                       pCPCreateHash, pCPGetHashParam, pCPEncrypt);
    test_straddle_case(PAGE_NOACCESS, "RW->NOACCESS", hProv, hHash, hAes,
                       pOpenAlg, pCreateMulti, pBEncap, pNEncap,
                       pCPCreateHash, pCPGetHashParam, pCPEncrypt);

    /* 5. PAGE_GUARD must NOT be consumed when handle is 0 in CryptCreateHash / CryptGetHashParam */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        CHECK(gp != NULL, "VirtualAlloc PAGE_GUARD");
        if (gp) {
            CHECK(!CryptCreateHash(0, CALG_SHA_256, 0, 0, (HCRYPTHASH *)gp) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptCreateHash(0, guard)");
            CHECK(!CryptGetHashParam(0, HP_HASHSIZE, NULL, (DWORD *)gp, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptGetHashParam(0, guard)");
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(gp, &mbi, sizeof mbi) == sizeof mbi && (mbi.Protect & PAGE_GUARD) != 0,
                  "PAGE_GUARD unexpectedly consumed on invalid handle (Protect=0x%lx)", mbi.Protect);
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* 6. rsaenh CP* round-trip + XMM preservation */
    if (pCPAcquire && pCPRelease && pCPGenRandom && pCPCreateHash && pCPHashData &&
        pCPGetHashParam && pCPDestroyHash && pCPGenKey && pCPEncrypt && pCPDecrypt && pCPDestroyKey) {
        ULONG_PTR cp = 0, ch = 0, ck = 0;
        XMM_BEGIN(20);
        ok = pCPAcquire(&cp, NULL, CRYPT_VERIFYCONTEXT, NULL);
        XMM_END("CPAcquireContext");
        CHECK(ok && cp != 0, "CPAcquireContext");

        XMM_BEGIN(21);
        ok = pCPGenRandom(cp, 16, rnd);
        XMM_END("CPGenRandom");
        CHECK(ok, "CPGenRandom");

        XMM_BEGIN(22);
        ok = pCPCreateHash(cp, CALG_SHA_256, 0, 0, &ch);
        XMM_END("CPCreateHash");
        CHECK(ok && ch != 0, "CPCreateHash");

        XMM_BEGIN(23);
        ok = pCPHashData(cp, ch, (const BYTE *)abc, 3, 0);
        XMM_END("CPHashData");
        CHECK(ok, "CPHashData");

        BYTE csha[32] = {0};
        DWORD cshalen = sizeof csha;
        XMM_BEGIN(24);
        ok = pCPGetHashParam(cp, ch, HP_HASHVAL, csha, &cshalen, 0);
        XMM_END("CPGetHashParam");
        CHECK(ok && cshalen == 32 && memcmp(csha, exp_abc, 32) == 0, "CPGetHashParam SHA-256");

        XMM_BEGIN(25);
        ok = pCPGenKey(cp, CALG_AES_128, 0, &ck);
        XMM_END("CPGenKey");
        CHECK(ok && ck != 0, "CPGenKey");

        BYTE cbuf[64];
        memcpy(cbuf, "0123456789ABCDEF", 16);
        DWORD clen = 16;
        XMM_BEGIN(26);
        ok = pCPEncrypt(cp, ck, 0, TRUE, 0, cbuf, &clen, sizeof cbuf);
        XMM_END("CPEncrypt");
        CHECK(ok && clen == 32, "CPEncrypt");

        XMM_BEGIN(27);
        ok = pCPDecrypt(cp, ck, 0, TRUE, 0, cbuf, &clen);
        XMM_END("CPDecrypt");
        CHECK(ok && clen == 16 && memcmp(cbuf, "0123456789ABCDEF", 16) == 0, "CPDecrypt");

        XMM_BEGIN(28);
        ok = pCPDestroyKey(cp, ck);
        XMM_END("CPDestroyKey");
        CHECK(ok, "CPDestroyKey");

        XMM_BEGIN(29);
        ok = pCPDestroyHash(cp, ch);
        XMM_END("CPDestroyHash");
        CHECK(ok, "CPDestroyHash");

        XMM_BEGIN(30);
        ok = pCPRelease(cp, 0);
        XMM_END("CPReleaseContext");
        CHECK(ok, "CPReleaseContext");
    }

    /* 7. BCryptOpenAlgorithmProvider_wrap (SHA256 / ML-KEM / ml-kem / ML-KEM-768 / NULL / unmapped)
     *    + BCryptDestroyHash_wrap (single + multi-hash + invalid) + XMM preservation */
    if (pOpenAlg && pCloseAlg && pCreateHash && pHashData && pFinishHash && pDestroyHash && pCreateMulti && pProcMulti) {
        void *alg = NULL, *h = NULL, *mh = NULL;
        XMM_BEGIN(31);
        NTSTATUS_ st = pOpenAlg(&alg, L"SHA256", NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(SHA256)");
        CHECK(st == 0 && alg != NULL, "BCryptOpenAlgorithmProvider(SHA256) st=0x%lx", (unsigned long)st);

        st = pCreateHash(alg, &h, NULL, 0, NULL, 0, 0);
        CHECK(st == 0 && h != NULL, "BCryptCreateHash");
        st = pHashData(h, (BYTE *)abc, 3, 0);
        CHECK(st == 0, "BCryptHashData");
        BYTE bdig[32] = {0};
        st = pFinishHash(h, bdig, 32, 0);
        CHECK(st == 0 && memcmp(bdig, exp_abc, 32) == 0, "BCryptFinishHash");

        XMM_BEGIN(32);
        st = pDestroyHash(h);
        XMM_END("BCryptDestroyHash(single)");
        CHECK(st == 0, "BCryptDestroyHash(single)");

        XMM_BEGIN(33);
        st = pDestroyHash(NULL);
        XMM_END("BCryptDestroyHash(NULL)");
        CHECK(st == (NTSTATUS_)0xC000000D, "BCryptDestroyHash(NULL) st=0x%lx", (unsigned long)st);

        /* Multi-hash round-trip */
        XMM_BEGIN(34);
        st = pCreateMulti(alg, &mh, 2, NULL, 0, NULL, 0, 0);
        XMM_END("BCryptCreateMultiHash");
        CHECK(st == 0 && mh != NULL, "BCryptCreateMultiHash st=0x%lx", (unsigned long)st);
        BYTE md0[32] = {0}, md1[32] = {0};
        BCRYPT_MULTI_HASH_OP_ ops[4] = {
            { 0, 1, (BYTE *)abc, 3 },
            { 1, 1, (BYTE *)abc, 3 },
            { 0, 2, md0, 32 },
            { 1, 2, md1, 32 },
        };
        XMM_BEGIN(35);
        st = pProcMulti(mh, 1, ops, sizeof ops, 0);
        XMM_END("BCryptProcessMultiOperations");
        CHECK(st == 0 && memcmp(md0, exp_abc, 32) == 0 && memcmp(md1, exp_abc, 32) == 0, "BCryptProcessMultiOperations");

        XMM_BEGIN(36);
        st = pDestroyHash(mh);
        XMM_END("BCryptDestroyHash(multi)");
        CHECK(st == 0, "BCryptDestroyHash(multi)");

        /* Stale multi-hash handle (low bits == 2) -> STATUS_INVALID_HANDLE */
        XMM_BEGIN(37);
        st = pDestroyHash(mh);
        XMM_END("BCryptDestroyHash(multi-stale)");
        CHECK(st == (NTSTATUS_)0xC0000008, "BCryptDestroyHash(multi-stale) st=0x%lx", (unsigned long)st);
        pCloseAlg(alg, 0);

        /* Multi-hash with BCRYPT_SHA256_ALG_HANDLE (0x41) pseudo-handle */
        void *pmh = NULL;
        XMM_BEGIN(51);
        st = pCreateMulti((void *)(uintptr_t)0x41, &pmh, 2, NULL, 0, NULL, 0, 0);
        XMM_END("BCryptCreateMultiHash(pseudo 0x41)");
        CHECK(st == 0 && pmh != NULL, "BCryptCreateMultiHash(BCRYPT_SHA256_ALG_HANDLE) st=0x%lx", (unsigned long)st);
        if (st == 0 && pmh) {
            BYTE pd0[32] = {0}, pd1[32] = {0};
            BCRYPT_MULTI_HASH_OP_ pops[4] = {
                { 0, 1, (BYTE *)abc, 3 },
                { 1, 1, (BYTE *)abc, 3 },
                { 0, 2, pd0, 32 },
                { 1, 2, pd1, 32 },
            };
            st = pProcMulti(pmh, 1, pops, sizeof pops, 0);
            CHECK(st == 0 && memcmp(pd0, exp_abc, 32) == 0 && memcmp(pd1, exp_abc, 32) == 0,
                  "BCryptProcessMultiOperations(pseudo 0x41) st=0x%lx", (unsigned long)st);
            CHECK(pDestroyHash(pmh) == 0, "BCryptDestroyHash(pseudo 0x41)");
        }

        /* ML-KEM matching edge cases */
        void *kem = NULL;
        XMM_BEGIN(38);
        st = pOpenAlg(&kem, L"ML-KEM", NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(ML-KEM)");
        CHECK(st == 0 && kem != NULL, "BCryptOpenAlgorithmProvider(ML-KEM) st=0x%lx", (unsigned long)st);
        if (kem) pCloseAlg(kem, 0);

        kem = NULL;
        XMM_BEGIN(39);
        st = pOpenAlg(&kem, L"ml-kem", NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(ml-kem)");
        CHECK(st == 0 && kem != NULL, "BCryptOpenAlgorithmProvider(ml-kem) st=0x%lx", (unsigned long)st);
        if (kem) pCloseAlg(kem, 0);

        kem = (void *)(uintptr_t)0x1234;
        XMM_BEGIN(40);
        st = pOpenAlg(&kem, L"ML-KEM-768", NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(ML-KEM-768)");
        CHECK(st == (NTSTATUS_)0xC0000225 && kem == NULL, "BCryptOpenAlgorithmProvider(ML-KEM-768) st=0x%lx", (unsigned long)st);

        XMM_BEGIN(41);
        st = pOpenAlg(&kem, NULL, NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(NULL)");
        CHECK(st == (NTSTATUS_)0xC000000D, "BCryptOpenAlgorithmProvider(NULL) st=0x%lx", (unsigned long)st);

        /* Unmapped id pointer must not fault */
        XMM_BEGIN(42);
        st = pOpenAlg(&kem, (const WCHAR *)(uintptr_t)0x1000, NULL, 0);
        XMM_END("BCryptOpenAlgorithmProvider(unmapped)");
        CHECK(st == (NTSTATUS_)0xC000000D, "BCryptOpenAlgorithmProvider(unmapped) st=0x%lx", (unsigned long)st);
    }

    /* 8. BCrypt/NCrypt Encapsulate/Decapsulate fast-error XMM checks */
    if (pBEncap && pBDecap && pNEncap && pNDecap) {
        ULONG r1 = 99, r2 = 99;
        XMM_BEGIN(43);
        CHECK(pBEncap(NULL, NULL, 0, &r1, NULL, 0, &r2, 0) == (NTSTATUS_)0xC0000008 && r1 == 0 && r2 == 0, "BCryptEncapsulate(0)");
        XMM_END("BCryptEncapsulate(0)");
        r1 = 99;
        XMM_BEGIN(44);
        CHECK(pBDecap(NULL, NULL, 0, NULL, 0, &r1, 0) == (NTSTATUS_)0xC0000008 && r1 == 0, "BCryptDecapsulate(0)");
        XMM_END("BCryptDecapsulate(0)");

        DWORD d1 = 99, d2 = 99;
        XMM_BEGIN(45);
        CHECK(pNEncap(0, NULL, 0, &d1, NULL, 0, &d2, 0) == (LONG)0x80090026 && d1 == 0 && d2 == 0, "NCryptEncapsulate(0)");
        XMM_END("NCryptEncapsulate(0)");
        d1 = 99;
        XMM_BEGIN(46);
        CHECK(pNDecap(0, NULL, 0, NULL, 0, &d1, 0) == (LONG)0x80090026 && d1 == 0, "NCryptDecapsulate(0)");
        XMM_END("NCryptDecapsulate(0)");
    }

    /* 9. SystemFunction040/041 + SystemFunction032 round-trip + XMM preservation */
    if (pSF040 && pSF041 && pSF032) {
        BYTE mem[32];
        memcpy(mem, "0123456789abcdef0123456789abcdef", 32);
        XMM_BEGIN(47);
        NTSTATUS_ st = pSF040(mem, 32, 0);
        XMM_END("SystemFunction040");
        CHECK(st == 0 && memcmp(mem, "0123456789abcdef0123456789abcdef", 32) != 0, "SystemFunction040");

        XMM_BEGIN(48);
        st = pSF041(mem, 32, 0);
        XMM_END("SystemFunction041");
        CHECK(st == 0 && memcmp(mem, "0123456789abcdef0123456789abcdef", 32) == 0, "SystemFunction041");

        BYTE rc4_data[16] = "hello rc4 world";
        BYTE rc4_key[8] = "mykey123";
        SF_USTRING ud = { 16, 16, rc4_data }, uk = { 8, 8, rc4_key };
        XMM_BEGIN(49);
        st = pSF032(&ud, &uk);
        XMM_END("SystemFunction032(enc)");
        CHECK(st == 0 && memcmp(rc4_data, "hello rc4 world", 16) != 0, "SystemFunction032(enc)");
        XMM_BEGIN(50);
        st = pSF032(&ud, &uk);
        XMM_END("SystemFunction032(dec)");
        CHECK(st == 0 && memcmp(rc4_data, "hello rc4 world", 16) == 0, "SystemFunction032(dec)");
    }

    /* Cleanup + stale handle check */
    CHECK(CryptDestroyKey(hRsa), "CryptDestroyKey(hRsa)");
    CHECK(CryptDestroyKey(hAes), "CryptDestroyKey(hAes)");
    CHECK(CryptDestroyHash(hHash2), "CryptDestroyHash(hHash2)");
    CHECK(CryptDestroyHash(hHash), "CryptDestroyHash(hHash)");
    CHECK(CryptReleaseContext(hProv, 0), "CryptReleaseContext #1 (AddRef)");
    CHECK(CryptReleaseContext(hProv, 0), "CryptReleaseContext #2 (final)");
    CHECK(!CryptGenRandom(hProv, 16, rnd) && GetLastError() == ERROR_INVALID_PARAMETER, "stale hProv rejected");

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P2_CRYPTO_XMM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P2_CRYPTO_XMM_1440 OK\n");
    return 0;
}
