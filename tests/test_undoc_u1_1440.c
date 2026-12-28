/*
 * Regression test for Undocumented API Wave U1 (Win11 10.0.26100 oracle parity):
 *   #71   wintrust!ComputeFirstPageHash (@16, DWORD return, exact-size rule, GLE preservation)
 *   #73a  crypt32!I_PFXDecrypt (P0 @36 9-arg ABI, OID/ASN.1 validation, PBES2 + PKCS#12 PBE + in-place)
 *   #73c2 msisip!MsiSIPCreateIndirectData (@12, SPC_SIPINFO_OBJID .30, cbSize/OID/GUID/hProv,
 *         pwsFileName fill requirement, empty CFB ret=1/DigestLen=0, exact byte sizes)
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <objbase.h>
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

static const GUID kClsidMsiDb = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGuidMsiSip = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGuidWrong  = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

typedef struct { DWORD cbData; BYTE *pbData; } U1_BLOB;
typedef struct { char *pszObjId; U1_BLOB Parameters; } U1_ALGID;
typedef struct { char *pszObjId; U1_BLOB Value; } U1_ATTR;
typedef struct {
    U1_ATTR  Data;
    U1_ALGID DigestAlgorithm;
    U1_BLOB  Digest;
} U1_SIP_INDIRECT_DATA;

#pragma pack(push, 8)
typedef struct {
    DWORD     cbSize;
    GUID     *pgSubjectType;
    HANDLE    hFile;
    LPCWSTR   pwsFileName;
    LPCWSTR   pwsDisplayName;
    DWORD     dwReserved1;
    DWORD     dwIntVersion;
    ULONG_PTR hProv;
    U1_ALGID  DigestAlgorithm;
    DWORD     dwFlags;
    DWORD     dwEncodingType;
    DWORD     dwReserved2;
    DWORD     fdwCAPISettings;
    DWORD     fdwSecuritySettings;
    DWORD     dwIndex;
    DWORD     dwUnionChoice;
    void     *psUnion;
    void     *pClientData;
} U1_SIP_SUBJECTINFO;
#pragma pack(pop)

/* ============================================================================
 * 1. #71: wintrust!ComputeFirstPageHash
 * ============================================================================ */
static void compute_ref_pe_page0_hash(const WCHAR *path, LPCWSTR bcrypt_alg, BYTE *out, DWORD out_len)
{
    memset(out, 0, out_len);
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    BYTE page[4096] = {0};
    DWORD got = 0;
    if (ReadFile(hf, page, sizeof(page), &got, NULL) && got >= 256) {
        DWORD e_lfanew = *(DWORD *)(page + 0x3C);
        DWORD opt_off = e_lfanew + 24;
        WORD magic = *(WORD *)(page + opt_off);
        DWORD sz_hdrs = *(DWORD *)(page + opt_off + 60);
        DWORD dirs_off = opt_off + (magic == 0x20B ? 112 : 96);
        DWORD csum_off = opt_off + 64;
        DWORD cert_off = dirs_off + 4 * 8;
        DWORD hdr_end = sz_hdrs < got ? sz_hdrs : got;
        BYTE packed[4096] = {0};
        DWORD outp = 0;
        for (DWORD i = 0; i < hdr_end && outp < 4096; i++) {
            if ((i >= csum_off && i < csum_off + 4) || (i >= cert_off && i < cert_off + 8)) continue;
            packed[outp++] = page[i];
        }
        BCRYPT_ALG_HANDLE alg = NULL;
        if (BCryptOpenAlgorithmProvider(&alg, bcrypt_alg, NULL, 0) == 0) {
            BCryptHash(alg, NULL, 0, packed, 4096, out, out_len);
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }
    CloseHandle(hf);
}

static void test_compute_first_page_hash(const WCHAR *tmp_dir)
{
    HMODULE hw = LoadLibraryA("wintrust.dll");
    CHECK(hw != NULL, "LoadLibrary(wintrust.dll)");
    if (!hw) return;

    typedef DWORD (WINAPI *cfph_t)(LPCWSTR, LPCWSTR, BYTE *, DWORD);
    cfph_t fn = (cfph_t)(void *)GetProcAddress(hw, "ComputeFirstPageHash");
    CHECK(fn != NULL, "GetProcAddress(ComputeFirstPageHash)");
    if (!fn) { FreeLibrary(hw); return; }

    WCHAR self_path[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    WCHAR miss_path[MAX_PATH];
    _snwprintf(miss_path, MAX_PATH, L"%ls\\does_not_exist_u1.exe", tmp_dir);

    BYTE buf[64], canary[64];
    memset(canary, 0xAA, sizeof(canary));

    /* NULL / unsupported algorithms -> return 0 without touching GLE or buf */
    memcpy(buf, canary, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(NULL, self_path, buf, 32) == 0 && GetLastError() == 0x55AA1234u && memcmp(buf, canary, 64) == 0,
          "FPH(NULL alg) -> 0, GLE & buf untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", NULL, buf, 32) == 0 && GetLastError() == 0x55AA1234u,
          "FPH(NULL path) -> 0, GLE untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA512", self_path, buf, 64) == 0 && GetLastError() == 0x55AA1234u,
          "FPH(SHA512 unsupported) -> 0, GLE untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"sha256", self_path, buf, 32) == 0 && GetLastError() == 0x55AA1234u,
          "FPH(lowercase sha256) -> 0, GLE untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(self_path, L"SHA256", buf, 64) == 0 && GetLastError() == 0x55AA1234u,
          "FPH(swapped args) -> 0, GLE untouched");

    /* Exact-size rule: NULL buf or cbHash != expected returns expected without opening file or clobbering GLE */
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", self_path, NULL, 0) == 32 && GetLastError() == 0x55AA1234u,
          "FPH(SHA256, NULL, 0) -> 32, GLE untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA1", self_path, NULL, 0) == 20 && GetLastError() == 0x55AA1234u,
          "FPH(SHA1, NULL, 0) -> 20, GLE untouched");

    memcpy(buf, canary, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", self_path, buf, 64) == 32 && GetLastError() == 0x55AA1234u && memcmp(buf, canary, 64) == 0,
          "FPH(SHA256, cb=64 != 32) -> 32, buf & GLE untouched");
    memcpy(buf, canary, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", self_path, buf, 16) == 32 && GetLastError() == 0x55AA1234u && memcmp(buf, canary, 64) == 0,
          "FPH(SHA256, cb=16 != 32) -> 32, buf & GLE untouched");
    memcpy(buf, canary, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA1", self_path, buf, 64) == 20 && GetLastError() == 0x55AA1234u && memcmp(buf, canary, 64) == 0,
          "FPH(SHA1, cb=64 != 20) -> 20, buf & GLE untouched");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", miss_path, buf, 64) == 32 && GetLastError() == 0x55AA1234u,
          "FPH(SHA256, missing, cb=64) -> 32 without opening file");
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", (LPCWSTR)(uintptr_t)0x44, buf, 64) == 32 && GetLastError() == 0x55AA1234u,
          "FPH(SHA256, handle-as-path, cb=64) -> 32 without probing path");

    /* Exact size fills SHA-256 & SHA-1, sets GLE=0, matches reference Authenticode page-0 hash */
    BYTE ref256[32], ref1[20];
    compute_ref_pe_page0_hash(self_path, BCRYPT_SHA256_ALGORITHM, ref256, 32);
    compute_ref_pe_page0_hash(self_path, BCRYPT_SHA1_ALGORITHM, ref1, 20);

    memset(buf, 0, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA256", self_path, buf, 32) == 32 && GetLastError() == 0 && memcmp(buf, ref256, 32) == 0,
          "FPH(SHA256, self, 32) -> 32, GLE=0, exact PE page-0 hash");

    memset(buf, 0, sizeof(buf));
    SetLastError(0x55AA1234u);
    CHECK(fn(L"SHA1", self_path, buf, 20) == 20 && GetLastError() == 0 && memcmp(buf, ref1, 20) == 0,
          "FPH(SHA1, self, 20) -> 20, GLE=0, exact PE page-0 hash");

    /* Missing file and non-PE file with exact cbHash fail with 0 */
    CHECK(fn(L"SHA256", miss_path, buf, 32) == 0, "FPH(SHA256, missing, 32) -> 0");

    WCHAR non_pe[MAX_PATH];
    _snwprintf(non_pe, MAX_PATH, L"%ls\\not_a_pe.bin", tmp_dir);
    HANDLE hf = CreateFileW(non_pe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "NotAPEFilePayload1234567890", 27, &wr, NULL);
        CloseHandle(hf);
        CHECK(fn(L"SHA256", non_pe, buf, 32) == 0, "FPH(SHA256, non-PE, 32) -> 0");
        DeleteFileW(non_pe);
    }

    /* Large-header synthetic PE whose section headers cross byte 4096 (require_sections=false) */
    {
        WCHAR big_pe[MAX_PATH];
        _snwprintf(big_pe, MAX_PATH, L"%ls\\big_hdr_pe.exe", tmp_dir);
        BYTE pe[4096];
        memset(pe, 0, sizeof(pe));
        pe[0] = 'M'; pe[1] = 'Z';
        *(DWORD *)(pe + 0x3C) = 0x80;
        pe[0x80] = 'P'; pe[0x81] = 'E'; pe[0x82] = 0; pe[0x83] = 0;
        *(WORD *)(pe + 0x84) = 0x8664; /* AMD64 */
        *(WORD *)(pe + 0x86) = 120;    /* 120 * 40B = 4800B > 4096B */
        *(WORD *)(pe + 0x94) = 0xF0;   /* SizeOfOptionalHeader (PE32+) */
        *(WORD *)(pe + 0x98) = 0x20B;  /* PE32+ magic */
        *(DWORD *)(pe + 0xD4) = 4096;  /* SizeOfHeaders */
        *(DWORD *)(pe + 0x104) = 16;   /* NumberOfRvaAndSizes */
        HANDLE hpe = CreateFileW(big_pe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hpe != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hpe, pe, sizeof(pe), &wr, NULL);
            CloseHandle(hpe);
            BYTE ref_big[32] = {0};
            compute_ref_pe_page0_hash(big_pe, BCRYPT_SHA256_ALGORITHM, ref_big, 32);
            memset(buf, 0, sizeof(buf));
            SetLastError(0x55AA1234u);
            CHECK(fn(L"SHA256", big_pe, buf, 32) == 32 && GetLastError() == 0 && memcmp(buf, ref_big, 32) == 0,
                  "FPH(SHA256, PE with >4KiB section table, 32) -> 32, GLE=0, exact hash");
            DeleteFileW(big_pe);
        }
    }

    FreeLibrary(hw);
}

/* ============================================================================
 * 2. #73a: crypt32!I_PFXDecrypt (@36, 9-arg ABI)
 * ============================================================================ */
static void pkcs12_kdf_sha1(BYTE id, const WCHAR *pwd, const BYTE *salt, DWORD salt_len,
                            DWORD iter, BYTE *out, DWORD out_len)
{
    /* RFC 7292 Appendix B.2 KDF with SHA-1 (v=64, u=20) */
    const DWORD v = 64, u = 20;
    BYTE D[64];
    memset(D, id, v);

    BYTE P[128] = {0};
    DWORD p_raw_len = 0;
    if (pwd) {
        size_t wlen = wcslen(pwd);
        for (size_t i = 0; i < wlen && p_raw_len + 2 < sizeof(P); i++) {
            P[p_raw_len++] = (BYTE)(pwd[i] >> 8);
            P[p_raw_len++] = (BYTE)(pwd[i] & 0xFF);
        }
        P[p_raw_len++] = 0;
        P[p_raw_len++] = 0;
    }
    DWORD s_len = salt_len ? ((salt_len + v - 1) / v) * v : 0;
    DWORD p_len = p_raw_len ? ((p_raw_len + v - 1) / v) * v : 0;
    DWORD i_len = s_len + p_len;
    BYTE I[256] = {0};
    for (DWORD j = 0; j < s_len; j++) I[j] = salt[j % salt_len];
    for (DWORD j = 0; j < p_len; j++) I[s_len + j] = P[j % p_raw_len];

    BCRYPT_ALG_HANDLE sha1 = NULL;
    if (BCryptOpenAlgorithmProvider(&sha1, BCRYPT_SHA1_ALGORITHM, NULL, 0) != 0) return;

    DWORD pos = 0;
    while (pos < out_len) {
        BYTE buf[320];
        memcpy(buf, D, v);
        memcpy(buf + v, I, i_len);
        BYTE A[20];
        BCryptHash(sha1, NULL, 0, buf, v + i_len, A, u);
        for (DWORD r = 1; r < iter; r++) {
            BYTE tmp[20];
            BCryptHash(sha1, NULL, 0, A, u, tmp, u);
            memcpy(A, tmp, u);
        }
        DWORD copy = (out_len - pos < u) ? (out_len - pos) : u;
        memcpy(out + pos, A, copy);
        pos += copy;
        if (pos >= out_len) break;

        BYTE B[64];
        for (DWORD j = 0; j < v; j++) B[j] = A[j % u];
        for (DWORD blk = 0; blk < i_len; blk += v) {
            unsigned carry = 1;
            for (int j = (int)v - 1; j >= 0; j--) {
                unsigned sum = (unsigned)I[blk + j] + (unsigned)B[j] + carry;
                I[blk + j] = (BYTE)(sum & 0xFF);
                carry = sum >> 8;
            }
        }
    }
    BCryptCloseAlgorithmProvider(sha1, 0);
}

static void test_i_pfx_decrypt(void)
{
    HMODULE hc = LoadLibraryA("crypt32.dll");
    CHECK(hc != NULL, "LoadLibrary(crypt32.dll)");
    if (!hc) return;

    typedef BOOL (WINAPI *pfxdec_t)(LPCSTR, const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, LPCWSTR, DWORD);
    pfxdec_t fn = (pfxdec_t)(void *)GetProcAddress(hc, "I_PFXDecrypt");
    CHECK(fn != NULL, "GetProcAddress(I_PFXDecrypt)");
    if (!fn) { FreeLibrary(hc); return; }

    volatile DWORD guard_lo = 0xCAFEBABEu;
    volatile DWORD guard_hi = 0xDEADBEEFu;

    /* 1. All-NULL & unknown OID -> FALSE, ERROR_FILE_NOT_FOUND (2) */
    SetLastError(0x55AA1234u);
    CHECK(!fn(NULL, NULL, 0, NULL, 0, NULL, NULL, NULL, 0) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "I_PFXDecrypt(all NULL) -> FALSE, gle=2 (got %lu)", GetLastError());

    static const BYTE raw_key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    DWORD out_len = 64;
    BYTE out[64];
    SetLastError(0x55AA1234u);
    CHECK(!fn((LPCSTR)raw_key, raw_key, 16, raw_key, 16, out, &out_len, NULL, 0) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "I_PFXDecrypt(raw bytes as OID) -> FALSE, gle=2 (got %lu)", GetLastError());

    /* 2. Known OID with invalid ASN.1 params -> FALSE, CRYPT_E_BAD_ENCODE (0x80092002) */
    static const BYTE bad_asn1[4] = { 0xFF, 0x01, 0x02, 0x03 };
    SetLastError(0x55AA1234u);
    CHECK(!fn("1.2.840.113549.1.12.1.3", bad_asn1, sizeof(bad_asn1), raw_key, 16, out, &out_len, L"pw", 4) &&
          GetLastError() == 0x80092002u,
          "I_PFXDecrypt(PKCS12 bad ASN.1) -> FALSE, gle=0x80092002 (got %#lx)", GetLastError());
    SetLastError(0x55AA1234u);
    CHECK(!fn("1.2.840.113549.1.5.13", bad_asn1, sizeof(bad_asn1), raw_key, 16, out, &out_len, L"pw", 4) &&
          GetLastError() == 0x80092002u,
          "I_PFXDecrypt(PBES2 bad ASN.1) -> FALSE, gle=0x80092002 (got %#lx)", GetLastError());

    /* 3. PBES2 (1.2.840.113549.1.5.13): PBKDF2-HMAC-SHA256 + AES-128-CBC (UTF-8 + UTF-16LE fallback + in-place) */
    static const BYTE salt8[8] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };
    static const BYTE iv16[16] = { 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F };
    static const BYTE pbes2_der[] = {
        0x30, 0x4A,
          0x30, 0x29,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C,
            0x30, 0x1C,
              0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
              0x02, 0x02, 0x03, 0xE8, /* 1000 */
              0x30, 0x0C,
                0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09,
                0x05, 0x00,
          0x30, 0x1D,
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x10, 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
    const WCHAR *pwd_w = L"WaveU1Secret!";
    const char  *pwd_a = "WaveU1Secret!";
    const char  *msg   = "Hello PBES2 I_PFXDecrypt 26100!";

    BYTE k16[16] = {0}, ct[64] = {0};
    ULONG ct_len = 0;
    BCRYPT_ALG_HANDLE hprf = NULL, haes = NULL;
    BCRYPT_KEY_HANDLE hkey = NULL;
    if (BCryptOpenAlgorithmProvider(&hprf, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        BCryptDeriveKeyPBKDF2(hprf, (PUCHAR)pwd_a, (ULONG)strlen(pwd_a), (PUCHAR)salt8, 8, 1000, k16, 16, 0);
        BCryptCloseAlgorithmProvider(hprf, 0);
    }
    if (BCryptOpenAlgorithmProvider(&haes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
        BYTE ivc[16]; memcpy(ivc, iv16, 16);
        BCryptSetProperty(haes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCryptGenerateSymmetricKey(haes, &hkey, NULL, 0, k16, 16, 0) == 0) {
            BCryptEncrypt(hkey, (PUCHAR)msg, (ULONG)strlen(msg), NULL, ivc, 16, ct, sizeof(ct), &ct_len, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hkey);
        }
        BCryptCloseAlgorithmProvider(haes, 0);
    }
    CHECK(ct_len > 0, "PBES2 AES-128-CBC ciphertext generated (len=%lu)", ct_len);

    /* Size query */
    out_len = 0;
    CHECK(fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, NULL, &out_len,
             pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) && out_len == strlen(msg),
          "I_PFXDecrypt PBES2 size query cb=%lu", out_len);
    /* Short buffer -> ERROR_MORE_DATA */
    out_len = 4;
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, out, &out_len,
              pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) &&
          GetLastError() == ERROR_MORE_DATA && out_len == strlen(msg),
          "I_PFXDecrypt PBES2 short buf -> ERROR_MORE_DATA (cb=%lu gle=%lu)", out_len, GetLastError());
    /* Full decrypt (both NUL-exclusive and NUL-inclusive cbPassword) */
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, out, &out_len,
             pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PBES2 full decrypt");
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, out, &out_len,
             pwd_w, (DWORD)((wcslen(pwd_w) + 1) * sizeof(WCHAR))) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PBES2 NUL-inclusive cbPassword");
    /* In-place decrypt (pbOutput == pbInput) */
    BYTE inplace[64];
    memcpy(inplace, ct, ct_len);
    out_len = sizeof(inplace);
    CHECK(fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), inplace, ct_len, inplace, &out_len,
             pwd_w, (DWORD)(wcslen(pwd_w) * sizeof(WCHAR))) &&
          out_len == strlen(msg) && memcmp(inplace, msg, out_len) == 0,
          "I_PFXDecrypt PBES2 in-place decrypt");
    /* Wrong password -> FALSE */
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, out, &out_len,
              L"WrongPass!", 20),
          "I_PFXDecrypt PBES2 wrong password rejected");

    /* PBES2 raw UTF-16LE password fallback (key derived directly from raw UTF-16LE bytes) */
    BYTE k16_u16[16] = {0}, ct_u16[64] = {0};
    ULONG ct_u16_len = 0;
    DWORD pwd_cb = (DWORD)(wcslen(pwd_w) * sizeof(WCHAR));
    if (BCryptOpenAlgorithmProvider(&hprf, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        BCryptDeriveKeyPBKDF2(hprf, (PUCHAR)pwd_w, pwd_cb, (PUCHAR)salt8, 8, 1000, k16_u16, 16, 0);
        BCryptCloseAlgorithmProvider(hprf, 0);
    }
    if (BCryptOpenAlgorithmProvider(&haes, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
        BYTE ivc[16]; memcpy(ivc, iv16, 16);
        BCryptSetProperty(haes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCryptGenerateSymmetricKey(haes, &hkey, NULL, 0, k16_u16, 16, 0) == 0) {
            BCryptEncrypt(hkey, (PUCHAR)msg, (ULONG)strlen(msg), NULL, ivc, 16, ct_u16, sizeof(ct_u16), &ct_u16_len, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hkey);
        }
        BCryptCloseAlgorithmProvider(haes, 0);
    }
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(ct_u16_len > 0 &&
          fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct_u16, ct_u16_len, out, &out_len, pwd_w, pwd_cb) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PBES2 raw UTF-16LE fallback");

    /* 4. PKCS#12 PBE 3DES-CBC (1.2.840.113549.1.12.1.3) round-trip */
    static const BYTE p12_params[] = {
        0x30, 0x0E,
          0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
          0x02, 0x02, 0x07, 0xD0 /* 2000 */
    };
    BYTE k24[24] = {0}, iv8[8] = {0}, ct3[64] = {0};
    ULONG ct3_len = 0;
    pkcs12_kdf_sha1(1, pwd_w, salt8, 8, 2000, k24, 24);
    pkcs12_kdf_sha1(2, pwd_w, salt8, 8, 2000, iv8, 8);
    BCRYPT_ALG_HANDLE h3des = NULL;
    if (BCryptOpenAlgorithmProvider(&h3des, BCRYPT_3DES_ALGORITHM, NULL, 0) == 0) {
        BYTE ivc[8]; memcpy(ivc, iv8, 8);
        BCryptSetProperty(h3des, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCryptGenerateSymmetricKey(h3des, &hkey, NULL, 0, k24, 24, 0) == 0) {
            BCryptEncrypt(hkey, (PUCHAR)msg, (ULONG)strlen(msg), NULL, ivc, 8, ct3, sizeof(ct3), &ct3_len, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hkey);
        }
        BCryptCloseAlgorithmProvider(h3des, 0);
    }
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(ct3_len > 0 &&
          fn("1.2.840.113549.1.12.1.3", p12_params, sizeof(p12_params), ct3, ct3_len, out, &out_len, pwd_w, pwd_cb) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PKCS#12 3DES-CBC round-trip (len=%lu gle=%#lx)", out_len, GetLastError());

    /* 5. Review regressions: iter<=0 / iter>600k / scrypt / cbPassword>INT_MAX / PKCS#12 empty-pwd fallback */
    /* PBEPARAM with iter=0 -> CRYPT_E_BAD_ENCODE */
    static const BYTE p12_iter0[] = {
        0x30, 0x0D, 0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x02, 0x01, 0x00
    };
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.12.1.3", p12_iter0, sizeof(p12_iter0), ct3, ct3_len, out, &out_len, pwd_w, pwd_cb) &&
          GetLastError() == 0x80092002u,
          "I_PFXDecrypt(PKCS12 iter=0) -> 0x80092002 (got %#lx)", GetLastError());

    /* PBEPARAM with iter=1,000,000 (>600k cap) -> rejected immediately with NTE_BAD_DATA */
    static const BYTE p12_iter_hi[] = {
        0x30, 0x0F, 0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x02, 0x03, 0x0F, 0x42, 0x40
    };
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.12.1.3", p12_iter_hi, sizeof(p12_iter_hi), ct3, ct3_len, out, &out_len, pwd_w, pwd_cb) &&
          GetLastError() == (DWORD)NTE_BAD_DATA,
          "I_PFXDecrypt(PKCS12 iter=1M) -> NTE_BAD_DATA (got %#lx)", GetLastError());

    /* PBES2 with PBKDF2 iter=0 -> CRYPT_E_BAD_ENCODE */
    static const BYTE pbes2_iter0[] = {
        0x30, 0x49,
          0x30, 0x28,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C,
            0x30, 0x1B,
              0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
              0x02, 0x01, 0x00,
              0x30, 0x0C,
                0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09,
                0x05, 0x00,
          0x30, 0x1D,
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x10, 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_iter0, sizeof(pbes2_iter0), ct, ct_len, out, &out_len, pwd_w, pwd_cb) &&
          GetLastError() == 0x80092002u,
          "I_PFXDecrypt(PBES2 iter=0) -> 0x80092002 (got %#lx)", GetLastError());

    /* PBES2 with PBKDF2 iter=1,000,000 (>600k cap) -> rejected immediately with NTE_BAD_DATA */
    static const BYTE pbes2_iter_hi[] = {
        0x30, 0x4B,
          0x30, 0x2A,
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C,
            0x30, 0x1D,
              0x04, 0x08, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
              0x02, 0x03, 0x0F, 0x42, 0x40,
              0x30, 0x0C,
                0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09,
                0x05, 0x00,
          0x30, 0x1D,
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x10, 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_iter_hi, sizeof(pbes2_iter_hi), ct, ct_len, out, &out_len, pwd_w, pwd_cb) &&
          GetLastError() == (DWORD)NTE_BAD_DATA,
          "I_PFXDecrypt(PBES2 iter=1M) -> NTE_BAD_DATA (got %#lx)", GetLastError());

    /* PBES2 with id-scrypt (1.3.6.1.4.1.11591.4.11) -> rejected with CRYPT_E_BAD_ENCODE */
    static const BYTE pbes2_scrypt[] = {
        0x30, 0x3A,
          0x30, 0x19,
            0x06, 0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x04, 0x0B,
            0x30, 0x0C,
              0x04, 0x01, 0xAA, 0x02, 0x01, 0x10, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01,
          0x30, 0x1D,
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
            0x04, 0x10, 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
    };
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_scrypt, sizeof(pbes2_scrypt), ct, ct_len, out, &out_len, pwd_w, pwd_cb) &&
          GetLastError() == 0x80092002u,
          "I_PFXDecrypt(PBES2 scrypt) -> 0x80092002 (got %#lx)", GetLastError());

    /* cbPassword > INT_MAX -> ERROR_INVALID_PARAMETER (87) */
    out_len = sizeof(out);
    CHECK(!fn("1.2.840.113549.1.5.13", pbes2_der, sizeof(pbes2_der), ct, ct_len, out, &out_len, pwd_w, 0x80000000u) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "I_PFXDecrypt(cbPassword > INT_MAX) -> 87 (got %lu)", GetLastError());

    /* PKCS#12 0-byte NULL password decrypted via non-NULL L"" with cbPassword=0 and cbPassword=2 */
    BYTE k24_null[24] = {0}, iv8_null[8] = {0}, ct_null[64] = {0};
    ULONG ct_null_len = 0;
    pkcs12_kdf_sha1(1, NULL, salt8, 8, 2000, k24_null, 24);
    pkcs12_kdf_sha1(2, NULL, salt8, 8, 2000, iv8_null, 8);
    if (BCryptOpenAlgorithmProvider(&h3des, BCRYPT_3DES_ALGORITHM, NULL, 0) == 0) {
        BYTE ivc[8]; memcpy(ivc, iv8_null, 8);
        BCryptSetProperty(h3des, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
        if (BCryptGenerateSymmetricKey(h3des, &hkey, NULL, 0, k24_null, 24, 0) == 0) {
            BCryptEncrypt(hkey, (PUCHAR)msg, (ULONG)strlen(msg), NULL, ivc, 8, ct_null, sizeof(ct_null), &ct_null_len, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hkey);
        }
        BCryptCloseAlgorithmProvider(h3des, 0);
    }
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(ct_null_len > 0 &&
          fn("1.2.840.113549.1.12.1.3", p12_params, sizeof(p12_params), ct_null, ct_null_len, out, &out_len, L"", 0) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PKCS#12 NULL-pwd decrypted via L\"\" cb=0");
    memset(out, 0, sizeof(out));
    out_len = sizeof(out);
    CHECK(ct_null_len > 0 &&
          fn("1.2.840.113549.1.12.1.3", p12_params, sizeof(p12_params), ct_null, ct_null_len, out, &out_len, L"", 2) &&
          out_len == strlen(msg) && memcmp(out, msg, out_len) == 0,
          "I_PFXDecrypt PKCS#12 NULL-pwd decrypted via L\"\" cb=2");

    /* Stack-integrity canary check (catches i386 @36 vs @32 ESP corruption) */
    CHECK(guard_lo == 0xCAFEBABEu && guard_hi == 0xDEADBEEFu, "I_PFXDecrypt stack canary intact");

    FreeLibrary(hc);
}

/* ============================================================================
 * 3. #73c2: msisip!MsiSIPCreateIndirectData
 * ============================================================================ */
static int make_cfb(const WCHAR *path, int with_msi_clsid, int with_stream)
{
    IStorage *stg = NULL;
    if (StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) != S_OK || !stg)
        return 0;
    if (with_msi_clsid)
        IStorage_SetClass(stg, &kClsidMsiDb);
    if (with_stream) {
        IStream *s = NULL;
        ULONG wr = 0;
        if (IStorage_CreateStream(stg, L"PayloadStream", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s) == S_OK && s) {
            IStream_Write(s, "WaveU1-MSI-Data", 15, &wr);
            IStream_Release(s);
        }
    }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);
    return 1;
}

static void test_msi_sip_create_indirect_data(const WCHAR *tmp_dir)
{
    HMODULE hm = LoadLibraryA("msisip.dll");
    CHECK(hm != NULL, "LoadLibrary(msisip.dll)");
    if (!hm) return;

    typedef BOOL (WINAPI *create_fn)(U1_SIP_SUBJECTINFO *, DWORD *, U1_SIP_INDIRECT_DATA *);
    typedef BOOL (WINAPI *verify_fn)(U1_SIP_SUBJECTINFO *, U1_SIP_INDIRECT_DATA *);
    create_fn pCreate = (create_fn)(void *)GetProcAddress(hm, "MsiSIPCreateIndirectData");
    verify_fn pVerify = (verify_fn)(void *)GetProcAddress(hm, "MsiSIPVerifyIndirectData");
    CHECK(pCreate && pVerify, "msisip exports resolved");
    if (!pCreate || !pVerify) { FreeLibrary(hm); return; }

    const DWORD expect_sha1_cb   = (sizeof(void *) == 8) ? 159u : 127u;
    const DWORD expect_sha256_cb = (sizeof(void *) == 8) ? 180u : 148u;
    const DWORD min_subj_cb      = (sizeof(void *) == 8) ? 0x58u : 0x34u;

    WCHAR p_empty_null[MAX_PATH], p_empty_msi[MAX_PATH], p_stream_null[MAX_PATH], p_full_msi[MAX_PATH];
    _snwprintf(p_empty_null,  MAX_PATH, L"%ls\\empty_null.msi",  tmp_dir);
    _snwprintf(p_empty_msi,   MAX_PATH, L"%ls\\empty_msi.msi",   tmp_dir);
    _snwprintf(p_stream_null, MAX_PATH, L"%ls\\stream_null.msi", tmp_dir);
    _snwprintf(p_full_msi,    MAX_PATH, L"%ls\\full_msi.msi",    tmp_dir);
    CHECK(make_cfb(p_empty_null,  0, 0), "make empty_null CFB");
    CHECK(make_cfb(p_empty_msi,   1, 0), "make empty_msi CFB");
    CHECK(make_cfb(p_stream_null, 0, 1), "make stream_null CFB");
    CHECK(make_cfb(p_full_msi,    1, 1), "make full_msi CFB");

    /* Validation checks: NULL, short cbSize, NULL OID, wrong GUID -> ERROR_INVALID_PARAMETER (87) */
    DWORD cb = 0;
    CHECK(!pCreate(NULL, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "MsiSIP(NULL subj) -> 87");
    U1_SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof(si));
    GUID sg = kGuidMsiSip;
    si.cbSize = min_subj_cb - 1;
    si.pgSubjectType = &sg;
    si.pwsFileName = p_full_msi;
    si.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
    CHECK(!pCreate(&si, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "MsiSIP(cbSize < min) -> 87");

    si.cbSize = sizeof(si);
    si.DigestAlgorithm.pszObjId = NULL;
    CHECK(!pCreate(&si, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "MsiSIP(NULL OID) -> 87");

    GUID bad_g = kGuidWrong;
    si.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
    si.pgSubjectType = &bad_g;
    CHECK(!pCreate(&si, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "MsiSIP(wrong GUID) -> 87");

    /* hProv == 0 + SHA-256 fails with NTE_BAD_ALGID (PROV_RSA_FULL default, matches p8s2 Win11) */
    si.pgSubjectType = &sg;
    si.hProv = 0;
    si.DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1";
    CHECK(!pCreate(&si, &cb, NULL) && GetLastError() == (DWORD)NTE_BAD_ALGID,
          "MsiSIP(hProv=0, SHA-256) -> NTE_BAD_ALGID (got %#lx)", GetLastError());

    /* Minimum cbSize (0x58 x64 / 0x34 x86) + hProv == 0 + SHA-1 succeeds with exact cb=159/127 */
    si.cbSize = min_subj_cb;
    si.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
    cb = 0;
    CHECK(pCreate(&si, &cb, NULL) && cb == expect_sha1_cb && GetLastError() == 0,
          "MsiSIP(min cbSize, hProv=0, SHA-1) sz cb=%lu expect=%lu", cb, expect_sha1_cb);

    /* Fill on full_msi & stream_null (no MSI CLSID) with hFile=NULL & hFile=INVALID_HANDLE_VALUE */
    si.cbSize = sizeof(si);
    const WCHAR *nonempty_paths[2] = { p_full_msi, p_stream_null };
    HANDLE hfiles[2] = { NULL, INVALID_HANDLE_VALUE };
    for (int i = 0; i < 2; i++) {
        si.pwsFileName = nonempty_paths[i];
        si.hFile = hfiles[i];
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        cb = sizeof(buf);
        U1_SIP_INDIRECT_DATA *ind = (U1_SIP_INDIRECT_DATA *)buf;
        CHECK(pCreate(&si, &cb, ind) && GetLastError() == 0 && cb == expect_sha1_cb,
              "MsiSIP SHA-1 fill[%d] cb=%lu gle=%lu", i, cb, GetLastError());
        CHECK(ind->Data.pszObjId && strcmp(ind->Data.pszObjId, "1.3.6.1.4.1.311.2.1.30") == 0,
              "MsiSIP Data.pszObjId == .30 (got %s)", ind->Data.pszObjId ? ind->Data.pszObjId : "<null>");
        CHECK(ind->Data.Value.cbData == 38 && ind->Data.Value.pbData != NULL,
              "MsiSIP Data.Value 38B SPC_SIPINFO (cb=%lu)", ind->Data.Value.cbData);
        CHECK(ind->DigestAlgorithm.pszObjId && strcmp(ind->DigestAlgorithm.pszObjId, "1.3.14.3.2.26") == 0,
              "MsiSIP DigestAlgorithm SHA-1");
        CHECK(ind->Digest.cbData == 20 && ind->Digest.pbData != NULL,
              "MsiSIP SHA-1 20B digest (len=%lu)", ind->Digest.cbData);
        CHECK(pVerify(&si, ind), "MsiSIPVerifyIndirectData SHA-1[%d]", i);
    }

    /* SHA-256 with PROV_RSA_AES hProv -> cb=180/148, .30 OID, 32B digest */
    HCRYPTPROV hprov_aes = 0;
    CHECK(CryptAcquireContextW(&hprov_aes, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextW(PROV_RSA_AES)");
    if (hprov_aes) {
        si.pwsFileName = p_full_msi;
        si.hFile = NULL;
        si.hProv = (ULONG_PTR)hprov_aes;
        si.DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1";
        cb = 0;
        CHECK(pCreate(&si, &cb, NULL) && cb == expect_sha256_cb,
              "MsiSIP SHA-256 sz cb=%lu expect=%lu", cb, expect_sha256_cb);
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        cb = sizeof(buf);
        U1_SIP_INDIRECT_DATA *ind = (U1_SIP_INDIRECT_DATA *)buf;
        CHECK(pCreate(&si, &cb, ind) && cb == expect_sha256_cb &&
              ind->Data.pszObjId && strcmp(ind->Data.pszObjId, "1.3.6.1.4.1.311.2.1.30") == 0 &&
              ind->Digest.cbData == 32 && pVerify(&si, ind),
              "MsiSIP SHA-256 fill + verify (cb=%lu dig=%lu)", cb, ind->Digest.cbData);
        CryptReleaseContext(hprov_aes, 0);
    }

    /* pwsFileName == NULL (even with valid hFile): size query succeeds, fill fails with ERROR_BAD_FORMAT (11) */
    HANDLE hf = CreateFileW(p_full_msi, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
    si.hProv = 0;
    si.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
    si.pwsFileName = NULL;
    si.hFile = hf;
    cb = 0;
    CHECK(pCreate(&si, &cb, NULL) && cb == expect_sha1_cb && GetLastError() == 0,
          "MsiSIP(pwsFileName=NULL) size query -> TRUE, cb=%lu", cb);
    {
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        cb = sizeof(buf);
        U1_SIP_INDIRECT_DATA *ind = (U1_SIP_INDIRECT_DATA *)buf;
        CHECK(!pCreate(&si, &cb, ind) && GetLastError() == ERROR_BAD_FORMAT &&
              cb == sizeof(buf) && ind->Data.pszObjId == NULL && ind->Digest.cbData == 0,
              "MsiSIP(pwsFileName=NULL) fill -> FALSE, gle=11 (got %lu), cb=%lu", GetLastError(), cb);
    }
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* Empty CFB (0 streams, both NULL CLSID and MSI CLSID): size query=159/127, fill -> TRUE, gle=0, cb untouched, DigestLen=0 */
    const WCHAR *empty_paths[2] = { p_empty_null, p_empty_msi };
    si.hFile = NULL;
    for (int i = 0; i < 2; i++) {
        si.pwsFileName = empty_paths[i];
        cb = 0;
        CHECK(pCreate(&si, &cb, NULL) && cb == expect_sha1_cb && GetLastError() == 0,
              "MsiSIP(empty CFB[%d]) size query -> cb=%lu", i, cb);
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        cb = sizeof(buf);
        U1_SIP_INDIRECT_DATA *ind = (U1_SIP_INDIRECT_DATA *)buf;
        CHECK(pCreate(&si, &cb, ind) && GetLastError() == 0 &&
              cb == sizeof(buf) && ind->Data.pszObjId == NULL && ind->Digest.cbData == 0,
              "MsiSIP(empty CFB[%d]) fill -> ret=1, gle=0, cb=%lu, DigestLen=%lu",
              i, cb, ind->Digest.cbData);
    }

    DeleteFileW(p_empty_null);
    DeleteFileW(p_empty_msi);
    DeleteFileW(p_stream_null);
    DeleteFileW(p_full_msi);
    FreeLibrary(hm);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    WCHAR base[MAX_PATH], tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    _snwprintf(tmp_dir, MAX_PATH, L"%ls\\tt_u1_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);

    test_compute_first_page_hash(tmp_dir);
    test_i_pfx_decrypt();
    test_msi_sip_create_indirect_data(tmp_dir);

    RemoveDirectoryW(tmp_dir);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_UNDOC_U1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_UNDOC_U1_1440 OK\n");
    return 0;
}
