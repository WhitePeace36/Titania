/*
 * test_h40_p1_ncrypt_sip_1440.c — Regression test for:
 *   - H38-SEC-02: NCryptExportKey / NCryptImportKey wrapped key blobs
 *                 (OPAQUETRANSPORTBLOB, PROTECTEDKEYBLOB, Rfc3565KeyWrapBlob)
 *   - H40-I386-13: load_pe_file >= 4 GiB sparse file truncation guard on i386
 *   - H38-COM-12: MsiSIP* V1 SIP_SUBJECTINFO (kMinSubjSize) page-edge guard
 *   - H37-WSI-06: tt_vblank_wait UnwindUndo across TerminateThread (DwmFlush)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- H38-SEC-02: NCrypt wrapped key blobs ---- */

#ifndef NCRYPT_ALLOW_EXPORT_FLAG
#define NCRYPT_ALLOW_EXPORT_FLAG 0x00000001
#endif
#ifndef NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG
#define NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG 0x00000002
#endif
#ifndef NCRYPT_PAD_PKCS1_FLAG
#define NCRYPT_PAD_PKCS1_FLAG 0x00000002
#endif
#ifndef NTE_BAD_DATA
#define NTE_BAD_DATA ((LONG)0x80090005L)
#endif
#ifndef NTE_BAD_KEY_STATE
#define NTE_BAD_KEY_STATE ((LONG)0x8009000BL)
#endif
#ifndef NTE_INVALID_PARAMETER
#define NTE_INVALID_PARAMETER ((LONG)0x80090027L)
#endif
#ifndef NTE_BUFFER_TOO_SMALL
#define NTE_BUFFER_TOO_SMALL ((LONG)0x80090028L)
#endif
#ifndef NTE_NOT_SUPPORTED
#define NTE_NOT_SUPPORTED ((LONG)0x80090029L)
#endif

typedef struct {
    LPCWSTR pszAlgId;
} MY_PKCS1_PAD;

typedef LONG (WINAPI *pfn_NCOpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pfn_NCCreateKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef LONG (WINAPI *pfn_NCFinalizeKey)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pfn_NCSetProp)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_NCExportKey)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_NCImportKey)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, ULONG_PTR *, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_NCSignHash)(ULONG_PTR, void *, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pfn_NCVerifySig)(ULONG_PTR, void *, BYTE *, DWORD, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pfn_NCFreeObj)(ULONG_PTR);

typedef LONG (WINAPI *pfn_BCOpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
typedef LONG (WINAPI *pfn_BCCloseAlg)(void *, ULONG);
typedef LONG (WINAPI *pfn_BCGenSymKey)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
typedef LONG (WINAPI *pfn_BCDestroyKey)(void *);

static void test_h38_sec_02_ncrypt_wrap(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(nc && bc, "load ncrypt.dll and bcrypt.dll");
    if (!nc || !bc) return;

    pfn_NCOpenProv    pOpenProv    = (pfn_NCOpenProv)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    pfn_NCCreateKey   pCreateKey   = (pfn_NCCreateKey)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    pfn_NCFinalizeKey pFinalizeKey = (pfn_NCFinalizeKey)(void *)GetProcAddress(nc, "NCryptFinalizeKey");
    pfn_NCSetProp     pSetProp     = (pfn_NCSetProp)(void *)GetProcAddress(nc, "NCryptSetProperty");
    pfn_NCExportKey   pExportKey   = (pfn_NCExportKey)(void *)GetProcAddress(nc, "NCryptExportKey");
    pfn_NCImportKey   pImportKey   = (pfn_NCImportKey)(void *)GetProcAddress(nc, "NCryptImportKey");
    pfn_NCSignHash    pSignHash    = (pfn_NCSignHash)(void *)GetProcAddress(nc, "NCryptSignHash");
    pfn_NCVerifySig   pVerifySig   = (pfn_NCVerifySig)(void *)GetProcAddress(nc, "NCryptVerifySignature");
    pfn_NCFreeObj     pFreeObj     = (pfn_NCFreeObj)(void *)GetProcAddress(nc, "NCryptFreeObject");

    pfn_BCOpenAlg    pBCOpenAlg    = (pfn_BCOpenAlg)(void *)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
    pfn_BCCloseAlg   pBCCloseAlg   = (pfn_BCCloseAlg)(void *)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
    pfn_BCGenSymKey  pBCGenSymKey  = (pfn_BCGenSymKey)(void *)GetProcAddress(bc, "BCryptGenerateSymmetricKey");
    pfn_BCDestroyKey pBCDestroyKey = (pfn_BCDestroyKey)(void *)GetProcAddress(bc, "BCryptDestroyKey");

    CHECK(pOpenProv && pCreateKey && pFinalizeKey && pSetProp && pExportKey &&
          pImportKey && pSignHash && pVerifySig && pFreeObj &&
          pBCOpenAlg && pBCCloseAlg && pBCGenSymKey && pBCDestroyKey, "resolve ncrypt/bcrypt exports");
    if (!pOpenProv || !pExportKey || !pImportKey || !pBCGenSymKey) return;

    ULONG_PTR prov = 0;
    CHECK(pOpenProv(&prov, L"Microsoft Software Key Storage Provider", 0) == 0 && prov, "NCryptOpenStorageProvider");
    if (!prov) return;

    /* Create RSA-2048 wrapping key + RSA-2048 wrong wrapping key */
    ULONG_PTR hWrapRSA = 0, hWrongRSA = 0, hWrapRSAPub = 0;
    DWORD bits2048 = 2048;
    CHECK(pCreateKey(prov, &hWrapRSA, L"RSA", NULL, 0, 0) == 0, "create wrap RSA");
    CHECK(pSetProp(hWrapRSA, L"Length", (BYTE *)&bits2048, sizeof(bits2048), 0) == 0, "set wrap RSA length");
    CHECK(pFinalizeKey(hWrapRSA, 0) == 0, "finalize wrap RSA");

    CHECK(pCreateKey(prov, &hWrongRSA, L"RSA", NULL, 0, 0) == 0, "create wrong RSA");
    CHECK(pSetProp(hWrongRSA, L"Length", (BYTE *)&bits2048, sizeof(bits2048), 0) == 0, "set wrong RSA length");
    CHECK(pFinalizeKey(hWrongRSA, 0) == 0, "finalize wrong RSA");

    /* Public-only copy of hWrapRSA */
    BYTE pub_blob[1024];
    DWORD pub_cb = 0;
    CHECK(pExportKey(hWrapRSA, 0, L"RSAPUBLICBLOB", NULL, pub_blob, sizeof(pub_blob), &pub_cb, 0) == 0 && pub_cb > 0,
          "export wrap RSA public blob");
    CHECK(pImportKey(prov, 0, L"RSAPUBLICBLOB", NULL, &hWrapRSAPub, pub_blob, pub_cb, 0) == 0 && hWrapRSAPub,
          "import wrap RSA public-only key");

    /* Create AES-256 symmetric BCrypt wrapping key + wrong AES key */
    void *hAesAlg = NULL, *hAesKey = NULL, *hWrongAes = NULL;
    BYTE aes_raw1[32], aes_raw2[32];
    for (int i = 0; i < 32; i++) { aes_raw1[i] = (BYTE)(0x10 + i); aes_raw2[i] = (BYTE)(0xA0 + i); }
    CHECK(pBCOpenAlg(&hAesAlg, L"AES", NULL, 0) == 0 && hAesAlg, "BCryptOpenAlgorithmProvider(AES)");
    CHECK(pBCGenSymKey(hAesAlg, &hAesKey, NULL, 0, aes_raw1, 32, 0) == 0 && hAesKey, "BCryptGenerateSymmetricKey 1");
    CHECK(pBCGenSymKey(hAesAlg, &hWrongAes, NULL, 0, aes_raw2, 32, 0) == 0 && hWrongAes, "BCryptGenerateSymmetricKey 2");

    /* 1. Target RSA-2048 key: policy 0 rejects wrapped export; ALLOW_EXPORT (non-plaintext) allows it */
    ULONG_PTR hRsa = 0;
    CHECK(pCreateKey(prov, &hRsa, L"RSA", NULL, 0, 0) == 0, "create target RSA");
    CHECK(pSetProp(hRsa, L"Length", (BYTE *)&bits2048, sizeof(bits2048), 0) == 0, "set target RSA len");
    CHECK(pFinalizeKey(hRsa, 0) == 0, "finalize target RSA");

    BYTE buf[4096];
    DWORD cb = 0;
    /* Without expkey -> NTE_INVALID_PARAMETER */
    CHECK(pExportKey(hRsa, 0, L"OPAQUETRANSPORTBLOB", NULL, NULL, 0, &cb, 0) == NTE_INVALID_PARAMETER,
          "export OPAQUETRANSPORTBLOB without expkey -> NTE_INVALID_PARAMETER");
    /* Policy 0 with expkey -> NTE_NOT_SUPPORTED */
    CHECK(pExportKey(hRsa, hWrapRSA, L"OPAQUETRANSPORTBLOB", NULL, NULL, 0, &cb, 0) == NTE_NOT_SUPPORTED,
          "export OPAQUETRANSPORTBLOB with policy=0 -> NTE_NOT_SUPPORTED");
    /* Public-only target key with expkey -> NTE_BAD_KEY_STATE */
    CHECK(pExportKey(hWrapRSAPub, hWrapRSA, L"OPAQUETRANSPORTBLOB", NULL, NULL, 0, &cb, 0) == NTE_BAD_KEY_STATE,
          "export public-only key wrapped -> NTE_BAD_KEY_STATE");

    /* Enable ALLOW_EXPORT only (plaintext export must still fail!) */
    DWORD pol = NCRYPT_ALLOW_EXPORT_FLAG;
    CHECK(pSetProp(hRsa, L"Export Policy", (BYTE *)&pol, sizeof(pol), 0) == 0, "set ALLOW_EXPORT on RSA");
    CHECK(pExportKey(hRsa, 0, L"RSAPRIVATEBLOB", NULL, NULL, 0, &cb, 0) == NTE_NOT_SUPPORTED,
          "plaintext RSAPRIVATEBLOB still rejected under ALLOW_EXPORT only");

    /* Size query + BUFFER_TOO_SMALL + full export with OPAQUETRANSPORTBLOB using public-only RSA wrap key */
    DWORD need = 0;
    CHECK(pExportKey(hRsa, hWrapRSAPub, L"OPAQUETRANSPORTBLOB", NULL, NULL, 0, &need, 0) == 0 && need > 256 && need <= sizeof(buf),
          "RSA OPAQUETRANSPORTBLOB size query need=%lu", (unsigned long)need);
    DWORD need2 = 0;
    CHECK(pExportKey(hRsa, hWrapRSAPub, L"OPAQUETRANSPORTBLOB", NULL, buf, need - 1, &need2, 0) == NTE_BUFFER_TOO_SMALL && need2 == need,
          "RSA OPAQUETRANSPORTBLOB short buffer -> NTE_BUFFER_TOO_SMALL");
    CHECK(pExportKey(hRsa, hWrapRSAPub, L"OPAQUETRANSPORTBLOB", NULL, buf, sizeof(buf), &cb, 0) == 0 && cb == need,
          "RSA OPAQUETRANSPORTBLOB full export cb=%lu", (unsigned long)cb);

    /* RW->RO partial clobber check on NCryptExportKey */
    BYTE *rwro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(rwro != NULL, "VirtualAlloc rwro");
    if (rwro) {
        DWORD oldp = 0;
        memset(rwro, 0xCC, 4096);
        CHECK(VirtualProtect(rwro + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO page");
        DWORD rwro_res = 0x12345678u;
        BYTE *straddle = rwro + 4096 - 16;
        LONG st_rwro = pExportKey(hRsa, hWrapRSAPub, L"OPAQUETRANSPORTBLOB", NULL, straddle, cb, &rwro_res, 0);
        CHECK(st_rwro == NTE_INVALID_PARAMETER && rwro_res == 0x12345678u,
              "RW->RO export fails without touching res (st=%#lx res=%#lx)", (unsigned long)st_rwro, (unsigned long)rwro_res);
        int clobbered = 0;
        for (int i = 0; i < 16; i++) if (straddle[i] != 0xCC) clobbered = 1;
        CHECK(!clobbered, "RW->RO export left leading RW bytes untouched");
        VirtualFree(rwro, 0, MEM_RELEASE);
    }

    /* Import checks: missing impkey, public-only impkey, wrong RSA impkey, tampered blob, valid impkey */
    ULONG_PTR hImp = 0;
    CHECK(pImportKey(prov, 0, L"OPAQUETRANSPORTBLOB", NULL, &hImp, buf, cb, 0) == NTE_INVALID_PARAMETER,
          "import OPAQUETRANSPORTBLOB without impkey -> NTE_INVALID_PARAMETER");
    CHECK(pImportKey(prov, hWrapRSAPub, L"OPAQUETRANSPORTBLOB", NULL, &hImp, buf, cb, 0) == NTE_BAD_KEY_STATE,
          "import OPAQUETRANSPORTBLOB with public-only impkey -> NTE_BAD_KEY_STATE");
    CHECK(pImportKey(prov, hWrongRSA, L"OPAQUETRANSPORTBLOB", NULL, &hImp, buf, cb, 0) == NTE_BAD_DATA,
          "import OPAQUETRANSPORTBLOB with wrong RSA key -> NTE_BAD_DATA");
    buf[cb - 1] ^= 0x01;
    CHECK(pImportKey(prov, hWrapRSA, L"OPAQUETRANSPORTBLOB", NULL, &hImp, buf, cb, 0) == NTE_BAD_DATA,
          "import tampered OPAQUETRANSPORTBLOB -> NTE_BAD_DATA");
    buf[cb - 1] ^= 0x01;

    CHECK(pImportKey(prov, hWrapRSA, L"OPAQUETRANSPORTBLOB", NULL, &hImp, buf, cb, 0) == 0 && hImp,
          "import RSA OPAQUETRANSPORTBLOB");
    if (hImp) {
        BYTE hash[32] = { 1, 2, 3, 4, 5 }, sig[512];
        DWORD sig_cb = 0;
        MY_PKCS1_PAD pad = { L"SHA256" };
        CHECK(pSignHash(hImp, &pad, hash, sizeof(hash), sig, sizeof(sig), &sig_cb, NCRYPT_PAD_PKCS1_FLAG) == 0 && sig_cb == 256,
              "sign with unwrapped RSA key");
        CHECK(pVerifySig(hRsa, &pad, hash, sizeof(hash), sig, sig_cb, NCRYPT_PAD_PKCS1_FLAG) == 0,
              "verify unwrapped RSA signature against original key");
        pFreeObj(hImp);
    }

    /* 2. Target ECDSA_P256 key wrapped with symmetric AES BCRYPT_KEY_HANDLE via Rfc3565KeyWrapBlob */
    ULONG_PTR hEc = 0;
    CHECK(pCreateKey(prov, &hEc, L"ECDSA_P256", NULL, 0, 0) == 0, "create ECDSA_P256");
    CHECK(pFinalizeKey(hEc, 0) == 0, "finalize ECDSA_P256");
    CHECK(pSetProp(hEc, L"Export Policy", (BYTE *)&pol, sizeof(pol), 0) == 0, "set ALLOW_EXPORT on ECDSA_P256");

    cb = 0;
    CHECK(pExportKey(hEc, (ULONG_PTR)hAesKey, L"Rfc3565KeyWrapBlob", NULL, buf, sizeof(buf), &cb, 0) == 0 && cb > 64,
          "export ECDSA_P256 Rfc3565KeyWrapBlob cb=%lu", (unsigned long)cb);
    hImp = 0;
    CHECK(pImportKey(prov, (ULONG_PTR)hWrongAes, L"Rfc3565KeyWrapBlob", NULL, &hImp, buf, cb, 0) == NTE_BAD_DATA,
          "import ECDSA_P256 with wrong AES key -> NTE_BAD_DATA");
    CHECK(pImportKey(prov, (ULONG_PTR)hAesKey, L"Rfc3565KeyWrapBlob", NULL, &hImp, buf, cb, 0) == 0 && hImp,
          "import ECDSA_P256 Rfc3565KeyWrapBlob");
    if (hImp) {
        BYTE hash[32] = { 9, 8, 7, 6 }, sig[128];
        DWORD sig_cb = 0;
        CHECK(pSignHash(hImp, NULL, hash, sizeof(hash), sig, sizeof(sig), &sig_cb, 0) == 0 && sig_cb == 64,
              "sign with unwrapped ECDSA_P256 key");
        CHECK(pVerifySig(hEc, NULL, hash, sizeof(hash), sig, sig_cb, 0) == 0,
              "verify unwrapped ECDSA_P256 signature");
        pFreeObj(hImp);
    }

    /* 3. Generic ECDSA (curve nistP256) wrapped with RSA via PROTECTEDKEYBLOB (import without ECCCurveName param!) */
    ULONG_PTR hGenEc = 0;
    static WCHAR cname[] = L"nistP256";
    CHECK(pCreateKey(prov, &hGenEc, L"ECDSA", NULL, 0, 0) == 0, "create generic ECDSA");
    CHECK(pSetProp(hGenEc, L"ECCCurveName", (BYTE *)cname, sizeof(cname), 0) == 0, "set ECCCurveName=nistP256");
    CHECK(pFinalizeKey(hGenEc, 0) == 0, "finalize generic ECDSA");
    CHECK(pSetProp(hGenEc, L"Export Policy", (BYTE *)&pol, sizeof(pol), 0) == 0, "set ALLOW_EXPORT on generic ECDSA");

    cb = 0;
    CHECK(pExportKey(hGenEc, hWrapRSA, L"PROTECTEDKEYBLOB", NULL, buf, sizeof(buf), &cb, 0) == 0 && cb > 256,
          "export generic ECDSA PROTECTEDKEYBLOB cb=%lu", (unsigned long)cb);
    hImp = 0;
    CHECK(pImportKey(prov, hWrapRSA, L"PROTECTEDKEYBLOB", NULL, &hImp, buf, cb, 0) == 0 && hImp,
          "import generic ECDSA PROTECTEDKEYBLOB without params");
    if (hImp) {
        BYTE hash[32] = { 0x42, 0x43 }, sig[128];
        DWORD sig_cb = 0;
        CHECK(pSignHash(hImp, NULL, hash, sizeof(hash), sig, sizeof(sig), &sig_cb, 0) == 0 && sig_cb == 64,
              "sign with unwrapped generic ECDSA key");
        CHECK(pVerifySig(hGenEc, NULL, hash, sizeof(hash), sig, sig_cb, 0) == 0,
              "verify unwrapped generic ECDSA signature");
        pFreeObj(hImp);
    }

    /* Non-RSA NCrypt key as wrap key -> NTE_NOT_SUPPORTED */
    CHECK(pExportKey(hRsa, hEc, L"OPAQUETRANSPORTBLOB", NULL, buf, sizeof(buf), &cb, 0) == NTE_NOT_SUPPORTED,
          "non-RSA NCrypt wrap key -> NTE_NOT_SUPPORTED");

    pFreeObj(hGenEc);
    pFreeObj(hEc);
    pFreeObj(hRsa);
    pFreeObj(hWrapRSAPub);
    pFreeObj(hWrongRSA);
    pFreeObj(hWrapRSA);
    pBCDestroyKey(hWrongAes);
    pBCDestroyKey(hAesKey);
    pBCCloseAlg(hAesAlg, 0);
    pFreeObj(prov);
}

/* ---- H40-I386-13: >= 4 GiB sparse file LoadLibrary guard ---- */

static void test_h40_i386_13_large_pe(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dlen > 0 && dlen < MAX_PATH - 40, "GetTempPathW");
    if (!dlen) return;

    const uint64_t sizes[2] = { 0x100000000ULL, 0x100001000ULL };
    for (int i = 0; i < 2; i++) {
        swprintf(path, MAX_PATH, L"%ls\\h40_i386_13_%lu_%d.dll", tmp_dir, (unsigned long)GetCurrentProcessId(), i);
        HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW sparse %d", i);
        if (hf == INVALID_HANDLE_VALUE) continue;
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)sizes[i];
        BOOL ok = SetFilePointerEx(hf, li, NULL, FILE_BEGIN) && SetEndOfFile(hf);
        CloseHandle(hf);
        CHECK(ok, "create sparse >=4GiB file %d", i);
        if (ok) {
            SetLastError(0);
            HMODULE hm = LoadLibraryW(path);
            DWORD gle = GetLastError();
            CHECK(hm == NULL && gle == ERROR_BAD_EXE_FORMAT,
                  "LoadLibraryW(>=4GiB non-PE #%d): hm=%p gle=%lu (expected ERROR_BAD_EXE_FORMAT=193)",
                  i, (void *)hm, (unsigned long)gle);
            if (hm) FreeLibrary(hm);
        }
        DeleteFileW(path);
    }
}

/* ---- H38-COM-12: MsiSIP* V1 SIP_SUBJECTINFO page-edge guard ---- */

typedef struct { DWORD cbData; BYTE *pbData; } MY_SIP_BLOB;
typedef struct { char *pszObjId; MY_SIP_BLOB Parameters; } MY_SIP_ALGID;
typedef struct { char *pszObjId; MY_SIP_BLOB Value; } MY_SIP_ATTR_TV;
typedef struct {
    MY_SIP_ATTR_TV Data;
    MY_SIP_ALGID DigestAlgorithm;
    MY_SIP_BLOB Digest;
} MY_SIP_INDIRECT_DATA;

#pragma pack(push, 8)
typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    MY_SIP_ALGID DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
} MY_SIP_SUBJECTINFO_V1;
#pragma pack(pop)

static const GUID kGuidMsiSip = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const CLSID kClsidMsiDb = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static void test_h38_com_12_msisip_v1(void)
{
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "load msisip.dll");
    if (!m) return;

    typedef BOOL (WINAPI *get_fn)(void *, DWORD *, DWORD, DWORD *, BYTE *);
    typedef BOOL (WINAPI *put_fn)(void *, DWORD, DWORD *, DWORD, BYTE *);
    typedef BOOL (WINAPI *rem_fn)(void *, DWORD);
    typedef BOOL (WINAPI *crt_fn)(void *, DWORD *, void *);
    typedef BOOL (WINAPI *ver_fn)(void *, void *);

    get_fn pGet = (get_fn)(void *)GetProcAddress(m, "MsiSIPGetSignedDataMsg");
    put_fn pPut = (put_fn)(void *)GetProcAddress(m, "MsiSIPPutSignedDataMsg");
    rem_fn pRem = (rem_fn)(void *)GetProcAddress(m, "MsiSIPRemoveSignedDataMsg");
    crt_fn pCrt = (crt_fn)(void *)GetProcAddress(m, "MsiSIPCreateIndirectData");
    ver_fn pVer = (ver_fn)(void *)GetProcAddress(m, "MsiSIPVerifyIndirectData");
    CHECK(pGet && pPut && pRem && pCrt && pVer, "resolve MsiSIP exports");
    if (!pGet || !pPut || !pRem || !pCrt || !pVer) return;

    CHECK(sizeof(MY_SIP_SUBJECTINFO_V1) == (sizeof(void *) == 8 ? 0x58u : 0x34u),
          "V1 SIP_SUBJECTINFO size=%u", (unsigned)sizeof(MY_SIP_SUBJECTINFO_V1));

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    WCHAR tmp_dir[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(msi_path, MAX_PATH, L"%ls\\h38_com_12_%lu.msi", tmp_dir, (unsigned long)GetCurrentProcessId());

    IStorage *stg = NULL;
    hr = StgCreateDocfile(msi_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=%#lx", (unsigned long)hr);
    if (!stg) return;

    IStorage_SetClass(stg, &kClsidMsiDb);
    IStream *stm = NULL;
    if (SUCCEEDED(IStorage_CreateStream(stg, L"Payload", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm)) && stm) {
        ULONG wr = 0;
        IStream_Write(stm, "MsiV1PageEdgePayload", 20, &wr);
        IStream_Release(stm);
    }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);

    /* Place V1 struct right at end of RW page, immediately followed by PAGE_NOACCESS guard page */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc pages for V1 SIP_SUBJECTINFO");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");

        MY_SIP_SUBJECTINFO_V1 *v1 = (MY_SIP_SUBJECTINFO_V1 *)(pages + 4096 - sizeof(MY_SIP_SUBJECTINFO_V1));
        GUID subj_g = kGuidMsiSip;
        memset(v1, 0, sizeof(*v1));
        v1->cbSize = (DWORD)sizeof(*v1);
        v1->pgSubjectType = &subj_g;
        v1->pwsFileName = msi_path;
        v1->DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26"; /* SHA-1 */

        /* 1. CreateIndirectData + 2. VerifyIndirectData on page-edge V1 struct */
        DWORD ind_cb = 0;
        CHECK(pCrt(v1, &ind_cb, NULL) && ind_cb > sizeof(MY_SIP_INDIRECT_DATA),
              "MsiSIPCreateIndirectData V1 size query (gle=%lu)", (unsigned long)GetLastError());
        BYTE *ind_buf = (BYTE *)calloc(1, ind_cb + 16);
        CHECK(ind_buf != NULL, "alloc ind_buf");
        if (ind_buf) {
            CHECK(pCrt(v1, &ind_cb, ind_buf), "MsiSIPCreateIndirectData V1 fill (gle=%lu)", (unsigned long)GetLastError());
            CHECK(pVer(v1, ind_buf), "MsiSIPVerifyIndirectData V1 page-edge (gle=%lu)", (unsigned long)GetLastError());

            /* 3. PutSignedDataMsg + 4. GetSignedDataMsg + 5. RemoveSignedDataMsg on page-edge V1 struct */
            BYTE der_sig[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0x05, 0x00, 0x00 };
            DWORD idx = 99;
            CHECK(pPut(v1, 0x00010001, &idx, sizeof(der_sig), der_sig) && idx == 0,
                  "MsiSIPPutSignedDataMsg V1 page-edge (gle=%lu)", (unsigned long)GetLastError());

            DWORD enc = 0, got_cb = 0;
            CHECK(pGet(v1, &enc, 0, &got_cb, NULL) && got_cb == sizeof(der_sig),
                  "MsiSIPGetSignedDataMsg V1 size query (got=%lu gle=%lu)", (unsigned long)got_cb, (unsigned long)GetLastError());
            BYTE got_sig[32] = {0};
            CHECK(pGet(v1, &enc, 0, &got_cb, got_sig) && got_cb == sizeof(der_sig) &&
                  memcmp(got_sig, der_sig, sizeof(der_sig)) == 0,
                  "MsiSIPGetSignedDataMsg V1 page-edge read");

            CHECK(pVer(v1, ind_buf), "MsiSIPVerifyIndirectData V1 after Put");
            CHECK(pRem(v1, 0), "MsiSIPRemoveSignedDataMsg V1 page-edge (gle=%lu)", (unsigned long)GetLastError());

            /* Undersized cbSize must fail with ERROR_INVALID_PARAMETER on all 5 exports */
            v1->cbSize = (DWORD)sizeof(*v1) - 4;
            CHECK(!pCrt(v1, &ind_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Create rejects short cbSize");
            CHECK(!pVer(v1, ind_buf) && GetLastError() == ERROR_INVALID_PARAMETER, "Verify rejects short cbSize");
            CHECK(!pPut(v1, 0x00010001, &idx, sizeof(der_sig), der_sig) && GetLastError() == ERROR_INVALID_PARAMETER, "Put rejects short cbSize");
            CHECK(!pGet(v1, &enc, 0, &got_cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "Get rejects short cbSize");
            CHECK(!pRem(v1, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "Remove rejects short cbSize");

            free(ind_buf);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }
    DeleteFileW(msi_path);
    CoUninitialize();
}

/* ---- H37-WSI-06: tt_vblank_wait TerminateThread unwind ---- */

typedef HRESULT (WINAPI *pfn_DwmFlush)(void);
static pfn_DwmFlush g_pDwmFlush;
static volatile LONG g_vb_started;

static DWORD WINAPI vblank_wait_worker(LPVOID arg)
{
    (void)arg;
    InterlockedExchange(&g_vb_started, 1);
    for (;;) {
        g_pDwmFlush();
    }
    return 0;
}

static void test_h37_wsi_06_vblank_terminate(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL, "load dwmapi.dll");
    if (!dwm) return;
    g_pDwmFlush = (pfn_DwmFlush)(void *)GetProcAddress(dwm, "DwmFlush");
    CHECK(g_pDwmFlush != NULL, "resolve DwmFlush");
    if (!g_pDwmFlush) return;

    for (int i = 0; i < 8; i++) {
        InterlockedExchange(&g_vb_started, 0);
        HANDLE th = CreateThread(NULL, 0, vblank_wait_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread vblank worker %d", i);
        if (!th) continue;
        while (!InterlockedCompareExchange(&g_vb_started, 0, 0)) Sleep(1);
        Sleep(5); /* let worker enter tt_vblank_wait futex */
        CHECK(TerminateThread(th, 0x1234), "TerminateThread vblank worker %d", i);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join terminated vblank worker %d", i);
        CloseHandle(th);
    }
    /* Main thread DwmFlush still works cleanly after repeated TerminateThread unwinds */
    CHECK(g_pDwmFlush() == S_OK, "DwmFlush on main thread after TerminateThread unwinds");
}

int main(void)
{
    test_h38_sec_02_ncrypt_wrap();
    test_h40_i386_13_large_pe();
    test_h38_com_12_msisip_v1();
    test_h37_wsi_06_vblank_terminate();

    if (g_fails) {
        fprintf(stderr, "TEST_H40_P1_NCRYPT_SIP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H40_P1_NCRYPT_SIP_1440 OK\n");
    return 0;
}
