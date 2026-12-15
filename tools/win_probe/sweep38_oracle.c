/*
 * sweep38_oracle.c - Sweep Pack 38: Deterministic-Seed Multi-Step Sequence Fuzzer #4
 *
 * Covers 5 core COM/OLE/OLEAut & Crypto/CNG/CertStore subsystems (200 steps x 5 = 1,000):
 *   1. fuzz.bstr_var  (200 steps): SysAllocString/Len/ByteLen/ReAlloc/Free,
 *                                  VariantInit/Copy/Clear/ChangeType across 10 VT_* types
 *   2. fuzz.safearray (200 steps): SafeArrayCreate/Vector/Redim/Put/Get/Access/Lock/Copy/Destroy
 *                                  across VT_I4, VT_UI1, VT_BSTR, VT_VARIANT (1D & 2D)
 *   3. fuzz.ole_stg   (200 steps): CreateStreamOnHGlobal (Write/Read/Seek/SetSize/Stat/Clone/CopyTo),
 *                                  StgCreateDocfile (CreateStream/OpenStream/CreateStorage/
 *                                  RenameElement/DestroyElement/Commit/Stat)
 *   4. fuzz.bcrypt    (200 steps): BCrypt SHA256/SHA1/SHA512/HMAC-SHA256 HashData/DuplicateHash/
 *                                  FinishHash, AES-CBC & AES-GCM Encrypt/Decrypt + tamper reject,
 *                                  BCryptDeriveKeyPBKDF2
 *   5. fuzz.crypt32   (200 steps): CryptStringToBinaryW/CryptBinaryToStringW (BASE64/HEX),
 *                                  CryptEncodeObjectEx/DecodeObjectEx (X509_INTEGER/BASIC_CONSTRAINTS2),
 *                                  CertOpenStore(MEMORY), CertAdd/Find/Enum/DeleteCertificate
 *
 * Static imports: ONLY kernel32.dll + CRT (ole32/oleaut32/bcrypt/crypt32 loaded dynamically).
 */

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494138ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* ---- Dynamic imports ---- */
static HMODULE g_ole32, g_oleaut32, g_bcrypt, g_crypt32;

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(LPVOID, DWORD);
typedef void (WINAPI *PFN_CoUninitialize)(void);
typedef void (WINAPI *PFN_CoTaskMemFree)(LPVOID);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
typedef HRESULT (WINAPI *PFN_StgCreateDocfile)(const OLECHAR *, DWORD, DWORD, IStorage **);

typedef BSTR (WINAPI *PFN_SysAllocString)(const OLECHAR *);
typedef BSTR (WINAPI *PFN_SysAllocStringLen)(const OLECHAR *, UINT);
typedef BSTR (WINAPI *PFN_SysAllocStringByteLen)(LPCSTR, UINT);
typedef INT (WINAPI *PFN_SysReAllocStringLen)(BSTR *, const OLECHAR *, UINT);
typedef UINT (WINAPI *PFN_SysStringLen)(BSTR);
typedef UINT (WINAPI *PFN_SysStringByteLen)(BSTR);
typedef void (WINAPI *PFN_SysFreeString)(BSTR);
typedef void (WINAPI *PFN_VariantInit)(VARIANTARG *);
typedef HRESULT (WINAPI *PFN_VariantClear)(VARIANTARG *);
typedef HRESULT (WINAPI *PFN_VariantCopy)(VARIANTARG *, const VARIANTARG *);
typedef HRESULT (WINAPI *PFN_VariantChangeType)(VARIANTARG *, const VARIANTARG *, USHORT, VARTYPE);

typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
typedef SAFEARRAY *(WINAPI *PFN_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
typedef HRESULT (WINAPI *PFN_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
typedef HRESULT (WINAPI *PFN_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
typedef HRESULT (WINAPI *PFN_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
typedef HRESULT (WINAPI *PFN_SafeArrayAccessData)(SAFEARRAY *, void **);
typedef HRESULT (WINAPI *PFN_SafeArrayUnaccessData)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SafeArrayLock)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SafeArrayUnlock)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
typedef HRESULT (WINAPI *PFN_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
typedef HRESULT (WINAPI *PFN_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
typedef UINT (WINAPI *PFN_SafeArrayGetDim)(SAFEARRAY *);
typedef UINT (WINAPI *PFN_SafeArrayGetElemsize)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SafeArrayDestroy)(SAFEARRAY *);

/* Minimal BCrypt definitions (avoiding bcrypt.h version skew) */
typedef LONG TT_NTSTATUS;
typedef PVOID TT_BCRYPT_HANDLE;
typedef struct {
    ULONG cbSize;
    ULONG dwInfoVersion;
    PUCHAR pbNonce;
    ULONG cbNonce;
    PUCHAR pbAuthData;
    ULONG cbAuthData;
    PUCHAR pbTag;
    ULONG cbTag;
    PUCHAR pbMacContext;
    ULONG cbMacContext;
    ULONG cbAAD;
    ULONGLONG cbData;
    ULONG dwFlags;
} TT_BCRYPT_AUTH_MODE_INFO;

typedef TT_NTSTATUS (WINAPI *PFN_BCryptOpenAlgorithmProvider)(TT_BCRYPT_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptCloseAlgorithmProvider)(TT_BCRYPT_HANDLE, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptSetProperty)(TT_BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptCreateHash)(TT_BCRYPT_HANDLE, TT_BCRYPT_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptHashData)(TT_BCRYPT_HANDLE, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptDuplicateHash)(TT_BCRYPT_HANDLE, TT_BCRYPT_HANDLE *, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptFinishHash)(TT_BCRYPT_HANDLE, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptDestroyHash)(TT_BCRYPT_HANDLE);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptGenerateSymmetricKey)(TT_BCRYPT_HANDLE, TT_BCRYPT_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptEncrypt)(TT_BCRYPT_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptDecrypt)(TT_BCRYPT_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptDestroyKey)(TT_BCRYPT_HANDLE);
typedef TT_NTSTATUS (WINAPI *PFN_BCryptDeriveKeyPBKDF2)(TT_BCRYPT_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);

typedef BOOL (WINAPI *PFN_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
typedef BOOL (WINAPI *PFN_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD, PCRYPT_ENCODE_PARA, void *, DWORD *);
typedef BOOL (WINAPI *PFN_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, PCRYPT_DECODE_PARA, void *, DWORD *);
typedef HCERTSTORE (WINAPI *PFN_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
typedef BOOL (WINAPI *PFN_CertCloseStore)(HCERTSTORE, DWORD);
typedef BOOL (WINAPI *PFN_CertAddEncodedCertificateToStore)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertEnumCertificatesInStore)(HCERTSTORE, PCCERT_CONTEXT);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertFindCertificateInStore)(HCERTSTORE, DWORD, DWORD, DWORD, const void *, PCCERT_CONTEXT);
typedef BOOL (WINAPI *PFN_CertDeleteCertificateFromStore)(PCCERT_CONTEXT);
typedef BOOL (WINAPI *PFN_CertFreeCertificateContext)(PCCERT_CONTEXT);

static PFN_CoInitializeEx pCoInitializeEx;
static PFN_CoUninitialize pCoUninitialize;
static PFN_CoTaskMemFree pCoTaskMemFree;
static PFN_CreateStreamOnHGlobal pCreateStreamOnHGlobal;
static PFN_StgCreateDocfile pStgCreateDocfile;

static PFN_SysAllocString pSysAllocString;
static PFN_SysAllocStringLen pSysAllocStringLen;
static PFN_SysAllocStringByteLen pSysAllocStringByteLen;
static PFN_SysReAllocStringLen pSysReAllocStringLen;
static PFN_SysStringLen pSysStringLen;
static PFN_SysStringByteLen pSysStringByteLen;
static PFN_SysFreeString pSysFreeString;
static PFN_VariantInit pVariantInit;
static PFN_VariantClear pVariantClear;
static PFN_VariantCopy pVariantCopy;
static PFN_VariantChangeType pVariantChangeType;

static PFN_SafeArrayCreate pSafeArrayCreate;
static PFN_SafeArrayCreateVector pSafeArrayCreateVector;
static PFN_SafeArrayRedim pSafeArrayRedim;
static PFN_SafeArrayPutElement pSafeArrayPutElement;
static PFN_SafeArrayGetElement pSafeArrayGetElement;
static PFN_SafeArrayAccessData pSafeArrayAccessData;
static PFN_SafeArrayUnaccessData pSafeArrayUnaccessData;
static PFN_SafeArrayLock pSafeArrayLock;
static PFN_SafeArrayUnlock pSafeArrayUnlock;
static PFN_SafeArrayCopy pSafeArrayCopy;
static PFN_SafeArrayGetLBound pSafeArrayGetLBound;
static PFN_SafeArrayGetUBound pSafeArrayGetUBound;
static PFN_SafeArrayGetDim pSafeArrayGetDim;
static PFN_SafeArrayGetElemsize pSafeArrayGetElemsize;
static PFN_SafeArrayDestroy pSafeArrayDestroy;

static PFN_BCryptOpenAlgorithmProvider pBCryptOpenAlgorithmProvider;
static PFN_BCryptCloseAlgorithmProvider pBCryptCloseAlgorithmProvider;
static PFN_BCryptSetProperty pBCryptSetProperty;
static PFN_BCryptCreateHash pBCryptCreateHash;
static PFN_BCryptHashData pBCryptHashData;
static PFN_BCryptDuplicateHash pBCryptDuplicateHash;
static PFN_BCryptFinishHash pBCryptFinishHash;
static PFN_BCryptDestroyHash pBCryptDestroyHash;
static PFN_BCryptGenerateSymmetricKey pBCryptGenerateSymmetricKey;
static PFN_BCryptEncrypt pBCryptEncrypt;
static PFN_BCryptDecrypt pBCryptDecrypt;
static PFN_BCryptDestroyKey pBCryptDestroyKey;
static PFN_BCryptDeriveKeyPBKDF2 pBCryptDeriveKeyPBKDF2;

static PFN_CryptStringToBinaryW pCryptStringToBinaryW;
static PFN_CryptBinaryToStringW pCryptBinaryToStringW;
static PFN_CryptEncodeObjectEx pCryptEncodeObjectEx;
static PFN_CryptDecodeObjectEx pCryptDecodeObjectEx;
static PFN_CertOpenStore pCertOpenStore;
static PFN_CertCloseStore pCertCloseStore;
static PFN_CertAddEncodedCertificateToStore pCertAddEncodedCertificateToStore;
static PFN_CertEnumCertificatesInStore pCertEnumCertificatesInStore;
static PFN_CertFindCertificateInStore pCertFindCertificateInStore;
static PFN_CertDeleteCertificateFromStore pCertDeleteCertificateFromStore;
static PFN_CertFreeCertificateContext pCertFreeCertificateContext;

#define LOAD(mod, name) p##name = (PFN_##name)GetProcAddress(mod, #name)

static int init_libs(void)
{
    g_ole32 = LoadLibraryW(L"ole32.dll");
    g_oleaut32 = LoadLibraryW(L"oleaut32.dll");
    g_bcrypt = LoadLibraryW(L"bcrypt.dll");
    g_crypt32 = LoadLibraryW(L"crypt32.dll");
    if (!g_ole32 || !g_oleaut32 || !g_bcrypt || !g_crypt32) return 0;

    LOAD(g_ole32, CoInitializeEx);
    LOAD(g_ole32, CoUninitialize);
    LOAD(g_ole32, CoTaskMemFree);
    LOAD(g_ole32, CreateStreamOnHGlobal);
    LOAD(g_ole32, StgCreateDocfile);

    LOAD(g_oleaut32, SysAllocString);
    LOAD(g_oleaut32, SysAllocStringLen);
    LOAD(g_oleaut32, SysAllocStringByteLen);
    LOAD(g_oleaut32, SysReAllocStringLen);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_oleaut32, SysStringByteLen);
    LOAD(g_oleaut32, SysFreeString);
    LOAD(g_oleaut32, VariantInit);
    LOAD(g_oleaut32, VariantClear);
    LOAD(g_oleaut32, VariantCopy);
    LOAD(g_oleaut32, VariantChangeType);

    LOAD(g_oleaut32, SafeArrayCreate);
    LOAD(g_oleaut32, SafeArrayCreateVector);
    LOAD(g_oleaut32, SafeArrayRedim);
    LOAD(g_oleaut32, SafeArrayPutElement);
    LOAD(g_oleaut32, SafeArrayGetElement);
    LOAD(g_oleaut32, SafeArrayAccessData);
    LOAD(g_oleaut32, SafeArrayUnaccessData);
    LOAD(g_oleaut32, SafeArrayLock);
    LOAD(g_oleaut32, SafeArrayUnlock);
    LOAD(g_oleaut32, SafeArrayCopy);
    LOAD(g_oleaut32, SafeArrayGetLBound);
    LOAD(g_oleaut32, SafeArrayGetUBound);
    LOAD(g_oleaut32, SafeArrayGetDim);
    LOAD(g_oleaut32, SafeArrayGetElemsize);
    LOAD(g_oleaut32, SafeArrayDestroy);

    LOAD(g_bcrypt, BCryptOpenAlgorithmProvider);
    LOAD(g_bcrypt, BCryptCloseAlgorithmProvider);
    LOAD(g_bcrypt, BCryptSetProperty);
    LOAD(g_bcrypt, BCryptCreateHash);
    LOAD(g_bcrypt, BCryptHashData);
    LOAD(g_bcrypt, BCryptDuplicateHash);
    LOAD(g_bcrypt, BCryptFinishHash);
    LOAD(g_bcrypt, BCryptDestroyHash);
    LOAD(g_bcrypt, BCryptGenerateSymmetricKey);
    LOAD(g_bcrypt, BCryptEncrypt);
    LOAD(g_bcrypt, BCryptDecrypt);
    LOAD(g_bcrypt, BCryptDestroyKey);
    LOAD(g_bcrypt, BCryptDeriveKeyPBKDF2);

    LOAD(g_crypt32, CryptStringToBinaryW);
    LOAD(g_crypt32, CryptBinaryToStringW);
    LOAD(g_crypt32, CryptEncodeObjectEx);
    LOAD(g_crypt32, CryptDecodeObjectEx);
    LOAD(g_crypt32, CertOpenStore);
    LOAD(g_crypt32, CertCloseStore);
    LOAD(g_crypt32, CertAddEncodedCertificateToStore);
    LOAD(g_crypt32, CertEnumCertificatesInStore);
    LOAD(g_crypt32, CertFindCertificateInStore);
    LOAD(g_crypt32, CertDeleteCertificateFromStore);
    LOAD(g_crypt32, CertFreeCertificateContext);
    return 1;
}

/* =========================================================================
 * DOMAIN 1: BSTR & VARIANT State Machine (200 steps)
 * ========================================================================= */
static void fuzz_bstr_var(void)
{
    g_rng = 0x3801111122223333ULL;
    BSTR bstrs[5] = {0};
    VARIANT vars[6];
    for (int i = 0; i < 6; i++) pVariantInit(&vars[i]);

    static const VARTYPE target_vts[8] = {
        VT_I2, VT_I4, VT_I8, VT_UI4, VT_R8, VT_BOOL, VT_BSTR, VT_EMPTY
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.var.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* BSTR Alloc / ByteLen / Len */
            uint32_t si = rng_u32(5);
            if (bstrs[si]) { pSysFreeString(bstrs[si]); bstrs[si] = NULL; }
            uint32_t mode = rng_u32(3);
            if (mode == 0) {
                WCHAR tmp[32]; swprintf(tmp, 32, L"B%d_%u", step, si);
                bstrs[si] = pSysAllocString(tmp);
            } else if (mode == 1) {
                /* Embedded NUL */
                WCHAR tmp[8] = { L'A', 0, L'B', (WCHAR)(L'0' + (step % 10)), 0 };
                bstrs[si] = pSysAllocStringLen(tmp, 4);
            } else {
                /* Odd byte length */
                char tmp[7] = { 1, 2, 3, 4, 5, 6, 7 };
                bstrs[si] = pSysAllocStringByteLen(tmp, 1 + rng_u32(6));
            }
            UINT cl = pSysStringLen(bstrs[si]);
            UINT bl = pSysStringByteLen(bstrs[si]);
            uint32_t crc = bstrs[si] ? crc32_buf(bstrs[si], bl) : 0;
            snprintf(v, sizeof(v), "ba:%u,%u", cl, bl);
            snprintf(ex, sizeof(ex), "s=%u,m=%u,crc=%08x", si, mode, crc);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* SysReAllocStringLen */
            uint32_t si = rng_u32(5);
            UINT nlen = rng_u32(10);
            WCHAR src[12];
            for (UINT i = 0; i < nlen; i++) src[i] = (WCHAR)(L'a' + ((step + i) % 26));
            INT ok = pSysReAllocStringLen(&bstrs[si], rng_u32(3) == 0 ? NULL : src, nlen);
            UINT cl = pSysStringLen(bstrs[si]);
            UINT bl = pSysStringByteLen(bstrs[si]);
            snprintf(v, sizeof(v), "br:%d,%u,%u", ok != 0, cl, bl);
            snprintf(ex, sizeof(ex), "s=%u,req=%u", si, nlen);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* SysFreeString */
            uint32_t si = rng_u32(5);
            pSysFreeString(bstrs[si]);
            bstrs[si] = NULL;
            snprintf(v, sizeof(v), "bf:%u", pSysStringLen(NULL));
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* Populate VARIANT slot with diverse value */
            uint32_t si = rng_u32(6);
            pVariantClear(&vars[si]);
            uint32_t kind = rng_u32(7);
            if (kind == 0) { V_VT(&vars[si]) = VT_I4; V_I4(&vars[si]) = (LONG)(step * 17 - 1500); }
            else if (kind == 1) { V_VT(&vars[si]) = VT_R8; V_R8(&vars[si]) = (double)((step % 37) - 18) * 0.5; }
            else if (kind == 2) { V_VT(&vars[si]) = VT_BOOL; V_BOOL(&vars[si]) = (step & 1) ? VARIANT_TRUE : VARIANT_FALSE; }
            else if (kind == 3) {
                V_VT(&vars[si]) = VT_BSTR;
                static const LPCWSTR strs[5] = { L"42", L"-17", L"true", L"notnum", L"" };
                V_BSTR(&vars[si]) = pSysAllocString(strs[rng_u32(5)]);
            }
            else if (kind == 4) { V_VT(&vars[si]) = VT_NULL; }
            else if (kind == 5) { V_VT(&vars[si]) = VT_UI4; V_UI4(&vars[si]) = (ULONG)(step * 1000u); }
            else { V_VT(&vars[si]) = VT_I2; V_I2(&vars[si]) = (SHORT)((step % 200) - 100); }
            snprintf(v, sizeof(v), "vs:%u", (unsigned)V_VT(&vars[si]));
            snprintf(ex, sizeof(ex), "s=%u,k=%u", si, kind);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* VariantChangeType (out-of-place or in-place) */
            uint32_t dst = rng_u32(6), src = rng_u32(6);
            VARTYPE tvt = target_vts[rng_u32(8)];
            HRESULT hr = pVariantChangeType(&vars[dst], &vars[src], 0, tvt);
            char valbuf[48] = "-";
            if (SUCCEEDED(hr)) {
                VARTYPE vt = V_VT(&vars[dst]);
                if (vt == VT_I2) snprintf(valbuf, sizeof(valbuf), "%d", (int)V_I2(&vars[dst]));
                else if (vt == VT_I4) snprintf(valbuf, sizeof(valbuf), "%ld", (long)V_I4(&vars[dst]));
                else if (vt == VT_I8) snprintf(valbuf, sizeof(valbuf), "%lld", (long long)V_I8(&vars[dst]));
                else if (vt == VT_UI4) snprintf(valbuf, sizeof(valbuf), "%lu", (unsigned long)V_UI4(&vars[dst]));
                else if (vt == VT_R8) snprintf(valbuf, sizeof(valbuf), "%.2f", V_R8(&vars[dst]));
                else if (vt == VT_BOOL) snprintf(valbuf, sizeof(valbuf), "%d", (int)V_BOOL(&vars[dst]));
                else if (vt == VT_BSTR && V_BSTR(&vars[dst]))
                    snprintf(valbuf, sizeof(valbuf), "crc:%08x", crc32_buf(V_BSTR(&vars[dst]), pSysStringByteLen(V_BSTR(&vars[dst]))));
                else snprintf(valbuf, sizeof(valbuf), "vt%u", (unsigned)vt);
            }
            snprintf(v, sizeof(v), "vc:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "d=%u,s=%u,t=%u,v=%s", dst, src, (unsigned)tvt, valbuf);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* VariantCopy */
            uint32_t dst = rng_u32(6), src = rng_u32(6);
            HRESULT hr = pVariantCopy(&vars[dst], &vars[src]);
            snprintf(v, sizeof(v), "vcp:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "d=%u,s=%u,vt=%u", dst, src, (unsigned)V_VT(&vars[dst]));
            emit(k, v, "0", ex);
        } else {
            /* VariantClear */
            uint32_t si = rng_u32(6);
            HRESULT hr = pVariantClear(&vars[si]);
            snprintf(v, sizeof(v), "vcl:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,vt=%u", si, (unsigned)V_VT(&vars[si]));
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 5; i++) if (bstrs[i]) pSysFreeString(bstrs[i]);
    for (int i = 0; i < 6; i++) pVariantClear(&vars[i]);
}

/* =========================================================================
 * DOMAIN 2: SAFEARRAY State Machine (200 steps)
 * ========================================================================= */
typedef struct {
    SAFEARRAY *sa;
    VARTYPE    vt;
    UINT       dims;
    int        locks;
} SaSlot;

static void fuzz_safearray(void)
{
    g_rng = 0x3802222244446666ULL;
    SaSlot slots[5];
    memset(slots, 0, sizeof(slots));
    static const VARTYPE vts[4] = { VT_I4, VT_UI1, VT_BSTR, VT_VARIANT };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.sa.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* SafeArrayCreate / CreateVector */
            uint32_t si = rng_u32(5);
            if (slots[si].sa) {
                while (slots[si].locks > 0) { pSafeArrayUnlock(slots[si].sa); slots[si].locks--; }
                pSafeArrayDestroy(slots[si].sa);
                slots[si].sa = NULL;
            }
            VARTYPE vt = vts[rng_u32(4)];
            UINT dims = (rng_u32(3) == 0) ? 2 : 1;
            SAFEARRAY *sa = NULL;
            if (dims == 1) {
                LONG lb = (LONG)rng_u32(5) - 2;
                ULONG cnt = 1 + rng_u32(8);
                sa = pSafeArrayCreateVector(vt, lb, cnt);
            } else {
                SAFEARRAYBOUND b[2];
                b[0].lLbound = 0; b[0].cElements = 2 + rng_u32(3);
                b[1].lLbound = -1; b[1].cElements = 2 + rng_u32(3);
                sa = pSafeArrayCreate(vt, 2, b);
            }
            if (sa) { slots[si].sa = sa; slots[si].vt = vt; slots[si].dims = dims; slots[si].locks = 0; }
            UINT esz = sa ? pSafeArrayGetElemsize(sa) : 0;
            snprintf(v, sizeof(v), "sc:%d,%u", sa != NULL, esz);
            snprintf(ex, sizeof(ex), "s=%u,vt=%u,d=%u", si, (unsigned)vt, dims);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* PutElement */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sp:skip", "0", "none"); continue; }
            LONG idx[2] = {0, 0};
            LONG lb1 = 0, ub1 = 0;
            pSafeArrayGetLBound(slots[si].sa, 1, &lb1);
            pSafeArrayGetUBound(slots[si].sa, 1, &ub1);
            /* Occasionally test out-of-bounds index */
            idx[0] = (rng_u32(5) == 0) ? (ub1 + 2) : (lb1 + (LONG)(rng_u32((uint32_t)(ub1 - lb1 + 1))));
            if (slots[si].dims == 2) {
                LONG lb2 = 0, ub2 = 0;
                pSafeArrayGetLBound(slots[si].sa, 2, &lb2);
                pSafeArrayGetUBound(slots[si].sa, 2, &ub2);
                idx[1] = lb2 + (LONG)(rng_u32((uint32_t)(ub2 - lb2 + 1)));
            }
            HRESULT hr;
            if (slots[si].vt == VT_I4) {
                LONG val = (LONG)(step * 31 + 7);
                hr = pSafeArrayPutElement(slots[si].sa, idx, &val);
            } else if (slots[si].vt == VT_UI1) {
                BYTE val = (BYTE)(step & 0xFF);
                hr = pSafeArrayPutElement(slots[si].sa, idx, &val);
            } else if (slots[si].vt == VT_BSTR) {
                WCHAR tmp[16]; swprintf(tmp, 16, L"E%d", step);
                BSTR b = pSysAllocString(tmp);
                hr = pSafeArrayPutElement(slots[si].sa, idx, b);
                pSysFreeString(b);
            } else {
                VARIANT vr; pVariantInit(&vr);
                V_VT(&vr) = VT_I4; V_I4(&vr) = step * 5;
                hr = pSafeArrayPutElement(slots[si].sa, idx, &vr);
            }
            snprintf(v, sizeof(v), "sp:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,i0=%ld,i1=%ld", si, (long)idx[0], (long)idx[1]);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* GetElement */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sg:skip", "0", "none"); continue; }
            LONG idx[2] = {0, 0};
            LONG lb1 = 0, ub1 = 0;
            pSafeArrayGetLBound(slots[si].sa, 1, &lb1);
            pSafeArrayGetUBound(slots[si].sa, 1, &ub1);
            idx[0] = (rng_u32(5) == 0) ? (lb1 - 1) : (lb1 + (LONG)(rng_u32((uint32_t)(ub1 - lb1 + 1))));
            if (slots[si].dims == 2) {
                LONG lb2 = 0, ub2 = 0;
                pSafeArrayGetLBound(slots[si].sa, 2, &lb2);
                pSafeArrayGetUBound(slots[si].sa, 2, &ub2);
                idx[1] = lb2 + (LONG)(rng_u32((uint32_t)(ub2 - lb2 + 1)));
            }
            HRESULT hr;
            unsigned long got = 0;
            if (slots[si].vt == VT_I4) {
                LONG val = 0; hr = pSafeArrayGetElement(slots[si].sa, idx, &val); got = (unsigned long)val;
            } else if (slots[si].vt == VT_UI1) {
                BYTE val = 0; hr = pSafeArrayGetElement(slots[si].sa, idx, &val); got = val;
            } else if (slots[si].vt == VT_BSTR) {
                BSTR b = NULL; hr = pSafeArrayGetElement(slots[si].sa, idx, &b);
                got = b ? crc32_buf(b, pSysStringByteLen(b)) : 0;
                if (b) pSysFreeString(b);
            } else {
                VARIANT vr; pVariantInit(&vr);
                hr = pSafeArrayGetElement(slots[si].sa, idx, &vr);
                got = (V_VT(&vr) == VT_I4) ? (unsigned long)V_I4(&vr) : (unsigned long)V_VT(&vr);
                pVariantClear(&vr);
            }
            snprintf(v, sizeof(v), "sg:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,g=%#lx", si, got);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* SafeArrayRedim (also tests failure while locked!) */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sr:skip", "0", "none"); continue; }
            SAFEARRAYBOUND nb;
            nb.lLbound = (LONG)rng_u32(3) - 1;
            nb.cElements = 1 + rng_u32(8);
            HRESULT hr = pSafeArrayRedim(slots[si].sa, &nb);
            LONG lb = 0, ub = 0;
            pSafeArrayGetLBound(slots[si].sa, slots[si].dims, &lb);
            pSafeArrayGetUBound(slots[si].sa, slots[si].dims, &ub);
            snprintf(v, sizeof(v), "sr:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,lk=%d,lb=%ld,ub=%ld", si, slots[si].locks, (long)lb, (long)ub);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* Lock / Unlock */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sl:skip", "0", "none"); continue; }
            if (rng_u32(2) && slots[si].locks < 3) {
                HRESULT hr = pSafeArrayLock(slots[si].sa);
                if (SUCCEEDED(hr)) slots[si].locks++;
                snprintf(v, sizeof(v), "sl:%#lx", (unsigned long)hr);
            } else {
                HRESULT hr = pSafeArrayUnlock(slots[si].sa);
                if (SUCCEEDED(hr) && slots[si].locks > 0) slots[si].locks--;
                snprintf(v, sizeof(v), "su:%#lx", (unsigned long)hr);
            }
            snprintf(ex, sizeof(ex), "s=%u,lk=%d", si, slots[si].locks);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* SafeArrayCopy */
            uint32_t dst = rng_u32(5), src = rng_u32(5);
            if (!slots[src].sa || dst == src) { emit(k, "scp:skip", "0", "skip"); continue; }
            if (slots[dst].sa) {
                while (slots[dst].locks > 0) { pSafeArrayUnlock(slots[dst].sa); slots[dst].locks--; }
                pSafeArrayDestroy(slots[dst].sa);
                slots[dst].sa = NULL;
            }
            SAFEARRAY *cp = NULL;
            HRESULT hr = pSafeArrayCopy(slots[src].sa, &cp);
            if (SUCCEEDED(hr) && cp) {
                slots[dst].sa = cp;
                slots[dst].vt = slots[src].vt;
                slots[dst].dims = slots[src].dims;
                slots[dst].locks = 0;
            }
            snprintf(v, sizeof(v), "scp:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "d=%u,s=%u,dim=%u", dst, src, cp ? pSafeArrayGetDim(cp) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* AccessData + UnaccessData */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sa:skip", "0", "none"); continue; }
            void *p = NULL;
            HRESULT hr1 = pSafeArrayAccessData(slots[si].sa, &p);
            HRESULT hr2 = SUCCEEDED(hr1) ? pSafeArrayUnaccessData(slots[si].sa) : S_OK;
            snprintf(v, sizeof(v), "sa:%#lx,%#lx", (unsigned long)hr1, (unsigned long)hr2);
            snprintf(ex, sizeof(ex), "s=%u,p=%d", si, p != NULL);
            emit(k, v, "0", ex);
        } else {
            /* SafeArrayDestroy (also tests DISP_E_ARRAYISLOCKED when locked!) */
            uint32_t si = rng_u32(5);
            if (!slots[si].sa) { emit(k, "sd:skip", "0", "none"); continue; }
            HRESULT hr = pSafeArrayDestroy(slots[si].sa);
            if (SUCCEEDED(hr)) { slots[si].sa = NULL; slots[si].locks = 0; }
            snprintf(v, sizeof(v), "sd:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,lk=%d", si, slots[si].locks);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 5; i++) if (slots[i].sa) {
        while (slots[i].locks > 0) { pSafeArrayUnlock(slots[i].sa); slots[i].locks--; }
        pSafeArrayDestroy(slots[i].sa);
    }
}

/* =========================================================================
 * DOMAIN 3: OLE IStream (HGlobal) & IStorage (Docfile) (200 steps)
 * ========================================================================= */
static void fuzz_ole_stg(void)
{
    g_rng = 0x3803333366669999ULL;
    IStream *hstm = NULL;
    pCreateStreamOnHGlobal(NULL, TRUE, &hstm);

    WCHAR stg_path[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(stg_path, MAX_PATH, L"%sTitFuzz38_%lu.stg", tmp, (unsigned long)GetCurrentProcessId());
    IStorage *root = NULL;
    pStgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &root);

    static const LPCWSTR snames[4] = { L"StmA", L"StmB", L"StmC", L"StmD" };
    IStream *stms[4] = {0};

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.ole.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0 && hstm) {
            /* HGlobal IStream Write */
            ULONG len = 1 + rng_u32(64);
            BYTE buf[64];
            for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)((step * 19 + i) & 0xFF);
            ULONG wr = 0;
            HRESULT hr = IStream_Write(hstm, buf, len, &wr);
            snprintf(v, sizeof(v), "hw:%#lx,%lu", (unsigned long)hr, (unsigned long)wr);
            emit(k, v, "0", "hstm");
        } else if (op == 1 && hstm) {
            /* HGlobal IStream Seek + Read */
            LARGE_INTEGER off;
            DWORD orig = rng_u32(3); /* STREAM_SEEK_SET/CUR/END */
            off.QuadPart = (orig == STREAM_SEEK_SET) ? (LONGLONG)rng_u32(128) :
                           (orig == STREAM_SEEK_END) ? -(LONGLONG)rng_u32(32) :
                           (LONGLONG)((int)rng_u32(33) - 16);
            ULARGE_INTEGER np; np.QuadPart = 0;
            HRESULT hs = IStream_Seek(hstm, off, orig, &np);
            BYTE buf[48]; memset(buf, 0, sizeof(buf));
            ULONG rd = 0;
            HRESULT hr = IStream_Read(hstm, buf, 1 + rng_u32(48), &rd);
            snprintf(v, sizeof(v), "hr:%#lx,%#lx,%lu", (unsigned long)hs, (unsigned long)hr, (unsigned long)rd);
            snprintf(ex, sizeof(ex), "o=%lu,pos=%llu,crc=%08x", (unsigned long)orig, (unsigned long long)np.QuadPart, crc32_buf(buf, rd));
            emit(k, v, "0", ex);
        } else if (op == 2 && hstm) {
            /* HGlobal IStream SetSize + Stat */
            ULARGE_INTEGER ns; ns.QuadPart = rng_u32(256);
            HRESULT hr = IStream_SetSize(hstm, ns);
            STATSTG st; memset(&st, 0, sizeof(st));
            HRESULT hst = IStream_Stat(hstm, &st, STATFLAG_NONAME);
            snprintf(v, sizeof(v), "hs:%#lx,%#lx", (unsigned long)hr, (unsigned long)hst);
            snprintf(ex, sizeof(ex), "sz=%llu,ty=%lu", (unsigned long long)st.cbSize.QuadPart, (unsigned long)st.type);
            emit(k, v, "0", ex);
        } else if (op == 3 && hstm) {
            /* HGlobal IStream Clone + Read */
            IStream *cl = NULL;
            HRESULT hc = IStream_Clone(hstm, &cl);
            BYTE buf[32]; ULONG rd = 0;
            if (SUCCEEDED(hc) && cl) {
                IStream_Read(cl, buf, 32, &rd);
                IStream_Release(cl);
            }
            snprintf(v, sizeof(v), "hcl:%#lx,%lu", (unsigned long)hc, (unsigned long)rd);
            snprintf(ex, sizeof(ex), "crc=%08x", crc32_buf(buf, rd));
            emit(k, v, "0", ex);
        } else if (op == 4 && root) {
            /* Docfile CreateStream */
            uint32_t si = rng_u32(4);
            if (stms[si]) { IStream_Release(stms[si]); stms[si] = NULL; }
            DWORD mode = STGM_READWRITE | STGM_SHARE_EXCLUSIVE | (rng_u32(2) ? STGM_CREATE : STGM_FAILIFTHERE);
            HRESULT hr = IStorage_CreateStream(root, snames[si], mode, 0, 0, &stms[si]);
            snprintf(v, sizeof(v), "dc:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u,cr=%d", si, (mode & STGM_CREATE) != 0);
            emit(k, v, "0", ex);
        } else if (op == 5 && root) {
            /* Docfile OpenStream */
            uint32_t si = rng_u32(4);
            if (stms[si]) { IStream_Release(stms[si]); stms[si] = NULL; }
            HRESULT hr = IStorage_OpenStream(root, snames[si], NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stms[si]);
            snprintf(v, sizeof(v), "do:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        } else if (op == 6 && root) {
            /* Docfile Stream Write / Seek / Read */
            uint32_t si = rng_u32(4);
            if (!stms[si]) { emit(k, "drw:skip", "0", "closed"); continue; }
            if (rng_u32(2)) {
                ULONG len = 1 + rng_u32(96);
                BYTE buf[96];
                for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)((step * 23 + i * 3) & 0xFF);
                ULONG wr = 0;
                HRESULT hr = IStream_Write(stms[si], buf, len, &wr);
                snprintf(v, sizeof(v), "dw:%#lx,%lu", (unsigned long)hr, (unsigned long)wr);
                snprintf(ex, sizeof(ex), "s=%u", si);
                emit(k, v, "0", ex);
            } else {
                LARGE_INTEGER z; z.QuadPart = 0;
                IStream_Seek(stms[si], z, STREAM_SEEK_SET, NULL);
                BYTE buf[128]; ULONG rd = 0;
                HRESULT hr = IStream_Read(stms[si], buf, sizeof(buf), &rd);
                snprintf(v, sizeof(v), "dr:%#lx,%lu", (unsigned long)hr, (unsigned long)rd);
                snprintf(ex, sizeof(ex), "s=%u,crc=%08x", si, crc32_buf(buf, rd));
                emit(k, v, "0", ex);
            }
        } else if (op == 7 && root) {
            /* Docfile DestroyElement (close stream first if open) */
            uint32_t si = rng_u32(4);
            if (stms[si]) { IStream_Release(stms[si]); stms[si] = NULL; }
            HRESULT hr = IStorage_DestroyElement(root, snames[si]);
            snprintf(v, sizeof(v), "dd:%#lx", (unsigned long)hr);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        } else if (root) {
            /* Docfile Commit */
            HRESULT hr = IStorage_Commit(root, STGC_DEFAULT);
            snprintf(v, sizeof(v), "dcm:%#lx", (unsigned long)hr);
            emit(k, v, "0", "ok");
        } else {
            emit(k, "ole:skip", "0", "none");
        }
    }

    for (int i = 0; i < 4; i++) if (stms[i]) IStream_Release(stms[i]);
    if (root) IStorage_Release(root);
    if (hstm) IStream_Release(hstm);
    DeleteFileW(stg_path);
}

/* =========================================================================
 * DOMAIN 4: CNG BCrypt Hash, HMAC, AES-CBC, AES-GCM, PBKDF2 (200 steps)
 * ========================================================================= */
static void fuzz_bcrypt(void)
{
    g_rng = 0x380444448888CCCCULL;
    TT_BCRYPT_HANDLE alg_sha256 = NULL, alg_hmac = NULL, alg_cbc = NULL, alg_gcm = NULL;
    pBCryptOpenAlgorithmProvider(&alg_sha256, L"SHA256", NULL, 0);
    pBCryptOpenAlgorithmProvider(&alg_hmac, L"SHA256", NULL, 0x00000008 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */);
    pBCryptOpenAlgorithmProvider(&alg_cbc, L"AES", NULL, 0);
    if (alg_cbc) pBCryptSetProperty(alg_cbc, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", sizeof(L"ChainingModeCBC"), 0);
    pBCryptOpenAlgorithmProvider(&alg_gcm, L"AES", NULL, 0);
    if (alg_gcm) pBCryptSetProperty(alg_gcm, L"ChainingMode", (PUCHAR)L"ChainingModeGCM", sizeof(L"ChainingModeGCM"), 0);

    TT_BCRYPT_HANDLE hashes[4] = {0};
    int hash_done[4] = {0};

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.bc.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* BCryptCreateHash (SHA256 or HMAC-SHA256) */
            uint32_t si = rng_u32(4);
            if (hashes[si]) { pBCryptDestroyHash(hashes[si]); hashes[si] = NULL; }
            int hmac = rng_u32(2);
            BYTE secret[16];
            for (int i = 0; i < 16; i++) secret[i] = (BYTE)((step + i * 5) & 0xFF);
            TT_NTSTATUS st = hmac
                ? pBCryptCreateHash(alg_hmac, &hashes[si], NULL, 0, secret, 16, 0)
                : pBCryptCreateHash(alg_sha256, &hashes[si], NULL, 0, NULL, 0, 0);
            hash_done[si] = 0;
            snprintf(v, sizeof(v), "ch:%#lx", (unsigned long)st);
            snprintf(ex, sizeof(ex), "s=%u,hm=%d", si, hmac);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* BCryptHashData */
            uint32_t si = rng_u32(4);
            if (!hashes[si] || hash_done[si]) { emit(k, "hd:skip", "0", "none"); continue; }
            ULONG len = rng_u32(65);
            BYTE buf[64];
            for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)((step * 11 + i) & 0xFF);
            TT_NTSTATUS st = pBCryptHashData(hashes[si], buf, len, 0);
            snprintf(v, sizeof(v), "hd:%#lx", (unsigned long)st);
            snprintf(ex, sizeof(ex), "s=%u,l=%lu", si, (unsigned long)len);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* BCryptDuplicateHash */
            uint32_t dst = rng_u32(4), src = rng_u32(4);
            if (!hashes[src] || hash_done[src] || dst == src) { emit(k, "dh:skip", "0", "none"); continue; }
            if (hashes[dst]) { pBCryptDestroyHash(hashes[dst]); hashes[dst] = NULL; }
            TT_NTSTATUS st = pBCryptDuplicateHash(hashes[src], &hashes[dst], NULL, 0, 0);
            hash_done[dst] = 0;
            snprintf(v, sizeof(v), "dh:%#lx", (unsigned long)st);
            snprintf(ex, sizeof(ex), "d=%u,s=%u", dst, src);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* BCryptFinishHash */
            uint32_t si = rng_u32(4);
            if (!hashes[si] || hash_done[si]) { emit(k, "fh:skip", "0", "none"); continue; }
            BYTE digest[32]; memset(digest, 0, sizeof(digest));
            TT_NTSTATUS st = pBCryptFinishHash(hashes[si], digest, 32, 0);
            hash_done[si] = 1;
            snprintf(v, sizeof(v), "fh:%#lx", (unsigned long)st);
            snprintf(ex, sizeof(ex), "s=%u,crc=%08x", si, crc32_buf(digest, 32));
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* AES-128/256 CBC Encrypt + Decrypt round-trip */
            ULONG klen = rng_u32(2) ? 16 : 32;
            BYTE key[32], iv1[16], iv2[16], pt[64], ct[80], dec[80];
            for (ULONG i = 0; i < klen; i++) key[i] = (BYTE)((step * 7 + i) & 0xFF);
            for (int i = 0; i < 16; i++) iv1[i] = iv2[i] = (BYTE)((step * 3 + i) & 0xFF);
            int pad = rng_u32(2);
            ULONG plen = pad ? (1 + rng_u32(47)) : (16 * (1 + rng_u32(3)));
            for (ULONG i = 0; i < plen; i++) pt[i] = (BYTE)((step + i * 13) & 0xFF);
            TT_BCRYPT_HANDLE hk = NULL;
            TT_NTSTATUS s1 = pBCryptGenerateSymmetricKey(alg_cbc, &hk, NULL, 0, key, klen, 0);
            ULONG clen = 0, dlen = 0;
            ULONG fl = pad ? 1u /* BCRYPT_BLOCK_PADDING */ : 0u;
            TT_NTSTATUS s2 = hk ? pBCryptEncrypt(hk, pt, plen, NULL, iv1, 16, ct, sizeof(ct), &clen, fl) : -1;
            TT_NTSTATUS s3 = hk ? pBCryptDecrypt(hk, ct, clen, NULL, iv2, 16, dec, sizeof(dec), &dlen, fl) : -1;
            int eq = (s3 == 0 && dlen == plen && memcmp(pt, dec, plen) == 0);
            if (hk) pBCryptDestroyKey(hk);
            snprintf(v, sizeof(v), "cbc:%#lx,%#lx,%#lx", (unsigned long)s1, (unsigned long)s2, (unsigned long)s3);
            snprintf(ex, sizeof(ex), "kl=%lu,pad=%d,eq=%d,ct=%08x", (unsigned long)klen, pad, eq, crc32_buf(ct, clen));
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* AES-GCM Encrypt + Decrypt + Tamper Tag Check */
            BYTE key[16], nonce[12], aad[16], pt[48], ct[48], dec[48], tag[16];
            for (int i = 0; i < 16; i++) key[i] = (BYTE)((step * 5 + i) & 0xFF);
            for (int i = 0; i < 12; i++) nonce[i] = (BYTE)((step * 9 + i) & 0xFF);
            for (int i = 0; i < 16; i++) aad[i] = (BYTE)((step + i) & 0xFF);
            ULONG plen = rng_u32(49), alen = rng_u32(17);
            for (ULONG i = 0; i < plen; i++) pt[i] = (BYTE)((step * 17 + i) & 0xFF);
            TT_BCRYPT_HANDLE hk = NULL;
            pBCryptGenerateSymmetricKey(alg_gcm, &hk, NULL, 0, key, 16, 0);
            TT_BCRYPT_AUTH_MODE_INFO ai;
            memset(&ai, 0, sizeof(ai));
            ai.cbSize = sizeof(ai); ai.dwInfoVersion = 1;
            ai.pbNonce = nonce; ai.cbNonce = 12;
            ai.pbAuthData = alen ? aad : NULL; ai.cbAuthData = alen;
            ai.pbTag = tag; ai.cbTag = 16;
            ULONG clen = 0, dlen = 0;
            TT_NTSTATUS se = hk ? pBCryptEncrypt(hk, pt, plen, &ai, NULL, 0, ct, sizeof(ct), &clen, 0) : -1;
            int tamper = (rng_u32(3) == 0);
            if (tamper) tag[0] ^= 0x01;
            TT_NTSTATUS sd = hk ? pBCryptDecrypt(hk, ct, clen, &ai, NULL, 0, dec, sizeof(dec), &dlen, 0) : -1;
            int eq = (!tamper && sd == 0 && dlen == plen && memcmp(pt, dec, plen) == 0);
            if (hk) pBCryptDestroyKey(hk);
            snprintf(v, sizeof(v), "gcm:%#lx,%#lx", (unsigned long)se, (unsigned long)sd);
            snprintf(ex, sizeof(ex), "t=%d,eq=%d,ct=%08x,tg=%08x", tamper, eq, crc32_buf(ct, clen), crc32_buf(tag, 16));
            emit(k, v, "0", ex);
        } else {
            /* BCryptDeriveKeyPBKDF2 */
            BYTE pwd[16], salt[16], dk[32];
            ULONG plen = 1 + rng_u32(16), slen = 1 + rng_u32(16);
            for (ULONG i = 0; i < plen; i++) pwd[i] = (BYTE)(0x41 + ((step + i) % 26));
            for (ULONG i = 0; i < slen; i++) salt[i] = (BYTE)((step * 7 + i) & 0xFF);
            ULONGLONG iters = 1 + rng_u32(10);
            memset(dk, 0, sizeof(dk));
            TT_NTSTATUS st = pBCryptDeriveKeyPBKDF2(alg_hmac, pwd, plen, salt, slen, iters, dk, 32, 0);
            snprintf(v, sizeof(v), "pb:%#lx", (unsigned long)st);
            snprintf(ex, sizeof(ex), "it=%llu,crc=%08x", (unsigned long long)iters, crc32_buf(dk, 32));
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 4; i++) if (hashes[i]) pBCryptDestroyHash(hashes[i]);
    if (alg_sha256) pBCryptCloseAlgorithmProvider(alg_sha256, 0);
    if (alg_hmac) pBCryptCloseAlgorithmProvider(alg_hmac, 0);
    if (alg_cbc) pBCryptCloseAlgorithmProvider(alg_cbc, 0);
    if (alg_gcm) pBCryptCloseAlgorithmProvider(alg_gcm, 0);
}

/* =========================================================================
 * DOMAIN 5: Crypt32 Base64/Hex, ASN.1 Encode/Decode, & CertStore (200 steps)
 * ========================================================================= */
/* Minimal valid DER-encoded self-signed X.509 v1 cert template (3 variants differing in serial byte) */
static const BYTE k_cert_der[] = {
    0x30,0x82,0x01,0x1d,0x30,0x81,0xc7,0x02,0x01,0x01,0x30,0x0d,0x06,0x09,0x2a,0x86,
    0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b,0x05,0x00,0x30,0x14,0x31,0x12,0x30,0x10,0x06,
    0x03,0x55,0x04,0x03,0x0c,0x09,0x54,0x69,0x74,0x46,0x75,0x7a,0x7a,0x33,0x38,0x30,
    0x1e,0x17,0x0d,0x32,0x35,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,
    0x17,0x0d,0x33,0x35,0x30,0x31,0x30,0x31,0x30,0x30,0x30,0x30,0x30,0x30,0x5a,0x30,
    0x14,0x31,0x12,0x30,0x10,0x06,0x03,0x55,0x04,0x03,0x0c,0x09,0x54,0x69,0x74,0x46,
    0x75,0x7a,0x7a,0x33,0x38,0x30,0x5c,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,
    0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x4b,0x00,0x30,0x48,0x02,0x41,0x00,0xb5,0x45,
    0x33,0x22,0x11,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,
    0xf0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x02,
    0x03,0x01,0x00,0x01,0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,
    0x0b,0x05,0x00,0x03,0x41,0x00,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,
    0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,
    0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23,0x24,
    0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,0x31,0x32,0x33,0x34,
    0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d
};

static void fuzz_crypt32(void)
{
    g_rng = 0x38055555AAAAFFFFULL;
    HCERTSTORE store = pCertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.c32.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0) {
            /* CryptBinaryToStringW + CryptStringToBinaryW round-trip */
            static const DWORD bflags[4] = {
                CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                CRYPT_STRING_BASE64,
                CRYPT_STRING_HEXRAW | CRYPT_STRING_NOCRLF,
                CRYPT_STRING_HEX
            };
            static const DWORD sflags[4] = {
                CRYPT_STRING_BASE64, CRYPT_STRING_BASE64,
                CRYPT_STRING_HEXRAW, CRYPT_STRING_HEX
            };
            uint32_t fi = rng_u32(4);
            DWORD blen = 1 + rng_u32(48);
            BYTE src[48], dec[64];
            for (DWORD i = 0; i < blen; i++) src[i] = (BYTE)((step * 17 + i * 7) & 0xFF);
            WCHAR str[256]; DWORD slen = 256;
            BOOL ok1 = pCryptBinaryToStringW(src, blen, bflags[fi], str, &slen);
            DWORD dlen = sizeof(dec);
            BOOL ok2 = ok1 ? pCryptStringToBinaryW(str, slen, sflags[fi], dec, &dlen, NULL, NULL) : FALSE;
            int eq = (ok2 && dlen == blen && memcmp(src, dec, blen) == 0);
            snprintf(v, sizeof(v), "b64:%d,%d,%d", ok1 != 0, ok2 != 0, eq);
            snprintf(ex, sizeof(ex), "f=%u,sl=%lu,crc=%08x", fi, (unsigned long)slen, ok1 ? crc32_buf(str, slen * sizeof(WCHAR)) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* CryptEncodeObjectEx / DecodeObjectEx X509_INTEGER */
            int val = (int)rng_u32(100000) - 50000;
            BYTE der[32]; DWORD dlen = sizeof(der);
            BOOL ok1 = pCryptEncodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, &val, 0, NULL, der, &dlen);
            int dec = 0; DWORD olen = sizeof(dec);
            BOOL ok2 = ok1 ? pCryptDecodeObjectEx(X509_ASN_ENCODING, X509_INTEGER, der, dlen, 0, NULL, &dec, &olen) : FALSE;
            snprintf(v, sizeof(v), "ei:%d,%d,%d", ok1 != 0, ok2 != 0, dec == val);
            snprintf(ex, sizeof(ex), "dl=%lu,crc=%08x", (unsigned long)dlen, ok1 ? crc32_buf(der, dlen) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* CryptEncodeObjectEx / DecodeObjectEx X509_BASIC_CONSTRAINTS2 */
            CERT_BASIC_CONSTRAINTS2_INFO bc;
            bc.fCA = rng_u32(2) ? TRUE : FALSE;
            bc.fPathLenConstraint = bc.fCA && rng_u32(2);
            bc.dwPathLenConstraint = bc.fPathLenConstraint ? rng_u32(5) : 0;
            BYTE der[64]; DWORD dlen = sizeof(der);
            BOOL ok1 = pCryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, der, &dlen);
            CERT_BASIC_CONSTRAINTS2_INFO out; memset(&out, 0, sizeof(out));
            DWORD olen = sizeof(out);
            BOOL ok2 = ok1 ? pCryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, der, dlen, 0, NULL, &out, &olen) : FALSE;
            int eq = (ok2 && (out.fCA != 0) == (bc.fCA != 0) && (out.fPathLenConstraint != 0) == (bc.fPathLenConstraint != 0) && out.dwPathLenConstraint == bc.dwPathLenConstraint);
            snprintf(v, sizeof(v), "bc2:%d,%d,%d", ok1 != 0, ok2 != 0, eq);
            snprintf(ex, sizeof(ex), "dl=%lu,crc=%08x", (unsigned long)dlen, ok1 ? crc32_buf(der, dlen) : 0u);
            emit(k, v, "0", ex);
        } else if (op == 3 && store) {
            /* CertAddEncodedCertificateToStore (serial 1..4 with ADD_NEW / REPLACE_EXISTING) */
            BYTE der[sizeof(k_cert_der)];
            memcpy(der, k_cert_der, sizeof(der));
            BYTE ser = (BYTE)(1 + rng_u32(4));
            der[9] = ser;
            DWORD disp = rng_u32(2) ? CERT_STORE_ADD_NEW : CERT_STORE_ADD_REPLACE_EXISTING;
            SetLastError(0);
            BOOL ok = pCertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, der, sizeof(der), disp, NULL);
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ca:%d", ok != 0);
            snprintf(e, sizeof(e), "%#lx", (unsigned long)err);
            snprintf(ex, sizeof(ex), "ser=%u,d=%lu", ser, (unsigned long)disp);
            emit(k, v, e, ex);
        } else if (op == 4 && store) {
            /* CertEnumCertificatesInStore count + serial bitmask */
            PCCERT_CONTEXT ctx = NULL;
            int cnt = 0; unsigned mask = 0;
            while ((ctx = pCertEnumCertificatesInStore(store, ctx)) != NULL) {
                cnt++;
                if (ctx->pCertInfo && ctx->pCertInfo->SerialNumber.cbData == 1)
                    mask |= (1u << (ctx->pCertInfo->SerialNumber.pbData[0] & 7u));
            }
            snprintf(v, sizeof(v), "ce:%d,%#x", cnt, mask);
            emit(k, v, "0", "enum");
        } else if (store) {
            /* Find by serial & delete */
            BYTE ser = (BYTE)(1 + rng_u32(4));
            PCCERT_CONTEXT ctx = NULL, target = NULL;
            while ((ctx = pCertEnumCertificatesInStore(store, ctx)) != NULL) {
                if (ctx->pCertInfo && ctx->pCertInfo->SerialNumber.cbData == 1 &&
                    ctx->pCertInfo->SerialNumber.pbData[0] == ser) {
                    target = ctx;
                    break;
                }
            }
            BOOL del = target ? pCertDeleteCertificateFromStore(target) : FALSE;
            snprintf(v, sizeof(v), "cd:%d,%d", target != NULL, del != 0);
            snprintf(ex, sizeof(ex), "ser=%u", ser);
            emit(k, v, "0", ex);
        } else {
            emit(k, "c32:skip", "0", "none");
        }
    }

    if (store) pCertCloseStore(store, 0);
}

int main(void)
{
    if (!init_libs()) {
        emit("init", "FAIL", "0", "load_failed");
        return 1;
    }
    pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    fuzz_bstr_var();
    fuzz_safearray();
    fuzz_ole_stg();
    fuzz_bcrypt();
    fuzz_crypt32();
    pCoUninitialize();
    return 0;
}
