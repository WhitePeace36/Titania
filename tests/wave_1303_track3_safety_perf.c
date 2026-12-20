/*
 * Wave 1303 regression test: Track 3 P0 Safety, Crypto/Net/ABI/Lock, Perf & Dead-Code Sweep
 * - wininet: APP_CACHE_GROUP_INFO i386/x64 ABI layout (sizeof == 24, offsetof(size) == 16)
 * - bcrypt / ncrypt: bad guest pointers return STATUS_INVALID_PARAMETER / NTE_INVALID_PARAMETER
 * - dnsapi: Dns_SkipPacketName / Dns_ReadPacketName reject reserved 0x40..0xBF & overflow-safe bounds
 * - security: unaligned NtQueryInformationToken / GetTokenInformation / GetAclInformation / SDDL
 * - rasapi32: RasGetAutodialParamW/A NULL value size query + bad pointers
 * - bcp47langs: GetFontFallbackLanguageList(NULL, 0) size query -> HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
 * - httpapi: chunked multi-read entity body (decoded_off cursor + lazy compaction)
 * - ws2_32: WSASetLastError / WSAGetLastError sanity
 * - mapi32: WrapCompressedRTFStream(MAPI_MODIFY) flush outside lock
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <objbase.h>
#include <sddl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define BAD_PTR ((void *)(uintptr_t)0x1000)

/* --- 1. WinINet APP_CACHE_GROUP_INFO ABI layout --- */
typedef struct TestAppCacheGroupInfo {
    WCHAR *pwszManifestUrl;
    FILETIME ftLastAccessTime;
    ULONGLONG ullSize;
} TestAppCacheGroupInfo;

static void test_appcache_abi(void)
{
    CHK(sizeof(TestAppCacheGroupInfo) == 24, "TestAppCacheGroupInfo sizeof=%u, expected 24",
        (unsigned)sizeof(TestAppCacheGroupInfo));
    CHK(offsetof(TestAppCacheGroupInfo, ullSize) == 16, "TestAppCacheGroupInfo offsetof(ullSize)=%u, expected 16",
        (unsigned)offsetof(TestAppCacheGroupInfo, ullSize));
#if defined(_M_IX86) || defined(__i386__)
    CHK(offsetof(TestAppCacheGroupInfo, ftLastAccessTime) == 4, "i386 ftLastAccessTime off=%u",
        (unsigned)offsetof(TestAppCacheGroupInfo, ftLastAccessTime));
#else
    CHK(offsetof(TestAppCacheGroupInfo, ftLastAccessTime) == 8, "x64 ftLastAccessTime off=%u",
        (unsigned)offsetof(TestAppCacheGroupInfo, ftLastAccessTime));
#endif

    typedef DWORD (WINAPI *pCheckManifest)(LPCWSTR, LPCWSTR, const BYTE *, DWORD, const BYTE *, DWORD, DWORD *, void **);
    typedef DWORD (WINAPI *pGetInfo)(void *, TestAppCacheGroupInfo *);
    typedef void  (WINAPI *pCloseHandle)(void *);
    HMODULE hm = LoadLibraryA("wininet.dll");
    CHK(hm != NULL, "LoadLibrary(wininet.dll) failed");
    if (!hm) return;
    pCheckManifest fn_chk = (pCheckManifest)GetProcAddress(hm, "AppCacheCheckManifest");
    pGetInfo fn_info = (pGetInfo)GetProcAddress(hm, "AppCacheGetInfo");
    pCloseHandle fn_close = (pCloseHandle)GetProcAddress(hm, "AppCacheCloseHandle");
    CHK(fn_chk && fn_info && fn_close, "AppCache exports missing");
    if (!fn_chk || !fn_info || !fn_close) return;

    DWORD state = 0;
    void *h = NULL;
    DWORD r = fn_chk(L"https://example.invalid/app", L"https://example.invalid/app.manifest",
                     NULL, 0, NULL, 0, &state, &h);
    CHK(r == 0 && h != NULL, "AppCacheCheckManifest r=%lu h=%p", (unsigned long)r, h);
    if (r == 0 && h) {
        TestAppCacheGroupInfo info;
        memset(&info, 0xCC, sizeof info);
        info.ullSize = 0xDEADBEEFCAFEBABEULL;
        r = fn_info(h, &info);
        CHK(r == 0, "AppCacheGetInfo r=%lu", (unsigned long)r);
        CHK(info.pwszManifestUrl != NULL && wcscmp(info.pwszManifestUrl, L"https://example.invalid/app.manifest") == 0,
            "AppCacheGetInfo manifest_url mismatch");
        CHK(info.ftLastAccessTime.dwHighDateTime != 0 && info.ftLastAccessTime.dwHighDateTime != 0xCCCCCCCCu,
            "AppCacheGetInfo ftLastAccessTime high=%#lx", (unsigned long)info.ftLastAccessTime.dwHighDateTime);
        CHK(info.ullSize == 0, "AppCacheGetInfo ullSize=%#llx, expected 0 (ABI misalignment if non-zero!)",
            (unsigned long long)info.ullSize);
        if (info.pwszManifestUrl) HeapFree(GetProcessHeap(), 0, info.pwszManifestUrl);
        fn_close(h);
    }
}

/* --- 2. BCrypt* & NCrypt* bad guest pointer probing --- */
typedef LONG NTSTATUS_T;
#define ST_INVALID_PARAM ((NTSTATUS_T)0xC000000DL)
#define NTE_INVALID_PARAM ((LONG)0x80090027L)

typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } TestBCBuf;
typedef struct { ULONG ulVersion, cBuffers; TestBCBuf *pBuffers; } TestBCDesc;

static void test_bcrypt_ncrypt_probes(void)
{
    HMODULE hb = LoadLibraryA("bcrypt.dll");
    HMODULE hn = LoadLibraryA("ncrypt.dll");
    CHK(hb != NULL && hn != NULL, "LoadLibrary bcrypt/ncrypt failed");
    if (!hb || !hn) return;

    typedef NTSTATUS_T (WINAPI *pBOpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS_T (WINAPI *pBCloseAlg)(void *, ULONG);
    typedef NTSTATUS_T (WINAPI *pBGenSym)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBGenKP)(void *, void **, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBFinKP)(void *, ULONG);
    typedef NTSTATUS_T (WINAPI *pBImpKP)(void *, void *, LPCWSTR, void **, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBExpK)(void *, void *, LPCWSTR, BYTE *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS_T (WINAPI *pBImpK)(void *, void *, LPCWSTR, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBDestK)(void *);
    typedef NTSTATUS_T (WINAPI *pBSecAgr)(void *, void *, void **, ULONG);
    typedef NTSTATUS_T (WINAPI *pBDestSec)(void *);
    typedef NTSTATUS_T (WINAPI *pBDerive)(void *, LPCWSTR, void *, BYTE *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS_T (WINAPI *pBKeyDeriv)(void *, void *, BYTE *, ULONG, ULONG *, ULONG);
    typedef NTSTATUS_T (WINAPI *pBPbkdf2)(void *, BYTE *, ULONG, BYTE *, ULONG, ULONGLONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBCreateHash)(void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG);
    typedef NTSTATUS_T (WINAPI *pBDestHash)(void *);
    typedef NTSTATUS_T (WINAPI *pBDeriveCapi)(void *, void *, BYTE *, ULONG, ULONG);

    pBOpenAlg bOpenAlg = (pBOpenAlg)GetProcAddress(hb, "BCryptOpenAlgorithmProvider");
    pBCloseAlg bCloseAlg = (pBCloseAlg)GetProcAddress(hb, "BCryptCloseAlgorithmProvider");
    pBGenSym bGenSym = (pBGenSym)GetProcAddress(hb, "BCryptGenerateSymmetricKey");
    pBGenKP bGenKP = (pBGenKP)GetProcAddress(hb, "BCryptGenerateKeyPair");
    pBFinKP bFinKP = (pBFinKP)GetProcAddress(hb, "BCryptFinalizeKeyPair");
    pBImpKP bImpKP = (pBImpKP)GetProcAddress(hb, "BCryptImportKeyPair");
    pBExpK bExpK = (pBExpK)GetProcAddress(hb, "BCryptExportKey");
    pBImpK bImpK = (pBImpK)GetProcAddress(hb, "BCryptImportKey");
    pBDestK bDestK = (pBDestK)GetProcAddress(hb, "BCryptDestroyKey");
    pBSecAgr bSecAgr = (pBSecAgr)GetProcAddress(hb, "BCryptSecretAgreement");
    pBDestSec bDestSec = (pBDestSec)GetProcAddress(hb, "BCryptDestroySecret");
    pBDerive bDerive = (pBDerive)GetProcAddress(hb, "BCryptDeriveKey");
    pBKeyDeriv bKeyDeriv = (pBKeyDeriv)GetProcAddress(hb, "BCryptKeyDerivation");
    pBPbkdf2 bPbkdf2 = (pBPbkdf2)GetProcAddress(hb, "BCryptDeriveKeyPBKDF2");
    pBCreateHash bCreateHash = (pBCreateHash)GetProcAddress(hb, "BCryptCreateHash");
    pBDestHash bDestHash = (pBDestHash)GetProcAddress(hb, "BCryptDestroyHash");
    pBDeriveCapi bDeriveCapi = (pBDeriveCapi)GetProcAddress(hb, "BCryptDeriveKeyCapi");

    void *aes = NULL, *ecdh = NULL, *sha = NULL, *hmac = NULL;
    BYTE key16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    void *sk = NULL, *kp1 = NULL, *kp2 = NULL, *sec = NULL, *hh = NULL;
    ULONG res = 0;
    BYTE buf[64];

    CHK(bOpenAlg(&aes, L"AES", NULL, 0) == 0, "BCryptOpenAlgorithmProvider(AES)");
    CHK(bGenSym(aes, (void **)BAD_PTR, NULL, 0, key16, 16, 0) == ST_INVALID_PARAM, "BCryptGenerateSymmetricKey bad out");
    CHK(bGenSym(aes, &sk, NULL, 0, (BYTE *)BAD_PTR, 16, 0) == ST_INVALID_PARAM, "BCryptGenerateSymmetricKey bad secret");
    CHK(bGenSym(aes, &sk, (BYTE *)BAD_PTR, 1024, key16, 16, 0) == ST_INVALID_PARAM, "BCryptGenerateSymmetricKey bad obj");
    CHK(bGenSym(aes, &sk, NULL, 0, key16, 16, 0) == 0, "BCryptGenerateSymmetricKey valid");
    CHK(bImpK(aes, NULL, (LPCWSTR)BAD_PTR, &sk, NULL, 0, buf, 32, 0) == ST_INVALID_PARAM, "BCryptImportKey bad type");
    CHK(bImpK(aes, NULL, L"KeyDataBlob", (void **)BAD_PTR, NULL, 0, buf, 32, 0) == ST_INVALID_PARAM, "BCryptImportKey bad out");
    CHK(bImpK(aes, NULL, L"KeyDataBlob", &sk, NULL, 0, (BYTE *)BAD_PTR, 32, 0) == ST_INVALID_PARAM, "BCryptImportKey bad in");
    CHK(bExpK(sk, NULL, (LPCWSTR)BAD_PTR, NULL, 0, &res, 0) == ST_INVALID_PARAM, "BCryptExportKey bad type");
    CHK(bExpK(sk, NULL, L"KeyDataBlob", NULL, 0, (ULONG *)BAD_PTR, 0) == ST_INVALID_PARAM, "BCryptExportKey bad res");
    CHK(bExpK(sk, NULL, L"KeyDataBlob", (BYTE *)BAD_PTR, 64, &res, 0) == ST_INVALID_PARAM, "BCryptExportKey bad out");
    if (sk) bDestK(sk);

    CHK(bOpenAlg(&ecdh, L"ECDH_P256", NULL, 0) == 0, "BCryptOpenAlgorithmProvider(ECDH_P256)");
    CHK(bGenKP(ecdh, (void **)BAD_PTR, 256, 0) == ST_INVALID_PARAM, "BCryptGenerateKeyPair bad out");
    CHK(bImpKP(ecdh, NULL, (LPCWSTR)BAD_PTR, &kp1, buf, 32, 0) == ST_INVALID_PARAM, "BCryptImportKeyPair bad type");
    CHK(bImpKP(ecdh, NULL, L"ECCPUBLICBLOB", (void **)BAD_PTR, buf, 32, 0) == ST_INVALID_PARAM, "BCryptImportKeyPair bad out");
    CHK(bImpKP(ecdh, NULL, L"ECCPUBLICBLOB", &kp1, (BYTE *)BAD_PTR, 32, 0) == ST_INVALID_PARAM, "BCryptImportKeyPair bad in");
    CHK(bGenKP(ecdh, &kp1, 256, 0) == 0 && bFinKP(kp1, 0) == 0, "ECDH key 1");
    CHK(bGenKP(ecdh, &kp2, 256, 0) == 0 && bFinKP(kp2, 0) == 0, "ECDH key 2");
    CHK(bSecAgr(kp1, kp2, (void **)BAD_PTR, 0) == ST_INVALID_PARAM, "BCryptSecretAgreement bad out");
    CHK(bSecAgr(kp1, kp2, &sec, 0) == 0, "BCryptSecretAgreement valid");
    CHK(bDerive(sec, (LPCWSTR)BAD_PTR, NULL, buf, 32, &res, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad kdf");
    CHK(bDerive(sec, L"HASH", NULL, buf, 32, (ULONG *)BAD_PTR, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad res");
    CHK(bDerive(sec, L"HASH", NULL, (BYTE *)BAD_PTR, 32, &res, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad out");
    CHK(bDerive(sec, L"HASH", BAD_PTR, buf, 32, &res, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad params");
    {
        TestBCDesc d1 = { 0, 1, (TestBCBuf *)BAD_PTR };
        CHK(bDerive(sec, L"HASH", &d1, buf, 32, &res, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad pBuffers");
        TestBCBuf b1 = { 16, 0 /* KDF_HASH_ALGORITHM */, BAD_PTR };
        TestBCDesc d2 = { 0, 1, &b1 };
        CHK(bDerive(sec, L"HASH", &d2, buf, 32, &res, 0) == ST_INVALID_PARAM, "BCryptDeriveKey bad pvBuffer");
    }
    CHK(bKeyDeriv(kp1, NULL, (BYTE *)BAD_PTR, 32, &res, 0) == ST_INVALID_PARAM, "BCryptKeyDerivation bad out");
    CHK(bKeyDeriv(kp1, NULL, buf, 32, (ULONG *)BAD_PTR, 0) == ST_INVALID_PARAM, "BCryptKeyDerivation bad res");

    CHK(bOpenAlg(&hmac, L"SHA256", NULL, 8 /* BCRYPT_ALG_HANDLE_HMAC_FLAG */) == 0, "SHA256 HMAC alg");
    CHK(bPbkdf2(hmac, (BYTE *)BAD_PTR, 8, key16, 16, 10, buf, 32, 0) == ST_INVALID_PARAM, "PBKDF2 bad pw");
    CHK(bPbkdf2(hmac, key16, 8, (BYTE *)BAD_PTR, 16, 10, buf, 32, 0) == ST_INVALID_PARAM, "PBKDF2 bad salt");
    CHK(bPbkdf2(hmac, key16, 8, key16, 16, 10, (BYTE *)BAD_PTR, 32, 0) == ST_INVALID_PARAM, "PBKDF2 bad out");

    CHK(bOpenAlg(&sha, L"SHA256", NULL, 0) == 0, "SHA256 alg");
    CHK(bCreateHash(sha, &hh, NULL, 0, NULL, 0, 0) == 0, "BCryptCreateHash");
    CHK(bDeriveCapi(hh, NULL, (BYTE *)BAD_PTR, 16, 0) == ST_INVALID_PARAM, "BCryptDeriveKeyCapi bad out");

    if (hh) bDestHash(hh);
    if (sec) bDestSec(sec);
    if (kp1) bDestK(kp1);
    if (kp2) bDestK(kp2);
    if (aes) bCloseAlg(aes, 0);
    if (ecdh) bCloseAlg(ecdh, 0);
    if (hmac) bCloseAlg(hmac, 0);
    if (sha) bCloseAlg(sha, 0);

    /* NCrypt probes */
    typedef LONG (WINAPI *pNOpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *pNFreeObj)(ULONG_PTR);
    typedef LONG (WINAPI *pNIsAlg)(ULONG_PTR, LPCWSTR, DWORD);
    typedef LONG (WINAPI *pNOpenKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *pNCreateKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *pNFinKey)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *pNExpKey)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNImpKey)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, ULONG_PTR *, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *pNSign)(ULONG_PTR, void *, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNVerify)(ULONG_PTR, void *, BYTE *, DWORD, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *pNEnc)(ULONG_PTR, BYTE *, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNDec)(ULONG_PTR, BYTE *, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNSecAgr)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD);
    typedef LONG (WINAPI *pNDerive)(ULONG_PTR, LPCWSTR, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNKeyDeriv)(ULONG_PTR, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNCreateClaim)(ULONG_PTR, ULONG_PTR, DWORD, void *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *pNEnumAlgs)(ULONG_PTR, DWORD, DWORD *, void **, DWORD);
    typedef LONG (WINAPI *pNEnumKeys)(ULONG_PTR, LPCWSTR, void **, void **, DWORD);
    typedef LONG (WINAPI *pNEnumProvs)(DWORD *, void **, DWORD);
    typedef LONG (WINAPI *pNTrans)(ULONG_PTR *, ULONG_PTR *, ULONG_PTR, ULONG_PTR, DWORD, DWORD);

    pNOpenProv nOpenProv = (pNOpenProv)GetProcAddress(hn, "NCryptOpenStorageProvider");
    pNFreeObj nFreeObj = (pNFreeObj)GetProcAddress(hn, "NCryptFreeObject");
    pNIsAlg nIsAlg = (pNIsAlg)GetProcAddress(hn, "NCryptIsAlgSupported");
    pNOpenKey nOpenKey = (pNOpenKey)GetProcAddress(hn, "NCryptOpenKey");
    pNCreateKey nCreateKey = (pNCreateKey)GetProcAddress(hn, "NCryptCreatePersistedKey");
    pNFinKey nFinKey = (pNFinKey)GetProcAddress(hn, "NCryptFinalizeKey");
    pNExpKey nExpKey = (pNExpKey)GetProcAddress(hn, "NCryptExportKey");
    pNImpKey nImpKey = (pNImpKey)GetProcAddress(hn, "NCryptImportKey");
    pNSign nSign = (pNSign)GetProcAddress(hn, "NCryptSignHash");
    pNVerify nVerify = (pNVerify)GetProcAddress(hn, "NCryptVerifySignature");
    pNEnc nEnc = (pNEnc)GetProcAddress(hn, "NCryptEncrypt");
    pNDec nDec = (pNDec)GetProcAddress(hn, "NCryptDecrypt");
    pNSecAgr nSecAgr = (pNSecAgr)GetProcAddress(hn, "NCryptSecretAgreement");
    pNDerive nDerive = (pNDerive)GetProcAddress(hn, "NCryptDeriveKey");
    pNKeyDeriv nKeyDeriv = (pNKeyDeriv)GetProcAddress(hn, "NCryptKeyDerivation");
    pNCreateClaim nCreateClaim = (pNCreateClaim)GetProcAddress(hn, "NCryptCreateClaim");
    pNEnumAlgs nEnumAlgs = (pNEnumAlgs)GetProcAddress(hn, "NCryptEnumAlgorithms");
    pNEnumKeys nEnumKeys = (pNEnumKeys)GetProcAddress(hn, "NCryptEnumKeys");
    pNEnumProvs nEnumProvs = (pNEnumProvs)GetProcAddress(hn, "NCryptEnumStorageProviders");
    pNTrans nTrans = (pNTrans)GetProcAddress(hn, "NCryptTranslateHandle");

    ULONG_PTR prov = 0, rk = 0, ek1 = 0, ek2 = 0, nsec = 0;
    DWORD dw = 0;
    void *ptr = NULL;
    CHK(nOpenProv(&prov, NULL, 0) == 0 && prov != 0, "NCryptOpenStorageProvider");
    CHK(nIsAlg(prov, (LPCWSTR)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptIsAlgSupported bad alg");
    CHK(nOpenKey(prov, (ULONG_PTR *)BAD_PTR, L"nope", 0, 0) == NTE_INVALID_PARAM, "NCryptOpenKey bad out");
    CHK(nOpenKey(prov, &rk, (LPCWSTR)BAD_PTR, 0, 0) == NTE_INVALID_PARAM, "NCryptOpenKey bad name");
    CHK(nImpKey(prov, 0, (LPCWSTR)BAD_PTR, NULL, &rk, buf, 32, 0) == NTE_INVALID_PARAM, "NCryptImportKey bad type");
    CHK(nImpKey(prov, 0, L"RSAPUBLICBLOB", NULL, (ULONG_PTR *)BAD_PTR, buf, 32, 0) == NTE_INVALID_PARAM, "NCryptImportKey bad out");
    CHK(nImpKey(prov, 0, L"RSAPUBLICBLOB", NULL, &rk, (BYTE *)BAD_PTR, 32, 0) == NTE_INVALID_PARAM, "NCryptImportKey bad data");
    CHK(nImpKey(prov, 0, L"RSAPUBLICBLOB", BAD_PTR, &rk, buf, 32, 0) == NTE_INVALID_PARAM, "NCryptImportKey bad params");
    {
        /* Generic ECC blob + NCB_ECC_CURVE_NAME (60) with cbBuffer=0 and bad pvBuffer */
        BYTE ecc_hdr[72];
        memset(ecc_hdr, 0, sizeof ecc_hdr);
        ULONG mag = 0x504B4345u, cbk = 32;
        memcpy(ecc_hdr, &mag, 4);
        memcpy(ecc_hdr + 4, &cbk, 4);
        TestBCBuf cn_buf = { 0, 60 /* NCRYPTBUFFER_ECC_CURVE_NAME */, BAD_PTR };
        TestBCDesc cn_desc = { 0, 1, &cn_buf };
        CHK(nImpKey(prov, 0, L"ECCPUBLICBLOB", &cn_desc, &rk, ecc_hdr, sizeof ecc_hdr, 0) == NTE_INVALID_PARAM,
            "NCryptImportKey NCB_ECC_CURVE_NAME cbBuffer=0 bad pvBuffer");
    }

    CHK(nCreateKey(prov, &rk, L"RSA", NULL, 0, 0) == 0 && nFinKey(rk, 0) == 0, "NCrypt RSA key");
    CHK(nExpKey(rk, 0, (LPCWSTR)BAD_PTR, NULL, NULL, 0, &dw, 0) == NTE_INVALID_PARAM, "NCryptExportKey bad type");
    CHK(nExpKey(rk, 0, L"RSAPUBLICBLOB", NULL, NULL, 0, (DWORD *)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptExportKey bad res");
    CHK(nExpKey(rk, 0, L"RSAPUBLICBLOB", NULL, (BYTE *)BAD_PTR, 64, &dw, 0) == NTE_INVALID_PARAM, "NCryptExportKey bad out");
    CHK(nExpKey(rk, 0, L"RSAPUBLICBLOB", BAD_PTR, NULL, 0, &dw, 0) == NTE_INVALID_PARAM, "NCryptExportKey bad params");

    CHK(nSign(rk, NULL, buf, 32, buf, 64, (DWORD *)BAD_PTR, 2) == NTE_INVALID_PARAM, "NCryptSignHash bad res");
    CHK(nSign(rk, NULL, (BYTE *)BAD_PTR, 32, buf, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptSignHash bad hash");
    CHK(nSign(rk, NULL, buf, 32, (BYTE *)BAD_PTR, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptSignHash bad sig");
    CHK(nVerify(rk, NULL, (BYTE *)BAD_PTR, 32, buf, 64, 2) == NTE_INVALID_PARAM, "NCryptVerifySignature bad hash");
    CHK(nVerify(rk, NULL, buf, 32, (BYTE *)BAD_PTR, 64, 2) == NTE_INVALID_PARAM, "NCryptVerifySignature bad sig");
    CHK(nEnc(rk, buf, 16, NULL, buf, 64, (DWORD *)BAD_PTR, 2) == NTE_INVALID_PARAM, "NCryptEncrypt bad res");
    CHK(nEnc(rk, (BYTE *)BAD_PTR, 16, NULL, buf, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptEncrypt bad in");
    CHK(nEnc(rk, buf, 16, NULL, (BYTE *)BAD_PTR, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptEncrypt bad out");
    CHK(nDec(rk, buf, 16, NULL, buf, 64, (DWORD *)BAD_PTR, 2) == NTE_INVALID_PARAM, "NCryptDecrypt bad res");
    CHK(nDec(rk, (BYTE *)BAD_PTR, 16, NULL, buf, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptDecrypt bad in");
    CHK(nDec(rk, buf, 16, NULL, (BYTE *)BAD_PTR, 64, &dw, 2) == NTE_INVALID_PARAM, "NCryptDecrypt bad out");
    CHK(nKeyDeriv(rk, NULL, buf, 32, (DWORD *)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptKeyDerivation bad res");
    CHK(nKeyDeriv(rk, BAD_PTR, buf, 32, &dw, 0) == NTE_INVALID_PARAM, "NCryptKeyDerivation bad params");
    CHK(nKeyDeriv(rk, NULL, (BYTE *)BAD_PTR, 32, &dw, 0) == NTE_INVALID_PARAM, "NCryptKeyDerivation bad out");
    CHK(nCreateClaim(rk, 0, 1, NULL, NULL, 0, (DWORD *)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptCreateClaim bad res");

    CHK(nCreateKey(prov, &ek1, L"ECDH_P256", NULL, 0, 0) == 0 && nFinKey(ek1, 0) == 0, "NCrypt ECDH 1");
    CHK(nCreateKey(prov, &ek2, L"ECDH_P256", NULL, 0, 0) == 0 && nFinKey(ek2, 0) == 0, "NCrypt ECDH 2");
    CHK(nSecAgr(ek1, ek2, (ULONG_PTR *)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptSecretAgreement bad out");
    CHK(nSecAgr(ek1, ek2, &nsec, 0) == 0 && nsec != 0, "NCryptSecretAgreement valid");
    CHK(nDerive(nsec, (LPCWSTR)BAD_PTR, NULL, buf, 32, &dw, 0) == NTE_INVALID_PARAM, "NCryptDeriveKey bad kdf");
    CHK(nDerive(nsec, L"HASH", NULL, buf, 32, (DWORD *)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptDeriveKey bad res");
    CHK(nDerive(nsec, L"HASH", BAD_PTR, buf, 32, &dw, 0) == NTE_INVALID_PARAM, "NCryptDeriveKey bad params");
    CHK(nDerive(nsec, L"HASH", NULL, (BYTE *)BAD_PTR, 32, &dw, 0) == NTE_INVALID_PARAM, "NCryptDeriveKey bad out");

    CHK(nEnumAlgs(prov, 0, (DWORD *)BAD_PTR, &ptr, 0) == NTE_INVALID_PARAM, "NCryptEnumAlgorithms bad count");
    CHK(nEnumAlgs(prov, 0, &dw, (void **)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptEnumAlgorithms bad list");
    CHK(nEnumKeys(prov, NULL, (void **)BAD_PTR, &ptr, 0) == NTE_INVALID_PARAM, "NCryptEnumKeys bad out");
    CHK(nEnumKeys(prov, NULL, &ptr, (void **)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptEnumKeys bad state");
    CHK(nEnumKeys(prov, (LPCWSTR)BAD_PTR, &ptr, &ptr, 0) == NTE_INVALID_PARAM, "NCryptEnumKeys bad scope");
    {
        void *bad_state = BAD_PTR;
        CHK(nEnumKeys(prov, NULL, &ptr, &bad_state, 0) == NTE_INVALID_PARAM, "NCryptEnumKeys bad *state");
    }
    CHK(nEnumProvs((DWORD *)BAD_PTR, &ptr, 0) == NTE_INVALID_PARAM, "NCryptEnumStorageProviders bad count");
    CHK(nEnumProvs(&dw, (void **)BAD_PTR, 0) == NTE_INVALID_PARAM, "NCryptEnumStorageProviders bad list");
    CHK(nTrans(NULL, (ULONG_PTR *)BAD_PTR, 0, 0, 0, 0) == NTE_INVALID_PARAM, "NCryptTranslateHandle bad key");
    CHK(nTrans((ULONG_PTR *)BAD_PTR, &rk, 0, 0, 0, 0) == NTE_INVALID_PARAM, "NCryptTranslateHandle bad prov");

    if (nsec) nFreeObj(nsec);
    if (ek1) nFreeObj(ek1);
    if (ek2) nFreeObj(ek2);
    if (rk) nFreeObj(rk);
    if (prov) nFreeObj(prov);
}

/* --- 3. DNS wire parser reserved 0x40..0xBF rejection & bounds --- */
static void test_dns_wire_parser(void)
{
    HMODULE hd = LoadLibraryA("dnsapi.dll");
    CHK(hd != NULL, "LoadLibrary(dnsapi.dll) failed");
    if (!hd) return;
    typedef BYTE *(WINAPI *pSkip)(const BYTE *, const BYTE *);
    typedef BYTE *(WINAPI *pRead)(char *, WORD *, const BYTE *, const BYTE *, const BYTE *);
    pSkip fn_skip = (pSkip)GetProcAddress(hd, "Dns_SkipPacketName");
    pRead fn_read = (pRead)GetProcAddress(hd, "Dns_ReadPacketName");
    CHK(fn_skip && fn_read, "Dns_SkipPacketName / Dns_ReadPacketName missing");
    if (!fn_skip || !fn_read) return;

    /* Valid uncompressed */
    const BYTE pkt[] = { 3,'w','w','w', 7,'e','x','a','m','p','l','e', 3,'c','o','m', 0, 0xC0, 0x00 };
    BYTE *nx = fn_skip(pkt, pkt + sizeof pkt);
    CHK(nx == pkt + 17, "Dns_SkipPacketName valid uncompressed");
    char out[256] = {};
    WORD olen = sizeof out;
    nx = fn_read(out, &olen, pkt, pkt, pkt + sizeof pkt);
    CHK(nx == pkt + 17 && strcmp(out, "www.example.com") == 0, "Dns_ReadPacketName valid: '%s'", out);

    /* Valid compressed pointer */
    nx = fn_skip(pkt + 17, pkt + sizeof pkt);
    CHK(nx == pkt + 19, "Dns_SkipPacketName valid pointer");
    memset(out, 0, sizeof out);
    olen = sizeof out;
    nx = fn_read(out, &olen, pkt + 17, pkt, pkt + sizeof pkt);
    CHK(nx == pkt + 19 && strcmp(out, "www.example.com") == 0, "Dns_ReadPacketName valid pointer: '%s'", out);

    /* Reserved label bytes 0x40..0xBF MUST be rejected */
    const BYTE bad_labels[] = { 0x40, 0x41, 0x55, 0x7F, 0x80, 0x99, 0xBF };
    for (size_t i = 0; i < sizeof bad_labels; i++) {
        BYTE bad[128];
        memset(bad, 'a', sizeof bad);
        bad[0] = bad_labels[i];
        bad[sizeof(bad) - 1] = 0;
        CHK(fn_skip(bad, bad + sizeof bad) == NULL, "Dns_SkipPacketName accepted reserved 0x%02x", bad_labels[i]);
        olen = sizeof out;
        CHK(fn_read(out, &olen, bad, bad, bad + sizeof bad) == NULL,
            "Dns_ReadPacketName accepted reserved 0x%02x", bad_labels[i]);
    }

    /* Truncated label & truncated compression pointer & out-of-bounds offset */
    const BYTE trunc_lbl[] = { 5, 'a', 'b', 'c' };
    CHK(fn_skip(trunc_lbl, trunc_lbl + sizeof trunc_lbl) == NULL, "Dns_SkipPacketName truncated label");
    olen = sizeof out;
    CHK(fn_read(out, &olen, trunc_lbl, trunc_lbl, trunc_lbl + sizeof trunc_lbl) == NULL, "Dns_ReadPacketName truncated label");

    const BYTE trunc_ptr[] = { 0xC0 };
    CHK(fn_skip(trunc_ptr, trunc_ptr + 1) == NULL, "Dns_SkipPacketName truncated ptr");
    olen = sizeof out;
    CHK(fn_read(out, &olen, trunc_ptr, trunc_ptr, trunc_ptr + 1) == NULL, "Dns_ReadPacketName truncated ptr");

    const BYTE oob_ptr[] = { 0xC0, 0x20 };
    olen = sizeof out;
    CHK(fn_read(out, &olen, oob_ptr, oob_ptr, oob_ptr + 2) == NULL, "Dns_ReadPacketName oob ptr");

    /* Compression pointer self-cycle & unterminated jump */
    const BYTE cycle_ptr[] = { 0xC0, 0x00 };
    olen = sizeof out;
    CHK(fn_read(out, &olen, cycle_ptr, cycle_ptr, cycle_ptr + sizeof cycle_ptr) == NULL,
        "Dns_ReadPacketName compression cycle");

    const BYTE unterm_jmp[] = { 0xC0, 0x02, 0x01, 'a' };
    olen = sizeof out;
    CHK(fn_read(out, &olen, unterm_jmp, unterm_jmp, unterm_jmp + sizeof unterm_jmp) == NULL,
        "Dns_ReadPacketName unterminated jump");

    /* Valid 33-label uncompressed name (must not hit jump limit) */
    BYTE labels33[33 * 2 + 1];
    for (int i = 0; i < 33; i++) { labels33[i * 2] = 1; labels33[i * 2 + 1] = 'a'; }
    labels33[33 * 2] = 0;
    memset(out, 0, sizeof out);
    olen = sizeof out;
    nx = fn_read(out, &olen, labels33, labels33, labels33 + sizeof labels33);
    CHK(nx == labels33 + sizeof labels33 && olen == 33 * 2 - 1,
        "Dns_ReadPacketName 33-label uncompressed olen=%u", (unsigned)olen);
}

/* --- 4. Unaligned security buffers (NtQueryInformationToken / GetAclInformation / SDDL) --- */
static void test_unaligned_security_buffers(void)
{
    typedef LONG (WINAPI *pNtQIT)(HANDLE, ULONG, void *, ULONG, ULONG *);
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    pNtQIT fn_qit = hnt ? (pNtQIT)GetProcAddress(hnt, "NtQueryInformationToken") : NULL;
    CHK(fn_qit != NULL, "NtQueryInformationToken missing");
    if (!fn_qit) return;

    BYTE raw[512];
    memset(raw, 0xAA, sizeof raw);
    ULONG ret = 0;

    /* TokenStatistics (10) into 1-byte unaligned buffer */
    LONG st = fn_qit((HANDLE)(LONG_PTR)-4, 10, raw + 1, 128, &ret);
    CHK(st == 0 && ret >= 56, "NtQueryInformationToken(TokenStatistics, unaligned+1) st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    int64_t exp_time = 0;
    memcpy(&exp_time, raw + 1 + 16, sizeof exp_time);
    CHK(exp_time == INT64_MAX, "TokenStatistics ExpirationTime=%lld", (long long)exp_time);

    /* TokenUser (1), TokenType (8), TokenElevation (20) into 1-byte unaligned buffer */
    st = fn_qit((HANDLE)(LONG_PTR)-4, 1, raw + 1, 256, &ret);
    CHK(st == 0 && ret > 0, "NtQueryInformationToken(TokenUser, unaligned+1) st=%#lx", (unsigned long)st);
    st = fn_qit((HANDLE)(LONG_PTR)-4, 8, raw + 3, 4, &ret);
    CHK(st == 0 && ret == 4, "NtQueryInformationToken(TokenType, unaligned+3) st=%#lx", (unsigned long)st);
    st = fn_qit((HANDLE)(LONG_PTR)-4, 20, raw + 1, 4, &ret);
    CHK(st == 0, "NtQueryInformationToken(TokenElevation, unaligned+1) st=%#lx", (unsigned long)st);

    /* GetAclInformation into 1-byte unaligned output buffer */
    BYTE acl_mem[128];
    ACL *acl = (ACL *)acl_mem;
    CHK(InitializeAcl(acl, sizeof acl_mem, ACL_REVISION), "InitializeAcl");
    PSID sid = NULL;
    CHK(ConvertStringSidToSidA("S-1-1-0", &sid), "ConvertStringSidToSidA");
    if (sid) {
        CHK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, sid), "AddAccessAllowedAce");
        LocalFree(sid);
    }
    CHK(GetAclInformation(acl, raw + 1, 4, AclRevisionInformation), "GetAclInformation(rev, unaligned+1)");
    DWORD rev = 0;
    memcpy(&rev, raw + 1, 4);
    CHK(rev == ACL_REVISION, "GetAclInformation rev=%lu", (unsigned long)rev);
    CHK(GetAclInformation(acl, raw + 3, 12, AclSizeInformation), "GetAclInformation(size, unaligned+3)");
    DWORD szinfo[3] = {};
    memcpy(szinfo, raw + 3, 12);
    CHK(szinfo[0] == 1 && szinfo[1] > 8, "GetAclInformation AceCount=%lu BytesInUse=%lu",
        (unsigned long)szinfo[0], (unsigned long)szinfo[1]);

    /* SDDL roundtrip (exercises security_sd.cpp + security_aclapi.cpp ACE builders/walkers) */
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    CHK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;OICI;GA;;;WD)", 1, &sd, &sd_len),
        "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    if (sd) {
        char *sddl_out = NULL;
        CHK(ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, DACL_SECURITY_INFORMATION, &sddl_out, NULL),
            "ConvertSecurityDescriptorToStringSecurityDescriptorA");
        CHK(sddl_out != NULL && strstr(sddl_out, "WD") != NULL, "SDDL roundtrip='%s'", sddl_out ? sddl_out : "(null)");
        if (sddl_out) LocalFree(sddl_out);
        LocalFree(sd);
    }
}

/* --- 5. RasGetAutodialParamW/A size query & pointer probes --- */
static void test_ras_autodial_param(void)
{
    HMODULE hr = LoadLibraryA("rasapi32.dll");
    CHK(hr != NULL, "LoadLibrary(rasapi32.dll) failed");
    if (!hr) return;
    typedef DWORD (WINAPI *pRasGet)(DWORD, void *, DWORD *);
    typedef DWORD (WINAPI *pRasSet)(DWORD, void *, DWORD);
    pRasGet fn_w = (pRasGet)GetProcAddress(hr, "RasGetAutodialParamW");
    pRasGet fn_a = (pRasGet)GetProcAddress(hr, "RasGetAutodialParamA");
    pRasSet fn_set = (pRasSet)GetProcAddress(hr, "RasSetAutodialParamW");
    CHK(fn_w && fn_a && fn_set, "Ras*AutodialParam exports missing");
    if (!fn_w || !fn_a || !fn_set) return;

    DWORD cb = 0;
    DWORD r = fn_w(0, NULL, &cb);
    CHK(r == 603 /* ERROR_BUFFER_TOO_SMALL */ && cb == sizeof(DWORD),
        "RasGetAutodialParamW(NULL, cb=0) r=%lu cb=%lu", (unsigned long)r, (unsigned long)cb);
    cb = 64;
    r = fn_w(0, NULL, &cb);
    CHK(r == 603 && cb == sizeof(DWORD),
        "RasGetAutodialParamW(NULL, cb=64) r=%lu cb=%lu", (unsigned long)r, (unsigned long)cb);
    cb = 0;
    r = fn_a(0, NULL, &cb);
    CHK(r == 603 && cb == sizeof(DWORD),
        "RasGetAutodialParamA(NULL, cb=0) r=%lu cb=%lu", (unsigned long)r, (unsigned long)cb);

    /* Bad pointers */
    CHK(fn_w(0, NULL, (DWORD *)BAD_PTR) == ERROR_INVALID_PARAMETER, "RasGetAutodialParamW bad cb");
    cb = sizeof(DWORD);
    CHK(fn_w(0, BAD_PTR, &cb) == ERROR_INVALID_PARAMETER, "RasGetAutodialParamW bad value");
    CHK(fn_set(0, BAD_PTR, sizeof(DWORD)) == ERROR_INVALID_PARAMETER, "RasSetAutodialParamW bad value");

    /* Valid query */
    DWORD val = 0x12345678u;
    cb = sizeof(DWORD);
    r = fn_w(0, &val, &cb);
    CHK(r == 0 && cb == sizeof(DWORD), "RasGetAutodialParamW valid r=%lu cb=%lu", (unsigned long)r, (unsigned long)cb);
}

/* --- 6. GetFontFallbackLanguageList(NULL, 0) size query --- */
static void test_font_fallback_lang_list(void)
{
    HMODULE hb = LoadLibraryA("bcp47langs.dll");
    CHK(hb != NULL, "LoadLibrary(bcp47langs.dll) failed");
    if (!hb) return;
    typedef HRESULT (WINAPI *pGetFF)(LPCWSTR, SIZE_T, WCHAR *, SIZE_T *);
    pGetFF fn = (pGetFF)GetProcAddress(hb, "GetFontFallbackLanguageList");
    CHK(fn != NULL, "GetFontFallbackLanguageList missing");
    if (!fn) return;

    SIZE_T req = 0;
    HRESULT hr = fn(L"ja-JP", 0, NULL, &req);
    CHK(hr == (HRESULT)0x8007007AL && req >= 6, "GetFontFallbackLanguageList(NULL,0) hr=%#lx req=%zu",
        (unsigned long)hr, (size_t)req);

    WCHAR buf[64] = {};
    SIZE_T req2 = 0;
    hr = fn(L"ja-JP", 64, buf, &req2);
    CHK(hr == S_OK && req2 == req && wcsstr(buf, L"ja-JP") != NULL,
        "GetFontFallbackLanguageList full hr=%#lx req2=%zu", (unsigned long)hr, (size_t)req2);

    CHK(fn(L"ja-JP", 16, NULL, &req2) == E_INVALIDARG, "GetFontFallbackLanguageList(NULL,16) should be E_INVALIDARG");
    CHK(fn(L"ja-JP", 0, NULL, (SIZE_T *)BAD_PTR) == E_POINTER, "GetFontFallbackLanguageList bad req ptr");
}

/* --- 7. httpapi chunked multi-read entity body (decoded_off cursor + lazy compaction) --- */
typedef struct {
    unsigned short port;
    const char *payload;
    size_t payload_len;
} ChunkClientArgs;

static DWORD WINAPI chunk_client_thread(void *arg)
{
    ChunkClientArgs *a = (ChunkClientArgs *)arg;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(a->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) { closesocket(s); return 2; }

    char hdr[256];
    int hlen = snprintf(hdr, sizeof hdr,
        "POST /w1303 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        (unsigned)a->port);
    send(s, hdr, hlen, 0);

    size_t off = 0;
    while (off < a->payload_len) {
        size_t chunk = a->payload_len - off;
        if (chunk > 777) chunk = 777;
        char csz[32];
        int clen = snprintf(csz, sizeof csz, "%x\r\n", (unsigned)chunk);
        send(s, csz, clen, 0);
        send(s, a->payload + off, (int)chunk, 0);
        send(s, "\r\n", 2, 0);
        off += chunk;
    }
    send(s, "0\r\n\r\n", 5, 0);

    char resp[256];
    recv(s, resp, sizeof resp, 0);
    closesocket(s);
    return 0;
}

static void test_httpapi_chunked_reads(void)
{
    WSADATA wd;
    CHK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    /* Also verify WSASetLastError / WSAGetLastError */
    WSASetLastError(WSAECONNREFUSED);
    CHK(WSAGetLastError() == WSAECONNREFUSED, "WSASetLastError/GetLastError");
    WSASetLastError(0);
    CHK(WSAGetLastError() == 0, "WSASetLastError(0)");

    HTTPAPI_VERSION ver = { 1, 0 };
    if (HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) != NO_ERROR) {
        CHK(0, "HttpInitialize failed");
        return;
    }
    HANDLE q = NULL;
    CHK(HttpCreateHttpHandle(&q, 0) == NO_ERROR && q != NULL, "HttpCreateHttpHandle");
    if (!q) { HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); return; }

    unsigned short port = 0;
    WCHAR url[128] = {};
    for (int tries = 0; tries < 32; tries++) {
        SOCKET tmp = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        unsigned short cand = 0;
        if (bind(tmp, (struct sockaddr *)&sa, sizeof sa) == 0) {
            int sl = sizeof sa;
            if (getsockname(tmp, (struct sockaddr *)&sa, &sl) == 0) cand = ntohs(sa.sin_port);
        }
        closesocket(tmp);
        if (!cand) continue;
        swprintf(url, 128, L"http://127.0.0.1:%u/w1303", (unsigned)cand);
        if (HttpAddUrl(q, url, NULL) == NO_ERROR) { port = cand; break; }
    }
    CHK(port != 0, "HttpAddUrl ephemeral port");
    if (!port) { CloseHandle(q); HttpTerminate(HTTP_INITIALIZE_SERVER, NULL); return; }

    const size_t total = 48 * 1024;
    char *expected = (char *)malloc(total);
    char *got = (char *)malloc(total);
    for (size_t i = 0; i < total; i++) expected[i] = (char)('A' + ((i * 7 + (i >> 5)) % 26));

    ChunkClientArgs args = { port, expected, total };
    HANDLE th = CreateThread(NULL, 0, chunk_client_thread, &args, 0, NULL);
    CHK(th != NULL, "CreateThread chunk_client");

    BYTE req_buf[4096];
    ULONG req_bytes = 0;
    ULONG r = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &req_bytes, NULL);
    CHK(r == NO_ERROR, "HttpReceiveHttpRequest r=%lu", (unsigned long)r);
    if (r == NO_ERROR) {
        HTTP_REQUEST_ID rid = ((PHTTP_REQUEST)req_buf)->RequestId;
        size_t pos = 0;
        BYTE piece[113]; /* deliberately small unaligned chunk size to trigger many decoded_consume + compactions */
        for (;;) {
            ULONG n = 0;
            ULONG er = HttpReceiveRequestEntityBody(q, rid, 0, piece, sizeof piece, &n, NULL);
            if (er == ERROR_HANDLE_EOF) break;
            CHK(er == NO_ERROR, "HttpReceiveRequestEntityBody er=%lu at pos=%zu", (unsigned long)er, pos);
            if (er != NO_ERROR) break;
            if (pos + n <= total) memcpy(got + pos, piece, n);
            pos += n;
        }
        CHK(pos == total && memcmp(got, expected, total) == 0,
            "httpapi chunked body mismatch: got=%zu expected=%zu", pos, total);

        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200;
        resp.pReason = "OK";
        resp.ReasonLength = 2;
        ULONG sent = 0;
        HttpSendHttpResponse(q, rid, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
    }

    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    free(expected);
    free(got);
    HttpRemoveUrl(q, url);
    CloseHandle(q);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
}

/* --- 8. MAPI WrapCompressedRTFStream(MAPI_MODIFY) flush outside lock --- */
static void test_mapi_rtf_flush(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHK(hm != NULL, "LoadLibrary(mapi32.dll) failed");
    if (!hm) return;
    typedef HRESULT (WINAPI *pWrap)(IStream *, ULONG, IStream **);
    pWrap fn_wrap = (pWrap)GetProcAddress(hm, "WrapCompressedRTFStream");
    CHK(fn_wrap != NULL, "WrapCompressedRTFStream missing");
    if (!fn_wrap) return;

    IStream *backing = NULL;
    CHK(CreateStreamOnHGlobal(NULL, TRUE, &backing) == S_OK && backing != NULL, "CreateStreamOnHGlobal");
    if (!backing) return;

    IStream *uncomp = NULL;
    HRESULT hr = fn_wrap(backing, 0x00000001 /* MAPI_MODIFY */, &uncomp);
    CHK(hr == S_OK && uncomp != NULL, "WrapCompressedRTFStream(MAPI_MODIFY) hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && uncomp) {
        const char msg[] = "{\\rtf1 hello wave1303}";
        ULONG wr = 0;
        CHK(IStream_Write(uncomp, msg, (ULONG)(sizeof(msg) - 1), &wr) == S_OK && wr == sizeof(msg) - 1, "RTF Write");
        CHK(IStream_Commit(uncomp, 0) == S_OK, "RTF Commit");
        IStream_Release(uncomp);

        LARGE_INTEGER zero = {};
        ULARGE_INTEGER np = {};
        IStream_Seek(backing, zero, STREAM_SEEK_SET, &np);
        BYTE out[64] = {};
        ULONG rd = 0;
        CHK(IStream_Read(backing, out, sizeof out, &rd) == S_OK && rd == 16 + sizeof(msg) - 1,
            "RTF backing read rd=%lu", (unsigned long)rd);
        CHK(memcmp(out + 8, "MELA", 4) == 0 && memcmp(out + 16, msg, sizeof(msg) - 1) == 0,
            "RTF backing MELA header/payload mismatch");
    }
    IStream_Release(backing);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_appcache_abi();
    test_bcrypt_ncrypt_probes();
    test_dns_wire_parser();
    test_unaligned_security_buffers();
    test_ras_autodial_param();
    test_font_fallback_lang_list();
    test_httpapi_chunked_reads();
    test_mapi_rtf_flush();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1303 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1303 OK\n");
    return 0;
}
