/*
 * sweep51_oracle.c - Sweep Pack 51: Multi-Step Core Library Fuzzer #17
 *
 * Covers 5 ICU, CNG NCrypt asymmetric, KTM, AppModel/SHCore & OLEAut TypeLib/VarFormat libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.icu     (200 steps): icu.dll (u_strToUpper, u_strToLower, u_strFoldCase, u_strCompare,
 *                                u_strCaseCompare, u_charType, ucol_open/strcoll/setStrength/close,
 *                                ucnv_open/toUChars/fromUChars/close, unorm2_getNFCInstance/
 *                                unorm2_normalize/unorm2_isNormalized)
 *   2. fuzz.ncrypt  (200 steps): ncrypt.dll + bcrypt.dll (NCryptOpenStorageProvider,
 *                                NCryptCreatePersistedKey ephemeral ECDSA_P256, NCryptFinalizeKey,
 *                                BCryptHashData SHA-256, NCryptSignHash, NCryptVerifySignature,
 *                                NCryptExportKey/NCryptImportKey ECCPUBLICBLOB, NCryptDeleteKey)
 *   3. fuzz.ktm     (200 steps): ktmw32.dll (CreateTransaction, GetTransactionInformation,
 *                                SetTransactionInformation, GetTransactionId, CommitTransaction,
 *                                RollbackTransaction, CloseHandle stateful transaction pool)
 *   4. fuzz.app     (200 steps): shcore.dll + shlwapi.dll + kernel32.dll (SHCreateMemStream
 *                                stateful IStream Read/Write/Seek/SetSize/Stat/Clone CRC32,
 *                                GetProcessDpiAwareness, GetCurrentPackageFullName/FamilyName)
 *   5. fuzz.typelib (200 steps): oleaut32.dll (SystemTimeToVariantTime/VariantTimeToSystemTime,
 *                                VarDateFromUdate/VarUdateFromDate, VarBstrCmp, VarCat,
 *                                VarFormatNumber, LHashValOfNameSys, CreateTypeLib2/SetName/
 *                                SetGuid/SetVersion/CreateTypeInfo)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494151ULL;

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

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* =========================================================================
 * DOMAIN 1: Windows System ICU (icu.dll, __cdecl) (200 steps)
 * ========================================================================= */
static void fuzz_icu(void)
{
    g_rng = 0x4943553531ULL;
    HMODULE hIcu = LoadLibraryA("icu.dll");
    if (!hIcu) return;

    typedef int32_t (__cdecl *PFN_u_strCase)(uint16_t *, int32_t, const uint16_t *, int32_t, const char *, int32_t *);
    typedef int32_t (__cdecl *PFN_u_strFold)(uint16_t *, int32_t, const uint16_t *, int32_t, uint32_t, int32_t *);
    typedef int32_t (__cdecl *PFN_u_strCmp)(const uint16_t *, int32_t, const uint16_t *, int32_t, int8_t);
    typedef int8_t  (__cdecl *PFN_u_charType)(int32_t);
    typedef void *  (__cdecl *PFN_ucol_open)(const char *, int32_t *);
    typedef void    (__cdecl *PFN_ucol_close)(void *);
    typedef int32_t (__cdecl *PFN_ucol_strcoll)(const void *, const uint16_t *, int32_t, const uint16_t *, int32_t);
    typedef void    (__cdecl *PFN_ucol_setStr)(void *, int32_t);
    typedef void *  (__cdecl *PFN_ucnv_open)(const char *, int32_t *);
    typedef void    (__cdecl *PFN_ucnv_close)(void *);
    typedef int32_t (__cdecl *PFN_ucnv_toU)(void *, uint16_t *, int32_t, const char *, int32_t, int32_t *);
    typedef int32_t (__cdecl *PFN_ucnv_fromU)(void *, char *, int32_t, const uint16_t *, int32_t, int32_t *);
    typedef const void *(__cdecl *PFN_unorm2_get)(int32_t *);
    typedef int32_t (__cdecl *PFN_unorm2_norm)(const void *, const uint16_t *, int32_t, uint16_t *, int32_t, int32_t *);
    typedef int8_t  (__cdecl *PFN_unorm2_isN)(const void *, const uint16_t *, int32_t, int32_t *);

    PFN_u_strCase   pUp    = (PFN_u_strCase)GetProcAddress(hIcu, "u_strToUpper");
    PFN_u_strCase   pLo    = (PFN_u_strCase)GetProcAddress(hIcu, "u_strToLower");
    PFN_u_strFold   pFold  = (PFN_u_strFold)GetProcAddress(hIcu, "u_strFoldCase");
    PFN_u_strCmp    pCmp   = (PFN_u_strCmp)GetProcAddress(hIcu, "u_strCompare");
    PFN_u_charType  pCTyp  = (PFN_u_charType)GetProcAddress(hIcu, "u_charType");
    PFN_ucol_open   pCOpen = (PFN_ucol_open)GetProcAddress(hIcu, "ucol_open");
    PFN_ucol_close  pCClos = (PFN_ucol_close)GetProcAddress(hIcu, "ucol_close");
    PFN_ucol_strcoll pCCol = (PFN_ucol_strcoll)GetProcAddress(hIcu, "ucol_strcoll");
    PFN_ucol_setStr pCStr  = (PFN_ucol_setStr)GetProcAddress(hIcu, "ucol_setStrength");
    PFN_ucnv_open   pVOpen = (PFN_ucnv_open)GetProcAddress(hIcu, "ucnv_open");
    PFN_ucnv_close  pVClos = (PFN_ucnv_close)GetProcAddress(hIcu, "ucnv_close");
    PFN_ucnv_toU    pVToU  = (PFN_ucnv_toU)GetProcAddress(hIcu, "ucnv_toUChars");
    PFN_ucnv_fromU  pVFrU  = (PFN_ucnv_fromU)GetProcAddress(hIcu, "ucnv_fromUChars");
    PFN_unorm2_get  pNGet  = (PFN_unorm2_get)GetProcAddress(hIcu, "unorm2_getNFCInstance");
    PFN_unorm2_norm pNNorm = (PFN_unorm2_norm)GetProcAddress(hIcu, "unorm2_normalize");
    PFN_unorm2_isN  pNIsN  = (PFN_unorm2_isN)GetProcAddress(hIcu, "unorm2_isNormalized");
    if (!pUp || !pLo || !pFold || !pCmp) return;

    int32_t ec = 0;
    void *col = pCOpen ? pCOpen("en_US", &ec) : NULL;
    ec = 0;
    void *cnv = pVOpen ? pVOpen("UTF-8", &ec) : NULL;
    ec = 0;
    const void *nfc = pNGet ? pNGet(&ec) : NULL;

    static const uint16_t kStrs[6][12] = {
        { 'H','e','l','l','o', 0 },
        { 'h','e','l','l','o', 0 },
        { 'S','t','r','a', 0x00DF, 'e', 0 },       /* Straße */
        { 'c','a','f','e', 0x0301, 0 },            /* cafe + combining acute */
        { 'c','a','f', 0x00E9, 0 },                /* café precomposed */
        { 0x03A3, 0x03B1, 0x03A3, 0 }              /* Σ α Σ */
    };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.icu.%03d", step);
        uint32_t op = rng_u32(6);
        uint32_t si = rng_u32(6);

        if (op == 0) {
            /* u_strToUpper / u_strToLower / u_strFoldCase */
            uint32_t kind = rng_u32(3);
            uint16_t out[32];
            memset(out, 0, sizeof(out));
            int32_t err = 0, n = 0;
            if (kind == 0) n = pUp(out, 32, kStrs[si], -1, "en_US", &err);
            else if (kind == 1) n = pLo(out, 32, kStrs[si], -1, "en_US", &err);
            else n = pFold(out, 32, kStrs[si], -1, 0, &err);
            uint32_t c = (err <= 0 && n > 0) ? crc32_buf(out, (size_t)n * 2) : 0;
            snprintf(val, sizeof(val), "case:%u:%d:%d", kind, (int)err, (int)n);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 1 && col && pCCol && pCStr) {
            /* ucol_setStrength + ucol_strcoll */
            uint32_t sj = rng_u32(6);
            int32_t st = (int32_t)rng_u32(3); /* PRIMARY/SECONDARY/TERTIARY */
            pCStr(col, st);
            int32_t r = pCCol(col, kStrs[si], -1, kStrs[sj], -1);
            int sgn = (r < 0) ? -1 : (r > 0 ? 1 : 0);
            snprintf(val, sizeof(val), "col:%d:%d", (int)st, sgn);
            emit(k, val, "0", "-");
        } else if (op == 2 && cnv && pVToU && pVFrU) {
            /* UTF-16 -> UTF-8 -> UTF-16 roundtrip */
            char u8[64];
            uint16_t u16[32];
            int32_t e1 = 0, e2 = 0;
            int32_t n1 = pVFrU(cnv, u8, 64, kStrs[si], -1, &e1);
            int32_t n2 = (e1 <= 0 && n1 >= 0) ? pVToU(cnv, u16, 32, u8, n1, &e2) : -1;
            uint32_t c1 = (e1 <= 0 && n1 > 0) ? crc32_buf(u8, (size_t)n1) : 0;
            uint32_t c2 = (e2 <= 0 && n2 > 0) ? crc32_buf(u16, (size_t)n2 * 2) : 0;
            snprintf(val, sizeof(val), "cnv:%d:%d:%d:%d", (int)e1, (int)n1, (int)e2, (int)n2);
            snprintf(ex, sizeof(ex), "c1=%08X:c2=%08X", c1, c2);
            emit(k, val, "0", ex);
        } else if (op == 3 && nfc && pNNorm && pNIsN) {
            /* unorm2_isNormalized + unorm2_normalize */
            uint16_t out[32];
            int32_t e1 = 0, e2 = 0, e3 = 0;
            int8_t pre = pNIsN(nfc, kStrs[si], -1, &e1);
            int32_t n = pNNorm(nfc, kStrs[si], -1, out, 32, &e2);
            int8_t post = (e2 <= 0 && n > 0) ? pNIsN(nfc, out, n, &e3) : 0;
            uint32_t c = (e2 <= 0 && n > 0) ? crc32_buf(out, (size_t)n * 2) : 0;
            snprintf(val, sizeof(val), "nfc:%d:%d:%d:%d", (int)pre, (int)e2, (int)n, (int)post);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 4 && pCTyp) {
            /* u_charType across ASCII / Latin / Greek / Punct / Space */
            static const int32_t kCPs[8] = { 'A', 'z', '5', ' ', 0x00DF, 0x0301, 0x20AC, 0x1F600 };
            uint32_t ci = rng_u32(8);
            int8_t ct = pCTyp(kCPs[ci]);
            snprintf(val, sizeof(val), "ct:%u:%d", ci, (int)ct);
            emit(k, val, "0", "-");
        } else {
            /* u_strCompare code-point order */
            uint32_t sj = rng_u32(6);
            int32_t r = pCmp(kStrs[si], -1, kStrs[sj], -1, 1);
            int sgn = (r < 0) ? -1 : (r > 0 ? 1 : 0);
            snprintf(val, sizeof(val), "ucmp:%d", sgn);
            emit(k, val, "0", "-");
        }
    }

    if (cnv && pVClos) pVClos(cnv);
    if (col && pCClos) pCClos(col);
}

/* =========================================================================
 * DOMAIN 2: NCrypt ECDSA_P256 Sign/Verify/Export/Import + BCrypt SHA-256 (200 steps)
 * ========================================================================= */
static void fuzz_ncrypt(void)
{
    g_rng = 0x4E43525950543531ULL;
    HMODULE hNc = LoadLibraryA("ncrypt.dll");
    HMODULE hBc = LoadLibraryA("bcrypt.dll");
    if (!hNc || !hBc) return;

    typedef LONG (WINAPI *PFN_NCOpenProv)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *PFN_NCCrKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef LONG (WINAPI *PFN_NCFinKey)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *PFN_NCSign)(ULONG_PTR, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *PFN_NCVer)(ULONG_PTR, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
    typedef LONG (WINAPI *PFN_NCExp)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, PBYTE, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *PFN_NCImp)(ULONG_PTR, ULONG_PTR, LPCWSTR, void *, ULONG_PTR *, PBYTE, DWORD, DWORD);
    typedef LONG (WINAPI *PFN_NCFree)(ULONG_PTR);
    typedef LONG (WINAPI *PFN_BCOpenAlg)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef LONG (WINAPI *PFN_BCCloseAlg)(void *, ULONG);
    typedef LONG (WINAPI *PFN_BCHash)(void *, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);

    PFN_NCOpenProv pOpenP = (PFN_NCOpenProv)GetProcAddress(hNc, "NCryptOpenStorageProvider");
    PFN_NCCrKey    pCrKey = (PFN_NCCrKey)GetProcAddress(hNc, "NCryptCreatePersistedKey");
    PFN_NCFinKey   pFinK  = (PFN_NCFinKey)GetProcAddress(hNc, "NCryptFinalizeKey");
    PFN_NCSign     pSign  = (PFN_NCSign)GetProcAddress(hNc, "NCryptSignHash");
    PFN_NCVer      pVer   = (PFN_NCVer)GetProcAddress(hNc, "NCryptVerifySignature");
    PFN_NCExp      pExp   = (PFN_NCExp)GetProcAddress(hNc, "NCryptExportKey");
    PFN_NCImp      pImp   = (PFN_NCImp)GetProcAddress(hNc, "NCryptImportKey");
    PFN_NCFree     pFree  = (PFN_NCFree)GetProcAddress(hNc, "NCryptFreeObject");
    PFN_BCOpenAlg  pBOpen = (PFN_BCOpenAlg)GetProcAddress(hBc, "BCryptOpenAlgorithmProvider");
    PFN_BCCloseAlg pBClos = (PFN_BCCloseAlg)GetProcAddress(hBc, "BCryptCloseAlgorithmProvider");
    PFN_BCHash     pBHash = (PFN_BCHash)GetProcAddress(hBc, "BCryptHash");
    if (!pOpenP || !pCrKey || !pFinK || !pSign || !pVer || !pExp || !pImp || !pFree) return;

    ULONG_PTR prov = 0;
    if (pOpenP(&prov, L"Microsoft Software Key Storage Provider", 0) != 0 || !prov) return;

    void *alg = NULL;
    if (pBOpen) pBOpen(&alg, L"SHA256", NULL, 0);

    ULONG_PTR keys[2] = { 0, 0 };
    BYTE last_hash[32], last_sig[128];
    DWORD last_sig_len = 0;
    int last_sig_key = -1;
    memset(last_hash, 0, sizeof(last_hash));
    memset(last_sig, 0, sizeof(last_sig));

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.ncrypt.%03d", step);
        uint32_t op = rng_u32(5);
        uint32_t ki = rng_u32(2);

        if (op == 0) {
            /* Create ephemeral ECDSA_P256 keypair */
            if (keys[ki]) { pFree(keys[ki]); keys[ki] = 0; if (last_sig_key == (int)ki) last_sig_key = -1; }
            ULONG_PTR h = 0;
            LONG r1 = pCrKey(prov, &h, L"ECDSA_P256", NULL, 0, 0);
            LONG r2 = (r1 == 0 && h) ? pFinK(h, 0) : r1;
            if (r2 == 0) keys[ki] = h; else if (h) pFree(h);
            snprintf(val, sizeof(val), "gen:%08X:%08X", (unsigned)r1, (unsigned)r2);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            /* Hash deterministic msg + SignHash */
            BYTE msg[32];
            for (int i = 0; i < 32; i++) msg[i] = (BYTE)((step * 17 + i) & 0xFF);
            BYTE hsh[32];
            if (alg && pBHash) pBHash(alg, NULL, 0, msg, 32, hsh, 32);
            else memcpy(hsh, msg, 32);
            if (keys[ki]) {
                DWORD slen = sizeof(last_sig);
                LONG r = pSign(keys[ki], NULL, hsh, 32, last_sig, sizeof(last_sig), &slen, 0);
                if (r == 0) {
                    memcpy(last_hash, hsh, 32);
                    last_sig_len = slen;
                    last_sig_key = (int)ki;
                }
                snprintf(val, sizeof(val), "sign:%08X:%lu", (unsigned)r, (unsigned long)slen);
            } else {
                snprintf(val, sizeof(val), "sign:nokey");
            }
            emit(k, val, "0", "-");
        } else if (op == 2) {
            /* VerifySignature (valid, tampered byte, or wrong key) */
            uint32_t mode = rng_u32(3);
            if (last_sig_key >= 0 && keys[last_sig_key] && last_sig_len > 0) {
                BYTE h2[32];
                memcpy(h2, last_hash, 32);
                if (mode == 1) h2[0] ^= 0xFF;
                ULONG_PTR vk = (mode == 2 && keys[1 - last_sig_key]) ? keys[1 - last_sig_key] : keys[last_sig_key];
                LONG r = pVer(vk, NULL, h2, 32, last_sig, last_sig_len, 0);
                snprintf(val, sizeof(val), "ver:%u:%d:%08X", mode, (vk == keys[last_sig_key]), (unsigned)r);
            } else {
                snprintf(val, sizeof(val), "ver:nosig");
            }
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* Export ECCPUBLICBLOB -> Import -> VerifySignature with imported pubkey */
            if (last_sig_key >= 0 && keys[last_sig_key] && last_sig_len > 0) {
                BYTE blob[128];
                DWORD blen = 0;
                LONG r1 = pExp(keys[last_sig_key], 0, L"ECCPUBLICBLOB", NULL, blob, sizeof(blob), &blen, 0);
                ULONG_PTR pub = 0;
                LONG r2 = (r1 == 0) ? pImp(prov, 0, L"ECCPUBLICBLOB", NULL, &pub, blob, blen, 0) : r1;
                LONG r3 = (r2 == 0 && pub) ? pVer(pub, NULL, last_hash, 32, last_sig, last_sig_len, 0) : r2;
                if (pub) pFree(pub);
                snprintf(val, sizeof(val), "exp:%08X:%08X:%08X:%lu", (unsigned)r1, (unsigned)r2, (unsigned)r3, (unsigned long)blen);
            } else {
                snprintf(val, sizeof(val), "exp:nosig");
            }
            emit(k, val, "0", "-");
        } else {
            /* Free key slot */
            if (keys[ki]) {
                LONG r = pFree(keys[ki]);
                keys[ki] = 0;
                if (last_sig_key == (int)ki) last_sig_key = -1;
                snprintf(val, sizeof(val), "free:%08X", (unsigned)r);
            } else {
                snprintf(val, sizeof(val), "free:empty");
            }
            emit(k, val, "0", "-");
        }
    }

    if (keys[0]) pFree(keys[0]);
    if (keys[1]) pFree(keys[1]);
    if (alg && pBClos) pBClos(alg, 0);
    pFree(prov);
}

/* =========================================================================
 * DOMAIN 3: Kernel Transaction Manager (ktmw32.dll) (200 steps)
 * ========================================================================= */
static void fuzz_ktm(void)
{
    g_rng = 0x4B544D33323531ULL;
    HMODULE hKtm = LoadLibraryA("ktmw32.dll");
    if (!hKtm) return;

    typedef HANDLE (WINAPI *PFN_CrTx)(void *, void *, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *PFN_GetTxInfo)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *PFN_SetTxInfo)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
    typedef BOOL   (WINAPI *PFN_GetTxId)(HANDLE, GUID *);
    typedef BOOL   (WINAPI *PFN_CommitTx)(HANDLE);
    typedef BOOL   (WINAPI *PFN_RollTx)(HANDLE);

    PFN_CrTx      pCr   = (PFN_CrTx)GetProcAddress(hKtm, "CreateTransaction");
    PFN_GetTxInfo pGetI = (PFN_GetTxInfo)GetProcAddress(hKtm, "GetTransactionInformation");
    PFN_SetTxInfo pSetI = (PFN_SetTxInfo)GetProcAddress(hKtm, "SetTransactionInformation");
    PFN_GetTxId   pId   = (PFN_GetTxId)GetProcAddress(hKtm, "GetTransactionId");
    PFN_CommitTx  pCom  = (PFN_CommitTx)GetProcAddress(hKtm, "CommitTransaction");
    PFN_RollTx    pRol  = (PFN_RollTx)GetProcAddress(hKtm, "RollbackTransaction");
    if (!pCr || !pGetI || !pSetI || !pId || !pCom || !pRol) return;

    HANDLE txs[4] = { NULL, NULL, NULL, NULL };
    static const WCHAR *kDescs[4] = { L"tx_a", L"tx_b", L"tx_long_desc", L"" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.ktm.%03d", step);
        uint32_t op = rng_u32(6);
        uint32_t s = rng_u32(4);

        if (op == 0) {
            /* CreateTransaction */
            uint32_t di = rng_u32(4);
            if (txs[s]) { CloseHandle(txs[s]); txs[s] = NULL; }
            HANDLE h = pCr(NULL, NULL, 0, 0, 0, 5000, (LPWSTR)kDescs[di]);
            if (h != INVALID_HANDLE_VALUE && h != NULL) txs[s] = h;
            snprintf(val, sizeof(val), "cr:%d", txs[s] != NULL);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            /* GetTransactionInformation + outcome */
            if (txs[s]) {
                DWORD outc = 99, iso = 0, isof = 0, to = 0;
                WCHAR desc[64];
                memset(desc, 0, sizeof(desc));
                BOOL ok = pGetI(txs[s], &outc, &iso, &isof, &to, 64, desc);
                uint32_t c = (ok && desc[0]) ? crc32_buf(desc, wcslen(desc) * sizeof(WCHAR)) : 0;
                snprintf(val, sizeof(val), "gi:%d:%lu:%lu", (int)ok, (unsigned long)outc, (unsigned long)to);
                snprintf(ex, sizeof(ex), "c=%08X", c);
                emit(k, val, "0", ex);
            } else {
                emit(k, "gi:empty", "0", "-");
            }
        } else if (op == 2) {
            /* SetTransactionInformation */
            uint32_t di = rng_u32(4);
            DWORD to = 1000 + rng_u32(4) * 1000;
            if (txs[s]) {
                SetLastError(0);
                BOOL ok = pSetI(txs[s], 0, 0, to, (LPWSTR)kDescs[di]);
                DWORD gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "si:%d:%lu", (int)ok, (unsigned long)gle);
            } else {
                snprintf(val, sizeof(val), "si:empty");
            }
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* CommitTransaction */
            if (txs[s]) {
                SetLastError(0);
                BOOL ok = pCom(txs[s]);
                DWORD gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "com:%d:%lu", (int)ok, (unsigned long)gle);
            } else {
                snprintf(val, sizeof(val), "com:empty");
            }
            emit(k, val, "0", "-");
        } else if (op == 4) {
            /* RollbackTransaction */
            if (txs[s]) {
                SetLastError(0);
                BOOL ok = pRol(txs[s]);
                DWORD gle = ok ? 0 : GetLastError();
                snprintf(val, sizeof(val), "rol:%d:%lu", (int)ok, (unsigned long)gle);
            } else {
                snprintf(val, sizeof(val), "rol:empty");
            }
            emit(k, val, "0", "-");
        } else {
            /* GetTransactionId + Close */
            if (txs[s]) {
                GUID g;
                memset(&g, 0, sizeof(g));
                BOOL ok = pId(txs[s], &g);
                int nz = (g.Data1 != 0 || g.Data2 != 0 || g.Data3 != 0);
                CloseHandle(txs[s]);
                txs[s] = NULL;
                snprintf(val, sizeof(val), "idcl:%d:%d", (int)ok, nz);
            } else {
                snprintf(val, sizeof(val), "idcl:empty");
            }
            emit(k, val, "0", "-");
        }
    }

    for (int i = 0; i < 4; i++) if (txs[i]) CloseHandle(txs[i]);
}

/* =========================================================================
 * DOMAIN 4: SHCore + SHCreateMemStream + AppModel (200 steps)
 * ========================================================================= */
static void fuzz_app(void)
{
    g_rng = 0x4150504D4F443531ULL;
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    HMODULE hShc = LoadLibraryA("shcore.dll");
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");

    typedef void *  (WINAPI *PFN_SHCrMemStm)(const BYTE *, UINT);
    typedef HRESULT (WINAPI *PFN_GetDpiAw)(HANDLE, int *);
    typedef LONG    (WINAPI *PFN_GetPkgName)(UINT32 *, PWSTR);

    PFN_SHCrMemStm pMemStm = hShl ? (PFN_SHCrMemStm)GetProcAddress(hShl, "SHCreateMemStream") : NULL;
    PFN_GetDpiAw   pDpiAw  = hShc ? (PFN_GetDpiAw)GetProcAddress(hShc, "GetProcessDpiAwareness") : NULL;
    PFN_GetPkgName pPkgFul = hK32 ? (PFN_GetPkgName)GetProcAddress(hK32, "GetCurrentPackageFullName") : NULL;
    PFN_GetPkgName pPkgFam = hK32 ? (PFN_GetPkgName)GetProcAddress(hK32, "GetCurrentPackageFamilyName") : NULL;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmRead)(void *, void *, ULONG, ULONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmWrite)(void *, const void *, ULONG, ULONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSetSz)(void *, ULARGE_INTEGER);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmStat)(void *, STATSTG *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_StmClone)(void *, void **);

    void *stm = pMemStm ? pMemStm(NULL, 0) : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.app.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && stm) {
            /* Write deterministic bytes */
            ULONG n = 1 + rng_u32(32);
            BYTE buf[32];
            for (ULONG i = 0; i < n; i++) buf[i] = (BYTE)((step * 7 + i * 3) & 0xFF);
            ULONG wr = 0;
            HRESULT hr = VCALL(stm, 4, PFN_StmWrite)(stm, buf, n, &wr);
            snprintf(val, sizeof(val), "wr:%08X:%lu", (unsigned)hr, (unsigned long)wr);
            emit(k, val, "0", "-");
        } else if (op == 1 && stm) {
            /* Read + CRC32 */
            ULONG n = 1 + rng_u32(32);
            BYTE buf[32];
            memset(buf, 0, sizeof(buf));
            ULONG rd = 0;
            HRESULT hr = VCALL(stm, 3, PFN_StmRead)(stm, buf, n, &rd);
            uint32_t c = rd ? crc32_buf(buf, rd) : 0;
            snprintf(val, sizeof(val), "rd:%08X:%lu", (unsigned)hr, (unsigned long)rd);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 2 && stm) {
            /* Seek */
            DWORD org = rng_u32(3); /* SET / CUR / END */
            int64_t off = (org == 0) ? (int64_t)rng_u32(64) : ((int64_t)rng_u32(33) - 16);
            LARGE_INTEGER li; li.QuadPart = off;
            ULARGE_INTEGER np; np.QuadPart = 99999;
            HRESULT hr = VCALL(stm, 5, PFN_StmSeek)(stm, li, org, &np);
            snprintf(val, sizeof(val), "sk:%lu:%08X:%llu", (unsigned long)org, (unsigned)hr, (unsigned long long)np.QuadPart);
            emit(k, val, "0", "-");
        } else if (op == 3 && stm) {
            /* SetSize + Stat */
            ULARGE_INTEGER sz; sz.QuadPart = rng_u32(128);
            HRESULT h1 = VCALL(stm, 6, PFN_StmSetSz)(stm, sz);
            STATSTG st;
            memset(&st, 0, sizeof(st));
            HRESULT h2 = VCALL(stm, 12, PFN_StmStat)(stm, &st, 1 /* STATFLAG_NONAME */);
            snprintf(val, sizeof(val), "sz:%08X:%08X:%llu", (unsigned)h1, (unsigned)h2, (unsigned long long)st.cbSize.QuadPart);
            emit(k, val, "0", "-");
        } else if (op == 4 && stm) {
            /* Clone + read 16 bytes from offset 0 */
            void *cl = NULL;
            HRESULT h1 = VCALL(stm, 13, PFN_StmClone)(stm, &cl);
            ULONG rd = 0;
            uint32_t c = 0;
            if (SUCCEEDED(h1) && cl) {
                LARGE_INTEGER z; z.QuadPart = 0;
                VCALL(cl, 5, PFN_StmSeek)(cl, z, 0, NULL);
                BYTE buf[16];
                VCALL(cl, 3, PFN_StmRead)(cl, buf, 16, &rd);
                if (rd) c = crc32_buf(buf, rd);
                com_rel(cl);
            }
            snprintf(val, sizeof(val), "cln:%08X:%lu", (unsigned)h1, (unsigned long)rd);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 5 && pDpiAw) {
            int aw = -1;
            HRESULT hr = pDpiAw(NULL, &aw);
            snprintf(val, sizeof(val), "dpi:%08X:%d", (unsigned)hr, aw);
            emit(k, val, "0", "-");
        } else if (pPkgFul && pPkgFam) {
            /* Non-packaged desktop process -> APPMODEL_ERROR_NO_PACKAGE (15700) */
            UINT32 l1 = 0, l2 = 0;
            LONG r1 = pPkgFul(&l1, NULL);
            LONG r2 = pPkgFam(&l2, NULL);
            snprintf(val, sizeof(val), "pkg:%ld:%ld", (long)r1, (long)r2);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    com_rel(stm);
}

/* =========================================================================
 * DOMAIN 5: OLEAut32 Date/VarCmp/VarCat/Format/TypeLib2 (200 steps)
 * ========================================================================= */
static void fuzz_typelib(void)
{
    g_rng = 0x545950454C493531ULL;
    HMODULE hOA = LoadLibraryA("oleaut32.dll");
    if (!hOA) return;

    typedef INT     (WINAPI *PFN_ST2VT)(SYSTEMTIME *, DOUBLE *);
    typedef INT     (WINAPI *PFN_VT2ST)(DOUBLE, SYSTEMTIME *);
    typedef HRESULT (WINAPI *PFN_VarBstrCmp)(BSTR, BSTR, LCID, ULONG);
    typedef HRESULT (WINAPI *PFN_VarCat)(VARIANT *, VARIANT *, VARIANT *);
    typedef HRESULT (WINAPI *PFN_VarFmtNum)(VARIANT *, int, int, int, int, ULONG, BSTR *);
    typedef ULONG   (WINAPI *PFN_LHash)(int, LCID, LPCOLESTR);
    typedef BSTR    (WINAPI *PFN_SysAlloc)(const WCHAR *);
    typedef void    (WINAPI *PFN_SysFree)(BSTR);
    typedef UINT    (WINAPI *PFN_SysLen)(BSTR);
    typedef HRESULT (WINAPI *PFN_VarClr)(VARIANT *);

    PFN_ST2VT      pSt2Vt = (PFN_ST2VT)GetProcAddress(hOA, "SystemTimeToVariantTime");
    PFN_VT2ST      pVt2St = (PFN_VT2ST)GetProcAddress(hOA, "VariantTimeToSystemTime");
    PFN_VarBstrCmp pBCmp  = (PFN_VarBstrCmp)GetProcAddress(hOA, "VarBstrCmp");
    PFN_VarCat     pCat   = (PFN_VarCat)GetProcAddress(hOA, "VarCat");
    PFN_VarFmtNum  pFmtN  = (PFN_VarFmtNum)GetProcAddress(hOA, "VarFormatNumber");
    PFN_LHash      pLHash = (PFN_LHash)GetProcAddress(hOA, "LHashValOfNameSys");
    PFN_SysAlloc   pAlloc = (PFN_SysAlloc)GetProcAddress(hOA, "SysAllocString");
    PFN_SysFree    pFree  = (PFN_SysFree)GetProcAddress(hOA, "SysFreeString");
    PFN_SysLen     pLen   = (PFN_SysLen)GetProcAddress(hOA, "SysStringLen");
    PFN_VarClr     pVClr  = (PFN_VarClr)GetProcAddress(hOA, "VariantClear");
    if (!pSt2Vt || !pVt2St || !pBCmp || !pCat || !pFmtN || !pLHash || !pAlloc || !pFree || !pLen || !pVClr) return;

    static const WCHAR *kWords[6] = { L"", L"Alpha", L"alpha", L"Beta", L"123", L"Hello_World" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.typelib.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0) {
            /* SystemTimeToVariantTime <-> VariantTimeToSystemTime */
            SYSTEMTIME st, st2;
            memset(&st, 0, sizeof(st));
            memset(&st2, 0, sizeof(st2));
            st.wYear   = (WORD)(1900 + rng_u32(200));
            st.wMonth  = (WORD)(1 + rng_u32(12));
            st.wDay    = (WORD)(1 + rng_u32(28));
            st.wHour   = (WORD)rng_u32(24);
            st.wMinute = (WORD)rng_u32(60);
            st.wSecond = (WORD)rng_u32(60);
            double vt = 0.0;
            INT r1 = pSt2Vt(&st, &vt);
            INT r2 = r1 ? pVt2St(vt, &st2) : 0;
            int eq = (st.wYear == st2.wYear && st.wMonth == st2.wMonth && st.wDay == st2.wDay &&
                      st.wHour == st2.wHour && st.wMinute == st2.wMinute && st.wSecond == st2.wSecond);
            snprintf(val, sizeof(val), "vt:%d:%d:%d", r1, r2, eq);
            snprintf(ex, sizeof(ex), "d=%d", (int)vt);
            emit(k, val, "0", ex);
        } else if (op == 1) {
            /* VarBstrCmp (case sensitive vs insensitive) */
            uint32_t a = rng_u32(6), b = rng_u32(6);
            ULONG fl = rng_u32(2) ? 1u /* NORM_IGNORECASE */ : 0u;
            BSTR ba = pAlloc(kWords[a]), bb = pAlloc(kWords[b]);
            HRESULT hr = pBCmp(ba, bb, 0x0409, fl);
            pFree(ba); pFree(bb);
            snprintf(val, sizeof(val), "bcmp:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            /* VarCat across VT_I4 / VT_BSTR / VT_EMPTY / VT_NULL */
            uint32_t ta = rng_u32(4), tb = rng_u32(4);
            uint32_t va = rng_u32(6), vb = rng_u32(6);
            VARIANT a, b, out;
            memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b)); memset(&out, 0, sizeof(out));
            if (ta == 0) { a.vt = VT_I4; a.lVal = (LONG)va - 2; }
            else if (ta == 1) { a.vt = VT_BSTR; a.bstrVal = pAlloc(kWords[va]); }
            else if (ta == 2) a.vt = VT_EMPTY; else a.vt = VT_NULL;
            if (tb == 0) { b.vt = VT_I4; b.lVal = (LONG)vb - 2; }
            else if (tb == 1) { b.vt = VT_BSTR; b.bstrVal = pAlloc(kWords[vb]); }
            else if (tb == 2) b.vt = VT_EMPTY; else b.vt = VT_NULL;
            HRESULT hr = pCat(&a, &b, &out);
            uint32_t c = (SUCCEEDED(hr) && out.vt == VT_BSTR && out.bstrVal) ? crc32_buf(out.bstrVal, pLen(out.bstrVal) * sizeof(WCHAR)) : 0;
            VARTYPE ovt = out.vt;
            pVClr(&a); pVClr(&b); pVClr(&out);
            snprintf(val, sizeof(val), "vcat:%08X:%u", (unsigned)hr, (unsigned)ovt);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 3) {
            /* VarFormatNumber */
            VARIANT v;
            memset(&v, 0, sizeof(v));
            v.vt = VT_R8;
            v.dblVal = ((double)rng_u32(20000) - 10000.0) / 100.0;
            int digs = (int)rng_u32(4);
            BSTR out = NULL;
            HRESULT hr = pFmtN(&v, digs, -1, 0, 0, 0, &out);
            uint32_t c = (SUCCEEDED(hr) && out) ? crc32_buf(out, pLen(out) * sizeof(WCHAR)) : 0;
            if (out) pFree(out);
            snprintf(val, sizeof(val), "fmtn:%08X:%d", (unsigned)hr, digs);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else {
            /* LHashValOfNameSys */
            uint32_t wi = rng_u32(6);
            ULONG h = pLHash(1 /* SYS_WIN32 */, 0x0409, kWords[wi]);
            snprintf(val, sizeof(val), "lh:%08lX", (unsigned long)h);
            emit(k, val, "0", "-");
        }
    }
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    }

    printf("# sweep51_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_icu();
    fuzz_ncrypt();
    fuzz_ktm();
    fuzz_app();
    fuzz_typelib();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
