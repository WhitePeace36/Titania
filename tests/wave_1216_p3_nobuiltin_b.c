/*
 * Wave 1216: P3 no-builtin Batch 2 (11 isolated Windows DLLs, 124 exports + 3 COM classes):
 *   1-3. slbcsp.dll, sccbase.dll, gpkcsp.dll: Smart Card CryptoAPI CSPs
 *   4.   netcfgx.dll: CLSID_CNetCfg (INetCfg/INetCfgLock/INetCfgComponent) + 12 exports
 *   5.   pwrshplugin.dll: PowerShell WSMan plugin lifecycle (12 exports)
 *   6.   wuaueng.dll: Windows Update Agent engine (11 exports)
 *   7.   dxtrans.dll: DirectX Transforms pixel array math & DllEnumClassObjects (7 exports)
 *   8.   wlanui.dll: WLAN profile UI validation & XML alloc/free (5 exports)
 *   9.   dsquery.dll: CLSID_CommonQuery (ICommonQuery) + OpenQueryWindow/OpenSavedDsQuery[W] (3 exports)
 *  10.   sas.dll: SendSAS (1 export)
 *  11.   wpc.dll: CLSID_WindowsParentalControls (IWindowsParentalControls/IWPC*Settings) + ApplyParentalControlsW (1 export)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *gpa(HMODULE m, const char *s) { return m ? (void *)GetProcAddress(m, s) : NULL; }

/* ---- 1-3: Smart Card CSPs (slbcsp, sccbase, gpkcsp) ---- */

typedef BOOL (WINAPI *fn_CPAcquireContext)(ULONG_PTR *, const char *, DWORD, const void *);
typedef BOOL (WINAPI *fn_CPAcquireContextW)(ULONG_PTR *, const WCHAR *, DWORD, const void *);
typedef BOOL (WINAPI *fn_CPReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *fn_CPGetProvParam)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_CPSetProvParam)(ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *fn_CPGenRandom)(ULONG_PTR, DWORD, BYTE *);
typedef BOOL (WINAPI *fn_CPGenKey)(ULONG_PTR, DWORD, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPDeriveKey)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPDestroyKey)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *fn_CPDuplicateKey)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPExportKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, DWORD, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_CPImportKey)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPGetUserKey)(ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPGetKeyParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_CPSetKeyParam)(ULONG_PTR, ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *fn_CPEncrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_CPDecrypt)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BOOL, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPDestroyHash)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *fn_CPDuplicateHash)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *fn_CPHashSessionKey)(ULONG_PTR, ULONG_PTR, ULONG_PTR, DWORD);
typedef BOOL (WINAPI *fn_CPGetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_CPSetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *fn_CPSignHash)(ULONG_PTR, ULONG_PTR, DWORD, const WCHAR *, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_CPVerifySignature)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, const WCHAR *, DWORD);

static void test_smartcard_csp(const char *dll, const char *expected_name, int has_dup, int has_w)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, "%s LoadLibraryA failed", dll);
    if (!m) return;

    fn_CPAcquireContext   pAcq  = (fn_CPAcquireContext)gpa(m, "CPAcquireContext");
    fn_CPAcquireContextW  pAcqW = (fn_CPAcquireContextW)gpa(m, "CPAcquireContextW");
    fn_CPReleaseContext   pRel  = (fn_CPReleaseContext)gpa(m, "CPReleaseContext");
    fn_CPGetProvParam     pGPP  = (fn_CPGetProvParam)gpa(m, "CPGetProvParam");
    fn_CPSetProvParam     pSPP  = (fn_CPSetProvParam)gpa(m, "CPSetProvParam");
    fn_CPGenRandom        pRnd  = (fn_CPGenRandom)gpa(m, "CPGenRandom");
    fn_CPGenKey           pGK   = (fn_CPGenKey)gpa(m, "CPGenKey");
    fn_CPDeriveKey        pDK   = (fn_CPDeriveKey)gpa(m, "CPDeriveKey");
    fn_CPDestroyKey       pDsK  = (fn_CPDestroyKey)gpa(m, "CPDestroyKey");
    fn_CPDuplicateKey     pDupK = (fn_CPDuplicateKey)gpa(m, "CPDuplicateKey");
    fn_CPExportKey        pExp  = (fn_CPExportKey)gpa(m, "CPExportKey");
    fn_CPImportKey        pImp  = (fn_CPImportKey)gpa(m, "CPImportKey");
    fn_CPGetUserKey       pGUK  = (fn_CPGetUserKey)gpa(m, "CPGetUserKey");
    fn_CPGetKeyParam      pGKP  = (fn_CPGetKeyParam)gpa(m, "CPGetKeyParam");
    fn_CPSetKeyParam      pSKP  = (fn_CPSetKeyParam)gpa(m, "CPSetKeyParam");
    fn_CPEncrypt          pEnc  = (fn_CPEncrypt)gpa(m, "CPEncrypt");
    fn_CPDecrypt          pDec  = (fn_CPDecrypt)gpa(m, "CPDecrypt");
    fn_CPCreateHash       pCH   = (fn_CPCreateHash)gpa(m, "CPCreateHash");
    fn_CPDestroyHash      pDsH  = (fn_CPDestroyHash)gpa(m, "CPDestroyHash");
    fn_CPDuplicateHash    pDupH = (fn_CPDuplicateHash)gpa(m, "CPDuplicateHash");
    fn_CPHashData         pHD   = (fn_CPHashData)gpa(m, "CPHashData");
    fn_CPHashSessionKey   pHSK  = (fn_CPHashSessionKey)gpa(m, "CPHashSessionKey");
    fn_CPGetHashParam     pGHP  = (fn_CPGetHashParam)gpa(m, "CPGetHashParam");
    fn_CPSetHashParam     pSHP  = (fn_CPSetHashParam)gpa(m, "CPSetHashParam");
    fn_CPSignHash         pSign = (fn_CPSignHash)gpa(m, "CPSignHash");
    fn_CPVerifySignature  pVer  = (fn_CPVerifySignature)gpa(m, "CPVerifySignature");

    CHECK(pAcq && pRel && pGPP && pSPP && pRnd && pGK && pDK && pDsK &&
          pExp && pImp && pGUK && pGKP && pSKP && pEnc && pDec &&
          pCH && pDsH && pHD && pHSK && pGHP && pSHP && pSign && pVer,
          "%s missing core CP* exports", dll);
    if (has_dup) CHECK(pDupK && pDupH, "%s missing CPDuplicate*", dll);
    if (has_w) CHECK(pAcqW != NULL, "%s missing CPAcquireContextW", dll);

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, "Wave1216Cont", 0x00000008u /* CRYPT_NEWKEYSET */, NULL) && prov != 0,
          "%s CPAcquireContext NEWKEYSET", dll);

    /* PP_NAME size-query + read */
    DWORD nlen = 0;
    char pname[128] = {0};
    CHECK(pGPP(prov, 4 /* PP_NAME */, NULL, &nlen, 0) && nlen > 1 && nlen < sizeof(pname),
          "%s PP_NAME size query", dll);
    CHECK(pGPP(prov, 4 /* PP_NAME */, (BYTE *)pname, &nlen, 0) && strcmp(pname, expected_name) == 0,
          "%s PP_NAME='%s' expected '%s'", dll, pname, expected_name);

    /* PP_SMARTCARD_READER set & get */
    CHECK(pSPP(prov, 43 /* PP_SMARTCARD_READER */, (const BYTE *)"Reader1216", 0), "%s SetProvParam reader", dll);
    char rdr[64] = {0};
    DWORD rlen = sizeof(rdr);
    CHECK(pGPP(prov, 43, (BYTE *)rdr, &rlen, 0) && strcmp(rdr, "Reader1216") == 0, "%s reader='%s'", dll, rdr);

    /* CPGenRandom */
    BYTE rnd1[32] = {0}, rnd2[32] = {0};
    CHECK(pRnd(prov, sizeof(rnd1), rnd1) && pRnd(prov, sizeof(rnd2), rnd2) && memcmp(rnd1, rnd2, 32) != 0,
          "%s CPGenRandom distinct", dll);

    /* SHA-256 hash of "abc" -> ba7816bf... */
    ULONG_PTR h = 0;
    CHECK(pCH(prov, 0x0000800Cu /* CALG_SHA_256 */, 0, 0, &h) && h != 0, "%s CPCreateHash SHA256", dll);
    CHECK(pHD(prov, h, (const BYTE *)"abc", 3, 0), "%s CPHashData", dll);
    if (has_dup && pDupH) {
        ULONG_PTR h2 = 0;
        CHECK(pDupH(prov, h, NULL, 0, &h2) && h2 != 0, "%s CPDuplicateHash", dll);
        BYTE d2[32] = {0};
        DWORD d2l = sizeof(d2);
        CHECK(pGHP(prov, h2, 2 /* HP_HASHVAL */, d2, &d2l, 0) && d2l == 32 && d2[0] == 0xBA && d2[1] == 0x78,
              "%s dup hash digest", dll);
        CHECK(pDsH(prov, h2), "%s destroy dup hash", dll);
    }
    BYTE digest[32] = {0};
    DWORD dlen = sizeof(digest);
    CHECK(pGHP(prov, h, 2 /* HP_HASHVAL */, digest, &dlen, 0) && dlen == 32 &&
          digest[0] == 0xBA && digest[1] == 0x78 && digest[2] == 0x16 && digest[3] == 0xBF,
          "%s SHA-256('abc') mismatch", dll);

    /* CPDeriveKey (AES-128) + CPEncrypt / CPDecrypt round-trip */
    ULONG_PTR sym = 0;
    CHECK(pDK(prov, 0x0000660Eu /* CALG_AES_128 */, h, 1 /* CRYPT_EXPORTABLE */, &sym) && sym != 0,
          "%s CPDeriveKey AES-128", dll);
    BYTE iv[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    CHECK(pSKP(prov, sym, 1 /* KP_IV */, iv, 0), "%s CPSetKeyParam IV", dll);
    BYTE iv_out[16] = {0};
    DWORD iv_len = sizeof(iv_out);
    CHECK(pGKP(prov, sym, 1 /* KP_IV */, iv_out, &iv_len, 0) && iv_len == 16 && memcmp(iv, iv_out, 16) == 0,
          "%s CPGetKeyParam IV", dll);

    BYTE buf[64];
    memcpy(buf, "SmartCardSecretPayload!", 23);
    DWORD blen = 23;
    CHECK(pEnc(prov, sym, 0, TRUE, 0, buf, &blen, sizeof(buf)) && blen == 32, "%s AES encrypt", dll);
    CHECK(memcmp(buf, "SmartCardSecretPayload!", 23) != 0, "%s ciphertext changed", dll);
    CHECK(pDec(prov, sym, 0, TRUE, 0, buf, &blen) && blen == 23 &&
          memcmp(buf, "SmartCardSecretPayload!", 23) == 0, "%s AES decrypt round-trip", dll);

    /* PP_ENUMALGS ERROR_MORE_DATA retry preserves cursor (does not skip entry 0) */
    {
        BYTE tiny[4] = {0};
        DWORD tlen = sizeof(tiny);
        CHECK(!pGPP(prov, 1 /* PP_ENUMALGS */, tiny, &tlen, 1 /* CRYPT_FIRST */) &&
              GetLastError() == 234u /* ERROR_MORE_DATA */ && tlen >= 32,
              "%s PP_ENUMALGS small buf -> ERROR_MORE_DATA", dll);
        BYTE algbuf[64] = {0};
        DWORD alen = sizeof(algbuf);
        CHECK(pGPP(prov, 1 /* PP_ENUMALGS */, algbuf, &alen, 0) &&
              *(DWORD *)algbuf == 0x0000A400u /* CALG_RSA_KEYX */,
              "%s PP_ENUMALGS retry preserves entry 0", dll);
    }

    /* CPImportKey i386 klen overflow (0xFFFFFFF8) cleanly rejected */
    {
        BYTE badblob[16] = { 0x08 /* PLAINTEXTKEYBLOB */, 0x02, 0, 0,
                             0x0E, 0x66, 0, 0, /* CALG_AES_128 */
                             0xF8, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0 };
        ULONG_PTR badk = 0;
        CHECK(!pImp(prov, badblob, sizeof(badblob), 0, 0, &badk) && badk == 0,
              "%s CPImportKey rejects huge klen wrap", dll);
    }

    /* Export/Import PLAINTEXTKEYBLOB + CPHashSessionKey */
    BYTE pblob[64] = {0};
    DWORD pblen = sizeof(pblob);
    CHECK(pExp(prov, sym, 0, 8 /* PLAINTEXTKEYBLOB */, 0, pblob, &pblen) && pblen == 28, "%s export plaintext", dll);
    ULONG_PTR sym2 = 0;
    CHECK(pImp(prov, pblob, pblen, 0, 0, &sym2) && sym2 != 0, "%s import plaintext", dll);
    ULONG_PTR hsk = 0;
    CHECK(pCH(prov, 0x0000800Cu, 0, 0, &hsk) && pHSK(prov, hsk, sym2, 0), "%s CPHashSessionKey", dll);
    CHECK(pSHP(prov, hsk, 2 /* HP_HASHVAL */, digest, 0), "%s CPSetHashParam HASHVAL", dll);

    if (has_dup && pDupK) {
        ULONG_PTR sym3 = 0;
        CHECK(pDupK(prov, sym2, NULL, 0, &sym3) && sym3 != 0 && pDsK(prov, sym3), "%s CPDuplicateKey", dll);
    }

    /* RSA 1024-bit signature key: CPGenKey -> CPGetUserKey -> CPSignHash -> CPExportKey(PUBLICKEYBLOB) -> CPImportKey -> CPVerifySignature */
    ULONG_PTR rsa = 0, ukey = 0, pub = 0;
    CHECK(pGK(prov, 2 /* AT_SIGNATURE */, (1024u << 16) | 1u, &rsa) && rsa != 0, "%s CPGenKey RSA", dll);
    CHECK(pGUK(prov, 2 /* AT_SIGNATURE */, &ukey) && ukey != 0, "%s CPGetUserKey", dll);
    BYTE sig[256] = {0};
    DWORD siglen = 0;
    CHECK(pSign(prov, h, 2 /* AT_SIGNATURE */, NULL, 0, NULL, &siglen) && siglen == 128, "%s CPSignHash size", dll);
    CHECK(pSign(prov, h, 2 /* AT_SIGNATURE */, NULL, 0, sig, &siglen) && siglen == 128, "%s CPSignHash", dll);
    BYTE pubblob[256] = {0};
    DWORD publen = sizeof(pubblob);
    CHECK(pExp(prov, ukey, 0, 6 /* PUBLICKEYBLOB */, 0, pubblob, &publen) && publen > 128, "%s export RSA pub", dll);
    CHECK(pImp(prov, pubblob, publen, 0, 0, &pub) && pub != 0, "%s import RSA pub", dll);
    CHECK(pVer(prov, h, sig, siglen, pub, NULL, 0), "%s CPVerifySignature valid", dll);
    sig[0] ^= 0xFF;
    CHECK(!pVer(prov, h, sig, siglen, pub, NULL, 0), "%s CPVerifySignature tampered rejected", dll);

    CHECK(pDsH(prov, hsk) && pDsH(prov, h), "%s CPDestroyHash", dll);
    CHECK(pDsK(prov, pub) && pDsK(prov, ukey) && pDsK(prov, rsa) && pDsK(prov, sym2) && pDsK(prov, sym),
          "%s CPDestroyKey", dll);
    CHECK(pRel(prov, 0), "%s CPReleaseContext", dll);

    /* Delete container cleanly */
    CHECK(pAcq(NULL, "Wave1216Cont", 0x00000010u /* CRYPT_DELETEKEYSET */, NULL), "%s DELETEKEYSET", dll);

    if (has_w && pAcqW) {
        ULONG_PTR pw = 0;
        CHECK(pAcqW(&pw, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL) && pw != 0 && pRel(pw, 0),
              "%s CPAcquireContextW VERIFYCONTEXT", dll);
    }
}

/* ---- 4: netcfgx.dll ---- */

static const GUID kCLSID_CNetCfg = { 0x5B035261, 0x40F9, 0x11D1, { 0xAA, 0xEC, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
static const GUID kIID_INetCfg = { 0xC0E8AE93, 0x306E, 0x11D1, { 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };
static const GUID kIID_INetCfgLock = { 0xC0E8AE9F, 0x306E, 0x11D1, { 0xAA, 0xCF, 0x00, 0x80, 0x5F, 0xC1, 0x27, 0x0E } };

typedef struct INetCfgComp_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDisplayName)(void *, WCHAR **);
    HRESULT (WINAPI *SetDisplayName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetHelpText)(void *, WCHAR **);
    HRESULT (WINAPI *GetId)(void *, WCHAR **);
} INetCfgComp_Vtbl;
typedef struct INetCfgComp_Obj { const INetCfgComp_Vtbl *lpVtbl; } INetCfgComp_Obj;

typedef struct INetCfgLock_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AcquireWriteLock)(void *, DWORD, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *ReleaseWriteLock)(void *);
    HRESULT (WINAPI *IsWriteLocked)(void *, WCHAR **);
} INetCfgLock_Vtbl;
typedef struct INetCfgLock_Obj { const INetCfgLock_Vtbl *lpVtbl; } INetCfgLock_Obj;

typedef struct INetCfg_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *);
    HRESULT (WINAPI *Uninitialize)(void *);
    HRESULT (WINAPI *Apply)(void *);
    HRESULT (WINAPI *Cancel)(void *);
    HRESULT (WINAPI *EnumComponents)(void *, const GUID *, void **);
    HRESULT (WINAPI *FindComponent)(void *, const WCHAR *, INetCfgComp_Obj **);
    HRESULT (WINAPI *QueryNetCfgClass)(void *, const GUID *, const GUID *, void **);
} INetCfg_Vtbl;
typedef struct INetCfg_Obj { const INetCfg_Vtbl *lpVtbl; } INetCfg_Obj;

static void test_netcfgx(void)
{
    HMODULE m = LoadLibraryA("netcfgx.dll");
    CHECK(m != NULL, "netcfgx LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
    fn_DCO pDCO = (fn_DCO)gpa(m, "DllGetClassObject");
    CHECK(pDCO != NULL, "netcfgx DllGetClassObject");

    IClassFactory *cf = NULL;
    CHECK(pDCO(&kCLSID_CNetCfg, &IID_IClassFactory, (void **)&cf) == (HRESULT)0x80040111 && cf == NULL,
          "netcfgx DllGetClassObject returns CLASS_E_CLASSNOTAVAILABLE on Win11 26100");
    INetCfg_Obj *nc = NULL;
    CHECK(CoCreateInstance(&kCLSID_CNetCfg, NULL, CLSCTX_INPROC_SERVER, &kIID_INetCfg, (void **)&nc) == S_OK && nc != NULL,
          "CNetCfg CoCreateInstance");
    if (nc) {
        /* Win11 26100 (netcfgx:netcfgx ok 10, commit 3ba8d45ee): AcquireWriteLock must precede Initialize;
         * calling AcquireWriteLock after Initialize returns NETCFG_E_ALREADY_INITIALIZED (0x8004A020). */
        INetCfgLock_Obj *lk = NULL;
        CHECK(nc->lpVtbl->QueryInterface(nc, &kIID_INetCfgLock, (void **)&lk) == S_OK && lk != NULL, "QI INetCfgLock");
        if (lk) {
            WCHAR *holder = NULL;
            CHECK(lk->lpVtbl->IsWriteLocked(lk, &holder) == S_FALSE && holder == NULL, "unlocked initially");
            CHECK(lk->lpVtbl->AcquireWriteLock(lk, 100, L"Wave1216", NULL) == S_OK, "AcquireWriteLock");
            CHECK(lk->lpVtbl->AcquireWriteLock(lk, 0, L"Other", &holder) == S_FALSE && holder && wcscmp(holder, L"Wave1216") == 0,
                  "AcquireWriteLock contention returns holder");
            if (holder) { CoTaskMemFree(holder); holder = NULL; }
            CHECK(lk->lpVtbl->IsWriteLocked(lk, &holder) == S_OK && holder && wcscmp(holder, L"Wave1216") == 0, "IsWriteLocked");
            if (holder) { CoTaskMemFree(holder); holder = NULL; }
        }

        CHECK(nc->lpVtbl->Initialize(nc, NULL) == S_OK, "INetCfg::Initialize");
        CHECK(nc->lpVtbl->Initialize(nc, NULL) == (HRESULT)0x8004A020, "INetCfg double init");
        if (lk) {
            CHECK(lk->lpVtbl->AcquireWriteLock(lk, 0, L"AfterInit", NULL) == (HRESULT)0x8004A020,
                  "AcquireWriteLock after Initialize -> NETCFG_E_ALREADY_INITIALIZED");
            CHECK(nc->lpVtbl->Apply(nc) == S_OK, "Apply with lock");
            CHECK(lk->lpVtbl->ReleaseWriteLock(lk) == S_OK, "ReleaseWriteLock");
            lk->lpVtbl->Release(lk);
        }
        CHECK(nc->lpVtbl->Apply(nc) == (HRESULT)0x8004A024, "Apply without lock");

        INetCfgComp_Obj *comp = NULL;
        CHECK(nc->lpVtbl->FindComponent(nc, L"ms_tcpip", &comp) == S_OK && comp != NULL, "FindComponent ms_tcpip");
        if (comp) {
            WCHAR *id = NULL;
            CHECK(comp->lpVtbl->GetId(comp, &id) == S_OK && id && wcscmp(id, L"ms_tcpip") == 0, "comp GetId");
            if (id) CoTaskMemFree(id);
            comp->lpVtbl->Release(comp);
        }

        typedef HRESULT (WINAPI *fn_AddComp)(void *, INetCfgComp_Obj **, const GUID *, const WCHAR *, const WCHAR *);
        fn_AddComp pAdd = (fn_AddComp)gpa(m, "HrDiAddComponentToINetCfg");
        INetCfgComp_Obj *added = NULL;
        CHECK(pAdd && pAdd(nc, &added, NULL, L"ms_wave1216", L"wave1216.inf") == S_OK && added != NULL, "HrDiAddComponentToINetCfg");
        if (added) added->lpVtbl->Release(added);

        CHECK(nc->lpVtbl->Uninitialize(nc) == S_OK, "INetCfg::Uninitialize");
        nc->lpVtbl->Release(nc);
    }

    typedef HRESULT (WINAPI *fn_RasCnt)(void *, DWORD *);
    typedef HRESULT (WINAPI *fn_RasMod)(void *);
    typedef DWORD   (WINAPI *fn_NetCls)(DWORD, HANDLE, void *);
    typedef DWORD   (WINAPI *fn_Modem)(DWORD, HANDLE, void *, void *);
    typedef BOOL    (WINAPI *fn_Prop)(void *, void *, LPARAM);
    typedef HRESULT (WINAPI *fn_Str1)(const WCHAR *);
    typedef HRESULT (WINAPI *fn_Str2)(const WCHAR *, const WCHAR *);

    fn_RasCnt pCnt = (fn_RasCnt)gpa(m, "RasCountBindings");
    fn_RasMod pAddB = (fn_RasMod)gpa(m, "RasAddBindings");
    fn_RasMod pRemB = (fn_RasMod)gpa(m, "RasRemoveBindings");
    DWORD c0 = 0, c1 = 0, c2 = 0;
    CHECK(pCnt && pAddB && pRemB && pCnt(NULL, &c0) == S_OK && pAddB(NULL) == S_OK &&
          pCnt(NULL, &c1) == S_OK && c1 == c0 + 1 && pRemB(NULL) == S_OK && pCnt(NULL, &c2) == S_OK && c2 == c0,
          "RasAdd/Count/RemoveBindings");

    DWORD dummy_dev = 1;
    fn_NetCls pNci = (fn_NetCls)gpa(m, "NetClassInstaller");
    fn_Modem pMci = (fn_Modem)gpa(m, "ModemClassCoInstaller");
    fn_Prop pProp = (fn_Prop)gpa(m, "NetPropPageProvider");
    CHECK(pNci && pNci(1, (HANDLE)1, &dummy_dev) == 0xE000020Eu && pNci(1, NULL, NULL) == 87u, "NetClassInstaller");
    CHECK(pMci && pMci(1, (HANDLE)1, &dummy_dev, NULL) == 0u && pMci(1, NULL, NULL, NULL) == 87u, "ModemClassCoInstaller");
    CHECK(pProp && pProp(&dummy_dev, (void *)1, 0) == TRUE && pProp(&dummy_dev, NULL, 0) == FALSE, "NetPropPageProvider");

    fn_Str1 pLana = (fn_Str1)gpa(m, "LanaCfgFromCommandArgs");
    fn_Str1 pDiag = (fn_Str1)gpa(m, "NetCfgDiagFromCommandArgs");
    fn_Str1 pRep  = (fn_Str1)gpa(m, "NetCfgDiagRepairRegistryBindings");
    fn_Str2 pSvc  = (fn_Str2)gpa(m, "SvchostChangeSvchostGroup");
    fn_Str2 pUpd  = (fn_Str2)gpa(m, "UpdateLanaConfigUsingAnswerfile");
    CHECK(pLana && pLana(L"show") == S_OK, "LanaCfgFromCommandArgs");
    CHECK(pDiag && pDiag(L"-v") == S_OK, "NetCfgDiagFromCommandArgs");
    CHECK(pRep  && pRep(L"diag.log") == S_OK, "NetCfgDiagRepairRegistryBindings");
    CHECK(pSvc  && pSvc(L"Dnscache", L"NetworkService") == S_OK && pSvc(NULL, L"g") == E_INVALIDARG, "SvchostChangeSvchostGroup");
    CHECK(pUpd  && pUpd(L"unattend.txt", L"Net") == S_OK && pUpd(NULL, NULL) == E_INVALIDARG, "UpdateLanaConfigUsingAnswerfile");
}

/* ---- 5: pwrshplugin.dll ---- */

static void test_pwrshplugin(void)
{
    HMODULE m = LoadLibraryA("pwrshplugin.dll");
    CHECK(m != NULL, "pwrshplugin LoadLibraryA");
    if (!m) return;

    typedef DWORD (WINAPI *fn_GetClr)(const WCHAR *, WCHAR *, DWORD *);
    typedef DWORD (WINAPI *fn_Rep)(void *, DWORD, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *fn_Start)(DWORD, const WCHAR *, const WCHAR *, void **);
    typedef DWORD (WINAPI *fn_Stop)(void *, DWORD, DWORD);
    typedef void  (WINAPI *fn_Shell)(void *, void *, DWORD, void *, void *);
    typedef void  (WINAPI *fn_RelSh)(void *);
    typedef void  (WINAPI *fn_Cmd)(void *, DWORD, void *, const WCHAR *, void *);
    typedef void  (WINAPI *fn_RelCmd)(void *, void *);
    typedef void  (WINAPI *fn_Send)(void *, DWORD, void *, void *, const WCHAR *, void *);
    typedef void  (WINAPI *fn_Recv)(void *, DWORD, void *, void *, void *);
    typedef void  (WINAPI *fn_Sig)(void *, DWORD, void *, void *, const WCHAR *);
    typedef void  (WINAPI *fn_Conn)(void *, DWORD, void *, void *, void *);

    fn_GetClr pClr   = (fn_GetClr)gpa(m, "GetCLRVersionForPSVersion");
    fn_Rep    pRep   = (fn_Rep)gpa(m, "PerformWSManPluginReportCompletion");
    fn_Start  pStart = (fn_Start)gpa(m, "WSManPluginStartup");
    fn_Stop   pStop  = (fn_Stop)gpa(m, "WSManPluginShutdown");
    fn_Shell  pShell = (fn_Shell)gpa(m, "WSManPluginShell");
    fn_RelSh  pRelSh = (fn_RelSh)gpa(m, "WSManPluginReleaseShellContext");
    fn_Cmd    pCmd   = (fn_Cmd)gpa(m, "WSManPluginCommand");
    fn_RelCmd pRelCm = (fn_RelCmd)gpa(m, "WSManPluginReleaseCommandContext");
    fn_Send   pSend  = (fn_Send)gpa(m, "WSManPluginSend");
    fn_Recv   pRecv  = (fn_Recv)gpa(m, "WSManPluginReceive");
    fn_Sig    pSig   = (fn_Sig)gpa(m, "WSManPluginSignal");
    fn_Conn   pConn  = (fn_Conn)gpa(m, "WSManPluginConnect");

    CHECK(pClr && pRep && pStart && pStop && pShell && pRelSh && pCmd && pRelCm && pSend && pRecv && pSig && pConn,
          "pwrshplugin all 12 exports present");

    WCHAR clr[32] = {0};
    DWORD cch = 32;
    CHECK(pClr(L"5.1", clr, &cch) == 0 && wcscmp(clr, L"v4.0.30319") == 0, "PS 5.1 -> CLR 4");
    cch = 32;
    CHECK(pClr(L"2.0", clr, &cch) == 0 && wcscmp(clr, L"v2.0.50727") == 0, "PS 2.0 -> CLR 2");

    void *pctx = NULL;
    CHECK(pStart(0, L"PowerShell", L"<cfg/>", &pctx) == 0 && pctx != NULL, "WSManPluginStartup");
    int req = 1;
    CHECK(pRep(&req, 0, 0, L"ok") == 0, "PerformWSManPluginReportCompletion");
    SetLastError(99);
    pShell(pctx, &req, 0, NULL, NULL);
    CHECK(GetLastError() == 0, "WSManPluginShell valid");
    pCmd(&req, 0, (void *)1, L"Get-Date", NULL);
    CHECK(GetLastError() == 87u, "WSManPluginCommand bad shell rejected");
    pSend(&req, 0, (void *)1, NULL, L"stdin", NULL);
    CHECK(GetLastError() == 87u, "WSManPluginSend bad shell rejected");
    pRecv(&req, 0, (void *)1, NULL, NULL);
    CHECK(GetLastError() == 87u, "WSManPluginReceive bad shell rejected");
    pSig(&req, 0, (void *)1, NULL, L"terminate");
    CHECK(GetLastError() == 87u, "WSManPluginSignal bad shell rejected");
    pConn(&req, 0, (void *)1, NULL, NULL);
    CHECK(GetLastError() == 87u, "WSManPluginConnect bad shell rejected");
    pRelCm(NULL, NULL);
    pRelSh(NULL);
    CHECK(pStop(pctx, 0, 0) == 0 && pStop(pctx, 0, 0) == 87u, "WSManPluginShutdown once");
}

/* ---- 6: wuaueng.dll ---- */

static void test_wuaueng(void)
{
    HMODULE m = LoadLibraryA("wuaueng.dll");
    CHECK(m != NULL, "wuaueng LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_GetAU)(DWORD *, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *fn_Flags)(DWORD);
    typedef HRESULT (WINAPI *fn_Cmd)(const WCHAR *);
    typedef HRESULT (WINAPI *fn_Chk)(BOOL *);
    typedef HRESULT (WINAPI *fn_Shut)(HWND, DWORD);
    typedef DWORD   (WINAPI *fn_Gen)(void);
    typedef HRESULT (WINAPI *fn_Stat)(DWORD *);
    typedef HRESULT (WINAPI *fn_RegVer)(DWORD, DWORD);
    typedef DWORD   (WINAPI *fn_SvcH)(DWORD, DWORD, void *, void *);
    typedef void    (WINAPI *fn_SvcM)(DWORD, WCHAR **);

    fn_GetAU  pAU   = (fn_GetAU)gpa(m, "GetAUOptionsEx");
    fn_Flags  pDS   = (fn_Flags)gpa(m, "DSRunStoreAsComServer");
    fn_Cmd    pUH   = (fn_Cmd)gpa(m, "UHRunRemoteHandlerServer");
    fn_Chk    pChk  = (fn_Chk)gpa(m, "WUCheckForUpdatesAtShutdown");
    fn_Shut   pShut = (fn_Shut)gpa(m, "WUAutoUpdateAtShutdown");
    fn_Gen    pGen  = (fn_Gen)gpa(m, "GeneralizeForImaging");
    fn_Stat   pStat = (fn_Stat)gpa(m, "GetEngineStatusInfo");
    fn_RegVer pRegV = (fn_RegVer)gpa(m, "RegisterServiceVersion");
    fn_SvcH   pSvcH = (fn_SvcH)gpa(m, "ServiceHandler");
    fn_SvcM   pSvcM = (fn_SvcM)gpa(m, "ServiceMain");
    fn_SvcM   pWUSM = (fn_SvcM)gpa(m, "WUServiceMain");

    CHECK(pAU && pDS && pUH && pChk && pShut && pGen && pStat && pRegV && pSvcH && pSvcM && pWUSM,
          "wuaueng all 11 exports present");

    DWORD opts = 0, day = 99, hour = 99, status = 0;
    BOOL avail = TRUE;
    CHECK(pAU(&opts, &day, &hour) == S_OK && opts == 4 && day == 0 && hour == 3, "GetAUOptionsEx");
    CHECK(pAU(NULL, NULL, NULL) == E_POINTER, "GetAUOptionsEx NULL");
    CHECK(pDS(0) == S_OK && pStat(&status) == S_OK && status == 4, "DSRunStoreAsComServer -> running");
    CHECK(pSvcH(1 /* STOP */, 0, NULL, NULL) == 0 && pStat(&status) == S_OK && status == 1, "ServiceHandler STOP");
    pWUSM(0, NULL);
    CHECK(pStat(&status) == S_OK && status == 4, "WUServiceMain -> running");
    pSvcM(0, NULL);
    CHECK(pUH(L"/embed") == S_OK, "UHRunRemoteHandlerServer");
    CHECK(pChk(&avail) == S_OK && avail == FALSE, "WUCheckForUpdatesAtShutdown");
    CHECK(pShut(NULL, 0) == S_OK, "WUAutoUpdateAtShutdown");
    CHECK(pGen() == 0, "GeneralizeForImaging");
    CHECK(pRegV(10, 0) == S_OK && pRegV(0, 0) == E_INVALIDARG, "RegisterServiceVersion");
}

/* ---- 7: dxtrans.dll ---- */

typedef struct { BYTE B, G, R, A; } DXS;
typedef struct { DXS *pSamples; ULONG cSamples; ULONG x; ULONG y; DWORD fmt; } DXDither;
typedef struct { float frac; unsigned short idx; BYTE weight; BYTE pad; } DXLiMap;

static void test_dxtrans(void)
{
    HMODULE m = LoadLibraryA("dxtrans.dll");
    CHECK(m != NULL, "dxtrans LoadLibraryA");
    if (!m) return;

#ifdef _WIN64
    const char *sConstOver  = "?DXConstOverArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z";
    const char *sConstUnder = "?DXConstUnderArray@@YAXPEAVDXPMSAMPLE@@AEBV1@K@Z";
    const char *sDither     = "?DXDitherArray@@YAXPEBUDXDITHERDESC@@@Z";
    const char *sLerp       = "?DXLinearInterpolateArray@@YAXPEBVDXBASESAMPLE@@PEAUDXLIMAPINFO@@PEAV1@K@Z";
    const char *sOver       = "?DXOverArray@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z";
    const char *sOverMMX    = "?DXOverArrayMMX@@YAXPEAVDXPMSAMPLE@@PEBV1@K@Z";
#else
    const char *sConstOver  = "?DXConstOverArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z";
    const char *sConstUnder = "?DXConstUnderArray@@YGXPAVDXPMSAMPLE@@ABV1@K@Z";
    const char *sDither     = "?DXDitherArray@@YGXPBUDXDITHERDESC@@@Z";
    const char *sLerp       = "?DXLinearInterpolateArray@@YGXPBVDXBASESAMPLE@@PAUDXLIMAPINFO@@PAV1@K@Z";
    const char *sOver       = "?DXOverArray@@YGXPAVDXPMSAMPLE@@PBV1@K@Z";
    const char *sOverMMX    = "?DXOverArrayMMX@@YGXPAVDXPMSAMPLE@@PBV1@K@Z";
#endif

    typedef void (WINAPI *fn_Const)(DXS *, const DXS *, ULONG);
    typedef void (WINAPI *fn_Over)(DXS *, const DXS *, ULONG);
    typedef void (WINAPI *fn_Dither)(const DXDither *);
    typedef void (WINAPI *fn_Lerp)(const DXS *, DXLiMap *, DXS *, ULONG);
    typedef HRESULT (WINAPI *fn_Enum)(ULONG, GUID *, IUnknown **);

    fn_Const  pCO  = (fn_Const)gpa(m, sConstOver);
    fn_Const  pCU  = (fn_Const)gpa(m, sConstUnder);
    fn_Dither pDit = (fn_Dither)gpa(m, sDither);
    fn_Lerp   pLrp = (fn_Lerp)gpa(m, sLerp);
    fn_Over   pOv  = (fn_Over)gpa(m, sOver);
    fn_Over   pOvM = (fn_Over)gpa(m, sOverMMX);
    fn_Enum   pEnm = (fn_Enum)gpa(m, "DllEnumClassObjects");
    CHECK(pCO && pCU && pDit && pLrp && pOv && pOvM && pEnm, "dxtrans all 7 exports present");

    /* Premultiplied Over: Val=(0,0,128,128) over Dst=(255,0,0,255) -> B~127, R=128, A=255 */
    DXS dst[2] = { {255, 0, 0, 255}, {0, 255, 0, 255} };
    DXS val = {0, 0, 128, 128};
    pCO(dst, &val, 2);
    CHECK(dst[0].R == 128 && dst[0].B >= 126 && dst[0].B <= 128 && dst[0].A == 255,
          "DXConstOverArray result (%u,%u,%u,%u)", dst[0].B, dst[0].G, dst[0].R, dst[0].A);

    DXS u_dst[1] = { {0, 0, 128, 128} };
    DXS u_val = {255, 0, 0, 255};
    pCU(u_dst, &u_val, 1);
    CHECK(u_dst[0].R == 128 && u_dst[0].B >= 126 && u_dst[0].B <= 128 && u_dst[0].A == 255, "DXConstUnderArray");

    DXS a1[1] = { {200, 0, 0, 255} }, s1[1] = { {0, 255, 0, 255} };
    pOv(a1, s1, 1);
    CHECK(a1[0].G == 255 && a1[0].B == 0, "DXOverArray opaque replace");
    DXS a2[1] = { {200, 0, 0, 255} };
    pOvM(a2, s1, 1);
    CHECK(a2[0].G == 255 && a2[0].B == 0, "DXOverArrayMMX opaque replace");

    /* Linear interpolation: nCount==1 copies pSrc[Index]; nCount==2 interpolates [0] and copies tail [1] */
    DXS lsrc[2] = { {0, 100, 200, 255}, {200, 100, 0, 255} };
    DXLiMap map[2] = { {0.5f, 0, 128, 0}, {0.0f, 1, 0, 0} };
    DXS ldst[2] = { {0, 0, 0, 0}, {0, 0, 0, 0} };
    pLrp(lsrc, map, ldst, 1);
    CHECK(ldst[0].B == 0 && ldst[0].G == 100 && ldst[0].R == 200 && ldst[0].A == 255,
          "DXLinearInterpolateArray(1) (%u,%u,%u,%u)", ldst[0].B, ldst[0].G, ldst[0].R, ldst[0].A);
    pLrp(lsrc, map, ldst, 2);
    CHECK(ldst[0].B >= 99 && ldst[0].B <= 101 && ldst[0].G == 100 && ldst[0].R >= 99 && ldst[0].R <= 101 &&
          ldst[1].B == 200 && ldst[1].R == 0,
          "DXLinearInterpolateArray(2) (%u,%u,%u)", ldst[0].B, ldst[0].G, ldst[0].R);

    /* Dither array: fmt==0 (DXPF_NONSTANDARD) is no-op; DXPF_RGB555 (5) quantizes to 5-bit alignment */
    DXS dpx[4] = { {123, 123, 123, 255}, {123, 123, 123, 255}, {123, 123, 123, 255}, {123, 123, 123, 255} };
    DXDither dd = { dpx, 4, 0, 0, 0 };
    pDit(&dd);
    CHECK(dpx[0].R == 123 && dpx[0].G == 123 && dpx[0].B == 123, "DXDitherArray fmt=0 no-op");
    dd.fmt = 5; /* DXPF_RGB555 */
    pDit(&dd);
    CHECK((dpx[0].R & 7) == 0 && (dpx[0].B & 7) == 0, "DXDitherArray RGB555 quantized");

    GUID g = {0};
    IUnknown *unk = (IUnknown *)1;
    CHECK(pEnm(0, &g, &unk) == S_OK && unk != NULL, "DllEnumClassObjects(0)");
    if (unk && unk != (IUnknown *)1) unk->lpVtbl->Release(unk);
    unk = (IUnknown *)1;
    CHECK(pEnm(9999, &g, &unk) == S_FALSE && unk == NULL, "DllEnumClassObjects(9999)");
}

/* ---- 8: wlanui.dll ---- */

static void test_wlanui(void)
{
    HMODULE m = LoadLibraryA("wlanui.dll");
    CHECK(m != NULL, "wlanui LoadLibraryA");
    if (!m) return;

    typedef DWORD   (WINAPI *fn_Edit)(DWORD, const WCHAR *, const GUID *, HWND, DWORD, void *, DWORD *);
    typedef void    (WINAPI *fn_Free)(void *);
    typedef HRESULT (WINAPI *fn_Inv)(HWND, const GUID *, const WCHAR *, DWORD, DWORD, void *, void *, DWORD *);
    typedef HRESULT (WINAPI *fn_InvXml)(HWND, const WCHAR *, DWORD, DWORD, const GUID *, void *, void *, void *, WCHAR **, DWORD *);

    fn_Edit   pEdit = (fn_Edit)gpa(m, "WlanUIEditProfile");
    fn_Free   pFP   = (fn_Free)gpa(m, "WLFreeProfile");
    fn_Free   pFX   = (fn_Free)gpa(m, "WLFreeProfileXml");
    fn_Inv    pInv  = (fn_Inv)gpa(m, "WLInvokeProfileUI");
    fn_InvXml pXml  = (fn_InvXml)gpa(m, "WLInvokeProfileUIFromXMLFile");
    CHECK(pEdit && pFP && pFX && pInv && pXml, "wlanui all 5 exports present");

    GUID ifg = { 1, 2, 3, {4,5,6,7,8,9,10,11} };
    DWORD reason = 99;
    CHECK(pEdit(1, L"CorpWifi", &ifg, NULL, 0, NULL, &reason) == 1168u /* ERROR_NOT_FOUND */ && reason == 0,
          "WlanUIEditProfile non-blocking");
    CHECK(pEdit(0, L"CorpWifi", &ifg, NULL, 0, NULL, NULL) == 87u, "WlanUIEditProfile bad ver");
    reason = 99;
    CHECK(pInv(NULL, &ifg, L"CorpWifi", 0, 0, NULL, NULL, &reason) == (HRESULT)0x800704C7 && reason == 0,
          "WLInvokeProfileUI@32 cancelled");
    CHECK(pInv(NULL, &ifg, NULL, 0, 0, NULL, NULL, NULL) == E_INVALIDARG, "WLInvokeProfileUI NULL profile");

    WCHAR *out_xml = NULL;
    reason = 99;
    CHECK(pXml(NULL, L"profile.xml", 0, 0, &ifg, NULL, NULL, NULL, &out_xml, &reason) == S_OK &&
          reason == 0 && out_xml && wcsstr(out_xml, L"profile.xml") != NULL,
          "WLInvokeProfileUIFromXMLFile@40");
    pFX(out_xml);
    pFP(NULL);
}

/* ---- 9: dsquery.dll ---- */

static const GUID kCLSID_CommonQuery = { 0x83BC5EC0, 0x6F2A, 0x11D0, { 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65 } };
static const GUID kIID_ICommonQuery  = { 0xAB50DEC0, 0x6F1D, 0x11D0, { 0xA1, 0xC4, 0x00, 0xAA, 0x00, 0xC1, 0x6E, 0x65 } };

typedef struct {
    DWORD cbStruct, dwFlags;
    GUID  clsidHandler;
    void *pHandlerParameters;
    GUID  clsidDefaultForm;
    void *pPersistQuery;
    void *pFormParameters;
} OQW;

typedef struct ICommonQuery_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OpenQueryWindow)(void *, HWND, OQW *, void **);
} ICommonQuery_Vtbl;
typedef struct ICommonQuery_Obj { const ICommonQuery_Vtbl *lpVtbl; } ICommonQuery_Obj;

static void test_dsquery(void)
{
    HMODULE m = LoadLibraryA("dsquery.dll");
    CHECK(m != NULL, "dsquery LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
    typedef void (WINAPI *fn_Oqw)(HWND, HINSTANCE, const char *, int);
    typedef void (WINAPI *fn_OsqW)(HWND, HINSTANCE, const WCHAR *, int);

    fn_DCO  pDCO  = (fn_DCO)gpa(m, "DllGetClassObject");
    fn_Oqw  pOqw  = (fn_Oqw)gpa(m, "OpenQueryWindow");
    fn_Oqw  pOsqA = (fn_Oqw)gpa(m, "OpenSavedDsQuery");
    fn_OsqW pOsqW = (fn_OsqW)gpa(m, "OpenSavedDsQueryW");
    CHECK(pDCO && pOqw && pOsqA && pOsqW, "dsquery exports present");

    IClassFactory *cf = NULL;
    CHECK(pDCO(&kCLSID_CommonQuery, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "dsquery factory");
    if (cf) {
        ICommonQuery_Obj *cq = NULL;
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &kIID_ICommonQuery, (void **)&cq) == S_OK && cq != NULL, "CommonQuery create");
        if (cq) {
            OQW oqw;
            memset(&oqw, 0, sizeof(oqw));
            oqw.cbStruct = sizeof(oqw);
            void *dob = (void *)1;
            CHECK(cq->lpVtbl->OpenQueryWindow(cq, NULL, &oqw, &dob) == S_FALSE && dob == NULL, "ICommonQuery::OpenQueryWindow");
            oqw.cbStruct = 4;
            CHECK(cq->lpVtbl->OpenQueryWindow(cq, NULL, &oqw, NULL) == S_OK, "bad cbStruct returns S_OK on Win11 26100");
            CHECK(cq->lpVtbl->OpenQueryWindow(cq, NULL, NULL, NULL) == E_INVALIDARG, "NULL pQueryWnd rejected");
            cq->lpVtbl->Release(cq);
        }
        cf->lpVtbl->Release(cf);
    }

    SetLastError(99);
    pOqw(NULL, NULL, "", 0);
    CHECK(GetLastError() == 0, "OpenQueryWindow rundll32");
    pOsqA(NULL, NULL, "saved.qds", 0);
    CHECK(GetLastError() == 2u, "OpenSavedDsQuery");
    pOsqW(NULL, NULL, L"saved.qds", 0);
    CHECK(GetLastError() == 2u, "OpenSavedDsQueryW");
}

/* ---- 10: sas.dll ---- */

static void test_sas(void)
{
    HMODULE m = LoadLibraryA("sas.dll");
    CHECK(m != NULL, "sas LoadLibraryA");
    if (!m) return;

    typedef void (WINAPI *fn_SendSAS)(BOOL);
    fn_SendSAS pSas = (fn_SendSAS)gpa(m, "SendSAS");
    CHECK(pSas != NULL, "SendSAS export present");
    if (pSas) {
        SetLastError(123);
        pSas(TRUE);
        CHECK(GetLastError() == 0, "SendSAS(TRUE)");
        SetLastError(123);
        pSas(FALSE);
        CHECK(GetLastError() == 0, "SendSAS(FALSE)");
    }
}

/* ---- 11: wpc.dll ---- */

static const GUID kCLSID_WPC = { 0xE77CC89B, 0x7401, 0x4C04, { 0x8C, 0xED, 0x14, 0x9D, 0xB3, 0x5A, 0xDD, 0x04 } };
static const GUID kIID_IWPC  = { 0x28B4D88B, 0xE072, 0x49E6, { 0x80, 0x4D, 0x26, 0xED, 0xBE, 0x21, 0xA7, 0xB9 } };

typedef struct IWPCSettings_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsLoggingRequired)(void *, BOOL *);
    HRESULT (WINAPI *GetLastSettingsChangeTime)(void *, SYSTEMTIME *);
    HRESULT (WINAPI *GetRestrictions)(void *, DWORD *);
} IWPCSettings_Vtbl;
typedef struct IWPCSettings_Obj { const IWPCSettings_Vtbl *lpVtbl; } IWPCSettings_Obj;

typedef struct IWPCGames_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsLoggingRequired)(void *, BOOL *);
    HRESULT (WINAPI *GetLastSettingsChangeTime)(void *, SYSTEMTIME *);
    HRESULT (WINAPI *GetRestrictions)(void *, DWORD *);
    HRESULT (WINAPI *IsBlocked)(void *, GUID, DWORD *);
} IWPCGames_Vtbl;
typedef struct IWPCGames_Obj { const IWPCGames_Vtbl *lpVtbl; } IWPCGames_Obj;

typedef struct IWPC_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetVisibility)(void *, DWORD *);
    HRESULT (WINAPI *GetUserSettings)(void *, const WCHAR *, IWPCSettings_Obj **);
    HRESULT (WINAPI *GetWebSettings)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *GetWebFilterInfo)(void *, GUID *, WCHAR **);
    HRESULT (WINAPI *GetGamesSettings)(void *, const WCHAR *, IWPCGames_Obj **);
} IWPC_Vtbl;
typedef struct IWPC_Obj { const IWPC_Vtbl *lpVtbl; } IWPC_Obj;

static void test_wpc(void)
{
    HMODULE m = LoadLibraryA("wpc.dll");
    CHECK(m != NULL, "wpc LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_Apply)(const WCHAR *, DWORD);
    typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
    fn_Apply pApply = (fn_Apply)gpa(m, "ApplyParentalControlsW");
    fn_DCO   pDCO   = (fn_DCO)gpa(m, "DllGetClassObject");
    CHECK(pApply && pDCO, "wpc exports present");

    CHECK(pApply(L"S-1-5-21-1001", 0x09 /* LOGGING | GAMES_BLOCKED */) == S_OK, "ApplyParentalControlsW");

    IClassFactory *cf = NULL;
    CHECK(pDCO(&kCLSID_WPC, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "wpc factory");
    if (cf) {
        IWPC_Obj *wpc = NULL;
        CHECK(cf->lpVtbl->CreateInstance(cf, NULL, &kIID_IWPC, (void **)&wpc) == S_OK && wpc != NULL, "WPC create");
        if (wpc) {
            DWORD vis = 99;
            CHECK(wpc->lpVtbl->GetVisibility(wpc, &vis) == S_OK && vis == 0, "WPC GetVisibility");
            IWPCSettings_Obj *uset = NULL;
            CHECK(wpc->lpVtbl->GetUserSettings(wpc, L"S-1-5-21-1001", &uset) == S_OK && uset != NULL, "GetUserSettings");
            if (uset) {
                BOOL logReq = FALSE;
                DWORD rest = 0;
                SYSTEMTIME st;
                memset(&st, 0, sizeof(st));
                CHECK(uset->lpVtbl->IsLoggingRequired(uset, &logReq) == S_OK && logReq == TRUE, "IsLoggingRequired");
                CHECK(uset->lpVtbl->GetRestrictions(uset, &rest) == S_OK && rest == 0x09, "GetRestrictions");
                CHECK(uset->lpVtbl->GetLastSettingsChangeTime(uset, &st) == S_OK && st.wYear >= 2020, "GetLastSettingsChangeTime");
                uset->lpVtbl->Release(uset);
            }
            IWPCGames_Obj *gset = NULL;
            CHECK(wpc->lpVtbl->GetGamesSettings(wpc, L"S-1-5-21-1001", &gset) == S_OK && gset != NULL, "GetGamesSettings");
            if (gset) {
                DWORD reasons = 0;
                GUID app = { 0x11223344, 0, 0, {0} };
                CHECK(gset->lpVtbl->IsBlocked(gset, app, &reasons) == S_OK && reasons == 1, "Games IsBlocked reflects ApplyParentalControlsW");
                gset->lpVtbl->Release(gset);
            }
            wpc->lpVtbl->Release(wpc);
        }
        cf->lpVtbl->Release(cf);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_smartcard_csp("slbcsp.dll",  "Schlumberger Cryptographic Service Provider", 1, 0);
    test_smartcard_csp("sccbase.dll", "Infineon SICRYPT Base Smart Card CSP", 0, 1);
    test_smartcard_csp("gpkcsp.dll",  "Gemplus GemSAFE Card CSP v1.0", 0, 0);
    test_netcfgx();
    test_pwrshplugin();
    test_wuaueng();
    test_dxtrans();
    test_wlanui();
    test_dsquery();
    test_sas();
    test_wpc();

    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1216 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "WAVE_1216 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
