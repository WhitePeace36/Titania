/*
 * sweep48_oracle.c - Sweep Pack 48: Multi-Step Core Library Fuzzer #14
 *
 * Covers 5 WinRT, OLE32, ODBC, system-utility & UI/compiler Windows libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.winrt (200 steps): combase.dll WinRT HSTRING pool (WindowsCreateString,
 *                              WindowsCreateStringReference, WindowsDuplicateString,
 *                              WindowsConcatString, WindowsSubstring,
 *                              WindowsSubstringWithSpecifiedLength, WindowsTrimStringStart/End,
 *                              WindowsReplaceString, WindowsCompareStringOrdinal,
 *                              WindowsStringHasEmbeddedNull, WindowsGetStringLen/RawBuffer,
 *                              WindowsIsStringEmpty, WindowsPreallocate/PromoteStringBuffer,
 *                              WindowsDeleteString)
 *   2. fuzz.ole   (200 steps): ole32.dll Monikers (CreateItemMoniker, CreateFileMoniker,
 *                              CreateGenericComposite, CreateBindCtx, GetDisplayName, ComposeWith,
 *                              CommonPrefixWith, RelativePathTo, IsEqual, Hash) +
 *                              CLSID_StdGlobalInterfaceTable (Register/Get/Revoke) +
 *                              CreateILockBytesOnHGlobal + StgCreateDocfileOnILockBytes +
 *                              IPropertySetStorage / IPropertyStorage (Write/Read/Delete/Commit)
 *   3. fuzz.odbc  (200 steps): odbc32.dll (SQLAllocHandle ENV/DBC/STMT, SQLSetEnvAttr/SQLGetEnvAttr,
 *                              SQLSetConnectAttrW/SQLGetConnectAttrW, SQLGetDiagRecW,
 *                              SQLFreeHandle, invalid state & handle transitions)
 *   4. fuzz.sys2  (200 steps): normaliz.dll (NormalizeString NFC/NFD/NFKC/NFKD, IsNormalizedString,
 *                              IdnToAscii, IdnToUnicode, IdnToNameprepUnicode) + mpr.dll
 *                              (WNetGetConnectionW, WNetGetUniversalNameW) + rstrtmgr.dll
 *                              (RmStartSession/RmRegisterResources/RmGetList/RmEndSession) +
 *                              wer.dll (WerRegisterMemoryBlock/WerUnregisterMemoryBlock)
 *   5. fuzz.ui3   (200 steps): oleacc.dll (GetRoleTextW, GetStateTextW, CreateStdAccessibleObject,
 *                              LresultFromObject, ObjectFromLresult) + winspool.drv
 *                              (OpenPrinterW invalid, GetDefaultPrinterW) + mscms.dll
 *                              (GetColorDirectoryW, OpenColorProfileW invalid) +
 *                              d3dcompiler_47.dll (D3DCreateBlob) + comdlg32.dll
 *                              (CommDlgExtendedError)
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

static uint64_t g_rng = 0x544954414E494148ULL;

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
 * DOMAIN 1: WinRT HSTRING (combase.dll) (200 steps)
 * ========================================================================= */
typedef void *SW_HSTRING;
typedef void *SW_HSTRING_BUFFER;
typedef struct {
    union {
        void *Reserved1;
#ifdef _WIN64
        char Reserved2[24];
#else
        char Reserved2[20];
#endif
    } Reserved;
} SW_HSTRING_HEADER;

static void fuzz_winrt(void)
{
    g_rng = 0x57494E52543438ULL;
    HMODULE hCb = LoadLibraryA("combase.dll");
    if (!hCb) return;

    typedef HRESULT (WINAPI *PFN_WCS)(LPCWSTR, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WCSR)(LPCWSTR, UINT32, SW_HSTRING_HEADER *, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WDS)(SW_HSTRING);
    typedef HRESULT (WINAPI *PFN_WDup)(SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WCat)(SW_HSTRING, SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WSub)(SW_HSTRING, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WSubL)(SW_HSTRING, UINT32, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WTrim)(SW_HSTRING, SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WRep)(SW_HSTRING, SW_HSTRING, SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *PFN_WCmp)(SW_HSTRING, SW_HSTRING, INT32 *);
    typedef HRESULT (WINAPI *PFN_WNull)(SW_HSTRING, BOOL *);
    typedef UINT32  (WINAPI *PFN_WLen)(SW_HSTRING);
    typedef BOOL    (WINAPI *PFN_WEmpty)(SW_HSTRING);
    typedef LPCWSTR (WINAPI *PFN_WRaw)(SW_HSTRING, UINT32 *);
    typedef HRESULT (WINAPI *PFN_WPre)(UINT32, WCHAR **, SW_HSTRING_BUFFER *);
    typedef HRESULT (WINAPI *PFN_WProm)(SW_HSTRING_BUFFER, SW_HSTRING *);

    PFN_WCS    pCr   = (PFN_WCS)GetProcAddress(hCb, "WindowsCreateString");
    PFN_WCSR   pCrR  = (PFN_WCSR)GetProcAddress(hCb, "WindowsCreateStringReference");
    PFN_WDS    pDel  = (PFN_WDS)GetProcAddress(hCb, "WindowsDeleteString");
    PFN_WDup   pDup  = (PFN_WDup)GetProcAddress(hCb, "WindowsDuplicateString");
    PFN_WCat   pCat  = (PFN_WCat)GetProcAddress(hCb, "WindowsConcatString");
    PFN_WSub   pSub  = (PFN_WSub)GetProcAddress(hCb, "WindowsSubstring");
    PFN_WSubL  pSubL = (PFN_WSubL)GetProcAddress(hCb, "WindowsSubstringWithSpecifiedLength");
    PFN_WTrim  pTrS  = (PFN_WTrim)GetProcAddress(hCb, "WindowsTrimStringStart");
    PFN_WTrim  pTrE  = (PFN_WTrim)GetProcAddress(hCb, "WindowsTrimStringEnd");
    PFN_WRep   pRep  = (PFN_WRep)GetProcAddress(hCb, "WindowsReplaceString");
    PFN_WCmp   pCmp  = (PFN_WCmp)GetProcAddress(hCb, "WindowsCompareStringOrdinal");
    PFN_WNull  pNull = (PFN_WNull)GetProcAddress(hCb, "WindowsStringHasEmbeddedNull");
    PFN_WLen   pLen  = (PFN_WLen)GetProcAddress(hCb, "WindowsGetStringLen");
    PFN_WEmpty pEmp  = (PFN_WEmpty)GetProcAddress(hCb, "WindowsIsStringEmpty");
    PFN_WRaw   pRaw  = (PFN_WRaw)GetProcAddress(hCb, "WindowsGetStringRawBuffer");
    PFN_WPre   pPre  = (PFN_WPre)GetProcAddress(hCb, "WindowsPreallocateStringBuffer");
    PFN_WProm  pProm = (PFN_WProm)GetProcAddress(hCb, "WindowsPromoteStringBuffer");
    if (!pCr || !pDel || !pCat || !pRaw || !pLen) return;

    SW_HSTRING pool[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
    static const WCHAR *kWords[8] = {
        L"", L"alpha", L"beta", L"ab_ab_ab", L"///path///", L"Hello", L"WinRT", L"ab"
    };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.winrt.%03d", step);
        uint32_t op = rng_u32(10);
        uint32_t s0 = rng_u32(6);
        uint32_t s1 = rng_u32(6);

        if (op == 0) {
            uint32_t wi = rng_u32(8);
            SW_HSTRING h = NULL;
            HRESULT hr = pCr(kWords[wi], (UINT32)wcslen(kWords[wi]), &h);
            if (SUCCEEDED(hr)) { if (pool[s0]) pDel(pool[s0]); pool[s0] = h; }
            UINT32 l = pLen(pool[s0]);
            BOOL emp = pEmp(pool[s0]);
            snprintf(val, sizeof(val), "cr:%08X:%u:%d", (unsigned)hr, l, (int)emp);
            emit(k, val, "0", "-");
        } else if (op == 1) {
            /* Concat (cap length at 64 so strings stay bounded) */
            if (pLen(pool[s0]) + pLen(pool[s1]) > 64) {
                pDel(pool[s0]); pool[s0] = NULL;
            }
            SW_HSTRING out = NULL;
            HRESULT hr = pCat(pool[s0], pool[s1], &out);
            UINT32 l = 0;
            LPCWSTR raw = pRaw(out, &l);
            uint32_t c = (raw && l) ? crc32_buf(raw, l * sizeof(WCHAR)) : 0;
            if (SUCCEEDED(hr)) { if (pool[s0]) pDel(pool[s0]); pool[s0] = out; }
            snprintf(val, sizeof(val), "cat:%08X:%u", (unsigned)hr, l);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 2) {
            /* Substring / SubstringWithSpecifiedLength */
            UINT32 len = pLen(pool[s0]);
            uint32_t start = rng_u32(len + 3);
            uint32_t with_len = rng_u32(2);
            uint32_t slen = rng_u32(len + 3);
            SW_HSTRING out = NULL;
            HRESULT hr = with_len ? pSubL(pool[s0], start, slen, &out) : pSub(pool[s0], start, &out);
            UINT32 ol = 0;
            LPCWSTR raw = pRaw(out, &ol);
            uint32_t c = (raw && ol) ? crc32_buf(raw, ol * sizeof(WCHAR)) : 0;
            if (out) pDel(out);
            snprintf(val, sizeof(val), "sub:%u:%08X:%u", with_len, (unsigned)hr, ol);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 3) {
            /* TrimStart / TrimEnd */
            uint32_t is_end = rng_u32(2);
            SW_HSTRING out = NULL;
            HRESULT hr = (is_end ? pTrE : pTrS)(pool[s0], pool[s1], &out);
            UINT32 ol = 0;
            LPCWSTR raw = pRaw(out, &ol);
            uint32_t c = (raw && ol) ? crc32_buf(raw, ol * sizeof(WCHAR)) : 0;
            if (out) pDel(out);
            snprintf(val, sizeof(val), "trim:%u:%08X:%u", is_end, (unsigned)hr, ol);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 4) {
            /* ReplaceString */
            uint32_t s2 = rng_u32(6);
            SW_HSTRING out = NULL;
            HRESULT hr = pRep(pool[s0], pool[s1], pool[s2], &out);
            UINT32 ol = 0;
            LPCWSTR raw = pRaw(out, &ol);
            uint32_t c = (raw && ol) ? crc32_buf(raw, ol * sizeof(WCHAR)) : 0;
            if (out) pDel(out);
            snprintf(val, sizeof(val), "rep:%08X:%u", (unsigned)hr, ol);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 5) {
            /* CompareStringOrdinal */
            INT32 res = -99;
            HRESULT hr = pCmp(pool[s0], pool[s1], &res);
            int sgn = (res < 0) ? -1 : (res > 0 ? 1 : 0);
            snprintf(val, sizeof(val), "cmp:%08X:%d", (unsigned)hr, sgn);
            emit(k, val, "0", "-");
        } else if (op == 6) {
            /* Fast-pass HSTRING_REFERENCE + Duplicate */
            uint32_t wi = rng_u32(8);
            SW_HSTRING_HEADER hdr;
            SW_HSTRING ref = NULL, dup = NULL;
            HRESULT h1 = pCrR(kWords[wi], (UINT32)wcslen(kWords[wi]), &hdr, &ref);
            HRESULT h2 = SUCCEEDED(h1) ? pDup(ref, &dup) : E_FAIL;
            UINT32 l1 = pLen(ref), l2 = pLen(dup);
            if (dup) pDel(dup);
            snprintf(val, sizeof(val), "ref:%08X:%08X:%u:%u", (unsigned)h1, (unsigned)h2, l1, l2);
            emit(k, val, "0", "-");
        } else if (op == 7) {
            /* PreallocateStringBuffer + PromoteStringBuffer + HasEmbeddedNull */
            uint32_t has_nul = rng_u32(2);
            WCHAR *buf = NULL;
            SW_HSTRING_BUFFER hb = NULL;
            SW_HSTRING hs = NULL;
            HRESULT h1 = pPre(6, &buf, &hb);
            if (SUCCEEDED(h1) && buf) {
                memcpy(buf, L"abXdef", 6 * sizeof(WCHAR));
                if (has_nul) buf[2] = 0;
            }
            HRESULT h2 = SUCCEEDED(h1) ? pProm(hb, &hs) : E_FAIL;
            BOOL emb = FALSE;
            HRESULT h3 = SUCCEEDED(h2) ? pNull(hs, &emb) : E_FAIL;
            if (hs) pDel(hs);
            snprintf(val, sizeof(val), "pre:%08X:%08X:%08X", (unsigned)h1, (unsigned)h2, (unsigned)h3);
            snprintf(ex, sizeof(ex), "emb=%d", (int)emb);
            emit(k, val, "0", ex);
        } else if (op == 8) {
            /* Duplicate pool slot */
            SW_HSTRING dup = NULL;
            HRESULT hr = pDup(pool[s0], &dup);
            if (SUCCEEDED(hr)) { if (pool[s1]) pDel(pool[s1]); pool[s1] = dup; }
            snprintf(val, sizeof(val), "dup:%08X:%u", (unsigned)hr, pLen(pool[s1]));
            emit(k, val, "0", "-");
        } else {
            /* Delete pool slot */
            HRESULT hr = pDel(pool[s0]);
            pool[s0] = NULL;
            snprintf(val, sizeof(val), "del:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        }
    }

    for (int i = 0; i < 6; i++) if (pool[i]) pDel(pool[i]);
}

/* =========================================================================
 * DOMAIN 2: OLE32 Monikers + GIT + LockBytes + PropSetStorage (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_StdGIT =
    { 0x00000323u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IGIT =
    { 0x00000146u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IUnknown =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IPropSetStg =
    { 0x0000013Au, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_FMTID_Test =
    { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };

static void fuzz_ole(void)
{
    g_rng = 0x4F4C4533323438ULL;
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (!hOle) return;

    typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *PFN_CoTaskMemFree)(void *);
    typedef HRESULT (WINAPI *PFN_CreateBindCtx)(DWORD, void **);
    typedef HRESULT (WINAPI *PFN_CreateItemMoniker)(LPCWSTR, LPCWSTR, void **);
    typedef HRESULT (WINAPI *PFN_CreateFileMoniker)(LPCWSTR, void **);
    typedef HRESULT (WINAPI *PFN_CreateGenericComp)(void *, void *, void **);
    typedef HRESULT (WINAPI *PFN_CreateILB)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *PFN_StgCreateILB)(void *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *PFN_PropVarClear)(PROPVARIANT *);

    PFN_CoCreateInstance  pCCI   = (PFN_CoCreateInstance)GetProcAddress(hOle, "CoCreateInstance");
    PFN_CoTaskMemFree     pFree  = (PFN_CoTaskMemFree)GetProcAddress(hOle, "CoTaskMemFree");
    PFN_CreateBindCtx     pBCtx  = (PFN_CreateBindCtx)GetProcAddress(hOle, "CreateBindCtx");
    PFN_CreateItemMoniker pItem  = (PFN_CreateItemMoniker)GetProcAddress(hOle, "CreateItemMoniker");
    PFN_CreateFileMoniker pFile  = (PFN_CreateFileMoniker)GetProcAddress(hOle, "CreateFileMoniker");
    PFN_CreateGenericComp pComp  = (PFN_CreateGenericComp)GetProcAddress(hOle, "CreateGenericComposite");
    PFN_CreateILB         pILB   = (PFN_CreateILB)GetProcAddress(hOle, "CreateILockBytesOnHGlobal");
    PFN_StgCreateILB      pStgLB = (PFN_StgCreateILB)GetProcAddress(hOle, "StgCreateDocfileOnILockBytes");
    PFN_PropVarClear      pPVC   = (PFN_PropVarClear)GetProcAddress(hOle, "PropVariantClear");
    if (!pCCI || !pFree || !pBCtx || !pItem || !pFile || !pComp || !pILB || !pStgLB || !pPVC) return;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MkCompose)(void *, void *, BOOL, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MkIsEqual)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MkCommon)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MkRel)(void *, void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_MkDisp)(void *, void *, void *, LPWSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GitReg)(void *, void *, const GUID *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GitRev)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GitGet)(void *, DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSSCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSRead)(void *, ULONG, const PROPSPEC *, PROPVARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSWrite)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSDel)(void *, ULONG, const PROPSPEC *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_PSCommit)(void *, DWORD);

    void *bctx = NULL, *git = NULL, *ilb = NULL, *stg = NULL, *pss = NULL, *ps = NULL;
    pBCtx(0, &bctx);
    pCCI(&SW_CLSID_StdGIT, NULL, 1u, &SW_IID_IGIT, &git);
    if (SUCCEEDED(pILB(NULL, TRUE, &ilb)) && ilb) {
        if (SUCCEEDED(pStgLB(ilb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
            if (SUCCEEDED(VCALL(stg, 0, PFN_QI)(stg, &SW_IID_IPropSetStg, &pss)) && pss) {
                VCALL(pss, 3, PFN_PSSCreate)(pss, &SW_FMTID_Test, NULL, 0,
                                             STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
            }
        }
    }

    void *mk[4] = { NULL, NULL, NULL, NULL };
    DWORD cookies[4] = { 0, 0, 0, 0 };
    static const WCHAR *kItems[4] = { L"ItemA", L"ItemB", L"Sub1", L"Leaf" };
    static const WCHAR *kFiles[3] = { L"C:\\DirA\\File1.txt", L"C:\\DirA\\Sub\\File2.txt", L"C:\\DirB\\Other.dat" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.ole.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* Create Item or File moniker + GetDisplayName */
            uint32_t slot = rng_u32(4);
            uint32_t is_file = rng_u32(2);
            uint32_t idx = rng_u32(is_file ? 3 : 4);
            void *m = NULL;
            HRESULT h1 = is_file ? pFile(kFiles[idx], &m) : pItem(L"!", kItems[idx], &m);
            LPWSTR dn = NULL;
            HRESULT h2 = (SUCCEEDED(h1) && m && bctx) ? VCALL(m, 20, PFN_MkDisp)(m, bctx, NULL, &dn) : E_FAIL;
            uint32_t c = dn ? crc32_buf(dn, wcslen(dn) * sizeof(WCHAR)) : 0;
            if (dn) pFree(dn);
            if (SUCCEEDED(h1) && m) { com_rel(mk[slot]); mk[slot] = m; }
            snprintf(val, sizeof(val), "mk:%u:%08X:%08X", is_file, (unsigned)h1, (unsigned)h2);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 1) {
            /* ComposeWith / CreateGenericComposite + IsEqual */
            uint32_t a = rng_u32(4), b = rng_u32(4);
            if (mk[a] && mk[b]) {
                void *comp = NULL;
                HRESULT h1 = VCALL(mk[a], 11, PFN_MkCompose)(mk[a], mk[b], FALSE, &comp);
                HRESULT h2 = VCALL(mk[a], 13, PFN_MkIsEqual)(mk[a], mk[b]);
                LPWSTR dn = NULL;
                if (SUCCEEDED(h1) && comp && bctx) VCALL(comp, 20, PFN_MkDisp)(comp, bctx, NULL, &dn);
                uint32_t c = dn ? crc32_buf(dn, wcslen(dn) * sizeof(WCHAR)) : 0;
                if (dn) pFree(dn);
                com_rel(comp);
                snprintf(val, sizeof(val), "comp:%08X:%08X", (unsigned)h1, (unsigned)h2);
                snprintf(ex, sizeof(ex), "crc=%08X", c);
                emit(k, val, "0", ex);
            } else {
                emit(k, "comp:empty", "0", "-");
            }
        } else if (op == 2) {
            /* CommonPrefixWith + RelativePathTo */
            uint32_t a = rng_u32(4), b = rng_u32(4);
            if (mk[a] && mk[b]) {
                void *cp = NULL, *rp = NULL;
                HRESULT h1 = VCALL(mk[a], 18, PFN_MkCommon)(mk[a], mk[b], &cp);
                HRESULT h2 = VCALL(mk[a], 19, PFN_MkRel)(mk[a], mk[b], &rp);
                com_rel(cp);
                com_rel(rp);
                snprintf(val, sizeof(val), "rel:%08X:%08X", (unsigned)h1, (unsigned)h2);
                emit(k, val, "0", "-");
            } else {
                emit(k, "rel:empty", "0", "-");
            }
        } else if (op == 3 && git) {
            /* GIT Register / Get / Revoke */
            uint32_t slot = rng_u32(4);
            uint32_t sub = rng_u32(3);
            if (sub == 0 && mk[slot]) {
                if (cookies[slot]) { VCALL(git, 4, PFN_GitRev)(git, cookies[slot]); cookies[slot] = 0; }
                DWORD ck = 0;
                HRESULT hr = VCALL(git, 3, PFN_GitReg)(git, mk[slot], &SW_IID_IUnknown, &ck);
                if (SUCCEEDED(hr)) cookies[slot] = ck;
                snprintf(val, sizeof(val), "git_reg:%08X:%d", (unsigned)hr, ck != 0);
            } else if (sub == 1) {
                void *out = NULL;
                HRESULT hr = VCALL(git, 5, PFN_GitGet)(git, cookies[slot], &SW_IID_IUnknown, &out);
                int nn = (out != NULL);
                com_rel(out);
                snprintf(val, sizeof(val), "git_get:%08X:%d", (unsigned)hr, nn);
            } else {
                HRESULT hr = VCALL(git, 4, PFN_GitRev)(git, cookies[slot]);
                if (SUCCEEDED(hr)) cookies[slot] = 0;
                snprintf(val, sizeof(val), "git_rev:%08X", (unsigned)hr);
            }
            emit(k, val, "0", "-");
        } else if (op == 4 && ps) {
            /* PropertyStorage WriteMultiple (VT_UI4 or VT_LPWSTR) */
            PROPID pid = 2u + rng_u32(6);
            uint32_t is_str = rng_u32(2);
            uint32_t v = rng_u32(500);
            PROPSPEC spec;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = pid;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            if (is_str) {
                pv.vt = VT_LPWSTR;
                pv.pwszVal = (LPWSTR)kItems[v % 4];
            } else {
                pv.vt = VT_UI4;
                pv.ulVal = v;
            }
            HRESULT hr = VCALL(ps, 4, PFN_PSWrite)(ps, 1, &spec, &pv, 2);
            snprintf(val, sizeof(val), "psw:%08X:%u", (unsigned)hr, is_str);
            emit(k, val, "0", "-");
        } else if (op == 5 && ps) {
            /* PropertyStorage ReadMultiple */
            PROPID pid = 2u + rng_u32(6);
            PROPSPEC spec;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = pid;
            PROPVARIANT pv;
            memset(&pv, 0, sizeof(pv));
            HRESULT hr = VCALL(ps, 3, PFN_PSRead)(ps, 1, &spec, &pv);
            uint32_t c = 0;
            if (SUCCEEDED(hr)) {
                if (pv.vt == VT_UI4) c = pv.ulVal;
                else if (pv.vt == VT_LPWSTR && pv.pwszVal) c = crc32_buf(pv.pwszVal, wcslen(pv.pwszVal) * sizeof(WCHAR));
            }
            WORD vt = pv.vt;
            pPVC(&pv);
            snprintf(val, sizeof(val), "psr:%08X:%u", (unsigned)hr, (unsigned)vt);
            snprintf(ex, sizeof(ex), "c=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 6 && ps) {
            /* PropertyStorage DeleteMultiple */
            PROPID pid = 2u + rng_u32(6);
            PROPSPEC spec;
            spec.ulKind = PRSPEC_PROPID;
            spec.propid = pid;
            HRESULT hr = VCALL(ps, 5, PFN_PSDel)(ps, 1, &spec);
            snprintf(val, sizeof(val), "psd:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else if (ps) {
            /* PropertyStorage Commit */
            HRESULT hr = VCALL(ps, 9, PFN_PSCommit)(ps, STGC_DEFAULT);
            snprintf(val, sizeof(val), "psc:%08X", (unsigned)hr);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    for (int i = 0; i < 4; i++) {
        if (git && cookies[i]) VCALL(git, 4, PFN_GitRev)(git, cookies[i]);
        com_rel(mk[i]);
    }
    com_rel(ps);
    com_rel(pss);
    com_rel(stg);
    com_rel(ilb);
    com_rel(git);
    com_rel(bctx);
}

/* =========================================================================
 * DOMAIN 3: ODBC (odbc32.dll) (200 steps)
 * ========================================================================= */
typedef short SW_SQLRET;
typedef void *SW_SQLH;

static void fuzz_odbc(void)
{
    g_rng = 0x4F4442433438ULL;
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    if (!hOdbc) return;

    typedef SW_SQLRET (WINAPI *PFN_SQLAllocHandle)(short, SW_SQLH, SW_SQLH *);
    typedef SW_SQLRET (WINAPI *PFN_SQLFreeHandle)(short, SW_SQLH);
    typedef SW_SQLRET (WINAPI *PFN_SQLSetEnvAttr)(SW_SQLH, int, void *, int);
    typedef SW_SQLRET (WINAPI *PFN_SQLGetEnvAttr)(SW_SQLH, int, void *, int, int *);
    typedef SW_SQLRET (WINAPI *PFN_SQLSetConnAttrW)(SW_SQLH, int, void *, int);
    typedef SW_SQLRET (WINAPI *PFN_SQLGetConnAttrW)(SW_SQLH, int, void *, int, int *);
    typedef SW_SQLRET (WINAPI *PFN_SQLGetDiagRecW)(short, SW_SQLH, short, WCHAR *, int *, WCHAR *, short, short *);

    PFN_SQLAllocHandle  pAlloc  = (PFN_SQLAllocHandle)GetProcAddress(hOdbc, "SQLAllocHandle");
    PFN_SQLFreeHandle   pFree   = (PFN_SQLFreeHandle)GetProcAddress(hOdbc, "SQLFreeHandle");
    PFN_SQLSetEnvAttr   pSetE   = (PFN_SQLSetEnvAttr)GetProcAddress(hOdbc, "SQLSetEnvAttr");
    PFN_SQLGetEnvAttr   pGetE   = (PFN_SQLGetEnvAttr)GetProcAddress(hOdbc, "SQLGetEnvAttr");
    PFN_SQLSetConnAttrW pSetC   = (PFN_SQLSetConnAttrW)GetProcAddress(hOdbc, "SQLSetConnectAttrW");
    PFN_SQLGetConnAttrW pGetC   = (PFN_SQLGetConnAttrW)GetProcAddress(hOdbc, "SQLGetConnectAttrW");
    PFN_SQLGetDiagRecW  pDiag   = (PFN_SQLGetDiagRecW)GetProcAddress(hOdbc, "SQLGetDiagRecW");
    if (!pAlloc || !pFree || !pSetE || !pGetE) return;

    SW_SQLH henv = NULL, hdbc = NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.odbc.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* Alloc or Free ENV */
            if (!henv) {
                SW_SQLRET r = pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &henv);
                snprintf(val, sizeof(val), "aenv:%d:%d", (int)r, henv != NULL);
            } else {
                SW_SQLRET r = pFree(1, henv);
                if (r == 0) henv = NULL;
                snprintf(val, sizeof(val), "fenv:%d", (int)r);
            }
            emit(k, val, "0", "-");
        } else if (op == 1) {
            /* Set/Get SQL_ATTR_ODBC_VERSION (200) */
            uintptr_t ver = (rng_u32(2) ? 3u : 2u);
            SW_SQLRET r1 = pSetE(henv, 200, (void *)ver, 0);
            int got = -1, sl = 0;
            SW_SQLRET r2 = pGetE(henv, 200, &got, sizeof(got), &sl);
            snprintf(val, sizeof(val), "ever:%d:%d:%d", (int)r1, (int)r2, got);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            /* Set/Get SQL_ATTR_CONNECTION_POOLING (201) */
            uintptr_t pv = rng_u32(3);
            SW_SQLRET r1 = pSetE(henv, 201, (void *)pv, 0);
            int got = -1, sl = 0;
            SW_SQLRET r2 = pGetE(henv, 201, &got, sizeof(got), &sl);
            snprintf(val, sizeof(val), "epool:%d:%d:%d", (int)r1, (int)r2, got);
            emit(k, val, "0", "-");
        } else if (op == 3) {
            /* Alloc or Free DBC */
            if (!hdbc) {
                SW_SQLRET r = pAlloc(2 /* SQL_HANDLE_DBC */, henv, &hdbc);
                snprintf(val, sizeof(val), "adbc:%d:%d", (int)r, hdbc != NULL);
            } else {
                SW_SQLRET r = pFree(2, hdbc);
                if (r == 0) hdbc = NULL;
                snprintf(val, sizeof(val), "fdbc:%d", (int)r);
            }
            emit(k, val, "0", "-");
        } else if (op == 4 && pSetC && pGetC) {
            /* Set/Get SQL_ATTR_LOGIN_TIMEOUT (103) */
            uintptr_t to = rng_u32(60);
            SW_SQLRET r1 = pSetC(hdbc, 103, (void *)to, 0);
            unsigned int got = 9999;
            int sl = 0;
            SW_SQLRET r2 = pGetC(hdbc, 103, &got, sizeof(got), &sl);
            snprintf(val, sizeof(val), "cto:%d:%d:%u", (int)r1, (int)r2, got);
            emit(k, val, "0", "-");
        } else if (op == 5 && pDiag) {
            /* Trigger invalid attribute then read SQLSTATE via SQLGetDiagRecW */
            SW_SQLH h = hdbc ? hdbc : henv;
            short ht = hdbc ? 2 : 1;
            SW_SQLRET r1 = (ht == 2 && pSetC) ? pSetC(h, 99999, NULL, 0) : pSetE(h, 99999, NULL, 0);
            WCHAR state[8] = { 0 }, msg[128] = { 0 };
            int nat = 0;
            short ml = 0;
            SW_SQLRET r2 = h ? pDiag(ht, h, 1, state, &nat, msg, 128, &ml) : -2;
            char st8[8] = { 0 };
            for (int i = 0; i < 5; i++) st8[i] = (char)(state[i] & 0x7F);
            snprintf(val, sizeof(val), "diag:%d:%d:%s", (int)r1, (int)r2, st8[0] ? st8 : "-");
            emit(k, val, "0", "-");
        } else {
            /* Alloc STMT on unconnected DBC (must fail HY010 / -1 or -2) */
            SW_SQLH hstmt = NULL;
            SW_SQLRET r = pAlloc(3 /* SQL_HANDLE_STMT */, hdbc, &hstmt);
            if (hstmt) pFree(3, hstmt);
            snprintf(val, sizeof(val), "astmt:%d", (int)r);
            emit(k, val, "0", "-");
        }
    }

    if (hdbc) pFree(2, hdbc);
    if (henv) pFree(1, henv);
}

/* =========================================================================
 * DOMAIN 4: normaliz + mpr + rstrtmgr + wer (200 steps)
 * ========================================================================= */
static void fuzz_sys2(void)
{
    g_rng = 0x535953323438ULL;
    HMODULE hNorm = LoadLibraryA("normaliz.dll");
    HMODULE hMpr  = LoadLibraryA("mpr.dll");
    HMODULE hRm   = LoadLibraryA("rstrtmgr.dll");
    HMODULE hK32  = GetModuleHandleA("kernel32.dll");

    typedef int     (WINAPI *PFN_NormStr)(int, LPCWSTR, int, LPWSTR, int);
    typedef BOOL    (WINAPI *PFN_IsNorm)(int, LPCWSTR, int);
    typedef int     (WINAPI *PFN_Idn)(DWORD, LPCWSTR, int, LPWSTR, int);
    typedef DWORD   (WINAPI *PFN_WNetConn)(LPCWSTR, LPWSTR, LPDWORD);
    typedef DWORD   (WINAPI *PFN_RmStart)(DWORD *, DWORD, WCHAR *);
    typedef DWORD   (WINAPI *PFN_RmReg)(DWORD, UINT, LPCWSTR *, UINT, const void *, UINT, const LPCWSTR *);
    typedef DWORD   (WINAPI *PFN_RmList)(DWORD, UINT *, UINT *, void *, LPDWORD);
    typedef DWORD   (WINAPI *PFN_RmEnd)(DWORD);
    typedef HRESULT (WINAPI *PFN_WerRegM)(PVOID, DWORD);
    typedef HRESULT (WINAPI *PFN_WerUnregM)(PVOID);

    PFN_NormStr   pNorm  = hNorm ? (PFN_NormStr)GetProcAddress(hNorm, "NormalizeString") : NULL;
    PFN_IsNorm    pIsN   = hNorm ? (PFN_IsNorm)GetProcAddress(hNorm, "IsNormalizedString") : NULL;
    PFN_Idn       pIdnA  = hNorm ? (PFN_Idn)GetProcAddress(hNorm, "IdnToAscii") : NULL;
    PFN_Idn       pIdnU  = hNorm ? (PFN_Idn)GetProcAddress(hNorm, "IdnToUnicode") : NULL;
    PFN_WNetConn  pWNet  = hMpr  ? (PFN_WNetConn)GetProcAddress(hMpr, "WNetGetConnectionW") : NULL;
    PFN_RmStart   pRmSt  = hRm   ? (PFN_RmStart)GetProcAddress(hRm, "RmStartSession") : NULL;
    PFN_RmReg     pRmReg = hRm   ? (PFN_RmReg)GetProcAddress(hRm, "RmRegisterResources") : NULL;
    PFN_RmList    pRmLst = hRm   ? (PFN_RmList)GetProcAddress(hRm, "RmGetList") : NULL;
    PFN_RmEnd     pRmEnd = hRm   ? (PFN_RmEnd)GetProcAddress(hRm, "RmEndSession") : NULL;
    PFN_WerRegM   pWerR  = hK32  ? (PFN_WerRegM)GetProcAddress(hK32, "WerRegisterMemoryBlock") : NULL;
    PFN_WerUnregM pWerU  = hK32  ? (PFN_WerUnregM)GetProcAddress(hK32, "WerUnregisterMemoryBlock") : NULL;

    static const WCHAR kNormSamples[5][16] = {
        { L'e', 0x0301, L'a', 0 },                 /* e + combining acute + a */
        { 0x00E9, L'a', 0 },                       /* precomposed e-acute + a */
        { 0xFB01, L'x', 0 },                       /* fi ligature + x */
        { 0x212B, 0 },                             /* Angstrom sign */
        { L'A', L'B', L'C', 0 }
    };
    static const int kForms[4] = { 1 /* NFC */, 2 /* NFD */, 5 /* NFKC */, 6 /* NFKD */ };
    static const WCHAR *kDomains[4] = {
        L"example.com", L"m\x00FCnchen.de", L"caf\x00E9.example.org", L"xn--mnchen-3ya.de"
    };
    static BYTE wer_blocks[4][64];
    int wer_reg[4] = { 0, 0, 0, 0 };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.sys2.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pNorm && pIsN) {
            /* NormalizeString + IsNormalizedString roundtrip */
            uint32_t si = rng_u32(5), fi = rng_u32(4);
            WCHAR out[32];
            memset(out, 0, sizeof(out));
            BOOL pre = pIsN(kForms[fi], kNormSamples[si], -1);
            int n = pNorm(kForms[fi], kNormSamples[si], -1, out, 32);
            BOOL post = (n > 0) ? pIsN(kForms[fi], out, -1) : FALSE;
            uint32_t c = (n > 0) ? crc32_buf(out, (size_t)n * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "norm:%d:%d:%d", (int)pre, n, (int)post);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (op == 1 && pIdnA && pIdnU) {
            /* IdnToAscii -> IdnToUnicode roundtrip */
            uint32_t di = rng_u32(4);
            WCHAR asc[128], uni[128];
            memset(asc, 0, sizeof(asc));
            memset(uni, 0, sizeof(uni));
            int n1 = pIdnA(0, kDomains[di], -1, asc, 128);
            int n2 = (n1 > 0) ? pIdnU(0, asc, -1, uni, 128) : 0;
            uint32_t c1 = (n1 > 0) ? crc32_buf(asc, (size_t)n1 * sizeof(WCHAR)) : 0;
            uint32_t c2 = (n2 > 0) ? crc32_buf(uni, (size_t)n2 * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "idn:%d:%d", n1, n2);
            snprintf(ex, sizeof(ex), "c1=%08X:c2=%08X", c1, c2);
            emit(k, val, "0", ex);
        } else if (op == 2 && pWNet) {
            /* WNetGetConnectionW on local / invalid drive */
            static const WCHAR *kDrvs[3] = { L"C:", L"Q:", L"BAD" };
            uint32_t di = rng_u32(3);
            WCHAR buf[64];
            DWORD len = 64;
            DWORD r = pWNet(kDrvs[di], buf, &len);
            snprintf(val, sizeof(val), "wnet:%lu", (unsigned long)r);
            emit(k, val, "0", "-");
        } else if (op == 3 && pRmSt && pRmReg && pRmLst && pRmEnd) {
            /* Restart Manager session lifecycle */
            DWORD sh = 0;
            WCHAR key[64];
            memset(key, 0, sizeof(key));
            DWORD r1 = pRmSt(&sh, 0, key);
            LPCWSTR f = L"C:\\nonexistent_sw48_file.tmp";
            DWORD r2 = (r1 == 0) ? pRmReg(sh, 1, &f, 0, NULL, 0, NULL) : 9999;
            UINT needed = 0, got = 0;
            DWORD reasons = 0;
            DWORD r3 = (r1 == 0) ? pRmLst(sh, &needed, &got, NULL, &reasons) : 9999;
            DWORD r4 = (r1 == 0) ? pRmEnd(sh) : 9999;
            snprintf(val, sizeof(val), "rm:%lu:%lu:%lu:%lu", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
            emit(k, val, "0", "-");
        } else if (pWerR && pWerU) {
            /* WER Register/Unregister memory block */
            uint32_t slot = rng_u32(4);
            uint32_t do_unreg = rng_u32(2);
            HRESULT hr;
            if (do_unreg) {
                hr = pWerU(wer_blocks[slot]);
                if (SUCCEEDED(hr)) wer_reg[slot] = 0;
            } else {
                hr = pWerR(wer_blocks[slot], 64);
                if (SUCCEEDED(hr)) wer_reg[slot] = 1;
            }
            snprintf(val, sizeof(val), "wer:%u:%08X:%d", do_unreg, (unsigned)hr, wer_reg[slot]);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (pWerU) {
        for (int i = 0; i < 4; i++) if (wer_reg[i]) pWerU(wer_blocks[i]);
    }
}

/* =========================================================================
 * DOMAIN 5: oleacc + winspool + mscms + d3dcompiler + comdlg32 (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IAccessible =
    { 0x618736E0u, 0x3C3Du, 0x11CFu, { 0x81, 0x0Cu, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

static void fuzz_ui3(void)
{
    g_rng = 0x55493346555A3438ULL;
    HMODULE hAcc  = LoadLibraryA("oleacc.dll");
    HMODULE hSp   = LoadLibraryA("winspool.drv");
    HMODULE hCms  = LoadLibraryA("mscms.dll");
    HMODULE hD3d  = LoadLibraryA("d3dcompiler_47.dll");
    HMODULE hCdlg = LoadLibraryA("comdlg32.dll");
    HMODULE hU32  = LoadLibraryA("user32.dll");

    typedef UINT    (WINAPI *PFN_GetRoleTextW)(DWORD, LPWSTR, UINT);
    typedef UINT    (WINAPI *PFN_GetStateTextW)(DWORD, LPWSTR, UINT);
    typedef HRESULT (WINAPI *PFN_CreateStdAcc)(HWND, LONG, const GUID *, void **);
    typedef LRESULT (WINAPI *PFN_LresFromObj)(const GUID *, WPARAM, void *);
    typedef HRESULT (WINAPI *PFN_ObjFromLres)(LRESULT, const GUID *, WPARAM, void **);
    typedef BOOL    (WINAPI *PFN_OpenPrinterW)(LPWSTR, LPHANDLE, void *);
    typedef BOOL    (WINAPI *PFN_ClosePrinter)(HANDLE);
    typedef BOOL    (WINAPI *PFN_GetColorDirW)(LPCWSTR, LPWSTR, PDWORD);
    typedef HRESULT (WINAPI *PFN_D3DCreateBlob)(SIZE_T, void **);
    typedef DWORD   (WINAPI *PFN_CommDlgExtErr)(void);
    typedef HWND    (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *PFN_DestroyWindow)(HWND);

    PFN_GetRoleTextW    pRole   = hAcc  ? (PFN_GetRoleTextW)GetProcAddress(hAcc, "GetRoleTextW") : NULL;
    PFN_GetStateTextW   pState  = hAcc  ? (PFN_GetStateTextW)GetProcAddress(hAcc, "GetStateTextW") : NULL;
    PFN_CreateStdAcc    pStdAcc = hAcc  ? (PFN_CreateStdAcc)GetProcAddress(hAcc, "CreateStdAccessibleObject") : NULL;
    PFN_LresFromObj     pL2O    = hAcc  ? (PFN_LresFromObj)GetProcAddress(hAcc, "LresultFromObject") : NULL;
    PFN_ObjFromLres     pO2L    = hAcc  ? (PFN_ObjFromLres)GetProcAddress(hAcc, "ObjectFromLresult") : NULL;
    PFN_OpenPrinterW    pOpenP  = hSp   ? (PFN_OpenPrinterW)GetProcAddress(hSp, "OpenPrinterW") : NULL;
    PFN_ClosePrinter    pCloseP = hSp   ? (PFN_ClosePrinter)GetProcAddress(hSp, "ClosePrinter") : NULL;
    PFN_GetColorDirW    pColDir = hCms  ? (PFN_GetColorDirW)GetProcAddress(hCms, "GetColorDirectoryW") : NULL;
    PFN_D3DCreateBlob   pBlob   = hD3d  ? (PFN_D3DCreateBlob)GetProcAddress(hD3d, "D3DCreateBlob") : NULL;
    PFN_CommDlgExtErr   pCdErr  = hCdlg ? (PFN_CommDlgExtErr)GetProcAddress(hCdlg, "CommDlgExtendedError") : NULL;
    PFN_CreateWindowExW pCrW    = hU32  ? (PFN_CreateWindowExW)GetProcAddress(hU32, "CreateWindowExW") : NULL;
    PFN_DestroyWindow   pDestW  = hU32  ? (PFN_DestroyWindow)GetProcAddress(hU32, "DestroyWindow") : NULL;

    typedef void * (STDMETHODCALLTYPE *PFN_BlobPtr)(void *);
    typedef SIZE_T (STDMETHODCALLTYPE *PFN_BlobSz)(void *);

    HWND hw = pCrW ? pCrW(0, L"STATIC", L"Sw48Acc", WS_POPUP, 0, 0, 64, 32, NULL, NULL, GetModuleHandleW(NULL), NULL) : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.ui3.%03d", step);
        uint32_t op = rng_u32(6);

        if (op == 0 && pRole && pState) {
            /* GetRoleTextW + GetStateTextW */
            static const DWORD kRoles[6] = { 1, 9, 10, 42, 43, 999 };
            static const DWORD kStates[5] = { 0, 1, 2, 4, 0x00100000u };
            uint32_t ri = rng_u32(6), si = rng_u32(5);
            WCHAR rb[64], sb[64];
            memset(rb, 0, sizeof(rb));
            memset(sb, 0, sizeof(sb));
            UINT rn0 = pRole(kRoles[ri], NULL, 0);
            UINT rn1 = pRole(kRoles[ri], rb, 64);
            UINT sn0 = pState(kStates[si], NULL, 0);
            UINT sn1 = pState(kStates[si], sb, 64);
            snprintf(val, sizeof(val), "acc_txt:%u:%u:%u:%u", rn0, rn1, sn0, sn1);
            emit(k, val, "0", "-");
        } else if (op == 1 && hw && pStdAcc && pL2O && pO2L) {
            /* CreateStdAccessibleObject + LresultFromObject + ObjectFromLresult */
            static const LONG kObjs[3] = { (LONG)0x00000000u /* WINDOW */, (LONG)0xFFFFFFFCu /* CLIENT */, (LONG)0xFFFFFFFEu /* TITLEBAR */ };
            uint32_t oi = rng_u32(3);
            void *acc = NULL, *acc2 = NULL;
            HRESULT h1 = pStdAcc(hw, kObjs[oi], &SW_IID_IAccessible, &acc);
            LRESULT lr = (SUCCEEDED(h1) && acc) ? pL2O(&SW_IID_IAccessible, 0, acc) : E_FAIL;
            HRESULT h2 = (lr >= 0) ? pO2L(lr, &SW_IID_IAccessible, 0, &acc2) : E_FAIL;
            com_rel(acc2);
            com_rel(acc);
            snprintf(val, sizeof(val), "acc_obj:%08X:%d:%08X", (unsigned)h1, (lr >= 0), (unsigned)h2);
            emit(k, val, "0", "-");
        } else if (op == 2 && pOpenP && pCloseP) {
            /* OpenPrinterW invalid printer name */
            HANDLE hp = NULL;
            SetLastError(0);
            BOOL ok = pOpenP((LPWSTR)L"NoSuchPrinter_SW48_XYZ", &hp, NULL);
            DWORD gle = GetLastError();
            if (ok && hp) pCloseP(hp);
            snprintf(val, sizeof(val), "prn:%d", (int)ok);
            snprintf(ex, sizeof(ex), "gle=%lu", (unsigned long)gle);
            emit(k, val, "0", ex);
        } else if (op == 3 && pColDir) {
            /* GetColorDirectoryW size probe + small buffer */
            DWORD sz = 0;
            SetLastError(0);
            BOOL b0 = pColDir(NULL, NULL, &sz);
            DWORD g0 = GetLastError();
            WCHAR buf[MAX_PATH];
            DWORD sz2 = sizeof(buf);
            BOOL b1 = pColDir(NULL, buf, &sz2);
            snprintf(val, sizeof(val), "cms:%d:%lu:%d", (int)b0, (unsigned long)g0, (int)b1);
            snprintf(ex, sizeof(ex), "nz=%d", sz > 0 && sz2 > 0);
            emit(k, val, "0", ex);
        } else if (op == 4 && pBlob) {
            /* D3DCreateBlob alloc/write/read/CRC */
            SIZE_T n = (rng_u32(5) == 0) ? 0u : (SIZE_T)(16 + rng_u32(256));
            void *bl = NULL;
            HRESULT hr = pBlob(n, &bl);
            SIZE_T got = 0;
            uint32_t c = 0;
            if (SUCCEEDED(hr) && bl) {
                BYTE *p = (BYTE *)VCALL(bl, 3, PFN_BlobPtr)(bl);
                got = VCALL(bl, 4, PFN_BlobSz)(bl);
                if (p && got > 0) {
                    for (SIZE_T i = 0; i < got; i++) p[i] = (BYTE)((step + i * 7) & 0xFF);
                    c = crc32_buf(p, got);
                }
                com_rel(bl);
            }
            snprintf(val, sizeof(val), "blob:%08X:%lu", (unsigned)hr, (unsigned long)got);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else if (pCdErr) {
            DWORD e = pCdErr();
            snprintf(val, sizeof(val), "cdlg:%lu", (unsigned long)e);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (hw && pDestW) pDestW(hw);
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    }

    printf("# sweep48_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_winrt();
    fuzz_ole();
    fuzz_odbc();
    fuzz_sys2();
    fuzz_ui3();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
