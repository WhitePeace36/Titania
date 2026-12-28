/*
 * Pass-1 Waves F25 + F29 Win11 10.0.26100 Parity Regression Test
 *
 * Covers:
 *  - #97  (propsys.cpp): PSGetImageReferenceForValue (TYPE_E_ELEMENTNOTFOUND on
 *         unregistered key, image ref lookup on System.Rating, NULL guardrails) &
 *         IPropertyEnumTypeList::GetConditionAt (valid ICondition/ICondition2 at 0,
 *         TYPE_E_OUTOFBOUNDS at OOB index, NULL guardrails).
 *  - #98a (ole32_moniker.cpp): FileMoniker::RelativePathTo anti=0 -> anti>0 returns
 *         MK_S_HIM (no shared leading ".." prefix), preserving anti>0 -> deeper anti S_OK.
 *  - #98b (mlang.cpp): CMLangString IMLangStringWStr::SetWStr/SetMLStr/GetMLStr return
 *         E_NOTIMPL matching Win11 26100 mlang.dll, while LockWStr/UnlockWStr/BreakLineML work.
 *  - #112 (cfb.cpp): StgOpenStorageOnILockBytes rejects non-FREESECT unused header DIFAT
 *         entries and truncated metadata sectors with STG_E_DOCFILECORRUPT, accepting valid CFBs.
 *  - #113 (p123_com_classes.cpp): PackagerMoniker::Load returns STG_E_READFAULT on <6B
 *         truncated streams and E_FAIL on invalid >=6B streams while preserving Save/Load;
 *         StdOleLink::SetSourceMoniker auto-binds running monikers via BindIfRunning while
 *         keeping unbound/UnbindSource GetBoundSource -> E_FAIL.
 *  - #114 (propsys.cpp): IPersistSerializedPropStorage [MS-PROPSTORE] 49B unpadded value
 *         records and HRESULT_FROM_WIN32(ERROR_INVALID_DATA) (0x8007000D) on corrupt blobs.
 */

#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif

#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <propsys.h>
#include <propvarutil.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void wr16_le(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32_le(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }

/* ---- Local GUIDs ---- */
static const GUID kFMTID_Unreg         = { 0x99887766, 0x5544, 0x3322, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID kFMTID_Rating        = { 0x64440492, 0x4C8B, 0x11D1, { 0x8B,0x70,0x08,0x00,0x36,0xB1,0x1A,0x03 } };
static const GUID kIID_IPropDesc       = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1,0xD1,0x7D,0x75,0xD2,0x28,0x88,0x14 } };
static const GUID kIID_IPropEnumList   = { 0xA99400F4, 0x3D84, 0x4557, { 0x94,0xBA,0x12,0x42,0xFB,0x2C,0xC9,0xA6 } };
static const GUID kIID_ICondition      = { 0x0FC988D4, 0xC935, 0x4B97, { 0xA9,0x73,0x46,0x28,0x2E,0xA1,0x75,0xC8 } };
static const GUID kIID_ICondition2     = { 0x0DB8851D, 0x2E5B, 0x47EB, { 0x92,0x08,0xD2,0x8C,0x32,0x5A,0x01,0xD7 } };
static const GUID kIID_IPropStore      = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_INamedPropStore = { 0x71604B0F, 0x97B0, 0x4764, { 0x85,0x77,0x2F,0x13,0xE9,0x8A,0x14,0x22 } };
static const GUID kIID_IPersistSerPS   = { 0xE318AD57, 0x0AA0, 0x450F, { 0xAC,0xA5,0x6F,0xAB,0x71,0x03,0xD9,0x17 } };
static const GUID kCLSID_CMLangString  = { 0xC04D65CF, 0xB70D, 0x11D0, { 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69 } };
static const GUID kIID_IMLangStringW   = { 0xC04D65D0, 0xB70D, 0x11D0, { 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69 } };
static const GUID kCLSID_CMultiLang    = { 0x275C23E2, 0x3747, 0x11D0, { 0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46 } };
static const GUID kIID_IMLangBreak     = { 0xF5BE2EE1, 0xBFD7, 0x11D0, { 0xB1,0x88,0x00,0xAA,0x00,0x38,0xC9,0x69 } };
static const GUID kCLSID_PackagerMk    = { 0x00000308, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_Null          = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID kCLSID_StdOleLink    = { 0x00000300, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* ---- Minimal C vtables ---- */
typedef struct F25EnumList F25EnumList;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F25EnumList *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F25EnumList *);
    ULONG   (STDMETHODCALLTYPE *Release)(F25EnumList *);
    HRESULT (STDMETHODCALLTYPE *GetCount)(F25EnumList *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetAt)(F25EnumList *, UINT, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetConditionAt)(F25EnumList *, UINT, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *FindMatchingIndex)(F25EnumList *, const PROPVARIANT *, UINT *);
} F25EnumListVtbl;
struct F25EnumList { const F25EnumListVtbl *lpVtbl; };

typedef struct F25Cond2 F25Cond2;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F25Cond2 *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F25Cond2 *);
    ULONG   (STDMETHODCALLTYPE *Release)(F25Cond2 *);
    HRESULT (STDMETHODCALLTYPE *GetClassID)(F25Cond2 *, CLSID *);
    HRESULT (STDMETHODCALLTYPE *IsDirty)(F25Cond2 *);
    HRESULT (STDMETHODCALLTYPE *Load)(F25Cond2 *, IStream *);
    HRESULT (STDMETHODCALLTYPE *Save)(F25Cond2 *, IStream *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetSizeMax)(F25Cond2 *, ULARGE_INTEGER *);
    HRESULT (STDMETHODCALLTYPE *GetConditionType)(F25Cond2 *, int *);
    HRESULT (STDMETHODCALLTYPE *GetSubConditions)(F25Cond2 *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetComparisonInfo)(F25Cond2 *, LPWSTR *, int *, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetValueType)(F25Cond2 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetValueNormalization)(F25Cond2 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetInputTerms)(F25Cond2 *, void **, void **, void **);
    HRESULT (STDMETHODCALLTYPE *Clone)(F25Cond2 *, F25Cond2 **);
    HRESULT (STDMETHODCALLTYPE *GetLocale)(F25Cond2 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetLeafConditionInfo)(F25Cond2 *, PROPERTYKEY *, int *, PROPVARIANT *);
} F25Cond2Vtbl;
struct F25Cond2 { const F25Cond2Vtbl *lpVtbl; };

typedef struct F25MLStrW F25MLStrW;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F25MLStrW *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F25MLStrW *);
    ULONG   (STDMETHODCALLTYPE *Release)(F25MLStrW *);
    HRESULT (STDMETHODCALLTYPE *Sync)(F25MLStrW *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetLength)(F25MLStrW *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetMLStr)(F25MLStrW *, LONG, LONG, IUnknown *, LONG, LONG);
    HRESULT (STDMETHODCALLTYPE *GetMLStr)(F25MLStrW *, LONG, LONG, IUnknown *, DWORD, const GUID *, IUnknown **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetWStr)(F25MLStrW *, LONG, LONG, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetStrBufW)(F25MLStrW *, LONG, LONG, IUnknown *, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetWStr)(F25MLStrW *, LONG, LONG, WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *GetStrBufW)(F25MLStrW *, LONG, LONG, IUnknown **, LONG *);
    HRESULT (STDMETHODCALLTYPE *LockWStr)(F25MLStrW *, LONG, LONG, LONG, LONG, WCHAR **, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *UnlockWStr)(F25MLStrW *, const WCHAR *, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *SetLocale)(F25MLStrW *, LONG, LONG, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetLocale)(F25MLStrW *, LONG, LONG, DWORD *, LONG *, LONG *);
} F25MLStrWVtbl;
struct F25MLStrW { const F25MLStrWVtbl *lpVtbl; };

typedef struct F25MLBreak F25MLBreak;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F25MLBreak *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F25MLBreak *);
    ULONG   (STDMETHODCALLTYPE *Release)(F25MLBreak *);
    HRESULT (STDMETHODCALLTYPE *BreakLineML)(F25MLBreak *, IUnknown *, LONG, LONG, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineW)(F25MLBreak *, DWORD, const WCHAR *, LONG, LONG, LONG *, LONG *);
    HRESULT (STDMETHODCALLTYPE *BreakLineA)(F25MLBreak *, DWORD, UINT, const char *, LONG, LONG, LONG *, LONG *);
} F25MLBreakVtbl;
struct F25MLBreak { const F25MLBreakVtbl *lpVtbl; };

typedef struct F25SerPS F25SerPS;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(F25SerPS *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(F25SerPS *);
    ULONG   (STDMETHODCALLTYPE *Release)(F25SerPS *);
    HRESULT (STDMETHODCALLTYPE *SetFlags)(F25SerPS *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetPropertyStorage)(F25SerPS *, const void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetPropertyStorage)(F25SerPS *, BYTE **, DWORD *);
} F25SerPSVtbl;
struct F25SerPS { const F25SerPSVtbl *lpVtbl; };

/* ================================================================== #97 PropSys */
static void test_propsys_f25(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll)");
    if (!hps) return;

    typedef HRESULT (WINAPI *imgref_t)(const PROPERTYKEY *, const PROPVARIANT *, WCHAR **);
    typedef HRESULT (WINAPI *pdesc_t)(LPCWSTR, REFIID, void **);
    imgref_t pImg  = (imgref_t)(void *)GetProcAddress(hps, "PSGetImageReferenceForValue");
    pdesc_t  pDesc = (pdesc_t)(void *)GetProcAddress(hps, "PSGetPropertyDescriptionByName");
    CHECK(pImg != NULL && pDesc != NULL, "propsys exports present");
    if (pImg) {
        PROPERTYKEY pk_unreg = { kFMTID_Unreg, 2 };
        PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_UI4; pv.ulVal = 50;
        WCHAR *res = (WCHAR *)(uintptr_t)1;
        HRESULT hr = pImg(&pk_unreg, &pv, &res);
        CHECK(hr == (HRESULT)0x8002802Bu && res == NULL,
              "#97 PSGetImageReferenceForValue(unreg) hr=0x%08lx res=%p", (unsigned long)hr, (void *)res);
        CHECK(pImg(&pk_unreg, &pv, NULL) == E_POINTER, "#97 PSGetImageReferenceForValue(NULL out) -> E_POINTER");
        CHECK(pImg(NULL, &pv, &res) == E_INVALIDARG, "#97 PSGetImageReferenceForValue(NULL pk) -> E_INVALIDARG");
        CHECK(pImg(&pk_unreg, NULL, &res) == E_INVALIDARG, "#97 PSGetImageReferenceForValue(NULL pv) -> E_INVALIDARG");

        PROPERTYKEY pk_rating = { kFMTID_Rating, 9 };
        res = NULL;
        hr = pImg(&pk_rating, &pv, &res);
        CHECK(hr == S_OK && res != NULL && res[0] != 0,
              "#97 PSGetImageReferenceForValue(System.Rating, 50) hr=0x%08lx", (unsigned long)hr);
        if (res) CoTaskMemFree(res);

        pv.ulVal = 77;
        res = (WCHAR *)(uintptr_t)1;
        hr = pImg(&pk_rating, &pv, &res);
        CHECK(hr == (HRESULT)0x8002802Bu && res == NULL,
              "#97 PSGetImageReferenceForValue(System.Rating, 77) hr=0x%08lx", (unsigned long)hr);
    }

    if (pDesc) {
        void *pd = NULL;
        HRESULT hd = pDesc(L"System.Rating", &kIID_IPropDesc, &pd);
        CHECK(hd == S_OK && pd != NULL, "#97 PSGetPropertyDescriptionByName(System.Rating)");
        if (hd == S_OK && pd) {
            typedef HRESULT (WINAPI *getl_t)(void *, REFIID, void **);
            F25EnumList *el = NULL;
            HRESULT hgl = ((getl_t)(*(void ***)pd)[20])(pd, &kIID_IPropEnumList, (void **)&el);
            CHECK(hgl == S_OK && el != NULL, "#97 GetEnumTypeList");
            if (hgl == S_OK && el) {
                UINT cnt = 0;
                CHECK(el->lpVtbl->GetCount(el, &cnt) == S_OK && cnt == 6, "#97 Rating count=%u", cnt);

                IUnknown *unk = NULL;
                HRESULT h0 = el->lpVtbl->GetConditionAt(el, 0, &IID_IUnknown, (void **)&unk);
                CHECK(h0 == S_OK && unk != NULL, "#97 GetConditionAt(0, IUnknown) hr=0x%08lx", (unsigned long)h0);
                if (unk) {
                    F25Cond2 *c2 = NULL;
                    CHECK(IUnknown_QueryInterface(unk, &kIID_ICondition2, (void **)&c2) == S_OK && c2 != NULL,
                          "#97 Condition QI ICondition2");
                    if (c2) {
                        int ct = 0;
                        CHECK(c2->lpVtbl->GetConditionType(c2, &ct) == S_OK && ct == 3, "#97 CT_LEAF_CONDITION=%d", ct);
                        PROPERTYKEY ck = {0}; int cop = 0; PROPVARIANT cv; PropVariantInit(&cv);
                        CHECK(c2->lpVtbl->GetLeafConditionInfo(c2, &ck, &cop, &cv) == S_OK &&
                              IsEqualGUID(&ck.fmtid, &kFMTID_Rating) && ck.pid == 9 && cop == 1 &&
                              cv.vt == VT_UI4 && cv.ulVal == 0,
                              "#97 GetLeafConditionInfo cop=%d vt=%u val=%lu", cop, cv.vt, (unsigned long)cv.ulVal);
                        PropVariantClear(&cv);
                        F25Cond2 *cl = NULL;
                        CHECK(c2->lpVtbl->Clone(c2, &cl) == S_OK && cl != NULL, "#97 Condition Clone");
                        if (cl) cl->lpVtbl->Release(cl);
                        c2->lpVtbl->Release(c2);
                    }
                    IUnknown_Release(unk);
                }

                void *oob = (void *)(uintptr_t)1;
                HRESULT ho = el->lpVtbl->GetConditionAt(el, 999, &IID_IUnknown, &oob);
                CHECK(ho == (HRESULT)0x80028CA1u && oob == NULL,
                      "#97 GetConditionAt(999) hr=0x%08lx want TYPE_E_OUTOFBOUNDS", (unsigned long)ho);
                CHECK(el->lpVtbl->GetConditionAt(el, 0, &IID_IUnknown, NULL) == E_POINTER,
                      "#97 GetConditionAt(NULL ppv) -> E_POINTER");
                CHECK(el->lpVtbl->GetConditionAt(el, 0, NULL, &oob) == E_INVALIDARG,
                      "#97 GetConditionAt(NULL riid) -> E_INVALIDARG");
                el->lpVtbl->Release(el);
            }
            IUnknown_Release((IUnknown *)pd);
        }
    }
    FreeLibrary(hps);
}

/* ================================================================== #98a FileMoniker */
static void test_file_moniker_f25(void)
{
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "#98a CreateBindCtx");
    if (!bc) return;

    /* anti=0 -> anti=1: no shared ".." prefix -> MK_S_HIM returning b */
    IMoniker *a = NULL, *b = NULL, *rel = NULL;
    CHECK(CreateFileMoniker(L"a\\b", &a) == S_OK && CreateFileMoniker(L"..\\c", &b) == S_OK, "#98a create a,b");
    if (a && b) {
        HRESULT hr = IMoniker_RelativePathTo(a, b, &rel);
        CHECK(hr == MK_S_HIM && rel == b, "#98a RelativePathTo(a\\b, ..\\c) hr=0x%08lx", (unsigned long)hr);
        if (rel) {
            LPOLESTR dn = NULL;
            CHECK(IMoniker_GetDisplayName(rel, bc, NULL, &dn) == S_OK && dn && wcscmp(dn, L"..\\c") == 0,
                  "#98a rel dn='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IMoniker_Release(rel);
        }
    }
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);

    /* anti=1 -> anti=2: shared ".." prefix -> S_OK "..\..\c\d.txt" */
    a = b = rel = NULL;
    CHECK(CreateFileMoniker(L"..\\a\\b.txt", &a) == S_OK && CreateFileMoniker(L"..\\..\\c\\d.txt", &b) == S_OK, "#98a create 2");
    if (a && b) {
        HRESULT hr = IMoniker_RelativePathTo(a, b, &rel);
        CHECK(hr == S_OK && rel != NULL, "#98a RelativePathTo(..\\a\\b.txt, ..\\..\\c\\d.txt) hr=0x%08lx", (unsigned long)hr);
        if (rel) {
            LPOLESTR dn = NULL;
            CHECK(IMoniker_GetDisplayName(rel, bc, NULL, &dn) == S_OK && dn && wcscmp(dn, L"..\\..\\c\\d.txt") == 0,
                  "#98a rel2 dn='%ls'", dn ? dn : L"(null)");
            if (dn) CoTaskMemFree(dn);
            IMoniker_Release(rel);
        }
    }
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);
    IBindCtx_Release(bc);
}

/* ================================================================== #98b MLangString */
static void test_mlang_f25(void)
{
    F25MLStrW *ml1 = NULL, *ml2 = NULL;
    F25MLBreak *brk = NULL;
    CHECK(CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringW, (void **)&ml1) == S_OK && ml1, "#98b ml1");
    CHECK(CoCreateInstance(&kCLSID_CMLangString, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringW, (void **)&ml2) == S_OK && ml2, "#98b ml2");
    CHECK(CoCreateInstance(&kCLSID_CMultiLang, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangBreak, (void **)&brk) == S_OK && brk, "#98b brk");
    if (ml1 && ml2 && brk) {
        LONG act = 7, tot = 7, len = -1;
        CHECK(ml1->lpVtbl->SetWStr(ml1, 0, -1, L"Hello world from MLang", 22, &act, &tot) == E_NOTIMPL && act == 0 && tot == 0,
              "#98b SetWStr(0,-1) -> E_NOTIMPL");
        CHECK(ml1->lpVtbl->GetLength(ml1, &len) == S_OK && len == 0, "#98b len stays 0");
        CHECK(ml2->lpVtbl->SetMLStr(ml2, 0, -1, (IUnknown *)ml1, 0, 5) == E_NOTIMPL, "#98b SetMLStr -> E_NOTIMPL");
        IUnknown *out_u = (IUnknown *)(uintptr_t)1; LONG dp = -1, dl = -1;
        CHECK(ml1->lpVtbl->GetMLStr(ml1, 0, 5, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangStringW, &out_u, &dp, &dl) == E_NOTIMPL &&
              out_u == NULL && dp == -1 && dl == -1, "#98b GetMLStr -> E_NOTIMPL");
        LONG ll = -1, sk = -1;
        CHECK(brk->lpVtbl->BreakLineML(brk, (IUnknown *)ml1, 0, 22, 0, 10, &ll, &sk) == S_OK && ll == 0 && sk == 0,
              "#98b BreakLineML(empty) ll=%ld sk=%ld", (long)ll, (long)sk);

        /* LockWStr/UnlockWStr + BreakLineML still works */
        WCHAR *wp = NULL; LONG wcap = 0, wlen = -1;
        CHECK(ml1->lpVtbl->LockWStr(ml1, 0, 0, 2, 11, &wp, &wcap, &wlen) == S_OK && wp != NULL, "#98b LockWStr");
        if (wp) {
            memcpy(wp, L"Hello world", 11 * sizeof(WCHAR));
            CHECK(ml1->lpVtbl->UnlockWStr(ml1, wp, 11, NULL, NULL) == S_OK, "#98b UnlockWStr");
            CHECK(brk->lpVtbl->BreakLineML(brk, (IUnknown *)ml1, 0, 11, 0, 8, &ll, &sk) == S_OK && ll == 5 && sk == 1,
                  "#98b BreakLineML(locked text) ll=%ld sk=%ld", (long)ll, (long)sk);
        }
    }
    if (brk) brk->lpVtbl->Release(brk);
    if (ml2) ml2->lpVtbl->Release(ml2);
    if (ml1) ml1->lpVtbl->Release(ml1);
}

/* ================================================================== #112 CFB validation */
static void build_valid_cfb(BYTE *buf)
{
    static const BYTE sig[8] = { 0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1 };
    memset(buf, 0, 1536);
    memcpy(buf, sig, 8);
    wr16_le(buf + 24, 0x003Eu);
    wr16_le(buf + 26, 0x0003u);
    wr16_le(buf + 28, 0xFFFEu);
    wr16_le(buf + 30, 9u);
    wr16_le(buf + 32, 6u);
    wr32_le(buf + 44, 1u);
    wr32_le(buf + 48, 1u);
    wr32_le(buf + 56, 4096u);
    wr32_le(buf + 60, 0xFFFFFFFEu);
    wr32_le(buf + 68, 0xFFFFFFFEu);
    wr32_le(buf + 76, 0u);
    for (int i = 1; i < 109; i++) wr32_le(buf + 76 + i * 4, 0xFFFFFFFFu);
    wr32_le(buf + 512, 0xFFFFFFFDu);
    wr32_le(buf + 516, 0xFFFFFFFEu);
    for (int i = 2; i < 128; i++) wr32_le(buf + 512 + i * 4, 0xFFFFFFFFu);
    static const WCHAR root_nm[] = L"Root Entry";
    memcpy(buf + 1024, root_nm, sizeof root_nm);
    wr16_le(buf + 1024 + 64, (uint16_t)sizeof(root_nm));
    buf[1024 + 66] = 5;
    buf[1024 + 67] = 1;
    wr32_le(buf + 1024 + 68, 0xFFFFFFFFu);
    wr32_le(buf + 1024 + 72, 0xFFFFFFFFu);
    wr32_le(buf + 1024 + 76, 0xFFFFFFFFu);
    wr32_le(buf + 1024 + 116, 0xFFFFFFFEu);
}

static HRESULT open_cfb_bytes(const BYTE *buf, size_t len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return E_OUTOFMEMORY;
    void *p = GlobalLock(hg);
    if (p && len) memcpy(p, buf, len);
    GlobalUnlock(hg);
    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(hg, TRUE, &lb);
    if (FAILED(hr) || !lb) { GlobalFree(hg); return hr; }
    IStorage *stg = NULL;
    hr = StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    if (stg) IStorage_Release(stg);
    ILockBytes_Release(lb);
    return hr;
}

static void test_cfb_f29(void)
{
    BYTE buf[1600];
    build_valid_cfb(buf);
    CHECK(open_cfb_bytes(buf, 1536) == S_OK, "#112 valid 1536B CFB opens");

    /* Extra trailing bytes after valid sectors remain valid */
    memset(buf + 1536, 0xAA, 16);
    CHECK(open_cfb_bytes(buf, 1552) == S_OK, "#112 valid CFB with trailing bytes opens");

    /* Unused HDR.DIFAT[1..108] != FREESECT -> STG_E_DOCFILECORRUPT */
    build_valid_cfb(buf);
    buf[76 + 12 * 4 + 1] = 0xFE;
    CHECK(open_cfb_bytes(buf, 1536) == STG_E_DOCFILECORRUPT, "#112 dirty DIFAT[12] -> DOCFILECORRUPT");

    build_valid_cfb(buf);
    wr32_le(buf + 76 + 108 * 4, 0x0000FFFFu);
    CHECK(open_cfb_bytes(buf, 1536) == STG_E_DOCFILECORRUPT, "#112 dirty DIFAT[108] -> DOCFILECORRUPT");

    /* Truncated directory sector (1194B and 1145B < 1536B) -> STG_E_DOCFILECORRUPT */
    build_valid_cfb(buf);
    CHECK(open_cfb_bytes(buf, 1194) == STG_E_DOCFILECORRUPT, "#112 truncated dir 1194B -> DOCFILECORRUPT");
    CHECK(open_cfb_bytes(buf, 1145) == STG_E_DOCFILECORRUPT, "#112 truncated dir 1145B -> DOCFILECORRUPT");
}

/* ================================================================== #113 PackagerMoniker + StdOleLink */
typedef struct { IUnknown unk; LONG refs; } SimpleTarget;
static HRESULT WINAPI st_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((SimpleTarget *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI st_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SimpleTarget *)s)->refs); }
static ULONG WINAPI st_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SimpleTarget *)s)->refs); }
static IUnknownVtbl g_st_vtbl = { st_qi, st_ar, st_rl };

typedef struct { IMoniker mk; LONG refs; IUnknown *tgt; BOOL running; int binds; } LinkMk;
static HRESULT WINAPI lm_qi(IMoniker *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker)) {
        InterlockedIncrement(&((LinkMk *)s)->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI lm_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((LinkMk *)s)->refs); }
static ULONG WINAPI lm_rl(IMoniker *s) { return (ULONG)InterlockedDecrement(&((LinkMk *)s)->refs); }
static HRESULT WINAPI lm_bind(IMoniker *s, IBindCtx *b, IMoniker *l, REFIID r, void **o)
{
    (void)b; (void)l;
    LinkMk *m = (LinkMk *)s;
    m->binds++;
    return IUnknown_QueryInterface(m->tgt, r, o);
}
static HRESULT WINAPI lm_isrun(IMoniker *s, IBindCtx *b, IMoniker *l, IMoniker *n)
{
    (void)b; (void)l; (void)n;
    return ((LinkMk *)s)->running ? S_OK : S_FALSE;
}
static HRESULT WINAPI lm_ni(IMoniker *s) { (void)s; return E_NOTIMPL; }
static IMonikerVtbl g_lm_vtbl = {
    lm_qi, lm_ar, lm_rl, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni,
    lm_bind, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni,
    lm_isrun, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni, (void *)lm_ni
};

static HRESULT load_pkg_bytes(IMoniker *pm, const BYTE *data, ULONG len)
{
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (FAILED(hr) || !stm) return hr;
    ULONG wr = 0;
    if (len) IStream_Write(stm, data, len, &wr);
    LARGE_INTEGER z = {0};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    hr = IMoniker_Load(pm, stm);
    IStream_Release(stm);
    return hr;
}

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;
static LONG CALLBACK f25_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_armed && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION) {
            g_seh_armed = 0;
            g_seh_code = c;
            longjmp(g_seh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    ISequentialStream ss;
    LONG refs;
    int writes;
    int fault_on;
} FaultSeqStream;

static HRESULT STDMETHODCALLTYPE fss_qi(ISequentialStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream)) {
        *o = s; InterlockedIncrement(&((FaultSeqStream *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fss_ar(ISequentialStream *s) { return (ULONG)InterlockedIncrement(&((FaultSeqStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE fss_rl(ISequentialStream *s) { return (ULONG)InterlockedDecrement(&((FaultSeqStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE fss_rd(ISequentialStream *s, void *pv, ULONG cb, ULONG *br)
{ (void)s; (void)pv; (void)cb; if (br) *br = 0; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fss_wr(ISequentialStream *s, const void *pv, ULONG cb, ULONG *bw)
{
    FaultSeqStream *f = (FaultSeqStream *)s;
    (void)pv;
    f->writes++;
    if (f->writes == f->fault_on) {
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 1;
    }
    if (bw) *bw = cb;
    return S_OK;
}
static const ISequentialStreamVtbl g_fss_vtbl = { fss_qi, fss_ar, fss_rl, fss_rd, fss_wr };

static void test_packager_and_stdolelink_f29(void)
{
    /* #113a PackagerMoniker */
    IMoniker *pm = NULL, *pm2 = NULL;
    CHECK(CoCreateInstance(&kCLSID_PackagerMk, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm) == S_OK && pm, "#113a pm");
    CHECK(CoCreateInstance(&kCLSID_PackagerMk, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm2) == S_OK && pm2, "#113a pm2");
    if (pm && pm2) {
        ULARGE_INTEGER smax = {0};
        CHECK(IMoniker_GetSizeMax(pm, &smax) == S_OK && smax.QuadPart == 57, "#113a GetSizeMax=57");

        /* Truncated <6B streams -> STG_E_READFAULT */
        BYTE b3[3] = { 5, 0, 0 };
        BYTE b5[5] = { 5, 0, 0x40, 0, 0x50 };
        CHECK(load_pkg_bytes(pm, NULL, 0) == STG_E_READFAULT, "#113a 0B -> STG_E_READFAULT");
        CHECK(load_pkg_bytes(pm, b3, 3) == STG_E_READFAULT, "#113a 3B -> STG_E_READFAULT");
        CHECK(load_pkg_bytes(pm, b5, 5) == STG_E_READFAULT, "#113a 5B -> STG_E_READFAULT");

        /* Invalid >=6B non-OLE1/non-FileMoniker streams -> E_FAIL */
        BYTE bad14[14];
        wr32_le(bad14, 5u);
        memcpy(bad14 + 4, L"PkgP8", 10);
        CHECK(load_pkg_bytes(pm, bad14, 9) == E_FAIL, "#113a 9B invalid -> E_FAIL");
        CHECK(load_pkg_bytes(pm, bad14, 14) == E_FAIL, "#113a 14B invalid -> E_FAIL");

        /* Save/Load empty round-trip -> S_OK */
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
            CHECK(IMoniker_Save(pm, stm, TRUE) == S_OK, "#113a Save(empty)");
            LARGE_INTEGER z = {0};
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            CHECK(IMoniker_Load(pm2, stm) == S_OK, "#113a Load(saved empty)");
            IStream_Release(stm);
        }

        /* Review #2: ANSI-only (ext == 0) stream with non-ASCII byte 0xE9 must zero-extend (0x00E9, not 0xFFE9) */
        {
            const unsigned char ansi_hi[] = { 'c','a','f',0xE9,'.','t','x','t',0x00 };
            BYTE buf[6 + sizeof(ansi_hi) + 28];
            memset(buf, 0, sizeof(buf));
            wr32_le(buf + 2, (DWORD)sizeof(ansi_hi));
            memcpy(buf + 6, ansi_hi, sizeof(ansi_hi));
            size_t t = 6 + sizeof(ansi_hi);
            buf[t + 0] = 0xFF; buf[t + 1] = 0xFF;
            buf[t + 2] = 0xAD; buf[t + 3] = 0xDE;
            /* ext == 0 at t + 24 */
            CHECK(load_pkg_bytes(pm, buf, (ULONG)sizeof(buf)) == S_OK, "#113a Load(ANSI 0xE9 ext=0)");
            LPOLESTR dn = NULL;
            CHECK(IMoniker_GetDisplayName(pm, NULL, NULL, &dn) == S_OK && dn != NULL, "#113a GetDisplayName(ANSI 0xE9)");
            if (dn) {
                CHECK(dn[0] == L'c' && dn[1] == L'a' && dn[2] == L'f' && dn[3] == (WCHAR)0x00E9u && dn[4] == L'.',
                      "#113a ANSI 0xE9 zero-extended dn[3]=0x%04x", (unsigned)dn[3]);
                CoTaskMemFree(dn);
            }
        }

        /* Review #1: Long name (L=44 > 16): Save bytes written <= GetSizeMax (57 + 3*L) + round-trip */
        {
            const WCHAR *long_nm = L"C:\\long_dir_name\\sub_directory\\file12345.pkg";
            const char  *long_an =  "C:\\long_dir_name\\sub_directory\\file12345.pkg";
            DWORD L = (DWORD)wcslen(long_nm);
            DWORD cb_a = L + 1;
            DWORD cb_u = L * 2;
            DWORD ext = cb_u + 6;
            BYTE lbuf[256];
            memset(lbuf, 0, sizeof(lbuf));
            size_t pos = 0;
            wr32_le(lbuf + 2, cb_a); pos = 6;
            memcpy(lbuf + pos, long_an, cb_a); pos += cb_a;
            lbuf[pos + 0] = 0xFF; lbuf[pos + 1] = 0xFF;
            lbuf[pos + 2] = 0xAD; lbuf[pos + 3] = 0xDE;
            wr32_le(lbuf + pos + 24, ext); pos += 28;
            wr32_le(lbuf + pos, cb_u); lbuf[pos + 4] = 3; lbuf[pos + 5] = 0; pos += 6;
            memcpy(lbuf + pos, long_nm, cb_u); pos += cb_u;
            CHECK(load_pkg_bytes(pm, lbuf, (ULONG)pos) == S_OK, "#113a Load(long L=%lu)", (unsigned long)L);
            smax.QuadPart = 0;
            CHECK(IMoniker_GetSizeMax(pm, &smax) == S_OK && smax.QuadPart == (ULONGLONG)(57u + L * 3u),
                  "#113a long GetSizeMax=%llu want %lu", (unsigned long long)smax.QuadPart, (unsigned long)(57u + L * 3u));
            IStream *lst = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &lst) == S_OK && lst) {
                CHECK(IMoniker_Save(pm, lst, TRUE) == S_OK, "#113a Save(long)");
                LARGE_INTEGER z = {0}; ULARGE_INTEGER endpos = {0};
                IStream_Seek(lst, z, STREAM_SEEK_CUR, &endpos);
                CHECK(endpos.QuadPart == (ULONGLONG)pos && endpos.QuadPart <= smax.QuadPart,
                      "#113a Save bytes=%llu <= GetSizeMax=%llu",
                      (unsigned long long)endpos.QuadPart, (unsigned long long)smax.QuadPart);
                IStream_Seek(lst, z, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(pm2, lst) == S_OK, "#113a Load(saved long)");
                LPOLESTR dn = NULL;
                CHECK(IMoniker_GetDisplayName(pm2, NULL, NULL, &dn) == S_OK && dn && wcscmp(dn, long_nm) == 0,
                      "#113a long round-trip GetDisplayName");
                if (dn) CoTaskMemFree(dn);
                IStream_Release(lst);
            }

            /* Review #3: Save unwinds cleanly when guest IStream::Write raises AV (no leak/deadlock) */
            PVOID vh = AddVectoredExceptionHandler(1, f25_veh);
            FaultSeqStream fss = { { (ISequentialStreamVtbl *)&g_fss_vtbl }, 1, 0, 2 };
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                g_seh_armed = 1;
                (void)IMoniker_Save(pm, (IStream *)&fss.ss, TRUE);
                g_seh_armed = 0;
            }
            if (vh) RemoveVectoredExceptionHandler(vh);
            CHECK(g_seh_code == EXCEPTION_ACCESS_VIOLATION, "#113a Save faulted cleanly code=0x%08lx", (unsigned long)g_seh_code);
            CHECK(fss.refs == 1, "#113a Save SEH unwind released stream refs=%ld", fss.refs);
            /* Confirm PackagerMoniker remains unlocked and healthy after unwind */
            IStream *ok_stm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &ok_stm) == S_OK && ok_stm) {
                CHECK(IMoniker_Save(pm, ok_stm, TRUE) == S_OK, "#113a Save healthy after SEH unwind");
                IStream_Release(ok_stm);
            }
        }
    }
    if (pm2) IMoniker_Release(pm2);
    if (pm) IMoniker_Release(pm);

    /* #113b StdOleLink SetSourceMoniker auto-BindIfRunning */
    IOleLink *link = NULL;
    CHECK(CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&link) == S_OK && link, "#113b link");
    if (link) {
        SimpleTarget tgt = { { &g_st_vtbl }, 1 };
        LinkMk run_mk = { { &g_lm_vtbl }, 1, &tgt.unk, TRUE, 0 };
        LinkMk idle_mk = { { &g_lm_vtbl }, 1, &tgt.unk, FALSE, 0 };

        IUnknown *b = (IUnknown *)(uintptr_t)1;
        CHECK(IOleLink_GetBoundSource(link, &b) == E_FAIL && b == NULL, "#113b initial unbound -> E_FAIL");

        /* Running moniker binds automatically inside SetSourceMoniker */
        CHECK(IOleLink_SetSourceMoniker(link, &run_mk.mk, &kCLSID_Null) == S_OK, "#113b SetSourceMoniker(running)");
        b = NULL;
        CHECK(IOleLink_GetBoundSource(link, &b) == S_OK && b == &tgt.unk && run_mk.binds == 1,
              "#113b GetBoundSource after SetSourceMoniker(running) b=%p binds=%d", (void *)b, run_mk.binds);
        if (b) IUnknown_Release(b);

        /* UnbindSource -> GetBoundSource returns E_FAIL */
        CHECK(IOleLink_UnbindSource(link) == S_OK, "#113b UnbindSource");
        b = (IUnknown *)(uintptr_t)1;
        CHECK(IOleLink_GetBoundSource(link, &b) == E_FAIL && b == NULL, "#113b after UnbindSource -> E_FAIL");

        /* Non-running moniker stays unbound after SetSourceMoniker */
        CHECK(IOleLink_SetSourceMoniker(link, &idle_mk.mk, &kCLSID_Null) == S_OK, "#113b SetSourceMoniker(not running)");
        b = (IUnknown *)(uintptr_t)1;
        CHECK(IOleLink_GetBoundSource(link, &b) == E_FAIL && b == NULL && idle_mk.binds == 0,
              "#113b GetBoundSource(not running) -> E_FAIL binds=%d", idle_mk.binds);

        CHECK(IOleLink_SetSourceMoniker(link, NULL, &kCLSID_Null) == S_OK, "#113b clear");
        CHECK(tgt.refs == 1 && run_mk.refs == 1 && idle_mk.refs == 1,
              "#113b refs clean tgt=%ld run=%ld idle=%ld", tgt.refs, run_mk.refs, idle_mk.refs);
        IOleLink_Release(link);
    }
}

/* ================================================================== #114 SerializedPropStorage */
static void test_ser_props_f29(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "#114 LoadLibrary(propsys.dll)");
    if (!hps) return;
    typedef HRESULT (WINAPI *cmps_t)(REFIID, void **);
    cmps_t pCM = (cmps_t)(void *)GetProcAddress(hps, "PSCreateMemoryPropertyStore");
    CHECK(pCM != NULL, "#114 PSCreateMemoryPropertyStore");
    if (!pCM) { FreeLibrary(hps); return; }

    IPropertyStore *ps = NULL;
    CHECK(pCM(&kIID_IPropStore, (void **)&ps) == S_OK && ps, "#114 create store");
    if (ps) {
        PROPERTYKEY pk = { kFMTID_Unreg, 2 };
        PROPVARIANT v; PropVariantInit(&v); v.vt = VT_UI4; v.ulVal = 0x11223344u;
        CHECK(IPropertyStore_SetValue(ps, &pk, &v) == S_OK, "#114 SetValue");

        F25SerPS *sps = NULL;
        CHECK(IPropertyStore_QueryInterface(ps, &kIID_IPersistSerPS, (void **)&sps) == S_OK && sps, "#114 QI SerPS");
        if (sps) {
            BYTE *raw = NULL; DWORD cb = 0;
            CHECK(sps->lpVtbl->GetPropertyStorage(sps, &raw, &cb) == S_OK && raw != NULL, "#114 GetPropertyStorage");
            /* [MS-PROPSTORE] 2.3.2: 4B blk_sz(45) + 4B '1SPS' + 16B fmtid + 17B rec + 4B val_term + 4B end_term = 49B */
            CHECK(cb == 49u, "#114 1-prop VT_UI4 1SPS size=%lu want 49", (unsigned long)cb);

            if (raw && cb == 49u) {
                IPropertyStore *ps2 = NULL; F25SerPS *sps2 = NULL;
                if (pCM(&kIID_IPropStore, (void **)&ps2) == S_OK && ps2 &&
                    IPropertyStore_QueryInterface(ps2, &kIID_IPersistSerPS, (void **)&sps2) == S_OK && sps2) {
                    const HRESULT kBadData = HRESULT_FROM_WIN32(ERROR_INVALID_DATA); /* 0x8007000D */
                    DWORD cnt = 99;

                    /* Valid round-trip */
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, raw, cb) == S_OK, "#114 valid round-trip");
                    CHECK(IPropertyStore_GetCount(ps2, &cnt) == S_OK && cnt == 1, "#114 round-trip count=%lu", (unsigned long)cnt);

                    /* Trailing bytes after stream terminator -> S_OK, count=1 */
                    BYTE grown[64]; memcpy(grown, raw, cb); memset(grown + cb, 0xCC, 15);
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, grown, 64) == S_OK, "#114 trailing bytes -> S_OK");
                    CHECK(IPropertyStore_GetCount(ps2, &cnt) == S_OK && cnt == 1, "#114 trailing count=%lu", (unsigned long)cnt);

                    /* Immediate stream terminator (blk_sz == 0) -> S_OK, count=0 */
                    BYTE zero_blk[49]; memcpy(zero_blk, raw, 49); wr32_le(zero_blk, 0u);
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, zero_blk, 49) == S_OK, "#114 zero blk_sz -> S_OK");
                    CHECK(IPropertyStore_GetCount(ps2, &cnt) == S_OK && cnt == 0, "#114 zero blk count=%lu", (unsigned long)cnt);

                    /* Immediate value terminator (rec_sz == 0 at offset 24) -> S_OK, count=0 */
                    BYTE zero_rec[49]; memcpy(zero_rec, raw, 49); wr32_le(zero_rec + 24, 0u);
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, zero_rec, 49) == S_OK, "#114 zero rec_sz -> S_OK");
                    CHECK(IPropertyStore_GetCount(ps2, &cnt) == S_OK && cnt == 0, "#114 zero rec count=%lu", (unsigned long)cnt);

                    /* Corrupt blobs -> 0x8007000D (ERROR_INVALID_DATA) */
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, raw, 3) == kBadData, "#114 3B -> 0x8007000D");
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, raw, 4) == kBadData, "#114 4B -> 0x8007000D");
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, raw, 40) == kBadData, "#114 40B -> 0x8007000D");

                    BYTE bad_magic[49]; memcpy(bad_magic, raw, 49); bad_magic[4] ^= 0xFF;
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, bad_magic, 49) == kBadData, "#114 bad magic -> 0x8007000D");

                    BYTE bad_term[49]; memcpy(bad_term, raw, 49); wr32_le(bad_term + 41, 0x22334400u);
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, bad_term, 49) == kBadData, "#114 bad val term -> 0x8007000D");

                    sps2->lpVtbl->Release(sps2);
                    IPropertyStore_Release(ps2);
                }
            }
            if (raw) CoTaskMemFree(raw);
            sps->lpVtbl->Release(sps);
        }
        IPropertyStore_Release(ps);
    }

    /* Multi-FMTID + named property round-trip with unaligned preceding 1SPS blocks */
    ps = NULL;
    if (pCM(&kIID_IPropStore, (void **)&ps) == S_OK && ps) {
        INamedPropertyStore *nps = NULL; F25SerPS *sps = NULL;
        if (IPropertyStore_QueryInterface(ps, &kIID_INamedPropStore, (void **)&nps) == S_OK && nps &&
            IPropertyStore_QueryInterface(ps, &kIID_IPersistSerPS, (void **)&sps) == S_OK && sps) {
            PROPERTYKEY pk1 = { kFMTID_Unreg, 2 };
            PROPERTYKEY pk2 = { kFMTID_Rating, 9 };
            PROPVARIANT v1; PropVariantInit(&v1); v1.vt = VT_UI4; v1.ulVal = 0x11223344u;
            PROPVARIANT v2; PropVariantInit(&v2); v2.vt = VT_LPWSTR; v2.pwszVal = (LPWSTR)L"MultiFmt";
            PROPVARIANT nv; PropVariantInit(&nv); nv.vt = VT_LPWSTR; nv.pwszVal = (LPWSTR)L"ValF29";
            CHECK(IPropertyStore_SetValue(ps, &pk1, &v1) == S_OK, "#114 multi SetValue pk1");
            CHECK(IPropertyStore_SetValue(ps, &pk2, &v2) == S_OK, "#114 multi SetValue pk2");
            CHECK(INamedPropertyStore_SetNamedValue(nps, L"KeyF29", &nv) == S_OK, "#114 SetNamedValue");
            BYTE *nb = NULL; DWORD ncb = 0;
            CHECK(sps->lpVtbl->GetPropertyStorage(sps, &nb, &ncb) == S_OK && nb && ncb > 28, "#114 multi+named GetPropertyStorage");
            if (nb) {
                IPropertyStore *ps2 = NULL; F25SerPS *sps2 = NULL; INamedPropertyStore *nps2 = NULL;
                if (pCM(&kIID_IPropStore, (void **)&ps2) == S_OK && ps2 &&
                    IPropertyStore_QueryInterface(ps2, &kIID_IPersistSerPS, (void **)&sps2) == S_OK && sps2 &&
                    IPropertyStore_QueryInterface(ps2, &kIID_INamedPropStore, (void **)&nps2) == S_OK && nps2) {
                    CHECK(sps2->lpVtbl->SetPropertyStorage(sps2, nb, ncb) == S_OK, "#114 multi+named SetPropertyStorage");
                    PROPVARIANT out;
                    PropVariantInit(&out);
                    CHECK(IPropertyStore_GetValue(ps2, &pk1, &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 0x11223344u,
                          "#114 multi pk1 round-trip");
                    PropVariantClear(&out);
                    PropVariantInit(&out);
                    CHECK(IPropertyStore_GetValue(ps2, &pk2, &out) == S_OK && out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"MultiFmt") == 0,
                          "#114 multi pk2 round-trip");
                    PropVariantClear(&out);
                    PropVariantInit(&out);
                    CHECK(INamedPropertyStore_GetNamedValue(nps2, L"KeyF29", &out) == S_OK &&
                          out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"ValF29") == 0,
                          "#114 named round-trip");
                    PropVariantClear(&out);
                }
                if (nps2) INamedPropertyStore_Release(nps2);
                if (sps2) sps2->lpVtbl->Release(sps2);
                if (ps2) IPropertyStore_Release(ps2);
                CoTaskMemFree(nb);
            }
        }
        if (sps) sps->lpVtbl->Release(sps);
        if (nps) INamedPropertyStore_Release(nps);
        IPropertyStore_Release(ps);
    }

    FreeLibrary(hps);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_propsys_f25();
    test_file_moniker_f25();
    test_mlang_f25();
    test_cfb_f29();
    test_packager_and_stdolelink_f29();
    test_ser_props_f29();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F25_F29_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F25_F29_1440 OK\n");
    return 0;
}
