/*
 * Regression test for Sweep 125 W3B (S125-OPEN-22) + Bug Hunt 20 Slice 4 Batch A
 * (H20-S4-08, 13, 14, 16, 17, 18, 19, 20, 22).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <propsys.h>
#include <rpc.h>
#include <wbemcli.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_noacc = NULL;
static BYTE *g_ro = NULL;

/* ---- 1. S125-OPEN-22: VBScript.RegExp Invoke EXCEPINFO + regcomp error codes ---- */
static void test_s125_open_22_regexp(void)
{
    static const CLSID clsid_regexp = {
        0x3F4DACA4u, 0x160Du, 0x11D2u, { 0xA8, 0xE9, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F }
    };
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&clsid_regexp, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "CoCreateInstance(VBScript.RegExp) hr=0x%08lx", (unsigned long)hr);
    if (!disp) return;

    LPOLESTR n_pat = (LPOLESTR)L"Pattern";
    LPOLESTR n_tst = (LPOLESTR)L"Test";
    LPOLESTR n_exe = (LPOLESTR)L"Execute";
    LPOLESTR n_rep = (LPOLESTR)L"Replace";
    DISPID id_pat = 0, id_tst = 0, id_exe = 0, id_rep = 0;
    CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, &n_pat, 1, 0, &id_pat) == S_OK, "GetIDs(Pattern)");
    CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, &n_tst, 1, 0, &id_tst) == S_OK, "GetIDs(Test)");
    CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, &n_exe, 1, 0, &id_exe) == S_OK, "GetIDs(Execute)");
    CHECK(IDispatch_GetIDsOfNames(disp, &IID_NULL, &n_rep, 1, 0, &id_rep) == S_OK, "GetIDs(Replace)");

    DISPID put_id = DISPID_PROPERTYPUT;
    VARIANT vp; VariantInit(&vp);
    vp.vt = VT_BSTR;
    vp.bstrVal = SysAllocString(L"[unclosed");
    DISPPARAMS dp_put = { &vp, &put_id, 1, 1 };
    hr = IDispatch_Invoke(disp, id_pat, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
    VariantClear(&vp);
    CHECK(hr == S_OK, "put_Pattern([unclosed) hr=0x%08lx", (unsigned long)hr);

    /* Test / Execute / Replace on '[unclosed' -> DISP_E_EXCEPTION + ex.scode == 0x800A139B */
    VARIANT vsrc; VariantInit(&vsrc);
    vsrc.vt = VT_BSTR; vsrc.bstrVal = SysAllocString(L"abc");
    DISPPARAMS dp1 = { &vsrc, NULL, 1, 0 };
    VARIANT res; VariantInit(&res);
    EXCEPINFO ex;
    memset(&ex, 0xAA, sizeof(ex));
    hr = IDispatch_Invoke(disp, id_tst, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, &ex, NULL);
    CHECK(hr == DISP_E_EXCEPTION && ex.scode == (HRESULT)0x800A139Bu && ex.wCode == 0,
          "Test([unclosed) hr=0x%08lx scode=0x%08lx wCode=%u",
          (unsigned long)hr, (unsigned long)ex.scode, (unsigned)ex.wCode);
    VariantClear(&res);

    memset(&ex, 0xAA, sizeof(ex));
    hr = IDispatch_Invoke(disp, id_exe, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, &ex, NULL);
    CHECK(hr == DISP_E_EXCEPTION && ex.scode == (HRESULT)0x800A139Bu && ex.wCode == 0,
          "Execute([unclosed) hr=0x%08lx scode=0x%08lx", (unsigned long)hr, (unsigned long)ex.scode);
    VariantClear(&res);

    VARIANT vrep[2]; VariantInit(&vrep[0]); VariantInit(&vrep[1]);
    vrep[0].vt = VT_BSTR; vrep[0].bstrVal = SysAllocString(L"X");
    vrep[1].vt = VT_BSTR; vrep[1].bstrVal = SysAllocString(L"abc");
    DISPPARAMS dp2 = { vrep, NULL, 2, 0 };
    memset(&ex, 0xAA, sizeof(ex));
    hr = IDispatch_Invoke(disp, id_rep, &IID_NULL, 0, DISPATCH_METHOD, &dp2, &res, &ex, NULL);
    CHECK(hr == DISP_E_EXCEPTION && ex.scode == (HRESULT)0x800A139Bu && ex.wCode == 0,
          "Replace([unclosed) hr=0x%08lx scode=0x%08lx", (unsigned long)hr, (unsigned long)ex.scode);
    VariantClear(&res);
    VariantClear(&vrep[0]); VariantClear(&vrep[1]);

    /* NULL / unwritable EXCEPINFO must still return DISP_E_EXCEPTION without faulting */
    hr = IDispatch_Invoke(disp, id_tst, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, NULL, NULL);
    CHECK(hr == DISP_E_EXCEPTION, "Test([unclosed, ex=NULL) hr=0x%08lx", (unsigned long)hr);
    hr = IDispatch_Invoke(disp, id_tst, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, (EXCEPINFO *)g_ro, NULL);
    CHECK(hr == DISP_E_EXCEPTION, "Test([unclosed, ex=RO) hr=0x%08lx", (unsigned long)hr);

    /* '(unclosed' -> DISP_E_EXCEPTION + ex.scode == 0x800A139C */
    vp.vt = VT_BSTR; vp.bstrVal = SysAllocString(L"(unclosed");
    hr = IDispatch_Invoke(disp, id_pat, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
    VariantClear(&vp);
    CHECK(hr == S_OK, "put_Pattern((unclosed)");
    memset(&ex, 0x55, sizeof(ex));
    hr = IDispatch_Invoke(disp, id_tst, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, &ex, NULL);
    CHECK(hr == DISP_E_EXCEPTION && ex.scode == (HRESULT)0x800A139Cu && ex.wCode == 0,
          "Test((unclosed) hr=0x%08lx scode=0x%08lx", (unsigned long)hr, (unsigned long)ex.scode);
    VariantClear(&res);

    /* Valid pattern still works */
    vp.vt = VT_BSTR; vp.bstrVal = SysAllocString(L"a([0-9]+)b");
    CHECK(IDispatch_Invoke(disp, id_pat, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL) == S_OK,
          "put_Pattern(valid)");
    VariantClear(&vp);
    VariantClear(&vsrc);
    vsrc.vt = VT_BSTR; vsrc.bstrVal = SysAllocString(L"xxa42byy");
    hr = IDispatch_Invoke(disp, id_tst, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res, &ex, NULL);
    CHECK(hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE,
          "Test(valid) hr=0x%08lx vt=%u b=%d", (unsigned long)hr, (unsigned)res.vt, (int)res.boolVal);
    VariantClear(&res);
    VariantClear(&vsrc);
    IDispatch_Release(disp);
}

/* ---- 2. H20-S4-08: propsys probes, VT_LPSTR CP_ACP/OOM, caps removed ---- */
typedef struct MemBag {
    const void *const *lpVtbl;
    LONG refs;
    BSTR last_name;
    VARIANT last_val;
    LONG pt_x, pt_y;
} MemBag;

static HRESULT STDMETHODCALLTYPE mbag_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPropertyBag)) {
        *o = s; InterlockedIncrement(&((MemBag *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbag_ar(void *s) { return (ULONG)InterlockedIncrement(&((MemBag *)s)->refs); }
static ULONG STDMETHODCALLTYPE mbag_rel(void *s) { return (ULONG)InterlockedDecrement(&((MemBag *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mbag_read(void *s, LPCOLESTR name, VARIANT *v, IErrorLog *el)
{
    MemBag *b = (MemBag *)s;
    (void)el;
    size_t nlen = name ? wcslen(name) : 0;
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".x") == 0) {
        v->vt = VT_I4; v->lVal = b->pt_x; return S_OK;
    }
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".y") == 0) {
        v->vt = VT_I4; v->lVal = b->pt_y; return S_OK;
    }
    return VariantCopy(v, &b->last_val);
}
static HRESULT STDMETHODCALLTYPE mbag_write(void *s, LPCOLESTR name, VARIANT *v)
{
    MemBag *b = (MemBag *)s;
    size_t nlen = name ? wcslen(name) : 0;
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".x") == 0) { b->pt_x = v->lVal; return S_OK; }
    if (nlen >= 2 && wcscmp(name + nlen - 2, L".y") == 0) { b->pt_y = v->lVal; return S_OK; }
    if (b->last_name) SysFreeString(b->last_name);
    b->last_name = SysAllocString(name);
    return VariantCopy(&b->last_val, v);
}
static const void *const g_mbag_vtbl[] = {
    (void *)mbag_qi, (void *)mbag_ar, (void *)mbag_rel, (void *)mbag_read, (void *)mbag_write
};

static void test_h20_s4_08_propsys(void)
{
    HMODULE hp = LoadLibraryA("propsys.dll");
    CHECK(hp != NULL, "LoadLibrary(propsys.dll)");
    if (!hp) return;

    typedef HRESULT (WINAPI *pCreateMem)(REFIID, void **);
    typedef HRESULT (WINAPI *pPV2V)(const PROPVARIANT *, VARIANT *);
    typedef HRESULT (WINAPI *pPbWStr)(void *, LPCWSTR, LPCWSTR);
    typedef HRESULT (WINAPI *pPbRStrA)(void *, LPCWSTR, LPWSTR *);
    typedef HRESULT (WINAPI *pPbWPt)(void *, LPCWSTR, const POINTL *);
    typedef HRESULT (WINAPI *pPbRPt)(void *, LPCWSTR, POINTL *);
    typedef HRESULT (WINAPI *pInitStrVec)(LPCWSTR, PROPVARIANT *);
    pCreateMem fnCreate = (pCreateMem)GetProcAddress(hp, "PSCreateMemoryPropertyStore");
    pPV2V fnPV2V = (pPV2V)GetProcAddress(hp, "PropVariantToVariant");
    pPbWStr fnPbWStr = (pPbWStr)GetProcAddress(hp, "PSPropertyBag_WriteStr");
    pPbRStrA fnPbRStrA = (pPbRStrA)GetProcAddress(hp, "PSPropertyBag_ReadStrAlloc");
    pPbWPt fnPbWPt = (pPbWPt)GetProcAddress(hp, "PSPropertyBag_WritePOINTL");
    pPbRPt fnPbRPt = (pPbRPt)GetProcAddress(hp, "PSPropertyBag_ReadPOINTL");
    pInitStrVec fnInitSV = (pInitStrVec)GetProcAddress(hp, "InitPropVariantFromStringAsVector");
    CHECK(fnCreate && fnPV2V && fnPbWStr && fnPbRStrA && fnPbWPt && fnPbRPt && fnInitSV, "propsys exports");
    if (!fnCreate || !fnPV2V || !fnPbWStr || !fnPbRStrA || !fnPbWPt || !fnPbRPt || !fnInitSV) return;

    /* Bad ppv / riid must fail cleanly without faulting */
    void *out = NULL;
    CHECK(fnCreate(&IID_IPropertyStore, (void **)g_ro) == E_POINTER, "PSCreateMemoryPropertyStore ro ppv");
    CHECK(fnCreate(&IID_IPropertyStore, (void **)g_noacc) == E_POINTER, "PSCreateMemoryPropertyStore noacc ppv");
    CHECK(fnCreate((REFIID)g_noacc, &out) == E_INVALIDARG && out == NULL, "PSCreateMemoryPropertyStore noacc riid");

    /* PropVariantToVariant(VT_LPSTR) CP_ACP decoding (0xE9 -> U+00E9, not UTF-8 U+FFFD) */
    if (GetACP() == 1252) {
        static char acp_str[] = { (char)0xE9, 'a', 0 };
        PROPVARIANT pv; PropVariantInit(&pv);
        pv.vt = VT_LPSTR; pv.pszVal = acp_str;
        VARIANT v; VariantInit(&v);
        HRESULT hr = fnPV2V(&pv, &v);
        CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0] == 0x00E9 && v.bstrVal[1] == L'a',
              "PropVariantToVariant(VT_LPSTR CP_ACP) hr=0x%08lx ch0=0x%04x",
              (unsigned long)hr, (v.vt == VT_BSTR && v.bstrVal) ? (unsigned)v.bstrVal[0] : 0u);
        VariantClear(&v);

        char *vec_elems[1] = { acp_str };
        PropVariantInit(&pv);
        pv.vt = VT_VECTOR | VT_LPSTR;
        pv.calpstr.cElems = 1;
        pv.calpstr.pElems = vec_elems;
        hr = fnPV2V(&pv, &v);
        CHECK(hr == S_OK && v.vt == (VT_ARRAY | VT_BSTR) && v.parray != NULL,
              "PropVariantToVariant(VT_VECTOR|VT_LPSTR) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && v.vt == (VT_ARRAY | VT_BSTR) && v.parray) {
            BSTR elem = NULL;
            LONG idx = 0;
            CHECK(SafeArrayGetElement(v.parray, &idx, &elem) == S_OK && elem && elem[0] == 0x00E9,
                  "VT_VECTOR|VT_LPSTR elem[0]=0x%04x", elem ? (unsigned)elem[0] : 0u);
            if (elem) SysFreeString(elem);
        }
        VariantClear(&v);
    }

    /* PSPropertyBag_WriteStr / ReadStrAlloc > 65536 chars & pb_subname > 256 chars */
    MemBag bag = { g_mbag_vtbl, 1, NULL, {}, 0, 0 };
    VariantInit(&bag.last_val);
    const size_t big_n = 70000;
    WCHAR *big_s = (WCHAR *)malloc((big_n + 1) * sizeof(WCHAR));
    CHECK(big_s != NULL, "malloc big_s");
    if (big_s) {
        for (size_t i = 0; i < big_n; i++) big_s[i] = L'Z';
        big_s[big_n] = 0;
        HRESULT hr = fnPbWStr(&bag, L"BigKey", big_s);
        CHECK(hr == S_OK, "PSPropertyBag_WriteStr(70K) hr=0x%08lx", (unsigned long)hr);
        LPWSTR got_s = NULL;
        hr = fnPbRStrA(&bag, L"BigKey", &got_s);
        CHECK(hr == S_OK && got_s != NULL && wcslen(got_s) == big_n,
              "PSPropertyBag_ReadStrAlloc(70K) hr=0x%08lx len=%zu",
              (unsigned long)hr, got_s ? wcslen(got_s) : 0u);
        if (got_s) CoTaskMemFree(got_s);

        /* InitPropVariantFromStringAsVector > 65536 chars */
        PROPVARIANT sv; PropVariantInit(&sv);
        hr = fnInitSV(big_s, &sv);
        CHECK(hr == S_OK && sv.vt == (VT_VECTOR | VT_LPWSTR) && sv.calpwstr.cElems == 1 &&
              wcslen(sv.calpwstr.pElems[0]) == big_n,
              "InitPropVariantFromStringAsVector(70K) hr=0x%08lx", (unsigned long)hr);
        PropVariantClear(&sv);

        /* Multi-token > 65536 tokens (70000 semicolon-separated tokens) */
        const size_t ntok = 70000;
        WCHAR *mtok = (WCHAR *)malloc((ntok * 2 + 1) * sizeof(WCHAR));
        CHECK(mtok != NULL, "malloc 70K tokens");
        if (mtok) {
            for (size_t i = 0; i < ntok; i++) {
                mtok[i * 2] = L'a';
                mtok[i * 2 + 1] = (i + 1 < ntok) ? L';' : 0;
            }
            PropVariantInit(&sv);
            hr = fnInitSV(mtok, &sv);
            CHECK(hr == S_OK && sv.vt == (VT_VECTOR | VT_LPWSTR) && sv.calpwstr.cElems == ntok &&
                  wcscmp(sv.calpwstr.pElems[0], L"a") == 0 && wcscmp(sv.calpwstr.pElems[ntok - 1], L"a") == 0,
                  "InitPropVariantFromStringAsVector(70K tokens) hr=0x%08lx cnt=%lu",
                  (unsigned long)hr, sv.vt == (VT_VECTOR | VT_LPWSTR) ? (unsigned long)sv.calpwstr.cElems : 0ul);
            PropVariantClear(&sv);
            free(mtok);
        }
        free(big_s);
    }

    WCHAR long_name[320];
    for (int i = 0; i < 300; i++) long_name[i] = L'P';
    long_name[300] = 0;
    POINTL pt_in = { 123, 456 }, pt_out = { 0, 0 };
    CHECK(fnPbWPt(&bag, long_name, &pt_in) == S_OK, "PSPropertyBag_WritePOINTL(300-char name)");
    CHECK(fnPbRPt(&bag, long_name, &pt_out) == S_OK && pt_out.x == 123 && pt_out.y == 456,
          "PSPropertyBag_ReadPOINTL(300-char name) got (%ld,%ld)", (long)pt_out.x, (long)pt_out.y);
    VariantClear(&bag.last_val);
    if (bag.last_name) SysFreeString(bag.last_name);
}

/* ---- 3. H20-S4-13: opcservices get_uri_raw_u16 bad BSTR probe ---- */
typedef struct FakeUri {
    const void *const *lpVtbl;
    LONG refs;
    BSTR raw_ret;
} FakeUri;

static HRESULT STDMETHODCALLTYPE furi_qi(void *s, REFIID r, void **o)
{
    static const IID iid_iuri = { 0xA39EE748u, 0x6A27u, 0x4817u, { 0xA6, 0xF2, 0x13, 0x91, 0x4B, 0xEF, 0x58, 0x90 } };
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &iid_iuri)) {
        *o = s; InterlockedIncrement(&((FakeUri *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE furi_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeUri *)s)->refs); }
static ULONG STDMETHODCALLTYPE furi_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeUri *)s)->refs); }
static HRESULT STDMETHODCALLTYPE furi_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE furi_getraw(void *s, BSTR *out) { *out = ((FakeUri *)s)->raw_ret; return S_OK; }

static const void *const g_furi_vtbl[20] = {
    (void *)furi_qi, (void *)furi_ar, (void *)furi_rel,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_stub,
    (void *)furi_stub, (void *)furi_stub, (void *)furi_stub, (void *)furi_getraw,
    (void *)furi_stub
};

typedef struct OpcFactoryVtbl {
    HRESULT (STDMETHODCALLTYPE *QI)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AR)(void *);
    ULONG   (STDMETHODCALLTYPE *Rel)(void *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(void *, LPCWSTR, void **);
} OpcFactoryVtbl;
typedef struct OpcFactoryIface { const OpcFactoryVtbl *lpVtbl; } OpcFactoryIface;

typedef struct OpcPartUriVtbl {
    void *pad[28]; /* IUnknown(3) + IUri(25) */
    HRESULT (STDMETHODCALLTYPE *GetRelationshipsPartUri)(void *, void **);
    HRESULT (STDMETHODCALLTYPE *GetRelativeUri)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *CombinePartUri)(void *, void *, void **);
    HRESULT (STDMETHODCALLTYPE *ComparePartUri)(void *, void *, INT32 *);
} OpcPartUriVtbl;
typedef struct OpcPartUriIface { const OpcPartUriVtbl *lpVtbl; } OpcPartUriIface;

static void test_h20_s4_13_opcservices(void)
{
    static const CLSID clsid_opc = { 0x6B2D6BA0u, 0x9F3Eu, 0x4F27u, { 0x92, 0x0B, 0x31, 0x3C, 0xC4, 0x26, 0xA3, 0x9E } };
    static const IID iid_opcf = { 0x6D0B4446u, 0xCD73u, 0x4AB3u, { 0x94, 0xF4, 0x8C, 0xCD, 0xF6, 0x11, 0x61, 0x54 } };
    OpcFactoryIface *fac = NULL;
    HRESULT hr = CoCreateInstance(&clsid_opc, NULL, CLSCTX_INPROC_SERVER, &iid_opcf, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(OpcFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    OpcPartUriIface *part = NULL;
    hr = fac->lpVtbl->CreatePartUri(fac, L"/word/document.xml", (void **)&part);
    CHECK(hr == S_OK && part != NULL, "CreatePartUri hr=0x%08lx", (unsigned long)hr);
    if (part) {
        /* 1. Fake IUri returning unmapped BSTR (g_noacc + 4) */
        FakeUri bad1 = { g_furi_vtbl, 1, (BSTR)(g_noacc + 4) };
        void *comb = NULL;
        hr = part->lpVtbl->CombinePartUri(part, &bad1, &comb);
        CHECK(hr == E_INVALIDARG && comb == NULL, "CombinePartUri(unmapped BSTR) hr=0x%08lx", (unsigned long)hr);

        /* 2. Fake IUri returning forged BSTR with readable length prefix straddling into NOACCESS */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc two pages");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            DWORD forged_cb = 0x10000u; /* 64 KiB payload extends into PAGE_NOACCESS */
            memcpy(two + 4096 - 8, &forged_cb, 4);
            FakeUri bad2 = { g_furi_vtbl, 1, (BSTR)(two + 4096 - 4) };
            comb = NULL;
            hr = part->lpVtbl->CombinePartUri(part, &bad2, &comb);
            CHECK(hr == E_INVALIDARG && comb == NULL, "CombinePartUri(straddling BSTR) hr=0x%08lx", (unsigned long)hr);
            VirtualFree(two, 0, MEM_RELEASE);
        }
        ((IUnknown *)part)->lpVtbl->Release((IUnknown *)part);
    }
    fac->lpVtbl->Rel(fac);
}

/* ---- 4. H20-S4-14: OleLoadPicturePath probes & chunked ReadFile ---- */
static void test_h20_s4_14_oleloadpicturepath(void)
{
    void *pic = NULL;
    CHECK(OleLoadPicturePath((LPOLESTR)g_noacc, NULL, 0, 0, &IID_IPicture, &pic) == E_INVALIDARG,
          "OleLoadPicturePath(noacc path)");
    CHECK(OleLoadPicturePath((LPOLESTR)L"C:\\nonexistent.bmp", NULL, 0, 0, (REFIID)g_noacc, &pic) == E_INVALIDARG,
          "OleLoadPicturePath(noacc riid)");
    CHECK(OleLoadPicturePath((LPOLESTR)L"C:\\nonexistent.bmp", NULL, 0, 0, &IID_IPicture, (void **)g_ro) == E_INVALIDARG,
          "OleLoadPicturePath(ro ppv)");

    /* Valid BMP file round-trip (larger than 64 KiB so multi-chunk ReadFile loop executes) */
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"olp", 0, path);
    /* 160x160 24bpp BMP = 76800 pixel bytes + 54 header = 76854 > 65536 */
    const DWORD w = 160, h = 160, img_sz = w * 3 * h, total = 54 + img_sz;
    BYTE *bmp = (BYTE *)calloc(1, total);
    CHECK(bmp != NULL, "calloc bmp");
    if (bmp) {
        bmp[0] = 'B'; bmp[1] = 'M';
        memcpy(bmp + 2, &total, 4);
        DWORD off = 54, bih = 40;
        WORD planes = 1, bpp = 24;
        memcpy(bmp + 10, &off, 4);
        memcpy(bmp + 14, &bih, 4);
        memcpy(bmp + 18, &w, 4);
        memcpy(bmp + 22, &h, 4);
        memcpy(bmp + 26, &planes, 2);
        memcpy(bmp + 28, &bpp, 2);
        memcpy(bmp + 34, &img_sz, 4);
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, bmp, total, &wr, NULL) && wr == total, "write test bmp");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        IPicture *p = NULL;
        HRESULT hr = OleLoadPicturePath(path, NULL, 0, 0, &IID_IPicture, (void **)&p);
        CHECK(hr == S_OK && p != NULL, "OleLoadPicturePath(>64K BMP) hr=0x%08lx", (unsigned long)hr);
        if (p) IPicture_Release(p);
        free(bmp);
    }
    DeleteFileW(path);
}

/* ---- 5. H20-S4-16: PointerMoniker probes & OleConvertOLESTREAMToIStorage ---- */
typedef struct MemOleStream {
    const void *lpstbl;
    const BYTE *data;
    DWORD len;
    DWORD pos;
} MemOleStream;
static DWORD CALLBACK mos_get(void *p, void *buf, DWORD cb)
{
    MemOleStream *m = (MemOleStream *)p;
    DWORD avail = m->pos < m->len ? m->len - m->pos : 0;
    DWORD take = cb < avail ? cb : avail;
    if (take) { memcpy(buf, m->data + m->pos, take); m->pos += take; }
    return take;
}
static DWORD CALLBACK mos_put(void *p, const void *buf, DWORD cb) { (void)p; (void)buf; (void)cb; return 0; }

static void test_h20_s4_16_ole32_ext(void)
{
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        HMODULE hole32 = LoadLibraryA("ole32.dll");
        typedef HRESULT (WINAPI *pCreateObjref)(IUnknown *, IMoniker **);
        pCreateObjref fnObjref = hole32 ? (pCreateObjref)GetProcAddress(hole32, "CreateObjrefMoniker") : NULL;
        IMoniker *mk = NULL;
        HRESULT hr = fnObjref ? fnObjref((IUnknown *)stm, &mk) : E_FAIL;
        CHECK(hr == S_OK && mk != NULL, "CreateObjrefMoniker hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            CHECK(IMoniker_GetSizeMax(mk, (ULARGE_INTEGER *)g_ro) == E_POINTER, "ObjrefMoniker::GetSizeMax(RO)");
            CHECK(IMoniker_BindToObject(mk, NULL, NULL, &IID_IUnknown, (void **)g_ro) == E_POINTER,
                  "ObjrefMoniker::BindToObject(RO out)");
            void *out = NULL;
            CHECK(IMoniker_BindToObject(mk, NULL, NULL, (REFIID)g_noacc, &out) == E_INVALIDARG && out == NULL,
                  "ObjrefMoniker::BindToObject(noacc iid)");
            CHECK(IMoniker_Reduce(mk, NULL, 0, NULL, (IMoniker **)g_ro) == E_POINTER, "ObjrefMoniker::Reduce(RO)");
            IMoniker_Release(mk);
        }
        IStream_Release(stm);
    }

    /* Exercise OleConvertOLESTREAMToIStorage multi-chunk skip (>2048 B topic) */
    static const void *const vtbl[2] = { (void *)mos_get, (void *)mos_put };
    BYTE blob[3000];
    memset(blob, 0, sizeof(blob));
    DWORD ver = 0x0501, fmt = 2, clen = 0, tlen = 2500, ilen = 0, plen = 8;
    DWORD p = 0;
    memcpy(blob + p, &ver, 4); p += 4;
    memcpy(blob + p, &fmt, 4); p += 4;
    memcpy(blob + p, &clen, 4); p += 4;
    memcpy(blob + p, &tlen, 4); p += 4;
    memset(blob + p, 'T', tlen); p += tlen;
    memcpy(blob + p, &ilen, 4); p += 4;
    memcpy(blob + p, &plen, 4); p += 4;
    memcpy(blob + p, "NATIVE12", 8); p += 8;
    MemOleStream mos = { vtbl, blob, p, 0 };
    IStorage *stg = NULL;
    CHECK(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg,
          "StgCreateDocfile for OLESTREAM");
    if (stg) {
        HRESULT hr = OleConvertOLESTREAMToIStorage((LPOLESTREAM)&mos, stg, NULL);
        CHECK(hr == S_OK, "OleConvertOLESTREAMToIStorage(2500B skip) hr=0x%08lx", (unsigned long)hr);
        IStorage_Release(stg);
    }
}

/* ---- 6. H20-S4-17: Stream::Seek signed integer overflow ---- */
static void test_h20_s4_17_stream_seek(void)
{
    IStorage *stg = NULL;
    CHECK(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg) == S_OK && stg,
          "StgCreateDocfile for Seek");
    if (!stg) return;
    IStream *stm = NULL;
    CHECK(IStorage_CreateStream(stg, L"S", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm,
          "CreateStream");
    if (stm) {
        const char data[16] = "0123456789ABCDEF";
        ULONG wr = 0;
        CHECK(IStream_Write(stm, data, 16, &wr) == S_OK && wr == 16, "IStream_Write");
        LARGE_INTEGER li; ULARGE_INTEGER pos;
        li.QuadPart = 10;
        CHECK(IStream_Seek(stm, li, STREAM_SEEK_SET, &pos) == S_OK && pos.QuadPart == 10, "Seek(10)");
        /* Positive signed overflow: 10 + INT64_MAX -> STG_E_INVALIDFUNCTION, pos zeroed */
        li.QuadPart = INT64_MAX;
        pos.QuadPart = 999;
        CHECK(IStream_Seek(stm, li, STREAM_SEEK_CUR, &pos) == STG_E_INVALIDFUNCTION && pos.QuadPart == 0,
              "Seek(CUR, INT64_MAX) pos=%llu", (unsigned long long)pos.QuadPart);
        /* Negative underflow: 10 + INT64_MIN -> STG_E_INVALIDFUNCTION */
        li.QuadPart = INT64_MIN;
        pos.QuadPart = 999;
        CHECK(IStream_Seek(stm, li, STREAM_SEEK_CUR, &pos) == STG_E_INVALIDFUNCTION && pos.QuadPart == 0,
              "Seek(CUR, INT64_MIN)");
        /* Positive signed overflow from END: 16 + INT64_MAX -> STG_E_INVALIDFUNCTION */
        li.QuadPart = INT64_MAX;
        pos.QuadPart = 999;
        CHECK(IStream_Seek(stm, li, STREAM_SEEK_END, &pos) == STG_E_INVALIDFUNCTION && pos.QuadPart == 0,
              "Seek(END, INT64_MAX)");
        /* Position remains intact at 10 */
        li.QuadPart = 0;
        CHECK(IStream_Seek(stm, li, STREAM_SEEK_CUR, &pos) == S_OK && pos.QuadPart == 10,
              "Seek pos still 10 got %llu", (unsigned long long)pos.QuadPart);
        IStream_Release(stm);
    }
    IStorage_Release(stg);
}

/* ---- 7. H20-S4-18: rpcrt4_ext artificial caps removed ---- */
static void test_h20_s4_18_rpcrt4_caps(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!hrpc) return;

    /* 1. RpcObjectSetType > 4096 (no eviction of entry 1) */
    GUID obj = { 0x14400000u, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID typ = { 0x24400000u, 0x3333, 0x4444, { 8, 7, 6, 5, 4, 3, 2, 1 } };
    for (DWORD i = 1; i <= 4150; i++) {
        obj.Data1 = 0x14400000u + i;
        typ.Data1 = 0x24400000u + i;
        CHECK(RpcObjectSetType(&obj, &typ) == RPC_S_OK, "RpcObjectSetType(%lu)", (unsigned long)i);
    }
    GUID q = { 0 };
    obj.Data1 = 0x14400001u;
    CHECK(RpcObjectInqType(&obj, &q) == RPC_S_OK && q.Data1 == 0x24400001u,
          "RpcObjectInqType(1) evicted! got 0x%08lx", (unsigned long)q.Data1);
    for (DWORD i = 1; i <= 4150; i++) {
        obj.Data1 = 0x14400000u + i;
        RpcObjectSetType(&obj, NULL);
    }

    /* 2. RpcServerInterfaceGroupCreateW > 1024 */
    typedef LONG (WINAPI *pIgC)(void *, ULONG, void *, ULONG, ULONG, void *, void *, void **);
    typedef LONG (WINAPI *pIgX)(void *);
    pIgC fnIgC = (pIgC)GetProcAddress(hrpc, "RpcServerInterfaceGroupCreateW");
    pIgX fnIgX = (pIgX)GetProcAddress(hrpc, "RpcServerInterfaceGroupClose");
    if (fnIgC && fnIgX) {
        void **grps = (void **)calloc(1030, sizeof(void *));
        int ok = 0;
        for (int i = 0; i < 1030; i++) {
            if (fnIgC(NULL, 0, NULL, 0, 0, NULL, NULL, &grps[i]) == RPC_S_OK && grps[i]) ok++;
        }
        CHECK(ok == 1030, "RpcServerInterfaceGroupCreateW(>1024) ok=%d", ok);
        for (int i = 0; i < 1030; i++) if (grps[i]) fnIgX(grps[i]);
        free(grps);
    }

    /* 3. NdrpGetTypeGenCookie > 4096 */
    typedef HRESULT (WINAPI *pGetCk)(void **);
    typedef HRESULT (WINAPI *pRelCk)(void *);
    pGetCk fnGetCk = (pGetCk)GetProcAddress(hrpc, "NdrpGetTypeGenCookie");
    pRelCk fnRelCk = (pRelCk)GetProcAddress(hrpc, "NdrpReleaseTypeGenCookie");
    if (fnGetCk && fnRelCk) {
        void **cks = (void **)calloc(4100, sizeof(void *));
        int ok = 0;
        for (int i = 0; i < 4100; i++) {
            if (fnGetCk(&cks[i]) == S_OK && cks[i]) ok++;
        }
        CHECK(ok == 4100, "NdrpGetTypeGenCookie(>4096) ok=%d", ok);
        for (int i = 0; i < 4100; i++) if (cks[i]) fnRelCk(cks[i]);
        free(cks);
    }

    /* 4. I_RpcNsInterfaceExported > 1024 per key */
    typedef LONG (WINAPI *pNsIf)(ULONG, WCHAR *, void *);
    pNsIf fnNsExp = (pNsIf)GetProcAddress(hrpc, "I_RpcNsInterfaceExported");
    pNsIf fnNsUnexp = (pNsIf)GetProcAddress(hrpc, "I_RpcNsInterfaceUnexported");
    if (fnNsExp && fnNsUnexp) {
        static ULONG dummy_specs[1030];
        int ok = 0;
        for (int i = 0; i < 1030; i++) {
            if (fnNsExp(3, (WCHAR *)L"/.:/ns1440", &dummy_specs[i]) == RPC_S_OK) ok++;
        }
        CHECK(ok == 1030, "I_RpcNsInterfaceExported(>1024) ok=%d", ok);
        for (int i = 0; i < 1030; i++) fnNsUnexp(3, (WCHAR *)L"/.:/ns1440", &dummy_specs[i]);
    }
}

/* ---- 8. H20-S4-19: webservices_channel caps (>64 MiB quota & >32 policy alts) ---- */
typedef struct { ULONG id; void *value; ULONG valueSize; } T_WS_PROP;
typedef struct { ULONG length; BYTE *bytes; } T_WS_BYTES;
typedef struct { ULONG length; WCHAR *chars; } T_WS_STRING;
typedef struct {
    T_WS_STRING url;
    void *headers;
    void *extensions;
    void *identity;
} T_WS_ENDPOINT_ADDRESS;
typedef struct {
    T_WS_ENDPOINT_ADDRESS address;
    void *policy;
    void *portName;
    void *portNs;
    void *serviceName;
    void *serviceNs;
    void *bindingName;
    void *bindingNs;
    void *portTypeName;
    void *portTypeNs;
} T_WS_METADATA_ENDPOINT;
typedef struct {
    T_WS_METADATA_ENDPOINT *endpoints;
    ULONG endpointCount;
} T_WS_METADATA_ENDPOINTS;

static void test_h20_s4_19_webservices(void)
{
    HMODULE hw = LoadLibraryA("webservices.dll");
    CHECK(hw != NULL, "LoadLibrary(webservices.dll)");
    if (!hw) return;

    typedef HRESULT (WINAPI *pCreateCh)(ULONG, ULONG, const T_WS_PROP *, ULONG, void *, void **, void *);
    typedef HRESULT (WINAPI *pGetChProp)(void *, ULONG, void *, ULONG, void *);
    typedef void (WINAPI *pFreeCh)(void *);
    typedef HRESULT (WINAPI *pCreateMeta)(const T_WS_PROP *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pReadMeta)(void *, void *, void *, void *);
    typedef HRESULT (WINAPI *pGetMetaEps)(void *, T_WS_METADATA_ENDPOINTS *, void *);
    typedef void (WINAPI *pFreeMeta)(void *);
    typedef HRESULT (WINAPI *pCreateRdr)(const T_WS_PROP *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pSetIn)(void *, const void *, const void *, const T_WS_PROP *, ULONG, void *);
    typedef void (WINAPI *pFreeRdr)(void *);
    typedef HRESULT (WINAPI *pGetPolAltCnt)(void *, ULONG *, void *);

    pCreateCh fnCreateCh = (pCreateCh)GetProcAddress(hw, "WsCreateChannel");
    pGetChProp fnGetChProp = (pGetChProp)GetProcAddress(hw, "WsGetChannelProperty");
    pFreeCh fnFreeCh = (pFreeCh)GetProcAddress(hw, "WsFreeChannel");
    pCreateMeta fnCreateMeta = (pCreateMeta)GetProcAddress(hw, "WsCreateMetadata");
    pReadMeta fnReadMeta = (pReadMeta)GetProcAddress(hw, "WsReadMetadata");
    pGetMetaEps fnGetMetaEps = (pGetMetaEps)GetProcAddress(hw, "WsGetMetadataEndpoints");
    pFreeMeta fnFreeMeta = (pFreeMeta)GetProcAddress(hw, "WsFreeMetadata");
    pCreateRdr fnCreateRdr = (pCreateRdr)GetProcAddress(hw, "WsCreateReader");
    pSetIn fnSetIn = (pSetIn)GetProcAddress(hw, "WsSetInput");
    pFreeRdr fnFreeRdr = (pFreeRdr)GetProcAddress(hw, "WsFreeReader");
    pGetPolAltCnt fnGetPolAltCnt = (pGetPolAltCnt)GetProcAddress(hw, "WsGetPolicyAlternativeCount");
    CHECK(fnCreateCh && fnGetChProp && fnFreeCh && fnCreateMeta && fnReadMeta && fnGetMetaEps &&
          fnFreeMeta && fnCreateRdr && fnSetIn && fnFreeRdr && fnGetPolAltCnt, "webservices exports");
    if (!fnCreateCh || !fnGetChProp || !fnFreeCh || !fnCreateMeta || !fnReadMeta || !fnGetMetaEps ||
        !fnFreeMeta || !fnCreateRdr || !fnSetIn || !fnFreeRdr || !fnGetPolAltCnt) return;

    /* 1. Channel MAX_BUFFERED_MESSAGE_SIZE > 64 MiB (80 MiB) */
    ULONG big_quota = 80u * 1024u * 1024u;
    T_WS_PROP cprop = { 0 /* WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE */, &big_quota, sizeof(big_quota) };
    void *ch = NULL;
    HRESULT hr = fnCreateCh(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* HTTP */, &cprop, 1, NULL, &ch, NULL);
    CHECK(hr == S_OK && ch != NULL, "WsCreateChannel(80 MiB) hr=0x%08lx", (unsigned long)hr);
    if (ch) {
        ULONG got_quota = 0;
        hr = fnGetChProp(ch, 0, &got_quota, sizeof(got_quota), NULL);
        CHECK(hr == S_OK && got_quota == big_quota, "WsGetChannelProperty(80 MiB) got=%lu", (unsigned long)got_quota);
        fnFreeCh(ch);
    }

    /* 2. WSDL with 40 distinct policy alternatives (> old kMaxPolAlts=32) */
    /* Build 40 combinations of 4 HTTP auth schemes x 10 security masks -> wait: 5 schemes (Basic,Digest,Ntlm,Negotiate,Anonymous) + TransportBinding/Ssl/Username/Kerberos gives >40 distinct (secMask, httpSchemes) pairs! */
    char *wsdl = (char *)malloc(65536);
    CHECK(wsdl != NULL, "malloc wsdl");
    if (wsdl) {
        int off = sprintf(wsdl,
            "<definitions xmlns='http://schemas.xmlsoap.org/wsdl/' "
            "xmlns:soap='http://schemas.xmlsoap.org/wsdl/soap/' "
            "xmlns:wsp='http://schemas.xmlsoap.org/ws/2004/09/policy' "
            "xmlns:wsu='http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd' "
            "xmlns:sp='http://schemas.xmlsoap.org/ws/2005/07/securitypolicy' "
            "xmlns:http='http://schemas.microsoft.com/ws/06/2004/policy/http' "
            "targetNamespace='http://t.example/'>"
            "<wsp:Policy wsu:Id='P40'><wsp:ExactlyOne>");
        /* 40 distinct combinations: 4 sec flags (bit0=TransportBinding, bit1=UsernameToken, bit2=KerberosToken, bit3=SamlToken) x 3 http auth combos -> 16*3 = 48 >= 40 */
        for (int i = 0; i < 40; i++) {
            int s = i & 15;
            int a = i >> 4;
            off += sprintf(wsdl + off, "<wsp:All>");
            if (s & 1) off += sprintf(wsdl + off, "<sp:HttpsToken/>");
            if (s & 2) off += sprintf(wsdl + off, "<sp:UsernameToken/>");
            if (s & 4) off += sprintf(wsdl + off, "<sp:KerberosToken/>");
            if (s & 8) off += sprintf(wsdl + off, "<sp:IssuedToken/>");
            if (a == 1) off += sprintf(wsdl + off, "<http:BasicAuthentication/>");
            else if (a == 2) off += sprintf(wsdl + off, "<http:NtlmAuthentication/>");
            off += sprintf(wsdl + off, "</wsp:All>");
        }
        off += sprintf(wsdl + off,
            "</wsp:ExactlyOne></wsp:Policy>"
            "<binding name='B' type='T'><wsp:PolicyReference URI='#P40'/></binding>"
            "<service name='S'><port name='P' binding='B'>"
            "<soap:address location='http://127.0.0.1:8080/svc'/></port></service></definitions>");

        void *meta = NULL, *rdr = NULL;
        CHECK(fnCreateMeta(NULL, 0, &meta, NULL) == S_OK && meta, "WsCreateMetadata");
        CHECK(fnCreateRdr(NULL, 0, &rdr, NULL) == S_OK && rdr, "WsCreateReader");
        if (meta && rdr) {
            struct { ULONG encType; ULONG charSet; } enc = { 1 /* TEXT */, 1 /* UTF8 */ };
            struct { ULONG bufType; void *data; ULONG size; } inp = { 1 /* BUFFER */, wsdl, (ULONG)off };
            CHECK(fnSetIn(rdr, &enc, &inp, NULL, 0, NULL) == S_OK, "WsSetInput");
            hr = fnReadMeta(meta, rdr, NULL, NULL);
            CHECK(hr == S_OK, "WsReadMetadata(40 alts) hr=0x%08lx", (unsigned long)hr);
            T_WS_METADATA_ENDPOINTS eps = { NULL, 0 };
            hr = fnGetMetaEps(meta, &eps, NULL);
            CHECK(hr == S_OK && eps.endpointCount == 1 && eps.endpoints[0].policy != NULL,
                  "WsGetMetadataEndpoints hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)eps.endpointCount);
            if (hr == S_OK && eps.endpointCount >= 1 && eps.endpoints[0].policy) {
                ULONG acnt = 0;
                hr = fnGetPolAltCnt(eps.endpoints[0].policy, &acnt, NULL);
                CHECK(hr == S_OK && acnt == 40, "WsGetPolicyAlternativeCount expected 40 got %lu (hr=0x%08lx)",
                      (unsigned long)acnt, (unsigned long)hr);
            }
        }
        if (rdr) fnFreeRdr(rdr);
        if (meta) fnFreeMeta(meta);
        free(wsdl);
    }
}

/* ---- 9. H20-S4-20: wmi.cpp & wbemdisp.cpp artificial WQL caps removed ---- */
static void test_h20_s4_20_wmi_wql(void)
{
    static const CLSID clsid_loc = { 0x4590F811u, 0x1D3Au, 0x11D0u, { 0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    static const IID iid_loc = { 0xDC12A687u, 0x737Fu, 0x11CFu, { 0x88, 0x4Du, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24 } };
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&clsid_loc, NULL, CLSCTX_INPROC_SERVER, &iid_loc, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(WbemLocator) hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    BSTR wql = SysAllocString(L"WQL");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (svc) {
        /* 1. 4200-clause valid AND query (> old MAX_WQL_NODES=4096) -> S_OK + C: row */
        const wchar_t *pfx = L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='C:'";
        const wchar_t *cls = L" AND DeviceID='C:'";
        size_t plen = wcslen(pfx), clen = wcslen(cls);
        WCHAR *qbuf = (WCHAR *)malloc((plen + 4200 * clen + 1) * sizeof(WCHAR));
        CHECK(qbuf != NULL, "malloc 4200-clause WQL");
        if (qbuf) {
            memcpy(qbuf, pfx, plen * sizeof(WCHAR));
            WCHAR *p = qbuf + plen;
            for (int i = 0; i < 4200; i++) { memcpy(p, cls, clen * sizeof(WCHAR)); p += clen; }
            *p = 0;
            BSTR q4200 = SysAllocString(qbuf);
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, q4200, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "ExecQuery(4200-clause) hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL; ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "ExecQuery(4200-clause) Next hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(q4200);
            free(qbuf);
        }

        /* 2. >1M-WCHAR valid WQL query (> old MAX_WQL_CHARS=1M & MAX_WQL_BSTR_CHARS=1M) -> S_OK + C: row */
        const wchar_t *vpfx = L"SELECT * FROM Win32_LogicalDisk WHERE DeviceID='C:' OR Name='";
        size_t vplen = wcslen(vpfx), pad = 1050000u;
        WCHAR *vbuf = (WCHAR *)malloc((vplen + pad + 2) * sizeof(WCHAR));
        CHECK(vbuf != NULL, "malloc >1M WQL");
        if (vbuf) {
            memcpy(vbuf, vpfx, vplen * sizeof(WCHAR));
            for (size_t i = 0; i < pad; i++) vbuf[vplen + i] = L'A';
            vbuf[vplen + pad] = L'\'';
            vbuf[vplen + pad + 1] = 0;
            BSTR q1m = SysAllocString(vbuf);
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, wql, q1m, 0, NULL, &en);
            CHECK(hr == S_OK && en != NULL, "ExecQuery(>1M WQL) hr=0x%08lx", (unsigned long)hr);
            if (en) {
                IWbemClassObject *row = NULL; ULONG got = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &row, &got);
                CHECK(hr == S_OK && got == 1 && row != NULL, "ExecQuery(>1M WQL) Next hr=0x%08lx got=%lu",
                      (unsigned long)hr, (unsigned long)got);
                if (row) IWbemClassObject_Release(row);
                IEnumWbemClassObject_Release(en);
            }

            /* Also verify wbemdisp ISWbemServices::ExecQuery on >1M WQL */
            static const CLSID clsid_swloc = { 0x76A64158u, 0xCB41u, 0x11D1u, { 0x8B, 0x02, 0x00, 0x60, 0x08, 0x06, 0xD9, 0xB6 } };
            IDispatch *swloc = NULL;
            if (CoCreateInstance(&clsid_swloc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&swloc) == S_OK && swloc) {
                LPOLESTR n_conn = (LPOLESTR)L"ConnectServer";
                DISPID id_conn = 0;
                if (IDispatch_GetIDsOfNames(swloc, &IID_NULL, &n_conn, 1, 0, &id_conn) == S_OK) {
                    VARIANT args[2]; VariantInit(&args[0]); VariantInit(&args[1]);
                    args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"ROOT\\CIMV2");
                    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L".");
                    DISPPARAMS dp = { args, NULL, 2, 0 };
                    VARIANT rsvc; VariantInit(&rsvc);
                    if (IDispatch_Invoke(swloc, id_conn, &IID_NULL, 0, DISPATCH_METHOD, &dp, &rsvc, NULL, NULL) == S_OK &&
                        rsvc.vt == VT_DISPATCH && rsvc.pdispVal) {
                        LPOLESTR n_eq = (LPOLESTR)L"ExecQuery";
                        DISPID id_eq = 0;
                        if (IDispatch_GetIDsOfNames(rsvc.pdispVal, &IID_NULL, &n_eq, 1, 0, &id_eq) == S_OK) {
                            VARIANT qarg; VariantInit(&qarg);
                            qarg.vt = VT_BSTR; qarg.bstrVal = q1m;
                            DISPPARAMS qdp = { &qarg, NULL, 1, 0 };
                            VARIANT rset; VariantInit(&rset);
                            hr = IDispatch_Invoke(rsvc.pdispVal, id_eq, &IID_NULL, 0, DISPATCH_METHOD, &qdp, &rset, NULL, NULL);
                            CHECK(hr == S_OK && rset.vt == VT_DISPATCH && rset.pdispVal != NULL,
                                  "ISWbemServices::Invoke(ExecQuery >1M) hr=0x%08lx", (unsigned long)hr);
                            VariantClear(&rset);
                        }
                    }
                    VariantClear(&rsvc);
                    VariantClear(&args[0]); VariantClear(&args[1]);
                }
                IDispatch_Release(swloc);
            }
            SysFreeString(q1m);
            free(vbuf);
        }
        IWbemServices_Release(svc);
    }
    SysFreeString(wql);
    SysFreeString(ns);
    IWbemLocator_Release(loc);
}

/* ---- 10. H20-S4-22: jsproxy locale-independent numeric parsing ---- */
static void test_h20_s4_22_jsproxy(void)
{
    HMODULE hj = LoadLibraryA("jsproxy.dll");
    CHECK(hj != NULL, "LoadLibrary(jsproxy.dll)");
    if (!hj) return;
    typedef BOOL (WINAPI *pInit)(DWORD, LPSTR, LPSTR, void *, DWORD_PTR);
    typedef BOOL (WINAPI *pGet)(LPCSTR, DWORD, LPCSTR, DWORD, LPSTR *, LPDWORD);
    typedef BOOL (WINAPI *pDeinit)(LPSTR, DWORD);
    pInit fnInit = (pInit)GetProcAddress(hj, "InternetInitializeAutoProxyDllEx");
    pGet fnGet = (pGet)GetProcAddress(hj, "InternetGetProxyInfoEx");
    pDeinit fnDeinit = (pDeinit)GetProcAddress(hj, "InternetDeInitializeAutoProxyDllEx");
    CHECK(fnInit && fnGet && fnDeinit, "jsproxy exports");
    if (!fnInit || !fnGet || !fnDeinit) return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "pac", 0, path);
    const char *pac =
        "function FindProxyForURL(url, host) {\n"
        "  var a = \"1.5\" - 0;\n"
        "  var b = 2.25;\n"
        "  if (a > 1.4 && a < 1.6 && (a + b) > 3.7 && (a + b) < 3.8) return \"PROXY 10.0.0.1:8080\";\n"
        "  return \"DIRECT\";\n"
        "}\n";
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, pac, (DWORD)strlen(pac), &wr, NULL), "write pac");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    CHECK(fnInit(0, path, NULL, NULL, 0), "InternetInitializeAutoProxyDll");
    LPSTR out = NULL;
    DWORD out_len = 0;
    BOOL ok = fnGet("http://example.com/", 19, "example.com", 11, &out, &out_len);
    CHECK(ok && out && strcmp(out, "PROXY 10.0.0.1:8080") == 0,
          "jsproxy FindProxyForURL float parse ok=%d out=%s", (int)ok, out ? out : "(null)");
    if (out) GlobalFree(out);
    fnDeinit(NULL, 0);
    DeleteFileA(path);
}

int main(void)
{
    g_noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noacc && g_ro, "VirtualAlloc guard pages");
    if (!g_noacc || !g_ro) return 1;

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    test_s125_open_22_regexp();
    test_h20_s4_08_propsys();
    test_h20_s4_13_opcservices();
    test_h20_s4_14_oleloadpicturepath();
    test_h20_s4_16_ole32_ext();
    test_h20_s4_17_stream_seek();
    test_h20_s4_18_rpcrt4_caps();
    test_h20_s4_19_webservices();
    test_h20_s4_20_wmi_wql();
    test_h20_s4_22_jsproxy();
    CoUninitialize();

    VirtualFree(g_noacc, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_S125_W3B_S4A_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S125_W3B_S4A_1440 OK\n");
    return 0;
}
