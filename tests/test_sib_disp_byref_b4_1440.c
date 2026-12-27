/*
 * Regression tests for SIB-DISP-BYREF Batch 4 (excluding richedit.cpp):
 *   - SIB-DISP-BYREF-4  (hnetcfg.cpp: FwRule::Invoke VT_BYREF unwrapping)
 *   - SIB-DISP-BYREF-9  (p123_com_classes.cpp: SharedPropertyGroup[Manager] [out] VT_BYREF|VT_VARIANT)
 *   - SIB-DISP-BYREF-11 (dshow_render.cpp: VideoWindowImpl ds_disp_get_ptr_arg 64-bit VT_BYREF)
 *   - SIB-DISP-BYREF-12 (shell_ext.cpp: StdAccessible::is_self & Invoke VT_BYREF|VT_VARIANT/VT_I4)
 *   - SIB-DISP-BYREF-13 (taskschd.cpp: var_str & TaskFolder::register_tree VT_BYREF|VT_VARIANT)
 *   - SIB-DISP-BYREF-14 (p2_web_ifaces.cpp: VBSAXXMLReaderObj::Invoke VT_BYREF|VT_DISPATCH/VT_UNKNOWN)
 *   - SIB-DISP-BYREF-15 (p123_com_classes.cpp: is_optional_missing VT_BYREF|VT_VARIANT unwrap)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kCLSID_NetFwRule =
    { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4 } };
static const GUID kCLSID_SharedPropMgr =
    { 0x2A005C11, 0xA5DE, 0x11CF, { 0x9E, 0x66, 0x00, 0xAA, 0x00, 0xA3, 0xF4, 0x64 } };
static const GUID kCLSID_XMLDocument =
    { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C, 0x10, 0x00, 0xC0, 0x4F, 0xC9, 0x9C, 0x8E } };
static const GUID kIID_IXMLDocument =
    { 0xF52E2B61, 0x18A1, 0x11D1, { 0xB1, 0x05, 0x00, 0x80, 0x5F, 0x49, 0x91, 0x6B } };
static const GUID kCLSID_VideoRenderer =
    { 0x70e102b0, 0x5556, 0x11ce, { 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kIID_IVideoWindow =
    { 0x56a868b4, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_TaskScheduler =
    { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
static const GUID kIID_ITaskService =
    { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
static const GUID kCLSID_SAXXMLReader60 =
    { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const GUID kIID_IVBSAXXMLReader =
    { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7, 0x28, 0x45, 0x31, 0xAF, 0x74, 0x94, 0x5F } };

/* ---- 1. SIB-DISP-BYREF-4: hnetcfg.cpp FwRule::Invoke ---- */
static void test_hnetcfg_byref(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "CoCreateInstance(NetFwRule) hr=%#lx", (unsigned long)hr);
    if (!disp) return;

    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp;
    VARIANT inner, arg, res;

    /* Put Name (1) via VT_BYREF|VT_VARIANT -> VT_BSTR */
    VariantInit(&inner);
    inner.vt = VT_BSTR;
    inner.bstrVal = SysAllocString(L"ByRefRuleName");
    VariantInit(&arg);
    arg.vt = VT_BYREF | VT_VARIANT;
    arg.pvarVal = &inner;
    memset(&dp, 0, sizeof(dp));
    dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Name VT_BYREF|VT_VARIANT hr=%#lx", (unsigned long)hr);
    VariantClear(&inner);

    /* Get Name (1) back */
    memset(&dp, 0, sizeof(dp));
    VariantInit(&res);
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"ByRefRuleName") == 0,
          "NetFwRule get Name hr=%#lx vt=%u", (unsigned long)hr, res.vt);
    VariantClear(&res);

    /* Put Description (2) via VT_BYREF|VT_BSTR */
    BSTR desc = SysAllocString(L"ByRefDesc");
    VariantInit(&arg);
    arg.vt = VT_BYREF | VT_BSTR;
    arg.pbstrVal = &desc;
    memset(&dp, 0, sizeof(dp));
    dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
    hr = IDispatch_Invoke(disp, 2, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Description VT_BYREF|VT_BSTR hr=%#lx", (unsigned long)hr);
    SysFreeString(desc);

    memset(&dp, 0, sizeof(dp));
    VariantInit(&res);
    hr = IDispatch_Invoke(disp, 2, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"ByRefDesc") == 0,
          "NetFwRule get Description hr=%#lx vt=%u", (unsigned long)hr, res.vt);
    VariantClear(&res);

    /* Put Protocol (5) via VT_BYREF|VT_VARIANT -> VT_I4, then VT_BYREF|VT_I4 */
    VariantInit(&inner); inner.vt = VT_I4; inner.lVal = 6;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &inner;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg;
    hr = IDispatch_Invoke(disp, 5, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Protocol VT_BYREF|VT_VARIANT hr=%#lx", (unsigned long)hr);

    LONG proto = 17;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_I4; arg.plVal = &proto;
    hr = IDispatch_Invoke(disp, 5, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Protocol VT_BYREF|VT_I4 hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp));
    VariantInit(&res);
    hr = IDispatch_Invoke(disp, 5, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 17,
          "NetFwRule get Protocol hr=%#lx vt=%u l=%ld", (unsigned long)hr, res.vt, (long)res.lVal);
    VariantClear(&res);

    /* Put LocalPorts (6) via VT_BYREF|VT_VARIANT -> VT_BSTR */
    VariantInit(&inner); inner.vt = VT_BSTR; inner.bstrVal = SysAllocString(L"8080");
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &inner;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg;
    hr = IDispatch_Invoke(disp, 6, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put LocalPorts VT_BYREF|VT_VARIANT hr=%#lx", (unsigned long)hr);
    VariantClear(&inner);

    /* Put Enabled (14) via VT_BYREF|VT_VARIANT -> VT_BOOL and VT_BYREF|VT_BOOL */
    VariantInit(&inner); inner.vt = VT_BOOL; inner.boolVal = VARIANT_TRUE;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &inner;
    hr = IDispatch_Invoke(disp, 14, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Enabled VT_BYREF|VT_VARIANT hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp)); VariantInit(&res);
    hr = IDispatch_Invoke(disp, 14, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE,
          "NetFwRule get Enabled(true) hr=%#lx vt=%u b=%d", (unsigned long)hr, res.vt, res.boolVal);
    VariantClear(&res);

    VARIANT_BOOL bfalse = VARIANT_FALSE;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_BOOL; arg.pboolVal = &bfalse;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg;
    hr = IDispatch_Invoke(disp, 14, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Enabled VT_BYREF|VT_BOOL hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp)); VariantInit(&res);
    hr = IDispatch_Invoke(disp, 14, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_FALSE,
          "NetFwRule get Enabled(false) hr=%#lx vt=%u b=%d", (unsigned long)hr, res.vt, res.boolVal);
    VariantClear(&res);

    /* Put Interfaces (12) via VT_BYREF|VT_VARIANT -> VT_EMPTY */
    VariantInit(&inner); inner.vt = VT_EMPTY;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &inner;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg;
    hr = IDispatch_Invoke(disp, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "NetFwRule put Interfaces VT_BYREF|VT_VARIANT(EMPTY) hr=%#lx", (unsigned long)hr);

    /* Negative/safety checks: NULL/unmapped/nested byref must fail cleanly without crashing */
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = NULL;
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "NetFwRule put Name NULL pvarVal should fail hr=%#lx", (unsigned long)hr);

    arg.pvarVal = (VARIANT *)(uintptr_t)0x1000;
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "NetFwRule put Name unmapped pvarVal should fail hr=%#lx", (unsigned long)hr);

    VariantInit(&inner); inner.vt = VT_BYREF | VT_VARIANT; inner.pvarVal = &inner;
    arg.pvarVal = &inner;
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "NetFwRule put Name cyclic VT_BYREF|VT_VARIANT should fail hr=%#lx", (unsigned long)hr);

    VariantInit(&arg); arg.vt = VT_BYREF | VT_BSTR; arg.pbstrVal = (BSTR *)(uintptr_t)0x1000;
    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "NetFwRule put Name unmapped pbstrVal should fail hr=%#lx", (unsigned long)hr);

    hr = IDispatch_Invoke(disp, 1, &IID_NULL, 0, DISPATCH_PROPERTYPUT, (DISPPARAMS *)(uintptr_t)0x1000, NULL, NULL, NULL);
    CHECK(FAILED(hr), "NetFwRule put Name unmapped dp should fail hr=%#lx", (unsigned long)hr);

    IDispatch_Release(disp);
}

/* ---- 2. SIB-DISP-BYREF-9: p123_com_classes.cpp SharedPropertyGroup[Manager] ---- */
static void test_shared_prop_out_byref(void)
{
    IDispatch *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SharedPropMgr, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDispatch, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(SharedPropertyGroupManager) hr=%#lx", (unsigned long)hr);
    if (!mgr) return;

    /* CreatePropertyGroup(name, iso, rel, byref-variant exists) */
    VARIANT args[4], exists, res;
    VariantInit(&exists);
    memset(args, 0, sizeof(args));
    args[3].vt = VT_BSTR; args[3].bstrVal = SysAllocString(L"SibDispByrefGrp1440");
    args[2].vt = VT_I4; args[2].lVal = 0;
    args[1].vt = VT_I4; args[1].lVal = 0;
    args[0].vt = VT_BYREF | VT_VARIANT; args[0].pvarVal = &exists;
    DISPPARAMS dp = { args, NULL, 4, 0 };
    VariantInit(&res);
    hr = IDispatch_Invoke(mgr, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
          "CreatePropertyGroup #1 hr=%#lx vt=%u", (unsigned long)hr, res.vt);
    CHECK(exists.vt == VT_BOOL && exists.boolVal == VARIANT_FALSE,
          "CreatePropertyGroup #1 exists vt=%u val=%d (expected VT_BOOL FALSE)", exists.vt, exists.boolVal);

    IDispatch *grp = (res.vt == VT_DISPATCH) ? res.pdispVal : NULL;
    if (grp) IDispatch_AddRef(grp);
    VariantClear(&res);

    /* Second call: reuse `exists` holding a BSTR to verify old value is cleared & overwritten */
    VariantClear(&exists);
    exists.vt = VT_BSTR;
    exists.bstrVal = SysAllocString(L"old_value_to_clear");
    VariantInit(&res);
    hr = IDispatch_Invoke(mgr, 1, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK, "CreatePropertyGroup #2 hr=%#lx", (unsigned long)hr);
    CHECK(exists.vt == VT_BOOL && exists.boolVal == VARIANT_TRUE,
          "CreatePropertyGroup #2 exists vt=%u val=%d (expected VT_BOOL TRUE)", exists.vt, exists.boolVal);
    VariantClear(&res);
    VariantClear(&exists);
    SysFreeString(args[3].bstrVal);

    if (grp) {
        /* CreateProperty (dispid 3): first creates (FALSE), second finds existing (TRUE) */
        VARIANT pargs[2];
        memset(pargs, 0, sizeof(pargs));
        pargs[1].vt = VT_BSTR; pargs[1].bstrVal = SysAllocString(L"propKey");
        pargs[0].vt = VT_BYREF | VT_VARIANT; pargs[0].pvarVal = &exists;
        DISPPARAMS pdp = { pargs, NULL, 2, 0 };

        VariantInit(&exists);
        VariantInit(&res);
        hr = IDispatch_Invoke(grp, 3, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
        CHECK(hr == S_OK && exists.vt == VT_BOOL && exists.boolVal == VARIANT_FALSE,
              "CreateProperty #1 hr=%#lx vt=%u val=%d", (unsigned long)hr, exists.vt, exists.boolVal);
        VariantClear(&res);

        VariantInit(&res);
        hr = IDispatch_Invoke(grp, 3, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
        CHECK(hr == S_OK && exists.vt == VT_BOOL && exists.boolVal == VARIANT_TRUE,
              "CreateProperty #2 hr=%#lx vt=%u val=%d", (unsigned long)hr, exists.vt, exists.boolVal);
        VariantClear(&res);
        SysFreeString(pargs[1].bstrVal);

        /* CreatePropertyByPosition (dispid 1): first creates (FALSE), second finds existing (TRUE) */
        VariantInit(&exists);
        pargs[1].vt = VT_I4; pargs[1].lVal = 42;
        VariantInit(&res);
        hr = IDispatch_Invoke(grp, 1, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
        CHECK(hr == S_OK && exists.vt == VT_BOOL && exists.boolVal == VARIANT_FALSE,
              "CreatePropertyByPosition #1 hr=%#lx vt=%u val=%d", (unsigned long)hr, exists.vt, exists.boolVal);
        VariantClear(&res);

        VariantInit(&res);
        hr = IDispatch_Invoke(grp, 1, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
        CHECK(hr == S_OK && exists.vt == VT_BOOL && exists.boolVal == VARIANT_TRUE,
              "CreatePropertyByPosition #2 hr=%#lx vt=%u val=%d", (unsigned long)hr, exists.vt, exists.boolVal);
        VariantClear(&res);

        /* VT_BYREF|VT_BOOL still works */
        VARIANT_BOOL vb = VARIANT_FALSE;
        pargs[0].vt = VT_BYREF | VT_BOOL; pargs[0].pboolVal = &vb;
        VariantInit(&res);
        hr = IDispatch_Invoke(grp, 1, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
        CHECK(hr == S_OK && vb == VARIANT_TRUE,
              "CreatePropertyByPosition VT_BYREF|VT_BOOL hr=%#lx vb=%d", (unsigned long)hr, vb);
        VariantClear(&res);

        /* Read-only out VARIANT must not crash */
        VARIANT *ro = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro) {
            DWORD oldp = 0;
            VariantInit(ro);
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            pargs[0].vt = VT_BYREF | VT_VARIANT; pargs[0].pvarVal = ro;
            VariantInit(&res);
            hr = IDispatch_Invoke(grp, 1, &IID_NULL, 0, DISPATCH_METHOD, &pdp, &res, NULL, NULL);
            CHECK(hr == S_OK, "CreatePropertyByPosition RO pvarVal did not crash hr=%#lx", (unsigned long)hr);
            VariantClear(&res);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        IDispatch_Release(grp);
    }

    IDispatch_Release(mgr);
}

/* ---- 3. SIB-DISP-BYREF-15: p123_com_classes.cpp is_optional_missing ---- */
typedef struct IXmlElemCol_ IXmlElemCol_;
typedef struct IXmlElem_ IXmlElem_;
typedef struct IXmlDoc_ IXmlDoc_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlElemCol_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlElemCol_ *);
    ULONG (WINAPI *Release)(IXmlElemCol_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXmlElemCol_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXmlElemCol_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXmlElemCol_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXmlElemCol_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_length)(IXmlElemCol_ *, LONG);
    HRESULT (WINAPI *get_length)(IXmlElemCol_ *, LONG *);
    HRESULT (WINAPI *get__newEnum)(IXmlElemCol_ *, IUnknown **);
    HRESULT (WINAPI *item)(IXmlElemCol_ *, VARIANT, VARIANT, IDispatch **);
} IXmlElemColVtbl_;
struct IXmlElemCol_ { const IXmlElemColVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlElem_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlElem_ *);
    ULONG (WINAPI *Release)(IXmlElem_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXmlElem_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXmlElem_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXmlElem_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXmlElem_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXmlElem_ *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXmlElem_ *, BSTR);
    HRESULT (WINAPI *get_parent)(IXmlElem_ *, IXmlElem_ **);
    HRESULT (WINAPI *setAttribute)(IXmlElem_ *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXmlElem_ *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXmlElem_ *, BSTR);
    HRESULT (WINAPI *get_children)(IXmlElem_ *, IXmlElemCol_ **);
    HRESULT (WINAPI *get_type)(IXmlElem_ *, LONG *);
    HRESULT (WINAPI *get_text)(IXmlElem_ *, BSTR *);
} IXmlElemVtbl_;
struct IXmlElem_ { const IXmlElemVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXmlDoc_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXmlDoc_ *);
    ULONG (WINAPI *Release)(IXmlDoc_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXmlDoc_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXmlDoc_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IXmlDoc_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXmlDoc_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXmlDoc_ *, IXmlElem_ **);
} IXmlDocVtbl_;
struct IXmlDoc_ { const IXmlDocVtbl_ *lpVtbl; };

static void test_xml_optional_missing_byref(void)
{
    IXmlDoc_ *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IXMLDocument, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(XMLDocument) hr=%#lx", (unsigned long)hr);
    if (!doc) return;

    IPersistStreamInit *psi = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "XMLDocument QI IPersistStreamInit hr=%#lx", (unsigned long)hr);
    if (psi) {
        static const char kXml[] = "<root><item>first</item><item>second</item></root>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(kXml) - 1);
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, kXml, sizeof(kXml) - 1);
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                hr = IPersistStreamInit_Load(psi, stm);
                CHECK(hr == S_OK, "XMLDocument Load hr=%#lx", (unsigned long)hr);
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    IXmlElem_ *root = NULL;
    hr = doc->lpVtbl->get_root(doc, &root);
    CHECK(hr == S_OK && root != NULL, "XMLDocument get_root hr=%#lx", (unsigned long)hr);
    if (root) {
        IXmlElemCol_ *col = NULL;
        hr = root->lpVtbl->get_children(root, &col);
        CHECK(hr == S_OK && col != NULL, "XMLElement get_children hr=%#lx", (unsigned long)hr);
        if (col) {
            VARIANT v1, v2, inner;
            IDispatch *item_disp = NULL;

            VariantInit(&v1); v1.vt = VT_BSTR; v1.bstrVal = SysAllocString(L"item");

            /* var2 = VT_BYREF|VT_VARIANT -> VT_ERROR(DISP_E_PARAMNOTFOUND) */
            VariantInit(&inner); inner.vt = VT_ERROR; inner.scode = DISP_E_PARAMNOTFOUND;
            VariantInit(&v2); v2.vt = VT_BYREF | VT_VARIANT; v2.pvarVal = &inner;
            hr = col->lpVtbl->item(col, v1, v2, &item_disp);
            CHECK(hr == S_OK && item_disp != NULL,
                  "XmlElemCollection::item(byref PARAMNOTFOUND) hr=%#lx", (unsigned long)hr);
            if (item_disp) IDispatch_Release(item_disp);

            /* var2 = VT_BYREF|VT_VARIANT -> VT_EMPTY */
            item_disp = NULL;
            VariantInit(&inner); inner.vt = VT_EMPTY;
            hr = col->lpVtbl->item(col, v1, v2, &item_disp);
            CHECK(hr == S_OK && item_disp != NULL,
                  "XmlElemCollection::item(byref EMPTY) hr=%#lx", (unsigned long)hr);
            if (item_disp) IDispatch_Release(item_disp);

            /* var2 = VT_BYREF|VT_ERROR -> DISP_E_PARAMNOTFOUND */
            item_disp = NULL;
            SCODE sc = DISP_E_PARAMNOTFOUND;
            VariantInit(&v2); v2.vt = VT_BYREF | VT_ERROR; v2.pscode = &sc;
            hr = col->lpVtbl->item(col, v1, v2, &item_disp);
            CHECK(hr == S_OK && item_disp != NULL,
                  "XmlElemCollection::item(VT_BYREF|VT_ERROR PARAMNOTFOUND) hr=%#lx", (unsigned long)hr);
            if (item_disp) IDispatch_Release(item_disp);

            /* var2 = VT_BYREF|VT_VARIANT -> VT_I4(1) returns second match */
            item_disp = NULL;
            VariantInit(&inner); inner.vt = VT_I4; inner.lVal = 1;
            VariantInit(&v2); v2.vt = VT_BYREF | VT_VARIANT; v2.pvarVal = &inner;
            hr = col->lpVtbl->item(col, v1, v2, &item_disp);
            CHECK(hr == S_OK && item_disp != NULL,
                  "XmlElemCollection::item(byref index 1) hr=%#lx", (unsigned long)hr);
            if (item_disp) IDispatch_Release(item_disp);

            /* Negative: unmapped pvarVal must return E_INVALIDARG without crashing */
            item_disp = NULL;
            v2.pvarVal = (VARIANT *)(uintptr_t)0x1000;
            hr = col->lpVtbl->item(col, v1, v2, &item_disp);
            CHECK(hr == E_INVALIDARG && item_disp == NULL,
                  "XmlElemCollection::item(unmapped pvarVal) hr=%#lx", (unsigned long)hr);

            SysFreeString(v1.bstrVal);
            col->lpVtbl->Release(col);
        }
        root->lpVtbl->Release(root);
    }
    doc->lpVtbl->Release(doc);
}

/* ---- 4. SIB-DISP-BYREF-11: dshow_render.cpp ds_disp_get_ptr_arg ---- */
static void test_dshow_ptr_arg_byref(void)
{
    IDispatch *vw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IVideoWindow, (void **)&vw);
    CHECK(hr == S_OK && vw != NULL, "CoCreateInstance(VideoRenderer, IVideoWindow) hr=%#lx", (unsigned long)hr);
    if (!vw) return;

    /* NotifyOwnerMessage (dispid 17): args (hwnd, msg, wparam, lparam) -> reversed in rgvarg */
    VARIANT args[4];
    DISPPARAMS dp = { args, NULL, 4, 0 };

    /* 32-bit byref works on both x64 and i386 */
    LONG h32 = 0x1234, m32 = 0x0400, w32 = 0x5678, l32 = 0x9ABC;
    VARIANT vi_h, vi_w, vi_l;
    VariantInit(&vi_h); vi_h.vt = VT_I4; vi_h.lVal = h32;
    VariantInit(&vi_w); vi_w.vt = VT_I4; vi_w.lVal = w32;
    VariantInit(&vi_l); vi_l.vt = VT_I4; vi_l.lVal = l32;
    memset(args, 0, sizeof(args));
    args[3].vt = VT_BYREF | VT_VARIANT; args[3].pvarVal = &vi_h;
    args[2].vt = VT_BYREF | VT_I4;      args[2].plVal = &m32;
    args[1].vt = VT_BYREF | VT_VARIANT; args[1].pvarVal = &vi_w;
    args[0].vt = VT_BYREF | VT_VARIANT; args[0].pvarVal = &vi_l;
    hr = IDispatch_Invoke(vw, 17, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "IVideoWindow NotifyOwnerMessage 32-bit byref hr=%#lx", (unsigned long)hr);

#if defined(_WIN64)
    /* x64: >32-bit values via VT_BYREF|VT_I8 and VT_BYREF|VT_VARIANT->VT_I8 must not overflow! */
    LONGLONG big_h = 0x0000000112345678LL;
    LONGLONG big_w = 0x0000000223456789LL;
    LONGLONG big_l = 0x000000033456789ALL;
    VARIANT big_vw, big_vl;
    VariantInit(&big_vw); big_vw.vt = VT_I8; big_vw.llVal = big_w;
    VariantInit(&big_vl); big_vl.vt = VT_I8; big_vl.llVal = big_l;
    memset(args, 0, sizeof(args));
    args[3].vt = VT_BYREF | VT_I8;      args[3].pllVal = &big_h;
    args[2].vt = VT_I4;                 args[2].lVal = 0x0400;
    args[1].vt = VT_BYREF | VT_VARIANT; args[1].pvarVal = &big_vw;
    args[0].vt = VT_BYREF | VT_VARIANT; args[0].pvarVal = &big_vl;
    hr = IDispatch_Invoke(vw, 17, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "IVideoWindow NotifyOwnerMessage x64 >32-bit VT_BYREF|VT_I8/VARIANT hr=%#lx", (unsigned long)hr);

    /* put_Owner (dispid 12) with >32-bit VT_BYREF|VT_I8: must parse arg cleanly (VFW_E_NOT_CONNECTED, not DISP_E_TYPEMISMATCH) */
    VARIANT a1;
    VariantInit(&a1); a1.vt = VT_BYREF | VT_I8; a1.pllVal = &big_h;
    DISPPARAMS dp1 = { &a1, NULL, 1, 0 };
    hr = IDispatch_Invoke(vw, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp1, NULL, NULL, NULL);
    CHECK(hr != DISP_E_TYPEMISMATCH, "IVideoWindow put_Owner x64 >32-bit VT_BYREF|VT_I8 hr=%#lx", (unsigned long)hr);

    a1.vt = VT_BYREF | VT_VARIANT; a1.pvarVal = &big_vw;
    hr = IDispatch_Invoke(vw, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp1, NULL, NULL, NULL);
    CHECK(hr != DISP_E_TYPEMISMATCH, "IVideoWindow put_Owner x64 >32-bit VT_BYREF|VT_VARIANT hr=%#lx", (unsigned long)hr);
#endif

    /* Negative: bad byref pointer must return DISP_E_TYPEMISMATCH without crashing */
    VARIANT bad;
    VariantInit(&bad); bad.vt = VT_BYREF | VT_VARIANT; bad.pvarVal = (VARIANT *)(uintptr_t)0x1000;
    DISPPARAMS dpb = { &bad, NULL, 1, 0 };
    hr = IDispatch_Invoke(vw, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpb, NULL, NULL, NULL);
    CHECK(hr == DISP_E_TYPEMISMATCH, "IVideoWindow put_Owner unmapped pvarVal hr=%#lx", (unsigned long)hr);

    IDispatch_Release(vw);
}

/* ---- 5. SIB-DISP-BYREF-12: shell_ext.cpp StdAccessible::Invoke & is_self ---- */
static void test_oleacc_byref(void)
{
    HMODULE hoa = LoadLibraryA("oleacc.dll");
    CHECK(hoa != NULL, "LoadLibraryA(oleacc.dll)");
    if (!hoa) return;
    typedef HRESULT (WINAPI *csao_t)(HWND, LONG, REFIID, void **);
    csao_t pCsao = (csao_t)(void *)GetProcAddress(hoa, "CreateStdAccessibleObject");
    CHECK(pCsao != NULL, "GetProcAddress(CreateStdAccessibleObject)");
    if (!pCsao) { FreeLibrary(hoa); return; }

    HWND hw = CreateWindowExW(0, L"EDIT", L"InitAccVal", WS_POPUP, 0, 0, 120, 30,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW(EDIT)");
    if (!hw) { FreeLibrary(hoa); return; }

    IDispatch *acc = NULL;
    HRESULT hr = pCsao(hw, -4 /* OBJID_CLIENT */, &IID_IDispatch, (void **)&acc);
    CHECK(hr == S_OK && acc != NULL, "CreateStdAccessibleObject(EDIT) hr=%#lx", (unsigned long)hr);
    if (acc) {
        VARIANT inner_child, arg_child, res;
        DISPPARAMS dp;

        /* get accValue (-5004) with varChild = VT_BYREF|VT_VARIANT -> VT_I4(0) */
        VariantInit(&inner_child); inner_child.vt = VT_I4; inner_child.lVal = 0;
        VariantInit(&arg_child); arg_child.vt = VT_BYREF | VT_VARIANT; arg_child.pvarVal = &inner_child;
        memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg_child;
        VariantInit(&res);
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"InitAccVal") == 0,
              "IAccessible get accValue(VT_BYREF|VT_VARIANT) hr=%#lx vt=%u", (unsigned long)hr, res.vt);
        VariantClear(&res);

        /* get accValue (-5004) with varChild = VT_BYREF|VT_I4 -> 0 */
        LONG c0 = 0;
        VariantInit(&arg_child); arg_child.vt = VT_BYREF | VT_I4; arg_child.plVal = &c0;
        VariantInit(&res);
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"InitAccVal") == 0,
              "IAccessible get accValue(VT_BYREF|VT_I4) hr=%#lx vt=%u", (unsigned long)hr, res.vt);
        VariantClear(&res);

        /* put accValue (-5004) with both val and child as VT_BYREF|VT_VARIANT */
        VARIANT inner_val;
        VariantInit(&inner_val); inner_val.vt = VT_BSTR; inner_val.bstrVal = SysAllocString(L"UpdatedByRef");
        VARIANT put_args[2];
        memset(put_args, 0, sizeof(put_args));
        put_args[0].vt = VT_BYREF | VT_VARIANT; put_args[0].pvarVal = &inner_val;
        put_args[1].vt = VT_BYREF | VT_VARIANT; put_args[1].pvarVal = &inner_child;
        DISPID put_id = DISPID_PROPERTYPUT;
        DISPPARAMS pdp = { put_args, &put_id, 2, 1 };
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL);
        CHECK(hr == S_OK, "IAccessible put accValue(VT_BYREF|VT_VARIANT) hr=%#lx", (unsigned long)hr);
        VariantClear(&inner_val);

        /* Verify updated value */
        VariantInit(&arg_child); arg_child.vt = VT_BYREF | VT_VARIANT; arg_child.pvarVal = &inner_child;
        memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg_child;
        VariantInit(&res);
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"UpdatedByRef") == 0,
              "IAccessible get accValue after put hr=%#lx vt=%u", (unsigned long)hr, res.vt);
        VariantClear(&res);

        /* put accValue with VT_BYREF|VT_VARIANT -> VT_BYREF|VT_BSTR */
        BSTR b2 = SysAllocString(L"NestedByRefBstr");
        VariantInit(&inner_val); inner_val.vt = VT_BYREF | VT_BSTR; inner_val.pbstrVal = &b2;
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL);
        CHECK(hr == S_OK, "IAccessible put accValue(VT_BYREF|VT_VARIANT->VT_BYREF|VT_BSTR) hr=%#lx", (unsigned long)hr);
        SysFreeString(b2);

        VariantInit(&res);
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"NestedByRefBstr") == 0,
              "IAccessible get accValue after nested byref hr=%#lx", (unsigned long)hr);
        VariantClear(&res);

        /* Negative: NULL/unmapped/nested VT_BYREF|VT_VARIANT */
        put_args[0].pvarVal = (VARIANT *)(uintptr_t)0x1000;
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "IAccessible put accValue unmapped pvarVal hr=%#lx", (unsigned long)hr);

        arg_child.pvarVal = (VARIANT *)(uintptr_t)0x1000;
        VariantInit(&res);
        hr = IDispatch_Invoke(acc, -5004, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "IAccessible get accValue unmapped child pvarVal hr=%#lx", (unsigned long)hr);

        IDispatch_Release(acc);
    }

    DestroyWindow(hw);
    FreeLibrary(hoa);
}

/* ---- 6. SIB-DISP-BYREF-13: taskschd.cpp var_str & TaskFolder::register_tree ---- */
typedef struct ITaskFolder_ ITaskFolder_;
typedef struct ITaskSvc_ ITaskSvc_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskFolder_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ITaskFolder_ *);
    ULONG (WINAPI *Release)(ITaskFolder_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskFolder_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskFolder_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskFolder_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskFolder_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(ITaskFolder_ *, BSTR *);
    HRESULT (WINAPI *get_Path)(ITaskFolder_ *, BSTR *);
    HRESULT (WINAPI *GetFolder)(ITaskFolder_ *, BSTR, ITaskFolder_ **);
    HRESULT (WINAPI *GetFolders)(ITaskFolder_ *, LONG, void **);
    HRESULT (WINAPI *CreateFolder)(ITaskFolder_ *, BSTR, VARIANT, ITaskFolder_ **);
    HRESULT (WINAPI *DeleteFolder)(ITaskFolder_ *, BSTR, LONG);
    HRESULT (WINAPI *GetTask)(ITaskFolder_ *, BSTR, void **);
    HRESULT (WINAPI *GetTasks)(ITaskFolder_ *, LONG, void **);
    HRESULT (WINAPI *DeleteTask)(ITaskFolder_ *, BSTR, LONG);
    HRESULT (WINAPI *RegisterTask)(ITaskFolder_ *, BSTR, BSTR, LONG, VARIANT, VARIANT, int, VARIANT, IUnknown **);
} ITaskFolderVtbl_;
struct ITaskFolder_ { const ITaskFolderVtbl_ *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskSvc_ *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ITaskSvc_ *);
    ULONG (WINAPI *Release)(ITaskSvc_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskSvc_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskSvc_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskSvc_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskSvc_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetFolder)(ITaskSvc_ *, BSTR, ITaskFolder_ **);
    HRESULT (WINAPI *GetRunningTasks)(ITaskSvc_ *, LONG, void **);
    HRESULT (WINAPI *NewTask)(ITaskSvc_ *, DWORD, void **);
    HRESULT (WINAPI *Connect)(ITaskSvc_ *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskSvcVtbl_;
struct ITaskSvc_ { const ITaskSvcVtbl_ *lpVtbl; };

static void test_taskschd_byref(void)
{
    ITaskSvc_ *svc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ITaskService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(TaskScheduler) hr=%#lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT inner_srv, inner_empty, srv, usr, dom, pw;
    VariantInit(&inner_srv); inner_srv.vt = VT_BSTR; inner_srv.bstrVal = SysAllocString(L".");
    VariantInit(&inner_empty); inner_empty.vt = VT_EMPTY;
    VariantInit(&srv); srv.vt = VT_BYREF | VT_VARIANT; srv.pvarVal = &inner_srv;
    VariantInit(&usr); usr.vt = VT_BYREF | VT_VARIANT; usr.pvarVal = &inner_empty;
    VariantInit(&dom); dom.vt = VT_BYREF | VT_VARIANT; dom.pvarVal = NULL; /* omitted */
    VariantInit(&pw);

    hr = svc->lpVtbl->Connect(svc, srv, usr, dom, pw);
    CHECK(hr == S_OK, "ITaskService::Connect(VT_BYREF|VT_VARIANT) hr=%#lx", (unsigned long)hr);
    VariantClear(&inner_srv);

    /* Negative: unmapped pvarVal must fail with E_INVALIDARG without crashing */
    srv.pvarVal = (VARIANT *)(uintptr_t)0x1000;
    hr = svc->lpVtbl->Connect(svc, srv, usr, dom, pw);
    CHECK(hr == E_INVALIDARG, "ITaskService::Connect(unmapped pvarVal) hr=%#lx", (unsigned long)hr);

    /* Negative: cyclic/nested VT_BYREF|VT_VARIANT must fail with E_INVALIDARG */
    VARIANT cyc;
    VariantInit(&cyc); cyc.vt = VT_BYREF | VT_VARIANT; cyc.pvarVal = &cyc;
    srv.pvarVal = &cyc;
    hr = svc->lpVtbl->Connect(svc, srv, usr, dom, pw);
    CHECK(hr == E_INVALIDARG, "ITaskService::Connect(nested VT_BYREF|VT_VARIANT) hr=%#lx", (unsigned long)hr);

    ITaskFolder_ *root = NULL;
    BSTR slash = SysAllocString(L"\\");
    hr = svc->lpVtbl->GetFolder(svc, slash, &root);
    SysFreeString(slash);
    CHECK(hr == S_OK && root != NULL, "ITaskService::GetFolder hr=%#lx", (unsigned long)hr);
    if (root) {
        BSTR tname = SysAllocString(L"TitaniaSibByrefB4Task1440");
        BSTR txml = SysAllocString(
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions>"
            L"</Task>");

        VARIANT inner_pw, vpw, vsddl;
        VariantInit(&inner_pw); inner_pw.vt = VT_BSTR; inner_pw.bstrVal = SysAllocString(L"");
        VariantInit(&vpw); vpw.vt = VT_BYREF | VT_VARIANT; vpw.pvarVal = &inner_pw;
        VariantInit(&vsddl); vsddl.vt = VT_BYREF | VT_VARIANT; vsddl.pvarVal = NULL;

        IUnknown *reg = NULL;
        hr = root->lpVtbl->RegisterTask(root, tname, txml, 6 /* CREATE_OR_UPDATE */,
                                        usr, vpw, 3 /* INTERACTIVE_TOKEN */, vsddl, &reg);
        CHECK(hr == S_OK && reg != NULL,
              "ITaskFolder::RegisterTask(VT_BYREF|VT_VARIANT pw/usr/sddl) hr=%#lx", (unsigned long)hr);
        if (reg) IUnknown_Release(reg);
        VariantClear(&inner_pw);

        /* Password as VT_BYREF|VT_VARIANT -> NULL (omitted) */
        reg = NULL;
        vpw.pvarVal = NULL;
        hr = root->lpVtbl->RegisterTask(root, tname, txml, 6, usr, vpw, 3, vsddl, &reg);
        CHECK(hr == S_OK && reg != NULL,
              "ITaskFolder::RegisterTask(VT_BYREF|VT_VARIANT NULL pw) hr=%#lx", (unsigned long)hr);
        if (reg) IUnknown_Release(reg);

        /* Negative: unmapped password pvarVal -> E_INVALIDARG without crashing */
        reg = NULL;
        vpw.pvarVal = (VARIANT *)(uintptr_t)0x1000;
        hr = root->lpVtbl->RegisterTask(root, tname, txml, 6, usr, vpw, 3, vsddl, &reg);
        CHECK(hr == E_INVALIDARG && reg == NULL,
              "ITaskFolder::RegisterTask(unmapped pw pvarVal) hr=%#lx", (unsigned long)hr);

        root->lpVtbl->DeleteTask(root, tname, 0);
        SysFreeString(tname);
        SysFreeString(txml);
        root->lpVtbl->Release(root);
    }
    svc->lpVtbl->Release(svc);
}

/* ---- 7. SIB-DISP-BYREF-14: p2_web_ifaces.cpp VBSAXXMLReaderObj::Invoke ---- */
typedef struct FakeSaxHandler {
    const void **lpVtbl;
    LONG refs;
} FakeSaxHandler;

static HRESULT WINAPI fake_sax_qi(FakeSaxHandler *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_sax_addref(FakeSaxHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fake_sax_release(FakeSaxHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fake_sax_stub(FakeSaxHandler *s) { (void)s; return S_OK; }

static const void *kFakeSaxVtbl[18] = {
    (const void *)fake_sax_qi, (const void *)fake_sax_addref, (const void *)fake_sax_release,
    (const void *)fake_sax_stub, (const void *)fake_sax_stub, (const void *)fake_sax_stub,
    (const void *)fake_sax_stub, (const void *)fake_sax_stub, (const void *)fake_sax_stub,
    (const void *)fake_sax_stub, (const void *)fake_sax_stub, (const void *)fake_sax_stub,
    (const void *)fake_sax_stub, (const void *)fake_sax_stub, (const void *)fake_sax_stub,
    (const void *)fake_sax_stub, (const void *)fake_sax_stub, (const void *)fake_sax_stub,
};

static void test_vbsax_byref(void)
{
    IDispatch *vbr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IVBSAXXMLReader, (void **)&vbr);
    CHECK(hr == S_OK && vbr != NULL, "CoCreateInstance(SAXXMLReader60, IVBSAXXMLReader) hr=%#lx", (unsigned long)hr);
    if (!vbr) return;

    FakeSaxHandler h = { kFakeSaxVtbl, 1 };
    IDispatch *hdisp = (IDispatch *)&h;
    IUnknown *hunk = (IUnknown *)&h;
    IUnknown *null_unk = NULL;

    VARIANT arg, inner, res;
    DISPPARAMS dp;
    DISPID put_id = DISPID_PROPERTYPUT;

    /* Put contentHandler (0x507) via VT_BYREF|VT_DISPATCH */
    VariantInit(&arg); arg.vt = VT_BYREF | VT_DISPATCH; arg.ppdispVal = &hdisp;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "VBSAXXMLReader putref contentHandler VT_BYREF|VT_DISPATCH hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp)); VariantInit(&res);
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == hdisp,
          "VBSAXXMLReader get contentHandler hr=%#lx vt=%u p=%p", (unsigned long)hr, res.vt, (void *)res.pdispVal);
    VariantClear(&res);

    /* Clear via VT_BYREF|VT_UNKNOWN -> NULL */
    VariantInit(&arg); arg.vt = VT_BYREF | VT_UNKNOWN; arg.ppunkVal = &null_unk;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "VBSAXXMLReader clear contentHandler VT_BYREF|VT_UNKNOWN(NULL) hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp)); VariantInit(&res);
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == NULL,
          "VBSAXXMLReader get cleared contentHandler hr=%#lx p=%p", (unsigned long)hr, (void *)res.pdispVal);
    VariantClear(&res);

    /* Put via VT_BYREF|VT_VARIANT -> VT_BYREF|VT_UNKNOWN */
    VariantInit(&inner); inner.vt = VT_BYREF | VT_UNKNOWN; inner.ppunkVal = &hunk;
    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &inner;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put_id;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(hr == S_OK, "VBSAXXMLReader putref contentHandler VT_BYREF|VT_VARIANT->VT_BYREF|VT_UNKNOWN hr=%#lx", (unsigned long)hr);

    memset(&dp, 0, sizeof(dp)); VariantInit(&res);
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == hdisp,
          "VBSAXXMLReader get contentHandler after nested byref hr=%#lx p=%p", (unsigned long)hr, (void *)res.pdispVal);
    VariantClear(&res);

    /* Clear before checking negative cases */
    VariantInit(&arg); arg.vt = VT_EMPTY;
    memset(&dp, 0, sizeof(dp)); dp.cArgs = 1; dp.rgvarg = &arg;
    IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);

    /* Negative: NULL / unmapped ppdispVal / unmapped pvarVal must fail cleanly */
    VariantInit(&arg); arg.vt = VT_BYREF | VT_DISPATCH; arg.ppdispVal = NULL;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "VBSAXXMLReader NULL ppdispVal should fail hr=%#lx", (unsigned long)hr);

    arg.ppdispVal = (IDispatch **)(uintptr_t)0x1000;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "VBSAXXMLReader unmapped ppdispVal should fail hr=%#lx", (unsigned long)hr);

    VariantInit(&arg); arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = (VARIANT *)(uintptr_t)0x1000;
    hr = IDispatch_Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL);
    CHECK(FAILED(hr), "VBSAXXMLReader unmapped pvarVal should fail hr=%#lx", (unsigned long)hr);

    IDispatch_Release(vbr);
    CHECK(h.refs == 1, "FakeSaxHandler refcount leak: refs=%ld", (long)h.refs);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_hnetcfg_byref();
    test_shared_prop_out_byref();
    test_xml_optional_missing_byref();
    test_dshow_ptr_arg_byref();
    test_oleacc_byref();
    test_taskschd_byref();
    test_vbsax_byref();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_SIB_DISP_BYREF_B4_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_SIB_DISP_BYREF_B4_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
