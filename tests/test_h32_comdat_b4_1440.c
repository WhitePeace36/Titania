/*
 * test_h32_comdat_b4_1440.c — Bug Hunt 32 P1 COMDAT tt_peek_table Batch 4 + taskschd SDDL regression test
 * (dual-arch x86_64 & i386):
 *   1. dshow_classes: AMAudioData::GetInfo/GetFormat/SetFormat & AMTimeline::GetGroupCount/GetInsertMode
 *      RO/NOACCESS fault recovery + valid path
 *   2. winrt_classes_ext: Windows.Foundation.Uri::Equals & PropertyValue::GetInspectableArray
 *      RO/NOACCESS fault recovery + valid path
 *   3. mshtml_dom: DomNode::get_firstChild/get_lastChild/cloneNode + byref VARIANT unwrap
 *      RO/NOACCESS fault recovery + valid path
 *   4. p2_web_mshtml_classes: HTMLDocument IMarkupServices::GetTagIDForName/GetElementTagId +
 *      IDispatch::GetIDsOfNames RO/NOACCESS fault recovery + valid path
 *   5. p2_web_script_classes: NeutralWordBreaker::BreakText, ScriptControl::get_State, Dictionary::Invoke
 *      RO/NOACCESS fault recovery + valid path
 *   6. dwrite: IDWriteFactory::GetSystemFontCollection / CreateRenderingParams RO/NOACCESS fault recovery + valid path
 *   7. taskschd: IRegisteredTask::SetSecurityDescriptor / GetSecurityDescriptor >64 KiB valid SDDL round-trip,
 *      >0xFFFF binary ACL rejection, and RO/NOACCESS fault recovery
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dwrite.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s: ", __FILE__, __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_QI)(void *, REFIID, void **);
typedef ULONG   (WINAPI *fn_AddRef)(void *);
typedef ULONG   (WINAPI *fn_Release)(void *);
static ULONG com_rel(void *p) { return p ? ((fn_Release)(*(void ***)p)[2])(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) {
    return ((fn_QI)(*(void ***)p)[0])(p, iid, out);
}

/* ---- 1. dshow_classes ---- */
static void test_dshow_classes(void *ro_page, void *na_page)
{
    static const GUID kCLSID_AMAudioData =
        { 0xf2468580, 0xaf8a, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
    static const GUID kIID_IAudioData =
        { 0x54c719c0, 0xaf60, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
    static const GUID kCLSID_AMTimeline =
        { 0x78530b75, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
    static const GUID kIID_IAMTimeline =
        { 0x78530b74, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };

    void *ad = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &kIID_IAudioData, &ad);
    CHECK(SUCCEEDED(hr) && ad != NULL, "CoCreate AMAudioData hr=0x%08lx", (unsigned long)hr);
    if (ad) {
        /* IMemoryData: SetBuffer(3), GetInfo(4), SetActual(5); IAudioData: GetFormat(6), SetFormat(7) */
        typedef HRESULT (WINAPI *set_buf_t)(void *, DWORD, BYTE *, DWORD);
        typedef HRESULT (WINAPI *get_info_t)(void *, DWORD *, BYTE **, DWORD *);
        typedef HRESULT (WINAPI *get_fmt_t)(void *, void *);
        typedef HRESULT (WINAPI *set_fmt_t)(void *, const void *);

        hr = ((set_buf_t)(*(void ***)ad)[3])(ad, 64, NULL, 0);
        CHECK(SUCCEEDED(hr), "AMAudioData::SetBuffer(64) hr=0x%08lx", (unsigned long)hr);

        DWORD len = 0x1234, act = 0x5678;
        BYTE *buf = NULL;
        hr = ((get_info_t)(*(void ***)ad)[4])(ad, (DWORD *)ro_page, &buf, &act);
        CHECK(hr == E_POINTER, "AMAudioData::GetInfo(ro len) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_info_t)(*(void ***)ad)[4])(ad, &len, (BYTE **)na_page, &act);
        CHECK(hr == E_POINTER, "AMAudioData::GetInfo(na buf) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_info_t)(*(void ***)ad)[4])(ad, &len, &buf, (DWORD *)ro_page);
        CHECK(hr == E_POINTER, "AMAudioData::GetInfo(ro act) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_info_t)(*(void ***)ad)[4])(ad, &len, &buf, &act);
        CHECK(SUCCEEDED(hr) && len == 64 && buf != NULL, "AMAudioData::GetInfo(valid) hr=0x%08lx len=%lu",
              (unsigned long)hr, (unsigned long)len);

        hr = ((get_fmt_t)(*(void ***)ad)[6])(ad, ro_page);
        CHECK(hr == E_POINTER, "AMAudioData::GetFormat(ro) hr=0x%08lx", (unsigned long)hr);
        hr = ((set_fmt_t)(*(void ***)ad)[7])(ad, na_page);
        CHECK(hr == E_POINTER, "AMAudioData::SetFormat(na) hr=0x%08lx", (unsigned long)hr);

        BYTE wf[32];
        memset(wf, 0, sizeof(wf));
        hr = ((get_fmt_t)(*(void ***)ad)[6])(ad, wf);
        CHECK(SUCCEEDED(hr), "AMAudioData::GetFormat(valid) hr=0x%08lx", (unsigned long)hr);
        com_rel(ad);
    }

    void *tl = NULL;
    hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "CoCreate AMTimeline hr=0x%08lx", (unsigned long)hr);
    if (tl) {
        /* IAMTimeline: GetGroupCount(7), GetInsertMode(9) */
        typedef HRESULT (WINAPI *get_long_t)(void *, LONG *);
        LONG cnt = -1;
        hr = ((get_long_t)(*(void ***)tl)[7])(tl, (LONG *)ro_page);
        CHECK(hr == E_POINTER, "AMTimeline::GetGroupCount(ro) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_long_t)(*(void ***)tl)[7])(tl, (LONG *)na_page);
        CHECK(hr == E_POINTER, "AMTimeline::GetGroupCount(na) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_long_t)(*(void ***)tl)[7])(tl, &cnt);
        CHECK(SUCCEEDED(hr) && cnt == 0, "AMTimeline::GetGroupCount(valid) hr=0x%08lx cnt=%ld",
              (unsigned long)hr, (long)cnt);
        hr = ((get_long_t)(*(void ***)tl)[9])(tl, (LONG *)ro_page);
        CHECK(hr == E_POINTER, "AMTimeline::GetInsertMode(ro) hr=0x%08lx", (unsigned long)hr);
        com_rel(tl);
    }
}

/* ---- 2. winrt_classes_ext ---- */
typedef void *HSTRING_;
static void test_winrt_classes_ext(void *ro_page, void *na_page)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary(combase.dll)");
    if (!hcb) return;

    typedef HRESULT (WINAPI *ro_init_t)(int);
    typedef void    (WINAPI *ro_uninit_t)(void);
    typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_, REFIID, void **);
    typedef HRESULT (WINAPI *wcr_str_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wdel_str_t)(HSTRING_);

    ro_init_t   pRoInit   = (ro_init_t)(void *)GetProcAddress(hcb, "RoInitialize");
    ro_uninit_t pRoUninit = (ro_uninit_t)(void *)GetProcAddress(hcb, "RoUninitialize");
    ro_get_af_t pRoGetAF  = (ro_get_af_t)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    wcr_str_t   pCreateS  = (wcr_str_t)(void *)GetProcAddress(hcb, "WindowsCreateString");
    wdel_str_t  pDeleteS  = (wdel_str_t)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pCreateS && pDeleteS, "combase WinRT exports");
    if (!pRoInit || !pRoUninit || !pRoGetAF || !pCreateS || !pDeleteS) return;

    HRESULT hr_ro = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    int did_ro = SUCCEEDED(hr_ro);

    /* 2a. Windows.Foundation.Uri::Equals */
    static const GUID kIID_IUriFactory =
        { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc0, 0x84 } };
    HSTRING_ hs_cls = NULL;
    pCreateS(L"Windows.Foundation.Uri", 22, &hs_cls);
    void *ufac = NULL;
    HRESULT hr = pRoGetAF(hs_cls, &kIID_IUriFactory, &ufac);
    pDeleteS(hs_cls);
    CHECK(SUCCEEDED(hr) && ufac != NULL, "RoGetActivationFactory(Uri) hr=0x%08lx", (unsigned long)hr);
    if (ufac) {
        typedef HRESULT (WINAPI *create_uri_t)(void *, HSTRING_, void **);
        typedef HRESULT (WINAPI *equals_t)(void *, void *, BYTE *);
        HSTRING_ hs_u = NULL;
        pCreateS(L"https://example.com/a", 21, &hs_u);
        void *u1 = NULL, *u2 = NULL;
        hr = ((create_uri_t)(*(void ***)ufac)[6])(ufac, hs_u, &u1);
        CHECK(SUCCEEDED(hr) && u1 != NULL, "Uri::CreateUri u1 hr=0x%08lx", (unsigned long)hr);
        hr = ((create_uri_t)(*(void ***)ufac)[6])(ufac, hs_u, &u2);
        CHECK(SUCCEEDED(hr) && u2 != NULL, "Uri::CreateUri u2 hr=0x%08lx", (unsigned long)hr);
        pDeleteS(hs_u);
        if (u1 && u2) {
            BYTE eq = 0;
            /* IUriRuntimeClass::Equals is slot 21 */
            hr = ((equals_t)(*(void ***)u1)[21])(u1, u2, (BYTE *)ro_page);
            CHECK(hr == E_POINTER, "Uri::Equals(ro) hr=0x%08lx", (unsigned long)hr);
            hr = ((equals_t)(*(void ***)u1)[21])(u1, u2, (BYTE *)na_page);
            CHECK(hr == E_POINTER, "Uri::Equals(na) hr=0x%08lx", (unsigned long)hr);
            hr = ((equals_t)(*(void ***)u1)[21])(u1, u2, &eq);
            CHECK(SUCCEEDED(hr) && eq == 1, "Uri::Equals(valid) hr=0x%08lx eq=%u",
                  (unsigned long)hr, (unsigned)eq);
        }
        if (u2) com_rel(u2);
        if (u1) com_rel(u1);
        com_rel(ufac);
    }

    /* 2b. Windows.Foundation.PropertyValue::GetInspectableArray */
    static const GUID kIID_IPropValStatics =
        { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96, 0xb9, 0x8d, 0x96, 0xc5, 0xc1, 0xe8, 0x58 } };
    static const GUID kIID_IPropVal =
        { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a, 0x9b, 0x82, 0x65, 0x4e, 0xde, 0x7e, 0x62 } };
    HSTRING_ hs_pv = NULL;
    pCreateS(L"Windows.Foundation.PropertyValue", 32, &hs_pv);
    void *pvfac = NULL;
    hr = pRoGetAF(hs_pv, &kIID_IPropValStatics, &pvfac);
    pDeleteS(hs_pv);
    CHECK(SUCCEEDED(hr) && pvfac != NULL, "RoGetActivationFactory(PropertyValue) hr=0x%08lx", (unsigned long)hr);
    if (pvfac) {
        typedef HRESULT (WINAPI *create_i32_t)(void *, int32_t, void **);
        typedef HRESULT (WINAPI *create_ia_t)(void *, uint32_t, void *const *, void **);
        typedef HRESULT (WINAPI *get_ia_t)(void *, uint32_t *, void ***);
        void *elem = NULL;
        /* CreateInt32 is slot 10 */
        hr = ((create_i32_t)(*(void ***)pvfac)[10])(pvfac, 42, &elem);
        CHECK(SUCCEEDED(hr) && elem != NULL, "PropertyValue::CreateInt32 hr=0x%08lx", (unsigned long)hr);
        if (elem) {
            void *arr_obj = NULL;
            void *items[1] = { elem };
            /* CreateInspectableArray is slot 38 */
            hr = ((create_ia_t)(*(void ***)pvfac)[38])(pvfac, 1, items, &arr_obj);
            CHECK(SUCCEEDED(hr) && arr_obj != NULL, "CreateInspectableArray hr=0x%08lx", (unsigned long)hr);
            if (arr_obj) {
                void *pv = NULL;
                hr = com_qi(arr_obj, &kIID_IPropVal, &pv);
                CHECK(SUCCEEDED(hr) && pv != NULL, "QI IPropertyValue hr=0x%08lx", (unsigned long)hr);
                if (pv) {
                    uint32_t sz = 0;
                    void **out_arr = NULL;
                    /* GetInspectableArray is slot 38 */
                    hr = ((get_ia_t)(*(void ***)pv)[38])(pv, (uint32_t *)ro_page, &out_arr);
                    CHECK(hr == E_POINTER, "GetInspectableArray(ro sz) hr=0x%08lx", (unsigned long)hr);
                    hr = ((get_ia_t)(*(void ***)pv)[38])(pv, &sz, (void ***)na_page);
                    CHECK(hr == E_POINTER, "GetInspectableArray(na arr) hr=0x%08lx", (unsigned long)hr);
                    hr = ((get_ia_t)(*(void ***)pv)[38])(pv, &sz, &out_arr);
                    CHECK(SUCCEEDED(hr) && sz == 1 && out_arr != NULL,
                          "GetInspectableArray(valid) hr=0x%08lx sz=%u", (unsigned long)hr, (unsigned)sz);
                    if (SUCCEEDED(hr) && out_arr) {
                        for (uint32_t i = 0; i < sz; i++) if (out_arr[i]) com_rel(out_arr[i]);
                        CoTaskMemFree(out_arr);
                    }
                    com_rel(pv);
                }
                com_rel(arr_obj);
            }
            com_rel(elem);
        }
        com_rel(pvfac);
    }

    if (did_ro) pRoUninit();
}

/* ---- 3 & 4. mshtml_dom + p2_web_mshtml_classes ---- */
static const GUID kGUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
static HRESULT disp_call1_bstr(IDispatch *d, const WCHAR *name, const WCHAR *arg, VARIANT *out)
{
    DISPID id = DISPID_UNKNOWN;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &kGUID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(arg);
    DISPPARAMS dp = { &v, NULL, 1, 0 };
    VariantInit(out);
    hr = IDispatch_Invoke(d, id, &kGUID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, out, NULL, NULL);
    SysFreeString(v.bstrVal);
    return hr;
}

static void test_mshtml_dom_and_p2(void *ro_page, void *na_page)
{
    static const GUID kCLSID_HTMLDocument =
        { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    static const GUID kIID_IHTMLDocument2 =
        { 0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 } };
    static const GUID kIID_IHTMLDOMNode =
        { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
    static const GUID kIID_IMarkupServices =
        { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };

    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 3. mshtml_dom: DomNode get_firstChild / get_lastChild / cloneNode + byref VARIANT */
    VARIANT vdiv;
    hr = disp_call1_bstr(doc, L"createElement", L"div", &vdiv);
    CHECK(SUCCEEDED(hr) && vdiv.vt == VT_DISPATCH && vdiv.pdispVal, "createElement(div) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vdiv.vt == VT_DISPATCH && vdiv.pdispVal) {
        void *node = NULL;
        hr = com_qi(vdiv.pdispVal, &kIID_IHTMLDOMNode, &node);
        CHECK(SUCCEEDED(hr) && node != NULL, "QI IHTMLDOMNode hr=0x%08lx", (unsigned long)hr);
        if (node) {
            typedef HRESULT (WINAPI *get_node_t)(void *, void **);
            typedef HRESULT (WINAPI *clone_t)(void *, VARIANT_BOOL, void **);
            typedef HRESULT (WINAPI *ins_t)(void *, void *, VARIANT, void **);
            void *child = (void *)0x1;
            /* get_firstChild(23), get_lastChild(24), cloneNode(15), insertBefore(12) */
            hr = ((get_node_t)(*(void ***)node)[23])(node, (void **)ro_page);
            CHECK(hr == E_POINTER, "DomNode::get_firstChild(ro) hr=0x%08lx", (unsigned long)hr);
            hr = ((get_node_t)(*(void ***)node)[24])(node, (void **)na_page);
            CHECK(hr == E_POINTER, "DomNode::get_lastChild(na) hr=0x%08lx", (unsigned long)hr);
            hr = ((get_node_t)(*(void ***)node)[23])(node, &child);
            CHECK(SUCCEEDED(hr) && child == NULL, "DomNode::get_firstChild(valid) hr=0x%08lx", (unsigned long)hr);
            hr = ((clone_t)(*(void ***)node)[15])(node, VARIANT_TRUE, (void **)ro_page);
            CHECK(hr == E_POINTER, "DomNode::cloneNode(ro) hr=0x%08lx", (unsigned long)hr);
            void *cloned = NULL;
            hr = ((clone_t)(*(void ***)node)[15])(node, VARIANT_TRUE, &cloned);
            CHECK(SUCCEEDED(hr) && cloned != NULL, "DomNode::cloneNode(valid) hr=0x%08lx", (unsigned long)hr);
            if (cloned) {
                /* Exercise dom_unwrap_byref with bad VT_BYREF|VT_VARIANT pointer */
                VARIANT bad_ref;
                VariantInit(&bad_ref);
                bad_ref.vt = VT_BYREF | VT_VARIANT;
                bad_ref.pvarVal = (VARIANT *)na_page;
                void *ins_out = NULL;
                hr = ((ins_t)(*(void ***)node)[12])(node, cloned, bad_ref, &ins_out);
                CHECK(FAILED(hr), "DomNode::insertBefore(na byref) hr=0x%08lx", (unsigned long)hr);
                com_rel(cloned);
            }
            com_rel(node);
        }

        /* 4a. p2_web_mshtml_classes: IMarkupServices::GetTagIDForName & GetElementTagId */
        static const GUID kIID_IHTMLElement =
            { 0x3050F1FF, 0x98B5, 0x11CF, { 0xBB, 0x82, 0x00, 0xAA, 0x00, 0xBD, 0xCE, 0x0B } };
        void *elem = NULL;
        hr = com_qi(vdiv.pdispVal, &kIID_IHTMLElement, &elem);
        CHECK(SUCCEEDED(hr) && elem != NULL, "QI IHTMLElement hr=0x%08lx", (unsigned long)hr);
        void *ms = NULL;
        hr = com_qi(doc, &kIID_IMarkupServices, &ms);
        CHECK(SUCCEEDED(hr) && ms != NULL, "QI IMarkupServices hr=0x%08lx", (unsigned long)hr);
        if (ms && elem) {
            typedef HRESULT (WINAPI *get_tag_elem_t)(void *, void *, DWORD *);
            typedef HRESULT (WINAPI *get_tag_name_t)(void *, BSTR, DWORD *);
            DWORD tid = 0;
            /* GetElementTagId(16), GetTagIDForName(17) */
            hr = ((get_tag_elem_t)(*(void ***)ms)[16])(ms, elem, (DWORD *)ro_page);
            CHECK(hr == E_INVALIDARG || hr == E_POINTER, "IMarkupServices::GetElementTagId(ro) hr=0x%08lx", (unsigned long)hr);
            hr = ((get_tag_elem_t)(*(void ***)ms)[16])(ms, elem, &tid);
            CHECK(SUCCEEDED(hr) && tid == 30, "IMarkupServices::GetElementTagId(valid) hr=0x%08lx tid=%lu",
                  (unsigned long)hr, (unsigned long)tid);

            BSTR bdiv = SysAllocString(L"DIV");
            hr = ((get_tag_name_t)(*(void ***)ms)[17])(ms, bdiv, (DWORD *)ro_page);
            CHECK(hr == E_POINTER, "IMarkupServices::GetTagIDForName(ro) hr=0x%08lx", (unsigned long)hr);
            DWORD tid_bad = 999;
            hr = ((get_tag_name_t)(*(void ***)ms)[17])(ms, (BSTR)na_page, &tid_bad);
            CHECK(FAILED(hr) && tid_bad == 0, "IMarkupServices::GetTagIDForName(na name) hr=0x%08lx tid=%lu",
                  (unsigned long)hr, (unsigned long)tid_bad);
            DWORD tid2 = 0;
            hr = ((get_tag_name_t)(*(void ***)ms)[17])(ms, bdiv, &tid2);
            CHECK(SUCCEEDED(hr) && tid2 == tid, "IMarkupServices::GetTagIDForName(DIV) hr=0x%08lx tid=%lu",
                  (unsigned long)hr, (unsigned long)tid2);
            SysFreeString(bdiv);
        }
        if (ms) com_rel(ms);
        if (elem) com_rel(elem);
        VariantClear(&vdiv);
    }

    /* 4b. p2_web_mshtml_classes: HTMLDocument::GetIDsOfNames with NOACCESS rgszNames[0] */
    {
        LPOLESTR bad_nm = (LPOLESTR)na_page;
        DISPID id = 0;
        hr = IDispatch_GetIDsOfNames(doc, &kGUID_NULL, &bad_nm, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(hr == DISP_E_UNKNOWNNAME && id == DISPID_UNKNOWN,
              "HTMLDocument::GetIDsOfNames(na name[0]) hr=0x%08lx id=%ld", (unsigned long)hr, (long)id);
        LPOLESTR ok_nm = (LPOLESTR)L"createStyleSheet";
        id = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(doc, &kGUID_NULL, &ok_nm, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(SUCCEEDED(hr) && id == 1071, "HTMLDocument::GetIDsOfNames(createStyleSheet) hr=0x%08lx id=%ld",
              (unsigned long)hr, (long)id);
    }

    IDispatch_Release(doc);
}

/* ---- 5. p2_web_script_classes ---- */
static void test_p2_web_script_classes(void *ro_page, void *na_page)
{
    static const GUID kCLSID_wb_Neutral =
        { 0x369647E0, 0x17B0, 0x11CE, { 0x99, 0x50, 0x00, 0xAA, 0x00, 0x4B, 0xBB, 0x1F } };
    static const GUID kIID_IWordBreaker =
        { 0xD53552C8, 0x77E3, 0x101A, { 0xB5, 0x52, 0x08, 0x00, 0x2B, 0x33, 0xB0, 0xE6 } };
    static const GUID kCLSID_ScriptControl =
        { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
    static const GUID kIID_IScriptControl =
        { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
    static const GUID kCLSID_Dictionary =
        { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };

    /* 5a. NeutralWordBreaker::BreakText */
    void *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_wb_Neutral, NULL, CLSCTX_INPROC_SERVER, &kIID_IWordBreaker, &wb);
    CHECK(SUCCEEDED(hr) && wb != NULL, "CoCreate NeutralWordBreaker hr=0x%08lx", (unsigned long)hr);
    if (wb) {
        typedef HRESULT (WINAPI *break_t)(void *, void *, void *, void *);
        hr = ((break_t)(*(void ***)wb)[4])(wb, na_page, NULL, NULL);
        CHECK(FAILED(hr), "NeutralWordBreaker::BreakText(na) hr=0x%08lx", (unsigned long)hr);
        com_rel(wb);
    }

    /* 5b. ScriptControl::get_State (32-bit-only msscript.ocx on Win11) */
    void *sc = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, &sc);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG, "ScriptControl 32-bit only on x64 hr=0x%08lx", (unsigned long)hr);
    if (sc) com_rel(sc);
#else
    CHECK(SUCCEEDED(hr) && sc != NULL, "CoCreate ScriptControl hr=0x%08lx", (unsigned long)hr);
    if (sc) {
        typedef HRESULT (WINAPI *put_lang_t)(void *, BSTR);
        typedef HRESULT (WINAPI *get_state_t)(void *, LONG *);
        BSTR blang = SysAllocString(L"JScript");
        /* put_Language is slot 8, get_State is slot 9 */
        hr = ((put_lang_t)(*(void ***)sc)[8])(sc, blang);
        SysFreeString(blang);
        CHECK(SUCCEEDED(hr), "ScriptControl::put_Language(JScript) hr=0x%08lx", (unsigned long)hr);
        LONG st = -1;
        hr = ((get_state_t)(*(void ***)sc)[9])(sc, (LONG *)ro_page);
        CHECK(hr == E_POINTER, "ScriptControl::get_State(ro) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_state_t)(*(void ***)sc)[9])(sc, (LONG *)na_page);
        CHECK(hr == E_POINTER, "ScriptControl::get_State(na) hr=0x%08lx", (unsigned long)hr);
        hr = ((get_state_t)(*(void ***)sc)[9])(sc, &st);
        CHECK(SUCCEEDED(hr), "ScriptControl::get_State(valid) hr=0x%08lx st=%ld", (unsigned long)hr, (long)st);
        com_rel(sc);
    }
#endif

    /* 5c. Dictionary::Invoke(Count) with RO pVarResult */
    IDispatch *dict = NULL;
    hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&dict);
    CHECK(SUCCEEDED(hr) && dict != NULL, "CoCreate Dictionary hr=0x%08lx", (unsigned long)hr);
    if (dict) {
        LPOLESTR nm = (LPOLESTR)L"Count";
        DISPID id = DISPID_UNKNOWN;
        hr = IDispatch_GetIDsOfNames(dict, &kGUID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
        CHECK(SUCCEEDED(hr), "Dictionary GetIDsOfNames(Count) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            hr = IDispatch_Invoke(dict, id, &kGUID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
                                  &dp, (VARIANT *)ro_page, NULL, NULL);
            CHECK(hr == E_POINTER, "Dictionary::Invoke(ro res) hr=0x%08lx", (unsigned long)hr);
            VARIANT v;
            VariantInit(&v);
            hr = IDispatch_Invoke(dict, id, &kGUID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET,
                                  &dp, &v, NULL, NULL);
            CHECK(SUCCEEDED(hr) && v.vt == VT_I4 && v.lVal == 0,
                  "Dictionary::Invoke(valid Count) hr=0x%08lx vt=%u val=%ld",
                  (unsigned long)hr, (unsigned)v.vt, (long)v.lVal);
        }
        IDispatch_Release(dict);
    }
}

/* ---- 6. dwrite ---- */
static void test_dwrite(void *ro_page, void *na_page)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    hr = IDWriteFactory_GetSystemFontCollection(fac, (IDWriteFontCollection **)ro_page, FALSE);
    CHECK(FAILED(hr), "DWrite GetSystemFontCollection(ro) hr=0x%08lx", (unsigned long)hr);
    hr = IDWriteFactory_GetSystemFontCollection(fac, (IDWriteFontCollection **)na_page, FALSE);
    CHECK(FAILED(hr), "DWrite GetSystemFontCollection(na) hr=0x%08lx", (unsigned long)hr);
    IDWriteFontCollection *fc = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE);
    CHECK(SUCCEEDED(hr) && fc != NULL, "DWrite GetSystemFontCollection(valid) hr=0x%08lx", (unsigned long)hr);
    if (fc) IDWriteFontCollection_Release(fc);

    IDWriteRenderingParams *rp = NULL;
    hr = IDWriteFactory_CreateRenderingParams(fac, (IDWriteRenderingParams **)ro_page);
    CHECK(FAILED(hr), "DWrite CreateRenderingParams(ro) hr=0x%08lx", (unsigned long)hr);
    hr = IDWriteFactory_CreateRenderingParams(fac, &rp);
    CHECK(SUCCEEDED(hr) && rp != NULL, "DWrite CreateRenderingParams(valid) hr=0x%08lx", (unsigned long)hr);
    if (rp) IDWriteRenderingParams_Release(rp);

    IDWriteFactory_Release(fac);
}

/* ---- 7. taskschd ---- */
static void test_taskschd_sddl(void *ro_page, void *na_page)
{
    static const GUID kCLSID_TS =
        { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
    static const GUID kIID_TS =
        { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };

    void *ts = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TS, NULL, CLSCTX_INPROC_SERVER, &kIID_TS, &ts);
    CHECK(SUCCEEDED(hr) && ts != NULL, "CoCreate TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!ts) return;

    typedef HRESULT (WINAPI *conn_t)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (WINAPI *gf_t)(void *, BSTR, void **);
    typedef HRESULT (WINAPI *reg_t)(void *, BSTR, BSTR, LONG, VARIANT, VARIANT, int, VARIANT, void **);
    typedef HRESULT (WINAPI *del_t)(void *, BSTR, LONG);
    typedef HRESULT (WINAPI *get_sd_t)(void *, LONG, BSTR *);
    typedef HRESULT (WINAPI *set_sd_t)(void *, BSTR, LONG);

    VARIANT emp;
    VariantInit(&emp);
    hr = ((conn_t)(*(void ***)ts)[10])(ts, emp, emp, emp, emp);
    CHECK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%08lx", (unsigned long)hr);

    void *root = NULL;
    BSTR br = SysAllocString(L"\\");
    hr = ((gf_t)(*(void ***)ts)[7])(ts, br, &root);
    SysFreeString(br);
    CHECK(SUCCEEDED(hr) && root != NULL, "ITaskService::GetFolder('\\') hr=0x%08lx", (unsigned long)hr);
    if (root) {
        WCHAR tname[64];
        swprintf(tname, 64, L"\\H32ComdatB4_%lu", (unsigned long)GetCurrentProcessId());
        BSTR bn = SysAllocString(tname);
        BSTR bxml = SysAllocString(
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit 0</Arguments></Exec></Actions>"
            L"</Task>");
        void *task = NULL;
        /* RegisterTask is slot 16; TASK_CREATE_OR_UPDATE = 6; TASK_LOGON_INTERACTIVE_TOKEN = 3 */
        hr = ((reg_t)(*(void ***)root)[16])(root, bn, bxml, 6, emp, emp, 3, emp, &task);
        CHECK(SUCCEEDED(hr) && task != NULL, "RegisterTask hr=0x%08lx", (unsigned long)hr);
        if (task) {
            /* Probe fault recovery on GetSecurityDescriptor(21) and SetSecurityDescriptor(22) */
            hr = ((get_sd_t)(*(void ***)task)[21])(task, 4, (BSTR *)ro_page);
            CHECK(hr == E_POINTER, "GetSecurityDescriptor(ro) hr=0x%08lx", (unsigned long)hr);
            hr = ((set_sd_t)(*(void ***)task)[22])(task, (BSTR)na_page, 0);
            CHECK(hr == E_INVALIDARG, "SetSecurityDescriptor(na) hr=0x%08lx", (unsigned long)hr);

            /* >64 KiB whitespace-padded valid SDDL round-trips intact (H28-NCMS-09) */
            WCHAR *huge = (WCHAR *)malloc(66000 * sizeof(WCHAR));
            CHECK(huge != NULL, "malloc huge SDDL");
            if (huge) {
                wcscpy(huge, L"D:");
                for (int i = 0; i < 65540; i++) huge[2 + i] = L' ';
                wcscpy(huge + 2 + 65540, L"(A;;FA;;;BA)");
                BSTR bhuge = SysAllocString(huge);
                BSTR got = NULL;
                hr = ((set_sd_t)(*(void ***)task)[22])(task, bhuge, 0);
                CHECK(hr == S_OK, "SetSecurityDescriptor(>64KiB valid) hr=0x%08lx", (unsigned long)hr);
                hr = ((get_sd_t)(*(void ***)task)[21])(task, 4, &got);
                CHECK(hr == S_OK && got && wcscmp(got, huge) == 0,
                      "GetSecurityDescriptor(>64KiB valid round-trip) hr=0x%08lx", (unsigned long)hr);
                if (got) SysFreeString(got);
                SysFreeString(bhuge);
                free(huge);
            }

            /* >0xFFFF binary ACL wire-format limit still rejected with E_INVALIDARG */
            WCHAR *over = (WCHAR *)malloc((2 + 3400 * 12 + 1) * sizeof(WCHAR));
            CHECK(over != NULL, "malloc over_acl SDDL");
            if (over) {
                wcscpy(over, L"D:");
                WCHAR *op = over + 2;
                for (int i = 0; i < 3400; i++, op += 12) memcpy(op, L"(A;;FA;;;BA)", 12 * sizeof(WCHAR));
                *op = 0;
                BSTR bover = SysAllocString(over);
                hr = ((set_sd_t)(*(void ***)task)[22])(task, bover, 0);
                CHECK(hr == E_INVALIDARG, "SetSecurityDescriptor(>0xFFFF binary ACL) hr=0x%08lx", (unsigned long)hr);
                SysFreeString(bover);
                free(over);
            }

            com_rel(task);
            ((del_t)(*(void ***)root)[15])(root, bn, 0);
        }
        SysFreeString(bxml);
        SysFreeString(bn);
        com_rel(root);
    }
    com_rel(ts);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && na_page != NULL, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return 1;

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_dshow_classes(ro_page, na_page);
    test_winrt_classes_ext(ro_page, na_page);
    test_mshtml_dom_and_p2(ro_page, na_page);
    test_p2_web_script_classes(ro_page, na_page);
    test_dwrite(ro_page, na_page);
    test_taskschd_sddl(ro_page, na_page);
    CoUninitialize();

    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H32_COMDAT_B4_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H32_COMDAT_B4_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
