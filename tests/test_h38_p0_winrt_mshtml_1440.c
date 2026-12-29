/*
 * Regression test for 4 P0 COM SelfPin / downcast / post-AppCall writeback bugs:
 *   1. H38-UI-01  (src/winrt_classes_ext.cpp): WinRT XML DOM xml_unbox_opt_string (11 methods)
 *      + MediaTranscoder::AddAudioEffectWithSettings SelfPin & post-AppCall wr_poke.
 *   2. H38-UI-02  (src/mshtml_dom.cpp): DomNode::downcast_node, DomNode::downcast_attr,
 *      HtmlTxtRangeObj::downcast COM type confusion rejection + legitimate downcast parity.
 *   3. H41-MEM-04 (src/taskschd.cpp): SelfPin across VariantChangeType/IDispatch::Invoke in
 *      all 6 Task Scheduler collections + post-AppCall tt_poke in TaskNamedValueCollection::get_Item.
 *   4. H38-COM-02 (src/oleaut32_ext.cpp): CreateTypeInfo2Impl::ensure_layout & COM callers
 *      SelfPin across guest ITypeInfo AppCalls + RO post-AppCall writeback safety.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef HRESULT (WINAPI *pfn_RoInitialize)(int);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING_t, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_t);
typedef BSTR    (WINAPI *pfn_SysAllocString)(const OLECHAR *);
typedef void    (WINAPI *pfn_SysFreeString)(BSTR);
typedef HRESULT (WINAPI *pfn_CreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
typedef HRESULT (WINAPI *pfn_OleCreateFontIndirect)(void *, REFIID, void **);

static pfn_CoInitializeEx      pCoInitializeEx;
static pfn_CoUninitialize      pCoUninitialize;
static pfn_CoCreateInstance    pCoCreateInstance;
static pfn_RoInitialize        pRoInitialize;
static pfn_RoActivateInstance  pRoActivateInstance;
static pfn_WindowsCreateString pWindowsCreateString;
static pfn_WindowsDeleteString pWindowsDeleteString;
static pfn_SysAllocString      pSysAllocString;
static pfn_SysFreeString       pSysFreeString;
static pfn_CreateTypeLib2      pCreateTypeLib2;
static pfn_OleCreateFontIndirect pOleCreateFontIndirect;

static HSTRING_t mk_hstr(const WCHAR *s)
{
    HSTRING_t h = NULL;
    pWindowsCreateString(s, (UINT32)lstrlenW(s), &h);
    return h;
}

/* =========================================================================
 * 1. H38-UI-01: WinRT XML DOM & MediaTranscoder SelfPin + post-AppCall RO
 * ========================================================================= */
static const GUID kIID_IPropertyValue        = { 0x4bd682dd, 0x7554, 0x40e9, { 0x9a,0x9b,0x82,0x65,0x4e,0xde,0x7e,0x62 } };
static const GUID kIID_IXmlDocument          = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94 } };
static const GUID kIID_IXmlNode              = { 0x1c741d59, 0x2122, 0x47d5, { 0xa8,0x56,0x83,0xf3,0xd4,0x21,0x48,0x75 } };
static const GUID kIID_IXmlElement           = { 0x2dfb8a1f, 0x6b10, 0x4ef8, { 0x9f,0x83,0xef,0xcc,0xe8,0xfa,0xec,0x37 } };
static const GUID kIID_IXmlNamedNodeMap      = { 0xb3a69eb0, 0xaab0, 0x4b82, { 0xa6,0xfa,0xb1,0x45,0x3f,0x7c,0x02,0x1b } };
static const GUID kIID_IXmlDomImplementation = { 0x6de58132, 0xf11d, 0x4fbb, { 0x8c,0xc6,0x58,0x3c,0xba,0x93,0x11,0x2f } };
static const GUID kIID_IMediaTranscoder      = { 0x190c99d2, 0xa0aa, 0x4d34, { 0x86,0xbc,0xee,0xd1,0xb1,0x2c,0x2f,0x5b } };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *drop_target;
    void *ro_page;
    const WCHAR *ret_str;
    int fired;
} GuestPropVal;

static HRESULT WINAPI gpv_QI(void *self, REFIID riid, void **ppv)
{
    GuestPropVal *g = (GuestPropVal *)self;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IPropertyValue)) {
        g->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gpv_AddRef(void *self)
{
    GuestPropVal *g = (GuestPropVal *)self;
    if (g->drop_target && !g->fired) {
        g->fired = 1;
        IUnknown *t = g->drop_target;
        g->drop_target = NULL;
        IUnknown_Release(t);
    }
    return (ULONG)++g->refs;
}
static ULONG WINAPI gpv_Release(void *self) { GuestPropVal *g = (GuestPropVal *)self; return (ULONG)--g->refs; }
static HRESULT WINAPI gpv_Stub(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI gpv_GetString(void *self, HSTRING_t *out)
{
    GuestPropVal *g = (GuestPropVal *)self;
    if (g->drop_target && !g->fired) {
        g->fired = 1;
        IUnknown *t = g->drop_target;
        g->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (g->ro_page) {
        DWORD old = 0;
        VirtualProtect(g->ro_page, 4096, PAGE_READONLY, &old);
    }
    *out = mk_hstr(g->ret_str ? g->ret_str : L"");
    return S_OK;
}

static void *g_gpv_vtbl[24] = {
    (void *)gpv_QI, (void *)gpv_AddRef, (void *)gpv_Release,
    (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, /* IInspectable 3..5 */
    (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub,
    (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub,
    (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, /* 6..18 */
    (void *)gpv_GetString,                                /* slot 19: GetString */
    (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub, (void *)gpv_Stub
};

/* Minimal WinRT vtable dispatch helpers matching winrt_classes_ext.cpp layouts */
typedef HRESULT (WINAPI *fn_get_impl)(void *, void **);
typedef HRESULT (WINAPI *fn_create_el)(void *, HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_create_txt)(void *, HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_create_ns)(void *, void *, HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_has_feat)(void *, HSTRING_t, void *, uint8_t *);
typedef HRESULT (WINAPI *fn_put_insp)(void *, void *);
typedef HRESULT (WINAPI *fn_get_attrs)(void *, void **);
typedef HRESULT (WINAPI *fn_set_attr_ns)(void *, void *, HSTRING_t, HSTRING_t);
typedef HRESULT (WINAPI *fn_get_attr_ns)(void *, void *, HSTRING_t, HSTRING_t *);
typedef HRESULT (WINAPI *fn_rem_attr_ns)(void *, void *, HSTRING_t);
typedef HRESULT (WINAPI *fn_get_attr_node_ns)(void *, void *, HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_named_ns)(void *, void *, HSTRING_t, void **);
typedef HRESULT (WINAPI *fn_add_eff_cfg)(void *, HSTRING_t, uint8_t, void *);

#define VT(obj) (*(void ***)(obj))

static void test_winrt_h38_ui01(void)
{
    HSTRING_t cls = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pg != NULL, "VirtualAlloc ro_pg");

    /* 1. XmlDomNode::put_NodeValue (slot 7 on IXmlNode) */
    {
        void *doc = NULL, *txt = NULL, *node = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument activate");
        HSTRING_t d = mk_hstr(L"hello");
        CHECK(SUCCEEDED(((fn_create_txt)VT(doc)[11])(doc, d, &txt)) && txt, "CreateTextNode");
        pWindowsDeleteString(d);
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)txt, &kIID_IXmlNode, &node)) && node, "QI IXmlNode");
        IUnknown_Release((IUnknown *)txt);
        IUnknown_Release((IUnknown *)doc);
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)node, NULL, L"world", 0 };
        HRESULT hr = ((fn_put_insp)VT(node)[7])(node, &pv);
        CHECK(hr == S_OK && pv.fired == 1, "put_NodeValue SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, pv.fired);
    }

    /* 2. XmlDomNode::put_Prefix (slot 28 on IXmlNode) */
    {
        void *doc = NULL, *el = NULL, *node = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument activate 2");
        HSTRING_t tag = mk_hstr(L"item");
        CHECK(SUCCEEDED(((fn_create_el)VT(doc)[9])(doc, tag, &el)) && el, "CreateElement");
        pWindowsDeleteString(tag);
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)el, &kIID_IXmlNode, &node)) && node, "QI IXmlNode 2");
        IUnknown_Release((IUnknown *)el);
        IUnknown_Release((IUnknown *)doc);
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)node, NULL, L"ns", 0 };
        HRESULT hr = ((fn_put_insp)VT(node)[28])(node, &pv);
        CHECK(hr == S_OK && pv.fired == 1, "put_Prefix SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, pv.fired);
    }

    /* 3-6. SetAttributeNS(14), GetAttributeNS(15), RemoveAttributeNS(16), GetAttributeNodeNS(18) on IXmlElement */
    for (int sub = 0; sub < 4; sub++) {
        void *doc = NULL, *el = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument activate attr %d", sub);
        HSTRING_t tag = mk_hstr(L"el");
        CHECK(SUCCEEDED(((fn_create_el)VT(doc)[9])(doc, tag, &el)) && el, "CreateElement %d", sub);
        pWindowsDeleteString(tag);
        IUnknown_Release((IUnknown *)doc);
        HSTRING_t k = mk_hstr(L"k"), v = mk_hstr(L"v");
        if (sub != 0) {
            GuestPropVal seed = { g_gpv_vtbl, 1, NULL, NULL, L"urn:test", 0 };
            CHECK(SUCCEEDED(((fn_set_attr_ns)VT(el)[14])(el, &seed, k, v)), "seed SetAttributeNS %d", sub);
        }
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)el, NULL, L"urn:test", 0 };
        if (sub == 0) {
            HRESULT hr = ((fn_set_attr_ns)VT(el)[14])(el, &pv, k, v);
            CHECK(hr == S_OK && pv.fired == 1, "SetAttributeNS SelfPin hr=0x%08lx", (unsigned long)hr);
        } else if (sub == 1) {
            HSTRING_t out_v = NULL;
            HRESULT hr = ((fn_get_attr_ns)VT(el)[15])(el, &pv, k, &out_v);
            CHECK(hr == S_OK && pv.fired == 1 && out_v != NULL, "GetAttributeNS SelfPin hr=0x%08lx", (unsigned long)hr);
            if (out_v) pWindowsDeleteString(out_v);
        } else if (sub == 2) {
            HRESULT hr = ((fn_rem_attr_ns)VT(el)[16])(el, &pv, k);
            CHECK(hr == S_OK && pv.fired == 1, "RemoveAttributeNS SelfPin hr=0x%08lx", (unsigned long)hr);
        } else {
            void *out_a = NULL;
            HRESULT hr = ((fn_get_attr_node_ns)VT(el)[18])(el, &pv, k, &out_a);
            CHECK(hr == S_OK && pv.fired == 1 && out_a != NULL, "GetAttributeNodeNS SelfPin hr=0x%08lx", (unsigned long)hr);
            if (out_a) IUnknown_Release((IUnknown *)out_a);
        }
        pWindowsDeleteString(k);
        pWindowsDeleteString(v);
    }

    /* 7-8. XmlNamedNodeMap::GetNamedItemNS(11) & RemoveNamedItemNS(12) + post-AppCall RO */
    for (int sub = 0; sub < 3; sub++) {
        void *doc = NULL, *el = NULL, *node = NULL, *map = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument activate map %d", sub);
        HSTRING_t tag = mk_hstr(L"el"), k = mk_hstr(L"k"), v = mk_hstr(L"v");
        CHECK(SUCCEEDED(((fn_create_el)VT(doc)[9])(doc, tag, &el)) && el, "CreateElement map %d", sub);
        GuestPropVal seed = { g_gpv_vtbl, 1, NULL, NULL, L"urn:m", 0 };
        CHECK(SUCCEEDED(((fn_set_attr_ns)VT(el)[14])(el, &seed, k, v)), "seed map attr %d", sub);
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)el, &kIID_IXmlNode, &node)) && node, "QI node map %d", sub);
        CHECK(SUCCEEDED(((fn_get_attrs)VT(node)[16])(node, &map)) && map, "get_Attributes %d", sub);
        IUnknown_Release((IUnknown *)node);
        IUnknown_Release((IUnknown *)el);
        IUnknown_Release((IUnknown *)doc);
        DWORD old = 0;
        if (sub == 2) VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)map, (sub == 2) ? ro_pg : NULL, L"urn:m", 0 };
        void *out_n = NULL;
        void **dst = (sub == 2) ? (void **)ro_pg : &out_n;
        HRESULT hr = ((fn_named_ns)VT(map)[sub == 0 ? 11 : 12])(map, &pv, k, dst);
        if (sub == 2) {
            CHECK(hr == E_POINTER && pv.fired == 1, "RemoveNamedItemNS RO hr=0x%08lx", (unsigned long)hr);
            VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        } else {
            CHECK(hr == S_OK && pv.fired == 1 && out_n != NULL, "NamedItemNS(%d) SelfPin hr=0x%08lx", sub, (unsigned long)hr);
            if (out_n) IUnknown_Release((IUnknown *)out_n);
        }
        pWindowsDeleteString(tag);
        pWindowsDeleteString(k);
        pWindowsDeleteString(v);
    }

    /* 9-11. HasFeature(6), CreateAttributeNS(19), CreateElementNS(20) with SelfPin + RO out-ptr */
    {
        void *doc = NULL, *impl = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument activate impl");
        CHECK(SUCCEEDED(((fn_get_impl)VT(doc)[7])(doc, &impl)) && impl, "get_Implementation");
        IUnknown_Release((IUnknown *)doc);
        DWORD old = 0;
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)impl, ro_pg, L"1.0", 0 };
        HSTRING_t feat = mk_hstr(L"XML");
        HRESULT hr = ((fn_has_feat)VT(impl)[6])(impl, feat, &pv, (uint8_t *)ro_pg);
        CHECK(hr == E_POINTER && pv.fired == 1, "HasFeature SelfPin+RO hr=0x%08lx", (unsigned long)hr);
        pWindowsDeleteString(feat);
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
    }
    for (int sub = 0; sub < 2; sub++) {
        void *doc = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "XmlDocument createNS %d", sub);
        DWORD old = 0;
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        GuestPropVal pv = { g_gpv_vtbl, 1, (IUnknown *)doc, ro_pg, L"urn:ns", 0 };
        HSTRING_t qn = mk_hstr(L"a:b");
        HRESULT hr = ((fn_create_ns)VT(doc)[sub == 0 ? 19 : 20])(doc, &pv, qn, (void **)ro_pg);
        CHECK(hr == E_POINTER && pv.fired == 1, "Create*NS(%d) SelfPin+RO hr=0x%08lx", sub, (unsigned long)hr);
        pWindowsDeleteString(qn);
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
    }
    pWindowsDeleteString(cls);

    /* 12. MediaTranscoder::AddAudioEffectWithSettings (slot 15) SelfPin across cfg->AddRef */
    {
        HSTRING_t mcls = mk_hstr(L"Windows.Media.Transcoding.MediaTranscoder");
        void *mt = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(mcls, &mt)) && mt, "MediaTranscoder activate");
        pWindowsDeleteString(mcls);
        GuestPropVal cfg = { g_gpv_vtbl, 1, (IUnknown *)mt, NULL, NULL, 0 };
        HSTRING_t eid = mk_hstr(L"Some.Audio.Effect.ClassId.LongEnoughToHeapAlloc");
        HRESULT hr = ((fn_add_eff_cfg)VT(mt)[15])(mt, eid, 1, &cfg);
        CHECK(hr == S_OK && cfg.fired == 1, "MediaTranscoder::AddAudioEffectWithSettings SelfPin hr=0x%08lx fired=%d",
              (unsigned long)hr, cfg.fired);
        pWindowsDeleteString(eid);
    }

    VirtualFree(ro_pg, 0, MEM_RELEASE);
}


/* =========================================================================
 * 2. H38-UI-02: MSHTML downcast COM type confusion rejection + parity
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument   = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument2   = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_IHTMLDOMNode     = { 0x3050F5DA, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMNode3    = { 0x305106E0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLElement4    = { 0x3050F80F, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLBodyElement = { 0x3050F1D8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static int g_mock_qi_calls = 0;
typedef struct { void **vtbl; LONG refs; } BogusComMock;
static HRESULT WINAPI mock_QI(void *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    g_mock_qi_calls++;
    /* Return an invalid garbage pointer to trigger immediate crash if downcast trusts guest QI */
    *ppv = (void *)(uintptr_t)0x0000DEADu;
    return S_OK;
}
static ULONG WINAPI mock_AddRef(void *self) { return (ULONG)++((BogusComMock *)self)->refs; }
static ULONG WINAPI mock_Release(void *self) { return (ULONG)--((BogusComMock *)self)->refs; }
static void *g_mock_vtbl[8] = { (void *)mock_QI, (void *)mock_AddRef, (void *)mock_Release };

typedef HRESULT (WINAPI *fn_doc2_get_body)(void *, void **);
typedef HRESULT (WINAPI *fn_doc2_get_selection)(void *, void **);
typedef HRESULT (WINAPI *fn_doc2_create_el)(void *, BSTR, void **);
typedef HRESULT (WINAPI *fn_dom_append)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_dom_insert)(void *, void *, VARIANT, void **);
typedef HRESULT (WINAPI *fn_dom_remove)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_dom3_same)(void *, void *, VARIANT_BOOL *);
typedef HRESULT (WINAPI *fn_el4_set_attr_node)(void *, void *, void **);
typedef HRESULT (WINAPI *fn_sel_create_range)(void *, IDispatch **);
typedef HRESULT (WINAPI *fn_rng_cmp)(void *, BSTR, void *, LONG *);
typedef HRESULT (WINAPI *fn_rng_set_ep)(void *, BSTR, void *);
typedef HRESULT (WINAPI *fn_rng_bool)(void *, void *, VARIANT_BOOL *);

static void test_mshtml_h38_ui02(void)
{
    void *doc = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2, &doc);
    CHECK(SUCCEEDED(hr) && doc, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* IHTMLDocument2 vtable: 0..6 IDispatch, 7..17 props, 18 get_body (check by calling createElement at slot 59? No, safer: use IDispatch or check slots) */
    /* Use IDispatch::GetIDsOfNames/Invoke to create two elements & selection range without hardcoding IHTMLDocument2 slot offsets! */
    IDispatch *doc_disp = (IDispatch *)doc;
    VARIANT res1, res2, sel_v, rng_v;
    VariantInit(&res1); VariantInit(&res2); VariantInit(&sel_v); VariantInit(&rng_v);

    LPOLESTR nm_ce = (LPOLESTR)L"createElement";
    DISPID id_ce = 0;
    CHECK(SUCCEEDED(IDispatch_GetIDsOfNames(doc_disp, &IID_NULL, &nm_ce, 1, 0, &id_ce)), "GetIDsOfNames createElement");
    VARIANT arg_div; VariantInit(&arg_div); arg_div.vt = VT_BSTR; arg_div.bstrVal = pSysAllocString(L"div");
    DISPPARAMS dp1 = { &arg_div, NULL, 1, 0 };
    CHECK(SUCCEEDED(IDispatch_Invoke(doc_disp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res1, NULL, NULL)) && res1.vt == VT_DISPATCH && res1.pdispVal, "createElement 1");
    CHECK(SUCCEEDED(IDispatch_Invoke(doc_disp, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp1, &res2, NULL, NULL)) && res2.vt == VT_DISPATCH && res2.pdispVal, "createElement 2");
    pSysFreeString(arg_div.bstrVal);

    void *node1 = NULL, *node2 = NULL, *node1_3 = NULL, *el1_4 = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res1.pdispVal, &kIID_IHTMLDOMNode, &node1)) && node1, "QI node1");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res2.pdispVal, &kIID_IHTMLDOMNode, &node2)) && node2, "QI node2");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res1.pdispVal, &kIID_IHTMLDOMNode3, &node1_3)) && node1_3, "QI node1_3");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res1.pdispVal, &kIID_IHTMLElement4, &el1_4)) && el1_4, "QI el1_4");

    BogusComMock mock = { g_mock_vtbl, 1 };
    g_mock_qi_calls = 0;

    /* 1. DomNode::downcast_node must reject guest mock BEFORE QI */
    void *out_n = NULL;
    hr = ((fn_dom_append)VT(node1)[19])(node1, &mock, &out_n);
    CHECK(hr == E_INVALIDARG && out_n == NULL && g_mock_qi_calls == 0,
          "appendChild(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);

    VARIANT empty_v; VariantInit(&empty_v);
    hr = ((fn_dom_insert)VT(node1)[12])(node1, &mock, empty_v, &out_n);
    CHECK(hr == E_INVALIDARG && g_mock_qi_calls == 0,
          "insertBefore(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);

    hr = ((fn_dom_remove)VT(node1)[13])(node1, &mock, &out_n);
    CHECK(hr == E_INVALIDARG && g_mock_qi_calls == 0,
          "removeChild(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);

    /* IHTMLDOMNode3: slot 15 is isSameNode (let's verify: 7 textContent put/get, 9 localName, 10 prefix, 11 namespaceURI, 12 isEqualNode, 13 lookupNamespaceURI, 14 lookupPrefix, 15 isDefaultNamespace, 16 appendChild, 17 insertBefore, 18 removeChild, 19 replaceChild, 20 isSameNode) */
    /* 2. DomNode::downcast_attr must reject guest mock BEFORE QI (IHTMLElement4 slot 11 = setAttributeNode) */
    void *out_a = NULL;
    hr = ((fn_el4_set_attr_node)VT(el1_4)[11])(el1_4, &mock, &out_a);
    CHECK(hr == E_INVALIDARG && out_a == NULL && g_mock_qi_calls == 0,
          "setAttributeNode(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);

    /* 3. Legitimate DomNode::downcast_node still works (non-LAA i386 guest-low scratch path!) */
    hr = ((fn_dom_append)VT(node1)[19])(node1, node2, &out_n);
    CHECK(hr == S_OK && out_n != NULL, "appendChild(real node2) hr=0x%08lx", (unsigned long)hr);
    if (out_n) IUnknown_Release((IUnknown *)out_n);

    /* 4. HtmlTxtRangeObj::downcast via document.selection.createRange() */
    LPOLESTR nm_sel = (LPOLESTR)L"selection";
    DISPID id_sel = 0;
    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
    if (SUCCEEDED(IDispatch_GetIDsOfNames(doc_disp, &IID_NULL, &nm_sel, 1, 0, &id_sel)) &&
        SUCCEEDED(IDispatch_Invoke(doc_disp, id_sel, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &sel_v, NULL, NULL)) &&
        sel_v.vt == VT_DISPATCH && sel_v.pdispVal) {
        IDispatch *rng1 = NULL, *rng2 = NULL;
        /* IHTMLSelectionObject slot 7 = createRange */
        CHECK(SUCCEEDED(((fn_sel_create_range)VT(sel_v.pdispVal)[7])(sel_v.pdispVal, &rng1)) && rng1, "selection.createRange 1");
        CHECK(SUCCEEDED(((fn_sel_create_range)VT(sel_v.pdispVal)[7])(sel_v.pdispVal, &rng2)) && rng2, "selection.createRange 2");
        if (rng1 && rng2) {
            BSTR how = pSysAllocString(L"StartToStart");
            LONG cmp = 99;
            /* IHTMLTxtRange: 7 get_htmlText, 8 put_text, 9 get_text, 10 parentElement, 11 duplicate, 12 inRange, 13 isEqual, ..., 23 setEndPoint, 24 compareEndPoints */
            hr = ((fn_rng_cmp)VT(rng1)[24])(rng1, how, &mock, &cmp);
            CHECK(hr == E_INVALIDARG && g_mock_qi_calls == 0,
                  "compareEndPoints(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);
            hr = ((fn_rng_set_ep)VT(rng1)[23])(rng1, how, &mock);
            CHECK(hr == E_INVALIDARG && g_mock_qi_calls == 0,
                  "setEndPoint(mock) hr=0x%08lx qi_calls=%d", (unsigned long)hr, g_mock_qi_calls);
            VARIANT_BOOL vb = VARIANT_TRUE;
            hr = ((fn_rng_bool)VT(rng1)[12])(rng1, &mock, &vb);
            CHECK(hr == S_OK && vb == VARIANT_FALSE && g_mock_qi_calls == 0,
                  "inRange(mock) hr=0x%08lx vb=%d qi_calls=%d", (unsigned long)hr, (int)vb, g_mock_qi_calls);

            /* Legitimate HtmlTxtRangeObj::downcast still works! */
            cmp = 99;
            hr = ((fn_rng_cmp)VT(rng1)[24])(rng1, how, rng2, &cmp);
            CHECK(hr == S_OK && cmp == 0, "compareEndPoints(real rng2) hr=0x%08lx cmp=%ld", (unsigned long)hr, (long)cmp);
            pSysFreeString(how);
        }
        if (rng1) IDispatch_Release(rng1);
        if (rng2) IDispatch_Release(rng2);
        IDispatch_Release(sel_v.pdispVal);
    }

    IUnknown_Release((IUnknown *)el1_4);
    IUnknown_Release((IUnknown *)node1_3);
    IUnknown_Release((IUnknown *)node2);
    IUnknown_Release((IUnknown *)node1);
    IDispatch_Release(res2.pdispVal);
    IDispatch_Release(res1.pdispVal);
    IUnknown_Release((IUnknown *)doc);
}

/* =========================================================================
 * 3. H41-MEM-04: Task Scheduler 6 collections SelfPin + post-AppCall RO
 * ========================================================================= */
static const GUID kCLSID_TaskScheduler = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
static const GUID kIID_ITaskService    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *drop_target;
    void *ro_page;
    LONG ret_idx;
    int fired;
} DropIdxDisp;

static HRESULT WINAPI did_QI(void *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        ((DropIdxDisp *)self)->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI did_AddRef(void *self) { return (ULONG)++((DropIdxDisp *)self)->refs; }
static ULONG WINAPI did_Release(void *self) { return (ULONG)--((DropIdxDisp *)self)->refs; }
static HRESULT WINAPI did_GetTIC(void *self, UINT *c) { (void)self; *c = 0; return S_OK; }
static HRESULT WINAPI did_GetTI(void *self, UINT i, LCID l, ITypeInfo **t) { (void)self; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI did_GetIDs(void *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI did_Invoke(void *self, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    DropIdxDisp *d = (DropIdxDisp *)self;
    if (id == DISPID_VALUE) {
        if (d->drop_target && !d->fired) {
            d->fired = 1;
            IUnknown *t = d->drop_target;
            d->drop_target = NULL;
            IUnknown_Release(t);
        }
        if (d->ro_page) {
            DWORD old = 0;
            VirtualProtect(d->ro_page, 4096, PAGE_READONLY, &old);
        }
        if (res) {
            VariantInit(res);
            res->vt = VT_I4;
            res->lVal = d->ret_idx;
        }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static void *g_did_vtbl[7] = {
    (void *)did_QI, (void *)did_AddRef, (void *)did_Release,
    (void *)did_GetTIC, (void *)did_GetTI, (void *)did_GetIDs, (void *)did_Invoke
};

typedef HRESULT (WINAPI *fn_ts_get_folder)(void *, BSTR, void **);
typedef HRESULT (WINAPI *fn_ts_get_running)(void *, LONG, void **);
typedef HRESULT (WINAPI *fn_ts_new_task)(void *, DWORD, void **);
typedef HRESULT (WINAPI *fn_ts_connect)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
typedef HRESULT (WINAPI *fn_td_get_col)(void *, void **);
typedef HRESULT (WINAPI *fn_col_create)(void *, int, IDispatch **);
typedef HRESULT (WINAPI *fn_col_remove)(void *, VARIANT);
typedef HRESULT (WINAPI *fn_col_get_item)(void *, VARIANT, void **);
typedef HRESULT (WINAPI *fn_ev_get_vq)(void *, void **);
typedef HRESULT (WINAPI *fn_nv_create)(void *, BSTR, BSTR, void **);
typedef HRESULT (WINAPI *fn_tf_get_col)(void *, LONG, void **);

static void test_taskschd_h41_mem04(void)
{
    void *svc = NULL;
    HRESULT hr = pCoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, &svc);
    CHECK(SUCCEEDED(hr) && svc, "CoCreateInstance TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT emp; VariantInit(&emp);
    /* ITaskService: 7 GetFolder, 8 GetRunningTasks, 9 NewTask, 10 Connect */
    CHECK(SUCCEEDED(((fn_ts_connect)VT(svc)[10])(svc, emp, emp, emp, emp)), "ITaskService::Connect");

    void *def = NULL;
    CHECK(SUCCEEDED(((fn_ts_new_task)VT(svc)[9])(svc, 0, &def)) && def, "ITaskService::NewTask");

    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pg != NULL, "VirtualAlloc ro_pg taskschd");

    /* 1. TaskNamedValueCollection::get_Item (SelfPin + post-AppCall RO) */
    for (int sub = 0; sub < 2; sub++) {
        void *trigs = NULL;
        /* ITaskDefinition slot 9 = get_Triggers */
        CHECK(SUCCEEDED(((fn_td_get_col)VT(def)[9])(def, &trigs)) && trigs, "get_Triggers %d", sub);
        IDispatch *ev = NULL;
        /* ITriggerCollection slot 10 = Create(TASK_TRIGGER_EVENT=0) */
        CHECK(SUCCEEDED(((fn_col_create)VT(trigs)[10])(trigs, 0, &ev)) && ev, "Create EventTrigger %d", sub);
        void *vq = NULL;
        /* IEventTrigger: IDispatch(7) + ITrigger(13) = 20; 20..23 Sub/Delay, 24 = get_ValueQueries */
        CHECK(SUCCEEDED(((fn_ev_get_vq)VT(ev)[24])(ev, &vq)) && vq, "get_ValueQueries %d", sub);
        if (!vq) { IDispatch_Release(ev); IUnknown_Release((IUnknown *)trigs); continue; }
        BSTR bn = pSysAllocString(L"k1"), bv = pSysAllocString(L"v1");
        void *pair = NULL;
        /* ITaskNamedValueCollection: 7 get_Count, 8 get_Item, 9 _NewEnum, 10 Create */
        CHECK(SUCCEEDED(((fn_nv_create)VT(vq)[10])(vq, bn, bv, &pair)) && pair, "ValueQueries::Create %d", sub);
        if (pair) IUnknown_Release((IUnknown *)pair);
        pSysFreeString(bn); pSysFreeString(bv);
        IDispatch_Release(ev);
        IUnknown_Release((IUnknown *)trigs);

        DWORD old = 0;
        if (sub == 1) VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        DropIdxDisp idx_d = { g_did_vtbl, 1, (IUnknown *)vq, (sub == 1) ? ro_pg : NULL, 1, 0 };
        VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_DISPATCH; vidx.pdispVal = (IDispatch *)&idx_d;
        void *out_p = NULL;
        void **dst = (sub == 1) ? (void **)ro_pg : &out_p;
        hr = ((fn_col_get_item)VT(vq)[8])(vq, vidx, dst);
        if (sub == 0) {
            CHECK(hr == S_OK && idx_d.fired == 1 && out_p != NULL,
                  "TaskNamedValueCollection::get_Item SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, idx_d.fired);
            if (out_p) IUnknown_Release((IUnknown *)out_p);
        } else {
            CHECK(hr == E_POINTER && idx_d.fired == 1,
                  "TaskNamedValueCollection::get_Item RO hr=0x%08lx fired=%d", (unsigned long)hr, idx_d.fired);
            VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        }
    }

    /* 2. TriggerCollection::Remove (slot 11) SelfPin */
    {
        void *trigs = NULL;
        CHECK(SUCCEEDED(((fn_td_get_col)VT(def)[9])(def, &trigs)) && trigs, "get_Triggers remove");
        IDispatch *t = NULL;
        CHECK(SUCCEEDED(((fn_col_create)VT(trigs)[10])(trigs, 1 /* TIME */, &t)) && t, "Create TimeTrigger");
        if (t) IDispatch_Release(t);
        DropIdxDisp idx_d = { g_did_vtbl, 1, (IUnknown *)trigs, NULL, 1, 0 };
        VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_DISPATCH; vidx.pdispVal = (IDispatch *)&idx_d;
        hr = ((fn_col_remove)VT(trigs)[11])(trigs, vidx);
        CHECK(hr == S_OK && idx_d.fired == 1, "TriggerCollection::Remove SelfPin hr=0x%08lx fired=%d",
              (unsigned long)hr, idx_d.fired);
    }

    /* 3. ActionCollection::Remove (slot 13) SelfPin */
    {
        void *acts = NULL;
        /* ITaskDefinition slot 17 = get_Actions */
        CHECK(SUCCEEDED(((fn_td_get_col)VT(def)[17])(def, &acts)) && acts, "get_Actions remove");
        IDispatch *a = NULL;
        /* IActionCollection: 7 Count, 8 Item, 9 _NewEnum, 10 get_Xml, 11 put_Xml, 12 Create, 13 Remove */
        CHECK(SUCCEEDED(((fn_col_create)VT(acts)[12])(acts, 0 /* EXEC */, &a)) && a, "Create ExecAction");
        if (a) IDispatch_Release(a);
        DropIdxDisp idx_d = { g_did_vtbl, 1, (IUnknown *)acts, NULL, 1, 0 };
        VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_DISPATCH; vidx.pdispVal = (IDispatch *)&idx_d;
        hr = ((fn_col_remove)VT(acts)[13])(acts, vidx);
        CHECK(hr == S_OK && idx_d.fired == 1, "ActionCollection::Remove SelfPin hr=0x%08lx fired=%d",
              (unsigned long)hr, idx_d.fired);
    }

    /* 4. RunningTaskCollection::get_Item (slot 8) SelfPin */
    {
        void *rtc = NULL;
        CHECK(SUCCEEDED(((fn_ts_get_running)VT(svc)[8])(svc, 0, &rtc)) && rtc, "GetRunningTasks");
        DropIdxDisp idx_d = { g_did_vtbl, 1, (IUnknown *)rtc, NULL, 1, 0 };
        VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_DISPATCH; vidx.pdispVal = (IDispatch *)&idx_d;
        void *out_rt = NULL;
        hr = ((fn_col_get_item)VT(rtc)[8])(rtc, vidx, &out_rt);
        CHECK((hr == S_OK || hr == E_INVALIDARG) && idx_d.fired == 1,
              "RunningTaskCollection::get_Item SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, idx_d.fired);
        if (out_rt) IUnknown_Release((IUnknown *)out_rt);
    }

    /* 5-6. RegisteredTaskCollection::get_Item & FolderCollection::get_Item (slot 8) SelfPin */
    {
        void *root = NULL;
        BSTR bslash = pSysAllocString(L"\\");
        CHECK(SUCCEEDED(((fn_ts_get_folder)VT(svc)[7])(svc, bslash, &root)) && root, "GetFolder root");
        pSysFreeString(bslash);
        if (root) {
            /* ITaskFolder: 7 Name, 8 Path, 9 GetFolder, 10 GetFolders, 11 CreateFolder, 12 DeleteFolder, 13 GetTask, 14 GetTasks */
            void *tasks = NULL;
            CHECK(SUCCEEDED(((fn_tf_get_col)VT(root)[14])(root, 0, &tasks)) && tasks, "GetTasks");
            DropIdxDisp idx1 = { g_did_vtbl, 1, (IUnknown *)tasks, NULL, 1, 0 };
            VARIANT v1; VariantInit(&v1); v1.vt = VT_DISPATCH; v1.pdispVal = (IDispatch *)&idx1;
            void *out_t = NULL;
            hr = ((fn_col_get_item)VT(tasks)[8])(tasks, v1, &out_t);
            CHECK((hr == S_OK || hr == E_INVALIDARG) && idx1.fired == 1,
                  "RegisteredTaskCollection::get_Item SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, idx1.fired);
            if (out_t) IUnknown_Release((IUnknown *)out_t);

            void *folders = NULL;
            CHECK(SUCCEEDED(((fn_tf_get_col)VT(root)[10])(root, 0, &folders)) && folders, "GetFolders");
            DropIdxDisp idx2 = { g_did_vtbl, 1, (IUnknown *)folders, NULL, 1, 0 };
            VARIANT v2; VariantInit(&v2); v2.vt = VT_DISPATCH; v2.pdispVal = (IDispatch *)&idx2;
            void *out_f = NULL;
            hr = ((fn_col_get_item)VT(folders)[8])(folders, v2, &out_f);
            CHECK((hr == S_OK || hr == E_INVALIDARG) && idx2.fired == 1,
                  "FolderCollection::get_Item SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, idx2.fired);
            if (out_f) IUnknown_Release((IUnknown *)out_f);

            IUnknown_Release((IUnknown *)root);
        }
    }

    VirtualFree(ro_pg, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)def);
    IUnknown_Release((IUnknown *)svc);
}

/* =========================================================================
 * 4. H38-COM-02: CreateTypeInfo2Impl::ensure_layout & COM callers SelfPin
 * ========================================================================= */
typedef struct {
    ITypeInfoVtbl *vtbl;
    LONG refs;
    IUnknown *drop_target;
    void *ro_page;
    TYPEATTR attr;
    int fired;
} DropTypeInfo;

static HRESULT WINAPI dti_QI(ITypeInfo *self, REFIID riid, void **ppv)
{
    DropTypeInfo *d = (DropTypeInfo *)self;
    if (d->drop_target && !d->fired) {
        d->fired = 1;
        IUnknown *t = d->drop_target;
        d->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (d->ro_page) {
        DWORD old = 0;
        VirtualProtect(d->ro_page, 4096, PAGE_READONLY, &old);
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ITypeInfo)) {
        d->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dti_AddRef(ITypeInfo *self) { return (ULONG)++((DropTypeInfo *)self)->refs; }
static ULONG WINAPI dti_Release(ITypeInfo *self) { return (ULONG)--((DropTypeInfo *)self)->refs; }
static HRESULT WINAPI dti_GetTypeAttr(ITypeInfo *self, TYPEATTR **out)
{
    DropTypeInfo *d = (DropTypeInfo *)self;
    if (d->drop_target && !d->fired) {
        d->fired = 1;
        IUnknown *t = d->drop_target;
        d->drop_target = NULL;
        IUnknown_Release(t);
    }
    if (d->ro_page) {
        DWORD old = 0;
        VirtualProtect(d->ro_page, 4096, PAGE_READONLY, &old);
    }
    *out = &d->attr;
    return S_OK;
}
static void WINAPI dti_ReleaseTypeAttr(ITypeInfo *self, TYPEATTR *p) { (void)self; (void)p; }
static HRESULT WINAPI dti_Stub(ITypeInfo *self) { (void)self; return E_NOTIMPL; }
static void WINAPI dti_VoidStub(ITypeInfo *self, void *p) { (void)self; (void)p; }

static ITypeInfoVtbl g_dti_vtbl = {
    dti_QI, dti_AddRef, dti_Release,
    dti_GetTypeAttr,
    (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub,
    (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub,
    (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub,
    (void *)dti_Stub, (void *)dti_Stub, (void *)dti_Stub,
    dti_ReleaseTypeAttr,
    (void *)dti_VoidStub, (void *)dti_VoidStub
};

static ICreateTypeInfo *make_dirty_cti(ICreateTypeLib2 **out_lib, TYPEKIND tk, DropTypeInfo *mock_ti)
{
    ICreateTypeLib2 *lib = NULL;
    ICreateTypeInfo *cti = NULL;
    SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = pCreateTypeLib2(sk, L"Z:\\nonexistent_h38_com02.tlb", &lib);
    CHECK(SUCCEEDED(hr) && lib, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!lib) return NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(lib, (LPOLESTR)L"IFoo", tk, &cti);
    CHECK(SUCCEEDED(hr) && cti, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (!cti) { ICreateTypeLib2_Release(lib); return NULL; }
    HREFTYPE href = 0;
    CHECK(SUCCEEDED(ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)mock_ti, &href)), "AddRefTypeInfo");
    if (tk == TKIND_INTERFACE) {
        CHECK(SUCCEEDED(ICreateTypeInfo_AddImplType(cti, 0, href)), "AddImplType");
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 0x1234;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd)), "AddFuncDesc");
        LPOLESTR fn_nm = (LPOLESTR)L"DoIt";
        CHECK(SUCCEEDED(ICreateTypeInfo_SetFuncAndParamNames(cti, 0, &fn_nm, 1)), "SetFuncAndParamNames");
    } else {
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 0x2001;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_USERDEFINED;
        vd.elemdescVar.tdesc.hreftype = href;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddVarDesc(cti, 0, &vd)), "AddVarDesc");
    }
    *out_lib = lib;
    return cti;
}

static void test_oleaut32_h38_com02(void)
{
    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pg != NULL, "VirtualAlloc ro_pg oleaut32");

    /* 1. LayOut() SelfPin */
    {
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.guid = IID_IUnknown;
        mock.attr.typekind = TKIND_INTERFACE;
        mock.attr.cbSizeVft = 3 * sizeof(void *);
        mock.attr.cbSizeInstance = 8;
        mock.attr.cbAlignment = 4;
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_INTERFACE, &mock);
        if (cti) {
            ICreateTypeLib2_Release(lib); /* cti now holds last external ref on itself+lib */
            mock.drop_target = (IUnknown *)cti;
            HRESULT hr = ICreateTypeInfo_LayOut(cti);
            CHECK(hr == S_OK && mock.fired == 1, "LayOut SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, mock.fired);
        }
    }

    /* 2. GetTypeAttr() (interface) SelfPin */
    {
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.guid = IID_IUnknown;
        mock.attr.typekind = TKIND_INTERFACE;
        mock.attr.cbSizeVft = 3 * sizeof(void *);
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_INTERFACE, &mock);
        if (cti) {
            ITypeInfo *ti = NULL;
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cti, &IID_ITypeInfo, (void **)&ti)) && ti, "QI ITypeInfo");
            ICreateTypeInfo_Release(cti);
            ICreateTypeLib2_Release(lib);
            mock.drop_target = (IUnknown *)ti;
            TYPEATTR *ta = NULL;
            HRESULT hr = ITypeInfo_GetTypeAttr(ti, &ta);
            CHECK(hr == S_OK && mock.fired == 1 && ta != NULL,
                  "GetTypeAttr(iface) SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, mock.fired);
            /* Note: ti was released by mock callback, so ta belongs to destroyed ti (already freed on dtor? No, live_typeattrs only tracks) */
        }
    }

    /* 3. GetTypeAttr() & GetVarDesc() on TKIND_RECORD (triggers ctl_td_layout + var_snap/new_oInst BoxVec) */
    for (int sub = 0; sub < 2; sub++) {
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.typekind = TKIND_RECORD;
        mock.attr.cbSizeInstance = 16;
        mock.attr.cbAlignment = 8;
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_RECORD, &mock);
        if (cti) {
            ITypeInfo *ti = NULL;
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cti, &IID_ITypeInfo, (void **)&ti)) && ti, "QI ITypeInfo rec %d", sub);
            ICreateTypeInfo_Release(cti);
            ICreateTypeLib2_Release(lib);
            mock.drop_target = (IUnknown *)ti;
            if (sub == 0) {
                TYPEATTR *ta = NULL;
                HRESULT hr = ITypeInfo_GetTypeAttr(ti, &ta);
                CHECK(hr == S_OK && mock.fired == 1 && ta != NULL && ta->cbSizeInstance == 16,
                      "GetTypeAttr(record) SelfPin hr=0x%08lx fired=%d sz=%lu",
                      (unsigned long)hr, mock.fired, ta ? (unsigned long)ta->cbSizeInstance : 0ul);
            } else {
                VARDESC *vd = NULL;
                HRESULT hr = ITypeInfo_GetVarDesc(ti, 0, &vd);
                CHECK(hr == S_OK && mock.fired == 1 && vd != NULL,
                      "GetVarDesc SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, mock.fired);
            }
        }
    }

    /* 4. GetFuncDesc() SelfPin */
    {
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.guid = IID_IUnknown;
        mock.attr.typekind = TKIND_INTERFACE;
        mock.attr.cbSizeVft = 3 * sizeof(void *);
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_INTERFACE, &mock);
        if (cti) {
            ITypeInfo *ti = NULL;
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cti, &IID_ITypeInfo, (void **)&ti)) && ti, "QI ITypeInfo fd");
            ICreateTypeInfo_Release(cti);
            ICreateTypeLib2_Release(lib);
            mock.drop_target = (IUnknown *)ti;
            FUNCDESC *fd = NULL;
            HRESULT hr = ITypeInfo_GetFuncDesc(ti, 0, &fd);
            CHECK(hr == S_OK && mock.fired == 1 && fd != NULL,
                  "GetFuncDesc SelfPin hr=0x%08lx fired=%d", (unsigned long)hr, mock.fired);
        }
    }

    /* 5. GetNames() SelfPin + post-AppCall RO out buffer */
    {
        DWORD old = 0;
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.guid = IID_IUnknown;
        mock.attr.typekind = TKIND_INTERFACE;
        mock.attr.cbSizeVft = 3 * sizeof(void *);
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_INTERFACE, &mock);
        if (cti) {
            ITypeInfo *ti = NULL;
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cti, &IID_ITypeInfo, (void **)&ti)) && ti, "QI ITypeInfo gn");
            ICreateTypeInfo_Release(cti);
            ICreateTypeLib2_Release(lib);
            mock.drop_target = (IUnknown *)ti;
            mock.ro_page = ro_pg;
            BSTR names[2] = { NULL, NULL };
            HRESULT hr = ITypeInfo_GetNames(ti, 0x1234, names, 2, (UINT *)ro_pg);
            CHECK(hr == E_POINTER && mock.fired == 1 && names[0] == NULL,
                  "GetNames SelfPin+RO hr=0x%08lx fired=%d names[0]=%p", (unsigned long)hr, mock.fired, (void *)names[0]);
            VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        }
    }

    /* 6. GetFuncIndexOfMemId() SelfPin + post-AppCall RO out buffer */
    {
        DWORD old = 0;
        VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        DropTypeInfo mock = { &g_dti_vtbl, 1, NULL, NULL, {0}, 0 };
        mock.attr.guid = IID_IUnknown;
        mock.attr.typekind = TKIND_INTERFACE;
        mock.attr.cbSizeVft = 3 * sizeof(void *);
        ICreateTypeLib2 *lib = NULL;
        ICreateTypeInfo *cti = make_dirty_cti(&lib, TKIND_INTERFACE, &mock);
        if (cti) {
            ITypeInfo2 *ti2 = NULL;
            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cti, &IID_ITypeInfo2, (void **)&ti2)) && ti2, "QI ITypeInfo2 gfi");
            ICreateTypeInfo_Release(cti);
            ICreateTypeLib2_Release(lib);
            mock.drop_target = (IUnknown *)ti2;
            mock.ro_page = ro_pg;
            HRESULT hr = ITypeInfo2_GetFuncIndexOfMemId(ti2, 0x1234, INVOKE_FUNC, (UINT *)ro_pg);
            CHECK(hr == E_POINTER && mock.fired == 1,
                  "GetFuncIndexOfMemId SelfPin+RO hr=0x%08lx fired=%d", (unsigned long)hr, mock.fired);
            VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
        }
    }

    VirtualFree(ro_pg, 0, MEM_RELEASE);
}

/* =========================================================================
 * 5. H42-COM-06: FontConnEnum::Next staging & atomic rollback (oleaut32_ext)
 * ========================================================================= */
static const GUID kIID_IFont                    = { 0xBEF6E002, 0xA874, 0x101A, { 0x8B,0xBA,0x00,0xAA,0x00,0x30,0x0C,0xAB } };
static const GUID kIID_IConnectionPointContainer= { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_IPropertyNotifySink      = { 0x9BFBBC02, 0xEFF1, 0x101A, { 0x84,0xED,0x00,0xAA,0x00,0x34,0x1D,0x07 } };

typedef struct { void *pUnk; DWORD dwCookie; } TestConnectData;
typedef struct {
    void **vtbl;
    LONG refs;
    void *ro_page;
    int flip_on_addref;
    int addrefs;
} FontSinkMock;

static HRESULT WINAPI fsink_QI(void *self, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IPropertyNotifySink)) {
        ((FontSinkMock *)self)->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsink_AddRef(void *self)
{
    FontSinkMock *s = (FontSinkMock *)self;
    s->addrefs++;
    if (s->flip_on_addref && s->ro_page && s->addrefs == s->flip_on_addref) {
        DWORD old = 0;
        VirtualProtect(s->ro_page, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)++s->refs;
}
static ULONG WINAPI fsink_Release(void *self) { return (ULONG)--((FontSinkMock *)self)->refs; }
static HRESULT WINAPI fsink_OnChanged(void *self, DISPID id) { (void)self; (void)id; return S_OK; }
static HRESULT WINAPI fsink_OnReqEdit(void *self, DISPID id) { (void)self; (void)id; return S_OK; }
static void *g_fsink_vtbl[5] = {
    (void *)fsink_QI, (void *)fsink_AddRef, (void *)fsink_Release,
    (void *)fsink_OnChanged, (void *)fsink_OnReqEdit
};

typedef HRESULT (WINAPI *fn_cpc_find)(void *, REFIID, void **);
typedef HRESULT (WINAPI *fn_cp_advise)(void *, IUnknown *, DWORD *);
typedef HRESULT (WINAPI *fn_cp_unadvise)(void *, DWORD);
typedef HRESULT (WINAPI *fn_cp_enum)(void *, void **);
typedef HRESULT (WINAPI *fn_ec_next)(void *, ULONG, TestConnectData *, ULONG *);

static void test_oleaut32_h42_com06(void)
{
    if (!pOleCreateFontIndirect) return;
    void *font = NULL, *cpc = NULL, *cp = NULL, *en = NULL;
    HRESULT hr = pOleCreateFontIndirect(NULL, &kIID_IFont, &font);
    CHECK(SUCCEEDED(hr) && font, "OleCreateFontIndirect hr=0x%08lx", (unsigned long)hr);
    if (!font) return;
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)font, &kIID_IConnectionPointContainer, &cpc)) && cpc, "QI CPC");
    /* IConnectionPointContainer: 3 EnumConnectionPoints, 4 FindConnectionPoint */
    CHECK(SUCCEEDED(((fn_cpc_find)VT(cpc)[4])(cpc, &kIID_IPropertyNotifySink, &cp)) && cp, "FindConnectionPoint");

    void *ro_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pg != NULL, "VirtualAlloc ro_pg h42_com06");

    FontSinkMock s1 = { g_fsink_vtbl, 1, NULL, 0, 0 };
    FontSinkMock s2 = { g_fsink_vtbl, 1, ro_pg, 0, 0 };
    DWORD ck1 = 0, ck2 = 0;
    /* IConnectionPoint: 5 Advise, 6 Unadvise, 7 EnumConnections */
    CHECK(SUCCEEDED(((fn_cp_advise)VT(cp)[5])(cp, (IUnknown *)&s1, &ck1)), "Advise s1");
    CHECK(SUCCEEDED(((fn_cp_advise)VT(cp)[5])(cp, (IUnknown *)&s2, &ck2)), "Advise s2");
    CHECK(SUCCEEDED(((fn_cp_enum)VT(cp)[7])(cp, &en)) && en, "EnumConnections");

    /* Arm s2 to flip *got page to PAGE_READONLY during Next()'s com_addref_safe loop!
     * Before H42-COM-06 fix: out[0] & out[1] were poked before *got failed, leaving released s1/s2 in out[]! */
    LONG refs_s1_before = s1.refs, refs_s2_before = s2.refs;
    s2.flip_on_addref = s2.addrefs + 1;
    TestConnectData out_cd[2];
    memset(out_cd, 0, sizeof(out_cd));
    hr = ((fn_ec_next)VT(en)[3])(en, 2, out_cd, (ULONG *)ro_pg);
    CHECK(hr == E_POINTER, "FontConnEnum::Next RO got hr=0x%08lx", (unsigned long)hr);
    CHECK(out_cd[0].pUnk == NULL && out_cd[1].pUnk == NULL,
          "FontConnEnum::Next must not leave released pointers in out[] (got %p, %p)", out_cd[0].pUnk, out_cd[1].pUnk);
    CHECK(s1.refs == refs_s1_before && s2.refs == refs_s2_before,
          "FontConnEnum::Next rollback refcounts (%ld==%ld, %ld==%ld)",
          (long)s1.refs, (long)refs_s1_before, (long)s2.refs, (long)refs_s2_before);

    /* Cursor must not have advanced on failure: subsequent Next() with writable got must return both! */
    DWORD old = 0;
    VirtualProtect(ro_pg, 4096, PAGE_READWRITE, &old);
    s2.flip_on_addref = 0;
    ULONG fetched = 0;
    hr = ((fn_ec_next)VT(en)[3])(en, 2, out_cd, &fetched);
    CHECK(hr == S_OK && fetched == 2 && out_cd[0].pUnk != NULL && out_cd[1].pUnk != NULL,
          "FontConnEnum::Next retry after rollback hr=0x%08lx fetched=%lu", (unsigned long)hr, (unsigned long)fetched);
    if (out_cd[0].pUnk) IUnknown_Release((IUnknown *)out_cd[0].pUnk);
    if (out_cd[1].pUnk) IUnknown_Release((IUnknown *)out_cd[1].pUnk);

    IUnknown_Release((IUnknown *)en);
    ((fn_cp_unadvise)VT(cp)[6])(cp, ck1);
    ((fn_cp_unadvise)VT(cp)[6])(cp, ck2);
    VirtualFree(ro_pg, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)cp);
    IUnknown_Release((IUnknown *)cpc);
    IUnknown_Release((IUnknown *)font);
}

/* =========================================================================
 * 6. H42-COM-09: WinRT GetMany actual-before-out ordering (winrt_classes_ext)
 * ========================================================================= */
static const GUID kIID_IIterable_XmlNode = { 0xf1146ffc, 0x8c92, 0x56e8, { 0x93,0xf1,0x71,0x1f,0x86,0x72,0x26,0x33 } };
typedef HRESULT (WINAPI *fn_get_children)(void *, void **);
typedef HRESULT (WINAPI *fn_iter_first)(void *, void **);
typedef HRESULT (WINAPI *fn_iter_getmany)(void *, uint32_t, void **, uint32_t *);
typedef HRESULT (WINAPI *fn_append_child)(void *, void *, void **);

static void test_winrt_h42_com09(void)
{
    HSTRING_t cls = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
    void *doc = NULL, *el = NULL, *ch = NULL, *node = NULL, *chnode = NULL, *app_out = NULL;
    void *list = NULL, *iterb = NULL, *iter = NULL;
    CHECK(SUCCEEDED(pRoActivateInstance(cls, &doc)) && doc, "H42-COM-09 XmlDocument");
    HSTRING_t t1 = mk_hstr(L"root"), t2 = mk_hstr(L"child");
    CHECK(SUCCEEDED(((fn_create_el)VT(doc)[9])(doc, t1, &el)) && el, "H42-COM-09 el");
    CHECK(SUCCEEDED(((fn_create_el)VT(doc)[9])(doc, t2, &ch)) && ch, "H42-COM-09 ch");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)el, &kIID_IXmlNode, &node)) && node, "H42-COM-09 node");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ch, &kIID_IXmlNode, &chnode)) && chnode, "H42-COM-09 chnode");
    /* IXmlNode slot 22 = AppendChild, slot 11 = get_ChildNodes */
    CHECK(SUCCEEDED(((fn_append_child)VT(node)[22])(node, chnode, &app_out)), "H42-COM-09 AppendChild");
    if (app_out) IUnknown_Release((IUnknown *)app_out);
    CHECK(SUCCEEDED(((fn_get_children)VT(node)[11])(node, &list)) && list, "H42-COM-09 get_ChildNodes");
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)list, &kIID_IIterable_XmlNode, &iterb)) && iterb, "H42-COM-09 QI IIterable");
    CHECK(SUCCEEDED(((fn_iter_first)VT(iterb)[6])(iterb, &iter)) && iter, "H42-COM-09 First");

    /* Allocate 2 adjacent pages: page 0 RW, page 1 RO, so out[] straddles RW->RO -> fails atomically */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "H42-COM-09 VirtualAlloc 2 pages");
    DWORD old = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &old);
    void **straddle_out = (void **)(pages + 4096 - sizeof(void *) / 2);
    uint32_t actual = 77;
    /* IIterator: 6 Current, 7 HasCurrent, 8 MoveNext, 9 GetMany */
    HRESULT hr = ((fn_iter_getmany)VT(iter)[9])(iter, 1, straddle_out, &actual);
    CHECK(hr == E_POINTER && actual == 77, "GetMany RW->RO straddle hr=0x%08lx actual=%u", (unsigned long)hr, (unsigned)actual);

    /* Legitimate GetMany still succeeds with cursor intact! */
    void *got_item = NULL;
    hr = ((fn_iter_getmany)VT(iter)[9])(iter, 1, &got_item, &actual);
    CHECK(hr == S_OK && actual == 1 && got_item != NULL,
          "GetMany valid after straddle fail hr=0x%08lx actual=%u", (unsigned long)hr, (unsigned)actual);
    if (got_item) IUnknown_Release((IUnknown *)got_item);

    VirtualFree(pages, 0, MEM_RELEASE);
    IUnknown_Release((IUnknown *)iter);
    IUnknown_Release((IUnknown *)iterb);
    IUnknown_Release((IUnknown *)list);
    IUnknown_Release((IUnknown *)chnode);
    IUnknown_Release((IUnknown *)node);
    IUnknown_Release((IUnknown *)ch);
    IUnknown_Release((IUnknown *)el);
    IUnknown_Release((IUnknown *)doc);
    pWindowsDeleteString(t1);
    pWindowsDeleteString(t2);
    pWindowsDeleteString(cls);
}

int main(void)
{
    HMODULE hOle32   = LoadLibraryA("ole32.dll");
    HMODULE hOleAut  = LoadLibraryA("oleaut32.dll");
    HMODULE hComBase = LoadLibraryA("combase.dll");
    CHECK(hOle32 && hOleAut && hComBase, "LoadLibrary ole32/oleaut32/combase");
    if (!hOle32 || !hOleAut || !hComBase) return 1;

    pCoInitializeEx      = (pfn_CoInitializeEx)GetProcAddress(hOle32, "CoInitializeEx");
    pCoUninitialize      = (pfn_CoUninitialize)GetProcAddress(hOle32, "CoUninitialize");
    pCoCreateInstance    = (pfn_CoCreateInstance)GetProcAddress(hOle32, "CoCreateInstance");
    pRoInitialize        = (pfn_RoInitialize)GetProcAddress(hComBase, "RoInitialize");
    pRoActivateInstance  = (pfn_RoActivateInstance)GetProcAddress(hComBase, "RoActivateInstance");
    pWindowsCreateString = (pfn_WindowsCreateString)GetProcAddress(hComBase, "WindowsCreateString");
    pWindowsDeleteString = (pfn_WindowsDeleteString)GetProcAddress(hComBase, "WindowsDeleteString");
    pSysAllocString      = (pfn_SysAllocString)GetProcAddress(hOleAut, "SysAllocString");
    pSysFreeString       = (pfn_SysFreeString)GetProcAddress(hOleAut, "SysFreeString");
    pCreateTypeLib2      = (pfn_CreateTypeLib2)GetProcAddress(hOleAut, "CreateTypeLib2");
    pOleCreateFontIndirect = (pfn_OleCreateFontIndirect)GetProcAddress(hOleAut, "OleCreateFontIndirect");

    CHECK(pCoInitializeEx && pCoCreateInstance && pRoInitialize && pRoActivateInstance &&
          pWindowsCreateString && pWindowsDeleteString && pSysAllocString && pSysFreeString && pCreateTypeLib2,
          "Resolve COM/WinRT/OLEAUT32 exports");
    if (g_fail) return 1;

    pCoInitializeEx(NULL, COINIT_MULTITHREADED);
    pRoInitialize(1 /* RO_INIT_MULTITHREADED */);

    test_winrt_h38_ui01();
    test_mshtml_h38_ui02();
    test_taskschd_h41_mem04();
    test_oleaut32_h38_com02();
    test_oleaut32_h42_com06();
    test_winrt_h42_com09();

    pCoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H38_P0_WINRT_MSHTML_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_H38_P0_WINRT_MSHTML_1440 OK\n");
    return 0;
}
