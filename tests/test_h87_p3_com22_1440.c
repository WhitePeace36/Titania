/*
 * Regression test for Hunt 87 P3 COM22 (H84-AV-12 Part 22 + H87-PRF-06):
 * Fault-safe COM out-pointer / caller-buffer / BSTR / VARIANT / multi-out
 * non-clobber / refcount zero-leak verification across:
 *   1. src/p2_web_ifaces.cpp
 *   2. src/p2_web_mshtml_classes.cpp
 *   3. src/mshtml_dom.cpp
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <ocidl.h>
#include <docobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(kCLSID_HTMLDocument,           0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13);
DEF_GUID(kCLSID_HTMLPopup,              0x3050F667, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kCLSID_PersistentZoneId,       0x0968E258, 0x16C7, 0x4DBA, 0xAA,0x86,0x46,0x2D,0xD6,0x1E,0x31,0xA3);
DEF_GUID(kCLSID_AboutProtocol,          0x3050F406, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kCLSID_IImgCtx,                0x3050F3D6, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kCLSID_CAnchorBrowsePropPage,  0x3050F3BB, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kCLSID_SoftDistExt,            0xB15B8DC0, 0xC7E1, 0x11D0, 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71);
DEF_GUID(kCLSID_XMLDSOControl,          0x550DDA30, 0x0541, 0x11D2, 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39);
DEF_GUID(kCLSID_SAXXMLReader60,         0x88D96A0C, 0xF192, 0x11D4, 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5);

DEF_GUID(kIID_ISoftDistExt,             0xB15B8DC1, 0xC7E1, 0x11D0, 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71);
DEF_GUID(kIID_IDSOControl,              0x310AFA62, 0x0575, 0x11D2, 0x9C,0xA9,0x00,0x60,0xB0,0xEC,0x3D,0x39);
DEF_GUID(kIID_IVBSAXXMLReader,          0x8C033CAA, 0x6CD6, 0x4F73, 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F);
DEF_GUID(kIID_IZoneIdentifier,          0xCD45F185, 0x1B21, 0x48E2, 0x96,0x7B,0xEA,0xD7,0x43,0xA8,0x91,0x4E);
DEF_GUID(kIID_IInternetProtocolInfo,    0x79EAC9EC, 0xBAF9, 0x11CE, 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEF_GUID(kIID_IInternetPriority,        0x79EAC9EB, 0xBAF9, 0x11CE, 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEF_GUID(kIID_IImgCtx,                  0x3050F3D7, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kIID_IHTMLDocument6,           0x30510417, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(kIID_IHTMLDOMRange,            0x305104AE, 0x98B5, 0x11CF, 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B);

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* ================================================================== Part 1: p2_web_ifaces.cpp */

typedef struct {
    ULONG cbSize;
    DWORD dwFlags;
    DWORD dwAdState;
    LPWSTR szTitle;
    LPWSTR szAbstract;
    LPWSTR szHREF;
    DWORD dwInstalledVersionMS;
    DWORD dwInstalledVersionLS;
    DWORD dwUpdateVersionMS;
    DWORD dwUpdateVersionLS;
    DWORD dwAdvertisedVersionMS;
    DWORD dwAdvertisedVersionLS;
    DWORD dwReserved;
} SOFTDISTINFO_t;

typedef HRESULT (WINAPI *fn_ProcessSoftDist)(void *self, LPCWSTR url, IUnknown *el, SOFTDISTINFO_t *sdi);
typedef HRESULT (WINAPI *fn_GetCodeBase)(void *self, LPWSTR *szCodeBase, DWORD *dwMaxSize);
typedef HRESULT (WINAPI *fn_AsyncInstall)(void *self, void *pbc, void *res, DWORD flags, const void *lpcbh);
typedef HRESULT (WINAPI *fn_GetBoolOut)(void *self, BOOL *out);
typedef HRESULT (WINAPI *fn_GetLongOut)(void *self, LONG *out);
typedef HRESULT (WINAPI *fn_GetBstrOut)(void *self, BSTR *out);
typedef HRESULT (WINAPI *fn_PutBstrIn)(void *self, BSTR val);
typedef HRESULT (WINAPI *fn_GetProperty)(void *self, BSTR name, VARIANT *val);

static void test_p2_web_ifaces(void)
{
    /* 1. SoftDistExt: multi-out partial bad pointers + RO/NA + happy path */
    IUnknown *sde = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SoftDistExt, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_ISoftDistExt, (void **)&sde);
    CHECK(hr == S_OK && sde != NULL, "CoCreateInstance(SoftDistExt) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sde) {
        void **vt = *(void ***)sde;
        fn_ProcessSoftDist proc_sd = (fn_ProcessSoftDist)vt[3];
        fn_GetCodeBase first_cb    = (fn_GetCodeBase)vt[4];
        fn_GetCodeBase next_cb     = (fn_GetCodeBase)vt[5];
        fn_AsyncInstall async_inst = (fn_AsyncInstall)vt[6];

        CHECK(proc_sd(sde, L"http://example.invalid/app.cdf", NULL, (SOFTDISTINFO_t *)g_ro_page) == E_INVALIDARG,
              "SoftDistExt::ProcessSoftDist(RO)");
        CHECK(proc_sd(sde, L"http://example.invalid/app.cdf", NULL, (SOFTDISTINFO_t *)g_na_page) == E_POINTER,
              "SoftDistExt::ProcessSoftDist(NA)");

        SOFTDISTINFO_t sdi;
        memset(&sdi, 0, sizeof(sdi));
        sdi.cbSize = sizeof(sdi);
        hr = proc_sd(sde, L"http://example.invalid/app.cdf", NULL, &sdi);
        CHECK(SUCCEEDED(hr), "SoftDistExt::ProcessSoftDist(RW) hr=0x%08lx", (unsigned long)hr);

        /* Multi-out partial bad pointer: valid szCodeBase + RO dwMaxSize must NOT clobber szCodeBase */
        LPWSTR sentinel_str = (LPWSTR)(uintptr_t)0x12345678u;
        DWORD sentinel_sz = 0xCAFEBABEu;
        hr = first_cb(sde, &sentinel_str, (DWORD *)g_ro_page);
        CHECK(hr == E_POINTER && sentinel_str == (LPWSTR)(uintptr_t)0x12345678u,
              "SoftDistExt::GetFirstCodeBase(RW, RO) hr=0x%08lx str=%p", (unsigned long)hr, (void *)sentinel_str);
        hr = first_cb(sde, (LPWSTR *)g_ro_page, &sentinel_sz);
        CHECK(hr == E_POINTER && sentinel_sz == 0xCAFEBABEu,
              "SoftDistExt::GetFirstCodeBase(RO, RW) hr=0x%08lx sz=0x%lx", (unsigned long)hr, (unsigned long)sentinel_sz);
        hr = next_cb(sde, &sentinel_str, (DWORD *)g_na_page);
        CHECK(hr == E_POINTER && sentinel_str == (LPWSTR)(uintptr_t)0x12345678u,
              "SoftDistExt::GetNextCodeBase(RW, NA) hr=0x%08lx str=%p", (unsigned long)hr, (void *)sentinel_str);

        /* Happy path GetFirstCodeBase */
        LPWSTR cb_url = (LPWSTR)(uintptr_t)0x1;
        DWORD cb_sz = 999;
        hr = first_cb(sde, &cb_url, &cb_sz);
        CHECK(hr == S_OK || hr == E_FAIL, "SoftDistExt::GetFirstCodeBase(RW, RW) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && cb_url) CoTaskMemFree(cb_url);

        CHECK(async_inst(sde, NULL, NULL, 0, g_na_page) == E_INVALIDARG,
              "SoftDistExt::AsyncInstallDistributionUnit(NA)");
        CHECK(IUnknown_Release(sde) == 0, "SoftDistExt final release");
    }

    /* 2. XMLDSOControl: scalar out-params NULL/RO/NA + RW round-trip */
    IUnknown *dso = NULL;
    hr = CoCreateInstance(&kCLSID_XMLDSOControl, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IDSOControl, (void **)&dso);
    CHECK(hr == S_OK && dso != NULL, "CoCreateInstance(XMLDSOControl) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dso) {
        void **vt = *(void ***)dso;
        fn_GetBoolOut get_java  = (fn_GetBoolOut)vt[9];
        fn_GetLongOut get_ready = (fn_GetLongOut)vt[11];

        CHECK(get_java(dso, NULL) == E_POINTER, "DSO get_JavaDSOCompatible(NULL)");
        CHECK(get_java(dso, (BOOL *)g_ro_page) == E_POINTER, "DSO get_JavaDSOCompatible(RO)");
        CHECK(get_java(dso, (BOOL *)g_na_page) == E_POINTER, "DSO get_JavaDSOCompatible(NA)");
        BOOL jb = 42;
        CHECK(get_java(dso, &jb) == S_OK, "DSO get_JavaDSOCompatible(RW)");

        CHECK(get_ready(dso, NULL) == E_POINTER, "DSO get_readyState(NULL)");
        CHECK(get_ready(dso, (LONG *)g_ro_page) == E_POINTER, "DSO get_readyState(RO)");
        CHECK(get_ready(dso, (LONG *)g_na_page) == E_POINTER, "DSO get_readyState(NA)");
        LONG rs = -1;
        CHECK(get_ready(dso, &rs) == S_OK && rs == 4, "DSO get_readyState(RW) rs=%ld", (long)rs);
        CHECK(IUnknown_Release(dso) == 0, "XMLDSOControl final release");
    }

    /* 3. SAXXMLReader60 -> VBSAXXMLReader + SimpleSaxTypeInfo multi-out non-clobber */
    IUnknown *sax = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IVBSAXXMLReader, (void **)&sax);
    CHECK(hr == S_OK && sax != NULL, "CoCreateInstance(SAXXMLReader60/VBSAX) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sax) {
        IDispatch *disp = (IDispatch *)sax;
        void **vt = *(void ***)sax;
        fn_GetProperty get_prop = (fn_GetProperty)vt[9];
        fn_GetBstrOut  get_base = (fn_GetBstrOut)vt[19];
        fn_PutBstrIn   put_base = (fn_PutBstrIn)vt[20];
        fn_GetBstrOut  get_sbase = (fn_GetBstrOut)vt[21];

        CHECK(IDispatch_GetTypeInfoCount(disp, NULL) == E_POINTER, "VBSAX GetTypeInfoCount(NULL)");
        CHECK(IDispatch_GetTypeInfoCount(disp, (UINT *)g_ro_page) == E_POINTER, "VBSAX GetTypeInfoCount(RO)");
        CHECK(IDispatch_GetTypeInfoCount(disp, (UINT *)g_na_page) == E_POINTER, "VBSAX GetTypeInfoCount(NA)");
        UINT tic = 99;
        CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK && tic == 1, "VBSAX GetTypeInfoCount(RW)");

        BSTR bprop = SysAllocString(L"http://xml.org/sax/properties/xml-string");
        CHECK(get_prop(sax, bprop, NULL) == E_POINTER, "VBSAX getProperty(NULL)");
        CHECK(get_prop(sax, bprop, (VARIANT *)g_ro_page) == E_POINTER, "VBSAX getProperty(RO)");
        CHECK(get_prop(sax, bprop, (VARIANT *)g_na_page) == E_POINTER, "VBSAX getProperty(NA)");
        SysFreeString(bprop);

        BSTR url_in = SysAllocString(L"https://example.invalid/doc.xml");
        CHECK(put_base(sax, url_in) == S_OK, "VBSAX put_baseURL");
        SysFreeString(url_in);
        CHECK(get_base(sax, NULL) == E_POINTER, "VBSAX get_baseURL(NULL)");
        CHECK(get_base(sax, (BSTR *)g_ro_page) == E_POINTER, "VBSAX get_baseURL(RO)");
        CHECK(get_base(sax, (BSTR *)g_na_page) == E_POINTER, "VBSAX get_baseURL(NA)");
        BSTR url_out = NULL;
        CHECK(get_base(sax, &url_out) == S_OK && url_out && wcscmp(url_out, L"https://example.invalid/doc.xml") == 0,
              "VBSAX get_baseURL(RW) round-trip");
        if (url_out) SysFreeString(url_out);

        CHECK(get_sbase(sax, (BSTR *)g_ro_page) == E_POINTER, "VBSAX get_secureBaseURL(RO)");

        /* SimpleSaxTypeInfo multi-out non-clobber & zero ref leak */
        ITypeInfo *ti = NULL;
        hr = IDispatch_GetTypeInfo(disp, 0, 0, &ti);
        CHECK(hr == S_OK && ti != NULL, "VBSAX GetTypeInfo(0) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ti) {
            BSTR s_name = (BSTR)(uintptr_t)0x11112222u;
            DWORD s_ctx = 0x33334444u;
            hr = ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &s_name, (BSTR *)g_ro_page, &s_ctx, NULL);
            CHECK(hr == E_POINTER && s_name == (BSTR)(uintptr_t)0x11112222u && s_ctx == 0x33334444u,
                  "SaxTypeInfo::GetDocumentation(RW, RO, RW) non-clobber hr=0x%08lx", (unsigned long)hr);

            ITypeLib *tl = (ITypeLib *)(uintptr_t)0x55556666u;
            hr = ITypeInfo_GetContainingTypeLib(ti, &tl, (UINT *)g_ro_page);
            CHECK(hr == E_POINTER && tl == (ITypeLib *)(uintptr_t)0x55556666u,
                  "SaxTypeInfo::GetContainingTypeLib(RW, RO) non-clobber hr=0x%08lx", (unsigned long)hr);

            UINT tl_idx = 99;
            tl = NULL;
            hr = ITypeInfo_GetContainingTypeLib(ti, &tl, &tl_idx);
            CHECK(hr == S_OK && tl != NULL && tl_idx == 0, "SaxTypeInfo::GetContainingTypeLib(RW, RW)");
            if (tl) ITypeLib_Release(tl);

            BSTR nm = NULL, doc_s = NULL, help = NULL;
            DWORD ctx = 77;
            hr = ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &nm, &doc_s, &ctx, &help);
            CHECK(hr == S_OK && nm != NULL && ctx == 0, "SaxTypeInfo::GetDocumentation(RW)");
            if (nm) SysFreeString(nm);
            if (doc_s) SysFreeString(doc_s);
            if (help) SysFreeString(help);

            ITypeInfo_Release(ti);
        }
        CHECK(IUnknown_Release(sax) == 0, "SAXXMLReader60 final release");
    }
}

/* ================================================================== Part 2: p2_web_mshtml_classes.cpp */

typedef HRESULT (WINAPI *fn_ZoneGetId)(void *self, DWORD *pdwZone);
typedef HRESULT (WINAPI *fn_ZoneSetId)(void *self, DWORD dwZone);
typedef HRESULT (WINAPI *fn_ProtoParseUrl)(void *self, LPCWSTR url, DWORD action, DWORD flags,
                                           LPWSTR res, DWORD cch, DWORD *pcch, DWORD resv);
typedef HRESULT (WINAPI *fn_ProtoQueryInfo)(void *self, LPCWSTR url, DWORD opt, DWORD flags,
                                            void *buf, DWORD cb, DWORD *pcb, DWORD resv);
typedef HRESULT (WINAPI *fn_GetPriority)(void *self, LONG *p);
typedef HRESULT (WINAPI *fn_ImgGetStateInfo)(void *self, ULONG *state, SIZE *sz, BOOL clr);
typedef HRESULT (WINAPI *fn_ImgGetPalette)(void *self, HPALETTE *phpal);
typedef HRESULT (WINAPI *fn_Doc6GetMode)(void *self, VARIANT *p);

static IHTMLDocument2 *create_doc_html(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    HGLOBAL hg;
    IStream *stm = NULL;
    size_t len = strlen(utf8);

    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        IHTMLDocument2_Release(doc);
        return NULL;
    }
    hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStreamInit_Release(psi);
    return doc;
}

static void test_p2_web_mshtml_classes(void)
{
    /* 1. HTMLDocument: IPersistStreamInit, IOleObject, IOleCommandTarget, IHTMLDocument6, IDispatch::Invoke */
    IHTMLDocument2 *doc2 = create_doc_html(
        "<!DOCTYPE html><html><head><title>Com22</title></head>"
        "<body><div id='x'>hi</div></body></html>");
    CHECK(doc2 != NULL, "create_doc_html (mshtml_classes)");
    if (doc2) {
        IPersistStreamInit *psi = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            CHECK(IPersistStreamInit_GetClassID(psi, NULL) == E_INVALIDARG, "Doc GetClassID(NULL)");
            CHECK(IPersistStreamInit_GetClassID(psi, (CLSID *)g_ro_page) == E_INVALIDARG, "Doc GetClassID(RO)");
            CHECK(IPersistStreamInit_GetClassID(psi, (CLSID *)g_na_page) == E_INVALIDARG, "Doc GetClassID(NA)");
            CLSID cid;
            memset(&cid, 0, sizeof(cid));
            CHECK(IPersistStreamInit_GetClassID(psi, &cid) == S_OK && IsEqualGUID(&cid, &kCLSID_HTMLDocument),
                  "Doc GetClassID(RW)");
            CHECK(IPersistStreamInit_GetSizeMax(psi, NULL) == E_POINTER, "Doc GetSizeMax(NULL)");
            CHECK(IPersistStreamInit_GetSizeMax(psi, (ULARGE_INTEGER *)g_ro_page) == E_POINTER, "Doc GetSizeMax(RO)");
            ULARGE_INTEGER sz;
            sz.QuadPart = 999;
            CHECK(IPersistStreamInit_GetSizeMax(psi, &sz) == S_OK, "Doc GetSizeMax(RW)");
            IPersistStreamInit_Release(psi);
        }

        IOleObject *ole = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &IID_IOleObject, (void **)&ole)) && ole) {
            CHECK(IOleObject_GetUserClassID(ole, (CLSID *)g_ro_page) == E_POINTER, "OleObj GetUserClassID(RO)");
            CHECK(IOleObject_GetExtent(ole, DVASPECT_CONTENT, (SIZEL *)g_ro_page) == E_POINTER, "OleObj GetExtent(RO)");
            CHECK(IOleObject_SetExtent(ole, DVASPECT_CONTENT, (SIZEL *)g_na_page) == E_POINTER, "OleObj SetExtent(NA)");
            CHECK(IOleObject_GetMiscStatus(ole, DVASPECT_CONTENT, (DWORD *)g_ro_page) == E_POINTER, "OleObj GetMiscStatus(RO)");
            SIZEL ext_in = { 4200, 3100 }, ext_out = { 0, 0 };
            CHECK(IOleObject_SetExtent(ole, DVASPECT_CONTENT, &ext_in) == S_OK, "OleObj SetExtent(RW)");
            CHECK(IOleObject_GetExtent(ole, DVASPECT_CONTENT, &ext_out) == S_OK &&
                  ext_out.cx == 4200 && ext_out.cy == 3100, "OleObj GetExtent round-trip");
            IOleObject_Release(ole);
        }

        IOleCommandTarget *oct = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &IID_IOleCommandTarget, (void **)&oct)) && oct) {
            OLECMD cmd = { 1, 0 };
            CHECK(IOleCommandTarget_QueryStatus(oct, (const GUID *)g_na_page, 1, &cmd, NULL) == E_POINTER,
                  "Doc OCT::QueryStatus(NA guid)");
            CHECK(IOleCommandTarget_QueryStatus(oct, NULL, 1, (OLECMD *)g_ro_page, NULL) == E_POINTER,
                  "Doc OCT::QueryStatus(RO cmds)");
            CHECK(IOleCommandTarget_Exec(oct, (const GUID *)g_na_page, 1, 0, NULL, NULL) == E_POINTER,
                  "Doc OCT::Exec(NA guid)");
            CHECK(IOleCommandTarget_Exec(oct, NULL, 1, 0, NULL, (VARIANT *)g_ro_page) == E_POINTER,
                  "Doc OCT::Exec(RO pvaOut)");
            IOleCommandTarget_Release(oct);
        }

        IUnknown *doc6 = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &kIID_IHTMLDocument6, (void **)&doc6)) && doc6) {
            void **vt = *(void ***)doc6;
            fn_Doc6GetMode get_mode = (fn_Doc6GetMode)vt[8]; /* slot 7=get_compatible, slot 8=get_documentMode */
            CHECK(get_mode(doc6, NULL) == E_POINTER, "Doc6 get_documentMode(NULL)");
            CHECK(get_mode(doc6, (VARIANT *)g_ro_page) == E_POINTER, "Doc6 get_documentMode(RO)");
            VARIANT mv;
            VariantInit(&mv);
            CHECK(get_mode(doc6, &mv) == S_OK && (mv.vt == VT_R4 || mv.vt == VT_I4), "Doc6 get_documentMode(RW) vt=%u", mv.vt);
            VariantClear(&mv);
            IUnknown_Release(doc6);
        }

        /* IDispatch::Invoke with RO VARIANT* (BSTR + DISPATCH) -> E_POINTER & zero ref leak */
        IDispatch *ddisp = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &IID_IDispatch, (void **)&ddisp)) && ddisp) {
            LPOLESTR nm_title = (LPOLESTR)L"title";
            LPOLESTR nm_body  = (LPOLESTR)L"body";
            DISPID did_title = -1, did_body = -1;
            CHECK(IDispatch_GetIDsOfNames(ddisp, &IID_NULL, &nm_title, 1, 0, (DISPID *)g_ro_page) == E_POINTER,
                  "Doc GetIDsOfNames(RO)");
            CHECK(IDispatch_GetIDsOfNames(ddisp, &IID_NULL, &nm_title, 1, 0, &did_title) == S_OK, "Doc GetID(title)");
            CHECK(IDispatch_GetIDsOfNames(ddisp, &IID_NULL, &nm_body, 1, 0, &did_body) == S_OK, "Doc GetID(body)");

            DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
            ULONG r0 = get_refcount((IUnknown *)doc2);
            CHECK(IDispatch_Invoke(ddisp, did_title, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER,
                  "Doc Invoke(title, RO)");
            CHECK(IDispatch_Invoke(ddisp, did_body, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER,
                  "Doc Invoke(body, RO)");
            CHECK(get_refcount((IUnknown *)doc2) == r0, "Doc Invoke(RO) ref leak");

            VARIANT rv;
            VariantInit(&rv);
            CHECK(IDispatch_Invoke(ddisp, did_title, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   &rv, NULL, NULL) == S_OK && rv.vt == VT_BSTR && rv.bstrVal &&
                  wcscmp(rv.bstrVal, L"Com22") == 0, "Doc Invoke(title, RW) happy path");
            VariantClear(&rv);
            IDispatch_Release(ddisp);
        }

        CHECK(IHTMLDocument2_get_expando(doc2, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "Doc get_expando(RO)");
        VARIANT_BOOL vb = 0;
        CHECK(IHTMLDocument2_get_expando(doc2, &vb) == S_OK, "Doc get_expando(RW)");
        IHTMLDocument2_Release(doc2);
    }

    /* 2. PersistentZoneIdentifier */
    IUnknown *zi = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_PersistentZoneId, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IZoneIdentifier, (void **)&zi);
    CHECK(hr == S_OK && zi != NULL, "CoCreateInstance(ZoneIdentifier) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && zi) {
        void **vt = *(void ***)zi;
        fn_ZoneGetId get_id = (fn_ZoneGetId)vt[3];
        fn_ZoneSetId set_id = (fn_ZoneSetId)vt[4];
        CHECK(get_id(zi, NULL) == E_INVALIDARG, "ZoneId GetId(NULL)");
        CHECK(get_id(zi, (DWORD *)g_ro_page) == E_INVALIDARG, "ZoneId GetId(RO)");
        CHECK(set_id(zi, 3) == S_OK, "ZoneId SetId(3)");
        DWORD z = 0;
        CHECK(get_id(zi, &z) == S_OK && z == 3, "ZoneId GetId(RW) round-trip z=%lu", (unsigned long)z);
        CHECK(IUnknown_Release(zi) == 0, "ZoneIdentifier final release");
    }

    /* 3. AboutProtocol: ParseUrl / QueryInfo / IInternetPriority::GetPriority */
    IUnknown *ap = NULL;
    hr = CoCreateInstance(&kCLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER,
                          &kIID_IInternetProtocolInfo, (void **)&ap);
    CHECK(hr == S_OK && ap != NULL, "CoCreateInstance(AboutProtocol) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ap) {
        void **vt = *(void ***)ap;
        fn_ProtoParseUrl parse_url = (fn_ProtoParseUrl)vt[3];
        fn_ProtoQueryInfo qinfo    = (fn_ProtoQueryInfo)vt[6];
        WCHAR buf[64];
        DWORD cch = 0xDEADu;
        CHECK(parse_url(ap, L"about:blank", 3 /* PARSE_SECURITY_URL */, 0, (LPWSTR)g_ro_page, 64, &cch, 0) == E_POINTER,
              "AboutProtocol ParseUrl(RO buf)");
        CHECK(parse_url(ap, L"about:blank", 3 /* PARSE_SECURITY_URL */, 0, buf, 64, (DWORD *)g_ro_page, 0) == E_POINTER,
              "AboutProtocol ParseUrl(RO pcch)");
        cch = 0;
        CHECK(parse_url(ap, L"about:blank", 3 /* PARSE_SECURITY_URL */, 0, buf, 64, &cch, 0) == S_OK && cch > 0,
              "AboutProtocol ParseUrl(RW) cch=%lu", (unsigned long)cch);
        DWORD qb = 0, qval = 0;
        CHECK(qinfo(ap, L"about:blank", 14 /* QUERY_IS_SAFE */, 0, g_ro_page, 4, &qb, 0) == E_POINTER,
              "AboutProtocol QueryInfo(RO buf)");
        CHECK(qinfo(ap, L"about:blank", 14 /* QUERY_IS_SAFE */, 0, &qval, 4, (DWORD *)g_ro_page, 0) == E_POINTER,
              "AboutProtocol QueryInfo(RO pcb)");
        CHECK(qinfo(ap, L"about:blank", 14 /* QUERY_IS_SAFE */, 0, &qval, 4, &qb, 0) == S_OK && qval == 1 && qb == 4,
              "AboutProtocol QueryInfo(RW) val=%lu qb=%lu", (unsigned long)qval, (unsigned long)qb);

        IUnknown *pri = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(ap, &kIID_IInternetPriority, (void **)&pri)) && pri) {
            fn_GetPriority gp = (fn_GetPriority)(*(void ***)pri)[4];
            CHECK(gp(pri, NULL) == E_POINTER, "AboutProtocol GetPriority(NULL)");
            CHECK(gp(pri, (LONG *)g_ro_page) == E_POINTER, "AboutProtocol GetPriority(RO)");
            LONG pv = -99;
            CHECK(gp(pri, &pv) == S_OK, "AboutProtocol GetPriority(RW)");
            IUnknown_Release(pri);
        }
        CHECK(IUnknown_Release(ap) == 0, "AboutProtocol final release");
    }

    /* 4. IImgCtx: GetStateInfo multi-out non-clobber + GetPalette RO */
    IUnknown *ic = NULL;
    hr = CoCreateInstance(&kCLSID_IImgCtx, NULL, CLSCTX_INPROC_SERVER, &kIID_IImgCtx, (void **)&ic);
    CHECK(hr == S_OK && ic != NULL, "CoCreateInstance(IImgCtx) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ic) {
        void **vt = *(void ***)ic;
        fn_ImgGetStateInfo get_si = (fn_ImgGetStateInfo)vt[8];
        fn_ImgGetPalette get_pal  = (fn_ImgGetPalette)vt[9];
        ULONG st = 0xCAFEu;
        SIZE sz = { 123, 456 };
        CHECK(get_si(ic, &st, (SIZE *)g_ro_page, FALSE) == E_POINTER && st == 0xCAFEu,
              "IImgCtx::GetStateInfo(RW, RO) non-clobber st=0x%lx", (unsigned long)st);
        CHECK(get_si(ic, (ULONG *)g_ro_page, &sz, FALSE) == E_POINTER && sz.cx == 123 && sz.cy == 456,
              "IImgCtx::GetStateInfo(RO, RW) non-clobber");
        CHECK(get_si(ic, &st, &sz, FALSE) == S_OK, "IImgCtx::GetStateInfo(RW, RW)");
        CHECK(get_pal(ic, (HPALETTE *)g_ro_page) == E_POINTER, "IImgCtx::GetPalette(RO)");
        HPALETTE pal = (HPALETTE)(uintptr_t)0x1;
        CHECK(get_pal(ic, &pal) == E_NOTIMPL && pal == NULL, "IImgCtx::GetPalette(RW)");
        CHECK(IUnknown_Release(ic) == 0, "IImgCtx final release");
    }

    /* 5. PropertyPageObj: GetPageInfo RO (must free CoTaskMem pszTitle & return E_POINTER) */
    IPropertyPage *pp = NULL;
    hr = CoCreateInstance(&kCLSID_CAnchorBrowsePropPage, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IPropertyPage, (void **)&pp);
    CHECK(hr == S_OK && pp != NULL, "CoCreateInstance(PropertyPage) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pp) {
        CHECK(IPropertyPage_GetPageInfo(pp, NULL) == E_POINTER, "PropPage GetPageInfo(NULL)");
        CHECK(IPropertyPage_GetPageInfo(pp, (PROPPAGEINFO *)g_ro_page) == E_POINTER, "PropPage GetPageInfo(RO)");
        CHECK(IPropertyPage_GetPageInfo(pp, (PROPPAGEINFO *)g_na_page) == E_POINTER, "PropPage GetPageInfo(NA)");
        PROPPAGEINFO ppi;
        memset(&ppi, 0, sizeof(ppi));
        ppi.cb = sizeof(ppi);
        CHECK(IPropertyPage_GetPageInfo(pp, &ppi) == S_OK && ppi.pszTitle != NULL, "PropPage GetPageInfo(RW)");
        if (ppi.pszTitle) CoTaskMemFree(ppi.pszTitle);
        if (ppi.pszDocString) CoTaskMemFree(ppi.pszDocString);
        if (ppi.pszHelpFile) CoTaskMemFree(ppi.pszHelpFile);
        CHECK(IPropertyPage_Release(pp) == 0, "PropertyPage final release");
    }

    /* 6. HTMLPopup */
    IUnknown *pop = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLPopup, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&pop);
    CHECK(hr == S_OK && pop != NULL, "CoCreateInstance(HTMLPopup) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pop) {
        IDispatch *pdisp = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(pop, &IID_IDispatch, (void **)&pdisp)) && pdisp) {
            CHECK(IDispatch_GetTypeInfoCount(pdisp, (UINT *)g_ro_page) == E_POINTER, "HTMLPopup GetTypeInfoCount(RO)");
            IDispatch_Release(pdisp);
        }
        CHECK(IUnknown_Release(pop) == 0, "HTMLPopup final release");
    }
}

/* ================================================================== Part 3: mshtml_dom.cpp */

static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc2 = create_doc_html(
        "<!DOCTYPE html><html><head><style>div { color: blue; }</style></head>"
        "<body><div id='d1' title='t1'>alpha<span>beta</span></div></body></html>");
    CHECK(doc2 != NULL, "create_doc_html (mshtml_dom)");
    if (!doc2) return;

    IHTMLDocument3 *doc3 = NULL;
    HRESULT hr = IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(hr == S_OK && doc3 != NULL, "doc2->QI(IHTMLDocument3)");
    if (!doc3) { IHTMLDocument2_Release(doc2); return; }

    BSTR bid = SysAllocString(L"d1");
    IHTMLElement *el = NULL;
    hr = IHTMLDocument3_getElementById(doc3, bid, &el);
    SysFreeString(bid);
    CHECK(hr == S_OK && el != NULL, "getElementById(d1)");
    if (el) {
        /* 1. DomNode::Invoke with RO VARIANT* (BSTR + DISPATCH) -> E_POINTER & zero ref leak */
        IDispatch *edisp = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IDispatch, (void **)&edisp)) && edisp) {
            LPOLESTR nm_id = (LPOLESTR)L"id";
            LPOLESTR nm_fc = (LPOLESTR)L"firstChild";
            LPOLESTR nm_nt = (LPOLESTR)L"nodeType";
            DISPID did_id = -1, did_fc = -1, did_nt = -1;
            CHECK(IDispatch_GetIDsOfNames(edisp, &IID_NULL, &nm_id, 1, 0, (DISPID *)g_ro_page) == E_POINTER,
                  "DomNode GetIDsOfNames(RO)");
            CHECK(IDispatch_GetIDsOfNames(edisp, &IID_NULL, &nm_id, 1, 0, &did_id) == S_OK, "DomNode GetID(id)");
            CHECK(IDispatch_GetIDsOfNames(edisp, &IID_NULL, &nm_fc, 1, 0, &did_fc) == S_OK, "DomNode GetID(firstChild)");
            CHECK(IDispatch_GetIDsOfNames(edisp, &IID_NULL, &nm_nt, 1, 0, &did_nt) == S_OK, "DomNode GetID(nodeType)");

            DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
            ULONG r_el0 = get_refcount((IUnknown *)el);
            CHECK(IDispatch_Invoke(edisp, did_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "DomNode Invoke(id, RO)");
            CHECK(IDispatch_Invoke(edisp, did_fc, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "DomNode Invoke(firstChild, RO)");
            CHECK(IDispatch_Invoke(edisp, did_nt, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER, "DomNode Invoke(nodeType, RO)");
            CHECK(get_refcount((IUnknown *)el) == r_el0, "DomNode Invoke(RO) ref leak");

            VARIANT rv;
            VariantInit(&rv);
            CHECK(IDispatch_Invoke(edisp, did_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                   &rv, NULL, NULL) == S_OK && rv.vt == VT_BSTR && rv.bstrVal &&
                  wcscmp(rv.bstrVal, L"d1") == 0, "DomNode Invoke(id, RW)");
            VariantClear(&rv);
            IDispatch_Release(edisp);
        }

        /* 2. ProvideClassSub::GetInfoOfIndex multi-out non-clobber & GetGUID(RO) */
        IProvideMultipleClassInfo *pmci = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IProvideMultipleClassInfo, (void **)&pmci)) && pmci) {
            CHECK(IProvideMultipleClassInfo_GetGUID(pmci, GUIDKIND_DEFAULT_SOURCE_DISP_IID, (GUID *)g_ro_page) == E_POINTER,
                  "ProvideClassSub::GetGUID(RO)");
            CHECK(IProvideMultipleClassInfo_GetMultiTypeInfoCount(pmci, (ULONG *)g_ro_page) == E_POINTER,
                  "ProvideClassSub::GetMultiTypeInfoCount(RO)");

            ITypeInfo *s_ti = (ITypeInfo *)(uintptr_t)0xCAFE1234u;
            DWORD s_fl = 0x5555u;
            hr = IProvideMultipleClassInfo_GetInfoOfIndex(pmci, 0, 0, &s_ti, &s_fl, NULL, (GUID *)g_ro_page, NULL);
            CHECK(hr == E_POINTER && s_ti == (ITypeInfo *)(uintptr_t)0xCAFE1234u && s_fl == 0x5555u,
                  "ProvideClassSub::GetInfoOfIndex(RW, RW, RO) non-clobber hr=0x%08lx", (unsigned long)hr);

            ITypeInfo *ti = NULL;
            DWORD fl = 99;
            ULONG resv = 99;
            GUID g1, g2;
            memset(&g1, 0, sizeof(g1));
            memset(&g2, 0, sizeof(g2));
            hr = IProvideMultipleClassInfo_GetInfoOfIndex(pmci, 0, 0, &ti, &fl, &resv, &g1, &g2);
            CHECK(hr == S_OK && ti != NULL && fl == 0 && resv == 0, "ProvideClassSub::GetInfoOfIndex(RW)");
            if (ti) ITypeInfo_Release(ti);
            IProvideMultipleClassInfo_Release(pmci);
        }

        /* 3. ConnPointContSub::FindConnectionPoint bad REFGUID (NOACCESS) */
        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            IConnectionPoint *cp = (IConnectionPoint *)(uintptr_t)0x1;
            hr = IConnectionPointContainer_FindConnectionPoint(cpc, (const IID *)g_na_page, &cp);
            CHECK(hr == E_POINTER && cp == NULL, "DomNode FindConnectionPoint(NA guid) hr=0x%08lx", (unsigned long)hr);
            IConnectionPointContainer_Release(cpc);
        }

        /* 4. DomEnumVariant::Next multi-out non-clobber + zero ref leak on RO rgVar/fetched */
        IHTMLDOMNode *dn = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLDOMNode, (void **)&dn)) && dn) {
            IHTMLDOMNode *fc = NULL;
            ULONG fc_r0 = 0;
            if (SUCCEEDED(IHTMLDOMNode_get_firstChild(dn, &fc)) && fc) fc_r0 = get_refcount((IUnknown *)fc);

            IDispatch *ch_disp = NULL;
            if (SUCCEEDED(IHTMLDOMNode_get_childNodes(dn, &ch_disp)) && ch_disp) {
                IHTMLDOMChildrenCollection *col = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(ch_disp, &IID_IHTMLDOMChildrenCollection, (void **)&col)) && col) {
                    IUnknown *eu = NULL;
                    if (SUCCEEDED(IHTMLDOMChildrenCollection_get__newEnum(col, &eu)) && eu) {
                        IEnumVARIANT *ev = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev)) && ev) {
                            ULONG f_sent = 0x7777u;
                            /* RO rgVar must zero *fetched and return E_POINTER with zero ref leak */
                            hr = IEnumVARIANT_Next(ev, 2, (VARIANT *)g_ro_page, &f_sent);
                            CHECK(hr == E_POINTER && f_sent == 0,
                                  "DomEnumVariant::Next(RO rgVar, RW fetched) hr=0x%08lx fetched=0x%lx",
                                  (unsigned long)hr, (unsigned long)f_sent);

                            VARIANT items[2];
                            VariantInit(&items[0]);
                            VariantInit(&items[1]);
                            /* RO fetched must NOT leak or advance */
                            hr = IEnumVARIANT_Next(ev, 2, items, (ULONG *)g_ro_page);
                            CHECK(hr == E_POINTER && items[0].vt == VT_EMPTY,
                                  "DomEnumVariant::Next(RW rgVar, RO fetched) hr=0x%08lx", (unsigned long)hr);

                            /* Happy path must still return both children from pos 0 */
                            ULONG got = 0;
                            hr = IEnumVARIANT_Next(ev, 2, items, &got);
                            CHECK(hr == S_OK && got == 2 && items[0].vt == VT_DISPATCH && items[1].vt == VT_DISPATCH,
                                  "DomEnumVariant::Next(RW, RW) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                            VariantClear(&items[0]);
                            VariantClear(&items[1]);
                            IEnumVARIANT_Release(ev);
                        }
                        IUnknown_Release(eu);
                    }
                    IHTMLDOMChildrenCollection_Release(col);
                }
                IDispatch_Release(ch_disp);
            }
            if (fc) {
                CHECK(get_refcount((IUnknown *)fc) == fc_r0, "DomEnumVariant::Next zero child ref leak");
                IHTMLDOMNode_Release(fc);
            }

            /* 5. DomAttr::Invoke(RO) & GetIDsOfNames(RO) */
            IDispatch *at_disp = NULL;
            if (SUCCEEDED(IHTMLDOMNode_get_attributes(dn, &at_disp)) && at_disp) {
                IHTMLAttributeCollection2 *ac2 = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(at_disp, &IID_IHTMLAttributeCollection2, (void **)&ac2)) && ac2) {
                    BSTR btitle = SysAllocString(L"title");
                    IHTMLDOMAttribute *attr = NULL;
                    if (SUCCEEDED(IHTMLAttributeCollection2_getNamedItem(ac2, btitle, &attr)) && attr) {
                        LPOLESTR nm_val = (LPOLESTR)L"value";
                        DISPID did_val = -1;
                        CHECK(IHTMLDOMAttribute_GetIDsOfNames(attr, &IID_NULL, &nm_val, 1, 0, (DISPID *)g_ro_page) == E_POINTER,
                              "DomAttr GetIDsOfNames(RO)");
                        CHECK(IHTMLDOMAttribute_GetIDsOfNames(attr, &IID_NULL, &nm_val, 1, 0, &did_val) == S_OK,
                              "DomAttr GetID(value)");
                        DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
                        CHECK(IHTMLDOMAttribute_Invoke(attr, did_val, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                                       (VARIANT *)g_ro_page, NULL, NULL) == E_POINTER,
                              "DomAttr Invoke(value, RO)");
                        VARIANT av;
                        VariantInit(&av);
                        CHECK(IHTMLDOMAttribute_Invoke(attr, did_val, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty,
                                                       &av, NULL, NULL) == S_OK && av.vt == VT_BSTR && av.bstrVal &&
                              wcscmp(av.bstrVal, L"t1") == 0, "DomAttr Invoke(value, RW)");
                        VariantClear(&av);
                        IHTMLDOMAttribute_Release(attr);
                    }
                    SysFreeString(btitle);
                    IHTMLAttributeCollection2_Release(ac2);
                }
                IDispatch_Release(at_disp);
            }
            IHTMLDOMNode_Release(dn);
        }

        /* 6. HtmlRectObj & HtmlRectCollectionObj */
        IHTMLElement2 *el2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&el2)) && el2) {
            CHECK(IHTMLElement2_getBoundingClientRect(el2, (IHTMLRect **)g_ro_page) == E_POINTER, "getBoundingClientRect(RO)");
            IHTMLRect *rc = NULL;
            if (SUCCEEDED(IHTMLElement2_getBoundingClientRect(el2, &rc)) && rc) {
                CHECK(IHTMLRect_get_left(rc, (LONG *)g_ro_page) == E_POINTER, "HtmlRect::get_left(RO)");
                CHECK(IHTMLRect_put_left(rc, 42) == S_OK, "HtmlRect::put_left(42)");
                LONG l = -1;
                CHECK(IHTMLRect_get_left(rc, &l) == S_OK && l == 42, "HtmlRect::get_left(RW) l=%ld", (long)l);
                IHTMLRect_Release(rc);
            }
            IHTMLRectCollection *rcol = NULL;
            if (SUCCEEDED(IHTMLElement2_getClientRects(el2, &rcol)) && rcol) {
                VARIANT idx0;
                VariantInit(&idx0);
                idx0.vt = VT_I4;
                idx0.lVal = 0;
                CHECK(IHTMLRectCollection_item(rcol, &idx0, (VARIANT *)g_ro_page) == E_POINTER, "RectCol::item(RO)");
                CHECK(IHTMLRectCollection_item(rcol, (VARIANT *)g_na_page, &idx0) == E_INVALIDARG && idx0.vt == VT_EMPTY,
                      "RectCol::item(NA idx)");
                /* Aliased idx == res round-trip */
                idx0.vt = VT_I4;
                idx0.lVal = 0;
                CHECK(IHTMLRectCollection_item(rcol, &idx0, &idx0) == S_OK && idx0.vt == VT_DISPATCH && idx0.pdispVal != NULL,
                      "RectCol::item(aliased idx==res)");
                VariantClear(&idx0);
                IHTMLRectCollection_Release(rcol);
            }
            IHTMLElement2_Release(el2);
        }
        IHTMLElement_Release(el);
    }

    /* 7. HtmlStyleSheetsColObj + HtmlStyleSheetObj (addImport/addRule/item aliasing + RO) */
    IHTMLStyleSheetsCollection *ssc = NULL;
    hr = IHTMLDocument2_get_styleSheets(doc2, &ssc);
    CHECK(hr == S_OK && ssc != NULL, "doc2->get_styleSheets hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ssc) {
        CHECK(IHTMLStyleSheetsCollection_get_length(ssc, (LONG *)g_ro_page) == E_POINTER, "StyleSheetsCol::get_length(RO)");
        VARIANT idx0;
        VariantInit(&idx0);
        idx0.vt = VT_I4;
        idx0.lVal = 0;
        CHECK(IHTMLStyleSheetsCollection_item(ssc, &idx0, (VARIANT *)g_ro_page) == E_POINTER, "StyleSheetsCol::item(RO)");
        /* Aliased idx == res */
        hr = IHTMLStyleSheetsCollection_item(ssc, &idx0, &idx0);
        CHECK(hr == S_OK && idx0.vt == VT_DISPATCH && idx0.pdispVal != NULL,
              "StyleSheetsCol::item(aliased idx==res) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && idx0.vt == VT_DISPATCH && idx0.pdispVal) {
            IHTMLStyleSheet *ss = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(idx0.pdispVal, &IID_IHTMLStyleSheet, (void **)&ss)) && ss) {
                BSTR burl = SysAllocString(L"http://example.invalid/a.css");
                BSTR bsel = SysAllocString(L"p");
                BSTR bsty = SysAllocString(L"color:green");
                CHECK(IHTMLStyleSheet_addImport(ss, burl, -1, (LONG *)g_ro_page) == E_POINTER, "StyleSheet::addImport(RO)");
                CHECK(IHTMLStyleSheet_addRule(ss, bsel, bsty, -1, (LONG *)g_ro_page) == E_POINTER, "StyleSheet::addRule(RO)");
                LONG imp_i = -1, rule_i = -1;
                CHECK(IHTMLStyleSheet_addImport(ss, burl, -1, &imp_i) == S_OK && imp_i == 0, "StyleSheet::addImport(RW)");
                CHECK(IHTMLStyleSheet_addRule(ss, bsel, bsty, -1, &rule_i) == S_OK && rule_i >= 0, "StyleSheet::addRule(RW)");
                SysFreeString(burl);
                SysFreeString(bsel);
                SysFreeString(bsty);
                IHTMLStyleSheet_Release(ss);
            }
        }
        VariantClear(&idx0);
        IHTMLStyleSheetsCollection_Release(ssc);
    }

    /* 8. DomRangeObj via IDocumentRange */
    IDocumentRange *dr = NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc2, &IID_IDocumentRange, (void **)&dr)) && dr) {
        IHTMLDOMRange *rng = NULL;
        if (SUCCEEDED(IDocumentRange_createRange(dr, &rng)) && rng) {
            CHECK(IHTMLDOMRange_get_startOffset(rng, (LONG *)g_ro_page) == E_POINTER, "DomRange::get_startOffset(RO)");
            CHECK(IHTMLDOMRange_get_endOffset(rng, (LONG *)g_ro_page) == E_POINTER, "DomRange::get_endOffset(RO)");
            CHECK(IHTMLDOMRange_get_collapsed(rng, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "DomRange::get_collapsed(RO)");
            LONG so = -1, eo = -1;
            VARIANT_BOOL col = 0;
            CHECK(IHTMLDOMRange_get_startOffset(rng, &so) == S_OK && so == 0, "DomRange::get_startOffset(RW)");
            CHECK(IHTMLDOMRange_get_endOffset(rng, &eo) == S_OK && eo == 0, "DomRange::get_endOffset(RW)");
            CHECK(IHTMLDOMRange_get_collapsed(rng, &col) == S_OK && col == VARIANT_TRUE, "DomRange::get_collapsed(RW)");
            IHTMLDOMRange_Release(rng);
        }
        IDocumentRange_Release(dr);
    }

    IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc2);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc ro/na pages");
    if (!g_ro_page || !g_na_page) return 1;
    *(uintptr_t *)g_ro_page = (uintptr_t)0xCAFEBABEu;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_p2_web_ifaces();
    test_p2_web_mshtml_classes();
    test_mshtml_dom();

    CHECK(*(uintptr_t *)g_ro_page == (uintptr_t)0xCAFEBABEu, "RO page sentinel untouched");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H87_P3_COM22_1440 FAILED (%d/%d failures)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P3_COM22_1440 OK (%d checks)\n", g_checks);
    return 0;
}
