/*
 * Regression test for Bug Hunt 34 + 35 P1/P2 Batch (mshtml_dom, winrt_classes_ext, wininet):
 *   1. H34-SC-01 (mshtml_dom.cpp): cached <style> rule table + selector bucket index +
 *      per-node generation cache on 1,500-element DOM + live cache invalidation on
 *      <style> text mutations (put_data/replaceData), disabled attr toggle, and class change.
 *   2. H34-DLK-06 + H34-SC-08 + H34-SC-09 (winrt_classes_ext.cpp):
 *      - Iterative AQS AST with >1024 nodes and >64 nesting depth (no artificial caps / stack overflow),
 *        plus syntax-error rejection.
 *      - DeviceWatcher rapid Start/Stop/Restart race (worker_proc respects stop_req & Start unwind guard).
 *      - CleanupTemporaryState removes >20-level deep subtrees (no depth > 16 cap) while skipping symlinks,
 *        and dynamically handles >1100-WCHAR LOCALAPPDATA paths (no WCHAR buf[1024] cap).
 *   3. H34-AV-03 + H35-CONT-08 + H35-SC-06 + H34-UNIFY-08 (wininet.cpp):
 *      - AppCacheGetInfo off-lock staging + PAGE_READONLY fault-safe poke (mutex stays unwedged).
 *      - Multi-threaded URL cache Create/Commit/Get/Delete exercising off-lock sync_cache_index + tt_ftruncate_eintr.
 *      - Multi-line (2,000-line) FTP welcome reply exercising amortized ftp_buf_pos cursor (linear time).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* ================================================================== 1. mshtml_dom H34-SC-01 */
static const GUID kCLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDOMTextNode =
    { 0x3050F4B1, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IHTMLDOMTextNode2 =
    { 0x3050F809, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct DomTextVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_data)(void *, BSTR);
    HRESULT (WINAPI *get_data)(void *, BSTR *);
} DomTextVtbl;

typedef struct DomText2Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, const GUID *, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *substringData)(void *, LONG, LONG, BSTR *);
    HRESULT (WINAPI *appendData)(void *, BSTR);
    HRESULT (WINAPI *insertData)(void *, LONG, BSTR);
    HRESULT (WINAPI *deleteData)(void *, LONG, LONG);
    HRESULT (WINAPI *replaceData)(void *, LONG, LONG, BSTR);
} DomText2Vtbl;

static IHTMLDocument2 *load_html_doc(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    HGLOBAL hg = NULL;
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

static int current_style_color_eq(IHTMLElement *el, const WCHAR *want)
{
    IHTMLElement2 *el2 = NULL;
    int ok = 0;
    if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&el2)) && el2) {
        IHTMLCurrentStyle *cs = NULL;
        if (SUCCEEDED(IHTMLElement2_get_currentStyle(el2, &cs)) && cs) {
            VARIANT v;
            VariantInit(&v);
            if (SUCCEEDED(IHTMLCurrentStyle_get_color(cs, &v)) && v.vt == VT_BSTR && v.bstrVal)
                ok = (_wcsicmp(v.bstrVal, want) == 0);
            VariantClear(&v);
            IHTMLCurrentStyle_Release(cs);
        }
        IHTMLElement2_Release(el2);
    }
    return ok;
}

static void test_mshtml_style_cache(void)
{
    const int N = 1500;
    size_t cap = (size_t)N * 96 + 16384;
    char *html = (char *)malloc(cap);
    CHECK(html != NULL, "alloc html");
    if (!html) return;

    size_t off = (size_t)snprintf(html, cap, "<!DOCTYPE html><html><head><style id=\"st0\">");
    off += (size_t)snprintf(html + off, cap - off, "div { color: navy; }\n");
    for (int r = 0; r < 80; r++) {
        off += (size_t)snprintf(html + off, cap - off, ".unused%d { color: gray; }\n", r);
    }
    off += (size_t)snprintf(html + off, cap - off,
                            ".hi, .alt { color: green; text-transform: uppercase; }\n"
                            "#special { color: crimson; }\n"
                            "</style></head><body><div id=\"par\" class=\"hi\">");
    for (int i = 0; i < N; i++) {
        if (i == 0)
            off += (size_t)snprintf(html + off, cap - off, "<span id=\"special\">s</span>");
        else if ((i & 1) == 0)
            off += (size_t)snprintf(html + off, cap - off, "<div id=\"n%d\" class=\"hi\">a</div>", i);
        else
            off += (size_t)snprintf(html + off, cap - off, "<span id=\"n%d\">b</span>", i);
    }
    snprintf(html + off, cap - off, "</div></body></html>");

    IHTMLDocument2 *doc = load_html_doc(html);
    free(html);
    CHECK(doc != NULL, "load styled HTML document");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    CHECK(SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) && doc3, "QI IHTMLDocument3");
    if (!doc3) { IHTMLDocument2_Release(doc); return; }

    /* Query currentStyle.color on all N elements (including inherited spans) in linear time */
    DWORD t0 = GetTickCount();
    BSTR bspan = SysAllocString(L"span");
    IHTMLElementCollection *spans = NULL;
    CHECK(SUCCEEDED(IHTMLDocument3_getElementsByTagName(doc3, bspan, &spans)) && spans, "getElementsByTagName(span)");
    SysFreeString(bspan);

    int ok_special = 0, ok_inherited = 0;
    if (spans) {
        LONG slen = 0;
        IHTMLElementCollection_get_length(spans, &slen);
        CHECK(slen > N / 2, "span count=%ld", (long)slen);
        VARIANT vempty; VariantInit(&vempty);
        for (LONG i = 0; i < slen; i++) {
            VARIANT vidx; VariantInit(&vidx); vidx.vt = VT_I4; vidx.lVal = i;
            IDispatch *d = NULL;
            if (SUCCEEDED(IHTMLElementCollection_item(spans, vidx, vempty, &d)) && d) {
                IHTMLElement *el = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(d, &IID_IHTMLElement, (void **)&el)) && el) {
                    if (i == 0) ok_special = current_style_color_eq(el, L"crimson");
                    else if (current_style_color_eq(el, L"green")) ok_inherited++;
                    IHTMLElement_Release(el);
                }
                IDispatch_Release(d);
            }
        }
        IHTMLElementCollection_Release(spans);
    }
    DWORD elapsed = GetTickCount() - t0;
    CHECK(ok_special == 1, "#special color == crimson");
    CHECK(ok_inherited == N / 2, "inherited span color count=%d (want %d)", ok_inherited, N / 2);
    CHECK(elapsed < 4000, "cached <style> lookup over %d elements fast (%lu ms)", N, (unsigned long)elapsed);

    /* Cache invalidation 1: mutate <style> child text node via put_data and appendData */
    BSTR bst = SysAllocString(L"st0");
    BSTR bsp = SysAllocString(L"special");
    IHTMLElement *style_el = NULL, *spec_el = NULL;
    CHECK(SUCCEEDED(IHTMLDocument3_getElementById(doc3, bst, &style_el)) && style_el, "getElementById(st0)");
    CHECK(SUCCEEDED(IHTMLDocument3_getElementById(doc3, bsp, &spec_el)) && spec_el, "getElementById(special)");
    SysFreeString(bst);
    SysFreeString(bsp);

    if (style_el && spec_el) {
        IHTMLDOMNode *st_node = NULL, *txt_node = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(style_el, &IID_IHTMLDOMNode, (void **)&st_node)) && st_node) {
            if (SUCCEEDED(IHTMLDOMNode_get_firstChild(st_node, &txt_node)) && txt_node) {
                void *tn1 = NULL, *tn2 = NULL;
                if (SUCCEEDED(IHTMLDOMNode_QueryInterface(txt_node, &kIID_IHTMLDOMTextNode, &tn1)) && tn1) {
                    DomTextVtbl *vt = *(DomTextVtbl **)tn1;
                    BSTR new_css = SysAllocString(L"#special { color: teal; }");
                    CHECK(vt->put_data(tn1, new_css) == S_OK, "style text put_data");
                    SysFreeString(new_css);
                    CHECK(current_style_color_eq(spec_el, L"teal"), "style cache invalidated after put_data");
                    vt->Release(tn1);
                }
                if (SUCCEEDED(IHTMLDOMNode_QueryInterface(txt_node, &kIID_IHTMLDOMTextNode2, &tn2)) && tn2) {
                    DomText2Vtbl *vt2 = *(DomText2Vtbl **)tn2;
                    BSTR app_css = SysAllocString(L" #special { color: orange; }");
                    CHECK(vt2->appendData(tn2, app_css) == S_OK, "style text appendData");
                    SysFreeString(app_css);
                    CHECK(current_style_color_eq(spec_el, L"orange"), "style cache invalidated after appendData");
                    vt2->Release(tn2);
                }
                IHTMLDOMNode_Release(txt_node);
            }
            IHTMLDOMNode_Release(st_node);
        }

        /* Cache invalidation 1b: replaceAdjacentText on <style> with existing text child */
        {
            IHTMLElement2 *st2 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(style_el, &IID_IHTMLElement2, (void **)&st2)) && st2) {
                BSTR bwhere = SysAllocString(L"afterBegin");
                BSTR bcss = SysAllocString(L"#special { color: magenta; }");
                BSTR bold = NULL;
                CHECK(IHTMLElement2_replaceAdjacentText(st2, bwhere, bcss, &bold) == S_OK,
                      "style replaceAdjacentText(afterBegin)");
                if (bold) SysFreeString(bold);
                SysFreeString(bwhere);
                SysFreeString(bcss);
                CHECK(current_style_color_eq(spec_el, L"magenta"),
                      "style cache invalidated after replaceAdjacentText");
                IHTMLElement2_Release(st2);
            }
        }

        /* Cache invalidation 2: disabled attribute on <style> */
        BSTR bdis = SysAllocString(L"disabled");
        VARIANT vd; VariantInit(&vd); vd.vt = VT_BSTR; vd.bstrVal = SysAllocString(L"true");
        CHECK(IHTMLElement_setAttribute(style_el, bdis, vd, 0) == S_OK, "style setAttribute(disabled)");
        VariantClear(&vd);
        CHECK(!current_style_color_eq(spec_el, L"magenta"), "disabled <style> stops matching");

        VARIANT_BOOL rem = VARIANT_FALSE;
        CHECK(IHTMLElement_removeAttribute(style_el, bdis, 0, &rem) == S_OK, "style removeAttribute(disabled)");
        SysFreeString(bdis);
        CHECK(current_style_color_eq(spec_el, L"magenta"), "re-enabled <style> matches again");

        /* Cache invalidation 3: attribute mutation on element itself */
        BSTR bid = SysAllocString(L"id");
        VARIANT vid; VariantInit(&vid); vid.vt = VT_BSTR; vid.bstrVal = SysAllocString(L"other_id");
        CHECK(IHTMLElement_setAttribute(spec_el, bid, vid, 0) == S_OK, "element setAttribute(id=other_id)");
        VariantClear(&vid);
        SysFreeString(bid);
        CHECK(!current_style_color_eq(spec_el, L"magenta"), "element id change invalidates node style match cache");
    }

    if (spec_el) IHTMLElement_Release(spec_el);
    if (style_el) IHTMLElement_Release(style_el);
    IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

/* ================================================================== 2. winrt_classes_ext */
typedef void *HSTRING_T;
typedef struct { int64_t value; } EventRegToken_T;

static const GUID kIID_IActivationFactory =
    { 0x00000035, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDeviceInformationStatics =
    { 0xc17f100e, 0x3a46, 0x4a78, { 0x80,0x13,0x76,0x9d,0xc9,0xb9,0x73,0x90 } };

typedef struct DevStat1Vtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateFromIdAsync)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *CreateFromIdAsyncAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *FindAllAsync)(void *, void **);
    HRESULT (WINAPI *FindAllAsyncClass)(void *, int, void **);
    HRESULT (WINAPI *FindAllAsyncAqs)(void *, HSTRING_T, void **);
    HRESULT (WINAPI *FindAllAsyncAqsAdd)(void *, HSTRING_T, void *, void **);
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
    HRESULT (WINAPI *CreateWatcherClass)(void *, int, void **);
    HRESULT (WINAPI *CreateWatcherAqs)(void *, HSTRING_T, void **);
} DevStat1Vtbl;

typedef struct AsyncOpVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} AsyncOpVtbl;

typedef struct VecViewVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *GetAt)(void *, uint32_t, void **);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
} VecViewVtbl;

typedef struct DevWatcherVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_T *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Added)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Updated)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Updated)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Removed)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Removed)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, EventRegToken_T);
    HRESULT (WINAPI *add_Stopped)(void *, void *, EventRegToken_T *);
    HRESULT (WINAPI *remove_Stopped)(void *, EventRegToken_T);
    HRESULT (WINAPI *get_Status)(void *, int *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} DevWatcherVtbl;

typedef struct WatcherHandlerVtbl {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, void *);
} WatcherHandlerVtbl;

typedef struct TestWatcherHandler {
    WatcherHandlerVtbl *vt;
    LONG refs;
    HANDLE ev;
    LONG count;
} TestWatcherHandler;

static HRESULT WINAPI wh_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&((TestWatcherHandler *)self)->refs);
    return S_OK;
}
static ULONG WINAPI wh_addref(void *self) { return (ULONG)InterlockedIncrement(&((TestWatcherHandler *)self)->refs); }
static ULONG WINAPI wh_release(void *self) { return (ULONG)InterlockedDecrement(&((TestWatcherHandler *)self)->refs); }
static HRESULT WINAPI wh_invoke(void *self, void *sender, void *arg)
{
    (void)sender; (void)arg;
    TestWatcherHandler *h = (TestWatcherHandler *)self;
    InterlockedIncrement(&h->count);
    if (h->ev) SetEvent(h->ev);
    return S_OK;
}
static WatcherHandlerVtbl g_wh_vtbl = { wh_qi, wh_addref, wh_release, wh_invoke };

static void test_winrt_aqs_and_watcher(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (!cb) return;

    typedef HRESULT (WINAPI *pRoInit)(int);
    typedef void    (WINAPI *pRoUninit)(void);
    typedef HRESULT (WINAPI *pMkStr)(const WCHAR *, UINT32, HSTRING_T *);
    typedef HRESULT (WINAPI *pDelStr)(HSTRING_T);
    typedef HRESULT (WINAPI *pGetFac)(HSTRING_T, const GUID *, void **);

    pRoInit pInit = (pRoInit)GetProcAddress(cb, "RoInitialize");
    pRoUninit pUninit = (pRoUninit)GetProcAddress(cb, "RoUninitialize");
    pMkStr pMk = (pMkStr)GetProcAddress(cb, "WindowsCreateString");
    pDelStr pDel = (pDelStr)GetProcAddress(cb, "WindowsDeleteString");
    pGetFac pFac = (pGetFac)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pInit && pUninit && pMk && pDel && pFac, "combase WinRT exports");
    if (!pInit || !pUninit || !pMk || !pDel || !pFac) { FreeLibrary(cb); return; }

    HRESULT hr_ro = pInit(1 /* RO_INIT_MULTITHREADED */);
    (void)hr_ro;

    const WCHAR *cls_name = L"Windows.Devices.Enumeration.DeviceInformation";
    HSTRING_T hcls = NULL;
    pMk(cls_name, (UINT32)wcslen(cls_name), &hcls);
    void *fac = NULL;
    HRESULT hr = pFac(hcls, &kIID_IActivationFactory, &fac);
    pDel(hcls);
    CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(DeviceInformation) hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(cb); return; }

    void *s1 = NULL;
    hr = ((IUnknown *)fac)->lpVtbl->QueryInterface((IUnknown *)fac, &kIID_IDeviceInformationStatics, &s1);
    ((IUnknown *)fac)->lpVtbl->Release((IUnknown *)fac);
    CHECK(hr == S_OK && s1 != NULL, "QI IDeviceInformationStatics");
    if (!s1) { FreeLibrary(cb); return; }

    DevStat1Vtbl *sv = *(DevStat1Vtbl **)s1;

    /* 1. Large AQS filter (>2,399 AST nodes, exceeding old 1024 artificial cap) must succeed */
    {
        const WCHAR *term = L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True";
        const WCHAR *sep = L" AND ";
        size_t tlen = wcslen(term), slen = wcslen(sep);
        int reps = 1200; /* 1200 preds + 1199 AND = 2399 nodes */
        size_t total = (size_t)reps * tlen + (size_t)(reps - 1) * slen;
        WCHAR *big = (WCHAR *)malloc((total + 1) * sizeof(WCHAR));
        CHECK(big != NULL, "alloc big AQS");
        if (big) {
            WCHAR *p = big;
            for (int k = 0; k < reps; k++) {
                if (k) { memcpy(p, sep, slen * sizeof(WCHAR)); p += slen; }
                memcpy(p, term, tlen * sizeof(WCHAR)); p += tlen;
            }
            *p = 0;
            HSTRING_T hs = NULL;
            pMk(big, (UINT32)total, &hs);
            void *op = NULL;
            hr = sv->FindAllAsyncAqs(s1, hs, &op);
            CHECK(hr == S_OK && op != NULL, "FindAllAsyncAqs 2399 nodes hr=0x%08lx", (unsigned long)hr);
            if (op) {
                AsyncOpVtbl *av = *(AsyncOpVtbl **)op;
                void *vec = NULL;
                CHECK(av->GetResults(op, &vec) == S_OK && vec != NULL, "2399-node AQS GetResults");
                if (vec) {
                    VecViewVtbl *vv = *(VecViewVtbl **)vec;
                    uint32_t sz = 0;
                    CHECK(vv->get_Size(vec, &sz) == S_OK && sz > 0, "2399-node AQS matched %u devices", sz);
                    vv->Release(vec);
                }
                av->Release(op);
            }
            pDel(hs);
            free(big);
        }
    }

    /* 2. Deeply nested AQS (>100 parens + NOTs, exceeding old depth > 64 cap) */
    {
        const WCHAR *term = L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True";
        const int depth = 100; /* even number of NOTs => identity */
        size_t cap = (size_t)depth * 6 + wcslen(term) + 16;
        WCHAR *deep = (WCHAR *)malloc(cap * sizeof(WCHAR));
        CHECK(deep != NULL, "alloc deep AQS");
        if (deep) {
            WCHAR *p = deep;
            for (int k = 0; k < depth; k++) { memcpy(p, L"NOT (", 5 * sizeof(WCHAR)); p += 5; }
            memcpy(p, term, wcslen(term) * sizeof(WCHAR)); p += wcslen(term);
            for (int k = 0; k < depth; k++) *p++ = L')';
            *p = 0;
            HSTRING_T hs = NULL;
            pMk(deep, (UINT32)(p - deep), &hs);
            void *op = NULL;
            hr = sv->FindAllAsyncAqs(s1, hs, &op);
            CHECK(hr == S_OK && op != NULL, "FindAllAsyncAqs depth=%d hr=0x%08lx", depth, (unsigned long)hr);
            if (op) {
                AsyncOpVtbl *av = *(AsyncOpVtbl **)op;
                void *vec = NULL;
                CHECK(av->GetResults(op, &vec) == S_OK && vec != NULL, "deep AQS GetResults");
                if (vec) {
                    VecViewVtbl *vv = *(VecViewVtbl **)vec;
                    uint32_t sz = 0;
                    CHECK(vv->get_Size(vec, &sz) == S_OK && sz > 0, "100x NOT(...) matched %u devices", sz);
                    vv->Release(vec);
                }
                av->Release(op);
            }
            pDel(hs);
            free(deep);
        }
    }

    /* 3. Syntax errors still rejected with E_INVALIDARG */
    {
        const WCHAR *bads[] = {
            L"(System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True",
            L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True)",
            L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True AND",
            L"System.Devices.InterfaceEnabled:=System.StructuredQueryType.Boolean#True OR",
            L"NOT",
        };
        for (size_t k = 0; k < sizeof(bads) / sizeof(bads[0]); k++) {
            HSTRING_T hs = NULL;
            void *op = NULL;
            pMk(bads[k], (UINT32)wcslen(bads[k]), &hs);
            CHECK(sv->FindAllAsyncAqs(s1, hs, &op) == E_INVALIDARG && op == NULL,
                  "invalid AQS[%u] rejected", (unsigned)k);
            pDel(hs);
        }
    }

    /* 4. DeviceWatcher rapid Start -> immediate Stop -> restart cycle (H34-DLK-06) */
    {
        void *w = NULL;
        hr = sv->CreateWatcher(s1, &w);
        CHECK(hr == S_OK && w != NULL, "CreateWatcher");
        if (w) {
            DevWatcherVtbl *wv = *(DevWatcherVtbl **)w;
            TestWatcherHandler h_stop = { &g_wh_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
            EventRegToken_T tok = { 0 };
            CHECK(wv->add_Stopped(w, &h_stop, &tok) == S_OK, "add_Stopped");
            for (int iter = 0; iter < 5; iter++) {
                ResetEvent(h_stop.ev);
                CHECK(wv->Start(w) == S_OK, "watcher Start[%d]", iter);
                CHECK(wv->Stop(w) == S_OK, "watcher immediate Stop[%d]", iter);
                CHECK(WaitForSingleObject(h_stop.ev, 5000) == WAIT_OBJECT_0,
                      "watcher Stopped signaled[%d]", iter);
                int st = -1;
                CHECK(wv->get_Status(w, &st) == S_OK && st == 4, "watcher status Stopped[%d]=%d", iter, st);
            }
            CloseHandle(h_stop.ev);
            wv->Release(w);
        }
    }

    sv->Release(s1);
    if (hr_ro == S_OK || hr_ro == S_FALSE) pUninit();
    FreeLibrary(cb);
}

static void rm_tree_shallow(const WCHAR *path)
{
    WCHAR pat[2048];
    WIN32_FIND_DATAW fd;
    size_t len = wcslen(path);
    if (len + 3 >= 2048) return;
    memcpy(pat, path, len * sizeof(WCHAR));
    pat[len] = L'\\'; pat[len + 1] = L'*'; pat[len + 2] = 0;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            WCHAR child[2048];
            size_t cl = wcslen(fd.cFileName);
            if (len + 1 + cl >= 2048) continue;
            memcpy(child, path, len * sizeof(WCHAR));
            child[len] = L'\\';
            memcpy(child + len + 1, fd.cFileName, (cl + 1) * sizeof(WCHAR));
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) RemoveDirectoryW(child);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { rm_tree_shallow(child); RemoveDirectoryW(child); }
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(path);
}

static void test_winrt_tempstate_deep_and_long_env(void)
{
    HMODULE mod = LoadLibraryW(L"windows.storage.applicationdata.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.storage.applicationdata.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *CleanupTemp_t)(void);
    CleanupTemp_t pCleanup = (CleanupTemp_t)GetProcAddress(mod, "CleanupTemporaryState");
    CHECK(pCleanup != NULL, "CleanupTemporaryState resolves");
    if (!pCleanup) { FreeLibrary(mod); return; }

    /* Save existing LOCALAPPDATA */
    WCHAR orig_local[2048];
    DWORD orig_n = GetEnvironmentVariableW(L"LOCALAPPDATA", orig_local, 2048);

    WCHAR tmp_base[512];
    DWORD tn = GetTempPathW(512, tmp_base);
    CHECK(tn > 0 && tn < 400, "GetTempPathW");
    if (tn == 0 || tn >= 400) { FreeLibrary(mod); return; }
    while (tn > 0 && (tmp_base[tn - 1] == L'\\' || tmp_base[tn - 1] == L'/')) tmp_base[--tn] = 0;

    DWORD pid = GetCurrentProcessId();

    /* Part A: 22-level deep TempState tree (> old depth > 16 cap) + external symlink preserved */
    {
        WCHAR root[1024], pkgs[1024], fam[1024], ts[1024], ext[1024], keep[1024], linkp[1024];
        swprintf(root, 1024, L"%ls\\tt_h34_deep_%lu", tmp_base, (unsigned long)pid);
        swprintf(pkgs, 1024, L"%ls\\Packages", root);
        swprintf(fam,  1024, L"%ls\\DeepPkg_%lu_8wekyb3d8bbwe", pkgs, (unsigned long)pid);
        swprintf(ts,   1024, L"%ls\\TempState", fam);
        swprintf(ext,  1024, L"%ls\\ext_%lu", root, (unsigned long)pid);
        swprintf(keep, 1024, L"%ls\\keep.txt", ext);
        swprintf(linkp, 1024, L"%ls\\extlink", ts);
        CreateDirectoryW(root, NULL);
        CreateDirectoryW(pkgs, NULL);
        CreateDirectoryW(fam, NULL);
        CreateDirectoryW(ts, NULL);
        CreateDirectoryW(ext, NULL);

        HANDLE hk = CreateFileW(keep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hk != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hk, "ok", 2, &w, NULL); CloseHandle(hk); }

        typedef BOOLEAN (WINAPI *CreateSymlinkW_t)(const WCHAR *, const WCHAR *, DWORD);
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        CreateSymlinkW_t pSym = k32 ? (CreateSymlinkW_t)GetProcAddress(k32, "CreateSymbolicLinkW") : NULL;
        BOOL made_link = pSym ? pSym(linkp, ext, 0x1u | 0x2u) : FALSE;
        CHECK(made_link, "CreateSymbolicLinkW in deep TempState");

        /* Build 22 nested subdirectories + a readonly leaf file */
        WCHAR cur[1536];
        wcscpy(cur, ts);
        for (int d = 1; d <= 22; d++) {
            WCHAR seg[16];
            swprintf(seg, 16, L"\\d%02d", d);
            wcscat(cur, seg);
            CHECK(CreateDirectoryW(cur, NULL), "CreateDirectoryW depth %d", d);
        }
        WCHAR leaf[1600];
        swprintf(leaf, 1600, L"%ls\\leaf.tmp", cur);
        HANDLE hf = CreateFileW(leaf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create depth-22 leaf.tmp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hf, "x", 1, &w, NULL); CloseHandle(hf);
            SetFileAttributesW(leaf, FILE_ATTRIBUTE_READONLY);
        }

        CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", root), "SetEnvironmentVariableW(deep root)");
        CHECK(pCleanup() == S_OK, "CleanupTemporaryState(deep)");
        CHECK(GetFileAttributesW(leaf) == INVALID_FILE_ATTRIBUTES, "depth-22 leaf.tmp deleted");
        CHECK(GetFileAttributesW(cur) == INVALID_FILE_ATTRIBUTES, "depth-22 directory deleted");
        CHECK(GetFileAttributesW(ts) != INVALID_FILE_ATTRIBUTES, "TempState dir preserved");
        CHECK(GetFileAttributesW(keep) != INVALID_FILE_ATTRIBUTES, "external symlink target preserved");

        rm_tree_shallow(root);
    }

    /* Part B: >1100-WCHAR LOCALAPPDATA path (> old WCHAR buf[1024] cap) */
    {
        WCHAR root_top[512];
        swprintf(root_top, 512, L"%ls\\tt_h34_long_%lu", tmp_base, (unsigned long)pid);
        CreateDirectoryW(root_top, NULL);

        WCHAR long_local[2048];
        wcscpy(long_local, root_top);
        /* Grow path to >1100 WCHARs using ~64-char segments */
        int segs = 0;
        while (wcslen(long_local) < 1120 && segs < 32) {
            WCHAR seg[80];
            swprintf(seg, 80, L"\\seg%02d_abcdefghijklmnopqrstuvwxyz_0123456789_padding_longdir", segs++);
            wcscat(long_local, seg);
            if (!CreateDirectoryW(long_local, NULL)) break;
        }
        CHECK(wcslen(long_local) > 1050, "built >1050-WCHAR LOCALAPPDATA (%u)", (unsigned)wcslen(long_local));

        WCHAR pkgs[2200], fam[2200], ts[2200], stale[2200];
        swprintf(pkgs,  2200, L"%ls\\Packages", long_local);
        swprintf(fam,   2200, L"%ls\\LongPkg_%lu_8wekyb3d8bbwe", pkgs, (unsigned long)pid);
        swprintf(ts,    2200, L"%ls\\TempState", fam);
        swprintf(stale, 2200, L"%ls\\stale.tmp", ts);
        CHECK(CreateDirectoryW(pkgs, NULL), "CreateDirectoryW long Packages");
        CHECK(CreateDirectoryW(fam, NULL), "CreateDirectoryW long fam");
        CHECK(CreateDirectoryW(ts, NULL), "CreateDirectoryW long TempState");

        HANDLE hf = CreateFileW(stale, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create long stale.tmp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hf, "long", 4, &w, NULL); CloseHandle(hf);
            CHECK(SetEnvironmentVariableW(L"LOCALAPPDATA", long_local), "SetEnvironmentVariableW(>1100 WCHAR)");
            CHECK(pCleanup() == S_OK, "CleanupTemporaryState(>1100 WCHAR LOCALAPPDATA)");
            CHECK(GetFileAttributesW(stale) == INVALID_FILE_ATTRIBUTES,
                  "stale.tmp deleted under >1100-WCHAR LOCALAPPDATA");
        }
        rm_tree_shallow(root_top);
    }

    if (orig_n > 0 && orig_n < 2048) SetEnvironmentVariableW(L"LOCALAPPDATA", orig_local);
    else SetEnvironmentVariableW(L"LOCALAPPDATA", NULL);

    FreeLibrary(mod);
}

/* ================================================================== 3. wininet H34-AV-03, H35-CONT-08, H35-SC-06, H34-UNIFY-08 */
typedef struct {
    WCHAR *pwszManifestUrl;
    FILETIME ftLastAccessTime;
    ULONGLONG ullSize;
} TestAppCacheGroupInfo;

static void test_wininet_appcache_ro(HMODULE wi)
{
    typedef DWORD (WINAPI *pCheckManifest)(LPCWSTR, LPCWSTR, const BYTE *, DWORD, const BYTE *, DWORD, DWORD *, void **);
    typedef DWORD (WINAPI *pGetInfo)(void *, TestAppCacheGroupInfo *);
    typedef void  (WINAPI *pCloseHandle)(void *);

    pCheckManifest fn_chk = (pCheckManifest)GetProcAddress(wi, "AppCacheCheckManifest");
    pGetInfo fn_info = (pGetInfo)GetProcAddress(wi, "AppCacheGetInfo");
    pCloseHandle fn_close = (pCloseHandle)GetProcAddress(wi, "AppCacheCloseHandle");
    CHECK(fn_chk && fn_info && fn_close, "AppCache exports present");
    if (!fn_chk || !fn_info || !fn_close) return;

    DWORD state = 0;
    void *h = NULL;
    DWORD r = fn_chk(L"https://h34.invalid/app", L"https://h34.invalid/app.manifest",
                     NULL, 0, NULL, 0, &state, &h);
    CHECK(r == 0 && h != NULL, "AppCacheCheckManifest r=%lu", (unsigned long)r);
    if (r != 0 || !h) return;

    /* Valid info writeback */
    TestAppCacheGroupInfo info;
    memset(&info, 0xCC, sizeof info);
    r = fn_info(h, &info);
    CHECK(r == 0 && info.pwszManifestUrl && wcscmp(info.pwszManifestUrl, L"https://h34.invalid/app.manifest") == 0,
          "AppCacheGetInfo valid r=%lu", (unsigned long)r);
    if (info.pwszManifestUrl) HeapFree(GetProcessHeap(), 0, info.pwszManifestUrl);

    /* PAGE_READONLY output must fail cleanly without faulting under g_ac_mu */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro) {
        r = fn_info(h, (TestAppCacheGroupInfo *)ro);
        CHECK(r == ERROR_INVALID_PARAMETER, "AppCacheGetInfo(PAGE_READONLY) r=%lu", (unsigned long)r);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Subsequent call proves g_ac_mu is unwedged */
    memset(&info, 0, sizeof info);
    r = fn_info(h, &info);
    CHECK(r == 0 && info.pwszManifestUrl != NULL, "AppCacheGetInfo post-RO still works r=%lu", (unsigned long)r);
    if (info.pwszManifestUrl) HeapFree(GetProcessHeap(), 0, info.pwszManifestUrl);

    fn_close(h);
}

typedef BOOL (WINAPI *pCreateCacheEntryW)(LPCWSTR, DWORD, LPCWSTR, LPWSTR, DWORD);
typedef BOOL (WINAPI *pCommitCacheEntryW)(LPCWSTR, LPCWSTR, FILETIME, FILETIME, DWORD, LPWSTR, DWORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pGetCacheEntryInfoW)(LPCWSTR, void *, LPDWORD);
typedef BOOL (WINAPI *pDeleteCacheEntryW)(LPCWSTR);

typedef struct {
    int tid;
    pCreateCacheEntryW fn_create;
    pCommitCacheEntryW fn_commit;
    pGetCacheEntryInfoW fn_get;
    pDeleteCacheEntryW fn_del;
    LONG ok;
} CacheWorkerCtx;

static DWORD WINAPI cache_worker_proc(void *arg)
{
    CacheWorkerCtx *c = (CacheWorkerCtx *)arg;
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 12; i++) {
        WCHAR url[128], path[MAX_PATH];
        swprintf(url, 128, L"http://h34-cache-%lu.invalid/t%d/item%d.bin", (unsigned long)pid, c->tid, i);
        path[0] = 0;
        if (!c->fn_create(url, 16, L"bin", path, 0)) return 1;
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) return 2;
        DWORD w = 0;
        WriteFile(hf, "0123456789abcdef", 16, &w, NULL);
        CloseHandle(hf);
        FILETIME ft = { 0, 0 };
        if (!c->fn_commit(url, path, ft, ft, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, NULL, NULL)) return 3;
        BYTE buf[2048];
        DWORD cb = sizeof(buf);
        if (!c->fn_get(url, buf, &cb)) return 4;
        if (!c->fn_del(url)) return 5;
        InterlockedIncrement(&c->ok);
    }
    return 0;
}

static void test_wininet_cache_mt(HMODULE wi)
{
    pCreateCacheEntryW fn_create = (pCreateCacheEntryW)GetProcAddress(wi, "CreateUrlCacheEntryW");
    pCommitCacheEntryW fn_commit = (pCommitCacheEntryW)GetProcAddress(wi, "CommitUrlCacheEntryW");
    pGetCacheEntryInfoW fn_get   = (pGetCacheEntryInfoW)GetProcAddress(wi, "GetUrlCacheEntryInfoW");
    pDeleteCacheEntryW fn_del    = (pDeleteCacheEntryW)GetProcAddress(wi, "DeleteUrlCacheEntryW");
    CHECK(fn_create && fn_commit && fn_get && fn_del, "URL cache exports present");
    if (!fn_create || !fn_commit || !fn_get || !fn_del) return;

    CacheWorkerCtx ctx[4];
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        ctx[i].tid = i;
        ctx[i].fn_create = fn_create;
        ctx[i].fn_commit = fn_commit;
        ctx[i].fn_get = fn_get;
        ctx[i].fn_del = fn_del;
        ctx[i].ok = 0;
        th[i] = CreateThread(NULL, 0, cache_worker_proc, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "spawn cache worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 15000) == WAIT_OBJECT_0, "cache worker %d finished", i);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(ec == 0 && ctx[i].ok == 12, "cache worker %d ec=%lu ok=%ld", i, (unsigned long)ec, ctx[i].ok);
            CloseHandle(th[i]);
        }
    }
}

/* Minimal loopback FTP server emitting a 2,000-line 220 banner to test H35-SC-06 ftp_buf_pos cursor */
typedef int (WSAAPI *pWSAStartup)(WORD, LPWSADATA);
typedef int (WSAAPI *pWSACleanup)(void);
typedef SOCKET (WSAAPI *pSocket)(int, int, int);
typedef int (WSAAPI *pBind)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *pListen)(SOCKET, int);
typedef int (WSAAPI *pGetSockName)(SOCKET, struct sockaddr *, int *);
typedef SOCKET (WSAAPI *pAccept)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *pSend)(SOCKET, const char *, int, int);
typedef int (WSAAPI *pRecv)(SOCKET, char *, int, int);
typedef int (WSAAPI *pCloseSocket)(SOCKET);

typedef struct {
    SOCKET listen_sock;
    pAccept fn_accept;
    pSend fn_send;
    pRecv fn_recv;
    pCloseSocket fn_close;
    int lines;
} FtpServerCtx;

static void send_all(pSend fn_send, SOCKET s, const char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int r = fn_send(s, buf + off, len - off, 0);
        if (r <= 0) break;
        off += r;
    }
}

static DWORD WINAPI ftp_server_proc(void *arg)
{
    FtpServerCtx *ctx = (FtpServerCtx *)arg;
    SOCKET c = ctx->fn_accept(ctx->listen_sock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;

    /* Send 2,000-line 220 banner in one contiguous write so client buffers many lines at once */
    size_t cap = (size_t)ctx->lines * 64 + 128;
    char *banner = (char *)malloc(cap);
    if (banner) {
        size_t off = 0;
        for (int i = 0; i < ctx->lines; i++) {
            off += (size_t)snprintf(banner + off, cap - off,
                                    "220-Welcome line %04d padding_0123456789abcdef\r\n", i);
        }
        off += (size_t)snprintf(banner + off, cap - off, "220 Ready\r\n");
        send_all(ctx->fn_send, c, banner, (int)off);
        free(banner);
    }

    char buf[512];
    for (int step = 0; step < 8; step++) {
        int r = ctx->fn_recv(c, buf, (int)sizeof(buf) - 1, 0);
        if (r <= 0) break;
        buf[r] = 0;
        if (strncmp(buf, "USER ", 5) == 0) send_all(ctx->fn_send, c, "331 Password required\r\n", 23);
        else if (strncmp(buf, "PASS ", 5) == 0) send_all(ctx->fn_send, c, "230 Logged in\r\n", 15);
        else if (strncmp(buf, "PWD", 3) == 0) send_all(ctx->fn_send, c, "257 \"/\" is current\r\n", 20);
        else if (strncmp(buf, "QUIT", 4) == 0) { send_all(ctx->fn_send, c, "221 Bye\r\n", 9); break; }
        else send_all(ctx->fn_send, c, "200 OK\r\n", 8);
    }
    ctx->fn_close(c);
    return 0;
}

static void test_wininet_ftp_multiline(HMODULE wi)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "LoadLibrary(ws2_32.dll)");
    if (!ws) return;

    pWSAStartup fn_wsa_start = (pWSAStartup)GetProcAddress(ws, "WSAStartup");
    pWSACleanup fn_wsa_clean = (pWSACleanup)GetProcAddress(ws, "WSACleanup");
    pSocket fn_socket        = (pSocket)GetProcAddress(ws, "socket");
    pBind fn_bind            = (pBind)GetProcAddress(ws, "bind");
    pListen fn_listen        = (pListen)GetProcAddress(ws, "listen");
    pGetSockName fn_gsn      = (pGetSockName)GetProcAddress(ws, "getsockname");
    pAccept fn_accept        = (pAccept)GetProcAddress(ws, "accept");
    pSend fn_send            = (pSend)GetProcAddress(ws, "send");
    pRecv fn_recv            = (pRecv)GetProcAddress(ws, "recv");
    pCloseSocket fn_close    = (pCloseSocket)GetProcAddress(ws, "closesocket");

    typedef void *(WINAPI *pInternetOpenA)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
    typedef void *(WINAPI *pInternetConnectA)(void *, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *pInternetCloseHandle)(void *);
    typedef BOOL  (WINAPI *pFtpGetCurrentDirectoryA)(void *, LPSTR, LPDWORD);

    pInternetOpenA fn_open       = (pInternetOpenA)GetProcAddress(wi, "InternetOpenA");
    pInternetConnectA fn_conn    = (pInternetConnectA)GetProcAddress(wi, "InternetConnectA");
    pInternetCloseHandle fn_ihc  = (pInternetCloseHandle)GetProcAddress(wi, "InternetCloseHandle");
    pFtpGetCurrentDirectoryA fn_pwd = (pFtpGetCurrentDirectoryA)GetProcAddress(wi, "FtpGetCurrentDirectoryA");

    CHECK(fn_wsa_start && fn_socket && fn_bind && fn_listen && fn_gsn && fn_accept &&
          fn_send && fn_recv && fn_close && fn_open && fn_conn && fn_ihc && fn_pwd,
          "ws2_32/wininet FTP exports");
    if (!fn_wsa_start || !fn_socket || !fn_open || !fn_conn || !fn_ihc || !fn_pwd) {
        FreeLibrary(ws);
        return;
    }

    WSADATA wd;
    CHECK(fn_wsa_start(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = fn_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    if (ls != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = (int)sizeof sa;
        CHECK(fn_bind(ls, (struct sockaddr *)&sa, slen) == 0 &&
              fn_listen(ls, 2) == 0 &&
              fn_gsn(ls, (struct sockaddr *)&sa, &slen) == 0, "bind/listen loopback FTP");
        WORD port = (WORD)(((sa.sin_port & 0xFFu) << 8) | ((sa.sin_port >> 8) & 0xFFu));

        FtpServerCtx sctx = { ls, fn_accept, fn_send, fn_recv, fn_close, 2000 };
        HANDLE sth = CreateThread(NULL, 0, ftp_server_proc, &sctx, 0, NULL);
        CHECK(sth != NULL, "spawn loopback FTP server");

        DWORD t0 = GetTickCount();
        void *hi = fn_open("TitaniaH34Test", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
        CHECK(hi != NULL, "InternetOpenA");
        if (hi) {
            void *hc = fn_conn(hi, "127.0.0.1", port, "anon", "pass", 1 /* INTERNET_SERVICE_FTP */, 0, 0);
            DWORD elapsed = GetTickCount() - t0;
            CHECK(hc != NULL, "InternetConnectA(FTP 2000-line banner) gle=%lu", GetLastError());
            CHECK(elapsed < 4000, "2000-line FTP banner parsed fast (%lu ms)", (unsigned long)elapsed);
            if (hc) {
                char cwd[64];
                DWORD clen = sizeof cwd;
                CHECK(fn_pwd(hc, cwd, &clen) && strcmp(cwd, "/") == 0, "FtpGetCurrentDirectoryA cwd='%s'", cwd);
                fn_ihc(hc);
            }
            fn_ihc(hi);
        }
        if (sth) {
            WaitForSingleObject(sth, 5000);
            CloseHandle(sth);
        }
        fn_close(ls);
    }
    if (fn_wsa_clean) fn_wsa_clean();
    FreeLibrary(ws);
}

int main(void)
{
    {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
        test_mshtml_style_cache();
        if (SUCCEEDED(hr)) CoUninitialize();
    }

    test_winrt_aqs_and_watcher();
    test_winrt_tempstate_deep_and_long_env();

    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibrary(wininet.dll)");
    if (wi) {
        test_wininet_appcache_ro(wi);
        test_wininet_cache_mt(wi);
        test_wininet_ftp_multiline(wi);
        FreeLibrary(wi);
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H34_P1_DOM_WINRT_INET_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H34_P1_DOM_WINRT_INET_1440 OK (%d checks)\n", g_checks);
    return 0;
}
