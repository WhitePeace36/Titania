/* Regression test for Bug Hunt 52 P0+P1 (H52-UNI-01, H52-UNI-02, H52-UNI-06):
 * - H52-UNI-01: DataAdviseHolder & OleAdviseHolder ComBoxNode/ComBoxPin + chained-SEH destroy(),
 *               netprofm ComBoxNode + ConnSnapEnum::destroy(), D2D1 Ink/SVG SelfPin
 * - H52-UNI-02: tt::Box migration in treeview, propsheet, listview, d3dcompiler_link, dbghelp, ole32_moniker
 * - H52-UNI-06: BSTR overflow-safe allocation + DomSelfPin + tt_xml_escape_append_u16 in mshtml_dom,
 *               richedit, p2_web_ext, propsys
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <commctrl.h>
#include <prsht.h>
#include <mshtml.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ---- 1. H52-UNI-01: DataAdviseHolder / OleAdviseHolder chained-SEH destroy + unwind ---- */
static jmp_buf g_seh_jb;

typedef struct MockAdviseSink {
    const IAdviseSinkVtbl *lpVtbl;
    LONG refs;
    int release_calls;
    int on_data_calls;
    int on_save_calls;
    int jump_on_release;
    int jump_on_data;
} MockAdviseSink;

static HRESULT WINAPI ms_qi(IAdviseSink *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IAdviseSink)) {
        *out = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IAdviseSink *iface)
{
    MockAdviseSink *s = (MockAdviseSink *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ms_release(IAdviseSink *iface)
{
    MockAdviseSink *s = (MockAdviseSink *)iface;
    s->release_calls++;
    LONG r = InterlockedDecrement(&s->refs);
    if (s->jump_on_release) {
        s->jump_on_release = 0;
        longjmp(g_seh_jb, 1);
    }
    return (ULONG)r;
}
static void WINAPI ms_on_data(IAdviseSink *iface, FORMATETC *f, STGMEDIUM *m)
{
    MockAdviseSink *s = (MockAdviseSink *)iface;
    (void)f; (void)m;
    s->on_data_calls++;
    if (s->jump_on_data) {
        s->jump_on_data = 0;
        longjmp(g_seh_jb, 2);
    }
}
static void WINAPI ms_on_view(IAdviseSink *iface, DWORD a, LONG b) { (void)iface; (void)a; (void)b; }
static void WINAPI ms_on_rename(IAdviseSink *iface, IMoniker *m) { (void)iface; (void)m; }
static void WINAPI ms_on_save(IAdviseSink *iface) { ((MockAdviseSink *)iface)->on_save_calls++; }
static void WINAPI ms_on_close(IAdviseSink *iface) { (void)iface; }

static const IAdviseSinkVtbl kMockSinkVtbl = {
    ms_qi, ms_addref, ms_release,
    ms_on_data, ms_on_view, ms_on_rename, ms_on_save, ms_on_close
};

static void test_advise_holders(void)
{
    IDataAdviseHolder *dah = NULL;
    HRESULT hr = CreateDataAdviseHolder(&dah);
    CHECK(hr == S_OK && dah != NULL, "CreateDataAdviseHolder hr=0x%lx", (unsigned long)hr);
    if (!dah) return;

    MockAdviseSink s1 = { &kMockSinkVtbl, 1, 0, 0, 0, 0, 0 };
    MockAdviseSink s2 = { &kMockSinkVtbl, 1, 0, 0, 0, 0, 0 };
    FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    DWORD c1 = 0, c2 = 0;

    hr = IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s1, &c1);
    CHECK(hr == S_OK && c1 != 0 && s1.refs == 2, "DAH Advise s1 hr=0x%lx c1=%lu refs=%ld", (unsigned long)hr, (unsigned long)c1, s1.refs);
    hr = IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA, (IAdviseSink *)&s2, &c2);
    CHECK(hr == S_OK && c2 != 0 && c2 != c1 && s2.refs == 2, "DAH Advise s2 hr=0x%lx refs=%ld", (unsigned long)hr, s2.refs);

    /* EnumAdvise + StatEnum::Next + Release */
    IEnumSTATDATA *en = NULL;
    hr = IDataAdviseHolder_EnumAdvise(dah, &en);
    CHECK(hr == S_OK && en != NULL, "DAH EnumAdvise hr=0x%lx", (unsigned long)hr);
    if (en) {
        STATDATA sd[2];
        ULONG got = 0;
        memset(sd, 0, sizeof(sd));
        hr = IEnumSTATDATA_Next(en, 2, sd, &got);
        CHECK(hr == S_OK && got == 2, "StatEnum Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) {
            if (sd[i].pAdvSink) IAdviseSink_Release(sd[i].pAdvSink);
        }
        IEnumSTATDATA_Release(en);
    }
    CHECK(s1.refs == 2 && s2.refs == 2, "refs restored after StatEnum s1=%ld s2=%ld", s1.refs, s2.refs);

    /* SendOnDataChange with longjmp out of s1::OnDataChange: ComBoxPin/BoxVec unwinds cleanly without leaking refs */
    s1.jump_on_data = 1;
    if (setjmp(g_seh_jb) == 0) {
        IDataAdviseHolder_SendOnDataChange(dah, NULL, 0, 0);
        CHECK(0, "expected longjmp from OnDataChange");
    }
    CHECK(s1.on_data_calls == 1 && s1.refs == 2 && s2.refs == 2,
          "SendOnDataChange unwind clean: calls=%d s1=%ld s2=%ld", s1.on_data_calls, s1.refs, s2.refs);

    /* Release DAH when s2 (drained first via back/pop_back) longjmps in Release():
     * chained-SEH destroy() MUST still drain s1 so s1.refs returns to 1! */
    s2.jump_on_release = 1;
    if (setjmp(g_seh_jb) == 0) {
        IDataAdviseHolder_Release(dah);
        CHECK(0, "expected longjmp from DAH destroy");
    }
    CHECK(s2.refs == 1 && s1.refs == 1,
          "DAH chained-SEH destroy drained remaining sink: s1=%ld s2=%ld", s1.refs, s2.refs);

    /* OleAdviseHolder: same chained-SEH destroy verification */
    IOleAdviseHolder *oah = NULL;
    hr = CreateOleAdviseHolder(&oah);
    CHECK(hr == S_OK && oah != NULL, "CreateOleAdviseHolder hr=0x%lx", (unsigned long)hr);
    if (!oah) return;
    MockAdviseSink o1 = { &kMockSinkVtbl, 1, 0, 0, 0, 0, 0 };
    MockAdviseSink o2 = { &kMockSinkVtbl, 1, 0, 0, 0, 0, 0 };
    DWORD oc1 = 0, oc2 = 0;
    CHECK(IOleAdviseHolder_Advise(oah, (IAdviseSink *)&o1, &oc1) == S_OK, "OAH Advise o1");
    CHECK(IOleAdviseHolder_Advise(oah, (IAdviseSink *)&o2, &oc2) == S_OK, "OAH Advise o2");
    CHECK(IOleAdviseHolder_SendOnSave(oah) == S_OK && o1.on_save_calls == 1 && o2.on_save_calls == 1,
          "OAH SendOnSave o1=%d o2=%d", o1.on_save_calls, o2.on_save_calls);
    o2.jump_on_release = 1;
    if (setjmp(g_seh_jb) == 0) {
        IOleAdviseHolder_Release(oah);
        CHECK(0, "expected longjmp from OAH destroy");
    }
    CHECK(o2.refs == 1 && o1.refs == 1,
          "OAH chained-SEH destroy drained remaining sink: o1=%ld o2=%ld", o1.refs, o2.refs);
}

/* ---- 2. H52-UNI-01: netprofm ComBoxNode + ConnSnapEnum ---- */
static const GUID kCLSID_NetworkListManager = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };
static const GUID kIID_INetworkListManagerEvents = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d,0x69,0x19,0x9f,0xdb,0xa5,0x72,0x3b } };

typedef struct MockNlmSink {
    const void *lpVtbl;
    LONG refs;
} MockNlmSink;
static HRESULT WINAPI nlm_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_INetworkListManagerEvents)) {
        *out = iface;
        InterlockedIncrement(&((MockNlmSink *)iface)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI nlm_ar(void *iface) { return (ULONG)InterlockedIncrement(&((MockNlmSink *)iface)->refs); }
static ULONG WINAPI nlm_rl(void *iface) { return (ULONG)InterlockedDecrement(&((MockNlmSink *)iface)->refs); }
static HRESULT WINAPI nlm_cc(void *iface, int c) { (void)iface; (void)c; return S_OK; }
static const void *kNlmSinkVtbl[4] = { (const void *)nlm_qi, (const void *)nlm_ar, (const void *)nlm_rl, (const void *)nlm_cc };

static void test_netprofm_sinkbox(void)
{
    IConnectionPointContainer *cpc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetworkListManager, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(hr == S_OK && cpc != NULL, "CoCreateInstance NLM CPC hr=0x%lx", (unsigned long)hr);
    if (!cpc) return;

    IConnectionPoint *cp = NULL;
    hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kIID_INetworkListManagerEvents, &cp);
    CHECK(hr == S_OK && cp != NULL, "FindConnectionPoint hr=0x%lx", (unsigned long)hr);
    if (cp) {
        MockNlmSink sink = { kNlmSinkVtbl, 1 };
        DWORD cookie = 0;
        hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
        CHECK(hr == S_OK && cookie != 0 && sink.refs == 2,
              "NLM Advise hr=0x%lx cookie=%lu refs=%ld", (unsigned long)hr, (unsigned long)cookie, sink.refs);
        IEnumConnections *ec = NULL;
        hr = IConnectionPoint_EnumConnections(cp, &ec);
        CHECK(hr == S_OK && ec != NULL, "NLM EnumConnections hr=0x%lx", (unsigned long)hr);
        if (ec) {
            CONNECTDATA cd = { NULL, 0 };
            ULONG got = 0;
            hr = IEnumConnections_Next(ec, 1, &cd, &got);
            CHECK(hr == S_OK && got == 1 && cd.pUnk == (IUnknown *)&sink && cd.dwCookie == cookie,
                  "ConnSnapEnum Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
            if (cd.pUnk) IUnknown_Release(cd.pUnk);
            IEnumConnections_Release(ec);
        }
        hr = IConnectionPoint_Unadvise(cp, cookie);
        CHECK(hr == S_OK && sink.refs == 1, "NLM Unadvise hr=0x%lx refs=%ld", (unsigned long)hr, sink.refs);
        IConnectionPoint_Release(cp);
    }
    IConnectionPointContainer_Release(cpc);
}

/* ---- 3. H52-UNI-02: tt::Box callers (moniker, d3dcompiler, comctl32 LV/TV/PropSheet) ---- */
static void test_box_callers(void)
{
    /* ole32_moniker: MkParseDisplayName */
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (bc) {
        ULONG eaten = 0;
        IMoniker *mk = NULL;
        hr = MkParseDisplayName(bc, L"clsid:25336920-03F9-11CF-8FD0-00AA00686F13:", &eaten, &mk);
        CHECK(hr == S_OK && mk != NULL && eaten > 0, "MkParseDisplayName clsid hr=0x%lx eaten=%lu", (unsigned long)hr, (unsigned long)eaten);
        if (mk) IMoniker_Release(mk);
        IBindCtx_Release(bc);
    }

    /* comctl32: PropertySheet page + ListView LVM_FINDITEMW + TreeView */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_USETITLE;
    psp.pszTitle = L"H52Page";
    HPROPSHEETPAGE hpsp = CreatePropertySheetPageW(&psp);
    CHECK(hpsp != NULL, "CreatePropertySheetPageW");
    if (hpsp) CHECK(DestroyPropertySheetPage(hpsp) != 0, "DestroyPropertySheetPage");

    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_POPUP | LVS_REPORT, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(lv != NULL, "CreateWindowExW ListView");
    if (lv) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = 0;
        it.pszText = (LPWSTR)L"AlphaItem";
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "LV insert 0");
        it.iItem = 1;
        it.pszText = (LPWSTR)L"BetaItem";
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 1, "LV insert 1");
        LVFINDINFOW fi;
        memset(&fi, 0, sizeof(fi));
        fi.flags = LVFI_STRING;
        fi.psz = L"BetaItem";
        LRESULT found = SendMessageW(lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
        CHECK(found == 1, "LVM_FINDITEMW expected 1 got %Id", (INT_PTR)found);
        DestroyWindow(lv);
    }

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_POPUP | TVS_EDITLABELS, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(tv != NULL, "CreateWindowExW TreeView");
    if (tv) {
        TVINSERTSTRUCTW tvi;
        memset(&tvi, 0, sizeof(tvi));
        tvi.hParent = TVI_ROOT;
        tvi.hInsertAfter = TVI_LAST;
        tvi.item.mask = TVIF_TEXT;
        tvi.item.pszText = (LPWSTR)L"RootNode";
        HTREEITEM hItem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvi);
        CHECK(hItem != NULL, "TVM_INSERTITEMW");
        DestroyWindow(tv);
    }

    /* d3dcompiler_47: D3DAssemble with simple SM2.0 shader */
    HMODULE hD3dc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hD3dc != NULL, "LoadLibrary d3dcompiler_47.dll");
    if (hD3dc) {
        typedef HRESULT (WINAPI *pD3DAssemble)(const void *, SIZE_T, const char *, const void *, void *, UINT, IUnknown **, IUnknown **);
        pD3DAssemble fn = (pD3DAssemble)GetProcAddress(hD3dc, "D3DAssemble");
        CHECK(fn != NULL, "GetProcAddress D3DAssemble");
        if (fn) {
            const char *src = "ps_2_0\ndef c0, 1, 0, 0, 1\nmov oC0, c0\n";
            IUnknown *code = NULL, *err = NULL;
            hr = fn(src, strlen(src), "test.asm", NULL, NULL, 0, &code, &err);
            CHECK(hr == S_OK && code != NULL, "D3DAssemble hr=0x%lx", (unsigned long)hr);
            if (code) IUnknown_Release(code);
            if (err) IUnknown_Release(err);
        }
        FreeLibrary(hD3dc);
    }
}

/* ---- 4. H52-UNI-06: mshtml_dom XML escaping + DomSelfPin + propsys PSPropertyBag_WriteStr ---- */
static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };

typedef struct MockPropBag {
    const IPropertyBagVtbl *lpVtbl;
    LONG refs;
    int write_calls;
    VARTYPE last_vt;
    WCHAR last_val[128];
} MockPropBag;
static HRESULT WINAPI pb_qi(IPropertyBag *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPropertyBag)) {
        *out = iface;
        InterlockedIncrement(&((MockPropBag *)iface)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pb_ar(IPropertyBag *iface) { return (ULONG)InterlockedIncrement(&((MockPropBag *)iface)->refs); }
static ULONG WINAPI pb_rl(IPropertyBag *iface) { return (ULONG)InterlockedDecrement(&((MockPropBag *)iface)->refs); }
static HRESULT WINAPI pb_read(IPropertyBag *iface, LPCOLESTR n, VARIANT *v, IErrorLog *e) { (void)iface; (void)n; (void)v; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI pb_write(IPropertyBag *iface, LPCOLESTR n, VARIANT *v)
{
    MockPropBag *b = (MockPropBag *)iface;
    (void)n;
    b->write_calls++;
    b->last_vt = v ? v->vt : VT_EMPTY;
    b->last_val[0] = 0;
    if (v && v->vt == VT_BSTR && v->bstrVal) {
        wcsncpy(b->last_val, v->bstrVal, 127);
        b->last_val[127] = 0;
    }
    return S_OK;
}
static const IPropertyBagVtbl kMockBagVtbl = { pb_qi, pb_ar, pb_rl, pb_read, pb_write };

static void test_mshtml_and_propsys(void)
{
    /* mshtml_dom: tt_xml_escape_append_u16 + tt_alloc_bstr + DomSelfPin */
    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(hr == S_OK && doc2 != NULL, "CoCreateInstance HTMLDocument hr=0x%lx", (unsigned long)hr);
    if (doc2) {
        IHTMLElement *body = NULL;
        hr = IHTMLDocument2_get_body(doc2, &body);
        CHECK(hr == S_OK && body != NULL, "get_body hr=0x%lx", (unsigned long)hr);
        if (body) {
            IHTMLElement *div = NULL;
            BSTR tag = SysAllocString(L"div");
            hr = IHTMLDocument2_createElement(doc2, tag, &div);
            SysFreeString(tag);
            CHECK(hr == S_OK && div != NULL, "createElement div hr=0x%lx", (unsigned long)hr);
            if (div) {
                BSTR k = SysAllocString(L"title");
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = SysAllocString(L"a & \"b\" <c>");
                hr = IHTMLElement_setAttribute(div, k, v, 0);
                CHECK(hr == S_OK, "setAttribute title hr=0x%lx", (unsigned long)hr);
                VariantClear(&v);
                SysFreeString(k);

                BSTR txt = SysAllocString(L"1 < 2 & 3 > 0");
                hr = IHTMLElement_put_innerText(div, txt);
                SysFreeString(txt);
                CHECK(hr == S_OK, "put_innerText hr=0x%lx", (unsigned long)hr);

                BSTR oh = NULL;
                hr = IHTMLElement_get_outerHTML(div, &oh);
                CHECK(hr == S_OK && oh != NULL, "get_outerHTML hr=0x%lx", (unsigned long)hr);
                if (oh) {
                    CHECK(wcsstr(oh, L"a &amp; &quot;b&quot; <c>") != NULL,
                          "attr HTML5/MSHTML escaping in outerHTML: '%ls'", oh);
                    CHECK(wcsstr(oh, L"1 &lt; 2 &amp; 3 &gt; 0") != NULL,
                          "text XML escaping in outerHTML: '%ls'", oh);
                    SysFreeString(oh);
                }
                IHTMLElement_Release(div);
            }
            IHTMLElement_Release(body);
        }
        IHTMLDocument2_Release(doc2);
    }

    /* propsys: PSPropertyBag_WriteStr */
    HMODULE hPs = LoadLibraryA("propsys.dll");
    CHECK(hPs != NULL, "LoadLibrary propsys.dll");
    if (hPs) {
        typedef HRESULT (WINAPI *pWriteStr)(IPropertyBag *, LPCWSTR, LPCWSTR);
        pWriteStr fn = (pWriteStr)GetProcAddress(hPs, "PSPropertyBag_WriteStr");
        CHECK(fn != NULL, "GetProcAddress PSPropertyBag_WriteStr");
        if (fn) {
            MockPropBag bag = { &kMockBagVtbl, 1, 0, VT_EMPTY, { 0 } };
            hr = fn((IPropertyBag *)&bag, L"Key", L"Hello_H52_BSTR");
            CHECK(hr == S_OK && bag.write_calls == 1 && bag.last_vt == VT_BSTR &&
                  wcscmp(bag.last_val, L"Hello_H52_BSTR") == 0,
                  "PSPropertyBag_WriteStr hr=0x%lx vt=%u val='%ls'", (unsigned long)hr, bag.last_vt, bag.last_val);
        }
        FreeLibrary(hPs);
    }
    /* scrrun: DoOpenPipeStream Write/WriteLine/ReadAll (H52-ABI-01: non-LAA i386 host TryBuf >2GiB via tt_file_write_host) */
    HMODULE hScr = LoadLibraryA("scrrun.dll");
    CHECK(hScr != NULL, "LoadLibrary scrrun.dll");
    if (hScr) {
        typedef struct ITextStream_t ITextStream_t;
        typedef struct {
            HRESULT (WINAPI *QI)(ITextStream_t *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(ITextStream_t *);
            ULONG   (WINAPI *Release)(ITextStream_t *);
            HRESULT (WINAPI *GetTypeInfoCount)(ITextStream_t *, UINT *);
            HRESULT (WINAPI *GetTypeInfo)(ITextStream_t *, UINT, LCID, void **);
            HRESULT (WINAPI *GetIDsOfNames)(ITextStream_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
            HRESULT (WINAPI *Invoke)(ITextStream_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
            HRESULT (WINAPI *get_Line)(ITextStream_t *, LONG *);
            HRESULT (WINAPI *get_Column)(ITextStream_t *, LONG *);
            HRESULT (WINAPI *get_AtEndOfStream)(ITextStream_t *, short *);
            HRESULT (WINAPI *get_AtEndOfLine)(ITextStream_t *, short *);
            HRESULT (WINAPI *Read)(ITextStream_t *, LONG, BSTR *);
            HRESULT (WINAPI *ReadLine)(ITextStream_t *, BSTR *);
            HRESULT (WINAPI *ReadAll)(ITextStream_t *, BSTR *);
            HRESULT (WINAPI *Write)(ITextStream_t *, BSTR);
            HRESULT (WINAPI *WriteLine)(ITextStream_t *, BSTR);
            HRESULT (WINAPI *WriteBlankLines)(ITextStream_t *, LONG);
            HRESULT (WINAPI *Skip)(ITextStream_t *, LONG);
            HRESULT (WINAPI *SkipLine)(ITextStream_t *);
            HRESULT (WINAPI *Close)(ITextStream_t *);
        } ITextStreamVtbl_t;
        struct ITextStream_t { const ITextStreamVtbl_t *lpVtbl; };
        typedef HRESULT (WINAPI *pDoOpenPipeStream)(HANDLE, LONG, ITextStream_t **);
        pDoOpenPipeStream fn = (pDoOpenPipeStream)GetProcAddress(hScr, "DoOpenPipeStream");
        CHECK(fn != NULL, "GetProcAddress DoOpenPipeStream");
        if (fn) {
            HANDLE hR = NULL, hW = NULL;
            CHECK(CreatePipe(&hR, &hW, NULL, 0) != 0, "CreatePipe");
            if (hR && hW) {
                ITextStream_t *ws = NULL, *rs = NULL;
                hr = fn(hW, 2 /* ForWriting */, &ws);
                CHECK(hr == S_OK && ws != NULL, "DoOpenPipeStream write hr=0x%lx", (unsigned long)hr);
                hr = fn(hR, 1 /* ForReading */, &rs);
                CHECK(hr == S_OK && rs != NULL, "DoOpenPipeStream read hr=0x%lx", (unsigned long)hr);
                if (ws && rs) {
                    BSTR s1 = SysAllocString(L"Hello_");
                    BSTR s2 = SysAllocString(L"Pipe_H52");
                    CHECK(ws->lpVtbl->Write(ws, s1) == S_OK, "PipeTextStream Write");
                    CHECK(ws->lpVtbl->WriteLine(ws, s2) == S_OK, "PipeTextStream WriteLine");
                    CHECK(ws->lpVtbl->WriteBlankLines(ws, 1) == S_OK, "PipeTextStream WriteBlankLines");
                    SysFreeString(s1);
                    SysFreeString(s2);
                    CHECK(ws->lpVtbl->Close(ws) == S_OK, "PipeTextStream Close write");
                    ws->lpVtbl->Release(ws);
                    ws = NULL;
                    hW = NULL;

                    BSTR got = NULL;
                    hr = rs->lpVtbl->ReadAll(rs, &got);
                    CHECK(hr == S_OK && got != NULL && wcscmp(got, L"Hello_Pipe_H52\r\n\r\n") == 0,
                          "PipeTextStream ReadAll hr=0x%lx got='%ls'", (unsigned long)hr, got ? got : L"(null)");
                    if (got) SysFreeString(got);
                }
                if (ws) ws->lpVtbl->Release(ws);
                else if (hW) CloseHandle(hW);
                if (rs) rs->lpVtbl->Release(rs);
                else if (hR) CloseHandle(hR);
            }
        }
        FreeLibrary(hScr);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_advise_holders();
    test_netprofm_sinkbox();
    test_box_callers();
    test_mshtml_and_propsys();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H52_P0_UNI1_2_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H52_P0_UNI1_2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
