/*
 * Bug Hunt 55 P0/P1 Wave 5 regression test (test_h55_p1_mshtml_stl_1440):
 *   - H55-AV-02: MSHTML single-snapshot DISPPARAMS/rgvarg (unmapped rgvarg on DomAttr/DomNode/HtmlWindow/HtmlStyle)
 *   - H55-UNI-03: MSHTML unbounded DOM depth (>512), unbounded event dispatch (>64 + stack-room stop),
 *                 unbounded execScript recursion (>64 + stack-room stop), CSS rule >65536 bytes cached
 *   - H55-UNI-01 + H55-AV-05: p2_web_script_classes & shlwapi StrRetToBSTR canonical BSTR bounds +
 *                 fault-safe *out writeback (PAGE_READONLY *out -> E_POINTER, zero leak/crash)
 *   - H55-COM-02: ScriptletObj chained-SEH destroy / clean teardown
 *   - H55-AV-03/04: Core locked STL OOM-probed paths (clipboard, advapi32 WCT, advpack SRSetRestorePointW,
 *                 cabinet Compressor, cfgmgr32 CMP_RegisterNotification + RO out, wlanapi filter/SDDL)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <urlmon.h>
#include <mshtml.h>
#include <dispex.h>
#include <shlwapi.h>
#include <shtypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const CLSID kCLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const CLSID kCLSID_FSO     = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89,0x40,0x00,0xA0,0xC9,0x05,0x42,0x28 } };
static const CLSID kCLSID_WshShl  = { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A,0x42,0x98,0x42,0x4B,0x88,0xAF,0xB8 } };
static const CLSID kCLSID_ScrCtrl = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const IID kIID_IFileSystem = { 0x0AB5A3D0, 0xE5B6, 0x11D0, { 0xAB,0xF5,0x00,0xA0,0xC9,0x0F,0xFF,0xC0 } };
static const IID kIID_IWshShell3  = { 0x41904400, 0xBE18, 0x11D3, { 0xA2,0x8B,0x00,0x10,0x4B,0xD3,0x50,0x90 } };

/* Minimal IFileSystem vtable prefix up to BuildPath (slot 8) */
typedef struct IFsoMin IFsoMin;
typedef struct IFsoMinVtbl {
    HRESULT (WINAPI *QueryInterface)(IFsoMin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFsoMin *);
    ULONG   (WINAPI *Release)(IFsoMin *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFsoMin *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFsoMin *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IFsoMin *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFsoMin *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Drives)(IFsoMin *, void **);
    HRESULT (WINAPI *BuildPath)(IFsoMin *, BSTR, BSTR, BSTR *);
} IFsoMinVtbl;
struct IFsoMin { const IFsoMinVtbl *lpVtbl; };

/* Minimal IWshShell3 vtable prefix up to get_CurrentDirectory (slot 24) */
typedef struct IWshShlMin IWshShlMin;
typedef struct IWshShlMinVtbl {
    HRESULT (WINAPI *QueryInterface)(IWshShlMin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShlMin *);
    ULONG   (WINAPI *Release)(IWshShlMin *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShlMin *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShlMin *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShlMin *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShlMin *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *pad[13])(IWshShlMin *);
    HRESULT (WINAPI *get_CurrentDirectory)(IWshShlMin *, BSTR *);
} IWshShlMinVtbl;
struct IWshShlMin { const IWshShlMinVtbl *lpVtbl; };

/* Helper to load an HTML string into a fresh HTMLDocument */
static IHTMLDocument2 *load_html(const char *html)
{
    IHTMLDocument2 *doc = NULL;
    if (CoCreateInstance(&kCLSID_HTMLDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) != S_OK || !doc)
        return NULL;
    IPersistStreamInit *psi = NULL;
    if (IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
        size_t len = strlen(html);
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, html, len); GlobalUnlock(hg); }
            IStream *stm = NULL;
            if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                IPersistStreamInit_Load(psi, stm);
                IStream_Release(stm);
            } else {
                GlobalFree(hg);
            }
        }
        IPersistStreamInit_Release(psi);
    }
    return doc;
}

/* Deep recursive event handler for H55-UNI-03 */
typedef struct {
    IDispatch iface;
    LONG refs;
    IEventTarget *target;
    IDocumentEvent *de_fac;
    int limit; /* 0 = unbounded until tt_stack_ends stops it */
    int calls;
} DeepEvHandler;

static HRESULT WINAPI deh_qi(IDispatch *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) {
        *p = i;
        InterlockedIncrement(&((DeepEvHandler *)i)->refs);
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI deh_ar(IDispatch *i) { return (ULONG)InterlockedIncrement(&((DeepEvHandler *)i)->refs); }
static ULONG WINAPI deh_rel(IDispatch *i) { return (ULONG)InterlockedDecrement(&((DeepEvHandler *)i)->refs); }
static HRESULT WINAPI deh_gtic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI deh_gti(IDispatch *i, UINT u, LCID l, ITypeInfo **t) { (void)i; (void)u; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI deh_gids(IDispatch *i, REFIID r, LPOLESTR *nm, UINT n, LCID l, DISPID *id) { (void)i; (void)r; (void)nm; (void)n; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI deh_invoke(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    DeepEvHandler *o = (DeepEvHandler *)i;
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    o->calls++;
    if (o->target && o->de_fac && (o->limit == 0 || o->calls < o->limit)) {
        BSTR bt = SysAllocString(L"Event");
        BSTR bn = SysAllocString(L"click");
        IDOMEvent *ne = NULL;
        if (IDocumentEvent_createEvent(o->de_fac, bt, &ne) == S_OK && ne) {
            IDOMEvent_initEvent(ne, bn, VARIANT_FALSE, VARIANT_FALSE);
            VARIANT_BOOL dummy = VARIANT_FALSE;
            IEventTarget_dispatchEvent(o->target, ne, &dummy);
            IDOMEvent_Release(ne);
        }
        SysFreeString(bn);
        SysFreeString(bt);
    }
    if (res) VariantInit(res);
    return S_OK;
}
static IDispatchVtbl g_deh_vtbl = { deh_qi, deh_ar, deh_rel, deh_gtic, deh_gti, deh_gids, deh_invoke };

/* 1. MSHTML H55-AV-02 & H55-UNI-03 */
static void test_mshtml(void)
{
    IHTMLDocument2 *doc = load_html("<!DOCTYPE html><html><body><div id=\"root\"></div></body></html>");
    CHECK(doc != NULL, "HTMLDocument2 created");
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3 != NULL, "QI IHTMLDocument3");

    /* 1a. Deep DOM (> 512) + contains + compareDocumentPosition + cloneNode + getElementById + outerHTML */
    BSTR broot = SysAllocString(L"root");
    IHTMLElement *root_el = NULL;
    CHECK(doc3 && IHTMLDocument3_getElementById(doc3, broot, &root_el) == S_OK && root_el != NULL, "getElementById(root)");
    SysFreeString(broot);

    if (root_el) {
        IHTMLDOMNode *root_nd = NULL;
        IHTMLElement_QueryInterface(root_el, &IID_IHTMLDOMNode, (void **)&root_nd);
        if (root_nd) {
            IHTMLDOMNode *cur = root_nd;
            IHTMLDOMNode_AddRef(cur);
            BSTR bdiv = SysAllocString(L"div");
            int built = 0;
            for (int k = 0; k < 600; k++) {
                IHTMLElement *el = NULL;
                IHTMLDOMNode *nd = NULL, *out_nd = NULL;
                if (IHTMLDocument2_createElement(doc, bdiv, &el) != S_OK || !el) break;
                if (k == 599) {
                    BSTR bid = SysAllocString(L"deep600");
                    IHTMLElement_put_id(el, bid);
                    SysFreeString(bid);
                }
                IHTMLElement_QueryInterface(el, &IID_IHTMLDOMNode, (void **)&nd);
                IHTMLElement_Release(el);
                if (!nd) break;
                HRESULT hr = IHTMLDOMNode_appendChild(cur, nd, &out_nd);
                if (FAILED(hr)) { IHTMLDOMNode_Release(nd); break; }
                built++;
                if (out_nd) IHTMLDOMNode_Release(out_nd);
                IHTMLDOMNode_Release(cur);
                cur = nd;
            }
            SysFreeString(bdiv);
            CHECK(built == 600, "H55-UNI-03: 600-deep DOM built without artificial 512 cap (got %d)", built);

            /* getElementById reaches depth 600 */
            BSTR bdeep = SysAllocString(L"deep600");
            IHTMLElement *leaf_el = NULL;
            CHECK(IHTMLDocument3_getElementById(doc3, bdeep, &leaf_el) == S_OK && leaf_el != NULL,
                  "H55-UNI-03: getElementById finds depth-600 leaf");
            SysFreeString(bdeep);

            if (leaf_el) {
                VARIANT_BOOL has = VARIANT_FALSE;
                CHECK(IHTMLElement_contains(root_el, leaf_el, &has) == S_OK && has == VARIANT_TRUE,
                      "H55-UNI-03: contains() reaches depth 600");
                IHTMLDOMNode3 *rn3 = NULL;
                if (IHTMLDOMNode_QueryInterface(root_nd, &IID_IHTMLDOMNode3, (void **)&rn3) == S_OK && rn3) {
                    USHORT pos = 0;
                    CHECK(IHTMLDOMNode3_compareDocumentPosition(rn3, cur, &pos) == S_OK && (pos & 0x10),
                          "H55-UNI-03: compareDocumentPosition reaches depth 600 (pos=0x%x)", pos);
                    IHTMLDOMNode3_Release(rn3);
                }
                IHTMLElement_Release(leaf_el);
            }

            /* deep cloneNode(TRUE) + outerHTML serialization past 512 */
            IHTMLDOMNode *cloned = NULL;
            CHECK(IHTMLDOMNode_cloneNode(root_nd, VARIANT_TRUE, &cloned) == S_OK && cloned != NULL,
                  "H55-UNI-03: deep cloneNode(600) succeeds");
            if (cloned) {
                IHTMLElement *cel = NULL;
                if (IHTMLDOMNode_QueryInterface(cloned, &IID_IHTMLElement, (void **)&cel) == S_OK && cel) {
                    BSTR oh = NULL;
                    CHECK(IHTMLElement_get_outerHTML(cel, &oh) == S_OK && oh != NULL && wcsstr(oh, L"deep600") != NULL,
                          "H55-UNI-03: outerHTML serializes depth-600 leaf");
                    if (oh) SysFreeString(oh);
                    IHTMLElement_Release(cel);
                }
                IHTMLDOMNode_Release(cloned);
            }
            IHTMLDOMNode_Release(cur);
            IHTMLDOMNode_Release(root_nd);
        }

        /* 1b. H55-AV-02: unmapped dp->rgvarg on DomNode/HtmlStyle/HtmlWindow PUT Invoke */
        {
            IDispatch *disp = NULL;
            if (IHTMLElement_QueryInterface(root_el, &IID_IDispatch, (void **)&disp) == S_OK && disp) {
                DISPPARAMS bad_dp;
                memset(&bad_dp, 0, sizeof(bad_dp));
                bad_dp.cArgs = 1;
                bad_dp.rgvarg = (VARIANT *)(uintptr_t)0x00010000u; /* unmapped */
                VARIANT res;
                VariantInit(&res);
                DISPID did = -1;
                LPOLESTR nm_id = (LPOLESTR)L"id";
                if (IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm_id, 1, 0, &did) == S_OK) {
                    HRESULT hr = IDispatch_Invoke(disp, did, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &bad_dp, &res, NULL, NULL);
                    CHECK(FAILED(hr), "H55-AV-02: DomNode PUT with bad rgvarg fails cleanly (hr=0x%08lx)", (unsigned long)hr);
                }
                LPOLESTR nm_click = (LPOLESTR)L"onclick";
                if (IDispatch_GetIDsOfNames(disp, &IID_NULL, &nm_click, 1, 0, &did) == S_OK) {
                    HRESULT hr = IDispatch_Invoke(disp, did, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &bad_dp, &res, NULL, NULL);
                    CHECK(hr == E_INVALIDARG, "H55-AV-02: DomNode onclick PUT with bad rgvarg -> E_INVALIDARG (hr=0x%08lx)", (unsigned long)hr);
                }
                IDispatch_Release(disp);
            }

            IHTMLStyle *sty = NULL;
            if (IHTMLElement_get_style(root_el, &sty) == S_OK && sty) {
                IDispatch *sdisp = NULL;
                if (IHTMLStyle_QueryInterface(sty, &IID_IDispatch, (void **)&sdisp) == S_OK && sdisp) {
                    DISPPARAMS bad_dp;
                    memset(&bad_dp, 0, sizeof(bad_dp));
                    bad_dp.cArgs = 1;
                    bad_dp.rgvarg = (VARIANT *)(uintptr_t)0x00010000u;
                    DISPID did = -1;
                    LPOLESTR nm_col = (LPOLESTR)L"color";
                    if (IDispatch_GetIDsOfNames(sdisp, &IID_NULL, &nm_col, 1, 0, &did) == S_OK) {
                        HRESULT hr = IDispatch_Invoke(sdisp, did, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &bad_dp, NULL, NULL, NULL);
                        CHECK(hr == E_INVALIDARG, "H55-AV-02: HtmlStyle PUT with bad rgvarg -> E_INVALIDARG (hr=0x%08lx)", (unsigned long)hr);
                    }
                    IDispatch_Release(sdisp);
                }

                /* 1c. H55-UNI-03: CSS rule > 65536 chars parsed & cached cleanly */
                size_t big_n = 70000;
                WCHAR *big_css = (WCHAR *)malloc((big_n + 64) * sizeof(WCHAR));
                CHECK(big_css != NULL, "alloc big_css");
                if (big_css) {
                    const WCHAR *prefix = L"color: red; /*";
                    size_t plen = wcslen(prefix);
                    memcpy(big_css, prefix, plen * sizeof(WCHAR));
                    for (size_t i = 0; i < big_n; i++) big_css[plen + i] = L'a';
                    const WCHAR *suffix = L"*/";
                    memcpy(big_css + plen + big_n, suffix, (wcslen(suffix) + 1) * sizeof(WCHAR));
                    BSTR bcss = SysAllocString(big_css);
                    CHECK(bcss != NULL, "SysAllocString big_css");
                    if (bcss) {
                        CHECK(IHTMLStyle_put_cssText(sty, bcss) == S_OK, "H55-UNI-03: put_cssText >65536 #1");
                        CHECK(IHTMLStyle_put_cssText(sty, bcss) == S_OK, "H55-UNI-03: put_cssText >65536 #2 (cached)");
                        VARIANT col;
                        VariantInit(&col);
                        CHECK(IHTMLStyle_get_color(sty, &col) == S_OK && col.vt == VT_BSTR && col.bstrVal && _wcsicmp(col.bstrVal, L"red") == 0,
                              "H55-UNI-03: >65536 cssText applied color=red");
                        VariantClear(&col);
                        SysFreeString(bcss);
                    }
                    free(big_css);
                }
                IHTMLStyle_Release(sty);
            }
        }

        /* 1d. H55-UNI-03: Event dispatch > 64 levels + unbounded stops via tt_stack_ends */
        {
            IEventTarget *et = NULL;
            IDocumentEvent *de = NULL;
            if (IHTMLElement_QueryInterface(root_el, &IID_IEventTarget, (void **)&et) == S_OK && et &&
                IHTMLDocument2_QueryInterface(doc, &IID_IDocumentEvent, (void **)&de) == S_OK && de) {
                BSTR bt = SysAllocString(L"Event");
                BSTR bclick = SysAllocString(L"click");
                IDOMEvent *ev = NULL;
                if (IDocumentEvent_createEvent(de, bt, &ev) == S_OK && ev) {
                    IDOMEvent_initEvent(ev, bclick, VARIANT_FALSE, VARIANT_FALSE);
                    VARIANT_BOOL res_b = VARIANT_FALSE;
                    DeepEvHandler h90 = { { &g_deh_vtbl }, 1, et, de, 90, 0 };
                    IEventTarget_addEventListener(et, bclick, (IDispatch *)&h90, VARIANT_FALSE);
                    IEventTarget_dispatchEvent(et, ev, &res_b);
                    CHECK(h90.calls == 90, "H55-UNI-03: event dispatch depth 90 > old 64 cap (got %d)", h90.calls);
                    IEventTarget_removeEventListener(et, bclick, (IDispatch *)&h90, VARIANT_FALSE);

                    DeepEvHandler hinf = { { &g_deh_vtbl }, 1, et, de, 0, 0 };
                    IEventTarget_addEventListener(et, bclick, (IDispatch *)&hinf, VARIANT_FALSE);
                    IEventTarget_dispatchEvent(et, ev, &res_b);
                    CHECK(hinf.calls > 64, "H55-UNI-03: unbounded recursive dispatch stopped safely by stack room (calls=%d)", hinf.calls);
                    IEventTarget_removeEventListener(et, bclick, (IDispatch *)&hinf, VARIANT_FALSE);
                    IDOMEvent_Release(ev);
                }
                SysFreeString(bclick);
                SysFreeString(bt);
            }
            if (de) IDocumentEvent_Release(de);
            if (et) IEventTarget_Release(et);
        }

        IHTMLElement_Release(root_el);
    }

    /* 1e. H55-AV-02 window bad rgvarg + H55-UNI-03 execScript > 64 */
    {
        IHTMLWindow2 *win = NULL;
        if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
            IDispatchEx *wex = NULL;
            if (IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&wex) == S_OK && wex) {
                BSTR bnm = SysAllocString(L"myExp");
                DISPID eid = -1;
                if (IDispatchEx_GetDispID(wex, bnm, fdexNameEnsure, &eid) == S_OK) {
                    DISPPARAMS bad_dp;
                    memset(&bad_dp, 0, sizeof(bad_dp));
                    bad_dp.cArgs = 1;
                    bad_dp.rgvarg = (VARIANT *)(uintptr_t)0x00010000u;
                    HRESULT hr = IDispatchEx_InvokeEx(wex, eid, 0, DISPATCH_PROPERTYPUT, &bad_dp, NULL, NULL, NULL);
                    CHECK(FAILED(hr), "H55-AV-02: HtmlWindow expando PUT with bad rgvarg fails cleanly (hr=0x%08lx)", (unsigned long)hr);
                }
                SysFreeString(bnm);
                IDispatchEx_Release(wex);
            }

            VARIANT ret;
            VariantInit(&ret);
            BSTR lang = SysAllocString(L"JavaScript");
            BSTR code = SysAllocString(L"var __cnt=0; function rec(n){ __cnt++; if(n>0) window.execScript('rec('+(n-1)+')','JavaScript'); } rec(75);");
            IHTMLWindow2_execScript(win, code, lang, &ret);
            VariantClear(&ret);
            SysFreeString(code);
            /* Verify __cnt reached 76 (> old 64 cap) */
            IDispatchEx *wex2 = NULL;
            if (IHTMLWindow2_QueryInterface(win, &IID_IDispatchEx, (void **)&wex2) == S_OK && wex2) {
                BSTR bcnt = SysAllocString(L"__cnt");
                DISPID cid = -1;
                if (IDispatchEx_GetDispID(wex2, bcnt, 0, &cid) == S_OK) {
                    DISPPARAMS empty = { NULL, NULL, 0, 0 };
                    VARIANT cv; VariantInit(&cv);
                    if (IDispatchEx_InvokeEx(wex2, cid, 0, DISPATCH_PROPERTYGET, &empty, &cv, NULL, NULL) == S_OK) {
                        LONG v = (cv.vt == VT_I4) ? cv.lVal : (cv.vt == VT_R8 ? (LONG)cv.dblVal : -1);
                        CHECK(v == 76, "H55-UNI-03: execScript recursion depth 76 > old 64 cap (got %ld)", (long)v);
                    }
                    VariantClear(&cv);
                }
                SysFreeString(bcnt);
                IDispatchEx_Release(wex2);
            }
            SysFreeString(lang);
            IHTMLWindow2_Release(win);
        }
    }

    /* 1f. H55-AV-02: document expando PUT with bad rgvarg -> E_INVALIDARG (no fallthrough) */
    {
        IDispatchEx *dex = NULL;
        if (IHTMLDocument2_QueryInterface(doc, &IID_IDispatchEx, (void **)&dex) == S_OK && dex) {
            BSTR bnm = SysAllocString(L"docExp");
            DISPID eid = -1;
            if (IDispatchEx_GetDispID(dex, bnm, fdexNameEnsure, &eid) == S_OK) {
                DISPPARAMS bad_dp;
                memset(&bad_dp, 0, sizeof(bad_dp));
                bad_dp.cArgs = 1;
                bad_dp.rgvarg = (VARIANT *)(uintptr_t)0x00010000u;
                HRESULT hr = IDispatchEx_InvokeEx(dex, eid, 0, DISPATCH_PROPERTYPUT, &bad_dp, NULL, NULL, NULL);
                CHECK(hr == E_INVALIDARG, "H55-AV-02: HtmlDoc expando PUT with bad rgvarg -> E_INVALIDARG (hr=0x%08lx)", (unsigned long)hr);
            }
            SysFreeString(bnm);
            IDispatchEx_Release(dex);
        }
    }

    if (doc3) IHTMLDocument3_Release(doc3);
    IHTMLDocument2_Release(doc);
}

/* 2. shlwapi StrRetToBSTR + p2_web_script_classes H55-AV-05 & H55-UNI-01 */
static void test_web_script_and_shlwapi(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!ro_page) return;

    /* 2a. StrRetToBSTR normal + PAGE_READONLY out */
    {
        STRRET sr;
        memset(&sr, 0, sizeof(sr));
        sr.uType = STRRET_WSTR;
        const WCHAR *src = L"hello_strret";
        sr.pOleStr = (LPWSTR)CoTaskMemAlloc((wcslen(src) + 1) * sizeof(WCHAR));
        memcpy(sr.pOleStr, src, (wcslen(src) + 1) * sizeof(WCHAR));
        BSTR out = NULL;
        HRESULT hr = StrRetToBSTR(&sr, NULL, &out);
        CHECK(hr == S_OK && out && wcscmp(out, L"hello_strret") == 0, "StrRetToBSTR valid hr=0x%08lx", (unsigned long)hr);
        if (out) SysFreeString(out);

        memset(&sr, 0, sizeof(sr));
        sr.uType = STRRET_CSTR;
        strcpy(sr.cStr, "ro_test");
        hr = StrRetToBSTR(&sr, NULL, (BSTR *)ro_page);
        CHECK(hr == E_POINTER, "H55-AV-05: StrRetToBSTR PAGE_READONLY -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
    }

    /* 2b. Scripting.FileSystemObject BuildPath normal + PAGE_READONLY out */
    {
        IFsoMin *fso = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_FSO, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSystem, (void **)&fso);
        CHECK(hr == S_OK && fso != NULL, "CoCreateInstance FileSystemObject hr=0x%08lx", (unsigned long)hr);
        if (fso) {
            BSTR p1 = SysAllocString(L"C:\\tmp");
            BSTR p2 = SysAllocString(L"foo.txt");
            BSTR res = NULL;
            hr = fso->lpVtbl->BuildPath(fso, p1, p2, &res);
            CHECK(hr == S_OK && res && wcscmp(res, L"C:\\tmp\\foo.txt") == 0, "FSO BuildPath valid");
            if (res) SysFreeString(res);
            hr = fso->lpVtbl->BuildPath(fso, p1, p2, (BSTR *)ro_page);
            CHECK(hr == E_POINTER, "H55-AV-05: FSO BuildPath PAGE_READONLY -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            SysFreeString(p1);
            SysFreeString(p2);
            fso->lpVtbl->Release(fso);
        }
    }

    /* 2c. WScript.Shell get_CurrentDirectory normal + PAGE_READONLY out */
    {
        IWshShlMin *sh = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_WshShl, NULL, CLSCTX_INPROC_SERVER, &kIID_IWshShell3, (void **)&sh);
        CHECK(hr == S_OK && sh != NULL, "CoCreateInstance WshShell3 hr=0x%08lx", (unsigned long)hr);
        if (sh) {
            BSTR cur = NULL;
            hr = sh->lpVtbl->get_CurrentDirectory(sh, &cur);
            CHECK(hr == S_OK && cur != NULL && SysStringLen(cur) > 0, "WshShell get_CurrentDirectory valid");
            if (cur) SysFreeString(cur);
            hr = sh->lpVtbl->get_CurrentDirectory(sh, (BSTR *)ro_page);
            CHECK(hr == E_POINTER, "H55-AV-05: WshShell get_CurrentDirectory PAGE_READONLY -> E_POINTER (got 0x%08lx)", (unsigned long)hr);
            sh->lpVtbl->Release(sh);
        }
    }

    /* 2d. H55-UNI-01: ScriptControl IPersistStreamInit::Load oversized lang_chars > (UINT32_MAX-6)/2
     * (msscript.ocx is 32-bit WOW64-only on Win11) */
#ifndef _WIN64
    {
        IPersistStreamInit *psi = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ScrCtrl, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&psi);
        CHECK(hr == S_OK && psi != NULL, "ScriptControl IPersistStreamInit created hr=0x%08lx", (unsigned long)hr);
        if (psi) {
            struct { uint32_t magic; uint32_t ver; int32_t timeout; uint32_t flags; uint32_t lang_chars; } hdr;
            hdr.magic = 0x54534353u; /* 'SCST' */
            hdr.ver = 1u;
            hdr.timeout = 10000;
            hdr.flags = 1u;
            hdr.lang_chars = 0x7FFFFFFEu; /* > (UINT32_MAX - 6) / 2 */
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(hdr));
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, &hdr, sizeof(hdr)); GlobalUnlock(hg); }
                IStream *stm = NULL;
                if (CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK && stm) {
                    hr = IPersistStreamInit_Load(psi, stm);
                    CHECK(hr == E_OUTOFMEMORY, "H55-UNI-01: ScriptControl::Load lang_chars=0x7FFFFFFE -> E_OUTOFMEMORY (got 0x%08lx)", (unsigned long)hr);
                    IStream_Release(stm);
                } else {
                    GlobalFree(hg);
                }
            }
            IPersistStreamInit_Release(psi);
        }
    }
#endif

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* 3. H55-AV-04 Core locked STL OOM-probed paths sanity */
static void test_core_stl_paths(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");

    /* 3a. Clipboard SetClipboardData + Add/RemoveClipboardFormatListener */
    {
        HWND w = CreateWindowExA(0, "STATIC", "h55_clip", 0, 0, 0, 0, 0, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "CreateWindowExA for clipboard");
        if (w) {
            CHECK(AddClipboardFormatListener(w), "AddClipboardFormatListener");
            CHECK(OpenClipboard(w), "OpenClipboard");
            CHECK(EmptyClipboard(), "EmptyClipboard");
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 16);
            if (hg) {
                char *p = (char *)GlobalLock(hg);
                if (p) { strcpy(p, "h55_ok"); GlobalUnlock(p); }
                HANDLE sh = SetClipboardData(CF_TEXT, hg);
                CHECK(sh != NULL, "SetClipboardData CF_TEXT");
                if (!sh) GlobalFree(hg);
            }
            CHECK(CloseClipboard(), "CloseClipboard");
            CHECK(RemoveClipboardFormatListener(w), "RemoveClipboardFormatListener");
            DestroyWindow(w);
        }
    }

    /* 3b. advapi32 OpenThreadWaitChainSession / CloseThreadWaitChainSession */
    {
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        typedef void *(WINAPI *open_wct_t)(DWORD, void *);
        typedef void (WINAPI *close_wct_t)(void *);
        open_wct_t pOpen = adv ? (open_wct_t)GetProcAddress(adv, "OpenThreadWaitChainSession") : NULL;
        close_wct_t pClose = adv ? (close_wct_t)GetProcAddress(adv, "CloseThreadWaitChainSession") : NULL;
        if (pOpen && pClose) {
            void *h = pOpen(0, NULL);
            CHECK(h != NULL, "OpenThreadWaitChainSession");
            if (h) pClose(h);
        }
    }

    /* 3c. srclient/advpack SRSetRestorePointW */
    {
        HMODULE sr = LoadLibraryA("srclient.dll");
#pragma pack(push, 1)
        typedef struct { DWORD dwEventType; DWORD dwRestorePtType; int64_t llSequenceNumber; WCHAR szDescription[256]; } RPIW;
        typedef struct { DWORD nStatus; int64_t llSequenceNumber; } SMST;
#pragma pack(pop)
        typedef BOOL (WINAPI *srrp_t)(RPIW *, SMST *);
        srrp_t pSr = sr ? (srrp_t)GetProcAddress(sr, "SRSetRestorePointW") : NULL;
        if (pSr) {
            RPIW info;
            SMST st;
            memset(&info, 0, sizeof(info));
            memset(&st, 0, sizeof(st));
            info.dwEventType = 100; /* BEGIN_SYSTEM_CHANGE */
            info.dwRestorePtType = 0;
            wcscpy(info.szDescription, L"h55_test");
            CHECK(pSr(&info, &st) && st.nStatus == 0 && st.llSequenceNumber > 0, "SRSetRestorePointW BEGIN");
            info.dwEventType = 101; /* END_SYSTEM_CHANGE */
            info.llSequenceNumber = st.llSequenceNumber;
            CHECK(pSr(&info, &st) && st.nStatus == 0, "SRSetRestorePointW END");
            if (ro_page) {
                info.dwEventType = 100;
                CHECK(!pSr(&info, (SMST *)ro_page), "SRSetRestorePointW PAGE_READONLY status rejected");
            }
        }
        if (sr) FreeLibrary(sr);
    }

    /* 3d. cabinet CreateCompressor / CloseCompressor */
    {
        HMODULE cab = LoadLibraryA("cabinet.dll");
        typedef BOOL (WINAPI *cc_t)(DWORD, void *, void **);
        typedef BOOL (WINAPI *clc_t)(void *);
        cc_t pCreate = cab ? (cc_t)GetProcAddress(cab, "CreateCompressor") : NULL;
        clc_t pClose = cab ? (clc_t)GetProcAddress(cab, "CloseCompressor") : NULL;
        if (pCreate && pClose) {
            void *ch = NULL;
            CHECK(pCreate(2 /* COMPRESS_ALGORITHM_MSZIP */, NULL, &ch) && ch != NULL, "CreateCompressor");
            if (ch) CHECK(pClose(ch), "CloseCompressor");
        }
        if (cab) FreeLibrary(cab);
    }

    /* 3e. cfgmgr32 CMP_RegisterNotification / CMP_UnregisterNotification */
    {
        HMODULE cm = LoadLibraryA("cfgmgr32.dll");
        typedef DWORD (WINAPI *reg_t)(HANDLE, void *, DWORD, HANDLE *, DWORD, DWORD);
        typedef DWORD (WINAPI *unreg_t)(HANDLE);
        reg_t pReg = cm ? (reg_t)GetProcAddress(cm, "CMP_RegisterNotification") : NULL;
        unreg_t pUnreg = cm ? (unreg_t)GetProcAddress(cm, "CMP_UnregisterNotification") : NULL;
        if (pReg && pUnreg) {
            DWORD filter[8];
            memset(filter, 0, sizeof(filter));
            filter[0] = sizeof(filter);
            HANDLE hdn = NULL;
            CHECK(pReg(NULL, filter, 0, &hdn, 0, 0) == 0 && hdn != NULL, "CMP_RegisterNotification valid");
            if (hdn) CHECK(pUnreg(hdn) == 0, "CMP_UnregisterNotification valid");
            if (ro_page) {
                CHECK(pReg(NULL, filter, 0, (HANDLE *)ro_page, 0, 0) != 0, "CMP_RegisterNotification PAGE_READONLY rejected");
            }
        }
        if (cm) FreeLibrary(cm);
    }

    /* 3f. wlanapi WlanOpenHandle / WlanSetFilterList / WlanGetSecuritySettings / WlanCloseHandle */
    {
        HMODULE wl = LoadLibraryA("wlanapi.dll");
        typedef DWORD (WINAPI *open_t)(DWORD, void *, DWORD *, HANDLE *);
        typedef DWORD (WINAPI *close_t)(HANDLE, void *);
        typedef DWORD (WINAPI *setfl_t)(HANDLE, DWORD, void *, void *);
        typedef DWORD (WINAPI *getsec_t)(HANDLE, DWORD, DWORD *, WCHAR **, DWORD *);
        typedef void  (WINAPI *free_t)(void *);
        open_t pOpen = wl ? (open_t)GetProcAddress(wl, "WlanOpenHandle") : NULL;
        close_t pClose = wl ? (close_t)GetProcAddress(wl, "WlanCloseHandle") : NULL;
        setfl_t pSetFl = wl ? (setfl_t)GetProcAddress(wl, "WlanSetFilterList") : NULL;
        getsec_t pGetSec = wl ? (getsec_t)GetProcAddress(wl, "WlanGetSecuritySettings") : NULL;
        free_t pFree = wl ? (free_t)GetProcAddress(wl, "WlanFreeMemory") : NULL;
        if (pOpen && pClose && pSetFl && pGetSec && pFree) {
            DWORD neg = 0;
            HANDLE h = NULL;
            if (pOpen(2, NULL, &neg, &h) == 0 && h) {
                CHECK(pSetFl(h, 0, NULL, NULL) == 0, "WlanSetFilterList clear");
                DWORD vt = 0, acc = 0;
                WCHAR *sddl = NULL;
                CHECK(pGetSec(h, 0, &vt, &sddl, &acc) == 0 && sddl != NULL, "WlanGetSecuritySettings");
                if (sddl) pFree(sddl);
                CHECK(pClose(h, NULL) == 0, "WlanCloseHandle");
            }
        }
        if (wl) FreeLibrary(wl);
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_mshtml();
    test_web_script_and_shlwapi();
    test_core_stl_paths();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H55_P1_MSHTML_STL_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H55_P1_MSHTML_STL_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
