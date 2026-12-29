/*
 * Bug Hunt 34 P1 regression test (H34-SC-01 mshtml_style + H34-UNIFY-04 p4_tail_w1 & session):
 *   1. mshtml_style: cached ParsedRule cascade, shorthand override/removal parity,
 *      presentational attr interaction, position:absolute->float:none + hasLayout snapshot reuse,
 *      deep >32-level CSS inheritance (no artificial depth cap), live style mutation invalidation,
 *      large rule / multi-element scaling & O(1) CssStyleStore/IDispatchEx property lookup.
 *   2. p4_tail_w1: tt_peek_guest_wstr/astr migration — uncapped long strings (>256/>1024/>4096)
 *      in winbrand/rtutils, guard-page fault safety, and RouterLogEventStringW array probing.
 *   3. session: tt_peek_guest_wstr/astr migration — TranslateNameW/A uncapped (>1024) + guard-page
 *      safety, WTSOpenServer{,Ex}{W,A} guard-page safety, WTS{Query,Set}UserConfig{W,A} uncapped
 *      (>512) round-trip + guard-page safety.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kCLSID_HTMLDocument_t    = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLCurrentStyle2_t = { 0x3050F658, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void pump_messages(int max_iters)
{
    MSG msg;
    for (int i = 0; i < max_iters; i++) {
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) break;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static IHTMLDocument2 *load_doc_html(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    size_t len = strlen(utf8);
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi))) {
        IHTMLDocument2_Release(doc);
        return NULL;
    }
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (hg) {
        void *p = GlobalLock(hg);
        if (p && len) memcpy(p, utf8, len);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPersistStreamInit_Load(psi, stm);
            IStream_Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    IPersistStreamInit_Release(psi);
    pump_messages(32);
    return doc;
}

static IHTMLElement *get_elem_by_id(IHTMLDocument2 *doc, const WCHAR *id)
{
    IHTMLDocument3 *doc3 = NULL;
    IHTMLElement *el = NULL;
    if (FAILED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3)) || !doc3)
        return NULL;
    BSTR b = SysAllocString(id);
    IHTMLDocument3_getElementById(doc3, b, &el);
    SysFreeString(b);
    IHTMLDocument3_Release(doc3);
    return el;
}

/* ================================================================== 1. mshtml_style (H34-SC-01) */

static void test_mshtml_style_h34_sc01(void)
{
    /* Build an HTML doc with:
     *  - shorthand removal rules (background-image cleared by later background: red)
     *  - presentational bgcolor overridden/cleared by stylesheet rule vs preserved when unset
     *  - position: absolute overriding float: left + hasLayout via zoom
     *  - 48-deep nested divs (> old depth 32 cap) inheriting color from outer div
     *  - 64 repeated .item elements sharing a big stylesheet rule
     */
    size_t cap = 65536;
    char *html = (char *)malloc(cap);
    CHECK(html != NULL, "alloc html");
    if (!html) return;
    size_t off = 0;
    off += (size_t)snprintf(html + off, cap - off,
        "<!DOCTYPE html><html><head><style>"
        ".imgbg { background-image: url(foo.png); color: blue; }"
        ".redbg { background: red; }"
        ".urlonly { background: url(bar.png); }"
        ".absflt { position: absolute; float: left; }"
        ".zoomed { zoom: 2; }"
        ".item { color: #123456; font-size: 13px; margin: 1px 2px 3px 4px; padding: 5px 6px; "
        "        border-top: 1px solid #111111; border-bottom: 2px dashed #222222; "
        "        letter-spacing: 1px; line-height: 18px; text-align: center; text-transform: uppercase; }"
        "</style></head><body>"
        "<div id='sh_clear' class='imgbg redbg'></div>"
        "<div id='pres_keep' bgcolor='#00aa00'></div>"
        "<div id='pres_clr' class='urlonly' bgcolor='#00aa00'></div>"
        "<div id='abs_flt' class='absflt'></div>"
        "<span id='zoom_el' class='zoomed'></span>"
        "<span id='plain_sp'></span>"
        "<div id='deep_root' style='color: #224466'>");
    for (int i = 0; i < 48; i++)
        off += (size_t)snprintf(html + off, cap - off, "<div>");
    off += (size_t)snprintf(html + off, cap - off, "<span id='deep_leaf'>X</span>");
    for (int i = 0; i < 48; i++)
        off += (size_t)snprintf(html + off, cap - off, "</div>");
    off += (size_t)snprintf(html + off, cap - off, "</div>");
    for (int i = 0; i < 64; i++)
        off += (size_t)snprintf(html + off, cap - off, "<div id='it%d' class='item'></div>", i);
    off += (size_t)snprintf(html + off, cap - off, "</body></html>");

    IHTMLDocument2 *doc = load_doc_html(html);
    free(html);
    CHECK(doc != NULL, "mshtml doc loaded");
    if (!doc) return;

    /* 1a. Shorthand clear parity: .imgbg sets background-image, .redbg sets background: red (clears background-image) */
    IHTMLElement *el = get_elem_by_id(doc, L"sh_clear");
    CHECK(el != NULL, "sh_clear found");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                VARIANT v; VariantInit(&v);
                CHECK(IHTMLCurrentStyle_get_backgroundColor(cs, &v) == S_OK &&
                      v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"red") == 0,
                      "sh_clear backgroundColor == red");
                VariantClear(&v);
                BSTR bi = NULL;
                CHECK(IHTMLCurrentStyle_get_backgroundImage(cs, &bi) == S_OK &&
                      bi && wcscmp(bi, L"none") == 0,
                      "sh_clear backgroundImage cleared to UA none");
                if (bi) SysFreeString(bi);
                /* Live invalidation: inline style update must be immediately visible */
                IHTMLStyle *st = NULL;
                if (SUCCEEDED(IHTMLElement_get_style(el, &st)) && st) {
                    VARIANT nv; VariantInit(&nv);
                    nv.vt = VT_BSTR; nv.bstrVal = SysAllocString(L"green");
                    CHECK(IHTMLStyle_put_backgroundColor(st, nv) == S_OK, "put inline backgroundColor=green");
                    VariantClear(&nv);
                    IHTMLStyle_Release(st);
                }
                VariantInit(&v);
                CHECK(IHTMLCurrentStyle_get_backgroundColor(cs, &v) == S_OK &&
                      v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"green") == 0,
                      "live currentStyle reflects inline mutation immediately");
                VariantClear(&v);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }

    /* 1b. Presentational bgcolor preserved when no rule clears it, cleared when rule shorthand clears it */
    el = get_elem_by_id(doc, L"pres_keep");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                VARIANT v; VariantInit(&v);
                CHECK(IHTMLCurrentStyle_get_backgroundColor(cs, &v) == S_OK &&
                      v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"#00aa00") == 0,
                      "pres_keep bgcolor -> #00aa00");
                VariantClear(&v);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }
    el = get_elem_by_id(doc, L"pres_clr");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                VARIANT v; VariantInit(&v);
                CHECK(IHTMLCurrentStyle_get_backgroundColor(cs, &v) == S_OK &&
                      v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"transparent") == 0,
                      "pres_clr rule background:url() clears bgcolor -> transparent");
                VariantClear(&v);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }

    /* 1c. position:absolute forces float:none; hasLayout reuses rule snapshot */
    el = get_elem_by_id(doc, L"abs_flt");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                BSTR fl = NULL;
                CHECK(IHTMLCurrentStyle_get_styleFloat(cs, &fl) == S_OK && fl && wcscmp(fl, L"none") == 0,
                      "abs_flt position:absolute forces styleFloat == none");
                if (fl) SysFreeString(fl);
                IHTMLCurrentStyle2 *cs2 = NULL;
                if (SUCCEEDED(IHTMLCurrentStyle_QueryInterface(cs, &kIID_IHTMLCurrentStyle2_t, (void **)&cs2)) && cs2) {
                    VARIANT_BOOL hl = VARIANT_FALSE;
                    CHECK(IHTMLCurrentStyle2_get_hasLayout(cs2, &hl) == S_OK && hl == VARIANT_TRUE,
                          "abs_flt hasLayout == TRUE");
                    IHTMLCurrentStyle2_Release(cs2);
                }
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }
    el = get_elem_by_id(doc, L"zoom_el");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                IHTMLCurrentStyle2 *cs2 = NULL;
                if (SUCCEEDED(IHTMLCurrentStyle_QueryInterface(cs, &kIID_IHTMLCurrentStyle2_t, (void **)&cs2)) && cs2) {
                    VARIANT_BOOL hl = VARIANT_FALSE;
                    CHECK(IHTMLCurrentStyle2_get_hasLayout(cs2, &hl) == S_OK && hl == VARIANT_TRUE,
                          "zoom_el hasLayout == TRUE via zoom:2");
                    IHTMLCurrentStyle2_Release(cs2);
                }
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }
    el = get_elem_by_id(doc, L"plain_sp");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                IHTMLCurrentStyle2 *cs2 = NULL;
                if (SUCCEEDED(IHTMLCurrentStyle_QueryInterface(cs, &kIID_IHTMLCurrentStyle2_t, (void **)&cs2)) && cs2) {
                    VARIANT_BOOL hl = VARIANT_TRUE;
                    CHECK(IHTMLCurrentStyle2_get_hasLayout(cs2, &hl) == S_OK && hl == VARIANT_FALSE,
                          "plain_sp hasLayout == FALSE");
                    IHTMLCurrentStyle2_Release(cs2);
                }
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }

    /* 1d. Deep >32-level inheritance (48 nested divs) */
    el = get_elem_by_id(doc, L"deep_leaf");
    CHECK(el != NULL, "deep_leaf found");
    if (el) {
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(el, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                VARIANT v; VariantInit(&v);
                CHECK(IHTMLCurrentStyle_get_color(cs, &v) == S_OK &&
                      v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"#224466") == 0,
                      "48-deep nested element inherits color #224466 (no depth>32 cap)");
                VariantClear(&v);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(el);
    }

    /* 1e. Multi-element cached rule-body hits + O(1) CssStyleStore & IDispatchEx interning */
    int items_ok = 0;
    for (int i = 0; i < 64; i++) {
        WCHAR idb[16];
        swprintf(idb, 16, L"it%d", i);
        IHTMLElement *it = get_elem_by_id(doc, idb);
        if (!it) continue;
        IHTMLElement2 *e2 = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(it, &IID_IHTMLElement2, (void **)&e2)) && e2) {
            IHTMLCurrentStyle *cs = NULL;
            if (SUCCEEDED(IHTMLElement2_get_currentStyle(e2, &cs)) && cs) {
                BSTR m = NULL, ta = NULL;
                VARIANT c; VariantInit(&c);
                if (IHTMLCurrentStyle_get_margin(cs, &m) == S_OK && m && wcscmp(m, L"1px 2px 3px 4px") == 0 &&
                    IHTMLCurrentStyle_get_textAlign(cs, &ta) == S_OK && ta && wcscmp(ta, L"center") == 0 &&
                    IHTMLCurrentStyle_get_color(cs, &c) == S_OK && c.vt == VT_BSTR && c.bstrVal && wcscmp(c.bstrVal, L"#123456") == 0)
                    items_ok++;
                if (m) SysFreeString(m);
                if (ta) SysFreeString(ta);
                VariantClear(&c);
                IHTMLCurrentStyle_Release(cs);
            }
            IHTMLElement2_Release(e2);
        }
        IHTMLElement_Release(it);
    }
    CHECK(items_ok == 64, "all 64 .item elements resolved via ParsedRule cache (%d/64)", items_ok);

    /* IDispatchEx case-insensitive GetDispID stability via disp_map_ */
    el = get_elem_by_id(doc, L"it0");
    if (el) {
        IHTMLStyle *st = NULL;
        if (SUCCEEDED(IHTMLElement_get_style(el, &st)) && st) {
            IDispatchEx *dex = NULL;
            if (SUCCEEDED(IHTMLStyle_QueryInterface(st, &IID_IDispatchEx, (void **)&dex)) && dex) {
                DISPID d1 = -1, d2 = -1;
                BSTR n1 = SysAllocString(L"customFoo");
                BSTR n2 = SysAllocString(L"CUSTOMFOO");
                CHECK(IDispatchEx_GetDispID(dex, n1, 0, &d1) == S_OK && d1 >= 0x2000, "GetDispID customFoo");
                CHECK(IDispatchEx_GetDispID(dex, n2, 0, &d2) == S_OK && d2 == d1, "GetDispID case-insensitive match");
                SysFreeString(n1);
                SysFreeString(n2);
                IDispatchEx_Release(dex);
            }
            IHTMLStyle_Release(st);
        }
        IHTMLElement_Release(el);
    }

    IHTMLDocument2_Release(doc);
}

/* ================================================================== Guard-page helper */

typedef struct {
    BYTE *base;
    DWORD page;
} GuardPair;

static int make_guard_pair(GuardPair *gp)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    gp->page = si.dwPageSize ? si.dwPageSize : 4096u;
    gp->base = (BYTE *)VirtualAlloc(NULL, (size_t)gp->page * 2u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!gp->base) return 0;
    DWORD oldp = 0;
    if (!VirtualProtect(gp->base + gp->page, gp->page, PAGE_NOACCESS, &oldp)) {
        VirtualFree(gp->base, 0, MEM_RELEASE);
        gp->base = NULL;
        return 0;
    }
    return 1;
}

static void free_guard_pair(GuardPair *gp)
{
    if (gp->base) { VirtualFree(gp->base, 0, MEM_RELEASE); gp->base = NULL; }
}

/* ================================================================== 2. p4_tail_w1 (H34-UNIFY-04) */

static void test_p4_tail_w1_h34_u04(const GuardPair *gp)
{
    /* Unterminated ANSI & wide strings colliding directly with PAGE_NOACCESS (no NUL bytes in either) */
    char *bad_a = (char *)(gp->base + gp->page - 16);
    WCHAR *bad_w = (WCHAR *)(gp->base + gp->page - 16);
    for (int i = 0; i < 8; i++) bad_w[i] = 0x4142;

    /* Valid strings ending right at the guard boundary */
    char *ok_a = (char *)(gp->base + gp->page - 32);
    memcpy(ok_a, "EdgeSrcA", 9);

    HMODULE hwb = LoadLibraryA("winbrand.dll");
    CHECK(hwb != NULL, "LoadLibraryA(winbrand.dll)");
    if (hwb) {
        typedef LPWSTR (WINAPI *bfsfe_t)(LPCWSTR, LPCWSTR, DWORD);
        typedef HRESULT (WINAPI *eulaex_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR *);
        typedef HRESULT (WINAPI *insteula_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
        bfsfe_t pFmt = (bfsfe_t)GetProcAddress(hwb, "BrandingFormatStringForEdition");
        eulaex_t pEulaEx = (eulaex_t)GetProcAddress(hwb, "GetEULAFileEx");
        insteula_t pInst = (insteula_t)GetProcAddress(hwb, "InstallEULA");
        CHECK(pFmt && pEulaEx && pInst, "winbrand exports resolved");

        if (pFmt) {
            /* Guard-page unterminated format & edition must fail cleanly without crashing */
            CHECK(pFmt(bad_w, NULL, 0) == NULL, "BrandingFormatStringForEdition guard-page fmt");
            CHECK(pFmt(L"%WINDOWS_LONG%", bad_w, 0) == NULL, "BrandingFormatStringForEdition guard-page edition");

            /* Long >300-char edition & >5000-char format (previously capped at 256 / 32768) */
            WCHAR long_ed[320];
            for (int i = 0; i < 310; i++) long_ed[i] = L'E';
            long_ed[310] = 0;
            WCHAR *long_fmt = (WCHAR *)malloc(5200 * sizeof(WCHAR));
            if (long_fmt) {
                for (int i = 0; i < 5100; i++) long_fmt[i] = L'F';
                long_fmt[5100] = 0;
                LPWSTR out = pFmt(long_fmt, long_ed, 0);
                CHECK(out != NULL && wcslen(out) == 5100, "BrandingFormatStringForEdition uncapped >5000 fmt & >300 edition");
                if (out) GlobalFree(out);
                free(long_fmt);
            }
        }
        if (pEulaEx) {
            LPWSTR p = (LPWSTR)(uintptr_t)0x1;
            CHECK(pEulaEx(bad_w, NULL, NULL, NULL, 0, &p) == E_INVALIDARG && p == NULL,
                  "GetEULAFileEx guard-page root");
            WCHAR long_root[1200];
            long_root[0] = L'Z'; long_root[1] = L':'; long_root[2] = L'\\';
            for (int i = 3; i < 1150; i++) long_root[i] = (i % 40 == 0) ? L'\\' : L'r';
            long_root[1150] = 0;
            p = NULL;
            CHECK(pEulaEx(long_root, NULL, NULL, NULL, 0, &p) == S_OK && p != NULL &&
                  wcsncmp(p, long_root, 1150) == 0,
                  "GetEULAFileEx uncapped >1024 root path");
            if (p) LocalFree(p);
        }
        if (pInst) {
            WCHAR *long_src = (WCHAR *)malloc(4300 * sizeof(WCHAR));
            if (long_src) {
                for (int i = 0; i < 4250; i++) long_src[i] = L'S';
                long_src[4250] = 0;
                CHECK(pInst(long_src, NULL, NULL, 0) == S_OK, "InstallEULA uncapped >4096 source");
                free(long_src);
            }
            CHECK(pInst(bad_w, NULL, NULL, 0) == E_INVALIDARG, "InstallEULA guard-page source");
        }
    }

    HMODULE hrt = LoadLibraryA("rtutils.dll");
    CHECK(hrt != NULL, "LoadLibraryA(rtutils.dll)");
    if (hrt) {
        typedef HANDLE (WINAPI *rlrega_t)(LPCSTR);
        typedef HANDLE (WINAPI *rlregw_t)(LPCWSTR);
        typedef VOID   (WINAPI *rldereg_t)(HANDLE);
        typedef VOID   (WINAPI *rlevsw_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR *, DWORD, DWORD);
        rlrega_t pRegA = (rlrega_t)GetProcAddress(hrt, "RouterLogRegisterA");
        rlregw_t pRegW = (rlregw_t)GetProcAddress(hrt, "RouterLogRegisterW");
        rldereg_t pDeregA = (rldereg_t)GetProcAddress(hrt, "RouterLogDeregisterA");
        rldereg_t pDeregW = (rldereg_t)GetProcAddress(hrt, "RouterLogDeregisterW");
        rlevsw_t pEvSW = (rlevsw_t)GetProcAddress(hrt, "RouterLogEventStringW");
        CHECK(pRegA && pRegW && pDeregA && pDeregW && pEvSW, "rtutils exports resolved");

        if (pRegA && pDeregA) {
            CHECK(pRegA(bad_a) == NULL, "RouterLogRegisterA guard-page fails safely");
            HANDLE hEdge = pRegA(ok_a);
            CHECK(hEdge != NULL, "RouterLogRegisterA valid string near guard page");
            if (hEdge) pDeregA(hEdge);

            char *long_a = (char *)malloc(4300);
            if (long_a) {
                memset(long_a, 'R', 4250);
                long_a[4250] = 0;
                HANDLE hLong = pRegA(long_a);
                CHECK(hLong != NULL, "RouterLogRegisterA uncapped >4096");
                if (hLong) pDeregA(hLong);
                free(long_a);
            }
        }
        if (pRegW && pDeregW && pEvSW) {
            CHECK(pRegW(bad_w) == NULL, "RouterLogRegisterW guard-page fails safely");
            WCHAR *long_w = (WCHAR *)malloc(4300 * sizeof(WCHAR));
            if (long_w) {
                for (int i = 0; i < 4250; i++) long_w[i] = L'Q';
                long_w[4250] = 0;
                HANDLE hLong = pRegW(long_w);
                CHECK(hLong != NULL, "RouterLogRegisterW uncapped >4096");
                if (hLong) {
                    /* Substring array pointing into guard page must not crash */
                    LPWSTR subs[1] = { bad_w };
                    pEvSW(hLong, 1, 1, 1, subs, 0, 0);
                    pEvSW(hLong, 1, 1, 1, (LPWSTR *)(gp->base + gp->page - 2), 0, 0);
                    CHECK(1, "RouterLogEventStringW guard-page array/elem safe");
                    pDeregW(hLong);
                }
                free(long_w);
            }
        }
    }
}

/* ================================================================== 3. session (H34-UNIFY-04) */

static void test_session_h34_u04(const GuardPair *gp)
{
    char *bad_a = (char *)(gp->base + gp->page - 16);
    WCHAR *bad_w = (WCHAR *)(gp->base + gp->page - 16);
    for (int i = 0; i < 8; i++) bad_w[i] = 0x5859;

    HMODULE hsec = LoadLibraryA("secur32.dll");
    CHECK(hsec != NULL, "LoadLibraryA(secur32.dll)");
    if (hsec) {
        typedef BOOLEAN (WINAPI *tnw_t)(LPCWSTR, int, int, LPWSTR, ULONG *);
        typedef BOOLEAN (WINAPI *tna_t)(LPCSTR, int, int, LPSTR, ULONG *);
        tnw_t pTnW = (tnw_t)GetProcAddress(hsec, "TranslateNameW");
        tna_t pTnA = (tna_t)GetProcAddress(hsec, "TranslateNameA");
        CHECK(pTnW && pTnA, "TranslateNameW/A resolved");
        if (pTnW && pTnA) {
            /* Guard-page unterminated input -> FALSE + ERROR_NOACCESS */
            ULONG sz = 64; WCHAR obW[64]; char obA[64];
            SetLastError(0);
            CHECK(!pTnW(bad_w, 2, 8, obW, &sz) && GetLastError() == ERROR_NOACCESS,
                  "TranslateNameW guard-page -> ERROR_NOACCESS");
            sz = 64; SetLastError(0);
            CHECK(!pTnA(bad_a, 2, 8, obA, &sz) && GetLastError() == ERROR_NOACCESS,
                  "TranslateNameA guard-page -> ERROR_NOACCESS");

            /* Uncapped >1024-char DOM\\USER -> USER@DOM */
            WCHAR longW[1200], outW[1300];
            for (int i = 0; i < 600; i++) longW[i] = L'D';
            longW[600] = L'\\';
            for (int i = 0; i < 550; i++) longW[601 + i] = L'U';
            longW[1151] = 0;
            sz = 1300;
            CHECK(pTnW(longW, 2 /* NameSamCompatible */, 8 /* NameUserPrincipal */, outW, &sz) &&
                  sz == 1152 && outW[0] == L'U' && outW[550] == L'@' && outW[551] == L'D',
                  "TranslateNameW uncapped >1024 chars (sz=%lu)", (unsigned long)sz);

            char longA[1200], outA[1300];
            memset(longA, 'd', 600);
            longA[600] = '\\';
            memset(longA + 601, 'u', 550);
            longA[1151] = 0;
            sz = 1300;
            CHECK(pTnA(longA, 2, 8, outA, &sz) &&
                  sz == 1152 && outA[0] == 'u' && outA[550] == '@' && outA[551] == 'd',
                  "TranslateNameA uncapped >1024 chars (sz=%lu)", (unsigned long)sz);
        }
    }

    HMODULE hwts = LoadLibraryA("wtsapi32.dll");
    CHECK(hwts != NULL, "LoadLibraryA(wtsapi32.dll)");
    if (hwts) {
        typedef HANDLE (WINAPI *openw_t)(LPCWSTR);
        typedef HANDLE (WINAPI *opena_t)(LPCSTR);
        typedef BOOL   (WINAPI *qcfgw_t)(LPCWSTR, LPCWSTR, DWORD, LPWSTR *, DWORD *);
        typedef BOOL   (WINAPI *qcfga_t)(LPCSTR, LPCSTR, DWORD, LPSTR *, DWORD *);
        typedef BOOL   (WINAPI *scfgw_t)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD);
        typedef BOOL   (WINAPI *scfga_t)(LPCSTR, LPCSTR, DWORD, LPSTR, DWORD);
        typedef VOID   (WINAPI *wtsfree_t)(PVOID);
        openw_t pOpenW = (openw_t)GetProcAddress(hwts, "WTSOpenServerW");
        opena_t pOpenA = (opena_t)GetProcAddress(hwts, "WTSOpenServerA");
        openw_t pOpenExW = (openw_t)GetProcAddress(hwts, "WTSOpenServerExW");
        opena_t pOpenExA = (opena_t)GetProcAddress(hwts, "WTSOpenServerExA");
        qcfgw_t pQCfgW = (qcfgw_t)GetProcAddress(hwts, "WTSQueryUserConfigW");
        qcfga_t pQCfgA = (qcfga_t)GetProcAddress(hwts, "WTSQueryUserConfigA");
        scfgw_t pSCfgW = (scfgw_t)GetProcAddress(hwts, "WTSSetUserConfigW");
        scfga_t pSCfgA = (scfga_t)GetProcAddress(hwts, "WTSSetUserConfigA");
        wtsfree_t pFree = (wtsfree_t)GetProcAddress(hwts, "WTSFreeMemory");
        CHECK(pOpenW && pOpenA && pOpenExW && pOpenExA && pQCfgW && pQCfgA && pSCfgW && pSCfgA && pFree,
              "wtsapi32 exports resolved");

        if (pOpenW && pOpenA && pOpenExW && pOpenExA) {
            SetLastError(0);
            CHECK(pOpenW(bad_w) == NULL && GetLastError() == ERROR_NOACCESS, "WTSOpenServerW guard-page -> ERROR_NOACCESS");
            SetLastError(0);
            CHECK(pOpenA(bad_a) == NULL && GetLastError() == ERROR_NOACCESS, "WTSOpenServerA guard-page -> ERROR_NOACCESS");
            SetLastError(0);
            CHECK(pOpenExW(bad_w) == NULL && GetLastError() == ERROR_NOACCESS, "WTSOpenServerExW guard-page -> ERROR_NOACCESS");
            SetLastError(0);
            CHECK(pOpenExA(bad_a) == NULL && GetLastError() == ERROR_NOACCESS, "WTSOpenServerExA guard-page -> ERROR_NOACCESS");
        }
        if (pQCfgW && pQCfgA && pSCfgW && pSCfgA && pFree) {
            LPWSTR outW = NULL; LPSTR outA = NULL; DWORD cb = 0;
            SetLastError(0);
            CHECK(!pQCfgW(NULL, bad_w, 0, &outW, &cb) && GetLastError() == ERROR_NOACCESS,
                  "WTSQueryUserConfigW guard-page user -> ERROR_NOACCESS");
            SetLastError(0);
            CHECK(!pQCfgA(bad_a, "u", 0, &outA, &cb) && GetLastError() == ERROR_NOACCESS,
                  "WTSQueryUserConfigA guard-page srv -> ERROR_NOACCESS");
            SetLastError(0);
            CHECK(!pSCfgW(NULL, bad_w, 0, (LPWSTR)L"x", 2) && GetLastError() == ERROR_NOACCESS,
                  "WTSSetUserConfigW guard-page user -> ERROR_NOACCESS");

            /* Uncapped >512-char username round-trip */
            WCHAR userW[640];
            for (int i = 0; i < 600; i++) userW[i] = L'u';
            userW[600] = 0;
            WCHAR valW[] = L"C:\\long_user_app.exe";
            CHECK(pSCfgW(NULL, userW, 0 /* WTSUserConfigInitialProgram */, valW, (DWORD)(wcslen(valW) + 1)),
                  "WTSSetUserConfigW uncapped >512 username");
            outW = NULL; cb = 0;
            CHECK(pQCfgW(NULL, userW, 0, &outW, &cb) && outW && wcscmp(outW, valW) == 0,
                  "WTSQueryUserConfigW uncapped >512 username round-trip");
            if (outW) pFree(outW);

            char userA[640];
            memset(userA, 'a', 600);
            userA[600] = 0;
            char valA[] = "C:\\ansi_app.exe";
            CHECK(pSCfgA(NULL, userA, 0, valA, (DWORD)(strlen(valA) + 1)),
                  "WTSSetUserConfigA uncapped >512 username");
            outA = NULL; cb = 0;
            CHECK(pQCfgA(NULL, userA, 0, &outA, &cb) && outA && strcmp(outA, valA) == 0,
                  "WTSQueryUserConfigA uncapped >512 username round-trip");
            if (outA) pFree(outA);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_mshtml_style_h34_sc01();

    GuardPair gp = { NULL, 0 };
    CHECK(make_guard_pair(&gp), "guard pair allocated");
    if (gp.base) {
        test_p4_tail_w1_h34_u04(&gp);
        test_session_h34_u04(&gp);
        free_guard_pair(&gp);
    }

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H34_P1_SC01_U04_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H34_P1_SC01_U04_1440 OK (%d checks)\n", g_pass);
    return 0;
}
