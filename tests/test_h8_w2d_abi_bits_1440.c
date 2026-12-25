/*
 * Hunt-8 Wave 2 Batch 2D regression test:
 *   H8P-1:  i386 WIA_PROPVARIANT_ & MIME_PV_W4_ ABI size (16B on i386, 24B on x64), stride & guard-page checks
 *   H8P-2:  MSHTML OptionFactory/ImageFactory/DomCollection DISPPARAMS cArgs*sizeof(VARIANT) wrap & TOCTOU / unprobed dp
 *   H8P-15: MSHTML HTML tag attribute parser uncapped attrs / quadratic duplicate overwrite (first-occurrence wins)
 *   H8U-2:  msdelta normalize_pe_inplace / detect_pe_filetype 64..95B MZ buffer len-0x60 underflow & TOCTOU
 *   H8S-1 + H8I-2: BITS persistence lock-failure abort (no unlocked write/unlink) + live cross-process edits persist
 *   H8-C-8: BITS SetMaximumDownloadTime(0) no 1ms clamp + concurrent worker/API FileData race stress
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <initguid.h>
#include <mshtml.h>
#include <bits.h>
#include <bits1_5.h>
#include <bits2_0.h>
#include <bits3_0.h>
#include <bitsmsg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

_Static_assert(sizeof(PROPVARIANT) == (sizeof(void *) == 8 ? 24 : 16), "Win32/Win64 PROPVARIANT size");

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static const GUID kCLSID_HTMLDocument = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };

/* ================================================================== H8P-1: WIA & MimeOle PROPVARIANT ABI */

typedef struct {
    ULONG ulKind;
    union {
        ULONG propid;
        LPWSTR lpwstr;
    };
} T_PROPSPEC;

static void test_h8p1_wia_mime_propvariant_abi(void)
{
    /* Allocate 2 pages: page 1 RW, page 2 NOACCESS so any 24B access on a 16B i386 PROPVARIANT hits the guard page. */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");

    /* Part A: wiaservc.dll (x64-only on Win11; still verifies WIA_PROPVARIANT_ ABI/stride on x64) */
    HMODULE hwia = LoadLibraryA("wiaservc.dll");
#ifndef _WIN64
    CHECK(hwia == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
#else
    CHECK(hwia != NULL, "LoadLibraryA(wiaservc.dll)");
#endif
    if (hwia) {
        typedef HRESULT (WINAPI *ccai_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
        typedef HRESULT (WINAPI *wmul_t)(BYTE *, ULONG, const T_PROPSPEC *, const PROPVARIANT *);
        typedef HRESULT (WINAPI *rmul_t)(BYTE *, ULONG, const T_PROPSPEC *, PROPVARIANT *, PROPVARIANT *);
        typedef HRESULT (WINAPI *gattr_t)(BYTE *, LONG, const T_PROPSPEC *, ULONG *, PROPVARIANT *);
        ccai_t  pCcai  = (ccai_t)GetProcAddress(hwia, "wiasCreateChildAppItem");
        wmul_t  pWmul  = (wmul_t)GetProcAddress(hwia, "wiasWriteMultiple");
        rmul_t  pRmul  = (rmul_t)GetProcAddress(hwia, "wiasReadMultiple");
        gattr_t pGattr = (gattr_t)GetProcAddress(hwia, "wiasGetPropertyAttributes");
        CHECK(pCcai && pWmul && pRmul && pGattr, "resolve wias* exports");

        if (pCcai && pWmul && pRmul && pGattr) {
            BSTR rname = SysAllocString(L"H8P1Root");
            BSTR rfull = SysAllocString(L"0000\\H8P1Root");
            BYTE *ctx = NULL;
            CHECK(pCcai(NULL, 1, rname, rfull, &ctx) == S_OK && ctx != NULL, "wiasCreateChildAppItem");
            if (ctx) {
                /* 1. Page-edge single PROPVARIANT: probes/copies exact sizeof(PROPVARIANT) */
                PROPVARIANT *edge_pv = (PROPVARIANT *)(pages + 4096 - sizeof(PROPVARIANT));
                memset(edge_pv, 0, sizeof(*edge_pv));
                edge_pv->vt = VT_I4;
                edge_pv->lVal = 0x13572468;
                T_PROPSPEC ps1;
                ps1.ulKind = 1 /* PRSPEC_PROPID */;
                ps1.propid = 4098;
                HRESULT hr = pWmul(ctx, 1, &ps1, edge_pv);
                CHECK(hr == S_OK, "wiasWriteMultiple at page edge hr=%#lx", (unsigned long)hr);

                memset(edge_pv, 0, sizeof(*edge_pv));
                hr = pRmul(ctx, 1, &ps1, edge_pv, NULL);
                CHECK(hr == S_OK && edge_pv->vt == VT_I4 && edge_pv->lVal == 0x13572468,
                      "wiasReadMultiple at page edge hr=%#lx vt=%u val=%#lx",
                      (unsigned long)hr, (unsigned)edge_pv->vt, (unsigned long)edge_pv->lVal);

                ULONG acc = 0;
                memset(edge_pv, 0, sizeof(*edge_pv));
                hr = pGattr(ctx, 1, &ps1, &acc, edge_pv);
                CHECK(hr == S_OK && edge_pv->vt == VT_I4 && edge_pv->lVal == 0x13572468,
                      "wiasGetPropertyAttributes at page edge hr=%#lx vt=%u val=%#lx",
                      (unsigned long)hr, (unsigned)edge_pv->vt, (unsigned long)edge_pv->lVal);

                /* 2. 2-element array stride + trailing canary check */
                struct {
                    PROPVARIANT pv[2];
                    DWORD canary[4];
                } in_arr, out_arr;
                memset(&in_arr, 0, sizeof(in_arr));
                memset(&out_arr, 0, sizeof(out_arr));
                in_arr.pv[0].vt = VT_I4; in_arr.pv[0].lVal = 11111;
                in_arr.pv[1].vt = VT_I4; in_arr.pv[1].lVal = 22222;
                out_arr.canary[0] = 0xA5A55A5Au; out_arr.canary[1] = 0x5A5AA5A5u;
                out_arr.canary[2] = 0x11223344u; out_arr.canary[3] = 0x55667788u;
                T_PROPSPEC ps2[2];
                ps2[0].ulKind = 1; ps2[0].propid = 4100;
                ps2[1].ulKind = 1; ps2[1].propid = 4101;
                hr = pWmul(ctx, 2, ps2, in_arr.pv);
                CHECK(hr == S_OK, "wiasWriteMultiple[2] hr=%#lx", (unsigned long)hr);
                hr = pRmul(ctx, 2, ps2, out_arr.pv, NULL);
                CHECK(hr == S_OK &&
                      out_arr.pv[0].vt == VT_I4 && out_arr.pv[0].lVal == 11111 &&
                      out_arr.pv[1].vt == VT_I4 && out_arr.pv[1].lVal == 22222,
                      "wiasReadMultiple[2] stride hr=%#lx v0=(%u,%ld) v1=(%u,%ld)",
                      (unsigned long)hr, (unsigned)out_arr.pv[0].vt, (long)out_arr.pv[0].lVal,
                      (unsigned)out_arr.pv[1].vt, (long)out_arr.pv[1].lVal);
                CHECK(out_arr.canary[0] == 0xA5A55A5Au && out_arr.canary[1] == 0x5A5AA5A5u &&
                      out_arr.canary[2] == 0x11223344u && out_arr.canary[3] == 0x55667788u,
                      "wiasReadMultiple[2] trailing canary intact (%#lx %#lx)",
                      (unsigned long)out_arr.canary[0], (unsigned long)out_arr.canary[1]);
            }
            SysFreeString(rname);
            SysFreeString(rfull);
        }
    }

    /* Part B: inetcomm.dll MimeOleDecodeHeader & MimeOleEncodeHeader */
    HMODULE hinet = LoadLibraryA("inetcomm.dll");
    CHECK(hinet != NULL, "LoadLibraryA(inetcomm.dll)");
    if (hinet) {
        typedef HRESULT (WINAPI *dec_t)(HANDLE, LPCSTR, PROPVARIANT *, void *);
        typedef HRESULT (WINAPI *enc_t)(HANDLE, const PROPVARIANT *, LPSTR *, void *);
        dec_t pDec = (dec_t)GetProcAddress(hinet, "MimeOleDecodeHeader");
        enc_t pEnc = (enc_t)GetProcAddress(hinet, "MimeOleEncodeHeader");
        CHECK(pDec && pEnc, "resolve MimeOleDecodeHeader/EncodeHeader");
        if (pDec && pEnc) {
            PROPVARIANT *edge_pv = (PROPVARIANT *)(pages + 4096 - sizeof(PROPVARIANT));
            memset(edge_pv, 0, sizeof(*edge_pv));
            edge_pv->vt = VT_LPSTR;
            HRESULT hr = pDec(NULL, "hello-h8p1", edge_pv, NULL);
            CHECK(hr == S_OK && edge_pv->vt == VT_LPSTR && edge_pv->pszVal &&
                  strcmp(edge_pv->pszVal, "hello-h8p1") == 0,
                  "MimeOleDecodeHeader at page edge hr=%#lx", (unsigned long)hr);

            LPSTR enc_out = NULL;
            hr = pEnc(NULL, edge_pv, &enc_out, NULL);
            CHECK(hr == S_OK && enc_out && strcmp(enc_out, "hello-h8p1") == 0,
                  "MimeOleEncodeHeader at page edge hr=%#lx", (unsigned long)hr);
            if (enc_out) CoTaskMemFree(enc_out);
            if (edge_pv->pszVal) { CoTaskMemFree(edge_pv->pszVal); edge_pv->pszVal = NULL; }
        }
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H8P-2 & H8P-15: MSHTML */

static IHTMLDocument2 *create_doc_html(const char *utf8)
{
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    size_t len = strlen(utf8);
    if (FAILED(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                &IID_IHTMLDocument2, (void **)&doc)) || !doc)
        return NULL;
    if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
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
    }
    return doc;
}

static void test_h8p2_mshtml_dispparams_overflow(void)
{
    IHTMLDocument2 *doc = create_doc_html("<html><body><div id='d1'>a</div><span id='s1'>b</span></body></html>");
    CHECK(doc != NULL, "create_doc_html for H8P-2");
    if (!doc) return;

    IHTMLWindow2 *win = NULL;
    CHECK(IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win != NULL, "get_parentWindow");
    if (win) {
        /* 0x10000000 * 16 wraps to 0 on i386 (32-bit size_t)! */
        DISPPARAMS bad_dp;
        bad_dp.rgvarg = (VARIANT *)(uintptr_t)0xDEADBEEF;
        bad_dp.rgdispidNamedArgs = NULL;
        bad_dp.cArgs = 0x10000000u;
        bad_dp.cNamedArgs = 0;

        /* OptionFactory */
        IHTMLOptionElementFactory *optf = NULL;
        CHECK(IHTMLWindow2_get_Option(win, &optf) == S_OK && optf != NULL, "get_Option");
        if (optf) {
            IDispatch *disp = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)optf, &IID_IDispatch, (void **)&disp) == S_OK && disp, "Option QI IDispatch");
            if (disp) {
                VARIANT res; VariantInit(&res);
                HRESULT hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &res, NULL, NULL);
                CHECK(FAILED(hr), "OptionFactory bad cArgs=0x10000000 must fail cleanly hr=%#lx", (unsigned long)hr);
                VariantClear(&res);

                /* Valid OptionFactory invoke still works */
                VARIANT args[2];
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"OptText");
                args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"OptVal");
                DISPPARAMS good_dp = { args, NULL, 2, 0 };
                VariantInit(&res);
                hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &good_dp, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                      "OptionFactory valid Invoke hr=%#lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
                VariantClear(&res);
                VariantClear(&args[0]); VariantClear(&args[1]);
                IDispatch_Release(disp);
            }
            IHTMLOptionElementFactory_Release(optf);
        }

        /* ImageFactory */
        IHTMLImageElementFactory *imgf = NULL;
        CHECK(IHTMLWindow2_get_Image(win, &imgf) == S_OK && imgf != NULL, "get_Image");
        if (imgf) {
            IDispatch *disp = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)imgf, &IID_IDispatch, (void **)&disp) == S_OK && disp, "Image QI IDispatch");
            if (disp) {
                VARIANT res; VariantInit(&res);
                HRESULT hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &res, NULL, NULL);
                CHECK(FAILED(hr), "ImageFactory bad cArgs=0x10000000 must fail cleanly hr=%#lx", (unsigned long)hr);
                VariantClear(&res);

                VARIANT args[2];
                VariantInit(&args[0]); VariantInit(&args[1]);
                args[1].vt = VT_I4; args[1].lVal = 64;
                args[0].vt = VT_I4; args[0].lVal = 32;
                DISPPARAMS good_dp = { args, NULL, 2, 0 };
                VariantInit(&res);
                hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &good_dp, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                      "ImageFactory valid Invoke hr=%#lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
                VariantClear(&res);
                IDispatch_Release(disp);
            }
            IHTMLImageElementFactory_Release(imgf);
        }

        IHTMLWindow2_Release(win);
    }

    /* DomCollection (document.all) */
    IHTMLElementCollection *all = NULL;
    CHECK(IHTMLDocument2_get_all(doc, &all) == S_OK && all != NULL, "get_all");
    if (all) {
        IDispatch *disp = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)all, &IID_IDispatch, (void **)&disp) == S_OK && disp, "all QI IDispatch");
        if (disp) {
            DISPPARAMS bad_dp = { (VARIANT *)(uintptr_t)0xDEADBEEF, NULL, 0x10000000u, 0 };
            VARIANT res; VariantInit(&res);
            HRESULT hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &res, NULL, NULL);
            CHECK(FAILED(hr), "DomCollection bad cArgs=0x10000000 must fail cleanly hr=%#lx", (unsigned long)hr);
            VariantClear(&res);

            /* Unprobed dp pointer with DISPATCH_PROPERTYGET */
            VariantInit(&res);
            hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)(uintptr_t)0x1, &res, NULL, NULL);
            CHECK(hr == E_POINTER, "DomCollection unprobed dp must return E_POINTER hr=%#lx", (unsigned long)hr);
            VariantClear(&res);

            /* Valid item(0) still works */
            VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
            DISPPARAMS good_dp = { &idx, NULL, 1, 0 };
            VariantInit(&res);
            hr = IDispatch_Invoke(disp, 0, &IID_NULL, 0, DISPATCH_METHOD, &good_dp, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal != NULL,
                  "DomCollection valid Invoke(0) hr=%#lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
            VariantClear(&res);
            IDispatch_Release(disp);
        }
        IHTMLElementCollection_Release(all);
    }

    IHTMLDocument2_Release(doc);
}

static void test_h8p15_mshtml_huge_attrs(void)
{
    /* Tag 1: 240 unique attrs + 20,000 duplicate x=... attrs (tests both quadratic scan and first-wins).
     * Tag 2: 4,000 unique attrs (tests capping temporary attrs vector). */
    size_t cap = 512 * 1024;
    char *html = (char *)malloc(cap);
    CHECK(html != NULL, "malloc huge html");
    if (!html) return;
    size_t pos = 0;
    pos += (size_t)snprintf(html + pos, cap - pos, "<html><body><div id=\"dup\" x=\"first\"");
    for (int i = 0; i < 240; i++)
        pos += (size_t)snprintf(html + pos, cap - pos, " a%d=\"%d\"", i, i);
    for (int i = 0; i < 20000; i++)
        pos += (size_t)snprintf(html + pos, cap - pos, " x=\"dup\"");
    pos += (size_t)snprintf(html + pos, cap - pos, "></div><span id=\"many\"");
    for (int i = 0; i < 4000; i++)
        pos += (size_t)snprintf(html + pos, cap - pos, " k%d=\"%d\"", i, i);
    pos += (size_t)snprintf(html + pos, cap - pos, ">ok</span></body></html>");

    ULONGLONG t0 = GetTickCount64();
    IHTMLDocument2 *doc = create_doc_html(html);
    ULONGLONG elapsed = GetTickCount64() - t0;
    free(html);

    CHECK(doc != NULL, "create_doc_html H8P-15");
    CHECK(elapsed < 1500, "H8P-15 huge attrs parse elapsed=%llu ms (want <1500ms)", (unsigned long long)elapsed);
    if (!doc) return;

    IHTMLDocument3 *doc3 = NULL;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3) == S_OK && doc3, "QI IHTMLDocument3");
    if (doc3) {
        BSTR id_dup = SysAllocString(L"dup");
        IHTMLElement *el = NULL;
        CHECK(IHTMLDocument3_getElementById(doc3, id_dup, &el) == S_OK && el != NULL, "getElementById(dup)");
        if (el) {
            BSTR bx = SysAllocString(L"x");
            VARIANT v; VariantInit(&v);
            HRESULT hr = IHTMLElement_getAttribute(el, bx, 0, &v);
            CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"first") == 0,
                  "H8P-15 duplicate attr keeps first occurrence hr=%#lx vt=%u val=%ls",
                  (unsigned long)hr, (unsigned)v.vt, (v.vt == VT_BSTR && v.bstrVal) ? v.bstrVal : L"<null>");
            VariantClear(&v);
            SysFreeString(bx);
            IHTMLElement_Release(el);
        }
        SysFreeString(id_dup);

        BSTR id_many = SysAllocString(L"many");
        el = NULL;
        CHECK(IHTMLDocument3_getElementById(doc3, id_many, &el) == S_OK && el != NULL, "getElementById(many)");
        if (el) {
            BSTR txt = NULL;
            HRESULT hr = IHTMLElement_get_innerHTML(el, &txt);
            CHECK(hr == S_OK && txt && wcscmp(txt, L"ok") == 0,
                  "H8P-15 span after 4000 attrs innerHTML=%ls", txt ? txt : L"<null>");
            if (txt) SysFreeString(txt);
            IHTMLElement_Release(el);
        }
        SysFreeString(id_many);
        IHTMLDocument3_Release(doc3);
    }
    IHTMLDocument2_Release(doc);
}

/* ================================================================== H8U-2: msdelta PE underflow */

typedef struct {
    const void *lpcStart;
    SIZE_T      uSize;
    BOOL        Editable;
} T_DELTA_IN;

typedef struct {
    DWORD HashSize;
    BYTE  HashValue[32];
} T_DELTA_HASH;

typedef struct {
    volatile DWORD *lfanew_ptr;
    volatile LONG   stop;
} FlipCtx;

static DWORD WINAPI flip_lfanew_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->lfanew_ptr = 0x40u;
        *c->lfanew_ptr = 0x1000u; /* lands squarely inside PAGE_NOACCESS guard page */
    }
    return 0;
}

static void test_h8u2_msdelta_pe_underflow(void)
{
    HMODULE h = LoadLibraryA("msdelta.dll");
    CHECK(h != NULL, "LoadLibraryA(msdelta.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *norm_t)(int64_t, int64_t, T_DELTA_IN, void *, SIZE_T);
    typedef BOOL (WINAPI *sig_t)(int64_t, DWORD, T_DELTA_IN, T_DELTA_HASH *);
    norm_t pNorm = (norm_t)GetProcAddress(h, "DeltaNormalizeProvidedB");
    sig_t  pSig  = (sig_t)GetProcAddress(h, "GetDeltaSignatureB");
    CHECK(pNorm && pSig, "resolve DeltaNormalizeProvidedB & GetDeltaSignatureB");
    if (!pNorm || !pSig) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc for H8U-2");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS for H8U-2");

    T_DELTA_IN empty_in = { NULL, 0, FALSE };

    /* 1. Boundary lengths 64, 80, 88, 95 right before guard page */
    static const SIZE_T lens[4] = { 64, 80, 88, 95 };
    static const DWORD offs[4] = { 0x40u, 0x50u, 0x00100000u, 0xFFFFFFF0u };
    for (int li = 0; li < 4; li++) {
        for (int oi = 0; oi < 4; oi++) {
            BYTE *b = pages + 4096 - lens[li];
            memset(b, 0, lens[li]);
            b[0] = 'M'; b[1] = 'Z';
            *(DWORD *)(b + 0x3C) = offs[oi];
            if (lens[li] >= 0x58 && offs[oi] == 0x40u) {
                memcpy(b + 0x40, "PE\0\0", 4);
                *(WORD *)(b + 0x44) = 0x8664;
                *(DWORD *)(b + 0x48) = 0x11223344;
                *(WORD *)(b + 0x54) = 0x70;
            }
            CHECK(pNorm(0x09 /* RAW|AMD64 */, 0, empty_in, b, lens[li]) == TRUE,
                  "DeltaNormalizeProvidedB len=%u off=%#lx", (unsigned)lens[li], (unsigned long)offs[oi]);
            T_DELTA_HASH dh;
            memset(&dh, 0, sizeof(dh));
            T_DELTA_IN in = { b, lens[li], FALSE };
            CHECK(pSig(0x09, 0x8004 /* SHA1 */, in, &dh) == TRUE && dh.HashSize == 20,
                  "GetDeltaSignatureB len=%u off=%#lx", (unsigned)lens[li], (unsigned long)offs[oi]);
        }
    }

    /* 2. Concurrent e_lfanew flip on 88-byte (< 0x60) MZ+PE buffer right before guard page:
     *    on golden, normalize_pe_inplace computes len - 0x60 (underflow to SIZE_MAX-7) -> immediate host SIGSEGV! */
    BYTE *b88 = pages + 4096 - 88;
    memset(b88, 0, 88);
    b88[0] = 'M'; b88[1] = 'Z';
    *(DWORD *)(b88 + 0x3C) = 0x40u;
    memcpy(b88 + 0x40, "PE\0\0", 4);
    *(WORD *)(b88 + 0x44) = 0x8664;
    *(WORD *)(b88 + 0x54) = 0x70;

    FlipCtx fc = { (volatile DWORD *)(b88 + 0x3C), 0 };
    HANDLE th = CreateThread(NULL, 0, flip_lfanew_thread, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread flip_lfanew_thread");
    if (th) {
        ULONGLONG start = GetTickCount64();
        int iters = 0;
        while (GetTickCount64() - start < 150 || iters < 5000) {
            if (!pNorm(0x09, 0, empty_in, b88, 88)) { CHECK(0, "DeltaNormalizeProvidedB race failed"); break; }
            iters++;
            if (iters >= 100000) break;
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== H8S-1 + H8I-2 + H8-C-8: BITS */

static int parse_guid_str(const char *s, GUID *out)
{
    unsigned long d1 = 0;
    unsigned int d2 = 0, d3 = 0, b0 = 0, b1 = 0, b2 = 0, b3 = 0, b4 = 0, b5 = 0, b6 = 0, b7 = 0;
    if (sscanf(s, "%8lx-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &d1, &d2, &d3, &b0, &b1, &b2, &b3, &b4, &b5, &b6, &b7) != 11)
        return 0;
    out->Data1 = (DWORD)d1;
    out->Data2 = (WORD)d2;
    out->Data3 = (WORD)d3;
    out->Data4[0] = (BYTE)b0; out->Data4[1] = (BYTE)b1;
    out->Data4[2] = (BYTE)b2; out->Data4[3] = (BYTE)b3;
    out->Data4[4] = (BYTE)b4; out->Data4[5] = (BYTE)b5;
    out->Data4[6] = (BYTE)b6; out->Data4[7] = (BYTE)b7;
    return 1;
}

static void fmt_guid_str(const GUID *g, char *buf, size_t cap)
{
    snprintf(buf, cap, "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             (unsigned long)g->Data1, g->Data2, g->Data3,
             g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
             g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
}

static int run_bits_child(const char *guid_s)
{
    GUID id;
    if (!parse_guid_str(guid_s, &id)) return 10;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                                  &IID_IBackgroundCopyManager, (void **)&mgr);
    if (FAILED(hr) || !mgr) { CoUninitialize(); return 11; }

    IBackgroundCopyJob *job = NULL;
    hr = IBackgroundCopyManager_GetJob(mgr, &id, &job);
    if (FAILED(hr) || !job) { IBackgroundCopyManager_Release(mgr); CoUninitialize(); return 12; }

    int rc = 0;
    if (IBackgroundCopyJob_SetDescription(job, L"edited-by-child") != S_OK) rc = 13;
    if (!rc && IBackgroundCopyJob_SetDisplayName(job, L"h8s1-renamed") != S_OK) rc = 14;
    if (!rc && IBackgroundCopyJob_SetPriority(job, BG_JOB_PRIORITY_HIGH) != S_OK) rc = 15;
    if (!rc && IBackgroundCopyJob_AddFile(job, L"http://127.0.0.1:1/h8s1", L"C:\\h8s1_dummy.bin") != S_OK) rc = 16;
    if (!rc && IBackgroundCopyJob_SetMinimumRetryDelay(job, 77) != S_OK) rc = 17;
    if (!rc && IBackgroundCopyJob_SetNoProgressTimeout(job, 888) != S_OK) rc = 18;
    if (!rc) {
        IBackgroundCopyJob4 *j4 = NULL;
        if (SUCCEEDED(IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob4, (void **)&j4)) && j4) {
            if (IBackgroundCopyJob4_SetMaximumDownloadTime(j4, 999) != S_OK) rc = 19;
            IBackgroundCopyJob4_Release(j4);
        } else {
            rc = 20;
        }
    }

    /* Trigger snapshot_all_jobs() via EnumJobs + GetJob: on golden this OVERWRITES our edits with stale disk! */
    if (!rc) {
        IEnumBackgroundCopyJobs *en = NULL;
        if (SUCCEEDED(IBackgroundCopyManager_EnumJobs(mgr, 0, &en)) && en) IEnumBackgroundCopyJobs_Release(en);

        IBackgroundCopyJob *j2 = NULL;
        if (IBackgroundCopyManager_GetJob(mgr, &id, &j2) != S_OK || !j2) {
            rc = 21;
        } else {
            LPWSTR desc = NULL, dname = NULL;
            BG_JOB_PRIORITY prio = BG_JOB_PRIORITY_NORMAL;
            ULONG mrd = 0, npt = 0, mdt = 0;
            BG_JOB_PROGRESS prog;
            memset(&prog, 0, sizeof(prog));
            IBackgroundCopyJob_GetDescription(j2, &desc);
            IBackgroundCopyJob_GetDisplayName(j2, &dname);
            IBackgroundCopyJob_GetPriority(j2, &prio);
            IBackgroundCopyJob_GetMinimumRetryDelay(j2, &mrd);
            IBackgroundCopyJob_GetNoProgressTimeout(j2, &npt);
            IBackgroundCopyJob_GetProgress(j2, &prog);
            IBackgroundCopyJob4 *j4 = NULL;
            if (SUCCEEDED(IBackgroundCopyJob_QueryInterface(j2, &IID_IBackgroundCopyJob4, (void **)&j4)) && j4) {
                IBackgroundCopyJob4_GetMaximumDownloadTime(j4, &mdt);
                IBackgroundCopyJob4_Release(j4);
            }
            if (!desc || wcscmp(desc, L"edited-by-child") != 0) rc = 22;
            else if (!dname || wcscmp(dname, L"h8s1-renamed") != 0) rc = 23;
            else if (prio != BG_JOB_PRIORITY_HIGH) rc = 24;
            else if (mrd != 77) rc = 25;
            else if (npt != 888) rc = 26;
            else if (mdt != 999) rc = 27;
            else if (prog.FilesTotal != 1) rc = 28;
            if (desc) CoTaskMemFree(desc);
            if (dname) CoTaskMemFree(dname);
            IBackgroundCopyJob_Release(j2);
        }
    }

    IBackgroundCopyJob_Release(job);
    IBackgroundCopyManager_Release(mgr);
    CoUninitialize();
    return rc;
}

static int run_bits_op_child(const char *op, const char *guid_s, const char *a1, const char *a2)
{
    GUID id;
    if (!parse_guid_str(guid_s, &id)) return 30;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                                  &IID_IBackgroundCopyManager, (void **)&mgr);
    if (FAILED(hr) || !mgr) { CoUninitialize(); return 31; }
    IBackgroundCopyJob *job = NULL;
    hr = IBackgroundCopyManager_GetJob(mgr, &id, &job);
    if (FAILED(hr) || !job) { IBackgroundCopyManager_Release(mgr); CoUninitialize(); return 32; }

    int rc = 0;
    if (strcmp(op, "bits_cancel") == 0) {
        if (IBackgroundCopyJob_Cancel(job) != S_OK) rc = 33;
    } else if (strcmp(op, "bits_set_desc") == 0 && a1) {
        WCHAR w[256];
        MultiByteToWideChar(CP_UTF8, 0, a1, -1, w, 256);
        if (IBackgroundCopyJob_SetDescription(job, w) != S_OK) rc = 34;
    } else if ((strcmp(op, "bits_add_file") == 0 || strcmp(op, "bits_add_resume") == 0) && a1 && a2) {
        WCHAR wu[MAX_PATH + 16], wd[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, a1, -1, wu, MAX_PATH + 16);
        MultiByteToWideChar(CP_UTF8, 0, a2, -1, wd, MAX_PATH);
        if (IBackgroundCopyJob_AddFile(job, wu, wd) != S_OK) rc = 35;
        if (!rc && strcmp(op, "bits_add_resume") == 0) {
            if (IBackgroundCopyJob_Resume(job) != S_OK) rc = 36;
            else {
                BG_JOB_STATE st = BG_JOB_STATE_QUEUED;
                for (int i = 0; i < 200; i++) {
                    IBackgroundCopyJob_GetState(job, &st);
                    if (st == BG_JOB_STATE_TRANSFERRED || st == BG_JOB_STATE_ERROR) break;
                    Sleep(10);
                }
                if (st != BG_JOB_STATE_TRANSFERRED) rc = 37;
            }
        }
    } else {
        rc = 39;
    }

    IBackgroundCopyJob_Release(job);
    IBackgroundCopyManager_Release(mgr);
    CoUninitialize();
    return rc;
}

static DWORD spawn_self_cmd(const char *args)
{
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 998;
    DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
    DWORD ec = 999;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return wr == WAIT_OBJECT_0 ? ec : 997;
}

static void test_h8s1_bits_persistence_crossproc(void)
{
    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                                  &IID_IBackgroundCopyManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreate BackgroundCopyManager hr=%#lx", (unsigned long)hr);
    if (!mgr) return;

    /* Part A: Live cross-process edits on a foreign-owned job */
    GUID id = {0};
    IBackgroundCopyJob *jA = NULL;
    hr = IBackgroundCopyManager_CreateJob(mgr, L"h8s1-orig", BG_JOB_TYPE_DOWNLOAD, &id, &jA);
    CHECK(hr == S_OK && jA != NULL, "CreateJob H8S-1A hr=%#lx", (unsigned long)hr);
    if (jA) {
        char gstr[64], exe[MAX_PATH], cmd[512];
        fmt_guid_str(&id, gstr, sizeof(gstr));
        GetModuleFileNameA(NULL, exe, sizeof(exe));
        snprintf(cmd, sizeof(cmd), "\"%s\" bits_child %s", exe, gstr);

        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn bits_child err=%lu", (unsigned long)GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "bits_child wait=%lu exit=%lu", (unsigned long)wr, (unsigned long)ec);
        }

        /* Parent (still alive!) must see child's persisted edits via existing handle jA */
        LPWSTR desc = NULL, dname = NULL;
        BG_JOB_PRIORITY prio = BG_JOB_PRIORITY_NORMAL;
        ULONG mrd = 0, npt = 0, mdt = 0;
        BG_JOB_PROGRESS prog;
        memset(&prog, 0, sizeof(prog));
        IBackgroundCopyJob_GetDescription(jA, &desc);
        IBackgroundCopyJob_GetDisplayName(jA, &dname);
        IBackgroundCopyJob_GetPriority(jA, &prio);
        IBackgroundCopyJob_GetMinimumRetryDelay(jA, &mrd);
        IBackgroundCopyJob_GetNoProgressTimeout(jA, &npt);
        IBackgroundCopyJob_GetProgress(jA, &prog);
        IBackgroundCopyJob4 *j4 = NULL;
        if (SUCCEEDED(IBackgroundCopyJob_QueryInterface(jA, &IID_IBackgroundCopyJob4, (void **)&j4)) && j4) {
            IBackgroundCopyJob4_GetMaximumDownloadTime(j4, &mdt);
            IBackgroundCopyJob4_Release(j4);
        }
        CHECK(desc && wcscmp(desc, L"edited-by-child") == 0, "parent jA sees child desc=%ls", desc ? desc : L"<null>");
        CHECK(dname && wcscmp(dname, L"h8s1-renamed") == 0, "parent jA sees child name=%ls", dname ? dname : L"<null>");
        CHECK(prio == BG_JOB_PRIORITY_HIGH && mrd == 77 && npt == 888 && mdt == 999 && prog.FilesTotal == 1,
              "parent jA sees child props prio=%d mrd=%lu npt=%lu mdt=%lu files=%lu",
              (int)prio, (unsigned long)mrd, (unsigned long)npt, (unsigned long)mdt, (unsigned long)prog.FilesTotal);
        if (desc) CoTaskMemFree(desc);
        if (dname) CoTaskMemFree(dname);

        IBackgroundCopyJob_Cancel(jA);
        IBackgroundCopyJob_Release(jA);
    }

    /* Part B: bits_lock_store() failure must abort persist & unpersist (no unlocked write/unlink) */
    char pfx[MAX_PATH] = "";
    DWORD pfx_len = GetEnvironmentVariableA("H8_BITS_PREFIX", pfx, sizeof(pfx));
    CHECK(pfx_len > 0 && pfx_len < sizeof(pfx), "H8_BITS_PREFIX env must be set");
    if (pfx_len > 0 && pfx_len < sizeof(pfx)) {
        GUID id2 = {0};
        IBackgroundCopyJob *j2 = NULL;
        hr = IBackgroundCopyManager_CreateJob(mgr, L"h8s1-lockfail", BG_JOB_TYPE_DOWNLOAD, &id2, &j2);
        CHECK(hr == S_OK && j2 != NULL, "CreateJob H8S-1B hr=%#lx", (unsigned long)hr);
        if (j2) {
            char gstr[64], lock_p[512], job_p[512];
            fmt_guid_str(&id2, gstr, sizeof(gstr));
            snprintf(lock_p, sizeof(lock_p), "Z:%s\\.titania_bits\\.lock", pfx);
            snprintf(job_p, sizeof(job_p), "Z:%s\\.titania_bits\\%s.job", pfx, gstr);
            CHECK(GetFileAttributesA(job_p) != INVALID_FILE_ATTRIBUTES, "job file exists before lock block");

            /* Replace .lock file with a directory so open(O_RDWR|O_CREAT|O_NOFOLLOW) fails immediately with EISDIR */
            DeleteFileA(lock_p);
            CHECK(CreateDirectoryA(lock_p, NULL), "CreateDirectoryA(.lock) err=%lu", (unsigned long)GetLastError());

            hr = IBackgroundCopyJob_SetDescription(j2, L"UNEXPECTED_UNLOCKED_WRITE");
            CHECK(FAILED(hr), "SetDescription must fail when bits_lock_store fails (hr=%#lx)", (unsigned long)hr);

            /* Verify disk file was NOT overwritten with UNEXPECTED_UNLOCKED_WRITE */
            FILE *fp = fopen(job_p, "rb");
            CHECK(fp != NULL, "job file still readable after failed SetDescription");
            if (fp) {
                char buf[4096];
                size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
                fclose(fp);
                buf[n] = '\0';
                int found = 0;
                for (size_t i = 0; i + 25 <= n; i++) {
                    if (memcmp(buf + i, "UNEXPECTED_UNLOCKED_WRITE", 25) == 0) { found = 1; break; }
                }
                CHECK(!found, "job file must not contain UNEXPECTED_UNLOCKED_WRITE");
            }

            /* Cancel calls bits_unpersist_job: when bits_lock_store fails, it MUST NOT unlink unlocked! */
            IBackgroundCopyJob_Cancel(j2);
            IBackgroundCopyJob_Release(j2);
            CHECK(GetFileAttributesA(job_p) != INVALID_FILE_ATTRIBUTES,
                  "bits_unpersist_job must NOT unlink .job when bits_lock_store fails");

            /* Clean up .lock directory and verify no phantom rev blocks subsequent cross-process edit (Review #1) */
            RemoveDirectoryA(lock_p);
            DeleteFileA(job_p);
        }

        /* Part C (Review #1): Failed persist does not wipe fields or leak phantom rev */
        GUID idc = {0};
        IBackgroundCopyJob *jc = NULL;
        hr = IBackgroundCopyManager_CreateJob(mgr, L"h8s1-rollback", BG_JOB_TYPE_DOWNLOAD, &idc, &jc);
        CHECK(hr == S_OK && jc != NULL, "CreateJob H8S-1C hr=%#lx", (unsigned long)hr);
        if (jc) {
            char gstr[64], lock_p[512], args[256];
            fmt_guid_str(&idc, gstr, sizeof(gstr));
            snprintf(lock_p, sizeof(lock_p), "Z:%s\\.titania_bits\\.lock", pfx);
            CHECK(IBackgroundCopyJob_SetDescription(jc, L"before-fail") == S_OK, "SetDescription before-fail");
            DeleteFileA(lock_p);
            CHECK(CreateDirectoryA(lock_p, NULL), "CreateDirectoryA(.lock) for Part C");
            CHECK(FAILED(IBackgroundCopyJob_SetDescription(jc, L"must-fail")), "Part C SetDescription fails");
            /* Prior in-memory fields must stay intact */
            LPWSTR d1 = NULL;
            IBackgroundCopyJob_GetDescription(jc, &d1);
            CHECK(d1 && wcscmp(d1, L"before-fail") == 0, "Part C desc preserved=%ls", d1 ? d1 : L"<null>");
            if (d1) CoTaskMemFree(d1);
            RemoveDirectoryA(lock_p);
            /* Child writes rev+1; parent MUST see it (proves no phantom rev was leaked on failure) */
            snprintf(args, sizeof(args), "bits_set_desc %s after-fail", gstr);
            CHECK(spawn_self_cmd(args) == 0, "Part C child bits_set_desc");
            LPWSTR d2 = NULL;
            IBackgroundCopyJob_GetDescription(jc, &d2);
            CHECK(d2 && wcscmp(d2, L"after-fail") == 0, "Part C parent sees child post-fail desc=%ls", d2 ? d2 : L"<null>");
            if (d2) CoTaskMemFree(d2);
            IBackgroundCopyJob_Cancel(jc);
            IBackgroundCopyJob_Release(jc);
        }

        /* Part D (Review #3): Cross-process AddFile survives parent Suspend+Resume+Complete & child Resume+parent Complete */
        {
            char tmpa[MAX_PATH] = "";
            GetTempPathA(MAX_PATH, tmpa);
            char src1[MAX_PATH], dst1[MAX_PATH], url1[MAX_PATH + 16];
            snprintf(src1, sizeof(src1), "%sh8s1_src1.bin", tmpa);
            snprintf(dst1, sizeof(dst1), "%sh8s1_dst1.bin", tmpa);
            DeleteFileA(dst1);
            FILE *sf = fopen(src1, "wb");
            if (sf) { fwrite("XPROC_ADD_OK", 1, 12, sf); fclose(sf); }
            snprintf(url1, sizeof(url1), "file:///%s", src1);
            for (char *p = url1 + 8; *p; p++) if (*p == '\\') *p = '/';

            /* D1: Child calls AddFile -> parent calls Suspend (must NOT wipe file) -> Resume -> Complete */
            GUID idd1 = {0};
            IBackgroundCopyJob *jd1 = NULL;
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"h8s1-xadd", BG_JOB_TYPE_DOWNLOAD, &idd1, &jd1) == S_OK && jd1,
                  "CreateJob H8S-1D1");
            if (jd1) {
                char gstr[64], args[1024];
                fmt_guid_str(&idd1, gstr, sizeof(gstr));
                snprintf(args, sizeof(args), "bits_add_file %s \"%s\" \"%s\"", gstr, url1, dst1);
                CHECK(spawn_self_cmd(args) == 0, "Part D1 child bits_add_file");
                CHECK(IBackgroundCopyJob_Suspend(jd1) == S_OK, "Part D1 parent Suspend");
                hr = IBackgroundCopyJob_Resume(jd1);
                CHECK(hr == S_OK, "Part D1 parent Resume after child AddFile hr=%#lx", (unsigned long)hr);
                BG_JOB_STATE st = BG_JOB_STATE_SUSPENDED;
                for (int i = 0; i < 200; i++) {
                    IBackgroundCopyJob_GetState(jd1, &st);
                    if (st == BG_JOB_STATE_TRANSFERRED || st == BG_JOB_STATE_ERROR) break;
                    Sleep(10);
                }
                CHECK(st == BG_JOB_STATE_TRANSFERRED, "Part D1 state=%d (want TRANSFERRED)", (int)st);
                hr = IBackgroundCopyJob_Complete(jd1);
                CHECK(hr == S_OK, "Part D1 parent Complete hr=%#lx", (unsigned long)hr);
                FILE *df = fopen(dst1, "rb");
                char buf[32] = {0};
                size_t got = df ? fread(buf, 1, 12, df) : 0;
                if (df) fclose(df);
                CHECK(got == 12 && memcmp(buf, "XPROC_ADD_OK", 12) == 0, "Part D1 dst content got=%u", (unsigned)got);
                IBackgroundCopyJob_Release(jd1);
            }
            DeleteFileA(dst1);

            /* D2: Child calls AddFile + Resume (completes transfer) -> parent calls Complete on original handle */
            GUID idd2 = {0};
            IBackgroundCopyJob *jd2 = NULL;
            CHECK(IBackgroundCopyManager_CreateJob(mgr, L"h8s1-xcomplete", BG_JOB_TYPE_DOWNLOAD, &idd2, &jd2) == S_OK && jd2,
                  "CreateJob H8S-1D2");
            if (jd2) {
                char gstr[64], args[1024];
                fmt_guid_str(&idd2, gstr, sizeof(gstr));
                snprintf(args, sizeof(args), "bits_add_resume %s \"%s\" \"%s\"", gstr, url1, dst1);
                CHECK(spawn_self_cmd(args) == 0, "Part D2 child bits_add_resume");
                hr = IBackgroundCopyJob_Complete(jd2);
                CHECK(hr == S_OK, "Part D2 parent Complete after child transfer hr=%#lx (want S_OK, not BG_S_PARTIAL_COMPLETE)",
                      (unsigned long)hr);
                FILE *df = fopen(dst1, "rb");
                char buf[32] = {0};
                size_t got = df ? fread(buf, 1, 12, df) : 0;
                if (df) fclose(df);
                CHECK(got == 12 && memcmp(buf, "XPROC_ADD_OK", 12) == 0, "Part D2 dst content got=%u", (unsigned)got);
                IBackgroundCopyJob_Release(jd2);
            }
            DeleteFileA(src1);
            DeleteFileA(dst1);
        }

        /* Part E (Review #4): Cross-process Cancel must NOT be resurrected by parent SetDescription */
        GUID ide = {0};
        IBackgroundCopyJob *je = NULL;
        CHECK(IBackgroundCopyManager_CreateJob(mgr, L"h8s1-xcancel", BG_JOB_TYPE_DOWNLOAD, &ide, &je) == S_OK && je,
              "CreateJob H8S-1E");
        if (je) {
            char gstr[64], job_p[512], args[256];
            fmt_guid_str(&ide, gstr, sizeof(gstr));
            snprintf(job_p, sizeof(job_p), "Z:%s\\.titania_bits\\%s.job", pfx, gstr);
            snprintf(args, sizeof(args), "bits_cancel %s", gstr);
            CHECK(spawn_self_cmd(args) == 0, "Part E child bits_cancel");
            CHECK(GetFileAttributesA(job_p) == INVALID_FILE_ATTRIBUTES, "Part E .job gone after child Cancel");
            hr = IBackgroundCopyJob_SetDescription(je, L"zombie");
            CHECK(hr == (HRESULT)BG_E_INVALID_STATE, "Part E SetDescription on cancelled job hr=%#lx (want BG_E_INVALID_STATE)",
                  (unsigned long)hr);
            CHECK(GetFileAttributesA(job_p) == INVALID_FILE_ATTRIBUTES, "Part E .job must NOT be recreated");
            IBackgroundCopyJob *probe = NULL;
            CHECK(IBackgroundCopyManager_GetJob(mgr, &ide, &probe) == (HRESULT)BG_E_NOT_FOUND && !probe,
                  "Part E GetJob returns BG_E_NOT_FOUND");
            if (probe) IBackgroundCopyJob_Release(probe);
            IBackgroundCopyJob_Release(je);
        }

        /* Part F (Review2 #1): Exact 4 MiB .job file must not double-close fd */
        {
            GUID idf = { 0x44444444u, 0x1440u, 0x4000u, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
            char gstr[64], job_p[512];
            fmt_guid_str(&idf, gstr, sizeof(gstr));
            snprintf(job_p, sizeof(job_p), "Z:%s\\.titania_bits\\%s.job", pfx, gstr);
            size_t sz4m = 4u * 1024u * 1024u;
            BYTE *z = (BYTE *)calloc(1, sz4m);
            CHECK(z != NULL, "calloc 4MiB");
            if (z) {
                memcpy(z, "TTBJ", 4);
                FILE *fp = fopen(job_p, "wb");
                CHECK(fp != NULL && fwrite(z, 1, sz4m, fp) == sz4m, "write exact 4MiB .job");
                if (fp) fclose(fp);
                free(z);
                IBackgroundCopyJob *j4m = NULL;
                HRESULT hr4m = IBackgroundCopyManager_GetJob(mgr, &idf, &j4m);
                CHECK(hr4m == (HRESULT)BG_E_NOT_FOUND && !j4m, "exact 4MiB corrupt .job rejected cleanly hr=%#lx",
                      (unsigned long)hr4m);
                if (j4m) IBackgroundCopyJob_Release(j4m);
                DeleteFileA(job_p);
            }
        }
    }

    IBackgroundCopyManager_Release(mgr);
}

/* ---- H8-C-8 loopback HTTP server & race stress ---- */

typedef struct {
    SOCKET lsock;
    volatile LONG stop;
} HttpSrv;

static DWORD WINAPI http_srv_thread(void *arg)
{
    HttpSrv *s = (HttpSrv *)arg;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->lsock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[1024];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strstr(req, "GET /zero-timeout ")) {
                Sleep(30); /* > 1ms: immediately fails if SetMaximumDownloadTime(0) clamps limit_ms to 1ms! */
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                send(c, hdr, (int)strlen(hdr), 0);
                send(c, "HELLO_", 6, 0);
                Sleep(15);
                send(c, "BITS_0", 6, 0);
            } else if (strstr(req, "GET /race ")) {
                const int total = 32768;
                char hdr[256];
                snprintf(hdr, sizeof(hdr),
                         "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nETag: \"race-etag-1\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\nConnection: close\r\n\r\n",
                         total);
                send(c, hdr, (int)strlen(hdr), 0);
                char chunk[1024];
                memset(chunk, 'R', sizeof(chunk));
                for (int sent = 0; sent < total; sent += (int)sizeof(chunk)) {
                    send(c, chunk, (int)sizeof(chunk), 0);
                    Sleep(1);
                }
            }
        }
        closesocket(c);
    }
    return 0;
}

typedef struct {
    IBackgroundCopyJob *job;
    volatile LONG stop;
} PollCtx;

static DWORD WINAPI poll_job_thread(void *arg)
{
    PollCtx *p = (PollCtx *)arg;
    int i = 0;
    while (!InterlockedCompareExchange(&p->stop, 0, 0)) {
        BG_JOB_PROGRESS prog;
        BG_JOB_STATE st = BG_JOB_STATE_SUSPENDED;
        IBackgroundCopyJob_GetProgress(p->job, &prog);
        IBackgroundCopyJob_GetState(p->job, &st);
        if ((i & 7) == 0) {
            WCHAR d[32];
            swprintf(d, 32, L"poll-%d", i);
            IBackgroundCopyJob_SetDescription(p->job, d);
        }
        i++;
    }
    return 0;
}

static BG_JOB_STATE wait_job_done(IBackgroundCopyJob *job, DWORD ms)
{
    ULONGLONG end = GetTickCount64() + ms;
    BG_JOB_STATE st = BG_JOB_STATE_QUEUED;
    for (;;) {
        IBackgroundCopyJob_GetState(job, &st);
        if (st == BG_JOB_STATE_TRANSFERRED || st == BG_JOB_STATE_ERROR ||
            st == BG_JOB_STATE_TRANSIENT_ERROR || st == BG_JOB_STATE_CANCELLED ||
            st == BG_JOB_STATE_ACKNOWLEDGED)
            return st;
        if (GetTickCount64() >= end) return st;
        Sleep(10);
    }
}

static void test_h8c8_bits_worker_races_and_zero_timeout(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof(a);
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&a, sizeof(a)) == 0 &&
          listen(ls, 8) == 0 && getsockname(ls, (struct sockaddr *)&a, &al) == 0,
          "listen loopback HTTP server");
    USHORT port = ntohs(a.sin_port);

    HttpSrv srv = { ls, 0 };
    HANDLE sth = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

    IBackgroundCopyManager *mgr = NULL;
    CHECK(CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER,
                           &IID_IBackgroundCopyManager, (void **)&mgr) == S_OK && mgr,
          "CoCreate BITS mgr for H8-C-8");

    WCHAR tmpdir[MAX_PATH] = L"";
    GetTempPathW(MAX_PATH, tmpdir);

    if (mgr && sth) {
        /* Part A: SetMaximumDownloadTime(0) must NOT clamp limit_ms to 1ms or fail with BG_E_MAXDOWNLOAD_TIMEOUT */
        GUID id = {0};
        IBackgroundCopyJob *job = NULL;
        CHECK(IBackgroundCopyManager_CreateJob(mgr, L"h8c8-zero", BG_JOB_TYPE_DOWNLOAD, &id, &job) == S_OK && job,
              "CreateJob H8-C-8A");
        if (job) {
            IBackgroundCopyJob4 *j4 = NULL;
            CHECK(IBackgroundCopyJob_QueryInterface(job, &IID_IBackgroundCopyJob4, (void **)&j4) == S_OK && j4, "QI Job4");
            if (j4) {
                CHECK(IBackgroundCopyJob4_SetMaximumDownloadTime(j4, 0) == S_OK, "SetMaximumDownloadTime(0)");
                IBackgroundCopyJob4_Release(j4);
            }
            WCHAR url[128], dst[MAX_PATH];
            swprintf(url, 128, L"http://127.0.0.1:%u/zero-timeout", (unsigned)port);
            swprintf(dst, MAX_PATH, L"%ls\\h8c8_zero.bin", tmpdir);
            DeleteFileW(dst);
            CHECK(IBackgroundCopyJob_AddFile(job, url, dst) == S_OK, "AddFile zero-timeout");
            CHECK(IBackgroundCopyJob_Resume(job) == S_OK, "Resume zero-timeout");
            BG_JOB_STATE st = wait_job_done(job, 2500);
            CHECK(st == BG_JOB_STATE_TRANSFERRED, "H8-C-8 SetMaximumDownloadTime(0) state=%d (want TRANSFERRED)", (int)st);
            if (st == BG_JOB_STATE_TRANSFERRED) {
                CHECK(IBackgroundCopyJob_Complete(job) == S_OK, "Complete zero-timeout");
                HANDLE hf = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                char buf[32] = {0};
                DWORD got = 0;
                if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, buf, 12, &got, NULL); CloseHandle(hf); }
                CHECK(got == 12 && memcmp(buf, "HELLO_BITS_0", 12) == 0, "zero-timeout body got=%lu", (unsigned long)got);
            } else {
                IBackgroundCopyJob_Cancel(job);
            }
            DeleteFileW(dst);
            IBackgroundCopyJob_Release(job);
        }

        /* Part B: Concurrent worker + API polling/SetDescription on HTTP + file:// transfers */
        GUID id2 = {0};
        IBackgroundCopyJob *job2 = NULL;
        CHECK(IBackgroundCopyManager_CreateJob(mgr, L"h8c8-race", BG_JOB_TYPE_DOWNLOAD, &id2, &job2) == S_OK && job2,
              "CreateJob H8-C-8B");
        if (job2) {
            WCHAR src_f[MAX_PATH], dst_h[MAX_PATH], dst_f[MAX_PATH], url_h[128], url_f[MAX_PATH + 16];
            swprintf(src_f, MAX_PATH, L"%ls\\h8c8_src.bin", tmpdir);
            swprintf(dst_h, MAX_PATH, L"%ls\\h8c8_http.bin", tmpdir);
            swprintf(dst_f, MAX_PATH, L"%ls\\h8c8_file.bin", tmpdir);
            DeleteFileW(dst_h); DeleteFileW(dst_f);
            HANDLE hs = CreateFileW(src_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hs != INVALID_HANDLE_VALUE) {
                DWORD wr = 0; WriteFile(hs, "FILE_COPY_OK", 12, &wr, NULL); CloseHandle(hs);
            }
            swprintf(url_h, 128, L"http://127.0.0.1:%u/race", (unsigned)port);
            swprintf(url_f, MAX_PATH + 16, L"file:///%ls", src_f);
            for (WCHAR *p = url_f + 8; *p; p++) if (*p == L'\\') *p = L'/';

            CHECK(IBackgroundCopyJob_AddFile(job2, url_h, dst_h) == S_OK, "AddFile http race");
            CHECK(IBackgroundCopyJob_AddFile(job2, url_f, dst_f) == S_OK, "AddFile file:// race");

            IBackgroundCopyJob_AddRef(job2);
            PollCtx pc = { job2, 0 };
            HANDLE pth = CreateThread(NULL, 0, poll_job_thread, &pc, 0, NULL);
            CHECK(IBackgroundCopyJob_Resume(job2) == S_OK, "Resume race job");
            BG_JOB_STATE st = wait_job_done(job2, 3000);
            InterlockedExchange(&pc.stop, 1);
            if (pth) { WaitForSingleObject(pth, 2000); CloseHandle(pth); }
            IBackgroundCopyJob_Release(job2);

            CHECK(st == BG_JOB_STATE_TRANSFERRED, "H8-C-8 race transfer state=%d (want TRANSFERRED)", (int)st);
            if (st == BG_JOB_STATE_TRANSFERRED) {
                CHECK(IBackgroundCopyJob_Complete(job2) == S_OK, "Complete race job");
                HANDLE hf = CreateFileW(dst_h, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                DWORD sz = hf != INVALID_HANDLE_VALUE ? GetFileSize(hf, NULL) : 0;
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                CHECK(sz == 32768, "H8-C-8 http size=%lu", (unsigned long)sz);

                hf = CreateFileW(dst_f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                char fbuf[32] = {0}; DWORD got = 0;
                if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, fbuf, 12, &got, NULL); CloseHandle(hf); }
                CHECK(got == 12 && memcmp(fbuf, "FILE_COPY_OK", 12) == 0, "H8-C-8 file:// body got=%lu", (unsigned long)got);
            } else {
                IBackgroundCopyJob_Cancel(job2);
            }
            DeleteFileW(src_f); DeleteFileW(dst_h); DeleteFileW(dst_f);
            IBackgroundCopyJob_Release(job2);
        }
    }

    if (mgr) IBackgroundCopyManager_Release(mgr);
    InterlockedExchange(&srv.stop, 1);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    if (ls != INVALID_SOCKET) closesocket(ls);
    WSACleanup();
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "bits_child") == 0)
        return run_bits_child(argv[2]);
    if (argc >= 3 && strncmp(argv[1], "bits_", 5) == 0)
        return run_bits_op_child(argv[1], argv[2], argc >= 4 ? argv[3] : NULL, argc >= 5 ? argv[4] : NULL);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    const char *only = (argc >= 2) ? argv[1] : NULL;
    if (!only || strcmp(only, "h8p1") == 0)  test_h8p1_wia_mime_propvariant_abi();
    if (!only || strcmp(only, "h8p2") == 0)  test_h8p2_mshtml_dispparams_overflow();
    if (!only || strcmp(only, "h8p15") == 0) test_h8p15_mshtml_huge_attrs();
    if (!only || strcmp(only, "h8u2") == 0)  test_h8u2_msdelta_pe_underflow();
    if (!only || strcmp(only, "h8s1") == 0)  test_h8s1_bits_persistence_crossproc();
    if (!only || strcmp(only, "h8c8") == 0)  test_h8c8_bits_worker_races_and_zero_timeout();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H8_W2D_ABI_BITS_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H8_W2D_ABI_BITS_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
