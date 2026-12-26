/*
 * Regression tests for Wave 1440 artificial limits (SIB-ALIM-6, SIB-ALIM-17)
 * and H17H-11-GDI-BEGINPAINT:
 *   Mode "gdi_xhr_dom":
 *     1. H17H-11-GDI-BEGINPAINT: BeginPaint DC guarded with UnwindUndo across WM_ERASEBKGND
 *        (normal ps path, invalid ps path, CS_OWNDC path, and non-unwinding parity).
 *     2. SIB-ALIM-6 (mshtml_xhr.cpp): IHTMLXMLHttpRequest send VT_ARRAY|VT_UI1 > 64 MiB,
 *        VT_BSTR > 16M WCHARs, and response body > 128 MiB.
 *     3. SIB-ALIM-17 (mshtml_dom.cpp, mshtml_text.h): >256 DOM attributes per element,
 *        >16M WCHAR DOM BSTR string, >2 MiB WebBrowser HTML text (kMaxHtml).
 *   Mode "msxml_ws":
 *     4. SIB-ALIM-17 (msxml.cpp): >128 MiB XML via IStream, VT_ARRAY|VT_UI1 SAFEARRAY,
 *        DocStream::Write (IStream QI on DOMDocument), and file load.
 *     5. SIB-ALIM-17 (webservices.cpp, webservices_xml.cpp): WsCombineUrl >4 MiB temp heap,
 *        WsSetInput buffer/stream >64 MiB, WsXmlWriter >64 MiB, WsPullBytes/WsPushBytes >64 MiB,
 *        WS_REPEATING_ELEMENT_FIELD_MAPPING >64 MiB on large WS_HEAP (still WS_E_QUOTA_EXCEEDED
 *        on small WS_HEAP), binary XML dictionary string >64 MiB (still rejects NUL element name),
 *        and WS_WSZ_TYPE >16M WCHARs.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <dispex.h>
#include <exdisp.h>
#include <msxml6.h>
#include <webservices.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT    ((HRESULT)0x803d0000L)
#define WS_E_QUOTA_EXCEEDED    ((HRESULT)0x803d0008L)
#endif

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. H17H-11-GDI-BEGINPAINT: BeginPaint DC UnwindUndo across WM_ERASEBKGND
 * ========================================================================= */
static jmp_buf g_bp_jmp;
static volatile int g_bp_mode = 0; /* 0: return 0, 1: return 1, 2: longjmp unwind */
static volatile int g_bp_erase_hits = 0;

static LRESULT CALLBACK bp_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ERASEBKGND) {
        g_bp_erase_hits++;
        if (g_bp_mode == 2) longjmp(g_bp_jmp, 1);
        return g_bp_mode == 1 ? 1 : 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_gdi_beginpaint(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = bp_wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"AlimBpNormal1440";
    RegisterClassW(&wc);

    wc.style = CS_OWNDC;
    wc.lpszClassName = L"AlimBpOwnDc1440";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, L"AlimBpNormal1440", L"bp", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, hi, NULL);
    CHECK(hw != NULL, "BeginPaint normal window create failed");
    if (!hw) return;

    /* Warm up once so any lazy window surface / DC table allocation settles */
    g_bp_mode = 1;
    InvalidateRect(hw, NULL, TRUE);
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hw, &ps);
    CHECK(hdc != NULL && ps.fErase == FALSE, "normal BeginPaint (WM_ERASEBKGND->1) hdc=%p fErase=%d", (void *)hdc, ps.fErase);
    if (hdc) EndPaint(hw, &ps);

    g_bp_mode = 0;
    InvalidateRect(hw, NULL, TRUE);
    hdc = BeginPaint(hw, &ps);
    CHECK(hdc != NULL && ps.fErase == TRUE, "normal BeginPaint (WM_ERASEBKGND->0) hdc=%p fErase=%d", (void *)hdc, ps.fErase);
    if (hdc) EndPaint(hw, &ps);

    /* 1a: Normal ps path unwinding out of WM_ERASEBKGND must NOT leak window DCs */
    DWORD gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    g_bp_mode = 2;
    g_bp_erase_hits = 0;
    for (volatile int i = 0; i < 150; i++) {
        InvalidateRect(hw, NULL, TRUE);
        if (setjmp(g_bp_jmp) == 0) {
            BeginPaint(hw, &ps);
            CHECK(0, "BeginPaint should have unwound via WM_ERASEBKGND");
        }
    }
    DWORD gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    g_bp_mode = 0;
    CHECK(g_bp_erase_hits == 150, "expected 150 WM_ERASEBKGND hits, got %d", g_bp_erase_hits);
    CHECK(gdi_after == gdi_before, "H17H-11-GDI-BEGINPAINT leaked %ld GDI objects (before=%lu after=%lu)",
          (long)(gdi_after - gdi_before), (unsigned long)gdi_before, (unsigned long)gdi_after);

    /* 1b: Invalid ps (NULL) path unwinding out of WM_ERASEBKGND must NOT leak tmp DC */
    gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    g_bp_mode = 2;
    g_bp_erase_hits = 0;
    for (volatile int i = 0; i < 50; i++) {
        InvalidateRect(hw, NULL, TRUE);
        if (setjmp(g_bp_jmp) == 0) {
            BeginPaint(hw, NULL);
            CHECK(0, "BeginPaint(NULL) should have unwound via WM_ERASEBKGND");
        }
    }
    gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    g_bp_mode = 0;
    CHECK(g_bp_erase_hits == 50, "expected 50 NULL-ps WM_ERASEBKGND hits, got %d", g_bp_erase_hits);
    CHECK(gdi_after == gdi_before, "H17H-11-GDI-BEGINPAINT NULL-ps leaked %ld GDI objects (before=%lu after=%lu)",
          (long)(gdi_after - gdi_before), (unsigned long)gdi_before, (unsigned long)gdi_after);

    /* 1c: CS_OWNDC window unwinding out of WM_ERASEBKGND must clean in_paint/paint_rgn and stay usable */
    HWND hw_own = CreateWindowExW(0, L"AlimBpOwnDc1440", L"bp_own", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, hi, NULL);
    CHECK(hw_own != NULL, "CS_OWNDC window create failed");
    if (hw_own) {
        gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        g_bp_mode = 2;
        for (volatile int i = 0; i < 20; i++) {
            InvalidateRect(hw_own, NULL, TRUE);
            if (setjmp(g_bp_jmp) == 0) BeginPaint(hw_own, &ps);
        }
        g_bp_mode = 0;
        gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(gdi_after == gdi_before, "CS_OWNDC unwind leaked %ld GDI objects", (long)(gdi_after - gdi_before));
        g_bp_mode = 1;
        InvalidateRect(hw_own, NULL, TRUE);
        hdc = BeginPaint(hw_own, &ps);
        CHECK(hdc != NULL, "CS_OWNDC post-unwind BeginPaint failed");
        if (hdc) EndPaint(hw_own, &ps);

        /* 1d (R1 #1): Invalid-ps BeginPaint unwind must NOT clobber active CS_OWNDC in_paint/clip */
        RECT part = { 0, 0, 16, 16 };
        g_bp_mode = 1;
        InvalidateRect(hw_own, &part, FALSE);
        hdc = BeginPaint(hw_own, &ps);
        CHECK(hdc != NULL, "CS_OWNDC active BeginPaint failed");
        if (hdc) {
            RECT cb1 = { 0, 0, 0, 0 }, cb2 = { 0, 0, 0, 0 };
            GetClipBox(hdc, &cb1);
            CHECK(cb1.right == 16 && cb1.bottom == 16,
                  "CS_OWNDC active clip expected 16x16, got (%ld,%ld,%ld,%ld)",
                  cb1.left, cb1.top, cb1.right, cb1.bottom);
            InvalidateRect(hw_own, &part, TRUE);
            g_bp_mode = 2;
            if (setjmp(g_bp_jmp) == 0) {
                BeginPaint(hw_own, NULL);
                CHECK(0, "nested BeginPaint(NULL) should have unwound");
            }
            g_bp_mode = 0;
            GetClipBox(hdc, &cb2);
            CHECK(cb2.right == 16 && cb2.bottom == 16,
                  "R1 #1 nested BeginPaint(NULL) unwind clobbered active CS_OWNDC clip: (%ld,%ld,%ld,%ld)",
                  cb2.left, cb2.top, cb2.right, cb2.bottom);
            EndPaint(hw_own, &ps);
        }
        DestroyWindow(hw_own);
    }

    DestroyWindow(hw);
}

/* =========================================================================
 * 2. SIB-ALIM-6: mshtml_xhr.cpp (>64 MiB SAFEARRAY, >16M BSTR, >128 MiB body)
 * ========================================================================= */
struct xhr_srv {
    SOCKET ls;
    volatile LONG stop;
};

static int recv_all_exact(SOCKET s, char *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = recv(s, buf + got, (int)(n - got > 65536 ? 65536 : n - got), 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int send_all_exact(SOCKET s, const char *buf, size_t n)
{
    size_t sent = 0;
    while (sent < n) {
        int r = send(s, buf + sent, (int)(n - sent > 65536 ? 65536 : n - sent), 0);
        if (r <= 0) return -1;
        sent += (size_t)r;
    }
    return 0;
}

static DWORD WINAPI xhr_srv_thread(LPVOID arg)
{
    struct xhr_srv *srv = (struct xhr_srv *)arg;
    char *chunk = (char *)malloc(65536);
    if (!chunk) return 1;
    memset(chunk, 'A', 65536);
    while (!InterlockedCompareExchange(&srv->stop, 0, 0)) {
        SOCKET c = accept(srv->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char hdr[8192];
        size_t hlen = 0;
        char *hend = NULL;
        while (hlen + 1 < sizeof(hdr)) {
            int r = recv(c, hdr + hlen, (int)(sizeof(hdr) - 1 - hlen), 0);
            if (r <= 0) break;
            hlen += (size_t)r;
            hdr[hlen] = 0;
            hend = strstr(hdr, "\r\n\r\n");
            if (hend) break;
        }
        if (!hend) { closesocket(c); continue; }
        size_t body_off = (size_t)(hend + 4 - hdr);
        size_t already = hlen - body_off;
        if (strncmp(hdr, "POST /upload ", 13) == 0) {
            unsigned long long cl = 0;
            const char *p = hdr;
            while (p < hend) {
                if (_strnicmp(p, "Content-Length:", 15) == 0) {
                    cl = strtoull(p + 15, NULL, 10);
                    break;
                }
                const char *nl = strstr(p, "\r\n");
                if (!nl) break;
                p = nl + 2;
            }
            unsigned long long rem = cl > already ? cl - already : 0;
            char *drain = (char *)malloc(65536);
            int ok = (drain != NULL);
            while (ok && rem > 0) {
                size_t want = rem > 65536 ? 65536 : (size_t)rem;
                int r = recv(c, drain, (int)want, 0);
                if (r <= 0) { ok = 0; break; }
                rem -= (unsigned long long)r;
            }
            free(drain);
            char body[64];
            int bl = snprintf(body, sizeof(body), "GOT:%llu", ok ? cl : 0ULL);
            char resp[256];
            int rl = snprintf(resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
            send_all_exact(c, resp, (size_t)rl);
        } else if (strncmp(hdr, "GET /big130m ", 13) == 0) {
            const size_t total = 130u * 1024u * 1024u;
            char resp[256];
            int rl = snprintf(resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                (unsigned long)total);
            if (send_all_exact(c, resp, (size_t)rl) == 0) {
                size_t left = total;
                while (left > 0) {
                    size_t take = left > 65536 ? 65536 : left;
                    if (send_all_exact(c, chunk, take) != 0) break;
                    left -= take;
                }
            }
        }
        closesocket(c);
    }
    free(chunk);
    return 0;
}

static IHTMLXMLHttpRequest *create_mshtml_xhr(IHTMLDocument2 **out_doc)
{
    IHTMLDocument2 *doc = NULL;
    IHTMLWindow2 *win = NULL;
    IHTMLWindow5 *win5 = NULL;
    IHTMLXMLHttpRequestFactory *xfac = NULL;
    IHTMLXMLHttpRequest *xhr = NULL;
    if (CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) != S_OK || !doc)
        return NULL;
    if (IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win) {
        if (IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5) {
            VARIANT v; VariantInit(&v);
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal)
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }
        IHTMLWindow2_Release(win);
    }
    if (xfac) {
        IHTMLXMLHttpRequestFactory_create(xfac, &xhr);
        IHTMLXMLHttpRequestFactory_Release(xfac);
    }
    *out_doc = doc;
    return xhr;
}

static void test_mshtml_xhr(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "xhr socket failed");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 8) == 0, "xhr bind/listen failed");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct xhr_srv srv = { ls, 0 };
    HANDLE th = CreateThread(NULL, 0, xhr_srv_thread, &srv, 0, NULL);

    IHTMLDocument2 *doc = NULL;
    IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
    CHECK(xhr != NULL, "create_mshtml_xhr failed");
    if (xhr) {
        VARIANT vfalse, vempty;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&vempty); vempty.vt = VT_EMPTY;
        WCHAR url[128];
        BSTR m_post = SysAllocString(L"POST");
        BSTR m_get  = SysAllocString(L"GET");
        swprintf(url, 128, L"http://127.0.0.1:%u/upload", (unsigned)port);
        BSTR u_up = SysAllocString(url);

        /* 2a: VT_ARRAY|VT_UI1 > 64 MiB (65 MiB) */
        {
            const ULONG sz = 65u * 1024u * 1024u;
            SAFEARRAYBOUND b = { sz, 0 };
            SAFEARRAY *arr = SafeArrayCreate(VT_UI1, 1, &b);
            CHECK(arr != NULL, "SafeArrayCreate 65 MiB failed");
            if (arr) {
                memset(arr->pvData, 'Q', sz);
                VARIANT vb; VariantInit(&vb); vb.vt = VT_ARRAY | VT_UI1; vb.parray = arr;
                HRESULT hr = IHTMLXMLHttpRequest_open(xhr, m_post, u_up, vfalse, vempty, vempty);
                CHECK(hr == S_OK, "xhr open 65MiB post hr=0x%08lx", (unsigned long)hr);
                hr = IHTMLXMLHttpRequest_send(xhr, vb);
                CHECK(hr == S_OK, "SIB-ALIM-6 xhr send 65MiB SAFEARRAY failed hr=0x%08lx", (unsigned long)hr);
                BSTR txt = NULL;
                if (SUCCEEDED(hr) && IHTMLXMLHttpRequest_get_responseText(xhr, &txt) == S_OK && txt) {
                    CHECK(wcscmp(txt, L"GOT:68157440") == 0, "65MiB SAFEARRAY server got '%ls'", txt);
                    SysFreeString(txt);
                }
                SafeArrayDestroy(arr);
            }
        }

        /* 2b: VT_BSTR > 16M WCHARs (17M WCHARs) */
        {
            const UINT nch = 17u * 1024u * 1024u;
            BSTR bigb = SysAllocStringLen(NULL, nch);
            CHECK(bigb != NULL, "SysAllocStringLen 17M failed");
            if (bigb) {
                for (UINT i = 0; i < nch; i++) bigb[i] = L'B';
                bigb[nch] = 0;
                VARIANT vb; VariantInit(&vb); vb.vt = VT_BSTR; vb.bstrVal = bigb;
                HRESULT hr = IHTMLXMLHttpRequest_open(xhr, m_post, u_up, vfalse, vempty, vempty);
                CHECK(hr == S_OK, "xhr open 17M bstr hr=0x%08lx", (unsigned long)hr);
                hr = IHTMLXMLHttpRequest_send(xhr, vb);
                CHECK(hr == S_OK, "SIB-ALIM-6 xhr send 17M BSTR failed hr=0x%08lx", (unsigned long)hr);
                BSTR txt = NULL;
                if (SUCCEEDED(hr) && IHTMLXMLHttpRequest_get_responseText(xhr, &txt) == S_OK && txt) {
                    CHECK(wcscmp(txt, L"GOT:17825792") == 0, "17M BSTR server got '%ls'", txt);
                    SysFreeString(txt);
                }
                SysFreeString(bigb);
            }
        }

        /* 2c: Response body > 128 MiB (130 MiB) */
        {
            swprintf(url, 128, L"http://127.0.0.1:%u/big130m", (unsigned)port);
            BSTR u_big = SysAllocString(url);
            HRESULT hr = IHTMLXMLHttpRequest_open(xhr, m_get, u_big, vfalse, vempty, vempty);
            CHECK(hr == S_OK, "xhr open 130MiB get hr=0x%08lx", (unsigned long)hr);
            hr = IHTMLXMLHttpRequest_send(xhr, vempty);
            CHECK(hr == S_OK, "SIB-ALIM-6 xhr GET 130MiB failed hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                VARIANT vbody; VariantInit(&vbody);
                hr = IHTMLXMLHttpRequest_get_responseBody(xhr, &vbody);
                const ULONG expect = 130u * 1024u * 1024u;
                CHECK(hr == S_OK && vbody.vt == (VT_ARRAY | VT_UI1) && vbody.parray &&
                      vbody.parray->rgsabound[0].cElements == expect,
                      "130MiB responseBody hr=0x%08lx len=%lu",
                      (unsigned long)hr, (unsigned long)(vbody.parray ? vbody.parray->rgsabound[0].cElements : 0));
                if (vbody.vt == (VT_ARRAY | VT_UI1) && vbody.parray && vbody.parray->pvData &&
                    vbody.parray->rgsabound[0].cElements == expect) {
                    const unsigned char *p = (const unsigned char *)vbody.parray->pvData;
                    CHECK(p[0] == 'A' && p[expect - 1] == 'A', "130MiB responseBody endpoints bad");
                }
                VariantClear(&vbody);
            }
            SysFreeString(u_big);
        }

        SysFreeString(u_up);
        SysFreeString(m_post);
        SysFreeString(m_get);
        IHTMLXMLHttpRequest_Release(xhr);
    }
    if (doc) IHTMLDocument2_Release(doc);

    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    WSACleanup();
}

/* =========================================================================
 * 3. SIB-ALIM-17: mshtml_dom.cpp & mshtml_text.h (>256 attrs, >16M BSTR, >2 MiB html)
 * ========================================================================= */
static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    /* 3a: >256 attributes on a single element (300 attrs) */
    {
        size_t cap = 16384;
        char *html = (char *)malloc(cap);
        size_t pos = (size_t)snprintf(html, cap, "<html><body><div id=\"t\"");
        for (int i = 0; i < 300; i++)
            pos += (size_t)snprintf(html + pos, cap - pos, " a%d=\"v%d\"", i, i);
        pos += (size_t)snprintf(html + pos, cap - pos, ">hi</div></body></html>");

        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, pos);
        void *p = GlobalLock(hg);
        memcpy(p, html, pos);
        GlobalUnlock(hg);
        free(html);

        IStream *stm = NULL;
        CreateStreamOnHGlobal(hg, TRUE, &stm);
        IPersistStreamInit *psi = NULL;
        hr = IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
        CHECK(hr == S_OK && psi != NULL, "QI IPersistStreamInit hr=0x%08lx", (unsigned long)hr);
        if (psi) {
            hr = IPersistStreamInit_Load(psi, stm);
            CHECK(hr == S_OK, "IPersistStreamInit::Load 300-attr html hr=0x%08lx", (unsigned long)hr);
            IPersistStreamInit_Release(psi);
        }
        IStream_Release(stm);

        IHTMLDocument3 *doc3 = NULL;
        hr = IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&doc3);
        CHECK(hr == S_OK && doc3 != NULL, "QI IHTMLDocument3 hr=0x%08lx", (unsigned long)hr);
        if (doc3) {
            BSTR id = SysAllocString(L"t");
            IHTMLElement *el = NULL;
            hr = IHTMLDocument3_getElementById(doc3, id, &el);
            SysFreeString(id);
            CHECK(hr == S_OK && el != NULL, "getElementById('t') hr=0x%08lx", (unsigned long)hr);
            if (el) {
                BSTR a299 = SysAllocString(L"a299");
                VARIANT v; VariantInit(&v);
                hr = IHTMLElement_getAttribute(el, a299, 0, &v);
                SysFreeString(a299);
                CHECK(hr == S_OK && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"v299") == 0,
                      "SIB-ALIM-17 attr #299 missing/wrong hr=0x%08lx vt=%u val=%ls",
                      (unsigned long)hr, (unsigned)v.vt, (v.vt == VT_BSTR && v.bstrVal) ? v.bstrVal : L"(null)");
                VariantClear(&v);

                /* 3a2 (R1 #4): >4096-WCHAR attribute name set/get/remove */
                {
                    const UINT nlen = 5000;
                    BSTR lname = SysAllocStringLen(NULL, nlen);
                    BSTR lval  = SysAllocString(L"long_attr_ok");
                    if (lname && lval) {
                        for (UINT i = 0; i < nlen; i++) lname[i] = L'k';
                        lname[nlen] = 0;
                        VARIANT sv; VariantInit(&sv); sv.vt = VT_BSTR; sv.bstrVal = lval;
                        hr = IHTMLElement_setAttribute(el, lname, sv, 0);
                        CHECK(hr == S_OK, "R1 #4 setAttribute 5000-WCHAR hr=0x%08lx", (unsigned long)hr);
                        VARIANT gv; VariantInit(&gv);
                        hr = IHTMLElement_getAttribute(el, lname, 0, &gv);
                        CHECK(hr == S_OK && gv.vt == VT_BSTR && gv.bstrVal && wcscmp(gv.bstrVal, L"long_attr_ok") == 0,
                              "R1 #4 getAttribute 5000-WCHAR hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)gv.vt);
                        VariantClear(&gv);
                        VARIANT_BOOL rem = VARIANT_FALSE;
                        hr = IHTMLElement_removeAttribute(el, lname, 0, &rem);
                        CHECK(hr == S_OK && rem == VARIANT_TRUE,
                              "R1 #4 removeAttribute 5000-WCHAR hr=0x%08lx rem=%d", (unsigned long)hr, (int)rem);
                    }
                    if (lname) SysFreeString(lname);
                    if (lval) SysFreeString(lval);
                }

                /* 3a3 (R1 #4): >512-WCHAR expando name via IDispatchEx + GetIDsOfNames + DeleteMemberByName */
                {
                    IDispatchEx *dex = NULL;
                    hr = IHTMLElement_QueryInterface(el, &IID_IDispatchEx, (void **)&dex);
                    CHECK(hr == S_OK && dex != NULL, "R1 #4 QI IDispatchEx hr=0x%08lx", (unsigned long)hr);
                    if (dex) {
                        const UINT elen = 1000;
                        BSTR ename = SysAllocStringLen(NULL, elen);
                        if (ename) {
                            for (UINT i = 0; i < elen; i++) ename[i] = L'e';
                            ename[elen] = 0;
                            DISPID id1 = -1, id2 = -1;
                            hr = IDispatchEx_GetDispID(dex, ename, fdexNameEnsure, &id1);
                            CHECK(hr == S_OK && id1 != -1, "R1 #4 GetDispID 1000-WCHAR hr=0x%08lx id=%ld", (unsigned long)hr, id1);
                            LPOLESTR arr[1] = { ename };
                            hr = IDispatchEx_GetIDsOfNames(dex, &IID_NULL, arr, 1, 0, &id2);
                            CHECK(hr == S_OK && id2 == id1, "R1 #4 GetIDsOfNames 1000-WCHAR hr=0x%08lx id2=%ld id1=%ld",
                                  (unsigned long)hr, id2, id1);
                            hr = IDispatchEx_DeleteMemberByName(dex, ename, 0);
                            CHECK(hr == S_OK, "R1 #4 DeleteMemberByName 1000-WCHAR hr=0x%08lx", (unsigned long)hr);
                            SysFreeString(ename);
                        }
                        IDispatchEx_Release(dex);
                    }
                }
                IHTMLElement_Release(el);
            }

            /* 3b: >16M WCHAR BSTR (17M WCHARs) via IHTMLDOMTextNode::put_data (mshtml_dom.cpp read_bstr_d) */
            BSTR init_txt = SysAllocString(L"a");
            IHTMLDOMNode *tn = NULL;
            hr = IHTMLDocument3_createTextNode(doc3, init_txt, &tn);
            SysFreeString(init_txt);
            CHECK(hr == S_OK && tn != NULL, "createTextNode('a') hr=0x%08lx", (unsigned long)hr);
            if (tn) {
                IHTMLDOMTextNode *tn2 = NULL;
                if (IHTMLDOMNode_QueryInterface(tn, &IID_IHTMLDOMTextNode, (void **)&tn2) == S_OK && tn2) {
                    const UINT nch = 17u * 1024u * 1024u;
                    BSTR big = SysAllocStringLen(NULL, nch);
                    CHECK(big != NULL, "SysAllocStringLen 17M for DOM failed");
                    if (big) {
                        for (UINT i = 0; i < nch; i++) big[i] = L'x';
                        big[nch] = 0;
                        hr = IHTMLDOMTextNode_put_data(tn2, big);
                        SysFreeString(big);
                        CHECK(hr == S_OK, "SIB-ALIM-17 IHTMLDOMTextNode::put_data 17M WCHARs hr=0x%08lx", (unsigned long)hr);
                        LONG len = 0;
                        hr = IHTMLDOMTextNode_get_length(tn2, &len);
                        CHECK(hr == S_OK && len == (LONG)nch, "17M text node length=%ld expected=%u", len, nch);
                    }
                    IHTMLDOMTextNode_Release(tn2);
                }
                IHTMLDOMNode_Release(tn);
            }
            IHTMLDocument3_Release(doc3);
        }
    }

    IHTMLDocument2_Release(doc);

    /* 3c (R1 #5): kMaxHtml > 2 MiB HTML text via WebBrowser document.write + IPersistStreamInit::Save */
    {
        IWebBrowser2 *wb = NULL;
        hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
        CHECK(hr == S_OK && wb != NULL, "CoCreateInstance CLSID_WebBrowser hr=0x%08lx", (unsigned long)hr);
        if (wb) {
            BSTR blank = SysAllocString(L"about:blank");
            VARIANT ve; VariantInit(&ve);
            IWebBrowser2_Navigate(wb, blank, &ve, &ve, &ve, &ve);
            SysFreeString(blank);
            IDispatch *dd = NULL;
            hr = IWebBrowser2_get_Document(wb, &dd);
            CHECK(hr == S_OK && dd != NULL, "WebBrowser::get_Document hr=0x%08lx", (unsigned long)hr);
            if (dd) {
                IHTMLDocument2 *wdoc = NULL;
                if (IDispatch_QueryInterface(dd, &IID_IHTMLDocument2, (void **)&wdoc) == S_OK && wdoc) {
                    IPersistStreamInit *psi = NULL;
                    if (IHTMLDocument2_QueryInterface(wdoc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
                        const ULONG plen = 2500000u; /* > 2 MiB old kMaxHtml */
                        const ULONG total = plen + 7;
                        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, total);
                        if (hg) {
                            char *p = (char *)GlobalLock(hg);
                            memcpy(p, "<p>", 3);
                            memset(p + 3, 'H', plen);
                            memcpy(p + 3 + plen, "</p>", 4);
                            GlobalUnlock(hg);
                            IStream *inStm = NULL;
                            if (CreateStreamOnHGlobal(hg, TRUE, &inStm) == S_OK && inStm) {
                                hr = IPersistStreamInit_Load(psi, inStm);
                                CHECK(hr == S_OK, "WebBrowser Load 2.5MiB hr=0x%08lx", (unsigned long)hr);
                                IStream_Release(inStm);
                            } else {
                                GlobalFree(hg);
                            }
                        }
                        IStream *outStm = NULL;
                        if (CreateStreamOnHGlobal(NULL, TRUE, &outStm) == S_OK && outStm) {
                            hr = IPersistStreamInit_Save(psi, outStm, FALSE);
                            STATSTG st; memset(&st, 0, sizeof(st));
                            IStream_Stat(outStm, &st, STATFLAG_NONAME);
                            CHECK(hr == S_OK && st.cbSize.QuadPart >= (ULONGLONG)2500000u,
                                  "R1 #5 kMaxHtml 2.5MiB WebBrowser save hr=0x%08lx size=%llu",
                                  (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart);
                            IStream_Release(outStm);
                        }
                        IPersistStreamInit_Release(psi);
                    }
                    IHTMLDocument2_Release(wdoc);
                }
                IDispatch_Release(dd);
            }
            IWebBrowser2_Release(wb);
        }
    }
}

/* =========================================================================
 * 4. SIB-ALIM-17: msxml.cpp (>128 MiB IStream, SAFEARRAY, DocStream, File)
 * ========================================================================= */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG refs;
    uint64_t pos;
    uint64_t total; /* 3 ("<r>") + payload + 4 ("</r>") */
} BigXmlStream;

static HRESULT WINAPI bxs_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bxs_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((BigXmlStream *)s)->refs); }
static ULONG WINAPI bxs_release(IStream *s)
{
    ULONG r = (ULONG)InterlockedDecrement(&((BigXmlStream *)s)->refs);
    if (!r) free(s);
    return r;
}
static HRESULT WINAPI bxs_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    BigXmlStream *b = (BigXmlStream *)s;
    if (pcbRead) *pcbRead = 0;
    if (b->pos >= b->total) return S_FALSE;
    uint64_t avail = b->total - b->pos;
    ULONG take = (ULONG)(cb < avail ? cb : avail);
    char *dst = (char *)pv;
    for (ULONG i = 0; i < take; ) {
        uint64_t p = b->pos + i;
        if (p < 3) {
            static const char pre[3] = "<r>";
            dst[i++] = pre[p];
        } else if (p < b->total - 4) {
            uint64_t run = (b->total - 4) - p;
            ULONG n = (ULONG)(take - i < run ? take - i : run);
            memset(dst + i, 'X', n);
            i += n;
        } else {
            static const char suf[4] = "</r>";
            dst[i++] = suf[p - (b->total - 4)];
        }
    }
    b->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI bxs_write(IStream *s, const void *pv, ULONG cb, ULONG *pw) { (void)s; (void)pv; (void)cb; (void)pw; return E_NOTIMPL; }
static HRESULT WINAPI bxs_seek(IStream *s, LARGE_INTEGER move, DWORD orig, ULARGE_INTEGER *np)
{
    BigXmlStream *b = (BigXmlStream *)s;
    int64_t base = orig == STREAM_SEEK_SET ? 0 : orig == STREAM_SEEK_CUR ? (int64_t)b->pos : (int64_t)b->total;
    int64_t dst = base + move.QuadPart;
    if (dst < 0) return STG_E_INVALIDFUNCTION;
    b->pos = (uint64_t)dst;
    if (np) np->QuadPart = b->pos;
    return S_OK;
}
static HRESULT WINAPI bxs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI bxs_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bxs_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI bxs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bxs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bxs_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bxs_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = ((BigXmlStream *)s)->total;
    return S_OK;
}
static HRESULT WINAPI bxs_clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_bxs_vtbl = {
    bxs_qi, bxs_addref, bxs_release, bxs_read, bxs_write, bxs_seek,
    bxs_setsize, bxs_copyto, bxs_commit, bxs_revert, bxs_lock, bxs_unlock, bxs_stat, bxs_clone
};

static int check_msxml_root_r(IXMLDOMDocument2 *doc, const char *label)
{
    IXMLDOMElement *el = NULL;
    HRESULT hr = IXMLDOMDocument2_get_documentElement(doc, &el);
    CHECK(hr == S_OK && el != NULL, "%s get_documentElement hr=0x%08lx", label, (unsigned long)hr);
    if (!el) return 0;
    BSTR tag = NULL;
    hr = IXMLDOMElement_get_tagName(el, &tag);
    CHECK(hr == S_OK && tag && wcscmp(tag, L"r") == 0, "%s tagName='%ls'", label, tag ? tag : L"(null)");
    if (tag) SysFreeString(tag);
    IXMLDOMElement_Release(el);
    return 1;
}

static void test_msxml_caps(void)
{
    const ULONG big_xml_len = 129u * 1024u * 1024u; /* > 128 MiB */

    /* 4a: IXMLDOMDocument2::load from >128 MiB IStream */
    {
        IXMLDOMDocument2 *doc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IXMLDOMDocument2, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 hr=0x%08lx", (unsigned long)hr);
        if (doc) {
            BigXmlStream *bs = (BigXmlStream *)calloc(1, sizeof(BigXmlStream));
            bs->lpVtbl = &g_bxs_vtbl;
            bs->refs = 1;
            bs->total = big_xml_len;
            VARIANT src; VariantInit(&src); src.vt = VT_UNKNOWN; src.punkVal = (IUnknown *)bs;
            VARIANT_BOOL ok = VARIANT_FALSE;
            hr = IXMLDOMDocument2_load(doc, src, &ok);
            CHECK(hr == S_OK && ok == VARIANT_TRUE,
                  "SIB-ALIM-17 msxml load 129MiB IStream hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
            if (hr == S_OK && ok == VARIANT_TRUE) check_msxml_root_r(doc, "msxml_istream_129m");
            IStream_Release((IStream *)bs);
            IXMLDOMDocument2_Release(doc);
        }
    }

    /* 4b: IXMLDOMDocument2::load from >128 MiB VT_ARRAY|VT_UI1 SAFEARRAY */
    {
        IXMLDOMDocument2 *doc = NULL;
        if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                             &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc) {
            SAFEARRAYBOUND b = { big_xml_len, 0 };
            SAFEARRAY *arr = SafeArrayCreate(VT_UI1, 1, &b);
            CHECK(arr != NULL, "SafeArrayCreate 129MiB failed");
            if (arr) {
                char *p = (char *)arr->pvData;
                memcpy(p, "<r>", 3);
                memset(p + 3, 'X', big_xml_len - 7);
                memcpy(p + big_xml_len - 4, "</r>", 4);
                VARIANT src; VariantInit(&src); src.vt = VT_ARRAY | VT_UI1; src.parray = arr;
                VARIANT_BOOL ok = VARIANT_FALSE;
                HRESULT hr = IXMLDOMDocument2_load(doc, src, &ok);
                CHECK(hr == S_OK && ok == VARIANT_TRUE,
                      "SIB-ALIM-17 msxml load 129MiB SAFEARRAY hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
                if (hr == S_OK && ok == VARIANT_TRUE) check_msxml_root_r(doc, "msxml_sa_129m");
                SafeArrayDestroy(arr);
            }
            IXMLDOMDocument2_Release(doc);
        }
    }

    /* 4c: DocStream::Write > 128 MiB (QI DOMDocument60 for IStream) */
    {
        IXMLDOMDocument2 *doc = NULL;
        if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                             &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc) {
            IStream *dstm = NULL;
            HRESULT hr = IXMLDOMDocument2_QueryInterface(doc, &IID_IStream, (void **)&dstm);
            CHECK(hr == S_OK && dstm != NULL, "msxml QI IStream hr=0x%08lx", (unsigned long)hr);
            if (dstm) {
                char *chunk = (char *)malloc(65536);
                memset(chunk, 'X', 65536);
                ULONG wr = 0;
                hr = IStream_Write(dstm, "<r>", 3, &wr);
                ULONG left = big_xml_len - 7;
                while (SUCCEEDED(hr) && left > 0) {
                    ULONG take = left > 65536 ? 65536 : left;
                    hr = IStream_Write(dstm, chunk, take, &wr);
                    left -= take;
                }
                if (SUCCEEDED(hr)) hr = IStream_Write(dstm, "</r>", 4, &wr);
                free(chunk);
                CHECK(hr == S_OK, "SIB-ALIM-17 msxml DocStream::Write 129MiB hr=0x%08lx", (unsigned long)hr);
                IStream_Release(dstm);
                if (SUCCEEDED(hr)) check_msxml_root_r(doc, "msxml_docstream_129m");
            }
            IXMLDOMDocument2_Release(doc);
        }
    }

    /* 4d: IXMLDOMDocument2::load from >128 MiB file on disk */
    {
        WCHAR dir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        swprintf(path, MAX_PATH, L"%lsalim_msxml_129m_%lu.xml", dir, (unsigned long)GetCurrentProcessId());
        HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileW temp xml failed");
        if (fh != INVALID_HANDLE_VALUE) {
            char *chunk = (char *)malloc(65536);
            memset(chunk, 'X', 65536);
            DWORD wr = 0;
            WriteFile(fh, "<r>", 3, &wr, NULL);
            ULONG left = big_xml_len - 7;
            while (left > 0) {
                DWORD take = left > 65536 ? 65536 : left;
                WriteFile(fh, chunk, take, &wr, NULL);
                left -= take;
            }
            WriteFile(fh, "</r>", 4, &wr, NULL);
            free(chunk);
            CloseHandle(fh);

            IXMLDOMDocument2 *doc = NULL;
            if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                 &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc) {
                BSTR bpath = SysAllocString(path);
                VARIANT src; VariantInit(&src); src.vt = VT_BSTR; src.bstrVal = bpath;
                VARIANT_BOOL ok = VARIANT_FALSE;
                HRESULT hr = IXMLDOMDocument2_load(doc, src, &ok);
                CHECK(hr == S_OK && ok == VARIANT_TRUE,
                      "SIB-ALIM-17 msxml load 129MiB file hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
                if (hr == S_OK && ok == VARIANT_TRUE) check_msxml_root_r(doc, "msxml_file_129m");
                SysFreeString(bpath);
                IXMLDOMDocument2_Release(doc);
            }
            DeleteFileW(path);
        }
    }

    /* 4e (R1 #3): SchemaCache::add + getSchema with >65536-WCHAR namespace URI */
    {
        IXMLDOMSchemaCollection2 *sc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IXMLDOMSchemaCollection2, (void **)&sc);
        CHECK(hr == S_OK && sc != NULL, "CoCreateInstance XMLSchemaCache60 hr=0x%08lx", (unsigned long)hr);
        if (sc) {
            const UINT nlen = 70000u;
            BSTR bigNs = SysAllocStringLen(NULL, nlen);
            CHECK(bigNs != NULL, "SysAllocStringLen 70k ns failed");
            if (bigNs) {
                memcpy(bigNs, L"urn:x:", 6 * sizeof(WCHAR));
                for (UINT i = 6; i < nlen; i++) bigNs[i] = L'n';
                bigNs[nlen] = 0;

                /* Build a tiny XSD doc whose targetNamespace matches bigNs */
                const size_t xsd_cap = nlen + 256;
                WCHAR *xsd = (WCHAR *)malloc(xsd_cap * sizeof(WCHAR));
                if (xsd) {
                    const WCHAR *p1 = L"<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"";
                    const WCHAR *p2 = L"\"><xs:element name=\"root\" type=\"xs:string\"/></xs:schema>";
                    size_t l1 = wcslen(p1), l2 = wcslen(p2);
                    memcpy(xsd, p1, l1 * sizeof(WCHAR));
                    memcpy(xsd + l1, bigNs, nlen * sizeof(WCHAR));
                    memcpy(xsd + l1 + nlen, p2, (l2 + 1) * sizeof(WCHAR));

                    IXMLDOMDocument2 *sdoc = NULL;
                    if (CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                         &IID_IXMLDOMDocument2, (void **)&sdoc) == S_OK && sdoc) {
                        BSTR bxsd = SysAllocString(xsd);
                        VARIANT_BOOL ok = VARIANT_FALSE;
                        hr = IXMLDOMDocument2_loadXML(sdoc, bxsd, &ok);
                        SysFreeString(bxsd);
                        CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML 70k-ns XSD hr=0x%08lx ok=%d", (unsigned long)hr, (int)ok);
                        if (hr == S_OK && ok == VARIANT_TRUE) {
                            VARIANT vdoc; VariantInit(&vdoc); vdoc.vt = VT_UNKNOWN; vdoc.punkVal = (IUnknown *)sdoc;
                            hr = IXMLDOMSchemaCollection2_add(sc, bigNs, vdoc);
                            CHECK(hr == S_OK, "R1 #3 SchemaCache::add 70k-ns hr=0x%08lx", (unsigned long)hr);
                            ISchema *som = NULL;
                            hr = IXMLDOMSchemaCollection2_getSchema(sc, bigNs, &som);
                            CHECK(hr == S_OK && som != NULL, "R1 #3 SchemaCache::getSchema 70k-ns hr=0x%08lx som=%p",
                                  (unsigned long)hr, (void *)som);
                            if (som) ISchema_Release(som);
                        }
                        IXMLDOMDocument2_Release(sdoc);
                    }
                    free(xsd);
                }
                SysFreeString(bigNs);
            }
            IXMLDOMSchemaCollection2_Release(sc);
        }
    }
}

/* =========================================================================
 * 5. SIB-ALIM-17: webservices.cpp & webservices_xml.cpp
 * ========================================================================= */
typedef struct {
    size_t pos;
    size_t total;
} WsStreamCtx;

static HRESULT CALLBACK ws_xml_read_cb(void *state, void *bytes, ULONG maxSize, ULONG *actualSize,
                                       const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ac; (void)err;
    WsStreamCtx *c = (WsStreamCtx *)state;
    if (c->pos >= c->total) { *actualSize = 0; return S_OK; }
    size_t avail = c->total - c->pos;
    ULONG take = (ULONG)(maxSize < avail ? maxSize : avail);
    char *dst = (char *)bytes;
    for (ULONG i = 0; i < take; ) {
        size_t p = c->pos + i;
        if (p < 3) {
            static const char pre[3] = "<r>";
            dst[i++] = pre[p];
        } else if (p < c->total - 4) {
            size_t run = (c->total - 4) - p;
            ULONG n = (ULONG)(take - i < run ? take - i : run);
            memset(dst + i, 'A', n);
            i += n;
        } else {
            static const char suf[4] = "</r>";
            dst[i++] = suf[p - (c->total - 4)];
        }
    }
    c->pos += take;
    *actualSize = take;
    return S_OK;
}

static HRESULT CALLBACK ws_pull_cb(void *state, void *buffer, ULONG maxSize, ULONG *actualSize,
                                   const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ac; (void)err;
    WsStreamCtx *c = (WsStreamCtx *)state;
    if (c->pos >= c->total) { *actualSize = 0; return S_OK; }
    size_t avail = c->total - c->pos;
    ULONG take = (ULONG)(maxSize < avail ? maxSize : avail);
    memset(buffer, 0x5A, take);
    c->pos += take;
    *actualSize = take;
    return S_OK;
}

static HRESULT CALLBACK ws_push_cb(void *state, WS_WRITE_CALLBACK writeCb, void *writeState,
                                   const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ac;
    size_t total = *(const size_t *)state;
    BYTE *chunk = (BYTE *)malloc(65536);
    if (!chunk) return E_OUTOFMEMORY;
    memset(chunk, 0x3C, 65536);
    size_t sent = 0;
    HRESULT hr = S_OK;
    while (sent < total) {
        ULONG take = (ULONG)(total - sent > 65536 ? 65536 : total - sent);
        WS_BYTES b = { take, chunk };
        hr = writeCb(writeState, &b, 1, NULL, err);
        if (FAILED(hr)) break;
        sent += take;
    }
    free(chunk);
    return hr;
}

typedef struct {
    ULONG count;
    void *items;
} WsRepStruct;

static jmp_buf g_ws_rep_jmp;
static volatile int g_ws_rep_calls = 0;

typedef HRESULT (WINAPI *WS_READ_TYPE_CALLBACK_)(WS_XML_READER *, WS_TYPE_MAPPING, const void *, WS_HEAP *, void *, ULONG, WS_ERROR *);
typedef struct {
    ULONG size;
    ULONG alignment;
    WS_READ_TYPE_CALLBACK_ readCallback;
    void *writeCallback;
    void *descriptionData;
    void *isDefaultValueCallback;
} WS_CUSTOM_TYPE_DESCRIPTION_;

static HRESULT WINAPI ws_rep_unwind_read_cb(WS_XML_READER *reader, WS_TYPE_MAPPING tm,
                                            const void *desc, WS_HEAP *heap, void *value,
                                            ULONG valueSize, WS_ERROR *err)
{
    (void)tm; (void)desc; (void)heap; (void)err;
    int c = ++g_ws_rep_calls;
    if (c == 1) {
        memset(value, 0x55, valueSize);
        return S_OK;
    }
    longjmp(g_ws_rep_jmp, 1);
    return S_OK;
}

static HRESULT run_ws_repeat(SIZE_T heapSz, ULONG itemSz, ULONG *outCnt)
{
    WS_HEAP *heap = NULL;
    WS_XML_READER *reader = NULL;
    HRESULT hr = WsCreateHeap(heapSz, 0, NULL, 0, &heap, NULL);
    if (FAILED(hr)) return hr;
    hr = WsCreateReader(NULL, 0, &reader, NULL);
    if (FAILED(hr)) { WsFreeHeap(heap); return hr; }

    const char *xml = "<root><item/><item/></root>";
    WS_XML_READER_TEXT_ENCODING enc;
    memset(&enc, 0, sizeof(enc));
    enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    enc.charSet = WS_CHARSET_UTF8;

    WS_XML_READER_BUFFER_INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    inp.encodedData = (void *)xml;
    inp.encodedDataSize = (ULONG)strlen(xml);

    hr = WsSetInput(reader, &enc.encoding, &inp.input, NULL, 0, NULL);
    if (SUCCEEDED(hr)) {
        WS_XML_STRING rootLoc = WS_XML_STRING_VALUE("root");
        WS_XML_STRING itemLoc = WS_XML_STRING_VALUE("item");
        WS_XML_STRING emptyNs = WS_XML_STRING_VALUE("");

        WS_STRUCT_DESCRIPTION itemDesc;
        memset(&itemDesc, 0, sizeof(itemDesc));
        itemDesc.size = itemSz;
        itemDesc.alignment = 1;

        WS_FIELD_DESCRIPTION f;
        memset(&f, 0, sizeof(f));
        f.mapping = WS_REPEATING_ELEMENT_FIELD_MAPPING;
        f.type = WS_STRUCT_TYPE;
        f.typeDescription = &itemDesc;
        f.offset = (ULONG)offsetof(WsRepStruct, items);
        f.itemLocalName = &itemLoc;
        f.itemNs = &emptyNs;
        f.countOffset = (ULONG)offsetof(WsRepStruct, count);

        WS_FIELD_DESCRIPTION *fields[1] = { &f };
        WS_STRUCT_DESCRIPTION rootDesc;
        memset(&rootDesc, 0, sizeof(rootDesc));
        rootDesc.size = sizeof(WsRepStruct);
        rootDesc.alignment = sizeof(void *);
        rootDesc.fields = fields;
        rootDesc.fieldCount = 1;

        WS_ELEMENT_DESCRIPTION elemDesc;
        memset(&elemDesc, 0, sizeof(elemDesc));
        elemDesc.elementLocalName = &rootLoc;
        elemDesc.elementNs = &emptyNs;
        elemDesc.type = WS_STRUCT_TYPE;
        elemDesc.typeDescription = &rootDesc;

        WsRepStruct out;
        memset(&out, 0, sizeof(out));
        hr = WsReadElement(reader, &elemDesc, WS_READ_REQUIRED_VALUE, heap, &out, sizeof(out), NULL);
        if (SUCCEEDED(hr) && outCnt) *outCnt = out.count;
    }
    WsFreeReader(reader);
    WsFreeHeap(heap);
    return hr;
}

static void test_webservices_caps(void)
{
    /* 5a: webservices.cpp WsCombineUrl with >4 MiB decoded URL temp heap */
    {
        /* A ~2.5M WCHAR query string (~5 MiB UTF-16) overflows the old 4 MiB url_temp_heap_size cap */
        const ULONG qlen = 2500000u;
        const WCHAR *pre = L"http://example.com/p?q=";
        const ULONG plen = (ULONG)wcslen(pre);
        WCHAR *big_url = (WCHAR *)malloc((size_t)(plen + qlen + 1) * sizeof(WCHAR));
        CHECK(big_url != NULL, "malloc big_url failed");
        if (big_url) {
            memcpy(big_url, pre, plen * sizeof(WCHAR));
            for (ULONG i = 0; i < qlen; i++) big_url[plen + i] = L'a';
            big_url[plen + qlen] = 0;
            WS_STRING base = { 18, (WCHAR *)L"http://example.com" };
            WS_STRING ref  = { plen + qlen, big_url };
            WS_STRING out  = { 0, NULL };
            WS_HEAP *heap = NULL;
            HRESULT hr = WsCreateHeap(32u * 1024u * 1024u, 0, NULL, 0, &heap, NULL);
            CHECK(hr == S_OK && heap != NULL, "WsCreateHeap 32MiB hr=0x%08lx", (unsigned long)hr);
            if (heap) {
                hr = WsCombineUrl(&base, &ref, 0, heap, &out, NULL);
                CHECK(hr == S_OK && out.length == plen + qlen,
                      "SIB-ALIM-17 WsCombineUrl 2.5M-char URL hr=0x%08lx len=%lu",
                      (unsigned long)hr, (unsigned long)out.length);
                WsFreeHeap(heap);
            }
            free(big_url);
        }
    }

    const ULONG big65 = 65u * 1024u * 1024u;

    /* 5b: WsSetInput buffer > 64 MiB (65 MiB) */
    {
        char *xml = (char *)malloc(big65);
        CHECK(xml != NULL, "malloc 65MiB xml failed");
        if (xml) {
            memcpy(xml, "<r>", 3);
            memset(xml + 3, 'A', big65 - 7);
            memcpy(xml + big65 - 4, "</r>", 4);
            WS_XML_READER *r = NULL;
            HRESULT hr = WsCreateReader(NULL, 0, &r, NULL);
            if (SUCCEEDED(hr)) {
                WS_XML_READER_TEXT_ENCODING enc;
                memset(&enc, 0, sizeof(enc));
                enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
                enc.charSet = WS_CHARSET_UTF8;
                WS_XML_READER_BUFFER_INPUT inp;
                memset(&inp, 0, sizeof(inp));
                inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
                inp.encodedData = xml;
                inp.encodedDataSize = big65;
                hr = WsSetInput(r, &enc.encoding, &inp.input, NULL, 0, NULL);
                CHECK(hr == S_OK, "SIB-ALIM-17 WsSetInput buffer 65MiB hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    hr = WsReadNode(r, NULL);
                    CHECK(hr == S_OK, "WsReadNode 65MiB buffer hr=0x%08lx", (unsigned long)hr);
                }
                WsFreeReader(r);
            }
            free(xml);
        }
    }

    /* 5c: WsSetInput stream > 64 MiB (65 MiB) */
    {
        WS_XML_READER *r = NULL;
        HRESULT hr = WsCreateReader(NULL, 0, &r, NULL);
        if (SUCCEEDED(hr)) {
            WS_XML_READER_TEXT_ENCODING enc;
            memset(&enc, 0, sizeof(enc));
            enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
            enc.charSet = WS_CHARSET_UTF8;
            WsStreamCtx sctx = { 0, big65 };
            WS_XML_READER_STREAM_INPUT sinp;
            memset(&sinp, 0, sizeof(sinp));
            sinp.input.inputType = WS_XML_READER_INPUT_TYPE_STREAM;
            sinp.readCallback = ws_xml_read_cb;
            sinp.readCallbackState = &sctx;
            hr = WsSetInput(r, &enc.encoding, &sinp.input, NULL, 0, NULL);
            if (SUCCEEDED(hr)) hr = WsFillReader(r, big65, NULL, NULL);
            if (SUCCEEDED(hr)) hr = WsReadNode(r, NULL);
            CHECK(hr == S_OK, "SIB-ALIM-17 WsSetInput stream 65MiB hr=0x%08lx", (unsigned long)hr);
            WsFreeReader(r);
        }
    }

    /* 5d: WsXmlWriter default maxOut > 64 MiB (65 MiB) */
    {
        WS_XML_WRITER *w = NULL;
        HRESULT hr = WsCreateWriter(NULL, 0, &w, NULL);
        if (SUCCEEDED(hr)) {
            WS_XML_WRITER_TEXT_ENCODING enc;
            memset(&enc, 0, sizeof(enc));
            enc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
            enc.charSet = WS_CHARSET_UTF8;
            WS_XML_WRITER_BUFFER_OUTPUT outp;
            memset(&outp, 0, sizeof(outp));
            outp.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
            ULONG maxBuf = 100u * 1024u * 1024u;
            WS_XML_WRITER_PROPERTY wprop = { WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &maxBuf, sizeof(maxBuf) };
            hr = WsSetOutput(w, &enc.encoding, &outp.output, &wprop, 1, NULL);
            WS_XML_STRING loc = WS_XML_STRING_VALUE("r");
            WS_XML_STRING ns  = WS_XML_STRING_VALUE("");
            if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, NULL, &loc, &ns, NULL);
            BYTE *payload = (BYTE *)malloc(big65);
            if (payload) {
                memset(payload, 'A', big65);
                if (SUCCEEDED(hr)) hr = WsWriteCharsUtf8(w, payload, big65, NULL);
                free(payload);
            }
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, NULL);
            WS_BYTES wb = { 0, NULL };
            if (SUCCEEDED(hr)) hr = WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &wb, sizeof(wb), NULL);
            CHECK(hr == S_OK && wb.length > big65,
                  "SIB-ALIM-17 WsXmlWriter 65MiB hr=0x%08lx len=%lu", (unsigned long)hr, (unsigned long)wb.length);
            WsFreeWriter(w);
        }
    }

    /* 5e: WsPullBytes & WsPushBytes > 64 MiB (65 MiB) */
    {
        typedef HRESULT (CALLBACK *pull_cb_t)(void *, void *, ULONG, ULONG *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
        typedef HRESULT (CALLBACK *push_cb_t)(void *, WS_WRITE_CALLBACK, void *, const WS_ASYNC_CONTEXT *, WS_ERROR *);
        typedef HRESULT (WINAPI *pull_fn)(WS_XML_WRITER *, pull_cb_t, void *, WS_ERROR *);
        typedef HRESULT (WINAPI *push_fn)(WS_XML_WRITER *, push_cb_t, void *, WS_ERROR *);
        HMODULE wsm = GetModuleHandleA("webservices.dll");
        pull_fn pWsPullBytes = wsm ? (pull_fn)(void *)GetProcAddress(wsm, "WsPullBytes") : NULL;
        push_fn pWsPushBytes = wsm ? (push_fn)(void *)GetProcAddress(wsm, "WsPushBytes") : NULL;
        CHECK(pWsPullBytes && pWsPushBytes, "GetProcAddress WsPullBytes/WsPushBytes");
        WS_XML_WRITER *w = NULL;
        if (pWsPullBytes && pWsPushBytes && WsCreateWriter(NULL, 0, &w, NULL) == S_OK) {
            WS_XML_WRITER_TEXT_ENCODING enc;
            memset(&enc, 0, sizeof(enc));
            enc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
            enc.charSet = WS_CHARSET_UTF8;
            WS_XML_WRITER_BUFFER_OUTPUT outp;
            memset(&outp, 0, sizeof(outp));
            outp.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
            WS_XML_STRING loc = WS_XML_STRING_VALUE("b");
            WS_XML_STRING ns  = WS_XML_STRING_VALUE("");

            HRESULT hr = WsSetOutput(w, &enc.encoding, &outp.output, NULL, 0, NULL);
            if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, NULL, &loc, &ns, NULL);
            WsStreamCtx pctx = { 0, big65 };
            if (SUCCEEDED(hr)) hr = pWsPullBytes(w, ws_pull_cb, &pctx, NULL);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, NULL);
            CHECK(hr == S_OK, "SIB-ALIM-17 WsPullBytes 65MiB hr=0x%08lx", (unsigned long)hr);

            ULONG maxBuf = 100u * 1024u * 1024u;
            WS_XML_WRITER_PROPERTY wprop = { WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &maxBuf, sizeof(maxBuf) };
            hr = WsSetOutput(w, &enc.encoding, &outp.output, &wprop, 1, NULL);
            if (SUCCEEDED(hr)) hr = WsWriteStartElement(w, NULL, &loc, &ns, NULL);
            size_t pushSz = big65;
            if (SUCCEEDED(hr)) hr = pWsPushBytes(w, ws_push_cb, &pushSz, NULL);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(w, NULL);
            CHECK(hr == S_OK, "SIB-ALIM-17 WsPushBytes 65MiB hr=0x%08lx", (unsigned long)hr);
            WsFreeWriter(w);
        }
    }

    /* 5f: Repeating element >64 MiB on large WS_HEAP succeeds, small WS_HEAP returns WS_E_QUOTA_EXCEEDED */
    {
        ULONG cnt = 0;
        HRESULT hr = run_ws_repeat(100u * 1024u * 1024u, 36u * 1024u * 1024u, &cnt);
        CHECK(hr == S_OK && cnt == 2,
              "SIB-ALIM-17 repeating elem 72MiB on 100MiB heap hr=0x%08lx cnt=%lu",
              (unsigned long)hr, (unsigned long)cnt);
        cnt = 0;
        hr = run_ws_repeat(1024u * 1024u, 36u * 1024u * 1024u, &cnt);
        CHECK(hr == WS_E_QUOTA_EXCEEDED,
              "repeating elem 72MiB on 1MiB heap expected WS_E_QUOTA_EXCEEDED, got 0x%08lx",
              (unsigned long)hr);

        /* 5f2 (R1 #2): Repeating element unwind via WS_CUSTOM_TYPE longjmp must NOT leak items/tmp */
        {
            const ULONG itemSz = 4u * 1024u * 1024u;
            WS_HEAP *heap = NULL;
            WS_XML_READER *reader = NULL;
            if (WsCreateHeap(64u * 1024u * 1024u, 0, NULL, 0, &heap, NULL) == S_OK &&
                WsCreateReader(NULL, 0, &reader, NULL) == S_OK) {
                const char *xml = "<root><item/><item/></root>";
                WS_XML_READER_TEXT_ENCODING enc;
                memset(&enc, 0, sizeof(enc));
                enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
                enc.charSet = WS_CHARSET_UTF8;
                WS_XML_READER_BUFFER_INPUT inp;
                memset(&inp, 0, sizeof(inp));
                inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
                inp.encodedData = (void *)xml;
                inp.encodedDataSize = (ULONG)strlen(xml);

                WS_XML_STRING rootLoc = WS_XML_STRING_VALUE("root");
                WS_XML_STRING itemLoc = WS_XML_STRING_VALUE("item");
                WS_XML_STRING emptyNs = WS_XML_STRING_VALUE("");
                WS_CUSTOM_TYPE_DESCRIPTION_ ctd;
                memset(&ctd, 0, sizeof(ctd));
                ctd.size = itemSz;
                ctd.alignment = 1;
                ctd.readCallback = ws_rep_unwind_read_cb;

                WS_FIELD_DESCRIPTION f;
                memset(&f, 0, sizeof(f));
                f.mapping = WS_REPEATING_ELEMENT_FIELD_MAPPING;
                f.type = WS_CUSTOM_TYPE;
                f.typeDescription = &ctd;
                f.offset = (ULONG)offsetof(WsRepStruct, items);
                f.itemLocalName = &itemLoc;
                f.itemNs = &emptyNs;
                f.countOffset = (ULONG)offsetof(WsRepStruct, count);
                WS_FIELD_DESCRIPTION *fields[1] = { &f };
                WS_STRUCT_DESCRIPTION rootDesc;
                memset(&rootDesc, 0, sizeof(rootDesc));
                rootDesc.size = sizeof(WsRepStruct);
                rootDesc.alignment = sizeof(void *);
                rootDesc.fields = fields;
                rootDesc.fieldCount = 1;
                WS_ELEMENT_DESCRIPTION ed;
                memset(&ed, 0, sizeof(ed));
                ed.elementLocalName = &rootLoc;
                ed.elementNs = &emptyNs;
                ed.type = WS_STRUCT_TYPE;
                ed.typeDescription = &rootDesc;

                PROCESS_MEMORY_COUNTERS pmc0, pmc1;
                memset(&pmc0, 0, sizeof(pmc0));
                memset(&pmc1, 0, sizeof(pmc1));
                GetProcessMemoryInfo(GetCurrentProcess(), &pmc0, sizeof(pmc0));
                volatile int unwound = 0;
                for (volatile int it = 0; it < 25; it++) {
                    WsSetInput(reader, &enc.encoding, &inp.input, NULL, 0, NULL);
                    g_ws_rep_calls = 0;
                    WsRepStruct out;
                    memset(&out, 0, sizeof(out));
                    if (setjmp(g_ws_rep_jmp) == 0) {
                        WsReadElement(reader, &ed, WS_READ_REQUIRED_VALUE, heap, &out, sizeof(out), NULL);
                        CHECK(0, "R1 #2 repeating WS_CUSTOM_TYPE should have unwound");
                    } else {
                        unwound++;
                    }
                    WsResetHeap(heap, NULL);
                }
                GetProcessMemoryInfo(GetCurrentProcess(), &pmc1, sizeof(pmc1));
                SIZE_T delta = pmc1.WorkingSetSize > pmc0.WorkingSetSize ? pmc1.WorkingSetSize - pmc0.WorkingSetSize : 0;
                CHECK(unwound == 25, "R1 #2 expected 25 unwinds, got %d", unwound);
                CHECK(delta < 64u * 1024u * 1024u,
                      "R1 #2 repeating element unwind leaked RSS delta=%lu MiB (25 x 8 MiB would be ~200 MiB)",
                      (unsigned long)(delta >> 20));
            }
            if (reader) WsFreeReader(reader);
            if (heap) WsFreeHeap(heap);
        }
    }

    /* 5g: Binary XML resolve_dict_id >64 MiB valid string succeeds, embedded-NUL element/attr rejected */
    {
        static const BYTE bin_id0[] = { 0x42, 0x00, 0x01 };
        BYTE *validName = (BYTE *)malloc(big65);
        CHECK(validName != NULL, "malloc 65MiB dict name failed");
        if (validName) {
            memset(validName, 'a', big65);
            WS_XML_STRING vs = { big65, validName, NULL, 0 };
            WS_XML_DICTIONARY dict;
            memset(&dict, 0, sizeof(dict));
            dict.strings = &vs;
            dict.stringCount = 1;
            WS_XML_READER *r = NULL;
            if (WsCreateReader(NULL, 0, &r, NULL) == S_OK) {
                WS_XML_READER_BINARY_ENCODING enc;
                memset(&enc, 0, sizeof(enc));
                enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
                enc.staticDictionary = &dict;
                WS_XML_READER_BUFFER_INPUT inp;
                memset(&inp, 0, sizeof(inp));
                inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
                inp.encodedData = (void *)bin_id0;
                inp.encodedDataSize = sizeof(bin_id0);
                HRESULT hr = WsSetInput(r, &enc.encoding, &inp.input, NULL, 0, NULL);
                if (SUCCEEDED(hr)) hr = WsReadNode(r, NULL);
                CHECK(hr == S_OK, "SIB-ALIM-17 binary XML 65MiB valid dict string hr=0x%08lx", (unsigned long)hr);
                WsFreeReader(r);
            }
            free(validName);
        }

        /* R1 #5: Embedded-NUL dict element name & attribute name rejected with WS_E_INVALID_FORMAT */
        {
            static const BYTE nulElemName[] = { 'a', 0x00, 'b' };
            WS_XML_STRING ns = { sizeof(nulElemName), (BYTE *)nulElemName, NULL, 0 };
            WS_XML_DICTIONARY dict;
            memset(&dict, 0, sizeof(dict));
            dict.strings = &ns;
            dict.stringCount = 1;
            WS_XML_READER *r = NULL;
            if (WsCreateReader(NULL, 0, &r, NULL) == S_OK) {
                WS_XML_READER_BINARY_ENCODING enc;
                memset(&enc, 0, sizeof(enc));
                enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
                enc.staticDictionary = &dict;
                WS_XML_READER_BUFFER_INPUT inp;
                memset(&inp, 0, sizeof(inp));
                inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
                inp.encodedData = (void *)bin_id0;
                inp.encodedDataSize = sizeof(bin_id0);
                HRESULT hr = WsSetInput(r, &enc.encoding, &inp.input, NULL, 0, NULL);
                if (SUCCEEDED(hr)) hr = WsReadNode(r, NULL);
                CHECK(hr == WS_E_INVALID_FORMAT, "R1 #5 embedded-NUL dict element expected WS_E_INVALID_FORMAT, got 0x%08lx", (unsigned long)hr);

                /* ShortElement "r" (0x40,1,'r') + ShortDictionaryAttribute id=0 (0x06,0x00) + EmptyText (0xA8) + EndElement (0x01) */
                static const BYTE bin_attr_nul[] = { 0x40, 0x01, 'r', 0x06, 0x00, 0xA8, 0x01 };
                inp.encodedData = (void *)bin_attr_nul;
                inp.encodedDataSize = sizeof(bin_attr_nul);
                hr = WsSetInput(r, &enc.encoding, &inp.input, NULL, 0, NULL);
                if (SUCCEEDED(hr)) hr = WsReadNode(r, NULL);
                CHECK(hr == WS_E_INVALID_FORMAT, "R1 #5 embedded-NUL dict attr expected WS_E_INVALID_FORMAT, got 0x%08lx", (unsigned long)hr);
                WsFreeReader(r);
            }
        }
    }

    /* 5h: WS_WSZ_TYPE > 16M WCHARs (17M WCHARs) */
    {
        const size_t nch = 17u * 1024u * 1024u;
        WCHAR *wsz = (WCHAR *)malloc((nch + 1) * sizeof(WCHAR));
        CHECK(wsz != NULL, "malloc 17M wsz failed");
        if (wsz) {
            for (size_t i = 0; i < nch; i++) wsz[i] = L'Z';
            wsz[nch] = 0;
            WS_XML_WRITER *w = NULL;
            if (WsCreateWriter(NULL, 0, &w, NULL) == S_OK) {
                WS_XML_WRITER_TEXT_ENCODING enc;
                memset(&enc, 0, sizeof(enc));
                enc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
                enc.charSet = WS_CHARSET_UTF8;
                WS_XML_WRITER_BUFFER_OUTPUT outp;
                memset(&outp, 0, sizeof(outp));
                outp.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
                ULONG maxBuf = 32u * 1024u * 1024u;
                WS_XML_WRITER_PROPERTY wprop = { WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE, &maxBuf, sizeof(maxBuf) };
                HRESULT hr = WsSetOutput(w, &enc.encoding, &outp.output, &wprop, 1, NULL);
                WS_XML_STRING loc = WS_XML_STRING_VALUE("s");
                WS_XML_STRING ns  = WS_XML_STRING_VALUE("");
                WS_ELEMENT_DESCRIPTION ed;
                memset(&ed, 0, sizeof(ed));
                ed.elementLocalName = &loc;
                ed.elementNs = &ns;
                ed.type = WS_WSZ_TYPE;
                if (SUCCEEDED(hr)) hr = WsWriteElement(w, &ed, WS_WRITE_REQUIRED_POINTER, &wsz, sizeof(wsz), NULL);
                WS_BYTES wb = { 0, NULL };
                if (SUCCEEDED(hr)) hr = WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &wb, sizeof(wb), NULL);
                CHECK(hr == S_OK && wb.length >= (ULONG)nch,
                      "SIB-ALIM-17 WS_WSZ_TYPE 17M WCHARs truncated/failed hr=0x%08lx len=%lu expected>=%lu",
                      (unsigned long)hr, (unsigned long)wb.length, (unsigned long)nch);
                WsFreeWriter(w);
            }
            free(wsz);
        }
    }
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "all";
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (strcmp(mode, "all") == 0 || strcmp(mode, "gdi_xhr_dom") == 0) {
        test_gdi_beginpaint();
        test_mshtml_xhr();
        test_mshtml_dom();
    }
    if (strcmp(mode, "all") == 0 || strcmp(mode, "msxml_ws") == 0) {
        test_msxml_caps();
        test_webservices_caps();
    }
    CoUninitialize();
    if (g_fails) {
        printf("TEST_ALIM_XWXML_1440 %s FAILED (%d)\n", mode, g_fails);
        return 1;
    }
    printf("TEST_ALIM_XWXML_1440 %s OK\n", mode);
    return 0;
}
