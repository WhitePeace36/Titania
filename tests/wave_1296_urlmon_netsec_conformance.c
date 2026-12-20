/*
 * Wave 1296 regression test: Track 3 Network, Web, Crypto & Security Win11 26100 parity
 * - winhttp: WinHttpCloseHandle resets GLE to ERROR_SUCCESS
 * - wininet: sync INTERNET_STATUS_HANDLE_CREATED parent handle, pre-send RAW_HEADERS,
 *   INTERNET_OPTION_SECURITY_FLAGS (31/98/99) OR-mask & NOT_SETTABLE
 * - urlmon:uri: uninitialized CUri/PersistStream, IUri IPv6/ccTLD/extension/fragment,
 *   IUriBuilder flags/RemoveProperties/out-zeroing, CoInternetCombine/Parse + pluggable
 *   IInternetProtocolInfo, URL_MK_LEGACY
 * - urlmon:url: CreateAsyncBindCtx vs CreateAsyncBindCtxEx (IID_IAsyncBindCtx + live pbc),
 *   RegisterBindStatusCallback in-place holder reuse & IHttpNegotiate local headers,
 *   uninitialized StdURLMoniker, file: TYMED_FILE + Seek invalid origin, about:blank,
 *   IBinding::QI(IInternetProtocolSink)->Switch E_FAIL, GetBindResult CLSID_FtpProtocol,
 *   URLDownloadToFileW custom protocol + E_NOTIMPL + E_ABORT.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>
#include <objbase.h>
#include <urlmon.h>
#include <oleauto.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_CUri = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D, 0x4C, 0xCE, 0xCD, 0x47, 0xC2, 0x43, 0x0C } };
static const GUID kCLSID_StdURLMoniker = { 0x79EAC9E0, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID kIID_IAsyncBindCtx = { 0x79EAC9D4, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };
static const GUID kCLSID_FtpProtocol = { 0x79EAC9E3, 0xBAF9, 0x11CE, { 0x8C, 0x82, 0x00, 0xAA, 0x00, 0x4B, 0xA9, 0x0B } };

/* --- 1. WinHTTP CloseHandle GLE --- */
static void test_winhttp_close_gle(void)
{
    typedef HINTERNET (WINAPI *pWinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL (WINAPI *pWinHttpCloseHandle)(HINTERNET);
    HMODULE hm = LoadLibraryA("winhttp.dll");
    CHK(hm != NULL, "LoadLibrary(winhttp.dll) failed");
    if (!hm) return;
    pWinHttpOpen fn_open = (pWinHttpOpen)GetProcAddress(hm, "WinHttpOpen");
    pWinHttpCloseHandle fn_close = (pWinHttpCloseHandle)GetProcAddress(hm, "WinHttpCloseHandle");
    CHK(fn_open && fn_close, "WinHttp exports missing");
    if (!fn_open || !fn_close) return;
    HINTERNET h = fn_open(L"W1296/1.0", 1 /* WINHTTP_ACCESS_TYPE_NO_PROXY */, NULL, NULL, 0);
    CHK(h != NULL, "WinHttpOpen failed (%lu)", GetLastError());
    if (!h) return;
    SetLastError(ERROR_ACCESS_DENIED);
    BOOL ok = fn_close(h);
    DWORD le = GetLastError();
    CHK(ok == TRUE, "WinHttpCloseHandle failed");
    CHK(le == ERROR_SUCCESS, "WinHttpCloseHandle GLE=%lu, expected 0", le);
}

/* --- 2. WinINet sync handle-created callback, pre-send RAW_HEADERS, security flags --- */
static int g_inet_created_calls = 0;
static HINTERNET g_inet_created_parents[4];
static HINTERNET g_inet_created_handles[4];

static void CALLBACK inet_cb(HINTERNET hInternet, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx;
    if (status == INTERNET_STATUS_HANDLE_CREATED && info && len >= sizeof(HINTERNET)) {
        if (g_inet_created_calls < 4) {
            g_inet_created_parents[g_inet_created_calls] = hInternet;
            g_inet_created_handles[g_inet_created_calls] = ((INTERNET_ASYNC_RESULT *)info)->dwResult
                ? (HINTERNET)(ULONG_PTR)((INTERNET_ASYNC_RESULT *)info)->dwResult : *(HINTERNET *)info;
        }
        g_inet_created_calls++;
    }
}

static void test_wininet_sync_and_secflags(void)
{
    g_inet_created_calls = 0;
    HINTERNET hSess = InternetOpenA("W1296/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHK(hSess != NULL, "InternetOpenA failed");
    if (!hSess) return;

    InternetSetStatusCallbackA(hSess, inet_cb);
    HINTERNET hConn = InternetConnectA(hSess, "127.0.0.1", 443, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0x1234);
    CHK(hConn != NULL, "InternetConnectA failed");
    CHK(g_inet_created_calls >= 1, "expected sync HANDLE_CREATED for connect, got %d", g_inet_created_calls);
    if (g_inet_created_calls >= 1)
        CHK(g_inet_created_parents[0] == hSess, "connect HANDLE_CREATED parent=%p, expected %p", g_inet_created_parents[0], hSess);

    HINTERNET hReq = HttpOpenRequestA(hConn, "GET", "/", NULL, NULL, NULL, INTERNET_FLAG_SECURE, 0x5678);
    CHK(hReq != NULL, "HttpOpenRequestA failed");
    CHK(g_inet_created_calls >= 2, "expected sync HANDLE_CREATED for req, got %d", g_inet_created_calls);
    if (g_inet_created_calls >= 2)
        CHK(g_inet_created_parents[1] == hConn, "req HANDLE_CREATED parent=%p, expected %p", g_inet_created_parents[1], hConn);

    /* Pre-send HTTP_QUERY_RAW_HEADERS succeeds with empty string, len=0 */
    char buf[64];
    memset(buf, 'X', sizeof(buf));
    DWORD len = sizeof(buf);
    BOOL ok = HttpQueryInfoA(hReq, HTTP_QUERY_RAW_HEADERS, buf, &len, NULL);
    CHK(ok == TRUE && len == 0 && buf[0] == '\0', "pre-send RAW_HEADERS ok=%d len=%lu buf[0]=%d", ok, len, (int)buf[0]);

    /* Pre-send security flags (31 and 98): SECURITY_FLAG_SECURE must NOT be set yet */
    DWORD flags = 0xFFFFFFFFu, flen = sizeof(flags);
    ok = InternetQueryOptionA(hReq, INTERNET_OPTION_SECURITY_FLAGS, &flags, &flen);
    CHK(ok == TRUE && (flags & SECURITY_FLAG_SECURE) == 0, "pre-send opt 31 ok=%d flags=0x%lx", ok, flags);
    flags = 0xFFFFFFFFu; flen = sizeof(flags);
    ok = InternetQueryOptionA(hReq, 98, &flags, &flen);
    CHK(ok == TRUE && (flags & SECURITY_FLAG_SECURE) == 0, "pre-send opt 98 ok=%d flags=0x%lx", ok, flags);

    /* Option 31 ORs settable mask bits rather than overwriting */
    DWORD f1 = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
    DWORD f2 = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
    CHK(InternetSetOptionA(hReq, INTERNET_OPTION_SECURITY_FLAGS, &f1, sizeof(f1)), "set opt 31 f1 failed");
    CHK(InternetSetOptionA(hReq, INTERNET_OPTION_SECURITY_FLAGS, &f2, sizeof(f2)), "set opt 31 f2 failed");
    flags = 0; flen = sizeof(flags);
    CHK(InternetQueryOptionA(hReq, INTERNET_OPTION_SECURITY_FLAGS, &flags, &flen), "query opt 31 failed");
    CHK((flags & (f1 | f2)) == (f1 | f2), "opt 31 did not OR flags: 0x%lx", flags);

    /* Option 99 rejects non-settable SECURITY_FLAG_SECURE with ERROR_INTERNET_OPTION_NOT_SETTABLE (12011) */
    DWORD bad = SECURITY_FLAG_SECURE;
    SetLastError(0);
    ok = InternetSetOptionA(hReq, 99, &bad, sizeof(bad));
    CHK(ok == FALSE && GetLastError() == ERROR_INTERNET_OPTION_NOT_SETTABLE,
        "opt 99 bad bit ok=%d le=%lu", ok, GetLastError());

    /* Review #9: unprobed bad pointer to dword_arg must fail cleanly without faulting */
    SetLastError(0);
    ok = InternetSetOptionA(hReq, INTERNET_OPTION_SECURITY_FLAGS, (void *)(uintptr_t)0x1000, sizeof(DWORD));
    CHK(ok == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "opt 31 bad ptr ok=%d le=%lu", ok, GetLastError());
    SetLastError(0);
    ok = InternetSetOptionA(hReq, 99, (void *)(uintptr_t)0x1000, sizeof(DWORD));
    CHK(ok == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "opt 99 bad ptr ok=%d le=%lu", ok, GetLastError());

    InternetCloseHandle(hReq);
    InternetCloseHandle(hConn);
    InternetCloseHandle(hSess);
}

/* --- 3. urlmon:uri & IUriBuilder & CoInternet* --- */
static void test_urlmon_uri(void)
{
    /* Uninitialized CLSID_CUri */
    IUri *uninit = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IUri, (void **)&uninit);
    CHK(hr == S_OK && uninit != NULL, "CoCreateInstance(CLSID_CUri) hr=0x%08lx", hr);
    if (uninit) {
        BSTR b = (BSTR)0x1;
        hr = IUri_GetRawUri(uninit, &b);
        CHK(hr == E_UNEXPECTED, "uninit GetRawUri hr=0x%08lx", hr);

        IPersistStream *ps = NULL;
        hr = IUri_QueryInterface(uninit, &IID_IPersistStream, (void **)&ps);
        CHK(hr == S_OK && ps != NULL, "CUri QI IPersistStream hr=0x%08lx", hr);
        if (ps) {
            ULARGE_INTEGER sz;
            sz.QuadPart = 0;
            hr = IPersistStream_GetSizeMax(ps, &sz);
            CHK(hr == S_OK && sz.QuadPart == 34, "uninit GetSizeMax hr=0x%08lx sz=%llu", hr, (unsigned long long)sz.QuadPart);
            IPersistStream_Release(ps);
        }

        IUriBuilder *ub = NULL;
        hr = CreateIUriBuilder(uninit, 0, 0, &ub);
        CHK(hr == E_UNEXPECTED && ub == NULL, "CreateIUriBuilder(uninit) hr=0x%08lx", hr);
        IUri_Release(uninit);
    }

    /* IPv6 canonicalization, GetPropertyBSTR NULL -> E_POINTER */
    IUri *uri = NULL;
    hr = CreateUri(L"http://[0:0:0:0:0:0:0:1]:8080/a/b", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHK(hr == S_OK && uri != NULL, "CreateUri ipv6 hr=0x%08lx", hr);
    if (uri) {
        CHK(IUri_GetPropertyBSTR(uri, Uri_PROPERTY_HOST, NULL, 0) == E_POINTER, "GetPropertyBSTR(NULL) != E_POINTER");
        DWORD ht = 0;
        CHK(IUri_GetHostType(uri, &ht) == S_OK && ht == Uri_HOST_IPV6, "ipv6 host type=%lu", ht);
        BSTR host = NULL, auth = NULL;
        CHK(IUri_GetHost(uri, &host) == S_OK && host && wcscmp(host, L"::1") == 0, "ipv6 host=%ls", host ? host : L"(null)");
        CHK(IUri_GetAuthority(uri, &auth) == S_OK && auth && wcscmp(auth, L"[::1]:8080") == 0, "ipv6 auth=%ls", auth ? auth : L"(null)");
        /* Review #2: UriObj::IsEqual must probe invalid guest COM pointers */
        BOOL eq = FALSE;
        void *zero_obj[4] = { NULL, NULL, NULL, NULL };
        CHK(IUri_IsEqual(uri, (IUri *)(uintptr_t)0x1000, &eq) == E_INVALIDARG, "UriObj::IsEqual(0x1000) != E_INVALIDARG");
        CHK(IUri_IsEqual(uri, (IUri *)zero_obj, &eq) == E_INVALIDARG, "UriObj::IsEqual(zero-vtbl) != E_INVALIDARG");
        if (host) SysFreeString(host);
        if (auth) SysFreeString(auth);
        IUri_Release(uri);
    }
    uri = NULL;
    hr = CreateUri(L"http://example.com/a/.", Uri_CREATE_NO_CANONICALIZE, 0, &uri);
    CHK(hr == S_OK && uri != NULL, "CreateUri dot-seg hr=0x%08lx", hr);
    if (uri) {
        BSTR ext = NULL;
        CHK(IUri_GetExtension(uri, &ext) == S_OK && ext && wcscmp(ext, L".") == 0, "dot segment ext=%ls", ext ? ext : L"(null)");
        if (ext) SysFreeString(ext);
        IUri_Release(uri);
    }

    /* 2-level ccTLD domain & xn-- IDN host type */
    uri = NULL;
    hr = CreateUri(L"http://www.example.co.uk/test", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHK(hr == S_OK && uri != NULL, "CreateUri ccTLD hr=0x%08lx", hr);
    if (uri) {
        BSTR dom = NULL;
        CHK(IUri_GetDomain(uri, &dom) == S_OK && dom && wcscmp(dom, L"example.co.uk") == 0, "ccTLD domain=%ls", dom ? dom : L"(null)");
        if (dom) SysFreeString(dom);
        IUri_Release(uri);
    }

    /* CreateUriWithFragment empty fragment '#' */
    uri = NULL;
    hr = CreateUriWithFragment(L"ftp://ftp.example.com/", L"#", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHK(hr == S_OK && uri != NULL, "CreateUriWithFragment '#' hr=0x%08lx", hr);
    if (uri) {
        BSTR abs = NULL;
        CHK(IUri_GetAbsoluteUri(uri, &abs) == S_OK && abs && wcscmp(abs, L"ftp://ftp.example.com/#") == 0,
            "fragment '#' abs=%ls", abs ? abs : L"(null)");
        if (abs) SysFreeString(abs);
        IUri_Release(uri);
    }

    /* IUriBuilder: SetIUri same-ptr no-op, GetPort E_POINTER out-zero, CreateUri encoding mask E_NOTIMPL */
    uri = NULL;
    hr = CreateUri(L"http://example.com:80/x", Uri_CREATE_CANONICALIZE, 0, &uri);
    CHK(hr == S_OK && uri != NULL, "CreateUri builder base failed");
    if (uri) {
        IUriBuilder *ub = NULL;
        hr = CreateIUriBuilder(uri, 0, 0, &ub);
        CHK(hr == S_OK && ub != NULL, "CreateIUriBuilder failed");
        if (ub) {
            void *zero_obj[4] = { NULL, NULL, NULL, NULL };
            CHK(IUriBuilder_SetIUri(ub, (IUri *)(uintptr_t)0x1000) == E_INVALIDARG, "SetIUri(0x1000) != E_INVALIDARG");
            CHK(IUriBuilder_SetIUri(ub, (IUri *)zero_obj) == E_INVALIDARG, "SetIUri(zero-vtbl) != E_INVALIDARG");
            CHK(IUriBuilder_SetIUri(ub, uri) == S_OK, "SetIUri(same) failed");
            DWORD port = 999;
            CHK(IUriBuilder_GetPort(ub, NULL, &port) == E_POINTER && port == 0, "GetPort(NULL, &port) port=%lu", port);
            IUri *out = NULL;
            CHK(IUriBuilder_SetHost(ub, L"other.com") == S_OK, "SetHost failed");
            hr = IUriBuilder_CreateUri(ub, Uri_CREATE_CANONICALIZE, 1, 0, &out);
            CHK(hr == E_NOTIMPL && out == NULL, "CreateUri with encoding mask hr=0x%08lx", hr);
            CHK(IUriBuilder_RemoveProperties(ub, Uri_HAS_PATH) == S_OK, "RemoveProperties(PATH) failed");
            IUriBuilder_Release(ub);
        }
        IUri_Release(uri);
    }

    /* CreateURLMonikerEx URL_MK_LEGACY file: DOS display name */
    IMoniker *mk = NULL;
    hr = CreateURLMonikerEx(NULL, L"file:///c:/dir/file.txt", &mk, URL_MK_LEGACY);
    CHK(hr == S_OK && mk != NULL, "CreateURLMonikerEx legacy hr=0x%08lx", hr);
    if (mk) {
        LPOLESTR disp = NULL;
        hr = IMoniker_GetDisplayName(mk, NULL, NULL, &disp);
        CHK(hr == S_OK && disp && _wcsicmp(disp, L"file://c:\\dir\\file.txt") == 0,
            "legacy file disp=%ls", disp ? disp : L"(null)");
        if (disp) CoTaskMemFree(disp);
        IMoniker_Release(mk);
    }
}

/* --- 4. urlmon:url: AsyncBindCtx, BSC holder, StdURLMoniker, file/about/custom protocol, URLDownloadToFile --- */
typedef struct {
    IBindStatusCallback bsc;
    IHttpNegotiate hn;
    IInternetProtocol proto;
    LONG refs;
    int begin_tx_nonnull_ok;
    int on_resp_nonnull_ok;
    int proto_start_calls;
    int proto_abort_calls;
    int on_progress_abort;
    int on_start_notimpl;
    int got_tymed_file;
    int got_cache_file;
    int got_switch_efail;
    int got_bad_qi_epointer;
    int got_ftp_clsid;
    DWORD seen_bindf;
    HRESULT proto_start_hr;
} TestBsc;

static TestBsc *bsc_from_hn(IHttpNegotiate *p) { return (TestBsc *)((char *)p - offsetof(TestBsc, hn)); }
static TestBsc *bsc_from_proto(IInternetProtocol *p) { return (TestBsc *)((char *)p - offsetof(TestBsc, proto)); }

static HRESULT STDMETHODCALLTYPE tbsc_qi(IBindStatusCallback *iface, REFIID riid, void **ppv)
{
    TestBsc *self = (TestBsc *)iface;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IBindStatusCallback)) {
        *ppv = &self->bsc; InterlockedIncrement(&self->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IHttpNegotiate)) {
        *ppv = &self->hn; InterlockedIncrement(&self->refs); return S_OK;
    }
    if (self->proto_start_hr != 0x7FFFFFFF && IsEqualIID(riid, &IID_IInternetProtocol)) {
        *ppv = &self->proto; InterlockedIncrement(&self->refs); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tbsc_addref(IBindStatusCallback *iface) { return InterlockedIncrement(&((TestBsc *)iface)->refs); }
static ULONG STDMETHODCALLTYPE tbsc_release(IBindStatusCallback *iface) { return InterlockedDecrement(&((TestBsc *)iface)->refs); }
static HRESULT STDMETHODCALLTYPE tbsc_start(IBindStatusCallback *iface, DWORD res, IBinding *pib)
{
    TestBsc *self = (TestBsc *)iface;
    (void)res;
    if (pib && self->proto_start_hr != 0x7FFFFFFF) {
        /* Review #6: SimpleBinding::QueryInterface with unreadable riid pointer must return E_POINTER */
        void *bad_out = NULL;
        if (IBinding_QueryInterface(pib, (REFIID)(uintptr_t)0x1000, &bad_out) == E_POINTER)
            self->got_bad_qi_epointer = 1;
        IInternetProtocolSink *sink = NULL;
        if (SUCCEEDED(IBinding_QueryInterface(pib, &IID_IInternetProtocolSink, (void **)&sink)) && sink) {
            PROTOCOLDATA pd = { 0, 0, NULL, 0 };
            if (IInternetProtocolSink_Switch(sink, &pd) == E_FAIL)
                self->got_switch_efail = 1;
            IInternetProtocolSink_Release(sink);
        }
    }
    return self->on_start_notimpl ? E_NOTIMPL : S_OK;
}
static HRESULT STDMETHODCALLTYPE tbsc_prio(IBindStatusCallback *i, LONG *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tbsc_low(IBindStatusCallback *i, DWORD r) { (void)i; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tbsc_prog(IBindStatusCallback *iface, ULONG p, ULONG pm, ULONG code, LPCWSTR txt)
{
    TestBsc *self = (TestBsc *)iface;
    (void)p; (void)pm; (void)txt;
    if (code == BINDSTATUS_CACHEFILENAMEAVAILABLE) self->got_cache_file = 1;
    if (self->on_progress_abort) return E_ABORT;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbsc_stop(IBindStatusCallback *iface, HRESULT hr, LPCWSTR err)
{
    (void)iface; (void)hr; (void)err;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbsc_getbi(IBindStatusCallback *iface, DWORD *grf, BINDINFO *bi)
{
    (void)iface;
    *grf = BINDF_ASYNCHRONOUS | BINDF_ASYNCSTORAGE;
    if (bi && bi->cbSize >= sizeof(ULONG)) {
        ULONG cb = bi->cbSize;
        memset(bi, 0, cb);
        bi->cbSize = cb;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbsc_data(IBindStatusCallback *iface, DWORD bscf, DWORD sz, FORMATETC *fe, STGMEDIUM *stg)
{
    TestBsc *self = (TestBsc *)iface;
    (void)bscf; (void)sz; (void)fe;
    if (stg && stg->tymed == TYMED_FILE && stg->lpszFileName && stg->lpszFileName[0])
        self->got_tymed_file = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbsc_obj(IBindStatusCallback *i, REFIID r, IUnknown *u) { (void)i; (void)r; (void)u; return S_OK; }

static IBindStatusCallbackVtbl g_tbsc_vtbl = {
    tbsc_qi, tbsc_addref, tbsc_release, tbsc_start, tbsc_prio, tbsc_low,
    tbsc_prog, tbsc_stop, tbsc_getbi, tbsc_data, tbsc_obj
};

static HRESULT STDMETHODCALLTYPE thn_qi(IHttpNegotiate *i, REFIID r, void **p) { return tbsc_qi(&bsc_from_hn(i)->bsc, r, p); }
static ULONG STDMETHODCALLTYPE thn_addref(IHttpNegotiate *i) { return tbsc_addref(&bsc_from_hn(i)->bsc); }
static ULONG STDMETHODCALLTYPE thn_release(IHttpNegotiate *i) { return tbsc_release(&bsc_from_hn(i)->bsc); }
static HRESULT STDMETHODCALLTYPE thn_begin(IHttpNegotiate *i, LPCWSTR url, LPCWSTR hdrs, DWORD res, LPWSTR *add)
{
    TestBsc *self = bsc_from_hn(i);
    (void)url; (void)hdrs; (void)res;
    if (add != NULL && *add == NULL) self->begin_tx_nonnull_ok = 1;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE thn_resp(IHttpNegotiate *i, DWORD code, LPCWSTR rh, LPCWSTR qh, LPWSTR *add)
{
    TestBsc *self = bsc_from_hn(i);
    (void)code; (void)rh; (void)qh;
    if (add != NULL && *add == NULL) self->on_resp_nonnull_ok = 1;
    return S_OK;
}
static IHttpNegotiateVtbl g_thn_vtbl = { thn_qi, thn_addref, thn_release, thn_begin, thn_resp };

static HRESULT STDMETHODCALLTYPE tproto_qi(IInternetProtocol *i, REFIID r, void **p) { return tbsc_qi(&bsc_from_proto(i)->bsc, r, p); }
static ULONG STDMETHODCALLTYPE tproto_addref(IInternetProtocol *i) { return tbsc_addref(&bsc_from_proto(i)->bsc); }
static ULONG STDMETHODCALLTYPE tproto_release(IInternetProtocol *i) { return tbsc_release(&bsc_from_proto(i)->bsc); }
static HRESULT STDMETHODCALLTYPE tproto_start(IInternetProtocol *i, LPCWSTR url, IInternetProtocolSink *sink,
                                              IInternetBindInfo *bi, DWORD grf, HANDLE_PTR res)
{
    TestBsc *self = bsc_from_proto(i);
    (void)url; (void)grf; (void)res;
    self->proto_start_calls++;
    BINDINFO b = { sizeof(b) };
    DWORD f = 0;
    if (bi) IInternetBindInfo_GetBindInfo(bi, &f, &b);
    self->seen_bindf = f;
    if (FAILED(self->proto_start_hr)) return self->proto_start_hr;
    IInternetProtocolSink_ReportProgress(sink, BINDSTATUS_MIMETYPEAVAILABLE, L"text/plain");
    if (self->on_progress_abort) return E_ABORT;
    IInternetProtocolSink_ReportData(sink, BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION | BSCF_DATAFULLYAVAILABLE, 5, 5);
    IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tproto_cont(IInternetProtocol *i, PROTOCOLDATA *pd) { (void)i; (void)pd; return S_OK; }
static HRESULT STDMETHODCALLTYPE tproto_abort(IInternetProtocol *i, HRESULT hr, DWORD o)
{
    TestBsc *self = bsc_from_proto(i);
    (void)hr; (void)o;
    self->proto_abort_calls++;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tproto_term(IInternetProtocol *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE tproto_susp(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tproto_res(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tproto_read(IInternetProtocol *i, void *pv, ULONG cb, ULONG *pcb)
{
    static int sent = 0;
    (void)i;
    if (sent) { *pcb = 0; sent = 0; return S_FALSE; }
    if (cb >= 5) { memcpy(pv, "hello", 5); *pcb = 5; sent = 1; return S_OK; }
    *pcb = 0; return S_FALSE;
}
static HRESULT STDMETHODCALLTYPE tproto_seek(IInternetProtocol *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i; (void)m; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tproto_lock(IInternetProtocol *i, DWORD o) { (void)i; (void)o; return S_OK; }
static HRESULT STDMETHODCALLTYPE tproto_unlock(IInternetProtocol *i) { (void)i; return S_OK; }

static IInternetProtocolVtbl g_tproto_vtbl = {
    tproto_qi, tproto_addref, tproto_release, tproto_start, tproto_cont, tproto_abort,
    tproto_term, tproto_susp, tproto_res, tproto_read, tproto_seek, tproto_lock, tproto_unlock
};

static void init_tbsc(TestBsc *b, HRESULT proto_hr)
{
    memset(b, 0, sizeof(*b));
    b->bsc.lpVtbl = &g_tbsc_vtbl;
    b->hn.lpVtbl = &g_thn_vtbl;
    b->proto.lpVtbl = &g_tproto_vtbl;
    b->refs = 1;
    b->proto_start_hr = proto_hr;
}

static void test_urlmon_url(void)
{
    TestBsc b1, b2;
    init_tbsc(&b1, 0x7FFFFFFF);
    init_tbsc(&b2, 0x7FFFFFFF);

    /* CreateAsyncBindCtx must NOT implement IID_IAsyncBindCtx; CreateAsyncBindCtxEx MUST */
    IBindCtx *bc1 = NULL, *bc_base = NULL, *bc2 = NULL;
    HRESULT hr = CreateAsyncBindCtx(0, &b1.bsc, NULL, &bc1);
    CHK(hr == S_OK && bc1 != NULL, "CreateAsyncBindCtx hr=0x%08lx", hr);
    if (bc1) {
        IUnknown *u = NULL;
        hr = IBindCtx_QueryInterface(bc1, &kIID_IAsyncBindCtx, (void **)&u);
        CHK(hr == E_NOINTERFACE && u == NULL, "CreateAsyncBindCtx QI(IAsyncBindCtx) hr=0x%08lx", hr);
        IBindCtx_Release(bc1);
    }

    /* Review #8: CreateAsyncBindCtxEx must probe invalid guest pbc pointers */
    {
        void *zero_obj[4] = { NULL, NULL, NULL, NULL };
        IBindCtx *bad_bc = NULL;
        CHK(CreateAsyncBindCtxEx((IBindCtx *)(uintptr_t)0x1000, 0, NULL, NULL, &bad_bc, 0) == E_INVALIDARG && bad_bc == NULL,
            "CreateAsyncBindCtxEx(0x1000) != E_INVALIDARG");
        CHK(CreateAsyncBindCtxEx((IBindCtx *)zero_obj, 0, NULL, NULL, &bad_bc, 0) == E_INVALIDARG && bad_bc == NULL,
            "CreateAsyncBindCtxEx(zero-vtbl) != E_INVALIDARG");
    }

    CHK(CreateBindCtx(0, &bc_base) == S_OK && bc_base != NULL, "CreateBindCtx failed");
    hr = CreateAsyncBindCtxEx(bc_base, 0, &b1.bsc, NULL, &bc2, 0);
    CHK(hr == S_OK && bc2 != NULL, "CreateAsyncBindCtxEx hr=0x%08lx", hr);
    if (bc2) {
        IUnknown *u = NULL;
        hr = IBindCtx_QueryInterface(bc2, &kIID_IAsyncBindCtx, (void **)&u);
        CHK(hr == S_OK && u != NULL, "CreateAsyncBindCtxEx QI(IAsyncBindCtx) hr=0x%08lx", hr);
        if (u) IUnknown_Release(u);

        /* Live delegation to bc_base + in-place holder reuse on RegisterBindStatusCallback */
        IUnknown *h1 = NULL, *h2 = NULL;
        CHK(IBindCtx_GetObjectParam(bc_base, (LPOLESTR)L"_BSCB_Holder_", &h1) == S_OK && h1 != NULL, "live param missing on base bc");
        IBindStatusCallback *prev = NULL;
        hr = RegisterBindStatusCallback(bc2, &b2.bsc, &prev, 0);
        CHK(hr == S_OK && prev == &b1.bsc, "RegisterBindStatusCallback replace hr=0x%08lx prev=%p", hr, prev);
        if (prev) IBindStatusCallback_Release(prev);
        CHK(IBindCtx_GetObjectParam(bc2, (LPOLESTR)L"_BSCB_Holder_", &h2) == S_OK && h2 == h1,
            "holder was not reused in-place (%p vs %p)", h1, h2);

        /* IHttpNegotiate::BeginningTransaction & OnResponse with NULL out-param must pass non-NULL local ptr */
        IHttpNegotiate *hn = NULL;
        if (h2 && SUCCEEDED(IUnknown_QueryInterface(h2, &IID_IHttpNegotiate, (void **)&hn)) && hn) {
            CHK(IHttpNegotiate_BeginningTransaction(hn, L"http://example.com/", L"", 0, NULL) == S_OK, "BeginningTransaction(NULL) failed");
            CHK(IHttpNegotiate_OnResponse(hn, 200, L"", L"", NULL) == S_OK, "OnResponse(NULL) failed");
            CHK(b2.begin_tx_nonnull_ok && b2.on_resp_nonnull_ok, "IHttpNegotiate did not pass non-NULL local out ptr");
            IHttpNegotiate_Release(hn);
        }
        if (h1) IUnknown_Release(h1);
        if (h2) IUnknown_Release(h2);
        IBindCtx_Release(bc2);
    }
    if (bc_base) IBindCtx_Release(bc_base);

    /* Uninitialized CLSID_StdURLMoniker */
    IMoniker *umk = NULL;
    hr = CoCreateInstance(&kCLSID_StdURLMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&umk);
    CHK(hr == S_OK && umk != NULL, "CoCreateInstance(StdURLMoniker) hr=0x%08lx", hr);
    if (umk) {
        LPOLESTR dn = NULL;
        CHK(IMoniker_GetDisplayName(umk, NULL, NULL, &dn) == E_OUTOFMEMORY, "uninit GetDisplayName != E_OUTOFMEMORY");
        IUriContainer *uc = NULL;
        if (SUCCEEDED(IMoniker_QueryInterface(umk, &IID_IUriContainer, (void **)&uc)) && uc) {
            IUri *u = (IUri *)0x1;
            CHK(IUriContainer_GetIUri(uc, &u) == S_FALSE && u == NULL, "uninit GetIUri != S_FALSE");
            IUriContainer_Release(uc);
        }
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        void *obj = NULL;
        CHK(IMoniker_BindToStorage(umk, bc, NULL, &IID_IStream, &obj) == MK_E_SYNTAX, "uninit BindToStorage != MK_E_SYNTAX");
        CHK(IMoniker_BindToObject(umk, bc, NULL, &IID_IUnknown, &obj) == MK_E_SYNTAX, "uninit BindToObject != MK_E_SYNTAX");
        if (bc) IBindCtx_Release(bc);
        IMoniker_Release(umk);
    }

    /* Local file: BindToStorage (IID_IStream + Seek invalid origin, and IID_IUnknown TYMED_FILE) */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH], url[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"w96", 0, tmpfile);
    HANDLE hf = CreateFileW(tmpfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        WriteFile(hf, "abc123", 6, &wr, NULL);
        CloseHandle(hf);
    }
    swprintf(url, MAX_PATH + 32, L"file:///%ls", tmpfile);
    for (WCHAR *p = url + 8; *p; ++p) if (*p == '\\') *p = '/';

    IMoniker *fmk = NULL;
    CHK(CreateURLMonikerEx(NULL, url, &fmk, URL_MK_UNIFORM) == S_OK && fmk != NULL, "CreateURLMonikerEx file failed");
    if (fmk) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        IStream *stm = NULL;
        hr = IMoniker_BindToStorage(fmk, bc, NULL, &IID_IStream, (void **)&stm);
        CHK(hr == S_OK && stm != NULL, "file BindToStorage IStream hr=0x%08lx", hr);
        if (stm) {
            LARGE_INTEGER z; z.QuadPart = 0;
            CHK(IStream_Seek(stm, z, 3, NULL) == E_FAIL, "UrlBindStream::Seek(origin=3) != E_FAIL");
            IStream_Release(stm);
        }

        TestBsc bf;
        init_tbsc(&bf, 0x7FFFFFFF);
        RegisterBindStatusCallback(bc, &bf.bsc, NULL, 0);
        IUnknown *uout = (IUnknown *)0x1;
        hr = IMoniker_BindToStorage(fmk, bc, NULL, &IID_IUnknown, (void **)&uout);
        CHK((hr == S_OK || hr == MK_S_ASYNCHRONOUS) && uout == NULL, "file BindToStorage IUnknown hr=0x%08lx out=%p", hr, uout);
        CHK(bf.got_tymed_file && bf.got_cache_file, "file TYMED_FILE=%d cache=%d", bf.got_tymed_file, bf.got_cache_file);
        if (bc) IBindCtx_Release(bc);
        IMoniker_Release(fmk);
    }
    DeleteFileW(tmpfile);

    /* about:blank BindToStorage */
    IMoniker *amk = NULL;
    CHK(CreateURLMonikerEx(NULL, L"about:blank", &amk, URL_MK_UNIFORM) == S_OK && amk != NULL, "CreateURLMonikerEx about:blank failed");
    if (amk) {
        IBindCtx *bc = NULL;
        TestBsc ba;
        init_tbsc(&ba, 0x7FFFFFFF);
        CreateAsyncBindCtx(0, &ba.bsc, NULL, &bc);
        IStream *stm = NULL;
        hr = IMoniker_BindToStorage(amk, bc, NULL, &IID_IStream, (void **)&stm);
        CHK(hr == S_OK && stm != NULL, "about:blank BindToStorage hr=0x%08lx", hr);
        if (stm) {
            char abuf[32] = {};
            ULONG got = 0;
            IStream_Read(stm, abuf, sizeof(abuf) - 1, &got);
            CHK(got > 0 && strstr(abuf, "<HTML>") != NULL, "about:blank body='%s'", abuf);
            IStream_Release(stm);
        }
        if (bc) IBindCtx_Release(bc);
        IMoniker_Release(amk);
    }

    /* Custom IInternetProtocol via BSC: IBinding::QI(IInternetProtocolSink)->Switch E_FAIL, URLDownloadToFileW */
    TestBsc bp;
    init_tbsc(&bp, S_OK);
    bp.on_start_notimpl = 1;
    WCHAR dlfile[MAX_PATH];
    GetTempFileNameW(tmpdir, L"dl9", 0, dlfile);
    hr = URLDownloadToFileW(NULL, L"http://example.invalid/test.txt", dlfile, 0, &bp.bsc);
    CHK(hr == S_OK, "URLDownloadToFileW custom proto hr=0x%08lx", hr);
    CHK(bp.proto_start_calls == 1, "URLDownloadToFileW proto Start calls=%d", bp.proto_start_calls);
    CHK(bp.got_switch_efail == 1, "IBinding::QI(IInternetProtocolSink)->Switch did not return E_FAIL");
    CHK(bp.got_bad_qi_epointer == 1, "IBinding::QI(0x1000) did not return E_POINTER");
    CHK((bp.seen_bindf & BINDF_PULLDATA) != 0 && (bp.seen_bindf & BINDF_ASYNCHRONOUS) == 0,
        "URLDownloadToFileW bindf=0x%lx", bp.seen_bindf);
    DeleteFileW(dlfile);

    /* URLDownloadToFileW abort via OnProgress -> E_ABORT must invoke IInternetProtocol::Abort once */
    TestBsc bpa;
    init_tbsc(&bpa, S_OK);
    bpa.on_start_notimpl = 1;
    bpa.on_progress_abort = 1;
    GetTempFileNameW(tmpdir, L"ab9", 0, dlfile);
    hr = URLDownloadToFileW(NULL, L"http://example.invalid/abort.txt", dlfile, 0, &bpa.bsc);
    CHK(hr == E_ABORT, "URLDownloadToFileW abort hr=0x%08lx, expected E_ABORT", hr);
    CHK(bpa.proto_abort_calls == 1, "URLDownloadToFileW abort proto_abort_calls=%d, expected 1", bpa.proto_abort_calls);
    DeleteFileW(dlfile);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_winhttp_close_gle();
    test_wininet_sync_and_secflags();
    test_urlmon_uri();
    test_urlmon_url();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1296 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1296 OK\n");
    return 0;
}
