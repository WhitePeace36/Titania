/*
 * Regression test for SIB-UNWIND-HEAP-LEAK + SIB-UNCAP-OOM Batch B (w1440-sib-unwind-b):
 *   1. p2_web_mshtml_classes.cpp: CUriObj::Load (CURI_MAGIC & prop_id=11) TryBuf unwind cleanup
 *      + FileProtocol::Start (64 KiB chunk) unwind cleanup + normal functional parity.
 *   2. mshtml_xhr.cpp: IHTMLXMLHttpRequest::get_responseXML TryBuf snap unwind cleanup across
 *      CoCreateInstance(CLSID_DOMDocument) + normal responseXML parity.
 *   3. winrt_classes_ext.cpp: DataWriter::StoreAsync TryBuf pending unwind cleanup across
 *      IOutputStream QI/WriteAsync.
 *   4. d2d1_effect.cpp: ID2D1Effect::SetValue (T_IUNKNOWN) unwind across AddRef without leak/deadlock.
 *   5. mf_ext_asf.cpp: IMFASFContentInfo::ParseHeader TryBuf copy unwind cleanup across buf->Unlock
 *      and GenerateHeader vector unwind cleanup across buf->Lock/Unlock.
 *   6. mfformat.cpp: MFInitMediaTypeFromAMMediaType (Audio/WaveFormatEx) TryBuf fsnap unwind cleanup
 *      across guest IMFMediaType AppCall.
 *   7. advapi32_ext.cpp: TreeSetNamedSecurityInfoW root_buf + path unwind cleanup across progress callback.
 *   8. p2_web_ifaces.cpp: tt_p2_web_sax_report_vb_error (IVBSAXErrorHandler::fatalError) unwind
 *      cleanup + safe_read_wstr >64 KiB growth without abort.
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
#include <urlmon.h>
#include <psapi.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

#define EXC_UNWIND_B 0xE0001440u

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        ep->ExceptionRecord->ExceptionCode == EXC_UNWIND_B) {
        g_veh_armed = 0;
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static SIZE_T current_ws_bytes(void)
{
    PROCESS_MEMORY_COUNTERS pmc;
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)))
        return 0;
    return pmc.WorkingSetSize;
}

static SIZE_T ws_delta_mb(SIZE_T before, SIZE_T after)
{
    return after > before ? (after - before) : 0;
}

/* =========================================================================
 * 1a. p2_web_mshtml_classes.cpp: CUriObj::Load (CURI_MAGIC & prop_id=11)
 * ========================================================================= */
static const GUID kCLSID_CUri =
    { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C,0xCE,0xCD,0x47,0xC2,0x43,0x0C } };

typedef struct {
    IStream iface;
    LONG refs;
    int mode;          /* 0 = CURI_MAGIC unwind, 1 = prop11 unwind, 2 = CURI_MAGIC ok, 3 = prop11 ok */
    size_t pos;
    size_t total;
    size_t throw_at;
    int throws;
    BYTE *data;
} UriMockStream;

static HRESULT STDMETHODCALLTYPE ustream_QI(IStream *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = This;
        InterlockedIncrement(&((UriMockStream *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ustream_AddRef(IStream *This) { return (ULONG)InterlockedIncrement(&((UriMockStream *)This)->refs); }
static ULONG STDMETHODCALLTYPE ustream_Release(IStream *This) { return (ULONG)InterlockedDecrement(&((UriMockStream *)This)->refs); }
static HRESULT STDMETHODCALLTYPE ustream_Read(IStream *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    UriMockStream *s = (UriMockStream *)This;
    if (s->throw_at && s->pos >= s->throw_at) {
        s->throws++;
        RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    }
    size_t rem = s->pos < s->total ? (s->total - s->pos) : 0;
    ULONG take = cb < rem ? cb : (ULONG)rem;
    if (take > 0) {
        memcpy(pv, s->data + s->pos, take);
        s->pos += take;
    }
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE ustream_Write(IStream *T, const void *p, ULONG c, ULONG *w) { (void)T;(void)p;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_Seek(IStream *T, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)T;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_SetSize(IStream *T, ULARGE_INTEGER s) { (void)T;(void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_CopyTo(IStream *T, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)T;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_Commit(IStream *T, DWORD f) { (void)T;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE ustream_Revert(IStream *T) { (void)T; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_LockRegion(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_UnlockRegion(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD l) { (void)T;(void)o;(void)c;(void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_Stat(IStream *T, STATSTG *p, DWORD f) { (void)T;(void)p;(void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ustream_Clone(IStream *T, IStream **p) { (void)T;(void)p; return E_NOTIMPL; }

static IStreamVtbl g_ustream_vtbl = {
    ustream_QI, ustream_AddRef, ustream_Release,
    ustream_Read, ustream_Write, ustream_Seek, ustream_SetSize, ustream_CopyTo,
    ustream_Commit, ustream_Revert, ustream_LockRegion, ustream_UnlockRegion,
    ustream_Stat, ustream_Clone
};

static void test_curi_load_unwind(void)
{
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CoCreateInstance(CLSID_CUri, IPersistStream) hr=%#lx", (unsigned long)hr);
    if (!ps) return;

    const DWORD nchars = 1024u * 1024u; /* 2 MiB of WCHAR */
    const size_t payload_bytes = (size_t)nchars * sizeof(WCHAR);
    BYTE *buf_magic = (BYTE *)malloc(8 + payload_bytes);
    BYTE *buf_prop  = (BYTE *)malloc(40 + payload_bytes);
    CHECK(buf_magic && buf_prop, "CUri test buffers alloc");
    if (!buf_magic || !buf_prop) { free(buf_magic); free(buf_prop); IPersistStream_Release(ps); return; }

    /* Format 1: CURI_MAGIC + chars + WCHAR payload */
    DWORD hdr1[2] = { 0x49525543u, nchars };
    memcpy(buf_magic, hdr1, 8);
    for (DWORD i = 0; i < nchars; i++) ((WCHAR *)(buf_magic + 8))[i] = L'a';

    /* Format 2: 7 DWORDs + prop_count(1) + prop_id(11) + prop_bytes + WCHAR payload */
    DWORD hdr2[10] = { 34, 0, 0, 0, 0, 0, 0, 1, 11, (DWORD)payload_bytes };
    memcpy(buf_prop, hdr2, 40);
    for (DWORD i = 0; i < nchars; i++) ((WCHAR *)(buf_prop + 40))[i] = L'b';

    UriMockStream st;
    memset(&st, 0, sizeof(st));
    st.iface.lpVtbl = &g_ustream_vtbl;
    st.refs = 1;

    /* 1a-i: CURI_MAGIC branch unwind 16 x 2 MiB = 32 MiB if leaked */
    SIZE_T ws0 = current_ws_bytes();
    int caught = 0;
    for (int it = 0; it < 16; it++) {
        st.pos = 0;
        st.total = 8 + payload_bytes;
        st.throw_at = 8 + payload_bytes - 65536u;
        st.data = buf_magic;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IPersistStream_Load(ps, &st.iface);
            g_veh_armed = 0;
        } else {
            caught++;
        }
    }
    SIZE_T ws1 = current_ws_bytes();
    SIZE_T d1 = ws_delta_mb(ws0, ws1);
    CHECK(caught == 16, "CUri CURI_MAGIC unwind caught=%d", caught);
    CHECK(d1 < 8u * 1024u * 1024u, "CUri CURI_MAGIC unwind leaked ws_delta=%lu KB", (unsigned long)(d1 >> 10));

    /* 1a-ii: prop_id=11 branch unwind 16 x 2 MiB = 32 MiB if leaked */
    SIZE_T ws2 = current_ws_bytes();
    caught = 0;
    for (int it = 0; it < 16; it++) {
        st.pos = 0;
        st.total = 40 + payload_bytes;
        st.throw_at = 40 + payload_bytes - 65536u;
        st.data = buf_prop;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IPersistStream_Load(ps, &st.iface);
            g_veh_armed = 0;
        } else {
            caught++;
        }
    }
    SIZE_T ws3 = current_ws_bytes();
    SIZE_T d2 = ws_delta_mb(ws2, ws3);
    CHECK(caught == 16, "CUri prop_id=11 unwind caught=%d", caught);
    CHECK(d2 < 8u * 1024u * 1024u, "CUri prop_id=11 unwind leaked ws_delta=%lu KB", (unsigned long)(d2 >> 10));

    /* Normal non-unwinding Load parity */
    {
        const WCHAR *u = L"http://example.com/ok";
        DWORD uchars = (DWORD)wcslen(u);
        BYTE ok_buf[128];
        DWORD ok_hdr[2] = { 0x49525543u, uchars };
        memcpy(ok_buf, ok_hdr, 8);
        memcpy(ok_buf + 8, u, uchars * sizeof(WCHAR));
        st.pos = 0;
        st.total = 8 + uchars * sizeof(WCHAR);
        st.throw_at = 0;
        st.data = ok_buf;
        hr = IPersistStream_Load(ps, &st.iface);
        CHECK(SUCCEEDED(hr), "CUri normal Load hr=%#lx", (unsigned long)hr);
    }

    free(buf_magic);
    free(buf_prop);
    IPersistStream_Release(ps);
}

/* =========================================================================
 * 1b. p2_web_mshtml_classes.cpp: FileProtocol::Start (64 KiB chunk leak)
 * ========================================================================= */
static const GUID kCLSID_FileProtocol =
    { 0x79EAC9E7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

typedef struct {
    IInternetProtocolSink iface;
    LONG refs;
    int do_throw;
} FileMockSink;

static HRESULT STDMETHODCALLTYPE fsink_QI(IInternetProtocolSink *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolSink)) {
        *ppv = This;
        InterlockedIncrement(&((FileMockSink *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fsink_AddRef(IInternetProtocolSink *This) { return (ULONG)InterlockedIncrement(&((FileMockSink *)This)->refs); }
static ULONG STDMETHODCALLTYPE fsink_Release(IInternetProtocolSink *This) { return (ULONG)InterlockedDecrement(&((FileMockSink *)This)->refs); }
static HRESULT STDMETHODCALLTYPE fsink_Switch(IInternetProtocolSink *T, PROTOCOLDATA *d) { (void)T;(void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsink_ReportProgress(IInternetProtocolSink *T, ULONG s, LPCWSTR t) { (void)T;(void)s;(void)t; return S_OK; }
static HRESULT STDMETHODCALLTYPE fsink_ReportData(IInternetProtocolSink *This, DWORD f, ULONG p, ULONG m)
{
    (void)f; (void)p; (void)m;
    if (((FileMockSink *)This)->do_throw)
        RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE fsink_ReportResult(IInternetProtocolSink *T, HRESULT hr, DWORD e, LPCWSTR t) { (void)T;(void)hr;(void)e;(void)t; return S_OK; }

static IInternetProtocolSinkVtbl g_fsink_vtbl = {
    fsink_QI, fsink_AddRef, fsink_Release,
    fsink_Switch, fsink_ReportProgress, fsink_ReportData, fsink_ReportResult
};

static void test_file_protocol_unwind(void)
{
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH], url[MAX_PATH + 32];
    if (!GetTempPathW(MAX_PATH, tdir) || !GetTempFileNameW(tdir, L"fpb", 0, tfile)) {
        CHECK(0, "FileProtocol temp file create failed");
        return;
    }
    HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        char fdata[65536];
        memset(fdata, 'F', sizeof(fdata));
        memcpy(fdata, "hello unwind", 12);
        DWORD wr = 0;
        WriteFile(hf, fdata, sizeof(fdata), &wr, NULL);
        CloseHandle(hf);
    }
    swprintf(url, MAX_PATH + 32, L"file:///%s", tfile);
    for (WCHAR *q = url; *q; q++) if (*q == L'\\') *q = L'/';

    IInternetProtocol *proto = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&proto);
    CHECK(SUCCEEDED(hr) && proto != NULL, "CoCreateInstance(CLSID_FileProtocol) hr=%#lx", (unsigned long)hr);
    if (!proto) { DeleteFileW(tfile); return; }

    FileMockSink sink;
    sink.iface.lpVtbl = &g_fsink_vtbl;
    sink.refs = 1;
    sink.do_throw = 1;

    /* 256 iterations x 64 KiB chunk = 16 MiB leaked before fix */
    SIZE_T ws0 = current_ws_bytes();
    int caught = 0;
    for (int it = 0; it < 256; it++) {
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            IInternetProtocol_Start(proto, url, &sink.iface, NULL, 0, 0);
            g_veh_armed = 0;
        } else {
            caught++;
        }
    }
    SIZE_T ws1 = current_ws_bytes();
    SIZE_T d = ws_delta_mb(ws0, ws1);
    CHECK(caught == 256, "FileProtocol unwind caught=%d", caught);
    CHECK(d < 6u * 1024u * 1024u, "FileProtocol unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

    /* Normal Start + Read parity */
    sink.do_throw = 0;
    hr = IInternetProtocol_Start(proto, url, &sink.iface, NULL, 0, 0);
    CHECK(SUCCEEDED(hr), "FileProtocol normal Start hr=%#lx", (unsigned long)hr);
    char rbuf[32];
    ULONG got = 0;
    memset(rbuf, 0, sizeof(rbuf));
    hr = IInternetProtocol_Read(proto, rbuf, 12, &got);
    CHECK((hr == S_OK || hr == S_FALSE) && got == 12 && memcmp(rbuf, "hello unwind", 12) == 0,
          "FileProtocol Read hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);

    IInternetProtocol_Release(proto);
    DeleteFileW(tfile);
}

/* =========================================================================
 * 2. mshtml_xhr.cpp: IHTMLXMLHttpRequest::get_responseXML unwind leak
 * ========================================================================= */
static const GUID kCLSID_DOMDocument_x =
    { 0x2933BF90, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };

struct xhr_srv {
    SOCKET ls;
    size_t body_len;
    volatile LONG stop;
};

static DWORD WINAPI xhr_srv_thread(void *arg)
{
    struct xhr_srv *s = (struct xhr_srv *)arg;
    char *body = (char *)malloc(s->body_len);
    if (!body) return 1;
    memcpy(body, "<r>", 3);
    memset(body + 3, 'x', s->body_len - 7);
    memcpy(body + s->body_len - 4, "</r>", 4);

    while (!s->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        recv(c, req, sizeof(req), 0);
        char hdr[256];
        int hn = snprintf(hdr, sizeof(hdr),
                          "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                          (unsigned long)s->body_len);
        send(c, hdr, hn, 0);
        size_t off = 0;
        while (off < s->body_len) {
            int k = send(c, body + off, (int)((s->body_len - off) > 65536 ? 65536 : (s->body_len - off)), 0);
            if (k <= 0) break;
            off += (size_t)k;
        }
        closesocket(c);
    }
    free(body);
    return 0;
}

typedef struct {
    IClassFactory iface;
    LONG refs;
    int hits;
} ThrowDomFactory;

static HRESULT STDMETHODCALLTYPE tdf_QI(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = This;
        InterlockedIncrement(&((ThrowDomFactory *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tdf_AddRef(IClassFactory *This) { return (ULONG)InterlockedIncrement(&((ThrowDomFactory *)This)->refs); }
static ULONG STDMETHODCALLTYPE tdf_Release(IClassFactory *This) { return (ULONG)InterlockedDecrement(&((ThrowDomFactory *)This)->refs); }
static HRESULT STDMETHODCALLTYPE tdf_CreateInstance(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)outer; (void)riid; (void)ppv;
    ((ThrowDomFactory *)This)->hits++;
    RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT STDMETHODCALLTYPE tdf_LockServer(IClassFactory *T, BOOL l) { (void)T;(void)l; return S_OK; }

static IClassFactoryVtbl g_tdf_vtbl = {
    tdf_QI, tdf_AddRef, tdf_Release, tdf_CreateInstance, tdf_LockServer
};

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

static void test_mshtml_xhr_responsexml_unwind(void)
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
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 4) == 0, "xhr bind/listen failed");
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    unsigned short port = ntohs(sa.sin_port);

    struct xhr_srv srv = { ls, 2u * 1024u * 1024u, 0 };
    HANDLE th = CreateThread(NULL, 0, xhr_srv_thread, &srv, 0, NULL);

    IHTMLDocument2 *doc = NULL;
    IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
    CHECK(xhr != NULL, "create_mshtml_xhr failed");
    if (xhr) {
        WCHAR urlw[128];
        swprintf(urlw, 128, L"http://127.0.0.1:%u/test.xml", (unsigned)port);
        BSTR bm = SysAllocString(L"GET");
        BSTR bu = SysAllocString(urlw);
        VARIANT vfalse, vempty;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&vempty); vempty.vt = VT_EMPTY;
        HRESULT hr = IHTMLXMLHttpRequest_open(xhr, bm, bu, vfalse, vempty, vempty);
        CHECK(SUCCEEDED(hr), "xhr open hr=%#lx", (unsigned long)hr);
        hr = IHTMLXMLHttpRequest_send(xhr, vempty);
        CHECK(SUCCEEDED(hr), "xhr send hr=%#lx", (unsigned long)hr);
        SysFreeString(bm);
        SysFreeString(bu);

        ThrowDomFactory tdf = { { &g_tdf_vtbl }, 1, 0 };
        DWORD cookie = 0;
        hr = CoRegisterClassObject(&kCLSID_DOMDocument_x, (IUnknown *)&tdf.iface,
                                   CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        CHECK(SUCCEEDED(hr), "CoRegisterClassObject(DOMDocument) hr=%#lx", (unsigned long)hr);

        /* 16 x 2 MiB snap = 32 MiB leaked before fix */
        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int it = 0; it < 16; it++) {
            IDispatch *disp = NULL;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IHTMLXMLHttpRequest_get_responseXML(xhr, &disp);
                g_veh_armed = 0;
                if (disp) IDispatch_Release(disp);
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T d = ws_delta_mb(ws0, ws1);
        CHECK(caught == 16 && tdf.hits == 16, "xhr get_responseXML unwind caught=%d hits=%d", caught, tdf.hits);
        CHECK(d < 8u * 1024u * 1024u, "xhr get_responseXML unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

        if (cookie) CoRevokeClassObject(cookie);

        /* Normal get_responseXML parity after revoking custom factory */
        IDispatch *ok_disp = NULL;
        hr = IHTMLXMLHttpRequest_get_responseXML(xhr, &ok_disp);
        CHECK(SUCCEEDED(hr) && ok_disp != NULL, "xhr normal get_responseXML hr=%#lx disp=%p", (unsigned long)hr, (void *)ok_disp);
        if (ok_disp) IDispatch_Release(ok_disp);

        IHTMLXMLHttpRequest_Release(xhr);
    }
    if (doc) IHTMLDocument2_Release(doc);

    srv.stop = 1;
    closesocket(ls);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    WSACleanup();
}

/* =========================================================================
 * 3. winrt_classes_ext.cpp: DataWriter::StoreAsync unwind leak
 * ========================================================================= */
typedef void *HSTRING_;
static const GUID kIID_IDataWriterFactory =
    { 0x338c67c2, 0x8b84, 0x4c2b, { 0x9c,0x50,0x7b,0x87,0x67,0x84,0x7a,0x1f } };
static const GUID kIID_IOutputStream =
    { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtbl_;

typedef struct {
    IInspVtbl_ base;
    HRESULT (WINAPI *CreateDataWriter)(void *, void *, void **);
} IDataWriterFactoryVtbl_;
typedef struct { IDataWriterFactoryVtbl_ *v; } IDataWriterFactory_;

typedef struct {
    IInspVtbl_ base;
    HRESULT (WINAPI *get_UnstoredBufferLength)(void *, uint32_t *);
    HRESULT (WINAPI *get_UnicodeEncoding)(void *, int32_t *);
    HRESULT (WINAPI *put_UnicodeEncoding)(void *, int32_t);
    HRESULT (WINAPI *get_ByteOrder)(void *, int32_t *);
    HRESULT (WINAPI *put_ByteOrder)(void *, int32_t);
    HRESULT (WINAPI *WriteByte)(void *, uint8_t);
    HRESULT (WINAPI *WriteBytes)(void *, uint32_t, const uint8_t *);
    HRESULT (WINAPI *WriteBuffer)(void *, void *);
    HRESULT (WINAPI *WriteBufferRange)(void *, void *, uint32_t, uint32_t);
    HRESULT (WINAPI *WriteBoolean)(void *, uint8_t);
    HRESULT (WINAPI *WriteGuid)(void *, GUID);
    HRESULT (WINAPI *WriteInt16)(void *, int16_t);
    HRESULT (WINAPI *WriteInt32)(void *, int32_t);
    HRESULT (WINAPI *WriteInt64)(void *, int64_t);
    HRESULT (WINAPI *WriteUInt16)(void *, uint16_t);
    HRESULT (WINAPI *WriteUInt32)(void *, uint32_t);
    HRESULT (WINAPI *WriteUInt64)(void *, uint64_t);
    HRESULT (WINAPI *WriteSingle)(void *, float);
    HRESULT (WINAPI *WriteDouble)(void *, double);
    HRESULT (WINAPI *WriteDateTime)(void *, int64_t);
    HRESULT (WINAPI *WriteTimeSpan)(void *, int64_t);
    HRESULT (WINAPI *WriteString)(void *, HSTRING_, uint32_t *);
    HRESULT (WINAPI *MeasureString)(void *, HSTRING_, uint32_t *);
    HRESULT (WINAPI *StoreAsync)(void *, void **);
} IDataWriterVtbl_;
typedef struct { IDataWriterVtbl_ *v; } IDataWriter_;

typedef struct {
    IInspVtbl_ *v;
    LONG refs;
    int throws;
} ThrowOutStream;

static HRESULT WINAPI tos_QI(void *This, REFIID riid, void **ppv)
{
    ThrowOutStream *s = (ThrowOutStream *)This;
    if (IsEqualIID(riid, &kIID_IOutputStream)) {
        s->throws++;
        RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = This;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tos_AddRef(void *This) { return (ULONG)InterlockedIncrement(&((ThrowOutStream *)This)->refs); }
static ULONG WINAPI tos_Release(void *This) { return (ULONG)InterlockedDecrement(&((ThrowOutStream *)This)->refs); }
static HRESULT WINAPI tos_GetIids(void *T, ULONG *c, GUID **g) { (void)T; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI tos_GetName(void *T, HSTRING_ *n) { (void)T; *n = NULL; return S_OK; }
static HRESULT WINAPI tos_GetTrust(void *T, int *l) { (void)T; *l = 0; return S_OK; }

static IInspVtbl_ g_tos_vtbl = { tos_QI, tos_AddRef, tos_Release, tos_GetIids, tos_GetName, tos_GetTrust };

static void test_winrt_datawriter_unwind(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *pfn_RoInit)(int);
    typedef HRESULT (WINAPI *pfn_WCS)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *pfn_WDS)(HSTRING_);
    typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_, REFIID, void **);
    pfn_RoInit pRoInit = hcb ? (pfn_RoInit)(void *)GetProcAddress(hcb, "RoInitialize") : NULL;
    pfn_WCS pWCS = hcb ? (pfn_WCS)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pfn_WDS pWDS = hcb ? (pfn_WDS)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    pfn_RoGetAF pRoGetAF = hcb ? (pfn_RoGetAF)(void *)GetProcAddress(hcb, "RoGetActivationFactory") : NULL;
    CHECK(pWCS && pWDS && pRoGetAF, "combase WinRT exports missing");
    if (!pWCS || !pWDS || !pRoGetAF) return;
    if (pRoInit) pRoInit(1);

    const WCHAR *cls_name = L"Windows.Storage.Streams.DataWriter";
    HSTRING_ hs = NULL;
    HRESULT hr = pWCS(cls_name, (UINT32)wcslen(cls_name), &hs);
    CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString hr=%#lx", (unsigned long)hr);
    IDataWriterFactory_ *fac = NULL;
    hr = pRoGetAF(hs, &kIID_IDataWriterFactory, (void **)&fac);
    pWDS(hs);
    CHECK(SUCCEEDED(hr) && fac != NULL, "RoGetActivationFactory(DataWriter) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    ThrowOutStream tos = { &g_tos_vtbl, 1, 0 };
    IDataWriter_ *dw = NULL;
    hr = fac->v->CreateDataWriter(fac, &tos, (void **)&dw);
    fac->v->base.Release(fac);
    CHECK(SUCCEEDED(hr) && dw != NULL, "CreateDataWriter hr=%#lx", (unsigned long)hr);
    if (!dw) return;

    const uint32_t kLen = 2u * 1024u * 1024u;
    uint8_t *src = (uint8_t *)malloc(kLen);
    CHECK(src != NULL, "DataWriter 2 MiB src alloc");
    if (src) {
        memset(src, 0x5A, kLen);
        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int it = 0; it < 16; it++) {
            hr = dw->v->WriteBytes(dw, kLen, src);
            if (FAILED(hr)) { CHECK(0, "WriteBytes iter %d hr=%#lx", it, (unsigned long)hr); break; }
            void *op = NULL;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                dw->v->StoreAsync(dw, &op);
                g_veh_armed = 0;
                if (op) ((IUnknown *)op)->lpVtbl->Release((IUnknown *)op);
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T d = ws_delta_mb(ws0, ws1);
        CHECK(caught == 16 && tos.throws == 16, "DataWriter StoreAsync unwind caught=%d throws=%d", caught, tos.throws);
        CHECK(d < 8u * 1024u * 1024u, "DataWriter StoreAsync unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));
        free(src);
    }
    dw->v->base.Release(dw);
}

/* =========================================================================
 * 4. d2d1_effect.cpp: ID2D1Effect::SetValue (T_IUNKNOWN) unwind across AddRef
 * ========================================================================= */
static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
static const GUID kIID_IDXGIDevice =
    { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c,0x32,0x88,0xfd,0x5f,0x44,0xc8,0x4c } };
static const GUID kCLSID_UnwindCustomFx =
    { 0x5b8f1440, 0x3a21, 0x4c9e, { 0x81,0x72,0x93,0x4a,0xbc,0xde,0xf0,0x12 } };

typedef struct {
    IUnknown iface;
    LONG refs;
} MockFxImpl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *);
    HRESULT (WINAPI *PrepareForRender)(void *, UINT32);
    HRESULT (WINAPI *SetGraph)(void *, void *);
} MockFxImplVtbl;

static HRESULT WINAPI mfx_QI(void *T, REFIID r, void **p) { (void)r; *p = T; InterlockedIncrement(&((MockFxImpl *)T)->refs); return S_OK; }
static ULONG   WINAPI mfx_AddRef(void *T) { return (ULONG)InterlockedIncrement(&((MockFxImpl *)T)->refs); }
static ULONG   WINAPI mfx_Release(void *T) { ULONG r = (ULONG)InterlockedDecrement(&((MockFxImpl *)T)->refs); if (!r) free(T); return r; }
static HRESULT WINAPI mfx_Init(void *T, void *c, void *g) { (void)T;(void)c;(void)g; return S_OK; }
static HRESULT WINAPI mfx_Prep(void *T, UINT32 t) { (void)T;(void)t; return S_OK; }
static HRESULT WINAPI mfx_SetGraph(void *T, void *g) { (void)T;(void)g; return S_OK; }

static MockFxImplVtbl g_mfx_vtbl = { mfx_QI, mfx_AddRef, mfx_Release, mfx_Init, mfx_Prep, mfx_SetGraph };

static HRESULT WINAPI mfx_factory(IUnknown **out)
{
    MockFxImpl *o = (MockFxImpl *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->iface.lpVtbl = (IUnknownVtbl *)&g_mfx_vtbl;
    o->refs = 1;
    *out = &o->iface;
    return S_OK;
}

typedef struct {
    const WCHAR *propertyName;
    HRESULT (WINAPI *setFunction)(IUnknown *, const BYTE *, UINT32);
    HRESULT (WINAPI *getFunction)(const IUnknown *, BYTE *, UINT32, UINT32 *);
} D2D1_PROP_BINDING_T;

static int g_d2d_set_hits = 0;
static int g_d2d_set_throw = 1;

static HRESULT WINAPI mfx_set_prop(IUnknown *fx, const BYTE *data, UINT32 sz)
{
    (void)fx; (void)data; (void)sz;
    g_d2d_set_hits++;
    if (g_d2d_set_throw) RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mfx_get_prop(const IUnknown *fx, BYTE *data, UINT32 sz, UINT32 *act)
{
    (void)fx;
    if (data && sz >= 4) memset(data, 0, 4);
    if (act) *act = 4;
    return S_OK;
}

#define VCALL(obj, idx) (((void **)(*(void **)(obj)))[(idx)])

static void test_d2d1_effect_setvalue_unwind(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    if (!hd2d || !hd3d) return;
    typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(int, REFIID, const void *, void **);
    typedef HRESULT (WINAPI *pfn_D3D11CreateDevice)(void *, int, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
    pfn_D2D1CreateFactory pD2D = (pfn_D2D1CreateFactory)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    pfn_D3D11CreateDevice pD3D = (pfn_D3D11CreateDevice)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    if (!pD2D || !pD3D) return;

    IUnknown *fac = NULL, *d3d = NULL, *d3d_ctx = NULL, *dxgi = NULL, *d2dev = NULL, *dc = NULL, *fx = NULL;
    UINT fl = 0;
    HRESULT hr = pD2D(0 /* SINGLE_THREADED */, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory1 hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    hr = pD3D(NULL, 1 /* HARDWARE */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7 /* SDK_VERSION */, (void **)&d3d, &fl, (void **)&d3d_ctx);
    if (FAILED(hr))
        hr = pD3D(NULL, 5 /* WARP */, NULL, 0x20, NULL, 0, 7, (void **)&d3d, &fl, (void **)&d3d_ctx);
    if (FAILED(hr) || !d3d) {
        IUnknown_Release(fac);
        return;
    }
    hr = IUnknown_QueryInterface(d3d, &kIID_IDXGIDevice, (void **)&dxgi);
    if (SUCCEEDED(hr) && dxgi) {
        /* ID2D1Factory1::CreateDevice is slot 17 */
        typedef HRESULT (WINAPI *fn_CreateDevice)(void *, void *, void **);
        hr = ((fn_CreateDevice)VCALL(fac, 17))(fac, dxgi, (void **)&d2dev);
    }
    if (SUCCEEDED(hr) && d2dev) {
        /* ID2D1Device::CreateDeviceContext is slot 4 */
        typedef HRESULT (WINAPI *fn_CreateDC)(void *, UINT, void **);
        hr = ((fn_CreateDC)VCALL(d2dev, 4))(d2dev, 0, (void **)&dc);
    }
    if (SUCCEEDED(hr) && dc) {
        static const WCHAR xml[] =
            L"<?xml version='1.0'?>"
            L"<Effect>"
            L"  <Property name='DisplayName' type='string' value='UnwindFx'/>"
            L"  <Property name='Author' type='string' value='Test'/>"
            L"  <Property name='Category' type='string' value='Test'/>"
            L"  <Property name='Description' type='string' value='Test'/>"
            L"  <Inputs><Input name='Source'/></Inputs>"
            L"  <Property name='Val' type='uint32' value='0'/>"
            L"</Effect>";
        D2D1_PROP_BINDING_T bind = { L"Val", mfx_set_prop, mfx_get_prop };
        /* ID2D1Factory1::RegisterEffectFromString is slot 23 */
        typedef HRESULT (WINAPI *fn_RegFx)(void *, REFCLSID, const WCHAR *, const D2D1_PROP_BINDING_T *, UINT32, HRESULT (WINAPI *)(IUnknown **));
        hr = ((fn_RegFx)VCALL(fac, 23))(fac, &kCLSID_UnwindCustomFx, xml, &bind, 1, mfx_factory);
        CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=%#lx", (unsigned long)hr);
        /* ID2D1DeviceContext::CreateEffect is slot 63 */
        typedef HRESULT (WINAPI *fn_CreateEffect)(void *, REFCLSID, void **);
        hr = ((fn_CreateEffect)VCALL(dc, 63))(dc, &kCLSID_UnwindCustomFx, (void **)&fx);
    }
    CHECK(fx != NULL, "CreateEffect(UnwindCustomFx) hr=%#lx", (unsigned long)hr);
    if (fx) {
        /* ID2D1Properties::SetValue is slot 9 */
        typedef HRESULT (WINAPI *fn_SetValue)(void *, UINT32, UINT32, const BYTE *, UINT32);
        fn_SetValue pSetValue = (fn_SetValue)VCALL(fx, 9);
        UINT32 v = 42;
        g_d2d_set_hits = 0;
        g_d2d_set_throw = 1;
        int caught = 0;
        for (int it = 0; it < 64; it++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                pSetValue(fx, 0, 0, (const BYTE *)&v, (UINT32)sizeof(v));
                g_veh_armed = 0;
            } else {
                caught++;
            }
        }
        CHECK(caught == 64 && g_d2d_set_hits == 64, "D2D1 CustomEffect::SetValue unwind caught=%d hits=%d", caught, g_d2d_set_hits);

        /* Verify factory lock wasn't leaked and normal SetValue works (both custom & P_CACHED) */
        g_d2d_set_throw = 0;
        hr = pSetValue(fx, 0, 0, (const BYTE *)&v, (UINT32)sizeof(v));
        CHECK(SUCCEEDED(hr), "D2D1 CustomEffect::SetValue custom after unwind hr=%#lx", (unsigned long)hr);
        BOOL cached = TRUE;
        hr = pSetValue(fx, 0x80000006u /* D2D1_PROPERTY_CACHED */, 0, (const BYTE *)&cached, (UINT32)sizeof(cached));
        CHECK(SUCCEEDED(hr), "D2D1 CustomEffect::SetValue P_CACHED hr=%#lx", (unsigned long)hr);
        IUnknown_Release(fx);
    }
    if (dc) IUnknown_Release(dc);
    if (d2dev) IUnknown_Release(d2dev);
    if (dxgi) IUnknown_Release(dxgi);
    if (d3d_ctx) IUnknown_Release(d3d_ctx);
    if (d3d) IUnknown_Release(d3d);
    IUnknown_Release(fac);
}

/* =========================================================================
 * 5. mf_ext_asf.cpp: IMFASFContentInfo::ParseHeader & GenerateHeader unwind
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock)(void *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(void *);
    HRESULT (WINAPI *GetCurrentLength)(void *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(void *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(void *, DWORD *);
} IMFMediaBufferVtbl_;

typedef struct {
    IMFMediaBufferVtbl_ *v;
    LONG refs;
    BYTE *data;
    DWORD len;
    int throw_on_lock;
    int throw_on_unlock;
    int throws;
} ThrowMfBuf;

static HRESULT WINAPI tmfb_QI(void *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = This; InterlockedIncrement(&((ThrowMfBuf *)This)->refs); return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tmfb_AddRef(void *This) { return (ULONG)InterlockedIncrement(&((ThrowMfBuf *)This)->refs); }
static ULONG WINAPI tmfb_Release(void *This) { return (ULONG)InterlockedDecrement(&((ThrowMfBuf *)This)->refs); }
static HRESULT WINAPI tmfb_Lock(void *This, BYTE **pp, DWORD *pmax, DWORD *pcur)
{
    ThrowMfBuf *b = (ThrowMfBuf *)This;
    if (b->throw_on_lock) { b->throws++; RaiseException(EXC_UNWIND_B, 0, 0, NULL); }
    *pp = b->data;
    if (pmax) *pmax = b->len;
    if (pcur) *pcur = b->len;
    return S_OK;
}
static HRESULT WINAPI tmfb_Unlock(void *This)
{
    ThrowMfBuf *b = (ThrowMfBuf *)This;
    if (b->throw_on_unlock) { b->throws++; RaiseException(EXC_UNWIND_B, 0, 0, NULL); }
    return S_OK;
}
static HRESULT WINAPI tmfb_GetCur(void *This, DWORD *p) { *p = ((ThrowMfBuf *)This)->len; return S_OK; }
static HRESULT WINAPI tmfb_SetCur(void *This, DWORD n) { ((ThrowMfBuf *)This)->len = n; return S_OK; }
static HRESULT WINAPI tmfb_GetMax(void *This, DWORD *p) { *p = ((ThrowMfBuf *)This)->len; return S_OK; }

static IMFMediaBufferVtbl_ g_tmfb_vtbl = {
    tmfb_QI, tmfb_AddRef, tmfb_Release, tmfb_Lock, tmfb_Unlock, tmfb_GetCur, tmfb_SetCur, tmfb_GetMax
};

static void test_mf_asf_parse_header_unwind(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    typedef HRESULT (WINAPI *pfn_MFCreateASFContentInfo)(void **);
    pfn_MFCreateASFContentInfo pCreate = hmf ? (pfn_MFCreateASFContentInfo)(void *)GetProcAddress(hmf, "MFCreateASFContentInfo") : NULL;
    CHECK(pCreate != NULL, "MFCreateASFContentInfo lookup");
    if (!pCreate) return;

    IUnknown *ci = NULL;
    HRESULT hr = pCreate((void **)&ci);
    CHECK(SUCCEEDED(hr) && ci != NULL, "MFCreateASFContentInfo hr=%#lx", (unsigned long)hr);
    if (!ci) return;

    const DWORD kLen = 2u * 1024u * 1024u;
    BYTE *raw = (BYTE *)calloc(1, kLen);
    CHECK(raw != NULL, "ASF 2 MiB buffer alloc");
    if (raw) {
        ThrowMfBuf mb = { &g_tmfb_vtbl, 1, raw, kLen, 0, 1, 0 };
        /* IMFASFContentInfo::ParseHeader is slot 4 */
        typedef HRESULT (WINAPI *fn_ParseHeader)(void *, void *, ULONGLONG);
        fn_ParseHeader pParse = (fn_ParseHeader)VCALL(ci, 4);

        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int it = 0; it < 16; it++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                pParse(ci, &mb, 0);
                g_veh_armed = 0;
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T d = ws_delta_mb(ws0, ws1);
        CHECK(caught == 16 && mb.throws == 16, "ASF ParseHeader unwind caught=%d throws=%d", caught, mb.throws);
        CHECK(d < 8u * 1024u * 1024u, "ASF ParseHeader unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

        /* Exercise GenerateHeader unwind on Lock with a real profile set on ci */
        typedef HRESULT (WINAPI *pfn_MFCreateASFProfile)(void **);
        typedef HRESULT (WINAPI *fn_SetProfile)(void *, void *);
        typedef HRESULT (WINAPI *fn_GenHeader)(void *, void *, DWORD *);
        pfn_MFCreateASFProfile pCreateProf = (pfn_MFCreateASFProfile)(void *)GetProcAddress(hmf, "MFCreateASFProfile");
        IUnknown *prof = NULL;
        hr = pCreateProf ? pCreateProf((void **)&prof) : E_FAIL;
        CHECK(SUCCEEDED(hr) && prof != NULL, "MFCreateASFProfile hr=%#lx", (unsigned long)hr);
        if (prof) {
            hr = ((fn_SetProfile)VCALL(ci, 7))(ci, prof);
            CHECK(SUCCEEDED(hr), "IMFASFContentInfo::SetProfile hr=%#lx", (unsigned long)hr);
            IUnknown_Release(prof);

            fn_GenHeader pGen = (fn_GenHeader)VCALL(ci, 5);
            mb.throw_on_lock = 1;
            mb.throw_on_unlock = 0;
            mb.throws = 0;
            int gen_caught = 0;
            for (int it = 0; it < 8; it++) {
                DWORD sz = 0;
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    pGen(ci, &mb, &sz);
                    g_veh_armed = 0;
                } else {
                    gen_caught++;
                }
            }
            CHECK(gen_caught == 8 && mb.throws == 8, "ASF GenerateHeader unwind caught=%d throws=%d", gen_caught, mb.throws);

            /* Normal non-throwing GenerateHeader succeeds with sz > 0 */
            mb.throw_on_lock = 0;
            mb.throw_on_unlock = 0;
            DWORD ok_sz = 0;
            hr = pGen(ci, &mb, &ok_sz);
            CHECK(SUCCEEDED(hr) && ok_sz > 0, "ASF GenerateHeader normal hr=%#lx sz=%lu", (unsigned long)hr, (unsigned long)ok_sz);
        }
        free(raw);
    }
    IUnknown_Release(ci);
}

/* =========================================================================
 * 6. mfformat.cpp: MFInitMediaTypeFromAMMediaType (Audio/WaveFormatEx) unwind
 * ========================================================================= */
static const GUID kMFMediaType_Audio =
    { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID kFORMAT_WaveFormatEx =
    { 0x05589f81, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_TEST;

typedef struct {
    void *slots[32];
} MockMtVtbl;

typedef struct {
    MockMtVtbl *v;
    LONG refs;
    int throws;
} ThrowMediaType;

static HRESULT WINAPI tmt_QI(void *T, REFIID r, void **p) { (void)T;(void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI tmt_AddRef(void *T) { return (ULONG)InterlockedIncrement(&((ThrowMediaType *)T)->refs); }
static ULONG   WINAPI tmt_Release(void *T) { return (ULONG)InterlockedDecrement(&((ThrowMediaType *)T)->refs); }
static HRESULT WINAPI tmt_Throw(void *This)
{
    ((ThrowMediaType *)This)->throws++;
    RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    return E_FAIL;
}

static void test_mf_am_media_type_unwind(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pfn_MFInitMTFromAM)(void *, const AM_MEDIA_TYPE_TEST *);
    pfn_MFInitMTFromAM pInit = hmf ? (pfn_MFInitMTFromAM)(void *)GetProcAddress(hmf, "MFInitMediaTypeFromAMMediaType") : NULL;
    CHECK(pInit != NULL, "MFInitMediaTypeFromAMMediaType lookup");
    if (!pInit) return;

    MockMtVtbl vtbl;
    vtbl.slots[0] = (void *)tmt_QI;
    vtbl.slots[1] = (void *)tmt_AddRef;
    vtbl.slots[2] = (void *)tmt_Release;
    for (int i = 3; i < 32; i++) vtbl.slots[i] = (void *)tmt_Throw;
    ThrowMediaType mt = { &vtbl, 1, 0 };

    const ULONG kLen = 2u * 1024u * 1024u;
    BYTE *wfx = (BYTE *)calloc(1, kLen);
    CHECK(wfx != NULL, "MF AM_MEDIA_TYPE 2 MiB alloc");
    if (!wfx) return;
    /* Valid 18-byte PCM WAVEFORMATEX header inside 2 MiB cbFormat block */
    WORD tag = 1, ch = 2, align = 4, bits = 16;
    DWORD rate = 44100, avg = 176400;
    memcpy(wfx + 0, &tag, 2);
    memcpy(wfx + 2, &ch, 2);
    memcpy(wfx + 4, &rate, 4);
    memcpy(wfx + 8, &avg, 4);
    memcpy(wfx + 12, &align, 2);
    memcpy(wfx + 14, &bits, 2);

    AM_MEDIA_TYPE_TEST am;
    memset(&am, 0, sizeof(am));
    am.majortype = kMFMediaType_Audio;
    am.formattype = kFORMAT_WaveFormatEx;
    am.cbFormat = kLen;
    am.pbFormat = wfx;

    SIZE_T ws0 = current_ws_bytes();
    int caught = 0;
    for (int it = 0; it < 16; it++) {
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            pInit(&mt, &am);
            g_veh_armed = 0;
        } else {
            caught++;
        }
    }
    SIZE_T ws1 = current_ws_bytes();
    SIZE_T d = ws_delta_mb(ws0, ws1);
    CHECK(caught == 16 && mt.throws == 16, "MFInitMediaTypeFromAMMediaType unwind caught=%d throws=%d", caught, mt.throws);
    CHECK(d < 8u * 1024u * 1024u, "MFInitMediaTypeFromAMMediaType unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

    /* Also verify Video (FORMAT_VideoInfo -> MFInitMediaTypeFromVideoInfoHeader) 2 MiB unwind cleanup */
    {
        static const GUID kMFMediaType_Video =
            { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
        static const GUID kFORMAT_VideoInfo =
            { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
        memset(wfx, 0, kLen);
        /* VIDEOINFOHEADER (88 B): BITMAPINFOHEADER starts at offset 48 */
        DWORD bi_sz = 40;
        LONG bi_w = 64, bi_h = 48;
        WORD bi_pl = 1, bi_bpp = 32;
        memcpy(wfx + 48, &bi_sz, 4);
        memcpy(wfx + 52, &bi_w, 4);
        memcpy(wfx + 56, &bi_h, 4);
        memcpy(wfx + 60, &bi_pl, 2);
        memcpy(wfx + 62, &bi_bpp, 2);

        AM_MEDIA_TYPE_TEST vam;
        memset(&vam, 0, sizeof(vam));
        vam.majortype = kMFMediaType_Video;
        vam.formattype = kFORMAT_VideoInfo;
        vam.cbFormat = kLen;
        vam.pbFormat = wfx;

        mt.throws = 0;
        SIZE_T vws0 = current_ws_bytes();
        int vcaught = 0;
        for (int it = 0; it < 16; it++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                pInit(&mt, &vam);
                g_veh_armed = 0;
            } else {
                vcaught++;
            }
        }
        SIZE_T vws1 = current_ws_bytes();
        SIZE_T vd = ws_delta_mb(vws0, vws1);
        CHECK(vcaught == 16 && mt.throws == 16, "MFInitMediaTypeFromVideoInfoHeader unwind caught=%d throws=%d", vcaught, mt.throws);
        CHECK(vd < 8u * 1024u * 1024u, "MFInitMediaTypeFromVideoInfoHeader unwind leaked ws_delta=%lu KB", (unsigned long)(vd >> 10));
    }
    free(wfx);
}

/* =========================================================================
 * 7. advapi32_ext.cpp: TreeSetNamedSecurityInfoW unwind leak (root_buf + path)
 * ========================================================================= */
static int g_tree_throw = 0;
static int g_tree_hits = 0;

static VOID WINAPI tree_progress_cb(LPWSTR pObjectName, DWORD Status, PPROG_INVOKE_SETTING pInvokeSetting, PVOID Args, BOOL SecuritySet)
{
    (void)pObjectName; (void)Status; (void)pInvokeSetting; (void)Args; (void)SecuritySet;
    g_tree_hits++;
    if (g_tree_throw)
        RaiseException(EXC_UNWIND_B, 0, 0, NULL);
}

static void test_advapi32_tree_sec_unwind(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    typedef VOID (WINAPI *fn_tree_progress_t)(LPWSTR, DWORD, PPROG_INVOKE_SETTING, PVOID, BOOL);
    typedef DWORD (WINAPI *pfn_TreeSet)(LPWSTR, SE_OBJECT_TYPE, SECURITY_INFORMATION, PSID, PSID, PACL, PACL,
                                        DWORD, fn_tree_progress_t, PROG_INVOKE_SETTING, PVOID);
    pfn_TreeSet pTreeSet = hadv ? (pfn_TreeSet)(void *)GetProcAddress(hadv, "TreeSetNamedSecurityInfoW") : NULL;
    CHECK(pTreeSet != NULL, "TreeSetNamedSecurityInfoW lookup");
    if (!pTreeSet) return;

    WCHAR tdir[MAX_PATH], root[MAX_PATH + 64];
    if (!GetTempPathW(MAX_PATH, tdir)) return;
    swprintf(root, MAX_PATH + 64, L"%stree_u1440_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);
    /* Create 256 child entries so path vector in tree_apply_security is non-trivial (~40 KiB per call) */
    WCHAR child[MAX_PATH + 128];
    for (int i = 0; i < 256; i++) {
        swprintf(child, MAX_PATH + 128, L"%s\\entry_unwind_leak_probe_%03d_abcdefghijklmnopqrstuvwxyz.txt", root, i);
        HANDLE hf = CreateFileW(child, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    /* Build a long root path (~512 extra WCHARs -> ~256 KiB path vector across 256 children per call) */
    size_t rlen = wcslen(root);
    size_t extra_segs = 256;
    WCHAR *long_root = (WCHAR *)malloc((rlen + extra_segs * 2 + 2) * sizeof(WCHAR));
    CHECK(long_root != NULL, "long_root alloc");
    if (long_root) {
        memcpy(long_root, root, rlen * sizeof(WCHAR));
        WCHAR *dst = long_root + rlen;
        for (size_t i = 0; i < extra_segs; i++) { *dst++ = L'\\'; *dst++ = L'.'; }
        *dst = 0;

        ACL empty_acl;
        InitializeAcl(&empty_acl, sizeof(empty_acl), ACL_REVISION);

        g_tree_throw = 1;
        g_tree_hits = 0;

        SIZE_T ws0 = current_ws_bytes();
        int caught = 0;
        for (int it = 0; it < 32; it++) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                pTreeSet(long_root, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                         NULL, NULL, &empty_acl, NULL, 1 /* TREE_SEC_INFO_SET */,
                         tree_progress_cb, ProgressInvokeEveryObject, NULL);
                g_veh_armed = 0;
            } else {
                caught++;
            }
        }
        SIZE_T ws1 = current_ws_bytes();
        SIZE_T d = ws_delta_mb(ws0, ws1);
        CHECK(caught == 32 && g_tree_hits == 32, "TreeSetNamedSecurityInfoW unwind caught=%d hits=%d", caught, g_tree_hits);
        CHECK(d < 8u * 1024u * 1024u, "TreeSetNamedSecurityInfoW unwind leaked ws_delta=%lu KB", (unsigned long)(d >> 10));

        /* Normal non-unwinding check on short root (just 1 empty dir) */
        g_tree_throw = 0;
        g_tree_hits = 0;
        WCHAR ok_dir[MAX_PATH + 64];
        swprintf(ok_dir, MAX_PATH + 64, L"%stree_ok_%lu", tdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(ok_dir, NULL);
        DWORD rc = pTreeSet(ok_dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                            NULL, NULL, &empty_acl, NULL, 1,
                            tree_progress_cb, ProgressInvokeEveryObject, NULL);
        CHECK(rc == ERROR_SUCCESS && g_tree_hits >= 1, "TreeSetNamedSecurityInfoW normal rc=%lu hits=%d", (unsigned long)rc, g_tree_hits);
        RemoveDirectoryW(ok_dir);
        free(long_root);
    }

    for (int i = 0; i < 256; i++) {
        swprintf(child, MAX_PATH + 128, L"%s\\entry_unwind_leak_probe_%03d_abcdefghijklmnopqrstuvwxyz.txt", root, i);
        DeleteFileW(child);
    }
    RemoveDirectoryW(root);
}

/* =========================================================================
 * 8. p2_web_ifaces.cpp: tt_p2_web_sax_report_vb_error unwind + safe_read_wstr
 * ========================================================================= */
static const GUID kCLSID_SAXXMLReader60 =
    { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_IVBSAXXMLReader =
    { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID kIID_IVBSAXErrorHandler =
    { 0xD963D3FE, 0x173C, 0x4862, { 0x90,0x95,0xB9,0x2F,0x66,0x99,0x5F,0x52 } };

typedef struct {
    IDispatchVtbl base;
    HRESULT (WINAPI *error)(void *, void *, BSTR *, LONG);
    HRESULT (WINAPI *fatalError)(void *, void *, BSTR *, LONG);
    HRESULT (WINAPI *ignorableWarning)(void *, void *, BSTR *, LONG);
} IVBSAXErrorHandlerVtbl_;

typedef struct {
    IVBSAXErrorHandlerVtbl_ *v;
    LONG refs;
    int do_throw;
    int replace_bstr;
    int hits;
    IUnknown *last_loc;
} ThrowVbErrHandler;

static HRESULT WINAPI tvbe_QI(void *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &kIID_IVBSAXErrorHandler)) {
        *ppv = This;
        InterlockedIncrement(&((ThrowVbErrHandler *)This)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tvbe_AddRef(void *This) { return (ULONG)InterlockedIncrement(&((ThrowVbErrHandler *)This)->refs); }
static ULONG WINAPI tvbe_Release(void *This) { return (ULONG)InterlockedDecrement(&((ThrowVbErrHandler *)This)->refs); }
static HRESULT WINAPI tvbe_GTIC(IDispatch *T, UINT *n) { (void)T; *n = 0; return S_OK; }
static HRESULT WINAPI tvbe_GTI(IDispatch *T, UINT i, LCID l, ITypeInfo **t) { (void)T;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tvbe_GIDN(IDispatch *T, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)T;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI tvbe_Inv(IDispatch *T, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)T;(void)d;(void)r;(void)l;(void)w;(void)p;(void)v;(void)e;(void)a; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI tvbe_Error(void *T, void *loc, BSTR *m, LONG c) { (void)T;(void)loc;(void)m;(void)c; return S_OK; }
static HRESULT WINAPI tvbe_Fatal(void *This, void *loc, BSTR *m, LONG c)
{
    (void)c;
    ThrowVbErrHandler *h = (ThrowVbErrHandler *)This;
    h->hits++;
    if (h->replace_bstr && m) {
        if (*m) SysFreeString(*m);
        *m = SysAllocString(L"replaced_vb_sax_error_message");
    }
    if (h->do_throw) {
        if (loc) {
            IUnknown_AddRef((IUnknown *)loc);
            h->last_loc = (IUnknown *)loc;
        }
        RaiseException(EXC_UNWIND_B, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tvbe_Warn(void *T, void *loc, BSTR *m, LONG c) { (void)T;(void)loc;(void)m;(void)c; return S_OK; }

static IVBSAXErrorHandlerVtbl_ g_tvbe_vtbl = {
    { (void *)tvbe_QI, (void *)tvbe_AddRef, (void *)tvbe_Release, tvbe_GTIC, tvbe_GTI, tvbe_GIDN, tvbe_Inv },
    tvbe_Error, tvbe_Fatal, tvbe_Warn
};

static void test_p2_web_ifaces_sax_unwind(void)
{
    IUnknown *rdr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBSAXXMLReader, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL, "CoCreateInstance(SAXXMLReader60, IVBSAXXMLReader) hr=%#lx", (unsigned long)hr);
    if (!rdr) return;

    /* IVBSAXXMLReader vtable:
     * 0..6 IDispatch, 7 getFeature, 8 putFeature, 9 getProperty, 10 putProperty,
     * 11 entityResolver(get), 12 entityResolver(putref), 13 contentHandler(get), 14 contentHandler(putref),
     * 15 dtdHandler(get), 16 dtdHandler(putref), 17 errorHandler(get), 18 errorHandler(putref),
     * 19 baseURL(get), 20 baseURL(put), 21 secureBaseURL(get), 22 secureBaseURL(put), 23 parse, 24 parseURL */
    typedef HRESULT (WINAPI *fn_putErr)(void *, void *);
    typedef HRESULT (WINAPI *fn_putBase)(void *, BSTR);
    typedef HRESULT (WINAPI *fn_parse)(void *, VARIANT);
    fn_putErr pPutErr = (fn_putErr)VCALL(rdr, 18);
    fn_putBase pPutBase = (fn_putBase)VCALL(rdr, 20);
    fn_parse pParse = (fn_parse)VCALL(rdr, 23);

    /* Exercise safe_read_wstr >64 KiB growth + retained capacity swap via baseURL */
    WCHAR *big_url = (WCHAR *)malloc(140000u * sizeof(WCHAR));
    CHECK(big_url != NULL, "SAX big_url alloc");
    if (big_url) {
        memcpy(big_url, L"http://example.com/", 19 * sizeof(WCHAR));
        for (size_t i = 19; i < 40000; i++) big_url[i] = L'x';
        big_url[40000] = 0;
        BSTR b1 = SysAllocString(big_url);
        hr = pPutBase(rdr, b1);
        CHECK(SUCCEEDED(hr), "IVBSAXXMLReader putBaseURL 80 KiB hr=%#lx", (unsigned long)hr);
        SysFreeString(b1);

        for (size_t i = 19; i < 131072; i++) big_url[i] = L'y';
        big_url[131072] = 0;
        BSTR b2 = SysAllocString(big_url);
        hr = pPutBase(rdr, b2);
        CHECK(SUCCEEDED(hr), "IVBSAXXMLReader putBaseURL 256 KiB growth hr=%#lx", (unsigned long)hr);
        SysFreeString(b2);
        free(big_url);
        BSTR bshort = SysAllocString(L"http://example.com/short.xml");
        pPutBase(rdr, bshort);
        SysFreeString(bshort);
    }

    ThrowVbErrHandler eh = { &g_tvbe_vtbl, 1, 1, 0, 0, NULL };
    hr = pPutErr(rdr, &eh);
    CHECK(SUCCEEDED(hr), "IVBSAXXMLReader put_errorHandler hr=%#lx", (unsigned long)hr);

    /* Invalid XML triggers tt_p2_web_sax_report_vb_error: verify SAXLocatorObj refcount drops to 0
     * after releasing our probe ref post-unwind, including when fatalError replaces [in,out] *BSTR
     * before unwinding (no double-free of original BSTR, no leak of replacement BSTR). */
    VARIANT vbad;
    VariantInit(&vbad);
    vbad.vt = VT_BSTR;
    vbad.bstrVal = SysAllocString(L"<broken><unclosed>");

    int caught = 0;
    ULONG leaked_refs = 0;
    for (int it = 0; it < 32; it++) {
        eh.last_loc = NULL;
        eh.replace_bstr = (it >= 16) ? 1 : 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            pParse(rdr, vbad);
            g_veh_armed = 0;
        } else {
            caught++;
            if (eh.last_loc) {
                ULONG rem = IUnknown_Release(eh.last_loc);
                leaked_refs += rem;
                eh.last_loc = NULL;
            }
        }
    }
    CHECK(caught == 32 && eh.hits == 32, "VBSAX fatalError unwind caught=%d hits=%d", caught, eh.hits);
    CHECK(leaked_refs == 0, "VBSAX fatalError unwind leaked SAXLocatorObj refs=%lu", (unsigned long)leaked_refs);

    /* Normal non-unwinding fatalError (both plain and replacing [in,out] *BSTR) */
    eh.do_throw = 0;
    eh.replace_bstr = 0;
    eh.hits = 0;
    hr = pParse(rdr, vbad);
    CHECK(FAILED(hr) && eh.hits >= 1, "VBSAX normal fatalError hr=%#lx hits=%d", (unsigned long)hr, eh.hits);
    eh.replace_bstr = 1;
    eh.hits = 0;
    hr = pParse(rdr, vbad);
    CHECK(FAILED(hr) && eh.hits >= 1, "VBSAX replace-BSTR normal fatalError hr=%#lx hits=%d", (unsigned long)hr, eh.hits);

    SysFreeString(vbad.bstrVal);
    pPutErr(rdr, NULL);
    IUnknown_Release(rdr);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_curi_load_unwind();
    test_file_protocol_unwind();
    test_mshtml_xhr_responsexml_unwind();
    test_winrt_datawriter_unwind();
    test_d2d1_effect_setvalue_unwind();
    test_mf_asf_parse_header_unwind();
    test_mf_am_media_type_unwind();
    test_advapi32_tree_sec_unwind();
    test_p2_web_ifaces_sax_unwind();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    printf("test_sib_unwind_b_1440: %d passed, %d failed\n", g_pass, g_fail);
    printf("%s\n", g_fail == 0 ? "TEST_SIB_UNWIND_B_1440 OK" : "TEST_SIB_UNWIND_B_1440 FAIL");
    return g_fail ? 1 : 0;
}
