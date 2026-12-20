/*
 * Wave 1383 regression test: Pass-4 Net, TLS, RPC/ORPC, Media, COM/WinRT & Web Siblings.
 * Pins all 14 verified P0/P1/P2 fixes across orpc_types, dshow_classes, webservices_channel,
 * schannel, dnsapi, mfsource, mftransform, dshow_base, p2_web_ifaces, p3_adsldpc, dxva2,
 * combase_ext, winrt, wininet, winhttp, orpc, rpc_rt, taskschd_engine, dplay, ws2_32_ext,
 * audio, oleclip, shlwapi_path, msi_package, and p3_nobuiltin_a.
 */
#define COBJMACROS
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_bad_ptr = (void *)(ULONG_PTR)0x10000;

static void init_ro_page(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        memset(g_ro_page, 0x41, 4096);
        ((WCHAR *)g_ro_page)[12] = 0;
        DWORD old = 0;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
    }
}

/* =========================================================================
 * 1. orpc_types.cpp: thread-safe static init in refiid/out_i4/dispatch_methods/vt_type
 * ========================================================================= */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
} DummyDisp;

static HRESULT WINAPI dd_qi(IDispatch *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *out = self;
        InterlockedIncrement(&((DummyDisp *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dd_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((DummyDisp *)self)->refs); }
static ULONG WINAPI dd_release(IDispatch *self) { return (ULONG)InterlockedDecrement(&((DummyDisp *)self)->refs); }
static HRESULT WINAPI dd_tic(IDispatch *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI dd_ti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dd_ids(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI dd_inv(IDispatch *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, UINT *ae)
{ (void)s; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)vr; (void)ei; (void)ae; return DISP_E_MEMBERNOTFOUND; }

static const IDispatchVtbl g_dd_vtbl = { dd_qi, dd_addref, dd_release, dd_tic, dd_ti, dd_ids, dd_inv };

static DWORD WINAPI orpc_marshal_worker(LPVOID arg)
{
    HANDLE go = (HANDLE)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WaitForSingleObject(go, 5000);
    DummyDisp obj = { &g_dd_vtbl, 1 };
    for (int i = 0; i < 8; i++) {
        IStream *stm = NULL;
        HRESULT hr = CoMarshalInterThreadInterfaceInStream(&IID_IDispatch, (IUnknown *)&obj, &stm);
        if (hr != S_OK || !stm) return 1;
        IDispatch *proxy = NULL;
        hr = CoGetInterfaceAndReleaseStream(stm, &IID_IDispatch, (void **)&proxy);
        if (hr != S_OK || !proxy) return 2;
        UINT tic = 99;
        IDispatch_GetTypeInfoCount(proxy, &tic);
        IDispatch_Release(proxy);
    }
    CoUninitialize();
    return 0;
}

static void test_orpc_types_concurrent(void)
{
    HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, orpc_marshal_worker, go, 0, NULL);
    SetEvent(go);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        DWORD code = 99;
        GetExitCodeThread(th[i], &code);
        CHECK(code == 0, "orpc_marshal_worker[%d] exited %lu", i, code);
        CloseHandle(th[i]);
    }
    CloseHandle(go);
}

/* =========================================================================
 * 2. dshow_classes.cpp & dshow_base.cpp: ReceiveMultiple 32-bit wrap & Renderer
 * ========================================================================= */
static const GUID CLSID_NullRenderer_t = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID IID_IBaseFilter_t = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IMemInputPin_t = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_MediaStreamFilter_t = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID IID_IMediaStreamFilter_t = { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID CLSID_AMMultiMediaStream_t = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID IID_IAMMultiMediaStream_t = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };
static const GUID MSPID_PrimaryVideo_t = { 0xa35ff56a, 0x9fda, 0x11d0, { 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d } };

typedef struct IEnumPins_t IEnumPins_t;
typedef struct IPin_t IPin_t;
typedef struct IMemInputPin_t IMemInputPin_t;
typedef struct IBaseFilter_t IBaseFilter_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IEnumPins_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IEnumPins_t *);
    ULONG (WINAPI *Release)(IEnumPins_t *);
    HRESULT (WINAPI *Next)(IEnumPins_t *, ULONG, IPin_t **, ULONG *);
} IEnumPinsVtbl_t;
struct IEnumPins_t { const IEnumPinsVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBaseFilter_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IBaseFilter_t *);
    ULONG (WINAPI *Release)(IBaseFilter_t *);
    HRESULT (WINAPI *GetClassID)(IBaseFilter_t *, CLSID *);
    HRESULT (WINAPI *Stop)(IBaseFilter_t *);
    HRESULT (WINAPI *Pause)(IBaseFilter_t *);
    HRESULT (WINAPI *Run)(IBaseFilter_t *, LONGLONG);
    HRESULT (WINAPI *GetState)(IBaseFilter_t *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(IBaseFilter_t *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(IBaseFilter_t *, IUnknown **);
    HRESULT (WINAPI *EnumPins)(IBaseFilter_t *, IEnumPins_t **);
} IBaseFilterVtbl_t;
struct IBaseFilter_t { const IBaseFilterVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMemInputPin_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMemInputPin_t *);
    ULONG (WINAPI *Release)(IMemInputPin_t *);
    HRESULT (WINAPI *GetAllocator)(IMemInputPin_t *, IUnknown **);
    HRESULT (WINAPI *NotifyAllocator)(IMemInputPin_t *, IUnknown *, BOOL);
    HRESULT (WINAPI *GetAllocatorRequirements)(IMemInputPin_t *, void *);
    HRESULT (WINAPI *Receive)(IMemInputPin_t *, IUnknown *);
    HRESULT (WINAPI *ReceiveMultiple)(IMemInputPin_t *, IUnknown **, LONG, LONG *);
    HRESULT (WINAPI *ReceiveCanBlock)(IMemInputPin_t *);
} IMemInputPinVtbl_t;
struct IMemInputPin_t { const IMemInputPinVtbl_t *lpVtbl; };

typedef struct IAMMultiMediaStream_t IAMMultiMediaStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMMultiMediaStream_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IAMMultiMediaStream_t *);
    ULONG (WINAPI *Release)(IAMMultiMediaStream_t *);
    HRESULT (WINAPI *GetInformation)(IAMMultiMediaStream_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetMediaStream)(IAMMultiMediaStream_t *, REFCLSID, IUnknown **);
    HRESULT (WINAPI *EnumMediaStreams)(IAMMultiMediaStream_t *, LONG, IUnknown **);
    HRESULT (WINAPI *GetState)(IAMMultiMediaStream_t *, DWORD *);
    HRESULT (WINAPI *SetState)(IAMMultiMediaStream_t *, DWORD);
    HRESULT (WINAPI *GetTime)(IAMMultiMediaStream_t *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(IAMMultiMediaStream_t *, LONGLONG *);
    HRESULT (WINAPI *Seek)(IAMMultiMediaStream_t *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(IAMMultiMediaStream_t *, HANDLE *);
    HRESULT (WINAPI *Initialize)(IAMMultiMediaStream_t *, DWORD, DWORD, IUnknown *);
    HRESULT (WINAPI *GetFilterGraph)(IAMMultiMediaStream_t *, IUnknown **);
    HRESULT (WINAPI *GetFilter)(IAMMultiMediaStream_t *, IBaseFilter_t **);
    HRESULT (WINAPI *AddMediaStream)(IAMMultiMediaStream_t *, IUnknown *, const GUID *, DWORD, IUnknown **);
} IAMMultiMediaStreamVtbl_t;
struct IAMMultiMediaStream_t { const IAMMultiMediaStreamVtbl_t *lpVtbl; };

static void check_mem_input_pin_overflow(IBaseFilter_t *flt, const char *label)
{
    IEnumPins_t *ep = NULL;
    HRESULT hr = flt->lpVtbl->EnumPins(flt, &ep);
    CHECK(hr == S_OK && ep, "%s EnumPins hr=0x%08lx", label, (unsigned long)hr);
    if (!ep) return;
    IPin_t *pin = NULL;
    ULONG got = 0;
    hr = ep->lpVtbl->Next(ep, 1, &pin, &got);
    ep->lpVtbl->Release(ep);
    CHECK(hr == S_OK && got == 1 && pin, "%s Next pin hr=0x%08lx", label, (unsigned long)hr);
    if (!pin) return;
    IMemInputPin_t *mip = NULL;
    hr = ((IUnknown *)pin)->lpVtbl->QueryInterface((IUnknown *)pin, &IID_IMemInputPin_t, (void **)&mip);
    ((IUnknown *)pin)->lpVtbl->Release((IUnknown *)pin);
    CHECK(hr == S_OK && mip, "%s QI IMemInputPin hr=0x%08lx", label, (unsigned long)hr);
    if (!mip) return;

    IUnknown *dummy[2] = { NULL, NULL };
    LONG done = 123;
    /* 0x40000001 * 4 wraps to 4 on i386! Must return E_POINTER without crashing. */
    hr = mip->lpVtbl->ReceiveMultiple(mip, dummy, 0x40000001L, &done);
    CHECK(hr == E_POINTER, "%s ReceiveMultiple(0x40000001) hr=0x%08lx", label, (unsigned long)hr);
    hr = mip->lpVtbl->ReceiveMultiple(mip, dummy, 0x7FFFFFFFL, &done);
    CHECK(hr == E_POINTER, "%s ReceiveMultiple(0x7FFFFFFF) hr=0x%08lx", label, (unsigned long)hr);
    hr = mip->lpVtbl->ReceiveMultiple(mip, dummy, 1, (LONG *)g_ro_page);
    CHECK(hr == E_POINTER, "%s ReceiveMultiple(ro done) hr=0x%08lx", label, (unsigned long)hr);
    mip->lpVtbl->Release(mip);
}

static void test_dshow_receive_multiple_and_renderer(void)
{
    IBaseFilter_t *nr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter_t, (void **)&nr);
    CHECK(hr == S_OK && nr, "CoCreateInstance NullRenderer hr=0x%08lx", (unsigned long)hr);
    if (nr) {
        check_mem_input_pin_overflow(nr, "NullRenderer");
        CHECK(nr->lpVtbl->Pause(nr) >= 0, "NullRenderer Pause");
        CHECK(nr->lpVtbl->Run(nr, 0) >= 0, "NullRenderer Run");
        DWORD st = 99;
        CHECK(nr->lpVtbl->GetState(nr, 0, &st) == S_OK, "NullRenderer GetState");
        CHECK(nr->lpVtbl->Stop(nr) == S_OK, "NullRenderer Stop");
        nr->lpVtbl->Release(nr);
    }

    IAMMultiMediaStream_t *amms = NULL;
    hr = CoCreateInstance(&CLSID_AMMultiMediaStream_t, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream_t, (void **)&amms);
    CHECK(hr == S_OK && amms, "CoCreateInstance AMMultiMediaStream hr=0x%08lx", (unsigned long)hr);
    if (amms) {
        hr = amms->lpVtbl->Initialize(amms, 0 /* STREAMTYPE_READ */, 0, NULL);
        CHECK(hr == S_OK, "AMMS Initialize hr=0x%08lx", (unsigned long)hr);
        IUnknown *ms = NULL;
        hr = amms->lpVtbl->AddMediaStream(amms, NULL, &MSPID_PrimaryVideo_t, 0, &ms);
        if (ms) ms->lpVtbl->Release(ms);
        IBaseFilter_t *msf = NULL;
        hr = amms->lpVtbl->GetFilter(amms, &msf);
        if (hr == S_OK && msf) {
            check_mem_input_pin_overflow(msf, "AMStreamMemInput");
            msf->lpVtbl->Release(msf);
        }
        amms->lpVtbl->Release(amms);
    }
}

/* =========================================================================
 * 3. webservices_channel.cpp: TLS verify param return check & closeAfter on write fail
 * ========================================================================= */
typedef struct { ULONG length; WCHAR *chars; } WS_STRING_t;
typedef struct { ULONG id; void *value; ULONG valueSize; } WS_CHANNEL_PROPERTY_t;
typedef struct { ULONG length; BYTE *bytes; } WS_BYTES_t;
typedef struct { WS_STRING_t url; void *headers; void *extensions; ULONG extensionCount; } WS_ENDPOINT_ADDRESS_t;

static void test_webservices_channel(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary webservices.dll");
    if (!ws) return;
    typedef HRESULT (WINAPI *create_ch_t)(ULONG, ULONG, const WS_CHANNEL_PROPERTY_t *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *open_ch_t)(void *, const WS_ENDPOINT_ADDRESS_t *, const void *, void *);
    typedef HRESULT (WINAPI *close_ch_t)(void *, const void *, void *);
    typedef void (WINAPI *free_ch_t)(void *);
    typedef HRESULT (WINAPI *create_msg_t)(void *, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *init_msg_t)(void *, ULONG, void *, void *);
    typedef HRESULT (WINAPI *wstart_t)(void *, void *, const void *, void *);
    typedef HRESULT (WINAPI *wend_t)(void *, void *, const void *, void *);
    typedef void (WINAPI *free_msg_t)(void *);
    create_ch_t pCreate = (create_ch_t)(void *)GetProcAddress(ws, "WsCreateChannel");
    open_ch_t pOpen = (open_ch_t)(void *)GetProcAddress(ws, "WsOpenChannel");
    close_ch_t pClose = (close_ch_t)(void *)GetProcAddress(ws, "WsCloseChannel");
    free_ch_t pFree = (free_ch_t)(void *)GetProcAddress(ws, "WsFreeChannel");
    create_msg_t pCreateMsg = (create_msg_t)(void *)GetProcAddress(ws, "WsCreateMessageForChannel");
    init_msg_t pInitMsg = (init_msg_t)(void *)GetProcAddress(ws, "WsInitializeMessage");
    wstart_t pWStart = (wstart_t)(void *)GetProcAddress(ws, "WsWriteMessageStart");
    wend_t pWEnd = (wend_t)(void *)GetProcAddress(ws, "WsWriteMessageEnd");
    free_msg_t pFreeMsg = (free_msg_t)(void *)GetProcAddress(ws, "WsFreeMessage");
    CHECK(pCreate && pOpen && pClose && pFree && pCreateMsg && pInitMsg && pWStart && pWEnd && pFreeMsg, "webservices exports");
    if (!pCreate || !pOpen || !pClose || !pFree || !pCreateMsg || !pInitMsg || !pWStart || !pWEnd || !pFreeMsg) return;

    /* Reserve an ephemeral loopback port, then close it so TCP connect fails cleanly */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int slen = sizeof(sa);
    if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        listen(ls, 2) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
        USHORT port = ntohs(sa.sin_port);
        closesocket(ls);
        ls = INVALID_SOCKET;

        ULONG timeout = 1000;
        WS_CHANNEL_PROPERTY_t prop = { 12 /* WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT */, &timeout, sizeof(timeout) };

        /* 3a. NetTCP channel fails connect cleanly on closed port */
        void *tcp_ch = NULL;
        HRESULT hr = pCreate(0x07 /* WS_CHANNEL_TYPE_DUPLEX_SESSION */, 1 /* WS_TCP_CHANNEL_BINDING */, &prop, 1, NULL, &tcp_ch, NULL);
        CHECK(hr == S_OK && tcp_ch, "WsCreateChannel TCP hr=0x%08lx", (unsigned long)hr);
        if (tcp_ch) {
            WCHAR url[64];
            swprintf(url, 64, L"net.tcp://127.0.0.1:%u/test", (unsigned)port);
            WS_ENDPOINT_ADDRESS_t addr;
            memset(&addr, 0, sizeof(addr));
            addr.url.chars = url;
            addr.url.length = (ULONG)wcslen(url);
            hr = pOpen(tcp_ch, &addr, NULL, NULL);
            CHECK(FAILED(hr), "WsOpenChannel TCP to closed port must fail, got 0x%08lx", (unsigned long)hr);
            pClose(tcp_ch, NULL, NULL);
            pFree(tcp_ch);
        }

        /* 3b. HTTPS channel: send to a non-TLS listener fails TLS handshake cleanly */
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        slen = sizeof(sa);
        if (ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            listen(ls, 2) == 0 && getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
            USHORT hport = ntohs(sa.sin_port);
            void *ch = NULL;
            hr = pCreate(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, &prop, 1, NULL, &ch, NULL);
            CHECK(hr == S_OK && ch, "WsCreateChannel HTTP hr=0x%08lx", (unsigned long)hr);
            if (ch) {
                WCHAR url[64];
                swprintf(url, 64, L"https://127.0.0.1:%u/test", (unsigned)hport);
                WS_ENDPOINT_ADDRESS_t addr;
                memset(&addr, 0, sizeof(addr));
                addr.url.chars = url;
                addr.url.length = (ULONG)wcslen(url);
                CHECK(pOpen(ch, &addr, NULL, NULL) == S_OK, "WsOpenChannel HTTPS");
                void *msg = NULL;
                if (pCreateMsg(ch, NULL, 0, &msg, NULL) == S_OK && msg) {
                    pInitMsg(msg, 0 /* WS_BLANK_MESSAGE */, NULL, NULL);
                    pWStart(ch, msg, NULL, NULL);
                    /* Close listening socket so TLS handshake fails immediately */
                    closesocket(ls);
                    ls = INVALID_SOCKET;
                    hr = pWEnd(ch, msg, NULL, NULL);
                    CHECK(FAILED(hr), "WsWriteMessageEnd HTTPS to closed port must fail, got 0x%08lx", (unsigned long)hr);
                    pFreeMsg(msg);
                }
                pClose(ch, NULL, NULL);
                pFree(ch);
            }
        }
    }
    if (ls != INVALID_SOCKET) closesocket(ls);
}

/* =========================================================================
 * 4. schannel.cpp: DTLS client SSL_CTX tracks raw_gen & refreshes X509_STORE
 * ========================================================================= */
#ifndef SP_PROT_DTLS1_2_SERVER
#define SP_PROT_DTLS1_2_SERVER 0x00010000
#endif
#ifndef SP_PROT_DTLS1_2_CLIENT
#define SP_PROT_DTLS1_2_CLIENT 0x00020000
#endif

static PCCERT_CONTEXT make_dtls_cert(void)
{
    BYTE subj_buf[256];
    DWORD subj_len = sizeof(subj_buf);
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=w1383dtls.local", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_buf };

    CERT_ALT_NAME_ENTRY entry;
    memset(&entry, 0, sizeof(entry));
    entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    entry.pwszDNSName = (LPWSTR)L"w1383dtls.local";
    CERT_ALT_NAME_INFO ani = { 1, &entry };
    BYTE san_der[256];
    DWORD san_len = sizeof(san_der);
    if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ani, san_der, &san_len))
        return NULL;

    CERT_EXTENSION ext;
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId = (LPSTR)"2.5.29.17";
    ext.Value.cbData = san_len;
    ext.Value.pbData = san_der;
    CERT_EXTENSIONS exts = { 1, &ext };

    HCRYPTPROV prov = 0;
    WCHAR cname[64];
    swprintf(cname, 64, L"w1383_dtls_%lu", GetCurrentProcessId());
    if (!CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, &exts);
    CryptReleaseContext(prov, 0);
    return cc;
}

static SECURITY_STATUS run_dtls_handshake(CredHandle *c_cred, CredHandle *s_cred)
{
    CtxtHandle c_ctx, s_ctx;
    BOOL have_c = FALSE, have_s = FALSE;
    BYTE cbuf[16384], sbuf[16384];
    DWORD c_len = 0, s_len = 0;
    SECURITY_STATUS cs = SEC_I_CONTINUE_NEEDED, ss = SEC_I_CONTINUE_NEEDED;

    for (int step = 0; step < 24; step++) {
        if (cs == SEC_I_CONTINUE_NEEDED || !have_c) {
            SecBuffer in_b[2] = {
                { s_len, SECBUFFER_TOKEN, s_len ? sbuf : NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc in_d = { SECBUFFER_VERSION, 2, in_b };
            SecBuffer out_b = { sizeof(cbuf), SECBUFFER_TOKEN, cbuf };
            SecBufferDesc out_d = { SECBUFFER_VERSION, 1, &out_b };
            ULONG attr = 0;
            cs = InitializeSecurityContextW(
                c_cred, have_c ? &c_ctx : NULL, (SEC_WCHAR *)L"w1383dtls.local",
                ISC_REQ_DATAGRAM | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY,
                0, 0, s_len ? &in_d : NULL, 0, have_c ? NULL : &c_ctx, &out_d, &attr, NULL);
            s_len = 0;
            if (!have_c && (cs == SEC_I_CONTINUE_NEEDED || cs == SEC_E_OK)) have_c = TRUE;
            c_len = out_b.cbBuffer;
            if (cs < 0 && cs != SEC_E_INCOMPLETE_MESSAGE) break;
        }
        if (c_len > 0 || (ss == SEC_I_CONTINUE_NEEDED && cs != SEC_E_OK)) {
            SecBuffer in_b[2] = {
                { c_len, SECBUFFER_TOKEN, c_len ? cbuf : NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc in_d = { SECBUFFER_VERSION, 2, in_b };
            SecBuffer out_b = { sizeof(sbuf), SECBUFFER_TOKEN, sbuf };
            SecBufferDesc out_d = { SECBUFFER_VERSION, 1, &out_b };
            ULONG attr = 0;
            ss = AcceptSecurityContext(
                s_cred, have_s ? &s_ctx : NULL, &in_d,
                ASC_REQ_DATAGRAM | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY,
                0, have_s ? NULL : &s_ctx, &out_d, &attr, NULL);
            c_len = 0;
            if (!have_s && (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_OK)) have_s = TRUE;
            s_len = out_b.cbBuffer;
            if (ss < 0 && ss != SEC_E_INCOMPLETE_MESSAGE) break;
        }
        if (cs == SEC_E_OK && ss == SEC_E_OK) break;
    }
    if (have_c) DeleteSecurityContext(&c_ctx);
    if (have_s) DeleteSecurityContext(&s_ctx);
    return cs;
}

static void test_schannel_dtls_trust_refresh(void)
{
    PCCERT_CONTEXT cert = make_dtls_cert();
    CHECK(cert != NULL, "make_dtls_cert");
    if (!cert) return;

    /* Acquire DTLS client cred BEFORE adding cert to ROOT store */
    SCHANNEL_CRED csc;
    memset(&csc, 0, sizeof(csc));
    csc.dwVersion = SCHANNEL_CRED_VERSION;
    csc.grbitEnabledProtocols = SP_PROT_DTLS1_2_CLIENT;
    CredHandle c_cred;
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &csc, NULL, NULL, &c_cred, NULL);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle DTLS client st=0x%08lx", (unsigned long)st);

    SCHANNEL_CRED ssc;
    memset(&ssc, 0, sizeof(ssc));
    ssc.dwVersion = SCHANNEL_CRED_VERSION;
    ssc.cCreds = 1;
    ssc.paCred = &cert;
    ssc.grbitEnabledProtocols = SP_PROT_DTLS1_2_SERVER;
    CredHandle s_cred;
    SECURITY_STATUS sst = AcquireCredentialsHandleW(NULL, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &ssc, NULL, NULL, &s_cred, NULL);
    CHECK(sst == SEC_E_OK, "AcquireCredentialsHandle DTLS server st=0x%08lx", (unsigned long)sst);

    if (st == SEC_E_OK && sst == SEC_E_OK) {
        /* 1. Before trusting cert -> must fail verification */
        SECURITY_STATUS r1 = run_dtls_handshake(&c_cred, &s_cred);
        CHECK(r1 < 0, "DTLS before trusting root must fail, got 0x%08lx", (unsigned long)r1);

        /* 2. Add cert to ROOT store and reuse the SAME c_cred -> must refresh X509_STORE and succeed! */
        HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
        CHECK(root != NULL, "CertOpenStore ROOT");
        if (root) {
            PCCERT_CONTEXT added = NULL;
            BOOL ok = CertAddCertificateContextToStore(root, cert, CERT_STORE_ADD_REPLACE_EXISTING, &added);
            CHECK(ok && added, "CertAddCertificateContextToStore ROOT");
            if (ok) {
                SECURITY_STATUS r2 = run_dtls_handshake(&c_cred, &s_cred);
                CHECK(r2 == SEC_E_OK, "DTLS after trusting root with reused cred must succeed, got 0x%08lx", (unsigned long)r2);
                if (added) CertDeleteCertificateFromStore(added);
            }
            CertCloseStore(root, 0);
        }

        /* 3. After removing cert from ROOT store, reusing the SAME c_cred must fail again! */
        SECURITY_STATUS r3 = run_dtls_handshake(&c_cred, &s_cred);
        CHECK(r3 < 0, "DTLS after removing root must fail again, got 0x%08lx", (unsigned long)r3);
    }

    if (st == SEC_E_OK) FreeCredentialsHandle(&c_cred);
    if (sst == SEC_E_OK) FreeCredentialsHandle(&s_cred);
    CertFreeCertificateContext(cert);
}

/* =========================================================================
 * 5. dnsapi.cpp: i386 32-bit multiply wrap, signed narrowing, getrandom loop
 * ========================================================================= */
static void test_dnsapi_overflow(void)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary dnsapi.dll");
    if (!dns) return;
    typedef DWORD (WINAPI *u2u8_t)(const WCHAR *, DWORD);
    typedef DWORD (WINAPI *u82u_t)(const char *, DWORD);
    typedef DWORD (WINAPI *val_arr_w_t)(DWORD, const DWORD *, const WCHAR *);
    typedef DWORD (WINAPI *val_arr_a_t)(DWORD, const DWORD *, const char *);
    typedef WORD (WINAPI *rand_xid_t)(void *);

    u2u8_t pU2U8 = (u2u8_t)(void *)GetProcAddress(dns, "DnsUnicodeToUtf8");
    u82u_t pU82U = (u82u_t)(void *)GetProcAddress(dns, "DnsUtf8ToUnicode");
    val_arr_w_t pValW = (val_arr_w_t)(void *)GetProcAddress(dns, "DnsValidateServerArray_W");
    val_arr_a_t pValA = (val_arr_a_t)(void *)GetProcAddress(dns, "DnsValidateServerArray_A");
    rand_xid_t pXid = (rand_xid_t)(void *)GetProcAddress(dns, "Dns_GetRandomXid");
    CHECK(pU2U8 && pU82U && pValW && pValA && pXid, "dnsapi exports");
    if (pU2U8) {
        WCHAR w[] = L"hi";
        CHECK(pU2U8(w, 2) == 2, "DnsUnicodeToUtf8 normal");
        CHECK(pU2U8(w, 0x80000001u) == 0, "DnsUnicodeToUtf8 wrap/narrow must return 0");
        CHECK(pU2U8(w, 0xFFFFFFFFu) == 0, "DnsUnicodeToUtf8 -1 must return 0");
    }
    if (pU82U) {
        char s[] = "hi";
        CHECK(pU82U(s, 2) == 2, "DnsUtf8ToUnicode normal");
        CHECK(pU82U(s, 0x80000001u) == 0, "DnsUtf8ToUnicode narrow must return 0");
    }
    if (pValW && pValA) {
        DWORD ips[2] = { 0x0100007Fu, 0x0100007Fu };
        CHECK(pValW(2, ips, NULL) == 0, "DnsValidateServerArray_W normal");
        CHECK(pValW(0x40000001u, ips, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_W wrap");
        CHECK(pValA(0x40000001u, ips, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_A wrap");
    }
    if (pXid) {
        WORD x0 = pXid(NULL), diff = 0;
        for (int i = 0; i < 8; i++) if (pXid(NULL) != x0) diff = 1;
        CHECK(diff != 0, "Dns_GetRandomXid produces varying IDs");
    }
}

/* =========================================================================
 * 6. mfsource.cpp: StreamByteStream::Read/Write AppCall & reentrant guest IStream
 * ========================================================================= */
typedef struct IMFByteStream_t IMFByteStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFByteStream_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFByteStream_t *);
    ULONG (WINAPI *Release)(IMFByteStream_t *);
    HRESULT (WINAPI *GetCapabilities)(IMFByteStream_t *, DWORD *);
    HRESULT (WINAPI *GetLength)(IMFByteStream_t *, UINT64 *);
    HRESULT (WINAPI *SetLength)(IMFByteStream_t *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(IMFByteStream_t *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFByteStream_t *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(IMFByteStream_t *, BOOL *);
    HRESULT (WINAPI *Read)(IMFByteStream_t *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(IMFByteStream_t *, BYTE *, ULONG, IUnknown *, IUnknown *);
    HRESULT (WINAPI *EndRead)(IMFByteStream_t *, IUnknown *, ULONG *);
    HRESULT (WINAPI *Write)(IMFByteStream_t *, const BYTE *, ULONG, ULONG *);
} IMFByteStreamVtbl_t;
struct IMFByteStream_t { const IMFByteStreamVtbl_t *lpVtbl; };

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BYTE data[64];
    ULONG size;
    ULONG pos;
    IMFByteStream_t *bs;
    int reentrant_ok;
} GuestMemStream;

static HRESULT WINAPI gms_qi(IStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *o = s; InterlockedIncrement(&((GuestMemStream *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gms_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((GuestMemStream *)s)->refs); }
static ULONG WINAPI gms_release(IStream *s) { return (ULONG)InterlockedDecrement(&((GuestMemStream *)s)->refs); }
static HRESULT WINAPI gms_read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestMemStream *g = (GuestMemStream *)self;
    /* Reenter IMFByteStream::GetCurrentPosition while inside StreamByteStream::Read */
    if (g->bs) {
        UINT64 cur = 999;
        if (g->bs->lpVtbl->GetCurrentPosition(g->bs, &cur) == S_OK) g->reentrant_ok = 1;
    }
    ULONG avail = g->pos < g->size ? g->size - g->pos : 0;
    ULONG take = cb < avail ? cb : avail;
    if (take) memcpy(pv, g->data + g->pos, take);
    g->pos += take;
    if (pcbRead) *pcbRead = take;
    return S_OK;
}
static HRESULT WINAPI gms_write(IStream *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    GuestMemStream *g = (GuestMemStream *)self;
    ULONG space = g->pos < sizeof(g->data) ? (ULONG)sizeof(g->data) - g->pos : 0;
    ULONG put = cb < space ? cb : space;
    if (put) memcpy(g->data + g->pos, pv, put);
    g->pos += put;
    if (g->pos > g->size) g->size = g->pos;
    if (pcbWritten) *pcbWritten = put;
    return S_OK;
}
static HRESULT WINAPI gms_seek(IStream *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    GuestMemStream *g = (GuestMemStream *)self;
    LONGLONG base = (origin == STREAM_SEEK_CUR) ? g->pos : (origin == STREAM_SEEK_END) ? g->size : 0;
    LONGLONG np = base + move.QuadPart;
    if (np < 0) np = 0;
    if (np > (LONGLONG)sizeof(g->data)) np = sizeof(g->data);
    g->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = g->pos;
    return S_OK;
}
static HRESULT WINAPI gms_setsize(IStream *self, ULARGE_INTEGER sz)
{
    GuestMemStream *g = (GuestMemStream *)self;
    g->size = sz.QuadPart > sizeof(g->data) ? (ULONG)sizeof(g->data) : (ULONG)sz.QuadPart;
    return S_OK;
}
static HRESULT WINAPI gms_copyto(IStream *s, IStream *d, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI gms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI gms_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI gms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gms_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI gms_stat(IStream *self, STATSTG *st, DWORD flags)
{
    (void)flags;
    GuestMemStream *g = (GuestMemStream *)self;
    memset(st, 0, sizeof(*st));
    st->cbSize.QuadPart = g->size;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI gms_clone(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_gms_vtbl = {
    gms_qi, gms_addref, gms_release, gms_read, gms_write, gms_seek, gms_setsize,
    gms_copyto, gms_commit, gms_revert, gms_lock, gms_unlock, gms_stat, gms_clone
};

static void test_mfsource_stream_bytestream(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary mfplat.dll");
    if (!mfp) return;
    typedef HRESULT (WINAPI *create_bs_t)(IStream *, IMFByteStream_t **);
    create_bs_t pCreate = (create_bs_t)(void *)GetProcAddress(mfp, "MFCreateMFByteStreamOnStream");
    CHECK(pCreate != NULL, "MFCreateMFByteStreamOnStream");
    if (!pCreate) return;

    GuestMemStream gms;
    memset(&gms, 0, sizeof(gms));
    gms.lpVtbl = &g_gms_vtbl;
    gms.refs = 1;
    memcpy(gms.data, "WAVE1383", 8);
    gms.size = 8;

    IMFByteStream_t *bs = NULL;
    HRESULT hr = pCreate((IStream *)&gms, &bs);
    CHECK(hr == S_OK && bs, "MFCreateMFByteStreamOnStream hr=0x%08lx", (unsigned long)hr);
    if (!bs) return;
    gms.bs = bs;

    CHECK(bs->lpVtbl->GetCapabilities(bs, (DWORD *)g_ro_page) == E_POINTER, "StreamByteStream GetCapabilities ro");
    CHECK(bs->lpVtbl->GetLength(bs, (UINT64 *)g_ro_page) == E_POINTER, "StreamByteStream GetLength ro");

    BYTE buf[16] = { 0 };
    ULONG got = 0;
    hr = bs->lpVtbl->Read(bs, buf, 8, &got);
    CHECK(hr == S_OK && got == 8 && memcmp(buf, "WAVE1383", 8) == 0 && gms.reentrant_ok,
          "StreamByteStream Read hr=0x%08lx got=%lu reent=%d", (unsigned long)hr, got, gms.reentrant_ok);

    ULONG wrote = 0;
    hr = bs->lpVtbl->Write(bs, (const BYTE *)"TEST", 4, &wrote);
    CHECK(hr == S_OK && wrote == 4 && gms.size == 12 && memcmp(gms.data + 8, "TEST", 4) == 0,
          "StreamByteStream Write hr=0x%08lx wrote=%lu", (unsigned long)hr, wrote);

    gms.bs = NULL;
    bs->lpVtbl->Release(bs);
}

/* =========================================================================
 * 7. mftransform.cpp: IMediaObject::GetOutputType probes writable output
 * ========================================================================= */
static const GUID CLSID_CResamplerMediaObject_t = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID IID_IMediaObject_t = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID MEDIATYPE_Audio_t = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MEDIASUBTYPE_PCM_t = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID FORMAT_WaveFormatEx_t = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MEDIA_TYPE_t;

typedef struct IMediaObject_t IMediaObject_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaObject_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMediaObject_t *);
    ULONG (WINAPI *Release)(IMediaObject_t *);
    HRESULT (WINAPI *GetStreamCount)(IMediaObject_t *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(IMediaObject_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(IMediaObject_t *, DWORD, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *GetOutputType)(IMediaObject_t *, DWORD, DWORD, DMO_MEDIA_TYPE_t *);
    HRESULT (WINAPI *SetInputType)(IMediaObject_t *, DWORD, const DMO_MEDIA_TYPE_t *, DWORD);
} IMediaObjectVtbl_t;
struct IMediaObject_t { const IMediaObjectVtbl_t *lpVtbl; };

static void test_mftransform_getoutputtype(void)
{
    IMediaObject_t *dmo = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CResamplerMediaObject_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_t, (void **)&dmo);
    CHECK(hr == S_OK && dmo, "CoCreateInstance Resampler DMO hr=0x%08lx", (unsigned long)hr);
    if (!dmo) return;
    hr = dmo->lpVtbl->GetOutputType(dmo, 0, 0, (DMO_MEDIA_TYPE_t *)g_ro_page);
    CHECK(hr == E_POINTER, "IMediaObject::GetOutputType(ro_page) hr=0x%08lx", (unsigned long)hr);
    dmo->lpVtbl->Release(dmo);
}

/* =========================================================================
 * 9. p3_adsldpc.cpp: unreadable pAttrNames returns E_POINTER (not S_OK)
 * ========================================================================= */
typedef struct { DWORD raw[23]; } ADS_EXEC_SEARCH_PREFS_t;

static void test_adsldpc_bad_attrnames(void)
{
    HMODULE ad = LoadLibraryA("adsldpc.dll");
    CHECK(ad != NULL, "LoadLibrary adsldpc.dll");
    if (!ad) return;
    typedef HRESULT (WINAPI *open_ds_t)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *close_ds_t)(void *);
    typedef HRESULT (WINAPI *get_attrs_t)(void *, WCHAR **, DWORD, void **, DWORD *);
    typedef HRESULT (WINAPI *exec_srch_t)(void *, const WCHAR *, WCHAR **, DWORD, void **);
    typedef HRESULT (WINAPI *ldap_open_t)(const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void (WINAPI *ldap_close_t)(void *);
    typedef HRESULT (WINAPI *ads_get_attrs_t)(void *, const WCHAR *, const WCHAR *, void *, DWORD, WCHAR **, DWORD, void **, DWORD *, DWORD, void *, void *, void *);
    typedef HRESULT (WINAPI *ads_exec_srch_t)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR **, DWORD, ADS_EXEC_SEARCH_PREFS_t, void **);

    open_ds_t pOpenDS = (open_ds_t)(void *)GetProcAddress(ad, "ADSIOpenDSObject");
    close_ds_t pCloseDS = (close_ds_t)(void *)GetProcAddress(ad, "ADSICloseDSObject");
    get_attrs_t pGetAttrs = (get_attrs_t)(void *)GetProcAddress(ad, "ADSIGetObjectAttributes");
    exec_srch_t pExecSrch = (exec_srch_t)(void *)GetProcAddress(ad, "ADSIExecuteSearch");
    ldap_open_t pLdapOpen = (ldap_open_t)(void *)GetProcAddress(ad, "LdapOpenObject");
    ldap_close_t pLdapClose = (ldap_close_t)(void *)GetProcAddress(ad, "LdapCloseObject");
    ads_get_attrs_t pADsGet = (ads_get_attrs_t)(void *)GetProcAddress(ad, "ADsGetObjectAttributes");
    ads_exec_srch_t pADsExec = (ads_exec_srch_t)(void *)GetProcAddress(ad, "ADsExecuteSearch");
    CHECK(pOpenDS && pCloseDS && pGetAttrs && pExecSrch && pLdapOpen && pLdapClose && pADsGet && pADsExec, "adsldpc exports");
    if (!pOpenDS || !pCloseDS || !pGetAttrs || !pExecSrch || !pLdapOpen || !pLdapClose || !pADsGet || !pADsExec) return;

    void *ds = NULL;
    HRESULT hr = pOpenDS(L"LDAP://localhost/DC=test,DC=local", NULL, NULL, 0, &ds);
    CHECK(hr == S_OK && ds, "ADSIOpenDSObject hr=0x%08lx", (unsigned long)hr);
    if (ds) {
        void *entries = NULL;
        DWORD nret = 0;
        WCHAR *bad_elem[1] = { (WCHAR *)g_bad_ptr };
        hr = pGetAttrs(ds, (WCHAR **)g_bad_ptr, 1, &entries, &nret);
        CHECK(hr == E_POINTER, "ADSIGetObjectAttributes(bad_ptr) hr=0x%08lx", (unsigned long)hr);
        hr = pGetAttrs(ds, bad_elem, 1, &entries, &nret);
        CHECK(hr == E_POINTER, "ADSIGetObjectAttributes(bad_elem) hr=0x%08lx", (unsigned long)hr);

        void *hs = NULL;
        hr = pExecSrch(ds, L"(objectClass=*)", (WCHAR **)g_bad_ptr, 1, &hs);
        CHECK(hr == E_POINTER, "ADSIExecuteSearch(bad_ptr) hr=0x%08lx", (unsigned long)hr);
        hr = pExecSrch(ds, L"(objectClass=*)", bad_elem, 1, &hs);
        CHECK(hr == E_POINTER, "ADSIExecuteSearch(bad_elem) hr=0x%08lx", (unsigned long)hr);
        pCloseDS(ds);
    }

    void *ld = NULL;
    hr = pLdapOpen(NULL, L"localhost", &ld, NULL, 389);
    CHECK(hr == S_OK && ld, "LdapOpenObject hr=0x%08lx", (unsigned long)hr);
    if (ld) {
        void *entries = NULL;
        DWORD nret = 0;
        WCHAR *bad_elem[1] = { (WCHAR *)g_bad_ptr };
        hr = pADsGet(ld, L"localhost", L"DC=test,DC=local", NULL, 389, (WCHAR **)g_bad_ptr, 1, &entries, &nret, 0, NULL, NULL, NULL);
        CHECK(hr == E_POINTER, "ADsGetObjectAttributes(bad_ptr) hr=0x%08lx", (unsigned long)hr);
        hr = pADsGet(ld, L"localhost", L"DC=test,DC=local", NULL, 389, bad_elem, 1, &entries, &nret, 0, NULL, NULL, NULL);
        CHECK(hr == E_POINTER, "ADsGetObjectAttributes(bad_elem) hr=0x%08lx", (unsigned long)hr);

        ADS_EXEC_SEARCH_PREFS_t prefs;
        memset(&prefs, 0, sizeof(prefs));
        void *hs = NULL;
        hr = pADsExec(ld, NULL, L"localhost", L"DC=test,DC=local", L"(objectClass=*)", (WCHAR **)g_bad_ptr, 1, prefs, &hs);
        CHECK(hr == E_POINTER, "ADsExecuteSearch(bad_ptr) hr=0x%08lx", (unsigned long)hr);
        hr = pADsExec(ld, NULL, L"localhost", L"DC=test,DC=local", L"(objectClass=*)", bad_elem, 1, prefs, &hs);
        CHECK(hr == E_POINTER, "ADsExecuteSearch(bad_elem) hr=0x%08lx", (unsigned long)hr);
        pLdapClose(ld);
    }
}

/* =========================================================================
 * 10. Out-param clobbering before validation/lookup:
 *     dxva2, combase_ext, winrt, wininet, winhttp
 * ========================================================================= */
static const GUID IID_IDirect3DDevice9Ex_t = { 0xb18b10ce, 0x2649, 0x405a, { 0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a } };
typedef struct {
    const void *lpVtbl;
    LONG refs;
} FakeD3D9Ex;
static HRESULT WINAPI fd3d_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDirect3DDevice9Ex_t)) {
        *o = s; InterlockedIncrement(&((FakeD3D9Ex *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fd3d_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((FakeD3D9Ex *)s)->refs); }
static ULONG WINAPI fd3d_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((FakeD3D9Ex *)s)->refs); }
static const IUnknownVtbl g_fd3d_vtbl = { fd3d_qi, fd3d_addref, fd3d_release };

typedef struct {
    UINT InputFrameFormat;
    struct { UINT Num, Den; } InputFrameRate;
    UINT InputWidth, InputHeight;
    struct { UINT Num, Den; } OutputFrameRate;
    UINT OutputWidth, OutputHeight;
} DXVAHD_CONTENT_DESC_t;

typedef struct IDXVAHD_Device_t IDXVAHD_Device_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDXVAHD_Device_t *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDXVAHD_Device_t *);
    ULONG (WINAPI *Release)(IDXVAHD_Device_t *);
    HRESULT (WINAPI *CreateVideoSurface)(IDXVAHD_Device_t *, UINT, UINT, UINT, UINT, DWORD, UINT, UINT, void **, HANDLE *);
    HRESULT (WINAPI *GetVideoProcessorDeviceCaps)(IDXVAHD_Device_t *, void *);
    HRESULT (WINAPI *GetVideoProcessorOutputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorInputFormats)(IDXVAHD_Device_t *, UINT, UINT *);
    HRESULT (WINAPI *GetVideoProcessorCaps)(IDXVAHD_Device_t *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorCustomRates)(IDXVAHD_Device_t *, const GUID *, UINT, void *);
    HRESULT (WINAPI *GetVideoProcessorFilterRange)(IDXVAHD_Device_t *, UINT, void *);
    HRESULT (WINAPI *CreateVideoProcessor)(IDXVAHD_Device_t *, const GUID *, void **);
} IDXVAHD_DeviceVtbl_t;
struct IDXVAHD_Device_t { const IDXVAHD_DeviceVtbl_t *lpVtbl; };

static void test_outparam_no_clobber(void)
{
    /* 10a. dxva2.cpp */
    HMODULE dx = LoadLibraryA("dxva2.dll");
    CHECK(dx != NULL, "LoadLibrary dxva2.dll");
    if (dx) {
        typedef HRESULT (WINAPI *create_hd_t)(IUnknown *, const DXVAHD_CONTENT_DESC_t *, UINT, void *, IDXVAHD_Device_t **);
        create_hd_t pCreateHD = (create_hd_t)(void *)GetProcAddress(dx, "DXVAHD_CreateDevice");
        CHECK(pCreateHD != NULL, "DXVAHD_CreateDevice");
        if (pCreateHD) {
            FakeD3D9Ex d3d = { &g_fd3d_vtbl, 1 };
            DXVAHD_CONTENT_DESC_t desc = { 0, { 30, 1 }, 64, 48, { 30, 1 }, 64, 48 };
            IDXVAHD_Device_t *hd = NULL;
            HRESULT hr = pCreateHD((IUnknown *)&d3d, &desc, 0, NULL, &hd);
            CHECK(hr == S_OK && hd, "DXVAHD_CreateDevice hr=0x%08lx", (unsigned long)hr);
            if (hd) {
                void *sentinel = (void *)(ULONG_PTR)0x12345678u;
                void *surfs[2] = { sentinel, sentinel };
                hr = hd->lpVtbl->CreateVideoSurface(hd, 0, 48, 22, 0, 0, 0, 2, surfs, NULL);
                CHECK(hr == E_INVALIDARG && surfs[0] == sentinel && surfs[1] == sentinel,
                      "CreateVideoSurface(w=0) clobbered surfaces! hr=0x%08lx s0=%p", (unsigned long)hr, surfs[0]);
                hr = hd->lpVtbl->CreateVideoSurface(hd, 64, 48, 22, 0, 0, 9, 2, surfs, NULL);
                CHECK(hr == E_INVALIDARG && surfs[0] == sentinel && surfs[1] == sentinel,
                      "CreateVideoSurface(type=9) clobbered surfaces! hr=0x%08lx s0=%p", (unsigned long)hr, surfs[0]);
                CHECK(hd->lpVtbl->GetVideoProcessorCaps(hd, 1, g_ro_page) == E_POINTER, "GetVideoProcessorCaps ro");
                CHECK(hd->lpVtbl->CreateVideoProcessor(hd, (const GUID *)g_bad_ptr, &surfs[0]) == E_POINTER, "CreateVideoProcessor bad guid");
                CHECK(hd->lpVtbl->CreateVideoProcessor(hd, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "CreateVideoProcessor ro out");
                hd->lpVtbl->Release(hd);
            }
        }
    }

    /* 10b. combase_ext.cpp: CoDecodeProxy */
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (cb) {
        typedef struct { DWORD dwServerPid, dwServerTid; UINT64 ui64ServerAddress; } ServerInformation_t;
        typedef HRESULT (WINAPI *decode_t)(DWORD, UINT64, ServerInformation_t *);
        decode_t pDecode = (decode_t)(void *)GetProcAddress(cb, "CoDecodeProxy");
        CHECK(pDecode != NULL, "CoDecodeProxy");
        if (pDecode) {
            ServerInformation_t info;
            memset(&info, 0x5A, sizeof(info));
            ServerInformation_t expect = info;
            DummyDisp dummy = { &g_dd_vtbl, 1 };
            HRESULT hr = pDecode(0, (UINT64)(uintptr_t)&dummy, &info);
            CHECK(hr == (HRESULT)0x80010113u && memcmp(&info, &expect, sizeof(info)) == 0,
                  "CoDecodeProxy(non-proxy) hr=0x%08lx clobbered=%d", (unsigned long)hr, memcmp(&info, &expect, sizeof(info)) != 0);
            hr = pDecode(0x7FFFFFFFu, (UINT64)(uintptr_t)&dummy, &info);
            CHECK(hr == (HRESULT)0x80010113u && memcmp(&info, &expect, sizeof(info)) == 0,
                  "CoDecodeProxy(wrong pid) hr=0x%08lx clobbered=%d", (unsigned long)hr, memcmp(&info, &expect, sizeof(info)) != 0);
        }

        /* 10c. winrt.cpp: RoGetParameterizedTypeInstanceIID */
        typedef HRESULT (WINAPI *ro_piid_t)(UINT32, const WCHAR **, const void *, GUID *, HANDLE *);
        ro_piid_t pRo = (ro_piid_t)(void *)GetProcAddress(cb, "RoGetParameterizedTypeInstanceIID");
        CHECK(pRo != NULL, "RoGetParameterizedTypeInstanceIID");
        if (pRo) {
            GUID g;
            memset(&g, 0xA5, sizeof(g));
            GUID g_exp = g;
            HANDLE extra = (HANDLE)(ULONG_PTR)0xDEADBEEFu;
            HANDLE e_exp = extra;
            const WCHAR *el[1] = { L"Int32" };
            CHECK(pRo(1, el, NULL, (GUID *)g_ro_page, NULL) == E_POINTER, "RoGetParamIID ro iid");
            CHECK(pRo(1, el, NULL, &g, (HANDLE *)g_ro_page) == E_POINTER, "RoGetParamIID ro extra");
            CHECK(memcmp(&g, &g_exp, sizeof(g)) == 0, "RoGetParamIID ro extra must not clobber iid");
            HRESULT hr = pRo(0, el, NULL, &g, &extra);
            CHECK(hr == E_INVALIDARG && memcmp(&g, &g_exp, sizeof(g)) == 0 && extra == e_exp,
                  "RoGetParamIID(n=0) hr=0x%08lx clobbered=%d", (unsigned long)hr, memcmp(&g, &g_exp, sizeof(g)) != 0 || extra != e_exp);
        }
    }

    /* 10d. wininet.cpp: AppCacheGetInfo & siblings */
    HMODULE wi = LoadLibraryA("wininet.dll");
    CHECK(wi != NULL, "LoadLibrary wininet.dll");
    if (wi) {
        typedef struct { WCHAR *manifest_url; DWORD lo, hi; ULONGLONG size; } AppCacheGroupInfo_t;
        typedef struct { DWORD count; void *entries; } AppCacheDownloadList_t;
        typedef DWORD (WINAPI *ac_info_t)(void *, AppCacheGroupInfo_t *);
        typedef DWORD (WINAPI *ac_dl_t)(void *, AppCacheDownloadList_t *);
        typedef DWORD (WINAPI *ac_man_t)(void *, WCHAR **);
        typedef DWORD (WINAPI *ac_fb_t)(void *, const WCHAR *, WCHAR **);
        ac_info_t pInfo = (ac_info_t)(void *)GetProcAddress(wi, "AppCacheGetInfo");
        ac_dl_t pDl = (ac_dl_t)(void *)GetProcAddress(wi, "AppCacheGetDownloadList");
        ac_man_t pMan = (ac_man_t)(void *)GetProcAddress(wi, "AppCacheGetManifestUrl");
        ac_fb_t pFb = (ac_fb_t)(void *)GetProcAddress(wi, "AppCacheGetFallbackUrl");
        CHECK(pInfo && pDl && pMan && pFb, "wininet AppCache exports");
        if (pInfo) {
            AppCacheGroupInfo_t info;
            memset(&info, 0x3C, sizeof(info));
            AppCacheGroupInfo_t exp = info;
            DWORD r = pInfo((void *)(ULONG_PTR)0x12345u, &info);
            CHECK(r == ERROR_INVALID_HANDLE && memcmp(&info, &exp, sizeof(info)) == 0,
                  "AppCacheGetInfo bad handle r=%lu clobbered=%d", r, memcmp(&info, &exp, sizeof(info)) != 0);
        }
        if (pDl) {
            AppCacheDownloadList_t dl;
            memset(&dl, 0x3C, sizeof(dl));
            AppCacheDownloadList_t exp = dl;
            DWORD r = pDl((void *)(ULONG_PTR)0x12345u, &dl);
            CHECK(r == ERROR_INVALID_HANDLE && memcmp(&dl, &exp, sizeof(dl)) == 0,
                  "AppCacheGetDownloadList bad handle r=%lu", r);
        }
        if (pMan) {
            WCHAR *out = (WCHAR *)(ULONG_PTR)0x5555u;
            DWORD r = pMan((void *)(ULONG_PTR)0x12345u, &out);
            CHECK(r == ERROR_INVALID_HANDLE && out == (WCHAR *)(ULONG_PTR)0x5555u,
                  "AppCacheGetManifestUrl bad handle r=%lu", r);
        }
        if (pFb) {
            WCHAR *out = (WCHAR *)(ULONG_PTR)0x5555u;
            DWORD r = pFb((void *)(ULONG_PTR)0x12345u, L"http://x", &out);
            CHECK(r == ERROR_INVALID_HANDLE && out == (WCHAR *)(ULONG_PTR)0x5555u,
                  "AppCacheGetFallbackUrl bad handle r=%lu", r);
        }
    }

    /* 10e. winhttp.cpp: WinHttpConnectionGetProxyInfo */
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibrary winhttp.dll");
    if (wh) {
        typedef struct {
            DWORD version;
            WCHAR *friendly_name;
            DWORD flags;
            DWORD sw;
            void *u[6];
        } WinHttpConnProxyInfo_t;
        typedef DWORD (WINAPI *wh_get_t)(const WCHAR *, DWORD, WinHttpConnProxyInfo_t *);
        wh_get_t pGet = (wh_get_t)(void *)GetProcAddress(wh, "WinHttpConnectionGetProxyInfo");
        CHECK(pGet != NULL, "WinHttpConnectionGetProxyInfo");
        if (pGet) {
            WinHttpConnProxyInfo_t pi;
            memset(&pi, 0x6B, sizeof(pi));
            WinHttpConnProxyInfo_t exp = pi;
            DWORD r = pGet(L"nonexistent_w1383_conn", 0, &pi);
            CHECK(r == ERROR_FILE_NOT_FOUND && memcmp(&pi, &exp, sizeof(pi)) == 0,
                  "WinHttpConnectionGetProxyInfo missing r=%lu clobbered=%d", r, memcmp(&pi, &exp, sizeof(pi)) != 0);
        }
    }
}

/* =========================================================================
 * 13. shlwapi_path.cpp: PathCompactPathW/A returns FALSE + ERROR_NOACCESS on unwritable/unreadable
 * ========================================================================= */
static void test_shlwapi_compact_path(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi.dll");
    if (!sh) return;
    typedef BOOL (WINAPI *cpw_t)(HDC, WCHAR *, UINT);
    typedef BOOL (WINAPI *cpa_t)(HDC, char *, UINT);
    cpw_t pW = (cpw_t)(void *)GetProcAddress(sh, "PathCompactPathW");
    cpa_t pA = (cpa_t)(void *)GetProcAddress(sh, "PathCompactPathA");
    CHECK(pW && pA, "PathCompactPathW/A exports");
    if (!pW || !pA) return;

    SetLastError(0);
    CHECK(!pW(NULL, (WCHAR *)g_ro_page, 50) && GetLastError() == ERROR_NOACCESS,
          "PathCompactPathW(ro) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pA(NULL, (char *)g_ro_page, 50) && GetLastError() == ERROR_NOACCESS,
          "PathCompactPathA(ro) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pW(NULL, (WCHAR *)g_bad_ptr, 50) && GetLastError() == ERROR_NOACCESS,
          "PathCompactPathW(bad) gle=%lu", GetLastError());
    SetLastError(0);
    CHECK(!pA(NULL, (char *)g_bad_ptr, 50) && GetLastError() == ERROR_NOACCESS,
          "PathCompactPathA(bad) gle=%lu", GetLastError());

    WCHAR wb[MAX_PATH] = L"C:\\alpha\\beta\\file.txt";
    char ab[MAX_PATH] = "C:\\alpha\\beta\\file.txt";
    CHECK(pW(NULL, wb, 5000), "PathCompactPathW writable");
    CHECK(pA(NULL, ab, 5000), "PathCompactPathA writable");
}

/* =========================================================================
 * 14. p3_nobuiltin_a.cpp: odbcbcp fopen(..., "rbe"/"wbe") round-trip
 * ========================================================================= */
static void test_odbcbcp_cloexec(void)
{
    HMODULE bcp = LoadLibraryA("odbcbcp.dll");
    CHECK(bcp != NULL, "LoadLibrary odbcbcp.dll");
    if (!bcp) return;
    typedef INT (WINAPI *bcp_initw_t)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT);
    typedef INT (WINAPI *bcp_cols_t)(HANDLE, INT);
    typedef INT (WINAPI *bcp_wfmt_t)(HANDLE, const WCHAR *);
    typedef INT (WINAPI *bcp_rfmt_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *bcp_done_t)(HANDLE);
    bcp_initw_t pInit = (bcp_initw_t)(void *)GetProcAddress(bcp, "bcp_initW");
    bcp_cols_t pCols = (bcp_cols_t)(void *)GetProcAddress(bcp, "bcp_columns");
    bcp_wfmt_t pWFmt = (bcp_wfmt_t)(void *)GetProcAddress(bcp, "bcp_writefmtW");
    bcp_rfmt_t pRFmt = (bcp_rfmt_t)(void *)GetProcAddress(bcp, "bcp_readfmtW");
    bcp_done_t pDone = (bcp_done_t)(void *)GetProcAddress(bcp, "bcp_done");
    CHECK(pInit && pCols && pWFmt && pRFmt && pDone, "odbcbcp exports");
    if (!pInit || !pCols || !pWFmt || !pRFmt || !pDone) return;

    WCHAR tmpdir[MAX_PATH], fmtpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fmtpath, MAX_PATH, L"%sw1383_bcp_%lu.fmt", tmpdir, GetCurrentProcessId());
    HANDLE hdbc = (HANDLE)(ULONG_PTR)0x4242u;
    CHECK(pInit(hdbc, L"tbl", NULL, NULL, 1 /* BCP_DB_IN */) == 1, "bcp_initW");
    CHECK(pCols(hdbc, 2) == 1, "bcp_columns");
    CHECK(pWFmt(hdbc, fmtpath) == 1, "bcp_writefmtW");
    CHECK(pRFmt(hdbc, fmtpath) == 1, "bcp_readfmtW");
    pDone(hdbc);
    DeleteFileW(fmtpath);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_ro_page();

    test_orpc_types_concurrent();
    test_dshow_receive_multiple_and_renderer();
    test_webservices_channel();
    test_schannel_dtls_trust_refresh();
    test_dnsapi_overflow();
    test_mfsource_stream_bytestream();
    test_mftransform_getoutputtype();
    test_adsldpc_bad_attrnames();
    test_outparam_no_clobber();
    test_shlwapi_compact_path();
    test_odbcbcp_cloexec();

    CoUninitialize();
    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "WAVE_1383_P4_NET_COM_MEDIA FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1383_P4_NET_COM_MEDIA OK\n");
    return 0;
}
