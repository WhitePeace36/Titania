/*
 * test_h25_tail_1440.c — Bug Hunt 25 final tail regression tests (dual-arch, <= 5 s):
 *   1. uiautomation.cpp P2-3: AddPropertyChangedEventHandler SEH unwind frees BoxVec<int>
 *   2. uiautomation.cpp P2-1: query_provider_runtime_id safe try_vec_grow + UiaAddEvent
 *   3. p2_web_mshtml_classes.cpp P2-4:
 *      - HTMLDocument::GetIDsOfNames cNames > 64 + createStyleSheet native parity + overflow probe
 *      - PropertyPageObj::SetObjects cObjects > 1024 + release + overflow probe
 *   4. H25-RD-03 at_end=true unwind safety:
 *      - httpapi.cpp (TerminateThread on sync HttpReceiveHttpRequest + follow-up receive)
 *      - winscard.cpp (SCardReleaseContext + TerminateThread on SCardGetStatusChangeW + reap)
 *      - wlanapi.cpp (WlanOpenHandle + WlanRegisterNotification + scan/close lifecycle)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H25_TAIL 0xE025AA01u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK tail_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H25_TAIL)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

/* =========================================================================
 * 1 & 2. uiautomation.cpp: AddPropertyChangedEventHandler BoxVec SEH unwind
 *        + query_provider_runtime_id try_vec_grow
 * ========================================================================= */
static const GUID kCLSID_CUIAutomation =
    { 0xff48dba4, 0x60ef, 0x4201, { 0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e } };
static const GUID kIID_IUIAutomation =
    { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee } };
static const GUID kIID_IRawElementProviderSimple =
    { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c } };
static const GUID kIID_IRawElementProviderFragment =
    { 0xf7063da8, 0x8359, 0x439c, { 0x92,0x97,0xbb,0xc5,0x29,0x9a,0x7d,0x87 } };

typedef HRESULT (WINAPI *fn_GetRootElement)(void *self, void **root);
typedef HRESULT (WINAPI *fn_AddPropChanged)(void *self, void *el, int scope, void *cr, void *handler, SAFEARRAY *props);
typedef HRESULT (WINAPI *fn_RemPropChanged)(void *self, void *el, void *handler);
typedef ULONG   (WINAPI *fn_ComRelease)(void *self);

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_addref;
} PropHandler;

static HRESULT WINAPI ph_qi(void *self, REFIID riid, void **ppv)
{
    PropHandler *h = (PropHandler *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = h;
        InterlockedIncrement(&h->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ph_addref(void *self)
{
    PropHandler *h = (PropHandler *)self;
    if (h->throw_on_addref)
        RaiseException(EXC_H25_TAIL, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&h->refs);
}
static ULONG WINAPI ph_release(void *self)
{
    PropHandler *h = (PropHandler *)self;
    return (ULONG)InterlockedDecrement(&h->refs);
}
static HRESULT WINAPI ph_handle(void *self, void *sender, int propId, VARIANT newVal)
{
    (void)self; (void)sender; (void)propId; (void)newVal;
    return S_OK;
}
static void *g_ph_vtbl[4] = { (void *)ph_qi, (void *)ph_addref, (void *)ph_release, (void *)ph_handle };

/* Custom IRawElementProviderSimple + IRawElementProviderFragment returning custom RuntimeId */
typedef struct {
    void **simple_vtbl;
    void **frag_vtbl;
    LONG refs;
    int rt_len;
    int rt_vals[16];
} MockUiaProvider;

static HRESULT WINAPI mp_s_qi(void *self, REFIID riid, void **ppv)
{
    MockUiaProvider *m = (MockUiaProvider *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IRawElementProviderSimple)) {
        *ppv = &m->simple_vtbl;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    if (IsEqualIID(riid, &kIID_IRawElementProviderFragment)) {
        *ppv = &m->frag_vtbl;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_s_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockUiaProvider *)self)->refs); }
static ULONG WINAPI mp_s_release(void *self) { return (ULONG)InterlockedDecrement(&((MockUiaProvider *)self)->refs); }
static HRESULT WINAPI mp_s_opts(void *self, int *opts) { (void)self; if (opts) *opts = 2; return S_OK; }
static HRESULT WINAPI mp_s_pat(void *self, int pid, void **out) { (void)self; (void)pid; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI mp_s_prop(void *self, int pid, VARIANT *v) { (void)self; (void)pid; if (v) VariantInit(v); return S_OK; }
static HRESULT WINAPI mp_s_host(void *self, void **out) { (void)self; if (out) *out = NULL; return S_OK; }

static MockUiaProvider *mp_from_frag(void *self)
{
    return (MockUiaProvider *)((char *)self - offsetof(MockUiaProvider, frag_vtbl));
}
static HRESULT WINAPI mp_f_qi(void *self, REFIID riid, void **ppv) { return mp_s_qi(mp_from_frag(self), riid, ppv); }
static ULONG WINAPI mp_f_addref(void *self) { return mp_s_addref(mp_from_frag(self)); }
static ULONG WINAPI mp_f_release(void *self) { return mp_s_release(mp_from_frag(self)); }
static HRESULT WINAPI mp_f_nav(void *self, int dir, void **out) { (void)self; (void)dir; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI mp_f_rtid(void *self, SAFEARRAY **out)
{
    MockUiaProvider *m = mp_from_frag(self);
    if (!out) return E_POINTER;
    SAFEARRAYBOUND b = { (ULONG)m->rt_len, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    if (!sa) return E_OUTOFMEMORY;
    int *p = NULL;
    if (SafeArrayAccessData(sa, (void **)&p) == S_OK && p) {
        memcpy(p, m->rt_vals, (size_t)m->rt_len * sizeof(int));
        SafeArrayUnaccessData(sa);
    }
    *out = sa;
    return S_OK;
}
static HRESULT WINAPI mp_f_rect(void *self, void *r) { (void)self; (void)r; return S_OK; }
static HRESULT WINAPI mp_f_roots(void *self, SAFEARRAY **out) { (void)self; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI mp_f_focus(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI mp_f_root(void *self, void **out) { (void)self; if (out) *out = NULL; return S_OK; }

static void *g_mp_simple_vtbl[7] = {
    (void *)mp_s_qi, (void *)mp_s_addref, (void *)mp_s_release,
    (void *)mp_s_opts, (void *)mp_s_pat, (void *)mp_s_prop, (void *)mp_s_host
};
static void *g_mp_frag_vtbl[9] = {
    (void *)mp_f_qi, (void *)mp_f_addref, (void *)mp_f_release,
    (void *)mp_f_nav, (void *)mp_f_rtid, (void *)mp_f_rect,
    (void *)mp_f_roots, (void *)mp_f_focus, (void *)mp_f_root
};

static void WINAPI dummy_uia_ev_cb(void *args, SAFEARRAY *req, BSTR ts)
{
    (void)args; (void)req; (void)ts;
}

static void test_uiautomation(void)
{
    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !uia) return;

    void **vtbl = *(void ***)uia;
    fn_GetRootElement pGetRoot = (fn_GetRootElement)vtbl[5];
    fn_AddPropChanged pAddProp = (fn_AddPropChanged)vtbl[35];
    fn_RemPropChanged pRemProp = (fn_RemPropChanged)vtbl[36];
    fn_ComRelease pRel = (fn_ComRelease)vtbl[2];

    void *root = NULL;
    hr = pGetRoot(uia, &root);
    CHECK(hr == S_OK && root != NULL, "GetRootElement hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && root) {
        SAFEARRAYBOUND sb = { 64, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &sb);
        CHECK(sa != NULL, "SafeArrayCreate(VT_I4, 64)");
        if (sa) {
            int *d = NULL;
            if (SafeArrayAccessData(sa, (void **)&d) == S_OK && d) {
                for (int i = 0; i < 64; i++) d[i] = 30005 + i;
                SafeArrayUnaccessData(sa);
            }

            PropHandler h = { g_ph_vtbl, 1, 1 };
            g_seh_tid = GetCurrentThreadId();
            int unwound = 0;
            for (int iter = 0; iter < 32; iter++) {
                InterlockedExchange(&g_seh_armed, 1);
                if (setjmp(g_seh_jb) == 0) {
                    pAddProp(uia, root, 4 /* TreeScope_Subtree */, NULL, &h, sa);
                    InterlockedExchange(&g_seh_armed, 0);
                } else {
                    unwound++;
                }
            }
            CHECK(unwound == 32 && h.refs == 1,
                  "AddPropertyChangedEventHandler SEH unwind count=%d refs=%ld", unwound, (long)h.refs);

            /* Normal registration + removal still works after SEH unwinds */
            h.throw_on_addref = 0;
            hr = pAddProp(uia, root, 4, NULL, &h, sa);
            CHECK(hr == S_OK && h.refs >= 2, "AddPropertyChangedEventHandler ok hr=0x%08lx refs=%ld",
                  (unsigned long)hr, (long)h.refs);
            hr = pRemProp(uia, root, &h);
            CHECK(hr == S_OK && h.refs == 1, "RemovePropertyChangedEventHandler hr=0x%08lx refs=%ld",
                  (unsigned long)hr, (long)h.refs);

            SafeArrayDestroy(sa);
        }
        ((fn_ComRelease)(*(void ***)root)[2])(root);
    }
    pRel(uia);

    /* P2-1: query_provider_runtime_id via UiaNodeFromProvider + UiaAddEvent */
    HMODULE huia = LoadLibraryA("uiautomationcore.dll");
    CHECK(huia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (huia) {
        typedef HRESULT (WINAPI *fn_NodeFromProv)(void *, void **);
        typedef BOOL    (WINAPI *fn_NodeRel)(void *);
        typedef HRESULT (WINAPI *fn_AddEv)(void *, int, void *, int, void *, int, void *, void **);
        typedef HRESULT (WINAPI *fn_RemEv)(void *);
        fn_NodeFromProv pFromProv = (fn_NodeFromProv)(void *)GetProcAddress(huia, "UiaNodeFromProvider");
        fn_NodeRel pNodeRel = (fn_NodeRel)(void *)GetProcAddress(huia, "UiaNodeRelease");
        fn_AddEv pAddEv = (fn_AddEv)(void *)GetProcAddress(huia, "UiaAddEvent");
        fn_RemEv pRemEv = (fn_RemEv)(void *)GetProcAddress(huia, "UiaRemoveEvent");
        CHECK(pFromProv && pNodeRel && pAddEv && pRemEv, "uia C exports");
        if (pFromProv && pNodeRel && pAddEv && pRemEv) {
            MockUiaProvider mp;
            memset(&mp, 0, sizeof(mp));
            mp.simple_vtbl = g_mp_simple_vtbl;
            mp.frag_vtbl = g_mp_frag_vtbl;
            mp.refs = 1;
            mp.rt_len = 16;
            for (int i = 0; i < 16; i++) mp.rt_vals[i] = 42 + i;
            void *hnode = NULL;
            hr = pFromProv(&mp, &hnode);
            CHECK(hr == S_OK && hnode != NULL, "UiaNodeFromProvider hr=0x%08lx", (unsigned long)hr);
            if (hr == S_OK && hnode) {
                void *hev = NULL;
                BYTE cr_buf[128];
                memset(cr_buf, 0, sizeof(cr_buf));
                hr = pAddEv(hnode, 20005, (void *)dummy_uia_ev_cb, 4, NULL, 0, cr_buf, &hev);
                CHECK(hr == S_OK && hev != NULL, "UiaAddEvent(custom RuntimeId) hr=0x%08lx", (unsigned long)hr);
                if (hev) pRemEv(hev);
                pNodeRel(hnode);
            }
            CHECK(mp.refs == 1, "MockUiaProvider refs balanced (%ld)", (long)mp.refs);
        }
    }
}

/* =========================================================================
 * 3. p2_web_mshtml_classes.cpp P2-4:
 *    - HTMLDocument::GetIDsOfNames cNames > 64 + createStyleSheet parity + overflow
 *    - PropertyPageObj::SetObjects cObjects > 1024 + release + overflow
 * ========================================================================= */
static const GUID kCLSID_HTMLDocument =
    { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_CDocBrowsePropertyPage =
    { 0x3050F3B4, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI du_qi(IUnknown *self, REFIID riid, void **ppv)
{
    DummyUnk *d = (DummyUnk *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&d->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI du_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };

static void test_mshtml_caps(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "CoCreateInstance(HTMLDocument, IDispatch) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && disp) {
        enum { N = 80 };
        LPOLESTR names[N];
        DISPID ids[N];

        /* cNames = 80 (> 64): title + 79 unknown param names -> DISP_E_UNKNOWNNAME, ids[0]=1, ids[1..79]=-1 */
        names[0] = (LPOLESTR)L"title";
        for (int i = 1; i < N; i++) names[i] = (LPOLESTR)L"arg";
        for (int i = 0; i < N; i++) ids[i] = 0x1234;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, N, 0, ids);
        int all_unk = 1;
        for (int i = 1; i < N; i++) if (ids[i] != DISPID_UNKNOWN) { all_unk = 0; break; }
        CHECK(hr == DISP_E_UNKNOWNNAME && ids[0] == 1 && all_unk,
              "GetIDsOfNames(title, 80) hr=0x%08lx id0=%ld all_unk=%d", (unsigned long)hr, (long)ids[0], all_unk);

        /* cNames = 80 (> 64): createStyleSheet native MSHTML parity (ids[0]=1071, ids[1..] untouched, S_OK) */
        names[0] = (LPOLESTR)L"createStyleSheet";
        for (int i = 0; i < N; i++) ids[i] = 0x55AA;
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, N, 0, ids);
        int all_kept = 1;
        for (int i = 1; i < N; i++) if (ids[i] != 0x55AA) { all_kept = 0; break; }
        CHECK(hr == S_OK && ids[0] == 1071 && all_kept,
              "GetIDsOfNames(createStyleSheet, 80) hr=0x%08lx id0=%ld all_kept=%d",
              (unsigned long)hr, (long)ids[0], all_kept);

        /* Overflow cNames (would wrap 32-bit cNames * sizeof(DISPID)) -> E_POINTER */
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 0x40000001u, 0, ids);
        CHECK(hr == E_POINTER, "GetIDsOfNames(cNames=0x40000001) hr=0x%08lx", (unsigned long)hr);

        IDispatch_Release(disp);
    }

    /* PropertyPageObj::SetObjects cObjects > 1024 */
    IPropertyPage *pp = NULL;
    hr = CoCreateInstance(&kCLSID_CDocBrowsePropertyPage, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyPage, (void **)&pp);
    CHECK(hr == S_OK && pp != NULL, "CoCreateInstance(CDocBrowsePropertyPage) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && pp) {
        enum { M = 1100 };
        DummyUnk du = { &g_du_vtbl, 1 };
        IUnknown **arr = (IUnknown **)calloc(M, sizeof(IUnknown *));
        CHECK(arr != NULL, "calloc(1100)");
        if (arr) {
            for (int i = 0; i < M; i++) arr[i] = (IUnknown *)&du;
            hr = IPropertyPage_SetObjects(pp, M, arr);
            CHECK(hr == S_OK && du.refs == 1 + M,
                  "PropertyPage::SetObjects(1100) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)du.refs);
            hr = IPropertyPage_SetObjects(pp, 0, NULL);
            CHECK(hr == S_OK && du.refs == 1,
                  "PropertyPage::SetObjects(0) release hr=0x%08lx refs=%ld", (unsigned long)hr, (long)du.refs);
            hr = IPropertyPage_SetObjects(pp, 0x40000001u, arr);
            CHECK(hr == E_POINTER, "PropertyPage::SetObjects(0x40000001) hr=0x%08lx", (unsigned long)hr);
            free(arr);
        }
        IPropertyPage_Release(pp);
    }
}

/* =========================================================================
 * 4a. httpapi.cpp: H25-RD-03 sync_op_undo at_end=true retire & drain
 * ========================================================================= */
typedef struct { USHORT Major; USHORT Minor; } HTTP_VER_;
typedef ULONG (WINAPI *fn_HttpInitialize)(HTTP_VER_, ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpCreateHttpHandle)(PHANDLE, ULONG);
typedef ULONG (WINAPI *fn_HttpAddUrl)(HANDLE, LPCWSTR, PVOID);
typedef ULONG (WINAPI *fn_HttpRemoveUrl)(HANDLE, LPCWSTR);
typedef ULONG (WINAPI *fn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, PVOID, ULONG, PULONG, LPOVERLAPPED);

static fn_HttpReceiveHttpRequest g_http_recv;
typedef struct { HANDLE q; HANDLE started; } HttpWaitArgs;

static DWORD WINAPI http_wait_proc(void *p)
{
    HttpWaitArgs *a = (HttpWaitArgs *)p;
    BYTE buf[4096];
    ULONG got = 0;
    SetEvent(a->started);
    g_http_recv(a->q, 0, 0, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_httpapi_unwind(void)
{
    HMODULE hmod = LoadLibraryA("httpapi.dll");
    CHECK(hmod != NULL, "LoadLibrary(httpapi.dll)");
    if (!hmod) return;
    fn_HttpInitialize pInit = (fn_HttpInitialize)(void *)GetProcAddress(hmod, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)(void *)GetProcAddress(hmod, "HttpTerminate");
    fn_HttpCreateHttpHandle pCreate = (fn_HttpCreateHttpHandle)(void *)GetProcAddress(hmod, "HttpCreateHttpHandle");
    fn_HttpAddUrl pAddUrl = (fn_HttpAddUrl)(void *)GetProcAddress(hmod, "HttpAddUrl");
    fn_HttpRemoveUrl pRemUrl = (fn_HttpRemoveUrl)(void *)GetProcAddress(hmod, "HttpRemoveUrl");
    g_http_recv = (fn_HttpReceiveHttpRequest)(void *)GetProcAddress(hmod, "HttpReceiveHttpRequest");
    if (!pInit || !pTerm || !pCreate || !pAddUrl || !pRemUrl || !g_http_recv) { CHECK(0, "httpapi exports"); return; }

    HTTP_VER_ ver = { 1, 0 };
    CHECK(pInit(ver, 1, NULL) == NO_ERROR, "HttpInitialize");
    HANDLE q = NULL;
    CHECK(pCreate(&q, 0) == NO_ERROR && q != NULL, "HttpCreateHttpHandle");
    if (!q) { pTerm(1, NULL); return; }

    WCHAR url[128];
    USHORT port = 0;
    for (USHORT p = 42310; p < 42410; p++) {
        swprintf(url, 128, L"http://127.0.0.1:%u/h25tail/", (unsigned)p);
        if (pAddUrl(q, url, NULL) == NO_ERROR) { port = p; break; }
    }
    CHECK(port != 0, "HttpAddUrl bound port=%u", (unsigned)port);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HttpWaitArgs a = { q, ev };
    HANDLE th = CreateThread(NULL, 0, http_wait_proc, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 1000);
        Sleep(25);
        CHECK(TerminateThread(th, 0x2501u), "TerminateThread httpapi waiter");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "httpapi waiter ended");
        CloseHandle(th);
    }
    CloseHandle(ev);

    if (port) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        if (s != INVALID_SOCKET && connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
            const char *req = "GET /h25tail/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            send(s, req, (int)strlen(req), 0);
            BYTE rbuf[4096];
            ULONG rgot = 0;
            ULONG rrc = g_http_recv(q, 0, 0, rbuf, sizeof(rbuf), &rgot, NULL);
            CHECK(rrc == NO_ERROR && rgot > 0, "HttpReceiveHttpRequest after retire rc=%lu got=%lu",
                  (unsigned long)rrc, (unsigned long)rgot);
        }
        if (s != INVALID_SOCKET) closesocket(s);
        pRemUrl(q, url);
    }
    CloseHandle(q);
    pTerm(1, NULL);
}

/* =========================================================================
 * 4b. winscard.cpp: H25-RD-03 undo_scard_wait at_end=true retire & reap
 * ========================================================================= */
typedef struct {
    LPCWSTR szReader;
    void *pvUserData;
    DWORD dwCurrentState;
    DWORD dwEventState;
    DWORD cbAtr;
    BYTE rgbAtr[36];
} SCARD_RS_W_;
typedef LONG (WINAPI *fn_SCardEstablishContext)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
typedef LONG (WINAPI *fn_SCardReleaseContext)(ULONG_PTR);
typedef LONG (WINAPI *fn_SCardGetStatusChangeW)(ULONG_PTR, DWORD, SCARD_RS_W_ *, DWORD);

static fn_SCardGetStatusChangeW g_scard_wait;
typedef struct { ULONG_PTR ctx; DWORD cur_state; HANDLE started; } ScardWaitArgs;

static DWORD WINAPI scard_wait_proc(void *p)
{
    ScardWaitArgs *a = (ScardWaitArgs *)p;
    SCARD_RS_W_ rs;
    memset(&rs, 0, sizeof(rs));
    rs.szReader = L"\\\\?PnP?\\Notification";
    rs.dwCurrentState = a->cur_state;
    SetEvent(a->started);
    g_scard_wait(a->ctx, INFINITE, &rs, 1);
    return 0;
}

static void test_winscard_unwind(void)
{
    HMODULE hmod = LoadLibraryA("winscard.dll");
    CHECK(hmod != NULL, "LoadLibrary(winscard.dll)");
    if (!hmod) return;
    fn_SCardEstablishContext pEst = (fn_SCardEstablishContext)(void *)GetProcAddress(hmod, "SCardEstablishContext");
    fn_SCardReleaseContext pRel = (fn_SCardReleaseContext)(void *)GetProcAddress(hmod, "SCardReleaseContext");
    g_scard_wait = (fn_SCardGetStatusChangeW)(void *)GetProcAddress(hmod, "SCardGetStatusChangeW");
    if (!pEst || !pRel || !g_scard_wait) { CHECK(0, "winscard exports"); return; }

    ULONG_PTR ctx = 0;
    CHECK(pEst(0, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
    if (!ctx) return;

    SCARD_RS_W_ probe;
    memset(&probe, 0, sizeof(probe));
    probe.szReader = L"\\\\?PnP?\\Notification";
    g_scard_wait(ctx, 0, &probe, 1);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* Non-zero low bits (not UNAWARE) with matching upper-16 reader count so SCardGetStatusChangeW blocks */
    ScardWaitArgs a = { ctx, (probe.dwEventState & 0xFFFF0000u) | 0x0010u, ev };
    HANDLE th = CreateThread(NULL, 0, scard_wait_proc, &a, 0, NULL);
    if (th) {
        WaitForSingleObject(ev, 1000);
        Sleep(25);
        CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread scard waiter");
        CHECK(pRel(ctx) == 0, "SCardReleaseContext while waiter suspended");
        CHECK(TerminateThread(th, 0x2502u), "TerminateThread scard waiter");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "scard waiter ended");
        CloseHandle(th);
    }
    CloseHandle(ev);

    /* Reap retired context */
    ULONG_PTR ctx2 = 0;
    CHECK(pEst(0, NULL, NULL, &ctx2) == 0 && ctx2 != 0, "SCardEstablishContext reap");
    if (ctx2) CHECK(pRel(ctx2) == 0, "SCardReleaseContext reap");
}

/* =========================================================================
 * 4c. wlanapi.cpp: H25-RD-03 notification callback registration & lifecycle
 * ========================================================================= */
static volatile LONG g_wlan_cb_count = 0;
static void WINAPI wlan_notif_cb(void *data, void *ctx)
{
    (void)data; (void)ctx;
    InterlockedIncrement(&g_wlan_cb_count);
}

static void test_wlanapi_unwind(void)
{
    HMODULE hmod = LoadLibraryA("wlanapi.dll");
    CHECK(hmod != NULL, "LoadLibrary(wlanapi.dll)");
    if (!hmod) return;
    typedef DWORD (WINAPI *fn_WlanOpen)(DWORD, void *, DWORD *, HANDLE *);
    typedef DWORD (WINAPI *fn_WlanClose)(HANDLE, void *);
    typedef DWORD (WINAPI *fn_WlanReg)(HANDLE, DWORD, BOOL, void *, void *, void *, DWORD *);
    typedef DWORD (WINAPI *fn_WlanEnum)(HANDLE, void *, void **);
    typedef void  (WINAPI *fn_WlanFree)(void *);
    fn_WlanOpen pOpen = (fn_WlanOpen)(void *)GetProcAddress(hmod, "WlanOpenHandle");
    fn_WlanClose pClose = (fn_WlanClose)(void *)GetProcAddress(hmod, "WlanCloseHandle");
    fn_WlanReg pReg = (fn_WlanReg)(void *)GetProcAddress(hmod, "WlanRegisterNotification");
    fn_WlanEnum pEnum = (fn_WlanEnum)(void *)GetProcAddress(hmod, "WlanEnumInterfaces");
    fn_WlanFree pFree = (fn_WlanFree)(void *)GetProcAddress(hmod, "WlanFreeMemory");
    if (!pOpen || !pClose || !pReg || !pEnum || !pFree) { CHECK(0, "wlanapi exports"); return; }

    DWORD neg = 0, prev = 0;
    HANDLE h = NULL;
    CHECK(pOpen(2, NULL, &neg, &h) == ERROR_SUCCESS && h != NULL, "WlanOpenHandle");
    if (!h) return;
    CHECK(pReg(h, 0x8 /* WLAN_NOTIFICATION_SOURCE_ACM */, FALSE, (void *)wlan_notif_cb, NULL, NULL, &prev) == ERROR_SUCCESS,
          "WlanRegisterNotification");
    void *iflist = NULL;
    if (pEnum(h, NULL, &iflist) == ERROR_SUCCESS && iflist) pFree(iflist);
    CHECK(pReg(h, 0, FALSE, NULL, NULL, NULL, &prev) == ERROR_SUCCESS, "WlanRegisterNotification unregister");
    CHECK(pClose(h, NULL) == ERROR_SUCCESS, "WlanCloseHandle");
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, tail_veh);

    test_uiautomation();
    test_mshtml_caps();
    test_httpapi_unwind();
    test_winscard_unwind();
    test_wlanapi_unwind();

    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        printf("TEST_H25_TAIL_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H25_TAIL_1440 OK (%d checks)\n", g_checks);
    return 0;
}
