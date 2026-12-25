/*
 * Hunt-8 Wave 2 Batch 2A Regression Test (H8-C-5, H8P-16, ST2-6-MSXML):
 *   1. fwpuclnt   - FwpmProviderSubscribeChanges0 callback longjmp unwind & ExitThread ->
 *                   FwpmProviderUnsubscribeChanges0 / FwpmEngineClose0 must not deadlock
 *   2. msxml      - IXSLProcessor get_output/get_input/transform AddRef longjmp unwind & ExitThread ->
 *                   put_output / put_input must not deadlock
 *   3. msxml_http - IXMLHTTPRequest set_state & deliver AddRef longjmp unwind & ExitThread ->
 *                   put_onreadystatechange(NULL) must not deadlock & delivering must not stay stuck
 *   4. audio      - IMMDeviceEnumerator UnregisterEndpointNotificationCallback after notify_main
 *                   callback ExitThread(0) must not deadlock
 *   5. devenum    - CM_Register_Notification callback ExitThread(0) on fake HID arrival ->
 *                   CM_Unregister_Notification must not deadlock
 *   6. wlanapi    - WlanOpenHandle/WlanRegisterNotification/WlanCloseHandle (+ live NIC scan unwind if present)
 *   7. mshtml_xhr - H8P-16: IHTMLXMLHttpRequest read_http_body_all TryBuf cap & OOM (both arches + i386 VA exhaust)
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
#include <msxml6.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* Process-wide watchdog: if any drain deadlocks, terminate cleanly instead of hanging. */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: deadlock watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

static HANDLE start_watchdog(DWORD ms)
{
    g_wd_done = 0;
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    return CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)ms, 0, NULL);
}

static void stop_watchdog(HANDLE th)
{
    InterlockedExchange(&g_wd_done, 1);
    if (g_wd_ev) SetEvent(g_wd_ev);
    if (th) {
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }
    if (g_wd_ev) { CloseHandle(g_wd_ev); g_wd_ev = NULL; }
}

static int run_self(const char *args, const char *k1, const char *v1, const char *k2, const char *v2, DWORD *exit_code)
{
    char exe[MAX_PATH] = "";
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    if (k1) SetEnvironmentVariableA(k1, v1);
    if (k2) SetEnvironmentVariableA(k2, v2);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (k1) SetEnvironmentVariableA(k1, NULL);
    if (k2) SetEnvironmentVariableA(k2, NULL);
    if (!ok) return 0;
    DWORD w = WaitForSingleObject(pi.hProcess, 4500);
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 1000);
        *exit_code = 99;
    } else {
        GetExitCodeProcess(pi.hProcess, exit_code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 1;
}

/* =========================================================================
 * 1. fwpuclnt: FwpmProviderSubscribeChanges0 callback unwind / ExitThread
 * ========================================================================= */
typedef struct {
    wchar_t *name;
    wchar_t *description;
} FWPM_DISPLAY_DATA0_T;

typedef struct {
    UINT32 size;
    UINT8 *data;
} FWP_BYTE_BLOB_T;

typedef struct {
    GUID providerKey;
    FWPM_DISPLAY_DATA0_T displayData;
    UINT32 flags;
    FWP_BYTE_BLOB_T providerData;
    wchar_t *serviceName;
} FWPM_PROVIDER0_T;

typedef struct {
    UINT64 reserved;
} FWPM_PROVIDER_ENUM_TEMPLATE0_T;

typedef struct {
    FWPM_PROVIDER_ENUM_TEMPLATE0_T *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
} FWPM_PROVIDER_SUBSCRIPTION0_T;

typedef struct {
    UINT32 changeType;
    GUID providerKey;
} FWPM_PROVIDER_CHANGE0_T;

typedef void (CALLBACK *FWPM_PROVIDER_CHANGE_CB_T)(void *ctx, const FWPM_PROVIDER_CHANGE0_T *change);
typedef DWORD (WINAPI *fn_FwpmEngineOpen0)(const wchar_t *, UINT32, void *, const void *, HANDLE *);
typedef DWORD (WINAPI *fn_FwpmEngineClose0)(HANDLE);
typedef DWORD (WINAPI *fn_FwpmProviderAdd0)(HANDLE, const FWPM_PROVIDER0_T *, void *);
typedef DWORD (WINAPI *fn_FwpmProviderDeleteByKey0)(HANDLE, const GUID *);
typedef DWORD (WINAPI *fn_FwpmProviderSubscribeChanges0)(HANDLE, const FWPM_PROVIDER_SUBSCRIPTION0_T *, FWPM_PROVIDER_CHANGE_CB_T, void *, HANDLE *);
typedef DWORD (WINAPI *fn_FwpmProviderUnsubscribeChanges0)(HANDLE, HANDLE);

static jmp_buf g_fwp_jb;
static volatile LONG g_fwp_mode = 0; /* 1=longjmp, 2=ExitThread */
static volatile LONG g_fwp_hits = 0;

static void CALLBACK fwp_cb(void *ctx, const FWPM_PROVIDER_CHANGE0_T *ch)
{
    (void)ctx;
    (void)ch;
    InterlockedIncrement(&g_fwp_hits);
    LONG m = InterlockedCompareExchange(&g_fwp_mode, 0, 0);
    if (m == 1) longjmp(g_fwp_jb, 1);
    if (m == 2) ExitThread(0);
}

struct fwp_worker_arg {
    fn_FwpmProviderAdd0 pAdd;
    HANDLE eng;
    GUID key;
    int mode;
    volatile LONG jumped;
};

static DWORD WINAPI fwp_worker(void *p)
{
    struct fwp_worker_arg *a = (struct fwp_worker_arg *)p;
    FWPM_PROVIDER0_T prov;
    memset(&prov, 0, sizeof prov);
    prov.providerKey = a->key;
    prov.displayData.name = (wchar_t *)L"H8W2A_FwpProv";
    prov.displayData.description = (wchar_t *)L"desc";
    InterlockedExchange(&g_fwp_mode, a->mode);
    if (a->mode == 1) {
        if (setjmp(g_fwp_jb) == 0) {
            a->pAdd(a->eng, &prov, NULL);
        } else {
            InterlockedExchange(&a->jumped, 1);
        }
    } else {
        a->pAdd(a->eng, &prov, NULL);
    }
    return 0;
}

static void test_fwpuclnt(void)
{
    g_wd_stage = "fwpuclnt";
    HMODULE mod = LoadLibraryA("fwpuclnt.dll");
    CHECK(mod != NULL, "LoadLibrary fwpuclnt.dll");
    if (!mod) return;
    fn_FwpmEngineOpen0 pOpen = (fn_FwpmEngineOpen0)(void *)GetProcAddress(mod, "FwpmEngineOpen0");
    fn_FwpmEngineClose0 pClose = (fn_FwpmEngineClose0)(void *)GetProcAddress(mod, "FwpmEngineClose0");
    fn_FwpmProviderAdd0 pAdd = (fn_FwpmProviderAdd0)(void *)GetProcAddress(mod, "FwpmProviderAdd0");
    fn_FwpmProviderDeleteByKey0 pDel = (fn_FwpmProviderDeleteByKey0)(void *)GetProcAddress(mod, "FwpmProviderDeleteByKey0");
    fn_FwpmProviderSubscribeChanges0 pSub = (fn_FwpmProviderSubscribeChanges0)(void *)GetProcAddress(mod, "FwpmProviderSubscribeChanges0");
    fn_FwpmProviderUnsubscribeChanges0 pUnsub = (fn_FwpmProviderUnsubscribeChanges0)(void *)GetProcAddress(mod, "FwpmProviderUnsubscribeChanges0");
    CHECK(pOpen && pClose && pAdd && pDel && pSub && pUnsub, "fwpuclnt exports resolved");
    if (!pOpen || !pClose || !pAdd || !pDel || !pSub || !pUnsub) return;

    /* 1a: longjmp out of FwpmProviderSubscribeChanges0 callback -> FwpmProviderUnsubscribeChanges0 drains cleanly */
    HANDLE eng = NULL, sub = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng, "FwpmEngineOpen0 (1a)");
    if (eng) {
        FWPM_PROVIDER_SUBSCRIPTION0_T sr;
        memset(&sr, 0, sizeof sr);
        CHECK(pSub(eng, &sr, fwp_cb, NULL, &sub) == 0 && sub, "FwpmProviderSubscribeChanges0 (1a)");
        static const GUID k1 = { 0x8a011440, 0x1111, 0x4444, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x01 } };
        struct fwp_worker_arg a = { pAdd, eng, k1, 1, 0 };
        g_fwp_hits = 0;
        HANDLE th = CreateThread(NULL, 0, fwp_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "fwp 1a worker exited");
        CloseHandle(th);
        CHECK(g_fwp_hits >= 1 && a.jumped == 1, "fwp 1a callback hit & longjmped (hits=%ld jumped=%ld)", g_fwp_hits, a.jumped);
        g_wd_stage = "fwpuclnt_unsub_1a";
        CHECK(pUnsub(eng, sub) == 0, "FwpmProviderUnsubscribeChanges0 after longjmp");
        pDel(eng, &k1);
        CHECK(pClose(eng) == 0, "FwpmEngineClose0 (1a)");
    }

    /* 1b: ExitThread(0) inside callback -> FwpmEngineClose0 drains cleanly */
    eng = NULL; sub = NULL;
    CHECK(pOpen(NULL, 10, NULL, NULL, &eng) == 0 && eng, "FwpmEngineOpen0 (1b)");
    if (eng) {
        FWPM_PROVIDER_SUBSCRIPTION0_T sr;
        memset(&sr, 0, sizeof sr);
        CHECK(pSub(eng, &sr, fwp_cb, NULL, &sub) == 0 && sub, "FwpmProviderSubscribeChanges0 (1b)");
        static const GUID k2 = { 0x8a011440, 0x2222, 0x4444, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x02 } };
        struct fwp_worker_arg a = { pAdd, eng, k2, 2, 0 };
        g_fwp_hits = 0;
        HANDLE th = CreateThread(NULL, 0, fwp_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "fwp 1b worker exited");
        CloseHandle(th);
        CHECK(g_fwp_hits >= 1, "fwp 1b callback hit");
        g_wd_stage = "fwpuclnt_close_1b";
        CHECK(pClose(eng) == 0, "FwpmEngineClose0 after ExitThread in callback");
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 2. msxml: IXSLProcessor io_pinners unwind / ExitThread
 * ========================================================================= */
typedef struct {
    ISequentialStream iface;
    LONG refs;
    volatile LONG mode;   /* 0=normal, 1=longjmp on armed thread, 2=ExitThread on armed thread */
    DWORD armed_tid;
    jmp_buf *jb;
} UnwindStream;

static HRESULT STDMETHODCALLTYPE ustr_qi(ISequentialStream *me, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream)) {
        ISequentialStream_AddRef(me);
        *out = me;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE ustr_addref(ISequentialStream *me)
{
    UnwindStream *s = (UnwindStream *)me;
    LONG m = InterlockedCompareExchange(&s->mode, 0, 0);
    if (m && GetCurrentThreadId() == s->armed_tid) {
        InterlockedExchange(&s->mode, 0);
        if (m == 1) longjmp(*s->jb, 1);
        if (m == 2) ExitThread(0);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}

static ULONG STDMETHODCALLTYPE ustr_release(ISequentialStream *me)
{
    UnwindStream *s = (UnwindStream *)me;
    return (ULONG)InterlockedDecrement(&s->refs);
}

static HRESULT STDMETHODCALLTYPE ustr_read(ISequentialStream *me, void *pv, ULONG cb, ULONG *pcb)
{
    (void)me; (void)pv; (void)cb;
    if (pcb) *pcb = 0;
    return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE ustr_write(ISequentialStream *me, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)me; (void)pv;
    if (pcb) *pcb = cb;
    return S_OK;
}

static ISequentialStreamVtbl g_ustr_vtbl = { ustr_qi, ustr_addref, ustr_release, ustr_read, ustr_write };

/* Delegating IXMLDOMNode wrapper that unwinds/exits on AddRef from armed thread */
typedef struct {
    IXMLDOMNode iface;
    IXMLDOMNode *inner;
    LONG refs;
    volatile LONG mode;
    DWORD armed_tid;
    jmp_buf *jb;
} UnwindNode;

static HRESULT STDMETHODCALLTYPE unode_qi(IXMLDOMNode *me, REFIID riid, void **out)
{
    UnwindNode *n = (UnwindNode *)me;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IXMLDOMNode)) {
        IXMLDOMNode_AddRef(me);
        *out = me;
        return S_OK;
    }
    return IXMLDOMNode_QueryInterface(n->inner, riid, out);
}

static ULONG STDMETHODCALLTYPE unode_addref(IXMLDOMNode *me)
{
    UnwindNode *n = (UnwindNode *)me;
    LONG m = InterlockedCompareExchange(&n->mode, 0, 0);
    if (m && GetCurrentThreadId() == n->armed_tid) {
        InterlockedExchange(&n->mode, 0);
        if (m == 1) longjmp(*n->jb, 1);
        if (m == 2) ExitThread(0);
    }
    return (ULONG)InterlockedIncrement(&n->refs);
}

static ULONG STDMETHODCALLTYPE unode_release(IXMLDOMNode *me)
{
    UnwindNode *n = (UnwindNode *)me;
    return (ULONG)InterlockedDecrement(&n->refs);
}

/* Only slots 0..2 (IUnknown) are ever invoked by get_input/put_input; fill rest with NULL-safe stubs */
static IXMLDOMNodeVtbl g_unode_vtbl;

struct xsl_worker_arg {
    IXSLProcessor *proc;
    UnwindStream *st;
    UnwindNode *nd;
    int which; /* 0=get_output longjmp, 1=get_output ExitThread, 2=get_input ExitThread, 3=transform output longjmp */
    volatile LONG hit;
};

static DWORD WINAPI xsl_worker(void *p)
{
    struct xsl_worker_arg *a = (struct xsl_worker_arg *)p;
    jmp_buf jb;
    if (a->which == 0) {
        a->st->armed_tid = GetCurrentThreadId();
        a->st->jb = &jb;
        InterlockedExchange(&a->st->mode, 1);
        if (setjmp(jb) == 0) {
            VARIANT v; VariantInit(&v);
            IXSLProcessor_get_output(a->proc, &v);
            VariantClear(&v);
        } else {
            InterlockedExchange(&a->hit, 1);
        }
    } else if (a->which == 1) {
        a->st->armed_tid = GetCurrentThreadId();
        InterlockedExchange(&a->st->mode, 2);
        VARIANT v; VariantInit(&v);
        IXSLProcessor_get_output(a->proc, &v);
    } else if (a->which == 2) {
        a->nd->armed_tid = GetCurrentThreadId();
        InterlockedExchange(&a->nd->mode, 2);
        VARIANT v; VariantInit(&v);
        IXSLProcessor_get_input(a->proc, &v);
    } else if (a->which == 3) {
        a->st->armed_tid = GetCurrentThreadId();
        a->st->jb = &jb;
        InterlockedExchange(&a->st->mode, 1);
        if (setjmp(jb) == 0) {
            VARIANT_BOOL ok = VARIANT_FALSE;
            IXSLProcessor_transform(a->proc, &ok);
        } else {
            InterlockedExchange(&a->hit, 1);
        }
    }
    return 0;
}

static void test_msxml(void)
{
    g_wd_stage = "msxml";
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "msxml CoInitializeEx");

    static const GUID kCLSID_FT60 = { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    static const GUID kCLSID_XSL60 = { 0x88d96a08, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLDOMDocument2 *xsl = NULL, *xml = NULL;
    IXSLTemplate *tpl = NULL;
    IXSLProcessor *proc = NULL;
    CHECK(CoCreateInstance(&kCLSID_FT60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsl) == S_OK && xsl, "create xsl doc");
    CHECK(CoCreateInstance(&kCLSID_FT60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xml) == S_OK && xml, "create xml doc");
    CHECK(CoCreateInstance(&kCLSID_XSL60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl, "create XSLTemplate");
    if (!xsl || !xml || !tpl) goto done;

    BSTR bxsl = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><out/></xsl:template></xsl:stylesheet>");
    BSTR bxml = SysAllocString(L"<in/>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(IXMLDOMDocument2_loadXML(xsl, bxsl, &ok) == S_OK && ok == VARIANT_TRUE, "load xsl");
    CHECK(IXMLDOMDocument2_loadXML(xml, bxml, &ok) == S_OK && ok == VARIANT_TRUE, "load xml");
    SysFreeString(bxsl);
    SysFreeString(bxml);

    CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl) == S_OK, "putref_stylesheet");
    CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc, "createProcessor");
    if (!proc) goto done;

    UnwindStream st;
    memset(&st, 0, sizeof st);
    st.iface.lpVtbl = &g_ustr_vtbl;
    st.refs = 1;

    VARIANT vempty; VariantInit(&vempty);
    VARIANT vout; VariantInit(&vout);
    vout.vt = VT_UNKNOWN; vout.punkVal = (IUnknown *)&st.iface;

    /* 2a: get_output AddRef longjmp -> put_output(VT_EMPTY) */
    CHECK(IXSLProcessor_put_output(proc, vout) == S_OK, "put_output 2a");
    {
        struct xsl_worker_arg a = { proc, &st, NULL, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, xsl_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "xsl 2a worker");
        CloseHandle(th);
        CHECK(a.hit == 1, "xsl 2a longjmp hit");
        g_wd_stage = "msxml_put_output_2a";
        CHECK(IXSLProcessor_put_output(proc, vempty) == S_OK, "put_output(empty) after get_output longjmp");
    }

    /* 2b: get_output AddRef ExitThread -> put_output(VT_EMPTY) */
    CHECK(IXSLProcessor_put_output(proc, vout) == S_OK, "put_output 2b");
    {
        struct xsl_worker_arg a = { proc, &st, NULL, 1, 0 };
        HANDLE th = CreateThread(NULL, 0, xsl_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "xsl 2b worker");
        CloseHandle(th);
        g_wd_stage = "msxml_put_output_2b";
        CHECK(IXSLProcessor_put_output(proc, vempty) == S_OK, "put_output(empty) after get_output ExitThread");
    }

    /* 2c: get_input AddRef ExitThread -> put_input(xml) */
    g_unode_vtbl.QueryInterface = unode_qi;
    g_unode_vtbl.AddRef = unode_addref;
    g_unode_vtbl.Release = unode_release;
    UnwindNode nd;
    memset(&nd, 0, sizeof nd);
    nd.iface.lpVtbl = &g_unode_vtbl;
    nd.inner = (IXMLDOMNode *)xml;
    nd.refs = 1;
    VARIANT vin; VariantInit(&vin);
    vin.vt = VT_UNKNOWN; vin.punkVal = (IUnknown *)&nd.iface;
    CHECK(IXSLProcessor_put_input(proc, vin) == S_OK, "put_input 2c");
    {
        struct xsl_worker_arg a = { proc, NULL, &nd, 2, 0 };
        HANDLE th = CreateThread(NULL, 0, xsl_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "xsl 2c worker");
        CloseHandle(th);
        VARIANT vxml; VariantInit(&vxml);
        vxml.vt = VT_UNKNOWN; vxml.punkVal = (IUnknown *)xml;
        g_wd_stage = "msxml_put_input_2c";
        CHECK(IXSLProcessor_put_input(proc, vxml) == S_OK, "put_input after get_input ExitThread");
    }

    /* 2d: transform output AddRef longjmp -> put_output(VT_EMPTY) */
    CHECK(IXSLProcessor_put_output(proc, vout) == S_OK, "put_output 2d");
    {
        struct xsl_worker_arg a = { proc, &st, NULL, 3, 0 };
        HANDLE th = CreateThread(NULL, 0, xsl_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "xsl 2d worker");
        CloseHandle(th);
        CHECK(a.hit == 1, "xsl 2d transform longjmp hit");
        g_wd_stage = "msxml_put_output_2d";
        CHECK(IXSLProcessor_put_output(proc, vempty) == S_OK, "put_output(empty) after transform longjmp");
    }

done:
    if (proc) IXSLProcessor_Release(proc);
    if (tpl) IXSLTemplate_Release(tpl);
    if (xml) IXMLDOMDocument2_Release(xml);
    if (xsl) IXMLDOMDocument2_Release(xsl);
    CoUninitialize();
}

/* =========================================================================
 * Shared tiny loopback HTTP server for msxml_http and mshtml_xhr
 * ========================================================================= */
struct http_srv {
    SOCKET ls;
    volatile LONG stop;
};

static SOCKET listen_loopback(unsigned short *out_port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 8) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int len = sizeof sa;
    getsockname(s, (struct sockaddr *)&sa, &len);
    *out_port = ntohs(sa.sin_port);
    return s;
}

static DWORD WINAPI http_srv_thread(void *arg)
{
    struct http_srv *ctx = (struct http_srv *)arg;
    static char chunk[65536];
    memset(chunk, 'A', sizeof chunk);
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(ctx->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        char req[1024];
        int n = recv(cl, req, sizeof req - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strstr(req, "GET /big48m ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 50331648\r\nConnection: close\r\n\r\n";
                send(cl, hdr, (int)strlen(hdr), 0);
                size_t rem = 48u * 1024u * 1024u;
                while (rem > 0) {
                    int w = send(cl, chunk, (int)(rem > sizeof chunk ? sizeof chunk : rem), 0);
                    if (w <= 0) break;
                    rem -= (size_t)w;
                }
            } else if (strstr(req, "GET /big2m ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n";
                send(cl, hdr, (int)strlen(hdr), 0);
                size_t rem = 2u * 1024u * 1024u;
                while (rem > 0) {
                    int w = send(cl, chunk, (int)(rem > sizeof chunk ? sizeof chunk : rem), 0);
                    if (w <= 0) break;
                    rem -= (size_t)w;
                }
            } else {
                const char body[] = "\xEF\xBB\xBFhello-mshtml";
                char hdr[256];
                int hlen = snprintf(hdr, sizeof hdr,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)(sizeof body - 1));
                send(cl, hdr, hlen, 0);
                send(cl, body, (int)(sizeof body - 1), 0);
            }
        }
        closesocket(cl);
    }
    return 0;
}

/* =========================================================================
 * 3. msxml_http: IXMLHTTPRequest sink_pinners & delivering unwind / ExitThread
 * ========================================================================= */
typedef struct {
    IDispatch iface;
    LONG refs;
    volatile LONG mode;   /* 0=normal, 1=longjmp on armed thread, 2=ExitThread, 3=__builtin_longjmp */
    DWORD armed_tid;
    jmp_buf *jb;
    void **bjb;
    volatile LONG invokes;
} UnwindDisp;

static HRESULT STDMETHODCALLTYPE udisp_qi(IDispatch *me, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        IDispatch_AddRef(me);
        *out = me;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE udisp_addref(IDispatch *me)
{
    UnwindDisp *d = (UnwindDisp *)me;
    LONG m = InterlockedCompareExchange(&d->mode, 0, 0);
    if (m && GetCurrentThreadId() == d->armed_tid) {
        InterlockedExchange(&d->mode, 0);
        if (m == 1) longjmp(*d->jb, 1);
        if (m == 2) ExitThread(0);
        if (m == 3) __builtin_longjmp(d->bjb, 1);
    }
    return (ULONG)InterlockedIncrement(&d->refs);
}

static ULONG STDMETHODCALLTYPE udisp_release(IDispatch *me)
{
    UnwindDisp *d = (UnwindDisp *)me;
    return (ULONG)InterlockedDecrement(&d->refs);
}

static HRESULT STDMETHODCALLTYPE udisp_gti_cnt(IDispatch *me, UINT *c) { (void)me; *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE udisp_gti(IDispatch *me, UINT i, LCID l, ITypeInfo **t) { (void)me; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE udisp_gids(IDispatch *me, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)me; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE udisp_invoke(IDispatch *me, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)r; (void)l; (void)f; (void)dp; (void)res; (void)ei; (void)ae;
    UnwindDisp *d = (UnwindDisp *)me;
    InterlockedIncrement(&d->invokes);
    return S_OK;
}

static IDispatchVtbl g_udisp_vtbl = { udisp_qi, udisp_addref, udisp_release, udisp_gti_cnt, udisp_gti, udisp_gids, udisp_invoke };

struct http_worker_arg {
    IXMLHTTPRequest *xhr;
    UnwindDisp *sink;
    unsigned short port;
    int mode; /* 1=sync open longjmp, 2=sync open ExitThread, 3=async deliver longjmp, 4=async deliver __builtin_longjmp */
    volatile LONG hit;
    volatile LONG post_rs;
};

static __attribute__((noinline)) int run_bare_poll(IXMLHTTPRequest *xhr, void **bjb)
{
    if (!__builtin_setjmp(bjb)) {
        DWORD t0 = GetTickCount();
        while (GetTickCount() - t0 < 2000) {
            LONG rs = 0;
            IXMLHTTPRequest_get_readyState(xhr, &rs);
            if (rs == 4) break;
            Sleep(10);
        }
        return 0;
    }
    return 1;
}

static DWORD WINAPI http_worker(void *p)
{
    struct http_worker_arg *a = (struct http_worker_arg *)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    jmp_buf jb;
    VARIANT vfalse, vtrue, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vtrue);  vtrue.vt = VT_BOOL;  vtrue.boolVal = VARIANT_TRUE;
    VariantInit(&vempty); vempty.vt = VT_EMPTY;
    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%u/small", (unsigned)a->port);
    BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(url);

    if (a->mode == 1) {
        a->sink->armed_tid = GetCurrentThreadId();
        a->sink->jb = &jb;
        InterlockedExchange(&a->sink->mode, 1);
        if (setjmp(jb) == 0) {
            IXMLHTTPRequest_open(a->xhr, bm, bu, vfalse, vempty, vempty);
        } else {
            InterlockedExchange(&a->hit, 1);
        }
    } else if (a->mode == 2) {
        a->sink->armed_tid = GetCurrentThreadId();
        InterlockedExchange(&a->sink->mode, 2);
        IXMLHTTPRequest_open(a->xhr, bm, bu, vfalse, vempty, vempty);
    } else if (a->mode == 3) {
        /* open + send async with sink unarmed first, then arm sink for deliver() */
        IXMLHTTPRequest_open(a->xhr, bm, bu, vtrue, vempty, vempty);
        IXMLHTTPRequest_send(a->xhr, vempty);
        Sleep(100);
        a->sink->armed_tid = GetCurrentThreadId();
        a->sink->jb = &jb;
        InterlockedExchange(&a->sink->mode, 1);
        if (setjmp(jb) == 0) {
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 2000) {
                LONG rs = 0;
                IXMLHTTPRequest_get_readyState(a->xhr, &rs);
                MSG msg;
                while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
                if (rs == 4) break;
                Sleep(10);
            }
        } else {
            InterlockedExchange(&a->hit, 1);
        }
        /* After longjmp out of deliver(), delivering must have been decremented so polling delivers remaining states! */
        DWORD t0 = GetTickCount();
        LONG rs = 0;
        while (GetTickCount() - t0 < 2000) {
            IXMLHTTPRequest_get_readyState(a->xhr, &rs);
            if (rs == 4) break;
            Sleep(10);
        }
        InterlockedExchange(&a->post_rs, rs);
    } else if (a->mode == 4) {
        /* Non-RtlUnwind __builtin_longjmp out of deliver(): deliver_if_polled() must call tt_undo_left() */
        static void *bjb[5];
        IXMLHTTPRequest_open(a->xhr, bm, bu, vtrue, vempty, vempty);
        IXMLHTTPRequest_send(a->xhr, vempty);
        Sleep(100);
        a->sink->armed_tid = GetCurrentThreadId();
        a->sink->bjb = bjb;
        InterlockedExchange(&a->sink->mode, 3);
        if (run_bare_poll(a->xhr, bjb)) {
            InterlockedExchange(&a->hit, 1);
        }
        DWORD t0 = GetTickCount();
        LONG rs = 0;
        while (GetTickCount() - t0 < 2000) {
            IXMLHTTPRequest_get_readyState(a->xhr, &rs);
            if (rs == 4) break;
            Sleep(10);
        }
        InterlockedExchange(&a->post_rs, rs);
    }
    SysFreeString(bm);
    SysFreeString(bu);
    CoUninitialize();
    return 0;
}

static void test_msxml_http(unsigned short port)
{
    g_wd_stage = "msxml_http";
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "msxml_http CoInitializeEx");
    static const GUID kCLSID_XHR60 = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    IXMLHTTPRequest *xhr = NULL;
    CHECK(CoCreateInstance(&kCLSID_XHR60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr) == S_OK && xhr, "create XMLHTTP60");
    if (!xhr) { CoUninitialize(); return; }

    UnwindDisp sink;
    memset(&sink, 0, sizeof sink);
    sink.iface.lpVtbl = &g_udisp_vtbl;
    sink.refs = 1;

    /* 3a: set_state AddRef longjmp -> put_onreadystatechange(NULL) */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, &sink.iface) == S_OK, "put_onreadystatechange 3a");
    {
        struct http_worker_arg a = { xhr, &sink, port, 1, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, http_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "http 3a worker");
        CloseHandle(th);
        CHECK(a.hit == 1, "http 3a longjmp hit");
        g_wd_stage = "msxml_http_unreg_3a";
        CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, NULL) == S_OK, "put_onreadystatechange(NULL) after set_state longjmp");
    }

    /* 3b: set_state AddRef ExitThread -> put_onreadystatechange(NULL) */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, &sink.iface) == S_OK, "put_onreadystatechange 3b");
    {
        struct http_worker_arg a = { xhr, &sink, port, 2, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, http_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "http 3b worker");
        CloseHandle(th);
        g_wd_stage = "msxml_http_unreg_3b";
        CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, NULL) == S_OK, "put_onreadystatechange(NULL) after set_state ExitThread");
    }

    /* 3c: async deliver() AddRef longjmp -> delivering decremented & put_onreadystatechange(NULL) drains */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, &sink.iface) == S_OK, "put_onreadystatechange 3c");
    {
        struct http_worker_arg a = { xhr, &sink, port, 3, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, http_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "http 3c worker");
        CloseHandle(th);
        CHECK(a.hit == 1, "http 3c deliver longjmp hit");
        CHECK(a.post_rs == 4, "http 3c delivering unstuck, reached readyState=4 (got %ld)", a.post_rs);
        g_wd_stage = "msxml_http_unreg_3c";
        CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, NULL) == S_OK, "put_onreadystatechange(NULL) after deliver longjmp");
    }

    /* 3d: non-RtlUnwind __builtin_longjmp out of deliver() -> deliver_if_polled() calls tt_undo_left() and reaches readyState=4 */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, &sink.iface) == S_OK, "put_onreadystatechange 3d");
    {
        struct http_worker_arg a = { xhr, &sink, port, 4, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, http_worker, &a, 0, NULL);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "http 3d worker");
        CloseHandle(th);
        CHECK(a.hit == 1, "http 3d deliver __builtin_longjmp hit");
        CHECK(a.post_rs == 4, "http 3d deliver_if_polled unstuck via tt_undo_left, readyState=4 (got %ld)", a.post_rs);
        g_wd_stage = "msxml_http_unreg_3d";
        CHECK(IXMLHTTPRequest_put_onreadystatechange(xhr, NULL) == S_OK, "put_onreadystatechange(NULL) after __builtin_longjmp");
    }

    IXMLHTTPRequest_Release(xhr);
    CoUninitialize();
}

/* =========================================================================
 * 4. audio: notify_main callback ExitThread -> UnregisterEndpointNotificationCallback
 * ========================================================================= */
typedef struct {
    IMMNotificationClient iface;
    LONG refs;
} DummyNotifClient;

static HRESULT STDMETHODCALLTYPE dnc_qi(IMMNotificationClient *m, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMMNotificationClient)) { *o = m; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dnc_add(IMMNotificationClient *m) { return (ULONG)InterlockedIncrement(&((DummyNotifClient *)m)->refs); }
static ULONG STDMETHODCALLTYPE dnc_rel(IMMNotificationClient *m) { return (ULONG)InterlockedDecrement(&((DummyNotifClient *)m)->refs); }
static HRESULT STDMETHODCALLTYPE dnc_state(IMMNotificationClient *m, LPCWSTR i, DWORD s) { (void)m; (void)i; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE dnc_addd(IMMNotificationClient *m, LPCWSTR i) { (void)m; (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE dnc_remd(IMMNotificationClient *m, LPCWSTR i) { (void)m; (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE dnc_def(IMMNotificationClient *m, EDataFlow f, ERole r, LPCWSTR i) { (void)m; (void)f; (void)r; (void)i; return S_OK; }
static HRESULT STDMETHODCALLTYPE dnc_prop(IMMNotificationClient *m, LPCWSTR i, const PROPERTYKEY k) { (void)m; (void)i; (void)k; return S_OK; }
static IMMNotificationClientVtbl g_dnc_vtbl = { dnc_qi, dnc_add, dnc_rel, dnc_state, dnc_addd, dnc_remd, dnc_def, dnc_prop };

typedef struct {
    IAudioSessionEvents iface;
    LONG refs;
    HANDLE hit_ev;
} ExitSessEvents;

static HRESULT STDMETHODCALLTYPE ese_qi(IAudioSessionEvents *m, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IAudioSessionEvents)) { IAudioSessionEvents_AddRef(m); *o = m; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ese_add(IAudioSessionEvents *m) { return (ULONG)InterlockedIncrement(&((ExitSessEvents *)m)->refs); }
static ULONG STDMETHODCALLTYPE ese_rel(IAudioSessionEvents *m) { return (ULONG)InterlockedDecrement(&((ExitSessEvents *)m)->refs); }
static HRESULT STDMETHODCALLTYPE ese_disp(IAudioSessionEvents *m, LPCWSTR n, LPCGUID c) { (void)m; (void)n; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ese_icon(IAudioSessionEvents *m, LPCWSTR p, LPCGUID c) { (void)m; (void)p; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ese_vol(IAudioSessionEvents *m, float v, BOOL mu, LPCGUID c)
{
    (void)v; (void)mu; (void)c;
    ExitSessEvents *e = (ExitSessEvents *)m;
    SetEvent(e->hit_ev);
    ExitThread(0);
}
static HRESULT STDMETHODCALLTYPE ese_chvol(IAudioSessionEvents *m, DWORD cc, float a[], DWORD ch, LPCGUID c) { (void)m; (void)cc; (void)a; (void)ch; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ese_grp(IAudioSessionEvents *m, LPCGUID g, LPCGUID c) { (void)m; (void)g; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE ese_st(IAudioSessionEvents *m, AudioSessionState s) { (void)m; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE ese_disc(IAudioSessionEvents *m, AudioSessionDisconnectReason r) { (void)m; (void)r; return S_OK; }
static IAudioSessionEventsVtbl g_ese_vtbl = { ese_qi, ese_add, ese_rel, ese_disp, ese_icon, ese_vol, ese_chvol, ese_grp, ese_st, ese_disc };

static void test_audio(void)
{
    g_wd_stage = "audio";
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "audio CoInitializeEx");
    IMMDeviceEnumerator *en = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en, "create MMDeviceEnumerator");
    if (!en) { CoUninitialize(); return; }

    static DummyNotifClient ncb;
    ncb.iface.lpVtbl = &g_dnc_vtbl;
    ncb.refs = 1;
    CHECK(IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &ncb.iface) == S_OK, "RegisterEndpointNotificationCallback");

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(SUCCEEDED(hr) && dev, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        IAudioSessionManager2 *sm = NULL;
        hr = IMMDevice_Activate(dev, &IID_IAudioSessionManager2, CLSCTX_ALL, NULL, (void **)&sm);
        CHECK(SUCCEEDED(hr) && sm, "Activate IAudioSessionManager2");
        if (sm) {
            IAudioSessionControl *sc = NULL;
            ISimpleAudioVolume *sv = NULL;
            CHECK(IAudioSessionManager2_GetAudioSessionControl(sm, NULL, 0, &sc) == S_OK && sc, "GetAudioSessionControl");
            CHECK(IAudioSessionManager2_GetSimpleAudioVolume(sm, NULL, FALSE, &sv) == S_OK && sv, "GetSimpleAudioVolume");
            if (sc && sv) {
                static ExitSessEvents ev;
                ev.iface.lpVtbl = &g_ese_vtbl;
                ev.refs = 1;
                ev.hit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                CHECK(IAudioSessionControl_RegisterAudioSessionNotification(sc, &ev.iface) == S_OK, "RegisterAudioSessionNotification");
                CHECK(ISimpleAudioVolume_SetMasterVolume(sv, 0.42f, NULL) == S_OK, "SetMasterVolume");
                CHECK(WaitForSingleObject(ev.hit_ev, 2500) == WAIT_OBJECT_0, "OnSimpleVolumeChanged fired on notify_main");
                Sleep(40); /* let notify_main finish ExitThread */
                g_wd_stage = "audio_unregister";
                CHECK(IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &ncb.iface) == S_OK,
                      "UnregisterEndpointNotificationCallback after notify_main ExitThread");
                CloseHandle(ev.hit_ev);
            }
            if (sv) ISimpleAudioVolume_Release(sv);
            if (sc) IAudioSessionControl_Release(sc);
            IAudioSessionManager2_Release(sm);
        }
        IMMDevice_Release(dev);
    }
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

/* =========================================================================
 * 5. devenum: CM_Register_Notification callback ExitThread -> CM_Unregister_Notification
 * ========================================================================= */
static const GUID g_hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static HANDLE g_cm_hit_ev = NULL;

static DWORD CALLBACK cm_exit_cb(HCMNOTIFICATION h, PVOID ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)h; (void)ctx; (void)data; (void)size;
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) {
        SetEvent(g_cm_hit_ev);
        ExitThread(0);
    }
    return ERROR_SUCCESS;
}

static void test_devenum(void)
{
    g_wd_stage = "devenum";
    WCHAR pad_path[512] = { 0 };
    BYTE buf[2048];
    for (int tries = 0; tries < 60 && !pad_path[0]; tries++) {
        HDEVINFO set = SetupDiGetClassDevsW(&g_hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        SP_DEVICE_INTERFACE_DATA ifd;
        memset(&ifd, 0, sizeof ifd);
        ifd.cbSize = sizeof ifd;
        for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &g_hid_guid, i, &ifd); i++) {
            SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
            det->cbSize = sizeof *det;
            if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL) &&
                (wcsstr(det->DevicePath, L"vid_054c&pid_0ce6") || wcsstr(det->DevicePath, L"VID_054C&PID_0CE6"))) {
                wcsncpy(pad_path, det->DevicePath, 511);
                break;
            }
        }
        SetupDiDestroyDeviceInfoList(set);
        if (!pad_path[0]) Sleep(40);
    }
    CHECK(pad_path[0] != 0, "found fake_hid pad_path");
    if (!pad_path[0]) return;

    HANDLE pad = CreateFileW(pad_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(pad != INVALID_HANDLE_VALUE, "open fake_hid pad");
    if (pad == INVALID_HANDLE_VALUE) return;

    g_cm_hit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CM_NOTIFY_FILTER f;
    memset(&f, 0, sizeof f);
    f.cbSize = sizeof f;
    f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    f.u.DeviceInterface.ClassGuid = g_hid_guid;
    HCMNOTIFICATION nh = NULL;
    CHECK(CM_Register_Notification(&f, NULL, cm_exit_cb, &nh) == CR_SUCCESS && nh, "CM_Register_Notification");
    if (nh) {
        BYTE out[2] = { 0, 0xAA };
        DWORD n = 0;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        WriteFile(pad, out, 2, &n, &ov);
        WaitForSingleObject(ov.hEvent, 1000);
        CloseHandle(ov.hEvent);

        CHECK(WaitForSingleObject(g_cm_hit_ev, 3000) == WAIT_OBJECT_0, "cm_exit_cb fired on fake HID arrival");
        Sleep(40); /* let watcher finish ExitThread */
        g_wd_stage = "devenum_unregister";
        CHECK(CM_Unregister_Notification(nh) == CR_SUCCESS, "CM_Unregister_Notification after callback ExitThread");
    }
    CloseHandle(g_cm_hit_ev);
    CloseHandle(pad);
}

/* =========================================================================
 * 6. wlanapi: WlanRegisterNotification / WlanCloseHandle drain (+ live scan unwind if NIC present)
 * ========================================================================= */
typedef struct {
    DWORD NotificationSource;
    DWORD NotificationCode;
    GUID InterfaceGuid;
    DWORD dwDataSize;
    void *pData;
} WLAN_NOTIF_DATA_T;

typedef struct {
    GUID InterfaceGuid;
    WCHAR strInterfaceDescription[256];
    DWORD isState;
} WLAN_IF_INFO_T;

typedef struct {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    WLAN_IF_INFO_T InterfaceInfo[1];
} WLAN_IF_LIST_T;

typedef void (WINAPI *WLAN_CB_T)(WLAN_NOTIF_DATA_T *, void *);
typedef DWORD (WINAPI *fn_WlanOpenHandle)(DWORD, void *, DWORD *, HANDLE *);
typedef DWORD (WINAPI *fn_WlanCloseHandle)(HANDLE, void *);
typedef DWORD (WINAPI *fn_WlanEnumInterfaces)(HANDLE, void *, WLAN_IF_LIST_T **);
typedef void (WINAPI *fn_WlanFreeMemory)(void *);
typedef DWORD (WINAPI *fn_WlanRegisterNotification)(HANDLE, DWORD, BOOL, WLAN_CB_T, void *, void *, DWORD *);
typedef DWORD (WINAPI *fn_WlanScan)(HANDLE, const GUID *, const void *, const void *, void *);

static HANDLE g_wlan_hit_ev = NULL;
static void WINAPI wlan_exit_cb(WLAN_NOTIF_DATA_T *d, void *ctx)
{
    (void)d; (void)ctx;
    SetEvent(g_wlan_hit_ev);
    ExitThread(0);
}

static void test_wlanapi(void)
{
    g_wd_stage = "wlanapi";
    HMODULE mod = LoadLibraryA("wlanapi.dll");
    CHECK(mod != NULL, "LoadLibrary wlanapi.dll");
    if (!mod) return;
    fn_WlanOpenHandle pOpen = (fn_WlanOpenHandle)(void *)GetProcAddress(mod, "WlanOpenHandle");
    fn_WlanCloseHandle pClose = (fn_WlanCloseHandle)(void *)GetProcAddress(mod, "WlanCloseHandle");
    fn_WlanEnumInterfaces pEnum = (fn_WlanEnumInterfaces)(void *)GetProcAddress(mod, "WlanEnumInterfaces");
    fn_WlanFreeMemory pFree = (fn_WlanFreeMemory)(void *)GetProcAddress(mod, "WlanFreeMemory");
    fn_WlanRegisterNotification pReg = (fn_WlanRegisterNotification)(void *)GetProcAddress(mod, "WlanRegisterNotification");
    fn_WlanScan pScan = (fn_WlanScan)(void *)GetProcAddress(mod, "WlanScan");
    CHECK(pOpen && pClose && pEnum && pFree && pReg && pScan, "wlanapi exports resolved");
    if (!pOpen || !pClose || !pEnum || !pFree || !pReg || !pScan) { FreeLibrary(mod); return; }

    DWORD ver = 0;
    HANDLE h = NULL;
    CHECK(pOpen(2, NULL, &ver, &h) == 0 && h, "WlanOpenHandle");
    if (h) {
        WLAN_IF_LIST_T *ifs = NULL;
        CHECK(pEnum(h, NULL, &ifs) == 0 && ifs, "WlanEnumInterfaces");
        if (ifs && ifs->dwNumberOfItems > 0) {
            g_wlan_hit_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(pReg(h, 0x8 /* WLAN_NOTIFICATION_SOURCE_ACM */, FALSE, wlan_exit_cb, NULL, NULL, NULL) == 0, "WlanRegisterNotification");
            CHECK(pScan(h, &ifs->InterfaceInfo[0].InterfaceGuid, NULL, NULL, NULL) == 0, "WlanScan");
            CHECK(WaitForSingleObject(g_wlan_hit_ev, 2500) == WAIT_OBJECT_0, "wlan_exit_cb fired");
            Sleep(40);
            g_wd_stage = "wlanapi_close";
            CHECK(pClose(h, NULL) == 0, "WlanCloseHandle after callback ExitThread");
            CloseHandle(g_wlan_hit_ev);
        } else {
            CHECK(pReg(h, 0x8, FALSE, wlan_exit_cb, NULL, NULL, NULL) == 0, "WlanRegisterNotification (no NIC)");
            CHECK(pReg(h, 0, FALSE, NULL, NULL, NULL, NULL) == 0, "WlanRegisterNotification(NONE)");
            CHECK(pClose(h, NULL) == 0, "WlanCloseHandle (no NIC)");
        }
        if (ifs) pFree(ifs);
    }
    FreeLibrary(mod);
}

/* =========================================================================
 * 7. H8P-16: mshtml_xhr read_http_body_all TryBuf cap & OOM
 * ========================================================================= */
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
            if (IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
                IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac);
            }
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

static void run_mshtml_xhr_cap_child(unsigned short port)
{
    g_wd_stage = "mshtml_xhr_cap";
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "mshtml_xhr CoInitializeEx");
    IHTMLDocument2 *doc = NULL;
    IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
    CHECK(xhr != NULL, "create IHTMLXMLHttpRequest");
    if (!xhr) { if (doc) IHTMLDocument2_Release(doc); CoUninitialize(); return; }

    VARIANT vfalse, vtrue, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vtrue);  vtrue.vt = VT_BOOL;  vtrue.boolVal = VARIANT_TRUE;
    VariantInit(&vempty); vempty.vt = VT_EMPTY;
    WCHAR url[128];
    BSTR m_get = SysAllocString(L"GET");

    /* Small response with UTF-8 BOM: BOM stripped in responseText, raw 15 bytes in responseBody */
    swprintf(url, 128, L"http://127.0.0.1:%u/small", (unsigned)port);
    BSTR u_small = SysAllocString(url);
    CHECK(IHTMLXMLHttpRequest_open(xhr, m_get, u_small, vfalse, vempty, vempty) == S_OK, "mshtml small open");
    CHECK(IHTMLXMLHttpRequest_send(xhr, vempty) == S_OK, "mshtml small send");
    BSTR txt = NULL;
    hr = IHTMLXMLHttpRequest_get_responseText(xhr, &txt);
    CHECK(hr == S_OK && txt && wcscmp(txt, L"hello-mshtml") == 0,
          "mshtml small responseText hr=0x%08lx txt=%ls", (unsigned long)hr, txt ? txt : L"(null)");
    if (txt) SysFreeString(txt);
    VARIANT vbody; VariantInit(&vbody);
    hr = IHTMLXMLHttpRequest_get_responseBody(xhr, &vbody);
    CHECK(hr == S_OK && vbody.vt == (VT_ARRAY | VT_UI1) && vbody.parray &&
          vbody.parray->rgsabound[0].cElements == 15,
          "mshtml small responseBody hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)vbody.vt);
    VariantClear(&vbody);
    SysFreeString(u_small);

    /* Sync 2 MiB exceeds 512 KiB cap -> E_OUTOFMEMORY */
    swprintf(url, 128, L"http://127.0.0.1:%u/big2m", (unsigned)port);
    BSTR u_big = SysAllocString(url);
    CHECK(IHTMLXMLHttpRequest_open(xhr, m_get, u_big, vfalse, vempty, vempty) == S_OK, "mshtml big2m sync open");
    hr = IHTMLXMLHttpRequest_send(xhr, vempty);
    CHECK(hr == E_OUTOFMEMORY, "H8P-16 sync big2m expected E_OUTOFMEMORY (0x8007000e), got 0x%08lx", (unsigned long)hr);

    /* Async 2 MiB exceeds 512 KiB cap -> completes with readyState=4 and status=0 (no abort) */
    CHECK(IHTMLXMLHttpRequest_open(xhr, m_get, u_big, vtrue, vempty, vempty) == S_OK, "mshtml big2m async open");
    CHECK(IHTMLXMLHttpRequest_send(xhr, vempty) == S_OK, "mshtml big2m async send");
    DWORD t0 = GetTickCount();
    LONG rs = 0;
    while (GetTickCount() - t0 < 3000) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        IHTMLXMLHttpRequest_get_readyState(xhr, &rs);
        if (rs == 4) break;
        Sleep(10);
    }
    LONG status = -1;
    IHTMLXMLHttpRequest_get_status(xhr, &status);
    CHECK(rs == 4 && status == 0, "H8P-16 async big2m expected rs=4 status=0, got rs=%ld status=%ld", rs, status);

    SysFreeString(u_big);
    SysFreeString(m_get);
    IHTMLXMLHttpRequest_Release(xhr);
    if (doc) IHTMLDocument2_Release(doc);
    CoUninitialize();
}

static void test_mshtml_xhr_va(void)
{
    /* On i386 (with default 128 MiB cap, no env hook), real VA exhaustion must return E_OUTOFMEMORY instead of SIGABRT */
    if (sizeof(void *) != 4) return;
    g_wd_stage = "mshtml_xhr_i386_va";
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    unsigned short port = 0;
    SOCKET ls = listen_loopback(&port);
    CHECK(ls != INVALID_SOCKET, "i386 va listen_loopback");
    if (ls == INVALID_SOCKET) { WSACleanup(); return; }
    struct http_srv srv = { ls, 0 };
    HANDLE sth = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IHTMLDocument2 *doc = NULL;
    IHTMLXMLHttpRequest *xhr = create_mshtml_xhr(&doc);
    CHECK(xhr != NULL, "i386 create IHTMLXMLHttpRequest");
    if (xhr) {
        static void *held[4096];
        int k = 0;
        for (SIZE_T sz = 1024u * 1024u * 1024u; sz >= 16u * 1024u * 1024u; sz /= 2) {
            while (k < 4096 && (held[k] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) k++;
        }
        VARIANT vfalse, vempty;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        VariantInit(&vempty); vempty.vt = VT_EMPTY;
        WCHAR url[128];
        swprintf(url, 128, L"http://127.0.0.1:%u/big48m", (unsigned)port);
        BSTR bm = SysAllocString(L"GET"), bu = SysAllocString(url);
        IHTMLXMLHttpRequest_open(xhr, bm, bu, vfalse, vempty, vempty);
        HRESULT hr = IHTMLXMLHttpRequest_send(xhr, vempty);
        while (k > 0) VirtualFree(held[--k], 0, MEM_RELEASE);
        CHECK(hr == E_OUTOFMEMORY, "H8P-16 i386 VA exhaustion expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);
        SysFreeString(bu);
        SysFreeString(bm);
        IHTMLXMLHttpRequest_Release(xhr);
    }
    if (doc) IHTMLDocument2_Release(doc);
    CoUninitialize();

    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    WaitForSingleObject(sth, 2000);
    CloseHandle(sth);
    WSACleanup();
}

static void test_mshtml_xhr(unsigned short port)
{
    run_mshtml_xhr_cap_child(port);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "core";
    HANDLE wd = start_watchdog(4500);

    if (strcmp(mode, "audio") == 0) {
        test_audio();
        stop_watchdog(wd);
        if (g_fails) { printf("TEST_H8_W2A_CBK_DRAIN_1440 AUDIO FAIL (%d)\n", g_fails); return 1; }
        printf("TEST_H8_W2A_CBK_DRAIN_1440 AUDIO OK\n");
        return 0;
    }
    if (strcmp(mode, "devenum") == 0) {
        test_devenum();
        test_mshtml_xhr_va();
        stop_watchdog(wd);
        if (g_fails) { printf("TEST_H8_W2A_CBK_DRAIN_1440 DEVENUM FAIL (%d)\n", g_fails); return 1; }
        printf("TEST_H8_W2A_CBK_DRAIN_1440 DEVENUM OK\n");
        return 0;
    }
    if (strcmp(mode, "mshtml_xhr_cap") == 0 && argc > 2) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        run_mshtml_xhr_cap_child((unsigned short)atoi(argv[2]));
        WSACleanup();
        stop_watchdog(wd);
        return g_fails ? 1 : 0;
    }
    if (strcmp(mode, "msxml") == 0) { test_msxml(); stop_watchdog(wd); return g_fails ? 1 : 0; }
    if (strcmp(mode, "mshtml_xhr") == 0) {
        WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
        unsigned short p = 0; SOCKET s = listen_loopback(&p);
        struct http_srv sv = { s, 0 };
        HANDLE sth = s != INVALID_SOCKET ? CreateThread(NULL, 0, http_srv_thread, &sv, 0, NULL) : NULL;
        if (s != INVALID_SOCKET) test_mshtml_xhr(p);
        if (sth) { InterlockedExchange(&sv.stop, 1); closesocket(s); WaitForSingleObject(sth, 2000); CloseHandle(sth); }
        WSACleanup(); stop_watchdog(wd); return g_fails ? 1 : 0;
    }

    /* Default "core" mode: fwpuclnt, msxml, msxml_http, wlanapi, mshtml_xhr + child audio */
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    unsigned short port = 0;
    SOCKET ls = listen_loopback(&port);
    CHECK(ls != INVALID_SOCKET, "listen_loopback");
    struct http_srv srv = { ls, 0 };
    HANDLE sth = ls != INVALID_SOCKET ? CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL) : NULL;

    test_fwpuclnt();
    test_msxml();
    if (ls != INVALID_SOCKET) {
        test_msxml_http(port);
        test_mshtml_xhr(port);
    }
    test_wlanapi();

    /* Run audio in isolated child since notify_main exits via ExitThread */
    g_wd_stage = "audio_child";
    DWORD aec = 999;
    CHECK(run_self("audio", NULL, NULL, NULL, NULL, &aec) && aec == 0, "audio child failed (ec=%lu)", (unsigned long)aec);

    if (sth) {
        InterlockedExchange(&srv.stop, 1);
        closesocket(ls);
        WaitForSingleObject(sth, 2000);
        CloseHandle(sth);
    }
    WSACleanup();
    stop_watchdog(wd);
    if (g_fails) {
        printf("TEST_H8_W2A_CBK_DRAIN_1440 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H8_W2A_CBK_DRAIN_1440 OK\n");
    return 0;
}
