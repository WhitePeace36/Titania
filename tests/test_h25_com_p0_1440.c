/*
 * Bug Hunt 25 COM/OLE/WinRT/XML/OPC P0 & P1 regression tests:
 *  1. P0-1  (misc.cpp): CoWaitForMultipleHandles(COWAIT_WAITALL) on STA wakes when all
 *           handles signal without any window message, preserves WAITALL atomicity on timeout,
 *           and pumps incoming cross-apartment STA WM_ORPC calls that signal a waited handle.
 *  2. P1-1  (misc.cpp): CoWaitForMultipleObjects honors CWMO_DEFAULT (no window/COM dispatch),
 *           CWMO_DISPATCH_CALLS (1), and CWMO_DISPATCH_WINDOW_MESSAGES (2).
 *  3. P0-3a (uiautomation.cpp): AccWinEventTearOff::RespondToWinEvent pins owner_ across
 *           get_accName / pSink AppCalls and frees BSTR on SEH unwind.
 *  4. P0-3b (winrt_classes_ext.cpp): CoreTextEditContextImpl::add_handler pins `this` across
 *           handler->AddRef() AppCall.
 *  5. P0-3c (opcservices.cpp): OpcDigitalSignatureObj::GetSignaturePartName pins `this` and
 *           snapshots uri_ across uri->AddRef() AppCall.
 *  6. P0-3d (com_runtime.cpp): BindCtx::ReleaseBoundObjects handles self-release in Release().
 *  7. P1-4  (oleaut32_ext.cpp): CreateDispTypeInfo probes *pptinfo, handles huge/unreadable
 *           cMembers without OOM abort, and resolves valid methods cleanly.
 *  8. P1-5  (xmllite.cpp): XmlReader::SetInput releases IXmlReaderInput returned by a foreign
 *           wrapper QI even when it delegates to a live XmlReaderInputObj.
 *  9. P1-6  (misc.cpp, com_runtime.cpp): CoGetObjectContext / CoGetContextToken / CoGetObject /
 *           IServerSecurity::QueryBlanket / ICallingProcessInfo::OpenCallerProcessHandle probe
 *           out-pointers; CoRegisterClassObject revokes on WH_CBT SEH unwind without leaking.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_noaccess = NULL;

/* ================================================================== Helpers: STA ORPC + QueryBlanket */

static const GUID kIID_IServerSecurity = { 0x0000013E, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ICallingProcessInfo = { 0x68C6A1B9, 0xDE39, 0x42C3, { 0x8D,0x28,0xBF,0x40,0xA5,0x12,0x65,0x41 } };

typedef struct ICallingProcessInfo_t ICallingProcessInfo_t;
struct ICallingProcessInfo_t {
    const struct {
        HRESULT (STDMETHODCALLTYPE *QI)(ICallingProcessInfo_t *, REFIID, void **);
        ULONG   (STDMETHODCALLTYPE *AddRef)(ICallingProcessInfo_t *);
        ULONG   (STDMETHODCALLTYPE *Release)(ICallingProcessInfo_t *);
        HRESULT (STDMETHODCALLTYPE *OpenCallerProcessHandle)(ICallingProcessInfo_t *, DWORD, HANDLE *);
    } *lpVtbl;
};

static volatile LONG g_orpc_locks = 0;
static HANDLE g_orpc_signal_ev = NULL;
static volatile LONG g_qb_checked = 0;
static volatile LONG g_qb_ok = 0;
static HRESULT g_qb_hr = 0, g_qb_qok = 0, g_qb_bad = 0, g_qb_cpi = 0, g_qb_oc = 0;

static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = t; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cf_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE cf_create(IClassFactory *t, IUnknown *u, REFIID r, void **o)
{ (void)t; (void)u; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cf_lock(IClassFactory *t, BOOL lock)
{
    (void)t;
    InterlockedIncrement(&g_orpc_locks);
    if (lock && !InterlockedExchange(&g_qb_checked, 1)) {
        IServerSecurity *ss = NULL;
        HRESULT hr = CoGetCallContext(&kIID_IServerSecurity, (void **)&ss);
        g_qb_hr = hr;
        if (hr == S_OK && ss) {
            DWORD authn = 0, authz = 0, level = 0, imp = 0, caps = 99;
            WCHAR *princ = (WCHAR *)(uintptr_t)1;
            void *privs = (void *)(uintptr_t)1;
            HRESULT qok = IServerSecurity_QueryBlanket(ss, &authn, &authz, &princ, &level, &imp, &privs, &caps);
            HRESULT qb1 = IServerSecurity_QueryBlanket(ss, (DWORD *)g_noaccess, NULL, NULL, NULL, NULL, NULL, NULL);
            HRESULT qb2 = IServerSecurity_QueryBlanket(ss, NULL, (DWORD *)g_noaccess, NULL, NULL, NULL, NULL, NULL);
            HRESULT qb3 = IServerSecurity_QueryBlanket(ss, NULL, NULL, (WCHAR **)g_noaccess, NULL, NULL, NULL, NULL);
            HRESULT qb4 = IServerSecurity_QueryBlanket(ss, NULL, NULL, NULL, (DWORD *)g_noaccess, NULL, NULL, NULL);
            HRESULT qb5 = IServerSecurity_QueryBlanket(ss, NULL, NULL, NULL, NULL, (DWORD *)g_noaccess, NULL, NULL);
            HRESULT qb6 = IServerSecurity_QueryBlanket(ss, NULL, NULL, NULL, NULL, NULL, (void **)g_noaccess, NULL);
            HRESULT qb7 = IServerSecurity_QueryBlanket(ss, NULL, NULL, NULL, NULL, NULL, NULL, (DWORD *)g_noaccess);
            g_qb_qok = qok;
            g_qb_bad = (qb1 == E_POINTER && qb2 == E_POINTER && qb3 == E_POINTER &&
                        qb4 == E_POINTER && qb5 == E_POINTER && qb6 == E_POINTER && qb7 == E_POINTER) ? S_OK : E_FAIL;
            ICallingProcessInfo_t *cpi = NULL;
            HRESULT qcpi = IServerSecurity_QueryInterface(ss, &kIID_ICallingProcessInfo, (void **)&cpi);
            g_qb_cpi = qcpi;
            HRESULT oc_bad = E_FAIL;
            if (qcpi == S_OK && cpi) {
                oc_bad = cpi->lpVtbl->OpenCallerProcessHandle(cpi, PROCESS_QUERY_LIMITED_INFORMATION, (HANDLE *)g_noaccess);
                cpi->lpVtbl->Release(cpi);
            }
            g_qb_oc = oc_bad;
            IServerSecurity_Release(ss);
            if (qok == S_OK && authn == RPC_C_AUTHN_WINNT && g_qb_bad == S_OK && oc_bad == E_POINTER)
                InterlockedExchange(&g_qb_ok, 1);
        }
    }
    if (g_orpc_signal_ev) SetEvent(g_orpc_signal_ev);
    return S_OK;
}
static IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_ref, cf_ref, cf_create, cf_lock };
static IClassFactory g_cf = { &g_cf_vtbl };

struct OrpcCallerArg { IStream *stm; DWORD delay_ms; BOOL flag; };
static DWORD WINAPI orpc_caller_thread(void *p)
{
    struct OrpcCallerArg *a = (struct OrpcCallerArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (a->delay_ms) Sleep(a->delay_ms);
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetInterfaceAndReleaseStream(a->stm, &IID_IClassFactory, (void **)&cf);
    if (hr == S_OK && cf) {
        IClassFactory_LockServer(cf, a->flag);
        IClassFactory_Release(cf);
    }
    CoUninitialize();
    return 0;
}

/* ================================================================== 1 & 2. CoWait P0-1 & P1-1 */

struct SetTwoArg { HANDLE e[2]; DWORD delay_ms; };
static DWORD WINAPI set_two_no_msg(void *p)
{
    struct SetTwoArg *a = (struct SetTwoArg *)p;
    Sleep(a->delay_ms);
    SetEvent(a->e[0]);
    if (a->e[1]) SetEvent(a->e[1]);
    return 0;
}

static volatile LONG g_cwmo_msg_seen = 0;
static UINT g_cwmo_fifo[4];
static int g_cwmo_fifo_n = 0;
static HANDLE g_cwmo_msg_ev = NULL;
static LRESULT CALLBACK cwmo_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1 || m == WM_USER + 0x2C7 || m == WM_USER + 7) {
        if (g_cwmo_fifo_n < 4) g_cwmo_fifo[g_cwmo_fifo_n++] = m;
        if (m == WM_USER + 7) {
            InterlockedIncrement(&g_cwmo_msg_seen);
            if (g_cwmo_msg_ev) SetEvent(g_cwmo_msg_ev);
        }
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_cowait(void)
{
    /* 1a: COWAIT_WAITALL with 2 handles signaled WITHOUT any window message */
    {
        HANDLE e[2] = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
        struct SetTwoArg arg = { { e[0], e[1] }, 20 };
        HANDLE t = CreateThread(NULL, 0, set_two_no_msg, &arg, 0, NULL);
        DWORD ix = 99;
        DWORD t0 = GetTickCount();
        HRESULT hr = CoWaitForMultipleHandles(COWAIT_WAITALL, 1500, 2, e, &ix);
        DWORD dt = GetTickCount() - t0;
        CHECK(hr == S_OK && ix == 0 && dt < 1000, "P0-1a WAITALL(2) no-msg: hr=0x%08lx ix=%lu dt=%lu", (unsigned long)hr, (unsigned long)ix, (unsigned long)dt);
        WaitForSingleObject(t, 2000);
        CloseHandle(t); CloseHandle(e[0]); CloseHandle(e[1]);
    }
    /* 1b: COWAIT_WAITALL with 1 handle signaled WITHOUT any window message */
    {
        HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
        struct SetTwoArg arg = { { e, NULL }, 20 };
        HANDLE t = CreateThread(NULL, 0, set_two_no_msg, &arg, 0, NULL);
        DWORD ix = 99;
        HRESULT hr = CoWaitForMultipleHandles(COWAIT_WAITALL, 1500, 1, &e, &ix);
        CHECK(hr == S_OK && ix == 0, "P0-1b WAITALL(1) no-msg: hr=0x%08lx ix=%lu", (unsigned long)hr, (unsigned long)ix);
        WaitForSingleObject(t, 2000);
        CloseHandle(t); CloseHandle(e);
    }
    /* 1c: COWAIT_WAITALL preserves atomicity on timeout (does NOT consume signaled auto-reset e[0]) */
    {
        HANDLE e[2] = { CreateEventW(NULL, FALSE, TRUE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
        DWORD ix = 77;
        HRESULT hr = CoWaitForMultipleHandles(COWAIT_WAITALL, 30, 2, e, &ix);
        CHECK(hr == RPC_S_CALLPENDING && ix == 77, "P0-1c WAITALL timeout: hr=0x%08lx ix=%lu", (unsigned long)hr, (unsigned long)ix);
        DWORD w = WaitForSingleObject(e[0], 0);
        CHECK(w == WAIT_OBJECT_0, "P0-1c auto-reset e[0] consumed prematurely: w=%lu", (unsigned long)w);
        CloseHandle(e[0]); CloseHandle(e[1]);
    }
    /* 1d: COWAIT_WAITALL pumps incoming STA WM_ORPC call that signals e[1] (also tests QueryBlanket via MSHCTX_LOCAL ORPC) */
    {
        HANDLE e[2] = { CreateEventW(NULL, TRUE, TRUE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
        IStream *stm = NULL;
        HRESULT mhr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        if (mhr == S_OK && stm) {
            mhr = CoMarshalInterface(stm, &IID_IClassFactory, (IUnknown *)&g_cf, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        }
        CHECK(mhr == S_OK && stm, "P0-1d MSHCTX_LOCAL marshal: 0x%08lx", (unsigned long)mhr);
        if (mhr == S_OK && stm) {
            g_orpc_locks = 0;
            g_orpc_signal_ev = e[1];
            struct OrpcCallerArg arg = { stm, 15, TRUE };
            HANDLE t = CreateThread(NULL, 0, orpc_caller_thread, &arg, 0, NULL);
            DWORD ix = 99;
            HRESULT hr = CoWaitForMultipleHandles(COWAIT_WAITALL, 2000, 2, e, &ix);
            CHECK(hr == S_OK && ix == 0 && g_orpc_locks == 1, "P0-1d WAITALL+WM_ORPC: hr=0x%08lx ix=%lu locks=%ld", (unsigned long)hr, (unsigned long)ix, (long)g_orpc_locks);
            CHECK(g_qb_ok == 1, "P1-6 QueryBlanket/OpenCallerProcessHandle failed (hr=0x%08lx qok=0x%08lx bad=0x%08lx cpi=0x%08lx oc=0x%08lx)",
                  (unsigned long)g_qb_hr, (unsigned long)g_qb_qok, (unsigned long)g_qb_bad, (unsigned long)g_qb_cpi, (unsigned long)g_qb_oc);
            WaitForSingleObject(t, 2000);
            CloseHandle(t);
            g_orpc_signal_ev = NULL;
        }
        CloseHandle(e[0]); CloseHandle(e[1]);
    }

    /* 2: CoWaitForMultipleObjects flags */
    typedef HRESULT (WINAPI *pCWMO_t)(DWORD, DWORD, ULONG, const HANDLE *, DWORD *);
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    pCWMO_t fnCWMO = ole ? (pCWMO_t)(void *)GetProcAddress(ole, "CoWaitForMultipleObjects") : NULL;
    CHECK(fnCWMO != NULL, "CoWaitForMultipleObjects export missing");
    if (!fnCWMO) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cwmo_wndproc;
    wc.lpszClassName = L"h25_cwmo_wnd";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND wnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_cwmo_msg_ev = ev;

    /* 2a: CWMO_DEFAULT (0) does NOT dispatch posted window messages */
    g_cwmo_msg_seen = 0;
    ResetEvent(ev);
    PostMessageW(wnd, WM_USER + 7, 0, 0);
    DWORD ix = 88;
    HRESULT hr = fnCWMO(0 /* CWMO_DEFAULT */, 35, 1, &ev, &ix);
    CHECK(hr == RPC_S_CALLPENDING && g_cwmo_msg_seen == 0, "P1-1a CWMO_DEFAULT dispatched msg: hr=0x%08lx seen=%ld", (unsigned long)hr, (long)g_cwmo_msg_seen);

    /* 2b: CWMO_DISPATCH_WINDOW_MESSAGES (2) dispatches WM_APP+1, user WM_USER+0x2C7, and WM_USER+7 in FIFO order */
    g_cwmo_fifo_n = 0;
    /* Clear the earlier WM_USER+7 first so we test exact FIFO ordering [WM_APP+1, WM_USER+0x2C7, WM_USER+7] */
    { MSG tmp; while (PeekMessageW(&tmp, wnd, 0, 0, PM_REMOVE)) {} }
    PostMessageW(wnd, WM_APP + 1, 0, 0);
    PostMessageW(wnd, WM_USER + 0x2C7, 0, 0);
    PostMessageW(wnd, WM_USER + 7, 0, 0);
    ix = 88;
    hr = fnCWMO(2 /* CWMO_DISPATCH_WINDOW_MESSAGES */, 1500, 1, &ev, &ix);
    CHECK(hr == S_OK && ix == 0 && g_cwmo_msg_seen == 1 &&
          g_cwmo_fifo_n == 3 && g_cwmo_fifo[0] == WM_APP + 1 && g_cwmo_fifo[1] == WM_USER + 0x2C7 && g_cwmo_fifo[2] == WM_USER + 7,
          "P1-1b CWMO_DISPATCH_WINDOW_MESSAGES FIFO: hr=0x%08lx ix=%lu seen=%ld n=%d (%x,%x,%x)",
          (unsigned long)hr, (unsigned long)ix, (long)g_cwmo_msg_seen, g_cwmo_fifo_n,
          g_cwmo_fifo[0], g_cwmo_fifo[1], g_cwmo_fifo[2]);

    /* 2c: CWMO_DEFAULT (0) does NOT dispatch incoming STA COM calls, then CWMO_DISPATCH_CALLS (1) DOES */
    IStream *stm = NULL;
    HRESULT mhr = CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&g_cf, &stm);
    if (mhr == S_OK && stm) {
        g_orpc_locks = 0;
        g_orpc_signal_ev = ev;
        ResetEvent(ev);
        struct OrpcCallerArg arg = { stm, 0, FALSE };
        HANDLE t = CreateThread(NULL, 0, orpc_caller_thread, &arg, 0, NULL);
        ix = 88;
        hr = fnCWMO(0 /* CWMO_DEFAULT */, 40, 1, &ev, &ix);
        CHECK(hr == RPC_S_CALLPENDING && g_orpc_locks == 0, "P1-1c CWMO_DEFAULT dispatched COM call: hr=0x%08lx locks=%ld", (unsigned long)hr, (long)g_orpc_locks);
        ix = 88;
        hr = fnCWMO(1 /* CWMO_DISPATCH_CALLS */, 2000, 1, &ev, &ix);
        CHECK(hr == S_OK && ix == 0 && g_orpc_locks == 1, "P1-1d CWMO_DISPATCH_CALLS: hr=0x%08lx ix=%lu locks=%ld", (unsigned long)hr, (unsigned long)ix, (long)g_orpc_locks);
        WaitForSingleObject(t, 2000);
        CloseHandle(t);
        g_orpc_signal_ev = NULL;
    }

    g_cwmo_msg_ev = NULL;
    DestroyWindow(wnd);
    CloseHandle(ev);
}

/* ================================================================== 3. P0-3a UIA RespondToWinEvent UAF */

static const GUID kIID_IProxyProviderWinEventHandler = { 0x89592ad4, 0xf4e0, 0x43d5, { 0xa3,0xb6,0xba,0xd7,0xe1,0x11,0xb4,0x35 } };

typedef struct MockAcc MockAcc;
struct MockAcc {
    void **vtbl;
    LONG refs;
    IUnknown *drop_target;
    int name_called;
};
static HRESULT STDMETHODCALLTYPE ma_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { InterlockedIncrement(&((MockAcc *)t)->refs); *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ma_ar(void *t) { return (ULONG)InterlockedIncrement(&((MockAcc *)t)->refs); }
static ULONG STDMETHODCALLTYPE ma_rl(void *t) { return (ULONG)InterlockedDecrement(&((MockAcc *)t)->refs); }
static HRESULT STDMETHODCALLTYPE ma_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ma_get_accName(void *t, VARIANT cid, BSTR *out)
{
    (void)cid;
    MockAcc *m = (MockAcc *)t;
    m->name_called++;
    if (m->drop_target) {
        IUnknown *d = m->drop_target;
        m->drop_target = NULL;
        IUnknown_Release(d);
    }
    *out = SysAllocString(L"PinnedName");
    return S_OK;
}
static void *g_ma_vtbl[28];

typedef struct MockSink MockSink;
struct MockSink {
    void **vtbl;
    int prop_events;
    int valid_bstr;
};
static HRESULT STDMETHODCALLTYPE ms_qi(void *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE ms_ref(void *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE ms_prop(void *t, IUnknown *prov, int prop_id, VARIANT val)
{
    MockSink *s = (MockSink *)t;
    s->prop_events++;
    if (prov && prop_id == 30005 && val.vt == VT_BSTR && val.bstrVal && wcscmp(val.bstrVal, L"PinnedName") == 0) {
        /* Touch prov via AddRef/Release to verify owner_ is still alive (not freed!) */
        IUnknown_AddRef(prov);
        IUnknown_Release(prov);
        s->valid_bstr = 1;
    }
    return S_OK;
}
static void *g_ms_vtbl[6] = { (void *)ms_qi, (void *)ms_ref, (void *)ms_ref, (void *)ms_prop, (void *)ma_stub, (void *)ma_stub };

static void test_uia_pin(void)
{
    HMODULE uia = LoadLibraryW(L"uiautomationcore.dll");
    if (!uia) { CHECK(0, "uiautomationcore.dll missing"); return; }
    typedef HRESULT (WINAPI *pUiaFromAcc_t)(void *, LONG, DWORD, void **);
    pUiaFromAcc_t fnFromAcc = (pUiaFromAcc_t)(void *)GetProcAddress(uia, "UiaProviderFromIAccessible");
    CHECK(fnFromAcc != NULL, "UiaProviderFromIAccessible missing");
    if (!fnFromAcc) return;

    for (int i = 0; i < 28; i++) g_ma_vtbl[i] = (void *)ma_stub;
    g_ma_vtbl[0] = (void *)ma_qi;
    g_ma_vtbl[1] = (void *)ma_ar;
    g_ma_vtbl[2] = (void *)ma_rl;
    g_ma_vtbl[10] = (void *)ma_get_accName;

    MockAcc acc = { g_ma_vtbl, 1, NULL, 0 };
    void *prov = NULL;
    HRESULT hr = fnFromAcc(&acc, 0, 0, &prov);
    CHECK(hr == S_OK && prov != NULL, "P0-3a UiaProviderFromIAccessible: 0x%08lx", (unsigned long)hr);
    if (hr == S_OK && prov) {
        IUnknown *weh = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)prov, &kIID_IProxyProviderWinEventHandler, (void **)&weh);
        IUnknown_Release((IUnknown *)prov); /* weh now holds the SOLE caller ref! */
        CHECK(hr == S_OK && weh != NULL, "P0-3a QI WinEventHandler: 0x%08lx", (unsigned long)hr);
        if (hr == S_OK && weh) {
            acc.drop_target = weh; /* get_accName drops caller's sole ref on owner_! */
            MockSink sink = { g_ms_vtbl, 0, 0 };
            typedef HRESULT (WINAPI *pResp_t)(void *, DWORD, HWND, LONG, LONG, void *);
            pResp_t fnResp = (pResp_t)(*(void ***)weh)[3];
            hr = fnResp(weh, 0x800Cu /* EVENT_OBJECT_NAMECHANGE */, NULL, 0, 0, &sink);
            CHECK(hr == S_OK && acc.name_called == 1 && sink.prop_events == 1 && sink.valid_bstr == 1,
                  "P0-3a RespondToWinEvent self-release: hr=0x%08lx name=%d ev=%d ok=%d",
                  (unsigned long)hr, acc.name_called, sink.prop_events, sink.valid_bstr);
            CHECK(acc.refs == 1, "P0-3a owner_ should be cleanly destroyed after return (acc.refs=%ld)", (long)acc.refs);
        }
    }
}

/* ================================================================== 4. P0-3b WinRT CoreTextEditContextImpl::add_handler UAF */

static const GUID kIID_ICoreTextStatics = { 0x1520a388, 0xe2cf, 0x4d65, { 0xae,0xb9,0xb3,0x2d,0x86,0xfe,0x39,0xb9 } };
static const GUID kIID_ICoreTextEditCtx = { 0xbf6608af, 0x4041, 0x47c3, { 0xb2,0x63,0xa9,0x18,0xeb,0x5e,0xae,0xf2 } };

typedef struct DropHandler DropHandler;
struct DropHandler {
    void **vtbl;
    LONG refs;
    IUnknown *drop_target;
};
static HRESULT STDMETHODCALLTYPE dh_qi(void *t, REFIID r, void **o) { (void)r; InterlockedIncrement(&((DropHandler *)t)->refs); *o = t; return S_OK; }
static ULONG STDMETHODCALLTYPE dh_ar(void *t)
{
    DropHandler *d = (DropHandler *)t;
    ULONG r = (ULONG)InterlockedIncrement(&d->refs);
    if (d->drop_target) {
        IUnknown *x = d->drop_target;
        d->drop_target = NULL;
        IUnknown_Release(x);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE dh_rl(void *t) { return (ULONG)InterlockedDecrement(&((DropHandler *)t)->refs); }
static void *g_dh_vtbl[4] = { (void *)dh_qi, (void *)dh_ar, (void *)dh_rl, (void *)ma_stub };

static void test_winrt_coretext_pin(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    if (!cb) { CHECK(0, "combase.dll missing"); return; }
    typedef HRESULT (WINAPI *pRoAF_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pWCS_t)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pWDS_t)(void *);
    pRoAF_t fnAF = (pRoAF_t)(void *)GetProcAddress(cb, "RoGetActivationFactory");
    pWCS_t fnWCS = (pWCS_t)(void *)GetProcAddress(cb, "WindowsCreateString");
    pWDS_t fnWDS = (pWDS_t)(void *)GetProcAddress(cb, "WindowsDeleteString");
    if (!fnAF || !fnWCS || !fnWDS) { CHECK(0, "WinRT exports missing"); return; }

    void *hs = NULL;
    static const WCHAR cls[] = L"Windows.UI.Text.Core.CoreTextServicesManager";
    fnWCS(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hs);
    void *st = NULL, *mgr = NULL, *ctx = NULL, *ec = NULL;
    HRESULT hr = fnAF(hs, &kIID_ICoreTextStatics, &st);
    fnWDS(hs);
    CHECK(hr == S_OK && st != NULL, "P0-3b RoGetActivationFactory: 0x%08lx", (unsigned long)hr);
    if (!st) return;
    typedef HRESULT (WINAPI *pGetCur_t)(void *, void **);
    typedef HRESULT (WINAPI *pCreateEC_t)(void *, void **);
    typedef HRESULT (WINAPI *pAddText_t)(void *, void *, int64_t *);
    hr = ((pGetCur_t)(*(void ***)st)[6])(st, &mgr);
    if (hr == S_OK && mgr) {
        hr = ((pCreateEC_t)(*(void ***)mgr)[9])(mgr, &ctx);
        if (hr == S_OK && ctx) {
            hr = IUnknown_QueryInterface((IUnknown *)ctx, &kIID_ICoreTextEditCtx, &ec);
            IUnknown_Release((IUnknown *)ctx); /* ec holds sole caller ref! */
            if (hr == S_OK && ec) {
                DropHandler dh = { g_dh_vtbl, 1, (IUnknown *)ec };
                int64_t tok = 0;
                /* slot 14 = add_TextRequested */
                hr = ((pAddText_t)(*(void ***)ec)[14])(ec, &dh, &tok);
                CHECK(hr == S_OK && tok != 0, "P0-3b add_TextRequested self-release: hr=0x%08lx tok=%lld", (unsigned long)hr, (long long)tok);
                /* After self_pin releases ec, ec destroyed itself and released dh back to refs==1! */
                CHECK(dh.refs == 1, "P0-3b CoreTextEditContext teardown released handler (refs=%ld)", (long)dh.refs);
            }
        }
        IUnknown_Release((IUnknown *)mgr);
    }
    IUnknown_Release((IUnknown *)st);
}

/* ================================================================== 5. P0-3c OPC GetSignaturePartName UAF */

static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct WrapUri WrapUri;
struct WrapUri {
    void **vtbl;
    LONG refs;
    IUnknown *inner;
    IUnknown *drop_sig;
    int armed;
};
static HRESULT STDMETHODCALLTYPE wu_qi(void *t, REFIID r, void **o)
{
    WrapUri *w = (WrapUri *)t;
    return IUnknown_QueryInterface(w->inner, r, o);
}
static ULONG STDMETHODCALLTYPE wu_ar(void *t)
{
    WrapUri *w = (WrapUri *)t;
    ULONG r = (ULONG)InterlockedIncrement(&w->refs);
    if (w->armed && w->drop_sig) {
        IUnknown *s = w->drop_sig;
        w->drop_sig = NULL;
        w->armed = 0;
        IUnknown_Release(s);
    }
    return r;
}
static ULONG STDMETHODCALLTYPE wu_rl(void *t) { return (ULONG)InterlockedDecrement(&((WrapUri *)t)->refs); }
static HRESULT STDMETHODCALLTYPE wu_get_path(void *t, BSTR *out)
{
    WrapUri *w = (WrapUri *)t;
    typedef HRESULT (WINAPI *pBstr_t)(void *, BSTR *);
    return ((pBstr_t)(*(void ***)w->inner)[15])(w->inner, out);
}
static HRESULT STDMETHODCALLTYPE wu_get_rawuri(void *t, BSTR *out)
{
    WrapUri *w = (WrapUri *)t;
    typedef HRESULT (WINAPI *pBstr_t)(void *, BSTR *);
    return ((pBstr_t)(*(void ***)w->inner)[18])(w->inner, out);
}
static HRESULT STDMETHODCALLTYPE wu_is_eq(void *t, IUnknown *o, BOOL *eq)
{
    WrapUri *w = (WrapUri *)t;
    typedef HRESULT (WINAPI *pEq_t)(void *, IUnknown *, BOOL *);
    return ((pEq_t)(*(void ***)w->inner)[23])(w->inner, o, eq);
}
static void *g_wu_vtbl[36];

static void test_opc_pin(void)
{
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "P0-3c CoCreateInstance(OpcFactory): 0x%08lx", (unsigned long)hr);
    if (!fac) return;

    void *pkg = NULL, *dsm = NULL, *opts = NULL, *signed_sig = NULL, *real_uri = NULL, *sig = NULL;
    typedef HRESULT (WINAPI *pCreatePkg_t)(void *, void **);
    typedef HRESULT (WINAPI *pCreateDSM_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *pCreateOpts_t)(void *, void **);
    typedef HRESULT (WINAPI *pSetStr_t)(void *, LPCWSTR);
    typedef HRESULT (WINAPI *pSign_t)(void *, const void *, void *, void **);
    typedef HRESULT (WINAPI *pRepXml_t)(void *, void *, const uint8_t *, uint32_t, void **);
    typedef HRESULT (WINAPI *pGetPartName_t)(void *, void **);

    hr = ((pCreatePkg_t)(*(void ***)fac)[6])(fac, &pkg);
    if (hr == S_OK && pkg) {
        ((pCreateDSM_t)(*(void ***)fac)[9])(fac, pkg, &dsm);
        if (dsm) {
            hr = ((pCreateOpts_t)(*(void ***)dsm)[7])(dsm, &opts);
            CHECK(hr == S_OK && opts, "P0-3c CreateSigningOptions: 0x%08lx", (unsigned long)hr);
            if (opts) {
                ((pSetStr_t)(*(void ***)opts)[6])(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256");
                ((pSetStr_t)(*(void ***)opts)[8])(opts, L"http://www.w3.org/2001/04/xmlenc#sha256");
                ((pSetStr_t)(*(void ***)opts)[4])(opts, L"idOrig");
                DWORD dummy_cert[10] = { 1 };
                hr = ((pSign_t)(*(void ***)dsm)[9])(dsm, dummy_cert, opts, &signed_sig);
                CHECK(hr == S_OK && signed_sig, "P0-3c Sign: 0x%08lx", (unsigned long)hr);
            }
            if (signed_sig) {
                hr = ((pGetPartName_t)(*(void ***)signed_sig)[5])(signed_sig, &real_uri);
                CHECK(hr == S_OK && real_uri, "P0-3c signed_sig->GetSignaturePartName: 0x%08lx", (unsigned long)hr);
            }
            if (real_uri) {
                for (int i = 0; i < 36; i++) g_wu_vtbl[i] = (void *)ma_stub;
                g_wu_vtbl[0] = (void *)wu_qi;
                g_wu_vtbl[1] = (void *)wu_ar;
                g_wu_vtbl[2] = (void *)wu_rl;
                g_wu_vtbl[15] = (void *)wu_get_path;   /* IUri::GetPath */
                g_wu_vtbl[18] = (void *)wu_get_rawuri; /* IUri::GetRawUri */
                g_wu_vtbl[23] = (void *)wu_is_eq;     /* IUri::IsEqual */
                WrapUri wu = { g_wu_vtbl, 1, (IUnknown *)real_uri, NULL, 0 };

                static const char xml[] = "<Signature Id=\"s1\"><SignatureValue>AQ==</SignatureValue></Signature>";
                hr = ((pRepXml_t)(*(void ***)dsm)[10])(dsm, &wu, (const uint8_t *)xml, (uint32_t)(sizeof(xml) - 1), &sig);
                CHECK(hr == S_OK && sig != NULL, "P0-3c ReplaceSignatureXml: 0x%08lx", (unsigned long)hr);
                if (hr == S_OK && sig) {
                    wu.drop_sig = (IUnknown *)sig;
                    wu.armed = 1;
                    void *got = NULL;
                    hr = ((pGetPartName_t)(*(void ***)sig)[5])(sig, &got);
                    CHECK(hr == S_OK && got == (void *)&wu, "P0-3c GetSignaturePartName self-release: hr=0x%08lx got=%p", (unsigned long)hr, got);
                    if (got) IUnknown_Release((IUnknown *)got);
                    CHECK(wu.refs == 1, "P0-3c OpcDigitalSignatureObj released cleanly (wu.refs=%ld)", (long)wu.refs);
                }
            }
        }
    }
    if (real_uri) IUnknown_Release((IUnknown *)real_uri);
    if (signed_sig) IUnknown_Release((IUnknown *)signed_sig);
    if (opts) IUnknown_Release((IUnknown *)opts);
    if (dsm) IUnknown_Release((IUnknown *)dsm);
    if (pkg) IUnknown_Release((IUnknown *)pkg);
    IUnknown_Release((IUnknown *)fac);
}

/* ================================================================== 6. P0-3d BindCtx::ReleaseBoundObjects */

typedef struct DropBound DropBound;
struct DropBound {
    void **vtbl;
    LONG refs;
    IBindCtx *drop_bc;
};
static ULONG STDMETHODCALLTYPE db_ar(void *t) { return (ULONG)InterlockedIncrement(&((DropBound *)t)->refs); }
static ULONG STDMETHODCALLTYPE db_rl(void *t)
{
    DropBound *d = (DropBound *)t;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (d->drop_bc) {
        IBindCtx *bc = d->drop_bc;
        d->drop_bc = NULL;
        IBindCtx_Release(bc);
    }
    return r;
}
static void *g_db_vtbl[3] = { (void *)dh_qi, (void *)db_ar, (void *)db_rl };

static void test_bindctx_pin(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "P0-3d CreateBindCtx: 0x%08lx", (unsigned long)hr);
    if (!bc) return;
    DropBound db = { g_db_vtbl, 1, bc };
    hr = IBindCtx_RegisterObjectBound(bc, (IUnknown *)&db);
    CHECK(hr == S_OK && db.refs == 2, "P0-3d RegisterObjectBound: hr=0x%08lx refs=%ld", (unsigned long)hr, (long)db.refs);
    hr = IBindCtx_ReleaseBoundObjects(bc);
    CHECK(hr == S_OK && db.refs == 1 && db.drop_bc == NULL, "P0-3d ReleaseBoundObjects: hr=0x%08lx refs=%ld", (unsigned long)hr, (long)db.refs);
}

/* ================================================================== 7. P1-4 CreateDispTypeInfo */

static void test_create_disp_typeinfo(void)
{
    ITypeInfo *ti = NULL;
    INTERFACEDATA id_bad = { NULL, 1 };
    CHECK(CreateDispTypeInfo(&id_bad, 0x409, (ITypeInfo **)g_noaccess) == E_POINTER, "P1-4a unwritable pptinfo");
    CHECK(CreateDispTypeInfo(&id_bad, 0x409, &ti) == E_INVALIDARG, "P1-4b cMembers=1 pmethdata=NULL");

    /* Huge cMembers pointing to unreadable page: must not abort or crash! */
    INTERFACEDATA id_huge = { (METHODDATA *)g_noaccess, 0x7FFFFFFFu };
    HRESULT hr = CreateDispTypeInfo(&id_huge, 0x409, &ti);
    CHECK(hr == S_OK && ti != NULL, "P1-4c huge unreadable cMembers: hr=0x%08lx", (unsigned long)hr);
    if (ti) { ITypeInfo_Release(ti); ti = NULL; }

    /* Valid method resolves cleanly */
    static WCHAR mname[] = L"Ping", pname[] = L"x";
    PARAMDATA pdata = { pname, VT_I4 };
    METHODDATA mdata = { mname, &pdata, 42, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 };
    INTERFACEDATA id_ok = { &mdata, 1 };
    hr = CreateDispTypeInfo(&id_ok, 0x409, &ti);
    CHECK(hr == S_OK && ti != NULL, "P1-4d valid CreateDispTypeInfo: hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        LPOLESTR nm = mname;
        MEMBERID mid = 0;
        hr = ITypeInfo_GetIDsOfNames(ti, &nm, 1, &mid);
        CHECK(hr == S_OK && mid == 42, "P1-4d GetIDsOfNames: hr=0x%08lx mid=%ld", (unsigned long)hr, (long)mid);
        ITypeInfo_Release(ti);
    }
}

/* ================================================================== 8. P1-5 XmlReader::SetInput leak */

static const GUID kIID_IXmlReader       = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlReaderInput  = { 0x0B3CCC9B, 0x9214, 0x428B, { 0xA2,0xAE,0xEF,0x3A,0xA8,0x71,0xAF,0xDA } };
static const GUID kIID_IXmlWriter       = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID kIID_IXmlWriterOutput = { 0xC1131708, 0x0F59, 0x477F, { 0x93,0x59,0x7D,0x33,0x24,0x51,0xBC,0x1A } };

typedef struct ForeignXmlWrap ForeignXmlWrap;
struct ForeignXmlWrap {
    void **vtbl;
    LONG refs;
    IUnknown *real_ri;
    IUnknown *real_wo;
    IStream *stm;
};
static HRESULT STDMETHODCALLTYPE fxw_qi(void *t, REFIID r, void **o)
{
    ForeignXmlWrap *w = (ForeignXmlWrap *)t;
    if (w->real_ri && IsEqualIID(r, &kIID_IXmlReaderInput)) {
        IUnknown_AddRef(w->real_ri);
        *o = w->real_ri;
        return S_OK;
    }
    if (w->real_wo && IsEqualIID(r, &kIID_IXmlWriterOutput)) {
        IUnknown_AddRef(w->real_wo);
        *o = w->real_wo;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISequentialStream)) {
        IStream_AddRef(w->stm);
        *o = w->stm;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IUnknown)) {
        InterlockedIncrement(&w->refs);
        *o = w;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fxw_ar(void *t) { return (ULONG)InterlockedIncrement(&((ForeignXmlWrap *)t)->refs); }
static ULONG STDMETHODCALLTYPE fxw_rl(void *t) { return (ULONG)InterlockedDecrement(&((ForeignXmlWrap *)t)->refs); }
static void *g_fxw_vtbl[3] = { (void *)fxw_qi, (void *)fxw_ar, (void *)fxw_rl };

static void test_xmllite_setinput_leak(void)
{
    HMODULE xl = LoadLibraryW(L"xmllite.dll");
    if (!xl) { CHECK(0, "xmllite.dll missing"); return; }
    typedef HRESULT (WINAPI *pCreateReader_t)(REFIID, void **, void *);
    typedef HRESULT (WINAPI *pCreateRI_t)(IUnknown *, void *, UINT, BOOL, LPCWSTR, IUnknown **);
    pCreateReader_t fnR = (pCreateReader_t)(void *)GetProcAddress(xl, "CreateXmlReader");
    pCreateRI_t fnRI = (pCreateRI_t)(void *)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
    if (!fnR || !fnRI) { CHECK(0, "xmllite exports missing"); return; }

    IStream *stm = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &stm);
    static const char doc[] = "<a/>";
    ULONG bw = 0;
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Write(stm, doc, sizeof(doc) - 1, &bw);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

    IUnknown *real_ri = NULL;
    void *reader = NULL;
    CHECK(fnRI((IUnknown *)stm, NULL, 65001, FALSE, NULL, &real_ri) == S_OK && real_ri, "P1-5 CreateXmlReaderInput");
    CHECK(fnR(&kIID_IXmlReader, &reader, NULL) == S_OK && reader, "P1-5 CreateXmlReader");
    if (real_ri && reader) {
        IUnknown_AddRef(real_ri);
        ULONG before = IUnknown_Release(real_ri);
        ForeignXmlWrap wrap = { g_fxw_vtbl, 1, real_ri, NULL, stm };
        typedef HRESULT (WINAPI *pSetInput_t)(void *, IUnknown *);
        HRESULT hr = ((pSetInput_t)(*(void ***)reader)[3])(reader, (IUnknown *)&wrap);
        IUnknown_AddRef(real_ri);
        ULONG after = IUnknown_Release(real_ri);
        CHECK(hr == S_OK && after == before, "P1-5 SetInput leaked live XmlReaderInputObj ref: hr=0x%08lx before=%lu after=%lu",
              (unsigned long)hr, (unsigned long)before, (unsigned long)after);
        ((pSetInput_t)(*(void ***)reader)[3])(reader, NULL);
    }
    /* Sibling: XmlWriter::SetOutput delegating wrapper releases live XmlWriterOutputObj ref */
    {
        typedef HRESULT (WINAPI *pCreateWriter_t)(REFIID, void **, void *);
        typedef HRESULT (WINAPI *pCreateWO_t)(IUnknown *, void *, UINT, IUnknown **);
        pCreateWriter_t fnW = (pCreateWriter_t)(void *)GetProcAddress(xl, "CreateXmlWriter");
        pCreateWO_t fnWO = (pCreateWO_t)(void *)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
        if (fnW && fnWO) {
            IUnknown *real_wo = NULL;
            void *writer = NULL;
            if (fnWO((IUnknown *)stm, NULL, 65001, &real_wo) == S_OK && real_wo &&
                fnW(&kIID_IXmlWriter, &writer, NULL) == S_OK && writer) {
                IUnknown_AddRef(real_wo);
                ULONG before = IUnknown_Release(real_wo);
                ForeignXmlWrap wwrap = { g_fxw_vtbl, 1, NULL, real_wo, stm };
                typedef HRESULT (WINAPI *pSetOutput_t)(void *, IUnknown *);
                HRESULT hr = ((pSetOutput_t)(*(void ***)writer)[3])(writer, (IUnknown *)&wwrap);
                IUnknown_AddRef(real_wo);
                ULONG after = IUnknown_Release(real_wo);
                CHECK(hr == S_OK && after == before, "P1-5 SetOutput leaked live XmlWriterOutputObj ref: hr=0x%08lx before=%lu after=%lu",
                      (unsigned long)hr, (unsigned long)before, (unsigned long)after);
                ((pSetOutput_t)(*(void ***)writer)[3])(writer, NULL);
            }
            if (writer) IUnknown_Release((IUnknown *)writer);
            if (real_wo) IUnknown_Release(real_wo);
        }
    }
    if (reader) IUnknown_Release((IUnknown *)reader);
    if (real_ri) IUnknown_Release(real_ri);
    if (stm) IStream_Release(stm);
}

/* ================================================================== 9. P1-6 Probing + CoRegisterClassObject WH_CBT unwind */

static const GUID kCLSID_UnwindTest = { 0x71A25001, 0x1440, 0x4B25, { 0x99,0x11,0x22,0x33,0x44,0x55,0x66,0x77 } };
static volatile LONG g_reg_cf_refs = 1;
static HRESULT STDMETHODCALLTYPE rcf_qi(IClassFactory *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { InterlockedIncrement(&g_reg_cf_refs); *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rcf_ar(IClassFactory *t) { (void)t; return (ULONG)InterlockedIncrement(&g_reg_cf_refs); }
static ULONG STDMETHODCALLTYPE rcf_rl(IClassFactory *t) { (void)t; return (ULONG)InterlockedDecrement(&g_reg_cf_refs); }
static IClassFactoryVtbl g_rcf_vtbl = { rcf_qi, rcf_ar, rcf_rl, cf_create, cf_lock };
static IClassFactory g_rcf = { &g_rcf_vtbl };

static jmp_buf g_cbt_jmp;
static volatile LONG g_cbt_fired = 0;
static HHOOK g_cbt_hook = NULL;
static LRESULT CALLBACK cbt_unwind_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && wp) {
        WCHAR cls[64] = { 0 };
        GetClassNameW((HWND)wp, cls, 64);
        if (wcscmp(cls, L"OleMainThreadWndClass") == 0) {
            InterlockedIncrement(&g_cbt_fired);
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}
static LONG CALLBACK cbt_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        longjmp(g_cbt_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI cbt_unwind_thread(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, cbt_veh);
    g_cbt_hook = SetWindowsHookExW(WH_CBT, cbt_unwind_proc, NULL, GetCurrentThreadId());
    DWORD cookie = 0xDEADu;
    g_reg_cf_refs = 1;
    g_cbt_fired = 0;
    if (setjmp(g_cbt_jmp) == 0) {
        CoRegisterClassObject(&kCLSID_UnwindTest, (IUnknown *)&g_rcf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    }
    if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
    if (veh) RemoveVectoredExceptionHandler(veh);
    CHECK(g_cbt_fired == 1, "P1-6 WH_CBT did not fire (fired=%ld)", (long)g_cbt_fired);
    CHECK(cookie == 0, "P1-6 cookie should be 0 on WH_CBT unwind (got %lu)", (unsigned long)cookie);
    CHECK(g_reg_cf_refs == 1, "P1-6 CoRegisterClassObject leaked factory ref on WH_CBT unwind (refs=%ld)", (long)g_reg_cf_refs);
    void *got = NULL;
    HRESULT ghr = CoGetClassObject(&kCLSID_UnwindTest, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, &got);
    CHECK(ghr == REGDB_E_CLASSNOTREG && got == NULL, "P1-6 class remained registered after WH_CBT unwind: hr=0x%08lx", (unsigned long)ghr);
    if (got) IUnknown_Release((IUnknown *)got);
    CoUninitialize();
    return 0;
}

static void test_p16_probing_and_reg(void)
{
    void *out = NULL;
    CHECK(CoGetObjectContext(&IID_IUnknown, (void **)g_noaccess) == E_POINTER, "P1-6 CoGetObjectContext unwritable out");
    CHECK(CoGetObjectContext((const GUID *)g_noaccess, &out) == E_POINTER, "P1-6 CoGetObjectContext unreadable iid");
    CHECK(CoGetContextToken((ULONG_PTR *)g_noaccess) == E_POINTER, "P1-6 CoGetContextToken unwritable token");
    CHECK(CoGetObject(L"new:{00000000-0000-0000-0000-000000000000}", NULL, &IID_IUnknown, (void **)g_noaccess) == E_POINTER, "P1-6 CoGetObject unwritable out");

    HANDLE t = CreateThread(NULL, 0, cbt_unwind_thread, NULL, 0, NULL);
    CHECK(t != NULL && WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "P1-6 cbt_unwind_thread timeout");
    if (t) CloseHandle(t);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_cowait();
    test_uia_pin();
    test_winrt_coretext_pin();
    test_opc_pin();
    test_bindctx_pin();
    test_create_disp_typeinfo();
    test_xmllite_setinput_leak();
    test_p16_probing_and_reg();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_fails) {
        printf("TEST_H25_COM_P0_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H25_COM_P0_1440 OK\n");
    return 0;
}
