/*
 * Focused dual-arch regression test for Hunt 59/60/64 P3 fixes:
 *   1. src/winrt_audiostate.cpp: O(1) swap-and-pop callback unregistration & rollback
 *   2. src/user32_window.cpp + src/xwindow.cpp: IsWinEventHookInstalled empty 0-spill fast path & slow path
 *   3. src/user32_window.cpp: create_window on_create at_end=true on DeleteFiber mid-WM_CREATE
 *   4. src/comsvcs.cpp: ServiceActivityObj::async_worker at_end=true cleanup on TerminateThread (cBusyThreads + COM ref)
 *   5. src/ieframe_webbrowser.cpp: WebBrowserImpl::Refresh nav_undo at_end=true on TerminateThread
 *   6. src/directml.cpp: stack RawBind[8] fast path, >8 dynamic fallback, BindDropState & DispatchState freelists
 *   7. src/ws2_32_afd.cpp: probe_guard::~probe_guard TerminateThread / last-ref close cleanup
 *   8. src/hbroker.cpp + src/process.cpp: TT_VM_CREATE_THREAD atomic hide_dbg & zero handle-slot ABA/leak
 *   9. src/hid.cpp: hid_stop_writer / tt_hid_release TerminateThread-safe teardown around pthread_join
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <ole2.h>
#include <olectl.h>
#include <exdisp.h>
#include <docobj.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ==================================================================
 *  1. winrt_audiostate.cpp: O(1) swap-and-pop regs_
 * ================================================================== */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *RegisterCallback)(void *, void *, void *, LONGLONG *);
    void    (WINAPI *UnregisterCallback)(void *, LONGLONG);
    int     (WINAPI *GetSoundLevel)(void *);
} AudioStateMonitorVtbl;

static void WINAPI dummy_audio_cb(void *m, void *ctx) { (void)m; (void)ctx; }

static void test_winrt_audiostate(void)
{
    HMODULE mod = LoadLibraryA("windows.media.mediacontrol.dll");
    CHECK(mod != NULL, "LoadLibrary(windows.media.mediacontrol.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create)(void **);
    pfn_create fn = (pfn_create)(void *)GetProcAddress(mod, "CreateRenderAudioStateMonitor");
    CHECK(fn != NULL, "GetProcAddress(CreateRenderAudioStateMonitor)");
    if (!fn) return;

    void *mon = NULL;
    HRESULT hr = fn(&mon);
    CHECK(hr == S_OK && mon != NULL, "CreateRenderAudioStateMonitor hr=0x%08lx", (unsigned long)hr);
    if (!mon) return;
    const AudioStateMonitorVtbl *vt = *(const AudioStateMonitorVtbl **)mon;
    CHECK(vt->GetSoundLevel(mon) == 2, "GetSoundLevel == FULL(2)");

    LONGLONG ids[5] = { 0 };
    for (int i = 0; i < 5; i++) {
        hr = vt->RegisterCallback(mon, (void *)dummy_audio_cb, (void *)(uintptr_t)(i + 1), &ids[i]);
        CHECK(hr == S_OK && ids[i] == (LONGLONG)(i + 1), "RegisterCallback[%d] hr=0x%08lx id=%lld",
              i, (unsigned long)hr, (long long)ids[i]);
    }
    CHECK(vt->RegisterCallback(mon, (void *)dummy_audio_cb, NULL, NULL) == E_POINTER,
          "RegisterCallback(NULL out) -> E_POINTER");
    LONGLONG tmp = 99;
    CHECK(vt->RegisterCallback(mon, NULL, NULL, &tmp) == E_INVALIDARG && tmp == 0,
          "RegisterCallback(NULL cb) -> E_INVALIDARG");

    /* Unregister middle, first, last, then remaining (exercises swap-and-pop at every position) */
    vt->UnregisterCallback(mon, ids[2]);
    vt->UnregisterCallback(mon, ids[0]);
    vt->UnregisterCallback(mon, ids[4]);
    vt->UnregisterCallback(mon, ids[1]);
    vt->UnregisterCallback(mon, ids[3]);
    vt->UnregisterCallback(mon, 999); /* missing id: safe no-op */

    LONGLONG id6 = 0;
    hr = vt->RegisterCallback(mon, (void *)dummy_audio_cb, NULL, &id6);
    CHECK(hr == S_OK && id6 == 6, "RegisterCallback after swap-pop id=%lld", (long long)id6);
    vt->UnregisterCallback(mon, id6);
    vt->Release(mon);
}

/* ==================================================================
 *  2. user32_window.cpp: IsWinEventHookInstalled fast & slow paths
 * ================================================================== */
static void CALLBACK dummy_winevent_cb(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD t)
{
    (void)h; (void)ev; (void)hwnd; (void)obj; (void)child; (void)tid; (void)t;
}

static void test_is_winevent_hook_installed(void)
{
    typedef BOOL (WINAPI *pfn_is_installed)(DWORD);
    pfn_is_installed fn = (pfn_is_installed)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "IsWinEventHookInstalled");
    CHECK(fn != NULL, "GetProcAddress(IsWinEventHookInstalled)");
    if (!fn) return;

    CHECK(fn(EVENT_OBJECT_CREATE) == FALSE, "IsWinEventHookInstalled empty -> FALSE");
    CHECK(fn(EVENT_SYSTEM_FOREGROUND) == FALSE, "IsWinEventHookInstalled(FOREGROUND) empty -> FALSE");

    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_CREATE, NULL, dummy_winevent_cb,
                                       GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    CHECK(hk != NULL, "SetWinEventHook");
    if (hk) {
        CHECK(fn(EVENT_OBJECT_CREATE) == TRUE, "IsWinEventHookInstalled active -> TRUE");
        CHECK(fn(EVENT_SYSTEM_FOREGROUND) == FALSE, "IsWinEventHookInstalled out-of-range -> FALSE");
        CHECK(UnhookWinEvent(hk) == TRUE, "UnhookWinEvent");
        CHECK(fn(EVENT_OBJECT_CREATE) == FALSE, "IsWinEventHookInstalled after unhook -> FALSE");
    }
}

/* ==================================================================
 *  3. user32_window.cpp: create_window on_create at_end=true on DeleteFiber
 * ================================================================== */
static void *g_main_fiber = NULL;
static HWND  g_fiber_hwnd = NULL;

static LRESULT CALLBACK fiber_create_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CREATE) {
        g_fiber_hwnd = hwnd;
        SwitchToFiber(g_main_fiber);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void WINAPI create_window_fiber_proc(void *param)
{
    const WCHAR *cls = (const WCHAR *)param;
    CreateWindowExW(0, cls, L"fiber-win", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SwitchToFiber(g_main_fiber);
}

static void test_create_window_delete_fiber(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = fiber_create_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H59P3FiberCreateCls";
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW");
    if (!a) return;

    g_main_fiber = ConvertThreadToFiber(NULL);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiber");
    if (!g_main_fiber) return;

    g_fiber_hwnd = NULL;
    void *wf = CreateFiber(0, create_window_fiber_proc, (void *)wc.lpszClassName);
    CHECK(wf != NULL, "CreateFiber");
    if (wf) {
        SwitchToFiber(wf);
        CHECK(g_fiber_hwnd != NULL && IsWindow(g_fiber_hwnd), "fiber reached WM_CREATE hwnd=%p", (void *)g_fiber_hwnd);
        /* Delete worker fiber mid-WM_CREATE: runs on_create with at_end=true (clears in_create). */
        DeleteFiber(wf);
        CHECK(IsWindow(g_fiber_hwnd), "window still valid before explicit DestroyWindow");
        CHECK(DestroyWindow(g_fiber_hwnd) == TRUE, "DestroyWindow after DeleteFiber mid-WM_CREATE");
        CHECK(!IsWindow(g_fiber_hwnd), "window destroyed cleanly");
    }
    CHECK(ConvertFiberToThread() == TRUE, "ConvertFiberToThread");
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ==================================================================
 *  4. comsvcs.cpp: async_worker at_end=true cleanup on TerminateThread
 * ================================================================== */
static const GUID kIID_IUnknown_c       = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_CServiceConfig = { 0xECABB0C8, 0x7F19, 0x11D2, { 0x97,0x8E,0x00,0x00,0xF8,0x75,0x7E,0x2A } };
static const GUID kIID_IServiceActivity = { 0x67532E0C, 0x9E2F, 0x4450, { 0xA3,0x54,0x03,0x56,0x33,0x94,0x4E,0x17 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnCall)(void *);
} IServiceCallVtbl_c;

typedef struct {
    const IServiceCallVtbl_c *vtbl;
    LONG refs;
    HANDLE ev_entered;
    HANDLE ev_block;
    HANDLE ev_done;
    HANDLE worker_thread;
    int block_forever;
} MockServiceCall;

static HRESULT WINAPI msc_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (iid && memcmp(iid, &kIID_IUnknown_c, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((MockServiceCall *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msc_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockServiceCall *)s)->refs); }
static ULONG WINAPI msc_release(void *s) { return (ULONG)InterlockedDecrement(&((MockServiceCall *)s)->refs); }
static HRESULT WINAPI msc_oncall(void *s)
{
    MockServiceCall *c = (MockServiceCall *)s;
    if (c->block_forever) {
        HANDLE dup = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &dup,
                        THREAD_ALL_ACCESS, FALSE, 0);
        c->worker_thread = dup;
        SetEvent(c->ev_entered);
        WaitForSingleObject(c->ev_block, INFINITE);
    } else {
        if (c->ev_done) SetEvent(c->ev_done);
    }
    return S_OK;
}
static const IServiceCallVtbl_c g_msc_vtbl = { msc_qi, msc_addref, msc_release, msc_oncall };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SynchronousCall)(void *, void *);
    HRESULT (WINAPI *AsynchronousCall)(void *, void *);
    HRESULT (WINAPI *BindToCurrentThread)(void *);
    HRESULT (WINAPI *UnbindFromThread)(void *);
} IServiceActivityVtbl_c;

typedef struct {
    DWORD cMaxThreads, cMinThreads, cThreads, cIdleThreads, cQueuedItems, cBusyThreads;
} MTAMetrics_c;

static void test_comsvcs_async_terminate(void)
{
    HMODULE mod = LoadLibraryA("comsvcs.dll");
    CHECK(mod != NULL, "LoadLibrary(comsvcs.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create_act)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_metrics)(MTAMetrics_c *);
    pfn_create_act fn_act = (pfn_create_act)(void *)GetProcAddress(mod, "CoCreateActivity");
    pfn_metrics fn_met = (pfn_metrics)(void *)GetProcAddress(mod, "GetMTAThreadPoolMetrics");
    CHECK(fn_act && fn_met, "comsvcs exports");
    if (!fn_act || !fn_met) return;

    void *cfg = NULL, *act = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnknown_c, &cfg);
    CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance(CServiceConfig) hr=0x%08lx", (unsigned long)hr);
    if (!cfg) return;
    hr = fn_act(cfg, &kIID_IServiceActivity, &act);
    ((ULONG (WINAPI *)(void *))(*(void ***)cfg)[2])(cfg);
    CHECK(hr == S_OK && act != NULL, "CoCreateActivity hr=0x%08lx", (unsigned long)hr);
    if (!act) return;

    const IServiceActivityVtbl_c *av = *(const IServiceActivityVtbl_c **)act;
    MockServiceCall call1 = {
        &g_msc_vtbl, 1,
        CreateEventA(NULL, TRUE, FALSE, NULL),
        CreateEventA(NULL, TRUE, FALSE, NULL),
        NULL, NULL, 1
    };
    hr = av->AsynchronousCall(act, &call1);
    CHECK(hr == S_OK, "AsynchronousCall(call1) hr=0x%08lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(call1.ev_entered, 5000) == WAIT_OBJECT_0, "call1 entered OnCall");

    MTAMetrics_c m;
    memset(&m, 0, sizeof m);
    CHECK(fn_met(&m) == S_OK && m.cBusyThreads >= 1, "cBusyThreads while active = %lu", (unsigned long)m.cBusyThreads);

    CHECK(call1.worker_thread != NULL, "captured worker thread handle");
    if (call1.worker_thread) {
        typedef NTSTATUS (NTAPI *pfn_NtTerminateThread)(HANDLE, NTSTATUS);
        pfn_NtTerminateThread fn_ntterm = (pfn_NtTerminateThread)(void *)GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtTerminateThread");
        CHECK(fn_ntterm != NULL, "GetProcAddress(NtTerminateThread)");
        if (fn_ntterm) {
            NTSTATUS tst = fn_ntterm(call1.worker_thread, 0x1234);
            CHECK(tst == 0, "NtTerminateThread(async_worker) st=0x%08lx", (unsigned long)tst);
            CHECK(WaitForSingleObject(call1.worker_thread, 5000) == WAIT_OBJECT_0, "worker terminated");
        }
        CloseHandle(call1.worker_thread);
    }

    memset(&m, 0, sizeof m);
    CHECK(fn_met(&m) == S_OK && m.cBusyThreads == 0, "cBusyThreads back to 0 after TerminateThread (got %lu)",
          (unsigned long)m.cBusyThreads);

    /* Second async call drains retired AsyncWorkItem and releases call1's COM ref */
    MockServiceCall call2 = {
        &g_msc_vtbl, 1, NULL, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0
    };
    hr = av->AsynchronousCall(act, &call2);
    CHECK(hr == S_OK, "AsynchronousCall(call2) hr=0x%08lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(call2.ev_done, 5000) == WAIT_OBJECT_0, "call2 completed");
    /* Wait briefly for call2's worker to finish releasing refs */
    for (int i = 0; i < 100 && InterlockedCompareExchange(&call2.refs, 0, 0) > 1; i++) Sleep(5);
    CHECK(InterlockedCompareExchange(&call1.refs, 0, 0) == 1,
          "call1 refcount drained back to 1 (got %ld)", (long)call1.refs);
    CHECK(InterlockedCompareExchange(&call2.refs, 0, 0) == 1,
          "call2 refcount back to 1 (got %ld)", (long)call2.refs);

    CloseHandle(call1.ev_entered);
    CloseHandle(call1.ev_block);
    CloseHandle(call2.ev_done);
    av->Release(act);
}

/* ==================================================================
 *  5. ieframe_webbrowser.cpp: Refresh nav_undo at_end=true on TerminateThread
 * ================================================================== */
static const GUID kCLSID_WebBrowser_c   = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kIID_IWebBrowser2_c   = { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a,0x3e,0x00,0xc0,0x4f,0xc9,0xe2,0x6e } };
static const GUID kIID_IOleObject_c     = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite_c = { 0x00000118, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleCmdTarget_c  = { 0xb722bccb, 0x4e68, 0x101b, { 0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70 } };

typedef struct MockWbSite MockWbSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *QueryStatus)(void *, const GUID *, ULONG, void *, void *);
    HRESULT (WINAPI *Exec)(void *, const GUID *, DWORD, DWORD, VARIANT *, VARIANT *);
} MockCmdVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SaveObject)(void *);
    HRESULT (WINAPI *GetMoniker)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetContainer)(void *, void **);
    HRESULT (WINAPI *ShowObject)(void *);
    HRESULT (WINAPI *OnShowWindow)(void *, BOOL);
    HRESULT (WINAPI *RequestNewObjectLayout)(void *);
} MockSiteVtbl;

struct MockWbSite {
    const MockSiteVtbl *site_vtbl;
    const MockCmdVtbl  *cmd_vtbl;
    LONG refs;
    HANDLE ev_exec;
    HANDLE ev_block;
};

static MockWbSite *site_from_cmd(void *p) { return (MockWbSite *)((char *)p - offsetof(MockWbSite, cmd_vtbl)); }

static HRESULT WINAPI wb_site_qi(void *s, const GUID *iid, void **out)
{
    MockWbSite *st = (MockWbSite *)s;
    if (!out || !iid) return E_POINTER;
    if (memcmp(iid, &kIID_IUnknown_c, sizeof(GUID)) == 0 || memcmp(iid, &kIID_IOleClientSite_c, sizeof(GUID)) == 0) {
        InterlockedIncrement(&st->refs);
        *out = &st->site_vtbl;
        return S_OK;
    }
    if (memcmp(iid, &kIID_IOleCmdTarget_c, sizeof(GUID)) == 0) {
        InterlockedIncrement(&st->refs);
        *out = &st->cmd_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wb_site_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockWbSite *)s)->refs); }
static ULONG WINAPI wb_site_release(void *s) { return (ULONG)InterlockedDecrement(&((MockWbSite *)s)->refs); }
static HRESULT WINAPI wb_site_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI wb_site_get_container(void *s, void **p)
{
    if (!p) return E_POINTER;
    InterlockedIncrement(&((MockWbSite *)s)->refs);
    *p = s;
    return S_OK;
}
static HRESULT WINAPI wb_site_stub3(void *s, DWORD a, DWORD b, void **p) { (void)s; (void)a; (void)b; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wb_site_show(void *s, BOOL b) { (void)s; (void)b; return S_OK; }

static HRESULT WINAPI wb_cmd_qi(void *s, const GUID *iid, void **out) { return wb_site_qi(site_from_cmd(s), iid, out); }
static ULONG   WINAPI wb_cmd_addref(void *s) { return wb_site_addref(site_from_cmd(s)); }
static ULONG   WINAPI wb_cmd_release(void *s) { return wb_site_release(site_from_cmd(s)); }
static HRESULT WINAPI wb_cmd_qstatus(void *s, const GUID *g, ULONG c, void *cmds, void *txt)
{ (void)s; (void)g; (void)c; (void)cmds; (void)txt; return E_NOTIMPL; }
static HRESULT WINAPI wb_cmd_exec(void *s, const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out)
{
    MockWbSite *st = site_from_cmd(s);
    (void)g; (void)opt; (void)in; (void)out;
    if (id == 2300) {
        SetEvent(st->ev_exec);
        WaitForSingleObject(st->ev_block, INFINITE);
    }
    return S_OK;
}

static const MockSiteVtbl g_wb_site_vtbl = {
    wb_site_qi, wb_site_addref, wb_site_release,
    wb_site_stub, wb_site_stub3, wb_site_get_container, wb_site_stub, wb_site_show, wb_site_stub
};
static const MockCmdVtbl g_wb_cmd_vtbl = {
    wb_cmd_qi, wb_cmd_addref, wb_cmd_release, wb_cmd_qstatus, wb_cmd_exec
};

static DWORD WINAPI wb_refresh_thread(void *param)
{
    IWebBrowser2 *wb = (IWebBrowser2 *)param;
    IWebBrowser2_Refresh(wb);
    return 0;
}

static void test_ieframe_refresh_terminate(void)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser_c, NULL, CLSCTX_INPROC_SERVER, &kIID_IWebBrowser2_c, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!wb) return;

    IOleObject *ole = NULL;
    hr = IWebBrowser2_QueryInterface(wb, &kIID_IOleObject_c, (void **)&ole);
    CHECK(hr == S_OK && ole != NULL, "QI(IOleObject) hr=0x%08lx", (unsigned long)hr);
    if (!ole) { IWebBrowser2_Release(wb); return; }

    MockWbSite site = {
        &g_wb_site_vtbl, &g_wb_cmd_vtbl, 1,
        CreateEventA(NULL, TRUE, FALSE, NULL),
        CreateEventA(NULL, TRUE, FALSE, NULL)
    };
    hr = IOleObject_SetClientSite(ole, (IOleClientSite *)&site);
    CHECK(hr == S_OK, "SetClientSite hr=0x%08lx", (unsigned long)hr);

    HANDLE th = CreateThread(NULL, 0, wb_refresh_thread, wb, 0, NULL);
    CHECK(th != NULL, "CreateThread(wb_refresh_thread)");
    if (th) {
        CHECK(WaitForSingleObject(site.ev_exec, 5000) == WAIT_OBJECT_0, "Refresh reached IOleCommandTarget::Exec");
        CHECK(TerminateThread(th, 0x5678) == TRUE, "TerminateThread(wb_refresh_thread)");
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "wb_refresh_thread exited");
        CloseHandle(th);
    }

    /* Detach site: if nav_pending_ stayed stuck TRUE, Stop() would return S_OK instead of E_UNEXPECTED */
    IOleObject_SetClientSite(ole, NULL);
    hr = IWebBrowser2_Stop(wb);
    CHECK(hr == E_UNEXPECTED, "WebBrowser::Stop after Refresh TerminateThread -> E_UNEXPECTED (got 0x%08lx)", (unsigned long)hr);

    CloseHandle(site.ev_exec);
    CloseHandle(site.ev_block);
    IOleObject_Release(ole);
    IWebBrowser2_Release(wb);
}

/* ==================================================================
 *  6. directml.cpp: stack RawBind[8], >8 fallback, BindDropState & DispatchState pools
 * ================================================================== */
static const GUID kIID_ID3D12Device_dml        = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const GUID kIID_IDMLDevice_dml          = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9,0x8c,0xae,0x5e,0x7c,0x2a,0x57,0x3f } };
static const GUID kIID_IDMLOperator_dml        = { 0x26caae7a, 0x3081, 0x4633, { 0x95,0x81,0x22,0x6f,0xbe,0x57,0x69,0x4d } };
static const GUID kIID_IDMLCompiledOp_dml      = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92,0xd8,0xda,0x3a,0x65,0x0a,0xfe,0xa4 } };
static const GUID kIID_IDMLBindingTable_dml    = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab,0x00,0x11,0x68,0xf2,0xfc,0x3c,0xfc } };
static const GUID kIID_IDMLCommandRecorder_dml = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf,0xf4,0x5d,0x2b,0xa1,0x0f,0xb4,0x53 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} DmlMockUnkVtbl;

typedef struct {
    const DmlMockUnkVtbl *vtbl;
    LONG refs;
} DmlMockDev;

static HRESULT WINAPI dml_dev_qi(void *s, const GUID *iid, void **out)
{
    if (!out || !iid) return E_POINTER;
    if (memcmp(iid, &kIID_ID3D12Device_dml, sizeof(GUID)) == 0 || memcmp(iid, &kIID_IUnknown_c, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((DmlMockDev *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dml_dev_addref(void *s) { return (ULONG)InterlockedIncrement(&((DmlMockDev *)s)->refs); }
static ULONG WINAPI dml_dev_release(void *s) { return (ULONG)InterlockedDecrement(&((DmlMockDev *)s)->refs); }
static const DmlMockUnkVtbl g_dml_dev_vtbl = { dml_dev_qi, dml_dev_addref, dml_dev_release };

typedef struct { SIZE_T Begin, End; } D12Range_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *slot3)(void *);
    void   *(WINAPI *slot4)(void *);
    void   *(WINAPI *slot5)(void *);
    void   *(WINAPI *slot6)(void *);
    void   *(WINAPI *slot7)(void *);
    HRESULT (WINAPI *Map)(void *, UINT, const D12Range_c *, void **);
    void    (WINAPI *Unmap)(void *, UINT, const D12Range_c *);
} DmlMockResVtbl;

typedef struct {
    const DmlMockResVtbl *vtbl;
    LONG refs;
    float data[4];
} DmlMockRes;

static HRESULT WINAPI dml_res_qi(void *s, const GUID *iid, void **out)
{
    if (!out || !iid) return E_POINTER;
    if (memcmp(iid, &kIID_IUnknown_c, sizeof(GUID)) == 0) { InterlockedIncrement(&((DmlMockRes *)s)->refs); *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dml_res_addref(void *s) { return (ULONG)InterlockedIncrement(&((DmlMockRes *)s)->refs); }
static ULONG WINAPI dml_res_release(void *s) { return (ULONG)InterlockedDecrement(&((DmlMockRes *)s)->refs); }
static void *WINAPI dml_res_dummy(void *s) { (void)s; return NULL; }
static HRESULT WINAPI dml_res_map(void *s, UINT sub, const D12Range_c *r, void **out)
{
    (void)sub; (void)r;
    if (!out) return E_POINTER;
    *out = ((DmlMockRes *)s)->data;
    return S_OK;
}
static void WINAPI dml_res_unmap(void *s, UINT sub, const D12Range_c *r) { (void)s; (void)sub; (void)r; }
static const DmlMockResVtbl g_dml_res_vtbl = {
    dml_res_qi, dml_res_addref, dml_res_release,
    dml_res_dummy, dml_res_dummy, dml_res_dummy, dml_res_dummy, dml_res_dummy,
    dml_res_map, dml_res_unmap
};

typedef struct { UINT32 DataType, Flags, DimensionCount; const UINT32 *Sizes, *Strides; UINT64 TotalSize; UINT32 Align; } DmlBufTensor_c;
typedef struct { UINT32 Type; const void *Desc; } DmlTensor_c;
typedef struct { UINT32 Type; const void *Desc; } DmlOp_c;
typedef struct { const DmlTensor_c *In, *Out; const void *ScaleBias; } DmlIdOp_c;
typedef struct { void *Buffer; UINT64 Offset, SizeInBytes; } DmlBufBind_c;
typedef struct { UINT32 Type; const void *Desc; } DmlBindDesc_c;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DmlOp_c *, const GUID *, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, UINT32, const GUID *, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, UINT32, void *const *, const GUID *, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, const GUID *, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const void *, const GUID *, void **);
} DmlDevVtbl_c;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *BindInputs)(void *, UINT32, const DmlBindDesc_c *);
    void    (WINAPI *BindOutputs)(void *, UINT32, const DmlBindDesc_c *);
    void    (WINAPI *BindTemporaryResource)(void *, const DmlBindDesc_c *);
    void    (WINAPI *BindPersistentResource)(void *, const DmlBindDesc_c *);
    HRESULT (WINAPI *Reset)(void *, const void *);
} DmlBtVtbl_c;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPrivateData)(void *, const GUID *, UINT32 *, void *);
    HRESULT (WINAPI *SetPrivateData)(void *, const GUID *, UINT32, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(void *, const GUID *, const void *);
    HRESULT (WINAPI *SetName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(void *, const GUID *, void **);
    void    (WINAPI *RecordDispatch)(void *, void *, void *, void *);
} DmlRecVtbl_c;

static void test_directml_pools_and_stack_raw(void)
{
    HMODULE mod = LoadLibraryA("DirectML.dll");
    CHECK(mod != NULL, "LoadLibrary(DirectML.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_create)(void *, UINT32, const GUID *, void **);
    pfn_create fn = (pfn_create)(void *)GetProcAddress(mod, "DMLCreateDevice");
    CHECK(fn != NULL, "GetProcAddress(DMLCreateDevice)");
    if (!fn) return;

    DmlMockDev d12 = { &g_dml_dev_vtbl, 1 };
    DmlMockDev cmd_list = { &g_dml_dev_vtbl, 1 };
    void *dev = NULL;
    HRESULT hr = fn(&d12, 0, &kIID_IDMLDevice_dml, &dev);
    CHECK(hr == S_OK && dev != NULL, "DMLCreateDevice hr=0x%08lx", (unsigned long)hr);
    if (!dev) return;
    const DmlDevVtbl_c *dv = *(const DmlDevVtbl_c **)dev;

    UINT32 sizes[4] = { 1, 1, 1, 4 };
    DmlBufTensor_c bt_d = { 1 /* FLOAT32 */, 0, 4, sizes, NULL, 16, 0 };
    DmlTensor_c td = { 1 /* BUFFER */, &bt_d };
    DmlIdOp_c id_op = { &td, &td, NULL };
    DmlOp_c op_d = { 1 /* IDENTITY */, &id_op };

    void *op = NULL, *co = NULL, *bt = NULL, *rec = NULL;
    CHECK(dv->CreateOperator(dev, &op_d, &kIID_IDMLOperator_dml, &op) == S_OK && op, "CreateOperator");
    if (op) {
        CHECK(dv->CompileOperator(dev, op, 0, &kIID_IDMLCompiledOp_dml, &co) == S_OK && co, "CompileOperator");
        ((ULONG (WINAPI *)(void *))(*(void ***)op)[2])(op);
    }
    CHECK(dv->CreateBindingTable(dev, NULL, &kIID_IDMLBindingTable_dml, &bt) == S_OK && bt, "CreateBindingTable");
    CHECK(dv->CreateCommandRecorder(dev, &kIID_IDMLCommandRecorder_dml, &rec) == S_OK && rec, "CreateCommandRecorder");

    if (co && bt && rec) {
        const DmlBtVtbl_c *btv = *(const DmlBtVtbl_c **)bt;
        const DmlRecVtbl_c *rv = *(const DmlRecVtbl_c **)rec;
        DmlMockRes in_res = { &g_dml_res_vtbl, 1, { 1.5f, -2.5f, 3.25f, 4.75f } };
        DmlMockRes out_res = { &g_dml_res_vtbl, 1, { 0.0f, 0.0f, 0.0f, 0.0f } };

        /* Test <=8 stack RawBind fast path + BindDropState pool reuse */
        DmlBufBind_c bb_in = { &in_res, 0, sizeof(in_res.data) };
        DmlBufBind_c bb_out = { &out_res, 0, sizeof(out_res.data) };
        DmlBindDesc_c bd4[4];
        for (int i = 0; i < 4; i++) { bd4[i].Type = 1; bd4[i].Desc = &bb_in; }
        for (int k = 0; k < 24; k++) btv->BindInputs(bt, 4, bd4);

        /* Test >8 dynamic RawBind heap fallback (12 bindings, no artificial limit) */
        DmlBindDesc_c bd12[12];
        for (int i = 0; i < 12; i++) { bd12[i].Type = 1; bd12[i].Desc = &bb_in; }
        for (int k = 0; k < 4; k++) btv->BindInputs(bt, 12, bd12);

        /* Test BindTemporaryResource / BindPersistentResource / Reset */
        DmlBindDesc_c single = { 1, &bb_in };
        btv->BindTemporaryResource(bt, &single);
        btv->BindPersistentResource(bt, &single);
        CHECK(btv->Reset(bt, NULL) == S_OK, "BindingTable::Reset");
        CHECK(in_res.refs == 1, "in_res refs after Reset == 1 (got %ld)", (long)in_res.refs);

        /* Bind 1 input + 1 output and run RecordDispatch 24x (exercises DispatchState pool reuse) */
        DmlBindDesc_c b_in = { 1, &bb_in }, b_out = { 1, &bb_out };
        btv->BindInputs(bt, 1, &b_in);
        btv->BindOutputs(bt, 1, &b_out);
        int all_match = 1;
        for (int k = 0; k < 24; k++) {
            in_res.data[0] = (float)(k + 1) * 0.5f;
            memset(out_res.data, 0, sizeof out_res.data);
            rv->RecordDispatch(rec, &cmd_list, co, bt);
            if (fabsf(out_res.data[0] - in_res.data[0]) > 1e-6f ||
                fabsf(out_res.data[1] - (-2.5f)) > 1e-6f ||
                fabsf(out_res.data[2] - 3.25f) > 1e-6f ||
                fabsf(out_res.data[3] - 4.75f) > 1e-6f) {
                all_match = 0;
                break;
            }
        }
        CHECK(all_match, "DirectML RecordDispatch x24 CPU identity output exact");
        CHECK(btv->Reset(bt, NULL) == S_OK, "BindingTable::Reset final");
        CHECK(in_res.refs == 1 && out_res.refs == 1, "DirectML mock res refs clean (%ld, %ld)",
              (long)in_res.refs, (long)out_res.refs);
    }
    if (rec) ((ULONG (WINAPI *)(void *))(*(void ***)rec)[2])(rec);
    if (bt)  ((ULONG (WINAPI *)(void *))(*(void ***)bt)[2])(bt);
    if (co)  ((ULONG (WINAPI *)(void *))(*(void ***)co)[2])(co);
    dv->Release(dev);
    CHECK(d12.refs == 1, "DmlMockDev refs clean (%ld)", (long)d12.refs);
}

/* ==================================================================
 *  7. ws2_32_afd.cpp: probe_guard::~probe_guard & last-ref / TerminateThread
 * ================================================================== */
#define AFD_IOCTL_POLL 0x00012024u
#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; struct { SOCKET s; int flags, status; } e[2]; } AfdPollP;
#pragma pack(pop)
#define AFD_PSIZE(n) ((ULONG)offsetof(AfdPollP, e[n]))

typedef NTSTATUS (NTAPI *pfn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

typedef struct {
    HANDLE afd;
    SOCKET s;
    HANDLE ev_go;
    pfn_NtDeviceIoControlFile pIoctl;
} AfdTermArg;

static DWORD WINAPI afd_poll_term_worker(void *p)
{
    AfdTermArg *a = (AfdTermArg *)p;
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    AfdPollP in, out;
    memset(&in, 0, sizeof in);
    in.timeout = -50000000LL; /* 5s relative */
    in.count = 1;
    in.e[0].s = a->s;
    in.e[0].flags = 1; /* POLL_READ */
    IO_STATUS_BLOCK io;
    memset(&io, 0, sizeof io);
    SetEvent(a->ev_go);
    for (int i = 0; i < 64; i++) {
        in.timeout = 0; /* immediate return: spins tightly through probe_guard::~probe_guard */
        a->pIoctl(a->afd, ev, NULL, NULL, &io, AFD_IOCTL_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    }
    in.timeout = -50000000LL;
    a->pIoctl(a->afd, ev, NULL, NULL, &io, AFD_IOCTL_POLL, &in, AFD_PSIZE(1), &out, AFD_PSIZE(1));
    WaitForSingleObject(ev, 5000);
    CloseHandle(ev);
    return 0;
}

static void test_afd_poll_cleanup(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtOpenFile pOpen = (pfn_NtOpenFile)(void *)GetProcAddress(nt, "NtOpenFile");
    pfn_NtDeviceIoControlFile pIoctl = (pfn_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pOpen && pIoctl, "ntdll AFD exports");
    if (!pOpen || !pIoctl) { WSACleanup(); return; }

    static const WCHAR afd_name[] = L"\\Device\\Afd\\Wepoll";
    UNICODE_STRING u = { (USHORT)(sizeof(afd_name) - 2), (USHORT)sizeof(afd_name), (WCHAR *)afd_name };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE afd = NULL;
    NTSTATUS st = pOpen(&afd, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(st == 0 && afd != NULL, "NtOpenFile(\\Device\\Afd\\Wepoll) st=0x%08lx", (unsigned long)st);
    if (!afd) { WSACleanup(); return; }

    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof sa;
    bind(l, (struct sockaddr *)&sa, sizeof sa);
    listen(l, 1);
    getsockname(l, (struct sockaddr *)&sa, &slen);
    SOCKET a = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(a, (struct sockaddr *)&sa, sizeof sa) == 0, "connect loopback");
    SOCKET b = accept(l, NULL, NULL);
    closesocket(l);
    CHECK(b != INVALID_SOCKET, "accept loopback");

    /* Repeated normal polls exercising non-last CAS ref drop + afd_probe_free under NoStop */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    AfdPollP in, out;
    memset(&in, 0, sizeof in);
    in.timeout = 0;
    in.count = 2;
    in.e[0].s = a; in.e[0].flags = 4; /* POLL_WRITE */
    in.e[1].s = b; in.e[1].flags = 4;
    int ok_polls = 0;
    for (int i = 0; i < 32; i++) {
        memset(&out, 0, sizeof out);
        st = pIoctl(afd, ev, NULL, NULL, &io, AFD_IOCTL_POLL, &in, AFD_PSIZE(2), &out, AFD_PSIZE(2));
        if (st == 0 && out.count == 2) ok_polls++;
    }
    CHECK(ok_polls == 32, "32x IOCTL_AFD_POLL succeeded (%d/32)", ok_polls);

    /* TerminateThread during active poll loop */
    AfdTermArg arg = { afd, a, CreateEventA(NULL, TRUE, FALSE, NULL), pIoctl };
    for (int i = 0; i < 4; i++) {
        ResetEvent(arg.ev_go);
        HANDLE th = CreateThread(NULL, 0, afd_poll_term_worker, &arg, 0, NULL);
        if (th) {
            WaitForSingleObject(arg.ev_go, 2000);
            Sleep(1);
            TerminateThread(th, 0x99);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "afd worker[%d] terminated cleanly", i);
            CloseHandle(th);
        }
    }
    /* Follow-up poll still works cleanly after terminations */
    memset(&out, 0, sizeof out);
    st = pIoctl(afd, ev, NULL, NULL, &io, AFD_IOCTL_POLL, &in, AFD_PSIZE(2), &out, AFD_PSIZE(2));
    CHECK(st == 0 && out.count == 2, "IOCTL_AFD_POLL after TerminateThread st=0x%08lx cnt=%lu",
          (unsigned long)st, (unsigned long)out.count);

    CloseHandle(arg.ev_go);
    CloseHandle(ev);
    closesocket(a);
    closesocket(b);
    CloseHandle(afd);
    WSACleanup();
}

/* ==================================================================
 *  8. hbroker.cpp + process.cpp: TT_VM_CREATE_THREAD hide_dbg + no handle leak/ABA
 * ================================================================== */
typedef NTSTATUS (NTAPI *pfn_NtCreateThreadEx)(
    HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef NTSTATUS (NTAPI *pfn_NtQueryInfoThread)(HANDLE, ULONG, void *, ULONG, ULONG *);

static void test_hbroker_remote_thread(const char *exe_path)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateThreadEx fn_ct = (pfn_NtCreateThreadEx)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    pfn_NtQueryInfoThread fn_qit = (pfn_NtQueryInfoThread)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    CHECK(fn_ct && fn_qit, "NtCreateThreadEx + NtQueryInformationThread");
    if (!fn_ct || !fn_qit) return;

    char ev_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\H59P3ChildQuit_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev_quit = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev_quit != NULL, "CreateEvent(child quit)");

    char cmd[MAX_PATH + 128];
    snprintf(cmd, sizeof cmd, "\"%s\" --child %s", exe_path, ev_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok == TRUE, "CreateProcessA(--child) err=%lu", (unsigned long)GetLastError());
    if (!ok) { CloseHandle(ev_quit); return; }

    /* Let child initialize and stabilize its handle count */
    Sleep(150);
    DWORD hc_before = 0, hc_after = 0;
    GetProcessHandleCount(pi.hProcess, &hc_before);

    void *exit_fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ExitThread");
    CHECK(exit_fn != NULL, "ExitThread addr");

    /* Create 6 remote threads with CREATE_SUSPENDED | HIDE_FROM_DEBUGGER: verify hide_dbg atomically set before resume & exit code exact */
    for (int i = 0; i < 6; i++) {
        HANDLE rth = NULL;
        NTSTATUS st = fn_ct(&rth, THREAD_ALL_ACCESS, NULL, pi.hProcess, exit_fn,
                            (void *)(uintptr_t)(40 + i),
                            0x1u /* CREATE_SUSPENDED */ | 0x4u /* THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER */,
                            0, 0, 0, NULL);
        CHECK(st == 0 && rth != NULL, "NtCreateThreadEx[%d] remote st=0x%08lx", i, (unsigned long)st);
        if (rth) {
            BOOLEAN hidden = FALSE;
            ULONG rl = 0;
            NTSTATUS qst = fn_qit(rth, 17 /* ThreadHideFromDebugger */, &hidden, sizeof hidden, &rl);
            CHECK(qst == 0 && hidden == TRUE, "remote thread[%d] hide_dbg qst=0x%08lx hidden=%u",
                  i, (unsigned long)qst, (unsigned)hidden);
            CHECK(ResumeThread(rth) == 1, "remote thread[%d] ResumeThread", i);
            CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0, "remote thread[%d] exited", i);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(rth, &ec) && ec == (DWORD)(40 + i),
                  "remote thread[%d] exit code=%lu", i, (unsigned long)ec);
            CloseHandle(rth);
        }
    }
    Sleep(50);
    GetProcessHandleCount(pi.hProcess, &hc_after);
    CHECK(hc_after <= hc_before + 1, "child handle count did not leak (before=%lu after=%lu)",
          (unsigned long)hc_before, (unsigned long)hc_after);

    SetEvent(ev_quit);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev_quit);
}

/* ==================================================================
 *  9. hid.cpp: hid_stop_writer / tt_hid_release TerminateThread teardown safety
 * ================================================================== */
typedef struct { DWORD cbSize; GUID InterfaceClassGuid; DWORD Flags; ULONG_PTR Reserved; } T_SP_DEV_IFACE_DATA;
typedef struct { DWORD cbSize; WCHAR DevicePath[512]; } T_SP_DEV_IFACE_DETAIL_W;

typedef struct {
    HANDLE dev;
    HANDLE ev_closing;
} HidCloseArg;

static DWORD WINAPI hid_close_worker(void *p)
{
    HidCloseArg *a = (HidCloseArg *)p;
    SetEvent(a->ev_closing);
    CloseHandle(a->dev);
    return 0;
}

static void test_hid_teardown_terminate(void)
{
    char hid_root[MAX_PATH] = { 0 };
    if (!GetEnvironmentVariableA("TITANIA_HID_ROOT", hid_root, sizeof hid_root) || !hid_root[0])
        return;

    HMODULE hhid = LoadLibraryA("hid.dll");
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    CHECK(hhid && hsetup, "LoadLibrary hid.dll + setupapi.dll");
    if (!hhid || !hsetup) return;

    typedef void (WINAPI *pGetHidGuid)(GUID *);
    typedef HANDLE (WINAPI *pGetClassDevs)(const GUID *, const WCHAR *, HWND, DWORD);
    typedef BOOL (WINAPI *pEnumIfaces)(HANDLE, void *, const GUID *, DWORD, T_SP_DEV_IFACE_DATA *);
    typedef BOOL (WINAPI *pGetDetail)(HANDLE, T_SP_DEV_IFACE_DATA *, T_SP_DEV_IFACE_DETAIL_W *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *pDestroy)(HANDLE);

    pGetHidGuid fnGuid = (pGetHidGuid)(void *)GetProcAddress(hhid, "HidD_GetHidGuid");
    pGetClassDevs fnDevs = (pGetClassDevs)(void *)GetProcAddress(hsetup, "SetupDiGetClassDevsW");
    pEnumIfaces fnEnum = (pEnumIfaces)(void *)GetProcAddress(hsetup, "SetupDiEnumDeviceInterfaces");
    pGetDetail fnDet = (pGetDetail)(void *)GetProcAddress(hsetup, "SetupDiGetDeviceInterfaceDetailW");
    pDestroy fnDest = (pDestroy)(void *)GetProcAddress(hsetup, "SetupDiDestroyDeviceInfoList");
    CHECK(fnGuid && fnDevs && fnEnum && fnDet && fnDest, "hid/setupapi exports");
    if (!fnGuid || !fnDevs || !fnEnum || !fnDet || !fnDest) return;

    GUID hg;
    fnGuid(&hg);
    HANDLE set = fnDevs(&hg, NULL, NULL, 0x12);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW");
    if (set == INVALID_HANDLE_VALUE) return;

    WCHAR dev_path[512] = { 0 };
    T_SP_DEV_IFACE_DATA ifd;
    memset(&ifd, 0, sizeof ifd);
    ifd.cbSize = sizeof ifd;
    for (DWORD i = 0; !dev_path[0] && fnEnum(set, NULL, &hg, i, &ifd); i++) {
        T_SP_DEV_IFACE_DETAIL_W det;
        memset(&det, 0, sizeof det);
        det.cbSize = sizeof(DWORD) + sizeof(WCHAR) * (sizeof(void *) == 8 ? 2 : 1);
        if (fnDet(set, &ifd, &det, sizeof det, NULL, NULL) && wcsstr(det.DevicePath, L"vid_054c&pid_0ce6"))
            wcsncpy(dev_path, det.DevicePath, 511);
    }
    fnDest(set);
    CHECK(dev_path[0] != 0, "found fake_hid USB pad path");
    if (!dev_path[0]) return;

    /* Exercise reader + writer start + CloseHandle under TerminateThread race 4x */
    for (int iter = 0; iter < 4; iter++) {
        HANDLE dev = CreateFileW(dev_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(dev != INVALID_HANDLE_VALUE, "open fake_hid[%d] err=%lu", iter, (unsigned long)GetLastError());
        if (dev == INVALID_HANDLE_VALUE) break;

        BYTE rbuf[64] = { 0 }, wbuf[48] = { 0 };
        wbuf[0] = 0x02;
        OVERLAPPED ovr, ovw;
        memset(&ovr, 0, sizeof ovr);
        memset(&ovw, 0, sizeof ovw);
        ovr.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ovw.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

        DWORD nr = 0, nw = 0;
        ReadFile(dev, rbuf, sizeof rbuf, &nr, &ovr);
        WriteFile(dev, wbuf, sizeof wbuf, &nw, &ovw);

        HidCloseArg ca = { dev, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, hid_close_worker, &ca, 0, NULL);
        CHECK(th != NULL, "CreateThread(hid_close_worker[%d])", iter);
        if (th) {
            WaitForSingleObject(ca.ev_closing, 2000);
            TerminateThread(th, 0x42);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0,
                  "hid_close_worker[%d] exited cleanly without deadlock", iter);
            CloseHandle(th);
        }
        /* Ensure handle is closed if TerminateThread beat CloseHandle before entry */
        CloseHandle(dev);
        CloseHandle(ca.ev_closing);
        CloseHandle(ovr.hEvent);
        CloseHandle(ovw.hEvent);
    }

    /* Re-open fake HID device cleanly after teardown races */
    HANDLE dev2 = CreateFileW(dev_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(dev2 != INVALID_HANDLE_VALUE, "re-open fake_hid after teardown races");
    if (dev2 != INVALID_HANDLE_VALUE) CloseHandle(dev2);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child") == 0) {
        HANDLE ev = OpenEventA(SYNCHRONIZE, FALSE, argv[2]);
        if (ev) {
            WaitForSingleObject(ev, 10000);
            CloseHandle(ev);
        }
        return 0;
    }

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(hr == S_OK || hr == S_FALSE, "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_winrt_audiostate();
    test_is_winevent_hook_installed();
    test_create_window_delete_fiber();
    test_comsvcs_async_terminate();
    test_ieframe_refresh_terminate();
    test_directml_pools_and_stack_raw();
    test_afd_poll_cleanup();
    test_hbroker_remote_thread(argv[0]);
    test_hid_teardown_terminate();

    CoUninitialize();

    if (g_fail) {
        printf("TEST_H59_64_P3_DLK_1440 FAIL (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H59_64_P3_DLK_1440 OK (%d checks)\n", g_pass);
    return 0;
}
