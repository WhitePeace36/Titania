/*
 * Hunt-15 Sibling Cleanup E regression test:
 *   1. SIB-H15P5-2  (src/power_events.cpp): tt_power_unlisten missing tt_ns_blocked++
 *      around pthread_cond_clockwait stalls SuspendThread until the 10 ms cond slice expires.
 *   2. SIB-H15P5-9  (src/taskschd.cpp): var_str and TaskFolder::register_tree dereference
 *      unprobed VT_BSTR / VT_BSTR|VT_BYREF pointers (and EnumVariant::create/adopt).
 *   3. SIB-H15P6-12 (src/ieframe_webbrowser.cpp): QueryStatusWB writes raw *pcmdf after
 *      guest IOleCommandTarget::QueryStatus AppCall.
 *   4. SIB-H15P6-12 (src/shell32_ui.cpp): CreateViewWindow, CreateViewWindow2, and
 *      SHCreateShellFolderView write raw output pointers after guest COM AppCalls
 *      (and ShellFolderViewImpl ctor AddRef leak on unwind / post-AddRef write fault).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. SIB-H15P5-2: power_events.cpp tt_power_unlisten SuspendThread stall
 * ============================================================================ */
#ifndef DEVICE_NOTIFY_CALLBACK
#define DEVICE_NOTIFY_CALLBACK 2
#endif
typedef struct {
    ULONG (CALLBACK *Callback)(void *, ULONG, void *);
    void *Context;
} PWR_SUB;

typedef DWORD (WINAPI *pPowerSettingReg_t)(const GUID *, DWORD, HANDLE, HANDLE *);
typedef DWORD (WINAPI *pPowerSettingUnreg_t)(HANDLE);

static const GUID kGUID_ACDC = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6,0xbd,0xff,0x34,0xff,0x51,0x65,0x48 } };

static HANDLE g_ev_in_cb;
static HANDLE g_ev_release_cb;
static HANDLE g_ev_unreg_go;
static HANDLE g_pwr_reg;
static pPowerSettingUnreg_t g_fn_pwr_unreg;

static ULONG CALLBACK blocking_pwr_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    SetEvent(g_ev_in_cb);
    WaitForSingleObject(g_ev_release_cb, 3000);
    return 0;
}

static DWORD WINAPI unreg_thread(void *arg)
{
    (void)arg;
    SetEvent(g_ev_unreg_go);
    g_fn_pwr_unreg(g_pwr_reg);
    return 0;
}

static void test_power_unlisten_suspend(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "LoadLibrary(powrprof.dll)");
    if (!pp) return;
    pPowerSettingReg_t fn_reg = (pPowerSettingReg_t)(void *)GetProcAddress(pp, "PowerSettingRegisterNotification");
    g_fn_pwr_unreg = (pPowerSettingUnreg_t)(void *)GetProcAddress(pp, "PowerSettingUnregisterNotification");
    CHECK(fn_reg && g_fn_pwr_unreg, "PowerSetting*Notification exports missing");
    if (!fn_reg || !g_fn_pwr_unreg) return;

    g_ev_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_release_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_unreg_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_pwr_reg = NULL;

    PWR_SUB sub = { blocking_pwr_cb, NULL };
    DWORD rc = fn_reg(&kGUID_ACDC, DEVICE_NOTIFY_CALLBACK, (HANDLE)&sub, &g_pwr_reg);
    CHECK(rc == ERROR_SUCCESS && g_pwr_reg != NULL, "PowerSettingRegisterNotification rc=%lu", (unsigned long)rc);
    if (rc != ERROR_SUCCESS || !g_pwr_reg) goto out;

    DWORD w = WaitForSingleObject(g_ev_in_cb, 1500);
    CHECK(w == WAIT_OBJECT_0, "power callback did not fire (w=%lu)", (unsigned long)w);
    if (w != WAIT_OBJECT_0) {
        SetEvent(g_ev_release_cb);
        g_fn_pwr_unreg(g_pwr_reg);
        goto out;
    }

    HANDLE ht = CreateThread(NULL, 0, unreg_thread, NULL, 0, NULL);
    CHECK(ht != NULL, "CreateThread unreg_thread");
    if (!ht) {
        SetEvent(g_ev_release_cb);
        g_fn_pwr_unreg(g_pwr_reg);
        goto out;
    }
    WaitForSingleObject(g_ev_unreg_go, 1000);
    Sleep(5); /* let unreg_thread enter tt_power_unlisten pthread_cond_clockwait */

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    double total_ms = 0.0;
    double max_ms = 0.0;
    int slow_hits = 0;
    for (int i = 0; i < 12; i++) {
        Sleep(2);
        QueryPerformanceCounter(&t0);
        DWORD sc = SuspendThread(ht);
        QueryPerformanceCounter(&t1);
        CHECK(sc != (DWORD)-1, "SuspendThread failed iter %d gle=%lu", i, (unsigned long)GetLastError());
        if (sc != (DWORD)-1) {
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
            total_ms += ms;
            if (ms > max_ms) max_ms = ms;
            if (ms >= 4.0) slow_hits++;
            ResumeThread(ht);
        }
    }

    SetEvent(g_ev_release_cb);
    DWORD wr = WaitForSingleObject(ht, 3000);
    CHECK(wr == WAIT_OBJECT_0, "unreg_thread did not exit cleanly (wr=%lu)", (unsigned long)wr);
    CloseHandle(ht);

    /* Without tt_ns_blocked++, SA_RESTART keeps SYS_futex sleeping the rest of its 10 ms slice
     * on almost every SuspendThread (~80-100 ms total, >= 6 slow hits). With tt_ns_blocked++,
     * SuspendThread parks immediately in suspend_handler (< 1 ms each, total < 25 ms). */
    CHECK(total_ms < 35.0 && slow_hits < 4,
          "SIB-H15P5-2: SuspendThread stalled in tt_power_unlisten (total=%.1fms max=%.1fms slow=%d/12)",
          total_ms, max_ms, slow_hits);

    /* Also verify SuspendThread + TerminateThread while blocked in tt_power_unlisten does not leak lock */
    ResetEvent(g_ev_in_cb);
    ResetEvent(g_ev_release_cb);
    ResetEvent(g_ev_unreg_go);
    g_pwr_reg = NULL;
    rc = fn_reg(&kGUID_ACDC, DEVICE_NOTIFY_CALLBACK, (HANDLE)&sub, &g_pwr_reg);
    CHECK(rc == ERROR_SUCCESS && g_pwr_reg != NULL, "2nd PowerSettingRegisterNotification rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && g_pwr_reg) {
        if (WaitForSingleObject(g_ev_in_cb, 1500) == WAIT_OBJECT_0) {
            HANDLE ht2 = CreateThread(NULL, 0, unreg_thread, NULL, 0, NULL);
            if (ht2) {
                WaitForSingleObject(g_ev_unreg_go, 1000);
                Sleep(5);
                SuspendThread(ht2);
                TerminateThread(ht2, 0);
                SetEvent(g_ev_release_cb);
                DWORD wr2 = WaitForSingleObject(ht2, 3000);
                CHECK(wr2 == WAIT_OBJECT_0, "terminated unreg_thread did not exit (wr=%lu)", (unsigned long)wr2);
                CloseHandle(ht2);
            } else {
                SetEvent(g_ev_release_cb);
                g_fn_pwr_unreg(g_pwr_reg);
            }
        } else {
            SetEvent(g_ev_release_cb);
            g_fn_pwr_unreg(g_pwr_reg);
        }
        /* Prove power_events::lock is healthy via a fresh reg/unreg */
        HANDLE h3 = NULL;
        SetEvent(g_ev_release_cb);
        rc = fn_reg(&kGUID_ACDC, DEVICE_NOTIFY_CALLBACK, (HANDLE)&sub, &h3);
        CHECK(rc == ERROR_SUCCESS && h3 != NULL, "post-terminate PowerSettingRegisterNotification rc=%lu", (unsigned long)rc);
        if (rc == ERROR_SUCCESS && h3) {
            rc = g_fn_pwr_unreg(h3);
            CHECK(rc == ERROR_SUCCESS, "post-terminate PowerSettingUnregisterNotification rc=%lu", (unsigned long)rc);
        }
    }

out:
    CloseHandle(g_ev_in_cb);
    CloseHandle(g_ev_release_cb);
    CloseHandle(g_ev_unreg_go);
}

/* ============================================================================
 * 2. SIB-H15P5-9 (+ EnumVariant): taskschd.cpp unprobed VT_BYREF / VT_BSTR
 * ============================================================================ */
static const GUID kCLSID_TaskScheduler = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
static const GUID kIID_ITaskService    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };

typedef HRESULT (WINAPI *ts_Release_t)(void *);
typedef HRESULT (WINAPI *ts_GetFolder_t)(void *, BSTR, void **);
typedef HRESULT (WINAPI *ts_Connect_t)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
typedef HRESULT (WINAPI *ts_DeleteTask_t)(void *, BSTR, LONG);
typedef HRESULT (WINAPI *ts_RegisterTask_t)(void *, BSTR, BSTR, LONG, VARIANT, VARIANT, int, VARIANT, void **);
typedef HRESULT (WINAPI *ts_RunEx_t)(void *, VARIANT, LONG, LONG, BSTR, void **);
typedef HRESULT (WINAPI *ts_GetFolders_t)(void *, LONG, void **);
typedef HRESULT (WINAPI *ts_GetNewEnum_t)(void *, void **);
typedef HRESULT (WINAPI *ts_EnumClone_t)(void *, void **);

static void test_taskschd_byref(void)
{
    void *svc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &kIID_ITaskService, &svc);
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(TaskScheduler) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !svc) return;

    void **svc_vt = *(void ***)svc;
    ts_Release_t  fn_rel  = (ts_Release_t)svc_vt[2];
    ts_GetFolder_t fn_gf  = (ts_GetFolder_t)svc_vt[7];
    ts_Connect_t  fn_conn = (ts_Connect_t)svc_vt[10];

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) { fn_rel(svc); return; }

    VARIANT empty;
    VariantInit(&empty);

    /* (a) var_str: VT_BSTR|VT_BYREF with unmapped pbstrVal */
    VARIANT bad_pbstr;
    VariantInit(&bad_pbstr);
    bad_pbstr.vt = VT_BSTR | VT_BYREF;
    bad_pbstr.pbstrVal = (BSTR *)noacc;
    hr = fn_conn(svc, bad_pbstr, empty, empty, empty);
    CHECK(hr == E_INVALIDARG, "Connect(bad pbstrVal) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

    /* (b) var_str: VT_BSTR|VT_BYREF with readable pbstrVal pointing to unmapped BSTR */
    BSTR bad_b = (BSTR)noacc;
    VARIANT bad_inner;
    VariantInit(&bad_inner);
    bad_inner.vt = VT_BSTR | VT_BYREF;
    bad_inner.pbstrVal = &bad_b;
    hr = fn_conn(svc, bad_inner, empty, empty, empty);
    CHECK(hr == E_INVALIDARG, "Connect(byref->bad bstr) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

    /* (c) var_str: VT_BSTR with unmapped bstrVal */
    VARIANT bad_direct;
    VariantInit(&bad_direct);
    bad_direct.vt = VT_BSTR;
    bad_direct.bstrVal = (BSTR)noacc;
    hr = fn_conn(svc, bad_direct, empty, empty, empty);
    CHECK(hr == E_INVALIDARG, "Connect(bad bstrVal) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

    /* (d) Connect normally with valid byref empty BSTR */
    BSTR ok_b = SysAllocString(L"");
    VARIANT ok_byref;
    VariantInit(&ok_byref);
    ok_byref.vt = VT_BSTR | VT_BYREF;
    ok_byref.pbstrVal = &ok_b;
    hr = fn_conn(svc, ok_byref, empty, empty, empty);
    CHECK(hr == S_OK, "Connect(valid byref) hr=0x%08lx", (unsigned long)hr);
    SysFreeString(ok_b);

    BSTR root_b = SysAllocString(L"\\");
    void *folder = NULL;
    hr = fn_gf(svc, root_b, &folder);
    SysFreeString(root_b);
    CHECK(hr == S_OK && folder != NULL, "GetFolder(\\) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && folder) {
        void **f_vt = *(void ***)folder;
        ts_Release_t      f_rel  = (ts_Release_t)f_vt[2];
        ts_GetFolders_t   f_gfs  = (ts_GetFolders_t)f_vt[10];
        ts_RegisterTask_t f_reg  = (ts_RegisterTask_t)f_vt[16];

        BSTR tname = SysAllocString(L"h15_cln_e_badpw");
        BSTR txml  = SysAllocString(
            L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>");
        void *rt = NULL;

        /* (e) register_tree: password VT_BSTR|VT_BYREF with unmapped pbstrVal */
        hr = f_reg(folder, tname, txml, 6, empty, bad_pbstr, 3, empty, &rt);
        CHECK(hr == E_INVALIDARG && rt == NULL, "RegisterTask(bad pw pbstrVal) hr=0x%08lx", (unsigned long)hr);

        /* (f) register_tree: password VT_BSTR|VT_BYREF -> unmapped BSTR */
        hr = f_reg(folder, tname, txml, 6, empty, bad_inner, 3, empty, &rt);
        CHECK(hr == E_INVALIDARG && rt == NULL, "RegisterTask(bad pw inner bstr) hr=0x%08lx", (unsigned long)hr);

        /* (g) register_tree: password VT_BSTR with unmapped bstrVal */
        hr = f_reg(folder, tname, txml, 6, empty, bad_direct, 3, empty, &rt);
        CHECK(hr == E_INVALIDARG && rt == NULL, "RegisterTask(bad pw bstrVal) hr=0x%08lx", (unsigned long)hr);

        /* (g2) Review #1: RegisteredTask::RunEx rejects unreadable SAFEARRAY, NULL pvData, and bad VARIANT elem */
        hr = f_reg(folder, tname, txml, 6, empty, empty, 3, empty, &rt);
        CHECK(hr == S_OK && rt != NULL, "RegisterTask(valid for RunEx) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && rt) {
            void **rt_vt = *(void ***)rt;
            ts_RunEx_t fn_runex = (ts_RunEx_t)rt_vt[13];
            void *running = NULL;

            VARIANT bad_sa;
            VariantInit(&bad_sa);
            bad_sa.vt = VT_ARRAY | VT_BSTR;
            bad_sa.parray = (SAFEARRAY *)noacc;
            hr = fn_runex(rt, bad_sa, 0, 0, NULL, &running);
            CHECK(hr == E_INVALIDARG && running == NULL,
                  "RunEx(unreadable SAFEARRAY) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

            SAFEARRAY sa_null;
            memset(&sa_null, 0, sizeof(sa_null));
            sa_null.cDims = 1;
            sa_null.rgsabound[0].cElements = 1;
            sa_null.pvData = NULL;
            VARIANT null_pv;
            VariantInit(&null_pv);
            null_pv.vt = VT_ARRAY | VT_BSTR;
            null_pv.parray = &sa_null;
            hr = fn_runex(rt, null_pv, 0, 0, NULL, &running);
            CHECK(hr == E_INVALIDARG && running == NULL,
                  "RunEx(NULL pvData with cElements=1) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

            SAFEARRAY sa_bad_var;
            memset(&sa_bad_var, 0, sizeof(sa_bad_var));
            sa_bad_var.cDims = 1;
            sa_bad_var.rgsabound[0].cElements = 1;
            sa_bad_var.pvData = &bad_pbstr;
            VARIANT bad_var_arr;
            VariantInit(&bad_var_arr);
            bad_var_arr.vt = VT_ARRAY | VT_VARIANT;
            bad_var_arr.parray = &sa_bad_var;
            hr = fn_runex(rt, bad_var_arr, 0, 0, NULL, &running);
            CHECK(hr == E_INVALIDARG && running == NULL,
                  "RunEx(bad VT_VARIANT elem) hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);

            ((ts_Release_t)rt_vt[2])(rt);
            ((ts_DeleteTask_t)f_vt[15])(folder, tname, 0);
        }

        /* (h) EnumVariant create + Clone sanity */
        void *fcoll = NULL;
        if (f_gfs(folder, 0, &fcoll) == S_OK && fcoll) {
            void **c_vt = *(void ***)fcoll;
            void *en = NULL;
            hr = ((ts_GetNewEnum_t)c_vt[9])(fcoll, &en);
            CHECK(hr == S_OK && en != NULL, "TaskFolderCollection::get__NewEnum hr=0x%08lx", (unsigned long)hr);
            if (en) {
                void **e_vt = *(void ***)en;
                void *cl = NULL;
                hr = ((ts_EnumClone_t)e_vt[6])(en, &cl);
                CHECK(hr == S_OK && cl != NULL, "EnumVariant::Clone hr=0x%08lx", (unsigned long)hr);
                if (cl) ((ts_Release_t)(*(void ***)cl)[2])(cl);
                ((ts_Release_t)e_vt[2])(en);
            }
            ((ts_Release_t)c_vt[2])(fcoll);
        }

        SysFreeString(tname);
        SysFreeString(txml);
        f_rel(folder);
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
    fn_rel(svc);
}

/* ============================================================================
 * 3. SIB-H15P6-12 (ieframe_webbrowser.cpp): QueryStatusWB post-AppCall *pcmdf
 * ============================================================================ */
static const GUID kCLSID_WebBrowser       = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kIID_IWebBrowser2       = { 0xd30c1661, 0xcdaf, 0x11d0, { 0x8a,0x3e,0x00,0xc0,0x4f,0xc9,0xe2,0x6e } };
static const GUID kIID_IOleObject         = { 0x00000112, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleClientSite     = { 0x00000118, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleInPlaceSite    = { 0x00000119, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleContainer      = { 0x0000011b, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IOleCommandTarget  = { 0xb722bccb, 0x4e68, 0x101b, { 0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70 } };
static const GUID kIID_IViewObject        = { 0x0000010d, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IConnectionPointContainer = { 0xb196b284, 0xbab4, 0x101a, { 0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
static const GUID kIID_IPropertyNotifySink = { 0x9bfbbc02, 0xeff1, 0x101a, { 0x84,0xed,0x00,0xaa,0x00,0x34,0x1d,0x07 } };
static const GUID kIID_IOleDocumentView   = { 0xb722bcc6, 0x4e68, 0x101b, { 0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70 } };

typedef struct { ULONG cmdID; DWORD cmdf; } TEST_OLECMD;

static int *g_ie_pcmdf_page;
static BOOL g_ie_protect_pcmdf;
static int  g_ie_qs_calls;
static void *g_ie_prot_addr;
static BOOL  g_ie_prot_on_site_addref;
static BOOL  g_ie_prot_on_sink_addref;
static BOOL  g_ie_prot_on_sink_qi;

typedef struct { void **vtbl; LONG refs; } MockComObj;

static HRESULT WINAPI ct_QI(MockComObj *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IOleCommandTarget)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ct_AddRef(MockComObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI ct_Release(MockComObj *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI ct_QueryStatus(MockComObj *self, const GUID *pg, ULONG c, TEST_OLECMD *cmds, void *txt)
{
    (void)self; (void)pg; (void)txt;
    g_ie_qs_calls++;
    if (c >= 1 && cmds) cmds[0].cmdf = 3;
    if (g_ie_protect_pcmdf && g_ie_pcmdf_page) {
        DWORD old = 0;
        VirtualProtect(g_ie_pcmdf_page, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI ct_Exec(MockComObj *self, const GUID *pg, DWORD id, DWORD opt, void *in, void *out)
{
    (void)self; (void)pg; (void)id; (void)opt; (void)in; (void)out;
    return S_OK;
}
static void *g_ct_vtbl[] = { (void *)ct_QI, (void *)ct_AddRef, (void *)ct_Release, (void *)ct_QueryStatus, (void *)ct_Exec };
static MockComObj g_ct_obj = { g_ct_vtbl, 1 };

static HRESULT WINAPI cont_QI(MockComObj *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IOleContainer)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_IOleCommandTarget)) {
        InterlockedIncrement(&g_ct_obj.refs);
        *out = &g_ct_obj;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI cont_PDN(MockComObj *s, void *a, WCHAR *b, ULONG *c, void **d) { (void)s;(void)a;(void)b;(void)c;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI cont_Enum(MockComObj *s, DWORD a, void **b) { (void)s;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI cont_Lock(MockComObj *s, BOOL a) { (void)s;(void)a; return S_OK; }
static void *g_cont_vtbl[] = { (void *)cont_QI, (void *)ct_AddRef, (void *)ct_Release, (void *)cont_PDN, (void *)cont_Enum, (void *)cont_Lock };
static MockComObj g_cont_obj = { g_cont_vtbl, 1 };

static HRESULT WINAPI site_QI(MockComObj *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IOleClientSite) || IsEqualGUID(riid, &kIID_IOleInPlaceSite)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI site_AddRef(MockComObj *self)
{
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (g_ie_prot_on_site_addref && g_ie_prot_addr) {
        g_ie_prot_on_site_addref = FALSE;
        DWORD old = 0;
        VirtualProtect(g_ie_prot_addr, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static HRESULT WINAPI site_Save(MockComObj *s) { (void)s; return S_OK; }
static HRESULT WINAPI site_GetMon(MockComObj *s, DWORD a, DWORD b, void **c) { (void)s;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI site_GetCont(MockComObj *s, void **out)
{
    (void)s;
    InterlockedIncrement(&g_cont_obj.refs);
    *out = &g_cont_obj;
    return S_OK;
}
static HRESULT WINAPI site_Show(MockComObj *s) { (void)s; return S_OK; }
static HRESULT WINAPI site_OnShow(MockComObj *s, BOOL a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI site_ReqLayout(MockComObj *s) { (void)s; return E_NOTIMPL; }
static void *g_site_vtbl[] = {
    (void *)site_QI, (void *)site_AddRef, (void *)ct_Release,
    (void *)site_Save, (void *)site_GetMon, (void *)site_GetCont,
    (void *)site_Show, (void *)site_OnShow, (void *)site_ReqLayout
};
static MockComObj g_site_obj = { g_site_vtbl, 1 };

static HRESULT WINAPI sink_QI(MockComObj *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IPropertyNotifySink)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        if (g_ie_prot_on_sink_qi && g_ie_prot_addr) {
            g_ie_prot_on_sink_qi = FALSE;
            DWORD old = 0;
            VirtualProtect(g_ie_prot_addr, 4096, PAGE_READONLY, &old);
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_AddRef(MockComObj *self)
{
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (g_ie_prot_on_sink_addref && g_ie_prot_addr) {
        g_ie_prot_on_sink_addref = FALSE;
        DWORD old = 0;
        VirtualProtect(g_ie_prot_addr, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static void *g_sink_vtbl[] = { (void *)sink_QI, (void *)sink_AddRef, (void *)ct_Release };
static MockComObj g_sink_obj = { g_sink_vtbl, 1 };

typedef HRESULT (WINAPI *ole_SetClientSite_t)(void *, void *);
typedef HRESULT (WINAPI *ole_GetClientSite_t)(void *, void **);
typedef HRESULT (WINAPI *ole_Advise_t)(void *, void *, DWORD *);
typedef HRESULT (WINAPI *vo_SetAdvise_t)(void *, DWORD, DWORD, void *);
typedef HRESULT (WINAPI *vo_GetAdvise_t)(void *, DWORD *, DWORD *, void **);
typedef HRESULT (WINAPI *cpc_FindCP_t)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *cp_Advise_t)(void *, void *, DWORD *);
typedef HRESULT (WINAPI *wb_get_Document_t)(void *, void **);
typedef HRESULT (WINAPI *dv_GetInPlaceSite_t)(void *, void **);
typedef HRESULT (WINAPI *wb_Navigate_t)(void *, BSTR, VARIANT *, VARIANT *, VARIANT *, VARIANT *);
typedef HRESULT (WINAPI *wb_QueryStatusWB_t)(void *, int, int *);

static void test_ieframe_querystatuswb_poke(void)
{
    void *wb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &kIID_IWebBrowser2, &wb);
    CHECK(hr == S_OK && wb != NULL, "CoCreateInstance(WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !wb) return;

    void **wb_vt = *(void ***)wb;
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    void *ole = NULL;
    hr = ((qi_t)wb_vt[0])(wb, &kIID_IOleObject, &ole);
    CHECK(hr == S_OK && ole != NULL, "QI(IOleObject) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && ole) {
        void **ole_vt = *(void ***)ole;
        hr = ((ole_SetClientSite_t)ole_vt[3])(ole, &g_site_obj);
        CHECK(hr == S_OK, "SetClientSite hr=0x%08lx", (unsigned long)hr);

        /* Navigate to about:blank so has_doc_ == true */
        BSTR url = SysAllocString(L"about:blank");
        VARIANT empty; VariantInit(&empty);
        hr = ((wb_Navigate_t)wb_vt[11])(wb, url, &empty, &empty, &empty, &empty);
        SysFreeString(url);
        CHECK(SUCCEEDED(hr), "Navigate(about:blank) hr=0x%08lx", (unsigned long)hr);

        g_ie_pcmdf_page = (int *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_ie_pcmdf_page != NULL, "VirtualAlloc pcmdf_page");
        if (g_ie_pcmdf_page) {
            /* Positive control: writable pcmdf receives 3 */
            *g_ie_pcmdf_page = 0;
            g_ie_protect_pcmdf = FALSE;
            g_ie_qs_calls = 0;
            hr = ((wb_QueryStatusWB_t)wb_vt[53])(wb, 23, g_ie_pcmdf_page);
            CHECK(hr == S_OK && g_ie_qs_calls == 1 && *g_ie_pcmdf_page == 3,
                  "QueryStatusWB writable: hr=0x%08lx calls=%d val=%d", (unsigned long)hr, g_ie_qs_calls, *g_ie_pcmdf_page);

            /* Hostile: QueryStatus callback write-protects pcmdf before returning S_OK */
            *g_ie_pcmdf_page = 0x55;
            g_ie_protect_pcmdf = TRUE;
            hr = ((wb_QueryStatusWB_t)wb_vt[53])(wb, 23, g_ie_pcmdf_page);
            CHECK(hr == E_POINTER && *g_ie_pcmdf_page == 0x55,
                  "SIB-H15P6-12 ieframe: QueryStatusWB(protected pcmdf) hr=0x%08lx val=0x%x expected E_POINTER",
                  (unsigned long)hr, *g_ie_pcmdf_page);

            VirtualFree(g_ie_pcmdf_page, 0, MEM_RELEASE);
            g_ie_pcmdf_page = NULL;
        }

        /* Review #2: 5 sibling post-AppCall raw writes in ieframe_webbrowser.cpp */
        /* (a) OleObject::GetClientSite */
        void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_page != NULL, "VirtualAlloc out_page (ieframe)");
        if (out_page) {
            DWORD oldp = 0;
            LONG refs_before = g_site_obj.refs;
            g_ie_prot_addr = out_page;
            g_ie_prot_on_site_addref = TRUE;
            hr = ((ole_GetClientSite_t)ole_vt[4])(ole, out_page);
            CHECK(hr == E_POINTER && g_site_obj.refs == refs_before,
                  "OleObject::GetClientSite(protected): hr=0x%08lx refs=%ld/%ld",
                  (unsigned long)hr, (long)g_site_obj.refs, (long)refs_before);

            /* (b) OleDocumentView::GetInPlaceSite */
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            void *doc = NULL;
            if (((wb_get_Document_t)wb_vt[18])(wb, &doc) == S_OK && doc) {
                void *dv = NULL;
                if (((qi_t)(*(void ***)doc)[0])(doc, &kIID_IOleDocumentView, &dv) == S_OK && dv) {
                    refs_before = g_site_obj.refs;
                    g_ie_prot_addr = out_page;
                    g_ie_prot_on_site_addref = TRUE;
                    hr = ((dv_GetInPlaceSite_t)(*(void ***)dv)[4])(dv, out_page);
                    CHECK(hr == E_POINTER && g_site_obj.refs == refs_before,
                          "DocView::GetInPlaceSite(protected): hr=0x%08lx refs=%ld/%ld",
                          (unsigned long)hr, (long)g_site_obj.refs, (long)refs_before);
                    ((ts_Release_t)(*(void ***)dv)[2])(dv);
                }
                ((ts_Release_t)(*(void ***)doc)[2])(doc);
            }

            /* (c) OleObject::Advise */
            VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
            g_sink_obj.refs = 1;
            g_ie_prot_addr = out_page;
            g_ie_prot_on_sink_addref = TRUE;
            hr = ((ole_Advise_t)ole_vt[19])(ole, &g_sink_obj, (DWORD *)out_page);
            CHECK(hr == E_POINTER && g_sink_obj.refs == 1,
                  "OleObject::Advise(protected): hr=0x%08lx refs=%ld",
                  (unsigned long)hr, (long)g_sink_obj.refs);

            /* (d) ViewObject::GetAdvise */
            void *vo = NULL;
            if (((qi_t)wb_vt[0])(wb, &kIID_IViewObject, &vo) == S_OK && vo) {
                void **vo_vt = *(void ***)vo;
                g_ie_prot_on_sink_addref = FALSE;
                g_sink_obj.refs = 1;
                if (((vo_SetAdvise_t)vo_vt[7])(vo, 1, 0, &g_sink_obj) == S_OK) {
                    VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
                    refs_before = g_sink_obj.refs;
                    g_ie_prot_addr = out_page;
                    g_ie_prot_on_sink_addref = TRUE;
                    hr = ((vo_GetAdvise_t)vo_vt[8])(vo, NULL, NULL, out_page);
                    CHECK(hr == E_POINTER && g_sink_obj.refs == refs_before,
                          "ViewObject::GetAdvise(protected): hr=0x%08lx refs=%ld/%ld",
                          (unsigned long)hr, (long)g_sink_obj.refs, (long)refs_before);
                    ((vo_SetAdvise_t)vo_vt[7])(vo, 1, 0, NULL);
                }
                ((ts_Release_t)vo_vt[2])(vo);
            }

            /* (e) ConnectionPoint::Advise */
            void *cpc = NULL;
            if (((qi_t)wb_vt[0])(wb, &kIID_IConnectionPointContainer, &cpc) == S_OK && cpc) {
                void *cp = NULL;
                if (((cpc_FindCP_t)(*(void ***)cpc)[4])(cpc, &kIID_IPropertyNotifySink, &cp) == S_OK && cp) {
                    VirtualProtect(out_page, 4096, PAGE_READWRITE, &oldp);
                    g_sink_obj.refs = 1;
                    g_ie_prot_addr = out_page;
                    g_ie_prot_on_sink_qi = TRUE;
                    hr = ((cp_Advise_t)(*(void ***)cp)[5])(cp, &g_sink_obj, (DWORD *)out_page);
                    CHECK(hr == E_POINTER && g_sink_obj.refs == 1,
                          "ConnPoint::Advise(protected): hr=0x%08lx refs=%ld",
                          (unsigned long)hr, (long)g_sink_obj.refs);
                    ((ts_Release_t)(*(void ***)cp)[2])(cp);
                }
                ((ts_Release_t)(*(void ***)cpc)[2])(cpc);
            }

            VirtualFree(out_page, 0, MEM_RELEASE);
        }

        ((ole_SetClientSite_t)ole_vt[3])(ole, NULL);
        ((ts_Release_t)ole_vt[2])(ole);
    }
    ((ts_Release_t)wb_vt[2])(wb);
}

/* ============================================================================
 * 4. SIB-H15P6-12 (shell32_ui.cpp): CreateViewWindow / CreateViewWindow2 /
 *    SHCreateShellFolderView post-AppCall raw output writes
 * ============================================================================ */
static const GUID kIID_IShellView2 = { 0x88e39e80, 0x3578, 0x11cf, { 0xae,0x69,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
static const GUID kIID_IShellFolderView = { 0x37a378c0, 0xf82d, 0x11ce, { 0xae,0x65,0x08,0x00,0x2b,0x2e,0x12,0x62 } };
static const GUID kIID_IFolderView2 = { 0x1af3a467, 0x214f, 0x4298, { 0x90,0x8e,0x06,0xb0,0x3e,0x0b,0x39,0xf9 } };

typedef struct { GUID fmtid; DWORD pid; } TEST_PROPKEY;
typedef struct {
    VARTYPE vt; WORD r1, r2, r3;
    union { void *punkVal; uint64_t raw[2]; } u;
} TEST_PROPVARIANT;

typedef struct {
    UINT cbSize;
    void *pshf;
    void *psvOuter;
    void *psfvcb;
} TEST_SFV_CREATE;

typedef struct {
    UINT ViewMode;
    UINT fFlags;
} TEST_FOLDERSETTINGS;

typedef struct {
    DWORD cbSize;
    void *psvPrev;
    const TEST_FOLDERSETTINGS *pfs;
    void *psbOwner;
    RECT *prcView;
    const GUID *pvid;
    HWND hwndView;
} TEST_SV2CVW2_PARAMS;

static void *g_shl_protect_addr;
static BOOL  g_shl_protect_on_addref;
static BOOL  g_shl_protect_on_getwnd;

static HRESULT WINAPI sf_QI(MockComObj *self, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) { InterlockedIncrement(&self->refs); *out = self; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI sf_AddRef(MockComObj *self)
{
    ULONG r = (ULONG)InterlockedIncrement(&self->refs);
    if (g_shl_protect_on_addref && g_shl_protect_addr) {
        g_shl_protect_on_addref = FALSE;
        DWORD old = 0;
        VirtualProtect(g_shl_protect_addr, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI sf_Release(MockComObj *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static void *g_sf_vtbl[] = { (void *)sf_QI, (void *)sf_AddRef, (void *)sf_Release };
static MockComObj g_sf_obj = { g_sf_vtbl, 1 };
static MockComObj g_cb1_obj = { g_sf_vtbl, 1 };
static MockComObj g_cb2_obj = { g_sf_vtbl, 1 };
static MockComObj g_pv_unk_obj = { g_sf_vtbl, 1 };

static HRESULT WINAPI sb_GetWindow(MockComObj *self, HWND *phwnd)
{
    (void)self;
    if (phwnd) *phwnd = NULL;
    if (g_shl_protect_on_getwnd && g_shl_protect_addr) {
        g_shl_protect_on_getwnd = FALSE;
        DWORD old = 0;
        VirtualProtect(g_shl_protect_addr, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static void *g_sb_vtbl[] = { (void *)sf_QI, (void *)ct_AddRef, (void *)ct_Release, (void *)sb_GetWindow };
static MockComObj g_sb_obj = { g_sb_vtbl, 1 };

typedef HRESULT (WINAPI *pSHCreateShellFolderView_t)(const TEST_SFV_CREATE *, void **);
typedef HRESULT (WINAPI *sv_GetWindow_t)(void *, HWND *);
typedef HRESULT (WINAPI *sv_CreateViewWindow_t)(void *, void *, const TEST_FOLDERSETTINGS *, void *, RECT *, HWND *);
typedef HRESULT (WINAPI *sv_DestroyViewWindow_t)(void *);
typedef HRESULT (WINAPI *sv2_CreateViewWindow2_t)(void *, void *);
typedef HRESULT (WINAPI *sfv_SetCallback_t)(void *, void *, void **);
typedef HRESULT (WINAPI *fv2_SetViewProp_t)(void *, const void *, const void *, const void *);
typedef HRESULT (WINAPI *fv2_GetViewProp_t)(void *, const void *, const void *, void *);

static void test_shell32_ui_poke(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32.dll)");
    if (!sh32) return;
    pSHCreateShellFolderView_t fn_csfv = (pSHCreateShellFolderView_t)(void *)GetProcAddress(sh32, "SHCreateShellFolderView");
    CHECK(fn_csfv != NULL, "GetProcAddress(SHCreateShellFolderView)");
    if (!fn_csfv) return;

    /* (a) SHCreateShellFolderView: guest psf->AddRef protects ppsv */
    void **ppsv_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ppsv_page != NULL, "VirtualAlloc ppsv_page");
    if (ppsv_page) {
        *ppsv_page = NULL;
        g_sf_obj.refs = 1;
        g_shl_protect_addr = ppsv_page;
        g_shl_protect_on_addref = TRUE;
        TEST_SFV_CREATE sfv = { sizeof(sfv), &g_sf_obj, NULL, NULL };
        HRESULT hr = fn_csfv(&sfv, ppsv_page);
        CHECK(hr == E_POINTER && g_sf_obj.refs == 1,
              "SHCreateShellFolderView(protected ppsv): hr=0x%08lx refs=%ld expected E_POINTER & refs==1",
              (unsigned long)hr, (long)g_sf_obj.refs);
        VirtualFree(ppsv_page, 0, MEM_RELEASE);
    }

    /* Create a normal IShellView for CreateViewWindow / CreateViewWindow2 tests */
    g_shl_protect_on_addref = FALSE;
    g_sf_obj.refs = 1;
    TEST_SFV_CREATE sfv = { sizeof(sfv), &g_sf_obj, NULL, NULL };
    void *sv = NULL;
    HRESULT hr = fn_csfv(&sfv, &sv);
    CHECK(hr == S_OK && sv != NULL, "SHCreateShellFolderView normal hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !sv) return;

    void **sv_vt = *(void ***)sv;
    TEST_FOLDERSETTINGS fs = { 1, 0 };
    RECT rc = { 0, 0, 120, 80 };

    /* (b) CreateViewWindow: guest psb->GetWindow protects phWnd */
    HWND *phwnd_page = (HWND *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(phwnd_page != NULL, "VirtualAlloc phwnd_page");
    if (phwnd_page) {
        *phwnd_page = NULL;
        g_shl_protect_addr = phwnd_page;
        g_shl_protect_on_getwnd = TRUE;
        hr = ((sv_CreateViewWindow_t)sv_vt[9])(sv, NULL, &fs, &g_sb_obj, &rc, phwnd_page);
        HWND cur_hw = (HWND)(uintptr_t)0xdead;
        HRESULT ghr = ((sv_GetWindow_t)sv_vt[3])(sv, &cur_hw);
        CHECK(hr == E_POINTER && ghr == E_FAIL && cur_hw == NULL,
              "SIB-H15P6-12 shell32_ui: CreateViewWindow(protected phWnd) hr=0x%08lx ghr=0x%08lx hw=%p",
              (unsigned long)hr, (unsigned long)ghr, (void *)cur_hw);
        VirtualFree(phwnd_page, 0, MEM_RELEASE);
    }

    /* (c) CreateViewWindow2: guest psbOwner->GetWindow protects lpParams */
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    void *sv2 = NULL;
    hr = ((qi_t)sv_vt[0])(sv, &kIID_IShellView2, &sv2);
    CHECK(hr == S_OK && sv2 != NULL, "QI(IShellView2) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sv2) {
        void **sv2_vt = *(void ***)sv2;
        TEST_SV2CVW2_PARAMS *pp = (TEST_SV2CVW2_PARAMS *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pp != NULL, "VirtualAlloc SV2CVW2_PARAMS");
        if (pp) {
            memset(pp, 0, sizeof(*pp));
            pp->cbSize = sizeof(*pp);
            pp->pfs = &fs;
            pp->psbOwner = &g_sb_obj;
            pp->prcView = &rc;
            g_shl_protect_addr = pp;
            g_shl_protect_on_getwnd = TRUE;
            hr = ((sv2_CreateViewWindow2_t)sv2_vt[17])(sv2, pp);
            HWND cur_hw = (HWND)(uintptr_t)0xdead;
            HRESULT ghr = ((sv_GetWindow_t)sv_vt[3])(sv, &cur_hw);
            CHECK(hr == E_POINTER && ghr == E_FAIL && cur_hw == NULL,
                  "SIB-H15P6-12 shell32_ui: CreateViewWindow2(protected lpParams) hr=0x%08lx ghr=0x%08lx hw=%p",
                  (unsigned long)hr, (unsigned long)ghr, (void *)cur_hw);
            VirtualFree(pp, 0, MEM_RELEASE);
        }
        ((ts_Release_t)sv2_vt[2])(sv2);
    }

    /* (d) Review #3: IShellFolderView::SetCallback post-AddRef raw *ppOldCB write + rollback */
    void *sfv_if = NULL;
    hr = ((qi_t)sv_vt[0])(sv, &kIID_IShellFolderView, &sfv_if);
    CHECK(hr == S_OK && sfv_if != NULL, "QI(IShellFolderView) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sfv_if) {
        void **sfv_vt = *(void ***)sfv_if;
        g_cb1_obj.refs = 1;
        g_cb2_obj.refs = 1;
        g_shl_protect_on_addref = FALSE;
        hr = ((sfv_SetCallback_t)sfv_vt[27])(sfv_if, &g_cb1_obj, NULL);
        CHECK(hr == S_OK && g_cb1_obj.refs == 2, "SetCallback(cb1) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)g_cb1_obj.refs);
        void **oldcb_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(oldcb_page != NULL, "VirtualAlloc oldcb_page");
        if (oldcb_page) {
            g_shl_protect_addr = oldcb_page;
            g_shl_protect_on_addref = TRUE;
            hr = ((sfv_SetCallback_t)sfv_vt[27])(sfv_if, &g_cb2_obj, oldcb_page);
            CHECK(hr == E_POINTER && g_cb1_obj.refs == 2 && g_cb2_obj.refs == 1,
                  "SetCallback(protected ppOldCB): hr=0x%08lx cb1=%ld cb2=%ld",
                  (unsigned long)hr, (long)g_cb1_obj.refs, (long)g_cb2_obj.refs);
            VirtualFree(oldcb_page, 0, MEM_RELEASE);
        }
        /* Clear callback */
        hr = ((sfv_SetCallback_t)sfv_vt[27])(sfv_if, NULL, NULL);
        CHECK(hr == S_OK && g_cb1_obj.refs == 1, "SetCallback(NULL) hr=0x%08lx cb1=%ld", (unsigned long)hr, (long)g_cb1_obj.refs);
        ((ts_Release_t)sfv_vt[2])(sfv_if);
    }

    /* (e) Review #3: IFolderView2::GetViewProperty post-PropVariantCopy raw write + PropVariantClear rollback */
    void *fv2 = NULL;
    hr = ((qi_t)sv_vt[0])(sv, &kIID_IFolderView2, &fv2);
    CHECK(hr == S_OK && fv2 != NULL, "QI(IFolderView2) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && fv2) {
        void **fv2_vt = *(void ***)fv2;
        static const uint16_t kEmptyPidl = 0;
        TEST_PROPKEY pk = { { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } }, 42 };
        TEST_PROPVARIANT pv_in;
        memset(&pv_in, 0, sizeof(pv_in));
        pv_in.vt = VT_UNKNOWN;
        pv_in.u.punkVal = &g_pv_unk_obj;
        g_pv_unk_obj.refs = 1;
        g_shl_protect_on_addref = FALSE;
        hr = ((fv2_SetViewProp_t)fv2_vt[19])(fv2, &kEmptyPidl, &pk, &pv_in);
        CHECK(hr == S_OK && g_pv_unk_obj.refs == 2, "SetViewProperty hr=0x%08lx refs=%ld", (unsigned long)hr, (long)g_pv_unk_obj.refs);
        if (hr == S_OK) {
            void *pv_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pv_page != NULL, "VirtualAlloc pv_page");
            if (pv_page) {
                g_shl_protect_addr = pv_page;
                g_shl_protect_on_addref = TRUE;
                hr = ((fv2_GetViewProp_t)fv2_vt[20])(fv2, &kEmptyPidl, &pk, pv_page);
                CHECK(hr == E_POINTER && g_pv_unk_obj.refs == 2,
                      "GetViewProperty(protected ppropvar): hr=0x%08lx refs=%ld expected E_POINTER & refs==2",
                      (unsigned long)hr, (long)g_pv_unk_obj.refs);
                VirtualFree(pv_page, 0, MEM_RELEASE);
            }
        }
        ((ts_Release_t)fv2_vt[2])(fv2);
    }

    ((sv_DestroyViewWindow_t)sv_vt[10])(sv);
    ((ts_Release_t)sv_vt[2])(sv);
    CHECK(g_sf_obj.refs == 1 && g_pv_unk_obj.refs == 1,
          "IShellFolder/PropVar refcount leaked after release (sf=%ld pv=%ld)",
          (long)g_sf_obj.refs, (long)g_pv_unk_obj.refs);
}

int main(int argc, char **argv)
{
    int only = argc > 1 ? atoi(argv[1]) : 0;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (!only || only == 1) test_power_unlisten_suspend();
    if (!only || only == 2) test_taskschd_byref();
    if (!only || only == 3) test_ieframe_querystatuswb_poke();
    if (!only || only == 4) test_shell32_ui_poke();

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H15_CLN_E_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15_CLN_E_1440 OK\n");
    return 0;
}
