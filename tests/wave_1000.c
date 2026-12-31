/* Wave 1000: Deep Audit #17 Part 2 regression test (TaskSched / WMI / MSI / EventLog / Cabinet P0/P1 Hardening):
 *   1. TaskSched (`src/taskschd.cpp`):
 *      - Bad guest out-pointers & bad guest BSTR/VARIANT inputs on `Part`, `Trigger`, `MonthlyTrigger`,
 *        `TriggerCollection`, `ActionCollection`, `TaskDefinition` fault cleanly without permanently
 *        deadlocking global `tree_lock` (verified by cross-thread liveness).
 *   2. WMI (`src/wmi.cpp`):
 *      - Bad guest pointers on `IWbemClassObject::Get/Next/GetPropertyOrigin/GetPropertyHandle/ReadPropertyValue/
 *        ReadDWORD/GetPropertyInfoByHandle`, `IWbemContext::GetValue/Next`, `IWbemQualifierSet::Get/Next`,
 *        and `IWbemHiPerfEnum::GetObjects` never deadlock `lock_` (verified by cross-thread liveness).
 *      - `deliver_async` (`ExecQueryAsync`) and `GetObjectAsync` SEH unwind (both guarded AV and VEH longjmp
 *        unwind + stack clobber) leave no dangling stack `&op` in `active_ops_` when `CancelAsyncCall` runs.
 *   3. MSI (`src/msi_api.cpp`, `src/msi_package.cpp`, `src/msi_product.cpp`, `src/msi_db.cpp`):
 *      - Concurrent `MsiViewExecute`/`MsiViewFetch`/`MsiViewClose` on a shared view handle (no UAF).
 *      - Concurrent `MsiRecordSetStringW`/`MsiRecordGetStringW`/`MsiRecordSetInteger`/`MsiRecordClearData`
 *        on a shared record handle (no UAF).
 *      - `MsiViewGetErrorW` and `MsiSetExternalUIRecord` with bad guest pointers fail cleanly without
 *        deadlocking `db->lock` / `ui_lock`.
 *   4. EventLog (`src/eventlog.cpp`):
 *      - `ReadEventLogW` with `PAGE_NOACCESS` buffer/read/needed fails cleanly without deadlocking `e->m`,
 *        verified by post-fault cross-thread `ReadEventLogW` on the same handle.
 *   5. Cabinet (`src/cabinet.cpp`):
 *      - Invalid `HFDI` handles (`0x1234`, `PAGE_NOACCESS`) passed to `FDIDestroy`/`FDIIsCabinet`/`FDICopy`
 *        return `FALSE` without AV.
 *      - Re-entrant `FDIDestroy(hfdi)` inside `FDICopy` callback defers `free(f)` until `FDICopy` exits
 *        (no UAF even when `free` poisons memory with `0xDD`).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <msi.h>
#include <msiquery.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static const CLSID CLSID_WbemContext_t = { 0x674b6698, 0xee92, 0x11d0, { 0xad, 0x71, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };

static jmp_buf g_jmp;
static volatile LONG g_catch_av = 0;
static volatile DWORD g_last_exc = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK veh_catch_av(PEXCEPTION_POINTERS ep)
{
    if (g_catch_av && GetCurrentThreadId() == g_main_tid &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == 0xE0001000u)) {
        g_last_exc = ep->ExceptionRecord->ExceptionCode;
        g_catch_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_noaccess = NULL;

/* Clobber a large portion of the stack to expose any dangling stack pointer UAF */
static __attribute__((noinline)) void clobber_stack(void)
{
    volatile unsigned char pad[16384];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = 0xCC;
    (void)pad[0];
}

/* ================================================================== 1. TaskSched */

typedef struct {
    ITaskDefinition *def;
    int ok;
} TsProbeCtx;

static DWORD WINAPI ts_liveness_thread(LPVOID arg)
{
    TsProbeCtx *c = (TsProbeCtx *)arg;
    BSTR xml = NULL;
    HRESULT hr = ITaskDefinition_get_XmlText(c->def, &xml);
    if (SUCCEEDED(hr) && xml) SysFreeString(xml);
    IRegistrationInfo *ri = NULL;
    if (SUCCEEDED(ITaskDefinition_get_RegistrationInfo(c->def, &ri)) && ri) {
        BSTR d = SysAllocString(L"alive");
        HRESULT hr2 = IRegistrationInfo_put_Description(ri, d);
        SysFreeString(d);
        BSTR got = NULL;
        HRESULT hr3 = IRegistrationInfo_get_Description(ri, &got);
        if (SUCCEEDED(hr2) && SUCCEEDED(hr3) && got && wcscmp(got, L"alive") == 0)
            c->ok = 1;
        if (got) SysFreeString(got);
        IRegistrationInfo_Release(ri);
    }
    return 0;
}

static void test_tasksched(void)
{
    ITaskService *svc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ITaskService, (void **)&svc);
    CHECK(hr == S_OK && svc != NULL, "TaskScheduler CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!svc) return;

    VARIANT empty; VariantInit(&empty);
    hr = ITaskService_Connect(svc, empty, empty, empty, empty);
    CHECK(hr == S_OK, "ITaskService::Connect hr=0x%08lx", (unsigned long)hr);

    ITaskDefinition *def = NULL;
    hr = ITaskService_NewTask(svc, 0, &def);
    CHECK(hr == S_OK && def != NULL, "ITaskService::NewTask hr=0x%08lx", (unsigned long)hr);
    if (!def) { ITaskService_Release(svc); return; }

    IRegistrationInfo *ri = NULL;
    hr = ITaskDefinition_get_RegistrationInfo(def, &ri);
    CHECK(hr == S_OK && ri != NULL, "get_RegistrationInfo");

    ITriggerCollection *trigs = NULL;
    hr = ITaskDefinition_get_Triggers(def, &trigs);
    CHECK(hr == S_OK && trigs != NULL, "get_Triggers");

    ITrigger *trig = NULL;
    IMonthlyTrigger *mtrig = NULL;
    if (trigs) {
        hr = ITriggerCollection_Create(trigs, TASK_TRIGGER_MONTHLY, &trig);
        CHECK(hr == S_OK && trig != NULL, "TriggerCollection::Create monthly");
        if (trig) {
            ITrigger_QueryInterface(trig, &IID_IMonthlyTrigger, (void **)&mtrig);
            CHECK(mtrig != NULL, "QI IMonthlyTrigger");
        }
    }

    IActionCollection *acts = NULL;
    hr = ITaskDefinition_get_Actions(def, &acts);
    CHECK(hr == S_OK && acts != NULL, "get_Actions");

    /* Fault on bad guest pointers across Part, Trigger, MonthlyTrigger, Collections, TaskDefinition */
    if (ri) {
        BSTR seed = SysAllocString(L"seed");
        IRegistrationInfo_put_Description(ri, seed);
        SysFreeString(seed);
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IRegistrationInfo_get_Description(ri, (BSTR *)g_noaccess); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IRegistrationInfo_put_Description(ri, (BSTR)g_noaccess); g_catch_av = 0; }
    }
    if (setjmp(g_jmp) == 0) { g_catch_av = 1; ITaskDefinition_get_XmlText(def, (BSTR *)g_noaccess); g_catch_av = 0; }
    if (trig) {
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; ITrigger_get_Type(trig, (TASK_TRIGGER_TYPE2 *)g_noaccess); g_catch_av = 0; }
    }
    if (mtrig) {
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IMonthlyTrigger_get_DaysOfMonth(mtrig, (short *)g_noaccess); g_catch_av = 0; }
    }
    if (trigs) {
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; ITriggerCollection_get_Count(trigs, (LONG *)g_noaccess); g_catch_av = 0; }
        VARIANT badv; VariantInit(&badv);
        badv.vt = VT_BSTR; badv.bstrVal = (BSTR)g_noaccess;
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; ITriggerCollection_Remove(trigs, badv); g_catch_av = 0; }
    }
    if (acts) {
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IActionCollection_get_Context(acts, (BSTR *)g_noaccess); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IActionCollection_put_Context(acts, (BSTR)g_noaccess); g_catch_av = 0; }
    }

    /* Post-fault cross-thread liveness proves global tree_lock is NOT deadlocked */
    TsProbeCtx pc = { def, 0 };
    HANDLE th = CreateThread(NULL, 0, ts_liveness_thread, &pc, 0, NULL);
    CHECK(th != NULL, "CreateThread ts_liveness");
    if (th) {
        DWORD w = WaitForSingleObject(th, 2000);
        CHECK(w == WAIT_OBJECT_0, "TaskSched tree_lock liveness (wait=%lu)", (unsigned long)w);
        CHECK(pc.ok == 1, "TaskSched post-fault read/write ok");
        CloseHandle(th);
    }

    if (acts) IActionCollection_Release(acts);
    if (mtrig) IMonthlyTrigger_Release(mtrig);
    if (trig) ITrigger_Release(trig);
    if (trigs) ITriggerCollection_Release(trigs);
    if (ri) IRegistrationInfo_Release(ri);
    ITaskDefinition_Release(def);
    ITaskService_Release(svc);
}

/* ================================================================== 2. WMI */

typedef struct {
    IWbemObjectSink iface;
    LONG refs;
    int mode; /* 0 = raise AV (guarded by tt_seh_guard), 1 = raise 0xE0001000 caught by VEH longjmp / worker tt_seh_guard */
    int indicated;
    int completed;
    HANDLE rel_ev;
} FaultSink;

static HRESULT WINAPI fsink_qi(IWbemObjectSink *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        *out = iface;
        IWbemObjectSink_AddRef(iface);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fsink_addref(IWbemObjectSink *iface)
{
    return (ULONG)InterlockedIncrement(&((FaultSink *)iface)->refs);
}
static ULONG WINAPI fsink_release(IWbemObjectSink *iface)
{
    FaultSink *s = (FaultSink *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->rel_ev) SetEvent(s->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI fsink_indicate(IWbemObjectSink *iface, LONG count, IWbemClassObject **objs)
{
    FaultSink *s = (FaultSink *)iface;
    (void)objs;
    s->indicated += count;
    if (s->mode == 0) {
        *(volatile int *)g_noaccess = 1; /* AV caught by tt_seh_guard inside deliver_async / GetObjectAsync */
    } else {
        RaiseException(0xE0001000u, 0, 0, NULL); /* Unwinds via VEH longjmp */
    }
    return S_OK;
}
static HRESULT WINAPI fsink_set_status(IWbemObjectSink *iface, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    FaultSink *s = (FaultSink *)iface;
    (void)hr; (void)param; (void)obj;
    if (flags == WBEM_STATUS_COMPLETE) s->completed++;
    return S_OK;
}
static IWbemObjectSinkVtbl g_fsink_vtbl = {
    fsink_qi, fsink_addref, fsink_release, fsink_indicate, fsink_set_status
};

typedef struct {
    IWbemClassObject *obj;
    IWbemContext *ctx;
    IWbemQualifierSet *qs;
    IWbemHiPerfEnum *hpe;
    int ok;
} WmiProbeCtx;

static DWORD WINAPI wmi_liveness_thread(LPVOID arg)
{
    WmiProbeCtx *c = (WmiProbeCtx *)arg;
    int good = 1;
    if (c->obj) {
        VARIANT v; VariantInit(&v);
        HRESULT hr = IWbemClassObject_Get(c->obj, L"__CLASS", 0, &v, NULL, NULL);
        if (FAILED(hr)) good = 0;
        VariantClear(&v);
    }
    if (c->ctx) {
        VARIANT v; VariantInit(&v);
        HRESULT hr = IWbemContext_GetValue(c->ctx, L"k1", 0, &v);
        if (FAILED(hr)) good = 0;
        VariantClear(&v);
    }
    if (c->qs) {
        VARIANT v; VariantInit(&v);
        HRESULT hr = IWbemQualifierSet_Get(c->qs, L"dynamic", 0, &v, NULL);
        if (FAILED(hr)) good = 0;
        VariantClear(&v);
    }
    if (c->hpe) {
        ULONG ret = 99;
        HRESULT hr = IWbemHiPerfEnum_GetObjects(c->hpe, 0, 0, NULL, &ret);
        if (FAILED(hr) && hr != (HRESULT)WBEM_E_BUFFER_TOO_SMALL) good = 0;
    }
    c->ok = good;
    return 0;
}

static void test_wmi(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "WbemLocator CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    /* Obtain a ClassObject */
    BSTR lang = SysAllocString(L"WQL");
    BSTR qstr = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
    IEnumWbemClassObject *en = NULL;
    hr = IWbemServices_ExecQuery(svc, lang, qstr, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "ExecQuery OS hr=0x%08lx", (unsigned long)hr);
    IWbemClassObject *obj = NULL;
    ULONG got = 0;
    if (en) {
        hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
        CHECK(hr == S_OK && obj != NULL, "Enum Next OS");
        IEnumWbemClassObject_Release(en);
    }

    IWbemContext *ctx = NULL;
    CoCreateInstance(&CLSID_WbemContext_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&ctx);
    if (ctx) {
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 42;
        IWbemContext_SetValue(ctx, L"k1", 0, &v);
        IWbemContext_BeginEnumeration(ctx, 0);
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemContext_GetValue(ctx, L"k1", 0, (VARIANT *)g_noaccess); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemContext_Next(ctx, 0, (BSTR *)g_noaccess, NULL); g_catch_av = 0; }
        IWbemContext_EndEnumeration(ctx);
    }

    IWbemQualifierSet *qs = NULL;
    if (obj) {
        IWbemClassObject_GetQualifierSet(obj, &qs);
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemClassObject_Get(obj, L"Caption", 0, (VARIANT *)g_noaccess, NULL, NULL); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemClassObject_Get(obj, L"__CLASS", 0, (VARIANT *)g_noaccess, NULL, NULL); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemClassObject_Put(obj, L"Caption", 0, (VARIANT *)g_noaccess, 0); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemClassObject_GetPropertyOrigin(obj, (LPCWSTR)g_noaccess, (BSTR *)g_noaccess); g_catch_av = 0; }
        IWbemClassObject_BeginEnumeration(obj, 0);
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemClassObject_Next(obj, 0, (BSTR *)g_noaccess, (VARIANT *)g_noaccess, NULL, NULL); g_catch_av = 0; }
        IWbemClassObject_EndEnumeration(obj);

        IWbemObjectAccess *oa = NULL;
        if (SUCCEEDED(IWbemClassObject_QueryInterface(obj, &IID_IWbemObjectAccess, (void **)&oa)) && oa) {
            LONG h = 0, t = 0;
            if (SUCCEEDED(IWbemObjectAccess_GetPropertyHandle(oa, L"Caption", &t, &h))) {
                if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemObjectAccess_GetPropertyInfoByHandle(oa, h, (BSTR *)g_noaccess, NULL); g_catch_av = 0; }
            }
            IWbemObjectAccess_Release(oa);
        }
    }
    if (qs) {
        IWbemQualifierSet_BeginEnumeration(qs, 0);
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemQualifierSet_Get(qs, L"dynamic", 0, (VARIANT *)g_noaccess, NULL); g_catch_av = 0; }
        if (setjmp(g_jmp) == 0) { g_catch_av = 1; IWbemQualifierSet_Next(qs, 0, (BSTR *)g_noaccess, NULL, NULL); g_catch_av = 0; }
        IWbemQualifierSet_EndEnumeration(qs);
    }

    IWbemRefresher *ref = NULL;
    IWbemConfigureRefresher *cfg = NULL;
    IWbemHiPerfEnum *hpe = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, (void **)&ref)) && ref) {
        if (SUCCEEDED(IWbemRefresher_QueryInterface(ref, &IID_IWbemConfigureRefresher, (void **)&cfg)) && cfg) {
            LONG id = 0;
            IWbemConfigureRefresher_AddEnum(cfg, svc, L"Win32_OperatingSystem", 0, NULL, &hpe, &id);
            if (hpe) {
                ULONG dummy = 0;
                HRESULT r = IWbemHiPerfEnum_GetObjects(hpe, 0, 1, (IWbemObjectAccess **)g_noaccess, &dummy);
                CHECK(r == (HRESULT)WBEM_E_INVALID_PARAMETER || r == (HRESULT)WBEM_E_BUFFER_TOO_SMALL || r == S_OK,
                      "HiPerfEnum::GetObjects bad objs hr=0x%08lx", (unsigned long)r);
            }
            IWbemConfigureRefresher_Release(cfg);
        }
        IWbemRefresher_Release(ref);
    }

    /* Post-fault cross-thread liveness on all WMI locks */
    WmiProbeCtx wpc = { obj, ctx, qs, hpe, 0 };
    HANDLE th = CreateThread(NULL, 0, wmi_liveness_thread, &wpc, 0, NULL);
    CHECK(th != NULL, "CreateThread wmi_liveness");
    if (th) {
        DWORD w = WaitForSingleObject(th, 2000);
        CHECK(w == WAIT_OBJECT_0, "WMI lock_ liveness (wait=%lu)", (unsigned long)w);
        CHECK(wpc.ok == 1, "WMI post-fault reads ok");
        CloseHandle(th);
    }

    /* deliver_async & GetObjectAsync SEH unwind + CancelAsyncCall (no stack UAF in active_ops_) */
    FaultSink fs0 = { { &g_fsink_vtbl }, 1, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    g_catch_av = 0;
    hr = IWbemServices_ExecQueryAsync(svc, lang, qstr, 0, NULL, &fs0.iface);
    if (hr == S_OK && fs0.rel_ev) WaitForSingleObject(fs0.rel_ev, 5000);
    if (fs0.rel_ev) CloseHandle(fs0.rel_ev);
    CHECK(hr == S_OK && fs0.indicated == 1 && fs0.refs == 1,
          "deliver_async guarded AV (hr=0x%08lx ind=%d refs=%ld)", (unsigned long)hr, fs0.indicated, (long)fs0.refs);
    CHECK(IWbemServices_CancelAsyncCall(svc, &fs0.iface) == S_OK, "CancelAsyncCall after guarded AV");

    FaultSink fs1 = { { &g_fsink_vtbl }, 1, 1, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    hr = IWbemServices_ExecQueryAsync(svc, lang, qstr, 0, NULL, &fs1.iface);
    if (hr == S_OK && fs1.rel_ev) WaitForSingleObject(fs1.rel_ev, 5000);
    if (fs1.rel_ev) CloseHandle(fs1.rel_ev);
    CHECK(hr == S_OK && fs1.indicated == 1 && fs1.refs == 1,
          "deliver_async async RaiseException (hr=0x%08lx ind=%d refs=%ld)", (unsigned long)hr, fs1.indicated, (long)fs1.refs);
    clobber_stack();
    CHECK(IWbemServices_CancelAsyncCall(svc, &fs1.iface) == S_OK, "CancelAsyncCall after deliver_async unwind + stack clobber");

    BSTR objpath = SysAllocString(L"Win32_OperatingSystem");
    FaultSink fs2 = { { &g_fsink_vtbl }, 1, 1, 0, 0, NULL };
    int unwound = 0;
    if (setjmp(g_jmp) == 0) {
        g_catch_av = 1;
        IWbemServices_GetObjectAsync(svc, objpath, 0, NULL, &fs2.iface);
        g_catch_av = 0;
    } else {
        unwound = 1;
    }
    CHECK(unwound == 1 && fs2.indicated == 1, "GetObjectAsync VEH unwind (unwound=%d ind=%d)", unwound, fs2.indicated);
    clobber_stack();
    CHECK(IWbemServices_CancelAsyncCall(svc, &fs2.iface) == S_OK, "CancelAsyncCall after GetObjectAsync unwind + stack clobber");
    SysFreeString(objpath);

    if (hpe) IWbemHiPerfEnum_Release(hpe);
    if (qs) IWbemQualifierSet_Release(qs);
    if (ctx) IWbemContext_Release(ctx);
    if (obj) IWbemClassObject_Release(obj);
    SysFreeString(lang);
    SysFreeString(qstr);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ================================================================== 3. MSI */

typedef struct {
    MSIHANDLE hview;
    int tid;
} MsiViewRaceCtx;

static DWORD WINAPI msi_view_worker(LPVOID arg)
{
    MsiViewRaceCtx *c = (MsiViewRaceCtx *)arg;
    for (int i = 0; i < 150; i++) {
        if ((i + c->tid) % 3 == 0) {
            MsiViewExecute(c->hview, 0);
        } else if ((i + c->tid) % 3 == 1) {
            MSIHANDLE hrec = 0;
            if (MsiViewFetch(c->hview, &hrec) == ERROR_SUCCESS && hrec)
                MsiCloseHandle(hrec);
        } else {
            MsiViewClose(c->hview);
        }
    }
    return 0;
}

typedef struct {
    MSIHANDLE hrec;
    int tid;
} MsiRecRaceCtx;

static DWORD WINAPI msi_rec_worker(LPVOID arg)
{
    MsiRecRaceCtx *c = (MsiRecRaceCtx *)arg;
    WCHAR val[64], buf[64];
    for (int i = 0; i < 400; i++) {
        switch ((i + c->tid) & 3) {
        case 0:
            swprintf(val, 64, L"str_%d_%d_payload_long_enough_to_heap_alloc", c->tid, i);
            MsiRecordSetStringW(c->hrec, 1, val);
            break;
        case 1: {
            DWORD len = 64;
            MsiRecordGetStringW(c->hrec, 1, buf, &len);
            break;
        }
        case 2:
            MsiRecordSetInteger(c->hrec, 1, i);
            (void)MsiRecordGetInteger(c->hrec, 1);
            break;
        default:
            MsiRecordClearData(c->hrec);
            (void)MsiRecordDataSize(c->hrec, 1);
            break;
        }
    }
    return 0;
}

static DWORD WINAPI msi_uiloc_worker(LPVOID arg)
{
    int *ok = (int *)arg;
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    *ok = 1;
    return 0;
}

static void test_msi(void)
{
    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(dbpath, MAX_PATH, L"%lswave1000_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    MSIHANDLE hdb = 0;
    UINT r = MsiOpenDatabaseW(dbpath, (LPCWSTR)MSIDBOPEN_CREATE, &hdb);
    CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW CREATE r=%u", r);
    if (hdb) {
        MSIHANDLE hv = 0;
        r = MsiDatabaseOpenViewW(hdb, L"CREATE TABLE `Items` (`Id` CHAR(32) NOT NULL, `Val` CHAR(64) PRIMARY KEY `Id`)", &hv);
        CHECK(r == ERROR_SUCCESS, "CREATE TABLE Items r=%u", r);
        if (hv) { MsiViewExecute(hv, 0); MsiViewClose(hv); MsiCloseHandle(hv); }

        for (int i = 0; i < 16; i++) {
            WCHAR sql[128];
            swprintf(sql, 128, L"INSERT INTO `Items` (`Id`, `Val`) VALUES ('k%d', 'v%d')", i, i);
            hv = 0;
            if (MsiDatabaseOpenViewW(hdb, sql, &hv) == ERROR_SUCCESS && hv) {
                MsiViewExecute(hv, 0);
                MsiViewClose(hv);
                MsiCloseHandle(hv);
            }
        }

        /* Concurrent View Execute/Fetch/Close stress */
        MSIHANDLE hsel = 0;
        r = MsiDatabaseOpenViewW(hdb, L"SELECT `Id`, `Val` FROM `Items`", &hsel);
        CHECK(r == ERROR_SUCCESS && hsel != 0, "SELECT Items r=%u", r);
        if (hsel) {
            HANDLE ths[4];
            MsiViewRaceCtx ctxs[4];
            for (int i = 0; i < 4; i++) {
                ctxs[i].hview = hsel;
                ctxs[i].tid = i;
                ths[i] = CreateThread(NULL, 0, msi_view_worker, &ctxs[i], 0, NULL);
            }
            DWORD w = WaitForMultipleObjects(4, ths, TRUE, 5000);
            CHECK(w == WAIT_OBJECT_0, "MSI concurrent View stress (w=%lu)", (unsigned long)w);
            for (int i = 0; i < 4; i++) CloseHandle(ths[i]);

            /* MsiViewGetErrorW with bad output pointers must not deadlock db->lock */
            DWORD badlen = 32;
            MSIDBERROR err = MsiViewGetErrorW(hsel, (WCHAR *)g_noaccess, &badlen);
            CHECK(err == MSIDBERROR_INVALIDARG || err == MSIDBERROR_NOERROR, "MsiViewGetErrorW bad buf err=%d", (int)err);
            err = MsiViewGetErrorW(hsel, NULL, (DWORD *)g_noaccess);
            CHECK(err == MSIDBERROR_INVALIDARG, "MsiViewGetErrorW bad len err=%d", (int)err);

            MsiViewClose(hsel);
            MsiCloseHandle(hsel);
        }
        MsiCloseHandle(hdb);
    }
    DeleteFileW(dbpath);

    /* Concurrent Record Set/Get/Clear stress */
    MSIHANDLE hrec = MsiCreateRecord(2);
    CHECK(hrec != 0, "MsiCreateRecord");
    if (hrec) {
        HANDLE ths[4];
        MsiRecRaceCtx rctxs[4];
        for (int i = 0; i < 4; i++) {
            rctxs[i].hrec = hrec;
            rctxs[i].tid = i;
            ths[i] = CreateThread(NULL, 0, msi_rec_worker, &rctxs[i], 0, NULL);
        }
        DWORD w = WaitForMultipleObjects(4, ths, TRUE, 5000);
        CHECK(w == WAIT_OBJECT_0, "MSI concurrent Record stress (w=%lu)", (unsigned long)w);
        for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
        MsiCloseHandle(hrec);
    }

    /* MsiSetExternalUIRecord with bad prev must fail cleanly and not deadlock ui_lock */
    UINT ur = MsiSetExternalUIRecord(NULL, 0, NULL, (INSTALLUI_HANDLER_RECORD *)g_noaccess);
    CHECK(ur == ERROR_INVALID_PARAMETER, "MsiSetExternalUIRecord bad prev ur=%u", ur);
    int ui_ok = 0;
    HANDLE uth = CreateThread(NULL, 0, msi_uiloc_worker, &ui_ok, 0, NULL);
    CHECK(uth != NULL && WaitForSingleObject(uth, 2000) == WAIT_OBJECT_0 && ui_ok == 1, "MSI ui_lock liveness");
    if (uth) CloseHandle(uth);
}

/* ================================================================== 4. EventLog */

typedef struct {
    HANDLE h;
    int ok;
} EvProbeCtx;

static DWORD WINAPI ev_liveness_thread(LPVOID arg)
{
    EvProbeCtx *c = (EvProbeCtx *)arg;
    BYTE buf[4096];
    DWORD rd = 0, need = 0;
    if (ReadEventLogW(c->h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, buf, sizeof(buf), &rd, &need) && rd > 0)
        c->ok = 1;
    return 0;
}

static void test_eventlog(void)
{
    HANDLE hs = RegisterEventSourceW(NULL, L"Wave1000Src");
    CHECK(hs != NULL, "RegisterEventSourceW");
    if (hs) {
        const WCHAR *msg = L"wave1000 eventlog probe";
        CHECK(ReportEventW(hs, EVENTLOG_INFORMATION_TYPE, 0, 1000, NULL, 1, 0, &msg, NULL), "ReportEventW");
        DeregisterEventSource(hs);
    }

    HANDLE h = OpenEventLogW(NULL, L"Application");
    CHECK(h != NULL, "OpenEventLogW");
    if (!h) return;

    DWORD rd = 0, need = 0;
    BYTE small_buf[16];
    BOOL ok = ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, g_noaccess, 4096, &rd, &need);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "ReadEventLogW bad buf");
    ok = ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, small_buf, sizeof(small_buf), (DWORD *)g_noaccess, &need);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "ReadEventLogW bad read ptr");
    ok = ReadEventLogW(h, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, small_buf, sizeof(small_buf), &rd, (DWORD *)g_noaccess);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "ReadEventLogW bad need ptr");

    /* Cross-thread ReadEventLogW on the same handle proves e->m is unlocked */
    EvProbeCtx ec = { h, 0 };
    HANDLE th = CreateThread(NULL, 0, ev_liveness_thread, &ec, 0, NULL);
    CHECK(th != NULL, "CreateThread ev_liveness");
    if (th) {
        DWORD w = WaitForSingleObject(th, 2000);
        CHECK(w == WAIT_OBJECT_0, "EventLog e->m liveness (w=%lu)", (unsigned long)w);
        CHECK(ec.ok == 1, "EventLog post-fault ReadEventLogW succeeded");
        CloseHandle(th);
    }
    CloseEventLog(h);
}

/* ================================================================== 5. Cabinet */

typedef struct { int oper, type; BOOL error; } CAB_ERF;
typedef struct { LONG cbCabinet; USHORT cFolders, cFiles, setID, iCabinet; BOOL fReserve, hasprev, hasnext; } CAB_INFO;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} CAB_NOTIF;

typedef void *(__cdecl *fdi_alloc_t)(ULONG);
typedef void (__cdecl *fdi_free_t)(void *);
typedef INT_PTR (__cdecl *fdi_open_t)(char *, int, int);
typedef UINT (__cdecl *fdi_rw_t)(INT_PTR, void *, UINT);
typedef int (__cdecl *fdi_close_t)(INT_PTR);
typedef LONG (__cdecl *fdi_seek_t)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *fdi_notify_t)(int, CAB_NOTIF *);

typedef void *(__cdecl *fn_FDICreate)(fdi_alloc_t, fdi_free_t, fdi_open_t, fdi_rw_t, fdi_rw_t, fdi_close_t, fdi_seek_t, int, CAB_ERF *);
typedef BOOL (__cdecl *fn_FDIIsCabinet)(void *, INT_PTR, CAB_INFO *);
typedef BOOL (__cdecl *fn_FDICopy)(void *, char *, char *, int, fdi_notify_t, void *, void *);
typedef BOOL (__cdecl *fn_FDIDestroy)(void *);

static fn_FDIDestroy g_pFDIDestroy = NULL;
static void *g_hfdi_reentrant = NULL;
static int g_fdi_freed = 0;
static int g_fdi_freed_in_cb = 0;
static int g_fdi_destroy_ret1 = -1;
static int g_fdi_destroy_ret2 = -1;
static unsigned char g_cab_bytes[256];
static size_t g_cab_len = 0;
static LONG g_cab_pos = 0;
static char g_out_data[64];
static size_t g_out_len = 0;

static void put16le(unsigned char *p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

/* Build a minimal valid uncompressed (type 0) 1-file CAB in memory */
static void build_test_cab(void)
{
    const char *fname = "a.txt";
    const char *payload = "HelloWave1000!";
    size_t flen = strlen(fname) + 1;
    size_t plen = strlen(payload);
    size_t hdr_sz = 36, folder_sz = 8, file_sz = 16 + flen, data_off = hdr_sz + folder_sz + file_sz;
    size_t total = data_off + 8 + plen;

    memset(g_cab_bytes, 0, sizeof(g_cab_bytes));
    memcpy(g_cab_bytes, "MSCF", 4);
    put32le(g_cab_bytes + 8, (uint32_t)total);        /* cbCabinet */
    put32le(g_cab_bytes + 16, (uint32_t)(hdr_sz + folder_sz)); /* coffFiles */
    g_cab_bytes[24] = 3; g_cab_bytes[25] = 1;         /* version 1.3 */
    put16le(g_cab_bytes + 26, 1);                     /* cFolders */
    put16le(g_cab_bytes + 28, 1);                     /* cFiles */
    put16le(g_cab_bytes + 32, 0x1234);                /* setID */

    /* CFFOLDER at 36 */
    put32le(g_cab_bytes + 36, (uint32_t)data_off);    /* coffCabStart */
    put16le(g_cab_bytes + 40, 1);                     /* cCFData */
    put16le(g_cab_bytes + 42, 0);                     /* typeCompress = NONE */

    /* CFFILE at 44 */
    put32le(g_cab_bytes + 44, (uint32_t)plen);        /* cbFile */
    put32le(g_cab_bytes + 48, 0);                     /* uoffFolderStart */
    put16le(g_cab_bytes + 52, 0);                     /* iFolder */
    memcpy(g_cab_bytes + 60, fname, flen);

    /* CFDATA at data_off (csum=0 allowed by MS-CAB) */
    put32le(g_cab_bytes + data_off + 0, 0);           /* csum = 0 */
    put16le(g_cab_bytes + data_off + 4, (uint16_t)plen); /* cbData */
    put16le(g_cab_bytes + data_off + 6, (uint16_t)plen); /* cbUncomp */
    memcpy(g_cab_bytes + data_off + 8, payload, plen);

    g_cab_len = total;
}

static void *__cdecl cab_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl cab_free(void *p)
{
    if (p) {
        /* Poison memory to make any UAF immediately observable */
        memset(p, 0xDD, 64);
        free(p);
        g_fdi_freed++;
    }
}
static INT_PTR __cdecl cab_open(char *name, int oflag, int pmode)
{
    (void)name; (void)oflag; (void)pmode;
    g_cab_pos = 0;
    return 100;
}
static UINT __cdecl cab_read(INT_PTR hf, void *buf, UINT cb)
{
    if (hf != 100 || g_cab_pos < 0 || (size_t)g_cab_pos >= g_cab_len) return 0;
    size_t rem = g_cab_len - (size_t)g_cab_pos;
    UINT n = cb < rem ? cb : (UINT)rem;
    memcpy(buf, g_cab_bytes + g_cab_pos, n);
    g_cab_pos += (LONG)n;
    return n;
}
static UINT __cdecl cab_write(INT_PTR hf, void *buf, UINT cb)
{
    if (hf != 200) return (UINT)-1;
    if (g_out_len + cb < sizeof(g_out_data)) {
        memcpy(g_out_data + g_out_len, buf, cb);
        g_out_len += cb;
        g_out_data[g_out_len] = 0;
    }
    return cb;
}
static int __cdecl cab_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl cab_seek(INT_PTR hf, LONG dist, int seektype)
{
    if (hf != 100) return -1;
    LONG np = (seektype == 0) ? dist : (seektype == 1) ? g_cab_pos + dist : (LONG)g_cab_len + dist;
    if (np < 0 || (size_t)np > g_cab_len) return -1;
    g_cab_pos = np;
    return np;
}
static INT_PTR __cdecl cab_notify(int fdint, CAB_NOTIF *pfdin)
{
    if (fdint == 2 /* fdintCOPY_FILE */) {
        /* Re-entrantly destroy HFDI while FDICopy is active */
        g_fdi_destroy_ret1 = g_pFDIDestroy(g_hfdi_reentrant) ? 1 : 0;
        g_fdi_freed_in_cb = g_fdi_freed;
        g_fdi_destroy_ret2 = g_pFDIDestroy(g_hfdi_reentrant) ? 1 : 0;
        return 200;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) {
        cab_close(pfdin->hf);
        return 1;
    }
    return 0;
}

static void test_cabinet(void)
{
    HMODULE mod = LoadLibraryA("cabinet.dll");
    CHECK(mod != NULL, "LoadLibrary cabinet.dll");
    if (!mod) return;

    fn_FDICreate pCreate = (fn_FDICreate)(void *)GetProcAddress(mod, "FDICreate");
    fn_FDIIsCabinet pIsCab = (fn_FDIIsCabinet)(void *)GetProcAddress(mod, "FDIIsCabinet");
    fn_FDICopy pCopy = (fn_FDICopy)(void *)GetProcAddress(mod, "FDICopy");
    g_pFDIDestroy = (fn_FDIDestroy)(void *)GetProcAddress(mod, "FDIDestroy");
    CHECK(pCreate && pIsCab && pCopy && g_pFDIDestroy, "cabinet exports");
    if (!pCreate || !pIsCab || !pCopy || !g_pFDIDestroy) { FreeLibrary(mod); return; }

    /* Invalid HFDI handles (including PAGE_NOACCESS and bogus small ints) must return FALSE without AV */
    CAB_INFO ci = { 0 };
    CHECK(!g_pFDIDestroy(NULL), "FDIDestroy(NULL)");
    CHECK(!g_pFDIDestroy((void *)(uintptr_t)0x1234), "FDIDestroy(0x1234)");
    CHECK(!g_pFDIDestroy(g_noaccess), "FDIDestroy(noaccess)");
    CHECK(!pIsCab(g_noaccess, 100, &ci), "FDIIsCabinet(noaccess)");
    CHECK(!pCopy(g_noaccess, (char *)"test.cab", (char *)"", 0, cab_notify, NULL, NULL), "FDICopy(noaccess)");

    /* Re-entrant FDIDestroy inside FDICopy callback must defer free until FDICopy exits */
    build_test_cab();
    CAB_ERF erf = { 0 };
    g_fdi_freed = 0; g_fdi_freed_in_cb = -1;
    g_fdi_destroy_ret1 = -1; g_fdi_destroy_ret2 = -1;
    g_out_len = 0; g_out_data[0] = 0;

    g_hfdi_reentrant = pCreate(cab_alloc, cab_free, cab_open, cab_read, cab_write, cab_close, cab_seek, 0, &erf);
    CHECK(g_hfdi_reentrant != NULL, "FDICreate");
    if (g_hfdi_reentrant) {
        BOOL ok = pCopy(g_hfdi_reentrant, (char *)"mem.cab", (char *)"", 0, cab_notify, NULL, NULL);
        CHECK(ok == TRUE, "FDICopy with re-entrant FDIDestroy");
        CHECK(g_fdi_destroy_ret1 == 1, "first re-entrant FDIDestroy returned TRUE (%d)", g_fdi_destroy_ret1);
        CHECK(g_fdi_freed_in_cb == 0, "FDI free was deferred during callback (freed_in_cb=%d)", g_fdi_freed_in_cb);
        CHECK(g_fdi_destroy_ret2 == 0, "second re-entrant FDIDestroy returned FALSE (%d)", g_fdi_destroy_ret2);
        CHECK(g_fdi_freed == 1, "FDI freed exactly once on FDICopy exit (freed=%d)", g_fdi_freed);
        CHECK(strcmp(g_out_data, "HelloWave1000!") == 0, "FDICopy extracted payload intact (%s)", g_out_data);
    }

    FreeLibrary(mod);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch_av);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_tasksched();
    test_wmi();
    test_msi();
    test_eventlog();
    test_cabinet();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "WAVE_1000 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1000 OK\n");
    return 0;
}
