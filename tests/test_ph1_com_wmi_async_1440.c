/*
 * Regression tests for PH1-COM-07: true asynchronous WMI ExecQueryAsync,
 * CreateInstanceEnumAsync, CreateClassEnumAsync, pooled worker reuse,
 * COM MTA worker delivery, STA caller compatibility, and CancelAsyncCall.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef struct AsyncSink {
    IWbemObjectSink iface;
    volatile LONG refs;
    volatile LONG indicated;
    volatile LONG progress;
    volatile LONG completed;
    HRESULT final_hr;
    DWORD indicate_tid;
    DWORD status_tid;
    int worker_in_mta;
    HANDLE entered_ev;      /* signaled on first Indicate */
    HANDLE gate_ev;         /* if non-NULL, first Indicate waits on this */
    HANDLE done_ev;         /* signaled on SetStatus(WBEM_STATUS_COMPLETE) */
    HANDLE rel_ev;          /* signaled when Release drops refs to 1 */
    IWbemServices *cancel_svc; /* if non-NULL, CancelAsyncCall inside first Indicate */
    int exit_in_indicate;      /* if non-zero, call ExitThread(0) inside first Indicate */
    IWbemServices *nested_svc; /* if non-NULL, submit and wait on nested ExecQueryAsync inside Indicate */
    BSTR nested_wql;
    BSTR nested_q;
    struct AsyncSink *nested_sink;
    HRESULT nested_hr;
} AsyncSink;

static HRESULT WINAPI as_qi(IWbemObjectSink *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        *out = self;
        IWbemObjectSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI as_addref(IWbemObjectSink *self)
{
    return (ULONG)InterlockedIncrement(&((AsyncSink *)self)->refs);
}

static ULONG WINAPI as_release(IWbemObjectSink *self)
{
    AsyncSink *s = (AsyncSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 1 && s->rel_ev) SetEvent(s->rel_ev);
    return (ULONG)r;
}

static HRESULT WINAPI as_indicate(IWbemObjectSink *self, LONG count, IWbemClassObject **objs)
{
    AsyncSink *s = (AsyncSink *)self;
    LONG prev = InterlockedExchangeAdd(&s->indicated, count);
    if (prev == 0) {
        s->indicate_tid = GetCurrentThreadId();
        /* Verify worker runs in COM MTA: CoInitializeEx(STA) must return RPC_E_CHANGED_MODE. */
        HRESULT ci = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (ci == RPC_E_CHANGED_MODE) s->worker_in_mta = 1;
        else if (SUCCEEDED(ci)) CoUninitialize();
        if (s->entered_ev) SetEvent(s->entered_ev);
        if (s->gate_ev) WaitForSingleObject(s->gate_ev, 5000);
        if (s->exit_in_indicate) ExitThread(0);
        if (s->nested_svc && s->nested_sink) {
            IWbemServices *nsvc = s->nested_svc;
            AsyncSink *nsink = s->nested_sink;
            s->nested_svc = NULL;
            s->nested_hr = IWbemServices_ExecQueryAsync(nsvc, s->nested_wql, s->nested_q, 0, NULL, &nsink->iface);
            if (s->nested_hr == S_OK && nsink->rel_ev)
                WaitForSingleObject(nsink->rel_ev, 5000);
        }
        if (s->cancel_svc) {
            IWbemServices *svc = s->cancel_svc;
            s->cancel_svc = NULL;
            CHECK(IWbemServices_CancelAsyncCall(svc, self) == S_OK, "re-entrant CancelAsyncCall");
        }
    }
    if (count > 0 && objs && objs[0]) {
        VARIANT v; VariantInit(&v);
        HRESULT ghr = IWbemClassObject_Get(objs[0], L"__CLASS", 0, &v, NULL, NULL);
        CHECK(ghr == S_OK && V_VT(&v) == VT_BSTR && SysStringLen(V_BSTR(&v)) > 0,
              "Indicate __CLASS hr=0x%08lx vt=%u", (unsigned long)ghr, (unsigned)V_VT(&v));
        VariantClear(&v);
    }
    return S_OK;
}

static HRESULT WINAPI as_set_status(IWbemObjectSink *self, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    AsyncSink *s = (AsyncSink *)self;
    (void)param; (void)obj;
    if (flags == WBEM_STATUS_PROGRESS) {
        InterlockedIncrement(&s->progress);
    } else if (flags == WBEM_STATUS_COMPLETE) {
        s->status_tid = GetCurrentThreadId();
        s->final_hr = hr;
        InterlockedIncrement(&s->completed);
        if (s->done_ev) SetEvent(s->done_ev);
    }
    return S_OK;
}

static IWbemObjectSinkVtbl g_as_vtbl = { as_qi, as_addref, as_release, as_indicate, as_set_status };

static void sink_init(AsyncSink *s, int with_gate)
{
    memset(s, 0, sizeof *s);
    s->iface.lpVtbl = &g_as_vtbl;
    s->refs = 1;
    s->final_hr = E_FAIL;
    s->entered_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    s->gate_ev = with_gate ? CreateEventW(NULL, TRUE, FALSE, NULL) : NULL;
    s->done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    s->rel_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
}

static void sink_destroy(AsyncSink *s)
{
    if (s->entered_ev) CloseHandle(s->entered_ev);
    if (s->gate_ev) CloseHandle(s->gate_ev);
    if (s->done_ev) CloseHandle(s->done_ev);
    if (s->rel_ev) CloseHandle(s->rel_ev);
}

typedef struct StaCtx {
    int ok;
} StaCtx;

static DWORD WINAPI sta_thread_proc(void *arg)
{
    StaCtx *ctx = (StaCtx *)arg;
    DWORD sta_tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "STA CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "STA CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svc = NULL;
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc != NULL, "STA ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (svc) {
            BSTR wql = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
            BSTR cls = SysAllocString(L"Win32_OperatingSystem");

            AsyncSink s;
            sink_init(&s, 1);
            hr = IWbemServices_ExecQueryAsync(svc, wql, q, 0, NULL, &s.iface);
            CHECK(hr == S_OK, "STA ExecQueryAsync hr=0x%08lx", (unsigned long)hr);
            CHECK(WaitForSingleObject(s.done_ev, 0) == WAIT_TIMEOUT, "STA ExecQueryAsync must not block caller");
            SetEvent(s.gate_ev);
            CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "STA ExecQueryAsync wait");
            CHECK(s.indicated == 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
                  s.indicate_tid != sta_tid && s.status_tid != sta_tid && s.worker_in_mta == 1,
                  "STA ExecQueryAsync ind=%ld comp=%ld hr=0x%08lx refs=%ld tid=%lu/%lu mta=%d",
                  s.indicated, s.completed, (unsigned long)s.final_hr, s.refs,
                  (unsigned long)s.indicate_tid, (unsigned long)sta_tid, s.worker_in_mta);
            sink_destroy(&s);

            sink_init(&s, 1);
            hr = IWbemServices_CreateInstanceEnumAsync(svc, cls, 0, NULL, &s.iface);
            CHECK(hr == S_OK, "STA CreateInstanceEnumAsync hr=0x%08lx", (unsigned long)hr);
            SetEvent(s.gate_ev);
            CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "STA CreateInstanceEnumAsync wait");
            CHECK(s.indicated == 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
                  s.indicate_tid != sta_tid,
                  "STA CreateInstanceEnumAsync ind=%ld comp=%ld hr=0x%08lx refs=%ld",
                  s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
            sink_destroy(&s);

            sink_init(&s, 1);
            hr = IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP, NULL, &s.iface);
            CHECK(hr == S_OK, "STA CreateClassEnumAsync hr=0x%08lx", (unsigned long)hr);
            SetEvent(s.gate_ev);
            CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "STA CreateClassEnumAsync wait");
            CHECK(s.indicated >= 10 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
                  s.indicate_tid != sta_tid,
                  "STA CreateClassEnumAsync ind=%ld comp=%ld hr=0x%08lx refs=%ld",
                  s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
            sink_destroy(&s);

            SysFreeString(wql); SysFreeString(q); SysFreeString(cls);
            IWbemServices_Release(svc);
            ctx->ok = 1;
        }
        IWbemLocator_Release(loc);
    }
    CoUninitialize();
    return 0;
}

int main(void)
{
    DWORD main_tid = GetCurrentThreadId();
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IWbemLocator *loc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return 1;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (!svc) return 1;

    BSTR wql = SysAllocString(L"WQL");
    BSTR q_os = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
    BSTR cls_os = SysAllocString(L"Win32_OperatingSystem");

    /* 1. ExecQueryAsync: immediate non-blocking return (gated Indicate would deadlock if sync) */
    {
        AsyncSink s;
        sink_init(&s, 1);
        hr = IWbemServices_ExecQueryAsync(svc, wql, q_os, WBEM_FLAG_SEND_STATUS, NULL, &s.iface);
        CHECK(hr == S_OK, "ExecQueryAsync hr=0x%08lx", (unsigned long)hr);
        CHECK(WaitForSingleObject(s.entered_ev, 5000) == WAIT_OBJECT_0, "ExecQueryAsync entered Indicate on worker");
        CHECK(s.completed == 0, "ExecQueryAsync must not complete before gate release");
        SetEvent(s.gate_ev);
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "ExecQueryAsync rel_ev");
        CHECK(s.indicated == 1 && s.progress >= 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
              s.indicate_tid != main_tid && s.status_tid != main_tid && s.worker_in_mta == 1,
              "ExecQueryAsync ind=%ld prog=%ld comp=%ld hr=0x%08lx refs=%ld tid=%lu/%lu mta=%d",
              s.indicated, s.progress, s.completed, (unsigned long)s.final_hr, s.refs,
              (unsigned long)s.indicate_tid, (unsigned long)main_tid, s.worker_in_mta);
        sink_destroy(&s);
    }

    /* 2. CreateInstanceEnumAsync: immediate non-blocking return + worker thread delivery */
    {
        AsyncSink s;
        sink_init(&s, 1);
        hr = IWbemServices_CreateInstanceEnumAsync(svc, cls_os, WBEM_FLAG_SEND_STATUS, NULL, &s.iface);
        CHECK(hr == S_OK, "CreateInstanceEnumAsync hr=0x%08lx", (unsigned long)hr);
        CHECK(WaitForSingleObject(s.entered_ev, 5000) == WAIT_OBJECT_0, "CreateInstanceEnumAsync entered Indicate");
        CHECK(s.completed == 0, "CreateInstanceEnumAsync must not complete before gate release");
        SetEvent(s.gate_ev);
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "CreateInstanceEnumAsync rel_ev");
        CHECK(s.indicated == 1 && s.progress >= 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
              s.indicate_tid != main_tid && s.status_tid != main_tid && s.worker_in_mta == 1,
              "CreateInstanceEnumAsync ind=%ld prog=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.progress, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);
    }

    /* 3. CreateClassEnumAsync: immediate non-blocking return + worker thread delivery */
    {
        AsyncSink s;
        sink_init(&s, 1);
        hr = IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP | WBEM_FLAG_SEND_STATUS, NULL, &s.iface);
        CHECK(hr == S_OK, "CreateClassEnumAsync hr=0x%08lx", (unsigned long)hr);
        CHECK(WaitForSingleObject(s.entered_ev, 5000) == WAIT_OBJECT_0, "CreateClassEnumAsync entered Indicate");
        CHECK(s.completed == 0, "CreateClassEnumAsync must not complete before gate release");
        SetEvent(s.gate_ev);
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "CreateClassEnumAsync rel_ev");
        CHECK(s.indicated >= 10 && s.progress >= 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1 &&
              s.indicate_tid != main_tid && s.status_tid != main_tid && s.worker_in_mta == 1,
              "CreateClassEnumAsync ind=%ld prog=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.progress, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);
    }

    /* 4. Pooled worker thread reuse across sequential async calls */
    {
        DWORD seen_tids[10] = { 0 };
        int distinct_tids = 0;
        for (int i = 0; i < 10; i++) {
            if (i > 0) Sleep(10);   /* allow finished worker to finish CoUninitialize() and park in idle */
            AsyncSink s;
            sink_init(&s, 0);
            hr = IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &s.iface);
            CHECK(hr == S_OK, "reuse iter=%d hr=0x%08lx", i, (unsigned long)hr);
            CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "reuse iter=%d wait", i);
            CHECK(s.indicate_tid != main_tid && s.completed == 1 && s.final_hr == S_OK && s.refs == 1,
                  "reuse iter=%d tid=%lu comp=%ld hr=0x%08lx refs=%ld",
                  i, (unsigned long)s.indicate_tid, s.completed, (unsigned long)s.final_hr, s.refs);
            int found = 0;
            for (int j = 0; j < distinct_tids; j++) {
                if (seen_tids[j] == s.indicate_tid) { found = 1; break; }
            }
            if (!found && distinct_tids < 10) seen_tids[distinct_tids++] = s.indicate_tid;
            sink_destroy(&s);
        }
        CHECK(distinct_tids >= 1 && distinct_tids <= 2,
              "pooled worker threads should be reused across 10 sequential queries (distinct=%d)", distinct_tids);
    }

    /* 5. Concurrent overlapping async queries: Query B completes while Query A is gated in Indicate */
    {
        AsyncSink sa, sb;
        sink_init(&sa, 1);
        sink_init(&sb, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sa.iface) == S_OK, "concurrent A");
        CHECK(WaitForSingleObject(sa.entered_ev, 5000) == WAIT_OBJECT_0, "concurrent A entered");
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sb.iface) == S_OK, "concurrent B");
        CHECK(WaitForSingleObject(sb.rel_ev, 5000) == WAIT_OBJECT_0, "concurrent B completed while A blocked");
        CHECK(sb.indicated == 1 && sb.completed == 1 && sb.final_hr == S_OK && sb.refs == 1 &&
              sb.indicate_tid != main_tid && sb.indicate_tid != sa.indicate_tid,
              "concurrent B ind=%ld comp=%ld tidA=%lu tidB=%lu",
              sb.indicated, sb.completed, (unsigned long)sa.indicate_tid, (unsigned long)sb.indicate_tid);
        SetEvent(sa.gate_ev);
        CHECK(WaitForSingleObject(sa.rel_ev, 5000) == WAIT_OBJECT_0, "concurrent A finished");
        CHECK(sa.indicated == 1 && sa.completed == 1 && sa.final_hr == S_OK && sa.refs == 1,
              "concurrent A ind=%ld comp=%ld hr=0x%08lx refs=%ld",
              sa.indicated, sa.completed, (unsigned long)sa.final_hr, sa.refs);
        sink_destroy(&sb);
        sink_destroy(&sa);
    }

    /* 6a. CancelAsyncCall from caller thread while worker is paused in first Indicate of multi-row CreateClassEnumAsync */
    {
        AsyncSink s;
        sink_init(&s, 1);
        CHECK(IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP, NULL, &s.iface) == S_OK, "cancel-ext start");
        CHECK(WaitForSingleObject(s.entered_ev, 5000) == WAIT_OBJECT_0, "cancel-ext entered Indicate");
        CHECK(IWbemServices_CancelAsyncCall(svc, &s.iface) == S_OK, "cancel-ext CancelAsyncCall");
        SetEvent(s.gate_ev);
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "cancel-ext rel_ev");
        CHECK(s.indicated == 1 && s.completed == 1 && s.final_hr == WBEM_E_CALL_CANCELLED && s.refs == 1,
              "cancel-ext ind=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);
    }

    /* 6b. Re-entrant CancelAsyncCall from inside Indicate on worker thread */
    {
        AsyncSink s;
        sink_init(&s, 0);
        s.cancel_svc = svc;
        CHECK(IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP, NULL, &s.iface) == S_OK, "cancel-reent start");
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "cancel-reent rel_ev");
        CHECK(s.indicated == 1 && s.completed == 1 && s.final_hr == WBEM_E_CALL_CANCELLED && s.refs == 1,
              "cancel-reent ind=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);
    }

    /* 6c. Immediate CancelAsyncCall right after ExecQueryAsync returns */
    {
        BSTR q_proc = SysAllocString(L"SELECT * FROM Win32_Process");
        AsyncSink s;
        sink_init(&s, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_proc, 0, NULL, &s.iface) == S_OK, "cancel-imm start");
        CHECK(IWbemServices_CancelAsyncCall(svc, &s.iface) == S_OK, "cancel-imm CancelAsyncCall");
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "cancel-imm rel_ev");
        CHECK(s.completed == 1 && (s.final_hr == WBEM_E_CALL_CANCELLED || s.final_hr == S_OK) && s.refs == 1,
              "cancel-imm comp=%ld hr=0x%08lx refs=%ld", s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);
        SysFreeString(q_proc);
    }

    /* 7. Async error delivery & synchronous parameter validation */
    {
        BSTR bad_wql = SysAllocString(L"NOT VALID WQL");
        BSTR bad_cls = SysAllocString(L"NoSuchClass_PH1_1440");
        BSTR bad_lang = SysAllocString(L"SQL");
        AsyncSink s;

        sink_init(&s, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, bad_lang, q_os, 0, NULL, &s.iface) == WBEM_E_INVALID_QUERY_TYPE,
              "bad lang sync reject");
        CHECK(s.completed == 0 && s.refs == 1, "bad lang no delivery comp=%ld refs=%ld", s.completed, s.refs);
        sink_destroy(&s);

        sink_init(&s, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, bad_wql, 0, NULL, &s.iface) == S_OK, "bad WQL async S_OK");
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "bad WQL wait");
        CHECK(s.indicated == 0 && s.completed == 1 && s.final_hr == WBEM_E_INVALID_QUERY &&
              s.status_tid != main_tid && s.refs == 1,
              "bad WQL ind=%ld comp=%ld hr=0x%08lx tid=%lu/%lu refs=%ld",
              s.indicated, s.completed, (unsigned long)s.final_hr,
              (unsigned long)s.status_tid, (unsigned long)main_tid, s.refs);
        sink_destroy(&s);

        sink_init(&s, 0);
        CHECK(IWbemServices_CreateInstanceEnumAsync(svc, bad_cls, 0, NULL, &s.iface) == S_OK, "bad inst cls S_OK");
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "bad inst cls wait");
        CHECK(s.indicated == 0 && s.completed == 1 && s.final_hr == WBEM_E_INVALID_CLASS &&
              s.status_tid != main_tid && s.refs == 1,
              "bad inst cls ind=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);

        sink_init(&s, 0);
        CHECK(IWbemServices_CreateClassEnumAsync(svc, bad_cls, 0, NULL, &s.iface) == S_OK, "bad supercls S_OK");
        CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "bad supercls wait");
        CHECK(s.indicated == 0 && s.completed == 1 && s.final_hr == WBEM_E_INVALID_CLASS &&
              s.status_tid != main_tid && s.refs == 1,
              "bad supercls ind=%ld comp=%ld hr=0x%08lx refs=%ld",
              s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
        sink_destroy(&s);

        SysFreeString(bad_wql); SysFreeString(bad_cls); SysFreeString(bad_lang);
    }

    /* 8. Caller releases ephemeral IWbemServices immediately after ExecQueryAsync returns */
    {
        IWbemServices *eph = NULL;
        CHECK(IWbemServices_OpenNamespace(svc, ns, 0, NULL, &eph, NULL) == S_OK && eph != NULL, "OpenNamespace eph");
        if (eph) {
            AsyncSink s;
            sink_init(&s, 1);
            CHECK(IWbemServices_ExecQueryAsync(eph, wql, q_os, 0, NULL, &s.iface) == S_OK, "eph ExecQueryAsync");
            IWbemServices_Release(eph);
            CHECK(WaitForSingleObject(s.entered_ev, 5000) == WAIT_OBJECT_0, "eph entered Indicate");
            SetEvent(s.gate_ev);
            CHECK(WaitForSingleObject(s.rel_ev, 5000) == WAIT_OBJECT_0, "eph rel_ev");
            CHECK(s.indicated == 1 && s.completed == 1 && s.final_hr == S_OK && s.refs == 1,
                  "eph ind=%ld comp=%ld hr=0x%08lx refs=%ld",
                  s.indicated, s.completed, (unsigned long)s.final_hr, s.refs);
            sink_destroy(&s);
        }
    }

    /* 9. STA caller thread compatibility */
    {
        StaCtx sctx = { 0 };
        HANDLE th = CreateThread(NULL, 0, sta_thread_proc, &sctx, 0, NULL);
        CHECK(th != NULL, "CreateThread STA");
        if (th) {
            CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "STA thread join");
            CHECK(sctx.ok == 1, "STA thread checks completed");
            CloseHandle(th);
        }
    }

    /* 10. Nested ExecQueryAsync submitted and awaited from inside an outer sink's Indicate() */
    {
        AsyncSink outer, inner;
        sink_init(&outer, 0);
        sink_init(&inner, 0);
        outer.nested_svc = svc;
        outer.nested_wql = wql;
        outer.nested_q = q_os;
        outer.nested_sink = &inner;
        outer.nested_hr = E_FAIL;
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &outer.iface) == S_OK, "nested outer start");
        CHECK(WaitForSingleObject(outer.rel_ev, 5000) == WAIT_OBJECT_0, "nested outer rel_ev");
        CHECK(outer.nested_hr == S_OK && inner.indicated == 1 && inner.completed == 1 &&
              inner.final_hr == S_OK && inner.refs == 1 &&
              inner.indicate_tid != main_tid && inner.indicate_tid != outer.indicate_tid &&
              outer.indicated == 1 && outer.completed == 1 && outer.final_hr == S_OK && outer.refs == 1,
              "nested hr=0x%08lx in(ind=%ld comp=%ld hr=0x%08lx refs=%ld tid=%lu) out(ind=%ld comp=%ld refs=%ld tid=%lu)",
              (unsigned long)outer.nested_hr, inner.indicated, inner.completed, (unsigned long)inner.final_hr,
              inner.refs, (unsigned long)inner.indicate_tid, outer.indicated, outer.completed, outer.refs,
              (unsigned long)outer.indicate_tid);
        sink_destroy(&inner);
        sink_destroy(&outer);
    }

    /* 11. Worker ExitThread(0) & TerminateThread inside Indicate + TerminateThread on idle worker:
     *     pool must retire active_job/state via drain hook (0 leaked refs), repair idle/total counts,
     *     and respawn cleanly for subsequent queries. */
    {
        /* 11a. Worker ExitThread(0) inside Indicate() */
        AsyncSink sdied, snext;
        sink_init(&sdied, 1);
        sink_init(&snext, 0);
        sdied.exit_in_indicate = 1;
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sdied.iface) == S_OK, "exit-worker start");
        CHECK(WaitForSingleObject(sdied.entered_ev, 5000) == WAIT_OBJECT_0, "exit-worker entered Indicate");
        HANDLE hw = OpenThread(SYNCHRONIZE, FALSE, sdied.indicate_tid);
        CHECK(hw != NULL, "exit-worker OpenThread tid=%lu", (unsigned long)sdied.indicate_tid);
        SetEvent(sdied.gate_ev);
        if (hw) {
            CHECK(WaitForSingleObject(hw, 5000) == WAIT_OBJECT_0, "exit-worker thread exited");
            CloseHandle(hw);
        }
        /* Next query drains retired_jobs/retired_states and spawns a live replacement worker. */
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &snext.iface) == S_OK, "exit-worker follow-up");
        CHECK(WaitForSingleObject(snext.rel_ev, 5000) == WAIT_OBJECT_0, "exit-worker follow-up completed");
        CHECK(WaitForSingleObject(sdied.rel_ev, 5000) == WAIT_OBJECT_0, "exit-worker retired sink released");
        CHECK(sdied.refs == 1 && snext.indicated == 1 && snext.completed == 1 &&
              snext.final_hr == S_OK && snext.refs == 1,
              "exit-worker sdied.refs=%ld snext(ind=%ld comp=%ld hr=0x%08lx refs=%ld)",
              sdied.refs, snext.indicated, snext.completed, (unsigned long)snext.final_hr, snext.refs);
        sink_destroy(&snext);
        sink_destroy(&sdied);

        /* 11b. TerminateThread on busy worker paused in Indicate() */
        AsyncSink sterm, safter;
        sink_init(&sterm, 1);
        sink_init(&safter, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sterm.iface) == S_OK, "term-busy start");
        CHECK(WaitForSingleObject(sterm.entered_ev, 5000) == WAIT_OBJECT_0, "term-busy entered Indicate");
        HANDLE hbusy = OpenThread(SYNCHRONIZE | THREAD_TERMINATE, FALSE, sterm.indicate_tid);
        CHECK(hbusy != NULL, "term-busy OpenThread tid=%lu", (unsigned long)sterm.indicate_tid);
        if (hbusy) {
            CHECK(TerminateThread(hbusy, 0) != 0, "term-busy TerminateThread");
            CHECK(WaitForSingleObject(hbusy, 5000) == WAIT_OBJECT_0, "term-busy joined");
            CloseHandle(hbusy);
        }
        CHECK(WaitForSingleObject(sterm.rel_ev, 5000) == WAIT_OBJECT_0, "term-busy retired sink released");
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &safter.iface) == S_OK, "term-busy follow-up");
        CHECK(WaitForSingleObject(safter.rel_ev, 5000) == WAIT_OBJECT_0, "term-busy follow-up completed");
        CHECK(sterm.refs == 1 && safter.indicated == 1 && safter.completed == 1 &&
              safter.final_hr == S_OK && safter.refs == 1,
              "term-busy sterm.refs=%ld safter(ind=%ld comp=%ld hr=0x%08lx refs=%ld)",
              sterm.refs, safter.indicated, safter.completed, (unsigned long)safter.final_hr, safter.refs);
        sink_destroy(&safter);
        sink_destroy(&sterm);

        /* 11c. TerminateThread on an idle pooled worker: idle count must be repaired so next query does not hang */
        AsyncSink sidle0, sidle1;
        sink_init(&sidle0, 0);
        sink_init(&sidle1, 0);
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sidle0.iface) == S_OK, "term-idle warm");
        CHECK(WaitForSingleObject(sidle0.rel_ev, 5000) == WAIT_OBJECT_0, "term-idle warm wait");
        Sleep(25);   /* allow worker to park in p->idle */
        HANDLE hidle = OpenThread(SYNCHRONIZE | THREAD_TERMINATE, FALSE, sidle0.indicate_tid);
        CHECK(hidle != NULL, "term-idle OpenThread tid=%lu", (unsigned long)sidle0.indicate_tid);
        if (hidle) {
            CHECK(TerminateThread(hidle, 0) != 0, "term-idle TerminateThread");
            CHECK(WaitForSingleObject(hidle, 5000) == WAIT_OBJECT_0, "term-idle joined");
            CloseHandle(hidle);
        }
        CHECK(IWbemServices_ExecQueryAsync(svc, wql, q_os, 0, NULL, &sidle1.iface) == S_OK, "term-idle next");
        CHECK(WaitForSingleObject(sidle1.rel_ev, 5000) == WAIT_OBJECT_0, "term-idle next completed (no hang)");
        CHECK(sidle1.indicated == 1 && sidle1.completed == 1 && sidle1.final_hr == S_OK &&
              sidle1.refs == 1 && sidle1.indicate_tid != main_tid && sidle1.indicate_tid != sidle0.indicate_tid,
              "term-idle ind=%ld comp=%ld hr=0x%08lx refs=%ld tid=%lu/%lu",
              sidle1.indicated, sidle1.completed, (unsigned long)sidle1.final_hr, sidle1.refs,
              (unsigned long)sidle1.indicate_tid, (unsigned long)sidle0.indicate_tid);
        sink_destroy(&sidle1);
        sink_destroy(&sidle0);
    }

    SysFreeString(cls_os); SysFreeString(q_os); SysFreeString(wql); SysFreeString(ns);
    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_PH1_COM_WMI_ASYNC_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_PH1_COM_WMI_ASYNC_1440 OK\n");
    return 0;
}
