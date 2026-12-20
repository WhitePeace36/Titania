/* ETW providers, real in-process sessions/controllers/consumers (advapi32 + sechost + ntdll Etw*),
 * EventAccessControl/Query/Remove, and tdh.dll builtin. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static const GUID prov = { 0x5eb1c0de, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static int callbacks;
static void WINAPI enable_cb(LPCGUID src, ULONG ctl, UCHAR lvl, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{ (void)src; (void)ctl; (void)lvl; (void)any; (void)all; (void)f; (void)ctx; callbacks++; }

static void test_register(void)
{
    REGHANDLE h = 0x77, h2 = 0;
    CHECK(EventRegister(NULL, NULL, NULL, &h) == ERROR_INVALID_PARAMETER);
    CHECK(EventRegister(&prov, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventRegister(&prov, enable_cb, NULL, &h) == ERROR_SUCCESS && h != 0);
    CHECK(callbacks == 0);   /* no session has the provider enabled */
    CHECK(EventRegister(&prov, NULL, NULL, &h2) == ERROR_SUCCESS && h2 && h2 != h);   /* one GUID, two registrations */
    CHECK(!EventEnabled(h, NULL) && !EventProviderEnabled(h, 0, 0) && !EventProviderEnabled(h, 5, ~0ull));

    EVENT_DESCRIPTOR d; EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EVENT_DATA_DESCRIPTOR data[2]; ULONG v = 7;
    EventDataDescCreate(&data[0], &v, sizeof v); EventDataDescCreate(&data[1], L"x", 4);
    CHECK(!EventEnabled(h, &d));
    CHECK(EventWrite(h, &d, 2, data) == ERROR_SUCCESS);
    CHECK(EventWrite(h, &d, 0, NULL) == ERROR_SUCCESS);
    CHECK(EventWrite(h, NULL, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventWrite(h, &d, 1, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventWrite(h, &d, MAX_EVENT_DATA_DESCRIPTORS + 1, data) == ERROR_INVALID_PARAMETER);
    CHECK(EventWrite(0, &d, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(EventWrite(h + 1, &d, 0, NULL) == ERROR_INVALID_HANDLE);
    GUID act = prov;
    CHECK(EventWriteTransfer(h, &d, &act, NULL, 2, data) == ERROR_SUCCESS);
    CHECK(EventWriteTransfer(h, NULL, &act, NULL, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventWriteTransfer(0, &d, NULL, NULL, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(EventWriteEx(h, &d, 0, 0, NULL, NULL, 2, data) == ERROR_SUCCESS);
    CHECK(EventWriteEx(0, &d, 0, 0, NULL, NULL, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(EventWriteString(h, 4, 0, L"hello") == ERROR_SUCCESS);
    CHECK(EventWriteString(0, 0, 0, L"") == ERROR_INVALID_HANDLE);
    CHECK(EventWriteString(h, 0, 0, NULL) == ERROR_INVALID_PARAMETER);

    /* EventSetInformation: TraceLogging's traits, the descriptor-type switch, the reserved/unknown classes */
    struct { USHORT size; char name[6]; } traits = { sizeof traits, "TTest" };
    BOOLEAN yes = TRUE;
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)2, &traits, sizeof traits) == ERROR_SUCCESS);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)2, &traits, sizeof traits - 1) == ERROR_INVALID_PARAMETER);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)2, NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)2, &traits, 1) == ERROR_INVALID_PARAMETER);
    traits.size = 1; CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)2, &traits, sizeof traits) == ERROR_INVALID_PARAMETER);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)3, &yes, sizeof yes) == ERROR_SUCCESS);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)3, NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(EventSetInformation(h, EventProviderBinaryTrackInfo, NULL, 0) == ERROR_SUCCESS);
    CHECK(EventSetInformation(h, (EVENT_INFO_CLASS)99, &yes, sizeof yes) == ERROR_NOT_SUPPORTED);
    CHECK(EventSetInformation(0, (EVENT_INFO_CLASS)3, &yes, sizeof yes) == ERROR_INVALID_HANDLE);
    /* the information is checked before the handle (Windows 10.0.26100) */
    CHECK(EventSetInformation(0, (EVENT_INFO_CLASS)2, &traits, 1) == ERROR_INVALID_PARAMETER);
    CHECK(EventSetInformation(0, (EVENT_INFO_CLASS)3, NULL, 0) == ERROR_INVALID_PARAMETER);

    /* unregistering: once; the handle is dead afterwards, the other registration lives on */
    CHECK(EventUnregister(0) == ERROR_INVALID_HANDLE);
    CHECK(EventUnregister(h) == ERROR_SUCCESS);
    CHECK(EventUnregister(h) == ERROR_INVALID_HANDLE);
    CHECK(EventWrite(h, &d, 0, NULL) == ERROR_INVALID_HANDLE);
    CHECK(EventWrite(h2, &d, 0, NULL) == ERROR_SUCCESS);
    /* the freed slot is reused with a new handle: the stale one stays invalid */
    REGHANDLE h3 = 0;
    CHECK(EventRegister(&prov, NULL, NULL, &h3) == ERROR_SUCCESS && h3 != h);
    CHECK(EventWrite(h, &d, 0, NULL) == ERROR_INVALID_HANDLE && EventUnregister(h) == ERROR_INVALID_HANDLE);
    CHECK(EventUnregister(h3) == ERROR_SUCCESS && EventUnregister(h2) == ERROR_SUCCESS);
}

/* a process registers at most 2048 providers; freeing one makes room again */
static REGHANDLE many[2100];
static void test_limit(void)
{
    ULONG n = 0, r = ERROR_SUCCESS;
    while (n < 2100 && (r = EventRegister(&prov, NULL, NULL, &many[n])) == ERROR_SUCCESS) n++;
    CHECK(n == 2048 && r == ERROR_NO_SYSTEM_RESOURCES && many[n] == 0);
    CHECK(EventUnregister(many[100]) == ERROR_SUCCESS);
    CHECK(EventRegister(&prov, NULL, NULL, &many[100]) == ERROR_SUCCESS);
    for (ULONG i = 0; i < n; i++) CHECK(EventUnregister(many[i]) == ERROR_SUCCESS);
}

/* threads registering and unregistering at once never share or lose a handle */
static DWORD WINAPI churn(void *arg)
{
    (void)arg;
    for (int i = 0; i < 2000; i++) {
        REGHANDLE h = 0;
        if (EventRegister(&prov, NULL, NULL, &h) != ERROR_SUCCESS || EventWriteString(h, 0, 0, L"") != ERROR_SUCCESS
            || EventUnregister(h) != ERROR_SUCCESS || EventUnregister(h) != ERROR_INVALID_HANDLE) return 1;
    }
    return 0;
}
static void test_threads(void)
{
    HANDLE t[4];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, churn, NULL, 0, NULL);
    WaitForMultipleObjects(4, t, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) { DWORD c = 9; GetExitCodeThread(t[i], &c); CHECK(c == 0); CloseHandle(t[i]); }
}

/* the activity ID is per thread (TEB.ActivityId) and starts out zero */
static const GUID zero;
static DWORD WINAPI activity_thread(void *arg)
{
    GUID g = prov;
    return EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &zero, sizeof g) && arg ? 0 : 1;
}
static void test_activity(void)
{
    GUID g, a, b, c;
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventActivityIdControl(0, &g) == ERROR_INVALID_PARAMETER);
    CHECK(EventActivityIdControl(6, &g) == ERROR_INVALID_PARAMETER);
    memset(&g, 0xcc, sizeof g);
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &zero, sizeof g));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_CREATE_ID, &a) == ERROR_SUCCESS && memcmp(&a, &zero, sizeof a));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_CREATE_ID, &b) == ERROR_SUCCESS && memcmp(&a, &b, sizeof a));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &zero, sizeof g));   /* CREATE does not set */
    g = a; CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_SET_ID, &g) == ERROR_SUCCESS);
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &a, sizeof g));
    g = b; CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_SET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &a, sizeof g));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && !memcmp(&g, &b, sizeof g));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_CREATE_SET_ID, &c) == ERROR_SUCCESS && !memcmp(&c, &b, sizeof c));
    CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && memcmp(&g, &b, sizeof g) && memcmp(&g, &a, sizeof g) && memcmp(&g, &zero, sizeof g));
    HANDLE t = CreateThread(NULL, 0, activity_thread, (void *)1, 0, NULL);
    DWORD code = 9; WaitForSingleObject(t, INFINITE); GetExitCodeThread(t, &code); CloseHandle(t);
    CHECK(code == 0);
    g = zero; CHECK(EventActivityIdControl(EVENT_ACTIVITY_CTRL_SET_ID, &g) == ERROR_SUCCESS);
}

/* classic providers: RegisterTraceGuids hands out a handle; no session ever passes a logger handle */
static ULONG WINAPI control_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *len, PVOID buf) { (void)code; (void)ctx; (void)len; (void)buf; callbacks++; return 0; }
static void test_classic(void)
{
    TRACEHANDLE h = 0, ha = 0;
    GUID cls = prov; cls.Data1++;
    TRACE_GUID_REGISTRATION reg[1] = { { &cls, NULL } };
    CHECK(RegisterTraceGuidsW(NULL, NULL, &prov, 1, reg, NULL, NULL, &h) == ERROR_INVALID_PARAMETER);
    CHECK(RegisterTraceGuidsW(control_cb, NULL, NULL, 1, reg, NULL, NULL, &h) == ERROR_INVALID_PARAMETER);
    CHECK(RegisterTraceGuidsW(control_cb, NULL, &prov, 1, reg, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(RegisterTraceGuidsW(control_cb, NULL, &prov, 1, NULL, NULL, NULL, &h) == ERROR_INVALID_PARAMETER);
    CHECK(RegisterTraceGuidsW(control_cb, NULL, &prov, 1, reg, NULL, NULL, &h) == ERROR_SUCCESS && h && reg[0].RegHandle);
    CHECK(RegisterTraceGuidsA(control_cb, NULL, &prov, 0, NULL, NULL, NULL, &ha) == ERROR_SUCCESS && ha && ha != h);
    CHECK(callbacks == 0);
    SetLastError(0xdeadbeef);
    CHECK(GetTraceEnableFlags(h) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(GetTraceEnableLevel(h) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(GetTraceLoggerHandle(NULL) == (TRACEHANDLE)INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_HANDLE);
    EVENT_TRACE_HEADER hdr; memset(&hdr, 0, sizeof hdr); hdr.Size = sizeof hdr; hdr.Guid = cls;
    CHECK(TraceEvent(h, &hdr) == ERROR_INVALID_HANDLE);
    CHECK(TraceEvent(h, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(TraceMessage(h, TRACE_MESSAGE_SEQUENCE, &prov, 1, NULL) == ERROR_INVALID_HANDLE);
    {   /* TraceMessageVa (WMIAPI == stdcall: pops 24B on i386) vs TraceMessage (varargs: cdecl) */
        typedef ULONG (WINAPI *tmva_fn)(TRACEHANDLE, ULONG, LPCGUID, USHORT, void *);
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        tmva_fn tmva = (tmva_fn)(void *)GetProcAddress(adv, "TraceMessageVa");
        CHECK(tmva && tmva(h, TRACE_MESSAGE_SEQUENCE, &prov, 1, NULL) == ERROR_INVALID_HANDLE);
#ifdef __i386__
        if (tmva) {
            unsigned a[6] = { (unsigned)h, (unsigned)(h >> 32), TRACE_MESSAGE_SEQUENCE, (unsigned)(uintptr_t)&prov, 1, 0 }, eax = 0;
            CHECK(abi32_esp_drift((const void *)tmva, a, 6, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);
        }
        void *tm = (void *)GetProcAddress(adv, "TraceMessage");
        if (tm) {
            unsigned a[5] = { (unsigned)h, (unsigned)(h >> 32), TRACE_MESSAGE_SEQUENCE, (unsigned)(uintptr_t)&prov, 1 }, eax = 0;
            CHECK(abi32_esp_drift(tm, a, 5, 20, &eax) == 0 && eax == ERROR_INVALID_HANDLE);
        }
#endif
    }
    CHECK(UnregisterTraceGuids(0) == ERROR_INVALID_PARAMETER);
    CHECK(UnregisterTraceGuids(h) == ERROR_SUCCESS);
    CHECK(UnregisterTraceGuids(h) == ERROR_INVALID_HANDLE);
    CHECK(UnregisterTraceGuids(ha) == ERROR_SUCCESS);
}

/* ntdll's Etw* names are the same functions; kernel32 does not export them */
typedef ULONG (WINAPI *reg_fn)(const GUID *, PENABLECALLBACK, void *, REGHANDLE *);
typedef ULONG (WINAPI *unreg_fn)(REGHANDLE);
typedef ULONG (WINAPI *write_fn)(REGHANDLE, const EVENT_DESCRIPTOR *, ULONG, EVENT_DATA_DESCRIPTOR *);
typedef BOOLEAN (WINAPI *enabled_fn)(REGHANDLE, const EVENT_DESCRIPTOR *);
typedef ULONG (WINAPI *activity_fn)(ULONG, GUID *);
static void test_ntdll(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll"), k32 = GetModuleHandleA("kernel32.dll");
    static const char *const names[] = { "EtwEventRegister", "EtwEventUnregister", "EtwEventWrite", "EtwEventWriteTransfer",
        "EtwEventWriteEx", "EtwEventWriteString", "EtwEventEnabled", "EtwEventProviderEnabled", "EtwEventSetInformation",
        "EtwEventActivityIdControl", "EtwRegisterTraceGuidsW", "EtwRegisterTraceGuidsA", "EtwUnregisterTraceGuids",
        "EtwLogTraceEvent", "EtwGetTraceLoggerHandle", "EtwGetTraceEnableFlags", "EtwGetTraceEnableLevel",
        "EtwTraceMessage", "EtwTraceMessageVa" };
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        if (!GetProcAddress(nt, names[i])) { printf("FAIL: ntdll lacks %s\n", names[i]); fails++; }
        if (GetProcAddress(k32, names[i])) { printf("FAIL: kernel32 exports %s\n", names[i]); fails++; }
    }
    CHECK(GetProcAddress(LoadLibraryA("kernelbase.dll"), "EventRegister") && GetProcAddress(LoadLibraryA("api-ms-win-eventing-provider-l1-1-0.dll"), "EventRegister"));
    reg_fn reg = (reg_fn)(void *)GetProcAddress(nt, "EtwEventRegister");
    unreg_fn unreg = (unreg_fn)(void *)GetProcAddress(nt, "EtwEventUnregister");
    write_fn write = (write_fn)(void *)GetProcAddress(nt, "EtwEventWrite");
    enabled_fn enabled = (enabled_fn)(void *)GetProcAddress(nt, "EtwEventEnabled");
    activity_fn activity = (activity_fn)(void *)GetProcAddress(nt, "EtwEventActivityIdControl");
    if (!reg || !unreg || !write || !enabled || !activity) return;
    REGHANDLE h = 0;
    EVENT_DESCRIPTOR d; EventDescCreate(&d, 2, 0, 0, 4, 0, 0, 0);
    CHECK(reg(&prov, NULL, NULL, &h) == ERROR_SUCCESS && h);
    CHECK(write(h, &d, 0, NULL) == ERROR_SUCCESS && !enabled(h, &d));
    CHECK(EventUnregister(h) == ERROR_SUCCESS);   /* one table behind both names */
    CHECK(unreg(h) == ERROR_INVALID_HANDLE && write(h, &d, 0, NULL) == ERROR_INVALID_HANDLE);
    GUID g; CHECK(activity(EVENT_ACTIVITY_CTRL_GET_ID, &g) == ERROR_SUCCESS && activity(9, &g) == ERROR_INVALID_PARAMETER);
    {   /* ntdll!EtwTraceMessageVa is stdcall (24B on i386), ntdll!EtwTraceMessage is cdecl */
        typedef ULONG (WINAPI *tmva_fn)(TRACEHANDLE, ULONG, LPCGUID, USHORT, void *);
        tmva_fn etmva = (tmva_fn)(void *)GetProcAddress(nt, "EtwTraceMessageVa");
        CHECK(etmva && etmva(h, TRACE_MESSAGE_SEQUENCE, &prov, 1, NULL) == ERROR_INVALID_HANDLE);
#ifdef __i386__
        if (etmva) {
            unsigned a[6] = { (unsigned)h, (unsigned)(h >> 32), TRACE_MESSAGE_SEQUENCE, (unsigned)(uintptr_t)&prov, 1, 0 }, eax = 0;
            CHECK(abi32_esp_drift((const void *)etmva, a, 6, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);
        }
        void *etm = (void *)GetProcAddress(nt, "EtwTraceMessage");
        if (etm) {
            unsigned a[5] = { (unsigned)h, (unsigned)(h >> 32), TRACE_MESSAGE_SEQUENCE, (unsigned)(uintptr_t)&prov, 1 }, eax = 0;
            CHECK(abi32_esp_drift(etm, a, 5, 20, &eax) == 0 && eax == ERROR_INVALID_HANDLE);
        }
#endif
    }
}

/* ------------------------------------------------------------------ ETW sessions, sechost, consumers, EventAccess, TDH */

static int sess_cb_count;
static ULONG sess_cb_ctl;
static UCHAR sess_cb_lvl;
static ULONGLONG sess_cb_any;
static void *sess_cb_ctx;
static void WINAPI sess_enable_cb(LPCGUID src, ULONG ctl, UCHAR lvl, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{
    (void)src; (void)all; (void)f;
    sess_cb_count++;
    sess_cb_ctl = ctl;
    sess_cb_lvl = lvl;
    sess_cb_any = any;
    sess_cb_ctx = ctx;
}

static int classic_cb_count;
static ULONG classic_cb_req;
static TRACEHANDLE classic_logger_h;
static ULONG classic_enable_flags;
static UCHAR classic_enable_level;
static ULONG WINAPI classic_session_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *len, PVOID buf)
{
    (void)ctx; (void)len;
    classic_cb_count++;
    classic_cb_req = code;
    if (code == WMI_ENABLE_EVENTS) {
        classic_logger_h = GetTraceLoggerHandle(buf);
        classic_enable_flags = GetTraceEnableFlags(classic_logger_h);
        classic_enable_level = GetTraceEnableLevel(classic_logger_h);
    }
    return ERROR_SUCCESS;
}

static int rec_count;
static int rec_bin_seen;
static int rec_str_seen;
static ULONG rec_bin_val;
static WCHAR rec_str_val[64];
static void *rec_ctx_seen;
static int buf_cb_count;

typedef ULONG (WINAPI *tdh_get_ev_info_fn)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, PTRACE_EVENT_INFO, ULONG *);
typedef ULONG (WINAPI *tdh_get_prop_sz_fn)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, ULONG, PPROPERTY_DATA_DESCRIPTOR, ULONG *);
typedef ULONG (WINAPI *tdh_get_prop_fn)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, ULONG, PPROPERTY_DATA_DESCRIPTOR, ULONG, PBYTE);
static tdh_get_ev_info_fn g_tdh_get_ev_info;
static tdh_get_prop_sz_fn g_tdh_get_prop_sz;
static tdh_get_prop_fn g_tdh_get_prop;

static void WINAPI consumer_rec_cb(PEVENT_RECORD rec)
{
    rec_count++;
    rec_ctx_seen = rec->UserContext;
    if (rec->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) {
        rec_str_seen++;
        if (g_tdh_get_ev_info && g_tdh_get_prop_sz && g_tdh_get_prop) {
            ULONG sz = 0;
            if (g_tdh_get_ev_info(rec, 0, NULL, NULL, &sz) == ERROR_INSUFFICIENT_BUFFER && sz >= sizeof(TRACE_EVENT_INFO)) {
                TRACE_EVENT_INFO *tei = (TRACE_EVENT_INFO *)malloc(sz);
                if (tei && g_tdh_get_ev_info(rec, 0, NULL, tei, &sz) == ERROR_SUCCESS && tei->PropertyCount == 1) {
                    PROPERTY_DATA_DESCRIPTOR pdd = { (ULONGLONG)(uintptr_t)L"String", ULONG_MAX, 0 };
                    ULONG psz = 0;
                    if (g_tdh_get_prop_sz(rec, 0, NULL, 1, &pdd, &psz) == ERROR_SUCCESS && psz <= sizeof rec_str_val) {
                        g_tdh_get_prop(rec, 0, NULL, 1, &pdd, psz, (PBYTE)rec_str_val);
                    }
                }
                free(tei);
            }
        }
    } else if (rec->UserData && rec->UserDataLength == sizeof(ULONG)) {
        rec_bin_seen++;
        memcpy(&rec_bin_val, rec->UserData, sizeof(ULONG));
    }
}
static HANDLE g_rt_stop_ev;
typedef struct {
    ULONG (WINAPI *stop_fn)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    TRACEHANDLE sh;
    EVENT_TRACE_PROPERTIES *props;
    ULONG rc;
} rt_stop_arg;
static DWORD WINAPI rt_stop_thread(LPVOID p)
{
    rt_stop_arg *a = (rt_stop_arg *)p;
    WaitForSingleObject(g_rt_stop_ev, 5000);
    a->rc = a->stop_fn(a->sh, NULL, a->props);
    return 0;
}
static ULONG WINAPI consumer_buf_cb(PEVENT_TRACE_LOGFILEW lf)
{
    (void)lf;
    buf_cb_count++;
    if (g_rt_stop_ev) SetEvent(g_rt_stop_ev);
    return TRUE;
}

static void test_sessions_and_sechost(void)
{
    HMODULE sec = LoadLibraryA("sechost.dll");
    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(sec != NULL);
    CHECK(tdh != NULL);
    if (!sec) return;
    if (tdh) {
        g_tdh_get_ev_info = (tdh_get_ev_info_fn)(void *)GetProcAddress(tdh, "TdhGetEventInformation");
        g_tdh_get_prop_sz = (tdh_get_prop_sz_fn)(void *)GetProcAddress(tdh, "TdhGetPropertySize");
        g_tdh_get_prop = (tdh_get_prop_fn)(void *)GetProcAddress(tdh, "TdhGetProperty");
    }

    typedef ULONG (WINAPI *startw_fn)(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *starta_fn)(PTRACEHANDLE, LPCSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *ctlw_fn)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG);
    typedef ULONG (WINAPI *stopw_fn)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *qallw_fn)(PEVENT_TRACE_PROPERTIES *, ULONG, PULONG);
    typedef ULONG (WINAPI *en2_fn)(TRACEHANDLE, LPCGUID, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, PENABLE_TRACE_PARAMETERS);
    typedef ULONG (WINAPI *enumex_fn)(TRACE_QUERY_INFO_CLASS, PVOID, ULONG, PVOID, ULONG, PULONG);
    typedef TRACEHANDLE (WINAPI *openw_fn)(PEVENT_TRACE_LOGFILEW);
    typedef ULONG (WINAPI *proc_fn)(PTRACEHANDLE, ULONG, LPFILETIME, LPFILETIME);
    typedef ULONG (WINAPI *close_fn)(TRACEHANDLE);
    typedef ULONG (WINAPI *tset_fn)(TRACEHANDLE, TRACE_INFO_CLASS, PVOID, ULONG);
    typedef ULONG (WINAPI *tquery_fn)(TRACEHANDLE, TRACE_INFO_CLASS, PVOID, ULONG, PULONG);

    startw_fn pSecStartW = (startw_fn)(void *)GetProcAddress(sec, "StartTraceW");
    starta_fn pSecStartA = (starta_fn)(void *)GetProcAddress(sec, "StartTraceA");
    ctlw_fn pSecCtlW = (ctlw_fn)(void *)GetProcAddress(sec, "ControlTraceW");
    stopw_fn pSecStopW = (stopw_fn)(void *)GetProcAddress(sec, "StopTraceW");
    qallw_fn pSecQAllW = (qallw_fn)(void *)GetProcAddress(sec, "QueryAllTracesW");
    en2_fn pSecEn2 = (en2_fn)(void *)GetProcAddress(sec, "EnableTraceEx2");
    enumex_fn pSecEnumEx = (enumex_fn)(void *)GetProcAddress(sec, "EnumerateTraceGuidsEx");
    openw_fn pSecOpenW = (openw_fn)(void *)GetProcAddress(sec, "OpenTraceW");
    proc_fn pSecProc = (proc_fn)(void *)GetProcAddress(sec, "ProcessTrace");
    close_fn pSecClose = (close_fn)(void *)GetProcAddress(sec, "CloseTrace");
    tset_fn pSecTSet = (tset_fn)(void *)GetProcAddress(sec, "TraceSetInformation");
    tquery_fn pSecTQuery = (tquery_fn)(void *)GetProcAddress(sec, "TraceQueryInformation");

    CHECK(pSecStartW && pSecStartA && pSecCtlW && pSecStopW && pSecQAllW && pSecEn2 && pSecEnumEx);
    CHECK(pSecOpenW && pSecProc && pSecClose && pSecTSet && pSecTQuery);
    CHECK(GetProcAddress(sec, "ControlTraceA") && GetProcAddress(sec, "OpenTraceA") && GetProcAddress(sec, "QueryAllTracesA"));
    CHECK(GetProcAddress(sec, "StopTraceA") && GetProcAddress(sec, "RegisterTraceGuidsA") && GetProcAddress(sec, "RegisterTraceGuidsW"));
    CHECK(GetProcAddress(sec, "UnregisterTraceGuids"));

    struct { EVENT_TRACE_PROPERTIES p; WCHAR name[64]; } pr1, pr2, q1, q2, q3;
    memset(&pr1, 0, sizeof pr1);
    pr1.p.Wnode.BufferSize = sizeof pr1;
    pr1.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pr1.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    pr1.p.LoggerNameOffset = sizeof pr1.p;

    TRACEHANDLE sh1 = 0, sh_dup = 0x99, sh2 = 0;
    CHECK(StartTraceW(&sh1, L"TitaniaSession1", &pr1.p) == ERROR_SUCCESS && sh1 != 0);
    CHECK(pr1.p.Wnode.HistoricalContext == sh1);
    CHECK(!wcscmp((WCHAR *)((BYTE *)&pr1.p + pr1.p.LoggerNameOffset), L"TitaniaSession1"));
    /* duplicate session name (case-insensitive) fails with ERROR_ALREADY_EXISTS */
    CHECK(pSecStartW(&sh_dup, L"titaniasession1", &pr1.p) == ERROR_ALREADY_EXISTS && sh_dup == 0);

    /* start second session via sechost StartTraceA */
    memset(&pr2, 0, sizeof pr2);
    pr2.p.Wnode.BufferSize = sizeof pr2;
    pr2.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pr2.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    pr2.p.LoggerNameOffset = sizeof pr2.p;
    CHECK(pSecStartA(&sh2, "TitaniaSession2", &pr2.p) == ERROR_SUCCESS && sh2 != 0 && sh2 != sh1);

    /* QueryTraceW by handle & by name */
    memset(&q1, 0, sizeof q1); q1.p.Wnode.BufferSize = sizeof q1; q1.p.LoggerNameOffset = sizeof q1.p;
    CHECK(QueryTraceW(sh1, NULL, &q1.p) == ERROR_SUCCESS && q1.p.Wnode.HistoricalContext == sh1);
    CHECK(!wcscmp((WCHAR *)((BYTE *)&q1.p + q1.p.LoggerNameOffset), L"TitaniaSession1"));
    memset(&q2, 0, sizeof q2); q2.p.Wnode.BufferSize = sizeof q2; q2.p.LoggerNameOffset = sizeof q2.p;
    CHECK(pSecCtlW(0, L"TitaniaSession1", &q2.p, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS && q2.p.Wnode.HistoricalContext == sh1);

    /* QueryAllTracesW via sechost sees the seeded EventLog-System session + both user sessions */
    memset(&q3, 0, sizeof q3); q3.p.Wnode.BufferSize = sizeof q3; q3.p.LoggerNameOffset = sizeof q3.p;
    EVENT_TRACE_PROPERTIES *qarr[3] = { &q1.p, &q2.p, &q3.p };
    ULONG scount = 0;
    CHECK(pSecQAllW(qarr, 1, &scount) == ERROR_MORE_DATA && scount == 1);
    CHECK(pSecQAllW(qarr, 3, &scount) == ERROR_SUCCESS && scount == 3);

    /* FlushTraceW, UpdateTraceW, TraceSetInformation, TraceQueryInformation */
    CHECK(FlushTraceW(sh1, NULL, &q1.p) == ERROR_SUCCESS);
    q1.p.EnableFlags = 0x123;
    CHECK(UpdateTraceW(sh1, NULL, &q1.p) == ERROR_SUCCESS && q1.p.EnableFlags == 0x123);
    ULONG ef = 0x456, ef_out[8] = { 0 }, retlen = 0;
    CHECK(pSecTSet(sh1, TraceSystemTraceEnableFlagsInfo, &ef, sizeof ef) == ERROR_SUCCESS);
    CHECK(pSecTQuery(sh1, TraceSystemTraceEnableFlagsInfo, ef_out, sizeof(ULONG), &retlen) == ERROR_BAD_LENGTH && retlen == sizeof ef_out);
    CHECK(pSecTQuery(sh1, TraceSystemTraceEnableFlagsInfo, ef_out, sizeof ef_out, &retlen) == ERROR_SUCCESS && ef_out[0] == 0x456 && retlen == sizeof ef_out);
    TRACE_VERSION_INFO tvi = { 0 };
    CHECK(pSecTQuery(0, TraceVersionInfo, &tvi, sizeof tvi, &retlen) == ERROR_SUCCESS && tvi.EtwTraceProcessingVersion >= 1);
    ULONG maxlog = 0;
    retlen = 0x12345678u;
    CHECK(pSecTQuery(0, TraceMaxLoggersQuery, &maxlog, sizeof maxlog, &retlen) == ERROR_NOT_SUPPORTED && retlen == 0x12345678u);

    /* Register manifest provider + set traits name, enable via sechost!EnableTraceEx2 */
    static const GUID pguid = { 0xaaaa1111, 0x2222, 0x3333, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    REGHANDLE ph = 0;
    sess_cb_count = 0;
    CHECK(EventRegister(&pguid, sess_enable_cb, (void *)(uintptr_t)0x1234, &ph) == ERROR_SUCCESS && ph != 0);
    struct { USHORT size; char name[16]; } traits = { sizeof traits, "TitaniaSessProv" };
    CHECK(EventSetInformation(ph, (EVENT_INFO_CLASS)2, &traits, sizeof traits) == ERROR_SUCCESS);
    EVENT_DESCRIPTOR ed_ok, ed_hi, ed_kw;
    EventDescCreate(&ed_ok, 10, 0, 0, TRACE_LEVEL_INFORMATION, 0, 0, 0x10);
    EventDescCreate(&ed_hi, 11, 0, 0, TRACE_LEVEL_VERBOSE, 0, 0, 0x10);
    EventDescCreate(&ed_kw, 12, 0, 0, TRACE_LEVEL_INFORMATION, 0, 0, 0x20);
    CHECK(!EventEnabled(ph, &ed_ok) && !EventProviderEnabled(ph, TRACE_LEVEL_INFORMATION, 0x10));

    CHECK(pSecEn2(sh1, &pguid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x10, 0, 0, NULL) == ERROR_SUCCESS);
    CHECK(sess_cb_count == 1 && sess_cb_ctl == EVENT_CONTROL_CODE_ENABLE_PROVIDER && sess_cb_lvl == TRACE_LEVEL_INFORMATION);
    CHECK(sess_cb_any == 0x10 && sess_cb_ctx == (void *)(uintptr_t)0x1234);
    CHECK(EventEnabled(ph, &ed_ok));
    CHECK(!EventEnabled(ph, &ed_hi));
    CHECK(!EventEnabled(ph, &ed_kw));
    CHECK(EventProviderEnabled(ph, TRACE_LEVEL_WARNING, 0x10));
    CHECK(!EventProviderEnabled(ph, TRACE_LEVEL_VERBOSE, 0x10));

    /* Classic provider enable callback + GetTraceLoggerHandle / Level / Flags / TraceEvent */
    static const GUID cguid = { 0xbbbb1111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    TRACEHANDLE ch_reg = 0;
    classic_cb_count = 0; classic_logger_h = 0;
    CHECK(RegisterTraceGuidsW(classic_session_cb, NULL, &cguid, 0, NULL, NULL, NULL, &ch_reg) == ERROR_SUCCESS && ch_reg);
    CHECK(EnableTrace(TRUE, 0xBEEF, TRACE_LEVEL_WARNING, &cguid, sh1) == ERROR_SUCCESS);
    CHECK(classic_cb_count == 1 && classic_cb_req == WMI_ENABLE_EVENTS);
    CHECK(classic_logger_h == sh1 && classic_enable_flags == 0xBEEF && classic_enable_level == TRACE_LEVEL_WARNING);
    EVENT_TRACE_HEADER ehdr; memset(&ehdr, 0, sizeof ehdr); ehdr.Size = sizeof ehdr; ehdr.Guid = cguid;
    CHECK(TraceEvent(classic_logger_h, &ehdr) == ERROR_SUCCESS);
    CHECK(UnregisterTraceGuids(ch_reg) == ERROR_SUCCESS);

    /* EnumerateTraceGuids & EnumerateTraceGuidsEx */
    ULONG need = 0;
    CHECK(pSecEnumEx(TraceGuidQueryList, NULL, 0, NULL, 0, &need) == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(GUID));
    GUID *glist = (GUID *)malloc(need);
    CHECK(glist && pSecEnumEx(TraceGuidQueryList, NULL, 0, glist, need, &need) == ERROR_SUCCESS);
    int found_pguid = 0;
    for (ULONG i = 0; glist && i < need / sizeof(GUID); i++)
        if (!memcmp(&glist[i], &pguid, sizeof pguid)) found_pguid = 1;
    CHECK(found_pguid == 1);
    free(glist);

    ULONG ineed = 0;
    CHECK(pSecEnumEx(TraceGuidQueryInfo, (void *)&pguid, sizeof pguid, NULL, 0, &ineed) == ERROR_INSUFFICIENT_BUFFER &&
          ineed >= sizeof(TRACE_GUID_INFO) + sizeof(TRACE_PROVIDER_INSTANCE_INFO) + sizeof(TRACE_ENABLE_INFO));
    BYTE *ibuf = (BYTE *)malloc(ineed);
    CHECK(ibuf && pSecEnumEx(TraceGuidQueryInfo, (void *)&pguid, sizeof pguid, ibuf, ineed, &ineed) == ERROR_SUCCESS);
    if (ibuf) {
        TRACE_GUID_INFO *tgi = (TRACE_GUID_INFO *)ibuf;
        TRACE_PROVIDER_INSTANCE_INFO *tpi = (TRACE_PROVIDER_INSTANCE_INFO *)(tgi + 1);
        TRACE_ENABLE_INFO *tei = (TRACE_ENABLE_INFO *)(tpi + 1);
        CHECK(tgi->InstanceCount == 1 && tpi->EnableCount == 1 && tpi->Pid == GetCurrentProcessId());
        CHECK(tei->IsEnabled == 1 && tei->Level == TRACE_LEVEL_INFORMATION && tei->MatchAnyKeyword == 0x10);
        free(ibuf);
    }

    TRACE_GUID_PROPERTIES gp0 = { 0 }, *gpa[1] = { &gp0 };
    ULONG gcnt = 0;
    ULONG er = EnumerateTraceGuids(gpa, 1, &gcnt);
    CHECK((er == ERROR_SUCCESS || er == ERROR_MORE_DATA) && gcnt >= 1);

    /* Real-time consumer delivery: EventWrite + EventWriteString -> OpenTraceW -> ProcessTrace -> CloseTrace */
    ULONG payload_val = 0x55AA1234;
    EVENT_DATA_DESCRIPTOR edd;
    EventDataDescCreate(&edd, &payload_val, sizeof payload_val);
    CHECK(EventWrite(ph, &ed_ok, 1, &edd) == ERROR_SUCCESS);
    CHECK(EventWriteString(ph, TRACE_LEVEL_INFORMATION, 0x10, L"HelloETW") == ERROR_SUCCESS);

    rec_count = 0; rec_bin_seen = 0; rec_str_seen = 0; rec_bin_val = 0; rec_str_val[0] = 0; rec_ctx_seen = NULL; buf_cb_count = 0;
    EVENT_TRACE_LOGFILEW lf;
    memset(&lf, 0, sizeof lf);
    lf.LoggerName = (WCHAR *)L"TitaniaSession1";
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = consumer_rec_cb;
    lf.BufferCallback = consumer_buf_cb;
    lf.Context = (void *)(uintptr_t)0xCAFE;
    TRACEHANDLE ch = pSecOpenW(&lf);
    CHECK(ch != INVALID_PROCESSTRACE_HANDLE);
    g_rt_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    rt_stop_arg sa1 = { pSecStopW, sh1, &q1.p, 999 };
    HANDLE sth1 = CreateThread(NULL, 0, rt_stop_thread, &sa1, 0, NULL);
    CHECK(pSecProc(&ch, 1, NULL, NULL) == ERROR_SUCCESS);
    CHECK(sth1 && WaitForSingleObject(sth1, 5000) == WAIT_OBJECT_0);
    if (sth1) CloseHandle(sth1);
    CloseHandle(g_rt_stop_ev); g_rt_stop_ev = NULL;
    CHECK(rec_count == 2 && rec_bin_seen == 1 && rec_str_seen == 1);
    CHECK(rec_bin_val == 0x55AA1234 && !wcscmp(rec_str_val, L"HelloETW"));
    CHECK(rec_ctx_seen == (void *)(uintptr_t)0xCAFE && buf_cb_count == 1);
    CHECK(pSecClose(ch) == ERROR_SUCCESS);
    CHECK(pSecClose(ch) == ERROR_INVALID_HANDLE);

    /* StopTraceW disables provider and clears session */
    CHECK(sa1.rc == ERROR_SUCCESS);
    CHECK(sess_cb_count == 2 && sess_cb_ctl == EVENT_CONTROL_CODE_DISABLE_PROVIDER);
    CHECK(!EventEnabled(ph, &ed_ok));
    CHECK(pSecCtlW(sh1, NULL, &q1.p, EVENT_TRACE_CONTROL_QUERY) == ERROR_WMI_INSTANCE_NOT_FOUND);
    CHECK(StopTraceA(sh2, NULL, &q2.p) == ERROR_SUCCESS);
    CHECK(EventUnregister(ph) == ERROR_SUCCESS);

#ifdef __i386__
    {
        unsigned eax = 0;
        unsigned a_en2[11] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        CHECK(abi32_esp_drift((const void *)pSecEn2, a_en2, 11, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);
        unsigned a_cl[2] = { 0x11, 0x22 };
        CHECK(abi32_esp_drift((const void *)pSecClose, a_cl, 2, 0, &eax) == 0 && eax == ERROR_INVALID_HANDLE);
    }
#endif

    if (tdh) FreeLibrary(tdh);
    FreeLibrary(sec);
}

static void test_event_access(void)
{
    GUID ag = { 0xcccc1111, 0x2222, 0x3333, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    ULONG sz = 0;
    CHECK(EventAccessQuery(&ag, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventAccessQuery(&ag, NULL, &sz) == ERROR_MORE_DATA && sz > 0);
    BYTE *sd = (BYTE *)malloc(sz);
    CHECK(sd && EventAccessQuery(&ag, sd, &sz) == ERROR_SUCCESS && IsValidSecurityDescriptor(sd));
    free(sd);

    SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyone = NULL;
    CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
    CHECK(EventAccessControl(NULL, EventSecuritySetDACL, everyone, WMIGUID_QUERY, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(EventAccessControl((LPGUID)&ag, EventSecurityMax, everyone, WMIGUID_QUERY, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(EventAccessControl((LPGUID)&ag, EventSecuritySetDACL, everyone, WMIGUID_QUERY | TRACELOG_LOG_EVENT, TRUE) == ERROR_SUCCESS);
    sz = 0;
    CHECK(EventAccessQuery((LPGUID)&ag, NULL, &sz) == ERROR_MORE_DATA && sz > 0);
    sd = (BYTE *)malloc(sz);
    CHECK(sd && EventAccessQuery((LPGUID)&ag, sd, &sz) == ERROR_SUCCESS && IsValidSecurityDescriptor(sd));
    free(sd);
    CHECK(EventAccessRemove(NULL) == ERROR_INVALID_PARAMETER);
    CHECK(EventAccessRemove((LPGUID)&ag) == ERROR_SUCCESS);
    FreeSid(everyone);
}

static void test_tdh(void)
{
    /* Verify tdh.dll stub image exists in System32 */
    WCHAR sysdir[MAX_PATH], tdh_path[MAX_PATH];
    UINT sl = GetSystemDirectoryW(sysdir, MAX_PATH);
    CHECK(sl > 0 && sl < MAX_PATH - 16);
    _snwprintf(tdh_path, MAX_PATH, L"%ls\\tdh.dll", sysdir);
    CHECK(GetFileAttributesW(tdh_path) != INVALID_FILE_ATTRIBUTES);

    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(tdh != NULL);
    if (!tdh) return;

    typedef ULONG (WINAPI *enum_prov_fn)(PPROVIDER_ENUMERATION_INFO, ULONG *);
    typedef ULONG (WINAPI *fmt_prop_fn)(PTRACE_EVENT_INFO, PEVENT_MAP_INFO, ULONG, USHORT, USHORT, USHORT, USHORT, PBYTE, PULONG, PWCHAR, PUSHORT);
    typedef ULONG (WINAPI *load_mem_fn)(LPCVOID, ULONG);
    typedef struct { WCHAR *FieldName; USHORT CompareOp; WCHAR *Value; } payload_pred_t;
    typedef ULONG (WINAPI *create_pf_fn)(LPCGUID, PCEVENT_DESCRIPTOR, BOOLEAN, ULONG, const payload_pred_t *, PVOID *);
    typedef ULONG (WINAPI *del_pf_fn)(PVOID *);
    typedef ULONG (WINAPI *agg_pf_fn)(ULONG, PVOID *, PBOOLEAN, PEVENT_FILTER_DESCRIPTOR);
    typedef ULONG (WINAPI *clean_pf_fn)(PEVENT_FILTER_DESCRIPTOR);

    enum_prov_fn pEnumProv = (enum_prov_fn)(void *)GetProcAddress(tdh, "TdhEnumerateProviders");
    fmt_prop_fn pFmt = (fmt_prop_fn)(void *)GetProcAddress(tdh, "TdhFormatProperty");
    load_mem_fn pLoadMem = (load_mem_fn)(void *)GetProcAddress(tdh, "TdhLoadManifestFromMemory");
    create_pf_fn pCreatePf = (create_pf_fn)(void *)GetProcAddress(tdh, "TdhCreatePayloadFilter");
    del_pf_fn pDelPf = (del_pf_fn)(void *)GetProcAddress(tdh, "TdhDeletePayloadFilter");
    agg_pf_fn pAggPf = (agg_pf_fn)(void *)GetProcAddress(tdh, "TdhAggregatePayloadFilters");
    clean_pf_fn pCleanPf = (clean_pf_fn)(void *)GetProcAddress(tdh, "TdhCleanupPayloadEventFilterDescriptor");

    CHECK(pEnumProv && pFmt && pLoadMem && pCreatePf && pDelPf && pAggPf && pCleanPf);
    CHECK(GetProcAddress(tdh, "TdhEnumerateProviderFieldInformation") && GetProcAddress(tdh, "TdhQueryProviderFieldInformation"));
    CHECK(GetProcAddress(tdh, "TdhGetEventInformation") && GetProcAddress(tdh, "TdhGetEventMapInformation"));
    CHECK(GetProcAddress(tdh, "TdhGetPropertySize") && GetProcAddress(tdh, "TdhGetProperty"));
    CHECK(GetProcAddress(tdh, "TdhLoadManifest") && GetProcAddress(tdh, "TdhUnloadManifest"));

    /* Register a provider with traits and see it in TdhEnumerateProviders */
    static const GUID tguid = { 0xdddd2222, 0x3333, 0x4444, { 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4 } };
    REGHANDLE rh = 0;
    CHECK(EventRegister(&tguid, NULL, NULL, &rh) == ERROR_SUCCESS && rh);
    struct { USHORT size; char name[15]; } tr = { sizeof tr, "TitaniaTdhProv" };
    CHECK(EventSetInformation(rh, (EVENT_INFO_CLASS)2, &tr, sizeof tr) == ERROR_SUCCESS);

    ULONG bsz = 0;
    CHECK(pEnumProv(NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pEnumProv(NULL, &bsz) == ERROR_INSUFFICIENT_BUFFER && bsz >= sizeof(PROVIDER_ENUMERATION_INFO));
    PROVIDER_ENUMERATION_INFO *pei = (PROVIDER_ENUMERATION_INFO *)malloc(bsz);
    CHECK(pei && pEnumProv(pei, &bsz) == ERROR_SUCCESS && pei->NumberOfProviders >= 1);
    int found = 0;
    for (ULONG i = 0; pei && i < pei->NumberOfProviders; i++) {
        if (!memcmp(&pei->TraceProviderInfoArray[i].ProviderGuid, &tguid, sizeof tguid)) {
            const WCHAR *nm = (const WCHAR *)((const BYTE *)pei + pei->TraceProviderInfoArray[i].ProviderNameOffset);
            if (!wcscmp(nm, L"TitaniaTdhProv")) found = 1;
        }
    }
    CHECK(found == 1);
    free(pei);
    CHECK(EventUnregister(rh) == ERROR_SUCCESS);

    /* TdhFormatProperty: INT32, UINT64, UNICODESTRING, GUID, HEXINT32, BOOLEAN + buffer sizing */
    WCHAR out[128];
    ULONG osz;
    USHORT used;

    INT32 i32 = -42;
    osz = 0; used = 99;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 7 /* INT32 */, 0, 4, sizeof i32, (PBYTE)&i32, &osz, NULL, &used) == ERROR_INSUFFICIENT_BUFFER && osz == 8);
    CHECK(pFmt(NULL, NULL, sizeof(void *), 7 /* INT32 */, 0, 4, sizeof i32, (PBYTE)&i32, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"-42") && used == 4);

    UINT64 u64 = 123456789012345ULL;
    osz = sizeof out; used = 0;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 10 /* UINT64 */, 0, 8, sizeof u64, (PBYTE)&u64, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"123456789012345") && used == 8);

    const WCHAR wstr[] = L"Hello TDH";
    osz = sizeof out; used = 0;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 1 /* UNICODESTRING */, 0, 0, sizeof wstr, (PBYTE)wstr, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"Hello TDH") && used == sizeof wstr);

    osz = sizeof out; used = 0;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 15 /* GUID */, 0, 16, sizeof prov, (PBYTE)&prov, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"{5EB1C0DE-1234-4321-0102-030405060708}") && used == 16);

    UINT32 hx = 0xdeadbeef;
    osz = sizeof out; used = 0;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 20 /* HEXINT32 */, 0, 4, sizeof hx, (PBYTE)&hx, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"0xDEADBEEF") && used == 4);

    UINT32 bval = 1;
    osz = sizeof out; used = 0;
    CHECK(pFmt(NULL, NULL, sizeof(void *), 13 /* BOOLEAN */, 0, 4, sizeof bval, (PBYTE)&bval, &osz, out, &used) == ERROR_SUCCESS);
    CHECK(!wcscmp(out, L"true") && used == 4);

    /* Manifest from memory & payload filters */
    const char fake_xml[] = "<instrumentationManifest/>";
    CHECK(pLoadMem(NULL, 10) == ERROR_INVALID_PARAMETER);
    CHECK(pLoadMem(fake_xml, sizeof fake_xml) == 1465 /* ERROR_XML_PARSE_ERROR: binary manifests only (Win11) */);

    EVENT_DESCRIPTOR pf_ed; EventDescCreate(&pf_ed, 1, 0, 0, 4, 0, 0, 0);
    payload_pred_t pred = { (WCHAR *)L"FieldA", 0, (WCHAR *)L"Value1" };
    void *pf = NULL;
    CHECK(pCreatePf(NULL, &pf_ed, TRUE, 1, &pred, &pf) == ERROR_INVALID_PARAMETER);
    CHECK(pCreatePf(&tguid, &pf_ed, TRUE, 1, &pred, &pf) == ERROR_SUCCESS && pf != NULL);
    EVENT_FILTER_DESCRIPTOR efd = { 0 };
    BOOLEAN mall = FALSE;
    CHECK(pAggPf(1, &pf, &mall, &efd) == ERROR_SUCCESS && efd.Ptr != 0 && efd.Size > 0);
    CHECK(pCleanPf(&efd) == ERROR_SUCCESS && efd.Ptr == 0 && efd.Size == 0);
    CHECK(pDelPf(&pf) == ERROR_SUCCESS && pf == NULL);
    CHECK(pDelPf(&pf) == ERROR_INVALID_PARAMETER);

#ifdef __i386__
    {
        unsigned eax = 0;
        void *pQpf = (void *)GetProcAddress(tdh, "TdhQueryProviderFieldInformation");
        unsigned a_qpf[6] = { 0, 0, 0, 0, 0, 0 };
        CHECK(abi32_esp_drift(pQpf, a_qpf, 6, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);
        unsigned a_fmt[11] = { 0 };
        CHECK(abi32_esp_drift((const void *)pFmt, a_fmt, 11, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);
    }
#endif

    FreeLibrary(tdh);
}

/* ---- Review regression helpers (H3, H6, M5, L3) ---- */
static volatile LONG h3_in_cb;
static volatile LONG h3_cb_finished;
static volatile LONG h3_unreg_done;
static HANDLE h3_ev_enter, h3_ev_release;
static REGHANDLE h3_reg_handle;
static TRACEHANDLE h3_sess_handle;
static const GUID h3_g_conc = { 0x32010002, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static void WINAPI h3_blocking_cb(LPCGUID src, ULONG ctl, UCHAR lvl, ULONGLONG any, ULONGLONG all,
                                  PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{
    (void)src; (void)ctl; (void)lvl; (void)any; (void)all; (void)f; (void)ctx;
    InterlockedIncrement(&h3_in_cb);
    SetEvent(h3_ev_enter);
    WaitForSingleObject(h3_ev_release, 5000);
    InterlockedExchange(&h3_cb_finished, 1);
}

static DWORD WINAPI h3_enable_thread(LPVOID param)
{
    (void)param;
    return EnableTraceEx2(h3_sess_handle, &h3_g_conc, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0xFF, 0, 0, NULL);
}

static DWORD WINAPI h3_unreg_thread(LPVOID param)
{
    (void)param;
    ULONG r = EventUnregister(h3_reg_handle);
    if (r != ERROR_SUCCESS) return 1;
    /* Must NOT have returned before h3_blocking_cb finished! */
    if (!InterlockedCompareExchange(&h3_cb_finished, 0, 0)) return 2;
    InterlockedExchange(&h3_unreg_done, 1);
    return 0;
}

static REGHANDLE h3_reent_handle;
static ULONG h3_reent_res = 999;
static void WINAPI h3_reent_cb(LPCGUID src, ULONG ctl, UCHAR lvl, ULONGLONG any, ULONGLONG all,
                               PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{
    (void)src; (void)ctl; (void)lvl; (void)any; (void)all; (void)f; (void)ctx;
    h3_reent_res = EventUnregister(h3_reent_handle);
}

static TRACEHANDLE h6_close_target;
static ULONG h6_close_rc = 999;
static int h6_events_seen;
static void WINAPI h6_close_in_cb(PEVENT_RECORD rec)
{
    (void)rec;
    h6_events_seen++;
    if (h6_events_seen == 1) h6_close_rc = CloseTrace(h6_close_target);
}

static int h6_str_ok;
static int h6_buf_calls;
static ULONG h6_last_bufs_read;
static int h6_buf_cancel;
static HANDLE h6_buf_ev;
static ULONG WINAPI h6_buf_cb(PEVENT_TRACE_LOGFILEW lf)
{
    h6_buf_calls++;
    h6_last_bufs_read = lf->BuffersRead;
    if (lf->LoggerName && !wcscmp(lf->LoggerName, L"TitaniaH6Owned")) h6_str_ok = 1;
    int cancel = h6_buf_cancel;
    if (h6_buf_ev) SetEvent(h6_buf_ev);
    return cancel ? FALSE : TRUE;
}
typedef struct {
    REGHANDLE rh;
    EVENT_DESCRIPTOR ed;
} h6_prod_arg;
static DWORD WINAPI h6_prod_thread(LPVOID p)
{
    h6_prod_arg *a = (h6_prod_arg *)p;
    EventWrite(a->rh, &a->ed, 0, NULL);
    WaitForSingleObject(h6_buf_ev, 5000);
    h6_buf_cancel = 1;
    EventWrite(a->rh, &a->ed, 0, NULL);
    return 0;
}

static int l3_trace_cb_hits;
static void WINAPI l3_guid_cb(PEVENT_TRACE ev)
{
    (void)ev;
    l3_trace_cb_hits++;
    if (g_rt_stop_ev) SetEvent(g_rt_stop_ev);
}

static int h5_trunc_ok;
static void WINAPI h5_trunc_cb(PEVENT_RECORD rec)
{
    if ((rec->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) && rec->UserData && rec->UserDataLength >= 2) {
        const WCHAR *ws = (const WCHAR *)rec->UserData;
        size_t nw = rec->UserDataLength / sizeof(WCHAR);
        if (nw <= 32767 && ws[nw - 1] == 0 && ws[0] == L'A') h5_trunc_ok = 1;
    }
    if (g_rt_stop_ev) SetEvent(g_rt_stop_ev);
}

static ULONG m5_a_flags, m5_a_level;
static ULONG WINAPI m5_classic_a_cb(WMIDPREQUESTCODE req, PVOID ctx, ULONG *sz, PVOID buf)
{
    (void)req; (void)ctx; (void)sz;
    TRACEHANDLE lh = GetTraceLoggerHandle(buf);
    if (lh != (TRACEHANDLE)-1) {
        m5_a_flags = GetTraceEnableFlags(lh);
        m5_a_level = GetTraceEnableLevel(lh);
    }
    return ERROR_SUCCESS;
}
static ULONG WINAPI m5_classic_b_cb(WMIDPREQUESTCODE req, PVOID ctx, ULONG *sz, PVOID buf)
{
    (void)req; (void)ctx; (void)sz; (void)buf;
    return ERROR_SUCCESS;
}

static void test_review_regressions(void)
{
    /* ---- H3: concurrent EventUnregister waits for in-flight callback; re-entrant does not deadlock ---- */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        TRACEHANDLE sh = 0;
        CHECK(StartTraceW(&sh, L"TitaniaH3Sess", &sp.p) == ERROR_SUCCESS && sh);

        /* Re-entrant EventUnregister from inside EnableCallback */
        static const GUID g_reent = { 0x32010001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        h3_reent_handle = 0; h3_reent_res = 999;
        CHECK(EventRegister(&g_reent, h3_reent_cb, NULL, &h3_reent_handle) == ERROR_SUCCESS);
        CHECK(EnableTraceEx2(sh, &g_reent, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0xFF, 0, 0, NULL) == ERROR_SUCCESS);
        CHECK(h3_reent_res == ERROR_SUCCESS);
        CHECK(EventUnregister(h3_reent_handle) == ERROR_INVALID_HANDLE);

        /* Concurrent EventUnregister from thread 2 waits until thread 1's callback exits */
        h3_in_cb = 0; h3_cb_finished = 0; h3_unreg_done = 0;
        h3_sess_handle = sh;
        h3_ev_enter = CreateEventW(NULL, TRUE, FALSE, NULL);
        h3_ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(EventRegister(&h3_g_conc, h3_blocking_cb, NULL, &h3_reg_handle) == ERROR_SUCCESS);
        HANDLE eth = CreateThread(NULL, 0, h3_enable_thread, NULL, 0, NULL);
        CHECK(eth != NULL);
        CHECK(WaitForSingleObject(h3_ev_enter, 5000) == WAIT_OBJECT_0);
        HANDLE uth = CreateThread(NULL, 0, h3_unreg_thread, NULL, 0, NULL);
        CHECK(uth != NULL);
        Sleep(30);
        CHECK(InterlockedCompareExchange(&h3_unreg_done, 0, 0) == 0);
        SetEvent(h3_ev_release);
        CHECK(WaitForSingleObject(uth, 5000) == WAIT_OBJECT_0);
        CHECK(WaitForSingleObject(eth, 5000) == WAIT_OBJECT_0);
        DWORD ucode = 99, ecode = 99;
        GetExitCodeThread(uth, &ucode);
        GetExitCodeThread(eth, &ecode);
        CHECK(ucode == 0 && ecode == ERROR_SUCCESS && InterlockedCompareExchange(&h3_unreg_done, 0, 0) == 1);
        CloseHandle(uth);
        CloseHandle(eth);
        CloseHandle(h3_ev_enter);
        CloseHandle(h3_ev_release);

        CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS);
    }

    /* ---- H4: EVENT_TRACE_PROPERTIES integer overflow, overlap, LogFileNameOffset preservation, error propagation ---- */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
        TRACEHANDLE sh = 0;
        /* 32-bit ULONG overflow attempt: BufferSize=0xFFFFFFFF, LoggerNameOffset=0xFFFFFFFC */
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = 0xFFFFFFFFu;
        sp.p.LoggerNameOffset = 0xFFFFFFFCu;
        CHECK(StartTraceW(&sh, L"OverflowSess", &sp.p) == ERROR_BAD_LENGTH);

        /* Overlapping LoggerNameOffset and LogFileNameOffset */
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.LogFileNameOffset = sizeof sp.p;
        wcscpy(sp.buf, L"C:\\test.etl");
        sp.p.LoggerNameOffset = sizeof sp.p + 4;
        CHECK(StartTraceW(&sh, L"OverlapSess", &sp.p) == ERROR_BAD_LENGTH);

        /* Caller sets LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) and LoggerNameOffset = 0 */
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        sp.p.LogFileNameOffset = sizeof sp.p;
        wcscpy(sp.buf, L"C:\\mytrace.etl");
        sp.p.LoggerNameOffset = 0;
        CHECK(StartTraceW(&sh, L"LogFirstSess", &sp.p) == ERROR_SUCCESS && sh);
        CHECK(sp.p.LogFileNameOffset == sizeof sp.p);
        CHECK(sp.p.LoggerNameOffset >= sizeof sp.p + sizeof(L"C:\\mytrace.etl"));
        CHECK(!wcscmp((WCHAR *)((BYTE *)&sp.p + sp.p.LogFileNameOffset), L"C:\\mytrace.etl"));
        CHECK(!wcscmp((WCHAR *)((BYTE *)&sp.p + sp.p.LoggerNameOffset), L"LogFirstSess"));

        /* QueryTrace with too-small buffer propagates ERROR_BAD_LENGTH */
        EVENT_TRACE_PROPERTIES tiny;
        memset(&tiny, 0, sizeof tiny);
        tiny.Wnode.BufferSize = sizeof tiny; /* 120 bytes, no room for logger name */
        CHECK(QueryTraceW(sh, NULL, &tiny) == ERROR_BAD_LENGTH);
        CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS);
    }

    /* ---- H5: i386 size_t overflow & unreadable pointer in EventWrite; EventWriteString NUL truncation ---- */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        TRACEHANDLE sh = 0;
        CHECK(StartTraceW(&sh, L"TitaniaH5Sess", &sp.p) == ERROR_SUCCESS && sh);

        static const GUID g5 = { 0x32050001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        REGHANDLE rh = 0;
        CHECK(EventRegister(&g5, NULL, NULL, &rh) == ERROR_SUCCESS);
        CHECK(EnableTraceEx2(sh, &g5, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS);

        EVENT_DESCRIPTOR ed;
        EventDescCreate(&ed, 1, 0, 0, 4, 0, 0, 1);
        ULONG x = 42;
        EVENT_DATA_DESCRIPTOR dds[2];
        EventDataDescCreate(&dds[0], &x, sizeof x);
        /* Crafted huge Size that would wrap 32-bit total + take on i386, pointing at unmapped page */
        void *badp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(badp != NULL);
        VirtualFree(badp, 0, MEM_RELEASE);
        dds[1].Ptr = (ULONGLONG)(uintptr_t)badp;
        dds[1].Size = 0xFFFFFFFCu;
        dds[1].Reserved = 0;
        CHECK(EventWrite(rh, &ed, 2, dds) == ERROR_NOACCESS);

        /* EventWriteString with > 32767 WCHARs must truncate with trailing NUL */
        WCHAR *bigs = (WCHAR *)malloc(33000 * sizeof(WCHAR));
        CHECK(bigs != NULL);
        for (int i = 0; i < 32999; i++) bigs[i] = L'A';
        bigs[32999] = 0;
        CHECK(EventWriteString(rh, 4, 1, bigs) == ERROR_SUCCESS);
        free(bigs);

        EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof lf);
        lf.LoggerName = (LPWSTR)L"TitaniaH5Sess";
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = h5_trunc_cb;
        h5_trunc_ok = 0;
        TRACEHANDLE ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE);
        g_rt_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        rt_stop_arg sa5 = { StopTraceW, sh, &sp.p, 999 };
        HANDLE sth5 = CreateThread(NULL, 0, rt_stop_thread, &sa5, 0, NULL);
        CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_SUCCESS);
        CHECK(sth5 && WaitForSingleObject(sth5, 5000) == WAIT_OBJECT_0);
        if (sth5) CloseHandle(sth5);
        CloseHandle(g_rt_stop_ev); g_rt_stop_ev = NULL;
        CHECK(h5_trunc_ok == 1);
        CHECK(CloseTrace(ch) == ERROR_SUCCESS);
        CHECK(EventUnregister(rh) == ERROR_SUCCESS);
        CHECK(sa5.rc == ERROR_SUCCESS);
    }

    /* ---- H6 & L3: CloseTrace in callback (ERROR_CTX_CLOSE_PENDING), multi-handle pre-validation,
     * owned LoggerName copy, BufferCallback cancel & BuffersRead persistence, SetTraceCallback ---- */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        TRACEHANDLE sh = 0;
        CHECK(StartTraceW(&sh, L"TitaniaH6Owned", &sp.p) == ERROR_SUCCESS && sh);

        static const GUID g6 = { 0x32060001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        REGHANDLE rh = 0;
        CHECK(EventRegister(&g6, NULL, NULL, &rh) == ERROR_SUCCESS);
        CHECK(EnableTraceEx2(sh, &g6, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS);
        EVENT_DESCRIPTOR ed; EventDescCreate(&ed, 1, 0, 0, 4, 0, 0, 1);

        /* Stack-allocated LoggerName overwritten immediately after OpenTraceW */
        WCHAR stack_name[32];
        wcscpy(stack_name, L"TitaniaH6Owned");
        EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof lf);
        lf.LoggerName = stack_name;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.BufferCallback = h6_buf_cb;
        lf.EventRecordCallback = h6_close_in_cb;
        h6_str_ok = 0; h6_buf_calls = 0; h6_last_bufs_read = 0; h6_buf_cancel = 0;
        TRACEHANDLE ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE);
        wcscpy(stack_name, L"CLOBBERED_NAME");

        /* Multi-handle pre-validation: [ch, invalid] must NOT drain queued events */
        CHECK(EventWrite(rh, &ed, 0, NULL) == ERROR_SUCCESS);
        CHECK(EventWrite(rh, &ed, 0, NULL) == ERROR_SUCCESS);
        TRACEHANDLE bad_pair[2] = { ch, (TRACEHANDLE)0xDEADBEEFull };
        CHECK(ProcessTrace(bad_pair, 2, NULL, NULL) == ERROR_INVALID_HANDLE);

        /* Now verify CloseTrace from inside EventRecordCallback stops after event #1 */
        h6_close_target = ch; h6_close_rc = 999; h6_events_seen = 0;
        CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_CANCELLED);
        CHECK(h6_close_rc == 7007 /* ERROR_CTX_CLOSE_PENDING */);
        CHECK(h6_events_seen == 1);
        CHECK(CloseTrace(ch) == ERROR_INVALID_HANDLE); /* already freed when ProcessTrace exited */

        /* Owned LoggerName + persistent BuffersRead + BufferCallback returning FALSE -> ERROR_CANCELLED */
        wcscpy(stack_name, L"TitaniaH6Owned");
        lf.EventRecordCallback = NULL;
        ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE);
        wcscpy(stack_name, L"CLOBBERED2");
        h6_buf_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        h6_prod_arg pa = { rh, ed };
        HANDLE pth = CreateThread(NULL, 0, h6_prod_thread, &pa, 0, NULL);
        CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_CANCELLED);
        CHECK(pth && WaitForSingleObject(pth, 5000) == WAIT_OBJECT_0);
        if (pth) CloseHandle(pth);
        CloseHandle(h6_buf_ev); h6_buf_ev = NULL;
        CHECK(h6_str_ok == 1 && h6_last_bufs_read == 2);
        CHECK(CloseTrace(ch) == ERROR_SUCCESS);

        /* L3: SetTraceCallback dispatch in legacy EventCallback mode */
        CHECK(SetTraceCallback(&g6, l3_guid_cb) == ERROR_SUCCESS);
        l3_trace_cb_hits = 0;
        EVENT_TRACE_LOGFILEW lf_leg;
        memset(&lf_leg, 0, sizeof lf_leg);
        lf_leg.LoggerName = (LPWSTR)L"TitaniaH6Owned";
        lf_leg.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME;
        ch = OpenTraceW(&lf_leg);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE);
        CHECK(EventWrite(rh, &ed, 0, NULL) == ERROR_SUCCESS);
        g_rt_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        rt_stop_arg sa6 = { StopTraceW, sh, &sp.p, 999 };
        HANDLE sth6 = CreateThread(NULL, 0, rt_stop_thread, &sa6, 0, NULL);
        CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_SUCCESS);
        CHECK(sth6 && WaitForSingleObject(sth6, 5000) == WAIT_OBJECT_0);
        if (sth6) CloseHandle(sth6);
        CloseHandle(g_rt_stop_ev); g_rt_stop_ev = NULL;
        CHECK(l3_trace_cb_hits == 1);
        CHECK(RemoveTraceCallback(&g6) == ERROR_SUCCESS);
        CHECK(CloseTrace(ch) == ERROR_SUCCESS);

        CHECK(EventUnregister(rh) == ERROR_SUCCESS);
        CHECK(sa6.rc == ERROR_SUCCESS);
    }

    /* ---- M4: EventAccessControl AddDACL preserves default ACEs + SACL allow/deny flags ---- */
    {
        static const GUID g4 = { 0x32040001, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID everyone = NULL;
        CHECK(AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyone));
        CHECK(EventAccessControl((LPGUID)&g4, EventSecurityAddDACL, everyone, WMIGUID_QUERY, TRUE) == ERROR_SUCCESS);
        ULONG sz = 0;
        CHECK(EventAccessQuery((LPGUID)&g4, NULL, &sz) == ERROR_MORE_DATA && sz > 0);
        BYTE *sd = (BYTE *)malloc(sz);
        CHECK(sd && EventAccessQuery((LPGUID)&g4, sd, &sz) == ERROR_SUCCESS);
        BOOL present = FALSE, defaulted = FALSE;
        PACL dacl = NULL;
        CHECK(GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl);
        CHECK(dacl && dacl->AceCount == 4); /* 3 default + 1 added */
        free(sd);

        /* SACL audit flags: allow=TRUE -> 0x40 (SUCCESSFUL), allow=FALSE -> 0x80 (FAILED) */
        CHECK(EventAccessControl((LPGUID)&g4, EventSecuritySetSACL, everyone, WMIGUID_QUERY, TRUE) == ERROR_SUCCESS);
        CHECK(EventAccessControl((LPGUID)&g4, EventSecurityAddSACL, everyone, WMIGUID_QUERY, FALSE) == ERROR_SUCCESS);
        sz = 0;
        CHECK(EventAccessQuery((LPGUID)&g4, NULL, &sz) == ERROR_MORE_DATA && sz > 0);
        sd = (BYTE *)malloc(sz);
        CHECK(sd && EventAccessQuery((LPGUID)&g4, sd, &sz) == ERROR_SUCCESS);
        PACL sacl = NULL;
        CHECK(GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted) && present && sacl && sacl->AceCount == 2);
        if (sacl && sacl->AceCount == 2) {
            PACE_HEADER a0 = NULL, a1 = NULL;
            CHECK(GetAce(sacl, 0, (void **)&a0) && GetAce(sacl, 1, (void **)&a1));
            CHECK(a0 && a0->AceFlags == SUCCESSFUL_ACCESS_ACE_FLAG);
            CHECK(a1 && a1->AceFlags == FAILED_ACCESS_ACE_FLAG);
        }
        free(sd);
        CHECK(EventAccessRemove((LPGUID)&g4) == ERROR_SUCCESS);
        FreeSid(everyone);
    }

    /* ---- M5, L2, L4: Classic GetTraceEnableFlags/Level per-provider, control==3, V2 FilterDescCount, EnumerateTraceGuids ---- */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
        memset(&sp, 0, sizeof sp);
        sp.p.Wnode.BufferSize = sizeof sp;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        TRACEHANDLE sh = 0;
        CHECK(StartTraceW(&sh, L"TitaniaM5Sess", &sp.p) == ERROR_SUCCESS && sh);

        static const GUID ga = { 0x32050010, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        static const GUID gb = { 0x32050011, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        TRACEHANDLE ha = 0, hb = 0;
        CHECK(RegisterTraceGuidsW(m5_classic_a_cb, NULL, &ga, 0, NULL, NULL, NULL, &ha) == ERROR_SUCCESS);
        CHECK(RegisterTraceGuidsW(m5_classic_b_cb, NULL, &gb, 0, NULL, NULL, NULL, &hb) == ERROR_SUCCESS);
        CHECK(EnableTrace(TRUE, 0x11, 2, &ga, sh) == ERROR_SUCCESS);
        CHECK(m5_a_flags == 0x11 && m5_a_level == 2);
        CHECK(EnableTrace(TRUE, 0x22, 4, &gb, sh) == ERROR_SUCCESS);
        /* Updating provider A must deliver A's new flags/level (0x33, 3), NOT B's (0x22, 4) */
        CHECK(EnableTrace(TRUE, 0x33, 3, &ga, sh) == ERROR_SUCCESS);
        CHECK(m5_a_flags == 0x33 && m5_a_level == 3);

        /* control == 3 rejected */
        CHECK(EnableTraceEx2(sh, &ga, 3, 4, 0, 0, 0, NULL) == ERROR_INVALID_PARAMETER);

        /* L2: V2 FilterDescCount == 0 ignores EnableFilterDesc; >0 with NULL rejected */
        ENABLE_TRACE_PARAMETERS ep2;
        memset(&ep2, 0, sizeof ep2);
        ep2.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        ep2.FilterDescCount = 0;
        ep2.EnableFilterDesc = (PEVENT_FILTER_DESCRIPTOR)(uintptr_t)0x1234; /* bogus, must be ignored */
        CHECK(EnableTraceEx2(sh, &ga, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 3, 0x44, 0, 0, &ep2) == ERROR_SUCCESS);
        ep2.FilterDescCount = 1;
        ep2.EnableFilterDesc = NULL;
        CHECK(EnableTraceEx2(sh, &ga, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 3, 0x44, 0, 0, &ep2) == ERROR_INVALID_PARAMETER);

        /* L4: EnumerateTraceGuids validates all arr elements before writing outputs */
        TRACE_GUID_PROPERTIES gp0;
        memset(&gp0, 0xA5, sizeof gp0);
        PTRACE_GUID_PROPERTIES gpa[2] = { &gp0, NULL };
        ULONG gret = 0x7777;
        CHECK(EnumerateTraceGuids(gpa, 2, &gret) == ERROR_INVALID_PARAMETER);
        CHECK(gret == 0x7777 && gp0.GuidType == 0xA5A5A5A5u);

        CHECK(UnregisterTraceGuids(ha) == ERROR_SUCCESS);
        CHECK(UnregisterTraceGuids(hb) == ERROR_SUCCESS);
        CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS);
    }

    /* ---- M1 & M2: TDH overflow caps, post-2038 FILETIME, NULL string, ptr_size validation, TdhGetProperty NULL UserData ---- */
    {
        HMODULE tdh = LoadLibraryA("tdh.dll");
        CHECK(tdh != NULL);
        if (tdh) {
            typedef ULONG (WINAPI *fmt_fn)(PTRACE_EVENT_INFO, PEVENT_MAP_INFO, ULONG, USHORT, USHORT, USHORT, USHORT, PBYTE, PULONG, PWCHAR, PUSHORT);
            typedef ULONG (WINAPI *getp_fn)(PEVENT_RECORD, ULONG, PTDH_CONTEXT, ULONG, PPROPERTY_DATA_DESCRIPTOR, ULONG, PBYTE);
            typedef struct { WCHAR *FieldName; USHORT CompareOp; WCHAR *Value; } pred_t;
            typedef ULONG (WINAPI *cpf_fn)(LPCGUID, PCEVENT_DESCRIPTOR, BOOLEAN, ULONG, const pred_t *, PVOID *);
            typedef ULONG (WINAPI *apf_fn)(ULONG, PVOID *, PBOOLEAN, PEVENT_FILTER_DESCRIPTOR);
            fmt_fn pFmt = (fmt_fn)(void *)GetProcAddress(tdh, "TdhFormatProperty");
            getp_fn pGetP = (getp_fn)(void *)GetProcAddress(tdh, "TdhGetProperty");
            cpf_fn pCpf = (cpf_fn)(void *)GetProcAddress(tdh, "TdhCreatePayloadFilter");
            apf_fn pApf = (apf_fn)(void *)GetProcAddress(tdh, "TdhAggregatePayloadFilters");

            /* M1: overflow & huge count caps */
            EVENT_DESCRIPTOR ed; EventDescCreate(&ed, 1, 0, 0, 4, 0, 0, 0);
            pred_t pr = { (WCHAR *)L"F", 0, (WCHAR *)L"V" };
            void *pf = NULL;
            CHECK(pCpf(&prov, &ed, TRUE, 100000, &pr, &pf) == ERROR_INVALID_PARAMETER);
            EVENT_FILTER_DESCRIPTOR efd = { 0 };
            BOOLEAN mall = FALSE;
            void *dummy = NULL;
            CHECK(pApf(0x10000000u, &dummy, &mall, &efd) == ERROR_INVALID_PARAMETER);

            /* M2: post-2038 FILETIME (2040-02-29T12:34:56Z) */
            WCHAR out[128];
            ULONG osz = sizeof out;
            USHORT used = 0;
            /* Days 1970-01-01 to 2040-02-29 = 25626; 25626*86400 + 12*3600 + 34*60 + 56 = 2214131696 */
            ULONGLONG ft_2040 = 116444736000000000ULL + 2214131696ULL * 10000000ULL;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 17 /* FILETIME */, 0, 8, 8, (PBYTE)&ft_2040, &osz, out, &used) == ERROR_SUCCESS);
            CHECK(!wcscmp(out, L"2040-02-29T12:34:56Z") && used == 8);

            /* M2: NULL zero-length string + prop_len > user_data_len */
            osz = sizeof out; used = 9;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 1 /* UNICODESTRING */, 0, 0, 0, NULL, &osz, out, &used) == ERROR_SUCCESS);
            CHECK(out[0] == 0 && used == 0);
            osz = sizeof out; used = 9;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 2 /* ANSISTRING */, 0, 0, 0, NULL, &osz, out, &used) == ERROR_SUCCESS);
            CHECK(out[0] == 0 && used == 0);
            const WCHAR tiny_w[] = L"hi";
            osz = sizeof out;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 1, 0, 20, sizeof tiny_w, (PBYTE)tiny_w, &osz, out, &used) == ERROR_BUFFER_OVERFLOW);

            /* M2: ptr_size validation */
            ULONGLONG pv = 0x1234;
            osz = sizeof out;
            CHECK(pFmt(NULL, NULL, 0, 16 /* POINTER */, 0, 8, 8, (PBYTE)&pv, &osz, out, &used) == ERROR_INVALID_PARAMETER);
            CHECK(pFmt(NULL, NULL, 2, 308 /* SIZET */, 0, 8, 8, (PBYTE)&pv, &osz, out, &used) == ERROR_INVALID_PARAMETER);

            /* BINARY & COUNTEDSTRING */
            BYTE bin[3] = { 0xDE, 0xAD, 0x05 };
            osz = sizeof out;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 14 /* BINARY */, 0, 3, 3, bin, &osz, out, &used) == ERROR_SUCCESS);
            CHECK(!wcscmp(out, L"0xDEAD05") && used == 3);
            BYTE csbuf[10] = { 6, 0, 'A', 0, 'B', 0, 'C', 0 };
            osz = sizeof out;
            CHECK(pFmt(NULL, NULL, sizeof(void *), 300 /* COUNTEDSTRING */, 0, 0, 8, csbuf, &osz, out, &used) == ERROR_SUCCESS);
            CHECK(!wcscmp(out, L"ABC") && used == 8);

            /* M2: TdhGetProperty with UserDataLength > 0 && UserData == NULL */
            EVENT_RECORD rec;
            memset(&rec, 0, sizeof rec);
            rec.EventHeader.Flags = EVENT_HEADER_FLAG_STRING_ONLY;
            rec.UserDataLength = 12;
            rec.UserData = NULL;
            PROPERTY_DATA_DESCRIPTOR pdd = { (ULONGLONG)(uintptr_t)L"String", ~0u, 0 };
            BYTE pbuf[16];
            CHECK(pGetP(&rec, 0, NULL, 1, &pdd, sizeof pbuf, pbuf) == 15005 /* ERROR_EVT_INVALID_EVENT_DATA */);

            FreeLibrary(tdh);
        }
    }

    /* ---- R1: 32-bit pointer wraparound in EVENT_TRACE_PROPERTIES offsets ---- */
    {
        struct {
            BYTE guard_before[64];
            EVENT_TRACE_PROPERTIES p;
            WCHAR buf[64];
        } sp;
        BYTE expected_guard[64];
        memset(expected_guard, 0x5A, sizeof expected_guard);
        memset(sp.guard_before, 0x5A, sizeof sp.guard_before);
        TRACEHANDLE sh = 0;

        /* StartTraceA with 1-char name ("a" -> 2 bytes): BufferSize=0xFFFFFFFF, LoggerNameOffset=0xFFFFFFFC */
        memset(&sp.p, 0, sizeof sp.p);
        memset(sp.buf, 0, sizeof sp.buf);
        sp.p.Wnode.BufferSize = 0xFFFFFFFFu;
        sp.p.LoggerNameOffset = 0xFFFFFFFCu;
        CHECK(StartTraceA(&sh, "a", &sp.p) == ERROR_BAD_LENGTH && sh == 0);
        CHECK(memcmp(sp.guard_before, expected_guard, sizeof expected_guard) == 0);

        /* StartTraceW with 1-char name (L"a" -> 4 bytes): BufferSize=0xFFFFFFFF, LoggerNameOffset=0xFFFFFFFA */
        memset(&sp.p, 0, sizeof sp.p);
        memset(sp.buf, 0, sizeof sp.buf);
        sp.p.Wnode.BufferSize = 0xFFFFFFFFu;
        sp.p.LoggerNameOffset = 0xFFFFFFFAu;
        CHECK(StartTraceW(&sh, L"a", &sp.p) == ERROR_BAD_LENGTH && sh == 0);
        CHECK(memcmp(sp.guard_before, expected_guard, sizeof expected_guard) == 0);

        /* Also test LoggerNameOffset=0xFFFFFFFC with StartTraceW(L"a") */
        memset(&sp.p, 0, sizeof sp.p);
        sp.p.Wnode.BufferSize = 0xFFFFFFFFu;
        sp.p.LoggerNameOffset = 0xFFFFFFFCu;
        CHECK(StartTraceW(&sh, L"a", &sp.p) == ERROR_BAD_LENGTH && sh == 0);
        CHECK(memcmp(sp.guard_before, expected_guard, sizeof expected_guard) == 0);
    }

    /* ---- R2: odd-aligned WCHAR* crossing page offset 4095 into PAGE_NOACCESS ---- */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD old_prot = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old_prot));

            struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp;
            memset(&sp, 0, sizeof sp);
            sp.p.Wnode.BufferSize = sizeof sp;
            sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            TRACEHANDLE sh = 0;
            CHECK(StartTraceW(&sh, L"TitaniaR2Sess", &sp.p) == ERROR_SUCCESS && sh);

            static const GUID g_r2 = { 0x32090002, 1, 2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            REGHANDLE rh = 0;
            CHECK(EventRegister(&g_r2, NULL, NULL, &rh) == ERROR_SUCCESS);
            CHECK(EnableTraceEx2(sh, &g_r2, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS);

            /* EventWriteString: odd-aligned pointer directly at page_end - 1 (offset 4095) */
            pages[4095] = 'X';
            CHECK(EventWriteString(rh, 4, 1, (const WCHAR *)(pages + 4095)) == ERROR_NOACCESS);

            /* EventWriteString: odd-aligned pointer starting at page_end - 3 (offset 4093),
             * valid WCHAR at [4093,4094] then straddling [4095,4096] into PAGE_NOACCESS */
            pages[4093] = 'A';
            pages[4094] = 0;
            pages[4095] = 'B';
            CHECK(EventWriteString(rh, 4, 1, (const WCHAR *)(pages + 4093)) == ERROR_NOACCESS);

            /* ControlTraceW(UPDATE): LogFileNameOffset at offset 4095 (page_end - 1) */
            EVENT_TRACE_PROPERTIES *up = (EVENT_TRACE_PROPERTIES *)pages;
            memset(up, 0, sizeof *up);
            up->Wnode.BufferSize = 4096 + 64;
            up->LoggerNameOffset = sizeof *up;
            up->LogFileNameOffset = 4095;
            pages[4095] = 'Y';
            CHECK(ControlTraceW(sh, NULL, up, EVENT_TRACE_CONTROL_UPDATE) == ERROR_NOACCESS);

            /* ControlTraceW(UPDATE): LogFileNameOffset at offset 4093, advancing into [4095,4096] */
            memset(up, 0, sizeof *up);
            up->Wnode.BufferSize = 4096 + 64;
            up->LoggerNameOffset = sizeof *up;
            up->LogFileNameOffset = 4093;
            pages[4093] = 'A';
            pages[4094] = 0;
            pages[4095] = 'B';
            CHECK(ControlTraceW(sh, NULL, up, EVENT_TRACE_CONTROL_UPDATE) == ERROR_NOACCESS);

            /* Verify session and etw_lock remain completely healthy afterward */
            CHECK(QueryTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS);
            CHECK(EventUnregister(rh) == ERROR_SUCCESS);
            CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }
}

int main(void)
{
    test_register();
    test_limit();
    test_threads();
    test_activity();
    test_classic();
    test_ntdll();
    test_sessions_and_sechost();
    test_event_access();
    test_tdh();
    test_review_regressions();
    if (fails) { printf("ETW FAILED (%d)\n", fails); return 1; }
    printf("ETW OK\n");
    return 0;
}
