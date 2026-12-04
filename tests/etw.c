/* ETW providers (src/etw.cpp): EventRegister/EventUnregister/EventWrite*, EventSetInformation, EventEnabled,
 * EventActivityIdControl, RegisterTraceGuids/UnregisterTraceGuids, the logger-handle calls, and ntdll's Etw* names.
 * Titania has no trace sessions: handles are real and checked, writes record nothing, nothing is enabled.
 * Error codes follow Wine's advapi32 eventlog tests (which record Windows' answers) and Microsoft's docs. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <evntprov.h>
#include <evntrace.h>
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

int main(void)
{
    test_register();
    test_limit();
    test_threads();
    test_activity();
    test_classic();
    test_ntdll();
    if (fails) { printf("ETW FAILED (%d)\n", fails); return 1; }
    printf("ETW OK\n");
    return 0;
}
