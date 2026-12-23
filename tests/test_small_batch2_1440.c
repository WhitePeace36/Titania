/* Wave 1440, small batch 2: one part per bug (no argument: all of them; `part` names one).
 *   orpc     the marshaller took tt_heap_size's -1 (a block an IMallocSpy moved) for a length and walked memory to its end
 *   sched    task times: 0 and -1 stood for "none", i386 ended in 2038, a start far away or long ago never came
 *   http     a Last-Modified date after January 2038 was refused on i386
 *   power    a cycle or a long chain of duplicated power schemes was "Balanced"
 *   kmt      D3DKMT removed the record another process had put under the same name
 *   quartz   the position ran on, then stepped back, while the filters were still pausing or stopping
 *   gl       OpenGL into a D3DKMTCreateDCFromMemory bitmap whose memory another thread takes away
 * tests/small_batch2.sh holds the ones about the boot's services (`short` ends at once, `query` asks for a status,
 * `install` makes the auto-start service whose program is `serve`, `poll` a service that asks for a status all the time and
 * a task, `resolve` looks for the endpoint of a service that hangs) and about a stopped process with the lock of the D3DKMT
 * records (`kmt-held`). */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <rpc.h>
#include <rpcdcep.h>
#include <powrprof.h>
#include <mfapi.h>
#include <mfidl.h>
#include <dshow.h>
#include <GL/gl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static WCHAR self[MAX_PATH];
static HANDLE start(const WCHAR *args)
{
    WCHAR cmd[2 * MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" %ls", self, args);
    if (!CreateProcessW(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess %lu", GetLastError()); return NULL; }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* ------------------------------------------------------------------ orpc: GetIDsOfNames' array of strings, spied on in the server */
static const GUID CLSID_Orpc = { 0x5b2a1440, 0x0001, 0x4c1e, { 0x9a, 0x11, 0x14, 0x40, 0x5b, 0x2a, 0x00, 0x01 } };
static volatile LONG spied, unspied;
static HRESULT WINAPI spy_qi(IMallocSpy *t, REFIID i, void **o) { if (IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IMallocSpy)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI spy_ref(IMallocSpy *t) { return 2; }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *t, SIZE_T n) { return n + 16; }
static void *WINAPI spy_post_alloc(IMallocSpy *t, void *p) { return p ? (char *)p + 16 : NULL; }
static void *WINAPI spy_pre_free(IMallocSpy *t, void *p, BOOL s) { InterlockedIncrement(s ? &spied : &unspied); return p && s ? (char *)p - 16 : p; }
static void WINAPI spy_post_free(IMallocSpy *t, BOOL s) {}
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *t, void *p, SIZE_T n, void **o, BOOL s) { *o = p && s ? (char *)p - 16 : p; return n ? n + (s ? 16 : 0) : 0; }
static void *WINAPI spy_post_realloc(IMallocSpy *t, void *p, BOOL s) { return p && s ? (char *)p + 16 : p; }
static void *WINAPI spy_pre_ptr(IMallocSpy *t, void *p, BOOL s) { return p && s ? (char *)p - 16 : p; }
static SIZE_T WINAPI spy_post_size(IMallocSpy *t, SIZE_T n, BOOL s) { return s && n != (SIZE_T)-1 ? n - 16 : n; }
static int WINAPI spy_post_did(IMallocSpy *t, void *p, BOOL s, int r) { return r; }
static void WINAPI spy_min(IMallocSpy *t) {}
static IMallocSpyVtbl spy_vtbl = { spy_qi, spy_ref, spy_ref, spy_pre_alloc, spy_post_alloc, spy_pre_free, spy_post_free, spy_pre_realloc, spy_post_realloc,
                                   spy_pre_ptr, spy_post_size, spy_pre_ptr, spy_post_did, spy_min, spy_min };
static IMallocSpy spy = { &spy_vtbl };

static HANDLE quit;
static HRESULT WINAPI d_qi(IDispatch *t, REFIID i, void **o)
{
    if (IsEqualGUID(i, &IID_IUnknown) || IsEqualGUID(i, &IID_IDispatch)) { *o = t; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI d_ref(IDispatch *t) { return 2; }
static HRESULT WINAPI d_count(IDispatch *t, UINT *n) { *n = 0; return S_OK; }
static HRESULT WINAPI d_info(IDispatch *t, UINT i, LCID l, ITypeInfo **o) { *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI d_ids(IDispatch *t, REFIID r, LPOLESTR *names, UINT n, LCID l, DISPID *ids)
{
    for (UINT i = 0; i < n; i++) ids[i] = (DISPID)wcslen(names[i]);
    if (!wcscmp(names[0], L"quit")) SetEvent(quit);
    return S_OK;
}
static HRESULT WINAPI d_invoke(IDispatch *t, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { return E_NOTIMPL; }
static IDispatchVtbl d_vtbl = { d_qi, d_ref, d_ref, d_count, d_info, d_ids, d_invoke };
static IDispatch disp = { &d_vtbl };

static int orpc_server(HANDLE ready)
{
    DWORD cookie;
    quit = CreateEventW(NULL, TRUE, FALSE, NULL);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (CoRegisterMallocSpy(&spy) != S_OK) return 3;
    if (CoRegisterClassObject(&CLSID_Orpc, (IUnknown *)&disp, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie) != S_OK) return 4;
    SetEvent(ready);
    if (WaitForSingleObject(quit, 10000)) return 5;
    Sleep(50);   /* the call that asked for the end returns */
    return unspied ? 6 : spied ? 0 : 7;
}
static void part_orpc(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE ready = CreateEventW(&sa, TRUE, FALSE, NULL);
    WCHAR args[64];
    swprintf(args, 64, L"orpc-server %lu", (unsigned long)(ULONG_PTR)ready);
    HANDLE srv = start(args), w[2] = { ready, srv };
    if (!srv) return;
    CHECK(WaitForMultipleObjects(2, w, FALSE, 10000) == WAIT_OBJECT_0, "server not ready");
    IDispatch *d = NULL;
    HRESULT hr = CoGetClassObject(&CLSID_Orpc, CLSCTX_LOCAL_SERVER, NULL, &IID_IDispatch, (void **)&d);
    CHECK(hr == S_OK && d, "CoGetClassObject %#lx", (unsigned long)hr);
    if (d) {
        LPOLESTR names[3] = { (LPOLESTR)L"one", (LPOLESTR)L"three", (LPOLESTR)L"seventeen letters" };
        DISPID ids[3];
        for (int i = 0; i < 20; i++) {
            memset(ids, 0, sizeof ids);
            hr = IDispatch_GetIDsOfNames(d, &IID_NULL, names, 3, 0, ids);
            CHECK(hr == S_OK && ids[0] == 3 && ids[1] == 5 && ids[2] == 17, "call %d: %#lx %ld %ld %ld", i, (unsigned long)hr, ids[0], ids[1], ids[2]);
            if (hr) break;
        }
        names[0] = (LPOLESTR)L"quit";
        hr = IDispatch_GetIDsOfNames(d, &IID_NULL, names, 1, 0, ids);
        CHECK(hr == S_OK, "quit %#lx", (unsigned long)hr);
        IDispatch_Release(d);
    }
    DWORD code = 99;
    if (WaitForSingleObject(srv, 10000)) TerminateProcess(srv, 98);
    GetExitCodeProcess(srv, &code);
    CHECK(code == 0, "server ended with %#lx (6: it freed memory that nobody allocated)", code);
    CloseHandle(srv); CloseHandle(ready);
}

/* ------------------------------------------------------------------ sched */
static ITaskFolder *root;
static IRegisteredTask *sched_reg(const WCHAR *name, const WCHAR *trigger)
{
    static WCHAR x[4096];
    VARIANT none = { 0 };
    IRegisteredTask *t = NULL;
    swprintf(x, 4096, L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers>%ls</Triggers>"
                      L"<Actions><Exec><Command>C:\\none.exe</Command></Exec></Actions></Task>", trigger);
    BSTR p = SysAllocString(name), b = SysAllocString(x);
    HRESULT hr = ITaskFolder_RegisterTask(root, p, b, TASK_CREATE_OR_UPDATE, none, none, TASK_LOGON_INTERACTIVE_TOKEN, none, &t);
    CHECK(hr == S_OK && t, "%ls: %#lx", name, (unsigned long)hr);
    SysFreeString(p); SysFreeString(b);
    return t;
}
static void sched_del(IRegisteredTask *t, const WCHAR *name)
{
    BSTR p = SysAllocString(name);
    if (t) IRegisteredTask_Release(t);
    ITaskFolder_DeleteTask(root, p, 0);
    SysFreeString(p);
}
#define DAY(y, m, d) ((SYSTEMTIME){ y, m, 0, d, 0, 0, 0, 0 })
#define DAILY(start, more) L"<CalendarTrigger><StartBoundary>" start L"</StartBoundary>" more L"<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"
/* the runs of one trigger; to: may be NULL; -1: no answer */
#define NO_MORE_RUNS ((HRESULT)0x00041304)   /* SCHED_S_TASK_NO_MORE_RUNS */
#define NOT_SCHEDULED ((HRESULT)0x00041305)
static int sched_runs(const WCHAR *trigger, SYSTEMTIME from, const SYSTEMTIME *to, DWORD want, SYSTEMTIME *first, HRESULT *ret)
{
    IRegisteredTask *t = sched_reg(L"\\SB2", trigger);
    DWORD n = want;
    SYSTEMTIME *times = NULL;
    if (!t) return -1;
    HRESULT hr = IRegisteredTask_GetRunTimes(t, &from, (SYSTEMTIME *)to, &n, &times);
    if (ret) *ret = hr;
    memset(first, 0, sizeof *first);
    if (hr >= 0 && n) *first = times[0];
    if (hr >= 0) CoTaskMemFree(times);
    sched_del(t, L"\\SB2");
    return hr < 0 ? -1 : (int)n;
}

typedef struct { uint8_t b[1024]; size_t n; } Wire;
static void wr32(Wire *w, uint32_t v) { while (w->n & 3) w->b[w->n++] = 0; memcpy(w->b + w->n, &v, 4); w->n += 4; }
static const RPC_CLIENT_INTERFACE sch_if = {
    sizeof(RPC_CLIENT_INTERFACE), { { 0x86d35949, 0x83c9, 0x4044, { 0xb4, 0x24, 0xdb, 0x36, 0x32, 0x31, 0xfd, 0x0c } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } }, NULL, 0, NULL, 0, NULL, 0 };
/* SchRpcScheduledRuntimes: the number of runs, *hr its result */
static int rpc_runs(const WCHAR *path, const SYSTEMTIME *from, const SYSTEMTIME *to, uint32_t want, HRESULT *hr)
{
    unsigned char *s = NULL;
    RPC_BINDING_HANDLE h = NULL;
    Wire w = { { 0 }, 0 };
    int n = -1;
    *hr = E_FAIL;
    if (RpcStringBindingComposeA(NULL, (unsigned char *)"ncalrpc", NULL, NULL, NULL, &s) || RpcBindingFromStringBindingA(s, &h) ||
        RpcEpResolveBinding(h, (RPC_IF_HANDLE)&sch_if)) { CHECK(0, "no binding"); return -1; }
    RpcStringFreeA(&s);
    uint32_t len = (uint32_t)wcslen(path) + 1;
    wr32(&w, len); wr32(&w, 0); wr32(&w, len);
    memcpy(w.b + w.n, path, len * 2); w.n += len * 2;
    wr32(&w, 0x20000); memcpy(w.b + w.n, from, 16); w.n += 16;
    wr32(&w, 0x20004); memcpy(w.b + w.n, to, 16); w.n += 16;
    wr32(&w, 0); wr32(&w, want);
    RPC_MESSAGE m;
    memset(&m, 0, sizeof m);
    m.Handle = h; m.DataRepresentation = 0x10; m.ProcNum = 15; m.BufferLength = (unsigned)w.n; m.RpcInterfaceInformation = (void *)&sch_if;
    RPC_STATUS st = I_RpcGetBuffer(&m);
    if (!st) { memcpy(m.Buffer, w.b, w.n); st = I_RpcSendReceive(&m); }
    CHECK(st == 0, "SchRpcScheduledRuntimes %ld", (long)st);
    if (!st && m.BufferLength >= 8) {
        memcpy(&n, m.Buffer, 4);
        memcpy(hr, (char *)m.Buffer + m.BufferLength - 4, 4);
        I_RpcFreeBuffer(&m);
    }
    RpcBindingFree(&h);
    return n;
}
static void part_sched(void)
{
    ITaskService *s = NULL;
    VARIANT none = { 0 };
    BSTR b = SysAllocString(L"\\");
    SYSTEMTIME r, to;
    HRESULT hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&s);
    if (hr == S_OK) hr = ITaskService_Connect(s, none, none, none, none);
    if (hr == S_OK) hr = ITaskService_GetFolder(s, b, &root);
    SysFreeString(b);
    CHECK(hr == S_OK, "%#lx", (unsigned long)hr);
    if (hr) return;
    int n;
    /* across the end of a 32-bit time_t */
    n = sched_runs(DAILY(L"2037-12-30T10:00:00", L""), DAY(2037, 12, 30), (to = DAY(2038, 2, 2), &to), 0, &r, &hr);
    CHECK(n == 34 && r.wYear == 2037 && r.wDay == 30 && r.wHour == 10, "%d runs, %#lx, first %u-%u", n, (unsigned long)hr, r.wYear, r.wDay);
    n = sched_runs(L"<TimeTrigger><StartBoundary>2040-05-06T07:08:09Z</StartBoundary></TimeTrigger>", DAY(2040, 1, 1), (to = DAY(2041, 1, 1), &to), 0, &r, NULL);
    CHECK(n == 1 && r.wYear == 2040 && r.wMonth == 5 && r.wSecond == 9, "%d runs, %u-%u", n, r.wYear, r.wMonth);
    n = sched_runs(L"<TimeTrigger><StartBoundary>2040-05-06T07:08:09</StartBoundary></TimeTrigger>", DAY(2026, 1, 1), (to = DAY(2030, 1, 1), &to), 0, &r, NULL);
    CHECK(n == 0, "a task of 2040 runs before 2030: %d", n);
    /* no end is no end (bug: it was January 2038) */
    n = sched_runs(DAILY(L"2040-03-01T10:00:00", L""), DAY(2040, 3, 1), NULL, 3, &r, &hr);
    CHECK(n == 3 && hr == S_FALSE && r.wYear == 2040, "%d runs, %#lx, %u", n, (unsigned long)hr, r.wYear);
    /* a start far away, or longer ago than 50 years, is one */
    n = sched_runs(DAILY(L"2031-06-01T10:00:00", L""), DAY(2027, 1, 1), NULL, 1, &r, NULL);
    CHECK(n == 1 && r.wYear == 2031 && r.wMonth == 6 && r.wDay == 1, "%d runs, %u-%u-%u", n, r.wYear, r.wMonth, r.wDay);
    n = sched_runs(DAILY(L"1970-01-02T10:00:00", L""), DAY(2027, 1, 1), NULL, 1, &r, NULL);
    CHECK(n == 1 && r.wYear == 2027 && r.wDay == 1 && r.wHour == 10, "%d runs, %u", n, r.wYear);
    n = sched_runs(L"<CalendarTrigger><StartBoundary>2040-01-15T06:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>31</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>",
                   DAY(2027, 1, 1), NULL, 2, &r, NULL);
    CHECK(n == 2 && r.wYear == 2040 && r.wMonth == 1 && r.wDay == 31, "%d runs, %u-%u-%u", n, r.wYear, r.wMonth, r.wDay);
    /* 1970-01-01T00:00:00Z, 0 as a number, is a time: as a run and as an end */
    n = sched_runs(L"<TimeTrigger><StartBoundary>1970-01-01T00:00:00Z</StartBoundary></TimeTrigger>", DAY(1969, 12, 30), (to = DAY(1970, 1, 3), &to), 0, &r, NULL);
    CHECK(n == 1, "%d runs", n);
    n = sched_runs(DAILY(L"1969-12-01T10:00:00", L"<EndBoundary>1970-01-01T00:00:00Z</EndBoundary>"), DAY(2027, 1, 1), NULL, 2, &r, NULL);
    CHECK(n == 0, "an EndBoundary of 1970: %d runs", n);
    /* a SYSTEMTIME's last year is 30827: Windows 26100, sweep188 dates.GetRunTimes.<task>.start_30827.end_NULL.count_5. The first
     * row is daily_from_30827-12-30 (a StartBoundary that Titania cannot read yet) with an earlier start, the last one inferred
     * from 29_February, which has no run after 30824 */
    static const struct { const WCHAR *trigger; SYSTEMTIME from; DWORD ask, n; SYSTEMTIME last; HRESULT hr; } far_[] = {
        { DAILY(L"2027-01-01T10:00:00", L""), { 30827, 12, 0, 30 }, 5, 5, { 30827, 12, 0, 31, 23, 59 }, S_FALSE },
        { DAILY(L"2020-01-01T12:00:00", L""), { 30827, 12, 0, 1 }, 5, 5, { 30827, 12, 0, 5, 12 }, S_FALSE },
        { L"<CalendarTrigger><StartBoundary>2097-02-28T12:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>29</Day></DaysOfMonth>"
          L"<Months><February /></Months></ScheduleByMonth></CalendarTrigger>", { 30827, 12, 0, 1 }, 5, 0, { 0 }, NO_MORE_RUNS },
        { L"<CalendarTrigger><StartBoundary>2027-01-01T10:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>29</Day></DaysOfMonth>"
          L"<Months><February /></Months></ScheduleByMonth></CalendarTrigger>", { 2027, 1, 0, 1 }, 100000, 6984, { 30824, 2, 0, 29, 10 }, S_OK },
    };
    for (int i = 0; i < 4; i++) {
        IRegisteredTask *t = sched_reg(L"\\SB2F", far_[i].trigger);
        SYSTEMTIME *times = NULL, from = far_[i].from, l = { 0 };
        DWORD c = far_[i].ask;
        HRESULT h = t ? IRegisteredTask_GetRunTimes(t, &from, NULL, &c, &times) : E_FAIL;
        if (h >= 0 && c) l = times[c - 1];
        CHECK(h == far_[i].hr && c == far_[i].n && l.wYear == far_[i].last.wYear && l.wMonth == far_[i].last.wMonth && l.wDay == far_[i].last.wDay && l.wHour == far_[i].last.wHour && l.wMinute == far_[i].last.wMinute,
              "to the last year %d: %#lx, %lu runs, the last %d-%d-%d %d:%d", i, (unsigned long)h, c, l.wYear, l.wMonth, l.wDay, l.wHour, l.wMinute);
        if (h >= 0) CoTaskMemFree(times);
        sched_del(t, L"\\SB2F");
    }
    /* blanks around a value, which the schema allows */
    n = sched_runs(DAILY(L" 2027-01-01T10:00:00 ", L""), DAY(2027, 1, 1), NULL, 2, &r, NULL);
    CHECK(n == 2, "a StartBoundary with blanks: %d runs", n);
    IRegisteredTask *bt = sched_reg(L"\\SB2B", DAILY(L"2027-01-01T10:00:00", L"<Enabled> false </Enabled>"));   /* (disabled triggers have run times: sweep169) */
    ITaskDefinition *bd = NULL; ITriggerCollection *bc = NULL; ITrigger *b1 = NULL; VARIANT_BOOL on = 7;
    if (bt && !IRegisteredTask_get_Definition(bt, &bd) && !ITaskDefinition_get_Triggers(bd, &bc) && !ITriggerCollection_get_Item(bc, 1, &b1)) ITrigger_get_Enabled(b1, &on);
    CHECK(on == VARIANT_FALSE, "a disabled trigger with blanks: %d", on);
    if (b1) ITrigger_Release(b1);
    if (bc) ITriggerCollection_Release(bc);
    if (bd) ITaskDefinition_Release(bd);
    sched_del(bt, L"\\SB2B");
    /* the probe sweep156 on Windows 26100 (x64 and x86), rows runs.GetRunTimes.<name>: a daily task at 12:00 */
    static const struct { const char *name; SYSTEMTIME from, to; int no_end, null_start; DWORD want; HRESULT hr; DWORD n; WORD day; } win[] = {
        { "normal", DAY(2030, 3, 1), { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0, S_OK, 3, 1 },
        { "start_is_a_run", { 2030, 3, 0, 1, 12, 0, 0, 0 }, { 2030, 3, 0, 3, 11, 0, 0, 0 }, 0, 0, 0, S_OK, 1, 2 },
        { "start_1_s_after_a_run", { 2030, 3, 0, 1, 12, 0, 1, 0 }, { 2030, 3, 0, 3, 11, 0, 0, 0 }, 0, 0, 0, S_OK, 1, 2 },
        { "end_is_a_run", { 2030, 3, 0, 1, 13, 0, 0, 0 }, { 2030, 3, 0, 3, 12, 0, 0, 0 }, 0, 0, 0, S_OK, 2, 2 },
        { "start_month_13", DAY(2030, 13, 1), { 2031, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0, E_INVALIDARG, 0, 0 },
        { "start_30_February", DAY(2030, 2, 30), { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0, E_INVALIDARG, 0, 0 },
        { "start_24:00", { 2030, 3, 0, 1, 24, 0, 0, 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 0, E_INVALIDARG, 0, 0 },
        { "end_month_13", DAY(2030, 3, 1), { 2030, 13, 0, 3, 23, 0, 0, 0 }, 0, 0, 0, E_INVALIDARG, 0, 0 },
        { "end_30_February", DAY(2030, 2, 27), DAY(2030, 2, 30), 0, 0, 0, E_INVALIDARG, 0, 0 },
        { "end_before_start", DAY(2030, 3, 3), DAY(2030, 3, 1), 0, 0, 0, NO_MORE_RUNS, 0, 0 },
        { "no_end.count_0", DAY(2030, 3, 1), { 0 }, 1, 0, 0, S_FALSE, 4062, 1 },
        { "no_end.count_3", DAY(2030, 3, 1), { 0 }, 1, 0, 3, S_FALSE, 3, 1 },
        { "end.count_1", DAY(2030, 3, 1), { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 1, S_FALSE, 1, 1 },
        { "end.count_0.10_years", DAY(2030, 3, 1), DAY(2040, 3, 1), 0, 0, 0, S_OK, 3653, 1 },
        { "null_start", { 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 1, 3, S_FALSE, 3, 0 },
        { "zero_start", { 0 }, { 2030, 3, 0, 3, 23, 0, 0, 0 }, 0, 0, 3, S_FALSE, 3, 0 },
        { "weekday_wrong", { 2030, 3, 6, 1, 0, 0, 0, 0 }, { 2030, 3, 6, 3, 23, 0, 0, 0 }, 0, 0, 0, S_OK, 3, 1 },
    };
    IRegisteredTask *wt = sched_reg(L"\\SB2W", DAILY(L"2026-01-01T12:00:00", L""));
    for (int i = 0; wt && i < (int)ARRAYSIZE(win); i++) {
        SYSTEMTIME *times = NULL, a = win[i].from, e = win[i].to;
        DWORD c = win[i].want;
        hr = IRegisteredTask_GetRunTimes(wt, win[i].null_start ? NULL : &a, win[i].no_end ? NULL : &e, &c, &times);
        CHECK(hr == win[i].hr && c == win[i].n && !times == !win[i].n, "%s: %#lx, %lu runs, array %p", win[i].name, (unsigned long)hr, c, (void *)times);
        if (hr >= 0 && times && c == win[i].n) {
            /* (null_start, zero_start: from the task's first run on; recorded by sweep169, below) */
            const WORD y = win[i].day ? 2030 : 2026, m = win[i].day ? 3 : 1, d = win[i].day ? win[i].day : 1;
            CHECK(times[0].wYear == y && times[0].wMonth == m && times[0].wDay == d && times[0].wHour == 12, "%s: the first is %u-%u-%u %u", win[i].name, times[0].wYear, times[0].wMonth, times[0].wDay, times[0].wHour);
            CoTaskMemFree(times);
        }
    }
    sched_del(wt, L"\\SB2W");
    /* sweep169 on Windows 26100 (x64 = x86), rows runs.GetRunTimes.<task>.<query> and runs.NextRunTime.<task> */
#define T2020 L"2020-01-01T12:00:00"
#define T2030 L"2030-06-01T12:00:00"
    enum { D2020, D2030, D1950, O2020, O2030, DIS, DIS2030, ENDED, LOGON, DISLOGON, BOOT, NONE, LOGON2030, FIVE, REG, IDLE };
    static const struct { const char *n; const WCHAR *x; HRESULT next; int day; } tr[] = {   /* day: NextRunTime is the next 12:00 or 5 minutes (1), 2030-06-01 (2), 0.0 (0) */
        { "daily_since_2020", DAILY(T2020, L""), S_OK, 1 }, { "daily_from_2030", DAILY(T2030, L""), S_OK, 2 }, { "daily_since_1950", DAILY(L"1950-01-01T12:00:00", L""), S_OK, 1 },
        { "once_in_2020", L"<TimeTrigger><StartBoundary>" T2020 L"</StartBoundary></TimeTrigger>", NO_MORE_RUNS, 0 },
        { "once_in_2030", L"<TimeTrigger><StartBoundary>" T2030 L"</StartBoundary></TimeTrigger>", S_OK, 2 },
        { "disabled_daily", DAILY(T2020, L"<Enabled>false</Enabled>"), S_OK, 1 },
        { "disabled_daily_and_daily_from_2030", DAILY(T2020, L"<Enabled>false</Enabled>") DAILY(T2030, L""), S_OK, 1 },
        { "ended_daily", DAILY(T2020, L"<EndBoundary>2020-01-05T00:00:00</EndBoundary>"), NO_MORE_RUNS, 0 },
        { "logon", L"<LogonTrigger/>", NOT_SCHEDULED, 0 }, { "disabled_logon", L"<LogonTrigger><Enabled>false</Enabled></LogonTrigger>", NOT_SCHEDULED, 0 },
        { "boot", L"<BootTrigger/>", NOT_SCHEDULED, 0 }, { "no_trigger", L"", NOT_SCHEDULED, 0 }, { "logon_and_daily_from_2030", L"<LogonTrigger/>" DAILY(T2030, L""), S_OK, 2 },
        { "every_5_minutes_since_2020", L"<TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition><StartBoundary>2020-01-01T00:00:00</StartBoundary></TimeTrigger>", S_OK, 1 },
        { "registration", L"<RegistrationTrigger/>", NOT_SCHEDULED, 0 }, { "idle", L"<IdleTrigger/>", NOT_SCHEDULED, 0 } };
    enum { NN3, ZN3, N32, N21, N210, S19, S1601, S45, S5000, EZ, ZZ, M0, D0, Y0, HOUR, S37 };
    static const struct { const char *n; SYSTEMTIME s, e; int ns, ne; DWORD c; } q[] = {
        { "start_NULL.end_NULL.count_3", { 0 }, { 0 }, 1, 1, 3 }, { "start_zero.end_NULL.count_3", { 0 }, { 0 }, 0, 1, 3 }, { "start_NULL.end_2032.count_3", { 0 }, DAY(2032, 1, 1), 1, 0, 3 },
        { "start_NULL.end_2021.count_3", { 0 }, DAY(2021, 1, 1), 1, 0, 3 }, { "start_NULL.end_2021.count_0", { 0 }, DAY(2021, 1, 1), 1, 0, 0 },
        { "start_2019.end_NULL.count_3", DAY(2019, 1, 1), { 0 }, 0, 1, 3 }, { "start_1601.end_NULL.count_3", DAY(1601, 1, 1), { 0 }, 0, 1, 3 },
        { "start_2019.end_2045.count_0", DAY(2019, 1, 1), DAY(2045, 1, 1), 0, 0, 0 }, { "start_2019.end_2045.count_5000", DAY(2019, 1, 1), DAY(2045, 1, 1), 0, 0, 5000 },
        { "start_2019.end_zero.count_3", DAY(2019, 1, 1), { 0 }, 0, 0, 3 }, { "start_zero.end_zero.count_3", { 0 }, { 0 }, 0, 0, 3 },
        { "start_month_0.end_NULL.count_3", DAY(2030, 0, 1), { 0 }, 0, 1, 3 }, { "start_day_0.end_NULL.count_3", DAY(2030, 1, 0), { 0 }, 0, 1, 3 },
        { "start_year_0.end_NULL.count_3", DAY(0, 1, 1), { 0 }, 0, 1, 3 }, { "start_only_the_hour.end_NULL.count_3", { 0, 0, 0, 0, 5, 0, 0, 0 }, { 0 }, 0, 1, 3 },
        { "start_2037.end_2039.count_0", DAY(2037, 9, 1), DAY(2039, 1, 1), 0, 0, 0 } };
#define F2020 "2020-01-01T12:00 2020-01-02T12:00 "
#define F2030 "2030-06-01T12:00 2030-06-02T12:00 "
#define F2037 "2037-09-01T12:00 2037-09-02T12:00 2038-12-31T12:00"
    static const struct { int t, q; HRESULT hr; DWORD n; const char *is; } want[] = {   /* is: the first, the second and the last run */
        { D2020, NN3, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, ZN3, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, N32, S_FALSE, 3, F2020 "2020-01-03T12:00" },
        { D2020, N21, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, N210, S_OK, 366, F2020 "2020-12-31T12:00" }, { D2020, S19, S_FALSE, 3, F2020 "2020-01-03T12:00" },
        { D2020, S1601, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, S45, S_FALSE, 4062, F2020 "2031-02-13T12:00" }, { D2020, S5000, S_FALSE, 5000, F2020 "2033-09-08T12:00" },
        { D2020, EZ, NO_MORE_RUNS, 0, "" }, { D2020, ZZ, NO_MORE_RUNS, 0, "" }, { D2020, M0, E_INVALIDARG, 0, "" }, { D2020, D0, E_INVALIDARG, 0, "" },
        { D2020, Y0, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, HOUR, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { D2020, S37, S_OK, 487, F2037 },
        { D2030, NN3, S_FALSE, 3, F2030 "2030-06-03T12:00" }, { D2030, ZN3, S_FALSE, 3, F2030 "2030-06-03T12:00" }, { D2030, N21, NO_MORE_RUNS, 0, "" }, { D2030, N210, NO_MORE_RUNS, 0, "" },
        { D2030, S45, S_FALSE, 4062, F2030 "2041-07-14T12:00" }, { D2030, S5000, S_FALSE, 5000, F2030 "2044-02-07T12:00" }, { D2030, S37, S_OK, 487, F2037 },
        { D1950, NN3, S_FALSE, 3, "1950-01-01T12:00 1950-01-02T12:00 1950-01-03T12:00" }, { D1950, N210, S_FALSE, 4062, "1950-01-01T12:00 1950-01-02T12:00 1961-02-13T12:00" },
        { D1950, S19, S_FALSE, 3, "2019-01-01T12:00 2019-01-02T12:00 2019-01-03T12:00" }, { D1950, S45, S_FALSE, 4062, "2019-01-01T12:00 2019-01-02T12:00 2030-02-13T12:00" },
        { O2020, NN3, S_OK, 1, "2020-01-01T12:00" }, { O2020, S5000, S_OK, 1, "2020-01-01T12:00" }, { O2020, EZ, NO_MORE_RUNS, 0, "" }, { O2020, S37, NO_MORE_RUNS, 0, "" },
        { O2030, ZN3, S_OK, 1, "2030-06-01T12:00" }, { O2030, N21, NO_MORE_RUNS, 0, "" },
        { DIS, NN3, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { DIS, N210, S_OK, 366, F2020 "2020-12-31T12:00" }, { DIS, S37, S_OK, 487, F2037 },
        { DIS2030, S45, S_FALSE, 4062, F2020 "2030-10-07T12:00" }, { DIS2030, S5000, S_FALSE, 5000, F2020 "2032-01-19T12:00" },
        { DIS2030, S37, S_OK, 974, "2037-09-01T12:00 2037-09-01T12:00 2038-12-31T12:00" },
        { ENDED, NN3, S_FALSE, 3, F2020 "2020-01-03T12:00" }, { ENDED, S45, S_OK, 4, F2020 "2020-01-04T12:00" }, { ENDED, S37, NO_MORE_RUNS, 0, "" },
        { LOGON, NN3, NOT_SCHEDULED, 0, "" }, { LOGON, EZ, NOT_SCHEDULED, 0, "" }, { LOGON, M0, E_INVALIDARG, 0, "" }, { LOGON, D0, E_INVALIDARG, 0, "" }, { LOGON, S45, NOT_SCHEDULED, 0, "" },
        { DISLOGON, NN3, NOT_SCHEDULED, 0, "" }, { BOOT, NN3, NOT_SCHEDULED, 0, "" }, { NONE, NN3, NOT_SCHEDULED, 0, "" }, { NONE, M0, E_INVALIDARG, 0, "" },
        { REG, NN3, NOT_SCHEDULED, 0, "" }, { IDLE, NN3, NOT_SCHEDULED, 0, "" },
        { LOGON2030, NN3, S_FALSE, 3, F2030 "2030-06-03T12:00" }, { LOGON2030, N210, NO_MORE_RUNS, 0, "" },
        { FIVE, NN3, S_FALSE, 3, "2020-01-01T00:00 2020-01-01T00:05 2020-01-01T00:10" }, { FIVE, S45, S_FALSE, 4062, "2020-01-01T00:00 2020-01-01T00:05 2020-01-15T02:25" },
        { FIVE, S5000, S_FALSE, 5000, "2020-01-01T00:00 2020-01-01T00:05 2020-01-18T08:35" }, { FIVE, S37, S_FALSE, 4062, "2037-09-01T00:05 2037-09-01T00:10 2037-09-15T02:30" },
    };
    for (int i = 0; i < (int)ARRAYSIZE(tr); i++) {
        IRegisteredTask *t = sched_reg(L"\\SB2Q", tr[i].x);
        SYSTEMTIME now;
        DATE dt = -1, dn;
        if (!t) continue;
        for (int k = 0; k < (int)ARRAYSIZE(want); k++) {
            if (want[k].t != i) continue;
            SYSTEMTIME *times = NULL, s = q[want[k].q].s, e = q[want[k].q].e;
            DWORD c = q[want[k].q].c;
            char is[80] = "";
            hr = IRegisteredTask_GetRunTimes(t, q[want[k].q].ns ? NULL : &s, q[want[k].q].ne ? NULL : &e, &c, &times);
            for (DWORD j = 0; hr >= 0 && times && j < c; j = j == 1 && c > 2 ? c - 1 : j + 1)
                sprintf(is + strlen(is), "%s%04u-%02u-%02uT%02u:%02u", j ? " " : "", times[j].wYear, times[j].wMonth, times[j].wDay, times[j].wHour, times[j].wMinute);
            CHECK(hr == want[k].hr && c == want[k].n && !times == !want[k].n && !strcmp(is, want[k].is), "%s.%s: %#lx, %lu runs: %s", tr[i].n, q[want[k].q].n, (unsigned long)hr, c, is);
            if (hr >= 0) CoTaskMemFree(times);
        }
        GetLocalTime(&now); SystemTimeToVariantTime(&now, &dn);
        hr = IRegisteredTask_get_NextRunTime(t, &dt);
        CHECK(hr == tr[i].next && (tr[i].day == 2 ? dt == 47635.5 /* 2030-06-01 12:00 */ : tr[i].day ? dt > dn - 1e-4 && dt < dn + 1.05 : dt == 0),
              "NextRunTime.%s: %#lx %f, now %f", tr[i].n, (unsigned long)hr, dt, dn);
        sched_del(t, L"\\SB2Q");
    }
    /* INFERRED: a year from 1 to 1600 and 600 minutes are impossible too, and an end as a start */
    static const SYSTEMTIME bad[] = { DAY(2027, 13, 1), DAY(2027, 0, 1), DAY(2027, 2, 30), DAY(2027, 1, 0), DAY(1600, 1, 1), { 2027, 1, 0, 1, 24, 0, 0, 0 }, { 2027, 1, 0, 1, 0, 600, 0, 0 } };
    for (int i = 0; i < 7; i++) {
        n = sched_runs(DAILY(L"2027-01-01T10:00:00", L""), bad[i], NULL, 2, &r, &hr);
        CHECK(n == -1 && hr == E_INVALIDARG, "start %d: %d runs, %#lx", i, n, (unsigned long)hr);
        n = sched_runs(DAILY(L"2027-01-01T10:00:00", L""), DAY(2027, 1, 1), &bad[i], 500, &r, &hr);
        CHECK(n == -1 && hr == E_INVALIDARG, "end %d: %d runs, %#lx", i, n, (unsigned long)hr);
    }
    /* a time that comes twice, whatever time was converted before it */
    TIME_ZONE_INFORMATION tz;
    if (GetTimeZoneInformation(&tz) != TIME_ZONE_ID_INVALID && tz.StandardBias == 0 && tz.DaylightBias == -60 && tz.StandardDate.wMonth == 10 && tz.StandardDate.wHour == 3) {   /* TZ=Europe/Berlin */
        for (int i = 0; i < 2; i++) {
            n = sched_runs(DAILY(L"2027-01-01T02:30:00", L""), i ? DAY(2027, 10, 30) : DAY(2027, 10, 31), (to = DAY(2027, 11, 1), &to), 0, &r, NULL);
            CHECK(n == 1 + i, "2:30 as the clocks go back: %d runs", n);
        }
    } else printf("sched: no hour that comes twice\n");
    /* no end and no count: 4062 runs at most, each as it is alone */
    static const WCHAR *const all[] = { DAILY(L"2027-01-01T02:30:00", L""),
        L"<TimeTrigger><StartBoundary>2027-01-01T10:00:00</StartBoundary><Repetition><Interval>PT1H</Interval></Repetition></TimeTrigger>",
        L"<CalendarTrigger><StartBoundary>2027-01-01T10:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>31</Day></DaysOfMonth></ScheduleByMonth></CalendarTrigger>"
        L"<CalendarTrigger><StartBoundary>2027-01-02T10:00:00</StartBoundary><ScheduleByWeek><DaysOfWeek><Monday/><Friday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger>" };
    for (int i = 0; i < 3; i++) {
        IRegisteredTask *t = sched_reg(L"\\SB2A", all[i]);
        SYSTEMTIME *times = NULL, from = i == 1 ? DAY(2037, 9, 1) : DAY(2027, 1, 1);   /* (hourly: over the autumn change and January 2038) */
        DWORD cnt = 0, t0 = GetTickCount();
        hr = t ? IRegisteredTask_GetRunTimes(t, &from, NULL, &cnt, &times) : E_FAIL;
        uint32_t sum = 2166136261u;
        t0 = GetTickCount() - t0;
        for (size_t k = 0; times && k < cnt * sizeof *times; k++) sum = (sum ^ ((BYTE *)times)[k]) * 16777619u;
        printf("sched: %lu runs in %lu ms, sum %08x\n", cnt, t0, sum);
        CHECK(hr == S_FALSE && cnt == 4062, "%d: %#lx, %lu runs", i, (unsigned long)hr, cnt);
        for (DWORD k = 1; hr == S_FALSE && k < cnt; k += k < 400 ? 1 : 97) {
            SYSTEMTIME *one = NULL, a = times[k - 1];
            DWORD c = 1;
            if (i == 1 && a.wHour < 4) continue;   /* (the hour that comes twice in autumn has one name) */
            HRESULT h = IRegisteredTask_GetRunTimes(t, &a, NULL, &c, &one);
            DWORD nx = k;   /* (a moment of both triggers is there twice) */
            while (nx < cnt - 1 && !memcmp(&times[nx], &a, sizeof a)) nx++;
            int ok = h == S_FALSE && c == 1 && nx - k <= (i == 2) && !memcmp(one, &times[nx], sizeof *one);
            CHECK(ok, "%d, run %lu: %u-%u-%u %u", i, k, times[k].wYear, times[k].wMonth, times[k].wDay, times[k].wHour);
            if (h >= 0) CoTaskMemFree(one);
            if (!ok) break;
        }
        CoTaskMemFree(times);
        sched_del(t, L"\\SB2A");
    }
    /* NextRunTime; a disabled task's is the next date as well (sweep188 dates.NextRunTime.task_disabled.daily) */
    IRegisteredTask *dt = sched_reg(L"\\SB2O", DAILY(L"2020-01-01T12:00:00", L""));
    if (dt) {
        DATE d = 0, dn = 0;
        SYSTEMTIME now;
        CHECK(IRegisteredTask_put_Enabled(dt, VARIANT_FALSE) == S_OK, "put_Enabled");
        GetLocalTime(&now); SystemTimeToVariantTime(&now, &dn);
        hr = IRegisteredTask_get_NextRunTime(dt, &d);
        CHECK(hr == S_OK && d > dn - 1e-4 && d < dn + 1.05, "NextRunTime of a disabled task: %#lx %f, now %f", (unsigned long)hr, d, dn);
        sched_del(dt, L"\\SB2O");
    }
    IRegisteredTask *t = sched_reg(L"\\SB2N", DAILY(L"2099-06-01T12:00:00", L""));
    if (t) {
        DATE d = 0;
        hr = IRegisteredTask_get_NextRunTime(t, &d);
        CHECK(hr == S_OK && d == 72837.5, "NextRunTime %#lx %f", (unsigned long)hr, d);   /* 2099-06-01 12:00 */
        /* the same through the service's RPC interface */
        SYSTEMTIME a = DAY(2099, 6, 1), e = DAY(2099, 6, 5);
        n = rpc_runs(L"\\SB2N", &a, &e, 10, &hr);
        CHECK(n == 4 && hr == S_OK, "RPC: %d runs, %#lx", n, (unsigned long)hr);
        n = rpc_runs(L"\\SB2N", &a, &bad[2], 10, &hr);
        CHECK(n == 0 && hr == E_INVALIDARG, "RPC, bad end: %d runs, %#lx", n, (unsigned long)hr);
        n = rpc_runs(L"\\SB2N", &bad[0], &e, 10, &hr);
        CHECK(n == 0 && hr == E_INVALIDARG, "RPC, bad start: %d runs, %#lx", n, (unsigned long)hr);
    }
    sched_del(t, L"\\SB2N");
    ITaskFolder_Release(root);
    ITaskService_Release(s);
}

/* ------------------------------------------------------------------ http */
static DWORD WINAPI http_thread(void *p)
{
    SOCKET c = accept(*(SOCKET *)p, NULL, NULL);
    char req[2048];
    static const char rep[] = "HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nLast-Modified: Thu, 29 Feb 2052 23:59:58 GMT\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDATA";
    int n = 0, k;
    while (n < 2047 && (k = recv(c, req + n, 2047 - n, 0)) > 0) { n += k; req[n] = 0; if (strstr(req, "\r\n\r\n")) break; }
    send(c, rep, sizeof rep - 1, 0);
    closesocket(c);
    return 0;
}
static void part_http(void)
{
    static const GUID last_modified = { 0xfc35828b, 0x3cb6, 0x460c, { 0xa4, 0x24, 0xb6, 0x68, 0x12, 0x60, 0x37, 0x5a } };
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    int len = sizeof sa;
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(ls, (struct sockaddr *)&sa, len) && !listen(ls, 4) && !getsockname(ls, (struct sockaddr *)&sa, &len), "socket %d", WSAGetLastError());
    HANDLE th = CreateThread(NULL, 0, http_thread, &ls, 0, NULL);
    IMFSourceResolver *res = NULL;
    IUnknown *obj = NULL;
    IMFAttributes *at = NULL;
    MF_OBJECT_TYPE type = MF_OBJECT_INVALID;
    WCHAR url[64];
    swprintf(url, 64, L"http://127.0.0.1:%u/a.mp3", ntohs(sa.sin_port));
    CHECK(MFCreateSourceResolver(&res) == S_OK, "MFCreateSourceResolver");
    HRESULT hr = IMFSourceResolver_CreateObjectFromURL(res, url, MF_RESOLUTION_BYTESTREAM, NULL, &type, &obj);
    CHECK(hr == S_OK && obj, "%#lx", (unsigned long)hr);
    if (obj && IUnknown_QueryInterface(obj, &IID_IMFAttributes, (void **)&at) == S_OK) {
        SYSTEMTIME st = { 2052, 2, 0, 29, 23, 59, 58, 0 };
        FILETIME want, ft = { 0, 0 };
        UINT32 n = 0;
        SystemTimeToFileTime(&st, &want);
        hr = IMFAttributes_GetBlob(at, &last_modified, (UINT8 *)&ft, sizeof ft, &n);
        CHECK(hr == S_OK && n == 8 && !CompareFileTime(&ft, &want), "%#lx %08lx%08lx, want %08lx%08lx", (unsigned long)hr, ft.dwHighDateTime, ft.dwLowDateTime, want.dwHighDateTime, want.dwLowDateTime);
        IMFAttributes_Release(at);
    }
    if (obj) IUnknown_Release(obj);
    IMFSourceResolver_Release(res);
    closesocket(ls);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    WSACleanup();
}

/* ------------------------------------------------------------------ power */
static DWORD (WINAPI *p_dup)(HKEY, const GUID *, GUID **);
static DWORD (WINAPI *p_del)(HKEY, const GUID *);
static DWORD (WINAPI *p_rd)(HKEY, const GUID *, const GUID *, const GUID *, DWORD *);
static DWORD (WINAPI *p_wr)(HKEY, const GUID *, const GUID *, const GUID *, DWORD);
static DWORD dup_to(const GUID *from, const GUID *to) { GUID g = *to, *p = &g; return p_dup(NULL, from, &p); }
static void part_power(void)
{
    static const GUID high = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
    static const GUID proc = { 0x54533251, 0x82be, 0x4824, { 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00 } };
    static const GUID min_state = { 0x893dee8e, 0x2bef, 0x41e0, { 0x89, 0xc6, 0xb5, 0x5d, 0x09, 0x29, 0x96, 0x4c } };
    GUID g[12];
    DWORD hi = 0, v, e;
    HMODULE m = LoadLibraryW(L"powrprof.dll");
    p_dup = (void *)GetProcAddress(m, "PowerDuplicateScheme"); p_del = (void *)GetProcAddress(m, "PowerDeleteScheme");
    p_rd = (void *)GetProcAddress(m, "PowerReadACValueIndex"); p_wr = (void *)GetProcAddress(m, "PowerWriteACValueIndex");
    for (int i = 0; i < 12; i++) { g[i] = CLSID_Orpc; g[i].Data3 = (USHORT)(0x4000 + i); }
    CHECK(!p_rd(NULL, &high, &proc, &min_state, &hi) && hi == 100, "High performance: %lu", hi);
    /* a chain: each is High performance still */
    CHECK(!(e = dup_to(&high, &g[0])), "%lu", e);
    for (int i = 1; i < 12; i++) CHECK(!(e = dup_to(&g[i - 1], &g[i])), "%d: %lu", i, e);
    v = 0; e = p_rd(NULL, &g[11], &proc, &min_state, &v);
    CHECK(!e && v == hi, "the 12th copy: %lu, %lu", e, v);
    /* a copy outlives its source */
    CHECK(!p_del(NULL, &g[0]), "delete");
    v = 0; e = p_rd(NULL, &g[1], &proc, &min_state, &v);
    CHECK(!e && v == hi, "a copy whose source is gone: %lu, %lu", e, v);
    /* ... which can be made again from it: was a cycle */
    CHECK(!(e = dup_to(&g[1], &g[0])), "%lu", e);
    v = 0; e = p_rd(NULL, &g[0], &proc, &min_state, &v);
    CHECK(!e && v == hi, "a cycle: %lu, %lu", e, v);
    /* a scheme that exists is not overwritten, one that does not has no copy */
    CHECK((e = dup_to(&g[2], &g[1])) == ERROR_ALREADY_EXISTS, "%lu", e);
    CHECK((e = dup_to(&g[2], &high)) == ERROR_ALREADY_EXISTS, "%lu", e);
    GUID none = CLSID_Orpc, fresh = CLSID_Orpc;
    none.Data3 = 0x4fff; fresh.Data3 = 0x4ffe;
    CHECK((e = dup_to(&none, &fresh)) == ERROR_FILE_NOT_FOUND, "%lu", e);
    /* the last error (Windows 26100, sweep156 runs.PowerDuplicateScheme.*): 0, for one that exists 87, for an unknown source kept */
    SetLastError(55); dup_to(&none, &fresh); CHECK(GetLastError() == 55, "unknown source: %lu", GetLastError());
    SetLastError(55); dup_to(&g[2], &g[1]); CHECK(GetLastError() == 87, "an existing one: %lu", GetLastError());
    SetLastError(55); e = dup_to(&high, &fresh); CHECK(!e && GetLastError() == 0, "%lu, last error %lu", e, GetLastError());
    CHECK(!p_del(NULL, &fresh), "delete");
    CHECK((e = p_rd(NULL, &fresh, &proc, &min_state, &v)) == ERROR_FILE_NOT_FOUND, "%lu", e);
    /* a copy has its source's values, and from then on its own; a deleted scheme's do not come back */
    CHECK(!p_wr(NULL, &g[3], &proc, &min_state, 42) && !dup_to(&g[3], &fresh) && !p_wr(NULL, &g[3], &proc, &min_state, 43), "write");
    v = 0; e = p_rd(NULL, &fresh, &proc, &min_state, &v);
    CHECK(!e && v == 42, "a changed scheme's copy: %lu, %lu", e, v);
    CHECK(!p_del(NULL, &fresh) && !dup_to(&high, &fresh), "again");
    v = 0; e = p_rd(NULL, &fresh, &proc, &min_state, &v);
    CHECK(!e && v == hi, "a new scheme of a deleted one's name: %lu, %lu", e, v);
    p_del(NULL, &fresh);
    for (int i = 0; i < 12; i++) CHECK(!p_del(NULL, &g[i]), "%d", i);
}

/* ------------------------------------------------------------------ kmt */
typedef LONG (WINAPI *kmt_fn)(void *);
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; struct { DWORD lo; LONG hi; } Luid; UINT VidPnSourceId; } KMT_ADAPTER;
typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz; } KMT_DEVICE;
typedef struct { UINT hDevice; struct { UINT Type, Flags; union { DECLSPEC_ALIGN(8) UINT64 FenceValue; BYTE pad[64]; }; UINT SharedHandle; } Info; UINT hSyncObject; } KMT_SYNC2;
C_ASSERT(sizeof(KMT_SYNC2) == 96 && offsetof(KMT_SYNC2, hSyncObject) == 88);
typedef struct { UINT hSharedHandle, hSyncObject; UINT64 r[8]; } KMT_OPENSYNC;
struct gsync { uint32_t magic, pid; uint64_t start; uint32_t type, pad; };
static kmt_fn kmt(const char *n) { return (kmt_fn)(void *)GetProcAddress(GetModuleHandleA("gdi32.dll"), n); }
/* the file of a shared handle: the runtime's own path, the same for all the user's prefixes */
static int kmt_path(UINT h, WCHAR *out)
{
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH];
    HANDLE f = FindFirstFileW(L"Z:\\tmp\\titania-*", &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    do {
        swprintf(pat, MAX_PATH, L"Z:\\tmp\\%ls\\.kmt_gsync_%08x", fd.cFileName, h);
        if (GetFileAttributesW(pat) != INVALID_FILE_ATTRIBUTES) { wcscpy(out, pat); FindClose(f); return 1; }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return 0;
}
static void kmt_write(const WCHAR *path, uint32_t pid)
{
    struct gsync r = { 0x544B5359u, pid, 1, 3, 0 };
    DWORD n;
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, &r, sizeof r, &n, NULL), "write %ls: %lu", path, GetLastError());
    CloseHandle(f);
}
/* a record made and removed: milliseconds */
static int kmt_held(void)
{
    KMT_ADAPTER a = { L"\\\\.\\DISPLAY1" };
    KMT_DEVICE d = { 0 };
    KMT_SYNC2 s = { 0 };
    WCHAR path[MAX_PATH];
    kmt("D3DKMTOpenAdapterFromGdiDisplayName")(&a);
    d.hAdapter = a.hAdapter;
    kmt("D3DKMTCreateDevice")(&d);
    s.hDevice = d.hDevice; s.Info.Type = 3; s.Info.Flags = 1;
    DWORD t0 = GetTickCount();
    LONG st = kmt("D3DKMTCreateSynchronizationObject2")(&s);
    CHECK(!st && kmt_path(s.Info.SharedHandle, path), "Create %#lx", (unsigned long)st);
    CHECK(!kmt("D3DKMTDestroySynchronizationObject")(&s.hSyncObject), "Destroy");
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "%ls is still there", path);
    KMT_OPENSYNC o = { 0 };
    o.hSharedHandle = s.Info.SharedHandle;
    st = kmt("D3DKMTOpenSynchronizationObject")(&o);
    CHECK((ULONG)st == 0xC000000D, "the destroyed object is opened: %#lx", (unsigned long)st);
    /* a dead process's record: without the lock it stays, a new one may take its name right now (also one that had this
     * process's id before it) */
    for (int own = 0; own < 2; own++) {
        kmt_write(path, own ? GetCurrentProcessId() : 1);
        st = kmt("D3DKMTOpenSynchronizationObject")(&o);
        CHECK((ULONG)st == 0xC000000D, "a dead process's object is opened: %#lx (%d)", (unsigned long)st, own);
        CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES, "removed a record of another process without the lock (%d)", own);
    }
    DeleteFileW(path);
    printf("held %lu ms\n", GetTickCount() - t0);
    return fails != 0;
}
struct kmt_shared { volatile LONG handle, stop, opens; };
static int kmt_opener(HANDLE map)
{
    struct kmt_shared *s = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *s);
    kmt_fn open = kmt("D3DKMTOpenSynchronizationObject"), destroy = kmt("D3DKMTDestroySynchronizationObject");
    while (!s->stop) {
        KMT_OPENSYNC o = { 0 };
        o.hSharedHandle = (UINT)s->handle;
        if (o.hSharedHandle && !open(&o)) destroy(&o.hSyncObject);
        InterlockedIncrement(&s->opens);
    }
    return 0;
}
static void part_kmt(void)
{
    KMT_ADAPTER a = { L"\\\\.\\DISPLAY1" };
    KMT_DEVICE d = { 0 };
    KMT_SYNC2 s = { 0 };
    WCHAR path[MAX_PATH], next[MAX_PATH];
    kmt_fn create = kmt("D3DKMTCreateSynchronizationObject2"), destroy = kmt("D3DKMTDestroySynchronizationObject");
    LONG st = kmt("D3DKMTOpenAdapterFromGdiDisplayName")(&a);
    CHECK(!st, "OpenAdapter %#lx", (unsigned long)st);
    d.hAdapter = a.hAdapter;
    CHECK(!(st = kmt("D3DKMTCreateDevice")(&d)), "CreateDevice %#lx", (unsigned long)st);
    s.hDevice = d.hDevice; s.Info.Type = 3; s.Info.Flags = 1;
    CHECK(!(st = create(&s)) && s.Info.SharedHandle, "Create %#lx", (unsigned long)st);
    if (st) return;
    /* its own record goes with it */
    CHECK(kmt_path(s.Info.SharedHandle, path), "no record of %#x", s.Info.SharedHandle);
    CHECK(!destroy(&s.hSyncObject) && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "the record stays");
    /* another process (of another prefix) has published the same handle meanwhile: its record stays */
    CHECK(!(st = create(&s)) && kmt_path(s.Info.SharedHandle, path), "Create %#lx", (unsigned long)st);
    kmt_write(path, 1);
    CHECK(!destroy(&s.hSyncObject) && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES, "removed another process's record");
    DeleteFileW(path);
    /* a dead process's record, looked at by one process while another publishes under that name: the new one stays */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE map = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
    struct kmt_shared *m = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *m);
    WCHAR args[64];
    swprintf(args, 64, L"kmt-opener %lu", (unsigned long)(ULONG_PTR)map);
    HANDLE op = start(args);
    int lost = 0, rounds = 0;
    DWORD t0 = GetTickCount();
    while (op && !m->opens && GetTickCount() - t0 < 10000) Sleep(1);
    CHECK(m->opens, "the opener does not run");
    UINT h = s.Info.SharedHandle;
    for (t0 = GetTickCount(); op && GetTickCount() - t0 < 1500; rounds++) {
        h = 0x80000000u | (((((h & 0x3FFFFFFF) >> 6) + 1) & 0xFFFFFF) << 6) | 2;   /* the handle the next Create gives */
        wcscpy(next, path);
        swprintf(wcsrchr(next, L'_') + 1, 16, L"%08x", h);
        kmt_write(next, 0x7FFFFFF0);   /* no such process */
        InterlockedExchange(&m->handle, (LONG)h);
        if ((st = create(&s))) { CHECK(0, "Create %#lx", (unsigned long)st); break; }
        if (s.Info.SharedHandle != h) { DeleteFileW(next); h = s.Info.SharedHandle; destroy(&s.hSyncObject); continue; }
        LONG o = m->opens;
        while (m->opens < o + 2) YieldProcessor();
        if (GetFileAttributesW(next) == INVALID_FILE_ATTRIBUTES) lost++;
        destroy(&s.hSyncObject);
    }
    CHECK(rounds > 20 && !lost, "%d of %d new records removed as the dead one's", lost, rounds);
    m->stop = 1;
    if (op) { CHECK(!WaitForSingleObject(op, 10000), "opener"); CloseHandle(op); }
    UnmapViewOfFile(m); CloseHandle(map);
    kmt("D3DKMTDestroyDevice")(&d.hDevice);
    kmt("D3DKMTCloseAdapter")(&a.hAdapter);
}

/* ------------------------------------------------------------------ quartz: a filter that takes 150 ms to pause and to stop */
static volatile LONG q_state, q_slow;
static LONGLONG q_last, q_back;
static HRESULT WINAPI f_qi(IBaseFilter *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersist) || IsEqualGUID(iid, &IID_IMediaFilter) || IsEqualGUID(iid, &IID_IBaseFilter)) { *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI f_ref(IBaseFilter *i) { return 2; }
static HRESULT WINAPI f_clsid(IBaseFilter *i, CLSID *c) { *c = CLSID_Orpc; return S_OK; }
/* the graph's position before and after the wait: where Pause and Stop have fixed it */
static IMediaSeeking *q_ms;
static LONGLONG q_seen[4];   /* (Stop pauses the filters first) */
static int q_nseen;
static void slow_step(void)
{
    if (!q_slow) return;
    for (int k = 0; k < 2; k++) {
        if (q_nseen < 4) IMediaSeeking_GetCurrentPosition(q_ms, &q_seen[q_nseen++]);
        if (!k) Sleep(150);
    }
}
static HRESULT WINAPI f_stop(IBaseFilter *i) { slow_step(); q_state = State_Stopped; return S_OK; }
static HRESULT WINAPI f_pause(IBaseFilter *i) { slow_step(); q_state = State_Paused; return S_OK; }
static HRESULT WINAPI f_run(IBaseFilter *i, REFERENCE_TIME t) { q_state = State_Running; return S_OK; }
static HRESULT WINAPI f_state(IBaseFilter *i, DWORD ms, FILTER_STATE *s) { *s = q_state; return S_OK; }
static HRESULT WINAPI f_set_clock(IBaseFilter *i, IReferenceClock *c) { return S_OK; }
static HRESULT WINAPI f_get_clock(IBaseFilter *i, IReferenceClock **c) { *c = NULL; return S_FALSE; }
static HRESULT WINAPI ep_next(IEnumPins *i, ULONG n, IPin **o, ULONG *got) { if (got) *got = 0; return S_FALSE; }
static HRESULT WINAPI ep_qi(IEnumPins *i, REFIID iid, void **o) { *o = i; return S_OK; }
static ULONG WINAPI ep_ref(IEnumPins *i) { return 2; }
static HRESULT WINAPI ep_skip(IEnumPins *i, ULONG n) { return S_FALSE; }
static HRESULT WINAPI ep_reset(IEnumPins *i) { return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *i, IEnumPins **o) { *o = i; return S_OK; }
static IEnumPinsVtbl ep_vtbl = { ep_qi, ep_ref, ep_ref, ep_next, ep_skip, ep_reset, ep_clone };
static IEnumPins no_pins = { &ep_vtbl };
static HRESULT WINAPI f_pins(IBaseFilter *i, IEnumPins **o) { *o = &no_pins; return S_OK; }
static HRESULT WINAPI f_find(IBaseFilter *i, LPCWSTR id, IPin **p) { *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI f_info(IBaseFilter *i, FILTER_INFO *f) { memset(f, 0, sizeof *f); return S_OK; }
static HRESULT WINAPI f_join(IBaseFilter *i, IFilterGraph *g, LPCWSTR n) { return S_OK; }
static HRESULT WINAPI f_vendor(IBaseFilter *i, LPWSTR *v) { return E_NOTIMPL; }
static IBaseFilterVtbl f_vtbl = { f_qi, f_ref, f_ref, f_clsid, f_stop, f_pause, f_run, f_state, f_set_clock, f_get_clock, f_pins, f_find, f_info, f_join, f_vendor };
static IBaseFilter slow_filter = { &f_vtbl };
static volatile LONG q_quit;
static DWORD WINAPI position_thread(void *p)
{
    LONGLONG v;
    while (!q_quit) {
        if (IMediaSeeking_GetCurrentPosition((IMediaSeeking *)p, &v) != S_OK) { q_back = -1; break; }
        if (v < q_last) { if (q_last - v > q_back) q_back = q_last - v; }
        q_last = v;
    }
    return 0;
}
static void part_quartz(void)
{
    IGraphBuilder *g = NULL;
    IMediaControl *mc = NULL;
    IMediaSeeking *ms = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g);
    CHECK(hr == S_OK, "%#lx", (unsigned long)hr);
    if (hr) return;
    IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc);
    IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
    CHECK(IGraphBuilder_AddFilter(g, &slow_filter, L"slow") == S_OK, "AddFilter");
    for (int stop = 0; stop < 2; stop++) {
        FILTER_STATE st = 9;
        LONGLONG at = 0, held = 0, end = 0;
        q_last = q_back = q_quit = q_slow = q_nseen = 0;
        q_ms = ms;
        CHECK(SUCCEEDED(IMediaControl_Run(mc)) && IMediaControl_GetState(mc, 2000, (OAFilterState *)&st) == S_OK && st == State_Running, "run, state %d", st);
        Sleep(60);
        HANDLE th = CreateThread(NULL, 0, position_thread, ms, 0, NULL);
        Sleep(20);
        q_slow = 1;
        IMediaSeeking_GetCurrentPosition(ms, &at);
        hr = stop ? IMediaControl_Stop(mc) : IMediaControl_Pause(mc);
        IMediaSeeking_GetCurrentPosition(ms, &held);
        CHECK(SUCCEEDED(hr), "%#lx", (unsigned long)hr);
        q_quit = 1;
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(!q_back, "%s: the position went back by %ld us", stop ? "stop" : "pause", (long)(q_back / 10));
        CHECK(at > 0 && held >= at, "%s: at %ld us, held at %ld us", stop ? "stop" : "pause", (long)(at / 10), (long)(held / 10));
        CHECK(q_nseen == (stop ? 4 : 2), "%d positions seen", q_nseen);
        for (int k = 0; k < q_nseen; k++)
            CHECK(q_seen[k] == held, "%s, the filter's look %d: %ld us, held at %ld us", stop ? "stop" : "pause", k, (long)(q_seen[k] / 10), (long)(held / 10));
        q_slow = 0;
        Sleep(20);
        IMediaSeeking_GetCurrentPosition(ms, &end);
        CHECK(end == held, "it moves on: %ld us", (long)((end - held) / 10));
        if (!stop) {   /* and goes on from there */
            CHECK(SUCCEEDED(IMediaControl_Run(mc)), "run again");
            Sleep(60);
            IMediaSeeking_GetCurrentPosition(ms, &end);
            CHECK(end > held && end - held < 20000000, "after the pause: %ld us", (long)((end - held) / 10));
            IMediaControl_Stop(mc);
            LONGLONG zero = 0;
            IMediaSeeking_SetPositions(ms, &zero, AM_SEEKING_AbsolutePositioning, NULL, AM_SEEKING_NoPositioning);
        }
    }
    IGraphBuilder_RemoveFilter(g, &slow_filter);
    IMediaSeeking_Release(ms); IMediaControl_Release(mc); IGraphBuilder_Release(g);
}

/* ------------------------------------------------------------------ gl */
typedef struct { void *pMemory; UINT Format, Width, Height, Pitch; HDC hDeviceDc; void *pColorTable; HDC hDc; HANDLE hBitmap; } KMT_DC;
typedef struct { HDC hDc; HANDLE hBitmap; } KMT_DC_END;
enum { GLW = 512, GLH = 512 };
static volatile LONG gl_quit, gl_flips;
static DWORD WINAPI flip_thread(void *p)
{
    DWORD old;
    while (!gl_quit) {
        VirtualProtect(p, GLW * GLH * 4, PAGE_NOACCESS, &old);
        VirtualProtect(p, GLW * GLH * 4, PAGE_READWRITE, &old);
        gl_flips++;
        for (int i = 0; i < 2000; i++) YieldProcessor();
    }
    return 0;
}
static void part_gl(void)
{
    static const struct { UINT format, bits; } kinds[] = { { 21, 32 }, { 25, 16 } };   /* A8R8G8B8, A1R5G5B5 */
    for (int k = 0; k < 2; k++) {
        UINT bpp = kinds[k].bits / 8;
        BYTE *mem = VirtualAlloc(NULL, GLW * GLH * 4, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        KMT_DC c = { mem, kinds[k].format, GLW, GLH, GLW * bpp, CreateCompatibleDC(NULL) };
        LONG st = kmt("D3DKMTCreateDCFromMemory")(&c);
        CHECK(!st && c.hDc, "CreateDCFromMemory %#lx", (unsigned long)st);
        if (st) return;
        int pf = 0, n = DescribePixelFormat(c.hDc, 0, 0, NULL);
        for (int i = 1; i <= n && !pf; i++) {
            PIXELFORMATDESCRIPTOR d = { 0 };
            DescribePixelFormat(c.hDc, i, sizeof d, &d);
            if ((d.dwFlags & PFD_DRAW_TO_BITMAP) && (d.dwFlags & PFD_SUPPORT_OPENGL) && d.iPixelType == PFD_TYPE_RGBA && d.cColorBits == kinds[k].bits) pf = i;
        }
        CHECK(pf && SetPixelFormat(c.hDc, pf, NULL), "%u bpp: pixel format %d", kinds[k].bits, pf);
        HGLRC rc = wglCreateContext(c.hDc);
        CHECK(rc && wglMakeCurrent(c.hDc, rc), "context %lu", GetLastError());
        if (rc) {
            /* the pixels, there and back: red 0x84, green 0x42, blue 0x21 are exact in 5 bits too */
            DWORD px = 0, want = bpp == 4 ? 0x844221 : 0x4104;
            memset(mem, 0, GLW * GLH * 4);
            glClearColor(0x84 / 255.0f, 0x42 / 255.0f, 0x21 / 255.0f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            glFinish();
            memcpy(&px, mem + (GLH - 1) * GLW * bpp + (GLW - 1) * bpp, bpp);
            CHECK((px & (bpp == 4 ? 0xFFFFFF : 0x7FFF)) == want, "%u bpp: clear gives %#lx, want %#lx", kinds[k].bits, px, want);
            BYTE rgb[4] = { 0 };
            memset(mem, 0, GLW * GLH * 4);
            px = bpp == 4 ? 0x844221 : 0x4104;
            memcpy(mem + (GLH - 1) * GLW * bpp + 5 * bpp, &px, bpp);   /* the lowest row is OpenGL's first */
            glReadPixels(5, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, rgb);
            CHECK(rgb[0] == 0x84 && rgb[1] == 0x42 && rgb[2] == 0x21, "%u bpp: read %02x %02x %02x", kinds[k].bits, rgb[0], rgb[1], rgb[2]);
            glReadPixels(6, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, rgb);
            CHECK(!rgb[0] && !rgb[1] && !rgb[2], "%u bpp: its neighbour %02x %02x %02x", kinds[k].bits, rgb[0], rgb[1], rgb[2]);
            /* and with the memory coming and going */
            gl_quit = gl_flips = 0;
            HANDLE th = CreateThread(NULL, 0, flip_thread, mem, 0, NULL);
            int rounds = 0;
            for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 700; rounds++) {
                glClear(GL_COLOR_BUFFER_BIT);
                glFinish();
                glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, rgb);
            }
            gl_quit = 1;
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(rounds > 3 && gl_flips > 3, "%d rounds, %ld flips", rounds, gl_flips);
            printf("gl: %u bpp, %d rounds, %ld flips\n", kinds[k].bits, rounds, gl_flips);
            wglMakeCurrent(NULL, NULL);
            wglDeleteContext(rc);
        }
        KMT_DC_END e = { c.hDc, c.hBitmap };
        kmt("D3DKMTDestroyDCFromMemory")(&e);
        DeleteDC(c.hDeviceDc);
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* another service's status, which starts its svchost.exe when that has ended: its pid */
static DWORD other_status(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), h = OpenServiceW(scm, L"Winmgmt", SERVICE_QUERY_STATUS);
    SERVICE_STATUS_PROCESS sp = { 0 };
    DWORD need;
    BOOL ok = QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&sp, sizeof sp, &need);
    CloseServiceHandle(h); CloseServiceHandle(scm);
    return ok ? sp.dwProcessId : 0;
}
static HANDLE poll_stop;
static void WINAPI poll_control(DWORD c) { if (c == SERVICE_CONTROL_STOP) SetEvent(poll_stop); }
static void WINAPI poll_main(DWORD argc, WCHAR **argv)
{
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING, SERVICE_ACCEPT_STOP };
    (void)argc; (void)argv;
    poll_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    SERVICE_STATUS_HANDLE h = RegisterServiceCtrlHandlerW(L"Sb2Poll", poll_control);
    SetServiceStatus(h, &st);
    while (WaitForSingleObject(poll_stop, 20)) other_status();   /* (as often as services.exe looks: tasksched/test-fast) */
    st.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(h, &st);
}
static int run_line(WCHAR *cmd)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return -1;
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &code);
    return (int)code;
}
static int poll_and_task(void)
{
    WCHAR cmd[3 * MAX_PATH];
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE), h;
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" polls", self);
    h = CreateServiceW(scm, L"Sb2Poll", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(h && StartServiceW(h, 0, NULL), "the service: %lu", GetLastError());
    swprintf(cmd, 3 * MAX_PATH, L"schtasks.exe /create /f /tn Sb2 /sc once /st 00:00 /ru SYSTEM /tr \"\\\"%ls\\\" query 1000\"", self);
    CHECK(!run_line(cmd), "schtasks /create");
    wcscpy(cmd, L"schtasks.exe /run /tn Sb2");
    CHECK(!run_line(cmd), "schtasks /run");
    return fails != 0;
}
/* keeps the session open until its input ends; at every line of it finds the Schedule service's RPC endpoint, which starts
 * the service (80 times), or at "s" starts the service that runs (20 times): more often than the sockets of a svchost.exe
 * that hangs take connections (64 and 16) */
static int resolve(void)
{
    static const RPC_CLIENT_INTERFACE atsvc = {
        sizeof atsvc, { { 0x1ff70682, 0x0a51, 0x30e8, { 0x07, 0x6d, 0x74, 0x0b, 0xe8, 0xce, 0xe9, 0x8b } }, { 1, 0 } },
        { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } } };
    puts("ready"); fflush(stdout);
    for (char line[8]; fgets(line, sizeof line, stdin);) {
        RPC_STATUS st = 0;
        int n = 0;
        if (line[0] == 's') {
            SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT), h = OpenServiceW(scm, L"Schedule", SERVICE_START);
            while (n < 20 && !StartServiceW(h, 0, NULL) && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) n++;
            printf("%d starts, error %lu\n", n, GetLastError()); fflush(stdout);
            CloseServiceHandle(h); CloseServiceHandle(scm);
            continue;
        }
        while (n < 80 && !st) {
            RPC_BINDING_HANDLE h = NULL;
            st = RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:", &h);
            if (!st) st = RpcEpResolveBinding(h, (RPC_IF_HANDLE)&atsvc);
            if (h) RpcBindingFree(&h);
            n += !st;
        }
        printf("%d endpoints, status %ld\n", n, st); fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*run)(void); } parts[] = {
        { "orpc", part_orpc }, { "sched", part_sched }, { "http", part_http }, { "power", part_power }, { "kmt", part_kmt }, { "quartz", part_quartz }, { "gl", part_gl } };
    const char *only = argc > 1 ? argv[1] : NULL;
    if (only && !strcmp(only, "short")) TerminateProcess(GetCurrentProcess(), 0);
    if (only && !strcmp(only, "query")) {   /* as a service that asks for another one's status and stays a while */
        DWORD pid = other_status();
        printf("query pid %lu\n", pid); fflush(stdout);
        Sleep(argc > 2 ? strtoul(argv[2], NULL, 10) : 0);
        return !pid;
    }
    if (only && !strcmp(only, "polls")) {
        SERVICE_TABLE_ENTRYW table[] = { { L"Sb2Poll", poll_main }, { NULL, NULL } };
        return !StartServiceCtrlDispatcherW(table);
    }
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (only && !strcmp(only, "poll")) return poll_and_task();
    if (only && !strcmp(only, "resolve")) return resolve();
    if (only && !strcmp(only, "install")) {
        WCHAR cmd[2 * MAX_PATH];
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
        swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" serve", self);
        return !CreateServiceW(scm, L"Sb2Auto", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    }
    if (only && !strcmp(only, "serve"))   /* (no dispatcher: that its program was started is all there is to see) */
        return CreateFileW(L"C:\\sb2-served", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL) == INVALID_HANDLE_VALUE;
    if (only && !strcmp(only, "kmt-held")) return kmt_held();
    if (only && !strcmp(only, "orpc-server")) return orpc_server((HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 10));
    if (only && !strcmp(only, "kmt-opener")) return kmt_opener((HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 10));
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) {
        if (only && strcmp(only, parts[i].name)) continue;
        int before = fails;
        DWORD t0 = GetTickCount();
        parts[i].run();
        printf("%s %s (%lu ms)\n", parts[i].name, fails == before ? "ok" : "FAILED", GetTickCount() - t0);
        fflush(stdout);
    }
    CoUninitialize();
    if (!fails) printf("TEST_SMALL_BATCH2_1440 OK\n");
    return fails != 0;
}
