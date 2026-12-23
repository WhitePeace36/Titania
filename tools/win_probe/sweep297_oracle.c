/*
 * sweep297_oracle.c - suite "q1440com7": COM apartments, services that depend on others, time zones.
 *   disconnect  COMP-6: an object marshalled in two apartments, CoDisconnectObject in each of them and with the proxy
 *   order       COMP-10: the order in which CoUninitialize releases marshalled objects
 *   waitall     CM-9: CoWaitForMultipleHandles with COWAIT_WAITALL in an STA while a call comes in
 *   depend      SVT-10: StartService with a dependency that is missing, disabled, paused, ended ...; names lists the services and drivers there are
 *   zone        TZONE-6, 7, 9
 * Services are called q1440d_* and are deleted. The time zone is set back. Frame and output: q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#include <time.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#endif
/* ==== an apartment: a thread that runs functions one after the other and pumps in between ==== */
typedef void (*job_t)(void *);
typedef struct { DWORD tid; HANDLE th, ready, done; int mta; job_t job; void *arg; HANDLE go; volatile LONG quit; } Apt;
static DWORD WINAPI apt_run(void *p)
{
    Apt *a = p; MSG m; CoInitializeEx(NULL, a->mta ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); SetEvent(a->ready);
    for (;;) { DWORD w = a->mta ? WaitForSingleObject(a->go, INFINITE) : MsgWaitForMultipleObjects(1, &a->go, FALSE, INFINITE, QS_ALLINPUT); if (w == WAIT_OBJECT_0) { if (a->quit) break; a->job(a->arg); SetEvent(a->done); } while (!a->mta && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
    if (a->quit == 1) CoUninitialize(); SetEvent(a->done); return 0;
}
static Apt *apt(int mta) { Apt *a = calloc(1, sizeof *a); a->mta = mta; a->ready = CreateEventW(NULL, FALSE, FALSE, NULL); a->done = CreateEventW(NULL, FALSE, FALSE, NULL); a->go = CreateEventW(NULL, FALSE, FALSE, NULL); a->th = CreateThread(NULL, 0, apt_run, a, 0, &a->tid); WaitForSingleObject(a->ready, 5000); return a; }
static BOOL in(Apt *a, job_t j, void *arg) { a->job = j; a->arg = arg; SetEvent(a->go); return WaitForSingleObject(a->done, 5000) == WAIT_OBJECT_0; }
static BOOL end(Apt *a) { a->quit = 1; SetEvent(a->go); return WaitForSingleObject(a->done, 5000) == WAIT_OBJECT_0; }
/* ==== the object: a class factory, because its proxy is always there ==== */
static char g_log[2000];
#define LOG(...) sprintf(g_log + strlen(g_log), __VA_ARGS__)
typedef struct { const IClassFactoryVtbl *v; LONG refs; int id, calls; DWORD tid; } Obj;
static HRESULT STDMETHODCALLTYPE o_qi(IClassFactory *i, const IID *r, void **p) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *p = i; IClassFactory_AddRef(i); return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE o_add(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((Obj *)i)->refs); }
static ULONG STDMETHODCALLTYPE o_rel(IClassFactory *i) { Obj *o = (Obj *)i; LONG n = InterlockedDecrement(&o->refs); if (!n) LOG(" %d", o->id); return (ULONG)n; }
static HANDLE g_ev[2]; static volatile LONG g_ran;
static HRESULT STDMETHODCALLTYPE o_make(IClassFactory *i, IUnknown *u, const IID *r, void **p) { (void)u; (void)r; if (p) *p = NULL; ((Obj *)i)->calls++; InterlockedIncrement(&g_ran); return 0x80041440; }
static HRESULT STDMETHODCALLTYPE o_lock(IClassFactory *i, BOOL b) { ((Obj *)i)->calls++; (void)b; return 0x00041440; }
static const IClassFactoryVtbl o_v = { o_qi, o_add, o_rel, o_make, o_lock };
static Obj *obj(int id) { Obj *o = calloc(1, sizeof *o); o->v = &o_v; o->refs = 1; o->id = id; return o; }
static IUnknown *U(Obj *o) { return (IUnknown *)o; }
typedef struct { Obj *o; IStream *s; IClassFactory *p; HRESULT h; DWORD flags; } Job;
static void j_marshal(void *a) { Job *j = a; LARGE_INTEGER z = { { 0, 0 } }; CreateStreamOnHGlobal(NULL, TRUE, &j->s); j->h = CoMarshalInterface(j->s, &IID_IClassFactory, U(j->o), MSHCTX_INPROC, NULL, j->flags); IStream_Seek(j->s, z, 0, NULL); }
static void j_unmarshal(void *a) { Job *j = a; j->p = NULL; j->h = CoUnmarshalInterface(j->s, &IID_IClassFactory, (void **)&j->p); }
static void j_call(void *a) { Job *j = a; j->h = j->p ? IClassFactory_LockServer(j->p, TRUE) : 0x8FFFFFFF; }
static void j_disconnect(void *a) { Job *j = a; j->h = CoDisconnectObject((IUnknown *)j->o, 0); }
static void j_disconnect_proxy(void *a) { Job *j = a; j->h = CoDisconnectObject((IUnknown *)j->p, 0); }
static void j_release(void *a) { Job *j = a; if (j->p) IClassFactory_Release(j->p); j->p = NULL; }
static void grp_disconnect(int arg)
{
    static const char *const w[] = { "none", "object_in_the_first_STA", "object_in_the_MTA", "object_in_a_third_apartment", "proxy_of_the_STA_in_its_client", "proxy_of_the_MTA_in_its_client", "object_in_the_second_STA" }; int i, two; (void)arg;
    for (two = 0; two < 2; two++) for (i = 0; i < 7; i++) if (CASE("marshalled_in_an_STA_and_%s.CoDisconnectObject.%s", two ? "a_second_STA" : "the_MTA", w[i])) {
        Apt *a = apt(0), *b = apt(two ? 0 : 1), *c = apt(0), *d = apt(0); Obj *o = obj(1); Job ja, jb, jc; LONG r0, r1; memset(&ja, 0, sizeof ja); jb = jc = ja; ja.o = jb.o = o; g_log[0] = 0; in(a, j_marshal, &ja); r0 = o->refs; in(b, j_marshal, &jb); r1 = o->refs; LOG("marshal %08lX refs %ld, %08lX refs %ld;", ja.h, r0, jb.h, r1);
        in(c, j_unmarshal, &ja); in(d, j_unmarshal, &jb); LOG(" unmarshal %08lX %08lX refs %ld;", ja.h, jb.h, o->refs); in(c, j_call, &ja); in(d, j_call, &jb); LOG(" calls %08lX %08lX;", ja.h, jb.h); jc.o = o; jc.h = 0x8FFFFFFF;
        if (i == 1) in(a, j_disconnect, &jc); if (i == 2 || i == 6) in(b, j_disconnect, &jc); if (i == 3) in(c, j_disconnect, &jc); if (i == 4) { jc.p = ja.p; in(c, j_disconnect_proxy, &jc); } if (i == 5) { jc.p = jb.p; in(d, j_disconnect_proxy, &jc); }
        LOG(" disconnect %08lX refs %ld;", jc.h, o->refs); in(c, j_call, &ja); in(d, j_call, &jb); LOG(" calls %08lX %08lX, arrived %d;", ja.h, jb.h, o->calls); in(c, j_release, &ja); in(d, j_release, &jb); Sleep(30); LOG(" released, refs %ld;", o->refs); { BOOL e1 = end(c), e2 = end(d), e3, e4; LONG r; e3 = end(a); r = o->refs; e4 = end(b); LOG(" first apartment ended, refs %ld; second ended, refs %ld%s", r, o->refs, e1 && e2 && e3 && e4 ? "" : " (an end HUNG)"); } CALL(1); ROW("%s", g_log); }
    if (CASE("one_marshalling.two_clients.CoDisconnectObject.proxy_in_the_first")) { Apt *a = apt(0), *c = apt(0), *d = apt(0); Obj *o = obj(1); Job ja, jb, jc; LARGE_INTEGER z = { { 0, 0 } }; memset(&ja, 0, sizeof ja); ja.o = o; ja.flags = MSHLFLAGS_TABLESTRONG; g_log[0] = 0; in(a, j_marshal, &ja); in(c, j_unmarshal, &ja); IStream_Seek(ja.s, z, 0, NULL); jb = ja; in(d, j_unmarshal, &jb); jc = ja; in(c, j_disconnect_proxy, &jc); LOG("disconnect %08lX refs %ld;", jc.h, o->refs); in(c, j_call, &ja); in(d, j_call, &jb); LOG(" calls: first %08lX second %08lX", ja.h, jb.h); CALL(1); ROW("%s", g_log); }
}
static Job g_j[6]; static void j_marshal_all(void *a) { int i, n = *(int *)a; for (i = 0; i < n; i++) j_marshal(&g_j[i]); }
static void j_drop(void *a) { int i, n = *(int *)a; for (i = 0; i < n; i++) IUnknown_Release(U(g_j[i].o)); }
static void grp_order(int arg)
{
    static const char *const how[] = { "NORMAL", "TABLESTRONG", "TABLEWEAK", "NORMAL.unmarshalled_in_order", "NORMAL.unmarshalled_backwards" }; int i, k, n, m; (void)arg;
    for (m = 0; m < 2; m++) for (n = 3; n <= 5; n += 2) for (k = 0; k < 5; k++) if (CASE("%s.%d_objects.%s", m ? "MTA" : "STA", n, how[k])) { Apt *a = apt(m), *c = apt(0); g_log[0] = 0; memset(g_j, 0, sizeof g_j); for (i = 0; i < n; i++) { g_j[i].o = obj(i + 1); g_j[i].flags = k == 1 ? MSHLFLAGS_TABLESTRONG : k == 2 ? MSHLFLAGS_TABLEWEAK : 0; } in(a, j_marshal_all, &n); if (k == 3) for (i = 0; i < n; i++) in(c, j_unmarshal, &g_j[i]); if (k == 4) for (i = n - 1; i >= 0; i--) in(c, j_unmarshal, &g_j[i]);
        LOG("last Release while the program lets go:"); in(a, j_drop, &n); LOG(" ; in CoUninitialize:"); if (!end(a)) LOG(" HUNG"); LOG(" ; refs"); for (i = 0; i < n; i++) LOG(" %ld", g_j[i].o->refs); CALL(1); ROW("%s", g_log); NEXT_PROCESS(); }
}
static int g_sets; static DWORD WINAPI caller(void *p) { Job *j = p; void *v; CoInitializeEx(NULL, COINIT_MULTITHREADED); j_unmarshal(j); Sleep(100); if (j->p) j->h = IClassFactory_CreateInstance(j->p, NULL, &IID_IUnknown, &v); if (g_sets) { SetEvent(g_ev[0]); SetEvent(g_ev[1]); } if (j->p) IClassFactory_Release(j->p); CoUninitialize(); return 0; }
static void grp_waitall(int arg)
{
    static const struct { const char *n; DWORD f; } f[] = { { "0", 0 }, { "WAITALL", 1 }, { "WAITALL_ALERTABLE", 3 }, { "WAITALL_INPUTAVAILABLE", 5 }, { "INPUTAVAILABLE", 4 }, { "WAITALL_DISPATCH_CALLS", 9 }, { "WAITALL_DISPATCH_WINDOW_MESSAGES", 0x11 } }; int i, k, m; (void)arg;
    for (m = 0; m < 2; m++) for (i = 0; i < 7; i++) for (k = 0; k < 2; k++) if (CASE("CoWaitForMultipleHandles.%s.%s.%s", m ? "MTA" : "STA", f[i].n, k ? "nobody_sets_the_events" : "the_caller_sets_both_after_its_call")) { Job j; HANDLE t; DWORD ix = 99, t0, dt, x; HRESULT h; LONG ran; memset(&j, 0, sizeof j); j.o = obj(1); j.h = 0x8FFFFFFF; CoInitializeEx(NULL, m ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); for (x = 0; x < 2; x++) g_ev[x] = CreateEventW(NULL, TRUE, FALSE, NULL); g_sets = !k; j_marshal(&j); t = CreateThread(NULL, 0, caller, &j, 0, NULL); t0 = GetTickCount(); h = CoWaitForMultipleHandles(f[i].f, 800, 2, g_ev, &ix); dt = GetTickCount() - t0; ran = g_ran; { MSG q; DWORD t1 = GetTickCount(); while (GetTickCount() - t1 < 300) { while (PeekMessageW(&q, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&q); Sleep(10); } } g_ret = h; g_exc = 0; ROWST("index=%lu after %s; the call ran during the wait=%ld, afterwards=%ld, its result %08lX", ix, dt < 60 ? "less than 60 ms" : dt < 500 ? "about 100 ms" : "800 ms", ran, g_ran, j.h); (void)t; NEXT_PROCESS(); }
}
/* ==== services ==== */
static SERVICE_STATUS_HANDLE s_h; static HANDLE s_stop; static int s_mode; static WCHAR s_name[40];
static void s_state(DWORD st, DWORD code) { SERVICE_STATUS s; memset(&s, 0, sizeof s); s.dwServiceType = SERVICE_WIN32_OWN_PROCESS; s.dwCurrentState = st; s.dwControlsAccepted = st == SERVICE_RUNNING || st == SERVICE_PAUSED ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PAUSE_CONTINUE : 0; s.dwWin32ExitCode = code; s.dwWaitHint = 5000; SetServiceStatus(s_h, &s); }
static DWORD WINAPI s_ctl(DWORD c, DWORD t, void *d, void *x) { (void)t; (void)d; (void)x; if (c == SERVICE_CONTROL_STOP) { if (s_mode == 3) s_state(SERVICE_STOP_PENDING, 0); SetEvent(s_stop); } if (c == SERVICE_CONTROL_PAUSE) s_state(SERVICE_PAUSED, 0); if (c == SERVICE_CONTROL_CONTINUE) s_state(SERVICE_RUNNING, 0); return 0; }
static void WINAPI s_main(DWORD n, WCHAR **v) { (void)n; (void)v; s_stop = CreateEventW(NULL, TRUE, FALSE, NULL); s_h = RegisterServiceCtrlHandlerExW(s_name, s_ctl, NULL); if (s_mode == 1) { s_state(SERVICE_STOPPED, 0); return; } if (s_mode == 2) { s_state(SERVICE_STOPPED, 5); return; } if (s_mode == 4) { s_state(SERVICE_START_PENDING, 0); Sleep(1500); } s_state(SERVICE_RUNNING, 0); if (s_mode == 5) s_state(SERVICE_PAUSED, 0); WaitForSingleObject(s_stop, 20000); if (s_mode == 3) Sleep(2500); s_state(SERVICE_STOPPED, 0); }
static SC_HANDLE s_make(SC_HANDLE m, const WCHAR *n, int mode, DWORD type, const WCHAR *dep) { WCHAR me[MAX_PATH], c[2 * MAX_PATH]; SC_HANDLE h; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" svc %ls %d", me, n, mode); h = OpenServiceW(m, n, SERVICE_ALL_ACCESS); if (h) { DeleteService(h); CloseServiceHandle(h); } return CreateServiceW(m, n, n, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, type, SERVICE_ERROR_IGNORE, c, NULL, NULL, dep, NULL, NULL); }
static DWORD s_now(SC_HANDLE s) { SERVICE_STATUS st; return s && QueryServiceStatus(s, &st) ? st.dwCurrentState : 0; }
static void s_wait(SC_HANDLE s, DWORD st) { DWORD t = GetTickCount(); while (s_now(s) != st && GetTickCount() - t < 4000) Sleep(30); }
static void s_end(SC_HANDLE s) { SERVICE_STATUS st; if (!s) return; if (s_now(s) != SERVICE_STOPPED) { ControlService(s, SERVICE_CONTROL_STOP, &st); s_wait(s, SERVICE_STOPPED); } DeleteService(s); CloseServiceHandle(s); }
static void grp_depend(int arg)
{
    static const char *const w[] = { "stopped_and_can_run", "running", "name_missing", "disabled", "paused", "ends_at_once_with_0", "ends_at_once_with_5", "stopping_for_2.5_s", "starting_for_1.5_s", "pauses_at_once", "two:first_missing_second_good", "two:first_good_second_missing", "two:first_good_second_disabled", "group_that_nobody_has", "driver_Beep", "driver_Null", "file_of_the_dependency_missing", "itself", "marked_for_deletion" }; int i; SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS); (void)arg;
    if (!m) { INFO("setup", "OpenSCManager %lu", GetLastError()); return; }
    for (i = 0; i < 19; i++) if (CASE("StartServiceW.dependency_%s", w[i])) {
        static const int mode[] = { 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0 }; WCHAR a[40], b[40], c[40], dep[100]; SC_HANDLE sa, sb, sc = NULL; SERVICE_STATUS st; DWORD t0, dt, sta, stb, e0; LONGLONG r; DWORD e; _snwprintf(a, 40, L"q1440d_a%d_%lu", i, GetCurrentProcessId()); _snwprintf(b, 40, L"q1440d_b%d_%lu", i, GetCurrentProcessId()); _snwprintf(c, 40, L"q1440d_c%d_%lu", i, GetCurrentProcessId()); memset(dep, 0, sizeof dep);
        if (i == 10 || i == 11 || i == 12) { const WCHAR *x = i == 10 ? c : b, *y = i == 10 ? b : c; wcscpy(dep, x); wcscpy(dep + wcslen(x) + 1, y); } else wcscpy(dep, i == 2 ? c : i == 13 ? L"+q1440nogroup" : i == 14 ? L"Beep" : i == 15 ? L"Null" : i == 17 ? a : b);
        sb = s_make(m, b, mode[i], i == 3 ? SERVICE_DISABLED : SERVICE_DEMAND_START, NULL); if (i == 12) sc = s_make(m, c, 0, SERVICE_DISABLED, NULL); if (i == 16) ChangeServiceConfigW(sb, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, L"C:\\q1440none.exe", NULL, NULL, NULL, NULL, NULL, NULL); if (i == 1 || i == 4 || i == 7) { StartServiceW(sb, 0, NULL); s_wait(sb, SERVICE_RUNNING); } if (i == 4) { ControlService(sb, SERVICE_CONTROL_PAUSE, &st); s_wait(sb, SERVICE_PAUSED); } if (i == 7) ControlService(sb, SERVICE_CONTROL_STOP, &st);
        SetLastError(0); sa = s_make(m, a, 0, SERVICE_DEMAND_START, dep); e0 = sa ? 0 : GetLastError(); if (i == 18) { DeleteService(sb); } stb = s_now(sb); t0 = GetTickCount(); CALL(StartServiceW(sa, 0, NULL)); r = g_ret; e = g_err; dt = GetTickCount() - t0; Sleep(300); sta = s_now(sa); g_ret = r; g_err = e; ROW("created=%d/%lu dependency before=%lu; after %s: service=%lu dependency=%lu", sa != NULL, e0, stb, dt < 1000 ? "less than 1 s" : dt < 2200 ? "1 to 2.2 s" : dt < 4000 ? "2.2 to 4 s" : "more than 4 s", sta, s_now(sb)); s_end(sa); s_end(sb); s_end(sc);
    }
    CloseServiceHandle(m);
}
static int cmp(const void *a, const void *b) { return _stricmp(*(char *const *)a, *(char *const *)b); }
static void grp_names(int arg)
{
    static const struct { const char *n; DWORD t; } k[] = { { "SERVICE_WIN32", SERVICE_WIN32 }, { "SERVICE_DRIVER", SERVICE_DRIVER } }; int i, part; static BYTE buf[400000]; static char *nm[2000], text[60000]; (void)arg;
    for (i = 0; i < 2; i++) { DWORD need = 0, n = 0, res = 0, j; int u = 0; size_t at = 0; SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE); ENUM_SERVICE_STATUS_PROCESSA *s = (void *)buf; EnumServicesStatusExA(m, SC_ENUM_PROCESS_INFO, k[i].t, SERVICE_STATE_ALL, buf, sizeof buf, &need, &n, &res, NULL); CloseServiceHandle(m); for (j = 0; j < n && u < 2000; j++) { char *x = s[j].lpServiceName, *l = strrchr(x, '_'); if (!strncmp(x, "q1440", 5)) continue; if (l && strlen(l) >= 5 && strspn(l + 1, "0123456789abcdef") == strlen(l + 1)) strcpy(l, "_<luid>"); nm[u++] = x; } qsort(nm, (size_t)u, sizeof *nm, cmp); for (j = 0; j < (DWORD)u && at < sizeof text - 100; j++) at += (size_t)sprintf(text + at, "%s ", nm[j]);
        for (part = 0; part < 8; part++) if (CASE("%s.part_%d", k[i].n, part)) { CALL(u); g_err = SEED; ROW("%.4500s", (size_t)part * 4500 < at ? text + part * 4500 : "-"); } }
}
/* ==== time zones ==== */
static int priv(int how) /* 0 enable, 1 disable, 2 remove */ { HANDLE t; TOKEN_PRIVILEGES p; BOOL b; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; LookupPrivilegeValueW(NULL, L"SeTimeZonePrivilege", &p.Privileges[0].Luid); p.Privileges[0].Attributes = how == 0 ? SE_PRIVILEGE_ENABLED : how == 1 ? 0 : SE_PRIVILEGE_REMOVED; SetLastError(0); b = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); CloseHandle(t); return b && !GetLastError(); }
static void show_zone(char *o) { TIME_ZONE_INFORMATION z; DYNAMIC_TIME_ZONE_INFORMATION d; DWORD i, j; SYSTEMTIME u, l; FILETIME a, b; memset(&z, 0, sizeof z); memset(&d, 0, sizeof d); i = GetTimeZoneInformation(&z); j = GetDynamicTimeZoneInformation(&d); memset(&u, 0, sizeof u); u.wYear = 2026; u.wMonth = 7; u.wDay = 15; u.wHour = 12; SystemTimeToTzSpecificLocalTime(NULL, &u, &l); sprintf(o, "id=%lu/%lu bias=%ld std=%u-%u-%u/%ld day=%u-%u-%u/%ld dynamic std=%u day=%u disabled=%d; 12:00 of July is %u:00", i, j, z.Bias, z.StandardDate.wMonth, z.StandardDate.wDay, z.StandardDate.wHour, z.StandardBias, z.DaylightDate.wMonth, z.DaylightDate.wDay, z.DaylightDate.wHour, z.DaylightBias, d.StandardDate.wMonth, d.DaylightDate.wMonth, d.DynamicDaylightTimeDisabled, l.wHour); GetSystemTimeAsFileTime(&a); GetLocalTime(&l); SystemTimeToFileTime(&l, &b); { ULARGE_INTEGER x, y; x.LowPart = a.dwLowDateTime; x.HighPart = a.dwHighDateTime; y.LowPart = b.dwLowDateTime; y.HighPart = b.dwHighDateTime; sprintf(o + strlen(o), "; local time - UTC=%d min", (int)(((LONGLONG)(y.QuadPart - x.QuadPart) + 600000000LL * 10000 + 300000000) / 600000000 - 10000)); } }
static void eastern(DYNAMIC_TIME_ZONE_INFORMATION *d, int dates, int off) { memset(d, 0, sizeof *d); d->Bias = 300; wcscpy(d->StandardName, L"Eastern Standard Time"); wcscpy(d->DaylightName, L"Eastern Daylight Time"); wcscpy(d->TimeZoneKeyName, L"Eastern Standard Time"); if (dates) { d->StandardDate.wMonth = 11; d->StandardDate.wDay = 1; d->StandardDate.wHour = 2; d->DaylightDate.wMonth = 3; d->DaylightDate.wDay = 2; d->DaylightDate.wHour = 2; } d->DaylightBias = -60; d->DynamicDaylightTimeDisabled = (BOOLEAN)off; }
static void grp_zone(int arg)
{
    static DYNAMIC_TIME_ZONE_INFORMATION was; DYNAMIC_TIME_ZONE_INFORMATION e; char o[900]; int i, k; GetDynamicTimeZoneInformation(&was); (void)arg;
    for (i = 0; i < 6; i++) if (CASE("%s.dates_%s.DynamicDaylightTimeDisabled_%d", i < 4 ? "SetDynamicTimeZoneInformation" : "SetTimeZoneInformation", i & 1 ? "0" : "given", i == 2 || i == 3)) { priv(0); eastern(&e, !(i & 1), i == 2 || i == 3); CALL(i < 4 ? SetDynamicTimeZoneInformation(&e) : SetTimeZoneInformation((TIME_ZONE_INFORMATION *)&e)); { LONGLONG r = g_ret; DWORD x = g_err; show_zone(o); g_ret = r; g_err = x; } ROW("%s", o); SetDynamicTimeZoneInformation(&was); }
    for (k = 0; k < 2; k++) for (i = 0; i < 3; i++) if (CASE("privilege_%s.%s", i == 0 ? "enabled" : i == 1 ? "there_not_enabled" : "removed", k ? "SetTimeZoneInformation" : "SetDynamicTimeZoneInformation")) { int ok; TIME_ZONE_INFORMATION z; priv(0); SetDynamicTimeZoneInformation(&was); ok = i ? priv(i) : 1; eastern(&e, 1, 0); CALL(k ? SetTimeZoneInformation((TIME_ZONE_INFORMATION *)&e) : SetDynamicTimeZoneInformation(&e)); { LONGLONG r = g_ret; DWORD x = g_err; GetTimeZoneInformation(&z); if (i < 2) { priv(0); SetDynamicTimeZoneInformation(&was); } g_ret = r; g_err = x; } ROW("privilege changed=%d, bias afterwards=%ld", ok, z.Bias); if (i == 2) NEXT_PROCESS(); }
    for (k = 0; k < 2; k++) for (i = 0; i < 3; i++) if (CASE("_localtime64.%s.%s", k ? "ucrtbase.dll" : "msvcrt.dll", i == 0 ? "called_before_the_change" : i == 1 ? "first_called_after_the_change" : "_tzset_before_the_change")) {
        HMODULE m = LoadLibraryW(k ? L"ucrtbase.dll" : L"msvcrt.dll"); __int64 t = 1784116800; long tz = -1; PF(struct tm *, (__cdecl *lt))(const __int64 *) = GET(m, "_localtime64"); PF(void, (__cdecl *ts))(void) = GET(m, "_tzset"); PF(int, (__cdecl *gt))(long *) = GET(m, "_get_timezone"); struct tm *r; int h0 = -1, h1, h2; if (i == 0) h0 = lt(&t)->tm_hour; if (i == 2) ts(); priv(0); eastern(&e, 1, 0); CALL(SetDynamicTimeZoneInformation(&e)); { LONGLONG q = g_ret; DWORD x = g_err; SYSTEMTIME st, ut; r = lt(&t); h1 = r ? r->tm_hour : -9; if (gt) gt(&tz); GetSystemTime(&ut); GetLocalTime(&st); ts(); r = lt(&t); h2 = r ? r->tm_hour : -9; SetDynamicTimeZoneInformation(&was); g_ret = q; g_err = x; ROW("12:00 UTC of July: before=%d after the change=%d (_timezone=%ld) after _tzset=%d; GetLocalTime differs from UTC=%d", h0, h1, tz, h2, ut.wHour != st.wHour); } NEXT_PROCESS(); }
    if (CASE("set_back")) { priv(0); CALL(SetDynamicTimeZoneInformation(&was)); ROW(NULL); }
}
static const Group groups[] = { { "disconnect", grp_disconnect, 0, 0, 12000 }, { "order", grp_order, 0, 0, 10000 }, { "waitall", grp_waitall, 0, 0, 30000 }, { "names", grp_names, 0, 0, 5000 }, { "zone", grp_zone, 0, 0, 10000 }, { "depend", grp_depend, 0, 0, 40000 } };
int main(int argc, char **argv)
{
    if (argc > 3 && !strcmp(argv[1], "svc")) { SERVICE_TABLE_ENTRYW t[2] = { { s_name, s_main }, { NULL, NULL } }; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, s_name, 40); s_mode = atoi(argv[3]); return !StartServiceCtrlDispatcherW(t); }
    (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440com7");
}
