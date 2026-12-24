/*
 * sweep340_oracle.c - suite "q1440job":
 *   own     RSL2-3Q: VBScript: the own name of a Function with arguments: ByRef argument, Set of an own class, ReDim, statements
 *   exit    JOBR-7: the exit code of a member that ends because the last handle of its job (KILL_ON_JOB_CLOSE) is closed
 *   second  a second holder of the same job: clears the flag, sets it, keeps its handle
 *   start   what a member starts through a service: service, COM server, Win32_Process.Create: inside the job or not
 * Frame and output: q1440.h, q20.h.
 */
#define Q336_PART
#include "sweep336_oracle.c"
#include <objbase.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#endif
/* ==== own ==== */
#define F1 "c=0\r\nFunction f(n)\r\n" G
#define E1 "\r\nEnd Function\r\ny = f(1)"
#define E3 "\r\nEnd Function\r\ny = f(3)\r\nWScript.Echo \"calls=\" & c & \" \" & TypeName(y)"
static void grp_own(int arg)
{
    static const struct { const char *n, *t; } s[] = {
        { "array.x_is_f(n-1)", F1 "f = Array(n, n + 1)\r\nx = f(n - 1)\r\nWScript.Echo TypeName(x)" E1 },
        { "array.x_is_f(n-1).with_an_end", F1 "f = Array(n, n + 1)\r\nIf n > 0 Then x = f(n - 1): WScript.Echo n & \" \" & TypeName(x)" E3 },
        { "array.ReDim_Preserve", F1 "f = Array(1, 2)\r\nReDim Preserve f(3)\r\nWScript.Echo UBound(f)" E1 },
        { "array.from_a_local", F1 "Dim t\r\nReDim t(3)\r\nt(0) = 7\r\nf = t\r\nx = f(0)\r\nWScript.Echo TypeName(x)" E1 },
        { "array.assign_element", F1 "f = Array(1, 2)\r\nf(0) = 5\r\nWScript.Echo \"assigned\"" E1 },
        { "array.element_of_an_element", F1 "f = Array(Array(1, 2), 3)\r\nx = f(0)(1)\r\nWScript.Echo x" E1 },
        { "array.UBound_and_For_Each", F1 "f = Array(4, 5)\r\nFor Each e In f\r\nWScript.Echo e\r\nNext\r\nWScript.Echo UBound(f)" E1 },
        { "array.On_Error_Resume_Next", F1 "On Error Resume Next\r\nf = Array(1, 2)\r\nReDim f(3)\r\nWScript.Echo Err.Number & \" \" & Err.Description & \" \" & UBound(f)" E1 },
        { "ByRef.element", "Sub p(ByRef v)\r\nv = 99\r\nEnd Sub\r\n" F1 "f = Array(10, 20)\r\np f(1)\r\nx = f\r\nWScript.Echo x(1)" E1 },
        { "ByRef.element.with_an_end", "Sub p(ByRef v)\r\nWScript.Echo TypeName(v)\r\nv = 99\r\nEnd Sub\r\n" F1 "f = Array(10, 20)\r\nIf n > 0 Then p f(n - 1)\r\nx = f\r\nWScript.Echo n & \": \" & x(0) & \" \" & x(1)" E3 },
        { "ByRef.element.Call", "Sub p(ByRef v)\r\nWScript.Echo TypeName(v)\r\nv = 99\r\nEnd Sub\r\n" F1 "f = Array(10, 20)\r\nIf n > 0 Then Call p(f(n - 1))\r\nx = f\r\nWScript.Echo n & \": \" & x(0) & \" \" & x(1)" E3 },
        { "ByRef.element.outside", "Sub p(ByRef v)\r\nv = 99\r\nEnd Sub\r\na = Array(10, 20)\r\np a(1)\r\nWScript.Echo a(1)" },
        { "chain", "Class Node\r\nPublic nxt\r\nEnd Class\r\nc=0\r\nFunction chain(n)\r\n" G "Set chain = New Node\r\nIf n > 0 Then Set chain = chain(n - 1)\r\nEnd Function\r\nSet y = chain(3)\r\nWScript.Echo \"calls=\" & c & \" \" & TypeName(y)" },
        { "chain.member", "Class Node\r\nPublic nxt\r\nEnd Class\r\nc=0\r\nFunction chain(n)\r\n" G "Set chain = New Node\r\nIf n > 0 Then Set chain.nxt = chain(n - 1)\r\nEnd Function\r\nSet y = chain(3)\r\nWScript.Echo \"calls=\" & c & \" \" & TypeName(y) & \" \" & TypeName(y.nxt.nxt.nxt)" },
        { "chain.default_property", "Class Node\r\nPublic nxt\r\nPublic Default Property Get it(i)\r\nSet it = Me\r\nWScript.Echo \"default \" & i\r\nEnd Property\r\nEnd Class\r\nc=0\r\nFunction chain(n)\r\n" G "Set chain = New Node\r\nIf n > 0 Then Set chain = chain(n - 1)\r\nEnd Function\r\nSet y = chain(3)\r\nWScript.Echo \"calls=\" & c & \" \" & TypeName(y)" },
        { "dictionary.x_is_dic(a)", "c=0\r\nFunction dic(n)\r\n" G "Set dic = CreateObject(\"Scripting.Dictionary\")\r\ndic.Add 0, \"zero\"\r\nIf n > 0 Then x = dic(n - 1): WScript.Echo TypeName(x)\r\nEnd Function\r\nSet y = dic(1)\r\nWScript.Echo \"calls=\" & c" },
        { "dictionary.Set_x_is_dic(a)", "c=0\r\nFunction dic(n)\r\n" G "Set dic = CreateObject(\"Scripting.Dictionary\")\r\ndic.Add 0, \"zero\"\r\nIf n > 0 Then Set x = dic(n - 1): WScript.Echo TypeName(x)\r\nEnd Function\r\nSet y = dic(1)\r\nWScript.Echo \"calls=\" & c" },
        { "dictionary.no_parameters", "c=0\r\nFunction dic\r\n" G "Set dic = CreateObject(\"Scripting.Dictionary\")\r\ndic.Add \"a\", 5\r\nWScript.Echo dic(\"a\")\r\nEnd Function\r\nSet y = dic" },
        { "dictionary.assign_element.no_parameters", "c=0\r\nFunction dic\r\n" G "Set dic = CreateObject(\"Scripting.Dictionary\")\r\ndic(\"a\") = 5\r\nWScript.Echo dic.Count\r\nEnd Function\r\nSet y = dic" },
        { "dictionary.With", "c=0\r\nFunction dic(n)\r\n" G "Set dic = CreateObject(\"Scripting.Dictionary\")\r\nWith dic\r\n.Add \"a\", 5\r\nWScript.Echo .Item(\"a\") & \" \" & dic.Item(\"a\") & \" \" & dic.Count\r\nEnd With\r\nEnd Function\r\nSet y = dic(1)" },
        { "statement.f_1", F1 "f = Array(1, 2)\r\nIf n > 0 Then f n - 1" E3 }, { "statement.Call_f(1)", F1 "f = Array(1, 2)\r\nIf n > 0 Then Call f(n - 1)" E3 },
        { "empty_result", F1 "If n > 0 Then x = f(n - 1): WScript.Echo TypeName(x)" E3 }, { "string_result", F1 "f = \"text\"\r\nIf n > 0 Then x = f(n - 1): WScript.Echo x" E3 },
        { "Sub.own_name", "c=0\r\nSub s(n)\r\n" G "x = s\r\nEnd Sub\r\ns 1" }, { "Sub.assign_own_name", "Sub s(n)\r\ns = 5\r\nWScript.Echo \"assigned\"\r\nEnd Sub\r\ns 1" },
        { "Property_Get.assign_element", "Class k\r\nPublic Property Get f(n)\r\nf = Array(1, 2)\r\nf(0) = 5\r\nWScript.Echo \"assigned\"\r\nEnd Property\r\nEnd Class\r\nSet o = New k\r\nx = o.f(1)" },
        { "same_name_in_a_loop", F1 "Dim i\r\nf = Array(1, 2)\r\nFor i = 0 To 1\r\nIf n > 0 Then x = x & TypeName(f(0))\r\nNext\r\nIf n > 0 Then WScript.Echo x" E3 },
        { "js", "" } };
    static const char js[] = "var c=0;function f(n){if(++c>20){WScript.Echo('it calls itself');WScript.Quit(5);}f=[n,n+1];WScript.Echo(typeof f);return f;}var y=f(1);WScript.Echo(y[0]);"; int i; (void)arg;
    for (i = 0; i < (int)(sizeof s / sizeof *s); i++) if (CASE("%s", s[i].n)) script(*s[i].t ? "vbs" : "js", *s[i].t ? s[i].t : js, L"cscript.exe", L"//nologo", 6000, -1);
}
/* ==== jobs ==== */
#define EV L"q1440job_ready"
static HANDLE prog(const char *args, HANDLE job, DWORD flags, DWORD *pid, HANDLE *thread)
{
    WCHAR me[MAX_PATH], c[3 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" %hs", me, args);
    if (!CreateProcessW(me, c, NULL, NULL, FALSE, CREATE_NO_WINDOW | (job ? CREATE_SUSPENDED : 0) | flags, NULL, NULL, &si, &pi)) { SAY(" NOT STARTED %lu", GetLastError()); return NULL; }
    if (job) { if (!AssignProcessToJobObject(job, pi.hProcess)) SAY(" NOT ASSIGNED %lu", GetLastError()); if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi.hThread); }
    if (thread) *thread = pi.hThread; else CloseHandle(pi.hThread);
    if (pid) *pid = pi.dwProcessId;
    return pi.hProcess;
}
static void set_kill(HANDLE j, DWORD flags) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; memset(&l, 0, sizeof l); l.BasicLimitInformation.LimitFlags = flags; if (!SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l)) SAY(" NOT SET %lu", GetLastError()); }
static long get_flags(HANDLE j) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; memset(&l, 0, sizeof l); return QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l, NULL) ? (long)l.BasicLimitInformation.LimitFlags : -(long)GetLastError(); }
/* what became of a process: its exit code when it ends in time */
static void fate(const char *n, HANDLE p, DWORD ms) { DWORD e = 0; if (!p) { SAY(" %s=none", n); return; } if (WaitForSingleObject(p, ms)) SAY(" %s=lives", n); else { GetExitCodeProcess(p, &e); SAY(" %s=ended with %lX", n, e); } }
static void over(HANDLE p) { if (p) { TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 2000); CloseHandle(p); } }
static int j_holder(int how, DWORD pid)
{
    HANDLE j = CreateJobObjectW(NULL, NULL), m = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid), e = OpenEventW(EVENT_ALL_ACCESS, FALSE, EV), kid; char a[40]; DWORD k = 0; o_[0] = 0; set_kill(j, 0x2000);
    if (!AssignProcessToJobObject(j, m)) return 90;
    if (how >= 4) { if (!AssignProcessToJobObject(j, GetCurrentProcess())) return 91; }
    strcpy(a, "j_sleep 9000"); kid = how == 5 ? prog(a, NULL, 0, &k, NULL) : NULL; CloseHandle(m); if (kid) CloseHandle(kid);
    SetEvent(e); Sleep(300);
    if (how == 0 || how == 4 || how == 5) { CloseHandle(j); Sleep(1500); return 5; }
    if (how == 1 || how == 6) ExitProcess(5);
    if (how == 2) Sleep(9000);
    if (how == 3) RaiseException(0xE0000001, EXCEPTION_NONCONTINUABLE, 0, NULL);
    return 5;
}
static void grp_exit(int arg)
{
    static const char *const n[] = { "holder_closes", "holder_exits_with_5", "holder_is_terminated_with_77", "holder_ends_by_an_exception", "holder_is_a_member.closes", "holder_is_a_member.closes.has_a_child", "holder_is_a_member.exits_with_5" }; int i; HANDLE e = CreateEventW(NULL, FALSE, FALSE, EV), m, h, j, k, t; DWORD pid; char a[60]; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("%s", n[i])) { o_[0] = 0; m = prog("j_sleep 9000", NULL, 0, &pid, NULL); snprintf(a, sizeof a, "j_holder %d %lu", i, pid); h = prog(a, NULL, 0, NULL, NULL); if (WaitForSingleObject(e, 5000)) SAY(" NOT READY"); fate("before", m, 100); if (i == 2) { TerminateProcess(h, 0x77); } fate("member", m, 1200); fate("holder", h, 3000); over(m); over(h); put_row(); }
    if (CASE("own_process_closes")) { o_[0] = 0; j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_sleep 9000", j, 0, NULL, NULL); CloseHandle(j); fate("member", m, 1500); over(m); put_row(); }
    if (CASE("own_process_closes.member_is_suspended")) { o_[0] = 0; j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_sleep 9000", j, CREATE_SUSPENDED, NULL, &t); CloseHandle(j); fate("member", m, 1500); over(m); put_row(); }
    if (CASE("TerminateJobObject_9")) { o_[0] = 0; j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_sleep 9000", j, 0, NULL, NULL); TerminateJobObject(j, 9); fate("member", m, 1500); CloseHandle(j); over(m); put_row(); }
    if (CASE("nested.outer_closes")) { o_[0] = 0; j = CreateJobObjectW(NULL, NULL); k = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_sleep 9000", j, 0, NULL, NULL); if (!AssignProcessToJobObject(k, m)) SAY(" not nested %lu", GetLastError()); CloseHandle(j); fate("member", m, 1500); CloseHandle(k); over(m); put_row(); }
    if (CASE("last_handle_closed_with_completion_port")) { HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); JOBOBJECT_ASSOCIATE_COMPLETION_PORT c; DWORD b; ULONG_PTR key; OVERLAPPED *o; int x; c.CompletionKey = (void *)5; c.CompletionPort = p; o_[0] = 0; j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); SetInformationJobObject(j, JobObjectAssociateCompletionPortInformation, &c, sizeof c); m = prog("j_sleep 9000", j, 0, NULL, NULL); CloseHandle(j); fate("member", m, 1500); for (x = 0; x < 6 && GetQueuedCompletionStatus(p, &b, &key, &o, 200); x++) SAY(" message %lu", b); CloseHandle(p); over(m); put_row(); }
}
/* opens the job by name: with ACCESS, sets the flags to FLAGS (-1: not), stays MS */
static int j_second(DWORD access, long flags, DWORD ms) { HANDLE j = OpenJobObjectW(access, FALSE, L"q1440job"), e = OpenEventW(EVENT_ALL_ACCESS, FALSE, EV); DWORD r = 0; if (!j) r = 1000 + GetLastError(); else if (flags >= 0) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; memset(&l, 0, sizeof l); l.BasicLimitInformation.LimitFlags = (DWORD)flags; if (!SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l)) r = GetLastError(); } SetEvent(e); Sleep(ms); return (int)r; }
static void grp_second(int arg)
{
    static const struct { const char *n; DWORD own, access; long flags; DWORD ms; } c[] = { { "clears_the_flag", 0x2000, JOB_OBJECT_ALL_ACCESS, 0, 0 }, { "clears_the_flag.access_set_attributes_only", 0x2000, 2, 0, 0 }, { "clears_the_flag.access_query_only", 0x2000, 4, 0, 0 }, { "clears_the_flag.access_assign_only", 0x2000, 1, 0, 0 }, { "sets_the_flag", 0, JOB_OBJECT_ALL_ACCESS, 0x2000, 0 }, { "keeps_its_handle_1500_ms", 0x2000, JOB_OBJECT_ALL_ACCESS, -1, 1500 }, { "keeps_its_handle_1500_ms.access_synchronize", 0x2000, SYNCHRONIZE, -1, 1500 }, { "clears_the_flag.keeps_its_handle_1500_ms", 0x2000, JOB_OBJECT_ALL_ACCESS, 0, 1500 } };
    int i; HANDLE e = CreateEventW(NULL, FALSE, FALSE, EV), j, m, h, x; BOOL in; char a[80]; (void)arg;
    for (i = 0; i < 9; i++) if (CASE("%s", i < 8 ? c[i].n : "clears_the_flag.first_holder_sets_it_again")) { int k = i < 8 ? i : 0; o_[0] = 0; in = 9; j = CreateJobObjectW(NULL, L"q1440job"); set_kill(j, c[k].own); m = prog("j_sleep 9000", j, 0, NULL, NULL); snprintf(a, sizeof a, "j_second %lu %ld %lu", c[k].access, c[k].flags, c[k].ms); h = prog(a, NULL, 0, NULL, NULL); if (WaitForSingleObject(e, 5000)) SAY(" NOT READY"); if (!c[k].ms) fate("second", h, 3000); SAY(" flags=%lX", get_flags(j)); if (i == 8) set_kill(j, 0x2000);
        CloseHandle(j); fate("after the first holder closed: member", m, 700); IsProcessInJob(m, NULL, &in); SAY(" in a job=%d", in); x = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, L"q1440job"); if (x) SAY(" the name opens, flags=%lX", get_flags(x)); else SAY(" the name: error %lu", GetLastError()); if (x) CloseHandle(x);
        if (c[k].ms) { fate("second", h, 3000); fate("after the second ended: member", m, 700); } over(m); over(h); put_row(); }
}
/* ==== start ==== */
static const CLSID cls = { 0x7b1e4c20, 0x5a3d, 0x4f61, { 0x91, 0x0e, 0x35, 0x5c, 0x1d, 0x40, 0x14, 0x40 } };
#define CLS L"{7B1E4C20-5A3D-4F61-910E-355C1D401440}"
static HRESULT STDMETHODCALLTYPE cf_qi(IClassFactory *t, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) { *o = t; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE cf_ref(IClassFactory *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE cf_make(IClassFactory *t, IUnknown *u, REFIID r, void **o) { (void)u; return cf_qi(t, r, o); }
static HRESULT STDMETHODCALLTYPE cf_lock(IClassFactory *t, BOOL b) { (void)t; (void)b; return S_OK; }
static IClassFactoryVtbl cfv = { cf_qi, cf_ref, cf_ref, cf_make, cf_lock }; static IClassFactory cf = { &cfv };
static void pid_file(const char *f) { FILE *o = fopen(f, "wb"); if (o) { fprintf(o, "%lu\n", GetCurrentProcessId()); fclose(o); } }
static int j_server(const char *f) { DWORD c, t = GetTickCount(); MSG m; CoInitializeEx(NULL, COINIT_MULTITHREADED); if (CoRegisterClassObject(&cls, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &c)) return 1; pid_file(f); while (GetTickCount() - t < 8000) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(20); } return 0; }
static int j_client(int what)
{
    HRESULT hr; IClassFactory *f = NULL; IUnknown *u = NULL; SC_HANDLE m, s; int r = 0;
    if (what == 0) { CoInitializeEx(NULL, COINIT_MULTITHREADED); hr = CoGetClassObject(&cls, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&f); if (!hr) hr = IClassFactory_CreateInstance(f, NULL, &IID_IUnknown, (void **)&u); r = (int)hr; }
    else { m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT); s = OpenServiceW(m, L"q1440jobsvc", SERVICE_ALL_ACCESS); r = StartServiceW(s, 0, NULL) ? 0 : (int)GetLastError(); }
    SetEvent(OpenEventW(EVENT_ALL_ACCESS, FALSE, EV)); Sleep(4000); return r;
}
static void sv_work(int m) { if (m == 1) { char f[4000]; snprintf(f, sizeof f, "%ls.pid", sv_file); pid_file(f); Sleep(8000); } }
static DWORD read_pid(const WCHAR *f) { int i; unsigned long p = 0; for (i = 0; i < 120 && !p; i++) { FILE *h = _wfopen(f, L"rb"); if (h) { if (fscanf(h, "%lu", &p) != 1) p = 0; fclose(h); } if (!p) Sleep(50); } return p; }
static void about(HANDLE j, HANDLE m, DWORD pid)
{
    HANDLE s = pid ? OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid) : NULL; BOOL a = 9, b = 9; union { JOBOBJECT_BASIC_PROCESS_ID_LIST l; ULONG_PTR x[40]; } u; DWORD i, found = 0; JOBOBJECT_BASIC_ACCOUNTING_INFORMATION q;
    if (!s) { SAY(" the server was not found (%lu)", GetLastError()); return; }
    IsProcessInJob(s, j, &a); IsProcessInJob(s, NULL, &b); memset(&u, 0, sizeof u); QueryInformationJobObject(j, JobObjectBasicProcessIdList, &u, sizeof u, NULL); for (i = 0; i < u.l.NumberOfProcessIdsInList; i++) found |= u.l.ProcessIdList[i] == pid; QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &q, sizeof q, NULL);
    SAY(" in the member's job=%d in any job=%d in the list=%lu processes in the list=%lu total=%lu;", a, b, found, u.l.NumberOfProcessIdsInList, q.TotalProcesses); CloseHandle(j); fate("job closed: member", m, 1500); fate("server", s, 700); over(s);
}
static void grp_start(int arg)
{
    WCHAR me[MAX_PATH], f[MAX_PATH], c[4 * MAX_PATH]; char a[80]; HANDLE e = CreateEventW(NULL, FALSE, FALSE, EV), j, m; HKEY k; SC_HANDLE sm, sv; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH); everyone(g_dir);
    if (CASE("child")) { o_[0] = 0; path_in(f, L"kid.pid"); j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); snprintf(a, sizeof a, "j_kid"); { char b[4000]; snprintf(b, sizeof b, "j_kid \"%ls\"", f); m = prog(b, j, 0, NULL, NULL); } about(j, m, read_pid(f)); over(m); put_row(); }
    if (CASE("com_server")) { o_[0] = 0; path_in(f, L"com.pid"); _snwprintf(c, 4 * MAX_PATH, L"\"%ls\" j_server \"%ls\"", me, f); RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\" CLS L"\\LocalServer32", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); RegSetValueExW(k, NULL, 0, REG_SZ, (BYTE *)c, (DWORD)(2 * wcslen(c) + 2)); RegCloseKey(k);
        j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_client 0", j, 0, NULL, NULL); if (WaitForSingleObject(e, 9000)) SAY(" NOT READY"); about(j, m, read_pid(f)); over(m); put_row(); RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\" CLS); }
    if (CASE("service")) { o_[0] = 0; path_in(f, L"sv.txt"); _snwprintf(c, 4 * MAX_PATH, L"\"%ls\" svc q1440jobsvc \"%ls\" 1", me, f); wcscat(f, L".pid"); sm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS); sv = CreateServiceW(sm, L"q1440jobsvc", NULL, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, c, NULL, NULL, NULL, NULL, NULL); if (!sv) SAY(" no service %lu", GetLastError());
        j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); m = prog("j_client 1", j, 0, NULL, NULL); if (WaitForSingleObject(e, 9000)) SAY(" NOT READY"); about(j, m, read_pid(f)); over(m); put_row(); if (sv) { DeleteService(sv); CloseServiceHandle(sv); } CloseServiceHandle(sm); }
    if (CASE("Win32_Process.Create")) { WCHAR v[MAX_PATH]; FILE *o; STARTUPINFOW si; PROCESS_INFORMATION pi; o_[0] = 0; path_in(f, L"wmi.pid"); path_in(v, L"wmi.vbs"); o = _wfopen(v, L"wb"); fprintf(o, "r = GetObject(\"winmgmts:\").Get(\"Win32_Process\").Create(\"\"\"%ls\"\" j_pid \"\"%ls\"\"\", Null, Null, p)\r\nWScript.Sleep 5000\r\nWScript.Quit r", me, f); fclose(o);
        j = CreateJobObjectW(NULL, NULL); set_kill(j, 0x2000); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 4 * MAX_PATH, L"cscript.exe //nologo \"%ls\"", v); if (CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { AssignProcessToJobObject(j, pi.hProcess); ResumeThread(pi.hThread); about(j, pi.hProcess, read_pid(f)); over(pi.hProcess); } else SAY(" not started"); put_row(); }
}
static const Group groups340[] = { { "own", grp_own, 0, 0, 30000 }, { "exit", grp_exit, 0, 0, 40000 }, { "second", grp_second, 0, 0, 30000 }, { "start", grp_start, 0, 0, 46000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)guarded; (void)grp_time; (void)grp_result;
    if (sv_run(argc, argv)) return 0;
    if (argc > 1 && !strncmp(argv[1], "j_", 2)) {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); { HRESULT (WINAPI *w)(DWORD) = GET(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags"); if (w) w(0x20); }
        if (!strcmp(argv[1], "j_sleep")) { Sleep((DWORD)atoi(argv[2])); return 3; }
        if (!strcmp(argv[1], "j_holder")) return j_holder(atoi(argv[2]), strtoul(argv[3], NULL, 10));
        if (!strcmp(argv[1], "j_second")) return j_second(strtoul(argv[2], NULL, 10), atol(argv[3]), strtoul(argv[4], NULL, 10));
        if (!strcmp(argv[1], "j_server")) return j_server(argv[2]);
        if (!strcmp(argv[1], "j_client")) return j_client(atoi(argv[2]));
        if (!strcmp(argv[1], "j_pid")) { pid_file(argv[2]); Sleep(8000); return 0; }
        if (!strcmp(argv[1], "j_kid")) { char b[3 * MAX_PATH]; o_[0] = 0; snprintf(b, sizeof b, "j_pid \"%s\"", argv[2]); prog(b, NULL, 0, NULL, NULL); Sleep(8000); return 0; }
    }
    return frame_main(argc, argv, groups340, 4, "q1440job");
}
