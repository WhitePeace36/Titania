/* Several processes: exit codes, jobs and their last handle.
 *   codes    the exit code of a process, asked by one that did not create it: ended by itself, by a crash, by its creator, by a
 *            third process; the creator and everybody else read the same. Also with the other architecture between them
 *   top F    this process (nobody created it with CreateProcess) ends with 2Bh, a child that opened it writes the code to F
 *   update P the runtime runs as the file P, which goes away while it runs (an update): CreateProcess works on
 *   ends     JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: the holder of the only handle ends by exit, TerminateProcess, a crash, ended by
 *            another; its helper and the helper's own child end with it
 *   stays    ... and nobody else: no flag, flag taken back, a child that broke away, another handle left in this process (then:
 *            the last one ends them, by CloseHandle)
 *   late     the flag is set at the last moment and the members take their time to hear of it (test hook)
 *   others   ... nor what a system process starts on Windows: a service, a COM server, Win32_Process.Create of a member
 *   named    a named job in two processes is one job. Red until MULTI-4 (members and limits are each process's own), so it has
 *            no entry in run_tests.sh yet */
#define COBJMACROS
#include <windows.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static char self[MAX_PATH], other[MAX_PATH];   /* this program; the other architecture's ("": not built) */
static HANDLE start_ex(const char *exe, DWORD flags, HANDLE *thread, const char *fmt, ...)
{
    char cmd[1024];
    int n = snprintf(cmd, sizeof cmd, "\"%s\" ", exe);
    va_list ap; va_start(ap, fmt); vsnprintf(cmd + n, sizeof cmd - n, fmt, ap); va_end(ap);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, flags, NULL, NULL, &si, &pi)) { printf("FAIL CreateProcess %s: %lu\n", cmd, GetLastError()); fflush(stdout); fails++; return NULL; }
    if (thread) *thread = pi.hThread; else CloseHandle(pi.hThread);
    return pi.hProcess;
}
#define start(exe, ...) start_ex(exe, 0, NULL, __VA_ARGS__)
static HANDLE event(void) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; return CreateEventA(&sa, TRUE, FALSE, NULL); }
static unsigned val(HANDLE h) { return (unsigned)(UINT_PTR)h; }
static HANDLE hnd(const char *s) { return (HANDLE)(UINT_PTR)strtoul(s, NULL, 10); }
static DWORD ended(HANDLE p)   /* its exit code, once it has ended; 259: it runs */
{
    DWORD c = 0xDEAD;
    if (WaitForSingleObject(p, 5000) == WAIT_TIMEOUT) return STILL_ACTIVE;
    if (!GetExitCodeProcess(p, &c)) return 0xBAD0;
    return c;
}
static void crash(void) { SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS); *(volatile int *)16 = 1; }

/* ---- codes ---- */
static int target(HANDLE go, const char *how)
{
    WaitForSingleObject(go, 10000);
    if (*how == 'c') crash();
    if (*how == 't') TerminateProcess(GetCurrentProcess(), 0x1234567);
    if (*how == 'x') ExitProcess(0x2A);
    Sleep(10000);   /* 'w': somebody else ends it */
    return 9;
}
/* ends with the exit code it reads; kill: ends it itself */
static int watch(DWORD pid, HANDLE opened, const char *kill)
{
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | (*kill == 'k' ? PROCESS_TERMINATE : 0), FALSE, pid);
    if (!p) return 0xBAD1;
    SetEvent(opened);
    if (*kill == 'k' && !TerminateProcess(p, 0x4D)) return 0xBAD2;
    return (int)ended(p);
}
static void codes(const char *tn, const char *texe, const char *wexe)
{
    static const struct { const char *how, *what; DWORD code; } T[] = {
        { "x", "ExitProcess", 0x2A }, { "c", "a crash", 0xC0000005 }, { "t", "TerminateProcess of itself", 0x1234567 },
        { "w", "TerminateProcess by its creator", 0x55 }, { "w", "TerminateProcess by another process", 0x4D } };
    for (int i = 0; i < 5; i++) {
        HANDLE go = event(), o1 = event(), o2 = event();
        HANDLE t = start(texe, "target %u %s", val(go), T[i].how);
        if (!t) return;
        HANDLE w = start(wexe, "watch %lu %u n", GetProcessId(t), val(o1));
        HANDLE both[2] = { o1, w };
        CHECK(w && WaitForMultipleObjects(2, both, FALSE, 5000) == 0, "%s, %s: the other process did not open it", tn, T[i].what);
        HANDLE k = NULL;
        if (i == 3) CHECK(TerminateProcess(t, 0x55), "%s: %lu", tn, GetLastError());
        if (i == 4) k = start(wexe, "watch %lu %u k", GetProcessId(t), val(o2));
        SetEvent(i < 3 ? go : o2);
        DWORD c = ended(t), cw = ended(w), ck = k ? ended(k) : T[i].code;
        CHECK(c == T[i].code, "%s, %s: its creator reads %lx, not %lx", tn, T[i].what, c, T[i].code);
        CHECK(cw == T[i].code, "%s, %s: another process reads %lx, not %lx", tn, T[i].what, cw, T[i].code);
        CHECK(ck == T[i].code, "%s, %s: the one that ended it reads %lx, not %lx", tn, T[i].what, ck, T[i].code);
        CloseHandle(t); CloseHandle(w); if (k) CloseHandle(k);
        CloseHandle(go); CloseHandle(o1); CloseHandle(o2);
    }
}

/* ---- ends, stays ---- */
struct shared { DWORD pid[2]; DWORD job, assigned; volatile DWORD opened; };   /* the helper and the helper's child; the holder's handle; both are open */
static HANDLE map_h; static struct shared *sh;
static struct shared *view(HANDLE m) { return (struct shared *)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(struct shared)); }
static int helper(HANDLE map, HANDLE ready, int child)
{
    struct shared *s = view(map);
    s->pid[child] = GetCurrentProcessId();
    if (child) SetEvent(ready);
    else if (!start(self, "helper %u %u 1", val(map), val(ready))) return 1;
    Sleep(8000);
    return 3;
}
/* what: x exit, t TerminateProcess, c crash, w waits, h closes the job's handle; opts: k the flag, l the flag after the assignment, r taken back, s silent
 * breakaway (the helper's child is not in the job), N a named job, A assigned by the CreateProcess of a job member (this process is in),
 * M the job is the first process's, inherited */
static int holder(HANDLE map, HANDLE ready, HANDLE go, const char *what, const char *opts)
{
    struct shared *s = view(map);
    HANDLE job = strchr(opts, 'M') ? (HANDLE)(UINT_PTR)s->job : CreateJobObjectA(NULL, strchr(opts, 'N') ? "tt-jobs-1440-n" : NULL), th;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    if (strchr(opts, 'M')) SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);   /* (its helpers are no holders) */
    DWORD kill = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | (strchr(opts, 's') ? JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK : 0);
    li.BasicLimitInformation.LimitFlags = kill;
    if (strchr(opts, 'k') && !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) return 11;
    if (strchr(opts, 'A') && !AssignProcessToJobObject(job, GetCurrentProcess())) return 12;
    HANDLE p = start_ex(self, CREATE_SUSPENDED, &th, "helper %u %u 0", val(map), val(ready));
    if (!p) return 13;
    if (!strchr(opts, 'A') && !AssignProcessToJobObject(job, p)) return 14;
    ResumeThread(th);
    if (WaitForSingleObject(ready, 5000)) return 15;
    const int late = strchr(opts, 'l') && *what != 'w';   /* right before its end */
    if (strchr(opts, 'l') && !late && !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) return 16;
    const JOBOBJECT_EXTENDED_LIMIT_INFORMATION with = li;
    li.BasicLimitInformation.LimitFlags = 0;
    if (strchr(opts, 'r') && !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) return 17;
    s->job = val(job); s->assigned = 1;
    SetEvent(go);
    while (*what != 'w' && !s->opened) Sleep(1);
    if (late && !SetInformationJobObject(job, JobObjectExtendedLimitInformation, (void *)&with, sizeof with)) return 16;
    if (*what == 'x') ExitProcess(0x2A);
    if (*what == 'c') crash();
    if (*what == 't') TerminateProcess(GetCurrentProcess(), 0x2A);
    if (*what == 'h') CloseHandle(job);
    Sleep(8000);
    return 18;
}
enum { END_ALL = 1, KEEP_CHILD = 2, KEEP_ALL = 4, SECOND_HANDLE = 8, SECOND_NAMED = 16, GONE = 32, TAKE_BACK = 64, SET_HERE = 128, BASIC_HERE = 256, TAKE_BACK_LATE = 512, MADE_HERE = 1024 };
static void job_case(const char *name, const char *exe, const char *what, const char *opts, int want)
{
    HANDLE ready = event(), go = event(), m[2], job = NULL;
    memset(sh, 0, sizeof *sh);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    if (want & MADE_HERE) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        job = CreateJobObjectA(&sa, NULL); sh->job = val(job);
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li), "%s: %lu", name, GetLastError());
    }
    HANDLE h = start(exe, "holder %u %u %u %s %s", val(map_h), val(ready), val(go), what, opts);
    HANDLE w[2] = { go, h };
    if (!h || WaitForMultipleObjects(2, w, FALSE, 6000) != 0) { CHECK(0, "%s: the holder said %lx", name, h ? ended(h) : 0); return; }
    for (int i = 0; i < 2; i++) m[i] = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, sh->pid[i]);
    CHECK((m[0] && m[1]) || (want & GONE), "%s: OpenProcess: %lu", name, GetLastError());
    sh->opened = 1;
    if (want & SECOND_HANDLE) CHECK(DuplicateHandle(h, (HANDLE)(UINT_PTR)sh->job, GetCurrentProcess(), &job, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: %lu", name, GetLastError());
    if (want & SECOND_NAMED) CHECK((job = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, "tt-jobs-1440-n")) != NULL, "%s: %lu", name, GetLastError());
    if (want & (TAKE_BACK | SET_HERE)) {   /* by the second handle, while its creator runs */
        li.BasicLimitInformation.LimitFlags = want & SET_HERE ? JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0;
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li), "%s: %lu", name, GetLastError());
    }
    if (want & BASIC_HERE) {   /* it does not carry the flag, which stays */
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS; li.BasicLimitInformation.PriorityClass = NORMAL_PRIORITY_CLASS;
        CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &li, sizeof li.BasicLimitInformation), "%s: %lu", name, GetLastError());
    }
    if (*what == 'w') TerminateProcess(h, 5);
    CHECK(WaitForSingleObject(h, 5000) == 0, "%s: the holder runs on", name);
    DWORD c = ended(h), hc = *what == 'w' ? 5 : *what == 'c' ? 0xC0000005 : *what == 'h' ? 0 : 0x2A;
    CHECK(c == hc, "%s: the holder's exit code is %lx, not %lx", name, c, hc);
    if (want & TAKE_BACK_LATE) {
        li.BasicLimitInformation.LimitFlags = 0;
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li), "%s: %lu", name, GetLastError());
    }
    for (int i = 0; i < 2; i++) {
        const int lives = (want & (KEEP_ALL | SECOND_HANDLE | SECOND_NAMED | MADE_HERE)) || (i && (want & KEEP_CHILD));
        const DWORD r = m[i] ? WaitForSingleObject(m[i], lives ? 150 : 2000) : 0;
        CHECK(r == (lives ? WAIT_TIMEOUT : 0), "%s: the %s %s", name, i ? "helper's child" : "helper", lives ? "was ended" : "lives on");
        /* Windows 11 26100 (run 22, q1440.exit.*): a member that the last handle ended has 0, however the holder went */
        if (!lives && m[i]) CHECK(!(c = ended(m[i])), "%s: the exit code of the %s is %lx, not 0", name, i ? "helper's child" : "helper", c);
    }
    if (job) {   /* the last handle, by CloseHandle */
        CloseHandle(job);
        const int lives = want & (TAKE_BACK | TAKE_BACK_LATE);
        for (int i = 0; i < 2; i++)
            CHECK(WaitForSingleObject(m[i], lives ? 150 : 2000) == (lives ? WAIT_TIMEOUT : 0), "%s: the %s %s", name, i ? "helper's child" : "helper",
                  lives ? "was ended by the last CloseHandle" : "lives on after the last CloseHandle");
        for (int i = 0; i < 2 && !lives; i++) CHECK(!(c = ended(m[i])), "%s: the exit code of the %s is %lx, not 0", name, i ? "helper's child" : "helper", c);
    }
    for (int i = 0; i < 2; i++) if (m[i]) { TerminateProcess(m[i], 0); CloseHandle(m[i]); }
    CloseHandle(h); CloseHandle(ready); CloseHandle(go);
}

/* ---- others ---- */
static const char o_map[] = "Global\\tt-jobs-1440-o", o_svc[] = "ttjobs1440";
static const char *const o_name[3] = { "the service", "the COM server", "the program of Win32_Process.Create" };
static SERVICE_STATUS_HANDLE o_status;
static DWORD WINAPI o_ctl(DWORD c, DWORD t, void *d, void *x) { (void)c; (void)t; (void)d; (void)x; return 0; }
static void WINAPI o_main(DWORD n, char **a)
{
    (void)n; (void)a;
    SERVICE_STATUS st = { SERVICE_WIN32_OWN_PROCESS, SERVICE_RUNNING };
    o_status = RegisterServiceCtrlHandlerExA(o_svc, o_ctl, NULL);
    SetServiceStatus(o_status, &st);
    Sleep(8000);
}
static int outsider(int i)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, o_map);
    DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 3 * sizeof *pid);
    if (!pid) return 31;
    pid[i] = GetCurrentProcessId();
    SERVICE_TABLE_ENTRYA t[2] = { { (char *)o_svc, o_main }, { NULL, NULL } };
    if (!i) StartServiceCtrlDispatcherA(t); else Sleep(8000);
    return 0;
}
static int o_wmi(const char *cmd)
{
    IWbemLocator *loc; IWbemServices *svc; IWbemClassObject *cls, *in, *args, *res = NULL;
    if (CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) return 41;
    WCHAR w[MAX_PATH + 32]; MultiByteToWideChar(CP_ACP, 0, cmd, -1, w, MAX_PATH + 32);
    BSTR ns = SysAllocString(L"ROOT\\CIMV2"), cn = SysAllocString(L"Win32_Process"), mn = SysAllocString(L"Create");
    VARIANT v; V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(w);
    if (IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) return 42;
    if (IWbemServices_GetObject(svc, cn, 0, NULL, &cls, NULL) || IWbemClassObject_GetMethod(cls, mn, 0, &in, NULL)) return 43;
    if (IWbemClassObject_SpawnInstance(in, 0, &args) || IWbemClassObject_Put(args, L"CommandLine", 0, &v, 0)) return 44;
    return IWbemServices_ExecMethod(svc, cn, mn, 0, NULL, args, &res, NULL) ? 45 : 0;
}
/* a member of a job: of its creator's, or (own) of one it made itself */
static int starter(HANDLE ready, int own)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, o_map);
    volatile DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 3 * sizeof *pid);
    static const CLSID id = { 0x7a1b1440, 0x15ca, 0x4d3e, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    char cmd[MAX_PATH + 32]; void *u; HKEY k; int c;
    if (own) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        HANDLE job = CreateJobObjectA(NULL, NULL);
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) || !AssignProcessToJobObject(job, GetCurrentProcess())) return 32;
    } else {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        snprintf(cmd, sizeof cmd, "\"%s\" outsider 0", self);
        SC_HANDLE h = CreateServiceA(scm, o_svc, o_svc, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
        if (!StartServiceA(h, 0, NULL)) return 33;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!own) {   /* it never registers its class: the client gives up soon (TT_TEST_COM_LAUNCH_MS), the server runs on */
        snprintf(cmd, sizeof cmd, "\"%s\" outsider 1", self);
        if (RegCreateKeyA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{7A1B1440-15CA-4D3E-0102-030405060708}\\LocalServer32", &k) ||
            RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)cmd, (DWORD)strlen(cmd) + 1)) return 34;
        if (CoCreateInstance(&id, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &u) == S_OK) return 35;
    }
    snprintf(cmd, sizeof cmd, "\"%s\" outsider 2", self);
    if ((c = o_wmi(cmd))) return c;
    for (int i = 0; i < 1000 && !(pid[2] && (own || (pid[0] && pid[1]))); i++) Sleep(5);
    SetEvent(ready);
    Sleep(8000);
    return 36;
}
static void others(int own)
{
    const char *tn = own ? "a job of its own" : "the job of its creator";
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, o_map), ready = event(), th, job = NULL, p[3];
    DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    memset(pid, 0, 3 * sizeof *pid);   /* (the first part's programs may still have it open) */
    HANDLE s = start_ex(self, CREATE_SUSPENDED, &th, "starter %u %d", val(ready), own);
    if (!own) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        job = CreateJobObjectA(NULL, NULL);
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) && AssignProcessToJobObject(job, s), "%lu", GetLastError());
    }
    ResumeThread(th);
    HANDLE w[2] = { ready, s };
    if (WaitForMultipleObjects(2, w, FALSE, 8000) != 0) { CHECK(0, "%s: the starter said %lu", tn, ended(s)); return; }
    for (int i = own ? 2 : 0; i < 3; i++) {
        BOOL in = 2;
        p[i] = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid[i]);
        CHECK(p[i] && (own || (IsProcessInJob(p[i], job, &in) && !in)), "%s: %s (process %lu) is in the job", tn, o_name[i], pid[i]);
    }
    if (own) TerminateProcess(s, 0); else CloseHandle(job);
    CHECK(WaitForSingleObject(s, 2000) == 0, "%s: the member that started them lives on", tn);
    for (int i = own ? 2 : 0; i < 3; i++) {
        CHECK(WaitForSingleObject(p[i], 150) == WAIT_TIMEOUT, "%s: %s was ended", tn, o_name[i]);
        TerminateProcess(p[i], 0); CloseHandle(p[i]);
    }
    UnmapViewOfFile(pid); CloseHandle(m); CloseHandle(s); CloseHandle(ready);
}

/* ---- named ---- */
static int named_other(const char *name, HANDLE done)
{
    HANDLE job = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, name);
    if (!job) return 21;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a;
    if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &a, sizeof a, NULL)) return 22;
    if (a.ActiveProcesses != 1 || a.TotalProcesses != 1) return 0x100 + (int)a.ActiveProcesses;
    struct { DWORD n, k; ULONG_PTR pid[4]; } l;
    if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &l, sizeof l, NULL) || l.k != 1 || !l.pid[0]) return 23;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
    if (!QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li, NULL)) return 24;
    if (li.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_ACTIVE_PROCESS || li.BasicLimitInformation.ActiveProcessLimit != 7) return 25;
    BOOL in = FALSE;
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)l.pid[0]);
    if (!IsProcessInJob(p, job, &in) || !in) return 26;
    li.BasicLimitInformation.ActiveProcessLimit = 9;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) return 27;
    if (!TerminateJobObject(job, 0x61)) return 28;
    SetEvent(done);
    return 0x77;
}
static void named(const char *tn, const char *exe)
{
    HANDLE go = event(), done = event();
    HANDLE job = CreateJobObjectA(NULL, "tt-jobs-1440"), t = start(self, "target %u w", val(go));
    CHECK(job && AssignProcessToJobObject(job, t), "%lu", GetLastError());
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS; li.BasicLimitInformation.ActiveProcessLimit = 7;   /* (after the assignment) */
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li), "%lu", GetLastError());
    HANDLE o = start(exe, "named-other tt-jobs-1440 %u", val(done));
    DWORD c = ended(o);
    CHECK(c == 0x77, "%s: the other process stopped at %lx", tn, c);
    if (c == 0x77) {
        CHECK(WaitForSingleObject(t, 2000) == 0, "%s: TerminateJobObject of the other process ended nobody", tn);
        DWORD tc = 0; GetExitCodeProcess(t, &tc);
        CHECK(tc == 0x61, "%s: exit code %lx, not 61", tn, tc);
        CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li, NULL) && li.BasicLimitInformation.ActiveProcessLimit == 9,
              "%s: the limit the other process set reads %lu", tn, li.BasicLimitInformation.ActiveProcessLimit);
    }
    TerminateProcess(t, 0);
    WaitForSingleObject(t, 2000);
    CloseHandle(t); CloseHandle(o); CloseHandle(job); CloseHandle(go); CloseHandle(done);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    GetModuleFileNameA(NULL, self, sizeof self);
    if (!strcmp(mode, "target")) return target(hnd(argv[2]), argv[3]);
    if (!strcmp(mode, "watch")) return watch(strtoul(argv[2], NULL, 10), hnd(argv[3]), argv[4]);
    if (!strcmp(mode, "helper")) return helper(hnd(argv[2]), hnd(argv[3]), atoi(argv[4]));
    if (!strcmp(mode, "holder")) return holder(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]), argv[5], argv[6]);
    if (!strcmp(mode, "outsider")) return outsider(atoi(argv[2]));
    if (!strcmp(mode, "starter")) return starter(hnd(argv[2]), atoi(argv[3]));
    if (!strcmp(mode, "named-other")) return named_other(argv[2], hnd(argv[3]));
    if (!strcmp(mode, "watch-file")) {
        char line[32]; DWORD n;
        const int c = watch(strtoul(argv[2], NULL, 10), hnd(argv[3]), "n");
        HANDLE f = CreateFileA(argv[4], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, line, (DWORD)snprintf(line, sizeof line, "code %x\n", (unsigned)c), &n, NULL);
        return 0;
    }
    GetFullPathNameA(sizeof(void *) == 8 ? "..\\..\\build32\\tests\\test_jobs_1440.exe" : "..\\..\\build\\tests\\test_jobs_1440.exe", sizeof other, other, NULL);
    if (GetFileAttributesA(other) == INVALID_FILE_ATTRIBUTES) { other[0] = 0; printf("(the other architecture's program is not built: only this one's processes)\n"); }

    if (!strcmp(mode, "codes")) {
        codes("one architecture", self, self);
    } else if (!strcmp(mode, "codes-other")) {
        if (other[0]) codes("a process of the other architecture", other, self);
        if (other[0]) codes("asked by the other architecture", self, other);
    } else if (!strcmp(mode, "top")) {
        HANDLE o = event(), w = start(self, "watch-file %lu %u %s", GetCurrentProcessId(), val(o), argv[2]);
        HANDLE both[2] = { o, w };
        CHECK(w && WaitForMultipleObjects(2, both, FALSE, 5000) == 0, "not opened");
        printf(fails ? "" : "JOBS top ends\n"); fflush(stdout);
        ExitProcess(0x2B);
    } else if (!strcmp(mode, "update")) {
        char path[MAX_PATH], url[] = "Software\\Classes\\ttjobs1440"; HKEY k; DWORD n;
        snprintf(path, sizeof path, "Z:%s", argv[2]);
        for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
        HANDLE t = start(self, "target 0 x");
        CHECK(ended(t) == 0x2A, "before the update");
        CHECK(DeleteFileA(path), "%s: %lu", path, GetLastError());
        t = start(self, "target 0 x");
        CHECK(t && ended(t) == 0x2A, "the file is gone");
        HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);   /* the new version; it must not be the one that runs */
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, "new\n", 4, &n, NULL) && CloseHandle(f), "%lu", GetLastError());
        t = start(self, "target 0 x");
        CHECK(t && ended(t) == 0x2A, "another file is there");
        if (other[0]) CHECK((t = start(other, "target 0 x")) != NULL && ended(t) == 0x2A, "a program of the other architecture");
        /* a link handler: its entry on the host names the runtime (run_tests.sh looks) */
        CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, url, &k) && !RegSetValueExA(k, "URL Protocol", 0, REG_SZ, (BYTE *)"", 1), "the scheme's key");
        RegCloseKey(k);
        strcat(url, "\\shell\\open\\command");
        char cmd[MAX_PATH + 16]; snprintf(cmd, sizeof cmd, "\"%s\" \"%%1\"", self);
        CHECK(!RegCreateKeyA(HKEY_CURRENT_USER, url, &k) && !RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)cmd, (DWORD)strlen(cmd) + 1), "the scheme's command");
        RegCloseKey(k);
    } else {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        map_h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof *sh, NULL);
        sh = view(map_h);
        if (!strcmp(mode, "ends")) {
            job_case("ExitProcess", self, "x", "k", END_ALL);
            job_case("TerminateProcess", self, "t", "k", END_ALL);
            job_case("a crash", self, "c", "k", END_ALL);
            job_case("ended by another", self, "w", "k", END_ALL);
            job_case("the flag set last", self, "w", "l", END_ALL);
            job_case("the holder in its own job", self, "w", "kA", END_ALL);
            job_case("the holder in its own job, by ExitProcess", self, "x", "kA", END_ALL);
            job_case("the holder in its own job closes the handle", self, "h", "kA", END_ALL);
            job_case("a named job", self, "w", "kN", END_ALL);
            if (other[0]) job_case("a holder of the other architecture", other, "w", "k", END_ALL);
        } else if (!strcmp(mode, "stays")) {
            job_case("no flag", self, "w", "-", KEEP_ALL);
            job_case("the flag taken back", self, "w", "kr", KEEP_ALL);
            job_case("a child that broke away", self, "w", "ks", KEEP_CHILD);
            job_case("a duplicated handle", self, "w", "k", SECOND_HANDLE);
            job_case("a duplicated handle, the flag set last", self, "w", "l", SECOND_HANDLE);
            job_case("the flag taken back by a duplicated handle", self, "w", "k", SECOND_HANDLE | TAKE_BACK);
            job_case("the flag set by a duplicated handle", self, "w", "n", SECOND_HANDLE | SET_HERE);
            job_case("a basic limit set by a duplicated handle", self, "w", "k", SECOND_HANDLE | BASIC_HERE);
            job_case("the flag taken back when its creator has ended", self, "w", "k", SECOND_HANDLE | TAKE_BACK_LATE);
            job_case("the flag taken back by the creator, the members another holder's", self, "w", "M", MADE_HERE | TAKE_BACK);
            job_case("the name opened here", self, "w", "kN", SECOND_NAMED);
            job_case("the flag taken back by the opened name", self, "w", "kN", SECOND_NAMED | TAKE_BACK);
            if (other[0]) job_case("a duplicated handle of the other architecture", other, "w", "k", SECOND_HANDLE);
        } else if (!strcmp(mode, "late")) {
            job_case("the holder ends right after it set the flag", self, "t", "l", END_ALL);
            job_case("the holder is ended right after another one set the flag", self, "w", "n", SECOND_HANDLE | SET_HERE);
        } else if (!strcmp(mode, "others")) {
            others(0);
            others(1);
        } else if (!strcmp(mode, "named")) {
            named("this architecture", self);
            if (other[0]) named("the other architecture", other);
        } else { printf("which part?\n"); return 2; }
    }
    if (!fails) printf("JOBS %s OK\n", mode);
    return fails != 0;
}
