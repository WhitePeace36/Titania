/* Several processes: exit codes, jobs and their last handle.
 *   codes    the exit code of a process, asked by one that did not create it: ended by itself, by a crash, by its creator, by a
 *            third process; the creator and everybody else read the same. Also with the other architecture between them
 *   top F    this process (nobody created it with CreateProcess) ends with 2Bh, a child that opened it writes the code to F
 *   update P the runtime runs as the file P, which goes away while it runs (an update): CreateProcess works on
 *   ends     JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: the holder of the only handle ends by exit, TerminateProcess, a crash, ended by
 *            another; its helper and the helper's own child end with it
 *   stays    ... and nobody else: no flag, a child that broke away, another handle left in this process (then:
 *            the last one ends them, by CloseHandle)
 *   back     ... nor when the flag was taken back, by whom and when ever
 *   killed F a member that is killed from outside (the script: kill -9) while its creator holds the job; its id goes to F
 *   late     the flag is set at the last moment and the members take their time to hear of it (test hook)
 *   others   ... nor what a system process starts on Windows, or has a part in: a service, a COM server, Win32_Process.Create,
 *            an MSI custom action; ShellExecute "runas" and CreateProcessWithLogonW: o_in_job
 *   runas    ... the last two for a member that is not elevated
 *   creating a job ends while a member is inside CreateProcess, held there by TITANIA_TEST_JOB_JOIN_DELAY: the program it creates ends too
 *            and never ran. creating-other: the member is one of the other architecture
 *   joining  ... the new program gets into the job between the end of the job and that of the member (TITANIA_TEST_JOB_END_DELAY)
 *   finished ... and nobody else: a creator that ended, a program that broke away, one of a job that lives on
 *   member   QueryInformationJobObject(NULL): the job of the caller
 *   used     what the members of a job used: times, page faults, bytes read, memory
 *   named    a job that two processes hold, by its name, by inheritance or DuplicateHandle, is one job: members, limits, TerminateJobObject
 *   elsewhere what the second process does with it: puts itself and others in, associates a port; the creator closes first; KILL_ON_JOB_CLOSE
 *            taken back by one and set again by the other (Windows 11 26100: q1440.second.clears_the_flag.first_holder_sets_it_again)
 *            ... or by the creator for good: nobody ends. together: both close at once (hook). reused: a process number that means another program (hook)
 *   after    maker ends while second holds job/port (JBW-1/2/3, JOBS-2) + review regressions: SetInfo after maker exit, grandchild inheritance,
 *            IOJ-4 post-maker-exit, closed nested ancestor self-lifeline, nested JOB_LIST CreateProcess, close-race Query, Create/Open race
 *   lives    the last handle of a job is closed, a member runs: it is in the job, its children too, the limits count, no message comes (Windows 11
 *            26100: sweep448, RUN29-ANSWERS.md KB 2); the same for the creator as a member, and while another process has a handle */
#define COBJMACROS
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <msi.h>
#include <msiquery.h>
#include <wbemidl.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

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
static const char *const o_name[] = { "the service", "the COM server", "the program of Win32_Process.Create", "the program of runas",
                                      "the program of CreateProcessWithLogonW", "the program of an MSI custom action", "the program of a deferred one",
                                      "the program of a DLL action", "the program of a script action" };
enum { O_ALL = sizeof o_name / sizeof *o_name };
/* Win11 26100, q1440.start.*: the programs of runas and CreateProcessWithLogonW are in the job of an elevated caller, those of MSI custom
 * actions in nobody's. A caller that is not elevated, DLL and script actions are not recorded: in doubt nobody is ended */
static BOOL o_in_job(int i) { return (i == 3 || i == 4) && IsUserAnAdmin(); }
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
    DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, O_ALL * sizeof *pid);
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
static UINT o_sql(MSIHANDLE db, const char *q)
{
    MSIHANDLE v;
    UINT r = MsiDatabaseOpenViewA(db, q, &v);
    if (!r) { r = MsiViewExecute(v, 0); MsiCloseHandle(v); }
    return r;
}
/* a package that only runs four programs and waits for none: immediate (226), deferred without impersonation (3298), by a DLL (1: CaShell
 * of tests/msi_ca.c, ShellExecute) and by a VBScript (38) */
static UINT o_msi(void)
{
    static const char *const q[] = {
        "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
        "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{14401440-0355-4000-8000-144014401440}')",
        "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductVersion','1.0.0')",
        "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','Q1440 Jobs')",
        "INSERT INTO `Property` (`Property`,`Value`) VALUES ('Manufacturer','Q1440')",
        "INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductLanguage','1033')",
        "CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
        "INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('TARGETDIR','','SourceDir')",
        "CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        "CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        "CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
        "CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
        "CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
        "CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` LONGCHAR PRIMARY KEY `Action`)",
        "CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)",
        "CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)" };
    static const struct { const char *name; int at, type; const char *source, *target; } a[] = { { "CostInitialize", 800, 0 }, { "FileCost", 900, 0 }, { "CostFinalize", 1000, 0 }, { "InstallValidate", 1400, 0 },
        { "InstallInitialize", 1500, 0 }, { "Run5", 2000, 226, "TARGETDIR", "\"%s\" outsider 5" }, { "Run6", 2001, 3298, "TARGETDIR", "\"%s\" outsider 6" },
        { "Run7", 2002, 1, "CA", "CaShell" }, { "Run8", 2003, 38, "", "CreateObject(\"WScript.Shell\").Run \"\"\"%s\"\" outsider 8\", 0, False" }, { "InstallFinalize", 6600, 0 } };
    char dir[MAX_PATH], f[MAX_PATH], t[MAX_PATH + 100], x[MAX_PATH + 300];
    MSIHANDLE db, si, v, rec;
    GetTempPathA(sizeof dir, dir);
    snprintf(f, sizeof f, "%.200s\\tt-jobs-1440.msi", dir);
    UINT r = MsiOpenDatabaseA(f, MSIDBOPEN_CREATE, &db);
    if (r) return r;
    for (int i = 0; !r && i < (int)(sizeof q / sizeof *q); i++) r = o_sql(db, q[i]);
    for (int i = 0; !r && i < (int)(sizeof a / sizeof *a); i++) {
        snprintf(x, sizeof x, "INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('%s',%d)", a[i].name, a[i].at);
        r = o_sql(db, x);
        if (r || !a[i].type) continue;
        snprintf(t, sizeof t, a[i].target, self);
        snprintf(x, sizeof x, "INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) VALUES ('%s',%d,'%s','%s')", a[i].name, a[i].type, a[i].source, t);
        r = o_sql(db, x);
    }
    if (r) return r;
    rec = MsiCreateRecord(1);
    snprintf(x, sizeof x, "%.*smsi_ca%d.dll", (int)(strrchr(self, '\\') + 1 - self), self, (int)sizeof(void *) * 8);
    if ((r = MsiRecordSetStreamA(rec, 1, x)) || (r = MsiDatabaseOpenViewA(db, "INSERT INTO `Binary` (`Name`,`Data`) VALUES ('CA',?)", &v))) return r;
    r = MsiViewExecute(v, rec); MsiCloseHandle(v); MsiCloseHandle(rec);
    if (!r) r = MsiGetSummaryInformationA(db, NULL, 9, &si);
    if (r) return r;
    MsiSummaryInfoSetPropertyA(si, 2, VT_LPSTR, 0, NULL, "Installation Database");
    MsiSummaryInfoSetPropertyA(si, 7, VT_LPSTR, 0, NULL, sizeof(void *) == 8 ? "x64;1033" : "Intel;1033");
    MsiSummaryInfoSetPropertyA(si, 9, VT_LPSTR, 0, NULL, "{14401440-0355-4000-8000-144014401441}");
    MsiSummaryInfoSetPropertyA(si, 14, VT_I4, 500, NULL, NULL);
    MsiSummaryInfoSetPropertyA(si, 15, VT_I4, 2, NULL, NULL);
    MsiSummaryInfoPersist(si); MsiCloseHandle(si);
    r = MsiDatabaseCommit(db); MsiCloseHandle(db);
    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    snprintf(x, sizeof x, "REBOOT=ReallySuppress JOBSEXE=\"%s\"", self);
    if (!r) r = MsiInstallProductA(f, x);
    DeleteFileA(f);
    return r;
}
static void o_cleanup(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (scm) {
        SC_HANDLE h = OpenServiceA(scm, o_svc, DELETE | SERVICE_STOP);
        if (h) {
            SERVICE_STATUS ss;
            ControlService(h, SERVICE_CONTROL_STOP, &ss);
            DeleteService(h);
            CloseServiceHandle(h);
        }
        CloseServiceHandle(scm);
    }
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{7A1B1440-15CA-4D3E-0102-030405060708}\\LocalServer32");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{7A1B1440-15CA-4D3E-0102-030405060708}");
}
/* a member of a job: of its creator's, or (own) of one it made itself; it starts the programs from first to before end */
static int starter(HANDLE ready, int own, int first, int end)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, o_map);
    volatile DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, O_ALL * sizeof *pid);
    static const CLSID id = { 0x7a1b1440, 0x15ca, 0x4d3e, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    char cmd[MAX_PATH + 32]; void *u; HKEY k; int c;
    if (own) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        HANDLE job = CreateJobObjectA(NULL, NULL);
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) || !AssignProcessToJobObject(job, GetCurrentProcess())) return 32;
    } else if (!first) {
        SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        snprintf(cmd, sizeof cmd, "\"%s\" outsider 0", self);
        SC_HANDLE h = CreateServiceA(scm, o_svc, o_svc, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
        BOOL started = h && StartServiceA(h, 0, NULL);
        if (h) CloseServiceHandle(h);
        if (scm) CloseServiceHandle(scm);
        if (!started) return 33;
    }
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!first) {   /* it never registers its class: the client gives up soon (TT_TEST_COM_LAUNCH_MS), the server runs on */
        snprintf(cmd, sizeof cmd, "\"%s\" outsider 1", self);
        if (RegCreateKeyA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{7A1B1440-15CA-4D3E-0102-030405060708}\\LocalServer32", &k)) return 34;
        LONG sr = RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)cmd, (DWORD)strlen(cmd) + 1);
        RegCloseKey(k);
        if (sr) return 34;
        if (CoCreateInstance(&id, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &u) == S_OK) return 35;
    }
    snprintf(cmd, sizeof cmd, "\"%s\" outsider 2", self);
    if (first <= 2 && (c = o_wmi(cmd))) return c;
    SHELLEXECUTEINFOA se = { sizeof se };
    se.fMask = SEE_MASK_FLAG_NO_UI; se.lpVerb = "runas"; se.lpFile = self; se.lpParameters = "outsider 3"; se.nShow = SW_HIDE;
    if (!ShellExecuteExA(&se)) return 37;
    WCHAR user[256], line[MAX_PATH + 32]; DWORD n = 256;
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    swprintf(line, MAX_PATH + 32, L"\"%hs\" outsider 4", self);
    if (!GetUserNameW(user, &n) || !CreateProcessWithLogonW(user, L".", L"", LOGON_NETCREDENTIALS_ONLY, NULL, line, 0, NULL, NULL, &si, &pi)) return 38;
    if (end > 5 && o_msi()) return 39;
    for (int i = first; i < end; i++) for (int k = 0; k < 1000 && !pid[i]; k++) Sleep(5);
    SetEvent(ready);
    Sleep(8000);
    return 36;
}
static void others(int own, int first, int end)
{
    const char *tn = own ? "a job of its own" : "the job of its creator";
    if (!first) o_cleanup();
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, o_map), ready = event(), th, job = NULL, p[O_ALL];
    DWORD *pid = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    memset(pid, 0, O_ALL * sizeof *pid);   /* (the first part's programs may still have it open) */
    HANDLE s = start_ex(self, CREATE_SUSPENDED, &th, "starter %u %d %d %d", val(ready), own, first, end);
    if (!own) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        job = CreateJobObjectA(NULL, NULL);
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) && AssignProcessToJobObject(job, s), "%lu", GetLastError());
    }
    ResumeThread(th);
    HANDLE w[2] = { ready, s };
    if (WaitForMultipleObjects(2, w, FALSE, 8000) != 0) {
        CHECK(0, "%s: the starter said %lu", tn, ended(s));
        TerminateProcess(s, 0);
        if (job) CloseHandle(job);
        CloseHandle(th); UnmapViewOfFile(pid); CloseHandle(m); CloseHandle(s); CloseHandle(ready);
        if (!first) o_cleanup();
        return;
    }
    for (int i = first; i < end; i++) {
        BOOL in = 2;
        p[i] = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid[i]);
        CHECK(p[i] && (own || (IsProcessInJob(p[i], job, &in) && in == o_in_job(i))), "%s: %s (process %lu): in the job %d, not %d", tn, o_name[i], pid[i], in, o_in_job(i));
    }
    if (own) TerminateProcess(s, 0); else CloseHandle(job);
    CHECK(WaitForSingleObject(s, 2000) == 0, "%s: the member that started them lives on", tn);
    for (int i = first; i < end; i++) {
        if (o_in_job(i)) {
            DWORD c = STILL_ACTIVE;
            CHECK(WaitForSingleObject(p[i], 2000) == 0 && GetExitCodeProcess(p[i], &c) && c == 0, "%s: %s was not ended with exit code 0: %lx", tn, o_name[i], c);
        } else CHECK(WaitForSingleObject(p[i], 150) == WAIT_TIMEOUT, "%s: %s was ended", tn, o_name[i]);
        TerminateProcess(p[i], 0);
        if (!i) WaitForSingleObject(p[i], 2000);
        CloseHandle(p[i]);
    }
    CloseHandle(th); UnmapViewOfFile(pid); CloseHandle(m); CloseHandle(s); CloseHandle(ready);
    if (!first) o_cleanup();
}

/* ---- creating, joining, finished ---- */
static int orphan(HANDLE map) { InterlockedIncrement((LONG *)&view(map)->assigned); Sleep(8000); return 4; }   /* the program that is being created */
static DWORD WINAPI end_own_job(void *how)   /* a second thread, while the first one is in CreateProcess */
{
    HANDLE job = *(HANDLE *)how;
    while (!sh->opened) Sleep(1);
    if (*((HANDLE *)how + 1)) TerminateJobObject(job, 0x61); else CloseHandle(job);
    return 0;
}
/* a program that starts another one. how: t, c: its creator has put it into a job, h: into its own, l: only the new program
 * (PROC_THREAD_ATTRIBUTE_JOB_LIST), T, C: into its own, which it ends itself meanwhile */
static int maker(HANDLE map, char how)
{
    char cmd[MAX_PATH + 32], buf[256]; SIZE_T n = sizeof buf;
    STARTUPINFOEXA si = { { sizeof si } }; PROCESS_INFORMATION pi;
    HANDLE job[2] = { NULL, how == 'T' ? map : NULL };
    sh = view(map);
    if (how != 't' && how != 'c') {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = how == 'T' ? 0 : JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        job[0] = CreateJobObjectA(NULL, NULL);
        if (!SetInformationJobObject(job[0], JobObjectExtendedLimitInformation, &li, sizeof li)) return 51;
        if (how != 'l' && !AssignProcessToJobObject(job[0], GetCurrentProcess())) return 52;
        if (how == 'T' || how == 'C') CreateThread(NULL, 0, end_own_job, job, 0, NULL);
    }
    if (how == 'l') {
        si.lpAttributeList = (void *)buf;
        if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &n) ||
            !UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, job, sizeof *job, NULL, NULL)) return 53;
    }
    snprintf(cmd, sizeof cmd, "\"%s\" orphan %u", self, val(map));
    CreateProcessA(NULL, cmd, NULL, NULL, TRUE, how == 'l' ? EXTENDED_STARTUPINFO_PRESENT : 0, NULL, NULL, &si.StartupInfo, &pi);
    sh->job = 1;   /* CreateProcess has returned */
    Sleep(8000);
    return 54;
}
static DWORD child_of(DWORD pid)
{
    for (int i = 0; i < 5000; i++, Sleep(1)) {
        PROCESSENTRY32 e = { sizeof e }; HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); DWORD c = 0;
        for (BOOL ok = Process32First(s, &e); ok && !c; ok = Process32Next(s, &e)) if (e.th32ParentProcessID == pid) c = e.th32ProcessID;
        CloseHandle(s);
        if (c) return c;
    }
    return 0;
}
static DWORD message(HANDLE port, DWORD ms) { DWORD m = 0; ULONG_PTR k; OVERLAPPED *o; return GetQueuedCompletionStatus(port, &m, &k, &o, ms) ? m : 0; }
/* late: ms the job's end is later than the look at the new program, so that it falls into the time CreateProcess takes to put it into the job */
static void creating(const char *name, const char *exe, char how, DWORD late)
{
    HANDLE th, job = NULL, port = NULL, p = start_ex(exe, CREATE_SUSPENDED, &th, "maker %u %c", val(map_h), how);
    const DWORD want = how == 't' ? 0x61 : 0;
    memset(sh, 0, sizeof *sh);
    if (!p) return;
    if (how == 't' || how == 'c') {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 }; JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = { NULL, NULL };
        li.BasicLimitInformation.LimitFlags = how == 'c' ? JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0;
        a.CompletionPort = port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        job = CreateJobObjectA(NULL, NULL);
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) &&
              SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a) && AssignProcessToJobObject(job, p), "%s: %lu", name, GetLastError());
    }
    ResumeThread(th);
    const DWORD pid = child_of(GetProcessId(p));
    HANDLE c = pid ? OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : NULL;
    CHECK(c, "%s: no new program", name);
    Sleep(late);
    CHECK(!sh->job, "%s: CreateProcess was too fast: this tests nothing", name);
    if (how == 't') CHECK(TerminateJobObject(job, 0x61), "%s: %lu", name, GetLastError());
    if (how == 'c') CloseHandle(job);
    if (how == 'h' || how == 'l') TerminateProcess(p, 5);   /* the last handle of the job goes with it */
    if (how == 'T' || how == 'C') sh->opened = 1;
    DWORD got = 0xDEAD;
    CHECK(!WaitForSingleObject(p, 2000), "%s: the member lives on", name);
    CHECK(!WaitForSingleObject(c, 2000), "%s: the program it was creating lives on", name);
    CHECK(!sh->assigned, "%s: the program it was creating ran", name);
    CHECK(GetExitCodeProcess(c, &got) && (got == want || late || how == 'T'), "%s: its exit code is %lx, not %lx", name, got, want);
    if (how == 't') {   /* one member came, none is left */
        const DWORD m1 = message(port, 1000), m2 = message(port, 1000), m3 = message(port, 50);
        CHECK(m1 == JOB_OBJECT_MSG_NEW_PROCESS && m2 == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO && !m3, "%s: messages %lu %lu %lu", name, m1, m2, m3);
        CloseHandle(job);
    }
    TerminateProcess(c, 0); TerminateProcess(p, 0);
    CloseHandle(c); CloseHandle(p); CloseHandle(th); if (port) CloseHandle(port);
}
/* starts four programs and ends at once: one like itself, one suspended, one that breaks away, one of the other architecture */
static int leaver(HANDLE map)
{
    DWORD *pid = view(map)->pid; HANDLE p[4], th;
    p[0] = start(self, "orphan %u", val(map));
    p[1] = start_ex(self, CREATE_SUSPENDED, &th, "orphan %u", val(map));
    p[2] = start_ex(self, CREATE_BREAKAWAY_FROM_JOB, NULL, "orphan %u", val(map));
    p[3] = start(other[0] ? other : self, "orphan %u", val(map));
    for (int i = 0; i < 4; i++) pid[i < 2 ? i : i + 3] = GetProcessId(p[i]);
    return fails;
}
static void finished(void)
{
    static const char *const what[] = { "its program", "its suspended program", "the program that broke away", "its program of the other architecture" };
    struct { struct shared s; DWORD more[2]; } *m = (void *)sh;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    HANDLE th, p[4], job = CreateJobObjectA(NULL, NULL), l = start_ex(self, CREATE_SUSPENDED, &th, "leaver %u", val(map_h));
    memset(m, 0, sizeof *m);
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) && AssignProcessToJobObject(job, l), "%lu", GetLastError());
    ResumeThread(th);
    CHECK(!ended(l), "the creator said %lx", ended(l));
    for (int i = 0; i < 4; i++) {
        BOOL in = 2;
        p[i] = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, i < 2 ? sh->pid[i] : m->more[i - 2]);
        CHECK(p[i] && WaitForSingleObject(p[i], i ? 0 : 200) == WAIT_TIMEOUT, "%s ended with its creator", what[i]);
        CHECK(IsProcessInJob(p[i], job, &in) && in == (i != 2), "%s: in the job %d", what[i], in);
    }
    for (int i = 0; i < 2000 && sh->assigned < 3; i++) Sleep(1);
    CHECK(sh->assigned == 3, "%lu of 3 programs ran", sh->assigned);
    CHECK(TerminateJobObject(job, 0x61), "%lu", GetLastError());
    for (int i = 0; i < 4; i++) {
        CHECK(WaitForSingleObject(p[i], i == 2 ? 150 : 2000) == (i == 2 ? WAIT_TIMEOUT : 0), "%s %s the job", what[i], i == 2 ? "ended with" : "lives on after");
        TerminateProcess(p[i], 0); CloseHandle(p[i]);
    }
    CloseHandle(job);
}

/* ---- member, used ---- */
/* asks for its own job: its creator's, then one of its own inside that */
static int asker(DWORD flags, DWORD active, DWORD creator)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li; JOBOBJECT_BASIC_LIMIT_INFORMATION b; JOBOBJECT_BASIC_UI_RESTRICTIONS ui; DWORD n = 0;
    struct { DWORD n, k; ULONG_PTR pid[8]; } l;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a;
#define ASK(cls, v) (memset(&v, 0xCC, sizeof v), QueryInformationJobObject(NULL, cls, &v, sizeof v, &n))
    if (!ASK(JobObjectExtendedLimitInformation, li) || n != sizeof li || li.BasicLimitInformation.LimitFlags != flags ||
        li.BasicLimitInformation.ActiveProcessLimit != active || li.ProcessMemoryLimit != (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY ? 0x40000000u : 0)) return 61;
    if (!ASK(JobObjectBasicLimitInformation, b) || b.ActiveProcessLimit != active) return 62;
    if (!ASK(JobObjectBasicProcessIdList, l) || l.n != 2 || l.k != 2) return 63;
    if (l.pid[0] + l.pid[1] != (ULONG_PTR)GetCurrentProcessId() + creator || (l.pid[0] != creator && l.pid[1] != creator)) return 64;
    if (!ASK(JobObjectBasicAccountingInformation, a) || a.TotalProcesses != 2 || a.ActiveProcesses != 2) return 65;
    if (!ASK(JobObjectBasicUIRestrictions, ui) || ui.UIRestrictionsClass != JOB_OBJECT_UILIMIT_EXITWINDOWS) return 66;
    HANDLE job = CreateJobObjectA(NULL, NULL);
    memset(&li, 0, sizeof li);
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) || !AssignProcessToJobObject(job, GetCurrentProcess())) return 67;
    if (!ASK(JobObjectExtendedLimitInformation, li) || li.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_BREAKAWAY_OK) return 68;
    if (!ASK(JobObjectBasicProcessIdList, l) || l.k != 1 || l.pid[0] != GetCurrentProcessId()) return 69;
    return 60;
}
static void member(const char *tn, const char *exe, DWORD flags)
{
    HANDLE go = event(), th[2], p[2], job = CreateJobObjectA(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 }; JOBOBJECT_BASIC_UI_RESTRICTIONS ui = { JOB_OBJECT_UILIMIT_EXITWINDOWS };
    li.BasicLimitInformation.LimitFlags = flags; li.BasicLimitInformation.ActiveProcessLimit = 7; li.ProcessMemoryLimit = 0x40000000;
    const DWORD active = flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS ? 7 : 0;
    p[0] = start_ex(self, CREATE_SUSPENDED, &th[0], "target %u w", val(go));
    p[1] = start_ex(exe, CREATE_SUSPENDED, &th[1], "asker %lu %lu %lu", flags, active, GetProcessId(p[0]));
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) && SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui) &&
          AssignProcessToJobObject(job, p[0]) && AssignProcessToJobObject(job, p[1]), "%s: %lu", tn, GetLastError());
    ResumeThread(th[1]);
    const DWORD c = ended(p[1]);
    CHECK(c == 60, "%s, flags %lx: the member stopped at %lu", tn, flags, c);
    TerminateJobObject(job, 0);
    for (int i = 0; i < 2; i++) { CloseHandle(p[i]); CloseHandle(th[i]); }
    CloseHandle(job); CloseHandle(go);
}
/* NCJ-1: PRESERVE_JOB_TIME with JOB_TIME takes the new time over the old one. Windows 11 26100, x64 and x86: sweep460 q1440.jobtime.after_4.*, after_44.* */
static void job_time(void)
{
    static const LONGLONG t[] = { 200000000, -1, 1, 0 };
    for (int first = 0x4; first <= 0x44; first += 0x40) for (int i = 0; i < 4; i++) {
        HANDLE job = CreateJobObjectA(NULL, NULL); JOBOBJECT_BASIC_LIMIT_INFORMATION b = { 0 }; const LONGLONG want = t[i] ? t[i] : 700000000;
        b.LimitFlags = first; b.PerJobUserTimeLimit.QuadPart = 700000000;
        CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &b, sizeof b), "%x: %lu", first, GetLastError());
        b.LimitFlags = 0x44; b.PerJobUserTimeLimit.QuadPart = t[i]; SetLastError(0);
        const BOOL r = SetInformationJobObject(job, JobObjectBasicLimitInformation, &b, sizeof b);
        CHECK(r == !!t[i] && GetLastError() == (t[i] ? 0u : 87u), "44h with %lld after %x: %d, %lu", t[i], first, r, GetLastError());
        for (int k = 0; k < 2; k++) {   /* then 40h alone: it stays */
            CHECK(QueryInformationJobObject(job, JobObjectBasicLimitInformation, &b, sizeof b, NULL) && b.LimitFlags == 4 && b.PerJobUserTimeLimit.QuadPart == want,
                  "%lld after %x, %d: flags %lx, time %lld", t[i], first, k, b.LimitFlags, b.PerJobUserTimeLimit.QuadPart);
            b.LimitFlags = 0x40; b.PerJobUserTimeLimit.QuadPart = 5;
            CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &b, sizeof b), "40h: %lu", GetLastError());
        }
        CloseHandle(job);
    }
}
enum { U_MS = 150, U_MEM = 20 << 20, U_READ = 1 << 20 };
static ULONGLONG cpu(void) { FILETIME c, e, k, u; GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u); return u.dwLowDateTime | (ULONGLONG)u.dwHighDateTime << 32; }
static int user(HANDLE done, HANDLE go, int deep)   /* deep: its own child does it */
{
    if (deep) { HANDLE c = start(self, "user %u %u 0", val(done), val(go)); return c ? (int)ended(c) : 71; }
    static char buf[65536]; volatile unsigned x = 0; DWORD n; LARGE_INTEGER zero = { { 0, 0 } };
    char *m = VirtualAlloc(NULL, U_MEM, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HANDLE f = CreateFileA(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    for (int i = 0; i < U_MEM; i += 4096) m[i] = 1;
    for (DWORD got = 0; got < U_READ; got += n) if (!ReadFile(f, buf, sizeof buf, &n, NULL)) return 72; else if (!n) SetFilePointerEx(f, zero, NULL, FILE_BEGIN);
    while (cpu() < U_MS * 10000ull) for (int i = 0; i < 100000; i++) x += i;
    SetEvent(done);
    WaitForSingleObject(go, 8000);
    return 0;
}
static void used(const char *tn, const char *exe, int deep)
{
    HANDLE done = event(), go = event(), th, job = CreateJobObjectA(NULL, NULL), p = start_ex(exe, CREATE_SUSPENDED, &th, "user %u %u %d", val(done), val(go), deep);
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION a[2]; JOBOBJECT_EXTENDED_LIMIT_INFORMATION li[2];
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION b;
    CHECK(AssignProcessToJobObject(job, p), "%lu", GetLastError());
    ResumeThread(th);
    CHECK(!WaitForSingleObject(done, 6000), "%s: not done", tn);
    for (int i = 0; i < 2; i++) {   /* it runs; it has ended */
        const char *when = i ? "ended" : "running";
        if (i) { SetEvent(go); CHECK(!ended(p), "%s: exit code %lx", tn, ended(p)); }
        CHECK(QueryInformationJobObject(job, JobObjectBasicAndIoAccountingInformation, &a[i], sizeof a[i], NULL) && QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &li[i], sizeof li[i], NULL), "%lu", GetLastError());
        CHECK(a[i].BasicInfo.TotalProcesses == 1u + deep && a[i].BasicInfo.ActiveProcesses == (i ? 0 : 1u + deep), "%s, %s: processes %lu, %lu", tn, when, a[i].BasicInfo.TotalProcesses, a[i].BasicInfo.ActiveProcesses);
        CHECK(a[i].BasicInfo.TotalUserTime.QuadPart >= (U_MS - 20) * 10000 && a[i].BasicInfo.TotalUserTime.QuadPart < 60000000, "%s, %s: user time %lld", tn, when, a[i].BasicInfo.TotalUserTime.QuadPart);
        CHECK(a[i].BasicInfo.ThisPeriodTotalUserTime.QuadPart == a[i].BasicInfo.TotalUserTime.QuadPart, "%s, %s: this period %lld", tn, when, a[i].BasicInfo.ThisPeriodTotalUserTime.QuadPart);
        CHECK(a[i].BasicInfo.TotalKernelTime.QuadPart > 0, "%s, %s: kernel time", tn, when);
        CHECK(a[i].BasicInfo.TotalPageFaultCount > 100, "%s, %s: page faults %lu", tn, when, a[i].BasicInfo.TotalPageFaultCount);
        CHECK(a[i].IoInfo.ReadTransferCount >= U_READ && a[i].IoInfo.ReadOperationCount >= U_READ / 65536, "%s, %s: read %llu in %llu", tn, when, a[i].IoInfo.ReadTransferCount, a[i].IoInfo.ReadOperationCount);
        CHECK(li[i].PeakProcessMemoryUsed >= U_MEM && li[i].PeakJobMemoryUsed >= li[i].PeakProcessMemoryUsed, "%s, %s: peaks %llu, %llu", tn, when, (ULONGLONG)li[i].PeakProcessMemoryUsed, (ULONGLONG)li[i].PeakJobMemoryUsed);
    }
    CHECK(a[1].BasicInfo.TotalUserTime.QuadPart >= a[0].BasicInfo.TotalUserTime.QuadPart && a[1].BasicInfo.TotalKernelTime.QuadPart >= a[0].BasicInfo.TotalKernelTime.QuadPart &&
          a[1].BasicInfo.TotalPageFaultCount >= a[0].BasicInfo.TotalPageFaultCount && a[1].IoInfo.ReadTransferCount >= a[0].IoInfo.ReadTransferCount &&
          li[1].PeakJobMemoryUsed >= li[0].PeakJobMemoryUsed, "%s: less than before after its end", tn);
    /* a new limit for the job's time begins a new period */
    memset(&li[0], 0, sizeof li[0]);
    li[0].BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_JOB_TIME; li[0].BasicLimitInformation.PerJobUserTimeLimit.QuadPart = 1000000000;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li[0], sizeof li[0]) && QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &b, sizeof b, NULL) &&
          !b.ThisPeriodTotalUserTime.QuadPart && b.TotalUserTime.QuadPart == a[1].BasicInfo.TotalUserTime.QuadPart, "%s: a new period: %lld of %lld", tn, b.ThisPeriodTotalUserTime.QuadPart, b.TotalUserTime.QuadPart);
    CloseHandle(p); CloseHandle(th); CloseHandle(job); CloseHandle(done); CloseHandle(go);
}

/* ---- named ---- */
static int named_other(const char *name, HANDLE done, HANDLE map, HANDLE ready)
{
    if (*name == '=' && WaitForSingleObject(ready, 5000)) return 20;
    HANDLE job = *name == '=' ? (HANDLE)(UINT_PTR)view(map)->job : OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, name);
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
static void named(const char *tn, const char *exe, char how)   /* how: n by its name, i inherited, d duplicated */
{
    HANDLE go = event(), done = event(), ready = event(), dup = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, how == 'i' };
    HANDLE job = CreateJobObjectA(&sa, how == 'n' ? "tt-jobs-1440" : NULL), t = start(self, "target %u w", val(go));
    CHECK(job && AssignProcessToJobObject(job, t), "%lu", GetLastError());
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS; li.BasicLimitInformation.ActiveProcessLimit = 7;   /* (after the assignment) */
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li), "%lu", GetLastError());
    HANDLE o = start(exe, "named-other %s %u %u %u", how == 'n' ? "tt-jobs-1440" : "=", val(done), val(map_h), val(ready));
    if (how == 'd') CHECK(DuplicateHandle(GetCurrentProcess(), job, o, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: %lu", tn, GetLastError());
    HANDLE back = NULL;   /* and from there to here again */
    if (how == 'd') CHECK(DuplicateHandle(o, dup, GetCurrentProcess(), &back, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: %lu", tn, GetLastError());
    sh->job = val(how == 'd' ? dup : job);
    SetEvent(ready);
    DWORD c = ended(o);
    CHECK(c == 0x77, "%s: the other process stopped at %lx", tn, c);
    if (c == 0x77) {
        CHECK(WaitForSingleObject(t, 2000) == 0, "%s: TerminateJobObject of the other process ended nobody", tn);
        DWORD tc = 0; GetExitCodeProcess(t, &tc);
        CHECK(tc == 0x61, "%s: exit code %lx, not 61", tn, tc);
        CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li, NULL) && li.BasicLimitInformation.ActiveProcessLimit == 9,
              "%s: the limit the other process set reads %lu", tn, li.BasicLimitInformation.ActiveProcessLimit);
        if (back) CHECK(QueryInformationJobObject(back, JobObjectExtendedLimitInformation, &li, sizeof li, NULL) && li.BasicLimitInformation.ActiveProcessLimit == 9,
                        "%s: by the handle that came back %lu", tn, li.BasicLimitInformation.ActiveProcessLimit);
    }
    TerminateProcess(t, 0);
    WaitForSingleObject(t, 2000);
    CloseHandle(t); CloseHandle(o); CloseHandle(job); CloseHandle(go); CloseHandle(done); CloseHandle(ready); if (back) CloseHandle(back);
}

/* ---- elsewhere ---- */
static BOOL kill_flag(HANDLE job, BOOL on)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    li.BasicLimitInformation.LimitFlags = on ? JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0;
    return SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li);
}
static DWORD active(HANDLE job) { JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a; return QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &a, sizeof a, NULL) ? a.ActiveProcesses : 99; }
static HANDLE sleeper(void) { return start(self, "target %u x", sh->opened); }
static int second(HANDLE map, HANDLE job, HANDLE ready, HANDLE go, char what)
{
    sh = view(map);
    if (what == 'c' && !(job = OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, "tt-jobs-1440-c"))) return 30;
    if (what == 'j') {   /* puts itself in, and with it what it creates; then a program that is there already */
        BOOL in = FALSE;
        if (!AssignProcessToJobObject(job, GetCurrentProcess()) || !IsProcessInJob(GetCurrentProcess(), job, &in) || !in) return 31;
        if (!IsProcessInJob(GetCurrentProcess(), NULL, &in) || !in) return 32;
        HANDLE c = sleeper();
        if (!c || !IsProcessInJob(c, job, &in) || !in) return 33;
        HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, sh->pid[0]);
        if (!AssignProcessToJobObject(job, p) || !IsProcessInJob(p, job, &in) || !in) return 34;
        if (active(job) != 3 || active(NULL) != 3) return 35;
        SetEvent(ready);
        Sleep(8000);
        return 36;
    }
    HANDLE port = NULL;
    if (what == 'p') {
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = { (void *)5, port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0) };
        if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a)) return 41;
    }
    if (what == 'r' && !kill_flag(job, FALSE)) return 42;
    if ((what == 's' || what == 'S') && !AssignProcessToJobObject(job, GetCurrentProcess())) return 47;
    if ((what == 'm' || what == 'M' || what == 'f') && !AssignProcessToJobObject(job, OpenProcess(PROCESS_ALL_ACCESS, FALSE, sh->pid[0]))) return 48;
    if (what == 'f' && !kill_flag(job, TRUE)) return 49;
    if (what == 'x' && (AssignProcessToJobObject(job, OpenProcess(PROCESS_ALL_ACCESS, FALSE, sh->pid[0])) || GetLastError() != ERROR_ACCESS_DENIED)) return 50;
    SetEvent(ready);
    if (port) {   /* the creator puts a program in, which ends */
        DWORD m; ULONG_PTR k; OVERLAPPED *o;
        for (int i = 0; i < 3; i++)
            if (!GetQueuedCompletionStatus(port, &m, &k, &o, 5000) || k != 5 || m != (i == 0 ? JOB_OBJECT_MSG_NEW_PROCESS : i == 1 ? JOB_OBJECT_MSG_EXIT_PROCESS : JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)) return 43 + i;
    }
    if (WaitForSingleObject(go, 5000)) return 46;
    if (what == 'c') SetEvent(ready);
    CloseHandle(job);
    SetEvent(ready);
    Sleep(what == 'p' ? 0 : 150);   /* (it is this CloseHandle, not the end) */
    return 0x77;
}
static void elsewhere(const char *tn, const char *exe, char what)
{
    HANDLE ready = CreateEventA(&(SECURITY_ATTRIBUTES){ sizeof(SECURITY_ATTRIBUTES), NULL, TRUE }, FALSE, FALSE, NULL), go = event(), hold = event();
    HANDLE job = CreateJobObjectA(NULL, what == 'c' ? "tt-jobs-1440-c" : NULL), port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = { (void *)3, port };
    DWORD c = 0;
    sh->opened = val(hold);   /* (for sleeper) */
    if (what == 'j') CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a), "%s: %lu", tn, GetLastError());
    HANDLE t = sleeper();
    sh->pid[0] = GetProcessId(t);
    if (strchr("krc", what)) CHECK(kill_flag(job, TRUE) && AssignProcessToJobObject(job, t), "%s: %lu", tn, GetLastError());
    if (strchr("mMsS", what)) CHECK(kill_flag(job, TRUE), "%s: %lu", tn, GetLastError());
    if (what != 'c') SetHandleInformation(job, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);   /* (for the second process alone) */
    HANDLE o = start(exe, "second %u %u %u %u %c", val(map_h), val(job), val(ready), val(go), what), w[2] = { ready, o };
    SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);
    if (WaitForMultipleObjects(2, w, FALSE, 6000)) { CHECK(0, "%s: the second process said %lu", tn, ended(o)); TerminateProcess(o, 0); TerminateProcess(t, 0); return; }
    if (what == 'j') {
        CHECK(active(job) == 3, "%s: %lu processes in the job, not 3", tn, active(job));
        DWORD m[3]; for (int i = 0; i < 3; i++) m[i] = message(port, 2000);
        CHECK(m[0] == JOB_OBJECT_MSG_NEW_PROCESS && m[1] == JOB_OBJECT_MSG_NEW_PROCESS && m[2] == JOB_OBJECT_MSG_NEW_PROCESS, "%s: messages %lu %lu %lu", tn, m[0], m[1], m[2]);
        CHECK(TerminateJobObject(job, 0x62) && ended(o) == 0x62 && ended(t) == 0x62, "%s: TerminateJobObject: %lx, %lx", tn, ended(o), ended(t));
        CHECK((c = message(port, 2000)) == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO && !active(job), "%s: then message %lu, %lu processes", tn, c, active(job));
        CloseHandle(job);
    } else if (what == 'p') {
        CHECK(AssignProcessToJobObject(job, t), "%s: %lu", tn, GetLastError());
        SetEvent(hold);   /* it ends */
        SetEvent(go);
        CHECK((c = ended(o)) == 0x77, "%s: the messages in the second process: %lu", tn, c);
        CloseHandle(job);
    } else if (what == 'x') {   /* its number is that of this program now */
        BOOL in = FALSE;
        CHECK(IsProcessInJob(GetCurrentProcess(), job, &in) && !in && !active(job), "%s: this program is in the job, %lu processes", tn, active(job));
        SetEvent(go);
        CHECK((c = ended(o)) == 0x77, "%s: the second process: %lu", tn, c);
        CloseHandle(job);
    } else if (what == 'c') {   /* the second process is inside its CloseHandle (TITANIA_TEST_JOB_CLOSE_DELAY) */
        SetEvent(go);
        CHECK(!WaitForSingleObject(ready, 5000), "%s: %lu", tn, GetLastError());
        Sleep(100);
        CloseHandle(job);
        CHECK(WaitForSingleObject(t, 2000) == 0 && !(c = ended(t)), "%s: lives on after both CloseHandle, or its code %lx", tn, c);
        CHECK((c = ended(o)) == 0x77, "%s: the second process: %lu", tn, c);
    } else if (strchr("msfS", what)) {   /* the creator takes the flag back (not S), the second process closes last */
        if (what != 'S') CHECK(kill_flag(job, FALSE), "%s: %lu", tn, GetLastError());
        CloseHandle(job);
        CHECK(WaitForSingleObject(o, 100) == WAIT_TIMEOUT, "%s: the second process ended before its CloseHandle", tn);
        SetEvent(go);
        WaitForMultipleObjects(2, w, FALSE, 5000);
        CHECK((c = ended(o)) == (what == 'S' ? 0 : 0x77), "%s: the second process: %lx", tn, c);
        CHECK(WaitForSingleObject(t, 0) == WAIT_TIMEOUT, "%s: the program was ended", tn);
    } else {
        if (what == 'r') CHECK(kill_flag(job, TRUE), "%s: %lu", tn, GetLastError());
        CloseHandle(job);
        CHECK(WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "%s: ended although the second process has a handle", tn);
        SetEvent(go);
        WaitForSingleObject(ready, 5000);
        CHECK(WaitForSingleObject(t, 2000) == 0 && !(c = ended(t)), "%s: lives on after the last CloseHandle, or its code %lx", tn, c);
        CHECK((c = ended(o)) == 0x77, "%s: the second process: %lu", tn, c);
    }
    TerminateProcess(t, 0); TerminateProcess(o, 0);
    CloseHandle(t); CloseHandle(o); CloseHandle(ready); CloseHandle(go); CloseHandle(hold); CloseHandle(port);
}

/* ---- after_maker (JBW-1, JBW-2, JBW-3, JOBS-2, and review regressions) ---- */
static int child_deep(HANDLE map, HANDLE ready, HANDLE hold)
{
    sh = view(map);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &li, sizeof li, NULL) ||
        li.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) return 101;
    HANDLE gc = sleeper(); BOOL in = FALSE;
    if (!gc || !IsProcessInJob(gc, NULL, &in) || !in) { if (gc) TerminateProcess(gc, 0); return 102; }
    sh->assigned = GetProcessId(gc);
    SetEvent(ready);
    WaitForSingleObject(hold, 5000);
    TerminateProcess(gc, 0);
    return 103;
}
static int after_holder(HANDLE map, HANDLE job, HANDLE r1, HANDLE g1, HANDLE r2, HANDLE g2, char what)
{
    sh = view(map);
    if (what == 'N') job = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, "tt-jobs-1440-w1");
    else if (what == '5') job = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, "tt-jobs-1440-j2");
    if (!job) return 60;
    if (what == '1' || what == 'N' || what == 'K') {
        SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);   /* child c must not inherit a 3rd handle */
        if (!AssignProcessToJobObject(job, GetCurrentProcess())) return 61;
        SetEvent(r1);
        if (WaitForSingleObject(g1, 5000)) return 62;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &li, sizeof li, NULL) ||
            li.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) return 63;
        if (what == 'K' && !kill_flag(job, TRUE)) return 69;   /* Finding 1: re-setting flag after maker exits must not disarm children */
        char cmd[MAX_PATH + 32]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        snprintf(cmd, sizeof cmd, "\"%s\" target 0 x", self);
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_BREAKAWAY_FROM_JOB | CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
            TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            return 64;
        }
        if (GetLastError() != ERROR_ACCESS_DENIED) return 65;
        HANDLE cr = what == '1' ? event() : NULL;
        HANDLE c = what == '1' ? start(self, "child-deep %u %u %u", val(map), val(cr), sh->opened) : sleeper();
        BOOL in = FALSE;
        if (!c || !IsProcessInJob(c, job, &in) || !in || !IsProcessInJob(c, NULL, &in) || !in) { if (c) TerminateProcess(c, 0); return 66; }
        if (cr) {
            HANDLE w[2] = { cr, c };
            if (WaitForMultipleObjects(2, w, FALSE, 5000) != 0) { DWORD ec = ended(c); TerminateProcess(c, 0); return (int)(ec ? ec : 66); }
            CloseHandle(cr);
        }
        sh->pid[0] = GetProcessId(c);
        SetEvent(r2);
        if (WaitForSingleObject(g2, 5000)) { TerminateProcess(c, 0); return 67; }
        CloseHandle(job);
        Sleep(200);   /* expected to be killed by CloseHandle */
        TerminateProcess(c, 0);
        return 68;
    }
    if (what == 'L') {   /* Finding 5b: IOJ-4 after maker exits and second holder closes last handle */
        SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);
        if (!AssignProcessToJobObject(job, GetCurrentProcess())) return 110;
        SetEvent(r1);
        if (WaitForSingleObject(g1, 5000)) return 111;
        CloseHandle(job);
        char cmd[MAX_PATH + 32]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        snprintf(cmd, sizeof cmd, "\"%s\" target 0 x", self);
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
            TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            return 112;
        }
        return GetLastError() == ERROR_NOT_ENOUGH_QUOTA ? 0x77 : (int)GetLastError();
    }
    if (what == 'A') {   /* Finding 2: closed nested ancestor self-lifeline */
        HANDLE parent_job = (HANDLE)(UINT_PTR)sh->job;
        SetEvent(r1);
        if (WaitForSingleObject(g1, 5000)) return 120;
        HANDLE mp = OpenProcess(PROCESS_ALL_ACCESS, FALSE, sh->pid[0]);
        if (!mp || !AssignProcessToJobObject(job, mp)) return 121;
        CloseHandle(mp);
        CloseHandle(job);
        CloseHandle(parent_job);
        return 0x77;
    }
    if (what == 'B') {   /* Finding 3: nested JOB_LIST CreateProcess must not stall maker's broker */
        SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);
        SIZE_T sz = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
        LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)calloc(1, sz);
        if (!al || !InitializeProcThreadAttributeList(al, 1, 0, &sz) ||
            !UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof job, NULL, NULL)) return 130;
        STARTUPINFOEXA si = { { sizeof si }, al }; PROCESS_INFORMATION pi;
        char cmd[MAX_PATH + 32];
        snprintf(cmd, sizeof cmd, "\"%s\" target %u x", self, sh->opened);
        ULONGLONG t0 = GetTickCount64();
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, NULL, NULL, &si.StartupInfo, &pi);
        DeleteProcThreadAttributeList(al); free(al);
        if (!ok || GetTickCount64() - t0 > 3000) { if (ok) TerminateProcess(pi.hProcess, 0); return 131; }
        sh->pid[0] = pi.dwProcessId;
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        CloseHandle(job);
        SetEvent(r1);
        return 0x77;
    }
    if (what == '2') {
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = { (void *)9, port };
        if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a)) return 70;
        HANDLE t = sleeper();
        if (!t || !AssignProcessToJobObject(job, t)) { if (t) TerminateProcess(t, 0); return 71; }
        DWORD m; ULONG_PTR k; OVERLAPPED *o;
        if (!GetQueuedCompletionStatus(port, &m, &k, &o, 2000) || k != 9 || m != JOB_OBJECT_MSG_NEW_PROCESS) { TerminateProcess(t, 0); return 72; }
        SetEvent(r1);
        if (WaitForSingleObject(g1, 5000)) { TerminateProcess(t, 0); return 73; }
        for (int i = 0; i < 2; i++)
            if (!GetQueuedCompletionStatus(port, &m, &k, &o, 2000) || k != 9 || m != (i == 0 ? JOB_OBJECT_MSG_EXIT_PROCESS : JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)) { TerminateProcess(t, 0); return 74 + i; }
        a.CompletionKey = NULL; a.CompletionPort = NULL;
        if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a)) return 76;
        HANDLE port2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        a.CompletionKey = (void *)10; a.CompletionPort = port2;
        if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a)) return 77;
        CloseHandle(job); CloseHandle(t); CloseHandle(port); CloseHandle(port2);
        return 0x77;
    }
    SetEvent(r1);
    if (WaitForSingleObject(g1, 5000)) return 80;
    if (what == '4' && !kill_flag(job, TRUE)) return 81;
    if (what == '5' && !kill_flag(job, FALSE)) return 82;
    CloseHandle(job);
    return 0x77;
}
static int maker2(HANDLE map, HANDLE r1, HANDLE g1, HANDLE r2, HANDLE g2, char what)
{
    sh = view(map);
    HANDLE pjob = NULL;
    HANDLE job = CreateJobObjectA(NULL, what == 'N' ? "tt-jobs-1440-w1" : what == '5' ? "tt-jobs-1440-j2" : NULL);
    if (!job) return 90;
    if (what == 'A' || what == 'B') {
        pjob = CreateJobObjectA(NULL, NULL);
        if (!pjob || !kill_flag(pjob, TRUE)) return 96;
        if (what == 'B' && !kill_flag(job, TRUE)) return 97;
        HANDLE d = start_ex(self, CREATE_SUSPENDED, NULL, "target 0 x");
        if (!d || !AssignProcessToJobObject(pjob, d) || !AssignProcessToJobObject(job, d)) { if (d) TerminateProcess(d, 0); return 98; }
        TerminateProcess(d, 0); WaitForSingleObject(d, 2000); CloseHandle(d);
        if (what == 'A') {
            SetHandleInformation(pjob, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            sh->job = val(pjob);
            sh->pid[0] = GetCurrentProcessId();
        }
    } else if (what == 'L') {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS; li.BasicLimitInformation.ActiveProcessLimit = 1;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li)) return 91;
    } else if (strchr("1NK35", what) && !kill_flag(job, TRUE)) return 91;
    HANDLE t = NULL;
    if (what == '5') {
        t = sleeper();
        if (!t || !AssignProcessToJobObject(job, t)) { if (t) TerminateProcess(t, 0); return 93; }
        sh->pid[0] = GetProcessId(t);
    }
    if (!strchr("N5", what)) SetHandleInformation(job, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    HANDLE s = start(self, "after-holder %u %u %u %u %u %u %c", val(map), val(job), val(r1), val(g1), val(r2), val(g2), what), w[2] = { r1, s };
    SetHandleInformation(job, HANDLE_FLAG_INHERIT, 0);
    if (pjob) SetHandleInformation(pjob, HANDLE_FLAG_INHERIT, 0);
    if (strchr("34", what) && !AssignProcessToJobObject(job, GetCurrentProcess())) { TerminateProcess(s, 0); return 92; }
    sh->pid[1] = GetProcessId(s);
    if (WaitForMultipleObjects(2, w, FALSE, 5000)) { TerminateProcess(s, 0); if (t) TerminateProcess(t, 0); return 94; }
    if (strchr("34A", what)) {
        CloseHandle(job);
        if (pjob) CloseHandle(pjob);
        SetEvent(r2);
        WaitForSingleObject((HANDLE)(UINT_PTR)sh->opened, 5000);
        return 95;   /* expected to be killed when second holder closes last */
    }
    if (what == 'B') {
        DWORD sc = ended(s);
        CloseHandle(job); CloseHandle(pjob);
        return (int)sc;
    }
    return 0x77;
}
static void after_maker(const char *tn, char what)
{
    HANDLE r1 = event(), g1 = event(), r2 = event(), g2 = event(), hold = event();
    sh->opened = val(hold); sh->pid[0] = sh->pid[1] = sh->assigned = 0;
    HANDLE m = start(self, "maker2 %u %u %u %u %u %c", val(map_h), val(r1), val(g1), val(r2), val(g2), what);
    DWORD c;
    if (strchr("34A", what)) {
        HANDLE w[2] = { r2, m };
        CHECK(WaitForMultipleObjects(2, w, FALSE, 5000) == 0, "%s: maker ended early: %lx", tn, ended(m));
        HANDLE s = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->pid[1]);
        CHECK(s && WaitForSingleObject(m, 100) == WAIT_TIMEOUT, "%s: maker ended before last CloseHandle", tn);
        SetEvent(g1);
        CHECK(WaitForSingleObject(m, 2000) == 0 && !(c = ended(m)), "%s: maker lived after last CloseHandle or code %lx", tn, c);
        if (s) { CHECK((c = ended(s)) == 0x77, "%s: second holder said %lu", tn, c); CloseHandle(s); }
    } else if (what == 'B') {
        CHECK((c = ended(m)) == 0x77, "%s: nested JOB_LIST failed: %lu", tn, c);
        HANDLE ch = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->pid[0]);
        if (ch) {
            CHECK(WaitForSingleObject(ch, 2000) == 0 && !(c = ended(ch)), "%s: child lived after nested jobs closed or code %lx", tn, c);
            TerminateProcess(ch, 0); CloseHandle(ch);
        }
    } else {
        CHECK((c = ended(m)) == 0x77, "%s: maker said %lu", tn, c);
        HANDLE s = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->pid[1]);
        HANDLE t = what == '5' ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->pid[0]) : NULL;
        CHECK(s != NULL, "%s: open second holder %lu", tn, GetLastError());
        if (what == '2') SetEvent(hold);
        SetEvent(g1);
        if (what == '1' || what == 'N' || what == 'K') {
            HANDLE w[2] = { r2, s };
            if (WaitForMultipleObjects(2, w, FALSE, 5000) != 0) {
                CHECK(0, "%s: second holder stopped at %lu", tn, ended(s));
            } else {
                HANDLE ch = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->pid[0]);
                HANDLE gc = what == '1' ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, sh->assigned) : NULL;
                CHECK(ch != NULL && (what != '1' || gc != NULL), "%s: open child/grandchild %lu", tn, GetLastError());
                SetEvent(g2);
                CHECK(WaitForSingleObject(s, 2000) == 0 && !(c = ended(s)), "%s: second holder lived or code %lx", tn, c);
                if (ch) {
                    CHECK(WaitForSingleObject(ch, 2000) == 0 && !(c = ended(ch)), "%s: child lived after last CloseHandle or code %lx", tn, c);
                    TerminateProcess(ch, 0); CloseHandle(ch);
                }
                if (gc) {
                    CHECK(WaitForSingleObject(gc, 2000) == 0 && !(c = ended(gc)), "%s: grandchild lived after last CloseHandle or code %lx", tn, c);
                    TerminateProcess(gc, 0); CloseHandle(gc);
                }
            }
        } else if (what == '2' || what == 'L') {
            CHECK((c = ended(s)) == 0x77, "%s: second holder said %lu", tn, c);
        } else if (what == '5') {
            CHECK((c = ended(s)) == 0x77, "%s: second holder said %lu", tn, c);
            CHECK(t && WaitForSingleObject(t, 100) == WAIT_TIMEOUT, "%s: member was killed after flag cleared", tn);
        }
        if (s) { TerminateProcess(s, 0); CloseHandle(s); }
        if (t) { TerminateProcess(t, 0); CloseHandle(t); }
    }
    SetEvent(hold); TerminateProcess(m, 0);
    CloseHandle(m); CloseHandle(r1); CloseHandle(g1); CloseHandle(r2); CloseHandle(g2); CloseHandle(hold);
}
/* Finding 4: query across maker CloseHandle race */
static int close_race_other(HANDLE map, HANDLE go, HANDLE done)
{
    sh = view(map);
    for (int i = 0; i < 30; i++) {
        if (WaitForSingleObject(go, 5000)) return 140;
        HANDLE j = (HANDLE)(UINT_PTR)sh->job;
        SetEvent(done);
        for (int k = 0; k < 25; k++) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a;
            if (!QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &a, sizeof a, NULL)) return 141;
        }
        CloseHandle(j);
        SetEvent(done);
    }
    return 0x77;
}
static void close_race(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE go = CreateEventA(&sa, FALSE, FALSE, NULL), done = CreateEventA(&sa, FALSE, FALSE, NULL);
    HANDLE o = start(self, "close-race %u %u %u", val(map_h), val(go), val(done));
    for (int i = 0; i < 30; i++) {
        HANDLE j = CreateJobObjectA(NULL, NULL), dup = NULL;
        CHECK(j && DuplicateHandle(GetCurrentProcess(), j, o, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "close-race dup %lu", GetLastError());
        sh->job = val(dup);
        SetEvent(go);
        CHECK(!WaitForSingleObject(done, 5000), "close-race sync1");
        CloseHandle(j);
        CHECK(!WaitForSingleObject(done, 5000), "close-race sync2");
    }
    DWORD c = ended(o);
    CHECK(c == 0x77, "close-race: query failed during maker CloseHandle: %lu", c);
    CloseHandle(o); CloseHandle(go); CloseHandle(done);
}
/* Finding 6: same-process CreateJobObject + OpenJobObject race + remote TerminateJobObject */
struct open_race_arg { const char *name; volatile LONG go; HANDLE h; };
static DWORD WINAPI open_race_thr(void *p)
{
    struct open_race_arg *a = (struct open_race_arg *)p;
    while (!InterlockedCompareExchange(&a->go, 0, 0)) Sleep(0);
    for (int i = 0; i < 200 && !a->h; i++) a->h = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, a->name);
    return 0;
}
static int term_name(const char *name)
{
    HANDLE j = OpenJobObjectA(JOB_OBJECT_ALL_ACCESS, FALSE, name);
    if (!j) return 150;
    BOOL ok = TerminateJobObject(j, 0x55);
    CloseHandle(j);
    return ok ? 0x77 : 151;
}
static void create_open_race(void)
{
    for (int i = 0; i < 15; i++) {
        char name[48];
        snprintf(name, sizeof name, "tt-jobs-1440-r-%lu-%d", GetCurrentProcessId(), i);
        struct open_race_arg a = { name, 0, NULL };
        HANDLE th = CreateThread(NULL, 0, open_race_thr, &a, 0, NULL);
        InterlockedExchange(&a.go, 1);
        HANDLE j = CreateJobObjectA(NULL, name);
        WaitForSingleObject(th, 5000); CloseHandle(th);
        CHECK(j != NULL, "create-open-race create %d: %lu", i, GetLastError());
        HANDLE o = start(self, "term-name %s", name);
        CHECK(ended(o) == 0x77, "create-open-race term %d", i);
        CloseHandle(o);
        if (j) CHECK(WaitForSingleObject(j, 1000) == 0, "create-open-race create handle %d not signaled", i);
        if (a.h) CHECK(WaitForSingleObject(a.h, 1000) == 0, "create-open-race open handle %d not signaled", i);
        if (a.h) CloseHandle(a.h);
        if (j) CloseHandle(j);
    }
}

/* ---- lives ---- */
static int lodger(HANDLE go, DWORD want)   /* a member; want: the error of its CreateProcess, 0: the program is in the job */
{
    char cmd[MAX_PATH + 32]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; BOOL in = FALSE;
    if (WaitForSingleObject(go, 5000)) return 51;
    if (!IsProcessInJob(GetCurrentProcess(), NULL, &in) || !in) return 52;
    const DWORD before = active(NULL);
    snprintf(cmd, sizeof cmd, "\"%s\" target 0 x", self);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return GetLastError() == want ? 0x77 : (int)GetLastError();
    int r = want ? 53 : !IsProcessInJob(pi.hProcess, NULL, &in) || !in ? 54 : active(NULL) != before + 1 ? 55 : 0x77;
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    return r;
}
static HANDLE job_with(DWORD limit, HANDLE port)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = { (void *)3, port };
    HANDLE job = CreateJobObjectA(NULL, port ? "tt-jobs-1440-l" : NULL);
    li.BasicLimitInformation.LimitFlags = limit ? JOB_OBJECT_LIMIT_ACTIVE_PROCESS : 0; li.BasicLimitInformation.ActiveProcessLimit = limit;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) &&
          (!port || SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &a, sizeof a)), "%lu", GetLastError());
    return job;
}
static void lives(const char *tn, const char *exe, DWORD limit, int second_holder)
{
    HANDLE go = event(), hold = event(), th, port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0), job = job_with(limit, port), h = NULL, dup = NULL;
    HANDLE m = start_ex(exe, CREATE_SUSPENDED, &th, "lodger %u %u", val(go), limit ? ERROR_NOT_ENOUGH_QUOTA : 0);
    DWORD c;
    CHECK(AssignProcessToJobObject(job, m) && message(port, 2000) == JOB_OBJECT_MSG_NEW_PROCESS, "%s: %lu", tn, GetLastError());
    if (second_holder) {
        h = start(self, "target %u x", val(hold));
        CHECK(DuplicateHandle(GetCurrentProcess(), job, h, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "%s: %lu", tn, GetLastError());
    }
    CloseHandle(job);
    if (!second_holder) CHECK(!OpenJobObjectA(JOB_OBJECT_QUERY, FALSE, "tt-jobs-1440-l") && GetLastError() == ERROR_FILE_NOT_FOUND, "%s: the name after the last CloseHandle: %lu", tn, GetLastError());
    if (second_holder) CHECK(DuplicateHandle(h, dup, GetCurrentProcess(), &job, 0, FALSE, DUPLICATE_SAME_ACCESS) && active(job) == 1, "%s: by the other handle %lu processes", tn, active(job));
    ResumeThread(th); SetEvent(go);
    CHECK((c = ended(m)) == 0x77, "%s: the member said %lu", tn, c);
    if (second_holder) {
        CHECK(message(port, 2000) == JOB_OBJECT_MSG_NEW_PROCESS && !active(job), "%s: the messages go on", tn);
        CloseHandle(job); SetEvent(hold); ended(h); CloseHandle(h);
    } else CHECK(!(c = message(port, 100)), "%s: message %lu after the last CloseHandle", tn, c);
    CloseHandle(m); CloseHandle(th); CloseHandle(go); CloseHandle(hold); CloseHandle(port);
}
static int own(DWORD limit)   /* the member is the process that made the job */
{
    HANDLE job = job_with(limit, NULL), go = event();
    if (!AssignProcessToJobObject(job, GetCurrentProcess())) return 50;
    CloseHandle(job); SetEvent(go);
    return lodger(go, limit ? ERROR_NOT_ENOUGH_QUOTA : 0);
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
    if (!strcmp(mode, "starter")) return starter(hnd(argv[2]), atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));
    if (!strcmp(mode, "orphan")) return orphan(hnd(argv[2]));
    if (!strcmp(mode, "maker")) return maker(hnd(argv[2]), *argv[3]);
    if (!strcmp(mode, "asker")) return asker(strtoul(argv[2], NULL, 10), strtoul(argv[3], NULL, 10), strtoul(argv[4], NULL, 10));
    if (!strcmp(mode, "user")) return user(hnd(argv[2]), hnd(argv[3]), atoi(argv[4]));
    if (!strcmp(mode, "named-other")) return named_other(argv[2], hnd(argv[3]), hnd(argv[4]), hnd(argv[5]));
    if (!strcmp(mode, "lodger")) return lodger(hnd(argv[2]), strtoul(argv[3], NULL, 10));
    if (!strcmp(mode, "own")) return own(strtoul(argv[2], NULL, 10));
    if (!strcmp(mode, "second")) return second(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]), hnd(argv[5]), *argv[6]);
    if (!strcmp(mode, "maker2")) return maker2(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]), hnd(argv[5]), hnd(argv[6]), *argv[7]);
    if (!strcmp(mode, "after-holder")) return after_holder(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]), hnd(argv[5]), hnd(argv[6]), hnd(argv[7]), *argv[8]);
    if (!strcmp(mode, "child-deep")) return child_deep(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]));
    if (!strcmp(mode, "close-race")) return close_race_other(hnd(argv[2]), hnd(argv[3]), hnd(argv[4]));
    if (!strcmp(mode, "term-name")) return term_name(argv[2]);
    if (!strcmp(mode, "watch-file")) {
        char line[32]; DWORD n;
        const int c = watch(strtoul(argv[2], NULL, 10), hnd(argv[3]), "n");
        HANDLE f = CreateFileA(argv[4], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, line, (DWORD)snprintf(line, sizeof line, "code %x\n", (unsigned)c), &n, NULL);
        return 0;
    }
    GetFullPathNameA(sizeof(void *) == 8 ? "..\\..\\build32\\tests\\test_jobs_1440.exe" : "..\\..\\build\\tests\\test_jobs_1440.exe", sizeof other, other, NULL);
    if (GetFileAttributesA(other) == INVALID_FILE_ATTRIBUTES) { other[0] = 0; printf("(the other architecture's program is not built: only this one's processes)\n"); }
    if (!strcmp(mode, "leaver")) return leaver(hnd(argv[2]));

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
    } else if (!strcmp(mode, "killed")) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        HANDLE job = CreateJobObjectA(NULL, NULL), go = event(), t = start(self, "target %u w", val(go));
        CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof li) && AssignProcessToJobObject(job, t), "%lu", GetLastError());
        FILE *f = fopen(argv[2], "w");
        CHECK(f && fprintf(f, "%lu\n", linux_id(GetProcessId(t))) > 0 && !fclose(f), "%s", argv[2]);
        DWORD c = ended(t);
        CHECK(c == 1, "a member killed from outside: its exit code is %lx, not 1", c);
        CloseHandle(job);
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
        map_h = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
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
            job_case("a child that broke away", self, "w", "ks", KEEP_CHILD);
            job_case("a duplicated handle", self, "w", "k", SECOND_HANDLE);
            job_case("a duplicated handle, the flag set last", self, "w", "l", SECOND_HANDLE);
            job_case("the flag set by a duplicated handle", self, "w", "n", SECOND_HANDLE | SET_HERE);
            job_case("a basic limit set by a duplicated handle", self, "w", "k", SECOND_HANDLE | BASIC_HERE);
            job_case("the name opened here", self, "w", "kN", SECOND_NAMED);
            if (other[0]) job_case("a duplicated handle of the other architecture", other, "w", "k", SECOND_HANDLE);
        } else if (!strcmp(mode, "back")) {
            job_case("the flag taken back", self, "w", "kr", KEEP_ALL);
            job_case("the flag taken back by a duplicated handle", self, "w", "k", SECOND_HANDLE | TAKE_BACK);
            job_case("the flag taken back when its creator has ended", self, "w", "k", SECOND_HANDLE | TAKE_BACK_LATE);
            job_case("the flag taken back by the creator, the members another holder's", self, "w", "M", MADE_HERE | TAKE_BACK);
            job_case("the flag taken back by the opened name", self, "w", "kN", SECOND_NAMED | TAKE_BACK);
        } else if (!strcmp(mode, "late")) {
            job_case("the holder ends right after it set the flag", self, "t", "l", END_ALL);
            job_case("the holder is ended right after another one set the flag", self, "w", "n", SECOND_HANDLE | SET_HERE);
        } else if (!strcmp(mode, "creating")) {
            creating("TerminateJobObject", self, 't', 0);
            creating("the last CloseHandle", self, 'c', 0);
            creating("the end of the holder, a member", self, 'h', 0);
            creating("the end of the holder, JOB_LIST", self, 'l', 0);
        } else if (!strcmp(mode, "creating-other")) {
            if (other[0]) creating("TerminateJobObject, a member of the other architecture", other, 't', 0);
            if (other[0]) creating("the last CloseHandle, a member of the other architecture", other, 'c', 0);
        } else if (!strcmp(mode, "joining")) {
            creating("TerminateJobObject", self, 't', 100);
            creating("the last CloseHandle", self, 'c', 100);
            creating("TerminateJobObject by the member", self, 'T', 100);
            creating("the last CloseHandle by the member", self, 'C', 100);
        } else if (!strcmp(mode, "finished")) {
            finished();
        } else if (!strcmp(mode, "member")) {
            job_time();
            member("this architecture", self, JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK);
            member("this architecture", self, JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY);
            if (other[0]) member("the other architecture", other, JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY);
        } else if (!strcmp(mode, "used")) {
            used("a member", self, 0);
            used("a member's child", self, 1);
            if (other[0]) used("a member of the other architecture", other, 0);
        } else if (!strcmp(mode, "others")) {
            others(0, 0, O_ALL);
            others(1, 2, O_ALL);
        } else if (!strcmp(mode, "runas")) {   /* (with TITANIA_UAC=1) */
            CHECK(!IsUserAnAdmin(), "elevated");
            others(0, 3, 5);
        } else if (!strcmp(mode, "named")) {
            named("this architecture", self, 'n');
            named("an inherited handle", self, 'i');
            named("a duplicated handle", self, 'd');
            if (other[0]) named("the other architecture", other, 'n');
            if (other[0]) named("the other architecture, an inherited handle", other, 'i');
        } else if (!strcmp(mode, "elsewhere")) {
            elsewhere("puts programs in", self, 'j');
            elsewhere("associates a port", self, 'p');
            elsewhere("closes last", self, 'k');
            elsewhere("takes the flag back, the creator sets it again", self, 'r');
            elsewhere("puts a program in, the creator takes the flag back", self, 'm');
            elsewhere("puts itself in, the creator takes the flag back", self, 's');
            elsewhere("sets the flag, the creator takes it back", self, 'f');
            elsewhere("puts itself in and closes last", self, 'S');
            elsewhere("puts a program in and closes last", self, 'M');
            if (other[0]) elsewhere("the other architecture puts programs in", other, 'j');
            if (other[0]) elsewhere("the other architecture associates a port", other, 'p');
        } else if (!strcmp(mode, "after")) {
            after_maker("maker ends, second holder self-assigned + grandchild (inherited)", '1');
            after_maker("maker ends, second holder self-assigned (named)", 'N');
            after_maker("maker ends, second holder re-sets kill flag (Finding 1)", 'K');
            after_maker("maker ends, second holder port still gets exit/zero", '2');
            after_maker("maker is member, closes handle, second holder closes last", '3');
            after_maker("maker is member, closes handle, second holder sets kill flag and closes last", '4');
            after_maker("closed nested ancestor self-lifeline (Finding 2)", 'A');
            after_maker("nested JOB_LIST CreateProcess no broker stall (Finding 3)", 'B');
            after_maker("maker ends, second holder closes non-kill job (IOJ-4 Finding 5b)", 'L');
            after_maker("named job, maker ends, second holder clears kill flag", '5');
            close_race();
            create_open_race();
        } else if (!strcmp(mode, "together")) {   /* (with TITANIA_TEST_JOB_CLOSE_DELAY) */
            elsewhere("both close at once", self, 'c');
        } else if (!strcmp(mode, "reused")) {     /* (with TITANIA_TEST_JOB_PUT_PARENT) */
            elsewhere("the process number was used again", self, 'x');
        } else if (!strcmp(mode, "lives")) {
            DWORD c;
            lives("no limit", self, 0, 0);
            lives("one process", self, 1, 0);
            lives("another process has a handle", self, 0, 1);
            if (other[0]) lives("a member of the other architecture", other, 0, 0);
            CHECK((c = ended(start(self, "own 0"))) == 0x77, "the creator is the member: %lu", c);
            CHECK((c = ended(start(self, "own 1"))) == 0x77, "the creator is the member, one process: %lu", c);
        } else { printf("which part?\n"); return 2; }
    }
    if (!fails) printf("JOBS %s OK\n", mode);
    return fails != 0;
}
