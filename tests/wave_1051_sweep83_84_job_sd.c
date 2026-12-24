/* Wave 1051: Win11 10.0.26100 Sweep 83/84 parity (tools/win_probe/sweep8{3,4}_oracle.c goldens, k32_afj + adv_svc_lsa):
 * job limits (SchedulingClass default 5 and privilege, PriorityClass/working set reset when their flag is absent,
 * PRESERVE_JOB_TIME not kept, working-set bounds), UI restrictions (0x1FF mask, none on a nested job, no nesting under
 * a job that has them), LookupAccountName keeps cbSid on success, LookupAccountSid of the BUILTIN domain SID. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <sddl.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

static BOOL set_basic(HANDLE job, DWORD flags, DWORD pc, DWORD sc, SIZE_T wmin, SIZE_T wmax)
{
    JOBOBJECT_BASIC_LIMIT_INFORMATION bi;
    memset(&bi, 0, sizeof bi);
    bi.LimitFlags = flags;
    bi.PriorityClass = pc;
    bi.SchedulingClass = sc;
    bi.MinimumWorkingSetSize = wmin;
    bi.MaximumWorkingSetSize = wmax;
    bi.Affinity = 1;
    bi.PerJobUserTimeLimit.QuadPart = 200000000LL;
    SetLastError(0);
    return SetInformationJobObject(job, JobObjectBasicLimitInformation, &bi, sizeof bi);
}
static JOBOBJECT_EXTENDED_LIMIT_INFORMATION query(HANDLE job)
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION q;
    DWORD ret = 0;
    memset(&q, 0xCC, sizeof q);
    CHECK(QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &q, sizeof q, &ret) && ret == sizeof q, "query %lu", GetLastError());
    return q;
}

static void test_limits(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "job");
    if (!job) return;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION q = query(job);
    CHECK(q.BasicLimitInformation.LimitFlags == 0 && q.BasicLimitInformation.SchedulingClass == 5 &&
          q.BasicLimitInformation.PriorityClass == NORMAL_PRIORITY_CLASS && q.BasicLimitInformation.MinimumWorkingSetSize == 0,
          "fresh sc %lu pc %lX", q.BasicLimitInformation.SchedulingClass, q.BasicLimitInformation.PriorityClass);

    /* SchedulingClass: stored with its flag, back to 5 without it; above 5 needs a privilege, 10+ is invalid */
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_SCHEDULING_CLASS, 0, 3, 0, 0), "sc3 %lu", GetLastError());
    q = query(job);
    CHECK(q.BasicLimitInformation.SchedulingClass == 3 && q.BasicLimitInformation.LimitFlags == 0x80, "sc3 q %lu", q.BasicLimitInformation.SchedulingClass);
    CHECK(!set_basic(job, JOB_OBJECT_LIMIT_PROCESS_TIME, 0, 3, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "pt %lu", GetLastError());   /* the time is 0 */
    CHECK(query(job).BasicLimitInformation.SchedulingClass == 3, "sc kept");
    CHECK(!set_basic(job, JOB_OBJECT_LIMIT_SCHEDULING_CLASS | JOB_OBJECT_LIMIT_PROCESS_TIME, 0, 9, 0, 0) &&
          GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "sc9 %lu", GetLastError());
    CHECK(!set_basic(job, JOB_OBJECT_LIMIT_SCHEDULING_CLASS, 0, 10, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "sc10 %lu", GetLastError());
    q = query(job);
    CHECK(q.BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_SCHEDULING_CLASS, "failed set kept %lX", q.BasicLimitInformation.LimitFlags);
    CHECK(set_basic(job, 0, 0, 10, 0, 0), "sc10 without its flag %lu", GetLastError());
    CHECK(query(job).BasicLimitInformation.SchedulingClass == 5, "sc reset");

    /* PriorityClass back to NORMAL without its flag; the working set stored with its flag only */
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, 0, 0, 0), "pc %lu", GetLastError());
    CHECK(query(job).BasicLimitInformation.PriorityClass == IDLE_PRIORITY_CLASS, "pc idle");
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_WORKINGSET, IDLE_PRIORITY_CLASS, 0, 0x100000, 0x400000), "ws %lu", GetLastError());
    q = query(job);
    CHECK(q.BasicLimitInformation.PriorityClass == NORMAL_PRIORITY_CLASS && q.BasicLimitInformation.MinimumWorkingSetSize == 0x100000 &&
          q.BasicLimitInformation.MaximumWorkingSetSize == 0x400000, "ws q pc %lX min %lX", q.BasicLimitInformation.PriorityClass,
          (unsigned long)q.BasicLimitInformation.MinimumWorkingSetSize);
    CHECK(!set_basic(job, JOB_OBJECT_LIMIT_WORKINGSET, 0, 0, 0x800000, 0x400000) && GetLastError() == ERROR_INVALID_PARAMETER, "ws min>max %lu", GetLastError());
    CHECK(!set_basic(job, JOB_OBJECT_LIMIT_WORKINGSET, 0, 0, 0, 0x400000) && GetLastError() == ERROR_INVALID_PARAMETER, "ws min 0 %lu", GetLastError());
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_AFFINITY, 0, 0, 0x800000, 0x400000), "ws ignored without flag %lu", GetLastError());
    q = query(job);
    CHECK(q.BasicLimitInformation.MinimumWorkingSetSize == 0 && q.BasicLimitInformation.MaximumWorkingSetSize == 0, "ws reset");

    /* PRESERVE_JOB_TIME is not kept, it keeps the job-time limit; it may come with JOB_TIME and a time */
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME | JOB_OBJECT_LIMIT_AFFINITY, 0, 0, 0, 0), "preserve %lu", GetLastError());
    CHECK(query(job).BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_AFFINITY, "preserve flag dropped");
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME | JOB_OBJECT_LIMIT_JOB_TIME, 0, 0, 0, 0) && GetLastError() == 0,
          "preserve+jobtime %lu", GetLastError());
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_JOB_TIME, 0, 0, 0, 0), "jobtime %lu", GetLastError());
    CHECK(set_basic(job, JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME, 0, 0, 0, 0), "preserve again %lu", GetLastError());
    CHECK(query(job).BasicLimitInformation.LimitFlags == JOB_OBJECT_LIMIT_JOB_TIME, "jobtime preserved");

    /* the extended class takes the same basic rules */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi;
    memset(&xi, 0, sizeof xi);
    xi.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_SCHEDULING_CLASS | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    xi.BasicLimitInformation.SchedulingClass = 2;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &xi, sizeof xi), "ext sc %lu", GetLastError());
    q = query(job);
    CHECK(q.BasicLimitInformation.LimitFlags == 0x880 && q.BasicLimitInformation.SchedulingClass == 2, "ext q %lX", q.BasicLimitInformation.LimitFlags);
    CloseHandle(job);
}

static BOOL set_ui(HANDLE job, DWORD ui)
{
    JOBOBJECT_BASIC_UI_RESTRICTIONS u = { ui };
    SetLastError(0);
    return SetInformationJobObject(job, JobObjectBasicUIRestrictions, &u, sizeof u);
}
static DWORD get_ui(HANDLE job)
{
    JOBOBJECT_BASIC_UI_RESTRICTIONS u = { 0xDEAD };
    CHECK(QueryInformationJobObject(job, JobObjectBasicUIRestrictions, &u, sizeof u, NULL), "ui query %lu", GetLastError());
    return u.UIRestrictionsClass;
}

static void test_ui(const char *exe)
{
    HANDLE a = CreateJobObjectW(NULL, NULL), b = CreateJobObjectW(NULL, NULL), c = CreateJobObjectW(NULL, NULL);
    CHECK(a && b && c, "jobs");
    if (!a || !b || !c) return;
    /* 0x100 (UILIMIT_IME) and 0x200 are in the mask (Windows 10.0.26100: this test's old line 114, both architectures) */
    CHECK(set_ui(a, 0x1FF) && get_ui(a) == 0x1FF, "ui 1FF %lu", GetLastError());
    CHECK(set_ui(a, 0x200) && GetLastError() == 0 && get_ui(a) == 0x200, "ui 200 %lu", GetLastError());
    CHECK(set_ui(a, 0) && get_ui(a) == 0, "ui 0");

    char cmd[MAX_PATH + 16];
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn %lu", GetLastError());
    if (!pi.hProcess) { CloseHandle(a); CloseHandle(b); CloseHandle(c); return; }
    BOOL in = TRUE;
    CHECK(AssignProcessToJobObject(a, pi.hProcess), "assign a %lu", GetLastError());

    /* a job with UI restrictions cannot become nested: the process stays out of it */
    CHECK(set_ui(b, JOB_OBJECT_UILIMIT_HANDLES), "ui b %lu", GetLastError());
    SetLastError(0);
    CHECK(!AssignProcessToJobObject(b, pi.hProcess) && GetLastError() == ERROR_NOT_SUPPORTED, "assign b %lu", GetLastError());
    CHECK(IsProcessInJob(pi.hProcess, b, &in) && !in, "not in b");

    /* a nested job takes no UI restrictions */
    CHECK(AssignProcessToJobObject(c, pi.hProcess), "assign c %lu", GetLastError());
    CHECK(IsProcessInJob(pi.hProcess, c, &in) && in && IsProcessInJob(pi.hProcess, a, &in) && in, "in a and c");
    CHECK(!set_ui(c, 0x45) && GetLastError() == ERROR_NOT_SUPPORTED && get_ui(c) == 0, "ui nested %lu", GetLastError());
    /* the parent of a nested job still does */
    CHECK(set_ui(a, JOB_OBJECT_UILIMIT_DESKTOP) && get_ui(a) == JOB_OBJECT_UILIMIT_DESKTOP, "ui parent %lu", GetLastError());

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CloseHandle(a); CloseHandle(b); CloseHandle(c);
}

static void test_lookup(void)
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    WCHAR dom[128], name[128];
    DWORD cb = sizeof sid, cd = 128, cn;
    SID_NAME_USE use = 0;
    /* success leaves cbSid as passed in */
    CHECK(LookupAccountNameW(NULL, L"BUILTIN\\Users", sid, &cb, dom, &cd, &use) && cb == sizeof sid && cd == 7 &&
          !wcscmp(dom, L"BUILTIN") && use == SidTypeAlias, "name2sid cb %lu cd %lu", cb, cd);
    CHECK(GetLengthSid(sid) == 16, "sid len");
    cb = sizeof sid; cd = 128;
    CHECK(LookupAccountNameW(NULL, L"Everyone", sid, &cb, dom, &cd, &use) && cb == sizeof sid && cd == 0 && use == SidTypeWellKnownGroup,
          "everyone cb %lu cd %lu", cb, cd);
    char da[128];
    cb = sizeof sid; cd = sizeof da;
    CHECK(LookupAccountNameA(NULL, "NT AUTHORITY\\SYSTEM", sid, &cb, da, &cd, &use) && cb == sizeof sid && cd == 12 && !strcmp(da, "NT AUTHORITY"),
          "A cb %lu cd %lu", cb, cd);
    /* a failure reports the sizes: SID and domain with the NUL */
    cb = sizeof sid; cd = 0;
    SetLastError(0);
    CHECK(!LookupAccountNameW(NULL, L"NT AUTHORITY\\LOCAL SERVICE", sid, &cb, NULL, &cd, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          cb == 12 && cd == 13, "small dom cb %lu cd %lu", cb, cd);
    cb = 0; cd = 0;
    SetLastError(0);
    CHECK(!LookupAccountNameW(NULL, L"BUILTIN\\Users", NULL, &cb, NULL, &cd, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          cb == 16 && cd == 8, "size query cb %lu cd %lu", cb, cd);
    /* A: a big enough SID with a small domain reports both sizes and leaves the SID untouched */
    memset(sid, 0xAB, sizeof sid);
    cb = sizeof sid; cd = 0;
    SetLastError(0);
    CHECK(!LookupAccountNameA(NULL, "NT AUTHORITY\\LOCAL SERVICE", sid, &cb, NULL, &cd, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          cb == 12 && cd == 13 && sid[0] == 0xAB && sid[11] == 0xAB, "A small dom cb %lu cd %lu", cb, cd);

    /* S-1-5-32 is the BUILTIN domain: its own domain name */
    PSID bd = NULL;
    CHECK(ConvertStringSidToSidA("S-1-5-32", &bd), "S-1-5-32");
    if (!bd) return;
    cn = 3; cd = 0;
    SetLastError(0);
    CHECK(!LookupAccountSidW(NULL, bd, name, &cn, NULL, &cd, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cn == 8 && cd == 8,
          "sid2name small cn %lu cd %lu", cn, cd);
    cn = 128; cd = 128;
    CHECK(LookupAccountSidW(NULL, bd, name, &cn, dom, &cd, &use) && !wcscmp(name, L"BUILTIN") && !wcscmp(dom, L"BUILTIN") &&
          cn == 7 && cd == 7 && use == SidTypeDomain, "sid2name cn %lu cd %lu use %d", cn, cd, (int)use);
    LocalFree(bd);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) { Sleep(30000); return 0; }
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "exe");
    test_limits();
    if (n > 0 && n < MAX_PATH) test_ui(exe);
    test_lookup();
    if (!fails) printf("WAVE_1051 OK\n");
    return fails ? 1 : 0;
}
