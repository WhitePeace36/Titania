/*
 * sweep355_oracle.c - suite "q1440jobs2": what a member of a KILL_ON_JOB_CLOSE job starts through a helper of the system: is it in the caller's job, does it end with the job's last handle?
 *   start    CreateProcess (control), with BREAKAWAY, ShellExecuteEx open and runas, CreateProcessWithLogonW (LOGON_NETCREDENTIALS_ONLY, no account needed), CreateProcessWithTokenW, CreateProcessAsUserW, custom actions of an MSI package
 * The package installs nothing: it has custom actions only and registers no product. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include <shellapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#endif
static void sv_work(int m) { (void)m; }
static const char *const kn[] = { "CreateProcess", "CreateProcess.BREAKAWAY_FROM_JOB", "ShellExecuteEx.open", "ShellExecuteEx.runas", "ShellExecuteEx.runas.NOASYNC_NO_CONSOLE", "CreateProcessWithLogonW.NETCREDENTIALS_ONLY", "CreateProcessWithTokenW", "CreateProcessAsUserW", "MSI.immediate", "MSI.deferred", "MSI.deferred_NoImpersonate", "MSI.immediate.with_a_document_property" }; enum { KN = 11 };
static WCHAR me[MAX_PATH], sign[MAX_PATH];
/* the child: writes its number and what it sees, then stays */
static int child(const WCHAR *f)
{
    HANDLE h; char b[200], s[80] = "?"; WCHAR t[MAX_PATH]; DWORD w, z; BOOL in = -1; HANDLE tk; TOKEN_USER *u; BYTE ub[200]; IsProcessInJob(GetCurrentProcess(), NULL, &in); if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tk) && GetTokenInformation(tk, TokenUser, ub, sizeof ub, &z)) { u = (TOKEN_USER *)ub; snprintf(s, sizeof s, "%s", IsWellKnownSid(u->User.Sid, WinLocalSystemSid) ? "SYSTEM" : "the user"); }
    _snwprintf(t, MAX_PATH, L"%ls.tmp", f); h = CreateFileW(t, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); snprintf(b, sizeof b, "%lu %d %s", GetCurrentProcessId(), in, s); WriteFile(h, b, (DWORD)strlen(b), &w, NULL); CloseHandle(h); MoveFileW(t, f); Sleep(9000); return 7;
}
typedef unsigned long MH;
#define MF(name, ...) ((UINT (WINAPI *)(__VA_ARGS__))GET(ms, name))
static UINT sql(HMODULE ms, MH db, const WCHAR *q) { MH v = 0; UINT r = MF("MsiDatabaseOpenViewW", MH, const WCHAR *, MH *)(db, q, &v); if (!r) r = MF("MsiViewExecute", MH, MH)(v, 0); if (v) MF("MsiCloseHandle", MH)(v); return r; }
static void package(HMODULE ms, const WCHAR *f, int type, const WCHAR *cmd)
{
    static const WCHAR *const q[] = { L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{14401440-0355-4000-8000-144014401440}')", L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductVersion','1.0.0')", L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','Q1440 Jobs')", L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('Manufacturer','Q1440')", L"INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductLanguage','1033')",
        L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)", L"INSERT INTO `Directory` (`Directory`,`Directory_Parent`,`DefaultDir`) VALUES ('TARGETDIR','','SourceDir')", L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)", L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)", L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)", L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)", L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)", L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` LONGCHAR PRIMARY KEY `Action`)",
        L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('CostInitialize',800)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('FileCost',900)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('CostFinalize',1000)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallValidate',1400)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallInitialize',1500)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('Run',2000)", L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('InstallFinalize',6600)" };
    MH db = 0, si = 0; WCHAR s[1200]; UINT r = MF("MsiOpenDatabaseW", const WCHAR *, const WCHAR *, MH *)(f, (const WCHAR *)3, &db); int i; if (r) { SAY(" [database %u]", r); return; }
    for (i = 0; i < (int)(sizeof q / sizeof *q); i++) if ((r = sql(ms, db, q[i])) != 0) SAY(" [query %d: %u]", i, r); _snwprintf(s, 1200, L"INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) VALUES ('Run',%d,'TARGETDIR','%ls')", type, cmd); if ((r = sql(ms, db, s)) != 0) SAY(" [action: %u]", r);
    r = MF("MsiGetSummaryInformationW", MH, const WCHAR *, UINT, MH *)(db, NULL, 9, &si); { static const struct { UINT p; const WCHAR *v; } t[] = { { 2, L"Installation Database" }, { 7, sizeof(void *) == 8 ? L"x64;1033" : L"Intel;1033" }, { 9, L"{14401440-0355-4000-8000-144014401441}" } }; for (i = 0; i < 3; i++) MF("MsiSummaryInfoSetPropertyW", MH, UINT, UINT, int, FILETIME *, const WCHAR *)(si, t[i].p, 30, 0, NULL, t[i].v); MF("MsiSummaryInfoSetPropertyW", MH, UINT, UINT, int, FILETIME *, const WCHAR *)(si, 14, 3, 500, NULL, NULL); MF("MsiSummaryInfoSetPropertyW", MH, UINT, UINT, int, FILETIME *, const WCHAR *)(si, 15, 3, 2, NULL, NULL); }
    MF("MsiSummaryInfoPersist", MH)(si); MF("MsiCloseHandle", MH)(si); r = MF("MsiDatabaseCommit", MH)(db); if (r) SAY(" [commit %u]", r); MF("MsiCloseHandle", MH)(db);
}
/* the member: starts the child in way k, then waits to be ended */
static void member(int k, const WCHAR *out)
{
    WCHAR c[1000], a[600]; STARTUPINFOW si; PROCESS_INFORMATION pi; BOOL b = 0; DWORD e; HANDLE t = NULL, d = NULL; o_[0] = 0; memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi); _snwprintf(a, 600, L"jc_ \"%ls\"", sign); _snwprintf(c, 1000, L"\"%ls\" %ls", me, a); SetLastError(0);
    if (k < 2) b = CreateProcessW(me, c, NULL, NULL, FALSE, k ? CREATE_BREAKAWAY_FROM_JOB : 0, NULL, NULL, &si, &pi);
    else if (k < 5) { SHELLEXECUTEINFOW x; CoInitialize(NULL); memset(&x, 0, sizeof x); x.cbSize = sizeof x; x.lpVerb = k == 2 ? L"open" : L"runas"; x.lpFile = me; x.lpParameters = a; x.nShow = SW_HIDE; x.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | (k == 4 ? SEE_MASK_NOASYNC | SEE_MASK_NO_CONSOLE : 0); b = ShellExecuteExW(&x); SAY("process handle=%s ", x.hProcess ? "given" : "NULL"); }
    else if (k == 5) b = CreateProcessWithLogonW(L"q1440", L"Q1440", L"q1440", 2, me, c, 0, NULL, NULL, &si, &pi);
    else if (k < 8) { privilege("SeImpersonatePrivilege", 1); privilege("SeAssignPrimaryTokenPrivilege", 1); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &d); SetLastError(0); b = k == 6 ? CreateProcessWithTokenW(d, 0, me, c, 0, NULL, NULL, &si, &pi) : CreateProcessAsUserW(d, me, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); }
    else { static const int ty[] = { 226, 1250, 3298 }; HMODULE ms = LoadLibraryW(L"msi.dll"); WCHAR p[MAX_PATH]; UINT r; if (!ms) { SAY("no msi.dll"); goto done; } _snwprintf(p, MAX_PATH, L"%ls.msi", sign); package(ms, p, ty[k - 8], c); MF("MsiSetInternalUI", DWORD, HWND *)(2, NULL); r = MF("MsiInstallProductW", const WCHAR *, const WCHAR *)(p, L"REBOOT=ReallySuppress"); SAY("MsiInstallProduct=%u ", r); b = !r; SetLastError(r); DeleteFileW(p); }
done: e = b ? 0 : GetLastError(); SAY("start=%d error=%lu", b, e); { HANDLE h = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, o_, (DWORD)strlen(o_), &w, NULL); CloseHandle(h); } Sleep(20000);
}
static int in_list(HANDLE j, DWORD pid) { union { JOBOBJECT_BASIC_PROCESS_ID_LIST l; BYTE b[4000]; } u; DWORD i; memset(&u, 0, sizeof u); QueryInformationJobObject(j, JobObjectBasicProcessIdList, &u, sizeof u, NULL); for (i = 0; i < u.l.NumberOfProcessIdsInList; i++) if (u.l.ProcessIdList[i] == pid) return 1; return 0; }
static void read_file(const WCHAR *f, char *b, DWORD n) { HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD g = 0; b[0] = 0; if (h == INVALID_HANDLE_VALUE) return; if (!ReadFile(h, b, n - 1, &g, NULL)) g = 0; b[g] = 0; CloseHandle(h); }
static void grp_start(int arg)
{
    int k, w; (void)arg; everyone(g_dir);
    for (w = 0; w < 3; w++) for (k = 0; k < KN; k++) { static const char *const wn[] = { "last_handle_closed", "TerminateJobObject", "job_allows_BREAKAWAY.last_handle_closed" }; if (w == 2 && k > 1 && k != 3) continue; if (!CASE("%s.%s", kn[k], wn[w])) continue; { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; HANDLE j = CreateJobObjectW(NULL, NULL), p = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[1000], out[MAX_PATH], n[30]; char b[300]; int i, in = -1; DWORD pid = 0, e = 0, t, job = 0; char who[80] = "?"; BOOL q = 0; o_[0] = 0;
        memset(&l, 0, sizeof l); l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | (w == 2 ? JOB_OBJECT_LIMIT_BREAKAWAY_OK : 0); SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l); GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(n, 30, L"s%d_%d.txt", w, k); path_in(sign, n); _snwprintf(n, 30, L"m%d_%d.txt", w, k); path_in(out, n); _snwprintf(c, 1000, L"\"%ls\" jm_ %d \"%ls\" \"%ls\"", me, k, sign, out); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessW(me, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { SAY("member not started %lu", GetLastError()); put_row(); continue; } if (!AssignProcessToJobObject(j, pi.hProcess)) SAY("[assign %lu] ", GetLastError()); ResumeThread(pi.hThread);
        for (i = 0; i < 90; i++) { read_file(sign, b, sizeof b); if (*b && sscanf(b, "%lu %d %79[^\n]", &pid, &in, who) >= 2) break; read_file(out, b, sizeof b); if (*b && !strstr(b, "start=1")) { Sleep(300); break; } Sleep(100); } for (i = 0; i < 30; i++) { read_file(out, b, sizeof b); if (*b) break; Sleep(100); } SAY("[%s]", *b ? b : "the call has not returned");
        if (!pid) { read_file(sign, b, sizeof b); sscanf(b, "%lu %d %79[^\n]", &pid, &in, who); } if (!pid) { SAY(" no child"); TerminateJobObject(j, 1); CloseHandle(j); put_row(); continue; }
        p = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE, FALSE, pid); if (!p) SAY(" [open %lu]", GetLastError()); if (IsProcessInJob(p, j, &q)) job = (DWORD)q; else SAY(" [IsProcessInJob %lu]", GetLastError()); SAY(" child runs as %s, in the caller's job=%lu, in the list=%d;", who, job, in_list(j, pid));
        if (w == 1) TerminateJobObject(j, 9); else CloseHandle(j); t = WaitForSingleObject(p, 800); GetExitCodeProcess(p, &e); SAY(" afterwards the child %s", t ? "lives" : "has ended"); if (!t) SAY(", exit code=%lX", e); t = WaitForSingleObject(pi.hProcess, 200); SAY(", the member %s", t ? "lives" : "has ended"); TerminateProcess(p, 1); TerminateProcess(pi.hProcess, 1); CloseHandle(p); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); if (w == 1) CloseHandle(j); put_row(); } }
}
static const Group groups[] = { { "start", grp_start, 0, 0, 80000 } };
int main(int argc, char **argv)
{
    WCHAR **a; int n; (void)grp_env; (void)guarded; (void)sv_run; (void)run_lines; (void)restart_rows; (void)start; (void)slurp; (void)drop;
    a = CommandLineToArgvW(GetCommandLineW(), &n); if (n >= 3 && !wcscmp(a[1], L"jc_")) return child(a[2]); if (n >= 5 && !wcscmp(a[1], L"jm_")) { GetModuleFileNameW(NULL, me, MAX_PATH); wcscpy(sign, a[3]); g_k32 = GetModuleHandleW(L"kernel32.dll"); member(_wtoi(a[2]), a[4]); return 0; }
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440jobs2");
}
