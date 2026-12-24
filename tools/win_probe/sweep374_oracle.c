/*
 * sweep374_oracle.c - suite "q1440jobs3": custom actions of an MSI package that are a DLL (type 1) or a VBScript (type 38), called by a member of a KILL_ON_JOB_CLOSE job: which process runs them, is what they start in the caller's job?
 * The package installs nothing and registers no product (sweep355). The DLL is fd.dll of fls_programs.inc.
 */
#define main main355
#include "sweep355_oracle.c"
#undef main
#include "fls_programs.inc"
#include <tlhelp32.h>
static const struct { const char *n; int dll, type, ui; } vn[] = { { "DLL.immediate", 1, 1, 0 }, { "DLL.deferred", 1, 1025, 0 }, { "DLL.deferred_NoImpersonate", 1, 3073, 0 }, { "DLL.UI_sequence", 1, 1, 1 }, { "script.immediate", 0, 38, 0 }, { "script.deferred", 0, 1062, 0 }, { "script.deferred_NoImpersonate", 0, 3110, 0 }, { "script.UI_sequence", 0, 38, 1 } };
static void parent_name(char *out, int room) { HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32W e; DWORD me_ = GetCurrentProcessId(), pp = 0; e.dwSize = sizeof e; snprintf(out, (size_t)room, "a process that has ended"); if (Process32FirstW(s, &e)) do if (e.th32ProcessID == me_) pp = e.th32ParentProcessID; while (Process32NextW(s, &e)); e.dwSize = sizeof e; if (Process32FirstW(s, &e)) do if (e.th32ProcessID == pp) snprintf(out, (size_t)room, "%ls", e.szExeFile); while (Process32NextW(s, &e)); CloseHandle(s); }
static int child3(const WCHAR *f)
{
    HANDLE h, tk; char b[400], par[200]; WCHAR t[MAX_PATH]; DWORD w, z; BOOL in = -1; BYTE ub[200]; const char *s = "?"; IsProcessInJob(GetCurrentProcess(), NULL, &in); if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tk) && GetTokenInformation(tk, TokenUser, ub, sizeof ub, &z)) s = IsWellKnownSid(((TOKEN_USER *)ub)->User.Sid, WinLocalSystemSid) ? "SYSTEM" : "the user"; parent_name(par, 200);
    _snwprintf(t, MAX_PATH, L"%ls.tmp", f); h = CreateFileW(t, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); snprintf(b, sizeof b, "%lu %d %s, started by %s", GetCurrentProcessId(), in, s, par); WriteFile(h, b, (DWORD)strlen(b), &w, NULL); CloseHandle(h); MoveFileW(t, f); Sleep(12000); return 7;
}
static int member3(int k, const WCHAR *sg, const WCHAR *out)
{
    static WCHAR p[MAX_PATH], c[1200], cl[900]; HMODULE ms = LoadLibraryW(L"msi.dll"); MH db = 0, v = 0, r1; UINT r; int i; g_k32 = GetModuleHandleW(L"kernel32.dll"); GetModuleFileNameW(NULL, me, MAX_PATH); o_[0] = 0; CoInitialize(NULL); _snwprintf(p, MAX_PATH, L"%ls.msi", sg);
    if (vn[k].dll) wcscpy(c, L"act"); else _snwprintf(c, 1200, L"Set s=CreateObject(\"WScript.Shell\"):s.Run \"\"\"%ls\"\" jd_ \"\"%ls.c1\"\"\",0,False", me, sg); package(ms, p, vn[k].type, c);
    r = MF("MsiOpenDatabaseW", const WCHAR *, const WCHAR *, MH *)(p, (const WCHAR *)1, &db); if (r) SAY(" [open %u]", r);
    { const WCHAR *q[] = { L"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)", vn[k].dll ? L"UPDATE `CustomAction` SET `Source`='QDLL' WHERE `Action`='Run'" : L"UPDATE `CustomAction` SET `Source`='' WHERE `Action`='Run'", L"INSERT INTO `CustomAction` (`Action`,`Type`,`Source`,`Target`) VALUES ('SetRun',51,'Run','[SIGN]')", vn[k].ui ? L"DELETE FROM `InstallExecuteSequence` WHERE `Action`='Run'" : L"INSERT INTO `InstallExecuteSequence` (`Action`,`Sequence`) VALUES ('SetRun',1450)", L"CREATE TABLE `InstallUISequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)", L"INSERT INTO `InstallUISequence` (`Action`,`Sequence`) VALUES ('CostInitialize',800)", L"INSERT INTO `InstallUISequence` (`Action`,`Sequence`) VALUES ('FileCost',900)", L"INSERT INTO `InstallUISequence` (`Action`,`Sequence`) VALUES ('CostFinalize',1000)", L"INSERT INTO `InstallUISequence` (`Action`,`Sequence`) VALUES ('ExecuteAction',1300)", L"INSERT INTO `InstallUISequence` (`Action`,`Sequence`) VALUES ('Run',1200)" };
      for (i = 0; i < 9 + vn[k].ui; i++) if ((r = sql(ms, db, q[i])) != 0) SAY(" [query %d: %u]", i, r); }
    if (vn[k].dll) { WCHAR d[MAX_PATH]; _snwprintf(d, MAX_PATH, L"%ls.dll", sg); drop(d, x_fd, n_fd); r1 = MF("MsiCreateRecord", UINT)(1); r = MF("MsiRecordSetStreamW", MH, UINT, const WCHAR *)(r1, 1, d); if (r) SAY(" [stream %u]", r); r = MF("MsiDatabaseOpenViewW", MH, const WCHAR *, MH *)(db, L"INSERT INTO `Binary` (`Name`,`Data`) VALUES ('QDLL',?)", &v); if (r) SAY(" [view %u]", r); r = MF("MsiViewExecute", MH, MH)(v, r1); if (r) SAY(" [binary %u]", r); MF("MsiCloseHandle", MH)(v); MF("MsiCloseHandle", MH)(r1); }
    r = MF("MsiDatabaseCommit", MH)(db); if (r) SAY(" [commit %u]", r); MF("MsiCloseHandle", MH)(db); MF("MsiSetInternalUI", DWORD, HWND *)(vn[k].ui ? 5 : 2, NULL); _snwprintf(cl, 900, L"REBOOT=ReallySuppress SIGN=\"%ls|%ls\"", me, sg); r = MF("MsiInstallProductW", const WCHAR *, const WCHAR *)(p, cl); SAY("MsiInstallProduct=%u", r);
    { HANDLE h = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, o_, (DWORD)strlen(o_), &w, NULL); CloseHandle(h); } Sleep(20000); return 0;
}
static void grp_ca(int arg)
{
    int k, m; (void)arg; everyone(g_dir);
    for (k = 0; k < 8; k++) if (CASE("%s", vn[k].n)) { JOBOBJECT_EXTENDED_LIMIT_INFORMATION l; HANDLE j = CreateJobObjectW(NULL, NULL), p[2]; STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[1000], out[MAX_PATH], n[30], f[MAX_PATH]; char b[600]; int i; DWORD pid[2] = { 0, 0 }; ULONGLONG t0 = GetTickCount64();
        memset(&l, 0, sizeof l); l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE; SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l); GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(n, 30, L"s%d", k); path_in(sign, n); _snwprintf(n, 30, L"m%d.txt", k); path_in(out, n); _snwprintf(c, 1000, L"\"%ls\" jn_ %d \"%ls\" \"%ls\"", me, k, sign, out); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessW(me, c, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) { SKIPROW("member not started"); continue; } AssignProcessToJobObject(j, pi.hProcess); ResumeThread(pi.hThread);
        for (i = 0; i < 100; i++) { read_file(out, b, sizeof b); if (*b) break; Sleep(100); } o_[0] = 0; SAY("[%s after %llu s]", *b ? b : "the call has not returned", (GetTickCount64() - t0 + 500) / 1000); Sleep(1200); _snwprintf(f, MAX_PATH, L"%ls.act", sign); read_file(f, b, sizeof b); if (*b) { DWORD ap = 0; int in = 0, at = 0; sscanf(b, "%lu %d %n", &ap, &in, &at); SAY(" the DLL runs in %s%s, a process in %s job;", b + at, ap == pi.dwProcessId ? " (the caller itself)" : "", in ? "a" : "no"); } else if (vn[k].dll) SAY(" the DLL did not run;");
        for (m = 0; m < 2; m++) { int in = -1, at = 0; BOOL q = 0; p[m] = NULL; if (m && !vn[k].dll) continue; _snwprintf(f, MAX_PATH, L"%ls.c%d", sign, m + 1); read_file(f, b, sizeof b); SAY(" %s", m ? "child by ShellExecuteEx" : vn[k].dll ? "child by CreateProcess" : "child by WScript.Shell"); if (!*b) { SAY(" none;"); continue; } sscanf(b, "%lu %d %n", &pid[m], &in, &at); p[m] = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE, FALSE, pid[m]); IsProcessInJob(p[m], j, &q); SAY(" (%s, in %s job) in the caller's job=%d;", b + at, in ? "a" : "no", q); }
        CloseHandle(j); Sleep(600); for (m = 0; m < 2; m++) if (p[m]) { SAY(" job closed: child %d %s;", m + 1, WaitForSingleObject(p[m], 0) ? "lives" : "has ended"); TerminateProcess(p[m], 1); CloseHandle(p[m]); } TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); put_row(); }
}
static const Group groups3[] = { { "ca", grp_ca, 0, 0, 82000 } };
int main(int argc, char **argv)
{
    WCHAR **a; int n; (void)main355; (void)x_fx; (void)n_fx; a = CommandLineToArgvW(GetCommandLineW(), &n); if (n >= 3 && !wcscmp(a[1], L"jd_")) return child3(a[2]); if (n >= 5 && !wcscmp(a[1], L"jn_")) return member3(_wtoi(a[2]), a[3], a[4]);
    return frame_main(argc, argv, groups3, 1, "q1440jobs3");
}
