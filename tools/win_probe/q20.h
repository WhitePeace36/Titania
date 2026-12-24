/* q20.h - what the oracles from sweep305 on share: the text of a row, NT calls, privileges, services that work for a group, small PE files. */
#pragma once
#include "q1440.h"
#include <sddl.h>
static char o_[5600];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
#define BAD ((void *)0x1000)
static __inline void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
/* a call inside a row: its result or the exception, the last error when it was set */
#define ASK(n, expr) do { CALL((DWORD)(ULONG_PTR)(expr)); if (g_exc) SAY(" %s=EXC:%08lX", n, (unsigned long)g_exc); else { SAY(" %s=%lX", n, (unsigned long)g_ret); if (g_err != SEED) SAY("/%lu", (unsigned long)g_err); } g_exc = 0; } while (0)
/* TRUE/FALSE calls: "yes" or the last error */
#define YES(n, expr) do { CALL(!!(expr)); if (g_exc) SAY(" %s=EXC:%08lX", n, (unsigned long)g_exc); else if (g_ret) SAY(" %s=yes", n); else if (g_err == SEED) SAY(" %s=no/kept", n); else SAY(" %s=no/%lu", n, (unsigned long)g_err); g_exc = 0; } while (0)
#define NT(ret, name, ...) ((ret (NTAPI *)(__VA_ARGS__))GET(g_nt, name))
static __inline void ustr(UStr *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(2 * wcslen(s)); u->MaximumLength = (USHORT)(u->Length + 2); }
static __inline OAttr *oattr(OAttr *o, UStr *u, const WCHAR *name, HANDLE root, ULONG at, void *sd) { memset(o, 0, sizeof *o); o->Length = sizeof *o; o->RootDirectory = root; if (name) { ustr(u, name); o->ObjectName = u; } o->Attributes = at; o->Sd = sd; return o; }
/* 0 enable, 1 disable, 2 remove; TRUE when the token has it */
static __inline int privilege(const char *n, int how) { HANDLE t; TOKEN_PRIVILEGES p; BOOL b; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return 0; p.PrivilegeCount = 1; LookupPrivilegeValueA(NULL, n, &p.Privileges[0].Luid); p.Privileges[0].Attributes = how == 0 ? SE_PRIVILEGE_ENABLED : how == 1 ? 0 : SE_PRIVILEGE_REMOVED; SetLastError(0); b = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL); b = b && !GetLastError(); CloseHandle(t); return b; }
static __inline void *sd_of_text(const char *s) { PSECURITY_DESCRIPTOR d = NULL; ConvertStringSecurityDescriptorToSecurityDescriptorA(s, 1, &d, NULL); return d; }
static __inline DWORD granted(HANDLE h) { ULONG b[14] = { 0 }; NT(LONG, "NtQueryObject", HANDLE, ULONG, void *, ULONG, ULONG *)(h, 0, b, sizeof b, NULL); return b[1]; }
static __inline void everyone(const WCHAR *path) { WCHAR c[2 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, 2 * MAX_PATH, L"icacls.exe \"%ls\" /grant *S-1-1-0:(OI)(CI)F /q", path); if (CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 8000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } }

#include "q20pe.h"
/* ---- a service that does a group's work: writes "key<TAB>text" lines into a file ---- */
static SERVICE_STATUS_HANDLE sv_h; static WCHAR sv_name[64], sv_file[MAX_PATH]; static FILE *sv_out;
static void sv_work(int mode); static int sv_mode;
static void sv_state(DWORD st) { SERVICE_STATUS s; memset(&s, 0, sizeof s); s.dwServiceType = SERVICE_WIN32_OWN_PROCESS; s.dwCurrentState = st; s.dwWaitHint = 5000; SetServiceStatus(sv_h, &s); }
static DWORD WINAPI sv_ctl(DWORD c, DWORD t, void *d, void *x) { (void)c; (void)t; (void)d; (void)x; return 0; }
static void WINAPI sv_main(DWORD n, WCHAR **v) { (void)n; (void)v; g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll"); sv_h = RegisterServiceCtrlHandlerExW(sv_name, sv_ctl, NULL); sv_state(SERVICE_RUNNING); sv_out = _wfopen(sv_file, L"wb"); if (sv_out) { seh_init(); sv_work(sv_mode); fprintf(sv_out, "end\tend\n"); fclose(sv_out); } sv_state(SERVICE_STOPPED); }
static __inline int sv_run(int argc, char **argv) { SERVICE_TABLE_ENTRYW t[2] = { { sv_name, sv_main }, { NULL, NULL } }; if (argc < 5 || strcmp(argv[1], "svc")) return 0; MultiByteToWideChar(CP_ACP, 0, argv[2], -1, sv_name, 64); MultiByteToWideChar(CP_ACP, 0, argv[3], -1, sv_file, MAX_PATH); sv_mode = atoi(argv[4]); StartServiceCtrlDispatcherW(t); return 1; }
/* runs this program as a service of the account, then gives a row for each line it wrote */
static __inline void sv_rows(const char *pre, const WCHAR *account, int mode, const WCHAR *needs /* privileges, double NUL */)
{
    WCHAR exe[MAX_PATH], out[MAX_PATH], nm[64], c[3 * MAX_PATH]; char l[6000]; SC_HANDLE m, s = NULL; SERVICE_STATUS st; DWORD e = 0, t0 = GetTickCount(); FILE *f = NULL; int i;
    _snwprintf(nm, 64, L"q1440s_%lu_%d", GetCurrentProcessId(), mode); _snwprintf(exe, MAX_PATH, L"%ls\\svc%d.exe", g_dir, mode); _snwprintf(out, MAX_PATH, L"%ls\\svc%d.txt", g_dir, mode); everyone(g_dir); CopyFileW(g_exe[0][0] ? g_exe[0] : L"", exe, FALSE); if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) { WCHAR me[MAX_PATH]; GetModuleFileNameW(NULL, me, MAX_PATH); CopyFileW(me, exe, FALSE); } _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" svc %ls \"%ls\" %d", exe, nm, out, mode);
    m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS); if (m) s = CreateServiceW(m, nm, nm, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, c, NULL, NULL, NULL, account, NULL); e = s ? 0 : GetLastError();
    if (s && needs) { SERVICE_REQUIRED_PRIVILEGES_INFOW r; r.pmszRequiredPrivileges = (WCHAR *)needs; ChangeServiceConfig2W(s, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &r); }
    if (s && !StartServiceW(s, 0, NULL)) e = GetLastError();
    if (s && !e) { do Sleep(50); while (QueryServiceStatus(s, &st) && st.dwCurrentState != SERVICE_STOPPED && GetTickCount() - t0 < 20000); f = _wfopen(out, L"rb"); }
    if (CASE("%s.the_service", pre)) { o_[0] = 0; SAY("start=%lu after=%s", e, f ? "a file" : "no file"); put_row(); }
    while (f && fgets(l, sizeof l, f)) { char *t = strchr(l, '\t'); if (!t) continue; *t++ = 0; t[strcspn(t, "\r\n")] = 0; if (CASE("%s.%s", pre, l)) { o_[0] = 0; SAY("%s", t); put_row(); } }
    if (f) fclose(f); if (s) { DeleteService(s); CloseServiceHandle(s); } if (m) CloseServiceHandle(m); for (i = 0; i < 20 && !DeleteFileW(exe) && GetLastError() != 2; i++) Sleep(100);
}
