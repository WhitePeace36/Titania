/* member.h - copies of this program as members of jobs; their text comes back through a file */
#include "../q20.h"
#include "../bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define BEGIN() (o_[0] = 0)
static WCHAR me_[MAX_PATH];
/* this program again with ARGS; in the jobs J and K (inner) from the start; out: its output or NULL */
static HANDLE member(const char *args, HANDLE j, HANDLE k, HANDLE out, DWORD fl, DWORD *pid, HANDLE *thread)
{
    STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[600]; if (!me_[0]) GetModuleFileNameW(NULL, me_, MAX_PATH); _snwprintf(c, 600, L"\"%ls\" m %hs", me_, args); memset(&si, 0, sizeof si); si.cb = sizeof si; if (out) { si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = out; }
    if (!CreateProcessW(me_, c, NULL, NULL, TRUE, CREATE_SUSPENDED | fl, NULL, NULL, &si, &pi)) { SAY(" start/%lu", GetLastError()); return NULL; }
    if (j && !AssignProcessToJobObject(j, pi.hProcess)) SAY(" assign/%lu", GetLastError());
    if (k && !AssignProcessToJobObject(k, pi.hProcess)) SAY(" assign2/%lu", GetLastError());
    if (pid) *pid = pi.dwProcessId;
    if (thread) *thread = pi.hThread; else { ResumeThread(pi.hThread); CloseHandle(pi.hThread); }
    return pi.hProcess;
}
static void over(HANDLE h) { TerminateProcess(h, 0xDEAD); WaitForSingleObject(h, 3000); CloseHandle(h); }
static HANDLE evt(const char *what, DWORD of) { char n[60]; snprintf(n, 60, "q29%s%lu", what, of); return CreateEventA(NULL, TRUE, FALSE, n); }
