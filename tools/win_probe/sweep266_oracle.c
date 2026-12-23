/*
 * sweep266_oracle.c - suite "q1440cxx": question 308: a C++ exception (or an SEH one) that a destructor throws while the stack is unwound, x86.
 *   cxx   runs Titania's own test programs tests/msvceh32.exe and tests/cxxeh64/b-fh3/cxxeh64.exe (both i386, as data in cxx_programs.inc):
 *         what they print ("FAIL ... line N" = the check in that line does not hold on Windows) and their exit code
 * The same i386 programs in the x64 run. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "cxx_programs.inc"
static int drop(const WCHAR *f, const void *d, DWORD n) { DWORD w = 0; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) return 0; WriteFile(h, d, n, &w, NULL); CloseHandle(h); return w == n; }
static void grp_cxx(int arg)
{
    static const struct { const char *n; const WCHAR *exe, *a; } c[] = { { "msvceh32", L"msvceh32.exe", L"" }, { "cxxeh64_fh3", L"cxxeh64.exe", L"" }, { "cxxeh64_fh3.noexcept", L"cxxeh64.exe", L" noexcept" }, { "cxxeh64_fh3.dtorthrow", L"cxxeh64.exe", L" dtorthrow" }, { "cxxeh64_fh3.sehdtorthrow", L"cxxeh64.exe", L" sehdtorthrow" }, { "cxxeh64_fh3.nesteddtorthrow", L"cxxeh64.exe", L" nesteddtorthrow" } };
    WCHAR f[MAX_PATH], cmd[MAX_PATH + 60]; int i, ok; (void)arg; SetErrorMode(3); ok = drop(path_in(f, L"msvceh32.exe"), x_msvceh32, sizeof x_msvceh32) & drop(path_in(f, L"cxxeh64.exe"), x_cxxeh64, sizeof x_cxxeh64) & drop(path_in(f, L"cxxeh64_dll.dll"), x_dll, sizeof x_dll);
    for (i = 0; i < 6; i++) if (CASE("%s", c[i].n)) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r, w; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD code = 0, n, late; static char b[4000]; int at = 0, k; if (!ok) { SKIPROW("no_program"); continue; }
        CreatePipe(&r, &w, &sa, 65536); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = w; path_in(f, c[i].exe); _snwprintf(cmd, MAX_PATH + 60, L"\"%ls\"%ls", f, c[i].a);
        if (!CreateProcessW(f, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { g_ret = 0; g_err = GetLastError(); g_exc = 0; ROW("not_started"); CloseHandle(r); CloseHandle(w); continue; }
        CloseHandle(w); late = WaitForSingleObject(pi.hProcess, 8000); if (late) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &code); while (at < (int)sizeof b - 1 && ReadFile(r, b + at, (DWORD)(sizeof b - 1 - at), &n, NULL) && n) at += (int)n; b[at] = 0; for (k = 0; k < at; k++) if (b[k] == '\r' || b[k] == '\t') b[k] = ' '; else if (b[k] == '\n') b[k] = '/';
        g_ret = code; g_exc = 0; ROWST("%sexit_code=%lu printed: %s", late ? "ended_by_force_after_8_s " : "", code, b); CloseHandle(r); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}
static const Group groups[] = { { "cxx", grp_cxx, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440cxx"); }
