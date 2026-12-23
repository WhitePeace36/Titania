/*
 * sweep244_oracle.c - suite "q1440emb": question 299: Titania's own test of child windows in another process's window, run on Windows with its log.
 *   log   one row per line that the test prints: 0 = child of another thread, 1 = child of another process, 3 = the window of a third process
 * The test: embedded_paint.inc. Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#endif
#include "embedded_paint.inc"
static void grp_log(int arg)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR me[MAX_PATH], cmd[MAX_PATH + 40], f[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; static char b[60000]; char *l, *e; DWORD n = 0, code = 99, w; HANDLE h; int i = 0, first; (void)arg;
    path_in(f, L"emb.txt"); if (CASE("run")) {
        SetEnvironmentVariableA("EMBPAINT_LOG", "1"); GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" emb", me); memset(&si, 0, sizeof si); si.cb = sizeof si; h = CreateFileW(f, GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h;
        if (!CreateProcessW(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { SKIPROW("no_process"); return; } w = WaitForSingleObject(pi.hProcess, 22000); if (w) TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 2000); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(h); g_ret = (LONG)code; g_err = SEED; ROW("the exit code; %s", w ? "ended after 22 s" : "it came back"); }
    h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); } b[n] = 0;
    for (l = b; *l; l = e) { char *c; e = strchr(l, '\n'); if (e) *e++ = 0; else e = l + strlen(l); if ((c = strchr(l, '\r'))) *c = 0; for (c = l; *c; c++) if (*c == '\t') *c = ' '; first = CASE("%03d", ++i); if (first) { g_ret = 0; g_err = SEED; ROW("%s", l); } }
}
static const Group groups[] = { { "log", grp_log, 0, 0, 60000 } };
int main(int argc, char **argv) { if (argc == 2 && !strcmp(argv[1], "emb")) setvbuf(stdout, NULL, _IONBF, 0); if (argc == 2 && !strcmp(argv[1], "emb")) return emb_main(1, argv); if (argc == 3 && (!strcmp(argv[1], "kid") || !strcmp(argv[1], "third"))) return emb_main(argc, argv); (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440emb"); }
