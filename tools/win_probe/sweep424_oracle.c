/*
 * sweep424_oracle.c - suite "q1440prc27b": the group nt of sweep419 with the right attribute (PRC-3), and how a process ends whose loader lock belongs to an ended thread (PIP-9).
 */
#define Q419_PART
#include "sweep419_oracle.c"
/* the child: "die HOW END" */
static int die(int how, int end)
{
    char n[40]; WCHAR f[MAX_PATH]; HANDLE r = NULL, ev = CreateEventA(NULL, TRUE, FALSE, NULL); snprintf(n, 40, "Q27here%lu", GetCurrentProcessId()); here = CreateEventA(NULL, FALSE, FALSE, n); snprintf(n, 40, "Q27go%lu", GetCurrentProcessId()); go = CreateEventA(NULL, TRUE, TRUE, n);
    SetEnvironmentVariableA("Q27_b27", how & 1 ? "qa" : "qd"); beside(f, L"b27.dll"); if (!LoadLibraryW(f)) return 90; ResetEvent(go); r = CreateThread(NULL, 0, t_nothing, ev, 0, NULL); if (WaitForSingleObject(here, 3000)) return 91; if (how < 2) { TerminateThread(r, 9); WaitForSingleObject(r, 1000); } SetEvent(go); if (how >= 2) { SetEnvironmentVariableA("Q27_b27", "q"); }
    if (end == 0) ExitProcess(0x51); if (end == 1) TerminateProcess(GetCurrentProcess(), 0x52); if (end == 2) FreeLibrary(GetModuleHandleA("b27.dll")); return 0x53;
}
static void grp_exit(int arg)
{
    static const char *const h[] = { "terminated_in_DLL_THREAD_DETACH", "terminated_in_DLL_THREAD_ATTACH", "stays_in_DLL_THREAD_DETACH", "stays_in_DLL_THREAD_ATTACH" }, *const e[] = { "ExitProcess", "TerminateProcess", "FreeLibrary_and_return_from_main" }; int i, k; WCHAR me[MAX_PATH]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < 4; i++) for (k = 0; k < 3; k++) if (CASE("%s.%s", h[i], e[k])) { char a[40]; DWORD t = GetTickCount(); o_[0] = 0; snprintf(a, 40, "die %d %d", i, k); one(me, a, 700 + i * 10 + k, 4000, 100); t = GetTickCount() - t; SAY(" %s", t < 1000 ? "at_once" : t < 4000 ? "after_1_to_4_s" : "NOT_WITHIN_4_S"); put_row(); }
}
static const Group groups[] = { { "nt", grp_nt, 0, 0, 40000 }, { "exit", grp_exit, 0, 0, 40000 } };
int main(int argc, char **argv) { SetEnvironmentVariableA("Q27_quiet", "1"); (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)one; (void)restart_rows; (void)tid2; (void)grp_detach; (void)grp_pipe; (void)grp_busy; (void)grp_kinds; (void)grp_ansi; if (argc == 4 && !strcmp(argv[1], "die")) return die(atoi(argv[2]), atoi(argv[3])); return frame_main(argc, argv, groups, 2, "q1440prc27b"); }
