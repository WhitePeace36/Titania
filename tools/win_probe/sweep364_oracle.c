/*
 * sweep364_oracle.c - suite "q1440unload": code and memory that go away while something still points to them.
 *   hdr      the header or the export page of a loaded DLL is closed, a guard page, zeroed or overwritten: GetProcAddress, LoadLibrary of a DLL that imports from it
 *   stack    the same with the program's own header (linked with a stack of 8 MB): stack of threads, pool threads and fibers made afterwards
 *   dll      FreeLibrary on itself in ATTACH and in a notification, ExitThread in DllMain, questions of a DLL about itself in DETACH      hook   hooks whose DLL is freed
 *   misc     large pages without the privilege, a heap in own memory that was freed
 * The program and its DLLs (unload_programs.inc) are built with MinGW, one start for each question. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include "unload_programs.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static WCHAR exe_[MAX_PATH];
/* u.exe with another SizeOfStackReserve (offset 72 of the optional header in both formats) */
static void files(DWORD reserve)
{
    WCHAR p[MAX_PATH]; BYTE *b = malloc(n_u); DWORD o; memcpy(b, x_u, n_u); o = *(DWORD *)(b + 0x3C); *(DWORD *)(b + o + 24 + 72) = reserve; _snwprintf(exe_, MAX_PATH, L"%ls\\u%lx.exe", g_dir, reserve >> 20);
    drop(exe_, b, n_u); drop(path_in(p, L"a.dll"), x_adll, n_adll); drop(path_in(p, L"b.dll"), x_bdll, n_bdll); free(b);
}
static void ask(const char *a, const char *b, const char *c, DWORD ms) { char w[120]; WCHAR l[160]; snprintf(w, sizeof w, "%s%s%s%s%s", a, *b ? "." : "", b, *c ? "." : "", c); _snwprintf(l, 160, L" %hs %hs %hs", a, b, c); run_lines(w, exe_, l, g_dir, ms); }
static void grp_hdr(int arg)
{
    static const char *const s[] = { "untouched", "closed", "guard", "exports_closed", "exports_guard", "e_lfanew", "zeroed", "filled_E7" }, *const o[] = { "GetProcAddress.name", "GetProcAddress.ordinal", "GetProcAddress.missing", "LoadLibrary" }; int i, k; (void)arg; files(0x100000);
    for (i = 0; i < 8; i++) for (k = 0; k < 4; k++) ask("hdr", s[i], o[k], 5000);
}
static void grp_stack(int arg)
{
    static const char *const s[] = { "untouched", "closed", "guard", "zeroed", "reserve_2MB", "commit_256KB" }, *const o[] = { "CreateThread", "CreateThread.commit_1MB", "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread", "_beginthreadex", "QueueUserWorkItem", "CreateThreadpool", "QueryThreadpoolStackInformation", "CreateTimerQueueTimer", "CreateFiber", "NtQueryInformationProcess.37", "LoadLibrary" }; int i, k; (void)arg; files(0x800000);
    for (i = 0; i < 6; i++) for (k = 0; k < 13; k++) ask("stack", s[i], o[k], 6000);
}
static void grp_dll(int arg) { static const char *const w[] = { "p", "q", "ql", "free_in_attach", "free_in_notification", "exit_in_attach", "exit_in_detach" }; int i; (void)arg; files(0x100000); for (i = 0; i < 7; i++) ask("dll", w[i], "", 9000); }
static void grp_hook(int arg) { (void)arg; files(0x100000); ask("hook", "cbt", "", 5000); ask("hook", "winevent", "", 5000); }
static void grp_misc(int arg) { (void)arg; files(0x100000); ask("large", "", "", 5000); ask("heap", "", "", 5000); }
static const Group groups[] = { { "u", grp_hdr, 0, 0, 25000 }, { "u", grp_stack, 0, 0, 40000 }, { "u", grp_dll, 0, 0, 30000 }, { "u", grp_hook, 0, 0, 12000 }, { "u", grp_misc, 0, 0, 12000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440unload"); }
