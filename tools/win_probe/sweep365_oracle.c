/*
 * sweep365_oracle.c - suite "q1440exc3": fibers, single steps, C and C++ runtimes, dumps, SSE exceptions with old flags, unwinding of functions without a prologue.
 *   fiber    size of the stack of a fiber in programs linked with 1 and 8 MB; how many there can be; MXCSR and x87 word      step    trap flag through an API, two breakpoints on one address
 *   crt      signal handlers of a second thread, second argument of a SIGFPE handler      cxx     five C++ cases in the ABI of cl /EHa with vcruntime140.dll and with msvcrt.dll, terminate handlers
 *   dump     MiniDumpWriteDump while another thread holds a heap      mx       codes of SSE exceptions, MXCSR with flags of before      unw   RtlVirtualUnwind at jumps, x64
 * The programs (unload_programs.inc, cxx2_programs.inc) are built with MinGW and clang, one start for each question. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#include "unload_programs.inc"
#include "cxx2_programs.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static WCHAR exe_[MAX_PATH];
static void files(DWORD reserve)
{
    BYTE *b = malloc(n_u); DWORD o; memcpy(b, x_u, n_u); o = *(DWORD *)(b + 0x3C); *(DWORD *)(b + o + 24 + 72) = reserve; _snwprintf(exe_, MAX_PATH, L"%ls\\u%lx.exe", g_dir, reserve >> 20); drop(exe_, b, n_u); free(b);
}
static void ask(const char *name, const char *args, DWORD ms) { WCHAR l[160]; _snwprintf(l, 160, L" %hs", args); run_lines(name, exe_, l, g_dir, ms); }
static void grp_fiber(int arg)
{
    (void)arg; files(0x100000); ask("linked_with_1MB", "fibers", 8000); files(0x800000); ask("linked_with_8MB", "fibers", 8000); files(0x100000); ask("CreateFiberEx(4K,64K)", "fibercount", 20000);
    ask("float.caller_0.fiber_0", "fpu 0 0", 4000); ask("float.caller_1.fiber_0", "fpu 1 0", 4000); ask("float.caller_0.fiber_1", "fpu 0 1", 4000); ask("float.caller_1.fiber_1", "fpu 1 1", 4000);
}
static void grp_step(int arg) { (void)arg; files(0x100000); ask("none", "step none", 8000); ask("GetTickCount", "step GetTickCount", 8000); ask("GetCurrentProcessId", "step GetCurrentProcessId", 8000); ask("NtYieldExecution", "step NtYieldExecution", 8000); ask("Dr0_and_Dr1", "dr 2", 4000); ask("Dr0_Dr1_Dr2", "dr 3", 4000); ask("Dr0_then_Dr1", "dr 1", 4000); }
static void grp_crt(int arg) { (void)arg; files(0x100000); ask("ucrtbase", "crt ucrtbase.dll", 5000); ask("msvcrt", "crt msvcrt.dll", 5000); }
static void grp_cxx(int arg)
{
    static const char *const c[] = { "a80000003", "aD", "a80000004", "a80000001", "a40010005", "aC0000005", "aC0000094", "aC00000FD", "aE0001234", "bE0001234", "bC0000005", "c0", "cC0000005", "cE0001234", "d", "e", "tt", "tr", "ts", "ut", "ur", "vt", "vr" }; WCHAR p[2][MAX_PATH], l[40]; char n[60]; int i, k;
    (void)arg; drop(path_in(p[0], L"xnew.exe"), x_xnew, n_xnew); drop(path_in(p[1], L"xold.exe"), x_xold, n_xold); for (k = 0; k < 2; k++) for (i = 0; i < 23; i++) { snprintf(n, sizeof n, "%s.%s", k ? "msvcrt" : "vcruntime140", c[i]); _snwprintf(l, 40, L" %hs", c[i]); run_lines(n, p[k], l, g_dir, 4000); }
}
static void grp_dump(int arg) { static const char *const w[] = { "none", "none_f", "other", "process", "process_f", "process_c", "process_c_f" }; char a[60]; files(0x100000); snprintf(a, sizeof a, "dump %s", w[arg]); ask(w[arg], a, 6000); }
static void grp_mx(int arg) { (void)arg; files(0x100000); ask("mx", "mx", 5000); if (sizeof(void *) == 8) ask("unw", "unw", 5000); }
static const Group groups[] = { { "mx", grp_mx, 0, 0, 12000 }, { "fiber", grp_fiber, 0, 0, 30000 }, { "step", grp_step, 0, 0, 25000 }, { "crt", grp_crt, 0, 0, 10000 }, { "cxx", grp_cxx, 0, 0, 40000 },
    { "dump", grp_dump, 0, 0, 8000 }, { "dump", grp_dump, 1, 0, 8000 }, { "dump", grp_dump, 2, 0, 8000 }, { "dump", grp_dump, 3, 0, 8000 }, { "dump", grp_dump, 4, 0, 8000 }, { "dump", grp_dump, 5, 0, 8000 }, { "dump", grp_dump, 6, 0, 8000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440exc3"); }
