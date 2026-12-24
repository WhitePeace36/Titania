/*
 * sweep430_oracle.c - suite "q1440ovl27": refused and pending overlapped calls (questions of scans/wave4-overlapped.md); the rows are the lines of run27/ovl27.c.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#include "run27/one.h"
static void sv_work(int m) { (void)m; }
static void grp_ovl(int arg) { WCHAR f[MAX_PATH]; (void)arg; beside(f, L"ovl27.exe"); run_lines("call", f, L" ", g_dir, 15000); }
static const Group groups[] = { { "ovl", grp_ovl, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)restart_rows; (void)one; return frame_main(argc, argv, groups, 1, "q1440ovl27"); }
