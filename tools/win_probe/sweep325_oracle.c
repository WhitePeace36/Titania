/*
 * sweep325_oracle.c - suite "q1440pairs3": scans/wave4-pairs-question-p4.cpp (set and get of process and thread values, last error against NTSTATUS), -p5.cpp (the same after
 * the end of the process), -p6.cpp (all ways to ask one value), -p7.cpp (A against W: registry, network, windows). Bytes in pairs_c.inc. Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "pairs_c.inc"
#include "bytes_run.inc"
static void grp_p4(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = " err="; drop(path_in(f, L"p4.exe"), x_p4, n_p4); run_lines("a", f, L"", g_dir, 12000); }
static void grp_p5(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = "] "; drop(path_in(f, L"p5.exe"), x_p5, n_p5); run_lines("a", f, L"", g_dir, 12000); }
static void grp_p6(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = "\x01"; drop(path_in(f, L"p6.exe"), x_p6, n_p6); run_lines("a", f, L"", g_dir, 12000); }
static void grp_p7(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = " | "; drop(path_in(f, L"p7.exe"), x_p7, n_p7); run_lines("a", f, L"", g_dir, 14000); }
static const Group groups[] = { { "p4", grp_p4, 0, 0, 14000 }, { "p5", grp_p5, 0, 0, 14000 }, { "p6", grp_p6, 0, 0, 14000 }, { "p7", grp_p7, 0, 0, 16000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440pairs3"); }
