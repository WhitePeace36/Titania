/*
 * sweep323_oracle.c - suite "q1440pairs1": A against W functions, scans/wave4-pairs-question-p1.cpp (every size of a buffer) and -p2.cpp (every kind of text).
 * The programs travel as bytes (pairs_a.inc, built with MinGW). Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "pairs_a.inc"
#include "bytes_run.inc"
static void grp_p1(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = " | "; drop(path_in(f, L"p1.exe"), x_p1, n_p1); run_lines("a", f, L" all", g_dir, 12000); }
static void grp_p2(int arg) { WCHAR f[MAX_PATH]; (void)arg; sep = " A "; drop(path_in(f, L"p2.exe"), x_p2, n_p2); run_lines("a", f, L" all", g_dir, 12000); }
static const Group groups[] = { { "p1", grp_p1, 0, 0, 14000 }, { "p2", grp_p2, 0, 0, 14000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440pairs1"); }
