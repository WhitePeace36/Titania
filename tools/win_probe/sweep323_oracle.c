/*
 * sweep323_oracle.c - suite "q1440pairs1": A against W functions: scans/wave4-pairs-question-p1.cpp (every size of a buffer), in sweep333 -p2.cpp (every kind of text) and -p4.cpp (last error against
 * NTSTATUS, process and thread values). The programs travel as bytes (pairs_a.inc, built with MinGW). Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "pairs_a.inc"
#include "bytes_run.inc"
#ifndef Q323_SUITE
#define Q323_SUITE "q1440pairs1"
#define Q323_GROUPS { "p1", grp_p1, 0, 0, 80000 }
#endif
static __inline void grp_p1(int arg) { WCHAR f[MAX_PATH]; (void)arg; drop(path_in(f, L"p1.exe"), x_p1, n_p1); restart_rows(f, 0, 90, NULL); }
static __inline void grp_p2(int arg) { WCHAR f[MAX_PATH]; (void)arg; drop(path_in(f, L"p2.exe"), x_p2, n_p2); restart_rows(f, 0, 90, NULL); }
static __inline void grp_p4(int arg) { WCHAR f[MAX_PATH]; (void)arg; drop(path_in(f, L"p4.exe"), x_p4, n_p4); restart_rows(f, 0, 30, NULL); }
static const Group groups[] = { Q323_GROUPS };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)run_lines; (void)grp_p1; (void)grp_p2; (void)grp_p4; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, Q323_SUITE); }
