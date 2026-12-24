/* sweep332_oracle.c - suite "q1440left2": SCRO-13 Redirect and DW-8 of sweep319 as corrected. Frame and output: q1440.h, q20.h. */
#define Q319_PART
#include "sweep319_oracle.c"
static const Group groups[] = { { "ink", grp_ink, 0, 0, 8000 }, { "redirect", grp_redirect, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)grp_bad; (void)grp_procs; (void)grp_gl; (void)grp_shell; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440left2"); }
