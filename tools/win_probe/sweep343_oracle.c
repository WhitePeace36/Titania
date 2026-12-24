/*
 * sweep343_oracle.c - suite "q1440idle": the groups idle, idle2 and winexec of sweep342_oracle.c, which need nearly the whole time of a program.
 */
#define Q342_PART
#include "sweep342_oracle.c"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static const Group groups[] = { { "idle", grp_idle, 0, 0, 46000 }, { "idle2", grp_idle, 1, 0, 30000 }, { "winexec", grp_winexec, 0, 0, 46000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)grp_display; (void)grp_power; (void)grp_dump; if (argc > 2 && !strcmp(argv[1], "idle_")) return child(atoi(argv[2])); return frame_main(argc, argv, groups, 3, "q1440idle"); }
