/*
 * sweep438_oracle.c - suite "q1440known2": the groups list_* and dep of sweep437.
 */
#define Q437_PART
#include "sweep437_oracle.c"
static const Group groups[] = { { "dep", grp_dep, 0, 0, 20000 }, { "list_assembly", grp_list, 0, 0, 20000 }, { "list_file", grp_list, 1, 0, 15000 }, { "list_dependency", grp_list, 2, 0, 15000 }, { "list_security", grp_list, 3, 0, 15000 }, { "list_settings", grp_list, 4, 0, 15000 }, { "list_attribute", grp_list, 5, 0, 25000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)dog_off; (void)grp_own; (void)grp_unknown; return frame_main(argc, argv, groups, 7, "q1440known2"); }
