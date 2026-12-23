/*
 * sweep285_oracle.c - suite "q1440win6c": the groups cpsui of sweep268, whose machines were lost when all ran in one suite.
 * Frame and output: see q1440.h.
 */
#define Q268_PART
#include "sweep268_oracle.c"
static const Group groups[] = { { "cpsui", grp_cpsui, 0, 0, 40000 } };
int main(int argc, char **argv)
{
    (void)grp_getobj; (void)grp_menu; (void)grp_replace; (void)grp_owner; (void)grp_lang; (void)grp_show;
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6c");
}
