/*
 * sweep283_oracle.c - suite "q1440win6a": the groups getobj, menu, replace, owner, lang of sweep268, whose machines were lost when all ran in one suite.
 * Frame and output: see q1440.h.
 */
#define Q268_PART
#include "sweep268_oracle.c"
static const Group groups[] = { { "getobj", grp_getobj, 0, 0, 8000 }, { "menu", grp_menu, 0, 0, 8000 }, { "replace", grp_replace, 0, 0, 12000 }, { "owner", grp_owner, 0, 0, 12000 }, { "lang", grp_lang, 0, 0, 5000 } };
int main(int argc, char **argv)
{
    (void)grp_show; (void)grp_cpsui;
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6a");
}
