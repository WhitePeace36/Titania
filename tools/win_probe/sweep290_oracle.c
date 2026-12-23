/* sweep290_oracle.c - suite "q1440win6290": the group getobj of sweep268 alone (sweep283 with five groups lost its machines). Frame: q1440.h. */
#define Q268_PART
#include "sweep268_oracle.c"
static const Group groups[] = { { "getobj", grp_getobj, 0, 0, 12000 } };
int main(int argc, char **argv)
{
    (void)grp_menu; (void)grp_replace; (void)grp_owner; (void)grp_lang; (void)grp_show; (void)grp_cpsui;
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6290");
}
