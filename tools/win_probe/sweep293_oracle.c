/* sweep293_oracle.c - suite "q1440win6293": the group owner of sweep268 alone (sweep283 with five groups lost its machines). Frame: q1440.h. */
#define Q268_PART
#include "sweep268_oracle.c"
static const Group groups[] = { { "owner", grp_owner, 0, 0, 15000 } };
int main(int argc, char **argv)
{
    (void)grp_getobj; (void)grp_menu; (void)grp_replace; (void)grp_lang; (void)grp_show; (void)grp_cpsui;
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6293");
}
