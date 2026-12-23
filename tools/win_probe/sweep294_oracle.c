/* sweep294_oracle.c - suite "q1440win6294": the group lang of sweep268 alone (sweep283 with five groups lost its machines). Frame: q1440.h. */
#define Q268_PART
#include "sweep268_oracle.c"
static const Group groups[] = { { "lang", grp_lang, 0, 0, 8000 } };
int main(int argc, char **argv)
{
    (void)grp_getobj; (void)grp_menu; (void)grp_replace; (void)grp_owner; (void)grp_show; (void)grp_cpsui;
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6294");
}
