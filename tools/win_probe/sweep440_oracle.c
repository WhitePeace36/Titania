/*
 * sweep440_oracle.c - suite "q1440pool28b": the groups timer, old, io and dll of sweep439.
 */
#define Q439_PART
#include "sweep439_oracle.c"
static const Group groups[] = { { "old", grp_old, 0, 0, 45000 }, { "timer", grp_timer, 0, 0, 30000 }, { "io", grp_io, 0, 0, 16000 }, { "dll", grp_dll, 0, 0, 15000 } };
int main(int argc, char **argv) { int r = child_mode(argc, argv); (void)grp_left; (void)grp_many; (void)grp_wait; return r >= 0 ? r : frame_main(argc, argv, groups, 4, "q1440pool28b"); }
