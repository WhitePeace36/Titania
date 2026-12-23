/* sweep135_oracle.c - suite "q1440con": the console group of sweep133_oracle.c in a program of its own, because it needs all the time of one. */
#define main main_133
#define groups groups_133
#include "sweep133_oracle.c"
#undef main
#undef groups
static const Group groups[] = { { "con", grp_con, 0, 0, 80000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, 1, "q1440con"); }
