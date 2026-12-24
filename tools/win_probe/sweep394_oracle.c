/* sweep394_oracle.c - suite "q1440ofm1": the calls of sweep368 with refused arguments, made through the "_o_" names of ucrtbase.dll (CRU-1). Rows are named after the plain function. */
#include "o_forms.h"
#define main main_368
#define groups groups_368
#include "sweep368_oracle.c"
#undef main
#undef groups
static const Group groups[] = { { "handler", grp_calls, 2, 0, 12000 }, { "none", grp_calls, 0, 0, 65000 } };
int main(int argc, char **argv) { (void)main_368; return frame_main(argc, argv, groups, 2, "q1440ofm1"); }
