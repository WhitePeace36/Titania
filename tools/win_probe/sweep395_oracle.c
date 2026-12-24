/* sweep395_oracle.c - suite "q1440ofm2": the calls of sweep341 with refused arguments, made through the "_o_" names of ucrtbase.dll (CRU-1). Rows are named after the plain function. */
#include "o_forms.h"
#define Q341_PART
#include "sweep341_oracle.c"
static const Group groups[] = { { "handler", grp_crt, 1, 0, 15000 }, { "none", grp_crt, 0, 0, 60000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)grp_byhandle; (void)grp_strict; return frame_main(argc, argv, groups, 2, "q1440ofm2"); }
