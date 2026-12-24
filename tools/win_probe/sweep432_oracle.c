/*
 * sweep432_oracle.c - suite "q1440eh29": EHV-2, EHV-3, EHW-4: the copy constructor raises with a catch (...) in the same function or an __except in between; longjmp from an inner catch block into the outer one. Programs of sweep416.
 */
#define EH_CASES "m0", "m0h", "m1h", "n0", "n0h", "n1h", "o0", "o0h", "o1h", "p0", "p0h"
#define EH_SUITE "q1440eh29"
#include "sweep416_oracle.c"
