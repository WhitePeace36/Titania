/*
 * sweep429_oracle.c - suite "q1440eh28": a structured exception out of a destructor (EMK-2): which destructors still run (z, a, b, c: objects from outside to inside, !: the one that raises). Programs of sweep416.
 */
#define EH_CASES "k0", "k1", "k2", "k3", "l0", "l1", "l2", "l3"
#define EH_SUITE "q1440eh28"
#include "sweep416_oracle.c"
