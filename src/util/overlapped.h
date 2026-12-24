#pragma once
/* The OVERLAPPED of a call that may be refused. ReadFile, WriteFile, ReadFileScatter and WriteFileGather store STATUS_PENDING before
 * they ask the system, which leaves it alone when it refuses: a program that uses an OVERLAPPED again does not take the result of the
 * call before for this one (10.0.26100: RUN23-ANSWERS.md GK 4 and 7, RUN24-ANSWERS.md GY and HA, RUN26-ANSWERS.md IO 5). ReadFileEx
 * and WriteFileEx store nothing, and an Nt call has an IO_STATUS_BLOCK that a refusal does not touch.
 * After it every way to "succeeded" or "pending" has to complete the OVERLAPPED: whoever waits for it waits for ever. */
#include "guest_copy.h"

/* ov: NULL, or the program's (memory that cannot be written is found by the call itself) */
static inline __attribute__((always_inline)) void tt_ov_submit(void *ov)
{
    if (ov) tt_poke((ULONG_PTR *)ov, (ULONG_PTR)0x103 /* STATUS_PENDING */);
}
