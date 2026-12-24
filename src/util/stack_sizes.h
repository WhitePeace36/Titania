#pragma once
#include "pe_view.h"
#include <stddef.h>

/* The sizes of a program's stacks: of its threads, its pools' workers and its fibers. */

/* What the program's header said when it was loaded (tt_main_stack_start, process.cpp), for whoever is asked for no size. Never the
 * header in memory: a protection closes or wipes it (bug, UNL-7: the next thread ended the process, or got 1 MB instead of 8). */
extern size_t tt_program_stack_reserve, tt_program_stack_commit;

/* the reserve and commit sizes in an optional header with 88 readable bytes; false: it is none, nothing written */
static inline bool tt_pe_stack_sizes(const uint8_t *opt, uint64_t *rsv, uint64_t *com)
{
    const uint16_t magic = tt_pe_rd16(opt);
    if (magic == 0x20Bu) { *rsv = tt_pe_rd64(opt + 72); *com = tt_pe_rd64(opt + 80); return true; }
    if (magic == 0x10Bu) { *rsv = tt_pe_rd32(opt + 72); *com = tt_pe_rd32(opt + 76); return true; }
    return false;
}

/* The sizes of a stack: those given (0: none), else the program's, in the steps Windows makes, at least least_rsv and least_com. A
 * commit size above the reserve: as much, up to the next MB. False: beyond all numbers */
static inline bool tt_stack_sizes(size_t *rsv, size_t *com, size_t least_rsv, size_t least_com)
{
    if (!*rsv) *rsv = tt_program_stack_reserve;
    if (!*com) *com = tt_program_stack_commit;
    if (*rsv < least_rsv) *rsv = least_rsv;
    if (*com < least_com) *com = least_com;
    if (*com > SIZE_MAX - 0xFFFFFu || *rsv > SIZE_MAX - 0xFFFFu) return false;
    *com = (*com + 0xFFFu) & ~(size_t)0xFFFu;
    *rsv = (*rsv + 0xFFFFu) & ~(size_t)0xFFFFu;
    if (*com > *rsv) *rsv = (*com + 0xFFFFFu) & ~(size_t)0xFFFFFu;
    return true;
}
