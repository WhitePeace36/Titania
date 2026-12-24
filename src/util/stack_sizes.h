#pragma once
#include "pe_view.h"
#include <stddef.h>

/* The sizes of a program's stacks: of its threads, its pools' workers and its fibers (recorded: sweep252, 364 and 365). */

/* what the program's header said when it was loaded (tt_main_stack_start, process.cpp): for the default pool's workers and for
 * threads that the runtime starts */
extern size_t tt_program_stack_reserve, tt_program_stack_commit;

/* What the header says now, for a size not given (0): for each thread, fiber and pool that the program makes, as on Windows. The
 * program may have closed or wiped it (bug, UNL-7: the call ended the process): STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION
 * or STATUS_INVALID_IMAGE_FORMAT, nothing written */
NTSTATUS tt_program_stack_now(SIZE_T *rsv, SIZE_T *com);

/* the reserve and commit sizes in an optional header with 88 readable bytes; false: it is none, nothing written */
static inline bool tt_pe_stack_sizes(const uint8_t *opt, uint64_t *rsv, uint64_t *com)
{
    const uint16_t magic = tt_pe_rd16(opt);
    if (magic == 0x20Bu) { *rsv = tt_pe_rd64(opt + 72); *com = tt_pe_rd64(opt + 80); return true; }
    if (magic == 0x10Bu) { *rsv = tt_pe_rd32(opt + 72); *com = tt_pe_rd32(opt + 76); return true; }
    return false;
}

/* The sizes of a stack in the steps Windows makes: the reserve 64 KB, but the next MB for a commit size that fills it. 0: the size
 * kept above. least_com: what is committed at least. False: beyond all numbers */
static inline bool tt_stack_sizes(size_t *rsv, size_t *com, size_t least_com)
{
    if (!*rsv) *rsv = tt_program_stack_reserve;
    if (!*com) *com = tt_program_stack_commit;
    const bool whole = *com >= *rsv;
    if (*com < least_com) *com = least_com;
    if (*com > SIZE_MAX - 0xFFFFFu || *rsv > SIZE_MAX - 0xFFFFu) return false;
    *com = (*com + 0xFFFu) & ~(size_t)0xFFFu;
    *rsv = whole ? (*com + 0xFFFFFu) & ~(size_t)0xFFFFFu : (*rsv + 0xFFFFu) & ~(size_t)0xFFFFu;
    return true;
}
