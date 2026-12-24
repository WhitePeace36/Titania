#pragma once
/* What a process says about its handle table (sync.cpp), in the page the process list shares (proclist.cpp): how many handles
 * are open, kept up to date by the process itself, and where the table lies in its memory, from which another process reads
 * the rows when it wants a list of them (ntdll.cpp remote_handles). So a process does nothing for a list, and one that is
 * stopped, busy or hung is listed like any other. One layout for both runtimes. */
#include <stdint.h>
struct tt_handle_table {
    uint64_t handles, flags, access, stripes;      /* addresses in that process */
    uint16_t ptr, object, stripe, high_water;      /* sizeof(void *), tt_object, HandleStripe; high_water in the last one */
    /* offsets in tt_object */
    uint16_t type, refs, count, sh, kind, data, ir_timer, fd, is_dir, pid, thread, tid;
    uint16_t shobj_id, thread_tid;                 /* in tt_shobj, tt_thread */
    uint16_t pad[2];
    /* the slots behind those: an address per block of TT_HANDLE_BLOCK (0: none, always for the first), at which its objects lie,
     * and the distance of its access and flags (0 in the page of a runtime that has no blocks) */
    uint64_t blocks;
    uint32_t block_access, block_flags;
};
static_assert(sizeof(tt_handle_table) == 88, "one layout for 32- and 64-bit processes");
constexpr uint32_t TT_HANDLE_STRIPES = 64, TT_HANDLE_BLOCK = 65536, TT_MAX_HANDLES = 255 * TT_HANDLE_BLOCK;   /* (Windows: 16711680) */
struct alignas(64) tt_open_handles { uint32_t n, pad[15]; };   /* of one stripe: a cache line each */
void tt_handles_publish(tt_handle_table *t, tt_open_handles *open);   /* sync.cpp: *t filled in, open[TT_HANDLE_STRIPES] counted from now on */
