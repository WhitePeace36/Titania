/*
 * NT asynchronous I/O requests (nt_io.cpp): NtReadFile, NtWriteFile, NtDeviceIoControlFile and NtFsControlFile on a
 * handle opened for asynchronous I/O run on the same engine as the Win32 calls, which knows operations by their
 * OVERLAPPED. A tt_nt_req is that OVERLAPPED for a call that has an IO_STATUS_BLOCK, an event, an APC and an APC
 * context instead; tt_overlapped_complete recognises it by its address and completes the request the NT way.
 */
#pragma once
#include "titania.h"

struct tt_nt_req {
    struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } ov;   /* first: what the engine sees */
    void *iosb;
    tt_object *ev;             /* a reference; the program may close its handle meanwhile */
    void *apc, *ctx;
    tt_thread *thread;         /* the APC's target (pinned) */
    LONG refs;                 /* the issuing call and the completion */
    bool completed;
    tt_nt_req *next;           /* free list */
};
constexpr size_t TT_NT_REQS = 4096;
extern tt_nt_req tt_nt_reqs[TT_NT_REQS];
extern LONG tt_nt_req_live;

static inline bool tt_is_nt_req(const void *ov) { return (uintptr_t)ov - (uintptr_t)tt_nt_reqs < sizeof tt_nt_reqs; }
/* a request for an NT call (off: the file offset); resets the event. NULL: too many are pending (STATUS_INSUFFICIENT_RESOURCES) */
tt_nt_req *tt_nt_req_begin(void *iosb, tt_object *ev, void *apc, void *ctx, int64_t off);
/* the issuing call is through: ok, or the Win32 error it failed with. Returns the NT call's status */
NTSTATUS tt_nt_req_end(tt_nt_req *r, bool ok, DWORD error, NTSTATUS failed);
/* tt_overlapped_complete's part for a request; any thread */
void tt_nt_req_complete(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes, bool sync_success);
/* an I/O APC: fn(ctx, IO_STATUS_BLOCK *, 0); any thread */
void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
/* the engine's OVERLAPPED for what NtCancelIoFileEx/CancelIoEx were given (an IO_STATUS_BLOCK of a pending request, or itself) */
void *tt_nt_req_find(void *iosb);

/* A store the program's memory may refuse: it freed its OVERLAPPED or IO_STATUS_BLOCK with the operation pending. release: in order
 * with everything before and after it (what the "operation is over" word needs) */
template <bool release = false, typename T> static inline __attribute__((always_inline)) bool tt_poke(T *p, T v)
{
    static_assert(sizeof(T) == 4 || sizeof(T) == sizeof(void *));
    if ((uintptr_t)p > tt_probe_user_max()) return false;
    if constexpr (release)
        __asm__ goto("1: xchg %0, (%1)\n"
                     ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                     : "+r"(v) : "r"(p) : "memory" : fault);
    else
        __asm__ goto("1: mov %1, (%0)\n"
                     ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                     : : "r"(p), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
/* a finished operation's result into its OVERLAPPED: Internal last, it says the operation is over */
static inline __attribute__((always_inline)) void tt_ov_store(void *ov, DWORD status, ULONG_PTR bytes)
{
    ULONG_PTR *w = (ULONG_PTR *)ov;
    if (tt_poke(w + 1, bytes)) tt_poke<true>(w, (ULONG_PTR)status);
}
