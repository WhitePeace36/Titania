/*
 * NT asynchronous I/O requests (nt_io.cpp): NtReadFile, NtWriteFile, NtDeviceIoControlFile and NtFsControlFile on a
 * handle opened for asynchronous I/O run on the same engine as the Win32 calls, which knows operations by their
 * OVERLAPPED. A tt_nt_req is that OVERLAPPED for a call that has an IO_STATUS_BLOCK, an event, an APC and an APC
 * context instead; tt_overlapped_complete recognises it by its address and completes the request the NT way.
 */
#pragma once
#include "titania.h"

struct alignas(64) tt_nt_req {
    struct { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; } ov;   /* first: what the engine sees */
    void *iosb;
    tt_object *ev;             /* a reference; the program may close its handle meanwhile */
    tt_object *file;           /* a reference when !ev: decrements file->nt_busy on completion/failure */
    void *apc, *ctx;
    tt_thread *thread;         /* the APC's target (pinned) */
    LONG refs;                 /* the issuing call and the completion (+ temporary cancel pin) */
    bool completed;
    uint8_t shard;             /* owning req_shards[] index (nt_io.cpp) */
    tt_nt_req *next;           /* free list (shard lock) */
    tt_nt_req *hnext, **hpprev;/* live iosb hash chain (shard lock) */
};
static_assert(offsetof(tt_nt_req, ov) == 0 && alignof(tt_nt_req) == 64 && (sizeof(tt_nt_req) % 64) == 0,
              "tt_nt_req must be cache-line aligned with ov at offset 0");
#ifdef __x86_64__
constexpr size_t TT_NT_REQS = 65536;
#else
constexpr size_t TT_NT_REQS = 16384;
#endif
extern tt_nt_req tt_nt_reqs[TT_NT_REQS];
extern LONG tt_nt_req_live;

static inline bool tt_is_nt_req(const void *ov) { return (uintptr_t)ov - (uintptr_t)tt_nt_reqs < sizeof tt_nt_reqs; }
/* a request for an NT call (o: the file/socket object; off: the file offset); resets the event. NULL: too many are pending (STATUS_INSUFFICIENT_RESOURCES) */
tt_nt_req *tt_nt_req_begin(tt_object *o, void *iosb, tt_object *ev, void *apc, void *ctx, int64_t off);
/* the issuing call is through: ok, or the Win32 error it failed with. Returns the NT call's status */
NTSTATUS tt_nt_req_end(tt_nt_req *r, bool ok, DWORD error, NTSTATUS failed);
/* tt_overlapped_complete's part for a request; any thread */
void tt_nt_req_complete(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes, bool sync_success);
/* complete a cancelled IOCP-only request without writing user IO_STATUS_BLOCK (Win11 shared-handle close) */
void tt_nt_req_complete_iocp_only(tt_object *o, tt_nt_req *r, DWORD status, ULONG_PTR bytes);
/* silently release a request without touching user IO_STATUS_BLOCK, event, or port */
void tt_nt_req_abandon(tt_nt_req *r);
/* an I/O APC: fn(ctx, IO_STATUS_BLOCK *, 0); any thread */
void tt_nt_queue_apc(tt_thread *t, void *fn, void *ctx, void *iosb);
/* the engine's OVERLAPPED for what NtCancelIoFileEx/CancelIoEx were given (an IO_STATUS_BLOCK of a pending request, or itself).
 * When a request slot is returned, *pin holds an extra reference so it cannot be reused until tt_nt_req_unpin(*pin). */
void *tt_nt_req_find_pin(void *iosb, tt_nt_req **pin);
size_t tt_nt_req_find_pin_all(void *iosb, tt_nt_req **out, size_t max);
void tt_nt_req_unpin(tt_nt_req *r);

/* A store the program's memory may refuse: it freed its OVERLAPPED or IO_STATUS_BLOCK with the operation pending. release: in order
 * with everything before and after it (what the "operation is over" word needs) */
template <bool release = false, typename T> static inline __attribute__((always_inline)) bool tt_poke(T *p, T v)
{
    static_assert(sizeof(T) == 4 || sizeof(T) == sizeof(void *));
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
/* fault-safe write into user memory (e.g. from the reactor thread, where memory may be unmapped concurrently) */
static inline bool tt_poke_copy(void *dst, const void *src, size_t n)
{
    if (!n) return true;
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    size_t rem = n;
    int ok;
    __asm__ volatile(
        "cld\n\t"
        "1: rep movsb\n\t"
        "movl $1, %0\n\t"
        "jmp 3f\n\t"
        "2: xorl %0, %0\n\t"
        "3:\n\t"
        ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
        : "=&r"(ok), "+S"(s), "+D"(d), "+c"(rem)
        :
        : "memory", "cc");
    return ok != 0;
}
/* a finished operation's result into its OVERLAPPED: Internal last, it says the operation is over */
static inline __attribute__((always_inline)) void tt_ov_store(void *ov, DWORD status, ULONG_PTR bytes)
{
    ULONG_PTR *w = (ULONG_PTR *)ov;
    if (tt_poke(w + 1, bytes)) tt_poke<true>(w, (ULONG_PTR)status);
}
/* a synchronous handle's transfer on o that may block in tt::SyncIo (iocp.cpp): CancelIoEx(h, NULL) from another thread
 * ends it with ERROR_OPERATION_ABORTED, as Windows cancels every IRP on the file object, synchronous ones too (bug: only
 * CancelSynchronousIo reached it; Go's os.File.Close of a pipe cancels the blocked reader that way, then waits for it) */
struct tt_sio_on {
    tt_object *o;
    tt_thread *t;   /* NULL: not registered (no object, or a thread without a TEB, which tt::SyncIo does not mark) */
    tt_sio_on *prev, *next;
    explicit tt_sio_on(tt_object *obj);
    ~tt_sio_on();
    tt_sio_on(const tt_sio_on &) = delete;
    tt_sio_on &operator=(const tt_sio_on &) = delete;
};
