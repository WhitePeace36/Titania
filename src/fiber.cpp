/*
 * Fibers: cooperative contexts on their own stacks (job systems in engines use them).
 *
 * The switch saves only the SysV callee-saved registers (rbx, rbp, r12-r15, MXCSR, x87 control
 * word): SwitchToFiber is an ms_abi function calling a SysV routine, so the compiler already keeps
 * rsi, rdi and xmm6-15 in SwitchToFiber's own frame, which lives on the fiber's stack. No signal
 * mask syscall (unlike swapcontext), so a switch costs a few dozen nanoseconds.
 *
 * Per fiber, as on Windows: the TEB stack bounds (StackBase/StackLimit/DeallocationStack), the
 * fiber pointer (NtTib.FiberData, read by GetCurrentFiber/GetFiberData) and the FLS values.
 */
#include "titania.h"
#define FIBER_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "nt_hook_call.h"
#include "stack_room.h"
#include "util/stack_sizes.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/try_alloc.h"
#include "util/wow64_mirror.h"
#include "util/sysv_lock.h"
#include <unordered_set>
#include <vector>

#ifdef __x86_64__
#define TEB_FiberData    0x020
extern "C" {
#include "util/wine_frame.h"
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root;
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_base;
__attribute__((visibility("hidden"))) extern __thread size_t tt_unix_call_n;
}
#else
#define TEB_FiberData    0x010
#endif
extern int tt_syscall_fiber_parked_count(void);

struct tt_fiber_park {
    uint32_t done;
    uint32_t refs;
    tt_fiber_park *next;
};
struct tt_conv_stack {
    uint64_t orig_serial;         /* creator thread's tt_thread::serial while still bound */
    uint64_t borrower_serial;     /* non-0 if another thread ran ConvertFiberToThread on this stack */
    struct tt_fiber *fiber;       /* live tt_fiber wrapping this stack, or NULL if converted to thread */
    tt_fiber_park *park;          /* non-NULL if creator thread exited off-stack and waits for release */
    void *dealloc, *stack_base;
    size_t alloc_size;            /* non-0 if adopted from a CreateFiber stack via ConvertFiberToThread */
    tt_conv_stack *retire_next;   /* intrusive retire list for at_end=true TerminateThread cleanup */
};

struct tt_fiber_run_watch {
    uint64_t *state_ptr;
    uint32_t gen;
    void (*dtor)(void *);
    void *ctx;
};
static __thread tt_fiber_run_watch tt_cur_run_watch;
static inline void run_watch_cas_tid(uint64_t *state_ptr, uint32_t gen, uint32_t new_tid)
{
    uint64_t cur = __atomic_load_n(state_ptr, __ATOMIC_ACQUIRE);
    for (;;) {
        if ((uint32_t)(cur >> 32) != gen) return;
        uint64_t next = ((uint64_t)gen << 32) | (uint64_t)new_tid;
        if (cur == next) return;
        if (__atomic_compare_exchange_n(state_ptr, &cur, next, true, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE))
            return;
    }
}

struct tt_fiber {
    void *param;                  /* first: GetFiberData() reads *(void **)GetCurrentFiber() */
    void *rsp;                    /* saved stack pointer while not running */
    void *seh;                    /* x86: the fiber's fs:[0] SEH chain while not running */
    void *seh_state;              /* per-fiber SEH TLS (dstack/veh_calls/top_filter) while not running */
    void *cxx_eh_state;           /* per-fiber C++ EH TLS while not running (cxx_eh64.cpp, msvcrt_eh32.cpp) */
    void *fiber_tls;              /* per-fiber host TLS slots while not running (util/fiber_tls.h) */
    uint64_t fiber_id;            /* monotonic per-fiber ID while not running (util/unwind_lock.h) */
    tt_fiber_run_watch run_watch; /* optional active-runner tid slot swapped on SwitchToFiber */
#ifdef __x86_64__
    void *ntb_frame;              /* x64: its tt_ntb_frame while not running (nt_hook_call.h) */
    tt_ntb_host_frame *ntb_host_rec; /* x64: its tt_ntb_host_rec while not running */
    uint64_t parked_ntb_owner;    /* x64: non-0 while suspended holding parked NTB host frame(s) on owner's serial */
    uintptr_t wine_active_delta;  /* x64: suspended active (tt_wine_frame_base - teb378) depth delta */
    uint8_t wine_sud_sel;         /* x64: suspended TEB+0x340 SUD selector (1=Windows, 0=Unix) */
#else
    uintptr_t wow64_last_ebp;     /* x86: its tt_wow64_last_ebp while not running */
#endif
    uint64_t parked_sys_owner;    /* non-0 while suspended holding a parked SYSSTACK frame on owner's serial */
    void *stack_base, *stack_limit, *dealloc;   /* the TEB's, taken at each switch: the program may have changed them */
    uint8_t *mem;                 /* the stack CreateFiber made, alloc_size bytes */
    uint8_t *room;                /* mem, if it has a room of TT_STACK_ROOM_LAST below it (stack_room.h) */
    uintptr_t room_floor;         /* precomputed floor below room (0 when room == NULL) */
    void **so_slot, *so_ret, *so_addr;   /* while not running: its pending stack overflow (tt_thread) */
    ULONG guaranteed;             /* and its SetThreadStackGuarantee */
    DWORD flags;                  /* FIBER_FLAG_FLOAT_SWITCH (1) */
    size_t alloc_size;            /* 0 for a converted thread (its stack is not ours) */
    void (WINAPI *proc)(void *);
    void **fls;                   /* FLS values while not running */
    void *actctx;                 /* its stack of activation contexts (actctx.cpp); a converted thread's: set while not running */
    tt_thread *runner;            /* the thread that runs it, NULL while not running (not what the TEB names: the program can write that) */
    tt_conv_stack *conv;          /* for alloc_size == 0: owning/borrowed pthread stack record (conv_fiber_lock) */
    tt_fiber *retire_next;        /* intrusive retire list for at_end=true TerminateThread cleanup */
#if !TT_64
    void *alloc_raw;              /* base pointer returned by tt_heap_alloc for 16-byte over-alignment on i386 */
#endif
    uint32_t magic;
    alignas(16) uint8_t fx[512];  /* FXSAVE area for FIBER_FLAG_FLOAT_SWITCH */
};
/* The program sees this address (CreateFiber/ConvertThreadToFiber, TEB->NtTib.FiberData): always from the
 * guest heap below tt_max_app_address(). On i386 the guest heap aligns to 8 bytes only, so over-allocate by
 * 15 bytes and align up to 16 for fxsave/fxrstor without leaking >2 GiB host glibc addresses in non-LAA 32-bit. */
static tt_fiber *fiber_alloc(void)
{
#if TT_64
    return (tt_fiber *)tt_heap_alloc(sizeof(tt_fiber), true);
#else
    void *raw = tt_heap_alloc(sizeof(tt_fiber) + 15u, true);
    if (!raw) return nullptr;
    tt_fiber *f = (tt_fiber *)(((uintptr_t)raw + 15u) & ~(uintptr_t)15u);
    f->alloc_raw = raw;
    return f;
#endif
}
static void fiber_free(tt_fiber *f)
{
    if (!f) return;
#if TT_64
    tt_heap_free(f);
#else
    tt_heap_free(f->alloc_raw);
#endif
}
static void fiber_init_fx(uint8_t fx[512])
{
    memset(fx, 0, 512);
    uint16_t fcw = 0x027Fu;
    uint32_t mxcsr = 0x1F80u, mxcsr_mask = 0xFFBFu;
    memcpy(fx + 0, &fcw, 2);
    memcpy(fx + 24, &mxcsr, 4);
    memcpy(fx + 28, &mxcsr_mask, 4);
}
constexpr uint32_t FIBER_MAGIC = 0x52424946;   /* "FIBR" */

static pthread_mutex_t conv_fiber_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<tt_conv_stack *> conv_stacks;
static uint32_t conv_fiber_count = 0;
static tt_fiber *retired_fibers = nullptr;          /* conv_fiber_lock */
static tt_conv_stack *retired_conv_stacks = nullptr; /* conv_fiber_lock */
static tt_fiber_park *retired_parks = nullptr;      /* conv_fiber_lock */
static uint32_t retired_pending = 0;
#ifndef __x86_64__
extern "C" {
uintptr_t tt_syscall_stack_lower(uintptr_t below, uintptr_t *lowered_out);
void tt_syscall_stack_restore(uintptr_t prev, uintptr_t expected);
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_wow64_last_ebp __attribute__((tls_model("initial-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_lo __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_top __attribute__((tls_model("local-exec")));
}
#endif
struct tt_cross_park {
    uint64_t owner_serial;
    int dec_sys, dec_ntb;
};
struct tt_held_park {
    uint64_t owner_serial;      /* thread whose park count & host stack watermark are held */
    uint64_t holder_serial;     /* thread currently executing this fiber (0 while suspended) */
    tt_fiber *fiber;            /* fiber holding the host stack frame (NULL after ConvertFiberToThread) */
    uintptr_t sys_lo, sys_hi;   /* owner's SYSSTACK bounds if dec_sys */
    uintptr_t ntb_lo, ntb_hi;   /* owner's NTB stack bounds if dec_ntb */
#ifdef __x86_64__
    uintptr_t svc_frame;        /* non-0 when a live __tt_nt_svc_common frame on owner's SYSSTACK is pinned */
    uintptr_t guest_rsp, guest_hi; /* outermost pinned __tt_nt_svc_common frame's guest saved_rsp & StackBase */
#endif
    uint8_t dec_sys, dec_ntb;
};
struct tt_exited_park_owner {
    uint64_t owner_serial;
    int holds;
};
static std::vector<tt_cross_park> cross_parks;
static std::vector<tt_held_park> held_parks;
static std::vector<tt_exited_park_owner> exited_park_owners;
static uint32_t cross_park_pending = 0;
static uint32_t held_park_pending = 0;
static uint32_t exited_park_owners_n = 0;
extern "C" { __attribute__((visibility("hidden"))) uint32_t tt_fiber_park_pending = 0; }
extern "C" bool tt_fiber_owner_pinned(uint64_t serial)
{
    if (__builtin_expect(!__atomic_load_n(&exited_park_owners_n, __ATOMIC_ACQUIRE), 1))
        return false;
    tt::SysvScopedLock l(conv_fiber_lock);
    for (const auto &e : exited_park_owners)
        if (e.owner_serial == serial) return true;
    return false;
}
extern "C" bool tt_fiber_held_sys_bounds(uintptr_t sp, uintptr_t *lo, uintptr_t *hi)
{
    if (__builtin_expect(!__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE), 1))
        return false;
    tt::SysvScopedLock l(conv_fiber_lock);
    for (const auto &h : held_parks) {
        if (h.dec_sys && h.sys_lo && h.sys_hi > h.sys_lo && sp >= h.sys_lo && sp <= h.sys_hi) {
            *lo = h.sys_lo;
            *hi = h.sys_hi;
            return true;
        }
    }
    return false;
}
static inline void sync_park_pending_locked(void)
{
    uint32_t h = (uint32_t)held_parks.size(), c = (uint32_t)cross_parks.size();
    __atomic_store_n(&held_park_pending, h, __ATOMIC_RELEASE);
    __atomic_store_n(&cross_park_pending, c, __ATOMIC_RELEASE);
    __atomic_store_n(&tt_fiber_park_pending, h | c, __ATOMIC_RELEASE);
}
static void cross_park_push_locked(uint64_t owner_serial, int dec_sys, int dec_ntb)
{
    if (!dec_sys && !dec_ntb) return;
    if (__builtin_expect(!exited_park_owners.empty(), 0)) {
        for (size_t i = 0; i < exited_park_owners.size(); i++) {
            if (exited_park_owners[i].owner_serial == owner_serial) {
                exited_park_owners[i].holds -= (dec_sys + dec_ntb);
                if (exited_park_owners[i].holds <= 0) {
                    exited_park_owners[i] = exited_park_owners.back();
                    exited_park_owners.pop_back();
                    __atomic_store_n(&exited_park_owners_n, (uint32_t)exited_park_owners.size(), __ATOMIC_RELEASE);
                }
                return;
            }
        }
    }
    if (!tt::try_vec_grow(cross_parks, cross_parks.size() + 1)) return;
    cross_parks.push_back({ owner_serial, dec_sys, dec_ntb });
    sync_park_pending_locked();
}
#ifdef __x86_64__
static uintptr_t find_active_wine_svc_frame(
    uintptr_t cur_sp, bool on_sys, uintptr_t teb378, uintptr_t sys_lo,
    uintptr_t *gsp_out, uintptr_t *ghi_out)
{
    if (!tt_wine_frame_root || !sys_lo || teb378 >= tt_wine_frame_root || teb378 < sys_lo)
        return 0;
    uintptr_t fstep = tt_wine_frame_step(tt_teb());
    if ((tt_wine_frame_root - teb378) % fstep != 0)
        return 0;
    uintptr_t glo = (uintptr_t)TEB_FIELD(void *, TEB_DeallocationStack);
    if (!glo) glo = (uintptr_t)TEB_FIELD(void *, TEB_StackLimit);
    glo = tt_low_in_room(glo);
    uintptr_t ghi = (uintptr_t)TEB_FIELD(void *, TEB_StackBase);
    bool in_teb_stack = (glo && ghi > glo && (on_sys || (cur_sp >= glo && cur_sp <= ghi)));
    uintptr_t best_f = 0, max_gsp = 0;
    for (uintptr_t f = teb378 + fstep; f <= tt_wine_frame_root; f += fstep) {
        if ((*(const uint32_t *)(f + 0xb4u) & 0x10000u) == 0) continue; /* not a live __tt_nt_svc_common frame */
        uintptr_t gsp = *(const uintptr_t *)(f + 0x88u);
        bool on_same;
        if (on_sys)
            on_same = in_teb_stack && gsp >= glo && gsp <= ghi;
        else
            on_same = in_teb_stack ? (gsp >= cur_sp && gsp <= ghi)
                                   : (gsp >= cur_sp && gsp - cur_sp < (16u << 20));
        if (on_same && gsp > max_gsp) {
            max_gsp = gsp;
            best_f = f;
        }
    }
    if (best_f) {
        if (gsp_out) *gsp_out = max_gsp;
        if (ghi_out) *ghi_out = in_teb_stack ? ghi : (max_gsp + 0x100000u);
    }
    return best_f;
}
static void fiber_reclaim_teb378(uintptr_t cur_sp)
{
    if (!tt_wine_frame_root || !tt_thread_has_teb() || tt_syscall_fiber_parked_count() != 0)
        return;
    uint8_t *teb = tt_teb();
    uintptr_t root = tt_wine_frame_root;
    uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
    if (cur >= root) return;
    uintptr_t slo = 0, shi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    if (has_sys && root + TT_WINE_FRAME_ROOT_SPAN > shi) shi = root + TT_WINE_FRAME_ROOT_SPAN;
    bool on_sys = has_sys && cur_sp >= slo && cur_sp <= shi;
    if (!on_sys && !tt_unix_call_n && cur == tt_wine_frame_base &&
        !find_active_wine_svc_frame(cur_sp, false, cur, slo, nullptr, nullptr)) {
        *(uintptr_t *)(teb + 0x378) = root;
        tt_wine_frame_base = root;
    }
}
static bool ntb_rec_in_range(const tt_ntb_host_frame *r, uintptr_t lo, uintptr_t hi)
{
    for (; r; r = r->prev_host) {
        uintptr_t a = (uintptr_t)r;
        if (a >= lo && a < hi) return true;
    }
    return false;
}
#endif
/* Release any migrated host-stack park holds owned by another thread once this thread has left them. */
static void fiber_release_held_slow(tt_thread *t, uintptr_t cur_sp, bool exiting)
{
    tt::SysvScopedLock l(conv_fiber_lock);
    for (size_t i = 0; i < held_parks.size(); ) {
        tt_held_park &h = held_parks[i];
        if (h.holder_serial != t->serial) { i++; continue; }
        int rel_sys = 0, rel_ntb = 0;
#ifdef __x86_64__
        bool off_sys = cur_sp < h.sys_lo || cur_sp >= h.sys_hi;
        bool left_sys = exiting ||
            (h.svc_frame
                ? (((*(const uint32_t *)(h.svc_frame + 0xb4u) & 0x10000u) == 0 && off_sys) ||
                   (cur_sp >= h.guest_rsp && cur_sp <= h.guest_hi))
                : off_sys);
        if (h.dec_sys && left_sys) {
            rel_sys = h.dec_sys;
            h.dec_sys = 0;
        }
        if (h.dec_ntb && (exiting || ((cur_sp < h.ntb_lo || cur_sp >= h.ntb_hi) &&
                                      !ntb_rec_in_range(tt_ntb_host_rec, h.ntb_lo, h.ntb_hi)))) {
            rel_ntb = h.dec_ntb;
            h.dec_ntb = 0;
        }
#else
        if (h.dec_sys && (exiting || ((cur_sp < h.sys_lo || cur_sp >= h.sys_hi) &&
                                      !(tt_wow64_last_ebp >= h.sys_lo && tt_wow64_last_ebp <= h.sys_hi)))) {
            rel_sys = h.dec_sys;
            h.dec_sys = 0;
        }
#endif
        if (rel_sys || rel_ntb) cross_park_push_locked(h.owner_serial, rel_sys, rel_ntb);
        if (!h.dec_sys && !h.dec_ntb) {
            held_parks[i] = held_parks.back();
            held_parks.pop_back();
            continue;
        }
        i++;
    }
    sync_park_pending_locked();
}
static void fiber_reclaim_parked_slow(tt_thread *t, uintptr_t cur_sp)
{
    int tot_sys = 0, tot_ntb = 0;
    pthread_mutex_lock(&conv_fiber_lock);
    for (size_t i = 0; i < cross_parks.size(); ) {
        if (cross_parks[i].owner_serial == t->serial) {
            tot_sys += cross_parks[i].dec_sys;
            tot_ntb += cross_parks[i].dec_ntb;
            cross_parks[i] = cross_parks.back();
            cross_parks.pop_back();
            continue;
        }
        i++;
    }
    sync_park_pending_locked();
    pthread_mutex_unlock(&conv_fiber_lock);
#ifdef __x86_64__
    if (tot_ntb) {
        tt_ntb_fiber_parked -= tot_ntb;
        if (tt_ntb_fiber_parked < 0) tt_ntb_fiber_parked = 0;
        if (!tt_ntb_fiber_parked && !tt_ntb_host_rec && !tt_ntb_on_stack(cur_sp))
            tt_ntb_stack_cur = tt_ntb_stack_top;
    }
#else
    (void)tot_ntb;
#endif
    if (tot_sys) {
        tt_syscall_fiber_park(-tot_sys);
        tt_syscall_stack_unwind(cur_sp);
#ifdef __x86_64__
        fiber_reclaim_teb378(cur_sp);
#endif
    }
}
extern "C" __attribute__((noinline, cold)) void tt_fiber_reclaim_parked(tt_thread *t)
{
    if (!t) return;
    uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
    if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_release_held_slow(t, cur_sp, false);
    if (__builtin_expect(__atomic_load_n(&cross_park_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_reclaim_parked_slow(t, cur_sp);
}
static inline bool fiber_park_pending(void)
{
    return (__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) |
            __atomic_load_n(&cross_park_pending, __ATOMIC_ACQUIRE)) != 0;
}
#ifndef __x86_64__
struct tt_sys_park_state {
    uint64_t owner_serial;
    uintptr_t cur_sp;
    uintptr_t owner_sys_lo, owner_sys_hi;
    uintptr_t prev_sys_cur, lowered_sys_cur;
};
static __attribute__((noinline, cold)) bool fiber_park_sys32_before(
    tt_sys_park_state *park, tt_thread *t, tt_fiber *from, tt_fiber *to, uintptr_t cur_sp)
{
    uint64_t owner_serial = t->serial;
    bool on_sys = tt_syscall_on_stack(cur_sp);
    bool parked_sys = on_sys || tt_syscall_on_stack(from->wow64_last_ebp);
    if (parked_sys) {
        park->owner_serial = owner_serial;
        park->cur_sp = cur_sp;
        park->owner_sys_lo = 0;
        park->owner_sys_hi = 0;
        park->prev_sys_cur = 0;
        park->lowered_sys_cur = 0;
        tt_syscall_stack_bounds(&park->owner_sys_lo, &park->owner_sys_hi);
        if (on_sys) park->prev_sys_cur = tt_syscall_stack_lower(cur_sp - 512u, &park->lowered_sys_cur);
        from->parked_sys_owner = owner_serial;
        tt_syscall_fiber_park(1);
    }
    if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
        pthread_mutex_lock(&conv_fiber_lock);
        for (auto &h : held_parks) {
            if (h.fiber == from) h.holder_serial = 0;
            else if (h.fiber == to) h.holder_serial = owner_serial;
        }
        pthread_mutex_unlock(&conv_fiber_lock);
    }
    return parked_sys;
}
static __attribute__((noinline, cold)) void fiber_park_sys32_after(
    const tt_sys_park_state *park, tt_fiber *from, bool parked_sys)
{
    tt_thread *resumed = tt_current();
    if (parked_sys) {
        from->parked_sys_owner = 0;
        if (resumed->serial == park->owner_serial) {
            tt_syscall_fiber_park(-1);
            if (park->prev_sys_cur) tt_syscall_stack_restore(park->prev_sys_cur, park->lowered_sys_cur);
            tt_syscall_stack_unwind(park->cur_sp);
        } else {
            pthread_mutex_lock(&conv_fiber_lock);
            if (tt::try_vec_grow(held_parks, held_parks.size() + 1)) {
                held_parks.push_back({ park->owner_serial, resumed->serial, from,
                                       park->owner_sys_lo, park->owner_sys_hi, 0, 0, 1, 0 });
                sync_park_pending_locked();
            }
            pthread_mutex_unlock(&conv_fiber_lock);
        }
    }
    if (__builtin_expect(fiber_park_pending(), 0))
        tt_fiber_reclaim_parked(resumed);
}
#endif

/* tt_fibers we allocated: a guest buffer that merely carries FIBER_MAGIC never reaches free() */
static pthread_mutex_t live_fibers_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<tt_fiber *> live_fibers;
static bool live_fiber_add(tt_fiber *f)
{
    tt::SysvScopedLock l(live_fibers_lock);
    if (!tt::try_hash_insert_probe(live_fibers)) return false;
    live_fibers.insert(f);
    return true;
}
static bool live_fiber(tt_fiber *f, bool erase)
{
    tt::SysvScopedLock l(live_fibers_lock);
    return erase ? live_fibers.erase(f) != 0 : live_fibers.count(f) != 0;
}

extern "C" void tt_fiber_park_release(tt_fiber_park *p)
{
    if (!p) return;
    if (__atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) == 0)
        free(p);
}
extern "C" void tt_fiber_park_wait_and_release(tt_fiber_park *p)
{
    if (!p) return;
    while (!__atomic_load_n(&p->done, __ATOMIC_ACQUIRE))
        tt_futex_wait(&p->done, 0, NULL);
    tt_fiber_park_release(p);
}
static void fiber_park_wake(tt_fiber_park *p)
{
    if (!p) return;
    __atomic_store_n(&p->done, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&p->done, 1);
    tt_fiber_park_release(p);
}

static void conv_stack_erase_locked(size_t i)
{
    conv_stacks[i] = conv_stacks.back();
    conv_stacks.pop_back();
    __atomic_store_n(&conv_fiber_count, (uint32_t)conv_stacks.size(), __ATOMIC_RELEASE);
}

static bool conv_fiber_register(tt_fiber *f, tt_thread *t, uintptr_t cur_sp, tt_conv_stack **pre_e)
{
    pthread_mutex_lock(&conv_fiber_lock);
    /* If this thread previously called ConvertFiberToThread on another thread's pthread stack
     * and is now calling ConvertThreadToFiber again on that same stack, re-attach the existing
     * tt_conv_stack instead of claiming it as t's own pthread stack. */
    for (tt_conv_stack *e : conv_stacks) {
        if (e->borrower_serial == t->serial &&
            cur_sp >= (uintptr_t)e->dealloc && cur_sp < (uintptr_t)e->stack_base) {
            e->borrower_serial = 0;
            e->fiber = f;
            f->conv = e;
            pthread_mutex_unlock(&conv_fiber_lock);
            return true;
        }
    }
    if (!tt::try_vec_grow(conv_stacks, conv_stacks.size() + 1u)) {
        pthread_mutex_unlock(&conv_fiber_lock);
        return false;
    }
    tt_conv_stack *e = *pre_e;
    *pre_e = nullptr;
    e->orig_serial = t->serial;
    e->fiber = f;
    e->dealloc = f->dealloc;
    e->stack_base = f->stack_base;
    if (!tt::try_vec_grow(conv_stacks, conv_stacks.size() + 1)) {
        pthread_mutex_unlock(&conv_fiber_lock);
        free(e);
        return false;
    }
    f->conv = e;
    conv_stacks.push_back(e);
    __atomic_store_n(&conv_fiber_count, (uint32_t)conv_stacks.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&conv_fiber_lock);
    return true;
}

/* Called by ExitThread: if thread t converted itself to a fiber and is now exiting on a DIFFERENT
 * fiber, t's original pthread stack still holds the suspended converted-thread fiber (or a
 * borrower thread that ran ConvertFiberToThread on it). Return a 2-ref park object so ExitThread
 * finishes cleanup on a scratch stack and waits until DeleteFiber or the borrower releases it.
 * If t still runs its own fiber, unregister immediately so orig_serial cannot dangle. (Bug: the stack pointer was taken for the
 * fiber: ExitThread on a stack switched to by hand waited for ever, and the own fiber lost its stack when the other one's was a piece of it.) */
extern "C" tt_fiber_park *tt_fiber_thread_exiting_off_stack(tt_thread *t, uintptr_t)
{
    if (!__atomic_load_n(&conv_fiber_count, __ATOMIC_ACQUIRE)) return nullptr;
    pthread_mutex_lock(&conv_fiber_lock);
    tt_fiber_park *park = nullptr;
    for (size_t i = 0; i < conv_stacks.size(); i++) {
        tt_conv_stack *e = conv_stacks[i];
        if (e->orig_serial == t->serial) {
            if (!e->fiber || e->fiber->runner != t) {
                park = (tt_fiber_park *)calloc(1, sizeof *park);
                if (park) {
                    park->done = 0;
                    park->refs = 2;   /* 1 for parked creator thread, 1 for conv_stack */
                    e->park = park;
                    e->orig_serial = 0;
                }
            } else {
                e->fiber->conv = nullptr;
                conv_stack_erase_locked(i);
                free(e);
            }
            break;
        }
    }
    pthread_mutex_unlock(&conv_fiber_lock);
    return park;
}

extern "C" void tt_pe_stack_gone(const void *lo, const void *hi);
/* Called on every thread exit path (normal return, on-stack ExitThread, START_KILLED, scratch-stack
 * off-stack exit, main_thread_exit) once the thread is no longer running on any borrowed stack that
 * doesn't contain cur_sp: removes t's own conv_stack entry (preventing dangling orig_serial/leaks)
 * and wakes any parked creator thread whose borrowed stack t has now left. */
extern void tt_undo_thread_ended(tt_thread *);
extern "C" {
void tt_fiber_run_watch_set(uint64_t *state_ptr, uint32_t gen, void (*dtor)(void *), void *ctx)
{
    tt::NoSuspend ns;
    if (tt_cur_run_watch.state_ptr)
        run_watch_cas_tid(tt_cur_run_watch.state_ptr, tt_cur_run_watch.gen, 0u);
    void (*old_dtor)(void *) = tt_cur_run_watch.dtor;
    void *old_ctx = tt_cur_run_watch.ctx;
    tt_cur_run_watch = { state_ptr, gen, dtor, ctx };
    if (state_ptr) {
        uint64_t st = ((uint64_t)gen << 32) | (uint32_t)tt_current()->tid;
        __atomic_store_n(state_ptr, st, __ATOMIC_RELEASE);
    }
    if (old_dtor) old_dtor(old_ctx);
}
void tt_fiber_run_watch_clear(void *ctx, uint32_t gen)
{
    tt::NoSuspend ns;
    if (tt_cur_run_watch.ctx != ctx || tt_cur_run_watch.gen != gen) return;
    void (*dtor)(void *) = tt_cur_run_watch.dtor;
    tt_cur_run_watch = {};
    if (dtor) dtor(ctx);
}
}
extern "C" void tt_fiber_thread_exiting(tt_thread *t, uintptr_t cur_sp)
{
    if (t && tt_undos.cap && tt_undos.top != tt_undos.e) tt_undo_thread_ended(t);
    {
        tt::NoSuspend ns;
        tt_fiber_run_watch rw = tt_cur_run_watch;
        tt_cur_run_watch = {};
        if (rw.state_ptr) run_watch_cas_tid(rw.state_ptr, rw.gen, 0u);
        if (rw.dtor) rw.dtor(rw.ctx);
    }
    if (tt_fiber_tls *ft = tt_cur_fiber_tls) { tt_cur_fiber_tls = nullptr; tt_fiber_tls_free(ft); }
    if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_release_held_slow(t, cur_sp, true);
    bool own_parked = tt_syscall_fiber_parked_count() > 0;
#ifdef __x86_64__
    own_parked = own_parked || tt_ntb_fiber_parked > 0;
#endif
    if (__builtin_expect(own_parked || __atomic_load_n(&cross_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
        pthread_mutex_lock(&conv_fiber_lock);
        int tot_sys = 0, tot_ntb = 0;
        for (size_t i = 0; i < cross_parks.size(); ) {
            if (cross_parks[i].owner_serial == t->serial) {
                tot_sys += cross_parks[i].dec_sys;
                tot_ntb += cross_parks[i].dec_ntb;
                cross_parks[i] = cross_parks.back();
                cross_parks.pop_back();
                continue;
            }
            i++;
        }
        sync_park_pending_locked();
        int cur_sys = tt_syscall_fiber_parked_count();
        int rem_sys = cur_sys > tot_sys ? (cur_sys - tot_sys) : 0;
        if (cur_sys > 0) tt_syscall_fiber_park(-cur_sys);
        int rem_ntb = 0;
#ifdef __x86_64__
        rem_ntb = tt_ntb_fiber_parked > tot_ntb ? (tt_ntb_fiber_parked - tot_ntb) : 0;
        tt_ntb_fiber_parked = 0;
#else
        (void)tot_ntb;
#endif
        /* Keep exited owner's SYSSTACK/ntb_stack pinned until all migrated/parked fibers unwind or delete. */
        if (rem_sys + rem_ntb > 0 && tt::try_vec_grow(exited_park_owners, exited_park_owners.size() + 1)) {
            exited_park_owners.push_back({ t->serial, rem_sys + rem_ntb });
            __atomic_store_n(&exited_park_owners_n, (uint32_t)exited_park_owners.size(), __ATOMIC_RELEASE);
        }
        pthread_mutex_unlock(&conv_fiber_lock);
    }
    if (!__atomic_load_n(&conv_fiber_count, __ATOMIC_ACQUIRE)) return;
    tt_fiber_park *to_wake = nullptr;
    tt_conv_stack *to_unmap = nullptr;
    pthread_mutex_lock(&conv_fiber_lock);
    for (size_t i = 0; i < conv_stacks.size(); ) {
        tt_conv_stack *e = conv_stacks[i];
        if (e->orig_serial == t->serial) {
            if (e->fiber) e->fiber->conv = nullptr;
            conv_stack_erase_locked(i);
            free(e);
            continue;
        }
        if (e->borrower_serial == t->serial &&
            (cur_sp < (uintptr_t)e->dealloc || cur_sp >= (uintptr_t)e->stack_base)) {
            if (e->park) {
                e->park->next = to_wake;
                to_wake = e->park;
            }
            conv_stack_erase_locked(i);
            if (e->alloc_size) {
                e->retire_next = to_unmap;
                to_unmap = e;
            } else {
                free(e);
            }
            continue;
        }
        i++;
    }
    pthread_mutex_unlock(&conv_fiber_lock);
    while (to_unmap) {
        tt_conv_stack *e = to_unmap;
        to_unmap = e->retire_next;
        tt_pe_stack_gone(e->dealloc, e->stack_base);
        tt_vm_stack_free(e->dealloc);
        free(e);
    }
    while (to_wake) {
        tt_fiber_park *next = to_wake->next;
        fiber_park_wake(to_wake);
        to_wake = next;
    }
}

/* Called from rundown_terminated_body(t) after tt_user_thread_terminated(t) when a thread is
 * terminated (remotely via TerminateThread, or on self-rundown): frees t's per-fiber host TLS,
 * releases migrated held_parks / cross_parks, and wakes/reclaims conv_stacks owned or borrowed by t. */
extern "C" void tt_fiber_thread_terminated(tt_thread *t)
{
    if (!t) return;
    const bool self = pthread_equal(t->pthread, pthread_self());
    const bool stopped = self || __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) == 1;
    if (!stopped) return;
    {
        const intptr_t there = self ? 0 : (intptr_t)t->pthread - (intptr_t)pthread_self();
        auto &ft_slot = *(tt_fiber_tls **)((intptr_t)&tt_cur_fiber_tls + there);
        auto &rw_slot = *(tt_fiber_run_watch *)((intptr_t)&tt_cur_run_watch + there);
        tt_fiber_tls *ft = nullptr;
        {
            tt::NoSuspend ns;
            ft = ft_slot;
            ft_slot = nullptr;
            tt_fiber_run_watch rw = rw_slot;
            rw_slot = {};
            if (rw.state_ptr) run_watch_cas_tid(rw.state_ptr, rw.gen, 0u);
            if (rw.dtor) rw.dtor(rw.ctx);
        }
        if (ft) tt_fiber_tls_free(ft);
    }
    if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_release_held_slow(t, 0, true);
    if (__builtin_expect(__atomic_load_n(&cross_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
        tt::SysvScopedLock l(conv_fiber_lock);
        for (size_t i = 0; i < cross_parks.size(); ) {
            if (cross_parks[i].owner_serial == t->serial) {
                cross_parks[i] = cross_parks.back();
                cross_parks.pop_back();
                continue;
            }
            i++;
        }
        sync_park_pending_locked();
    }
    if (!__atomic_load_n(&conv_fiber_count, __ATOMIC_ACQUIRE)) return;
    const uintptr_t cur_sp = self ? (uintptr_t)__builtin_frame_address(0) : 0;
    tt_fiber_park *to_wake = nullptr;
    tt_conv_stack *to_unmap = nullptr;
    {
        tt::SysvScopedLock l(conv_fiber_lock);
        for (size_t i = 0; i < conv_stacks.size(); ) {
            tt_conv_stack *e = conv_stacks[i];
            if (e->orig_serial == t->serial) {
                if (!e->borrower_serial && !e->park && (!e->fiber || e->fiber->runner == t)) {
                    if (e->fiber) {
                        e->fiber->runner = nullptr;
                        e->fiber->conv = nullptr;
                    }
                    conv_stack_erase_locked(i);
                    free(e);
                    continue;
                }
                e->orig_serial = 0;
            }
            const bool off_stack = !self || cur_sp < (uintptr_t)e->dealloc || cur_sp >= (uintptr_t)e->stack_base;
            if (e->borrower_serial == t->serial && off_stack) {
                if (e->park) {
                    e->park->next = to_wake;
                    to_wake = e->park;
                    e->park = nullptr;
                }
                conv_stack_erase_locked(i);
                if (e->alloc_size) {
                    e->retire_next = to_unmap;
                    to_unmap = e;
                } else {
                    free(e);
                }
                continue;
            }
            if (e->fiber && e->fiber->runner == t && off_stack) {
                e->fiber->runner = nullptr;
                if (e->park) {
                    e->park->next = to_wake;
                    to_wake = e->park;
                    e->park = nullptr;
                }
            }
            i++;
        }
    }
    while (to_unmap) {
        tt_conv_stack *next = to_unmap->retire_next;
        tt_pe_stack_gone(to_unmap->dealloc, to_unmap->stack_base);
        tt_vm_stack_free(to_unmap->dealloc);
        free(to_unmap);
        to_unmap = next;
    }
    while (to_wake) {
        tt_fiber_park *next = to_wake->next;
        fiber_park_wake(to_wake);
        to_wake = next;
    }
}

#ifdef __x86_64__
struct tt_fiber_park64 {
    tt_fiber *from;
    void *from_fx;
    uint64_t owner_serial;
    uintptr_t cur_sp;
    uintptr_t owner_sys_lo, owner_sys_hi;
    uintptr_t owner_ntb_lo, owner_ntb_hi;
    uintptr_t prev_sys_cur, lowered_sys_cur;
    uintptr_t prev_ntb_cur, lowered_ntb_cur;
    uintptr_t lowered_teb378;
    uintptr_t wine_svc_frame;
    uintptr_t wine_guest_rsp, wine_guest_hi;
    uint32_t teb378_drop;
    uint8_t parked_sys, parked_ntb, has_ntb_frames;
};
static_assert(offsetof(tt_fiber, rsp) == 8, "tt_fiber::rsp offset for asm");
static_assert(offsetof(tt_fiber_park64, from) == 0 && offsetof(tt_fiber_park64, from_fx) == 8, "tt_fiber_park64 header");
static_assert(sizeof(tt_fiber_park64) <= 0x90, "tt_fiber_park64 stack slot");
extern "C" WINAPI void tt_fiber_switch_ms(tt_fiber *from, tt_fiber *to, void *from_fx, const void *to_fx);
#else
extern "C" void tt_fiber_switch(void **save_rsp, void *new_rsp, void *save_fx, const void *load_fx);
#endif
extern "C" void tt_fiber_trampoline(void);
extern "C" void *tt_seh_fiber_swap(void *to);
extern "C" void tt_seh_fiber_free(void *state);
extern "C" void *tt_cxx_eh_fiber_swap(void *to);
extern "C" void tt_cxx_eh_fiber_free(void *state);
extern void **tt_fls_swap(void **values);
extern void tt_fls_destroy(void **values);
extern void *tt_actctx_fiber_new(void), *tt_actctx_fiber_promote(void), *tt_actctx_fiber_switch(void *to);   /* actctx.cpp */
extern void tt_actctx_fiber_demote(void), tt_actctx_fiber_free(void *state);

#ifdef __x86_64__
/* ms_abi (rcx=from, rdx=to, r8=from_fx, r9=to_fx): saves all Win64 callee-saved GPRs + XMM6-15 (or fxsave
 * when FIBER_FLAG_FLOAT_SWITCH is set, avoiding double-save) once on from's stack, runs SysV pre/post
 * helpers with zero XMM spills in tt_SwitchToFiber, and switches stacks cleanly. */
__asm__(
    ".text\n"
    ".globl tt_fiber_switch_ms\n"
    ".type tt_fiber_switch_ms, @function\n"
    "tt_fiber_switch_ms:\n"
    "    .cfi_startproc\n"
    "    pushq %rbp\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %rbp, 0\n"
    "    pushq %rbx\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %rbx, 0\n"
    "    pushq %rsi\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %rsi, 0\n"
    "    pushq %rdi\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %rdi, 0\n"
    "    pushq %r12\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %r12, 0\n"
    "    pushq %r13\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %r13, 0\n"
    "    pushq %r14\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %r14, 0\n"
    "    pushq %r15\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    .cfi_rel_offset %r15, 0\n"
    "    movq %rcx, %r12\n"
    "    movq %rdx, %r13\n"
    "    movq %r8,  %r14\n"
    "    movq %r9,  %r15\n"
    "    subq $0x138, %rsp\n"
    "    .cfi_adjust_cfa_offset 0x138\n"
    "    movq %r12, 0x00(%rsp)\n"
    "    movq %r14, 0x08(%rsp)\n"
    "    stmxcsr 0x130(%rsp)\n"
    "    fnstcw  0x134(%rsp)\n"
    "    testq %r14, %r14\n"
    "    jz 1f\n"
    "    fxsave (%r14)\n"
    "    jmp 2f\n"
    "1:\n"
    "    movups %xmm6,  0x90(%rsp)\n"
    "    movups %xmm7,  0xa0(%rsp)\n"
    "    movups %xmm8,  0xb0(%rsp)\n"
    "    movups %xmm9,  0xc0(%rsp)\n"
    "    movups %xmm10, 0xd0(%rsp)\n"
    "    movups %xmm11, 0xe0(%rsp)\n"
    "    movups %xmm12, 0xf0(%rsp)\n"
    "    movups %xmm13, 0x100(%rsp)\n"
    "    movups %xmm14, 0x110(%rsp)\n"
    "    movups %xmm15, 0x120(%rsp)\n"
    "2:\n"
    "    movq %r12, %rdi\n"
    "    movq %r13, %rsi\n"
    "    movq %rsp, %rdx\n"
    "    movq %rsp, %rcx\n"
    "    call tt_fiber_switch_pre\n"
    "    leaq .Ltt_fiber_resumed(%rip), %rax\n"
    "    pushq %rax\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    movq %rsp, 8(%r12)\n"
    "    movq 8(%r13), %rsp\n"
    "    ret\n"
    ".Ltt_fiber_resumed:\n"
    "    .cfi_def_cfa_offset 0x180\n"
    "    movq %rsp, %rdi\n"
    "    call tt_fiber_switch_post\n"
    "    movq 8(%rsp), %rax\n"
    "    testq %rax, %rax\n"
    "    jz 3f\n"
    "    fxrstor (%rax)\n"
    "    jmp 4f\n"
    "3:\n"
    "    movups 0x90(%rsp),  %xmm6\n"
    "    movups 0xa0(%rsp),  %xmm7\n"
    "    movups 0xb0(%rsp),  %xmm8\n"
    "    movups 0xc0(%rsp),  %xmm9\n"
    "    movups 0xd0(%rsp),  %xmm10\n"
    "    movups 0xe0(%rsp),  %xmm11\n"
    "    movups 0xf0(%rsp),  %xmm12\n"
    "    movups 0x100(%rsp), %xmm13\n"
    "    movups 0x110(%rsp), %xmm14\n"
    "    movups 0x120(%rsp), %xmm15\n"
    "    ldmxcsr 0x130(%rsp)\n"
    "    fldcw   0x134(%rsp)\n"
    "4:\n"
    "    addq $0x138, %rsp\n"
    "    .cfi_adjust_cfa_offset -0x138\n"
    "    popq %r15\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %r15\n"
    "    popq %r14\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %r14\n"
    "    popq %r13\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %r13\n"
    "    popq %r12\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %r12\n"
    "    popq %rdi\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %rdi\n"
    "    popq %rsi\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %rsi\n"
    "    popq %rbx\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %rbx\n"
    "    popq %rbp\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    .cfi_restore %rbp\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt_fiber_switch_ms, .-tt_fiber_switch_ms\n"
    /* first switch into a new fiber lands here with r13=to, r15=to_fx */
    ".globl tt_fiber_trampoline\n"
    ".type tt_fiber_trampoline, @function\n"
    "tt_fiber_trampoline:\n"
    "    .cfi_startproc\n"
    "    .cfi_undefined %rip\n"
    "    andq $-16, %rsp\n"
    "    testq %r15, %r15\n"
    "    jz 1f\n"
    "    fxrstor (%r15)\n"
    "    jmp 2f\n"
    "1:\n"
    "    subq $16, %rsp\n"
    "    movl $0x1F80, 0(%rsp)\n"
    "    movw $0x027F, 4(%rsp)\n"
    "    ldmxcsr 0(%rsp)\n"
    "    fldcw   4(%rsp)\n"
    "    addq $16, %rsp\n"
    "2:\n"
    "    movq %r13, %rdi\n"
    "    call tt_fiber_entry\n"
    "    ud2\n"
    "    .cfi_endproc\n"
    ".size tt_fiber_trampoline, .-tt_fiber_trampoline\n");
#else
__asm__(
    ".text\n"
    ".globl tt_fiber_switch\n"
    ".type tt_fiber_switch, @function\n"
    "tt_fiber_switch:\n"            /* cdecl (void **save_esp, void *new_esp, void *save_fx, const void *load_fx) */
    "    .cfi_startproc\n"
    "    movl 4(%esp), %eax\n"
    "    movl 8(%esp), %edx\n"
    "    movl 12(%esp), %ecx\n"
    "    pushl %ebp\n"
    "    .cfi_adjust_cfa_offset 4\n"
    "    .cfi_rel_offset %ebp, 0\n"
    "    pushl %ebx\n"
    "    .cfi_adjust_cfa_offset 4\n"
    "    .cfi_rel_offset %ebx, 0\n"
    "    pushl %esi\n"
    "    .cfi_adjust_cfa_offset 4\n"
    "    .cfi_rel_offset %esi, 0\n"
    "    pushl %edi\n"
    "    .cfi_adjust_cfa_offset 4\n"
    "    .cfi_rel_offset %edi, 0\n"
    "    movl 32(%esp), %ebx\n"     /* load_fx (16 + 4*4 = 32) */
    "    subl $8, %esp\n"
    "    .cfi_adjust_cfa_offset 8\n"
    "    stmxcsr (%esp)\n"
    "    fnstcw 4(%esp)\n"
    "    testl %ecx, %ecx\n"
    "    jz 1f\n"
    "    fxsave (%ecx)\n"
    "1:\n"
    "    movl %esp, (%eax)\n"
    "    movl %edx, %esp\n"
    "    testl %ebx, %ebx\n"
    "    jz 2f\n"
    "    fxrstor (%ebx)\n"
    "    jmp 3f\n"
    "2:\n"
    "    testl %ecx, %ecx\n"           /* neither fiber has FIBER_FLAG_FLOAT_SWITCH: the two words are the thread's */
    "    jz 3f\n"                      /* (recorded: q1440.back.SwitchToFiber.*, x86; bug: each fiber had its own, as on x64) */
    "    ldmxcsr (%esp)\n"
    "    fldcw 4(%esp)\n"
    "3:\n"
    "    addl $8, %esp\n"
    "    .cfi_adjust_cfa_offset -8\n"
    "    popl %edi\n"
    "    .cfi_adjust_cfa_offset -4\n"
    "    .cfi_restore %edi\n"
    "    popl %esi\n"
    "    .cfi_adjust_cfa_offset -4\n"
    "    .cfi_restore %esi\n"
    "    popl %ebx\n"
    "    .cfi_adjust_cfa_offset -4\n"
    "    .cfi_restore %ebx\n"
    "    popl %ebp\n"
    "    .cfi_adjust_cfa_offset -4\n"
    "    .cfi_restore %ebp\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt_fiber_switch, .-tt_fiber_switch\n"
    /* first switch into a new fiber lands here with the fiber in edi */
    ".globl tt_fiber_trampoline\n"
    ".type tt_fiber_trampoline, @function\n"
    "tt_fiber_trampoline:\n"
    "    .cfi_startproc\n"
    "    .cfi_undefined %eip\n"
    "    andl $-16, %esp\n"
    "    subl $12, %esp\n"
    "    pushl %edi\n"
    "    call tt_fiber_entry\n"
    "    ud2\n"
    "    .cfi_endproc\n"
    ".size tt_fiber_trampoline, .-tt_fiber_trampoline\n");
#endif

/* a fiber procedure that returns ends the thread, as on Windows. x86 enters it with esp = 12 mod 16, as Proton 11
 * does (bug: 4 mod 16, the thread start's value) */
static inline void call_fiber_proc(tt_fiber *f) { tt_call_entry((DWORD (WINAPI *)(void *))(void (*)(void))f->proc, f->param, TT_ENTRY_FIBER);   /* (its return value unused) */ }
#ifdef __i386__
/* x86: where the procedure returns to, needing no register but esp (a procedure may return with ebx, esi, edi and
 * ebp clobbered, as kernel32's fiber start ends the thread without them; process.cpp: tt_call_entry_noreturn) */
extern "C" void __attribute__((noreturn)) tt_call_entry_noreturn(const void *fn, unsigned esp_mod, void *arg, const void *ret);
extern "C" char tt_fiber_entry_ret[];
__asm__(".pushsection .text\n.globl tt_fiber_entry_ret\n.hidden tt_fiber_entry_ret\ntt_fiber_entry_ret:\n"
        "    andl $-16, %esp\n    subl $12, %esp\n    pushl $0\n    call tt_thread_exit_thunk\n    ud2\n.popsection\n");
#endif
extern "C" __attribute__((noreturn, used)) void tt_fiber_entry(tt_fiber *f)
{
    tt_nosuspend_leave();
#ifdef __i386__
    tt_call_entry_noreturn((const void *)f->proc, TT_ENTRY_FIBER, f->param, tt_fiber_entry_ret);
#else
    call_fiber_proc(f);
    typedef void (WINAPI *exit_t)(DWORD);
    ((exit_t)FIBER_CACHED_BUILTIN("kernel32", "ExitThread"))(0);
    __builtin_unreachable();
#endif
}

static tt_fiber *current(void) { tt_fiber *f = TEB_FIELD(tt_fiber *, TEB_FiberData); return f && (__atomic_load_n(&TEB_FIELD(uint16_t, TEB_SameTebFlags), __ATOMIC_ACQUIRE) & TEB_STF_HAS_FIBER_DATA) ? f : NULL; }

static WINAPI void *tt_ConvertThreadToFiberEx(void *param, DWORD flags)
{
    if (flags & ~1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (current()) { tt_set_last_error(1280 /* ERROR_ALREADY_FIBER */); return NULL; }
    tt_fiber *f = fiber_alloc();
    if (!f) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    tt_conv_stack *pre_e = (tt_conv_stack *)calloc(1, sizeof *pre_e);
    if (!pre_e) { fiber_free(f); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    {
        tt::SysvScopedLock l(conv_fiber_lock);
        if (!tt::try_vec_grow(conv_stacks, conv_stacks.size() + 1u)) {
            l.unlock();
            free(pre_e); fiber_free(f); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL;
        }
    }
    {
        tt::SysvScopedLock l(live_fibers_lock);
        if (!tt::try_hash_insert_probe(live_fibers)) {
            l.unlock();
            free(pre_e); fiber_free(f); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL;
        }
    }
    f->param = param; f->flags = flags; f->magic = FIBER_MAGIC;
#ifdef __x86_64__
    f->wine_sud_sel = *(const uint8_t *)(tt_teb() + 0x340);
#endif
    fiber_init_fx(f->fx);
    f->stack_base = TEB_FIELD(void *, TEB_StackBase); f->stack_limit = TEB_FIELD(void *, TEB_StackLimit);
    f->dealloc = TEB_FIELD(void *, TEB_DeallocationStack);
    bool ok = false;
    {
        tt::NoSuspend ns;
        f->actctx = tt_actctx_fiber_promote();
        if (f->actctx) {
            if (live_fiber_add(f)) {
                if (conv_fiber_register(f, tt_current(), (uintptr_t)__builtin_frame_address(0), &pre_e)) {
                    f->runner = tt_current();
                    TEB_FIELD(tt_fiber *, TEB_FiberData) = f;
                    __atomic_fetch_or(&TEB_FIELD(uint16_t, TEB_SameTebFlags), (uint16_t)TEB_STF_HAS_FIBER_DATA, __ATOMIC_RELEASE);
#if !TT_64
                    if (uint8_t *teb64 = tt_teb64_of(tt_teb()))
                        __atomic_fetch_or((uint16_t *)(teb64 + TEB64_SameTebFlags), (uint16_t)TEB_STF_HAS_FIBER_DATA, __ATOMIC_RELEASE);
#endif
                    ok = true;
                } else {
                    live_fiber(f, true);
                    tt_actctx_fiber_demote();
                    f->actctx = nullptr;
                }
            } else {
                tt_actctx_fiber_demote();
                f->actctx = nullptr;
            }
        }
    }
    if (pre_e) free(pre_e);
    if (!ok) {
        fiber_free(f); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL;
    }
    return f;
}
static WINAPI void *tt_ConvertThreadToFiber(void *param) { return tt_ConvertThreadToFiberEx(param, 0); }
static WINAPI BOOL tt_ConvertFiberToThread(void)
{
    tt_fiber *f = current();
    if (!f || !live_fiber(f, false)) { tt_set_last_error(1281 /* ERROR_ALREADY_THREAD */); return FALSE; }
    tt_conv_stack *new_e = nullptr;
    if (f->alloc_size) {
        /* Allocate and reserve before mutating live_fibers/TEB so OOM cannot leak f->mem or corrupt fiber state. */
        new_e = (tt_conv_stack *)calloc(1, sizeof *new_e);
        if (!new_e) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::SysvScopedLock l(conv_fiber_lock);
        if (!tt::try_vec_grow(conv_stacks, conv_stacks.size() + 1u)) {
            l.unlock();
            free(new_e); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    }
    bool not_live = false;
    bool oom = false;
    {
        tt::NoSuspend ns;
        tt_thread *t = tt_current();
        if (f->alloc_size) {
            /* Pre-publish borrowed CreateFiber stack under NoSuspend before erasing live_fibers/TEB
             * so OOM on a concurrent conv_stacks growth leaves fiber state untouched. */
            new_e->borrower_serial = t->serial;
            new_e->dealloc = f->mem;
            new_e->stack_base = f->mem + f->alloc_size;
            new_e->alloc_size = f->alloc_size;
            pthread_mutex_lock(&conv_fiber_lock);
            if (tt::try_vec_grow(conv_stacks, conv_stacks.size() + 1u)) {
                conv_stacks.push_back(new_e);
                __atomic_store_n(&conv_fiber_count, (uint32_t)conv_stacks.size(), __ATOMIC_RELEASE);
            } else {
                oom = true;
            }
            pthread_mutex_unlock(&conv_fiber_lock);
        }
        if (!oom && !live_fiber(f, true)) {
            not_live = true;
            if (f->alloc_size) {
                pthread_mutex_lock(&conv_fiber_lock);
                for (size_t i = 0; i < conv_stacks.size(); i++) {
                    if (conv_stacks[i] == new_e) { conv_stack_erase_locked(i); break; }
                }
                pthread_mutex_unlock(&conv_fiber_lock);
            }
        }
        if (!oom && !not_live) {
            __atomic_fetch_and(&TEB_FIELD(uint16_t, TEB_SameTebFlags), (uint16_t)~TEB_STF_HAS_FIBER_DATA, __ATOMIC_RELEASE);
#if !TT_64
            if (uint8_t *teb64 = tt_teb64_of(tt_teb()))
                __atomic_fetch_and((uint16_t *)(teb64 + TEB64_SameTebFlags), (uint16_t)~TEB_STF_HAS_FIBER_DATA, __ATOMIC_RELEASE);
#endif
            TEB_FIELD(void *, TEB_FiberData) = NULL;
            tt_actctx_fiber_demote();
            f->actctx = nullptr;
            tt_fiber_reclaim_parked(t);
            if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
                pthread_mutex_lock(&conv_fiber_lock);
                for (auto &h : held_parks) if (h.fiber == f) h.fiber = nullptr;
                pthread_mutex_unlock(&conv_fiber_lock);
            }
            if (!f->alloc_size) {
                pthread_mutex_lock(&conv_fiber_lock);
                tt_conv_stack *e = f->conv;
                f->conv = nullptr;
                if (e) {
                    if (e->orig_serial == t->serial) {
                        /* Converting our own thread's fiber back to a plain thread on our own stack. */
                        for (size_t i = 0; i < conv_stacks.size(); i++) {
                            if (conv_stacks[i] == e) { conv_stack_erase_locked(i); break; }
                        }
                        free(e);
                    } else {
                        /* Running on ANOTHER thread's pthread stack or an adopted CreateFiber stack:
                         * NEVER wake e->park or munmap while executing on this stack! Record this thread
                         * as the borrower so release happens only after leaving this stack at exit. */
                        e->fiber = nullptr;
                        e->borrower_serial = t->serial;
                    }
                }
                pthread_mutex_unlock(&conv_fiber_lock);
            }
            tt::kill_magic(f->magic);
            fiber_free(f);
        }
    }
    if (oom) { free(new_e); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (not_live) { free(new_e); tt_set_last_error(1281 /* ERROR_ALREADY_THREAD */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_IsThreadAFiber(void)
{
    return (BOOL)((__atomic_load_n((const volatile uint16_t *)(tt_teb() + TEB_SameTebFlags), __ATOMIC_ACQUIRE) >> 2) & 1u);
}

static WINAPI __attribute__((noinline, cold)) void fiber_drain_retired_slow(void);
static inline void fiber_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&retired_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_drain_retired_slow();
}
static WINAPI void *tt_CreateFiberEx(SIZE_T commit, SIZE_T reserve, DWORD flags, void (WINAPI *proc)(void *), void *param)
{
    fiber_drain_retired();
    if (flags & ~1u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }   /* FIBER_FLAG_FLOAT_SWITCH only */
    /* (bug, EHR-1: the commit size was taken for the reserve, and the program's own reserve was never looked at) */
    size_t size = reserve, first = commit;
    if (tt_program_stack_now(&size, &first)) { tt_set_last_error(193); return NULL; }   /* ERROR_BAD_EXE_FORMAT */
    /* shortcut: below 256 KB it is 1 MB, not the size asked for (EHR-2), until a fiber's stack has the room for the host's code that a
     * thread's has (stack_room.h): D3D11CreateDevice needs more than 64 KB and the overflow was the program's */
    if (size < (256u << 10)) size = 1u << 20;
    if (!tt_stack_sizes(&size, &first, 0x1000) || size > SIZE_MAX / 2) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    size = (size + TT_FIBER_GUARD + 0xFFFF) & ~(size_t)0xFFFF;   /* the end that is kept for an overflow, on top of what the program asked for */
    /* laid out and grown as a thread's, with guard pages (recorded: sweep441 q1440.fiber.*; bug, GPG-28A: all of it was committed, without any) */
    void *lo;
    const bool room = !tt_vm_stack_alloc(&lo, size, first, 0, TT_STACK_ROOM_LAST);
    if (!room && tt_vm_stack_alloc(&lo, size, first, 0, 0)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    uint8_t *mem = (uint8_t *)lo;
    tt_fiber *f = fiber_alloc();
    if (!f || !(f->actctx = tt_actctx_fiber_new())) { fiber_free(f); tt_vm_stack_free(mem); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    f->param = param; f->proc = proc; f->flags = flags; f->magic = FIBER_MAGIC;
#ifdef __x86_64__
    f->wine_sud_sel = 1u;
#endif
    fiber_init_fx(f->fx);
    f->dealloc = f->mem = mem; f->alloc_size = size;
    f->room = room ? mem : NULL;
    f->room_floor = (room && (uintptr_t)mem > TT_STACK_ROOM_LAST) ? (uintptr_t)mem - TT_STACK_ROOM_LAST : 0;
    f->stack_limit = mem + size - first; f->stack_base = mem + size;
    /* the initial frame tt_fiber_switch pops: after its ret the stack is 16-byte aligned, as the
     * call in the trampoline needs */
#ifdef __x86_64__
    uint64_t *sp = (uint64_t *)(mem + size - 16);
    sp[0] = (uint64_t)(uintptr_t)tt_fiber_trampoline;        /* return address popped by tt_fiber_switch_ms */
    sp[1] = 0;
#else
    uint32_t *sp = (uint32_t *)(mem + size - 64);
    sp[0] = 0x1F80; ((uint16_t *)sp)[2] = 0x027F;            /* MXCSR, x87 control word */
    sp[2] = (uint32_t)(uintptr_t)f;                          /* edi: the fiber */
    sp[3] = 0; sp[4] = 0; sp[5] = 0;                         /* esi ebx ebp */
    sp[6] = (uint32_t)(uintptr_t)tt_fiber_trampoline;        /* return address */
    f->seh = (void *)(intptr_t)-1;                           /* empty SEH chain */
#endif
    f->rsp = sp;
    if (!live_fiber_add(f)) {
        tt_actctx_fiber_free(f->actctx);
        fiber_free(f);
        tt_vm_stack_free(mem);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    return f;
}
static WINAPI void *tt_CreateFiber(SIZE_T stack, void (WINAPI *proc)(void *), void *param) { return tt_CreateFiberEx(stack, 0, 0, proc, param); }

#ifdef __x86_64__
static __attribute__((noinline, cold)) void fiber_switch_pre_park_slow(
    tt_fiber_park64 *p, tt_thread *t, tt_fiber *from, tt_fiber *to, uintptr_t cur_sp,
    bool parked_sys, bool parked_ntb, bool has_ntb_frames)
{
    uint64_t owner_serial = t->serial;
    p->owner_serial = owner_serial;
    p->cur_sp = cur_sp;
    p->owner_sys_lo = p->owner_sys_hi = p->owner_ntb_lo = p->owner_ntb_hi = 0;
    p->prev_sys_cur = p->lowered_sys_cur = p->prev_ntb_cur = p->lowered_ntb_cur = 0;
    p->lowered_teb378 = 0;
    p->teb378_drop = 0;
    p->parked_sys = parked_sys ? 1 : 0;
    p->parked_ntb = parked_ntb ? 1 : 0;
    p->has_ntb_frames = has_ntb_frames ? 1 : 0;
    if (parked_sys) {
        tt_syscall_stack_bounds(&p->owner_sys_lo, &p->owner_sys_hi);
        if (tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > p->owner_sys_hi)
            p->owner_sys_hi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
        bool on_sys = p->owner_sys_lo && p->owner_sys_hi > p->owner_sys_lo &&
                      cur_sp >= p->owner_sys_lo && cur_sp <= p->owner_sys_hi;
        p->prev_sys_cur = tt_sys_stack_cur;
        p->lowered_sys_cur = (cur_sp - 512u) & ~(uintptr_t)15u;
        if (on_sys && p->lowered_sys_cur >= tt_sys_stack_lo && p->lowered_sys_cur < p->prev_sys_cur)
            tt_sys_stack_cur = p->lowered_sys_cur;
        else
            p->lowered_sys_cur = p->prev_sys_cur;
        if (on_sys && tt_wine_frame_root && tt_sys_stack_lo) {
            uint8_t *teb = tt_teb();
            uintptr_t teb378 = *(const uintptr_t *)(teb + 0x378);
            uintptr_t fstep = tt_wine_frame_step(teb);
            uintptr_t min_pad = fstep + 0x100u;
            if (teb378 <= tt_wine_frame_root && cur_sp >= tt_sys_stack_lo && cur_sp < teb378 && cur_sp > tt_sys_stack_lo + fstep + min_pad) {
                uintptr_t target = cur_sp - min_pad;
                uintptr_t drop = ((teb378 - target + (fstep - 1u)) / fstep) * fstep;
                if (drop && teb378 > tt_sys_stack_lo + fstep + drop && (teb378 - drop) + fstep <= cur_sp) {
                    *(uintptr_t *)(teb + 0x378) = teb378 - drop;
                    p->teb378_drop = (uint32_t)drop;
                    p->lowered_teb378 = teb378 - drop;
                }
            }
        }
        from->parked_sys_owner = owner_serial;
        tt_syscall_fiber_park(1);
    }
    if (has_ntb_frames) tt_ntb_stack_bounds(&p->owner_ntb_lo, &p->owner_ntb_hi);
    if (parked_ntb) {
        p->prev_ntb_cur = tt_ntb_stack_cur;
        p->lowered_ntb_cur = (cur_sp - 512u) & ~(uintptr_t)15u;
        if (p->lowered_ntb_cur >= tt_ntb_stack_lo && p->lowered_ntb_cur < p->prev_ntb_cur)
            tt_ntb_stack_cur = p->lowered_ntb_cur;
        else
            p->lowered_ntb_cur = p->prev_ntb_cur;
    }
    if (has_ntb_frames) {
        from->parked_ntb_owner = owner_serial;
        tt_ntb_fiber_parked++;
    }
    if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
        pthread_mutex_lock(&conv_fiber_lock);
        for (auto &h : held_parks) {
            if (h.fiber == from) h.holder_serial = 0;
            else if (h.fiber == to) h.holder_serial = owner_serial;
        }
        pthread_mutex_unlock(&conv_fiber_lock);
    }
}
static __attribute__((noinline, cold)) void fiber_switch_post_park_slow(tt_fiber_park64 *p)
{
    tt_fiber *from = p->from;
    from->parked_sys_owner = 0;
    if (p->has_ntb_frames) from->parked_ntb_owner = 0;
    tt_thread *resumed = tt_current();
    if (resumed->serial == p->owner_serial) {
        if (p->has_ntb_frames && tt_ntb_fiber_parked > 0) tt_ntb_fiber_parked--;
        if (p->parked_ntb && !tt_ntb_fiber_parked) {
            if (!tt_ntb_host_rec && !tt_ntb_on_stack(p->cur_sp)) tt_ntb_stack_cur = tt_ntb_stack_top;
            else if (tt_ntb_stack_cur < p->prev_ntb_cur) tt_ntb_stack_cur = p->prev_ntb_cur;
        }
        if (p->parked_sys) {
            if (p->teb378_drop && tt_wine_frame_root) {
                uint8_t *teb = tt_teb();
                uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
                if (cur == p->lowered_teb378 && cur <= tt_wine_frame_root - p->teb378_drop) {
                    *(uintptr_t *)(teb + 0x378) = cur + p->teb378_drop;
                    tt_wine_frame_base = (tt_wine_frame_base <= tt_wine_frame_root - p->teb378_drop)
                                       ? (tt_wine_frame_base + p->teb378_drop) : tt_wine_frame_root;
                }
            }
            tt_syscall_fiber_park(-1);
            if (tt_sys_stack_cur == p->lowered_sys_cur) tt_sys_stack_cur = p->prev_sys_cur;
            tt_syscall_stack_unwind(p->cur_sp);
        }
    } else {
        /* Migrated to another thread while still holding frames on owner's host stack: keep owner's
         * park count & watermark held until this fiber actually leaves owner's stack (or exits/deletes). */
        pthread_mutex_lock(&conv_fiber_lock);
        if (tt::try_vec_grow(held_parks, held_parks.size() + 1)) {
            held_parks.push_back({ p->owner_serial, resumed->serial, from,
                                   p->owner_sys_lo, p->owner_sys_hi, p->owner_ntb_lo, p->owner_ntb_hi,
                                   p->wine_svc_frame, p->wine_guest_rsp, p->wine_guest_hi,
                                   p->parked_sys, p->has_ntb_frames });
            sync_park_pending_locked();
        }
        pthread_mutex_unlock(&conv_fiber_lock);
    }
}
extern "C" __attribute__((used)) void tt_fiber_switch_pre(tt_fiber *from, tt_fiber *to, uintptr_t cur_sp, tt_fiber_park64 *p)
{
    tt_nosuspend_enter();
    from->fls = tt_fls_swap(to->fls);
    to->fls = NULL;
    from->actctx = tt_actctx_fiber_switch(to->actctx);
    tt_thread *t = tt_current();
    from->seh_state = tt_seh_fiber_swap(to->seh_state);
    to->seh_state = NULL;
    from->fiber_tls = tt_cur_fiber_tls;
    tt_cur_fiber_tls = (tt_fiber_tls *)to->fiber_tls;
    to->fiber_tls = nullptr;
    from->fiber_id = tt_cur_fiber_id;
    tt_cur_fiber_id = to->fiber_id;
    to->fiber_id = 0;
    if (__builtin_expect(tt_cur_run_watch.state_ptr != nullptr, 0))
        run_watch_cas_tid(tt_cur_run_watch.state_ptr, tt_cur_run_watch.gen, 0u);
    from->run_watch = tt_cur_run_watch;
    tt_cur_run_watch = to->run_watch;
    to->run_watch = {};
    if (__builtin_expect(tt_cur_run_watch.state_ptr != nullptr, 0))
        run_watch_cas_tid(tt_cur_run_watch.state_ptr, tt_cur_run_watch.gen, (uint32_t)t->tid);
    if (__builtin_expect(fiber_park_pending(), 0))
        tt_fiber_reclaim_parked(t);       /* before swapping per-fiber host records so held/reclaim sees from's live frames */
    from->cxx_eh_state = tt_cxx_eh_fiber_swap(to->cxx_eh_state);   /* and its own C++ EH TLS */
    to->cxx_eh_state = NULL;
    from->ntb_frame = tt_ntb_frame;       /* its tt_ntb_bridge records are on its own stack */
    tt_ntb_frame = to->ntb_frame;
    to->ntb_frame = NULL;
    from->ntb_host_rec = tt_ntb_host_rec;
    tt_ntb_host_rec = to->ntb_host_rec;
    to->ntb_host_rec = NULL;
    uintptr_t sys_lo = tt_sys_stack_lo, sys_top = tt_sys_stack_top;
    uintptr_t sys_hi = tt_wine_frame_root ? (tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN) : sys_top;
    bool on_sys = (sys_lo && sys_hi > sys_lo && cur_sp >= sys_lo && cur_sp <= sys_hi);
    uint8_t *teb = tt_teb();
    uintptr_t teb378 = *(const uintptr_t *)(teb + 0x378);
    uintptr_t svc_frame = 0, svc_guest_rsp = 0, svc_guest_hi = 0;
    if (tt_wine_frame_root && teb378 < tt_wine_frame_root)
        svc_frame = find_active_wine_svc_frame(cur_sp, on_sys, teb378, sys_lo, &svc_guest_rsp, &svc_guest_hi);
    if (!on_sys && !svc_frame && !tt_unix_call_n && tt_wine_frame_root && teb378 < tt_wine_frame_root &&
        teb378 == tt_wine_frame_base && !tt_syscall_fiber_parked_count()) {
        *(uintptr_t *)(teb + 0x378) = tt_wine_frame_root;
        tt_wine_frame_base = tt_wine_frame_root;
        teb378 = tt_wine_frame_root;
    }
    bool has_wine_ucall = (tt_wine_frame_root && teb378 < tt_wine_frame_root);
    bool has_wine_active = (on_sys && tt_wine_frame_root && teb378 < tt_wine_frame_base) || svc_frame != 0;
    uintptr_t svc_delta = (svc_frame && svc_frame > teb378) ? (svc_frame - teb378) : 0u;
    uintptr_t base_delta = (on_sys && tt_wine_frame_base > teb378) ? (tt_wine_frame_base - teb378) : 0u;
    from->wine_active_delta = has_wine_active ? (svc_delta > base_delta ? svc_delta : base_delta) : 0u;
    from->wine_sud_sel = *(const uint8_t *)(teb + 0x340);
    *(uint8_t *)(teb + 0x340) = to->wine_sud_sel;
    bool parked_sys = on_sys || svc_frame != 0 || (has_wine_ucall && tt_unix_call_n != 0);
    bool parked_ntb = tt_ntb_on_stack(cur_sp);
    bool has_ntb_frames = parked_ntb || (from->ntb_host_rec != NULL);
    p->parked_sys = 0;
    p->parked_ntb = 0;
    p->has_ntb_frames = 0;
    p->teb378_drop = 0;
    p->lowered_teb378 = 0;
    p->wine_svc_frame = svc_frame;
    p->wine_guest_rsp = svc_guest_rsp;
    p->wine_guest_hi = svc_guest_hi;
    if (__builtin_expect(parked_sys || has_ntb_frames || __atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0))
        fiber_switch_pre_park_slow(p, t, from, to, cur_sp, parked_sys, parked_ntb, has_ntb_frames);
    if (tt_wine_frame_root) {
        teb378 = *(const uintptr_t *)(teb + 0x378);
        uintptr_t td = (to->parked_sys_owner == t->serial) ? to->wine_active_delta : 0u;
        tt_wine_frame_base = (teb378 <= tt_wine_frame_root && td <= tt_wine_frame_root - teb378)
                           ? (teb378 + td) : tt_wine_frame_root;
        to->wine_active_delta = 0;
    }
    /* the stack last, after every call but the stack switch itself (bug: tt_seh_fiber_swap, whose frame is larger than
     * what was touched above, reached the guard with the other fiber's bounds in the TEB: a fatal host fault) */
    from->stack_base = TEB_FIELD(void *, TEB_StackBase); from->stack_limit = TEB_FIELD(void *, TEB_StackLimit);
    from->dealloc = TEB_FIELD(void *, TEB_DeallocationStack);
    TEB_FIELD(void *, TEB_StackBase) = to->stack_base; TEB_FIELD(void *, TEB_StackLimit) = to->stack_limit;
    TEB_FIELD(void *, TEB_DeallocationStack) = to->dealloc;
    __atomic_store_n(&t->stack_base, to->stack_base, __ATOMIC_RELEASE);
    __atomic_store_n(&t->stack_limit, to->stack_limit, __ATOMIC_RELEASE);
    from->so_slot = t->so_slot; from->so_ret = t->so_ret; from->so_addr = t->so_addr;
    t->so_ret = to->so_ret; t->so_addr = to->so_addr; t->so_slot = to->so_slot;
    /* (the first touch below the stack may come under mem_lock, where nothing can be looked up: bug, SKV-3) */
    tt_stack_room_of = (uintptr_t)to->room; tt_stack_room_floor = to->room_floor;
    from->guaranteed = TEB_FIELD(ULONG, TEB_GuaranteedStackBytes);
    TEB_FIELD(ULONG, TEB_GuaranteedStackBytes) = to->guaranteed;
    TEB_FIELD(tt_fiber *, TEB_FiberData) = to;
    from->runner = nullptr; to->runner = t;
}
extern "C" __attribute__((used)) void tt_fiber_switch_post(tt_fiber_park64 *p)
{
    if (__builtin_expect((p->parked_sys | p->has_ntb_frames) != 0, 0))
        fiber_switch_post_park_slow(p);
    if (__builtin_expect(fiber_park_pending(), 0))
        tt_fiber_reclaim_parked(tt_current());
    tt_nosuspend_leave();
}
#endif

static WINAPI __attribute__((no_stack_protector)) void tt_SwitchToFiber(void *target)
{
    tt_fiber *to = (tt_fiber *)target, *from = current();
    if (__builtin_expect(!to || to->magic != FIBER_MAGIC || !from || from == to, 0)) return;
    /* at the end of the stack: the overflow comes now, while the TEB still describes the stack we are on (bug: a push
     * of tt_fiber_switch that reached the guard found the other fiber's bounds there: a fatal host fault) */
    (void)*((volatile char *)__builtin_frame_address(0) - 1024);
#ifdef __x86_64__
    tt_fiber_switch_ms(from, to, (from->flags & 1u) ? from->fx : nullptr, (to->flags & 1u) ? to->fx : nullptr);
#else
    tt_nosuspend_enter();
    from->fls = tt_fls_swap(to->fls);
    to->fls = NULL;
    from->actctx = tt_actctx_fiber_switch(to->actctx);
    tt_thread *t = tt_current();
    from->seh_state = tt_seh_fiber_swap(to->seh_state);
    to->seh_state = NULL;
    from->fiber_tls = tt_cur_fiber_tls;
    tt_cur_fiber_tls = (tt_fiber_tls *)to->fiber_tls;
    to->fiber_tls = nullptr;
    from->fiber_id = tt_cur_fiber_id;
    tt_cur_fiber_id = to->fiber_id;
    to->fiber_id = 0;
    if (__builtin_expect(tt_cur_run_watch.state_ptr != nullptr, 0))
        run_watch_cas_tid(tt_cur_run_watch.state_ptr, tt_cur_run_watch.gen, 0u);
    from->run_watch = tt_cur_run_watch;
    tt_cur_run_watch = to->run_watch;
    to->run_watch = {};
    if (__builtin_expect(tt_cur_run_watch.state_ptr != nullptr, 0))
        run_watch_cas_tid(tt_cur_run_watch.state_ptr, tt_cur_run_watch.gen, (uint32_t)t->tid);
    if (__builtin_expect(fiber_park_pending(), 0))
        tt_fiber_reclaim_parked(t);       /* before swapping per-fiber host records so held/reclaim sees from's live frames */
    from->seh = TEB_FIELD(void *, TEB_ExceptionList);
    TEB_FIELD(void *, TEB_ExceptionList) = to->seh;
    from->cxx_eh_state = tt_cxx_eh_fiber_swap(to->cxx_eh_state);   /* and its own C++ EH TLS */
    to->cxx_eh_state = NULL;
    uintptr_t prev_w64 = tt_wow64_last_ebp;   /* per-fiber WOW64 host-frame link */
    from->wow64_last_ebp = prev_w64;
    tt_wow64_last_ebp = to->wow64_last_ebp;
    to->wow64_last_ebp = 0;
    uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t sys_lo = tt_sys_stack_lo, sys_top = tt_sys_stack_top;
    tt_sys_park_state park;
    bool parked_sys = false;
    if (__builtin_expect((cur_sp - sys_lo) <= (sys_top - sys_lo) ||
                         (prev_w64 | __atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE)) != 0, 0))
        parked_sys = fiber_park_sys32_before(&park, t, from, to, cur_sp);
    /* the stack last, after every call but tt_fiber_switch itself (bug: tt_seh_fiber_swap, whose frame is larger than what
     * was touched above, reached the guard with the other fiber's bounds in the TEB: a fatal host fault) */
    from->stack_base = TEB_FIELD(void *, TEB_StackBase); from->stack_limit = TEB_FIELD(void *, TEB_StackLimit);
    from->dealloc = TEB_FIELD(void *, TEB_DeallocationStack);
    TEB_FIELD(void *, TEB_StackBase) = to->stack_base; TEB_FIELD(void *, TEB_StackLimit) = to->stack_limit;
    TEB_FIELD(void *, TEB_DeallocationStack) = to->dealloc;
    __atomic_store_n(&t->stack_base, to->stack_base, __ATOMIC_RELEASE);
    __atomic_store_n(&t->stack_limit, to->stack_limit, __ATOMIC_RELEASE);
    from->so_slot = t->so_slot; from->so_ret = t->so_ret; from->so_addr = t->so_addr;
    t->so_ret = to->so_ret; t->so_addr = to->so_addr; t->so_slot = to->so_slot;
    /* (the first touch below the stack may come under mem_lock, where nothing can be looked up: bug, SKV-3) */
    tt_stack_room_of = (uintptr_t)to->room; tt_stack_room_floor = to->room_floor;
    from->guaranteed = TEB_FIELD(ULONG, TEB_GuaranteedStackBytes);
    TEB_FIELD(ULONG, TEB_GuaranteedStackBytes) = to->guaranteed;
    TEB_FIELD(tt_fiber *, TEB_FiberData) = to;
    from->runner = nullptr; to->runner = t;
    tt_fiber_switch(&from->rsp, to->rsp, (from->flags & 1u) ? from->fx : nullptr, (to->flags & 1u) ? to->fx : nullptr);
    if (__builtin_expect(parked_sys || fiber_park_pending(), 0))
        fiber_park_sys32_after(&park, from, parked_sys);
    tt_nosuspend_leave();
#endif
}
/* for the stop handler's walk to the program's last frame (process.cpp): code that moves the thread to another
 * stack, where the walk ends (the frame it finds may be on the stack the thread leaves) */
extern "C" bool tt_fiber_switch_fn(uintptr_t fn)
{
#ifdef __x86_64__
    return fn == (uintptr_t)tt_SwitchToFiber || fn == (uintptr_t)tt_fiber_switch_ms || fn == (uintptr_t)tt_ConvertFiberToThread;
#else
    return fn == (uintptr_t)tt_SwitchToFiber || fn == (uintptr_t)tt_fiber_switch || fn == (uintptr_t)tt_ConvertFiberToThread;
#endif
}
extern "C" void tt_pe_stack_gone(const void *lo, const void *hi);
static void fiber_drain_retired_hook(void) { fiber_drain_retired(); }
TT_RETIRE_DRAIN_HOOK(g_fiber_drain_hook, fiber_drain_retired_hook)
/* at_end=true unwind/termination cleanup: strictly PlainLock + atomics + intrusive retire (zero free/munmap/ScopedLock). */
static void fiber_retire_at_end(void *p)
{
    tt_fiber *f = (tt_fiber *)p;
    if (!f) return;
    {
        tt::PlainLock pl(conv_fiber_lock);
        if (!f->alloc_size) {
            tt_conv_stack *e = f->conv;
            f->conv = nullptr;
            if (e) {
                if (e->alloc_size) { f->mem = (uint8_t *)e->dealloc; f->alloc_size = e->alloc_size; }
                for (size_t i = 0; i < conv_stacks.size(); i++) {
                    if (conv_stacks[i] == e) { conv_stack_erase_locked(i); break; }
                }
                if (tt_fiber_park *park = e->park) {
                    e->park = nullptr;
                    __atomic_store_n(&park->done, 1, __ATOMIC_RELEASE);
                    tt_futex_wake(&park->done, 1);
                    park->next = retired_parks;
                    retired_parks = park;
                }
                e->retire_next = retired_conv_stacks;
                retired_conv_stacks = e;
            }
        }
        f->retire_next = retired_fibers;
        retired_fibers = f;
        __atomic_store_n(&retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fiber_drain_hook);
}
static void fiber_repush_fibers(void *p)
{
    auto *list = (tt_fiber *)p;
    if (!list) return;
    tt_fiber *tail = list;
    while (tail->retire_next) tail = tail->retire_next;
    {
        tt::PlainLock pl(conv_fiber_lock);
        tail->retire_next = retired_fibers;
        retired_fibers = list;
        __atomic_store_n(&retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fiber_drain_hook);
}
static void fiber_repush_convs(void *p)
{
    auto *list = (tt_conv_stack *)p;
    if (!list) return;
    tt_conv_stack *tail = list;
    while (tail->retire_next) tail = tail->retire_next;
    {
        tt::PlainLock pl(conv_fiber_lock);
        tail->retire_next = retired_conv_stacks;
        retired_conv_stacks = list;
        __atomic_store_n(&retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fiber_drain_hook);
}
static void fiber_repush_parks(void *p)
{
    auto *list = (tt_fiber_park *)p;
    if (!list) return;
    tt_fiber_park *tail = list;
    while (tail->next) tail = tail->next;
    {
        tt::PlainLock pl(conv_fiber_lock);
        tail->next = retired_parks;
        retired_parks = list;
        __atomic_store_n(&retired_pending, 1u, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_fiber_drain_hook);
}
static WINAPI __attribute__((noinline, cold)) void fiber_drain_retired_slow(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fiber_drain_hook);
        return;
    }
    tt::UnwindUndo repush_f((void *)nullptr, fiber_repush_fibers, /*at_end=*/true);
    tt::UnwindUndo repush_c((void *)nullptr, fiber_repush_convs, /*at_end=*/true);
    tt::UnwindUndo repush_p((void *)nullptr, fiber_repush_parks, /*at_end=*/true);
    tt_fiber *flist = nullptr;
    tt_conv_stack *clist = nullptr;
    tt_fiber_park *plist = nullptr;
    {
        tt::SysvScopedLock l(conv_fiber_lock);
        flist = retired_fibers; retired_fibers = nullptr;
        clist = retired_conv_stacks; retired_conv_stacks = nullptr;
        plist = retired_parks; retired_parks = nullptr;
        __atomic_store_n(&retired_pending, 0u, __ATOMIC_RELEASE);
        repush_f.held(flist);
        repush_c.held(clist);
        repush_p.held(plist);
    }
    while (flist) {
        tt_fiber *f = flist;
        tt_fiber *nxt = f->retire_next;
        {
            tt::NoStop ns;
            repush_f.held(nxt);
            f->retire_next = nullptr;
        }
        flist = nxt;
        if (f->alloc_size) tt_pe_stack_gone(f->mem, f->mem + f->alloc_size);
        else tt_pe_stack_gone(f->stack_limit, f->stack_base);
        if (f->alloc_size) tt_vm_stack_free(f->mem);
        fiber_free(f);
    }
    repush_f.end();
    while (clist) {
        tt_conv_stack *e = clist;
        tt_conv_stack *nxt = e->retire_next;
        {
            tt::NoStop ns;
            repush_c.held(nxt);
            e->retire_next = nullptr;
        }
        clist = nxt;
        free(e);
    }
    repush_c.end();
    while (plist) {
        tt_fiber_park *p = plist;
        tt_fiber_park *nxt = p->next;
        {
            tt::NoStop ns;
            repush_p.held(nxt);
            p->next = nullptr;
        }
        plist = nxt;
        tt_fiber_park_release(p);
    }
    repush_p.end();
}
static void fiber_drain_retired_undo(void *) { fiber_drain_retired(); }
static void fiber_finish_delete(tt_fiber *f)
{
    tt_fiber_park *park = nullptr;
    void *unmap_addr = f->alloc_size ? f->mem : nullptr;   /* (bug: f->dealloc, what the TEB named last) */
    size_t unmap_size = f->alloc_size;
    if (!f->alloc_size) {
        pthread_mutex_lock(&conv_fiber_lock);
        tt_conv_stack *e = f->conv;
        f->conv = nullptr;
        if (e) {
            park = e->park;
            if (e->alloc_size) { unmap_addr = e->dealloc; unmap_size = e->alloc_size; }
            for (size_t i = 0; i < conv_stacks.size(); i++) {
                if (conv_stacks[i] == e) { conv_stack_erase_locked(i); break; }
            }
            free(e);
        }
        pthread_mutex_unlock(&conv_fiber_lock);
    }
    /* SetThreadContexts pending on its stack (process.cpp) */
    if (unmap_size) tt_pe_stack_gone(unmap_addr, (uint8_t *)unmap_addr + unmap_size);
    else tt_pe_stack_gone(f->stack_limit, f->stack_base);
    if (unmap_size) tt_vm_stack_free(unmap_addr);
    fiber_free(f);
    if (park) fiber_park_wake(park);
}
static WINAPI void tt_DeleteFiber(void *fiber)
{
    if (__builtin_expect(__atomic_load_n(&retired_pending, __ATOMIC_ACQUIRE) != 0, 0)) fiber_drain_retired();
    tt_fiber *f = (tt_fiber *)fiber;
    if (!f || !live_fiber(f, false)) return;
    if (f == current()) {   /* the running fiber deletes itself: its thread exits */
        typedef void (WINAPI *exit_t)(DWORD);
        ((exit_t)FIBER_CACHED_BUILTIN("kernel32", "ExitThread"))(1);
        __builtin_unreachable();
    }
    /* Inner at_end=true wakes any parked creator thread & retires f without alloc/munmap on TerminateThread;
     * outer at_end=false drains retired stacks/fibers immediately on normal SEH/longjmp unwind. */
    tt::UnwindUndo u_seh(nullptr, fiber_drain_retired_undo, /*at_end=*/false);
    tt::UnwindUndo u_end(nullptr, fiber_retire_at_end, /*at_end=*/true);
    void **fls = nullptr;
    {
        tt::NoSuspend ns;
        if (!live_fiber(f, true)) return;   /* a concurrent DeleteFiber won */
        tt::kill_magic(f->magic);
        /* Release host-only park counts and saved EH/actctx states before running guest FLS callbacks. */
        if (f->parked_sys_owner) {
            uint64_t owner = f->parked_sys_owner;
            f->parked_sys_owner = 0;
            tt_thread *cur = tt_current();
            if (cur && cur->serial == owner) {
                tt_syscall_fiber_park(-1);
                tt_syscall_stack_unwind((uintptr_t)__builtin_frame_address(0));
#ifdef __x86_64__
                fiber_reclaim_teb378((uintptr_t)__builtin_frame_address(0));
#endif
            } else {
                pthread_mutex_lock(&conv_fiber_lock);
                cross_park_push_locked(owner, 1, 0);
                pthread_mutex_unlock(&conv_fiber_lock);
            }
        }
#ifdef __x86_64__
        if (f->parked_ntb_owner) {
            uint64_t owner = f->parked_ntb_owner;
            f->parked_ntb_owner = 0;
            tt_thread *cur = tt_current();
            if (cur && cur->serial == owner) {
                if (tt_ntb_fiber_parked > 0) tt_ntb_fiber_parked--;
                if (!tt_ntb_fiber_parked && !tt_ntb_host_rec && !tt_ntb_on_stack((uintptr_t)__builtin_frame_address(0)))
                    tt_ntb_stack_cur = tt_ntb_stack_top;
            } else {
                pthread_mutex_lock(&conv_fiber_lock);
                cross_park_push_locked(owner, 0, 1);
                pthread_mutex_unlock(&conv_fiber_lock);
            }
        }
#endif
        if (__builtin_expect(__atomic_load_n(&held_park_pending, __ATOMIC_ACQUIRE) != 0, 0)) {
            pthread_mutex_lock(&conv_fiber_lock);
            for (size_t i = 0; i < held_parks.size(); ) {
                if (held_parks[i].fiber == f) {
                    cross_park_push_locked(held_parks[i].owner_serial, held_parks[i].dec_sys, held_parks[i].dec_ntb);
                    held_parks[i] = held_parks.back();
                    held_parks.pop_back();
                    continue;
                }
                i++;
            }
            sync_park_pending_locked();
            pthread_mutex_unlock(&conv_fiber_lock);
        }
        if (__builtin_expect(fiber_park_pending(), 0))
            tt_fiber_reclaim_parked(tt_current());
        if (f->seh_state) {
            tt_fiber_tls *saved_ft = tt_cur_fiber_tls;
            uint64_t saved_fid = tt_cur_fiber_id;
            tt_fiber_run_watch saved_rw = tt_cur_run_watch;
            tt_cur_fiber_tls = (tt_fiber_tls *)f->fiber_tls;
            tt_cur_fiber_id = f->fiber_id;
            tt_cur_run_watch = f->run_watch;
            tt_seh_fiber_free(f->seh_state);
            f->fiber_tls = tt_cur_fiber_tls;
            f->fiber_id = tt_cur_fiber_id;
            f->run_watch = tt_cur_run_watch;
            tt_cur_fiber_tls = saved_ft;
            tt_cur_fiber_id = saved_fid;
            tt_cur_run_watch = saved_rw;
            f->seh_state = nullptr;
        }
        tt_fiber_run_watch rw = f->run_watch;
        f->run_watch = {};
        if (rw.state_ptr) run_watch_cas_tid(rw.state_ptr, rw.gen, 0u);
        if (rw.dtor) rw.dtor(rw.ctx);
        if (f->cxx_eh_state) { tt_cxx_eh_fiber_free(f->cxx_eh_state); f->cxx_eh_state = nullptr; }
        if (void *ft = f->fiber_tls) { f->fiber_tls = nullptr; tt_fiber_tls_free(ft); }
        if (f->actctx) { tt_actctx_fiber_free(f->actctx); f->actctx = nullptr; }
        fls = f->fls;
        f->fls = nullptr;
        u_end.held(f);
    }
    if (fls) tt_fls_destroy(fls);   /* FLS callbacks run for the deleted fiber's values */
    {
        tt::NoSuspend ns;
        u_end.end();
        fiber_finish_delete(f);
    }
    u_seh.end();
    if (__builtin_expect(__atomic_load_n(&retired_pending, __ATOMIC_ACQUIRE) != 0, 0)) fiber_drain_retired();
}

TT_EXPORTS("kernel32", fibers,
    TT_X(ConvertThreadToFiber), TT_X(ConvertThreadToFiberEx), TT_X(ConvertFiberToThread), TT_X(IsThreadAFiber),
    TT_X(CreateFiber), TT_X(CreateFiberEx), TT_X(SwitchToFiber), TT_X(DeleteFiber))
