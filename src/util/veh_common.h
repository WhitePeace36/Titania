/*
 * Shared VEH/VCH list & RCU snapshot dispatch, top-level filter, thread-exit cleanup,
 * XState restore helpers, fault-frame writability probe, and crash signal helpers shared
 * by src/seh.cpp (x64) and src/seh32.cpp (i386) so both architectures stay 100% in sync (UNF-10).
 *
 * Included ONLY by src/seh.cpp (x64 builds) or src/seh32.cpp (i386 builds) — never both in one binary.
 * The including TU must provide static bool on_this_stack(uintptr_t), static bool frame_left(uintptr_t, uintptr_t),
 * static struct sigaction prev_actions[32], and (before tt_seh_common_crash_helpers) tt_process::tt_log_fd_cached().
 */
#pragma once
#include "titania.h"
#include "../seh_diag.h"
#include "guest_probe.h"
#include "rwlock.h"
#include "sysv_lock.h"
#include "wow64_mirror.h"
#include "../console_session.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* ---- AVX-512 XState internal helpers (implemented in src/ntdll_rtl_ext.cpp, EXC2-4) ---- */
enum { TT_XS_AVX512 = 4 };
extern "C" {
uint32_t tt_xstate_fault_size(void);
void tt_xstate_fault_fx(CONTEXT *c, uint8_t *xs, const uint8_t *fx);
void tt_xstate_fault_from_live(CONTEXT *c, uint8_t *xs, const uint8_t *xsave_buf, uint64_t rfbm);
uint64_t tt_xstate_read_avx512(const CONTEXT *c, uint8_t *xsave_buf, uint64_t live_rfbm, NTSTATUS *st);
uint64_t tt_xstate_prepare_avx512(const CONTEXT *c, uint8_t *xsave_buf, uint64_t *out_bv, NTSTATUS *st);
uint64_t tt_xstate_save_live_avx512(uint8_t *xsave_buf);
void tt_xstate_load_avx512(const uint8_t *xsave_buf, uint64_t rfbm, uint64_t bv);
int tt_xstate_ymm_read(const CONTEXT *c, uint8_t *out, NTSTATUS *st);
NTSTATUS tt_xstate_check_ex(const CONTEXT *c, DWORD flags);
extern __attribute__((visibility("hidden"))) uint8_t tt_dr_ever_set;
}

/* ---- XState AVX/AVX-512 context reader & DR fast-path guard (shared by seh.cpp and seh32.cpp) ---- */
enum class XstateYmmKind { None = 0, InitState = 1, Active = 2 };
static const uint8_t *const TT_YMMH_ZERO = (const uint8_t *)(uintptr_t)1;

static inline XstateYmmKind xstate_ymm_read(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    return (XstateYmmKind)tt_xstate_ymm_read(c, out, st);
}

static inline const uint8_t *xstate_ymm_restore(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    XstateYmmKind k = xstate_ymm_read(c, out, st);
    if (k == XstateYmmKind::Active) return out;
    if (k == XstateYmmKind::InitState) return TT_YMMH_ZERO;
    return nullptr;
}

static inline void tt_ymmh_zero(void)
{
    __asm__ volatile("vzeroupper" ::: "memory");
}

static inline bool tt_dr_need_restore(const CONTEXT *c)
{
    if (__builtin_expect(__atomic_load_n(&tt_dr_ever_set, __ATOMIC_ACQUIRE) != 0, 0)) return true;
#ifdef __x86_64__
    return __builtin_expect((c->Dr7 & ~0x400ull) != 0, 0);
#else
    return __builtin_expect(((c->Dr7 & ~0x400u) | c->Dr0 | c->Dr1 | c->Dr2 | c->Dr3) != 0, 0);
#endif
}

/* ---- Forward declarations of TU-specific helpers ---- */
static bool on_this_stack(uintptr_t a);
static bool frame_left(uintptr_t a, uintptr_t sp);
extern "C" void *tt_encode_pointer(void *);
extern "C" void *tt_decode_pointer(void *);
extern "C" volatile int tt_process_exiting;
extern "C" int tt_vm_stack_host(tt_thread *t, void *addr, uintptr_t sp);
extern "C" bool tt_stack_guard_on_stack(tt_thread *t, void *addr, uintptr_t sp);
extern "C" bool tt_stack_zone_open(tt_thread *t);
namespace tt_process { int tt_log_fd(void); int tt_log_fd_cached(void); }

/* ---- Vectored Exception / Continue Handler list & striped RCU snapshots ---- */
typedef LONG (WINAPI *veh_fn)(EXCEPTION_POINTERS *);
struct veh {
    veh *flink;             /* LIST_ENTRY::Flink (Windows 10/11 VECTORED_HANDLER ABI) */
    veh *blink;             /* LIST_ENTRY::Blink */
    ULONG_PTR *count;       /* pointer to refs */
    void *unk1;
    veh_fn func;            /* EncodePointer(fn) */
    ULONG_PTR refs;
    uint64_t id;
    uint8_t removed;        /* 1 once registration removed (prevents double-remove while in-flight) */
    uint32_t leaked;        /* refs leaked by ExitThread inside this handler (Win11 parity) */
    veh *retire_next;
};
static veh veh_list = { &veh_list, &veh_list, NULL, NULL, NULL, 0, 0, 0, 0, NULL };
static veh vch_list = { &vch_list, &vch_list, NULL, NULL, NULL, 0, 0, 0, 0, NULL };
static uint64_t veh_next_id;
static pthread_rwlock_t veh_lock = PTHREAD_RWLOCK_INITIALIZER;
static veh_fn top_filter;

struct veh_snap_item { veh *v; veh_fn fn; uint64_t id; };
struct veh_snap { veh_snap *retire_next; uint64_t gen; size_t count; veh_snap_item items[]; };
struct alignas(64) veh_reader_stripe { uint32_t n[2]; };
static veh_reader_stripe veh_reader_stripes[64];
static uint32_t veh_stripe_next;
static __thread uint8_t veh_stripe_slot;
alignas(64) static uint32_t veh_rcu_epoch;
struct veh_reclaim_batch { veh_snap *snaps; veh *nodes; };
static veh_reclaim_batch veh_retired_cur;
static veh_reclaim_batch veh_retired_prev;
alignas(64) static veh_snap *veh_snap_cur[2];   /* [0]=veh_list, [1]=vch_list */
static uint64_t veh_snap_gen[2];

static inline unsigned veh_stripe_idx(void)
{
    unsigned s = veh_stripe_slot;
    if (__builtin_expect(!s, 0))
        s = veh_stripe_slot = (uint8_t)((__atomic_fetch_add(&veh_stripe_next, 1u, __ATOMIC_RELAXED) & 63u) + 1u);
    return s - 1u;
}
static inline int veh_list_idx(const veh *head) { return head == &veh_list ? 0 : 1; }

static bool veh_epoch_drained_locked(uint32_t bit)
{
    for (size_t i = 0; i < 64; i++)
        if (__atomic_load_n(&veh_reader_stripes[i].n[bit], __ATOMIC_SEQ_CST) != 0) return false;
    return true;
}
static void veh_reclaim_append(veh_reclaim_batch &dst, veh_reclaim_batch src)
{
    if (src.snaps) {
        veh_snap *tail = src.snaps;
        while (tail->retire_next) tail = tail->retire_next;
        tail->retire_next = dst.snaps;
        dst.snaps = src.snaps;
    }
    if (src.nodes) {
        veh *tail = src.nodes;
        while (tail->retire_next) tail = tail->retire_next;
        tail->retire_next = dst.nodes;
        dst.nodes = src.nodes;
    }
}
static veh_reclaim_batch veh_reclaim_detach_locked(void)
{
    if (!veh_retired_prev.snaps && !veh_retired_prev.nodes &&
        !veh_retired_cur.snaps && !veh_retired_cur.nodes)
        return { NULL, NULL };
    uint32_t cur_ep = __atomic_load_n(&veh_rcu_epoch, __ATOMIC_RELAXED);
    uint32_t prev_bit = (cur_ep ^ 1u) & 1u;
    if (!veh_epoch_drained_locked(prev_bit)) return { NULL, NULL };
    veh_reclaim_batch out = veh_retired_prev;
    veh_retired_prev = { NULL, NULL };
    if (veh_retired_cur.snaps || veh_retired_cur.nodes) {
        veh_retired_prev = veh_retired_cur;
        veh_retired_cur = { NULL, NULL };
        __atomic_store_n(&veh_rcu_epoch, cur_ep + 1u, __ATOMIC_SEQ_CST);
        if (veh_epoch_drained_locked(cur_ep & 1u)) {
            veh_reclaim_append(out, veh_retired_prev);
            veh_retired_prev = { NULL, NULL };
        }
    }
    return out;
}
static void veh_free_retired(veh_reclaim_batch b)
{
    while (b.snaps) { veh_snap *next = b.snaps->retire_next; free(b.snaps); b.snaps = next; }
    while (b.nodes) { veh *next = b.nodes->retire_next; free(b.nodes); b.nodes = next; }
}
static veh_snap *veh_build_snap_locked(veh *head, veh *skip)
{
    size_t n = 0;
    for (veh *v = head->flink; v != head; v = v->flink) if (v != skip && !v->removed) n++;
    if (!n) return NULL;
    veh_snap *ns = (veh_snap *)malloc(sizeof(veh_snap) + n * sizeof(veh_snap_item));
    if (!ns) return NULL;
    ns->retire_next = NULL;
    ns->count = n;
    size_t k = 0;
    for (veh *v = head->flink; v != head; v = v->flink)
        if (v != skip && !v->removed) ns->items[k++] = { v, (veh_fn)tt_decode_pointer((void *)v->func), v->id };
    return ns;
}
static veh_reclaim_batch veh_publish_snap_locked(veh *head, veh_snap *ns)
{
    int idx = veh_list_idx(head);
    uint64_t gen = veh_snap_gen[idx] + 1u;
    if (ns) ns->gen = gen;
    __atomic_store_n(&veh_snap_gen[idx], gen, __ATOMIC_SEQ_CST);
    veh_snap *old = __atomic_exchange_n(&veh_snap_cur[idx], ns, __ATOMIC_SEQ_CST);
    if (old) { old->retire_next = veh_retired_cur.snaps; veh_retired_cur.snaps = old; }
    return veh_reclaim_detach_locked();
}
/* Lock-free refcount acquire inside a reader stripe (cold fallback for nesting depth >= 16). */
static inline bool veh_try_addref(veh *v)
{
    if (__builtin_expect(__atomic_load_n(&v->removed, __ATOMIC_ACQUIRE) != 0, 0)) return false;
    ULONG_PTR cur = __atomic_load_n(&v->refs, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&v->refs, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}
static void veh_unlink_locked(veh *head, veh *v)
{
    if (v->blink == head) __atomic_store_n(&head->flink, v->flink, __ATOMIC_RELEASE);
    else v->blink->flink = v->flink;
    v->flink->blink = v->blink;
    if (head->flink == head && tt_peb) {
        uint32_t bit = head == &veh_list ? PEB_CPF_USING_VEH : PEB_CPF_USING_VCH;
        __atomic_fetch_and((uint32_t *)(tt_peb + PEB_CrossProcessFlags), ~bit, __ATOMIC_RELEASE);
#if !TT_64
        tt_peb64_and_u32(PEB64_CrossProcessFlags, ~bit);
#endif
    }
}
static __attribute__((noinline, cold)) void veh_finish_unlink(veh *head, veh *target, uint64_t id)
{
    veh_reclaim_batch reclaim = {};
    {
        tt::SysvScopedWrLock l(veh_lock);
        for (veh *v = head->flink; v != head; v = v->flink) {
            if (v == target && v->id == id && __atomic_load_n(&v->refs, __ATOMIC_ACQUIRE) == 0) {
                veh_unlink_locked(head, v);
                v->retire_next = veh_retired_cur.nodes;
                veh_retired_cur.nodes = v;
                break;
            }
        }
        reclaim = veh_reclaim_detach_locked();
    }
    veh_free_retired(reclaim);
}
static inline void veh_drop_ref_fast(veh *head, veh *v, uint64_t id)
{
    if (__builtin_expect(__atomic_fetch_sub(&v->refs, 1, __ATOMIC_ACQ_REL) == 1, 0))
        veh_finish_unlink(head, v, id);
}

struct veh_call_frame { uintptr_t sp; veh *head; veh *v; uint64_t id; uintptr_t fault_addr; uint8_t stripe; uint8_t ep_bit; };
struct veh_call_stack {
    veh_call_frame items[16];
    size_t n;
    void unwind(uintptr_t sp)
    {
        if (__builtin_expect(!n || !frame_left(items[n - 1].sp, sp), 1)) return;
        tt_nosuspend_enter();
        while (n && frame_left(items[n - 1].sp, sp)) {
            veh_call_frame vf = items[--n];
            __atomic_fetch_sub(&veh_reader_stripes[vf.stripe].n[vf.ep_bit], 1u, __ATOMIC_RELEASE);
        }
        tt_nosuspend_leave();
    }
    void drop_all()
    {
        if (__builtin_expect(!n, 1)) return;
        tt_nosuspend_enter();
        while (n) {
            veh_call_frame vf = items[--n];
            __atomic_fetch_sub(&veh_reader_stripes[vf.stripe].n[vf.ep_bit], 1u, __ATOMIC_RELEASE);
        }
        tt_nosuspend_leave();
    }
    bool push(uintptr_t sp, veh *head, veh *v, uint64_t id, uintptr_t fault_addr, uint8_t stripe, uint8_t ep_bit)
    {
        if (__builtin_expect(n != 0, 0))
            unwind(sp + 1);   /* drop frames skipped by raw/compiler longjmp (e.g. __builtin_longjmp), incl. same-depth loops */
        if (n >= sizeof items / sizeof items[0]) return false;
        items[n] = { sp, head, v, id, fault_addr, stripe, ep_bit };
        __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry first (bug: a thread moved out in between dropped the old entry's reference again) */
        n++;
        return true;
    }
    void update_cur(uintptr_t sp, veh *v, uint64_t id)
    {
        if (__builtin_expect(n && items[n - 1].sp == sp, 1)) {
            items[n - 1].v = v;
            items[n - 1].id = id;
            return;
        }
        for (size_t i = n; i > 0; i--) {
            if (items[i - 1].sp == sp) { items[i - 1].v = v; items[i - 1].id = id; return; }
        }
    }
    /* the call at sp returned: its frame and those above it on this stack (nested calls a jump left) come off, each dropping
     * its RCU reader stripe once; another fiber's frames above it are calls still running there and stay. */
    void leave(uintptr_t sp, uint8_t stripe, uint8_t ep_bit)
    {
        if (__builtin_expect(n && items[n - 1].sp == sp && items[n - 1].stripe == stripe && items[n - 1].ep_bit == ep_bit, 1)) {
            n--;
            __atomic_fetch_sub(&veh_reader_stripes[stripe].n[ep_bit], 1u, __ATOMIC_RELEASE);
            return;
        }
        size_t i = n;
        while (i && !(items[i - 1].sp == sp && items[i - 1].stripe == stripe && items[i - 1].ep_bit == ep_bit)) i--;
        if (!i) return;
        size_t keep = i - 1, end = n;
        n = keep;
        for (size_t j = i; j < end; j++) {
            if (on_this_stack(items[j].sp))
                __atomic_fetch_sub(&veh_reader_stripes[items[j].stripe].n[items[j].ep_bit], 1u, __ATOMIC_RELEASE);
            else items[n++] = items[j];
        }
        __atomic_fetch_sub(&veh_reader_stripes[stripe].n[ep_bit], 1u, __ATOMIC_RELEASE);
    }
    __attribute__((always_inline)) inline void swap_with(veh_call_stack &dst)
    {
        size_t a = n, b = dst.n;
        if (!(a | b)) return;
        n = b;
        dst.n = a;
        if (!b) {
            if (__builtin_expect(a == 1, 1)) dst.items[0] = items[0];
            else memcpy(dst.items, items, a * sizeof(veh_call_frame));
        } else if (!a) {
            if (__builtin_expect(b == 1, 1)) items[0] = dst.items[0];
            else memcpy(items, dst.items, b * sizeof(veh_call_frame));
        } else {
            size_t common = a < b ? a : b;
            for (size_t i = 0; i < common; i++) {
                veh_call_frame tmp = dst.items[i];
                dst.items[i] = items[i];
                items[i] = tmp;
            }
            if (a > b) memcpy(&dst.items[b], &items[b], (a - b) * sizeof(veh_call_frame));
            else if (b > a) memcpy(&items[a], &dst.items[a], (b - a) * sizeof(veh_call_frame));
        }
    }
};
static __thread veh_call_stack veh_calls;

static void *add_veh(veh *head, ULONG first, veh_fn fn)
{
    veh *v = (veh *)calloc(1, sizeof *v);
    if (!v) return NULL;
    v->count = &v->refs;
    v->func = (veh_fn)tt_encode_pointer((void *)fn);
    v->refs = 1;
    veh_reclaim_batch reclaim = {};
    bool ok = false;
    {
        tt::SysvScopedWrLock l(veh_lock);
        size_t n = 1;
        for (veh *t = head->flink; t != head; t = t->flink) if (!t->removed) n++;
        veh_snap *ns = (veh_snap *)malloc(sizeof(veh_snap) + n * sizeof(veh_snap_item));
        if (ns) {
            v->id = ++veh_next_id;
            if (first) {
                v->flink = head->flink;
                v->blink = head;
                head->flink->blink = v;
                __atomic_store_n(&head->flink, v, __ATOMIC_RELEASE);
            } else {
                v->flink = head;
                v->blink = head->blink;
                head->blink = v;
                if (v->blink == head) __atomic_store_n(&head->flink, v, __ATOMIC_RELEASE);
                else v->blink->flink = v;
            }
            if (tt_peb) {
                uint32_t bit = head == &veh_list ? PEB_CPF_USING_VEH : PEB_CPF_USING_VCH;
                __atomic_fetch_or((uint32_t *)(tt_peb + PEB_CrossProcessFlags), bit, __ATOMIC_RELEASE);
#if !TT_64
                tt_peb64_or_u32(PEB64_CrossProcessFlags, bit);
#endif
            }
            ns->retire_next = NULL;
            ns->count = n;
            size_t k = 0;
            for (veh *t = head->flink; t != head; t = t->flink)
                if (!t->removed) ns->items[k++] = { t, (veh_fn)tt_decode_pointer((void *)t->func), t->id };
            reclaim = veh_publish_snap_locked(head, ns);
            ok = true;
        }
    }
    veh_free_retired(reclaim);
    if (!ok) { free(v); return NULL; }
    return v;
}
static ULONG remove_veh(veh *head, void *h)
{
    if (!h) return 0;
    veh_reclaim_batch reclaim = {};
    ULONG ret = 0;
    {
        tt::SysvScopedWrLock l(veh_lock);
        for (veh *v = head->flink; v != head; v = v->flink) if (v == h) {
            if (v->leaked > 0) {
                v->leaked--;
                if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                    veh_unlink_locked(head, v);
                    v->retire_next = veh_retired_cur.nodes;
                    veh_retired_cur.nodes = v;
                    reclaim = veh_reclaim_detach_locked();
                }
                ret = 1;
            } else if (!v->removed) {
                size_t rem = 0;
                for (veh *t = head->flink; t != head; t = t->flink) if (t != v && !t->removed) rem++;
                veh_snap *ns = rem ? veh_build_snap_locked(head, v) : NULL;
                if (rem && !ns) break;
                __atomic_store_n(&v->removed, 1, __ATOMIC_RELEASE);
                if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                    veh_unlink_locked(head, v);
                    v->retire_next = veh_retired_cur.nodes;
                    veh_retired_cur.nodes = v;
                }
                reclaim = veh_publish_snap_locked(head, ns);
                ret = 1;
            }
            break;
        }
    }
    veh_free_retired(reclaim);
    return ret;
}
static WINAPI void *tt_AddVectoredExceptionHandler(ULONG first, veh_fn fn) { return add_veh(&veh_list, first, fn); }
static WINAPI ULONG tt_RemoveVectoredExceptionHandler(void *h) { return remove_veh(&veh_list, h); }
static WINAPI void *tt_AddVectoredContinueHandler(ULONG first, veh_fn fn) { return add_veh(&vch_list, first, fn); }
static WINAPI ULONG tt_RemoveVectoredContinueHandler(void *h) { return remove_veh(&vch_list, h); }
static WINAPI veh_fn tt_SetUnhandledExceptionFilter(veh_fn f) { return __atomic_exchange_n(&top_filter, f, __ATOMIC_ACQ_REL); }
static WINAPI void tt_RtlSetUnhandledExceptionFilter(veh_fn f) { __atomic_store_n(&top_filter, f, __ATOMIC_RELEASE); }

static inline void exit_fault_park(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0, 0)) tt_exit_process((int)0xC0000005);
}

extern bool tt_top_filter_exc_enter(uint32_t code, const void *addr, bool is_av, uint64_t av_op, uint64_t av_addr);
extern void tt_top_filter_exc_leave(bool owned);

static __thread uintptr_t top_filter_frame;
static __thread uintptr_t top_filter_exc_frame;
static __thread veh_fn top_filter_fn;
static __thread int top_filter_depth;
static __thread bool top_filter_unhandled;

static __attribute__((noinline)) LONG invoke_top_filter(EXCEPTION_POINTERS *ep, bool from_unhandled)
{
    veh_fn f = __atomic_load_n(&top_filter, __ATOMIC_ACQUIRE);
    if (!f) return 0;
    uintptr_t here = (uintptr_t)__builtin_frame_address(0);
    uintptr_t prev_frame = top_filter_frame;
    veh_fn prev_fn = top_filter_fn;
    int prev_depth = top_filter_depth;
    bool prev_unh = top_filter_unhandled;
    bool here_on = on_this_stack(here);
    bool prev_on = prev_frame && on_this_stack(prev_frame);
    uintptr_t dist = here < prev_frame ? prev_frame - here : here - prev_frame;
    bool other_stack = prev_frame && (here_on != prev_on || (!here_on && dist >= (16u << 20)));
    bool nested = prev_frame && !other_stack && here < prev_frame;
    if (nested) {
        if (from_unhandled) return 0;   /* dispatcher fault inside active filter */
        if (prev_fn == f && (prev_unh || prev_depth >= 2)) return 0;
    }
    top_filter_frame = here;
    top_filter_fn = f;
    top_filter_depth = (nested && prev_fn == f) ? (prev_depth + 1) : 1;
    top_filter_unhandled = from_unhandled || (nested && prev_unh);
    bool stashed = false;
    if (from_unhandled && ep && ep->ExceptionRecord) {
        const EXCEPTION_RECORD *rec = ep->ExceptionRecord;
        stashed = tt_top_filter_exc_enter(rec->ExceptionCode, rec->ExceptionAddress,
            rec->ExceptionCode == 0xC0000005u && rec->NumberParameters >= 2,
            rec->NumberParameters >= 2 ? (uint64_t)rec->ExceptionInformation[0] : 0,
            rec->NumberParameters >= 2 ? (uint64_t)rec->ExceptionInformation[1] : 0);
        if (stashed) top_filter_exc_frame = here;
    }
    LONG r = f(ep);
    if (stashed && top_filter_exc_frame == here) {
        top_filter_exc_frame = 0;
        tt_top_filter_exc_leave(true);
    }
    if (other_stack || nested) {
        top_filter_frame = prev_frame;
        top_filter_fn = prev_fn;
        top_filter_depth = prev_depth;
        top_filter_unhandled = prev_unh;
    } else {
        top_filter_frame = 0;
        top_filter_fn = nullptr;
        top_filter_depth = 0;
        top_filter_unhandled = false;
    }
    return r;
}
static __attribute__((noinline)) LONG call_top_filter(EXCEPTION_POINTERS *ep)
{
    return invoke_top_filter(ep, true);
}
static inline void veh_thread_exit_common(void)
{
    if (__builtin_expect(veh_calls.n > 0, 0)) {
        tt::SysvScopedWrLock l(veh_lock);
        for (size_t i = 0; i < veh_calls.n; i++) {
            veh *head = veh_calls.items[i].head;
            for (veh *v = head->flink; v != head; v = v->flink) {
                if (v == veh_calls.items[i].v && v->id == veh_calls.items[i].id && !v->removed) {
                    __atomic_fetch_add(&v->refs, 1, __ATOMIC_ACQ_REL);
                    v->leaked++;
                    break;
                }
            }
            __atomic_fetch_sub(&veh_reader_stripes[veh_calls.items[i].stripe].n[veh_calls.items[i].ep_bit], 1u, __ATOMIC_RELEASE);
        }
        veh_calls.n = 0;
    }
    top_filter_frame = 0;
    if (top_filter_exc_frame) { top_filter_exc_frame = 0; tt_top_filter_exc_leave(true); }
    top_filter_fn = nullptr;
    top_filter_depth = 0;
    top_filter_unhandled = false;
}
static bool check_resource_write(const EXCEPTION_RECORD *rec)
{
    return tt_check_resource_write(rec, tt_seh_safe_read);
}
static WINAPI LONG tt_UnhandledExceptionFilter(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && (ep->ExceptionRecord->ExceptionFlags & 0x10u /* EXCEPTION_NESTED_CALL */)) return 0;
    if (ep && check_resource_write(ep->ExceptionRecord)) return -1 /* EXCEPTION_CONTINUE_EXECUTION */;
    if (tt_dbg_on) return 0;
    LONG r = invoke_top_filter(ep, false);
    if (r != 0 /* EXCEPTION_CONTINUE_SEARCH */) return r;
    if (tt_dbg_aedebug_launch() && tt_dbg_on) return 0;
    return 1 /* EXCEPTION_EXECUTE_HANDLER */;
}

/* ---- VEH debug tracing (zero cost when tt_debug == 0) ---- */
static uint32_t veh_pre_rare_n, veh_pre_gen_n, veh_cont_rare_n, veh_cont_gen_n;
static inline bool veh_trace_has_budget(DWORD code, uint32_t *rare_n, uint32_t *gen_n)
{
    if (code == 0xC0000096u || code == 0xC000001Du)
        return __atomic_load_n(rare_n, __ATOMIC_RELAXED) < 64u;
    return __atomic_load_n(gen_n, __ATOMIC_RELAXED) < 16u;
}
static __attribute__((noinline, cold)) void trace_veh_pre(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const void *fn)
{
    DWORD code = rec ? rec->ExceptionCode : 0;
    if (code == 0xC0000096u || code == 0xC000001Du) {
        if (__atomic_fetch_add(&veh_pre_rare_n, 1u, __ATOMIC_RELAXED) >= 64u) return;
    } else {
        if (code == 0x80000003u || code == 0x406D1388u || code == 0x40010006u || code == 0x4001000Au) return;
        if (__atomic_fetch_add(&veh_pre_gen_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    }
    extern void tt_code_name(const void *pc, char *out, size_t n);
#ifdef __x86_64__
    uintptr_t pc = ctx ? (uintptr_t)ctx->Rip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
#else
    uintptr_t pc = ctx ? (uintptr_t)ctx->Eip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
#endif
    char hnm[96], pcnm[96];
    tt_code_name(fn, hnm, sizeof hnm);
    tt_code_name((const void *)pc, pcnm, sizeof pcnm);
    uint8_t ibuf[32];
    size_t got = tt_seh_safe_read_partial(pc, ibuf, sizeof ibuf);
    static const char hx[] = "0123456789abcdef";
    char hex[32 * 2 + 1];
    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[ibuf[k] >> 4]; hex[k * 2 + 1] = hx[ibuf[k] & 0xF]; }
    hex[got * 2] = '\0';
    tt_log("VEH-pre code=0x%x pc=%p fn=%p (%s) at=%s bytes[%zu]=%s\n",
           (unsigned)code, (const void *)pc, fn, hnm, pcnm, got, hex);
}
static __attribute__((noinline, cold)) void trace_veh_cont(const EXCEPTION_RECORD *rec, uintptr_t orig_pc, const CONTEXT *ctx)
{
    DWORD code = rec ? rec->ExceptionCode : 0;
    if (code == 0xC0000096u || code == 0xC000001Du) {
        if (__atomic_fetch_add(&veh_cont_rare_n, 1u, __ATOMIC_RELAXED) >= 64u) return;
    } else {
        if (code == 0x80000003u || code == 0x406D1388u || code == 0x40010006u || code == 0x4001000Au) return;
        if (__atomic_fetch_add(&veh_cont_gen_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    }
    extern void tt_code_name(const void *pc, char *out, size_t n);
#ifdef __x86_64__
    uintptr_t ip = ctx ? (uintptr_t)ctx->Rip : 0;
#else
    uintptr_t ip = ctx ? (uintptr_t)ctx->Eip : 0;
#endif
    char nm[96];
    tt_code_name((const void *)ip, nm, sizeof nm);
    uint8_t cbuf[64];
    size_t got = tt_seh_safe_read_partial(ip, cbuf, sizeof cbuf);
    static const char hx[] = "0123456789abcdef";
    char hex[64 * 2 + 1];
    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[cbuf[k] >> 4]; hex[k * 2 + 1] = hx[cbuf[k] & 0xF]; }
    hex[got * 2] = '\0';
#ifdef __x86_64__
    tt_log("VEH-cont code=0x%x orig_pc=%p -> rip=%p (%s) rsp=%p rax=0x%llx rcx=0x%llx rdx=0x%llx rbx=0x%llx code[%zu]=%s\n",
           (unsigned)code, (const void *)orig_pc, (const void *)ip, nm,
           (const void *)(uintptr_t)(ctx ? ctx->Rsp : 0),
           (unsigned long long)(ctx ? ctx->Rax : 0), (unsigned long long)(ctx ? ctx->Rcx : 0),
           (unsigned long long)(ctx ? ctx->Rdx : 0), (unsigned long long)(ctx ? ctx->Rbx : 0),
           got, hex);
#else
    tt_log("VEH-cont code=0x%x orig_pc=%p -> eip=%p (%s) esp=%p eax=0x%x ecx=0x%x edx=0x%x ebx=0x%x code[%zu]=%s\n",
           (unsigned)code, (const void *)orig_pc, (const void *)ip, nm,
           (const void *)(uintptr_t)(ctx ? ctx->Esp : 0),
           (unsigned)(ctx ? ctx->Eax : 0), (unsigned)(ctx ? ctx->Ecx : 0),
           (unsigned)(ctx ? ctx->Edx : 0), (unsigned)(ctx ? ctx->Ebx : 0),
           got, hex);
#endif
}

/* Cold fallback when VEH nesting exceeds veh_call_stack capacity (depth >= 16):
 * drops the reader stripe before invoking guest code so a deep NtContinue/ExitThread cannot leak a stripe. */
template <class InvokeFn>
static __attribute__((noinline, cold)) LONG call_veh_deep_fallback(veh *head, veh_snap *s, unsigned stripe, uint8_t ep_bit,
    EXCEPTION_RECORD *rec, CONTEXT *ctx, void **handled_fn_out, InvokeFn &&invoke)
{
    size_t k = s->count;
    veh_snap_item stack_snap[32];
    veh_snap_item *snap = stack_snap;
    if (k <= 32) {
        memcpy(stack_snap, s->items, k * sizeof(veh_snap_item));
    } else {
        veh_snap_item *heap = (veh_snap_item *)malloc(k * sizeof(veh_snap_item));
        if (heap) { memcpy(heap, s->items, k * sizeof(veh_snap_item)); snap = heap; }
        else { k = 32; memcpy(stack_snap, s->items, k * sizeof(veh_snap_item)); }
    }
    bool first_pinned = veh_try_addref(snap[0].v);
    __atomic_fetch_sub(&veh_reader_stripes[stripe].n[ep_bit], 1u, __ATOMIC_RELEASE);
    tt_nosuspend_leave();
    EXCEPTION_POINTERS ep = { rec, ctx };
    LONG r = 0;
    void *last_fn = nullptr;
    for (size_t i = 0; i < k && !r; i++) {
        veh *cur = snap[i].v;
        veh_fn fn = snap[i].fn;
        uint64_t id = snap[i].id;
        if (i == 0) {
            if (!first_pinned) continue;
        } else {
            tt_nosuspend_enter();
            uint32_t e2;
            for (;;) {
                e2 = __atomic_load_n(&veh_rcu_epoch, __ATOMIC_RELAXED);
                __atomic_fetch_add(&veh_reader_stripes[stripe].n[e2 & 1u], 1u, __ATOMIC_SEQ_CST);
                if (__builtin_expect(__atomic_load_n(&veh_rcu_epoch, __ATOMIC_SEQ_CST) == e2, 1)) break;
                __atomic_fetch_sub(&veh_reader_stripes[stripe].n[e2 & 1u], 1u, __ATOMIC_RELEASE);
            }
            bool pinned = false;
            veh_snap *cs = __atomic_load_n(&veh_snap_cur[veh_list_idx(head)], __ATOMIC_SEQ_CST);
            if (cs) {
                for (size_t j = 0; j < cs->count; j++) {
                    if (cs->items[j].v == cur && cs->items[j].id == id) { pinned = veh_try_addref(cur); break; }
                }
            }
            __atomic_fetch_sub(&veh_reader_stripes[stripe].n[e2 & 1u], 1u, __ATOMIC_RELEASE);
            tt_nosuspend_leave();
            if (!pinned) continue;
        }
        if (fn) {
            last_fn = (void *)fn;
            if (invoke(fn, &ep) == -1) r = -1;
        }
        veh_drop_ref_fast(head, cur, id);
    }
    if (handled_fn_out) *handled_fn_out = last_fn;
    if (snap != stack_snap) free(snap);
    return r;
}

/* Lock-free 2-epoch striped-reader RCU snapshot dispatch for VEH/VCH (H8HP-2).
 * Holds the thread's cache-line-isolated RCU reader stripe across the handler loop so concurrent
 * multi-threaded exceptions perform zero atomic RMWs on shared veh::refs and zero snapshot copies.
 * invoke(veh_fn, EXCEPTION_POINTERS *) runs the arch-specific handler entry. */
template <class InvokeFn>
static LONG call_veh_common(veh *head, EXCEPTION_RECORD *rec, CONTEXT *ctx, void **handled_fn_out, InvokeFn &&invoke)
{
    int idx = veh_list_idx(head);
    if (!__atomic_load_n(&veh_snap_cur[idx], __ATOMIC_ACQUIRE)) return 0;
    unsigned stripe = veh_stripe_idx();
    uint32_t epoch;
    tt_nosuspend_enter();
    for (;;) {
        epoch = __atomic_load_n(&veh_rcu_epoch, __ATOMIC_RELAXED);
        __atomic_fetch_add(&veh_reader_stripes[stripe].n[epoch & 1u], 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&veh_rcu_epoch, __ATOMIC_SEQ_CST) == epoch, 1)) break;
        __atomic_fetch_sub(&veh_reader_stripes[stripe].n[epoch & 1u], 1u, __ATOMIC_RELEASE);
    }
    uint8_t ep_bit = (uint8_t)(epoch & 1u);
    veh_snap *s = __atomic_load_n(&veh_snap_cur[idx], __ATOMIC_SEQ_CST);
    if (__builtin_expect(!s || !s->count, 0)) {
        __atomic_fetch_sub(&veh_reader_stripes[stripe].n[ep_bit], 1u, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
        return 0;
    }
    DWORD exc_code = rec ? rec->ExceptionCode : 0;
    uintptr_t av_fault_addr = (head == &veh_list && rec && exc_code == 0xC0000005u && rec->NumberParameters >= 2)
                              ? (uintptr_t)rec->ExceptionInformation[1] : 0;
    uintptr_t vsp = (uintptr_t)&s;
    if (__builtin_expect(!veh_calls.push(vsp, head, s->items[0].v, s->items[0].id, av_fault_addr, (uint8_t)stripe, ep_bit), 0))
        return call_veh_deep_fallback(head, s, stripe, ep_bit, rec, ctx, handled_fn_out, static_cast<InvokeFn &&>(invoke));
    tt_nosuspend_leave();

    size_t k = s->count;
    EXCEPTION_POINTERS ep = { rec, ctx };
    LONG r = 0;
    void *last_fn = nullptr;
    bool dbg_eligible = __builtin_expect(
        tt_debug >= 1 && head == &veh_list &&
        exc_code != 0x80000003u && exc_code != 0x406D1388u &&
        exc_code != 0x40010006u && exc_code != 0x4001000Au &&
        (veh_trace_has_budget(exc_code, &veh_pre_rare_n, &veh_pre_gen_n) ||
         veh_trace_has_budget(exc_code, &veh_cont_rare_n, &veh_cont_gen_n)), 0);
    for (size_t i = 0; i < k && !r; i++) {
        veh *cur = s->items[i].v;
        veh_fn fn = s->items[i].fn;
        if (__builtin_expect(__atomic_load_n(&cur->removed, __ATOMIC_ACQUIRE) != 0, 0)) continue;
        if (i != 0) veh_calls.update_cur(vsp, cur, s->items[i].id);
        uintptr_t orig_pc = 0;
        if (fn) {
            last_fn = (void *)fn;
            if (__builtin_expect(dbg_eligible, 0)) {
#ifdef __x86_64__
                orig_pc = ctx ? (uintptr_t)ctx->Rip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
#else
                orig_pc = ctx ? (uintptr_t)ctx->Eip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
#endif
                if (veh_trace_has_budget(exc_code, &veh_pre_rare_n, &veh_pre_gen_n))
                    trace_veh_pre(rec, ctx, (const void *)fn);
            }
            if (invoke(fn, &ep) == -1) r = -1;
        }
        if (__builtin_expect(r == -1 && dbg_eligible && fn && veh_trace_has_budget(exc_code, &veh_cont_rare_n, &veh_cont_gen_n), 0))
            trace_veh_cont(rec, orig_pc, ctx);
    }
    tt_nosuspend_enter();
    veh_calls.leave(vsp, (uint8_t)stripe, ep_bit);
    tt_nosuspend_leave();
    if (handled_fn_out) *handled_fn_out = last_fn;
    return r;
}

/* ---- Fault-frame writability probe & async-signal-safe crash helpers ---- */
static bool fault_frame_writable_common(uintptr_t addr, size_t len, tt_thread *t, uintptr_t fault_sp)
{
    if (!addr || !len) return false;
    uintptr_t last = addr + len - 1;
    if (last < addr) return false;
    uintptr_t first = addr & ~(uintptr_t)4095u;
    uintptr_t cur = last & ~(uintptr_t)4095u;
    for (;;) {
        uintptr_t probe = cur < addr ? addr : cur;
        tt_peek_fault_vm = 0;
        if (!tt_touch_write_byte((void *)probe)) {
            int fvm = tt_peek_fault_vm;
            bool retry = false;
            if (fvm == 1) retry = true;   /* PAGE_GUARD lifted by tt_vm_fault */
            else if (fvm == 2 && t && tt_stack_zone_open(t)) retry = true;
            else if (fvm == 0 && t && tt_stack_guard_on_stack(t, (void *)probe, fault_sp) && tt_stack_zone_open(t)) retry = true;
            else if (fvm == 0 && t && tt_vm_stack_host(t, (void *)probe, fault_sp) != 0) retry = true;
            if (!retry || !tt_touch_write_byte((void *)probe)) return false;
        }
        if (cur == first) return true;
        cur -= 4096u;
    }
}

static volatile sig_atomic_t fatal_crash_sig;
static int crash_phase2_busy;
static void crash_timeout_handler_common(int, siginfo_t *, void *)
{
    tt_console_exit();   /* the terminal's mode */
    static const char msg[] = "titania: host crash backtrace timed out, aborting\n";
    int fd = tt_process::tt_log_fd_cached();
    if (fd >= 0 && fd != 2 && write(fd, msg, sizeof msg - 1) < 0) {}
    if (write(2, msg, sizeof msg - 1) < 0) {}
    int s = (int)fatal_crash_sig;
    if (s <= 0) s = SIGABRT;
    struct sigaction dfl = {};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(s, &dfl, NULL);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, s);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), s);
    _exit(128 + s);
}

static void reraise_sigabrt_common(const struct sigaction &prev, bool force_dfl)
{
    bool has_prev = !force_dfl && ((prev.sa_flags & SA_SIGINFO)
        ? (prev.sa_sigaction != NULL)
        : (prev.sa_handler != SIG_DFL && prev.sa_handler != SIG_IGN));
    if (has_prev) {
        sigaction(SIGABRT, &prev, NULL);
    } else {
        tt_console_exit();   /* the terminal's mode */
        struct sigaction dfl = {};
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        sigaction(SIGABRT, &dfl, NULL);
    }
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGABRT);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), SIGABRT);
    if (!has_prev) _exit(128 + SIGABRT);
}

/* ---- KCONTINUE_ARGUMENT validation shared by NtContinueEx (x64 & i386) ---- */
struct KCONTINUE_ARGUMENT_ {
    ULONG ContinueType;
    ULONG ContinueFlags;
    ULONGLONG Reserved[2];
};
static_assert(sizeof(KCONTINUE_ARGUMENT_) == 24, "KCONTINUE_ARGUMENT ABI size");

static inline NTSTATUS tt_parse_continue_arg(void *arg, bool *test_alert, bool *deliver_apc)
{
    *test_alert = false;
    *deliver_apc = false;
    if ((ULONG_PTR)arg > 0xFFu) {
        if ((uintptr_t)arg & (sizeof(uintptr_t) - 1u)) return (NTSTATUS)0x80000002;   /* STATUS_DATATYPE_MISALIGNMENT */
        NTSTATUS pst = 0;
        KCONTINUE_ARGUMENT_ ka = {};
        if (!tt_probe_read_range(arg, sizeof ka, &pst)) return pst;
        memcpy(&ka, arg, sizeof ka);
        if (ka.ContinueType >= 4u /* KCONTINUE_LAST */ || (ka.ContinueFlags & ~3u))
            return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
        if (ka.ContinueFlags & 1u /* KCONTINUE_FLAG_TEST_ALERT */) *test_alert = true;
        else if (ka.ContinueFlags & 2u /* KCONTINUE_FLAG_DELIVER_APC */) *deliver_apc = true;
    } else {
        *test_alert = (ULONG_PTR)arg != 0;
    }
    return 0;
}

static inline void tt_write_callers_address(void *const frames[2], ULONG n, void **caller, void **callers_caller)
{
    if (caller) {
        NTSTATUS pst = 0;
        void *v = n > 0 ? frames[0] : nullptr;
        (void)tt_probe_write_val(caller, v, &pst);
    }
    if (callers_caller) {
        NTSTATUS pst = 0;
        void *v = n > 1 ? frames[1] : nullptr;
        (void)tt_probe_write_val(callers_caller, v, &pst);
    }
}

/* ---- Async-signal-safe host object basename resolver (resolves /proc/self/fd/<N> & strips memfd:) ---- */
static inline const char *tt_is_fd_path(const char *p)
{
    const char *num = nullptr;
    if (!strncmp(p, "/proc/self/fd/", 14)) num = p + 14;
    else if (!strncmp(p, "/dev/fd/", 8)) num = p + 8;
    else if (!strncmp(p, "/proc/", 6)) {
        const char *q = p + 6;
        while (*q >= '0' && *q <= '9') q++;
        if (q > p + 6 && !strncmp(q, "/fd/", 4)) num = q + 4;
    }
    if (!num || !*num) return nullptr;
    for (const char *q = num; *q; q++) if (*q < '0' || *q > '9') return nullptr;
    return num;
}

static inline uintptr_t tt_parse_hex_safe(const char *s, const char **end)
{
    uintptr_t v = 0;
    while (*s) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A' + 10);
        else break;
        v = (v << 4) | d;
        s++;
    }
    *end = s;
    return v;
}

static inline const char *tt_extract_host_basename(const char *path, bool must_copy, const char *empty_fallback,
                                                   char *out, size_t cap)
{
    size_t len = strlen(path);
    bool stripped = false;
    if (len >= 10 && !memcmp(path + len - 10, " (deleted)", 10)) { len -= 10; stripped = true; }
    const char *base = path;
    for (size_t i = len; i > 0; i--) { if (path[i - 1] == '/') { base = path + i; break; } }
    size_t blen = (size_t)((path + len) - base);
    if (!blen) return empty_fallback;
    if (blen >= 6 && !memcmp(base, "memfd:", 6)) {
        base += 6; blen -= 6;
        if (!blen) return "memfd";
    }
    if (!must_copy && !stripped) return base;
    if (!out || cap < 2) return must_copy ? empty_fallback : base;
    size_t n = blen < cap - 1 ? blen : cap - 1;
    memcpy(out, base, n);
    out[n] = '\0';
    return out;
}

static __attribute__((noinline, cold)) const char *tt_resolve_map_path_safe(const void *map_start, char *out, size_t cap)
{
    if (!map_start || !out || cap < 2) return nullptr;
    int fd;
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return nullptr;
    const uintptr_t addr = (uintptr_t)map_start;
    char chunk[256], line[512];
    size_t llen = 0;
    bool overflow = false;
    const char *found = nullptr;
    auto check_line = [&]() -> bool {
        line[llen] = '\0';
        const char *end = nullptr;
        uintptr_t lo = tt_parse_hex_safe(line, &end);
        if (!end || *end != '-') return false;
        uintptr_t hi = tt_parse_hex_safe(end + 1, &end);
        if (addr < lo || addr >= hi) return false;
        const char *p = end;
        for (int field = 0; field < 4; field++) {
            while (*p == ' ' || *p == '\t') p++;
            while (*p && *p != ' ' && *p != '\t') p++;
        }
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '/')
            found = tt_extract_host_basename(p, /*must_copy=*/true, nullptr, out, cap);
        return true;
    };
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof chunk);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) {
            if (llen && !overflow) check_line();
            break;
        }
        for (ssize_t i = 0; i < r; i++) {
            if (chunk[i] == '\n') {
                bool done = !overflow && check_line();
                llen = 0; overflow = false;
                if (done) { close(fd); return found; }
            } else if (llen + 1 < sizeof line) {
                line[llen++] = chunk[i];
            } else {
                overflow = true;
            }
        }
    }
    close(fd);
    return found;
}

static __attribute__((noinline, cold)) const char *tt_resolve_readlink_safe(const char *fd_path, char *out, size_t cap)
{
    char tmp[512];
    ssize_t r;
    do { r = readlink(fd_path, tmp, sizeof tmp); } while (r < 0 && errno == EINTR);
    if (r <= 0) return nullptr;
    if ((size_t)r < sizeof tmp) {
        tmp[r] = '\0';
        return tt_extract_host_basename(tmp, /*must_copy=*/true, nullptr, out, cap);
    }
    /* Async-signal-safe growth via mmap/munmap when symlink target >= 512 bytes. */
    size_t sz = 4096;
    for (;;) {
        char *buf = (char *)mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (buf == MAP_FAILED) return nullptr;
        do { r = readlink(fd_path, buf, sz); } while (r < 0 && errno == EINTR);
        if (r <= 0) { munmap(buf, sz); return nullptr; }
        if ((size_t)r < sz) {
            buf[r] = '\0';
            const char *res = tt_extract_host_basename(buf, /*must_copy=*/true, nullptr, out, cap);
            munmap(buf, sz);
            return res;
        }
        munmap(buf, sz);
        if (sz > SIZE_MAX / 2) return nullptr;
        sz *= 2;
    }
}

static __attribute__((noinline, cold)) const char *tt_resolve_fd_name_safe(const char *fd_path, const char *fd_num,
                                                                           const void *map_start, char *out, size_t cap)
{
    if (!out || cap < 2) return "memfd";
    int saved_errno = errno;
    char fd_copy[24];
    size_t fnlen = strlen(fd_num);
    if (fnlen >= sizeof fd_copy) fnlen = sizeof fd_copy - 1;
    memcpy(fd_copy, fd_num, fnlen);
    fd_copy[fnlen] = '\0';

    const char *res = tt_resolve_map_path_safe(map_start, out, cap);
    if (!res) res = tt_resolve_readlink_safe(fd_path, out, cap);
    errno = saved_errno;
    if (res) return res;
    size_t pos = 0;
    auto put = [&](const char *s, size_t n) {
        size_t avail = cap - 1 - pos;
        if (n > avail) n = avail;
        if (n) { memcpy(out + pos, s, n); pos += n; }
    };
    put("[fd ", 4);
    put(fd_copy, fnlen);
    put("]", 1);
    out[pos] = '\0';
    return out;
}

static inline const char *tt_host_object_name(const char *name, const void *map_start, char *out, size_t cap)
{
    if (!name || !*name) return "titania";
    if (const char *fd_num = tt_is_fd_path(name))
        return tt_resolve_fd_name_safe(name, fd_num, map_start, out, cap);
    return tt_extract_host_basename(name, /*must_copy=*/false, "titania", out, cap);
}

static inline void tt_unwind_locks_swap(tt_unwind_list &other)
{
    unsigned na = tt_unwind_locks.n, nb = other.n;
    if (!na && !nb) return;
    constexpr unsigned cap = (unsigned)(sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e);
    if (na > cap) na = cap;
    if (nb > cap) nb = cap;
    tt_nosuspend_enter();
    if (!nb) memcpy(other.e, tt_unwind_locks.e, na * sizeof tt_unwind_locks.e[0]);
    else if (!na) memcpy(tt_unwind_locks.e, other.e, nb * sizeof tt_unwind_locks.e[0]);
    else {
        unsigned k = na > nb ? na : nb;
        for (unsigned i = 0; i < k; i++) std::swap(tt_unwind_locks.e[i], other.e[i]);
    }
    other.n = na;
    tt_unwind_locks.n = nb;
    tt_nosuspend_leave();
}
