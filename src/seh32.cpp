/*
 * Structured exception handling for 32-bit programs (titania built with ARCH=i386).
 *
 * x86 SEH is frame based: each function with a handler pushes an EXCEPTION_REGISTRATION_RECORD
 * { Next, Handler } and links it at fs:[0]; the chain ends with (void *)-1. Dispatch walks the
 * chain calling each handler (__cdecl) with the record, the frame and the context:
 *   ExceptionContinueExecution  resume at the (possibly modified) context
 *   ExceptionContinueSearch     try the next frame
 * A handler that takes the exception unwinds with RtlUnwind(frame, ...): every handler above the
 * target is called again with EXCEPTION_UNWINDING, removed from the chain, and RtlUnwind returns
 * to its caller (MSVC's _global_unwind2 / __CxxFrameHandler then jump into the __except block or
 * catch funclet themselves).
 *
 *  - Hardware faults arrive as signals; the record and context are built on the faulting
 *    thread's stack and the dispatch runs there (not on the signal stack), as on x64.
 *  - Vectored handlers run before the frame handlers; continue handlers after a resume.
 *  - RaiseException/RtlRaiseException/RtlUnwind/RtlCaptureContext are in seh_asm.S: they
 *    capture the caller's registers, then continue in the *_impl32 functions below.
 *  - Unhandled: the SetUnhandledExceptionFilter filter, then the process ends with the code.
 */
#ifndef __x86_64__
#include "titania.h"
#include "console_session.h"
#include "frame_trace.h"
#include "util/kernel_callback.h"
#include "util/exit_code.h"
#include "util/unwind_undo.h"
#include "stack_room.h"
#include "util/code_ptr.h"
#include "util/after_call.h"
#include "util/endian.h"
#include "util/rwlock.h"
#include "module_lookup.h"
#include "util/walk_module.h"
#define TT_SEH_ENABLE_RESOURCE_WRITE 1
#include "seh_diag.h"
#include "crt_o.h"
#include "util/sig_entry.h"
#include "util/tls_pointer.h"
#include <sys/uio.h>
#include <setjmp.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <unwind.h>

#define EXCEPTION_NONCONTINUABLE 0x01
#define EXCEPTION_UNWINDING      0x02
#define EXCEPTION_EXIT_UNWIND    0x04
#define EXCEPTION_STACK_INVALID  0x08
#define STATUS_UNWIND            0xC0000027u
#define STATUS_NONCONTINUABLE_EXCEPTION_ 0xC0000025u
#define REG_END ((EXCEPTION_REGISTRATION_RECORD *)(intptr_t)-1)

extern "C" WINAPI void tt_RtlCaptureContext(CONTEXT *);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern "C" WINAPI void tt_RtlRaiseException(EXCEPTION_RECORD *);
extern "C" WINAPI void tt_RtlUnwind(void *, void *, EXCEPTION_RECORD *, void *);
extern "C" void __attribute__((noreturn)) tt_jump_kued32(void *kued, void *esp);
extern "C" void tt_fastfail_trampoline32(void);
extern "C" void __attribute__((noreturn)) tt_fastfail_dispatch32(EXCEPTION_RECORD *rec, CONTEXT *ctx);
extern "C" void __attribute__((noreturn)) tt_restore_context32(CONTEXT *);
extern "C" void __attribute__((noreturn)) tt_restore_context32_iret(CONTEXT *);
extern "C" {
void tt_KiUserExceptionDispatcher(void);
void *tt_instr_kued = (void *)tt_KiUserExceptionDispatcher;   /* loader.cpp: ntdll's in-image KiUserExceptionDispatcher thunk */
}
extern "C" CDECL int tt__setjmp(void *);
extern "C" CDECL int tt__setjmp3(void *, int, ...);
extern "C" CDECL void tt_longjmp(void *, int);
extern "C" void tt__chkstk(void);
extern "C" void tt__alloca_probe(void);
extern "C" char tt__chkstk_p1[], tt__chkstk_p2[], tt__chkstk_p3[];
extern "C" char tt__chkstk_u1[], tt__chkstk_u2[], tt__chkstk_u3[];
extern "C" int tt_vm_program_prot(const void *addr);
namespace tt_process { int tt_log_fd(void); int tt_log_fd_cached(void); }

/* ------------------------------------------------------------------ vectored handlers */

typedef LONG (WINAPI *veh_fn)(EXCEPTION_POINTERS *);
extern "C" void *tt_encode_pointer(void *);
extern "C" void *tt_decode_pointer(void *);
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
struct alignas(64) veh_reader_stripe { uint32_t n; };
static veh_reader_stripe veh_reader_stripes[64];
static uint32_t veh_stripe_next;
static __thread uint8_t veh_stripe_slot;
static veh_snap *veh_retired;
static veh *veh_retired_nodes;
alignas(64) static veh_snap *veh_snap_cur[2];   /* [0]=veh_list, [1]=vch_list */
static uint64_t veh_snap_gen[2];

struct veh_reclaim_batch { veh_snap *snaps; veh *nodes; };
static inline unsigned veh_stripe_idx(void)
{
    unsigned s = veh_stripe_slot;
    if (__builtin_expect(!s, 0))
        s = veh_stripe_slot = (uint8_t)((__atomic_fetch_add(&veh_stripe_next, 1u, __ATOMIC_RELAXED) & 63u) + 1u);
    return s - 1u;
}
static inline int veh_list_idx(const veh *head) { return head == &veh_list ? 0 : 1; }
static veh_reclaim_batch veh_reclaim_detach_locked(void)
{
    if (!veh_retired && !veh_retired_nodes) return { NULL, NULL };
    for (size_t i = 0; i < 64; i++)
        if (__atomic_load_n(&veh_reader_stripes[i].n, __ATOMIC_SEQ_CST) != 0) return { NULL, NULL };
    veh_reclaim_batch b = { veh_retired, veh_retired_nodes };
    veh_retired = NULL;
    veh_retired_nodes = NULL;
    return b;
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
    if (old) { old->retire_next = veh_retired; veh_retired = old; }
    return veh_reclaim_detach_locked();
}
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
    if (head->flink == head && tt_peb)
        __atomic_fetch_and((uint32_t *)(tt_peb + PEB_CrossProcessFlags), ~(head == &veh_list ? PEB_CPF_USING_VEH : PEB_CPF_USING_VCH), __ATOMIC_RELEASE);
}
static __attribute__((noinline, cold)) void veh_finish_unlink(veh *head, veh *target, uint64_t id)
{
    veh_reclaim_batch reclaim = {};
    {
        tt::ScopedWrLock l(veh_lock);
        for (veh *v = head->flink; v != head; v = v->flink) {
            if (v == target && v->id == id && __atomic_load_n(&v->refs, __ATOMIC_ACQUIRE) == 0) {
                veh_unlink_locked(head, v);
                v->retire_next = veh_retired_nodes;
                veh_retired_nodes = v;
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
struct veh_call_frame { uintptr_t sp; veh *head; veh *v; uint64_t id; uintptr_t fault_addr; };
struct veh_call_stack {
    veh_call_frame items[16];
    size_t n;
    void unwind(uintptr_t sp);
    bool push(uintptr_t sp, veh *head, veh *v, uint64_t id, uintptr_t fault_addr = 0);
    void leave(uintptr_t sp, bool pushed, veh *head, veh *v, uint64_t id);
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
        tt::ScopedWrLock l(veh_lock);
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
            if (tt_peb) __atomic_fetch_or((uint32_t *)(tt_peb + PEB_CrossProcessFlags), head == &veh_list ? PEB_CPF_USING_VEH : PEB_CPF_USING_VCH, __ATOMIC_RELEASE);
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
        tt::ScopedWrLock l(veh_lock);
        for (veh *v = head->flink; v != head; v = v->flink)
            if (v == h) {
                if (v->leaked > 0) {
                    v->leaked--;
                    if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL) == 0) {
                        veh_unlink_locked(head, v);
                        v->retire_next = veh_retired_nodes;
                        veh_retired_nodes = v;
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
                        v->retire_next = veh_retired_nodes;
                        veh_retired_nodes = v;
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
static uint32_t veh_pre32_rare_n, veh_pre32_gen_n, veh_cont32_rare_n, veh_cont32_gen_n, veh_ntcont32_n;
static inline bool veh_trace32_has_budget(DWORD code, uint32_t *rare_n, uint32_t *gen_n)
{
    if (code == 0xC0000096u || code == 0xC000001Du)
        return __atomic_load_n(rare_n, __ATOMIC_RELAXED) < 64u;
    return __atomic_load_n(gen_n, __ATOMIC_RELAXED) < 16u;
}
static __attribute__((noinline, cold)) void trace_veh_pre32(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const void *fn)
{
    DWORD code = rec ? rec->ExceptionCode : 0;
    if (code == 0xC0000096u || code == 0xC000001Du) {
        if (__atomic_fetch_add(&veh_pre32_rare_n, 1u, __ATOMIC_RELAXED) >= 64u) return;
    } else {
        if (code == 0x80000003u || code == 0x406D1388u || code == 0x40010006u || code == 0x4001000Au) return;
        if (__atomic_fetch_add(&veh_pre32_gen_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    }
    extern void tt_code_name(const void *pc, char *out, size_t n);
    uintptr_t pc = ctx ? (uintptr_t)ctx->Eip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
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
static __attribute__((noinline, cold)) void trace_veh_cont32(const EXCEPTION_RECORD *rec, uintptr_t orig_pc, const CONTEXT *ctx)
{
    DWORD code = rec ? rec->ExceptionCode : 0;
    if (code == 0xC0000096u || code == 0xC000001Du) {
        if (__atomic_fetch_add(&veh_cont32_rare_n, 1u, __ATOMIC_RELAXED) >= 64u) return;
    } else {
        if (code == 0x80000003u || code == 0x406D1388u || code == 0x40010006u || code == 0x4001000Au) return;
        if (__atomic_fetch_add(&veh_cont32_gen_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    }
    extern void tt_code_name(const void *pc, char *out, size_t n);
    uintptr_t eip = ctx ? (uintptr_t)ctx->Eip : 0;
    char nm[96];
    tt_code_name((const void *)eip, nm, sizeof nm);
    uint8_t cbuf[64];
    size_t got = tt_seh_safe_read_partial(eip, cbuf, sizeof cbuf);
    static const char hx[] = "0123456789abcdef";
    char hex[64 * 2 + 1];
    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[cbuf[k] >> 4]; hex[k * 2 + 1] = hx[cbuf[k] & 0xF]; }
    hex[got * 2] = '\0';
    tt_log("VEH-cont code=0x%x orig_pc=%p -> eip=%p (%s) esp=%p eax=0x%x ecx=0x%x edx=0x%x ebx=0x%x code[%zu]=%s\n",
           (unsigned)code, (const void *)orig_pc, (const void *)eip, nm,
           (const void *)(uintptr_t)(ctx ? ctx->Esp : 0),
           (unsigned)(ctx ? ctx->Eax : 0), (unsigned)(ctx ? ctx->Ecx : 0),
           (unsigned)(ctx ? ctx->Edx : 0), (unsigned)(ctx ? ctx->Ebx : 0),
           got, hex);
}
static LONG call_veh(veh *head, EXCEPTION_RECORD *rec, CONTEXT *ctx, void **handled_fn_out = nullptr)
{
    int idx = veh_list_idx(head);
    if (!__atomic_load_n(&veh_snap_cur[idx], __ATOMIC_ACQUIRE)) return 0;
    veh_snap_item stack_snap[32];   /* no heap allocation unless more handlers than this */
    veh_snap_item *snap = stack_snap;
    size_t k = 0;
    uint64_t snap_gen = 0;
    bool first_pinned = false;
    tt_nosuspend_enter();   /* no stop between a reference and its entry: SetThreadContext may take the thread away for good */
    {
        unsigned stripe = veh_stripe_idx();
        __atomic_fetch_add(&veh_reader_stripes[stripe].n, 1u, __ATOMIC_SEQ_CST);
        veh_snap *s = __atomic_load_n(&veh_snap_cur[idx], __ATOMIC_SEQ_CST);
        if (s && s->count) {
            snap_gen = s->gen;
            k = s->count;
            if (__builtin_expect(k <= 32, 1)) {
                memcpy(stack_snap, s->items, k * sizeof(veh_snap_item));
            } else {
                veh_snap_item *heap = (veh_snap_item *)malloc(k * sizeof(veh_snap_item));
                if (heap) {
                    memcpy(heap, s->items, k * sizeof(veh_snap_item));
                    snap = heap;
                } else {
                    k = 32;
                    memcpy(stack_snap, s->items, k * sizeof(veh_snap_item));
                }
            }
            first_pinned = veh_try_addref(snap[0].v);
        }
        __atomic_fetch_sub(&veh_reader_stripes[stripe].n, 1u, __ATOMIC_RELEASE);
    }
    if (!k) { tt_nosuspend_leave(); return 0; }
    EXCEPTION_POINTERS ep = { rec, ctx };
    LONG r = 0;
    void *last_fn = nullptr;
    DWORD exc_code = rec ? rec->ExceptionCode : 0;
    uintptr_t av_fault_addr = (head == &veh_list && rec && exc_code == 0xC0000005u && rec->NumberParameters >= 2)
                              ? (uintptr_t)rec->ExceptionInformation[1] : 0;
    bool dbg_eligible = __builtin_expect(
        tt_debug >= 1 && head == &veh_list &&
        exc_code != 0x80000003u && exc_code != 0x406D1388u &&
        exc_code != 0x40010006u && exc_code != 0x4001000Au &&
        (veh_trace32_has_budget(exc_code, &veh_pre32_rare_n, &veh_pre32_gen_n) ||
         veh_trace32_has_budget(exc_code, &veh_cont32_rare_n, &veh_cont32_gen_n)), 0);
    for (size_t i = 0; i < k && !r; i++) {
        veh *cur = snap[i].v;
        veh_fn fn = snap[i].fn;
        uint64_t id = snap[i].id;
        if (i == 0) {
            if (!first_pinned) { tt_nosuspend_leave(); continue; }
        } else {
            tt_nosuspend_enter();
            bool pinned = false;
            unsigned stripe = veh_stripe_idx();
            __atomic_fetch_add(&veh_reader_stripes[stripe].n, 1u, __ATOMIC_SEQ_CST);
            if (__builtin_expect(__atomic_load_n(&veh_snap_gen[idx], __ATOMIC_SEQ_CST) == snap_gen, 1)) {
                pinned = veh_try_addref(cur);
            } else {
                veh_snap *s = __atomic_load_n(&veh_snap_cur[idx], __ATOMIC_SEQ_CST);
                if (s) {
                    for (size_t j = 0; j < s->count; j++) {
                        if (s->items[j].v == cur && s->items[j].id == id) {
                            pinned = veh_try_addref(cur);
                            break;
                        }
                    }
                }
            }
            __atomic_fetch_sub(&veh_reader_stripes[stripe].n, 1u, __ATOMIC_RELEASE);
            if (!pinned) { tt_nosuspend_leave(); continue; }
        }
        uintptr_t vsp = (uintptr_t)&cur;
        bool pushed = veh_calls.push(vsp, head, cur, id, av_fault_addr);
        tt_nosuspend_leave();
        uintptr_t orig_pc = 0;
        if (fn) {
            last_fn = (void *)fn;
            if (__builtin_expect(dbg_eligible, 0)) {
                orig_pc = ctx ? (uintptr_t)ctx->Eip : (rec ? (uintptr_t)rec->ExceptionAddress : 0);
                if (veh_trace32_has_budget(exc_code, &veh_pre32_rare_n, &veh_pre32_gen_n))
                    trace_veh_pre32(rec, ctx, (const void *)fn);
            }
            if (fn(&ep) == -1) r = -1;
        }
        if (__builtin_expect(r == -1 && dbg_eligible && fn && veh_trace32_has_budget(exc_code, &veh_cont32_rare_n, &veh_cont32_gen_n), 0))
            trace_veh_cont32(rec, orig_pc, ctx);
        tt_nosuspend_enter();
        veh_calls.leave(vsp, pushed, head, cur, id);
        tt_nosuspend_leave();
    }
    if (handled_fn_out) *handled_fn_out = last_fn;
    if (snap != stack_snap) free(snap);
    return r;
}
static WINAPI void *tt_AddVectoredExceptionHandler(ULONG first, veh_fn fn) { return add_veh(&veh_list, first, fn); }
static WINAPI ULONG tt_RemoveVectoredExceptionHandler(void *h) { return remove_veh(&veh_list, h); }
static WINAPI void *tt_AddVectoredContinueHandler(ULONG first, veh_fn fn) { return add_veh(&vch_list, first, fn); }
static WINAPI ULONG tt_RemoveVectoredContinueHandler(void *h) { return remove_veh(&vch_list, h); }
static WINAPI veh_fn tt_SetUnhandledExceptionFilter(veh_fn f) { return __atomic_exchange_n(&top_filter, f, __ATOMIC_ACQ_REL); }
static WINAPI void tt_RtlSetUnhandledExceptionFilter(veh_fn f) { __atomic_store_n(&top_filter, f, __ATOMIC_RELEASE); }
/* UnhandledExceptionFilter: the program's top-level filter (SetUnhandledExceptionFilter) decides first;
 * EXCEPTION_CONTINUE_SEARCH from it (or no filter) is EXCEPTION_EXECUTE_HANDLER, the process' end (no
 * debugger is ever attached). The CRT's __report_gsfailure/abort and crash reporters' __except blocks
 * call it directly. Bug: the filter was never called, so their crash handlers never ran. A filter that
 * calls it again does not recurse into itself: the guard is the stack frame of the running filter call, so a
 * filter that never returns (it unwinds or longjmps out) does not leave it set for the thread (bug: a flag
 * stayed 1 and every later call skipped the filter). The dispatcher's unhandled path goes through the same
 * guard (bug: it called the filter directly, so a filter calling UnhandledExceptionFilter ran twice). */
extern "C" volatile int tt_process_exiting;   /* process_thread.cpp */
/* A fault, after the runtime's own fix-ups (guard pages, stack growth, peeks), while the process ends (set by
 * tt_exit_process: after DLL_PROCESS_DETACH, or at NtTerminateProcess): Windows has ended every other thread by then,
 * so it goes to no handler of the program and kills nothing by signal. The exiting thread ends with its claimed code,
 * any other one parks until it does. (Bug: Black Ops 4's racing threads and its smashed teardown went through VEH and
 * KiUserExceptionDispatcher into a storm of recursive host faults, then a fatal SIGSEGV.) */
static inline void exit_fault_park(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0, 0)) tt_exit_process((int)0xC0000005);
}
static __thread uintptr_t top_filter_frame;   /* the running filter call's frame, 0: none */
static __thread veh_fn top_filter_fn;         /* currently-executing top-level filter pointer */
static __thread int top_filter_depth;         /* same-filter re-entrancy depth */
static __thread bool top_filter_unhandled;    /* entered via unhandled() dispatcher */
/* the lowest address code of this thread may run at: below StackLimit lies the room for the handlers of a stack
 * overflow (64 KiB at most; bug: RtlUnwind in such a handler refused its frames, STATUS_INVALID_DISPOSITION) */
static uintptr_t stack_low(void) { return tt_low_in_room(tt_stack_low(tt_teb())); }
/* every jump that leaves frames (RtlRestoreContext/RtlUnwind targets, longjmp) reports its new stack pointer:
 * a filter call below it was left without returning (bug: the stale guard skipped the filter for every later
 * call deeper on the stack, which includes most real crashes) */
static bool on_this_stack(uintptr_t a)
{
    uintptr_t lo = stack_low(), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    return !lo || !hi || (a >= lo && a < hi);
}
/* the most records the handler chain of this stack can have: the end of one that goes in circles (bug: 4096, which a
 * recursion with a __try in each level exceeds) */
static size_t walk_limit(void)
{
    uintptr_t lo = tt_low_in_room(*(uintptr_t *)(tt_teb() + TEB_DeallocationStack)), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    return (hi > lo ? (hi - lo) / 8 : 0) + 4096;   /* (lower: a program's own stack, entered without a DeallocationStack) */
}
extern "C" void tt_wait_unwound(tt_thread *t, uintptr_t sp);   /* src/sync.cpp */
extern __thread uintptr_t tt_heap_noser;   /* kernel32_heap.cpp */
static void unwind_locks_drop(uintptr_t sp)
{
    tt_unwind_entries_drop(tt_unwind_locks, sp, [](uintptr_t frame, uintptr_t to) { return to > frame && on_this_stack(frame); });
}
extern "C" void tt_unix_call_unwind(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t));   /* unixlib.cpp */
static bool frame_left32(uintptr_t f, uintptr_t sp) { return sp > f && on_this_stack(f); }
void veh_call_stack::unwind(uintptr_t sp)
{
    while (n && frame_left32(items[n - 1].sp, sp)) {
        veh_call_frame vf = items[--n];
        veh_drop_ref_fast(vf.head, vf.v, vf.id);
    }
}
bool veh_call_stack::push(uintptr_t sp, veh *head, veh *v, uint64_t id, uintptr_t fault_addr)
{
    if (__builtin_expect(n != 0, 0))
        unwind(sp + 1);   /* drop frames skipped by raw/compiler longjmp (e.g. __builtin_longjmp), incl. same-depth loops */
    if (n >= sizeof items / sizeof items[0]) return false;
    items[n] = { sp, head, v, id, fault_addr };
    __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* the entry first (bug: a thread moved out in between dropped the old entry's reference again) */
    n++;
    return true;
}
/* the call at sp returned: its frame and those above it on this stack (nested calls a jump left) come off, each dropping
 * its reference once; another fiber's frames above it are calls still running there and stay. */
void veh_call_stack::leave(uintptr_t sp, bool pushed, veh *head, veh *v, uint64_t id)
{
    if (!pushed) { veh_drop_ref_fast(head, v, id); return; }
    if (__builtin_expect(n && items[n - 1].sp == sp && items[n - 1].v == v && items[n - 1].id == id, 1)) {
        n--;
        veh_drop_ref_fast(head, v, id);
        return;
    }
    size_t i = n;
    while (i && !(items[i - 1].sp == sp && items[i - 1].v == v && items[i - 1].id == id)) i--;
    if (!i) return;
    size_t keep = i - 1, end = n;
    n = keep;
    for (size_t j = i; j < end; j++) {
        if (on_this_stack(items[j].sp)) veh_drop_ref_fast(items[j].head, items[j].v, items[j].id);
        else items[n++] = items[j];
    }
    veh_drop_ref_fast(head, v, id);
}
extern "C" bool tt_veh_fault_in_range(uintptr_t lo, uintptr_t hi)
{
    if (__builtin_expect(!veh_calls.n, 1)) return false;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    for (size_t i = veh_calls.n; i > 0; i--) {
        if (frame_left32(veh_calls.items[i - 1].sp, sp)) continue;
        uintptr_t fa = veh_calls.items[i - 1].fault_addr;
        if (fa && fa >= lo && fa < hi) return true;
    }
    return false;
}
extern "C" void tt_seh_frames_left(uintptr_t sp)
{
    unwind_locks_drop(sp);
    tt_unix_call_unwind(sp, frame_left32);
    tt_crt_o_unwind(sp, frame_left32);
    veh_calls.unwind(sp);
    uintptr_t f = top_filter_frame;
    if (f && sp > f && on_this_stack(f)) { top_filter_frame = 0; top_filter_fn = nullptr; top_filter_depth = 0; top_filter_unhandled = false; }
    if (tt_heap_noser && sp > tt_heap_noser && on_this_stack(tt_heap_noser)) tt_heap_noser = 0;
    tt_thread *t = tt_current();
    if (__builtin_expect(__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED) != NULL, 0)) tt_wait_unwound(t, sp);
}
/* an unwind is at the frame sp: the calls below it are over, the runtime's and Winsock's */
static void unwind_calls_left(uintptr_t sp)
{
    tt_seh_frames_left(sp);
    tt_thread *t = tt_current();
    if (t->sock_pins || (t->sio & 3)) tt_sock_unwound(t, sp);
}
static __attribute__((noinline)) LONG invoke_top_filter(EXCEPTION_POINTERS *ep, bool from_unhandled)
{
    veh_fn f = __atomic_load_n(&top_filter, __ATOMIC_ACQUIRE);
    if (!f) return 0;
    uintptr_t here = (uintptr_t)__builtin_frame_address(0);
    uintptr_t prev_frame = top_filter_frame;
    veh_fn prev_fn = top_filter_fn;
    int prev_depth = top_filter_depth;
    bool prev_unh = top_filter_unhandled;
    /* a guard outside this stack belongs to another fiber of the thread: not a call from inside the filter
     * (bug: compared across fiber stacks, the filter was skipped on a fiber whose stack lies lower; also
     * handle off-TEB stacks where both frames are off-TEB within 16 MiB so self-recursion is still blocked) */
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
    LONG r = f(ep);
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
void tt_seh_thread_exit(void)
{
    /* Match Win11: ExitThread/TerminateThread from inside a VEH leaves the in-flight
     * VEH reference held in v->refs and marks it in v->leaked so RtlRemoveVectoredExceptionHandler
     * decrements it cleanly while still preventing double-remove while active. */
    if (__builtin_expect(veh_calls.n > 0, 0)) {
        tt::ScopedWrLock l(veh_lock);
        for (size_t i = 0; i < veh_calls.n; i++) {
            veh *head = veh_calls.items[i].head;
            for (veh *v = head->flink; v != head; v = v->flink) {
                if (v == veh_calls.items[i].v && v->id == veh_calls.items[i].id) {
                    v->leaked++;
                    break;
                }
            }
        }
        veh_calls.n = 0;
    }
    top_filter_frame = 0;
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
    if (tt_dbg_on) return 0;   /* a debugger: EXCEPTION_CONTINUE_SEARCH, its second chance (seh.cpp) */
    LONG r = invoke_top_filter(ep, false);
    if (r != 0 /* EXCEPTION_CONTINUE_SEARCH */) return r;
    if (tt_dbg_aedebug_launch() && tt_dbg_on) return 0;
    return 1 /* EXCEPTION_EXECUTE_HANDLER */;
}

/* ------------------------------------------------------------------ contexts */

static DWORD host_mxcsr_mask = 0xFFBFu;   /* CPU's MXCSR_MASK from fxsave in tt_seh_init */
extern "C" void tt_seh_frames_left(uintptr_t sp);
/* Convert legacy 32-bit FSAVE (FLOATING_SAVE_AREA) into the x87 portion of a 512-byte FXSAVE image,
 * preserving XMM0-7 and MXCSR in fx. FSAVE's 2-bit per-physical-register TagWord (11 = empty) maps to
 * FXSAVE's 1-bit abridged FTW (0 = empty, 1 = non-empty); ErrorSelector's high 11 bits hold ErrorOpcode. */
static void fpu_to_fpux(uint8_t fx[512], const FLOATING_SAVE_AREA *fpu)
{
    uint16_t fcw = (uint16_t)fpu->ControlWord;
    uint16_t fsw = (uint16_t)fpu->StatusWord;
    uint8_t ftw = 0;
    for (unsigned i = 0; i < 8; i++)
        if (((fpu->TagWord >> (i * 2)) & 3u) != 3u) ftw |= (uint8_t)(1u << i);
    uint16_t fop = (uint16_t)((fpu->ErrorSelector >> 16) & 0x7FFu);
    uint16_t fcs = (uint16_t)fpu->ErrorSelector;
    uint16_t fds = (uint16_t)fpu->DataSelector;
    uint16_t z16 = 0;
    memcpy(fx + 0, &fcw, 2);
    memcpy(fx + 2, &fsw, 2);
    fx[4] = ftw; fx[5] = 0;
    memcpy(fx + 6, &fop, 2);
    memcpy(fx + 8, &fpu->ErrorOffset, 4);
    memcpy(fx + 12, &fcs, 2);
    memcpy(fx + 14, &z16, 2);
    memcpy(fx + 16, &fpu->DataOffset, 4);
    memcpy(fx + 20, &fds, 2);
    memcpy(fx + 22, &z16, 2);
    for (unsigned i = 0; i < 8; i++) {
        memcpy(fx + 32 + 16 * i, fpu->RegisterArea + 10 * i, 10);
        memset(fx + 32 + 16 * i + 10, 0, 6);
    }
}
static void fpux_to_fpu(FLOATING_SAVE_AREA *fpu, const uint8_t fx[512])
{
    uint16_t fcw, fsw, fop, fcs, fds;
    uint32_t fip, fdp;
    memcpy(&fcw, fx + 0, 2);
    memcpy(&fsw, fx + 2, 2);
    uint8_t ftw = fx[4];
    memcpy(&fop, fx + 6, 2);
    memcpy(&fip, fx + 8, 4);
    memcpy(&fcs, fx + 12, 2);
    memcpy(&fdp, fx + 16, 4);
    memcpy(&fds, fx + 20, 2);
    fpu->ControlWord   = 0xFFFF0000u | fcw;
    fpu->StatusWord    = 0xFFFF0000u | fsw;
    fpu->ErrorOffset   = fip;
    fpu->ErrorSelector = ((uint32_t)(fop & 0x7FFu) << 16) | fcs;
    fpu->DataOffset    = fdp;
    fpu->DataSelector  = 0xFFFF0000u | fds;
    fpu->Cr0NpxState   = 0xFFFF0000u | fsw;
    unsigned top = (fsw >> 11) & 7u;
    uint32_t tag_word = 0xFFFF0000u;
    for (unsigned i = 0; i < 8; i++) {
        memcpy(fpu->RegisterArea + 10 * i, fx + 32 + 16 * i, 10);
        unsigned tag;
        if (!(ftw & (1u << i))) {
            tag = 3;
        } else {
            const uint8_t *reg = fx + 32 + 16 * ((i - top) & 7u);
            uint64_t mant; uint16_t exp;
            memcpy(&mant, reg, 8);
            memcpy(&exp, reg + 8, 2);
            exp &= 0x7FFFu;
            if (exp == 0x7FFFu) tag = 2;
            else if (!exp) tag = mant ? 2u : 1u;
            else tag = (mant >> 63) ? 0u : 2u;
        }
        tag_word |= tag << (2 * i);
    }
    fpu->TagWord = tag_word;
}
static bool float_save_nonempty(const FLOATING_SAVE_AREA *fpu)
{
    return (fpu->ControlWord | fpu->StatusWord | fpu->TagWord) != 0;
}
/* Classify a CONTEXT's XSTATE AVX payload matching ctx_xstate() validation:
 *  - Active:    valid CONTEXT_XSTATE covering AVX with Mask.AVX == 1 (out populated)
 *  - InitState: valid CONTEXT_XSTATE covering AVX with Mask.AVX == 0 (XRSTOR INIT_STATE = zeros)
 *  - None:      plain CONTEXT, invalid CONTEXT_EX header, or compacted without AVX bit 2 */
enum class XstateYmmKind { None, InitState, Active };
static XstateYmmKind xstate_ymm_read32(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    const uint8_t *ymmh = tt_xstate_ymm_in(c, out, st);
    if (*st) return XstateYmmKind::None;
    if (ymmh) return XstateYmmKind::Active;
    if (!(tt_xstate_flags() & 1u)) return XstateYmmKind::None;
    NTSTATUS pst = 0;
    DWORD f = 0;
    if (!tt_probe_read_val(&c->ContextFlags, &f, &pst) || (f & (CONTEXT_i386 | 0x40u)) != (CONTEXT_i386 | 0x40u))
        return XstateYmmKind::None;
    struct { LONG off; ULONG len; } ex[3];
    const uint8_t *ex_ptr = (const uint8_t *)(c + 1);
    if (!tt_probe_read_range(ex_ptr, 24u, &pst)) return XstateYmmKind::None;
    memcpy(ex, ex_ptr, sizeof ex);
    if (ex[0].off != -(LONG)sizeof(CONTEXT) || ex[1].off != -(LONG)sizeof(CONTEXT)) return XstateYmmKind::None;
    if (ex[2].off < 24 /* sizeof(CONTEXT_EX_) on i386 */ || ex[2].len < 64u) return XstateYmmKind::None;
    uintptr_t xs_addr = (uintptr_t)ex_ptr + (uintptr_t)(uint32_t)ex[2].off;
    if (xs_addr < (uintptr_t)ex_ptr || (xs_addr & 63u)) return XstateYmmKind::None;
    uint64_t hdr[2];
    if (!tt_probe_read_range((const void *)xs_addr, sizeof hdr, &pst)) return XstateYmmKind::None;
    memcpy(hdr, (const void *)xs_addr, sizeof hdr);
    if (!(hdr[0] & 4u) && (!(hdr[1] & (1ull << 63)) || (hdr[1] & 4u)))
        return XstateYmmKind::InitState;
    return XstateYmmKind::None;
}
static const uint8_t *xstate_ymm_restore32(const CONTEXT *c, uint8_t *out, NTSTATUS *st)
{
    XstateYmmKind k = xstate_ymm_read32(c, out, st);
    if (k == XstateYmmKind::Active) return out;
    if (k == XstateYmmKind::InitState) { memset(out, 0, 256); return out; }
    return nullptr;
}
/* ymmh_pre: pre-read XSTATE YMM upper halves (NtContinue), or nullptr to read from xs ? xs : c; live: the program's
 * registers at the call's entry (seh_asm.S) for what the context does not carry, its general ones only with live_gp */
static void __attribute__((noreturn)) restore_context_local(CONTEXT *sc_p, const CONTEXT *c, const FLOATING_SAVE_AREA *orig_fp = nullptr, const CONTEXT *xs = nullptr, const uint8_t *ymmh_pre = nullptr, const CONTEXT *live = nullptr, bool live_gp = false)
{
    CONTEXT &sc = *sc_p;
    if (live_gp && (sc.ContextFlags & CONTEXT_INTEGER) != CONTEXT_INTEGER) {
        sc.Eax = live->Eax; sc.Ecx = live->Ecx; sc.Edx = live->Edx;
        sc.Ebx = live->Ebx; sc.Esi = live->Esi; sc.Edi = live->Edi;
    }
    alignas(16) uint8_t ymmh_buf[256];
    NTSTATUS xst = 0;
    const uint8_t *ymmh = ymmh_pre ? ymmh_pre : (xs ? xstate_ymm_restore32(xs, ymmh_buf, &xst) : xstate_ymm_restore32(c, ymmh_buf, &xst));
    tt_seh_frames_left(sc.Esp);
    {
        uint8_t *teb = tt_teb();
        uintptr_t lo = *(uintptr_t *)(teb + TEB_DeallocationStack), hi = *(uintptr_t *)(teb + TEB_StackBase);
        if (!lo) lo = *(uintptr_t *)(teb + TEB_StackLimit);
        tt_exc_bt_trim((uintptr_t)sc.Esp, lo, hi);
    }
    /* Restore debug registers BEFORE fxrstor: on i386 GCC compiles 64-bit atomic loads of t->dr[0..3]
     * inside tt_dr_restore into SSE2 movq %xmm0..%xmm3, which would clobber lower XMM halves. */
    if ((sc.ContextFlags & (CONTEXT_i386 | 0x10u)) == (CONTEXT_i386 | 0x10u)) tt_dr_restore(&sc);
    const bool has_ext = (sc.ContextFlags & CONTEXT_EXTENDED_REGISTERS) == CONTEXT_EXTENDED_REGISTERS;
    const bool has_fp  = (sc.ContextFlags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
    if (has_ext || has_fp) {
        alignas(16) uint8_t fx[512] = {};
        if (has_ext) memcpy(fx, sc.ExtendedRegisters, 512);
        else {
            __asm__ volatile("fxsave %0" : "=m"(fx));
            if (live) { memcpy(fx + 24, live->ExtendedRegisters + 24, 4); memcpy(fx + 160, live->ExtendedRegisters + 160, 128); }
        }
        if (has_fp) {
            bool use_fpu = !has_ext
                || (orig_fp ? memcmp(&sc.FloatSave, orig_fp, sizeof *orig_fp) != 0 : float_save_nonempty(&sc.FloatSave));
            if (use_fpu) fpu_to_fpux(fx, &sc.FloatSave);
        }
        uint32_t mxcsr = 0; memcpy(&mxcsr, fx + 24, 4);
        mxcsr &= host_mxcsr_mask;
        memcpy(fx + 24, &mxcsr, 4);
        __asm__ volatile("fxrstor %0" : : "m"(fx));
    } else if (live) {   /* (bug: the XMM registers as the runtime's own code had left them; no fxsave and fxrstor: 100 ns) */
        __asm__ volatile("ldmxcsr 24(%0)\n movups 160(%0), %%xmm0\n movups 176(%0), %%xmm1\n movups 192(%0), %%xmm2\n movups 208(%0), %%xmm3\n"
                         "movups 224(%0), %%xmm4\n movups 240(%0), %%xmm5\n movups 256(%0), %%xmm6\n movups 272(%0), %%xmm7"
                         : : "r"(live->ExtendedRegisters) : "memory");
    }
    if (ymmh) tt_ymmh_load(ymmh);   /* last: no host code after it (the fxrstor above kept them) */
    if (sc.EFlags & 0x10100u) tt_restore_context32_iret(&sc);   /* TF/RF: iretl (seh.cpp) */
    tt_restore_context32(&sc);
}
/* (its own function under this name: the stop handler looks for its frame, process_suspend.cpp) */
extern void __attribute__((noreturn, noinline, noclone, visibility("hidden"))) restore_context(CONTEXT *c, const FLOATING_SAVE_AREA *orig_fp = nullptr, const CONTEXT *xs = nullptr, const uint8_t *ymmh_pre = nullptr) __asm__("tt_restore_context_cpp32");
void restore_context(CONTEXT *c, const FLOATING_SAVE_AREA *orig_fp, const CONTEXT *xs, const uint8_t *ymmh_pre)
{
    alignas(16) CONTEXT sc = *c;
    restore_context_local(&sc, c, orig_fp, xs, ymmh_pre);
}
extern "C" void __attribute__((noreturn)) tt_restore_context_self32(CONTEXT *c, const uint8_t *ymmh)
{
    restore_context(c, nullptr, nullptr, ymmh);
}
void tt_apply_fp_context32(const CONTEXT *c, DWORD regs_mask)
{
    const bool has_ext = (regs_mask & 0x20u) != 0;
    const bool has_fp  = (regs_mask & 0x08u) != 0;
    if (!has_ext && !has_fp) return;
    alignas(16) uint8_t fx[512] = {};
    if (has_ext) memcpy(fx, c->ExtendedRegisters, 512);
    else __asm__ volatile("fxsave %0" : "=m"(fx));
    if (has_fp && (!has_ext || float_save_nonempty(&c->FloatSave)))
        fpu_to_fpux(fx, &c->FloatSave);
    uint32_t mxcsr = 0; memcpy(&mxcsr, fx + 24, 4);
    mxcsr &= host_mxcsr_mask;
    memcpy(fx + 24, &mxcsr, 4);
    __asm__ volatile("fxrstor %0" : : "m"(fx));
}

static EXCEPTION_REGISTRATION_RECORD *chain_head(void) { return *(EXCEPTION_REGISTRATION_RECORD **)(tt_teb() + TEB_ExceptionList); }
static void chain_set(EXCEPTION_REGISTRATION_RECORD *r) { *(EXCEPTION_REGISTRATION_RECORD **)(tt_teb() + TEB_ExceptionList) = r; }
static bool frame_ok(EXCEPTION_REGISTRATION_RECORD *f)
{
    uintptr_t lo = stack_low(), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    uintptr_t a = (uintptr_t)f;
    return !(a & 3) && (!lo || !hi || (a >= lo && a + sizeof *f <= hi));
}

/* its address alone is wrong: it lies on the stack and can be read */
static bool frame_misaligned(EXCEPTION_REGISTRATION_RECORD *f)
{
    void *handler;
    return ((uintptr_t)f & 3) && frame_ok((EXCEPTION_REGISTRATION_RECORD *)((uintptr_t)f & ~(uintptr_t)3)) && tt_peek_ptr(&f->Handler, &handler);
}
extern bool tt_program_nx;   /* process.cpp */

/* ------------------------------------------------------------------ dispatch */

/* region: the no-suspend state at the raise, back when the filter continues the code (bug: it stayed 0, the code's
 * region left -1) */
uintptr_t tt_raise_return_pc32;   /* src/loader.cpp: "leave; ret 16" in kernelbase's image, after "push ebp; mov ebp,esp" */
uintptr_t tt_ntdll_fault_pc32;    /* src/loader.cpp: "leave; ret 16" in ntdll's nt_body page */
__thread uintptr_t tt_raise_fault_pc32;   /* one-shot per-call override for ntdll builtins (MD5*) */
static void raise_caller(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, char *out, size_t n)
{
    out[0] = 0;
    uintptr_t pc = __atomic_load_n(&tt_raise_return_pc32, __ATOMIC_ACQUIRE);
    uintptr_t ntpc = __atomic_load_n(&tt_ntdll_fault_pc32, __ATOMIC_ACQUIRE);
    uintptr_t ea = (uintptr_t)rec->ExceptionAddress;
    bool match = (pc && ea == pc && (uintptr_t)ctx->Eip == pc) || (ntpc && ea == ntpc && (uintptr_t)ctx->Eip == ntpc);
    size_t ret;
    uintptr_t ra = (uintptr_t)ctx->Esp + 4;
    if (!match || ra < (uintptr_t)ctx->Esp || !tt_seh_safe_read(ra, &ret, sizeof ret)) return;
    tt::module_loc loc = tt::locate_module_by_addr((const void *)ret);
    if (loc.found) snprintf(out, n, ", raised by %s+%#lx", loc.name, (unsigned long)(ret - (uintptr_t)loc.base));
    else snprintf(out, n, ", raised by %#lx", (unsigned long)ret);
}
enum class TopFilter { Ask, Skip };   /* (a type of its own: neither the exit code nor a bool can land there) */
static void __attribute__((noreturn)) unhandled(EXCEPTION_RECORD *rec, CONTEXT *ctx, int region, int blocked, const FLOATING_SAVE_AREA *orig_fp, DWORD exit_code, TopFilter filter)
{
    if (__builtin_expect(__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0, 0))
        tt_exit_process((int)rec->ExceptionCode);
    EXCEPTION_POINTERS ep = { rec, ctx };
    if (check_resource_write(rec)) { tt_nosuspend = region; tt_ns_blocked = blocked; restore_context(ctx, orig_fp); }
    if (tt_dbg_on) { if (tt_dbg_exception(rec, ctx, false, false)) { tt_nosuspend = region; tt_ns_blocked = blocked; restore_context(ctx, orig_fp); } }   /* the debugger's second chance (seh.cpp) */
    else if (filter == TopFilter::Ask) {
        LONG tf = call_top_filter(&ep);
        if (tf == -1) {
            tt_nosuspend = region; tt_ns_blocked = blocked;
            if (rec->ExceptionFlags & EXCEPTION_NONCONTINUABLE) {
                EXCEPTION_RECORD nr = { STATUS_NONCONTINUABLE_EXCEPTION_, EXCEPTION_NONCONTINUABLE, rec, rec->ExceptionAddress, 0, { 0 } };
                tt_RtlRaiseException(&nr);
            }
            call_veh(&vch_list, rec, ctx);
            restore_context(ctx, orig_fp);
        }   /* EXCEPTION_CONTINUE_EXECUTION */
        else if (tf == 0 && tt_dbg_aedebug_launch() && tt_dbg_on) { if (tt_dbg_exception(rec, ctx, false, false)) { tt_nosuspend = region; tt_ns_blocked = blocked; restore_context(ctx, orig_fp); } }
    }
    { extern void tt_exit_decided(void); tt_exit_decided(); }   /* (seh.cpp) */
    tt::module_loc loc = tt::locate_module_by_addr(rec->ExceptionAddress);
    struct dl_find_object ho;   /* a fault of the runtime's own code (fault_handler) names the host object */
    if (!loc.found && (uintptr_t)rec->ExceptionAddress >= 0x10000 && _dl_find_object(rec->ExceptionAddress, &ho) == 0 && ho.dlfo_link_map) {
        const char *name = ho.dlfo_link_map->l_name, *slash = name ? strrchr(name, '/') : NULL;
        loc.found = true; loc.base = (uint8_t *)ho.dlfo_link_map->l_addr;
        snprintf(loc.name, sizeof loc.name, "%s", slash ? slash + 1 : name && *name ? name : "titania");
    }
    char by[128]; raise_caller(rec, ctx, by, sizeof by);
    const char *cname = tt_seh_code_name(rec->ExceptionCode);
    if (rec->ExceptionCode == 0xC0000005u && rec->NumberParameters >= 2) {
        const void *fa = (const void *)(uintptr_t)rec->ExceptionInformation[1];
        tt_log("unhandled exception %#x (%s) at %p (%s+%#lx%s): %s of address %#lx\n",
               rec->ExceptionCode, cname, rec->ExceptionAddress, loc.found ? loc.name : "?",
               loc.found ? (unsigned long)((uint8_t *)rec->ExceptionAddress - loc.base) : 0ul, by,
               rec->ExceptionInformation[0] == 8 ? "execute" : rec->ExceptionInformation[0] ? "write" : "read",
               (unsigned long)rec->ExceptionInformation[1]);
        if (tt_debug) {
            struct { void *base, *abase; DWORD aprot; SIZE_T size; DWORD state, prot, type; } mbi = {};
            DWORD err = 0;
            if (tt_virtual_query(fa, &mbi, sizeof mbi, &err))
                tt_log("  VirtualQuery(%p): base=%p abase=%p size=%#zx state=%#x prot=%#x type=%#x\n",
                       fa, mbi.base, mbi.abase, (size_t)mbi.size, (unsigned)mbi.state, (unsigned)mbi.prot, (unsigned)mbi.type);
            tt_log("  regs: eax=%#x ecx=%#x edx=%#x ebx=%#x esp=%#x ebp=%#x esi=%#x edi=%#x\n",
                   (unsigned)ctx->Eax, (unsigned)ctx->Ecx, (unsigned)ctx->Edx, (unsigned)ctx->Ebx,
                   (unsigned)ctx->Esp, (unsigned)ctx->Ebp, (unsigned)ctx->Esi, (unsigned)ctx->Edi);
            size_t spw[8] = {};
            int nsp = (int)(tt_seh_safe_read_partial((uintptr_t)ctx->Esp, spw, sizeof spw) / sizeof spw[0]);
            if (nsp > 0) {
                char sl[512]; int slen = snprintf(sl, sizeof sl, "  [esp]:");
                for (int i = 0; i < nsp && slen < (int)sizeof sl - 64; i++) {
                    tt::module_loc sm = tt::locate_module_by_addr((void *)spw[i]);
                    if (sm.found) slen += snprintf(sl + slen, sizeof sl - slen, " %s+%#lx", sm.name, (unsigned long)(spw[i] - (uintptr_t)sm.base));
                    else slen += snprintf(sl + slen, sizeof sl - slen, " %#lx", (unsigned long)spw[i]);
                }
                tt_log("%s\n", sl);
                uintptr_t code_at = (uintptr_t)rec->ExceptionAddress ? (uintptr_t)rec->ExceptionAddress : (spw[0] >= 16 ? spw[0] - 16 : 0);
                uint8_t cb[16] = {};
                if (code_at && tt_seh_safe_read_partial(code_at, cb, sizeof cb) >= 4) {
                    tt_log("  code@%#lx: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                           (unsigned long)code_at, cb[0], cb[1], cb[2], cb[3], cb[4], cb[5], cb[6], cb[7],
                           cb[8], cb[9], cb[10], cb[11], cb[12], cb[13], cb[14], cb[15]);
                }
            }
        }
    } else if (cname) {
        tt_log("unhandled exception %#x (%s) at %p (%s+%#lx%s)\n",
               rec->ExceptionCode, cname, rec->ExceptionAddress, loc.found ? loc.name : "?",
               loc.found ? (unsigned long)((uint8_t *)rec->ExceptionAddress - loc.base) : 0ul, by);
    } else {
        tt_log("unhandled exception %#x at %p (%s+%#lx%s)\n",
               rec->ExceptionCode, rec->ExceptionAddress, loc.found ? loc.name : "?",
               loc.found ? (unsigned long)((uint8_t *)rec->ExceptionAddress - loc.base) : 0ul, by);
    }
    tt_seh_log_details(rec);
    if (tt_debug) tt_diag_dump_flight_recorder("unhandled_exception");
    if (getenv("TITANIA_RELAY")) { extern void tt_relay_dump(int n); tt_relay_dump(120); }
    tt_exit_process((int)(exit_code ? exit_code : rec->ExceptionCode));
}

/* Like RtlpExecuteHandlerForException, every handler runs with a registration record of the
 * dispatcher's own on top of the chain. MSVC's x86 runtime depends on it: _UnwindNestedFrames
 * takes fs:[0] as "the dispatcher's record", unwinds, and links that record back on top
 * (saved->Next = fs:[0]; fs:[0] = saved), and _JumpToContinuation pops it again. Without the
 * record it relinks an application frame, which points at itself when the catching function is
 * the top frame, and the next exception loops forever. A nested exception raised inside a
 * handler meets the record and is told which frame was being handled (ExceptionNestedException). */
#define EXCEPTION_NESTED_CALL 0x10
/* tt::UnwindUndo and tt::KernelCallback (util/unwind_undo.h, kernel_callback.h). Their records are known by their entries, not
 * by what the stack holds: after a jump that leaves fs:0 as it was in the callback (__builtin_longjmp), fs:0 names a record of
 * a call that is gone, and so does the Next of a record that the program makes then (bug: the next exception followed the
 * remains and the process died of a stack overflow). shortcut: not known any more once the entry is gone: a program that kept
 * such an fs:0 (setjmp) over a later API call and sets it again. */
extern "C" __attribute__((cdecl)) int tt_undo_record_handler(void *, void *, void *, void *) { return ExceptionContinueSearch; }
extern "C" void tt_kernel_callback_undo(void *) {}
static bool undo_intact(const tt_undo_list::entry &e)
{
    void *w[3];
    for (int i = 0; i < 3; i++) if (!tt_peek_ptr((void **)e.self + i, &w[i])) return false;
    return (uintptr_t)w[0] == e.next && w[1] == (void *)tt_undo_record_handler && (uintptr_t)w[2] == e.frame;
}
/* does a chain of records begin at f? What a gone record's place holds by now, a saved ebp and a return address for the most
 * part, leads to no end of the chain and to no record of ours */
static bool undo_program(const void *f)
{
    /* (bug: saved registers and a return address behind them, whatever they point at, were taken for a record and the return address was called) */
    void *first;
    if (tt_peek_ptr((void **)f + 1, &first) && tt_after_call((uintptr_t)first)) return false;
    for (size_t steps = walk_limit(); steps; steps--) {
        void *next, *handler;
        /* (bug: { -1, an address on the stack }, the end of an MSVC C++ frame, was called as a handler) */
        if (!frame_ok((EXCEPTION_REGISTRATION_RECORD *)f) || !tt_peek_ptr(f, &next) || !tt_peek_ptr((void **)f + 1, &handler) ||
            ((uintptr_t)handler >= stack_low() && (uintptr_t)handler < *(uintptr_t *)(tt_teb() + TEB_StackBase)) || !tt_code_executable(handler)) return false;
        if (next == REG_END) return true;
        for (unsigned i = tt_undos.n(); i--;) if (tt_undos.e[i].next && tt_undos.e[i].self == (uintptr_t)next) return true;
        if ((uintptr_t)next <= (uintptr_t)f) return false;
        f = next;
    }
    return false;
}
/* the entry whose record f is; nullptr: a record of the program, maybe at the place of one that is gone. All below live is gone. */
static const tt_undo_list::entry *undo_entry(const void *f, uintptr_t live)
{
    for (unsigned i = tt_undos.n(); i--;) {
        const tt_undo_list::entry &e = tt_undos.e[i];
        if (e.self != (uintptr_t)f || !e.next) continue;
        return e.self < live || undo_intact(e) || !undo_program(f) ? &e : nullptr;
    }
    return nullptr;
}
/* is the call of record u's function one that Windows' kernel makes? (its tt::KernelCallback may not be in the chain itself) */
static bool undo_kernel(const tt_undo_list::entry &u, uintptr_t live)
{
    for (unsigned i = tt_undos.n(); i--;) {
        const tt_undo_list::entry &e = tt_undos.e[i];
        void *ret;
        if (e.frame == u.frame && e.undo == tt_kernel_callback_undo && e.self >= live && undo_intact(e) &&
            tt_peek_ptr((void **)e.frame + 1, &ret) && ret == e.obj) return true;
    }
    return false;
}
extern "C" void tt_undo_unlink(const tt_undo_list::entry *e, bool below)
{
    if (!e->next) return;
    for (unsigned i = 0; i < tt_undos.n(); i++) {
        tt_undo_list::entry &o = tt_undos.e[i];
        if (o.next != e->self) continue;
        if (undo_intact(o)) *(uintptr_t *)o.self = e->next;
        o.next = e->next;
    }
    EXCEPTION_REGISTRATION_RECORD *f = chain_head(), *const next = (EXCEPTION_REGISTRATION_RECORD *)e->next;
    if ((uintptr_t)f == e->self || (below && (uintptr_t)f < e->self)) { chain_set(next); return; }
    /* a record of the program names it only from below what follows the calls that are gone */
    uintptr_t live = 0, end = e->next;
    while (const tt_undo_list::entry *o = undo_entry((void *)end, end + 1)) end = o->next;
    for (size_t steps = walk_limit(); steps && (uintptr_t)f < end; steps--) {
        void *link;
        if (const tt_undo_list::entry *o = undo_entry(f, live)) link = (void *)o->next;
        else if (!frame_ok(f) || !tt_peek_ptr(&f->Next, &link)) return;
        else if ((uintptr_t)link == e->self) { f->Next = next; return; }
        else if ((uintptr_t)link <= (uintptr_t)f && !undo_entry(link, (uintptr_t)f + 1)) return;
        live = std::max(live, (uintptr_t)f + 1);
        f = (EXCEPTION_REGISTRATION_RECORD *)link;
    }
}
/* A record of the chain was cleared with the stack it lies on, both its words. Windows looks at the whole chain before it calls the first
 * handler: of such a one it calls none, nor the top-level filter, which belongs to the thread's first record (process.cpp,
 * first_frames). The same for a misaligned record anywhere, in a program with DEP (recorded: q1440.table.record_misaligned.*.second_record,
 * no_table, no_dep; bug: the ones before it were asked, then the filter). (Other faults of a chain: the walk of dispatch_exception.) A call that a jump left with its fs:0 has no record any more,
 * whatever lies there: its entry says where the chain goes on. live: all below it is gone. */
enum class Chain { Good, Cleared, Misaligned };
static Chain chain_look(uintptr_t live)
{
    EXCEPTION_REGISTRATION_RECORD *f = chain_head();
    for (size_t steps = walk_limit(); f != REG_END && steps; steps--) {
        void *next = nullptr, *handler = nullptr;
        const tt_undo_list::entry *u = __builtin_expect(tt_undos.top != tt_undos.e, 0) ? undo_entry(f, live) : nullptr;
        live = std::max(live, (uintptr_t)f + 1);
        if (u) { f = (EXCEPTION_REGISTRATION_RECORD *)u->next; continue; }
        if (!frame_ok(f) || !tt_peek_ptr(&f->Next, &next) || !tt_peek_ptr(&f->Handler, &handler))
            return tt_program_nx && frame_misaligned(f) ? Chain::Misaligned : Chain::Good;
        if (!handler && !next) return Chain::Cleared;
        if ((uintptr_t)next <= (uintptr_t)f && !undo_entry(next, live)) break;
        f = (EXCEPTION_REGISTRATION_RECORD *)next;
    }
    return Chain::Good;
}
static __thread int dispatch_held;   /* tt_nosuspend at the raise of the dispatch calling a handler (guard_handler) */
struct nest_record { EXCEPTION_REGISTRATION_RECORD r; EXCEPTION_REGISTRATION_RECORD *frame; bool listed; };
static EXCEPTION_DISPOSITION CDECL nested_handler(EXCEPTION_RECORD *rec, EXCEPTION_REGISTRATION_RECORD *frame, CONTEXT *ctx, void *dc)
{
    (void)ctx;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) return ExceptionContinueSearch;
    *(EXCEPTION_REGISTRATION_RECORD **)dc = ((nest_record *)frame)->frame;
    return ExceptionNestedException;
}
struct seh32_fiber_state {
    bool used;   /* false: nothing in progress on the fiber's stack, every count is 0 */
    veh_call_stack veh_calls;
    uintptr_t top_filter_frame;
    veh_fn top_filter_fn;
    int top_filter_depth;
    bool top_filter_unhandled;
    int dispatch_held;
    tt_undo_list undos;   /* what runs on the fiber's own stack (seh.cpp) */
};
extern "C" void tt_undo_ready(void);   /* seh_host_unwind.cpp */
static __attribute__((noinline)) seh32_fiber_state *fiber_swap_used(seh32_fiber_state *slot, bool used)
{
    if (!slot) slot = (seh32_fiber_state *)calloc(1, sizeof *slot);
    auto swap = [](seh32_fiber_state *s) __attribute__((always_inline)) {
        for (size_t i = std::max(veh_calls.n, s->veh_calls.n); i--;) std::swap(s->veh_calls.items[i], veh_calls.items[i]);
        std::swap(s->veh_calls.n, veh_calls.n);
        std::swap(s->top_filter_frame, top_filter_frame);
        std::swap(s->top_filter_fn, top_filter_fn);
        std::swap(s->top_filter_depth, top_filter_depth);
        std::swap(s->top_filter_unhandled, top_filter_unhandled);
        std::swap(s->dispatch_held, dispatch_held);
        tt_undo_swap(s->undos);
    };
    if (slot) { swap(slot); slot->used = used; }
    else { seh32_fiber_state lost = {}; swap(&lost); lost.undos.drop(); }   /* no memory */
    return slot;
}
extern "C" void *tt_seh_fiber_swap(void *to)   /* seh.cpp has the same */
{
    auto *slot = (seh32_fiber_state *)to;
    const bool used = veh_calls.n || top_filter_frame || dispatch_held || tt_undos.top != tt_undos.e;
    if (__builtin_expect(used || (slot && slot->used), 0)) slot = fiber_swap_used(slot, used);
    if (__builtin_expect(!tt_undos.e, 0)) tt_undo_ready();
    return slot;
}
extern "C" void tt_seh_fiber_free(void *raw) { ((seh32_fiber_state *)raw)->undos.drop(); free(raw); }

/* SafeSEH validation (Win11 RtlIsValidHandler): for handlers inside a loaded native PE32 image,
 * reject IMAGE_DLLCHARACTERISTICS_NO_SEH (0x0400) and verify membership in SEHandlerTable when present.
 * listed: a table names it (or it is a builtin's). in_image: it lies in a module. */
static bool safeseh_valid(const void *handler, bool *listed, bool *in_image, bool *no_seh)
{
    return tt::with_module_by_addr(handler, [handler, listed, in_image, no_seh](tt_module *m) -> bool {
        *in_image = m != nullptr;
        *listed = m && m->builtin;
        if (!m || m->builtin || !m->base || m->size < 0x100) return true;
        uint32_t lfanew = 0;
        if (!tt_peek_u32(m->base + 0x3C, &lfanew) || lfanew >= m->size || m->size - lfanew < 24u + 96u) return true;
        uint16_t magic = 0;
        if (!tt_peek_u16(m->base + lfanew + 24u, &magic) || magic != 0x10Bu) return true;
        uint16_t dll_chars = 0;
        if (!tt_peek_u16(m->base + lfanew + 24u + 70u, &dll_chars)) return true;
        if (dll_chars & 0x0400u /* IMAGE_DLLCHARACTERISTICS_NO_SEH */) { *no_seh = true; return false; }
        uint32_t ndirs = 0;
        if (!tt_peek_u32(m->base + lfanew + 24u + 92u, &ndirs) || ndirs <= 10u) return true;
        if (m->size - lfanew < 24u + 96u + 11u * 8u) return true;
        uint32_t lc_rva = 0, lc_sz = 0;
        size_t dd10 = (size_t)lfanew + 24u + 96u + 10u * 8u;
        if (!tt_peek_u32(m->base + dd10, &lc_rva) || !tt_peek_u32(m->base + dd10 + 4u, &lc_sz)) return true;
        /* MSVC linker sets DataDirectory[LOAD_CONFIG].Size to 0x40 (64) even when struct_sz >= 72. */
        if (!lc_rva || lc_sz < 64u || lc_rva >= m->size || m->size - lc_rva < 72u) return true;
        uint32_t struct_sz = 0, tbl_va = 0, tbl_cnt = 0;
        const uint8_t *lc = m->base + lc_rva;
        if (!tt_peek_u32(lc, &struct_sz) || struct_sz < 72u) return true;
        if (!tt_peek_u32(lc + 64u, &tbl_va) || !tt_peek_u32(lc + 68u, &tbl_cnt)) return true;
        if (!tbl_va || !tbl_cnt) return true;
        uintptr_t base = (uintptr_t)m->base;
        if ((uintptr_t)tbl_va < base || (uintptr_t)tbl_va >= base + m->size) return true;
        size_t max_cnt = (base + m->size - (uintptr_t)tbl_va) / 4u;
        if (tbl_cnt > max_cnt) tbl_cnt = (uint32_t)max_cnt;
        uint32_t want = (uint32_t)((uintptr_t)handler - base);
        uint32_t lo = 0, hi = tbl_cnt;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2u;
            uint32_t v = 0;
            if (!tt_peek_u32((const uint8_t *)(uintptr_t)tbl_va + mid * 4u, &v)) return false;
            if (v == want) { *listed = true; return true; }
            if (v < want) lo = mid + 1u; else hi = mid;
        }
        return false;
    });
}

static EXCEPTION_DISPOSITION call_handler(EXCEPTION_REGISTRATION_RECORD *f, const void *handler, EXCEPTION_RECORD *rec, CONTEXT *ctx, void **dc, bool listed)
{
    nest_record n;
    n.r.Next = chain_head(); n.r.Handler = nested_handler; n.frame = f; n.listed = listed;
    chain_set(&n.r);
    const uintptr_t a[4] = { (uintptr_t)rec, (uintptr_t)f, (uintptr_t)ctx, (uintptr_t)dc };
    EXCEPTION_DISPOSITION r = (EXCEPTION_DISPOSITION)tt_call_entry_n(handler, TT_ENTRY_SEH, 4, a);   /* esp = 0 mod 16, as Proton 11 (bug: 12) */
    chain_set(((volatile nest_record *)&n)->r.Next);   /* the handler may have relinked it (see above) */
    return r;
}

static __attribute__((noinline, cold)) void trace_veh_disp32(DWORD code, DWORD orig_eip, const CONTEXT *ctx, const void *handler, LONG veh_r)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned veh_disp_n;
    if (!tt_trace_budget(&veh_disp_n, "VEH disposition")) return;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    char fn0[96], fn1[96], hnm[96];
    tt_code_name((const void *)(uintptr_t)orig_eip, fn0, sizeof fn0);
    tt_code_name((const void *)(uintptr_t)ctx->Eip, fn1, sizeof fn1);
    tt_code_name(handler, hnm, sizeof hnm);
    tt_log("VEH 0x%08x at 0x%x (%s) handler=%s -> disp=%ld (%s) Eip=0x%x (%s) eax=0x%x ecx=0x%x edx=0x%x ebx=0x%x\n",
           (unsigned)code, (unsigned)orig_eip, fn0, hnm, (long)veh_r,
           veh_r == -1 ? "CONTINUE_EXECUTION" : "CONTINUE_SEARCH",
           (unsigned)ctx->Eip, fn1,
           (unsigned)ctx->Eax, (unsigned)ctx->Ecx, (unsigned)ctx->Edx, (unsigned)ctx->Ebx);
}
static __thread const EXCEPTION_RECORD *kued_dbg_done_rec;
/* What the call of a record's handler "returns" when no code can run there: fault_handler answers for it. In a program with DEP
 * (recorded, q1440bks27: chain.*) nobody is asked about the fetch, also in an image without a table of handlers; in one without
 * (chain_without_DEP.*) it is an access violation like any other, and so is the fetch of a handler in a table. */
bool tt_vm_program_no_image(const void *addr);   /* kernel32_vm.cpp */
static constexpr DWORD HANDLER_IS_NO_CODE = 0x80E70BADu;
static bool __attribute__((noinline, cold)) handler_no_code(uintptr_t pc, greg_t *g)   /* (in the fault handler) true: the call returns that */
{
    const uintptr_t esp = (uintptr_t)g[REG_ESP];
    const nest_record *n = (const nest_record *)chain_head();
    size_t frame = 0;
    void *handler = nullptr;
    if (!(tt_program_nx && pc <= tt_max_app_address() && on_this_stack((uintptr_t)n) && (uintptr_t)n > esp && n->r.Handler == nested_handler && !n->listed &&
           tt_peek_word((const size_t *)esp + 2, &frame) && frame == (uintptr_t)n->frame && tt_peek_ptr(&n->frame->Handler, &handler) && (uintptr_t)handler == pc)) return false;
    g[REG_EIP] = *(const greg_t *)esp; g[REG_ESP] += 4; g[REG_EAX] = (greg_t)HANDLER_IS_NO_CODE;
    return true;
}
static void __attribute__((noreturn)) raise_via_kued32(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh);
static void __attribute__((noreturn)) dispatch_exception(EXCEPTION_RECORD *rec, CONTEXT *ctx, bool int3 = false)
{
    uintptr_t live = ctx->Esp;   /* no record in use lies below it */
    bool skip_dbg = (kued_dbg_done_rec == rec);
    if (skip_dbg) kued_dbg_done_rec = nullptr;
    tt_exc_bt_guard bt_guard(ctx, (uintptr_t)__builtin_frame_address(0),
                             TEB_FIELD(ULONG_PTR, TEB_StackLimit), TEB_FIELD(ULONG_PTR, TEB_StackBase));
    const FLOATING_SAVE_AREA orig_fp = ctx->FloatSave;
    /* The program's handlers run from here. A fault inside one of Titania's no-suspend regions (a bad pointer
     * handed to an API) must not leave the counter raised while they run, or for the life of the thread when
     * one of them unwinds: SuspendThread then never really stopped this thread again. It goes back up only
     * when a handler continues the faulting code. */
    struct { int count, blocked; } region = { tt_nosuspend, tt_ns_blocked };
    tt_nosuspend = tt_ns_blocked = 0;
    if (region.count && tt_suspend_pending) tt_nosuspend_leave_slow();
    { extern void tt_term_fault(void); tt_term_fault(); }
    /* (not OutputDebugString's own: debug_string logs the text; W+A calls in turn defeated the repeat suppression) */
    if (__builtin_expect(tt_frame_trace, 0)) tt_frame_count(TT_CALL_EXCEPTION);
    if (tt_debug && rec->ExceptionCode != 0x40010006 && rec->ExceptionCode != 0x4001000A && tt_exc_log_this(rec)) {
        tt::module_loc loc = tt::locate_module_by_addr(rec->ExceptionAddress);
        char where[224] = "";
        char by[128]; raise_caller(rec, ctx, by, sizeof by);
        if (loc.found) snprintf(where, sizeof where, " (%s+%#lx%s)", loc.name, (unsigned long)((uint8_t *)rec->ExceptionAddress - loc.base), by);
        if (rec->ExceptionCode == 0xC0000005u && rec->NumberParameters >= 2)
            tt_log("dispatching exception %#x at %p%s, %s %#lx\n", rec->ExceptionCode, rec->ExceptionAddress, where,
                   rec->ExceptionInformation[0] == 1 ? "write to" : rec->ExceptionInformation[0] == 8 ? "execute at" : "read of",
                   (unsigned long)rec->ExceptionInformation[1]);
        else tt_log("dispatching exception %#x at %p%s\n", rec->ExceptionCode, rec->ExceptionAddress, where);
        tt_seh_log_details(rec);
        if (rec->ExceptionCode == 0xe06d7363u && tt_debug >= 2)
            tt_log("  cxx exception last_error=%u\n", (unsigned)tt_get_last_error());
        if (getenv("TITANIA_PAUSE_ON_FAULT")) { static int paused; if (!paused++) { tt_log("pausing 30 s (TITANIA_PAUSE_ON_FAULT)\n"); sleep(30); } }
        static int dumps;   /* the calls that led to the first exceptions */
        if (rec->ExceptionCode != 0x406d1388u && getenv("TITANIA_RELAY") && __atomic_fetch_add(&dumps, 1, __ATOMIC_RELAXED) < 2) { extern void tt_relay_dump(int n); tt_relay_dump(80); }
    }
    /* the debugger's first chance, before the vectored handlers (seh.cpp) */
    if (!skip_dbg && tt_dbg_on) {
        if (tt_dbg_exception(rec, ctx, true, int3)) { tt_nosuspend = region.count; tt_ns_blocked = region.blocked; bt_guard.pop(); restore_context(ctx, &orig_fp); }
        ctx->ContextFlags &= ~0xF8000000u;   /* never leak CONTEXT_EXCEPTION_REQUEST/REPORTING into user handlers */
    }
    DWORD orig_eip = ctx->Eip;
    void *veh_hit = nullptr;
    LONG veh_r = call_veh(&veh_list, rec, ctx, &veh_hit);
    if (__builtin_expect(tt_debug >= 2 && veh_hit &&
            (rec->ExceptionCode == 0xC0000096u || rec->ExceptionCode == 0x80000003u ||
             rec->ExceptionCode == 0x80000004u || (rec->ExceptionCode == 0xC0000005u && veh_r == -1)), 0))
        trace_veh_disp32(rec->ExceptionCode, orig_eip, ctx, veh_hit, veh_r);
    if (veh_r == -1) { call_veh(&vch_list, rec, ctx); tt_nosuspend = region.count; tt_ns_blocked = region.blocked; bt_guard.pop(); restore_context(ctx, &orig_fp); }
    if (const Chain c = chain_look(live); c != Chain::Good)
        unhandled(rec, ctx, region.count, region.blocked, &orig_fp, c == Chain::Misaligned && int3 ? 0x4000001Fu : 0, TopFilter::Skip);
    EXCEPTION_REGISTRATION_RECORD *nested = nullptr;   /* frame of the handler a nested exception came from */
    EXCEPTION_REGISTRATION_RECORD *f = chain_head();
    DWORD exit_code = 0;
    /* Windows looks at a record before it calls the handler. With a first one that is no good it calls neither that, nor the next one, nor the
     * filter: the process ends with the code of the exception, the processor's int3 as 4000001F (recorded: q1440.chain.*, .chain2.*; bug:
     * address 0 was called, C0000005 whatever had been raised). The same for a later record whose handler is no code of an image or
     * not in its image's table, once the ones before it have been called (q1440bks27 chain.*.second_record, q1440.table.of_the_image_not_in_the_table.*).
     * In an image with NO_SEH it is the same with and without DEP (sweep477 q1440.noseh.*). Without DEP any other later one is not recorded: the filter is asked */
    for (size_t steps = walk_limit(); f != REG_END && steps; steps--) {   /* (a NULL link: frame_ok fails it, EXCEPTION_STACK_INVALID) */
        void *next_raw = nullptr, *handler_raw = nullptr;
        const tt_undo_list::entry *u = __builtin_expect(tt_undos.top != tt_undos.e, 0) ? undo_entry(f, live) : nullptr;
        if (u && undo_kernel(*u, live)) { exit_code = 0xC000041Du /* STATUS_FATAL_USER_CALLBACK_EXCEPTION */; break; }
        live = std::max(live, (uintptr_t)f + 1);
        if (u) { f = (EXCEPTION_REGISTRATION_RECORD *)u->next; continue; }
        bool listed = false, in_image = true, no_seh = false;
        if (!frame_ok(f) || !tt_peek_ptr(&f->Next, &next_raw) || !tt_peek_ptr(&f->Handler, &handler_raw) ||
            !safeseh_valid(handler_raw, &listed, &in_image, &no_seh) || (!in_image && tt_program_nx && tt_vm_program_no_image(handler_raw))) {
            rec->ExceptionFlags |= EXCEPTION_STACK_INVALID;
            /* (on the stack and readable: it is misaligned, or its handler is not in the table or in memory of the program: heap, stack, VirtualAlloc, a view) */
            if ((tt_program_nx || no_seh || f == chain_head()) && frame_ok((EXCEPTION_REGISTRATION_RECORD *)((uintptr_t)f & ~(uintptr_t)3)) && tt_peek_ptr(&f->Handler, &handler_raw)) unhandled(rec, ctx, region.count, region.blocked, &orig_fp, int3 ? 0x4000001Fu : 0, TopFilter::Skip);
            break;
        }
        /* Match Win11 RtlDispatchException & tt_rtl_unwind_impl32: invoke valid frame f first;
         * validate f->Next monotonicity only when advancing past f. */
        void *dispatcher = nullptr;
        dispatch_held = region.count;
        EXCEPTION_DISPOSITION r = call_handler(f, handler_raw, rec, ctx, &dispatcher, listed);
        if (f == nested) { rec->ExceptionFlags &= ~EXCEPTION_NESTED_CALL; nested = nullptr; }
        if (r == ExceptionNestedException) {
            rec->ExceptionFlags |= EXCEPTION_NESTED_CALL;
            if ((uintptr_t)dispatcher > (uintptr_t)nested) nested = (EXCEPTION_REGISTRATION_RECORD *)dispatcher;
            if (!tt_peek_ptr(&f->Next, &next_raw)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
            if (next_raw != REG_END && (uintptr_t)next_raw <= (uintptr_t)f && !undo_entry(next_raw, live)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
            f = (EXCEPTION_REGISTRATION_RECORD *)next_raw;
            continue;
        }
        if (r == ExceptionContinueExecution) { tt_nosuspend = region.count; tt_ns_blocked = region.blocked;
            if (rec->ExceptionFlags & EXCEPTION_NONCONTINUABLE) {
                EXCEPTION_RECORD nr = { STATUS_NONCONTINUABLE_EXCEPTION_, EXCEPTION_NONCONTINUABLE, rec, rec->ExceptionAddress, 0, { 0 } };
                tt_RtlRaiseException(&nr);
            }
            call_veh(&vch_list, rec, ctx);
            bt_guard.pop();
            restore_context(ctx, &orig_fp);
        }
        if (r != ExceptionContinueSearch && r != ExceptionNestedException) {
            if ((DWORD)r == HANDLER_IS_NO_CODE) unhandled(rec, ctx, region.count, region.blocked, &orig_fp, int3 ? 0x4000001Fu : 0, TopFilter::Skip);
            tt_log("exception handler %p returned invalid disposition %d\n", handler_raw, r);
        }
        if (!tt_peek_ptr(&f->Next, &next_raw)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
        if (next_raw != REG_END && (uintptr_t)next_raw <= (uintptr_t)f && !undo_entry(next_raw, live)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
        f = (EXCEPTION_REGISTRATION_RECORD *)next_raw;
    }
    unhandled(rec, ctx, region.count, region.blocked, &orig_fp, exit_code, TopFilter::Ask);
}

void tt_capture_fp_context32(CONTEXT *ctx)
{
    alignas(16) uint8_t fx[512] = {};
    __asm__ volatile("fxsave %0" : "=m"(fx));
    memcpy(ctx->ExtendedRegisters, fx, 512);
    fpux_to_fpu(&ctx->FloatSave, fx);
    ctx->ContextFlags |= CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
}
static void capture_extra_context32(CONTEXT *ctx)
{
    if (tt_thread_has_teb()) tt_dr_get(tt_current(), ctx);
    else { ctx->Dr0 = ctx->Dr1 = ctx->Dr2 = ctx->Dr3 = ctx->Dr6 = ctx->Dr7 = 0; }
    tt_capture_fp_context32(ctx);
    ctx->ContextFlags |= 0x10u /* CONTEXT_DEBUG_REGISTERS */;
}
static void __attribute__((noreturn, noinline)) raise_exception32(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx)
{
    alignas(16) uint8_t ymmh[256];
    tt_xstate_raise(ctx, tt_xstate_raise_ymmh(ymmh));
    capture_extra_context32(ctx);
    /* raised from inside RaiseException, as on Windows, not from the caller: the context is at kernelbase's
     * "leave; ret 16" in an ebp frame below the return address (bug: ExceptionAddress was the caller's; the .NET Framework's
     * clr.dll takes a managed fault it re-raises for a fault of its own and fails fast, as on x64, topic 186) */
    uintptr_t pc = tt_raise_fault_pc32;
    tt_raise_fault_pc32 = 0;
    if (!pc) pc = __atomic_load_n(&tt_raise_return_pc32, __ATOMIC_ACQUIRE);
    if (pc) {
        /* the saved ebp goes to the padding between tt_RaiseException's CONTEXT and its return address */
        ctx->Eip = (DWORD)pc;
        ctx->Esp -= 24;
        *(DWORD *)(uintptr_t)ctx->Esp = ctx->Ebp;
        ctx->Ebp = ctx->Esp;
    }
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = code & ~0x10000000u;   /* Win11 x86 RaiseException clears reserved bit 28 (x64 keeps it); no 0x80 flag */
    rec.ExceptionFlags = flags & EXCEPTION_NONCONTINUABLE;
    rec.ExceptionAddress = (void *)(uintptr_t)ctx->Eip;
    if (nargs > EXCEPTION_MAXIMUM_PARAMETERS) nargs = EXCEPTION_MAXIMUM_PARAMETERS;
    rec.NumberParameters = args ? nargs : 0;
    for (DWORD i = 0; i < rec.NumberParameters; i++) rec.ExceptionInformation[i] = args[i];
    dispatch_exception(&rec, ctx);
}
extern "C" void __attribute__((noreturn)) tt_raise_exception_impl32(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx) { tt_step_raise(); tt_tls_pointer_check(); raise_exception32(code, flags, nargs, args, ctx); }
extern "C" uintptr_t tt_real_return(uintptr_t ret, uintptr_t slot);   /* kernel32_vm.cpp */
static void __attribute__((noreturn, noinline)) rtl_raise32(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    alignas(16) uint8_t ymmh_buf[256];
    const uint8_t *ymmh = tt_xstate_raise_ymmh(ymmh_buf);
    capture_extra_context32(ctx);
    ctx->Eip = (DWORD)tt_real_return(ctx->Eip, ctx->Esp - 8);   /* (the return address of "ret 4") */
    if (!rec->ExceptionAddress) rec->ExceptionAddress = (void *)(uintptr_t)ctx->Eip;
    raise_via_kued32(rec, ctx, ymmh);
}
extern "C" void __attribute__((noreturn)) tt_rtl_raise_impl32(EXCEPTION_RECORD *rec, CONTEXT *ctx) { tt_tls_pointer_check(); rtl_raise32(rec, ctx); }
static void __attribute__((noreturn)) unwind_raise(DWORD code, EXCEPTION_RECORD *rec)
{
    EXCEPTION_RECORD nr = { code, EXCEPTION_NONCONTINUABLE, rec, rec->ExceptionAddress, 0, { 0 } };
    tt_RtlRaiseException(&nr);
    tt_exit_process((int)code);   /* (noncontinuable: the dispatch never comes back) */
}
struct unwind_record { EXCEPTION_REGISTRATION_RECORD r; EXCEPTION_REGISTRATION_RECORD *frame; };
static EXCEPTION_DISPOSITION CDECL unwind_handler(EXCEPTION_RECORD *rec, EXCEPTION_REGISTRATION_RECORD *frame, CONTEXT *ctx, void *dc)
{
    (void)ctx;
    if (!(rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))) return ExceptionContinueSearch;
    *(EXCEPTION_REGISTRATION_RECORD **)dc = ((unwind_record *)frame)->frame;
    return ExceptionCollidedUnwind;
}
extern "C" void __attribute__((noreturn)) tt_rtl_unwind_impl32(void *end, void *ip, EXCEPTION_RECORD *rec, void *retval, CONTEXT *ctx)
{
    (void)ip;   /* x86 RtlUnwind returns to its caller; the caller jumps to the target itself */
    EXCEPTION_RECORD local = {};
    if (!rec) { local.ExceptionCode = STATUS_UNWIND; local.ExceptionAddress = (void *)tt_real_return(ctx->Eip, ctx->Esp - 20); rec = &local; }
    rec->ExceptionFlags |= EXCEPTION_UNWINDING | (end ? 0 : EXCEPTION_EXIT_UNWIND);
    ctx->Eax = (DWORD)(uintptr_t)retval;   /* visible to unwind handlers, which may mutate it (Win11 RtlUnwind) */
    EXCEPTION_REGISTRATION_RECORD *f = chain_head(), *const first = f;
    size_t steps = walk_limit();
    uintptr_t live = ctx->Esp;   /* no record in use lies below it */
    bool undo_only = false;
    /* a NULL link is no chain end: frame_ok fails it (STATUS_BAD_STACK, bug: the unwind returned as if done) */
    for (; f != REG_END && (!end || f != end) && steps; steps--) {
        /* the chain grows down: a frame above the target means the target is not on it (NT's RtlUnwind; bug: every
         * handler of the stack ran, the chain was left empty and RtlUnwind returned as if it had found the target) */
        if (end && (uintptr_t)f > (uintptr_t)end) {
            if (const tt_undo_list::entry *gone = undo_entry(end, (uintptr_t)f)) { end = (void *)gone->next; continue; }
            unwind_raise(0xC0000029u /* STATUS_INVALID_UNWIND_TARGET */, rec);
        }
        if (const tt_undo_list::entry *u = __builtin_expect(tt_undos.top != tt_undos.e, 0) ? undo_entry(f, live) : nullptr) {
            EXCEPTION_REGISTRATION_RECORD *const after = (EXCEPTION_REGISTRATION_RECORD *)u->next;
            undo_only = !undo_kernel(*u, live) && (undo_only || f == first);
            live = std::max(live, (uintptr_t)f + 1);
            unwind_calls_left(u->frame + 1);
            if (chain_head() == f) chain_set(after);   /* (else tt_undo_unlink did) */
            f = chain_head();
            continue;
        }
        live = std::max(live, (uintptr_t)f + 1);
        undo_only = false;
        void *next_raw = nullptr, *handler_raw = nullptr;
        /* (bug: STATUS_INVALID_DISPOSITION) */
        if (!frame_ok(f) || !tt_peek_ptr(&f->Next, &next_raw) || !tt_peek_ptr(&f->Handler, &handler_raw)) unwind_raise(0xC0000028u /* STATUS_BAD_STACK */, rec);
        EXCEPTION_REGISTRATION_RECORD *dispatcher = nullptr;
        /* frame by frame: its __finally block may end this unwind with a nearer one (seh.cpp) */
        unwind_calls_left((uintptr_t)f);
        /* Push unwind dispatcher record on FS:[0] (RtlpExecuteHandlerForUnwind) so collided unwinds
         * report ExceptionCollidedUnwind with f instead of re-executing f's handler. */
        unwind_record urec;
        urec.r.Next = chain_head();
        urec.r.Handler = unwind_handler;
        urec.frame = f;
        chain_set(&urec.r);
        /* caller-relative, as Proton 11: its RtlUnwind keeps 8-byte alignment of the caller's stack (ctx->Esp after
         * "ret 16"), so the handler gets esp = 4 or 12 mod 16 (bug: always 12) */
        const uintptr_t a[4] = { (uintptr_t)rec, (uintptr_t)f, (uintptr_t)ctx, (uintptr_t)&dispatcher };
        EXCEPTION_DISPOSITION r = (EXCEPTION_DISPOSITION)tt_call_entry_n(handler_raw, ((ctx->Esp + 4) & 8) | 4, 4, a);
        chain_set(((volatile unwind_record *)&urec)->r.Next);
        /* this unwind ran into another one (MSVC's _local_unwind record or our unwind_handler names the frame it was
         * unwinding): it goes on above that frame, as NT's RtlUnwind */
        if (r == ExceptionCollidedUnwind && dispatcher) {
            if (end && dispatcher == end) {
                chain_set((EXCEPTION_REGISTRATION_RECORD *)end);
                f = (EXCEPTION_REGISTRATION_RECORD *)end;
                break;
            }
            /* the named frame is unwound too: it must lie at or above this one and below the target */
            if (end && (uintptr_t)dispatcher > (uintptr_t)end) unwind_raise(0xC0000029u, rec);
            if (dispatcher == REG_END || (uintptr_t)dispatcher < (uintptr_t)f || !frame_ok(dispatcher)) unwind_raise(0xC0000028u, rec);
            f = dispatcher;
        }
        if (!tt_peek_ptr(&f->Next, &next_raw)) unwind_raise(0xC0000028u, rec);
        EXCEPTION_REGISTRATION_RECORD *next = (EXCEPTION_REGISTRATION_RECORD *)next_raw;
        /* the chain grows down: a link to itself or below (NULL too) goes in circles (bug: the handler ran until the walk limit) */
        if (next != REG_END && (uintptr_t)next <= (uintptr_t)f && !undo_entry(next, live)) unwind_raise(0xC0000028u, rec);
        chain_set(next);
        f = next;
    }
    if (!steps && f != REG_END && f != end) unwind_raise(0xC0000028u, rec);   /* walk limit: the chain did not end */
    if (end && f != end) unwind_raise(0xC0000029u, rec);   /* the chain ended below a target not on it */
    /* the caller (__except, catch) continues in the frame of 'end'. Only our own undo records on the way: a longjmp that is reported
     * because of them, to a frame that can lie far below 'end': the locks (tt::UnwindLock) of calls in between are still held */
    if (end && !undo_only) unwind_calls_left((uintptr_t)end);
    restore_context(ctx);
}

/* tt_seh_guard: a registration record whose handler takes what reaches it (and its filter accepts) like an __except:
 * RtlUnwind to it runs the handlers above it, then the jump back into tt_seh_guard. Rule (include/titania.h): no
 * Titania lock or no-suspend region held between the guard and the program code; one held (the dispatch's count above
 * the guard's) makes it decline, logged: the walk goes on as without the guard (bug: the jump left the lock held). */
struct seh_guard { EXCEPTION_REGISTRATION_RECORD r; jmp_buf jb; tt_seh_filter_fn filter; void *fctx; DWORD code; int nosuspend, ns_blocked; };
static EXCEPTION_DISPOSITION CDECL guard_handler(EXCEPTION_RECORD *rec, EXCEPTION_REGISTRATION_RECORD *frame, CONTEXT *ctx, void *dc)
{
    (void)ctx; (void)dc;
    if (rec->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) return ExceptionContinueSearch;
    seh_guard *g = (seh_guard *)frame;
    if (g->filter && !g->filter(rec, g->fctx)) return ExceptionContinueSearch;
    if (dispatch_held > g->nosuspend) {
        static int logged;
        if (!logged++) tt_log("tt_seh_guard: host frames hold a lock: exception %#x not caught\n", rec->ExceptionCode);
        return ExceptionContinueSearch;
    }
    tt_RtlUnwind(frame, nullptr, rec, nullptr);
    g->code = rec->ExceptionCode;
    tt_nosuspend = g->nosuspend; tt_ns_blocked = g->ns_blocked;
    longjmp(g->jb, 1);
}
bool __attribute__((noinline)) tt_seh_guard(void (*fn)(void *), void *arg, tt_seh_filter_fn filter, void *fctx, DWORD *code)
{
    seh_guard g;
    g.r.Handler = guard_handler; g.r.Next = chain_head();
    g.filter = filter; g.fctx = fctx; g.code = 0; g.nosuspend = tt_nosuspend; g.ns_blocked = tt_ns_blocked;
    if (setjmp(g.jb)) {
        chain_set(((volatile seh_guard *)&g)->r.Next);
        if (code) *code = ((volatile seh_guard *)&g)->code;
        return false;
    }
    chain_set(&g.r);
    fn(arg);
    chain_set(g.r.Next);
    return true;
}

/* ------------------------------------------------------------------ signals */

void tt_ucontext_to_context(const void *ucv, CONTEXT *c)
{
    const ucontext_t *uc = (const ucontext_t *)ucv;
    const greg_t *g = uc->uc_mcontext.gregs;
    memset(c, 0, sizeof *c);
    c->ContextFlags = CONTEXT_FULL | 0x10u /* CONTEXT_DEBUG_REGISTERS */ | CONTEXT_FLOATING_POINT;
    if (tt_thread_has_teb()) tt_dr_get(tt_current(), c);
    c->Eax = g[REG_EAX]; c->Ecx = g[REG_ECX]; c->Edx = g[REG_EDX]; c->Ebx = g[REG_EBX];
    c->Esp = g[REG_ESP]; c->Ebp = g[REG_EBP]; c->Esi = g[REG_ESI]; c->Edi = g[REG_EDI];
    c->Eip = g[REG_EIP]; c->EFlags = g[REG_EFL];
    c->SegCs = g[REG_CS] & 0xffff; c->SegSs = g[REG_SS] & 0xffff; c->SegDs = g[REG_DS] & 0xffff;
    /* FS/GS: Windows' (WOW64 TEB 0x53, data 0x2b), not the host's TLS selectors (0x6b, 0x63); nothing loads them back */
    c->SegEs = g[REG_ES] & 0xffff; c->SegFs = 0x53; c->SegGs = 0x2b;
    if (uc->uc_mcontext.fpregs) {
        const uint8_t *fp = (const uint8_t *)uc->uc_mcontext.fpregs;
        memcpy(&c->FloatSave, fp, 108);                       /* the FSAVE part */
        if (tt_rd16_le(fp + 110) != 0xffffu) {         /* magic: an FXSAVE image follows */
            /* Copy only 464 bytes (0..463) so Linux's _fpx_sw_bytes ("FPXS") never leaks into ExtendedRegisters[464..511]. */
            memcpy(c->ExtendedRegisters, fp + 112, 464);
            c->ContextFlags |= CONTEXT_EXTENDED_REGISTERS;
        }
    }
}
/* the YMM upper halves in a signal frame's XSAVE image, behind the FSAVE header and the FXSAVE image (NULL: none there;
 * reading, also: initial state). A ucontext of getcontext has its FSAVE image inside (__fpregs_mem), nothing after it. */
uint8_t *tt_uc_ymmh(void *ucv, bool write)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    uint8_t *fp = (uint8_t *)uc->uc_mcontext.fpregs;
    if (!fp || fp == (uint8_t *)&uc->__fpregs_mem || tt_rd16_le(fp + 110) == 0xffffu) return NULL;
    return tt_fx_ymmh(fp + 112, write);
}
/* SetThreadContext on a suspended thread: the parts named by ContextFlags go back into the signal frame */
void tt_context_to_ucontext(const CONTEXT *c, void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    DWORD f = c->ContextFlags;
    if ((f & CONTEXT_CONTROL) == CONTEXT_CONTROL) { g[REG_EIP] = c->Eip; g[REG_ESP] = c->Esp; g[REG_EFL] = (greg_t)((c->EFlags & 0x250fd5u) | 0x202u); g[REG_EBP] = c->Ebp; }
    if ((f & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        g[REG_EAX] = c->Eax; g[REG_ECX] = c->Ecx; g[REG_EDX] = c->Edx; g[REG_EBX] = c->Ebx; g[REG_ESI] = c->Esi; g[REG_EDI] = c->Edi;
    }
    if (uc->uc_mcontext.fpregs) {
        uint8_t *fp = (uint8_t *)uc->uc_mcontext.fpregs;
        const bool has_fp = (f & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT;
        const bool has_ext = (f & CONTEXT_EXTENDED_REGISTERS) == CONTEXT_EXTENDED_REGISTERS;
        const bool have_fx = tt_rd16_le(fp + 110) != 0xffffu;
        if (has_fp) memcpy(fp, &c->FloatSave, 108);
        /* Copy only 464 bytes (0..463) to preserve Linux's _fpx_sw_bytes ("FPXS") in 464..511. */
        if (has_ext && have_fx) memcpy(fp + 112, c->ExtendedRegisters, 464);
        if (has_fp && have_fx && (!has_ext || float_save_nonempty(&c->FloatSave)))
            fpu_to_fpux(fp + 112, &c->FloatSave);
        if ((has_ext || has_fp) && have_fx) {
            uint32_t mxcsr = 0; memcpy(&mxcsr, fp + 112 + 24, 4);
            mxcsr &= host_mxcsr_mask;
            memcpy(fp + 112 + 24, &mxcsr, 4);
        }
    }
}

/* with AVX the CONTEXT_EX after the CONTEXT and the XSTATE behind it (tt_xstate_fault) */
struct fault_frame { EXCEPTION_RECORD *rec_arg; CONTEXT *ctx_arg; EXCEPTION_RECORD rec; CONTEXT ctx; LONG ex[6]; alignas(64) uint8_t xs[320]; };
static_assert(offsetof(fault_frame, rec_arg) == 0x00 && offsetof(fault_frame, ctx_arg) == 0x04 &&
              offsetof(fault_frame, rec) == 0x08 && offsetof(fault_frame, ctx) == 0x58 && offsetof(fault_frame, ex) == 0x324 &&
              offsetof(fault_frame, xs) == 0x340, "KiUserExceptionDispatcher's i386 stack");
static struct sigaction prev_actions[32];

/* entered with a fake return address on the faulting thread's stack (cdecl) */
extern "C" void __attribute__((noreturn)) tt_dispatch_signal(EXCEPTION_RECORD *rec, CONTEXT *ctx) { dispatch_exception(rec, ctx, rec->ExceptionCode == 0x80000003u && rec->NumberParameters == 1); }

/* NtRaiseException / RtlRaiseException (first chance) on i386: deliver first-chance debug event with an
 * isolated copy (SetThreadContext + DBG_EXCEPTION_NOT_HANDLED must not alter the handler's CONTEXT),
 * apply STATUS_BREAKPOINT Eip fixup, and enter KiUserExceptionDispatcher with a Windows fault_frame. */
static void __attribute__((noreturn)) raise_via_kued32(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh)
{
    tt_step_raise();
    if (tt_dbg_on) {
        struct { int count, blocked; } region = { tt_nosuspend, tt_ns_blocked };
        tt_nosuspend = tt_ns_blocked = 0;
        if (region.count && tt_suspend_pending) tt_nosuspend_leave_slow();
        alignas(64) fault_frame dbg_ff = {};
        dbg_ff.rec = *rec;
        dbg_ff.ctx = *ctx;
        dbg_ff.ctx.ContextFlags &= ~(DWORD)0x40u;
        dbg_ff.ex[0] = -(LONG)sizeof(CONTEXT);
        dbg_ff.ex[1] = (LONG)(sizeof(CONTEXT) + 24);
        dbg_ff.ex[2] = -(LONG)sizeof(CONTEXT);
        dbg_ff.ex[3] = (LONG)sizeof(CONTEXT);
        tt_xstate_fault(&dbg_ff.ctx, dbg_ff.xs, ymmh);
        const FLOATING_SAVE_AREA orig_fp = dbg_ff.ctx.FloatSave;
        { extern __thread bool tt_dbg_ctx_given; tt_dbg_ctx_given = ctx->ContextFlags & 0x10u; }   /* (NtRaiseException: the CONTEXT names its own; RtlRaiseException's looks the same here) */
        if (tt_dbg_exception(&dbg_ff.rec, &dbg_ff.ctx, true, false)) {
            alignas(16) uint8_t dbg_ymmh_buf[256];
            NTSTATUS xst = 0;
            const uint8_t *dbg_ymmh = xstate_ymm_restore32(&dbg_ff.ctx, dbg_ymmh_buf, &xst);
            tt_nosuspend = region.count; tt_ns_blocked = region.blocked;
            restore_context(&dbg_ff.ctx, &orig_fp, nullptr, dbg_ymmh);
        }
        tt_nosuspend = region.count; tt_ns_blocked = region.blocked;
    }
    alignas(64) fault_frame ff = {};
    ff.rec = *rec;
    ff.ctx = *ctx;
    ff.ctx.ContextFlags &= ~(DWORD)0x40u;
    if (ff.rec.ExceptionCode == 0x80000003u /* STATUS_BREAKPOINT */)
        ff.ctx.Eip--;
    ff.ex[0] = -(LONG)sizeof(CONTEXT);
    ff.ex[1] = (LONG)(sizeof(CONTEXT) + 24);
    ff.ex[2] = -(LONG)sizeof(CONTEXT);
    ff.ex[3] = (LONG)sizeof(CONTEXT);
    ff.ex[4] = 0;
    ff.ex[5] = 0;
    tt_xstate_fault(&ff.ctx, ff.xs, ymmh);
    ff.rec_arg = &ff.rec;
    ff.ctx_arg = &ff.ctx;
    kued_dbg_done_rec = &ff.rec;
    void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    tt_jump_kued32(kued, &ff);
}

extern "C" void __attribute__((noreturn)) tt_fastfail_dispatch32(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    tt_nosuspend = tt_ns_blocked = 0;
    if (tt_dbg_on) tt_dbg_exception(rec, ctx, false, false);
    tt_log("titania: __fastfail(0x%08lx): process terminated (STATUS_STACK_BUFFER_OVERRUN)\n",
           rec->NumberParameters ? (unsigned long)rec->ExceptionInformation[0] : 0ul);
    tt_exit_process((int)0xC0000409);
}

extern "C" char tt_fpconv_begin[], tt_fpconv_end[];   /* src/msvcrt_math32.cpp: the _ftol family */
extern "C" char tt_int64_begin[], tt_int64_end[];   /* src/msvcrt_math32.cpp: ntdll's _alldiv family dividing by zero */
extern "C" char tt_peek_fault[], tt_peek_fixup[];
extern "C" uintptr_t tt_peek_resume(uintptr_t pc);   /* kernel32.cpp: the inline reads */
extern "C" const char tt_slist_pop_read[], tt_slist_pop_fault[];   /* sync.cpp: InterlockedPopEntrySList's reads of the entry: the first one never uses a PAGE_GUARD up, the second one is the program's fault */
extern __thread uintptr_t tt_peek_fault_addr;
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp: a base DLL's export directory, built on first read */
static uintptr_t titania_lo, titania_len, vdso_lo, vdso_len;
static void host_ranges_init(void)
{
    struct dl_find_object o;
    if (_dl_find_object((void *)&host_ranges_init, &o) == 0 && o.dlfo_map_end > o.dlfo_map_start) {
        titania_lo = (uintptr_t)o.dlfo_map_start;
        titania_len = (uintptr_t)o.dlfo_map_end - titania_lo;
    }
    const uint8_t *b = (const uint8_t *)getauxval(AT_SYSINFO_EHDR);
    if (!b) return;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)b;
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *)(b + eh->e_phoff);
    uintptr_t load = 0, lo = 0, hi = 0;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD) { load = (uintptr_t)b - ph[i].p_vaddr + ph[i].p_offset; break; }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X)) continue;
        uintptr_t l = load + ph[i].p_vaddr, h = l + ph[i].p_memsz;
        if (!lo || l < lo) lo = l;
        if (h > hi) hi = h;
    }
    vdso_lo = lo; vdso_len = hi - lo;
}
__thread unsigned short tt_x87_libm_word;   /* crt_x87.h */
static bool in_host_code(uintptr_t pc)
{
    if (pc >= (uintptr_t)tt_int64_begin && pc < (uintptr_t)tt_int64_end) return false;
    /* the CRT's float-to-integer helpers run on the program's behalf: an unmasked x87/SSE exception there
     * goes to the program's handlers (bug: SIGFPE in them killed the process as a crash in host code) */
    if (pc >= (uintptr_t)tt_fpconv_begin && pc < (uintptr_t)tt_fpconv_end) return false;
    int mod_builtin = tt::with_module_by_addr_signal((void *)pc, [](tt_module *m) {
        return m ? (m->builtin ? 1 : 0) : -1;
    });
    if (mod_builtin >= 0) return mod_builtin != 0;
    if (titania_len && pc - titania_lo < titania_len) return true;
    if (vdso_len && pc - vdso_lo < vdso_len) return true;
    struct dl_find_object o;
    return _dl_find_object((void *)pc, &o) == 0;   /* lock-free & async-signal-safe (never dladdr in SIGSEGV) */
}
extern "C" int tt_vm_fault(void *addr, tt_thread *t, int access, uintptr_t sp);   /* kernel32.cpp: guard pages, the end of the stack */
extern "C" int tt_vm_stack_host(tt_thread *t, void *addr, uintptr_t sp);   /* kernel32_vm.cpp */
extern "C" void tt_stack_end_host(tt_thread *t, void *addr, void **slot);
extern "C" bool tt_stack_guard_on_stack(tt_thread *t, void *addr, uintptr_t sp);
extern "C" uintptr_t tt_stack_overflow_magic(void);
extern "C" bool tt_stack_end_quiet(tt_thread *t, uintptr_t sp);
extern "C" char tt_pe_ret_tramp[];
extern "C" bool tt_pe_ret_apply(void *uc);
extern "C" bool tt_stack_zone_open(tt_thread *t);
extern "C" bool tt_stack_zone_host(tt_thread *t, void *addr, void **slot);
extern "C" void *tt_stack_zone_return(tt_thread *t, void **addr);
/* the runtime's code touched the zone at the end of the stack: where its return address into the program's code
 * lies (see seh.cpp) */
static bool program_code(uintptr_t ip) { return ip && !in_host_code(ip) && (tt::with_module_by_addr_signal((void *)ip, [](tt_module *m) { return m != nullptr; }) || tt_vm_program_prot((const void *)ip) >= 0); }
extern "C" const char seh32_nonret_start[] __asm__("tt_NtContinue"), seh32_nonret_end[] __asm__("tt_raise32_end");   /* seh_asm.S: NtContinue..RtlUnwind */
struct ret_walk { void **slot; int frames; uintptr_t after; bool sig; };   /* after: the runtime's own frames count too, behind the one at this address (1: passed) */
static _Unwind_Reason_Code ret_frame(struct _Unwind_Context *uc, void *arg)
{
    ret_walk *w = (ret_walk *)arg;
    int before = 0;
    uintptr_t ip = (uintptr_t)_Unwind_GetIPInfo(uc, &before);
    if (!ip || ++w->frames > 8192) return _URC_END_OF_STACK;   /* (128 were too few for a compiler in a graphics driver) */
    if (before) { if (w->sig) return _URC_END_OF_STACK; w->sig = true; }   /* an outer signal frame (KiUserExceptionDispatcher): not a returning call */
    /* non-returning stubs (NtContinue..RtlUnwind): never arm a pending overflow on a caller slot that is not returned to */
    if (ip - (uintptr_t)seh32_nonret_start < (uintptr_t)(seh32_nonret_end - seh32_nonret_start)) return _URC_END_OF_STACK;
    const bool own = w->after == 1 && tt_code_is_titania((void *)ip);
    if (w->after == ip) w->after = 1;
    if (own || program_code(ip) || ip == (uintptr_t)tt_pe_ret_tramp) { if (w->frames > 1) w->slot = (void **)((uintptr_t)_Unwind_GetCFA(uc) - sizeof(void *)); return _URC_END_OF_STACK; }
    return _URC_NO_REASON;
}
static void **program_return_slot(tt_thread *t, uintptr_t sp, uintptr_t after = 0)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    void **volatile found = NULL;
    /* The walk and the reads of what it found run under tt_unwind_guard (process.cpp): a wrong unwind table or
     * hand-written assembly on the way must cost the pending overflow, not the process (the fault handler
     * jumps back here). */
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
        ret_walk w = { NULL, 0, after, false };
        _Unwind_Backtrace(ret_frame, &w);
        if (w.slot && (uintptr_t)w.slot >= sp && (uint8_t *)w.slot < *(uint8_t **)(t->teb + TEB_StackBase) && !((uintptr_t)w.slot & 3)
            && (program_code((uintptr_t)*w.slot) || (after && tt_code_is_titania(*w.slot)) || *w.slot == (void *)tt_pe_ret_tramp)) found = w.slot;
    }
    tt_unwind_guard = outer;
    return found;
}
/* Unwind a fault inside tt__chkstk / tt__alloca_probe back to the caller frame. */
static bool unwind_chkstk32(ucontext_t *uc, uintptr_t pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t sp = pc >= (uintptr_t)tt__chkstk_u2 ? (uintptr_t)g[REG_ECX] : (uintptr_t)g[REG_ESP];
    size_t efl = (size_t)g[REG_EFL], ecx = (size_t)g[REG_ECX], edx = (size_t)g[REG_EDX], ret = 0;
    bool has_efl = false;
    int depth;
    if (pc < (uintptr_t)tt__chkstk_p1) depth = 0;
    else if (pc < (uintptr_t)tt__chkstk_p2) depth = 1;
    else if (pc < (uintptr_t)tt__chkstk_p3) depth = 2;
    else if (pc < (uintptr_t)tt__chkstk_u1) depth = 3;
    else depth = 2;

    if (depth >= 3) { if (!tt_peek_word((const size_t *)sp, &efl)) return false; has_efl = true; sp += 4; }
    if (depth >= 2) { if (!tt_peek_word((const size_t *)sp, &ecx)) return false; sp += 4; }
    if (depth >= 1) { if (!tt_peek_word((const size_t *)sp, &edx)) return false; sp += 4; }
    if (!tt_peek_word((const size_t *)sp, &ret)) return false;
    sp += 4;

    if (has_efl) g[REG_EFL] = (g[REG_EFL] & ~(greg_t)0x00000CD5u) | ((greg_t)efl & (greg_t)0x00000CD5u);
    g[REG_ECX] = (greg_t)ecx;
    g[REG_EDX] = (greg_t)edx;
    g[REG_ESP] = (greg_t)sp;
    g[REG_EIP] = (greg_t)ret;
    return true;
}

/* Verify [addr, addr + len) is writable before populating fault_frame on the guest stack
 * (async-signal-safe). Probes one byte per 4 KiB page via tt_touch_write_byte (tt_peek_table);
 * if a page is PAGE_GUARD (vm == 1) or the armed thread stack guard zone (vm == 2), lifts/opens it and retries once so Windows stack growth / PAGE_GUARD parity holds. */
static bool fault_frame_writable32(uintptr_t addr, size_t len, tt_thread *t, uintptr_t fault_sp)
{
    if (!addr || !len) return false;
    uintptr_t last = addr + len - 1;
    if (last < addr) return false;
    uintptr_t first = addr & ~(uintptr_t)4095u;
    uintptr_t cur = last & ~(uintptr_t)4095u;
    for (;;) {
        /* Probe top-down so a frame spanning PAGE_GUARD hits the guard page before MEM_RESERVE below it. */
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

static size_t crash32_str(char *buf, size_t cap, size_t pos, const char *s)
{
    if (!s) return pos;
    while (*s && pos + 1 < cap) buf[pos++] = *s++;
    return pos;
}
static size_t crash32_dec(char *buf, size_t cap, size_t pos, int v)
{
    if (v < 0) pos = crash32_str(buf, cap, pos, "-");
    char d[16]; int k = 0;
    unsigned u = v < 0 ? -(unsigned)v : (unsigned)v;
    do { d[k++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static size_t crash32_hex(char *buf, size_t cap, size_t pos, uint32_t v)
{
    static const char hx[] = "0123456789abcdef";
    char d[8]; int k = 0;
    do { d[k++] = hx[v & 15]; v >>= 4; } while (v);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static size_t crash32_hex2(char *buf, size_t cap, size_t pos, uint8_t v)
{
    static const char hx[] = "0123456789abcdef";
    if (pos + 2 < cap) { buf[pos++] = hx[v >> 4]; buf[pos++] = hx[v & 15]; }
    return pos;
}
static size_t crash32_hex8(char *buf, size_t cap, size_t pos, uint32_t v)
{
    static const char hx[] = "0123456789abcdef";
    for (int sh = 28; sh >= 0 && pos + 1 < cap; sh -= 4) buf[pos++] = hx[(v >> sh) & 15];
    return pos;
}
static size_t crash32_prefix(char *buf, size_t cap)
{
    size_t p = tt_log_stamp(buf);
    p = crash32_str(buf, cap, p, "[titania:");
    p = crash32_dec(buf, cap, p, (int)syscall(SYS_gettid));
    return crash32_str(buf, cap, p, "] ");
}
static void crash32_write_log(const char *buf, size_t n)
{
    int fd = tt_process::tt_log_fd_cached();
    if (write(fd >= 0 ? fd : 2, buf, n) < 0) {}
}

static __thread volatile sig_atomic_t in_fatal_crash;
static volatile sig_atomic_t fatal_crash_sig32;
static int crash32_phase2_busy;
static void crash32_timeout_handler(int, siginfo_t *, void *)
{
    tt_console_exit();   /* the terminal's mode */
    static const char msg[] = "titania: timed out during host crash backtrace (loader lock), aborting\n";
    int fd = tt_process::tt_log_fd_cached();
    if (fd >= 0 && fd != 2 && write(fd, msg, sizeof msg - 1) < 0) {}
    if (write(2, msg, sizeof msg - 1) < 0) {}
    int s = (int)fatal_crash_sig32;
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
struct host_walk32 { char *line; int *len, cap, frames; };
static _Unwind_Reason_Code host_frame32(struct _Unwind_Context *uc, void *arg)
{
    host_walk32 *w = (host_walk32 *)arg;
    uintptr_t ip = (uintptr_t)_Unwind_GetIP(uc);
    if (!ip || ++w->frames > 48) return _URC_END_OF_STACK;
    if (*w->len < w->cap - 80) {
        Dl_info di;
        int r;
        if (dladdr((void *)ip, &di) && di.dli_fname) {
            const char *fn = strrchr(di.dli_fname, '/');
            r = snprintf(w->line + *w->len, (size_t)(w->cap - *w->len), " <%s:%#lx %s>",
                         fn ? fn + 1 : di.dli_fname, (unsigned long)(ip - (uintptr_t)di.dli_fbase),
                         di.dli_sname ? di.dli_sname : "");
        } else {
            r = snprintf(w->line + *w->len, (size_t)(w->cap - *w->len), " <%#lx>", (unsigned long)ip);
        }
        if (r > 0) *w->len += r < w->cap - *w->len ? r : w->cap - *w->len - 1;
    }
    return _URC_NO_REASON;
}
static void reraise_sigabrt32(bool force_dfl)
{
    const struct sigaction &prev = prev_actions[SIGABRT];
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
static void log_host_crash32(int sig, siginfo_t *si, ucontext_t *uc, bool pe_thread, bool phase2)
{
    in_fatal_crash = 1;
    const greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_EIP];
    /* Phase 1 (strictly async-signal-safe): primary line + relay ring (only when pe_thread) before dladdr/unwind */
    {
        char buf[320]; size_t p = tt_log_stamp(buf);
        p = crash32_str(buf, sizeof buf, p, "[titania:");
        p = crash32_dec(buf, sizeof buf, p, (int)syscall(SYS_gettid));
        p = crash32_str(buf, sizeof buf, p, "] fatal signal ");
        p = crash32_dec(buf, sizeof buf, p, sig);
        p = crash32_str(buf, sizeof buf, p, pe_thread ? " in host code at 0x" : " in host code [host thread] at 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)pc);
        struct dl_find_object o;   /* which host object, without dladdr's lock */
        if (pc >= 0x10000 && _dl_find_object((void *)pc, &o) == 0 && o.dlfo_link_map) {
            const char *name = o.dlfo_link_map->l_name, *slash = name ? strrchr(name, '/') : NULL;
            p = crash32_str(buf, sizeof buf, p, " (");
            p = crash32_str(buf, sizeof buf, p, slash ? slash + 1 : name && *name ? name : "titania");
            p = crash32_str(buf, sizeof buf, p, "+0x");
            p = crash32_hex(buf, sizeof buf, p, (uint32_t)(pc - (uintptr_t)o.dlfo_link_map->l_addr));
            p = crash32_str(buf, sizeof buf, p, ")");
        }
        if (pe_thread) {
            p = crash32_str(buf, sizeof buf, p, " thread 0x");
            p = crash32_hex(buf, sizeof buf, p, *(DWORD *)(tt_teb() + 0x24));   /* TEB.ClientId.UniqueThread */
        }
        p = crash32_str(buf, sizeof buf, p, " (addr 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)(uintptr_t)si->si_addr);
        p = crash32_str(buf, sizeof buf, p, ")\n");
        int fd = tt_process::tt_log_fd_cached();
        if (write(fd >= 0 ? fd : 2, buf, p) < 0) {}
        if (fd >= 0 && fd != 2 && write(2, buf, p) < 0) {}
    }
    if (pe_thread) { extern void tt_relay_dump(int n); tt_relay_dump(120); }
    if (!phase2 || __atomic_exchange_n(&crash32_phase2_busy, 1, __ATOMIC_ACQ_REL)) return;
    fatal_crash_sig32 = sig;
    /* Phase 2 (best-effort symbol & host backtrace): serialized process-wide under 2s SIGALRM failsafe */
    struct sigaction alrm_sa = {}, prev_alrm = {};
    alrm_sa.sa_sigaction = tt_sig_entry<crash32_timeout_handler>;
    alrm_sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&alrm_sa.sa_mask);
    sigaction(SIGALRM, &alrm_sa, &prev_alrm);
    sigset_t alrm_set; sigemptyset(&alrm_set); sigaddset(&alrm_set, SIGALRM);
    sigprocmask(SIG_UNBLOCK, &alrm_set, NULL);
    alarm(2);
    Dl_info di = {};
    if (pc >= 0x10000 && dladdr((void *)pc, &di) && di.dli_fname) {
        const char *fn = strrchr(di.dli_fname, '/'); fn = fn ? fn + 1 : di.dli_fname;
        tt_log("  sym: %s+%#lx %s\n", fn, (unsigned long)(pc - (uintptr_t)di.dli_fbase), di.dli_sname ? di.dli_sname : "?");
    }
    char line[1024]; int len = snprintf(line, sizeof line, "  trace:");
    host_walk32 w = { line, &len, (int)sizeof line, 0 };
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb; sigjmp_buf *prev = tt_unwind_guard;
    if (!sigsetjmp(jb, 1)) {
        tt_unwind_guard = &jb;
        _Unwind_Backtrace(host_frame32, &w);
    }
    tt_unwind_guard = prev;
    tt_log("%s\n", line);
    alarm(0);
    sigaction(SIGALRM, &prev_alrm, NULL);
    __atomic_store_n(&crash32_phase2_busy, 0, __ATOMIC_RELEASE);
}
/* one line for a memory fault of host code on a program thread (seh.cpp's log_host_fault; async-signal-safe) */
static void log_host_fault32(int sig, const siginfo_t *si, uintptr_t pc, const char *fatal)
{
    if (sig == SIGFPE && !fatal && !tt_debug) return;   /* what the program asked for by unmasking it */
    int slot = fatal ? 0 : tt_host_fault_log_slot(pc, (uintptr_t)si->si_addr >> 16, sig);
    if (slot > 1) return;
    char buf[512]; size_t p = tt_log_stamp(buf);
    p = crash32_str(buf, sizeof buf, p, "[titania:");
    p = crash32_dec(buf, sizeof buf, p, (int)syscall(SYS_gettid));
    if (slot) p = crash32_str(buf, sizeof buf, p, "] further host faults dispatched to the program are not logged");
    else {
        p = crash32_str(buf, sizeof buf, p, "] host fault: signal ");
        p = crash32_dec(buf, sizeof buf, p, sig);
        p = crash32_str(buf, sizeof buf, p, " at 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)pc);
        struct dl_find_object o;
        if (pc >= 0x10000 && _dl_find_object((void *)pc, &o) == 0 && o.dlfo_link_map) {
            const char *name = o.dlfo_link_map->l_name, *slash = name ? strrchr(name, '/') : NULL;
            p = crash32_str(buf, sizeof buf, p, " (");
            p = crash32_str(buf, sizeof buf, p, slash ? slash + 1 : name && *name ? name : "titania");
            p = crash32_str(buf, sizeof buf, p, "+0x");
            p = crash32_hex(buf, sizeof buf, p, (uint32_t)(pc - (uintptr_t)o.dlfo_link_map->l_addr));
            p = crash32_str(buf, sizeof buf, p, ")");
        }
        p = crash32_str(buf, sizeof buf, p, " thread 0x");
        p = crash32_hex(buf, sizeof buf, p, *(DWORD *)(tt_teb() + 0x24));   /* TEB.ClientId.UniqueThread */
        p = crash32_str(buf, sizeof buf, p, " addr=0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)(uintptr_t)si->si_addr);
        p = crash32_str(buf, sizeof buf, p, fatal ? ": fatal, " : sig == SIGFPE ? ": dispatched to the program as its floating-point exception" :
                                     sig == SIGBUS && tt_in_page_error(si) ? ": dispatched to the program as its in-page error" : ": dispatched to the program as its access violation");
        if (fatal) p = crash32_str(buf, sizeof buf, p, fatal);
    }
    p = crash32_str(buf, sizeof buf, p, "\n");
    int fd = tt_process::tt_log_fd_cached();
    if (write(fd >= 0 ? fd : 2, buf, p) < 0) {}
    if (fd >= 0 && fd != 2 && write(2, buf, p) < 0) {}
}

/* Linux reports both #DE divide-by-zero and #DE quotient overflow (e.g. INT_MIN / -1) as FPE_INTDIV:
 * decode the faulting DIV/IDIV operand to tell STATUS_INTEGER_OVERFLOW (divisor != 0) from divide-by-zero. */
static bool de_is_overflow32(const CONTEXT *c)
{
    uint8_t b[15] = {};
    size_t n = tt_seh_safe_read_partial((uintptr_t)c->Eip, b, sizeof b);
    size_t i = 0;
    bool op16 = false, addr16 = false, seg_fsgs = false;
    while (i < n) {
        uint8_t p = b[i];
        if (p == 0x66) { op16 = true; i++; }
        else if (p == 0x67) { addr16 = true; i++; }
        else if (p == 0x64 || p == 0x65) { seg_fsgs = true; i++; }
        else if (p == 0xF0 || p == 0xF2 || p == 0xF3 || p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E) i++;
        else break;
    }
    if (i + 2 > n) return false;
    uint8_t op = b[i++], modrm = b[i++];
    if (op != 0xF6u && op != 0xF7u) return false;
    uint8_t reg = (modrm >> 3) & 7u;
    if (reg != 6u && reg != 7u) return false;
    uint8_t mod = modrm >> 6, rm = modrm & 7u;
    auto gpr = [&](int idx) -> uint32_t {
        switch (idx & 7) {
        case 0: return c->Eax; case 1: return c->Ecx; case 2: return c->Edx; case 3: return c->Ebx;
        case 4: return c->Esp; case 5: return c->Ebp; case 6: return c->Esi; default: return c->Edi;
        }
    };
    size_t sz = (op == 0xF6u) ? 1u : (op16 ? 2u : 4u);
    if (mod == 3u) {
        uint32_t v;
        if (op == 0xF6u) v = (rm >= 4u) ? ((gpr(rm - 4u) >> 8) & 0xFFu) : (gpr(rm) & 0xFFu);
        else v = sz == 2u ? (gpr(rm) & 0xFFFFu) : gpr(rm);
        return v != 0;
    }
    if (addr16 || seg_fsgs) return false;
    uint32_t addr = 0;
    if (mod == 0u && rm == 5u) {
        if (i + 4 > n) return false;
        memcpy(&addr, b + i, 4); i += 4;
    } else {
        if (rm == 4u) {
            if (i >= n) return false;
            uint8_t sib = b[i++];
            uint8_t sc = sib >> 6, idx = (sib >> 3) & 7u, base = sib & 7u;
            if (mod == 0u && base == 5u) {
                if (i + 4 > n) return false;
                memcpy(&addr, b + i, 4); i += 4;
            } else addr = gpr(base);
            if (idx != 4u) addr += gpr(idx) << sc;
        } else {
            addr = gpr(rm);
        }
        if (mod == 1u) {
            if (i >= n) return false;
            addr += (uint32_t)(int32_t)(int8_t)b[i++];
        } else if (mod == 2u) {
            if (i + 4 > n) return false;
            uint32_t d32 = 0; memcpy(&d32, b + i, 4); i += 4;
            addr += d32;
        }
    }
    uint32_t val = 0;
    if (!tt_seh_safe_read((uintptr_t)addr, &val, sz)) return false;
    return val != 0;
}

uint16_t tt_host_gs, tt_host_ds, tt_host_es;   /* util/sig_entry.h */

/* host code goes on there: with the registers it needs. (FS, the TEB: not here. Windows does not repair it for an API either,
 * the process ends with the access violation; recorded: q1440.fs.mov_*.api, x86.) */
static void host_segments(greg_t *g)
{
    if (tt_host_gs) g[REG_GS] = tt_host_gs;
    if (tt_host_ds) g[REG_DS] = tt_host_ds;
    if (tt_host_es) g[REG_ES] = tt_host_es;
}
static __attribute__((noinline)) void fault_handler(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_EIP];
    /* #AC: no exception for 32-bit code on Windows (Wine's test: 0; 64-bit code gets one, seh.cpp): the flag goes off,
     * the access runs again */
    if (sig == SIGBUS && si->si_code == BUS_ADRALN && (g[REG_EFL] & 0x40000)) { g[REG_EFL] &= ~(greg_t)0x40000; return; }
    extern __thread sigjmp_buf *tt_unwind_guard;
    /* A walk of host frames met a wrong unwind table (process.cpp, seh_host_unwind.cpp); memory faults only so SIGABRT is
     * never swallowed by siglongjmp. A protection fault may be its own next stack page or a guard page: those are opened
     * first, below (bug: about half of all new threads lost their first exception across an API). */
    bool walking = tt_unwind_guard && (sig == SIGSEGV || sig == SIGBUS);
    if (walking && (in_fatal_crash || sig != SIGSEGV || si->si_code != SEGV_ACCERR)) tt_walk_fault_jump(uc);
    /* Re-entrancy guard (SA_NODEFER is set): checked before tt_vm_fault/in_host_code so a secondary
     * fault during fatal crash logging never takes locks or enters Windows SEH dispatch. */
    if (in_fatal_crash) {
        if (sig == SIGABRT) reraise_sigabrt32(true);
        if (sig == SIGSEGV || sig == SIGBUS) {
            if (pc == (uintptr_t)tt_peek_fault) { g[REG_EIP] = (greg_t)(uintptr_t)tt_peek_fixup; return; }
            if (uintptr_t r = tt_peek_resume(pc)) { g[REG_EIP] = (greg_t)r; return; }
        }
        static const char msg[] = "titania: fatal signal while logging host crash, aborting\n";
        int fd = tt_process::tt_log_fd_cached();
        if (fd >= 0 && fd != 2 && write(fd, msg, sizeof msg - 1) < 0) {}
        if (write(2, msg, sizeof msg - 1) < 0) {}
        tt_console_exit();   /* the terminal's mode */
        _exit(128 + sig);
    }
    /* the return to the program of a call that was stopped and given a new context (process.cpp, the program's last frame) */
    if (sig == SIGILL && pc == (uintptr_t)tt_pe_ret_tramp) {
        if (tt_pe_ret_apply(ucv)) return;
        static const char msg[] = "titania: return to the program without a pending context\n";
        if (write(2, msg, sizeof msg - 1) < 0) { }
        abort();
    }
    /* Heaven's Gate (32->64 lret to cs=0x33 + xchg %r14, %rsp): Linux compat syscalls zero %r14,
     * so the first 64-bit stack write faults with CS=0x33, ESP=0, addr near 0; supply per-thread 64-bit stack. */
    if (sig == SIGSEGV && (g[REG_CS] & 0xFFFF) == 0x33 && (uintptr_t)g[REG_ESP] == 0 &&
        (g[REG_ERR] & 2) && (uintptr_t)si->si_addr >= 0xFFFFF000u && (g[REG_FS] & 0xFFFF) != 0) {
        extern uintptr_t tt_wow64_stack_top(tt_thread *);
        uintptr_t sp64 = tt_wow64_stack_top(tt_current());
        if (sp64) { g[REG_ESP] = (greg_t)sp64; return; }
    }
    extern __thread int tt_in_fault_handler;
    struct FaultHandlerGuard {
        FaultHandlerGuard() { tt_in_fault_handler++; }
        ~FaultHandlerGuard() { tt_in_fault_handler--; }
    } fh_guard;
    /* Windows threads run with the TEB selector in %fs. With 0 or 33h there Windows cannot deliver an exception, the process ends
     * (recorded: q1440.fs.mov_0.veh, mov_33.veh, x86); with a flat one (2Bh, 23h) it can, and FS is the TEB again after it */
    const unsigned fs_sel = g[REG_FS] & 0xfffc;
    bool pe_thread = fs_sel != 0 && fs_sel != 0x30;
    if (sig == SIGABRT) {
        /* Strictly async-signal-safe Phase 1 only: SIGABRT frequently originates inside glibc
         * malloc/loader locks where dladdr/_Unwind_Backtrace would deadlock. */
        log_host_crash32(sig, si, uc, pe_thread, /*phase2=*/false);
        reraise_sigabrt32(false);
        in_fatal_crash = 0;
        return;
    }
    void *fault_addr = si->si_addr;
    /* a guard page (PAGE_GUARD) or the end of the thread's stack: kernel32.cpp lifts the protection (see seh.cpp) */
    int vm = sig == SIGSEGV && si->si_code == SEGV_ACCERR && pc != (uintptr_t)tt_slist_pop_read ? tt_vm_fault(si->si_addr, pe_thread ? tt_current() : NULL, g[REG_ERR] & 0x10 ? 8 : (g[REG_ERR] & 2) != 0, (uintptr_t)g[REG_ESP]) : 0;
    if (sig == SIGSEGV && (vm == 0 || vm == 3) && tt_lazy_export_dir(si->si_addr, 1)) return;   /* built now: the read runs again */
    if (vm == 3) return;
    bool stack_end = vm == 4;   /* a guard page like any other for the runtime's own accesses and probes */
    if (stack_end) vm = 1;
    bool overflow_return = false;
    bool chkstk_fault = false;
    /* the program's own touch in the room below its stack (seh.cpp) */
    const bool in_room = !vm && pe_thread && sig == SIGSEGV && si->si_code == SEGV_ACCERR && !(g[REG_ERR] & 0x10) && tt_stack_room_told_at(tt_current(), (uintptr_t)si->si_addr, (uintptr_t)g[REG_ESP]);
    bool leaves = false;
    if (!vm && sig == SIGSEGV && pe_thread && (g[REG_ERR] & 0x10) && pc == (uintptr_t)si->si_addr && handler_no_code(pc, g)) return;
    if ((sig == SIGSEGV || sig == SIGBUS) && pe_thread
        && pc >= (uintptr_t)tt__chkstk && pc < (uintptr_t)tt__chkstk_u3) {
        if (vm == 1 && !stack_end) return;   /* PAGE_GUARD lifted by tt_vm_fault: retry the probe */
        tt_thread *t = tt_current();
        uintptr_t chk_sp = pc >= (uintptr_t)tt__chkstk_u2 ? (uintptr_t)g[REG_ECX] : (uintptr_t)g[REG_ESP];
        if (vm == 0 && sig == SIGSEGV && si->si_code == SEGV_ACCERR && tt_stack_guard_on_stack(t, fault_addr, chk_sp))
            vm = 2;
        if (in_room) { vm = 2; tt_stack_room_open(t); }
        if (vm == 2) tt_stack_zone_open(t);
        if (unwind_chkstk32(uc, pc)) {
            pc = (uintptr_t)g[REG_EIP];
            if (pc == (uintptr_t)tt_pe_ret_tramp && tt_pe_ret_apply(ucv)) pc = (uintptr_t)g[REG_EIP];
            chkstk_fault = true;
            overflow_return = vm == 2 || stack_end;
        }
    }
    if (sig == SIGSEGV && pe_thread && pc && pc == tt_stack_overflow_magic()) {   /* the pending overflow, at the return to the program (seh.cpp) */
        if (void *ret = tt_stack_zone_return(tt_current(), &fault_addr)) {
            pc = (uintptr_t)ret; g[REG_EIP] = (greg_t)pc;
            if (ret == (void *)tt_pe_ret_tramp && tt_pe_ret_apply(ucv)) pc = (uintptr_t)g[REG_EIP];   /* a pending SetThreadContext first */
            leaves = ret != (void *)tt_pe_ret_tramp && tt_code_is_titania((void *)pc);
            if (leaves && !tt_stack_room_leave(pc)) { tt_stack_room_pend(tt_current(), program_return_slot(tt_current(), (uintptr_t)g[REG_ESP], pc)); return; }
            if (!leaves && tt_stack_end_quiet(tt_current(), (uintptr_t)g[REG_ESP])) return;
            if (leaves) tt_stack_room_open(tt_current());
            vm = 2; overflow_return = true;
        }
    }
    /* tt_peek_word / tt_peek_table faulted on memory access (SIGSEGV/SIGBUS only, never SIGTRAP) */
    if (sig == SIGSEGV || sig == SIGBUS) {
        if (pc == (uintptr_t)tt_peek_fault) { g[REG_EIP] = (greg_t)(uintptr_t)tt_peek_fixup; return; }
        if (uintptr_t r = tt_peek_resume(pc)) { tt_peek_fault_addr = (uintptr_t)si->si_addr; tt_peek_fault_vm = vm; g[REG_EIP] = (greg_t)r; return; }
    }
    /* ntdll!DbgUserBreakPoint / DbgBreakPoint: real int3; ret stubs in the runtime or ntdll's image (pc points at ret) */
    bool single_step = sig == SIGTRAP && tt_trap_single_step(si->si_code, (long)g[REG_TRAPNO]);   /* (seh_diag.h) */
    bool dbg_bp_trap = sig == SIGTRAP && pe_thread && !single_step && tt_is_dbg_bp_addr(pc - 1);
    /* A builtin DLL's image (export thunks, ntdll's stubs) is code the program sees, patches and steps through: its int3
     * or ud2 on an export and its trap flag there are its exceptions, as in seh.cpp. (Bug: the int3 of a program's
     * breakpoint or hook on an export ended the process as a crash in host code.) */
    bool image_trap = pe_thread && (sig == SIGTRAP || sig == SIGILL) &&
                      tt::with_module_by_addr_signal((void *)(pc - (sig == SIGTRAP && !single_step)), [](tt_module *m) { return m != nullptr; });
    if (single_step && pe_thread && !image_trap) image_trap = tt_dr_hit_told(si->si_code);
    if (!pe_thread || walking || (!chkstk_fault && !dbg_bp_trap && !image_trap && in_host_code(pc))) {
        if (!leaves && pe_thread && sig == SIGSEGV && si->si_code == SEGV_ACCERR) {
            /* the end of the stack: open what this code needs; the program gets the overflow when it is back there */
            tt_thread *t = tt_current();
            int host = !vm ? tt_vm_stack_host(t, si->si_addr, (uintptr_t)g[REG_ESP]) : 0;
            if (host == 3) {   /* the last part of the room (seh.cpp) */
                void **slot = program_return_slot(t, (uintptr_t)g[REG_ESP]);
                if (slot && (uintptr_t)slot >= *(uintptr_t *)(t->teb + TEB_DeallocationStack) + 0x1000) { tt_stack_end_host(t, si->si_addr, slot); return; }
                if (walking) return;
                if (!tt_stack_room_leave(pc)) { tt_stack_room_pend(t, program_return_slot(t, (uintptr_t)g[REG_ESP], pc)); return; }
                fault_addr = *(void **)(t->teb + TEB_DeallocationStack);
                tt_stack_room_open(t);
                vm = 2; leaves = true;
            } else if (stack_end || host == 2) {
                tt_stack_end_host(t, si->si_addr, program_return_slot(t, (uintptr_t)g[REG_ESP]));
                return;
            }
            if (vm == 2 && !leaves && tt_stack_zone_host(t, si->si_addr, program_return_slot(t, (uintptr_t)g[REG_ESP]))) return;
            if (host && !leaves) return;
        }
        if (vm == 1 && pc != (uintptr_t)tt_slist_pop_fault) return;   /* the runtime's own code touched the page: the access goes through now (but InterlockedPopEntrySList raises: sweep157 slist.*) */
        if (walking && !leaves) { tt_in_fault_handler--; tt_walk_fault_jump(uc); }
        /* the trap flag carried into the runtime's own code, or a data breakpoint it touched (seh.cpp) */
        if (single_step && pe_thread) {
            if (!tt_step_host(pc, g)) g[REG_EFL] &= ~(greg_t)0x100;
            return;
        }
        /* A memory fault of the runtime's code on a program thread (a bad pointer handed to an API): the program's
         * access violation, as Windows raises it inside the system DLL, with the real context; the handlers are on
         * the thread's frame chain, no host frame to step (seh.cpp has the x64 side). Bug: the process died of the
         * signal, silently. Anything else in host code is the end: never silent, then the default action. */
        exit_fault_park();
        const bool theirs = pe_thread && tt_program_fault(sig, si);
        const char *fatal = theirs ? tt_host_fault_fatal(si, (uintptr_t)g[REG_ESP], [&] { return program_return_slot(tt_current(), (uintptr_t)g[REG_ESP]); }) : NULL;
        if (theirs && (!leaves || fatal)) log_host_fault32(sig, si, pc, fatal);   /* never silent (seh.cpp) */
        if (!theirs || fatal) {
            log_host_crash32(sig, si, uc, pe_thread, /*phase2=*/true);
            sigaction(sig, &prev_actions[sig], NULL);
            return;
        }
        if (sig == SIGFPE && tt_x87_libm_word) {   /* in libm: the program goes on with its own control word */
            uint8_t *fp = (uint8_t *)uc->uc_mcontext.fpregs;   /* the FSAVE image, the FXSAVE image behind it */
            memcpy(fp, &tt_x87_libm_word, 2);
            if (tt_rd16_le(fp + 110) != 0xffffu) memcpy(fp + 112, &tt_x87_libm_word, 2);
            tt_x87_libm_word = 0;
        }
    }
    if (single_step) tt_host_steps = 0;
    exit_fault_park();
    /* __fastfail: "int 0x29" is a #GP (SI_KERNEL) whose error code names the gate (0x29 << 3 | IDT). The code is read
     * only to confirm, fault-safe (bug: a plain read of an execute fault's pc faulted inside this handler and the
     * process died instead of getting STATUS_ACCESS_VIOLATION). */
    uint16_t insn;
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && g[REG_ERR] == 0x14a && tt_peek_u16((const void *)pc, &insn) && insn == 0x29CD) {
        unsigned long code = (unsigned long)g[REG_ECX];
        if (__atomic_load_n(&tt_dbg_on, __ATOMIC_ACQUIRE) && !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
            uintptr_t esp = (uintptr_t)g[REG_ESP];
            uintptr_t ff_addr = (esp >= sizeof(fault_frame)) ? ((esp - sizeof(fault_frame)) & ~(uintptr_t)63u) : 0;
            if (fault_frame_writable32(ff_addr, sizeof(fault_frame), tt_current(), esp)) {
                fault_frame *ff = (fault_frame *)ff_addr;
                memset(&ff->rec, 0, sizeof ff->rec);
                ff->rec.ExceptionCode = 0xC0000409u;
                ff->rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
                ff->rec.ExceptionAddress = (void *)pc;
                ff->rec.NumberParameters = 1;
                ff->rec.ExceptionInformation[0] = (ULONG_PTR)code;
                tt_ucontext_to_context(uc, &ff->ctx);
                ff->rec_arg = &ff->rec;
                ff->ctx_arg = &ff->ctx;
                g[REG_EFL] &= ~(greg_t)0x40500;
                host_segments(g);
                if (tt_teb_fs) g[REG_FS] = tt_teb_fs;
                g[REG_ESP] = (greg_t)(uintptr_t)ff;
                g[REG_EIP] = (greg_t)(uintptr_t)tt_fastfail_trampoline32;
                return;
            }
        }
        char msg[96] = "titania: __fastfail(0x", *p = msg + 22;   /* same text as x64; async-signal-safe */
        for (int sh = 28; sh >= 0; sh -= 4) *p++ = "0123456789abcdef"[(code >> sh) & 15];
        for (const char *t = "): process terminated (STATUS_STACK_BUFFER_OVERRUN)\n"; *t; ) *p++ = *t++;
        int fd = tt_process::tt_log_fd_cached();
        if (fd >= 0 && fd != 2 && write(fd, msg, (size_t)(p - msg)) < 0) {}
        if (write(2, msg, (size_t)(p - msg)) < 0) { /* nothing to do */ }
        extern void tt_relay_dump(int n);
        tt_relay_dump(120);
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) tt_exit_process((int)0xC0000409);
        tt_own_exit_claim(0xC0000409u);
        tt_console_exit();   /* the terminal's mode */
        _exit((int)0xC0000409);
    }
    unsigned len, popped, reg;
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && g[REG_TRAPNO] == 13 && g[REG_ERR] == 0x50
        && (len = tt_selector_53_insn((const uint8_t *)pc, (g[REG_CS] & 0xFFFF) == 0x33, &popped, &reg))) {
        if (reg == 4) g[REG_FS] = tt_teb_fs;
        g[REG_EIP] += (greg_t)len;
        g[REG_ESP] += (greg_t)popped;
        return;
    }
    if (in_room && !leaves && !vm && !in_host_code(pc)) { vm = 2; fault_addr = *(void **)(tt_current()->teb + TEB_DeallocationStack); tt_stack_room_open(tt_current()); }
    if (vm == 2 && !overflow_return) tt_stack_zone_open(tt_current());   /* the program's own touch: the zone is the handlers' room */
    /* debugging: a call through a NULL (or small) pointer goes to the program here even when the runtime made it
     * (in_host_code(0) is false); the caller is at [esp] and names who did */
    size_t ret;
    if (tt_debug && sig == SIGSEGV && pc < 0x10000 && tt_seh_safe_read((uintptr_t)g[REG_ESP], &ret, sizeof ret)) {
        tt::module_loc loc = tt::locate_module_by_addr_signal((void *)ret);
        char buf[320];
        size_t p = crash32_prefix(buf, sizeof buf);
        p = crash32_str(buf, sizeof buf, p, "execute fault at 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)pc);
        p = crash32_str(buf, sizeof buf, p, ", called from 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)ret);
        p = crash32_str(buf, sizeof buf, p, " (");
        p = crash32_str(buf, sizeof buf, p, loc.found ? loc.name : "host?");
        p = crash32_str(buf, sizeof buf, p, "+0x");
        p = crash32_hex(buf, sizeof buf, p, loc.found ? (uint32_t)(ret - (uintptr_t)loc.base) : (uint32_t)ret);
        p = crash32_str(buf, sizeof buf, p, ")\n");
        crash32_write_log(buf, p);
    }
    uintptr_t esp = (uintptr_t)g[REG_ESP];
    /* Windows i386 ABI has zero red zone; keep 16-byte alignment for KiUserExceptionDispatcher */
    uintptr_t ff_addr = (esp >= sizeof(fault_frame)) ? ((esp - sizeof(fault_frame)) & ~(uintptr_t)63u) : 0;   /* (the XSTATE: 64-aligned) */
    fault_frame *ff = (fault_frame *)ff_addr;
    void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    if (!fault_frame_writable32(ff_addr, sizeof(fault_frame), tt_current(), esp)) {
        uint8_t sp_b;
        tt_peek_fault_vm = 0;
        bool sp_ok = (esp != 0) && (tt_peek_u8((const void *)esp, &sp_b) || tt_peek_fault_vm == 1);
        DWORD code = (vm == 2 || (sp_ok && !tt_stack_room_spent())) ? 0xC00000FDu /* STATUS_STACK_OVERFLOW */ : 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        {   /* the end of the process: never silent */
            int fd = tt_process::tt_log_fd_cached();
            tt::module_loc loc = tt::locate_module_by_addr_signal((void *)pc);
            char buf[512];
            size_t lp = tt_log_stamp(buf);
            lp = crash32_str(buf, sizeof buf, lp, "[titania:");
            lp = crash32_dec(buf, sizeof buf, lp, (int)syscall(SYS_gettid));
            lp = crash32_str(buf, sizeof buf, lp, "] seh32: unwritable fault_frame (code=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)code);
            lp = crash32_str(buf, sizeof buf, lp, " sig=");
            lp = crash32_dec(buf, sizeof buf, lp, sig);
            lp = crash32_str(buf, sizeof buf, lp, " pc=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)pc);
            if (loc.found) {
                lp = crash32_str(buf, sizeof buf, lp, " [");
                lp = crash32_str(buf, sizeof buf, lp, loc.name);
                lp = crash32_str(buf, sizeof buf, lp, "+0x");
                lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)((const uint8_t *)pc - loc.base));
                lp = crash32_str(buf, sizeof buf, lp, "]");
            }
            lp = crash32_str(buf, sizeof buf, lp, " addr=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)(uintptr_t)fault_addr);
            lp = crash32_str(buf, sizeof buf, lp, " err=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)g[REG_ERR]);
            lp = crash32_str(buf, sizeof buf, lp, " esp=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)esp);
            lp = crash32_str(buf, sizeof buf, lp, " ff=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)ff_addr);
            lp = crash32_str(buf, sizeof buf, lp, " kued=0x");
            lp = crash32_hex(buf, sizeof buf, lp, (uint32_t)(uintptr_t)kued);
            lp = crash32_str(buf, sizeof buf, lp, ")\n");
            if (write(fd >= 0 ? fd : 2, buf, lp) < 0) {}
            if (fd >= 0 && fd != 2 && write(2, buf, lp) < 0) {}
            extern int tt_relay_ring_on;
            if (__atomic_load_n(&tt_relay_ring_on, __ATOMIC_ACQUIRE)) {
                extern void tt_relay_dump(int n);
                tt_relay_dump(120);
            }
        }
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) tt_exit_process((int)code);
        tt_own_exit_claim(code);
        tt_console_exit();   /* the terminal's mode */
        _exit((int)code);
    }
    memset(&ff->rec, 0, sizeof ff->rec);
    tt_ucontext_to_context(uc, &ff->ctx);
    EXCEPTION_RECORD *rec = &ff->rec;
    rec->ExceptionAddress = (void *)pc;
    switch (sig) {
    case SIGSEGV: case SIGBUS:
        rec->ExceptionCode = stack_end ? 0xC00000FDu /* the last guard of a stack the program reserved */ : vm == 1 ? 0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */ : vm == 2 ? 0xC00000FDu /* STATUS_STACK_OVERFLOW */ : 0xC0000005u;
        rec->NumberParameters = 2;
        rec->ExceptionInformation[0] = overflow_return ? 1 : (g[REG_ERR] & 0x10) ? 8 : (g[REG_ERR] & 2) ? 1 : 0;
        rec->ExceptionInformation[1] = (ULONG_PTR)fault_addr;
        /* #GP (and #SS, #NP, which are SIGBUS here): { 0, ~0 } as on Windows; the rest as seh.cpp */
        if (si->si_code == SI_KERNEL && (g[REG_TRAPNO] == 13 || g[REG_TRAPNO] == 12 || g[REG_TRAPNO] == 11) && !vm && !overflow_return) {
            tt_soft_int soft = {};
            rec->ExceptionInformation[0] = 0;
            rec->ExceptionInformation[1] = ~(ULONG_PTR)0;
            /* int 2c / int 2d (seh_diag.h): 32-bit code on 64-bit Windows, every debug service raises */
            if (g[REG_TRAPNO] == 13 && tt_soft_int_decode((unsigned long)g[REG_ERR], (uint32_t)g[REG_EAX], false, (const uint8_t *)pc, &soft)) {
                rec->ExceptionCode = soft.code;
                rec->NumberParameters = soft.nparams;
                rec->ExceptionInformation[0] = soft.nparams ? ff->ctx.Eax : 0;
                rec->ExceptionInformation[1] = 0;
                rec->ExceptionAddress = (void *)(pc + (uintptr_t)soft.addr_off);
                ff->ctx.Eip = (DWORD)(pc + (uintptr_t)soft.ip_off);
            } else if (g[REG_TRAPNO] == 13 && !g[REG_ERR] && tt_gp_privileged_insn((const uint8_t *)pc)) {   /* (bug: an access violation too) */
                rec->ExceptionCode = 0xC0000096u;   /* STATUS_PRIVILEGED_INSTRUCTION, no parameters */
                rec->NumberParameters = 0;
                rec->ExceptionInformation[1] = 0;
            }
        } else if (DWORD of_br = si->si_code == SI_KERNEL && !vm && !overflow_return ? tt_trap_of_br((long)g[REG_TRAPNO], (const uint8_t *)pc) : 0) {
            /* into (#OF, a trap: reported one byte back) and bound (#BR) are SIGSEGV on Linux (bug: access violations) */
            rec->ExceptionCode = of_br;
            rec->NumberParameters = 0;
            rec->ExceptionInformation[0] = rec->ExceptionInformation[1] = 0;
            if (g[REG_TRAPNO] == 4) rec->ExceptionAddress = (void *)(pc - 1);
        } else if (sig == SIGBUS && tt_in_page_error(si)) {
            rec->ExceptionCode = 0xC0000006u;
            rec->NumberParameters = 3;
            rec->ExceptionInformation[2] = tt_in_page_status(rec->ExceptionInformation[0]);
        }
        break;
    case SIGILL: rec->ExceptionCode = 0xC000001Du; break;
    case SIGFPE:
        if (g[REG_TRAPNO] == 19) {   /* #XM, SSE: what WOW64 reports, with { 0, MXCSR } */
            DWORD mxcsr; memcpy(&mxcsr, ff->ctx.ExtendedRegisters + 24, 4);   /* FXSAVE image: MXCSR at 24 */
            /* FPE_FLTUND is Linux' code for a denormal operand too: found before the operation, as an invalid one or a zero divide (recorded: q1440.insn.denormal.*);
             * an old denormal flag beside an underflow is none */
            rec->ExceptionCode = si->si_code == FPE_FLTOVF || (si->si_code == FPE_FLTUND && (mxcsr & ~(mxcsr >> 7) & 0x12) != 2) || si->si_code == FPE_FLTRES
                                 ? 0xC00002B4u /* STATUS_FLOAT_MULTIPLE_FAULTS */ : 0xC00002B5u /* STATUS_FLOAT_MULTIPLE_TRAPS */;
            rec->NumberParameters = 2;
            rec->ExceptionInformation[0] = 0;
            rec->ExceptionInformation[1] = mxcsr;
        } else if (g[REG_TRAPNO] == 16) {   /* #MF, x87: the cause is in the status word; the address is the
                                             * faulting x87 instruction, not the fwait that reported it */
            DWORD sw = ff->ctx.FloatSave.StatusWord & ~(ff->ctx.FloatSave.ControlWord & 0x3f);
            rec->ExceptionCode = (sw & 0x01) ? ((sw & 0x40) ? 0xC0000092u /* STACK_CHECK */ : 0xC0000090u /* INVALID_OPERATION */)
                               : (sw & 0x02) ? 0xC0000090u   /* a denormal operand (recorded) */
                               : (sw & 0x04) ? 0xC000008Eu   /* STATUS_FLOAT_DIVIDE_BY_ZERO */
                               : (sw & 0x08) ? 0xC0000091u   /* STATUS_FLOAT_OVERFLOW */
                               : (sw & 0x10) ? 0xC0000093u   /* STATUS_FLOAT_UNDERFLOW */
                               : (sw & 0x20) ? 0xC000008Fu   /* STATUS_FLOAT_INEXACT_RESULT */
                               : 0xC0000090u;
            if (ff->ctx.FloatSave.ErrorOffset) rec->ExceptionAddress = (void *)(uintptr_t)ff->ctx.FloatSave.ErrorOffset;
        } else rec->ExceptionCode = (si->si_code == FPE_INTOVF || (si->si_code == FPE_INTDIV && de_is_overflow32(&ff->ctx))) ? 0xC0000095u /* STATUS_INTEGER_OVERFLOW */ : 0xC0000094u;
        break;
    case SIGTRAP:
        if (single_step) {
            rec->ExceptionCode = 0x80000004u;   /* EXCEPTION_SINGLE_STEP (seh.cpp) */
            ff->ctx.EFlags &= ~0x100u;
            tt_dr_trap(&ff->ctx, si);
            break;
        }
        rec->ExceptionCode = 0x80000003u;
        ff->ctx.Eip--; rec->ExceptionAddress = (void *)(uintptr_t)ff->ctx.Eip;
        rec->NumberParameters = 1;
        break;
    }
    if (tt_debug > 1 && !tt_exc_suppressed(rec, 1)) {
        char buf[384];
        size_t p = crash32_prefix(buf, sizeof buf);
        p = crash32_str(buf, sizeof buf, p, "signal ");
        p = crash32_dec(buf, sizeof buf, p, sig);
        p = crash32_str(buf, sizeof buf, p, " at 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)pc);
        p = crash32_str(buf, sizeof buf, p, " addr 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)(uintptr_t)si->si_addr);
        p = crash32_str(buf, sizeof buf, p, " err 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)g[REG_ERR]);
        p = crash32_str(buf, sizeof buf, p, " esp 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)esp);
        p = crash32_str(buf, sizeof buf, p, " -> frame 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)(uintptr_t)ff);
        p = crash32_str(buf, sizeof buf, p, " code 0x");
        p = crash32_hex(buf, sizeof buf, p, (uint32_t)rec->ExceptionCode);
        p = crash32_str(buf, sizeof buf, p, "\n");
        crash32_write_log(buf, p);
        /* the code and the stack may be unreadable (an execute fault, a broken esp): fault-safe reads, 0 for what is not */
        size_t c[2] = {}, w[16] = {};
        tt_seh_safe_read_partial((uintptr_t)pc, c, sizeof c);
        const uint8_t *code = (const uint8_t *)c;
        p = crash32_prefix(buf, sizeof buf);
        p = crash32_str(buf, sizeof buf, p, "  eax "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_EAX]);
        p = crash32_str(buf, sizeof buf, p, " ebx "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_EBX]);
        p = crash32_str(buf, sizeof buf, p, " ecx "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_ECX]);
        p = crash32_str(buf, sizeof buf, p, " edx "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_EDX]);
        p = crash32_str(buf, sizeof buf, p, " esi "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_ESI]);
        p = crash32_str(buf, sizeof buf, p, " edi "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_EDI]);
        p = crash32_str(buf, sizeof buf, p, " ebp "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)g[REG_EBP]);
        p = crash32_str(buf, sizeof buf, p, "  code");
        for (int i = 0; i < 8; i++) { p = crash32_str(buf, sizeof buf, p, " "); p = crash32_hex2(buf, sizeof buf, p, code[i]); }
        p = crash32_str(buf, sizeof buf, p, "\n");
        crash32_write_log(buf, p);
        size_t stk[64];
        size_t nstk = tt_seh_safe_read_partial(esp, stk, sizeof stk) / sizeof stk[0];
        for (size_t k = 0; k < nstk; k++) {   /* host (Titania) code addresses on the stack, lock-free via _dl_find_object */
            size_t v = stk[k];
            if (k < 16) w[k] = v;
            struct dl_find_object o;
            if (v >= 0x10000 && _dl_find_object((void *)v, &o) == 0 && o.dlfo_link_map &&
                (!o.dlfo_link_map->l_name || !*o.dlfo_link_map->l_name || strstr(o.dlfo_link_map->l_name, "titania"))) {
                p = crash32_prefix(buf, sizeof buf);
                p = crash32_str(buf, sizeof buf, p, "  [esp+0x");
                p = crash32_hex(buf, sizeof buf, p, (uint32_t)(k * 4));
                p = crash32_str(buf, sizeof buf, p, "] titania+0x");
                p = crash32_hex(buf, sizeof buf, p, (uint32_t)(v - (uintptr_t)o.dlfo_link_map->l_addr));
                p = crash32_str(buf, sizeof buf, p, " (addr2line -e build32/titania)\n");
                crash32_write_log(buf, p);
            }
        }
        p = crash32_prefix(buf, sizeof buf);
        p = crash32_str(buf, sizeof buf, p, "  stack:");
        for (int i = 0; i < 16; i++) { p = crash32_str(buf, sizeof buf, p, " "); p = crash32_hex8(buf, sizeof buf, p, (uint32_t)w[i]); }
        p = crash32_str(buf, sizeof buf, p, "\n");
        crash32_write_log(buf, p);
    }
    ff->rec_arg = &ff->rec; ff->ctx_arg = &ff->ctx;
    tt_xstate_fault(&ff->ctx, ff->xs, tt_uc_ymmh(uc, false));   /* with AVX: CONTEXT_XSTATE, the YMM upper halves */
    g[REG_EFL] &= ~(greg_t)0x40500;
    host_segments(g);
    if (tt_teb_fs) g[REG_FS] = tt_teb_fs;
    g[REG_ESP] = (greg_t)(uintptr_t)ff;
    g[REG_EIP] = (greg_t)(uintptr_t)kued;
}

extern bool tt_relay_code(uintptr_t pc);   /* loader.cpp */
/* TITANIA_DEBUG: GS or the pointer at gs:0 was not the host's (the program changed it); the thread's first four times */
static __attribute__((noinline, cold)) void log_gs(uintptr_t pc, const char *what, uintptr_t was)
{
    static __thread uint8_t count[2];
    uint8_t &lines = count[*what == 'p'];
    if (lines >= 4) return;
    lines++;
    const int e = errno;   /* (the host code that goes on may be about to read it) */
    char buf[256]; size_t p = crash32_prefix(buf, sizeof buf);
    p = crash32_str(buf, sizeof buf, p, what);
    p = crash32_hex(buf, sizeof buf, p, was);
    p = crash32_str(buf, sizeof buf, p, ", at 0x");
    p = crash32_hex(buf, sizeof buf, p, (uint32_t)pc);
    p = crash32_str(buf, sizeof buf, p, lines == 4 ? " (the thread's last line about it)\n" : "\n");
    crash32_write_log(buf, p);
    errno = e;
}
/* what the program overwrote at gs:0 (util/sig_entry.h): whole again */
__attribute__((noinline, cold)) void tt_sig_tcb_back(tt_sig_top *top, const void *ucv)
{
    uintptr_t *tcb = (uintptr_t *)top->base;
    const uintptr_t was = tcb[0];
    tcb[0] = tcb[2] = top->base;
    tt_sig_dtv(top);   /* (a store of 8 bytes) */
    if (__builtin_expect(tt_debug, 0)) log_gs((uintptr_t)((const ucontext_t *)ucv)->uc_mcontext.gregs[REG_EIP], "program wrote gs:[0] some time before, only repaired, watchpoint no, value 0x", was);
}
/* the way in from the kernel (util/sig_entry.h) */
[[gnu::no_stack_protector]] static void fault_handler_entry(int sig, siginfo_t *si, void *ucv)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    if (__builtin_expect(tt_sig_stack_low(ucv), 0)) { tt_sig_last_words(sig, (uintptr_t)g[REG_EIP], (uintptr_t)si->si_addr, tt_process::tt_log_fd_cached()); return; }
    const tt_sig_top *top = tt_sig_top_of(ucv);
    const uintptr_t *const tcb = top ? (const uintptr_t *)top->base : nullptr, now[2] = { tcb ? tcb[0] : 0, tcb ? tcb[2] : 0 };
    bool lost = tt_sig_segments(ucv);
    if (__builtin_expect(lost, 0) && tt_debug) log_gs((uintptr_t)g[REG_EIP], "GS put back for the host, it was 0x", (uintptr_t)g[REG_GS] & 0xffff);
    /* the host's own access through the GS or the pointers at gs:0 that the program had changed: again (a fault for another reason comes back) */
    if (__builtin_expect(lost || (top && (now[0] != top->base || now[1] != top->base)), 0) && (sig == SIGSEGV || sig == SIGBUS) && (in_host_code((uintptr_t)g[REG_EIP]) || tt_relay_code((uintptr_t)g[REG_EIP]))) {
        if (top) lost |= tt_tls_address_back((const uint8_t *)(uintptr_t)g[REG_EIP], g, now, top->base);
        if (lost) { host_segments(g); return; }
    }
    fault_handler(sig, si, ucv);
}

void tt_dump_thread_stacks(void) { }

void tt_seh_init(void)
{
    static bool done;
    if (done) return;
    done = true;
    host_ranges_init();
    {
        alignas(16) uint8_t fx[512] = {};
        __asm__ volatile("fxsave %0" : "=m"(fx));
        uint32_t m = 0; memcpy(&m, fx + 28, 4);
        if (m) host_mxcsr_mask = m;
    }
    (void)tt_xstate_flags();   /* known before any fault (signal handlers read it) */
    (void)tt_process::tt_log_fd();
    __asm__ volatile("movw %%gs, %0; movw %%ds, %1; movw %%es, %2"
                     : "=rm"(tt_host_gs), "=rm"(tt_host_ds), "=rm"(tt_host_es));
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fault_handler_entry;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;
    sigfillset(&sa.sa_mask);   /* (as in seh.cpp) */
    for (int s : { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT, SIGSYS }) sigdelset(&sa.sa_mask, s);
    int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT };
    for (int s : sigs) sigaction(s, &sa, &prev_actions[s]);
}

static WINAPI void __attribute__((noreturn)) tt_RtlExitUserThread(DWORD code)
{
    void (WINAPI *et)(DWORD) = (void (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "ExitThread");
    et(code);
    __builtin_unreachable();
}
static CDECL void tt___fastfail(unsigned code)
{
    if (tt_dbg_on) {
        alignas(16) CONTEXT c = {};
        tt_capture_context_self(&c);
        EXCEPTION_RECORD r = { 0xC0000409u, EXCEPTION_NONCONTINUABLE, nullptr, __builtin_return_address(0), 1, { code } };
        tt_dbg_exception(&r, &c, false, false);
    }
    tt_log("__fastfail(%u)\n", code);
    tt_exit_process((int)0xC0000409);
}
static WINAPI void tt_RaiseFailFastException(EXCEPTION_RECORD *r, CONTEXT *c, DWORD f)
{
    (void)c; (void)f;
    void *ret = __builtin_return_address(0);
    tt::module_loc loc = tt::locate_module_by_addr(ret);
    EXCEPTION_RECORD rc = {};
    bool have_r = r && tt_seh_safe_read((uintptr_t)r, &rc, sizeof rc);
    if (have_r && rc.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) rc.NumberParameters = EXCEPTION_MAXIMUM_PARAMETERS;
    tt_log("RaiseFailFastException(%#x) from %s+%#lx, parameters %#lx %#lx %#lx\n", have_r ? rc.ExceptionCode : 0, loc.found ? loc.name : "?",
           loc.found ? (unsigned long)((uint8_t *)ret - loc.base) : 0ul, have_r && rc.NumberParameters > 0 ? (unsigned long)rc.ExceptionInformation[0] : 0ul,
           have_r && rc.NumberParameters > 1 ? (unsigned long)rc.ExceptionInformation[1] : 0ul,
           have_r && rc.NumberParameters > 2 ? (unsigned long)rc.ExceptionInformation[2] : 0ul);
    if (have_r) tt_seh_log_details(&rc);
    tt_exit_process((int)0xC0000409);
}

/* NtContinue: the thread resumes with ctx; alert: deliver queued user APCs first, as NtTestAlert.
 * Programs call it directly via ntdll!NtContinue/ZwContinue or through WOW64 syscall 0x43 (syscall.cpp). */
static __attribute__((noinline, cold)) void trace_veh_ntcontinue32(const CONTEXT *ctx)
{
    if (__atomic_fetch_add(&veh_ntcont32_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    uintptr_t eip = (uintptr_t)ctx->Eip;
    char nm[96];
    tt_code_name((const void *)eip, nm, sizeof nm);
    uint8_t cbuf[64];
    size_t got = tt_seh_safe_read_partial(eip, cbuf, sizeof cbuf);
    static const char hx[] = "0123456789abcdef";
    char hex[64 * 2 + 1];
    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[cbuf[k] >> 4]; hex[k * 2 + 1] = hx[cbuf[k] & 0xF]; }
    hex[got * 2] = '\0';
    tt_log("VEH-NtContinue eip=%p (%s) esp=%p eax=0x%x ecx=0x%x edx=0x%x ebx=0x%x code[%zu]=%s\n",
           (const void *)eip, nm, (const void *)(uintptr_t)ctx->Esp,
           (unsigned)ctx->Eax, (unsigned)ctx->Ecx,
           (unsigned)ctx->Edx, (unsigned)ctx->Ebx, got, hex);
}
static NTSTATUS nt_continue_impl(CONTEXT *ctx, bool test_alert, bool deliver_apc, const CONTEXT *caller, bool live_gp = true)
{
    NTSTATUS pst = 0;
    alignas(16) uint8_t ymmh_buf[256];   /* read XSTATE BEFORE memcpy/APCs (no libc vzeroupper yet) */
    const uint8_t *ymmh = xstate_ymm_restore32(ctx, ymmh_buf, &pst);
    if (pst) return pst;
    if (!ymmh) ymmh = tt_xstate_raise_ymmh(ymmh_buf);
    alignas(16) CONTEXT local_ctx;
    memcpy(&local_ctx, ctx, sizeof local_ctx);
    if (test_alert || deliver_apc) {
        extern __attribute__((visibility("hidden"))) char tt_instr_apc_resume[];
        if (local_ctx.Eip == (DWORD)(uintptr_t)tt_instr_apc_resume) local_ctx.Eax = 1;   /* the end of an APC: the next one comes from sync.cpp's loop, not nested in here */
        else if (test_alert) { typedef NTSTATUS (WINAPI *test_t)(void); if (test_t t = (test_t)tt_builtin_lookup("ntdll", "NtTestAlert")) t(); }
        else tt_run_apcs();
    }
    if (__builtin_expect(tt_debug >= 1 && veh_calls.n > 0 && __atomic_load_n(&veh_ntcont32_n, __ATOMIC_RELAXED) < 16u, 0))
        trace_veh_ntcontinue32(&local_ctx);
    /* The debug registers alone, with either architecture's bit or none: they are applied and the call returns (recorded, q1440.handler.NtContinue) */
    if ((local_ctx.ContextFlags & ~0x00110000u) == 0x10u) { tt_dr_restore(&local_ctx); return 1; }
    restore_context_local(&local_ctx, &local_ctx, nullptr, nullptr, ymmh, caller, live_gp);
}
extern "C" __attribute__((visibility("hidden"))) WINAPI NTSTATUS tt_NtContinue(CONTEXT *ctx, BOOLEAN alert);
extern "C" WINAPI NTSTATUS tt_NtContinueEx(CONTEXT *ctx, void *arg);
extern "C" NTSTATUS tt_nt_continue_c(CONTEXT *ctx, BOOLEAN alert, const CONTEXT *caller)
{
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    return nt_continue_impl(ctx, alert != 0, false, caller);
}
struct KCONTINUE_ARGUMENT_ {
    ULONG ContinueType;
    ULONG ContinueFlags;
    ULONGLONG Reserved[2];
};
static_assert(sizeof(KCONTINUE_ARGUMENT_) == 24, "KCONTINUE_ARGUMENT ABI size");
extern "C" NTSTATUS tt_nt_continue_ex_c(CONTEXT *ctx, void *arg, const CONTEXT *caller)
{
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    bool test_alert = false, deliver_apc = false;
    if ((ULONG_PTR)arg > 0xFFu) {
        if ((uintptr_t)arg & 3) return (NTSTATUS)0x80000002;   /* STATUS_DATATYPE_MISALIGNMENT (4-byte aligned on i386) */
        KCONTINUE_ARGUMENT_ ka = {};
        if (!tt_probe_read_range(arg, sizeof ka, &pst)) return pst;
        memcpy(&ka, arg, sizeof ka);
        if (ka.ContinueType >= 4u /* KCONTINUE_LAST */ || (ka.ContinueFlags & ~3u))
            return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
        if (ka.ContinueFlags & 1u /* KCONTINUE_FLAG_TEST_ALERT */) test_alert = true;
        else if (ka.ContinueFlags & 2u /* KCONTINUE_FLAG_DELIVER_APC */) deliver_apc = true;
    } else {
        test_alert = (ULONG_PTR)arg != 0;
    }
    return nt_continue_impl(ctx, test_alert, deliver_apc, caller);
}
extern "C" CDECL void tt_RtlRestoreContext(CONTEXT *ctx, EXCEPTION_RECORD *rec);   /* seh_asm.S */
extern "C" void tt_rtl_restore_context_c(CONTEXT *ctx, EXCEPTION_RECORD *rec, const CONTEXT *caller)
{
    (void)rec;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(ctx, sizeof(CONTEXT), &pst)) return;
    (void)nt_continue_impl(ctx, false, false, caller, false);
}

static WINAPI NTSTATUS tt_NtRaiseException(EXCEPTION_RECORD *rec, CONTEXT *ctx, BOOLEAN first_chance)
{
    alignas(16) uint8_t live_ymmh_buf[256];
    const uint8_t *live_ymmh = tt_xstate_raise_ymmh(live_ymmh_buf);
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(rec, sizeof(EXCEPTION_RECORD), &pst)) return pst;
    if (!tt_probe_read_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    EXCEPTION_RECORD local_rec;
    alignas(16) CONTEXT local_ctx;
    memcpy(&local_rec, rec, sizeof local_rec);
    if (local_rec.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) return (NTSTATUS)0xC000000D;
    memcpy(&local_ctx, ctx, sizeof local_ctx);
    alignas(16) uint8_t ymmh_buf[256];
    XstateYmmKind xk = xstate_ymm_read32(ctx, ymmh_buf, &pst);
    if (pst) return pst;
    const uint8_t *ymmh = (xk == XstateYmmKind::Active) ? ymmh_buf
                        : (xk == XstateYmmKind::InitState) ? nullptr : live_ymmh;
    local_ctx.ContextFlags &= ~0x40u;   /* plain stack copy has no CONTEXT_EX/XSTATE behind it */
    if (first_chance) {
        raise_via_kued32(&local_rec, &local_ctx, ymmh);
    } else {
        if (tt_dbg_on) {
            alignas(64) fault_frame dbg_ff = {};
            dbg_ff.rec = local_rec;
            dbg_ff.ctx = local_ctx;
            dbg_ff.ex[0] = -(LONG)sizeof(CONTEXT);
            dbg_ff.ex[1] = (LONG)(sizeof(CONTEXT) + 24);
            dbg_ff.ex[2] = -(LONG)sizeof(CONTEXT);
            dbg_ff.ex[3] = (LONG)sizeof(CONTEXT);
            tt_xstate_fault(&dbg_ff.ctx, dbg_ff.xs, ymmh);
            const FLOATING_SAVE_AREA orig_fp = dbg_ff.ctx.FloatSave;
            if (tt_dbg_exception(&dbg_ff.rec, &dbg_ff.ctx, false, false)) {
                NTSTATUS xst = 0;
                const uint8_t *dbg_ymmh = xstate_ymm_restore32(&dbg_ff.ctx, ymmh_buf, &xst);
                restore_context(&dbg_ff.ctx, &orig_fp, nullptr, dbg_ymmh);
            }
        }
        tt_log("unhandled NtRaiseException %#x at %p\n", (unsigned)local_rec.ExceptionCode, local_rec.ExceptionAddress);
        tt_exit_process((int)local_rec.ExceptionCode);
    }
    return 0;
}

/* tests/seh.c, seh32.c: tt_seh_guard around a program callback; only != 0: the one code it catches. 0: it returned.
 * only == 0x7E570001 with TITANIA_TEST_HOOKS=1: any code, the callback runs inside a no-suspend region (a lock the
 * host frames hold); without the hooks 0xFFFFFFFF */
struct guard_test { void (WINAPI *cb)(void *); void *arg; bool held; };
static void guard_test_call(void *p)
{
    guard_test *t = (guard_test *)p;
    if (t->held) tt_nosuspend_enter();
    t->cb(t->arg);
    if (t->held) tt_nosuspend_leave();
}
static bool guard_test_filter(const EXCEPTION_RECORD *rec, void *ctx) { return rec->ExceptionCode == *(DWORD *)ctx; }
/* only == 0x7E570006 (tests/test_suspend_after_unwind_1440.c): a read of address 16 under a walk's guard, then the exception 'arg'.
 * (A 32-bit raise walks no host frames; the guard does not save the signal mask, as those of seh.cpp.) */
static __attribute__((noinline)) void test_walk_fault(DWORD code)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    if (sigsetjmp(jb, 0) == 0) {
        tt_unwind_guard = &jb;
        __asm__ volatile("movb 16, %%al" : : : "eax", "memory");
    }
    tt_unwind_guard = outer;
    tt_RaiseException(code, 0, 0, NULL);
}
static WINAPI DWORD tt_TitaniaSehGuardTest(void (WINAPI *cb)(void *), void *arg, DWORD only)
{
    extern DWORD tt_test_vm_away(uintptr_t which);
    if (only == 0x7E570008) return tt_test_vm_away((uintptr_t)arg);   /* tests/test_vm_free_unlocked_1440.c */
    if (only == 0x7E57000A) return arg ? tt_undos.n() : 0;   /* as seh.cpp */
    guard_test t = { cb, arg, only == 0x7E570001 };
    if (t.held || only == 0x7E570002 || only == 0x7E570004 || only == 0x7E570006) {
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        if (only == 0x7E570006) { test_walk_fault((DWORD)(uintptr_t)arg); return 0; }
        if (only == 0x7E570004) tt_test_lose_thread_data();
        if (!t.held) tt_test_fault_on_signal_stack(arg);   /* tests/hostfault.c: fatal, never the program's */
        only = 0;
    }
    DWORD code = 0;
    return tt_seh_guard(guard_test_call, &t, only ? guard_test_filter : nullptr, &only, &code) ? 0 : code;
}

/* RtlWalkFrameChain / RtlGetCallersAddress (i386): asm entry passes {caller_ebp, ret_addr}
 * and walks the EBP frame chain with zero-syscall probes so corrupt stacks or invalid caller
 * buffers never fault. */
extern "C" bool tt_pc_is_guest_code(uintptr_t pc, tt_walk_module &in)
{
    if (pc < 0x10000) return false;
    uint8_t b = 0;
    if (!tt_peek_u8((const void *)pc, &b)) return false;
    if (in.find(pc)) return true;
    if ((titania_len && pc - titania_lo < titania_len) || (vdso_len && pc - vdso_lo < vdso_len)) return false;
    struct dl_find_object o;
    if (_dl_find_object((void *)pc, &o) == 0) return false;
    int prot = tt_vm_program_prot((const void *)pc);
    return prot > 0 && (prot & 0xF0);
}
static ULONG walk_frame_chain_from_impl(void *ctxp, void **callers, ULONG count, ULONG flags, bool probe_out)
{
    ULONG skip = flags >> 8;
    if (!ctxp || !callers || !count || skip >= count || !tt_thread_has_teb()) return 0;
    ULONG_PTR lo = (ULONG_PTR)stack_low(), hi = TEB_FIELD(ULONG_PTR, TEB_StackBase);
    ULONG_PTR *r = (ULONG_PTR *)ctxp;
    ULONG_PTR ebp = r[0], pc = tt_real_return(r[1], (uintptr_t)&r[1]);
    ULONG got = 0;
    tt_walk_module in;
    for (ULONG i = 0; i < count; i++) {
        if (!tt_pc_is_guest_code((uintptr_t)pc, in)) break;
        if (i >= skip) {
            void *addr = (void *)pc;
            if (probe_out) {
                NTSTATUS pst = 0;
                if (!tt_probe_write_val(&callers[got], addr, &pst)) break;
            } else {
                callers[got] = addr;
            }
            got++;
        }
        if (ebp < lo || ebp > hi || hi - ebp < 8 || (ebp & 3)) break;
        size_t next_w = 0, pc_w = 0;
        if (!tt_peek_word((const size_t *)ebp, &next_w) || !tt_peek_word((const size_t *)(ebp + 4), &pc_w)) break;
        if (next_w <= ebp) break;
        ebp = (ULONG_PTR)next_w;
        pc = (ULONG_PTR)pc_w;
    }
    return got;
}
extern "C" [[gnu::used]] WINAPI ULONG tt_walk_frame_chain_from(void *ctxp, void **callers, ULONG count, ULONG flags)
{
    return walk_frame_chain_from_impl(ctxp, callers, count, flags, true);
}
extern "C" [[gnu::used]] WINAPI void tt_get_callers_address_from(void *ctxp, void **caller, void **callers_caller)
{
    void *frames[2] = { nullptr, nullptr };
    ULONG n = walk_frame_chain_from_impl(ctxp, frames, 3, 1u << 8, false);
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
__asm__(
    ".pushsection .text,\"ax\",@progbits\n"
    ".globl tt_RtlWalkFrameChain\n"
    ".type tt_RtlWalkFrameChain, @function\n"
    "tt_RtlWalkFrameChain:\n"
    "    pushl %ebp\n"
    "    movl %esp, %ebp\n"
    "    andl $-16, %esp\n"
    "    pushl 16(%ebp)\n"
    "    pushl 12(%ebp)\n"
    "    pushl 8(%ebp)\n"
    "    pushl %ebp\n"
    "    call tt_walk_frame_chain_from\n"
    "    movl %ebp, %esp\n"
    "    popl %ebp\n"
    "    ret $12\n"
    ".size tt_RtlWalkFrameChain, .-tt_RtlWalkFrameChain\n"
    ".globl tt_RtlGetCallersAddress\n"
    ".type tt_RtlGetCallersAddress, @function\n"
    "tt_RtlGetCallersAddress:\n"
    "    pushl %ebp\n"
    "    movl %esp, %ebp\n"
    "    andl $-16, %esp\n"
    "    subl $4, %esp\n"
    "    pushl 12(%ebp)\n"
    "    pushl 8(%ebp)\n"
    "    pushl %ebp\n"
    "    call tt_get_callers_address_from\n"
    "    movl %ebp, %esp\n"
    "    popl %ebp\n"
    "    ret $8\n"
    ".size tt_RtlGetCallersAddress, .-tt_RtlGetCallersAddress\n"
    ".popsection\n"
);
extern "C" WINAPI ULONG tt_RtlWalkFrameChain(void **callers, ULONG count, ULONG flags);
extern "C" WINAPI void tt_RtlGetCallersAddress(void **caller, void **callers_caller);

static WINAPI void tt_RtlRaiseStatus(NTSTATUS status)
{
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = (DWORD)status;
    rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    rec.ExceptionAddress = __builtin_return_address(0);
    tt_RtlRaiseException(&rec);
    tt_RaiseFailFastException(&rec, nullptr, 0);
}

static WINAPI NTSTATUS tt_KiRaiseUserExceptionDispatcher(void)
{
    tt_thread *t = tt_current();
    DWORD code = (t && t->teb) ? *(DWORD *)((BYTE *)t->teb + 0x1A4) : 0;
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = code;
    rec.ExceptionAddress = __builtin_return_address(0);
    tt_RtlRaiseException(&rec);
    return (NTSTATUS)code;
}

static WINAPI NTSTATUS tt_KiUserCallbackDispatcher(ULONG id, void *args, ULONG len)
{
    typedef NTSTATUS (WINAPI *kcb_t)(void *, ULONG);
    kcb_t *table = tt_peb ? *(kcb_t **)(tt_peb + PEB_KernelCallbackTable) : nullptr;
    if (!table) return (NTSTATUS)0xC000000D;
    if ((void **)table == __atomic_load_n(&tt_u32_kcb_table, __ATOMIC_ACQUIRE) && id >= TT_U32_KCB_COUNT)
        return (NTSTATUS)0xC000000D;
    kcb_t fn = nullptr;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&table[id], &fn, &pst) || !fn) return pst ? pst : (NTSTATUS)0xC000000D;
    return fn(args, len);
}

static WINAPI NTSTATUS tt_RtlVirtualUnwind2(ULONG type, ULONG_PTR base, ULONG_PTR pc,
    void *fe, CONTEXT *ctx, BOOLEAN *mach_frame, void **data,
    ULONG_PTR *frame_ret, void *ctx_ptr, ULONG_PTR *limit_low, ULONG_PTR *limit_high,
    void **handler_ret, ULONG flags)
{
    (void)type; (void)base; (void)pc; (void)fe; (void)ctx; (void)mach_frame;
    (void)data; (void)frame_ret; (void)ctx_ptr; (void)limit_low; (void)limit_high;
    (void)handler_ret; (void)flags;
    return (NTSTATUS)0xC0000002; /* STATUS_NOT_IMPLEMENTED (x64/ARM64 unwind API) */
}

TT_EXPORTS("kernel32", seh,
    { "RtlCaptureContext", (void *)tt_RtlCaptureContext },
    { "RaiseException", (void *)tt_RaiseException }, { "RtlRaiseException", (void *)tt_RtlRaiseException },
    { "RtlUnwind", (void *)tt_RtlUnwind },
    TT_X(AddVectoredExceptionHandler), TT_X(RemoveVectoredExceptionHandler), TT_X(AddVectoredContinueHandler),
    TT_X(RemoveVectoredContinueHandler), TT_X(SetUnhandledExceptionFilter), TT_X(UnhandledExceptionFilter),
    { "RtlAddVectoredExceptionHandler", (void *)tt_AddVectoredExceptionHandler },
    { "RtlRemoveVectoredExceptionHandler", (void *)tt_RemoveVectoredExceptionHandler },
    TT_X(RtlExitUserThread), TT_X(RaiseFailFastException))
TT_EXPORTS("ntdll", seh_nt32,
    TT_X(NtContinue), { "ZwContinue", (void *)tt_NtContinue },
    TT_X(NtContinueEx), { "ZwContinueEx", (void *)tt_NtContinueEx },
    TT_X(NtRaiseException), { "ZwRaiseException", (void *)tt_NtRaiseException },
    { "KiUserExceptionDispatcher", (void *)tt_KiUserExceptionDispatcher },
    TT_X(KiRaiseUserExceptionDispatcher), TT_X(KiUserCallbackDispatcher),
    TT_X(RtlRaiseStatus), TT_X(RtlVirtualUnwind2),
    { "RtlRestoreContext", (void *)tt_RtlRestoreContext },
    { "_chkstk", (void *)tt__chkstk }, { "_alloca_probe", (void *)tt__alloca_probe },
    TT_X(RtlSetUnhandledExceptionFilter),
    { "RtlWalkFrameChain", (void *)tt_RtlWalkFrameChain },
    { "RtlGetCallersAddress", (void *)tt_RtlGetCallersAddress },
    { "RtlAddVectoredContinueHandler", (void *)tt_AddVectoredContinueHandler },
    { "RtlRemoveVectoredContinueHandler", (void *)tt_RemoveVectoredContinueHandler })
void tt_exc_log_flush(void) { tt_exc_flush(); }
TT_EXPORTS("kernel32", seh_test, TT_X(TitaniaSehGuardTest))

TT_EXPORTS("msvcrt", seh_crt,
    { "_setjmp", (void *)tt__setjmp }, { "_setjmp3", (void *)tt__setjmp3 }, { "setjmp", (void *)tt__setjmp },
    { "longjmp", (void *)tt_longjmp }, TT_X(__fastfail))
#endif
