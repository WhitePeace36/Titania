#ifdef __x86_64__   /* x64 SEH; the 32-bit runtime uses seh32.cpp */
/*
 * x64 structured exception handling: table-based unwinding, two-phase dispatch,
 * RtlUnwindEx (incl. collided unwinds), __C_specific_handler, vectored handlers,
 * dynamic function tables (JITs), and hardware faults -> SEH via signals.
 *
 * Titania's own builtin code has no .pdata. When a walk reaches a host frame, it resumes
 * from the context saved by the innermost active dispatcher (the raise point for phase 1,
 * the frame being unwound for phase 2). This is the same effect Windows gets by unwinding
 * through RtlDispatchException / RtlpExecuteHandlerForUnwind.
 */
#include "titania.h"
#include "console_session.h"
#include "frame_trace.h"
#include "util/call_site.h"
#include "util/guest_copy.h"
#include "util/exit_code.h"
#include "util/rwlock.h"
#include "util/kernel_callback.h"
#include "util/unwind_undo.h"
#include "util/try_alloc.h"
#include "util/code_ptr.h"
#include "stack_room.h"
#include "util/after_call.h"
#include "util/apc_due.h"
#include "module_lookup.h"
#include "util/walk_module.h"
#define TT_SEH_ENABLE_RESOURCE_WRITE 1
#include "seh_diag.h"
#include "util/veh_common.h"
#include "crt_o.h"
#include "util/sig_entry.h"
#include "util/tls_pointer.h"
#include "nt_hook_call.h"
#include <fcntl.h>
#include <unwind.h>
#include <setjmp.h>
#include <dlfcn.h>
#include <link.h>
#include <signal.h>
#include <ucontext.h>
#include <sys/mman.h>
#include <sys/auxv.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <asm/prctl.h>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <limits.h>
#include <vector>

#define UNW_FLAG_NHANDLER 0
#define UNW_FLAG_EHANDLER 1
#define UNW_FLAG_UHANDLER 2
#define UNW_FLAG_CHAININFO 4
#define STATUS_UNWIND ((NTSTATUS)0xC0000027)
#define STATUS_LONGJUMP_ 0x80000026u

/* implemented in seh_asm.S */
extern "C" {
extern WINAPI void tt_RtlCaptureContext(CONTEXT *);
extern WINAPI void __attribute__((noreturn)) tt_restore_context_asm(CONTEXT *, EXCEPTION_RECORD *);
extern void tt_restore_context_iret(CONTEXT *, bool step_at_rip);   /* returns: tt_pe_new */
WINAPI void __attribute__((noreturn)) tt_RtlRestoreContext(CONTEXT *, EXCEPTION_RECORD *);
extern WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern WINAPI void tt_RtlRaiseException(EXCEPTION_RECORD *);
extern WINAPI void tt_RtlUnwindEx(PVOID, PVOID, EXCEPTION_RECORD *, PVOID, CONTEXT *, void *);
extern WINAPI void tt_RtlUnwind(PVOID, PVOID, EXCEPTION_RECORD *, PVOID);
extern void tt_KiUserExceptionDispatcher(void);
extern void __attribute__((noreturn)) tt_jump_kued(void *kued, void *rsp, uint64_t r12);
extern void tt_fastfail_trampoline(void);
extern void __attribute__((noreturn)) tt_fastfail_dispatch(EXCEPTION_RECORD *rec, CONTEXT *ctx);
void *tt_instr_kued = (void *)tt_KiUserExceptionDispatcher;   /* loader.cpp: ntdll's in-image KiUserExceptionDispatcher thunk */
extern "C" void *tt_instr_callback;   /* instrcb.cpp: the instrumentation callback, NULL: none */
extern CDECL int tt__setjmp(void *, void *);
extern CDECL void tt_longjmp_raw(void *, int);   /* returns: tt_pe_new */
extern void tt___chkstk(void);
extern char tt___chkstk_p1[], tt___chkstk_p2[], tt___chkstk_p3[];
extern char tt___chkstk_u1[], tt___chkstk_u2[], tt___chkstk_u3[], tt___chkstk_end[];
}
static void unwind_locks_drop(uintptr_t sp);
extern "C" int tt_xstate_ymm_read_flags(const CONTEXT *c, DWORD f, uint8_t *out, NTSTATUS *st);
static inline const uint8_t *xstate_ymm_restore_flags(const CONTEXT *c, DWORD f, uint8_t *out, NTSTATUS *st)
{
    XstateYmmKind k = (XstateYmmKind)tt_xstate_ymm_read_flags(c, f, out, st);
    if (k == XstateYmmKind::Active) return out;
    if (k == XstateYmmKind::InitState) return TT_YMMH_ZERO;
    return nullptr;
}
extern "C" {
#include "util/wine_frame.h"
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_root;  /* unixlib.cpp */
__attribute__((visibility("hidden"))) extern __thread uintptr_t tt_wine_frame_base;  /* unixlib.cpp */
}
static inline void seh_frames_left_fast(uintptr_t sp);
extern "C" void tt_seh_frames_left(uintptr_t sp);
/* A SetThreadContext made while this thread was inside a raise, an unwind or a longjmp (process_suspend.cpp tt_pe_new) counts from
 * here on: the call is left for it. */
extern "C" WINAPI void tt_pe_look(void);   /* (WINAPI: called from tt_eh_call and tt_veh_enter, whose callers keep rsi, rdi, xmm6-15) */
extern __thread uint8_t tt_pe_new;
static inline void pe_look(void) { if (__builtin_expect(tt_pe_new, 0)) tt_pe_look(); }
static bool stack_ok(DWORD64 frame);
extern "C" WINAPI void tt_rtl_unwind_impl(void *end_frame, void *target_ip, EXCEPTION_RECORD *rec, void *retval, CONTEXT *ctx_param, void *history, CONTEXT *captured);
extern "C" CDECL void tt_longjmp(void *, int);   /* seh_asm.S: the export, which passes its caller's context to tt_longjmp_c */
/* the jump without an unwind: Winsock calls in the frames it leaves end (their pins are dropped), CRT stream locks too,
 * then the registers */
static void __attribute__((noreturn)) longjmp_direct(void *buf, int v)
{
    tt_thread *t = tt_current();
    size_t saved_rsp = 0;
    if ((t->sock_pins || (t->sio & 3)) && buf && tt_peek_word((const size_t *)((const char *)buf + 0x10), &saved_rsp))
        tt_sock_unwound(t, saved_rsp);   /* the saved Rsp */
    if ((tt_unwind_locks.n || tt_undos.top != tt_undos.e) && buf && tt_peek_word((const size_t *)((const char *)buf + 0x10), &saved_rsp)) unwind_locks_drop(saved_rsp);
    if (buf && tt_peek_word((const size_t *)((const char *)buf + 0x10), &saved_rsp)) tt_seh_frames_left(saved_rsp);   /* a running top-level filter call is left */
    for (;;) { pe_look(); tt_longjmp_raw(buf, v); }
}
/* longjmp (ctx: its caller's context). A buffer with a Frame (setjmp's second argument) unwinds to it, as Windows:
 * the __finally blocks and C++ destructors of the frames it leaves run, restore_context loads the buffer (bug: they
 * were skipped, a CRITICAL_SECTION left in one stayed owned). Without one: the direct jump. */
extern "C" CDECL void __attribute__((noreturn, used)) tt_longjmp_c(void *buf, int v, CONTEXT *ctx)
{
    size_t frame = 0, rip = 0;
    /* (a Frame that is no frame of this stack above the caller: the direct jump, not a walk running every handler) */
    if (buf && tt_peek_word((const size_t *)buf, &frame) && frame && frame >= ctx->Rsp && stack_ok(frame) &&
        tt_peek_word((const size_t *)((const char *)buf + 0x50), &rip)) {
        EXCEPTION_RECORD rec = { STATUS_LONGJUMP_, 0, NULL, NULL, 1, { (ULONG_PTR)buf } };
        tt_rtl_unwind_impl((void *)frame, (void *)rip, &rec, (void *)(intptr_t)(v ? v : 1), NULL, NULL, ctx);
    }
    longjmp_direct(buf, v);
}

/* ------------------------------------------------------------------ function tables */

typedef struct dyn_retire { struct dyn_retire *retire_next; } dyn_retire;
typedef struct dyn_table {
    dyn_retire retire;   /* first field: retired nodes are freed directly */
    RUNTIME_FUNCTION *table; DWORD count, max; DWORD64 base, start, end;
    RUNTIME_FUNCTION *(WINAPI *callback)(DWORD64 pc, void *ctx); void *ctx;
    uint64_t seq;
    uint32_t deleted;    /* atomic: 1 once deleted, skipped lock-free by readers */
    bool unsorted, growable;
} dyn_table;
struct dyn_entry {
    dyn_table *d;
    DWORD64 start, end, prefix_max_end;
};
struct dyn_run {
    dyn_retire retire;   /* first field */
    size_t count;
    DWORD64 min_start, max_end;
    dyn_entry items[];   /* sorted by (start, seq) with prefix_max_end */
};
static constexpr size_t DYN_TIERS = 24;
struct dyn_snap {
    dyn_retire retire;   /* first field */
    uint32_t nruns;
    dyn_run *runs[DYN_TIERS];   /* ascending tier order: newest entries first */
};
static_assert(offsetof(dyn_table, retire) == 0 && offsetof(dyn_run, retire) == 0 && offsetof(dyn_snap, retire) == 0, "retire offset");
static dyn_run *dyn_tiers[DYN_TIERS];
static size_t dyn_live_count;
static size_t dyn_dead_count;
static uint64_t dyn_seq;
static std::unordered_map<RUNTIME_FUNCTION *, std::vector<dyn_table *>> dyn_by_table;
static std::unordered_set<dyn_table *> dyn_growables;
alignas(64) static dyn_snap *dyn_cur;         /* atomic RCU snapshot on its own cache line */
alignas(64) static uint32_t dyn_rcu_epoch;    /* 2-epoch quiescence (prevents reader starvation) */
static dyn_retire *dyn_retired_cur;
static dyn_retire *dyn_retired_prev;
struct alignas(64) dyn_reader_stripe { unsigned n[2]; };
static dyn_reader_stripe dyn_reader_stripes[64];
static pthread_mutex_t dyn_lock = PTHREAD_MUTEX_INITIALIZER;

static inline unsigned dyn_stripe_idx(void)
{
    uintptr_t id = (uintptr_t)pthread_self();
    id ^= id >> 16;
    id *= 0x45d9f3bu;
    return (unsigned)((id ^ (id >> 16)) & 63u);
}
struct DynReadGuard {
    unsigned stripe;
    uint32_t bit;
    DynReadGuard() : stripe(dyn_stripe_idx()), bit(__atomic_load_n(&dyn_rcu_epoch, __ATOMIC_RELAXED) & 1u) {
        __atomic_fetch_add(&dyn_reader_stripes[stripe].n[bit], 1u, __ATOMIC_SEQ_CST);
    }
    ~DynReadGuard() {
        __atomic_fetch_sub(&dyn_reader_stripes[stripe].n[bit], 1u, __ATOMIC_RELEASE);
    }
};
static inline bool dyn_entry_less(const dyn_entry &a, const dyn_entry &b)
{
    return a.start != b.start ? a.start < b.start : a.d->seq < b.d->seq;
}
static bool dyn_epoch_drained_locked(uint32_t bit)
{
    for (size_t i = 0; i < 64; i++)
        if (__atomic_load_n(&dyn_reader_stripes[i].n[bit], __ATOMIC_SEQ_CST) != 0) return false;
    return true;
}
static dyn_retire *dyn_retire_concat(dyn_retire *a, dyn_retire *b)
{
    if (!a) return b;
    if (!b) return a;
    dyn_retire *tail = a;
    while (tail->retire_next) tail = tail->retire_next;
    tail->retire_next = b;
    return a;
}
static dyn_retire *dyn_reclaim_detach_locked(void)
{
    if (!dyn_retired_prev && !dyn_retired_cur) return NULL;
    uint32_t cur_ep = __atomic_load_n(&dyn_rcu_epoch, __ATOMIC_RELAXED);
    uint32_t prev_bit = (cur_ep ^ 1u) & 1u;
    if (!dyn_epoch_drained_locked(prev_bit)) return NULL;
    dyn_retire *out = dyn_retired_prev;
    dyn_retired_prev = NULL;
    if (dyn_retired_cur) {
        dyn_retired_prev = dyn_retired_cur;
        dyn_retired_cur = NULL;
        __atomic_store_n(&dyn_rcu_epoch, cur_ep + 1u, __ATOMIC_SEQ_CST);
        if (dyn_epoch_drained_locked(cur_ep & 1u)) {
            out = dyn_retire_concat(out, dyn_retired_prev);
            dyn_retired_prev = NULL;
        }
    }
    return out;
}
static void dyn_free_retired(dyn_retire *r)
{
    while (r) { dyn_retire *next = r->retire_next; free(r); r = next; }
}
static inline void dyn_retire_push_locked(dyn_retire *r)
{
    r->retire_next = dyn_retired_cur;
    dyn_retired_cur = r;
}
static dyn_run *dyn_make_run(const dyn_entry *src, size_t n)
{
    dyn_run *r = (dyn_run *)malloc(sizeof(dyn_run) + n * sizeof(dyn_entry));
    if (!r) return NULL;
    r->retire.retire_next = NULL;
    r->count = n;
    r->min_start = n ? src[0].start : 0;
    DWORD64 mx = 0;
    for (size_t i = 0; i < n; i++) {
        r->items[i] = src[i];
        if (src[i].end > mx) mx = src[i].end;
        r->items[i].prefix_max_end = mx;
    }
    r->max_end = mx;
    return r;
}
static void dyn_fill_snap_locked(dyn_snap *ns)
{
    ns->retire.retire_next = NULL;
    ns->nruns = 0;
    for (size_t k = 0; k < DYN_TIERS; k++) {
        if (dyn_tiers[k]) ns->runs[ns->nruns++] = dyn_tiers[k];
    }
}
/* Amortized O(log N) Bentley-Saxe sorted run merge + atomic RCU snapshot publish. */
static bool dyn_add_locked(dyn_table *d, dyn_retire **reclaim_out)
{
    d->seq = ++dyn_seq;
    size_t dst = 0;
    while (dst + 1 < DYN_TIERS && dyn_tiers[dst]) dst++;
    std::vector<dyn_entry> cur, tmp;
    std::vector<dyn_table *> purged;
    if (!tt::try_vec_grow(cur, 1)) return false;
    cur.push_back({ d, d->start, d->end, d->end });
    auto merge_tier = [&](dyn_run *r) -> bool {
        if (!r) return true;
        std::vector<dyn_entry> live;
        if (!tt::try_vec_grow(live, r->count)) return false;
        for (size_t i = 0; i < r->count; i++) {
            if (r->items[i].d->deleted) {
                if (!tt::try_vec_grow(purged, purged.size() + 1)) return false;
                purged.push_back(r->items[i].d);
            } else {
                live.push_back(r->items[i]);
            }
        }
        if (live.empty()) return true;
        tmp.clear();
        size_t merged_n = 0;
        if (!tt::checked_add(cur.size(), live.size(), &merged_n) || !tt::try_vec_grow(tmp, merged_n)) return false;
        std::merge(cur.begin(), cur.end(), live.begin(), live.end(), std::back_inserter(tmp), dyn_entry_less);
        cur.swap(tmp);
        return true;
    };
    for (size_t k = 0; k < dst; k++) if (!merge_tier(dyn_tiers[k])) return false;
    if (dyn_tiers[dst] && !merge_tier(dyn_tiers[dst])) return false;
    dyn_run *nr = dyn_make_run(cur.data(), cur.size());
    if (!nr) return false;
    dyn_snap *ns = (dyn_snap *)malloc(sizeof(dyn_snap));
    if (!ns) { free(nr); return false; }
    bool idx_ok = false;
    if (d->growable) {
        idx_ok = dyn_growables.find(d) != dyn_growables.end() ||
                 tt::try_hash_insert_probe(dyn_growables);
    } else {
        auto bit = dyn_by_table.find(d->table);
        idx_ok = (bit != dyn_by_table.end())
            ? tt::try_vec_grow(bit->second, bit->second.size() + 1)
            : tt::try_hash_insert_probe(dyn_by_table, sizeof(dyn_table *));
    }
    if (!idx_ok) { free(ns); free(nr); return false; }
    for (size_t k = 0; k < dst; k++) {
        if (dyn_tiers[k]) { dyn_retire_push_locked(&dyn_tiers[k]->retire); dyn_tiers[k] = NULL; }
    }
    if (dyn_tiers[dst]) dyn_retire_push_locked(&dyn_tiers[dst]->retire);
    dyn_tiers[dst] = nr;
    for (dyn_table *pd : purged) dyn_retire_push_locked(&pd->retire);
    dyn_dead_count -= purged.size();
    dyn_live_count++;
    if (d->growable) dyn_growables.insert(d);
    else dyn_by_table[d->table].push_back(d);
    dyn_fill_snap_locked(ns);
    dyn_snap *old = __atomic_exchange_n(&dyn_cur, ns, __ATOMIC_SEQ_CST);
    if (old) dyn_retire_push_locked(&old->retire);
    *reclaim_out = dyn_reclaim_detach_locked();
    return true;
}
static dyn_retire *dyn_compact_locked(void)
{
    if (dyn_live_count == 0) {
        dyn_snap *old = __atomic_exchange_n(&dyn_cur, NULL, __ATOMIC_SEQ_CST);
        if (old) dyn_retire_push_locked(&old->retire);
        for (size_t k = 0; k < DYN_TIERS; k++) {
            dyn_run *r = dyn_tiers[k];
            if (!r) continue;
            for (size_t i = 0; i < r->count; i++) dyn_retire_push_locked(&r->items[i].d->retire);
            dyn_retire_push_locked(&r->retire);
            dyn_tiers[k] = NULL;
        }
        dyn_dead_count = 0;
        return dyn_reclaim_detach_locked();
    }
    std::vector<dyn_entry> live;
    std::vector<dyn_table *> purged;
    if (!tt::try_vec_grow(live, dyn_live_count)) return NULL;
    for (size_t k = 0; k < DYN_TIERS; k++) {
        dyn_run *r = dyn_tiers[k];
        if (!r) continue;
        for (size_t i = 0; i < r->count; i++) {
            if (r->items[i].d->deleted) {
                if (!tt::try_vec_grow(purged, purged.size() + 1)) return NULL;
                purged.push_back(r->items[i].d);
            } else {
                if (!tt::try_vec_grow(live, live.size() + 1)) return NULL;
                live.push_back(r->items[i]);
            }
        }
    }
    std::sort(live.begin(), live.end(), dyn_entry_less);
    dyn_run *nr = dyn_make_run(live.data(), live.size());
    if (!nr) return NULL;
    dyn_snap *ns = (dyn_snap *)malloc(sizeof(dyn_snap));
    if (!ns) { free(nr); return NULL; }
    for (size_t k = 0; k < DYN_TIERS; k++) {
        if (dyn_tiers[k]) { dyn_retire_push_locked(&dyn_tiers[k]->retire); dyn_tiers[k] = NULL; }
    }
    for (dyn_table *pd : purged) dyn_retire_push_locked(&pd->retire);
    dyn_dead_count = 0;
    size_t dst = 0;
    while (dst + 1 < DYN_TIERS && ((size_t)1 << dst) < live.size()) dst++;
    dyn_tiers[dst] = nr;
    dyn_fill_snap_locked(ns);
    dyn_snap *old = __atomic_exchange_n(&dyn_cur, ns, __ATOMIC_SEQ_CST);
    if (old) dyn_retire_push_locked(&old->retire);
    return dyn_reclaim_detach_locked();
}
static dyn_retire *dyn_delete_locked(dyn_table *d)
{
    __atomic_store_n(&d->deleted, 1u, __ATOMIC_SEQ_CST);
    dyn_live_count--;
    dyn_dead_count++;
    if (dyn_live_count == 0 || (dyn_dead_count >= 64 && dyn_dead_count >= dyn_live_count))
        return dyn_compact_locked();
    return dyn_reclaim_detach_locked();
}
/* Lock-free, async-signal-safe binary search over sorted runs with prefix_max_end pruning. */
template <class F>
static inline void dyn_for_each_match(const dyn_snap *s, DWORD64 pc, F &&fn)
{
    for (uint32_t ri = 0; s && ri < s->nruns; ri++) {
        const dyn_run *r = s->runs[ri];
        if (!r || !r->count || pc < r->min_start || pc >= r->max_end) continue;
        size_t lo = 0, hi = r->count;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (r->items[mid].start <= pc) lo = mid + 1;
            else hi = mid;
        }
        while (lo > 0) {
            --lo;
            const dyn_entry &e = r->items[lo];
            if (e.prefix_max_end <= pc) break;
            if (pc >= e.end) continue;
            dyn_table *d = e.d;
            if (__atomic_load_n(&d->deleted, __ATOMIC_ACQUIRE)) continue;
            if (!fn(d)) return;
        }
    }
}

static RUNTIME_FUNCTION *search_table(RUNTIME_FUNCTION *t, DWORD n, DWORD rva)
{
    DWORD lo = 0, hi = n;
    while (lo < hi) {
        DWORD mid = lo + (hi - lo) / 2;
        uint32_t beg = 0, end = 0;
        if (!tt_peek_u32(&t[mid].BeginAddress, &beg) || !tt_peek_u32(&t[mid].EndAddress, &end)) return NULL;
        if (rva < beg) hi = mid;
        else if (rva >= end) lo = mid + 1;
        else return &t[mid];
    }
    return NULL;
}

static RUNTIME_FUNCTION *search_dyn_table(const dyn_table *d, DWORD n, DWORD rva)
{
    if (!d->table || !n) return NULL;
    if (!d->unsorted) return search_table(d->table, n, rva);
    for (DWORD i = 0; i < n; i++) {
        uint32_t beg = 0, end = 0;
        if (!tt_peek_u32(&d->table[i].BeginAddress, &beg) || !tt_peek_u32(&d->table[i].EndAddress, &end)) return NULL;
        if (rva >= beg && rva < end) return &d->table[i];
    }
    return NULL;
}

static __thread volatile sig_atomic_t in_fatal_crash;

/* Read live PE DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] with fault-safe probing & bounds checks
 * (matching Windows RtlLookupFunctionTable for self-unpacking modules that rewrite .pdata in-place),
 * falling back to cached load-time m->pdata/m->npdata if the PE headers were wiped. Async-signal-safe. */
static inline bool module_pdata(const tt_module *m, RUNTIME_FUNCTION **out_tab, DWORD *out_count)
{
    if (!m || !m->base || m->size < 0x40) return false;
    /* Builtin images are immutable: skip 7x PE header tt_peek reads and use load-time m->pdata directly. */
    if (m->builtin) {
        if (m->pdata && m->npdata) { *out_tab = m->pdata; *out_count = m->npdata; return true; }
        return false;
    }
    uint16_t mz = 0, magic = 0;
    uint32_t lfanew = 0, sig = 0, nrva = 0;
    int64_t exc_dd = 0;
    if (tt_peek_u16(m->base, &mz) && mz == 0x5A4Du &&
        tt_peek_u32(m->base + 0x3C, &lfanew) &&
        lfanew <= m->size && m->size - lfanew >= 24u + 112u + 4u * 8u &&
        tt_peek_u32(m->base + lfanew, &sig) && sig == 0x00004550u &&
        tt_peek_u16(m->base + lfanew + 24u, &magic) && magic == 0x020Bu &&
        tt_peek_u32(m->base + lfanew + 24u + 108u, &nrva) && nrva > 3u &&
        tt_peek_i64(m->base + lfanew + 24u + 112u + 3u * 8u, &exc_dd)) {
        uint32_t exc_rva = (uint32_t)(uint64_t)exc_dd;
        uint32_t exc_sz = (uint32_t)((uint64_t)exc_dd >> 32);
        if (exc_rva && exc_sz >= sizeof(RUNTIME_FUNCTION) &&
            exc_rva <= m->size && exc_sz <= m->size - exc_rva) {
            *out_tab = (RUNTIME_FUNCTION *)(m->base + exc_rva);
            *out_count = exc_sz / (DWORD)sizeof(RUNTIME_FUNCTION);
            return true;
        }
    }
    if (m->pdata && m->npdata) {
        *out_tab = m->pdata;
        *out_count = m->npdata;
        return true;
    }
    return false;
}

extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp: a builtin's lazy sections, built on first access */

struct known_mod_cache { uintptr_t lo, hi; unsigned seq; };
static __thread known_mod_cache known_mod_hit;

/* Lightweight module/dyn-table range check matching lookup_entry(..., allow_cb=false)'s exact
 * `known_code` semantics without probing PE headers or binary-searching .pdata. Async-signal-safe. */
static inline bool is_known_code_signal(DWORD64 pc, bool allow_cache_update)
{
    uintptr_t p = (uintptr_t)pc;
    unsigned cur_seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
    unsigned cached_seq = __atomic_load_n(&known_mod_hit.seq, __ATOMIC_RELAXED);
    if (__builtin_expect(!(cur_seq & 1u) && cur_seq == cached_seq &&
                         __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL, 1)) {
        __atomic_signal_fence(__ATOMIC_ACQUIRE);
        uintptr_t lo = __atomic_load_n(&known_mod_hit.lo, __ATOMIC_RELAXED);
        uintptr_t hi = __atomic_load_n(&known_mod_hit.hi, __ATOMIC_RELAXED);
        if (__builtin_expect(hi > lo && p >= lo && p < hi, 1))
            return true;
    }

    bool mod_known = false;
    uintptr_t mod_lo = 0, mod_hi = 0;
    unsigned cache_seq = 1u;   /* odd = do not cache */
    {
        tt::ModListSignalRead rd;
        unsigned s0 = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        tt_module *m = tt::find_module_by_addr_locked((const void *)p);
        if (m && !m->builtin) {
            mod_known = true;
            mod_lo = (uintptr_t)m->base;
            mod_hi = mod_lo + m->size;
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            unsigned s1 = __atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED);
            if (!(s0 & 1u) && s0 == s1 && __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL)
                cache_seq = s0;
        }
    }
    if (mod_known) {
        if (allow_cache_update && !(cache_seq & 1u)) {
            __atomic_store_n(&known_mod_hit.seq, 1u, __ATOMIC_RELAXED);
            __atomic_signal_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&known_mod_hit.lo, mod_lo, __ATOMIC_RELAXED);
            __atomic_store_n(&known_mod_hit.hi, mod_hi, __ATOMIC_RELAXED);
            __atomic_signal_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&known_mod_hit.seq, cache_seq, __ATOMIC_RELAXED);
        }
        return true;
    }
    if (!in_fatal_crash && __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE)) {
        bool dyn_known = false;
        {
            DynReadGuard drg;
            dyn_snap *s = __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE);
            dyn_for_each_match(s, pc, [&](dyn_table *) -> bool {
                dyn_known = true;
                return false;
            });
        }
        if (dyn_known) return true;
    }
    return false;
}

/* Lock-free open-addressed set of builtin .pdata tables known to be materialized so walks skip tt_lazy_export_dir
 * without 16-slot direct-mapped thrashing when 50+ builtins are loaded. Builtin images are never unmapped. */
static constexpr size_t BUILT_PDATA_CAP = 512;
static uintptr_t built_pdata[BUILT_PDATA_CAP];
static inline size_t built_pdata_hash(uintptr_t p)
{
    uint64_t h = ((uint64_t)p >> 12) * 0x9e3779b97f4a7c15ull;
    return (size_t)(h >> 55) & (BUILT_PDATA_CAP - 1);
}
static inline bool built_pdata_known(const void *tab)
{
    uintptr_t v = (uintptr_t)tab;
    size_t h = built_pdata_hash(v);
    for (size_t i = 0; i < BUILT_PDATA_CAP; i++) {
        uintptr_t cur = __atomic_load_n(&built_pdata[(h + i) & (BUILT_PDATA_CAP - 1)], __ATOMIC_ACQUIRE);
        if (cur == v) return true;
        if (!cur) return false;
    }
    return false;
}
static inline void built_pdata_mark(const void *tab)
{
    uintptr_t v = (uintptr_t)tab;
    size_t h = built_pdata_hash(v);
    for (size_t i = 0; i < BUILT_PDATA_CAP; i++) {
        uintptr_t *slot = &built_pdata[(h + i) & (BUILT_PDATA_CAP - 1)];
        uintptr_t cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
        if (cur == v) return;
        if (!cur && __atomic_compare_exchange_n(slot, &cur, v, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) return;
        if (cur == v) return;
    }
}

/* the entry for pc in a module's table, through those that only point to another one */
static inline RUNTIME_FUNCTION *module_entry(RUNTIME_FUNCTION *tab, DWORD ntab, DWORD64 mod_base, size_t size, DWORD64 pc)
{
    RUNTIME_FUNCTION *f = search_table(tab, ntab, (DWORD)(pc - mod_base));
    for (int hops = 0; f && hops < 32; hops++) {
        uint32_t uw = 0;
        if (!tt_peek_u32(&f->UnwindData, &uw)) { f = NULL; break; }
        if (!(uw & 1u)) break;
        DWORD rva = uw & ~1u;
        if (rva > size || size - rva < sizeof(RUNTIME_FUNCTION)) { f = NULL; break; }
        f = (RUNTIME_FUNCTION *)(mod_base + rva);
    }
    if (f) {
        uint32_t uw = 0;
        if (!tt_peek_u32(&f->UnwindData, &uw) || (uw & 1u)) f = NULL;
    }
    return f;
}

/* in: the module a stack walk is in, whose table the walk looks for once */
static RUNTIME_FUNCTION *lookup_entry(DWORD64 pc, DWORD64 *base, bool *known_code, bool allow_cb = true, tt_walk_module *in = nullptr)
{
    *known_code = false;
    DWORD64 mod_base = 0;
    bool mod_known = false;
    RUNTIME_FUNCTION *builtin_tab = NULL;
    DWORD builtin_len = 0;
    unsigned walk_seq = 1u;
    auto probe = [&](tt_module *m) -> RUNTIME_FUNCTION * {
        if (!m) return NULL;
        mod_known = !m->builtin;
        mod_base = (DWORD64)m->base;
        if (!allow_cb && m->builtin) return NULL;   /* never touch unmaterialized builtin .pdata inside signal handlers */
        RUNTIME_FUNCTION *tab = NULL;
        DWORD ntab = 0;
        if (!module_pdata(m, &tab, &ntab)) return NULL;
        if (m->builtin && !builtin_tab && !built_pdata_known(tab)) {
            builtin_tab = tab;
            builtin_len = ntab * (DWORD)sizeof(RUNTIME_FUNCTION);
            return NULL;   /* materialize outside ModListRead before searching */
        }
        if (in && !(walk_seq & 1u) && __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE) == walk_seq &&
            __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL) {
            in->base = mod_base;
            in->size = m->size;
            in->seq = walk_seq;
            in->builtin = m->builtin;
            in->pdata = tab;
            in->npdata = ntab;
        }
        return module_entry(tab, ntab, mod_base, m->size, pc);
    };
    RUNTIME_FUNCTION *fe;
    if (in && in->pdata && in->holds(pc)) {
        mod_known = !in->builtin;
        mod_base = in->base;
        fe = module_entry((RUNTIME_FUNCTION *)in->pdata, in->npdata, mod_base, in->size, pc);
    } else {
        if (in) {
            if (!in->holds(pc)) *in = {};
            walk_seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        }
        fe = allow_cb ? tt::with_module_by_addr((void *)pc, probe)
                      : tt::with_module_by_addr_signal((void *)pc, probe);
    }
    if (allow_cb && builtin_tab) {
        tt_lazy_export_dir(builtin_tab, builtin_len);
        built_pdata_mark(builtin_tab);
        if (in) walk_seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        fe = tt::with_module_by_addr((void *)pc, probe);
    }
    if (mod_known) *known_code = true;
    if (mod_base) *base = mod_base;
    if (!fe && !in_fatal_crash && __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE)) {   /* lock-free RCU snapshot: safe inside signal handlers */
        struct dyn_cb_hit { RUNTIME_FUNCTION *(WINAPI *cb)(DWORD64, void *); void *ctx; DWORD64 base; } cbs[16];
        size_t ncbs = 0;
        {
            DynReadGuard drg;
            dyn_snap *s = __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE);
            dyn_for_each_match(s, pc, [&](dyn_table *d) -> bool {
                *known_code = true;
                if (d->callback) {
                    if (ncbs < 16) cbs[ncbs++] = { d->callback, d->ctx, d->base };
                } else if (pc - d->base <= 0xFFFFFFFFULL) {
                    fe = search_dyn_table(d, __atomic_load_n(&d->count, __ATOMIC_ACQUIRE), (DWORD)(pc - d->base));
                    if (fe) { *base = d->base; return false; }
                }
                return true;
            });
        }
        if (!fe && allow_cb) {
            for (size_t i = 0; i < ncbs; i++) {
                if (!tt_code_callable((const void *)cbs[i].cb)) continue;
                { tt::AppCall app; fe = cbs[i].cb(pc, cbs[i].ctx); }   /* guest JIT callback: never in signal context or under dyn_lock */
                if (fe) { *base = cbs[i].base; break; }
            }
        }
        for (int hops = 0; fe && hops < 32; hops++) {
            uint32_t uw = 0;
            if (!tt_peek_u32(&fe->UnwindData, &uw)) { fe = NULL; break; }
            if (!(uw & 1u)) break;
            fe = (RUNTIME_FUNCTION *)(*base + (uw & ~1u));
        }
        if (fe) {
            uint32_t uw = 0;
            if (!tt_peek_u32(&fe->UnwindData, &uw) || (uw & 1u)) fe = NULL;
        }
    }
    return fe;
}

static WINAPI __attribute__((noinline, cold)) void seh_nosuspend_leave_slow_ms(void)
{
    tt_nosuspend_leave_slow();
}
struct ModListReadMs {
    unsigned e;
    __attribute__((always_inline)) ModListReadMs() { tt_nosuspend_enter(); e = tt_modlist_read_begin(); }
    __attribute__((always_inline)) ~ModListReadMs() {
        tt_modlist_read_end(e);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(--tt_nosuspend == 0, 1)) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0)) seh_nosuspend_leave_slow_ms();
        }
    }
    ModListReadMs(const ModListReadMs &) = delete;
    ModListReadMs &operator=(const ModListReadMs &) = delete;
};
static WINAPI __attribute__((noinline, cold)) void seh_materialize_pdata_ms(RUNTIME_FUNCTION *tab, ULONG len)
{
    tt_lazy_export_dir(tab, len);
    built_pdata_mark(tab);
}
static WINAPI __attribute__((noinline, cold)) RUNTIME_FUNCTION *seh_lookup_dyn_table_ms(DWORD64 pc, DWORD64 *base, ULONG *len, bool *hit_growable)
{
    RUNTIME_FUNCTION *tab = NULL;
    DWORD64 tab_base = 0;
    ULONG tab_len = 0;
    {
        DynReadGuard drg;
        dyn_snap *s = __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE);
        dyn_for_each_match(s, pc, [&](dyn_table *d) -> bool {
            if (d->growable) { *hit_growable = true; return true; }
            if (d->callback || !d->table) return true;
            DWORD cnt = __atomic_load_n(&d->count, __ATOMIC_ACQUIRE);
            if (!cnt) return true;
            if (pc - d->base <= 0xFFFFFFFFULL && search_dyn_table(d, cnt, (DWORD)(pc - d->base))) {
                tab = d->table;
                tab_base = d->base;
                tab_len = cnt * (ULONG)sizeof(RUNTIME_FUNCTION);
                return false;
            }
            if (!tab) {
                tab = d->table;
                tab_base = d->base;
                tab_len = cnt * (ULONG)sizeof(RUNTIME_FUNCTION);
            }
            return true;
        });
    }
    if (tab) {
        if (base) *base = tab_base;
        if (len) *len = tab_len;
    }
    return tab;
}

static WINAPI __attribute__((no_stack_protector)) RUNTIME_FUNCTION *tt_RtlLookupFunctionTable(DWORD64 pc, DWORD64 *base, ULONG *len)
{
    if (len) *len = 0;
    RUNTIME_FUNCTION *mod_tab = NULL;
    DWORD64 mod_base = 0;
    ULONG mod_len = 0;
    bool mod_builtin = false;
    bool hit = false;
    {
        ModListReadMs rd;
        if (tt_module *m = tt::find_module_by_addr_locked((void *)pc)) {
            mod_base = (DWORD64)m->base;
            mod_builtin = m->builtin;
            RUNTIME_FUNCTION *tab = NULL;
            DWORD ntab = 0;
            if (module_pdata(m, &tab, &ntab)) {
                mod_len = ntab * (ULONG)sizeof(RUNTIME_FUNCTION);
                mod_tab = tab;
                hit = true;
            }
        }
    }
    if (mod_base && base) *base = mod_base;
    if (__builtin_expect(hit, 1)) {
        if (__builtin_expect(mod_builtin && !built_pdata_known(mod_tab), 0))
            seh_materialize_pdata_ms(mod_tab, mod_len);
        if (len) *len = mod_len;
        return mod_tab;
    }
    bool hit_growable = false;
    if (!in_fatal_crash && __atomic_load_n(&dyn_cur, __ATOMIC_ACQUIRE)) {
        if (RUNTIME_FUNCTION *tab = seh_lookup_dyn_table_ms(pc, base, len, &hit_growable))
            return tab;
    }
    if (!mod_base && !hit_growable && base) *base = 0;
    return NULL;
}

struct UNWIND_HISTORY_TABLE_ENTRY_ {
    DWORD64 ImageBase;
    RUNTIME_FUNCTION *FunctionEntry;
};
struct UNWIND_HISTORY_TABLE_ {
    DWORD Count;
    BYTE LocalHint;
    BYTE GlobalHint;
    BYTE Search;
    BYTE Once;
    DWORD64 LowAddress;
    DWORD64 HighAddress;
    UNWIND_HISTORY_TABLE_ENTRY_ Entry[12];
};
static_assert(offsetof(UNWIND_HISTORY_TABLE_, Entry) == 24 && sizeof(UNWIND_HISTORY_TABLE_) == 216, "UNWIND_HISTORY_TABLE ABI");

static WINAPI __attribute__((noinline)) RUNTIME_FUNCTION *lookup_entry_ms(DWORD64 pc, DWORD64 *base, bool *known_code, bool allow_cb = true)
{
    return lookup_entry(pc, base, known_code, allow_cb);
}
static WINAPI __attribute__((no_stack_protector)) RUNTIME_FUNCTION *tt_RtlLookupFunctionEntry(DWORD64 pc, DWORD64 *base, void *hist)
{
    NTSTATUS pst = 0;
    UNWIND_HISTORY_TABLE_ *ht = (UNWIND_HISTORY_TABLE_ *)hist;
    if (ht && tt_probe_read_range(ht, sizeof *ht, &pst)) {
        DWORD cnt = ht->Count;
        if (cnt > 12) cnt = 12;
        /* Win11: UNWIND_HISTORY_TABLE_NONE (0) is recording-only; LOCAL (2) searches Entry[] with LocalHint
         * (also accept 1 for callers using the legacy local-search value). */
        if ((ht->Search == 2 /* UNWIND_HISTORY_TABLE_LOCAL */ || ht->Search == 1) && cnt && pc >= ht->LowAddress && pc < ht->HighAddress) {
            auto try_slot = [&](DWORD idx) -> RUNTIME_FUNCTION * {
                RUNTIME_FUNCTION *e = ht->Entry[idx].FunctionEntry;
                DWORD64 eb = ht->Entry[idx].ImageBase;
                uint32_t beg = 0, end = 0;
                if (e && eb && pc >= eb && tt_peek_u32(&e->BeginAddress, &beg) && tt_peek_u32(&e->EndAddress, &end)) {
                    DWORD64 rva = pc - eb;
                    if (rva >= beg && rva < end) {
                        if (base) *base = eb;
                        return e;
                    }
                }
                return NULL;
            };
            DWORD hint = ht->LocalHint;
            if (hint < cnt) {
                if (RUNTIME_FUNCTION *e = try_slot(hint)) return e;
            }
            for (DWORD i = 0; i < cnt; i++) {
                if (i == hint) continue;
                if (RUNTIME_FUNCTION *e = try_slot(i)) {
                    if (tt_probe_write_range(&ht->LocalHint, sizeof ht->LocalHint, &pst))
                        ht->LocalHint = (BYTE)i;
                    return e;
                }
            }
        }
    } else {
        ht = nullptr;
    }
    bool k = false;
    DWORD64 b = 0;
    RUNTIME_FUNCTION *fe = lookup_entry_ms(pc, &b, &k);
    if (base && (fe || b)) *base = b;
    if (fe && b && ht && tt_probe_write_range(ht, sizeof *ht, &pst)) {
        DWORD cnt = ht->Count;
        bool dup = false;
        for (DWORD i = 0; i < cnt && i < 12; i++) {
            if (ht->Entry[i].ImageBase == b && ht->Entry[i].FunctionEntry == fe) { dup = true; break; }
        }
        if (!dup && cnt < 12) {
            uint32_t beg = 0, end = 0;
            if (tt_peek_u32(&fe->BeginAddress, &beg) && tt_peek_u32(&fe->EndAddress, &end)) {
                DWORD64 lo = b + beg, hi = b + end;
                ht->Entry[cnt].ImageBase = b;
                ht->Entry[cnt].FunctionEntry = fe;
                if (cnt == 0) {
                    ht->LowAddress = lo;
                    ht->HighAddress = hi;
                } else {
                    if (lo < ht->LowAddress) ht->LowAddress = lo;
                    if (hi > ht->HighAddress) ht->HighAddress = hi;
                }
                ht->Count = cnt + 1;
            }
        }
    }
    return fe;
}

static WINAPI BOOLEAN tt_RtlAddFunctionTable(RUNTIME_FUNCTION *t, DWORD n, DWORD64 base)
{
    if (!t && n) return FALSE;
    dyn_table *d = ((dyn_table*)calloc(1, sizeof *d));
    if (!d) return FALSE;
    d->table = t; d->count = n; d->base = base;
    DWORD min_begin = 0, max_end = 0;
    DWORD prev_begin = 0, prev_end = 0;
    bool has_range = false, unsorted = false;
    for (DWORD i = 0; i < n; i++) {
        uint32_t beg = 0, end = 0;
        if (!tt_peek_u32(&t[i].BeginAddress, &beg) || !tt_peek_u32(&t[i].EndAddress, &end)) {
            free(d);
            return FALSE;
        }
        if (i > 0 && (beg < prev_begin || beg < prev_end))
            unsorted = true;
        prev_begin = beg; prev_end = end;
        if (end <= beg) {
            unsorted = true;
            continue;
        }
        if (!has_range) {
            min_begin = beg;
            max_end = end;
            has_range = true;
        } else {
            if (beg < min_begin) min_begin = beg;
            if (end > max_end) max_end = end;
        }
    }
    d->start = has_range ? base + min_begin : base;
    d->end = has_range ? base + max_end : base;
    d->unsorted = unsorted;
    dyn_retire *reclaim = NULL;
    pthread_mutex_lock(&dyn_lock);
    bool ok = dyn_add_locked(d, &reclaim);
    pthread_mutex_unlock(&dyn_lock);
    dyn_free_retired(reclaim);
    if (!ok) { free(d); return FALSE; }
    return TRUE;
}
static WINAPI BOOLEAN tt_RtlInstallFunctionTableCallback(DWORD64 id, DWORD64 base, DWORD len, void *cb, void *ctx, LPCWSTR dll)
{
    (void)dll;
    if ((id & 3) != 3 || !len || base + len < base || !cb || !tt_code_callable(cb)) return FALSE;   /* both low bits must be set (they tell callback ids from tables) */
    dyn_table *d = ((dyn_table*)calloc(1, sizeof *d));
    if (!d) return FALSE;
    d->table = (RUNTIME_FUNCTION *)id; d->base = base; d->start = base; d->end = base + len; d->callback = ((RUNTIME_FUNCTION* (WINAPI *)(DWORD64, void*))cb); d->ctx = ctx;
    dyn_retire *reclaim = NULL;
    pthread_mutex_lock(&dyn_lock);
    bool ok = dyn_add_locked(d, &reclaim);
    pthread_mutex_unlock(&dyn_lock);
    dyn_free_retired(reclaim);
    if (!ok) { free(d); return FALSE; }
    return TRUE;
}
static WINAPI BOOLEAN tt_RtlDeleteFunctionTable(RUNTIME_FUNCTION *t)
{
    dyn_retire *reclaim = NULL;
    pthread_mutex_lock(&dyn_lock);
    auto it = dyn_by_table.find(t);
    bool ok = false;
    if (it != dyn_by_table.end() && !it->second.empty()) {
        dyn_table *found = it->second.back();
        it->second.pop_back();
        if (it->second.empty()) dyn_by_table.erase(it);
        reclaim = dyn_delete_locked(found);
        ok = true;
    }
    pthread_mutex_unlock(&dyn_lock);
    dyn_free_retired(reclaim);
    return ok ? TRUE : FALSE;
}
static WINAPI DWORD tt_RtlAddGrowableFunctionTable(void **h, RUNTIME_FUNCTION *t, DWORD n, DWORD max, ULONG_PTR start, ULONG_PTR end)
{
    if (!h || !tt_mem_writable(h, sizeof *h) || n > max || (!t && max) || start >= end) return 0xC000000Du;   /* STATUS_INVALID_PARAMETER */
    dyn_table *d = ((dyn_table*)calloc(1, sizeof *d));
    if (!d) return 0xC0000017u;   /* STATUS_NO_MEMORY */
    d->table = t; d->count = n; d->max = max; d->base = start; d->start = start; d->end = end; d->growable = true;
    dyn_retire *reclaim = NULL;
    pthread_mutex_lock(&dyn_lock);
    bool ok = dyn_add_locked(d, &reclaim);
    pthread_mutex_unlock(&dyn_lock);
    dyn_free_retired(reclaim);
    if (!ok) { free(d); return 0xC0000017u; }
    void *hp = d;
    if (!tt_poke_copy(h, &hp, sizeof hp)) {
        reclaim = NULL;
        pthread_mutex_lock(&dyn_lock);
        auto it = dyn_growables.find(d);
        if (it != dyn_growables.end()) {
            dyn_growables.erase(it);
            reclaim = dyn_delete_locked(d);
        }
        pthread_mutex_unlock(&dyn_lock);
        dyn_free_retired(reclaim);
        return 0xC0000005u;   /* STATUS_ACCESS_VIOLATION */
    }
    return 0;
}
static WINAPI void tt_RtlGrowFunctionTable(void *h, DWORD n)
{
    if (!h) return;
    pthread_mutex_lock(&dyn_lock);
    auto it = dyn_growables.find((dyn_table *)h);
    if (it != dyn_growables.end()) {
        dyn_table *d = *it;
        if (n <= d->max) __atomic_store_n(&d->count, n, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&dyn_lock);
}
static WINAPI void tt_RtlDeleteGrowableFunctionTable(void *h)
{
    if (!h) return;
    dyn_retire *reclaim = NULL;
    pthread_mutex_lock(&dyn_lock);
    auto it = dyn_growables.find((dyn_table *)h);
    if (it != dyn_growables.end()) {
        dyn_table *found = *it;
        dyn_growables.erase(it);
        reclaim = dyn_delete_locked(found);
    }
    pthread_mutex_unlock(&dyn_lock);
    dyn_free_retired(reclaim);
}

/* ------------------------------------------------------------------ virtual unwind */

typedef union { struct { BYTE CodeOffset; BYTE UnwindOp : 4; BYTE OpInfo : 4; }; USHORT FrameOffset; } UNWIND_CODE;
typedef struct { BYTE Version : 3; BYTE Flags : 5; BYTE SizeOfProlog; BYTE CountOfCodes; BYTE FrameRegister : 4; BYTE FrameOffset : 4; UNWIND_CODE codes[]; } UNWIND_INFO;

static inline bool peek_u64(const void *a, DWORD64 *out)
{
    int64_t v = 0;
    if (!tt_peek_i64(a, &v)) return false;
    *out = (DWORD64)v;
    return true;
}
extern "C" uintptr_t tt_stack_overflow_magic(void), tt_real_return(uintptr_t ret, uintptr_t slot);   /* kernel32_vm.cpp */
extern "C" __attribute__((visibility("hidden"))) uintptr_t tt_so_magic;
extern "C" __attribute__((visibility("hidden"))) char tt_pe_ret_tramp[];
extern "C" uintptr_t tt_pe_real_return(uintptr_t slot);   /* process_suspend.cpp: a SetThreadContext pending at slot */
static WINAPI __attribute__((noinline, cold)) uintptr_t real_return_so_ms(uintptr_t ret, uintptr_t slot) { return tt_real_return(ret, slot); }
static WINAPI __attribute__((noinline, cold)) uintptr_t real_return_pe_ms(uintptr_t slot) { return tt_pe_real_return(slot); }
static inline __attribute__((always_inline)) uintptr_t real_return(uintptr_t ret, uintptr_t slot)   /* the same, for walks */
{
    if (__builtin_expect(ret == __atomic_load_n(&tt_so_magic, __ATOMIC_RELAXED), 0)) ret = real_return_so_ms(ret, slot);
    return __builtin_expect(ret == (uintptr_t)tt_pe_ret_tramp, 0) ? real_return_pe_ms(slot) : ret;
}
static inline __attribute__((always_inline)) bool peek_ret(DWORD64 slot, DWORD64 *ret)   /* a return address */
{
    if (!peek_u64((const void *)slot, ret)) return false;
    *ret = real_return(*ret, slot);
    return true;
}
static inline bool peek_rf(const RUNTIME_FUNCTION *p, RUNTIME_FUNCTION *out)
{
    return p && tt_peek_u32(&p->BeginAddress, &out->BeginAddress) &&
                tt_peek_u32(&p->EndAddress, &out->EndAddress) &&
                tt_peek_u32(&p->UnwindData, &out->UnwindData);
}

static DWORD64 *int_reg(CONTEXT *c, int r) { return &c->Rax + r; }   /* Rax..R15 are consecutive in register-number order */
/* KNONVOLATILE_CONTEXT_POINTERS: where each restored register was saved (CoreCLR's stack walker
 * uses them to restore a parent frame's registers when it resumes after a catch) */
struct ctx_ptrs { M128A *FloatingContext[16]; DWORD64 *IntegerContext[16]; };
static bool restore_int(CONTEXT *c, ctx_ptrs *p, int r, DWORD64 *at)
{
    DWORD64 v = 0;
    if (!peek_u64(at, &v)) return false;
    *int_reg(c, r) = v;
    if (p) p->IntegerContext[r] = at;
    return true;
}
static WINAPI __attribute__((no_stack_protector)) bool restore_xmm(CONTEXT *c, ctx_ptrs *p, int r, void *at)
{
    DWORD64 tmp[2] = { 0, 0 };
    if (!peek_u64(at, &tmp[0]) || !peek_u64((const uint8_t *)at + 8, &tmp[1])) return false;
    memcpy(&c->FltSave.XmmRegisters[r], tmp, 16);
    if (p) p->FloatingContext[r] = (M128A *)at;
    return true;
}

static int opcode_slots(UNWIND_CODE c)
{
    switch (c.UnwindOp) {
    case 1: return c.OpInfo ? 3 : 2;   /* ALLOC_LARGE */
    case 4: case 8: return 2;          /* SAVE_NONVOL, SAVE_XMM128 */
    case 5: case 9: return 3;          /* _FAR variants */
    case 6: return 2;                  /* EPILOG (v2) */
    default: return 1;
    }
}

/* from a part of a function that the compiler split to the function's own entry; a broken chain ends somewhere */
static WINAPI __attribute__((no_stack_protector)) void primary_entry(DWORD64 base, RUNTIME_FUNCTION *f)
{
    for (int hops = 0; hops < 64; hops++) {
        const uint8_t *next = (const uint8_t *)(base + (f->UnwindData & ~1u));
        if (!(f->UnwindData & 1u)) {
            uint8_t flags = 0, ncodes = 0;
            if (!tt_peek_u8(next, &flags) || !((flags >> 3) & UNW_FLAG_CHAININFO) || !tt_peek_u8(next + 2, &ncodes)) return;
            next += 4 + ((ncodes + 1u) & ~1u) * 2;
        }
        RUNTIME_FUNCTION to = {};
        if (!peek_rf((const RUNTIME_FUNCTION *)next, &to)) return;
        *f = to;
    }
}

/* Epilogs (x64 ABI): "add rsp, imm" or "lea rsp, [reg+disp]" (REX.W), then pops, then ret or a
 * jmp (tail call). A pc inside one is unwound by executing the rest of it. recursive: a jmp to fe's start is a tail call too.
 * Every guest code read uses tt_peek_* so PAGE_NOACCESS / on-demand decrypted code pages never fault in host code. */
static WINAPI __attribute__((no_stack_protector)) bool in_epilog(const uint8_t *pc, DWORD64 base, const RUNTIME_FUNCTION &fe, bool recursive)
{
    uint8_t b0 = 0, b1 = 0, b2 = 0;
    if (!tt_peek_u8(pc, &b0)) return false;
    if ((b0 & 0xF8) == 0x48) {
        if (!tt_peek_u8(pc + 1, &b1)) return false;
        if ((b1 == 0x81 || b1 == 0x83) && b0 == 0x48) {
            if (!tt_peek_u8(pc + 2, &b2)) return false;
            if (b2 == 0xC4) pc += (b1 == 0x81) ? 7 : 4;                         /* add rsp, imm32 / imm8 */
        } else if (b1 == 0x8D) {                                                /* lea rsp, [reg+disp] */
            if (!tt_peek_u8(pc + 2, &b2)) return false;
            if ((b0 & 0x06) || ((b2 >> 3) & 7) != 4) return false;
            BYTE mod = b2 >> 6, rm = b2 & 7;
            if (mod == 3) return false;
            size_t step = 3;
            if (rm == 4) {                                                      /* SIB: [rsp/r12 + disp] */
                uint8_t sib = 0;
                if (!tt_peek_u8(pc + 3, &sib)) return false;
                if (((sib >> 3) & 7) != 4) return false;                        /* no index register in epilog lea */
                if (mod == 0 && (sib & 7) == 5) return false;                   /* [disp32] without base */
                step = 4;
            } else if (mod == 0 && rm == 5) {
                return false;                                                   /* [rip+disp32] */
            }
            if (mod == 1) step += 1;
            else if (mod == 2) step += 4;
            pc += step;
        }
    }
    for (int guard = 0; guard < 64; guard++) {
        uint8_t op = 0, rex = 0;
        if (!tt_peek_u8(pc, &op)) return false;
        if ((op & 0xF0) == 0x40) {                                              /* REX */
            rex = op & 0x0F;
            pc++;
            if (!tt_peek_u8(pc, &op)) return false;
        }
        switch (op) {
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: pc++; continue;   /* pop */
        case 0xC2: case 0xC3: return true;                                      /* ret */
        case 0xF3: {
            uint8_t nxt = 0;
            return tt_peek_u8(pc + 1, &nxt) && nxt == 0xC3;                     /* rep ret */
        }
        case 0xE9: case 0xEB: {                                                 /* jmp: tail call only if outside this function */
            const uint8_t *t;
            if (op == 0xE9) {
                uint32_t rel = 0;
                if (!tt_peek_u32(pc + 1, &rel)) return false;
                t = pc + 5 + (int32_t)rel;
            } else {
                uint8_t rel8 = 0;
                if (!tt_peek_u8(pc + 1, &rel8)) return false;
                t = pc + 2 + (int8_t)rel8;
            }
            DWORD64 rva = (DWORD64)t - base;
            if (rva >= fe.BeginAddress && rva < fe.EndAddress) return recursive && rva == fe.BeginAddress;
            DWORD64 tbase = 0; bool tk = false;
            RUNTIME_FUNCTION own = fe, to = {};
            if (!peek_rf(lookup_entry_ms((DWORD64)t, &tbase, &tk, false), &to) || tbase != base) return true;   /* a tail call ends the epilog */
            /* another part of this function is no tail call, also right behind a call (EXC2-1); its start is one */
            primary_entry(base, &own);
            primary_entry(base, &to);
            return to.BeginAddress != own.BeginAddress || rva == own.BeginAddress;
        }
        case 0xFF: {                                                            /* jmp [rip+disp32] (no REX or REX.W), or REX.W jmp r/m64 (Win11 26100 unwind.c) */
            uint8_t modrm = 0;
            if (!tt_peek_u8(pc + 1, &modrm)) return false;
            return rex == 8 ? ((modrm >> 3) & 7) == 4 : (rex == 0 && modrm == 0x25);
        }
        default: return false;
        }
    }
    return false;
}
static WINAPI __attribute__((no_stack_protector)) bool run_epilog(const uint8_t *pc, CONTEXT *ctx, ctx_ptrs *ptrs, DWORD64 *epilog_frame)
{
    for (int guard = 0; guard < 64; guard++) {
        BYTE rex = 0;
        uint8_t op = 0;
        if (!tt_peek_u8(pc, &op)) return false;
        if ((op & 0xF0) == 0x40) {
            rex = op & 0x0F;
            pc++;
            if (!tt_peek_u8(pc, &op)) return false;
        }
        switch (op) {
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            if (!restore_int(ctx, ptrs, (op - 0x58) + (rex & 1) * 8, (DWORD64 *)ctx->Rsp)) return false;
            ctx->Rsp += 8; pc++; continue;
        case 0x81: {
            uint32_t imm = 0;
            if (!tt_peek_u32(pc + 2, &imm)) return false;
            ctx->Rsp += (int32_t)imm; pc += 6; continue;
        }
        case 0x83: {
            uint8_t imm = 0;
            if (!tt_peek_u8(pc + 2, &imm)) return false;
            ctx->Rsp += (int8_t)imm; pc += 3; continue;
        }
        case 0x8D: {
            uint8_t modrm = 0;
            if (!tt_peek_u8(pc + 1, &modrm)) return false;
            BYTE mod = modrm >> 6, rm = modrm & 7;
            int reg = rm + (rex & 1) * 8;
            size_t disp_off = 2;
            if (rm == 4) {
                uint8_t sib = 0;
                if (!tt_peek_u8(pc + 2, &sib)) return false;
                reg = (sib & 7) + (rex & 1) * 8;
                disp_off = 3;
            }
            if (mod == 0) {
                ctx->Rsp = *int_reg(ctx, reg);
                pc += disp_off;
            } else if (mod == 1) {
                uint8_t disp8 = 0;
                if (!tt_peek_u8(pc + disp_off, &disp8)) return false;
                ctx->Rsp = *int_reg(ctx, reg) + (int8_t)disp8;
                pc += disp_off + 1;
            } else {
                uint32_t disp32 = 0;
                if (!tt_peek_u32(pc + disp_off, &disp32)) return false;
                ctx->Rsp = *int_reg(ctx, reg) + (int32_t)disp32;
                pc += disp_off + 4;
            }
            continue;
        }
        case 0xC2: {
            DWORD64 rip = 0;
            uint16_t imm16 = 0;
            if (!peek_ret(ctx->Rsp, &rip) || !tt_peek_u16(pc + 1, &imm16)) return false;
            if (epilog_frame) *epilog_frame = ctx->Rsp;
            ctx->Rip = rip; ctx->Rsp += 8 + imm16; return true;
        }
        case 0xC3: case 0xF3: case 0xFF: case 0xE9: case 0xEB: {                /* a tail call: our frame is gone, unwind like ret */
            DWORD64 rip = 0;
            if (!peek_ret(ctx->Rsp, &rip)) return false;
            if (epilog_frame) *epilog_frame = ctx->Rsp;
            ctx->Rip = rip; ctx->Rsp += 8; return true;
        }
        default: return false;
        }
    }
    return false;
}

static WINAPI __attribute__((noinline, cold)) void log_bad_unwind_ver_ms(uint8_t version, DWORD64 pc)
{
    tt_log("unwind: bad UNWIND_INFO version %d at pc %#llx\n", version, (unsigned long long)pc);
}
static WINAPI __attribute__((noinline, cold)) void log_unknown_unwind_op_ms(int op)
{
    tt_log("unwind: unknown opcode %d\n", op);
}
static WINAPI __attribute__((no_stack_protector)) PEXCEPTION_ROUTINE virtual_unwind(DWORD type, DWORD64 base, DWORD64 pc, RUNTIME_FUNCTION *fe, CONTEXT *ctx, void **data, DWORD64 *frame_ret, ctx_ptrs *ptrs = NULL, bool *out_mach_frame = NULL, bool *out_ok = NULL)
{
    if (out_ok) *out_ok = false;
    if (out_mach_frame) *out_mach_frame = false;
    if (!ctx) { if (frame_ret) *frame_ret = 0; return NULL; }
    DWORD64 frame = ctx->Rsp;
    if (frame_ret) *frame_ret = frame;
    RUNTIME_FUNCTION cur_fe = {};
    if (!peek_rf(fe, &cur_fe)) return NULL;
    bool mach_frame = false, chained = false;
    const uint8_t *info_ptr = NULL;
    uint8_t flags = 0, prolog = 0, ncodes = 0;
    for (int chain = 0; ; chain++) {
        if (chain >= 64) return NULL;   /* cap cyclic UNW_FLAG_CHAININFO chains */
        for (int hops = 0; (cur_fe.UnwindData & 1u) && hops < 32; hops++) {
            const RUNTIME_FUNCTION *ind = (const RUNTIME_FUNCTION *)(base + (cur_fe.UnwindData & ~1u));
            if (!peek_rf(ind, &cur_fe)) return NULL;
        }
        if (cur_fe.UnwindData & 1u) return NULL;
        info_ptr = (const uint8_t *)(base + cur_fe.UnwindData);
        uint32_t hdr_raw = 0;
        if (!tt_peek_u32(info_ptr, &hdr_raw)) return NULL;
        uint8_t version = (uint8_t)(hdr_raw & 7u);
        flags = (uint8_t)((hdr_raw >> 3) & 0x1Fu);
        prolog = (uint8_t)((hdr_raw >> 8) & 0xFFu);
        ncodes = (uint8_t)((hdr_raw >> 16) & 0xFFu);
        uint8_t frame_reg = (uint8_t)((hdr_raw >> 24) & 0x0Fu);
        uint8_t frame_off = (uint8_t)((hdr_raw >> 28) & 0x0Fu);
        /* EstablisherFrame and SAVE_NONVOL/SAVE_XMM128 FrameBase stay fixed to the primary unwind info across
         * UNW_FLAG_CHAININFO, matching Win11 26100 RtlpUnwindPrologue (Wine ntdll:unwind results_7, tests/seh.c). */
        if (!chained) {
            frame = ctx->Rsp;
            if (frame_ret) *frame_ret = frame;
        }
        DWORD64 off = chained ? ~(DWORD64)0 : pc - base - cur_fe.BeginAddress;
        if (version != 1 && version != 2) { log_bad_unwind_ver_ms(version, pc); return NULL; }
        UNWIND_CODE codes[256];
        for (int i = 0; i < (int)ncodes; i++) {
            uint16_t slot = 0;
            if (!tt_peek_u16(info_ptr + 4 + (size_t)i * 2, &slot)) return NULL;
            codes[i].FrameOffset = slot;
        }
        if (!chained && frame_reg) {
            /* is the frame register already established at this pc? (otherwise the frame is RSP) */
            bool set = off >= prolog;
            if (!set)
                for (int i = 0; i < (int)ncodes; i += opcode_slots(codes[i]))
                    if (codes[i].UnwindOp == 3 && off >= codes[i].CodeOffset) { set = true; break; }
            if (set) { frame = *int_reg(ctx, frame_reg) - frame_off * 16; if (frame_ret) *frame_ret = frame; }
        }
        /* an epilog of the primary function: finish it instead of reversing the prolog;
         * Win10 1809+ skips epilog recognition when the function has no unwind codes */
        if (!chained && ncodes > 0 && off >= prolog && in_epilog((const uint8_t *)pc, base, cur_fe,
                                                                 prolog && !(flags & UNW_FLAG_CHAININFO))) {   /* (code that begins with its frame set up may loop to its start) */
            DWORD64 epilog_frame = frame;
            bool ok = run_epilog((const uint8_t *)pc, ctx, ptrs, &epilog_frame);
            if (ok && frame_reg && frame_ret) *frame_ret = epilog_frame;
            if (out_ok) *out_ok = ok;
            return NULL;
        }
        for (int i = 0; i < (int)ncodes; i += opcode_slots(codes[i])) {
            UNWIND_CODE c = codes[i];
            if (off < prolog && off < c.CodeOffset) continue;   /* not executed yet */
            switch (c.UnwindOp) {
            case 0:
                if (!restore_int(ctx, ptrs, c.OpInfo, (DWORD64 *)ctx->Rsp)) return NULL;
                ctx->Rsp += 8;
                break;
            case 1:
                if (c.OpInfo) {
                    if (i + 2 >= (int)ncodes) return NULL;
                    DWORD sz = 0; memcpy(&sz, &codes[i + 1], 4);
                    ctx->Rsp += sz;
                } else {
                    if (i + 1 >= (int)ncodes) return NULL;
                    ctx->Rsp += (DWORD)codes[i + 1].FrameOffset * 8;
                }
                break;
            case 2: ctx->Rsp += (c.OpInfo + 1) * 8; break;
            case 3: ctx->Rsp = frame_reg ? (*int_reg(ctx, frame_reg) - frame_off * 16) : frame; break;
            case 4:
                if (i + 1 >= (int)ncodes) return NULL;
                if (!restore_int(ctx, ptrs, c.OpInfo, (DWORD64 *)(frame + codes[i + 1].FrameOffset * 8))) return NULL;
                break;
            case 5: {
                if (i + 2 >= (int)ncodes) return NULL;
                DWORD off32 = 0; memcpy(&off32, &codes[i + 1], 4);
                /* Win11 26100 restores the register but leaves its IntegerContext pointer unset (SAVE_XMM128_FAR sets its own) */
                if (!restore_int(ctx, NULL, c.OpInfo, (DWORD64 *)(frame + off32))) return NULL;
                break;
            }
            case 8:
                if (i + 1 >= (int)ncodes) return NULL;
                if (!restore_xmm(ctx, ptrs, c.OpInfo, (void *)(frame + codes[i + 1].FrameOffset * 16))) return NULL;
                break;
            case 9: {
                if (i + 2 >= (int)ncodes) return NULL;
                DWORD off32 = 0; memcpy(&off32, &codes[i + 1], 4);
                if (!restore_xmm(ctx, ptrs, c.OpInfo, (void *)(frame + off32))) return NULL;
                break;
            }
            case 10: {                                                          /* PUSH_MACHFRAME */
                DWORD64 msp = ctx->Rsp + (c.OpInfo ? 8u : 0u);
                DWORD64 new_rip = 0, new_rsp = 0;
                if (!peek_u64((const void *)msp, &new_rip) || !peek_u64((const void *)(msp + 24), &new_rsp))
                    return NULL;
                ctx->Rip = new_rip;
                ctx->Rsp = new_rsp;
                mach_frame = true;
                break;
            }
            case 6: break;
            default: log_unknown_unwind_op_ms(c.UnwindOp); break;
            }
        }
        if (!(flags & UNW_FLAG_CHAININFO)) break;
        const RUNTIME_FUNCTION *chain_fe = (const RUNTIME_FUNCTION *)(info_ptr + 4 + ((size_t)(ncodes + 1) & ~1u) * 2);
        if (!peek_rf(chain_fe, &cur_fe)) return NULL;
        chained = true;
    }
    if (out_mach_frame) *out_mach_frame = mach_frame;
    if (!mach_frame) {
        DWORD64 new_rip = 0;
        if (!peek_ret(ctx->Rsp, &new_rip)) return NULL;
        ctx->Rip = new_rip;
        ctx->Rsp += 8;
    }
    if (out_ok) *out_ok = true;
    if (!(flags & type)) return NULL;
    if (!chained) {
        DWORD64 off = pc - base - cur_fe.BeginAddress;
        if (off < prolog) return NULL;
    }
    const DWORD *h = (const DWORD *)(info_ptr + 4 + ((size_t)(ncodes + 1) & ~1u) * 2);
    uint32_t h_rva = 0;
    if (!tt_peek_u32(h, &h_rva)) {
        if (out_ok) *out_ok = false;
        return NULL;
    }
    if (data) *data = (void *)(h + 1);
    return (PEXCEPTION_ROUTINE)(base + h_rva);
}

static WINAPI __attribute__((no_stack_protector)) PEXCEPTION_ROUTINE tt_RtlVirtualUnwind(DWORD type, DWORD64 base, DWORD64 pc, RUNTIME_FUNCTION *fe, CONTEXT *ctx, void **data, DWORD64 *frame, void *ptrs)
{
    if (!fe) {
        if (data) *data = NULL;
        if (!ctx) { if (frame) *frame = 0; return NULL; }
        DWORD64 ret_ip = 0;
        if (frame) *frame = ctx->Rsp;
        if (peek_ret(ctx->Rsp, &ret_ip)) {
            ctx->Rip = ret_ip;
            ctx->Rsp += 8;
        }
        return NULL;
    }
    return virtual_unwind(type, base, pc, fe, ctx, data, frame, (ctx_ptrs *)ptrs);
}

extern "C" int tt_vm_program_prot(const void *addr);   /* kernel32.cpp: the program's memory, or -1 */
static bool stack_ok(DWORD64 frame);
/* a return address into the program's code: a PE module, a JIT table, or executable memory the program allocated */
static bool program_return(DWORD64 ip)
{
    if (ip < 0x10000) return false;
    DWORD64 b; bool known;
    lookup_entry(ip, &b, &known, false);
    if (known) return true;
    int prot = tt_vm_program_prot((const void *)ip);
    return prot > 0 && (prot & 0xF0);   /* PAGE_EXECUTE* */
}
extern "C" bool tt_vm_is_guest_region_nowait(const void *addr);   /* kernel32_vm.cpp */
/* True only when pc lies in executable text of Titania or a host ELF object (never arbitrary data or popped registers). */
static bool host_exec_code(DWORD64 pc)
{
    if (pc < 0x10000 || tt_is_dbg_bp_addr((uintptr_t)pc)) return false;
    extern char __executable_start[], etext[], _end[];
    if (pc >= (DWORD64)(uintptr_t)__executable_start && pc < (DWORD64)(uintptr_t)_end)
        return pc < (DWORD64)(uintptr_t)etext;
    {
        unsigned cur_seq = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        unsigned cached_seq = __atomic_load_n(&known_mod_hit.seq, __ATOMIC_RELAXED);
        if (__builtin_expect(!(cur_seq & 1u) && cur_seq == cached_seq &&
                             __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED) != NULL, 1)) {
            __atomic_signal_fence(__ATOMIC_ACQUIRE);
            uintptr_t lo = __atomic_load_n(&known_mod_hit.lo, __ATOMIC_RELAXED);
            uintptr_t hi = __atomic_load_n(&known_mod_hit.hi, __ATOMIC_RELAXED);
            if ((uintptr_t)pc >= lo && (uintptr_t)pc < hi) return false;
        }
    }
    if (tt_vm_is_guest_region_nowait((const void *)(uintptr_t)pc)) return false;
    struct dl_find_object o;
    if (_dl_find_object((void *)(uintptr_t)pc, &o) != 0) return false;
    if (!o.dlfo_map_start) return true;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)o.dlfo_map_start;
    uint32_t magic = 0;
    uint16_t phentsize = 0, phnum = 0;
    size_t phoff = 0;
    if (!tt_peek_u32(eh, &magic) || magic != 0x464C457Fu ||
        !tt_peek_word((const size_t *)((const uint8_t *)eh + offsetof(Elf64_Ehdr, e_phoff)), &phoff) ||
        !tt_peek_u16((const uint8_t *)eh + offsetof(Elf64_Ehdr, e_phentsize), &phentsize) ||
        !tt_peek_u16((const uint8_t *)eh + offsetof(Elf64_Ehdr, e_phnum), &phnum) ||
        phentsize != sizeof(Elf64_Phdr) || phnum == 0 || phnum > 64)
        return true;
    const uint8_t *ph_base = (const uint8_t *)eh + phoff;
    uintptr_t load = 0;
    if (o.dlfo_link_map) {
        load = (uintptr_t)o.dlfo_link_map->l_addr;
    } else {
        load = (uintptr_t)o.dlfo_map_start;
        for (uint16_t i = 0; i < phnum; i++) {
            const Elf64_Phdr *ph = (const Elf64_Phdr *)(ph_base + (size_t)i * sizeof(Elf64_Phdr));
            uint32_t ptype = 0;
            if (!tt_peek_u32(&ph->p_type, &ptype)) return true;
            if (ptype == PT_LOAD) {
                size_t vaddr = 0, offset = 0;
                if (!tt_peek_word((const size_t *)&ph->p_vaddr, &vaddr) || !tt_peek_word((const size_t *)&ph->p_offset, &offset)) return true;
                load = (uintptr_t)o.dlfo_map_start - vaddr + offset;
                break;
            }
        }
    }
    for (uint16_t i = 0; i < phnum; i++) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(ph_base + (size_t)i * sizeof(Elf64_Phdr));
        uint32_t ptype = 0, pflags = 0;
        if (!tt_peek_u32(&ph->p_type, &ptype) || !tt_peek_u32(&ph->p_flags, &pflags)) return true;
        if (ptype != PT_LOAD || !(pflags & PF_X)) continue;
        size_t vaddr = 0, memsz = 0;
        if (!tt_peek_word((const size_t *)&ph->p_vaddr, &vaddr) || !tt_peek_word((const size_t *)&ph->p_memsz, &memsz)) return true;
        uintptr_t lo = load + vaddr;
        uintptr_t hi = lo + memsz;
        if (hi > lo && (uintptr_t)pc >= lo && (uintptr_t)pc < hi) return true;
    }
    return false;
}
/* one step up the stack; returns false at the end of PE code */
static bool unwind_step(DWORD type, CONTEXT *ctx, CONTEXT *out, DISPATCHER_CONTEXT *dc, bool allow_cb = true, bool same = false, tt_walk_module *in = nullptr)   /* same: *out equals *ctx */
{
    DWORD64 pc = ctx->Rip, base = 0;
    bool known;
    RUNTIME_FUNCTION *fe = lookup_entry(pc, &base, &known, allow_cb, in);
    /* Only actual host executable code ends the PE walk (falling back to dstack/tt_seh_guard).
     * Any other PC without a RUNTIME_FUNCTION is unwound as an x64 leaf frame (Rip = [Rsp]; Rsp += 8),
     * matching Windows x64 RtlDispatchException so JIT/shellcode frames that push saved registers or
     * data before trapping walk cleanly up to their caller's .pdata & __C_specific_handler. */
    DWORD64 ret = 0;
    if (!known && host_exec_code(pc)) return false;
    if (!fe && (!stack_ok(ctx->Rsp) || !peek_ret(ctx->Rsp, &ret) || !ret)) return false;
    if (!same) *out = *ctx;
    dc->ControlPc = pc; dc->ImageBase = base; dc->FunctionEntry = fe; dc->LanguageHandler = NULL; dc->HandlerData = NULL;
    if (fe) {
        bool ok = false;
        dc->LanguageHandler = virtual_unwind(type, base, pc, fe, out, &dc->HandlerData, &dc->EstablisherFrame, NULL, NULL, &ok);
        if (!ok) return false;
    } else { dc->EstablisherFrame = ctx->Rsp; out->Rip = ret; out->Rsp += 8; }   /* leaf */
    return true;
}

/* *ctx = *next behind an unwind_step from ctx to next when no handler ran: what virtual_unwind can change (EXC2-5: each frame
 * copied the whole context four times) */
static inline void unwound(CONTEXT *ctx, const CONTEXT *next)
{
    static_assert(offsetof(CONTEXT, Rip) == offsetof(CONTEXT, Rax) + 16 * 8);
    memcpy(&ctx->Rax, &next->Rax, 17 * 8);
    memcpy(ctx->FltSave.XmmRegisters, next->FltSave.XmmRegisters, sizeof ctx->FltSave.XmmRegisters);
}

/* ------------------------------------------------------------------ dispatcher stack */
/* Contexts at which a walk continues once it reaches a Titania (host) frame. Two-bit pointer tags (no extra
 * static TLS):
 *   tag 0: plain CONTEXT * (resume, consolidate target)
 *   tag 1: unwind_frame * pushed by RtlUnwindEx / guard_catch around an unwind LanguageHandler; holds that
 *          frame's CONTEXT + DISPATCHER_CONTEXT (collided unwind, matching Windows RtlpUnwindHandler)
 *   tag 2: dispatch_frame * pushed by Phase-1 dispatch_exception; matches Windows x64 NestedFrame semantics:
 *          normal nested Phase-1 resumes at raise_ctx with EXCEPTION_NESTED_CALL up through nested_frame
 *          (preserving _set_se_translator & same-function nested __try), and if a LanguageHandler entered
 *          with EXCEPTION_NESTED_CALL already set faults again, jumps to p1_caller to stop infinite recursion.
 *   tag 3: lazy APC host CONTEXT * captured in tt_instr_apc; unwound to the enclosing guest frame via
 *          tt_host_ctx_caller only if an exception actually walks out of the APC. */
/* Dynamic dispatcher stack: 64 inline entries (0 heap allocs on normal paths) plus stable heap chunks
 * when nested exceptions exceed 64 (LEFT-7). Chunk addresses never move so uintptr_t *low stays valid. */
enum { DSTACK_INLINE = 64 };
struct dstack_chunk { CONTEXT *ctx[DSTACK_INLINE]; uintptr_t low[DSTACK_INLINE]; };
struct dstack_buf {
    dstack_chunk inl;
    dstack_chunk **extra;
    int extra_cap;
    CONTEXT *&ctx_at(int i) { return i < DSTACK_INLINE ? inl.ctx[i] : extra[(i >> 6) - 1]->ctx[i & 63]; }
    uintptr_t &low_at(int i) { return i < DSTACK_INLINE ? inl.low[i] : extra[(i >> 6) - 1]->low[i & 63]; }
    void drop_heap()
    {
        if (extra) {
            for (int k = 0; k < extra_cap; k++) free(extra[k]);
            free(extra);
            extra = nullptr;
            extra_cap = 0;
        }
    }
};
static __thread dstack_buf dstack_s;
static __thread int ddepth;
static __thread uintptr_t dstack_low_none;
#define dstack_at(i) (dstack_s.ctx_at(i))
#define dstack_low_at(i) (dstack_s.low_at(i))
static WINAPI __attribute__((noinline, cold)) bool dstack_grow(int need)
{
    int ci = (need >> 6) - 1;
    if (ci < 0) return false;
    tt_nosuspend_enter();
    if (ci >= dstack_s.extra_cap) {
        if (dstack_s.extra_cap < 0) { tt_nosuspend_leave(); return false; }
        int nc = dstack_s.extra_cap ? (dstack_s.extra_cap <= INT_MAX / 2 ? dstack_s.extra_cap * 2 : INT_MAX) : 4;
        while (nc <= ci) {
            if (nc > INT_MAX / 2) { nc = ci < INT_MAX ? ci + 1 : 0; break; }
            nc *= 2;
        }
        size_t bytes = 0;
        if (nc <= ci || !tt::checked_mul((size_t)nc, sizeof *dstack_s.extra, &bytes)) {
            tt_nosuspend_leave();
            return false;
        }
        dstack_chunk **ne = (dstack_chunk **)realloc(dstack_s.extra, bytes);
        if (!ne) { tt_nosuspend_leave(); return false; }
        memset(ne + dstack_s.extra_cap, 0, (size_t)(nc - dstack_s.extra_cap) * sizeof *ne);
        dstack_s.extra = ne;
        dstack_s.extra_cap = nc;
    }
    if (!dstack_s.extra[ci]) {
        dstack_s.extra[ci] = (dstack_chunk *)calloc(1, sizeof(dstack_chunk));
        if (!dstack_s.extra[ci]) { tt_nosuspend_leave(); return false; }
    }
    tt_nosuspend_leave();
    return true;
}
/* The host stack pointer at the entry's latest call into the program with nothing but the dispatcher and Titania's own language
 * handler between it and the entry (~0: none, 1: that handler unwinds now): a walk that stops there goes on with the entry,
 * no DWARF walk is needed to find that out (bug: a plain __try / __except cost five times as much). */
static inline __attribute__((always_inline)) uintptr_t *dstack_push(CONTEXT *c)   /* for tt_eh_call */
{
    if (__builtin_expect(ddepth >= DSTACK_INLINE, 0)) {
        int ci = (ddepth >> 6) - 1;
        if ((ci >= dstack_s.extra_cap || !dstack_s.extra[ci]) && !dstack_grow(ddepth)) {
            dstack_low_at(ddepth - 1) = ~(uintptr_t)0;
            return &dstack_low_none;
        }
    }
    uintptr_t *lp = &dstack_low_at(ddepth);
    *lp = ~(uintptr_t)0;
    CONTEXT *own = (CONTEXT *)((uintptr_t)c & ~(uintptr_t)3);
    own->P1Home = (DWORD64)(uintptr_t)own;   /* dstack_dead */
    dstack_at(ddepth++) = c;
    return lp;
}
/* fn(a, b, c, d); *low: the stack pointer of the call */
extern "C" WINAPI void *tt_eh_call(void *a, void *b, void *c, void *d, void *fn, uintptr_t *low);
extern "C" const char tt_eh_call_ret[], tt_cxx_call_funclet_ret[];
extern "C" void tt_cxx_left_call(ULONG64 sp, DWORD code);   /* cxx_eh64.cpp */
extern "C" WINAPI LONG tt_veh_enter(const void *a, const void *b, uintptr_t c, const void *fn);
/* (the arguments wait in their home space) */
#define TT_PE_LOOK "movq %rcx, 8(%rsp)\n    movq %rdx, 16(%rsp)\n    movq %r8, 24(%rsp)\n    movq %r9, 32(%rsp)\n" \
        "    subq $0x28, %rsp\n    .cfi_adjust_cfa_offset 0x28\n    call tt_pe_look\n    addq $0x28, %rsp\n    .cfi_adjust_cfa_offset -0x28\n" \
        "    movq 8(%rsp), %rcx\n    movq 16(%rsp), %rdx\n    movq 24(%rsp), %r8\n    movq 32(%rsp), %r9\n"
__asm__(".pushsection .text\n"
        ".globl tt_eh_call, tt_eh_call_ret\n.hidden tt_eh_call, tt_eh_call_ret\n.type tt_eh_call,@function\n"
        "tt_eh_call:\n"
        "    .cfi_startproc\n"
        "    cmpb $0, %fs:tt_pe_new@tpoff\n"
        "    jne 1f\n"
        "    movq 0x28(%rsp), %rax\n"
        "    movq 0x30(%rsp), %r10\n"
        "    subq $0x28, %rsp\n"
        "    .cfi_adjust_cfa_offset 0x28\n"
        "    movq %rsp, (%r10)\n"
        "    callq *%rax\n"
        "tt_eh_call_ret:\n"
        "    addq $0x28, %rsp\n"
        "    .cfi_adjust_cfa_offset -0x28\n"
        "    ret\n"
        "1:  " TT_PE_LOOK
        "    jmp tt_eh_call\n"
        "    .cfi_endproc\n"
        ".size tt_eh_call, .-tt_eh_call\n"
        /* rcx, rdx, r8: the arguments of the vectored handler or its caller in ntdll (r9) */
        ".globl tt_veh_enter, tt_veh_enter_end\n.hidden tt_veh_enter, tt_veh_enter_end\n.type tt_veh_enter,@function\n"
        "tt_veh_enter:\n"
        "    .cfi_startproc\n"
        "    cmpb $0, %fs:tt_pe_new@tpoff\n"
        "    jne 1f\n"
        "    jmp *%r9\n"
        "tt_veh_enter_end:\n"
        "1:  " TT_PE_LOOK
        "    jmp tt_veh_enter\n"
        "    .cfi_endproc\n"
        ".size tt_veh_enter, .-tt_veh_enter\n"
        ".popsection\n");
/* pc: between the last look at tt_pe_new and the program */
extern "C" bool tt_seh_leaving(uintptr_t pc)
{
    extern const char iret0[] __asm__("tt_restore_context_iret"), iret1[] __asm__("tt_restore_context_iret_end"), jump0[] __asm__("tt_longjmp_raw"),
        jump1[] __asm__("tt_longjmp_raw_end"), call0[] __asm__("tt_eh_call"), veh0[] __asm__("tt_veh_enter"), veh1[] __asm__("tt_veh_enter_end"),
        kued0[] __asm__("tt_jump_kued"), kued1[] __asm__("tt_jump_kued_end");
    auto in = [pc](const char *a, const char *b) { return pc - (uintptr_t)a < (uintptr_t)(b - a); };
    return in(iret0, iret1) || in(call0, tt_eh_call_ret) || in(veh0, veh1) || in(jump0, jump1) || in(kued0, kued1);
}
/* for a language handler of Titania's (ret: its return address, sp: the stack pointer there): what its own calls into the
 * program store. Called by another handler of the program, that one's frame is in between: nothing, unless that frame has no
 * handler a walk would have to ask (__GSHandlerCheck_SEH; bug: /GS code paid for a DWARF walk per exception). */
static WINAPI bool eh_wrapped(const void *ret, uintptr_t sp);
static inline __attribute__((always_inline)) uintptr_t *eh_low_inline(void) { uintptr_t *l = ddepth > 0 ? &dstack_low_at(ddepth - 1) : &dstack_low_none; return *l == ~(uintptr_t)0 ? &dstack_low_none : l; }
extern "C" uintptr_t *tt_eh_low(void) { return eh_low_inline(); }
extern "C" void tt_eh_entered(const void *ret, uintptr_t sp) { if (__builtin_expect(ret != tt_eh_call_ret, 0) && ddepth > 0 && !eh_wrapped(ret, sp)) dstack_low_at(ddepth - 1) = ~(uintptr_t)0; }
struct unwind_frame { CONTEXT ctx; DISPATCHER_CONTEXT *dc; };
struct dispatch_frame { CONTEXT raise_ctx; CONTEXT *p1_caller; DWORD64 nested_frame; bool nested_in; };
static_assert(alignof(CONTEXT) >= 4 && offsetof(unwind_frame, ctx) == 0 && offsetof(dispatch_frame, raise_ctx) == 0, "dstack tags bits 0..1");
static inline CONTEXT *dstack_ctx(int i) { return (CONTEXT *)((uintptr_t)dstack_at(i) & ~(uintptr_t)3); }
/* The entry is over, left by a jump nobody reports (__builtin_longjmp out of a filter or a __finally block): it would lead the
 * walk, now at sp, back down the stack, or its context has been overwritten. (Bug: the walk went on in it, the next exception
 * was unhandled.) raise: an exception or unwind starts at sp, nothing live lies below. */
static WINAPI bool dstack_dead(int i, uintptr_t sp, bool raise)
{
    uintptr_t lo = tt_low_in_room(tt_stack_low(tt_teb())), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase), e = (uintptr_t)dstack_ctx(i);
    if (e < lo || e >= hi || sp < lo || sp > hi) return false;   /* (in thread memory, or another stack's) */
    return (raise && e < sp) || dstack_ctx(i)->P1Home != e || dstack_ctx(i)->Rsp < sp;
}
static inline int dstack_live(int level, uintptr_t sp, bool raise = false)
{
    while (level > 0 && dstack_dead(level - 1, sp, raise)) level--;
    return level;
}
static inline DISPATCHER_CONTEXT *dstack_dc(int i)
{
    return ((uintptr_t)dstack_at(i) & 3) == 1 ? ((unwind_frame *)dstack_ctx(i))->dc : NULL;
}
static __attribute__((noinline, cold)) bool dstack_resolve_lazy(int i, CONTEXT *out);
/* Pop dstack_at(i) during Phase-1 dispatch. Returns true when runaway nested recursion skipped past a
 * faulting LanguageHandler to p1_caller (caller must prune lower nested dstack entries below ctx.Rsp). */
static inline bool dstack_p1_step(int i, CONTEXT *out_ctx, DISPATCHER_CONTEXT **out_collided, DWORD *out_flags, DWORD64 *nested_limit)
{
    uintptr_t raw = (uintptr_t)dstack_at(i);
    if ((raw & 3) == 3) {
        *out_collided = NULL;
        dstack_resolve_lazy(i, out_ctx);
        return false;
    }
    if ((raw & 3) == 2) {
        dispatch_frame *df = (dispatch_frame *)(raw & ~(uintptr_t)3);
        *out_collided = NULL;
        if (df->nested_frame) {
            if (df->nested_in && df->p1_caller) {
                /* LanguageHandler was already entered with EXCEPTION_NESTED_CALL and faulted again
                 * without checking the flag (e.g. handler code on PAGE_NOACCESS): jump above it. */
                *out_ctx = *df->p1_caller;
                *out_flags &= ~EXCEPTION_NESTED_CALL;
                *nested_limit = 0;
                return true;
            }
            *out_ctx = df->raise_ctx;
            *out_flags |= EXCEPTION_NESTED_CALL;
            if (df->nested_frame > *nested_limit) *nested_limit = df->nested_frame;
            return false;
        }
        *out_ctx = df->raise_ctx;
        return false;
    }
    if ((raw & 3) == 1) {
        unwind_frame *uf = (unwind_frame *)(raw & ~(uintptr_t)3);
        *out_ctx = uf->ctx;
        *out_collided = uf->dc;
        return false;
    }
    *out_ctx = *(CONTEXT *)raw;
    *out_collided = NULL;
    return false;
}
/* A walk that reached a running unwind's frame through the dispatcher stack (an exception raised by a termination
 * handler) goes on in that frame from the unwind's scope index, with its handler and data: phase 1 searches only
 * the scopes the unwind has not passed (RtlDispatchException), phase 2 runs only those it has not run. */
static bool take_collided(DISPATCHER_CONTEXT *dc, DISPATCHER_CONTEXT *collided)
{
    if (!collided || collided->EstablisherFrame != dc->EstablisherFrame || collided->ControlPc != dc->ControlPc) return false;
    dc->ScopeIndex = collided->ScopeIndex;
    dc->LanguageHandler = collided->LanguageHandler; dc->HandlerData = collided->HandlerData;
    return true;
}
static __thread CONTEXT *nt_continue_apc_ctx;
extern __thread uintptr_t tt_special_run;   /* sync.cpp */
extern bool tt_apc_late;   /* process_suspend.cpp */
/* A fault in host code the program called (fault_handler): the context of the program frame above it, where the walk
 * goes on when it meets the host frames, as Windows' goes on through the system DLL's. It lies in the fault's frame
 * on the stack, for the dispatch of the context named here only. */
static __thread CONTEXT *host_fault_ctx, *host_fault_resume;
enum { FAULT_FRAME_REC = 0x4f0 };   /* offsetof(fault_frame, rec): the record behind the context in a fault's frame */

/* RtlRestoreContext. A consolidated unwind (STATUS_UNWIND_CONSOLIDATE, how MSVC's x64 C++ runtime
 * runs catch blocks) first calls ExceptionInformation[0](rec), which runs the catch block in the
 * target frame and returns where to continue. While it runs, the target context is on the
 * dispatcher stack, so an exception from the catch block (a rethrow) unwinds into the target
 * frame as on Windows, where a machine frame links the callback to it. */
#define STATUS_UNWIND_CONSOLIDATE_ 0x80000029u
struct tt_jump_buffer {
    DWORD64 Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12, R13, R14, R15, Rip;
    DWORD MxCsr; WORD FpCsr, Spare;
    M128A Xmm[10];
};
static DWORD host_mxcsr_mask = 0xFFBFu;   /* CPU's MXCSR_MASK from fxsave in tt_seh_init (default SSE2 safe mask) */
/* live: the program's XMM registers and MXCSR at the call's entry (seh_asm.S), for a context without
 * CONTEXT_FLOATING_POINT (bug: XMM6-15 as the runtime's own code had left them) */
static void sanitize_fp_state(CONTEXT *c, const CONTEXT *live)
{
    if ((c->ContextFlags & CONTEXT_FLOATING_POINT) != CONTEXT_FLOATING_POINT) {
        alignas(16) uint8_t fx[512] = {};
        __asm__ volatile("fxsave %0" : "=m"(fx));
        if (live) { memcpy(fx + 24, &live->MxCsr, 4); memcpy(fx + 160, live->FltSave.XmmRegisters, 256); }
        memcpy(&c->FltSave, fx, sizeof fx);
        uint32_t m = 0; memcpy(&m, fx + 24, 4);
        c->MxCsr = m & host_mxcsr_mask;
    } else {
        c->MxCsr &= host_mxcsr_mask;
        uint32_t fm = c->MxCsr;
        memcpy((uint8_t *)&c->FltSave + 24, &fm, 4);
    }
}

extern "C" void tt_seh_frames_left(uintptr_t sp);
extern __thread CONTEXT *tt_ldr_init_host;   /* instrcb.cpp: active LdrInitializeThunk host resume CONTEXT */
extern WINAPI void tt_instr_ldr_restore_check(const CONTEXT *ctx, uintptr_t sp, uintptr_t cur_sp, uintptr_t lo, uintptr_t hi);
extern void tt_syscall_pc_set(uintptr_t pc);   /* syscall.cpp: the dispatch selector that goes with the new PC */
extern bool tt_syscall_step_exit(void *ucv), tt_syscall_step_stub(void *ucv);   /* syscall.cpp: the trap flag across a system call */
static void dispatch_exception(EXCEPTION_RECORD *rec, CONTEXT *orig, bool int3, bool retriable, CONTEXT *host_resume);
/* step_at_rip: with the trap flag in the context the single step is reported at Rip itself, before its first
 * instruction, as a system call's return does it (SetThreadContext on the calling thread); NtContinue and
 * RtlRestoreContext step one instruction (Wine's ntdll exception tests, test_single_step_address). */
/* ymmh: the YMM upper halves to load (tt_xstate_ymm_in), NULL: they stay as they are */
/* Restore from an already-validated, 16-byte-aligned private local CONTEXT (`sc`), avoiding a second
 * 1,232-byte memcpy on NtContinue while keeping `orig_ctx` for longjmp writeback and LdrInitializeThunk checks. */
static void __attribute__((noreturn)) restore_context_local(CONTEXT *sc, CONTEXT *orig_ctx, EXCEPTION_RECORD *rec, bool step_at_rip, const uint8_t *ymmh, const CONTEXT *live = nullptr, bool live_gp = false, const uint8_t *xs512 = nullptr, uint64_t xs512_rfbm = 0, uint64_t xs512_bv = 0)
{
    CONTEXT &safe_ctx = *sc;
    CONTEXT *ctx = orig_ctx;
    bool is_longjmp = rec && rec->ExceptionCode == STATUS_LONGJUMP_ && rec->NumberParameters >= 1 && rec->ExceptionInformation[0];
    if (!is_longjmp && live_gp && (safe_ctx.ContextFlags & CONTEXT_INTEGER) != CONTEXT_INTEGER) {
        safe_ctx.Rax = live->Rax; safe_ctx.Rcx = live->Rcx; safe_ctx.Rdx = live->Rdx; safe_ctx.Rbx = live->Rbx;
        safe_ctx.Rbp = live->Rbp; safe_ctx.Rsi = live->Rsi; safe_ctx.Rdi = live->Rdi;
        safe_ctx.R8  = live->R8;  safe_ctx.R9  = live->R9;  safe_ctx.R10 = live->R10; safe_ctx.R11 = live->R11;
        safe_ctx.R12 = live->R12; safe_ctx.R13 = live->R13; safe_ctx.R14 = live->R14; safe_ctx.R15 = live->R15;
    }
    if (is_longjmp) {
        const tt_jump_buffer *jb = (const tt_jump_buffer *)(uintptr_t)rec->ExceptionInformation[0];
        if (jb) {
            ctx->Rbx = safe_ctx.Rbx = jb->Rbx; ctx->Rsp = safe_ctx.Rsp = jb->Rsp; ctx->Rbp = safe_ctx.Rbp = jb->Rbp;
            ctx->Rsi = safe_ctx.Rsi = jb->Rsi; ctx->Rdi = safe_ctx.Rdi = jb->Rdi;
            ctx->R12 = safe_ctx.R12 = jb->R12; ctx->R13 = safe_ctx.R13 = jb->R13;
            ctx->R14 = safe_ctx.R14 = jb->R14; ctx->R15 = safe_ctx.R15 = jb->R15;
            ctx->Rip = safe_ctx.Rip = jb->Rip;
            memcpy(&ctx->FltSave.XmmRegisters[6], jb->Xmm, sizeof jb->Xmm);
            ctx->FltSave.ControlWord = jb->FpCsr;
            ctx->MxCsr = jb->MxCsr;
            ctx->FltSave.MxCsr = jb->MxCsr;
            memcpy(&safe_ctx.FltSave.XmmRegisters[6], jb->Xmm, sizeof jb->Xmm);
            safe_ctx.FltSave.ControlWord = jb->FpCsr;
            safe_ctx.MxCsr = jb->MxCsr;
            safe_ctx.FltSave.MxCsr = jb->MxCsr;   /* loaded only with CONTEXT_FLOATING_POINT, as on Windows */
        }
    }
    seh_frames_left_fast((uintptr_t)safe_ctx.Rsp);   /* before a consolidated unwind's catch block runs */
    if (__builtin_expect(ddepth > 0 || tt_exc_bt.n > 0 || tt_ldr_init_host != nullptr, 0)) {
        /* The dispatcher contexts of the frames this leaves are gone. A handler may resume from inside an unwind
         * (the .NET Framework's personality routine runs the catch and restores the context itself, RtlUnwindEx
         * never returns): bug, their entries stayed, the stack filled up after 64 managed exceptions and later
         * walks went on into dead contexts ("target frame not found"). */
        uint8_t *teb = tt_teb();
        uintptr_t lo = tt_low_in_room(tt_stack_low(teb)), hi = *(uintptr_t *)(teb + TEB_StackBase), sp = (uintptr_t)safe_ctx.Rsp;
        if (__builtin_expect(ddepth > 0, 0)) {
            uintptr_t slo = 0, shi = 0, nlo = 0, nhi = 0;
            bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
            if (has_sys && tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > shi) shi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
            bool has_ntb = tt_ntb_stack_bounds(&nlo, &nhi);
            if (has_sys && sp >= slo && sp <= shi) {
                while (ddepth > 0 && (uintptr_t)dstack_ctx(ddepth - 1) >= slo && (uintptr_t)dstack_ctx(ddepth - 1) < sp) ddepth--;
            } else if (has_ntb && sp >= nlo && sp <= nhi) {
                while (ddepth > 0 && (uintptr_t)dstack_ctx(ddepth - 1) >= nlo && (uintptr_t)dstack_ctx(ddepth - 1) < sp) ddepth--;
            } else if (lo && hi && sp > lo && sp <= hi) {
                while (ddepth > 0) {
                    uintptr_t dc = (uintptr_t)dstack_ctx(ddepth - 1);
                    if ((dc >= lo && dc < sp) || (has_sys && dc >= slo && dc <= shi) ||
                        (has_ntb && dc >= nlo && dc < tt_ntb_stack_cur)) ddepth--;
                    else break;
                }
            }
        }
        if (__builtin_expect(tt_exc_bt.n > 0, 0)) tt_exc_bt_trim(sp, lo, hi);
        if (__builtin_expect(tt_ldr_init_host != nullptr, 0))
            tt_instr_ldr_restore_check(ctx, sp, (uintptr_t)__builtin_frame_address(0), lo, hi);
    }
    if (rec && rec->ExceptionCode == STATUS_UNWIND_CONSOLIDATE_ && rec->NumberParameters >= 1) {
        typedef void *(WINAPI *consolidate_t)(EXCEPTION_RECORD *);
        consolidate_t cb = (consolidate_t)rec->ExceptionInformation[0];
        CONTEXT target = safe_ctx;
        int level = ddepth;
        void *resume = tt_eh_call(rec, NULL, NULL, NULL, (void *)cb, dstack_push(&target));
        ddepth = level;
        safe_ctx.Rip = (DWORD64)resume;
        TT_TRACE("consolidated unwind: callback %p resumes at %p\n", (void *)cb, resume);
    }
    if ((DWORD64)((int64_t)(safe_ctx.Rip << 16) >> 16) != safe_ctx.Rip) {
        /* Rip is no address: the iretq below would fault in the runtime's code. The program gets the access violation
         * at that Rip with the context it asked for (assumed: Windows' exact record is not verified).
         * shortcut: a handler that continues with the same bad Rip nests one dispatch per round (Windows loops flat),
         * upgrade if a program is seen doing that. */
        EXCEPTION_RECORD av = {};
        av.ExceptionCode = (DWORD)STATUS_ACCESS_VIOLATION;
        av.ExceptionAddress = (void *)safe_ctx.Rip;
        av.NumberParameters = 2;
        av.ExceptionInformation[1] = ~(ULONG_PTR)0;
        dispatch_exception(&av, &safe_ctx, false, false, NULL);
        tt_exit_process((int)STATUS_ACCESS_VIOLATION);
    }
    sanitize_fp_state(&safe_ctx, live);
    /* the trap or resume flag (a debugger's single step, a hardware breakpoint's way on): iretq, which loads them with
     * the flags so that the trap comes after the first instruction there (a popf would trap one instruction early) */
    if ((safe_ctx.ContextFlags & (CONTEXT_AMD64 | 0x10u)) == (CONTEXT_AMD64 | 0x10u) && tt_dr_need_restore(&safe_ctx)) tt_dr_restore(&safe_ctx);   /* debug registers the handler (or a debugger) changed in the context */
    if (__builtin_expect(tt_fs_stored, 0) && (safe_ctx.EFlags & 0x10000) && tt_fs_resume(nullptr, (uintptr_t)safe_ctx.Rip)) safe_ctx.EFlags &= ~0x10000u;
    tt_syscall_pc_set((uintptr_t)safe_ctx.Rip);
    for (;;) {
    pe_look();
    /* last before the asm, no host code after it: its fxrstor sets the lower halves and keeps these */
    if (__builtin_expect(xs512_rfbm != 0, 0)) tt_xstate_load_avx512(xs512, xs512_rfbm, xs512_bv);
    else if (ymmh == TT_YMMH_ZERO) tt_ymmh_zero();
    else if (ymmh) tt_ymmh_load(ymmh);
    /* M-1: always restore via iretq on the current stack so 0 bytes below safe_ctx.Rsp are ever written
     * (and TF/RF single-step/HW-breakpoint semantics work uniformly for every NtContinue/RtlRestoreContext). */
    tt_restore_context_iret(&safe_ctx, step_at_rip && (safe_ctx.EFlags & 0x100));
    }
}
static void __attribute__((noreturn)) restore_context(CONTEXT *ctx, EXCEPTION_RECORD *rec, bool step_at_rip, const uint8_t *ymmh, const CONTEXT *live = nullptr, bool live_gp = false, const uint8_t *xs512 = nullptr, uint64_t xs512_rfbm = 0, uint64_t xs512_bv = 0)
{
    alignas(16) CONTEXT safe_ctx;
    memcpy(&safe_ctx, ctx, sizeof safe_ctx);
    restore_context_local(&safe_ctx, ctx, rec, step_at_rip, ymmh, live, live_gp, xs512, xs512_rfbm, xs512_bv);
}
extern "C" uintptr_t tt_pe_take(CONTEXT *c, uint8_t *ymmh, bool *ymm);   /* process_suspend.cpp */
static bool on_this_stack(uintptr_t a);
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern "C" WINAPI __attribute__((noinline, cold)) void tt_pe_look(void)
{
    alignas(16) CONTEXT set;
    alignas(16) uint8_t ymmh[256];
    bool ymm = false;
    uintptr_t slot = tt_pe_take(&set, ymmh, &ymm);
    if (!slot) return;
    /* everything below the call's return is left, wherever the new stack pointer lies */
    tt_nosuspend = tt_ns_blocked = 0;
    while (ddepth > 0 && on_this_stack((uintptr_t)dstack_ctx(ddepth - 1)) && (uintptr_t)dstack_ctx(ddepth - 1) < slot) ddepth--;
    tt_seh_frames_left(slot);
    tt_exc_bt_trim(slot, tt_low_in_room(tt_stack_low(tt_teb())), *(uintptr_t *)(tt_teb() + TEB_StackBase));
    set.ContextFlags = CONTEXT_FULL;   /* (the debug registers are the thread's already) */
    restore_context(&set, NULL, false, ymm ? ymmh : NULL);
}
static __attribute__((noinline, noreturn)) void rtl_restore_avx512(CONTEXT *ctx, EXCEPTION_RECORD *rec, const CONTEXT *live)
{
    alignas(64) uint8_t xs512[2688];
    uint64_t bv = 0;
    NTSTATUS st = 0;
    uint64_t rfbm = tt_xstate_prepare_avx512(ctx, xs512, &bv, &st);
    restore_context(ctx, rec, false, nullptr, live, false, xs512, rfbm, bv);
}
/* a CONTEXT_XSTATE context's YMM/ZMM/opmask state (the XSTATE behind its CONTEXT_EX) goes back with it;
 * when XSTATE does not cover AVX/AVX-512 (or is invalid), restore the caller's live vector state captured before any glibc vzeroupper. */
extern "C" WINAPI void __attribute__((noreturn)) tt_rtl_restore_context_c(CONTEXT *ctx, EXCEPTION_RECORD *rec, const CONTEXT *live)
{
    if (__builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0))
        rtl_restore_avx512(ctx, rec, live);
    alignas(16) uint8_t ymmh[256];
    NTSTATUS st = 0;
    const uint8_t *y = xstate_ymm_restore(ctx, ymmh, &st);
    if (!y && (tt_xstate_flags() & TT_XS_AVX)) {
        y = tt_xstate_raise_ymmh(ymmh);
        if (!y) y = TT_YMMH_ZERO;
    }
    restore_context(ctx, rec, false, y, live);
}
extern "C" void __attribute__((noreturn)) tt_restore_context_ymm(CONTEXT *ctx, const uint8_t *ymmh)
{
    restore_context(ctx, NULL, false, ymmh);
}
void __attribute__((noreturn)) tt_restore_context_step(CONTEXT *ctx, const uint8_t *ymmh) { restore_context(ctx, NULL, true, ymmh); }   /* syscall.cpp */

static bool stack_ok(DWORD64 frame)
{
    if (tt_syscall_on_stack((uintptr_t)frame) || tt_ntb_on_stack((uintptr_t)frame)) return !(frame & 7);
    uint8_t *teb = tt_teb();
    DWORD64 lo = tt_low_in_room(tt_stack_low(teb)), hi = *(DWORD64 *)(teb + TEB_StackBase);
    if (!lo || !hi) return true;
    return frame >= lo && frame <= hi && !(frame & 7);
}

/* ------------------------------------------------------------------ vectored handlers */
/* Core VEH/VCH list, striped-RCU dispatch, top-level filter, and exit helpers live in util/veh_common.h (UNF-10). */
/* every jump that leaves frames (RtlRestoreContext/RtlUnwind targets, longjmp) reports its new stack pointer:
 * a filter call below it was left without returning (bug: the stale guard skipped the filter for every later
 * call deeper on the stack, which includes most real crashes) */
static bool on_this_stack(uintptr_t a)
{
    if (tt_syscall_on_stack(a) || tt_ntb_on_stack(a)) return true;
    uintptr_t lo = tt_low_in_room(tt_stack_low(tt_teb())), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    return !lo || !hi || (a >= lo && a < hi);
}
/* the most frames a walk of this stack can step through (each is 8 bytes at least): the end of one that goes in circles.
 * (Bug: 4096, which a recursion that overflows its stack exceeds: its STATUS_STACK_OVERFLOW found no handler.) */
static size_t walk_limit(void)
{
    uintptr_t lo = tt_low_in_room(*(uintptr_t *)(tt_teb() + TEB_DeallocationStack)), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    return (hi > lo ? (hi - lo) / 8 : 0) + 4096;   /* (lower: a program's own stack, entered without a DeallocationStack) */
}
extern "C" bool tt_fiber_held_sys_bounds(uintptr_t sp, uintptr_t *lo, uintptr_t *hi);
static bool frame_left(uintptr_t a, uintptr_t sp)
{
    uintptr_t lo = tt_low_in_room(tt_stack_low(tt_teb())), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    uintptr_t slo = 0, shi = 0, nlo = 0, nhi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    if (has_sys && tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > shi) shi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
    bool has_ntb = tt_ntb_stack_bounds(&nlo, &nhi);
    if (has_sys && sp >= slo && sp <= shi) {
        if (has_ntb && a >= nlo && a <= nhi)
            return a < tt_ntb_stack_cur;   /* unwound bridge frames invoked from SYSSTACK */
        return a >= slo && a <= shi && a < sp;
    }
    if (has_ntb && sp >= nlo && sp <= nhi)
        return a >= nlo && a <= nhi && a < sp;
    if (lo && hi && !(sp >= lo && sp <= hi)) {
        uintptr_t hlo = 0, hhi = 0;
        if (tt_fiber_held_sys_bounds(sp, &hlo, &hhi))
            return a >= hlo && a <= hhi && a < sp;
        return false;   /* cross-stack target (another fiber) */
    }
    if (has_sys && a >= slo && a <= shi)
        return true;    /* unwinding from SYSSTACK back to guest stack */
    {
        uintptr_t hlo = 0, hhi = 0;
        if (tt_fiber_held_sys_bounds(a, &hlo, &hhi))
            return true;    /* unwinding from migrated SYSSTACK back to guest stack */
    }
    if (has_ntb && a >= nlo && a <= nhi)
        return a < tt_ntb_stack_cur;   /* only unwound bridge frames; outer live bridge frames stay above tt_ntb_stack_cur */
    return (!lo || !hi || (a >= lo && a < hi)) && a < sp;
}
/* tt_seh_guard's catch frames (innermost first): where a phase-1 walk reaches host code inside a guarded call, the
 * guard is the handler (Windows: the __except of the builtin, e.g. rpcrt4's around a server routine) */
struct seh_guard {
    uintptr_t sp;               /* tt_seh_guard's frame: the guarded call runs below it */
    int ddepth;                 /* dispatcher contexts active when it was set: it catches only at that nesting */
    unsigned id;                /* guard_push */
    uintptr_t call_sp;          /* inner call boundary below tt_seh_guard's saved registers */
    int nosuspend, ns_blocked;  /* restored with the jump */
    tt_seh_filter_fn filter; void *fctx;
    DWORD code;
    jmp_buf jb;
};
/* The guards of this stack (outermost first; g NULL: a tt::KernelCallback), each fiber its own (tt_seh_fiber_swap). Thread
 * memory, not links through the frames: a jump nobody reports (__builtin_longjmp) leaves an entry behind, never a dead frame
 * that the next exception reads (bug: then a plain unhandled exception ended in host faults). */
struct guard_rec { uintptr_t sp, ret; seh_guard *g; int ddepth; unsigned id; };   /* ret: the return address of the function whose frame holds sp */
struct guard_list { unsigned n, cap; guard_rec *e; };
static __thread guard_list guards;
static __thread unsigned guard_ids;
/* The list is full: calls that are over for good go (a coroutine given up inside a callback leaves its entry; the object on the stack
 * no longer has its number, or its stack is gone), else it grows. (Bug: 64 places, and the 65th call had no guard.) */
static WINAPI __attribute__((noinline, cold)) bool guard_room(void)
{
    static thread_local struct at_end { ~at_end() { free(guards.e); guards = {}; } } at_end;
    (void)&at_end;
    unsigned k = 0;
    for (unsigned i = 0; i < guards.n; i++) {
        DWORD64 v;
        guard_rec r = guards.e[i];
        if (peek_u64(r.g ? (void *)&r.g->id : (void *)r.sp, &v) && (unsigned)v == r.id) guards.e[k++] = r;   /* (not its address: a stack used again has the next call there) */
    }
    guards.n = k;
    if (guards.cap && k <= guards.cap / 2) return true;
    unsigned cap = guards.cap ? (guards.cap <= UINT_MAX / 2 ? guards.cap * 2u : 0u) : 32u;
    size_t bytes = 0;
    guard_rec *e = nullptr;
    if (cap && tt::checked_mul((size_t)cap, sizeof *e, &bytes)) {
        tt_nosuspend_enter();   /* (ended inside malloc, the thread would keep its lock) */
        e = (guard_rec *)realloc(guards.e, bytes);
        if (e) { guards.e = e; guards.cap = cap; }
        tt_nosuspend_leave();
    }
    if (!e) tt_log("no memory: an exception out of this guarded call passes its guard\n");
    return e;
}
static inline __attribute__((always_inline)) void guard_push(uintptr_t sp, seh_guard *g, void *ret)
{
    uintptr_t lo = tt_low_in_room(tt_stack_low(tt_teb())), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
    if (__builtin_expect(ddepth > 0, 0)) ddepth = dstack_live(ddepth, sp, true);   /* (the guard is found at its nesting) */
    while (guards.n && __builtin_expect(guards.e[guards.n - 1].sp <= sp, 0) && guards.e[guards.n - 1].sp >= lo && sp < hi) guards.n--;   /* left without a jump we saw */
    if (__builtin_expect(guards.n == guards.cap, 0) && !guard_room()) return;
    const unsigned id = ++guard_ids;
    if (g) g->id = id; else *(uintptr_t *)sp = id;
    guards.e[guards.n] = { sp, (uintptr_t)ret, g, ddepth, id };
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    guards.n++;
}
static WINAPI __attribute__((noinline, cold)) void guard_pop_slow(uintptr_t sp)
{
    unsigned i = guards.n, n = i;
    while (i && guards.e[i - 1].sp != sp) i--;
    if (!i) return;   /* there was no memory for it */
    bool here = on_this_stack(sp);
    unsigned k = i - 1;
    for (; i < n; i++) if (!here || !on_this_stack(guards.e[i].sp)) guards.e[k++] = guards.e[i];
    guards.n = k;
}
/* The guarded call at sp is over: its entry goes, and with it what jumps nobody reported left after it on this stack. A program
 * that switches stacks by hand has one list for all of them: calls in progress on another one keep theirs. (Bug: all entries
 * after it went, and an exception out of a TIMERPROC there ended the program.) */
static inline void guard_pop(uintptr_t sp)
{
    if (__builtin_expect(guards.n && guards.e[guards.n - 1].sp == sp, 1)) guards.n--;
    else guard_pop_slow(sp);
}
static __attribute__((noinline)) void guard_enter(seh_guard *g, void *ret) { guard_push(g->sp, g, ret); g->ddepth = ddepth; }   /* (out of the function with the setjmp) */
/* tt::KernelCallback (util/kernel_callback.h) */
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_kernel_callback_enter(void *p, void *ret) { guard_push((uintptr_t)p, NULL, ret); }
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_kernel_callback_leave(void *p) { guard_pop((uintptr_t)p); }
extern "C" void tt_wait_unwound(tt_thread *t, uintptr_t sp);   /* src/sync.cpp */
static void unwind_locks_drop(uintptr_t sp)
{
    tt_unwind_entries_drop(tt_unwind_locks, sp, frame_left);
}
/* an unwind is at the frame sp: the runtime's calls below it are over, before the program's __finally block, which may
 * wait for a thread that wants one of their locks. Frame by frame, not all up front: the block may end this unwind with
 * its own to a nearer frame, and what lies above that stays live. */
extern "C" void tt_unix_call_unwind(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t));   /* unixlib.cpp */
extern "C" void tt_unix_call_pause(uintptr_t slot[3], uintptr_t sp, uintptr_t sys_sp);     /* unixlib.cpp */
extern "C" void tt_unix_call_unpause(uintptr_t slot[3]);                                 /* unixlib.cpp */
extern "C" {
__attribute__((visibility("hidden"))) extern __thread int tt_unix_call_depth;        /* unixlib.cpp */
}
extern "C" __attribute__((visibility("hidden"))) __thread size_t tt_unix_call_n;         /* unixlib.cpp */
extern void tt_frame_thread_exit(void);                                                  /* frame_trace.cpp */
/* Pop tt_ntb_bridge host frames left by unwinding to sp FIRST so tt_ntb_stack_cur reflects the exact
 * floor of still-live host frames for frame_left() in unwind_calls_left (before __finally) and tt_seh_frames_left. */
extern "C" void tt_fiber_reclaim_parked(tt_thread *t);
static void tt_ntb_frames_left(uintptr_t sp)
{
    uintptr_t nlo = 0, nhi = 0;
    bool has_ntb = tt_ntb_stack_bounds(&nlo, &nhi);
    bool on_ntb_target = has_ntb && sp >= nlo && sp <= nhi;
    while (tt_ntb_host_rec) {
        uintptr_t gf = (uintptr_t)tt_ntb_host_rec->guest_rec;
        uintptr_t hf = (uintptr_t)tt_ntb_host_rec;
        bool left = on_ntb_target ? (hf >= nlo && hf <= nhi && hf < sp) : (gf ? frame_left(gf, sp) : frame_left(hf, sp));
        if (!left) break;
        uintptr_t prev_cur = tt_ntb_host_rec->prev_stack_cur;
        tt_ntb_host_frame *prev_h = tt_ntb_host_rec->prev_host;
        tt_ntb_frame = tt_ntb_host_rec->prev_ntb_frame;
        tt_ntb_host_rec = prev_h;
        tt_fiber_reclaim_parked(tt_current());
        if (!tt_ntb_fiber_parked)
            tt_ntb_stack_cur = prev_h ? prev_cur : tt_ntb_stack_top;
    }
}
static void unwind_calls_left(uintptr_t sp)
{
    if (__builtin_expect(tt_ntb_host_rec != nullptr, 0)) tt_ntb_frames_left(sp);
    if (__builtin_expect(tt_unwind_locks.n != 0 || tt_undos.top != tt_undos.e, 0)) unwind_locks_drop(sp);
    if (__builtin_expect(tt_unix_call_n != 0 || (tt_wine_frame_root && tt_thread_has_teb() && (*(const uintptr_t *)(tt_teb() + 0x378) < tt_wine_frame_root || *(const uint8_t *)(tt_teb() + 0x340) == 0u)), 0)) tt_unix_call_unwind(sp, frame_left);
    tt_thread *t = tt_current();
    if (t->sock_pins || (t->sio & 3)) tt_sock_unwound(t, sp);   /* Winsock calls */
    if (__builtin_expect(__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED) != NULL, 0)) tt_wait_unwound(t, sp);
}
extern __thread uintptr_t tt_heap_noser;   /* kernel32_heap.cpp */
extern "C" bool tt_veh_fault_in_range(uintptr_t lo, uintptr_t hi)
{
    if (__builtin_expect(!veh_calls.n, 1)) return false;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_guest_rsp __attribute__((tls_model("local-exec")));
    if (tt_syscall_on_stack(sp)) {
        uintptr_t gsp = tt_sud_last_guest_rsp;
        if (gsp && !tt_syscall_on_stack(gsp)) sp = gsp;
    }
    for (size_t i = veh_calls.n; i > 0; i--) {
        if (frame_left(veh_calls.items[i - 1].sp, sp)) continue;
        uintptr_t fa = veh_calls.items[i - 1].fault_addr;
        if (fa && fa >= lo && fa < hi) return true;
    }
    return false;
}
extern "C" __attribute__((weak)) void __asan_unpoison_memory_region(const volatile void *addr, size_t size);
static void asan_unpoison_left_stack(uintptr_t sp)
{
    if (!__asan_unpoison_memory_region) return;
    uint8_t *teb = tt_teb();
    uintptr_t slo = 0, shi = 0, nlo = 0, nhi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    if (has_sys && tt_wine_frame_root && tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN > shi) shi = tt_wine_frame_root + TT_WINE_FRAME_ROOT_SPAN;
    bool has_ntb = tt_ntb_stack_bounds(&nlo, &nhi);
    if (has_sys && sp >= slo && sp <= shi) {
        if (sp > slo) __asan_unpoison_memory_region((const void *)slo, sp - slo);
        return;
    }
    if (has_ntb && sp >= nlo && sp <= nhi) {
        if (sp > nlo) __asan_unpoison_memory_region((const void *)nlo, sp - nlo);
        return;
    }
    stack_t ss = {};
    uintptr_t alo = 0, ahi = 0;
    if (sigaltstack(NULL, &ss) == 0 && ss.ss_sp && ss.ss_size) {
        alo = (uintptr_t)ss.ss_sp; ahi = alo + ss.ss_size;
        if (sp >= alo && sp <= ahi) {
            if (sp > alo) __asan_unpoison_memory_region((const void *)alo, sp - alo);
            return;
        }
    }
    if (teb) {
        uintptr_t lo = *(uintptr_t *)(teb + TEB_StackLimit), hi = *(uintptr_t *)(teb + TEB_StackBase);
        if (lo && hi && sp > lo && sp <= hi)
            __asan_unpoison_memory_region((const void *)lo, sp - lo);
    }
    if (has_sys && shi > slo) __asan_unpoison_memory_region((const void *)slo, shi - slo);
    if (has_ntb && nhi > nlo) __asan_unpoison_memory_region((const void *)nlo, nhi - nlo);
    if (ahi > alo) __asan_unpoison_memory_region((const void *)alo, ahi - alo);
}
static __attribute__((noinline, cold)) void tt_seh_frames_left_slow(uintptr_t sp)
{
    if (__builtin_expect(__asan_unpoison_memory_region != nullptr, 0)) asan_unpoison_left_stack(sp);
    if (__builtin_expect(tt_ntb_host_rec != nullptr, 0)) tt_ntb_frames_left(sp);
    if (__builtin_expect(tt_unwind_locks.n != 0 || tt_undos.top != tt_undos.e, 0)) unwind_locks_drop(sp);
    if (__builtin_expect(tt_unix_call_n != 0 || (tt_wine_frame_root && tt_thread_has_teb() && (*(const uintptr_t *)(tt_teb() + 0x378) < tt_wine_frame_root || *(const uint8_t *)(tt_teb() + 0x340) == 0u)), 0)) tt_unix_call_unwind(sp, frame_left);
    if (__builtin_expect(tt_crt_o.frame != 0, 0)) tt_crt_o_unwind(sp, frame_left);
    if (__builtin_expect(tt_heap_noser != 0, 0) && frame_left(tt_heap_noser, sp)) tt_heap_noser = 0;
    uintptr_t f = top_filter_frame;
    if (__builtin_expect(f != 0, 0) && frame_left(f, sp)) { top_filter_frame = 0; top_filter_fn = nullptr; top_filter_depth = 0; top_filter_unhandled = false; }
    uintptr_t ef = top_filter_exc_frame;
    if (__builtin_expect(ef != 0, 0) && frame_left(ef, sp)) { top_filter_exc_frame = 0; tt_top_filter_exc_leave(true); }
    /* guards whose frames the jump leaves (the program unwound or longjmp'ed out of a guarded call) */
    if (__builtin_expect(guards.n != 0, 0))
        while (guards.n && frame_left(guards.e[guards.n - 1].sp, sp)) guards.n--;
    if (__builtin_expect(nt_continue_apc_ctx != NULL, 0) && frame_left((uintptr_t)nt_continue_apc_ctx, sp)) nt_continue_apc_ctx = NULL;
    if (__builtin_expect(tt_special_run != 0, 0) && frame_left(tt_special_run, sp)) tt_special_run = 0;
    if (__builtin_expect(tt_sys_stack_lo != 0 && tt_sys_stack_cur != tt_sys_stack_top, 0)) tt_syscall_stack_unwind(sp);
    tt_thread *t = tt_current();
    if (__builtin_expect(t->special_apcs != NULL, 0)) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);   /* (it would have run at the end of the wait that is left) */
    if (__builtin_expect(__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED) != NULL, 0)) tt_wait_unwound(t, sp);
}
static inline void seh_frames_left_fast(uintptr_t sp)
{
    /* NEVER skip veh_calls.unwind(sp): VEH -> NtContinue holds a live RCU reader stripe. */
    if (__builtin_expect(veh_calls.n != 0, 0)) veh_calls.unwind(sp);
    tt_thread *t = tt_current();
    const uintptr_t active =
        (uintptr_t)__asan_unpoison_memory_region |
        (uintptr_t)tt_ntb_host_rec |
        (uintptr_t)tt_unwind_locks.n |
        ((uintptr_t)tt_undos.top ^ (uintptr_t)tt_undos.e) |
        (uintptr_t)tt_unix_call_n |
        (tt_wine_frame_root && tt_thread_has_teb() ? ((*(const uintptr_t *)(tt_teb() + 0x378) ^ tt_wine_frame_root) | (uintptr_t)(*(const uint8_t *)(tt_teb() + 0x340) ^ 1u)) : 0u) |
        tt_crt_o.frame |
        tt_heap_noser |
        top_filter_frame |
        top_filter_exc_frame |
        (uintptr_t)guards.n |
        (uintptr_t)nt_continue_apc_ctx |
        tt_special_run |
        (tt_sys_stack_lo ? (tt_sys_stack_cur ^ tt_sys_stack_top) : 0u) |
        (uintptr_t)t->special_apcs |
        (uintptr_t)__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED);
    if (__builtin_expect(active != 0, 0)) tt_seh_frames_left_slow(sp);
}
extern "C" void tt_seh_frames_left(uintptr_t sp)
{
    seh_frames_left_fast(sp);
}
void tt_seh_thread_exit(void)
{
    veh_thread_exit_common();
    dstack_s.drop_heap();
    ddepth = 0;
    if (__builtin_expect(tt_frame_trace, 0)) tt_frame_thread_exit();
}
static __attribute__((noinline)) LONG call_veh(veh *head, EXCEPTION_RECORD *rec, CONTEXT *ctx, void **handled_fn_out = nullptr)
{
    if (!__atomic_load_n(&veh_snap_cur[veh_list_idx(head)], __ATOMIC_ACQUIRE)) return 0;
    uintptr_t kued_ret_slot = 0;
    uintptr_t kued = (uintptr_t)__atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    if (kued && ctx && (uintptr_t)ctx > (uintptr_t)&kued_ret_slot && (uintptr_t)ctx - (uintptr_t)&kued_ret_slot < 0x100000u) {
        void *ret_p = NULL;
        if (tt_peek_ptr((const void *)((uintptr_t)ctx - 8), &ret_p) &&
            (uintptr_t)ret_p > kued && (uintptr_t)ret_p < kued + 0x40u)
            kued_ret_slot = (uintptr_t)ctx - 8;
    }
    extern void *tt_ntdll_veh_call_thunk(void);
    typedef LONG (WINAPI *veh_tramp_t)(veh_fn, EXCEPTION_POINTERS *, uintptr_t);
    veh_tramp_t tramp = (veh_tramp_t)tt_ntdll_veh_call_thunk();
    return call_veh_common(head, rec, ctx, handled_fn_out, [&](veh_fn fn, EXCEPTION_POINTERS *ep) -> LONG {
        uintptr_t ucall_slot[3];
        uint8_t *veh_teb = (tt_wine_frame_base && tt_thread_has_teb()) ? tt_teb() : nullptr;
        uintptr_t veh_teb378 = veh_teb ? *(const uintptr_t *)(veh_teb + 0x378) : 0u;
        uintptr_t veh_fstep = tt_wine_frame_step(veh_teb);
        uintptr_t veh_slo = 0;
        if (veh_teb) tt_syscall_stack_bounds(&veh_slo, nullptr);
        bool ucall_paused = __builtin_expect(
            tt_unix_call_depth != 0 ||
            (veh_teb && (tt_wine_frame_in_ucall(veh_teb378, tt_wine_frame_base, veh_slo, veh_fstep) ||
                         *(const uint8_t *)(veh_teb + 0x340) == 0u)), 0);
        if (__builtin_expect(ucall_paused, 0)) tt_unix_call_pause(ucall_slot, (uintptr_t)ucall_slot, ctx ? (uintptr_t)ctx->Rsp : 0u);
        LONG rr = (tramp && kued_ret_slot)
            ? tt_veh_enter((const void *)fn, ep, kued_ret_slot, (const void *)tramp)
            : tt_veh_enter(ep, NULL, 0, (const void *)fn);
        if (__builtin_expect(ucall_paused, 0)) tt_unix_call_unpause(ucall_slot);
        return rr;
    });
}

/* ------------------------------------------------------------------ phase 1 */

/* region: the no-suspend state at the raise, back when the filter continues the code (bug: it stayed 0, the code's
 * region left -1) */
/* RaiseException raises from kernelbase's "ret" (tt_raise_exception_impl): the logs name the caller too, the
 * return address on the context's stack (bug: every raised exception showed as kernelbase.dll+0x200000) */
extern "C" uintptr_t tt_raise_return_pc;   /* src/loader.cpp */
extern "C" uintptr_t tt_ntdll_fault_pc;    /* src/loader.cpp: "ret" in ntdll's nt_body page */
static void raise_caller(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, char *out, size_t n)
{
    out[0] = 0;
    uintptr_t pc = __atomic_load_n(&tt_raise_return_pc, __ATOMIC_ACQUIRE);
    uintptr_t ntpc = __atomic_load_n(&tt_ntdll_fault_pc, __ATOMIC_ACQUIRE);
    uintptr_t ea = (uintptr_t)rec->ExceptionAddress;
    bool match = (pc && ea == pc && ctx->Rip == pc) || (ntpc && ea == ntpc && ctx->Rip == ntpc);
    size_t ret;
    if (!match || !tt_seh_safe_read((uintptr_t)ctx->Rsp, &ret, sizeof ret)) return;
    ret = real_return(ret, ctx->Rsp);
    tt::module_loc loc = tt::locate_module_by_addr((const void *)ret);
    if (loc.found) snprintf(out, n, ", raised by %s+%#llx", loc.name, (unsigned long long)(ret - (uintptr_t)loc.base));
    else snprintf(out, n, ", raised by %#llx", (unsigned long long)ret);
}
/* A handler said "continue execution": the thread goes on through ntdll's NtContinue export, as Windows'
 * KiUserExceptionDispatcher does, so a program that rewrote or hooked that stub sees the call (the stub's builtin
 * restores the context; without stubs this is the builtin itself). Should a rewritten stub return, the context is
 * restored here. */
extern "C" void *tt_instr_continue;   /* instrcb.cpp */
static void __attribute__((noreturn)) continue_execution(CONTEXT *ctx, EXCEPTION_RECORD *rec)
{
    uintptr_t ucall_slot[3];
    uint8_t *cur_teb = (tt_wine_frame_base && tt_thread_has_teb()) ? tt_teb() : nullptr;
    uintptr_t cur_teb378 = cur_teb ? *(const uintptr_t *)(cur_teb + 0x378) : 0u;
    uintptr_t cur_fstep = tt_wine_frame_step(cur_teb);
    uintptr_t cur_slo = 0;
    if (cur_teb) tt_syscall_stack_bounds(&cur_slo, nullptr);
    bool ucall_paused = __builtin_expect(
        tt_unix_call_depth != 0 ||
        (cur_teb && (tt_wine_frame_in_ucall(cur_teb378, tt_wine_frame_base, cur_slo, cur_fstep) ||
                     *(const uint8_t *)(cur_teb + 0x340) == 0u)), 0);
    if (__builtin_expect(ucall_paused, 0)) tt_unix_call_pause(ucall_slot, (uintptr_t)ucall_slot, ctx ? (uintptr_t)ctx->Rsp : 0u);
    ((NTSTATUS (WINAPI *)(CONTEXT *, BOOLEAN))__atomic_load_n(&tt_instr_continue, __ATOMIC_ACQUIRE))(ctx, FALSE);
    if (__builtin_expect(ucall_paused, 0)) tt_unix_call_unpause(ucall_slot);
    tt_RtlRestoreContext(ctx, rec);
}
static inline bool retriable_continue(CONTEXT *c, bool retriable, DWORD64 orig_rip, DWORD64 orig_rsp)
{
    if (!retriable || c->Rip != orig_rip || c->Rsp != orig_rsp) return false;
    if ((c->ContextFlags & (CONTEXT_AMD64 | 0x10u)) == (CONTEXT_AMD64 | 0x10u) && tt_dr_need_restore(c)) tt_dr_restore(c);
    return true;
}
/* a host address for the logs: its object's name and the offset in it, NULL: not host code (no dladdr: lock-free) */
static const char *host_object(DWORD64 pc, DWORD64 *off, char *buf, size_t cap)
{
    struct dl_find_object o;
    if (pc < 0x10000 || _dl_find_object((void *)(uintptr_t)pc, &o) != 0 || !o.dlfo_link_map) return NULL;
    *off = pc - (DWORD64)o.dlfo_link_map->l_addr;
    return tt_host_object_name(o.dlfo_link_map->l_name, o.dlfo_map_start, buf, cap);
}
static void log_exec_av_diag(const char *tag, const EXCEPTION_RECORD *rec)
{
    void *icb = __atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE);
    veh_fn tf_cur = __atomic_load_n(&top_filter, __ATOMIC_ACQUIRE);
    uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
    uint32_t ic_dis = 0;
    uint64_t ic_prev_pc = 0;
    if (teb) {
        memcpy(&ic_dis, teb + 0x2ec, sizeof ic_dis);
        memcpy(&ic_prev_pc, teb + 0x2d8, sizeof ic_prev_pc);
    }
    size_t veh_n = 0;
    veh_fn veh_first = nullptr;
    {
        tt::ScopedRdLock l(veh_lock);
        for (veh *v = veh_list.flink; v != &veh_list; v = v->flink) { if (v->removed) continue; if (!veh_first) veh_first = (veh_fn)tt_decode_pointer((void *)v->func); veh_n++; }
    }
    uintptr_t kued = (uintptr_t)__atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    uint8_t kb[16] = {}, rb[16] = {};
    void *wow_exc = nullptr;
    bool k_ok = kued && tt_seh_safe_read(kued, kb, sizeof kb);
    if (k_ok && kb[0] == 0xFC && kb[1] == 0x48 && kb[2] == 0x8B && kb[3] == 0x05) {
        int32_t disp = 0;
        memcpy(&disp, kb + 4, 4);
        tt_seh_safe_read(kued + 8 + (intptr_t)disp, &wow_exc, sizeof wow_exc);
    }
    bool r_ok = kued && tt_seh_safe_read(kued + 0xE0, rb, sizeof rb);
    tt_log("  exec-av diag (%s at %p addr=%#llx): icb=%p teb.ic_dis=%u teb.ic_prev_pc=%#llx veh=%zu(first=%p) top_filter=%p kued=%#lx wow_exc=%p\n",
           tag, rec->ExceptionAddress, (unsigned long long)rec->ExceptionInformation[1],
           icb, (unsigned)ic_dis, (unsigned long long)ic_prev_pc, veh_n, (void *)veh_first,
           (void *)tf_cur, (unsigned long)kued, wow_exc);
    if (k_ok)
        tt_log("  kued[0..15]: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
               kb[0], kb[1], kb[2], kb[3], kb[4], kb[5], kb[6], kb[7],
               kb[8], kb[9], kb[10], kb[11], kb[12], kb[13], kb[14], kb[15]);
    if (r_ok)
        tt_log("  rtldisp[0..15]: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
               rb[0], rb[1], rb[2], rb[3], rb[4], rb[5], rb[6], rb[7],
               rb[8], rb[9], rb[10], rb[11], rb[12], rb[13], rb[14], rb[15]);
    if (tt_debug >= 2) {
        if (icb) {
            uint8_t ib[64] = {};
            if (tt_seh_safe_read((uintptr_t)icb, ib, sizeof ib)) {
                char hex[64 * 3 + 1];
                for (int i = 0; i < 64; i++) snprintf(hex + i * 3, 4, "%02x%s", ib[i], i < 63 ? " " : "");
                tt_log("  icb[0..63]: %s\n", hex);
            }
        }
        if (teb) {
            uint64_t ts[4] = {};
            if (tt_seh_safe_read((uintptr_t)(teb + 0x2d0), ts, sizeof ts))
                tt_log("  teb.ic[2d0..2ef]: %#llx %#llx %#llx %#llx\n",
                       (unsigned long long)ts[0], (unsigned long long)ts[1],
                       (unsigned long long)ts[2], (unsigned long long)ts[3]);
        }
        tt_module *nt = tt::with_module_by_name("ntdll.dll", [](tt_module *m) {
            return m && m->builtin ? m : nullptr;
        });
        void *rveh = nt ? tt_get_proc_address(nt, "RtlAddVectoredExceptionHandler", 0) : nullptr;
        uint8_t vb[16] = {};
        if (rveh && tt_seh_safe_read((uintptr_t)rveh, vb, sizeof vb))
            tt_log("  rveh@%p[0..15]: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                   rveh, vb[0], vb[1], vb[2], vb[3], vb[4], vb[5], vb[6], vb[7],
                   vb[8], vb[9], vb[10], vb[11], vb[12], vb[13], vb[14], vb[15]);
    }
}
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;
extern __thread uint32_t *tt_srw_writer;
extern __thread uint32_t *tt_srw_writer_lock;
struct nosuspend_region {
    int count, blocked;
    uintptr_t futex;
    uint32_t *srw_writer, *srw_lock;
};
static inline nosuspend_region region_save(void)
{
    nosuspend_region r = { tt_nosuspend, tt_ns_blocked, tt_blocked_futex, tt_srw_writer, tt_srw_writer_lock };
    if (r.srw_writer) {
        __atomic_add_fetch(r.srw_writer, 1u, __ATOMIC_SEQ_CST);
        if (r.srw_lock &&
            syscall(SYS_futex, r.srw_lock, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, NULL, 1u /* SRW_BIT_EXCL */) == 0)
            syscall(SYS_futex, r.srw_lock, FUTEX_WAKE_BITSET_PRIVATE, 0x7FFFFFFF, NULL, NULL, 2u /* SRW_BIT_SHARED */);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_srw_writer = NULL;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_srw_writer_lock = NULL;
    tt_blocked_futex = 0;
    tt_ns_blocked = 0;
    if (r.futex)
        syscall(SYS_futex, (uint32_t *)(r.futex & ~(uintptr_t)1u), (r.futex & 1u) ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend = 0;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    return r;
}
static inline void region_restore(const nosuspend_region &r, bool same_frame)
{
    tt_nosuspend = r.count;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (same_frame) {
        tt_srw_writer_lock = r.srw_lock;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_srw_writer = r.srw_writer;
        tt_blocked_futex = r.futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (r.srw_writer) __atomic_sub_fetch(r.srw_writer, 1u, __ATOMIC_SEQ_CST);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked = r.blocked;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}
extern bool tt_thread_start_frame_gone(void);   /* process.cpp */
enum class TopFilter { Ask, Skip };   /* (a type of its own: neither the exit code nor a bool can land there) */
static void unhandled(EXCEPTION_RECORD *rec, CONTEXT *ctx, const nosuspend_region &region, bool retriable = false, DWORD64 orig_rip = 0, DWORD64 orig_rsp = 0,
                      DWORD exit_code = 0, TopFilter filter = TopFilter::Ask)
{
    if (__builtin_expect(__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0, 0))
        tt_exit_process((int)rec->ExceptionCode);
    pe_look();
    EXCEPTION_POINTERS ep = { rec, ctx };
    if (check_resource_write(rec)) {
        region_restore(region, ctx->Rip == orig_rip && ctx->Rsp == orig_rsp);
        if (retriable_continue(ctx, retriable, orig_rip, orig_rsp)) return;
        continue_execution(ctx, rec);
    }
    if (rec->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION && rec->NumberParameters >= 2 && rec->ExceptionInformation[0] == 8)
        log_exec_av_diag("unhandled", rec);
    /* with a debugger: no top-level filter (UnhandledExceptionFilter says EXCEPTION_CONTINUE_SEARCH), the second chance
     * goes to the debugger; DBG_CONTINUE goes on at the context, anything else ends the process */
    if (tt_dbg_on) {
        if (tt_dbg_exception(rec, ctx, false, false)) {
            region_restore(region, ctx->Rip == orig_rip && ctx->Rsp == orig_rsp);
            if (retriable_continue(ctx, retriable, orig_rip, orig_rsp)) return;
            tt_RtlRestoreContext(ctx, NULL);
        }
    } else if (filter == TopFilter::Ask) {
        LONG tf = call_top_filter(&ep);
        if (tf == -1) {
            if (rec->ExceptionFlags & EXCEPTION_NONCONTINUABLE) {
                EXCEPTION_RECORD nr = { (DWORD)STATUS_NONCONTINUABLE_EXCEPTION, EXCEPTION_NONCONTINUABLE | 0x80u, NULL, rec->ExceptionAddress, 0, { 0 } };
                tt_RtlRaiseException(&nr);
            }
            call_veh(&vch_list, rec, ctx);
            region_restore(region, ctx->Rip == orig_rip && ctx->Rsp == orig_rsp);
            if (retriable_continue(ctx, retriable, orig_rip, orig_rsp)) return;
            continue_execution(ctx, rec);
        } else if (tf == 0 && tt_dbg_aedebug_launch() && tt_dbg_on) {
            if (tt_dbg_exception(rec, ctx, false, false)) {
                region_restore(region, ctx->Rip == orig_rip && ctx->Rsp == orig_rsp);
                if (retriable_continue(ctx, retriable, orig_rip, orig_rsp)) return;
                tt_RtlRestoreContext(ctx, NULL);
            }
        }
    }   /* EXCEPTION_CONTINUE_EXECUTION / AeDebug attach */
    { extern void tt_exit_decided(void); tt_exit_decided(); }
    tt::module_loc loc = tt::locate_module_by_addr(rec->ExceptionAddress);
    char by[128]; raise_caller(rec, ctx, by, sizeof by);
    const char *cname = tt_seh_code_name(rec->ExceptionCode);
    DWORD64 hoff = 0;   /* a fault of the runtime's own code (fault_handler) names the host object */
    char hbuf[128];
    if (!loc.found) if (const char *h = host_object((DWORD64)rec->ExceptionAddress, &hoff, hbuf, sizeof hbuf)) { loc.found = true; snprintf(loc.name, sizeof loc.name, "%s", h); loc.base = (uint8_t *)rec->ExceptionAddress - hoff; }
    if (rec->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION && rec->NumberParameters >= 2) {
        const void *fa = (const void *)(uintptr_t)rec->ExceptionInformation[1];
        tt_log("unhandled exception %#x (%s) at %p (%s+%#lx%s): %s of address %#llx\n",
               rec->ExceptionCode, cname, rec->ExceptionAddress, loc.found ? loc.name : "?",
               loc.found ? (unsigned long)((uint8_t *)rec->ExceptionAddress - loc.base) : 0ul, by,
               rec->ExceptionInformation[0] == 8 ? "execute" : rec->ExceptionInformation[0] ? "write" : "read",
               (unsigned long long)rec->ExceptionInformation[1]);
        if (tt_debug) {
            struct { void *base, *abase; DWORD aprot; TT_PAD64(p0) SIZE_T size; DWORD state, prot, type; TT_PAD64(p1) } mbi = {};
            DWORD err = 0;
            if (tt_virtual_query(fa, &mbi, sizeof mbi, &err))
                tt_log("  VirtualQuery(%p): base=%p abase=%p size=%#zx state=%#x prot=%#x type=%#x\n",
                       fa, mbi.base, mbi.abase, (size_t)mbi.size, (unsigned)mbi.state, (unsigned)mbi.prot, (unsigned)mbi.type);
            tt_log("  regs: rax=%#llx rcx=%#llx rdx=%#llx rbx=%#llx rsp=%#llx rbp=%#llx rsi=%#llx rdi=%#llx r8=%#llx r9=%#llx r10=%#llx r11=%#llx\n",
                   (unsigned long long)ctx->Rax, (unsigned long long)ctx->Rcx, (unsigned long long)ctx->Rdx, (unsigned long long)ctx->Rbx,
                   (unsigned long long)ctx->Rsp, (unsigned long long)ctx->Rbp, (unsigned long long)ctx->Rsi, (unsigned long long)ctx->Rdi,
                   (unsigned long long)ctx->R8, (unsigned long long)ctx->R9, (unsigned long long)ctx->R10, (unsigned long long)ctx->R11);
            size_t spw[8] = {};
            int nsp = (int)(tt_seh_safe_read_partial((uintptr_t)ctx->Rsp, spw, sizeof spw) / sizeof spw[0]);
            if (nsp > 0) {
                char sl[512]; int slen = snprintf(sl, sizeof sl, "  [rsp]:");
                for (int i = 0; i < nsp && slen < (int)sizeof sl - 64; i++) {
                    tt::module_loc sm = tt::locate_module_by_addr((void *)spw[i]);
                    if (sm.found) slen += snprintf(sl + slen, sizeof sl - slen, " %s+%#lx", sm.name, (unsigned long)(spw[i] - (uintptr_t)sm.base));
                    else slen += snprintf(sl + slen, sizeof sl - slen, " %#lx", (unsigned long)spw[i]);
                }
                tt_log("%s\n", sl);
            }
            uintptr_t code_at = (uintptr_t)rec->ExceptionAddress ? (uintptr_t)rec->ExceptionAddress : (nsp > 0 && spw[0] >= 16 ? spw[0] - 16 : 0);
            if (code_at >= 16) {
                uint8_t pre[16] = {};
                uintptr_t pre_at = code_at - 16;
                size_t pre_n = 16;
                if (!tt_seh_safe_read(pre_at, pre, pre_n)) {
                    size_t off = (size_t)(code_at & 4095u);
                    if (off > 0 && off < 16 && tt_seh_safe_read(code_at - off, pre, off)) {
                        pre_at = code_at - off;
                        pre_n = off;
                    } else pre_n = 0;
                }
                if (pre_n > 0) {
                    char pl[128]; int plen = snprintf(pl, sizeof pl, "  code@%#lx (RIP-%zu):", (unsigned long)pre_at, pre_n);
                    for (size_t i = 0; i < pre_n && plen < (int)sizeof pl - 4; i++)
                        plen += snprintf(pl + plen, sizeof pl - plen, " %02x", pre[i]);
                    tt_log("%s\n", pl);
                }
            }
            uint8_t cb[16] = {};
            if (code_at && tt_seh_safe_read_partial(code_at, cb, sizeof cb) >= 8) {
                tt_log("  code@%#lx: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                       (unsigned long)code_at, cb[0], cb[1], cb[2], cb[3], cb[4], cb[5], cb[6], cb[7],
                       cb[8], cb[9], cb[10], cb[11], cb[12], cb[13], cb[14], cb[15]);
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

#include "host_walk.h"
/* Titania's host frames above ctx have no .pdata: caller is the context of the program frame that called them, found with
 * their DWARF CFI. false: there is none (a thread's or fiber's start), or no usable CFI. */
static __thread unsigned host_walks;   /* tests/callback_exceptions_1440.c */
static __attribute__((noinline, cold)) bool host_ctx_caller(const CONTEXT *ctx, CONTEXT *caller, tt_host_walk_note *note = nullptr)
{
    host_walks++;
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile bool found = false;
    *caller = *ctx;
    if (sigsetjmp(jb, 0) == 0) {   /* without the mask (a system call for each exception): fault_handler gives it back when it jumps */
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        found = tt_host_ctx_caller(ctx, caller, note);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    return found;
}
/* A walk (either phase) that leaves a callback of the program meets the API that called it: it goes on in the program's
 * frame that called the API, as Windows' walks on through user32 or ntdll (bug: it ended there, no __try around EnumWindows,
 * SendMessage, InitOnceExecuteOnce... was ever reached). Costs normal calls nothing. What the API holds across the callback
 * goes back with tt_unwind_entries_drop. */
static bool host_stop(const CONTEXT *ctx, CONTEXT *caller, tt_host_walk_note *note) { *note = {}; return host_exec_code(ctx->Rip) && host_ctx_caller(ctx, caller, note); }
/* a dispatcher context kept in the host frames between ctx and caller comes before the caller. A handler's or an unwind's
 * lies above the innermost call of a handler that the walk met: those below it are over (dstack_dead). */
static bool dstack_nearer(int *level, const CONTEXT *ctx, const CONTEXT *caller, const tt_host_walk_note *note)
{
    const uintptr_t eh = note->eh_sp ? note->eh_sp : caller->Rsp;
    for (; *level > 0; --*level) {
        uintptr_t e = (uintptr_t)dstack_ctx(*level - 1);
        unsigned tag = (uintptr_t)dstack_at(*level - 1) & 3;
        if (!((tag == 1 || tag == 2) && e >= ctx->Rsp && e < eh)) return (e >= ctx->Rsp && e < caller->Rsp) || frame_left(e, caller->Rsp);
    }
    return false;
}
/* the same without a walk: ctx is the return of the entry's latest call into the program, or (first) that of a language
 * handler's own unwind */
static bool dstack_next(int level, const CONTEXT *ctx, bool first)
{
    if (level <= 0) return false;
    uintptr_t low = dstack_low_at(level - 1);
    return low == 1 ? first && ctx->Rsp <= (uintptr_t)dstack_ctx(level - 1)
                    : ctx->Rsp == low && (ctx->Rip == (DWORD64)tt_eh_call_ret || ctx->Rip == (DWORD64)tt_cxx_call_funclet_ret);
}
/* Is the function that entered the guard r still on the stack at ctx? A jump nobody reports leaves guards behind, and what
 * lies there now need not have overwritten them. No usable CFI: yes. */
static __attribute__((noinline, cold)) bool guard_live(const CONTEXT *ctx, const guard_rec *r)
{
    CONTEXT at = *ctx, caller;
    if (!host_exec_code(at.Rip)) { if (!peek_ret(at.Rsp, &at.Rip)) return true; at.Rsp += 8; }   /* RaiseException's own frame */
    tt_host_walk_note note = { r->sp, 0, 0 };
    host_ctx_caller(&at, &caller, &note);
    return !note.at_ret || note.at_ret == r->ret || r->ret == tt_stack_overflow_magic();   /* (the call itself had used up the stack) */
}
/* the guard that takes an exception whose phase-1 walk reached host code at rsp, at dispatcher nesting level: only the
 * innermost guard of this stack set at that nesting whose call is below it, when its filter accepts, the host frames
 * between the stop and the guard are the guard's own call (no program frame among them: host_caller, the next one, lies
 * above it; without usable CFI no program return address) and they hold no no-suspend region (a lock: the jump would leave it held).
 * Enclosing guards also catch exceptions that unwound through a nested API or declining inner guard (SE-6b, Win11 26100 sweep143). */
static const guard_rec *guard_for(EXCEPTION_RECORD *rec, const CONTEXT *orig, const CONTEXT *at, int level, int held, const CONTEXT *host_caller)
{
    const DWORD64 rsp = at->Rsp;
    for (unsigned i = guards.n; i--;) {
        const guard_rec *r = &guards.e[i];
        seh_guard *g = r->g;
        if (!on_this_stack(r->sp)) continue;   /* another stack's call */
        if (!g) {   /* a tt::KernelCallback */
            if (r->ddepth == level && r->sp >= rsp && (!host_caller || frame_left(r->sp, host_caller->Rsp)) && guard_live(at, r)) return r;
            if (r->ddepth < level) return nullptr;
            continue;
        }
        if (r->sp < orig->Rsp || g->sp != r->sp) continue;           /* left without a jump we saw */
        if (g->ddepth > level) continue;                             /* inside a handler the walk has left */
        if (g->ddepth < level) return nullptr;
        if (g->sp < rsp) continue;                                   /* below current host stop (e.g. declined inner guard) */
        if (host_caller && !frame_left(g->sp, host_caller->Rsp)) return nullptr;
        if (!guard_live(at, r)) continue;
        if (g->filter && !g->filter(rec, g->fctx)) continue;
        DWORD64 scan_end = g->call_sp && g->call_sp <= g->sp ? g->call_sp : g->sp;
        /* Skip the 32-byte Win64 shadow space [rsp, rsp+0x20) allocated by the host caller of the
         * guest callback: it holds uninitialized stack bytes or spilled arguments, never an enclosing
         * program frame's return address (which lies above that host function's frame). */
        for (DWORD64 a = (rsp & ~7ull) + 0x20; !host_caller && a < scan_end; a += 8) {
            DWORD64 v = 0;
            if (!peek_u64((const void *)a, &v)) return nullptr;
            if (program_return(v) && tt_after_call(v)) {
                static int logged;
                if (!logged++) tt_log("tt_seh_guard: exception %#x passes program frames above an API call: not caught\n", rec->ExceptionCode);
                return nullptr;
            }
        }
        if (held > g->nosuspend) {
            static int logged;
            if (!logged++) tt_log("tt_seh_guard: host frames hold a lock: exception %#x not caught\n", rec->ExceptionCode);
            return nullptr;
        }
        return r;
    }
    return nullptr;
}
/* phase 2 for a guard: unwind the program frames from the raise point up to the host code where phase 1 met the
 * guard (the same walk, through the same dispatcher contexts), then jump to the guard */
static void __attribute__((noreturn)) guard_catch(seh_guard *g, EXCEPTION_RECORD *rec, const CONTEXT *orig, int level)
{
    rec->ExceptionFlags |= EXCEPTION_UNWINDING;
    CONTEXT ctx = *orig;
    tt_walk_module walk_mod;
    for (size_t steps = walk_limit(); steps; steps--) {
        DISPATCHER_CONTEXT dc = { 0 };
        CONTEXT next;
        if (!unwind_step(UNW_FLAG_UHANDLER, &ctx, &next, &dc, true, false, &walk_mod)) {
            level = dstack_live(level, ctx.Rsp);
            tt_host_walk_note note;
            if (!(level > g->ddepth && dstack_next(level, &ctx, false)) && host_stop(&ctx, &next, &note) && frame_left(next.Rsp, g->sp) && !(level > g->ddepth && dstack_nearer(&level, &ctx, &next, &note))) { ctx = next; continue; }
            if (level > g->ddepth) { --level; if (((uintptr_t)dstack_at(level) & 3) == 3) dstack_resolve_lazy(level, &ctx); else ctx = *dstack_ctx(level); continue; }
            break;
        }
        if (!stack_ok(dc.EstablisherFrame)) break;
        if (dc.LanguageHandler) {
            dc.TargetIp = 0;
            dc.ContextRecord = &ctx;
            unwind_frame frame = { ctx, &dc };   /* resume point for a collided unwind */
            ddepth = level;
            uintptr_t *low = dstack_push((CONTEXT *)((uintptr_t)&frame.ctx | 1));
            unwind_calls_left((uintptr_t)dc.EstablisherFrame);
            tt_eh_call(rec, (void *)dc.EstablisherFrame, &ctx, &dc, (void *)dc.LanguageHandler, low);
            ddepth = level;
            rec->ExceptionFlags &= ~(EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND);
        }
        if (!next.Rip) {
            if (level > g->ddepth) { --level; if (((uintptr_t)dstack_at(level) & 3) == 3) dstack_resolve_lazy(level, &ctx); else ctx = *dstack_ctx(level); continue; }
            break;
        }
        ctx = next;
    }
    ddepth = g->ddepth;
    tt_nosuspend = g->nosuspend; tt_ns_blocked = g->ns_blocked;
    g->code = rec->ExceptionCode;
    tt_seh_frames_left(g->sp);
    tt_thread *t = tt_current();
    if (t->sock_pins || (t->sio & 3)) tt_sock_unwound(t, g->sp);   /* Winsock calls below the guard end */
    longjmp(g->jb, 1);
}
/* What an exception, a callback or an unwind in progress on a fiber's stack needs, while another fiber runs. The lists of what runs
 * on that stack too (bug: thread-wide, one fiber's return cut another's entries off, and an exception on one stopped at the other's) */
struct seh_fiber_slot {
    bool used;   /* false: nothing in progress, every count is 0 */
    dstack_buf dstack;
    int ddepth;
    CONTEXT *nt_continue_apc_ctx;
    uintptr_t special_run;
    CONTEXT *host_fault_ctx, *host_fault_resume;
    veh_call_stack veh_calls;
    uintptr_t top_filter_frame;
    uintptr_t top_filter_exc_frame;
    veh_fn top_filter_fn;
    int top_filter_depth;
    bool top_filter_unhandled;
    guard_list guards;
    tt_undo_list undos;
    tt_pin_list pins;
    tt_unwind_list unwind_locks;
};
static __thread bool fiber_no_memory;   /* for the next switch: tests/callback_exceptions_1440.c */
extern "C" void tt_undo_ready(void);   /* seh_host_unwind.cpp */
static __attribute__((always_inline)) inline void fiber_swap_fields(seh_fiber_slot *s)
{
    int da = ddepth > 0 ? std::min((int)DSTACK_INLINE, ddepth) : 0;
    int db = s->ddepth > 0 ? std::min((int)DSTACK_INLINE, s->ddepth) : 0;
    if (!db) {
        for (int i = 0; i < da; i++) { s->dstack.inl.ctx[i] = dstack_s.inl.ctx[i]; s->dstack.inl.low[i] = dstack_s.inl.low[i]; }
    } else if (!da) {
        for (int i = 0; i < db; i++) { dstack_s.inl.ctx[i] = s->dstack.inl.ctx[i]; dstack_s.inl.low[i] = s->dstack.inl.low[i]; }
    } else {
        int n = std::max(da, db);
        for (int i = n; i-- > 0;) { std::swap(s->dstack.inl.ctx[i], dstack_s.inl.ctx[i]); std::swap(s->dstack.inl.low[i], dstack_s.inl.low[i]); }
    }
    std::swap(s->dstack.extra, dstack_s.extra);
    std::swap(s->dstack.extra_cap, dstack_s.extra_cap);
    std::swap(s->ddepth, ddepth);
    std::swap(s->nt_continue_apc_ctx, nt_continue_apc_ctx);
    std::swap(s->special_run, tt_special_run);
    std::swap(s->host_fault_ctx, host_fault_ctx);
    std::swap(s->host_fault_resume, host_fault_resume);
    veh_calls.swap_with(s->veh_calls);
    std::swap(s->top_filter_frame, top_filter_frame);
    std::swap(s->top_filter_exc_frame, top_filter_exc_frame);
    std::swap(s->top_filter_fn, top_filter_fn);
    std::swap(s->top_filter_depth, top_filter_depth);
    std::swap(s->top_filter_unhandled, top_filter_unhandled);
    std::swap(s->guards, guards);
    tt_undo_swap(s->undos);
    tt_pin_swap(s->pins);
    tt_unwind_locks_swap(s->unwind_locks);
}
static __attribute__((noinline, cold)) void fiber_swap_oom(void)
{
    seh_fiber_slot lost = {};
    tt_nosuspend_enter();
    fiber_swap_fields(&lost);
    lost.veh_calls.drop_all();
    tt_nosuspend_leave();
    if (lost.top_filter_exc_frame) tt_top_filter_exc_leave(true);
    tt_undo_run_at_end(lost.undos, lost.pins, lost.unwind_locks);
    lost.dstack.drop_heap();
    lost.undos.drop();
    free(lost.pins.e);
    free(lost.guards.e);
}
[[gnu::no_stack_protector]] static __attribute__((noinline)) seh_fiber_slot *fiber_swap_used(seh_fiber_slot *slot, bool used)
{
    if (__builtin_expect(!slot, 0)) {
        if (!__builtin_expect(fiber_no_memory, false)) slot = (seh_fiber_slot *)calloc(1, sizeof *slot);
        fiber_no_memory = false;
        if (__builtin_expect(!slot, 0)) { fiber_swap_oom(); return nullptr; }
    } else if (__builtin_expect(fiber_no_memory, false)) {
        fiber_no_memory = false;
    }
    fiber_swap_fields(slot);
    slot->used = used;
    return slot;
}
/* to: what the fiber switched to left here, or NULL; returns the same for the one switched away from. Nearly always neither has anything
 * in progress, and the lists' memory stays with the thread (bug: 1.2 KB copied three times at every switch) */
extern "C" void *tt_seh_fiber_swap(void *to)
{
    auto *slot = (seh_fiber_slot *)to;
    const bool used = ddepth > 0 || guards.n || veh_calls.n || nt_continue_apc_ctx || tt_special_run || host_fault_ctx || top_filter_frame || top_filter_exc_frame || tt_undos.top != tt_undos.e || tt_pins.n != 0 || tt_unwind_locks.n != 0;
    if (__builtin_expect(used || (slot && slot->used), 0)) slot = fiber_swap_used(slot, used);
    if (__builtin_expect(!tt_undos.e, 0)) tt_undo_ready();   /* calls in progress may have lost their entries: no memory */
    return slot;
}
extern "C" void tt_seh_fiber_free(void *raw)
{
    auto *s = (seh_fiber_slot *)raw;
    if (s->top_filter_exc_frame) tt_top_filter_exc_leave(true);
    tt_undo_run_at_end(s->undos, s->pins, s->unwind_locks);
    s->veh_calls.drop_all();
    s->dstack.drop_heap();
    s->undos.drop();
    free(s->pins.e);
    free(s->guards.e);
    free(raw);
}
/* TODO(153): rpcrt4's NDR server call path (wip/rpcndr, not on main yet) runs the server routine under this guard.
 * Rule (include/titania.h): no Titania lock or no-suspend region held between here and the program code; one held
 * makes the guard decline (logged), the exception is unhandled. */
/* Isolates the guarded call below tt_seh_guard's own frame so guard_for() scans only frames
 * inside fn(arg), never callee-saved registers spilled by tt_seh_guard from an outer caller. */
static void __attribute__((noinline)) guard_invoke(void (*fn)(void *), void *arg, uintptr_t *call_sp)
{
    *call_sp = (uintptr_t)__builtin_frame_address(0);
    fn(arg);
}
bool __attribute__((noinline)) tt_seh_guard(void (*fn)(void *), void *arg, tt_seh_filter_fn filter, void *fctx, DWORD *code)
{
    seh_guard g;
    g.sp = (uintptr_t)__builtin_frame_address(0);
    g.nosuspend = tt_nosuspend; g.ns_blocked = tt_ns_blocked;
    g.filter = filter; g.fctx = fctx; g.code = 0; g.call_sp = 0;
    guard_enter(&g, __builtin_return_address(0));
    if (setjmp(g.jb)) {
        guard_pop(g.sp);
        if (code) *code = ((volatile seh_guard *)&g)->code;
        return false;
    }
    guard_invoke(fn, arg, &g.call_sp);
    guard_pop(g.sp);
    return true;
}

static void pe_frames(CONTEXT ctx, char *line, int *len, int cap, bool ret0);
/* host_resume: the program frame above the host code that raises (host_raise_caller) */
/* the dispatch's trace lines (TITANIA_DEBUG): out of dispatch_exception's frame, which the vectored handlers run below */
static __attribute__((noinline, cold)) void log_dispatch(EXCEPTION_RECORD *rec, CONTEXT *orig)
{
    tt::module_loc loc = tt::locate_module_by_addr(rec->ExceptionAddress);
    char where[224] = "";
    char by[128]; raise_caller(rec, orig, by, sizeof by);
    if (loc.found) snprintf(where, sizeof where, " (%s+%#llx%s)", loc.name, (unsigned long long)((uint8_t *)rec->ExceptionAddress - loc.base), by);
    if (rec->ExceptionCode == 0xC0000005 && rec->NumberParameters >= 2)
        tt_log("dispatching exception %#x at %p%s, %s %#llx\n", rec->ExceptionCode, rec->ExceptionAddress, where,
               rec->ExceptionInformation[0] == 1 ? "write to" : rec->ExceptionInformation[0] == 8 ? "execute at" : "read of",
               (unsigned long long)rec->ExceptionInformation[1]);
    else tt_log("dispatching exception %#x at %p%s\n", rec->ExceptionCode, rec->ExceptionAddress, where);
    tt_seh_log_details(rec);
    if (tt_debug >= 2 && rec->ExceptionCode == 0xC0000005 && rec->NumberParameters >= 2 && rec->ExceptionInformation[0] == 8) {
        static int dumped_exec_av;
        if (!__atomic_exchange_n(&dumped_exec_av, 1, __ATOMIC_RELAXED)) {
            const uint8_t *k = (const uint8_t *)__atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
            uint8_t b[16] = { 0 };
            bool ok = k != NULL;
            for (int i = 0; ok && i < 16; i++) ok = tt_peek_u8(k + i, &b[i]);
            uint64_t wow_val = 0;
            const void *wow_slot = NULL;
            bool wow_ok = false;
            if (ok && b[0] == 0xFC && b[1] == 0x48 && b[2] == 0x8B && b[3] == 0x05) {
                int32_t disp = 0;
                memcpy(&disp, b + 4, 4);
                wow_slot = k + 8 + (intptr_t)disp;
                int64_t tmp = 0;
                if (tt_peek_i64(wow_slot, &tmp)) { wow_val = (uint64_t)tmp; wow_ok = true; }
            }
            tt_log("  first exec AV: kued=%p [%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x] Wow64PrepareForException@%p=%#llx(ok=%d)\n",
                   (const void *)k, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
                   wow_slot, (unsigned long long)wow_val, (int)wow_ok);
        }
    }
    if (tt_debug >= 2 && rec->ExceptionCode == 0xC0000005 && rec->NumberParameters >= 2 &&
        rec->ExceptionInformation[0] == 8 && rec->ExceptionInformation[1] == 0) {
        uint64_t ret = 0;
        bool ret_ok = tt_seh_safe_read((uintptr_t)orig->Rsp, &ret, sizeof ret);
        char caller_buf[160] = "?";
        if (ret_ok) {
            tt::module_loc cm = tt::locate_module_by_addr((void *)(uintptr_t)ret);
            if (cm.found)
                snprintf(caller_buf, sizeof caller_buf, "%s+%#llx (%#llx)",
                         cm.name, (unsigned long long)(ret - (uint64_t)(uintptr_t)cm.base), (unsigned long long)ret);
            else
                snprintf(caller_buf, sizeof caller_buf, "%#llx", (unsigned long long)ret);
        }
        uint8_t pre[16] = {};
        size_t pre_n = 0;
        if (ret_ok && ret >= 16) {
            if (tt_seh_safe_read((uintptr_t)(ret - 16), pre, 16)) {
                pre_n = 16;
            } else {
                size_t off = (size_t)(ret & 4095u);
                if (off > 0 && off < 16 && tt_seh_safe_read((uintptr_t)(ret - off), pre, off))
                    pre_n = off;
            }
        }
        char pre_buf[64] = "";
        int plen = 0;
        for (size_t i = 0; i < pre_n && plen < (int)sizeof pre_buf - 4; i++)
            plen += snprintf(pre_buf + plen, sizeof pre_buf - plen, "%s%02x", i ? " " : "", pre[i]);
        tt_log("  exec@0 caller=%s pre16=[%s] rax=%#llx rcx=%#llx rdx=%#llx r8=%#llx r9=%#llx rbx=%#llx rsi=%#llx rdi=%#llx rsp=%#llx\n",
               caller_buf, pre_buf,
               (unsigned long long)orig->Rax, (unsigned long long)orig->Rcx, (unsigned long long)orig->Rdx,
               (unsigned long long)orig->R8, (unsigned long long)orig->R9, (unsigned long long)orig->Rbx,
               (unsigned long long)orig->Rsi, (unsigned long long)orig->Rdi, (unsigned long long)orig->Rsp);
        uint8_t pre48[48] = {};
        size_t p48_n = 0;
        if (ret_ok && ret >= 48) {
            if (tt_seh_safe_read((uintptr_t)(ret - 48), pre48, 48)) p48_n = 48;
            else {
                size_t off = (size_t)(ret & 4095u);
                if (off > 0 && off < 48 && tt_seh_safe_read((uintptr_t)(ret - off), pre48, off)) p48_n = off;
            }
        }
        if (p48_n > pre_n) {
            char p48_buf[160] = "";
            int l48 = 0;
            for (size_t i = 0; i < p48_n && l48 < (int)sizeof p48_buf - 4; i++)
                l48 += snprintf(p48_buf + l48, sizeof p48_buf - l48, "%s%02x", i ? " " : "", pre48[i]);
            tt_log("  exec@0 pre%zu=[%s]\n", p48_n, p48_buf);
        }
        auto log_mem64 = [](const char *tag, uint64_t addr, const uint8_t *b, size_t n) {
            char hx[196] = "", asc[68] = "", u16[36] = "";
            int hl = 0;
            for (size_t i = 0; i < n && hl < (int)sizeof hx - 4; i++)
                hl += snprintf(hx + hl, sizeof hx - hl, "%s%02x", i ? " " : "", b[i]);
            for (size_t i = 0; i < n && i < 64; i++)
                asc[i] = (b[i] >= 0x20 && b[i] < 0x7f) ? (char)b[i] : '.';
            size_t un = 0;
            for (size_t i = 0; i + 1 < n && un < 32; i += 2) {
                uint16_t ch = (uint16_t)(b[i] | ((uint16_t)b[i + 1] << 8));
                if (!ch) break;
                u16[un++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
            }
            tt_log("  exec@0 %s[%#llx]: hex=[%s] ascii=\"%s\" u16=\"%s\"\n",
                   tag, (unsigned long long)addr, hx, asc, u16);
        };
        if (orig->Rcx >= 0x10000u) {
            uint8_t rb[64] = {};
            size_t rn = 0;
            if (tt_seh_safe_read((uintptr_t)orig->Rcx, rb, sizeof rb)) rn = sizeof rb;
            else {
                size_t rem = 4096u - (size_t)(orig->Rcx & 4095u);
                if (rem > 0 && rem < sizeof rb && tt_seh_safe_read((uintptr_t)orig->Rcx, rb, rem)) rn = rem;
            }
            if (rn) {
                log_mem64("rcx", orig->Rcx, rb, rn);
                uint64_t p0 = 0;
                if (rn >= 8) memcpy(&p0, rb, 8);
                if (p0 >= 0x10000u && p0 < 0x0000800000000000ull) {
                    uint8_t pb[64] = {};
                    if (tt_seh_safe_read((uintptr_t)p0, pb, sizeof pb))
                        log_mem64("*rcx", p0, pb, sizeof pb);
                }
            }
        }
        if (ret_ok && ret >= 0x10000u) {
            uint8_t post[16] = {};
            if (tt_seh_safe_read((uintptr_t)ret, post, sizeof post)) {
                char post_buf[64] = "";
                int pl = 0;
                for (size_t i = 0; i < sizeof post && pl < (int)sizeof post_buf - 4; i++)
                    pl += snprintf(post_buf + pl, sizeof post_buf - pl, "%s%02x", i ? " " : "", post[i]);
                tt_log("  exec@0 post16=[%s]\n", post_buf);
            }
        }
    }
    if (rec->ExceptionCode == 0xC0000005 && rec->NumberParameters >= 2 && rec->ExceptionInformation[0] == 8) {
        static int dumped_exec_av_icb;
        if (__atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE) &&
            !__atomic_exchange_n(&dumped_exec_av_icb, 1, __ATOMIC_RELAXED))
            log_exec_av_diag("first-post-icb", rec);
    }
    if (rec->ExceptionCode == 0xe06d7363u && tt_debug >= 2)
        tt_log("  cxx exception last_error=%u\n", (unsigned)tt_get_last_error());
    if (rec->ExceptionCode == 0x80000003 || (rec->ExceptionCode & 0xF0000000) == 0xC0000000 || getenv("TITANIA_RELAY")) {   /* breakpoints and errors: where from */
        char line[1024]; int len = snprintf(line, sizeof line, "  stack:");
        pe_frames(*orig, line, &len, (int)sizeof line, false);
        tt_log("%s\n", line);
        extern void tt_relay_dump(int n);
        static int dumps;   /* breakpoints and writes to NULL (Chromium's CHECK crashes): the calls that led there */
        bool deliberate = rec->ExceptionCode == 0x80000003 || (rec->ExceptionCode == 0xC0000005 && rec->NumberParameters >= 2 && rec->ExceptionInformation[0] == 1 && rec->ExceptionInformation[1] == 0);
        if (rec->ExceptionCode != 0x406d1388u && (deliberate || getenv("TITANIA_RELAY")) && __atomic_fetch_add(&dumps, 1, __ATOMIC_RELAXED) < 4) tt_relay_dump(200);
    }
    if (rec->ExceptionCode == 0xC0000005) {   /* likely callers: module addresses on the stack (PAGE_GUARD-safe) */
        size_t stk[96];
        size_t nw = tt_seh_safe_read_partial((uintptr_t)orig->Rsp, stk, sizeof stk) / sizeof stk[0];
        char line[512]; int len = 0, found = 0;
        for (size_t i = 0; i < nw && found < 8; i++) {
            tt::module_loc cm = tt::locate_module_by_addr((void *)stk[i]);
            if (!cm.found || cm.builtin) continue;
            len += snprintf(line + len, sizeof line - len, " %s+%#llx", cm.name, (unsigned long long)(stk[i] - (DWORD64)cm.base));
            found++;
            if (len > 440) break;
        }
        if (found) tt_log("  stack:%s\n", line);
    }
}
/* phase 1's frame walk, after the vectored handlers: its contexts (several KB) are not yet on the stack while those run.
 * Split across dispatch_frames (df, ~1.4 KiB) and dispatch_frames_walk (ctx + next, ~2.6 KiB) so neither prologue
 * allocates >= 4 KiB and can skip a single-page PAGE_GUARD stack growth boundary (H17E-9-DISPATCH-FRAMES). */
static __attribute__((noinline, cold)) void raise_noncontinuable_p1(void *addr, int level)
{
    /* Win11 x64 raises it afresh (RtlRaiseStatus): software-originated, no nested record (x86 keeps one) */
    EXCEPTION_RECORD nr = { (DWORD)STATUS_NONCONTINUABLE_EXCEPTION, EXCEPTION_NONCONTINUABLE | 0x80u, NULL, addr, 0, { 0 } };
    ddepth = level;
    tt_RtlRaiseException(&nr);
}
static __attribute__((noinline)) void dispatch_frames_walk(EXCEPTION_RECORD *rec, CONTEXT *orig, CONTEXT *resume, nosuspend_region region, bool retriable,
                                                           bool shown, DWORD64 orig_rip, DWORD64 orig_rsp, tt_exc_bt_guard &bt_guard,
                                                           dispatch_frame &df, uintptr_t *low, int level, int start)
{
    CONTEXT ctx = *orig, next;
    ctx.ContextFlags &= ~0x40u;
    /* true: a callback the kernel makes on Windows ends here, and the unhandled filter continued the exception */
    auto guarded = [&](const guard_rec *g, int from) {
        if (!g) return false;
        if (g->g) guard_catch(g->g, rec, orig, from);
        ddepth = level;
        unhandled(rec, orig, region, retriable, orig_rip, orig_rsp, 0xC000041Du /* STATUS_FATAL_USER_CALLBACK_EXCEPTION */);
        return true;
    };
    /* A fault of host code: the host frames come first. A tt_seh_guard among them (host code only between the fault and
     * the guard: marshalling that reads the program's pointers) takes it at the guard's own nesting, then the program's
     * frames from 'resume'. Bug: 'resume' counted as a nesting level, so such a guard never matched and the handlers
     * of the program above the API call got what the builtin turns into an error code. */
    if (resume) {
        if (guarded(guard_for(rec, orig, orig, level, region.count, resume), level)) return;
        ctx = *resume;
        /* contexts kept in the host frames it skips (a TT_SEH_PASS_API export's caller: 'resume' again) are behind it */
        while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < ctx.Rsp) level--;
    }
    DISPATCHER_CONTEXT *collided = NULL;   /* a running unwind's frame comes next */
    DWORD64 nested_limit = 0;              /* highest NestedFrame EstablisherFrame (EXCEPTION_NESTED_CALL scope) */
    TopFilter filter = TopFilter::Ask;     /* the handler of the thread's first frame calls the top-level filter: not when that was cleared */
    bool same = false;                     /* next equals ctx */
    tt_walk_module walk_mod;
    for (size_t steps = walk_limit(); steps; steps--) {
        DISPATCHER_CONTEXT dc = { 0 };
        bool ok_ = unwind_step(UNW_FLAG_EHANDLER, &ctx, &next, &dc, true, same, &walk_mod);
        same = false;
        if (tt_debug > 1 && shown) {
            static unsigned seh_p1_n;
            extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
            if (tt_trace_budget_of(&seh_p1_n, "SEH unwind walk", 500))
                tt_log("  p1 pc=%#llx ok=%d frame=%#llx handler=%p\n", (unsigned long long)ctx.Rip, ok_, (unsigned long long)dc.EstablisherFrame, (void *)dc.LanguageHandler);
        }
        if (!ok_) {
            if (ctx.Rip == (DWORD64)tt_cxx_call_funclet_ret) tt_cxx_left_call(ctx.Rsp, rec->ExceptionCode);
            level = dstack_live(level, ctx.Rsp);
            if (!dstack_next(level, &ctx, false)) {
                tt_host_walk_note note;
                bool host = host_stop(&ctx, &next, &note);
                if (guarded(guard_for(rec, orig, &ctx, level, region.count, host ? &next : nullptr), start)) return;   /* a builtin's tt_seh_guard */
                if (host && !dstack_nearer(&level, &ctx, &next, &note)) { ctx = next; collided = NULL; continue; }
            }
            if (level > 0) {
                --level;
                if (dstack_p1_step(level, &ctx, &collided, &rec->ExceptionFlags, &nested_limit))
                    while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < ctx.Rsp) level--;
                continue;
            }
            break;
        }
        if (!stack_ok(dc.EstablisherFrame)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
        /* Clear EXCEPTION_NESTED_CALL once the walk moves strictly above NestedFrame (Windows RtlDispatchException). */
        if (nested_limit && dc.EstablisherFrame > nested_limit) {
            rec->ExceptionFlags &= ~EXCEPTION_NESTED_CALL;
            nested_limit = 0;
        }
        take_collided(&dc, collided);
        collided = NULL;
        const bool asked = dc.LanguageHandler;
        while (dc.LanguageHandler) {
            /* the frame's caller's context, as on Windows (RtlDispatchException passes the context it unwound to) */
            dc.ContextRecord = &next;
            df.p1_caller = &next;
            df.nested_frame = dc.EstablisherFrame;
            df.nested_in = (rec->ExceptionFlags & EXCEPTION_NESTED_CALL) != 0;
            EXCEPTION_DISPOSITION r = (EXCEPTION_DISPOSITION)(uintptr_t)tt_eh_call(rec, (void *)dc.EstablisherFrame, orig, &dc, (void *)dc.LanguageHandler, low);
            df.p1_caller = NULL;
            df.nested_frame = 0;
            df.nested_in = false;
            if (r == ExceptionContinueExecution) {
                if (rec->ExceptionFlags & EXCEPTION_NONCONTINUABLE)
                    raise_noncontinuable_p1(rec->ExceptionAddress, level);
                ddepth = level;
                call_veh(&vch_list, rec, orig);
                region_restore(region, orig->Rip == orig_rip && orig->Rsp == orig_rsp);
                if (retriable_continue(orig, retriable, orig_rip, orig_rsp)) return;
                bt_guard.pop();
                continue_execution(orig, rec);
            }
            if (r == ExceptionCollidedUnwind) {
                /* The handler named the frame to go on with in the dispatcher context (ControlPc, FunctionEntry,
                 * EstablisherFrame, LanguageHandler, HandlerData) and that frame's own context in its ContextRecord
                 * (as an unwind's dispatcher context has it): as Windows, call that handler now and walk on from
                 * the frame's caller. The .NET
                 * Framework's stubs that a managed fault is redirected through do this to put the faulting frame,
                 * with its registers, back on the walk (bug: the disposition was reported as invalid and the walk
                 * went on through the stub's own frames, so the catch resumed with the stub's registers). */
                if (!dc.ContextRecord) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
                next = *dc.ContextRecord;
                if (dc.FunctionEntry) {
                    void *hd; DWORD64 fr; bool ok = false;
                    virtual_unwind(UNW_FLAG_NHANDLER, dc.ImageBase, dc.ControlPc, dc.FunctionEntry, &next, &hd, &fr, NULL, NULL, &ok);
                    if (!ok) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
                }
                else if (peek_ret(next.Rsp, &next.Rip)) next.Rsp += 8;   /* a leaf */
                else { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }   /* (bug: the walk went on from the named frame's own context) */
                /* the jump may leave nested dispatches below the named frame: their contexts are gone, as RtlRestoreContext
                 * drops them (bug: a later host stop went back down into one and walked frames already passed) */
                while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < next.Rsp) level--;
                if (tt_debug > 1 && shown) {
                    static unsigned seh_p1c_n;
                    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
                    if (tt_trace_budget_of(&seh_p1c_n, "SEH unwind walk", 500))
                        tt_log("  p1 collided: pc=%#llx frame=%#llx handler=%p\n", (unsigned long long)dc.ControlPc, (unsigned long long)dc.EstablisherFrame, (void *)dc.LanguageHandler);
                }
                if (!stack_ok(dc.EstablisherFrame)) { rec->ExceptionFlags |= EXCEPTION_STACK_INVALID; break; }
                continue;
            }
            if (r == ExceptionNestedException) {
                rec->ExceptionFlags |= EXCEPTION_NESTED_CALL;
                if (dc.EstablisherFrame > nested_limit) nested_limit = dc.EstablisherFrame;
                break;
            }
            if (r != ExceptionContinueSearch)
                tt_log("exception handler returned invalid disposition %d\n", r);
            if (nested_limit && dc.EstablisherFrame >= nested_limit) {
                rec->ExceptionFlags &= ~EXCEPTION_NESTED_CALL;
                nested_limit = 0;
            }
            break;
        }
        if (rec->ExceptionFlags & EXCEPTION_STACK_INVALID) break;
        if (!next.Rip) {
            if (guarded(guard_for(rec, orig, &next, level, region.count, nullptr), start)) return;
            if (level > 0) {
                --level;
                if (dstack_p1_step(level, &ctx, &collided, &rec->ExceptionFlags, &nested_limit))
                    while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < ctx.Rsp) level--;
                continue;
            }
            if (tt_thread_start_frame_gone()) filter = TopFilter::Skip;
            break;
        }
        if (asked) ctx = next; else unwound(&ctx, &next);
        same = true;
    }
    ddepth = level;
    unhandled(rec, orig, region, retriable, orig_rip, orig_rsp, 0, filter);
}
static __attribute__((noinline)) void dispatch_frames(EXCEPTION_RECORD *rec, CONTEXT *orig, CONTEXT *resume, nosuspend_region region, bool retriable,
                                                      bool shown, DWORD64 orig_rip, DWORD64 orig_rsp, tt_exc_bt_guard &bt_guard)
{
    int level = ddepth = dstack_live(ddepth, orig->Rsp, true);
    if (resume) dstack_push(resume);   /* dropped with the frames below it (RtlRestoreContext) */
    int start = ddepth;   /* (a guard's phase 2 goes from the fault through 'resume', as nested walks do) */
    /* private copy: handlers may hand 'orig' to RtlUnwindEx as its scratch ContextRecord;
     * tag 2 tracks Windows x64 NestedFrame + runaway guard for nested Phase-1 exceptions. */
    dispatch_frame df;
    df.raise_ctx = *orig;
    df.raise_ctx.ContextFlags &= ~0x40u;   /* copies have no XSTATE behind them (unwind contexts never do, as on Windows) */
    df.p1_caller = NULL;
    df.nested_frame = 0;
    df.nested_in = false;
    uintptr_t *low = dstack_push((CONTEXT *)((uintptr_t)&df | 2));
    dispatch_frames_walk(rec, orig, resume, region, retriable, shown, orig_rip, orig_rsp, bt_guard, df, low, level, start);
}
/* Runs on the faulting thread's stack, as Windows' KiUserExceptionDispatcher does: the vectored handlers get as little of
 * it below the fault as there (Go keeps 4 KB under each goroutine's stack guard for that and throws "exception dispatched
 * below goroutine stack bottom" past it; bug: the walk's contexts made this frame 7 KB). The walk is dispatch_frames. */
static __attribute__((noinline, cold)) void trace_veh_disp(DWORD code, DWORD64 orig_rip, const CONTEXT *ctx, const void *handler, LONG veh_r)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned veh_disp_n;
    if (!tt_trace_budget(&veh_disp_n, "VEH disposition")) return;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    char fn0[96], fn1[96], hnm[96];
    tt_code_name((const void *)orig_rip, fn0, sizeof fn0);
    tt_code_name((const void *)ctx->Rip, fn1, sizeof fn1);
    tt_code_name(handler, hnm, sizeof hnm);
    tt_log("VEH 0x%08x at 0x%llx (%s) handler=%s -> disp=%ld (%s) Rip=0x%llx (%s) rax=0x%llx rcx=0x%llx rdx=0x%llx rbx=0x%llx\n",
           (unsigned)code, (unsigned long long)orig_rip, fn0, hnm, (long)veh_r,
           veh_r == -1 ? "CONTINUE_EXECUTION" : "CONTINUE_SEARCH",
           (unsigned long long)ctx->Rip, fn1,
           (unsigned long long)ctx->Rax, (unsigned long long)ctx->Rcx,
           (unsigned long long)ctx->Rdx, (unsigned long long)ctx->Rbx);
}
static __thread const EXCEPTION_RECORD *p1_logged_rec;
static __thread const EXCEPTION_RECORD *kued_dbg_done_rec;
static void __attribute__((noreturn)) raise_via_kued(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh);
static void dispatch_exception(EXCEPTION_RECORD *rec, CONTEXT *orig, bool int3 = false, bool retriable = false, CONTEXT *host_resume = NULL)
{
    bool skip_dbg = (kued_dbg_done_rec == rec);
    if (skip_dbg) kued_dbg_done_rec = nullptr;
    tt_exc_bt_guard bt_guard(orig, (uintptr_t)__builtin_frame_address(0),
                             TEB_FIELD(ULONG_PTR, TEB_StackLimit), TEB_FIELD(ULONG_PTR, TEB_StackBase));
    /* The program's handlers run from here. A fault inside one of Titania's no-suspend regions (a bad pointer
     * handed to an API) must not leave the counter raised while they run, or for the life of the thread when
     * one of them unwinds: SuspendThread then never really stopped this thread again. It goes back up only
     * when a handler continues the faulting code. */
    nosuspend_region region = region_save();
    CONTEXT *resume = host_resume;   /* (the record lies behind the context in the fault's frame only) */
    if (__builtin_expect(host_fault_ctx != NULL, 0)) {
        if (host_fault_ctx == orig && (uint8_t *)rec == (uint8_t *)orig + FAULT_FRAME_REC) resume = host_fault_resume;
        host_fault_ctx = NULL;
    }
    if (region.count && tt_suspend_pending) tt_nosuspend_leave_slow();
    { extern void tt_term_fault(void); tt_term_fault(); }
    /* (not OutputDebugString's own: debug_string logs the text; W+A calls in turn defeated the repeat suppression) */
    if (__builtin_expect(tt_frame_trace, 0)) tt_frame_count(TT_CALL_EXCEPTION);
    const bool shown = tt_debug && rec->ExceptionCode != 0x40010006 && rec->ExceptionCode != 0x4001000A && tt_exc_log_this(rec);   /* (a repeat's walk lines go with its first lines) */
    if (shown) log_dispatch(rec, orig);
    struct P1RecGuard {
        const EXCEPTION_RECORD *prev;
        P1RecGuard(const EXCEPTION_RECORD *r) : prev(p1_logged_rec) { p1_logged_rec = r; }
        ~P1RecGuard() { p1_logged_rec = prev; }
    } p1_rec_guard(rec);
    DWORD64 orig_rip = orig->Rip, orig_rsp = orig->Rsp;
    /* a debugger's first chance, before the vectored handlers (KiDispatchException); DBG_CONTINUE goes on at the context */
    if (!skip_dbg && tt_dbg_on) {
        if (tt_dbg_exception(rec, orig, true, int3)) {
            region_restore(region, orig->Rip == orig_rip && orig->Rsp == orig_rsp);
            if (retriable_continue(orig, retriable, orig_rip, orig_rsp)) return;
            bt_guard.pop();
            tt_RtlRestoreContext(orig, NULL);
        }
        orig->ContextFlags &= ~0xF8000000u;   /* never leak CONTEXT_EXCEPTION_REQUEST/REPORTING into user handlers */
    }
    void *veh_hit = nullptr;
    LONG veh_r = call_veh(&veh_list, rec, orig, &veh_hit);
    if (__builtin_expect(tt_debug >= 2 && veh_hit &&
            (rec->ExceptionCode == 0xC0000096u ||
             rec->ExceptionCode == 0x80000004u || (rec->ExceptionCode == 0xC0000005u && veh_r == -1)), 0))
        trace_veh_disp(rec->ExceptionCode, orig_rip, orig, veh_hit, veh_r);
    if (veh_r == -1) {
        call_veh(&vch_list, rec, orig); region_restore(region, orig->Rip == orig_rip && orig->Rsp == orig_rsp);
        if (retriable_continue(orig, retriable, orig_rip, orig_rsp)) return;
        bt_guard.pop();
        continue_execution(orig, rec);
    }
    dispatch_frames(rec, orig, resume, region, retriable, shown, orig_rip, orig_rsp, bt_guard);
}

static void capture_debug_context(CONTEXT *ctx)
{
    ctx->DebugControl = 0;
    if (__builtin_expect(__atomic_load_n(&tt_dr_ever_set, __ATOMIC_ACQUIRE) != 0, 0) && tt_thread_has_teb()) tt_dr_get(tt_current(), ctx);
    else {
        ctx->Dr0 = ctx->Dr1 = ctx->Dr2 = ctx->Dr3 = ctx->Dr6 = ctx->Dr7 = 0;
        ctx->LastBranchToRip = ctx->LastBranchFromRip =
            ctx->LastExceptionToRip = ctx->LastExceptionFromRip = 0;
    }
    ctx->ContextFlags |= CONTEXT_AMD64 | 0x10u /* CONTEXT_DEBUG_REGISTERS */;
}

/* An exception the runtime raises itself under an API the program called (EnterCriticalSection on a bad
 * LockSemaphore, HeapAlloc with HEAP_GENERATE_EXCEPTIONS, RpcRaiseException, RtlRaiseStatus): the context captured by
 * RaiseException is in host code, whose frames have no .pdata, so the frame walk found no __try of the program (bug:
 * only vectored handlers saw it). As for a hardware fault in host code the walk goes on in the program's frame that
 * called the API (out). The context itself stays: a handler that continues goes back into the runtime's
 * code. Not under a runtime lock (the API was called by the runtime): a handler of the program would leave it held,
 * as for a fault there (tt_host_fault_fatal). Not for the debug output codes: Windows raises those under a handler
 * of its own, only vectored handlers see them. */
bool tt_host_call_caller(CONTEXT *out);   /* seh_host_unwind.cpp */
static __attribute__((noinline, cold)) bool host_raise_caller(DWORD code, const CONTEXT *ctx, CONTEXT *out)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    if (tt_nosuspend || code == 0x40010006 /* DBG_PRINTEXCEPTION_C */ || code == 0x4001000A /* DBG_PRINTEXCEPTION_WIDE_C */) return false;
    host_walks++;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile bool found = false;
    *out = *ctx;
    if (sigsetjmp(jb, 0) == 0) {   /* without the mask (a system call for each exception): fault_handler gives it back when it jumps */
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        found = tt_host_call_caller(out);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    return found;
}
static __attribute__((noinline, cold)) bool dstack_resolve_lazy(int i, CONTEXT *out)
{
    CONTEXT *slot = dstack_ctx(i);
    alignas(16) CONTEXT resolved;
    if (host_ctx_caller(slot, &resolved)) {
        *slot = resolved;
        dstack_at(i) = slot;
        *out = resolved;
        return true;
    }
    slot->Rip = 0;
    dstack_at(i) = slot;
    *out = *slot;
    return false;
}
/* TT_SEH_PASS_API's stubs (seh_asm.S SEH_PASS): the program's context at its call of the export goes on the dispatcher
 * stack while the export runs, so a walk that meets the export's host frames goes on in the program's frame that called
 * it, as Windows' walks on through ucrtbase (bug: a C++ exception thrown by qsort's comparator found no catch, the
 * CRT called terminate()). An unwind that leaves drops it with the frames below it (RtlRestoreContext). */
/* ctx: a stub of seh_asm.S read the return address itself, maybe after its own frame had used up the stack */
static inline void real_rip(CONTEXT *ctx) { ctx->Rip = real_return(ctx->Rip, ctx->Rsp - 8); }
extern "C" WINAPI __attribute__((no_stack_protector)) int tt_seh_host_call_enter(CONTEXT *caller)
{
    int d = ddepth;
    real_rip(caller);
    dstack_push(caller);
    return d;
}
extern "C" WINAPI void tt_seh_host_call_leave(int depth) { ddepth = depth; }
struct tt_apc_dstack_guard { int prev_ddepth; CONTEXT *prev_continue_ctx; CONTEXT caller; };
extern "C" __attribute__((visibility("hidden"))) bool tt_seh_apc_enter(tt_apc_dstack_guard *g)
{
    g->prev_ddepth = ddepth;
    g->prev_continue_ctx = nt_continue_apc_ctx;
    nt_continue_apc_ctx = NULL;
    if (g->prev_continue_ctx) {
        g->caller = *g->prev_continue_ctx;
        g->caller.ContextFlags &= ~0x40u;
        dstack_push(&g->caller);
        return true;
    }
    return tt_nosuspend != 0;   /* false -> caller captures live host CONTEXT for lazy tag-3 unwind */
}
/* util/apc_due.h. A jump nobody reports (__builtin_longjmp) leaves the mark behind: it is over when sp is above it or its place was used again.
 * (Also from the stop handler) */
static WINAPI __attribute__((noinline, cold)) bool special_apc_busy_slow(uintptr_t sp, uintptr_t run)
{
    size_t held = 0;
    if (!sp) sp = (uintptr_t)__builtin_frame_address(0);
    if (frame_left(run, sp) || !tt_peek_word((const size_t *)run, &held) || held != run) {
        tt_special_run = 0;
        return false;
    }
    return true;
}
extern "C" WINAPI TT_NOSP bool tt_special_apc_busy(uintptr_t sp)
{
    uintptr_t run = tt_special_run;
    if (__builtin_expect(!run, 1)) return false;
    return special_apc_busy_slow(sp, run);
}
/* the calling thread's special APCs, which interrupted the program at c: walks and exceptions that leave a routine go on there */
void tt_special_apcs_at(CONTEXT *c)
{
    extern void tt_run_special_apcs(void);   /* sync.cpp */
    CONTEXT *prev = nt_continue_apc_ctx;
    nt_continue_apc_ctx = c;
    tt_run_special_apcs();
    nt_continue_apc_ctx = prev;
}
extern "C" __attribute__((visibility("hidden"))) void tt_seh_apc_push_lazy(tt_apc_dstack_guard *g)
{
    dstack_push((CONTEXT *)((uintptr_t)&g->caller | 3));
}
extern "C" __attribute__((visibility("hidden"))) void tt_seh_apc_leave(tt_apc_dstack_guard *g)
{
    ddepth = g->prev_ddepth;
    nt_continue_apc_ctx = g->prev_continue_ctx;
}
/* caller: room for the program's frame when the runtime called (host_raise_caller), else NULL: a raise of the program does not have it on its stack */
static inline __attribute__((always_inline)) void raise_exception(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx, const uint8_t *ymmh, CONTEXT *caller)
{
    CONTEXT *resume = caller && host_raise_caller(code, ctx, caller) ? caller : NULL;
    tt_xstate_raise(ctx, ymmh);   /* no debug registers: Win11 x64 hands a raise's context over without them */
    /* raised from inside RaiseException, as on Windows, not from the caller: the context is at kernelbase's "ret"
     * with the return address on the stack (bug: ExceptionAddress was the caller's, and the .NET Framework took a
     * managed fault that clr.dll re-raises for a fault of its own and failed fast on every NullReferenceException) */
    if (uintptr_t pc = __atomic_load_n(&tt_raise_return_pc, __ATOMIC_ACQUIRE)) { ctx->Rip = pc; ctx->Rsp -= 8; }
    /* Win11 x64 RaiseException marks the record EXCEPTION_SOFTWARE_ORIGINATE (0x80): handlers see 0x80 / 0x81 */
    EXCEPTION_RECORD rec = { code, (flags & EXCEPTION_NONCONTINUABLE) | 0x80u, NULL, (void *)ctx->Rip, 0, { 0 } };
    if (nargs > EXCEPTION_MAXIMUM_PARAMETERS) nargs = EXCEPTION_MAXIMUM_PARAMETERS;
    if (args) { rec.NumberParameters = nargs; memcpy(rec.ExceptionInformation, args, nargs * sizeof(ULONG_PTR)); }
    dispatch_exception(&rec, ctx, false, false, resume);
}
static __attribute__((noinline)) WINAPI void raise_program(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx, const uint8_t *ymmh) { raise_exception(code, flags, nargs, args, ctx, ymmh, NULL); }
static __attribute__((noinline)) WINAPI void raise_host(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx, const uint8_t *ymmh) { CONTEXT caller; raise_exception(code, flags, nargs, args, ctx, ymmh, &caller); }
extern "C" WINAPI void tt_raise_exception_impl(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx)
{
    tt_step_raise(); tt_tls_pointer_check();
    alignas(16) uint8_t ymmh_buf[256];
    const uint8_t *ymmh = tt_xstate_raise_ymmh(ymmh_buf);
    pe_look();   /* (before the walk through host frames) */
    real_rip(ctx);
    if (host_exec_code(ctx->Rip)) raise_host(code, flags, nargs, args, ctx, ymmh);
    else raise_program(code, flags, nargs, args, ctx, ymmh);
}

/* Retriable variant for builtin functions that raise Win32 faults from a PE caller's context:
 * returns if a handler returns EXCEPTION_CONTINUE_EXECUTION without redirecting Rip/Rsp so the
 * builtin can retry the faulting memory access (e.g. after PAGE_GUARD or VirtualProtect in VEH).
 * fault_pc overrides the default kernelbase return stub (e.g. tt_ntdll_fault_pc for ntdll!MD5*). */
extern "C" WINAPI void tt_raise_exception_retriable(DWORD code, DWORD flags, DWORD nargs, const ULONG_PTR *args, CONTEXT *ctx, uintptr_t fault_pc)
{
    tt_step_raise();
    capture_debug_context(ctx);
    uintptr_t pc = fault_pc ? fault_pc : __atomic_load_n(&tt_raise_return_pc, __ATOMIC_ACQUIRE);
    if (pc) { ctx->Rip = pc; ctx->Rsp -= 8; }
    EXCEPTION_RECORD rec = { code, flags & EXCEPTION_NONCONTINUABLE, NULL, (void *)ctx->Rip, 0, { 0 } };
    if (nargs > EXCEPTION_MAXIMUM_PARAMETERS) nargs = EXCEPTION_MAXIMUM_PARAMETERS;
    if (args) { rec.NumberParameters = nargs; memcpy(rec.ExceptionInformation, args, nargs * sizeof(ULONG_PTR)); }
    dispatch_exception(&rec, ctx, false, true);
}

static __attribute__((noinline)) WINAPI void rtl_raise(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    alignas(16) uint8_t ymmh_buf[256];
    const uint8_t *ymmh = tt_xstate_raise_ymmh(ymmh_buf);
    pe_look();
    real_rip(ctx);
    CONTEXT caller, *resume = host_exec_code(ctx->Rip) && host_raise_caller(rec->ExceptionCode, ctx, &caller) ? &caller : NULL;
    if (!rec->ExceptionAddress) rec->ExceptionAddress = (void *)ctx->Rip;
    /* Win11 x64 RtlRaiseException calls NtRaiseException (routing through KiUserExceptionDispatcher and
     * decrementing Rip on STATUS_BREAKPOINT) when PEB->BeingDebugged != 0 or a debugger is attached;
     * otherwise it dispatches directly in user mode without entering KiUserExceptionDispatcher. */
    bool being_debugged = tt_peb && *(volatile uint8_t *)(tt_peb + PEB_BeingDebugged) != 0;
    if (!resume && (being_debugged || tt_dbg_on))
        raise_via_kued(rec, ctx, ymmh);
    tt_xstate_raise(ctx, ymmh);
    dispatch_exception(rec, ctx, false, false, resume);
}
extern "C" WINAPI void tt_rtl_raise_impl(EXCEPTION_RECORD *rec, CONTEXT *ctx) { tt_step_raise(); tt_tls_pointer_check(); rtl_raise(rec, ctx); }

/* ------------------------------------------------------------------ phase 2 */

/* an unwind that cannot reach its target: a longjmp's (tt_longjmp_c) still lands, by the raw jump it was before, when
 * host frames without unwind tables or a jmp_buf whose Frame is no frame (old mingw: its rsp) are in the way. Else
 * returns: the process ends, as RtlUnwindEx's does. */
static void unwind_longjmp_lost(const EXCEPTION_RECORD *rec, void *retval)
{
    if (rec->ExceptionCode != STATUS_LONGJUMP_ || rec->NumberParameters < 1 || !rec->ExceptionInformation[0]) return;
    if (tt_debug) tt_log("longjmp: the unwind to the setjmp frame is lost, jumping there directly\n");
    longjmp_direct((void *)rec->ExceptionInformation[0], (int)(intptr_t)retval);
}

static void __attribute__((noreturn)) unwind_raise(DWORD code, EXCEPTION_RECORD *rec)
{
    EXCEPTION_RECORD nr = { code, EXCEPTION_NONCONTINUABLE | 0x80u, rec, rec ? rec->ExceptionAddress : nullptr, 0, { 0 } };
    tt_RtlRaiseException(&nr);
    tt_exit_process((int)code);
}
extern "C" WINAPI void tt_rtl_unwind_impl(void *end_frame, void *target_ip, EXCEPTION_RECORD *rec, void *retval, CONTEXT *ctx_param, void *history, CONTEXT *captured)
{
    /* (each CONTEXT here is 1.2 KB of the program's stack, which a C++ throw needs beside the dispatcher's: no copy that is not needed) */
    EXCEPTION_RECORD local_rec;
    CONTEXT *context = ctx_param ? ctx_param : captured;
    real_rip(captured);
    if (!rec) {
        memset(&local_rec, 0, sizeof local_rec);
        local_rec.ExceptionCode = (DWORD)STATUS_UNWIND; local_rec.ExceptionAddress = (void *)captured->Rip;
        rec = &local_rec;
    }
    rec->ExceptionFlags |= EXCEPTION_UNWINDING | (end_frame ? 0 : EXCEPTION_EXIT_UNWIND);
    if (ctx_param) *context = *captured;
    int level = ddepth = dstack_live(ddepth, captured->Rsp, true);
    DISPATCHER_CONTEXT *collided = NULL;   /* the unwind this one collided with: its frame comes next */
    bool reached = false;
    /* Budget direct RtlUnwindEx/longjmp p2 logging (which bypassed Phase-1 tt_exc_log_this) per thread. */
    bool log_p2 = false;
    if (__builtin_expect(tt_debug > 1, 0)) {
        log_p2 = (rec == p1_logged_rec) ? !tt_exc_suppressed(rec) : tt_exc_log_this(rec);
    }
    /* A plain (tag-0) entry resumes a program frame: as phase 1, entries kept below its Rsp are behind it (a host fault
     * in a TT_SEH_PASS_API export: 'resume', then the stub's copy of the same caller). Bug: the caller's frames were
     * unwound twice, running its __finally blocks and destructors again. */
    auto pop = [&] {
        --level;
        if (((uintptr_t)dstack_at(level) & 3) == 3) {
            dstack_resolve_lazy(level, context);
            collided = NULL;
        } else {
            *context = *dstack_ctx(level);
            collided = dstack_dc(level);
        }
        if (!((uintptr_t)dstack_at(level) & 3) && context->Rip)
            while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < context->Rsp) level--;
    };
    bool first = true, same = false;   /* same: next equals *context */
    CONTEXT next;
    tt_walk_module walk_mod;
    for (size_t steps = walk_limit(); steps; steps--, first = false) {
        DISPATCHER_CONTEXT dc = { 0 };
        bool ok_ = unwind_step(UNW_FLAG_UHANDLER, context, &next, &dc, true, same, &walk_mod);
        same = false;
        if (log_p2) {
            static unsigned seh_p2_n;
            extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
            if (tt_trace_budget_of(&seh_p2_n, "SEH unwind walk", 500))
                tt_log("  p2 pc=%#llx ok=%d frame=%#llx target=%p level=%d\n", (unsigned long long)context->Rip, ok_, (unsigned long long)dc.EstablisherFrame, end_frame, level);
        }
        if (!ok_) {
            level = dstack_live(level, context->Rsp);
            tt_host_walk_note note;
            if (!dstack_next(level, context, first) && host_stop(context, &next, &note) && !dstack_nearer(&level, context, &next, &note)) { *context = next; collided = NULL; continue; }
            if (level > 0) { pop(); continue; }
            if (!end_frame) { reached = true; break; }   /* EXCEPTION_EXIT_UNWIND: end of stack reached */
            unwind_longjmp_lost(rec, retval);
            tt_log("RtlUnwindEx: target frame %p not found on the stack\n", end_frame);
            unwind_raise((DWORD)STATUS_INVALID_UNWIND_TARGET, rec);
        }
        if (!stack_ok(dc.EstablisherFrame)) {   /* as phase 1: a frame off this thread's stack ends the walk */
            unwind_longjmp_lost(rec, retval);
            tt_log("RtlUnwindEx: frame %#llx is not on the stack\n", (unsigned long long)dc.EstablisherFrame);
            unwind_raise(0xC0000028u /* STATUS_BAD_STACK */, rec);
        }
        if (end_frame && dc.EstablisherFrame > (DWORD64)end_frame) {
            unwind_longjmp_lost(rec, retval);
            tt_log("RtlUnwindEx: walked past target frame (%#llx > %p)\n", (unsigned long long)dc.EstablisherFrame, end_frame);
            unwind_raise((DWORD)STATUS_INVALID_UNWIND_TARGET, rec);
        }
        /* collided unwind: the target stays this unwind's */
        if (take_collided(&dc, collided)) rec->ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
        collided = NULL;
        const bool asked = dc.LanguageHandler;
        if (asked) {
        again:
            if (dc.EstablisherFrame == (DWORD64)end_frame) rec->ExceptionFlags |= EXCEPTION_TARGET_UNWIND;
            dc.TargetIp = (DWORD64)target_ip;
            dc.ContextRecord = context;
            dc.HistoryTable = history;
            unwind_frame frame = { *context, &dc };   /* resume point for a collided unwind */
            ddepth = level;
            uintptr_t *low = dstack_push((CONTEXT *)((uintptr_t)&frame.ctx | 1));
            unwind_calls_left((uintptr_t)dc.EstablisherFrame);
            EXCEPTION_DISPOSITION r = (EXCEPTION_DISPOSITION)(uintptr_t)tt_eh_call(rec, (void *)dc.EstablisherFrame, context, &dc, (void *)dc.LanguageHandler, low);
            ddepth = level;
            rec->ExceptionFlags &= ~(EXCEPTION_TARGET_UNWIND | EXCEPTION_COLLIDED_UNWIND);
            if (r == ExceptionCollidedUnwind && dc.ContextRecord && dc.LanguageHandler) {
                /* as phase 1 (see dispatch_exception): the handler named another frame, with its own context in
                 * ContextRecord; as Windows, its unwind handler runs now (EXCEPTION_COLLIDED_UNWIND set) and the
                 * unwind goes on from its caller. Bug: the disposition was ignored and the unwind went on through
                 * the .NET Framework's redirect stub, whose registers the catch then resumed with. */
                if (dc.ContextRecord != context) *context = *dc.ContextRecord;
                context->Rip = dc.ControlPc;
                next = *context;
                void *hd = NULL;
                /* the handler's EstablisherFrame stays, as Windows' RtlUnwindEx keeps it (bug: the unwound one replaced it) */
                DWORD64 fr;
                if (dc.FunctionEntry) {
                    bool ok = false;
                    virtual_unwind(UNW_FLAG_NHANDLER, dc.ImageBase, dc.ControlPc, dc.FunctionEntry, &next, &hd, &fr, NULL, NULL, &ok);
                    if (!ok) {
                        tt_log("RtlUnwindEx: collided frame unwind failed at pc %#llx rsp %#llx\n", (unsigned long long)dc.ControlPc, (unsigned long long)context->Rsp);
                        unwind_raise(0xC0000028u /* STATUS_BAD_STACK */, rec);
                    }
                } else {
                    DWORD64 ret;
                    if (!peek_ret(context->Rsp, &ret)) {   /* (bug: the unwind ended at the target with these registers) */
                        tt_log("RtlUnwindEx: collided frame's stack %#llx is not readable\n", (unsigned long long)context->Rsp);
                        unwind_raise(0xC0000028u /* STATUS_BAD_STACK */, rec);
                    }
                    next.Rip = ret; next.Rsp += 8;
                }
                while (level > 0 && on_this_stack((uintptr_t)dstack_ctx(level - 1)) && (uintptr_t)dstack_ctx(level - 1) < next.Rsp) level--;   /* as phase 1 */
                if (log_p2) {
                    static unsigned seh_p2c_n;
                    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
                    if (tt_trace_budget_of(&seh_p2c_n, "SEH unwind walk", 500))
                        tt_log("  p2 collided: pc=%#llx frame=%#llx handler=%p\n", (unsigned long long)dc.ControlPc, (unsigned long long)dc.EstablisherFrame, (void *)dc.LanguageHandler);
                }
                if (!stack_ok(dc.EstablisherFrame) || (end_frame && dc.EstablisherFrame > (DWORD64)end_frame)) {
                    tt_log("RtlUnwindEx: collided frame %#llx is not below the target %p\n", (unsigned long long)dc.EstablisherFrame, end_frame);
                    unwind_raise((DWORD)STATUS_INVALID_UNWIND_TARGET, rec);
                }
                rec->ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
                goto again;
            }
            if (r != ExceptionContinueSearch && r != ExceptionCollidedUnwind) {
                tt_log("unwind handler returned invalid disposition %d\n", r);
                unwind_raise(0xC0000026u /* STATUS_INVALID_DISPOSITION */, rec);
            }
        }
        if (end_frame && dc.EstablisherFrame == (DWORD64)end_frame) { reached = true; break; }
        if (!next.Rip) {
            if (level > 0) { pop(); continue; }
            if (!end_frame) { reached = true; break; }
            unwind_longjmp_lost(rec, retval);
            tt_log("RtlUnwindEx: target frame %p not found on the stack\n", end_frame);
            unwind_raise((DWORD)STATUS_INVALID_UNWIND_TARGET, rec);
        }
        if (asked) *context = next; else unwound(context, &next);
        same = true;
    }
    if (!reached) {
        unwind_longjmp_lost(rec, retval);
        tt_log("RtlUnwindEx: target frame %p not found on the stack\n", end_frame);
        unwind_raise((DWORD)STATUS_INVALID_UNWIND_TARGET, rec);
    }
    if (end_frame) unwind_calls_left((uintptr_t)end_frame);   /* (the target may have no handler) */
    context->Rax = (DWORD64)retval;
    if (rec->ExceptionCode != STATUS_UNWIND_CONSOLIDATE_) context->Rip = (DWORD64)target_ip;
    ddepth = level;
    tt_RtlRestoreContext(context, rec);
}

/* ------------------------------------------------------------------ __C_specific_handler */

typedef struct { DWORD Count; struct { DWORD BeginAddress, EndAddress, HandlerAddress, JumpTarget; } ScopeRecord[]; } SCOPE_TABLE;

extern "C" WINAPI void tt_cxx_check_marks(const EXCEPTION_RECORD *rec, ULONG64 frame);   /* cxx_eh64.cpp */
extern "C" void tt_cxx_destroy_thrown(const EXCEPTION_RECORD *rec);
static WINAPI __attribute__((noinline, cold)) void cxx_destroy_thrown_ms(const EXCEPTION_RECORD *rec) { tt_cxx_destroy_thrown(rec); }
static WINAPI __attribute__((noinline, cold)) void log_c_specific_handler(SCOPE_TABLE *t, DWORD count, DWORD64 pc, const EXCEPTION_RECORD *rec, const DISPATCHER_CONTEXT *dc)
{
    if (tt_exc_suppressed(rec)) return;
    static unsigned seh_csh_n;
    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
    if (!tt_trace_budget_of(&seh_csh_n, "SEH unwind walk", 500)) return;
    tt_log("__C_specific_handler pc=%#llx flags=%#x scopes=%u idx=%u\n", (unsigned long long)pc, rec->ExceptionFlags, count, dc->ScopeIndex);
    for (DWORD i = 0; i < count; i++) {
        DWORD beg = 0, end = 0, hnd = 0, jmp = 0;
        if (!tt_peek_u32(&t->ScopeRecord[i].BeginAddress, &beg) || !tt_peek_u32(&t->ScopeRecord[i].EndAddress, &end) ||
            !tt_peek_u32(&t->ScopeRecord[i].HandlerAddress, &hnd) || !tt_peek_u32(&t->ScopeRecord[i].JumpTarget, &jmp)) break;
        tt_log("   [%u] %#x-%#x h=%#x j=%#x\n", i, beg, end, hnd, jmp);
    }
}
/* compilers (clang) split one __try into several records, one per code range, all with its handler and jump target: the
 * target lies in this __try when any record of it holds the target (MS CRT chandler.c) */
static WINAPI __attribute__((no_stack_protector)) bool target_in_scope(SCOPE_TABLE *t, DWORD count, DWORD64 target, DWORD hnd, DWORD jmp)
{
    for (DWORD j = 0; j < count; j++) {
        DWORD beg = 0, end = 0, h = 0, k = 0;
        if (!tt_peek_u32(&t->ScopeRecord[j].BeginAddress, &beg) || !tt_peek_u32(&t->ScopeRecord[j].EndAddress, &end) ||
            !tt_peek_u32(&t->ScopeRecord[j].HandlerAddress, &h) || !tt_peek_u32(&t->ScopeRecord[j].JumpTarget, &k)) return false;
        if (target >= beg && target < end && h == hnd && k == jmp) return true;
    }
    return false;
}
/* The program's function that called a language handler of Titania's (ret, sp: the call) is itself the handler the dispatcher
 * called, and no walk has to stop at it. */
static WINAPI __attribute__((noinline, cold)) bool eh_wrapped(const void *ret, uintptr_t sp)
{
    CONTEXT c = {};
    DWORD64 base = 0, frame;
    void *data;
    bool known, ok = false;
    RUNTIME_FUNCTION *fe = lookup_entry((DWORD64)ret, &base, &known);
    c.Rip = (DWORD64)ret; c.Rsp = sp;
    return fe && !virtual_unwind(UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER, base, c.Rip, fe, &c, &data, &frame, NULL, NULL, &ok) && ok && c.Rip == (DWORD64)tt_eh_call_ret;
}
/* crt: the C runtime's export, which destroys a C++ exception object before it unwinds to an __except; ntdll's does not */
static WINAPI __attribute__((no_stack_protector)) EXCEPTION_DISPOSITION c_specific_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc, bool crt, const void *ret, uintptr_t sp)
{
    uintptr_t *low = __builtin_expect(ret == tt_eh_call_ret, 1) || eh_wrapped(ret, sp) ? eh_low_inline() : &dstack_low_none;   /* else: the program's own handler called this one */
    SCOPE_TABLE *t = ((SCOPE_TABLE*)dc->HandlerData);
    DWORD count = 0;
    if (!t || !tt_peek_u32(&t->Count, &count)) return ExceptionContinueSearch;
    DWORD64 base = dc->ImageBase, pc = dc->ControlPc - base;
    if (__builtin_expect(tt_debug > 1, 0)) log_c_specific_handler(t, count, pc, rec, dc);
    tt_cxx_check_marks(rec, (ULONG64)frame);
    if (rec->ExceptionFlags & EXCEPTION_UNWIND) {
        DWORD64 target = dc->TargetIp - base;
        for (DWORD i = dc->ScopeIndex; i < count; i++) {
            DWORD beg = 0, end = 0, hnd = 0, jmp = 0;
            if (!tt_peek_u32(&t->ScopeRecord[i].BeginAddress, &beg) || !tt_peek_u32(&t->ScopeRecord[i].EndAddress, &end) ||
                !tt_peek_u32(&t->ScopeRecord[i].HandlerAddress, &hnd) || !tt_peek_u32(&t->ScopeRecord[i].JumpTarget, &jmp))
                return ExceptionContinueSearch;
            if (pc < beg || pc >= end) continue;
            /* the target lies in this scope (a longjmp or RtlUnwindEx back into the __try): it and the scopes around it
             * stay (Windows' chandler; bug: the __finally ran here and again when the __try ended) */
            if ((rec->ExceptionFlags & EXCEPTION_TARGET_UNWIND) && ((jmp && target == jmp) || target_in_scope(t, count, target, hnd, jmp))) break;
            if (jmp) continue;
            dc->ScopeIndex = i + 1;
            tt_eh_call((void *)(uintptr_t)TRUE, frame, NULL, NULL, (void *)(base + hnd), low);
        }
        return ExceptionContinueSearch;
    }
    for (DWORD i = dc->ScopeIndex; i < count; i++) {
        DWORD beg = 0, end = 0, hnd = 0, jmp = 0;
        if (!tt_peek_u32(&t->ScopeRecord[i].BeginAddress, &beg) || !tt_peek_u32(&t->ScopeRecord[i].EndAddress, &end) ||
            !tt_peek_u32(&t->ScopeRecord[i].HandlerAddress, &hnd) || !tt_peek_u32(&t->ScopeRecord[i].JumpTarget, &jmp))
            return ExceptionContinueSearch;
        if (pc < beg || pc >= end || !jmp) continue;
        LONG f;
        if (hnd == 1) f = 1;   /* EXCEPTION_EXECUTE_HANDLER constant filter */
        else { EXCEPTION_POINTERS ep = { rec, ctx }; f = (LONG)(intptr_t)tt_eh_call(&ep, frame, NULL, NULL, (void *)(base + hnd), low); }
        if (f < 0) return ExceptionContinueExecution;
        if (f > 0) {
            if (crt) cxx_destroy_thrown_ms(rec);
            *low = 1;   /* no more calls into the program from here */
            tt_RtlUnwindEx(frame, (void *)(base + jmp), rec, (void *)(uintptr_t)rec->ExceptionCode, dc->ContextRecord, dc->HistoryTable);
        }
    }
    return ExceptionContinueSearch;
}
static CDECL __attribute__((no_stack_protector)) EXCEPTION_DISPOSITION tt___C_specific_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { return c_specific_handler(rec, frame, ctx, dc, false, __builtin_return_address(0), (uintptr_t)__builtin_dwarf_cfa()); }
static CDECL __attribute__((no_stack_protector)) EXCEPTION_DISPOSITION crt___C_specific_handler(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc) { return c_specific_handler(rec, frame, ctx, dc, true, __builtin_return_address(0), (uintptr_t)__builtin_dwarf_cfa()); }

/* ------------------------------------------------------------------ hardware faults */

/* Windows' layout at KiUserExceptionDispatcher (code that reads it from an instrumentation callback, instrcb.cpp): the
 * CONTEXT at rsp, a CONTEXT_EX after it, the EXCEPTION_RECORD at rsp + 0x4f0, the kernel's MACHINE_FRAME at rsp + 0x590
 * (the dispatcher's UNWIND_INFO, loader.cpp: ALLOC_LARGE 0x590 + PUSH_MACHFRAME), with AVX the XSTATE behind it */
struct ctx_ex_part { LONG Offset; DWORD Length; };
struct machine_frame { DWORD64 Rip, Cs, EFlags, Rsp, Ss; };
typedef struct { CONTEXT ctx; struct ctx_ex_part all, legacy, xstate; DWORD64 pad; EXCEPTION_RECORD rec; DWORD64 pad2;
                 struct machine_frame mf; DWORD64 pad3; alignas(64) uint8_t xs[320]; } fault_frame;
static_assert(sizeof(CONTEXT) == 0x4d0 && offsetof(fault_frame, rec) == FAULT_FRAME_REC && FAULT_FRAME_REC == 0x4f0 &&
              offsetof(fault_frame, mf) == 0x590 && offsetof(fault_frame, xs) == 0x5c0, "KiUserExceptionDispatcher's stack");

/* (a breakpoint from the signal handler is an int3: the debugger sees the instruction pointer after it) */
extern "C" void tt_dispatch_signal(EXCEPTION_RECORD *rec, CONTEXT *ctx) { dispatch_exception(rec, ctx, rec->ExceptionCode == (DWORD)STATUS_BREAKPOINT && rec->NumberParameters == 1); }

/* NtRaiseException (and RtlRaiseException under BeingDebugged) on x64: deliver first-chance debug event
 * with an isolated copy, apply STATUS_BREAKPOINT Rip fixup, and jump to KiUserExceptionDispatcher with
 * Windows x64 entry layout (%rsp = &ff.ctx, %r12 = ctx.R12). */
static void __attribute__((noinline, cold, noreturn)) raise_via_kued_avx512(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *xs512, uint64_t rfbm)
{
    tt_step_raise();
    nosuspend_region region = region_save();
    if (region.count && tt_suspend_pending) tt_nosuspend_leave_slow();
    if (tt_dbg_on) {
        alignas(64) uint8_t dbg_mem[offsetof(fault_frame, xs) + 2176] = {};
        fault_frame *dbg_ff = (fault_frame *)dbg_mem;
        dbg_ff->ctx = *ctx;
        dbg_ff->ctx.ContextFlags &= ~(DWORD)0x40u;
        dbg_ff->rec = *rec;
        dbg_ff->all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
        dbg_ff->legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
        dbg_ff->xstate = { 0, 25 };
        tt_xstate_fault_from_live(&dbg_ff->ctx, dbg_ff->xs, xs512, rfbm);
        { extern __thread bool tt_dbg_ctx_given; tt_dbg_ctx_given = ctx->ContextFlags & 0x10u; }
        if (tt_dbg_exception(&dbg_ff->rec, &dbg_ff->ctx, true, false)) {
            region_restore(region, dbg_ff->ctx.Rip == ctx->Rip && dbg_ff->ctx.Rsp == ctx->Rsp);
            rtl_restore_avx512(&dbg_ff->ctx, NULL, nullptr);
        }
    }
    alignas(64) uint8_t ff_mem[offsetof(fault_frame, xs) + 2176] = {};
    fault_frame *ff = (fault_frame *)ff_mem;
    ff->ctx = *ctx;
    ff->ctx.ContextFlags &= ~(DWORD)0x40u;
    ff->rec = *rec;
    if (ff->rec.ExceptionCode == (DWORD)STATUS_BREAKPOINT)
        ff->ctx.Rip--;
    ff->all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    ff->legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    ff->xstate = { 0, 25 };
    ff->mf = { ff->ctx.Rip, ff->ctx.SegCs, ff->ctx.EFlags, ff->ctx.Rsp, ff->ctx.SegSs };
    tt_xstate_fault_from_live(&ff->ctx, ff->xs, xs512, rfbm);
    kued_dbg_done_rec = &ff->rec;
    void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    pe_look();
    tt_jump_kued(kued, &ff->ctx, ff->ctx.R12);
}
static void __attribute__((noinline, cold, noreturn)) raise_via_kued_avx512_save(const EXCEPTION_RECORD *rec, const CONTEXT *ctx)
{
    alignas(64) uint8_t live_xs[2688];
    uint64_t rfbm = tt_xstate_save_live_avx512(live_xs);
    raise_via_kued_avx512(rec, ctx, live_xs, rfbm);
}
static void __attribute__((noinline, cold)) raise_via_kued_dbg(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh, const nosuspend_region &region)
{
    alignas(64) fault_frame dbg_ff = {};
    dbg_ff.ctx = *ctx;
    dbg_ff.ctx.ContextFlags &= ~(DWORD)0x40u;
    dbg_ff.rec = *rec;
    dbg_ff.all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    dbg_ff.legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    dbg_ff.xstate = { 0, 25 };
    tt_xstate_fault(&dbg_ff.ctx, dbg_ff.xs, ymmh);
    { extern __thread bool tt_dbg_ctx_given; tt_dbg_ctx_given = ctx->ContextFlags & 0x10u; }   /* (NtRaiseException: the CONTEXT names its own) */
    if (tt_dbg_exception(&dbg_ff.rec, &dbg_ff.ctx, true, false)) {
        alignas(16) uint8_t dbg_ymmh_buf[256];
        NTSTATUS xst = 0;
        const uint8_t *dbg_ymmh = xstate_ymm_restore(&dbg_ff.ctx, dbg_ymmh_buf, &xst);
        region_restore(region, dbg_ff.ctx.Rip == ctx->Rip && dbg_ff.ctx.Rsp == ctx->Rsp);
        restore_context(&dbg_ff.ctx, NULL, false, dbg_ymmh);
    }
}
static void __attribute__((noreturn)) raise_via_kued(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh)
{
    if (__builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0))
        raise_via_kued_avx512_save(rec, ctx);
    tt_step_raise();
    nosuspend_region region = region_save();
    if (region.count && tt_suspend_pending) tt_nosuspend_leave_slow();
    if (__builtin_expect(tt_dbg_on, 0))
        raise_via_kued_dbg(rec, ctx, ymmh, region);
    alignas(64) fault_frame ff = {};
    ff.ctx = *ctx;
    ff.ctx.ContextFlags &= ~(DWORD)0x40u;
    ff.rec = *rec;
    if (ff.rec.ExceptionCode == (DWORD)STATUS_BREAKPOINT)
        ff.ctx.Rip--;
    ff.all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    ff.legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    ff.xstate = { 0, 25 };
    ff.mf = { ff.ctx.Rip, ff.ctx.SegCs, ff.ctx.EFlags, ff.ctx.Rsp, ff.ctx.SegSs };
    tt_xstate_fault(&ff.ctx, ff.xs, ymmh);
    kued_dbg_done_rec = &ff.rec;
    void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    pe_look();
    tt_jump_kued(kued, &ff.ctx, ff.ctx.R12);
}

namespace tt_process { void tt_log_flush_sync(void); }
extern "C" void __attribute__((noreturn)) tt_fastfail_dispatch(EXCEPTION_RECORD *rec, CONTEXT *ctx)
{
    tt_nosuspend = tt_ns_blocked = 0;
    if (tt_dbg_on) tt_dbg_exception(rec, ctx, false, false);
    tt_process::tt_log_flush_sync();
    tt_log("titania: __fastfail(0x%08lx): process terminated (STATUS_STACK_BUFFER_OVERRUN)\n",
           rec->NumberParameters ? (unsigned long)rec->ExceptionInformation[0] : 0ul);
    tt_exit_process((int)0xC0000409);
}

extern "C" { __attribute__((visibility("hidden"))) uint16_t tt_host_cs64 = 0x33; }
static inline void ucontext_set_cs(ucontext_t *uc, uint16_t cs)
{
    greg_t *g = uc->uc_mcontext.gregs;
    g[REG_CSGSFS] = (g[REG_CSGSFS] & ~(greg_t)0xffffu) | (greg_t)cs;
}
extern "C" void tt_ucontext_force_cs64(void *ucv) { ucontext_set_cs((ucontext_t *)ucv, tt_host_cs64); }

static void ucontext_to_context(const ucontext_t *uc, CONTEXT *c);
void tt_ucontext_to_context(const void *uc, CONTEXT *c) { ucontext_to_context((const ucontext_t *)uc, c); }
/* the YMM upper halves in a signal frame's XSAVE image (NULL: none there; reading, also: initial state). A ucontext
 * of getcontext has its FXSAVE image inside (__fpregs_mem) and nothing after it. */
uint8_t *tt_uc_ymmh(void *ucv, bool write)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    uint8_t *fx = (uint8_t *)uc->uc_mcontext.fpregs;
    return fx && fx != (uint8_t *)&uc->__fpregs_mem ? tt_fx_ymmh(fx, write) : NULL;
}
/* SetThreadContext on a suspended thread: the parts named by ContextFlags go back into the signal frame */
void tt_context_to_ucontext(const CONTEXT *c, void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    DWORD f = c->ContextFlags;
    if ((f & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
        g[REG_RIP] = (greg_t)c->Rip;
        g[REG_RSP] = (greg_t)c->Rsp;
        g[REG_EFL] = (greg_t)((c->EFlags & 0x250fd5u) | 0x202u);
        uint16_t cs = (c->SegCs == 0x23u && (c->Rip >> 32) == 0 && (c->Rsp >> 32) == 0) ? (uint16_t)0x23u : tt_host_cs64;
        ucontext_set_cs(uc, cs);
    }
    if ((f & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
        g[REG_RAX] = (greg_t)c->Rax; g[REG_RCX] = (greg_t)c->Rcx; g[REG_RDX] = (greg_t)c->Rdx; g[REG_RBX] = (greg_t)c->Rbx;
        g[REG_RBP] = (greg_t)c->Rbp; g[REG_RSI] = (greg_t)c->Rsi; g[REG_RDI] = (greg_t)c->Rdi;
        g[REG_R8] = (greg_t)c->R8; g[REG_R9] = (greg_t)c->R9; g[REG_R10] = (greg_t)c->R10; g[REG_R11] = (greg_t)c->R11;
        g[REG_R12] = (greg_t)c->R12; g[REG_R13] = (greg_t)c->R13; g[REG_R14] = (greg_t)c->R14; g[REG_R15] = (greg_t)c->R15;
    }
    if ((f & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT && uc->uc_mcontext.fpregs) {
        /* Copy only the 464-byte FXSAVE area (0..463) to preserve Linux's _fpx_sw_bytes ("FPXS") in 464..511. */
        memcpy(uc->uc_mcontext.fpregs, &c->FltSave, 464);
        /* CONTEXT::MxCsr is the one Windows loads (bug: a handler that changed it to mask the SSE exception
         * it was handling resumed with the old MXCSR and trapped forever) */
        uc->uc_mcontext.fpregs->mxcsr = c->MxCsr & host_mxcsr_mask;
    }
}
static void ucontext_to_context(const ucontext_t *uc, CONTEXT *c)
{
    static_assert(offsetof(CONTEXT, ContextFlags) == 0x30 && offsetof(CONTEXT, Dr0) == 0x48 &&
                  offsetof(CONTEXT, Rax) == 0x78 && offsetof(CONTEXT, FltSave) == 0x100 &&
                  offsetof(CONTEXT, VectorRegister) == 0x300 && sizeof(c->FltSave) == 512,
                  "ucontext_to_context targeted zero layout");
    const greg_t *g = uc->uc_mcontext.gregs;
    memset(&c->P1Home, 0, offsetof(CONTEXT, ContextFlags));
    c->ContextFlags = CONTEXT_FULL | 0x04u /* CONTEXT_SEGMENTS */ | 0x10u /* CONTEXT_DEBUG_REGISTERS */;
    if (__builtin_expect(__atomic_load_n(&tt_dr_ever_set, __ATOMIC_ACQUIRE) != 0, 0) && tt_thread_has_teb())
        tt_dr_get(tt_current(), c);
    else
        memset(&c->Dr0, 0, offsetof(CONTEXT, Rax) - offsetof(CONTEXT, Dr0));
    c->Rax = g[REG_RAX]; c->Rcx = g[REG_RCX]; c->Rdx = g[REG_RDX]; c->Rbx = g[REG_RBX];
    c->Rsp = g[REG_RSP]; c->Rbp = g[REG_RBP]; c->Rsi = g[REG_RSI]; c->Rdi = g[REG_RDI];
    c->R8 = g[REG_R8]; c->R9 = g[REG_R9]; c->R10 = g[REG_R10]; c->R11 = g[REG_R11];
    c->R12 = g[REG_R12]; c->R13 = g[REG_R13]; c->R14 = g[REG_R14]; c->R15 = g[REG_R15];
    c->Rip = g[REG_RIP]; c->EFlags = (DWORD)g[REG_EFL];
    uint16_t cs = (uint16_t)(g[REG_CSGSFS] & 0xffffu);
    c->SegCs = cs ? cs : tt_host_cs64;
    c->SegDs = 0x2b;
    c->SegEs = 0x2b;
    c->SegFs = 0x53;
    c->SegGs = 0x2b;
    c->SegSs = 0x2b;
    if (uc->uc_mcontext.fpregs) {
        /* Copy only 464 bytes (0..463) so Linux's _fpx_sw_bytes ("FPXS") never leaks into FltSave.Reserved4. */
        memcpy(&c->FltSave, uc->uc_mcontext.fpregs, 464);
        memset((uint8_t *)&c->FltSave + 464, 0, sizeof(c->FltSave) - 464);
        c->MxCsr = uc->uc_mcontext.fpregs->mxcsr;
    } else {
        c->MxCsr = 0;
        memset(&c->FltSave, 0, sizeof c->FltSave);
    }
    memset(&c->VectorRegister, 0, sizeof(*c) - offsetof(CONTEXT, VectorRegister));
}

static struct sigaction prev_actions[32];
extern "C" char tt_peek_fault[], tt_peek_fixup[];
extern "C" uintptr_t tt_peek_resume(uintptr_t pc);   /* kernel32.cpp: the inline reads */
/* InterlockedPopEntrySList's two reads of the entry (sync.cpp). The first one never uses a PAGE_GUARD up; the second one is the
 * program's fault: on x64 an access violation that leaves the guard, too (sweep157 slist.*) */
extern "C" const char tt_slist_pop_read[], tt_slist_pop_fault[];
static bool slist_pop_guard(uintptr_t pc, const void *addr)
{
    if (__builtin_expect(pc != (uintptr_t)tt_slist_pop_read && pc != (uintptr_t)tt_slist_pop_fault, 1)) return false;
    int prot = tt_vm_program_prot(addr);
    return prot > 0 && (prot & 0x100 /* PAGE_GUARD */);
}
extern __thread uintptr_t tt_peek_fault_addr;
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp: a base DLL's export directory, built on first access */
extern "C" int tt_vm_fault(void *addr, tt_thread *t, int access, uintptr_t sp);   /* kernel32.cpp: guard pages, the end of the stack */
extern "C" int tt_vm_stack_host(tt_thread *t, void *addr, uintptr_t sp);   /* kernel32_vm.cpp */
extern "C" void tt_stack_end_host(tt_thread *t, void *addr, void **slot);
extern "C" bool tt_stack_guard_on_stack(tt_thread *t, void *addr, uintptr_t sp);
extern "C" bool tt_stack_end_quiet(tt_thread *t, uintptr_t sp);
extern "C" bool tt_pe_ret_apply(void *uc);
extern "C" bool tt_stack_zone_open(tt_thread *t);
extern "C" bool tt_stack_zone_host(tt_thread *t, void *addr, void **slot);
extern "C" void *tt_stack_zone_return(tt_thread *t, void **addr);
/* The runtime's code touched the zone at the end of the stack (kernel32.cpp): where the return address into the
 * program's code lies, found by walking the host frames with their CFI from the fault handler. NULL: no such
 * frame (a thread's own start, code without CFI). */
static bool program_code_addr(DWORD64 ip)
{
    DWORD64 base; bool known = false;
    lookup_entry(ip, &base, &known, false);
    return known || tt_vm_program_prot((const void *)ip) >= 0;
}
extern "C" bool tt_seh_program_code(DWORD64 ip) { return program_code_addr(ip); }
struct ret_walk { void **slot; int frames; uintptr_t after; };   /* after: the runtime's own frames count too, behind the one at this address (1: passed) */
static _Unwind_Reason_Code ret_frame(struct _Unwind_Context *uc, void *arg)
{
    ret_walk *w = (ret_walk *)arg;
    DWORD64 ip = (DWORD64)_Unwind_GetIP(uc);
    if (!ip || ++w->frames > 8192) return _URC_END_OF_STACK;   /* (128 were too few for a compiler in a graphics driver) */
    /* ip: the return address into this frame; the CFA here is still the callee's, right above that address */
    /* (tt_pe_ret_tramp: a return into the program that applies a pending SetThreadContext first, process.cpp) */
    const bool own = w->after == 1 && tt_code_is_titania((void *)ip);
    if (w->after == ip) w->after = 1;
    if (own || program_code_addr(ip) || ip == (DWORD64)(uintptr_t)tt_pe_ret_tramp || ip == (DWORD64)tt_stack_overflow_magic()) { if (w->frames > 1) w->slot = (void **)((DWORD64)_Unwind_GetCFA(uc) - sizeof(void *)); return _URC_END_OF_STACK; }
    return _URC_NO_REASON;
}
static void **program_return_slot(tt_thread *t, DWORD64 sp, uintptr_t after = 0)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    void **volatile found = NULL;
    /* The walk and the reads of what it found run under tt_unwind_guard (process.cpp): a wrong unwind table or
     * hand-written assembly on the way must cost the pending overflow, not the process (the fault handler
     * jumps back here). */
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        ret_walk w = { NULL, 0, after };
        _Unwind_Backtrace(ret_frame, &w);
        /* on this thread's stack, above the interrupted code's frames, and what it holds is a return into the program */
        if (w.slot && (DWORD64)w.slot >= sp && (uint8_t *)w.slot < *(uint8_t **)(t->teb + TEB_StackBase) && !((DWORD64)w.slot & 7)) {
            if (program_code_addr((DWORD64)*w.slot) || (after && tt_code_is_titania(*w.slot)) || *w.slot == (void *)tt_pe_ret_tramp || (*w.slot && *w.slot == (void *)tt_stack_overflow_magic())) found = w.slot;
        }
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    return found;
}

/* Unwind a fault inside tt___chkstk back to the caller frame (restoring R10, R11, RFLAGS, RSP, RIP). */
static bool unwind_chkstk64(ucontext_t *uc, DWORD64 pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t sp = (uintptr_t)g[REG_RSP];
    size_t r11 = (size_t)g[REG_R11], r10 = (size_t)g[REG_R10], efl = (size_t)g[REG_EFL], ret = 0;
    bool has_efl = false;
    int depth;
    if (pc < (DWORD64)(uintptr_t)tt___chkstk_p1 || pc >= (DWORD64)(uintptr_t)tt___chkstk_u3) depth = 0;
    else if (pc < (DWORD64)(uintptr_t)tt___chkstk_p2 || pc >= (DWORD64)(uintptr_t)tt___chkstk_u2) depth = 1;
    else if (pc < (DWORD64)(uintptr_t)tt___chkstk_p3 || pc >= (DWORD64)(uintptr_t)tt___chkstk_u1) depth = 2;
    else depth = 3;

    if (depth >= 3) { if (!tt_peek_word((const size_t *)sp, &r11)) return false; sp += 8; }
    if (depth >= 2) { if (!tt_peek_word((const size_t *)sp, &r10)) return false; sp += 8; }
    if (depth >= 1) { if (!tt_peek_word((const size_t *)sp, &efl)) return false; has_efl = true; sp += 8; }
    if (!tt_peek_word((const size_t *)sp, &ret)) return false;
    sp += 8;

    g[REG_R11] = (greg_t)r11;
    g[REG_R10] = (greg_t)r10;
    if (has_efl) g[REG_EFL] = (g[REG_EFL] & ~(greg_t)0x00000CD5ULL) | ((greg_t)efl & (greg_t)0x00000CD5ULL);
    g[REG_RSP] = (greg_t)sp;
    g[REG_RIP] = (greg_t)ret;
    return true;
}

static inline bool fault_frame_writable(uintptr_t addr, size_t len, tt_thread *t, uintptr_t fault_sp)
{
    return fault_frame_writable_common(addr, len, t, fault_sp);
}

namespace tt_process { int tt_log_fd(void); int tt_log_fd_cached(void); extern __thread tt_thread *bound_thread; }
static size_t crash_append_str(char *buf, size_t cap, size_t pos, const char *s)
{
    if (!s) return pos;
    while (*s && pos + 1 < cap) buf[pos++] = *s++;
    return pos;
}
static size_t crash_append_dec(char *buf, size_t cap, size_t pos, int64_t v)
{
    if (v < 0) pos = crash_append_str(buf, cap, pos, "-");
    char d[24]; int k = 0;
    uint64_t u = v < 0 ? -(uint64_t)v : (uint64_t)v;
    do { d[k++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static size_t crash_append_hex(char *buf, size_t cap, size_t pos, uint64_t v)
{
    static const char hx[] = "0123456789abcdef";
    char d[16]; int k = 0;
    do { d[k++] = hx[v & 15]; v >>= 4; } while (v);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static size_t crash_append_hex2(char *buf, size_t cap, size_t pos, uint8_t v)
{
    static const char hx[] = "0123456789abcdef";
    if (pos + 2 < cap) { buf[pos++] = hx[v >> 4]; buf[pos++] = hx[v & 15]; }
    return pos;
}
static void crash_write_line(int fd, const char *text, size_t n, bool dup_stderr = false)
{
    char out[1152];   /* (a stack dump line: up to 1024) */
    size_t p = tt_log_stamp(out);
    p = crash_append_str(out, sizeof out, p, "[titania:");
    p = crash_append_dec(out, sizeof out, p, (int64_t)syscall(SYS_gettid));
    p = crash_append_str(out, sizeof out, p, "] ");
    size_t room = sizeof out - p - 1;
    if (n > room) n = room;
    if (n) { memcpy(out + p, text, n); p += n; }
    out[p++] = '\n';
    if (write(fd >= 0 ? fd : 2, out, p) < 0) {}
    if (dup_stderr && fd >= 0 && fd != 2 && write(2, out, p) < 0) {}
}

static void log_host_crash(int sig, siginfo_t *si, ucontext_t *uc, bool pe_thread, bool phase2);
static void reraise_sigabrt(bool force_dfl) { reraise_sigabrt_common(prev_actions[SIGABRT], force_dfl); }
extern "C" bool tt_manual_builtin_fault(void *uc, uintptr_t pc);   /* loader.cpp (Topic 525) */
bool tt_host_fault_caller(CONTEXT *out);   /* seh_host_unwind.cpp */
/* The program frame above host code that faulted, for the exception's walk: out, or NULL (the exception then reaches
 * no handler of a frame, only the vectored ones and the top-level filter). */
static CONTEXT *host_fault_caller(ucontext_t *uc, const CONTEXT *fault, CONTEXT *out)
{
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    greg_t *g = uc->uc_mcontext.gregs;
    const greg_t rip = g[REG_RIP], rsp = g[REG_RSP];
    volatile bool found = false;
    *out = *fault;
    if (sigsetjmp(jb, 1) == 0) {   /* as program_return_slot: a wrong unwind table costs the walk, not the process */
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        /* a call through a bad pointer: no code to step there, the walk starts in the caller (libgcc reads the
         * signal frame itself, so the frame says so for the time of the walk) */
        size_t ret = 0;
        bool fetch = (g[REG_ERR] & 0x10) != 0;
        if (!fetch || (tt_peek_word((const size_t *)rsp, &ret) && ret > 0x10000)) {
            if (fetch) { g[REG_RIP] = (greg_t)(ret - 1); g[REG_RSP] = rsp + 8; }
            found = tt_host_fault_caller(out);
        }
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    g[REG_RIP] = rip; g[REG_RSP] = rsp;
    return found ? out : NULL;
}
/* one line for a memory fault of host code on a program thread (async-signal-safe). fatal: why it does not go to the
 * program (always logged); else it does, and the lines are limited per process. */
static size_t append_host_addr(char *buf, size_t n, size_t p, DWORD64 pc)   /* " 0x<pc> (<object>+0x<offset>)" */
{
    p = crash_append_str(buf, n, p, " 0x");
    p = crash_append_hex(buf, n, p, pc);
    DWORD64 off = 0;
    char hbuf[128];
    if (const char *obj = host_object(pc, &off, hbuf, sizeof hbuf)) {
        p = crash_append_str(buf, n, p, " (");
        p = crash_append_str(buf, n, p, obj);
        p = crash_append_str(buf, n, p, "+0x");
        p = crash_append_hex(buf, n, p, off);
        p = crash_append_str(buf, n, p, ")");
    }
    return p;
}
/* ret: the host return address of a call that landed in the program's memory (0: pc is the host code) */
static void log_host_fault(int sig, const siginfo_t *si, DWORD64 pc, DWORD64 ret, const char *fatal, bool guard = false)
{
    if (sig == SIGFPE && !fatal && !tt_debug) return;   /* what the program asked for by unmasking it */
    int slot = fatal ? 0 : tt_host_fault_log_slot((uintptr_t)(ret ? ret : pc), ret ? 0 : (uintptr_t)si->si_addr >> 16, sig);
    if (slot > 1) return;
    char buf[512]; size_t p = 0;
    if (slot) p = crash_append_str(buf, sizeof buf, p, "further host faults dispatched to the program are not logged");
    else {
        p = crash_append_str(buf, sizeof buf, p, "host fault: signal ");
        p = crash_append_dec(buf, sizeof buf, p, sig);
        p = crash_append_str(buf, sizeof buf, p, " at");
        p = append_host_addr(buf, sizeof buf, p, pc);
        if (ret) {
            p = crash_append_str(buf, sizeof buf, p, " called from");
            p = append_host_addr(buf, sizeof buf, p, ret);
        }
        p = crash_append_str(buf, sizeof buf, p, " thread 0x");
        p = crash_append_hex(buf, sizeof buf, p, *(DWORD *)(tt_teb() + 0x48));   /* TEB.ClientId.UniqueThread */
        p = crash_append_str(buf, sizeof buf, p, " addr=0x");
        p = crash_append_hex(buf, sizeof buf, p, (uint64_t)(uintptr_t)si->si_addr);
        p = crash_append_str(buf, sizeof buf, p, fatal ? ": fatal, " : guard ? ": dispatched to the program as its guard page violation" :
                                     sig == SIGFPE ? ": dispatched to the program as its floating-point exception" :
                                     sig == SIGBUS && tt_in_page_error(si) ? ": dispatched to the program as its in-page error" : ": dispatched to the program as its access violation");
        if (fatal) p = crash_append_str(buf, sizeof buf, p, fatal);
    }
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p, /*dup_stderr=*/true);
}
/* TITANIA_DEBUG: a fault that goes to the program's instrumentation callback first. When the callback handles it itself
 * (Denuvo's does), no "dispatching exception" line follows: a crash its handlers reported left no trace (ARC Raiders).
 * Once per code and address in the process, for the first TT_ICB_LOG_LINES of them; left out: single steps (tracing)
 * and execute faults on the program's PAGE_NOACCESS or reserved memory (code decrypted on demand, thousands), judged by
 * the fetched address: an instruction that starts on a decrypted page runs into the next one.
 * Bug: judged by the pc, those straddling fetches (211) and the same trampoline faults on each new thread (68) used up
 * the lines 300 ms before ARC Raiders' crash. An execute fault also names [rsp], who jumped there: ARC Raiders' crash
 * was a jump to a manually mapped module's base, the caller unknown. Async-signal-safe. */
enum { TT_ICB_LOG_LINES = 256 };
static size_t append_code_addr(char *buf, size_t n, size_t p, uintptr_t a)   /* " 0x<a> (<module>+0x<offset>)" or host */
{
    tt::module_loc loc = tt::locate_module_by_addr_signal((const void *)a);
    if (!loc.found) return append_host_addr(buf, n, p, a);
    p = crash_append_str(buf, n, p, " 0x");
    p = crash_append_hex(buf, n, p, a);
    p = crash_append_str(buf, n, p, " (");
    p = crash_append_str(buf, n, p, loc.name);
    p = crash_append_str(buf, n, p, "+0x");
    p = crash_append_hex(buf, n, p, (uint64_t)(a - (uintptr_t)loc.base));
    return crash_append_str(buf, n, p, ")");
}
/* Scan [fn_entry .. rip) page-by-page (process_vm_readv: never faults or trips PAGE_GUARD) for x86-64 relative
 * branches targeting the cold fail-fast block [rip - 0x20 .. rip), dumping up to 4 deduplicated sites,
 * plus live values and in-module executable-section writers for up to 4 RIP-relative globals checked there. */
static __attribute__((noinline, cold)) void log_icb_cold_branches(uintptr_t rip)
{
    DWORD64 mod_base = 0; bool known = false;
    RUNTIME_FUNCTION *fe = lookup_entry(rip, &mod_base, &known, false);
    if (!fe && rip) fe = lookup_entry(rip - 1, &mod_base, &known, false);
    uint32_t begin_rva = 0;
    if (!fe || !mod_base || !tt_peek_u32(&fe->BeginAddress, &begin_rva)) return;
    uintptr_t fn_entry = (uintptr_t)mod_base + begin_rva;
    if (fn_entry < (uintptr_t)mod_base || rip <= fn_entry || rip - fn_entry > 0x8000) return;

    tt::module_loc mloc = tt::locate_module_by_addr_signal((const void *)(uintptr_t)mod_base);
    size_t mod_size = (mloc.found && (uintptr_t)mloc.base == (uintptr_t)mod_base) ? mloc.size : 0;
    struct exec_sec { uintptr_t lo, hi; };
    exec_sec exec_secs[32];
    unsigned n_exec = 0;
    {
        uint16_t mz = 0;
        uint32_t lfanew = 0;
        uint8_t fh[24];
        if (tt_seh_safe_read((uintptr_t)mod_base, &mz, 2) && mz == 0x5A4D &&
            tt_seh_safe_read((uintptr_t)mod_base + 0x3C, &lfanew, 4) &&
            lfanew >= 0x40 && lfanew <= 0x10000 &&
            tt_seh_safe_read((uintptr_t)mod_base + lfanew, fh, sizeof fh) &&
            memcmp(fh, "PE\0\0", 4) == 0) {
            uint16_t nsec = 0, opt_sz = 0;
            memcpy(&nsec, fh + 6, 2);
            memcpy(&opt_sz, fh + 20, 2);
            if (!mod_size && opt_sz >= 60) {
                uint32_t soi = 0;
                if (tt_seh_safe_read((uintptr_t)mod_base + lfanew + 24 + 56, &soi, 4) && soi >= 0x1000)
                    mod_size = soi;
            }
            if (mod_size && (uintptr_t)mod_base > UINTPTR_MAX - mod_size)
                mod_size = UINTPTR_MAX - (uintptr_t)mod_base;
            if (nsec > 96) nsec = 96;
            uintptr_t sec_at = (uintptr_t)mod_base + lfanew + 24 + opt_sz;
            for (unsigned s = 0; s < nsec && n_exec < 32; s++) {
                uint8_t sh[40];
                if (!tt_seh_safe_read(sec_at + (uintptr_t)s * 40, sh, sizeof sh)) break;
                uint32_t vsz = 0, va = 0, rsz = 0, ch = 0;
                memcpy(&vsz, sh + 8, 4);
                memcpy(&va, sh + 12, 4);
                memcpy(&rsz, sh + 16, 4);
                memcpy(&ch, sh + 36, 4);
                if (!(ch & 0x20000000u /* IMAGE_SCN_MEM_EXECUTE */)) continue;
                uint32_t sz = vsz ? vsz : rsz;
                if (!sz || (mod_size && va >= mod_size)) continue;
                if (mod_size && sz > mod_size - va) sz = (uint32_t)(mod_size - va);
                if ((uintptr_t)mod_base > UINTPTR_MAX - va || (uintptr_t)mod_base + va > UINTPTR_MAX - sz) continue;
                exec_secs[n_exec++] = { (uintptr_t)mod_base + va, (uintptr_t)mod_base + va + sz };
            }
        }
    }
    if (mod_size && (uintptr_t)mod_base > UINTPTR_MAX - mod_size)
        mod_size = UINTPTR_MAX - (uintptr_t)mod_base;
    if (!n_exec && mod_size) {
        size_t cap = mod_size < 0x1000000 ? mod_size : 0x1000000;
        exec_secs[n_exec++] = { (uintptr_t)mod_base, (uintptr_t)mod_base + cap };
    }

    uintptr_t cold_lo = rip > 0x20 ? rip - 0x20 : 0;
    constexpr size_t ICB_CHUNK = 512;
    uint8_t page[ICB_CHUNK + 16];
    size_t carry = 0;
    uintptr_t prev_site = 0;
    int hits = 0;
    char buf[512];
    auto icb_hex_dump = [&](uintptr_t dlo, uintptr_t dhi) {
        for (uintptr_t a = dlo; a < dhi; ) {
            size_t n = dhi - a < 32 ? (size_t)(dhi - a) : 32;
            size_t p = crash_append_str(buf, sizeof buf, 0, "    0x");
            p = crash_append_hex(buf, sizeof buf, p, a);
            p = crash_append_str(buf, sizeof buf, p, ":");
            for (size_t k = 0; k < n; ) {
                size_t pr = 0x1000 - (size_t)((a + k) & 0xFFF);
                size_t m = n - k < pr ? n - k : pr;
                uint8_t row[32];
                bool ok = tt_seh_safe_read(a + k, row, m);
                for (size_t j = 0; j < m; j++) {
                    if (ok) { p = crash_append_str(buf, sizeof buf, p, " "); p = crash_append_hex2(buf, sizeof buf, p, row[j]); }
                    else p = crash_append_str(buf, sizeof buf, p, " ??");
                }
                k += m;
            }
            crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
            a += n;
        }
    };
    struct icb_global { uintptr_t va; uint8_t size; uint8_t n_writers; };
    icb_global globals[4] = {};
    int n_globals = 0;
    for (uintptr_t cur = fn_entry; cur < rip && hits < 4; ) {
        size_t chunk = 0x1000 - (size_t)(cur & 0xFFF);
        if (chunk > ICB_CHUNK) chunk = ICB_CHUNK;
        if (chunk > rip - cur) chunk = (size_t)(rip - cur);
        if (!tt_seh_safe_read(cur, page + carry, chunk)) {
            carry = 0;
            cur += chunk;
            continue;
        }
        uintptr_t buf_va = cur - carry;
        size_t len = carry + chunk;
        size_t scan_end = (cur + chunk < rip) ? (len > 5 ? len - 5 : 0) : len;
        for (size_t i = 0; i < scan_end && hits < 4; i++) {
            uintptr_t site = buf_va + i;
            if (site >= cold_lo) break;
            uint8_t b0 = page[i];
            uintptr_t target = 0;
            bool match = false;
            if (b0 == 0xE9 && i + 5 <= len) {
                int32_t d; memcpy(&d, page + i + 1, 4);
                target = (site + 5) + (uintptr_t)(int64_t)d;
                match = true;
            } else if (b0 == 0x0F && i + 6 <= len && (page[i + 1] & 0xF0) == 0x80) {
                int32_t d; memcpy(&d, page + i + 2, 4);
                target = (site + 6) + (uintptr_t)(int64_t)d;
                match = true;
            } else if ((b0 == 0xEB || (b0 & 0xF0) == 0x70) && i + 2 <= len) {
                int8_t d = (int8_t)page[i + 1];
                target = (site + 2) + (uintptr_t)(int64_t)d;
                match = true;
            }
            if (!match || target < cold_lo || target >= rip) continue;
            if (hits && site - prev_site < 0x6) continue;
            prev_site = site;
            hits++;
            size_t p = crash_append_str(buf, sizeof buf, 0, "  icb cold-branch site");
            p = append_code_addr(buf, sizeof buf, p, site);
            p = crash_append_str(buf, sizeof buf, p, " ->");
            p = append_code_addr(buf, sizeof buf, p, target);
            p = crash_append_str(buf, sizeof buf, p, ":");
            crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
            uintptr_t dlo = site > 0x70 ? site - 0x70 : 0;
            if (dlo < fn_entry) dlo = fn_entry;
            uintptr_t dhi = UINTPTR_MAX - site >= 0x20 ? site + 0x20 : UINTPTR_MAX;
            if (dhi > rip) dhi = rip;
            icb_hex_dump(dlo, dhi);
            if (!mod_size || n_globals >= 4) continue;
            uintptr_t glo = site > 0x20 ? site - 0x20 : 0;
            if (glo < fn_entry) glo = fn_entry;
            uintptr_t ghi = dhi;
            size_t gwant = (size_t)(ghi - glo);
            if (gwant > 64) gwant = 64;
            uint8_t gwin[64];
            size_t gfirst = 0x1000 - (size_t)(glo & 0xFFF);
            if (gfirst > gwant) gfirst = gwant;
            size_t gsec = gwant - gfirst;
            bool gok0 = gfirst && tt_seh_safe_read(glo, gwin, gfirst);
            bool gok1 = gsec && tt_seh_safe_read(glo + gfirst, gwin + gfirst, gsec);
            uintptr_t gbase = gok0 ? glo : glo + gfirst;
            const uint8_t *gp = gok0 ? gwin : gwin + gfirst;
            size_t ggot = gok0 ? (gfirst + (gok1 ? gsec : 0)) : (gok1 ? gsec : 0);
            for (size_t gi = 0; gi < ggot && n_globals < 4; gi++) {
                uint8_t gb0 = gp[gi];
                uintptr_t gva = 0;
                uint8_t gsz = 0;
                size_t ilen = 0;
                if (gb0 == 0x80 && gi + 7 <= ggot && gp[gi + 1] == 0x3D) {
                    int32_t d; memcpy(&d, gp + gi + 2, 4);
                    gva = (gbase + gi + 7) + (uintptr_t)(int64_t)d;
                    gsz = 1; ilen = 7;
                } else if ((gb0 == 0x48 || gb0 == 0x4C) && gi + 7 <= ggot && gp[gi + 1] == 0x8B && (gp[gi + 2] & 0xC7) == 0x05) {
                    int32_t d; memcpy(&d, gp + gi + 3, 4);
                    gva = (gbase + gi + 7) + (uintptr_t)(int64_t)d;
                    gsz = 8; ilen = 7;
                } else if ((gb0 == 0x38 || gb0 == 0x8A) && gi + 6 <= ggot && (gp[gi + 1] & 0xC7) == 0x05) {
                    int32_t d; memcpy(&d, gp + gi + 2, 4);
                    gva = (gbase + gi + 6) + (uintptr_t)(int64_t)d;
                    gsz = 1; ilen = 6;
                }
                if (!gsz || gva < (uintptr_t)mod_base || gva - (uintptr_t)mod_base > mod_size - gsz) continue;
                uint8_t probe = 0;
                if (!tt_seh_safe_read(gva, &probe, 1)) continue;
                bool dup = false;
                for (int k = 0; k < n_globals; k++) if (globals[k].va == gva) { dup = true; break; }
                if (!dup) globals[n_globals++] = { gva, gsz, 0 };
                gi += ilen - 1;
            }
        }
        if (cur + chunk < rip) {
            carry = len > 5 ? 5 : len;
            memmove(page, page + len - carry, carry);
        }
        cur += chunk;
    }
    if (!n_globals) return;
    for (int g = 0; g < n_globals; g++) {
        size_t p = crash_append_str(buf, sizeof buf, 0, "  icb global");
        p = append_code_addr(buf, sizeof buf, p, globals[g].va);
        p = crash_append_str(buf, sizeof buf, p, " = ");
        if (globals[g].size == 1) {
            uint8_t v = 0;
            if (tt_seh_safe_read(globals[g].va, &v, 1)) {
                p = crash_append_str(buf, sizeof buf, p, "0x");
                p = crash_append_hex2(buf, sizeof buf, p, v);
            } else p = crash_append_str(buf, sizeof buf, p, "??");
        } else {
            uint64_t v = 0;
            if (tt_seh_safe_read(globals[g].va, &v, 8)) {
                p = crash_append_str(buf, sizeof buf, p, "0x");
                p = crash_append_hex(buf, sizeof buf, p, v);
            } else p = crash_append_str(buf, sizeof buf, p, "??");
        }
        crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    }
    struct icb_writer_fn { uintptr_t entry, writer; uint8_t n_refs; };
    icb_writer_fn wfuncs[8] = {};
    int n_wfuncs = 0;
    size_t budget = 0x1000000;   /* <= 16 MiB executable scan clamp */
    for (unsigned s = 0; s < n_exec && budget > 0; s++) {
        bool need = false;
        for (int g = 0; g < n_globals; g++) if (globals[g].n_writers < 4) need = true;
        if (!need) break;
        uintptr_t r_lo = exec_secs[s].lo, r_hi = exec_secs[s].hi;
        if (r_hi <= r_lo) continue;
        if (r_hi - r_lo > budget) {
            if (rip >= r_lo && rip < r_hi) {
                uintptr_t half = budget / 2;
                uintptr_t wlo = (rip - r_lo > half) ? ((rip - half) & ~(uintptr_t)0xFFF) : r_lo;
                if (wlo < r_lo) wlo = r_lo;
                uintptr_t whi = (r_hi - wlo > budget) ? wlo + budget : r_hi;
                r_lo = wlo; r_hi = whi;
            } else {
                r_hi = r_lo + budget;
            }
        }
        budget -= (size_t)(r_hi - r_lo);
        carry = 0;
        for (uintptr_t cur = r_lo; cur < r_hi; ) {
            need = false;
            for (int g = 0; g < n_globals; g++) if (globals[g].n_writers < 4) need = true;
            if (!need) break;
            size_t chunk = 0x1000 - (size_t)(cur & 0xFFF);
            if (chunk > ICB_CHUNK) chunk = ICB_CHUNK;
            if (chunk > r_hi - cur) chunk = (size_t)(r_hi - cur);
            if (!tt_seh_safe_read(cur, page + carry, chunk)) {
                carry = 0;
                cur += chunk;
                continue;
            }
            uintptr_t buf_va = cur - carry;
            size_t len = carry + chunk;
            size_t scan_end = (cur + chunk < r_hi) ? (len > 10 ? len - 10 : 0) : len;
            for (size_t i = 0; i < scan_end; i++) {
                uint8_t b0 = page[i];
                if (b0 != 0xC6 && b0 != 0x88 && b0 != 0x48 && b0 != 0x4C) continue;
                uintptr_t wtarget = 0;
                bool wmatch = false;
                if (b0 == 0xC6 && i + 7 <= len && page[i + 1] == 0x05) {
                    int32_t d; memcpy(&d, page + i + 2, 4);
                    wtarget = (buf_va + i + 7) + (uintptr_t)(int64_t)d;
                    wmatch = true;
                } else if (b0 == 0x88 && i + 6 <= len && (page[i + 1] & 0xC7) == 0x05) {
                    int32_t d; memcpy(&d, page + i + 2, 4);
                    wtarget = (buf_va + i + 6) + (uintptr_t)(int64_t)d;
                    wmatch = true;
                } else if ((b0 == 0x48 || b0 == 0x4C) && i + 7 <= len && page[i + 1] == 0x89 && (page[i + 2] & 0xC7) == 0x05) {
                    int32_t d; memcpy(&d, page + i + 3, 4);
                    wtarget = (buf_va + i + 7) + (uintptr_t)(int64_t)d;
                    wmatch = true;
                } else if (b0 == 0x48 && i + 11 <= len && page[i + 1] == 0xC7 && page[i + 2] == 0x05) {
                    int32_t d; memcpy(&d, page + i + 3, 4);
                    wtarget = (buf_va + i + 11) + (uintptr_t)(int64_t)d;
                    wmatch = true;
                }
                if (!wmatch) continue;
                for (int g = 0; g < n_globals; g++) {
                    if (globals[g].va != wtarget || globals[g].n_writers >= 4) continue;
                    globals[g].n_writers++;
                    uintptr_t writer = buf_va + i;
                    size_t p = crash_append_str(buf, sizeof buf, 0, "  icb global-writer");
                    p = append_code_addr(buf, sizeof buf, p, writer);
                    p = crash_append_str(buf, sizeof buf, p, " ->");
                    p = append_code_addr(buf, sizeof buf, p, wtarget);
                    p = crash_append_str(buf, sizeof buf, p, ":");
                    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
                    uintptr_t wlo = writer > 0xC0 ? writer - 0xC0 : 0;
                    if (wlo < r_lo) wlo = r_lo;
                    uintptr_t whi = UINTPTR_MAX - writer >= 0x10 ? writer + 0x10 : UINTPTR_MAX;
                    if (whi > r_hi) whi = r_hi;
                    icb_hex_dump(wlo, whi);
                    /* Resolve mov reg, [rip+disp32] (+ optional mov reg, [reg+disp8]) in the writer window. */
                    if (mod_size) {
                        uintptr_t plo = writer > 0x40 ? writer - 0x40 : 0;
                        if (plo < r_lo) plo = r_lo;
                        size_t pwant = (size_t)(whi - plo);
                        if (pwant > 80) pwant = 80;
                        uint8_t wwin[80];
                        size_t pf0 = 0x1000 - (size_t)(plo & 0xFFF);
                        if (pf0 > pwant) pf0 = pwant;
                        size_t pf1 = pwant - pf0;
                        bool pok0 = pf0 && tt_seh_safe_read(plo, wwin, pf0);
                        bool pok1 = pf1 && tt_seh_safe_read(plo + pf0, wwin + pf0, pf1);
                        uintptr_t pbase = pok0 ? plo : plo + pf0;
                        const uint8_t *pp = pok0 ? wwin : wwin + pf0;
                        size_t pgot = pok0 ? (pf0 + (pok1 ? pf1 : 0)) : (pok1 ? pf1 : 0);
                        for (size_t wi = 0; wi + 7 <= pgot; wi++) {
                            if ((pp[wi] != 0x48 && pp[wi] != 0x4C) || pp[wi + 1] != 0x8B || (pp[wi + 2] & 0xC7) != 0x05) continue;
                            int32_t d = 0; memcpy(&d, pp + wi + 3, 4);
                            uintptr_t gptr = (pbase + wi + 7) + (uintptr_t)(int64_t)d;
                            if (gptr < (uintptr_t)mod_base || gptr - (uintptr_t)mod_base > mod_size - 8) continue;
                            uint64_t p1 = 0;
                            if (!tt_seh_safe_read(gptr, &p1, 8)) continue;
                            bool logged_deref = false;
                            for (size_t dj = wi + 7; dj + 4 <= pgot && dj <= wi + 15; dj++) {
                                if ((pp[dj] & 0xFA) == 0x48 && pp[dj + 1] == 0x8B &&
                                    (pp[dj + 2] & 0xC0) == 0x40 && (pp[dj + 2] & 7) != 4) {
                                    int8_t off8 = (int8_t)pp[dj + 3];
                                    uint64_t p2 = 0;
                                    if (off8 >= 0 && p1 >= 0x10000 && tt_seh_safe_read((uintptr_t)(p1 + (uint64_t)off8), &p2, 8)) {
                                        size_t lp = crash_append_str(buf, sizeof buf, 0, "    icb writer-ptr");
                                        lp = append_code_addr(buf, sizeof buf, lp, gptr);
                                        lp = crash_append_str(buf, sizeof buf, lp, " -> 0x");
                                        lp = crash_append_hex(buf, sizeof buf, lp, p1);
                                        lp = crash_append_str(buf, sizeof buf, lp, ", [+0x");
                                        lp = crash_append_hex2(buf, sizeof buf, lp, (uint8_t)off8);
                                        lp = crash_append_str(buf, sizeof buf, lp, "] =");
                                        lp = append_code_addr(buf, sizeof buf, lp, (uintptr_t)p2);
                                        crash_write_line(tt_process::tt_log_fd_cached(), buf, lp);
                                        logged_deref = true;
                                        break;
                                    }
                                }
                            }
                            if (!logged_deref && p1) {
                                size_t lp = crash_append_str(buf, sizeof buf, 0, "    icb writer-ptr");
                                lp = append_code_addr(buf, sizeof buf, lp, gptr);
                                lp = crash_append_str(buf, sizeof buf, lp, " ->");
                                lp = append_code_addr(buf, sizeof buf, lp, (uintptr_t)p1);
                                crash_write_line(tt_process::tt_log_fd_cached(), buf, lp);
                            }
                        }
                    }
                    /* Record writer function start (.pdata first, else backward prologue scan / 16B align). */
                    if (n_wfuncs < 8) {
                        uintptr_t wentry = 0;
                        DWORD64 wmb = 0; bool wk = false;
                        RUNTIME_FUNCTION *wfe = lookup_entry(writer, &wmb, &wk, false);
                        uint32_t wbeg = 0;
                        if (wfe && wmb == mod_base && tt_peek_u32(&wfe->BeginAddress, &wbeg)) {
                            uintptr_t cand = (uintptr_t)mod_base + wbeg;
                            if (cand <= writer && writer - cand <= 0x4000) wentry = cand;
                        }
                        if (!wentry) {
                            uintptr_t slo = writer > 0x40 ? writer - 0x40 : 0;
                            if (slo < r_lo) slo = r_lo;
                            uint8_t pb[68] = {};
                            size_t plen = (size_t)(writer - slo);
                            if (plen > 64) plen = 64;
                            if (plen >= 4 && tt_seh_safe_read(writer - plen, pb, plen)) {
                                for (size_t k = plen; k >= 4; k--) {
                                    size_t idx = k - 4;
                                    uint8_t prev = idx > 0 ? pb[idx - 1] : 0xCC;
                                    if (prev != 0xCC && prev != 0x90 && prev != 0xC3 && prev != 0x00) continue;
                                    if ((pb[idx] == 0x48 && pb[idx + 1] == 0x89 && pb[idx + 2] == 0x5C && pb[idx + 3] == 0x24) ||
                                        (pb[idx] == 0x48 && (pb[idx + 1] == 0x83 || pb[idx + 1] == 0x81) && pb[idx + 2] == 0xEC) ||
                                        (pb[idx] == 0x40 && (pb[idx + 1] >= 0x53 && pb[idx + 1] <= 0x57)) ||
                                        pb[idx] == 0x55 || pb[idx] == 0x53) {
                                        wentry = (writer - plen) + idx;
                                        break;
                                    }
                                }
                            }
                            if (!wentry) wentry = writer & ~(uintptr_t)15u;
                        }
                        bool dup = false;
                        for (int wf = 0; wf < n_wfuncs; wf++) if (wfuncs[wf].entry == wentry) { dup = true; break; }
                        if (!dup && wentry >= r_lo && wentry <= writer) wfuncs[n_wfuncs++] = { wentry, writer, 0 };
                    }
                }
            }
            if (cur + chunk < r_hi) {
                carry = len > 10 ? 10 : len;
                memmove(page, page + len - carry, carry);
            }
            cur += chunk;
        }
    }
    if (!n_wfuncs) return;
    /* Scan module executable sections for lea reg, [rip+disp32] referencing each writer's function start (up to 2 sites each). */
    size_t ref_budget = 0x1000000;
    for (unsigned s = 0; s < n_exec && ref_budget > 0; s++) {
        bool need = false;
        for (int wf = 0; wf < n_wfuncs; wf++) if (wfuncs[wf].n_refs < 2) need = true;
        if (!need) break;
        uintptr_t r_lo = exec_secs[s].lo, r_hi = exec_secs[s].hi;
        if (r_hi <= r_lo) continue;
        if (r_hi - r_lo > ref_budget) r_hi = r_lo + ref_budget;
        ref_budget -= (size_t)(r_hi - r_lo);
        carry = 0;
        for (uintptr_t cur = r_lo; cur < r_hi; ) {
            need = false;
            for (int wf = 0; wf < n_wfuncs; wf++) if (wfuncs[wf].n_refs < 2) need = true;
            if (!need) break;
            size_t chunk = 0x1000 - (size_t)(cur & 0xFFF);
            if (chunk > ICB_CHUNK) chunk = ICB_CHUNK;
            if (chunk > r_hi - cur) chunk = (size_t)(r_hi - cur);
            if (!tt_seh_safe_read(cur, page + carry, chunk)) {
                carry = 0;
                cur += chunk;
                continue;
            }
            uintptr_t buf_va = cur - carry;
            size_t len = carry + chunk;
            size_t scan_end = (cur + chunk < r_hi) ? (len > 6 ? len - 6 : 0) : len;
            for (size_t i = 0; i < scan_end && i + 7 <= len; i++) {
                uint8_t b0 = page[i];
                if ((b0 != 0x48 && b0 != 0x4C) || page[i + 1] != 0x8D || (page[i + 2] & 0xC7) != 0x05) continue;
                int32_t d = 0; memcpy(&d, page + i + 3, 4);
                uintptr_t ltarget = (buf_va + i + 7) + (uintptr_t)(int64_t)d;
                for (int wf = 0; wf < n_wfuncs; wf++) {
                    if (wfuncs[wf].n_refs >= 2 || wfuncs[wf].entry != ltarget) continue;
                    wfuncs[wf].n_refs++;
                    uintptr_t site = buf_va + i;
                    size_t p = crash_append_str(buf, sizeof buf, 0, "  icb writer-ref");
                    p = append_code_addr(buf, sizeof buf, p, site);
                    p = crash_append_str(buf, sizeof buf, p, " ->");
                    p = append_code_addr(buf, sizeof buf, p, ltarget);
                    p = crash_append_str(buf, sizeof buf, p, ":");
                    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
                    uintptr_t dlo = site > 0x30 ? site - 0x30 : 0;
                    if (dlo < r_lo) dlo = r_lo;
                    uintptr_t dhi = UINTPTR_MAX - site >= 0x30 ? site + 0x30 : UINTPTR_MAX;
                    if (dhi > r_hi) dhi = r_hi;
                    icb_hex_dump(dlo, dhi);
                }
            }
            if (cur + chunk < r_hi) {
                carry = len > 6 ? 6 : len;
                memmove(page, page + len - carry, carry);
            }
            cur += chunk;
        }
    }
}
static void log_icb_fault(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const void *cb)
{
    uintptr_t rsp = (uintptr_t)ctx->Rsp;
    static uint64_t seen[TT_ICB_LOG_LINES];
    static int full;
    uintptr_t pc = (uintptr_t)rec->ExceptionAddress;
    if (rec->ExceptionCode == 0x80000004 /* EXCEPTION_SINGLE_STEP */) return;
    bool av = rec->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION && rec->NumberParameters >= 2;
    if (av && rec->ExceptionInformation[0] == 8 && tt_vm_program_prot((const void *)rec->ExceptionInformation[1]) == 0x01 /* PAGE_NOACCESS, reserved */) return;
    int slot = tt_log_once_slot(seen, full, ((uint64_t)pc << 1 | 1) ^ (uint64_t)rec->ExceptionCode << 32);   /* (never 0; a collision costs a line) */
    if (slot == 2) return;
    char buf[512]; size_t p = 0;
    if (slot == 1) {
        p = crash_append_str(buf, sizeof buf, p, "further instrumentation-callback faults are not logged");
        crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
        return;
    }
    p = crash_append_str(buf, sizeof buf, p, "exception 0x");
    p = crash_append_hex(buf, sizeof buf, p, rec->ExceptionCode);
    p = crash_append_str(buf, sizeof buf, p, " at");
    p = append_code_addr(buf, sizeof buf, p, pc);
    size_t ret = 0;
    bool exec_ret = false;
    if (av) {
        ULONG_PTR kind = rec->ExceptionInformation[0];
        p = crash_append_str(buf, sizeof buf, p, kind == 8 ? ", execute at 0x" : kind == 1 ? ", write to 0x" : ", read of 0x");
        p = crash_append_hex(buf, sizeof buf, p, (uint64_t)rec->ExceptionInformation[1]);
        if (kind == 8 && tt_seh_safe_read((uintptr_t)rsp, &ret, sizeof ret)) {
            exec_ret = true;
            p = crash_append_str(buf, sizeof buf, p, ", [rsp]");
            p = append_code_addr(buf, sizeof buf, p, ret);
        }
    }
    p = crash_append_str(buf, sizeof buf, p, ": to the instrumentation callback 0x");
    p = crash_append_hex(buf, sizeof buf, p, (uint64_t)(uintptr_t)cb);
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    if (exec_ret) {
    /* an execute fault (not a reserved page): the call that jumped there and the branch before it, i.e. the 64 bytes
     * before [rsp], the stack it left (return address, home area) and its operands */
    auto bytes_before = [&](const char *what, uintptr_t at, size_t nbytes) {
        for (size_t off = nbytes; off > 0; off -= 64) {
            p = crash_append_str(buf, sizeof buf, 0, off == nbytes ? what : "    +");
            if (off != nbytes) { p = crash_append_hex(buf, sizeof buf, p, (uint64_t)(nbytes - off)); p = crash_append_str(buf, sizeof buf, p, ":"); }
            uintptr_t end = at - (off - 64);
            for (uintptr_t a = at - off; a < end; a += 8) {
                size_t w;
                if (!tt_seh_safe_read(a, &w, sizeof w)) { p = crash_append_str(buf, sizeof buf, p, " ?? ?? ?? ?? ?? ?? ?? ??"); continue; }
                for (int i = 0; i < 8; i++) { p = crash_append_str(buf, sizeof buf, p, " "); p = crash_append_hex2(buf, sizeof buf, p, (uint8_t)(w >> 8 * i)); }
            }
            crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
        }
    };
    bytes_before("  64 bytes before [rsp]:", ret, 64);
    p = crash_append_str(buf, sizeof buf, 0, "  [rsp..rsp+0x28]:");
    for (int i = 0; i < 6; i++) {
        size_t w;
        p = tt_seh_safe_read(rsp + 8 * (uintptr_t)i, &w, sizeof w) ? append_code_addr(buf, sizeof buf, p, w) : crash_append_str(buf, sizeof buf, p, " ??");
    }
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    p = crash_append_str(buf, sizeof buf, 0, "  registers:");
    static const char *const names[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    const DWORD64 gp[16] = { ctx->Rax, ctx->Rcx, ctx->Rdx, ctx->Rbx, ctx->Rsp, ctx->Rbp, ctx->Rsi, ctx->Rdi,
                             ctx->R8, ctx->R9, ctx->R10, ctx->R11, ctx->R12, ctx->R13, ctx->R14, ctx->R15 };
    for (int i = 0; i < 16; i++) {
        p = crash_append_str(buf, sizeof buf, p, " ");
        p = crash_append_str(buf, sizeof buf, p, names[i]);
        p = crash_append_str(buf, sizeof buf, p, "=");
        p = crash_append_hex(buf, sizeof buf, p, gp[i]);
    }
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    /* the frame that made that call, unwound by its .pdata from [rsp] (ARC Raiders: the hook that called the function
     * which jumped away), with the code before its own return address; then up to kernelbase's kb_ntcall, if a hooked
     * ntdll export was called from there: its rsp and rbp (rbp: tt_ntb_bridge's record of the Win32 caller) */
    CONTEXT c = *ctx, next;
    c.Rip = ret; c.Rsp = rsp + 8;
    const uintptr_t kb = (uintptr_t)__atomic_load_n(&tt_kb_nt_call_pc, __ATOMIC_ACQUIRE);
    tt_walk_module walk_mod;
    for (int depth = 0; depth < 8; depth++) {
        DISPATCHER_CONTEXT dc = {};
        DWORD64 fb; bool fk;
        /* a return address at its function's EndAddress (a call to a noreturn function last): the call's .pdata entry */
        if (!lookup_entry(c.Rip, &fb, &fk, false, &walk_mod) && lookup_entry(c.Rip - 1, &fb, &fk, false, &walk_mod)) c.Rip--;
        if (!unwind_step(UNW_FLAG_NHANDLER, &c, &next, &dc, false, false, &walk_mod) || !next.Rip || next.Rsp <= c.Rsp) break;
        c = next;
        if (!depth) {
            p = crash_append_str(buf, sizeof buf, 0, "  caller:");
            p = append_code_addr(buf, sizeof buf, p, c.Rip);
            p = crash_append_str(buf, sizeof buf, p, ", rsp 0x");
            crash_write_line(tt_process::tt_log_fd_cached(), buf, crash_append_hex(buf, sizeof buf, p, c.Rsp));
            bytes_before("  256 bytes before the caller's return address:", c.Rip, 256);
            log_icb_cold_branches(c.Rip);
        }
        if (kb && c.Rip > kb && (c.Rip ^ kb) < 0x1000) {   /* kernelbase's raise page past kb_ntcall's entry is all kb_ntcall */
            p = crash_append_str(buf, sizeof buf, 0, "  kb_ntcall frame: rsp 0x");
            p = crash_append_hex(buf, sizeof buf, p, c.Rsp);
            p = crash_append_str(buf, sizeof buf, p, ", rbp 0x");
            p = crash_append_hex(buf, sizeof buf, p, c.Rbp);
            p = crash_append_str(buf, sizeof buf, p, ", tt_ntb_frame 0x");
            p = crash_append_hex(buf, sizeof buf, p, (uintptr_t)tt_ntb_frame);
            size_t kb_caller = 0;
            if (c.Rbp && tt_seh_safe_read((uintptr_t)c.Rbp + TT_NTB_RET, &kb_caller, sizeof kb_caller) && kb_caller) {
                p = crash_append_str(buf, sizeof buf, p, ", caller");
                p = append_code_addr(buf, sizeof buf, p, kb_caller);
            }
            crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
            break;
        }
    }
    }
    static uint32_t icb_fr_dumps;
    if (tt_debug >= 3 || (__atomic_load_n(&icb_fr_dumps, __ATOMIC_RELAXED) < 2u &&
                          __atomic_fetch_add(&icb_fr_dumps, 1, __ATOMIC_RELAXED) < 2u))
        tt_diag_dump_flight_recorder("icb_fault");
}
static __thread bool ac_reported;   /* this thread had its one #AC exception */
/* Linux reports both #DE divide-by-zero and #DE quotient overflow (e.g. INT_MIN / -1) as FPE_INTDIV:
 * decode the faulting DIV/IDIV operand to tell STATUS_INTEGER_OVERFLOW (divisor != 0) from divide-by-zero. */
static bool de_is_overflow(const CONTEXT *c)
{
    uint8_t b[15] = {};
    size_t n = tt_seh_safe_read_partial((uintptr_t)c->Rip, b, sizeof b);
    size_t i = 0;
    bool op16 = false, addr32 = false, seg_fsgs = false;
    while (i < n) {
        uint8_t p = b[i];
        if (p == 0x66) { op16 = true; i++; }
        else if (p == 0x67) { addr32 = true; i++; }
        else if (p == 0x64 || p == 0x65) { seg_fsgs = true; i++; }
        else if (p == 0xF0 || p == 0xF2 || p == 0xF3 || p == 0x26 || p == 0x2E || p == 0x36 || p == 0x3E) i++;
        else break;
    }
    bool has_rex = false;
    uint8_t rex = 0;
    if (i < n && (b[i] & 0xF0u) == 0x40u) { has_rex = true; rex = b[i++]; }
    if (i + 2 > n) return false;
    uint8_t op = b[i++], modrm = b[i++];
    if (op != 0xF6u && op != 0xF7u) return false;
    uint8_t reg = (modrm >> 3) & 7u;
    if (reg != 6u && reg != 7u) return false;
    uint8_t mod = modrm >> 6, rm = modrm & 7u;
    uint8_t rex_w = (rex >> 3) & 1u, rex_x = (rex >> 1) & 1u, rex_b = rex & 1u;
    auto gpr = [&](int idx) -> uint64_t {
        switch (idx & 15) {
        case 0: return c->Rax; case 1: return c->Rcx; case 2: return c->Rdx; case 3: return c->Rbx;
        case 4: return c->Rsp; case 5: return c->Rbp; case 6: return c->Rsi; case 7: return c->Rdi;
        case 8: return c->R8;  case 9: return c->R9;  case 10: return c->R10; case 11: return c->R11;
        case 12: return c->R12; case 13: return c->R13; case 14: return c->R14; default: return c->R15;
        }
    };
    size_t sz = (op == 0xF6u) ? 1u : (rex_w ? 8u : (op16 ? 2u : 4u));
    if (mod == 3u) {
        uint64_t v;
        if (op == 0xF6u) v = (!has_rex && rm >= 4u) ? ((gpr(rm - 4u) >> 8) & 0xFFu) : (gpr(rm | (rex_b << 3)) & 0xFFu);
        else {
            uint64_t r = gpr(rm | (rex_b << 3));
            v = sz == 8u ? r : (sz == 2u ? (r & 0xFFFFu) : (r & 0xFFFFFFFFu));
        }
        return v != 0;
    }
    if (seg_fsgs) return false;
    uint64_t addr = 0;
    if (mod == 0u && rm == 5u) {
        if (i + 4 > n) return false;
        int32_t d32 = 0; memcpy(&d32, b + i, 4); i += 4;
        addr = (uint64_t)((int64_t)(c->Rip + i) + d32);
    } else {
        if (rm == 4u) {
            if (i >= n) return false;
            uint8_t sib = b[i++];
            uint8_t sc = sib >> 6, idx = (uint8_t)(((sib >> 3) & 7u) | (rex_x << 3)), base = (uint8_t)((sib & 7u) | (rex_b << 3));
            if (mod == 0u && (sib & 7u) == 5u) {
                if (i + 4 > n) return false;
                int32_t d32 = 0; memcpy(&d32, b + i, 4); i += 4;
                addr = (uint64_t)(int64_t)d32;
            } else addr = gpr(base);
            if (idx != 4u) addr += gpr(idx) << sc;
        } else {
            addr = gpr(rm | (rex_b << 3));
        }
        if (mod == 1u) {
            if (i >= n) return false;
            addr += (uint64_t)(int64_t)(int8_t)b[i++];
        } else if (mod == 2u) {
            if (i + 4 > n) return false;
            int32_t d32 = 0; memcpy(&d32, b + i, 4); i += 4;
            addr += (uint64_t)(int64_t)d32;
        }
    }
    if (addr32) addr &= 0xFFFFFFFFu;
    uint64_t val = 0;
    if (!tt_seh_safe_read((uintptr_t)addr, &val, sz)) return false;
    return val != 0;
}

bool tt_has_fsgsbase;   /* util/sig_entry.h */
/* the instruction at pc has the segment prefix seg */
static bool insn_has_prefix(DWORD64 pc, uint8_t seg)
{
    for (int i = 0; i < 15; i++) {
        uint8_t b = 0;
        if (!tt_peek_u8((const uint8_t *)(uintptr_t)(pc + (DWORD64)i), &b)) return false;
        if (b == seg) return true;
        if (b == 0x26 || b == 0x2e || b == 0x36 || b == 0x3e || b == 0x64 || b == 0x65 ||
            b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3 ||
            (b >= 0x40 && b <= 0x4f)) continue;
        return false;
    }
    return false;
}
static inline unsigned long read_gs_base(void)
{
    unsigned long gs = 0;
    if (__builtin_expect(tt_has_fsgsbase, 1))
        __asm__ volatile("rdgsbase %0" : "=r"(gs));
    else
        syscall(SYS_arch_prctl, ARCH_GET_GS, &gs);
    return gs;
}

/* SIGTRAP's handler lets every signal in (tt_seh_init); tt_sig_entry's ask here first and wait as if they were blocked. Nothing reads the
 * thread data: they may be the program's still. */
extern "C" {
extern char tt_trap_noted[], tt_trap_go_sp[], tt_trap_go_end[];   /* seh_asm.S */
void tt_trap_entry(int sig, siginfo_t *si, void *ucv);
void tt_trap_go(ucontext_t *uc, tt_sig_top *top);
__attribute__((visibility("hidden"))) __thread uintptr_t tt_trap_target;
}
static_assert(offsetof(tt_sig_top, trap) == 56 && TT_SIG_STACK_SIZE == 0xffc0 && TT_SIG_TOP_MARK == 0x6B63615453676953ull && offsetof(ucontext_t, uc_link) == 8 &&
              offsetof(ucontext_t, uc_stack) == 16 && offsetof(ucontext_t, uc_mcontext) == 40 && offsetof(ucontext_t, uc_mcontext.fpregs) == 224, "in tt_trap_entry, tt_trap_go");
static uint64_t fault_mask;   /* the signals that wait while a fault is handled */
static bool eos_proton_sigs;  /* EOS Proton rt_sigaction mode: SA_RESTART|SA_ONSTACK|SA_SIGINFO (no SA_NODEFER), mask 0x10012a07 */
static inline void eos_fault_apply_mask(const ucontext_t *uc)
{
    constexpr uint64_t sync_mask =
        (1ull << (SIGSEGV - 1)) | (1ull << (SIGBUS - 1)) | (1ull << (SIGILL - 1)) |
        (1ull << (SIGFPE - 1)) | (1ull << (SIGTRAP - 1)) | (1ull << (SIGABRT - 1)) |
        (1ull << (SIGSYS - 1));
    uint64_t m = 0;
    memcpy(&m, &uc->uc_sigmask, sizeof m);
    m = (m | fault_mask) & ~sync_mask;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &m, NULL, sizeof m);
}
/* From here on signals are blocked in SIGTRAP's handler as in the others, and it ends with rt_sigreturn (uc_link, 0 from the kernel, says so) */
[[gnu::no_stack_protector]] static void trap_block(void *ucv)
{
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &fault_mask, NULL, sizeof fault_mask);
    ((ucontext_t *)ucv)->uc_link = (ucontext_t *)ucv;
    if (tt_sig_top *top = tt_sig_top_of(ucv)) top->trap = 0;
}
[[gnu::no_stack_protector]] bool tt_sig_wait(int sig, siginfo_t *si, void *ucv)
{
    if (sig == SIGSYS) return false;
    ucontext_t *const uc = (ucontext_t *)ucv;
    greg_t *const g = uc->uc_mcontext.gregs;
    const uintptr_t pc = (uintptr_t)g[REG_RIP], sp = (uintptr_t)g[REG_RSP];
    tt_sig_top *const top = tt_sig_top_of(ucv);
    ucontext_t *trap = nullptr;
    bool clear_trap = false;
    if (pc >= (uintptr_t)tt_trap_entry && pc < (uintptr_t)tt_trap_noted) {
        trap = (ucontext_t *)g[REG_RDX];
        if (top && !top->trap) { top->trap = (uintptr_t)trap; clear_trap = true; }
    } else if (pc >= (uintptr_t)tt_trap_go && pc < (uintptr_t)tt_trap_go_end) {   /* half out: by rt_sigreturn after all */
        trap = (ucontext_t *)(pc < (uintptr_t)tt_trap_go_sp ? (uintptr_t)g[REG_RDI] : sp);
        g[REG_RSP] = (greg_t)trap;
        g[REG_RIP] = ((const greg_t *)trap)[-1];   /* (the handler's return address: libc's __restore_rt) */
        if (top && !top->trap) top->trap = (uintptr_t)trap;
        clear_trap = true;
    } else if (pc == (uintptr_t)tt_trap_go_end) { g[REG_RIP] = (greg_t)tt_trap_target; return false; }   /* out but for the jump */
    else if (top && sp < top->trap && sp >= (uintptr_t)uc->uc_stack.ss_sp) trap = (ucontext_t *)top->trap;
    if (!trap) return false;
    trap->uc_link = trap;
    uint64_t m;
    memcpy(&m, &uc->uc_sigmask, sizeof m);   /* (the kernel's 64 bits; its siginfo follows them) */
    m |= fault_mask;
    memcpy(&uc->uc_sigmask, &m, sizeof m);
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &fault_mask, NULL, sizeof fault_mask);
    if (clear_trap && top) top->trap = 0;
    /* libc's syscall() stays inside SUD's allowed range (raw inline-asm syscall would trigger SIGSYS); temporarily ensure host FS/tcb[0,2] and preserve errno */
    const uintptr_t was_fs = top ? tt_fs_base() : 0;
    uintptr_t *const tcb = top ? (uintptr_t *)top->base : nullptr;
    const uintptr_t was_tcb0 = tcb ? tcb[0] : 0, was_tcb2 = tcb ? tcb[2] : 0;
    if (top && was_fs != top->base) tt_fs_base_set(top->base);
    if (tcb && was_tcb0 != top->base) tcb[0] = top->base;
    if (tcb && was_tcb2 != top->base) tcb[2] = top->base;
    const int saved_errno = errno;
    const pid_t pid = getpid(), tid = (pid_t)syscall(SYS_gettid);
    bool requeued = false;
    for (int tries = 0; tries < 256; tries++) {
        if (syscall(SYS_rt_tgsigqueueinfo, pid, tid, sig, si) == 0) { requeued = true; break; }
        if (errno != EAGAIN) break;
        if (si && si->si_code == SI_TIMER) break;
        if (tries < 16) __builtin_ia32_pause();
        else syscall(SYS_sched_yield);
    }
    /* H18B-2: if Titania's own SIG_SUSPEND could not be re-queued (e.g. RT signal queue full), clear its pending
     * coalescing bit via host-FS bound_thread (never %gs/tt_current before tt_sig_teb) so future kicks aren't suppressed. */
    const bool own_sig = si && (si->si_code == SI_TKILL || si->si_code == SI_QUEUE) && si->si_pid == pid;
    if (!requeued && sig == SIG_SUSPEND && own_sig) {
        if (tt_thread *t = tt_process::bound_thread) {
            const bool self_susp = si->si_code == SI_QUEUE && si->si_value.sival_int == 0x5455 /* SUSP_SELF */;
            const bool force = si->si_code == SI_QUEUE && si->si_value.sival_int == 0x5454 /* SUSP_FORCE */;
            if (!self_susp)
                __atomic_and_fetch(&t->susp_sig_pending, ~(force ? 2u : 1u), __ATOMIC_SEQ_CST);
        }
    }
    errno = saved_errno;
    if (tcb && was_tcb2 != top->base) tcb[2] = was_tcb2;
    if (tcb && was_tcb0 != top->base) tcb[0] = was_tcb0;
    if (top && was_fs != top->base) tt_fs_base_set(was_fs);
    return true;
}
/* The usual end of SIGTRAP's handler: a jump to where uc leads instead of rt_sigreturn. Returns when that one has to do it */
static __attribute__((noinline)) void trap_leave(ucontext_t *uc)
{
    if (__builtin_expect(__atomic_load_n(&eos_proton_sigs, __ATOMIC_RELAXED), 0)) return;
    extern __thread int tt_in_fault_handler;
    const greg_t *g = uc->uc_mcontext.gregs;
    tt_sig_top *const top = tt_sig_top_of(uc);
    uint32_t magic = 0;
    uint16_t ss;
    if (uc->uc_mcontext.fpregs) memcpy(&magic, (const char *)uc->uc_mcontext.fpregs + 464, sizeof magic);
    __asm__("movw %%ss, %0" : "=r"(ss));
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    return;   /* (make asan/tsan: the frames on the signal stack end one by one) */
#endif
    const uint16_t saved_ss = (uint16_t)((uint64_t)g[REG_CSGSFS] >> 48);
    if (!top || magic != 0x46505853 /* FP_XSTATE_MAGIC1 */ ||
        (saved_ss != ss && (saved_ss != 0 || (uc->uc_flags & 0x4u /* UC_STRICT_RESTORE_SS */))) ||
        (g[REG_EFL] & 0x10000) /* RF */) return;
    tt_trap_target = (uintptr_t)g[REG_RIP];
    tt_in_fault_handler--;
    tt_trap_go(uc, top);
    tt_in_fault_handler++;
}
static int crash_stop_test;    /* TitaniaSehGuardTest 0x7E570003, 0x7E570005: 1, stop before the end, for a look at /proc/<pid>/smaps; 0x7E57000C: 2 */
static __attribute__((noinline)) void fault_handler(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = ((ucontext_t*)ucv);
    DWORD64 pc = uc->uc_mcontext.gregs[REG_RIP];
    /* #AC: an unaligned access with EFLAGS.AC set. 64-bit Windows raises one exception for it, the context with AC,
     * and lets every later unaligned access of the thread through (Wine's ntdll exception tests, test_exceptions'
     * align_check: 1 exception, where Wine has 0). So: the first one in the program's code is dispatched (below);
     * for every other one (the retry after the handler, the runtime's own code under a program's AC) the flag
     * goes off and the instruction runs again. Not as there: the program's pushf shows AC cleared after that.
     * A signal handler starts with the interrupted code's AC: off, before this one reads unaligned itself. */
    bool ac = sig == SIGBUS && si->si_code == BUS_ADRALN && (uc->uc_mcontext.gregs[REG_EFL] & 0x40000);
    if (uc->uc_mcontext.gregs[REG_EFL] & 0x40000) __builtin_ia32_writeeflags_u64(__builtin_ia32_readeflags_u64() & ~0x40000ull);
    extern __thread sigjmp_buf *tt_unwind_guard;
    /* 32-bit code (CS 0x23) gets none, as on Windows */
    if (ac && (ac_reported || tt_unwind_guard || (uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffffu) == 0x23u || host_exec_code(pc))) { uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x40000; return; }
    /* A walk of host frames met a wrong unwind table (process.cpp, seh_host_unwind.cpp); memory faults only so SIGABRT is
     * never swallowed by siglongjmp. A protection fault may be its own next stack page or a guard page: those are opened
     * first, below (bug: about half of all new threads lost their first exception across an API). Not when SIG_SUSPEND is
     * blocked in uc_sigmask (a walk inside the suspend handler): jump at once without lifting PAGE_GUARD or taking mem_lock. */
    bool walking = tt_unwind_guard && (sig == SIGSEGV || sig == SIGBUS);
    if (walking && (in_fatal_crash || sig != SIGSEGV || si->si_code != SEGV_ACCERR || sigismember(&uc->uc_sigmask, SIG_SUSPEND) == 1)) tt_walk_fault_jump(uc, host_mxcsr_mask);
    /* Re-entrancy guard (SA_NODEFER is set): checked before tt_vm_fault/lookup_entry/host chain so a
     * secondary fault during fatal crash logging never takes locks or enters Windows SEH dispatch. */
    if (in_fatal_crash) {
        if (sig == SIGABRT) reraise_sigabrt(true);
        if (sig == SIGSEGV || sig == SIGBUS) {
            if (pc == (DWORD64)(uintptr_t)tt_peek_fault) { uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)tt_peek_fixup; return; }
            if (uintptr_t r = tt_peek_resume((uintptr_t)pc)) { uc->uc_mcontext.gregs[REG_RIP] = (greg_t)r; return; }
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
    extern __thread int tt_in_fault_handler;
    struct FaultHandlerGuard {
        FaultHandlerGuard() { tt_in_fault_handler++; }
        ~FaultHandlerGuard() { tt_in_fault_handler--; }
    } fh_guard;
    tt_thread *bt = tt_process::bound_thread;   /* async-signal-safe (host-FS TLS): parked EOS TID==PID may hold borrowed GS */
    bool pe_thread = bt != nullptr && bt->teb != nullptr;
    bool gs_restored = false;
    if (pe_thread && !read_gs_base()) {
        syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)(uintptr_t)bt->teb);
        gs_restored = true;
    }
    if (gs_restored && sig == SIGSEGV && si->si_code == SEGV_MAPERR && !(uc->uc_mcontext.gregs[REG_ERR] & 0x10)) {
        /* Program zeroed GS_BASE (e.g. push/pop %gs) then read %gs: (TEB): retry with GS_BASE restored. */
        if (insn_has_prefix(pc, 0x65)) return;
    }
    if (sig == SIGSEGV) {
        extern uintptr_t tt_unixlib_dispatcher_fallback(uintptr_t pc, uintptr_t fault_addr, uintptr_t rsp, uintptr_t r10, uint32_t rdx, int si_code, bool is_exec, bool *fix_rcx);
        bool fix_rcx = false;
        if (uintptr_t fb = tt_unixlib_dispatcher_fallback((uintptr_t)pc, (uintptr_t)si->si_addr, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP], (uintptr_t)uc->uc_mcontext.gregs[REG_R10], (uint32_t)uc->uc_mcontext.gregs[REG_RDX], si->si_code, (uc->uc_mcontext.gregs[REG_ERR] & 0x10) != 0, &fix_rcx)) {
            if (fix_rcx) uc->uc_mcontext.gregs[REG_RCX] = uc->uc_mcontext.gregs[REG_R10];
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)fb;
            return;
        }
    }
    if (sig == SIGABRT) {
        /* Strictly async-signal-safe Phase 1 only: SIGABRT frequently originates inside glibc
         * malloc/loader locks where dladdr/_Unwind_Backtrace would deadlock. */
        log_host_crash(sig, si, uc, pe_thread, /*phase2=*/false);
        reraise_sigabrt(false);
        in_fatal_crash = 0;
        return;
    }
    void *fault_addr = si->si_addr;
    /* a guard page (PAGE_GUARD) or the end of the thread's stack: kernel32.cpp lifts the protection. That comes
     * first: a fault-safe read below then fails having used the guard up, as a probe of the Windows kernel does. */
    int vm = sig == SIGSEGV && si->si_code == SEGV_ACCERR && !slist_pop_guard((uintptr_t)pc, si->si_addr) ? tt_vm_fault(si->si_addr, pe_thread ? tt_current() : NULL, uc->uc_mcontext.gregs[REG_ERR] & 0x10 ? 8 : (uc->uc_mcontext.gregs[REG_ERR] & 2) != 0, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP]) : 0;
    if (sig == SIGSEGV && (vm == 0 || vm == 3) && tt_lazy_export_dir(si->si_addr, 1)) return;   /* a base DLL's export directory, built now: the access runs again */
    if (vm == 3) return;
    bool stack_end = vm == 4;   /* a guard page like any other for the runtime's own accesses and probes */
    if (stack_end) vm = 1;
    bool overflow_return = false;
    bool chkstk_fault = false;
    /* the program's own touch in the room below its stack: the overflow that waits for a call to return (stack_room.h) */
    const bool in_room = !vm && pe_thread && sig == SIGSEGV && si->si_code == SEGV_ACCERR && !(uc->uc_mcontext.gregs[REG_ERR] & 0x10)
        && tt_stack_room_told_at(tt_current(), (uintptr_t)si->si_addr, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP]);
    bool leaves = false;   /* the runtime's own code there is left for it */
    if ((sig == SIGSEGV || sig == SIGBUS) && pe_thread
        && pc >= (DWORD64)(uintptr_t)tt___chkstk && pc < (DWORD64)(uintptr_t)tt___chkstk_end) {
        if (vm == 1 && !stack_end) return;   /* PAGE_GUARD lifted by tt_vm_fault: retry the probe */
        tt_thread *t = tt_current();
        uintptr_t chk_sp = (uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
        if (vm == 0 && sig == SIGSEGV && si->si_code == SEGV_ACCERR && tt_stack_guard_on_stack(t, fault_addr, chk_sp))
            vm = 2;
        if (in_room) { vm = 2; tt_stack_room_open(t); }
        if (vm == 2) tt_stack_zone_open(t);
        if (unwind_chkstk64(uc, pc)) {
            pc = (DWORD64)uc->uc_mcontext.gregs[REG_RIP];
            if (pc == (DWORD64)(uintptr_t)tt_pe_ret_tramp && tt_pe_ret_apply(ucv))
                pc = (DWORD64)uc->uc_mcontext.gregs[REG_RIP];
            chkstk_fault = true;
            overflow_return = vm == 2 || stack_end;
        }
    }
    if (sig == SIGSEGV && pe_thread && pc && pc == tt_stack_overflow_magic()) {
        /* a call of the runtime that touched the end of the stack has returned: STATUS_STACK_OVERFLOW, at the
         * program's real return address, with the registers the call left */
        if (void *ret = tt_stack_zone_return(tt_current(), &fault_addr)) {
            pc = (DWORD64)(uintptr_t)ret;
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)pc;
            /* on to a SetThreadContext pending at that return (process.cpp): it applies first */
            if (ret == (void *)tt_pe_ret_tramp && tt_pe_ret_apply(ucv)) pc = (DWORD64)uc->uc_mcontext.gregs[REG_RIP];
            leaves = ret != (void *)tt_pe_ret_tramp && tt_code_is_titania((void *)pc);
            if (leaves && !tt_stack_room_leave((uintptr_t)pc)) { tt_stack_room_pend(tt_current(), program_return_slot(tt_current(), (DWORD64)uc->uc_mcontext.gregs[REG_RSP], (uintptr_t)pc)); return; }
            if (!leaves && tt_stack_end_quiet(tt_current(), (uintptr_t)uc->uc_mcontext.gregs[REG_RSP])) return;
            tt_thread *t = tt_current();
            if (leaves || (t->teb && (uintptr_t)fault_addr < *(uintptr_t *)(t->teb + TEB_DeallocationStack) + 0x2000)) tt_stack_room_open(t);
            vm = 2; overflow_return = true;
        }
    }
    /* tt_peek_word / tt_peek_table faulted on memory access (SIGSEGV/SIGBUS only, never SIGTRAP) */
    if (sig == SIGSEGV || sig == SIGBUS) {
        if (pc == (DWORD64)(uintptr_t)tt_peek_fault) { uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)tt_peek_fixup; return; }
        if (uintptr_t r = tt_peek_resume((uintptr_t)pc)) {
            bool gp = sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_TRAPNO] == 13 && !vm;
            tt_peek_fault_addr = gp ? ~(uintptr_t)0 : (uintptr_t)si->si_addr;
            tt_peek_fault_vm = gp ? -1 : vm;
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)r;
            return;
        }
    }
    bool single_step = sig == SIGTRAP && tt_trap_single_step(si->si_code, (long)uc->uc_mcontext.gregs[REG_TRAPNO]);
    /* a system call made with the trap flag set has returned (syscall.cpp put the flag back on its way out): the
     * step is the program's, at the address the call returns to, as Windows reports it after "syscall" */
    if (single_step && pe_thread && tt_syscall_step_exit(ucv)) pc = (DWORD64)uc->uc_mcontext.gregs[REG_RIP];
    bool known = chkstk_fault, host_fault = false, host_guard = false;
    if (pe_thread && !known && !walking) known = is_known_code_signal(pc, tt_in_fault_handler == 1);
    /* No module or function table: the program's when it runs in memory the program allocated (a JIT without
     * tables), or when its own jmp/call landed in its memory that cannot run (NX, decommitted, PAGE_GUARD: the
     * program gets the access violation or the guard page violation, as on Windows). An instruction fetch fault
     * outside the program's memory (NULL, unmapped) is decided by who jumped there via [rsp] and rsp: a program
     * return address, or a non-host [rsp] (e.g. push 0; ret or jmp 0 on a custom guest stack) on a guest stack
     * goes to the program's VEH/SEH; a NULL function pointer that host code called (host_exec_code([rsp]) == true)
     * or an unreadable stack is a fault of host code (below: dispatched too on a program thread, with its log line).
     * Titania's thunk pools and host JITs are not the program's memory: their faults are host's.
     * Bug: a fetch fault was decided only by [rsp], so the program's jmp into its own PAGE_NOACCESS or
     * PAGE_GUARD memory was a host crash (and the guard was used up, the access silently retried). */
    if (pe_thread && !known && !walking) {
        size_t ret;
        known = tt_vm_program_prot((const void *)pc) >= 0;
        if (!known && sig == SIGSEGV && (uc->uc_mcontext.gregs[REG_ERR] & 0x10)) {   /* PF_INSTR */
            DWORD64 rsp = (DWORD64)uc->uc_mcontext.gregs[REG_RSP];
            known = tt_peek_word((const size_t *)rsp, &ret)
                && (program_return(ret)
                    || (!host_exec_code(ret) && (tt_vm_program_prot((const void *)rsp) >= 0 || stack_ok(rsp))));
        }
        /* 32-bit compatibility mode (CS = 0x23, Heaven's Gate): host x86_64 code never runs with CS=0x23 */
        if (!known && (uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffffu) == 0x23u)
            known = true;
        /* ntdll!DbgUserBreakPoint / DbgBreakPoint: real int3; ret stubs in the runtime (pc points at ret) */
        if (!known && sig == SIGTRAP && !single_step && tt_is_dbg_bp_addr((uintptr_t)pc - 1))
            known = true;
        if (!known && single_step) known = tt_dr_hit_told(si->si_code);
    }
    if (single_step && known) tt_host_steps = 0;
    if (!pe_thread || !known) {
        if (ac) { uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x40000; return; }   /* not the program's code: above */
        if (!leaves && pe_thread && sig == SIGSEGV && si->si_code == SEGV_ACCERR) {
            /* the end of the stack: open what this code needs; the program gets the overflow when it is back there */
            tt_thread *t = tt_current();
            int host = !vm ? tt_vm_stack_host(t, si->si_addr, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP]) : 0;
            if (host == 3) {   /* the last part of the room: when the program itself is in there, its overflow comes now */
                void **slot = program_return_slot(t, (DWORD64)uc->uc_mcontext.gregs[REG_RSP]);
                if (slot && (uintptr_t)slot >= *(uintptr_t *)(t->teb + TEB_DeallocationStack) + 0x1000) { tt_stack_end_host(t, si->si_addr, slot); return; }
                if (walking) return;
                if (!tt_stack_room_leave((uintptr_t)pc)) { tt_stack_room_pend(t, program_return_slot(t, (DWORD64)uc->uc_mcontext.gregs[REG_RSP], (uintptr_t)pc)); return; }
                fault_addr = *(void **)(t->teb + TEB_DeallocationStack);
                tt_stack_room_open(t);
                vm = 2; leaves = true;
            } else if (stack_end || host == 2) {
                tt_stack_end_host(t, si->si_addr, program_return_slot(t, (DWORD64)uc->uc_mcontext.gregs[REG_RSP]));
                return;
            }
            if (vm == 2 && !leaves && tt_stack_zone_host(t, si->si_addr, program_return_slot(t, (DWORD64)uc->uc_mcontext.gregs[REG_RSP]))) return;
            if (host && !leaves) return;
        }
        if (vm == 1 && (!pe_thread || walking)) return;   /* host thread or unwind walker: lift & retry */
        if (walking && !leaves) { tt_in_fault_handler--; tt_walk_fault_jump(uc, host_mxcsr_mask); }
        /* the trap flag carried into the runtime's own code (tt_step_host), or a data breakpoint the runtime touched */
        if (single_step && pe_thread) {
            /* ... into a system call stub's builtin (the stub's jump just ran): the call is made as the program's own
             * "syscall" there, which reports the step when it returns (syscall.cpp) */
            if (tt_syscall_step_stub(ucv)) return;
            if (!tt_step_host((uintptr_t)pc, uc->uc_mcontext.gregs)) uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
            return;
        }
        if (vm == 1) {
            /* CRTN-14: PAGE_GUARD touched in host code reached from a guest export (e.g. CRT strlen/wcstod).
             * If a host lock is held, on altstack, or in host ELF, silently retry; else dispatch STATUS_GUARD_PAGE_VIOLATION. */
            const char *fatal = tt_host_fault_fatal(si, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP], [&] { return program_return_slot(tt_current(), (DWORD64)uc->uc_mcontext.gregs[REG_RSP]); });
            if (fatal) return;
            exit_fault_park();
            host_fault = true;
            host_guard = true;
        } else {
            /* a host library's handler of its own faults (recorded by syscall.cpp's sigaction: Titania's stays first) */
            extern bool tt_signal_host_chain(int sig, siginfo_t *si, void *ucv);
            if (sig == SIGTRAP) trap_block(ucv);
            tt_in_fault_handler--;   /* (it may leave by longjmp) */
            bool taken = !leaves && tt_signal_host_chain(sig, si, ucv);
            tt_in_fault_handler++;
            if (taken) return;
            exit_fault_park();
            /* A memory fault of the runtime's code on a program thread: mostly a bad pointer the program handed to an
             * API, or a bad callback Titania called. Windows raises the access violation inside the system DLL and the
             * program's handlers see it, so it is dispatched as any fault of the program, with the real context (a handler
             * that repairs the memory continues the host code). Bug: the process died of the signal, silently. */
            host_fault = pe_thread && tt_program_fault(sig, si);
            if (!host_fault) {
                /* any other fault in host code is the end: never silent, then the previous/default action (a core dump) */
                log_host_crash(sig, si, uc, pe_thread, /*phase2=*/true);
                sigaction(sig, &prev_actions[sig], NULL);
                return;
            }
        }
    }
    exit_fault_park();
    /* the same for a call of the runtime's that landed in the program's memory that cannot run (a bad callback): the
     * program's fault at that address, but the frames below it are host frames */
    size_t host_ret = 0;   /* (non-zero below only when this path made it a host fault) */
    if (!host_fault && sig == SIGSEGV && (uc->uc_mcontext.gregs[REG_ERR] & 0x10) && !overflow_return && !chkstk_fault
        && pc == (DWORD64)(uintptr_t)si->si_addr && tt_peek_word((const size_t *)uc->uc_mcontext.gregs[REG_RSP], &host_ret) && host_exec_code(host_ret))
        host_fault = true;
    /* never silent, also when a handler of the program takes it; a fault that can only be the runtime's bug stays fatal
     * (seh_diag.h; bug: it was dispatched with the runtime's locks held, or on the signal stack) */
    if (host_fault) {
        const char *fatal = host_guard ? nullptr : tt_host_fault_fatal(si, (uintptr_t)uc->uc_mcontext.gregs[REG_RSP], [&] { return program_return_slot(tt_current(), (DWORD64)uc->uc_mcontext.gregs[REG_RSP]); });
        /* FINALS-DENUVO-LOG-1: execute fault on a PAGE_NOACCESS callback (Denuvo on-demand decryption) — keep fatal checks, skip stderr/site-budget spam. */
        const bool expected_noaccess_cb = !fatal && host_ret && tt_vm_program_prot((const void *)pc) == 0x01 /* PAGE_NOACCESS */;
        if ((!leaves && !expected_noaccess_cb) || fatal) log_host_fault(sig, si, pc, (DWORD64)host_ret, fatal, host_guard);
        if (fatal) {
            log_host_crash(sig, si, uc, pe_thread, /*phase2=*/true);
            sigaction(sig, &prev_actions[sig], NULL);
            return;
        }
    }
    /* __fastfail(code) is "int 0x29" (#GP -> SIGSEGV). Windows does not dispatch it to any
     * handler: the process ends at once with STATUS_STACK_BUFFER_OVERRUN. Rust's abort() and
     * the MSVC CRT's security checks use it, so report it instead of an access violation. The #GP's error code
     * names the gate (0x29 << 3 | IDT); the code is read only to confirm, fault-safe (bug: a plain read of an
     * execute fault's pc faulted inside this handler and the process died instead of getting the violation). */
    uint16_t insn;
    /* "int 0x2e" (#GP, error code 0x2e << 3 | IDT): Windows' other way into the kernel, a system call (syscall.cpp;
     * Windows' stubs take it when KUSER_SHARED_DATA.SystemCall is set, as Titania's is) */
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_ERR] == 0x172
        && tt_peek_u16((const void *)pc, &insn) && insn == 0x2ECD) {
        extern void tt_syscall_redirect(void *uc, uintptr_t resume, bool is_int2e);
        tt_syscall_redirect(uc, (uintptr_t)pc + 2, true);
        return;
    }
    /* int 2c / int 2d (seh_diag.h); the debug services that raise nothing go on after the instruction's 3 bytes */
    tt_soft_int soft = {};
    bool soft_int = sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_TRAPNO] == 13
        && tt_soft_int_decode((unsigned long)uc->uc_mcontext.gregs[REG_ERR], (uint64_t)uc->uc_mcontext.gregs[REG_RAX],
                              (uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffffu) != 0x23u, (const uint8_t *)pc, &soft);
    if (soft_int && soft.skip) { uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(pc + (DWORD64)soft.ip_off); return; }
    unsigned len, popped, reg;
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_TRAPNO] == 13 && uc->uc_mcontext.gregs[REG_ERR] == 0x50
        && (len = tt_selector_53_insn((const uint8_t *)pc, (uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffffu) != 0x23u, &popped, &reg))) {
        uc->uc_mcontext.gregs[REG_RIP] += len;
        uc->uc_mcontext.gregs[REG_RSP] += popped;
        return;
    }
    /* Topic 525: a hand-mapped copy of an x64 builtin's system32 file jumped through a sentinel slot in .data
     * (#GP with error code 0): fill the copy's table on the host syscall stack outside the signal handler. */
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_TRAPNO] == 13
        && uc->uc_mcontext.gregs[REG_ERR] == 0 && (uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffffu) != 0x23u
        && tt_manual_builtin_fault(uc, (uintptr_t)pc))
        return;
    if (sig == SIGSEGV && si->si_code == SI_KERNEL && uc->uc_mcontext.gregs[REG_ERR] == 0x14a
        && tt_peek_u16((const void *)pc, &insn) && insn == 0x29CD) {
        unsigned long code = (unsigned long)uc->uc_mcontext.gregs[REG_RCX] & 0xffffffffu;
        if (__atomic_load_n(&tt_dbg_on, __ATOMIC_ACQUIRE) && !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) {
            DWORD64 rsp = uc->uc_mcontext.gregs[REG_RSP];
            uintptr_t ff_addr = (rsp >= sizeof(fault_frame)) ? (((uintptr_t)rsp - sizeof(fault_frame)) & ~(uintptr_t)63u) : 0;
            if (fault_frame_writable(ff_addr, sizeof(fault_frame), tt_current(), (uintptr_t)rsp)) {
                fault_frame *ff = (fault_frame *)ff_addr;
                memset(&ff->rec, 0, sizeof ff->rec);
                ff->rec.ExceptionCode = 0xC0000409u;
                ff->rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
                ff->rec.ExceptionAddress = (void *)pc;
                ff->rec.NumberParameters = 1;
                ff->rec.ExceptionInformation[0] = (ULONG_PTR)code;
                ucontext_to_context(uc, &ff->ctx);
                uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x40500;
                uc->uc_mcontext.gregs[REG_RSP] = (greg_t)&ff->ctx;
                uc->uc_mcontext.gregs[REG_RIP] = (greg_t)tt_fastfail_trampoline;
                ucontext_set_cs(uc, tt_host_cs64);
                return;
            }
        }
        char msg[96] = "titania: __fastfail(0x", *p = msg + 22;
        for (int sh = 28; sh >= 0; sh -= 4) *p++ = "0123456789abcdef"[(code >> sh) & 15];
        const char *tail = "): process terminated (STATUS_STACK_BUFFER_OVERRUN)\n";
        while (*tail) *p++ = *tail++;
        int fd = tt_process::tt_log_fd_cached();
        if (fd >= 0 && fd != 2) {
            ssize_t w;
            do { w = write(fd, msg, (size_t)(p - msg)); } while (w < 0 && errno == EINTR);
        }
        if (write(2, msg, (size_t)(p - msg)) < 0) { /* nothing to do */ }
        extern int tt_relay_ring_on;
        if (__atomic_load_n(&tt_relay_ring_on, __ATOMIC_ACQUIRE)) {   /* async-signal-safe relay dump */
            extern void tt_relay_dump(int n);
            tt::module_loc loc = tt::locate_module_by_addr_signal((void *)pc);
            char loc_buf[256];
            size_t lp = 0;
            lp = crash_append_str(loc_buf, sizeof loc_buf, lp, "__fastfail at ");
            lp = crash_append_str(loc_buf, sizeof loc_buf, lp, loc.found ? loc.name : "?");
            lp = crash_append_str(loc_buf, sizeof loc_buf, lp, "+0x");
            lp = crash_append_hex(loc_buf, sizeof loc_buf, lp, loc.found ? (uint64_t)((uint8_t *)pc - loc.base) : 0ull);
            crash_write_line(fd >= 0 ? fd : 2, loc_buf, lp);
            tt_relay_dump(120);
        }
        if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) tt_exit_process((int)0xC0000409);
        tt_own_exit_claim(0xC0000409u);
        tt_console_exit();   /* the terminal's mode */
        _exit((int)0xC0000409);
    }
    if (in_room && !host_fault && !vm) { vm = 2; fault_addr = *(void **)(tt_current()->teb + TEB_DeallocationStack); tt_stack_room_open(tt_current()); }
    if (vm == 2 && !overflow_return) tt_stack_zone_open(tt_current());   /* the program's own touch: the zone is the handlers' room */
    DWORD64 rsp = uc->uc_mcontext.gregs[REG_RSP];
    /* Windows x64 ABI has zero red zone; KiUserExceptionDispatcher requires 16-byte alignment */
    /* host code has a red zone (SysV), and its fault's frame has the caller's context above it */
    uintptr_t ff_top = (uintptr_t)rsp;
    if (host_fault) {
        ff_top = rsp >= 128 + sizeof(CONTEXT) ? ((ff_top - 128) & ~(uintptr_t)15u) - sizeof(CONTEXT) : 0;
    } else if (tt_wine_frame_root && tt_thread_has_teb() && *(const uint8_t *)(tt_teb() + 0x340) == 0u) {
        /* Guest SysV unixcall running on SYSSTACK (TEB+0x340==0): preserve its 128-byte SysV red zone. */
        ff_top = rsp >= 128u ? (ff_top - 128u) : 0;
    }
    const size_t ff_sz = __builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0)
                       ? (offsetof(fault_frame, xs) + tt_xstate_fault_size()) : sizeof(fault_frame);
    uintptr_t ff_addr = (ff_top >= ff_sz) ? ((ff_top - ff_sz) & ~(uintptr_t)63u) : 0;   /* (the XSTATE: 64-aligned) */
    fault_frame *ff = (fault_frame *)ff_addr;
    size_t ff_len = host_fault ? ff_top + sizeof(CONTEXT) - ff_addr : ff_sz;
    void *kued = __atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    void *cb = __atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE);
    if (!fault_frame_writable(ff_addr, ff_len, tt_current(), (uintptr_t)rsp)) {
        uint8_t sp_b;
        tt_peek_fault_vm = 0;
        bool sp_ok = (rsp != 0) && (tt_peek_u8((const void *)(uintptr_t)rsp, &sp_b) || tt_peek_fault_vm == 1);
        DWORD code = (vm == 2 || (sp_ok && !tt_stack_room_spent())) ? 0xC00000FDu /* STATUS_STACK_OVERFLOW */ : 0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        if (__builtin_expect(crash_stop_test == 2, 0)) __asm__ volatile("movb $0, 16");
        {   /* the end of the process: never silent */
            int fd = tt_process::tt_log_fd_cached();
            tt::module_loc loc = tt::locate_module_by_addr_signal((void *)pc);
            char buf[512];
            size_t lp = 0;
            lp = crash_append_str(buf, sizeof buf, lp, "seh: unwritable fault_frame (code=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, code);
            lp = crash_append_str(buf, sizeof buf, lp, " sig=");
            lp = crash_append_dec(buf, sizeof buf, lp, sig);
            lp = crash_append_str(buf, sizeof buf, lp, " pc=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, pc);
            if (loc.found) {
                lp = crash_append_str(buf, sizeof buf, lp, " [");
                lp = crash_append_str(buf, sizeof buf, lp, loc.name);
                lp = crash_append_str(buf, sizeof buf, lp, "+0x");
                lp = crash_append_hex(buf, sizeof buf, lp, (uint64_t)((const uint8_t *)pc - loc.base));
                lp = crash_append_str(buf, sizeof buf, lp, "]");
            }
            lp = crash_append_str(buf, sizeof buf, lp, " addr=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, (uint64_t)(uintptr_t)fault_addr);
            lp = crash_append_str(buf, sizeof buf, lp, " err=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, (uint64_t)uc->uc_mcontext.gregs[REG_ERR]);
            lp = crash_append_str(buf, sizeof buf, lp, " rsp=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, rsp);
            lp = crash_append_str(buf, sizeof buf, lp, " ff=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, ff_addr);
            lp = crash_append_str(buf, sizeof buf, lp, " kued=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, (uint64_t)(uintptr_t)kued);
            lp = crash_append_str(buf, sizeof buf, lp, " cb=0x");
            lp = crash_append_hex(buf, sizeof buf, lp, (uint64_t)(uintptr_t)cb);
            lp = crash_append_str(buf, sizeof buf, lp, ")");
            crash_write_line(fd, buf, lp, /*dup_stderr=*/true);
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
    if (tt_syscall_on_stack((uintptr_t)rsp) && (uintptr_t)ff >= 256u) {
        uintptr_t nxt = ((uintptr_t)ff - 256u) & ~(uintptr_t)15u;
        if (nxt >= tt_sys_stack_lo && nxt < tt_sys_stack_cur) tt_sys_stack_cur = nxt;
    }
    if (tt_ntb_on_stack((uintptr_t)rsp) && (uintptr_t)ff >= 256u) {
        uintptr_t nxt = ((uintptr_t)ff - 256u) & ~(uintptr_t)15u;
        if (nxt >= tt_ntb_stack_lo && nxt < tt_ntb_stack_cur) tt_ntb_stack_cur = nxt;
    }
    memset(&ff->rec, 0, sizeof ff->rec);
    ucontext_to_context(uc, &ff->ctx);
    host_fault_ctx = NULL;
    if (host_fault) {
        host_fault_resume = host_fault_caller(uc, &ff->ctx, (CONTEXT *)ff_top);
        host_fault_ctx = &ff->ctx;
    }
    EXCEPTION_RECORD *rec = &ff->rec;
    rec->ExceptionAddress = (void *)pc;
    switch (sig) {
    case SIGSEGV: case SIGBUS:
        rec->ExceptionCode = stack_end ? 0xC00000FD /* the last guard of a stack the program reserved */ : vm == 1 ? 0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : vm == 2 ? 0xC00000FD /* STATUS_STACK_OVERFLOW */ : (DWORD)STATUS_ACCESS_VIOLATION;
        rec->NumberParameters = 2;
        {
            greg_t err = uc->uc_mcontext.gregs[REG_ERR];
            rec->ExceptionInformation[0] = overflow_return ? 1 : (err & 0x10) ? 8 : (err & 2) ? 1 : 0;
            rec->ExceptionInformation[1] = (ULONG_PTR)fault_addr;
            /* #GP (non-canonical address, refused gate): Windows reports { 0, ~0 } (bug: the gate's error code read
             * as a write of address 0); of a privileged instruction: STATUS_PRIVILEGED_INSTRUCTION, no parameters
             * (bug: an access violation too, which a handler waiting for 0xC0000096 passed on) */
            greg_t trapno = uc->uc_mcontext.gregs[REG_TRAPNO];
            /* (#SS, a non-canonical address through rsp or rbp, and #NP are SIGBUS here and the same violation there) */
            if (si->si_code == SI_KERNEL && (trapno == 13 || trapno == 12 || trapno == 11) && !vm && !overflow_return) {
                rec->ExceptionInformation[0] = 0;
                rec->ExceptionInformation[1] = ~(ULONG_PTR)0;
                if (soft_int) {
                    rec->ExceptionCode = soft.code;
                    rec->NumberParameters = soft.nparams;
                    rec->ExceptionInformation[0] = soft.nparams ? ff->ctx.Rax : 0;
                    rec->ExceptionInformation[1] = 0;
                    rec->ExceptionAddress = (void *)(pc + (DWORD64)soft.addr_off);
                    ff->ctx.Rip = pc + (DWORD64)soft.ip_off;
                } else if (trapno == 13 && !err && tt_gp_privileged_insn((const uint8_t *)pc)) {
                    rec->ExceptionCode = 0xC0000096;   /* STATUS_PRIVILEGED_INSTRUCTION */
                    rec->NumberParameters = 0;
                    rec->ExceptionInformation[1] = 0;
                }
            } else if (DWORD of_br = si->si_code == SI_KERNEL && !vm && !overflow_return ? tt_trap_of_br((long)trapno, (const uint8_t *)pc) : 0) {
                /* #OF ("int 4"; into in 32-bit code) and #BR (bound) are SIGSEGV on Linux: Windows' codes, no
                 * parameters. The overflow is a trap: reported one byte back, as the kernel there backs it up. */
                rec->ExceptionCode = of_br;
                rec->NumberParameters = 0;
                rec->ExceptionInformation[0] = rec->ExceptionInformation[1] = 0;
                if (trapno == 4) rec->ExceptionAddress = (void *)(pc - 1);   /* (assumed: Wine's tests do not pin it) */
            } else if (ac) {
                /* the thread's one alignment exception (above). STATUS_DATATYPE_MISALIGNMENT is assumed: Wine's test
                 * pins the count and the context's AC, not the code */
                ac_reported = true;
                rec->ExceptionCode = 0x80000002;
                rec->NumberParameters = 0;
                rec->ExceptionInformation[0] = rec->ExceptionInformation[1] = 0;
            } else if (sig == SIGBUS && tt_in_page_error(si)) {
                rec->ExceptionCode = 0xC0000006;
                rec->NumberParameters = 3;
                rec->ExceptionInformation[2] = tt_in_page_status(rec->ExceptionInformation[0]);
            }
        }
        break;
    case SIGILL: rec->ExceptionCode = (DWORD)STATUS_ILLEGAL_INSTRUCTION; break;
    case SIGFPE:   /* the cause decides the code; SIMD faults (#XM) carry the MXCSR (as on Windows x64) */
        switch (si->si_code) {
        case FPE_INTDIV: rec->ExceptionCode = de_is_overflow(&ff->ctx) ? 0xC0000095u : 0xC0000094u; break;   /* STATUS_INTEGER_OVERFLOW vs DIVIDE_BY_ZERO */
        case FPE_INTOVF: rec->ExceptionCode = 0xC0000095; break;   /* STATUS_INTEGER_OVERFLOW */
        case FPE_FLTSUB: rec->ExceptionCode = 0xC000008C; break;   /* STATUS_ARRAY_BOUNDS_EXCEEDED */
        case FPE_FLTDIV: rec->ExceptionCode = 0xC000008E; break;   /* STATUS_FLOAT_DIVIDE_BY_ZERO */
        case FPE_FLTOVF: rec->ExceptionCode = 0xC0000091; break;   /* STATUS_FLOAT_OVERFLOW */
        case FPE_FLTUND: {   /* Linux' code for a denormal operand too, for which Windows gives STATUS_FLOAT_INVALID_OPERATION (recorded: q1440.insn.denormal.*); an old denormal flag beside an underflow is none */
            DWORD raised = uc->uc_mcontext.gregs[REG_TRAPNO] == 19 ? ff->ctx.MxCsr & ~(ff->ctx.MxCsr >> 7) : ff->ctx.FltSave.StatusWord & ~(DWORD)ff->ctx.FltSave.ControlWord;
            rec->ExceptionCode = (raised & 0x12) == 2 ? 0xC0000090 : 0xC0000093 /* STATUS_FLOAT_UNDERFLOW */;
            break;
        }
        case FPE_FLTRES: rec->ExceptionCode = 0xC000008F; break;   /* STATUS_FLOAT_INEXACT_RESULT */
        default:   /* FPE_FLTINV: an x87 stack fault (SF) is STATUS_FLOAT_STACK_CHECK */
            rec->ExceptionCode = (ff->ctx.FltSave.StatusWord & 0x40) ? 0xC0000092 : 0xC0000090; break;
        }
        if (uc->uc_mcontext.gregs[REG_TRAPNO] == 19 /* #XM */) {
            rec->NumberParameters = 2;
            rec->ExceptionInformation[0] = 0;
            rec->ExceptionInformation[1] = ff->ctx.MxCsr;
        }
        break;
    case SIGTRAP:
        if (single_step) {
            /* the trap flag (EFLAGS.TF), ICEBP or a debug register: EXCEPTION_SINGLE_STEP after the instruction, TF
             * cleared as Windows clears it; Dr6 says which */
            rec->ExceptionCode = 0x80000004;   /* EXCEPTION_SINGLE_STEP */
            ff->ctx.EFlags &= ~0x100u;
            tt_dr_trap(&ff->ctx, si);
            break;
        }
        rec->ExceptionCode = (DWORD)STATUS_BREAKPOINT;
        ff->ctx.Rip--; rec->ExceptionAddress = (void *)ff->ctx.Rip;
        rec->NumberParameters = 1;
        break;
    }
    /* a store at address 0: the next one may be to fs:[0], which is the same address (debugapi.cpp). In a program that has never done that:
     * once a thread, for a short time (bug: each such store of a program that never writes there made its copies slow) */
    if (__builtin_expect(rec->ExceptionCode == (DWORD)STATUS_ACCESS_VIOLATION && rec->ExceptionInformation[0] == 1 && rec->ExceptionInformation[1] < 8, 0))
        if (tt_sig_top *top = tt_sig_top_of(uc); top && (tt_fs_stored || !top->guessed) && !insn_has_prefix((DWORD64)rec->ExceptionAddress, 0x64)) { top->guessed = 1; tt_fs_watch_open(top); }
    /* the CONTEXT_EX Windows' kernel puts there without XSTATE (Wine's tests of it, unix/signal_x86_64.c
     * context_init_xstate): All the CONTEXT and CONTEXT_EX without its 8 alignment bytes, XState offset 0 length 25 */
    ff->all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    ff->legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    ff->xstate = { 0, 25 };
    ff->pad = ff->pad2 = ff->pad3 = 0;
    /* the interrupted state as the kernel's iretq frame holds it: unwinders go through the dispatcher to the fault */
    ff->mf = { ff->ctx.Rip, ff->ctx.SegCs, ff->ctx.EFlags, ff->ctx.Rsp, ff->ctx.SegSs };
    if (__builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0)) {
        const uint8_t *fx = (uc->uc_mcontext.fpregs && (uint8_t *)uc->uc_mcontext.fpregs != (uint8_t *)&uc->__fpregs_mem)
                          ? (const uint8_t *)uc->uc_mcontext.fpregs : nullptr;
        tt_xstate_fault_fx(&ff->ctx, ff->xs, fx);
    } else {
        tt_xstate_fault(&ff->ctx, ff->xs, tt_uc_ymmh(uc, false));   /* with AVX: CONTEXT_XSTATE, the YMM upper halves */
    }
    /* continue in KiUserExceptionDispatcher on the faulting thread's own stack, the CONTEXT at rsp. With an
     * instrumentation callback (instrcb.cpp) through it first, r10 = the dispatcher, as Windows' kernel goes there; not
     * for a fault of the callback's own first instruction (gone, or a breakpoint there): Windows would call it again for
     * ever until the stack was used up, here the program gets the exception. The trap flag goes off as Windows'
     * KiDispatchException clears it (the CONTEXT keeps the program's flags without it): with it the dispatcher, or the
     * callback, would single-step itself (bug: with a callback a "pushfq; or TF; popfq" recursed in the callback until
     * the stack was gone). Windows x64 KiExceptionExit uses iretq so R11 is preserved (not overwritten with RFLAGS).
     * (AC: the CONTEXT keeps it, the dispatcher is the runtime's code and reads unaligned.) */
    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x40500;
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)&ff->ctx;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)kued;
    if (cb && rec->ExceptionAddress != cb) {
        if (__builtin_expect(tt_debug, 0)) log_icb_fault(rec, &ff->ctx, cb);
        /* Windows x64 KiExceptionExit uses iretq (sets R10 = kued, RIP = cb; preserves RCX). */
        uc->uc_mcontext.gregs[REG_R10] = (greg_t)kued;
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)cb;
    }
    /* KiUserExceptionDispatcher and any instrumentation callback are 64-bit code (> 4 GiB):
     * if the guest faulted in 32-bit compatibility mode (CS = 0x23, Heaven's Gate), rt_sigreturn
     * MUST restore 64-bit __USER_CS or returning to kued/cb immediately #GP-faults. */
    ucontext_set_cs(uc, tt_host_cs64);
    if (sig == SIGTRAP) trap_leave(uc);
}
/* syscall.cpp: "int N" that Windows refuses with a #GP (error code: the gate, N << 3 | 2) but Linux runs (int 0x80, a
 * Linux system call) in the program's code: the access violation the program would get */
void tt_fault_gp(void *ucv, uint16_t err)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    /* only the program's code (a module, a function table, memory it allocated): anything else would take the host
     * crash path below, which puts back the previous SIGSEGV action for the whole process (review 172 L3); it stays
     * a Linux system call */
    if (!tt_process::bound_thread || !read_gs_base()) return;
    if (__builtin_expect(__atomic_load_n(&eos_proton_sigs, __ATOMIC_RELAXED), 0)) eos_fault_apply_mask(uc);
    DWORD64 pc = uc->uc_mcontext.gregs[REG_RIP];
    bool known = is_known_code_signal(pc, false);
    if (!known) {
        extern __thread int tt_in_fault_handler;
        tt_in_fault_handler++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        int prot = tt_vm_program_prot((const void *)pc);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_in_fault_handler--;
        if (prot < 0) return;
    }
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGSEGV; si.si_code = SI_KERNEL;
    uc->uc_mcontext.gregs[REG_ERR] = err;
    uc->uc_mcontext.gregs[REG_TRAPNO] = 13;
    fault_handler(SIGSEGV, &si, ucv);
}

/* syscall.cpp: the runtime's own system call instruction reached without the state that goes with it (the program
 * jumped there): the execute access violation Windows gives for a jump into memory that is not the program's, the
 * program's when it called it (fault_handler decides by the return address at [rsp]) */
void tt_fault_exec(void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    if (!tt_process::bound_thread || !read_gs_base()) return;
    if (__builtin_expect(__atomic_load_n(&eos_proton_sigs, __ATOMIC_RELAXED), 0)) eos_fault_apply_mask(uc);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = SIGSEGV; si.si_code = SEGV_MAPERR;   /* (not ACCERR: no guard page or stack zone of the runtime's) */
    si.si_addr = (void *)uc->uc_mcontext.gregs[REG_RIP];
    uc->uc_mcontext.gregs[REG_ERR] = 0x14;   /* user, instruction fetch */
    uc->uc_mcontext.gregs[REG_TRAPNO] = 14;
    fault_handler(SIGSEGV, &si, ucv);
}
/* ------------------------------------------------------------------ stack dumps (hang debugging) */
/* Each Titania thread, on SIG_STACKDUMP, logs its Windows-side stack: module+offset per frame,
 * walked with the same unwinder exceptions use. Host frames (Titania itself) end a walk. */
/* a thread interrupted in Titania's own code: walk host frames with their DWARF CFI up to the
 * first PE frame and recover the registers the PE unwinder needs there */
struct host_walk { CONTEXT *ctx; char *line; int *len; int cap; DWORD64 prev_cfa; bool found; int frames; bool signal_safe; };
#ifdef DLFO_STRUCT_HAS_EH_DBASE
extern "C" int _dl_find_object(void *pc, struct dl_find_object *result) __attribute__((weak));   /* glibc 2.35+ */
#endif
/* " <object:+offset>" for a host frame without dladdr (which takes the loader lock; an interrupted thread may hold
 * it): _dl_find_object where glibc has it, else the address. Async-signal-safe. */
static void host_frame_safe(DWORD64 ip, char *line, int *len, int cap)
{
    size_t p = (size_t)*len;
#ifdef DLFO_STRUCT_HAS_EH_DBASE
    struct dl_find_object fo;
    if (_dl_find_object && !_dl_find_object((void *)ip, &fo) && fo.dlfo_link_map && fo.dlfo_link_map->l_name) {
        char hbuf[128];
        p = crash_append_str(line, (size_t)cap, p, " <");
        p = crash_append_str(line, (size_t)cap, p, tt_host_object_name(fo.dlfo_link_map->l_name, fo.dlfo_map_start, hbuf, sizeof hbuf));
        p = crash_append_str(line, (size_t)cap, p, ":0x");
        p = crash_append_hex(line, (size_t)cap, p, ip - (DWORD64)(uintptr_t)fo.dlfo_map_start);
        p = crash_append_str(line, (size_t)cap, p, ">");
        *len = (int)p;
        return;
    }
#endif
    p = crash_append_str(line, (size_t)cap, p, " <0x");
    p = crash_append_hex(line, (size_t)cap, p, ip);
    p = crash_append_str(line, (size_t)cap, p, ">");
    *len = (int)p;
}
static _Unwind_Reason_Code host_frame(struct _Unwind_Context *uc, void *arg)
{
    host_walk *w = (host_walk *)arg;
    DWORD64 ip = real_return((uintptr_t)_Unwind_GetIP(uc), (uintptr_t)_Unwind_GetCFA(uc) - 8);
    if (!ip || ++w->frames > 64) return _URC_END_OF_STACK;
    bool known = is_known_code_signal(ip, false);
    if (known) {
        CONTEXT *c = w->ctx;
        c->Rip = ip; c->Rsp = w->prev_cfa;
        c->Rbx = _Unwind_GetGR(uc, 3); c->Rsi = _Unwind_GetGR(uc, 4); c->Rdi = _Unwind_GetGR(uc, 5); c->Rbp = _Unwind_GetGR(uc, 6);
        c->R12 = _Unwind_GetGR(uc, 12); c->R13 = _Unwind_GetGR(uc, 13); c->R14 = _Unwind_GetGR(uc, 14); c->R15 = _Unwind_GetGR(uc, 15);
        w->found = true;
        return _URC_END_OF_STACK;
    }
    if (w->signal_safe) {
        if (*w->len < w->cap - 80) host_frame_safe(ip, w->line, w->len, w->cap);
    } else {
        Dl_info di;
        if (*w->len < w->cap - 80 && dladdr((void *)ip, &di) && di.dli_fname) {
            char hbuf[128];
            const char *fn = tt_host_object_name(di.dli_fname, di.dli_fbase, hbuf, sizeof hbuf);
            int r = snprintf(w->line + *w->len, (size_t)(w->cap - *w->len), " <%s:%#lx %s>",
                             fn, (unsigned long)(ip - (DWORD64)di.dli_fbase),
                             di.dli_sname ? di.dli_sname : "");
            if (r > 0) *w->len += r < w->cap - *w->len ? r : w->cap - *w->len - 1;
        }
    }
    w->prev_cfa = (DWORD64)_Unwind_GetCFA(uc);
    return _URC_NO_REASON;
}
/* PE frames from a context, appended to a log line. ret0: ctx.Rip is a return address (a host walk's first PE frame),
 * as every Rip after the first is. A return address without a RUNTIME_FUNCTION is looked up at pc - 1 too: a call
 * that ends a function (noreturn, no padding after it) returns to its .pdata EndAddress (AoE3:DE's walks stopped there) */
static void pe_frames(CONTEXT ctx, char *line, int *len, int cap, bool ret0)
{
    tt_walk_module walk_mod;
    for (int depth = 0; depth < 24 && *len < cap - 64; depth++) {
        tt::module_loc loc = tt::locate_module_by_addr_signal((void *)ctx.Rip);
        size_t p = (size_t)*len;   /* (no snprintf: also called from the SIG_STACKDUMP handler) */
        if (loc.found) {
            p = crash_append_str(line, (size_t)cap, crash_append_str(line, (size_t)cap, p, " "), loc.name);
            p = crash_append_hex(line, (size_t)cap, crash_append_str(line, (size_t)cap, p, "+0x"), ctx.Rip - (DWORD64)loc.base);
        } else {
            p = crash_append_hex(line, (size_t)cap, crash_append_str(line, (size_t)cap, p, " 0x"), ctx.Rip);
        }
        line[p] = 0;
        *len = (int)p;
        DWORD64 base, pc = ctx.Rip; bool known;
        if (!lookup_entry(pc, &base, &known, false, &walk_mod) && (depth || ret0) && lookup_entry(pc - 1, &base, &known, false, &walk_mod)) ctx.Rip = pc - 1;
        if (!known) break;
        CONTEXT next; DISPATCHER_CONTEXT dc = {};
        if (!unwind_step(UNW_FLAG_NHANDLER, &ctx, &next, &dc, false, false, &walk_mod) || !next.Rip) break;
        if (next.Rsp == ctx.Rsp && next.Rip == pc) break;
        ctx = next;
    }
}
extern bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv);   /* syscall.cpp: a host handler took a delivery from outside */
static void stackdump_handler(int sig, siginfo_t *si, void *ucv)
{
    if (si->si_code == SI_TIMER) {   /* (bug: a host library's own timer ended the watchpoint, and the library missed it) */
        extern bool tt_signal_host_chain(int sig, siginfo_t *si, void *ucv);
        if (tt_sig_top *top = tt_sig_top_of(ucv); top && si->si_timerid == top->timer) tt_fs_watch_tick(top);
        else tt_signal_host_chain(sig, si, ucv);
        return;
    }
    if (tt_signal_foreign(sig, si, ucv)) return;
    if (!tt_process::bound_thread || !read_gs_base()) return;
    /* async-signal-safe: the thread may be stopped anywhere (in malloc, in the dynamic loader): no snprintf, tt_log
     * or dladdr, the line goes out with write */
    CONTEXT ctx; ucontext_to_context((ucontext_t *)ucv, &ctx);
    char line[1024];
    int len = (int)crash_append_str(line, sizeof line, 0, "stack:");
    bool known0 = is_known_code_signal(ctx.Rip, false);
    if (!known0) {
        len = (int)crash_append_hex(line, sizeof line, crash_append_str(line, sizeof line, (size_t)len, " (in titania 0x"), ctx.Rip);
        len = (int)crash_append_str(line, sizeof line, (size_t)len, ")");
        extern bool tt_ldso_lock_held(pid_t tid);
        if (tt_ldso_lock_held((pid_t)syscall(SYS_gettid))) {
            pe_frames(ctx, line, &len, (int)sizeof line, false);
            crash_write_line(tt_process::tt_log_fd_cached(), line, (size_t)len);
            return;
        }
        host_walk w = { &ctx, line, &len, (int)sizeof line, 0, false, 0, true };
        extern __thread sigjmp_buf *tt_unwind_guard;
        sigjmp_buf jb, *outer = tt_unwind_guard;
        if (sigsetjmp(jb, 1) == 0) {
            tt_unwind_guard = &jb;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            _Unwind_Backtrace(host_frame, &w);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_unwind_guard = outer;
        if (!w.found) { crash_write_line(tt_process::tt_log_fd_cached(), line, (size_t)len); return; }
    }
    pe_frames(ctx, line, &len, (int)sizeof line, !known0);
    crash_write_line(tt_process::tt_log_fd_cached(), line, (size_t)len);
}
/* crash_timeout_handler_common, fatal_crash_sig, crash_phase2_busy live in util/veh_common.h */
/* Leaves the address space reservations (PROT_NONE, 1 GiB and more) out of the core dump. The kernel walks a mapping
 * that ever held a page 4 KiB at a time, and freed ranges of the VM pool merge into its reservations (up to 128 TB;
 * bug: the process sat in the dump for hours and ignored SIGTERM). Async-signal-safe. */
[[gnu::no_stack_protector]] static void core_skip_reservations(void)   /* (also when the thread data is out of reach: libc's syscall() needs them only for an error) */
{
    int fd = (int)syscall(SYS_open, "/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[1024];
    uintptr_t lo = 0, v = 0;
    enum { START, END, PERM, REST } at = START;   /* "<start>-<end> <perm> ...\n" */
    for (ssize_t n; (n = syscall(SYS_read, fd, buf, sizeof buf)) > 0 || (n < 0 && errno == EINTR);)
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            if (c == '\n') { at = START; v = 0; }
            else if (at == START && c == '-') { lo = v; v = 0; at = END; }
            else if (at == END && c == ' ') at = PERM;
            else if (at == PERM) {
                if (c == '-' && v - lo >= ((uintptr_t)1 << 30)) syscall(SYS_madvise, lo, v - lo, MADV_DONTDUMP);
                at = REST;
            } else if (at != REST) v = v * 16 + (uintptr_t)(c <= '9' ? c - '0' : c - 'a' + 10);
        }
    syscall(SYS_close, fd);
}
static void log_host_crash(int sig, siginfo_t *si, ucontext_t *uc, bool pe_thread, bool phase2)
{
    in_fatal_crash = 1;
    int fd = tt_process::tt_log_fd_cached();
    const greg_t *g = uc->uc_mcontext.gregs;
    DWORD64 pc = (DWORD64)g[REG_RIP];
    DWORD64 rsp = (DWORD64)g[REG_RSP];
    /* Phase 1 (strictly async-signal-safe): flush primary crash line, code bytes, registers, and
     * relay ring BEFORE calling dladdr() or _Unwind_Backtrace() (which acquire _dl_load_lock). */
    {
        char buf[512]; size_t p = 0;
        p = crash_append_str(buf, sizeof buf, p, "fatal signal ");
        p = crash_append_dec(buf, sizeof buf, p, sig);
        p = crash_append_str(buf, sizeof buf, p, pe_thread ? " in host code at 0x" : " in host code [host thread] at 0x");
        p = crash_append_hex(buf, sizeof buf, p, pc);
        DWORD64 off = 0;
        char hbuf[128];
        if (const char *obj = host_object(pc, &off, hbuf, sizeof hbuf)) {
            p = crash_append_str(buf, sizeof buf, p, " (");
            p = crash_append_str(buf, sizeof buf, p, obj);
            p = crash_append_str(buf, sizeof buf, p, "+0x");
            p = crash_append_hex(buf, sizeof buf, p, off);
            p = crash_append_str(buf, sizeof buf, p, ")");
        }
        if (pe_thread) {
            p = crash_append_str(buf, sizeof buf, p, " thread 0x");
            p = crash_append_hex(buf, sizeof buf, p, *(DWORD *)(tt_teb() + 0x48));   /* TEB.ClientId.UniqueThread */
        }
        p = crash_append_str(buf, sizeof buf, p, " addr=0x");
        p = crash_append_hex(buf, sizeof buf, p, (uint64_t)(uintptr_t)si->si_addr);
        p = crash_append_str(buf, sizeof buf, p, " si_code=");
        p = crash_append_dec(buf, sizeof buf, p, si->si_code);
        p = crash_append_str(buf, sizeof buf, p, " err=0x");
        p = crash_append_hex(buf, sizeof buf, p, (uint64_t)g[REG_ERR]);
        p = crash_append_str(buf, sizeof buf, p, " rsp=0x");
        p = crash_append_hex(buf, sizeof buf, p, rsp);
        crash_write_line(fd, buf, p, /*dup_stderr=*/true);
    }
    core_skip_reservations();
    if (crash_stop_test == 1) syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), SIGSTOP);
    size_t w0 = 0, w1 = 0;
    if (pc >= 0x10000 && tt_seh_safe_read((uintptr_t)pc, &w0, sizeof w0)) {
        if ((uintptr_t)pc + 8 > (uintptr_t)pc) tt_seh_safe_read((uintptr_t)pc + 8, &w1, sizeof w1);
        uint8_t b[16]; memcpy(b, &w0, 8); memcpy(b + 8, &w1, 8);
        char buf[128]; size_t p = crash_append_str(buf, sizeof buf, 0, "  code:");
        for (int i = 0; i < 16; i++) {
            p = crash_append_str(buf, sizeof buf, p, " ");
            p = crash_append_hex2(buf, sizeof buf, p, b[i]);
        }
        crash_write_line(fd, buf, p);
    }
    {
        static const struct { const char *name; int reg; } regs[] = {
            { "rax=0x", REG_RAX }, { " rcx=0x", REG_RCX }, { " rdx=0x", REG_RDX },
            { " rbx=0x", REG_RBX }, { " rbp=0x", REG_RBP }, { " rsi=0x", REG_RSI },
            { " rdi=0x", REG_RDI }, { " r8=0x",  REG_R8  }, { " r9=0x",  REG_R9  },
            { " r10=0x", REG_R10 }, { " r11=0x", REG_R11 },
        };
        char buf[512]; size_t p = crash_append_str(buf, sizeof buf, 0, "  regs: ");
        for (size_t i = 0; i < sizeof regs / sizeof regs[0]; i++) {
            p = crash_append_str(buf, sizeof buf, p, regs[i].name);
            p = crash_append_hex(buf, sizeof buf, p, (uint64_t)g[regs[i].reg]);
        }
        crash_write_line(fd, buf, p);
    }
    if (pe_thread) { extern void tt_relay_dump(int n); tt_relay_dump(120); }   /* no-op unless relay ring is active */
    if (!phase2 || __atomic_exchange_n(&crash_phase2_busy, 1, __ATOMIC_ACQ_REL)) return;
    fatal_crash_sig = sig;
    /* Phase 2 (best-effort symbol/backtrace): serialized process-wide and guarded with a 2s SIGALRM failsafe. */
    struct sigaction alrm_sa = {}, prev_alrm = {};
    alrm_sa.sa_sigaction = tt_sig_entry<crash_timeout_handler_common, true>;
    alrm_sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&alrm_sa.sa_mask);
    sigaction(SIGALRM, &alrm_sa, &prev_alrm);
    sigset_t alrm_set; sigemptyset(&alrm_set); sigaddset(&alrm_set, SIGALRM);
    sigprocmask(SIG_UNBLOCK, &alrm_set, NULL);
    alarm(2);
    if (__builtin_expect(crash_stop_test == 2, 0)) {   /* a report that hangs, and this thread is the one that gets the signal (the first one may block it) */
        alarm(0);
        syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), SIGALRM);
        for (;;) pause();
    }
    Dl_info di = {};
    if (pc >= 0x10000 && dladdr((void *)pc, &di) && di.dli_fname) {
        char hbuf[128];
        const char *fn = tt_host_object_name(di.dli_fname, di.dli_fbase, hbuf, sizeof hbuf);
        tt_log("  sym: %s+%#llx %s\n", fn, (unsigned long long)(pc - (size_t)di.dli_fbase),
               di.dli_sname ? di.dli_sname : "?");
    }
    size_t ret;   /* a call through a NULL pointer: the caller is at [rsp] (which may be unreadable) */
    if (pc < 0x10000 && tt_seh_safe_read((uintptr_t)rsp, &ret, sizeof ret)) {
        tt::module_loc loc = tt::locate_module_by_addr_signal((void *)ret);
        Dl_info rdi;   /* not a Windows module: the host library and its nearest symbol */
        if (!loc.found && dladdr((void *)ret, &rdi) && rdi.dli_fname) {
            char hbuf[128];
            tt_log("  called from %#llx (%s+%#llx, %s)\n", (unsigned long long)ret,
                   tt_host_object_name(rdi.dli_fname, rdi.dli_fbase, hbuf, sizeof hbuf),
                   (unsigned long long)(ret - (size_t)rdi.dli_fbase), rdi.dli_sname ? rdi.dli_sname : "?");
        } else
            tt_log("  called from %#llx (%s+%#llx)\n", (unsigned long long)ret, loc.found ? loc.name : "?", loc.found ? (unsigned long long)(ret - (DWORD64)loc.base) : 0ull);
    }
    char line[1024]; int len = snprintf(line, sizeof line, "  trace:");
    CONTEXT ctx; ucontext_to_context(uc, &ctx);
    host_walk w = { &ctx, line, &len, (int)sizeof line, 0, false, 0 };
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb; sigjmp_buf *prev = tt_unwind_guard;
    if (!sigsetjmp(jb, 1)) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        _Unwind_Backtrace(host_frame, &w);
        if (pe_thread && w.found) pe_frames(ctx, line, &len, (int)sizeof line, true);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = prev;
    tt_log("%s\n", line);
    alarm(0);
    sigaction(SIGALRM, &prev_alrm, NULL);
    __atomic_store_n(&crash_phase2_busy, 0, __ATOMIC_RELEASE);
}
void tt_dump_thread_stacks(void)
{
    tt::ScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (!t->finished) syscall(SYS_tgkill, getpid(), t->tid, SIG_STACKDUMP);
}

extern bool tt_relay_code(uintptr_t pc);   /* loader.cpp */
/* TITANIA_DEBUG: the FS base was not the host's (the program changed it), or is about to be made 0; the thread's first four times */
static __attribute__((noinline, cold)) void log_fs(DWORD64 pc, const char *what, uintptr_t was)
{
    static __thread uint8_t lines;
    if (lines >= 4) return;
    lines++;
    const int e = errno;   /* (the host code that goes on may be about to read it) */
    char buf[512]; size_t p = 0;
    p = crash_append_str(buf, sizeof buf, p, "FS base");
    p = crash_append_str(buf, sizeof buf, p, what);
    p = crash_append_hex(buf, sizeof buf, p, was);
    p = crash_append_str(buf, sizeof buf, p, ", at");
    p = append_code_addr(buf, sizeof buf, p, pc);
    if (lines == 4) p = crash_append_str(buf, sizeof buf, p, " (the thread's last line about it)");
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    errno = e;
}
bool tt_fs_stored;   /* util/sig_entry.h */
/* the program's last store at fs:0, for the log and the last words. pc: its start when size is known, else what ran when it was found
 * (watch > 0: right behind it); watch: tt_sig_top's, FS_AT_SITE: a breakpoint at the instruction, before it stored */
enum { FS_AT_SITE = 0x7FFFFFFF };
static struct { uintptr_t pc, value; int size, watch; } fs_store;
static __attribute__((noinline, cold)) void write_fs_store(int fd, bool last)
{
    char buf[512]; size_t p = 0;
    const auto s = fs_store;
    const uintptr_t from = s.size ? s.pc : s.pc - 15;
    uint8_t code[15];
    p = crash_append_str(buf, sizeof buf, p, s.size ? "program wrote fs:[0] at" : s.watch > 0 ? "program wrote fs:[0] right before" : "program wrote fs:[0] some time before");
    p = append_code_addr(buf, sizeof buf, p, s.pc);
    if (s.size || s.watch > 0) {
        const int n = s.size ? s.size : 15;
        p = crash_append_str(buf, sizeof buf, p, s.size ? ", bytes" : ", the 15 bytes there");
        if (tt_seh_safe_read(from, code, (size_t)n)) for (int i = 0; i < n; i++) { p = crash_append_str(buf, sizeof buf, p, " "); p = crash_append_hex2(buf, sizeof buf, p, code[i]); }
        else p = crash_append_str(buf, sizeof buf, p, " not readable");
    }
    p = crash_append_str(buf, sizeof buf, p, s.size ? ", raised" : ", only repaired");
    p = crash_append_str(buf, sizeof buf, p, s.watch == FS_AT_SITE ? ", watchpoint yes, at the instruction" : s.watch > 0 ? ", watchpoint yes" : s.watch ? ", watchpoint no: refused, error " : ", watchpoint no: not armed");
    if (s.watch < 0) p = crash_append_dec(buf, sizeof buf, p, -s.watch);
    if (s.watch != FS_AT_SITE) {
        p = crash_append_str(buf, sizeof buf, p, ", value 0x");
        p = crash_append_hex(buf, sizeof buf, p, s.value);
    }
    if (last) p = crash_append_str(buf, sizeof buf, p, " (the thread's last line about it)");
    crash_write_line(fd, buf, p);
}
static __attribute__((noinline, cold)) void note_fs_store(uintptr_t pc, uintptr_t value, int size, int watch)
{
    static __thread uint8_t lines;
    fs_store = { pc, value, size, watch };   /* (two threads at once: a mixed line at worst) */
    if (__builtin_expect(!tt_debug, 1) || lines >= 4) return;
    const int e = errno;   /* (the host code that goes on may be about to read it) */
    write_fs_store(tt_process::tt_log_fd_cached(), ++lines == 4);
    errno = e;
}
/* The program's store was seen too late for its exception (tt_fs_site_missed): said once, also without debug output */
__attribute__((noinline, cold)) void tt_fs_lost_note(void)
{
    static bool said;
    if (__atomic_exchange_n(&said, true, __ATOMIC_RELAXED)) return;
    const int e = errno;   /* (in a signal handler) */
    char buf[200];
    const size_t p = crash_append_str(buf, sizeof buf, 0, "a store of the program at fs:[0] may have raised no access violation: a new instruction in a later thread; from now on they do");
    crash_write_line(tt_process::tt_log_fd_cached(), buf, p);
    errno = e;
}
static int fs_site_signal;   /* TitaniaSehGuardTest 0x7E57000B: this thread gets SIGRTMIN + this while the breakpoint's signal is handled, once */
/* what the program overwrote at fs:0: whole again */
__attribute__((noinline, cold)) void tt_sig_tcb_back(tt_sig_top *top, const void *ucv)
{
    uintptr_t *tcb = (uintptr_t *)top->base;
    const uintptr_t was = tcb[0];
    tcb[2] = top->base;
    syscall(SYS_arch_prctl, ARCH_GET_FS, tcb);   /* the kernel stores the base there: a store of ours would meet the watchpoint */
    tt_sig_dtv(top);   /* (a store of 16 bytes) */
    __atomic_store_n(&tt_fs_stored, true, __ATOMIC_RELAXED);
    if (const int w = top->watch; w <= 0) note_fs_store((uintptr_t)((const ucontext_t *)ucv)->uc_mcontext.gregs[REG_RIP], was, 0, w == FS_WATCH_OPENING ? 0 : w);   /* (else fs_stored does) */
    if (was != top->base) tt_fs_site_missed(top);
    else tt_fs_watch_open(top);
}
/* The watchpoint at fs:0 reports behind the store. The length of the instruction that ends at pc: the shortest code before it that
 * is one whole store with the prefix fs: to an address that reaches fs:[0..8), the registers being what they are, and that leaves
 * what is there now. Prefixes in front of fs: (MASM writes them so: 66 64 0F 7F 01) belong to it when they make sense for it and what
 * was stored agrees. The registers it changed are put back (an operation's flags are lost). 0: not found, nothing changed.
 * Not known here: AVX stores, shifts, xadd, cmpxchg, bts */
static int fs_store_back(greg_t *g, const uintptr_t now, const uintptr_t base)
{
    const uintptr_t pc = (uintptr_t)g[REG_RIP];
    uint8_t code[15 + 16] = {}, *const end = code + 15;
    unsigned have = 15;
    if (!tt_seh_safe_read(pc - 15, code, 15)) {
        have = pc & 0xFFF;
        if (have >= 15 || !tt_seh_safe_read(pc - have, end - have, have)) return 0;
    }
    enum kind_t { MOV, MOV_IMM, XCHG, POP, OTHER };
    struct { unsigned n, size, r; kind_t kind; } is = {};
    const uint64_t changed = now ^ base;
    for (unsigned n = 3; n <= have && (!is.n || n == is.n + 1); n++) {
        const uint8_t *p = end - n, first = *p;
        bool fs = false, op16 = false, ad32 = false;
        uint8_t rex = 0, rep = 0;
        for (; p < end; p++) {
            if ((*p & 0xF0) == 0x40) { rex = *p; continue; }
            if (*p == 0x64 || *p == 0x65) fs = *p == 0x64;
            else if (*p == 0x66) op16 = true;
            else if (*p == 0x67) ad32 = true;
            else if (*p == 0xF2 || *p == 0xF3) rep = *p;
            else if (*p != 0xF0 && *p != 0x26 && *p != 0x2E && *p != 0x36 && *p != 0x3E) break;
            rex = 0;
        }
        if (!fs) continue;
        const uint8_t op = *p++, op2 = op == 0x0F ? *p++ : 0;
        unsigned size = (rex & 8) ? 8 : op16 ? 2 : 4, imm = 0, digits = 0xFF;   /* digits: the /n that store */
        kind_t kind = OTHER;
        if (op == 0x0F) {
            if (op2 == 0x11) size = rep == 0xF3 ? 4 : rep ? 8 : 16;                        /* movups, movupd, movss, movsd */
            else if (op2 == 0x29 || op2 == 0x2B || op2 == 0x7F || op2 == 0xE7) size = 16;   /* movaps, movntps, movdqa, movdqu, movntdq */
            else if (op2 == 0x13 || op2 == 0x17 || op2 == 0xD6) size = 8;                  /* movlps, movhps, movq */
            else if (op2 == 0x7E) size = (rex & 8) ? 8 : 4;                                /* movd, movq */
            else if (op2 != 0xC3) continue;                                                /* movnti */
        } else {
            if (!(op & 1)) size = 1;
            if ((op & 0xFE) == 0x88 || (op & 0xFE) == 0xA2) kind = MOV;
            else if ((op & 0xFE) == 0xC6) { kind = MOV_IMM; imm = size == 8 ? 4 : size; digits = 1; }
            else if ((op & 0xFE) == 0x86) kind = XCHG;
            else if (op == 0x8F) { kind = POP; size = op16 ? 2 : 8; digits = 1; }
            else if (op == 0x80 || op == 0x81 || op == 0x83) { imm = op != 0x81 ? 1 : size == 8 ? 4 : size; digits = 0x7F; }   /* add ... xor, not cmp */
            else if ((op & 0xFE) == 0xF6) digits = 0x0C;                                   /* not, neg */
            else if ((op & 0xFE) == 0xFE) digits = 0x03;                                   /* inc, dec */
            else if (op >= 0x38 || (op & 7) > 1) continue;                                 /* add ... xor r/m, r */
        }
        uintptr_t ea = 0;
        unsigned r = 0, disp = 0;
        if ((op & 0xFE) == 0xA2) { disp = ad32 ? 4 : 8; memcpy(&ea, p, disp); }            /* mov [moffs], al/ax/eax/rax */
        else {
            const uint8_t m = *p;
            int from;
            r = ((m >> 3) & 7) | ((rex & 4) << 1);
            if (!((digits >> (r & 7)) & 1) || !tt_insn_mem(p, rex, g, pc, &ea, &from, &disp)) continue;
            if (ad32) ea = (uint32_t)ea;
        }
        if (p + disp + imm != end || ea + size - 1 >= size + 7) continue;
        const bool high = size == 1 && !rex && r >= 4;   /* ah, ch, dh, bh */
        if (kind == XCHG && (ea || high || memcmp(&g[tt_insn_reg[r]], &base, size) != 0)) continue;
        if ((kind == MOV || kind == MOV_IMM) && !ea && !high && changed /* 0: another handler was here first */) {
            uint64_t val = (uint64_t)g[tt_insn_reg[r]], want = base;
            if (kind == MOV_IMM) { int32_t v = 0; memcpy(&v, p + disp, imm); val = (uint64_t)(int64_t)v; }
            memcpy(&want, &val, size);
            if (want != now) continue;
        }
        if (is.n) {   /* one more prefix */
            const bool narrow = size >= 8 || ea || !(changed >> (8 * size));
            if (!(first == 0xF0 ? op != 0x0F && (kind == XCHG || kind == OTHER)
                  : first == 0x66 ? op == 0x0F ? op2 != 0xC3 : size == 2 && narrow
                  : (first == 0xF2 || first == 0xF3) && op == 0x0F && (op2 == 0x11 || (op2 == 0x7F && first == 0xF3)) && narrow)) break;
        }
        is = { n, size, r, kind };
    }
    if (is.kind == XCHG) memcpy(&g[tt_insn_reg[is.r]], &now, is.size);
    if (is.kind == POP) g[REG_RSP] -= is.size;
    return (int)is.n;
}
/* the program's store at fs:[0], address 0 on Windows. true: it is to run again with FS base 0, the CPU then raises the violation */
static __attribute__((noinline, cold)) bool fs_stored(ucontext_t *uc, uintptr_t now, tt_sig_top *top)
{
    greg_t *g = uc->uc_mcontext.gregs;
    const uintptr_t pc = (uintptr_t)g[REG_RIP];
    const int n = host_exec_code(pc) ? 0 : fs_store_back(g, now, top->base);
    g[REG_RIP] -= n;
    note_fs_store(pc - (uintptr_t)n, now, n, 1);
    if (n) tt_fs_site_add(top, pc - (uintptr_t)n);
    if (n) g[REG_EFL] |= 0x10000;   /* RF, as in the violation's context: the new breakpoint there is not hit by this run */
    return n != 0;
}
/* the way in from the kernel (util/sig_entry.h) */
[[gnu::no_stack_protector]] static void fault_handler_entry(int sig, siginfo_t *si, void *ucv)
{
    const uintptr_t pc = (uintptr_t)((ucontext_t *)ucv)->uc_mcontext.gregs[REG_RIP];
    if (__builtin_expect(tt_sig_stack_low(ucv), 0)) {
        tt_sig_last_words(sig, pc, (uintptr_t)si->si_addr, tt_process::tt_log_fd_cached());
        core_skip_reservations();   /* (the signal is at its default action now: a fault from here on only ends the process, as the return does) */
        if (fs_store.pc) { tt_sig_segments(ucv); write_fs_store(tt_process::tt_log_fd_cached(), false); }
        if (crash_stop_test == 1) syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), SIGSTOP);
        return;
    }
    const uintptr_t was = __builtin_expect(tt_debug, 0) ? tt_fs_base() : 0;
    tt_sig_top *const top = tt_sig_top_of(ucv);
    const uintptr_t *const tcb = top ? (const uintptr_t *)top->base : nullptr, now[2] = { tcb ? tcb[0] : 0, tcb ? tcb[2] : 0 };
    bool lost = tt_sig_segments(ucv);
    if (__builtin_expect(__atomic_load_n(&eos_proton_sigs, __ATOMIC_RELAXED), 0)) {
        eos_fault_apply_mask((const ucontext_t *)ucv);
        if (sig == SIGTRAP) {
            ((ucontext_t *)ucv)->uc_link = (ucontext_t *)ucv;
            if (top) top->trap = 0;
        }
    }
    if (__builtin_expect(sig == SIGTRAP && si->si_code == 6 /* TRAP_PERF */ && top, 0)) {
        uintptr_t which;   /* si_perf_data: right after si_addr */
        memcpy(&which, (const char *)&si->si_addr + sizeof(void *), sizeof which);
        if (which == TT_FS_SITE || which == TT_FS_WATCH) trap_block(ucv);   /* (a signal at the end would put the host's FS base back) */
        if (which == TT_FS_SITE) {
            if (const uintptr_t own = (uintptr_t)tt_dr_exec(pc)) memcpy((char *)&si->si_addr + sizeof(void *), &own, sizeof own);   /* the program's own there comes first */
            else if (insn_has_prefix(pc, 0x64)) {
                note_fs_store(pc, 0, 15, FS_AT_SITE);
                if (const int s = __builtin_expect(fs_site_signal, 0)) {
                    siginfo_t q = {};
                    q.si_signo = SIGRTMIN + s; q.si_code = SI_TIMER; q.si_timerid = top->timer;
                    syscall(SYS_rt_tgsigqueueinfo, getpid(), (pid_t)syscall(SYS_gettid), SIGRTMIN + s, &q);
                    fs_site_signal = 0;
                }
                tt_fs_base_set(0);
                return;
            }
            else return tt_fs_site_gone(top, pc);
        }
        if (which == TT_FS_WATCH) { if (fs_stored((ucontext_t *)ucv, now[0], top)) tt_fs_base_set(0); return; }
    }
    if (__builtin_expect(lost, 0) && tt_debug) log_fs(pc, " put back for the host, it was 0x", was);
    /* the host's own access through the FS base or the pointers at fs:0 that the program had changed: again (a fault for another reason comes back) */
    if (__builtin_expect(lost || (top && (now[0] != top->base || now[1] != top->base)), 0) && (sig == SIGSEGV || sig == SIGBUS) && (host_exec_code(pc) || tt_relay_code(pc))) {
        if (top) lost |= tt_tls_address_back((const uint8_t *)pc, ((ucontext_t *)ucv)->uc_mcontext.gregs, now, top->base);
        if (lost) return;
    }
    if (((ucontext_t *)ucv)->uc_mcontext.gregs[REG_TRAPNO] == 14) tt_sig_teb(ucv);   /* (a page fault only: recorded q1440.gs.wrbase_own.memory) */
    /* fs:[x] of the program is the memory at x, FS having the base 0 on Windows: again with that (a fault that comes back finds the
     * base changed and is the program's; the host finds its own again as after any write of FS) */
    if (sig == SIGSEGV && !lost && !(((ucontext_t *)ucv)->uc_mcontext.gregs[REG_ERR] & 0x10) && insn_has_prefix(pc, 0x64) &&
        !host_exec_code(pc) && tt_sig_top_of(ucv)) {
        if (__builtin_expect(tt_debug, 0)) log_fs(pc, " made 0 for the program's fs:[address], it was 0x", was);
        tt_fs_base_set(0);
        return;
    }
    fault_handler(sig, si, ucv);
}
/* From tt_trap_entry. outer: the SIGTRAP whose handler this one interrupted (a data breakpoint it touched) */
extern "C" [[gnu::no_stack_protector, gnu::used]] void tt_trap_handler(int sig, siginfo_t *si, void *ucv, uintptr_t outer)
{
    fault_handler_entry(sig, si, ucv);
    tt_sig_top *const top = tt_sig_top_of(ucv);   /* (FS may have the base 0 by now) */
    if (!top) return;
    if (!((ucontext_t *)ucv)->uc_link) trap_block(ucv);
    top->trap = outer;
}

void tt_seh_init(void)
{
    static bool done;
    if (done) return;
    done = true;
    {
        uint16_t cs = 0;
        __asm__ volatile("mov %%cs, %0" : "=r"(cs));
        if (cs) tt_host_cs64 = cs;
        alignas(16) uint8_t fx[512] = {};
        __asm__ volatile("fxsave %0" : "=m"(fx));
        uint32_t m = 0; memcpy(&m, fx + 28, 4);
        if (m) host_mxcsr_mask = m;
        tt_has_fsgsbase = (getauxval(AT_HWCAP2) & 2ul /* HWCAP2_FSGSBASE */) != 0;
    }
    (void)tt_xstate_flags();   /* known before any context call (seh_asm.S reads it) */
    (void)tt_process::tt_log_fd();
    {
        struct sigaction sd; memset(&sd, 0, sizeof sd);
        sd.sa_sigaction = tt_sig_entry<stackdump_handler>; sd.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;   /* not on a stack that may be at its end */
        sigemptyset(&sd.sa_mask);
        sigaddset(&sd.sa_mask, SIG_SUSPEND);
        tt_eos_raw_sigaction(SIG_STACKDUMP, &sd, NULL);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fault_handler_entry;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_ONSTACK;   /* alt stack: the fault frame is built on the thread stack */
    /* Every other signal waits until this handler is through. At its start one would put the thread's register right first, this one would
     * find nothing to repair and give the host's own fault to the program (bug); at its end one would put the host's FS base back where
     * the program's store is to run with 0. Not the ones an instruction raises: blocked, they end the process */
    sigfillset(&sa.sa_mask);
    int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGABRT };
    for (int s : sigs) sigdelset(&sa.sa_mask, s);
    sigdelset(&sa.sa_mask, SIGSYS);
    memcpy(&fault_mask, &sa.sa_mask, sizeof fault_mask);
    for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++) tt_eos_raw_sigaction(sigs[i], &sa, &prev_actions[sigs[i]]);
    sa.sa_sigaction = tt_trap_entry;   /* int3 is frequent in some programs: nothing blocked, signals wait by tt_sig_wait */
    sigemptyset(&sa.sa_mask);
    tt_eos_raw_sigaction(SIGTRAP, &sa, NULL);
}
void tt_seh_eos_set_proton_sigs(void **fault_fn, void **trap_fn)
{
    __atomic_store_n(&eos_proton_sigs, true, __ATOMIC_RELEASE);
    if (fault_fn) *fault_fn = (void *)fault_handler_entry;
    if (trap_fn) *trap_fn = (void *)tt_trap_entry;
}

static WINAPI void __attribute__((noreturn)) tt_RtlExitUserThread(DWORD code)
{
    void (WINAPI *et)(DWORD) = ((void (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "ExitThread"));
    et(code);
    __builtin_unreachable();
}
/* NtContinue: the thread goes on with ctx (RtlRestoreContext's restore); alert: user APCs first, as NtTestAlert.
 * Programs call it through a direct system call too (syscall.cpp). Bad pointer: STATUS_ACCESS_VIOLATION, as the
 * kernel's probe of the record answers. */
extern WINAPI CONTEXT *tt_instr_ldr_continue(const CONTEXT *ctx, uintptr_t cur_sp, int ddepth);   /* instrcb.cpp */
extern "C" __attribute__((visibility("hidden"))) WINAPI NTSTATUS tt_NtContinue(CONTEXT *ctx, BOOLEAN alert);   /* (instrcb.cpp) */
static __thread uint32_t veh_ntcontinue_trace_cnt;
static __attribute__((noinline, cold)) void trace_veh_ntcontinue(const CONTEXT *ctx)
{
    if (veh_ntcontinue_trace_cnt >= 16u) return;
    veh_ntcontinue_trace_cnt++;
    extern void tt_code_name(const void *pc, char *out, size_t n);
    uintptr_t rip = (uintptr_t)ctx->Rip;
    char nm[96];
    tt_code_name((const void *)rip, nm, sizeof nm);
    uint8_t cbuf[64];
    size_t got = tt_seh_safe_read_partial(rip, cbuf, sizeof cbuf);
    static const char hx[] = "0123456789abcdef";
    char hex[64 * 2 + 1];
    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[cbuf[k] >> 4]; hex[k * 2 + 1] = hx[cbuf[k] & 0xF]; }
    hex[got * 2] = '\0';
    tt_log("VEH-NtContinue rip=%p (%s) rsp=%p rax=0x%llx rcx=0x%llx rdx=0x%llx rbx=0x%llx code[%zu]=%s\n",
           (const void *)rip, nm, (const void *)(uintptr_t)ctx->Rsp,
           (unsigned long long)ctx->Rax, (unsigned long long)ctx->Rcx,
           (unsigned long long)ctx->Rdx, (unsigned long long)ctx->Rbx, got, hex);
}
static inline void nt_continue_test_alert(void)
{
    typedef NTSTATUS (WINAPI *test_t)(void);
    static test_t cached;
    test_t t = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) {
        t = (test_t)tt_builtin_lookup("ntdll", "NtTestAlert");
        if (t) __atomic_store_n(&cached, t, __ATOMIC_RELEASE);
    }
    if (t) t();
}
static inline bool probe_copy_context(CONTEXT *dst, const CONTEXT *src, NTSTATUS *pst)
{
    uintptr_t a = (uintptr_t)src, max = tt_probe_user_max(), last = a + sizeof(CONTEXT) - 1u;
    if (!a || a > max || last < a || last > max) { *pst = STATUS_ACCESS_VIOLATION; return false; }
    /* rep movsb via tt_peek_copy: stack-guard pre-touch + single-pass probe+copy with zero vzeroupper (preserves live YMM/ZMM). */
    if (!tt_peek_copy(dst, src, sizeof(CONTEXT))) {
        *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
static __attribute__((noinline)) NTSTATUS nt_continue_avx512(CONTEXT *ctx, CONTEXT *local_ctx, bool test_alert, bool deliver_apc, const CONTEXT *caller, uintptr_t cur_sp)
{
    alignas(64) uint8_t xs512[2688];
    uint64_t bv = 0;
    NTSTATUS pst = 0;
    uint64_t rfbm = tt_xstate_prepare_avx512(ctx, xs512, &bv, &pst);
    if (pst) return pst;
    if (__builtin_expect(tt_ldr_init_host != nullptr, 0)) {
        if (CONTEXT *resume = tt_instr_ldr_continue(ctx, cur_sp, ddepth)) { memcpy(local_ctx, resume, sizeof *local_ctx); rfbm = 0; caller = nullptr; }
    }
    CONTEXT *prev_apc_ctx = nt_continue_apc_ctx;
    nt_continue_apc_ctx = local_ctx;
    if (test_alert) nt_continue_test_alert();
    else if (deliver_apc) tt_run_apcs();
    nt_continue_apc_ctx = prev_apc_ctx;
    if (__builtin_expect(tt_debug >= 1 && veh_calls.n > 0 && veh_ntcontinue_trace_cnt < 16u, 0))
        trace_veh_ntcontinue(local_ctx);
    if ((local_ctx->ContextFlags & ~0x00110000u) == 0x10u) { if (tt_dr_need_restore(local_ctx)) tt_dr_restore(local_ctx); return 0; }
    restore_context_local(local_ctx, local_ctx, NULL, false, nullptr, caller, caller != nullptr, xs512, rfbm, bv);
}
static NTSTATUS nt_continue_impl(CONTEXT *ctx, CONTEXT *local_ctx, bool test_alert, bool deliver_apc, const CONTEXT *caller, uintptr_t cur_sp)
{
    if (__builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0))
        return nt_continue_avx512(ctx, local_ctx, test_alert, deliver_apc, caller, cur_sp);
    NTSTATUS pst = 0;
    alignas(16) uint8_t ymmh_buf[256];   /* read XSTATE BEFORE any libc vzeroupper / APCs */
    const uint8_t *ymmh = xstate_ymm_restore_flags(ctx, local_ctx->ContextFlags, ymmh_buf, &pst);
    if (pst) return pst;
    if (!ymmh && (tt_xstate_flags() & TT_XS_AVX)) {
        ymmh = tt_xstate_raise_ymmh(ymmh_buf);
        if (!ymmh) ymmh = TT_YMMH_ZERO;
    }
    if (__builtin_expect(tt_ldr_init_host != nullptr, 0)) {
        if (CONTEXT *resume = tt_instr_ldr_continue(ctx, cur_sp, ddepth)) { memcpy(local_ctx, resume, sizeof *local_ctx); ymmh = NULL; caller = nullptr; }
    }
    CONTEXT *prev_apc_ctx = nt_continue_apc_ctx;
    nt_continue_apc_ctx = local_ctx;
    if (test_alert) nt_continue_test_alert();
    else if (deliver_apc) tt_run_apcs();
    nt_continue_apc_ctx = prev_apc_ctx;
    if (__builtin_expect(tt_debug >= 1 && veh_calls.n > 0 && veh_ntcontinue_trace_cnt < 16u, 0))
        trace_veh_ntcontinue(local_ctx);
    /* The debug registers alone, with either architecture's bit or none: they are applied and the call returns (recorded, q1440.handler.NtContinue) */
    if ((local_ctx->ContextFlags & ~0x00110000u) == 0x10u) { if (tt_dr_need_restore(local_ctx)) tt_dr_restore(local_ctx); return 0; }
    restore_context_local(local_ctx, local_ctx, NULL, false, ymmh, caller, caller != nullptr);
}
extern "C" WINAPI NTSTATUS tt_NtContinueEx(CONTEXT *ctx, void *arg);
extern "C" WINAPI NTSTATUS tt_nt_continue_c(CONTEXT *ctx, BOOLEAN alert, const CONTEXT *caller, uintptr_t cur_sp)
{
    NTSTATUS pst = 0;
    alignas(16) CONTEXT local_ctx;
    if (!probe_copy_context(&local_ctx, ctx, &pst)) return pst;
    return nt_continue_impl(ctx, &local_ctx, alert != 0, false, caller, cur_sp);
}
extern "C" WINAPI NTSTATUS tt_nt_continue_ex_c(CONTEXT *ctx, void *arg, const CONTEXT *caller, uintptr_t cur_sp)
{
    NTSTATUS pst = 0;
    alignas(16) CONTEXT local_ctx;
    if (!probe_copy_context(&local_ctx, ctx, &pst)) return pst;
    bool test_alert = false, deliver_apc = false;
    NTSTATUS st = tt_parse_continue_arg(arg, &test_alert, &deliver_apc);
    if (st) return st;
    return nt_continue_impl(ctx, &local_ctx, test_alert, deliver_apc, caller, cur_sp);
}
static void __attribute__((noinline, cold)) nt_raise_dbg_avx512(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *xs512, uint64_t use_rfbm)
{
    alignas(64) uint8_t dbg_mem[offsetof(fault_frame, xs) + 2176] = {};
    fault_frame *dbg_ff = (fault_frame *)dbg_mem;
    dbg_ff->ctx = *ctx;
    dbg_ff->rec = *rec;
    dbg_ff->all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    dbg_ff->legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    dbg_ff->xstate = { 0, 25 };
    tt_xstate_fault_from_live(&dbg_ff->ctx, dbg_ff->xs, xs512, use_rfbm);
    if (tt_dbg_exception(&dbg_ff->rec, &dbg_ff->ctx, false, false))
        rtl_restore_avx512(&dbg_ff->ctx, NULL, nullptr);
}
static NTSTATUS __attribute__((noinline, cold)) nt_raise_exception_avx512_body(EXCEPTION_RECORD *rec, CONTEXT *ctx, BOOLEAN first_chance, uint8_t *xs512, uint64_t live_rfbm)
{
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(rec, sizeof(EXCEPTION_RECORD), &pst)) return pst;
    if (!tt_probe_read_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    EXCEPTION_RECORD local_rec;
    alignas(16) CONTEXT local_ctx;
    memcpy(&local_rec, rec, sizeof local_rec);
    if (local_rec.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) return (NTSTATUS)0xC000000D;
    memcpy(&local_ctx, ctx, sizeof local_ctx);
    if ((pst = tt_xstate_check_ex(ctx, local_ctx.ContextFlags)) != 0) return pst;
    uint64_t use_rfbm = tt_xstate_read_avx512(ctx, xs512, live_rfbm, &pst);
    if (pst) return pst;
    local_ctx.ContextFlags &= ~0x40u;
    if (first_chance) raise_via_kued_avx512(&local_rec, &local_ctx, xs512, use_rfbm);
    if (__builtin_expect(tt_dbg_on, 0))
        nt_raise_dbg_avx512(&local_rec, &local_ctx, xs512, use_rfbm);
    tt_log("unhandled NtRaiseException %#x at %p\n", (unsigned)local_rec.ExceptionCode, local_rec.ExceptionAddress);
    tt_exit_process((int)local_rec.ExceptionCode);
}
static WINAPI NTSTATUS __attribute__((noinline, cold)) nt_raise_exception_avx512(EXCEPTION_RECORD *rec, CONTEXT *ctx, BOOLEAN first_chance)
{
    alignas(64) uint8_t xs512[2688];
    uint64_t live_rfbm = tt_xstate_save_live_avx512(xs512);
    return nt_raise_exception_avx512_body(rec, ctx, first_chance, xs512, live_rfbm);
}
static void __attribute__((noinline, cold)) nt_raise_dbg_ymmh(const EXCEPTION_RECORD *rec, const CONTEXT *ctx, const uint8_t *ymmh)
{
    alignas(64) fault_frame dbg_ff = {};
    dbg_ff.ctx = *ctx;
    dbg_ff.rec = *rec;
    dbg_ff.all = { -(LONG)sizeof(CONTEXT), (DWORD)(sizeof(CONTEXT) + 24) };
    dbg_ff.legacy = { -(LONG)sizeof(CONTEXT), (DWORD)sizeof(CONTEXT) };
    dbg_ff.xstate = { 0, 25 };
    tt_xstate_fault(&dbg_ff.ctx, dbg_ff.xs, ymmh);
    if (tt_dbg_exception(&dbg_ff.rec, &dbg_ff.ctx, false, false)) {
        alignas(16) uint8_t dbg_ymmh_buf[256];
        NTSTATUS xst = 0;
        const uint8_t *dbg_ymmh = xstate_ymm_restore(&dbg_ff.ctx, dbg_ymmh_buf, &xst);
        restore_context(&dbg_ff.ctx, NULL, false, dbg_ymmh);
    }
}
static WINAPI NTSTATUS tt_NtRaiseException(EXCEPTION_RECORD *rec, CONTEXT *ctx, BOOLEAN first_chance)
{
    if (__builtin_expect(tt_xstate_flags() & TT_XS_AVX512, 0))
        return nt_raise_exception_avx512(rec, ctx, first_chance);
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
    if ((pst = tt_xstate_check_ex(ctx, local_ctx.ContextFlags)) != 0) return pst;
    alignas(16) uint8_t ymmh_buf[256];
    XstateYmmKind xk = xstate_ymm_read(ctx, ymmh_buf, &pst);
    if (pst) return pst;
    const uint8_t *ymmh = (xk == XstateYmmKind::Active) ? ymmh_buf
                        : (xk == XstateYmmKind::InitState) ? nullptr : live_ymmh;
    local_ctx.ContextFlags &= ~0x40u;   /* plain stack copy has no CONTEXT_EX/XSTATE behind it */
    if (first_chance) {
        raise_via_kued(&local_rec, &local_ctx, ymmh);
    } else {
        if (__builtin_expect(tt_dbg_on, 0))
            nt_raise_dbg_ymmh(&local_rec, &local_ctx, ymmh);
        tt_log("unhandled NtRaiseException %#x at %p\n", (unsigned)local_rec.ExceptionCode, local_rec.ExceptionAddress);
        tt_exit_process((int)local_rec.ExceptionCode);
    }
    return 0;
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
    void *ret = __builtin_return_address(0);   /* where it was raised: the caller names the failing check */
    tt::module_loc loc = tt::locate_module_by_addr(ret);
    EXCEPTION_RECORD rc = {};
    bool have_r = r && tt_seh_safe_read((uintptr_t)r, &rc, sizeof rc);
    if (have_r && rc.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS) rc.NumberParameters = EXCEPTION_MAXIMUM_PARAMETERS;
    tt_log("RaiseFailFastException(%#x) from %s+%#llx, parameters %#llx %#llx %#llx\n", have_r ? rc.ExceptionCode : 0, loc.found ? loc.name : "?",
           loc.found ? (unsigned long long)((uint8_t *)ret - loc.base) : 0ull, have_r && rc.NumberParameters > 0 ? (unsigned long long)rc.ExceptionInformation[0] : 0ull,
           have_r && rc.NumberParameters > 1 ? (unsigned long long)rc.ExceptionInformation[1] : 0ull,
           have_r && rc.NumberParameters > 2 ? (unsigned long long)rc.ExceptionInformation[2] : 0ull);   /* WIL: fast-fail code, HRESULT, line */
    if (have_r) tt_seh_log_details(&rc);
    if (tt_debug) {   /* likely callers: native module addresses on the stack */
        const uintptr_t *sp = (const uintptr_t *)__builtin_frame_address(0);
        uintptr_t top = *(uintptr_t *)(tt_teb() + TEB_StackBase);   /* never past the thread's stack */
        size_t max_w = (uintptr_t)sp < top ? std::min<size_t>(256, (top - (uintptr_t)sp) / sizeof(size_t)) : 0;
        size_t stk[256];
        size_t nw = max_w ? tt_seh_safe_read_partial((uintptr_t)sp, stk, max_w * sizeof(size_t)) / sizeof(size_t) : 0;
        char line[512]; int len = 0, found = 0;
        for (size_t i = 0; i < nw && found < 12 && len < 440; i++) {
            tt::module_loc cm = tt::locate_module_by_addr((void *)stk[i]);
            if (!cm.found || cm.builtin) continue;
            len += snprintf(line + len, sizeof line - len, " %s+%#llx", cm.name, (unsigned long long)(stk[i] - (uintptr_t)cm.base));
            found++;
        }
        if (found) tt_log("  stack:%s\n", line);
        extern void tt_relay_dump(int n);
        if (getenv("TITANIA_RELAY")) tt_relay_dump(200);
    }
    tt_exit_process((int)0xC0000409);
}

/* tests/seh.c, seh32.c: tt_seh_guard around a program callback; only != 0: the one code it catches. 0: it returned.
 * only == 0x7E570001 with TITANIA_TEST_HOOKS=1: any code, the callback runs inside a no-suspend region (a lock the
 * host frames hold); without the hooks 0xFFFFFFFF. only == 0x7E57000A: this thread's DWARF walks so far; with arg 1 the count
 * of its tt::UnwindUndo entries, 3: the walks that asked libgcc, 4: the entries in the list of guarded calls, with
 * arg 2 (and the hooks) also: the next SwitchToFiber gets no memory for this fiber's state */
struct guard_test { void (WINAPI *cb)(void *); void *arg; bool held; };
static void guard_test_call(void *p)
{
    guard_test *t = (guard_test *)p;
    if (t->held) tt_nosuspend_enter();
    t->cb(t->arg);
    if (t->held) tt_nosuspend_leave();
}
static bool guard_test_filter(const EXCEPTION_RECORD *rec, void *ctx) { return rec->ExceptionCode == *(DWORD *)ctx; }
/* only == 0x7E570006 (tests/test_suspend_after_unwind_1440.c): raises the code 'arg' below a frame whose unwind table is wrong, so
 * that the walk to the program's frame reads address 16 */
extern "C" void tt_test_wrong_table(void (*fn)(DWORD), DWORD code);
__asm__(".pushsection .text\n.type tt_test_wrong_table,@function\ntt_test_wrong_table:\n\t.cfi_startproc\n"
        "\tpushq %rbx\n\t.cfi_def_cfa_offset 16\n\t.cfi_offset %rbx, -16\n\tmovl $24, %ebx\n\tmovq %rdi, %rax\n\tmovl %esi, %edi\n"
        "\t.cfi_def_cfa %rbx, 0\n\tcall *%rax\n\t.cfi_def_cfa %rsp, 16\n\tpopq %rbx\n\t.cfi_def_cfa_offset 8\n\tret\n"
        "\t.cfi_endproc\n.size tt_test_wrong_table, .-tt_test_wrong_table\n.popsection\n");
static void test_raise(DWORD code) { tt_RaiseException(code, 0, 0, NULL); }
static WINAPI DWORD tt_TitaniaSehGuardTest(void (WINAPI *cb)(void *), void *arg, DWORD only)
{
    extern DWORD tt_test_vm_away(uintptr_t which);
    if (only == 0x7E570008) return tt_test_vm_away((uintptr_t)arg);   /* tests/test_vm_free_unlocked_1440.c */
    if (only == 0x7E57000A) {
        extern __thread unsigned tt_host_slow_walks;
        if (!arg) return host_walks;
        if (arg == (void *)3) return tt_host_slow_walks;
        if (arg == (void *)4) return guards.n;
        const char *h = arg == (void *)2 ? getenv("TITANIA_TEST_HOOKS") : NULL;
        if (h && !strcmp(h, "1")) fiber_no_memory = true;
        return tt_undos.n();
    }
    guard_test t = { cb, arg, only == 0x7E570001 };
    if (only == 0x7E570007) {   /* the time a watchpoint at fs:0 stays, arg in ms (tests/test_segment_registers_1440.c) */
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        tt_fs_watch_ms = (unsigned)(uintptr_t)arg;
        return 0;
    }
    if (only == 0x7E57000C) {   /* the next int3 without a stack faults in SIGTRAP's handler, and the report of that hangs (tests/test_int3_way_1440.c) */
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        crash_stop_test = 2;
        return 0;
    }
    if (only == 0x7E57000B || only == 0x7E570009) {   /* fs_site_signal, tt_fs_open_test; arg 0: 1 when it was done */
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        const int left = __atomic_exchange_n(only == 0x7E57000B ? &fs_site_signal : &tt_fs_open_test, (int)(uintptr_t)arg, __ATOMIC_RELAXED);
        return !arg && !left;
    }
    if (only == 0x7E57000D) {
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        return tt_test_walk_in_suspend(arg);
    }
    if (t.held || (only >= 0x7E570002 && only <= 0x7E570006)) {
        const char *h = getenv("TITANIA_TEST_HOOKS");
        if (!h || strcmp(h, "1")) return 0xFFFFFFFF;
        if (only == 0x7E570006) { tt_test_wrong_table(test_raise, (DWORD)(uintptr_t)arg); return 0; }
        crash_stop_test = only == 0x7E570003 || only == 0x7E570005;
        if (only >= 0x7E570004) tt_test_lose_thread_data();
        if (!t.held) tt_test_fault_on_signal_stack(arg);   /* tests/hostfault.c: fatal, never the program's */
        only = 0;
    }
    DWORD code = 0;
    return tt_seh_guard(guard_test_call, &t, only ? guard_test_filter : nullptr, &only, &code) ? 0 : code;
}

/* RtlWalkFrameChain / RtlGetCallersAddress (x64): asm entry captures the caller's CONTEXT with
 * Rip = return address and Rsp = post-return stack pointer, then unwinds through PE .pdata /
 * leaf return slots using zero-syscall probes so corrupt stacks or invalid caller buffers never fault. */
static WINAPI __attribute__((noinline, cold)) bool pc_is_guest_code_slow(uintptr_t pc, tt_walk_module &in)
{
    if (in.find(pc)) return true;
    if (host_exec_code((DWORD64)pc)) return false;
    DWORD64 base = 0;
    bool known = false;
    lookup_entry((DWORD64)pc, &base, &known, false);
    if (known) return true;
    int prot = tt_vm_program_prot((const void *)pc);
    return prot > 0 && (prot & 0xF0);
}
extern "C" WINAPI TT_NOSP __attribute__((noipa)) bool tt_pc_is_guest_code(uintptr_t pc, tt_walk_module &in)
{
    if (pc < 0x10000) return false;
    uint8_t b = 0;
    if (!tt_peek_u8((const void *)pc, &b)) return false;
    if (__builtin_expect(in.holds(pc), 1)) return true;
    return pc_is_guest_code_slow(pc, in);
}
extern "C" WINAPI bool tt_seh_unwind_step(CONTEXT *ctx, ULONG_PTR lo, ULONG_PTR hi, tt_walk_module &in)
{
    DWORD64 pc = ctx->Rip, base = 0, frame = 0;
    void *data = nullptr;
    bool known = false;
    RUNTIME_FUNCTION *fe = lookup_entry(pc, &base, &known, true, &in);
    if (fe) {
        bool ok = false;
        virtual_unwind(0, base, pc, fe, ctx, &data, &frame, nullptr, nullptr, &ok);
        return ok;
    }
    if (ctx->Rsp < lo || ctx->Rsp > hi || hi - ctx->Rsp < 8) return false;
    if (!peek_ret(ctx->Rsp, &ctx->Rip)) return false;
    ctx->Rsp += 8;
    return true;
}
static ULONG walk_frame_chain_from_impl(CONTEXT *ctx, void **callers, ULONG count, ULONG flags, bool probe_out)
{
    ULONG skip = flags >> 8;
    if (!ctx || !callers || !count || skip >= count || !tt_thread_has_teb()) return 0;
    ULONG_PTR sl = TEB_FIELD(ULONG_PTR, TEB_StackLimit);
    ULONG_PTR dealloc = TEB_FIELD(ULONG_PTR, TEB_DeallocationStack);
    ULONG_PTR lo = (dealloc && (!sl || dealloc < sl)) ? dealloc : sl;
    ULONG_PTR hi = TEB_FIELD(ULONG_PTR, TEB_StackBase);
    ULONG got = 0;
    tt_walk_module in;
    for (ULONG i = 0; i < count; i++) {
        DWORD64 pc = ctx->Rip;
        DWORD64 old_rsp = ctx->Rsp;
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
        if (!tt_seh_unwind_step(ctx, lo, hi, in)) break;
        if (ctx->Rsp < lo || ctx->Rsp > hi || ctx->Rsp < old_rsp) break;
        if (ctx->Rsp == old_rsp && ctx->Rip == pc) break;
    }
    return got;
}
extern "C" [[gnu::used]] WINAPI TT_NOSP ULONG tt_walk_frame_chain_from(CONTEXT *ctx, void **callers, ULONG count, ULONG flags)
{
    return walk_frame_chain_from_impl(ctx, callers, count, flags, true);
}
extern "C" [[gnu::used]] WINAPI TT_NOSP void tt_get_callers_address_from(CONTEXT *ctx, void **caller, void **callers_caller)
{
    void *frames[2] = { nullptr, nullptr };
    ULONG n = walk_frame_chain_from_impl(ctx, frames, 3, 1u << 8, false);
    tt_write_callers_address(frames, n, caller, callers_caller);
}
__asm__(
    ".pushsection .text,\"ax\",@progbits\n"
    ".globl tt_RtlWalkFrameChain\n"
    ".type tt_RtlWalkFrameChain, @function\n"
    "tt_RtlWalkFrameChain:\n"
    "    .cfi_startproc\n"
    "    pushq %rbp\n"
    "    .cfi_def_cfa_offset 16\n"
    "    .cfi_offset %rbp, -16\n"
    "    movq %rsp, %rbp\n"
    "    .cfi_def_cfa_register %rbp\n"
    "    andq $-16, %rsp\n"
    "    subq $0x520, %rsp\n"
    "    movq %rcx, 0x500(%rsp)\n"
    "    movq %rdx, 0x508(%rsp)\n"
    "    movq %r8,  0x510(%rsp)\n"
    "    leaq 0x30(%rsp), %rcx\n"
    "    call tt_RtlCaptureContext\n"
    "    movq (%rbp), %rax\n"
    "    movq %rax, 0x30+0xa0(%rsp)\n"
    "    movq 8(%rbp), %rax\n"
    "    movq %rax, 0x30+0xf8(%rsp)\n"
    "    leaq 16(%rbp), %rax\n"
    "    movq %rax, 0x30+0x98(%rsp)\n"
    "    leaq 0x30(%rsp), %rcx\n"
    "    movq 0x500(%rsp), %rdx\n"
    "    movl 0x508(%rsp), %r8d\n"
    "    movl 0x510(%rsp), %r9d\n"
    "    call tt_walk_frame_chain_from\n"
    "    movq %rbp, %rsp\n"
    "    popq %rbp\n"
    "    .cfi_def_cfa %rsp, 8\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt_RtlWalkFrameChain, .-tt_RtlWalkFrameChain\n"
    ".globl tt_RtlGetCallersAddress\n"
    ".type tt_RtlGetCallersAddress, @function\n"
    "tt_RtlGetCallersAddress:\n"
    "    .cfi_startproc\n"
    "    pushq %rbp\n"
    "    .cfi_def_cfa_offset 16\n"
    "    .cfi_offset %rbp, -16\n"
    "    movq %rsp, %rbp\n"
    "    .cfi_def_cfa_register %rbp\n"
    "    andq $-16, %rsp\n"
    "    subq $0x520, %rsp\n"
    "    movq %rcx, 0x500(%rsp)\n"
    "    movq %rdx, 0x508(%rsp)\n"
    "    leaq 0x30(%rsp), %rcx\n"
    "    call tt_RtlCaptureContext\n"
    "    movq (%rbp), %rax\n"
    "    movq %rax, 0x30+0xa0(%rsp)\n"
    "    movq 8(%rbp), %rax\n"
    "    movq %rax, 0x30+0xf8(%rsp)\n"
    "    leaq 16(%rbp), %rax\n"
    "    movq %rax, 0x30+0x98(%rsp)\n"
    "    leaq 0x30(%rsp), %rcx\n"
    "    movq 0x500(%rsp), %rdx\n"
    "    movq 0x508(%rsp), %r8\n"
    "    call tt_get_callers_address_from\n"
    "    movq %rbp, %rsp\n"
    "    popq %rbp\n"
    "    .cfi_def_cfa %rsp, 8\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt_RtlGetCallersAddress, .-tt_RtlGetCallersAddress\n"
    ".popsection\n"
);
extern "C" WINAPI ULONG tt_RtlWalkFrameChain(void **callers, ULONG count, ULONG flags);
extern "C" WINAPI void tt_RtlGetCallersAddress(void **caller, void **callers_caller);

static WINAPI void tt_RtlRaiseStatus(NTSTATUS status)
{
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = (DWORD)status;
    rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE | 0x80u; /* EXCEPTION_SOFTWARE_ORIGINATE */
    rec.ExceptionAddress = __builtin_return_address(0);
    tt_RtlRaiseException(&rec);
    tt_RaiseFailFastException(&rec, nullptr, 0);
}

static WINAPI TT_NOSP NTSTATUS tt_KiRaiseUserExceptionDispatcher(void)
{
    tt_thread *t = tt_current();
    DWORD code = (t && t->teb) ? *(DWORD *)((BYTE *)t->teb + 0x2C0) : 0;
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = code;
    rec.ExceptionAddress = __builtin_return_address(0);
    tt_RtlRaiseException(&rec);
    return (NTSTATUS)code;
}

static WINAPI NTSTATUS tt_KiUserCallbackDispatcher(ULONG id, void *args, ULONG len)
{
    typedef NTSTATUS (WINAPI *kcb_t)(void *, ULONG);
    uint8_t *peb = tt_current_peb();
    void *table_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_KernelCallbackTable, &table_raw) || !table_raw)
        return (NTSTATUS)0xC000000D;
    kcb_t *table = (kcb_t *)table_raw;
    if ((void **)table == __atomic_load_n(&tt_u32_kcb_table, __ATOMIC_ACQUIRE) && id >= TT_U32_KCB_COUNT)
        return (NTSTATUS)0xC000000D;
    if ((size_t)id > (UINTPTR_MAX - (uintptr_t)table) / sizeof(kcb_t))
        return (NTSTATUS)0xC000000D;
    uintptr_t a = (uintptr_t)&table[id];
    uintptr_t umax = tt_probe_user_max();
    uintptr_t last = a + sizeof(kcb_t) - 1u;
    if (__builtin_expect(!a || a > umax || last < a || last > umax, 0)) {
        tt_set_probe_fault(a);
        return (NTSTATUS)0xC0000005;
    }
    void *fn_raw = nullptr;
    if (__builtin_expect(!tt_peek_ptr(&table[id], &fn_raw), 0))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005;
    if (!fn_raw) return (NTSTATUS)0xC000000D;
    return ((kcb_t)fn_raw)(args, len);
}

static inline __attribute__((always_inline)) void copy_qwords_ms(void *dst, const void *src, size_t nbytes)
{
    size_t n = nbytes / 8;
    __asm__ volatile("rep movsq" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
}
template <class T>
static inline __attribute__((always_inline)) bool unwind2_probe_read(const T *p, T *out, NTSTATUS *pst)
{
    if (__builtin_expect(!tt_probe_read_range(p, sizeof(T), pst), 0)) return false;
    memcpy(out, p, sizeof(T));
    return true;
}
template <class T>
static inline __attribute__((always_inline)) bool unwind2_probe_write(T *p, T v, NTSTATUS *pst)
{
    if (__builtin_expect(!tt_probe_write_range(p, sizeof(T), pst), 0)) return false;
    memcpy(p, &v, sizeof(T));
    return true;
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_RtlVirtualUnwind2(ULONG type, ULONG_PTR base, ULONG_PTR pc,
    RUNTIME_FUNCTION *fe, CONTEXT *ctx, BOOLEAN *mach_frame, void **data,
    ULONG_PTR *frame_ret, void *ctx_ptr, ULONG_PTR *limit_low, ULONG_PTR *limit_high,
    PEXCEPTION_ROUTINE *handler_ret, ULONG flags)
{
    static_assert(sizeof(CONTEXT) % 8 == 0 && sizeof(ctx_ptrs) % 8 == 0, "qword copy");
    NTSTATUS pst = 0;
    if (flags) return (NTSTATUS)0xC000000D;
    if (!ctx || !frame_ret) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(ctx, sizeof(CONTEXT), &pst)) return pst;
    if (!tt_probe_write_range(frame_ret, sizeof(ULONG_PTR), &pst)) return pst;
    if (mach_frame && !unwind2_probe_write(mach_frame, (BOOLEAN)FALSE, &pst)) return pst;
    if (handler_ret && !unwind2_probe_write(handler_ret, (PEXCEPTION_ROUTINE)nullptr, &pst)) return pst;
    if (ctx_ptr && !tt_probe_write_range(ctx_ptr, sizeof(ctx_ptrs), &pst)) return pst;
    ULONG_PTR lim_lo = 0, lim_hi = 0;
    bool have_limits = false;
    if (limit_low && !unwind2_probe_read(limit_low, &lim_lo, &pst)) return pst;
    if (limit_high && !unwind2_probe_read(limit_high, &lim_hi, &pst)) return pst;
    if (limit_low && limit_high && lim_hi) {
        if (lim_lo > lim_hi) return (NTSTATUS)0xC0000028; /* STATUS_BAD_STACK */
        have_limits = true;
    }
    if (!fe) {
        if (have_limits && (ctx->Rsp < lim_lo || ctx->Rsp > lim_hi || lim_hi - ctx->Rsp < 8u))
            return (NTSTATUS)0xC0000028;
        ULONG64 ret_ip = 0;
        if (!unwind2_probe_read((const ULONG64 *)ctx->Rsp, &ret_ip, &pst)) return pst;
        *frame_ret = ctx->Rsp;
        ctx->Rip = real_return(ret_ip, ctx->Rsp);
        ctx->Rsp += 8;
        if (type && data && !unwind2_probe_write(data, (void *)nullptr, &pst)) return pst;
        return 0;
    }
    RUNTIME_FUNCTION fe_copy = {};
    if (!unwind2_probe_read(fe, &fe_copy, &pst)) return pst;
    for (int hops = 0; (fe_copy.UnwindData & 1u) && hops < 32; hops++) {
        fe = (RUNTIME_FUNCTION *)(base + (fe_copy.UnwindData & ~1u));
        if (!unwind2_probe_read(fe, &fe_copy, &pst)) return pst;
    }
    if (fe_copy.UnwindData & 1u) return (NTSTATUS)0xC00000FF; /* STATUS_BAD_FUNCTION_TABLE */
    const BYTE *ui = (const BYTE *)(base + fe_copy.UnwindData);
    BYTE vb = 0;
    if (!unwind2_probe_read(ui, &vb, &pst)) return pst;
    BYTE ver = vb & 7u;
    if (ver != 1 && ver != 2) return (NTSTATUS)0xC00000FF; /* STATUS_BAD_FUNCTION_TABLE */
    void *hdata = nullptr;
    DWORD64 frame = 0;
    bool mf = false, ok = false;
    ctx_ptrs local_ptrs;
    if (ctx_ptr) copy_qwords_ms(&local_ptrs, ctx_ptr, sizeof local_ptrs);
    CONTEXT trial;
    copy_qwords_ms(&trial, ctx, sizeof trial);
    PEXCEPTION_ROUTINE h = virtual_unwind(type, base, pc, fe, &trial, &hdata, &frame, ctx_ptr ? &local_ptrs : nullptr, &mf, &ok);
    if (!ok) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    if (have_limits && (frame < lim_lo || frame > lim_hi || trial.Rsp < lim_lo || trial.Rsp > lim_hi))
        return (NTSTATUS)0xC0000028; /* STATUS_BAD_STACK */
    copy_qwords_ms(ctx, &trial, sizeof trial);
    if (ctx_ptr) copy_qwords_ms(ctx_ptr, &local_ptrs, sizeof local_ptrs);
    *frame_ret = frame;
    if (mach_frame && !unwind2_probe_write(mach_frame, (BOOLEAN)(mf ? TRUE : FALSE), &pst)) return pst;
    if (h && data && !unwind2_probe_write(data, hdata, &pst)) return pst;
    if (handler_ret && !unwind2_probe_write(handler_ret, h, &pst)) return pst;
    return 0;
}

TT_EXPORTS("kernel32", seh,
    { "RtlCaptureContext", (void *)tt_RtlCaptureContext }, { "RtlRestoreContext", (void *)tt_RtlRestoreContext },
    { "RaiseException", (void *)tt_RaiseException }, { "RtlRaiseException", (void *)tt_RtlRaiseException },
    { "RtlUnwindEx", (void *)tt_RtlUnwindEx }, { "RtlUnwind", (void *)tt_RtlUnwind },
    TT_X(RtlLookupFunctionEntry), TT_X(RtlVirtualUnwind), TT_X(RtlAddFunctionTable), TT_X(RtlInstallFunctionTableCallback),
    TT_X(RtlDeleteFunctionTable), TT_X(RtlAddGrowableFunctionTable), TT_X(RtlGrowFunctionTable), TT_X(RtlDeleteGrowableFunctionTable),
    TT_X(AddVectoredExceptionHandler), TT_X(RemoveVectoredExceptionHandler), TT_X(AddVectoredContinueHandler),
    TT_X(RemoveVectoredContinueHandler), TT_X(SetUnhandledExceptionFilter), TT_X(UnhandledExceptionFilter),
    { "RtlAddVectoredExceptionHandler", (void *)tt_AddVectoredExceptionHandler },
    { "RtlRemoveVectoredExceptionHandler", (void *)tt_RemoveVectoredExceptionHandler },
    TT_X(RtlExitUserThread), TT_X(RaiseFailFastException), TT_X(__C_specific_handler),
    { "__chkstk", (void *)tt___chkstk })
TT_EXPORTS("ntdll", seh_nt, TT_X(NtContinue), { "ZwContinue", (void *)tt_NtContinue },
           TT_X(NtContinueEx), { "ZwContinueEx", (void *)tt_NtContinueEx },
           TT_X(NtRaiseException), { "ZwRaiseException", (void *)tt_NtRaiseException },
           { "KiUserExceptionDispatcher", (void *)tt_KiUserExceptionDispatcher },
           TT_X(KiRaiseUserExceptionDispatcher), TT_X(KiUserCallbackDispatcher),
           TT_X(RtlRaiseStatus), TT_X(RtlVirtualUnwind2),
           { "__chkstk", (void *)tt___chkstk },
           TT_X(RtlLookupFunctionTable), TT_X(RtlSetUnhandledExceptionFilter),
           { "RtlWalkFrameChain", (void *)tt_RtlWalkFrameChain },
           { "RtlGetCallersAddress", (void *)tt_RtlGetCallersAddress },
           { "RtlAddVectoredContinueHandler", (void *)tt_AddVectoredContinueHandler },
           { "RtlRemoveVectoredContinueHandler", (void *)tt_RemoveVectoredContinueHandler })
void tt_exc_log_flush(void) { tt_exc_flush(); }
TT_EXPORTS("kernel32", seh_test, TT_X(TitaniaSehGuardTest))

TT_EXPORTS("msvcrt", seh_crt,
    { "__C_specific_handler", (void *)crt___C_specific_handler }, { "_setjmp", (void *)tt__setjmp }, { "_setjmpex", (void *)tt__setjmp },
    { "setjmp", (void *)tt__setjmp }, { "longjmp", (void *)tt_longjmp }, TT_X(__fastfail),
    /* UCRT x64: same contract as _setjmp(buf, frame) */
    { "__intrinsic_setjmp", (void *)tt__setjmp }, { "__intrinsic_setjmpex", (void *)tt__setjmp })
#endif
