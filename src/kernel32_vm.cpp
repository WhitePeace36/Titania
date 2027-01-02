/* kernel32_vm.cpp: virtual memory: the region table, VirtualAlloc/Free/Protect/Query, NtAllocateVirtualMemory & co, the address space layout (split from kernel32.cpp) */
#include "kernel32_internal.h"
#include "util/nested_suspend.h"
#include "frame_trace.h"
extern "C" { extern __attribute__((visibility("hidden"))) uint8_t tt_syscall_record; }   /* tt_debug || tt_trace_syscalls (syscall.cpp) */
#include "seh_diag.h"
#include "util/handle_rights.h"
#include "util/pe_view.h"
#include "util/endian.h"
#include "util/random.h"
#include "util/rwlock.h"
#include "util/eos_mprotect.h"
#include "util/share_map.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/x64_thunk.h"
#include "util/vm_known.h"
#include "util/keep_errno.h"
#include "module_lookup.h"
#include "stack_room.h"
#include "proc_page.h"
#include <linux/futex.h>
#include <algorithm>
#include <limits.h>
#include <memory>
#include <new>
#include <link.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <linux/membarrier.h>
#include <linux/perf_event.h>
#include "util/page_writes.h"
#include "util/guest_copy.h"
#include "util/mem_block.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/plain_lock.h"
#include "util/io_threads.h"
#include "util/nosuspend.h"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

/* ------------------------------------------------------------------ virtual memory */

typedef struct { uint8_t *base, *alloc_base; size_t size; DWORD prot, type, alloc_prot, state; uint16_t flags; uint64_t awe_gen; } region;
static constexpr uint16_t REG_F_WRITE_WATCH = 0x100u;
static constexpr uint16_t REG_F_SECURED = 0x200u;   /* a DIB section's bits */
static constexpr uint16_t REG_F_STACK_ROOM = 0x400u;   /* below a thread's stack (tt_vm_stack_alloc) */
static constexpr uint16_t REG_F_COW_OPEN = 0x800u;   /* copy-on-write pages that are writable already: the kernel knows which were written (cow_ahead_locked) */
static constexpr uint16_t REG_F_HUGE_HINT = 0x1000u; /* VMA had MADV_NOHUGEPAGE/MADV_HUGEPAGE applied: release via mmap(MAP_FIXED) to reset flags */
static constexpr uint16_t REG_F_RVIEW = 0x2000u;     /* region belongs to a SEC_RESERVE view in rviews[] */
static constexpr size_t HUGE_SIZE = 2u << 20, HUGE_MIN = 1u << 20;
static int pagemap_fd = -1;   /* atomic: -1 not open yet, -2 no PAGEMAP_SCAN (Linux < 6.7) */
static int pagemap_open(void);
static int hguard_find(uintptr_t a);
/* Windows refuses to take read or write access from the bits of a live DIB section, or to free them (sweep137_win26100,
 * q1440.protect.dib.*, q1440.unmap.dib.*) */
static bool secured_refuses(uint16_t flags, DWORD prot) { return (flags & REG_F_SECURED) && ((prot & 0x100) || !(prot & 0xCC)); }
static uint64_t g_awe_region_gen = 1;
extern "C" volatile int tt_process_exiting;   /* process_thread.cpp */
extern __thread bool tt_unwind_ending;        /* process.cpp */
bool tt_vm_away_drain_sync(void);
void tt_vm_away_shutdown(void);
/* O(log N) AVL tree of non-overlapping VM regions backed by async-signal-safe mmap slabs.
 * Nodes live at stable addresses until freed onto region_free_head, so erasing a node never
 * invalidates pointers to other live nodes (including its in-order successor during iteration). */
struct region_node {
    region r;
    region_node *left, *right, *parent;
    int height;
};
static region_node *region_root;
static region_node *region_free_head;
static int region_free_count;
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static uint32_t mem_lock = 0;   /* Waiter-count futex lock (util/count_lock.h): bit 0 held, bits 1..31 waiters (+2 each) */
static __thread bool mem_lock_held;   /* whether this thread holds mem_lock (fault handlers must not re-enter mem_lock) */
/* seqlock over everything mem_lock guards (the region tree, hguard, hnoacc): odd while mem_lock is held, and every
 * change is made under it. vm_read lets the fault handlers and VirtualQuery read without the lock (audit: every
 * fault on every thread waited for VirtualAlloc & co. inside the signal handler once a program used PAGE_GUARD). */
static unsigned vm_seq;
static uint32_t vm_offlock_want;   /* atomic: bumped when vm_read() or mem_lock_slow_ms() observes contention */
uint64_t vm_region_gen = 2;   /* even while unlocked, odd while dirty under mem_lock; invalidates per-thread region caches */
static uint64_t vm_static_gen = 2;   /* even while unlocked, odd while a static region (MEM_IMAGE/MEM_MAPPED/exec) mutates */
static bool vm_gen_dirty;            /* (mem_lock) region tree mutated during current hold -> vm_region_gen is odd */
static bool vm_static_dirty;         /* (mem_lock) static region mutated during current hold -> vm_static_gen is odd */
static inline bool region_is_static(DWORD type, DWORD prot)
{
    return type != MEM_PRIVATE || (prot & 0xF0u) != 0;
}
static WINAPI inline void vm_mark_dirty(bool is_static = false)
{
    if (!vm_gen_dirty) {
        vm_gen_dirty = true;
        __atomic_store_n(&vm_region_gen, vm_region_gen + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
    }
    if (is_static && !vm_static_dirty) {
        vm_static_dirty = true;
        __atomic_store_n(&vm_static_gen, vm_static_gen + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
    }
}
static __thread tt_thread *mem_stack_defer_t;     /* deferred stack growth while mem_lock_held */
static __thread uintptr_t mem_stack_defer_page;
static __thread uintptr_t mem_stack_defer_sp;
static __thread uintptr_t mem_stack_own[8];       /* committed pages of its stack that it took from itself (tt_vm_stack_host); then mem_stack_defer_page is at least 1 */
static uint8_t mem_warn_kind;            /* (mem_lock) deferred vm warning emitted after unlock */
static uintptr_t mem_warn_lo, mem_warn_hi;
extern WINAPI void tt_count_lock_acquire_slow(uint32_t *l, int max_spin);   /* sync.cpp */
extern __thread int tt_in_fault_handler;   /* seh.cpp / seh32.cpp */
#ifdef __x86_64__
static int vm_eos_proc_cached = -1;
static inline void *vm_internal_mmap(void *a, size_t n, int p, int f, int fd, off_t o, bool in_fault = false)
{
    int v = __atomic_load_n(&vm_eos_proc_cached, __ATOMIC_RELAXED);
    if (__builtin_expect(v < 0, 0) && !in_fault && !tt_in_fault_handler) {
        extern bool tt_anticheat_eos_process(void);
        v = tt_anticheat_eos_process() ? 1 : 0;
        __atomic_store_n(&vm_eos_proc_cached, v, __ATOMIC_RELAXED);
    }
    if (v > 0) return (void *)syscall(SYS_mmap, a, n, p, f, fd, o);
    return mmap(a, n, p, f, fd, o);
}
#else
static inline void *vm_internal_mmap(void *a, size_t n, int p, int f, int fd, off_t o, bool = false)
{
    return mmap(a, n, p, f, fd, o);
}
#endif
static WINAPI __attribute__((noinline, cold)) void mem_lock_slow_ms(void)
{
    int se = errno;
    __atomic_store_n(&vm_offlock_want, 32u, __ATOMIC_RELAXED);
    if (__builtin_expect(tt_in_fault_handler != 0, 0)) {
        /* Async-signal-safe waiter-count acquire inside SIGSEGV/SIGBUS (SIG_SUSPEND already masked):
         * avoids getenv(), tt_kuser_wait/update_lock, frame_trace, and tt_count_lock_wait clobber. */
        uint32_t v = __atomic_add_fetch(&mem_lock, 2u, __ATOMIC_RELAXED);
        for (;;) {
            if (!(v & 1u)) {
                if (__atomic_compare_exchange_n(&mem_lock, &v, (v - 2u) | 1u, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                    break;
                continue;
            }
            syscall(SYS_futex, &mem_lock, FUTEX_WAIT_PRIVATE, v, NULL, NULL, 0);
            v = __atomic_load_n(&mem_lock, __ATOMIC_RELAXED);
        }
    } else {
        tt_count_lock_acquire_slow(&mem_lock, 64);
    }
    errno = se;
}
#if defined(__x86_64__)
extern "C" {
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
}
static WINAPI __attribute__((noinline, cold)) void mem_lock_wake_trace_ms(void)
{
    int se = errno;
    tt_wake_syscall(SYS_futex, &mem_lock, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    errno = se;
}
#endif
static WINAPI TT_NOSP __attribute__((noinline, cold)) void mem_lock_wake_ms(void)
{
#if defined(__x86_64__)
    if (__builtin_expect(tt_frame_trace != 0 && !tt_in_fault_handler, 0)) { mem_lock_wake_trace_ms(); return; }
    tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)&mem_lock, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
#else
    int se = errno;
    if (__builtin_expect(tt_in_fault_handler != 0, 0))
        syscall(SYS_futex, &mem_lock, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    else
        tt_wake_syscall(SYS_futex, &mem_lock, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    errno = se;
#endif
}
static WINAPI __attribute__((noinline, cold)) void mem_nosuspend_slow_ms(void) { tt_nosuspend_leave_slow(); }
static void __attribute__((noinline, cold)) mem_stack_defer_reconcile_locked(void);
static void __attribute__((noinline, cold)) mem_stack_defer_reconcile_post(void);
static WINAPI __attribute__((noinline, cold)) void mem_stack_defer_reconcile_locked_ms(void) { mem_stack_defer_reconcile_locked(); }
static WINAPI __attribute__((noinline, cold)) void mem_stack_defer_reconcile_post_ms(void) { mem_stack_defer_reconcile_post(); }
static WINAPI inline void mem_nosuspend_leave_ms(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0))
            mem_nosuspend_slow_ms();
    }
}
static WINAPI inline void mem_lock_enter(void)
{
    tt_nosuspend_enter();
    uint32_t z = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&mem_lock, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        mem_lock_slow_ms();
    mem_lock_held = true;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&vm_seq, vm_seq + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
}
static uint64_t *vm_gen_page;   /* atomic; bumped on every address-space change once a peer asks (tt_vm_gen_fd) */
static int vm_gen_memfd = -1;
static inline void vm_changed(void)
{
    if (uint64_t *g = __atomic_load_n(&vm_gen_page, __ATOMIC_ACQUIRE); __builtin_expect(g != nullptr, 0))
        __atomic_add_fetch(g, 1, __ATOMIC_RELEASE);
}
static WINAPI inline void mem_lock_release(bool dirty = true)
{
    if (dirty || vm_gen_dirty) vm_changed();
    if (vm_gen_dirty) {
        vm_gen_dirty = false;
        __atomic_store_n(&vm_region_gen, vm_region_gen + 1, __ATOMIC_RELEASE);
    } else if (dirty) {
        __atomic_store_n(&vm_region_gen, vm_region_gen + 2, __ATOMIC_RELEASE);
    }
    if (vm_static_dirty) {
        vm_static_dirty = false;
        __atomic_store_n(&vm_static_gen, vm_static_gen + 1, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&vm_seq, vm_seq + 1, __ATOMIC_RELEASE);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_sub_fetch(&mem_lock, 1u, __ATOMIC_RELEASE) != 0, 0))
        mem_lock_wake_ms();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    mem_lock_held = false;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(mem_stack_defer_page != 0, 0))
        mem_stack_defer_reconcile_post_ms();
    mem_nosuspend_leave_ms();
}
void tt_vm_gen_bump(void) { vm_changed(); }
static WINAPI __attribute__((noinline, cold)) void mem_lock_leave_warn(void)
{
    uint8_t kind = mem_warn_kind;
    uintptr_t lo = mem_warn_lo, hi = mem_warn_hi;
    mem_warn_kind = 0;
    mem_lock_release(true);
    if (kind == 1) tt_log("vm: %#lx-%#lx freed twice\n", (unsigned long)lo, (unsigned long)hi);
    else if (kind == 2) tt_log("vm: %#lx-%#lx could not be reserved again: the range stays unused\n", (unsigned long)lo, (unsigned long)hi);
}
static WINAPI inline void mem_lock_leave(bool dirty = true)
{
    if (__builtin_expect(mem_stack_defer_page != 0, 0)) {
        mem_stack_defer_reconcile_locked_ms();
        dirty = true;
    }
    if (__builtin_expect(mem_warn_kind != 0, 0)) mem_lock_leave_warn();
    else mem_lock_release(dirty);
}
/* In a long loop: whoever waits for mem_lock gets it now without busy-spinning 100 us on clock_gettime.
 * Brief calibrated pause + sched_yield; mem_lock_enter's tt_count_lock_acquire_slow already yields <=100 us via futex. */
static void mem_lock_give_turn(void)
{
    const bool waited = __atomic_load_n(&mem_lock, __ATOMIC_RELAXED) > 1;
    const unsigned left = vm_seq + 1;
    mem_lock_leave();
    if (waited) {
        int b = tt_wait_spin_budget();
        int spin = b <= 0 ? 0 : (b < 32 ? b : 32);
        for (int i = 0; i < spin && __atomic_load_n(&vm_seq, __ATOMIC_RELAXED) == left; i++)
            __builtin_ia32_pause();
        if (__atomic_load_n(&vm_seq, __ATOMIC_RELAXED) == left)
            sched_yield();
    }
    mem_lock_enter();
}
/* Runs the read-only f over the tables mem_lock guards without taking it (async-signal-safe). A read that races a
 * change may see stale nodes, but nodes live in slabs that are never unmapped (and the walks are bounded), and the
 * result is thrown away. false: the tables were being changed throughout (or f gave up): take mem_lock. */
template <class F> static bool vm_read(F &&f)
{
    for (int i = 0; i < 4; i++) {
        unsigned s0 = __atomic_load_n(&vm_seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) {
            __atomic_store_n(&vm_offlock_want, 32u, __ATOMIC_RELAXED);
            for (int spin = 0; spin < 64 && (s0 & 1); spin++) {
                __builtin_ia32_pause();
                s0 = __atomic_load_n(&vm_seq, __ATOMIC_ACQUIRE);
            }
            if (s0 & 1) return false;
        }
        bool ok = f();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&vm_seq, __ATOMIC_RELAXED) == s0) return ok;
        __atomic_store_n(&vm_offlock_want, 32u, __ATOMIC_RELAXED);
    }
    return false;
}
/* In-flight off-lock VM syscall ranges (LPF-2): prevents concurrent mutators and fault handlers from racing
 * with an unlocked mprotect/mmap(MAP_FIXED)/mincore while letting vm_read observers proceed unstarved. */
struct vm_busy_range { uintptr_t lo, hi; };
static constexpr int VM_BUSY_MAX = 64;
static vm_busy_range vm_busy[VM_BUSY_MAX];
static int nvm_busy;              /* guarded by mem_lock; read atomically by fault fast gate */
static uint32_t vm_busy_seq;      /* futex word bumped when any busy range completes */
static int vm_busy_waiters;       /* guarded by mem_lock; gates FUTEX_WAKE_PRIVATE */
static WINAPI bool vm_busy_overlaps_locked(uintptr_t lo, uintptr_t hi)
{
    int n = __atomic_load_n(&nvm_busy, __ATOMIC_RELAXED);
    if (__builtin_expect(n == 0, 1)) return false;
    if (n > VM_BUSY_MAX) n = VM_BUSY_MAX;
    for (int i = 0; i < n; i++) {
        uintptr_t blo = __atomic_load_n(&vm_busy[i].lo, __ATOMIC_RELAXED);
        uintptr_t bhi = __atomic_load_n(&vm_busy[i].hi, __ATOMIC_RELAXED);
        if (blo < hi && bhi > lo) return true;
    }
    return false;
}
/* Wait until no in-flight VM syscall overlaps [lo, hi). Returns true if mem_lock was dropped (caller must re-lookup). */
static bool vm_busy_wait_locked(uintptr_t lo, uintptr_t hi)
{
    if (__builtin_expect(__atomic_load_n(&nvm_busy, __ATOMIC_RELAXED) == 0, 1)) return false;
    bool waited = false;
    while (vm_busy_overlaps_locked(lo, hi)) {
        waited = true;
        if (!tt_in_fault_handler && __builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            mem_lock_leave(false);
            mem_lock_enter();
            continue;
        }
        uint32_t s = __atomic_load_n(&vm_busy_seq, __ATOMIC_RELAXED);
        vm_busy_waiters++;
        tt_nosuspend_enter();
        mem_lock_leave(false);
        if (!tt_in_fault_handler) {
            tt_nosuspend_enter();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (!(__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due())) {
                tt_promote_nested_suspend();
                syscall(SYS_futex, &vm_busy_seq, FUTEX_WAIT_PRIVATE, s, NULL, NULL, 0);
            }
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
            tt_nosuspend_leave();
        } else {
            syscall(SYS_futex, &vm_busy_seq, FUTEX_WAIT_PRIVATE, s, NULL, NULL, 0);
        }
        mem_lock_enter();
        tt_nosuspend_leave();
        vm_busy_waiters--;
    }
    return waited;
}
/* 64 KiB: single/small-page mprotect/mmap is <1 us; only drop mem_lock + vm_busy when contended or > 64 KiB. */
static constexpr size_t VM_OFFLOCK_MIN = 64u << 10;
static WINAPI inline bool vm_should_offlock_locked(size_t len)
{
    if (len > VM_OFFLOCK_MIN) return true;
    if (__builtin_expect(__atomic_load_n(&mem_lock, __ATOMIC_RELAXED) > 1u, 0)) {
        __atomic_store_n(&vm_offlock_want, 32u, __ATOMIC_RELAXED);
        return true;
    }
    uint32_t w = __atomic_load_n(&vm_offlock_want, __ATOMIC_RELAXED);
    if (__builtin_expect(w != 0, 0)) {
        __atomic_store_n(&vm_offlock_want, w - 1u, __ATOMIC_RELAXED);
        return true;
    }
    return false;
}
/* True if [lo, hi) overlaps the calling thread's active stack frame window: never drop mem_lock with a vm_busy pin
 * over our own stack, or a fault on our frame self-deadlocks in tt_vm_fault -> vm_busy_wait_locked. */
static inline bool vm_range_on_cur_stack(uintptr_t lo, uintptr_t hi)
{
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t slo = sp > 0x4000u ? (sp - 0x4000u) : 0;
    uintptr_t shi = sp < ~(uintptr_t)0 - 0x4000u ? (sp + 0x4000u) : ~(uintptr_t)0;
    return lo < shi && hi > slo;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) void vm_busy_wake_ms(void)
{
#if defined(__x86_64__)
    tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)&vm_busy_seq, FUTEX_WAKE_PRIVATE, INT_MAX, 0, 0, 0);
#else
    int se = errno;
    syscall(SYS_futex, &vm_busy_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
    errno = se;
#endif
}
static WINAPI bool vm_busy_add_locked(uintptr_t lo, uintptr_t hi)
{
    if (__builtin_expect(vm_range_on_cur_stack(lo, hi), 0)) return false;
    int n = nvm_busy;
    if (n >= VM_BUSY_MAX) return false;
    __atomic_store_n(&vm_busy[n].lo, lo, __ATOMIC_RELAXED);
    __atomic_store_n(&vm_busy[n].hi, hi, __ATOMIC_RELAXED);
    __atomic_store_n(&nvm_busy, n + 1, __ATOMIC_RELEASE);
    return true;
}
static WINAPI void vm_busy_remove_locked(uintptr_t lo, uintptr_t hi)
{
    int n = nvm_busy;
    for (int i = n - 1; i >= 0; i--) {
        if (vm_busy[i].lo == lo && vm_busy[i].hi == hi) {
            int last = n - 1;
            if (i != last) {
                __atomic_store_n(&vm_busy[i].lo, vm_busy[last].lo, __ATOMIC_RELAXED);
                __atomic_store_n(&vm_busy[i].hi, vm_busy[last].hi, __ATOMIC_RELAXED);
            }
            __atomic_store_n(&nvm_busy, last, __ATOMIC_RELEASE);
            __atomic_add_fetch(&vm_busy_seq, 1, __ATOMIC_RELEASE);
            if (__builtin_expect(vm_busy_waiters > 0, 0))
                vm_busy_wake_ms();
            return;
        }
    }
}
static int vm_guards;         /* atomic, stays set: PAGE_GUARD was used, the fault handlers ask tt_vm_fault */
struct vm_change { vm_change() = default; vm_change(const vm_change &) = delete; ~vm_change() { vm_changed(); } };
/* a thread, a heap and a write watch take some each; what is not used costs no memory (own_small_pages).
 * Inline BSS backing holds the initial HIDDEN_INIT slots (matching test_vm_places smaps size); past that,
 * hidden_grow_locked() allocates a larger hidden mmap slab dynamically (no artificial ceiling).
 * Each slab carries its own immutable capacity inside hidden_view so lock-free hidden_read() readers can
 * never observe a mismatched (ptr, cap) pair across slab growth. */
static constexpr int HIDDEN_INIT = TT_64 ? 131072 : 65536;
/* Sorted, merged non-overlapping hidden spans published under hidden_seq (matching elf_spans) for
 * O(log N) binary-search readers; raw exact entries stay sorted under leaf mutex hidden_lock so
 * overlapping hide/unhide pairs never lose sibling spans. */
struct hidden_span { uintptr_t lo, hi; };
struct hidden_view { int cap; hidden_span *spans; };
alignas(4096) static hidden_span hidden_mem[3][HIDDEN_INIT];
static hidden_view hidden_init_view = { HIDDEN_INIT, hidden_mem[1] };
static hidden_span *hidden_raw = hidden_mem[0];
static hidden_span *hidden_spans = hidden_mem[1];
static hidden_span *hidden_tmp = hidden_mem[2];
static hidden_view *hidden_cur_view = &hidden_init_view;
static int hidden_cap = HIDDEN_INIT;
/* The runtime's own variables are 40 MB of tables of which a program uses 1.5 MB, a few KB here and there: small pages. (Bug: with huge
 * pages always on each start filled 16 MB and more of them.) Before the first constructor, which would already get a huge one */
extern "C" char __bss_start[], _end[];
static void own_small_pages(void)
{
    const uintptr_t at = (uintptr_t)__bss_start & ~(uintptr_t)4095;
    madvise((void *)at, (uintptr_t)_end - at, MADV_NOHUGEPAGE);
    madvise(hidden_mem, sizeof hidden_mem, MADV_DONTDUMP);   /* a mapping of its own: /proc/self/smaps says what the list takes (test_vm_places) */
}
__attribute__((section(".preinit_array"), used)) static void (*const own_small_pages_first)(void) = own_small_pages;
static int hidden_nraw;
static int hidden_nspans;
static unsigned hidden_seq;   /* seqlock over hidden_cur_view/hidden_nspans (odd while publishing) */
static pthread_mutex_t hidden_lock = PTHREAD_MUTEX_INITIALIZER;
static inline void hidden_lock_enter(void) { tt_nosuspend_enter(); pthread_mutex_lock(&hidden_lock); }
static inline void hidden_lock_leave(void) { pthread_mutex_unlock(&hidden_lock); tt_nosuspend_leave(); }
uintptr_t tt_vm_hid_below2g = 0x7FFE0000u;
uintptr_t tt_vm_hid_above2g = ~(uintptr_t)0;
struct region_slab_hdr {
    region_slab_hdr *next;
    uintptr_t lo, hi;
};
static region_slab_hdr *region_pending_hide;   /* atomic: fault-allocated pool/table slabs pending tt_vm_hide_range */
static int region_pool_eos = -1;               /* atomic: -1 unknown, 0 no, 1 EAC_LAUNCHERDIR set */

static inline void vm_hid_bounds_lower_atomic(uintptr_t lo, uintptr_t hi)
{
    uintptr_t cur = __atomic_load_n(&tt_vm_hid_below2g, __ATOMIC_RELAXED);
    while (lo < cur && !__atomic_compare_exchange_n(&tt_vm_hid_below2g, &cur, lo, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    if (hi > 0x7FFF0000u) {
        uintptr_t a = lo > 0x7FFF0000u ? lo : 0x7FFF0000u;
        uintptr_t ca = __atomic_load_n(&tt_vm_hid_above2g, __ATOMIC_RELAXED);
        while (a < ca && !__atomic_compare_exchange_n(&tt_vm_hid_above2g, &ca, a, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    }
}
static inline void region_pending_hide_push_locked(region_slab_hdr *hdr, uintptr_t lo, uintptr_t hi)
{
    /* Publish slab onto region_pending_hide BEFORE lowering fast-path bounds so tt_vm_hidden_overlaps never misses it. */
    hdr->lo = lo;
    hdr->hi = hi;
    region_slab_hdr *old = __atomic_load_n(&region_pending_hide, __ATOMIC_RELAXED);
    __atomic_store_n(&hdr->next, old, __ATOMIC_RELAXED);
    __atomic_store_n(&region_pending_hide, hdr, __ATOMIC_RELEASE);
    vm_hid_bounds_lower_atomic(lo, hi);
}
static bool hidden_grow_locked(void)
{
    if (hidden_cap > INT_MAX / 2) return false;
    int ncap = hidden_cap * 2;
    size_t arr_bytes = 0, slab_bytes = 0;
    if (!tt::checked_mul((size_t)ncap, 3u * sizeof(hidden_span), &arr_bytes) ||
        !tt::checked_add(arr_bytes, (size_t)4096u, &slab_bytes)) return false;
    slab_bytes = (slab_bytes + 4095u) & ~(size_t)4095u;
    if (!slab_bytes) return false;
    void *p = vm_internal_mmap(NULL, slab_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    madvise(p, slab_bytes, MADV_NOHUGEPAGE);
    madvise(p, slab_bytes, MADV_DONTDUMP);
    hidden_view *nview = (hidden_view *)p;
    hidden_span *nraw = (hidden_span *)((uint8_t *)p + 4096u);
    hidden_span *nspans = nraw + ncap;
    hidden_span *ntmp = nspans + ncap;
    nview->cap = ncap;
    nview->spans = nspans;
    memcpy(nraw, hidden_raw, (size_t)hidden_nraw * sizeof(hidden_span));
    memcpy(nspans, hidden_spans, (size_t)hidden_nspans * sizeof(hidden_span));
    /* Publish new immutable view under seqlock; keep old mmap mapped (exponential growth only) so
     * lock-free hidden_read() readers can never fault on an unmapped old pointer mid-seqlock. */
    unsigned q = __atomic_load_n(&hidden_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&hidden_seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    hidden_raw = nraw;
    hidden_spans = nspans;
    hidden_tmp = ntmp;
    hidden_cap = ncap;
    __atomic_store_n(&hidden_cur_view, nview, __ATOMIC_RELEASE);
    __atomic_store_n(&hidden_seq, q + 2, __ATOMIC_RELEASE);
    /* Self-hide the new backing slab right into hidden_raw (we just doubled capacity, so room is guaranteed). */
    uintptr_t slo = (uintptr_t)p, shi = slo + slab_bytes;
    int l = 0, r = hidden_nraw;
    while (l < r) {
        int mid = (l + r) / 2;
        if (hidden_raw[mid].lo < slo || (hidden_raw[mid].lo == slo && hidden_raw[mid].hi < shi)) l = mid + 1;
        else r = mid;
    }
    if (l < hidden_nraw) memmove(&hidden_raw[l + 1], &hidden_raw[l], (size_t)(hidden_nraw - l) * sizeof(hidden_span));
    hidden_raw[l] = { slo, shi };
    hidden_nraw++;
    vm_hid_bounds_lower_atomic(slo, shi);
    return true;
}
template <class F> static bool hidden_read(F &&f)
{
    for (int i = 0; i < 4; i++) {
        unsigned s0 = __atomic_load_n(&hidden_seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) continue;
        f();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&hidden_seq, __ATOMIC_RELAXED) == s0) return true;
    }
    return false;
}
static void hidden_publish_locked(void)
{
    hidden_span *const tmp = hidden_tmp;
    int m = 0;
    for (int i = 0; i < hidden_nraw; i++) {
        if (m && hidden_raw[i].lo <= tmp[m - 1].hi) {
            if (hidden_raw[i].hi > tmp[m - 1].hi) tmp[m - 1].hi = hidden_raw[i].hi;
        } else {
            tmp[m++] = hidden_raw[i];
        }
    }
    unsigned q = __atomic_load_n(&hidden_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&hidden_seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (int i = 0; i < m; i++) {
        __atomic_store_n(&hidden_spans[i].lo, tmp[i].lo, __ATOMIC_RELAXED);
        __atomic_store_n(&hidden_spans[i].hi, tmp[i].hi, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&hidden_nspans, m, __ATOMIC_RELAXED);
    __atomic_store_n(&hidden_seq, q + 2, __ATOMIC_RELEASE);
}
/* The same for one entry that touches no other one (add: now in hidden_raw at l; else: just taken out there), as a thread's are:
 * only its place changes. (Bug, HDR-3: the whole table was put together again for each thread that starts, 42 instructions for each
 * one alive.) false: it touches another one */
static bool hidden_publish_one_locked(int l, hidden_span e, bool add)
{
    const int next = add ? l + 1 : l;
    if ((l > 0 && hidden_raw[l - 1].lo == e.lo) || (next < hidden_nraw && hidden_raw[next].lo <= e.hi)) return false;
    int p = 0, r = hidden_nspans;
    while (p < r) {
        const int mid = (p + r) / 2;
        if (hidden_spans[mid].lo < e.lo) p = mid + 1;
        else r = mid;
    }
    if (p > 0 && hidden_spans[p - 1].hi >= e.lo) return false;
    hidden_span *at = &hidden_spans[p];
    const size_t left = (size_t)(hidden_nspans - p - !add) * sizeof *at;
    unsigned q = __atomic_load_n(&hidden_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&hidden_seq, q + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    memmove(at + add, at + !add, left);
    if (add) *at = e;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&hidden_nspans, hidden_nspans + (add ? 1 : -1), __ATOMIC_RELAXED);
    __atomic_store_n(&hidden_seq, q + 2, __ATOMIC_RELEASE);
    return true;
}
static void vm_hide_range_impl(const void *base, size_t size, bool accessible)
{
    if (!base || !size) return;
    uintptr_t lo = (uintptr_t)base & ~(uintptr_t)0xFFF;
    uintptr_t hi = ((uintptr_t)base + size + 0xFFF) & ~(uintptr_t)0xFFF;
    if (hi <= lo) return;
    hidden_lock_enter();
    if (accessible) vm_hid_bounds_lower_atomic(lo, hi);
    bool grew = false;
    if (hidden_nraw >= hidden_cap) grew = hidden_grow_locked();
    if (hidden_nraw < hidden_cap) {
        int l = 0, r = hidden_nraw;
        while (l < r) {
            int mid = (l + r) / 2;
            if (hidden_raw[mid].lo < lo || (hidden_raw[mid].lo == lo && hidden_raw[mid].hi < hi)) l = mid + 1;
            else r = mid;
        }
        if (l < hidden_nraw) memmove(&hidden_raw[l + 1], &hidden_raw[l], (size_t)(hidden_nraw - l) * sizeof(hidden_span));
        hidden_raw[l] = { lo, hi };
        hidden_nraw++;
        if (grew || !hidden_publish_one_locked(l, { lo, hi }, true)) hidden_publish_locked();
    }
    hidden_lock_leave();
    vm_changed();
}
void tt_vm_hide_range(const void *base, size_t size) { vm_hide_range_impl(base, size, true); }
void tt_vm_unhide_range(const void *base, size_t size)
{
    if (!base || !size) return;
    uintptr_t lo = (uintptr_t)base & ~(uintptr_t)0xFFF;
    uintptr_t hi = ((uintptr_t)base + size + 0xFFF) & ~(uintptr_t)0xFFF;
    if (hi <= lo) return;
    hidden_lock_enter();
    int l = 0, r = hidden_nraw;
    while (l < r) {
        int mid = (l + r) / 2;
        if (hidden_raw[mid].lo < lo || (hidden_raw[mid].lo == lo && hidden_raw[mid].hi < hi)) l = mid + 1;
        else r = mid;
    }
    if (l < hidden_nraw && hidden_raw[l].lo == lo && hidden_raw[l].hi == hi) {
        if (l + 1 < hidden_nraw) memmove(&hidden_raw[l], &hidden_raw[l + 1], (size_t)(hidden_nraw - l - 1) * sizeof(hidden_span));
        hidden_nraw--;
        if (!hidden_publish_one_locked(l, { lo, hi }, false)) hidden_publish_locked();
    }
    hidden_lock_leave();
    vm_changed();
}
static bool hidden_range_at(uintptr_t a, uintptr_t *hi_out)
{
    const region_slab_hdr *pend = __atomic_load_n(&region_pending_hide, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) <= 0 && !pend) return false;
    bool hit = false;
    uintptr_t hhi = 0;
    auto probe = [&]() {
        hit = false;
        const hidden_view *v = __atomic_load_n(&hidden_cur_view, __ATOMIC_ACQUIRE);
        int n = __atomic_load_n(&hidden_nspans, __ATOMIC_RELAXED);
        if (n <= 0 || !v) return;
        const hidden_span *hs = v->spans;
        if (n > v->cap) n = v->cap;
        if (a < __atomic_load_n(&hs[0].lo, __ATOMIC_RELAXED) ||
            a >= __atomic_load_n(&hs[n - 1].hi, __ATOMIC_RELAXED))
            return;
        int lo = 0, hi = n;
        while (lo < hi) {
            int m = (lo + hi) / 2;
            if (__atomic_load_n(&hs[m].hi, __ATOMIC_RELAXED) <= a) lo = m + 1;
            else hi = m;
        }
        if (lo < n) {
            uintptr_t slo = __atomic_load_n(&hs[lo].lo, __ATOMIC_RELAXED);
            uintptr_t shi = __atomic_load_n(&hs[lo].hi, __ATOMIC_RELAXED);
            if (a >= slo && a < shi) { hit = true; hhi = shi; }
        }
    };
    if (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) > 0 && !hidden_read(probe)) {
        hidden_lock_enter();
        probe();
        hidden_lock_leave();
    }
    if (!hit && __builtin_expect(pend != nullptr, 0)) {
        for (const region_slab_hdr *c = pend; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
            if (a >= c->lo && a < c->hi) { hit = true; hhi = c->hi; break; }
        }
    }
    if (hit && hi_out) *hi_out = hhi;
    return hit;
}
bool tt_vm_hidden_first(uintptr_t qlo, uintptr_t qhi, uintptr_t *hit_lo_out)
{
    const region_slab_hdr *pend = __atomic_load_n(&region_pending_hide, __ATOMIC_ACQUIRE);
    if (qhi <= qlo || (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) <= 0 && !pend)) return false;
    bool hit = false;
    uintptr_t hlo = 0;
    auto probe = [&]() {
        hit = false;
        const hidden_view *v = __atomic_load_n(&hidden_cur_view, __ATOMIC_ACQUIRE);
        int n = __atomic_load_n(&hidden_nspans, __ATOMIC_RELAXED);
        if (n <= 0 || !v) return;
        const hidden_span *hs = v->spans;
        if (n > v->cap) n = v->cap;
        if (qhi <= __atomic_load_n(&hs[0].lo, __ATOMIC_RELAXED) ||
            qlo >= __atomic_load_n(&hs[n - 1].hi, __ATOMIC_RELAXED))
            return;
        int lo = 0, hi = n;
        while (lo < hi) {
            int m = (lo + hi) / 2;
            if (__atomic_load_n(&hs[m].hi, __ATOMIC_RELAXED) <= qlo) lo = m + 1;
            else hi = m;
        }
        if (lo < n) {
            uintptr_t slo = __atomic_load_n(&hs[lo].lo, __ATOMIC_RELAXED);
            if (slo < qhi) { hit = true; hlo = slo > qlo ? slo : qlo; }
        }
    };
    if (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) > 0 && !hidden_read(probe)) {
        hidden_lock_enter();
        probe();
        hidden_lock_leave();
    }
    if (__builtin_expect(pend != nullptr, 0)) {
        for (const region_slab_hdr *c = pend; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
            if (c->lo < qhi && c->hi > qlo) {
                uintptr_t lo = c->lo > qlo ? c->lo : qlo;
                if (!hit || lo < hlo) { hit = true; hlo = lo; }
            }
        }
    }
    if (hit && hit_lo_out) *hit_lo_out = hlo;
    return hit;
}
static bool hidden_range_overlaps(uintptr_t qlo, uintptr_t qhi) { return tt_vm_hidden_first(qlo, qhi, nullptr); }
bool tt_vm_hidden_overlaps(const void *p, size_t n)
{
    if (!n) return false;
    uintptr_t lo = (uintptr_t)p, hi = lo + n;
    if (hi <= lo) hi = ~(uintptr_t)0;
    if constexpr (TT_64) {
        if (__builtin_expect(lo >= 0x7FFF0000u && hi <= __atomic_load_n(&tt_vm_hid_above2g, __ATOMIC_ACQUIRE), 1))
            return false;
        if (__builtin_expect(hi <= __atomic_load_n(&tt_vm_hid_below2g, __ATOMIC_ACQUIRE), 1))
            return false;
    } else {
        if (__builtin_expect(hi <= __atomic_load_n(&tt_vm_hid_below2g, __ATOMIC_ACQUIRE), 1))
            return false;
        if (__builtin_expect(lo >= 0x7FFF0000u && hi <= __atomic_load_n(&tt_vm_hid_above2g, __ATOMIC_ACQUIRE), 1))
            return false;
    }
    return tt_vm_hidden_first(lo, hi, nullptr);
}
static void hidden_clip_vma(uintptr_t page, uintptr_t *lo, uintptr_t *hi)
{
    const region_slab_hdr *pend = __atomic_load_n(&region_pending_hide, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) <= 0 && !pend) return;
    uintptr_t out_lo = *lo, out_hi = *hi;
    auto probe = [&]() {
        out_lo = *lo; out_hi = *hi;
        const hidden_view *v = __atomic_load_n(&hidden_cur_view, __ATOMIC_ACQUIRE);
        int n = __atomic_load_n(&hidden_nspans, __ATOMIC_RELAXED);
        if (n <= 0 || !v) return;
        const hidden_span *hs = v->spans;
        if (n > v->cap) n = v->cap;
        if (out_hi <= __atomic_load_n(&hs[0].lo, __ATOMIC_RELAXED) ||
            out_lo >= __atomic_load_n(&hs[n - 1].hi, __ATOMIC_RELAXED))
            return;
        int l = 0, r = n;
        while (l < r) {
            int m = (l + r) / 2;
            if (__atomic_load_n(&hs[m].hi, __ATOMIC_RELAXED) <= page) l = m + 1;
            else r = m;
        }
        if (l > 0) {
            uintptr_t plo = __atomic_load_n(&hs[l - 1].lo, __ATOMIC_RELAXED);
            uintptr_t phi = __atomic_load_n(&hs[l - 1].hi, __ATOMIC_RELAXED);
            if (phi > out_lo && plo < out_hi && phi <= page) out_lo = phi;
        }
        int j = l;
        if (j < n && __atomic_load_n(&hs[j].lo, __ATOMIC_RELAXED) <= page) j++;
        if (j < n) {
            uintptr_t nlo = __atomic_load_n(&hs[j].lo, __ATOMIC_RELAXED);
            uintptr_t nhi = __atomic_load_n(&hs[j].hi, __ATOMIC_RELAXED);
            if (nlo < out_hi && nhi > out_lo && nlo > page) out_hi = nlo;
        }
    };
    if (__atomic_load_n(&hidden_nspans, __ATOMIC_ACQUIRE) > 0 && !hidden_read(probe)) {
        hidden_lock_enter();
        probe();
        hidden_lock_leave();
    }
    if (__builtin_expect(pend != nullptr, 0)) {
        for (const region_slab_hdr *c = pend; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE)) {
            if (c->hi > out_lo && c->lo < out_hi) {
                if (c->hi <= page) { if (c->hi > out_lo) out_lo = c->hi; }
                else if (c->lo > page) { if (c->lo < out_hi) out_hi = c->lo; }
            }
        }
    }
    *lo = out_lo;
    *hi = out_hi;
}
/* Host ELF PT_LOAD spans (including inter-segment PROT_NONE gaps and anonymous .bss VMAs):
 * populated via dl_iterate_phdr (never while holding mem_lock or any mutex ordered against glibc's
 * _dl_load_lock) so VirtualQuery / NtProtectVirtualMemory hide titania, libc, ld.so, and host drivers
 * cleanly without leaking .bss or gap-separated segments or risking ABBA with dlopen(). */
struct elf_span { uintptr_t lo, hi; };
struct elf_view { int cap; elf_span *spans; };
static constexpr int ELF_SPAN_INIT = 512;
static elf_span elf_spans_init[ELF_SPAN_INIT];
static elf_view elf_init_view = { ELF_SPAN_INIT, elf_spans_init };
static elf_view *elf_cur_view = &elf_init_view;   /* atomic acquire/release; old slabs stay mapped */
static int elf_nspans;
static unsigned elf_seq;   /* seqlock over elf_cur_view/elf_nspans/elf_seen_{adds,subs} */
static int elf_inited;     /* atomic */
static uint64_t elf_seen_adds, elf_seen_subs;
static bool elf_have_seen_gen;
static pthread_mutex_t elf_lock = PTHREAD_MUTEX_INITIALIZER;
static inline void elf_lock_enter(void) { pthread_mutex_lock(&elf_lock); }
static inline void elf_lock_leave(void) { pthread_mutex_unlock(&elf_lock); }
template <class F> static bool elf_read(F &&f)
{
    for (int i = 0; i < 4; i++) {
        unsigned s0 = __atomic_load_n(&elf_seq, __ATOMIC_ACQUIRE);
        if (s0 & 1) continue;
        f();
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&elf_seq, __ATOMIC_RELAXED) == s0) return true;
    }
    return false;
}
static struct { uint64_t dev, ino; } non_elf_files[1024];
static int non_elf_nfiles;
static int non_elf_cursor;

struct elf_collect_ctx {
    elf_span *out;
    int cap, n;
    bool heap, unchanged, have_gen, check_prev;
    uint64_t adds, subs, prev_adds, prev_subs;
};
static int elf_collect_cb(struct dl_phdr_info *info, size_t size, void *data)
{
    elf_collect_ctx *c = (elf_collect_ctx *)data;
    if (!c->have_gen && size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(info->dlpi_subs)) {
        c->have_gen = true;
        c->adds = (uint64_t)info->dlpi_adds;
        c->subs = (uint64_t)info->dlpi_subs;
        if (c->check_prev && c->adds == c->prev_adds && c->subs == c->prev_subs) {
            c->unchanged = true;
            return 1;
        }
    }
    uintptr_t lo = ~(uintptr_t)0, hi = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD || !ph.p_memsz) continue;
        uintptr_t slo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr) & ~(uintptr_t)0xFFF;
        uintptr_t raw_hi = (uintptr_t)(info->dlpi_addr + ph.p_vaddr + ph.p_memsz);
        uintptr_t shi = raw_hi > ~(uintptr_t)0 - 0xFFF ? (~(uintptr_t)0 & ~(uintptr_t)0xFFF) : ((raw_hi + 0xFFF) & ~(uintptr_t)0xFFF);
        if (shi <= slo) continue;
        if (slo < lo) lo = slo;
        if (shi > hi) hi = shi;
    }
    if (lo < hi) {
        if (c->n == c->cap) {
            if (c->cap <= 0 || c->cap > INT_MAX / 2) return 0;
            int ncap = c->cap * 2;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)ncap, sizeof(elf_span), &bytes)) return 0;
            elf_span *nb = (elf_span *)(c->heap ? realloc(c->out, bytes) : malloc(bytes));
            if (!nb) return 0;
            if (!c->heap) memcpy(nb, c->out, (size_t)c->n * sizeof(elf_span));
            c->out = nb;
            c->cap = ncap;
            c->heap = true;
        }
        c->out[c->n++] = { lo, hi };
    }
    return 0;
}
static void elf_refresh(void)
{
    tt::KeepErrno keep_errno;
    uint64_t prev_adds = 0, prev_subs = 0;
    bool have_prev = false;
    if (__atomic_load_n(&elf_inited, __ATOMIC_ACQUIRE)) {
        auto snap = [&]() {
            have_prev = __atomic_load_n(&elf_have_seen_gen, __ATOMIC_RELAXED);
            prev_adds = __atomic_load_n(&elf_seen_adds, __ATOMIC_RELAXED);
            prev_subs = __atomic_load_n(&elf_seen_subs, __ATOMIC_RELAXED);
        };
        if (!elf_read(snap)) {
            elf_lock_enter();
            snap();
            elf_lock_leave();
        }
    }
    elf_span stack_buf[256];
    elf_collect_ctx ctx = { stack_buf, (int)(sizeof stack_buf / sizeof stack_buf[0]), 0, false, false, false, have_prev, 0, 0, prev_adds, prev_subs };
    /* Run dl_iterate_phdr off elf_lock so we never nest any lock with glibc's _dl_load_lock. */
    tt_nosuspend_enter();
    dl_iterate_phdr(elf_collect_cb, &ctx);
    tt_nosuspend_leave();
    if (ctx.unchanged) {
        if (ctx.heap) free(ctx.out);
        return;
    }
    std::sort(ctx.out, ctx.out + ctx.n, [](const elf_span &a, const elf_span &b) { return a.lo < b.lo || (a.lo == b.lo && a.hi < b.hi); });
    int m = 0;
    for (int i = 0; i < ctx.n; i++) {
        if (m && ctx.out[i].lo <= ctx.out[m - 1].hi) {
            if (ctx.out[i].hi > ctx.out[m - 1].hi) ctx.out[m - 1].hi = ctx.out[i].hi;
        } else {
            ctx.out[m++] = ctx.out[i];
        }
    }
    void *new_slab = nullptr;
    size_t new_slab_bytes = 0;
    pthread_mutex_lock(&elf_lock);
    bool stale = ctx.have_gen && elf_have_seen_gen &&
                 (ctx.adds < elf_seen_adds || (ctx.adds == elf_seen_adds && ctx.subs <= elf_seen_subs));
    if (!stale) {
        elf_view *v = elf_cur_view;
        if (m > v->cap) {
            int ncap = v->cap;
            while (ncap < m && ncap <= INT_MAX / 2) ncap *= 2;
            if (ncap < m) ncap = m;
            size_t need = sizeof(elf_view) + (size_t)ncap * sizeof(elf_span);
            size_t sb = (need + 4095u) & ~(size_t)4095u;
            void *p = vm_internal_mmap(NULL, sb, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p != MAP_FAILED) {
                elf_view *nv = (elf_view *)p;
                nv->cap = ncap;
                nv->spans = (elf_span *)((uint8_t *)p + ((sizeof(elf_view) + alignof(elf_span) - 1) & ~(alignof(elf_span) - 1)));
                new_slab = p;
                new_slab_bytes = sb;
                v = nv;
            } else {
                m = v->cap;
            }
        }
        unsigned q = __atomic_load_n(&elf_seq, __ATOMIC_RELAXED);
        __atomic_store_n(&elf_seq, q + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        for (int i = 0; i < m; i++) {
            __atomic_store_n(&v->spans[i].lo, ctx.out[i].lo, __ATOMIC_RELAXED);
            __atomic_store_n(&v->spans[i].hi, ctx.out[i].hi, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&elf_cur_view, v, __ATOMIC_RELEASE);
        __atomic_store_n(&elf_nspans, m, __ATOMIC_RELAXED);
        if (ctx.have_gen) {
            __atomic_store_n(&elf_seen_adds, ctx.adds, __ATOMIC_RELAXED);
            __atomic_store_n(&elf_seen_subs, ctx.subs, __ATOMIC_RELAXED);
            __atomic_store_n(&elf_have_seen_gen, true, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&elf_seq, q + 2, __ATOMIC_RELEASE);
        __atomic_store_n(&elf_inited, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&elf_lock);
    if (ctx.heap) free(ctx.out);
    if (new_slab) tt_vm_hide_range(new_slab, new_slab_bytes);
}
static bool elf_span_at(uintptr_t a, uintptr_t *hi_out)
{
    if (!__atomic_load_n(&elf_inited, __ATOMIC_ACQUIRE)) elf_refresh();
    bool hit = false;
    uintptr_t hhi = 0;
    auto probe = [&]() {
        hit = false;
        const elf_view *v = __atomic_load_n(&elf_cur_view, __ATOMIC_ACQUIRE);
        int n = __atomic_load_n(&elf_nspans, __ATOMIC_RELAXED);
        if (n <= 0 || !v) return;
        const elf_span *es = v->spans;
        if (n > v->cap) n = v->cap;
        if (a < __atomic_load_n(&es[0].lo, __ATOMIC_RELAXED) ||
            a >= __atomic_load_n(&es[n - 1].hi, __ATOMIC_RELAXED))
            return;
        int lo = 0, hi = n;
        while (lo < hi) {
            int m = (lo + hi) / 2;
            if (__atomic_load_n(&es[m].hi, __ATOMIC_RELAXED) <= a) lo = m + 1;
            else hi = m;
        }
        if (lo < n) {
            uintptr_t slo = __atomic_load_n(&es[lo].lo, __ATOMIC_RELAXED);
            uintptr_t shi = __atomic_load_n(&es[lo].hi, __ATOMIC_RELAXED);
            if (a >= slo && a < shi) { hit = true; hhi = shi; }
        }
    };
    if (!elf_read(probe)) {
        elf_lock_enter();
        probe();
        elf_lock_leave();
    }
    if (hit) *hi_out = hhi;
    return hit;
}
static void elf_clip_vma(uintptr_t page, uintptr_t *lo, uintptr_t *hi)
{
    if (!__atomic_load_n(&elf_inited, __ATOMIC_ACQUIRE)) elf_refresh();
    uintptr_t nlo = *lo, nhi = *hi;
    auto clip = [&]() {
        nlo = *lo; nhi = *hi;
        const elf_view *v = __atomic_load_n(&elf_cur_view, __ATOMIC_ACQUIRE);
        int n = __atomic_load_n(&elf_nspans, __ATOMIC_RELAXED);
        if (n <= 0 || !v) return;
        const elf_span *es = v->spans;
        if (n > v->cap) n = v->cap;
        if (nhi <= __atomic_load_n(&es[0].lo, __ATOMIC_RELAXED) ||
            nlo >= __atomic_load_n(&es[n - 1].hi, __ATOMIC_RELAXED))
            return;
        int l = 0, r = n;
        while (l < r) {
            int m = (l + r) / 2;
            if (__atomic_load_n(&es[m].hi, __ATOMIC_RELAXED) <= nlo) l = m + 1;
            else r = m;
        }
        for (int i = l; i < n; i++) {
            uintptr_t elo = __atomic_load_n(&es[i].lo, __ATOMIC_RELAXED);
            if (elo >= nhi) break;
            uintptr_t ehi = __atomic_load_n(&es[i].hi, __ATOMIC_RELAXED);
            if (ehi <= page) {
                if (ehi > nlo) nlo = ehi;
            } else if (elo > page) {
                if (elo < nhi) nhi = elo;
            }
        }
    };
    if (!elf_read(clip)) {
        elf_lock_enter();
        clip();
        elf_lock_leave();
    }
    *lo = nlo; *hi = nhi;
}
static bool non_elf_cached(uint64_t dev, uint64_t ino)
{
    elf_lock_enter();
    bool found = false;
    for (int i = 0; i < non_elf_nfiles; i++) {
        if (non_elf_files[i].dev == dev && non_elf_files[i].ino == ino) { found = true; break; }
    }
    elf_lock_leave();
    return found;
}
static void non_elf_remember(uint64_t dev, uint64_t ino)
{
    elf_lock_enter();
    for (int i = 0; i < non_elf_nfiles; i++) {
        if (non_elf_files[i].dev == dev && non_elf_files[i].ino == ino) { elf_lock_leave(); return; }
    }
    const int cap = (int)(sizeof non_elf_files / sizeof non_elf_files[0]);
    if (non_elf_nfiles < cap) non_elf_files[non_elf_nfiles++] = { dev, ino };
    else {
        non_elf_files[non_elf_cursor] = { dev, ino };
        non_elf_cursor = (non_elf_cursor + 1) % cap;
    }
    elf_lock_leave();
}
/* this program again, with another address-space layout; returns if that failed. By its real path: the kernel names the
 * process after what it was started by (bug: "exe") */
static void start_again(char **argv)
{
    std::string self;
    if (tt_readlink_str("/proc/self/exe", self)) execv(self.c_str(), argv);
    execv("/proc/self/exe", argv);   /* (deleted or replaced meanwhile) */
}
tt_proc_page *tt_proc_page_ptr;
tt_proc_page *tt_proc_page_make(void)
{
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    static tt_proc_page own;   /* no descriptor or memory left: the settings are this process's alone, others ask its broker */
    pthread_mutex_lock(&l);
    tt_proc_page *pg = __atomic_load_n(&tt_proc_page_ptr, __ATOMIC_ACQUIRE);
    if (!pg) {
        int fd = (int)syscall(SYS_memfd_create, "titania-proc", 1u /* MFD_CLOEXEC */ | 2u /* MFD_ALLOW_SEALING */);
        void *p = MAP_FAILED;
        if (fd >= 0 && tt_fd_fill(fd, 4096)) {
#ifdef __x86_64__
            extern bool tt_anticheat_eos_game(void);
            p = tt_anticheat_eos_game()
                ? (void *)syscall(SYS_mmap, (void *)nullptr, (size_t)4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)0)
                : mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#else
            p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#endif
        }
        if (p != MAP_FAILED) {
            fcntl(fd, 1033 /* F_ADD_SEALS */, 2 | 4 | 1 /* F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL */);
            tt_vm_hide_range(p, 4096);
            vm_gen_memfd = fd;
            pg = (tt_proc_page *)p;
        } else { if (fd >= 0) close(fd); pg = &own; }
        pg->vm_gen = 1;   /* (0: a peer does not know it yet, kernel32_ext.cpp) */
        pg->bits = TT_64 ? 64 : 32;
        pg->prio_class = 0x20; pg->base_prio = 8; pg->prio_gen = 1; pg->page_prio = 5; pg->io_prio = 2;
        pg->ws = 50 | 345ull << 32; pg->ws_flags = 0x2 | 0x8;   /* 200 KiB, 1380 KiB, both limits soft */
        pg->version = TT_PROC_PAGE_VERSION;
        __atomic_store_n(&tt_proc_page_ptr, pg, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&l);
    return pg;
}
int tt_vm_gen_fd(void)
{
    tt_proc_page *p = tt_proc_page_self();
    if (vm_gen_memfd >= 0) __atomic_store_n(&vm_gen_page, &p->vm_gen, __ATOMIC_RELEASE);   /* (counted from here on) */
    return vm_gen_memfd;
}

static bool region_in_fault;   /* (mem_lock) fault handler (tt_vm_fault / rview_fault): pre-reserved slack, never realloc */
static constexpr int REGION_FAULT_SLACK = 64;
static WINAPI __attribute__((noinline, cold)) void region_flush_pending_hide_locked(void)
{
    region_slab_hdr *h = __atomic_load_n(&region_pending_hide, __ATOMIC_ACQUIRE);
    if (!h) return;
    for (region_slab_hdr *c = h; c; c = __atomic_load_n(&c->next, __ATOMIC_ACQUIRE))
        tt_vm_hide_range((void *)c->lo, c->hi - c->lo);
    /* Clear only after every slab is published in hidden_spans; slabs are never unmapped so concurrent walkers stay safe. */
    __atomic_store_n(&region_pending_hide, (region_slab_hdr *)nullptr, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) bool region_pool_grow_locked(void)
{
    tt::KeepErrno keep_errno;
    constexpr size_t slab_bytes = 65536;
    void *p = vm_internal_mmap(NULL, slab_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, region_in_fault);
    if (p == MAP_FAILED) return false;
    /* Name the anon VMA on Linux 5.17+ so it never merges with unnamed thread stacks or glibc arenas. Not on the original
     * thread of a game an EOS bootstrapper started: it counts that thread's prctls (anticheat.cpp). Cache EAC_LAUNCHERDIR
     * off-fault so SIGSEGV fault handlers never call async-signal-unsafe getenv(). */
    int eos = __atomic_load_n(&region_pool_eos, __ATOMIC_RELAXED);
    if (eos < 0 && !region_in_fault) {
        eos = getenv("EAC_LAUNCHERDIR") ? 1 : 0;
        __atomic_store_n(&region_pool_eos, eos, __ATOMIC_RELAXED);
    }
    if (eos == 0)
        prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, slab_bytes, (unsigned long)"titania-vmpool");
    else if (gettid() != getpid())
        syscall(SYS_prctl, PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, slab_bytes, (unsigned long)"titania-vmpool");
    constexpr size_t hdr_bytes = (sizeof(region_slab_hdr) + alignof(region_node) - 1) & ~(alignof(region_node) - 1);
    if (region_in_fault || tt_in_fault_handler) {
        /* Never acquire hidden_lock inside SIGSEGV fault handler (self-deadlock if faulting thread holds hidden_lock). */
        region_pending_hide_push_locked((region_slab_hdr *)p, (uintptr_t)p, (uintptr_t)p + slab_bytes);
    } else {
        tt_vm_hide_range(p, slab_bytes);
    }
    region_node *arr = (region_node *)((uint8_t *)p + hdr_bytes);
    int count = (int)((slab_bytes - hdr_bytes) / sizeof(region_node));
    for (int i = 0; i < count - 1; i++) arr[i].left = &arr[i + 1];
    arr[count - 1].left = region_free_head;
    region_free_head = &arr[0];
    region_free_count += count;
    return true;
}
static inline void region_ensure_slack_locked(void)
{
    if (!region_in_fault) {
        if (__builtin_expect(__atomic_load_n(&region_pending_hide, __ATOMIC_ACQUIRE) != nullptr, 0))
            region_flush_pending_hide_locked();
        if (region_free_count < REGION_FAULT_SLACK)
            region_pool_grow_locked();
    }
}
static WINAPI __attribute__((noinline, cold)) void region_ensure_slack_ms(void)
{
    region_ensure_slack_locked();
    if (!region_in_fault && region_free_count < REGION_FAULT_SLACK + 2)
        region_pool_grow_locked();
}
static WINAPI region_node *region_node_alloc(void)
{
    /* Pre-reserve slack on normal paths so fault handlers never allocate; even if consecutive faults
     * exhaust slack, region_pool_grow_locked uses async-signal-safe mmap and never malloc/realloc. */
    region_ensure_slack_locked();
    if (!region_free_head && !region_pool_grow_locked()) return NULL;
    region_node *n = region_free_head;
    region_free_head = n->left;
    region_free_count--;
    return n;
}
/* the walkers vm_read uses load/store links and region fields atomically so seqlock readers never data-race writers */
static inline region_node *rlink(region_node *const &l) { return __atomic_load_n(&l, __ATOMIC_RELAXED); }
static inline void wlink(region_node *&l, region_node *v) { __atomic_store_n(&l, v, __ATOMIC_RELAXED); }
template <typename T> static inline T rget(const T &f) { return __atomic_load_n(&f, __ATOMIC_RELAXED); }
template <typename T> static inline void rput(T &f, T v) { __atomic_store_n(&f, v, __ATOMIC_RELAXED); }
static inline region rload(const region &s)
{
    return { rget(s.base), rget(s.alloc_base), rget(s.size), rget(s.prot), rget(s.type), rget(s.alloc_prot), rget(s.state), rget(s.flags), rget(s.awe_gen) };
}
static inline void rstore(region &d, const region &s)
{
    rput(d.base, s.base); rput(d.alloc_base, s.alloc_base); rput(d.size, s.size); rput(d.prot, s.prot);
    rput(d.type, s.type); rput(d.alloc_prot, s.alloc_prot); rput(d.state, s.state); rput(d.flags, s.flags); rput(d.awe_gen, s.awe_gen);
}
static inline void region_node_free(region_node *n)
{
    wlink(n->left, region_free_head);
    region_free_head = n;
    region_free_count++;
}
static inline int avl_h(const region_node *n) { return n ? n->height : 0; }
static inline void avl_update(region_node *n)
{
    int lh = avl_h(n->left), rh = avl_h(n->right);
    n->height = (lh > rh ? lh : rh) + 1;
}
static inline int avl_bf(const region_node *n) { return avl_h(n->left) - avl_h(n->right); }
static WINAPI region_node *avl_rot_left(region_node *x)
{
    region_node *y = x->right, *p = x->parent;
    wlink(x->right, y->left);
    if (y->left) wlink(y->left->parent, x);
    wlink(y->left, x); wlink(x->parent, y); wlink(y->parent, p);
    if (!p) wlink(region_root, y);
    else if (p->left == x) wlink(p->left, y);
    else wlink(p->right, y);
    avl_update(x); avl_update(y);
    return y;
}
static WINAPI region_node *avl_rot_right(region_node *y)
{
    region_node *x = y->left, *p = y->parent;
    wlink(y->left, x->right);
    if (x->right) wlink(x->right->parent, y);
    wlink(x->right, y); wlink(y->parent, x); wlink(x->parent, p);
    if (!p) wlink(region_root, x);
    else if (p->left == y) wlink(p->left, x);
    else wlink(p->right, x);
    avl_update(y); avl_update(x);
    return x;
}
static WINAPI void avl_rebalance(region_node *n)
{
    while (n) {
        int old_h = n->height;
        avl_update(n);
        int bf = avl_bf(n);
        if (bf > 1) {
            if (avl_bf(n->left) < 0) avl_rot_left(n->left);
            n = avl_rot_right(n);
        } else if (bf < -1) {
            if (avl_bf(n->right) > 0) avl_rot_right(n->right);
            n = avl_rot_left(n);
        }
        if (n->height == old_h) break;
        n = n->parent;
    }
}
static WINAPI region_node *region_next(region_node *n)
{
    if (!n) return NULL;
    int steps = 0;   /* (bounded walks: the tree's height stays far below 128; the bound only ends a racing vm_read) */
    if (region_node *c = rlink(n->right)) {
        for (region_node *l; (l = rlink(c->left)) && ++steps < 128;) c = l;
        return c;
    }
    region_node *p;
    while ((p = rlink(n->parent)) && n == rlink(p->right) && ++steps < 128) n = p;
    return p;
}
static WINAPI region_node *region_prev(region_node *n)
{
    if (!n) return NULL;
    if (n->left) { n = n->left; while (n->right) n = n->right; return n; }
    while (n->parent && n == n->parent->left) n = n->parent;
    return n->parent;
}
static WINAPI inline int win_to_prot_pure(DWORD p, bool cow_ro)
{
    if (p & 0x100) return PROT_NONE;
    if (cow_ro && ((p & 0xFF) == 0x08 || (p & 0xFF) == 0x80))
        return (p & 0xFF) == 0x80 ? (PROT_READ | PROT_EXEC) : PROT_READ;
    switch (p & 0xFF) {
    case 0x01: return PROT_NONE;
    case 0x02: return PROT_READ;
    case 0x04: case 0x08: return PROT_READ | PROT_WRITE;
    case 0x10: return PROT_READ | PROT_EXEC;   /* x86/x64 PAGE_EXECUTE is readable on Windows; Linux PKU makes bare PROT_EXEC unreadable */
    case 0x20: return PROT_READ | PROT_EXEC;
    case 0x40: case 0x80: return PROT_READ | PROT_WRITE | PROT_EXEC;
    default: return PROT_READ | PROT_WRITE;
    }
}
static int win_to_prot(DWORD p)
{
    /* PAGE_GUARD: no access until the first touch has been reported (tt_vm_fault lifts it) */
    if (p & 0x100) { __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED); return PROT_NONE; }
    return win_to_prot_pure(p, false);
}

static int vm_cow_armed;   /* atomic: set once any MEM_MAPPED/MEM_IMAGE PAGE_WRITECOPY page is armed */
static int win_to_prot_cow(DWORD p, bool cow_ro)
{
    if (p & 0x100) { __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED); return PROT_NONE; }
    if (cow_ro && ((p & 0xFF) == 0x08 || (p & 0xFF) == 0x80)) {
        __atomic_store_n(&vm_cow_armed, 1, __ATOMIC_RELAXED);
        return (p & 0xFF) == 0x80 ? (PROT_READ | PROT_EXEC) : PROT_READ;
    }
    return win_to_prot_pure(p, false);
}

static WINAPI region_node *region_insert(region r)
{
    region_node *n = region_node_alloc();
    if (!n) return NULL;
    vm_mark_dirty(region_is_static(r.type, r.prot));
    rstore(n->r, r); wlink(n->left, NULL); wlink(n->right, NULL); n->height = 1;
    region_node *p = NULL, *cur = region_root;
    while (cur) {
        p = cur;
        cur = r.base < cur->r.base ? cur->left : cur->right;
    }
    wlink(n->parent, p);
    if (!p) wlink(region_root, n);
    else if (r.base < p->r.base) wlink(p->left, n);
    else wlink(p->right, n);
    avl_rebalance(p);
    return n;
}
static WINAPI region_node *region_insert_after(region_node *prev, region r)
{
    if (!prev) return region_insert(r);
    region_node *n = region_node_alloc();
    if (!n) return NULL;
    vm_mark_dirty(region_is_static(r.type, r.prot));
    rstore(n->r, r); wlink(n->left, NULL); wlink(n->right, NULL); n->height = 1;
    region_node *p;
    if (!prev->right) {
        p = prev;
        wlink(n->parent, p);
        wlink(p->right, n);
    } else {
        p = prev->right;
        while (p->left) p = p->left;
        wlink(n->parent, p);
        wlink(p->left, n);
    }
    avl_rebalance(p);
    return n;
}
static int vm_ws_evicted;   /* atomic: count of active ws_evict ranges */
static void ws_evict_remove_locked(uintptr_t a, uintptr_t e);
static WINAPI __attribute__((noinline, cold)) void ws_evict_remove_locked_ms(uintptr_t a, uintptr_t e) { ws_evict_remove_locked(a, e); }
static WINAPI void region_erase(region_node *z, bool merge = false)
{
    vm_mark_dirty(region_is_static(z->r.type, z->r.prot));
    if (__builtin_expect(!merge && __atomic_load_n(&vm_ws_evicted, __ATOMIC_RELAXED) != 0, 0))
        ws_evict_remove_locked_ms((uintptr_t)z->r.base, (uintptr_t)(z->r.base + z->r.size));
    region_node *rebal = NULL;
    if (!z->left || !z->right) {
        region_node *ch = z->left ? z->left : z->right, *p = z->parent;
        if (ch) wlink(ch->parent, p);
        if (!p) wlink(region_root, ch);
        else if (p->left == z) wlink(p->left, ch);
        else wlink(p->right, ch);
        rebal = p;
    } else {
        /* Relink in-order successor s into z's slot so s keeps its pointer identity. */
        region_node *s = z->right;
        while (s->left) s = s->left;
        s->height = z->height;   /* preserve pre-erase slot height for avl_rebalance early-break */
        if (s->parent == z) {
            wlink(s->left, z->left); wlink(s->left->parent, s);
            wlink(s->parent, z->parent);
            rebal = s;
        } else {
            region_node *sp = s->parent, *sr = s->right;
            wlink(sp->left, sr);
            if (sr) wlink(sr->parent, sp);
            wlink(s->left, z->left); wlink(s->left->parent, s);
            wlink(s->right, z->right); wlink(s->right->parent, s);
            wlink(s->parent, z->parent);
            rebal = sp;
        }
        if (!z->parent) wlink(region_root, s);
        else if (z->parent->left == z) wlink(z->parent->left, s);
        else wlink(z->parent->right, s);
    }
    region_node_free(z);
    avl_rebalance(rebal);
}
static WINAPI region_node *region_find(const void *a)
{
    const uint8_t *p = (const uint8_t *)a;
    region_node *n = rlink(region_root);
    for (int steps = 0; n && steps < 128; steps++) {
        uint8_t *b = rget(n->r.base);
        if (p < b) n = rlink(n->left);
        else if (p >= b + rget(n->r.size)) n = rlink(n->right);
        else return n;
    }
    return NULL;
}
static region_node *region_lower_bound(const uint8_t *a)
{
    region_node *n = region_root, *res = NULL;
    while (n) {
        if (n->r.base >= a) { res = n; n = n->left; }
        else n = n->right;
    }
    return res;
}
static region_node *region_upper_bound(uintptr_t a)
{
    region_node *n = rlink(region_root), *res = NULL;
    for (int steps = 0; n && steps < 128; steps++) {
        if ((uintptr_t)rget(n->r.base) > a) { res = n; n = rlink(n->left); }
        else n = rlink(n->right);
    }
    return res;
}
static region_node *region_first_ending_above(const uint8_t *a)
{
    region_node *n = region_root, *res = NULL;
    while (n) {
        if (n->r.base + n->r.size > a) { res = n; n = n->left; }
        else n = n->right;
    }
    return res;
}
static inline bool region_can_merge(const region &a, const region &b)
{
    return a.base + a.size == b.base && a.alloc_base == b.alloc_base &&
           a.prot == b.prot && a.type == b.type && a.alloc_prot == b.alloc_prot &&
           a.state == b.state && a.flags == b.flags && a.awe_gen == b.awe_gen;
}
static WINAPI region_node *region_merge_prev(region_node *n)
{
    if (!n) return NULL;
    region_node *p = region_prev(n);
    if (p && region_can_merge(p->r, n->r)) {
        vm_mark_dirty(region_is_static(p->r.type, p->r.prot));
        rput(p->r.size, p->r.size + n->r.size);
        region_erase(n, true);
        return p;
    }
    return n;
}
static WINAPI void region_merge_next(region_node *n)
{
    if (!n) return;
    region_node *nxt = region_next(n);
    if (nxt && region_can_merge(n->r, nxt->r)) {
        vm_mark_dirty(region_is_static(n->r.type, n->r.prot));
        rput(n->r.size, n->r.size + nxt->r.size);
        region_erase(nxt, true);
    }
}

/* set the protection (and the state, unless 0) of [a, a+len) across however many regions it
 * covers: overlapping regions are split at the edges, each piece keeps its allocation, and
 * identical adjacent pieces are coalesced back together */
static void region_set(uint8_t *a, size_t len, DWORD prot, DWORD state, uint16_t flag_or = 0, uint16_t flag_clear = 0)
{
    if (!len) return;
    uint8_t *end = a + len;
    if (end < a) return;
    if (state) ws_evict_remove_locked((uintptr_t)a, (uintptr_t)end);
    region_node *n = region_first_ending_above(a);
    region_node *last_mod = NULL;
    while (n && n->r.base < end) {
        region_node *nxt = region_next(n);
        region r = n->r;
        uint8_t *rb = r.base, *re = r.base + r.size;
        DWORD ns = state ? state : r.state;
        uint16_t nf = (uint16_t)((r.flags & ~flag_clear) | flag_or);
        if (r.prot == prot && r.state == ns && r.flags == nf) {
            last_mod = region_merge_prev(n);
            n = nxt;
            continue;
        }
        vm_mark_dirty(region_is_static(r.type, r.prot | prot));
        if (rb < a && re > end) {
            rput(n->r.size, (size_t)(a - rb));
            region_node *mid = region_insert_after(n, (region){ a, r.alloc_base, (size_t)(end - a), prot, r.type, r.alloc_prot, ns, nf, r.awe_gen });
            region_insert_after(mid ? mid : n, (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
            return;
        } else if (rb < a) {
            rput(n->r.size, (size_t)(a - rb));
            last_mod = region_merge_prev(region_insert_after(n, (region){ a, r.alloc_base, (size_t)(re - a), prot, r.type, r.alloc_prot, ns, nf, r.awe_gen }));
        } else if (re > end) {
            rput(n->r.size, (size_t)(end - rb));
            rput(n->r.prot, prot);
            rput(n->r.state, ns);
            rput(n->r.flags, nf);
            region_insert_after(n, (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
            region_merge_prev(n);
            return;
        } else {
            rput(n->r.prot, prot);
            rput(n->r.state, ns);
            rput(n->r.flags, nf);
            last_mod = region_merge_prev(n);
        }
        n = nxt;
    }
    region_merge_next(last_mod);
}

static bool ws_evict_overlaps_locked(uintptr_t a, uintptr_t e);
/* Fast single-node protection/state update when [a, a+len) lies wholly inside region n. */
static WINAPI void region_set_single_locked(region_node *n, uint8_t *a, size_t len, DWORD prot, DWORD new_state = 0)
{
    region r = n->r;
    DWORD ns = new_state ? new_state : r.state;
    if (r.prot == prot && r.state == ns) return;
    vm_mark_dirty(region_is_static(r.type, r.prot | prot));
    uint8_t *rb = r.base, *re = r.base + r.size, *end = a + len;
    if (rb == a && re == end) {
        rput(n->r.prot, prot);
        rput(n->r.state, ns);
        if (rb > r.alloc_base) n = region_merge_prev(n);
        region_merge_next(n);
    } else if (rb < a && re > end) {
        rput(n->r.size, (size_t)(a - rb));
        region_node *mid = region_insert_after(n, (region){ a, r.alloc_base, len, prot, r.type, r.alloc_prot, ns, r.flags, r.awe_gen });
        region_insert_after(mid ? mid : n, (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
    } else if (rb < a) {
        rput(n->r.size, (size_t)(a - rb));
        region_node *ins = region_insert_after(n, (region){ a, r.alloc_base, (size_t)(re - a), prot, r.type, r.alloc_prot, ns, r.flags, r.awe_gen });
        region_merge_next(ins);
    } else {
        rput(n->r.size, len);
        rput(n->r.prot, prot);
        rput(n->r.state, ns);
        region_insert_after(n, (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
        if (rb > r.alloc_base) region_merge_prev(n);
    }
}

static inline __attribute__((always_inline)) long vm_mprotect_raw(void *a, size_t len, int prot)
{
#if defined(__x86_64__)
    return tt_host_syscall3_ms(SYS_mprotect, (long)(uintptr_t)a, (long)len, (long)prot);
#else
    int se = errno;
    int r = mprotect(a, len, prot);
    int me = errno;
    errno = se;
    return r == 0 ? 0L : -(long)me;
#endif
}
static inline __attribute__((always_inline)) bool vm_mmap_anon_fixed_none_raw(void *a, size_t len)
{
#if defined(__x86_64__)
    long r = tt_host_syscall6_ms(SYS_mmap, (long)(uintptr_t)a, (long)len, (long)PROT_NONE,
                                 (long)(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE), -1L, 0L);
    return (uintptr_t)r == (uintptr_t)a;
#else
    int se = errno;
    void *p = mmap(a, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    errno = se;
    return p == a;
#endif
}
static inline __attribute__((always_inline)) long vm_madvise_dontneed_raw(void *a, size_t len)
{
#if defined(__x86_64__)
    return tt_host_syscall3_ms(SYS_madvise, (long)(uintptr_t)a, (long)len, (long)MADV_DONTNEED);
#else
    int se = errno;
    int r = madvise(a, len, MADV_DONTNEED);
    int me = errno;
    errno = se;
    return r == 0 ? 0L : -(long)me;
#endif
}

/* [a, a+len), from region n on, gets the protection slice_prot(node, &cow_ro) gives each node's part, and the state
 * (unless 0) in the table; 0 or the errno of the mprotect that failed, everything back as it was. Coalesces contiguous
 * slices with the same target Linux prot and executes off-lock in chunks under vm_busy so arbitrarily fragmented
 * ranges (>64 subregions) never hold mem_lock across mprotect syscalls. */
template <class F> static int protect_range_locked(region_node *n, uint8_t *a, size_t len, DWORD state, F &&slice_prot)
{
    uint8_t *end = a + len;
    auto part = [&](region_node *rn, uint8_t *from, uint8_t **s, uint8_t **e) {
        *s = rn->r.base > from ? rn->r.base : from;
        *e = rn->r.base + rn->r.size < end ? rn->r.base + rn->r.size : end;
        return *e > *s;
    };
    struct mprot_op { uint8_t *s; size_t len; int new_kprot; };
    mprot_op ops[64];
    bool pinned = false;
    uint8_t *resume_addr = a;
    uint8_t *s, *e;
    bool cow_ro = false;
    for (bool first_batch = true; resume_addr < end; first_batch = false) {
        int nops = 0;
        uint8_t *next_addr = end;
        region_node *start_node = first_batch ? n : region_first_ending_above(resume_addr);
        for (region_node *rn = start_node; rn && rn->r.base < end; rn = region_next(rn)) {
            if (!part(rn, resume_addr, &s, &e)) continue;
            DWORD sp = slice_prot(rn, &cow_ro);
            int new_kprot = win_to_prot_cow(sp, cow_ro);
            if (rn->r.state == MEM_COMMIT &&
                win_to_prot_pure(rn->r.prot, cow_ro) == new_kprot &&
                !ws_evict_overlaps_locked((uintptr_t)s, (uintptr_t)e))
                continue;
            if (nops > 0 && ops[nops - 1].s + ops[nops - 1].len == s && ops[nops - 1].new_kprot == new_kprot) {
                ops[nops - 1].len += (size_t)(e - s);
            } else if (nops < 64) {
                ops[nops++] = { s, (size_t)(e - s), new_kprot };
            } else {
                next_addr = s;
                break;
            }
        }
        if (nops == 0) break;
        if (first_batch) {
            pinned = vm_busy_add_locked((uintptr_t)a, (uintptr_t)end);
        }
        int err = 0;
        uint8_t *fail_end = nullptr;
        if (pinned) {
            tt_nosuspend_enter();
            mem_lock_leave(false);
        }
        for (int i = 0; i < nops; i++) {
            if (tt_eos_pre_p3_mprotect(ops[i].s, ops[i].len, ops[i].new_kprot) == 0) continue;
#ifdef __x86_64__
            if (errno == ENOMEM && tt_vm_away_drain_sync() &&
                tt_eos_pre_p3_mprotect(ops[i].s, ops[i].len, ops[i].new_kprot) == 0)
                continue;
#endif
            err = errno;
            fail_end = ops[i].s + ops[i].len;
            break;
        }
        if (pinned) {
            mem_lock_enter();
            tt_nosuspend_leave();
        }
        if (err) {
            /* Region tree is still unmodified and [a, end) stays pinned: restore original kprots in [a, fail_end). */
            if (fail_end > a) {
                for (region_node *q = region_first_ending_above(a); q && q->r.base < fail_end; q = region_next(q)) {
                    uint8_t *qs = q->r.base > a ? q->r.base : a;
                    uint8_t *qe = q->r.base + q->r.size < fail_end ? q->r.base + q->r.size : fail_end;
                    if (qe <= qs) continue;
                    slice_prot(q, &cow_ro);
                    tt_eos_pre_p3_mprotect(qs, (size_t)(qe - qs),
                                           q->r.state == MEM_COMMIT ? win_to_prot_cow(q->r.prot, cow_ro) : PROT_NONE);
                }
            }
            if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)end);
            return errno = err;
        }
        resume_addr = next_addr;
    }
    /* region_set changes the tree: each next part is found again by address (a merge joins only like nodes) */
    for (uint8_t *cur = a; cur < end; cur = e) {
        region_node *rn = region_first_ending_above(cur);
        if (!rn || rn->r.base >= end || !part(rn, cur, &s, &e)) break;
        region_set(s, (size_t)(e - s), slice_prot(rn, &cow_ro), state);
    }
    if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)end);
    return 0;
}
/* [a, a+len) lies inside the allocation of region n (which holds a), all of it committed if asked. The ranges
 * VirtualAlloc(MEM_COMMIT), VirtualFree(MEM_DECOMMIT) and VirtualProtect work on may not leave their allocation.
 * Bug: they were applied to whatever followed: a decommit that ran past its allocation replaced the neighbours'
 * pages (other allocations, host memory), a commit or VirtualProtect made the address space behind it accessible. */
static bool range_in_allocation(region_node *n, uint8_t *a, size_t len, bool committed)
{
    uint8_t *end = a + len, *ab = n->r.alloc_base, *cur = a;
    if (end < a) return false;
    for (region_node *k = n; k && cur < end; k = region_next(k)) {
        if (k->r.alloc_base != ab || k->r.base > cur) return false;
        if (committed && k->r.state != MEM_COMMIT) return false;
        cur = k->r.base + k->r.size;
    }
    return cur >= end;
}
/* Async-signal-safe, hidden-mmap-backed growable array for VM tracking tables (hguard, hnoacc, ws_evict).
 * Starts on an inline BSS slab (zero allocs on common path) and doubles into a hidden anonymous mmap slab on
 * overflow. Each slab carries its own immutable capacity header so lock-free vm_read() seqlock readers can
 * never index past an older slab even if a concurrent writer grows the table and raises count. */
template <class T, int InitCap> struct vm_span_tab {
    struct slab { region_slab_hdr hide_hdr; int cap; T items[1]; };
    struct init_slab { region_slab_hdr hide_hdr; int cap; T items[InitCap]; };
    init_slab init{ {}, InitCap, {} };
    slab *cur = reinterpret_cast<slab *>(&init);
    T *data = init.items;   /* writer-side shortcut under mem_lock */
    int count = 0;
    bool ensure_locked(int need)
    {
        if (need <= cur->cap) return true;
        return grow_locked(need);
    }
    __attribute__((noinline, cold)) bool grow_locked(int need)
    {
        tt::KeepErrno keep_errno;
        int ncap = cur->cap;
        while (ncap < need) {
            if (ncap > INT_MAX / 2) return false;
            ncap *= 2;
        }
        size_t items_bytes = 0, bytes = 0;
        if (!tt::checked_mul((size_t)ncap, sizeof(T), &items_bytes) ||
            !tt::checked_add(offsetof(slab, items), items_bytes, &bytes)) return false;
        bytes = (bytes + 4095u) & ~(size_t)4095u;
        if (!bytes) return false;
        void *p = vm_internal_mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, region_in_fault);
        if (p == MAP_FAILED) return false;
        if (!tt_in_fault_handler && !region_in_fault) {
            int eos = __atomic_load_n(&region_pool_eos, __ATOMIC_RELAXED);
            if (eos < 0) {
                eos = getenv("EAC_LAUNCHERDIR") ? 1 : 0;
                __atomic_store_n(&region_pool_eos, eos, __ATOMIC_RELAXED);
            }
            if (eos == 0)
                prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, bytes, (unsigned long)"titania-vmpool");
            else if (gettid() != getpid())
                syscall(SYS_prctl, PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, bytes, (unsigned long)"titania-vmpool");
        }
        slab *ns = (slab *)p;
        if (tt_in_fault_handler || region_in_fault)
            region_pending_hide_push_locked(&ns->hide_hdr, (uintptr_t)p, (uintptr_t)p + bytes);
        else
            tt_vm_hide_range(p, bytes);
        ns->cap = ncap;
        int n = rget(count);
        if (n > 0) memcpy(ns->items, data, (size_t)n * sizeof(T));
        __atomic_store_n(&cur, ns, __ATOMIC_RELEASE);
        data = ns->items;
        return true;
    }
};
/* Sorted, non-overlapping span helpers over vm_span_tab: O(1) empty/envelope reject + O(log N) binary search,
 * strictly bounded for lock-free vm_read() seqlock readers and pure WINAPI inline for ms_abi fast paths. */
template <class T> static WINAPI inline int span_lower_bound_hi(const T *arr, int n, uintptr_t x)
{
    int lo = 0, hi = n;
    while (lo < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (rget(arr[mid].hi) <= x) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
template <class T> static inline int span_lower_bound_hi_ge(const T *arr, int n, uintptr_t x)
{
    int lo = 0, hi = n;
    while (lo < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (rget(arr[mid].hi) < x) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
template <class T, int InitCap> static WINAPI inline int span_find(const vm_span_tab<T, InitCap> &tab, uintptr_t a)
{
    int n = rget(tab.count);
    if (__builtin_expect(!n, 1)) return -1;
    const auto *s = __atomic_load_n(&tab.cur, __ATOMIC_ACQUIRE);
    if (n > s->cap) n = s->cap;
    const T *arr = s->items;
    if (a < rget(arr[0].lo) || a >= rget(arr[n - 1].hi)) return -1;
    int i = span_lower_bound_hi(arr, n, a);
    return (i < n && a >= rget(arr[i].lo) && a < rget(arr[i].hi)) ? i : -1;
}
template <class T, int InitCap> static WINAPI inline bool span_overlaps(const vm_span_tab<T, InitCap> &tab, uintptr_t a, uintptr_t e)
{
    int n = rget(tab.count);
    if (__builtin_expect(!n, 1)) return false;
    const auto *s = __atomic_load_n(&tab.cur, __ATOMIC_ACQUIRE);
    if (n > s->cap) n = s->cap;
    const T *arr = s->items;
    if (e <= rget(arr[0].lo) || a >= rget(arr[n - 1].hi)) return false;
    int i = span_lower_bound_hi(arr, n, a);
    return i < n && rget(arr[i].lo) < e && rget(arr[i].hi) > a;
}
template <class T, int InitCap> static WINAPI inline bool span_covers(const vm_span_tab<T, InitCap> &tab, uintptr_t a, uintptr_t e)
{
    int n = rget(tab.count);
    if (__builtin_expect(!n, 1)) return false;
    const auto *s = __atomic_load_n(&tab.cur, __ATOMIC_ACQUIRE);
    if (n > s->cap) n = s->cap;
    const T *arr = s->items;
    if (a < rget(arr[0].lo) || e > rget(arr[n - 1].hi)) return false;
    int i = span_lower_bound_hi(arr, n, a);
    return i < n && rget(arr[i].lo) <= a && rget(arr[i].hi) >= e;
}
/* PAGE_GUARD on memory that has no region: stacks of host threads (a console handler runs on one), whatever else the
 * host mapped. VirtualProtect notes the range and the protection behind the guard here (mem_lock), so that the
 * first touch lifts it like any other guard page. Bug: such pages were made inaccessible and stayed so (no
 * region to take the guard from): every later access was an access violation, also malloc's own in the page. */
struct host_guard { uintptr_t lo, hi; DWORD prot; };
static vm_span_tab<host_guard, 128> hguard_tab;
static auto &hguard = hguard_tab.data;
static auto &nhguard = hguard_tab.count;
static int vm_host_guards;   /* atomic: live count of active hguard ranges */
/* the pages whose guard a fault took off last, with their protection since: a second thread's fault there is retried. lift: which one this was */
static struct { uintptr_t page; DWORD prot; unsigned lift; } hguard_lifted[4]; static unsigned hguard_nlifted;
/* Guest-applied PAGE_NOACCESS on committed host memory (stack/heap, outside regions[]): kept separate from
 * hguard[] so SIGSEGV never treats PAGE_NOACCESS as a one-shot guard, while VirtualQuery reports MEM_COMMIT |
 * PAGE_NOACCESS and VirtualProtect can restore access later (distinguishing it from Linux PROT_NONE reserves). */
struct host_noacc { uintptr_t lo, hi; };
static vm_span_tab<host_noacc, 256> hnoacc_tab;
static auto &hnoacc = hnoacc_tab.data;
static auto &nhnoacc = hnoacc_tab.count;
static int vm_host_noacc;   /* atomic: live count of active hnoacc ranges */
/* Pages evicted from the working set by VirtualProtect(PAGE_NOACCESS) -> accessible protection: kept
 * PROT_NONE until first touch (tt_vm_fault / tt_vm_ws_materialize restores real prot) so QueryWorkingSetEx reports Valid=0. */
static vm_span_tab<host_noacc, 256> ws_evict_tab;
static auto &ws_evict = ws_evict_tab.data;
static auto &nws_evict = ws_evict_tab.count;
static inline void span_copy_elem(host_noacc &dst, const host_noacc &src)
{
    rput(dst.lo, rget(src.lo));
    rput(dst.hi, rget(src.hi));
}
static inline void span_copy_elem(host_guard &dst, const host_guard &src)
{
    rput(dst.lo, rget(src.lo));
    rput(dst.hi, rget(src.hi));
    rput(dst.prot, rget(src.prot));
}
template <class T, int InitCap, class OomFn>
static void span_remove_locked(vm_span_tab<T, InitCap> &tab, uintptr_t a, uintptr_t e, int *live_atomic, OomFn &&on_split_oom)
{
    int n = rget(tab.count);
    if (!n || a >= e) return;
    T *arr = tab.data;
    if (e <= rget(arr[0].lo) || a >= rget(arr[n - 1].hi)) return;
    int k = span_lower_bound_hi(arr, n, a);
    if (k >= n || rget(arr[k].lo) >= e) return;
    uintptr_t glo = rget(arr[k].lo), ghi = rget(arr[k].hi);
    if (glo < a && e < ghi) {
        if (tab.ensure_locked(n + 1)) {
            arr = tab.data;
            for (int j = n; j > k + 1; j--) span_copy_elem(arr[j], arr[j - 1]);
            span_copy_elem(arr[k + 1], arr[k]);
            rput(arr[k].hi, a);
            rput(arr[k + 1].lo, e);
            rput(arr[k + 1].hi, ghi);
            n++;
            rput(tab.count, n);
            __atomic_store_n(live_atomic, n, __ATOMIC_RELEASE);
        } else {
            T saved = arr[k];
            rput(arr[k].hi, a);
            on_split_oom(e, ghi, saved);
        }
        return;
    }
    if (glo < a) { rput(arr[k].hi, a); k++; }
    int del_start = k;
    while (k < n && rget(arr[k].hi) <= e) k++;
    if (k < n && rget(arr[k].lo) < e) rput(arr[k].lo, e);
    int drop = k - del_start;
    if (drop > 0) {
        for (int j = del_start; j < n - drop; j++) span_copy_elem(arr[j], arr[j + drop]);
        n -= drop;
        rput(tab.count, n);
        __atomic_store_n(live_atomic, n, __ATOMIC_RELEASE);
    }
}
template <int InitCap>
static bool span_add_coalesced_locked(vm_span_tab<host_noacc, InitCap> &tab, uintptr_t a, uintptr_t e, int *live_atomic)
{
    if (a >= e) return true;
    int n = rget(tab.count);
    host_noacc *arr = tab.data;
    int lo_i = span_lower_bound_hi_ge(arr, n, a);
    int hi_i = lo_i;
    while (hi_i < n && rget(arr[hi_i].lo) <= e) hi_i++;
    if (hi_i > lo_i) {
        uintptr_t nlo = rget(arr[lo_i].lo), nhi = rget(arr[hi_i - 1].hi);
        if (nlo < a) a = nlo;
        if (nhi > e) e = nhi;
        rput(arr[lo_i].lo, a);
        rput(arr[lo_i].hi, e);
        int drop = hi_i - lo_i - 1;
        if (drop > 0) {
            for (int j = lo_i + 1; j < n - drop; j++) span_copy_elem(arr[j], arr[j + drop]);
            n -= drop;
            rput(tab.count, n);
            __atomic_store_n(live_atomic, n, __ATOMIC_RELEASE);
        }
        return true;
    }
    if (!tab.ensure_locked(n + 1)) return false;
    arr = tab.data;
    for (int j = n; j > lo_i; j--) span_copy_elem(arr[j], arr[j - 1]);
    rput(arr[lo_i].lo, a);
    rput(arr[lo_i].hi, e);
    n++;
    rput(tab.count, n);
    __atomic_store_n(live_atomic, n, __ATOMIC_RELEASE);
    return true;
}
/* What is touched must be known only to a program that asks (tt_vm_page_ws_evicted). While QueryWorkingSetEx
 * is actively used, high 32 bits keep per-page tracking exact; once they decay to 0, low 32 bits count faults
 * to coalesce by 64 KiB after WS_EXACT and switch to zero-fault direct mprotect after WS_DIRECT (PH1-VML-03). */
alignas(8) static uint64_t vm_ws_state;   /* atomic: (exact_budget << 32) | faults_noask */
static constexpr uint32_t WS_EXACT = 64;
static constexpr uint32_t WS_DIRECT = 128;
static constexpr uint32_t WS_EXACT_WINDOW = 128;
static constexpr uint64_t WS_EXACT_RESET = (uint64_t)WS_EXACT_WINDOW << 32;
static WINAPI inline bool vm_ws_direct_mode(void)
{
    uint64_t s = __atomic_load_n(&vm_ws_state, __ATOMIC_RELAXED);
    return (s >> 32) == 0 && (uint32_t)s >= WS_DIRECT;
}
static int win_to_prot_cow(DWORD p, bool cow_ro);
static void ws_evict_restore_range_locked(uintptr_t a, uintptr_t e)
{
    for (uintptr_t p = a; p < e; ) {
        region_node *n = region_find((void *)p);
        if (!n) { p += 4096; continue; }
        uintptr_t re = (uintptr_t)(n->r.base + n->r.size);
        uintptr_t seg_end = re < e ? re : e;
        if (seg_end <= p) break;
        if (n->r.state == MEM_COMMIT) {
            bool dirty = (n->r.flags & 64) != 0;
            bool cow_ro = (n->r.type == 0x40000 || n->r.type == MEM_IMAGE) && !dirty;
            tt_eos_pre_p3_mprotect((void *)p, seg_end - p, win_to_prot_cow(n->r.prot, cow_ro));
        }
        p = seg_end;
    }
}
static int ws_evict_find(uintptr_t a) { return span_find(ws_evict_tab, a); }
static WINAPI inline bool ws_evict_overlaps_locked_ms(uintptr_t a, uintptr_t e) { return span_overlaps(ws_evict_tab, a, e); }
static bool ws_evict_overlaps_locked(uintptr_t a, uintptr_t e) { return ws_evict_overlaps_locked_ms(a, e); }
static bool ws_evict_covers_locked(uintptr_t a, uintptr_t e) { return span_covers(ws_evict_tab, a, e); }
static void ws_evict_remove_locked(uintptr_t a, uintptr_t e)
{
    span_remove_locked(ws_evict_tab, a, e, &vm_ws_evicted, [](uintptr_t lo, uintptr_t hi, const host_noacc &) {
        /* OOM on middle split: immediately restore real mprotect on tail [lo, hi) so it never stays PROT_NONE untracked. */
        ws_evict_restore_range_locked(lo, hi);
    });
}
static bool ws_evict_add_locked(uintptr_t a, uintptr_t e)
{
    if (!span_add_coalesced_locked(ws_evict_tab, a, e, &vm_ws_evicted)) return false;
    vm_changed();   /* (another process that cached "nothing to read there" asks again: only we can fill it) */
    return true;
}
/* QueryWorkingSetEx on Linux THP & page-cache views (FW-4): when mincore() reports 1, a page is NOT in this process's
 * working set if it has no PTE at all (!PAGE_IS_PRESENT: unaligned shmem/file page-cache huge folio) or is an untouched
 * all-zero 4 KB subpage of a 2 MB huge page (PAGE_IS_HUGE). Sequential scans cache the PAGEMAP_SCAN run up to 2 MB. */
static bool ws_page_all_zero(uintptr_t p)
{
    alignas(8) uint64_t buf[32];
    for (size_t off = 0; off < 4096; off += sizeof buf) {
        if (!tt_peek_copy(buf, (const void *)(p + off), sizeof buf)) return false;
        uint64_t acc = 0;
        for (uint64_t w : buf) acc |= w;
        if (acc) return false;
    }
    return true;
}
static bool ws_page_not_resident(uintptr_t p)
{
    int fd = pagemap_open();
    if (fd < 0) return false;
    enum : uint8_t { WS_SMALL = 0, WS_HUGE = 1, WS_ABSENT = 2 };
    static __thread uintptr_t last_p = 1, run_lo = 0, run_hi = 0;
    static __thread uint64_t last_gen = 0;
    static __thread uint8_t last_kind = WS_SMALL;
    const uint64_t gen = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
    uint8_t kind;
    if (!(gen & 1) && p == last_p + 4096 && gen == last_gen && p >= run_lo && p < run_hi) {
        last_p = p;
        kind = last_kind;
    } else {
        uintptr_t end = (p & ~(uintptr_t)(HUGE_SIZE - 1)) + HUGE_SIZE;
        if (end <= p) {
            if (p > ~(uintptr_t)0xFFF) return false;
            end = p + 4096;
        }
        struct page_region reg = {};
        struct pm_scan_arg arg = {};
        arg.size = sizeof arg;
        arg.start = p; arg.end = end;
        arg.vec = (uint64_t)(uintptr_t)&reg; arg.vec_len = 1;
        arg.category_mask = PAGE_IS_PRESENT;
        arg.return_mask = PAGE_IS_PRESENT | PAGE_IS_HUGE;
        int r;
        do { r = ioctl(fd, PAGEMAP_SCAN, &arg); } while (r < 0 && errno == EINTR);
        if (r < 0) return false;
        const uint64_t gen2 = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
        if (r > 0 && reg.start == p) {
            kind = (reg.categories & PAGE_IS_HUGE) ? WS_HUGE : WS_SMALL;
            if (!(gen & 1) && gen2 == gen) {
                last_p = p;
                last_gen = gen;
                last_kind = kind;
                run_lo = p;
                run_hi = (uintptr_t)reg.end;
            } else {
                run_hi = 0;
            }
        } else {
            /* Never cache WS_ABSENT across calls: a plain guest touch can populate the next page without bumping vm_region_gen. */
            kind = WS_ABSENT;
            run_hi = 0;
        }
    }
    if (kind == WS_ABSENT) return true;
    return kind == WS_HUGE && ws_page_all_zero(p);
}
bool tt_vm_page_ws_evicted(const void *va)
{
    if (__atomic_load_n(&vm_ws_state, __ATOMIC_RELAXED) != WS_EXACT_RESET)
        __atomic_store_n(&vm_ws_state, WS_EXACT_RESET, __ATOMIC_RELAXED);
    uintptr_t p = (uintptr_t)va & ~(uintptr_t)0xFFF;
    bool ev = false, guarded = false;
    auto look = [&] {
        ev = __atomic_load_n(&vm_ws_evicted, __ATOMIC_ACQUIRE) && ws_evict_find(p) >= 0;
        if (ev) return true;
        if (region_node *n = region_find((void *)p)) guarded = (rget(n->r.prot) & 0x101) != 0;
        else if (__atomic_load_n(&vm_host_guards, __ATOMIC_ACQUIRE) != 0) guarded = hguard_find(p) >= 0;
        return true;
    };
    if (!vm_read(look)) { mem_lock_enter(); look(); mem_lock_leave(false); }
    if (ev) return true;
    if (guarded) return false;
    return ws_page_not_resident(p);
}
/* (mem_lock) gives all of [lo, hi) that is out of the working set the access the table has for it */
static bool ws_open_locked(uintptr_t lo, uintptr_t hi)
{
    int n = rget(nws_evict);
    if (!n || lo >= hi) return false;
    const host_noacc *arr = ws_evict;
    if (hi <= rget(arr[0].lo) || lo >= rget(arr[n - 1].hi)) return false;
    int k = span_lower_bound_hi(arr, n, lo);
    if (k >= n || rget(arr[k].lo) >= hi) return false;
    for (; k < n && rget(arr[k].lo) < hi; k++) {
        uintptr_t glo = rget(arr[k].lo), ghi = rget(arr[k].hi);
        uintptr_t s = glo > lo ? glo : lo, t = ghi < hi ? ghi : hi;
        if (s < t) ws_evict_restore_range_locked(s, t);
    }
    ws_evict_remove_locked(lo, hi);
    return true;
}
/* up to 64 KiB of private memory: pages that were never touched are out of the working set by themselves (mincore, as K32QueryWorkingSetEx asks) */
static __attribute__((noinline)) bool any_resident(void *a, size_t len)
{
    unsigned char in[16] = {};
    if (mincore(a, len, in)) return true;
    for (unsigned char c : in) if (c & 1) return true;
    return false;
}
static bool rview_materialize(uintptr_t lo, uintptr_t hi);
/* The pages of [addr, addr+len) that the program may use and that only a fault would give to the host: a system call into
 * program memory fails there with EFAULT. True when something changed. */
bool tt_vm_ws_materialize(const void *addr, size_t len)
{
    if (!len) return false;
    uintptr_t a = (uintptr_t)addr, end = a + len;
    if (end < a) return false;
    uintptr_t lo = a & ~(uintptr_t)0xFFF, hi = (end + 0xFFF) & ~(uintptr_t)0xFFF;
    if (hi < lo) return false;
    bool any = rview_materialize(lo, hi);
    if (!__atomic_load_n(&vm_ws_evicted, __ATOMIC_ACQUIRE)) return any;
    bool hit = true;   /* without the lock first: a datagram socket asks before every receive */
    if (vm_read([&] { hit = ws_evict_overlaps_locked(lo, hi); return true; }) && !hit) return any;
    mem_lock_enter();
    vm_busy_wait_locked(lo, hi);
    if (ws_open_locked(lo, hi)) any = true;
    mem_lock_leave();
    return any;
}
static int hnoacc_find(uintptr_t a) { return span_find(hnoacc_tab, a); }
static void hnoacc_remove_locked(uintptr_t a, uintptr_t e)
{
    span_remove_locked(hnoacc_tab, a, e, &vm_host_noacc, [](uintptr_t lo, uintptr_t hi, const host_noacc &) {
        /* OOM on middle split: restore RW on tail [lo, hi) so host memory never stays untracked PROT_NONE. */
        mprotect((void *)lo, hi - lo, PROT_READ | PROT_WRITE);
    });
}
static void hnoacc_add_locked(uintptr_t a, uintptr_t e)
{
    (void)span_add_coalesced_locked(hnoacc_tab, a, e, &vm_host_noacc);
}
static int hguard_find(uintptr_t a) { return span_find(hguard_tab, a); }
/* [a, e) is no longer guarded (the pages are the caller's business) */
static void hguard_remove_locked(uintptr_t a, uintptr_t e)
{
    span_remove_locked(hguard_tab, a, e, &vm_host_guards, [](uintptr_t lo, uintptr_t hi, const host_guard &g) {
        mprotect((void *)lo, hi - lo, win_to_prot(g.prot));   /* OOM on split: give up tail guard, never leave it stuck PROT_NONE */
    });
}
/* [a, e) is disjoint from existing hguard spans (caller removed [a, e) first); coalesce touching spans with matching prot. */
static bool hguard_add_locked(uintptr_t a, uintptr_t e, DWORD prot)
{
    if (a >= e) return true;
    int n = rget(nhguard);
    host_guard *arr = hguard;
    int pos = span_lower_bound_hi(arr, n, a);
    bool merge_l = (pos > 0 && rget(arr[pos - 1].hi) == a && rget(arr[pos - 1].prot) == prot);
    bool merge_r = (pos < n && rget(arr[pos].lo) == e && rget(arr[pos].prot) == prot);
    if (merge_l && merge_r) {
        rput(arr[pos - 1].hi, rget(arr[pos].hi));
        for (int j = pos; j < n - 1; j++) span_copy_elem(arr[j], arr[j + 1]);
        n--;
        rput(nhguard, n);
        __atomic_store_n(&vm_host_guards, n, __ATOMIC_RELEASE);
        return true;
    }
    if (merge_l) { rput(arr[pos - 1].hi, e); return true; }
    if (merge_r) { rput(arr[pos].lo, a); return true; }
    if (!hguard_tab.ensure_locked(n + 1)) return false;
    arr = hguard;
    for (int j = n; j > pos; j--) span_copy_elem(arr[j], arr[j - 1]);
    rput(arr[pos].lo, a);
    rput(arr[pos].hi, e);
    rput(arr[pos].prot, prot);
    n++;
    rput(nhguard, n);
    __atomic_store_n(&vm_host_guards, n, __ATOMIC_RELEASE);
    return true;
}
/* VirtualProtect (mem_lock held): lifted pages in [a, e) have the protection prot now, 0: a guard again */
static __attribute__((noinline)) void hguard_lifted_protect(uintptr_t a, uintptr_t e, DWORD prot)
{
    for (auto &l : hguard_lifted) if (l.page >= a && l.page < e) { if (prot) l.prot = prot; else l.page = 0; }
}
/* PAGE_GUARD (mem_lock held): the page at a is a guard page: the guard is lifted (one page, as on Windows) */
static bool guard_consume_locked(uintptr_t a)
{
    region_node *n = region_find((void *)a);
    if (!n) {
        int k = hguard_find(a);
        if (k < 0) return false;
        uintptr_t page = a & ~(uintptr_t)0xFFF;
        const DWORD prot = hguard[k].prot;
        mprotect((void *)page, 4096, win_to_prot(prot));
        hguard_remove_locked(page, page + 4096);
        hguard_nlifted++;
        hguard_lifted[hguard_nlifted % 4] = { page, prot, hguard_nlifted };
        return true;
    }
    if (n->r.state != MEM_COMMIT || !(n->r.prot & 0x100)) return false;
    uint8_t *page = (uint8_t *)(a & ~(uintptr_t)0xFFF);
    DWORD np = n->r.prot & ~0x100u;
    bool cow_ro = (n->r.type == 0x40000 || n->r.type == MEM_IMAGE) && !(n->r.flags & 64);
    mprotect(page, 4096, win_to_prot_cow(np, cow_ro));
    region_set_single_locked(n, page, 4096, np);
    return true;
}
/* (mem_lock held, in a fault) The guard page at a was just lifted. When it lies in the thread's stack as its TEB
 * describes it (DeallocationStack..StackBase: also a stack the program reserved itself and switched to), Windows
 * grows the stack instead of raising STATUS_GUARD_PAGE_VIOLATION: the page below becomes the new guard whatever
 * it was (reserved, or committed: a program that re-arms a guard on its stack; W19-25), StackLimit moves down, the access
 * is retried. (Bug: the exception was raised, and its frame could not be written to the uncommitted stack.)
 * 1: grown. 2: the guard reached the room the stack keeps for its overflow (stack_room): that is committed, all but
 * the lowest page, StackLimit moves there and the program gets STATUS_STACK_OVERFLOW. 0: not this thread's stack.
 * The armed zone of a stack Titania made counts as the next guard (its overflow is tt_vm_fault's code 2).
 * Windows 11 has three guard pages below the committed part (WOW64: two), also after the stack has grown (recorded:
 * q1440.place.*): the touched one becomes part of the stack with those above it, and the missing ones are set below. */
static constexpr uintptr_t STACK_GUARD = TT_64 ? 0x3000u : 0x2000u;
/* Windows keeps max(TEB.GuaranteedStackBytes, 2 pages; 1 on i386) above the lowest page. The frames of Titania's
 * dispatcher are larger than the kernel's and ntdll's, so a stack that is not small keeps more (bug: the handlers
 * of an overflow did not fit, the process ended) - unless sp is far above (a probe down to the limit, as Wine's and
 * Microsoft's tests make: the handlers run at sp). */
static uintptr_t stack_room(tt_thread *t, uintptr_t lo, uintptr_t hi, uintptr_t sp)
{
    uintptr_t room = (hi - lo) / 4, most = 0x7000, least = TT_64 ? 0x2000 : 0x1000, want = *(uint32_t *)(t->teb + TEB_GuaranteedStackBytes);
    if (room > most) room = most;
    if (sp < lo || sp >= lo + room + 0x10000) room = least;
    if (room < least) room = least;
    if (room < want && want < hi - lo) room = want;
    return (room + 0xFFF) & ~(uintptr_t)0xFFF;
}
/* the runtime's code came below a stack that was used up before the call: the program has had its overflow and its handler
 * makes calls. It is not told again when the call returns (tt_stack_end_quiet) */
static __thread bool stack_end_told;
static __thread bool stack_end_lost;   /* used up by the runtime's code, but the return to the program was not found (code without CFI): it is not told */
__thread uintptr_t tt_stack_room_of;             /* the stack whose room this thread is using (a fiber switch sets both) */
__thread uintptr_t tt_stack_room_floor;          /* and where that ends */
/* (mem_lock) pages from the end of a stack or its room, closed until a call needs them again */
static void stack_close_locked(uintptr_t from, uintptr_t to)
{
    if (from < to && region_find((void *)from) && mprotect((void *)from, to - from, PROT_NONE) == 0) region_set((uint8_t *)from, to - from, 0, MEM_RESERVE);
}
/* (mem_lock) the room of the stack at lo: where it starts, or lo */
static uintptr_t stack_floor_locked(uintptr_t lo)
{
    region_node *n = region_find((void *)(lo - 1));
    return n && (n->r.flags & REG_F_STACK_ROOM) ? (uintptr_t)n->r.alloc_base : lo;
}
/* (mem_lock) The last part of the room as far as to: an overflow before this one opened it, from here on it is asked for page by page again */
static void stack_last_close(uintptr_t lo, uintptr_t to)
{
    const uintptr_t floor = stack_floor_locked(lo), last = floor + 0x1000 + TT_STACK_ROOM_LAST;
    if (floor != lo && !stack_end_told) stack_close_locked(floor + 0x1000, to < last ? to & ~(uintptr_t)0xFFF : last);
}
/* The end of the told part, closed until a call needs more: its lowest page, or with all of it committed the page below */
static uintptr_t stack_wall(tt_thread *t, uintptr_t lo)
{
    const tt_win_stack *ws = tt_win_stack_of(t);
    return *(uintptr_t *)(t->teb + TEB_StackLimit) <= lo || (lo == (uintptr_t)ws->base && ws->commit >= ws->size) ? lo - 0x1000 : lo;
}
static int stack_grow_locked(tt_thread *t, uintptr_t a, uintptr_t sp)
{
    if (!t || !t->teb) return 0;
    uintptr_t page = a & ~(uintptr_t)0xFFF, next = page - 0x1000;
    uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), hi = *(uintptr_t *)(t->teb + TEB_StackBase);
    if (page < lo || page >= hi) return 0;
    /* (an opened zone has no guard left) */
    if (t->stack_guard && next >= (uintptr_t)t->stack_guard && next < (uintptr_t)t->stack_guard_end) {
        *(uintptr_t *)(t->teb + TEB_StackLimit) = page;
        __atomic_store_n(&t->stack_limit, (void *)page, __ATOMIC_RELEASE);
        return 1;
    }
    /* A guard page that the program put on its own committed stack: no exception either, StackLimit goes there (recorded:
     * q1440.own.*, q1440.wave_1366.*; bug: STATUS_GUARD_PAGE_VIOLATION). Above the stack pointer Windows sets the guard
     * pages below it as well, on live frames, and the next pushes take all of it down. The host's system calls do not get
     * through those (a ReadFile into such a buffer was cut short): here it goes to the stack pointer's page at once.
     * Not when that page is not stack yet: a large frame that touches its upper part first (bug: StackLimit below reserved pages). */
    region_node *at_sp = sp >= lo && sp < page ? region_find((void *)sp) : nullptr;
    const bool live = at_sp && at_sp->r.state == MEM_COMMIT && !(at_sp->r.prot & 0x100);
    if (live) {
        page = sp & ~(uintptr_t)0xFFF; next = page - 0x1000;
        if (page < lo + 0x1000 + stack_room(t, lo, hi, sp)) return 1;
    }
    uintptr_t limit = *(uintptr_t *)(t->teb + TEB_StackLimit) & ~(uintptr_t)0xFFF;
    const uintptr_t wall = stack_wall(t, lo);
    for (uintptr_t p = page + 0x1000; !live && p < page + STACK_GUARD && p < limit && p < hi; p += 0x1000) {   /* those the touch passed over */
        region_node *r = region_find((void *)p);
        if (!r || r->r.state != MEM_COMMIT || !(r->r.prot & 0x100)) break;   /* (the next one is the program's own) */
        if (mprotect((void *)p, 4096, win_to_prot(r->r.prot & ~0x100u)) == 0)
            region_set((uint8_t *)p, 4096, r->r.prot & ~0x100u, MEM_COMMIT);
    }
    if (page < lo + 0x1000 + stack_room(t, lo, hi, sp)) {
        for (uintptr_t p = lo + 0x1000; p < page; p += 0x1000) {
            region_node *r = region_find((void *)p);
            if (!r || (r->r.state != MEM_RESERVE && !(r->r.state == MEM_COMMIT && (r->r.prot & 0x100)))) continue;
            DWORD pr = r->r.state == MEM_COMMIT ? r->r.prot & 0xFF : 0x04 /* PAGE_READWRITE */;
            if (mprotect((void *)p, 4096, win_to_prot(pr)) == 0) region_set((uint8_t *)p, 4096, pr, MEM_COMMIT);
        }
        *(uintptr_t *)(t->teb + TEB_StackLimit) = lo + 0x1000;
        __atomic_store_n(&t->stack_limit, (void *)(lo + 0x1000), __ATOMIC_RELEASE);
        stack_end_told = stack_end_lost = false;   /* a guard page here was set anew, by the program itself perhaps (the static C runtime's _resetstkoflw; bug, BKT-1: C0000005) */
        /* (that one does not close the room again; not under code that runs in there) */
        if (region_in_fault && page > wall && sp > wall + 0x1100 && stack_floor_locked(lo) != lo) stack_close_locked(wall, wall + 0x1000);
        return 2;
    }
    for (uintptr_t p = next; p >= lo + 0x1000 && p >= page - STACK_GUARD; p -= 0x1000) {
        region_node *n = region_find((void *)p);
        const bool committed = n && n->r.state == MEM_COMMIT;
        if (committed && (n->r.prot & 0x101)) continue;   /* (a guard page already, or PAGE_NOACCESS) */
        const DWORD prot = committed ? (n->r.prot & 0xFF) | 0x100 : 0x104 /* PAGE_READWRITE | PAGE_GUARD */;
        const int access = win_to_prot(prot);
        const bool closed = n && !committed && n->r.type == 0x20000;   /* (MEM_PRIVATE: a reserved page has no access already) */
        if (!n || (!committed && n->r.state != MEM_RESERVE) || (!closed && mprotect((void *)p, 4096, access) != 0)) {
            if (p == next) return 0;
            break;
        }
        region_set((uint8_t *)p, 4096, prot, MEM_COMMIT);
    }
    *(uintptr_t *)(t->teb + TEB_StackLimit) = page;
    __atomic_store_n(&t->stack_limit, (void *)page, __ATOMIC_RELEASE);
    return 1;
}
/* (mem_lock) the guard pages of the stack at lo below its committed part, over reserved pages (they have no access) */
static void stack_guard_locked(uint8_t *lo, uint8_t *lim)
{
    const size_t gap = (size_t)(lim - lo), guard = gap > STACK_GUARD ? STACK_GUARD : gap > 0x1000 ? gap - 0x1000 : gap;   /* (the lowest page stays reserved, unless it is the only one) */
    if (guard) region_set(lim - guard, guard, 0x104 /* PAGE_READWRITE | PAGE_GUARD */, MEM_COMMIT);
    __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED);
}
/* A thread's stack as Windows 11 lays one out: rsv bytes (64 KiB steps) at *base, the highest com (pages) of them committed,
 * the guard pages below those; wholly committed: no guard page.
 * room: that many bytes more below it, an allocation of its own that the program is told nothing of. The code of the runtime
 * and of the host's libraries runs on the program's stacks too, and may need far more than the 1 MB of most programs (a
 * graphics driver's shader compiler): that code alone goes on there (tt_vm_stack_host). It costs nothing until then. */
NTSTATUS tt_vm_stack_alloc(void **base, SIZE_T rsv, SIZE_T com, ULONG_PTR zero_bits, SIZE_T room)
{
    extern NTSTATUS tt_nt_allocate_virtual_memory_internal(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
    const HANDLE self = (HANDLE)(LONG_PTR)-1;
    void *raw = nullptr;
    SIZE_T all = rsv + room, sz = com;
    if (all < rsv || all > tt_max_app_address()) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY, not Nt...'s STATUS_INVALID_PARAMETER */
    if (NTSTATUS st = tt_nt_allocate_virtual_memory_internal(self, &raw, zero_bits, &all, MEM_RESERVE, 0x04 /* PAGE_READWRITE */)) return st;
    uint8_t *lo = (uint8_t *)raw + room, *lim = lo + rsv - com;
    void *at = lim;
    if (NTSTATUS st = tt_nt_allocate_virtual_memory_internal(self, &at, 0, &sz, MEM_COMMIT, 0x04)) {
        tt_virtual_free(raw, 0, MEM_RELEASE);
        return st;
    }
    mem_lock_enter();
    if (region_node *n = region_find(raw); room && n) {   /* two allocations from here on */
        region r = n->r;
        region_erase(n);
        region_insert((region){ (uint8_t *)raw, (uint8_t *)raw, room, 0, r.type, r.alloc_prot, MEM_RESERVE, REG_F_STACK_ROOM });
        if (lim > lo) region_insert((region){ lo, lo, (size_t)(lim - lo), 0, r.type, r.alloc_prot, MEM_RESERVE, 0 });
        if (region_node *ln = region_find(lim)) {
            vm_mark_dirty(region_is_static(ln->r.type, ln->r.prot));
            rput(ln->r.alloc_base, lo);
        }
    }
    stack_guard_locked(lo, lim);
    mem_lock_leave();
    *base = lo;
    return 0;
}
/* The lowest address that the runtime's code may use of the stack at lo */
extern "C" uintptr_t tt_vm_stack_floor(uintptr_t lo)
{
    uintptr_t f = lo;
    auto look = [&] {
        region_node *n = lo ? region_find((void *)(lo - 1)) : nullptr;
        f = n && (rget(n->r.flags) & REG_F_STACK_ROOM) ? (uintptr_t)rget(n->r.alloc_base) : lo;
        return true;
    };
    if (!vm_read(look)) { mem_lock_enter(); look(); mem_lock_leave(false); }
    return f;
}
void tt_vm_stack_free(void *base)
{
    uintptr_t f = tt_vm_stack_floor((uintptr_t)base);
    tt_virtual_free(base, 0, MEM_RELEASE);
    if (f != (uintptr_t)base) tt_virtual_free((void *)f, 0, MEM_RELEASE);
}
/* The stack at lo as it was before its thread ran, com bytes committed: what the loader's code used of it before the
 * program's first function is not the program's use. Nothing below is alive. */
void tt_vm_stack_trim(uint8_t *lo, uint8_t *lim)
{
    if (tt_virtual_free(lo, (SIZE_T)(lim - lo), MEM_DECOMMIT)) return;
    mem_lock_enter();
    stack_guard_locked(lo, lim);
    mem_lock_leave();
}
static void stack_wall_close(tt_thread *t, uintptr_t lo)
{
    const uintptr_t wall = stack_wall(t, lo);
    mem_lock_enter();
    stack_close_locked(wall, wall + 0x1000);
    mem_lock_leave();
}
/* (mem_lock, or in vm_read) Where the committed part of a stack starts, from a reserved or guard page of it on. StackLimit may lie
 * higher, above a guard page of the program's (maybe_shrink_stack_limit; bugs: that guard page was opened with the rest; with it
 * used up by another thread, a large frame of the runtime's code ended the process) */
static uintptr_t stack_committed_from(uintptr_t page, uintptr_t hi)
{
    for (uintptr_t end; page < hi; page = end) {
        region_node *n = region_find((void *)page);
        if (!n || (rget(n->r.state) != MEM_RESERVE && !(rget(n->r.prot) & 0x100))) break;
        if ((end = (uintptr_t)rget(n->r.base) + rget(n->r.size)) <= page) break;   /* (vm_read reads again) */
    }
    return page;
}
static void __attribute__((noinline, cold)) mem_stack_defer_reconcile_post(void)
{
    mem_lock_enter();
    mem_stack_defer_reconcile_locked();
    mem_lock_release(true);
}
static void __attribute__((noinline, cold)) mem_stack_defer_reconcile_locked(void)
{
    while (uintptr_t page = __atomic_exchange_n(&mem_stack_defer_page, 0, __ATOMIC_ACQ_REL)) {
        tt_thread *t = __atomic_load_n(&mem_stack_defer_t, __ATOMIC_RELAXED);
        uintptr_t sp = __atomic_load_n(&mem_stack_defer_sp, __ATOMIC_RELAXED);
        for (uintptr_t &own : mem_stack_own) {
            const uintptr_t p = __atomic_exchange_n(&own, 0, __ATOMIC_RELAXED);
            if (!p) continue;
            region_node *n = region_find((void *)p);
            if (n && n->r.state == MEM_COMMIT && (n->r.prot & 0x100)) {
                const DWORD prot = n->r.prot & ~0x100u;   /* the guard is used up, as on Windows when the call returns to that page */
                const int host = win_to_prot(prot), rw = PROT_READ | PROT_WRITE;
                if (host != rw && (host & rw) == rw) mprotect((void *)p, 0x1000, host);   /* (never less than this code needs to go on) */
                region_set((uint8_t *)p, 0x1000, prot, MEM_COMMIT);
                if (t && t->teb) {
                    const uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack);
                    const uintptr_t hi = *(uintptr_t *)(t->teb + TEB_StackBase);
                    if (lo && p >= lo && p < hi && p < lo + 0x1000 + stack_room(t, lo, hi, sp)) {
                        region_in_fault = true;
                        stack_grow_locked(t, p, sp);
                        region_in_fault = false;
                    }
                }
            } else if (!n) {
                int k = hguard_find(p);
                if (k >= 0) {
                    const int host = win_to_prot(hguard[k].prot), rw = PROT_READ | PROT_WRITE;
                    if (host != rw && (host & rw) == rw) mprotect((void *)p, 0x1000, host);
                    hguard_remove_locked(p, p + 0x1000);
                }
            }
        }
        if (page == 1) continue;
        if (!t || !t->teb) continue;
        uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack);
        uintptr_t hi = *(uintptr_t *)(t->teb + TEB_StackBase);
        uintptr_t limit = *(uintptr_t *)(t->teb + TEB_StackLimit) & ~(uintptr_t)0xFFF;
        if (!lo || lo >= hi || limit > hi) continue;
        const uintptr_t top = stack_committed_from(page, hi);
        for (uintptr_t p = top; p < limit; ) {   /* the program's guard pages that were opened with it */
            region_node *r = region_find((void *)p);
            if (!r) break;
            if (r->r.state == MEM_COMMIT && (r->r.prot & 0x100)) mprotect(r->r.base, r->r.size, win_to_prot(r->r.prot));
            p = (uintptr_t)r->r.base + r->r.size;
        }
        limit = top;
        /* Keep at least 8 KiB writable below our own frame before placing the new PAGE_GUARD. */
        uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
        if (cur_sp >= lo + 0x1000 && cur_sp < hi) {
            uintptr_t need = cur_sp > lo + 0x2000u ? ((cur_sp - 0x2000u) & ~(uintptr_t)0xFFF) : (lo + 0x1000u);
            if (need < lo + 0x1000) need = lo + 0x1000;
            if (need < page) page = need;
        }
        if (page < lo + 0x1000) {   /* (tt_vm_stack_host opened the room below, too) */
            const uintptr_t low = (cur_sp < sp ? cur_sp : sp) - 0x100;
            stack_last_close(lo, page < low ? page : low);
            region_set((uint8_t *)page, lo + 0x1000 - page, 0x04 /* PAGE_READWRITE */, MEM_COMMIT);
            page = lo + 0x1000;
        }
        if (page >= limit) continue;
        region_node *n = region_find((void *)page), *g = region_find((void *)(limit - 1));
        if (n && g && g->r.state == MEM_COMMIT && (g->r.prot & 0x100) &&
            n->r.alloc_base == g->r.alloc_base &&
            (n->r.state == MEM_RESERVE || n->r.state == MEM_COMMIT) &&
            mprotect((void *)page, limit - page, PROT_READ | PROT_WRITE) == 0) {
            region_set((uint8_t *)page, limit - page, 0x04 /* PAGE_READWRITE */, MEM_COMMIT);
            stack_grow_locked(t, page, sp);
        }
    }
}
/* Host code touched the reserved part of a stack the program made itself, below its guard page: the frame of a host
 * function may be larger than a page and then skips the guard, which no Windows API does (bug: a fatal host fault,
 * the program saw nothing wrong in its small stack). The stack is committed down to the touched page and the guard
 * set again below that. Asked by the fault handlers for host code only: the program's own code that skips its guard
 * gets the access violation, as on Windows. Below a thread's stack such code goes on in the room that tt_vm_stack_alloc
 * keeps for it, each time twice as far. 0: not that; 1: go on; 2: go on, and the stack is at its end; 3: as 2, in the last part of
 * the room, and the program does not have its overflow yet. */
extern "C" int tt_vm_stack_host(tt_thread *t, void *addr, uintptr_t sp)
{
    if (!t || !t->teb || !__atomic_load_n(&vm_guards, __ATOMIC_RELAXED)) return 0;
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF, limit = *(uintptr_t *)(t->teb + TEB_StackLimit) & ~(uintptr_t)0xFFF;
    uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), hi = *(uintptr_t *)(t->teb + TEB_StackBase);
    if (!lo || lo >= hi || limit > hi) return 0;
    const bool mine = mem_lock_held, below = page < lo + 0x1000;
    uintptr_t floor = lo, last = lo, touched = page;
    if (page >= limit) {
        /* VirtualProtect took the page that this code runs on (a guard page the program sets where its own stack pointer is;
         * bug: a fatal host fault). Windows' kernel has a stack of its own. Open until mem_lock_leave */
        if (!mine || page >= hi || sp < lo || sp >= hi || page + 0x1000 < (sp & ~(uintptr_t)0xFFF)) return 0;
        for (uintptr_t &own : mem_stack_own) {
            if (__atomic_load_n(&own, __ATOMIC_RELAXED)) continue;
            if (mprotect((void *)page, 0x1000, PROT_READ | PROT_WRITE) != 0) return 0;
            __atomic_store_n(&own, page, __ATOMIC_RELAXED);
            __atomic_store_n(&mem_stack_defer_t, t, __ATOMIC_RELAXED);
            __atomic_store_n(&mem_stack_defer_sp, sp, __ATOMIC_RELAXED);
            if (!__atomic_load_n(&mem_stack_defer_page, __ATOMIC_RELAXED)) __atomic_store_n(&mem_stack_defer_page, 1, __ATOMIC_RELEASE);
            return page < lo + 0x1000 + stack_room(t, lo, hi, sp) ? 2 : 1;
        }
        return 0;
    }
    if (below) {
        /* (with the lock the table may be half changed: every room has at least TT_STACK_ROOM_LEAST) */
        floor = !mine ? tt_vm_stack_floor(lo) : tt_stack_room_of == lo ? tt_stack_room_floor : lo == (uintptr_t)tt_win_stack_of(t)->base ? lo - TT_STACK_ROOM_LEAST : lo;
        if (floor == lo || page < floor + 0x1000 || sp < floor || sp > hi) return 0;
        if (!mine) { tt_stack_room_of = lo; tt_stack_room_floor = floor; }
        const uintptr_t more = lo - page + 0xF000;
        last = floor + 0x1000 + TT_STACK_ROOM_LAST;
        touched = page;
        if (page >= last) page = page - last > more ? page - more : last;
    }
    if (mine) {
        /* Host stack growth while this thread holds mem_lock: open pages with async-signal-safe mprotect
         * and defer regions[] + PAGE_GUARD + TEB.StackLimit reconciliation to mem_lock_leave(). */
        if (t->stack_guard && (uintptr_t)t->stack_guard >= lo && (uintptr_t)t->stack_guard < hi) return 0;
        if (!below) {
            if (sp < lo || sp > hi) return 0;
            uintptr_t sp_page = sp & ~(uintptr_t)0xFFF;
            if (page < sp_page && sp_page - page > 0x10000u) return 0;
        }
        uintptr_t cur_def = __atomic_load_n(&mem_stack_defer_page, __ATOMIC_RELAXED);
        uintptr_t top_to_open = cur_def > 1 ? cur_def : limit > lo + 0x1000 || !below ? limit : lo + 0x1000;   /* (a used up stack: the page at lo is closed) */
        if (page >= top_to_open) return 0;
        if (mprotect((void *)page, top_to_open - page, PROT_READ | PROT_WRITE) != 0) return 0;
        __atomic_store_n(&mem_stack_defer_t, t, __ATOMIC_RELAXED);
        __atomic_store_n(&mem_stack_defer_sp, sp, __ATOMIC_RELAXED);
        __atomic_store_n(&mem_stack_defer_page, page, __ATOMIC_RELEASE);
        return page < lo + 0x1000 + stack_room(t, lo, hi, sp) ? 2 : 1;
    }
    auto below_guard = [&](region_node *n, region_node *g) {
        return n && g && rget(n->r.state) == MEM_RESERVE && rget(g->r.state) == MEM_COMMIT && (rget(g->r.prot) & 0x100) && rget(n->r.alloc_base) == rget(g->r.alloc_base);
    };
    if (below) {
        mem_lock_enter();
        region_in_fault = true;
        /* the rest of the told part, all of it used up now; then the room */
        const uintptr_t top = limit > lo + 0x1000 ? stack_committed_from(lo + 0x1000, limit) : lo;
        if (top > lo + 0x1000 && mprotect((void *)(lo + 0x1000), top - lo - 0x1000, PROT_READ | PROT_WRITE) == 0) {
            region_set((uint8_t *)lo + 0x1000, top - lo - 0x1000, 0x04 /* PAGE_READWRITE */, MEM_COMMIT);
            *(uintptr_t *)(t->teb + TEB_StackLimit) = lo + 0x1000;
            __atomic_store_n(&t->stack_limit, (void *)(lo + 0x1000), __ATOMIC_RELEASE);
        }
        if (!t->so_slot) stack_end_told = limit == lo + 0x1000 && !stack_end_lost;
        stack_last_close(lo, touched < sp - 0x100 ? touched : sp - 0x100);
        const bool ok = mprotect((void *)page, lo + 0x1000 - page, PROT_READ | PROT_WRITE) == 0;
        if (ok) region_set((uint8_t *)page, lo + 0x1000 - page, 0x04, MEM_COMMIT);
        region_in_fault = false;
        mem_lock_leave();
        return !ok ? 0 : touched < last && (t->so_slot || stack_end_lost) && !stack_end_told ? 3 : 2;
    }
    bool maybe = true;   /* mem_lock only when there is something to commit */
    auto committed = [&] { limit = stack_committed_from(page, hi); return limit > page; };
    if (vm_read([&] { maybe = committed() && below_guard(region_find((void *)page), region_find((void *)(limit - 1))); return true; }) && !maybe) return 0;
    int done = 0;
    mem_lock_enter();
    region_in_fault = true;
    committed();
    region_node *n = region_find((void *)page), *g = region_find((void *)(limit - 1));
    if (below_guard(n, g) && mprotect((void *)page, limit - page, PROT_READ | PROT_WRITE) == 0) {
        region_set((uint8_t *)page, limit - page, 0x04 /* PAGE_READWRITE */, MEM_COMMIT);
        done = stack_grow_locked(t, page, sp) == 2 ? 2 : 1;
    }
    region_in_fault = false;
    mem_lock_leave();
    return done;
}
/* a probe that Windows makes in kernel mode or under an exception handler (IsBadReadPtr & co.) found addr
 * inaccessible: if that is a guard page, the probe has used the guard up, as on Windows, and still fails */
bool tt_vm_guard_consume(const void *addr)
{
    if (!__atomic_load_n(&vm_guards, __ATOMIC_RELAXED)) return false;
    uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    mem_lock_enter();
    vm_busy_wait_locked(pg, pg + 4096);
    region_ensure_slack_locked();
    bool r = guard_consume_locked((uintptr_t)addr);
    mem_lock_leave();
    return r;
}
/* The end of a thread's stack. Windows raises STATUS_STACK_OVERFLOW when a thread reaches the last pages of its
 * stack, while there is still room to handle it (once: _resetstkoflw re-arms it). Here the last 64 KiB of a
 * thread stack are set aside (StackLimit lies above them): no access from 8 KiB up, the zone. A fault in it
 * from the program's code opens it and is reported as the overflow; the handlers run in the zone. Below it is
 * glibc's guard: fatal.
 *
 * The runtime's own code reaches the zone first whenever the program calls an API at each level of its
 * recursion (the callee's frames are the deepest). Bug: that opened the zone silently, no overflow was ever
 * reported and the thread ran into glibc's guard (SIGSEGV). Now such a touch opens only what the runtime needs
 * (from the touched page up; the rest stays armed), and the overflow is raised when the call returns to the
 * program: the fault handler replaces the return address into the program's code (found by walking the
 * runtime's frames) with an address that cannot be executed, and the fault there is the STATUS_STACK_OVERFLOW,
 * at the real return address with the call's results intact. Should the program touch the armed rest before,
 * the overflow is raised there and the return address put back. */
static bool vm_touches_pool(uintptr_t a, uintptr_t e);
#define STACK_ZONE_OFF 0x2000
#define STACK_ZONE_SIZE 0xE000
extern "C" __attribute__((visibility("hidden"))) uintptr_t tt_so_magic;
uintptr_t tt_so_magic;   /* atomic: a page that cannot be executed; a return to it is the pending overflow */
extern "C" uintptr_t tt_stack_overflow_magic(void) { return __atomic_load_n(&tt_so_magic, __ATOMIC_RELAXED); }
/* For whoever reads return addresses (unwinders, stack walks): ret, read at slot, or the real one it stands for. Bug: near the
 * end of the stack the search for a handler made the overflow pending itself, took the magic for the API's caller and ended
 * there: C0000029, or an unhandled exception. */
extern "C" uintptr_t tt_real_return(uintptr_t ret, uintptr_t slot)
{
    tt_thread *t = ret && ret == tt_stack_overflow_magic() ? tt_current() : NULL;
    return t && (uintptr_t)t->so_slot == slot ? (uintptr_t)t->so_ret : ret;
}
/* The runtime's code used up the end of a stack at addr: the overflow becomes pending at slot (above). */
static bool so_pending(tt_thread *t) { size_t v; return t->so_slot && tt_peek_word((const size_t *)t->so_slot, &v) && v == tt_stack_overflow_magic(); }
static void so_pend(tt_thread *t, void *addr, void **slot)
{
    /* a call that was left another way (an unwind, longjmp): its slot is below this touch, below the return this
     * touch will take (a live one lies above every later call), or holds something else by now */
    if (t->so_slot && ((uint8_t *)t->so_slot < (uint8_t *)addr || (slot && slot > t->so_slot) || !so_pending(t))) t->so_slot = NULL;
    uintptr_t magic = tt_stack_overflow_magic();
    if (slot && !t->so_slot && magic) { t->so_ret = *slot; t->so_addr = addr; t->so_slot = slot; *slot = (void *)magic; }
    if (!stack_end_told) stack_end_lost = !t->so_slot;
}
/* the same at the end of a stack the program reserved, or of a fiber's: nothing is left to open there */
extern "C" void tt_stack_end_host(tt_thread *t, void *addr, void **slot)
{
    if (!t) return;
    uint8_t *lo = *(uint8_t **)(t->teb + TEB_DeallocationStack);
    so_pend(t, (uint8_t *)addr < lo ? lo : addr, slot);   /* (the program is told of nothing below) */
}
/* The program is in the room and its overflow cannot wait (stack_room.h). Is the touch of `at` with the stack pointer there its own? */
extern "C" bool tt_stack_room_told_at(tt_thread *t, uintptr_t at, uintptr_t sp)
{
    /* (the slot of a call that was left lies below. The probe of a frame larger than a page touches the room with sp still above it: bug, SKV-1) */
    if (!t || !((uintptr_t)t->so_slot > sp || stack_end_lost) || stack_end_told || mem_lock_held) return false;
    const uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), floor = at < lo + 0x1000 ? tt_vm_stack_floor(lo) : lo;
    return floor != lo && at >= floor && sp >= floor && sp < *(uintptr_t *)(t->teb + TEB_StackBase);
}
/* it gets it now: the rest of the room is for the handlers */
extern "C" void tt_stack_room_open(tt_thread *t)
{
    const uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), from = tt_vm_stack_floor(lo) + 0x1000;
    if (from > lo) return;
    stack_end_lost = false;
    stack_end_told = true;
    mem_lock_enter();
    region_in_fault = true;
    if (mprotect((void *)from, lo + 0x1000 - from, PROT_READ | PROT_WRITE) == 0) {
        region_set((uint8_t *)from, lo + 0x1000 - from, 0x04 /* PAGE_READWRITE */, MEM_COMMIT);
        /* the program finds the lowest page of its stack reserved, as on Windows (the static C runtime's _resetstkoflw looks for the first
         * committed one and would set the guard page there) */
        if (stack_wall(t, lo) == lo) region_set((uint8_t *)lo, 0x1000, 0, MEM_RESERVE);
    }
    region_in_fault = false;
    mem_lock_leave();
}
/* not yet, there may be locks: at the return through slot, further in than the one it waits for (NULL: not found, that one stays) */
extern "C" void tt_stack_room_pend(tt_thread *t, void **slot)
{
    if (!slot || slot == t->so_slot) return;
    if (so_pending(t)) *t->so_slot = t->so_ret;
    t->so_ret = *slot; t->so_addr = *(void **)(t->teb + TEB_DeallocationStack); t->so_slot = slot;
    *slot = (void *)tt_stack_overflow_magic();
}
/* the program had its overflow and did not set the guard page again: the end of the room is no second one */
extern "C" bool tt_stack_room_spent(void) { return stack_end_told; }
extern "C" WINAPI uintptr_t tt_stack_room_low(uintptr_t lo, uintptr_t here)
{
    const uintptr_t floor = tt_vm_stack_floor(lo);
    return here >= floor ? floor : lo;
}
void tt_stack_guard_arm(tt_thread *t, void *lo, size_t size)
{
    if (!__atomic_load_n(&tt_so_magic, __ATOMIC_RELAXED)) {
        /* (readable: libgcc's unwinder looks for the sigreturn code at a return address it has no table for) */
        void *m = vm_internal_mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        uintptr_t none = 0;
        if (m != MAP_FAILED) {
            if (__atomic_compare_exchange_n(&tt_so_magic, &none, (uintptr_t)m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                tt_vm_hide_range(m, 4096);
            else
                munmap(m, 4096);
        }
    }
    uint8_t *z = (uint8_t *)lo + STACK_ZONE_OFF;
    if (size < 0x40000 || ((uintptr_t)lo & 0xFFF)) return;
    /* only a stack the host mapped for this thread: the initial thread's "stack" reaches into reserved address space */
    if (vm_touches_pool((uintptr_t)lo, (uintptr_t)lo + 0x10000)) return;
    if ((uint8_t *)__builtin_frame_address(0) < (uint8_t *)lo + 0x20000 || (uint8_t *)__builtin_frame_address(0) >= (uint8_t *)lo + size) return;
    if (tt_eos_pre_p3_mprotect(z, STACK_ZONE_SIZE, PROT_NONE) == 0) {
        tt_eos_pre_p3_mprotect(lo, STACK_ZONE_OFF, PROT_NONE);
        t->stack_guard = t->stack_zone = z; t->stack_guard_end = z + STACK_ZONE_SIZE; t->so_slot = NULL;
    } else if (errno == ENOMEM) {
        /* Main thread Linux [stack] hasn't grown down to lo yet: place a PROT_NONE reservation at [lo, lo + 0x2000)
         * so VM_GROWSDOWN does not silently satisfy reads/writes at DeallocationStack + 4096 (Win11 IsBadReadPtr). */
        void *p = mmap(lo, STACK_ZONE_OFF, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE, -1, 0);
        if (p != MAP_FAILED && p != lo) munmap(p, STACK_ZONE_OFF);
    }
}
/* The thread ends: its stack goes back to glibc, which hands it to the next thread, a host thread perhaps
 * (a driver's), that knows nothing of the zone. Bug: the zone stayed without access on such a stack, 56 KiB
 * above glibc's guard. The same for guard pages the program left on its stack (VirtualProtect). */
void tt_stack_guard_disarm(tt_thread *t)
{
    uint8_t *z = (uint8_t *)t->stack_zone;
    if (z) {
        tt_eos_pre_p3_mprotect(z - STACK_ZONE_OFF, STACK_ZONE_OFF + STACK_ZONE_SIZE, PROT_READ | PROT_WRITE);
        t->stack_guard = t->stack_zone = NULL; t->so_slot = NULL;
    }
    if ((__atomic_load_n(&vm_host_guards, __ATOMIC_ACQUIRE) != 0 || __atomic_load_n(&vm_host_noacc, __ATOMIC_ACQUIRE) != 0) && t->stack_base && t->stack_limit) {
        uintptr_t lo = (uintptr_t)t->stack_limit > 0x10000 ? (((uintptr_t)t->stack_limit - 0x10000) & ~(uintptr_t)0xFFF) : 0;
        uintptr_t raw_hi = (uintptr_t)t->stack_base;
        uintptr_t hi = raw_hi > ~(uintptr_t)0 - 0xFFF ? (~(uintptr_t)0 & ~(uintptr_t)0xFFF) : ((raw_hi + 0xFFF) & ~(uintptr_t)0xFFF);
        mem_lock_enter();
        bool any_hg = false;
        for (int k = span_lower_bound_hi(hguard, nhguard, lo); k < nhguard && hguard[k].lo < hi; k++) {
            uintptr_t a = hguard[k].lo > lo ? hguard[k].lo : lo, e = hguard[k].hi < hi ? hguard[k].hi : hi;
            if (a < e) { mprotect((void *)a, e - a, PROT_READ | PROT_WRITE); any_hg = true; }
        }
        if (any_hg) hguard_remove_locked(lo, hi);
        bool any_hn = false;
        for (int k = span_lower_bound_hi(hnoacc, nhnoacc, lo); k < nhnoacc && hnoacc[k].lo < hi; k++) {
            uintptr_t a = hnoacc[k].lo > lo ? hnoacc[k].lo : lo, e = hnoacc[k].hi < hi ? hnoacc[k].hi : hi;
            if (a < e) { mprotect((void *)a, e - a, PROT_READ | PROT_WRITE); any_hn = true; }
        }
        if (any_hn) hnoacc_remove_locked(lo, hi);
        mem_lock_leave(any_hg || any_hn);
    }
}
/* True when addr lies in the thread's armed stack overflow guard zone and sp is on that same active stack
 * (checked against the TEB bounds so fibers on another stack do not match the thread's guard). */
extern "C" bool tt_stack_guard_on_stack(tt_thread *t, void *addr, uintptr_t sp)
{
    if (!t || !t->teb || !t->stack_guard) return false;
    uintptr_t a = (uintptr_t)addr, g = (uintptr_t)t->stack_guard, ge = (uintptr_t)t->stack_guard_end;
    if (a < g || a >= ge) return false;
    uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack);
    uintptr_t hi = *(uintptr_t *)(t->teb + TEB_StackBase);
    return g >= lo && g < hi && sp >= lo && sp <= hi;
}
extern "C" int tt_vm_program_prot(const void *addr);
static void so_clear(tt_thread *t, uintptr_t sp)
{
    if (!t->so_slot) return;   /* an overflow still pending for a call's return: the fresh guard replaces it (the slot may lie in the zone) */
    if ((uintptr_t)t->so_slot > sp && so_pending(t)) *t->so_slot = t->so_ret;
    t->so_slot = NULL;
}
/* _resetstkoflw on a thread's stack, one the program reserved itself or a fiber's: the guard back above the room for the overflow */
static int program_stack_guard_reset(tt_thread *t, uintptr_t lo, uintptr_t hi, uintptr_t sp, bool asked)
{
    uintptr_t room = stack_room(t, lo, hi, lo), guard = lo + room;
    uintptr_t *limit = (uintptr_t *)(t->teb + TEB_StackLimit);
    if (*limit <= lo + 0x1000 && lo != tt_vm_stack_floor(lo)) {
        stack_wall_close(t, lo);
        /* wholly committed: no guard page until the program asks for one (recorded: q1440.thread.commit_100000; bug: none then
         * either, and the overflow ended the process with an access violation) */
        if (*limit <= lo && !asked) { so_clear(t, sp); return 1; }
    }
    if (*limit > lo + 0x1000 || tt_vm_program_prot((const void *)guard) < 0) return 1;   /* not used up, or never had a guard */
    if (sp < guard + 0x2000) return 0;
    so_clear(t, sp);
    DWORD old;
    if (tt_virtual_protect_nt((void *)guard, 0x1000, 0x104 /* PAGE_READWRITE | PAGE_GUARD */, &old) != 0) return 0;
    *limit = guard + 0x1000;
    __atomic_store_n(&t->stack_limit, (void *)(guard + 0x1000), __ATOMIC_RELEASE);
    stack_end_told = false;
    return 1;
}
/* A call of the runtime that used up the end of a thread's stack has returned to the program at sp. True: the program itself
 * has not come that far, only the runtime's code needs more than Windows' does. The guard is back and the program goes on;
 * when it gets there itself, it has its STATUS_STACK_OVERFLOW. (Only for a stack with room below it.) */
extern "C" bool tt_stack_end_quiet(tt_thread *t, uintptr_t sp)
{
    uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), hi = *(uintptr_t *)(t->teb + TEB_StackBase);
    return sp >= lo && sp < hi && lo != tt_vm_stack_floor(lo) && (program_stack_guard_reset(t, lo, hi, sp, false) == 1 || stack_end_told);
}
/* _resetstkoflw: 1 when the guard is (again) in place; 0 while the stack pointer is still inside the zone */
int tt_stack_guard_reset(void)
{
    tt_thread *t = tt_current();
    if (t && t->teb) {
        uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack), hi = *(uintptr_t *)(t->teb + TEB_StackBase);
        uintptr_t sp = (uintptr_t)__builtin_frame_address(0), z = (uintptr_t)t->stack_zone;
        if (sp >= lo && sp < hi && !(z >= lo && z < hi)) return program_stack_guard_reset(t, lo, hi, sp, true);
    }
    if (!t || (t->stack_guard && (uint8_t *)t->stack_guard_end == (uint8_t *)t->stack_zone + STACK_ZONE_SIZE)) return 1;
    uint8_t *lim = (uint8_t *)t->stack_zone;
    if (!lim) return 1;   /* no zone on this stack */
    if ((uint8_t *)__builtin_frame_address(0) < lim + STACK_ZONE_SIZE + 0x1000) return 0;
    so_clear(t, (uintptr_t)__builtin_frame_address(0));
    if (mprotect(lim, STACK_ZONE_SIZE, PROT_NONE) != 0) return 0;
    t->stack_guard = lim; t->stack_guard_end = lim + STACK_ZONE_SIZE;
    return 1;
}
/* The program's code touched the armed part of the zone (the fault handlers, after tt_vm_fault said 2), or it
 * is about to get the pending overflow: the whole zone opens, once. */
extern "C" bool tt_stack_zone_open(tt_thread *t)
{
    uint8_t *z = (uint8_t *)t->stack_guard, *e = (uint8_t *)t->stack_guard_end;
    if (t->so_slot) {   /* the overflow is reported here: not again when the runtime's call returns */
        if (so_pending(t)) *t->so_slot = t->so_ret;
        t->so_slot = NULL;
    }
    t->stack_guard = NULL;
    return !z || e <= z || mprotect(z, (size_t)(e - z), PROT_READ | PROT_WRITE) == 0;
}
/* The runtime's code (or a host library's) touched the armed part at addr: it opens from that page up. slot:
 * where the return address into the program's code lies (NULL: not found; then nothing is pending and the
 * part below stays armed for the next touch). */
extern "C" bool tt_stack_zone_host(tt_thread *t, void *addr, void **slot)
{
    uint8_t *page = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF), *e = (uint8_t *)t->stack_guard_end;
    if (page < (uint8_t *)t->stack_guard || page >= e || mprotect(page, (size_t)(e - page), PROT_READ | PROT_WRITE) != 0) return false;
    t->stack_guard_end = page;
    so_pend(t, addr, slot);
    if (!t->so_slot && page <= (uint8_t *)t->stack_guard) t->stack_guard = NULL;   /* all of it used up, by host code alone */
    return true;
}
/* A fault at the address tt_stack_overflow_magic: the call that touched the zone has returned to the program.
 * Returns where to (the overflow is raised there, *addr: the touch that caused it) and opens the zone; NULL:
 * nothing was pending. */
extern "C" void *tt_stack_zone_return(tt_thread *t, void **addr)
{
    if (!t || !t->so_slot) return NULL;
    void *ret = t->so_ret;
    *addr = t->so_addr;
    t->so_slot = NULL;
    if (t->stack_zone && (uint8_t *)*addr >= (uint8_t *)t->stack_zone && (uint8_t *)*addr < (uint8_t *)t->stack_zone + STACK_ZONE_SIZE) tt_stack_zone_open(t);
    return ret;
}
/* From the fault handlers (seh.cpp, seh32.cpp), before anything else, for an access fault at addr (t: the
 * Windows thread, or NULL):
 *   1  a guard page: the guard is lifted. The program gets STATUS_GUARD_PAGE_VIOLATION; a fault-safe probe of
 *      the runtime (tt_peek_word & co.) reports failure; an access from the runtime's own code is retried.
 *   2  the armed zone at the end of the thread's stack, still closed: the caller opens it with
 *      tt_stack_zone_open (the program's code: STATUS_STACK_OVERFLOW) or tt_stack_zone_host (the runtime's)
 *   3  the page is accessible by now (another thread used the guard up first, or the guard was the growth
 *      mark of the thread's stack): the access is retried
 *   4  as 1, but the guard was the last one a stack the program reserved has room for: the program gets
 *      STATUS_STACK_OVERFLOW instead
 *   0  anything else */
/* Copy-on-write write fault on a MEM_MAPPED / MEM_IMAGE PAGE_WRITECOPY or PAGE_EXECUTE_WRITECOPY
 * page (mem_lock held, async-signal-safe): privatizes the single 4 KiB page via MAP_PRIVATE|MAP_ANONYMOUS
 * and transitions its Windows protection to PAGE_READWRITE / PAGE_EXECUTE_READWRITE with COW_DIRTY (flag 64). */
static inline __attribute__((always_inline)) bool cow_candidate(const region &r)
{
    DWORD acc = r.prot & 0xFF;
    return r.state == MEM_COMMIT && !(r.prot & 0x100) && (acc == 0x08 || acc == 0x80) && (r.type == 0x40000 /* MEM_MAPPED */ || r.type == MEM_IMAGE);
}
static inline __attribute__((always_inline)) DWORD cow_own_prot(DWORD prot) { return (prot & ~0xFFu) | ((prot & 0xFF) == 0x80 ? 0x40u : 0x04u); }
static inline __attribute__((always_inline)) bool cow_already_private(const region &r)
{
    return r.type == MEM_IMAGE || ((r.alloc_prot & 0xFF) == 0x08 || (r.alloc_prot & 0xFF) == 0x80);
}
/* The pages of an image or FILE_MAP_COPY view after a run of written ones, writable before anyone writes to them: the kernel
 * notes which are written (util/page_writes.h), the table shows them as not written (REG_F_COW_OPEN) until somebody asks. */
static tt::page_writes page_state;   /* (mem_lock) */
static bool cow_opened;              /* atomic, stays set */
static constexpr size_t COW_RUN = 8, COW_MOST = 512;   /* pages: written in a row before the next ones are opened; opened at once */
static unsigned cow_pause;           /* (mem_lock) so many more first writes one by one: the last pages opened were asked about at once */
static inline __attribute__((always_inline)) bool cow_open(const region &r) { return (r.flags & REG_F_COW_OPEN) && cow_candidate(r); }
/* addr's page, or, where the pages are the process's own already, all of the region up to end */
static bool cow_fault_locked(void *addr, uintptr_t end = 0)
{
    region_node *n = region_find(addr);
    if (!n || !cow_candidate(n->r)) return false;
    uint8_t *page = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF);
    DWORD np = cow_own_prot(n->r.prot);
    bool already_private = cow_already_private(n->r);
    if (__builtin_expect(__atomic_load_n(&vm_ws_evicted, __ATOMIC_RELAXED) != 0, 0) &&
        ws_evict_find((uintptr_t)page) >= 0) {
        ws_evict_remove_locked((uintptr_t)page, (uintptr_t)page + 4096);
        if (!already_private) tt_eos_pre_p3_mprotect(page, 4096, PROT_READ);
    }
    size_t len = 4096;
    if (already_private) {
        if (end > (uintptr_t)page + 4096) {
            len = std::min(end, (uintptr_t)(n->r.base + n->r.size)) - (uintptr_t)page;
            ws_evict_remove_locked((uintptr_t)page, (uintptr_t)page + len);
        }
        if (tt_eos_pre_p3_mprotect(page, len, win_to_prot(np)) != 0) return false;
    } else {
        /* Copy into a private anonymous page first, then swap atomically into place with mremap so
         * concurrent threads never observe a zero-filled gap or lose writes across privatization. */
        int prot = win_to_prot(np);
        void *tmp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tmp == MAP_FAILED) return false;
        if (!tt_seh_safe_read((uintptr_t)page, tmp, 4096)) { munmap(tmp, 4096); return false; }
        if (prot != (PROT_READ | PROT_WRITE) && tt_eos_pre_p3_mprotect(tmp, 4096, prot) != 0) { munmap(tmp, 4096); return false; }
        if (mremap(tmp, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, page) != page) { munmap(tmp, 4096); return false; }
    }
    if (cow_open(n->r)) page_state.disarm((uintptr_t)page, len);
    region_set(page, len, np, 0, 64 /* COW_DIRTY */, REG_F_COW_OPEN);
    return true;
}
/* the written pages of the open region part [lo, hi) are the process's own from now on; own: make them writable again (false: refused) */
static bool cow_take_written(uintptr_t lo, uintptr_t hi, DWORD prot, bool own)
{
    const DWORD np = cow_own_prot(prot);
    bool ok = true;
    auto take = [&](uintptr_t a, uintptr_t e) {
        if (own && tt_eos_pre_p3_mprotect((void *)a, e - a, win_to_prot(np)) != 0) return ok = false;
        region_set((uint8_t *)a, e - a, np, 0, 64 /* COW_DIRTY */, REG_F_COW_OPEN);
        return true;
    };
    if (!page_state.each_written(lo, hi, take)) take(lo, hi);   /* not known: written */
    return ok;
}
static int vm_away_test(void);
/* mem_lock held, before anything looks at the protection of [a, e) (inside one allocation): no page there is open any more */
static __attribute__((noinline, cold)) void cow_close_locked(uintptr_t a, uintptr_t e)
{
    region_node *n = region_first_ending_above((uint8_t *)a);
    const uint8_t *ab = n ? n->r.alloc_base : NULL;
    for (; n && (uintptr_t)n->r.base < e && n->r.alloc_base == ab; n = region_first_ending_above((uint8_t *)a)) {
        const region r = n->r;
        const uintptr_t lo = (uintptr_t)r.base, hi = lo + r.size;
        a = hi;
        if (!cow_open(r)) continue;
        cow_take_written(lo, hi, r.prot, false);   /* (these are never without access in between: a system call may be writing there) */
        for (uintptr_t p = lo; p < hi; ) {
            n = region_find((void *)p);
            if (!n) break;
            const uintptr_t from = p, to = std::min(hi, (uintptr_t)(n->r.base + n->r.size));
            p = to;
            if (!cow_open(n->r)) continue;
            if (vm_away_test() == 6 || tt_eos_pre_p3_mprotect((void *)from, to - from, win_to_prot_pure(r.prot, true)) != 0 ||
                !cow_take_written(from, to, r.prot, true) /* written since */) {
                /* No room for one more mapping (vm.max_map_count): the whole piece counts as written, which needs none. Bug: it
                 * stayed open, and VirtualQuery asked for ever with mem_lock held */
                tt_eos_pre_p3_mprotect((void *)from, to - from, win_to_prot(cow_own_prot(r.prot)));
                region_set((uint8_t *)from, to - from, cow_own_prot(r.prot), 0, 64 /* COW_DIRTY */, REG_F_COW_OPEN);
                continue;
            }
            for (uintptr_t q = from; q < to; ) {
                n = region_find((void *)q);
                if (!n) break;
                const uintptr_t qe = std::min(to, (uintptr_t)(n->r.base + n->r.size));
                if (cow_open(n->r)) region_set((uint8_t *)q, qe - q, r.prot, 0, 0, REG_F_COW_OPEN);
                q = qe;
            }
        }
        page_state.disarm(lo, hi - lo);
        cow_pause = COW_RUN;
    }
}
static inline bool cow_ever_open(void) { return __builtin_expect(__atomic_load_n(&cow_opened, __ATOMIC_RELAXED), 0); }
/* (mem_lock, the fault handler) page was written just now */
static void cow_ahead_locked(uint8_t *page)
{
    region_node *n = region_find(page), *open = n ? region_prev(n) : NULL;
    if (!n) return;
    if (cow_pause) { cow_pause--; return; }
    /* the pages opened last time, when all of them were written: one run with this one */
    if (open && n->r.base == page && open->r.base + open->r.size == page && open->r.alloc_base == n->r.alloc_base && cow_open(open->r)) {
        const uintptr_t lo = (uintptr_t)open->r.base;
        bool all = false;
        page_state.each_written(lo, (uintptr_t)page, [&](uintptr_t a, uintptr_t e) { all = a == lo && e == (uintptr_t)page; return false; });
        if (!all) return;
        region_set((uint8_t *)lo, (size_t)((uintptr_t)page - lo), cow_own_prot(open->r.prot), 0, 64 /* COW_DIRTY */, REG_F_COW_OPEN);
        page_state.disarm(lo, (uintptr_t)page - lo);
        if (!(n = region_find(page))) return;
    }
    const size_t run = (size_t)(page + 4096 - n->r.base) >> 12;
    region_node *next = region_next(n);
    if (run < COW_RUN || !next || next->r.base != page + 4096 || next->r.alloc_base != n->r.alloc_base ||
        !cow_candidate(next->r) || cow_open(next->r) || !cow_already_private(next->r)) return;
    const uintptr_t a = (uintptr_t)next->r.base;
    const size_t len = std::min(std::min(run, COW_MOST) << 12, next->r.size);
    const DWORD prot = next->r.prot;
    if (ws_evict_overlaps_locked(a, a + len) || !page_state.open_once()) return;
    if (!page_state.arm(a, len) || tt_eos_pre_p3_mprotect((void *)a, len, win_to_prot(prot)) != 0) {
        tt_eos_pre_p3_mprotect((void *)a, len, win_to_prot_pure(prot, true));
        page_state.disarm(a, len);
        return;
    }
    __atomic_store_n(&cow_opened, true, __ATOMIC_RELAXED);
    region_set((uint8_t *)a, len, prot, 0, REG_F_COW_OPEN);
}
/* Materialize armed PAGE_WRITECOPY/PAGE_EXECUTE_WRITECOPY pages in [addr, addr+len) before
 * kernel copy_to_user / process_vm_writev, which returns EFAULT instead of delivering SIGSEGV COW. */
bool tt_vm_cow_materialize(void *addr, size_t len)
{
    if (!len || !__atomic_load_n(&vm_cow_armed, __ATOMIC_RELAXED)) return false;
    uintptr_t a = (uintptr_t)addr, end = a + len;
    if (end < a) return false;
    uintptr_t lo = a & ~(uintptr_t)0xFFF, hi = (end + 0xFFF) & ~(uintptr_t)0xFFF;
    if (hi < lo) return false;
    /* Lockless seqlock fast-path: skip mem_lock when no COW candidate lies in [lo, hi). */
    bool no_cow = vm_read([&] {
        for (uintptr_t p = lo; p < hi; ) {
            region_node *n = region_find((void *)p);
            if (!n) return true;
            region r = rload(n->r);
            if (cow_candidate(r)) return false;
            DWORD acc = r.prot & 0xFF;
            if (r.state != MEM_COMMIT || (r.prot & 0x100) || (acc != 0x04 && acc != 0x40)) return true;
            uintptr_t next = (uintptr_t)(r.base + r.size);
            if (next <= p) return true;
            p = next;
        }
        return true;
    });
    if (no_cow) return false;
    bool any = false;
    mem_lock_enter();
    vm_busy_wait_locked(lo, hi);
    for (uintptr_t p = lo; p < hi; ) {
        region_node *n = region_find((void *)p);
        if (!n) break;
        if (cow_candidate(n->r)) {
            if (!cow_fault_locked((void *)p, hi)) break;
            any = true;
            p += 4096;
        } else {
            DWORD acc = n->r.prot & 0xFF;
            if (n->r.state != MEM_COMMIT || (n->r.prot & 0x100) || (acc != 0x04 && acc != 0x40)) break;
            uintptr_t next = (uintptr_t)(n->r.base + n->r.size);
            if (next <= p) break;
            p = next;
        }
    }
    mem_lock_leave();
    return any;
}
/* (mem_lock or vm_read) the access is allowed by now: another thread took the guard off (its fault, VirtualProtect)
 * between this fault and now */
static bool fault_now_ok(void *addr, int access)
{
    region_node *n = region_find(addr);
    DWORD st = n ? rget(n->r.state) : 0, pr = n ? rget(n->r.prot) : 0;
    DWORD acc = n && st == MEM_COMMIT && !(pr & 0x100) ? pr & 0xFF : 0x01;
    if (!n) for (const auto &l : hguard_lifted) if (l.page && l.page == ((uintptr_t)addr & ~(uintptr_t)0xFFF)) acc = l.prot & 0xFF;
    return acc != 0x01 && (access != 1 || acc == 0x04 || acc == 0x40) && (access != 8 || (acc & 0xF0));
}
/* (mem_lock, the fault handler) the page gets the access the table has for it. True: addr may be accessed so now */
static bool page_open_locked(void *addr, int access)
{
    region_node *n = region_find(addr);
    if (!n || n->r.state != MEM_COMMIT) return false;
    const bool cow_ro = (n->r.type == 0x40000 || n->r.type == MEM_IMAGE) && !(n->r.flags & 64);
    const bool set = mprotect((void *)((uintptr_t)addr & ~(uintptr_t)0xFFF), 4096, win_to_prot_cow(n->r.prot, cow_ro)) == 0;
    if (access != 1 || !cow_candidate(n->r)) return set && fault_now_ok(addr, access);
    region_in_fault = true;
    const bool ok = cow_fault_locked(addr);
    region_in_fault = false;
    return ok;
}
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len);   /* loader.cpp */
/* The table allows the access: it is retried, but not forever, should the page not be what the table says. After three times the
 * page is made so; when that fails, it is the program's access violation. Bugs: three times for as long as the thread touched no
 * other such page: with a page that is closed and opened again and again (or guarded, or copied on write), whoever came second
 * for the fourth time got an access violation for memory it may use (VMEM-1); three times since any thread changed the table:
 * the violation did not come while others were busy (PRR-1). */
static __attribute__((noinline, cold)) bool fault_retry(void *addr, int access)
{
    static __thread void *last; static __thread int last_access, n; static __thread unsigned last_lift;
    const uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    unsigned lift = 0;   /* a page of the host's memory: nothing is known of it but this guard. A new one counts anew */
    for (const auto &l : hguard_lifted) if (rget(l.page) == pg) lift = rget(l.lift);
    if (last != addr || last_access != access || last_lift != lift) n = 0;
    last = addr; last_access = access; last_lift = lift;
    if (++n <= 3) return true;
    if (tt_lazy_export_dir(addr, 1)) return true;   /* closed until it is built */
    mem_lock_enter();
    vm_busy_wait_locked(pg, pg + 4096);
    region_node *r = region_find(addr);
    /* closed again since (the next fault finds that), or opened now; an AWE window has no access where no page is mapped */
    const bool ok = r && (ws_evict_find(pg) >= 0 || (r->r.prot & 0x100) || (!(r->r.flags & 2) && page_open_locked(addr, access)));
    mem_lock_leave();
    if (ok) n = 0;
    return ok;
}
static bool rview_fault(void *addr, int access);
/* access: 0 read, 1 write, 8 execute, as in the exception's record */
extern "C" int tt_vm_fault(void *addr, tt_thread *t, int access, uintptr_t sp)
{
    const bool write = access == 1;
    bool now_ok = false;
    if (__builtin_expect(__atomic_load_n(&nvm_busy, __ATOMIC_ACQUIRE) != 0, 0) &&
        !mem_lock_held) {
        uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)0xFFF;
        bool hit = true;
        if (!vm_read([&] { hit = vm_busy_overlaps_locked(pg, pg + 4096); return true; }) || hit) {
            mem_lock_enter();
            bool waited = vm_busy_wait_locked(pg, pg + 4096);
            bool ok_after = waited && fault_now_ok(addr, access);
            mem_lock_leave();
            if (ok_after && fault_retry(addr, access)) return 3;
        }
    }
    if (__builtin_expect(__atomic_load_n(&vm_ws_evicted, __ATOMIC_ACQUIRE) != 0, 0) &&
        !mem_lock_held) {
        uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)0xFFF;
        bool in_ws = false;
        if (!vm_read([&] { in_ws = ws_evict_find(pg) >= 0; return true; })) in_ws = true;
        if (in_ws) {
            mem_lock_enter();
            bool waited = vm_busy_wait_locked(pg, pg + 4096);
            if (ws_evict_find(pg) >= 0) {
                ws_evict_remove_locked(pg, pg + 4096);
                const bool ok = page_open_locked(addr, access);
                if (ok) {
                    uint64_t cur = __atomic_load_n(&vm_ws_state, __ATOMIC_RELAXED);
                    bool open_unit = false;
                    for (;;) {
                        uint32_t eb = (uint32_t)(cur >> 32), fn = (uint32_t)cur;
                        uint64_t next;
                        if (eb > 0) {
                            next = ((uint64_t)(eb - 1u) << 32) | fn;
                            open_unit = false;
                        } else {
                            if (fn < WS_DIRECT) fn++;
                            next = (uint64_t)fn;
                            open_unit = (fn >= WS_EXACT);
                        }
                        if (next == cur || __atomic_compare_exchange_n(&vm_ws_state, &cur, next, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                            break;
                    }
                    uintptr_t u_lo = pg & ~(uintptr_t)0xFFFF, u_hi = (pg | 0xFFFF) + 1;
                    if (open_unit && !vm_busy_overlaps_locked(u_lo, u_hi))
                        ws_open_locked(u_lo, u_hi);
                }
                mem_lock_leave();
                if (ok) return 3;
            } else {
                bool ok_after = waited && fault_now_ok(addr, access);
                mem_lock_leave();
                if (ok_after && fault_retry(addr, access)) return 3;
            }
        }
    }
    bool guards = __atomic_load_n(&vm_guards, __ATOMIC_RELAXED), cow_on = write && __atomic_load_n(&vm_cow_armed, __ATOMIC_RELAXED);
    if ((guards || cow_on) && !mem_lock_held) {
        bool g = false, cow = false;
        int grown = 0;
        /* mem_lock only for a page that changes (a guard to lift, a copy-on-write page): any other fault, the
         * program's access violation, is answered without it */
        bool quick = vm_read([&] {
            region_node *n = region_find(addr);
            if (n) {
                region r = rload(n->r);
                if ((guards && r.state == MEM_COMMIT && (r.prot & 0x100)) || (cow_on && cow_candidate(r))) return false;
            } else if (__atomic_load_n(&vm_host_guards, __ATOMIC_ACQUIRE) != 0 && hguard_find((uintptr_t)addr) >= 0) return false;
            now_ok = fault_now_ok(addr, access);
            return true;
        });
        if (!quick) {
            uintptr_t pg = (uintptr_t)addr & ~(uintptr_t)0xFFF;
            mem_lock_enter();
            vm_busy_wait_locked(pg, pg + 4096);
            region_in_fault = true;
            g = guards ? guard_consume_locked((uintptr_t)addr) : false;
            grown = g ? stack_grow_locked(t, (uintptr_t)addr, sp) : 0;
            cow = !g && cow_on ? cow_fault_locked(addr) : false;
            if (cow) cow_ahead_locked((uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF));
            region_in_fault = false;
            now_ok = !g && !cow && fault_now_ok(addr, access);
            mem_lock_leave();
        }
        if (cow || grown == 1) return 3;
        if (g) return grown == 2 ? 4 : 1;
        if (now_ok && fault_retry(addr, access)) return 3;
    }
    if (tt_stack_guard_on_stack(t, addr, sp) && (write || sp < (uintptr_t)t->stack_guard_end + 0x10000u)) {
        /* shortcut: statically-linked 32-bit MSVC _chkstk read probes > 64 KiB fall back to AV */
        return 2;
    }
    if (!now_ok && rview_fault(addr, access) && fault_retry(addr, access)) return 3;   /* committed through another view of the section */
    return 0;
}

/* For the fault handlers and the x64 unwinder: the protection of the program's memory at addr (VirtualAlloc,
 * a view, an executable heap's segments), -1 when it is none of that. The positive test for "the program's
 * code" without a JIT table: Titania's thunk pools and host JITs (llvmpipe) are not in the table. -1 too when
 * this thread holds the table's lock (a fault inside VirtualAlloc & co.): that code is the runtime's. */
struct vm_prot_cache_t { uint64_t gen; uintptr_t lo, hi; int prot; uint16_t flags; bool is_static; bool busy; };
static __thread vm_prot_cache_t vm_prot_cache;
static int vm_program_prot_impl(const void *addr, bool signal_safe)
{
    if (mem_lock_held) return -1;
    const uintptr_t a = (uintptr_t)addr;
    if (__builtin_expect(!vm_prot_cache.busy, 1)) {
        vm_prot_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(vm_prot_cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && vm_prot_cache.gen == g0 && a >= vm_prot_cache.lo && a < vm_prot_cache.hi;
        const int p = vm_prot_cache.prot;
        const uint16_t fl = vm_prot_cache.flags;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.busy = false;
        if (__builtin_expect(hit, 1)) return (signal_safe && (fl & 4u)) ? -1 : p;
    }
    int prot = -1;
    uint16_t flags = 0;
    uintptr_t lo = 0, hi = 0;
    uint64_t g_snap = 0, gs_snap = 0;
    bool is_st = false;
    auto look = [&] {
        g_snap = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
        gs_snap = __atomic_load_n(&vm_static_gen, __ATOMIC_ACQUIRE);
        region_node *n = region_find(addr);
        if (n) {
            lo = (uintptr_t)rget(n->r.base);
            hi = lo + rget(n->r.size);
            flags = rget(n->r.flags);
            DWORD st = rget(n->r.state);
            DWORD rp = rget(n->r.prot);
            DWORD rt = rget(n->r.type);
            prot = st == MEM_COMMIT ? (int)rp : 0x01;
            is_st = region_is_static(rt, st == MEM_COMMIT ? rp : 0u);
        } else {
            lo = hi = 0;
            flags = 0;
            prot = -1;
            is_st = false;
        }
        return true;
    };
    bool lockless = vm_read(look);
    if (!lockless) {
        if (signal_safe) {
            /* Async-signal-safe path (SIG_SUSPEND): bounded retry via pause/sched_yield, never mem_lock_enter(). */
            for (int y = 0; y < 4 && !lockless; y++) {
                sched_yield();
                lockless = vm_read(look);
            }
            if (!lockless) return -1;
        } else {
            mem_lock_enter();
            look();
            mem_lock_leave(false);
        }
    }
    const uint64_t use_gen = is_st ? gs_snap : g_snap;
    if (lockless && !(use_gen & 1) && lo < hi && a >= lo && a < hi &&
        __atomic_load_n(is_st ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE) == use_gen && !vm_prot_cache.busy) {
        vm_prot_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        vm_prot_cache.gen = 0;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.lo = lo;
        vm_prot_cache.hi = hi;
        vm_prot_cache.prot = prot;
        vm_prot_cache.flags = flags;
        vm_prot_cache.is_static = is_st;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.gen = use_gen;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.busy = false;
    }
    return (signal_safe && (flags & 4u)) ? -1 : prot;
}
extern "C" int tt_vm_program_prot(const void *addr) { return vm_program_prot_impl(addr, false); }
/* Lock-free async-signal-safe variant for SIG_SUSPEND: never takes mem_lock and excludes builtin synthetic PE images (flags & 4). */
extern "C" int tt_vm_program_prot_signal(const void *addr) { return vm_program_prot_impl(addr, true); }
[[gnu::noinline, gnu::cold]] static bool vm_is_guest_region_miss(uintptr_t a)
{
    int prot = -1;
    uint16_t flags = 0;
    uintptr_t lo = 0, hi = 0;
    uint64_t g_snap = 0, gs_snap = 0;
    bool is_st = false;
    auto look = [&] {
        g_snap = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
        gs_snap = __atomic_load_n(&vm_static_gen, __ATOMIC_ACQUIRE);
        region_node *n = region_find((const void *)a);
        if (n) {
            lo = (uintptr_t)rget(n->r.base);
            hi = lo + rget(n->r.size);
            flags = rget(n->r.flags);
            DWORD st = rget(n->r.state);
            DWORD rp = rget(n->r.prot);
            DWORD rt = rget(n->r.type);
            prot = st == MEM_COMMIT ? (int)rp : 0x01;
            is_st = region_is_static(rt, st == MEM_COMMIT ? rp : 0u);
        } else {
            lo = hi = 0;
            flags = 0;
            prot = -1;
            is_st = false;
        }
        return true;
    };
    if (!vm_read(look) || prot < 0) return false;
    const uint64_t use_gen = is_st ? gs_snap : g_snap;
    if (!(use_gen & 1) && lo < hi && a >= lo && a < hi &&
        __atomic_load_n(is_st ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE) == use_gen && !vm_prot_cache.busy) {
        vm_prot_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        vm_prot_cache.gen = 0;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.lo = lo;
        vm_prot_cache.hi = hi;
        vm_prot_cache.prot = prot;
        vm_prot_cache.flags = flags;
        vm_prot_cache.is_static = is_st;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.gen = use_gen;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.busy = false;
    }
    return (flags & 16u) == 0;
}
/* Async-signal-safe, strictly non-blocking positive check that addr lies in a live guest VM region
 * (VirtualAlloc, MapViewOfFile, PE images, stacks — never host ELF/vDSO). Zero sched_yield, zero mem_lock. */
extern "C" TT_NOSP bool tt_vm_is_guest_region_nowait(const void *addr)
{
    if (__builtin_expect(mem_lock_held, 0)) return false;
    const uintptr_t a = (uintptr_t)addr;
    if (__builtin_expect(!vm_prot_cache.busy, 1)) {
        vm_prot_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(vm_prot_cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && vm_prot_cache.gen == g0 && a >= vm_prot_cache.lo && a < vm_prot_cache.hi;
        const uint16_t fl = vm_prot_cache.flags;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_prot_cache.busy = false;
        if (__builtin_expect(hit, 1)) return (fl & 16u) == 0;
    }
    return vm_is_guest_region_miss(a);
}
/* The address lies in memory of the program's own or in its view of a section (MEM_PRIVATE, MEM_MAPPED): no image, thunk or code of the runtime */
bool tt_vm_program_no_image(const void *addr)
{
    if (mem_lock_held) return false;
    bool mine = false;
    auto look = [&] { region_node *n = region_find(addr); mine = n && (rget(n->r.type) & 0x60000); return true; };
    if (!vm_read(look)) { mem_lock_enter(); look(); mem_lock_leave(false); }
    return mine;
}
__thread tt_vm_known tt_vm_last;
/* (src/util/vm_known.h) without a touch or a lock */
int tt_vm_range_writable(const void *addr, size_t len)
{
    uintptr_t a = (uintptr_t)addr, end = a + len, lo = 0, hi = 0;
    if (end < a) return 0;
    uint64_t gen = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
    int ok = 1;
    DWORD prot = 0;
    bool ws_hit = false;
    bool lazy_img = false;
    auto look = [&] {
        ok = 1;
        ws_hit = false;
        lazy_img = false;
        for (uintptr_t p = a; ok > 0 && p < end; p = hi) {
            lo = 0; hi = ~(uintptr_t)0;   /* the region that holds p, or the gap between two */
            region_node *n = rlink(region_root);
            for (int steps = 0; n && steps < 128; steps++) {
                uintptr_t b = (uintptr_t)rget(n->r.base), e = b + rget(n->r.size);
                if (p < b) { hi = b; n = rlink(n->left); }
                else if (p >= e) { lo = e; n = rlink(n->right); }
                else { lo = b; hi = e; break; }
            }
            if (!n) { ok = p == a && end <= hi ? -1 : 0; continue; }
            prot = rget(n->r.prot);
            if (rget(n->r.type) == MEM_IMAGE && (rget(n->r.flags) & 4)) lazy_img = true;
            if (rget(n->r.state) != MEM_COMMIT || !(prot & 0xCC) || (prot & 0x100)) ok = 0;
        }
        if (ok > 0 && a >= lo && end <= hi) ws_hit = ws_evict_overlaps_locked_ms(lo, hi);
        return true;
    };
    if (!vm_read(look)) { mem_lock_enter(); look(); mem_lock_leave(false); }
    if (ok && !(gen & 1) && a >= lo && end <= hi)   /* ready: neither copy-on-write, lazy builtin image, nor taken out of the working set */
        tt_vm_last = { gen, lo, hi, ok < 0 ? TT_MEM_HOST : (prot & 0x44) && !ws_hit && !lazy_img ? TT_MEM_READY : TT_MEM_WRITABLE };
    return ok;
}

/* Inspect the mapped view or image whose AllocationBase is exactly base (MEM_MAPPED or MEM_IMAGE).
 * Returns true and fills *type_out / *size_out when found; false otherwise. */
bool tt_memory_view_info(const void *base, DWORD *type_out, size_t *size_out)
{
    if (!base) return false;
    mem_lock_enter();
    const uint8_t *ab = (const uint8_t *)base;
    size_t total = 0;
    DWORD type = 0;
    bool found = false;
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; n = region_next(n)) {
        if (n->r.type != 0x40000 /* MEM_MAPPED */ && n->r.type != MEM_IMAGE) {
            found = false;
            break;
        }
        if (!found) { type = n->r.type; found = true; }
        size_t e = (size_t)(n->r.base + n->r.size - ab);
        if (e > total) total = e;
    }
    mem_lock_leave();
    if (found) {
        if (type_out) *type_out = type;
        if (size_out) *size_out = total;
    }
    return found;
}

/* cut [a, a+len) out of the table: overlapping regions keep only what lies outside */
static void region_carve(uint8_t *a, size_t len)
{
    if (!len) return;
    uint8_t *end = a + len;
    if (end < a) return;
    ws_evict_remove_locked((uintptr_t)a, (uintptr_t)end);
    for (region_node *n = region_first_ending_above(a); n && n->r.base < end; ) {
        region_node *nxt = region_next(n);
        region r = n->r;
        uint8_t *rb = r.base, *re = r.base + r.size;
        vm_mark_dirty(region_is_static(r.type, r.prot));
        if (rb < a && re > end) {
            rput(n->r.size, (size_t)(a - rb));
            region_insert_after(n, (region){ end, r.alloc_base, (size_t)(re - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
            break;
        } else if (rb < a) {
            rput(n->r.size, (size_t)(a - rb));
        } else if (re > end) {
            /* Safe in-place key update: intervals are disjoint so no node lies in (rb, end]. */
            rput(n->r.base, end);
            rput(n->r.size, (size_t)(re - end));
            break;
        } else {
            region_erase(n);
        }
        n = nxt;
    }
}
static void register_flags_locked(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags)
{
    region_carve(((uint8_t*)base), size);   /* a section registered after its image: no overlaps */
    /* images: Windows reports the protection the image section was mapped with, PAGE_EXECUTE_WRITECOPY (bug: each section's own) */
    region_insert((region){ ((uint8_t*)base), ((uint8_t*)alloc_base), size, prot, type, type == MEM_IMAGE ? 0x80u : prot, MEM_COMMIT, flags });
    if ((type == 0x40000 /* MEM_MAPPED */ || type == MEM_IMAGE) && ((prot & 0xFF) == 0x08 || (prot & 0xFF) == 0x80)) {
        tt_eos_pre_p3_mprotect(base, size, win_to_prot_cow(prot, true));
        region_ensure_slack_locked();
    }
}
/* Active file-backed view tracking for tt_vm_file_is_mapped (O(1) fast path, zero /proc/self/maps scan
 * when no unresolved file-backed views exist; strict lock order: mem_lock -> mapped_files_lock).
 * Backed by vm_table_grow() mmap arrays and open-addressing mmap hash tables so adding/removing views
 * under mem_lock is O(1) and never calls malloc/new. */
struct vm_mapped_view { uint8_t *base; size_t size; dev_t dev; ino_t ino; uint64_t gen; bool resolved; bool approx_dev; tt_share *mark; };   /* mark: util/share_map.h */
struct vm_view_ht_slot { uint8_t *key; size_t idx; };   /* key==0: empty, key==(uint8_t*)1: tombstone */
struct vm_ref_ht_slot { dev_t dev; ino_t ino; uint32_t refs; uint8_t state; };   /* 0=empty, 1=live, 2=tomb */
struct vm_ref_ht {
    vm_ref_ht_slot *slots = nullptr;
    size_t cap = 0, live = 0, used = 0;
};
static void *vm_table_grow(void *old, size_t old_n, size_t n, size_t sz);
static pthread_rwlock_t mapped_files_lock = PTHREAD_RWLOCK_INITIALIZER;
static vm_mapped_view *vm_mapped_views;
static size_t vm_mapped_views_n, vm_mapped_views_cap;
static vm_view_ht_slot *vm_view_ht;
static size_t vm_view_ht_cap, vm_view_ht_used;
static vm_ref_ht vm_exact_refs, vm_approx_refs;
static size_t vm_mapped_unresolved;
static uint64_t vm_mapped_next_gen;

static inline size_t vm_ptr_hash(uint8_t *p)
{
    uint64_t h = (uint64_t)(uintptr_t)p * 0x9e3779b97f4a7c15ULL;
    return (size_t)(h ^ (h >> 32));
}
static inline size_t vm_devino_hash(dev_t dev, ino_t ino)
{
    uint64_t h = (uint64_t)ino * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)dev * 0xbf58476d1ce4e5b9ULL);
    return (size_t)(h ^ (h >> 32));
}
static size_t vm_view_ht_find_locked(uint8_t *base)
{
    if (!vm_view_ht_cap) return SIZE_MAX;
    size_t mask = vm_view_ht_cap - 1, pos = vm_ptr_hash(base) & mask;
    for (size_t step = 0; step < vm_view_ht_cap; step++) {
        uint8_t *k = vm_view_ht[pos].key;
        if (!k) return SIZE_MAX;
        if (k == base) return vm_view_ht[pos].idx;
        pos = (pos + 1) & mask;
    }
    return SIZE_MAX;
}
static void vm_view_ht_rehash_locked(size_t ncap)
{
    auto *ns = (vm_view_ht_slot *)vm_table_grow(nullptr, 0, ncap, sizeof(vm_view_ht_slot));
    if (!ns) return;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < vm_mapped_views_n; i++) {
        uint8_t *k = vm_mapped_views[i].base;
        size_t pos = vm_ptr_hash(k) & mask;
        while (ns[pos].key) pos = (pos + 1) & mask;
        ns[pos] = { k, i };
    }
    if (vm_view_ht) { tt_vm_unhide_range(vm_view_ht, vm_view_ht_cap * sizeof(vm_view_ht_slot)); munmap(vm_view_ht, vm_view_ht_cap * sizeof(vm_view_ht_slot)); }
    vm_view_ht = ns;
    vm_view_ht_cap = ncap;
    vm_view_ht_used = vm_mapped_views_n;
}
static void vm_view_ht_put_locked(uint8_t *base, size_t idx)
{
    if (!vm_view_ht_cap || (vm_view_ht_used + 1) * 10 >= vm_view_ht_cap * 7) {
        size_t ncap = vm_view_ht_cap ? (vm_mapped_views_n * 2 >= vm_view_ht_cap ? vm_view_ht_cap * 2 : vm_view_ht_cap) : 128;
        vm_view_ht_rehash_locked(ncap);
    }
    if (!vm_view_ht_cap || vm_view_ht_used + 1 >= vm_view_ht_cap) return;
    size_t mask = vm_view_ht_cap - 1, pos = vm_ptr_hash(base) & mask, first_tomb = SIZE_MAX;
    for (size_t step = 0; step < vm_view_ht_cap; step++) {
        uint8_t *k = vm_view_ht[pos].key;
        if (!k) {
            size_t dst = (first_tomb != SIZE_MAX) ? first_tomb : pos;
            if (first_tomb == SIZE_MAX) vm_view_ht_used++;
            vm_view_ht[dst] = { base, idx };
            return;
        }
        if (k == base) { vm_view_ht[pos].idx = idx; return; }
        if (k == (uint8_t *)1 && first_tomb == SIZE_MAX) first_tomb = pos;
        pos = (pos + 1) & mask;
    }
    if (first_tomb != SIZE_MAX) vm_view_ht[first_tomb] = { base, idx };
}
static void vm_view_ht_erase_locked(uint8_t *base)
{
    if (!vm_view_ht_cap) return;
    size_t mask = vm_view_ht_cap - 1, pos = vm_ptr_hash(base) & mask;
    for (size_t step = 0; step < vm_view_ht_cap; step++) {
        uint8_t *k = vm_view_ht[pos].key;
        if (!k) return;
        if (k == base) { vm_view_ht[pos].key = (uint8_t *)1; return; }
        pos = (pos + 1) & mask;
    }
}
static void vm_ref_ht_rehash_locked(vm_ref_ht &ht, size_t ncap)
{
    auto *ns = (vm_ref_ht_slot *)vm_table_grow(nullptr, 0, ncap, sizeof(vm_ref_ht_slot));
    if (!ns) return;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < ht.cap; i++) {
        if (ht.slots[i].state != 1) continue;
        size_t pos = vm_devino_hash(ht.slots[i].dev, ht.slots[i].ino) & mask;
        while (ns[pos].state == 1) pos = (pos + 1) & mask;
        ns[pos] = ht.slots[i];
    }
    if (ht.slots) { tt_vm_unhide_range(ht.slots, ht.cap * sizeof(vm_ref_ht_slot)); munmap(ht.slots, ht.cap * sizeof(vm_ref_ht_slot)); }
    ht.slots = ns;
    ht.cap = ncap;
    ht.used = ht.live;
}
static void vm_ref_ht_inc_locked(vm_ref_ht &ht, dev_t dev, ino_t ino)
{
    if (!ht.cap || (ht.used + 1) * 10 >= ht.cap * 7) {
        size_t ncap = ht.cap ? (ht.live * 2 >= ht.cap ? ht.cap * 2 : ht.cap) : 128;
        vm_ref_ht_rehash_locked(ht, ncap);
    }
    if (!ht.cap || ht.used + 1 >= ht.cap) return;
    size_t mask = ht.cap - 1, pos = vm_devino_hash(dev, ino) & mask, first_tomb = SIZE_MAX;
    for (size_t step = 0; step < ht.cap; step++) {
        auto &s = ht.slots[pos];
        if (s.state == 0) {
            size_t dst = (first_tomb != SIZE_MAX) ? first_tomb : pos;
            if (first_tomb == SIZE_MAX) ht.used++;
            ht.slots[dst] = { dev, ino, 1, 1 };
            ht.live++;
            return;
        }
        if (s.state == 1 && s.dev == dev && s.ino == ino) { s.refs++; return; }
        if (s.state == 2 && first_tomb == SIZE_MAX) first_tomb = pos;
        pos = (pos + 1) & mask;
    }
    if (first_tomb != SIZE_MAX) { ht.slots[first_tomb] = { dev, ino, 1, 1 }; ht.live++; }
}
static void vm_ref_ht_dec_locked(vm_ref_ht &ht, dev_t dev, ino_t ino)
{
    if (!ht.cap) return;
    size_t mask = ht.cap - 1, pos = vm_devino_hash(dev, ino) & mask;
    for (size_t step = 0; step < ht.cap; step++) {
        auto &s = ht.slots[pos];
        if (s.state == 0) return;
        if (s.state == 1 && s.dev == dev && s.ino == ino) {
            if (--s.refs == 0) { s.state = 2; ht.live--; }
            return;
        }
        pos = (pos + 1) & mask;
    }
}
static bool vm_ref_ht_has_locked(const vm_ref_ht &ht, dev_t dev, ino_t ino)
{
    if (!ht.live || !ht.cap) return false;
    size_t mask = ht.cap - 1, pos = vm_devino_hash(dev, ino) & mask;
    for (size_t step = 0; step < ht.cap; step++) {
        const auto &s = ht.slots[pos];
        if (s.state == 0) return false;
        if (s.state == 1 && s.dev == dev && s.ino == ino) return s.refs > 0;
        pos = (pos + 1) & mask;
    }
    return false;
}
static void vm_mapped_ref_inc_locked(dev_t dev, ino_t ino, bool approx_dev = false)
{
    if (!ino) return;
    if (approx_dev) vm_ref_ht_inc_locked(vm_approx_refs, 0, ino);
    else vm_ref_ht_inc_locked(vm_exact_refs, dev, ino);
}
static void vm_mapped_ref_dec_locked(dev_t dev, ino_t ino, bool approx_dev = false)
{
    if (!ino) return;
    if (approx_dev) vm_ref_ht_dec_locked(vm_approx_refs, 0, ino);
    else vm_ref_ht_dec_locked(vm_exact_refs, dev, ino);
}
static bool vm_mapped_has_ref_locked(dev_t dev, ino_t ino)
{
    if (vm_ref_ht_has_locked(vm_exact_refs, dev, ino)) return true;
    return major(dev) == 0 && vm_ref_ht_has_locked(vm_approx_refs, 0, ino);
}
static void vm_mapped_view_add_resolved(void *alloc_base, size_t size, dev_t dev, ino_t ino, tt_map_hold &mark)
{
    if (!alloc_base || !ino) return;
    uint8_t *base = (uint8_t *)alloc_base;
    tt::SysvScopedWrLock l(mapped_files_lock);
    size_t idx = vm_view_ht_find_locked(base);
    if (idx != SIZE_MAX) {
        if (size > vm_mapped_views[idx].size) vm_mapped_views[idx].size = size;
        return;
    }
    if (vm_mapped_views_n == vm_mapped_views_cap) {
        size_t ncap = vm_mapped_views_cap ? vm_mapped_views_cap * 2 : 64;
        void *nv = vm_table_grow(vm_mapped_views, vm_mapped_views_cap, ncap, sizeof(vm_mapped_view));
        if (!nv) return;
        vm_mapped_views = (vm_mapped_view *)nv;
        vm_mapped_views_cap = ncap;
    }
    size_t nidx = vm_mapped_views_n++;
    vm_mapped_views[nidx] = { base, size, dev, ino, ++vm_mapped_next_gen, true, false, mark.s };
    mark.s = nullptr;
    vm_view_ht_put_locked(base, nidx);
    vm_mapped_ref_inc_locked(dev, ino, false);
}
static void vm_mapped_view_add_lazy(void *alloc_base, size_t size, tt_map_hold *mark = nullptr)
{
    if (!alloc_base || !size) return;
    uint8_t *base = (uint8_t *)alloc_base;
    tt::SysvScopedWrLock l(mapped_files_lock);
    size_t idx = vm_view_ht_find_locked(base);
    if (idx != SIZE_MAX) {
        if (size > vm_mapped_views[idx].size) vm_mapped_views[idx].size = size;
        return;
    }
    if (vm_mapped_views_n == vm_mapped_views_cap) {
        size_t ncap = vm_mapped_views_cap ? vm_mapped_views_cap * 2 : 64;
        void *nv = vm_table_grow(vm_mapped_views, vm_mapped_views_cap, ncap, sizeof(vm_mapped_view));
        if (!nv) return;
        vm_mapped_views = (vm_mapped_view *)nv;
        vm_mapped_views_cap = ncap;
    }
    size_t nidx = vm_mapped_views_n++;
    vm_mapped_views[nidx] = { base, size, 0, 0, ++vm_mapped_next_gen, false, false, mark ? mark->s : nullptr };
    if (mark) mark->s = nullptr;
    vm_view_ht_put_locked(base, nidx);
    vm_mapped_unresolved++;
}
static void vm_mapped_view_remove(void *alloc_base, tt_map_hold &mark)   /* mark: given back when mem_lock is free */
{
    if (!alloc_base) return;
    uint8_t *base = (uint8_t *)alloc_base;
    tt::SysvScopedWrLock l(mapped_files_lock);
    size_t idx = vm_view_ht_find_locked(base);
    if (idx == SIZE_MAX) return;
    mark.s = vm_mapped_views[idx].mark;
    if (vm_mapped_views[idx].resolved) vm_mapped_ref_dec_locked(vm_mapped_views[idx].dev, vm_mapped_views[idx].ino, vm_mapped_views[idx].approx_dev);
    else if (vm_mapped_unresolved) vm_mapped_unresolved--;
    vm_view_ht_erase_locked(base);
    size_t last = --vm_mapped_views_n;
    if (idx != last) {
        vm_mapped_views[idx] = vm_mapped_views[last];
        vm_view_ht_put_locked(vm_mapped_views[idx].base, idx);
    }
}

void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags)
{
    vm_change changed_;   /* (when it returns) */
    mem_lock_enter();
    register_flags_locked(base, size, prot, type, alloc_base, flags);
    if ((type == 0x40000 /* MEM_MAPPED */ && (flags & 32)) || (type == MEM_IMAGE && !(flags & (4 | 8))))
        vm_mapped_view_add_lazy(alloc_base, size);
    mem_lock_leave();
}
/* a view of a file's data section; mark: tt_share_map's for this view, or NULL */
void tt_memory_register_file_view(void *base, size_t size, DWORD prot, tt_share *mark)
{
    vm_change changed_;   /* (when it returns) */
    tt_map_hold hold(mark);
    mem_lock_enter();
    register_flags_locked(base, size, prot, 0x40000 /* MEM_MAPPED */, base, 32);
    vm_mapped_view_add_lazy(base, size, &hold);
    mem_lock_leave();
}
void tt_memory_register(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base)
{
    tt_memory_register_flags(base, size, prot, type, alloc_base, 0);
}
static void mark_allocation(void *alloc_base, uint16_t flag)
{
    mem_lock_enter();
    for (region_node *n = region_lower_bound((const uint8_t *)alloc_base); n && n->r.alloc_base == (uint8_t *)alloc_base; n = region_next(n)) {
        vm_mark_dirty(region_is_static(n->r.type, n->r.prot));
        rput(n->r.flags, (uint16_t)(n->r.flags | flag));
    }
    mem_lock_leave();
}
/* a SEC_IMAGE_NO_EXECUTE view (file_map.cpp): register_flags_locked gives every image PAGE_EXECUTE_WRITECOPY */
void tt_memory_set_alloc_prot(void *alloc_base, DWORD prot)
{
    mem_lock_enter();
    for (region_node *n = region_lower_bound((const uint8_t *)alloc_base); n && n->r.alloc_base == (uint8_t *)alloc_base; n = region_next(n)) {
        vm_mark_dirty(region_is_static(n->r.type, n->r.prot | prot));
        rput(n->r.alloc_prot, prot);
    }
    mem_lock_leave();
}
/* SEC_NO_CHANGE (ntdll_vm.cpp / file_map.cpp): lock page protections on every region of a mapped view */
void tt_memory_mark_no_change(void *alloc_base) { mark_allocation(alloc_base, 1); }
/* CreateDIBSection (gdi.cpp): readable, writable and there until GDI frees it (tt_memory_free_secured, or
 * tt_unmap_view_local with exact_base) */
void tt_memory_mark_secured(void *alloc_base) { mark_allocation(alloc_base, REG_F_SECURED); }
/* views of a SEC_RESERVE section (pagefile-backed, not named): their pages start reserved, VirtualAlloc(MEM_COMMIT)
 * commits them in the section, and every view of it sees them committed: a view mapped later at once, one mapped
 * before at its first touch (tt_vm_fault), VirtualQuery or VirtualProtect. The section's commit state (rsec: a
 * bitmap and a generation bumped by every commit) belongs to the section object: file_map.cpp creates it with the
 * object, the object and each view hold a reference (file.cpp drops the object's), so committed pages stay
 * committed while the section lives, views or not, as on Windows. A section handed to another process (spawn.cpp)
 * counts as all committed from then on: the other process does not see this bitmap. Committed pages get the view's
 * own protection (FILE_MAP_EXECUTE: executable). Each committed run is a host mapping of its own (mprotect splits
 * the view): sparse commits on a big section count toward vm.max_map_count, as VirtualAlloc's do. Bugs: such views
 * came out committed and writable; then (review 247) an executable view's picked-up pages were not executable, and
 * commit was rebuilt from the data file after the last view was unmapped (committed pages never written came back
 * reserved). (mem_lock; the fault path's first look at nrviews is unlocked) */
struct rsec { uint64_t pages; uint64_t *bits; uint64_t gen; int refs; bool shared; int fd; /* a file's view: tt_memory_file_view_section */
              uint64_t covered;    /* fd: the pages below this are committed (rsec_cover_file) */
              uint64_t tail_gen;   /* a SEC_COMMIT file's view: its pages past the file read committed while gen is this */
              rsec *dead_next; };
struct reserve_view { uint8_t *base; size_t size; uint64_t off; DWORD prot; rsec *sec; uint64_t seen_gen; };
static reserve_view *rviews; static int nrviews, caprviews;
/* a table mem_lock guards grown to n entries of sz bytes (old: old_n of them, unmapped): pages, not the heap. No malloc
 * or free under mem_lock: the fault handlers take it, and a heap page with PAGE_GUARD or glibc's arena lock held by a
 * faulting thread would end the process or deadlock. NULL: no memory, old stays. */
static void *vm_table_grow(void *old, size_t old_n, size_t n, size_t sz)
{
    void *p = vm_internal_mmap(NULL, n * sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    tt_vm_hide_range(p, n * sz);
    if (old) { memcpy(p, old, old_n * sz); tt_vm_unhide_range(old, old_n * sz); munmap(old, old_n * sz); }
    return p;
}
static int rview_find(const void *a)
{
    for (int k = 0; k < nrviews; k++) if ((const uint8_t *)a >= rviews[k].base && (const uint8_t *)a < rviews[k].base + rviews[k].size) return k;
    return -1;
}
/* the first page in [pg, end) that is committed in the section (set) or not (!set); end when none is */
static uint64_t rsec_next(const rsec *s, uint64_t pg, uint64_t end, bool set)
{
    if (s->shared) return set ? pg : end;
    while (pg < end) {
        if (pg >= s->pages) return set ? end : pg;
        uint64_t w = s->bits[pg >> 6];
        if (!set) w = ~w;
        w >>= pg & 63;
        if (w) { uint64_t r = pg + (uint64_t)__builtin_ctzll(w); return r < end ? r : end; }
        pg = (pg | 63) + 1;
    }
    return end;
}
/* where the committed run that page pg lies in begins, not below lo */
static uint64_t rsec_run_start(const rsec *s, uint64_t pg, uint64_t lo)
{
    if (s->shared) return lo;
    while (pg > lo) {
        if (!(pg & 63) && pg - lo >= 64 && s->bits[(pg >> 6) - 1] == ~0ull) pg -= 64;
        else if (s->bits[(pg - 1) >> 6] >> ((pg - 1) & 63) & 1) pg--;
        else break;
    }
    return pg;
}
/* a SEC_RESERVE section's commit state for a section of size bytes, one reference (NULL: no memory) */
void *tt_memory_section_new(uint64_t size)
{
    uint64_t pages = (size + 0xFFF) >> 12, words = (pages + 63) >> 6;
    if (words > SIZE_MAX / 8) return nullptr;
    rsec *s = (rsec *)calloc(1, sizeof *s);
    uint64_t *bits = s ? (uint64_t *)calloc((size_t)words + 1, 8) : nullptr;
    if (!bits) { free(s); return nullptr; }
    *s = (rsec){ pages, bits, 1, 1, false, -1, 0, 0, nullptr };
    return s;
}
/* a MEM_RESERVE view of a file's data section (ntdll_vm.cpp map_view): commit state over the section's first size
 * bytes, the pages the file holds (file_size) committed; VirtualAlloc(MEM_COMMIT) past them first extends the file
 * (rview_grow_file), as Windows extends the section of such a view. LMDB maps its whole map size this way and commits
 * each new page (bug: STATUS_INVALID_PARAMETER, before that STATUS_INVALID_VIEW_SIZE, so its environments failed
 * to open with "Access is denied": PoE2's PSO caches). One reference (NULL: no memory or descriptor).
 * Each view has its own commit state; another view's (or process's) growth of the file shows at the first touch
 * (rsec_cover_file). shortcut: VirtualQuery reports such pages reserved until touched; share the state through the
 * section object if a program needs it exact. */
void *tt_memory_file_view_section(int fd, uint64_t size, uint64_t file_size, bool commit_tail)
{
    rsec *s = (rsec *)tt_memory_section_new(size);
    if (!s) return nullptr;
    /* Win11 26100 VirtualQuery: a SEC_COMMIT file's MEM_RESERVE view reads committed (the view's protection) past the
     * file until the section changes (NtExtendSection, a commit: then per page). shortcut: Windows' answer follows its
     * page tables (a touch also ends it); upgrade if a program needs that exact */
    s->tail_gen = commit_tail ? s->gen : 0;
    s->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (s->fd < 0) { free(s->bits); free(s); return nullptr; }
    uint64_t n = std::min(s->pages, (file_size + 0xFFF) >> 12);
    memset(s->bits, 0xFF, (size_t)(n >> 6) * 8);
    if (n & 63) s->bits[n >> 6] = (1ull << (n & 63)) - 1;
    s->covered = n;
    return s;
}
bool tt_memory_section_extend(void *sec, uint64_t new_size)
{
    if (!sec) return true;
    rsec *s = (rsec *)sec;
    uint64_t pages = (new_size + 0xFFF) >> 12, new_words = (pages + 63) >> 6;
    if (new_words > SIZE_MAX / 8 - 1) return false;
    uint64_t *nb = nullptr;   /* the bigger bitmap, allocated with mem_lock dropped (vm_table_grow) */
    for (;;) {
        mem_lock_enter();
        uint64_t old_words = (s->pages + 63) >> 6;
        if (pages > s->pages && new_words > old_words) {
            if (!nb) {
                mem_lock_leave();
                if (!(nb = (uint64_t *)calloc((size_t)new_words + 1, 8))) return false;
                continue;   /* (another extend may have run meanwhile) */
            }
            memcpy(nb, s->bits, (size_t)old_words * 8);
            std::swap(nb, s->bits);   /* nb: the old one, freed below */
        }
        if (pages > s->pages) s->pages = pages;
        mem_lock_leave();
        free(nb);
        return true;
    }
}
/* drops a reference; the last one queues s on *dead, for rsec_free once mem_lock is dropped (vm_table_grow) */
static void rsec_put_locked(rsec *s, rsec **dead) { if (s && !--s->refs) { s->dead_next = *dead; *dead = s; } }
static void rsec_free(rsec *s)
{
    while (s) { rsec *nx = s->dead_next; if (s->fd >= 0) close(s->fd); free(s->bits); free(s); s = nx; }
}
/* the reserve views at ab go (mem_lock): their sections' last references for rsec_free */
static rsec *rviews_drop_locked(const uint8_t *ab)
{
    rsec *dead = nullptr;
    for (int k = 0; k < nrviews; )
        if (rviews[k].base == ab) { rsec_put_locked(rviews[k].sec, &dead); rviews[k] = rviews[nrviews - 1]; __atomic_store_n(&nrviews, nrviews - 1, __ATOMIC_RELEASE); }
        else k++;
    return dead;
}
void tt_memory_section_put(void *sec)
{
    if (!sec) return;
    rsec *dead = nullptr;
    mem_lock_enter();
    rsec_put_locked((rsec *)sec, &dead);
    mem_lock_leave();
    rsec_free(dead);
}
/* the committed pages of reserved [a, a+len) in reserve view k (inside it): accessible with the view's protection
 * and MEM_COMMIT in the table; true when any were */
static bool rview_pick_up(int k, uint8_t *a, size_t len)
{
    const reserve_view &v = rviews[k];
    bool any = false;
    uint64_t first = (v.off + (uint64_t)(a - v.base)) >> 12, end = first + ((len + 0xFFF) >> 12);
    for (uint64_t p = rsec_next(v.sec, first, end, true); p < end; p = rsec_next(v.sec, p, end, true)) {
        uint64_t q = rsec_next(v.sec, p, end, false);
        uint8_t *pa = a + ((p - first) << 12);
        size_t l = (size_t)((q - p) << 12);
        if (mprotect(pa, l, win_to_prot(v.prot)) == 0) {
            region_set(pa, l, v.prot, MEM_COMMIT);
            any = true;
        }
        p = q;
    }
    return any;
}
/* reserve view k catches up with what other views committed since it last looked (VirtualQuery, VirtualProtect):
 * only when the section's generation moved, no rescan per call */
static void rview_sync(int k)
{
    reserve_view &v = rviews[k];
    if (v.seen_gen == v.sec->gen) return;
    v.seen_gen = v.sec->gen;
    for (uint8_t *cur = v.base, *end = v.base + v.size; cur < end; ) {
        region_node *n = region_find(cur);
        if (!n) break;
        uint8_t *re = n->r.base + n->r.size;
        if (re > end) re = end;
        if (n->r.state == MEM_RESERVE) rview_pick_up(k, cur, (size_t)(re - cur));
        cur = re;
    }
}
/* region n (holding a) after the reserve view it may lie in caught up (rview_sync): its node now */
static void rsec_cover_file(rsec *s);
static region_node *rview_sync_at(const void *a, region_node *n)
{
    if (!n || !(n->r.flags & REG_F_RVIEW) || !nrviews) return n;
    int k = rview_find(a);
    /* a file view sees the file's growth here too, not only at a touch (Win11: NtExtendSection's pages committed) */
    if (k >= 0 && rviews[k].sec->fd >= 0) rsec_cover_file(rviews[k].sec);
    if (k < 0 || rviews[k].seen_gen == rviews[k].sec->gen) return n;
    rview_sync(k);
    return region_find(a);
}
/* commit [a, a+len) of reserve view k in the section */
static void rview_commit(int k, uint8_t *a, size_t len)
{
    reserve_view &v = rviews[k];
    rsec *s = v.sec;
    uint64_t lo = (v.off + (uint64_t)(a - v.base)) >> 12, hi = lo + ((len + 0xFFF) >> 12);
    if (hi > s->pages) hi = s->pages;
    while (lo < hi) {
        if (!(lo & 63) && hi - lo >= 64) { s->bits[lo >> 6] = ~0ull; lo += 64; }
        else { s->bits[lo >> 6] |= 1ull << (lo & 63); lo++; }
    }
    bool current = v.seen_gen == s->gen;   /* this view has its own commits already: no rescan for them */
    s->gen++;
    if (current) v.seen_gen = s->gen;
}
/* a file view's section (rsec fd) as far as the file reaches now: another process's view committed pages past the
 * end it had (grew the file), or NtExtendSection did, as Windows' one shared section of the file sees them. Async-
 * signal-safe (the fault path): fstat and the bitmap only. mem_lock held */
static void rsec_cover_file(rsec *s)
{
    struct stat st;
    if (fstat(s->fd, &st)) return;
    uint64_t n = std::min(s->pages, ((uint64_t)st.st_size + 0xFFF) >> 12);
    bool changed = false;
    for (uint64_t p = s->covered; p < n; p++) {   /* (bug: from 0, 218 us for each VirtualQuery with a file of 64 GB) */
        uint64_t &w = s->bits[p >> 6], m = 1ull << (p & 63);
        if (!(p & 63) && n - p >= 64) { changed |= w != ~0ull; w = ~0ull; p += 63; continue; }
        changed |= !(w & m); w |= m;
    }
    if (n > s->covered) s->covered = n;   /* (committed pages stay so, also when the file is shortened) */
    if (changed) s->gen++;
}
/* committing [.., end) of reserve view k of a file (rsec fd): the file offset the file must reach first */
static uint64_t rview_file_want(int k, const uint8_t *end) { return rviews[k].off + (uint64_t)(end - rviews[k].base); }
static bool rsec_file_reaches(const rsec *s, uint64_t want) { struct stat st; return !fstat(s->fd, &st) && (uint64_t)st.st_size >= want; }
/* the file fd reaches want, its space allocated (a hole would be a SIGBUS at a write through the view when the disk
 * is full); 0 or the error. Without mem_lock (disk I/O): the caller holds a reference to the section of fd. */
static DWORD rview_grow_file(int fd, uint64_t want)
{
    struct stat st;
    if (fstat(fd, &st)) return tt_errno_to_win(errno);
    if (st.st_size < 0 || (uint64_t)st.st_size >= want) return 0;
    int e = tt_file_grow(fd, (uint64_t)st.st_size, want);
    return tt_errno_to_win(e);
}
/* a view [base, base+size) of a SEC_RESERVE section (sec: tt_memory_section_new), mapped PROT_NONE at off with the
 * view's protection prot */
static void register_reserved_locked(void *base, size_t size, DWORD prot, void *sec, uint64_t off, uint8_t flags)
{
    region_carve((uint8_t *)base, size);
    rsec *s = (rsec *)sec;
    if (nrviews == caprviews) {
        int cap = caprviews ? caprviews * 2 : 64;
        if (void *nv = vm_table_grow(rviews, (size_t)caprviews, (size_t)cap, sizeof(reserve_view))) { rviews = (reserve_view *)nv; caprviews = cap; }
    }
    uint16_t rflags = (uint16_t)flags | (nrviews < caprviews ? REG_F_RVIEW : 0u);
    region_insert((region){ (uint8_t *)base, (uint8_t *)base, size, 0, 0x40000 /* MEM_MAPPED */, prot, MEM_RESERVE, rflags });
    if (nrviews < caprviews) {
        s->refs++;
        rviews[nrviews] = (reserve_view){ (uint8_t *)base, size, off, prot, s, s->gen };
        __atomic_store_n(&nrviews, nrviews + 1, __ATOMIC_RELEASE);
        rview_pick_up(nrviews - 1, (uint8_t *)base, size);
    } else if (s->fd < 0 && mprotect(base, size, win_to_prot(prot)) == 0) region_set((uint8_t *)base, size, prot, MEM_COMMIT);   /* no memory: committed, as before (a file's view stays reserved: past its end a touch would be a SIGBUS) */
}
void tt_memory_register_reserved(void *base, size_t size, DWORD prot, void *sec, uint64_t off)
{
    vm_change changed_;   /* (when it returns) */
    struct stat st;
    bool have_file = sec && ((rsec *)sec)->fd >= 0 && !fstat(((rsec *)sec)->fd, &st) && S_ISREG(st.st_mode);
    tt_map_hold mark(have_file ? tt_share_map(st.st_dev, st.st_ino) : nullptr);
    mem_lock_enter();
    register_reserved_locked(base, size, prot, sec, off, 0);
    if (have_file) vm_mapped_view_add_resolved(base, size, st.st_dev, st.st_ino, mark);
    mem_lock_leave();
}
/* a SEC_RESERVE section handed to another process (spawn.cpp): all of it committed from now on */
void tt_memory_section_shared(void *sec)
{
    if (!sec) return;
    mem_lock_enter();
    ((rsec *)sec)->shared = true;
    ((rsec *)sec)->gen++;
    mem_lock_leave();
}
/* the touch of a page of a reserve view (fault handler): true when the access may be retried, the page now committed
 * (another view committed it since) with a protection that allows it. Not for any committed page: a write to a
 * read-only or no-access one is the program's access violation at once (as the guard path's check). The pick-up
 * takes one run and splits at most one region into three: region_insert keeps that slack, so the handler never reallocates. */
static bool rview_fault(void *addr, int access)
{
    if (!__atomic_load_n(&nrviews, __ATOMIC_ACQUIRE) || mem_lock_held) return false;
    uint8_t *pg = (uint8_t *)((uintptr_t)addr & ~(uintptr_t)0xFFF);
    /* mem_lock only for a reserved page (a pick-up) or one that allows the access by now: anything else is no */
    bool no = false;
    if (vm_read([&] {
            region_node *n = region_find(pg);
            DWORD st = n ? rget(n->r.state) : 0, pr = n ? rget(n->r.prot) : 0;
            DWORD acc = n && st == MEM_COMMIT && !(pr & 0x100) ? pr & 0xFF : 0x01;
            no = !n || (st != MEM_RESERVE && (acc == 0x01 || (access == 1 && !(acc & 0xCC)) || (access == 8 && !(acc & 0xF0))));
            return true; }) && no) return false;
    mem_lock_enter();
    vm_busy_wait_locked((uintptr_t)pg, (uintptr_t)pg + 4096);
    int k = rview_find(pg);
    region_node *n = k >= 0 ? region_find(pg) : NULL;
    if (n && n->r.state == MEM_RESERVE) {
        region_in_fault = true;
        const reserve_view &v = rviews[k];
        if (v.sec->fd >= 0) rsec_cover_file(v.sec);
        /* all committed pages around it that this view still has reserved: one run, one mapping (bug: page by page, a signal for each) */
        auto page_at = [&v](const uint8_t *a) { return (v.off + (uint64_t)(a - v.base)) >> 12; };
        const uint64_t p = page_at(pg), lo = page_at(std::max(n->r.base, v.base)), hi = page_at(std::min(n->r.base + n->r.size, v.base + v.size)), end = rsec_next(v.sec, p, hi, false);
        if (end > p) {
            const uint64_t from = rsec_run_start(v.sec, p, lo);
            if (rview_pick_up(k, pg - ((p - from) << 12), (size_t)((end - from) << 12))) n = region_find(pg);
        }
        region_in_fault = false;
    }
    DWORD acc = n && n->r.state == MEM_COMMIT && !(n->r.prot & 0x100) ? n->r.prot & 0xFF : 0x01;
    bool ok = acc != 0x01 && (access != 1 || (acc & 0xCC)) && (access != 8 || (acc & 0xF0));
    mem_lock_leave();
    return ok;
}
/* pages of reserve views that another view of the section committed (tt_vm_ws_materialize) */
static bool rview_materialize(uintptr_t lo, uintptr_t hi)
{
    if (!__atomic_load_n(&nrviews, __ATOMIC_ACQUIRE)) return false;
    bool any = false;
    for (uintptr_t p = lo, at; ; p = at + 4096) {
        auto look = [&] {   /* the next reserved page of a view, region by region: a datagram socket asks before every receive */
            at = hi;
            for (uintptr_t q = p; q < hi; ) {
                region_node *n = region_find((void *)q);
                if (!n && !(n = region_upper_bound(q))) break;
                region r = rload(n->r);
                uintptr_t b = (uintptr_t)r.base, e = b + r.size;
                if (b >= hi || e <= q) break;
                if (r.state == MEM_RESERVE && (r.flags & REG_F_RVIEW)) { at = std::max(b, q); break; }
                q = e;
            }
            return true;
        };
        if (!vm_read(look)) { mem_lock_enter(); look(); mem_lock_leave(false); }
        if (at >= hi) return any;
        if (rview_fault((void *)at, 0)) any = true;
    }
}
static void cow_disarm_alloc_locked(uint8_t *ab)
{
    if (!cow_ever_open()) return;
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; n = region_next(n))
        if (cow_open(n->r)) page_state.disarm((uintptr_t)n->r.base, n->r.size);
}
void tt_memory_unregister(void *base)
{
    vm_change changed_;   /* (when it returns) */
    tt_map_hold mark;
    mem_lock_enter();
unreg_retry:
    uint8_t *ab = ((uint8_t*)base);
    size_t total = 0;
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; n = region_next(n)) {
        size_t e = (size_t)(n->r.base + n->r.size - ab);
        if (e > total) total = e;
    }
    if (total && vm_busy_wait_locked((uintptr_t)ab, (uintptr_t)ab + total)) goto unreg_retry;
    cow_disarm_alloc_locked(ab);
    vm_mapped_view_remove(ab, mark);
    rsec *dead = rviews_drop_locked(ab);
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; ) {
        region_node *nxt = region_next(n);
        region_erase(n);
        n = nxt;
    }
    mem_lock_leave();
    rsec_free(dead);
}

/* ---- the address-space layout of a 64-bit process (tt_address_space_init) ----
 * Windows hands out addresses bottom-up: VirtualAlloc, views and stacks of a 64-bit process lie low (below
 * 4 GiB, or at 1-3 TB for /HIGHENTROPYVA programs), far below 8 TB, and only MEM_TOP_DOWN and relocated images
 * go to the top. Linux places mappings top-down from 128 TB. Bug: every address Titania returned was above
 * 8 TB (0x7F..), which programs that pack a pointer into 43 or 44 bits (the lock-free lists of Microsoft's
 * 64-bit xaudio2_7.dll) do not survive.
 *
 * So the address space is divided at start, before anything is mapped for the program: every free range in
 * [64 KiB, 6 TB) and [8 TB, 128 TB) is reserved (PROT_NONE) and becomes a pool that only the functions below
 * allocate from, with their own bookkeeping (vm_free, under mem_lock) and MAP_FIXED over the reservation.
 * What is left free, [6 TB, 8 TB), is where the kernel puts every mapping it places itself: glibc's malloc
 * (the Windows heap), host libraries and drivers, thread stacks, TEBs. Nothing of the host can land in the
 * low range, and everything the program sees as data lies below 8 TB. Freed memory goes back to the
 * reservation. Without pools (32-bit, TITANIA_VM_LAYOUT=legacy, RLIMIT_AS) the kernel places everything. */
struct vm_range { uintptr_t lo, hi; };
static vm_range vm_pool[2048]; static int vm_npool;        /* what was reserved at start: sorted, fixed after it */
/* Augmented AVL tree of unallocated pool ranges keyed by lo with subtree max_len (mem_lock).
 * Slab-allocated via mmap + tt_vm_hide_range so nodes live at stable addresses and never call malloc. */
struct vm_free_node {
    uintptr_t lo, hi;
    uintptr_t max_len;
    vm_free_node *left, *right, *parent;
    int height;
};
static vm_free_node *vm_free_root;
static vm_free_node *vm_free_slab_head;
static uintptr_t vm_start = 0x100000;                      /* where bottom-up placement begins */
/* The highest address for what is placed without one (tt_vm_place_top): 0x7FFEFFFF in a program that is not large-address-aware,
 * which keeps pointers in 32 bits. What it asks for by address may lie above 4 GiB, as on Windows. */
#ifdef __x86_64__
static uintptr_t vm_place_max = 0x7FFFFFFEFFFFull;
static constexpr uintptr_t VM_BELOW_2G = 0x7FFEFFFF;
/* For such a program, left out of the pools: where tt_vm_mmap_user puts TEBs, the PEB and the like, whose owners give them back with munmap.
 * Placed below 0x78000000 so [0x78000000, 0x7FFE0000) stays in vm_pool[] for MEM_TOP_DOWN and VirtualAlloc2(LowestStartingAddress=0x7F000000). */
static constexpr uintptr_t VM_SMALL_LO = 0x68000000, VM_SMALL_HI = 0x78000000;
#endif
uint64_t tt_k32::vm_free_bytes;                             /* atomic: reserved and not allocated */
bool tt_vm_low;                                            /* pools are in use: program memory lies below 8 TB */
static inline uintptr_t up64k(uintptr_t v) { return (v + 0xFFFF) & ~(uintptr_t)0xFFFF; }

/* [a, e) against the pools: the index of the pool that holds all of it, -1 if it touches none, -2 if it
 * lies partly inside one */
static WINAPI int vm_pool_of(uintptr_t a, uintptr_t e)
{
    int lo = 0, hi = vm_npool;
    while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= a) lo = m + 1; else hi = m; }
    if (lo == vm_npool || vm_pool[lo].lo >= e) return -1;
    return vm_pool[lo].lo <= a && e <= vm_pool[lo].hi ? lo : -2;
}
static bool vm_touches_pool(uintptr_t a, uintptr_t e) { return vm_npool && vm_pool_of(a, e) != -1; }
static WINAPI __attribute__((noinline, cold)) bool vm_free_pool_grow(void)
{
    constexpr size_t slab_bytes = 64u << 10;
    void *p = vm_internal_mmap(nullptr, slab_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    tt_vm_hide_range(p, slab_bytes);
    vm_free_node *arr = (vm_free_node *)p;
    int count = (int)(slab_bytes / sizeof(vm_free_node));
    for (int i = 0; i < count - 1; i++) arr[i].left = &arr[i + 1];
    arr[count - 1].left = vm_free_slab_head;
    vm_free_slab_head = &arr[0];
    return true;
}
static WINAPI inline vm_free_node *vm_free_node_alloc(void)
{
    if (__builtin_expect(!vm_free_slab_head, 0) && !vm_free_pool_grow()) return NULL;
    vm_free_node *n = vm_free_slab_head;
    vm_free_slab_head = n->left;
    return n;
}
static inline void vm_free_node_free(vm_free_node *n)
{
    n->left = vm_free_slab_head;
    vm_free_slab_head = n;
}
static inline int vm_free_h(const vm_free_node *n) { return n ? n->height : 0; }
static inline void vm_free_update(vm_free_node *n)
{
    uintptr_t ml = n->hi - n->lo;
    if (n->left && n->left->max_len > ml) ml = n->left->max_len;
    if (n->right && n->right->max_len > ml) ml = n->right->max_len;
    n->max_len = ml;
    int lh = vm_free_h(n->left), rh = vm_free_h(n->right);
    n->height = (lh > rh ? lh : rh) + 1;
}
static inline void vm_free_update_up(vm_free_node *n)
{
    while (n) {
        const uintptr_t most = n->max_len;
        vm_free_update(n);
        if (n->max_len == most) return;   /* (only bounds change here, no height: nothing for the ranges above it) */
        n = n->parent;
    }
}
static inline int vm_free_bf(const vm_free_node *n) { return vm_free_h(n->left) - vm_free_h(n->right); }
static WINAPI vm_free_node *vm_free_rot_left(vm_free_node *x)
{
    vm_free_node *y = x->right, *p = x->parent;
    x->right = y->left;
    if (y->left) y->left->parent = x;
    y->left = x; x->parent = y; y->parent = p;
    if (!p) vm_free_root = y;
    else if (p->left == x) p->left = y;
    else p->right = y;
    vm_free_update(x); vm_free_update(y);
    return y;
}
static WINAPI vm_free_node *vm_free_rot_right(vm_free_node *y)
{
    vm_free_node *x = y->left, *p = y->parent;
    y->left = x->right;
    if (x->right) x->right->parent = y;
    x->right = y; y->parent = x; x->parent = p;
    if (!p) vm_free_root = x;
    else if (p->left == y) p->left = x;
    else p->right = x;
    vm_free_update(y); vm_free_update(x);
    return x;
}
static WINAPI void vm_free_rebalance(vm_free_node *n)
{
    while (n) {
        vm_free_update(n);
        int bf = vm_free_bf(n);
        if (bf > 1) {
            if (vm_free_bf(n->left) < 0) vm_free_rot_left(n->left);
            n = vm_free_rot_right(n);
        } else if (bf < -1) {
            if (vm_free_bf(n->right) > 0) vm_free_rot_right(n->right);
            n = vm_free_rot_left(n);
        }
        n = n->parent;
    }
}
static WINAPI void vm_free_insert_node(vm_free_node *n, uintptr_t lo, uintptr_t hi)
{
    n->lo = lo; n->hi = hi; n->max_len = hi - lo;
    n->left = n->right = NULL; n->height = 1;
    vm_free_node *p = NULL, *cur = vm_free_root;
    while (cur) {
        p = cur;
        cur = lo < cur->lo ? cur->left : cur->right;
    }
    n->parent = p;
    if (!p) vm_free_root = n;
    else if (lo < p->lo) p->left = n;
    else p->right = n;
    vm_free_rebalance(p);
}
static WINAPI bool vm_free_insert(uintptr_t lo, uintptr_t hi)
{
    vm_free_node *n = vm_free_node_alloc();
    if (!n) return false;
    vm_free_insert_node(n, lo, hi);
    return true;
}
static WINAPI void vm_free_erase(vm_free_node *z)
{
    vm_free_node *rebal = NULL;
    if (!z->left || !z->right) {
        vm_free_node *ch = z->left ? z->left : z->right, *p = z->parent;
        if (ch) ch->parent = p;
        if (!p) vm_free_root = ch;
        else if (p->left == z) p->left = ch;
        else p->right = ch;
        rebal = p;
    } else {
        vm_free_node *s = z->right;
        while (s->left) s = s->left;
        if (s->parent == z) {
            s->left = z->left; s->left->parent = s;
            s->parent = z->parent;
            rebal = s;
        } else {
            vm_free_node *sp = s->parent, *sr = s->right;
            sp->left = sr;
            if (sr) sr->parent = sp;
            s->left = z->left; s->left->parent = s;
            s->right = z->right; s->right->parent = s;
            s->parent = z->parent;
            rebal = sp;
        }
        if (!z->parent) vm_free_root = s;
        else if (z->parent->left == z) z->parent->left = s;
        else z->parent->right = s;
    }
    vm_free_node_free(z);
    vm_free_rebalance(rebal);
}
static WINAPI vm_free_node *vm_free_prev(vm_free_node *n)
{
    if (!n) return NULL;
    if (n->left) { n = n->left; while (n->right) n = n->right; return n; }
    while (n->parent && n == n->parent->left) n = n->parent;
    return n->parent;
}
static WINAPI vm_free_node *vm_free_last(void)
{
    vm_free_node *n = vm_free_root;
    if (!n) return NULL;
    while (n->right) n = n->right;
    return n;
}
/* the first free range that ends above a */
static WINAPI vm_free_node *vm_free_at(uintptr_t a)
{
    vm_free_node *n = vm_free_root, *res = NULL;
    while (n) {
        if (n->hi > a) { res = n; n = n->left; }
        else n = n->right;
    }
    return res;
}
/* take [a, e) out of free range n, which holds it */
static WINAPI bool vm_cut(vm_free_node *n, uintptr_t a, uintptr_t e)
{
    uintptr_t rlo = n->lo, rhi = n->hi;
    if (rlo < a && e < rhi) {
        vm_free_node *tail = vm_free_node_alloc();
        if (!tail) return false;
        n->hi = a;
        vm_free_update_up(n);
        vm_free_insert_node(tail, e, rhi);
    } else if (rlo < a) {
        n->hi = a;
        vm_free_update_up(n);
    } else if (e < rhi) {
        n->lo = e;
        vm_free_update_up(n);
    } else {
        vm_free_erase(n);
    }
    if (TT_64) __atomic_fetch_sub(&vm_free_bytes, e - a, __ATOMIC_RELAXED);
    return true;
}
/* [a, e), inside one pool, is free again. A range that is (partly) free already is a caller's bug: left alone. */
static WINAPI void vm_give(uintptr_t a, uintptr_t e)
{
    vm_free_node *nxt = vm_free_at(a);
    if (nxt && nxt->lo < e) {
        if (!mem_warn_kind) { mem_warn_kind = 1; mem_warn_lo = a; mem_warn_hi = e; }
        return;
    }
    vm_free_node *prv = nxt ? vm_free_prev(nxt) : vm_free_last();
    bool prev = prv && prv->hi == a, next = nxt && nxt->lo == e;
    if (prev && next) {
        prv->hi = nxt->hi;
        vm_free_erase(nxt);
        vm_free_update_up(prv);
    } else if (prev) {
        prv->hi = e;
        vm_free_update_up(prv);
    } else if (next) {
        nxt->lo = a;
        vm_free_update_up(nxt);
    } else {
        if (!vm_free_insert(a, e)) return;   /* out of memory for the tree: the range stays reserved, unused */
    }
    if (TT_64) __atomic_fetch_add(&vm_free_bytes, e - a, __ATOMIC_RELAXED);
}
static WINAPI uintptr_t vm_place_lo(vm_free_node *n, size_t span, uintptr_t lo, uintptr_t hi, size_t align, vm_free_node **out)
{
    if (!n || n->max_len < span) return 0;
    if (n->lo > lo) {
        if (uintptr_t r = vm_place_lo(n->left, span, lo, hi, align, out)) return r;
    }
    if (n->lo > hi) return 0;
    if (n->hi > lo && n->hi - n->lo >= span) {
        uintptr_t start = n->lo > lo ? n->lo : lo;
        uintptr_t c = (start + align - 1) & ~(uintptr_t)(align - 1);
        if (c >= start && c + span >= c && c + span - 1 <= hi && c + span <= n->hi) { *out = n; return c; }
    }
    if (n->hi <= hi) return vm_place_lo(n->right, span, lo, hi, align, out);
    return 0;
}
static WINAPI uintptr_t vm_place_hi(vm_free_node *n, size_t span, uintptr_t lo, uintptr_t hi, size_t align, vm_free_node **out)
{
    if (!n || n->max_len < span) return 0;
    if (n->hi <= hi) {
        if (uintptr_t r = vm_place_hi(n->right, span, lo, hi, align, out)) return r;
    }
    if (n->hi <= lo) return 0;
    if (n->lo <= hi && n->hi - n->lo >= span) {
        uintptr_t top = n->hi - 1 > hi ? hi + 1 : n->hi;
        if (top >= span) {
            uintptr_t c = (top - span) & ~(uintptr_t)(align - 1);
            if (c >= n->lo && c >= lo) { *out = n; return c; }
        }
    }
    if (n->lo > lo) return vm_place_hi(n->left, span, lo, hi, align, out);
    return 0;
}
/* a free place for span bytes that starts at lo or above and ends at hi or below, aligned: the lowest
 * (Windows' default) or, top_down, the highest. 0: none. *out: the free node it lies in. */
static WINAPI uintptr_t vm_place(size_t span, uintptr_t lo, uintptr_t hi, size_t align, bool top_down, vm_free_node **out)
{
    vm_free_node *last = vm_free_last();
    if (!last || !span || hi < lo) return 0;
    if (hi > last->hi - 1) hi = last->hi - 1;
    if (hi < lo) return 0;
    return top_down ? vm_place_hi(vm_free_root, span, lo, hi, align, out)
                    : vm_place_lo(vm_free_root, span, lo, hi, align, out);
}

static bool beyond_user_space(const void *a);
/* [addr, addr+size) reaches beyond the highest user address */
static bool beyond_limit(const void *addr, size_t size)
{
    uintptr_t max = tt_max_app_address();
    return (uintptr_t)addr > max || size > max - (uintptr_t)addr + 1;
}
uintptr_t tt_vm_place_top(void);
/* What Windows keeps for itself below 4 GiB, no change of its protection and no release: the page of KUSER_SHARED_DATA, and everything
 * above the limit of a 32-bit program or of a 64-bit one that is not large-address-aware. False: a lies in neither */
static bool kept_range(uintptr_t a, uintptr_t *lo, uintptr_t *last)
{
    const uintptr_t above = (TT_64 ? tt_vm_place_top() : tt_max_app_address()) + 1;
    if (a >= 0x7FFE0000u && a < 0x7FFE1000u) { *lo = 0x7FFE0000u; *last = 0x7FFE0FFFu; return true; }
    *lo = above; *last = 0xFFFFFFFFu;
    return a >= above && a <= 0xFFFFFFFFu;
}
/* VirtualProtect at a, where no memory of the program's lies: STATUS_INVALID_PAGE_PROTECTION inside of such a range, a conflict else
 * (Win11 26100, sweep111 q1440.vm.*.NtProtectVirtualMemory.*; bug: KUSER_SHARED_DATA became writable). PAGE_READONLY passes that check, and
 * the range above the limit is not committed (own-tests/classified.tsv vm.c:2896, x86; x64 inferred) */
static __attribute__((noinline, cold)) NTSTATUS protect_kept(uintptr_t a, size_t size, DWORD prot)
{
    uintptr_t lo, last;
    if (!kept_range(a, &lo, &last) || a + size - 1 < a || a + size - 1 > last) return (NTSTATUS)0xC0000018;
    return (NTSTATUS)(prot == 0x02 /* PAGE_READONLY */ ? 0xC000002D : 0xC0000045);
}
void tt_protect_put_out(void *dst, const void *src, size_t n, const void *a, size_t len, DWORD prot);
static __attribute__((noinline, cold)) NTSTATUS protect_conflict(DWORD *old, bool probe_user, const void *a)
{
    DWORD na = 0x01;
    if (old && probe_user) tt_protect_put_out(old, &na, sizeof na, a, 0, 0);
    else if (old) *old = na;
    return (NTSTATUS)0xC0000018;   /* STATUS_CONFLICTING_ADDRESSES */
}
/* the same beyond the limit of a 32-bit program: its last page may be the last one of the 4 GiB. A start in the program's own memory was not
 * recorded: STATUS_INVALID_PARAMETER as before */
static __attribute__((noinline, cold)) NTSTATUS protect_past_limit(uintptr_t a, size_t size, DWORD prot, DWORD *old, bool probe_user)
{
    NTSTATUS st = (NTSTATUS)0xC0000005;
    if (!old || (probe_user && !tt_probe_write_range(old, sizeof *old, &st))) return st;
    mem_lock_enter();
    const region_node *n = region_find((void *)a);
    const bool own = n && !(n->r.flags & 16);
    mem_lock_leave();
    if (own) return (NTSTATUS)0xC000000D;
    *old = 0x01;
    return protect_kept(a, size, prot);
}
/* VirtualFree and NtFreeVirtualMemory where nothing of the program's lies (st: what they say then) or where Windows keeps the memory for
 * itself (sweep111 q1440.vm.*.NtFreeVirtualMemory.*, VirtualFree.*) */
static __attribute__((noinline, cold)) NTSTATUS free_refused(uintptr_t a, size_t size, DWORD type, uint32_t st)
{
    if (type != MEM_RELEASE && type != MEM_DECOMMIT) return (NTSTATUS)st;
    if (TT_64 && beyond_limit((void *)a, size)) return (NTSTATUS)0xC000000D;
    uintptr_t lo, last;
    if (!kept_range(a, &lo, &last)) return (NTSTATUS)st;
    if (type == MEM_DECOMMIT) return (NTSTATUS)0xC0000045;   /* (error 87 recorded, the status inferred) */
    if (!size) return (NTSTATUS)((a & ~(uintptr_t)0xFFF) == lo ? 0xC0000045 : 0xC000009F /* STATUS_FREE_VM_NOT_AT_BASE */);
    return (NTSTATUS)(a + size - 1 >= a && a + size - 1 <= last ? 0xC0000045 : 0xC000001A /* STATUS_UNABLE_TO_FREE_VM */);
}
/* the error for memory there. Win11 26100: STATUS_INVALID_PARAMETER on x64, STATUS_CONFLICTING_ADDRESSES under WoW64,
 * large-address-aware or not */
DWORD tt_beyond_limit_error(void) { return TT_64 ? ERROR_INVALID_PARAMETER : 487 /* ERROR_INVALID_ADDRESS */; }
static void *map_aligned(void *hint, size_t size, int prot, int flags_extra)
{
    if (hint) {
        if (beyond_limit(hint, size)) { errno = EINVAL; return NULL; }
        void *p = mmap(hint, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE | flags_extra, -1, 0);
        if (p == hint) return p;
        if (p != MAP_FAILED) { munmap(p, size); errno = EEXIST; }   /* a kernel without MAP_FIXED_NOREPLACE */
        return NULL;
    }
    /* Linux's top-down allocator often lands on a 64 KiB boundary already (Windows-style 64 KiB
     * multiples keep it there): one syscall instead of mmap + two trimming munmaps */
    uint8_t *first = (uint8_t *)tt_vm_mmap_user(size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | flags_extra, -1, 0);
    if (first == MAP_FAILED) return NULL;
    if (!((uintptr_t)first & 0xFFFF)) return first;
    munmap(first, size);
    /* the space just below a top-down mapping is usually free: retry at the boundary below it */
    void *down = (void *)((uintptr_t)first & ~0xFFFFul);
    if ((uintptr_t)down >= 0x10000 && !beyond_limit(down, size)) {
        void *p = mmap(down, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE | flags_extra, -1, 0);
        if (p == down) return p;
        if (p != MAP_FAILED) munmap(p, size);
    }
    if (size + 0x10000 < size) { errno = ENOMEM; return NULL; }
    uint8_t *raw = (uint8_t *)tt_vm_mmap_user(size + 0x10000, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | flags_extra, -1, 0);
    if (raw == MAP_FAILED) return NULL;
    uint8_t *al = (uint8_t *)(((uintptr_t)raw + 0xFFFF) & ~0xFFFFul);
    if (al > raw) munmap(raw, al - raw);
    munmap(al + size, raw + size + 0x10000 - (al + size));
    return al;
}

static int host_vma_range_fast(uintptr_t a, uintptr_t *lo, uintptr_t *hi);
#ifdef __i386__
/* A large-address-aware 32-bit program may use all 4 GiB, but Windows (WOW64) hands memory out bottom-up: it lies
 * below 2 GiB until that is full. Linux places top-down from 0xF7xxxxxx, so every VirtualAlloc and heap block was
 * above 2 GiB, which code that keeps a pointer in 31 bits does not survive (mio puts a named pipe's token, a tokio
 * pointer, into the completion key as token << 1 | 1: tokio's named-pipe tests crashed on the cut-off address).
 * The lowest gap below 2 GiB that fits, as on Windows. vm_free_root is here what is free below 2 GiB as far as this knows: it begins as
 * all of it, what turns out to be taken (the program's image, memory at an address of the program's choice, the host's) is cut out
 * when it is met, and what is freed comes back (vm_low_freed). Only a guess: the mapping itself never replaces anything. Bug: a
 * walk through up to 4096 mappings, one PROCMAP_QUERY each, for every VirtualAlloc after a VirtualFree.
 * NULL: none there (the kernel places it), or 4096 mappings met in this call (the next one goes on from there). What the
 * host itself unmapped is found by beginning again, at every 65th request for which there is no room. mem_lock held.
 * shortcut: without PROCMAP_QUERY (kernels before 6.11) the kernel places it; parse /proc/self/maps if that matters. */
static constexpr uintptr_t VM_LOW_TOP = 0x80000000u;
static inline uintptr_t vm_low_top(void) { return std::min<uintptr_t>(tt_max_app_address() + 1, VM_LOW_TOP); }
static bool vm_low_known;
static unsigned vm_low_skip;
static uintptr_t vm_exe_lo, vm_exe_hi;   /* the program's image at its preferred base (tt_address_space_init): Windows maps it
                                          * before anything else, so what the runtime allocates first must not take it */
/* a place for span bytes, in free range *n; look: the kernel is asked, too. 0: none */
static uintptr_t vm_low_place(size_t span, bool look, vm_free_node **n, uintptr_t prefer_start = 0)
{
    const uintptr_t top = vm_low_top();
    const uintptr_t start = prefer_start > vm_start ? prefer_start : vm_start;
    for (int budget = 4096; budget > 0; budget--) {
        uintptr_t a = vm_place_lo(vm_free_root, span, start, top - 1, 0x10000, n);
        if (!a && start > vm_start) a = vm_place_lo(vm_free_root, span, vm_start, top - 1, 0x10000, n);
        if (!a) a = vm_place_lo(vm_free_root, span, 0x10000, top - 1, 0x10000, n);
        if (!a) {
            if (vm_low_skip) { vm_low_skip--; return 0; }
            vm_low_skip = 64;
            while (vm_free_root) vm_free_erase(vm_free_root);
            if (!(vm_low_known = vm_free_insert(0x10000, top))) return 0;
            continue;
        }
        uintptr_t lo = vm_exe_lo, hi = vm_exe_hi;
        if (a >= hi || a + span <= lo) {
            if (!look) return a;
            const int r = host_vma_range_fast(a, &lo, &hi);
            if (r < 0) return 0;
            if (!r || lo >= a + span) return a;
        }
        if (!vm_cut(*n, std::max((*n)->lo, lo & ~(uintptr_t)0xFFFF), hi < (*n)->hi ? up64k(hi) : (*n)->hi)) return 0;
    }
    return 0;
}
static inline void vm_low_freed(uintptr_t lo, uintptr_t hi);
static void *map_low(size_t size, int prot, uintptr_t prefer_start = 0)
{
    const uintptr_t span = up64k(size), top = vm_low_top();
    if (span < size || span > top - 0x10000) return NULL;
    for (int tries = 0; tries < 8; tries++) {   /* (a host thread may map there meanwhile) */
        vm_free_node *n;
        const uintptr_t a = vm_low_place(span, tries || size != span, &n, prefer_start);   /* (the mapping itself tells whether all of its units are free) */
        if (!a) return NULL;
        if (!vm_cut(n, a, a + span)) return NULL;
        bool pinned = vm_busy_add_locked(a, a + span);
        if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
        void *p = mmap((void *)a, size, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE, -1, 0);
        int e = errno;
        if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
        if (p == (void *)a) { if (pinned) vm_busy_remove_locked(a, a + span); return p; }
        if (p != MAP_FAILED) { munmap(p, size); vm_low_freed(a, a + span); if (pinned) vm_busy_remove_locked(a, a + span); return NULL; }   /* a kernel without MAP_FIXED_NOREPLACE */
        if (e != EEXIST) { vm_low_freed(a, a + span); if (pinned) vm_busy_remove_locked(a, a + span); return NULL; }
        if (pinned) vm_busy_remove_locked(a, a + span);
    }
    return NULL;
}
#endif
/* [lo, hi) was freed: map_low may find room there again. mem_lock held. */
static inline void vm_low_freed(uintptr_t lo, uintptr_t hi)
{
#ifdef __i386__
    const uintptr_t top = vm_low_top();
    if (!vm_low_known || lo >= top) return;
    lo &= ~(uintptr_t)0xFFFF;
    hi = hi < top ? up64k(hi) : top;
    /* (what was believed to be free although it was not: memory at an address of the program's choice) */
    for (vm_free_node *n; (n = vm_free_at(lo)) && n->lo < hi; vm_free_erase(n)) { lo = std::min(lo, n->lo); hi = std::max(hi, n->hi); }
    vm_give(lo, hi);
#else
    (void)lo, (void)hi;
#endif
}
/* Anonymous private memory for the program, mem_lock held: size bytes (pages) at addr (a 64 KiB boundary), or,
 * without one, placed inside [lo, hi] on an align boundary. An allocation owns the rest of its last 64 KiB
 * unit, as on Windows. NULL: errno is EEXIST when the address is taken, else ENOMEM. */
static bool region_overlaps_locked(uintptr_t lo, uintptr_t hi);
static void *vm_map_locked(void *addr, size_t size, int prot, bool top_down, uintptr_t lo = 0, uintptr_t hi = 0, size_t align = 0x10000,
                           int huge_madv = -1, bool *huge_madv_ok = nullptr, uintptr_t prefer_start = 0)
{
    uintptr_t a = (uintptr_t)addr, span = up64k(size);
    bool bounded = lo || hi;
    if (span < size) { errno = ENOMEM; return NULL; }
    if (a && a + span > a) vm_busy_wait_locked(a, a + span);
    if (vm_npool) {
        vm_free_node *fn = NULL;
        if (a) {
            int p = a + span < a ? -2 : vm_pool_of(a, a + span);
            if (p == -2) { errno = EEXIST; return NULL; }
            if (p >= 0) {
                fn = vm_free_at(a);
                if (!fn || fn->lo > a || a + span > fn->hi) {
                    /* Support reserving inside a 64 KiB pool unit whose head/hole was partially released
                     * by NtFreeVirtualMemory(MEM_RELEASE, size != 0): every unit in [a, a + span) must
                     * either be in vm_free or partially occupied by another region without overlapping [a, a + size). */
                    if (!region_overlaps_locked(a, a + size) && !vm_busy_overlaps_locked(a, a + size)) {
                        bool ok = true;
                        for (uintptr_t u = a; u < a + span; u += 0x10000) {
                            vm_free_node *un = vm_free_at(u);
                            bool in_free = un && un->lo <= u && u + 0x10000 <= un->hi;
                            if (!in_free && !region_overlaps_locked(u, u + 0x10000)) { ok = false; break; }
                        }
                        if (ok) {
                            /* Cut any fully-free 64 KiB units spanned by [a, a + span). */
                            uintptr_t cut_end = a;
                            for (uintptr_t u = a; u < a + span; u += 0x10000) {
                                vm_free_node *un = vm_free_at(u);
                                if (un && un->lo <= u && u + 0x10000 <= un->hi) {
                                    if (!vm_cut(un, u, u + 0x10000)) { ok = false; break; }
                                }
                                cut_end = u + 0x10000;
                            }
                            if (ok) {
                                if (prot != PROT_NONE) {
                                    bool pinned = vm_busy_add_locked(a, a + size);
                                    if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
                                    int mr = tt_eos_pre_p3_mprotect((void *)a, size, prot);
#ifdef __x86_64__
                                    if (mr != 0 && errno == ENOMEM && tt_vm_away_drain_sync())
                                        mr = tt_eos_pre_p3_mprotect((void *)a, size, prot);
#endif
                                    int e = errno;
                                    if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
                                    if (mr != 0) {
                                        if (pinned) vm_busy_remove_locked(a, a + size);
                                        for (uintptr_t u = a; u < cut_end; u += 0x10000)
                                            if (!region_overlaps_locked(u, u + 0x10000) && !vm_busy_overlaps_locked(u, u + 0x10000))
                                                vm_give(u, u + 0x10000);
                                        errno = e == EEXIST ? ENOMEM : e;
                                        return NULL;
                                    }
                                    if (pinned) vm_busy_remove_locked(a, a + size);
                                }
                                return (void *)a;
                            }
                            for (uintptr_t u = a; u < cut_end; u += 0x10000)
                                if (!region_overlaps_locked(u, u + 0x10000) && !vm_busy_overlaps_locked(u, u + 0x10000))
                                    vm_give(u, u + 0x10000);
                            errno = ENOMEM;
                            return NULL;
                        }
                    }
                    errno = EEXIST;
                    return NULL;
                }
            }
        } else {
            uintptr_t max = tt_max_app_address();
            if (!hi) hi = tt_vm_place_top();
            else if (hi >= max) hi = lo ? max : tt_vm_place_top();
            if (lo > hi || (lo && align > 0x10000 && (lo & (align - 1)))) { errno = EINVAL; return NULL; }
            if (!bounded && !top_down) {
                const uintptr_t start = prefer_start > vm_start ? prefer_start : vm_start;
                a = vm_place(span, start, hi, align, false, &fn);   /* below the start only when all above is taken */
                if (!a && start > vm_start) a = vm_place(span, vm_start, hi, align, false, &fn);
            }
            if (!a) a = vm_place(span, lo > 0x10000 ? lo : 0x10000, hi, align, top_down, &fn);
            if (!a) { errno = ENOMEM; return NULL; }
        }
        if (fn) {
            if (!vm_cut(fn, a, a + span)) { errno = ENOMEM; return NULL; }
            /* a free range of a pool is a fresh reservation (never touched, no access: tt_address_space_init and
             * vm_unmap_locked map it so): a reservation costs no system call, a commit one mprotect. Drop mem_lock
             * across mprotect/madvise so concurrent vm_read readers are not starved while [a, a + span) stays cut from
             * vm_free under tt_nosuspend. */
            if (prot != PROT_NONE || huge_madv >= 0) {
                bool pinned = vm_busy_add_locked(a, a + span);
                if (pinned) {
                    tt_nosuspend_enter();
                    mem_lock_leave(false);
                }
                int r = prot != PROT_NONE ? tt_eos_pre_p3_mprotect((void *)a, size, prot) : 0;
#ifdef __x86_64__
                if (r != 0 && errno == ENOMEM && tt_vm_away_drain_sync())
                    r = tt_eos_pre_p3_mprotect((void *)a, size, prot);
#endif
                int e = errno;
                if (r == 0 && huge_madv >= 0 && madvise((void *)a, size, huge_madv) == 0 && huge_madv_ok)
                    *huge_madv_ok = true;
                if (pinned) {
                    mem_lock_enter();
                    tt_nosuspend_leave();
                }
                if (r != 0) {
                    vm_give(a, a + span);
                    if (pinned) vm_busy_remove_locked(a, a + span);
                    errno = e == EEXIST ? ENOMEM : e;
                    return NULL;
                }
                if (pinned) vm_busy_remove_locked(a, a + span);
            }
            return (void *)a;
        }
    }
#ifdef __i386__
    if (!a && !top_down && !bounded) if (void *p = map_low(size, prot, prefer_start)) {
        if (huge_madv >= 0 && madvise(p, size, huge_madv) == 0 && huge_madv_ok) *huge_madv_ok = true;
        return p;
    }
#endif
    void *p = map_aligned(addr, size, prot, 0);   /* no pools, or an address outside them: wherever the kernel has room */
    if (p && huge_madv >= 0 && madvise(p, size, huge_madv) == 0 && huge_madv_ok) *huge_madv_ok = true;
    return p;
}
/* give memory from vm_map_locked back (all of it). anon: nothing but the anonymous memory of vm_map_locked was
 * ever mapped there (no view, no image). */
static int vm_test_remap_fail;   /* TITANIA_VM_TEST=remapfail (tests): the re-reservation below fails as it does at vm.max_map_count */
static bool region_overlaps_locked(uintptr_t lo, uintptr_t hi)
{
    region_node *cur = region_root, *cand = NULL;
    while (cur) {
        if ((uintptr_t)cur->r.base < hi) { cand = cur; cur = cur->right; }
        else cur = cur->left;
    }
    return cand && (uintptr_t)cand->r.base + cand->r.size > lo;
}
/* The pages of a large range, taken out of it under mem_lock and freed after that. Bug: freeing 64 MB takes the kernel
 * milliseconds, and every VirtualAlloc, VirtualFree, VirtualProtect and guard-page fault of the process waited for it (up to
 * 9 ms, 18 ms for a view of 256 MB: a stutter). mremap moves the page tables elsewhere in microseconds and leaves the range
 * mapped and empty, so nothing else changes under the lock and nobody sees anything unfinished after it. (In those
 * microseconds a late access of another thread reads zeros; a late write is dropped with the range.) */
/* (tests) how often a move was tried, in how many steps moved pages were freed, and the most address space taken beyond a range;
 * 3/4/ptr (>=0x10000): per-test userspace instruction counter via perf_event_open (tests/test_thread_cost_1440.c, SUD32-safe) */
static unsigned vm_away_count[3];
static __thread int test_perf_fd = -1;
DWORD tt_test_vm_away(uintptr_t which)
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || strcmp(h, "1") != 0) return 0xFFFFFFFF;
    if (which < 3) return __atomic_load_n(&vm_away_count[which], __ATOMIC_RELAXED);
    if (which == 3) {
        if (test_perf_fd >= 0) { close(test_perf_fd); test_perf_fd = -1; }
        struct perf_event_attr attr = {};
        attr.type = PERF_TYPE_HARDWARE;
        attr.size = sizeof attr;
        attr.config = PERF_COUNT_HW_INSTRUCTIONS;
        attr.exclude_kernel = 1;
        attr.exclude_hv = 1;
        int fd = (int)syscall(SYS_perf_event_open, &attr, (pid_t)0, -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (fd < 0) return 0;
        test_perf_fd = fd;
        return 1;
    }
    if (which == 4) {
        if (test_perf_fd >= 0) { close(test_perf_fd); test_perf_fd = -1; }
        return 0;
    }
    if (which >= 0x10000 && test_perf_fd >= 0) {
        uint64_t val = 0;
        ssize_t r;
        do { r = read(test_perf_fd, &val, sizeof val); } while (r < 0 && errno == EINTR);
        return r == (ssize_t)sizeof val && tt_poke_copy((void *)which, &val, sizeof val) ? 1u : 0u;
    }
    return 0xFFFFFFFF;
}
/* TITANIA_VM_TEST (tests). 1: pause before the pages are freed, 2: refuse, as before Linux 5.7, 4: late: a move is counted late,
 * and an allocation that failed looks at the moves when they are over, 6: cowfull: cow_close_locked cannot protect pages again */
static int8_t g_vm_away_test = -1;
static pthread_once_t g_vm_away_test_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) int vm_away_test_slow(void)
{
    pthread_once(&g_vm_away_test_once, [] {
        const char *m = getenv("TITANIA_VM_TEST");
        int8_t v = !m ? 0 : !strcmp(m, "pause") ? 1 : !strcmp(m, "refuse") ? 2 : !strcmp(m, "late") ? 5 : !strcmp(m, "cowfull") ? 6 : 0;
        __atomic_store_n(&g_vm_away_test, v, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_vm_away_test, __ATOMIC_ACQUIRE);
}
static inline int vm_away_test(void)
{
    int8_t v = __atomic_load_n(&g_vm_away_test, __ATOMIC_ACQUIRE);
    return __builtin_expect(v >= 0, 1) ? (int)v : vm_away_test_slow();
}
static void vm_away_sleep(int ms) { timespec ts = { 0, ms * 1000000 }; nanosleep(&ts, NULL); }
/* How many moves were begun (mem_lock) and how many are finished. i386: the pages take address space twice for a while;
 * vm_away_moving tracks off-lock take_mapped() calls between mremap() and vm_away_begun++. */
static uint32_t vm_away_begun, vm_away_done, vm_away_moving, vm_away_waiters;
uint32_t tt_vm_away_seen(void) { return sizeof(void *) == 8 ? 0 : __atomic_load_n(&vm_away_done, __ATOMIC_ACQUIRE); }
bool tt_heap_give_room(bool taken);   /* kernel32_heap.cpp */
/* An allocation found no room, and tt_vm_away_seen was called before it looked: true when a move ended since then (those that are
 * running are waited for), or the heaps gave back what they had kept, and it may try again. Other pages may have been moved meanwhile: the callers go on until this is false,
 * 8 times at most. Not with mem_lock, or any other lock that a free takes after it. */
#ifndef __x86_64__
static void vm_away_wait_undo(void *p)
{
    if (p) __atomic_fetch_sub(&vm_away_waiters, 1, __ATOMIC_RELEASE);
}
#endif
static bool vm_away_wait(uint32_t seen, bool taken)   /* taken: the address the program asked for is in use */
{
#ifdef __x86_64__
    (void)seen;
    return !taken && tt_vm_away_drain_sync();
#else
    const int e = errno;
    auto now = [](const uint32_t *n) { return __atomic_load_n(n, __ATOMIC_ACQUIRE); };
    /* SEQ_CST Dekker with vm_away::take_mapped and vm_away::drop so zero-waiter frees skip FUTEX_WAKE (H9P-7). */
    tt::UnwindUndo wait_undo(nullptr, vm_away_wait_undo, /*at_end=*/true);
    {
        tt::NoSuspend ns;
        __atomic_fetch_add(&vm_away_waiters, 1, __ATOMIC_SEQ_CST);
        wait_undo.held(&vm_away_waiters);
    }
    for (uint32_t mv; (mv = __atomic_load_n(&vm_away_moving, __ATOMIC_SEQ_CST)) != 0; )
        syscall(SYS_futex, &vm_away_moving, FUTEX_WAIT_PRIVATE, mv, NULL, NULL, 0);
    if (vm_away_test() & 4) while (now(&vm_away_done) != now(&vm_away_begun)) vm_away_sleep(1);
    mem_lock_enter();   /* (who looked without it may have met pages that were moved but not counted yet) */
    const uint32_t begun = now(&vm_away_begun);
    mem_lock_leave(false);
    uint32_t done;
    while ((int32_t)(begun - (done = __atomic_load_n(&vm_away_done, __ATOMIC_SEQ_CST))) > 0)
        syscall(SYS_futex, &vm_away_done, FUTEX_WAIT_PRIVATE, done, NULL, NULL, 0);
    {
        tt::NoSuspend ns;
        wait_undo.end();
        __atomic_fetch_sub(&vm_away_waiters, 1, __ATOMIC_RELEASE);
    }
    const bool room = done != seen || tt_heap_give_room(taken);
    errno = e;
    return room;
#endif
}
bool tt_vm_away_wait(uint32_t seen) { return vm_away_wait(seen, false); }
/* Are 256 MB contiguous free beside [lo, hi) or elsewhere in user VA (while [lo, hi) is mapped)?
 * Fast path: 2 PROCMAP_QUERY checks adjacent to [lo, hi). Fallback: O(1) 128 MB stride scan across <=4 GiB
 * (every >=256 MB gap must contain a 128 MB aligned block, at most 31 probes, zero VA reserved). */
static bool vm_room_beside(uintptr_t lo, uintptr_t hi)
{
    constexpr uintptr_t NEED = 256u << 20, HALF = NEED / 2;
    uintptr_t a = 0, e = 0;
    int r = lo > NEED ? host_vma_range_fast(lo - NEED, &a, &e) : 0;
    if (r < 0) return false;
    if (r == 1 && a >= lo) return true;
    r = host_vma_range_fast(hi, &a, &e);
    if (r < 0) return false;
    if (r == 1 && a > hi && a - hi >= NEED) return true;
    const uintptr_t top = tt_max_app_address() + 1;
    for (uintptr_t p = HALF; p <= top - HALF; p += HALF) {
        r = host_vma_range_fast(p, &a, &e);
        if (r < 0) return false;
        uintptr_t end = (r == 0 || a > top) ? top : a;
        if (end < p + HALF) {
            if (r == 1 && e > p) {
                uintptr_t next = (e + HALF - 1) & ~(HALF - 1);
                if (next <= p || next > top - HALF) break;
                p = next - HALF;
            }
            continue;
        }
        if (end - p >= NEED) return true;
        const uintptr_t below = NEED - (end - p);
        if (p - below < 0x10000u) continue;
        uintptr_t a2 = 0, e2 = 0;
        int r2 = host_vma_range_fast(p - below, &a2, &e2);
        if (r2 < 0) return false;
        if (r2 == 0 || a2 >= p) return true;
    }
    return false;
}
struct vm_away_part { void *at; size_t size; };
static constexpr size_t VM_AWAY_TABLE = 2u << 20;
static constexpr size_t VM_MADV_PRE_MIN = 128u << 10;   /* pre-zap anonymous pages under shared mmap_read_lock before MAP_FIXED */
static __attribute__((noinline, cold)) void vm_away_drop_parts(const vm_away_part *parts, int n)
{
    for (int i = 0; i < n; i++) {
        /* munmap keeps the others' mmap and mprotect waiting as long as it frees pages, MADV_DONTNEED does not (before Linux
         * 6.17 it lets them in between two steps: at most 16 MB each, up to 1 GB). At most 65 steps, however little of the
         * range is in use, and none ends within a huge page */
        uintptr_t p = (uintptr_t)parts[i].at;
        const size_t size = parts[i].size, most = std::max(size / 64, std::min<size_t>(size / 16, 16u << 20));
        const uintptr_t e = p + size, step = (most + VM_AWAY_TABLE - 1) & ~(VM_AWAY_TABLE - 1);
        for (uintptr_t next; p < e; p = next) {
            const uintptr_t d = step - p % step;
            next = e - p > d ? p + d : e;
            madvise((void *)p, next - p, MADV_DONTNEED);
            __atomic_fetch_add(&vm_away_count[1], 1, __ATOMIC_RELAXED);
        }
        munmap(parts[i].at, parts[i].size);
        tt_vm_unhide_range(parts[i].at, parts[i].size);
    }
    __atomic_fetch_add(&vm_away_done, 1, __ATOMIC_SEQ_CST);
    if (sizeof(void *) == 4 && __atomic_load_n(&vm_away_waiters, __ATOMIC_SEQ_CST) != 0)
        syscall(SYS_futex, &vm_away_done, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
}
#ifdef __x86_64__
/* Lazy background reaper for detached vm_away ranges (x86-64 only): VirtualFree/UnmapViewOfFile returns
 * immediately once MREMAP_DONTUNMAP detaches the pages, while this thread runs MADV_DONTNEED + munmap
 * off the game's allocator lock. Queue grows dynamically (no cap); OOM falls back to synchronous drop. */
struct vm_away_batch {
    vm_away_batch *next;
    int n;
    vm_away_part part[16];
};
static constexpr unsigned VM_REAPER_MAX_SPARES = 16;
static pthread_mutex_t vm_reaper_start_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t vm_reaper_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t vm_reaper_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t vm_reaper_done_cv = PTHREAD_COND_INITIALIZER;
static int vm_reaper_started;      /* 0 = not started, 1 = running, -1 = create failed */
static int vm_reaper_sync_mode;    /* 1 = process exit or forked child: drop synchronously */
static uint32_t vm_reaper_inflight;
static vm_away_batch *vm_reaper_head, *vm_reaper_tail, *vm_reaper_spare;
static unsigned vm_reaper_spare_cnt, vm_reaper_busy_cnt;
static bool vm_reaper_stop;

static void vm_away_reaper_atfork_child(void)
{
    __atomic_store_n(&vm_reaper_sync_mode, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&vm_reaper_started, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&vm_reaper_inflight, 0, __ATOMIC_RELAXED);
    vm_reaper_head = vm_reaper_tail = vm_reaper_spare = nullptr;
    vm_reaper_spare_cnt = 0;
    vm_reaper_busy_cnt = 0;
    vm_reaper_stop = false;
    vm_reaper_mu = PTHREAD_MUTEX_INITIALIZER;
    vm_reaper_start_mu = PTHREAD_MUTEX_INITIALIZER;
    vm_reaper_cv = PTHREAD_COND_INITIALIZER;
    vm_reaper_done_cv = PTHREAD_COND_INITIALIZER;
}
static void *vm_away_reaper_main(void *)
{
    extern int tt_anticheat_main_launcher(void);
    if (getenv("EAC_LAUNCHERDIR") || tt_anticheat_main_launcher() == 2)
        syscall(SYS_prctl, PR_SET_NAME, "tt-vm-reaper", 0, 0, 0);
    else
        pthread_setname_np(pthread_self(), "tt-vm-reaper");
    for (;;) {
        vm_away_batch *b = nullptr;
        {
            tt::SysvScopedLock lk(vm_reaper_mu);
            while (!vm_reaper_head && !vm_reaper_stop)
                pthread_cond_wait(&vm_reaper_cv, &vm_reaper_mu);
            if (!vm_reaper_head && vm_reaper_stop) {
                if (!vm_reaper_busy_cnt) pthread_cond_broadcast(&vm_reaper_done_cv);
                break;
            }
            b = vm_reaper_head;
            vm_reaper_head = b->next;
            if (!vm_reaper_head) vm_reaper_tail = nullptr;
            b->next = nullptr;
            vm_reaper_busy_cnt++;
        }
        vm_away_drop_parts(b->part, b->n);
        vm_away_batch *to_free = nullptr;
        {
            tt::SysvScopedLock lk(vm_reaper_mu);
            if (vm_reaper_spare_cnt < VM_REAPER_MAX_SPARES) {
                b->next = vm_reaper_spare;
                vm_reaper_spare = b;
                vm_reaper_spare_cnt++;
            } else {
                to_free = b;
            }
            vm_reaper_busy_cnt--;
            __atomic_fetch_sub(&vm_reaper_inflight, 1, __ATOMIC_RELEASE);
            if (!vm_reaper_head && !vm_reaper_busy_cnt)
                pthread_cond_broadcast(&vm_reaper_done_cv);
        }
        if (to_free) free(to_free);
    }
    return nullptr;
}
static int vm_away_reaper_ensure_started(void)
{
    static pthread_once_t hooks_once = PTHREAD_ONCE_INIT;
    pthread_once(&hooks_once, [] { pthread_atfork(nullptr, nullptr, vm_away_reaper_atfork_child); });
    tt::SysvScopedLock sl(vm_reaper_start_mu);
    int st = __atomic_load_n(&vm_reaper_started, __ATOMIC_ACQUIRE);
    if (st != 0) return st;
    if (__atomic_load_n(&vm_reaper_sync_mode, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE))
        return -1;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    long min_stk = sysconf(_SC_THREAD_STACK_MIN);
    size_t stk_sz = (min_stk > 0 && (size_t)min_stk > (128u << 10)) ? (size_t)min_stk : (128u << 10);
    pthread_attr_setstacksize(&attr, stk_sz);
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    pthread_t th;
    int rc = pthread_create(&th, &attr, vm_away_reaper_main, nullptr);
    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
    pthread_attr_destroy(&attr);
    if (rc == 0) {
        __atomic_store_n(&vm_reaper_started, 1, __ATOMIC_SEQ_CST);
        return 1;
    }
    __atomic_store_n(&vm_reaper_started, -1, __ATOMIC_RELEASE);
    return -1;
}
static __attribute__((noinline, cold)) bool vm_away_reaper_enqueue(const vm_away_part *parts, int n)
{
    if (__builtin_expect(tt_in_fault_handler != 0 || tt_unwind_ending ||
                         __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) != 0 ||
                         __atomic_load_n(&vm_reaper_sync_mode, __ATOMIC_ACQUIRE) != 0, 0))
        return false;
    int st = __atomic_load_n(&vm_reaper_started, __ATOMIC_ACQUIRE);
    if (st == 0) st = vm_away_reaper_ensure_started();
    if (st != 1) return false;
    {
        tt::SysvScopedLock lk(vm_reaper_mu);
        if (vm_reaper_stop || __atomic_load_n(&vm_reaper_sync_mode, __ATOMIC_ACQUIRE)) return false;
        if (vm_away_batch *b = vm_reaper_spare) {
            vm_reaper_spare = b->next;
            vm_reaper_spare_cnt--;
            b->next = nullptr;
            b->n = n;
            memcpy(b->part, parts, (size_t)n * sizeof(vm_away_part));
            if (vm_reaper_tail) vm_reaper_tail->next = b;
            else vm_reaper_head = b;
            vm_reaper_tail = b;
            __atomic_fetch_add(&vm_reaper_inflight, 1, __ATOMIC_SEQ_CST);
            pthread_cond_signal(&vm_reaper_cv);
            return true;
        }
    }
    auto *b = (vm_away_batch *)malloc(sizeof(vm_away_batch));
    if (!b) return false;
    b->next = nullptr;
    b->n = n;
    memcpy(b->part, parts, (size_t)n * sizeof(vm_away_part));
    {
        tt::SysvScopedLock lk(vm_reaper_mu);
        if (vm_reaper_stop || __atomic_load_n(&vm_reaper_sync_mode, __ATOMIC_ACQUIRE)) {
            lk.unlock();
            free(b);
            return false;
        }
        if (vm_reaper_tail) vm_reaper_tail->next = b;
        else vm_reaper_head = b;
        vm_reaper_tail = b;
        __atomic_fetch_add(&vm_reaper_inflight, 1, __ATOMIC_SEQ_CST);
        pthread_cond_signal(&vm_reaper_cv);
    }
    return true;
}
static __attribute__((noinline, cold)) bool vm_away_drain_impl(bool stop_reaper)
{
    if (stop_reaper) __atomic_store_n(&vm_reaper_sync_mode, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&vm_reaper_started, __ATOMIC_SEQ_CST) != 1) return false;
    if (!stop_reaper && __atomic_load_n(&vm_reaper_inflight, __ATOMIC_ACQUIRE) == 0) return false;
    int saved_errno = errno;
    struct timespec dl = {};
    if (stop_reaper) {
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += 1;
    }
    bool drained = false;
    bool signaled_stop = false;
    for (;;) {
        vm_away_batch *b = nullptr;
        {
            tt::SysvScopedLock lk(vm_reaper_mu);
            if (stop_reaper && !signaled_stop) {
                vm_reaper_stop = true;
                pthread_cond_signal(&vm_reaper_cv);
                signaled_stop = true;
            }
            if (!stop_reaper && vm_reaper_head) {
                b = vm_reaper_head;
                vm_reaper_head = b->next;
                if (!vm_reaper_head) vm_reaper_tail = nullptr;
                b->next = nullptr;
                vm_reaper_busy_cnt++;
                drained = true;
                tt_nosuspend_enter();
            } else if (vm_reaper_head || vm_reaper_busy_cnt) {
                drained = true;
                if (stop_reaper) {
                    if (pthread_cond_clockwait(&vm_reaper_done_cv, &vm_reaper_mu, CLOCK_MONOTONIC, &dl) == ETIMEDOUT)
                        break;
                } else {
                    pthread_cond_wait(&vm_reaper_done_cv, &vm_reaper_mu);
                }
                continue;
            } else {
                break;
            }
        }
        vm_away_drop_parts(b->part, b->n);
        vm_away_batch *to_free = nullptr;
        {
            tt::SysvScopedLock lk(vm_reaper_mu);
            if (vm_reaper_spare_cnt < VM_REAPER_MAX_SPARES) {
                b->next = vm_reaper_spare;
                vm_reaper_spare = b;
                vm_reaper_spare_cnt++;
            } else {
                to_free = b;
            }
            vm_reaper_busy_cnt--;
            __atomic_fetch_sub(&vm_reaper_inflight, 1, __ATOMIC_RELEASE);
            if (!vm_reaper_head && !vm_reaper_busy_cnt)
                pthread_cond_broadcast(&vm_reaper_done_cv);
        }
        tt_nosuspend_leave();
        if (to_free) free(to_free);
    }
    errno = saved_errno;
    return drained;
}
static inline bool vm_away_has_pending(void) { return __atomic_load_n(&vm_reaper_inflight, __ATOMIC_ACQUIRE) != 0; }
bool tt_vm_away_drain_sync(void) { return vm_away_drain_impl(false); }
void tt_vm_away_shutdown(void) { (void)vm_away_drain_impl(true); }
#else
static inline bool vm_away_has_pending(void) { return false; }
bool tt_vm_away_drain_sync(void) { return false; }
void tt_vm_away_shutdown(void) {}
#endif
static inline bool vm_remap_prot_none(void *p, size_t n)
{
    if (mmap(p, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0) != MAP_FAILED)
        return true;
#ifdef __x86_64__
    if (errno == ENOMEM && tt_vm_away_drain_sync() &&
        mmap(p, n, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0) != MAP_FAILED)
        return true;
#endif
    return false;
}
struct vm_away {
    static constexpr size_t LARGE = sizeof(void *) == 8 ? (2u << 20) : (4u << 20), TABLE = VM_AWAY_TABLE;
    vm_away_part part[16];
    int n = 0;
    vm_away() = default;
    vm_away(const vm_away &) = delete;
    ~vm_away() { if (__builtin_expect(n != 0, 0)) drop(); }   /* (declared before mem_lock is taken) */
    struct span { uint8_t *lo; size_t sz; };
    int collect_committed(uint8_t *a, uint8_t *e, span *out, int cap) const
    {
        if (__builtin_expect((size_t)(e - a) < LARGE, 1)) return 0;
        int cnt = 0;
        for (region_node *k = region_first_ending_above(a); k && k->r.base < e && cnt < cap; k = region_next(k)) {
            uint8_t *lo = std::max(k->r.base, a), *hi = std::min(k->r.base + k->r.size, e);
            if (k->r.state == MEM_COMMIT && lo < hi && (size_t)(hi - lo) >= LARGE) out[cnt++] = { lo, (size_t)(hi - lo) };
        }
        return cnt;
    }
    __attribute__((noinline, cold)) void take_mapped(void *a, size_t size)
    {
        /* a free place, aligned like the range when >= 2 MiB (whole page tables move then). Only a hint: MREMAP_FIXED that fails
         * can leave a hole, which another thread's mapping may fill. i386: not where it would be scarce, others may want it meanwhile */
        const size_t pad = size >= TABLE ? TABLE : 0;
        const size_t ask = size + pad;
        void *room = mmap(NULL, ask, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
#ifdef __x86_64__
        if (room == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
            room = mmap(NULL, ask, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
#endif
        if (room == MAP_FAILED) return;
        unsigned prev = __atomic_load_n(&vm_away_count[2], __ATOMIC_RELAXED), want = (unsigned)(ask - size);
        while (want > prev && !__atomic_compare_exchange_n(&vm_away_count[2], &prev, want, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
        const bool scarce = sizeof(void *) == 4 && !vm_room_beside((uintptr_t)room, (uintptr_t)room + ask);
        munmap(room, ask);
        if (scarce) return;
        int had = n;
        if (sizeof(void *) == 4) __atomic_fetch_add(&vm_away_moving, 1, __ATOMIC_ACQ_REL);
        const uintptr_t to = pad ? (uintptr_t)room + (((uintptr_t)a - (uintptr_t)room) & (TABLE - 1)) : (uintptr_t)room;
        move((uintptr_t)a, to, size);
        if (!had && n) {
            tt_nosuspend_enter();   /* (a thread terminated before drop would leave the memory behind) */
            if (vm_away_test() & 4) vm_away_sleep(100);
            __atomic_fetch_add(&vm_away_begun, 1, __ATOMIC_RELEASE);
        }
        if (sizeof(void *) == 4 && __atomic_sub_fetch(&vm_away_moving, 1, __ATOMIC_SEQ_CST) == 0 &&
            __atomic_load_n(&vm_away_waiters, __ATOMIC_SEQ_CST) != 0)
            syscall(SYS_futex, &vm_away_moving, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL, NULL, 0);
    }
private:
    void move(uintptr_t a, uintptr_t to, size_t size)
    {
        if (n == (int)std::size(part)) return;
        __atomic_fetch_add(&vm_away_count[0], 1, __ATOMIC_RELAXED);
        tt_vm_hide_range((void *)to, size);   /* (first: a program that walks its address space must not find the pages there) */
        errno = EINVAL;
        long p = vm_away_test() & 2 ? -1 : syscall(SYS_mremap, a, size, size, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, to);   /* (glibc before 2.41 drops the hint) */
#ifdef __x86_64__
        if (p == -1 && errno == ENOMEM && !(vm_away_test() & 2) && tt_vm_away_drain_sync()) {
            errno = EINVAL;
            p = syscall(SYS_mremap, a, size, size, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, to);
        }
#endif
        const bool pieces = p == -1 && errno == EFAULT;   /* several mappings */
        if (p != (long)to) tt_vm_unhide_range((void *)to, size);
        if (p != -1) {
            if (p != (long)to) tt_vm_hide_range((void *)p, size);
            part[n++] = { (void *)p, size };
            return;
        }
        if (!pieces || size < LARGE) return;   /* what stays is freed under the lock, as is everything on a kernel without this */
        const size_t align = size >= 2 * TABLE ? TABLE : 0x1000u;
        size_t half = (size / 2 + align - 1) & ~(align - 1);
        if (!half || half >= size) return;
        move(a, to, half);
        move(a + half, to + half, size - half);
    }
    __attribute__((noinline, cold)) void drop()
    {
        int saved_errno = errno;
        vm_changed();   /* (not only after the slow part: another process writes into what it remembers until it sees this) */
#ifdef __x86_64__
        if (__builtin_expect(vm_away_test() == 0, 1) && vm_away_reaper_enqueue(part, n)) {
            n = 0;
            tt_nosuspend_leave();
            errno = saved_errno;
            return;
        }
#endif
        if (vm_away_test() & 1) vm_away_sleep(200);   /* (tests: what others can do meanwhile) */
        vm_away_drop_parts(part, n);
        n = 0;
        tt_nosuspend_leave();
        errno = saved_errno;
    }
};
bool tt_vm_any_locked;   /* the program has called VirtualLock */
static uint64_t vm_unmap_gen;   /* bumped under mem_lock on MEM_RELEASE / MEM_DECOMMIT */
/* a fresh reservation over private memory [a, a + size), mem_lock held; runs away.take_mapped + mmap(MAP_FIXED)
 * (or madvise(MADV_DONTNEED) alone when already PROT_NONE) and optional write-watch rearm off mem_lock under vm_busy
 * so concurrent vm_read readers and VM mutators are not stalled behind kernel mmap_write_lock / TLB shootdowns. */
static bool map_afresh_locked(uint8_t *a, size_t size, vm_away &away, bool rearm_ww = false, bool already_prot_none = false)
{
    vm_away::span spans[16];
    int nspans = away.collect_committed(a, a + size, spans, 16);
    bool use_madv = already_prot_none && !rearm_ww && nspans == 0 &&
                    !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED);
    bool pinned = vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + size);
    if (pinned) {
        tt_nosuspend_enter();
        mem_lock_leave(false);
    }
    for (int i = 0; i < nspans; i++) away.take_mapped(spans[i].lo, spans[i].sz);
    bool ok = use_madv && madvise(a, size, MADV_DONTNEED) == 0;
    if (!ok) {
        ok = vm_remap_prot_none(a, size);
        if (!ok && away.n) {
            tt_eos_pre_p3_mprotect(a, size, PROT_NONE);   /* (the contents are gone already) */
            madvise(a, size, MADV_DONTNEED);
            ok = true;
        }
    }
    if (ok && rearm_ww) {
        extern void tt_write_watch_rearm(void *addr, size_t size);
        tt_write_watch_rearm(a, size);   /* a watched range keeps its watch on the new pages */
    }
    if (pinned) {
        mem_lock_enter();
        tt_nosuspend_leave();
        vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + size);
    }
    return ok;
}
/* Release a page-aligned subrange [a, a+sz) already erased from the region tree.
 * Outside the fast paths, processes each 64 KiB unit individually so straddling a pool boundary never munmaps inside a pool,
 * and only returns a 64 KiB pool unit to vm_give once zero regions and zero vm_busy ranges remain in that unit.
 * If clearing a pool slice fails, inserts a PROT_NONE tombstone (flags=16) so the poisoned unit is never recycled. */
static void vm_release_subrange_locked(uint8_t *a, size_t sz, bool anon, bool skip_pool_remap = false,
                                       vm_away *away = nullptr, const vm_away::span *away_spans = nullptr, int n_away = 0)
{
    uintptr_t lo = (uintptr_t)a, hi = lo + sz;
    uintptr_t u_lo = lo & ~(uintptr_t)0xFFFFu, u_hi = up64k(hi);
    /* O(1) fast paths: outside every pool, or inside one pool with no surviving region in its 64 KiB units */
    int pool = vm_npool ? vm_pool_of(u_lo, u_hi) : -1;
    if (pool == -1) {
        bool pinned = vm_busy_add_locked(lo, hi);
        vm_unmap_gen++;
        vm_changed();
        if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
        for (int i = 0; i < n_away; i++) away->take_mapped(away_spans[i].lo, away_spans[i].sz);
        munmap(a, sz);
        if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked(lo, hi); }
        vm_low_freed(lo, hi);
        return;
    }
    if (pool >= 0 && !region_overlaps_locked(u_lo, u_hi) && !vm_busy_overlaps_locked(u_lo, u_hi)) {
        if (skip_pool_remap && !n_away && !__builtin_expect(vm_test_remap_fail, 0)) {
            vm_low_freed(lo, hi);
            vm_give(u_lo, u_hi);
            return;
        }
        bool pinned = vm_busy_add_locked(u_lo, u_hi);
        vm_unmap_gen++;
        vm_changed();
        if (pinned) {
            tt_nosuspend_enter();
            mem_lock_leave();
        }
        for (int i = 0; i < n_away; i++) away->take_mapped(away_spans[i].lo, away_spans[i].sz);
        if (anon && !(away && away->n) && sz >= VM_MADV_PRE_MIN && !__builtin_expect(vm_test_remap_fail, 0) &&
            !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED))
            madvise(a, sz, MADV_DONTNEED);
        bool remapped = !__builtin_expect(vm_test_remap_fail, 0) && vm_remap_prot_none(a, sz);
        bool ok = remapped || (anon && tt_eos_pre_p3_mprotect(a, sz, PROT_NONE) == 0 && madvise(a, sz, MADV_DONTNEED) == 0);
        if (!ok) tt_eos_pre_p3_mprotect(a, sz, PROT_NONE);
        if (pinned) {
            mem_lock_enter();
            tt_nosuspend_leave();
        }
        if (!ok) {
            region_insert((region){ a, a, sz, 0, MEM_PRIVATE, 1, MEM_RESERVE, 16 });
            if (pinned) vm_busy_remove_locked(u_lo, u_hi);
            return;
        }
        vm_low_freed(lo, hi);
        vm_give(u_lo, u_hi);
        if (pinned) vm_busy_remove_locked(u_lo, u_hi);
        return;
    }
    /* slow path: straddles a pool boundary, or shares a 64 KiB unit with a surviving region.
     * Pin the entire [lo, hi) up front when off-lock so trailing slices stay protected while
     * coalesced contiguous in-pool / out-of-pool runs execute one mmap/munmap per run. */
    bool need_sys = !skip_pool_remap || n_away > 0 || __builtin_expect(vm_test_remap_fail, 0) || pool == -2;
    bool pinned = need_sys && vm_busy_add_locked(lo, hi);
    vm_unmap_gen++;
    vm_changed();
    if (n_away > 0) {
        if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
        for (int i = 0; i < n_away; i++) away->take_mapped(away_spans[i].lo, away_spans[i].sz);
        if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
    }
    int pidx = 0;
    {
        int plo = 0, phi = vm_npool;
        while (plo < phi) { int m = (plo + phi) / 2; if (vm_pool[m].hi <= lo) plo = m + 1; else phi = m; }
        pidx = plo;
    }
    for (uintptr_t cur = lo; cur < hi; ) {
        while (pidx < vm_npool && vm_pool[pidx].hi <= cur) pidx++;
        if (pidx < vm_npool && vm_pool[pidx].lo <= cur) {
            uintptr_t run_hi = vm_pool[pidx].hi < hi ? vm_pool[pidx].hi : hi;
            while (pidx + 1 < vm_npool && run_hi == vm_pool[pidx].hi &&
                   vm_pool[pidx + 1].lo == run_hi && run_hi < hi) {
                pidx++;
                run_hi = vm_pool[pidx].hi < hi ? vm_pool[pidx].hi : hi;
            }
            if (!skip_pool_remap || __builtin_expect(vm_test_remap_fail, 0)) {
                size_t run_len = (size_t)(run_hi - cur);
                if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
                if (anon && !(away && away->n) && run_len >= VM_MADV_PRE_MIN && !__builtin_expect(vm_test_remap_fail, 0) &&
                    !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED))
                    madvise((void *)cur, run_len, MADV_DONTNEED);
                bool remapped = !__builtin_expect(vm_test_remap_fail, 0) && vm_remap_prot_none((void *)cur, run_len);
                bool ok = remapped || (anon && tt_eos_pre_p3_mprotect((void *)cur, run_len, PROT_NONE) == 0 && madvise((void *)cur, run_len, MADV_DONTNEED) == 0);
                if (!ok) tt_eos_pre_p3_mprotect((void *)cur, run_len, PROT_NONE);
                if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
                if (!ok)
                    region_insert((region){ (uint8_t *)cur, (uint8_t *)cur, run_len, 0, MEM_PRIVATE, 1, MEM_RESERVE, 16 });
            }
            cur = run_hi;
        } else {
            uintptr_t run_hi = (pidx < vm_npool && vm_pool[pidx].lo < hi) ? vm_pool[pidx].lo : hi;
            size_t run_len = (size_t)(run_hi - cur);
            if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
            munmap((void *)cur, run_len);
            if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
            cur = run_hi;
        }
    }
    if (pinned) vm_busy_remove_locked(lo, hi);
    vm_low_freed(lo, hi);
    if (vm_npool) {
        uintptr_t give_lo = 0, give_hi = 0;
        int give_pool = -1;
        for (uintptr_t u = u_lo; u < u_hi; u += 0x10000) {
            int p = vm_pool_of(u, u + 0x10000);
            if (p >= 0 && !region_overlaps_locked(u, u + 0x10000) && !vm_busy_overlaps_locked(u, u + 0x10000)) {
                if (give_hi == u && give_pool == p) {
                    give_hi = u + 0x10000;
                } else {
                    if (give_hi > give_lo) vm_give(give_lo, give_hi);
                    give_lo = u; give_hi = u + 0x10000; give_pool = p;
                }
            }
        }
        if (give_hi > give_lo) vm_give(give_lo, give_hi);
    }
}
static void vm_unmap_locked(void *addr, size_t size, bool anon = false,
                            vm_away *away = nullptr, const vm_away::span *away_spans = nullptr, int n_away = 0)
{
    uintptr_t a = (uintptr_t)addr, e = up64k(a + size);
    if (vm_npool && vm_pool_of(a, e) >= 0) {
        /* A free range of a pool must be a fresh reservation: vm_map_locked only changes its protection. Bug: a
         * failed re-reservation (ENOMEM: the kernel's limit on the number of mappings, when the range has to be cut
         * out of a larger one) was ignored, and the range went back to the pool with its old contents and access:
         * the next VirtualAlloc there returned memory that was not zero, a reservation there was accessible. */
        bool pinned = vm_busy_add_locked(a, e);
        vm_unmap_gen++;
        vm_changed();
        if (pinned) {
            tt_nosuspend_enter();
            mem_lock_leave();
        }
        for (int i = 0; i < n_away; i++) away->take_mapped(away_spans[i].lo, away_spans[i].sz);
        if (anon && !(away && away->n) && (e - a) >= VM_MADV_PRE_MIN && !__builtin_expect(vm_test_remap_fail, 0) &&
            !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED))
            madvise(addr, e - a, MADV_DONTNEED);
        bool remapped = !__builtin_expect(vm_test_remap_fail, 0) && vm_remap_prot_none(addr, e - a);
        /* anonymous memory: blocking access before dropping pages prevents concurrent dirtying between madvise and mprotect */
        bool ok = remapped || (anon && tt_eos_pre_p3_mprotect(addr, e - a, PROT_NONE) == 0 && madvise(addr, e - a, MADV_DONTNEED) == 0);
        if (!ok) tt_eos_pre_p3_mprotect(addr, e - a, PROT_NONE);
        if (pinned) {
            mem_lock_enter();
            tt_nosuspend_leave();
        }
        if (!ok) {   /* neither: the range is never handed out again (the address space is lost, not the program's data integrity) */
            static int said;
            if (__atomic_fetch_add(&said, 1, __ATOMIC_RELAXED) < 4 && !mem_warn_kind) {
                mem_warn_kind = 2; mem_warn_lo = a; mem_warn_hi = e;
            }
            if (pinned) vm_busy_remove_locked(a, e);
            return;
        }
        vm_low_freed(a, e);
        vm_give(a, e);
        if (pinned) vm_busy_remove_locked(a, e);
    } else {
        bool pinned = vm_busy_add_locked(a, a + size);
        vm_unmap_gen++;
        vm_changed();
        if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
        for (int i = 0; i < n_away; i++) away->take_mapped(away_spans[i].lo, away_spans[i].sz);
        munmap(addr, size);
        if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked(a, a + size); }
        vm_low_freed(a, e);
    }
}
#ifdef __x86_64__
/* Windows has its system DLLs at the same addresses in every process (injectors start LoadLibraryW, sandboxes patch
 * ntdll's stubs in another process by their own addresses). So the builtins go below a fixed address that the kernel does
 * not use, whatever it draws: the initial stack starts in the top 16 GiB, everything else 16 GiB + RLIMIT_STACK + 1 MiB
 * and up to 1 TiB (16 TiB) below the top. Bug: below the top, where 1 start in 200 had its stack: ntdll lay elsewhere. The
 * runtime itself or a host library in the way (1 start in 3000) starts the runtime again (tt_address_space_init). */
static constexpr uintptr_t VM_CORE_TOP = 0x7FFBFB000000, VM_CORE_SPAN = (uintptr_t)256 << 20, VM_HEADROOM = (uintptr_t)64 << 20;
static uintptr_t vm_image_hi;     /* x64: top-down image ceiling leaving >= 64 MiB contiguous free above ntdll.dll (mem_lock) */
static uintptr_t vm_builtin_hi;   /* x64: monotonically descending ceiling leaving a 1 MiB free gap between builtin DLLs (mem_lock) */
#endif
/* for the loader and file views: address space for an image or a view (TT_VM_TOP_DOWN: from the top, where
 * Windows puts relocated images; TT_VM_HEADROOM/TT_VM_BUILTIN_GAP on x64: keep >= 64 MiB contiguous free
 * immediately above ntdll.dll and 1 MiB free gaps between builtin DLLs so hook engines probing for ±2 GB
 * trampoline pages via VirtualAlloc(hint, ...) succeed immediately). The caller maps what it likes over it
 * and gives all of it back. */
static void *vm_map_try(void *addr, size_t size, int prot, unsigned flags)
{
    vm_change changed_;   /* (when it returns) */
    size = (size + 0xFFF) & ~(size_t)0xFFF;
    if (!size || ((uintptr_t)addr & 0xFFFF)) { errno = EINVAL; return NULL; }
    mem_lock_enter();
    void *p = NULL;
#ifdef __x86_64__
    if (!addr && (flags & TT_VM_TOP_DOWN) && (flags & (TT_VM_HEADROOM | TT_VM_BUILTIN_GAP)) && (vm_npool || (flags & TT_VM_BUILTIN_GAP)) &&
        (vm_place_max != VM_BELOW_2G || !vm_image_hi)) {   /* (of a program that is not large-address-aware only ntdll, the first one, lies up there) */
        constexpr size_t HEADROOM = VM_HEADROOM;
        constexpr size_t BUILTIN_GAP = (size_t)1 << 20;
        uintptr_t span = up64k(size);
        uintptr_t max = tt_max_app_address();
        uintptr_t max_top = max + 1;
        if (span >= size) {
            if (!vm_image_hi && (flags & TT_VM_BUILTIN_GAP)) {
                /* EOS EAC: place core builtins in Proton's 0x6ffff... range (< 0x700000000000, below Linux ELF space). */
                extern bool tt_anticheat_eos_game(void);
                const uintptr_t core_top = tt_anticheat_eos_game() ? (uintptr_t)0x6FFFFB000000ull : VM_CORE_TOP;
                vm_free_node *core = vm_npool ? vm_free_at(core_top - VM_CORE_SPAN) : NULL;
                if (!vm_npool || (core && core->lo <= core_top - VM_CORE_SPAN && core->hi >= core_top + HEADROOM))
                    vm_builtin_hi = vm_image_hi = core_top - 1;
            }
            if (!vm_image_hi && (flags & TT_VM_BUILTIN_GAP)) {
                /* Pick the highest free pool range holding [c, c + span) with >= 64 MiB contiguous free space
                 * immediately above it, so guest VirtualAlloc(hint, ...) right above ntdll.dll succeeds on
                 * the first probe regardless of where Linux ASLR placed [stack]/[vdso]. */
                for (vm_free_node *n = vm_free_last(); n; n = vm_free_prev(n)) {
                    uintptr_t rhi = n->hi > max_top ? max_top : n->hi;
                    if (rhi <= n->lo || rhi - n->lo < HEADROOM) continue;
                    uintptr_t cap = (rhi - HEADROOM) & ~(uintptr_t)0xFFFF;
                    if (cap >= span && cap - span >= n->lo && cap > 0x10000) {
                        vm_image_hi = cap - 1;
                        vm_builtin_hi = vm_image_hi;
                        break;
                    }
                }
                if (!vm_image_hi && max > HEADROOM + 0x10000) {
                    vm_image_hi = ((max_top - HEADROOM) & ~(uintptr_t)0xFFFF) - 1;
                    vm_builtin_hi = vm_image_hi;
                }
            }
            uintptr_t hi = (flags & TT_VM_BUILTIN_GAP) ? vm_builtin_hi : vm_image_hi;
            if (hi) {
                p = vm_npool ? vm_map_locked(NULL, size, prot, true, 0, hi) : map_aligned((void *)(hi + 1 - span), size, prot, 0);
                if (p && (flags & TT_VM_BUILTIN_GAP)) {
                    uintptr_t a = (uintptr_t)p;
                    if (a > BUILTIN_GAP + 0x10000 && a - BUILTIN_GAP - 1 < vm_builtin_hi)
                        vm_builtin_hi = a - BUILTIN_GAP - 1;
                }
            }
        }
    }
#endif
    if (!p) p = vm_map_locked(addr, size, prot, flags & TT_VM_TOP_DOWN);
    int e = errno;
    mem_lock_leave();
    errno = e;
    return p;
}
void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags)
{
    for (int round = 1;; round++) {
        const uint32_t seen = tt_vm_away_seen();
        void *p = vm_map_try(addr, size, prot, flags);
        if (p || round == 8 || !vm_away_wait(seen, addr && errno == EEXIST)) return p;   /* (bug: a view refused at an address in use emptied what the heaps keep) */
    }
}
/* Views of shared pagefile memory starting at a multiple of 2 MB: place on a 2 MB boundary so the kernel maps its 2 MB
 * shmem huge pages directly (LONG-15: 64 MB unmaps in 0.02-0.09 ms instead of 2-6 ms). NULL: fall back to tt_vm_map. */
void *tt_vm_map_huge(size_t size)
{
    if (!vm_npool || size < HUGE_SIZE) return NULL;
    vm_change changed_;   /* (when it returns) */
    mem_lock_enter();
    void *p = vm_map_locked(NULL, (size + 0xFFF) & ~(size_t)0xFFF, PROT_NONE, false, 0, 0, HUGE_SIZE);
    mem_lock_leave();
    return p;
}
void tt_vm_unmap(void *addr, size_t size)
{
    vm_change changed_;   /* (when it returns) */
    vm_away away;
    size_t sz_pg = (size + 0xFFF) & ~(size_t)0xFFF;
    vm_away::span sp = { (uint8_t *)addr, sz_pg };
    mem_lock_enter();
    vm_unmap_locked(addr, sz_pg, false, &away, size >= vm_away::LARGE ? &sp : nullptr, size >= vm_away::LARGE ? 1 : 0);
    mem_lock_leave();
}
/* Atomically unregister all regions belonging to base and unmap [base, base + size). */
void tt_memory_unregister_unmap(void *base, size_t size)
{
    vm_change changed_;   /* (when it returns) */
    vm_away away;
    tt_map_hold mark;
    mem_lock_enter();
    uint8_t *ab = (uint8_t *)base;
    size_t sz_pg = (size + 0xFFF) & ~(size_t)0xFFF;
    vm_busy_wait_locked((uintptr_t)ab, (uintptr_t)ab + sz_pg);
    cow_disarm_alloc_locked(ab);
    vm_away::span away_spans[16];
    int n_away = away.collect_committed(ab, ab + sz_pg, away_spans, 16);
    vm_mapped_view_remove(ab, mark);
    rsec *dead = rviews_drop_locked(ab);
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; ) {
        region_node *nxt = region_next(n);
        region_erase(n);
        n = nxt;
    }
    vm_unmap_locked(ab, sz_pg, false, &away, away_spans, n_away);
    mem_lock_leave();
    rsec_free(dead);
}
/* Atomically locate, validate, and unregister a MEM_MAPPED or unmappable (non-builtin, non-SEC_IMAGE)
 * MEM_IMAGE view containing p (or starting at p when exact_base is true). Builtin images (flags & 4)
 * are never unmapped; SEC_IMAGE views (flags & 8) are exclusively claimed by image_view_take() so
 * concurrent unmap calls can never double-claim or clobber a reused VA. For MEM_MAPPED views, the VA
 * is unmapped under the same mem_lock; for MEM_IMAGE views, the VA remains reserved until the caller
 * drops its image share hold (tt_share_image_remove) and calls tt_vm_unmap(*base_out, *size_out). */
bool tt_memory_claim_view(const void *p, bool exact_base, void **base_out, size_t *size_out, bool *is_image_out)
{
    if (!p) return false;
    vm_away away;
    tt_map_hold mark;
    mem_lock_enter();
claim_retry:
    region_node *hit = region_find(p);
    if (!hit || (hit->r.type != 0x40000 /* MEM_MAPPED */ && hit->r.type != MEM_IMAGE) || (hit->r.flags & (4 | 8)) ||
        ((hit->r.flags & REG_F_SECURED) && !exact_base /* only the runtime asks for that */)) {
        mem_lock_leave();
        return false;
    }
    uint8_t *ab = hit->r.alloc_base;
    if (exact_base && (const uint8_t *)p != ab) {
        mem_lock_leave();
        return false;
    }
    size_t total = 0;
    bool ok = false;
    bool is_image = (hit->r.type == MEM_IMAGE), in_placeholder = (hit->r.flags & 128) != 0;
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; n = region_next(n)) {
        if ((n->r.type != 0x40000 /* MEM_MAPPED */ && n->r.type != MEM_IMAGE) || (n->r.flags & (4 | 8))) {
            ok = false;
            break;
        }
        ok = true;
        size_t e = (size_t)(n->r.base + n->r.size - ab);
        if (e > total) total = e;
    }
    if (!ok || !total) {
        mem_lock_leave();
        return false;
    }
    if (vm_busy_wait_locked((uintptr_t)ab, (uintptr_t)ab + total)) goto claim_retry;
    cow_disarm_alloc_locked(ab);
    vm_away::span away_spans[16];
    int n_away = !is_image ? away.collect_committed(ab, ab + total, away_spans, 16) : 0;
    vm_mapped_view_remove(ab, mark);
    rsec *dead = rviews_drop_locked(ab);
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; ) {
        region_node *nxt = region_next(n);
        region_erase(n);
        n = nxt;
    }
    /* a view in a split placeholder may share its 64 KiB unit with a neighbouring placeholder */
    size_t sz_pg = (total + 0xFFF) & ~(size_t)0xFFF;
    if (in_placeholder) vm_release_subrange_locked(ab, sz_pg, false, false, &away, away_spans, n_away);
    else if (!is_image) vm_unmap_locked(ab, sz_pg, false, &away, away_spans, n_away);
    mem_lock_leave();
    rsec_free(dead);
    vm_changed();
    if (base_out) *base_out = ab;
    if (size_out) *size_out = total;
    if (is_image_out) *is_image_out = is_image;
    return true;
}

/* why the program could not unmap p: a DIB section's bits (sweep137, q1440.unmap.dib.*), or no view */
NTSTATUS tt_memory_unmap_refused(const void *p)
{
    mem_lock_enter();
    region_node *n = region_find(p);
    bool secured = n && n->r.type == 0x40000 /* MEM_MAPPED */ && (n->r.flags & REG_F_SECURED);
    mem_lock_leave(false);
    return secured ? (NTSTATUS)0xC0000045 /* STATUS_INVALID_PAGE_PROTECTION */ : (NTSTATUS)0xC0000019 /* STATUS_NOT_MAPPED_VIEW */;
}

/* MapViewOfFile3/NtMapViewOfSectionEx(MEM_REPLACE_PLACEHOLDER) (ntdll_vm.cpp map_view): a data view of fd over
 * exactly the whole placeholder at base, in one step under mem_lock so no other thread ever sees the range free. The
 * view keeps the placeholder's address space (region flag 128): UnmapViewOfFile2(MEM_PRESERVE_PLACEHOLDER) turns it
 * back into the placeholder, a plain unmap frees it. Two views of one section in adjacent placeholders make the
 * ring-buffer mirror of the VirtualAlloc2 documentation. STATUS_CONFLICTING_ADDRESSES: no such placeholder */
NTSTATUS tt_vm_map_placeholder_view(void *base, size_t size, int fd, uint64_t off, DWORD wp, void *rsec, bool file_backed)
{
    vm_change changed_;   /* (when it returns) */
    uint8_t *a = (uint8_t *)base;
    size = (size + 0xFFF) & ~(size_t)0xFFF;
    struct stat st;
    bool have_file = file_backed && fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode);
    tt_map_hold mark(have_file ? tt_share_map(st.st_dev, st.st_ino) : nullptr);
    mem_lock_enter();
    vm_busy_wait_locked((uintptr_t)a, (uintptr_t)a + size);
    region_node *n = region_find(a);
    if (!n || n->r.type != MEM_PRIVATE || !(n->r.flags & 4) || n->r.base != a || n->r.size != size) {
        mem_lock_leave();
        return (NTSTATUS)0xC0000018;   /* STATUS_CONFLICTING_ADDRESSES */
    }
    int mflags = ((wp & 0xFFu) == 0x08 || (wp & 0xFFu) == 0x80) ? MAP_PRIVATE : MAP_SHARED;
    int mprot = win_to_prot(wp);
    bool pinned = vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + size);
    if (pinned) {
        tt_nosuspend_enter();
        mem_lock_leave();
    }
    /* H80-DLK-01: map pagefile-backed sections via a separate un-flocked OFD so vma->vm_file never
     * pins an in-dir named section's flock(LOCK_SH) OFD past exit_files(). */
    int mfd = -1;
    if (!file_backed && fd >= 0) {
        char pbuf[40];
        snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", fd);
        mfd = tt_open_eintr(pbuf, O_RDWR | O_CLOEXEC);
        if (mfd < 0 && !(mprot & PROT_WRITE) && !rsec)
            mfd = tt_open_eintr(pbuf, O_RDONLY | O_CLOEXEC);
    }
    int map_fd = mfd >= 0 ? mfd : fd;
    void *mr = mmap(a, size, rsec ? PROT_NONE : mprot, mflags | MAP_FIXED, map_fd, (off_t)off);
#ifdef __x86_64__
    if (mr == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
        mr = mmap(a, size, rsec ? PROT_NONE : mprot, mflags | MAP_FIXED, map_fd, (off_t)off);
#endif
    int me = errno;
    if (mfd >= 0) close(mfd);
    if (mr == MAP_FAILED) {
        /* MAP_FIXED may have dropped the old mapping: the placeholder's reservation again */
        mmap(a, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    }
    if (pinned) {
        mem_lock_enter();
        tt_nosuspend_leave();
        vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + size);
    }
    if (mr == MAP_FAILED) {
        mem_lock_leave();
        return me == ENOMEM ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC000000D;   /* STATUS_NO_MEMORY / STATUS_INVALID_PARAMETER */
    }
    n = region_find(a);
    if (n) region_erase(n);
    if (rsec) register_reserved_locked(a, size, wp, rsec, off, 128);
    else register_flags_locked(a, size, wp, 0x40000 /* MEM_MAPPED */, a, (uint8_t)((file_backed ? 32 : 0) | 128));
    if (have_file) vm_mapped_view_add_resolved(a, size, st.st_dev, st.st_ino, mark);
    mem_lock_leave();
    return 0;
}
/* MEM_PRESERVE_PLACEHOLDER unmap (UnmapViewOfFile2/Ex, NtUnmapViewOfSectionEx): the view containing p, mapped into a
 * placeholder, becomes that placeholder again. STATUS_CONFLICTING_ADDRESSES for another view (Windows),
 * STATUS_NOT_MAPPED_VIEW for no view */
NTSTATUS tt_vm_unmap_view_preserve(const void *p)
{
    vm_change changed_;   /* (when it returns) */
    vm_away away;
    tt_map_hold mark;
    mem_lock_enter();
preserve_retry:
    region_node *hit = p ? region_find(p) : NULL;
    if (!hit || (hit->r.type != 0x40000 /* MEM_MAPPED */ && hit->r.type != MEM_IMAGE)) { mem_lock_leave(); return (NTSTATUS)0xC0000019; }
    if (!(hit->r.flags & 128)) { mem_lock_leave(); return (NTSTATUS)0xC0000018; }
    uint8_t *ab = hit->r.alloc_base;
    size_t total = 0;
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; n = region_next(n))
        if ((size_t)(n->r.base + n->r.size - ab) > total) total = (size_t)(n->r.base + n->r.size - ab);
    if (vm_busy_wait_locked((uintptr_t)ab, (uintptr_t)ab + total)) goto preserve_retry;
    vm_away::span spans[16];
    int nspans = 0;
    if (DWORD ap = hit->r.alloc_prot & 0xFF; ap != 0x08 && ap != 0x80) nspans = away.collect_committed(ab, ab + total, spans, 16);   /* (the view may stay: not its private copies) */
    bool pinned = vm_busy_add_locked((uintptr_t)ab, (uintptr_t)ab + total);
    if (pinned) {
        tt_nosuspend_enter();
        mem_lock_leave(false);
    }
    for (int i = 0; i < nspans; i++) away.take_mapped(spans[i].lo, spans[i].sz);
    void *mr = mmap(ab, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
#ifdef __x86_64__
    if (mr == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
        mr = mmap(ab, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
#endif
    if (pinned) {
        mem_lock_enter();
        tt_nosuspend_leave();
        vm_busy_remove_locked((uintptr_t)ab, (uintptr_t)ab + total);
    }
    if (mr == MAP_FAILED) {
        mem_lock_leave();
        return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY: the view stays */
    }
    vm_mapped_view_remove(ab, mark);
    cow_disarm_alloc_locked(ab);
    rsec *dead = rviews_drop_locked(ab);
    for (region_node *n = region_lower_bound(ab); n && n->r.alloc_base == ab; ) { region_node *nxt = region_next(n); region_erase(n); n = nxt; }
    region_insert((region){ ab, ab, total, 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
    mem_lock_leave();
    rsec_free(dead);
    return 0;
}

/* Atomically lift PAGE_GUARD on the single page containing addr under mem_lock (NtLockVirtualMemory). */
bool tt_vm_consume_guard_page(uintptr_t addr)
{
    if (!__atomic_load_n(&vm_guards, __ATOMIC_RELAXED)) return false;
    uintptr_t pg = addr & ~(uintptr_t)0xFFF;
    mem_lock_enter();
    vm_busy_wait_locked(pg, pg + 4096);
    bool lifted = guard_consume_locked(addr);
    mem_lock_leave();
    return lifted;
}

/* a free address for size bytes inside [lo, hi] (not taken: the caller maps there and retries when another
 * thread was faster). 0: none; (uintptr_t)-1: no pools / scan budget exhausted.
 * pools false: outside them, from the kernel's list. */
static uintptr_t vm_find_try(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down, bool pools)
{
    uintptr_t max = tt_max_app_address();
    uintptr_t alo = lo > 0x10000 ? lo : 0x10000;
    uintptr_t ahi = !hi || hi > max ? max : hi;
    size_t aalign = align < 0x10000 ? 0x10000 : align;
    size_t span = up64k(size);
    if (!span || span < size || alo > ahi) return 0;
    if (!pools) {
        uintptr_t mask = aalign - 1;
        uintptr_t a = (alo + mask) & ~mask;
        if (a < alo) return 0;
        uintptr_t best = 0;
        int budget = 4096;
        while (a <= ahi && span - 1 <= ahi - a && budget > 0) {
            budget--;
#ifdef __i386__
            if (vm_exe_hi && a < vm_exe_hi && a + span > vm_exe_lo) {
                uintptr_t nxt = (vm_exe_hi + mask) & ~mask;
                if (nxt <= a) break;
                a = nxt;
                continue;
            }
#endif
            uintptr_t vlo = 0, vhi = 0;
            int r = host_vma_range_fast(a, &vlo, &vhi);
            if (r < 0) return (uintptr_t)-1;
            uintptr_t gap_end = r ? (vlo - 1 < ahi ? vlo - 1 : ahi) : ahi;
#ifdef __i386__
            bool clamped_exe = false;
            if (vm_exe_hi && a < vm_exe_lo && gap_end >= vm_exe_lo) {
                gap_end = vm_exe_lo - 1;
                clamped_exe = true;
            }
#endif
            if ((!r || vlo > a) && gap_end >= a && span - 1 <= gap_end - a) {
                if (!top_down) return a;
                uintptr_t cand = (gap_end - (span - 1)) & ~mask;
                if (cand >= a) best = cand;
            }
#ifdef __i386__
            if (clamped_exe) {
                uintptr_t nxt = (vm_exe_hi + mask) & ~mask;
                if (nxt <= a) break;
                a = nxt;
                continue;
            }
#endif
            if (!r || vhi >= ahi) break;
            uintptr_t nxt = (vhi + mask) & ~mask;
            if (nxt <= a) break;
            a = nxt;
        }
        if (!best && budget == 0) return (uintptr_t)-1;
        return best;
    }
    vm_free_node *fn = NULL;
    mem_lock_enter();
    uintptr_t a = vm_place(span, alo, ahi, aalign, top_down, &fn);
    mem_lock_leave();
    return a;
}
uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down)
{
    for (int round = 1;; round++) {
        const uint32_t seen = tt_vm_away_seen();
        uintptr_t a = vm_find_try(size, lo, hi, align, top_down, vm_npool);
        if (a || round == 8 || !tt_vm_away_wait(seen)) return a;
    }
}
/* Adaptive huge-page placement for dense 1 MB and >= 2 MB private blocks (VM-HP-1): watch one block per size bucket
 * with MADV_NOHUGEPAGE (so sparse use takes zero extra memory and 4+ MB blocks measure exact 4 KB usage). Once filled
 * (>= 15/16 present), subsequent blocks align to 2 MB (or 1 MB for 1 MB blocks so adjacent pairs merge into 2 MB THP). */
static constexpr unsigned HUGE_EVERY = 8;
struct huge_size { size_t size; uint8_t *watched; unsigned age; bool filled; bool probing; };
static huge_size huge_sizes[32];   /* (mem_lock) by size; colliding sizes replace the slot */
static_assert(std::size(huge_sizes) == 32);
static huge_size *huge_slot(size_t size) { return &huge_sizes[((uint32_t)(size >> 16) * 2654435761u) >> 27]; }
static int thp_madvise_state;      /* atomic: 0 unknown, 1 [madvise], -1 other */
/* Pre-init pagemap_fd and thp_madvise_state off mem_lock so fault-handler mem_lock never calls pthread_atfork/open. */
static void huge_init_off_lock(void)
{
    if (__atomic_load_n(&pagemap_fd, __ATOMIC_ACQUIRE) == -1) pagemap_open();
    if (!__atomic_load_n(&thp_madvise_state, __ATOMIC_ACQUIRE)) {
        char b[64] = {};
        int fd = tt_open_eintr("/sys/kernel/mm/transparent_hugepage/enabled", O_RDONLY | O_CLOEXEC);
        bool m = false;
        if (fd >= 0) {
            ssize_t r;
            do { r = read(fd, b, sizeof b - 1); } while (r < 0 && errno == EINTR);
            close(fd);
            m = r > 0 && strstr(b, "[madvise]") != nullptr;
        }
        __atomic_store_n(&thp_madvise_state, m ? 1 : -1, __ATOMIC_RELEASE);
    }
}
static bool huge_filled(const uint8_t *block, size_t size)
{
    int fd = __atomic_load_n(&pagemap_fd, __ATOMIC_ACQUIRE);
    if (fd < 0) return false;
    const size_t span = size < HUGE_SIZE ? size : HUGE_SIZE;
    uintptr_t lo = (uintptr_t)block + size - span, hi = (uintptr_t)block + size;
    size_t used = 0;
    struct page_region out[64];
    while (lo < hi) {
        struct pm_scan_arg arg = {};
        arg.size = sizeof arg;
        arg.start = lo; arg.end = hi;
        arg.vec = (uint64_t)(uintptr_t)out; arg.vec_len = std::size(out);
        arg.category_mask = PAGE_IS_PRESENT | PAGE_IS_HUGE | PAGE_IS_PFNZERO;
        arg.category_inverted = PAGE_IS_HUGE | PAGE_IS_PFNZERO;
        arg.return_mask = PAGE_IS_PRESENT;
        long n;
        do { n = ioctl(fd, PAGEMAP_SCAN, &arg); } while (n < 0 && errno == EINTR);
        if (n < 0) return false;
        for (long i = 0; i < n; i++) used += (size_t)(out[i].end - out[i].start);
        if (arg.walk_end <= lo) break;
        lo = (uintptr_t)arg.walk_end;
    }
    return used >= span - span / 16;
}
static __attribute__((noinline)) size_t huge_align_locked(size_t size, huge_size **watch)
{
    huge_size *h = huge_slot(size);
    if (h->size != size) *h = { size, NULL, 0, false, false };
    h->age++;
    if (h->watched && !h->probing && (h->age >= HUGE_EVERY || !(h->age & (h->age - 1)))) {
        const uint8_t *probe_blk = h->watched;
        h->probing = true;
        tt_nosuspend_enter();
        mem_lock_leave();
        const bool filled = huge_filled(probe_blk, size);
        mem_lock_enter();
        tt_nosuspend_leave();
        h = huge_slot(size);
        if (h->size == size) {
            h->probing = false;
            if (h->watched == probe_blk && (filled || h->age >= HUGE_EVERY)) {
                h->filled = filled; h->watched = NULL; h->age = 0;
            }
        }
    }
    if (!h->watched && (!h->filled || h->age >= HUGE_EVERY)) *watch = h;
    return *watch || !h->filled ? 0x10000 : (size >= HUGE_SIZE ? HUGE_SIZE : HUGE_MIN);
}
/* Claim and detach a watched block under mem_lock so huge_filled(PAGEMAP_SCAN) can run off-lock before teardown. */
static inline bool huge_freed_claim_locked(const uint8_t *block, size_t size)
{
    if (__builtin_expect(size < HUGE_MIN, 1)) return false;
    huge_size *h = huge_slot(size);
    if (h->watched != block || h->size != size) return false;
    h->watched = NULL; h->age = 0; h->probing = false;
    return true;
}
static inline void huge_freed_finish_locked(size_t size, bool filled)
{
    huge_size *h = huge_slot(size);
    if (h->size == size && !h->watched) h->filled = filled;
}
static inline void huge_freed_locked(const uint8_t *block, size_t size, bool check_fill = true)
{
    if (!huge_freed_claim_locked(block, size)) return;
    if (check_fill) huge_freed_finish_locked(size, huge_filled(block, size));
}
/* a new allocation (mem_lock held): at hint, or placed in [lo, hi] */
static void *alloc_new_locked(void *hint, size_t size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align, uintptr_t prefer_start = 0)
{
    int p = (type & MEM_COMMIT) ? win_to_prot(prot) : PROT_NONE;
    huge_size *watch = NULL;
    bool huge_cand = (size >= HUGE_SIZE || size == HUGE_MIN) && !hint && !lo && !hi && align == 0x10000 &&
                     !(type & ~(DWORD)(MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN)) &&
                     __atomic_load_n(&pagemap_fd, __ATOMIC_ACQUIRE) >= 0;
    size_t huge_req = huge_cand ? huge_align_locked(size, &watch) : 0x10000;
    if (vm_npool && huge_req > 0x10000) align = huge_req;
    auto madv_for = [&](size_t req) -> int {
        if (type & MEM_LARGE_PAGES) return MADV_HUGEPAGE;
        if (!huge_cand) return -1;
        if (req == 0x10000) return MADV_NOHUGEPAGE;
        return __atomic_load_n(&thp_madvise_state, __ATOMIC_ACQUIRE) > 0 ? MADV_HUGEPAGE : -1;
    };
    bool madv_ok = false;
    int huge_madv = madv_for(huge_req);
    void *res = vm_map_locked(hint, size, p, type & MEM_TOP_DOWN, lo, hi, align, huge_madv, &madv_ok, prefer_start);
    if (!res && vm_npool && align != 0x10000 && huge_cand) {
        align = huge_req = 0x10000;
        madv_ok = false;
        huge_madv = madv_for(huge_req);
        res = vm_map_locked(hint, size, p, type & MEM_TOP_DOWN, lo, hi, 0x10000, huge_madv, &madv_ok, prefer_start);
    }
    if (res) {
        uint16_t huge_flag = 0;
        if (type & MEM_LARGE_PAGES) huge_flag = REG_F_HUGE_HINT;
        else if (huge_cand) {
            if (madv_ok) huge_flag = REG_F_HUGE_HINT;
            if (huge_req == 0x10000 && watch && watch->size == size && !watch->watched) {
                watch->watched = (uint8_t *)res; watch->age = 0;
            }
        }
        /* MEM_WRITE_WATCH (src/writewatch.cpp): without kernel support the allocation fails, as Windows does where
         * the memory manager cannot watch (callers such as the .NET GC then work without) */
        if (type & 0x200000) {
            extern bool tt_write_watch_add(void *base, size_t size);
            bool pinned = vm_busy_add_locked((uintptr_t)res, (uintptr_t)res + size);
            if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
            bool ww_ok = tt_write_watch_add(res, size);
            if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked((uintptr_t)res, (uintptr_t)res + size); }
            if (!ww_ok) {
                vm_release_subrange_locked((uint8_t *)res, size, true);
                errno = ENOTSUP;
                return NULL;
            }
        }
        uint16_t rflags = (uint16_t)(((type & 0x400000) ? 2u : (type & 0x40000 /* MEM_RESERVE_PLACEHOLDER */) ? 4u : 0u) |
                                     ((type & 0x200000) ? REG_F_WRITE_WATCH : 0u) | huge_flag);   /* 2: AWE, 4: placeholder, 0x100: write-watch */
        uint64_t agen = (rflags & 2) ? __atomic_fetch_add(&g_awe_region_gen, 1, __ATOMIC_RELAXED) : 0;
        region_insert((region){ ((uint8_t*)res), ((uint8_t*)res), size, (type & MEM_COMMIT) ? prot : 0, MEM_PRIVATE, prot, (DWORD)((type & MEM_COMMIT) ? MEM_COMMIT : MEM_RESERVE), rflags, agen });
    }
    return res;
}
/* MEM_PHYSICAL/MEM_LARGE_PAGES combinations of a new allocation: 0 or the error (VirtualAlloc's and the placed path's) */
static DWORD alloc_physical_large_err(DWORD type, SIZE_T bytes)
{
    /* MEM_PHYSICAL: "with MEM_RESERVE and no other values" (documented), so no MEM_WRITE_WATCH (bug: accepted; the AWE
     * remaps replace the mappings, the watch went with them and GetWriteWatch failed) */
    if ((type & 0x400000) && (type & 0x200000)) return ERROR_INVALID_PARAMETER;
    /* MEM_LARGE_PAGES (0x20000000): with MEM_PHYSICAL allows MEM_RESERVE[|MEM_COMMIT] and 64 KiB alignment;
     * without MEM_PHYSICAL requires MEM_RESERVE|MEM_COMMIT, 2 MiB alignment, and SeLockMemoryPrivilege. */
    if (type & MEM_LARGE_PAGES) {
        if (type & 0x400000 /* MEM_PHYSICAL */) return !(type & MEM_RESERVE) || (bytes & 0xFFFF) ? ERROR_INVALID_PARAMETER : 0;
        if ((type & (MEM_RESERVE | MEM_COMMIT)) != (MEM_RESERVE | MEM_COMMIT) || (bytes & 0x1FFFFF)) return ERROR_INVALID_PARAMETER;
        return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    }
    /* MEM_PHYSICAL (0x400000): AWE reservation — only with MEM_RESERVE, never MEM_COMMIT (unless MEM_LARGE_PAGES) */
    if ((type & 0x400000) && (!(type & MEM_RESERVE) || (type & MEM_COMMIT))) return ERROR_INVALID_PARAMETER;
    return 0;
}
/* VirtualAlloc of new memory that lies inside [lo, hi] on an align boundary (NtAllocateVirtualMemory's
 * zero_bits, VirtualAlloc2's address requirements), from the pools' bookkeeping: no search through the
 * kernel's list of mappings, no race with other threads. (void *)-1 without pools: the caller searches.
 * NULL: errno EINVAL (invalid type), EPERM (large pages: no SeLockMemoryPrivilege), ENOTSUP (no write watch), else ENOMEM.
 * (Bug: the type went unchecked, MEM_PHYSICAL | MEM_WRITE_WATCH with zero_bits or VirtualAlloc2 requirements succeeded.) */
void *tt_virtual_alloc_placed(SIZE_T size, DWORD type, DWORD prot, uintptr_t lo, uintptr_t hi, size_t align)
{
    if (!vm_npool) return (void *)-1;
    if (DWORD e = alloc_physical_large_err(type, size)) { errno = e == 1314 ? EPERM : EINVAL; return NULL; }
    size = (size + 0xFFF) & ~0xFFFul;
    if (!size) { errno = ENOMEM; return NULL; }
    if (size >= HUGE_MIN && !lo && !hi) huge_init_off_lock();
    for (int round = 1;; round++) {
        const uint32_t seen = tt_vm_away_seen();
        mem_lock_enter();
        void *res = alloc_new_locked(NULL, size, type, prot, lo, hi, align < 0x10000 ? 0x10000 : align);
        int e = errno;
        mem_lock_leave();
        errno = e;   /* (the unlock must not change the failure's errno) */
        if (res || round == 8 || !tt_vm_away_wait(seen)) return res;
    }
}
/* VirtualAlloc protections: one access value (no write-copy: private memory), PAGE_GUARD/PAGE_NOCACHE/
 * PAGE_WRITECOMBINE modifiers (not on PAGE_NOACCESS, not NOCACHE with WRITECOMBINE), PAGE_TARGETS_* on executable pages */
bool tt_valid_alloc_prot(DWORD p)
{
    DWORD acc = p & 0xFF, mod = p & 0x700, targets = p & 0x40000000;
    if (acc != 1 && acc != 2 && acc != 4 && acc != 0x10 && acc != 0x20 && acc != 0x40) return false;
    if (p & ~(0xFFu | 0x700u | 0x40000000u)) return false;
    if (mod && acc == 1) return false;
    if (mod & (mod - 1)) return false;           /* at most one of PAGE_GUARD (0x100), PAGE_NOCACHE (0x200), PAGE_WRITECOMBINE (0x400) */
    if ((mod & 0x400) && (acc & 0xF0)) return false;   /* PAGE_WRITECOMBINE is not allowed on executable pages */
    if (targets && !(acc & 0xF0)) return false;
    return true;
}
/* VirtualProtect protections: as VirtualAlloc's, write-copy too (views of file mappings and images) */
bool tt_valid_protect_prot(DWORD p)
{
    DWORD acc = p & 0xFF;
    return tt_valid_alloc_prot(acc == 0x08 ? (p & ~0xFFu) | 0x04 : acc == 0x80 ? (p & ~0xFFu) | 0x40 : p);
}
/* Whether new_prot exceeds a MEM_MAPPED / MEM_IMAGE view's maximum protection (alloc_prot).
 * Matches Windows is_compatible_protection: PAGE_WRITECOPY requires only READ, PAGE_EXECUTE_WRITECOPY
 * and PAGE_EXECUTE require READ | EXECUTE, PAGE_READWRITE requires READ | WRITE. */
static inline DWORD vm_prot_access_bits(DWORD p)
{
    return ((p & 0xFEu) ? 1u : 0u) | ((p & 0x44u) ? 2u : 0u) | ((p & 0xF0u) ? 4u : 0u);
}
static inline bool mapped_prot_exceeds(DWORD alloc_prot, DWORD new_prot)
{
    DWORD aa = vm_prot_access_bits(alloc_prot);
    DWORD na = vm_prot_access_bits(new_prot);
    return (aa & na) != na;
}
/* Whether a regular file (dev, ino) currently has an open section handle or mapped view (ERROR_USER_MAPPED_FILE). */
bool tt_vm_file_is_mapped(dev_t dev, ino_t ino)
{
    extern bool tt_file_map_has_section(dev_t dev, ino_t ino);
    extern DWORD tt_file_map_check_open(dev_t dev, ino_t ino, DWORD rights, DWORD share, DWORD disp, DWORD flags);
    if (tt_file_map_has_section(dev, ino) || tt_file_map_check_open(dev, ino, 2u /* FILE_WRITE_DATA */, 2u /* FILE_SHARE_WRITE */, 0, 0) != 0)
        return true;
    struct pending_view { uint8_t *base; size_t size; dev_t dev; ino_t ino; uint64_t gen; bool found; bool approx; };
    std::vector<pending_view> pending;
    {
        tt::SysvScopedRdLock l(mapped_files_lock);
        if (!vm_mapped_views_n) return false;
        if (vm_mapped_unresolved == 0) return vm_mapped_has_ref_locked(dev, ino);
        if (!tt::try_vec_grow(pending, vm_mapped_unresolved))
            return vm_mapped_has_ref_locked(dev, ino);
        for (size_t i = 0; i < vm_mapped_views_n; i++) {
            const auto &v = vm_mapped_views[i];
            if (!v.resolved) {
                if (!tt::try_vec_grow(pending, pending.size() + 1))
                    return vm_mapped_has_ref_locked(dev, ino);
                pending.push_back({ v.base, v.size, 0, 0, v.gen, false, false });
            }
        }
    }
    if (!pending.empty()) {
        tt::KeepErrno keep_errno;
        std::sort(pending.begin(), pending.end(), [](const pending_view &a, const pending_view &b) { return a.base < b.base; });
        std::vector<uintptr_t> max_end;
        if (tt::try_vec_grow(max_end, pending.size())) {
            max_end.resize(pending.size());
            uintptr_t cur_max = 0;
            for (size_t i = 0; i < pending.size(); i++) {
                uintptr_t pe = (uintptr_t)pending[i].base + pending[i].size;
                if (pe > cur_max) cur_max = pe;
                max_end[i] = cur_max;
            }
            size_t rem = pending.size();
            if (FILE *f = fopen("/proc/self/maps", "re")) {
                std::string line;
                while (rem > 0 && tt_getline_str(f, line)) {
                    while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
                    unsigned long long s, e, off, mino;
                    unsigned maj, min;
                    char perms[8];
                    int npos = 0;
                    if (sscanf(line.c_str(), "%llx-%llx %7s %llx %x:%x %llu%n", &s, &e, perms, &off, &maj, &min, &mino, &npos) == 7 && mino) {
                        auto it = std::upper_bound(max_end.begin(), max_end.end(), (uintptr_t)s);
                        size_t k = (size_t)(it - max_end.begin());
                        if (k >= pending.size() || (uintptr_t)pending[k].base >= (uintptr_t)e) continue;
                        bool stat_done = false;
                        dev_t mdev = makedev(maj, min);
                        bool approx = (maj == 0);   /* btrfs/overlayfs /proc/self/maps reports superblock s_dev instead of subvol st_dev */
                        for (; k < pending.size() && (uintptr_t)pending[k].base < (uintptr_t)e; k++) {
                            auto &p = pending[k];
                            if (p.found) continue;
                            uintptr_t lo = (uintptr_t)p.base, hi = lo + p.size;
                            if ((uintptr_t)s < hi && (uintptr_t)e > lo) {
                                if (!stat_done) {
                                    stat_done = true;
                                    const char *path = line.c_str() + npos;
                                    while (*path == ' ' || *path == '\t') path++;
                                    if (path[0] == '/') {
                                        struct stat pst;
                                        if (!stat(path, &pst) && pst.st_ino == (ino_t)mino) {
                                            mdev = pst.st_dev;
                                            approx = false;
                                        }
                                    }
                                }
                                p.dev = mdev;
                                p.ino = (ino_t)mino;
                                p.found = true;
                                p.approx = approx;
                                rem--;
                            }
                        }
                    }
                }
                fclose(f);
                tt::SysvScopedWrLock l(mapped_files_lock);
                for (const auto &p : pending) {
                    size_t idx = vm_view_ht_find_locked(p.base);
                    if (idx != SIZE_MAX) {
                        auto &v = vm_mapped_views[idx];
                        if (v.gen == p.gen && !v.resolved) {
                            v.resolved = true;
                            if (vm_mapped_unresolved) vm_mapped_unresolved--;
                            if (p.found) {
                                v.dev = p.dev;
                                v.ino = p.ino;
                                v.approx_dev = p.approx;
                                vm_mapped_ref_inc_locked(v.dev, v.ino, v.approx_dev);
                            }
                        }
                    }
                }
                return vm_mapped_has_ref_locked(dev, ino);
            }
        }
    }
    tt::SysvScopedRdLock l(mapped_files_lock);
    return vm_mapped_has_ref_locked(dev, ino);
}
/* MEM_RESET / MEM_RESET_UNDO (under mem_lock) on the committed private writable pages of [a, a + size): only those can
 * be dropped and kept again; views, images and other pages keep their data (MEM_RESET is a hint). */
static bool reset_writable(const region &r)
{
    DWORD p = r.prot & 0x1FF;   /* (PAGE_GUARD included: such a page is not writable yet) */
    return r.state == MEM_COMMIT && r.type == MEM_PRIVATE && (p == 0x04 || p == 0x40);
}
/* MEM_RESET: like Windows the kernel takes the pages only when it needs memory (MADV_FREE; a write cancels that).
 * Without MADV_FREE the data simply stays. Bug: MADV_DONTNEED zeroed them at once, and put an image's written pages
 * back to the file's. Run madvise() under mem_lock in 64-page chunks (matching vm_reset_undo) so other threads' VM
 * calls do not stall behind multi-MB resets while a concurrent MEM_RELEASE + VirtualAlloc can never suffer a stale
 * MADV_FREE on a reused VA. */
static void vm_reset(uint8_t *a, size_t size)
{
    tt::KeepErrno keep_errno;
    uint64_t gen = vm_unmap_gen;
    uint8_t *ab = NULL;
    for (uint8_t *cur = a, *end = a + size; cur < end;) {
        if (vm_unmap_gen != gen) return;
        region_node *n = region_find(cur);
        if (!n || (ab && n->r.alloc_base != ab)) return;
        ab = n->r.alloc_base;
        uint8_t *e = n->r.base + n->r.size < end ? n->r.base + n->r.size : end;
        if ((size_t)(e - cur) > 64 * 4096) e = cur + 64 * 4096;
        if (e > cur && reset_writable(n->r)) madvise(cur, (size_t)(e - cur), MADV_FREE);
        cur = e;
        if (cur < end) mem_lock_give_turn();
    }
}
/* MEM_RESET_UNDO: success means every page kept its data. A page counts as kept when it holds a nonzero word that a
 * compare-exchange writes back unchanged: the write cancels the lazy free, and a page the kernel took reads as zeroes
 * (also when it takes it between the read and the write: the exchange then sees 0). An all-zero page cannot be told
 * from a taken one and fails, an untouched one too: failure only costs the caller a rebuild. The write counts for
 * MEM_WRITE_WATCH (a page reported written once more: harmless). mem_lock is let go every 64 pages (a swapped-in page
 * may take long; other threads' VM calls wait); a range freed meanwhile fails. Bug: always succeeded, with the data
 * gone. shortcut: a page made read-only between the reset and the undo is not checked (nothing can write it) and
 * may still be taken; check it with a temporary PROT_WRITE if a program does that. */
static DWORD vm_reset_undo(uint8_t *a, size_t size)
{
    uint8_t *ab = NULL;
    for (uint8_t *cur = a, *end = a + size; cur < end;) {
        region_node *n = region_find(cur);
        if (!n || (ab && n->r.alloc_base != ab)) return 487;   /* ERROR_INVALID_ADDRESS */
        /* only committed accessible pages (Win11 26100: a reserved or PAGE_NOACCESS page is ERROR_INVALID_ADDRESS) */
        if (n->r.state != MEM_COMMIT || (n->r.prot & 0xFF) == 0x01) return 487;
        ab = n->r.alloc_base;
        uint8_t *e = n->r.base + n->r.size < end ? n->r.base + n->r.size : end;
        if ((size_t)(e - cur) > 64 * 4096) e = cur + 64 * 4096;
        for (; reset_writable(n->r) && cur < e; cur += 4096) {
            uintptr_t *w = (uintptr_t *)cur, *we = w + 4096 / sizeof *w, v = 0;
            while (w < we && !(v = __atomic_load_n(w, __ATOMIC_RELAXED))) w++;
            /* data lost: ERROR_BUSY, as Win11 26100 reports an untouched page (STATUS_DEVICE_BUSY) */
            if (!v || (!__atomic_compare_exchange_n(w, &v, v, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) && !v)) return 170;
        }
        cur = e;
        if (cur < end) mem_lock_give_turn();
    }
    return 0;
}
/* PAGE_GUARD on the thread's own stack: StackLimit goes above it at once, also above the stack pointer. Not in a 32-bit
 * program (recorded: q1440.own.*.guard_set; bug: its handlers' records were below StackLimit then, and refused).
 * After mem_lock_leave: what this call itself used of the stack is settled there, up to StackLimit (bug: the new guard page was
 * lost), and so is a guard page that its own frames used up. */
static inline void maybe_shrink_stack_limit(uintptr_t a, size_t len, DWORD prot)
{
    if (!(prot & 0x100u /* PAGE_GUARD */) || !len || !tt_thread_has_teb()) return;
    tt_thread *t = tt_current();
    if (!t || !t->teb) return;
    uintptr_t lo = *(uintptr_t *)(t->teb + TEB_DeallocationStack);
    uintptr_t hi = *(uintptr_t *)(t->teb + TEB_StackBase);
    uintptr_t lim = *(uintptr_t *)(t->teb + TEB_StackLimit);
    uintptr_t end = a + len;
    if (lo && hi > lo && end > a && a >= lo && end <= hi) {
        if (TT_64 && end > lim && (tt_vm_program_prot((void *)(end - 1)) & 0x100 /* PAGE_GUARD, still */)) {
            *(uintptr_t *)(t->teb + TEB_StackLimit) = end;
            __atomic_store_n(&t->stack_limit, (void *)end, __ATOMIC_RELEASE);
        }
        /* Static CRT _resetstkoflw re-arms PAGE_GUARD via VirtualProtect instead of _resetstkoflw:
         * clear stack_end_told and re-close the room wall immediately when above it. */
        uintptr_t sp = (uintptr_t)__builtin_frame_address(0);
        if ((stack_end_told || stack_end_lost) && a >= lo + 0x1000 && sp > lo + 0x2000 && lo != tt_vm_stack_floor(lo)) {
            stack_end_told = stack_end_lost = false;
            stack_wall_close(t, lo);
        }
    }
}
/* VirtualAlloc's work, the error in *err (no TEB needed: the handle broker serves VirtualAllocEx from other processes) */
static inline void *virtual_alloc_impl(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err, uintptr_t prefer_start)
{
    tt::KeepErrno keep_errno;   /* no Win32 call touches the C runtime's errno (Win11 26100, sweep450 keeps.*) */
    vm_change changed_;   /* (when it returns) */
    *err = 0;
    if (!size || size > tt_max_app_address() + 1) {   /* more than user space holds: STATUS_INVALID_PARAMETER_4; at an address under WoW64 a conflict */
        *err = size && (uintptr_t)addr >= 0x10000 ? tt_beyond_limit_error() : ERROR_INVALID_PARAMETER;
        return NULL;
    }
    SIZE_T bytes = size;
    size = (size + 0xFFF) & ~0xFFFul;
    /* Bug: an address beyond user space was tried like any other (32-bit: and granted, above the 2 GiB of a
     * program that is not large-address-aware). */
    if (addr && beyond_limit(addr, size)) { *err = tt_beyond_limit_error(); return NULL; }
    /* all of user space from address 0 on, the first 64 KiB included: a conflict (Win11 26100; bug: ERROR_NOT_ENOUGH_MEMORY) */
    if (!addr && size == tt_max_app_address() + 1) { *err = tt_vm_place_top() < tt_max_app_address() ? ERROR_INVALID_PARAMETER : 487 /* ERROR_INVALID_ADDRESS */; return NULL; }
    /* the first 64 KiB are never user memory (bug: a reserve there rounded to a NULL hint, placed anywhere) */
    if (addr && (uintptr_t)addr < 0x10000) { *err = ERROR_INVALID_PARAMETER; return NULL; }
    /* exactly one access value and allowed modifiers (bug: any value was taken, 0x12345678 too; NtAllocateVirtualMemory
     * checked, VirtualAlloc did not). Committing an existing mapped view validates against protect prots below. */
    if ((type & (MEM_COMMIT | MEM_RESERVE)) && (prot & 0xF800u)) { *err = 50 /* ERROR_NOT_SUPPORTED */; return NULL; }
    if ((type & (MEM_COMMIT | MEM_RESERVE)) &&
        ((addr && !(type & MEM_RESERVE)) ? !tt_valid_protect_prot(prot) : !tt_valid_alloc_prot(prot))) {
        *err = (ERROR_INVALID_PARAMETER); return NULL;
    }
    /* MEM_RESET ignores flProtect, but it must be a valid protection (documented; Win11 26100); MEM_RESET_UNDO takes
     * any protection value (PAGE_WRITECOPY too) but not 0 (Win11 26100) */
    if ((type & MEM_RESET) && !tt_valid_alloc_prot(prot)) { *err = ERROR_INVALID_PARAMETER; return NULL; }
    if (type == 0x01000000u && !tt_valid_protect_prot(prot)) { *err = ERROR_INVALID_PARAMETER; return NULL; }
    /* PAGE_GUARD goes with an access: not with PAGE_NOACCESS (Windows: ERROR_INVALID_PARAMETER) */
    if ((type & MEM_COMMIT) && (prot & 0x100) && (prot & 0xFF) == 0x01) { *err = (ERROR_INVALID_PARAMETER); return NULL; }
    /* Reject unknown allocation type bits, zero/no-op type, or MEM_RESET/MEM_RESET_UNDO combined with other flags. */
    if ((type & ~0x217C7000u) ||
        !(type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET | 0x01000000u /* MEM_RESET_UNDO */)) ||
        ((type & MEM_RESET) && (type != MEM_RESET || !addr)) ||
        ((type & 0x01000000u) && (type != 0x01000000u || !addr))) {
        *err = ERROR_INVALID_PARAMETER; return NULL;
    }
    /* MEM_RESET takes only the whole pages inside the range (Windows rounds it inward; none: ERROR_INVALID_ADDRESS) */
    if (type == MEM_RESET) {
        uintptr_t s = ((uintptr_t)addr + 0xFFF) & ~(uintptr_t)0xFFF, e = ((uintptr_t)addr + bytes) & ~(uintptr_t)0xFFF;
        if (e <= s) { *err = 487 /* ERROR_INVALID_ADDRESS */; return NULL; }
        addr = (void *)s; bytes = size = e - s;
    }
    /* MEM_WRITE_WATCH (src/writewatch.cpp) only with a new reservation; under WoW64 a MEM_COMMIT without an address
     * is one too (Win11 26100: x86 VirtualAlloc(NULL, MEM_COMMIT | MEM_WRITE_WATCH) succeeds, x64 fails) */
    if ((type & 0x200000) && !(type & MEM_RESERVE) && (TT_64 || addr)) { *err = (ERROR_INVALID_PARAMETER); return NULL; }
    if (DWORD e = alloc_physical_large_err(type, bytes)) { *err = e; return NULL; }
    if (!addr && size >= HUGE_MIN) huge_init_off_lock();
    mem_lock_enter();
    void *res = NULL;
    if (type & 0x4000 /* MEM_REPLACE_PLACEHOLDER */) {
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        if (!addr || !(type & MEM_RESERVE) || a != (uint8_t *)addr) { mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL; }
        vm_busy_wait_locked((uintptr_t)a, (uintptr_t)a + size);
        region_node *n = region_find(a);
        if (!n || !(n->r.flags & 4) || n->r.base != a || n->r.alloc_base != a || n->r.size != size) {
            mem_lock_leave(); *err = 487 /* ERROR_INVALID_ADDRESS */; return NULL;
        }
        extern bool tt_write_watch_add(void *base, size_t size);
        auto placeholder_again = [&] { mmap(a, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0); };
        DWORD fail_err = 0;
        if (type & (MEM_COMMIT | 0x200000)) {
            bool pinned = vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + size);
            if (pinned) {
                tt_nosuspend_enter();
                mem_lock_leave(false);
            }
            if ((type & MEM_COMMIT) &&
                mmap(a, size, win_to_prot(prot), MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED &&
                (errno != ENOMEM || !tt_vm_away_drain_sync() ||
                 mmap(a, size, win_to_prot(prot), MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)) {
                placeholder_again();   /* MAP_FIXED may have dropped the placeholder's reservation */
                fail_err = ERROR_NOT_ENOUGH_MEMORY;
            } else if ((type & 0x200000) && !tt_write_watch_add(a, size)) {
                /* after the commit's mmap: a new mapping drops the userfaultfd registration of the old one */
                if (type & MEM_COMMIT) placeholder_again();
                fail_err = 50 /* ERROR_NOT_SUPPORTED */;
            }
            if (pinned) {
                mem_lock_enter();
                tt_nosuspend_leave();
                vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + size);
            }
        }
        if (fail_err) { mem_lock_leave(false); *err = fail_err; return NULL; }
        n = region_find(a);
        vm_mark_dirty(region_is_static(n->r.type, n->r.prot | ((type & MEM_COMMIT) ? prot : 0u)));
        if (type & 0x400000) rput(n->r.awe_gen, __atomic_fetch_add(&g_awe_region_gen, 1, __ATOMIC_RELAXED));
        rput(n->r.flags, (uint16_t)(8u | ((type & 0x400000) ? 2u : 0u) | ((type & 0x200000) ? REG_F_WRITE_WATCH : 0u)));   /* replaced placeholder: MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER may revert it */
        rput(n->r.alloc_prot, prot);
        rput(n->r.state, (DWORD)((type & MEM_COMMIT) ? MEM_COMMIT : MEM_RESERVE));
        rput(n->r.prot, (DWORD)((type & MEM_COMMIT) ? prot : 0));
        if (type & MEM_COMMIT) region_ensure_slack_locked();   /* refill guard-fault node slack */
        mem_lock_leave();
        return a;
    }
    if (addr && !(type & MEM_RESERVE)) {
        /* commit (part of) an existing reservation */
    commit_again:
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        size = (((uintptr_t)addr + bytes + 0xFFF) & ~0xFFFul) - (uintptr_t)a;   /* the pages the range touches (bug: an address inside a page lost the last one) */
        vm_busy_wait_locked((uintptr_t)a, (uintptr_t)a + size);
        region_node *n = region_find(a);
        if (!n || !range_in_allocation(n, a, size, false)) {
            mem_lock_leave();
            /* (KUSER_SHARED_DATA: STATUS_INVALID_PAGE_PROTECTION, sweep111 q1440.vm.*.NtAllocateVirtualMemory.7FFE0000.1000.c) */
            *err = type == MEM_COMMIT && (uintptr_t)a == 0x7FFE0000u && size == 0x1000 ? ERROR_INVALID_PARAMETER : 487 /* ERROR_INVALID_ADDRESS */;
            return NULL;
        }
        /* Placeholders and poisoned remapfail tombstones cannot be committed directly */
        if (n->r.flags & (4 | 16)) { mem_lock_leave(); *err = 487 /* ERROR_INVALID_ADDRESS */; return NULL; }
        /* AWE MEM_PHYSICAL reservations cannot be committed with VirtualAlloc (use MapUserPhysicalPages) */
        if (n->r.flags & 2) { mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL; }
        const bool is_reset = (type & (MEM_RESET | 0x01000000u /* MEM_RESET_UNDO */)) != 0;
        /* File-backed MEM_MAPPED (flags & 32) and MEM_IMAGE views cannot be committed with VirtualAlloc */
        if (!is_reset && (n->r.type == 0x1000000 /* MEM_IMAGE */ || (n->r.type == 0x40000 /* MEM_MAPPED */ && (n->r.flags & 32)))) {
            mem_lock_leave(); *err = ERROR_ACCESS_DENIED; return NULL;
        }
        if (n->r.type != 0x40000 /* MEM_MAPPED */ && (type & MEM_COMMIT) && !tt_valid_alloc_prot(prot)) {
            mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL;
        }
        /* SEC_NO_CHANGE (flags & 1): block protection changes via VirtualAlloc(MEM_COMMIT) on both
         * MEM_MAPPED and SEC_IMAGE views (allowing only committing reserved MEM_MAPPED pages with
         * the view's own alloc_prot). */
        if (!is_reset && (n->r.flags & 1) && (n->r.type != 0x40000 /* MEM_MAPPED */ || prot != n->r.alloc_prot)) {
            mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL;
        }
        if (!is_reset && secured_refuses(n->r.flags, prot)) { mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL; }   /* (inferred) */
        /* a view's pages: at most the view's access (FILE_MAP_READ: no write, no FILE_MAP_EXECUTE: no execute).
         * Windows: STATUS_INVALID_PAGE_PROTECTION, ERROR_INVALID_PARAMETER. Bug: PAGE_READWRITE made a shared
         * read-only view writable. */
        if (n->r.type == 0x40000 /* MEM_MAPPED */ && !is_reset && mapped_prot_exceeds(n->r.alloc_prot, prot)) {
            mem_lock_leave(); *err = ERROR_INVALID_PARAMETER; return NULL;
        }
        int k = (n->r.flags & REG_F_RVIEW) && !is_reset ? rview_find(a) : -1;
        if (k >= 0 && rviews[k].sec->fd >= 0 && !rsec_file_reaches(rviews[k].sec, rview_file_want(k, a + size))) {
            /* the file grows with mem_lock dropped (a slow disk would stall every fault handler and VM call), the
             * section kept by a reference; then everything is checked again (the view may be gone or changed) */
            rsec *s = rviews[k].sec, *dead = nullptr;
            uint64_t want = rview_file_want(k, a + size);
            s->refs++;
            mem_lock_leave();
            DWORD e = rview_grow_file(s->fd, want);
            mem_lock_enter();
            rsec_put_locked(s, &dead);
            if (dead || e) {
                mem_lock_leave();
                rsec_free(dead);
                *err = e ? e : 487 /* ERROR_INVALID_ADDRESS: the view went meanwhile */;
                return NULL;
            }
            goto commit_again;
        }
        if (n->r.type == 0x40000 /* MEM_MAPPED */ && cow_ever_open()) {
            cow_close_locked((uintptr_t)a, (uintptr_t)a + size);
            n = region_find(a);
            if (!n) { mem_lock_leave(); *err = 487; return NULL; }
        }
        if (type & MEM_RESET) { vm_reset(a, size); res = a; }
        else if (type & 0x01000000u /* MEM_RESET_UNDO */) {
            if (DWORD e = vm_reset_undo(a, size)) { mem_lock_leave(); *err = e; return NULL; }
            res = a;
        }
        else {
            auto slice_prot = [&](region_node *rn, bool *cow_ro) -> DWORD {
                bool dirty = (rn->r.flags & 64) != 0;
                DWORD sp = prot;
                /* a private or mapped region's caching comes from its allocation: PAGE_NOCACHE / PAGE_WRITECOMBINE
                 * are sticky on Win11 26100 (caller changes to them are ignored except PAGE_NOACCESS). */
                if (rn->r.type == MEM_PRIVATE || rn->r.type == 0x40000 /* MEM_MAPPED */) {
                    if ((sp & 0xFF) == 0x01) sp &= ~0x600u;
                    else sp = (sp & ~0x600u) | (rn->r.alloc_prot & 0x600u);
                }
                if (rn->r.type == 0x40000 && dirty) {
                    if ((sp & 0xFF) == 0x08) sp = (sp & ~0xFFu) | 0x04u;
                    else if ((sp & 0xFF) == 0x80) sp = (sp & ~0xFFu) | 0x40u;
                }
                *cow_ro = rn->r.type == 0x40000 && !dirty;
                return sp;
            };
            if (!protect_range_locked(n, a, size, MEM_COMMIT, slice_prot)) {
                res = a;
                if (k >= 0) {
                    int k2 = rview_find(a);
                    if (k2 >= 0) rview_commit(k2, a, size);
                }
                region_ensure_slack_locked();   /* refill the nodes a guard fault may need (as VirtualProtect) */
            }
        }
    } else {
        /* [64 KiB unit of addr, page end of addr + bytes) (bug: page_up(bytes) from the unit's start missed the
         * requested pages of an unaligned addr); beyond_limit above keeps addr + bytes from wrapping */
        uintptr_t base = (uintptr_t)addr & ~0xFFFFul;
        if (addr) size = (((uintptr_t)addr + bytes + 0xFFF) & ~0xFFFul) - base;
        for (int round = 1;; round++) {
            const uint32_t seen = tt_vm_away_seen();
            res = alloc_new_locked((void *)base, size, type, prot, 0, 0, 0x10000, prefer_start);
            if (res || round == 8) break;
            const int e = errno;
            if (sizeof(void *) == 8 && (e != ENOMEM || !vm_away_has_pending())) break;
            mem_lock_leave();
            const bool again = vm_away_wait(seen, base && e == EEXIST);
            mem_lock_enter();
            errno = e;
            if (!again) break;
        }
    }
    mem_lock_leave();
    if (res && !(type & MEM_RESERVE)) maybe_shrink_stack_limit((uintptr_t)res, size, type & MEM_COMMIT ? prot : 0);
    /* a given address that is taken: ERROR_INVALID_ADDRESS (STATUS_CONFLICTING_ADDRESSES), as on Windows; callers
     * that place memory themselves (NtAllocateVirtualMemoryEx with limits) tell a lost race from no memory by it */
    if (!res) *err = (addr && (type & MEM_RESERVE) && errno == EEXIST ? 487 /* ERROR_INVALID_ADDRESS */ : errno == ENOTSUP ? 50 /* ERROR_NOT_SUPPORTED */ :
                      addr || size <= tt_vm_place_top() ? ERROR_NOT_ENOUGH_MEMORY : size == tt_vm_place_top() + 1 ? 487 : ERROR_INVALID_PARAMETER);   /* (more than fits below 2 GiB: the first lines' answers, recorded for x64 too) */
    return res;
}
void *tt_virtual_alloc(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err)
{
    return virtual_alloc_impl(addr, size, type, prot, err, 0);
}
/* Place process-heap LFH slabs above vm_start (128 MiB on x64, 64 MiB on i386; fallback to
 * vm_start/0x10000) so startup LFH size-class count differences between parent and child
 * (e.g. argv lengths in tests/wave_849.c) cannot cause parent's VirtualAlloc(NULL) to collide
 * with a child's writable LFH slab, while leaving room below for early VirtualAlloc/MapViewOfFileEx. */
void *tt_k32::tt_virtual_alloc_slab(SIZE_T size, DWORD type, DWORD prot, DWORD *err)
{
    constexpr uintptr_t SLAB_GAP = TT_64 ? 0x8000000u : 0x4000000u;
    const uintptr_t slab_start = vm_start <= ~(uintptr_t)0 - SLAB_GAP ? vm_start + SLAB_GAP : vm_start;
    return virtual_alloc_impl(NULL, size, type, prot, err, slab_start);
}
bool tt_trace_budget(unsigned *n, const char *what);   /* process.cpp */
static unsigned vfree_traces;   /* VirtualFree's decommit and release lines (TITANIA_DEBUG=2) */
/* Exact 10-second tt_trace_budget_of cooldown check in pure ms_abi (only invoked when debug tracing is active). */
static WINAPI __attribute__((noinline, cold)) bool vm_trace_in_cooldown_ms(const unsigned *n)
{
    const unsigned old = __atomic_load_n(n, __ATOMIC_RELAXED);
    if (!(old & 0x80000000u)) return false;
    timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    const unsigned now = (unsigned)ts.tv_sec & 0x7FFFFFFFu;
    return ((now - old) & 0x7FFFFFFFu) < 10u;
}
static __attribute__((noinline, cold)) void trace_valloc_fail(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD err, const void *ra)
{
    /* no memory: with TITANIA_DEBUG=1 too. Each error has its own budget: a hook engine probes for free memory near a
     * module with failing calls (bug: 200 of those hid every later failure). A thread's first failure with each error is
     * always logged (bug: the budget one thread had used up hid another thread's only one) */
    static unsigned n[64];
    static __thread uint64_t failed;
    const bool no_memory = err == ERROR_NOT_ENOUGH_MEMORY || err == 1455 /* ERROR_COMMITMENT_LIMIT */;
    if (tt_code_is_titania(ra) || (!no_memory && tt_debug < 2)) return;
    const bool first = !(failed >> (err % 64) & 1);
    failed |= 1ull << (err % 64);
    if (!tt_trace_budget(&n[err % 64], "VirtualAlloc failures") && !first) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(ra, c, sizeof c);
    TT_TRACE("VirtualAlloc(%p, %#zx, %#x, %#x) failed: err=%u from %s\n",
             addr, (size_t)size, (unsigned)type, (unsigned)prot, (unsigned)err, c);
}
/* Pure ms_abi fast path for single-region MEM_COMMIT on existing private reservations (<64 KiB,
 * plain protection): zero SysV calls and zero XMM6-15 spills even when TITANIA_FRAME_TRACE=1.
 * Takes no new address space, so host_reserve (i386) would pass it through unchanged too. */
WINAPI TT_NOSP void *tt_virtual_commit_fast_ms(void *addr, SIZE_T size, DWORD prot, SIZE_T *out_size)
{
    const uintptr_t umax = tt_probe_user_max();
    const uintptr_t raw = (uintptr_t)addr;
    if (__builtin_expect(raw < 0x10000u || !size || raw > umax || size > umax - raw + 1, 0))
        return NULL;
    const uintptr_t end_raw = raw + size;
    if (__builtin_expect(end_raw < raw || end_raw > ~(uintptr_t)0 - 0xFFFul, 0)) return NULL;
    uint8_t *a = (uint8_t *)(raw & ~(uintptr_t)0xFFFul);
    const size_t len = ((end_raw + 0xFFFul) & ~(uintptr_t)0xFFFul) - (uintptr_t)a;
    if (__builtin_expect(!len || len > VM_OFFLOCK_MIN, 0)) return NULL;
    mem_lock_enter();
    if (__builtin_expect(!vm_busy_overlaps_locked((uintptr_t)a, (uintptr_t)a + len) &&
                         !ws_evict_overlaps_locked_ms((uintptr_t)a, (uintptr_t)a + len) &&
                         region_free_count >= REGION_FAULT_SLACK + 4, 1)) {
        region_node *n = region_find(a);
        if (__builtin_expect(n && n->r.type == MEM_PRIVATE &&
                             !(n->r.flags & (1 | 2 | 4 | 16 | REG_F_SECURED | REG_F_RVIEW | REG_F_WRITE_WATCH | REG_F_COW_OPEN)) &&
                             n->r.base + n->r.size >= a + len &&
                             (n->r.state == MEM_RESERVE || (n->r.state == MEM_COMMIT && (n->r.prot & 0xFF) != 0x01)), 1)) {
            const DWORD sp = ((prot & 0xFF) == 0x01) ? prot : (prot | (n->r.alloc_prot & 0x600u));
            if (n->r.state == MEM_COMMIT && n->r.prot == sp) {
                mem_lock_leave(false);
                if (out_size) *out_size = len;
                if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_ALLOC);
                return a;
            }
            const int old_kprot = n->r.state == MEM_COMMIT ? win_to_prot_pure(n->r.prot, false) : PROT_NONE;
            const int new_kprot = win_to_prot_pure(sp, false);
            bool pinned = false;
            uint64_t g0 = 0;
            long mr = 0;
            if (old_kprot != new_kprot) {
                pinned = vm_should_offlock_locked(len) && vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + len);
                if (pinned) {
                    g0 = vm_region_gen;
                    tt_nosuspend_enter();
                    mem_lock_leave(false);
                }
                mr = vm_mprotect_raw(a, len, new_kprot);
                if (pinned) {
                    mem_lock_enter();
                    mem_nosuspend_leave_ms();
                }
            }
            if (__builtin_expect(mr == 0, 1)) {
                if (pinned && __builtin_expect(vm_region_gen != g0, 0)) n = region_find(a);
                if (__builtin_expect(n && n->r.base + n->r.size >= a + len, 1)) {
                    if (pinned && (n->r.base != a || n->r.size != len) &&
                        __builtin_expect(region_free_count < REGION_FAULT_SLACK + 2, 0))
                        region_ensure_slack_ms();
                    region_set_single_locked(n, a, len, sp, MEM_COMMIT);
                    if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
                    mem_lock_leave(true);
                    if (out_size) *out_size = len;
                    if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_ALLOC);
                    return a;
                }
            }
            if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
        }
    }
    mem_lock_leave(false);
    return NULL;
}
#ifdef __x86_64__
/* Pure ms_abi fast path for small (<=64 KiB) MEM_COMMIT|MEM_RESERVE pool allocations with plain RW/RO prot:
 * pops one 64 KiB unit from vm_free, drops mem_lock under vm_busy when contended, and inserts the region node. */
WINAPI TT_NOSP __attribute__((noinline)) void *tt_virtual_alloc_small_fast_ms(SIZE_T size, DWORD prot, SIZE_T *out_size)
{
    constexpr size_t span = 0x10000u;
    const size_t len = (size + 0xFFFul) & ~0xFFFul;
    if (__builtin_expect(!vm_npool || !len || len > span, 0)) return NULL;
    mem_lock_enter();
    if (__builtin_expect(region_free_count >= REGION_FAULT_SLACK + 4 && vm_free_slab_head != NULL, 1)) {
        const uintptr_t hi = vm_place_max;
        vm_free_node *fn = NULL;
        uintptr_t a = vm_place(span, vm_start, hi, 0x10000u, false, &fn);
        if (!a) a = vm_place(span, 0x10000u, hi, 0x10000u, false, &fn);
        if (__builtin_expect(a != 0 && fn != NULL && vm_cut(fn, a, a + span), 1)) {
            const bool pinned = vm_should_offlock_locked(len) && vm_busy_add_locked(a, a + span);
            if (pinned) {
                tt_nosuspend_enter();
                mem_lock_leave(false);
            }
            const long mr = vm_mprotect_raw((void *)a, len, prot == 0x04u ? (PROT_READ | PROT_WRITE) : PROT_READ);
            if (pinned) {
                mem_lock_enter();
                mem_nosuspend_leave_ms();
            }
            bool can_give = (mr != 0);
            if (__builtin_expect(mr == 0, 1)) {
                uintptr_t ab = a;
                __asm__ volatile("" : "+r"(ab));
                region r;
                r.base = (uint8_t *)ab; r.alloc_base = (uint8_t *)ab; r.size = len;
                r.prot = prot; r.type = MEM_PRIVATE; r.alloc_prot = prot;
                r.state = MEM_COMMIT; r.flags = 0; r.awe_gen = 0;
                region_node *ins = region_insert(r);
                if (__builtin_expect(ins != NULL, 1)) {
                    if (pinned) vm_busy_remove_locked(a, a + span);
                    mem_lock_leave(true);
                    if (out_size) *out_size = len;
                    if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_ALLOC);
                    return (void *)a;
                }
                can_give = (vm_mprotect_raw((void *)a, len, PROT_NONE) == 0);
            }
            if (can_give) vm_give(a, a + span);
            if (pinned) vm_busy_remove_locked(a, a + span);
        }
    }
    mem_lock_leave(false);
    return NULL;
}
#endif
static WINAPI __attribute__((noinline)) void *virtual_alloc_slow_ms(void *addr, SIZE_T size, DWORD type, DWORD prot, const void *ra)
{
    if (type & (0x40000 /* MEM_RESERVE_PLACEHOLDER */ | 0x4000 /* MEM_REPLACE_PLACEHOLDER */)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000D);
        return NULL;
    }
    DWORD e;
    void *r = tt_virtual_alloc_call(addr, size, type, prot, &e);
    if (!r) {
        if (__builtin_expect(tt_debug >= 1, 0))
            trace_valloc_fail(addr, size, type, prot, e, ra);
        tt_set_last_nt_error(tt_vm_status(e, TT_VM_ALLOC));
    }
    return r;
}
WINAPI TT_NOSP __attribute__((noipa)) void *tt_k32::tt_VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD prot)
{
    if (__builtin_expect(addr != NULL && type == MEM_COMMIT &&
                         prot - 1 < 0x80 && !(prot & (prot - 1)) &&
                         (prot & 0xFF) != 0x08 && (prot & 0xFF) != 0x80, 1)) {
        void *r = tt_virtual_commit_fast_ms(addr, size, prot, nullptr);
        if (__builtin_expect(r != NULL, 1)) return r;
    }
#ifdef __x86_64__
    if (__builtin_expect(addr == NULL && type == (MEM_COMMIT | MEM_RESERVE) &&
                         size != 0 && size <= VM_OFFLOCK_MIN &&
                         (prot == 0x04u || prot == 0x02u) && vm_npool != 0, 1)) {
        void *r = tt_virtual_alloc_small_fast_ms(size, prot, nullptr);
        if (__builtin_expect(r != NULL, 1)) return r;
    }
#endif
    return virtual_alloc_slow_ms(addr, size, type, prot, __builtin_return_address(0));
}
/* The ...Ex calls (and the Nt ones) on another Titania process run there, through its handle broker (VirtualAllocEx &
 * co.: Chromium's sandbox reserves thunk memory in its suspended target and patches the target's ntdll; bug: the
 * process handle was ignored and the call changed the caller's own memory). The rights are checked here, on the
 * caller's handle, as Windows does. */
static NTSTATUS vm_target_nt_impl(HANDLE p, DWORD need, bool any_right, pid_t *pid, DWORD *granted_out = nullptr, bool *can_query_out = nullptr)
{
    *pid = 0;
    if (granted_out) *granted_out = 0;
    if (can_query_out) *can_query_out = false;
    if (p == (HANDLE)(LONG_PTR)-1) return 0;
    LONG_PTR v = (LONG_PTR)p;
    if (v == -2 || v == -4 || v == -5 || v == -6) return (NTSTATUS)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    DWORD granted; tt::Ref o = tt_ref_rights(p, 0, &granted);
    if (!o) return (NTSTATUS)0xC0000008;                                       /* STATUS_INVALID_HANDLE */
    if (o->type != TT_OBJ_PROCESS) return (NTSTATUS)0xC0000024;               /* STATUS_OBJECT_TYPE_MISMATCH */
    if (granted_out) *granted_out = granted;
    const bool denied = granted && (any_right ? !(granted & need) : ((granted & need) != need));
    if (denied && (!can_query_out || !(granted & 0x1400) || (granted & 0x8))) return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
    if (tt_process_is_self(o.get())) { if (can_query_out) *can_query_out = true; return denied ? (NTSTATUS)0xC0000022 : 0; }
    if (o->u.process.host) return (NTSTATUS)0xC0000022;                      /* STATUS_ACCESS_DENIED */
    extern bool tt_spawn_ended(HANDLE h);
    if (tt_spawn_ended(p)) return denied ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC000010Au; /* STATUS_PROCESS_IS_TERMINATING */
    tt_spawn_wait_setup(p);   /* a child that was just created: once its image and imports are mapped */
    if (tt_spawn_ended(p)) return denied ? (NTSTATUS)0xC0000022 : (NTSTATUS)0xC000010Au; /* STATUS_PROCESS_IS_TERMINATING */
    *pid = o->u.process.pid;
    if (can_query_out) *can_query_out = true;
    return denied ? (NTSTATUS)0xC0000022 : 0;
}
NTSTATUS tt_vm_target_nt(HANDLE p, DWORD need, pid_t *pid) { return vm_target_nt_impl(p, need, false, pid); }
NTSTATUS tt_vm_target_nt_any(HANDLE p, DWORD need, pid_t *pid) { return vm_target_nt_impl(p, need, true, pid); }
NTSTATUS tt_vm_target_nt_ex(HANDLE p, DWORD need, pid_t *pid, DWORD *granted_out, bool *can_query_out)
{
    return vm_target_nt_impl(p, need, false, pid, granted_out, can_query_out);
}
DWORD tt_vm_target(HANDLE p, DWORD need, pid_t *pid)
{
    NTSTATUS st = tt_vm_target_nt(p, need, pid);
    return st ? tt_ntstatus_to_dos_error(st) : 0;
}
NTSTATUS tt_vm_status(DWORD err, int op)
{
    switch (err) {
    case 0: return 0;
    case ERROR_ACCESS_DENIED: return (NTSTATUS)0xC0000022;
    case ERROR_INVALID_HANDLE: return (NTSTATUS)0xC0000008;
    case ERROR_INVALID_PARAMETER: return (NTSTATUS)0xC000000D;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    case 24: return (NTSTATUS)0xC0000004;                         /* STATUS_INFO_LENGTH_MISMATCH */
    case 50: return (NTSTATUS)0xC00000BB;                         /* STATUS_NOT_SUPPORTED */
    case 998: return (NTSTATUS)0xC0000005;
    case 170: return (NTSTATUS)0x80000011;                        /* STATUS_DEVICE_BUSY (ERROR_BUSY): MEM_RESET_UNDO lost data */
    case 1314: return (NTSTATUS)0xC0000061;                       /* STATUS_PRIVILEGE_NOT_HELD */
    case 112: return (NTSTATUS)0xC000007F;                        /* STATUS_DISK_FULL (a file view's commit, rview_grow_file) */
    case 487:   /* ERROR_INVALID_ADDRESS */
        return op == TT_VM_ALLOC ? (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */ : op == TT_VM_FREE ? (NTSTATUS)0xC00000A0 /* STATUS_MEMORY_NOT_ALLOCATED */ :
               op == TT_VM_PROTECT ? (NTSTATUS)0xC0000018 /* STATUS_CONFLICTING_ADDRESSES */ : (NTSTATUS)0xC000000D;
    default: return op == TT_VM_PROTECT ? (NTSTATUS)0xC0000045 : (NTSTATUS)0xC000000D;
    }
}
static WINAPI __attribute__((noinline, cold)) void *virtual_alloc_ex_slow_ms(HANDLE p, void *a, SIZE_T s, DWORD t, DWORD pr)
{
    if (t & (0x40000 /* MEM_RESERVE_PLACEHOLDER */ | 0x4000 /* MEM_REPLACE_PLACEHOLDER */)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000D);
        return NULL;
    }
    pid_t pid;
    if (NTSTATUS st = tt_vm_target_nt(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) { tt_set_last_nt_error(st); return NULL; }
    if (!pid) return tt_VirtualAlloc(a, s, t, pr);
    uint64_t at = 0;
    if (DWORD e = tt_hbroker_vm(pid, TT_VM_ALLOC, (uintptr_t)a, s, t, pr, 0, &at, NULL)) { tt_set_last_nt_error(tt_vm_status(e, TT_VM_ALLOC)); return NULL; }
    return (void *)(uintptr_t)at;
}
static WINAPI TT_NOSP void *tt_VirtualAllocEx(HANDLE p, void *a, SIZE_T s, DWORD t, DWORD pr)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1, 1)) return tt_VirtualAlloc(a, s, t, pr);
    return virtual_alloc_ex_slow_ms(p, a, s, t, pr);
}

/* VirtualFree/NtFreeVirtualMemory: VirtualAlloc memory only. MEM_RELEASE takes the allocation base
 * and size 0; MEM_DECOMMIT a range. Bug: MEM_RELEASE of any address inside a region (an image, a
 * file view, the middle of an allocation) unmapped the whole thing; Windows refuses (images and
 * views: STATUS_INVALID_PARAMETER, not the base: STATUS_FREE_VM_NOT_AT_BASE). */
/* TR: with tt_trace_gate set, a cold copy of its own; the copy that runs otherwise has nothing of the trace in it */
template <bool TR> static NTSTATUS virtual_free_as(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size, bool secured_too)
{
    vm_change changed_;   /* (when it returns) */
    constexpr DWORD MEM_COALESCE_PH = 0x1u, MEM_PRESERVE_PH = 0x2u;
    bool valid_type = (type == MEM_RELEASE) || (type == MEM_DECOMMIT) ||
                      (type == (MEM_RELEASE | MEM_PRESERVE_PH)) ||
                      (type == (MEM_RELEASE | MEM_COALESCE_PH));
    if (!valid_type) return (NTSTATUS)0xC00000F2;   /* STATUS_INVALID_PARAMETER_4 */
    if ((type & (MEM_PRESERVE_PH | MEM_COALESCE_PH)) && !size) return (NTSTATUS)0xC00000F1;   /* STATUS_INVALID_PARAMETER_3 */
    if (!addr) return (NTSTATUS)0xC00000A0;   /* STATUS_MEMORY_NOT_ALLOCATED -> ERROR_INVALID_ADDRESS */
    vm_away away;
    mem_lock_enter();
vfree_retry:
    uint8_t *a_pg = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
    region_node *n = region_find(a_pg);
    if (!n || (n->r.flags & 16)) { mem_lock_leave(); return free_refused((uintptr_t)addr, size, type, 0xC00000A0); }          /* STATUS_MEMORY_NOT_ALLOCATED */
    if (n->r.type == 0x1000000 /* MEM_IMAGE */ || n->r.type == 0x40000 /* MEM_MAPPED */) { mem_lock_leave(); return (NTSTATUS)0xC000000D; }
    if ((n->r.flags & REG_F_SECURED) && !secured_too) { mem_lock_leave(); return free_refused((uintptr_t)addr, size, type, 0xC0000045); }   /* (error 87 recorded, the status inferred) */
    void *awe_released_base = nullptr;
    size_t awe_released_size = 0;
    uint64_t awe_released_gen = 0;
    void *wb_base = NULL; SIZE_T wb_size = 0;
    bool did_change = true;
    uint8_t vf_tr_kind = 0;
    void *vf_tr_ab = nullptr, *vf_tr_rbase = nullptr;
    size_t vf_tr_total = 0, vf_tr_rsize = 0, vf_tr_req = 0;
    DWORD vf_tr_rtype = 0;
    if (type == (MEM_RELEASE | MEM_PRESERVE_PH)) {
        if ((uintptr_t)addr + size < (uintptr_t)addr || (uintptr_t)addr + size > ~(uintptr_t)0 - 0xFFFul) {
            mem_lock_leave(); return (NTSTATUS)0xC0000018;
        }
        SIZE_T sz = (((uintptr_t)addr + size + 0xFFFul) & ~0xFFFul) - (uintptr_t)a_pg;
        if (vm_busy_wait_locked((uintptr_t)a_pg, (uintptr_t)a_pg + sz)) goto vfree_retry;
        if (n->r.flags & 4) {
            /* Split a placeholder into 2 or 3 independent placeholders */
            uint8_t *ob = n->r.base, *oe = ob + n->r.size;
            if (a_pg + sz > oe) { mem_lock_leave(); return (NTSTATUS)0xC000000D; }   /* past its end: STATUS_INVALID_PARAMETER (Windows) */
            if (a_pg < ob || (a_pg == ob && sz == n->r.size)) {
                mem_lock_leave(); return (NTSTATUS)0xC0000018;   /* STATUS_CONFLICTING_ADDRESSES */
            }
            region_erase(n);
            if (a_pg > ob) region_insert((region){ ob, ob, (size_t)(a_pg - ob), 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
            region_insert((region){ a_pg, a_pg, sz, 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
            if (a_pg + sz < oe) region_insert((region){ a_pg + sz, a_pg + sz, (size_t)(oe - (a_pg + sz)), 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
            wb_base = a_pg; wb_size = sz;
        } else if (n->r.flags & 8) {
            /* Revert a placeholder-replaced private allocation back to a placeholder */
            uint8_t *ab = n->r.alloc_base;
            size_t total = 0;
            bool had_commit = false;
            uint16_t rflags = 0;
            for (region_node *k = region_find(ab); k && k->r.alloc_base == ab; k = region_next(k)) {
                if (k->r.state == MEM_COMMIT) had_commit = true;
                rflags |= k->r.flags;
                uint8_t *e = k->r.base + k->r.size;
                if ((size_t)(e - ab) > total) total = (size_t)(e - ab);
            }
            if (a_pg != ab || sz != total) { mem_lock_leave(); return (NTSTATUS)0xC0000018; }
            uint64_t ngen = rget(n->r.awe_gen);
            bool was_watched = huge_freed_claim_locked(ab, total);
            bool filled = false;
            if (was_watched) {
                bool pinned = vm_busy_add_locked((uintptr_t)ab, (uintptr_t)ab + total);
                if (pinned) { tt_nosuspend_enter(); mem_lock_leave(); }
                filled = huge_filled(ab, total);
                if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked((uintptr_t)ab, (uintptr_t)ab + total); }
                huge_freed_finish_locked(total, filled);
            }
            if (had_commit || (rflags & (REG_F_HUGE_HINT | REG_F_WRITE_WATCH | 2u))) {
                if (!map_afresh_locked(ab, total, away)) { mem_lock_leave(); return (NTSTATUS)0xC0000017; }
            }
            if (rflags & 2) { awe_released_base = ab; awe_released_size = total; awe_released_gen = ngen; }
            for (region_node *k = region_find(ab); k && k->r.alloc_base == ab; ) { region_node *nxt = region_next(k); region_erase(k); k = nxt; }
            region_insert((region){ ab, ab, total, 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
            if (rflags & REG_F_WRITE_WATCH) {
                extern void tt_write_watch_remove(void *base);
                bool pinned = vm_busy_add_locked((uintptr_t)ab, (uintptr_t)ab + total);
                if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
                tt_write_watch_remove(ab);
                if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked((uintptr_t)ab, (uintptr_t)ab + total); }
            }
            wb_base = ab; wb_size = total;
        } else {
            mem_lock_leave(); return (NTSTATUS)0xC0000018;   /* STATUS_CONFLICTING_ADDRESSES */
        }
    } else if (type == (MEM_RELEASE | MEM_COALESCE_PH)) {
        if ((uintptr_t)addr + size < (uintptr_t)addr || (uintptr_t)addr + size > ~(uintptr_t)0 - 0xFFFul) {
            mem_lock_leave(); return (NTSTATUS)0xC0000018;
        }
        SIZE_T sz = (((uintptr_t)addr + size + 0xFFFul) & ~0xFFFul) - (uintptr_t)a_pg;
        if (vm_busy_wait_locked((uintptr_t)a_pg, (uintptr_t)a_pg + sz)) goto vfree_retry;
        uint8_t *cur = a_pg, *end = a_pg + sz;
        size_t cnt = 0;
        int pool0 = vm_npool ? vm_pool_of((uintptr_t)a_pg & ~(uintptr_t)0xFFFFu, up64k((uintptr_t)a_pg + 0x1000u)) : -1;
        for (region_node *k = n; k && cur < end; k = region_next(k)) {
            if (k->r.base != cur || k->r.type != MEM_PRIVATE || !(k->r.flags & 4) || k->r.base + k->r.size > end) break;
            if (vm_npool && vm_pool_of((uintptr_t)k->r.base & ~(uintptr_t)0xFFFFu, up64k((uintptr_t)k->r.base + k->r.size)) != pool0) break;
            cur += k->r.size;
            cnt++;
        }
        if (cur != end || cnt < 2) { mem_lock_leave(); return (NTSTATUS)0xC0000018; }   /* STATUS_CONFLICTING_ADDRESSES */
        for (region_node *k = n; cnt > 0; cnt--) { region_node *nxt = region_next(k); region_erase(k); k = nxt; }
        region_insert((region){ a_pg, a_pg, sz, 0, MEM_PRIVATE, 1, MEM_RESERVE, 4 });
        wb_base = a_pg; wb_size = sz;
    } else if (type & MEM_RELEASE) {
        uint8_t *ab = n->r.alloc_base;
        region_node *first = (a_pg == ab && n->r.base == ab) ? n : region_find(ab);
        size_t total = 0;
        for (region_node *k = first; k && k->r.alloc_base == ab; k = region_next(k)) { uint8_t *e = k->r.base + k->r.size; if ((size_t)(e - ab) > total) total = e - ab; }
        if (vm_busy_wait_locked((uintptr_t)ab, (uintptr_t)ab + total)) goto vfree_retry;
        auto release_whole_locked = [&]() {
            bool had_commit = false;
            bool all_kprot_none = true;
            uint16_t rflags = 0;
            vm_away::span away_spans[16];
            int n_away = away.collect_committed(ab, ab + total, away_spans, 16);
            bool was_watched = huge_freed_claim_locked(ab, total);
            for (region_node *k = first; k && k->r.alloc_base == ab; ) {
                region_node *nxt = region_next(k);
                if (k->r.state == MEM_COMMIT) {
                    had_commit = true;
                    if (all_kprot_none && win_to_prot_pure(k->r.prot, false) != PROT_NONE &&
                        !ws_evict_covers_locked((uintptr_t)k->r.base, (uintptr_t)(k->r.base + k->r.size)))
                        all_kprot_none = false;
                }
                rflags |= k->r.flags;
                region_erase(k);
                k = nxt;
            }
            uintptr_t lo = (uintptr_t)ab, hi = lo + total;
            uintptr_t u_lo = lo & ~(uintptr_t)0xFFFFu, u_hi = up64k(hi);
            bool anon = (rflags & 2u) == 0;
            bool plain_reserved = !had_commit && !(rflags & (REG_F_HUGE_HINT | REG_F_WRITE_WATCH | 2u));
            if (vm_npool && !__builtin_expect(vm_test_remap_fail, 0) &&
                vm_pool_of(u_lo, u_hi) >= 0 && !region_overlaps_locked(u_lo, u_hi) &&
                !vm_busy_overlaps_locked(u_lo, u_hi)) {
                /* Pool VA [u_lo, u_hi): untouched MEM_RESERVE without huge-hint/write-watch/AWE needs zero syscalls.
                 * Otherwise drop mem_lock across PAGEMAP_SCAN/write-watch/vm_away/madvise-or-mmap(MAP_FIXED, PROT_NONE)
                 * while withholding [u_lo, u_hi) from vm_give under tt_nosuspend. */
                if (plain_reserved) {
                    vm_low_freed(lo, hi);
                    vm_give(u_lo, u_hi);
                    return;
                }
                bool use_madv = all_kprot_none && anon && n_away == 0 &&
                                !(rflags & (REG_F_HUGE_HINT | REG_F_WRITE_WATCH | 2u | 8u)) &&
                                !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED);
                bool pinned = vm_busy_add_locked(u_lo, u_hi);
                if (pinned) {
                    vm_unmap_gen++;
                    vm_changed();
                    tt_nosuspend_enter();
                    mem_lock_leave();
                }
                bool filled = was_watched ? huge_filled(ab, total) : false;
                if (rflags & REG_F_WRITE_WATCH) {
                    extern void tt_write_watch_remove(void *base);
                    tt_write_watch_remove(ab);
                }
                for (int i = 0; i < n_away; i++) away.take_mapped(away_spans[i].lo, away_spans[i].sz);
                bool ok = use_madv && madvise(ab, total, MADV_DONTNEED) == 0;
                if (!ok) {
                    if (anon && total >= VM_MADV_PRE_MIN && !n_away &&
                        !(rflags & (REG_F_WRITE_WATCH | 2u)) &&
                        !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED))
                        madvise(ab, total, MADV_DONTNEED);
                    ok = vm_remap_prot_none(ab, total) ||
                         (anon && tt_eos_pre_p3_mprotect(ab, total, PROT_NONE) == 0 && madvise(ab, total, MADV_DONTNEED) == 0);
                }
                if (!ok) tt_eos_pre_p3_mprotect(ab, total, PROT_NONE);
                if (pinned) {
                    mem_lock_enter();
                    tt_nosuspend_leave();
                }
                if (was_watched) huge_freed_finish_locked(total, filled);
                if (ok) {
                    vm_low_freed(lo, hi);
                    vm_give(u_lo, u_hi);
                } else {
                    region_insert((region){ ab, ab, total, 0, MEM_PRIVATE, 1, MEM_RESERVE, 16 });
                }
                if (pinned) vm_busy_remove_locked(u_lo, u_hi);
                return;
            }
            if (!vm_npool) {
                bool pinned = vm_busy_add_locked(lo, hi);
                if (pinned) {
                    vm_unmap_gen++;
                    vm_changed();
                    tt_nosuspend_enter();
                    mem_lock_leave();
                }
                bool filled = was_watched ? huge_filled(ab, total) : false;
                if (rflags & REG_F_WRITE_WATCH) {
                    extern void tt_write_watch_remove(void *base);
                    tt_write_watch_remove(ab);
                }
                for (int i = 0; i < n_away; i++) away.take_mapped(away_spans[i].lo, away_spans[i].sz);
                munmap(ab, total);
                if (pinned) {
                    mem_lock_enter();
                    tt_nosuspend_leave();
                    vm_busy_remove_locked(lo, hi);
                }
                if (was_watched) huge_freed_finish_locked(total, filled);
                vm_low_freed(lo, hi);
                return;
            }
            if (was_watched || (rflags & REG_F_WRITE_WATCH)) {
                bool pinned = vm_busy_add_locked(lo, hi);
                if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
                bool filled = was_watched ? huge_filled(ab, total) : false;
                if (rflags & REG_F_WRITE_WATCH) {
                    extern void tt_write_watch_remove(void *base);
                    tt_write_watch_remove(ab);
                }
                for (int i = 0; i < n_away; i++) away.take_mapped(away_spans[i].lo, away_spans[i].sz);
                n_away = 0;
                if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked(lo, hi); }
                if (was_watched) huge_freed_finish_locked(total, filled);
            }
            vm_release_subrange_locked(ab, total, anon, plain_reserved, &away, away_spans, n_away);
        };
        if (!size) {
            if (a_pg != ab) { mem_lock_leave(); return (NTSTATUS)0xC000009F; }             /* STATUS_FREE_VM_NOT_AT_BASE */
            if (n->r.flags & 2) { awe_released_base = ab; awe_released_size = total; awe_released_gen = rget(n->r.awe_gen); }
            if (TR) {
                vf_tr_kind = tt_debug > 1; vf_tr_ab = ab; vf_tr_total = total;
                vf_tr_rbase = n->r.base; vf_tr_rsize = n->r.size; vf_tr_rtype = n->r.type;
            }
            release_whole_locked();
            wb_base = ab; wb_size = total;
        } else {
            if ((uintptr_t)addr + size < (uintptr_t)addr || (uintptr_t)addr + size > ~(uintptr_t)0 - 0xFFFul) {
                mem_lock_leave(); return (NTSTATUS)0xC000001A;
            }
            SIZE_T sz = (((uintptr_t)addr + size + 0xFFFul) & ~0xFFFul) - (uintptr_t)a_pg;
            if (!range_in_allocation(n, a_pg, sz, false)) { mem_lock_leave(); return (NTSTATUS)0xC000001A; }   /* STATUS_UNABLE_TO_FREE_VM */
            if (a_pg == ab && sz == total) {
                if (n->r.flags & 2) { awe_released_base = ab; awe_released_size = total; awe_released_gen = rget(n->r.awe_gen); }
                release_whole_locked();
                wb_base = ab; wb_size = total;
            } else {
                /* Win11 NtFreeVirtualMemory(MEM_RELEASE, size != 0) splits a MEM_PRIVATE allocation (or placeholder)
                 * by releasing [a_pg, end) and re-anchoring any surviving tail regions at alloc_base = end.
                 * AWE (MEM_PHYSICAL, flags & 2) does not support partial release. */
                if (n->r.flags & 2) { mem_lock_leave(); return (NTSTATUS)0xC000001A; }
                bool is_ww = (n->r.flags & REG_F_WRITE_WATCH) != 0;
                uint8_t *end = a_pg + sz;
                huge_freed_locked(ab, total, false);
                vm_away::span away_spans[16];
                int n_away = away.collect_committed(a_pg, end, away_spans, 16);
                bool had_commit = false;
                uint16_t rflags = 0;
                for (region_node *k = first; k && k->r.alloc_base == ab; ) {
                    region_node *nxt = region_next(k);
                    uint8_t *kb = k->r.base, *ke = kb + k->r.size;
                    if (ke <= a_pg) { k = nxt; continue; }
                    if (kb >= end) { vm_mark_dirty(region_is_static(k->r.type, k->r.prot)); rput(k->r.alloc_base, end); k = nxt; continue; }
                    if (k->r.state == MEM_COMMIT) had_commit = true;
                    rflags |= k->r.flags;
                    region r = k->r;
                    region_erase(k);
                    if (kb < a_pg) region_insert((region){ kb, ab, (size_t)(a_pg - kb), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
                    if (ke > end) region_insert((region){ end, end, (size_t)(ke - end), r.prot, r.type, r.alloc_prot, r.state, r.flags, r.awe_gen });
                    k = nxt;
                }
                if (is_ww) {
                    extern void tt_write_watch_on_partial_release(void *alloc_base, void *rel_base, size_t rel_size);
                    bool pinned = vm_busy_add_locked((uintptr_t)ab, (uintptr_t)ab + total);
                    if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
                    tt_write_watch_on_partial_release(ab, a_pg, sz);
                    if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); vm_busy_remove_locked((uintptr_t)ab, (uintptr_t)ab + total); }
                }
                vm_release_subrange_locked(a_pg, sz, true, !had_commit && !(rflags & (REG_F_HUGE_HINT | REG_F_WRITE_WATCH | 2u)),
                                           &away, away_spans, n_away);
                wb_base = a_pg; wb_size = sz;
            }
        }
    } else {
        if (n->r.flags & 2) { mem_lock_leave(); return (NTSTATUS)0xC000000D; }
        if (n->r.flags & 4) { mem_lock_leave(); return (NTSTATUS)0xC00000A0; }   /* a placeholder: STATUS_MEMORY_NOT_ALLOCATED (Win11 26100) */
        SIZE_T req_size = size;
        uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
        if (!size) {   /* size 0: the whole allocation, and only from its base (Windows; bug: to the end of one region) */
            uint8_t *ab = n->r.alloc_base, *e = a;
            if (a != ab) { mem_lock_leave(); return (NTSTATUS)0xC000009F; }   /* STATUS_FREE_VM_NOT_AT_BASE */
            for (region_node *k = n; k && k->r.alloc_base == ab; k = region_next(k)) e = k->r.base + k->r.size;
            size = (size_t)(e - a);
        } else {
            if ((uintptr_t)addr + size < (uintptr_t)addr || (uintptr_t)addr + size > ~(uintptr_t)0 - 0xFFFul) { mem_lock_leave(); return (NTSTATUS)0xC000001A; }
            size = (((uintptr_t)addr + size + 0xFFF) & ~0xFFFul) - (uintptr_t)a;
        }
        if (vm_busy_wait_locked((uintptr_t)a, (uintptr_t)a + size)) goto vfree_retry;
        if (!range_in_allocation(n, a, size, false)) {
            bool hits_other = false;
            uint8_t *end = a + size;
            uint8_t *cur = n->r.base + n->r.size;
            for (region_node *k = region_next(n); k && k->r.base < end; k = region_next(k)) {
                if (k->r.base > cur) break;   /* unallocated hole -> STATUS_UNABLE_TO_FREE_VM */
                if (k->r.alloc_base != n->r.alloc_base) { hits_other = true; break; }
                cur = k->r.base + k->r.size;
            }
            mem_lock_leave();
            return hits_other ? (NTSTATUS)0xC000000D : (NTSTATUS)0xC000001A;
        }
        bool had_commit = false;
        bool all_kprot_none = true;
        uint16_t rflags = 0;
        uint8_t *end = a + size;
        for (region_node *k = n; k && k->r.base < end; k = region_next(k)) {
            rflags |= k->r.flags;
            if (k->r.state == MEM_COMMIT) {
                had_commit = true;
                if (all_kprot_none && win_to_prot_pure(k->r.prot, false) != PROT_NONE) {
                    uint8_t *lo = k->r.base > a ? k->r.base : a;
                    uint8_t *hi = k->r.base + k->r.size < end ? k->r.base + k->r.size : end;
                    if (!ws_evict_covers_locked((uintptr_t)lo, (uintptr_t)hi))
                        all_kprot_none = false;
                }
            }
        }
        if (had_commit) {
            bool is_ww = (rflags & REG_F_WRITE_WATCH) != 0;
            bool already_prot_none = all_kprot_none && !(rflags & (REG_F_HUGE_HINT | REG_F_WRITE_WATCH | 2u | 8u));
            if (!map_afresh_locked(a, size, away, is_ww, already_prot_none)) { mem_lock_leave(); return (NTSTATUS)0xC0000017; }   /* STATUS_NO_MEMORY */
            region_set(a, size, 0, MEM_RESERVE);   /* reserved pages have no protection */
        } else {
            did_change = false;
        }
        if (TR) {
            vf_tr_kind = tt_debug > 1 ? 2 : 0; vf_tr_ab = a; vf_tr_total = (size_t)size; vf_tr_req = (size_t)req_size;
        }
        wb_base = a; wb_size = size;
    }
    if (did_change) vm_unmap_gen++;
    mem_lock_leave(did_change);
    if (TR && vf_tr_kind && tt_trace_budget(&vfree_traces, "VirtualFree")) {
        if (vf_tr_kind == 1)
            TT_TRACE("VirtualFree(%p): release %p+%#zx (region %p+%#zx type %#x)\n", addr, vf_tr_ab, vf_tr_total, vf_tr_rbase, vf_tr_rsize, vf_tr_rtype);
        else
            TT_TRACE("VirtualFree(%p): decommit %p+%#zx (req %#zx)\n", addr, vf_tr_ab, vf_tr_total, vf_tr_req);
    }
    if (awe_released_base) {
        extern void tt_awe_on_virtual_free(void *base, size_t size, uint64_t gen);
        tt_awe_on_virtual_free(awe_released_base, awe_released_size, awe_released_gen);
    }
    if (out_base) *out_base = wb_base;
    if (out_size) *out_size = wb_size;
    return 0;
}
static __attribute__((noinline, cold)) NTSTATUS virtual_free_traced(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size, bool secured_too)
{
    return virtual_free_as<true>(addr, size, type, out_base, out_size, secured_too);
}
static inline NTSTATUS virtual_free(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size, bool secured_too, bool count_frame = false)
{
    NTSTATUS st = __builtin_expect(tt_debug > 1 && !vm_trace_in_cooldown_ms(&vfree_traces), 0)
                      ? virtual_free_traced(addr, size, type, out_base, out_size, secured_too)
                      : virtual_free_as<false>(addr, size, type, out_base, out_size, secured_too);
    if (__builtin_expect(count_frame && tt_frame_trace != 0 && !st, 0)) tt_frame_count(TT_CALL_FREE);
    return st;
}
NTSTATUS tt_virtual_free(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size)
{
    return virtual_free(addr, size, type, out_base, out_size, false, out_base != nullptr);
}
void tt_memory_free_secured(void *alloc_base) { virtual_free(alloc_base, 0, MEM_RELEASE, nullptr, nullptr, true); }   /* DeleteObject (gdi.cpp) */

/* Validate that [addr, addr + size) lies entirely within a live MEM_PHYSICAL AWE reservation. */
static bool vm_awe_validate_range_locked(const void *addr, size_t size, uint64_t *gen_out = nullptr)
{
    if (!addr || !size || ((uintptr_t)addr & 0xFFFul) || (size & 0xFFFul) || beyond_limit(addr, size))
        return false;
    region_node *n = region_find(addr);
    bool ok = n && n->r.type == MEM_PRIVATE && (n->r.flags & 2) &&
              range_in_allocation(n, (uint8_t *)addr, size, false);
    if (ok && gen_out) *gen_out = rget(n->r.awe_gen);
    return ok;
}
bool tt_vm_awe_validate_range(const void *addr, size_t size)
{
    mem_lock_enter();
    bool ok = vm_awe_validate_range_locked(addr, size);
    mem_lock_leave();
    return ok;
}
struct tt_awe_map_op {
    void *va;
    size_t size;
    int fd;        /* >= 0: MAP_SHARED PROT_READ|PROT_WRITE at off; < 0: PROT_NONE anonymous */
    uint64_t off;
    int prev_fd;
    uint64_t prev_off;
};
/* Validate AWE range(s) under mem_lock, drop mem_lock under vm_busy pins, and execute coalesced MAP_FIXED mmaps.
 * Returns 0 on success, -1 if validation fails, -2 if mmap fails (with rollback applied). */
int tt_vm_awe_remap_locked(const void *contig_base, size_t contig_size,
                           const tt_awe_map_op *ops, size_t count, bool skip_invalid,
                           uint64_t *gens_out)
{
    uint64_t valid_sbo = 0;
    uint64_t *valid_heap = nullptr;
    size_t valid_nwords = 1;
    uint64_t *valid_words = &valid_sbo;
    if (skip_invalid && count > 64) {
        valid_nwords = (count + 63u) / 64u;
        valid_heap = (uint64_t *)calloc(valid_nwords, sizeof(uint64_t));
        valid_words = valid_heap;
    }
    auto set_valid = [&](size_t idx) { valid_words[idx >> 6] |= (uint64_t)1u << (idx & 63u); };
    auto is_valid = [&](size_t idx) -> bool { return (valid_words[idx >> 6] & ((uint64_t)1u << (idx & 63u))) != 0; };
    mem_lock_enter();
awe_retry:
    vm_busy_range pins[VM_BUSY_MAX];
    int npins = 0;
    bool can_drop = !skip_invalid || valid_words != nullptr;
    if (skip_invalid && valid_words) memset(valid_words, 0, valid_nwords * sizeof(uint64_t));
    auto merge_closest_pin = [&]() -> bool {
        int best = -1;
        uintptr_t best_gap = ~(uintptr_t)0;
        for (int k = 0; k + 1 < npins; k++) {
            uintptr_t mlo = pins[k].lo, mhi = pins[k + 1].hi;
            uintptr_t gap = pins[k + 1].lo - pins[k].hi;
            if (gap < best_gap && !vm_range_on_cur_stack(mlo, mhi) && !vm_busy_overlaps_locked(mlo, mhi)) {
                best_gap = gap;
                best = k;
            }
        }
        if (best < 0) return false;
        pins[best].hi = pins[best + 1].hi;
        if (best + 2 < npins)
            memmove(&pins[best + 1], &pins[best + 2], (size_t)(npins - best - 2) * sizeof(pins[0]));
        npins--;
        return true;
    };
    auto add_pin = [&](uintptr_t lo, uintptr_t hi) {
        if (!can_drop) return;
        auto insert_sorted = [&]() -> bool {
            int pos = 0;
            while (pos < npins && pins[pos].hi < lo) pos++;
            if (pos < npins && pins[pos].lo <= hi) {
                if (lo < pins[pos].lo) pins[pos].lo = lo;
                if (hi > pins[pos].hi) pins[pos].hi = hi;
                int end = pos + 1;
                while (end < npins && pins[end].lo <= pins[pos].hi) {
                    if (pins[end].hi > pins[pos].hi) pins[pos].hi = pins[end].hi;
                    end++;
                }
                if (end > pos + 1) {
                    memmove(&pins[pos + 1], &pins[end], (size_t)(npins - end) * sizeof(pins[0]));
                    npins -= (end - pos - 1);
                }
                return true;
            }
            if (npins >= VM_BUSY_MAX) return false;
            if (pos < npins) memmove(&pins[pos + 1], &pins[pos], (size_t)(npins - pos) * sizeof(pins[0]));
            pins[pos] = { lo, hi };
            npins++;
            return true;
        };
        if (insert_sorted()) return;
        if (!merge_closest_pin() || !insert_sorted()) can_drop = false;
    };
    if (contig_base) {
        uint64_t cg = 0;
        if (!vm_awe_validate_range_locked(contig_base, contig_size, &cg)) {
            mem_lock_leave();
            free(valid_heap);
            return -1;
        }
        if (vm_busy_wait_locked((uintptr_t)contig_base, (uintptr_t)contig_base + contig_size)) goto awe_retry;
        if (gens_out) for (size_t i = 0; i < count; i++) gens_out[i] = cg;
        add_pin((uintptr_t)contig_base, (uintptr_t)contig_base + contig_size);
    } else if (!skip_invalid) {
        region_node *last_rn = nullptr;
        uint64_t last_gen = 0;
        for (size_t i = 0; i < count; i++) {
            uintptr_t vlo = (uintptr_t)ops[i].va, vhi = vlo + ops[i].size;
            if (last_rn && vlo >= (uintptr_t)last_rn->r.base && vhi > vlo &&
                vhi <= (uintptr_t)(last_rn->r.base + last_rn->r.size)) {
                if (vm_busy_wait_locked(vlo, vhi)) goto awe_retry;
                if (gens_out) gens_out[i] = last_gen;
                continue;
            }
            uint64_t g = 0;
            if (!vm_awe_validate_range_locked(ops[i].va, ops[i].size, &g)) {
                mem_lock_leave();
                free(valid_heap);
                return -1;
            }
            if (vm_busy_wait_locked(vlo, vhi)) goto awe_retry;
            if (gens_out) gens_out[i] = g;
            region_node *rn = region_find(ops[i].va);
            if (rn) {
                last_rn = rn;
                last_gen = g;
                add_pin((uintptr_t)rn->r.alloc_base, (uintptr_t)(rn->r.base + rn->r.size));
            } else {
                can_drop = false;
            }
        }
    } else {
        region_node *last_rn = nullptr;
        for (size_t i = 0; i < count; i++) {
            uintptr_t vlo = (uintptr_t)ops[i].va, vhi = vlo + ops[i].size;
            if (last_rn && vlo >= (uintptr_t)last_rn->r.base && vhi > vlo &&
                vhi <= (uintptr_t)(last_rn->r.base + last_rn->r.size)) {
                if (vm_busy_wait_locked(vlo, vhi)) goto awe_retry;
                if (valid_words) set_valid(i);
                continue;
            }
            if (!vm_awe_validate_range_locked(ops[i].va, ops[i].size)) continue;
            if (vm_busy_wait_locked(vlo, vhi)) goto awe_retry;
            if (valid_words) set_valid(i);
            region_node *rn = region_find(ops[i].va);
            if (rn) {
                last_rn = rn;
                add_pin((uintptr_t)rn->r.alloc_base, (uintptr_t)(rn->r.base + rn->r.size));
            } else {
                can_drop = false;
            }
        }
    }
    int avail = VM_BUSY_MAX - nvm_busy;
    while (can_drop && npins > avail && npins > 1) {
        if (!merge_closest_pin()) { can_drop = false; break; }
    }
    int pinned_cnt = 0;
    if (can_drop && npins > 0 && npins <= avail) {
        for (int p = 0; p < npins; p++) {
            if (!vm_busy_add_locked(pins[p].lo, pins[p].hi)) { can_drop = false; break; }
            pinned_cnt++;
        }
        if (!can_drop) {
            for (int p = pinned_cnt - 1; p >= 0; p--) vm_busy_remove_locked(pins[p].lo, pins[p].hi);
            pinned_cnt = 0;
        }
    }
    if (pinned_cnt > 0) {
        tt_nosuspend_enter();
        mem_lock_leave();
    }
    auto do_map = [&](void *va, size_t sz, int fd, uint64_t off) -> void * {
        void *r = (fd >= 0)
            ? mmap(va, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, (off_t)off)
            : mmap(va, sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
#ifdef __x86_64__
        if (r == MAP_FAILED && errno == ENOMEM && pinned_cnt > 0 && tt_vm_away_drain_sync()) {
            r = (fd >= 0)
                ? mmap(va, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, (off_t)off)
                : mmap(va, sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
        }
#endif
        return r;
    };
    int ret = 0;
    for (size_t i = 0; i < count; ) {
        if (skip_invalid) {
            if (pinned_cnt > 0) { if (!is_valid(i)) { i++; continue; } }
            else if (!vm_awe_validate_range_locked(ops[i].va, ops[i].size)) { i++; continue; }
        }
        uint8_t *run_va = (uint8_t *)ops[i].va;
        size_t run_sz = ops[i].size;
        int run_fd = ops[i].fd;
        uint64_t run_off = ops[i].off;
        size_t next = i + 1;
        while (next < count) {
            if (skip_invalid) {
                if (pinned_cnt > 0) { if (!is_valid(next)) break; }
                else if (!vm_awe_validate_range_locked(ops[next].va, ops[next].size)) break;
            }
            if ((uint8_t *)ops[next].va != run_va + run_sz) break;
            if (run_fd < 0) {
                if (ops[next].fd >= 0) break;
            } else {
                if (ops[next].fd != run_fd || ops[next].off != run_off + run_sz) break;
            }
            run_sz += ops[next].size;
            next++;
        }
        if (do_map(run_va, run_sz, run_fd, run_off) == MAP_FAILED) {
            if (!skip_invalid) {
                for (size_t j = 0; j < next; ) {
                    uint8_t *rb_va = (uint8_t *)ops[j].va;
                    size_t rb_sz = ops[j].size;
                    int rb_fd = ops[j].prev_fd;
                    uint64_t rb_off = ops[j].prev_off;
                    size_t rnext = j + 1;
                    while (rnext < next && (uint8_t *)ops[rnext].va == rb_va + rb_sz &&
                           ((rb_fd < 0 && ops[rnext].prev_fd < 0) ||
                            (rb_fd >= 0 && ops[rnext].prev_fd == rb_fd && ops[rnext].prev_off == rb_off + rb_sz))) {
                        rb_sz += ops[rnext].size;
                        rnext++;
                    }
                    (void)do_map(rb_va, rb_sz, rb_fd, rb_off);
                    j = rnext;
                }
            }
            ret = -2;
            break;
        }
        i = next;
    }
    if (pinned_cnt > 0) {
        mem_lock_enter();
        tt_nosuspend_leave();
        for (int p = pinned_cnt - 1; p >= 0; p--) vm_busy_remove_locked(pins[p].lo, pins[p].hi);
    }
    mem_lock_leave();
    free(valid_heap);
    return ret;
}
static __attribute__((noinline, cold)) void trace_vfree_fail(void *addr, SIZE_T size, DWORD type, NTSTATUS st, DWORD err, const void *ra)
{
    static unsigned n[64];
    if (tt_code_is_titania(ra) || !tt_trace_budget(&n[(unsigned)st % 64], "VirtualFree failures")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(ra, c, sizeof c);
    TT_TRACE("VirtualFree(%p, %#zx, %#x) failed: status=%#x err=%u from %s\n", addr, (size_t)size, (unsigned)type, (unsigned)st, (unsigned)err, c);
}
static WINAPI __attribute__((noinline)) BOOL virtual_free_slow_ms(void *addr, SIZE_T size, DWORD type, const void *ra)
{
    if (type == MEM_RELEASE && size) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
    NTSTATUS st = virtual_free(addr, size, type, nullptr, nullptr, false, true);
    if (!st) return TRUE;
    DWORD err = (st == (NTSTATUS)0xC0000045 || st == (NTSTATUS)0xC000000D || st == (NTSTATUS)0xC00000F1 || st == (NTSTATUS)0xC00000F2) ? ERROR_INVALID_PARAMETER :
                st == (NTSTATUS)0xC0000017 ? ERROR_NOT_ENOUGH_MEMORY : 487 /* ERROR_INVALID_ADDRESS */;
    if (__builtin_expect(tt_debug >= 2, 0))
        trace_vfree_fail(addr, size, type, st, err, ra);
    if (tt_thread_has_teb()) {
        TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = st;
        tt_set_last_error(err);
    }
    return FALSE;
}
/* Pure ms_abi fast path for single-region <=64 KiB private MEM_DECOMMIT and pool MEM_RELEASE:
 * drops mem_lock under vm_busy when contended, with zero SysV calls and zero XMM6-15 spills. */
WINAPI TT_NOSP BOOL tt_virtual_free_fast_ms(void *addr, SIZE_T size, DWORD type, void **out_base, SIZE_T *out_size)
{
    const uintptr_t raw = (uintptr_t)addr;
    uint8_t *a = (uint8_t *)(raw & ~(uintptr_t)0xFFFul);
    constexpr uint16_t SLOW_FLAGS = 1u | 2u | 4u | 8u | 16u | REG_F_SECURED | REG_F_RVIEW |
                                    REG_F_WRITE_WATCH | REG_F_HUGE_HINT | REG_F_COW_OPEN;
    if (type == MEM_DECOMMIT) {
        size_t len = 0;
        if (size != 0) {
            const uintptr_t end_raw = raw + size;
            if (__builtin_expect(end_raw < raw || end_raw > ~(uintptr_t)0 - 0xFFFul, 0)) return FALSE;
            len = ((end_raw + 0xFFFul) & ~(uintptr_t)0xFFFul) - (uintptr_t)a;
            if (__builtin_expect(!len || len > VM_OFFLOCK_MIN, 0)) return FALSE;
        }
        mem_lock_enter();
        if (__builtin_expect(region_free_count >= REGION_FAULT_SLACK + 4, 1)) {
            region_node *n = region_find(a);
            if (__builtin_expect(n && n->r.type == MEM_PRIVATE && !(n->r.flags & SLOW_FLAGS), 1)) {
                if (size == 0) {
                    if (a == n->r.alloc_base && n->r.base == a && n->r.size <= VM_OFFLOCK_MIN) {
                        region_node *nxt = region_next(n);
                        if (!nxt || nxt->r.alloc_base != a) len = n->r.size;
                    }
                }
                if (__builtin_expect(len != 0 && n->r.base + n->r.size >= a + len &&
                                     !vm_busy_overlaps_locked((uintptr_t)a, (uintptr_t)a + len) &&
                                     !ws_evict_overlaps_locked_ms((uintptr_t)a, (uintptr_t)a + len), 1)) {
                    if (n->r.state == MEM_RESERVE) {
                        mem_lock_leave(false);
                        if (out_base) *out_base = a;
                        if (out_size) *out_size = len;
                        if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_FREE);
                        return TRUE;
                    }
                    const bool use_madv = (win_to_prot_pure(n->r.prot, false) == PROT_NONE) &&
                                          !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED);
                    const bool pinned = vm_should_offlock_locked(len) && vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + len);
                    uint64_t g0 = 0;
                    if (pinned) {
                        g0 = vm_region_gen;
                        tt_nosuspend_enter();
                        mem_lock_leave(false);
                    }
                    bool ok = (use_madv && vm_madvise_dontneed_raw(a, len) == 0) ||
                              vm_mmap_anon_fixed_none_raw(a, len);
                    if (pinned) {
                        mem_lock_enter();
                        mem_nosuspend_leave_ms();
                    }
                    if (__builtin_expect(ok, 1)) {
                        if (pinned && __builtin_expect(vm_region_gen != g0, 0)) n = region_find(a);
                        if (__builtin_expect(n && n->r.base + n->r.size >= a + len, 1)) {
                            if (pinned && (n->r.base != a || n->r.size != len) &&
                                __builtin_expect(region_free_count < REGION_FAULT_SLACK + 2, 0))
                                region_ensure_slack_ms();
                            region_set_single_locked(n, a, len, 0, MEM_RESERVE);
                            vm_unmap_gen++;
                            if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
                            mem_lock_leave(true);
                            if (out_base) *out_base = a;
                            if (out_size) *out_size = len;
                            if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_FREE);
                            return TRUE;
                        }
                    }
                    if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
                }
            }
        }
        mem_lock_leave(false);
        return FALSE;
    }
#ifdef __x86_64__
    if (type == MEM_RELEASE && size == 0 && vm_npool && !__builtin_expect(vm_test_remap_fail, 0)) {
        mem_lock_enter();
        if (__builtin_expect(vm_free_slab_head != NULL &&
                             region_free_count >= REGION_FAULT_SLACK + 2, 1)) {
            region_node *n = region_find(a);
            if (__builtin_expect(n && n->r.type == MEM_PRIVATE && !(n->r.flags & SLOW_FLAGS) &&
                                 n->r.base == a && n->r.alloc_base == a && n->r.size <= VM_OFFLOCK_MIN, 1)) {
                const size_t total = n->r.size;
                const uintptr_t lo = (uintptr_t)a, hi = lo + total;
                const uintptr_t u_lo = lo & ~(uintptr_t)0xFFFFu, u_hi = up64k(hi);
                region_node *prv = region_prev(n);
                region_node *nxt = region_next(n);
                if ((!prv || (uintptr_t)(prv->r.base + prv->r.size) <= u_lo) &&
                    (!nxt || (nxt->r.alloc_base != a && (uintptr_t)nxt->r.base >= u_hi)) &&
                    vm_pool_of(u_lo, u_hi) >= 0 && !vm_busy_overlaps_locked(u_lo, u_hi) &&
                    !ws_evict_overlaps_locked_ms(u_lo, u_hi)) {
                    if (n->r.state != MEM_COMMIT) {
                        region_erase(n, true);   /* !ws_evict_overlaps_locked_ms(u_lo, u_hi) verified above */
                        vm_give(u_lo, u_hi);
                        vm_unmap_gen++;
                        mem_lock_leave(true);
                        if (out_base) *out_base = a;
                        if (out_size) *out_size = total;
                        if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_FREE);
                        return TRUE;
                    }
                    const bool use_madv = (win_to_prot_pure(n->r.prot, false) == PROT_NONE) &&
                                          !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED);
                    const bool pinned = vm_should_offlock_locked(total) && vm_busy_add_locked(u_lo, u_hi);
                    region_erase(n, true);   /* !ws_evict_overlaps_locked_ms(u_lo, u_hi) verified above */
                    vm_unmap_gen++;
                    if (pinned) {
                        tt_nosuspend_enter();
                        mem_lock_leave(true);
                    }
                    bool ok = (use_madv && vm_madvise_dontneed_raw(a, total) == 0) ||
                              vm_mmap_anon_fixed_none_raw(a, total) ||
                              (vm_mprotect_raw(a, total, PROT_NONE) == 0 && vm_madvise_dontneed_raw(a, total) == 0);
                    if (__builtin_expect(!ok, 0)) (void)vm_mprotect_raw(a, total, PROT_NONE);
                    if (pinned) {
                        mem_lock_enter();
                        mem_nosuspend_leave_ms();
                    }
                    if (__builtin_expect(ok, 1)) {
                        vm_give(u_lo, u_hi);
                    } else {
                        region_insert((region){ a, a, total, 0, MEM_PRIVATE, 1, MEM_RESERVE, 16 });
                    }
                    if (pinned) vm_busy_remove_locked(u_lo, u_hi);
                    mem_lock_leave(!pinned || !ok);
                    if (out_base) *out_base = a;
                    if (out_size) *out_size = total;
                    if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_FREE);
                    return TRUE;
                }
            }
        }
        mem_lock_leave(false);
    }
#endif
    return FALSE;
}
WINAPI TT_NOSP __attribute__((noipa)) BOOL tt_k32::tt_VirtualFree(void *addr, SIZE_T size, DWORD type)
{
    if (__builtin_expect(addr != NULL &&
                         (tt_debug <= 1 || vm_trace_in_cooldown_ms(&vfree_traces)) &&
                         (type == MEM_DECOMMIT || (type == MEM_RELEASE && size == 0)), 1)) {
        if (__builtin_expect(tt_virtual_free_fast_ms(addr, size, type, nullptr, nullptr), 1)) return TRUE;
    }
    return virtual_free_slow_ms(addr, size, type, __builtin_return_address(0));
}
static WINAPI __attribute__((noinline, cold)) BOOL virtual_free_ex_slow_ms(HANDLE p, void *a, SIZE_T s, DWORD t)
{
    if (t == MEM_RELEASE && s) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return FALSE; }
    pid_t pid;
    if (NTSTATUS st = tt_vm_target_nt(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) { tt_set_last_nt_error(st); return FALSE; }
    if (!pid) return tt_VirtualFree(a, s, t);
    if (DWORD e = tt_hbroker_vm(pid, TT_VM_FREE, (uintptr_t)a, s, t, 0, 0, NULL, NULL)) { tt_set_last_nt_error(tt_vm_status(e, TT_VM_FREE)); return FALSE; }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_VirtualFreeEx(HANDLE p, void *a, SIZE_T s, DWORD t)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1, 1)) return tt_VirtualFree(a, s, t);
    return virtual_free_ex_slow_ms(p, a, s, t);
}

/* One host mapping (VMA) asked from the kernel: PROCMAP_QUERY (Linux 6.11) on a descriptor of /proc/self/maps kept
 * open, one ioctl of about a microsecond whatever the number of mappings. Bug: VirtualQuery of every address the
 * runtime did not allocate (thread stacks, the Windows heap, host libraries) read and parsed all of /proc/self/maps,
 * which the pools' allocations split into thousands of lines: some milliseconds per call. A collector that walks the
 * address space for its roots (Unity's il2cpp, Boehm) opened the file 35000 times per run, and a BattleBit
 * "allocation" took 12-14 s instead of 4-7 under Proton. The kernel's list is read live, so mappings the host makes
 * and removes behind the runtime's back (glibc's malloc, drivers, thread stacks) are always current. */
namespace {
struct procmap_query_ {   /* struct procmap_query, <linux/fs.h> */
    uint64_t size, query_flags, query_addr, vma_start, vma_end, vma_flags, vma_page_size, vma_offset, inode;
    uint32_t dev_major, dev_minor, vma_name_size, build_id_size;
    uint64_t vma_name_addr, build_id_addr;
};
static_assert(sizeof(procmap_query_) == 104, "procmap_query");
struct page_region_ { uint64_t start, end, categories; };
struct pm_scan_arg_ {
    uint64_t size, flags, start, end, walk_end, vec, vec_len, max_pages;
    uint64_t category_inverted, category_mask, category_anyof_mask, return_mask;
};
static_assert(sizeof(pm_scan_arg_) == 96 && sizeof(page_region_) == 24, "PAGEMAP_SCAN");
}
#define TT_PROCMAP_QUERY _IOWR('f', 17, procmap_query_)
#define TT_PAGEMAP_SCAN  _IOWR('f', 16, pm_scan_arg_)
static int maps_fd = -1;      /* atomic: -1 not open yet, -2 no PROCMAP_QUERY (older kernel, or a sandbox that denies it): the callers parse the file */
static int pagemap_guard_ok;  /* atomic: 0 unknown, 1 PAGE_IS_GUARD supported (Linux >= 6.13), -1 unsupported */
static void maps_fd_child(void)
{
    int fd = __atomic_exchange_n(&maps_fd, -1, __ATOMIC_RELAXED); if (fd >= 0) close(fd);
    fd = __atomic_exchange_n(&pagemap_fd, -1, __ATOMIC_RELAXED); if (fd >= 0) close(fd);
}   /* a fork's child: the descriptors are the parent's */
static pthread_once_t maps_atfork_once = PTHREAD_ONCE_INIT;
static void maps_atfork(void) { pthread_atfork(NULL, NULL, maps_fd_child); }
static int pagemap_open(void)
{
    int fd = __atomic_load_n(&pagemap_fd, __ATOMIC_ACQUIRE);
    if (fd >= 0 || fd == -2) return fd;
    pthread_once(&maps_atfork_once, maps_atfork);
    int nfd = tt_open_eintr("/proc/self/pagemap", O_RDONLY | O_CLOEXEC), expected = -1;
    if (nfd < 0) { __atomic_store_n(&pagemap_fd, -2, __ATOMIC_RELEASE); return -2; }
    pm_scan_arg_ parg = {};
    parg.size = sizeof parg;
    int pr;
    do { pr = ioctl(nfd, TT_PAGEMAP_SCAN, &parg); } while (pr < 0 && errno == EINTR);
    if (pr < 0) {
        int pe = errno;
        close(nfd);
        if (pe == ENOTTY || pe == EINVAL || pe == EOPNOTSUPP || pe == EPERM || pe == EACCES || pe == ENOSYS)
            __atomic_store_n(&pagemap_fd, -2, __ATOMIC_RELEASE);
        return -1;
    }
    int hi = fcntl(nfd, F_DUPFD_CLOEXEC, 256);
    if (hi >= 0) { close(nfd); nfd = hi; }
    if (__atomic_compare_exchange_n(&pagemap_fd, &expected, nfd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return nfd;
    close(nfd);
    return expected;
}
/* Which file systems hold files, by device: 1 << 63 | is-a-file << 62 | dev. A private mapping of a file (with an
 * inode) is a file as /proc/self/maps names it, unless it is a memfd ("/memfd:...", the internal shmem mount) or lies
 * under /dev/ (devtmpfs, the tmpfs on /dev/shm), and not an anonymous inode ("anon_inode:..."). That is the same for
 * every file of one file system, so the name is asked once per device, not per query. Bug: the name was asked on every
 * query, and a path longer than the buffer failed the ioctl with ENAMETOOLONG (the uapi comment says E2BIG): every
 * query of such a mapping (a deep Steam library path) parsed all of /proc/self/maps */
static uint64_t maps_devs[32];
/* 0: /dev/ or anon_inode/SYSV; 1: regular file; 2: /memfd: */
static int maps_dev_kind(int fd, uintptr_t lo, uint64_t ino, uint64_t dev)
{
    for (int i = 0; i < 32; i++) {
        uint64_t e = __atomic_load_n(&maps_devs[i], __ATOMIC_ACQUIRE);
        if (!e) break;
        if ((e & ~(3ull << 62)) == dev) return (int)(e >> 62 & 1);
    }
    char name[288];   /* memfd names are at most 249 bytes: "/memfd:" + 249 + " (deleted)" fits */
    procmap_query_ q; memset(&q, 0, sizeof q);
    q.size = sizeof q; q.query_addr = lo; q.vma_name_size = sizeof name; q.vma_name_addr = (uint64_t)(uintptr_t)name;
    int kind;
    bool cache = true;
    int rc;
    do { rc = ioctl(fd, TT_PROCMAP_QUERY, &q); } while (rc < 0 && errno == EINTR);
    if (rc == 0) {
        if (q.inode != ino || ((uint64_t)q.dev_major << 32 | q.dev_minor) != dev) return 1;   /* remapped meanwhile: decide next time */
        if (q.vma_name_size >= 7 && !strncmp(name, "/memfd:", 7)) { kind = 2; cache = false; }
        else if (q.vma_name_size >= 9 && !strncmp(name, "/dev/zero", 9)) { kind = 0; cache = false; }
        else if (q.vma_name_size >= 5 && !strncmp(name, "/dev/", 5)) kind = 0;
        else if (q.vma_name_size >= 5 && !strncmp(name, "/SYSV", 5)) { kind = 0; cache = false; }
        else if (q.vma_name_size && name[0] == '/') kind = 1;
        else { kind = 0; cache = false; }
    } else if (errno == ENAMETOOLONG || errno == E2BIG) kind = 1;   /* a long path: no memfd or /dev/ name */
    else return 1;
    if (cache && (dev >> 62) == 0) {
        uint64_t e = 1ull << 63 | (uint64_t)(kind == 1) << 62 | dev;
        for (int i = 0; i < 32; i++) {
            uint64_t expected = 0;
            if (__atomic_compare_exchange_n(&maps_devs[i], &expected, e, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || expected == e) break;
        }
    }
    return kind;
}
static int get_maps_fd(void)
{
    int fd = __atomic_load_n(&maps_fd, __ATOMIC_ACQUIRE);
    if (fd == -2) return -1;
    if (fd < 0) {
        tt::KeepErrno keep_errno;
        const char *tm = getenv("TITANIA_VM_TEST");   /* =mapsparse (tests): the parse of older kernels */
        if (tm && !strcmp(tm, "mapsparse")) { __atomic_store_n(&maps_fd, -2, __ATOMIC_RELEASE); return -1; }
        pthread_once(&maps_atfork_once, maps_atfork);   /* before the descriptor exists: a fork in between gets the handler */
        int nfd, expected = -1;
        do { nfd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (nfd < 0 && errno == EINTR);
        if (nfd < 0) return -1;
        /* away from the low numbers: a program started with stdin closed would get it as fd 0, and its dup2(x, 0) or
         * _close(0) would swap it for another file */
        int hi = fcntl(nfd, F_DUPFD_CLOEXEC, 256);
        if (hi >= 0) { close(nfd); nfd = hi; }
        if (__atomic_compare_exchange_n(&maps_fd, &expected, nfd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) fd = nfd;
        else { close(nfd); fd = expected; if (fd == -2) return -1; }
    }
    return fd;
}
/* O(log V) PROCMAP_QUERY lookup of the VMA covering addr, returning its name (if any) and inode.
 * 1: covering VMA found (out NUL-terminated, "" if anonymous); 0: none (ENOENT); -1: unavailable/fallback. */
int tt_procmap_query_path(uintptr_t addr, char *out, size_t out_sz, uint64_t *ino_out)
{
    tt::KeepErrno keep_errno;
    if (out && out_sz) out[0] = 0;
    if (ino_out) *ino_out = 0;
    int fd = get_maps_fd();
    if (fd < 0) return -1;
    procmap_query_ q; memset(&q, 0, sizeof q);
    q.size = sizeof q; q.query_addr = addr;
    if (out && out_sz > 1) {
        q.vma_name_addr = (uint64_t)(uintptr_t)out;
        q.vma_name_size = (uint32_t)(out_sz > UINT32_MAX ? UINT32_MAX : out_sz);
    }
    int rc;
    do { rc = ioctl(fd, TT_PROCMAP_QUERY, &q); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int e = errno;
        if (e == ENOENT) return 0;
        if (e == ENOTTY || e == EINVAL || e == EOPNOTSUPP || e == EPERM || e == EACCES || e == ENOSYS) {
            if (__atomic_exchange_n(&maps_fd, -2, __ATOMIC_ACQ_REL) != -2)
                tt_log("vm: PROCMAP_QUERY failed (%s): host memory queries parse /proc/self/maps (slow with many mappings)\n", strerror(e));
        }
        return -1;
    }
    if (addr < q.vma_start || addr >= q.vma_end) return 0;
    if (out && out_sz) {
        if (q.vma_name_size == 0) out[0] = 0;
        else out[q.vma_name_size < out_sz ? q.vma_name_size : out_sz - 1] = 0;
    }
    if (ino_out) *ino_out = q.inode;
    return 1;
}
static uintptr_t host_init_sp;
__attribute__((constructor)) static void host_init_sp_capture(void)
{
    volatile int x = 0;
    host_init_sp = (uintptr_t)&x;
}
/* the mapping that holds a, or (next) the first one above it. 1: found, 0: none, -1: the kernel cannot tell (parse
 * the file instead) */
int tt_host_vma(uintptr_t a, bool next, tt_host_vma_info *v)
{
    tt::KeepErrno keep_errno;
    int fd = get_maps_fd();
    if (fd < 0) return -1;
    procmap_query_ q; memset(&q, 0, sizeof q);
    q.size = sizeof q; q.query_flags = next ? 0x10 /* PROCMAP_QUERY_COVERING_OR_NEXT_VMA */ : 0; q.query_addr = a;
    int rc;
    do { rc = ioctl(fd, TT_PROCMAP_QUERY, &q); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int e = errno;
        if (e == ENOENT) return 0;
        /* a kernel without the ioctl, or a sandbox (seccomp) that denies it: parse from now on. The descriptor stays
         * open (another thread may be using it; closed, its number could name another file by the time that thread's
         * ioctl runs). Other errors (EINTR, ...): the parse for this call only */
        if (e == ENOTTY || e == EINVAL || e == EOPNOTSUPP || e == EPERM || e == EACCES || e == ENOSYS) {
            if (__atomic_exchange_n(&maps_fd, -2, __ATOMIC_ACQ_REL) != -2)
                tt_log("vm: PROCMAP_QUERY failed (%s): host memory queries parse /proc/self/maps (slow with many mappings)\n", strerror(e));
        }
        return -1;
    }
    v->lo = (uintptr_t)q.vma_start; v->hi = q.vma_end > (uint64_t)~(uintptr_t)0 ? ~(uintptr_t)0xFFF : (uintptr_t)q.vma_end;
    v->prot = (q.vma_flags & 1 ? PROT_READ : 0) | (q.vma_flags & 2 ? PROT_WRITE : 0) | (q.vma_flags & 4 ? PROT_EXEC : 0);
    v->shared = q.vma_flags & 8; v->ino = q.inode; v->dev = (uint64_t)q.dev_major << 32 | q.dev_minor;
    int dk = q.inode ? maps_dev_kind(fd, v->lo, v->ino, v->dev) : 0;
    v->file = q.inode && !v->shared && dk == 1;
    v->memfd = q.inode && dk == 2;
    v->vdso = false;
    /* [vvar] / [vvar_vclock] / [vdso] / [heap] / [stack]: Linux kernel vDSO, host brk heap, and initial Linux
     * [stack] (Titania's Windows main thread runs on a separate pthread) do not exist in Windows user VA;
     * hide them as MEM_FREE in query_maps while keeping tt_host_vma_range collision avoidance intact. */
    bool want_name = !v->ino && !v->dev && !v->shared &&
                     (v->prot == PROT_READ || v->prot == (PROT_READ | PROT_EXEC));
    if (!want_name && !v->ino && !v->dev && !v->shared && v->prot == (PROT_READ | PROT_WRITE)) {
        if (host_init_sp && v->lo <= host_init_sp && host_init_sp < v->hi) {
            want_name = true;
        } else {
            extern char _end[];
            void *brk_end = sbrk(0);
            uintptr_t brk_hi = (uintptr_t)brk_end;
            if (brk_end != (void *)-1 && v->lo < brk_hi &&
                (brk_hi > (uintptr_t)_end ? v->hi > (uintptr_t)_end : v->hi >= brk_hi))
                want_name = true;
        }
    }
    if (want_name) {
        char name[32];
        procmap_query_ nq = {}; nq.size = sizeof nq; nq.query_addr = v->lo;
        nq.vma_name_size = sizeof name; nq.vma_name_addr = (uint64_t)(uintptr_t)name;
        int nrc;
        do { nrc = ioctl(fd, TT_PROCMAP_QUERY, &nq); } while (nrc < 0 && errno == EINTR);
        if (nrc == 0 && nq.vma_name_size >= 5) {
            name[sizeof name - 1] = 0;
            if (!strncmp(name, "[vvar", 5) || !strcmp(name, "[vdso]") || !strcmp(name, "[heap]") || !strcmp(name, "[stack]")) {
                v->vdso = true;
                if (!strncmp(name, "[vvar", 5)) v->prot = 0;
            }
        }
    }
    return 1;
}
/* Single-ioctl VMA bounds lookup without device-name, sbrk, or [vvar]/[stack] secondary queries. */
static int host_vma_range_fast(uintptr_t a, uintptr_t *lo, uintptr_t *hi)
{
    tt::KeepErrno keep_errno;
    int fd = get_maps_fd();
    if (fd < 0) return -1;
    procmap_query_ q; memset(&q, 0, sizeof q);
    q.size = sizeof q; q.query_flags = 0x10 /* PROCMAP_QUERY_COVERING_OR_NEXT_VMA */; q.query_addr = a;
    int rc;
    do { rc = ioctl(fd, TT_PROCMAP_QUERY, &q); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        int e = errno;
        if (e == ENOENT) return 0;
        if (e == ENOTTY || e == EINVAL || e == EOPNOTSUPP || e == EPERM || e == EACCES || e == ENOSYS) {
            if (__atomic_exchange_n(&maps_fd, -2, __ATOMIC_ACQ_REL) != -2)
                tt_log("vm: PROCMAP_QUERY failed (%s): host memory queries parse /proc/self/maps (slow with many mappings)\n", strerror(e));
        }
        return -1;
    }
    *lo = (uintptr_t)q.vma_start;
    *hi = q.vma_end > (uint64_t)~(uintptr_t)0 ? ~(uintptr_t)0xFFF : (uintptr_t)q.vma_end;
    return 1;
}
/* the mapping that holds a or the first one above it, [lo, hi) (find_gap, ntdll_vm.cpp): 1, 0 none, -1 parse the file */
int tt_host_vma_range(uintptr_t a, uintptr_t *lo, uintptr_t *hi)
{
    return host_vma_range_fast(a, lo, hi);
}
static DWORD prot_to_win(int p) { return (p & PROT_EXEC) ? ((p & PROT_WRITE) ? 0x40 : (p & PROT_READ) ? 0x20 : 0x10) : (p & PROT_WRITE) ? 0x04 : (p & PROT_READ) ? 0x02 : 0x01; }
typedef struct {
    void *BaseAddress, *AllocationBase; DWORD AllocationProtect;
#ifdef __x86_64__
    WORD PartitionId;   /* 64-bit only */
#endif
    SIZE_T RegionSize; DWORD State, Protect, Type;
} MEMORY_BASIC_INFORMATION;
static_assert(sizeof(MEMORY_BASIC_INFORMATION) == (TT_64 ? 48 : 28), "MEMORY_BASIC_INFORMATION");
static bool query_maps(const void *a, MEMORY_BASIC_INFORMATION *mbi, uintptr_t stop_at);
static void query_from_page(const void *addr, MEMORY_BASIC_INFORMATION *mbi);
static void host_guard_scan(MEMORY_BASIC_INFORMATION *mbi);
/* VirtualProtect / NtProtectVirtualMemory core: returns exact Windows NTSTATUS (no TEB needed). */
/* An output of a protection change, written once the change is made: a fault (a page just made read-only) is ignored,
 * the change stands, like Windows; one on a page just made PAGE_GUARD is not written at all (the write would consume
 * the new guard). Also NtProtectVirtualMemory's (ntdll.cpp). */
void tt_protect_put_out(void *dst, const void *src, size_t n, const void *a, size_t len, DWORD prot)
{
    uintptr_t d = (uintptr_t)dst, lo = (uintptr_t)a;
    if ((prot & 0x100 /* PAGE_GUARD */) && len && n && ((d >= lo) ? (d - lo < len) : (lo - d < n))) return;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(dst, n, &st)) return;
    (void)tt_poke_copy(dst, src, n);
}
/* Minimal x86/x64 instruction length & branch decoder for TITANIA_DEBUG trace_vp_exec jump chains.
 * shortcut: covers common ALU/MOV/LEA/CMP/TEST/PUSH/POP/NOP/SSE/JMP/JCC/CALL/RET opcodes; stops cleanly on VEX/x87/exotic ops. */
enum : uint8_t { VP_DEC_NORM = 0, VP_DEC_JMP = 1, VP_DEC_JCC = 2, VP_DEC_TERM = 3, VP_DEC_MORE = 4, VP_DEC_UNK = 5, VP_DEC_IND_JMP = 6, VP_DEC_RET = 7 };
struct vp_dec_info {
    int64_t rel;
#ifdef __x86_64__
    int32_t rip_disp;
    uint64_t movabs_imm;
    bool has_rip;
    bool has_movabs;
#endif
};
static __attribute__((noinline, cold)) uint8_t vp_decode_insn(const uint8_t *p, size_t avail, size_t *len_out, vp_dec_info *info)
{
    *info = {};
    size_t i = 0;
    bool op16 = false, addr_ovr = false, rex_w = false;
#ifdef __x86_64__
    bool is_movabs = false;
#endif
    while (i < avail && i < 15u) {
        uint8_t b = p[i];
        if (b == 0x66u) { op16 = true; i++; }
        else if (b == 0x67u) { addr_ovr = true; i++; }
        else if (b == 0xF0u || b == 0xF2u || b == 0xF3u ||
                 b == 0x26u || b == 0x2Eu || b == 0x36u || b == 0x3Eu || b == 0x64u || b == 0x65u) i++;
        else break;
    }
#ifdef __x86_64__
    if (i < avail && i < 15u && (p[i] & 0xF0u) == 0x40u) {
        rex_w = (p[i] & 0x08u) != 0;
        i++;
    }
#else
    if (addr_ovr) return VP_DEC_UNK;
#endif
    if (i >= 15u) return VP_DEC_UNK;
    if (i >= avail) return VP_DEC_MORE;
    uint8_t op = p[i++];
    bool has_modrm = false;
    uint8_t modrm_reg = 0;
    size_t imm = 0, rel_sz = 0;
    uint8_t kind = VP_DEC_NORM;
    size_t imm_z = (op16 && !rex_w) ? 2u : 4u;

    auto consume_modrm = [&]() -> uint8_t {
        if (i >= 15u) return VP_DEC_UNK;
        if (i >= avail) return VP_DEC_MORE;
        uint8_t m = p[i++];
        uint8_t mod = m >> 6, rm = m & 7u;
        modrm_reg = (m >> 3) & 7u;
        if (mod != 3u) {
            uint8_t base = rm;
            if (rm == 4u) {
                if (i >= 15u) return VP_DEC_UNK;
                if (i >= avail) return VP_DEC_MORE;
                base = p[i++] & 7u;
            }
            size_t disp = (mod == 1u) ? 1u : ((mod == 2u || (mod == 0u && base == 5u)) ? 4u : 0u);
            if (i + disp > 15u) return VP_DEC_UNK;
            if (disp > avail - i) return VP_DEC_MORE;
#ifdef __x86_64__
            if (mod == 0u && rm == 5u && !addr_ovr) {
                info->has_rip = true;
                info->rip_disp = (int32_t)tt_rd32_le(p + i);
            }
#endif
            i += disp;
        }
        return VP_DEC_NORM;
    };

    if (op == 0x0Fu) {
        if (i >= 15u) return VP_DEC_UNK;
        if (i >= avail) return VP_DEC_MORE;
        uint8_t op2 = p[i++];
        if ((op2 & 0xF0u) == 0x80u) {
            if (op16) return VP_DEC_UNK;
            kind = VP_DEC_JCC; rel_sz = 4u;
        } else if (op2 == 0x0Bu) {
            kind = VP_DEC_TERM;
        } else if (op2 == 0x05u || op2 == 0x31u || op2 == 0x34u || op2 == 0xA2u ||
                   op2 == 0xA0u || op2 == 0xA1u || op2 == 0xA8u || op2 == 0xA9u ||
                   (op2 >= 0xC8u && op2 <= 0xCFu)) {
            /* syscall, rdtsc, sysenter, cpuid, push/pop fs/gs, bswap */
        } else if ((op2 >= 0x10u && op2 <= 0x1Fu) || (op2 >= 0x28u && op2 <= 0x2Fu) ||
                   (op2 >= 0x40u && op2 <= 0x4Fu) || op2 == 0x57u || op2 == 0x6Eu || op2 == 0x6Fu ||
                   op2 == 0x7Eu || op2 == 0x7Fu || (op2 >= 0x90u && op2 <= 0x9Fu) ||
                   op2 == 0xA3u || op2 == 0xA5u || op2 == 0xABu || op2 == 0xADu || op2 == 0xAFu ||
                   op2 == 0xB0u || op2 == 0xB1u || op2 == 0xB3u || op2 == 0xB6u || op2 == 0xB7u ||
                   op2 == 0xBBu || op2 == 0xBCu || op2 == 0xBDu || op2 == 0xBEu || op2 == 0xBFu ||
                   op2 == 0xC0u || op2 == 0xC1u || op2 == 0xD6u || op2 == 0xEFu) {
            has_modrm = true;
        } else if (op2 == 0xA4u || op2 == 0xACu || op2 == 0xBAu) {
            has_modrm = true; imm = 1u;
        } else {
            return VP_DEC_UNK;
        }
    } else if (op < 0x40u && (op & 7u) < 6u) {
        uint8_t lo3 = op & 7u;
        if (lo3 < 4u) has_modrm = true;
        else if (lo3 == 4u) imm = 1u;
        else imm = imm_z;
    } else if ((op >= 0x50u && op <= 0x5Fu) ||
#ifndef __x86_64__
               (op >= 0x40u && op <= 0x4Fu) ||
#endif
               (op >= 0x90u && op <= 0x99u) || (op >= 0x9Cu && op <= 0x9Fu) ||
               (op >= 0xA4u && op <= 0xA7u) || (op >= 0xAAu && op <= 0xAFu) ||
               op == 0xC9u || op == 0xF5u || (op >= 0xF8u && op <= 0xFDu)) {
        /* 1-byte register/flag/string/nop/leave */
    } else if (op == 0x63u || (op >= 0x84u && op <= 0x8Eu) || (op >= 0xD0u && op <= 0xD3u)) {
        has_modrm = true;
    } else if (op == 0x68u || op == 0xA9u) {
        imm = imm_z;
    } else if (op == 0x69u || op == 0x81u) {
        has_modrm = true; imm = imm_z;
    } else if (op == 0x6Au || op == 0xA8u || (op >= 0xB0u && op <= 0xB7u) || op == 0xCDu) {
        imm = 1u;
    } else if (op == 0x6Bu || op == 0x80u || op == 0x83u || op == 0xC0u || op == 0xC1u
#ifndef __x86_64__
               || op == 0x82u
#endif
              ) {
        has_modrm = true; imm = 1u;
    } else if ((op >= 0x70u && op <= 0x7Fu) || (op >= 0xE0u && op <= 0xE3u)) {
        kind = VP_DEC_JCC; rel_sz = 1u;
    } else if (op == 0x8Fu || op == 0xC6u || op == 0xC7u || op == 0xF6u || op == 0xF7u || op == 0xFEu || op == 0xFFu) {
        uint8_t st = consume_modrm();
        if (st != VP_DEC_NORM) return st;
        if (op == 0x8Fu) { if (modrm_reg != 0u) return VP_DEC_UNK; }
        else if (op == 0xC6u) { if (modrm_reg != 0u) return VP_DEC_UNK; imm = 1u; }
        else if (op == 0xC7u) { if (modrm_reg != 0u) return VP_DEC_UNK; imm = imm_z; }
        else if (op == 0xF6u) { if (modrm_reg <= 1u) imm = 1u; }
        else if (op == 0xF7u) { if (modrm_reg <= 1u) imm = imm_z; }
        else if (op == 0xFEu) { if (modrm_reg > 1u) return VP_DEC_UNK; }
        else { if (modrm_reg == 7u) return VP_DEC_UNK; if (modrm_reg == 4u) kind = VP_DEC_IND_JMP; else if (modrm_reg == 5u) kind = VP_DEC_TERM; }
    } else if (op >= 0xA0u && op <= 0xA3u) {
#ifdef __x86_64__
        imm = addr_ovr ? 4u : 8u;
#else
        imm = 4u;
#endif
    } else if (op >= 0xB8u && op <= 0xBFu) {
        imm = rex_w ? 8u : (op16 ? 2u : 4u);
#ifdef __x86_64__
        if (rex_w) is_movabs = true;
#endif
    } else if (op == 0xC2u || op == 0xCAu) {
        kind = VP_DEC_TERM; imm = 2u;
    } else if (op == 0xC3u) {
        kind = VP_DEC_RET;
    } else if (op == 0xCBu || op == 0xCCu) {
        kind = VP_DEC_TERM;
    } else if (op == 0xE8u) {
        if (op16) return VP_DEC_UNK;
        imm = 4u;
    } else if (op == 0xE9u) {
        if (op16) return VP_DEC_UNK;
        kind = VP_DEC_JMP; rel_sz = 4u;
    } else if (op == 0xEBu) {
        kind = VP_DEC_JMP; rel_sz = 1u;
    } else {
        return VP_DEC_UNK;
    }

    if (has_modrm) {
        uint8_t st = consume_modrm();
        if (st != VP_DEC_NORM) return st;
    }
    if (rel_sz) {
        if (i + rel_sz > 15u) return VP_DEC_UNK;
        if (rel_sz > avail - i) return VP_DEC_MORE;
        info->rel = (rel_sz == 1u) ? (int64_t)(int8_t)p[i] : (int64_t)(int32_t)tt_rd32_le(p + i);
        i += rel_sz;
    } else if (imm) {
        if (i + imm > 15u) return VP_DEC_UNK;
        if (imm > avail - i) return VP_DEC_MORE;
#ifdef __x86_64__
        if (is_movabs) {
            info->has_movabs = true;
            info->movabs_imm = tt_rd64_le(p + i);
        }
#endif
        i += imm;
    }
    *len_out = i;
    return kind;
}
extern "C" bool tt_veh_fault_in_range(uintptr_t lo, uintptr_t hi);
static unsigned vp_exec_n;
static unsigned vp_reg_n;
static unsigned vp_host_n;
static __attribute__((noinline, cold)) void trace_vp_exec(void *addr, SIZE_T sz, DWORD old_prot, DWORD prot, const void *ra, bool is_private, const void *caller_fp = nullptr)
{
    if (!tt_trace_budget(&vp_exec_n, "VirtualProtect(exec)")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    const void *caller = tt_sud_unwrap_caller(ra);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    tt_log("VirtualProtect(%p, %#zx): %#x -> %#x (exec granted) from %s\n", addr, (size_t)sz, (unsigned)old_prot, (unsigned)prot, c);
    if (!is_private || !tt_thread_has_teb()) return;
    static uint32_t vp_deep_n;
    if (__atomic_load_n(&vp_deep_n, __ATOMIC_RELAXED) >= 16u ||
        __atomic_fetch_add(&vp_deep_n, 1u, __ATOMIC_RELAXED) >= 16u) return;
    uintptr_t lo = TEB_FIELD(uintptr_t, TEB_StackLimit), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0) & ~(uintptr_t)(sizeof(void *) - 1);
    bool on_sud_stack = false;
#ifdef __x86_64__
    extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_guest_rsp __attribute__((tls_model("local-exec")));
    if (tt_syscall_on_stack(sp)) {
        uintptr_t gsp = tt_sud_last_guest_rsp & ~(uintptr_t)(sizeof(void *) - 1);
        if (gsp && !tt_syscall_on_stack(gsp)) { sp = gsp; on_sud_stack = true; }
    }
#endif
    if (!lo || hi <= lo) return;
    const size_t MAX_SCAN = 65536;
    uintptr_t start = (sp >= lo && sp < hi) ? sp : (hi - lo > MAX_SCAN ? hi - MAX_SCAN : lo);
    uintptr_t end = (sp >= lo && sp < hi && hi - start > MAX_SCAN) ? start + MAX_SCAN : hi;
    const void *buf[256 / sizeof(void *)], *prev = nullptr;
    const void *frame_pcs[10] = {};
    char frames[1024];
    size_t pos = 0;
    int found = 0;
    for (uintptr_t cur = start; cur < end && found < 10; ) {
        size_t chunk = std::min<size_t>(sizeof buf, end - cur);
        size_t to_page = 0x1000 - (cur & 0xFFF);
        if (chunk > to_page) chunk = to_page;
        struct iovec lv = { buf, chunk }, rv = { (void *)cur, chunk };
        ssize_t got = process_vm_readv(getpid(), &lv, 1, &rv, 1, 0);
        if (got <= 0) break;
        size_t nw = (size_t)got / sizeof(void *);
        for (size_t i = 0; i < nw && found < 10; i++) {
            const void *v = buf[i];
            if ((uintptr_t)v < 0x10000 || v == prev) continue;
            if (!tt::with_module_by_addr(v, [&](tt_module *m) {
                    return m && !m->builtin && (size_t)((const uint8_t *)v - m->base) >= 0x1000u;
                })) continue;
            MEMORY_BASIC_INFORMATION mbi = {};
            DWORD err = 0;
            if (!tt_virtual_query(v, &mbi, sizeof mbi, &err) || mbi.State != MEM_COMMIT || !(mbi.Protect & 0xF0)) continue;
            char fn[96];
            tt_code_name(v, fn, sizeof fn);
            int w = snprintf(frames + pos, sizeof frames - pos, " %s", fn);
            if (w > 0 && pos + (size_t)w < sizeof frames) pos += (size_t)w;
            prev = v;
            frame_pcs[found] = v;
            found++;
        }
        cur += (size_t)got;
        if ((size_t)got < chunk) break;
    }
    if (found)
        tt_log("  vp stack (%d frames, sp=%p teb=%p..%p):%s\n", found, (void *)sp, (void *)lo, (void *)hi, frames);
    const void *pcs[4] = {};
    int npcs = 0;
    auto add_pc = [&](const void *p) {
        if ((uintptr_t)p < 0x10000 || npcs >= 4) return;
        if (tt::with_module_by_addr(p, [&](tt_module *m) {
                return m && (size_t)((const uint8_t *)p - m->base) < 0x1000u;
            })) return;
        for (int j = 0; j < npcs; j++) if (pcs[j] == p) return;
        pcs[npcs++] = p;
    };
    add_pc(caller);
    for (int i = 0; i < found && npcs < 4; i++) add_pc(frame_pcs[i]);
    static const char hx[] = "0123456789abcdef";
    auto read_code_window = [](uintptr_t pc, size_t pre_want, size_t post_want, unsigned char *code, size_t max_len, uintptr_t *base_out) -> size_t {
        uintptr_t start_c = pc >= pre_want ? pc - pre_want : 0;
        uintptr_t end_c = (UINTPTR_MAX - pc >= post_want) ? pc + post_want : UINTPTR_MAX;
        size_t want = (size_t)(end_c - start_c);
        if (want > max_len) want = max_len;
        uintptr_t base = start_c;
        size_t got = 0;
        for (uintptr_t cur_c = start_c; cur_c < start_c + want; ) {
            size_t rem = (size_t)(start_c + want - cur_c);
            size_t to_page = 0x1000u - (size_t)(cur_c & 0xFFFu);
            size_t step = rem < to_page ? rem : to_page;
            struct iovec lv_c = { code + got, step }, rv_c = { (void *)cur_c, step };
            ssize_t g = process_vm_readv(getpid(), &lv_c, 1, &rv_c, 1, 0);
            if (g > 0) {
                if (!got) base = cur_c;
                got += (size_t)g;
                if ((size_t)g < step) break;
            } else if (got || cur_c + step > pc) {
                break;
            }
            cur_c += step;
        }
        *base_out = base;
        return got;
    };
    auto dump_vp_slice = [](const char *tag, uintptr_t sa, size_t want, size_t off_in_vp) __attribute__((noinline, cold)) {
        uint8_t hbuf[0x280];
        if (!want) return;
        if (want > sizeof hbuf) want = sizeof hbuf;
        size_t first = 0x1000u - (size_t)(sa & 0xFFFu);
        if (first > want) first = want;
        size_t second = want - first;
        struct iovec bl0 = { hbuf, first }, br0 = { (void *)sa, first };
        ssize_t g0 = process_vm_readv(getpid(), &bl0, 1, &br0, 1, 0);
        size_t got = g0 > 0 ? (size_t)g0 : 0;
        uintptr_t dump_base = sa;
        size_t dump_off = off_in_vp;
        if (got == first && second) {
            struct iovec bl1 = { hbuf + first, second }, br1 = { (void *)(sa + first), second };
            ssize_t g1 = process_vm_readv(getpid(), &bl1, 1, &br1, 1, 0);
            if (g1 > 0) got += (size_t)g1;
        } else if (!got && second) {
            struct iovec bl1 = { hbuf, second }, br1 = { (void *)(sa + first), second };
            ssize_t g1 = process_vm_readv(getpid(), &bl1, 1, &br1, 1, 0);
            if (g1 > 0) { got = (size_t)g1; dump_base = sa + first; dump_off = off_in_vp + first; }
        }
        if (!got) return;
        if (dump_off == 0) tt_log("  %s %p [+0..+0x%zx]:\n", tag, (void *)dump_base, got);
        else tt_log("  %s %p [+0x%zx..+0x%zx]:\n", tag, (void *)dump_base, dump_off, dump_off + got);
        for (size_t off = 0; off < got; off += 32) {
            size_t n = got - off < 32 ? got - off : 32;
            char row[65];
            for (size_t k = 0; k < n; k++) {
                row[k * 2] = hx[hbuf[off + k] >> 4];
                row[k * 2 + 1] = hx[hbuf[off + k] & 0xF];
            }
            row[n * 2] = '\0';
            tt_log("    0x%lx: %s\n", (unsigned long)(dump_base + off), row);
        }
    };
    static uint32_t vp_code_n;
    uint32_t hit = 0;
    if (npcs && __atomic_load_n(&vp_code_n, __ATOMIC_RELAXED) < 16u &&
        (hit = __atomic_fetch_add(&vp_code_n, 1u, __ATOMIC_RELAXED)) < 16u) {
        std::unique_ptr<unsigned char[]> code(new (std::nothrow) unsigned char[0x5C0]);
        for (int i = 0; code && i < npcs; i++) {
            uintptr_t pc = (uintptr_t)pcs[i];
            size_t pre_want = (i == 0 && tt_debug >= 1 && hit < 8u) ? 0x580u : 0x80u;
            uintptr_t base = 0;
            size_t got = read_code_window(pc, pre_want, 0x40u, code.get(), 0x5C0u, &base);
            if (got) {
                char nm[96];
                tt_code_name(pcs[i], nm, sizeof nm);
                size_t pre = pc >= base ? (size_t)(pc - base) : 0;
                size_t post = (pc >= base && got > pre) ? got - pre : 0;
                if (got <= 0xC0u) {
                    char hex[0xC0 * 2 + 1];
                    for (size_t k = 0; k < got; k++) { hex[k * 2] = hx[code[k] >> 4]; hex[k * 2 + 1] = hx[code[k] & 0xF]; }
                    hex[got * 2] = '\0';
                    tt_log("  vp code[%d] %s [-0x%zx..+0x%zx]: %s\n", i, nm, pre, post, hex);
                } else {
                    tt_log("  vp code[%d] %s [-0x%zx..+0x%zx] (%zu bytes @%p):\n", i, nm, pre, post, got, (void *)base);
                    for (size_t off = 0; off < got; off += 0x40u) {
                        size_t n = got - off < 0x40u ? got - off : 0x40u;
                        char hex[0x40 * 2 + 1];
                        for (size_t k = 0; k < n; k++) { hex[k * 2] = hx[code[off + k] >> 4]; hex[k * 2 + 1] = hx[code[off + k] & 0xF]; }
                        hex[n * 2] = '\0';
                        tt_log("    0x%lx: %s\n", (unsigned long)(base + off), hex);
                    }
                }
            }
        }
    }
    uintptr_t sw[16];
    struct iovec lv = { sw, sizeof sw }, rv = { (void *)start, sizeof sw };
    ssize_t sgot = process_vm_readv(getpid(), &lv, 1, &rv, 1, 0);
    if (sgot >= (ssize_t)sizeof(uintptr_t)) {
        char line[512]; size_t lp = 0;
        size_t cnt = (size_t)sgot / sizeof(uintptr_t);
        for (size_t k = 0; k < cnt && lp + 20 < sizeof line; k++)
            lp += (size_t)snprintf(line + lp, sizeof line - lp, " %p", (void *)sw[k]);
        tt_log("  vp sp[%p]:%s\n", (void *)start, line);
    }
    if ((tt_debug >= 1 || tt_trace_syscalls) && !(old_prot & 0xF0u) && (prot & 0xF0u) && !(prot & 0x100u)) {
        static uint32_t vp_buf_n;
        if (__atomic_load_n(&vp_buf_n, __ATOMIC_RELAXED) < 16u &&
            __atomic_fetch_add(&vp_buf_n, 1u, __ATOMIC_RELAXED) < 16u) {
            uintptr_t ba = (uintptr_t)addr;
            size_t head_len = (size_t)sz < 0x200u ? (size_t)sz : 0x200u;
            dump_vp_slice("vp buf", ba, head_len, 0);
            if ((size_t)sz > 0x200u) {
                size_t tail_len = ((size_t)sz - 0x200u) < 0x200u ? ((size_t)sz - 0x200u) : 0x200u;
                size_t tail_off = (size_t)sz - tail_len;
                dump_vp_slice("vp tail", ba + tail_off, tail_len, tail_off);
            }
        }
    }
    if (tt_debug >= 1) {
        static uint32_t vp_sleep_diag_n;
        if (__atomic_load_n(&vp_sleep_diag_n, __ATOMIC_RELAXED) < 16u &&
            __atomic_fetch_add(&vp_sleep_diag_n, 1u, __ATOMIC_RELAXED) < 16u) {
            extern size_t tt_recent_sleeps_copy(const void **pcs, uint32_t *ms, uint32_t *repeats, size_t cap);
            extern const void *tt_diag_last_enumwin_caller(void);
            const void *sleep_pcs[8];
            uint32_t sleep_ms[8];
            uint32_t sleep_rep[8];
            size_t nsleep = tt_recent_sleeps_copy(sleep_pcs, sleep_ms, sleep_rep, 8);
            for (size_t i = 0; i < nsleep; i++) {
                char snm[96];
                tt_code_name(sleep_pcs[i], snm, sizeof snm);
                if (sleep_rep[i] > 1)
                    tt_log("  vp recent-sleep[%zu]: %s ms=%u x%u\n", i, snm, (unsigned)sleep_ms[i], (unsigned)sleep_rep[i]);
                else
                    tt_log("  vp recent-sleep[%zu]: %s ms=%u\n", i, snm, (unsigned)sleep_ms[i]);
            }
            auto is_guest_code = [](const void *p) -> bool {
                if ((uintptr_t)p < 0x10000 || tt_code_is_titania(p)) return false;
                bool skip_mod = false;
                bool in_mod = tt::with_module_by_addr(p, [&](tt_module *m) {
                    if (!m) return false;
                    if (m->builtin || (size_t)((const uint8_t *)p - m->base) < 0x1000u)
                        skip_mod = true;
                    return true;
                });
                if (skip_mod) return false;
                if (!in_mod) {
                    MEMORY_BASIC_INFORMATION mbi = {};
                    DWORD err = 0;
                    if (!tt_virtual_query(p, &mbi, sizeof mbi, &err) || mbi.State != MEM_COMMIT ||
                        !(mbi.Protect & 0xF0u) || (mbi.Protect & 0x100u))
                        return false;
                }
                return true;
            };
            const void *distinct[8] = {};
            int ndist = 0;
            for (size_t i = nsleep; i > 0 && ndist < 8; i--) {
                const void *p = sleep_pcs[i - 1];
                if (!is_guest_code(p)) continue;
                bool dup = false;
                for (int k = 0; k < ndist; k++)
                    if (distinct[k] == p) { dup = true; break; }
                if (dup) continue;
                distinct[ndist++] = p;
            }
            for (int j = 0; j < ndist && j < 2; j++) {
                uintptr_t pc = (uintptr_t)distinct[j];
                unsigned char code[0xC0];
                uintptr_t base = 0;
                size_t got = read_code_window(pc, 0x80u, 0x40u, code, sizeof code, &base);
                size_t pre = (got && pc >= base) ? (size_t)(pc - base) : 0;
                size_t post = (got > pre) ? got - pre : 0;
                if (post) {
                    char snm[96], hex[0xC0 * 2 + 1];
                    tt_code_name(distinct[j], snm, sizeof snm);
                    for (size_t k = 0; k < got; k++) {
                        hex[k * 2] = hx[code[k] >> 4];
                        hex[k * 2 + 1] = hx[code[k] & 0xF];
                    }
                    hex[got * 2] = '\0';
                    tt_log("  vp sleep-code[%d] %s [-0x%zx..+0x%zx]: %s\n", j, snm, pre, post, hex);
                }
            }
            const void *enumwin_pc = tt_diag_last_enumwin_caller();
            bool have_enumwin = enumwin_pc && is_guest_code(enumwin_pc);
            if (ndist > 0 || have_enumwin) {
#ifdef __x86_64__
                auto safe_read_u64 = [](uintptr_t a, uint64_t *out) -> bool {
                    if (a < 0x10000u || a > UINTPTR_MAX - sizeof(uint64_t)) return false;
                    auto pg_ok = [](uintptr_t pg) -> bool {
                        MEMORY_BASIC_INFORMATION mbi = {};
                        DWORD err = 0;
                        if (!tt_virtual_query((const void *)pg, &mbi, sizeof mbi, &err)) return false;
                        return mbi.State == MEM_COMMIT && !(mbi.Protect & 0x100u) && (mbi.Protect & 0xEEu);
                    };
                    if (!pg_ok(a)) return false;
                    if (((a + sizeof(uint64_t) - 1u) ^ a) & ~(uintptr_t)0xFFFu) {
                        if (!pg_ok(a + sizeof(uint64_t) - 1u)) return false;
                    }
                    uint64_t v = 0;
                    struct iovec lv = { &v, sizeof v }, rv = { (void *)a, sizeof v };
                    if (process_vm_readv(getpid(), &lv, 1, &rv, 1, 0) != (ssize_t)sizeof v) return false;
                    *out = v;
                    return true;
                };
#endif
                auto run_bfs = [&](const char *tag, uintptr_t root_pc, int root_hops, int budget, int max_depth) {
                    uintptr_t visited[256];
                    int nvis = 0;
                    int used_hops = 0;
                    struct wl_item { uintptr_t pc; int depth; };
                    wl_item wl[64];
                    int wl_head = 0, wl_tail = 0;
                    auto is_visited = [&](uintptr_t p) -> bool {
                        for (int v = 0; v < nvis; v++) if (visited[v] == p) return true;
                        return false;
                    };
                    auto enq = [&](uintptr_t pc, int depth) {
                        if (!pc || depth > max_depth || wl_tail >= 64 || !is_guest_code((const void *)pc)) return;
                        if (is_visited(pc)) return;
                        for (int q = wl_head; q < wl_tail; q++) if (wl[q].pc == pc) return;
                        wl[wl_tail++] = { pc, depth };
                    };
                    auto walk_chain = [&](uintptr_t start_pc, int max_hops, int br, int depth) {
                        uintptr_t cur = start_pc;
                        uint8_t last_stop = VP_DEC_NORM;
#ifdef __x86_64__
                        uintptr_t movabs_tgts[2] = {};
                        int nmovabs = 0;
#endif
                        for (int hop = 0; hop < max_hops && used_hops < budget && cur; hop++) {
                            if (is_visited(cur) || nvis >= 256 || !is_guest_code((const void *)cur)) break;
                            unsigned char blk[48];
                            uintptr_t bbase = 0;
                            size_t got = read_code_window(cur, 0, sizeof blk, blk, sizeof blk, &bbase);
                            if (!got || bbase != cur) break;
                            visited[nvis++] = cur;
                            used_hops++;
                            size_t pos = 0;
                            uint8_t stop_kind = VP_DEC_NORM;
                            uintptr_t next = 0, jcc_taken = 0;
                            char rip_ann[512];
                            rip_ann[0] = '\0';
#ifdef __x86_64__
                            size_t rpos = 0;
                            int nrip = 0;
#endif
                            while (pos < got) {
                                size_t ilen = 0;
                                vp_dec_info d = {};
                                uint8_t k = vp_decode_insn(blk + pos, got - pos, &ilen, &d);
                                if (k == VP_DEC_MORE && pos > 0) {
                                    next = (UINTPTR_MAX - cur >= pos) ? cur + pos : 0;
                                    break;
                                }
                                if (k == VP_DEC_MORE || k == VP_DEC_UNK) {
                                    pos = got;
                                    stop_kind = VP_DEC_UNK;
                                    break;
                                }
                                pos += ilen;
                                uintptr_t fall = (UINTPTR_MAX - cur >= pos) ? cur + pos : 0;
#ifdef __x86_64__
                                if (d.has_rip && nrip < 4 && fall) {
                                    uintptr_t raddr = fall + (uintptr_t)(intptr_t)d.rip_disp;
                                    uint64_t rval = 0;
                                    if (safe_read_u64(raddr, &rval)) {
                                        char sym[96];
                                        sym[0] = '\0';
                                        if (rval >= 0x10000u)
                                            tt_code_name((const void *)(uintptr_t)rval, sym, sizeof sym);
                                        int w;
                                        if (sym[0] && strchr(sym, '+')) {
                                            w = snprintf(rip_ann + rpos, sizeof rip_ann - rpos,
                                                         " rip[0x%lx]=0x%lx(%s)", (unsigned long)raddr, (unsigned long)rval, sym);
                                        } else {
                                            uint64_t hdr = 0;
                                            if (rval >= 0x10000u && safe_read_u64((uintptr_t)rval, &hdr))
                                                w = snprintf(rip_ann + rpos, sizeof rip_ann - rpos,
                                                             " rip[0x%lx]=0x%lx->[0x%x,0x%x]",
                                                             (unsigned long)raddr, (unsigned long)rval,
                                                             (unsigned)(uint32_t)hdr, (unsigned)(uint32_t)(hdr >> 32));
                                            else
                                                w = snprintf(rip_ann + rpos, sizeof rip_ann - rpos,
                                                             " rip[0x%lx]=0x%lx", (unsigned long)raddr, (unsigned long)rval);
                                        }
                                        if (w > 0) {
                                            size_t rem = sizeof rip_ann - rpos;
                                            rpos += ((size_t)w < rem) ? (size_t)w : (rem - 1);
                                        }
                                        nrip++;
                                    }
                                }
                                if (d.has_movabs) {
                                    uintptr_t mv = (uintptr_t)d.movabs_imm;
                                    if (is_guest_code((const void *)mv)) {
                                        if (nmovabs == 0) { movabs_tgts[0] = mv; nmovabs = 1; }
                                        else if (nmovabs == 1) { if (movabs_tgts[0] != mv) { movabs_tgts[1] = mv; nmovabs = 2; } }
                                        else if (movabs_tgts[1] != mv) { movabs_tgts[0] = movabs_tgts[1]; movabs_tgts[1] = mv; }
                                    }
                                }
#endif
                                if (k == VP_DEC_NORM) continue;
                                if (k == VP_DEC_JMP || k == VP_DEC_JCC) {
                                    uintptr_t target = fall ? fall + (uintptr_t)(intptr_t)d.rel : 0;
                                    stop_kind = k;
                                    if (k == VP_DEC_JMP) next = target;
                                    else { jcc_taken = target; next = fall; }
                                    break;
                                }
                                stop_kind = k;
                                break;
                            }
                            if (stop_kind == VP_DEC_NORM && pos == got)
                                next = (UINTPTR_MAX - cur >= pos) ? cur + pos : 0;
                            char pfx[64], cnm[96], hex[sizeof blk * 2 + 1];
                            if (br < 0) snprintf(pfx, sizeof pfx, "%s hop[%d]", tag, hop);
                            else snprintf(pfx, sizeof pfx, "%s br[%d] d=%d hop[%d]", tag, br, depth, hop);
                            tt_code_name((const void *)cur, cnm, sizeof cnm);
                            for (size_t k = 0; k < pos; k++) {
                                hex[k * 2] = hx[blk[k] >> 4];
                                hex[k * 2 + 1] = hx[blk[k] & 0xF];
                            }
                            hex[pos * 2] = '\0';
                            if (stop_kind == VP_DEC_JMP) {
                                char tnm[96];
                                tt_code_name((const void *)next, tnm, sizeof tnm);
                                tt_log("  %s %s (0x%lx, %zu B): %s -> jmp %s (0x%lx)%s\n",
                                       pfx, cnm, (unsigned long)cur, pos, hex, tnm, (unsigned long)next, rip_ann);
                            } else if (stop_kind == VP_DEC_JCC) {
                                char tnm[96], fnm[96];
                                tt_code_name((const void *)jcc_taken, tnm, sizeof tnm);
                                tt_code_name((const void *)next, fnm, sizeof fnm);
                                tt_log("  %s %s (0x%lx, %zu B): %s -> jcc taken=%s (0x%lx) fall=%s (0x%lx)%s\n",
                                       pfx, cnm, (unsigned long)cur, pos, hex, tnm, (unsigned long)jcc_taken, fnm, (unsigned long)next, rip_ann);
                                enq(jcc_taken, depth + 1);
                            } else {
                                tt_log("  %s %s (0x%lx, %zu B): %s%s\n",
                                       pfx, cnm, (unsigned long)cur, pos, hex, rip_ann);
                            }
                            last_stop = stop_kind;
                            cur = next;
                        }
#ifdef __x86_64__
                        if ((last_stop == VP_DEC_IND_JMP || last_stop == VP_DEC_RET) && nmovabs > 0) {
                            for (int a = nmovabs; a > 0; a--)
                                enq(movabs_tgts[a - 1], depth + 1);
                        }
#else
                        (void)last_stop;
#endif
                    };
                    walk_chain(root_pc, root_hops, -1, 0);
                    int br = 0;
                    while (wl_head < wl_tail && used_hops < budget) {
                        wl_item it = wl[wl_head++];
                        if (is_visited(it.pc)) continue;
                        int before = used_hops;
                        walk_chain(it.pc, 16, br, it.depth);
                        if (used_hops > before) br++;
                    }
                };
                for (int s = 0; s < ndist; s++) {
                    char tag[32];
                    snprintf(tag, sizeof tag, "vp sleep-chain[%d]", s);
                    run_bfs(tag, (uintptr_t)distinct[s], s == 0 ? 32 : 24, s == 0 ? 96 : 48, s == 0 ? 6 : 5);
                }
                if (have_enumwin)
                    run_bfs("vp enumwin-chain", (uintptr_t)enumwin_pc, 48, 160, 8);
            }
            uintptr_t gsp = sp;
            uintptr_t saved_bp = 0;
            bool has_bp = false;
            if (caller_fp && !on_sud_stack) {
                uintptr_t fp = (uintptr_t)caller_fp & ~(uintptr_t)(sizeof(void *) - 1);
                if (fp >= lo && fp < hi && hi - fp >= sizeof(void *)) {
                    gsp = fp + sizeof(void *);
                    uintptr_t bp_val = 0;
                    struct iovec bl = { &bp_val, sizeof bp_val }, br = { (void *)fp, sizeof bp_val };
                    if (process_vm_readv(getpid(), &bl, 1, &br, 1, 0) == (ssize_t)sizeof bp_val &&
                        bp_val >= lo && bp_val < hi) {
                        saved_bp = bp_val;
                        has_bp = true;
                    }
                }
            }
            if (gsp >= lo && gsp < hi) {
                uintptr_t f_lo = (gsp - lo > 0x40u) ? (gsp - 0x40u) : lo;
                uintptr_t f_hi = (hi - gsp > 0x200u) ? (gsp + 0x200u) : hi;
                size_t f_len = (size_t)(f_hi - f_lo);
                if (f_len > 0x280u) f_len = 0x280u;
                if (f_len) {
                    char ftag[96];
                    if (has_bp)
                        snprintf(ftag, sizeof ftag, "vp frame-hex sp=%p %s=%p", (void *)gsp, TT_64 ? "rbp" : "ebp", (void *)saved_bp);
                    else
                        snprintf(ftag, sizeof ftag, "vp frame-hex sp=%p", (void *)gsp);
                    dump_vp_slice(ftag, f_lo, f_len, 0);
                }
            }
        }
    }
}
/* TR: as virtual_free_as; caller and caller_fp are only for the trace */
template <bool TR> static NTSTATUS virtual_protect_as(void *addr, SIZE_T size, DWORD prot, DWORD *old, bool probe_user, const void *caller, const void *caller_fp)
{
    /* exactly one access value and allowed modifiers, before the address is looked at (bug: 0x12345678 was taken, on
     * host memory and on the program's own; Windows: ERROR_INVALID_PARAMETER, STATUS_INVALID_PAGE_PROTECTION).
     * Valid single base access with 0x800..0xF000 graphics/enclave bits -> STATUS_NOT_SUPPORTED (ERROR_NOT_SUPPORTED). */
    DWORD base_acc = prot & 0xFF;
    const bool plain = prot - 1 < 0x80 && !(prot & (prot - 1));   /* one access value and nothing else, as nearly always */
    bool valid_base = base_acc == 1 || base_acc == 2 || base_acc == 4 || base_acc == 8 ||
                      base_acc == 0x10 || base_acc == 0x20 || base_acc == 0x40 || base_acc == 0x80;
    if (!plain && valid_base && (prot & 0xF800u))
        return (NTSTATUS)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    if (!plain && (!tt_valid_protect_prot(prot) || ((prot & 0x100) && base_acc == 0x01)))
        return (NTSTATUS)0xC0000045;   /* STATUS_INVALID_PAGE_PROTECTION */
    /* Trap 5: allow overlays to VirtualProtect COM vtable pages (.rodata/.data.rel.ro/.data) inside
     * dlopen'd Native-Host D3D .so modules while keeping host ELFs hidden from VirtualQuery. */
    if (size && (uintptr_t)addr + size >= (uintptr_t)addr) {
        uintptr_t lo_d3d = (uintptr_t)addr & ~0xFFFul;
        uintptr_t hi_d3d = ((uintptr_t)addr + size + 0xFFFul) & ~0xFFFul;
        extern bool tt_d3d_native_is_hookable_data(uintptr_t lo, uintptr_t hi);
        if (hi_d3d > lo_d3d && tt_d3d_native_is_hookable_data(lo_d3d, hi_d3d)) {
            NTSTATUS ost = 0;
            if (probe_user && old && !tt_probe_write_range(old, sizeof *old, &ost)) return ost;
            if (!old) return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
            if ((prot & 0x100u) != 0) {
                DWORD na = 0x01;
                if (probe_user) tt_protect_put_out(old, &na, sizeof na, (uint8_t *)lo_d3d, 0, 0);
                else *old = na;
                return (NTSTATUS)0xC0000045;   /* STATUS_INVALID_PAGE_PROTECTION: no PAGE_GUARD on host .so data */
            }
            if ((prot & 0xFF) == 0x08 || (prot & 0xFF) == 0x80) {
                DWORD na = 0x01;
                if (probe_user) tt_protect_put_out(old, &na, sizeof na, (uint8_t *)lo_d3d, 0, 0);
                else *old = na;
                return (NTSTATUS)0xC00000F2;
            }
            DWORD np = prot & ~0x100u;
            DWORD cur = 0x02 /* PAGE_READONLY */;
            mem_lock_enter();
            tt_host_vma_info v = {};
            if (tt_host_vma(lo_d3d, false, &v) > 0) {
                cur = prot_to_win(v.prot);
            } else {
                int mfd = tt_open_eintr("/proc/self/maps", O_RDONLY | O_CLOEXEC);
                if (mfd >= 0) {
                    char mbuf[4096];
                    size_t carry = 0;
                    bool found_cur = false;
                    while (!found_cur) {
                        ssize_t nr = tt_read_some_fd(mfd, mbuf + carry, sizeof mbuf - 1 - carry);
                        if (nr <= 0) break;
                        size_t tot = carry + (size_t)nr;
                        mbuf[tot] = 0;
                        char *line = mbuf;
                        for (char *nl; (nl = strchr(line, '\n')) != nullptr; line = nl + 1) {
                            *nl = 0;
                            unsigned long long vlo = 0, vhi = 0;
                            char pstr[8] = {};
                            if (sscanf(line, "%llx-%llx %4s", &vlo, &vhi, pstr) == 3 &&
                                lo_d3d >= (uintptr_t)vlo && lo_d3d < (uintptr_t)vhi) {
                                int p = (pstr[0] == 'r' ? PROT_READ : 0) | (pstr[1] == 'w' ? PROT_WRITE : 0) | (pstr[2] == 'x' ? PROT_EXEC : 0);
                                cur = prot_to_win(p);
                                found_cur = true;
                                break;
                            }
                        }
                        carry = tot - (size_t)(line - mbuf);
                        if (carry >= sizeof mbuf - 1) carry = 0;
                        else if (carry) memmove(mbuf, line, carry);
                    }
                    close(mfd);
                }
            }
            int mr = tt_eos_pre_p3_mprotect((void *)lo_d3d, hi_d3d - lo_d3d, win_to_prot(np));
            int me = errno;
            mem_lock_leave();
            if (mr != 0) {
                if (me == EACCES) return (NTSTATUS)0xC0000022;
                return (NTSTATUS)0xC000000D;
            }
            if (probe_user) tt_protect_put_out(old, &cur, sizeof cur, (uint8_t *)lo_d3d, hi_d3d - lo_d3d, np);
            else *old = cur;
            return 0;
        }
    }
    if (!size || beyond_limit(addr, size) || (!TT_64 && ((uintptr_t)addr + size < (uintptr_t)addr || (uintptr_t)addr + size > ~(uintptr_t)0 - 0xFFFul)))
        return TT_64 || !size ? (NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */ : protect_past_limit((uintptr_t)addr, size, prot, old, probe_user);
    tt_lazy_export_dir(addr, size);   /* a builtin's export directory not built yet: its real contents first */
    /* lpflOldProtect is probed before anything changes and written after mem_lock is dropped (bug: written under
     * it, an invalid or guard-page pointer was a fatal fault in the runtime; Windows: ERROR_NOACCESS).
     * Internal callers (probe_user == false) pass host-stack &old, which on i386 non-LAA may sit above user_max. */
    NTSTATUS old_st = 0;
    if (probe_user && old && !tt_probe_write_range(old, sizeof *old, &old_st)) return old_st;   /* STATUS_ACCESS_VIOLATION or STATUS_GUARD_PAGE_VIOLATION */
    uint8_t *a = (uint8_t *)((uintptr_t)addr & ~0xFFFul);
    size_t len = (((uintptr_t)addr + size + 0xFFF) & ~0xFFFul) - (uintptr_t)a;
    /* Windows reports PAGE_NOACCESS with these refusals (Win11 26100, WoW64 too: q1440.protect.*; bug: the value was kept) */
    auto put_old_noaccess = [=] {
        DWORD na = 0x01;
        if (probe_user) tt_protect_put_out(old, &na, sizeof na, a, 0, 0);
        else *old = na;
    };
    auto refuse = [=](uint32_t st) { mem_lock_leave(); put_old_noaccess(); return (NTSTATUS)st; };
    auto conflict = [=] { return protect_conflict(old, probe_user, a); };
    mem_lock_enter();
    vm_busy_wait_locked((uintptr_t)a, (uintptr_t)a + len);
    region_node *n = region_find(a);
    if (__builtin_expect(!n, 0)) return [=]() __attribute__((noinline, cold)) -> NTSTATUS {   /* (out of the ordinary way, which has no use for its look-ups) */
        /* Host memory (guest stack/heap, not in regions[]): reject free pools, hidden runtime ranges,
         * host ELFs/vDSO, uncommitted host PROT_NONE/MADV_GUARD_INSTALL guards, and ranges crossing
         * into regions[]. */
        uintptr_t lo_a = (uintptr_t)a, hi_a = lo_a + len;
        /* (PAGE_READONLY, what KUSER_SHARED_DATA has: succeeds below, Windows was not asked) */
        if (uintptr_t kl, kh; old && prot != 0x02 && kept_range(lo_a, &kl, &kh)) return refuse((uint32_t)protect_kept(lo_a, len, prot));
        bool free_pool = vm_touches_pool(lo_a, hi_a);
        region_node *ub = region_upper_bound(lo_a);
        bool crosses_reg = ub && (uintptr_t)ub->r.base < hi_a;
        mem_lock_leave();
        if (free_pool || crosses_reg || hidden_range_overlaps(lo_a, hi_a)) return conflict();
        if (!old) return (NTSTATUS)0xC0000005;        /* STATUS_ACCESS_VIOLATION */
        DWORD cur = 0x04;
        uintptr_t walk = lo_a;
        while (walk < hi_a) {
            MEMORY_BASIC_INFORMATION mbi = {};
            if (!query_maps((const void *)walk, &mbi, hi_a)) return conflict();
            query_from_page((const void *)walk, &mbi);
            if (mbi.State == MEM_FREE || !mbi.RegionSize) return conflict();   /* unmapped/hidden/ELF/vDSO */
            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE)
                host_guard_scan(&mbi);
            if (mbi.State == MEM_RESERVE) {
                mem_lock_enter();
                int k = hguard_find(walk);
                int na = k < 0 ? hnoacc_find(walk) : -1;
                uintptr_t next_w = k >= 0 ? hguard[k].hi : (na >= 0 ? hnoacc[na].hi : 0);
                DWORD h_prot = k >= 0 ? (hguard[k].prot | 0x100) : (na >= 0 ? 0x01u : 0u);
                mem_lock_leave();
                if (k < 0 && na < 0) return (NTSTATUS)0xC000002D;   /* STATUS_NOT_COMMITTED: host PROT_NONE / MADV_GUARD_INSTALL */
                if (walk == lo_a) cur = h_prot;
                walk = next_w < hi_a ? next_w : hi_a;
                continue;
            }
            if (walk == lo_a) cur = mbi.Protect;
            uintptr_t step_end = walk + mbi.RegionSize;
            walk = step_end < hi_a ? step_end : hi_a;
        }
        if ((prot & 0xFF) == 0x08 || (prot & 0xFF) == 0x80) {   /* no WRITECOPY on private memory (as below); the address comes first */
            put_old_noaccess();
            return (NTSTATUS)0xC00000F2;
        }
        /* PAGE_GUARD / PAGE_NOACCESS here (a heap block, a stack): re-verify under mem_lock that no
         * concurrent VirtualAlloc / pool / hidden range raced into [lo_a, hi_a), and update hguard/hnoacc
         * ONLY after mprotect() succeeds so a failed mprotect never clobbers prior state. */
        mem_lock_enter();
        vm_busy_wait_locked(lo_a, hi_a);
        region_node *n2 = region_find(a);
        region_node *ub2 = region_upper_bound(lo_a);
        if (n2 || (ub2 && (uintptr_t)ub2->r.base < hi_a) || vm_touches_pool(lo_a, hi_a) || hidden_range_overlaps(lo_a, hi_a)) {
            mem_lock_leave();
            return conflict();
        }
        if (int k = hguard_find(lo_a); k >= 0) cur = hguard[k].prot | 0x100;
        else if (hnoacc_find(lo_a) >= 0) cur = 0x01;
        DWORD np = prot & ~0x100u;
        if ((cur & 0xF0) && np != 0x01 /* PAGE_NOACCESS */ && !(np & 0xF0))
            np = (np & 0x0C) ? 0x40 : 0x20;   /* RW/WC -> RWX, R -> RX */
        int net_hg = nhguard;
        for (int k = span_lower_bound_hi(hguard, nhguard, lo_a); k < nhguard && hguard[k].lo < hi_a; k++) {
            if (hguard[k].lo >= lo_a && hguard[k].hi <= hi_a) net_hg--;
            else if (hguard[k].lo < lo_a && hi_a < hguard[k].hi) net_hg++;
        }
        bool guard = (prot & 0x100) && len && hguard_tab.ensure_locked(net_hg + 1);   /* OOM: without the guard, never a page lost for good */
        /* nothing mapped there (ENOMEM): Windows' answer for an address that is not allocated */
        bool pinned = vm_busy_add_locked(lo_a, hi_a);
        if (pinned) {
            tt_nosuspend_enter();
            mem_lock_leave(false);
        }
        int mr = tt_eos_pre_p3_mprotect(a, len, guard ? PROT_NONE : win_to_prot(np));
        int me = errno;
#ifdef __x86_64__
        if (mr != 0 && me == ENOMEM && pinned && tt_vm_away_drain_sync()) {
            mr = tt_eos_pre_p3_mprotect(a, len, guard ? PROT_NONE : win_to_prot(np));
            me = errno;
        }
#endif
        if (pinned) {
            mem_lock_enter();
            tt_nosuspend_leave();
        }
        if (mr != 0) {
            if (pinned) vm_busy_remove_locked(lo_a, hi_a);
            mem_lock_leave();
            if (me == ENOMEM) return conflict();
            if (me == EACCES) return (NTSTATUS)0xC0000022;   /* STATUS_ACCESS_DENIED */
            return (NTSTATUS)0xC000000D;
        }
        hguard_remove_locked(lo_a, hi_a);
        hnoacc_remove_locked(lo_a, hi_a);
        hguard_lifted_protect(lo_a, hi_a, guard ? 0 : np);
        if (guard) {
            if (hguard_add_locked(lo_a, hi_a, np)) {
                __atomic_store_n(&vm_guards, 1, __ATOMIC_RELAXED);
            } else {
                tt_eos_pre_p3_mprotect(a, len, win_to_prot(np));
                guard = false;
            }
        } else if ((np & 0xFF) == 0x01 /* PAGE_NOACCESS */ && len) {
            hnoacc_add_locked(lo_a, hi_a);
        }
        if (pinned) vm_busy_remove_locked(lo_a, hi_a);
        mem_lock_leave();
        if (TR && (tt_debug >= 1 || tt_trace_syscalls) && caller && (np & 0xF0) && !(cur & 0xF0))
            trace_vp_exec(addr, size, cur, np, caller, true, caller_fp);
        if (probe_user) tt_protect_put_out(old, &cur, sizeof cur, a, len, guard ? (np | 0x100u) : np);   /* probed up front; never on a fresh guard */
        else *old = cur;
        if (TR) {
            tt_frame_count(TT_CALL_PROTECT);
            if (tt_debug && tt_trace_budget(&vp_host_n, "VirtualProtect(host)"))
                TT_TRACE("VirtualProtect(%p, %#zx) on host memory: %#x -> %#x%s\n", addr, size, cur, np, guard ? " guard" : "");
        }
        return 0;
    }();
    n = rview_sync_at(a, n);   /* pages another view of a SEC_RESERVE section committed are committed here (bug: ERROR_INVALID_ADDRESS) */
    if (n && (n->r.flags & 16)) { mem_lock_leave(); return conflict(); }   /* freed (poisoned tombstone): STATUS_CONFLICTING_ADDRESSES */
    if (!old) { mem_lock_leave(); return (NTSTATUS)0xC0000005; }   /* STATUS_ACCESS_VIOLATION */
    bool single_reg = (n && n->r.base + n->r.size >= a + len);
    if (!n || (!single_reg && !range_in_allocation(n, a, len, false))) {
        mem_lock_leave();
        return conflict();   /* unallocated or cross-allocation range */
    }
    if (single_reg ? (n->r.state != MEM_COMMIT) : !range_in_allocation(n, a, len, true))
        return refuse((n->r.flags & REG_F_SECURED) ? (uint32_t)protect_kept((uintptr_t)a, len, prot) : 0xC000002D);   /* STATUS_NOT_COMMITTED: uncommitted MEM_RESERVE pages */
    if ((n->r.flags & (1 | REG_F_SECURED)) && ((n->r.flags & 1) || secured_refuses(n->r.flags, prot)))
        return refuse(0xC0000045);   /* STATUS_INVALID_PAGE_PROTECTION: SEC_NO_CHANGE, a DIB section's bits */
    const DWORD rtype = n->r.type;
    /* no WRITECOPY on private memory, no PAGE_NOCACHE on a mapping (bug: the first gave STATUS_INVALID_PAGE_PROTECTION, the
     * second worked). A section made with SEC_NOCACHE is not recorded */
    if (n->r.type == MEM_PRIVATE ? (prot & 0xFF) == 0x08 || (prot & 0xFF) == 0x80
                                 : n->r.type == 0x40000 /* MEM_MAPPED */ && (prot & 0x200) && !(n->r.alloc_prot & 0x200))
        return refuse(0xC00000F2);   /* STATUS_INVALID_PARAMETER_4 */
    if (n->r.type == 0x40000 /* MEM_MAPPED */ && mapped_prot_exceeds(n->r.alloc_prot, prot))
        return refuse(0xC000004E);   /* STATUS_SECTION_PROTECTION: exceeds view's maximum protection */
    if ((rtype == MEM_IMAGE || rtype == 0x40000 /* MEM_MAPPED */) && cow_ever_open()) { cow_close_locked((uintptr_t)a, (uintptr_t)a + len); n = region_find(a); single_reg = n->r.base + n->r.size >= a + len; }
    DWORD old_prot = n->r.prot;   /* (written to the caller's pointer once mem_lock is dropped) */
    bool is_ww = (n->r.flags & REG_F_WRITE_WATCH) != 0;
    bool want_vp_trace = false;
    uint8_t *vp_tr_base = nullptr; size_t vp_tr_size = 0; DWORD vp_tr_state = 0;
    if (TR) {
        tt_frame_count(TT_CALL_PROTECT);
        want_vp_trace = tt_debug && n->r.prot != 0x04 && n->r.prot != 0x08;
        vp_tr_base = n->r.base; vp_tr_size = n->r.size; vp_tr_state = n->r.state;
    }
    /* under the lock: apply per sub-region so spanning COW-dirty + clean pages uses each slice's own flags */
    auto slice_prot = [&](region_node *rn, bool *cow_ro_out) -> DWORD {
        bool dirty = (rn->r.flags & 64) != 0;
        DWORD sp = prot;
        if (rn->r.type == MEM_PRIVATE || rn->r.type == 0x40000 /* MEM_MAPPED */) {
            if ((sp & 0xFF) == 0x01) sp &= ~0x600u;
            else sp = (sp & ~0x600u) | (rn->r.alloc_prot & 0x600u);
        }
        if (rn->r.type == MEM_IMAGE && !dirty) {
            if ((sp & 0xFF) == 0x04) sp = (sp & ~0xFFu) | 0x08u;
            else if ((sp & 0xFF) == 0x40) sp = (sp & ~0xFFu) | 0x80u;
        } else if ((rn->r.type == 0x40000 || rn->r.type == MEM_IMAGE) && dirty) {
            if ((sp & 0xFF) == 0x08) sp = (sp & ~0xFFu) | 0x04u;
            else if ((sp & 0xFF) == 0x80) sp = (sp & ~0xFFu) | 0x40u;
        }
        *cow_ro_out = (rn->r.type == 0x40000 || rn->r.type == MEM_IMAGE) && !dirty;
        return sp;
    };
    if (single_reg) {
        bool cow_ro = false;
        DWORD sp = slice_prot(n, &cow_ro);
        int old_kprot = win_to_prot_pure(old_prot, cow_ro);
        bool ws_direct = vm_ws_direct_mode();
        bool want_ws_evict = !ws_direct && (old_prot & 0xFF) == 0x01 && (sp & 0xFF) != 0x01 && !(sp & 0x100) &&
                             len <= 0x10000u && !(len == 4096u && tt_veh_fault_in_range((uintptr_t)a, (uintptr_t)(a + len)));
        bool check_res = want_ws_evict && len > 4096u && rtype == MEM_PRIVATE;
        const int new_kprot = win_to_prot_cow(sp, cow_ro);
        bool can_stay_none = old_kprot == PROT_NONE && (rtype == MEM_PRIVATE || new_kprot == PROT_READ);
        bool was_evicted = ws_evict_overlaps_locked((uintptr_t)a, (uintptr_t)(a + len));
        bool need_kcall = check_res || was_evicted || old_kprot != new_kprot || want_ws_evict;
        if (!need_kcall) {
            region_set_single_locked(n, a, len, sp);
        } else if (!check_res && want_ws_evict && can_stay_none &&
                   ws_evict_add_locked((uintptr_t)a, (uintptr_t)(a + len))) {
            /* Already PROT_NONE in kernel; stay PROT_NONE until first touch/materialize (0 mprotect syscalls). */
            region_set_single_locked(n, a, len, sp);
        } else {
            bool pinned = (check_res || vm_should_offlock_locked(len)) && vm_busy_add_locked((uintptr_t)a, (uintptr_t)(a + len));
            bool ws_room = want_ws_evict && ws_evict_tab.ensure_locked(nws_evict + 1);
            uint64_t g0 = 0;
            if (pinned) {
                g0 = vm_region_gen;
                tt_nosuspend_enter();
                mem_lock_leave(false);
            }
            if (check_res) want_ws_evict = any_resident(a, len);
            bool stay_none = want_ws_evict && can_stay_none && ws_room;
            int mr = 0, me = 0;
            bool re_none = false;
            if (!stay_none && (was_evicted || old_kprot != new_kprot)) {
                mr = tt_eos_pre_p3_mprotect(a, len, new_kprot);
                me = errno;
#ifdef __x86_64__
                if (mr != 0 && me == ENOMEM && vm_away_has_pending()) {
                    if (pinned) {
                        if (tt_vm_away_drain_sync()) {
                            mr = tt_eos_pre_p3_mprotect(a, len, new_kprot);
                            me = errno;
                        }
                    } else if (vm_busy_add_locked((uintptr_t)a, (uintptr_t)(a + len))) {
                        pinned = true;
                        g0 = vm_region_gen;
                        tt_nosuspend_enter();
                        mem_lock_leave(false);
                        if (tt_vm_away_drain_sync()) {
                            mr = tt_eos_pre_p3_mprotect(a, len, new_kprot);
                            me = errno;
                        }
                    }
                }
#endif
                if (mr == 0 && want_ws_evict && ws_room) {
                    if (tt_eos_pre_p3_mprotect(a, len, PROT_NONE) == 0) re_none = true;
                }
            }
            if (pinned) {
                mem_lock_enter();
                tt_nosuspend_leave();
            }
            if (mr != 0) {
                if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
                mem_lock_leave();
                if (me == EACCES) return (NTSTATUS)0xC000004E;
                if (me == ENOMEM) return (NTSTATUS)0xC0000017;
                return (NTSTATUS)0xC000000D;
            }
            if (stay_none) {
                if (!ws_evict_add_locked((uintptr_t)a, (uintptr_t)(a + len))) {
                    if ((was_evicted || old_kprot != new_kprot) && tt_eos_pre_p3_mprotect(a, len, new_kprot) != 0) {
                        int e = errno;
                        if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
                        mem_lock_leave();
                        if (e == EACCES) return (NTSTATUS)0xC000004E;
                        if (e == ENOMEM) return (NTSTATUS)0xC0000017;
                        return (NTSTATUS)0xC000000D;
                    }
                    if (was_evicted) ws_evict_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
                }
            } else {
                if (was_evicted) ws_evict_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
                if (re_none && !ws_evict_add_locked((uintptr_t)a, (uintptr_t)(a + len))) {
                    if (tt_eos_pre_p3_mprotect(a, len, new_kprot) != 0) {
                        int e = errno;
                        if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
                        mem_lock_leave();
                        if (e == EACCES) return (NTSTATUS)0xC000004E;
                        if (e == ENOMEM) return (NTSTATUS)0xC0000017;
                        return (NTSTATUS)0xC000000D;
                    }
                }
            }
            if (pinned && __builtin_expect(vm_region_gen != g0, 0)) n = region_find(a);
            if (n) region_set_single_locked(n, a, len, sp);
            if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
        }
    } else if (int err_save = protect_range_locked(n, a, len, 0, slice_prot)) {
        mem_lock_leave();
        if (err_save == EACCES) return (NTSTATUS)0xC000004E;
        if (err_save == ENOMEM) return (NTSTATUS)0xC0000017;
        return (NTSTATUS)0xC000000D;
    } else {
        ws_evict_remove_locked((uintptr_t)a, (uintptr_t)(a + len));
    }
    region_ensure_slack_locked();
    mem_lock_leave();
    if (rtype == MEM_PRIVATE) maybe_shrink_stack_limit((uintptr_t)a, len, prot);
    if (TR && want_vp_trace) {
        if (tt_trace_budget(&vp_reg_n, "VirtualProtect"))
            TT_TRACE("VirtualProtect(%p, %#zx, %#x): old %#x from region %p+%#zx state %#x type %#x\n", addr, size, prot, old_prot, vp_tr_base, vp_tr_size, vp_tr_state, rtype);
    }
    if (rtype == MEM_PRIVATE && is_ww) {
        extern void tt_write_watch_on_protect(void *addr, size_t size);
        tt_write_watch_on_protect(a, len);
    }
    if (__builtin_expect(rtype == MEM_IMAGE && (prot & 0xCC) != 0, 0)) tt_note_ntdll_write(a, len);
    if (TR && (tt_debug >= 1 || tt_trace_syscalls) && caller && (prot & 0xF0) && !(old_prot & 0xF0))
        trace_vp_exec(addr, size, old_prot, prot, caller, rtype == MEM_PRIVATE, caller_fp);
    if (probe_user) {
        uintptr_t d = (uintptr_t)old, lo = (uintptr_t)a;
        if (!__builtin_expect((prot & 0x100u) && d < lo + len && d + sizeof(DWORD) > lo, 0))
            tt_poke(old, old_prot);
    } else *old = old_prot;
    return 0;
}
static __attribute__((noinline, cold)) NTSTATUS virtual_protect_traced(void *addr, SIZE_T size, DWORD prot, DWORD *old, bool probe_user, const void *caller, const void *caller_fp)
{
    return virtual_protect_as<true>(addr, size, prot, old, probe_user, caller, caller_fp);
}
static inline NTSTATUS virtual_protect_untraced(void *addr, SIZE_T size, DWORD prot, DWORD *old, bool probe_user)
{
    NTSTATUS st = virtual_protect_as<false>(addr, size, prot, old, probe_user, nullptr, nullptr);
    if (__builtin_expect(tt_frame_trace != 0 && !st, 0)) tt_frame_count(TT_CALL_PROTECT);
    return st;
}
static inline bool vp_trace_in_cooldown_all(void)
{
    return vm_trace_in_cooldown_ms(&vp_reg_n) &&
           vm_trace_in_cooldown_ms(&vp_exec_n) &&
           vm_trace_in_cooldown_ms(&vp_host_n);
}
/* a macro: the caller's address is only worked out for the trace */
#define VIRTUAL_PROTECT(addr, size, prot, old, probe_user, caller, caller_fp) \
    (__builtin_expect(tt_syscall_record != 0 && !vp_trace_in_cooldown_all(), 0) ? virtual_protect_traced(addr, size, prot, old, probe_user, caller, caller_fp) \
                                                                                : virtual_protect_untraced(addr, size, prot, old, probe_user))
NTSTATUS tt_virtual_protect_nt(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    return VIRTUAL_PROTECT(addr, size, prot, old, false, nullptr, nullptr);
}
NTSTATUS tt_virtual_protect_nt_from(void *addr, SIZE_T size, DWORD prot, DWORD *old, const void *caller)
{
    return VIRTUAL_PROTECT(addr, size, prot, old, false, caller, nullptr);
}
DWORD tt_protect_nt_to_win(NTSTATUS st)
{
    switch ((uint32_t)st) {
    case 0: return 0;
    case 0x80000001u: return 0x80000001u;               /* STATUS_GUARD_PAGE_VIOLATION */
    case 0xC0000005u: return 998;                       /* ERROR_NOACCESS */
    case 0xC0000018u: case 0xC000002Du: return 487;     /* ERROR_INVALID_ADDRESS */
    case 0xC0000045u: case 0xC000004Eu: case 0xC000000Du: return ERROR_INVALID_PARAMETER;
    case 0xC0000022u: return ERROR_ACCESS_DENIED;
    case 0xC0000017u: return ERROR_NOT_ENOUGH_MEMORY;
    case 0xC00000BBu: return 50 /* ERROR_NOT_SUPPORTED */;
    default: return ERROR_INVALID_PARAMETER;
    }
}
/* VirtualProtect's work: 0 or the Win32 error (no TEB needed, as tt_virtual_alloc) */
DWORD tt_virtual_protect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    return tt_protect_nt_to_win(tt_virtual_protect_nt(addr, size, prot, old));
}
static inline void vm_zero_old_wow64(DWORD *o, NTSTATUS st, DWORD prot)
{
#if !TT_64
    /* Win11 WoW64 whNtProtectVirtualMemory zeroes *old on failure when writable, except the PAGE_NOACCESS that
     * refusals report (virtual_protect_as) */
    bool refused = st == (NTSTATUS)0xC000002D || st == (NTSTATUS)0xC000004E || st == (NTSTATUS)0xC00000F2 || st == (NTSTATUS)0xC0000018 ||
                   (st == (NTSTATUS)0xC0000045 && tt_valid_protect_prot(prot) && !((prot & 0x100) && (prot & 0xFF) == 0x01));
    if (o && !refused) { NTSTATUS pst = 0; if (tt_probe_write_range(o, sizeof *o, &pst)) (void)tt_poke(o, (DWORD)0); }
#else
    (void)o; (void)st; (void)prot;
#endif
}
static WINAPI __attribute__((noinline, cold)) BOOL virtual_protect_fail_ms(NTSTATUS st, DWORD *old, DWORD prot)
{
    vm_zero_old_wow64(old, st, prot);
    tt_set_last_nt_error(st);
    return FALSE;
}
static WINAPI __attribute__((noinline)) BOOL virtual_protect_slow_ms(void *addr, SIZE_T size, DWORD prot, DWORD *old, const void *ra, const void *fp)
{
    NTSTATUS st = VIRTUAL_PROTECT(addr, size, prot, old, true, ra, fp);
    if (st) {
        vm_zero_old_wow64(old, st, prot);
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}
/* Pure ms_abi fast path for single-region committed private VirtualProtect / NtProtectVirtualMemory
 * (<=64 KiB, plain non-WC prot): zero SysV calls and zero XMM6-15 spills end-to-end.
 * Returns 0 on success (filling *old_out and optional *out_base / *out_size), 1 to fall back, or < 0 NTSTATUS on mprotect failure. */
WINAPI TT_NOSP NTSTATUS tt_virtual_protect_fast_ms(void *addr, SIZE_T size, DWORD prot,
                                                   DWORD *old_out, void **out_base, SIZE_T *out_size)
{
    const bool trace_ok = !tt_syscall_record ||
                          (vm_trace_in_cooldown_ms(&vp_reg_n) &&
                           (!(prot & 0xF0u) || vm_trace_in_cooldown_ms(&vp_exec_n)));
    if (__builtin_expect(!trace_ok || size == 0 ||
                         prot - 1 >= 0x80 || (prot & (prot - 1)) != 0 ||
                         (prot & 0xFF) == 0x08 || (prot & 0xFF) == 0x80, 0))
        return 1;
    const uintptr_t umax = tt_probe_user_max();
    const uintptr_t raw = (uintptr_t)addr;
    if (__builtin_expect(raw > umax || size > umax - raw + 1 ||
                         raw + size < raw || raw + size > ~(uintptr_t)0 - 0xFFFul, 0))
        return 1;
    uint8_t *a = (uint8_t *)(raw & ~(uintptr_t)0xFFFul);
    const size_t len = ((raw + size + 0xFFFul) & ~(uintptr_t)0xFFFul) - (uintptr_t)a;
    if (__builtin_expect(!len || len > VM_OFFLOCK_MIN, 0)) return 1;
    mem_lock_enter();
    if (__builtin_expect(!vm_busy_overlaps_locked((uintptr_t)a, (uintptr_t)a + len) &&
                         !ws_evict_overlaps_locked_ms((uintptr_t)a, (uintptr_t)a + len), 1)) {
        region_node *n = region_find(a);
        if (__builtin_expect(n && n->r.type == MEM_PRIVATE && n->r.state == MEM_COMMIT &&
                             !(n->r.flags & (1 | 16 | REG_F_SECURED | REG_F_RVIEW | REG_F_WRITE_WATCH | REG_F_COW_OPEN)) &&
                             n->r.base + n->r.size >= a + len &&
                             ((n->r.prot & 0xFF) != 0x01 || (prot & 0xFF) == 0x01 || vm_ws_direct_mode()) &&
                             ((n->r.base == a && n->r.size == len && !vm_should_offlock_locked(len)) ||
                              region_free_count >= REGION_FAULT_SLACK + 4), 1)) {
            const DWORD sp = ((prot & 0xFF) == 0x01) ? prot : (prot | (n->r.alloc_prot & 0x600u));
            const DWORD old_prot = n->r.prot;
            const int old_kprot = win_to_prot_pure(old_prot, false);
            const int new_kprot = win_to_prot_pure(sp, false);
            bool pinned = false;
            uint64_t g0 = 0;
            long mr = 0;
            if (old_kprot != new_kprot) {
                pinned = vm_should_offlock_locked(len) && vm_busy_add_locked((uintptr_t)a, (uintptr_t)a + len);
                if (pinned) {
                    g0 = vm_region_gen;
                    tt_nosuspend_enter();
                    mem_lock_leave(false);
                }
                mr = vm_mprotect_raw(a, len, new_kprot);
                if (pinned) {
                    mem_lock_enter();
                    mem_nosuspend_leave_ms();
                }
            }
            if (__builtin_expect(mr == 0, 1)) {
                if (pinned && __builtin_expect(vm_region_gen != g0, 0)) n = region_find(a);
                if (__builtin_expect(n && n->r.base + n->r.size >= a + len, 1)) {
                    if (pinned && (n->r.base != a || n->r.size != len) &&
                        __builtin_expect(region_free_count < REGION_FAULT_SLACK + 2, 0))
                        region_ensure_slack_ms();
                    region_set_single_locked(n, a, len, sp);
                    if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
                    mem_lock_leave(true);
                    *old_out = old_prot;
                    if (out_base) *out_base = a;
                    if (out_size) *out_size = len;
                    if (__builtin_expect(tt_frame_trace != 0, 0)) tt_frame_count(TT_CALL_PROTECT);
                    return 0;
                }
                if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
            } else {
                if (pinned) vm_busy_remove_locked((uintptr_t)a, (uintptr_t)a + len);
                mem_lock_leave(false);
                const int me = (int)-mr;
                if (__builtin_expect(me == ENOMEM && vm_away_has_pending(), 0)) return 1;
                return me == EACCES ? (NTSTATUS)0xC000004E : me == ENOMEM ? (NTSTATUS)0xC0000017 : (NTSTATUS)0xC000000D;
            }
        }
    }
    mem_lock_leave(false);
    return 1;
}
/* Pure ms_abi fast path for single-region committed private VirtualProtect (<=64 KiB, plain prot):
 * drops mem_lock under vm_busy when contended, with zero SysV calls and zero XMM6-15 spills end-to-end. */
static WINAPI TT_NOSP __attribute__((noipa)) BOOL tt_VirtualProtect(void *addr, SIZE_T size, DWORD prot, DWORD *old)
{
    if (__builtin_expect(old != nullptr && size != 0 && size <= VM_OFFLOCK_MIN &&
                         prot - 1 < 0x80 && !(prot & (prot - 1)) &&
                         (prot & 0xFF) != 0x08 && (prot & 0xFF) != 0x80, 1)) {
        const uintptr_t umax = tt_probe_user_max();
        const uintptr_t raw = (uintptr_t)addr;
        if (__builtin_expect(raw <= umax && size <= umax - raw + 1 &&
                             raw + size >= raw && raw + size <= ~(uintptr_t)0 - 0xFFFul, 1)) {
            NTSTATUS old_st = 0;
            if (__builtin_expect(!tt_probe_write_range(old, sizeof *old, &old_st), 0))
                return virtual_protect_fail_ms(old_st, old, prot);
            DWORD old_prot = 0;
            NTSTATUS st = tt_virtual_protect_fast_ms(addr, size, prot, &old_prot, nullptr, nullptr);
            if (__builtin_expect(st == 0, 1)) {
                (void)tt_poke(old, old_prot);
                return TRUE;
            }
            if (__builtin_expect(st < 0, 0))
                return virtual_protect_fail_ms(st, old, prot);
        }
    }
    return virtual_protect_slow_ms(addr, size, prot, old, __builtin_return_address(0), __builtin_frame_address(0));
}
static WINAPI __attribute__((noinline, cold)) BOOL virtual_protect_ex_slow_ms(HANDLE p, void *a, SIZE_T s, DWORD pr, DWORD *o)
{
    pid_t pid;
    if (NTSTATUS st = tt_vm_target_nt(p, 0x8 /* PROCESS_VM_OPERATION */, &pid)) { vm_zero_old_wow64(o, st, 0); tt_set_last_nt_error(st); return FALSE; }
    if (!pid) return tt_VirtualProtect(a, s, pr, o);
    NTSTATUS pst = 0;
    if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return FALSE; }
    if (!tt_probe_write_range(o, sizeof *o, &pst)) { tt_set_last_nt_error(pst); return FALSE; }
    uint64_t old = 0;
    NTSTATUS st = 0;
    DWORD e = tt_hbroker_vm(pid, TT_VM_PROTECT, (uintptr_t)a, s, 0, pr, 0, &old, NULL, &st);
    DWORD old32 = (DWORD)old;
    if (e) {
        if (old32) tt_protect_put_out(o, &old32, sizeof old32, nullptr, 0, 0);   /* PAGE_NOACCESS: a refusal, as in this process */
        if (!st) st = tt_vm_status(e, TT_VM_PROTECT);
        vm_zero_old_wow64(o, st, pr);
        tt_set_last_nt_error(st);
        return FALSE;
    }
    tt_protect_put_out(o, &old32, sizeof old32, nullptr, 0, pr);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_VirtualProtectEx(HANDLE p, void *a, SIZE_T s, DWORD pr, DWORD *o)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1, 1)) return tt_VirtualProtect(a, s, pr, o);
    return virtual_protect_ex_slow_ms(p, a, s, pr, o);
}

/* host memory [lo, hi) that is no file's image holds a: private, committed, with protection wp. A thread's stack is an
 * allocation of its own. The host's map merges it with whatever private memory lies next to it, and a program that
 * takes the end of the region around its stack pointer for the stack's base reads past the stack into the neighbour
 * (the Boehm collector of Unity's Mono: it faulted in an unmapped page beyond the stack on every collection and never
 * finished the first one, so Unity games hung at start) */
static inline bool thread_live_stack_bounds(const tt_thread *t, uintptr_t *slo_out, uintptr_t *shi_out, uintptr_t *slim_out = nullptr)
{
    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || !teb) return false;
    void *v = nullptr;
    uintptr_t slo = (tt_peek_ptr(teb + TEB_DeallocationStack, &v) && v) ? ((uintptr_t)v & ~(uintptr_t)0xFFF) : 0;
    uintptr_t raw_hi = (tt_peek_ptr(teb + TEB_StackBase, &v) && v) ? (uintptr_t)v : (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
    if (!slo || !raw_hi) return false;
    uintptr_t shi = raw_hi > ~(uintptr_t)0 - 0xFFF ? (~(uintptr_t)0 & ~(uintptr_t)0xFFF) : ((raw_hi + 0xFFF) & ~(uintptr_t)0xFFF);
    if (slo >= shi) return false;
    *slo_out = slo;
    *shi_out = shi;
    if (slim_out) {
        uintptr_t lim = (tt_peek_ptr(teb + TEB_StackLimit, &v) && v) ? (uintptr_t)v : (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
        *slim_out = lim & ~(uintptr_t)0xFFF;
    }
    return true;
}

static void host_private(const void *a, uintptr_t lo, uintptr_t hi, uintptr_t limit, DWORD wp, MEMORY_BASIC_INFORMATION *mbi)
{
    uintptr_t page = (uintptr_t)a & ~(uintptr_t)0xFFF;
    uintptr_t abase = lo, stack_lo = 0, stack_hi = 0, stack_lim = 0;
    bool in_stack = false, guard_armed = false;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            uintptr_t slo = 0, shi = 0, slim = 0;
            if (!thread_live_stack_bounds(t, &slo, &shi, &slim) || shi <= lo || slo >= hi) continue;
            if (page >= slo && page < shi) {
                if (lo < slo) lo = slo;
                if (hi > shi) hi = shi;
                abase = slo; stack_lo = slo; stack_hi = shi; stack_lim = slim;
                uintptr_t sg = (uintptr_t)__atomic_load_n(&t->stack_guard, __ATOMIC_ACQUIRE);
                uintptr_t sge = (uintptr_t)__atomic_load_n(&t->stack_guard_end, __ATOMIC_ACQUIRE);
                guard_armed = (sg != 0 && sg >= stack_lo && sg < stack_hi && sge >= stack_lim);
                in_stack = true;
                break;
            }
            if (page >= shi) { if (lo < shi) lo = abase = shi; }
            else if (hi > slo) hi = slo;
        }
    }
    if (in_stack && guard_armed && stack_lim > stack_lo && stack_lim <= stack_hi) {
        /* Report Win11 thread stack layout: [DeallocationStack, StackLimit - 0x1000) MEM_RESERVE,
         * [StackLimit - 0x1000, StackLimit) MEM_COMMIT | PAGE_READWRITE | PAGE_GUARD,
         * [StackLimit, StackBase) MEM_COMMIT | wp. */
        uintptr_t guard_lo = stack_lim >= stack_lo + 0x1000 ? stack_lim - 0x1000 : stack_lo;
        uintptr_t end_cap = stack_hi < limit ? stack_hi : limit;
        mbi->AllocationBase = (void *)stack_lo;
        mbi->AllocationProtect = 0x04;
        mbi->Type = MEM_PRIVATE;
        if (page < guard_lo) {
            uintptr_t end = guard_lo < end_cap ? guard_lo : end_cap;
            mbi->BaseAddress = (void *)stack_lo;
            mbi->RegionSize = end > stack_lo ? end - stack_lo : 0x1000;
            mbi->State = MEM_RESERVE;
            mbi->Protect = 0;
        } else if (page < stack_lim) {
            uintptr_t end = stack_lim < end_cap ? stack_lim : end_cap;
            mbi->BaseAddress = (void *)guard_lo;
            mbi->RegionSize = end > guard_lo ? end - guard_lo : 0x1000;
            mbi->State = MEM_COMMIT;
            mbi->Protect = 0x104;   /* PAGE_READWRITE | PAGE_GUARD */
        } else {
            if (lo < stack_lim) lo = stack_lim;
            if (hi > end_cap) hi = end_cap;
            mbi->BaseAddress = (void *)lo;
            mbi->RegionSize = hi > lo ? hi - lo : 0x1000;
            mbi->State = (wp == 0x01) ? MEM_RESERVE : MEM_COMMIT;
            mbi->Protect = (wp == 0x01) ? 0 : wp;
        }
        return;
    }
    mbi->BaseAddress = (void *)lo; mbi->AllocationBase = (void *)abase; mbi->RegionSize = hi - lo;
    mbi->State = MEM_COMMIT; mbi->Protect = wp; mbi->AllocationProtect = wp; mbi->Type = MEM_PRIVATE;
    /* Linux PROT_NONE host mappings (pthread stack guard pages, glibc malloc arena reserves, Titania's stack overflow
     * zone) are uncommitted reservations to Windows programs: reporting them MEM_COMMIT + PAGE_NOACCESS makes memory
     * scanners that walk MEM_COMMIT regions fault on them (AION 2 at 0x7fff76ff000). Real PAGE_GUARD pages set on
     * host memory via VirtualProtect are restored to MEM_COMMIT | PAGE_GUARD by hguard in tt_virtual_query. */
    if (wp == 0x01) { mbi->State = MEM_RESERVE; mbi->Protect = 0; }
    if (in_stack) mbi->AllocationProtect = 0x04;
}
static inline bool peek_elf_magic(uintptr_t addr)
{
    uint16_t w0 = 0, w1 = 0;
    return tt_peek_u16((const void *)addr, &w0) && w0 == 0x457Fu &&
           tt_peek_u16((const void *)(addr + 2), &w1) && w1 == 0x464Cu;
}
static inline bool is_kuser_ro(uintptr_t lo, uintptr_t hi)
{
    return lo == (uintptr_t)0x7FFE0000u && hi == (uintptr_t)0x7FFE1000u;
}
static bool overlaps_guest_stack(uintptr_t lo, uintptr_t hi)
{
    bool hit = false;
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        uintptr_t slo = 0, shi = 0;
        if (thread_live_stack_bounds(t, &slo, &shi) && shi > lo && slo < hi) { hit = true; break; }
    }
    return hit;
}
/* the parse of /proc/self/maps, for kernels without PROCMAP_QUERY (query_maps).
 * Non-PE host Linux ELFs (\x7fELF, not in regions[]), non-PE host MAP_PRIVATE files, host MAP_SHARED/special-inode
 * VMAs (except 0x7FFE0000 RO kuser), non-stack anonymous PROT_EXEC JIT slabs, Linux vDSO/vvar/heap/stack, and
 * Titania internal runtime pools are hidden as MEM_FREE with adjacent MEM_FREE holes coalesced up to stop_at. */
static bool query_maps_parse(const void *a, MEMORY_BASIC_INFORMATION *mbi, uintptr_t stop_at)
{
    tt::KeepErrno keep_errno;
    elf_refresh();
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    uintptr_t page = (uintptr_t)a & ~(uintptr_t)0xFFF;
    uintptr_t top = tt_max_app_address() + 1;
    bool in_space = (uintptr_t)a < top;
    uintptr_t limit = in_space ? (stop_at < top ? stop_at : top) : stop_at;
    char perms[8];
    bool found = false;
    unsigned long long ser_ino = 0, ser_dev = 0;
    uintptr_t ser_lo = 0, ser_hi = 0, last_elf_hi = 0;
    bool ser_exec = false, ser_read = false, ser_elf = false, ser_pe = false, in_series = false;
    auto hole = [&](uintptr_t end) {
        if (!in_space) return;
        if (end > limit) end = limit;
        if (end <= page) return;
        mbi->BaseAddress = (void *)page; mbi->AllocationBase = NULL; mbi->RegionSize = end - page;
        mbi->State = MEM_FREE; mbi->Protect = 0x01; mbi->Type = 0; mbi->AllocationProtect = 0;
        found = true;
    };
    uintptr_t scan = page, hhi = 0;
    while (hidden_range_at(scan, &hhi) || elf_span_at(scan, &hhi)) {
        if (hhi >= limit || hhi <= scan) { fclose(f); hole(limit); return found; }
        scan = hhi;
    }
    std::string line_s;
    while (tt_getline_str(f, line_s)) {
        const char *line = line_s.c_str();
        unsigned long long lo_, hi_, off_, ino = 0; unsigned ma, mi; int path_at = 0;
        if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n", &lo_, &hi_, perms, &off_, &ma, &mi, &ino, &path_at) < 7) continue;
        uintptr_t lo = (uintptr_t)lo_, hi = (uintptr_t)hi_;
        if (hi_ > (unsigned long long)~(uintptr_t)0) hi = ~(uintptr_t)0xFFF;
        unsigned long long dev = ((unsigned long long)ma << 32) | mi;
        bool is_memfd = ino && path_at && !strncmp(line + path_at, "/memfd:", 7);
        bool is_vdso = !ino && path_at && (!strncmp(line + path_at, "[vvar", 5) || !strncmp(line + path_at, "[vdso]", 6) ||
                                           !strncmp(line + path_at, "[heap]", 6) || !strncmp(line + path_at, "[stack]", 7));
        bool is_shared = perms[3] == 's';
        bool file = ino && perms[3] == 'p' && path_at && line[path_at] == '/' && !is_memfd &&
                    strncmp(line + path_at, "/dev/", 5) && strncmp(line + path_at, "/SYSV", 5);
        if (!(file && ino == ser_ino && dev == ser_dev && lo == ser_hi)) {
            if (found) break;   /* the series of the mapping asked about has ended */
            ser_ino = file ? ino : 0; ser_dev = file ? dev : 0; ser_lo = lo; ser_exec = false;
            ser_read = file && perms[0] == 'r';
            ser_elf = ser_read && peek_elf_magic(ser_lo);
            uint16_t mz = 0;
            ser_pe = file && !ser_elf && ser_read && tt_peek_u16((const void *)ser_lo, &mz) && mz == 0x5A4D;
        }
        ser_hi = hi; if (file && perms[2] == 'x') ser_exec = true;
        if (file && ser_elf) last_elf_hi = hi;
        if (found) continue;
        if (lo >= limit) { hole(limit); break; }
        bool is_elf_bss = !ino && perms[0] == 'r' && perms[1] == 'w' && perms[2] == '-' && perms[3] == 'p' &&
                          (!path_at || line[path_at] == '\n' || line[path_at] == '\0') && lo == last_elf_hi;
        bool is_anon_exec = !ino && !is_shared && perms[2] == 'x' && !overlaps_guest_stack(lo, hi);
        bool whole_hidden = is_vdso ||
                            ((is_shared || (ino && !file)) && !is_kuser_ro(lo, hi)) ||
                            (file && !ser_pe) || is_elf_bss || is_anon_exec;
        if (whole_hidden || hi <= scan) continue;
        uintptr_t vis_lo = lo > scan ? lo : scan;
        while (vis_lo < hi && (hidden_range_at(vis_lo, &hhi) || elf_span_at(vis_lo, &hhi))) {
            if (hhi >= limit || hhi <= vis_lo) { vis_lo = hi; break; }
            vis_lo = hhi;
        }
        if (vis_lo >= hi) {
            if (hi > scan) scan = hi;
            continue;
        }
        if (vis_lo > page) { hole(vis_lo); break; }
        /* vis_lo == page: page lies in the visible portion of [lo, hi); clip any merged hidden/ELF ranges */
        int p = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) | (perms[2] == 'x' ? PROT_EXEC : 0);
        if (hi > limit) hi = limit;
        hidden_clip_vma(page, &lo, &hi);
        elf_clip_vma(page, &lo, &hi);
        host_private(a, lo, hi, limit, prot_to_win(p), mbi);
        found = true; in_series = file;
        if (!file) break;
    }
    fclose(f);
    if (in_series) {
        uint16_t mz = 0;
        if (ser_exec && ser_read && tt_peek_u16((const void *)ser_lo, &mz) && mz == 0x5A4D) {
            mbi->Type = MEM_IMAGE; mbi->AllocationBase = (void *)ser_lo; mbi->AllocationProtect = 0x80;
        } else {
            mbi->Type = MEM_MAPPED; mbi->AllocationBase = (void *)ser_lo;
        }
    }
    if (!found && in_space) hole(limit);   /* above the last visible mapping */
    return found;
}

/* fall back to /proc/self/maps for memory we did not allocate (host libraries, stacks). Regions end with user
 * space (bug: a free range ran on to the next host mapping beyond it, and an address above the last mapping
 * was an error instead of free). Non-PE host Linux ELFs (including gap-separated PT_LOADs and anonymous .bss),
 * vDSO/vvar, and Titania internal runtime pools are hidden as MEM_FREE with adjacent holes coalesced up to
 * stop_at (never swallowing regions[] entries). */
static bool query_maps(const void *a, MEMORY_BASIC_INFORMATION *mbi, uintptr_t stop_at)
{
    uintptr_t page = (uintptr_t)a & ~(uintptr_t)0xFFF;
    uintptr_t top = tt_max_app_address() + 1;
    bool in_space = (uintptr_t)a < top;
    uintptr_t limit = in_space ? (stop_at < top ? stop_at : top) : stop_at;
    auto free_range = [&](uintptr_t end) {
        if (!in_space) return false;
        if (end > limit) end = limit;
        if (end <= page) return false;
        mbi->BaseAddress = (void *)page; mbi->AllocationBase = NULL; mbi->RegionSize = end - page;
        mbi->State = MEM_FREE; mbi->Protect = 0x01; mbi->Type = 0; mbi->AllocationProtect = 0;
        return true;
    };
    uintptr_t scan = page;
    uint64_t elf_ino = 0, elf_dev = 0;
    for (;;) {
        uintptr_t hhi = 0;
        if (hidden_range_at(scan, &hhi) || elf_span_at(scan, &hhi)) {
            if (hhi >= limit || hhi <= scan) return free_range(limit);
            scan = hhi;
            continue;
        }
        tt_host_vma_info v;
        int r = tt_host_vma(scan, true, &v);
        if (r < 0) return query_maps_parse(a, mbi, stop_at);
        if (!r || v.lo >= limit) {
            if (!r && scan == page && !in_space) return false;
            return free_range(limit);
        }
        bool hidden = v.vdso ||
                      ((v.shared || (v.ino && !v.file)) && !is_kuser_ro(v.lo, v.hi)) ||
                      (!v.file && !v.ino && (v.prot & PROT_EXEC) && !overlaps_guest_stack(v.lo, v.hi));
        uintptr_t slo = v.lo;
        uintptr_t probe_a = v.lo > scan ? v.lo : scan;
        bool exec = (v.prot & PROT_EXEC) != 0;
        bool slo_read = (v.prot & PROT_READ) != 0;
        bool is_pe = false;
        if (!hidden && elf_span_at(probe_a, &hhi)) {
            if (hhi >= limit || hhi <= scan) return free_range(limit);
            scan = hhi;
            continue;
        }
        if (!hidden && v.file) {
            if (elf_ino && v.ino == elf_ino && v.dev == elf_dev) {
                hidden = true;
            } else {
                tt_host_vma_info w;
                while (slo && tt_host_vma(slo - 1, false, &w) > 0 && w.file && w.ino == v.ino && w.dev == v.dev && w.hi == slo) {
                    slo = w.lo; exec |= (w.prot & PROT_EXEC) != 0; slo_read = (w.prot & PROT_READ) != 0;
                }
                if (slo_read && peek_elf_magic(slo)) {
                    elf_refresh();
                    if (elf_span_at(probe_a, &hhi)) {
                        if (hhi >= limit || hhi <= scan) return free_range(limit);
                        scan = hhi;
                        continue;
                    }
                    hidden = true;
                    elf_ino = v.ino; elf_dev = v.dev;
                } else {
                    uint16_t mz = 0;
                    is_pe = slo_read && tt_peek_u16((const void *)slo, &mz) && mz == 0x5A4D;
                    if (is_pe) {
                        non_elf_remember(v.dev, v.ino);
                        if (!exec) {
                            uintptr_t shi = v.hi;
                            while (!exec && tt_host_vma(shi, false, &w) > 0 && w.file && w.ino == v.ino && w.dev == v.dev && w.lo == shi) {
                                shi = w.hi; exec |= (w.prot & PROT_EXEC) != 0;
                            }
                        }
                    } else {
                        if (!non_elf_cached(v.dev, v.ino)) {
                            elf_refresh();
                            if (elf_span_at(probe_a, &hhi)) {
                                if (hhi >= limit || hhi <= scan) return free_range(limit);
                                scan = hhi;
                                continue;
                            }
                            non_elf_remember(v.dev, v.ino);
                        }
                        hidden = true;
                        elf_ino = v.ino; elf_dev = v.dev;
                    }
                }
            }
        } else if (!hidden && !v.ino && (v.prot == (PROT_READ | PROT_WRITE) || v.prot == PROT_NONE) && v.lo > 0) {
            /* Possible anonymous .bss or inter-segment PROT_NONE gap of a newly dlopen()'d host ELF */
            tt_host_vma_info prev;
            if (tt_host_vma(v.lo - 1, false, &prev) > 0 && prev.hi == v.lo && prev.file && !non_elf_cached(prev.dev, prev.ino)) {
                elf_refresh();
                if (elf_span_at(probe_a, &hhi)) {
                    if (hhi >= limit || hhi <= scan) return free_range(limit);
                    scan = hhi;
                    continue;
                }
            }
        }
        if (hidden) {
            if (v.hi >= limit || v.hi <= scan) return free_range(limit);
            scan = v.hi;
            continue;
        }
        if (scan < v.lo) {
            if (hidden_range_at(v.lo, &hhi) || elf_span_at(v.lo, &hhi)) {
                if (hhi >= limit || hhi <= scan) return free_range(limit);
                scan = hhi;
                continue;
            }
            return free_range(v.lo);
        }
        if (page < scan) return free_range(scan);
        uintptr_t lo = v.lo, hi = v.hi > limit ? limit : v.hi;
        hidden_clip_vma(page, &lo, &hi);
        elf_clip_vma(page, &lo, &hi);
        host_private(a, lo, hi, limit, prot_to_win(v.prot), mbi);
        if (v.file) {
            if (is_pe && exec) { mbi->Type = MEM_IMAGE; mbi->AllocationBase = (void *)slo; mbi->AllocationProtect = 0x80; }
            else { mbi->Type = MEM_MAPPED; mbi->AllocationBase = (void *)slo; }
        }
        return true;
    }
}

/* Windows answers for the page asked about: BaseAddress is that page and RegionSize runs from it to the end of
 * the pages with the same attributes; the start of the run is not reported. Bug: the start of the run and its
 * whole size came back, and a program that adds RegionSize to its own page-aligned address overshot by the
 * distance from the start (the Boehm collector of Unity's Mono finds a thread's stack base as "page of the
 * stack pointer + RegionSize": it scanned up to 16 MiB past the stack and hung, see query_maps) */
static void query_from_page(const void *addr, MEMORY_BASIC_INFORMATION *mbi)
{
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF, base = (uintptr_t)mbi->BaseAddress;
    if (page <= base || page - base >= mbi->RegionSize) return;
    mbi->RegionSize -= page - base;
    mbi->BaseAddress = (void *)page;
}
/* Linux 6.13+ / glibc 2.41+ installs pthread stack guard pages with madvise(MADV_GUARD_INSTALL), which puts
 * guard markers in the PTEs without splitting the rw-p VMA. PROCMAP_QUERY and /proc/self/maps still report the
 * entire stack+guard as rw-p (MEM_COMMIT, PAGE_READWRITE), so a scanner walking VirtualQuery faults on the guard
 * page (AION 2 at 0x7fff76ff000). Scan [b, e) for PAGE_IS_GUARD (1 << 8) via PAGEMAP_SCAN: if b itself is guarded,
 * report the guard run as MEM_RESERVE (Protect 0); if a guard run starts higher up, stop the readable run there. */
static void host_guard_scan(MEMORY_BASIC_INFORMATION *mbi)
{
    if (__atomic_load_n(&pagemap_guard_ok, __ATOMIC_ACQUIRE) < 0) return;
    tt::KeepErrno keep_errno;
    int fd = pagemap_open();
    if (fd < 0) return;
    if (!__atomic_load_n(&pagemap_guard_ok, __ATOMIC_ACQUIRE)) {
        uintptr_t probe = (uintptr_t)&pagemap_fd & ~(uintptr_t)0xFFF;
        page_region_ preg = {};
        pm_scan_arg_ parg = {};
        parg.size = sizeof parg; parg.start = probe; parg.end = probe + 0x1000;
        parg.vec = (uint64_t)(uintptr_t)&preg; parg.vec_len = 1;
        parg.category_mask = 1ull << 8; parg.return_mask = 1ull << 8;
        int pr;
        do { pr = ioctl(fd, TT_PAGEMAP_SCAN, &parg); } while (pr < 0 && errno == EINTR);
        if (pr < 0) {
            int pe = errno;
            if (pe == ENOTTY || pe == EINVAL || pe == EOPNOTSUPP || pe == EPERM || pe == EACCES || pe == ENOSYS)
                __atomic_store_n(&pagemap_guard_ok, -1, __ATOMIC_RELEASE);
            return;
        }
        __atomic_store_n(&pagemap_guard_ok, 1, __ATOMIC_RELEASE);
    }
    uintptr_t b = (uintptr_t)mbi->BaseAddress, e = b + mbi->RegionSize;
    if (e <= b) return;
    page_region_ reg = {};
    pm_scan_arg_ arg = {};
    arg.size = sizeof arg; arg.start = b; arg.end = e;
    arg.vec = (uint64_t)(uintptr_t)&reg; arg.vec_len = 1;
    arg.category_mask = 1ull << 8;   /* PAGE_IS_GUARD */
    arg.return_mask = 1ull << 8;
    int r;
    do { r = ioctl(fd, TT_PAGEMAP_SCAN, &arg); } while (r < 0 && errno == EINTR);
    if (r > 0) {
        if (reg.start == b) { mbi->State = MEM_RESERVE; mbi->Protect = 0; mbi->RegionSize = (SIZE_T)(reg.end - b); }
        else if (reg.start > b && reg.start < e) mbi->RegionSize = (SIZE_T)(reg.start - b);
    }
}
/* Coalesce adjacent MEM_FREE spans across vm_pool / query_maps boundaries (e.g. hidden titania ELF /
 * relay_pool ranges bordering a pool) so VirtualQuery never returns two consecutive MEM_FREE regions. */
static uintptr_t extend_free_end(uintptr_t e, uintptr_t top)
{
    while (e < top) {
        mem_lock_enter();
        if (region_find((const void *)e)) { mem_lock_leave(false); break; }
        uintptr_t next_reg = top;
        if (region_node *ub = region_upper_bound(e); ub && (uintptr_t)ub->r.base < next_reg)
            next_reg = (uintptr_t)ub->r.base;
        int pi = vm_npool ? vm_pool_of(e, e + 1) : -1;
        mem_lock_leave(false);
        if (pi >= 0) {
            uintptr_t pe = vm_pool[pi].hi < next_reg ? vm_pool[pi].hi : next_reg;
            if (pe <= e) break;
            e = pe;
            if (e >= next_reg) break;
            continue;
        }
        uintptr_t map_limit = next_reg;
        if (vm_npool) {
            int lo = 0, hi = vm_npool;
            while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= e) lo = m + 1; else hi = m; }
            if (lo < vm_npool && vm_pool[lo].lo < map_limit) map_limit = vm_pool[lo].lo;
        }
        if (map_limit <= e) break;
        MEMORY_BASIC_INFORMATION probe = {};
        if (!query_maps((const void *)e, &probe, map_limit) || probe.State != MEM_FREE) break;
        uintptr_t pe = (uintptr_t)probe.BaseAddress + probe.RegionSize;
        if (pe > map_limit) pe = map_limit;
        if (pe <= e) break;
        e = pe;
        if (e >= next_reg) break;
    }
    return e;
}
/* VirtualQuery's work, the error in *err (no TEB needed, as tt_virtual_alloc) */
/* Anti-cheat WorkingSet shared/private parity: true for MEM_PRIVATE, COW-privatized pages (r.flags & 64),
 * or writable MEM_IMAGE pages (PAGE_READWRITE / PAGE_EXECUTE_READWRITE). */
bool tt_vm_page_is_private(const void *va)
{
    bool priv = false, open = false;
    auto look = [&] {
        region_node *n = region_find(va);
        if (n) {
            open = cow_open(rload(n->r));
            DWORD type = rget(n->r.type);
            DWORD bp = rget(n->r.prot) & 0xFFu;
            uint8_t fl = rget(n->r.flags);
            priv = (type == MEM_PRIVATE) || ((fl & 64u) != 0) ||
                   (type == MEM_IMAGE && (bp == 0x04u /* PAGE_READWRITE */ || bp == 0x40u /* PAGE_EXECUTE_READWRITE */));
        } else {
            priv = false;
        }
        return !open;
    };
    if (!vm_read(look)) {
        mem_lock_enter();
        bool did_cow = cow_ever_open();
        if (did_cow) cow_close_locked((uintptr_t)va, (uintptr_t)va + 1);
        look();
        mem_lock_leave(did_cow);
    }
    return priv;
}

struct vm_vq_cache_t {
    uint64_t gen;
    uintptr_t lo, hi;
    void *alloc_base;
    DWORD alloc_prot, state, prot, type;
    bool is_static;
    bool busy;
};
static __thread vm_vq_cache_t vm_vq_cache;
static SIZE_T virtual_query_impl(const void *addr, void *mbi_, SIZE_T len, DWORD *err, bool *cacheable)
{
    if (cacheable) *cacheable = false;
    MEMORY_BASIC_INFORMATION *mbi = (MEMORY_BASIC_INFORMATION *)mbi_;
    *err = 0;
    if (len < sizeof *mbi) { *err = (24 /* ERROR_BAD_LENGTH: STATUS_INFO_LENGTH_MISMATCH (bug: ERROR_INSUFFICIENT_BUFFER) */); return 0; }
    if (!mbi) { *err = ERROR_NOACCESS; return 0; }
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    if (__builtin_expect(!vm_vq_cache.busy, 1)) {
        vm_vq_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(vm_vq_cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && vm_vq_cache.gen == g0 && page >= vm_vq_cache.lo && page < vm_vq_cache.hi;
        MEMORY_BASIC_INFORMATION q = {};
        if (__builtin_expect(hit, 1)) {
            q.BaseAddress = (void *)page;
            q.AllocationBase = vm_vq_cache.alloc_base;
            q.AllocationProtect = vm_vq_cache.alloc_prot;
            q.RegionSize = (SIZE_T)(vm_vq_cache.hi - page);
            q.State = vm_vq_cache.state;
            q.Protect = vm_vq_cache.prot;
            q.Type = vm_vq_cache.type;
        }
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.busy = false;
        if (__builtin_expect(hit, 1)) {
            memcpy(mbi, &q, sizeof q);
            if (cacheable) *cacheable = true;
            return sizeof *mbi;
        }
    }
    memset(mbi, 0, sizeof *mbi);
    tt_lazy_export_dir(addr, 1);   /* not "no access" for a builtin's export directory that was never read */
    /* the table's answer, without mem_lock unless a reserve view must catch up: 1 a region, 2 a freed tombstone,
     * 3 a pool's free range (pool_e: its end, hit_reg: a region ends it), 0 none (next_reg: the next region above) */
    int kind = 0; uintptr_t next_reg = ~(uintptr_t)0, pool_e = 0; bool hit_reg = false;
    uintptr_t cache_lo = 0, cache_hi = 0; uint64_t g_snap = 0, gs_snap = 0; bool cache_ok = false;
    bool is_rview = false, did_mut = false;
    MEMORY_BASIC_INFORMATION q;   /* filled under mem_lock, copied to the caller's buffer after it (a fault there must not hold the lock) */
    auto look = [&](bool locked) -> bool {
    again:
        q = {};   /* (a retried vm_read may have filled it) */
        cache_ok = false;
        is_rview = false;
        if (!locked) {
            g_snap = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
            gs_snap = __atomic_load_n(&vm_static_gen, __ATOMIC_ACQUIRE);
        }
        region_node *n = region_find(addr);
        if (n && !locked && (rget(n->r.flags) & REG_F_RVIEW)) return false;
        if (locked && n && (n->r.flags & REG_F_RVIEW)) { n = rview_sync_at(addr, n); did_mut = true; }   /* pages of a SEC_RESERVE view that another view committed since: committed here too */
        if (n) {
            /* Windows: from the page asked about to the end of the run of pages with the same attributes in this
             * allocation. Bug: the table's entry was reported: its start as BaseAddress, and one piece of a run
             * that VirtualProtect or a guard fault had split. */
            region r = rload(n->r);
            if (__builtin_expect(cow_open(r), 0)) {
                if (!locked) return false;
                cow_close_locked((uintptr_t)r.base, (uintptr_t)r.base + r.size);
                did_mut = true;
                goto again;
            }
            is_rview = (r.flags & REG_F_RVIEW) != 0;
            uint8_t *end = r.base + r.size;
            q.BaseAddress = (void *)page;
            if (r.flags & 16) {   /* freed range whose re-reservation failed (poisoned tombstone): free to the program */
                q.RegionSize = (SIZE_T)(end - (uint8_t *)page); q.State = MEM_FREE; q.Protect = 0x01;
                kind = 2;
                return true;
            }
            /* a SEC_COMMIT file's reserve view whose section has not changed: its reserved pages read committed */
            int rk = locked && (r.flags & REG_F_RVIEW) ? rview_find(addr) : -1;
            bool tail = rk >= 0 && rviews[rk].sec->tail_gen && rviews[rk].sec->gen == rviews[rk].sec->tail_gen;
            auto st_of = [&](const region &x) -> DWORD { return tail && x.state == MEM_RESERVE ? (DWORD)MEM_COMMIT : x.state; };
            auto pr_of = [&](const region &x) -> DWORD { return tail && x.state == MEM_RESERVE ? rviews[rk].prot : x.prot; };
            int steps = 0;   /* (bounded for a racing vm_read; a run this long is reported in parts) */
            for (region_node *k = region_next(n); k && ++steps < 4096; k = region_next(k)) {
                region kr = rload(k->r);
                if (__builtin_expect(cow_open(kr), 0)) {
                    if (!locked) return false;
                    cow_close_locked((uintptr_t)kr.base, (uintptr_t)kr.base + kr.size);
                    did_mut = true;
                    goto again;
                }
                if (kr.base != end || kr.alloc_base != r.alloc_base || st_of(kr) != st_of(r) ||
                    kr.type != r.type || (st_of(r) == MEM_COMMIT && pr_of(kr) != pr_of(r))) break;
                if (kr.flags & REG_F_RVIEW) is_rview = true;
                end = kr.base + kr.size;
            }
            q.AllocationBase = r.alloc_base; q.AllocationProtect = r.alloc_prot;
            q.RegionSize = (SIZE_T)(end - (uint8_t *)page); q.State = st_of(r); q.Protect = q.State == MEM_COMMIT ? pr_of(r) : 0; q.Type = r.type;
            if (!locked && !is_rview && !(r.type == MEM_IMAGE && (r.flags & 4)) && steps < 4096) {
                cache_lo = (uintptr_t)r.base;
                cache_hi = (uintptr_t)end;
                cache_ok = true;
            }
            kind = 1;
            return true;
        }
        /* Do not report phantom MEM_FREE while an off-lock pool/unmap syscall owns [page, page + 4096). */
        if (__builtin_expect(__atomic_load_n(&nvm_busy, __ATOMIC_RELAXED) != 0, 0)) {
            if (!locked) {
                if (vm_busy_overlaps_locked(page, page + 4096)) return false;
            } else if (vm_busy_wait_locked(page, page + 4096)) {
                goto again;
            }
        }
        /* inside a pool and no region: free, up to the next region or the pool's end (coalesced with any adjacent
         * MEM_FREE span across the pool boundary). */
        hit_reg = false; next_reg = ~(uintptr_t)0;
        if (int pi = vm_npool ? vm_pool_of((uintptr_t)addr, (uintptr_t)addr + 1) : -1; pi >= 0) {
            uintptr_t top = tt_max_app_address() + 1;
            pool_e = vm_pool[pi].hi;
            if (pool_e > top) pool_e = top;
            if (region_node *ub = region_upper_bound(page); ub) {
                uintptr_t ub_base = (uintptr_t)rget(ub->r.base);
                if (ub_base < pool_e) { pool_e = ub_base; hit_reg = true; }
            }
            kind = 3;
            return true;
        }
        if (region_node *ub = region_upper_bound(page)) next_reg = (uintptr_t)rget(ub->r.base);
        kind = 0;
        return true;
    };
    if (!vm_read([&] { return look(false); })) { mem_lock_enter(); did_mut = false; look(true); mem_lock_leave(did_mut); }
    const bool is_st = region_is_static(q.Type, q.Protect);
    const uint64_t use_gen = is_st ? gs_snap : g_snap;
    if (kind == 1 && cache_ok && !(use_gen & 1) && cache_lo <= page && page < cache_hi &&
        __atomic_load_n(is_st ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE) == use_gen && !vm_vq_cache.busy) {
        vm_vq_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        vm_vq_cache.gen = 0;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.lo = cache_lo;
        vm_vq_cache.hi = cache_hi;
        vm_vq_cache.alloc_base = q.AllocationBase;
        vm_vq_cache.alloc_prot = q.AllocationProtect;
        vm_vq_cache.state = q.State;
        vm_vq_cache.prot = q.Protect;
        vm_vq_cache.type = q.Type;
        vm_vq_cache.is_static = is_st;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.gen = use_gen;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.busy = false;
    }
    memcpy(mbi, &q, sizeof q);
    if (kind == 1) query_from_page(addr, mbi);
    if (kind == 1 || kind == 2) {
        if (cacheable) *cacheable = (kind == 2) || !is_rview;
        return sizeof *mbi;
    }
    if (kind == 3) {
        uintptr_t top = tt_max_app_address() + 1;
        if (!hit_reg && pool_e < top) pool_e = extend_free_end(pool_e, top);
        mbi->BaseAddress = (void *)page; mbi->RegionSize = pool_e - page; mbi->State = MEM_FREE; mbi->Protect = 0x01;
        if (cacheable) *cacheable = hit_reg;   /* strictly inside vm_pool[pi], never crossing into untracked query_maps */
        return sizeof *mbi;
    }
    /* Bug: addresses beyond user space were answered from the host's mappings (the reservation that keeps a
     * 32-bit program below 2 GiB showed as committed memory); Windows fails with ERROR_INVALID_PARAMETER, which
     * is how programs that walk their address space with VirtualQuery find its end. */
    uintptr_t max = tt_max_app_address();
    /* Win11 26100, a 32-bit program below 2 GiB: the rest of the 4 GiB is one reserved region, but the query of its first
     * page fails (bug: the 64 KiB after the limit were reported as reserved, for every kind of program) */
    if (!TT_64 && max < 0x80000000u && page > max + 1 && page < 0xFFFF0000u) {
        mbi->BaseAddress = (void *)page; mbi->AllocationBase = (void *)(max + 1); mbi->AllocationProtect = 0x02;
        mbi->RegionSize = 0xFFFF0000u - page; mbi->State = MEM_RESERVE; mbi->Protect = 0; mbi->Type = MEM_PRIVATE;
        return sizeof *mbi;
    }
    if (beyond_user_space(addr) || !query_maps(addr, mbi, next_reg)) { *err = (ERROR_INVALID_PARAMETER); return 0; }
    if (vm_npool) {   /* the kernel lists a pool's reservation and what borders it as one mapping: the pools are answered above */
        uintptr_t a = (uintptr_t)addr, b = (uintptr_t)mbi->BaseAddress, e = b + mbi->RegionSize;
        int lo = 0, hi = vm_npool;
        while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= a) lo = m + 1; else hi = m; }
        if (lo < vm_npool && vm_pool[lo].lo < e) e = vm_pool[lo].lo;
        if (lo > 0 && vm_pool[lo - 1].hi > b) b = vm_pool[lo - 1].hi;
        if (mbi->AllocationBase == mbi->BaseAddress && mbi->Type == MEM_PRIVATE) mbi->AllocationBase = (void *)b;
        mbi->BaseAddress = (void *)b; mbi->RegionSize = e - b;
    }
    query_from_page(addr, mbi);
    if (mbi->State == MEM_FREE) {
        uintptr_t b = (uintptr_t)mbi->BaseAddress, e = b + mbi->RegionSize, top = max + 1;
        if (e > top) e = top;
        if (e < top) e = extend_free_end(e, top);
        mbi->RegionSize = e - b;
    }
    if (mbi->State == MEM_COMMIT && mbi->Type == MEM_PRIVATE && !(mbi->Protect & 0x100)) host_guard_scan(mbi);
    if (mbi->State != MEM_FREE && (__atomic_load_n(&vm_host_guards, __ATOMIC_ACQUIRE) != 0 || __atomic_load_n(&vm_host_noacc, __ATOMIC_ACQUIRE) != 0)) {
        /* PAGE_GUARD or guest-applied PAGE_NOACCESS on host memory (heap block, stack): committed with
         * its tracked protection to the end of the range. */
        const uintptr_t b = (uintptr_t)mbi->BaseAddress, e0 = b + mbi->RegionSize;
        uintptr_t e; DWORD state, prot;
        auto look_host = [&] {
            e = e0; state = mbi->State; prot = mbi->Protect;
            const auto *hgs = __atomic_load_n(&hguard_tab.cur, __ATOMIC_ACQUIRE);
            const auto *hns = __atomic_load_n(&hnoacc_tab.cur, __ATOMIC_ACQUIRE);
            const host_guard *hg = hgs->items;
            const host_noacc *hn = hns->items;
            int nhg = rget(nhguard);
            if (nhg > hgs->cap) nhg = hgs->cap;
            int nhn = rget(nhnoacc);
            if (nhn > hns->cap) nhn = hns->cap;
            int ihg = nhg ? span_lower_bound_hi(hg, nhg, b) : 0;
            if (ihg < nhg) {
                uintptr_t lo = rget(hg[ihg].lo), hi = rget(hg[ihg].hi);
                if (b >= lo && b < hi) {
                    if (hi < e) e = hi;
                    state = MEM_COMMIT; prot = rget(hg[ihg].prot) | 0x100;
                    return true;
                }
                if (lo > b && lo < e) e = lo;
            }
            int ihn = nhn ? span_lower_bound_hi(hn, nhn, b) : 0;
            if (ihn < nhn) {
                uintptr_t lo = rget(hn[ihn].lo), hi = rget(hn[ihn].hi);
                if (b >= lo && b < hi) {
                    if (hi < e) e = hi;
                    state = MEM_COMMIT; prot = 0x01;
                    return true;
                }
                if (lo > b && lo < e) e = lo;
            }
            return true;
        };
        if (!vm_read(look_host)) { mem_lock_enter(); look_host(); mem_lock_leave(false); }
        mbi->State = state; mbi->Protect = prot; mbi->RegionSize = e - b;
    }
    return sizeof *mbi;
}
SIZE_T tt_virtual_query(const void *addr, void *mbi_, SIZE_T len, DWORD *err)
{
    return virtual_query_impl(addr, mbi_, len, err, nullptr);
}
extern "C" { extern __attribute__((visibility("hidden"))) void *tt_instr_callback; }   /* instrcb.cpp */
static inline bool vm_prot_code_callable(DWORD state, DWORD prot, DWORD alloc_prot)
{
    if (state != MEM_COMMIT || (prot & 0x100u)) return false;
    if ((prot & 0xF0u) != 0) return true;
    /* Denuvo on-demand decryption: cold code pages in an originally-executable allocation
     * stay MEM_COMMIT | PAGE_NOACCESS until fault-decrypted via ProcessInstrumentationCallback. */
    return prot == 0x01u /* PAGE_NOACCESS */ && (alloc_prot & 0xF0u) != 0 &&
           __atomic_load_n(&tt_instr_callback, __ATOMIC_ACQUIRE) != nullptr;
}
[[gnu::noinline]] static bool vm_code_executable_slow(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    DWORD err = 0;
    return virtual_query_impl(p, &mbi, sizeof(mbi), &err, nullptr) >= sizeof(mbi) &&
           vm_prot_code_callable(mbi.State, mbi.Protect, mbi.AllocationProtect);
}
bool tt_vm_code_executable(const void *p)
{
    if (!p) return false;
    const uintptr_t page = (uintptr_t)p & ~(uintptr_t)0xFFF;
    if (__builtin_expect(!vm_vq_cache.busy, 1)) {
        vm_vq_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(vm_vq_cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && vm_vq_cache.gen == g0 && page >= vm_vq_cache.lo && page < vm_vq_cache.hi;
        const DWORD state = vm_vq_cache.state;
        const DWORD prot = vm_vq_cache.prot;
        const DWORD alloc_prot = vm_vq_cache.alloc_prot;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.busy = false;
        if (__builtin_expect(hit, 1))
            return vm_prot_code_callable(state, prot, alloc_prot);
    }
    return vm_code_executable_slow(p);
}
/* Batched sequential VirtualQuery for cross-process TT_VM_QUERY (ANTI-13): fills up to max_n consecutive
 * vm_gen-tracked regions starting at addr, tagged with a consistent vm_gen snapshot (0 if entry 0 is not
 * vm_gen-tracked, e.g. SEC_RESERVE rview or query_maps, or if vm_gen changed mid-walk). */
uint32_t tt_virtual_query_batch(const void *addr, tt_vm_mbi *out, uint32_t max_n, uint32_t *priv_mask, uint64_t *gen_out, DWORD *err)
{
    if (!out || !max_n) { if (err) *err = ERROR_INVALID_PARAMETER; return 0; }
    if (!__atomic_load_n(&vm_gen_page, __ATOMIC_ACQUIRE)) tt_vm_gen_fd();
    uint64_t *gp = __atomic_load_n(&vm_gen_page, __ATOMIC_ACQUIRE);
    uint64_t g0 = gp ? __atomic_load_n(gp, __ATOMIC_ACQUIRE) : 0;
    MEMORY_BASIC_INFORMATION mb;
    DWORD e0 = 0;
    bool c0 = false;
    if (!virtual_query_impl(addr, &mb, sizeof mb, &e0, &c0)) {
        if (err) *err = e0 ? e0 : ERROR_INVALID_PARAMETER;
        return 0;
    }
    auto store_mbi = [](tt_vm_mbi &dst, const MEMORY_BASIC_INFORMATION &s) {
        dst.base = (uintptr_t)s.BaseAddress;
        dst.alloc_base = (uintptr_t)s.AllocationBase;
        dst.size = s.RegionSize;
        dst.alloc_prot = s.AllocationProtect;
        dst.state = s.State;
        dst.protect = s.Protect;
        dst.type = s.Type;
    };
    store_mbi(out[0], mb);
    uint32_t pmask = tt_vm_page_is_private(addr) ? 1u : 0u;
    uint32_t n = 1;
    if (!c0) {
        g0 = 0;   /* entry 0 is rview or untracked query_maps: never cache */
    } else if (g0 && max_n > 1) {
        const uintptr_t max_addr = tt_max_app_address();
        while (n < max_n) {
            uintptr_t b = (uintptr_t)mb.BaseAddress;
            SIZE_T sz = mb.RegionSize;
            if (!sz || sz > ~(uintptr_t)0 - b) break;
            uintptr_t next = b + sz;
            if (next > max_addr) break;
            DWORD e2 = 0;
            bool cn = false;
            if (!virtual_query_impl((const void *)next, &mb, sizeof mb, &e2, &cn) || !cn) break;
            store_mbi(out[n], mb);
            if (n < 32 && tt_vm_page_is_private((const void *)next)) pmask |= 1u << n;
            n++;
        }
        if (__atomic_load_n(gp, __ATOMIC_ACQUIRE) != g0) {
            n = 1;
            g0 = 0;
        }
    }
    if (priv_mask) *priv_mask = pmask;
    if (gen_out) *gen_out = g0;
    return n;
}
/* Single-pass AVL walk + vm_region_gen-validated thread_local cache for the whole allocation
 * containing addr (NtQueryVirtualMemory cls=3/5/6 and hbroker TT_VM_REGION).
 * Returns: 1 = found, 0 = MEM_FREE (STATUS_INVALID_ADDRESS), -1 = invalid/out-of-range (STATUS_INVALID_PARAMETER). */
int tt_virtual_query_region(const void *addr, void **alloc_base, DWORD *alloc_prot,
                            DWORD *type, SIZE_T *region_size, SIZE_T *commit_size)
{
    struct reg_cache_t { uint64_t gen; uintptr_t ab; SIZE_T size, commit; DWORD ap, tp; bool is_static; bool busy; };
    static __thread reg_cache_t cache;
    uintptr_t a = (uintptr_t)addr;
    if (__builtin_expect(!cache.busy, 1)) {
        cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && cache.gen == g0 && a >= cache.ab && a - cache.ab < cache.size;
        const uintptr_t cab = cache.ab;
        const SIZE_T csz_r = cache.size, csz_c = cache.commit;
        const DWORD cap = cache.ap, ctp = cache.tp;
        __atomic_signal_fence(__ATOMIC_RELEASE);
        cache.busy = false;
        if (hit) {
            if (alloc_base) *alloc_base = (void *)cab;
            if (alloc_prot) *alloc_prot = cap;
            if (type) *type = ctp;
            if (region_size) *region_size = csz_r;
            if (commit_size) *commit_size = csz_c;
            return 1;
        }
    }
    int kind = 0;   /* 1: AVL region, 2: tombstone (MEM_FREE), 0: host/free/rview fallback */
    void *ab = nullptr; DWORD ap = 0, tp = 0; SIZE_T rsz = 0, csz = 0;
    uint64_t g_snap = 0, gs_snap = 0;
    auto look = [&](bool locked) -> bool {
    again:
        kind = 0; ab = nullptr; ap = 0; tp = 0; rsz = 0; csz = 0;
        if (!locked) {
            g_snap = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
            gs_snap = __atomic_load_n(&vm_static_gen, __ATOMIC_ACQUIRE);
        }
        region_node *n = region_find(addr);
        if (!n) {
            if (__builtin_expect(__atomic_load_n(&nvm_busy, __ATOMIC_RELAXED) != 0, 0)) {
                uintptr_t pg = a & ~(uintptr_t)0xFFF;
                if (!locked) {
                    if (vm_busy_overlaps_locked(pg, pg + 4096)) return false;
                } else if (vm_busy_wait_locked(pg, pg + 4096)) {
                    goto again;
                }
            }
            return true;
        }
        region nr = rload(n->r);
        if (nr.flags & 16) { kind = 2; return true; }
        if (nr.flags & REG_F_RVIEW) return true;
        ab = nr.alloc_base; ap = nr.alloc_prot; tp = nr.type;
        region_node *k = (nr.base == (uint8_t *)ab) ? n : region_find(ab);
        uint8_t *cur = (uint8_t *)ab;
        int steps = 0;
        while (k) {
            if (!locked && ++steps > 65536) return false;
            region r = rload(k->r);
            if (r.base != cur || r.alloc_base != ab || (r.flags & 16) || r.state == MEM_FREE || !r.size) break;
            rsz += r.size;
            if (r.state == MEM_COMMIT) csz += r.size;
            uintptr_t next = (uintptr_t)r.base + r.size;
            if (next <= (uintptr_t)cur) break;
            cur = (uint8_t *)next;
            k = region_next(k);
        }
        kind = 1;
        return true;
    };
    if (!vm_read([&] { return look(false); })) {
        mem_lock_enter();
        look(true);
        g_snap = vm_region_gen;
        gs_snap = vm_static_gen;
        mem_lock_leave(false);
    }
    if (kind == 2) return 0;
    if (kind == 1) {
        const bool is_st = tp != MEM_PRIVATE;   /* whole-allocation commit_size: only non-private allocations stay invariant across private RW churn */
        const uint64_t use_gen = is_st ? gs_snap : g_snap;
        if (!(use_gen & 1) && rsz && a >= (uintptr_t)ab && a - (uintptr_t)ab < rsz &&
            __atomic_load_n(is_st ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE) == use_gen && !cache.busy) {
            cache.busy = true;
            __atomic_signal_fence(__ATOMIC_ACQ_REL);
            cache.gen = 0;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            cache.ab = (uintptr_t)ab;
            cache.size = rsz;
            cache.commit = csz;
            cache.ap = ap;
            cache.tp = tp;
            cache.is_static = is_st;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            cache.gen = use_gen;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            cache.busy = false;
        }
        if (alloc_base) *alloc_base = ab;
        if (alloc_prot) *alloc_prot = ap;
        if (type) *type = tp;
        if (region_size) *region_size = rsz;
        if (commit_size) *commit_size = csz;
        return 1;
    }
    MEMORY_BASIC_INFORMATION m;
    DWORD vq_err = 0;
    if (!tt_virtual_query(addr, &m, sizeof m, &vq_err)) return -1;
    if (m.State == MEM_FREE) return 0;
    ab = m.AllocationBase; ap = m.AllocationProtect; tp = m.Type;
    for (uintptr_t at = (uintptr_t)ab; tt_virtual_query((void *)at, &m, sizeof m, &vq_err) && m.AllocationBase == ab && m.State != MEM_FREE && m.RegionSize; ) {
        rsz += m.RegionSize;
        if (m.State == MEM_COMMIT) csz += m.RegionSize;
        uintptr_t next = (uintptr_t)m.BaseAddress + m.RegionSize;
        if (next <= at) break;
        at = next;
    }
    if (alloc_base) *alloc_base = ab;
    if (alloc_prot) *alloc_prot = ap;
    if (type) *type = tp;
    if (region_size) *region_size = rsz;
    if (commit_size) *commit_size = csz;
    return 1;
}
static bool vm_self_read(const void *src, void *dst, size_t n)
{
    struct iovec l = { dst, n }, r = { const_cast<void *>(src), n };
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0) == (ssize_t)n;
}
/* Fault-safe, PAGE_GUARD-preserving inspection of an in-image builtin PE .text thunk:
 * reads thunk bytes and .data slot solely via process_vm_readv (never faults on PAGE_NOACCESS
 * and never triggers tt_vm_fault / consumes PAGE_GUARD). */
#ifdef __x86_64__
extern "C" const uint8_t tt_nt_win64_thunk_head[TT_BUILTIN_THUNK_HEAD_LEN];
#endif
static bool is_builtin_pe_thunk_safe(const void *addr, uintptr_t mod_base, size_t mod_size)
{
    static_assert(sizeof tt_builtin_thunk_head == TT_BUILTIN_THUNK_HEAD_LEN, "builtin PE thunk head size");
    uint8_t b[TT_BUILTIN_THUNK_HEAD_LEN + 6];
    if (!vm_self_read(addr, b, sizeof b)) return false;
    bool head_ok = memcmp(b, tt_builtin_thunk_head, TT_BUILTIN_THUNK_HEAD_LEN) == 0;
#ifdef __x86_64__
    if (!head_ok) head_ok = memcmp(b, tt_nt_win64_thunk_head, TT_BUILTIN_THUNK_HEAD_LEN) == 0;
#else
    if (!head_ok && b[0] == 0xB8) {
        head_ok = true;
        for (size_t i = 5; i < TT_BUILTIN_THUNK_HEAD_LEN; i++) if (b[i] != 0x90) { head_ok = false; break; }
    }
#endif
    if (!head_ok) return false;
    uintptr_t slot = 0;
#ifdef __x86_64__
    if (b[TT_BUILTIN_THUNK_HEAD_LEN] == 0xE8) {
        int32_t rel = 0;
        memcpy(&rel, b + TT_BUILTIN_THUNK_HEAD_LEN + 1, 4);
        uintptr_t disp_pc = (uintptr_t)addr + TT_BUILTIN_THUNK_HEAD_LEN + 5 + (intptr_t)rel;
        uint8_t dp[32];
        int64_t at = 0;
        if (disp_pc < mod_base || mod_size < sizeof dp || disp_pc > mod_base + mod_size - sizeof dp) return false;
        if (!vm_self_read((const void *)disp_pc, dp, sizeof dp) ||
            !tt::x64_thunk_slot(dp, (int64_t)disp_pc, (int64_t)(uintptr_t)addr + TT_BUILTIN_THUNK_HEAD_LEN + 5, &at)) return false;
        slot = (uintptr_t)at;
    } else if (b[TT_BUILTIN_THUNK_HEAD_LEN] == 0xFF && b[TT_BUILTIN_THUNK_HEAD_LEN + 1] == 0x25) {
        int32_t disp = 0;
        memcpy(&disp, b + TT_BUILTIN_THUNK_HEAD_LEN + 2, 4);
        slot = (uintptr_t)addr + TT_BUILTIN_THUNK_HEAD_LEN + 6 + (intptr_t)disp;
    } else {
        return false;
    }
#else
    if (b[TT_BUILTIN_THUNK_HEAD_LEN] != 0xFF || b[TT_BUILTIN_THUNK_HEAD_LEN + 1] != 0x25) return false;
    uint32_t abs_slot = 0;
    memcpy(&abs_slot, b + TT_BUILTIN_THUNK_HEAD_LEN + 2, 4);
    slot = (uintptr_t)abs_slot;
#endif
    if (slot < mod_base || mod_size < sizeof(void *) || slot > mod_base + mod_size - sizeof(void *))
        return false;
    const void *target = nullptr;
    if (!vm_self_read((const void *)slot, &target, sizeof target) || !target) return false;
    if (tt_code_is_titania(target)) return true;
    /* Under TITANIA_RELAY=1 the .data slot holds a relay trampoline (outside every PE module):
     * only call tt_builtin_thunk_target when target is outside all PE modules so it only
     * runs metadata-only relay_lookup without dereferencing guest memory. */
    bool target_in_mod = tt::with_module_by_addr(target, [](tt_module *m) { return m != nullptr; });
    if (!target_in_mod) {
        const void *real = tt_builtin_thunk_target(target);
        if (real != target && tt_code_is_titania(real)) return true;
    }
    return false;
}
static __attribute__((noinline, cold)) void tt_trace_vm_builtin_probe(const char *api, const void *addr, const void *caller)
{
    void tt_trace_builtin_probe(const char *, const void *, const void *);
    void tt_code_name(const void *, char *, size_t);
    if (tt_code_is_titania(caller)) return;
    /* Direct titania ELF / TITANIA_RELAY trampoline probes (outside every module image). */
    tt_trace_builtin_probe(api, addr, caller);
    /* In-image builtin PE .text thunks (universal compact builtin EATs, e.g. gdi32.dll+0x...). */
    static int thunk_n;
    if (__atomic_load_n(&thunk_n, __ATOMIC_RELAXED) >= 50) return;
    uintptr_t mod_base = 0;
    size_t mod_size = 0;
    bool in_builtin = tt::with_module_by_addr(addr, [&](tt_module *m) {
        if (!m || !m->builtin) return false;
        mod_base = (uintptr_t)m->base;
        mod_size = m->size;
        return true;
    });
    if (in_builtin && is_builtin_pe_thunk_safe(addr, mod_base, mod_size)) {
        if (__atomic_fetch_add(&thunk_n, 1, __ATOMIC_RELAXED) < 50) {
            char c[96], a[96];
            tt_code_name(caller, c, sizeof c);
            tt_code_name(addr, a, sizeof a);
            tt_log("%s(%s) from %s: an address of a builtin function (in-image thunk)\n", api, a, c);
        }
    }
}
void tt_trace_query_vm_ok(const char *api, HANDLE p, const void *base, int cls, const void *buf, SIZE_T len,
                          const SIZE_T *ret, const void *ra);   /* ntdll.cpp */
static __attribute__((noinline, cold)) void trace_vquery(const char *api, HANDLE p, const void *addr, const MEMORY_BASIC_INFORMATION *mbi, SIZE_T r, const void *ra)
{
    if (!r || mbi->Type != MEM_PRIVATE) tt_trace_vm_builtin_probe(api, addr, ra);
    if (r && tt_debug >= 2) tt_trace_query_vm_ok(api, p, addr, 0, mbi, sizeof *mbi, nullptr, ra);
}
static WINAPI __attribute__((noinline)) SIZE_T virtual_query_slow_ms(const void *addr, void *mbi_, SIZE_T len, DWORD *err)
{
    return tt_virtual_query(addr, mbi_, len, err);
}
/* Pure ms_abi fast path for VirtualQuery / VirtualQueryEx / NtQueryVirtualMemory(cls=0) (HPP-4):
 * handles per-thread vm_vq_cache hits AND lockless vm_read region hits with zero SysV calls and
 * zero XMM6-15 spills on x64; falls back to virtual_query_slow_ms for builtin images, rviews, cow, or host VMAs. */
extern "C" WINAPI __attribute__((no_stack_protector)) SIZE_T tt_virtual_query_ms(const void *addr, void *mbi_, SIZE_T len, DWORD *err)
{
    MEMORY_BASIC_INFORMATION *mbi = (MEMORY_BASIC_INFORMATION *)mbi_;
    *err = 0;
    if (__builtin_expect(len < sizeof *mbi, 0)) { *err = 24; return 0; }
    if (__builtin_expect(!mbi, 0)) { *err = ERROR_NOACCESS; return 0; }
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    if (__builtin_expect(!vm_vq_cache.busy, 1)) {
        vm_vq_cache.busy = true;
        __atomic_signal_fence(__ATOMIC_ACQ_REL);
        const uint64_t g0 = __atomic_load_n(vm_vq_cache.is_static ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE);
        const bool hit = !(g0 & 1) && vm_vq_cache.gen == g0 && page >= vm_vq_cache.lo && page < vm_vq_cache.hi;
        MEMORY_BASIC_INFORMATION q = {};
        if (__builtin_expect(hit, 1)) {
            q.BaseAddress = (void *)page;
            q.AllocationBase = vm_vq_cache.alloc_base;
            q.AllocationProtect = vm_vq_cache.alloc_prot;
            q.RegionSize = (SIZE_T)(vm_vq_cache.hi - page);
            q.State = vm_vq_cache.state;
            q.Protect = vm_vq_cache.prot;
            q.Type = vm_vq_cache.type;
        }
        __atomic_signal_fence(__ATOMIC_RELEASE);
        vm_vq_cache.busy = false;
        if (__builtin_expect(hit, 1)) {
            if (__builtin_expect(!tt_poke_copy_raw(mbi, &q, sizeof q), 0)) { *err = ERROR_NOACCESS; return 0; }
            return sizeof *mbi;
        }
    }
    /* Lockless vm_read fast path for ordinary private/mapped/non-builtin-image regions (0 SysV calls). */
    MEMORY_BASIC_INFORMATION q = {};
    uintptr_t cache_lo = 0, cache_hi = 0;
    uint64_t g_snap = 0, gs_snap = 0;
    bool ok_fast = false;
    auto fast_look = [&]() -> bool {
        ok_fast = false;
        g_snap = __atomic_load_n(&vm_region_gen, __ATOMIC_ACQUIRE);
        gs_snap = __atomic_load_n(&vm_static_gen, __ATOMIC_ACQUIRE);
        if ((g_snap | gs_snap) & 1) return false;
        region_node *n = region_find(addr);
        if (!n) return true;
        region r = rload(n->r);
        if ((r.flags & (REG_F_RVIEW | 16)) || (r.type == MEM_IMAGE && (r.flags & 4)) || cow_open(r)) return true;
        uint8_t *end = r.base + r.size;
        int steps = 0;
        for (region_node *k = region_next(n); k && ++steps < 4096; k = region_next(k)) {
            region kr = rload(k->r);
            if (__builtin_expect(cow_open(kr), 0)) return true;
            if (kr.base != end || kr.alloc_base != r.alloc_base || kr.state != r.state ||
                kr.type != r.type || (r.state == MEM_COMMIT && kr.prot != r.prot)) break;
            end = kr.base + kr.size;
        }
        if (steps >= 4096) return true;
        q.BaseAddress = (void *)page;
        q.AllocationBase = r.alloc_base;
        q.AllocationProtect = r.alloc_prot;
        q.RegionSize = (SIZE_T)(end - (uint8_t *)page);
        q.State = r.state;
        q.Protect = r.state == MEM_COMMIT ? r.prot : 0;
        q.Type = r.type;
        cache_lo = (uintptr_t)r.base;
        cache_hi = (uintptr_t)end;
        ok_fast = true;
        return true;
    };
    if (vm_read(fast_look) && ok_fast) {
        const bool is_st = region_is_static(q.Type, q.Protect);
        const uint64_t use_gen = is_st ? gs_snap : g_snap;
        if (!(use_gen & 1) && cache_lo <= page && page < cache_hi &&
            __atomic_load_n(is_st ? &vm_static_gen : &vm_region_gen, __ATOMIC_ACQUIRE) == use_gen && !vm_vq_cache.busy) {
            vm_vq_cache.busy = true;
            __atomic_signal_fence(__ATOMIC_ACQ_REL);
            vm_vq_cache.gen = 0;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            vm_vq_cache.lo = cache_lo;
            vm_vq_cache.hi = cache_hi;
            vm_vq_cache.alloc_base = q.AllocationBase;
            vm_vq_cache.alloc_prot = q.AllocationProtect;
            vm_vq_cache.state = q.State;
            vm_vq_cache.prot = q.Protect;
            vm_vq_cache.type = q.Type;
            vm_vq_cache.is_static = is_st;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            vm_vq_cache.gen = use_gen;
            __atomic_signal_fence(__ATOMIC_RELEASE);
            vm_vq_cache.busy = false;
        }
        if (__builtin_expect(!tt_poke_copy_raw(mbi, &q, sizeof q), 0)) { *err = ERROR_NOACCESS; return 0; }
        return sizeof *mbi;
    }
    return virtual_query_slow_ms(addr, mbi_, len, err);
}
static WINAPI __attribute__((noinline, cold)) SIZE_T virtual_query_err_ms(NTSTATUS st)
{
    tt_set_last_nt_error(st);
    return 0;
}
static WINAPI __attribute__((noinline, cold)) SIZE_T virtual_query_vm_err_ms(DWORD e)
{
    tt_set_last_nt_error(tt_vm_status(e, TT_VM_QUERY));
    return 0;
}
static WINAPI __attribute__((noinline, cold)) void trace_vquery_ms(
    const char *api, HANDLE p, const void *addr, const MEMORY_BASIC_INFORMATION *mbi, SIZE_T r, const void *ra)
{
    trace_vquery(api, p, addr, mbi, r, ra);
}
static WINAPI __attribute__((no_stack_protector)) SIZE_T tt_VirtualQuery(const void *addr, MEMORY_BASIC_INFORMATION *mbi, SIZE_T len)
{
    if (__builtin_expect(len < sizeof *mbi, 0)) return virtual_query_err_ms((NTSTATUS)0xC0000004);
    NTSTATUS pst = (NTSTATUS)0xC0000005;
    if (__builtin_expect(!mbi || !tt_probe_write_range(mbi, sizeof *mbi, &pst), 0)) return virtual_query_err_ms(pst);
    MEMORY_BASIC_INFORMATION tmp = {};
    DWORD e = 0;
    SIZE_T r = tt_virtual_query_ms(addr, &tmp, sizeof tmp, &e);
    if (__builtin_expect(!r, 0)) {
        if (__builtin_expect(tt_debug != 0, 0))
            trace_vquery_ms("VirtualQuery", (HANDLE)(LONG_PTR)-1, addr, &tmp, 0, __builtin_return_address(0));
        return virtual_query_vm_err_ms(e);
    }
    if (__builtin_expect(!tt_poke_copy(mbi, &tmp, sizeof tmp), 0)) return virtual_query_err_ms((NTSTATUS)0xC0000005);
    if (__builtin_expect(tt_debug != 0, 0) && (tt_debug >= 2 || tmp.Type != MEM_PRIVATE))
        trace_vquery_ms("VirtualQuery", (HANDLE)(LONG_PTR)-1, addr, &tmp, r, __builtin_return_address(0));
    return r;
}
/* OfferVirtualMemory / ReclaimVirtualMemory / DiscardVirtualMemory: validate the entire page-aligned
 * committed private range (writable without PAGE_GUARD when need_rw) and optionally madvise(MADV_DONTNEED)
 * under mem_lock so concurrent VirtualProtect/VirtualFree cannot race with madvise. The VirtualAlloc
 * (regions[]) fast path stays single-pass under mem_lock; any host-memory page drops mem_lock around
 * query_maps() / host_guard_scan() (which take tt_threads_lock / open /proc/self/maps and must never
 * run inside tt_nosuspend) and re-checks regions[] / vm_pool / hguard under mem_lock before madvise. */
DWORD tt_vm_reuse(void *addr, SIZE_T size, bool need_rw, bool discard)
{
    tt::KeepErrno keep_errno;
    uintptr_t a = (uintptr_t)addr, end = a + size;
    if ((a & 4095) || !size || (size & 4095) || end < a || beyond_user_space(addr) || beyond_user_space((const void *)(end - 1)))
        return ERROR_INVALID_PARAMETER;
    auto prot_ok = [need_rw](DWORD p) {
        if (!need_rw) return true;
        if (p & 0x100 /* PAGE_GUARD */) return false;
        DWORD b = p & 0xFF;
        return b == 0x04 /* PAGE_READWRITE */ || b == 0x40 /* PAGE_EXECUTE_READWRITE */;
    };
    vm_away away;
    mem_lock_enter();
    vm_busy_wait_locked(a, end);
    bool used_host = false, has_watch = false;
    uintptr_t first_host = end;
    for (uintptr_t cur = a; cur < end; ) {
        region_node *n = region_find((const void *)cur);
        n = rview_sync_at((const void *)cur, n);
        if (n) {
            region *r = &n->r;
            if (r->state != MEM_COMMIT || r->type != MEM_PRIVATE || !prot_ok(r->prot)) {
                mem_lock_leave();
                return ERROR_INVALID_PARAMETER;
            }
            if (r->flags & REG_F_WRITE_WATCH) has_watch = true;
            uintptr_t next = (uintptr_t)(r->base + r->size);
            if (next <= cur) { mem_lock_leave(); return ERROR_INVALID_PARAMETER; }
            cur = next;
            continue;
        }
        if (vm_npool && vm_pool_of(cur, cur + 1) >= 0) {
            mem_lock_leave();
            return ERROR_INVALID_PARAMETER;
        }
        /* Host memory (HeapAlloc/malloc/stack/.so): drop mem_lock (tt_nosuspend) around
         * query_maps() and host_guard_scan(), matching tt_virtual_query/tt_virtual_protect. */
        used_host = true;
        if (first_host > cur) first_host = cur;
        uintptr_t next_reg = ~(uintptr_t)0;
        if (region_node *ub = region_upper_bound(cur)) next_reg = (uintptr_t)ub->r.base;
        mem_lock_leave();
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        if (!query_maps((const void *)cur, &mbi, next_reg)) return ERROR_INVALID_PARAMETER;
        if (vm_npool) {
            uintptr_t b = (uintptr_t)mbi.BaseAddress, e = b + mbi.RegionSize;
            int lo = 0, hi = vm_npool;
            while (lo < hi) { int m = (lo + hi) / 2; if (vm_pool[m].hi <= cur) lo = m + 1; else hi = m; }
            if (lo < vm_npool && vm_pool[lo].lo < e) e = vm_pool[lo].lo;
            if (lo > 0 && vm_pool[lo - 1].hi > b) b = vm_pool[lo - 1].hi;
            mbi.BaseAddress = (void *)b; mbi.RegionSize = e - b;
        }
        query_from_page((const void *)cur, &mbi);
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) host_guard_scan(&mbi);
        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE || !prot_ok(mbi.Protect) || mbi.RegionSize == 0)
            return ERROR_INVALID_PARAMETER;
        uintptr_t b = (uintptr_t)mbi.BaseAddress;
        uintptr_t next = (b >= end || mbi.RegionSize >= end - b) ? end : b + mbi.RegionSize;
        if (next <= cur) return ERROR_INVALID_PARAMETER;
        mem_lock_enter();
        vm_busy_wait_locked(a, end);
        if (region_node *ub = region_upper_bound(cur); ub && (uintptr_t)ub->r.base < next) next = (uintptr_t)ub->r.base;
        if (next <= cur) { mem_lock_leave(); return ERROR_INVALID_PARAMETER; }
        cur = next;
    }
    if (used_host) {
        /* Re-validate in-memory VM tables over [a, end) under this continuous mem_lock hold
         * before madvise so concurrent VirtualProtect/VirtualFree/hguard changes cannot race. */
        if (__atomic_load_n(&vm_host_guards, __ATOMIC_ACQUIRE) != 0) {
            for (int j = span_lower_bound_hi(hguard, nhguard, a); j < nhguard && hguard[j].lo < end; j++) {
                if (hguard[j].hi > a && !prot_ok(hguard[j].prot | 0x100)) {
                    mem_lock_leave();
                    return ERROR_INVALID_PARAMETER;
                }
            }
        }
        if (__atomic_load_n(&vm_host_noacc, __ATOMIC_ACQUIRE) != 0) {
            if (!prot_ok(0x01) && span_overlaps(hnoacc_tab, a, end)) {
                mem_lock_leave();
                return ERROR_INVALID_PARAMETER;
            }
        }
        for (uintptr_t c = a; c < end; ) {
            region_node *n = region_find((const void *)c);
            n = rview_sync_at((const void *)c, n);
            if (n) {
                region *r = &n->r;
                if (r->state != MEM_COMMIT || r->type != MEM_PRIVATE || !prot_ok(r->prot)) {
                    mem_lock_leave();
                    return ERROR_INVALID_PARAMETER;
                }
                if (r->flags & REG_F_WRITE_WATCH) has_watch = true;
                uintptr_t next = (uintptr_t)(r->base + r->size);
                if (next <= c) { mem_lock_leave(); return ERROR_INVALID_PARAMETER; }
                c = next;
                continue;
            }
            if (c < first_host) { mem_lock_leave(); return ERROR_INVALID_PARAMETER; }
            uintptr_t next = end;
            if (region_node *ub = region_upper_bound(c); ub && (uintptr_t)ub->r.base < next) next = (uintptr_t)ub->r.base;
            if (vm_touches_pool(c, next) || next <= c) { mem_lock_leave(); return ERROR_INVALID_PARAMETER; }
            c = next;
        }
    }
    DWORD err = 0;
    if (discard) {
        /* Preserve dirty write-watch pages before MADV_DONTNEED and re-arm WP markers after, off mem_lock under
         * vm_busy, skipping away.take_mapped so vm_userfaultfd_ctx is never stripped on >= 4 MiB watched ranges. */
        auto collect_ww_spans = [&](uintptr_t &c, vm_away::span *out, int cap) -> int {
            int nw = 0;
            uint8_t *prev_ab = nullptr;
            while (c < end) {
                region_node *n = region_find((const void *)c);
                if (n) {
                    uintptr_t hi = std::min(end, (uintptr_t)(n->r.base + n->r.size));
                    if (n->r.flags & REG_F_WRITE_WATCH) {
                        if (nw > 0 && n->r.alloc_base == prev_ab && out[nw - 1].lo + out[nw - 1].sz == (uint8_t *)c) {
                            out[nw - 1].sz += (size_t)(hi - c);
                        } else if (nw < cap) {
                            out[nw++] = { (uint8_t *)c, (size_t)(hi - c) };
                            prev_ab = n->r.alloc_base;
                        } else {
                            break;
                        }
                    }
                    c = hi;
                } else {
                    region_node *ub = region_upper_bound(c);
                    c = ub && (uintptr_t)ub->r.base < end ? (uintptr_t)ub->r.base : end;
                }
            }
            return nw;
        };
        vm_away::span ww_spans[32];
        int n_ww = 0;
        bool ww_overflow = false;
        if (has_watch) {
            uintptr_t c = a;
            n_ww = collect_ww_spans(c, ww_spans, 32);
            ww_overflow = (c < end);
        }
        vm_away::span spans[16];
        int nspans = (!used_host && !has_watch && !__atomic_load_n(&tt_vm_any_locked, __ATOMIC_RELAXED))
                         ? away.collect_committed((uint8_t *)addr, (uint8_t *)addr + size, spans, 16) : 0;   /* (taking would undo a VirtualLock) */
        bool pinned = vm_busy_add_locked(a, end);
        auto run_ww_batched = [&](void (*fn)(void *, size_t)) {
            for (uintptr_t c = a; c < end; ) {
                vm_away::span wb[32];
                int nw = collect_ww_spans(c, wb, 32);
                if (!nw) break;
                if (pinned) { tt_nosuspend_enter(); mem_lock_leave(false); }
                for (int i = 0; i < nw; i++) fn(wb[i].lo, wb[i].sz);
                if (pinned) { mem_lock_enter(); tt_nosuspend_leave(); }
            }
        };
        extern void tt_write_watch_on_protect(void *addr, size_t size);
        extern void tt_write_watch_rearm(void *addr, size_t size);
        if (ww_overflow) run_ww_batched(tt_write_watch_on_protect);
        if (pinned) {
            tt_nosuspend_enter();
            mem_lock_leave(false);
        }
        if (!ww_overflow) {
            for (int i = 0; i < n_ww; i++) tt_write_watch_on_protect(ww_spans[i].lo, ww_spans[i].sz);
        }
        for (int i = 0; i < nspans; i++) away.take_mapped(spans[i].lo, spans[i].sz);
        int mr = madvise(addr, size, MADV_DONTNEED);
        int me = mr != 0 ? errno : 0;
        if (mr != 0 && me != EINVAL) {
            /* Linux returns EINVAL for mlock'd (VirtualLock) pages without discarding — benign for Windows
             * DiscardVirtualMemory, whereas ENOMEM means part of the range is unmapped. */
            err = ERROR_INVALID_PARAMETER;
        }
        if (!ww_overflow && !err) {
            for (int i = 0; i < n_ww; i++) tt_write_watch_rearm(ww_spans[i].lo, ww_spans[i].sz);
        }
        if (pinned) {
            mem_lock_enter();
            tt_nosuspend_leave();
        }
        if (ww_overflow && !err) run_ww_batched(tt_write_watch_rearm);
        if (pinned) vm_busy_remove_locked(a, end);
    }
    mem_lock_leave();
    return err;
}
/* another process's answer as our MEMORY_BASIC_INFORMATION: false when it lies beyond what we can address (a 32-bit
 * caller, a 64-bit target: the last region ends at FFFF0000 and the walk there, Win11 26100, RUN22 part FK 1; bug: it ended
 * at 4 GB, base + size was 0 and the program started again) */
bool tt_vm_mbi_native(const tt_vm_mbi &v, void *out)
{
    const uint64_t top = TT_64 ? (uint64_t)UINTPTR_MAX : 0xFFFEFFFFu;
    if (!out || v.base > top) return false;
    MEMORY_BASIC_INFORMATION tmp = {};
    tmp.BaseAddress = (void *)(uintptr_t)v.base;
    tmp.AllocationBase = (void *)(uintptr_t)(v.alloc_base <= top ? v.alloc_base : 0);
    tmp.AllocationProtect = v.alloc_prot;
    tmp.State = v.state;
    tmp.Protect = v.protect;
    tmp.Type = v.type;
    tmp.RegionSize = (SIZE_T)(v.size - 1 <= top - v.base ? v.size : top - v.base + 1);
    return tt_poke_copy_raw(out, &tmp, sizeof tmp);
}
#ifdef __x86_64__
bool tt_k32_wow64_host_mod_at(HANDLE p, pid_t pid, const void *addr,
                              uintptr_t *base_out, SIZE_T *size_out,
                              WCHAR *wpath_out, size_t wpath_cap,
                              void *mbi_out);   /* kernel32_ext.cpp */
#endif
DWORD tt_vm_query_other(pid_t pid, uintptr_t a, tt_vm_mbi *v);   /* kernel32_ext.cpp */
static inline __attribute__((always_inline)) SIZE_T virtual_query_ex_call(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l, const void *ra)
{
    LONG_PTR pv = (LONG_PTR)p;
    if (pv == -2 || pv == -4 || pv == -5 || pv == -6) { tt_set_last_nt_error((NTSTATUS)0xC0000024); return 0; }
    if (l < sizeof *m) { tt_set_last_nt_error((NTSTATUS)0xC0000004); return 0; }
    NTSTATUS pst = (NTSTATUS)0xC0000005;
    if (!m || !tt_probe_write_range(m, sizeof *m, &pst)) { tt_set_last_nt_error(pst); return 0; }
    pid_t pid;
    if (NTSTATUS st = vm_target_nt_impl(p, 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */, true, &pid)) { tt_set_last_nt_error(st); return 0; }
    MEMORY_BASIC_INFORMATION tmp = {};
    if (!pid) {
        DWORD e = 0;
        SIZE_T r = tt_virtual_query(a, &tmp, sizeof tmp, &e);
        if (r && !tt_poke_copy(m, &tmp, sizeof tmp)) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return 0; }
        if (ra) trace_vquery("VirtualQueryEx", p, a, &tmp, r, ra);
        if (!r) tt_set_last_nt_error(tt_vm_status(e, TT_VM_QUERY));
        return r;
    }
#ifdef __x86_64__
    if ((uintptr_t)a >= UINT64_C(0x100000000) &&
        tt_k32_wow64_host_mod_at(p, pid, a, nullptr, nullptr, nullptr, 0, &tmp)) {
        if (!tt_poke_copy(m, &tmp, sizeof tmp)) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return 0; }
        if (ra && tt_debug >= 2) tt_trace_query_vm_ok("VirtualQueryEx", p, a, 0, &tmp, sizeof tmp, nullptr, ra);
        return sizeof *m;
    }
#endif
    tt_vm_mbi v;
    if (DWORD e = tt_vm_query_other(pid, (uintptr_t)a, &v)) { tt_set_last_nt_error(tt_vm_status(e, TT_VM_QUERY)); return 0; }
    if (!tt_vm_mbi_native(v, &tmp)) { tt_set_last_nt_error((NTSTATUS)0xC000000D); return 0; }
    if (!tt_poke_copy(m, &tmp, sizeof tmp)) { tt_set_last_nt_error((NTSTATUS)0xC0000005); return 0; }
    if (ra && tt_debug >= 2) tt_trace_query_vm_ok("VirtualQueryEx", p, a, 0, &tmp, sizeof tmp, nullptr, ra);
    return sizeof *m;
}
static WINAPI __attribute__((noinline, cold)) SIZE_T virtual_query_ex_traced(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l, const void *ra)
{
    return virtual_query_ex_call(p, a, m, l, ra);
}
static WINAPI __attribute__((noinline)) SIZE_T virtual_query_ex_slow_ms(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l)
{
    return virtual_query_ex_call(p, a, m, l, nullptr);
}
static WINAPI __attribute__((no_stack_protector)) SIZE_T tt_VirtualQueryEx(HANDLE p, const void *a, MEMORY_BASIC_INFORMATION *m, SIZE_T l)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1, 1)) {
        if (__builtin_expect(l < sizeof *m, 0)) return virtual_query_err_ms((NTSTATUS)0xC0000004);
        NTSTATUS pst = (NTSTATUS)0xC0000005;
        if (__builtin_expect(!m || !tt_probe_write_range(m, sizeof *m, &pst), 0)) return virtual_query_err_ms(pst);
        MEMORY_BASIC_INFORMATION tmp = {};
        DWORD e = 0;
        SIZE_T r = tt_virtual_query_ms(a, &tmp, sizeof tmp, &e);
        if (__builtin_expect(!r, 0)) {
            if (__builtin_expect(tt_debug != 0, 0))
                trace_vquery_ms("VirtualQueryEx", p, a, &tmp, 0, __builtin_return_address(0));
            return virtual_query_vm_err_ms(e);
        }
        if (__builtin_expect(!tt_poke_copy(m, &tmp, sizeof tmp), 0)) return virtual_query_err_ms((NTSTATUS)0xC0000005);
        if (__builtin_expect(tt_debug != 0, 0) && (tt_debug >= 2 || tmp.Type != MEM_PRIVATE))
            trace_vquery_ms("VirtualQueryEx", p, a, &tmp, r, __builtin_return_address(0));
        return r;
    }
    if (__builtin_expect(tt_debug, 0)) return virtual_query_ex_traced(p, a, m, l, __builtin_return_address(0));
    return virtual_query_ex_slow_ms(p, a, m, l);
}
/* NtFlushInstructionCache's checks (ntdll.cpp); the current process's own code, the common call, needs none */
static WINAPI __attribute__((noinline, cold)) BOOL flush_icache_slow(HANDLE p, const void *a, SIZE_T s)
{
    static void *slot;
    LONG (WINAPI *flush)(HANDLE, const void *, SIZE_T) = (LONG (WINAPI *)(HANDLE, const void *, SIZE_T))tt_cached_builtin(&slot, "ntdll", "NtFlushInstructionCache");
    NTSTATUS st = (NTSTATUS)flush(p, a, s);
    if (!st) return TRUE;
    tt_set_last_nt_error(st);
    return FALSE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_FlushInstructionCache(HANDLE p, const void *a, SIZE_T s)
{
    if (__builtin_expect(p == (HANDLE)(LONG_PTR)-1 && (uintptr_t)a + s >= (uintptr_t)a, 1)) return TRUE;
    return flush_icache_slow(p, a, s);
}
/* FlushProcessWriteBuffers: every thread of the process passes a full barrier. membarrier(PRIVATE_EXPEDITED) IPIs the
 * CPUs running them, once the process registered for it. Without it (old kernel, seccomp) shrinking the protection
 * of a touched page does the same: the TLB shootdown IPIs every CPU that runs one of our threads. Bug: sent
 * GLOBAL_EXPEDITED, which reaches only processes registered for it (none here): a local fence only. */
static pthread_mutex_t fpwb_lock = PTHREAD_MUTEX_INITIALIZER;
static int fpwb_state;   /* 0: uninit, 1: membarrier, 2: mprotect page, 3: fence-only */
static char *fpwb_page;
static inline __attribute__((always_inline)) long vm_membarrier_raw(int cmd)
{
#if defined(__x86_64__)
    return tt_host_syscall3_ms(SYS_membarrier, (long)cmd, 0L, 0L);
#else
    int se = errno;
    long r = syscall(SYS_membarrier, cmd, 0, 0);
    errno = se;
    return r;
#endif
}
static WINAPI __attribute__((noinline, cold)) void fpwb_slow(void)
{
    tt::KeepErrno keep_errno;
    int st = __atomic_load_n(&fpwb_state, __ATOMIC_ACQUIRE);
    if (st == 0) {
        tt::SysvScopedLock l(fpwb_lock);
        st = __atomic_load_n(&fpwb_state, __ATOMIC_RELAXED);
        if (st == 0) {
            if (syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0) {
                st = 1;
            } else {
                char *p = (char *)mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p != MAP_FAILED) {
                    tt_vm_hide_range(p, 4096);
                    fpwb_page = p;
                    st = 2;
                } else {
                    st = 3;
                }
            }
            __atomic_store_n(&fpwb_state, st, __ATOMIC_RELEASE);
        }
    }
    if (st == 1) { syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0); return; }
    if (st == 3) return;
    tt::SysvScopedLock l(fpwb_lock);
    char *page = fpwb_page;
    mprotect(page, 4096, PROT_READ | PROT_WRITE);
    __atomic_add_fetch(page, 1, __ATOMIC_SEQ_CST);   /* the page in the TLB, so taking access must flush it everywhere */
    mprotect(page, 4096, PROT_NONE);
}
static WINAPI TT_NOSP void tt_FlushProcessWriteBuffers(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&fpwb_state, __ATOMIC_ACQUIRE) == 1, 1)) {
        vm_membarrier_raw(MEMBARRIER_CMD_PRIVATE_EXPEDITED);
        return;
    }
    fpwb_slow();
}
static WINAPI __attribute__((noinline, cold)) SIZE_T large_page_min_slow_ms(void)
{
    uint32_t v = 2u << 20;
    if (tt_kuser_page() && tt_peek_u32((const void *)(uintptr_t)0x7FFE0244u, &v)) return (SIZE_T)v;
    return 2u << 20;
}
static WINAPI TT_NOSP SIZE_T tt_GetLargePageMinimum(void)
{
    uint32_t v;
    if (__builtin_expect(__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 1) &&
        tt_peek_u32((const void *)(uintptr_t)0x7FFE0244u, &v))
        return (SIZE_T)v;
    return large_page_min_slow_ms();
}

/* Highest user address: x64 0x7FFFFFFEFFFF; x86 as under WOW64: 0xFFFEFFFF for large-address-aware
 * executables (and PROTON_FORCE_LARGE_ADDRESS_AWARE), else 0x7FFEFFFF.
 *
 * Bug: a 32-bit program that is not large-address-aware was told 0x7FFEFFFF and then handed memory above it
 * (VirtualAlloc 0xE2E00000, the heap 0xF2E1AE98, thread stacks, TEBs, DLLs, views): Linux places mappings from
 * the top of the 4 GiB a 32-bit process has on a 64-bit kernel. Programs that treat such pointers as signed, or
 * use the top bit as a tag, broke. Windows gives such a process nothing above 2 GiB, whoever allocates.
 * tt_address_space_init (first thing in main, before anything is mapped for the program) therefore takes the
 * upper half away: every free range from 0x7FFF0000 up is reserved PROT_NONE, so the kernel places every later
 * mapping below it: VirtualAlloc, glibc's malloc under the heap and the CRT, thread stacks and TEBs, images,
 * file views, and what host libraries (Vulkan drivers: mapped buffers the program sees) map. What ld.so loaded
 * before stays where it is. Large-address-aware programs keep all 4 GiB. */
bool tt_kuser_reserved;   /* 0x7FFE0000 is ours to map over (kuser.cpp) */
#ifdef __x86_64__
bool tt_eos_teb_arena_reserved;   /* [0x7FDE0000, 0x7FFE0000) reserved for EOS PEB/TEB (process.cpp) */
#endif
/* the initial thread's stack grows on demand, and only into free address space: let it grow now */
__attribute__((noinline)) static void grow_initial_stack(size_t n)
{
    volatile char *p = (volatile char *)alloca(n);
    for (size_t o = n; o >= 4096; o -= 4096) p[o - 1] = 0;
    uintptr_t a = ((uintptr_t)p + 0xFFF) & ~(uintptr_t)0xFFF, e = ((uintptr_t)p + n) & ~(uintptr_t)0xFFF;
    if (e > a) madvise((void *)a, e - a, MADV_DONTNEED);   /* the address space stays the stack's, the memory goes back */
}
/* Hide the initial Linux [stack] (MLI-1) without allocating memory. */
static void hide_initial_host_stack(void)
{
    int fd;
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    static char sbuf[8192];
    size_t carry = 0;
    bool discard = false;
    uintptr_t slo = 0, shi = 0;
    for (;;) {
        ssize_t r = read(fd, sbuf + carry, sizeof sbuf - 1 - carry);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        size_t len = carry + (size_t)r;
        sbuf[len] = 0;
        char *p = sbuf, *nl;
        while ((nl = strchr(p, '\n')) != NULL) {
            *nl = 0;
            if (!discard && strstr(p, "[stack]")) {
                char *end = NULL;
                uintptr_t lo = strtoul(p, &end, 16);
                uintptr_t hi = (end && *end == '-') ? strtoul(end + 1, NULL, 16) : 0;
                if (hi > lo) { slo = lo; shi = hi; }
            }
            discard = false;
            p = nl + 1;
        }
        size_t rem = len - (size_t)(p - sbuf);
        if (rem == sizeof sbuf - 1) { discard = true; carry = 0; }
        else { memmove(sbuf, p, rem); carry = rem; }
    }
    close(fd);
    if (shi > slo) tt_vm_hide_range((void *)slo, shi - slo);
}
#ifdef __x86_64__
uintptr_t tt_max_app_address(void) { return (uintptr_t)0x7FFFFFFEFFFFull; }
void tt_vm_seal_above_user_limit(void) {}
uintptr_t tt_vm_place_top(void) { return vm_place_max; }
/* shortcut: the program sees an address above 2 GiB when these 256 MB are full, and before Linux 6.11 when the next place is taken
 * (vm_find_try has no list then); give such mappings a place in the pools and a call that frees it if programs get there */
static inline void *vm_eos_raw_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
    extern bool tt_anticheat_eos_game(void);
    if (tt_anticheat_eos_game()) return (void *)syscall(SYS_mmap, a, n, p, f, fd, o);
    return mmap(a, n, p, f, fd, o);
}
static __attribute__((noinline, cold)) void *mmap_below_2g(size_t size, int prot, int flags, int fd, off_t off)
{
    static uintptr_t next = VM_SMALL_HI;   /* atomic: the last place given; they go down from there */
    const uintptr_t span = up64k(size), last = __atomic_load_n(&next, __ATOMIC_RELAXED);
    if (span < size || span > VM_SMALL_HI - VM_SMALL_LO) { errno = ENOMEM; return MAP_FAILED; }
    uintptr_t at = last - VM_SMALL_LO >= span ? last - span : VM_SMALL_HI - span;
    for (int tries = 0; tries < 8 && at && at != (uintptr_t)-1; tries++) {
        void *p = vm_eos_raw_mmap((void *)at, size, prot, flags | MAP_FIXED_NOREPLACE, fd, off);
        if (p == (void *)at) { __atomic_store_n(&next, at, __ATOMIC_RELAXED); return p; }
        if (p != MAP_FAILED) munmap(p, size);   /* (a kernel without MAP_FIXED_NOREPLACE) */
        else if (errno != EEXIST) return MAP_FAILED;
        at = vm_find_try(span, VM_SMALL_LO, VM_SMALL_HI - 1, 0x10000, true, false);
    }
    errno = ENOMEM;
    return MAP_FAILED;
}
void *tt_vm_mmap_user(size_t size, int prot, int flags, int fd, off_t off)
{
    void *p = __builtin_expect(vm_place_max == VM_BELOW_2G, 0)
                  ? mmap_below_2g(size, prot, flags, fd, off)
                  : vm_eos_raw_mmap(NULL, size, prot, flags, fd, off);
    if (p != MAP_FAILED) vm_changed();
    return p;
}
static bool beyond_user_space(const void *a) { return (uintptr_t)a > tt_max_app_address(); }   /* the host has nothing of the program's up there */
/* The heap glibc made before the pools existed lies after the executable (0x55.., above 8 TB) and can no
 * longer grow (the reservation follows it), but its free memory would still be handed out: use it up. What
 * the runtime frees into it later is caught where the heap hands out blocks (heap_low_retry). */
static void drain_high_heap(void)
{
    int n = 0;
    for (size_t sz = 0x10000; sz >= 16 && n < 200000; sz /= 2)
        for (;; n++) { void *q = malloc(sz); __asm__ volatile("" : "+r"(q)); if (!q) break; if ((uintptr_t)q < VM_HOST_HI) { free(q); break; } }
    for (size_t sz = 24; sz <= 1032 && n < 200000; sz += 16)   /* the thread cache's size classes */
        for (;; n++) { void *q = malloc(sz); __asm__ volatile("" : "+r"(q)); if (!q) break; if ((uintptr_t)q < VM_HOST_HI) { free(q); break; } }
}
static uintptr_t eos_pending_lo, eos_pending_sz;
/* a 64-bit program's file header flags and DLL characteristics */
static bool exe_flags(const char *exe, uint16_t *file, uint16_t *dll)
{
    int fd = tt_open_regular_ro(exe);
    if (fd < 0) return false;
    uint8_t h[0x40]; uint32_t pe = 0; uint8_t nt[24 + 72];
    bool ok = tt_pread_all(fd, h, sizeof h, 0) && h[0] == 'M' && h[1] == 'Z' && (pe = tt_rd32_le(h + 0x3C), true) &&
              tt_pread_all(fd, nt, sizeof nt, (uint64_t)pe) && !memcmp(nt, "PE\0\0", 4) && tt_rd16_le(nt + 24) == 0x20B;
    if (ok) { *file = tt_rd16_le(nt + 4 + 18); *dll = tt_rd16_le(nt + 24 + 70); }
    close(fd);
    return ok;
}
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
void tt_address_space_init(const char *exe, char **argv)
{
    const char *mode = getenv("TITANIA_VM_LAYOUT");
    if (mode && !strcmp(mode, "legacy")) { hide_initial_host_stack(); return; }
    struct rlimit rl;
    if (!getrlimit(RLIMIT_AS, &rl) && rl.rlim_cur != RLIM_INFINITY) { hide_initial_host_stack(); return; }   /* reservations count against the limit */
    uintptr_t min_addr = 0x10000;
    int fd;
    do { fd = open("/proc/sys/vm/mmap_min_addr", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        char b[32]; ssize_t r;
        do { r = read(fd, b, sizeof b - 1); } while (r < 0 && errno == EINTR);
        close(fd);
        if (r > 0) { b[r] = 0; uintptr_t v = up64k(strtoul(b, NULL, 10)); if (v > min_addr) min_addr = v; }
    }
    {   /* 2 MiB, or what a small stack limit leaves (growing past RLIMIT_STACK is a fault) */
        struct rlimit sl;
        size_t room = 2u << 20;
        if (!getrlimit(RLIMIT_STACK, &sl) && sl.rlim_cur != RLIM_INFINITY && sl.rlim_cur / 2 < room) room = (size_t)(sl.rlim_cur / 2) & ~(size_t)0xFFF;
        if (room >= 0x10000) grow_initial_stack(room);
    }
    int starts = 0;   /* how often we started again (below) */
    if (const char *again = getenv("TITANIA_VA_LAYOUT")) { starts = atoi(again); unsetenv("TITANIA_VA_LAYOUT"); }
    if (const char *tm = getenv("TITANIA_VM_TEST"); tm && !strcmp(tm, "coretaken") && !starts)   /* (tests) */
        mmap((void *)(VM_CORE_TOP - 0x10000), 0x10000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    /* the free ranges, from the kernel's list (raw reads into static memory: nothing here may map anything,
     * and the whole list is read before the first reservation changes it) */
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    static char buf[1 << 20];
    size_t n = 0; ssize_t r = 0;
    while (n < sizeof buf - 1) {
        r = read(fd, buf + n, sizeof buf - 1 - n);
        if (r < 0) { if (errno == EINTR) continue; break; }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (r < 0 || n >= sizeof buf - 1) return;
    buf[n] = 0;
    uint16_t file_flags = 0x20, dll_flags = 0;
    exe_flags(exe, &file_flags, &dll_flags);
    const bool below_2g = !(file_flags & 0x20 /* IMAGE_FILE_LARGE_ADDRESS_AWARE */);
    const uintptr_t kuser = 0x7FFE0000, top = tt_max_app_address() + 1;
    extern bool tt_anticheat_eos_process(void);
    const bool eos_host = tt_anticheat_eos_process();
    __atomic_store_n(&vm_eos_proc_cached, eos_host ? 1 : 0, __ATOMIC_RELAXED);
    const uintptr_t teb_lo = eos_host ? (uintptr_t)0x7FDE0000u : kuser;
    /* EOS core builtins live at 0x6FFFFB000000 and start_protected_game's raw syscall page at 0x700100000000;
     * place the 2 TiB host mmap(NULL) window above both so Linux top-down mmap(NULL) never steals their holes. */
    const uintptr_t host_lo = eos_host ? (uintptr_t)0x700200000000ull : VM_HOST_LO;
    const uintptr_t host_hi = eos_host ? (uintptr_t)0x720200000000ull : VM_HOST_HI;
    /* a pool is whole 64 KiB units; what is cut off at its ends is reserved too (bug while writing this: the
     * kernel put the PEB into such a sliver, above 8 TB) */
    static struct { uintptr_t a, e; bool pool, in_pool; } resv[4096]; static int nresv;   /* every reservation made, to take them back (below) */
    auto reserve = [eos_host](uintptr_t a, uintptr_t e, bool pool) {
        if (e <= a || nresv == (int)(sizeof resv / sizeof resv[0])) return false;
        void *p = eos_host
            ? (void *)syscall(SYS_mmap, (void *)a, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, (off_t)0)
            : mmap((void *)a, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != (void *)a) return false;
        uintptr_t pa = up64k(a), pe = e & ~(uintptr_t)0xFFFF;
        bool in_pool = false;
        if (pool && pa < pe && vm_npool < (int)(sizeof vm_pool / sizeof vm_pool[0])) {
            vm_pool[vm_npool++] = (vm_range){ pa, pe };
            in_pool = true;
        }
        resv[nresv++] = { a, e, pool, in_pool };
        return true;
    };
    /* a free range, cut at the layout's borders: pool | EOS PEB/TEB arena | KUSER_SHARED_DATA | pool | host | pool | beyond user space */
    auto gap = [&](uintptr_t a, uintptr_t e) {
        const struct { uintptr_t lo, hi; int kind; } part[] = {
            { min_addr, below_2g ? VM_SMALL_LO : teb_lo, 1 },
            { below_2g ? VM_SMALL_HI : teb_lo, teb_lo, 1 },
            { teb_lo, kuser, 3 },
            { kuser, kuser + 0x10000, 2 }, { kuser + 0x10000, host_lo, 1 }, { host_hi, top, 1 }, { top, ~(uintptr_t)0, 0 } };
        for (auto &pt : part) {
            uintptr_t lo = a > pt.lo ? a : pt.lo, hi = e < pt.hi ? e : pt.hi;
            if (lo >= hi) continue;
            bool full_kuser = pt.kind == 2 && lo == kuser && hi == kuser + 0x10000;
            bool full_teb = pt.kind == 3 && eos_host && lo == teb_lo && hi == kuser;
            bool ok = false;
            if (full_kuser && eos_host) {
                if (nresv + 2 <= (int)(sizeof resv / sizeof resv[0])) {
                    auto nt_mmap = tt_unixlib_ntdll_mmap();
                    void *kp = nt_mmap
                        ? nt_mmap((void *)kuser, 0x1000, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0)
                        : (void *)syscall(SYS_mmap, (void *)kuser, 0x1000, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, (off_t)0);
                    if (kp == (void *)kuser) {
                        resv[nresv++] = { kuser, kuser + 0x1000, false, false };
                        ok = reserve(kuser + 0x1000, kuser + 0x10000, false);
                        if (!ok) {
                            syscall(SYS_munmap, (void *)kuser, (size_t)0x1000);
                            nresv--;
                        }
                    }
                }
            } else {
                ok = reserve(lo, hi, pt.kind == 1 || (pt.kind == 2 && !full_kuser) || (pt.kind == 3 && !full_teb));
            }
            if (full_kuser && ok) tt_kuser_reserved = true;
            if (full_teb && ok) tt_eos_teb_arena_reserved = true;
        }
    };
    uintptr_t cur = 0, stack_lo = 0, stack_hi = 0;
    for (char *l = buf, *nl; (nl = strchr(l, '\n')); l = nl + 1) {
        *nl = 0;
        char *end; uintptr_t lo = strtoul(l, &end, 16), hi = *end == '-' ? strtoul(end + 1, NULL, 16) : 0;
        if (hi <= cur) continue;
        if (lo >= (uintptr_t)0x800000000000ull) break;   /* [vsyscall] */
        if (lo < VM_CORE_TOP + VM_HEADROOM && hi > VM_CORE_TOP - VM_CORE_SPAN && starts < 3) {   /* the system DLLs' place: draw again */
            char n[2] = { (char)('1' + starts), 0 };
            if (__builtin_expect(tt_debug, 0)) tt_log("vm: %lx-%lx lies where the system DLLs belong, starting again (%s)\n", (unsigned long)lo, (unsigned long)hi, n);
            setenv("TITANIA_VA_LAYOUT", n, 1);
            start_again(argv);
            unsetenv("TITANIA_VA_LAYOUT");
            starts = 3;
        }
        /* below the initial stack: room to grow that is smaller than the kernel's stack guard gap, so that
         * nothing else is ever mapped into it */
        bool is_stack = strstr(l, "[stack]") != NULL;
        uintptr_t stop = is_stack && lo > cur + 0x80000 ? lo - 0x80000 : lo;
        if (is_stack && hi > stop) { stack_lo = stop; stack_hi = hi; }
        if (lo > cur) gap(cur, stop);
        cur = hi;
    }
    gap(cur, (uintptr_t)0x7FFFFFFFF000ull);
    if (stack_hi > stack_lo) tt_vm_hide_range((void *)stack_lo, stack_hi - stack_lo);
    /* The layout stands on one assumption: the kernel puts what it places itself (malloc, thread stacks, host
     * libraries) into the window left free. Checked, not assumed. Bug: with the kernel's bottom-up layout
     * (setarch -L / ADDR_COMPAT_LAYOUT, vm.legacy_va_layout=1: the search starts at 42 TB, above the window) and
     * wherever else the window is out of the kernel's reach (valgrind, qemu-user), every mmap without an address
     * failed from here on and the process died at startup (SIGSEGV). Then: everything is given back and the
     * process runs in the legacy layout. */
    if (nresv) {
        const size_t probe_size = (size_t)64 << 20;
        void *probe = eos_host
            ? (void *)syscall(SYS_mmap, (void *)NULL, probe_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, (off_t)0)
            : mmap(NULL, probe_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        bool ok = probe != MAP_FAILED && (uintptr_t)probe >= host_lo && (uintptr_t)probe + probe_size <= host_hi;
        if (probe != MAP_FAILED) munmap(probe, probe_size);
        if (!ok) {
            for (int i = 0; i < nresv; i++) munmap((void *)resv[i].a, resv[i].e - resv[i].a);
            nresv = 0; vm_npool = 0; tt_kuser_reserved = false; tt_eos_teb_arena_reserved = false;
            tt_log("vm: the kernel does not place mappings in %s here (%s): legacy address-space layout\n",
                   eos_host ? "[0x700200000000, 0x720200000000)" : "[6 TB, 8 TB)",
                   probe == MAP_FAILED ? "no room for a mapping without an address" : "a mapping without an address landed elsewhere");
            return;
        }
    }
    if (!vm_npool) return;
    /* Hide unaligned <64 KiB PROT_NONE pool-rounding slivers so they report as MEM_FREE and coalesce
     * with adjacent vm_pool[] / hidden host ELF spans rather than leaking as MEM_RESERVE. */
    for (int i = 0; i < nresv; i++) {
        if (!resv[i].pool) continue;
        uintptr_t a = resv[i].a, e = resv[i].e;
        if (resv[i].in_pool) {
            uintptr_t pa = up64k(a), pe = e & ~(uintptr_t)0xFFFF;
            if (a < pa) vm_hide_range_impl((void *)a, pa - a, false);
            if (pe < e) vm_hide_range_impl((void *)pe, e - pe, false);
        } else {
            vm_hide_range_impl((void *)a, e - a, false);
        }
    }
    uint64_t total = 0;
    for (int i = 0; i < vm_npool; i++) {
        if (!vm_free_insert(vm_pool[i].lo, vm_pool[i].hi)) { vm_npool = 0; return; }
        total += vm_pool[i].hi - vm_pool[i].lo;
    }
    __atomic_store_n(&vm_free_bytes, total, __ATOMIC_RELAXED);
    tt_vm_low = true;
    { const char *tm = getenv("TITANIA_VM_TEST"); vm_test_remap_fail = tm && !strcmp(tm, "remapfail"); }
    /* The one range that is not the runtime's to keep: Easy Anti-Cheat's EOS bootstrapper (start_protected_game.exe)
     * is written against Wine's process model and maps one page at 0x700100000000 with a raw Linux mmap, from which
     * it makes its Linux system calls (Wine: ntdll/unix/signal_x86_64.c, sigsys_handler). Bug: the address lay in
     * the reservation and the mmap failed. With Easy Anti-Cheat support on (TITANIA_EAC, the default) and in that
     * program only (tt_anticheat_main_launcher: 2), the 64 KiB allocation unit that starts there is taken out of the pool and
     * unmapped, now, before any host library is loaded. One unit, not one page: the allocator works in units, and
     * the kernel fills a free range from its top, so the 15 pages above the bootstrapper's take what small
     * mappings the host makes without an address before the bootstrapper gets to its own (a hole of exactly one
     * page would be the first address the kernel hands out for a one-page mapping). What is left of the risk:
     * more than 60 KiB of such small host mappings before the bootstrapper's mmap would take its page; and those
     * mappings lie above 8 TB, in this launcher process only. Every other process keeps the whole reservation. */
    {
        extern int tt_anticheat_main_launcher(void);   /* anticheat.cpp: the program's kind, 0 unless its switch is on */
        const uintptr_t eos_lo = (uintptr_t)0x700100000000ull, eos_hi = eos_lo + 0x10000;
        if (exe && tt_anticheat_main_launcher() == 2) {
            vm_free_node *fn = vm_free_at(eos_lo);
            /* Keep [eos_lo, eos_hi) PROT_NONE during startup so host mmap(NULL)s stay in [6 TB, 8 TB); unmapped in tt_vm_release_eos_page() before guest entry. */
            if (fn && fn->lo <= eos_lo && eos_hi <= fn->hi && vm_cut(fn, eos_lo, eos_hi)) {
                eos_pending_lo = eos_lo;
                eos_pending_sz = eos_hi - eos_lo;
            } else tt_log("vm: the range of the EOS bootstrapper's system-call page (%#lx) is not free\n", (unsigned long)eos_lo);
        }
    }
    if (!eos_host) drain_high_heap();
    if (below_2g) {
        vm_place_max = VM_BELOW_2G;
        /* Windows keeps the rest of the 4 GiB as one reserved region that the program can neither use nor free */
        const uintptr_t lo = VM_BELOW_2G + 1, hi = 0x100000000;
        vm_free_node *fn = vm_free_at(lo);
        if (fn && fn->lo <= lo && hi <= fn->hi && vm_cut(fn, lo, hi))
            region_insert((region){ (uint8_t *)lo, (uint8_t *)lo, hi - lo, 0, MEM_PRIVATE, 0x02, MEM_RESERVE, 4 | REG_F_SECURED });
        return;   /* (nor is it spread over the address space with /HIGHENTROPYVA: recorded) */
    }
    /* Where bottom-up placement starts. Windows: low, right above 64 KiB; for an executable linked
     * /HIGHENTROPYVA (IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) a random 64 KiB boundary with 24 bits of
     * entropy, which puts data at 1 TB and above and leaves the low 4 GiB to images and to allocations that
     * ask for them (zero_bits). TITANIA_ASLR=0: always low, the same addresses in every run. */
    const char *aslr = getenv("TITANIA_ASLR");
    if (aslr && !strcmp(aslr, "0")) return;
    if (dll_flags & 0x20) {
        uint32_t rnd = 0;
        if (!tt_getrandom_full(&rnd, sizeof rnd, 0)) rnd = (uint32_t)getpid() * 2654435761u;
        vm_start = (uintptr_t)0x10000000000ull + ((uintptr_t)(rnd & 0xFFFFFF) << 16);
    }
}
void tt_vm_release_eos_page(void)
{
    uintptr_t lo = eos_pending_lo, sz = eos_pending_sz;
    if (lo && sz) {
        eos_pending_lo = eos_pending_sz = 0;
        munmap((void *)lo, sz);
    }
}
struct eos_win_slot { uintptr_t lo, sz; };
static eos_win_slot eos_win_pending[2];
static int eos_win_count;
static bool eos_win_released;
/* Cut a 64 KiB trampoline window out of vm_free (still PROT_NONE until tt_vm_release_eos_windows()) so
 * neither guest VirtualAlloc/DLL loads nor startup host mmap(NULL) can claim it before EAC's mmap hook. */
void tt_vm_reserve_eos_window(uintptr_t lo, size_t size)
{
    if (!vm_npool || !lo || !size || (lo & 0xFFFFu) || (size & 0xFFFFu) || lo > ~(uintptr_t)0 - size) return;
    const uintptr_t hi = lo + size;
    bool unmap_now = false;
    mem_lock_enter();
    vm_free_node *fn = vm_free_at(lo);
    if (fn && fn->lo <= lo && hi <= fn->hi && !region_overlaps_locked(lo, hi) && !vm_busy_overlaps_locked(lo, hi) &&
        vm_cut(fn, lo, hi)) {
        if (!eos_win_released && eos_win_count < (int)(sizeof eos_win_pending / sizeof eos_win_pending[0]))
            eos_win_pending[eos_win_count++] = { lo, size };
        else
            unmap_now = true;
    }
    mem_lock_leave(false);
    if (unmap_now) {
        tt::KeepErrno keep_errno;
        munmap((void *)lo, size);
    }
}
void tt_vm_release_eos_windows(void)
{
    eos_win_slot todo[2];
    mem_lock_enter();
    eos_win_released = true;
    int n = eos_win_count;
    for (int i = 0; i < n; i++) todo[i] = eos_win_pending[i];
    eos_win_count = 0;
    mem_lock_leave(false);
    if (n) {
        tt::KeepErrno keep_errno;
        for (int i = 0; i < n; i++) syscall(SYS_munmap, (void *)todo[i].lo, todo[i].sz);
    }
}
#else
void tt_vm_release_eos_page(void) {}
void tt_vm_reserve_eos_window(uintptr_t, size_t) {}
void tt_vm_release_eos_windows(void) {}
static uintptr_t user_limit = 0x7FFEFFFFu;
uintptr_t tt_max_app_address(void) { return user_limit; }
uintptr_t tt_vm_place_top(void) { return user_limit; }
/* Core system DLLs (KnownDlls) share fixed bases across all 32-bit processes (both LAA and non-LAA,
 * below 0x7FFE0000 KUSER_SHARED_DATA) so cross-process CreateRemoteThread(ExitThread/LoadLibrary*)
 * resolves identically regardless of fresh-prefix init or host mmap drift. */
struct core_builtin_slot_32 { const char *lname; uintptr_t base; size_t span; bool reserved; };
static core_builtin_slot_32 core_slots_32[4] = {
    { "ntdll",      0x7FB00000u, 0x400000u, false },
    { "kernel32",   0x7F700000u, 0x400000u, false },
    { "kernelbase", 0x7F300000u, 0x400000u, false },
    { "user32",     0x7EF00000u, 0x400000u, false },
};
void *tt_vm_claim_core_builtin(const char *lname, size_t size, int prot)
{
    vm_change changed_;
    size = (size + 0xFFFu) & ~(size_t)0xFFFu;
    if (!size) return NULL;
    mem_lock_enter();
    void *res = NULL;
    for (auto &s : core_slots_32) {
        if (!s.reserved || strcmp(s.lname, lname) != 0) continue;
        s.reserved = false;
        tt_vm_unhide_range((void *)s.base, s.span);
        if (size <= s.span && (prot == PROT_NONE || mprotect((void *)s.base, size, prot) == 0)) {
            if (size < s.span) munmap((void *)(s.base + size), s.span - size);
            res = (void *)s.base;
        } else {
            munmap((void *)s.base, s.span);
        }
        break;
    }
    mem_lock_leave();
    return res;
}
/* The legacy mmap layout (ulimit -s unlimited, personality ADDR_COMPAT_LAYOUT, vm.legacy_va_layout): the
 * kernel places mappings bottom-up from a third of the address space and never looks below it, so a third of
 * a 32-bit program's memory is out of reach (1212 of 1956 MiB could be had). The first two are this process's
 * own settings: give the stack a limit, clear the personality bit and start again. */
static void leave_legacy_layout(char **argv)
{
    struct rlimit rl;
    bool unlimited = !getrlimit(RLIMIT_STACK, &rl) && rl.rlim_cur == RLIM_INFINITY;
    int pers = personality(0xFFFFFFFF);
    bool compat = pers != -1 && (pers & ADDR_COMPAT_LAYOUT);
    if (getenv("TITANIA_VA_LAYOUT")) { unsetenv("TITANIA_VA_LAYOUT"); unlimited = compat = false; }   /* started again already */
    if (unlimited || compat) {
        if (unlimited) { rl.rlim_cur = 8u << 20; setrlimit(RLIMIT_STACK, &rl); }
        if (compat) personality(pers & ~ADDR_COMPAT_LAYOUT);
        setenv("TITANIA_VA_LAYOUT", "1", 1);
        start_again(argv);
        unsetenv("TITANIA_VA_LAYOUT");
    }
    char c = '0';
    int fd = tt_open_eintr("/proc/sys/vm/legacy_va_layout", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r;
        do { r = read(fd, &c, 1); } while (r < 0 && errno == EINTR);
        if (r != 1) c = '0';
        close(fd);
    }
    if (c != '0') tt_log("vm.legacy_va_layout is set: about a third of this 32-bit program's address space cannot be used\n");
}
/* Host libraries a program brings in later take its address space when they are mapped after the reservation
 * below: the Vulkan loader and its drivers (Mesa with LLVM: 204 MiB of a 2 GiB program measured). Loading
 * them now, while everything still maps above 2 GiB, keeps them there. For GUI programs and those that import
 * a graphics API (TITANIA_PRELOAD_GPU=1: always, 0: never); what a program loads on its own later (OpenGL drivers, a
 * Direct3D DLL loaded by name) still lands below. */
static void preload_host_libraries(void)
{
    void *vk = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!vk) return;
    typedef int (*enum_t)(const char *, uint32_t *, void *);
    if (enum_t e = (enum_t)dlsym(vk, "vkEnumerateInstanceExtensionProperties")) { uint32_t n = 0; e(NULL, &n, NULL); }   /* loads the drivers */
    /* Pin every DSO mapped above 2 GiB (Vulkan loader, ICDs, deps) with RTLD_NODELETE so a later
     * vkDestroyInstance() / dlclose() never unmaps them out of high VA and forces re-dlopen below 2 GiB. */
    std::vector<std::string> high_dsos;
    dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *ctx) -> int {
        if (!info->dlpi_name || !strchr(info->dlpi_name, '/')) return 0;
        uintptr_t base = (uintptr_t)info->dlpi_addr;
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++)
            if (info->dlpi_phdr[i].p_type == PT_LOAD) { base += (uintptr_t)info->dlpi_phdr[i].p_vaddr; break; }
        if (base >= 0x7FFF0000u) {
            auto *v = static_cast<std::vector<std::string> *>(ctx);
            std::string s;
            size_t len = strlen(info->dlpi_name);
            if (tt::try_str_reserve(s, len) && tt::try_vec_grow(*v, v->size() + 1)) {
                s.assign(info->dlpi_name, len);
                v->push_back(std::move(s));
            }
        }
        return 0;
    }, &high_dsos);
    for (const auto &name : high_dsos)
        if (void *h = dlopen(name.c_str(), RTLD_LAZY | RTLD_NOLOAD | RTLD_NODELETE)) dlclose(h);
}
/* the program's import table names a graphics DLL (read from the file: nothing is mapped yet) */
static bool imports_graphics(int fd)
{
    uint8_t hdr[4096];
    ssize_t got = tt_pread_some(fd, hdr, sizeof hdr, 0);
    if (got < 0x40) return false;
    tt_pe_view pe{};
    uint32_t imp_rva = 0, imp_size = 0;
    if (!tt_pe_parse(hdr, (size_t)got, &pe) || !tt_pe_dir(&pe, 1u, &imp_rva, &imp_size) || !imp_rva) return false;
    const uint8_t *sec = hdr + pe.sections_off;
    auto off = [&](uint32_t rva) -> int64_t {
        for (uint16_t i = 0; i < pe.num_sections; i++) {
            uint32_t va = tt_pe_rd32(sec + i * 40u + 12u), raw = tt_pe_rd32(sec + i * 40u + 16u), ptr = tt_pe_rd32(sec + i * 40u + 20u);
            if (rva >= va && (rva - va) < raw) return (int64_t)((uint64_t)ptr + (rva - va));
        }
        return -1;
    };
    static const char *const gfx[] = { "d3d8", "d3d9", "d3d10", "d3d11", "d3d12", "dxgi", "ddraw", "opengl32", "vulkan-1", "d3dx", "d2d1" };
    for (uint32_t i = 0; i < 512 && (i + 1) * 20 <= (imp_size ? imp_size : 512 * 20); i++) {
        uint8_t d[20]; char name[32] = "";
        int64_t o = off(imp_rva + i * 20);
        uint32_t name_rva = 0;
        if (o < 0 || !tt_pread_all(fd, d, 20, (uint64_t)o) || !(name_rva = tt_rd32_le(d + 12))) break;
        int64_t no = off(name_rva);
        if (no < 0 || tt_pread_some(fd, name, sizeof name - 1, (uint64_t)no) <= 0) continue;
        for (const char *g : gfx) if (!strncasecmp(name, g, strlen(g))) return true;
    }
    return false;
}
static bool vm_init_laa, vm_want_gpu_preload;
void tt_address_space_prepare(const char *exe, char **argv)
{
    leave_legacy_layout(argv);
    const char *force = getenv("PROTON_FORCE_LARGE_ADDRESS_AWARE");
    bool laa = force && *force && strcmp(force, "0");
    bool want_preload = false;
    int fd = tt_open_regular_ro(exe);
    if (fd >= 0) {
        uint8_t h[0x40]; uint32_t pe = 0; uint8_t fh[24];
        if (tt_pread_all(fd, h, sizeof h, 0) && h[0] == 'M' && h[1] == 'Z' && (pe = tt_rd32_le(h + 0x3C), true) &&
            tt_pread_all(fd, fh, sizeof fh, (uint64_t)pe) && !memcmp(fh, "PE\0\0", 4)) {
            laa = laa || (tt_rd16_le(fh + 4 + 18) & 0x20);   /* IMAGE_FILE_LARGE_ADDRESS_AWARE */
            const uint64_t exe_lim = laa ? UINT64_C(0xFFFF0000) : UINT64_C(0x80000000);
            uint32_t base = 0, size = 0;   /* ImageBase, SizeOfImage (PE32 optional header +28, +56) */
            if (tt_pread_all(fd, &base, 4, (uint64_t)pe + 24 + 28) && tt_pread_all(fd, &size, 4, (uint64_t)pe + 24 + 56) &&
                base >= 0x10000u && size && (uint64_t)base < exe_lim && (uint64_t)size <= exe_lim - (uint64_t)base) {
                vm_exe_lo = base; vm_exe_hi = up64k((uintptr_t)base + size);
            }
        }
        /* a GUI program: most engines load their renderer through a DLL of their own or by name, which the
         * program's import table does not show; skip GPU preload under EOS EAC (pre-TEB dlopen/prctl invariant) */
        uint16_t subsystem = 0;
        bool gui = pe && tt_pread_all(fd, &subsystem, 2, (uint64_t)pe + 24 + 68) && subsystem == 2;   /* IMAGE_SUBSYSTEM_WINDOWS_GUI */
        const char *pre = getenv("TITANIA_PRELOAD_GPU");
        want_preload = !laa && !getenv("EAC_LAUNCHERDIR") && (pre ? !strcmp(pre, "1") : gui || imports_graphics(fd));
        close(fd);
    }
    vm_init_laa = laa;
    vm_want_gpu_preload = want_preload;
    user_limit = laa ? 0xFFFEFFFFu : 0x7FFEFFFFu;
}
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
void tt_address_space_init(const char *exe, char **argv)
{
    (void)exe; (void)argv;
    if (vm_want_gpu_preload) preload_host_libraries();
    for (auto &s : core_slots_32) {
        if (vm_exe_hi && s.base < vm_exe_hi && s.base + s.span > vm_exe_lo) continue;
        if (mmap((void *)s.base, s.span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == (void *)s.base) {
            s.reserved = true;
            vm_hide_range_impl((void *)s.base, s.span, false);
        }
    }
    { extern void tt_host_reserve_init(void); tt_host_reserve_init(); }   /* host_reserve.cpp */
    {
        struct rlimit sl;
        size_t room = 0x20000;
        if (!getrlimit(RLIMIT_STACK, &sl) && sl.rlim_cur != RLIM_INFINITY && sl.rlim_cur / 2 < room)
            room = (size_t)(sl.rlim_cur / 2) & ~(size_t)0xFFF;
        if (room >= 0x10000) grow_initial_stack(room);
    }
    hide_initial_host_stack();
    if (vm_init_laa) return;
    /* mappings now start right below 0x7FFF0000: keep the 64 KiB of KUSER_SHARED_DATA (0x7FFE0000: one page of
     * data, the rest reserved, as on Windows) for tt_kuser_init. Bug while writing this: the first malloc arena
     * landed there, the page was not mapped, and programs reading the tick count from it spun forever. */
    tt_kuser_reserved = mmap((void *)0x7FFE0000, 0x10000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == (void *)0x7FFE0000;
    tt_vm_seal_above_user_limit();
}
/* Reserve every unmapped gap above user_limit (0x7FFEFFFF on 32-bit non-LAA) with PROT_NONE | MAP_NORESERVE |
 * MAP_FIXED_NOREPLACE. Safe to re-run at runtime whenever a host library (Vulkan ICD, PipeWire, glibc) unmaps
 * temporary mappings above 2 GiB and opens a fresh hole that Linux's top-down mmap would otherwise prefer.
 * Single-flight gate + off-lock /proc/self/maps streaming in static buffers so SuspendThread never stalls
 * behind /proc/self/maps I/O, arbitrary VMA counts never truncate, and zero heap allocations occur. */
struct high_vma { uintptr_t lo, hi; bool is_stack; };
struct high_seal_state {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool active = false;
    int fd = -1;
    uint64_t start_gen = 0;
    uint64_t done_gen = 0;
    high_vma hvmas[8192];
    char line_buf[8192];
};
static high_seal_state g_high_seal;
static void high_seal_release_unwind(void *arg)
{
    if (!arg) return;
    int fd = -1;
    {
        tt::PlainLock l(g_high_seal.lock);
        fd = g_high_seal.fd;
        g_high_seal.fd = -1;
        g_high_seal.active = false;
        pthread_cond_broadcast(&g_high_seal.cv);
    }
    if (fd >= 0) close(fd);
}
static void seal_high_vmas_work(tt::UnwindUndo *u)
{
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock l(g_high_seal.lock);
        const uint64_t arrived_gen = g_high_seal.start_gen;
        while (g_high_seal.active && !tt_process_only_exiter())
            tt_cond_wait_look(&g_high_seal.cv, &g_high_seal.lock);
        if (g_high_seal.active || g_high_seal.done_gen > arrived_gen) return;
        my_gen = ++g_high_seal.start_gen;
        g_high_seal.active = true;
        if (u) u->held(&g_high_seal);
        tt_nosuspend_enter();
    }

    uintptr_t limit_start = user_limit + 1;
    bool sealed_ok = false;
    auto reserve = [](uintptr_t a, uintptr_t e) {
        return e > a && mmap((void *)a, e - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == (void *)a;
    };
    for (;;) {
        int fd;
        {
            tt::NoStop ns;
            do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            if (fd >= 0) { tt::SysvScopedLock l(g_high_seal.lock); g_high_seal.fd = fd; }
        }
        if (fd < 0) break;

        size_t nvma = 0, carry = 0;
        bool discard_rest = false, overflowed = false, read_err = false;
        auto parse_line = [&](char *l) {
            char *end = NULL;
            uintptr_t lo = strtoul(l, &end, 16);
            uintptr_t hi = (end && *end == '-') ? strtoul(end + 1, NULL, 16) : 0;
            if (hi <= limit_start) return;
            if (nvma < sizeof g_high_seal.hvmas / sizeof g_high_seal.hvmas[0]) {
                g_high_seal.hvmas[nvma++] = { lo, hi, strstr(l, "[stack]") != NULL };
            } else {
                overflowed = true;
            }
        };
        for (;;) {
            ssize_t r = read(fd, g_high_seal.line_buf + carry, sizeof g_high_seal.line_buf - 1 - carry);
            if (r < 0) { if (errno == EINTR) continue; read_err = true; break; }
            if (r == 0) break;
            size_t len = carry + (size_t)r;
            g_high_seal.line_buf[len] = 0;
            char *p = g_high_seal.line_buf, *nl;
            while ((nl = strchr(p, '\n')) != NULL) {
                *nl = 0;
                if (!discard_rest) parse_line(p);
                discard_rest = false;
                p = nl + 1;
            }
            if (overflowed) break;
            size_t rem = len - (size_t)(p - g_high_seal.line_buf);
            if (rem == sizeof g_high_seal.line_buf - 1) {
                /* Overlong line: parse its address range from the head and skip until '\n'. */
                if (!discard_rest) parse_line(p);
                discard_rest = true;
                carry = 0;
            } else {
                if (rem && p != g_high_seal.line_buf) memmove(g_high_seal.line_buf, p, rem);
                carry = rem;
            }
        }
        if (!read_err && !overflowed && carry > 0 && !discard_rest) {
            g_high_seal.line_buf[carry] = 0;
            parse_line(g_high_seal.line_buf);
        }
        {
            tt::SysvScopedLock l(g_high_seal.lock);
            g_high_seal.fd = -1;
            close(fd);
        }
        if (read_err) break;

        uintptr_t cur = limit_start;
        for (size_t i = 0; i < nvma; i++) {
            /* the initial thread's stack grows down on demand: leave it 512 KiB of room (less than the
             * kernel's 1 MiB stack guard gap, where nothing else can be mapped; idempotent on re-seals) */
            uintptr_t stop = g_high_seal.hvmas[i].lo;
            if (g_high_seal.hvmas[i].is_stack) stop = g_high_seal.hvmas[i].lo > 0x80000 ? g_high_seal.hvmas[i].lo - 0x80000 : 0;
            if (stop > cur) reserve(cur, stop);
            if (g_high_seal.hvmas[i].hi > cur) cur = g_high_seal.hvmas[i].hi;
        }
        if (!overflowed) {
            /* beyond the last mapping, as far as the kernel lets a 32-bit process map (0xFFFFE000 on a 64-bit kernel,
             * 0xC0000000 on a 32-bit one) */
            for (uintptr_t top : { 0xFFFFF000u, 0xFFFFE000u, 0xFFFFD000u, 0xFFFF0000u, 0xC0000000u })
                if (cur < top && reserve(cur, top)) break;
            sealed_ok = true;
            break;
        }
        if (cur <= limit_start) break;
        limit_start = cur;
    }

    {
        tt::SysvScopedLock l(g_high_seal.lock);
        if (sealed_ok) g_high_seal.done_gen = my_gen;
        g_high_seal.active = false;
        if (u) u->end();
        pthread_cond_broadcast(&g_high_seal.cv);
        tt_nosuspend_leave();
    }
}
void tt_vm_seal_above_user_limit(void)
{
    if (user_limit >= 0xFFFEFFFFu) return;
    tt::KeepErrno keep_errno;
    if (tt_thread_has_teb()) {
        tt::UnwindUndo u(nullptr, high_seal_release_unwind, /*at_end=*/true);
        seal_high_vmas_work(&u);
    } else {
        seal_high_vmas_work(nullptr);
    }
}
static void seal_high_mapping(void *p, size_t map_len)
{
    uintptr_t a = (uintptr_t)p;
    uintptr_t lim = user_limit + 1;
    if (a >= lim) {
        if (mmap(p, map_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED)
            munmap(p, map_len);
    } else if (map_len > lim - a) {
        size_t lo_len = lim - a;
        size_t hi_len = map_len - lo_len;
        munmap(p, lo_len);
        if (mmap((void *)lim, hi_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED)
            munmap((void *)lim, hi_len);
    } else {
        munmap(p, map_len);
    }
}
void *tt_vm_mmap_user(size_t size, int prot, int flags, int fd, off_t off)
{
    if (user_limit >= 0xFFFEFFFFu || !size) {
        void *p = mmap(NULL, size, prot, flags, fd, off);
        if (p != MAP_FAILED) vm_changed();
        return p;
    }
    size_t map_len = (size + 0xFFFu) & ~(size_t)0xFFFu;
    if (map_len < size) { errno = ENOMEM; return MAP_FAILED; }
    for (int attempt = 0; attempt < 16; attempt++) {
        void *p = mmap(NULL, size, prot, flags, fd, off);
        if (p == MAP_FAILED) return MAP_FAILED;
        if (!beyond_limit(p, map_len)) { vm_changed(); return p; }
        /* A host library or thread unmapped a hole above user_limit: seal this range in place (never
         * munmap it back into a hole), sweep all remaining high gaps, and retry. */
        seal_high_mapping(p, map_len);
        tt_vm_seal_above_user_limit();
    }
    errno = ENOMEM;
    return MAP_FAILED;
}
/* Any address above user_limit (2 GiB for non-LAA, 4 GiB for LAA) is beyond Windows user space. */
static bool beyond_user_space(const void *a)
{
    return (uintptr_t)a > user_limit;
}
#endif

TT_EXPORTS("kernel32", k32misc_vm, TT_X(VirtualAlloc), TT_X(VirtualAllocEx), TT_X(VirtualFree), TT_X(VirtualFreeEx), TT_X(VirtualProtect),
    TT_X(VirtualProtectEx), TT_X(VirtualQuery), TT_X(VirtualQueryEx), TT_X(FlushInstructionCache), TT_X(FlushProcessWriteBuffers),
    TT_X(GetLargePageMinimum))
