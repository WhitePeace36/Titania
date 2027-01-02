/*
 * Write watching: VirtualAlloc(MEM_WRITE_WATCH), GetWriteWatch, ResetWriteWatch. The .NET runtime's
 * garbage collector finds the pages a program wrote during a concurrent collection this way.
 *
 * The kernel tracks the writes: the range is registered with an asynchronous write-protecting
 * userfaultfd (UFFD_FEATURE_WP_ASYNC: a write to a protected page is resolved by the kernel, which
 * marks the page written; no fault reaches us, writes by the kernel itself included), and the
 * PAGEMAP_SCAN ioctl of /proc/self/pagemap reports the written pages and, atomically, protects
 * them again (WRITE_WATCH_FLAG_RESET). Without that support (Linux before 6.7, userfaultfd
 * disabled) MEM_WRITE_WATCH allocations fail with ERROR_NOT_SUPPORTED: callers such as the .NET
 * runtime then work without write watching, never with wrong results.
 *
 * The allocation itself is kernel32.cpp's; it calls tt_write_watch_add/remove/rearm.
 */
#include "titania.h"
#include "nt_io.h"
#include "util/page_writes.h"
#include "util/handle_rights.h"
#include "util/sysv_lock.h"
#include <optional>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#define TT_NOSP __attribute__((no_stack_protector))

namespace {
pthread_mutex_t ww_lock = PTHREAD_MUTEX_INITIALIZER;
/* Canonical lock order: mem_lock -> ww_op_stripes[0..63] (ascending) -> ww_lock.
 * Per-region operation stripes keep PAGEMAP_SCAN, process_vm_writev, and UFFDIO_WRITEPROTECT off
 * ww_lock without stalling unrelated watched regions, while synchronizing remove/partial_release/rearm/
 * on_protect against in-flight GetWriteWatch/ResetWriteWatch/copy_no_trigger (preventing VirtualFree+
 * realloc ABA and transient dirty latching). Never allocate via glibc or take mem_lock under these locks. */
struct alignas(64) ww_stripe { pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER; };
static_assert(alignof(ww_stripe) >= 64 && (sizeof(ww_stripe) % 64) == 0);
ww_stripe ww_op_stripes[64];
uint64_t ww_next_gen = 0;
tt::page_writes kernel;
struct watch { uintptr_t base; size_t size; uint64_t *latched; size_t latched_bytes; size_t latched_count; uint64_t gen; };
/* pages, not the heap: tt_write_watch_add runs under kernel32_vm.cpp's mem_lock, which no malloc may happen under
 * (its fault handlers take it; a guarded heap page or glibc's arena lock would end the process or deadlock) */
watch *watches; size_t capwatches;
inline uint64_t ww_alloc_gen_locked() { if (!++ww_next_gen) ++ww_next_gen; return ww_next_gen; }
} // namespace

/* Exported atomic count + [min, max) bounds so hot I/O/VM paths fast-reject in O(1) lock-free. */
size_t tt_write_watch_count = 0;
uintptr_t tt_write_watch_min = ~(uintptr_t)0;
uintptr_t tt_write_watch_max = 0;

namespace {
static inline __attribute__((always_inline)) bool ww_bounds_may_overlap(uintptr_t lo, uintptr_t hi)
{
    if (__builtin_expect(__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) == 0, 1)) return false;
    uintptr_t wmin = __atomic_load_n(&tt_write_watch_min, __ATOMIC_ACQUIRE);
    uintptr_t wmax = __atomic_load_n(&tt_write_watch_max, __ATOMIC_ACQUIRE);
    return hi > wmin && lo < wmax;
}
static inline void ww_publish_locked(size_t n)
{
    if (n) {
        __atomic_store_n(&tt_write_watch_min, watches[0].base, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_write_watch_max, watches[n - 1].base + watches[n - 1].size, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_write_watch_count, n, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(&tt_write_watch_count, (size_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_write_watch_min, ~(uintptr_t)0, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_write_watch_max, (uintptr_t)0, __ATOMIC_RELEASE);
    }
}
/* First index i with watches[i].base + watches[i].size > addr (watches[] is sorted by base and disjoint). */
size_t lower_bound_end_locked(uintptr_t addr)
{
    size_t lo = 0, hi = tt_write_watch_count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (watches[mid].base + watches[mid].size <= addr) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
/* First index i with watches[i].base >= base. */
size_t lower_bound_base_locked(uintptr_t base)
{
    size_t lo = 0, hi = tt_write_watch_count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        if (watches[mid].base < base) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* the watch holding [a, a+n), or null */
watch *find_locked(uintptr_t a, size_t n)
{
    size_t i = lower_bound_end_locked(a);
    if (i < tt_write_watch_count) {
        watch &w = watches[i];
        if (a >= w.base && a - w.base < w.size && n <= w.size - (a - w.base)) return &w;
    }
    return nullptr;
}
struct WwRegionGuard {
    int stripe = -1;
    bool ww_held = false;
    watch *w = nullptr;
    size_t idx = 0;

    template <typename FindFn>
    void lock_for(FindFn find_fn) {
        for (;;) {
            uint64_t gen = 0;
            {
                tt::SysvScopedLock l(ww_lock);
                size_t i = find_fn();
                if (i >= tt_write_watch_count) return;
                gen = watches[i].gen;
            }
            int s = (int)(gen & 63u);
            pthread_mutex_lock(&ww_op_stripes[s].mu);
            pthread_mutex_lock(&ww_lock);
            size_t i = find_fn();
            if (i < tt_write_watch_count && watches[i].gen == gen) {
                stripe = s;
                ww_held = true;
                idx = i;
                w = &watches[i];
                return;
            }
            pthread_mutex_unlock(&ww_lock);
            pthread_mutex_unlock(&ww_op_stripes[s].mu);
            if (i >= tt_write_watch_count) return;
        }
    }
    ~WwRegionGuard() {
        if (ww_held) pthread_mutex_unlock(&ww_lock);
        if (stripe >= 0) pthread_mutex_unlock(&ww_op_stripes[stripe].mu);
    }
    WwRegionGuard() = default;
    WwRegionGuard(const WwRegionGuard &) = delete;
    WwRegionGuard &operator=(const WwRegionGuard &) = delete;
};
bool ensure_latched_locked(watch *w)
{
    if (w->latched) return true;
    size_t npages = w->size >> 12;
    size_t bytes = (((npages + 63) / 64) * sizeof(uint64_t) + 0xFFF) & ~(size_t)0xFFF;
    if (!bytes) bytes = 0x1000;
    void *p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    tt_vm_hide_range(p, bytes);
    w->latched = (uint64_t *)p;
    w->latched_bytes = bytes;
    return true;
}
void latched_set(watch *w, uintptr_t p)
{
    size_t idx = (p - w->base) >> 12;
    uint64_t mask = (uint64_t)1 << (idx & 63);
    if (!(w->latched[idx >> 6] & mask)) {
        w->latched[idx >> 6] |= mask;
        w->latched_count++;
    }
}
void latched_clear_bit(watch *w, uintptr_t p)
{
    if (!w->latched_count) return;
    size_t idx = (p - w->base) >> 12;
    uint64_t mask = (uint64_t)1 << (idx & 63);
    if (w->latched[idx >> 6] & mask) {
        w->latched[idx >> 6] &= ~mask;
        w->latched_count--;
    }
}
void latched_clear_range(watch *w, uintptr_t lo, uintptr_t hi)
{
    if (!w->latched || !w->latched_count || hi <= lo) return;
    size_t i0 = (lo - w->base) >> 12, i1 = (hi - w->base) >> 12;
    if (i0 >= i1) return;
    if (lo == w->base && hi == w->base + w->size) {
        memset(w->latched, 0, ((i1 + 63) >> 6) * sizeof(uint64_t));
        w->latched_count = 0;
        return;
    }
    size_t w0 = i0 >> 6, w1 = (i1 - 1) >> 6;
    uint64_t m0 = ~(uint64_t)0 << (i0 & 63);
    uint64_t m1 = (i1 & 63) ? (((uint64_t)1 << (i1 & 63)) - 1) : ~(uint64_t)0;
    if (w0 == w1) {
        uint64_t mask = m0 & m1;
        uint64_t old = w->latched[w0];
        uint64_t cleared = old & mask;
        if (cleared) {
            w->latched[w0] = old & ~mask;
            w->latched_count -= (size_t)__builtin_popcountll(cleared);
        }
        return;
    }
    uint64_t old0 = w->latched[w0], c0 = old0 & m0;
    if (c0) {
        w->latched[w0] = old0 & ~m0;
        w->latched_count -= (size_t)__builtin_popcountll(c0);
        if (!w->latched_count) return;
    }
    for (size_t wi = w0 + 1; wi < w1; wi++) {
        uint64_t old = w->latched[wi];
        if (old) {
            w->latched[wi] = 0;
            w->latched_count -= (size_t)__builtin_popcountll(old);
            if (!w->latched_count) return;
        }
    }
    uint64_t old1 = w->latched[w1], c1 = old1 & m1;
    if (c1) {
        w->latched[w1] = old1 & ~m1;
        w->latched_count -= (size_t)__builtin_popcountll(c1);
    }
}
} // namespace

/* Pre-touch 8 KiB top-down before locking ww_lock so stack growth on t->win_stack cannot fault
 * into tt_vm_fault -> mem_lock while ww_lock is held (canonical order is mem_lock -> ww_lock). */
static __attribute__((noinline)) void ww_pretouch_stack(void)
{
    volatile char pad[8192];
    pad[8191] = 0;
    pad[4095] = 0;
    pad[0] = 0;
    (void)pad;
}

/* a new MEM_WRITE_WATCH reservation: false when write watching is not available */
bool tt_write_watch_add(void *base, size_t size)
{
    ww_pretouch_stack();
    tt::SysvScopedLock l(ww_lock);
    if (!kernel.open_once()) return false;
    if (tt_write_watch_count == capwatches) {
        size_t cap = capwatches ? capwatches * 2 : 4096 / sizeof(watch);
        void *p = mmap(nullptr, cap * sizeof(watch), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return false;
        tt_vm_hide_range(p, cap * sizeof(watch));
        if (watches) {
            memcpy(p, watches, tt_write_watch_count * sizeof(watch));
            tt_vm_unhide_range(watches, capwatches * sizeof(watch));
            munmap(watches, capwatches * sizeof(watch));
        }
        watches = (watch *)p; capwatches = cap;
    }
    if (!kernel.arm((uintptr_t)base, size)) return false;
    size_t pos = lower_bound_base_locked((uintptr_t)base);
    if (pos < tt_write_watch_count)
        memmove(&watches[pos + 1], &watches[pos], (tt_write_watch_count - pos) * sizeof(watch));
    watches[pos] = { (uintptr_t)base, size, nullptr, 0, 0, ww_alloc_gen_locked() };
    ww_publish_locked(tt_write_watch_count + 1);
    return true;
}
void tt_write_watch_remove(void *base)
{
    uintptr_t b = (uintptr_t)base;
    if (!ww_bounds_may_overlap(b, b < ~(uintptr_t)0 ? b + 1 : b)) return;
    ww_pretouch_stack();
    WwRegionGuard g;
    g.lock_for([b]() -> size_t {
        size_t i = lower_bound_base_locked(b);
        return (i < tt_write_watch_count && watches[i].base == b) ? i : tt_write_watch_count;
    });
    if (!g.w) return;
    size_t i = g.idx;
    if (watches[i].latched) {
        tt_vm_unhide_range(watches[i].latched, watches[i].latched_bytes);
        munmap(watches[i].latched, watches[i].latched_bytes);
    }
    size_t nn = tt_write_watch_count - 1;
    memmove(&watches[i], &watches[i + 1], (nn - i) * sizeof(watch));
    ww_publish_locked(nn);
}
void tt_write_watch_on_partial_release(void *alloc_base, void *rel_base, size_t rel_size)
{
    uintptr_t rb = (uintptr_t)rel_base, re = rb + rel_size;
    if (re <= rb || !ww_bounds_may_overlap(rb, re)) return;
    ww_pretouch_stack();
    uintptr_t ab = (uintptr_t)alloc_base;
    WwRegionGuard g;
    g.lock_for([ab]() -> size_t {
        size_t i = lower_bound_base_locked(ab);
        return (i < tt_write_watch_count && watches[i].base == ab) ? i : tt_write_watch_count;
    });
    if (!g.w) return;
    size_t i = g.idx;
    watch orig = watches[i];
    uintptr_t wb = orig.base, we = wb + orig.size;
    if (re <= wb || rb >= we) return;
    bool have_lo = rb > wb, have_hi = re < we;
    auto fill_sub = [&](watch &dst, uintptr_t sb, uintptr_t se) {
        dst = { sb, se - sb, nullptr, 0, 0, ww_alloc_gen_locked() };
        if (orig.latched && orig.latched_count && sb < se) {
            size_t i0 = (sb - orig.base) >> 12, i1 = (se - orig.base) >> 12;
            size_t w0 = i0 >> 6, w1 = (i1 - 1) >> 6;
            for (size_t wi = w0; wi <= w1; wi++) {
                uint64_t word = orig.latched[wi];
                if (!word) continue;
                if (wi == w0) word &= ~(uint64_t)0 << (i0 & 63);
                if (wi == w1 && (i1 & 63)) word &= ((uint64_t)1 << (i1 & 63)) - 1;
                while (word) {
                    unsigned bit = (unsigned)__builtin_ctzll(word);
                    word &= word - 1;
                    uintptr_t p = orig.base + (((wi << 6) + bit) << 12);
                    if (!ensure_latched_locked(&dst)) return;
                    latched_set(&dst, p);
                }
            }
        }
    };
    if (!have_lo && !have_hi) {
        size_t nn = tt_write_watch_count - 1;
        memmove(&watches[i], &watches[i + 1], (nn - i) * sizeof(watch));
        ww_publish_locked(nn);
    } else if (have_lo && have_hi) {
        if (tt_write_watch_count == capwatches) {
            size_t nc = capwatches ? capwatches * 2 : 4096 / sizeof(watch);
            watch *nw = (watch *)mmap(NULL, nc * sizeof *nw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (nw == MAP_FAILED) return; /* keep unsplit watch + orig.latched intact instead of dropping [re, we) */
            tt_vm_hide_range(nw, nc * sizeof *nw);
            if (watches) { memcpy(nw, watches, tt_write_watch_count * sizeof *nw); tt_vm_unhide_range(watches, capwatches * sizeof *watches); munmap(watches, capwatches * sizeof *watches); }
            watches = nw; capwatches = nc;
        }
        fill_sub(watches[i], wb, rb);
        if (i + 1 < tt_write_watch_count)
            memmove(&watches[i + 2], &watches[i + 1], (tt_write_watch_count - i - 1) * sizeof(watch));
        fill_sub(watches[i + 1], re, we);
        ww_publish_locked(tt_write_watch_count + 1);
    } else {
        fill_sub(watches[i], have_lo ? wb : re, have_lo ? rb : we);
        ww_publish_locked(tt_write_watch_count);
    }
    if (orig.latched) {
        tt_vm_unhide_range(orig.latched, orig.latched_bytes);
        munmap(orig.latched, orig.latched_bytes);
    }
}
/* pages of a watched range were replaced (decommitted): watch the new mapping, its pages not written */
void tt_write_watch_rearm(void *addr, size_t size)
{
    uintptr_t a = (uintptr_t)addr, e = a + size;
    if (!size || (e > a && !ww_bounds_may_overlap(a, e))) return;
    ww_pretouch_stack();
    WwRegionGuard g;
    g.lock_for([a, size]() -> size_t {
        if (kernel.uffd < 0) return tt_write_watch_count;
        watch *w = find_locked(a, size);
        return w ? (size_t)(w - watches) : tt_write_watch_count;
    });
    if (g.w) kernel.arm(a, size);
}
/* Win11 latches write-watch dirty pages when VirtualProtect touches a watched range so a later
 * MEM_DECOMMIT preserves those dirty pages until ResetWriteWatch / WRITE_WATCH_FLAG_RESET. */
void tt_write_watch_on_protect(void *addr, size_t size)
{
    if (!__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE)) return;
    uintptr_t a = (uintptr_t)addr & ~(uintptr_t)0xFFF;
    uintptr_t e = ((uintptr_t)addr + size + 0xFFF) & ~(uintptr_t)0xFFF;
    if (e <= a || !ww_bounds_may_overlap(a, e)) return;
    ww_pretouch_stack();
    WwRegionGuard g;
    g.lock_for([a, e]() -> size_t {
        if (kernel.uffd < 0) return tt_write_watch_count;
        watch *w = find_locked(a, e - a);
        return w ? (size_t)(w - watches) : tt_write_watch_count;
    });
    if (!g.w) return;
    watch *w = g.w;
    kernel.each_written(a, e, [w](uintptr_t lo, uintptr_t hi) {
        if (!ensure_latched_locked(w)) return false;
        for (; lo < hi; lo += 0x1000) latched_set(w, lo);
        return true;
    });
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS ww_check_process_slow(HANDLE process)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0008 /* PROCESS_VM_OPERATION */)) return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
    if (r && !tt_process_is_self(r.get())) return (NTSTATUS)0xC00000BB;    /* STATUS_NOT_SUPPORTED */
    return 0;
}

static inline bool ww_page_bounds(void *base, SIZE_T size, uintptr_t *lo, uintptr_t *hi)
{
    if (!size) return false;
    uintptr_t raw = (uintptr_t)base;
    if (size > ~(uintptr_t)0 - raw) return false;
    uintptr_t end_raw = raw + size;
    if (end_raw > ~(uintptr_t)0 - 0xFFF) return false;
    uintptr_t a = raw & ~(uintptr_t)0xFFF;
    uintptr_t e = (end_raw + 0xFFF) & ~(uintptr_t)0xFFF;
    if (e <= a) return false;
    *lo = a; *hi = e;
    return true;
}

bool tt_write_watch_overlaps_iov(const struct iovec *iov, size_t n)
{
    if (!__atomic_load_n(&tt_write_watch_count, __ATOMIC_ACQUIRE) || !iov || !n) return false;
    uintptr_t wmin = __atomic_load_n(&tt_write_watch_min, __ATOMIC_ACQUIRE);
    uintptr_t wmax = __atomic_load_n(&tt_write_watch_max, __ATOMIC_ACQUIRE);
    bool maybe = false;
    for (size_t k = 0; k < n; k++) {
        if (!iov[k].iov_len || !iov[k].iov_base) continue;
        uintptr_t lo = (uintptr_t)iov[k].iov_base;
        uintptr_t hi = lo + iov[k].iov_len;
        if (hi < lo) hi = ~(uintptr_t)0;
        if (hi > wmin && lo < wmax) { maybe = true; break; }
    }
    if (!maybe) return false;
    ww_pretouch_stack();
    tt::SysvScopedLock l(ww_lock);
    if (kernel.uffd < 0 || !tt_write_watch_count) return false;
    for (size_t k = 0; k < n; k++) {
        if (!iov[k].iov_len || !iov[k].iov_base) continue;
        uintptr_t lo = (uintptr_t)iov[k].iov_base;
        uintptr_t hi = lo + iov[k].iov_len;
        if (hi < lo) hi = ~(uintptr_t)0;
        size_t i = lower_bound_end_locked(lo);
        if (i < tt_write_watch_count && watches[i].base < hi) return true;
    }
    return false;
}

extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* src/kernel32_vm.cpp */

/* Copy received I/O data into guest memory without marking clean MEM_WRITE_WATCH pages dirty
 * (Win11 AFD writes via kernel MDL mappings, bypassing user PTE write-watch tracking). */
bool tt_write_watch_copy_no_trigger(void *dst, const void *src, size_t len)
{
    if (!len) return true;
    uintptr_t a = 0, e = 0;
    if (!ww_page_bounds(dst, len, &a, &e)) { errno = EFAULT; return false; }
    /* Materialize any PAGE_WRITECOPY (.bss) pages before ww_lock (canonical order: mem_lock -> ww_lock)
     * so process_vm_writev never returns EFAULT on mixed WriteWatch + .bss iovecs. */
    tt_vm_cow_materialize(dst, len);
    struct ww_snap { uintptr_t lo, hi; uint64_t gen; };
    ww_snap snap_stk[8];
    ww_snap *snaps = snap_stk;
    size_t snap_cap = 8, nsnaps = 0;
    struct SnapGuard { ww_snap *p, *s; ~SnapGuard() { if (p && p != s) free(p); } } sg{ nullptr, snap_stk };
    size_t npages = (size_t)((e - a) >> 12);
    size_t nwords = (npages + 63) >> 6;
    uint64_t dirty_stk[32] = {};
    std::optional<tt::Malloc<uint64_t>> dirty_heap;
    uint64_t *dirty = dirty_stk;
    auto do_write = [&]() -> size_t {
        pid_t self = getpid();
        size_t off = 0;
        while (off < len) {
            struct iovec li = { const_cast<char *>((const char *)src + off), len - off };
            struct iovec ri = { (char *)dst + off, len - off };
            ssize_t w = process_vm_writev(self, &li, 1, &ri, 1, 0);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                break;
            }
            off += (size_t)w;
        }
        return off;
    };
    int pagemap_fd = -1;
    ww_pretouch_stack();
    for (;;) {
        size_t need_snaps = 0;
        {
            tt::SysvScopedLock l(ww_lock);
            nsnaps = 0;
            if (kernel.uffd >= 0) {
                pagemap_fd = kernel.pagemap;
                size_t first = lower_bound_end_locked(a);
                for (size_t i = first; i < tt_write_watch_count && watches[i].base < e; i++) {
                    uintptr_t wb = watches[i].base, we = wb + watches[i].size;
                    uintptr_t lo = a > wb ? a : wb, hi = e < we ? e : we;
                    if (lo < hi) need_snaps++;
                }
                if (need_snaps <= snap_cap) {
                    for (size_t i = first; i < tt_write_watch_count && watches[i].base < e; i++) {
                        uintptr_t wb = watches[i].base, we = wb + watches[i].size;
                        uintptr_t lo = a > wb ? a : wb, hi = e < we ? e : we;
                        if (lo < hi) snaps[nsnaps++] = { lo, hi, watches[i].gen };
                    }
                }
            }
        }
        if (need_snaps > snap_cap) {
            /* Allocate outside ww_lock and ww_op_stripes to avoid mem_lock -> ww_lock -> glibc_arena cycle. */
            size_t new_cap = 0, bytes = 0;
            if (!tt::checked_add(need_snaps, (size_t)8u, &new_cap) ||
                !tt::checked_mul(new_cap, sizeof(ww_snap), &bytes)) {
                errno = ENOMEM;
                return false;
            }
            ww_snap *p = (ww_snap *)malloc(bytes);
            if (!p) { errno = ENOMEM; return false; }
            if (sg.p && sg.p != snap_stk) free(sg.p);
            snaps = p;
            sg.p = p;
            snap_cap = new_cap;
            continue;
        }
        if (!nsnaps) {
            if (do_write() < len) { errno = EFAULT; return false; }
            return true;
        }
        if (nwords > 32 && !dirty_heap) {
            dirty = (uint64_t *)calloc(nwords, sizeof(uint64_t));
            if (!dirty) { errno = ENOMEM; return false; }
            dirty_heap.emplace(dirty);
        } else if (dirty_heap) {
            memset(dirty, 0, nwords * sizeof(uint64_t));
        } else {
            memset(dirty_stk, 0, sizeof(dirty_stk));
        }

        /* Lock distinct op-stripes in ascending order (outer to ww_lock) and re-verify overlapping watches.
         * Once verified, remove/partial_release/rearm/on_protect/GetWriteWatch/ResetWriteWatch on these
         * watched regions cannot run until op_guard releases. */
        uint8_t stripe_ids[64];
        size_t nstripes = 0;
        uint64_t smask = 0;
        for (size_t i = 0; i < nsnaps; i++) smask |= (uint64_t)1u << (snaps[i].gen & 63u);
        for (uint8_t s = 0; smask; s++, smask >>= 1) if (smask & 1u) stripe_ids[nstripes++] = s;
        struct StripeGuard {
            const uint8_t *ids; size_t n;
            StripeGuard(const uint8_t *i, size_t cnt) : ids(i), n(cnt) {
                for (size_t k = 0; k < n; k++) pthread_mutex_lock(&ww_op_stripes[ids[k]].mu);
            }
            ~StripeGuard() {
                for (size_t k = n; k > 0; k--) pthread_mutex_unlock(&ww_op_stripes[ids[k - 1]].mu);
            }
        } op_guard(stripe_ids, nstripes);

        bool match = true;
        {
            tt::SysvScopedLock l(ww_lock);
            if (kernel.uffd < 0) {
                match = false;
            } else {
                size_t first = lower_bound_end_locked(a);
                size_t idx = 0;
                for (size_t i = first; i < tt_write_watch_count && watches[i].base < e; i++) {
                    uintptr_t wb = watches[i].base, we = wb + watches[i].size;
                    uintptr_t lo = a > wb ? a : wb, hi = e < we ? e : we;
                    if (lo >= hi) continue;
                    if (idx >= nsnaps || snaps[idx].lo != lo || snaps[idx].hi != hi || snaps[idx].gen != watches[i].gen) {
                        match = false;
                        break;
                    }
                    idx++;
                }
                if (idx != nsnaps) match = false;
            }
        }
        if (!match) continue;

        struct page_region out[64];
        bool scan_ok = true;
        for (size_t i = 0; i < nsnaps && scan_ok; i++) {
            uintptr_t at = snaps[i].lo, hi = snaps[i].hi;
            while (at < hi) {
                struct pm_scan_arg s = {};
                s.size = sizeof s;
                s.start = at; s.end = hi;
                s.vec = (uintptr_t)out; s.vec_len = 64;
                s.category_mask = PAGE_IS_WRITTEN; s.return_mask = PAGE_IS_WRITTEN;
                long n;
                do { n = ioctl(pagemap_fd, PAGEMAP_SCAN, &s); } while (n < 0 && errno == EINTR);
                if (n < 0) { scan_ok = false; break; }
                for (long j = 0; j < n; j++)
                    for (uintptr_t p = out[j].start; p < out[j].end; p += 0x1000) {
                        size_t idx = (size_t)((p - a) >> 12);
                        dirty[idx >> 6] |= (uint64_t)1 << (idx & 63);
                    }
                if (s.walk_end <= at) break;
                at = s.walk_end;
            }
        }
        /* process_vm_writev returns EFAULT without raising SIGSEGV -> tt_vm_fault -> mem_lock. */
        size_t off = do_write();
        if (scan_ok && off > 0) {
            uintptr_t wrote_end = ((uintptr_t)dst + off + 0xFFF) & ~(uintptr_t)0xFFF;
            if (wrote_end > e || wrote_end < a) wrote_end = e;
            for (size_t i = 0; i < nsnaps; i++) {
                uintptr_t lo = snaps[i].lo, hi = wrote_end < snaps[i].hi ? wrote_end : snaps[i].hi;
                if (lo >= hi) continue;
                uintptr_t run = 0;
                for (uintptr_t p = lo; p < hi; p += 0x1000) {
                    size_t idx = (size_t)((p - a) >> 12);
                    bool was_dirty = (dirty[idx >> 6] & ((uint64_t)1 << (idx & 63))) != 0;
                    if (!was_dirty) {
                        if (!run) run = p;
                    } else if (run) {
                        kernel.protect(run, p - run);
                        run = 0;
                    }
                }
                if (run) kernel.protect(run, hi - run);
            }
        }
        if (off < len) { errno = EFAULT; return false; }
        return true;
    }
}

static WINAPI __attribute__((noinline)) NTSTATUS nt_get_write_watch_body(ULONG flags, uintptr_t a, uintptr_t e, size_t max_out,
                                                                         void **addrs, ULONG_PTR *count, ULONG *gran)
{
    constexpr NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005, ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    void *sbuf[128];
    void **staged = max_out <= 128 ? sbuf : (void **)malloc(max_out * sizeof(void *));
    if (!staged) return (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    struct StagedGuard { void **p, **s; ~StagedGuard() { if (p && p != s) free(p); } } sg{ staged, sbuf };
    struct page_region out[64];   /* stack SBO (<2 KiB); PAGEMAP_SCAN streams arbitrarily many regions in 64-entry chunks */
    ww_pretouch_stack();
    ULONG_PTR got = 0;
    for (;;) {
        uint64_t wgen = 0;
        int pagemap_fd = -1;
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w) return ST_BAD_PARAM;
            wgen = w->gen;
            pagemap_fd = kernel.pagemap;
        }
        tt::SysvScopedLock op_l(ww_op_stripes[wgen & 63u].mu);
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w) return ST_BAD_PARAM;
            if (w->gen != wgen) continue;
        }
        /* wgen is pinned by ww_op_stripes[wgen & 63u]: cannot be removed/split/reused until op_l unlocks. */
        bool reset = (flags & 1) != 0;
        uintptr_t lat_cur = a;
        auto emit_page = [&](watch *w, uintptr_t p) {
            staged[got++] = (void *)p;
            if (reset && w->latched_count) latched_clear_bit(w, p);
        };
        auto flush_latched_before = [&](watch *w, uintptr_t limit) {
            if (!w->latched || !w->latched_count || lat_cur >= limit || got >= max_out) {
                if (lat_cur < limit && got < max_out) lat_cur = limit;
                return;
            }
            size_t i0 = (lat_cur - w->base) >> 12;
            size_t i1 = (limit - w->base) >> 12;
            size_t w0 = i0 >> 6, w1 = (i1 - 1) >> 6;
            for (size_t wi = w0; wi <= w1 && got < max_out && w->latched_count; wi++) {
                uint64_t word = w->latched[wi];
                if (!word) continue;
                if (wi == w0) word &= ~(uint64_t)0 << (i0 & 63);
                if (wi == w1 && (i1 & 63)) word &= ((uint64_t)1 << (i1 & 63)) - 1;
                while (word && got < max_out) {
                    unsigned bit = (unsigned)__builtin_ctzll(word);
                    word &= word - 1;
                    uintptr_t p = w->base + (((wi << 6) + bit) << 12);
                    emit_page(w, p);
                    lat_cur = p + 0x1000;
                }
            }
            if (got < max_out && lat_cur < limit) lat_cur = limit;
        };
        uintptr_t at = a;
        while (got < max_out && at < e) {
            struct pm_scan_arg s = {};
            s.size = sizeof s;
            s.flags = reset ? PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC : 0;
            s.start = at; s.end = e;
            s.vec = (uintptr_t)out; s.vec_len = 64;
            s.max_pages = max_out - got;
            s.category_mask = PAGE_IS_WRITTEN; s.return_mask = PAGE_IS_WRITTEN;
            long n;
            do { n = ioctl(pagemap_fd, PAGEMAP_SCAN, &s); } while (n < 0 && errno == EINTR);
            if (n < 0) return ST_BAD_PARAM;
            if (n > 0) {
                tt::SysvScopedLock l(ww_lock);
                watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
                if (!w || w->gen != wgen) return ST_BAD_PARAM;
                for (long i = 0; i < n; i++)
                    for (uintptr_t p = out[i].start; p < out[i].end; p += 0x1000) {
                        if (got < max_out) {
                            flush_latched_before(w, p);
                            if (got < max_out) {
                                if (lat_cur == p) lat_cur += 0x1000;
                                emit_page(w, p);
                                continue;
                            }
                        }
                        if (reset) {
                            /* PAGEMAP_SCAN already cleared kernel WP on this page; latch it so the next call sees it. */
                            if (ensure_latched_locked(w)) latched_set(w, p);
                        } else {
                            goto done_scan_locked;
                        }
                    }
                if (false) {
done_scan_locked:
                    flush_latched_before(w, e);
                    goto done_scan_unlocked;
                }
            }
            if (s.walk_end <= at) break;
            at = s.walk_end;
        }
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w || w->gen != wgen) return ST_BAD_PARAM;
            flush_latched_before(w, e);
        }
done_scan_unlocked:
        break;
    }
    ULONG g = 0x1000;
    if ((got && !tt_poke_copy(addrs, staged, got * sizeof(void *))) ||
        !tt_poke_copy(count, &got, sizeof got) ||
        !tt_poke_copy(gran, &g, sizeof g))
        return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACC_VIOL;
    return 0;
}

static WINAPI TT_NOSP NTSTATUS tt_NtGetWriteWatch(HANDLE process, ULONG flags, void *base, SIZE_T size,
                                                  void **addrs, ULONG_PTR *count, ULONG *gran)
{
    constexpr NTSTATUS ST_ACC_VIOL = (NTSTATUS)0xC0000005, ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    NTSTATUS pst = ST_ACC_VIOL;
    if (!tt_probe_write_range(count, sizeof(ULONG_PTR), &pst)) return pst;
    if (!tt_probe_write_range(gran, sizeof(ULONG), &pst)) return pst;
    if (process != (HANDLE)(LONG_PTR)-1) {
        if (NTSTATUS st = ww_check_process_slow(process)) return st;
    }
    ULONG_PTR want = 0;
    if (!tt_peek_copy(&want, count, sizeof want)) return tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : ST_ACC_VIOL;
    if ((flags & ~1u /* WRITE_WATCH_FLAG_RESET */) || !size || !want) return ST_BAD_PARAM;
    if (want > SIZE_MAX / sizeof(void *)) return ST_ACC_VIOL;
    if (!tt_probe_write_range(addrs, want * sizeof(void *), &pst)) return pst;
    uintptr_t a = 0, e = 0;
    if (!ww_page_bounds(base, size, &a, &e)) return ST_BAD_PARAM;
    if (!ww_bounds_may_overlap(a, e)) return ST_BAD_PARAM;
    size_t max_out = (size_t)((e - a) >> 12);
    if (want < max_out) max_out = (size_t)want;
    return nt_get_write_watch_body(flags, a, e, max_out, addrs, count, gran);
}

static WINAPI __attribute__((noinline)) NTSTATUS nt_reset_write_watch_body(uintptr_t a, uintptr_t e)
{
    constexpr NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    ww_pretouch_stack();
    for (;;) {
        uint64_t wgen = 0;
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w) return ST_BAD_PARAM;
            wgen = w->gen;
        }
        tt::SysvScopedLock op_l(ww_op_stripes[wgen & 63u].mu);
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w) return ST_BAD_PARAM;
            if (w->gen != wgen) continue;
        }
        if (!kernel.protect(a, e - a)) return ST_BAD_PARAM;
        {
            tt::SysvScopedLock l(ww_lock);
            watch *w = kernel.uffd >= 0 ? find_locked(a, e - a) : nullptr;
            if (!w || w->gen != wgen) return ST_BAD_PARAM;
            latched_clear_range(w, a, e);
        }
        return 0;
    }
}

static WINAPI TT_NOSP NTSTATUS tt_NtResetWriteWatch(HANDLE process, void *base, SIZE_T size)
{
    constexpr NTSTATUS ST_BAD_PARAM = (NTSTATUS)0xC000000D;
    if (process != (HANDLE)(LONG_PTR)-1) {
        if (NTSTATUS st = ww_check_process_slow(process)) return st;
    }
    uintptr_t a = 0, e = 0;
    if (!ww_page_bounds(base, size, &a, &e)) return ST_BAD_PARAM;
    if (!ww_bounds_may_overlap(a, e)) return ST_BAD_PARAM;
    return nt_reset_write_watch_body(a, e);
}

static WINAPI TT_NOSP UINT tt_GetWriteWatch(DWORD flags, void *base, SIZE_T size, void **addrs, ULONG_PTR *count, ULONG *gran)
{
    NTSTATUS st = tt_NtGetWriteWatch((HANDLE)(LONG_PTR)-1, flags, base, size, addrs, count, gran);
    if (!st) return 0;
    tt_set_last_nt_error(st);
    return ~0u;
}
static WINAPI TT_NOSP UINT tt_ResetWriteWatch(void *base, SIZE_T size)
{
    NTSTATUS st = tt_NtResetWriteWatch((HANDLE)(LONG_PTR)-1, base, size);
    if (!st) return 0;
    tt_set_last_nt_error(st);
    return ~0u;
}

TT_EXPORTS("kernel32", writewatch, TT_X(GetWriteWatch), TT_X(ResetWriteWatch))
TT_EXPORTS("ntdll", writewatch_nt,
    TT_X(NtGetWriteWatch), TT_X(NtResetWriteWatch),
    { "ZwGetWriteWatch", (void *)tt_NtGetWriteWatch }, { "ZwResetWriteWatch", (void *)tt_NtResetWriteWatch })
