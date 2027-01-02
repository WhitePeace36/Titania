/*
 * gdi32: objects, device contexts, bitmaps and DIBs, regions, clipping and blits.
 * Lines, shapes and paths are in gdi_draw.cpp, fonts and text in gdi_text.cpp; gdi.h has the
 * painting model.
 *
 * GDI handles follow Windows' 32-bit layout: index (16 bits) | ExtType (7 bits) << 16 |
 * StockFlag << 23 | Generation (7 bits) << 24, mirrored in PEB->GdiSharedHandleTable.
 * One recursive lock serialises GDI.
 */
#include "gdi_internal.h"
#include "util/nested_suspend.h"
#include "util/code_ptr.h"
#include "util/dib.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include <unistd.h>
#include <new>
#include <unordered_map>

/* ------------------------------------------------------------------ handles */

alignas(64) static uint32_t g_gdi_mu = 0;   /* bit 0 = locked, bits 1..31 = waiter count (x2); tt_count_lock_acquire_slow */
alignas(64) static uint32_t g_gdi_excl = 0; /* 1 while exclusive gdi_lock() is active/draining readers, 2: and readers sleep on it */
alignas(64) static uint32_t g_gdi_late = 0; /* threads that slept for the lock and found it taken again: new gdi_lock() calls let them go first */
static uint32_t g_gdi_late_from, g_gdi_late_end, g_gdi_late_len;   /* the last round; approximate, only the speed depends on it */
alignas(64) static uint32_t g_gdi_stripe_next = 0;   /* isolated read-mostly count of stripes ever handed out */
struct alignas(64) gdi_reader_stripe {
    uint32_t in_use;   /* readers inside, and stripe_waited */
    int32_t  live_delta;
};
static gdi_reader_stripe g_gdi_stripes[64];
static thread_local int g_gdi_my_stripe = -1;
static thread_local int gdi_lock_depth = 0;

constexpr uint32_t stripe_waited = 1u << 31;   /* the writer sleeps until the last reader has left */
struct gdi_spin_adapt { unsigned misses, skips; };
static inline int gdi_spin_cap(int max_spin)
{
    int b = tt_wait_spin_budget();
    return b <= 0 ? 0 : (b < max_spin ? b : max_spin);
}
static inline __attribute__((always_inline)) int gdi_spin_budget(gdi_spin_adapt *st, int max_spin)
{
    int base = gdi_spin_cap(max_spin);
    if (base <= 0) return 0;
    if (st->misses >= 3u) {
        if (++st->skips < 16u) return 0;
        st->skips = 0;
        return (base + 3) >> 2;
    }
    st->skips = 0;
    if (st->misses == 2u) return (base + 3) >> 2;
    if (st->misses == 1u) return (base + 1) >> 1;
    return base;
}
/* a reader can stay for a whole BitBlt. No tt_ns_blocked: this thread has g_gdi_mu, a suspend must wait for its release */
static WINAPI __attribute__((noinline, cold)) void gdi_wait_stripe_idle(uint32_t k)
{
    static __thread gdi_spin_adapt stripe_spin;
    uint32_t *u = &g_gdi_stripes[k].in_use;
    int spin = gdi_spin_budget(&stripe_spin, 64);
    for (int i = 0; i < spin; i++) {
        if (__atomic_load_n(u, __ATOMIC_ACQUIRE) == 0u) {
            if (stripe_spin.misses) stripe_spin.misses--;
            return;
        }
        __builtin_ia32_pause();
    }
    if (spin > 0 && stripe_spin.misses < 3u) stripe_spin.misses++;
    for (uint32_t v; (v = __atomic_fetch_or(u, stripe_waited, __ATOMIC_ACQUIRE) | stripe_waited) != stripe_waited; ) tt_futex_wait(u, v, nullptr);
    __atomic_fetch_and(u, ~stripe_waited, __ATOMIC_RELAXED);
}
static WINAPI __attribute__((noinline, cold)) void gdi_stripe_wake(int s)
{
    tt_futex_wake(&g_gdi_stripes[s].in_use, 1);
}
static inline __attribute__((always_inline)) void gdi_stripe_leave(int s)
{
    if (__builtin_expect(__atomic_fetch_sub(&g_gdi_stripes[s].in_use, 1u, __ATOMIC_RELEASE) == (stripe_waited | 1u), 0))
        gdi_stripe_wake(s);
}
/* A sleeper needs tens of microseconds to come back; a thread that draws in a loop has the lock again by then, every time.
 * One that waited late_us and finds it taken again is late, and new gdi_lock() calls let it go first. Not at the first lost
 * race: with many threads nobody would draw between two wake-ups. With enough of them somebody has always waited that long,
 * so after each such round the lock is open for everyone for open_factor times as long: it costs a ninth of the time at most. */
static const uint32_t late_us = 100, open_factor = 8;
static uint32_t gdi_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)t.tv_sec * 1000000u + (uint32_t)t.tv_nsec / 1000u;
}
static uint32_t gdi_wait_start(void) { return (gdi_us() - 1u) | 1u; }   /* never 0, never in the future */
static bool gdi_is_late(uint32_t since)
{
    uint32_t end = __atomic_load_n(&g_gdi_late_end, __ATOMIC_ACQUIRE), now = gdi_us();   /* the clock last: a later end would wrap */
    return now - since >= late_us && (__atomic_load_n(&g_gdi_late, __ATOMIC_RELAXED) != 0u ||
           now - end >= open_factor * __atomic_load_n(&g_gdi_late_len, __ATOMIC_RELAXED));
}
/* The caller is in a no-suspend region of its own (depth 2 here): SuspendThread does not wait for this thread, which goes
 * on and stops after its GDI call, so a stopped or terminated thread never stays counted. */
static void gdi_late_enter(void)
{
    tt_nosuspend_enter();
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_promote_nested_suspend();
    if (__atomic_fetch_add(&g_gdi_late, 1u, __ATOMIC_SEQ_CST) == 0u) __atomic_store_n(&g_gdi_late_from, gdi_us(), __ATOMIC_RELAXED);
}
static void gdi_late_leave(void)
{
    if (__atomic_fetch_sub(&g_gdi_late, 1u, __ATOMIC_SEQ_CST) == 1u) {
        uint32_t now = gdi_us();
        __atomic_store_n(&g_gdi_late_len, (uint32_t)std::clamp((int32_t)(now - __atomic_load_n(&g_gdi_late_from, __ATOMIC_RELAXED)), 0, 10000), __ATOMIC_RELAXED);
        __atomic_store_n(&g_gdi_late_end, now, __ATOMIC_RELEASE);
        tt_futex_wake(&g_gdi_late, INT_MAX);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
}
/* Holds nothing yet, and the late ones wait only for the current holder: no cycle. One wake-up is enough: with late ones
 * coming all the time this thread goes on to the lock and becomes a late one itself. */
static WINAPI __attribute__((noinline, cold)) void gdi_let_late_first(void)
{
    uint32_t v;
    int spin = gdi_spin_cap(16);
    for (int i = 0; i < spin; i++) {
        if (__atomic_load_n(&g_gdi_late, __ATOMIC_ACQUIRE) == 0u) return;
        __builtin_ia32_pause();
    }
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    while ((v = __atomic_load_n(&g_gdi_late, __ATOMIC_ACQUIRE)) != 0u) {
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend_leave(); tt_nosuspend_enter();
            tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            continue;
        }
        tt_promote_nested_suspend();
        if (tt_futex_wait(&g_gdi_late, v, nullptr) == 0) break;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}
extern WINAPI void tt_count_lock_acquire_slow(uint32_t *l, int max_spin);   /* sync.cpp */
static WINAPI __attribute__((noinline, cold)) void gdi_lock_slow(void)
{
    tt_count_lock_acquire_slow(&g_gdi_mu, 64);
}
/* Both words are free before anybody is woken. Bug: the readers were woken first and took this thread's CPU while it still had
 * g_gdi_mu: next to 60 threads that measure text four that draw got 70 calls through in 0.35 s, one waited for 120 ms */
static WINAPI __attribute__((noinline, cold)) void gdi_wake(uint32_t readers, uint32_t writers)
{
    if (writers != 0u) tt_futex_wake(&g_gdi_mu, 1);
    if (readers == 2u) tt_futex_wake(&g_gdi_excl, INT_MAX);
}
static inline __attribute__((always_inline)) void gdi_release(void)
{
    uint32_t readers = __atomic_exchange_n(&g_gdi_excl, 0u, __ATOMIC_RELEASE);
    uint32_t writers = __atomic_sub_fetch(&g_gdi_mu, 1u, __ATOMIC_RELEASE);
    if (__builtin_expect((readers > 1u) | (writers != 0u), 0)) gdi_wake(readers, writers);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
}
WINAPI __attribute__((noinline, noclone)) TT_NOSP void tt_gdi::gdi_lock_ms(void)
{
    if (gdi_lock_depth > 0) { gdi_lock_depth++; return; }
    tt_nosuspend_enter();
    if (__builtin_expect(__atomic_load_n(&g_gdi_late, __ATOMIC_RELAXED) != 0u, 0)) gdi_let_late_first();
    uint32_t z = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&g_gdi_mu, &z, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        gdi_lock_slow();
    /* Dekker: publish g_gdi_excl=1 with SEQ_CST, then drain the reader stripes that were ever handed out. A thread that takes its
     * stripe number after this load of the count sees g_gdi_excl and leaves. */
    __atomic_exchange_n(&g_gdi_excl, 1u, __ATOMIC_SEQ_CST);
    uint32_t used = __atomic_load_n(&g_gdi_stripe_next, __ATOMIC_SEQ_CST);
    if (used > 64u) used = 64u;
    for (uint32_t k = 0; k < used; k++) {
        if (__builtin_expect(__atomic_load_n(&g_gdi_stripes[k].in_use, __ATOMIC_SEQ_CST) != 0u, 0))
            gdi_wait_stripe_idle(k);
    }
    gdi_lock_depth = 1;
}
static WINAPI __attribute__((noinline, cold)) void gdi_nosuspend_leave_slow_ms(void)
{
    tt_nosuspend_leave_slow();
}
static inline __attribute__((always_inline)) void gdi_nosuspend_leave_ms(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0))
            gdi_nosuspend_leave_slow_ms();
    }
}
WINAPI __attribute__((noinline, noclone)) TT_NOSP void tt_gdi::gdi_unlock_ms(void)
{
    if (gdi_lock_depth <= 0) return;
    if (--gdi_lock_depth > 0) return;
    gdi_release();
    gdi_nosuspend_leave_ms();
}
WINAPI TT_NOSP void gdi_lock(void) { gdi_lock_ms(); }
WINAPI TT_NOSP void gdi_unlock(void) { gdi_unlock_ms(); }
void gdi_unlock_unwind(void *)
{
    if (gdi_lock_depth <= 0) return;
    if (--gdi_lock_depth > 0) return;
    gdi_release();
    if (tt_nosuspend > 0) tt_nosuspend_leave();
}
int gdi_unlock_all(void)
{
    int d = gdi_lock_depth;
    if (d > 0) {
        gdi_lock_depth = 0;
        gdi_release();
        tt_nosuspend_leave();
    }
    return d;
}
void gdi_relock_all(int depth)
{
    if (depth > 0) {
        gdi_lock();
        gdi_lock_depth = depth;
    }
}
extern "C" int tt_gdi_lock_depth(void) { return gdi_lock_depth; }

/* A writer can stay for seconds (a font enumeration, a long string): sleep until it is gone, then go on as a reader. Taking
 * gdi_lock() instead would make every waiting reader a writer that the others wait for, and the parallel run would not come back. */
static WINAPI __attribute__((noinline)) void gdi_wait_writer(bool late)
{
    uint32_t v = 1u;
    if (__atomic_compare_exchange_n(&g_gdi_excl, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE) || v == 2u) {
        if (late) tt_promote_nested_suspend();
        tt_futex_wait(&g_gdi_excl, 2u, nullptr);
    }
}
static WINAPI __attribute__((noinline, cold)) int gdi_shared_enter_slow(int s)
{
    static __thread gdi_spin_adapt rdr_spin;
    uint32_t spin_lim = (uint32_t)gdi_spin_budget(&rdr_spin, 64);
    uint32_t spins = 0;
    bool spin_missed = false;
    uint32_t since = 0;
    bool late = false;
    for (;;) {
        uint32_t v;
        while (__builtin_expect((v = __atomic_load_n(&g_gdi_excl, __ATOMIC_ACQUIRE)) != 0u, 0)) {
            if (!spin_missed && v == 1u && spins < spin_lim) { spins++; __builtin_ia32_pause(); continue; }
            if (spin_lim > 0u && !spin_missed) { spin_missed = true; if (rdr_spin.misses < 3u) rdr_spin.misses++; }
            if (!since) since = gdi_wait_start();
            else if (!late && gdi_is_late(since)) { tt_nosuspend_enter(); gdi_late_enter(); late = true; continue; }
            gdi_wait_writer(late);
        }
        if (__builtin_expect(!late, 1)) tt_nosuspend_enter();
        __atomic_fetch_add(&g_gdi_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&g_gdi_excl, __ATOMIC_SEQ_CST) == 0u, 1)) {
            if (spin_lim > 0u && !spin_missed && rdr_spin.misses) rdr_spin.misses--;
            if (__builtin_expect(late, 0)) gdi_late_leave();
            return s;
        }
        gdi_stripe_leave(s);
        if (!late) tt_nosuspend_leave();
    }
}
/* -1: this thread has gdi_lock() already */
WINAPI __attribute__((noinline, noclone)) TT_NOSP int tt_gdi::gdi_shared_try_enter_ms(void)
{
    if (__builtin_expect(gdi_lock_depth > 0, 0)) return -1;
    int s = g_gdi_my_stripe;
    if (__builtin_expect(s < 0, 0)) {
        /* never back to 0 after 2^32 threads: gdi_lock() takes it for the number of stripes in use */
        s = (int)(__atomic_fetch_add(&g_gdi_stripe_next, 1u, __ATOMIC_SEQ_CST) & 63u);
        if (__atomic_load_n(&g_gdi_stripe_next, __ATOMIC_RELAXED) >= 1u << 31) __atomic_store_n(&g_gdi_stripe_next, 64u, __ATOMIC_SEQ_CST);
        g_gdi_my_stripe = s;
    }
    if (__builtin_expect(__atomic_load_n(&g_gdi_excl, __ATOMIC_ACQUIRE) == 0u, 1)) {
        tt_nosuspend_enter();
        __atomic_fetch_add(&g_gdi_stripes[s].in_use, 1u, __ATOMIC_SEQ_CST);
        if (__builtin_expect(__atomic_load_n(&g_gdi_excl, __ATOMIC_SEQ_CST) == 0u, 1))
            return s;
        gdi_stripe_leave(s);
        gdi_nosuspend_leave_ms();
    }
    return gdi_shared_enter_slow(s);
}
WINAPI __attribute__((noinline, noclone)) TT_NOSP void tt_gdi::gdi_shared_leave_ms(int stripe)
{
    gdi_stripe_leave(stripe);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    gdi_nosuspend_leave_ms();
}
int tt_gdi::gdi_shared_try_enter(void) { return gdi_shared_try_enter_ms(); }
void tt_gdi::gdi_shared_leave(int stripe) { gdi_shared_leave_ms(stripe); }
void tt_gdi::gdi_shared_leave_unwind(void *stripe_ptr)
{
    int s = (int)(intptr_t)stripe_ptr;
    if (s >= 0 && s < 64) {
        gdi_stripe_leave(s);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (tt_nosuspend > 0) tt_nosuspend_leave();
    }
}
void tt_gdi::gdi_obj_fast_unlock_unwind(void *p)
{
    if (p) gdi_obj_fast_unlock(static_cast<gdi_obj *>(p));
}

/* Windows GDI_HANDLE_ENTRY (PEB->GdiSharedHandleTable->Handles[0x10000]):
 * 24 bytes on x64 and WOW64 i386 (64-bit win32k shared table; native 32-bit Windows uses 16 bytes) */
struct gdi_handle_entry_ {
    alignas(8) uint64_t Object;
    uint16_t ProcessId;
    uint16_t LockCount;   /* bit 0 = Lock, bits 1..15 = Count */
    uint16_t Unique;      /* bits 0..6 = ExtType, bit 7 = StockFlag, bits 8..15 = Generation */
    uint8_t  Type;
    uint8_t  Flags;
    alignas(8) uint64_t UserPointer;
};
static_assert(sizeof(gdi_handle_entry_) == 24 &&
              offsetof(gdi_handle_entry_, ProcessId) == 8 &&
              offsetof(gdi_handle_entry_, Unique) == 12 &&
              offsetof(gdi_handle_entry_, Type) == 14 &&
              offsetof(gdi_handle_entry_, UserPointer) == 16, "GDI_HANDLE_ENTRY layout");

static gdi_handle_entry_ *gdi_shared_entries;
static uint16_t gdi_cached_pid;
extern "C" { void *tt_gdi_pGdiSharedHandleTable = nullptr; }
#ifndef __x86_64__
extern "C" void tt_gdi_ext_sync_shared_table(void);
#endif
static pthread_once_t gdi_shared_once = PTHREAD_ONCE_INIT;

static void init_gdi_shared_table(void)
{
    gdi_cached_pid = (uint16_t)tt_win_id(tt_self_pid());
    void *p = tt_vm_mmap_user((size_t)GDI_MAX_HANDLES * sizeof(gdi_handle_entry_),
                              PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p && p != MAP_FAILED) {
        gdi_shared_entries = (gdi_handle_entry_ *)p;
        __atomic_store_n(&tt_gdi_pGdiSharedHandleTable, p, __ATOMIC_RELEASE);
#ifndef __x86_64__
        tt_gdi_ext_sync_shared_table();
#endif
#if defined(__i386__)
        extern uint8_t *tt_peb64_shadow;
        if (tt_peb64_shadow)
            __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x0F8 /* PEB64_GdiSharedHandleTable */),
                             (uint64_t)(uintptr_t)p, __ATOMIC_RELEASE);
#endif
    }
}
extern "C" void *tt_gdi_shared_table_init(void)
{
    pthread_once(&gdi_shared_once, init_gdi_shared_table);
    return gdi_shared_entries;
}

uint8_t tt_gdi::ntgdi_ext_type(int type)
{
    switch (type) {
    case G_DC:          return 0x01; /* NTGDI_OBJ_DC */
    case G_MEMDC:       return 0x01; /* NTGDI_OBJ_DC (native Windows uses DC for memory DCs) */
    case G_ENHMETADC:   return 0x21; /* NTGDI_OBJ_ENHMETADC */
    case G_REGION:      return 0x04; /* NTGDI_OBJ_REGION */
    case G_METAFILE:    return 0x26; /* NTGDI_OBJ_METAFILE */
    case G_ENHMETAFILE: return 0x46; /* NTGDI_OBJ_ENHMETAFILE */
    case G_METADC:      return 0x66; /* NTGDI_OBJ_METADC */
    case G_PAL:         return 0x08; /* NTGDI_OBJ_PAL */
    case G_BITMAP:      return 0x05; /* recorded handles 0x0085000F, 0x12050944; Wine's ntgdi.h calls 5 a surface and 9 a bitmap */
    case G_FONT:        return 0x0a; /* NTGDI_OBJ_FONT */
    case G_BRUSH:       return 0x10; /* NTGDI_OBJ_BRUSH */
    case G_PEN:         return 0x30; /* NTGDI_OBJ_PEN */
    case G_EXTPEN:      return 0x50; /* NTGDI_OBJ_EXTPEN */
    case G_COLORSPACE:  return 0x09; /* stock object 20 */
    default:            return 0x01;
    }
}

gdi_slot tt_gdi::gdi_slots[GDI_MAX_HANDLES];   /* slot 0 unused */
static uint32_t table_hwm = 1u;
static uint32_t free_slots[GDI_MAX_HANDLES];
static uint32_t free_slots_n = 0u;

static DWORD gdi_peak;   /* most objects at once (GetGuiResources GR_GDIOBJECTS_PEAK) */
static DWORD stock_count;
static DWORD gdi_live_locked(void)
{
    int64_t n = (int64_t)table_hwm - 1 - (int64_t)free_slots_n - (int64_t)stock_count;
    for (uint32_t k = 0; k < 64u; k++) n += __atomic_load_n(&g_gdi_stripes[k].live_delta, __ATOMIC_RELAXED);
    return n > 0 ? (DWORD)n : 0u;
}
DWORD gdi_object_count(bool peak)
{
    gdi_guard g;
    DWORD n = gdi_live_locked();
    DWORD peak_val = __atomic_load_n(&gdi_peak, __ATOMIC_RELAXED);
    return peak && peak_val > n ? peak_val : n;
}
static bool type_matches(int want, int have);
/* Caller must hold gdi_lock. Returns nullptr (without freeing o) when the table is full. */
WINAPI HGDIOBJ tt_gdi::gdi_add_locked(gdi_obj *o)
{
    uint32_t i;
    if (free_slots_n > 0u) i = free_slots[--free_slots_n];
    else {
        i = table_hwm;
        if (i >= GDI_MAX_HANDLES) return nullptr;
        table_hwm = i + 1u;
    }
    gdi_slot &sl = gdi_slots[i];
    sl.obj = o;
    if (o->stock) stock_count++;
    if (DWORD n = gdi_live_locked(); n > __atomic_load_n(&gdi_peak, __ATOMIC_RELAXED))
        __atomic_store_n(&gdi_peak, n, __ATOMIC_RELAXED);
    sl.gen = (uint8_t)((sl.gen + 1u) & 0x7Fu);
    if (!sl.gen) sl.gen = 1u;
    uint8_t ext = ntgdi_ext_type(o->type);
    uint16_t unique = (uint16_t)(((uint16_t)sl.gen << 8) | (o->stock ? 0x80u : 0u) | ext);
    o->handle = (HGDIOBJ)(uintptr_t)(((uint32_t)unique << 16) | i);
    __atomic_store_n(&sl.fast_meta, ((uint32_t)unique << 16) | (uint32_t)(uint8_t)o->type, __ATOMIC_RELEASE);
    gdi_handle_entry_ *shared = gdi_shared_entries ? gdi_shared_entries : (gdi_handle_entry_ *)tt_gdi_shared_table_init();
    if (shared) {
        gdi_handle_entry_ &e = shared[i];
        /* Synthetic kernel-range token: never expose raw host C++ heap pointers to guest memory */
        e.Object = 0xFFFFF90000000000ull | (uint64_t)(uintptr_t)o->handle;
        e.ProcessId = o->stock ? 0 : gdi_cached_pid;
        e.LockCount = 0;
        e.Unique = unique;
        e.Type = (uint8_t)(ext & 0x1Fu);
        e.Flags = 0;
        e.UserPointer = 0;
    }
    return o->handle;
}
/* Caller holds gdi_shared_guard + dc->fast_mu and exclusively owns cached slot_idx (gdi_slots[i].obj==nullptr). */
WINAPI HGDIOBJ tt_gdi::gdi_add_memdc_shared(gdi_dc *dc, uint32_t i, int stripe)
{
    gdi_slot &sl = gdi_slots[i];
    uint8_t g = (uint8_t)((sl.gen + 1u) & 0x7Fu);
    if (!g) g = 1u;
    sl.gen = g;
    uint16_t unique = (uint16_t)(((uint16_t)g << 8) | 0x01u /* NTGDI_OBJ_DC */);
    HGDIOBJ h = (HGDIOBJ)(uintptr_t)(((uint32_t)unique << 16) | i);
    dc->handle = h;
    __atomic_store_n(&sl.obj, dc, __ATOMIC_RELEASE);
    __atomic_store_n(&sl.fast_meta, ((uint32_t)unique << 16) | (uint32_t)(uint8_t)G_MEMDC, __ATOMIC_RELEASE);
    if (gdi_handle_entry_ *shared = gdi_shared_entries) {
        gdi_handle_entry_ &e = shared[i];
        e.Object = 0xFFFFF90000000000ull | (uint64_t)(uintptr_t)h;
        e.ProcessId = gdi_cached_pid;
        e.LockCount = 0;
        e.Unique = unique;
        e.Type = 0x01u;
        e.Flags = 0;
        e.UserPointer = 0;
    }
    __atomic_fetch_add(&g_gdi_stripes[stripe].live_delta, 1, __ATOMIC_RELAXED);
    /* Cold GR_GDIOBJECTS_PEAK update: base = table_hwm - 1 - free_slots_n - stock_count is immutable
     * under gdi_shared_guard and upper-bounds live; only sum stripes when base exceeds gdi_peak. */
    uint32_t base = (table_hwm > 1u + free_slots_n + stock_count) ? (table_hwm - 1u - free_slots_n - stock_count) : 0u;
    DWORD cur_peak = __atomic_load_n(&gdi_peak, __ATOMIC_RELAXED);
    if (__builtin_expect(base > cur_peak, 0)) {
        int64_t live = (int64_t)base;
        for (uint32_t k = 0; k < 64u; k++) live += __atomic_load_n(&g_gdi_stripes[k].live_delta, __ATOMIC_RELAXED);
        if (live > 0) {
            DWORD lv = (DWORD)live;
            while (lv > cur_peak &&
                   !__atomic_compare_exchange_n(&gdi_peak, &cur_peak, lv, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
        }
    }
    return h;
}
void tt_gdi::gdi_return_cached_slot_locked(uint32_t i, int stripe)
{
    if (i > 0u && i < GDI_MAX_HANDLES && free_slots_n < GDI_MAX_HANDLES) {
        free_slots[free_slots_n++] = i;
        if (stripe >= 0 && stripe < 64)
            __atomic_fetch_add(&g_gdi_stripes[stripe].live_delta, 1, __ATOMIC_RELAXED);
    }
}
extern void tt_user_ensure_gui_thread(void);
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
static WINAPI [[gnu::noinline, gnu::cold]] void gdi_ensure_gui_thread_cold(void)
{
    tt_user_ensure_gui_thread();
}
static inline void gdi_ensure_gui_thread(void)
{
    if (__builtin_expect(!tt_thread_has_teb_ms(), 0)) return;
    tt_thread *me = tt_current();
    if (__builtin_expect(me != nullptr && !__atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE), 0))
        gdi_ensure_gui_thread_cold();
}
static WINAPI [[gnu::noinline, gnu::cold]] void gdi_add_oom_cold(gdi_obj *o)
{
    HANDLE fh = (HANDLE)(intptr_t)-1;
    gdi_late_bits late;
    {
        gdi_lock_hold g;
        fh = tt_mf_detach_fh(o);
        if (type_matches(G_DC, o->type)) dc_free(static_cast<gdi_dc *>(o), &late); else destroy(o, &late);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    tt_mf_close_fh(fh);
}
/* the object gets a handle; with the table full it is freed (every caller would leak it) and NULL comes back */
static WINAPI TT_NOSP HGDIOBJ gdi_add_ms(gdi_obj *o)
{
    if (!o) return nullptr;
    gdi_ensure_gui_thread();
    HGDIOBJ h;
    {
        gdi_lock_hold g;
        h = gdi_add_locked(o);
    }
    if (__builtin_expect(h != nullptr, 1)) return h;
    gdi_add_oom_cold(o);
    return nullptr;
}
HGDIOBJ gdi_add(gdi_obj *o) { return gdi_add_ms(o); }
static bool type_matches(int want, int have) { return gdi_type_matches(want, have); }
WINAPI gdi_obj *gdi_get(HGDIOBJ h, int type)
{
    gdi_lock_hold g;
    return gdi_get_locked(h, type);
}
WINAPI TT_NOSP gdi_dc *gdi_get_dc(HDC h) { return static_cast<gdi_dc *>(gdi_get(h, G_DC)); }
static std::unordered_map<HGDIOBJ, gdi_buf<uint16_t>> dib_pal_brush_idx;
static std::unordered_map<HGDIOBJ, ULONG_PTR> brush_orig_hatch;

/* kernel32_vm.cpp, file_map.cpp: a DIB section's bits, which only GDI frees */
void tt_memory_mark_secured(void *alloc_base);
void tt_memory_free_secured(void *alloc_base);
bool tt_unmap_view_local(const void *p, bool exact_base);
extern "C" void tt_gdi_icm_mode_erase(HDC h);
extern "C" void tt_gdi_ext_dc_erase(HDC h);
extern "C" void tt_gdi_ext_obj_erase(HGDIOBJ h);
extern "C" void tt_gdi_opm_dc_erase(HDC h);
extern "C" void tt_gdi_opm_obj_erase(HGDIOBJ h);
extern "C" void tt_gdi_font_emf_dc_erase(HDC h);
extern "C" void tt_gdi_ddi_local_dc_erase(HDC h);
extern "C" void tt_gdi_ddi_local_obj_erase(HGDIOBJ h);
extern "C" void tt_dci_dc_erase(HDC h);
extern "C" void tt_gl_dc_erase(HDC h);
extern "C" {
void tt_win32u_gdi_obj_erase(HGDIOBJ h);
}
WINAPI void tt_gdi::gdi_remove_memdc_shared(gdi_dc *dc, uint32_t i, int stripe)
{
    HDC hdc = (HDC)dc->handle;
    dc->handle = nullptr;
    gdi_slot &sl = gdi_slots[i];
    __atomic_store_n(&sl.fast_meta, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&sl.obj, nullptr, __ATOMIC_RELEASE);
    if (gdi_shared_entries) gdi_shared_entries[i] = {};
    tt_gdi_ext_dc_erase(hdc);
    tt_gdi_opm_dc_erase(hdc);
    tt_gdi_font_emf_dc_erase(hdc);
    tt_gdi_ddi_local_dc_erase(hdc);
    tt_dci_dc_erase(hdc);
    tt_gl_dc_erase(hdc);
    __atomic_fetch_sub(&g_gdi_stripes[stripe].live_delta, 1, __ATOMIC_RELAXED);
}
void gdi_late_bits::take(const gdi_bitmap *b)
{
    tt_nosuspend_enter();
    taken = true;
    map = b->map; view = b->view;
    mem = b->owned ? b->mem : nullptr;
}
void gdi_late_bits::give_back()
{
    if (map) tt_memory_free_secured(map);
    else if (view) tt_unmap_view_local(view, true);
    else free(mem);
    tt_nosuspend_leave();
}
void tt_gdi::destroy_unlink_locked(gdi_obj *o, gdi_late_bits *late)
{
    uint32_t i = (uint32_t)(uintptr_t)o->handle & 0xFFFFu;
    if (i > 0u && i < GDI_MAX_HANDLES && gdi_slots[i].obj == o) {
        __atomic_store_n(&gdi_slots[i].fast_meta, 0u, __ATOMIC_RELEASE);
        gdi_slots[i].obj = nullptr;
        free_slots[free_slots_n++] = i;
        /* Win11 batches DeleteObject(HRGN) (Wine gdi32:gdiobj & user_gdi_610 expect its entry kept
         * until reuse); clear PEB->GdiSharedHandleTable immediately for all other GDI object types. */
        if (gdi_shared_entries && o->type != G_REGION) gdi_shared_entries[i] = {};
    }
    if (o->type == G_BRUSH) {
        if (!dib_pal_brush_idx.empty()) dib_pal_brush_idx.erase(o->handle);
        if (!brush_orig_hatch.empty()) brush_orig_hatch.erase(o->handle);
        tt_gdi_opm_obj_erase(o->handle);
        tt_win32u_gdi_obj_erase(o->handle);
    }
    if (type_matches(G_DC, o->type)) {
        HDC hdc = (HDC)o->handle;
        tt_gdi_icm_mode_erase(hdc);
        tt_gdi_ext_dc_erase(hdc);
        tt_gdi_opm_dc_erase(hdc);
        tt_gdi_font_emf_dc_erase(hdc);
        tt_gdi_ddi_local_dc_erase(hdc);
        tt_dci_dc_erase(hdc);
        tt_mf_dc_erase(hdc);
        tt_gl_dc_erase(hdc);
    } else {
        tt_gdi_ext_obj_erase(o->handle);
        tt_gdi_ddi_local_obj_erase(o->handle);
    }
    if (o->type == G_FONT) gdi_font_destroy(static_cast<gdi_font *>(o));
    if (o->type == G_BITMAP) {
        tt_gdi_opm_obj_erase(o->handle);
        gdi_late_bits now;   /* a caller that cannot wait, or its second bitmap: given back here */
        (late && !late->taken ? late : &now)->take(static_cast<gdi_bitmap *>(o));
    }
}
void tt_gdi::destroy(gdi_obj *o, gdi_late_bits *late)
{
    destroy_unlink_locked(o, late);
    delete o;
}

/* a new identity for a bitmap's colour table (0: a temporary view, never cached) */
uint32_t tt_gdi::gdi_new_pal_id()
{
    static uint32_t next;
    uint32_t v;
    do { v = __atomic_add_fetch(&next, 1u, __ATOMIC_RELAXED); } while (!v);
    return v;
}
uint32_t gdi_pixel(COLORREF c)
{
    if ((c >> 24) == 0x01) c = 0;   /* PALETTEINDEX: no palette devices */
    return ((c & 0xFF) << 16) | (c & 0xFF00) | ((c >> 16) & 0xFF);
}
COLORREF gdi_colorref(uint32_t px) { return ((px >> 16) & 0xFF) | (px & 0xFF00) | ((px & 0xFF) << 16); }
static int nearest_index(const gdi_bitmap *b, uint32_t p);
/* a COLORREF as a DC's surface gets it: PALETTEINDEX through the DC's palette (entry 0 when out of
 * range), DIBINDEX through the surface's colour table (0 on surfaces without one). On 1 bpp surfaces
 * a foreground colour (pens, brushes, text) that is not exactly one of the two entries takes the
 * entry the background colour does not map to, as Windows does. */
uint32_t gdi_dc_pixel(gdi_dc *dc, COLORREF c, bool fg)
{
    gdi_bitmap *b = dc->surface;
    uint32_t rgb;
    if ((c >> 24) == 0x01) {
        gdi_palette *p = static_cast<gdi_palette *>(gdi_get_shared(dc->s.palette, G_PAL));
        uint32_t e = 0, i = c & 0xFFFF;
        if (p && !p->entries.empty()) e = p->entries[i < p->entries.size() ? i : 0];
        rgb = (e & 0xFF) << 16 | (e & 0xFF00) | ((e >> 16) & 0xFF);
    } else if ((c >> 16) == 0x10FF) {
        uint32_t i = c & 0xFFFF;
        if (!b || b->bpp > 8) return 0;
        return b->pal[i < (1u << b->bpp) ? i : 0] & 0xFFFFFF;
    } else if ((c >> 24) == 0x00 || (c >> 24) == 0x02) {
        rgb = gdi_pixel(c & 0xFFFFFF);
    } else {
        rgb = 0;
    }
    if (!fg || !b || b->bpp != 1) return rgb;
    if (rgb == (b->pal[0] & 0xFFFFFF)) return rgb;
    if (rgb == (b->pal[1] & 0xFFFFFF)) return rgb;
    int bi = nearest_index(b, gdi_dc_pixel(dc, dc->s.bk, false));
    return b->pal[c == dc->s.bk ? bi : !bi] & 0xFFFFFF;
}

/* ------------------------------------------------------------------ stock objects */

HGDIOBJ tt_gdi::stock[22];
gdi_bitmap *tt_gdi::default_bitmap;
static pthread_once_t stock_once = PTHREAD_ONCE_INIT;
int tt_gdi::stock_ready = 0;
static WINAPI __attribute__((noinline)) gdi_brush *new_brush(int style, COLORREF c, int hatch)
{
    gdi_brush *b = new (std::nothrow) gdi_brush();
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->type = G_BRUSH; b->style = style; b->color = c; b->hatch = hatch;
    return b;
}
static WINAPI gdi_pen *new_pen(int style, int width, COLORREF c)
{
    gdi_pen *p = new (std::nothrow) gdi_pen();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->type = G_PEN; p->style = style; p->width = width; p->color = c;
    return p;
}
static void init_stock()
{
    auto add_stock = [](gdi_obj *o) -> HGDIOBJ { if (!o) return nullptr; o->stock = true; return gdi_add(o); };
    static const COLORREF brushes[5] = { 0xFFFFFF, 0xC0C0C0, 0x808080, 0x404040, 0 };
    for (int i = 0; i < 5; i++) stock[i] = add_stock(new_brush(0, brushes[i], 0));
    stock[5] = add_stock(new_brush(1 /* BS_NULL */, 0, 0));
    stock[6] = add_stock(new_pen(0, 0, 0xFFFFFF));
    stock[7] = add_stock(new_pen(0, 0, 0));
    stock[8] = add_stock(new_pen(5 /* PS_NULL */, 1, 0));
    for (int i = 10; i <= 17; i++) {
        if (i == 15) continue;
        gdi_font *f = new (std::nothrow) gdi_font();
        if (!f) continue;
        f->type = G_FONT;
        bool fixed = i == 10 || i == 11 || i == 16;
        f->lf.lfHeight = i == 17 ? -11 : (i == 11 || i == 12) ? 12 : 16; f->lf.lfWeight = i == 13 || i == 14 || i == 16 ? 700 : 400;
        f->lf.lfCharSet = i == 10 ? 255 /* OEM */ : 0; f->lf.lfPitchAndFamily = fixed ? 0x31 : 0x22;
        const char16_t *face = i == 17 ? u"MS Shell Dlg" : fixed ? u"Courier" : i == 12 ? u"MS Sans Serif" : u"System";
        for (int k = 0; face[k] && k < 31; k++) f->lf.lfFaceName[k] = face[k];
        stock[i] = add_stock(f);
    }
    if (gdi_palette *p = new (std::nothrow) gdi_palette()) {
        p->type = G_PAL;
        static const uint32_t sys20[20] = { 0x000000, 0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0xC0C0C0, 0xC0DCC0, 0xF0CAA6,
                                             0xF0FBFF, 0xA4A0A0, 0x808080, 0x0000FF, 0x00FF00, 0x00FFFF, 0xFF0000, 0xFF00FF, 0xFFFF00, 0xFFFFFF };
        p->entries.assign(sys20, sys20 + 20);
        stock[15] = add_stock(p);
    }
    stock[18] = add_stock(new_brush(0, 0xFFFFFF, 0));   /* DC_BRUSH: the DC's colour */
    stock[19] = add_stock(new_pen(0, 0, 0));             /* DC_PEN */
    default_bitmap = new_bitmap(1, 1, 1);
    if (gdi_obj *cs = new (std::nothrow) gdi_obj()) {
        cs->type = G_COLORSPACE;
        stock[20] = add_stock(cs);                       /* STOCK_LAST + 1: the sRGB colour space */
    }
    stock[21] = add_stock(default_bitmap);               /* the 1x1 monochrome bitmap of a new memory DC */
    __atomic_store_n(&stock_ready, 1, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) void tt_gdi::ensure_stock_slow()
{
    gdi_ensure_gui_thread();
    if (__builtin_expect(!__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE), 0)) pthread_once(&stock_once, init_stock);
}
static WINAPI __attribute__((noinline, cold)) void ensure_stock_cold(void) { pthread_once(&stock_once, init_stock); }
static inline __attribute__((always_inline)) void ensure_stock_ms(void)
{
    if (__builtin_expect(!__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE) ||
                         (tt_thread_has_teb_ms() && tt_current() && !__atomic_load_n(&tt_current()->msgq, __ATOMIC_ACQUIRE)), 0))
        ensure_stock_slow();
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI TT_NOSP HGDIOBJ tt_GetStockObject(int i)
{
    if (__builtin_expect(!__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE), 0)) ensure_stock_cold();
    return i >= 0 && i < 22 ? stock[i] : nullptr;
}

/* ------------------------------------------------------------------ pens, brushes, palettes */

static WINAPI __attribute__((noinline)) HGDIOBJ create_pen_slow_ms(int style, int width, COLORREF c)
{
    ensure_stock();
    if (style == 5 /* PS_NULL */) return stock[8];
    gdi_pen *p = new_pen(style, width < 0 ? (int)(0u - (unsigned)width) : width, c);   /* the width's magnitude */
    return p ? gdi_add_ms(p) : nullptr;
}
static WINAPI TT_NOSP HGDIOBJ tt_CreatePen(int style, int width, COLORREF c)
{
    if (style < 0 || style > 6 /* PS_INSIDEFRAME */) style = 0;   /* gdi32 turns unknown styles into PS_SOLID */
    if (style == 5 /* PS_NULL */ && __builtin_expect(__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE) != 0, 1))
        return stock[8];
    return create_pen_slow_ms(style, width, c);
}
static WINAPI TT_NOSP HGDIOBJ tt_CreatePenIndirect(const LOGPEN_ *lp)
{
    if (!lp || (uintptr_t)lp + sizeof(LOGPEN_) - 1u < (uintptr_t)lp) return nullptr;
    const uint8_t *p = (const uint8_t *)lp;
    uint32_t style = 0, width = 0, color = 0;
    if (!tt_peek_u32(p + offsetof(LOGPEN_, lopnStyle), &style) ||
        !tt_peek_u32(p + offsetof(LOGPEN_, lopnWidth) + offsetof(POINT, x), &width) ||
        !tt_peek_u32(p + offsetof(LOGPEN_, lopnColor), &color))
        return nullptr;
    return tt_CreatePen((int)style, (int)width, color);
}
/* ExtCreatePen validates as win32k does: style entries only for PS_USERSTYLE (1..16 of them, for
 * geometric pens not all zero and none negative), PS_INSIDEFRAME only geometric, PS_ALTERNATE only
 * cosmetic, cosmetic pens 1 wide with a solid brush; a NULL brush makes a geometric pen PS_NULL. */
static WINAPI __attribute__((noinline)) HGDIOBJ ext_create_pen_alloc_ms(DWORD style, DWORD width, const LOGBRUSH_ *lbc, DWORD nstyle, const DWORD *us_snap)
{
    std::vector<DWORD> uvec;
    if ((style & 0xF) == 7) {
        if (!tt::try_vec_grow(uvec, nstyle)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        uvec.assign(us_snap, us_snap + nstyle);
    }
    bool pat = lbc->lbStyle == 3 || lbc->lbStyle == 5 || lbc->lbStyle == 6;
    gdi_pen *p = new_pen((int)style, (int)width < 0 ? (int)(0u - width) : (int)width, pat ? 0 : lbc->lbColor);
    if (!p) return nullptr;
    p->type = G_EXTPEN; p->ext = true;
    p->brush_style = lbc->lbStyle == 5 ? 6 /* BS_DIBPATTERNPT */ : (int)lbc->lbStyle;
    p->hatch = lbc->lbHatch;
    if ((style & 0xF) == 7) p->user_style = std::move(uvec);
    return gdi_add_ms(p);
}
static WINAPI TT_NOSP HGDIOBJ tt_ExtCreatePen(DWORD style, DWORD width, const LOGBRUSH_ *lb, DWORD nstyle, const DWORD *ustyle)
{
    ensure_stock_ms();
    LOGBRUSH_ lbc{};
    if (!lb || !tt_mem_readable(lb, sizeof lbc) || !tt_peek_copy(&lbc, lb, sizeof lbc)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    bool geometric = (style & 0xF0000) == 0x10000 /* PS_GEOMETRIC */;
    auto invalid = [] { tt_set_last_error(ERROR_INVALID_PARAMETER); return (HGDIOBJ)nullptr; };
    if ((nstyle || ustyle) && (style & 0xF) != 7 /* PS_USERSTYLE */) return invalid();
    DWORD us_snap[16];
    switch (style & 0xF) {
    case 5: return stock[8];   /* PS_NULL */
    case 0: case 1: case 2: case 3: case 4: break;
    case 7:
        if (!ustyle) return invalid();
        if ((int)nstyle <= 0) return nullptr;   /* no error code, as on Windows */
        if (nstyle > 16 || !tt_mem_readable(ustyle, (size_t)nstyle * sizeof(DWORD)) ||
            !tt_peek_copy(us_snap, ustyle, (size_t)nstyle * sizeof(DWORD)))
            return invalid();
        if (geometric) {
            bool all_zero = true;
            for (DWORD i = 0; i < nstyle; i++) { if ((int)us_snap[i] < 0) return invalid(); if (us_snap[i]) all_zero = false; }
            if (all_zero) return invalid();
        }
        break;
    case 6: if (!geometric) return invalid(); break;   /* PS_INSIDEFRAME */
    case 8: if (geometric) return invalid(); break;    /* PS_ALTERNATE */
    default: return invalid();
    }
    if (geometric) {
        if (lbc.lbStyle == 1 /* BS_NULL */) return stock[8];
        if (lbc.lbStyle != 0 && lbc.lbStyle != 2 && lbc.lbStyle != 3 && lbc.lbStyle != 5 && lbc.lbStyle != 6) return invalid();
    } else if (width != 1 || lbc.lbStyle != 0 /* BS_SOLID */) return invalid();
    return ext_create_pen_alloc_ms(style, width, &lbc, nstyle, us_snap);
}
WINAPI TT_NOSP HGDIOBJ tt_gdi::tt_CreateSolidBrush(COLORREF c) { ensure_stock_ms(); gdi_brush *b = new_brush(0, c, 0); return b ? gdi_add_ms(b) : nullptr; }
static WINAPI __attribute__((noinline)) HGDIOBJ create_hatch_brush_slow_ms(int hatch, COLORREF c)
{
    ensure_stock();
    gdi_brush *b = hatch <= 5 ? new_brush(2, c, hatch) : new_brush(0, c, 0);
    return b ? gdi_add_ms(b) : nullptr;
}
static WINAPI TT_NOSP HGDIOBJ tt_CreateHatchBrush(int hatch, COLORREF c)
{
    if (hatch < 0 || hatch >= 12 /* HS_API_MAX */) return nullptr;
    return create_hatch_brush_slow_ms(hatch, c);
}
static WINAPI HGDIOBJ tt_CreatePatternBrush(HGDIOBJ hb)
{
    ensure_stock();
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
    if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    size_t npix = 0, pat_bytes = 0;
    if (b->w <= 0 || b->h <= 0 || !tt::checked_mul((size_t)b->w, (size_t)b->h, &npix) ||
        !tt::checked_mul(npix, sizeof(uint32_t), &pat_bytes) || pat_bytes > (size_t)INT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    gdi_brush *br = new (std::nothrow) gdi_brush();
    if (!br || !br->pattern.alloc(npix)) { delete br; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    br->type = G_BRUSH; br->style = 3; br->color = 0; br->hatch = 0;
    br->pw = b->w; br->ph = b->h; br->mono = b->bpp == 1 && !b->dib;
    if (br->mono) {   /* keep 0/1 so the DC's text and background colours apply */
        for (int yy = 0; yy < b->h; yy++) for (int xx = 0; xx < b->w; xx++) br->pattern[(size_t)yy * b->w + xx] = (b->top[(long)yy * b->pitch + xx / 8] >> (7 - xx % 8)) & 1;
    } else bitmap_to32(b, 0, 0, b->w, b->h, br->pattern.data(), b->w);
    /* Store bottom-up DIB representation for EMF/WMF pattern brush serialization */
    uint64_t stride64 = 0, nbits64 = 0;
    if (tt_dib_size((uint64_t)b->w, (uint64_t)b->h, (uint32_t)b->bpp, &stride64, &nbits64, INT32_MAX)) {
        uint32_t stride = (uint32_t)stride64;
        uint32_t nbits = (uint32_t)nbits64;
        BIH bi = {};
        bi.biSize = sizeof bi; bi.biWidth = b->w; bi.biHeight = b->h; bi.biPlanes = 1; bi.biBitCount = (WORD)b->bpp;
        bi.biCompression = (b->bpp == 16 || b->bpp == 32) && b->bitfields ? 3u : 0u;
        bi.biSizeImage = nbits;
        size_t extra_bmi = b->bpp <= 8 ? ((size_t)1u << b->bpp) * 4u : (bi.biCompression == 3u ? 12u : 0u);
        if (!br->dib_bmi.alloc(sizeof bi + extra_bmi) || !br->dib_bits.alloc(nbits, true)) {
            delete br; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
        memcpy(br->dib_bmi.data(), &bi, sizeof bi);
        if (b->bpp <= 8) {
            int nc = 1 << b->bpp;
            for (int i = 0; i < nc; i++) {
                uint32_t c = (b->bpp == 1 && !b->ncolors) ? (i ? 0xFFFFFFu : 0u) : (i < b->ncolors ? b->pal[i] : 0u);
                uint8_t q[4] = { (uint8_t)c, (uint8_t)(c >> 8), (uint8_t)(c >> 16), 0 };
                memcpy(br->dib_bmi.data() + sizeof bi + (size_t)i * 4u, q, 4);
            }
        } else if (bi.biCompression == 3u) {
            DWORD m[3] = { b->masks[0], b->masks[1], b->masks[2] };
            memcpy(br->dib_bmi.data() + sizeof bi, m, 12);
        }
        for (int yy = 0; yy < b->h; yy++) {
            const uint8_t *sr = b->top + (long)(b->h - 1 - yy) * b->pitch;
            size_t clen = std::min<size_t>(stride, (size_t)b->stride);
            if (__builtin_expect(b->kmt, 0)) {
                if (!tt_copy_short(br->dib_bits.data() + (size_t)yy * stride, sr, clen)) break;
            } else {
                memcpy(br->dib_bits.data() + (size_t)yy * stride, sr, clen);
            }
        }
        br->dib_usage = 0;
    }
    HGDIOBJ h = gdi_add_ms(br);
    if (h) brush_orig_hatch[h] = (ULONG_PTR)hb;
    return h;
}
static bool dib_packed_fits(const void *p, size_t avail, UINT usage)
{
    if (!p || usage > 2 || avail < 12) return false;
    DWORD bsz = 0;
    memcpy(&bsz, p, sizeof bsz);
    long long w, h; unsigned planes, bpp, comp = 0, clr = 0;
    bool core = false;
    if (bsz == 12) {
        WORD c[4];
        memcpy(c, (const uint8_t *)p + 4, sizeof c);
        w = c[0]; h = c[1]; planes = c[2]; bpp = c[3];
        core = true;
    } else if (bsz >= 40) {
        if (bsz > avail) return false;
        BIH hdr;
        memcpy(&hdr, p, sizeof hdr);
        w = hdr.biWidth; h = hdr.biHeight; planes = hdr.biPlanes; bpp = hdr.biBitCount;
        comp = hdr.biCompression; clr = hdr.biClrUsed;
    } else return false;
    if (w <= 0 || !h || !planes || !bpp) return false;
    if (bpp == 1 || bpp == 4 || bpp == 8 || bpp == 24) { if (comp != 0) return false; }
    else if (bpp == 16 || bpp == 32) { if (comp != 0 && comp != 3 && comp != 6) return false; }
    else return false;
    if (usage == 2 && (bpp != 1 || comp != 0)) return false;
    long long ah = h < 0 ? -(long long)h : (long long)h;
    uint64_t stride = 0, bits_bytes = 0;
    if ((uint64_t)w * bpp > 0xFFFFFFFFull || !tt_dib_size((uint64_t)w, (uint64_t)ah, bpp, &stride, &bits_bytes, INT32_MAX)) return false;
    size_t table = core ? 12 : std::max<size_t>(bsz, comp == 6 ? 56 : comp == 3 ? 52 : 40);
    if (table > avail) return false;
    size_t pal_bytes = 0;
    if (bpp <= 8) {
        unsigned max_c = 1u << bpp;
        unsigned colors = clr ? std::min<unsigned>(clr, max_c) : max_c;
        size_t entry = usage == 1 ? 2 : usage == 2 ? 0 : core ? 3 : 4;
        pal_bytes = (size_t)colors * entry;
    }
    if (pal_bytes > avail - table) return false;
    size_t info_size = table + pal_bytes;
    return bits_bytes <= (uint64_t)(avail - info_size);
}
HGDIOBJ tt_gdi::create_dib_pattern_brush_hglobal(void *g, UINT usage)
{
    /* (bug: the handle was used as the pointer, which only a GMEM_FIXED one is) */
    void *p = g ? tt_global_lock(g) : nullptr;
    if (!p) return nullptr;
    size_t gsz = 0;
    HGDIOBJ br = nullptr;
    bool ok = tt_global_size(g, &gsz) && dib_packed_fits(p, gsz, usage);
    if (ok) br = tt_CreateDIBPatternBrushPt(p, usage);
    DWORD err = ok ? (!br ? tt_get_last_error() : 0) : ERROR_INVALID_PARAMETER;
    tt_global_unlock(g);
    if (!br && err) tt_set_last_error(err);
    return br;
}
static WINAPI __attribute__((noinline, cold)) HGDIOBJ create_null_brush_slow_ms(void)
{
    ensure_stock();
    return stock[5];
}
static WINAPI __attribute__((noinline)) HGDIOBJ create_dib_pattern_brush_hglobal_ms(void *g, UINT usage)
{
    return create_dib_pattern_brush_hglobal(g, usage);
}
static WINAPI TT_NOSP HGDIOBJ tt_CreateBrushIndirect(const LOGBRUSH_ *lb)
{
    if (!lb || (uintptr_t)lb + sizeof(LOGBRUSH_) - 1u < (uintptr_t)lb) return nullptr;
    const uint8_t *p = (const uint8_t *)lb;
    uint32_t style = 0, color = 0;
    void *hatch = nullptr;
    if (!tt_peek_u32(p + offsetof(LOGBRUSH_, lbStyle), &style) ||
        !tt_peek_u32(p + offsetof(LOGBRUSH_, lbColor), &color) ||
        !tt_peek_ptr(p + offsetof(LOGBRUSH_, lbHatch), &hatch))
        return nullptr;
    switch (style) {
    case 0: return tt_CreateSolidBrush(color);
    case 1:
        if (__builtin_expect(!__atomic_load_n(&stock_ready, __ATOMIC_ACQUIRE), 0))
            return create_null_brush_slow_ms();
        return stock[5];                                                                /* BS_NULL -> stock NULL_BRUSH */
    case 2: return tt_CreateHatchBrush((int)(intptr_t)hatch, color);
    case 3: case 7: return tt_CreatePatternBrush((HGDIOBJ)hatch);                       /* BS_PATTERN, BS_PATTERN8X8 */
    case 5: return create_dib_pattern_brush_hglobal_ms(hatch, color & 0xFFFFu);         /* BS_DIBPATTERN */
    case 6: return tt_CreateDIBPatternBrushPt(hatch, color & 0xFFFFu);                  /* BS_DIBPATTERNPT */
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return nullptr;
}
typedef struct { WORD palVersion, palNumEntries; DWORD entries[1]; } LOGPALETTE_;
static WINAPI HGDIOBJ tt_CreatePalette(const LOGPALETTE_ *lp)
{
    ensure_stock();
    if (!lp) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    WORD hdr[2] = {};
    if (!tt_probe_peek_copy(hdr, lp, sizeof hdr)) return nullptr;
    WORD ver = hdr[0], cnt = hdr[1];
    if (ver != 0x0300 || cnt == 0) return nullptr;
    gdi_palette *p = new (std::nothrow) gdi_palette();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->type = G_PAL;
    if (!tt::try_vec_grow(p->entries, cnt)) { delete p; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->entries.resize(cnt);
    if (!tt_probe_peek_copy(p->entries.data(), lp->entries, (size_t)cnt * sizeof(DWORD))) { delete p; return nullptr; }
    return gdi_add_ms(p);
}
static WINAPI HGDIOBJ tt_CreateHalftonePalette(HDC dc)
{
    (void)dc; ensure_stock();
    gdi_palette *p = new (std::nothrow) gdi_palette();
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    p->type = G_PAL;
    static const uint32_t sys20[20] = { 0x000000, 0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0xC0C0C0, 0xC0DCC0, 0xF0CAA6,
                                        0xF0FBFF, 0xA4A0A0, 0x808080, 0x0000FF, 0x00FF00, 0x00FFFF, 0xFF0000, 0xFF00FF, 0xFFFF00, 0xFFFFFF };
    p->entries.resize(256, 0);
    for (int i = 0; i < 10; i++) p->entries[i] = sys20[i];
    int idx = 10;
    for (int r = 0; r < 6; r++) for (int g = 0; g < 6; g++) for (int b = 0; b < 6; b++)
        p->entries[idx++] = (uint32_t)(r * 51) | ((uint32_t)(g * 51) << 8) | ((uint32_t)(b * 51) << 16);
    for (int i = 0; i < 20; i++) { uint32_t v = (uint32_t)((i + 1) * 12); p->entries[226 + i] = v | (v << 8) | (v << 16); }
    for (int i = 0; i < 10; i++) p->entries[246 + i] = sys20[10 + i];
    return gdi_add_ms(p);
}
static inline __attribute__((always_inline)) bool gdi_writable_inline(void *p, size_t n);
static inline __attribute__((always_inline)) bool gdi_poke_copy_inline(void *dst, const void *src, size_t n);
static WINAPI __attribute__((noinline, cold)) UINT get_palette_entries_large(HGDIOBJ h, UINT start, UINT n, DWORD *out)
{
    std::vector<DWORD> tmp;
    {
        gdi_shared_guard_ms sg;
        gdi_palette *p = static_cast<gdi_palette *>(sg ? gdi_get_shared(h, G_PAL) : gdi_get_locked_raw(h, G_PAL));
        if (!p) { if (!(n == 0 && out != nullptr)) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        UINT c = start < p->entries.size() ? (UINT)std::min<size_t>(n, p->entries.size() - start) : 0;
        if (c) {
            if (!tt::try_vec_grow(tmp, c)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            tmp.assign(p->entries.begin() + start, p->entries.begin() + start + c);
        }
    }
    if (!tmp.empty()) {
        size_t bytes = 0;
        if (!tt::checked_mul(tmp.size(), sizeof(DWORD), &bytes) || !tt_mem_writable(out, bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        memcpy(out, tmp.data(), bytes);
    }
    return (UINT)tmp.size();
}
static WINAPI TT_NOSP UINT tt_GetPaletteEntries(HGDIOBJ h, UINT start, UINT n, DWORD *out)
{
    DWORD tmp[256];
    UINT c = 0;
    {
        gdi_shared_guard_ms sg;
        gdi_palette *p = static_cast<gdi_palette *>(sg ? gdi_get_shared(h, G_PAL) : gdi_get_locked_raw(h, G_PAL));
        if (__builtin_expect(!p, 0)) { if (!(n == 0 && out != nullptr)) tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        if (!out) return (UINT)p->entries.size();
        c = start < p->entries.size() ? (UINT)std::min<size_t>(n, p->entries.size() - start) : 0;
        if (__builtin_expect(c > 256u, 0)) { c = 0xFFFFFFFFu; }
        else if (c) { gdi_poke_copy_inline(tmp, p->entries.data() + start, (size_t)c * sizeof(DWORD)); }
    }
    if (__builtin_expect(c == 0xFFFFFFFFu, 0)) return get_palette_entries_large(h, start, n, out);
    if (c) {
        size_t bytes = (size_t)c * sizeof(DWORD);
        if (!gdi_writable_inline(out, bytes) || !gdi_poke_copy_inline(out, tmp, bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    return c;
}
static WINAPI UINT tt_SetPaletteEntries(HGDIOBJ h, UINT start, UINT n, const DWORD *in)
{
    if (!in) return 0;
    gdi_guard_ms g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get_locked_raw(h, G_PAL));
    if (!p || p->stock) return 0;
    UINT c = start < p->entries.size() ? (UINT)std::min<size_t>(n, p->entries.size() - start) : 0;
    tt::guest_array<DWORD> got(c);
    if (!got.p || !got.read(in, c)) { tt_set_last_error(got.p ? ERROR_NOACCESS : ERROR_NOT_ENOUGH_MEMORY); return 0; }
    for (UINT i = 0; i < c; i++) p->entries[start + i] = got.p[i];
    return c;
}
/* ResizePalette: new entries are black (PC flags 0); 1..65535 entries (16-bit LOGPALETTE limit), stock palettes refuse */
static WINAPI __attribute__((noinline, cold)) BOOL resize_palette_grow_ms(gdi_palette *p, UINT n)
{
    if (!tt::try_vec_grow(p->entries, n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    p->entries.resize(n, 0);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_ResizePalette(HGDIOBJ h, UINT n)
{
    gdi_guard_ms g;
    gdi_palette *p = static_cast<gdi_palette *>(gdi_get_locked_raw(h, G_PAL));
    if (!p || p->stock) return FALSE;
    if (!n) return FALSE;   /* the last error stays (own test gdi.c:344 on Windows) */
    if (n > 0xFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return resize_palette_grow_ms(p, n);
}
/* LineDDA: the points a line from (x1,y1) to (x2,y2) passes through, end point excluded, as
 * Windows' DDA steps them (Bresenham, the major axis one pixel at a time) */
typedef void (WINAPI *LINEDDAPROC_)(int, int, LPARAM);
static WINAPI BOOL tt_LineDDA(int x1, int y1, int x2, int y2, LINEDDAPROC_ cb, LPARAM lp)
{
    if (!cb) return FALSE;
    if (!tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    long long dx = x2 >= x1 ? (long long)x2 - x1 : (long long)x1 - x2;
    long long dy = y2 >= y1 ? (long long)y2 - y1 : (long long)y1 - y2;
    int sx = x1 < x2 ? 1 : -1, sy = y1 < y2 ? 1 : -1;
    if (dx >= dy) {
        long long err = (dx - 1) / 2;
        for (long long i = 0; i < dx; i++) { { tt::AppCall app; cb(x1, y1, lp); } err += dy; if (err >= dx) { y1 += sy; err -= dx; } x1 += sx; }
    } else {
        long long err = (dy - 1) / 2;
        for (long long i = 0; i < dy; i++) { { tt::AppCall app; cb(x1, y1, lp); } err += dx; if (err >= dy) { x1 += sx; err -= dy; } y1 += sy; }
    }
    return TRUE;
}
static inline __attribute__((always_inline)) bool gdi_writable_inline(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (last < a) return false;
    uintptr_t cur = a;
    for (;;) {
        if (!tt_touch_write_byte((void *)cur)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
static WINAPI TT_NOSP UINT tt_GetNearestPaletteIndex(HGDIOBJ h, COLORREF c)
{
    gdi_shared_guard_ms sg;
    gdi_palette *p = static_cast<gdi_palette *>(sg ? gdi_get_shared(h, G_PAL) : gdi_get_locked_raw(h, G_PAL));
    if (__builtin_expect(!p || p->entries.empty(), 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    UINT best = 0; int bd = 1 << 30;
    const uint32_t *e = p->entries.data();
    size_t n = p->entries.size();
    for (UINT i = 0; i < n; i++) {
        uint32_t v = e[i];
        int dr = (int)(v & 0xFF) - (int)(c & 0xFF), dg = (int)((v >> 8) & 0xFF) - (int)((c >> 8) & 0xFF), db = (int)((v >> 16) & 0xFF) - (int)((c >> 16) & 0xFF);
        int d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; }
    }
    return best;
}

/* ------------------------------------------------------------------ bitmaps */

/* a bitmap's row size and total size in 64 bits; false when they do not fit what GDI allows:
 * dimensions up to 0x7FFFFFF and a size that fits 31 bits (Windows and Wine compute it in a 32-bit
 * int: CreateBitmap(0x8000000, ...) and wrapped sizes fail with ERROR_INVALID_PARAMETER) */
bool tt_gdi::bitmap_size(long long w, long long h, int bpp, int *stride, size_t *size)
{
    if (w < 0 || h < 0 || bpp <= 0 || w > 0x7FFFFFF || h > 0x7FFFFFF) return false;
    uint64_t st = 0, n = 0;
    if (!tt_dib_stride((uint64_t)w, (uint32_t)bpp, &st)) return false;
    if (!st) st = 4;
    if (!tt_dib_bytes(st, (uint64_t)(h ? h : 1), &n, INT_MAX)) return false;
    *stride = (int)st; *size = (size_t)n;
    return true;
}
/* NULL with the last error set (ERROR_INVALID_PARAMETER for sizes GDI does not allow,
 * ERROR_NOT_ENOUGH_MEMORY when the allocation fails); a 32-bit int stride wrapped to a tiny
 * buffer for wide bitmaps and the size wrapped on i386 (heap overflows on the first fill) */
gdi_bitmap *tt_gdi::new_bitmap(int w, int h, int bpp)
{
    int stride; size_t n;
    if (!bitmap_size(w, h, bpp, &stride, &n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    uint8_t *mem = (uint8_t *)calloc(1, n);
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    gdi_bitmap *b = new (std::nothrow) gdi_bitmap();
    if (!b) { free(mem); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->type = G_BITMAP;
    b->w = w; b->h = h; b->bpp = bpp;
    b->stride = stride;
    b->mem = mem;
    b->owned = true; b->top = b->mem; b->pitch = b->stride;
    if (bpp == 1) { b->pal[0] = 0; b->pal[1] = 0xFFFFFF; b->ncolors = 2; }
    b->pal_id = gdi_new_pal_id();
    return b;
}
static inline bool std_16_masks(const uint32_t m[4], bool *r565)
{
    if (m[3]) return false;
    if (m[0] == 0xF800u && m[1] == 0x07E0u && m[2] == 0x001Fu) { *r565 = true; return true; }
    if (m[0] == 0x7C00u && m[1] == 0x03E0u && m[2] == 0x001Fu) { *r565 = false; return true; }
    return false;
}
static inline uint32_t mask_extract8(uint32_t px, uint32_t m)
{
    if (!m) return 0;
    int sh = __builtin_ctz(m);
    uint32_t maxv = m >> sh;
    uint32_t v = (px & m) >> sh;
    int bits = 32 - __builtin_clz(maxv);
    if (bits >= 8) return v >> (bits - 8);
    uint32_t out = v << (8 - bits);
    for (int filled = bits; filled < 8; filled += bits) out |= out >> filled;
    return out & 0xFFu;
}
static inline uint32_t mask_pack8(uint32_t c8, uint32_t m)
{
    if (!m) return 0;
    int sh = __builtin_ctz(m);
    uint32_t maxv = m >> sh;
    int bits = 32 - __builtin_clz(maxv);
    uint32_t v = bits <= 8 ? (c8 >> (8 - bits)) : ((c8 << (bits - 8)) | (bits < 16 ? (c8 >> (16 - bits)) : 0u));
    return (v << sh) & m;
}
static inline uint32_t expand16(const gdi_bitmap *b, uint16_t v)
{
    bool r565 = false;
    if (b->bitfields) {
        if (!std_16_masks(b->masks, &r565))
            return (mask_extract8(v, b->masks[3]) << 24) | (mask_extract8(v, b->masks[0]) << 16) |
                   (mask_extract8(v, b->masks[1]) << 8) | mask_extract8(v, b->masks[2]);
        if (r565) { uint32_t r = (v >> 11) & 31, g = (v >> 5) & 63, bl = v & 31; return ((r << 19 | r << 14) & 0xFF0000) | ((g << 10 | g << 4) & 0xFF00) | ((bl << 3 | bl >> 2) & 0xFF); }
    }
    uint32_t r = (v >> 10) & 31, g = (v >> 5) & 31, bl = v & 31;
    return ((r << 3 | r >> 2) << 16) | ((g << 3 | g >> 2) << 8) | (bl << 3 | bl >> 2);
}
static inline uint16_t pack16(const gdi_bitmap *b, uint32_t p)
{
    bool r565 = false;
    if (b->bitfields && !std_16_masks(b->masks, &r565))
        return (uint16_t)(mask_pack8((p >> 24) & 0xFF, b->masks[3]) | mask_pack8((p >> 16) & 0xFF, b->masks[0]) |
                          mask_pack8((p >> 8) & 0xFF, b->masks[1]) | mask_pack8(p & 0xFF, b->masks[2]));
    uint32_t r = (p >> 16) & 0xFF, g = (p >> 8) & 0xFF, bl = p & 0xFF;
    if (r565) return (uint16_t)((r >> 3) << 11 | (g >> 2) << 5 | (bl >> 3));
    return (uint16_t)((r >> 3) << 10 | (g >> 3) << 5 | (bl >> 3));
}
static int nearest_index(const gdi_bitmap *b, uint32_t p)
{
    int best = 0, bd = 1 << 30;
    for (int i = 0; i < b->ncolors; i++) {
        int dr = (int)((b->pal[i] >> 16) & 0xFF) - (int)((p >> 16) & 0xFF), dg = (int)((b->pal[i] >> 8) & 0xFF) - (int)((p >> 8) & 0xFF), db = (int)(b->pal[i] & 0xFF) - (int)(p & 0xFF);
        int d = dr * dr + dg * dg + db * db;
        if (d < bd) { bd = d; best = i; if (!d) break; }
    }
    return best;
}
/* the palette index of a colour: nearest_index through a direct-mapped cache per bitmap (cleared
 * when its colour table changes); an 8 bpp write no longer searches 256 entries per pixel */
int gdi_pal_index(gdi_bitmap *b, uint32_t p)
{
    if (b->ncolors <= 16) return nearest_index(b, p);
    if (b->inv_key.empty()) { b->inv_key.assign(4096, 0); b->inv_idx.assign(4096, 0); }
    uint32_t h = (p * 0x9E3779B1u) >> 20, key = p | 0x1000000;
    if (b->inv_key[h] == key) return b->inv_idx[h];
    int i = nearest_index(b, p);
    b->inv_key[h] = key; b->inv_idx[h] = (uint8_t)i;
    return i;
}
/* a colour as a bitmap holds it (paletted: the nearest entry; 16 bpp: its precision) */
uint32_t tt_gdi::bitmap_repr(const gdi_bitmap *b, uint32_t px)
{
    px &= 0xFFFFFF;
    if (b->bpp == 16) return expand16(b, pack16(b, px));
    if (b->bpp <= 8) return b->pal[nearest_index(b, px)] & 0xFFFFFF;
    return px;
}
/* a rectangle of a bitmap as 32 bpp pixels (and back); one loop per depth */
static inline bool lut16_oom_hook(void)
{
    static const bool on = []() __attribute__((noinline, cold)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_GDI_LUT16_OOM");
        return h && !strcmp(h, "1") && e && !strcmp(e, "1");
    }();
    return on;
}
/* 16 bpp pixels (5-5-5 or 5-6-5) to 32 bpp: a table, built on first use */
static const uint32_t *lut16(bool r565)
{
    static uint32_t *tables[2];
    uint32_t *t = __atomic_load_n(&tables[r565], __ATOMIC_ACQUIRE);
    if (t) return t;
    if (__builtin_expect(lut16_oom_hook(), 0)) return nullptr;
    gdi_guard g;
    if ((t = tables[r565])) return t;
    t = (uint32_t *)malloc(65536 * sizeof *t);
    if (!t) return nullptr;
    for (uint32_t v = 0; v < 65536; v++) {
        uint32_t rr, gg, bl = v & 31;
        if (r565) { rr = (v >> 11) & 31; gg = (v >> 5) & 63; t[v] = (rr << 3 | rr >> 2) << 16 | (gg << 2 | gg >> 4) << 8 | (bl << 3 | bl >> 2); }
        else { rr = (v >> 10) & 31; gg = (v >> 5) & 31; t[v] = (rr << 3 | rr >> 2) << 16 | (gg << 3 | gg >> 2) << 8 | (bl << 3 | bl >> 2); }
    }
    __atomic_store_n(&tables[r565], t, __ATOMIC_RELEASE);
    return t;
}
/* a pixel of a bitmap with colour masks, as 0xAARRGGBB */
static inline uint32_t masks_to32(const uint32_t m[4], uint32_t px)
{
    return (mask_extract8(px, m[3]) << 24) | (mask_extract8(px, m[0]) << 16) | (mask_extract8(px, m[1]) << 8) | mask_extract8(px, m[2]);
}
/* w pixels of a row from column x on; row: where the row's first byte is, or would be before a copied part */
static void row_to32(const gdi_bitmap *b, const uint8_t *row, int x, int w, uint32_t *o, const uint32_t *lut, bool custom32)
{
    switch (b->bpp) {
    case 32:
        if (!custom32) memcpy(o, row + (long)x * 4, (size_t)w * 4);
        else {
            const uint8_t *s = row + (long)x * 4;
            for (int c = 0; c < w; c++, s += 4) {
                uint32_t px; memcpy(&px, s, 4);
                o[c] = masks_to32(b->masks, px);
            }
        }
        break;
    case 24: { const uint8_t *s = row + (long)x * 3; for (; w > 1; w--, s += 3) { uint32_t px; memcpy(&px, s, 4); *o++ = px & 0xFFFFFF; } if (w > 0) *o = s[0] | s[1] << 8 | (uint32_t)s[2] << 16; break; }
    case 16: {
        const uint8_t *s = row + (long)x * 2;
        if (lut) for (int c = 0; c < w; c++, s += 2) { uint16_t px; memcpy(&px, s, 2); o[c] = lut[px]; }
        else for (int c = 0; c < w; c++, s += 2) {
            uint16_t px; memcpy(&px, s, 2);
            o[c] = expand16(b, px);
        }
        break;
    }
    case 8: { const uint8_t *s = row + x; for (int c = 0; c < w; c++) o[c] = b->pal[s[c]]; break; }
    case 4: for (int c = 0; c < w; c++) { int xx = x + c; o[c] = b->pal[(row[xx / 2] >> (xx & 1 ? 0 : 4)) & 15]; } break;
    case 1: for (int c = 0; c < w; c++) { int xx = x + c; o[c] = b->pal[(row[xx / 8] >> (7 - (xx & 7))) & 1]; } break;
    }
}
/* the program's own memory: a copy of up to 256 pixels at a time, which fails where a plain read would fault */
static __attribute__((noinline)) bool guest_row_to32(const gdi_bitmap *b, const uint8_t *row, int x, int w, uint32_t *o, const uint32_t *lut, bool custom32)
{
    if (b->bpp == 32 && !custom32) return tt_copy_short(o, row + (long)x * 4, (size_t)w * 4);
    uint8_t part[1024];
    *(volatile uint8_t *)part = 0; *(volatile uint8_t *)(part + sizeof part - 1) = 0;   /* a fresh stack page's fault is not the program's */
    for (int c = 0, n; c < w; c += n) {
        n = std::min(w - c, 256 - ((x + c) & 7));
        size_t from = (size_t)((uint64_t)(x + c) * (unsigned)b->bpp / 8), to = (size_t)(((uint64_t)(x + c) + (unsigned)n) * (unsigned)b->bpp + 7) / 8;
        if (!tt_copy_short(part, row + from, to - from)) return false;
        row_to32(b, part - from, x + c, n, o + c, lut, custom32);
    }
    return true;
}
bool tt_gdi::bitmap_to32(const gdi_bitmap *b, int x, int y, int w, int h, uint32_t *out, long opitch)
{
    if (w <= 0 || h <= 0) return true;
    bool r565 = false, custom16 = b->bpp == 16 && b->bitfields && !std_16_masks(b->masks, &r565), ok = true;
    const uint32_t *lut = b->bpp == 16 && !custom16 ? lut16(r565) : nullptr;
    bool custom32 = b->bpp == 32 && b->bitfields && !std_bgra_masks(b->masks);
    if (b->kmt && b->bpp == 32 && !custom32 && w == b->w && opitch == w && b->pitch == (long)w * 4)   /* in one piece */
        return tt_copy_short(out, b->top + (long)y * b->pitch, (size_t)w * 4 * (size_t)h);
    for (int r = 0; r < h; r++) {
        const uint8_t *row = b->top + (long)(y + r) * b->pitch;
        uint32_t *o = out + (long)r * opitch;
        if (__builtin_expect(b->kmt, 0)) ok &= guest_row_to32(b, row, x, w, o, lut, custom32);
        else row_to32(b, row, x, w, o, lut, custom32);
    }
    return ok;
}
static void row_from32(gdi_bitmap *b, uint8_t *row, int x, int w, const uint32_t *s, bool preserve, bool r565, bool custom16, bool custom32)
{
    switch (b->bpp) {
    case 32:
        if (!custom32) memcpy(row + (long)x * 4, s, (size_t)w * 4);
        else {
            uint8_t *d = row + (long)x * 4;
            for (int c = 0; c < w; c++, d += 4) {
                uint32_t p = s[c], px;
                if (preserve) {
                    /* a pixel that was not drawn keeps what 8 bits per channel cannot hold: the low bits of 10, the bits of no mask */
                    memcpy(&px, d, 4);
                    if (!((masks_to32(b->masks, px) ^ p) & (b->masks[3] ? ~0u : 0xFFFFFF))) continue;
                }
                px = mask_pack8((p >> 24) & 0xFF, b->masks[3]) | mask_pack8((p >> 16) & 0xFF, b->masks[0]) |
                              mask_pack8((p >> 8) & 0xFF, b->masks[1]) | mask_pack8(p & 0xFF, b->masks[2]);
                memcpy(d, &px, 4);
            }
        }
        return;
    case 24: { uint8_t *d = row + (long)x * 3; for (int c = 0; c < w; c++, d += 3) { uint32_t p = s[c]; d[0] = (uint8_t)p; d[1] = (uint8_t)(p >> 8); d[2] = (uint8_t)(p >> 16); } return; }
    case 16: {
        uint8_t *d = row + (long)x * 2;
        if (custom16) for (int c = 0; c < w; c++, d += 2) {
            uint32_t p = s[c];
            uint16_t px = (uint16_t)(mask_pack8((p >> 24) & 0xFF, b->masks[3]) | mask_pack8((p >> 16) & 0xFF, b->masks[0]) |
                                     mask_pack8((p >> 8) & 0xFF, b->masks[1]) | mask_pack8(p & 0xFF, b->masks[2]));
            memcpy(d, &px, 2);
        }
        else if (r565) for (int c = 0; c < w; c++, d += 2) { uint32_t p = s[c]; uint16_t px = (uint16_t)(((p >> 19) & 31) << 11 | ((p >> 10) & 63) << 5 | ((p >> 3) & 31)); memcpy(d, &px, 2); }
        else for (int c = 0; c < w; c++, d += 2) { uint32_t p = s[c]; uint16_t px = (uint16_t)(((p >> 19) & 31) << 10 | ((p >> 11) & 31) << 5 | ((p >> 3) & 31)); memcpy(d, &px, 2); }
        return;
    }
    }
    uint32_t last = ~0u; int last_i = 0;
    for (int c = 0; c < w; c++) {
        int xx = x + c; uint32_t p = s[c] & 0xFFFFFF;
        if (p != last) { last = p; last_i = gdi_pal_index(b, p); }
        if (b->bpp == 8) row[xx] = (uint8_t)last_i;
        else if (b->bpp == 4) { uint8_t m = xx & 1 ? 0x0F : 0xF0; row[xx / 2] = (uint8_t)((row[xx / 2] & ~m) | ((xx & 1 ? last_i : last_i << 4) & m)); }
        else { uint8_t m = (uint8_t)(0x80 >> (xx & 7)); if (last_i) row[xx / 8] |= m; else row[xx / 8] &= (uint8_t)~m; }
    }
}
/* the program's own memory: what cannot be read or written stays as it is */
static __attribute__((noinline)) bool guest_row_from32(gdi_bitmap *b, uint8_t *row, int x, int w, const uint32_t *s, bool preserve, bool r565, bool custom16, bool custom32)
{
    if (b->bpp == 32 && !custom32) return tt_copy_short(row + (long)x * 4, s, (size_t)w * 4);
    bool keeps = b->bpp < 8 || (custom32 && preserve), ok = true;   /* what is there matters */
    uint8_t part[1024];
    *(volatile uint8_t *)part = 0; *(volatile uint8_t *)(part + sizeof part - 1) = 0;   /* a fresh stack page's fault is not the program's */
    for (int c = 0, n; c < w; c += n) {
        n = std::min(w - c, 256 - ((x + c) & 7));
        size_t from = (size_t)((uint64_t)(x + c) * (unsigned)b->bpp / 8), to = (size_t)(((uint64_t)(x + c) + (unsigned)n) * (unsigned)b->bpp + 7) / 8;
        if (keeps && !tt_copy_short(part, row + from, to - from)) { ok = false; continue; }
        row_from32(b, part - from, x + c, n, s + c, preserve, r565, custom16, custom32);
        ok &= tt_copy_short(row + from, part, to - from);
    }
    return ok;
}
bool tt_gdi::bitmap_from32(gdi_bitmap *b, int x, int y, int w, int h, const uint32_t *in, long ipitch, bool preserve)
{
    if (w <= 0 || h <= 0) return true;
    bool r565 = false, custom16 = b->bpp == 16 && b->bitfields && !std_16_masks(b->masks, &r565), ok = true;
    bool custom32 = b->bpp == 32 && b->bitfields && !std_bgra_masks(b->masks);
    for (int r = 0; r < h; r++) {
        uint8_t *row = b->top + (long)(y + r) * b->pitch;
        const uint32_t *s = in + (long)r * ipitch;
        if (__builtin_expect(b->kmt, 0)) ok &= guest_row_from32(b, row, x, w, s, preserve, r565, custom16, custom32);
        else row_from32(b, row, x, w, s, preserve, r565, custom16, custom32);
    }
    return ok;
}
typedef struct { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; } BITMAP_;
static WINAPI HGDIOBJ tt_CreateBitmap(int w, int h, UINT planes, UINT bpp, const void *bits)
{
    ensure_stock();
    if (!w || !h) return stock[21];
    if (w < 0 || h < 0 || planes > 1 || bpp > 32) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    int b = bpp <= 1 ? 1 : bpp <= 4 ? 4 : bpp <= 8 ? 8 : bpp <= 16 ? 16 : bpp <= 24 ? 24 : 32;
    int stride; size_t size;
    if (w <= 0x7FFFFFF && !bitmap_size(w, h, b, &stride, &size)) return nullptr;   /* the last error stays (own test gdi.c:861 on Windows) */
    gdi_bitmap *bm = new_bitmap(w, h, b);
    if (!bm) return nullptr;
    if (bits && bpp) {
        int src_bpp = (int)bpp;
        long src_stride = (long)(((long long)w * src_bpp + 15) / 16) * 2;   /* DDB rows are WORD aligned */
        /* bits that end early or cannot be read still give a bitmap (sweep112, gdiptr.CreateBitmap.bits) */
        if (src_bpp == b) for (int y = 0; y < h; y++)
            if (!tt_copy_short(bm->top + (long)y * bm->pitch, (const uint8_t *)bits + (long)y * src_stride, (size_t)std::min(src_stride, (long)bm->stride))) break;
    }
    return gdi_add_ms(bm);
}
static WINAPI HGDIOBJ tt_CreateBitmapIndirect(const BITMAP_ *b)
{
    if (!b) return nullptr;
    if (b->bmPlanes != 1 || b->bmBitsPixel > 32) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return tt_CreateBitmap(b->bmWidth, b->bmHeight, b->bmPlanes, b->bmBitsPixel, b->bmBits);
}
static WINAPI __attribute__((noinline)) HGDIOBJ create_compatible_bitmap_slow_ms(HDC hdc, int w, int h)
{
    bool is_dib = false, mono = false, dib_bitfields = false;
    int dib_bpp = 0, dib_pitch = 0, dib_ncolors = 0;
    uint32_t dib_pal[256], dib_masks[4];
    {
        gdi_guard g;
        gdi_dc *dc = gdi_get_dc(hdc);
        if (!dc) return nullptr;
        /* a memory DC with a DIB section selected produces a compatible DIB section (Win32) */
        if (dc->kind == 0 && dc->surface && dc->surface->dib) {
            gdi_bitmap *src = dc->surface;
            is_dib = true;
            dib_bpp = src->bpp; dib_pitch = src->pitch; dib_ncolors = src->ncolors;
            memcpy(dib_pal, src->pal, sizeof dib_pal);
            memcpy(dib_masks, src->masks, sizeof dib_masks);
            dib_bitfields = src->bitfields;
        } else {
            /* a memory DC with its default bitmap is monochrome; everything else is the 32 bpp display */
            mono = dc->kind == 0 && dc->surface && dc->surface->bpp == 1 && !dc->surface->dib;
        }
    }
    if (is_dib) {
        uint64_t st = 0, n64 = 0;
        if (!tt_dib_size((uint64_t)w, (uint64_t)h, (uint32_t)dib_bpp, &st, &n64, INT32_MAX) || !st) return nullptr;   /* the last error stays (own test wave_1394:743 on Windows) */
        gdi_bitmap *b = new (std::nothrow) gdi_bitmap();
        if (!b) return nullptr;
        b->type = G_BITMAP; b->dib = true;
        b->w = w; b->h = h; b->bpp = dib_bpp; b->stride = (int)st;
        size_t n = (size_t)n64;
        DWORD vm_err = 0;
        uint8_t *mem = (uint8_t *)tt_virtual_alloc(nullptr, n ? n : 1, 0x3000 /* MEM_COMMIT | MEM_RESERVE */, 0x04 /* PAGE_READWRITE */, &vm_err);
        if (!mem) { delete b; return nullptr; }
        b->map = mem; b->mem = mem;
        tt_memory_mark_secured(mem);
        if (dib_pitch > 0) { b->top = mem; b->pitch = b->stride; }
        else { b->top = mem + (size_t)b->stride * (size_t)(h - 1); b->pitch = -b->stride; }
        memcpy(b->pal, dib_pal, sizeof b->pal); b->ncolors = dib_ncolors;
        memcpy(b->masks, dib_masks, sizeof b->masks); b->bitfields = dib_bitfields;
        b->pal_id = gdi_new_pal_id();
        return gdi_add_ms(b);
    }
    int stride; size_t size;
    if (!bitmap_size(w, h, mono ? 1 : 32, &stride, &size)) return nullptr;   /* the last error stays (own test gdi.c:859 on Windows) */
    gdi_bitmap *b = new_bitmap(w, h, mono ? 1 : 32);
    return b ? gdi_add_ms(b) : nullptr;
}
static WINAPI TT_NOSP HGDIOBJ tt_CreateCompatibleBitmap(HDC hdc, int w, int h)
{
    ensure_stock_ms();
    if (__builtin_expect(!hdc, 0)) return nullptr;
    if (__builtin_expect(w <= 0 || h <= 0, 0)) {
        if (!gdi_get_dc(hdc)) return nullptr;
        if (w < 0 || h < 0) { if (TT_64) tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }   /* (WOW64 leaves the error alone) */
        return stock[21];
    }
    return create_compatible_bitmap_slow_ms(hdc, w, h);
}
static WINAPI HGDIOBJ tt_CreateDiscardableBitmap(HDC dc, int w, int h) { return tt_CreateCompatibleBitmap(dc, w, h); }
/* Get/SetBitmapBits copy more than this without gdi_lock(), as SetDIBits does (bug: 32 MB held up the other threads for 4 ms) */
static constexpr DWORD bits_under_lock = 65536;
static WINAPI __attribute__((noinline, cold)) LONG get_bitmap_bits_large_ms(HGDIOBJ h, LONG n, void *out)
{
    gdi_shared_guard_ms sg;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(sg ? gdi_get_shared(h, G_BITMAP) : gdi_get_locked_raw(h, G_BITMAP));
    if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    uint64_t ws = (uint64_t)(((int64_t)b->w * b->bpp + 15) / 16) * 2;
    uint64_t total = ws * (uint64_t)b->h;
    DWORD want = (DWORD)std::min<uint64_t>((uint64_t)(DWORD)n, total);
    DWORD done = 0;
    const uint8_t *top = b->top; const int bh = b->h, pitch = b->pitch;
    if (want && !gdi_writable_inline(out, want)) return 0;   /* the last error stays (sweep112); avoid partial clobber */
    for (int y = 0; y < bh && done < want; y++) {
        DWORD c = (DWORD)std::min<uint64_t>(ws, (uint64_t)(want - done));
        if (!tt_copy_short((uint8_t *)out + done, top + (long)y * pitch, (size_t)c)) return 0;
        done += c;
    }
    return (LONG)done;
}
static inline __attribute__((always_inline)) bool gdi_poke_copy_inline(void *dst, const void *src, size_t n)
{
    int ok = 1;
    if (n)
        __asm__ volatile(
            "cld\n\t"
            "1: rep movsb\n\t"
            "movl $1, %0\n\t"
            "jmp 3f\n\t"
            "2: xorl %0, %0\n\t"
            "3:\n\t"
            ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long 2b - .\n.popsection\n"
            : "=&r"(ok), "+S"(src), "+D"(dst), "+c"(n)
            :
            : "memory", "cc");
    return ok != 0;
}
static inline __attribute__((always_inline)) bool gdi_bits_overlap(const gdi_bitmap *b, uint64_t ws, const void *buf, DWORD want)
{
    if (!want || b->h <= 0) return false;
    uintptr_t abs_pitch = b->pitch < 0 ? (uintptr_t)0 - (uintptr_t)(intptr_t)b->pitch : (uintptr_t)(intptr_t)b->pitch;
    uintptr_t step = (uintptr_t)(b->h - 1) * abs_pitch;
    uintptr_t lo = b->pitch < 0 ? (uintptr_t)b->top - step : (uintptr_t)b->top;
    uintptr_t span = step + (uintptr_t)ws;
    uintptr_t p = (uintptr_t)buf;
    return p - lo < span || lo - p < (uintptr_t)want;
}
static WINAPI TT_NOSP LONG tt_GetBitmapBits(HGDIOBJ h, LONG n, void *out)
{
    {
        gdi_shared_guard_ms sg;
        gdi_bitmap *b = static_cast<gdi_bitmap *>(sg ? gdi_get_shared(h, G_BITMAP) : gdi_get_locked_raw(h, G_BITMAP));
        if (__builtin_expect(!b, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        uint64_t ws = (uint64_t)(((int64_t)b->w * b->bpp + 15) / 16) * 2;
        uint64_t total = ws * (uint64_t)b->h;
        if (!out) return (LONG)total;
        DWORD want = (DWORD)std::min<uint64_t>((uint64_t)(DWORD)n, total);
        if (__builtin_expect(want <= bits_under_lock && !gdi_bits_overlap(b, ws, out, want), 1)) {
            if (want && !gdi_writable_inline(out, want)) return 0;   /* the last error stays (sweep112); avoid partial clobber */
            const uint8_t *top = b->top; const int bh = b->h, pitch = b->pitch;
            DWORD done = 0;
            for (int y = 0; y < bh && done < want; y++) {
                DWORD c = (DWORD)std::min<uint64_t>(ws, (uint64_t)(want - done));
                if (!gdi_poke_copy_inline((uint8_t *)out + done, top + (long)y * pitch, (size_t)c)) return 0;
                done += c;
            }
            return (LONG)done;
        }
    }
    return get_bitmap_bits_large_ms(h, n, out);
}
static WINAPI __attribute__((noinline, cold)) LONG set_bitmap_bits_large_ms(HGDIOBJ h, DWORD n, const void *in)
{
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(h, G_BITMAP));
    if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    long ws = (long)(((long long)b->w * b->bpp + 15) / 16) * 2;
    uint64_t total = (uint64_t)ws * (uint64_t)b->h;
    DWORD want = (DWORD)std::min<uint64_t>(n, total);
    uint8_t *top = b->top; const int pitch = b->pitch;
    bool can_unlock = want > bits_under_lock && tt_gdi_lock_depth() == 1 && mem_bitmap_pinnable(b);
    blit_pin pin;
    if (can_unlock) pin.pin(b, nullptr, nullptr);
    gdi_unlock_scope unlock(can_unlock);
    for (DWORD y = 0, done = 0, c; done < want; y++, done += c) {
        c = std::min((DWORD)ws, want - done);
        if (!tt_copy_short(top + (long)y * pitch, (const uint8_t *)in + done, c)) break;
    }
    return (LONG)want;
}
static WINAPI TT_NOSP LONG tt_SetBitmapBits(HGDIOBJ h, DWORD n, const void *in)
{
    if (__builtin_expect(!n || !in, 0)) return 0;
    {
        gdi_guard_ms g;
        gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get_locked_raw(h, G_BITMAP));
        if (__builtin_expect(!b, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
        long ws = (long)(((long long)b->w * b->bpp + 15) / 16) * 2;
        uint64_t total = (uint64_t)ws * (uint64_t)b->h;
        DWORD want = (DWORD)std::min<uint64_t>(n, total);
        if (__builtin_expect(want <= bits_under_lock && !gdi_bits_overlap(b, (uint64_t)ws, in, want), 1)) {
            uint8_t *top = b->top; const int pitch = b->pitch;
            /* bits that cannot be read count as set all the same (sweep112, gdiptr.SetBitmapBits.bits) */
            for (DWORD y = 0, done = 0, c; done < want; y++, done += c) {
                c = std::min((DWORD)ws, want - done);
                if (!gdi_poke_copy_inline(top + (long)y * pitch, (const uint8_t *)in + done, c)) break;
            }
            return (LONG)want;
        }
    }
    return set_bitmap_bits_large_ms(h, n, in);
}
static WINAPI TT_NOSP BOOL tt_GetBitmapDimensionEx(HGDIOBJ h, SIZE *s)
{
    if (__builtin_expect(!s || !gdi_writable_inline(s, sizeof *s), 0)) return FALSE;
    SIZE d;
    {
        gdi_shared_guard_ms sg;
        gdi_bitmap *b = static_cast<gdi_bitmap *>(sg ? gdi_get_shared(h, G_BITMAP) : gdi_get_locked_raw(h, G_BITMAP));
        if (__builtin_expect(!b, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        d = b->dim;
    }
    return tt_poke(&s->cx, d.cx) && tt_poke(&s->cy, d.cy);
}
static WINAPI TT_NOSP BOOL tt_SetBitmapDimensionEx(HGDIOBJ h, int x, int y, SIZE *old)
{
    if (__builtin_expect(!h || (old && !gdi_writable_inline(old, sizeof *old)), 0)) return FALSE;
    gdi_guard_ms g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get_locked_raw(h, G_BITMAP));
    if (__builtin_expect(!b, 0)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (old) {
        SIZE d = b->dim;
        if (!tt_poke(&old->cx, d.cx) || !tt_poke(&old->cy, d.cy)) return FALSE;
    }
    b->dim = { x, y };
    return TRUE;
}

/* ---- DIBs: BITMAPINFO in, bitmaps out */
/* the default colour tables of DIBs without one (GetDIBits of another depth) */
void tt_gdi::default_color_table(int bpp, uint32_t *pal)
{
    static const uint32_t sys[20] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xC0C0C0, 0xC0DCC0, 0xA6CAF0,
                                      0xFFFBF0, 0xA0A0A4, 0x808080, 0xFF0000, 0x00FF00, 0xFFFF00, 0x0000FF, 0xFF00FF, 0x00FFFF, 0xFFFFFF };
    static const uint32_t vga[16] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0x808080,
                                      0xC0C0C0, 0xFF0000, 0x00FF00, 0xFFFF00, 0x0000FF, 0xFF00FF, 0x00FFFF, 0xFFFFFF };
    if (bpp == 1) { pal[0] = 0; pal[1] = 0xFFFFFF; return; }
    if (bpp == 4) { memcpy(pal, vga, sizeof vga); return; }
    for (int i = 0; i < 256; i++) pal[i] = (uint32_t)((i & 7) * 0x20) << 16 | (uint32_t)(((i >> 3) & 7) * 0x20) << 8 | (uint32_t)((i >> 6) * 0x40);
    for (int i = 0; i < 10; i++) { pal[i] = sys[i]; pal[246 + i] = sys[10 + i]; }   /* the static colours */
}
/* BITMAPINFOHEADER and larger headers (own test wave_1049:48 on Win11 26100: 40..125 work, 39 and 999 fail);
 * shortcut: exact Win11 upper bound between 125 and 999 is unprobed, refine if a sweep measures the cutoff */
static inline bool valid_bih_size(DWORD sz)
{
    return sz >= 40 && sz <= 256;
}
static bool dib_fetch_ex(const BIH *bi, UINT usage, dib_header *out, size_t *extra_out = nullptr)
{
    if (extra_out) *extra_out = 0;
    DWORD bsz = 0;
    if (!tt_peek_copy(&bsz, bi, sizeof bsz)) return false;
    memcpy(out->b, &bsz, sizeof bsz);
    bool core = bsz == 12;
    if (!core && !valid_bih_size(bsz)) return true;   /* dib_parse refuses it */
    if (!tt_peek_copy(out->b + 4, (const uint8_t *)bi + 4, (size_t)bsz - 4)) return false;
    BIH h = {};
    memcpy(&h, out->b, std::min<size_t>(bsz, sizeof h));
    WORD bpp;
    memcpy(&bpp, out->b + (core ? 10 : 14), sizeof bpp);
    size_t table = core ? 12 : std::max<size_t>(bsz, h.biCompression == 6 ? 56 : h.biCompression == 3 ? 52 : 40);
    size_t pal_bytes = 0;
    if (bpp == 1 || bpp == 4 || bpp == 8) {
        size_t colors = !core && h.biClrUsed ? std::min<size_t>(h.biClrUsed, 1u << bpp) : 1u << bpp;
        pal_bytes = colors * (usage == 1 ? 2 : usage == 2 ? 0 : core ? 3 : 4);
    }
    size_t n = table + pal_bytes;
    if (n <= sizeof out->b)
        return n <= bsz || tt_peek_copy(out->b + bsz, (const uint8_t *)bi + bsz, n - bsz);
    /* bsz > 124 with a large palette: compact into out->b (header+masks at 0..55, palette at 124) after probing all bytes */
    DWORD norm = 124;
    memcpy(out->b, &norm, sizeof norm);
    if (extra_out) *extra_out = table - 124;
    return !pal_bytes || tt_peek_copy(out->b + 124, (const uint8_t *)bi + table, pal_bytes);
}
bool tt_gdi::dib_fetch(const BIH *bi, UINT usage, dib_header *out)
{
    return dib_fetch_ex(bi, usage, out);
}
/* a BITMAPINFO (dib_fetch's copy of the program's), checked and normalised as win32k does: BITMAPCOREHEADER (RGBTRIPLE
 * table, WORD sizes) or BITMAPINFOHEADER and larger (V4/V5); the image size must fit 32 bits; the
 * colour table from RGB values, DIB_PAL_COLORS indexes into the DC's palette, or DIB_PAL_INDICES */
bool tt_gdi::dib_parse(const BIH *bi, UINT usage, gdi_dc *dc, bool allow_rle, dib_info *d, bool *bad_param)
{
    if (!bi || usage > 2 /* DIB_PAL_INDICES */) return false;
    DWORD bsz = 0;
    memcpy(&bsz, bi, sizeof bsz);
    long long w, h; unsigned planes, bpp, clr = 0;
    if (bsz == 12) {
        WORD c[4];
        memcpy(c, (const uint8_t *)bi + 4, sizeof c);
        w = c[0]; h = c[1]; planes = c[2]; bpp = c[3];
        d->compression = 0; d->core = true;
    } else if (valid_bih_size(bsz)) {
        BIH hdr;
        memcpy(&hdr, bi, sizeof hdr);
        w = hdr.biWidth; h = hdr.biHeight; planes = hdr.biPlanes; bpp = hdr.biBitCount;
        d->compression = hdr.biCompression; d->size_image = hdr.biSizeImage; clr = hdr.biClrUsed;
    } else return false;
    if (w <= 0 || !h) return false;
    long long ah = h < 0 ? -(long long)h : (long long)h;
    if (d->compression == 1 || d->compression == 2) {   /* BI_RLE8, BI_RLE4 */
        if (allow_rle && h < 0 && bad_param) *bad_param = true;   /* top-down (Wine gdi32:bitmap, on Windows 11 too) */
        if (!allow_rle || h < 0 || !d->size_image || bpp != (d->compression == 1 ? 8u : 4u)) return false;
    } else {
        if (!planes || !bpp) return false;
        if (bpp == 1 || bpp == 4 || bpp == 8 || bpp == 24) { if (d->compression != 0) return false; }
        else if (bpp == 16 || bpp == 32) { if (d->compression != 0 && d->compression != 3 && d->compression != 6) return false; }
        else return false;
    }
    uint64_t stride = 0, total = 0;
    if ((uint64_t)w * bpp > 0xFFFFFFFFull || !tt_dib_size((uint64_t)w, (uint64_t)ah, bpp, &stride, &total, INT32_MAX)) { if (bad_param) *bad_param = true; return false; }
    if (usage == 2 && (bpp != 1 || d->compression != 0)) return false;
    d->w = (int)w; d->h = (int)h; d->bpp = (int)bpp; d->stride = (int)stride;
    const uint8_t *base = (const uint8_t *)bi;
    if (d->compression == 3 || d->compression == 6) {   /* the masks follow BITMAPINFOHEADER (inside V4/V5 headers) */
        size_t mask_sz = (d->compression == 6 || bsz >= 56) ? 16 : 12;
        memcpy(d->masks, base + 40, mask_sz);
        if (d->compression == 6 &&
            (usage == 1 || !d->masks[0] || !d->masks[1] || !d->masks[2] || !d->masks[3] ||
             (bpp == 16 && (d->masks[0] | d->masks[1] | d->masks[2] | d->masks[3]) > 0xFFFFu) ||
             (d->masks[0] & (d->masks[1] | d->masks[2] | d->masks[3])) ||
             (d->masks[1] & (d->masks[2] | d->masks[3])) ||
             (d->masks[2] & d->masks[3]))) return false;
        d->bitfields = true;
    }
    size_t table = d->core ? 12 : std::max<size_t>(bsz, d->compression == 6 ? 56 : d->compression == 3 ? 52 : 40);
    int entry = usage == 1 ? 2 : usage == 2 ? 0 : d->core ? 3 : 4;
    int colors = 0;
    if (bpp <= 8) {
        int max = 1 << bpp;
        colors = clr ? (int)std::min<unsigned>(clr, (unsigned)max) : max;
        const uint8_t *t = base + table;
        if (usage == 2) { d->pal[0] = 0; d->pal[1] = 0xFFFFFF; }
        else if (usage == 1) {
            ensure_stock();   /* without a DC (a packed pattern brush): the default palette */
            gdi_palette *p = static_cast<gdi_palette *>(gdi_get(dc ? dc->s.palette : stock[15], G_PAL));
            if (!p || p->entries.empty()) return false;
            size_t cnt = std::min<size_t>(p->entries.size(), (size_t)colors);
            for (int i = 0; i < colors; i++) {
                WORD idx; memcpy(&idx, t + i * 2, 2);
                uint32_t e = p->entries[idx % cnt];
                d->pal[i] = (e & 0xFF) << 16 | (e & 0xFF00) | ((e >> 16) & 0xFF);
            }
        } else for (int i = 0; i < colors; i++) d->pal[i] = t[i * entry] | (uint32_t)t[i * entry + 1] << 8 | (uint32_t)t[i * entry + 2] << 16;
        d->ncolors = max;   /* the rest of the table is black */
    }
    d->info_size = table + (size_t)colors * entry;
    return true;
}
/* a temporary bitmap over application memory described by a parsed BITMAPINFO (no copy) */
void tt_gdi::dib_to_view(const dib_info &d, const void *bits, gdi_bitmap *out)
{
    out->w = d.w; out->h = d.h < 0 ? -d.h : d.h; out->bpp = d.bpp; out->stride = d.stride;
    if (d.h < 0) { out->top = (uint8_t *)bits; out->pitch = out->stride; }
    else { out->top = (uint8_t *)bits + (size_t)out->stride * (size_t)(out->h - 1); out->pitch = -out->stride; }
    memcpy(out->pal, d.pal, sizeof out->pal); out->ncolors = d.ncolors;
    memcpy(out->masks, d.masks, sizeof out->masks); out->bitfields = d.bitfields;
    out->kmt = true;
}
/* a 1 bpp DIB into a mono DDB stays two-tone rather than matching colours (Win11: white, blue or black
 * over black all gave white for entry 0): the brighter entry becomes white, entry 0 on a tie */
static void mono_dib_to_ddb(gdi_bitmap *view, const gdi_bitmap *b)
{
    if (b->bpp != 1 || b->dib || view->bpp != 1 || view->ncolors < 2) return;
    auto lum = [](uint32_t c) { return (c & 0xFF) + ((c >> 8) & 0xFF) + ((c >> 16) & 0xFF); };
    bool keep = lum(view->pal[1]) > lum(view->pal[0]);
    view->pal[0] = keep ? 0 : 0xFFFFFF; view->pal[1] = keep ? 0xFFFFFF : 0;
}
static WINAPI HGDIOBJ tt_CreateDIBSection(HDC hdc, const BIH *bi, UINT usage, void **bits, HANDLE section, DWORD offset)
{
    ensure_stock();
    if (bits) {
        if (!tt_mem_writable(bits, sizeof *bits)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
        *bits = nullptr;
    }
    dib_info d;
    if (!bi) return nullptr;
    if (usage > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    dib_header info;
    /* Desktop Windows (Win11 26100) rejects WinCE-only BI_ALPHABITFIELDS in CreateDIBSection without setting LastError,
     * also with no masks behind the header. */
    auto wince = [](const BIH &h) { return valid_bih_size(h.biSize) && h.biCompression == 6 /* BI_ALPHABITFIELDS */; };
    if (BIH h; !dib_fetch(bi, usage, &info)) {
        if ((uintptr_t)bi >= 0x10000 && !(tt_peek_copy(&h, bi, sizeof h) && wince(h))) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    bi = info.bih();
    if (wince(*bi)) return nullptr;
    {
        bool parsed = false;
        if (usage == 1) {
            gdi_guard g;
            gdi_dc *dc = gdi_get_dc(hdc);
            if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            parsed = dib_parse(bi, usage, dc, false, &d);
        } else {
            parsed = dib_parse(bi, usage, nullptr, false, &d);
        }
        /* Win11 26100 (own test gdi.c:612): overflowing dimensions leave LastError untouched */
        if (!parsed) return nullptr;
    }
    if (d.compression == 3 && usage == 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!d.core) {
        BIH hdr;
        memcpy(&hdr, bi, sizeof hdr);
        if (hdr.biPlanes != 1 && hdr.biPlanes * hdr.biBitCount > 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    }
    if (d.bitfields && (!d.masks[0] || !d.masks[1] || !d.masks[2])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    gdi_bitmap *b = new (std::nothrow) gdi_bitmap();
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->type = G_BITMAP; b->dib = true;
    b->w = d.w; b->h = d.h < 0 ? -d.h : d.h; b->bpp = d.bpp; b->stride = d.stride;
    size_t n = (size_t)b->stride * b->h;
    uint8_t *mem = nullptr;
    if (section) {
        /* a file mapping: GDI's own view, unmapped by DeleteObject. Windows takes any offset that is a multiple of 4;
         * the view starts at the allocation-granularity boundary below it (MapViewOfFile wants that) */
        if (offset & 3) { delete b; tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        typedef void *(WINAPI *mv_t)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
        static void *mv_slot; mv_t const mv = (mv_t)tt_cached_builtin(&mv_slot, "kernel32", "MapViewOfFile");
        DWORD base = offset & ~0xffffu, delta = offset - base;
        size_t view_len = 0;
        if (!tt::checked_add(n, (size_t)delta, &view_len)) { delete b; tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        uint8_t *view = (uint8_t *)mv(section, 2 /* FILE_MAP_WRITE */, 0, base, view_len);
        if (!view) {   /* a read-only mapping: ERROR_INVALID_PARAMETER (sweep131, q1440.dibprot.readonly_mapping.*) */
            delete b;
            if (tt_get_last_error() == ERROR_ACCESS_DENIED) tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        b->view = view;
        mem = view + delta;
        /* a SEC_RESERVE mapping without committed writable DIB pages: nothing GDI could draw in */
        struct { uint8_t *base; void *alloc; DWORD alloc_prot; SIZE_T size; DWORD state, protect, type; } mbi;   /* MEMORY_BASIC_INFORMATION */
        DWORD err = 0;
        for (uint8_t *at = mem; at < mem + n; ) {
            if (!tt_virtual_query(at, &mbi, sizeof mbi, &err) || !mbi.size ||
                mbi.state != 0x1000 /* MEM_COMMIT */ ||
                (mbi.protect & 0x100 /* PAGE_GUARD */) || !(mbi.protect & 0xCC /* RW/WRITECOPY */)) {
                TT_BUILTIN_FN("kernel32", UnmapViewOfFile, BOOL, const void *)(view);
                delete b;
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return nullptr;
            }
            if (mbi.base + mbi.size <= at) break;
            at = mbi.base + mbi.size;
        }
    } else {
        DWORD vm_err = 0;
        mem = (uint8_t *)tt_virtual_alloc(nullptr, n ? n : 1, 0x3000 /* MEM_COMMIT | MEM_RESERVE */, 0x04 /* PAGE_READWRITE */, &vm_err);
        if (!mem) { delete b; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        b->map = mem;
    }
    b->mem = mem;
    tt_memory_mark_secured(b->map ? b->map : b->view);
    if (d.h < 0) { b->top = mem; b->pitch = b->stride; }
    else { b->top = mem + (size_t)b->stride * (size_t)(b->h - 1); b->pitch = -b->stride; }
    memcpy(b->pal, d.pal, sizeof b->pal); b->ncolors = d.ncolors;
    memcpy(b->masks, d.masks, sizeof b->masks); b->bitfields = d.bitfields;
    b->pal_id = gdi_new_pal_id();
    HGDIOBJ h = gdi_add_ms(b);   /* (frees b and its memory when it fails) */
    if (h && bits) tt_poke(bits, (void *)mem);
    return h;
}
static WINAPI HGDIOBJ tt_CreateDIBitmap(HDC hdc, const BIH *bih, DWORD init, const void *bits, const BIH *bi, UINT usage)
{
    if (!bih) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    /* an unreadable header is the program's access violation (sweep112, gdiptr.CreateDIBitmap.header) */
    DWORD bsz = 0;
    WORD core[4];
    BIH hdr;
    bool readable = tt_peek_copy(&bsz, bih, sizeof bsz) && (bsz == 12 ? tt_peek_copy(core, (const uint8_t *)bih + 4, sizeof core) : (bsz && bsz < 40) || tt_peek_copy(&hdr, bih, sizeof hdr));
    if (!readable) { tt_raise_guest_fault(false); return nullptr; }
    if (bi && usage > 2 && bsz <= 124) return nullptr;
    dib_header info;
    bool fill = (init & 4 /* CBM_INIT */) && bits && bi;
    if (fill && !dib_fetch(bi, usage, &info)) { tt_raise_guest_fault(false); return nullptr; }
    LONG w, h;
    if (bsz == 12) { w = core[0]; h = core[1]; }
    else if (bsz >= 40 || !bsz) {
        if (hdr.biCompression == 4 /* BI_JPEG */ || hdr.biCompression == 5 /* BI_PNG */) return nullptr;
        w = hdr.biWidth; h = hdr.biHeight == INT_MIN ? INT_MAX : hdr.biHeight < 0 ? -hdr.biHeight : hdr.biHeight;
    }
    else return nullptr;
    if (w < 0) return nullptr;
    if (!w || !h) { ensure_stock(); return stock[21]; }
    HGDIOBJ hb = hdc ? tt_CreateCompatibleBitmap(hdc, (int)w, (int)h) : tt_CreateBitmap((int)w, (int)h, 1, 1, nullptr);
    if (!hb) return nullptr;
    if (fill) {
        bool oom = false;
        {
            gdi_guard g;
            gdi_bitmap view;
            dib_info d;
            gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
            if (b && b != default_bitmap && dib_parse(info.bih(), usage, gdi_get_dc(hdc), false, &d)) {
                dib_to_view(d, bits, &view);
                mono_dib_to_ddb(&view, b);
                int cw = std::min(view.w, b->w), ch = std::min(view.h, b->h);
                if (cw > 0 && ch > 0) {
                    uint32_t *row = (size_t)cw <= SIZE_MAX / sizeof(uint32_t) ? (uint32_t *)calloc((size_t)cw, sizeof(uint32_t)) : nullptr;
                    if (!row) oom = true;
                    else {
                        for (int y = 0; y < ch; y++) {
                            if (bitmap_to32(&view, 0, y, cw, 1, row, cw)) bitmap_from32(b, 0, y, cw, 1, row, cw);
                        }
                        free(row);
                    }
                }
            }
            view.top = nullptr;
        }
        if (oom) { tt_DeleteObject(hb); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    }
    return hb;
}
/* GetDIBits: 'start' and 'n' count scan lines from the bottom of a bitmap with the DIB's height, for
 * top-down DIBs too (Windows' mapping, see Wine's NtGdiGetDIBitsInternal); rows without a bitmap
 * row become 0 */
static int get_dibits_body(gdi_dc *dc, gdi_bitmap *b, bool core, DWORD bsz, WORD cw16[4], BIH &hdr, UINT start, UINT n, void *bits, BIH *bi, UINT usage, bool allow_unlock)
{
    if (!gdi_writable_inline(bi, core ? 12 : sizeof(BIH))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    long long w = core ? cw16[0] : hdr.biWidth, h = core ? cw16[1] : hdr.biHeight;
    unsigned bpp = core ? cw16[3] : hdr.biBitCount, planes = core ? cw16[2] : hdr.biPlanes;
    DWORD comp = core ? 0 : hdr.biCompression;
    if (usage > 1) return 0;
    if (bits && (comp == 4 || comp == 5)) return 0;   /* BI_JPEG, BI_PNG */
    if (!dc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!b) return 0;
    long long H = h < 0 ? -(long long)h : (long long)h;
    if (!n || start >= H) bits = nullptr;
    if (!bits && !bpp) {   /* describe the bitmap */
        if (core) { cw16[0] = (WORD)b->w; cw16[1] = (WORD)b->h; cw16[2] = 1; cw16[3] = (WORD)b->bpp; return gdi_poke_copy_inline((uint8_t *)bi + 4, cw16, 4 * sizeof(WORD)); }
        hdr.biWidth = b->w; hdr.biHeight = b->h; hdr.biPlanes = 1; hdr.biBitCount = (WORD)b->bpp;
        hdr.biCompression = (b->bitfields || b->bpp == 16 || b->bpp == 32) ? 3 : 0; hdr.biSizeImage = (DWORD)(b->stride * b->h);
        hdr.biClrUsed = 0; hdr.biClrImportant = 0; hdr.biXPelsPerMeter = hdr.biYPelsPerMeter = 0;
        return gdi_poke_copy_inline(bi, &hdr, sizeof hdr);
    }
    /* Win32 NtGdiGetDIBitsInternal rejects DDBs incompatible with the DC outside header queries */
    if (!b->dib && b->bpp != 1) {
        if (dc->print) {
            if (b->bpp != (dc->print->m.color ? 24 : 1)) return 0;
        } else {
            tt_monitor *m = tt_wl_monitor(dc->monitor < tt_wl_monitor_count() ? dc->monitor : 0);
            int eb = m ? __atomic_load_n(&m->emu_bpp, __ATOMIC_RELAXED) : 0;
            if (b->bpp != 32 && !(eb == 8 && b->bpp == 8)) return 0;
        }
    }
    if (w <= 0 || !h) return 0;
    switch (comp) {
    case 1: case 2:   /* BI_RLE8/4: only the size */
        if (bpp != (comp == 1 ? 8u : 4u) || h < 0 || bits) return 0;
        break;
    case 3: case 6: if (bpp != 16 && bpp != 32) return 0; [[fallthrough]];
    case 0:
        if (n && !planes) return 0;
        if (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return 0;
        break;
    default: return 0;
    }
    uint64_t stride64 = 0, total64 = 0;
    if ((uint64_t)w * bpp > 0xFFFFFFFFull || !tt_dib_size((uint64_t)w, (uint64_t)H, bpp, &stride64, &total64, UINT32_MAX)) return 0;
    int stride = (int)stride64;
    /* the colour table the caller gets (and the target palette for <= 8 bpp) */
    struct GetDibScratch { gdi_bitmap out; gdi_bitmap b_snap; uint8_t t[256 * 4]; };
    std::unique_ptr<GetDibScratch> sc(new (std::nothrow) GetDibScratch());
    if (!sc) return 0;
    gdi_bitmap &out = sc->out;
    out.w = (int)w; out.h = 1; out.bpp = (int)bpp; out.stride = stride;
    if (bpp <= 8) {
        int nc = 1 << bpp;
        if ((int)bpp == b->bpp && b->ncolors && usage == 0) for (int i = 0; i < nc; i++) out.pal[i] = i < b->ncolors ? b->pal[i] & 0xFFFFFF : 0;
        else if (bpp == 1 && b->bpp == 1 && usage == 0) { out.pal[0] = b->pal[0] & 0xFFFFFF; out.pal[1] = b->pal[1] & 0xFFFFFF; }
        else default_color_table((int)bpp, out.pal);
        out.ncolors = nc;
        int entry = usage == 1 ? 2 : core ? 3 : 4;
        uint8_t *t = sc->t;
        for (int i = 0; i < nc; i++) {
            uint32_t c = out.pal[i];
            if (usage == 1) { WORD idx = (WORD)i; memcpy(t + i * 2, &idx, 2); }   /* DIB_PAL_COLORS: indexes */
            else if (core) { t[i * 3] = (uint8_t)c; t[i * 3 + 1] = (uint8_t)(c >> 8); t[i * 3 + 2] = (uint8_t)(c >> 16); }
            else { t[i * 4] = (uint8_t)c; t[i * 4 + 1] = (uint8_t)(c >> 8); t[i * 4 + 2] = (uint8_t)(c >> 16); t[i * 4 + 3] = 0; }
        }
        size_t ctsz = (size_t)nc * (size_t)entry;
        if (!gdi_writable_inline((uint8_t *)bi + bsz, ctsz) || !tt_poke_copy((uint8_t *)bi + bsz, t, ctsz)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (!core) hdr.biClrUsed = 0;
    } else if (comp == 3 || comp == 6) {
        size_t msz = (comp == 6 || bsz >= 56) ? 16 : 12;
        DWORD m[4] = {};
        bool can_read = tt_peek_copy(m, (const uint8_t *)bi + 40, msz);
        if (comp == 6) {
            if (!can_read || usage == 1) return 0;
            if (!m[0] && !m[1] && !m[2] && !m[3]) {
                if (b->bpp == (int)bpp && b->bitfields && b->masks[3]) memcpy(m, b->masks, 16);
                else if (bpp == 32) { m[0] = 0xFF0000; m[1] = 0x00FF00; m[2] = 0x0000FF; m[3] = 0xFF000000; }
                else return 0;
                if (!gdi_writable_inline((uint8_t *)bi + 40, 16) || !tt_poke_copy((uint8_t *)bi + 40, m, 16)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
            } else if (!m[0] || !m[1] || !m[2] || !m[3] ||
                       (bpp == 16 && (m[0] | m[1] | m[2] | m[3]) > 0xFFFFu) ||
                       (m[0] & (m[1] | m[2] | m[3])) || (m[1] & (m[2] | m[3])) || (m[2] & m[3])) {
                return 0;
            }
        } else {
            bool bad = !can_read || !m[0] || !m[1] || !m[2] ||
                       (m[0] & m[1]) || (m[0] & m[2]) || (m[1] & m[2]) ||
                       (bpp == 16 && (m[0] | m[1] | m[2]) > 0xFFFFu);
            if (!bits || bad) {
                memset(m, 0, sizeof m);
                if (b->bpp == (int)bpp && b->bitfields) memcpy(m, b->masks, msz);
                else if (bpp == 32) { m[0] = 0xFF0000; m[1] = 0x00FF00; m[2] = 0x0000FF; }
                else { m[0] = 0x7C00; m[1] = 0x03E0; m[2] = 0x001F; }
                if (!gdi_writable_inline((uint8_t *)bi + 40, msz) || !tt_poke_copy((uint8_t *)bi + 40, m, msz)) {
                    if (!bits) { tt_set_last_error(ERROR_NOACCESS); return 0; }
                }
            }
        }
        memcpy(out.masks, m, 16);
        out.bitfields = true;
    }
    long long lines = n, off = 0;
    if (bits) {
        if (h > 0) { lines = std::min<long long>(lines, H - start); off = 0; }
        else { off = H - lines - start; if (off < 0) { off = 0; lines = H - start; } }
        size_t bits_bytes = 0;
        if (lines > 0 && (!tt::checked_mul((size_t)lines, (size_t)stride, &bits_bytes) || !gdi_writable_inline(bits, bits_bytes))) return 0;   /* the last error stays (sweep112) */
    }
    if (!core) { hdr.biClrUsed = 0; hdr.biClrImportant = 0; if (comp == 0 || comp == 3 || comp == 6) hdr.biSizeImage = (DWORD)(stride64 * H); if (!tt_poke_copy(bi, &hdr, sizeof hdr)) return 0; }
    if (!bits) return 1;
    if (lines <= 0) return 0;
    /* the rows: buffer row j is DIB scan line start + j (bottom-up) or row j + off (top-down) */
    gdi_bitmap &b_snap = sc->b_snap;
    snapshot_bitmap(b, &b_snap);
    bool can_unlock = allow_unlock && (tt_gdi_lock_depth() == 1) && mem_bitmap_pinnable(b);
    blit_pin pin;
    if (can_unlock) pin.pin(b, nullptr, nullptr);
    long long copied = 0;
    bool oom = false;
    {
        gdi_unlock_scope unlock(can_unlock);
        int cw = (int)std::min<long long>(b_snap.w, w);
        bool same_fmt = bpp == 32 && b_snap.bgra32() && out.bgra32();
        uint64_t cw_stride64 = 0;
        if (!tt_dib_stride((uint64_t)std::max(cw, 0), bpp, &cw_stride64)) oom = true;
        size_t cw_bytes = (size_t)(((uint64_t)std::max(cw, 0) * bpp + 7) / 8);
        gdi_buf<uint32_t> row;
        gdi_buf<uint8_t> line;
        if (!oom && !same_fmt && cw > 0) {
            if (!row.alloc((size_t)cw) || !line.alloc((size_t)cw_stride64, /*zero=*/true)) oom = true;
        }
        if (!oom) {
            out.top = line.data(); out.pitch = (int)cw_stride64;
            /* into its own bits: Windows clears the target first and copies then, from the top of the picture down. Recorded for 32 bpp with a
             * shift only (sweep147, dibits.*): to where the lines already are the picture stays */
            bool own = same_fmt &&
                       bits != b_snap.top + (h > 0 ? H - 1 - start : off) * b_snap.pitch && bitmap_overlaps(&b_snap, bits, (size_t)lines * (size_t)stride);
            if (own) for (long long j = 0; j < lines; j++) tt_poke_zero((uint8_t *)bits + j * (long long)stride, (size_t)stride);
            for (long long k = 0; k < lines; k++) {
                long long j = own && h > 0 ? lines - 1 - k : k;
                long long src_y = h > 0 ? H - 1 - (start + j) : j + off;   /* the bitmap row (top-down) */
                uint8_t *dst = (uint8_t *)bits + j * (long long)stride;
                bool have = src_y >= 0 && src_y < b_snap.h, same = have && same_fmt;
                copied += have;
                if (same && cw == w) { tt_copy_short(dst, b_snap.top + src_y * b_snap.pitch, (size_t)cw * 4); continue; }   /* keep alpha */
                if (same) {
                    tt_copy_short(dst, b_snap.top + src_y * b_snap.pitch, (size_t)cw * 4);
                    tt_poke_zero(dst + (size_t)cw * 4, (size_t)stride - (size_t)cw * 4);
                } else if (have && cw > 0) {
                    if (bpp < 8) memset(line.data(), 0, cw_bytes);
                    if (bitmap_to32(&b_snap, 0, (int)src_y, cw, 1, row.data(), cw)) {
                        bitmap_from32(&out, 0, 0, cw, 1, row.data(), cw);
                        tt_copy_short(dst, line.data(), (size_t)cw_stride64);
                        if ((size_t)stride > (size_t)cw_stride64) tt_poke_zero(dst + (size_t)cw_stride64, (size_t)stride - (size_t)cw_stride64);
                    } else {
                        tt_poke_zero(dst, (size_t)stride);
                    }
                } else {
                    tt_poke_zero(dst, (size_t)stride);
                }
            }
            out.top = nullptr;
        }
    }
    b_snap.top = nullptr;
    return oom ? 0 : (int)copied;
}
static WINAPI __attribute__((noinline)) int get_dibits_impl(HDC hdc, HGDIOBJ hb, UINT start, UINT n, void *bits, BIH *bi, UINT usage)
{
    /* the header is read before the lock (an unreadable one is the program's access violation: sweep112, gdiptr.GetDIBits.info);
     * whatever else is read or written under the lock can fail, but not fault */
    DWORD bsz = 0;
    WORD cw16[4] = {};
    BIH hdr = {};
    if (!tt_peek_copy(&bsz, bi, sizeof bsz)) { tt_raise_guest_fault(false); return 0; }
    if (bsz != 12 && !valid_bih_size(bsz)) return 0;
    bool core = bsz == 12;
    if (!(core ? tt_peek_copy(cw16, (const uint8_t *)bi + 4, sizeof cw16) : tt_peek_copy(&hdr, bi, sizeof hdr))) { tt_raise_guest_fault(false); return 0; }
    hdr.biSize = bsz;
    {
        gdi_shared_guard_ms sg;
        if (sg) {
            gdi_dc *dc = static_cast<gdi_dc *>(gdi_get_shared(hdc, G_DC));
            if (!(dc && dc->kind == 1 && dc->surface && __atomic_load_n(&dc->surface->draw_inflight, __ATOMIC_ACQUIRE) != 0u)) {
                gdi_bitmap *b = dc ? static_cast<gdi_bitmap *>(gdi_get_shared(hb, G_BITMAP)) : nullptr;
                return get_dibits_body(dc, b, core, bsz, cw16, hdr, start, n, bits, bi, usage, /*allow_unlock=*/false);
            }
        }
    }
    gdi_guard_ms g;
    gdi_dc *dc = gdi_get_dc_locked(hdc);
    gdi_bitmap *b = dc ? static_cast<gdi_bitmap *>(gdi_get_locked_raw(hb, G_BITMAP)) : nullptr;
    return get_dibits_body(dc, b, core, bsz, cw16, hdr, start, n, bits, bi, usage, /*allow_unlock=*/true);
}
static WINAPI TT_NOSP int tt_GetDIBits(HDC hdc, HGDIOBJ hb, UINT start, UINT n, void *bits, BIH *bi, UINT usage)
{
    return get_dibits_impl(hdc, hb, start, n, bits, bi, usage);
}
extern "C" bool tt_gdi_rle_decode_mask(const dib_info *d, const void *bits, uint8_t **out_buf, uint8_t **out_mask)
{
    *out_buf = nullptr;
    if (out_mask) *out_mask = nullptr;
    if (!d || !bits || d->w <= 0 || d->h <= 0 || d->stride <= 0) return false;
    if (!d->size_image) return false;
    size_t total = 0, npix = 0;
    if (!tt::checked_mul((size_t)d->stride, (size_t)d->h, &total) ||
        !tt::checked_mul((size_t)d->w, (size_t)d->h, &npix)) return false;
    std::unique_ptr<uint8_t[]> src(new (std::nothrow) uint8_t[d->size_image]);
    if (!src || !tt_peek_copy(src.get(), bits, d->size_image)) return false;
    uint8_t *buf = (uint8_t *)calloc(1, total ? (size_t)total : 1);
    if (!buf) return false;
    uint8_t *mask = nullptr;
    if (out_mask) {
        mask = (uint8_t *)calloc(1, npix ? (size_t)npix : 1);
        if (!mask) { free(buf); return false; }
    }
    size_t sz = d->size_image, pos = 0;
    int64_t x = 0, y = 0;
    auto put_px = [&](int64_t px, int64_t py, uint8_t v) {
        if (px < 0 || px >= d->w || py < 0 || py >= d->h) return;
        uint8_t *row = buf + (size_t)py * (size_t)d->stride;
        if (d->compression == 1) row[px] = v;
        else if ((px & 1) == 0) row[px >> 1] = (uint8_t)((row[px >> 1] & 0x0F) | ((v & 0x0F) << 4));
        else row[px >> 1] = (uint8_t)((row[px >> 1] & 0xF0) | (v & 0x0F));
        if (mask) mask[(size_t)py * (size_t)d->w + (size_t)px] = 1;
    };
    while (pos + 1 < sz && y < d->h) {
        uint8_t cnt = src[pos], val = src[pos + 1];
        pos += 2;
        if (cnt > 0) {
            for (int i = 0; i < cnt; i++) {
                put_px(x++, y, d->compression == 1 ? val : (uint8_t)((i & 1) ? (val & 0x0F) : (val >> 4)));
            }
        } else if (val == 0) {
            x = 0; y++;
        } else if (val == 1) {
            break;
        } else if (val == 2) {
            if (pos + 1 >= sz) break;
            x += src[pos]; y += src[pos + 1]; pos += 2;
        } else {
            size_t need = d->compression == 1 ? (size_t)val : (size_t)((val + 1) / 2);
            if (pos + need > sz) break;
            for (int i = 0; i < val; i++) {
                uint8_t b = d->compression == 1 ? src[pos + (size_t)i] : (uint8_t)((i & 1) ? (src[pos + (size_t)(i >> 1)] & 0x0F) : (src[pos + (size_t)(i >> 1)] >> 4));
                put_px(x++, y, b);
            }
            pos += (need + 1) & ~(size_t)1;
        }
    }
    *out_buf = buf;
    if (out_mask) *out_mask = mask;
    return true;
}
extern "C" bool tt_gdi_rle_decode(const dib_info *d, const void *bits, uint8_t **out_buf)
{
    return tt_gdi_rle_decode_mask(d, bits, out_buf, nullptr);
}
/* SetDIBits: the inverse mapping of GetDIBits; lines past the DIB's height are not limited for
 * top-down DIBs, as on Windows */
static WINAPI int tt_SetDIBits(HDC hdc, HGDIOBJ hb, UINT start, UINT n, const void *bits, const BIH *bi, UINT usage)
{
    /* sweep112, gdiptr.SetDIBits: an unreadable or NULL header is the program's access violation, one Windows does not take and
     * NULL bits fail with the last error as it was, and bits that cannot be read count as set */
    struct SetDibScratch { dib_header info; dib_info d; gdi_bitmap view; gdi_bitmap b_snap; };
    std::unique_ptr<SetDibScratch> sc(new (std::nothrow) SetDibScratch());
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    dib_header &info = sc->info;
    if (!dib_fetch(bi, usage, &info)) { sc.reset(); tt_raise_guest_fault(false); return 0; }
    gdi_guard g;
    gdi_bitmap *b = static_cast<gdi_bitmap *>(gdi_get(hb, G_BITMAP));
    dib_info &d = sc->d;
    bool bad_param = false;
    if (!dib_parse(info.bih(), usage, gdi_get_dc(hdc), true, &d, &bad_param) || !bits) { if (bad_param) tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (d.bitfields && (!d.masks[0] || !d.masks[1] || !d.masks[2])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!b) return 0;
    if (usage == 2 && b->bpp != 1) return 0;
    if (d.compression == 1 || d.compression == 2) {
        if (!n) return 0;
        uint8_t *rle_buf = nullptr, *rle_mask = nullptr;
        if (!tt_gdi_rle_decode_mask(&d, bits, &rle_buf, &rle_mask)) return 0;
        long long H = d.h < 0 ? -(long long)d.h : d.h;
        gdi_bitmap &b_snap = sc->b_snap;
        snapshot_bitmap(b, &b_snap);
        bool can_unlock = (tt_gdi_lock_depth() == 1) && mem_bitmap_pinnable(b);
        blit_pin pin;
        if (can_unlock) pin.pin(b, nullptr, nullptr);
        bool oom = false;
        {
            gdi_unlock_scope unlock(can_unlock);
            int cw = std::min(d.w, b_snap.w);
            gdi_buf<uint32_t> row;
            if (cw > 0 && !row.alloc((size_t)cw)) oom = true;
            for (long long py = 0; !oom && py < H; py++) {
                long long y = H - 1 - py;
                if (y < 0 || y >= b_snap.h) continue;
                bitmap_to32(&b_snap, 0, (int)y, cw, 1, row.data(), cw);
                const uint8_t *mrow = rle_mask + (size_t)py * (size_t)d.w;
                const uint8_t *srow = rle_buf + (size_t)py * (size_t)d.stride;
                for (int px = 0; px < cw; px++) {
                    if (!mrow[px]) continue;
                    uint8_t idx = d.compression == 1 ? srow[px] : (uint8_t)((px & 1) ? (srow[px >> 1] & 0x0F) : (srow[px >> 1] >> 4));
                    row[px] = d.pal[idx] & 0xFFFFFFu;
                }
                bitmap_from32(&b_snap, 0, (int)y, cw, 1, row.data(), cw);
            }
            free(rle_buf); free(rle_mask);
        }
        b_snap.top = nullptr;
        return oom ? 0 : (int)H;
    }
    long long H = d.h < 0 ? -(long long)d.h : d.h, lines = n, off;
    if (d.h > 0) { lines = std::min<long long>(lines, H - start); if (lines <= 0) return 0; off = 0; }
    else off = H - lines - start;
    gdi_bitmap &view = sc->view; dib_to_view(d, bits, &view);
    mono_dib_to_ddb(&view, b);
    view.pitch = d.stride;   /* the buffer holds 'lines' rows; walk them in memory order */
    /* the row buffer holds the copied width (biWidth 0x7FFFFFFF aborted on i386, zero-filled 8 GB on
     * x64), and only the buffer rows that land on the bitmap are visited (a top-down DIB with
     * n = 0xFFFFFFFF walked 4 billion rows under the GDI lock) */
    int cw = std::min(view.w, b->w);
    /* buffer row j (memory order): bottom-up it is scan line start + j, y = H - 1 - start - j */
    long long jlo = d.h > 0 ? H - start - b->h : -off, jhi = d.h > 0 ? H - start : b->h - off;   /* [jlo, jhi) */
    jlo = std::max(jlo, 0LL); jhi = std::min(jhi, lines);
    size_t span = 0;
    if (jlo < jhi && (!tt::checked_mul((size_t)jhi, (size_t)d.stride, &span) || (uintptr_t)bits + span < span)) return 0;
    gdi_bitmap &b_snap = sc->b_snap;
    snapshot_bitmap(b, &b_snap);
    bool can_unlock = (tt_gdi_lock_depth() == 1) && mem_bitmap_pinnable(b);
    blit_pin pin;
    if (can_unlock) pin.pin(b, nullptr, nullptr);
    bool oom = false;
    {
        gdi_unlock_scope unlock(can_unlock);
        bool same_fmt = view.bgra32() && b_snap.bgra32();
        gdi_buf<uint32_t> row;
        if (jlo < jhi && !same_fmt && cw > 0 && !row.alloc((size_t)cw)) oom = true;
        for (long long j = jlo; !oom && j < jhi; j++) {
            long long y = d.h > 0 ? H - 1 - (start + j) : j + off;
            if (y < 0 || y >= b_snap.h) continue;
            view.top = (uint8_t *)bits + j * (long long)d.stride;
            if (same_fmt) tt_copy_short(b_snap.top + y * b_snap.pitch, view.top, (size_t)std::max(cw, 0) * 4);
            else if (cw > 0 && bitmap_to32(&view, 0, 0, cw, 1, row.data(), cw)) bitmap_from32(&b_snap, 0, (int)y, cw, 1, row.data(), cw);
        }
        view.top = nullptr;
    }
    b_snap.top = nullptr;
    return oom ? 0 : (int)lines;
}
extern "C" void tt_gdi_brush_resolve_pal(gdi_dc *dc, gdi_brush *b)
{
    if (!dc || !b) return;
    auto it = dib_pal_brush_idx.find(b->handle);
    if (it == dib_pal_brush_idx.end()) return;
    gdi_palette *pal = static_cast<gdi_palette *>(gdi_get(dc->s.palette, G_PAL));
    if (!pal || pal->entries.empty()) pal = static_cast<gdi_palette *>(gdi_get(stock[15], G_PAL));
    if (!pal || pal->entries.empty()) return;
    const auto &idxs = it->second;
    size_t n = std::min(idxs.size(), b->pattern.size()), cnt = pal->entries.size();
    for (size_t k = 0; k < n; k++) {
        uint32_t e = pal->entries[idxs[k] % cnt];
        b->pattern[k] = ((e & 0xFF) << 16) | (e & 0xFF00) | ((e >> 16) & 0xFF);
    }
}
WINAPI HGDIOBJ tt_gdi::tt_CreateDIBPatternBrushPt(const void *packed, UINT usage)
{
    ensure_stock();
    if ((uintptr_t)packed < 0x10000 || usage > 2) return nullptr;
    struct DibBrushScratch { dib_header info; dib_info d; gdi_bitmap view; uint16_t tbl[256] = {}; };
    std::unique_ptr<DibBrushScratch> sc(new (std::nothrow) DibBrushScratch());
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    dib_header &info = sc->info;
    size_t extra = 0;
    if (!dib_fetch_ex((const BIH *)packed, usage, &info, &extra)) return nullptr;
    dib_info &d = sc->d;
    {
        gdi_guard g;
        if (!dib_parse(info.bih(), usage, nullptr, false, &d)) return nullptr;
    }
    uint64_t ah = (uint64_t)(d.h < 0 ? -(int64_t)d.h : (int64_t)d.h);
    size_t npix = 0, pat_bytes = 0;
    if (d.w <= 0 || d.h == 0 || ah > SIZE_MAX || !tt::checked_mul((size_t)d.w, (size_t)ah, &npix) ||
        !tt::checked_mul(npix, sizeof(uint32_t), &pat_bytes) || pat_bytes > (size_t)INT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    size_t bits_off = d.info_size + extra;
    size_t bits_bytes = 0;
    if ((uintptr_t)packed > UINTPTR_MAX - bits_off ||
        !tt::checked_mul((size_t)d.stride, (size_t)ah, &bits_bytes) ||
        !tt_mem_readable((const uint8_t *)packed + bits_off, bits_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    bool need_pal = (usage == 1 && d.bpp <= 8);
    gdi_brush *br = new (std::nothrow) gdi_brush();
    gdi_buf<uint16_t> pal_idxs;
    if (!br || !br->dib_bits.alloc(bits_bytes) || !br->pattern.alloc(npix) ||
        !br->dib_bmi.alloc(d.info_size) || (need_pal && !pal_idxs.alloc(npix))) {
        delete br;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    br->type = G_BRUSH; br->style = 5; br->color = 0; br->hatch = 0;
    if (!tt_peek_copy(br->dib_bits.data(), (const uint8_t *)packed + bits_off, bits_bytes)) {
        delete br;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    gdi_bitmap &view = sc->view; dib_to_view(d, br->dib_bits.data(), &view);
    view.kmt = false;   /* a copy already */
    br->pw = view.w; br->ph = view.h;
    bitmap_to32(&view, 0, 0, view.w, view.h, br->pattern.data(), view.w);
    br->dib_usage = usage;
    memcpy(br->dib_bmi.data(), info.b, d.info_size);
    if (br->dib_bmi.size() >= 40) {
        uint32_t bsz = 0, img = 0;
        memcpy(&bsz, br->dib_bmi.data(), 4);
        memcpy(&img, br->dib_bmi.data() + 20, 4);
        if (bsz >= 40 && img == 0) {
            uint32_t sz_img = (uint32_t)bits_bytes;
            memcpy(br->dib_bmi.data() + 20, &sz_img, 4);
        }
    }
    if (need_pal) {
        int max_c = 1 << d.bpp;
        const uint8_t *base = info.b;
        DWORD bsz = 0; memcpy(&bsz, base, sizeof bsz);
        size_t table_off = d.core ? 12 : std::max<size_t>(bsz, d.compression == 3 ? 52 : 40);
        size_t ntab = d.info_size > table_off ? (d.info_size - table_off) / 2 : 0;
        uint16_t *tbl = sc->tbl;
        for (int i = 0; i < max_c && (size_t)i < ntab; i++) memcpy(&tbl[i], base + table_off + (size_t)i * 2, 2);
        for (int yy = 0; yy < view.h; yy++) {
            const uint8_t *row = view.top + (long)yy * view.pitch;
            for (int xx = 0; xx < view.w; xx++) {
                uint8_t pix = 0;
                if (d.bpp == 8) pix = row[xx];
                else if (d.bpp == 4) pix = (xx & 1) ? (row[xx >> 1] & 0x0F) : (row[xx >> 1] >> 4);
                else if (d.bpp == 1) pix = (row[xx >> 3] >> (7 - (xx & 7))) & 1;
                pal_idxs[(size_t)yy * (size_t)view.w + (size_t)xx] = tbl[pix];
            }
        }
    }
    view.top = nullptr;
    gdi_guard g;
    HGDIOBJ h = gdi_add_ms(br);
    if (h) {
        brush_orig_hatch[h] = (ULONG_PTR)packed;
        if (!pal_idxs.empty()) dib_pal_brush_idx[h] = std::move(pal_idxs);
    }
    return h;
}

/* ------------------------------------------------------------------ GetObject, DeleteObject */

typedef struct { BITMAP_ dsBm; BIH dsBmih; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset; } DIBSECTION_;
typedef struct { DWORD elpPenStyle, elpWidth; UINT elpBrushStyle; COLORREF elpColor; ULONG_PTR elpHatch; DWORD elpNumEntries; DWORD elpStyleEntry[1]; } EXTLOGPEN_;
static WINAPI __attribute__((noinline, cold)) ULONG_PTR brush_hatch_lookup_ms(HGDIOBJ h, ULONG_PTR fallback)
{
    auto it = brush_orig_hatch.find(h);
    return it != brush_orig_hatch.end() ? it->second : fallback;
}
static WINAPI __attribute__((noinline, cold)) int get_object_font_a_ms(const gdi_font *f, uint32_t un, void *out)
{
    uint8_t ext[260] = {};
    memcpy(ext, &f->lf, 28);
    WCHAR face[32]; memcpy(face, f->lf.lfFaceName, sizeof face); face[31] = f->face_last;
    static const int offs[4] = { 0, 32, 96, 128 }, caps[4] = { 32, 64, 32, 32 };   /* face, full, style, script */
    for (int i = 0; i < 4; i++) {
        const WCHAR *w = i ? f->elf_names + offs[i] - 32 : face;
        int len = 0;
        while (len < caps[i] && (i == 0 || w[len])) len++;   /* the face converts all 32 chars, unterminated too (Win11) */
        char tmp[2 * 64] = {};
        if (len) tt_utf16_to_acp(w, len, tmp, (int)sizeof tmp);
        memcpy(ext + 28 + offs[i], tmp, (size_t)caps[i]);
        if (i) ext[28 + offs[i] + caps[i] - 1] = 0;
    }
    uint32_t c = (un == sizeof(LOGFONTW_)) ? 60u : std::min<uint32_t>(un, 260u);
    if (!gdi_writable_inline(out, (size_t)c) || !gdi_poke_copy_inline(out, ext, (size_t)c)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return (int)c;
}
static WINAPI __attribute__((noinline, cold)) int get_object_display_bmp_ms(HGDIOBJ h, uint32_t un, void *out)
{
    gdi_guard_ms g;
    gdi_obj *o = gdi_get_locked_raw(h, G_BITMAP);
    if (!o) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((uint32_t)(uintptr_t)o->handle == __atomic_load_n(&tt_gdi::display_bmp_handle, __ATOMIC_RELAXED) &&
        tt_gdi::display_bitmap_stale_invalidate_locked()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
    BITMAP_ bm = { 0, b->w, b->h, b->dib ? b->stride : (LONG)((((long long)b->w * b->bpp + 15) / 16) * 2), 1, (WORD)b->bpp, b->dib ? b->mem : nullptr };
    if (!out) return (int)sizeof(BITMAP_);
    if (un < sizeof(BITMAP_)) return 0;
    bool ok = gdi_writable_inline(out, sizeof bm) && gdi_poke_copy_inline(out, &bm, sizeof bm);
    if (!ok && !TT_64) tt_set_last_error(ERROR_NOACCESS);
    return ok ? (int)sizeof bm : 0;
}
static WINAPI __attribute__((noinline)) TT_NOSP int get_object(HGDIOBJ h, int n, void *out, bool ansi)
{
    if (!h) return 0;
    uint32_t un = (uint32_t)n;   /* Win11 treats cb as unsigned (own test wave_951:122, sweep298 values.GetObject*.size_-1) */
    bool need_disp = false;
    {
        gdi_shared_guard_ms sg;
        gdi_obj *o = sg ? gdi_get_shared(h) : gdi_get_locked_raw(h);
        if (!o) {
            /* Win11: deleted/missing handles whose encoded ExtType is a valid GetObject type reach
             * NtGdiExtGetObjectW and set ERROR_INVALID_PARAMETER; bogus handles leave LastError alone. */
            uint8_t et = (uint8_t)(((uintptr_t)h >> 16) & 0x7Fu);
            if (et == 0x05 || et == 0x08 || et == 0x09 || et == 0x0a || et == 0x10 || et == 0x30 || et == 0x50)
                tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        /* what cannot be written: 0, with ERROR_NOACCESS for a 32-bit program only (sweep112, gdiptr.GetObjectW.out; own test gdi.c:678 on
         * Windows) and for a font that GetObjectA converts */
        auto put = [out, ansi, o](const void *from, size_t len) { bool ok = gdi_writable_inline(out, len) && gdi_poke_copy_inline(out, from, len); if (!ok && (!TT_64 || (ansi && o->type == G_FONT))) tt_set_last_error(ERROR_NOACCESS); return ok; };
        switch (o->type) {
        case G_PEN: {
            gdi_pen *p = static_cast<gdi_pen *>(o);
            if (!out) return sizeof(LOGPEN_);
            if (un < sizeof(LOGPEN_)) return 0;
            if ((p->style & 0xF) == 5 && un == sizeof(EXTLOGPEN_)) {   /* PS_NULL asked for an EXTLOGPEN: one, 0 wide */
                EXTLOGPEN_ e = { (DWORD)p->style, 0, 0 /* BS_SOLID */, p->color, 0, 0, { 0 } };
                return put(&e, sizeof e) ? sizeof e : 0;
            }
            LOGPEN_ lp = { (UINT)p->style, { p->width, 0 }, p->color };
            return put(&lp, sizeof lp) ? sizeof lp : 0;
        }
        case G_EXTPEN: {
            gdi_pen *p = static_cast<gdi_pen *>(o);
            int need = (int)(offsetof(EXTLOGPEN_, elpStyleEntry) + p->user_style.size() * 4);
            if (!out) return need;
            if (un < (uint32_t)need) return 0;
            alignas(8) uint8_t buf[sizeof(EXTLOGPEN_) + 16 * 4];   /* ExtCreatePen takes at most 16 style entries */
            EXTLOGPEN_ *e = (EXTLOGPEN_ *)buf;
            e->elpPenStyle = (DWORD)p->style; e->elpWidth = (DWORD)p->width; e->elpBrushStyle = (UINT)p->brush_style; e->elpColor = p->color; e->elpHatch = p->hatch;
            e->elpNumEntries = (DWORD)p->user_style.size();
            for (size_t i = 0; i < p->user_style.size(); i++) e->elpStyleEntry[i] = p->user_style[i];
            return put(e, (size_t)need) ? need : 0;
        }
        case G_BRUSH: {
            gdi_brush *b = static_cast<gdi_brush *>(o);
            if (!out) return sizeof(LOGBRUSH_);
            if (un == 0) return 0;
            ULONG_PTR hatch = (ULONG_PTR)(intptr_t)b->hatch;
            if (__builtin_expect(!brush_orig_hatch.empty(), 0)) hatch = brush_hatch_lookup_ms(b->handle, hatch);
            LOGBRUSH_ lb = { (UINT)b->style, b->color, hatch };
            size_t c = (size_t)std::min<uint32_t>(un, sizeof lb);
            return put(&lb, c) ? sizeof lb : 0;
        }
        case G_BITMAP: {
            if (__builtin_expect((uint32_t)(uintptr_t)o->handle == __atomic_load_n(&tt_gdi::display_bmp_handle, __ATOMIC_RELAXED), 0)) {
                need_disp = true;
                break;
            }
            gdi_bitmap *b = static_cast<gdi_bitmap *>(o);
            BITMAP_ bm = { 0, b->w, b->h, b->dib ? b->stride : (LONG)((((long long)b->w * b->bpp + 15) / 16) * 2), 1, (WORD)b->bpp, b->dib ? b->mem : nullptr };
            if (!out) return (int)sizeof(BITMAP_);
            if (b->dib && un >= sizeof(DIBSECTION_)) {
                DIBSECTION_ ds = {};
                ds.dsBm = bm;
                ds.dsBmih.biSize = 40; ds.dsBmih.biWidth = b->w; ds.dsBmih.biHeight = b->h; ds.dsBmih.biPlanes = 1;
                ds.dsBmih.biBitCount = (WORD)b->bpp; ds.dsBmih.biCompression = b->bitfields ? 3 : 0; ds.dsBmih.biSizeImage = b->kmt ? 0 : (DWORD)(b->stride * b->h);
                ds.dsBmih.biClrUsed = ds.dsBmih.biClrImportant = b->bpp <= 8 ? (DWORD)b->ncolors : 0;
                if (b->bpp == 16 && !b->bitfields) {
                    ds.dsBmih.biCompression = 3 /* BI_BITFIELDS */;
                    ds.dsBitfields[0] = 0x7C00; ds.dsBitfields[1] = 0x03E0; ds.dsBitfields[2] = 0x001F;
                } else memcpy(ds.dsBitfields, b->masks, 12);
                return put(&ds, sizeof ds) ? sizeof ds : 0;
            }
            if (un < sizeof(BITMAP_)) return 0;
            return put(&bm, sizeof bm) ? sizeof bm : 0;
        }
        case G_PAL: {
            gdi_palette *p = static_cast<gdi_palette *>(o);
            if (!out) return 2;
            if (un < 2u) return 0;
            WORD count = (WORD)p->entries.size();
            return put(&count, 2) ? 2 : 0;
        }
        case G_FONT: {
            /* Win11 returns ENUMLOGFONTEXDVW (no design axes): W up to its 356 bytes, A the whole
             * ENUMLOGFONTEXDVA, up to 260 (256 of 256 bytes: own test wave_946.c:380 on Windows),
             * and GetObjectA(font, 92) returns 60 (sweep298 values.GetObjectA.*.size_92) */
            gdi_font *f = static_cast<gdi_font *>(o);
            if (!out) return ansi ? 60 : (int)sizeof(LOGFONTW_);
            if (un == 0) return 0;
            if (ansi) return get_object_font_a_ms(f, un, out);
            uint8_t ext[356];
            memcpy(ext, &f->lf, sizeof(LOGFONTW_));
            memcpy(ext + offsetof(LOGFONTW_, lfFaceName) + 31 * sizeof(WCHAR), &f->face_last, sizeof(WCHAR));   /* a 32-char face, unterminated */
            memcpy(ext + sizeof(LOGFONTW_), f->elf_names, sizeof f->elf_names);
            memset(ext + sizeof(LOGFONTW_) + sizeof f->elf_names, 0, sizeof ext - sizeof(LOGFONTW_) - sizeof f->elf_names);
            uint32_t c = std::min<uint32_t>(un, 356u);
            return put(ext, (size_t)c) ? (int)c : 0;
        }
        case G_COLORSPACE:
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);   /* whatever `n` and `out` are */
            return 0;
        default:
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
    }
    if (need_disp) return get_object_display_bmp_ms(h, un, out);
    return 0;
}
static WINAPI TT_NOSP int tt_GetObjectW(HGDIOBJ h, int n, void *out) { if (__builtin_expect(!h, 0)) return 0; return get_object(h, n, out, false); }
static WINAPI TT_NOSP int tt_GetObjectA(HGDIOBJ h, int n, void *out) { if (__builtin_expect(!h, 0)) return 0; return get_object(h, n, out, true); }
static WINAPI __attribute__((noinline, cold)) DWORD get_object_type_slow(HGDIOBJ h)
{
    if (!h) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    /* Win10 1607+ / Win11 26100: GetObjectType decodes client-side WMF handles even after CloseMetaFile and DeleteMetaFile; only
     * for a deleted enhanced metafile DC there is an error code (sweep118, metafile.*) */
    if ((uintptr_t)h & 0xFFFFu) switch (((uintptr_t)h >> 16) & 0x7Fu) {
    case 0x66: return (DWORD)G_METADC;
    case 0x26: return (DWORD)G_METAFILE;
    case 0x21: tt_set_last_error(ERROR_INVALID_HANDLE); break;
    }
    return 0;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_object_type_display_bmp(HGDIOBJ h)
{
    gdi_guard g;
    if (h && (uint32_t)(uintptr_t)h == __atomic_load_n(&tt_gdi::display_bmp_handle, __ATOMIC_RELAXED) &&
        tt_gdi::display_bitmap_stale_invalidate_locked()) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    gdi_obj *o = gdi_get(h);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return (DWORD)o->type;
}
static WINAPI TT_NOSP DWORD tt_GetObjectType(HGDIOBJ h)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    if (__builtin_expect(v != 0u && v == __atomic_load_n(&tt_gdi::display_bmp_handle, __ATOMIC_RELAXED), 0))
        return get_object_type_display_bmp(h);
    uint32_t i = v & 0xFFFFu;
    if (__builtin_expect(i != 0u, 1)) {
        uint32_t meta = __atomic_load_n(&gdi_slots[i].fast_meta, __ATOMIC_ACQUIRE);
        if (__builtin_expect((meta >> 16) == (v >> 16) && (meta & 0xFFu) != 0u, 1))
            return meta & 0xFFu;
    }
    return get_object_type_slow(h);
}
static WINAPI __attribute__((noinline)) BOOL delete_object_slow_ms(HGDIOBJ h)
{
    HANDLE fh = (HANDLE)(intptr_t)-1;
    gdi_late_bits late;
    {
        gdi_guard_ms g;
        gdi_obj *o = gdi_get_locked(h);
        if (!o) return FALSE;
        if ((uint32_t)(uintptr_t)o->handle == __atomic_load_n(&tt_gdi::display_bmp_handle, __ATOMIC_RELAXED) &&
            tt_gdi::display_bitmap_stale_invalidate_locked()) return FALSE;
        if (o->stock) return TRUE;
        /* a Windows metafile's DC and closed metafiles of both kinds have functions of their own (sweep118, metafile.*) */
        if (o->type == G_DC || o->type == G_METADC || o->type == G_METAFILE || o->type == G_ENHMETAFILE) return FALSE;
        if (o->type == G_MEMDC || o->type == G_ENHMETADC) {   /* DeleteDC: recorder, selections, side maps */
            fh = tt_mf_detach_fh(o);
            dc_free(static_cast<gdi_dc *>(o), &late);
        } else {
            /* Win11 26100 (S120-GSA-12): DeleteObject on a selected HBITMAP or HPEN returns TRUE without
             * defer-deleting it; HBRUSH/HFONT/HPALETTE/HRGN stay doomed. Keep doomed when a deselected
             * bitmap is only transiently pinned by an unlocked blit (in_dc == nullptr). */
            if ((o->type == G_BITMAP && static_cast<gdi_bitmap *>(o)->in_dc != nullptr) ||
                ((o->type == G_PEN || o->type == G_EXTPEN) && o->selected))
                return TRUE;
            tt_mf_object_deleted(o->handle);
            if (o->selected) { o->doomed = true; return TRUE; }   /* freed when deselected */
            fh = tt_mf_detach_fh(o);
            destroy(o, &late);
        }
    }
    tt_mf_close_fh(fh);
    return TRUE;
}
WINAPI TT_NOSP BOOL tt_gdi::tt_DeleteObject(HGDIOBJ h)
{
    uint32_t v = (uint32_t)(uintptr_t)h;
    uint32_t i = v & 0xFFFFu;
    if (__builtin_expect(i == 0u, 0)) return FALSE;
    uint32_t meta = __atomic_load_n(&gdi_slots[i].fast_meta, __ATOMIC_ACQUIRE);
    if (__builtin_expect((meta >> 16) != (v >> 16), 0)) return FALSE;
    if (__builtin_expect((v & 0x00800000u) != 0u && (meta & 0xFFu) != 0u, 0)) return TRUE;
    return delete_object_slow_ms(h);
}
void tt_gdi::deselect(gdi_obj *o, gdi_late_bits *late)
{
    if (!o || o->stock) return;
    if (--o->selected <= 0) { o->selected = 0; if (o->doomed) destroy(o, late); }
}
void gdi_unpin_obj(gdi_obj *o) { deselect(o); }
void tt_gdi::select_ref(HGDIOBJ h)
{
    if (((uint32_t)(uintptr_t)h & 0x00800000u) != 0u) return;
    if (gdi_obj *o = gdi_get_locked(h)) if (!o->stock) o->selected++;
}
bool tt_gdi_dc_dib32_info(HDC hdc, HGDIOBJ *out_bm, bool *out_mono, uint8_t **top, int *pitch, int *w, int *h_out)
{
    if (out_bm) *out_bm = nullptr;
    if (out_mono) *out_mono = false;
    if (!hdc) return false;
    gdi_shared_guard_ms sg;
    gdi_dc *dc = static_cast<gdi_dc *>(sg ? gdi_get_shared(hdc, G_DC) : gdi_get_locked_raw(hdc, G_DC));
    if (!dc || dc->type != G_MEMDC) return false;
    if (sg) gdi_obj_fast_lock(dc);
    HGDIOBJ bm = dc->s.bitmap;
    if (out_bm) *out_bm = bm;
    gdi_bitmap *b = bm ? static_cast<gdi_bitmap *>(sg ? gdi_get_shared(bm, G_BITMAP) : gdi_get_locked_raw(bm, G_BITMAP)) : nullptr;
    if (out_mono && b) *out_mono = (!b->dib && b->bpp == 1);
    bool ok = (b && b->dib && b->argb() && b->top && b->w > 0 && b->h > 0);
    if (ok) {
        *top = b->top;
        *pitch = b->pitch;
        *w = b->w;
        *h_out = b->h;
    }
    if (sg) gdi_obj_fast_unlock(dc);
    return ok;
}

static WINAPI TT_NOSP BOOL tt_UnrealizeObject(HGDIOBJ h)
{
    if (__builtin_expect(!h, 0)) return FALSE;
    gdi_guard_ms g;
    return gdi_get_locked_raw(h) != nullptr;
}

TT_EXPORTS("gdi32", gdi32_core_gdi, TT_X(GetStockObject), TT_X(CreatePen), TT_X(CreatePenIndirect), TT_X(ExtCreatePen), TT_X(CreateSolidBrush),
    TT_X(CreateHatchBrush), TT_X(CreatePatternBrush), TT_X(CreateBrushIndirect), TT_X(CreateDIBPatternBrushPt), TT_X(CreatePalette),
    TT_X(CreateHalftonePalette), TT_X(GetPaletteEntries), TT_X(SetPaletteEntries), TT_X(ResizePalette), TT_X(LineDDA), TT_X(GetNearestPaletteIndex),
    TT_X(CreateBitmap), TT_X(CreateBitmapIndirect), TT_X(CreateCompatibleBitmap), TT_X(CreateDiscardableBitmap), TT_X(GetBitmapBits),
    TT_X(SetBitmapBits), TT_X(GetBitmapDimensionEx), TT_X(SetBitmapDimensionEx), TT_X(CreateDIBSection), TT_X(CreateDIBitmap), TT_X(GetDIBits),
    TT_X(SetDIBits), TT_X(GetObjectW), TT_X(GetObjectA), TT_X(GetObjectType), TT_X(DeleteObject), TT_X(UnrealizeObject))
