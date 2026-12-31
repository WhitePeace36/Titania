/*
 * dcomp.dll's compositor clock (Windows 11): waiting for it, and what a frame of the compositor was. The prototypes and
 * structures are those of Microsoft's dcomp.h and dcomptypes.h. The wait follows the clock of DwmFlush (the monitor of the
 * focus window). Frame numbers and times are the vblanks of the first monitor: one count that only grows, whatever window
 * has the focus. As DwmGetCompositionTimingInfo says it, one frame is composed for every vblank. Times are QPC values.
 */
#include "titania.h"
#include "com.h"
#include "display.h"
#include "module_lookup.h"
#include "user.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <pthread.h>
#include <vector>

void tt_display_primary_luid(DWORD *low, LONG *high);   /* display.cpp */
#include <string.h>

namespace {
struct alignas(8) FrameStats { UINT64 start, target, period; };
struct TargetId { DWORD display_low; LONG display_high; DWORD render_low; LONG render_high; UINT source, target, unique; };
struct alignas(8) Stats { UINT presents, refreshes, virtual_refreshes, pad; UINT64 time; };
struct alignas(8) TargetStats { UINT outstanding, pad; UINT64 present_time, vblank_duration; Stats presented, completed; };
static_assert(sizeof(FrameStats) == 24 && sizeof(TargetId) == 28 && sizeof(Stats) == 24 && sizeof(TargetStats) == 72, "dcomptypes.h");

/* SJ-WSI-08: Active compositor-clock monitor (shared by wait + frame stats) with monotonic frame IDs across monitor switches. */
pthread_mutex_t g_clock_lock = PTHREAD_MUTEX_INITIALIZER;
int g_clock_mon = -1;
int64_t g_clock_off = 0;
uint64_t g_clock_max_id = 0;

int clock_monitor(void)
{
    int nmon = tt_wl_monitor_count();
    if (nmon <= 1) return 0;
    int mon = tt_wl_focus_monitor();
    return (mon >= 0 && mon < nmon) ? mon : 0;
}

/* the frame that began at the active monitor's last vblank before now, on the monotonic clock */
struct Frame { uint64_t id; int64_t start, period; };
Frame frame_now(int64_t now)
{
    int mon = clock_monitor();
    tt_vblank_info v;
    tt_vblank_query(mon, now, &v);
    int64_t off = 0;
    if (__builtin_expect(__atomic_load_n(&g_clock_mon, __ATOMIC_ACQUIRE) == mon, 1)) {
        off = __atomic_load_n(&g_clock_off, __ATOMIC_RELAXED);
    } else {
        tt_nosuspend_enter();
        pthread_mutex_lock(&g_clock_lock);
        if (g_clock_mon != mon) {
            if (g_clock_mon >= 0) {
                uint64_t floor_id = __atomic_load_n(&g_clock_max_id, __ATOMIC_RELAXED);
                g_clock_off = (int64_t)floor_id - (int64_t)v.count;
            } else {
                g_clock_off = 0;
            }
            __atomic_store_n(&g_clock_mon, mon, __ATOMIC_RELEASE);
        }
        off = g_clock_off;
        pthread_mutex_unlock(&g_clock_lock);
        tt_nosuspend_leave();
    }
    int64_t signed_id = (int64_t)v.count + off;
    uint64_t id = signed_id > 0 ? (uint64_t)signed_id : 1u;
    uint64_t cur_max = __atomic_load_n(&g_clock_max_id, __ATOMIC_RELAXED);
    while (id > cur_max && !__atomic_compare_exchange_n(&g_clock_max_id, &cur_max, id, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    return { id, v.last_ns, v.period_ns };
}
/* frame id; false: not begun yet, or older than the clock */
bool frame_of(uint64_t id, int64_t now, Frame &f)
{
    f = frame_now(now);
    if (!id || id > f.id || f.id - id > (uint64_t)(f.start / f.period)) return false;
    f.start -= (int64_t)(f.id - id) * f.period;
    f.id = id;
    return true;
}
TargetId target_of(int mon)
{
    DWORD low;
    LONG high;
    tt_display_primary_luid(&low, &high);
    if (!low) low = 0x54540001u;   /* (as QueryDisplayConfig) */
    return { low, high, low, high, (UINT)mon, (UINT)mon, (UINT)mon + 1 };
}
/* every frame: no system call (H9P-8) */
template <class T> bool out_ok(T *p, size_t n = 1)
{
    size_t bytes = 0;
    return p && tt::checked_mul(n, sizeof *p, &bytes) && tt_probe_write(p, bytes);
}
}

/* the next tick (count), one of the handles (its index), WAIT_TIMEOUT, or the NTSTATUS of a wait that failed */
static WINAPI DWORD tt_DCompositionWaitForCompositorClock(UINT count, const HANDLE *handles, DWORD ms)
{
    if (count > 32 /* DCOMPOSITION_MAX_WAITFORCOMPOSITORCLOCK_OBJECTS */) return 0xC000000D /* STATUS_INVALID_PARAMETER */;
    int64_t now = tt_vblank_now();
    const int64_t end = ms == INFINITE ? INT64_MAX : now + (int64_t)ms * 1000000;
    int mon = clock_monitor();
    if (!count && ms == INFINITE) { tt_vblank_wait(mon, now); return 0; }
    typedef LONG (WINAPI *wait_t)(ULONG, const HANDLE *, int, BOOLEAN, const LONGLONG *);
    typedef LONG (WINAPI *delay_t)(BOOLEAN, const LONGLONG *);
    static void *wait_slot, *delay_slot;
    auto wait = (wait_t)tt_cached_builtin(&wait_slot, "ntdll", "NtWaitForMultipleObjects");
    auto delay = (delay_t)tt_cached_builtin(&delay_slot, "ntdll", "NtDelayExecution");
    tt::GuestScratch<long long> due_sc;
    if (!due_sc) return 0xC0000017u /* STATUS_NO_MEMORY */;
    tt_vblank_info v;
    tt_vblank_query(mon, now, &v);
    const uint64_t begun = v.count;
    for (;;) {   /* once, or again when the monitor's grid moved meanwhile */
        const int64_t until = std::min(end, v.last_ns + v.period_ns);
        LONGLONG due = until > now ? -((until - now + 99) / 100) : 0;
        *due_sc.get() = due;
        LONG st = count ? wait(count, handles, 1 /* WaitAny */, FALSE, (const LONGLONG *)due_sc.get()) : due ? delay(FALSE, (const LONGLONG *)due_sc.get()) : 0;
        if (count && st != 0x102 /* STATUS_TIMEOUT */) return (DWORD)st;
        if (!count && st < 0) return (DWORD)st;
        now = tt_vblank_now();
        tt_vblank_query(mon, now, &v);
        if (v.count > begun) return count;
        if (now >= end) return 0x102 /* WAIT_TIMEOUT */;
    }
}

/* A higher rate for a while, where the system has two (Dynamic Refresh Rate). Without that Windows succeeds and nothing
 * changes ("the boost multiplier would be 1x"); a Wayland compositor has no such request. */
static WINAPI HRESULT tt_DCompositionBoostCompositorClock(BOOL enable) { (void)enable; return S_OK; }

/* type 0: the last frame that was begun; 1, 2: that the CPU, the GPU has finished */
static WINAPI HRESULT tt_DCompositionGetFrameId(int type, uint64_t *id)
{
    if (type < 0 || type > 2 || !out_ok(id)) return E_INVALIDARG;
    uint64_t begun = frame_now(tt_vblank_now()).id, r = type && begun ? begun - 1 : begun;
    return tt_poke_copy(id, &r, sizeof r) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_DCompositionGetStatistics(uint64_t id, FrameStats *stats, UINT n, TargetId *targets, UINT *total)
{
    const int64_t now = tt_vblank_now();
    const UINT mons = (UINT)std::max(tt_wl_monitor_count(), 1), fill = targets ? std::min(n, mons) : 0;
    Frame f;
    if (!out_ok(stats) || (fill && !out_ok(targets, fill)) || (total && !out_ok(total)) || !frame_of(id, now, f)) return E_INVALIDARG;
    const int64_t bias = tt_suspend_bias_ns_at(now);
    const UINT64 start = (UINT64)(f.start + bias) / 100, period = (UINT64)f.period / 100;
    FrameStats s = { start, start + period, period };
    TargetId stack_t[16];
    std::vector<TargetId> heap_t;
    TargetId *dst_t = stack_t;
    size_t t_bytes = (size_t)fill * sizeof(TargetId);
    if (fill) {
        if (fill > 16) {
            if (!tt::try_vec_grow(heap_t, fill)) return E_OUTOFMEMORY;
            heap_t.resize(fill);
            dst_t = heap_t.data();
        }
        TargetId t = target_of(0);
        for (UINT i = 0; i < fill; i++) { t.source = t.target = i; t.unique = i + 1; dst_t[i] = t; }
    }
    FrameStats old_stats;
    UINT old_total = 0;
    if (!tt_peek_copy(&old_stats, stats, sizeof old_stats)) return E_INVALIDARG;
    if (total && !tt_peek_copy(&old_total, total, sizeof old_total)) return E_INVALIDARG;
    if (!tt_mem_writable(stats, sizeof s) || (fill && !tt_mem_writable(targets, t_bytes)) ||
        (total && !tt_mem_writable(total, sizeof mons)))
        return E_INVALIDARG;
    if (!tt_poke_copy(stats, &s, sizeof s)) return E_INVALIDARG;
    if (total && !tt_poke_copy(total, &mons, sizeof mons)) {
        tt_poke_copy(stats, &old_stats, sizeof old_stats);
        return E_INVALIDARG;
    }
    if (fill && !tt_poke_copy(targets, dst_t, t_bytes)) {
        tt_poke_copy(stats, &old_stats, sizeof old_stats);
        if (total) tt_poke_copy(total, &old_total, sizeof old_total);
        return E_INVALIDARG;
    }
    return S_OK;
}

/* the frame on one monitor: shown at that monitor's first vblank behind the frame's start */
static WINAPI HRESULT tt_DCompositionGetTargetStatistics(uint64_t id, const TargetId *target, TargetStats *stats)
{
    const int64_t now = tt_vblank_now();
    Frame f;
    TargetId t;
    if (!target || !tt_probe_read(target, sizeof t) || !tt_peek_copy(&t, target, sizeof t) ||
        !out_ok(stats) || !frame_of(id, now, f)) return E_INVALIDARG;
    if (t.source >= (UINT)std::max(tt_wl_monitor_count(), 1)) return E_INVALIDARG;
    const TargetId known = target_of((int)t.source);
    if (memcmp(&t, &known, sizeof t)) return E_INVALIDARG;
    tt_vblank_info v;
    tt_vblank_query((int)t.source, f.start, &v);
    const int64_t shown = v.last_ns + v.period_ns, bias = tt_suspend_bias_ns_at(now);
    TargetStats s = {};
    s.vblank_duration = (UINT64)v.period_ns / 100;
    if (shown > now) s.outstanding = 1;
    else {
        s.present_time = (UINT64)(shown + bias) / 100;
        s.presented = { (UINT)id, (UINT)(v.count + 1), (UINT)(v.count + 1), 0, s.present_time };
        s.completed = s.presented;
    }
    return tt_poke_copy(stats, &s, sizeof s) ? S_OK : E_INVALIDARG;
}

TT_EXPORTS("dcomp", dcomp_clock,
    TT_X(DCompositionBoostCompositorClock),
    TT_X(DCompositionGetFrameId),
    TT_X(DCompositionGetStatistics),
    TT_X(DCompositionGetTargetStatistics),
    TT_X(DCompositionWaitForCompositorClock))
