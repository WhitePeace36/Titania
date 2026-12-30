/* Power events for windows and callbacks (power_events.h). */
#include "power_events.h"
#include "util/code_ptr.h"
#include "util/io_threads.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/sent_messages.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <atomic>
#include <vector>

WINAPI struct tt_window *tt_window_get(HWND h);

namespace {
struct Listener { uint32_t id; bool suspend; uint8_t guid[16]; HWND hwnd; tt_power_setting *slot; tt_power_subscribe sub; };
struct Event { ULONG pbt; uint32_t number, only; uint8_t guid[16]; };   /* only: the listener that gets its first value; 0: all */
constexpr uint8_t ACDC[16] = { 0x59, 0x9a, 0x3e, 0x5d, 0xd5, 0xe9, 0x00, 0x4b, 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 },
                  LEVEL[16] = { 0x41, 0x80, 0xad, 0xa7, 0x5a, 0xb4, 0xae, 0x4c, 0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1 };

pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* never held while the program runs */
pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
std::vector<Listener> listeners;
std::vector<Event> events;
int teller_state;   /* 0: off, 1: starting, 2: running */
uintptr_t teller_gen;
uint32_t last_number, told;   /* events up to `told` were handled */
uint32_t running;                      /* the listener whose callback runs */
tt_thread *teller;
std::atomic<uint64_t> supply_known{0};   /* the status that was told last: 1 << 32 | tt_power_status_refresh() */

template<class F> F user32(const char *name) { return (F)tt_builtin_lookup("user32", name); }
void clear_running(void *p)
{
    if (!p) return;
    tt::PlainLock l(lock);
    running = 0;
    pthread_cond_broadcast(&changed);
}
void clear_teller(void *p)
{
    if (!p) return;
    const uintptr_t my_gen = (uintptr_t)p;
    tt::PlainLock l(lock);
    if (teller_gen == my_gen) {
        teller_state = 0;
        teller = nullptr;
        teller_gen++;
        pthread_cond_broadcast(&changed);
    }
}
void call_back(uint32_t id, ULONG pbt, void *setting)
{
    tt::UnwindUndo undo(nullptr, clear_running, true);
    tt_power_subscribe sub = {};
    {
        tt::NoSuspend region;
        tt::ScopedLock l(lock);
        for (auto &e : listeners) if (e.id == id) sub = e.sub;
        if (!sub.cb) return;   /* unregistered meanwhile */
        running = id;
        undo.held((void *)(uintptr_t)1);
    }
    if (tt_code_callable((const void *)sub.cb)) { tt::AppCall app; sub.cb(sub.ctx, pbt, setting); }
    tt::NoSuspend region;
    tt::ScopedLock l(lock);
    running = 0;
    undo.end();
    pthread_cond_broadcast(&changed);
}
/* only on the teller's thread: the answers to its SendMessageCallback come there, some long after the event `number` */
int unanswered;
uint32_t asked;
WINAPI void answered(HWND, UINT, ULONG_PTR number, LRESULT) { if (number == asked) unanswered--; }

void tell_setting(const Event &ev, const std::vector<Listener> &list)
{
    static const auto post = user32<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM)>("PostMessageW");
    for (auto &e : list) {
        tt_power_setting s = {};
        if (e.suspend || (ev.only ? e.id != ev.only : memcmp(e.guid, ev.guid, 16) != 0) || !tt_power_setting_now(e.guid, s.data, &s.len)) continue;
        memcpy(s.guid, e.guid, 16);
        if (e.sub.cb) call_back(e.id, TT_PBT_SETTING_CHANGE, &s);
        else if (e.slot) {   /* (a message still in the queue shows the new value too) */
            {
                tt::NoSuspend region;
                tt::ScopedLock l(lock);
                if (std::none_of(listeners.begin(), listeners.end(), [&](const Listener &x) { return x.id == e.id; })) continue;
                memcpy(e.slot, &s, offsetof(tt_power_setting, data) + s.len);
            }
            post(e.hwnd, 0x0218 /* WM_POWERBROADCAST */, TT_PBT_SETTING_CHANGE, (LPARAM)e.slot);
        }
    }
}
void tell_all(const Event &ev, const std::vector<Listener> &list)
{
    static const auto enum_windows = user32<BOOL (WINAPI *)(BOOL (WINAPI *)(HWND, LPARAM), LPARAM)>("EnumWindows");
    static const auto send = user32<BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM, void (WINAPI *)(HWND, UINT, ULONG_PTR, LRESULT), ULONG_PTR)>("SendMessageCallbackW");
    static const auto wait = user32<DWORD (WINAPI *)(DWORD, const HANDLE *, DWORD, DWORD, DWORD)>("MsgWaitForMultipleObjectsEx");
    std::vector<HWND> windows;
    enum_windows([](HWND h, LPARAM l) WINAPI -> BOOL { if (tt_window_get(h)) ((std::vector<HWND> *)l)->push_back(h); return TRUE; }, (LPARAM)&windows);
    if (ev.pbt != TT_PBT_STATUS_CHANGE)
        for (auto &e : list) if (e.suspend && e.hwnd && std::find(windows.begin(), windows.end(), e.hwnd) == windows.end()) windows.push_back(e.hwnd);
    unanswered = 0;
    asked = ev.number;
    for (HWND h : windows) if (send(h, 0x0218 /* WM_POWERBROADCAST */, ev.pbt, 0, answered, ev.number)) unanswered++;
    if (ev.pbt != TT_PBT_STATUS_CHANGE)
        for (auto &e : list) if (e.suspend && e.sub.cb) call_back(e.id, ev.pbt, nullptr);
    /* each event is over for the windows before the next one, but a window that does not answer holds nothing up for more than 2 s */
    const uint64_t end = tt_monotonic_100ns() + 20000000;
    for (uint64_t now; unanswered > 0 && (now = tt_monotonic_100ns()) < end; tt::answer_sent_messages())
        wait(0, nullptr, (DWORD)((end - now) / 10000 + 1), 0x0040 /* QS_SENDMESSAGE */, 4 /* MWMO_INPUTAVAILABLE */);
}
WINAPI DWORD tell(void *arg)
{
    const uintptr_t my_gen = (uintptr_t)arg;
    {
        tt::ScopedLock l(lock);
        while (teller_state == 1 && teller_gen == my_gen) tt_cond_wait_look(&changed, &lock);
        if (teller_gen != my_gen || teller_state != 2) return 0;
    }
    tt::UnwindUndo teller_undo((void *)my_gen, clear_teller, true);
    for (;;) {
        Event ev;
        std::vector<Listener> list;
        {
            tt::NoSuspend region;
            tt::ScopedLock l(lock);
            if (events.empty()) { teller_state = 0; teller = nullptr; teller_undo.end(); pthread_cond_broadcast(&changed); return 0; }
            teller = tt_current();
            ev = events.front();
            events.erase(events.begin());
            if (tt::try_vec_grow(list, listeners.size()))
                list.assign(listeners.begin(), listeners.end());
        }
        if (ev.only) {   /* "soon after the return" (recorded): a program expects to have the handle by then */
            struct timespec ts = { 0, 10 * 1000000 };
            nanosleep(&ts, nullptr);
        }
        if (ev.pbt == TT_PBT_SETTING_CHANGE) tell_setting(ev, list); else tell_all(ev, list);
        tt::NoSuspend region;
        tt::ScopedLock l(lock);
        told = ev.number;
        pthread_cond_broadcast(&changed);
    }
}
uint32_t queue(ULONG pbt, uint32_t only, const uint8_t *guid)
{
    Event ev = { pbt, 0, only, {} };
    if (guid) memcpy(ev.guid, guid, 16);
    tt::UnwindUndo spawn_undo(nullptr, clear_teller, true);
    uintptr_t my_gen = 0;
    {
        tt::ScopedLock l(lock);
        if (!tt::try_vec_grow(events, events.size() + 1u)) return 0;
        ev.number = ++last_number;
        events.push_back(ev);
        if (teller_state != 0) return ev.number;
        teller_state = 1;
        my_gen = ++teller_gen;
        if (!my_gen) my_gen = ++teller_gen;
        spawn_undo.held((void *)my_gen);
    }
    DWORD err;
    HANDLE t = tt_thread_create_internal(64 << 10, tell, (void *)my_gen, 0, nullptr, &err);
    tt::Ref ho;
    if (t) {
        {
            tt::ScopedLock l(lock);
            teller_state = 2;
            spawn_undo.end();
            pthread_cond_broadcast(&changed);
        }
        ho = tt::handle(t, TT_OBJ_THREAD);
    } else {
        tt::ScopedLock l(lock);
        teller_state = 0;
        teller_gen++;
        spawn_undo.end();
        pthread_cond_broadcast(&changed);
    }   /* (the next event tells this one too) */
    if (t && ho) tt_handle_close_if(t, ho.get());
    return ev.number;
}
bool is_supply(const void *guid) { return !memcmp(guid, ACDC, 16) || !memcmp(guid, LEVEL, 16); }
uint64_t supply_read() { return 1ull << 32 | tt_power_status_refresh(); }
}

uint32_t tt_power_new_id()
{
    tt::NoSuspend region;
    tt::ScopedLock l(lock);
    if (!tt::try_vec_grow(listeners, listeners.size() + 1u)) return 0;
    static uint32_t last;
    if (!++last) last = 1;   /* (0: no listener) */
    listeners.push_back({ last, false, {}, nullptr, nullptr, {} });   /* (hears nothing: no setting, no recipient) */
    return last;
}
void tt_power_listen(uint32_t id, const void *setting, HWND hwnd, tt_power_setting *slot, const tt_power_subscribe *sub)
{
    Listener e = { id, !setting, {}, hwnd, slot, sub ? *sub : tt_power_subscribe{} };
    if (setting) memcpy(e.guid, setting, 16);
    const bool supply = setting && is_supply(setting);
    {
        tt::NoSuspend region;
        tt::ScopedLock l(lock);
        const auto it = std::find_if(listeners.begin(), listeners.end(), [&](const Listener &x) { return x.id == id; });
        if (it == listeners.end()) return;   /* another thread has ended the registration already */
        *it = e;
    }
    if (supply && !supply_known.load()) {   /* what this registration tells: the thread compares with it when it listens */
        uint64_t none = 0;
        supply_known.compare_exchange_strong(none, supply_read());
    }
    if (!setting || supply) tt_session_watch(supply);
    if (setting && e.sub.cb) queue(TT_PBT_SETTING_CHANGE, id, nullptr);
}
void tt_power_unlisten(uint32_t id)
{
    if (!id) return;
    for (const uint64_t end = tt_monotonic_100ns() + 20000000;; tt::answer_sent_messages()) {
        tt::NoSuspend region;   /* (over before the messages are answered) */
        tt::ScopedLock l(lock);
        std::erase_if(listeners, [&](const Listener &e) { return e.id == id; });
        if (running != id || teller == tt_current() || tt_monotonic_100ns() >= end) return;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if ((ts.tv_nsec += 10000000) >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        pthread_cond_clockwait(&changed, &lock, CLOCK_MONOTONIC, &ts);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    }
}

uint32_t tt_power_tell(ULONG pbt) { return queue(pbt, 0, nullptr); }
void tt_power_wait_told(uint32_t number, int ms)
{
    if (ms < 0) ms = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t ns = (int64_t)ts.tv_nsec + (int64_t)(ms % 1000) * 1000000LL;
    ts.tv_sec += ms / 1000 + (time_t)(ns / 1000000000LL);
    ts.tv_nsec = (long)(ns % 1000000000LL);
    tt::NoSuspend region;
    tt::ScopedLock l(lock);
    while ((int32_t)(told - number) < 0 && teller_state != 0) {
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        int r = pthread_cond_clockwait(&changed, &lock, CLOCK_MONOTONIC, &ts);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        if (r) break;
    }
}
bool tt_power_supply_wanted()
{
    tt::NoSuspend region;
    tt::ScopedLock l(lock);
    for (auto &e : listeners) if (!e.suspend && is_supply(e.guid)) return true;
    return false;
}
void tt_power_supply_check()
{
    const uint64_t now = supply_read(), was = supply_known.exchange(now);
    if (!was || was == now) return;
    const uint32_t diff = (uint32_t)(was ^ now);   /* ACLineStatus, BatteryFlag, BatteryLifePercent */
    if (diff & 0xFFFF) tt_power_tell(TT_PBT_STATUS_CHANGE);
    if (diff & 0xFF) queue(TT_PBT_SETTING_CHANGE, 0, ACDC);
    if (diff & 0xFF0000) queue(TT_PBT_SETTING_CHANGE, 0, LEVEL);
}
